# Silent OIDC sign-in

Command-line tools such as `tsh` and `kubectl` login plugins sign in through
OIDC/SSO by opening the default browser on a URL whose sign-in ends on a
loopback redirect. Every expiry opens a window that steals focus, bounces the
taskbar and ends on "you may now close this window", often for something that
started in the background.

With bwv, those sign-ins complete with no window, tab or visible page load, in
the user's real default-browser profile (no second profile, no second set of
logins), and every silent sign-in is announced and journalled with the process
chain that caused it.

Proven with `tsh` against a GitHub-backed Teleport cluster: the extension's
fetch, with the profile's cookies, ran the whole chain to the loopback
callback in about 2 s with no tab. Dex-based chains are not yet proven.

## How tools open the browser

- `github.com/pkg/browser`: `exec.LookPath` of `xdg-open`, then
  `x-www-browser`, then `www-browser`.
- `github.com/skratchdot/open-golang`: `exec.Command("xdg-open", url)`.
- `tsh`: `LookPath("xdg-open")`; `TELEPORT_LOGIN_BROWSER` only honours `none`.

All resolve the opener through their own process's `PATH`. A per-command
`PATH` prefix pointing at a directory whose `xdg-open` is bwv therefore
redirects that command's browser opening, and nothing else's. There is no
change to the default browser or to `mimeapps.list`.

## Components

### 1. Vault: the `oidc` field

Any vault item may carry a custom field `oidc`: a comma separated list of
command names, for example `tsh,kubelogin`. The `oidc` fields of every item
are unioned. An entry must be a valid command name (as for the `command`
field) without an `@label`: every label of a command signs in the same way, so
`tsh` covers `tsh@work`. It must not be a name bwv reserves: `bwv`, or one bwv
answers to itself - `xdg-open`, `x-www-browser`, `www-browser` or
`bwv-oidc-host` - since bwv started as one of those is the opener or the
native messaging host, never a command. Entries that are not valid, or are
reserved, are reported by `bwv access` on the item that holds them, and never
used. The list is independent of `command` grants: a command may be on it with
no variables.

#### The `oidc-connector` field

A Dex identity provider with more than one connector answers its `/auth`
endpoint with a chooser page, which the extension cannot pass (it never
clicks anything), so every sign-in through it would fall back to the user.
Dex skips the chooser when the authorization request carries
`connector_id=<id>`: it removes the parameter and redirects to
`/auth/<id>` (dexidp/dex v2.41.1, `server/handlers.go:141-168`).

Any vault item may carry a custom field `oidc-connector`: a comma separated
list of `pattern=connector` entries, for example
`dex.*=corp-github,auth.example.org=ldap`.

- `pattern` is matched against the sign-in URL's host, without its port, with
  Go's `path.Match`, case-insensitively (both are lowered). It must be a valid
  `path.Match` pattern.
- `connector` is a Dex connector id: one or more of `A-Z`, `a-z`, `0-9`, `.`,
  `_` and `-`. That covers the ids Dex is configured with in practice, and
  needs no escaping in a query string.

The fields of every item are unioned in vault order; for a host, the first
matching pattern wins. An entry that is not `pattern=connector`, has an
empty or invalid pattern, or an empty or invalid connector is reported by
`bwv access` on the item that holds it, and never used. A pattern given a
different connector than an earlier entry gave it is reported on the item
holding the later entry, which is not used; the earlier one wins. The same
pattern given the same connector twice is no problem.

### 2. The shim

When bwv runs a command through a link or `bwv run`, and the command (its base
name, without `@label`) is on the oidc list, its environment also gets:

- `PATH=<handlerDir>:<PATH>`, where the handler directory is
  `$XDG_DATA_HOME/bwv/oidc` (default `~/.local/share/bwv/oidc`), holding links
  `xdg-open`, `x-www-browser` and `www-browser` to bwv. It is not added twice.
- `BWV_OIDC_COMMAND=<name>`, for attribution.

A command on the oidc list with no variable grants still runs. If the server
cannot give the oidc list (one older than it), the command runs without the
handler, with a warning on stderr: it signs in as it would without bwv. The
same holds when the handler directory has no `xdg-open` link to bwv: the
command runs without the handler directory on `PATH` or `BWV_OIDC_COMMAND`,
and one warning on stderr names `bwv oidc install`. The shim never writes the
handler itself. `bwv oidc install`, `bwv links` and `bwv serve`, after every
vault sync, (re)create the handler links; `bwv links` and `bwv serve` also
link every oidc command into the link directory. `bwv access` lists oidc commands with `(silent sign-in)` in
place of a variable and `oidc` as the field. After the commands, and only
when no command is given, it lists the `oidc-connector` entries in vault
order, each as written in place of a command, with `(Dex connector)` in place
of a variable and `oidc-connector` as the field.

### 3. The opener (bwv started as `xdg-open`, `x-www-browser` or `www-browser`)

Dispatched by argv0's base name, before the command shim.

1. Exactly one argument, an absolute http(s) URL that is a **sign-in URL**:
   its host is loopback (`localhost`, `127.0.0.0/8`, `::1`), or it has a
   `redirect_uri` query parameter that is an http(s) URL on a loopback host.
2. A sign-in is handed to the daemon's `Login(url, caller)` over D-Bus (5 s
   timeout, no retry) and the opener exits 0 at once: `pkg/browser` waits for
   the opener to exit. `caller` is the process chain from the opener's parent
   upward, read from `/proc/<pid>/stat` and `/proc/<pid>/comm`, rendered
   `tsh ← kubectl ← zsh ← yakuake`, stopping before pid 1 or the user's
   `systemd`, at most 8 entries. If the chain cannot be read,
   `BWV_OIDC_COMMAND` names the caller.
3. Anything else, or a daemon that is unreachable or refuses the sign-in,
   replaces bwv with the real opener of the same name, found on `PATH` with
   the handler directory removed and every copy of bwv skipped, with the same
   arguments. Its environment has the handler directory taken off `PATH` and
   `BWV_OIDC_COMMAND` removed, so nothing it starts comes back to bwv. A
   sign-in is never lost: at worst it is visible.

### 4. The daemon (`bwv serve`)

Two methods on `io.github.notapipeline.Bwv`:

- `OIDC() -> as`: the oidc command list. Fails with
  `io.github.notapipeline.Bwv.Error.Failed` while the vault is not synced.
- `Login(s url, s caller) -> ()`: fails at once with
  `io.github.notapipeline.Bwv.Error.Failed` if `url` is not a sign-in URL;
  otherwise returns at once and works on a goroutine:
  - Vault not synced: **fallback**, reason "vault locked", with the URL as
    given.
  - **Connector choice**: if a vault `oidc-connector` rule matches the URL's
    host and the URL has no `connector_id` query parameter, the daemon
    appends `connector_id=<connector>` to its query, leaving every other
    parameter as it was, so Dex skips its connector chooser. A URL that
    already carries `connector_id` is never touched. The result is still a
    sign-in URL, and everything below, follow and fallback alike, uses it. A
    journal line records the caller, the connector id and the URL's scheme,
    host and path.
  - No extension host on the bus: fallback, reason "browser extension not
    connected".
  - Otherwise the host's `Follow(url)` with a 25 s timeout.
    - ok: a **passive notification**, summary "Signed in silently", body the
      caller, urgency low, `transient` and `suppress-sound` hints, no actions,
      expiring after 5 s; and a journal line with the caller and the URL's
      scheme, host and path only, never the query.
    - not ok: fallback with the host's detail; timeout: fallback, "the browser
      extension did not answer in time"; any other failure: fallback with it.
- **Fallback**: a normal-urgency notification "Sign-in needs you" with the
  reason and the caller, and one action, "Open in browser". Nothing opens
  unless the user chooses it. On `ActionInvoked` the daemon calls
  `org.freedesktop.portal.OpenURI.OpenURI("", url, {})` on the session bus. It
  keeps the pending URL keyed by notification id. `NotificationClosed` with
  reason 2 (dismissed), 3 (closed by `CloseNotification`) or 4 (undefined)
  drops it. Reason 1 (expired) does not: Plasma keeps an expired notification
  in its history, where "Open in browser" still works. After 10 minutes the
  URL is dropped whatever happened, and the daemon closes the notification,
  which removes it from history. A journal line records each fallback, again without the
  query.

Notifications go through `org.freedesktop.Notifications`. Every one carries
the hint `desktop-entry` = `bwv`, naming the `bwv.desktop` that `bwv oidc
install` writes. Plasma keeps a notification in its history only when it can
resolve that hint to an installed desktop file: one it cannot falls into its
`@other` group, which is not kept in history, so "Open in browser" would
vanish with the popup. Nothing is run as a separate process.

### 5. The native messaging host (bwv started as `bwv-oidc-host`)

Started by the browser through the manifest's `path`, a link named
`bwv-oidc-host` to bwv. The browser passes the caller's origin as an argument;
the host logs it.

- It speaks native messaging on stdin and stdout: each message is a 32-bit
  native-endian length followed by UTF-8 JSON, at most 1 MiB either way.
  Nothing else is ever written to stdout: `os.Stdout` is pointed at stderr on
  start, and logs go to stderr.
- It claims `io.github.notapipeline.Bwv.OIDCHost` on the session bus with
  `AllowReplacement|ReplaceExisting` (the browser started last wins), and
  serves `/io/github/notapipeline/Bwv/OIDCHost`, interface
  `io.github.notapipeline.Bwv.OIDCHost`, method
  `Follow(s url) -> (b ok, s detail)`.
- `Follow` refuses a URL that is not a sign-in URL, sends
  `{"type":"follow","id":"<uuid>","url":"<url>"}` to the extension and waits
  for `{"type":"result","id":"<uuid>","ok":bool,"detail":"<string>"}`, for at
  most 30 s. Concurrent follows are matched by id.
- `{"type":"hello","version":"<ext version>"}` from the extension is logged to
  stderr; anything unexpected is logged and ignored.
- It exits when stdin closes (the browser is gone), failing any follow still
  waiting and releasing the bus name. A frame it cannot read ends it with an
  error.

### 6. `bwv oidc install`

Links bwv as `$XDG_DATA_HOME/bwv/bwv-oidc-host` and writes the manifest
`io.github.notapipeline.bwv.json`: `"type":"stdio"`, `path` the absolute path
of that link, and

- Chromium family: `allowed_origins: ["chrome-extension://dblojiiidgkdmkiocedegkaldlcldbfi/"]`;
- Firefox: `allowed_extensions: ["bwv-oidc@notapipeline"]`.

It goes into the NativeMessagingHosts directory of the default browser: the
first installed `x-scheme-handler/https` default in the `mimeapps.list` files,
read in the order of the XDG MIME Applications Associations specification
(desktop-specific lists first), mapped by desktop file id:

| Desktop file id                                   | Directory                                              |
|---------------------------------------------------|--------------------------------------------------------|
| `brave-browser.desktop` (`-beta`, `-nightly`)     | `$XDG_CONFIG_HOME/BraveSoftware/Brave-Browser…/NativeMessagingHosts` |
| `google-chrome.desktop` (`-beta`, `-unstable`)    | `$XDG_CONFIG_HOME/google-chrome…/NativeMessagingHosts` |
| `chromium-browser.desktop`, `chromium.desktop`    | `$XDG_CONFIG_HOME/chromium/NativeMessagingHosts`       |
| `microsoft-edge.desktop`                          | `$XDG_CONFIG_HOME/microsoft-edge/NativeMessagingHosts` |
| `vivaldi-stable.desktop`                          | `$XDG_CONFIG_HOME/vivaldi/NativeMessagingHosts`        |
| `firefox.desktop`, `org.mozilla.firefox.desktop`  | `~/.mozilla/native-messaging-hosts`                    |

`--dir` writes the manifest elsewhere; `--browser chromium|firefox` chooses
its form when the default browser is not in the table. An unknown browser
without `--dir` is an error naming `--dir`. Sandboxed browsers (Flatpak,
Snap) cannot start bwv and are not supported. A file in the link's place that
is not a link to bwv is never replaced.

It also (re)creates the handler links `xdg-open`, `x-www-browser` and
`www-browser` in `$XDG_DATA_HOME/bwv/oidc`, as `bwv links` and every sync of
`bwv serve` do, and reports
each as created or kept. A file there that is not a link to bwv is never
replaced: it is reported as skipped, and the command exits 1.

It writes `$XDG_DATA_HOME/applications/bwv.desktop` (default
`~/.local/share/applications/bwv.desktop`): `Type=Application`, `Name=bwv`, a
`Comment`, `Exec=` the absolute path of bwv (the one the host link points to,
quoted as the Desktop Entry Specification requires), `Icon=dialog-password`,
`NoDisplay=true`, `Terminal=false` and `X-Bwv-Generated=true`. `NoDisplay`
keeps it out of menus; the desktop still resolves it for notifications. The
marker key decides ownership: bwv writes the file when there is none, keeps it
when it is already what bwv would write, and rewrites it only when it carries
`X-Bwv-Generated=true`. Any other `bwv.desktop`, or one that is not a regular
file, is never replaced: it is reported as skipped, and the command exits 1.

It writes outside the repository and the vault: it is a user action, never run
implicitly.

### 7. The extension (`extension/`)

MV3, Chromium and Firefox from one source. The build writes one loadable
directory per browser, `extension/dist/chromium` and `extension/dist/firefox`,
each with a manifest holding only the keys that browser reads. Permissions:
`nativeMessaging`; `host_permissions: ["<all_urls>"]`. No `tabs`, no UI, no
content scripts.

- On start (`runtime.onStartup`, `runtime.onInstalled` and worker load) it
  connects to the native host `io.github.notapipeline.bwv` and sends `hello`;
  on disconnect it reconnects with capped exponential backoff (1 s to 60 s).
  An open native port keeps the MV3 service worker alive.
- On `follow` it runs **follow(url)** and posts the `result`.

**follow(url)**, with a hard deadline of 20 s and at most 4 requests:

1. `fetch(url, {credentials:"include", redirect:"follow", cache:"no-store"})`.
2. If `response.url` is loopback and differs from the start URL: **ok** (the
   identity provider redirected straight to the callback; the fetch delivered
   it).
3. Else if the body has a `<meta http-equiv="refresh">` whose target is
   loopback: fetch it; a status below 400 is **ok**. A meta refresh to a
   non-loopback target is followed only if it is same-origin with the current
   page; anything else is not ok.
4. Else **not ok**, detail the final URL's origin and path (for example
   `https://github.com/login`), so the notification says what needs the user.

It never opens a tab or window, and never logs a query string. The Chromium
ID is fixed by the public `key` in the Chromium manifest:
`dblojiiidgkdmkiocedegkaldlcldbfi`. The Firefox id is `bwv-oidc@notapipeline`.

## Security model

Processes running as the same user can already read `~/.tsh`, kubeconfig
tokens and browser cookies; nothing here defends against them and nothing
claims to. What this adds and keeps:

- Only the extension can talk to the host (the manifest's `allowed_origins` or
  `allowed_extensions`).
- Only commands on the vault's oidc list get the handler; `bwv access` audits
  the list; locking the vault turns the silent path off.
- Only sign-in URLs (loopback, or with a loopback `redirect_uri`) are handed
  on: the opener, the daemon and the host each check, so the extension is
  never asked to fetch anything else with the user's cookies.
- The extension never clicks anything: sign-in, two-factor, consent and new
  applications are not ok, so a notification asks the user, who decides.
- Every silent sign-in is announced (a passive notification) and journalled
  with its process chain.
- Query strings (codes, state) are never logged.

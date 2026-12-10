# `bwv` Bitwarden vault daemon

`bwv` is a small helper application that keeps your Bitwarden vault unlocked in
memory and serves its secrets to your own session over D-Bus.

> Note.
> Much of the bitwarden API and cryptography functionality is drawn from the
> `bitw` application (https://github.com/mvdan/bitw) however there is no
> association between the two applications and any issues found with this repo
> should be reported here.
>
> Due to the integrations with KWallet, Libsecret and SystemD, this application
> only works on the Linux platform today.
>
> If someone knows how to integrate similar functionality on other platforms,
> I would welcome pull requests.

---
**Disclaimer**

I am not a cryptographer, nor do I make any such claim to being one; neither am
I affiliated with Bitwarden in any way.

This code is a personal project to wrap the Bitwarden API and present secrets
for use inside my environment but I am not responsible for the cryptographic
functions used to encrypt secrets other than the wrappers you find in this
library and application. If you have questions or concerns regarding how
secrets are encrypted, please discuss these with with Bitwarden directly.

Whilst every effort is taken to ensure this application handles secrets in a
secure manner during its normal operation, including the use of guarded memory,
cryptographic shredding of passwords and hashes and ensuring decrypted secrets
are kept in memory for the minimal amount of time, certain functionality
provided as part of this application offers the opportinity for secrets to be
leaked and should thus be used with caution.

This is no different than any other wallet service: `bwv` serves on your
session bus, so only processes running as you can reach it, and its own
credentials should come from a wallet service tied to your session.

---

## Configuration
To configure `bwv` to access your Bitwarden account details, you may do this in
a number of ways:

- Environment
- kwallet
- libsecrets

In all instances, `BW_CLIENTID` and `BW_CLIENTSECRET` are optional but
recommended to prevent continuous prompting for 2fa

```
BW_CLIENTID
BW_CLIENTSECRET
BW_PASSWORD
BW_EMAIL
```

### Environment variables
Create the environment variables containing the credentials.

## kwallet
Store the above secrets in kwallet at `/Passwords/bwvault`

## libsecrets
Use the libsecrets manager of your choice and store the above secrets as
attributes at the same `/Passwords/bwvault`.

## Building
Clone this repo then run `go build .`

## Developing
This repo uses [pre-commit](https://pre-commit.com) to run the lint gate
(`golangci-lint`), tests and `modernize`. After cloning, enable the hooks once:

```
pre-commit install                       # commit-stage: golangci-lint + go test
pre-commit install --hook-type pre-push  # push-stage: modernize
```

The Go hooks call your system `golangci-lint` (v2) and `go` toolchains. Run the
full suite by hand at any time with `pre-commit run --all-files`.

## Commands:

- `serve` Run bwv server in foreground.
- `service`
  - `install` Install the userspace systemd service
  - `start` Start the userspace systemd service
  - `stop` stop the userspace systemd service
  - `status` Get the status of the service (usually one of "running" or "dead")
  - `remove` Stop the userspace systemd service and remove it entirely.
- `run [--] command[@label] [args...]` Run a command with the variables the
  vault gives it (see [Commands](#commands-1)).
- `links [--dir DIR]` Link every command the vault names to bwv; `serve`
  does this after every sync.
- `access [command[@label]]` List which commands get which variables, and
  which sign in silently, without values.
- `oidc install [--dir DIR] [--browser chromium|firefox]` Install the native
  messaging host for the bwv browser extension (see
  [Silent sign-in](#silent-sign-in)).
- `path/to/secret[?[field|property]=value` Get the secret at a given path,
  optionally followed by specific properties to read

## Usage

Run the server

```plaintext
$ bwv serve
2022/04/03 07:20:33 Login complete
2022/04/03 07:20:36 Master password configured
2022/04/03 07:20:36 Sync complete
```

Retrieve a credential

```plaintext
$ bwv example/test
[
  {
    "fields": {
      "unseal-1": "abcdef",
      "unseal-2": "123456"
    },
    "folder_id": "804e76c5-c7fe-4a4b-94ef-ae6700d79146",
    "id": "2d29507c-72ef-493b-a09f-ae6700d83380",
    "name": "test",
    "password": "GGAPP$KoQ499hDCBHqvCxURzzS$3bp*A",
    "revision_date": "2022-03-29T13:07:09.8566667Z",
    "type": 1,
    "username": "invalid@example.com"
  }
]
```

### Wildcards

The following wildcard patterns are currently supported

- `*`, `./*` both of these return all credentials which do not have a folder
- `*/*` return all credentials in all folders
- `*/name` return all credentials with name `name` in any folder

A future version may include more advanced search patterns.

### Filtering

When only a single credential is being returned, this can be filtered to only
return certain properties and/or fields by adding query options onto the end of
the path.

> Note:
> Do not use filters with wildcards as this may give unexpected results.

> Note:
> If none of the requested properties or fields exist on the matched item, the
> whole item is returned instead - attachments included. This is deliberate: a
> request that matches nothing gives you everything rather than an empty object.

If only a single property or field is being returned, this will always be
identified as `value` in the resulting json object.

```
$ bwv example/test?property=password
{
  "value": "GGAPP$KoQ499hDCBHqvCxURzzS$3bp*A"
}
```

Multiple properties/fields can be requested with the following examples being
equivelant.

#### Using flags

```
$ bwv example/test -p password -p username -f unseal-1 -f unseal-2
{
  "password": "GGAPP$KoQ499hDCBHqvCxURzzS$3bp*A",
  "unseal-1": "abcdef",
  "unseal-2": "123456",
  "username": "invalid@example.com"
}
```

#### Using url parameters

```
$ bwv 'example/test?properties=username,password&fields=unseal-1,unseal-2'
{
  "password": "GGAPP$KoQ499hDCBHqvCxURzzS$3bp*A",
  "unseal-1": "abcdef",
  "unseal-2": "123456",
  "username": "invalid@example.com"
}
```

### Identities

Identity items are returned with their populated attributes under `identity`,
and every attribute is addressable as a property.

```
$ bwv Me
[
  {
    "id": "33333333-3333-3333-3333-333333333333",
    "identity": {
      "country": "Spain",
      "email": "me@example.com",
      "firstname": "Martin",
      "lastname": "Proffitt",
      "passportnumber": "123456789",
      "postalcode": "39687",
      "title": "Mr",
      "username": "notapipeline"
    },
    "name": "Me",
    "revision_date": "2025-08-30T09:11:04.1234567Z",
    "type": 3
  }
]

$ bwv 'Me?properties=firstname,lastname'
{
  "firstname": "Martin",
  "lastname": "Proffitt"
}
```

The attribute names are the lowercased Bitwarden identity fields:

`title`, `firstname`, `middlename`, `lastname`, `username`, `company`, `ssn`,
`passportnumber`, `licensenumber`, `email`, `phone`, `address1`, `address2`,
`address3`, `city`, `state`, `postalcode`, `country`.

`username` resolves to the identity's username when the item has no login, so
`?properties=username` works the same way for both types.

### Notes

Any item type can carry a note. It is returned as `notes`, and `-n`/`--notes`
is shorthand for asking for that property.

```
$ bwv example/test -n
{
  "value": "unseal keys are in the safe"
}
```

`--secure-notes` restricts matches to Secure Note items, which is what you want
with a wildcard:

```
$ bwv 'choclab/*' --secure-notes
```

### Session environment

`bwv serve --publish-env` publishes vault values into the systemd user
manager's environment, so every user unit, and any shell importing it, starts
with them without asking the vault. Map them with a field `export` on the item:
a comma separated list of `VARIABLE:source` pairs, where a source is a property
(`password`, `username`, ...) or a custom field. One source may feed several
variables.

```
GITHUB_TOKEN:full-access-token,GH_TOKEN:full-access-token
```

`BWV_GENERATION` and `BWV_EXPORTS` (the exported variable names, comma
separated) are published alongside them; neither name can be exported from the
vault. Whenever a sync changes a
published value, bwv publishes again, bumps its `Generation` property, emits
`SecretsRotated` and try-restarts `--secrets-target` (default
`bwv-secrets.target`), so units declaring `PartOf=bwv-secrets.target` restart
with the new values. A process that inherited the environment can compare its
`$BWV_GENERATION` with the live property to tell whether its tokens are
current:

```
$ dbus-send --session --print-reply --dest=io.github.notapipeline.Bwv \
    /io/github/notapipeline/Bwv org.freedesktop.DBus.Properties.Get \
    string:io.github.notapipeline.Bwv string:Generation
```

When they differ, `$BWV_EXPORTS` from the user manager names exactly the
variables to import from it, so a new export reaches shells without listing
it anywhere but the vault.

An item with a `command` field (see below) is left out of the published
environment: its values go only to the commands it names.

### Commands

A field `command` on an item gives its values to the commands it names, and to
nothing else. It is a comma separated list of entries:

- `glab` gives `glab` every variable of the item's `export` field.
- `glab=GITLAB_TOKEN=30d` gives `glab` the custom field (or property) `30d` as
  `GITLAB_TOKEN`, overriding the `export` field's `GITLAB_TOKEN` for `glab`
  alone. Without a bare `glab` entry, `glab` gets only the variables its
  explicit entries name.
- `glab@work` is a command of its own, for a second account: run as
  `glab@work`, bwv runs `glab` with the variables of the items naming
  `glab@work`, and never those of items naming plain `glab`. The label is
  free text.

```
export:  GITLAB_TOKEN:token,GITLAB_HOST:host
command: glab,glab=GITLAB_TOKEN=30d,renovate=RENOVATE_TOKEN=30d
```

A command name is a file name a link can have: no `/`, no leading `.` or `-`,
and at most one `@label`. bwv reserves its own name and the names it answers
to itself - `xdg-open`, `x-www-browser` and `www-browser` (the sign-in
handler) and `bwv-oidc-host` (the native messaging host) - with or without an
`@label`: bwv started as one of them never runs a command, so `bwv access`
reports an entry naming one as reserved by bwv, on the item that holds it.

A command gets the variables of every item that names it, so one tool can draw
on several items. If any of them cannot be served - a field that is missing,
an entry that does not parse, or two items giving the same variable different
values - the command is not run at all, and bwv says which item and variable
is at fault. Values are never printed.

An item with a `command` field is left out of `--publish-env`, and its
`environment` file is removed instead of written, so adding the field is the
whole move from the session environment to the commands that use it.

`bwv serve` keeps a link to bwv for every command the vault's `command` and
`oidc` fields name in `$XDG_DATA_HOME/bwv/bin` (`~/.local/share/bwv/bin`),
and removes links whose command no longer appears. It does this after every
vault sync (at start, every five minutes and on each hourly
re-authentication) and on `SIGHUP`, so adding a `command` field is all it takes
for the command's link to appear. Only changes are logged, one line each sync;
a failure is logged and never stops the server or fails the sync. A sync that
names no command, or a vault that is not synced, changes nothing in the
directory.

The directory is bwv's alone: anything in it that is not a link to bwv for a
command the vault names, whether a file, a link to something else or a
directory, is removed, and the removal is logged. bwv refuses to clear it if
it is itself a link, is not a directory, or does not resolve to a `bwv/bin`
directory, so a mistaken `XDG_DATA_HOME` cannot empty some other `bin`.

`bwv links` does the same by hand and prints what it did. With `--dir DIR` it
keeps the links in another directory, which may be shared: there it never
touches a file that is not a link to bwv, and reports the command as skipped.

Put the directory first on `PATH` for the whole session, so services and
non-interactive shells find the links too:

```
# ~/.config/environment.d/10-bwv.conf
PATH=${XDG_DATA_HOME:-${HOME}/.local/share}/bwv/bin:${PATH}
```

Started through a link, bwv asks the server for the command's variables, finds
the real command on `PATH` by skipping every copy of bwv itself, and replaces
itself with it. `PATH` is left as it is, so whatever the command starts still
goes through the links; a command on the vault's `oidc` list also gets the
sign-in handler first on it (see [Silent sign-in](#silent-sign-in)).
`bwv run -- glab@work mr list` does the same without a link.

`bwv access` lists every command with the variables it gets and the item and
field each comes from; `bwv access glab@work` lists one command. Grants that
cannot be served say why. Use it to check a mapping before running the tool,
and to review which tools hold which credentials.

```
$ bwv access glab@work
+-----------+--------------+------+-------+---------+
| COMMAND   | VARIABLE     | ITEM | FIELD | PROBLEM |
+-----------+--------------+------+-------+---------+
| glab@work | GITLAB_TOKEN | work | token |         |
+-----------+--------------+------+-------+---------+
```

### Silent sign-in

Tools such as `tsh` sign in by opening the browser on a page that ends on a
loopback redirect, which means a window, a tab and stolen focus every time a
session expires. bwv can complete those sign-ins invisibly, in your own
browser profile, through the bwv browser extension. The full design is in
[docs/oidc.md](docs/oidc.md).

A field `oidc` on any item lists, comma separated, the commands to do this
for: `tsh,kubelogin`. The lists of every item are unioned. Name the command
without an `@label`; `tsh` covers `tsh@work` too. A command on the list runs
through bwv even when no item gives it variables, so it is linked too.

```
oidc: tsh,kubelogin
```

Run through a link or `bwv run`, such a command finds
`$XDG_DATA_HOME/bwv/oidc` first on `PATH`, where `bwv oidc install`,
`bwv links` and every sync of `bwv serve` keep links to bwv named
`xdg-open`, `x-www-browser` and `www-browser`, and gets
`BWV_OIDC_COMMAND` naming it. When it opens a sign-in URL - one on a loopback
host, or with a loopback `redirect_uri` - bwv hands it to `bwv serve` and
returns at once. Anything else, or a server that cannot take it, goes to the
real opener, so a sign-in is never lost.

`bwv serve` has the extension follow the sign-in with your browser's cookies,
and announces it with a quiet notification, "Signed in silently", naming the
process chain that asked (`tsh ← zsh ← yakuake`). When it cannot - the vault
is locked, the extension is not connected, or the identity provider wants you
to sign in, approve or confirm something - a notification says why, with an
"Open in browser" action. Nothing opens unless you choose it. The action
still works from the notification history once the popup has gone, for 10
minutes; dismissing the notification withdraws it.

Install the extension, then the native messaging host it talks to:

```
bwv oidc install
```

This links bwv as `$XDG_DATA_HOME/bwv/bwv-oidc-host` and writes the host
manifest, which only the bwv extension may use, into the
`NativeMessagingHosts` directory of your default browser (the `https` handler
in your `mimeapps.list`). It also (re)creates the sign-in handler links in
`$XDG_DATA_HOME/bwv/oidc`, never replacing a file there that is not a link to
bwv. Until they exist, an oidc command runs as it would without bwv, with a
warning naming `bwv oidc install`. Last, it writes
`$XDG_DATA_HOME/applications/bwv.desktop`, hidden from menus, which every bwv
notification names, so desktops such as Plasma keep "Sign-in needs you" in
their history after the popup goes. bwv rewrites that file only when it
carries `X-Bwv-Generated=true`, the mark of one bwv wrote; any other is left
alone, and reported. Brave, Chrome, Chromium, Edge, Vivaldi and Firefox
are known; for anything else, give `--dir` and `--browser chromium|firefox`.
It writes into your browser's configuration, so it is only ever run by you.

A Dex identity provider with several connectors shows a page asking which
one to sign in with, which the extension cannot get past, so every such
sign-in would need you. A field `oidc-connector` on any item chooses the
connector instead: a comma separated list of `pattern=connector` entries,
where `pattern` matches the identity provider's host (without its port) as
`path.Match` does, case-insensitively, and `connector` is a Dex connector id
of letters, digits, `.`, `_` and `-`. The lists of every item are unioned in
vault order, and the first matching pattern wins. bwv adds
`connector_id=<connector>` to a sign-in URL on a matching host that does not
already carry one, so Dex skips its chooser. The journal names the connector
chosen, never the query.

```
oidc-connector: dex.*=corp-github,auth.example.org=ldap
```

`bwv access` lists oidc commands with `(silent sign-in)` in place of a
variable, and reports entries that are not valid command names, or are
reserved by bwv, on the item that holds them. After the commands it lists the
`oidc-connector` entries in vault order, each with `(Dex connector)` in place
of a variable, and reports malformed entries, and a pattern given a different
connector than an earlier entry gave it, on the item that holds them. A
malformed entry, or one that conflicts, is never used.

Security: same-user processes can already read your tokens and cookies, and
nothing here defends against them. Only the extension can reach the host;
only commands on the vault's list get the handler, and locking the vault
turns it off; only sign-in URLs are ever passed on; the extension never
clicks anything; every silent sign-in is announced and journalled; query
strings, which carry codes and state, are never logged.

### systemd

`bwv service install` installs a `Type=notify` user unit. bwv reports itself
ready only once the vault is unlocked and synced, the environment published
and its bus name claimed, so `After=bwv.service` means it can answer. While the
credential store is still locked at login it waits, with `TimeoutStartSec=infinity`,
rather than failing the start. `systemctl --user reload bwv` re-runs
`--autoload`.

## D-Bus interface

bwv claims `io.github.notapipeline.Bwv` on the session bus and serves
`/io/github/notapipeline/Bwv` with the interface `io.github.notapipeline.Bwv`:

- `Get(s path, as properties, as fields, as attachments, b securenotes) -> s`
  returns the item(s) at `path` as JSON, `{"message": ...}`, shaped exactly as
  the `bwv` command prints them. Nothing found is the
  `io.github.notapipeline.Bwv.Error.NotFound` error.
- `Env(s command) -> a{ss}` returns the variables the vault's `command` fields
  give `command` (`glab`, `glab@work`). No item naming it is
  `io.github.notapipeline.Bwv.Error.NotFound`; any variable that cannot be
  served fails the whole call with `io.github.notapipeline.Bwv.Error.Failed`.
- `Access(s command) -> s` returns, as JSON, what the `command` fields grant
  `command`, or every command when it is empty, without values, followed by
  the `oidc` field entries naming it (`"oidc": true`, no variable). For every
  command, the `oidc-connector` field entries follow in vault order
  (`"rule": "pattern=connector"`, no command or variable).
- `OIDC() -> as` returns the commands the vault's `oidc` fields name; it fails
  with `io.github.notapipeline.Bwv.Error.Failed` while the vault is not synced.
- `Login(s url, s caller) -> ()` takes a sign-in URL a command opened, and the
  process chain that opened it, and returns at once; bwv chooses the Dex
  connector the vault's `oidc-connector` rules give the URL's host, then
  completes the sign-in through the browser extension, or asks the user. A URL that is not a
  sign-in is `io.github.notapipeline.Bwv.Error.Failed`.
- `Generation` (`t`, read only) changes whenever the published environment
  rotates.
- `SecretsRotated(t generation)` is emitted on each rotation.

```
$ busctl --user call io.github.notapipeline.Bwv /io/github/notapipeline/Bwv \
    io.github.notapipeline.Bwv Get sasasasb example/test 1 username 0 0 false
```

The browser extension's native messaging host, while a browser runs it, claims
`io.github.notapipeline.Bwv.OIDCHost` and serves
`/io/github/notapipeline/Bwv/OIDCHost` with the interface
`io.github.notapipeline.Bwv.OIDCHost`:

- `Follow(s url) -> (b ok, s detail)` has the extension follow a sign-in URL
  in the browser profile. `ok` is whether it signed in; otherwise `detail`
  says what needs the user, such as `https://github.com/login`.

## Using bwv from another application

`github.com/notapipeline/bwv/v2/pkg/bwv` is a client for bwv on the session bus.

```go
import "github.com/notapipeline/bwv/v2/pkg/bwv"

c, err := bwv.NewClient(bwv.Options{})
if err != nil {
    return err
}
defer c.Close()

// whole items, decrypted
items, err := c.Get(ctx, "choclab/customers/acmecorp")
company := items[0].Identity["company"]

// or only the values you want
values, err := c.GetProperties(ctx, "example/test", "username", "password")
fields, err := c.GetFields(ctx, "example/test", "unseal-1", "unseal-2")
files, err := c.GetAttachments(ctx, "example/test", "id_rsa")

// the environment the command fields give a command, and the grants behind it
env, err := c.Env(ctx, "glab@work")
grants, err := c.Access(ctx, "glab@work")

// the commands that sign in silently, and handing bwv a sign-in to complete
commands, err := c.OIDC(ctx)
err = c.Login(ctx, url, "tsh ← zsh")
```

The zero `Options` opens a private session bus connection; pass `Conn` to use
one of your own, and `Destination` to point the client at a test double.
Constructing a client never needs bwv to be up. Set `Retry` if you want it to
ride out a server that is still starting; by default a request is attempted
once.

`GetProperties`, `GetFields` and `GetAttachments` return `ErrNoSelection` rather
than the whole item when none of the requested names exist on it, and
`ErrMultipleItems` when the path matched more than one item - use `Get` for
wildcards - and `ErrNotFound` when nothing matched. `Raw` is available for the server's own response shapes, which is
what the `bwv` command itself renders.

## Silent sign-in browser extension

`extension/` holds the browser extension that completes OIDC sign-ins for the
commands in the vault's `oidc` list without opening a window. See
[extension/README.md](extension/README.md) for building it and loading it into
Brave or Firefox. `npm run build` in `extension/` writes one directory per
browser: load `extension/dist/chromium` unpacked in Brave or another Chromium
browser, and `extension/dist/firefox` as a temporary add-on in Firefox.

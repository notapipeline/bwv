# bwv OIDC extension

Completes OIDC sign-ins started by commands that bwv runs (`tsh`, `opsctl`,
`kubectl-gs`, …) inside your everyday browser profile, with no window, tab or
page load. bwv catches the command's attempt to open a browser, hands the login
URL to this extension over native messaging, and the extension follows it with
`fetch()` using the profile's cookies. When the identity provider needs you
(sign-in, 2FA, consent), the extension reports where it stopped and bwv shows a
notification instead.

## What it does

- Connects to the native messaging host `io.github.notapipeline.bwv` when the
  browser starts, when it is installed and whenever its background script
  loads. It says hello with its version. If the host goes away it reconnects
  after 1 s, doubling each time up to 60 s; a connection that lasted 60 s
  resets the delay.
- For each `follow` request it fetches the URL with the profile's cookies,
  following redirects. It succeeds when the redirects end on a loopback
  callback (`localhost`, `127.0.0.0/8`, `[::1]`), or when the page it lands on
  has a `<meta http-equiv="refresh">` to a loopback callback that then answers
  with a status below 400. A meta refresh to another page of the same origin
  is followed; one to anywhere else is refused.
- A follow has 20 s and at most 4 requests. Anything else is a failure whose
  detail is the origin and path where it stopped, such as
  `https://github.com/login`. Query strings, which carry codes and state, are
  never logged or reported.
- Every message from the host is validated before use. An invalid follow
  request is answered as a failure so the host does not wait it out.

It asks for `nativeMessaging` and access to all sites (to send your cookies to
whichever identity provider a login uses). It has no tabs permission, no
content scripts and no user interface.

## Building

Needs Node.js 22.18 or later.

```
cd extension
npm ci
npm run build
```

`npm run build` writes one loadable extension per browser family:
`extension/dist/chromium/` and `extension/dist/firefox/`. Each holds the same
compiled modules and a `manifest.json` with only the keys that browser reads,
so neither warns about keys meant for the other. `scripts/build.ts` builds
each manifest from the shared fields in `manifest/base.json` and the browser's
own in `manifest/chromium.json` or `manifest/firefox.json`; a key it does not
expect, a browser file that redefines a shared field, or a missing key fails
the build. `dist/` is not committed; it is built output, like `bwv` itself.
Rebuild and reload the extension after changing the source.

`npm run check` runs everything the gate runs: build, type check, tests, ESLint
and Prettier.

## Loading it unpacked

Install the native messaging host first, with `bwv oidc install`, so the
extension has something to connect to.

### Brave (and other Chromium browsers)

1. Open `brave://extensions` and switch on **Developer mode**.
2. **Load unpacked** and choose `extension/dist/chromium`.
3. The extension's ID is `dblojiiidgkdmkiocedegkaldlcldbfi`. It comes from the
   public `key` in `manifest/chromium.json`, so it is the same on every machine
   and from any path, and it is the ID the host's manifest allows.

The manifest asks for Chromium 121 or later.

### Firefox

1. Open `about:debugging#/runtime/this-firefox`.
2. **Load Temporary Add-on…** and choose `extension/dist/firefox/manifest.json`.

The add-on's ID is `bwv-oidc@notapipeline`, which the host's manifest allows.
A temporary add-on is removed when Firefox restarts. Keeping it needs a signed
build, which is not provided yet.

Firefox 128 or later is required. Firefox 127 is the first to grant a
Manifest V3 extension its host permissions at install rather than leaving them
for you to switch on, and 128 is the extended-support release that includes
it. Module background scripts need only 112.

## Layout

- `manifest/base.json`: the manifest fields both browser families share.
- `manifest/chromium.json` and `manifest/firefox.json`: each family's own keys.
- `scripts/manifest.ts`: which key each browser gets, and the checks that fail
  the build.
- `scripts/build.ts`: lays out `dist/chromium/` and `dist/firefox/`.
- `src/background.ts`: the entry point, wiring the browser to the rest.
- `src/connection.ts`: the native messaging port, hello and reconnects.
- `src/backoff.ts`: the reconnect delays.
- `src/dispatch.ts`: answering the host's messages.
- `src/native.ts`: the runtime and port interfaces the connection uses.
- `src/protocol.ts`: message shapes and validation.
- `src/follow.ts`: following a login URL to its loopback callback.
- `src/session.ts`: the requests of one follow, counted.
- `src/deadline.ts`: the 20 s limit on a follow.
- `src/meta-refresh.ts` and `src/html-attributes.ts`: finding a meta refresh
  target without a DOM parser, which service workers do not have.
- `src/urls.ts`: the loopback test and the loggable form of a URL.
- `src/chrome.d.ts`: types for the few browser APIs used, instead of a
  dependency on `@types/chrome`.
- `test/`: tests for Node's built-in runner, against the compiled output.

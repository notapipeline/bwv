// The URL parser canonicalises every IPv4 spelling (127.1, 0x7f.0.0.1, …) to
// dotted-quad form, so a dotted-quad test on hostname covers them all.
const IPV4_LOOPBACK = /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/u;
const LOOPBACK_NAMES: ReadonlySet<string> = new Set(["localhost", "[::1]"]);

/** isLoopback reports whether url names this machine: localhost, 127.0.0.0/8 or [::1]. */
export function isLoopback(url: URL): boolean {
  return LOOPBACK_NAMES.has(url.hostname) || IPV4_LOOPBACK.test(url.hostname);
}

/**
 * originAndPath is the only form of a URL that may be logged or reported: the
 * query and fragment can carry authorisation codes and state.
 */
export function originAndPath(url: URL): string {
  return `${url.origin}${url.pathname}`;
}

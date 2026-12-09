import type { Clock } from "./clock.js";
import { withDeadline } from "./deadline.js";
import { metaRefreshTarget } from "./meta-refresh.js";
import { type Fetcher, MAX_REQUESTS, type Page, Session } from "./session.js";
import { isLoopback, originAndPath } from "./urls.js";

/** The outcome of a follow, as sent to the host: detail never carries a query string. */
export interface FollowResult {
  readonly ok: boolean;
  readonly detail: string;
}

export const FOLLOW_DEADLINE_MS = 20_000;
const MS_PER_SECOND = 1_000;
const FIRST_ERROR_STATUS = 400;

const success = (url: URL): FollowResult => ({ ok: true, detail: originAndPath(url) });
const failure = (detail: string): FollowResult => ({ ok: false, detail });

/** guarded turns a failed request into a result naming only the URL's origin and path. */
async function guarded(url: URL, step: () => Promise<FollowResult>): Promise<FollowResult> {
  try {
    return await step();
  } catch {
    return failure(`request to ${originAndPath(url)} failed`);
  }
}

/** complete fetches the loopback callback, which hands the login to the waiting command. */
async function complete(callback: URL, session: Session): Promise<FollowResult> {
  const page = await session.load(callback);
  if (page.status < FIRST_ERROR_STATUS) {
    return success(page.url);
  }
  return failure(`${originAndPath(callback)} answered HTTP ${String(page.status)}`);
}

/** refreshTarget is where page's meta refresh may lead: loopback or the same origin, else nowhere. */
function refreshTarget(page: Page): URL | undefined {
  const target = metaRefreshTarget(page.body, page.url);
  if (target === undefined || isLoopback(target) || target.origin === page.url.origin) {
    return target;
  }
  return undefined;
}

/** settle decides what page means: done, one more hop, or a page that needs the user. */
async function settle(page: Page, start: URL, session: Session): Promise<FollowResult> {
  if (isLoopback(page.url) && page.url.href !== start.href) {
    return success(page.url);
  }
  const target = refreshTarget(page);
  if (target === undefined) {
    return failure(originAndPath(page.url));
  }
  if (!session.hasRequestsLeft) {
    return failure(`request limit (${String(MAX_REQUESTS)}) reached at ${originAndPath(page.url)}`);
  }
  if (isLoopback(target)) {
    return await guarded(target, async () => await complete(target, session));
  }
  return await guarded(
    target,
    async () => await settle(await session.load(target), start, session),
  );
}

/**
 * follow completes an OIDC login the way a browser tab would, without one:
 * it fetches start with the profile's cookies, then accepts a loopback
 * callback reached by redirect or by a meta refresh (contract component 6).
 * It never rejects: every failure is a not-ok result.
 */
export async function follow(start: URL, fetcher: Fetcher, clock: Clock): Promise<FollowResult> {
  const walk = async (signal: AbortSignal): Promise<FollowResult> => {
    const session = new Session(fetcher, signal);
    return await guarded(
      start,
      async () => await settle(await session.load(start), start, session),
    );
  };
  const expired = (): FollowResult =>
    failure(`timed out after ${String(FOLLOW_DEADLINE_MS / MS_PER_SECOND)} s`);
  return await withDeadline(clock, { ms: FOLLOW_DEADLINE_MS, expired }, walk);
}

import type { Clock } from "./clock.js";
import { metaRefreshTarget } from "./meta-refresh.js";
import { isLoopback, originAndPath } from "./urls.js";

/** The part of a fetch Response follow reads. */
export interface FetchResponse {
  readonly url: string;
  readonly status: number;
  readonly text: () => Promise<string>;
}

export type Fetcher = (url: string, init: RequestInit) => Promise<FetchResponse>;

/** The outcome of a follow, as sent to the host: detail never carries a query string. */
export interface FollowResult {
  readonly ok: boolean;
  readonly detail: string;
}

export const FOLLOW_DEADLINE_MS = 20_000;
export const MAX_REQUESTS = 4;
const MS_PER_SECOND = 1_000;
const FIRST_ERROR_STATUS = 400;

interface Page {
  readonly url: URL;
  readonly status: number;
  readonly body: string;
}

const success = (url: URL): FollowResult => ({ ok: true, detail: originAndPath(url) });
const failure = (detail: string): FollowResult => ({ ok: false, detail });

/** Session counts and makes the requests of one follow, all under one abort signal. */
class Session {
  readonly #fetcher: Fetcher;
  readonly #signal: AbortSignal;
  #made = 0;

  public constructor(fetcher: Fetcher, signal: AbortSignal) {
    this.#fetcher = fetcher;
    this.#signal = signal;
  }

  public get hasRequestsLeft(): boolean {
    return this.#made < MAX_REQUESTS;
  }

  public async load(url: URL): Promise<Page> {
    this.#made += 1;
    const response = await this.#fetcher(url.href, {
      credentials: "include",
      redirect: "follow",
      cache: "no-store",
      signal: this.#signal,
    });
    const body = await response.text();
    return { url: new URL(response.url), status: response.status, body };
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

/** guarded turns a failed request into a result naming only the URL's origin and path. */
async function guarded(url: URL, step: () => Promise<FollowResult>): Promise<FollowResult> {
  try {
    return await step();
  } catch {
    return failure(`request to ${originAndPath(url)} failed`);
  }
}

/**
 * refreshTarget is where page's meta refresh may take follow: to a loopback
 * callback, or to another page of the same origin. Anywhere else is refused.
 */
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
  const controller = new AbortController();
  const session = new Session(fetcher, controller.signal);
  let cancel = (): void => undefined;
  const deadline = new Promise<FollowResult>((resolve) => {
    cancel = clock.schedule(() => {
      controller.abort();
      resolve(failure(`timed out after ${String(FOLLOW_DEADLINE_MS / MS_PER_SECOND)} s`));
    }, FOLLOW_DEADLINE_MS);
  });
  const walk = guarded(start, async () => await settle(await session.load(start), start, session));
  try {
    return await Promise.race([walk, deadline]);
  } finally {
    cancel();
  }
}

/** The part of a fetch Response a session reads. */
export interface FetchResponse {
  readonly url: string;
  readonly status: number;
  readonly text: () => Promise<string>;
}

export type Fetcher = (url: string, init: RequestInit) => Promise<FetchResponse>;

/** A page as loaded: url is where fetch's redirects ended. */
export interface Page {
  readonly url: URL;
  readonly status: number;
  readonly body: string;
}

export const MAX_REQUESTS = 4;

/**
 * Session makes and counts the requests of one follow, all with the profile's
 * cookies, following redirects, bypassing the cache, under one abort signal.
 */
export class Session {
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

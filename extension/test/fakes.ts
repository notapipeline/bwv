import type { Clock } from "../src/clock.js";
import type { Fetcher, FetchResponse } from "../src/follow.js";

interface Timer {
  readonly due: number;
  readonly delayMs: number;
  readonly callback: () => void;
  isDone: boolean;
}

/** ManualClock is a Clock whose time moves only when a test advances it. */
export class ManualClock implements Clock {
  readonly #timers: Timer[] = [];
  #now = 0;

  public readonly now = (): number => this.#now;

  public readonly schedule = (callback: () => void, delayMs: number): (() => void) => {
    const timer: Timer = { due: this.#now + delayMs, delayMs, callback, isDone: false };
    this.#timers.push(timer);
    return (): void => {
      timer.isDone = true;
    };
  };

  /** The delays of timers that have neither fired nor been cancelled. */
  public pending(): number[] {
    return this.#timers.filter((timer) => !timer.isDone).map((timer) => timer.delayMs);
  }

  public advance(ms: number): void {
    this.#now += ms;
    const due = this.#timers.filter((timer) => !timer.isDone && timer.due <= this.#now);
    for (const timer of due) {
      timer.isDone = true;
      timer.callback();
    }
  }
}

/** A page the fake web serves: url is where fetch's redirects end. */
export interface FakePage {
  readonly url?: string;
  readonly status?: number;
  readonly body?: string;
}

export interface Request {
  readonly url: string;
  readonly init: RequestInit;
}

const HTTP_OK = 200;

/** FakeWeb answers fetches from a fixed table; unknown URLs fail like a network error. */
export class FakeWeb {
  public readonly requests: Request[] = [];
  readonly #pages: ReadonlyMap<string, FakePage>;

  public constructor(pages: Readonly<Record<string, FakePage>>) {
    this.#pages = new Map(Object.entries(pages));
  }

  public readonly fetch: Fetcher = async (url, init) => {
    this.requests.push({ url, init });
    const page = this.#pages.get(url);
    if (page === undefined) {
      throw new TypeError("Failed to fetch");
    }
    const response: FetchResponse = {
      url: page.url ?? url,
      status: page.status ?? HTTP_OK,
      text: async () => await Promise.resolve(page.body ?? ""),
    };
    return await Promise.resolve(response);
  };
}

/** A fetch that never answers until its signal aborts, like a stalled IdP. */
export async function stalledFetch(init: RequestInit): Promise<FetchResponse> {
  const { promise, reject } = Promise.withResolvers<FetchResponse>();
  init.signal?.addEventListener("abort", () => {
    reject(new DOMException("aborted", "AbortError"));
  });
  return await promise;
}

/** A page whose meta refresh points at target, written as Teleport writes it. */
export function refreshTo(target: string): string {
  const escaped = target.replaceAll("&", "&amp;");
  return `<!DOCTYPE html><html><head><meta http-equiv="refresh" content="0;URL='${escaped}'" /></head></html>`;
}

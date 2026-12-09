import type { Clock } from "./clock.js";

/** A deadline: how long work may take, and what it settles with when it runs out. */
export interface Deadline<T> {
  readonly ms: number;
  readonly expired: () => T;
}

/**
 * withDeadline runs work under an abort signal and settles with expired()
 * once ms have passed, aborting the signal so work's requests stop too. work
 * must not reject.
 */
export async function withDeadline<T>(
  clock: Clock,
  { ms, expired }: Deadline<T>,
  work: (signal: AbortSignal) => Promise<T>,
): Promise<T> {
  const controller = new AbortController();
  const timedOut = Promise.withResolvers<T>();
  const cancel = clock.schedule(() => {
    controller.abort();
    timedOut.resolve(expired());
  }, ms);
  try {
    return await Promise.race([work(controller.signal), timedOut.promise]);
  } finally {
    cancel();
  }
}

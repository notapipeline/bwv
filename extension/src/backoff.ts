export const INITIAL_BACKOFF_MS = 1_000;
export const MAX_BACKOFF_MS = 60_000;
const BACKOFF_FACTOR = 2;

/**
 * Backoff hands out reconnect delays: 1 s, doubling to a 60 s cap, back to
 * 1 s once a connection has lasted as long as the cap.
 */
export class Backoff {
  #delay = INITIAL_BACKOFF_MS;

  /** next returns the delay before the next attempt, given how long the last connection lasted. */
  public next(connectedMs: number): number {
    if (connectedMs >= MAX_BACKOFF_MS) {
      this.#delay = INITIAL_BACKOFF_MS;
    }
    const delay = this.#delay;
    this.#delay = Math.min(delay * BACKOFF_FACTOR, MAX_BACKOFF_MS);
    return delay;
  }
}

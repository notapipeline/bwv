/** Clock is the time source follow and the host connection depend on, so tests can drive it. */
export interface Clock {
  readonly now: () => number;
  /** Runs callback after delayMs; the returned function cancels it. */
  readonly schedule: (callback: () => void, delayMs: number) => () => void;
}

export const systemClock: Clock = {
  now: () => Date.now(),
  schedule: (callback, delayMs) => {
    const handle = setTimeout(callback, delayMs);
    return (): void => {
      clearTimeout(handle);
    };
  },
};

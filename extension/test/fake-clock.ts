import type { Clock } from "../src/clock.js";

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

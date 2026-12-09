import { HostConnection } from "../src/connection.js";
import type { FollowResult } from "../src/follow.js";
import { ManualClock } from "./fake-clock.js";
import { FakeRuntime } from "./fake-native.js";

export interface Harness {
  readonly runtime: FakeRuntime;
  readonly clock: ManualClock;
  readonly logs: string[];
  readonly followed: string[];
  readonly connection: HostConnection;
}

export function harness(
  result: FollowResult = { ok: true, detail: "https://proxy.example/ok" },
): Harness {
  const runtime = new FakeRuntime();
  const clock = new ManualClock();
  const logs: string[] = [];
  const followed: string[] = [];
  const record = (message: string): void => {
    logs.push(message);
  };
  const connection = new HostConnection({
    runtime,
    clock,
    version: "0.1.0",
    follow: async (url: URL): Promise<FollowResult> => {
      followed.push(url.href);
      return await Promise.resolve(result);
    },
    log: { info: record, warn: record },
  });
  return { runtime, clock, logs, followed, connection };
}

/** settle lets every pending promise callback run. */
export async function settle(): Promise<void> {
  const { promise, resolve } = Promise.withResolvers<undefined>();
  setTimeout(resolve, 0);
  await promise;
}

export function last(values: readonly unknown[]): unknown {
  return values[values.length - 1];
}

const MS_PER_SECOND = 1_000;

/** dropAndWait drops the live port and waits out the reconnect delay, returned as "<n> s". */
export function dropAndWait({ runtime, clock }: Harness): string {
  runtime.latest().drop();
  const [delay = Number.NaN] = clock.pending();
  clock.advance(delay);
  return `${String(delay / MS_PER_SECOND)} s`;
}

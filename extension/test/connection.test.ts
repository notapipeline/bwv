import { deepEqual, equal } from "node:assert/strict";
import { test } from "node:test";

import {
  HOST_NAME,
  HostConnection,
  INITIAL_BACKOFF_MS,
  MAX_BACKOFF_MS,
  type NativePort,
  type NativeRuntime,
} from "../src/connection.js";
import type { FollowResult } from "../src/follow.js";
import { ManualClock } from "./fakes.js";

type Listener<T extends unknown[]> = (...args: T) => void;

class FakePort implements NativePort {
  public readonly posted: unknown[] = [];
  public error: { readonly message: string } | null = null;

  public readonly onMessage = {
    addListener: (callback: Listener<[unknown]>): void => {
      this.#onMessage.push(callback);
    },
  };

  public readonly onDisconnect = {
    addListener: (callback: Listener<[]>): void => {
      this.#onDisconnect.push(callback);
    },
  };

  readonly #onMessage: Listener<[unknown]>[] = [];
  readonly #onDisconnect: Listener<[]>[] = [];

  public postMessage(message: unknown): void {
    this.posted.push(message);
  }

  public receive(message: unknown): void {
    this.#onMessage.forEach((listener) => {
      listener(message);
    });
  }

  public drop(): void {
    this.#onDisconnect.forEach((listener) => {
      listener();
    });
  }
}

class FakeRuntime implements NativeRuntime {
  public readonly ports: FakePort[] = [];
  public readonly names: string[] = [];
  public lastError: { readonly message?: string } | undefined = undefined;
  public isRefusing = false;

  public connectNative(application: string): FakePort {
    this.names.push(application);
    if (this.isRefusing) {
      throw new Error("nativeMessaging permission missing");
    }
    const port = new FakePort();
    this.ports.push(port);
    return port;
  }

  public latest(): FakePort {
    const port = this.ports[this.ports.length - 1];
    if (port === undefined) {
      throw new Error("no port connected");
    }
    return port;
  }
}

interface Harness {
  readonly runtime: FakeRuntime;
  readonly clock: ManualClock;
  readonly logs: string[];
  readonly followed: string[];
  readonly connection: HostConnection;
}

function harness(result: FollowResult = { ok: true, detail: "https://proxy.example/ok" }): Harness {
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
async function settle(): Promise<void> {
  const { promise, resolve } = Promise.withResolvers<undefined>();
  setTimeout(resolve, 0);
  await promise;
}

function last(values: readonly unknown[]): unknown {
  return values[values.length - 1];
}

const MS_PER_SECOND = 1_000;

/** dropAndWait drops the live port and waits out the reconnect delay, returned as "<n> s". */
function dropAndWait({ runtime, clock }: Harness): string {
  runtime.latest().drop();
  const [delay = Number.NaN] = clock.pending();
  clock.advance(delay);
  return `${String(delay / MS_PER_SECOND)} s`;
}

test("start connects to the bwv host and says hello", () => {
  const { runtime, connection } = harness();
  connection.start();
  deepEqual(runtime.names, [HOST_NAME]);
  equal(HOST_NAME, "io.github.notapipeline.bwv");
  deepEqual(runtime.latest().posted, [{ type: "hello", version: "0.1.0" }]);
});

test("start is idempotent while connected", () => {
  const { runtime, connection } = harness();
  connection.start();
  connection.start();
  equal(runtime.ports.length, 1);
});

test("a follow request is followed and its result posted with the same id", async () => {
  const { runtime, followed, connection } = harness({
    ok: false,
    detail: "https://github.com/login",
  });
  connection.start();
  runtime.latest().receive({ type: "follow", id: "a", url: "http://127.0.0.1:1/x" });
  await settle();
  deepEqual(followed, ["http://127.0.0.1:1/x"]);
  deepEqual(last(runtime.latest().posted), {
    type: "result",
    id: "a",
    ok: false,
    detail: "https://github.com/login",
  });
});

test("an invalid follow request with an id is answered not ok", async () => {
  const { runtime, followed, connection } = harness();
  connection.start();
  runtime.latest().receive({ type: "follow", id: "b", url: "ftp://x/" });
  await settle();
  deepEqual(followed, []);
  deepEqual(last(runtime.latest().posted), {
    type: "result",
    id: "b",
    ok: false,
    detail: "invalid follow message: url is not an absolute http(s) URL",
  });
});

test("a message without a usable id is logged and not answered", async () => {
  const { runtime, logs, connection } = harness();
  connection.start();
  runtime.latest().receive("garbage");
  await settle();
  equal(runtime.latest().posted.length, 1);
  deepEqual(logs, ["ignored message from host: message is not an object"]);
});

test("a result for a host that has gone is logged, not thrown", async () => {
  const { runtime, logs, connection } = harness();
  connection.start();
  const port = runtime.latest();
  port.postMessage = (): void => {
    throw new Error("Attempting to use a disconnected port object");
  };
  port.receive({ type: "follow", id: "c", url: "http://127.0.0.1:1/x" });
  await settle();
  deepEqual(logs, ["could not post result c: Attempting to use a disconnected port object"]);
});

test("reconnects back off from 1 s doubling to a 60 s cap", () => {
  const connected = harness();
  connected.connection.start();
  const schedule = ["1 s", "2 s", "4 s", "8 s", "16 s", "32 s", "60 s", "60 s"];
  deepEqual(
    schedule.map(() => dropAndWait(connected)),
    schedule,
  );
  equal(connected.runtime.ports.length, schedule.length + 1);
  deepEqual(connected.runtime.latest().posted, [{ type: "hello", version: "0.1.0" }]);
});

test("a connection that lasted 60 s resets the backoff", () => {
  const connected = harness();
  connected.connection.start();
  deepEqual([dropAndWait(connected), dropAndWait(connected)], ["1 s", "2 s"]);
  connected.clock.advance(MAX_BACKOFF_MS);
  connected.runtime.latest().drop();
  deepEqual(connected.clock.pending(), [INITIAL_BACKOFF_MS]);
});

test("start while a reconnect is pending connects now and cancels the timer", () => {
  const { runtime, clock, connection } = harness();
  connection.start();
  runtime.latest().drop();
  connection.start();
  deepEqual(runtime.names, [HOST_NAME, HOST_NAME]);
  deepEqual(clock.pending(), []);
});

test("the disconnect reason is logged", () => {
  const { runtime, logs, connection } = harness();
  connection.start();
  runtime.lastError = { message: "Specified native messaging host not found." };
  runtime.latest().drop();
  deepEqual(logs, [
    "native host disconnected (Specified native messaging host not found.); reconnecting in 1 s",
  ]);
});

test("Firefox's port error is used when there is no lastError", () => {
  const { runtime, logs, connection } = harness();
  connection.start();
  runtime.latest().error = { message: "No such native application" };
  runtime.latest().drop();
  deepEqual(logs, ["native host disconnected (No such native application); reconnecting in 1 s"]);
});

test("a stale port's disconnect does not schedule a second reconnect", () => {
  const { runtime, clock, connection } = harness();
  connection.start();
  const first = runtime.latest();
  first.drop();
  connection.start();
  first.drop();
  deepEqual(clock.pending(), []);
});

test("connectNative throwing schedules a retry", () => {
  const { runtime, clock, logs, connection } = harness();
  runtime.isRefusing = true;
  connection.start();
  deepEqual(clock.pending(), [INITIAL_BACKOFF_MS]);
  deepEqual(logs, [
    "native host disconnected (nativeMessaging permission missing); reconnecting in 1 s",
  ]);
  runtime.isRefusing = false;
  clock.advance(INITIAL_BACKOFF_MS);
  equal(runtime.ports.length, 1);
});

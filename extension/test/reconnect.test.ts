import { deepEqual, equal } from "node:assert/strict";
import { test } from "node:test";

import { INITIAL_BACKOFF_MS, MAX_BACKOFF_MS } from "../src/backoff.js";
import { dropAndWait, harness } from "./connection-harness.js";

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

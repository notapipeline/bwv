import { deepEqual, equal } from "node:assert/strict";
import { test } from "node:test";

import { HOST_NAME } from "../src/connection.js";
import { harness } from "./connection-harness.js";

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

test("start while a reconnect is pending connects now and cancels the timer", () => {
  const { runtime, clock, connection } = harness();
  connection.start();
  runtime.latest().drop();
  connection.start();
  deepEqual(runtime.names, [HOST_NAME, HOST_NAME]);
  deepEqual(clock.pending(), []);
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

import { deepEqual, equal } from "node:assert/strict";
import { test } from "node:test";

import { harness, last, settle } from "./connection-harness.js";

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

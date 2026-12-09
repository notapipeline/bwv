import { deepEqual, equal, ok } from "node:assert/strict";
import { test } from "node:test";

import { helloMessage, parseHostMessage, resultMessage } from "../src/protocol.js";

const ID = "6f1c1d1e-2a3b-4c5d-8e9f-0a1b2c3d4e5f";

test("a follow message yields its id and URL", () => {
  const parsed = parseHostMessage({ type: "follow", id: ID, url: "http://127.0.0.1:1/x?y=z" });
  ok(parsed.kind === "follow");
  equal(parsed.id, ID);
  equal(parsed.url.href, "http://127.0.0.1:1/x?y=z");
});

const invalid: readonly (readonly [string, unknown, string | undefined, string])[] = [
  ["null", null, undefined, "message is not an object"],
  ["an array", [ID], undefined, "message is not an object"],
  ["a string", "follow", undefined, "message is not an object"],
  ["an unknown type", { type: "ping", id: ID }, undefined, "unknown message type"],
  ["a missing type", { id: ID, url: "https://a.example/" }, undefined, "unknown message type"],
  [
    "a missing id",
    { type: "follow", url: "https://a.example/" },
    undefined,
    "id is not a non-empty string",
  ],
  [
    "an empty id",
    { type: "follow", id: "", url: "https://a.example/" },
    undefined,
    "id is not a non-empty string",
  ],
  [
    "a numeric id",
    { type: "follow", id: 7, url: "https://a.example/" },
    undefined,
    "id is not a non-empty string",
  ],
  ["a missing url", { type: "follow", id: ID }, ID, "url is not an absolute http(s) URL"],
  [
    "a relative url",
    { type: "follow", id: ID, url: "/callback" },
    ID,
    "url is not an absolute http(s) URL",
  ],
  [
    "a non-http url",
    { type: "follow", id: ID, url: "file:///etc/passwd" },
    ID,
    "url is not an absolute http(s) URL",
  ],
  [
    "a non-string url",
    { type: "follow", id: ID, url: { href: "https://a.example/" } },
    ID,
    "url is not an absolute http(s) URL",
  ],
];

for (const [name, message, id, reason] of invalid) {
  test(`${name} is rejected`, () => {
    deepEqual(parseHostMessage(message), { kind: "invalid", id, reason });
  });
}

test("hello carries the extension version", () => {
  deepEqual(helloMessage("1.2.3"), { type: "hello", version: "1.2.3" });
});

test("result carries the id, outcome and detail", () => {
  deepEqual(resultMessage(ID, { ok: false, detail: "https://github.com/login" }), {
    type: "result",
    id: ID,
    ok: false,
    detail: "https://github.com/login",
  });
});

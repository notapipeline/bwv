import { deepEqual, equal } from "node:assert/strict";
import { test } from "node:test";

import { FakeWeb, refreshTo } from "./fake-web.js";
import { TELEPORT_CALLBACK, TSH_CALLBACK, TSH_START, run } from "./follow-fixtures.js";

test("a loopback callback answering an error status is not ok", async () => {
  const web = new FakeWeb({
    [TSH_START]: { url: TELEPORT_CALLBACK, body: refreshTo(TSH_CALLBACK) },
    [TSH_CALLBACK]: { status: 400 },
  });
  deepEqual(await run(web, TSH_START), {
    ok: false,
    detail: "http://127.0.0.1:4242/callback answered HTTP 400",
  });
});

test("a meta refresh to another origin is refused", async () => {
  const web = new FakeWeb({
    [TSH_START]: { url: TELEPORT_CALLBACK, body: refreshTo("https://elsewhere.example/x") },
  });
  deepEqual(await run(web, TSH_START), {
    ok: false,
    detail: "https://proxy.example/v1/webapi/github/callback",
  });
  equal(web.requests.length, 1);
});

test("GitHub's login page is not ok and names it without the query", async () => {
  const web = new FakeWeb({
    [TSH_START]: {
      url: "https://github.com/login?client_id=SECRET&return_to=%2Flogin%2Foauth",
      body: "<html><body><form action='/session'></form></body></html>",
    },
  });
  const result = await run(web, TSH_START);
  deepEqual(result, { ok: false, detail: "https://github.com/login" });
});

test("a loopback start that is not redirected anywhere is not ok", async () => {
  const web = new FakeWeb({ [TSH_START]: { body: "<html></html>" } });
  deepEqual(await run(web, TSH_START), {
    ok: false,
    detail: "http://127.0.0.1:4242/0b5e3f4c-0000-4000-8000-000000000000",
  });
});

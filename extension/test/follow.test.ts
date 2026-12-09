import { deepEqual, equal } from "node:assert/strict";
import { test } from "node:test";

import { FakeWeb, refreshTo } from "./fake-web.js";
import {
  LOGIN_SUCCESS,
  TELEPORT_CALLBACK,
  TSH_CALLBACK,
  TSH_START,
  run,
} from "./follow-fixtures.js";

test("an IdP that redirects straight to the loopback callback is ok", async () => {
  const start = "https://dex.example/auth?redirect_uri=http%3A%2F%2F127.0.0.1%3A8000%2Fcb";
  const web = new FakeWeb({ [start]: { url: "http://127.0.0.1:8000/cb?code=SECRET&state=s" } });
  deepEqual(await run(web, start), { ok: true, detail: "http://127.0.0.1:8000/cb" });
  equal(web.requests.length, 1);
});

test("tsh's meta refresh to the loopback callback is followed and ok", async () => {
  const web = new FakeWeb({
    [TSH_START]: { url: TELEPORT_CALLBACK, body: refreshTo(TSH_CALLBACK) },
    [TSH_CALLBACK]: { url: LOGIN_SUCCESS },
  });
  deepEqual(await run(web, TSH_START), { ok: true, detail: LOGIN_SUCCESS });
  deepEqual(
    web.requests.map((request) => request.url),
    [TSH_START, TSH_CALLBACK],
  );
});

test("a same-origin meta refresh is followed", async () => {
  const start = "https://idp.example/a";
  const web = new FakeWeb({
    [start]: { body: refreshTo("/b") },
    "https://idp.example/b": { body: refreshTo(TSH_CALLBACK) },
    [TSH_CALLBACK]: { url: LOGIN_SUCCESS },
  });
  deepEqual(await run(web, start), { ok: true, detail: LOGIN_SUCCESS });
  deepEqual(
    web.requests.map((request) => request.url),
    [start, "https://idp.example/b", TSH_CALLBACK],
  );
});

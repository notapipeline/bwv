import { deepEqual, doesNotMatch, equal, ok } from "node:assert/strict";
import { test } from "node:test";

import { FOLLOW_DEADLINE_MS, follow } from "../src/follow.js";
import type { FetchResponse } from "../src/session.js";
import { ManualClock } from "./fake-clock.js";
import { FakeWeb, refreshTo, stalledFetch } from "./fake-web.js";
import {
  LOGIN_SUCCESS,
  TELEPORT_CALLBACK,
  TSH_CALLBACK,
  TSH_START,
  run,
} from "./follow-fixtures.js";

test("every request carries the profile's cookies, follows redirects and skips the cache", async () => {
  const web = new FakeWeb({ [TSH_START]: { url: "http://127.0.0.1:4242/cb" } });
  await run(web, TSH_START);
  const init = web.requests[0]?.init;
  ok(init !== undefined);
  equal(init.credentials, "include");
  equal(init.redirect, "follow");
  equal(init.cache, "no-store");
  ok(init.signal instanceof AbortSignal);
});

test("the whole follow is abandoned after 20 s", async () => {
  const clock = new ManualClock();
  let signal: AbortSignal | null | undefined;
  const requested: string[] = [];
  const stalled = async (url: string, init: RequestInit): Promise<FetchResponse> => {
    requested.push(url);
    signal = init.signal;
    return await stalledFetch(init);
  };
  const pending = follow(new URL(TSH_START), stalled, clock);
  deepEqual(clock.pending(), [FOLLOW_DEADLINE_MS]);
  clock.advance(FOLLOW_DEADLINE_MS);
  deepEqual(await pending, { ok: false, detail: "timed out after 20 s" });
  equal(signal?.aborted, true);
  deepEqual(requested, [TSH_START]);
});

test("the deadline timer is cancelled once the follow settles", async () => {
  const clock = new ManualClock();
  const web = new FakeWeb({ [TSH_START]: { url: "http://127.0.0.1:4242/cb" } });
  await follow(new URL(TSH_START), web.fetch, clock);
  deepEqual(clock.pending(), []);
});

test("at most four requests are made", async () => {
  const start = "https://idp.example/1";
  const web = new FakeWeb({
    [start]: { body: refreshTo("/2") },
    "https://idp.example/2": { body: refreshTo("/3") },
    "https://idp.example/3": { body: refreshTo("/4") },
    "https://idp.example/4": { body: refreshTo(TSH_CALLBACK) },
    [TSH_CALLBACK]: { url: LOGIN_SUCCESS },
  });
  deepEqual(await run(web, start), {
    ok: false,
    detail: "request limit (4) reached at https://idp.example/4",
  });
  deepEqual(
    web.requests.map((request) => request.url),
    [start, "https://idp.example/2", "https://idp.example/3", "https://idp.example/4"],
  );
});

test("a failed request is not ok and its query is not reported", async () => {
  const web = new FakeWeb({
    [TSH_START]: { url: TELEPORT_CALLBACK, body: refreshTo(TSH_CALLBACK) },
  });
  const result = await run(web, TSH_START);
  deepEqual(result, { ok: false, detail: "request to http://127.0.0.1:4242/callback failed" });
  doesNotMatch(result.detail, /SECRET/u);
});

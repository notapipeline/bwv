import { deepEqual, doesNotMatch, equal, ok } from "node:assert/strict";
import { test } from "node:test";

import {
  FOLLOW_DEADLINE_MS,
  type FetchResponse,
  type FollowResult,
  follow,
} from "../src/follow.js";
import { FakeWeb, ManualClock, refreshTo, stalledFetch } from "./fakes.js";

const TSH_START = "http://127.0.0.1:4242/0b5e3f4c-0000-4000-8000-000000000000";
const TELEPORT_CALLBACK = "https://proxy.example/v1/webapi/github/callback?code=SECRET&state=s";
const TSH_CALLBACK = "http://127.0.0.1:4242/callback?response=SECRET&x=1";
const LOGIN_SUCCESS = "https://proxy.example/web/msg/info/login_success";

async function run(web: FakeWeb, start: string): Promise<FollowResult> {
  return await follow(new URL(start), web.fetch, new ManualClock());
}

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

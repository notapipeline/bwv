import { type FollowResult, follow } from "../src/follow.js";
import { ManualClock } from "./fake-clock.js";
import type { FakeWeb } from "./fake-web.js";

export const TSH_START = "http://127.0.0.1:4242/0b5e3f4c-0000-4000-8000-000000000000";
export const TELEPORT_CALLBACK =
  "https://proxy.example/v1/webapi/github/callback?code=SECRET&state=s";
export const TSH_CALLBACK = "http://127.0.0.1:4242/callback?response=SECRET&x=1";
export const LOGIN_SUCCESS = "https://proxy.example/web/msg/info/login_success";

export async function run(web: FakeWeb, start: string): Promise<FollowResult> {
  return await follow(new URL(start), web.fetch, new ManualClock());
}

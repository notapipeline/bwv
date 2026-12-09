import { equal } from "node:assert/strict";
import { test } from "node:test";

import { isLoopback, originAndPath } from "../src/urls.js";

const loopback = [
  "http://localhost:8000/callback",
  "http://LOCALHOST/",
  "http://127.0.0.1:4242/abc",
  "http://127.255.3.9/",
  "http://127.1/",
  "https://[::1]:9000/callback",
];

const elsewhere = [
  "http://127.evil.com/",
  "http://localhost.evil.com/",
  "http://evil.com/?redirect_uri=http://127.0.0.1/",
  "http://128.0.0.1/",
  "http://[::2]/",
  "http://[::ffff:127.0.0.1]/",
  "https://github.com/login",
];

for (const url of loopback) {
  test(`${url} is loopback`, () => {
    equal(isLoopback(new URL(url)), true);
  });
}

for (const url of elsewhere) {
  test(`${url} is not loopback`, () => {
    equal(isLoopback(new URL(url)), false);
  });
}

test("originAndPath drops the query and fragment", () => {
  const url = new URL("https://github.com/login?client_id=abc&return_to=%2Fx#frag");
  equal(originAndPath(url), "https://github.com/login");
});

import { equal } from "node:assert/strict";
import { test } from "node:test";

import { metaRefreshTarget } from "../src/meta-refresh.js";

const base = new URL("https://proxy.example/v1/webapi/github/callback?code=c&state=s");

function target(html: string): string | undefined {
  return metaRefreshTarget(html, base)?.href;
}

test("Teleport's callback page yields the loopback callback, entities decoded", () => {
  const html = `<html><head><meta http-equiv="refresh" content="0;URL='http://127.0.0.1:4242/callback?response=a%2Bb&amp;x=1'" /></head></html>`;
  equal(target(html), "http://127.0.0.1:4242/callback?response=a%2Bb&x=1");
});

test("quotes escaped as character references are decoded before parsing", () => {
  const html = `<meta http-equiv="refresh" content="0;URL=&#39;http://127.0.0.1:1/cb&#x27;">`;
  equal(target(html), "http://127.0.0.1:1/cb");
});

test("attribute names, order and quoting do not matter", () => {
  const html = `<META CONTENT='5; url=/next' HTTP-EQUIV=Refresh>`;
  equal(target(html), "https://proxy.example/next");
});

test("a URL without the url= prefix is accepted", () => {
  equal(
    target(`<meta http-equiv="refresh" content="0, http://localhost/cb">`),
    "http://localhost/cb",
  );
});

test("a quoted > inside an attribute does not end the tag", () => {
  const html = `<meta name="x>y" http-equiv="refresh" content="0;url=/after">`;
  equal(target(html), "https://proxy.example/after");
});

test("the first refresh wins", () => {
  const html = `<meta http-equiv="refresh" content="0;url=/one"><meta http-equiv="refresh" content="0;url=/two">`;
  equal(target(html), "https://proxy.example/one");
});

test("other meta tags are ignored", () => {
  equal(target(`<meta charset="utf-8"><meta name="refresh" content="0;url=/x">`), undefined);
});

test("a refresh without a URL is not a redirect", () => {
  equal(target(`<meta http-equiv="refresh" content="30">`), undefined);
});

test("a refresh without a delay is invalid", () => {
  equal(target(`<meta http-equiv="refresh" content="url=/x">`), undefined);
});

test("an unparseable URL is not a redirect", () => {
  equal(target(`<meta http-equiv="refresh" content="0;url=http://[bad">`), undefined);
});

test("a page with no meta refresh has no target", () => {
  equal(target("<html><body>Sign in to GitHub</body></html>"), undefined);
});

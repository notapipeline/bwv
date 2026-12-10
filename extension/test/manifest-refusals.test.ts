import { throws } from "node:assert/strict";
import { test } from "node:test";

import base from "../manifest/base.json" with { type: "json" };
import chromium from "../manifest/chromium.json" with { type: "json" };
import firefox from "../manifest/firefox.json" with { type: "json" };
import { browserManifest } from "../scripts/manifest.js";

test("an unknown key in the shared manifest fails the build", () => {
  throws(
    () => browserManifest("chromium", { ...base, action: {} }, chromium),
    /unknown key "action"/u,
  );
});

test("an unknown key in a browser's manifest fails the build", () => {
  throws(
    () => browserManifest("firefox", base, { ...firefox, key: "abc" }),
    /unknown key "key" for firefox/u,
  );
});

test("a browser's manifest that redefines a shared key fails the build", () => {
  throws(
    () => browserManifest("chromium", base, { ...chromium, version: "9.9.9" }),
    /"version" conflicts with the shared manifest/u,
  );
});

test("a missing key fails the build", () => {
  const rest = Object.fromEntries(
    Object.entries(chromium).filter(([key]) => key !== "minimum_chrome_version"),
  );
  throws(() => browserManifest("chromium", base, rest), /missing key "minimum_chrome_version"/u);
});

test("a manifest that is not an object fails the build", () => {
  throws(
    () => browserManifest("firefox", base, ["background"]),
    /firefox manifest is not an object/u,
  );
});

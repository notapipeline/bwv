import { deepEqual, equal } from "node:assert/strict";
import { test } from "node:test";

import base from "../manifest/base.json" with { type: "json" };
import chromium from "../manifest/chromium.json" with { type: "json" };
import firefox from "../manifest/firefox.json" with { type: "json" };
import pkg from "../package.json" with { type: "json" };
import { browserManifest } from "../scripts/manifest.js";

const MANIFEST_VERSION = 3;

const SHARED_KEYS = [
  "manifest_version",
  "name",
  "version",
  "description",
  "permissions",
  "host_permissions",
];
const CHROMIUM_ONLY_KEYS = ["key", "minimum_chrome_version"];

const chromiumManifest = browserManifest("chromium", base, chromium);
const firefoxManifest = browserManifest("firefox", base, firefox);

test("the Chromium manifest has exactly the keys Chromium reads", () => {
  deepEqual(Object.keys(chromiumManifest), [
    "manifest_version",
    "name",
    "version",
    "description",
    "key",
    "minimum_chrome_version",
    "background",
    "permissions",
    "host_permissions",
  ]);
  deepEqual(Object.entries(chromiumManifest["background"] ?? {}), [
    ["service_worker", "background.js"],
    ["type", "module"],
  ]);
});

test("the Firefox manifest has exactly the keys Firefox reads", () => {
  deepEqual(Object.keys(firefoxManifest), [
    "manifest_version",
    "name",
    "version",
    "description",
    "background",
    "permissions",
    "host_permissions",
    "browser_specific_settings",
  ]);
  deepEqual(Object.entries(firefoxManifest["background"] ?? {}), [
    ["scripts", ["background.js"]],
    ["type", "module"],
  ]);
});

test("Firefox gets none of Chromium's keys", () => {
  deepEqual(
    Object.keys(firefoxManifest).filter((key) => CHROMIUM_ONLY_KEYS.includes(key)),
    [],
  );
});

test("both browsers get the same shared fields", () => {
  for (const key of SHARED_KEYS) {
    deepEqual(chromiumManifest[key], firefoxManifest[key], key);
  }
});

test("only native messaging and host access are requested", () => {
  equal(chromiumManifest["manifest_version"], MANIFEST_VERSION);
  deepEqual(chromiumManifest["permissions"], ["nativeMessaging"]);
  deepEqual(chromiumManifest["host_permissions"], ["<all_urls>"]);
});

test("the manifest and package versions agree", () => {
  equal(base.version, pkg.version);
});

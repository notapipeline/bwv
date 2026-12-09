import { deepEqual, equal } from "node:assert/strict";
import { test } from "node:test";

import manifest from "../manifest.json" with { type: "json" };
import pkg from "../package.json" with { type: "json" };

/** The extension ID the Go host puts in allowed_origins (contract component 6). */
const CHROMIUM_ID = "dblojiiidgkdmkiocedegkaldlcldbfi";

/**
 * Chromium derives an extension ID from the first 128 bits of the SHA-256 of
 * the DER public key, each hex digit 0-f written as a letter a-p.
 */
const ID_BYTES = 16;
const NIBBLE_BITS = 4;
const NIBBLE_MASK = 0xf;
const MANIFEST_VERSION = 3;

async function chromiumId(key: string): Promise<string> {
  const der = Uint8Array.from(atob(key), (char) => char.charCodeAt(0));
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", der));
  const nibbles = [...digest.subarray(0, ID_BYTES)].flatMap((byte) => [
    byte >> NIBBLE_BITS,
    byte & NIBBLE_MASK,
  ]);
  return nibbles.map((nibble) => String.fromCharCode("a".charCodeAt(0) + nibble)).join("");
}

test("the manifest key yields the extension ID the host allows", async () => {
  equal(await chromiumId(manifest.key), CHROMIUM_ID);
});

test("Chromium and Firefox load the same compiled background module", () => {
  equal(manifest.manifest_version, MANIFEST_VERSION);
  equal(manifest.background.service_worker, "background.js");
  deepEqual(manifest.background.scripts, ["background.js"]);
  equal(manifest.background.type, "module");
});

test("only native messaging and host access are requested", () => {
  deepEqual(manifest.permissions, ["nativeMessaging"]);
  deepEqual(manifest.host_permissions, ["<all_urls>"]);
  deepEqual(
    Object.keys(manifest).filter((key) =>
      ["action", "content_scripts", "optional_permissions", "web_accessible_resources"].includes(
        key,
      ),
    ),
    [],
  );
});

test("Firefox knows the extension by the ID the host allows", () => {
  equal(manifest.browser_specific_settings.gecko.id, "bwv-oidc@notapipeline");
});

test("the manifest and package versions agree", () => {
  equal(manifest.version, pkg.version);
});

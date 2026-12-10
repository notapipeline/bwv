import { equal } from "node:assert/strict";
import { test } from "node:test";

import base from "../manifest/base.json" with { type: "json" };
import chromium from "../manifest/chromium.json" with { type: "json" };
import firefox from "../manifest/firefox.json" with { type: "json" };
import { browserManifest } from "../scripts/manifest.js";

/** The extension ID the Go host puts in allowed_origins (contract component 6). */
const CHROMIUM_ID = "dblojiiidgkdmkiocedegkaldlcldbfi";

/**
 * Chromium derives an extension ID from the first 128 bits of the SHA-256 of
 * the DER public key, each hex digit 0-f written as a letter a-p.
 */
const ID_BYTES = 16;
const NIBBLE_BITS = 4;
const NIBBLE_MASK = 0xf;

async function chromiumId(key: unknown): Promise<string> {
  equal(typeof key, "string");
  const der = Uint8Array.from(atob(String(key)), (char) => char.charCodeAt(0));
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", der));
  const nibbles = [...digest.subarray(0, ID_BYTES)].flatMap((byte) => [
    byte >> NIBBLE_BITS,
    byte & NIBBLE_MASK,
  ]);
  return nibbles.map((nibble) => String.fromCharCode("a".charCodeAt(0) + nibble)).join("");
}

test("the Chromium manifest's key yields the extension ID the host allows", async () => {
  equal(await chromiumId(browserManifest("chromium", base, chromium)["key"]), CHROMIUM_ID);
});

test("Firefox knows the extension by the ID the host allows", () => {
  equal(firefox.browser_specific_settings.gecko.id, "bwv-oidc@notapipeline");
});

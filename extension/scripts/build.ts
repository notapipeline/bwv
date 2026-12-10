// Lays out one loadable extension per browser under dist/: the compiled modules from
// build/extension/ and that browser's manifest. Run by `npm run build`, after tsc.
import { cp, readFile, writeFile } from "node:fs/promises";

import { BROWSERS, browserManifest } from "./manifest.ts";

const JSON_INDENT = 2;

const compiled = new URL("../build/extension/", import.meta.url);
const sources = new URL("../manifest/", import.meta.url);
const dist = new URL("../dist/", import.meta.url);

async function readJson(url: URL): Promise<unknown> {
  const value: unknown = JSON.parse(await readFile(url, "utf8"));
  return value;
}

const base = await readJson(new URL("base.json", sources));

for (const browser of BROWSERS) {
  const target = new URL(`${browser}/`, dist);
  const manifest = browserManifest(
    browser,
    base,
    await readJson(new URL(`${browser}.json`, sources)),
  );
  await cp(compiled, target, { recursive: true });
  await writeFile(
    new URL("manifest.json", target),
    `${JSON.stringify(manifest, null, JSON_INDENT)}\n`,
  );
}

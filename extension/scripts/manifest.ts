// Each browser family gets a manifest holding only the keys it reads, so neither warns about the
// other's: the shared fields come from manifest/base.json, the rest from manifest/<browser>.json.

/** A browser family with its own directory under dist/. */
export type Browser = "chromium" | "firefox";

/** A manifest, or one of the sources it is built from, as parsed JSON. */
export type Manifest = Readonly<Record<string, unknown>>;

export const BROWSERS: readonly Browser[] = ["chromium", "firefox"];

const SHARED_KEYS = [
  "manifest_version",
  "name",
  "version",
  "description",
  "permissions",
  "host_permissions",
] as const;

type SharedKey = (typeof SHARED_KEYS)[number];
type ManifestKey =
  SharedKey | "background" | "browser_specific_settings" | "key" | "minimum_chrome_version";

const SHARED: ReadonlySet<string> = new Set(SHARED_KEYS);

/** Every key each browser's manifest has, in the order it is written. */
const LAYOUT: Readonly<Record<Browser, readonly ManifestKey[]>> = {
  chromium: [
    "manifest_version",
    "name",
    "version",
    "description",
    "key",
    "minimum_chrome_version",
    "background",
    "permissions",
    "host_permissions",
  ],
  firefox: [
    "manifest_version",
    "name",
    "version",
    "description",
    "background",
    "permissions",
    "host_permissions",
    "browser_specific_settings",
  ],
};

function isManifest(value: unknown): value is Manifest {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asManifest(value: unknown, source: string): Manifest {
  if (!isManifest(value)) {
    throw new Error(`${source} manifest is not an object`);
  }
  return value;
}

/** requireExactly fails unless source has every one of keys and nothing else. */
function requireExactly(source: Manifest, keys: readonly string[], name: string): void {
  const unknown = Object.keys(source).find((key) => !keys.includes(key));
  if (unknown !== undefined) {
    throw new Error(`unknown key "${unknown}" for ${name}`);
  }
  const missing = keys.find((key) => !Object.hasOwn(source, key));
  if (missing !== undefined) {
    throw new Error(`missing key "${missing}" for ${name}`);
  }
}

function requireNoShared(source: Manifest): void {
  const conflict = Object.keys(source).find((key) => SHARED.has(key));
  if (conflict !== undefined) {
    throw new Error(`"${conflict}" conflicts with the shared manifest`);
  }
}

/**
 * browserManifest builds browser's manifest from the shared fields in base and the browser's own
 * in specific. It throws on a key the browser's layout does not name, on a browser key that
 * redefines a shared one, and on a missing key, so a mistake fails the build.
 */
export function browserManifest(browser: Browser, base: unknown, specific: unknown): Manifest {
  const shared = asManifest(base, "the shared");
  const own = asManifest(specific, browser);
  requireExactly(shared, SHARED_KEYS, "the shared manifest");
  requireNoShared(own);
  const layout = LAYOUT[browser];
  requireExactly(
    own,
    layout.filter((key) => !SHARED.has(key)),
    browser,
  );
  return Object.fromEntries(
    layout.map((key) => [key, SHARED.has(key) ? shared[key] : own[key]] as const),
  );
}

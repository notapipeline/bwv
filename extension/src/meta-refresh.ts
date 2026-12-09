// A <meta> start tag; quoted attribute values may contain '>'.
const META_TAG = /<meta\b((?:[^>"']|"[^"]*"|'[^']*')*)>/giu;
// One attribute: name, then an optional double-quoted, single-quoted or bare value.
const ATTRIBUTE = /([^\s"'=<>/]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/gu;
// A refresh declaration: delay, optional ';' or ',', optional 'url=', then the URL.
const REFRESH = /^\s*[\d.]+\s*[;,]?\s*(?:url\s*=\s*)?(.*)$/isu;
const CHARACTER_REFERENCE = /&(#x[\da-f]+|#\d+|[a-z]+);/giu;
const HEXADECIMAL_PREFIX = "#x";
const DECIMAL_PREFIX = "#";

const DECIMAL = 10;
const HEXADECIMAL = 16;
const MAX_CODE_POINT = 0x10ffff;
const REPLACEMENT_CHARACTER = "�";
const NAMED_REFERENCES: ReadonlyMap<string, string> = new Map([
  ["amp", "&"],
  ["apos", "'"],
  ["gt", ">"],
  ["lt", "<"],
  ["quot", '"'],
]);

function codePoint(digits: string, radix: number): string {
  const value = Number.parseInt(digits, radix);
  return value > 0 && value <= MAX_CODE_POINT ? String.fromCodePoint(value) : REPLACEMENT_CHARACTER;
}

/** decodeReference decodes one character reference; body is what lies between '&' and ';'. */
function decodeReference(reference: string, body: string): string {
  const lower = body.toLowerCase();
  if (lower.startsWith(HEXADECIMAL_PREFIX)) {
    return codePoint(lower.slice(HEXADECIMAL_PREFIX.length), HEXADECIMAL);
  }
  if (lower.startsWith(DECIMAL_PREFIX)) {
    return codePoint(lower.slice(DECIMAL_PREFIX.length), DECIMAL);
  }
  return NAMED_REFERENCES.get(lower) ?? reference;
}

/** decodeReferences decodes the character references an attribute value may use. */
function decodeReferences(value: string): string {
  return value.replace(CHARACTER_REFERENCE, decodeReference);
}

/** attributes maps lower-cased attribute names to decoded values; the first of a name wins. */
function attributes(source: string): ReadonlyMap<string, string> {
  const found = new Map<string, string>();
  for (const [, name = "", ...values] of source.matchAll(ATTRIBUTE)) {
    // The lib types groups as string, but a group that did not take part is undefined.
    const groups: readonly (string | undefined)[] = values;
    const key = name.toLowerCase();
    if (!found.has(key)) {
      found.set(key, decodeReferences(groups.find((value) => value !== undefined) ?? ""));
    }
  }
  return found;
}

/** unquote strips a leading quote and everything from its matching quote on. */
function unquote(raw: string): string {
  const quote = raw.charAt(0);
  if (quote !== '"' && quote !== "'") {
    return raw;
  }
  const end = raw.indexOf(quote, 1);
  return end < 0 ? raw.slice(1) : raw.slice(1, end);
}

function refreshUrl(content: string, base: URL): URL | undefined {
  const raw = unquote(REFRESH.exec(content)?.[1]?.trim() ?? "").trim();
  if (raw === "" || !URL.canParse(raw, base)) {
    return undefined;
  }
  return new URL(raw, base);
}

/**
 * metaRefreshTarget returns where the first <meta http-equiv="refresh"> in
 * html sends the browser, resolved against base, or undefined when there is no
 * such tag or it names no URL. It is a tokeniser for the one tag it needs, not
 * an HTML parser: service workers have no DOMParser.
 */
export function metaRefreshTarget(html: string, base: URL): URL | undefined {
  for (const [, source = ""] of html.matchAll(META_TAG)) {
    const tag = attributes(source);
    const content = tag.get("content");
    if (tag.get("http-equiv")?.toLowerCase() === "refresh" && content !== undefined) {
      return refreshUrl(content, base);
    }
  }
  return undefined;
}

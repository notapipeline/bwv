// One attribute: name, then an optional double-quoted, single-quoted or bare value.
const ATTRIBUTE = /([^\s"'=<>/]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/gu;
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

/**
 * attributes maps the lower-cased attribute names in a start tag's source to
 * their values, character references decoded; the first of a name wins.
 */
export function attributes(source: string): ReadonlyMap<string, string> {
  const found = new Map<string, string>();
  for (const [, name = "", ...values] of source.matchAll(ATTRIBUTE)) {
    // The lib types groups as string, but a group that did not take part is undefined.
    const groups: readonly (string | undefined)[] = values;
    const key = name.toLowerCase();
    if (!found.has(key)) {
      const value = groups.find((group) => group !== undefined) ?? "";
      found.set(key, value.replace(CHARACTER_REFERENCE, decodeReference));
    }
  }
  return found;
}

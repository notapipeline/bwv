import { attributes } from "./html-attributes.js";

// A <meta> start tag; quoted attribute values may contain '>'.
const META_TAG = /<meta\b((?:[^>"']|"[^"]*"|'[^']*')*)>/giu;
// A refresh declaration: delay, optional ';' or ',', optional 'url=', then the URL.
const REFRESH = /^\s*[\d.]+\s*[;,]?\s*(?:url\s*=\s*)?(.*)$/isu;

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

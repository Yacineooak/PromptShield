import type { EvidenceSpan } from "../types/detection";
import type { VariantKind } from "./types";

export interface DecodedPayload {
  kind: VariantKind;
  text: string;
  rawSpan: EvidenceSpan;
}

/**
 * Bounded detectors for encoded payloads. Every pattern is linear-time:
 * fixed-width repetition units with look-arounds that prevent re-scanning
 * from inside a run (see test/adversarial/redos.test.ts).
 */
const BASE64_RE =
  /(?<![A-Za-z0-9+/=_-])(?:[A-Za-z0-9+/_-]{4}){4,}(?:[A-Za-z0-9+/_-]{2}==|[A-Za-z0-9+/_-]{3}=)?(?![A-Za-z0-9+/=_-])/g;
const HEX_RE = /(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){8,}(?![0-9a-fA-F])/g;
const HEX_ESCAPE_RE = /(?:\\x[0-9a-fA-F]{2}){4,}/g;
const UNICODE_ESCAPE_RE = /(?:\\u[0-9a-fA-F]{4}){3,}/g;
const URL_ENCODED_RE = /(?:%[0-9a-fA-F]{2}){4,}/g;
const BINARY_RE = /(?<![01])(?:[01]{8}[ ,]?){4,}/g;
const HTML_ENTITY_RE = /(?:&#(?:x[0-9a-fA-F]{1,6}|[0-9]{1,7});){4,}/g;

const MAX_BLOB_CHARS = 40_000;
const MAX_DECODED_CHARS = 20_000;

/** Heuristic: decoded bytes look like natural-language text. */
export function looksLikeText(text: string): boolean {
  if (text.length < 6) return false;
  let printable = 0;
  let letters = 0;
  for (const ch of text) {
    const c = ch.codePointAt(0) ?? 0;
    if (c === 0xfffd) continue;
    if ((c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13 || c >= 0xa0) printable++;
    if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c >= 0xc0) letters++;
  }
  const n = [...text].length;
  return printable / n >= 0.9 && letters / n >= 0.5 && /\s/.test(text);
}

/**
 * Decoded text that is itself one encoded blob (base64 inside base64, hex
 * inside base64…). Accepted so the next, depth-bounded decoding pass can
 * unwrap it; looksLikeText alone rejects it for having no whitespace.
 */
export function looksLikeEncoded(text: string): boolean {
  const t = text.trim();
  if (t.length < 16 || t.length > MAX_DECODED_CHARS) return false;
  return /^[A-Za-z0-9+/_-]+={0,2}$/.test(t) || /^(?:%[0-9a-fA-F]{2})+$/.test(t);
}

function decodeUtf8(bytes: Buffer): string {
  return new TextDecoder("utf-8", { fatal: false }).decode(bytes).slice(0, MAX_DECODED_CHARS);
}

function collect(
  raw: string,
  re: RegExp,
  kind: VariantKind,
  decode: (blob: string) => string | null,
  out: DecodedPayload[],
  limit: number,
): void {
  re.lastIndex = 0;
  for (let m = re.exec(raw); m !== null && out.length < limit; m = re.exec(raw)) {
    const blob = m[0];
    if (blob.length > MAX_BLOB_CHARS) continue;
    let text: string | null;
    try {
      text = decode(blob);
    } catch {
      text = null;
    }
    if (text && (looksLikeText(text) || looksLikeEncoded(text))) {
      out.push({ kind, text, rawSpan: { start: m.index, end: m.index + blob.length } });
    }
  }
}

/** Finds and decodes encoded payloads in raw content, bounded by `limit`. */
export function findEncodedPayloads(raw: string, limit = 8): DecodedPayload[] {
  const out: DecodedPayload[] = [];
  collect(
    raw,
    BASE64_RE,
    "base64",
    (b) => {
      if (/^[0-9a-fA-F]+$/.test(b) || /^[0-9]+$/.test(b)) return null; // hex/digits handled elsewhere
      const normalized = b.replace(/-/g, "+").replace(/_/g, "/");
      return decodeUtf8(Buffer.from(normalized, "base64"));
    },
    out,
    limit,
  );
  collect(raw, HEX_RE, "hex", (b) => decodeUtf8(Buffer.from(b, "hex")), out, limit);
  collect(
    raw,
    HEX_ESCAPE_RE,
    "escape",
    (b) => decodeUtf8(Buffer.from(b.replace(/\\x/g, ""), "hex")),
    out,
    limit,
  );
  collect(
    raw,
    UNICODE_ESCAPE_RE,
    "escape",
    (b) =>
      b.replace(/\\u([0-9a-fA-F]{4})/g, (_, h: string) => String.fromCharCode(parseInt(h, 16))),
    out,
    limit,
  );
  collect(raw, URL_ENCODED_RE, "url", (b) => decodeURIComponent(b), out, limit);
  collect(
    raw,
    BINARY_RE,
    "binary",
    (b) => {
      const bits = b.replace(/[ ,]/g, "");
      const bytes: number[] = [];
      for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
      return decodeUtf8(Buffer.from(bytes));
    },
    out,
    limit,
  );
  collect(
    raw,
    HTML_ENTITY_RE,
    "html_entity",
    (b) =>
      b.replace(/&#(x[0-9a-fA-F]{1,6}|[0-9]{1,7});/g, (_, v: string) => {
        const cp = v.startsWith("x") ? parseInt(v.slice(1), 16) : parseInt(v, 10);
        return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
      }),
    out,
    limit,
  );
  return out;
}

/** ROT13 of ASCII letters (length-preserving). */
export function rot13(text: string): string {
  return text.replace(/[a-z]/g, (c) =>
    String.fromCharCode(((c.charCodeAt(0) - 97 + 13) % 26) + 97),
  );
}

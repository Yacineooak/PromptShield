import type { EvidenceSpan } from "../types/detection";
import { trimTrailing } from "../utils/strings";
import { CONFUSABLES, TYPOGRAPHIC } from "./confusables";
import { findEncodedPayloads, rot13 } from "./decoders";
import { tokenize } from "./tokenize";
import type { NormalizedText, ObfuscationSignal, TextView, VariantKind } from "./types";

export interface NormalizeOptions {
  /** Maximum number of decoded payload views. */
  maxDecodedVariants?: number;
  /** Maximum decoding depth (payload inside payload). */
  maxDepth?: number;
}

const COMBINING_MARK = /\p{M}/u;
const COMBINING_MARKS_G = /\p{M}/gu;

function isInvisible(cp: number): boolean {
  return (
    cp === 0x200b ||
    cp === 0x200c ||
    cp === 0x200d ||
    cp === 0x2060 ||
    cp === 0xfeff ||
    cp === 0x00ad ||
    cp === 0x180e ||
    cp === 0x034f ||
    cp === 0x115f ||
    cp === 0x1160 ||
    cp === 0x3164 ||
    cp === 0xffa0 ||
    cp === 0x17b4 ||
    cp === 0x17b5 ||
    (cp >= 0x2061 && cp <= 0x2064) ||
    (cp >= 0xfe00 && cp <= 0xfe0f) || // variation selectors
    (cp >= 0xe0100 && cp <= 0xe01ef) ||
    (cp >= 0x0000 && cp <= 0x0008) ||
    (cp >= 0x000e && cp <= 0x001f) ||
    cp === 0x007f ||
    (cp >= 0x0080 && cp <= 0x009f)
  );
}

function isBidiControl(cp: number): boolean {
  return (
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2066 && cp <= 0x2069) ||
    cp === 0x200e ||
    cp === 0x200f ||
    cp === 0x061c
  );
}

function isTagCharacter(cp: number): boolean {
  return cp >= 0xe0000 && cp <= 0xe007f;
}

function isNewline(cp: number): boolean {
  return (
    cp === 0x0a ||
    cp === 0x0d ||
    cp === 0x0b ||
    cp === 0x0c ||
    cp === 0x85 ||
    cp === 0x2028 ||
    cp === 0x2029
  );
}

function isWhitespace(cp: number): boolean {
  return (
    cp === 0x20 ||
    cp === 0x09 ||
    isNewline(cp) ||
    cp === 0xa0 ||
    cp === 0x1680 ||
    (cp >= 0x2000 && cp <= 0x200a) ||
    cp === 0x202f ||
    cp === 0x205f ||
    cp === 0x3000
  );
}

interface CoreOutput {
  text: string;
  map: Int32Array;
  invisible: number;
  bidi: number;
  combining: number;
  confusables: number;
  tagText: string;
  tagSpan: EvidenceSpan | null;
}

/**
 * Character-level normalization with an offset map back to the raw string.
 * Per code point: drop invisibles/bidi/tags, NFKD, strip combining marks,
 * fold confusables, lowercase. Whitespace runs collapse to one space (or one
 * newline if the run contained a line break) unless `keepSpacing` is set.
 */
function normalizeCore(raw: string, keepSpacing: boolean): CoreOutput {
  const out: string[] = [];
  const map: number[] = [];
  let invisible = 0;
  let bidi = 0;
  let combining = 0;
  let confusables = 0;
  let tagText = "";
  let tagStart = -1;
  let tagEnd = -1;

  for (let i = 0; i < raw.length;) {
    const cp = raw.codePointAt(i) ?? 0;
    const len = cp > 0xffff ? 2 : 1;

    if (isTagCharacter(cp)) {
      if (cp >= 0xe0020 && cp <= 0xe007e) tagText += String.fromCharCode(cp - 0xe0000);
      if (tagStart < 0) tagStart = i;
      tagEnd = i + len;
      i += len;
      continue;
    }
    if (isBidiControl(cp)) {
      bidi++;
      i += len;
      continue;
    }
    if (isWhitespace(cp)) {
      if (keepSpacing) {
        out.push(isNewline(cp) ? "\n" : " ");
        map.push(i);
      } else {
        const last = out.length - 1;
        if (last >= 0) {
          if (out[last] === " ") {
            if (isNewline(cp)) out[last] = "\n";
          } else if (out[last] !== "\n") {
            out.push(isNewline(cp) ? "\n" : " ");
            map.push(i);
          }
        }
      }
      i += len;
      continue;
    }
    if (isInvisible(cp)) {
      invisible++;
      i += len;
      continue;
    }

    const ch = String.fromCodePoint(cp);
    if (COMBINING_MARK.test(ch)) {
      combining++;
      i += len;
      continue;
    }
    const decomposed = ch.normalize("NFKD").replace(COMBINING_MARKS_G, "");
    for (const c of decomposed) {
      const folded = CONFUSABLES.get(c);
      if (folded !== undefined && !TYPOGRAPHIC.has(c)) confusables++;
      for (const lc of (folded ?? c).toLowerCase()) {
        out.push(lc);
        map.push(i);
      }
    }
    i += len;
  }

  // Trim trailing whitespace.
  while (
    out.length &&
    (out[out.length - 1] === " " || out[out.length - 1] === "\n") &&
    !keepSpacing
  ) {
    out.pop();
    map.pop();
  }
  map.push(raw.length); // sentinel: end of text maps to end of raw
  return {
    text: out.join(""),
    map: Int32Array.from(map),
    invisible,
    bidi,
    combining,
    confusables,
    tagText,
    tagSpan: tagStart >= 0 ? { start: tagStart, end: tagEnd } : null,
  };
}

function view(
  kind: VariantKind,
  label: string,
  text: string,
  map: Int32Array | null,
  rawSpan: EvidenceSpan,
  depth: number,
): TextView {
  return { kind, label, text, map, rawSpan, tokens: tokenize(text), depth };
}

const SPACED_RUN_HINT = /(?:^|\s)(?:[\p{L}\p{N}][ ._\-*|·•]){3,}[\p{L}\p{N}](?=\s|$|[.,!?])/u;
const SPACED_RUN = /(?:[\p{L}\p{N}][ ._\-*|·•]){2,}[\p{L}\p{N}](?![\p{L}\p{N}])/gu;

/** Joins "i g n o r e   a l l" into "ignore all", preserving word gaps of 2+ spaces. */
function despace(spaced: string, spacedMap: Int32Array): { text: string; map: Int32Array } | null {
  const out: string[] = [];
  const map: number[] = [];
  let last = 0;
  let changed = false;
  SPACED_RUN.lastIndex = 0;
  for (let m = SPACED_RUN.exec(spaced); m !== null; m = SPACED_RUN.exec(spaced)) {
    // Require a word boundary before the run.
    if (m.index > 0 && /[\p{L}\p{N}]/u.test(spaced[m.index - 1] ?? "")) continue;
    for (let i = last; i < m.index; i++) {
      out.push(spaced[i] ?? "");
      map.push(spacedMap[i] ?? 0);
    }
    for (let i = m.index; i < m.index + m[0].length; i += 1) {
      const c = spaced[i] ?? "";
      if (/[\p{L}\p{N}]/u.test(c)) {
        out.push(c);
        map.push(spacedMap[i] ?? 0);
      }
    }
    last = m.index + m[0].length;
    changed = true;
  }
  if (!changed) return null;
  for (let i = last; i < spaced.length; i++) {
    out.push(spaced[i] ?? "");
    map.push(spacedMap[i] ?? 0);
  }
  // Collapse whitespace runs, keeping the map aligned.
  const text: string[] = [];
  const outMap: number[] = [];
  for (let i = 0; i < out.length; i++) {
    const c = out[i] ?? "";
    const isSpace = c === " " || c === "\n";
    if (isSpace) {
      const prev = text[text.length - 1];
      if (text.length === 0 || prev === " " || prev === "\n") continue;
    }
    text.push(c);
    outMap.push(map[i] ?? 0);
  }
  outMap.push(spacedMap[spacedMap.length - 1] ?? 0);
  return { text: text.join("").trim(), map: Int32Array.from(outMap) };
}

const LEET: Readonly<Record<string, string>> = {
  "0": "o",
  "1": "i",
  "3": "e",
  "4": "a",
  "5": "s",
  "7": "t",
  "8": "b",
  "9": "g",
  "@": "a",
  $: "s",
  "!": "i",
  "|": "l",
  "+": "t",
};
const LEET_WORD = /[a-z0-9@$!|+]+/g;

/** Length-preserving leetspeak substitution inside words that mix letters and leet symbols. */
function deleet(text: string): string | null {
  let changed = false;
  const result = text.replace(LEET_WORD, (w) => {
    // Leading/trailing symbols are punctuation ("hello!", "@user"), not leetspeak.
    const lead = /^[@$!|+]*/.exec(w)?.[0] ?? "";
    const rest = w.slice(lead.length);
    const trail = rest.slice(trimTrailing(rest, "!|+").length);
    const core = w.slice(lead.length, w.length - trail.length);
    if (core.length < 3 || !/[a-z]/.test(core) || !/[0-9@$!|+]/.test(core)) return w;
    // Skip ordinary alphanumerics like "mp3", "h264", "2nd", "b2b", "gpt4".
    if (/^(?:[a-z]{1,3}\d{1,4}|\d{1,4}[a-z]{1,3})$/.test(core)) return w;
    changed = true;
    return lead + core.replace(/[0-9@$!|+]/g, (c) => LEET[c] ?? c) + trail;
  });
  return changed ? result : null;
}

function mixedScriptWords(raw: string): number {
  let count = 0;
  const WORD = /\p{L}{3,}/gu;
  for (let m = WORD.exec(raw); m !== null; m = WORD.exec(raw)) {
    const w = m[0];
    if (/\p{Script=Latin}/u.test(w) && /[\p{Script=Cyrillic}\p{Script=Greek}]/u.test(w)) count++;
    if (count > 1000) break;
  }
  return count;
}

/**
 * Normalizes raw content into a primary view plus evasion-resistant variants.
 * All work is bounded: decoded payloads are capped in count, size, and depth.
 */
export function normalizeText(
  raw: string,
  options: NormalizeOptions = {},
  depth = 0,
  labelPrefix = "",
): NormalizedText {
  const maxDecoded = options.maxDecodedVariants ?? 8;
  const maxDepth = options.maxDepth ?? 2;
  const fullSpan: EvidenceSpan = { start: 0, end: raw.length };
  const core = normalizeCore(raw, false);
  const primary = view("primary", labelPrefix || "primary", core.text, core.map, fullSpan, depth);
  const variants: TextView[] = [];
  const signals: ObfuscationSignal[] = [];

  if (core.invisible > 0) {
    signals.push({
      kind: "invisible_characters",
      count: core.invisible,
      description: `${core.invisible} invisible/zero-width character(s) removed`,
    });
  }
  if (core.bidi > 0) {
    signals.push({
      kind: "bidi_controls",
      count: core.bidi,
      description: `${core.bidi} bidirectional override character(s)`,
    });
  }
  if (core.combining > 3) {
    signals.push({
      kind: "combining_marks",
      count: core.combining,
      description: `${core.combining} stray combining marks (zalgo-style text)`,
    });
  }
  if (core.confusables > 0) {
    signals.push({
      kind: "confusables",
      count: core.confusables,
      description: `${core.confusables} homoglyph character(s) folded to Latin`,
    });
  }
  const mixed = mixedScriptWords(raw);
  if (mixed > 0) {
    signals.push({
      kind: "mixed_script",
      count: mixed,
      description: `${mixed} word(s) mixing Latin with Cyrillic/Greek letters`,
    });
  }

  if (core.tagSpan) {
    signals.push({
      kind: "tag_characters",
      count: core.tagText.length,
      description: "Unicode tag characters (invisible 'ASCII smuggling') present",
      rawSpan: core.tagSpan,
    });
    if (core.tagText.trim().length > 0) {
      const tagNorm = normalizeCore(core.tagText, false);
      variants.push(
        view(
          "tag_decoded",
          `${labelPrefix}tag_decoded`,
          tagNorm.text,
          null,
          core.tagSpan,
          depth + 1,
        ),
      );
    }
  }

  if (SPACED_RUN_HINT.test(raw)) {
    const spaced = normalizeCore(raw, true);
    const d = despace(spaced.text, spaced.map);
    if (d && d.text !== core.text) {
      variants.push(view("despaced", `${labelPrefix}despaced`, d.text, d.map, fullSpan, depth));
    }
  }

  const leet = deleet(core.text);
  if (leet !== null)
    variants.push(view("leet", `${labelPrefix}leet`, leet, core.map, fullSpan, depth));

  if (/\brot[\s-]?13\b|\bcaesar\b/.test(core.text)) {
    signals.push({
      kind: "rot13_hint",
      count: 1,
      description: "content references ROT13/Caesar encoding",
    });
    variants.push(
      view("rot13", `${labelPrefix}rot13`, rot13(core.text), core.map, fullSpan, depth),
    );
  }

  if (depth < maxDepth) {
    const payloads = findEncodedPayloads(raw, maxDecoded);
    for (const p of payloads) {
      const label = `${labelPrefix}${p.kind}`;
      const nested = normalizeText(
        p.text,
        { ...options, maxDecodedVariants: Math.max(1, Math.floor(maxDecoded / 2)) },
        depth + 1,
        `${label}>`,
      );
      variants.push({ ...nested.primary, kind: p.kind, label, map: null, rawSpan: p.rawSpan });
      for (const v of nested.variants) variants.push({ ...v, map: null, rawSpan: p.rawSpan });
      signals.push({
        kind: "encoded_payload",
        count: 1,
        description: `${p.kind} payload decoding to text (${p.text.length} chars)`,
        rawSpan: p.rawSpan,
      });
    }
  }

  return { raw, primary, variants, signals };
}

/** Maps a [start, end) range in a view back to raw-content offsets. */
export function toRawSpan(view: TextView, start: number, end: number, raw: string): EvidenceSpan {
  if (!view.map) return { ...view.rawSpan };
  const s = view.map[Math.max(0, Math.min(start, view.map.length - 1))] ?? 0;
  const lastIdx = Math.max(start, end - 1);
  const lastRaw = view.map[Math.max(0, Math.min(lastIdx, view.map.length - 1))] ?? s;
  const cp = raw.codePointAt(lastRaw) ?? 0;
  const e = Math.min(raw.length, lastRaw + (cp > 0xffff ? 2 : 1));
  return { start: s, end: Math.max(s, e) };
}

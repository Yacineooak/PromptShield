import type { EvidenceSpan } from "../types/detection";

export type VariantKind =
  | "primary"
  | "despaced"
  | "leet"
  | "rot13"
  | "tag_decoded"
  | "base64"
  | "hex"
  | "url"
  | "escape"
  | "binary"
  | "html_entity";

export interface Token {
  /** Normalized token text (lowercase, folded). */
  text: string;
  /** Light-stemmed form used for rule matching. */
  stem: string;
  /** Offsets into the owning view's `text`. */
  start: number;
  end: number;
  /** Sentence index (proximity patterns do not cross sentences by default). */
  sentence: number;
}

/** One normalized representation of a segment's content. */
export interface TextView {
  kind: VariantKind;
  /** Chain of decoders for nested variants, e.g. "base64>hex". */
  label: string;
  text: string;
  /**
   * text index → raw index of the code point that produced the character.
   * Null for decoded views, whose matches map to `rawSpan` as a whole.
   */
  map: Int32Array | null;
  /** Region of the raw content this view represents. */
  rawSpan: EvidenceSpan;
  tokens: Token[];
  depth: number;
}

export type ObfuscationKind =
  | "invisible_characters"
  | "bidi_controls"
  | "tag_characters"
  | "confusables"
  | "mixed_script"
  | "combining_marks"
  | "encoded_payload"
  | "character_spacing"
  | "leetspeak"
  | "rot13_hint";

export interface ObfuscationSignal {
  kind: ObfuscationKind;
  count: number;
  description: string;
  rawSpan?: EvidenceSpan;
}

export interface NormalizedText {
  raw: string;
  primary: TextView;
  /** Secondary views (despaced, leet, decoded payloads…). */
  variants: TextView[];
  signals: ObfuscationSignal[];
}

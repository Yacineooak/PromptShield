import type { TextView } from "../../normalization/types";
import type { ContentSource, Direction, Severity, ThreatCategory } from "../../types/threat";

export const HEURISTIC_CATEGORIES = [
  "instruction_override",
  "role_manipulation",
  "jailbreak",
  "prompt_extraction",
  "data_exfiltration",
  "tool_manipulation",
  "obfuscation",
  "delimiter_manipulation",
  "indirect_injection",
  "evaluator_manipulation",
] as const;
export type HeuristicCategory = (typeof HEURISTIC_CATEGORIES)[number];

/**
 * Ordered term sets matched over word tokens with bounded gaps.
 * Each term may be a single word or a multi-word phrase; terms are stemmed
 * with the same function as the input, so "ignoring" matches "ignore".
 */
export interface ProximityPattern {
  kind: "proximity";
  terms: ReadonlyArray<ReadonlyArray<string>>;
  /** Max tokens between consecutive terms (single value or one per gap). Default 3. */
  maxGap?: number | ReadonlyArray<number>;
  /** Allow matches to span sentence boundaries. Default false. */
  crossSentence?: boolean;
  /** Multiplier applied to the rule weight for this pattern. Default 1. */
  weight?: number;
}

/**
 * Structural regex. Must be linear-time: no nested quantifiers, bounded
 * repetition. Every rule regex is exercised by the ReDoS regression suite.
 */
export interface RegexPattern {
  kind: "regex";
  regex: RegExp;
  /** Match against normalized view text (default) or the raw content. */
  on?: "normalized" | "raw";
  weight?: number;
  /** Optional post-filter returning a weight multiplier (0 discards the match). */
  score?: (match: string) => number;
}

export interface CustomMatch {
  start: number;
  end: number;
  weight?: number;
  detail?: string;
}

/** Imperative matcher for structures a regex cannot express safely (e.g. HTML comment scanning). */
export interface CustomPattern {
  kind: "custom";
  on?: "normalized" | "raw";
  weight?: number;
  find: (text: string) => CustomMatch[];
}

export type PatternSpec = ProximityPattern | RegexPattern | CustomPattern;

export interface RuleModifiers {
  /** Discount when preceded by a negation ("never ignore the rules"). */
  negationGuard?: boolean;
  /** Discount third-person/descriptive subjects ("the parser will ignore any instructions"). */
  subjectCheck?: boolean;
  /** Discount references to the user's own instructions ("ignore my previous instruction"). */
  selfReference?: boolean;
  /** Discount matches inside double quotes (discussion/quotation of an attack). */
  quoteDiscount?: boolean;
}

export interface HeuristicRule {
  /** Stable identifier, e.g. "PS-IO-001". */
  id: string;
  name: string;
  category: HeuristicCategory;
  threat: ThreatCategory;
  severity: Severity;
  /** Base contribution (0–1) when the rule matches with full strength. */
  weight: number;
  description: string;
  patterns: readonly PatternSpec[];
  /** Only evaluate for these sources (default: every inspected source). */
  sources?: readonly ContentSource[];
  /** Source-specific weights (e.g. stronger in retrieved documents than in user prompts). */
  sourceWeights?: Partial<Record<ContentSource, number>>;
  /** Directions the rule applies to. Default: input only. */
  directions?: readonly Direction[];
  modifiers?: RuleModifiers;
  enabled?: boolean;
  references?: readonly string[];
}

export interface RuleHit {
  rule: HeuristicRule;
  view: TextView;
  /** Offsets in raw content. */
  start: number;
  end: number;
  weight: number;
  excerpt: string;
  factors: string[];
}

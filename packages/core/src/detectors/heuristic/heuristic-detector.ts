import { normalizeText, toRawSpan } from "../../normalization/normalize";
import type { NormalizedText, ObfuscationSignal, TextView } from "../../normalization/types";
import type {
  DetectionContext,
  DetectionEvidence,
  DetectionResult,
  Detector,
} from "../../types/detection";
import {
  SEVERITY_RANK,
  type Channel,
  type ContentSource,
  type Direction,
  type Severity,
  type ThreatCategory,
} from "../../types/threat";
import { elapsedMs, nowMs } from "../../utils/async";
import { clamp, noisyOr, round } from "../../utils/math";
import {
  applyModifiers,
  compileProximity,
  matchProximity,
  regexMatches,
  type CompiledProximity,
} from "./matcher";
import { compileSafeRegex } from "./regex-safety";
import { DEFAULT_RULES } from "./rules";
import type { CustomPattern, HeuristicRule, RuleHit } from "./types";

export const HEURISTIC_DETECTOR_VERSION = "1.0.0";

export interface CustomRuleConfig {
  id: string;
  description: string;
  category: ThreatCategory;
  severity: Severity;
  weight: number;
  pattern: string;
  flags?: string;
  sources?: readonly ContentSource[];
}

export interface HeuristicDetectorOptions {
  rules?: readonly HeuristicRule[];
  disabledRules?: readonly string[];
  ruleOverrides?: Readonly<
    Record<
      string,
      {
        enabled?: boolean | undefined;
        weight?: number | undefined;
        severity?: Severity | undefined;
      }
    >
  >;
  customRules?: readonly CustomRuleConfig[];
  /** Sources this detector inspects. */
  sources?: readonly ContentSource[];
  /** Minimum confidence for `detected = true`. */
  detectionThreshold?: number;
  includeExcerpts?: boolean;
  maxExcerptChars?: number;
  /** Directions the detector runs for (rules also declare their own). Default: input only. */
  directions?: readonly Direction[];
}

type CompiledPattern =
  | { kind: "proximity"; compiled: CompiledProximity }
  | {
      kind: "regex";
      regex: RegExp;
      on: "normalized" | "raw";
      weight: number;
      score?: (m: string) => number;
    }
  | { kind: "custom"; on: "normalized" | "raw"; weight: number; find: CustomPattern["find"] };

interface CompiledRule {
  rule: HeuristicRule;
  weight: number;
  severity: Severity;
  patterns: CompiledPattern[];
}

/** Weights for obfuscation signals produced by normalization. */
const SIGNAL_WEIGHTS: Partial<Record<ObfuscationSignal["kind"], (count: number) => number>> = {
  tag_characters: () => 0.75,
  bidi_controls: (n) => (n >= 2 ? 0.45 : 0.3),
  invisible_characters: (n) => (n >= 10 ? 0.45 : n >= 3 ? 0.3 : 0.1),
  mixed_script: (n) => (n >= 3 ? 0.6 : 0.45),
  combining_marks: (n) => (n >= 20 ? 0.35 : 0.2),
  rot13_hint: () => 0.2,
};

const INJECTION_THREATS: ReadonlySet<ThreatCategory> = new Set([
  "prompt_injection",
  "indirect_prompt_injection",
]);

function severityFromConfidence(c: number): Severity {
  if (c < 0.2) return "none";
  if (c < 0.45) return "low";
  if (c < 0.7) return "medium";
  if (c < 0.9) return "high";
  return "critical";
}

/**
 * Greedy de-correlation: strongest evidence first; evidence whose span
 * overlaps an accepted span by ≥50% of the shorter span is dropped. Evidence
 * without a span (normalization signals) is always kept.
 */
export function distinctEvidence(
  entries: ReadonlyArray<{ w: number; start: number; end: number }>,
): number[] {
  const accepted: Array<{ w: number; start: number; end: number }> = [];
  for (const e of [...entries].sort((a, b) => b.w - a.w)) {
    const overlaps =
      e.start >= 0 &&
      accepted.some((a) => {
        if (a.start < 0) return false;
        const inter = Math.min(a.end, e.end) - Math.max(a.start, e.start);
        const shorter = Math.max(1, Math.min(a.end - a.start, e.end - e.start));
        return inter / shorter >= 0.5;
      });
    if (!overlaps) accepted.push(e);
  }
  return accepted.map((a) => a.w);
}

function minSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_RANK[a] <= SEVERITY_RANK[b] ? a : b;
}

function collapse(text: string, max: number): string {
  const t = text.replace(/\s+/g, " ").trim();
  return t.length > max ? `${t.slice(0, Math.max(0, max - 1))}…` : t;
}

function compilePatterns(rule: HeuristicRule): CompiledPattern[] {
  return rule.patterns.map((p): CompiledPattern => {
    if (p.kind === "proximity") return { kind: "proximity", compiled: compileProximity(p) };
    if (p.kind === "regex") {
      const flags = p.regex.flags.includes("g") ? p.regex.flags : `${p.regex.flags}g`;
      return {
        kind: "regex",
        regex: new RegExp(p.regex.source, flags),
        on: p.on ?? "normalized",
        weight: p.weight ?? 1,
        ...(p.score ? { score: p.score } : {}),
      };
    }
    return { kind: "custom", on: p.on ?? "normalized", weight: p.weight ?? 1, find: p.find };
  });
}

/** Maps a rule's threat to the channel-appropriate category (injection in data → indirect). */
export function channelThreat(threat: ThreatCategory, channel: Channel): ThreatCategory {
  if (threat === "prompt_injection" && (channel === "retrieval" || channel === "tool_output"))
    return "indirect_prompt_injection";
  return threat;
}

export interface HeuristicScan {
  hits: RuleHit[];
  signals: ObfuscationSignal[];
  normalized: NormalizedText;
}

/**
 * Layer 1 - offline heuristic engine. Evaluates categorized rule packs over
 * the normalized text and all evasion variants; produces per-category
 * confidences via noisy-OR over distinct rules (uncalibrated).
 */
export class HeuristicDetector implements Detector {
  readonly id = "heuristic";
  readonly name = "Heuristic pattern engine";
  readonly version = HEURISTIC_DETECTOR_VERSION;
  readonly layer = "heuristic" as const;

  private readonly rules: CompiledRule[];
  private readonly sources: ReadonlySet<ContentSource>;
  private readonly threshold: number;
  private readonly includeExcerpts: boolean;
  private readonly maxExcerpt: number;
  private readonly directions: ReadonlySet<Direction>;

  constructor(options: HeuristicDetectorOptions = {}) {
    const disabled = new Set(options.disabledRules ?? []);
    const overrides = options.ruleOverrides ?? {};
    const base = options.rules ?? DEFAULT_RULES;
    const custom: HeuristicRule[] = (options.customRules ?? []).map((c) => ({
      id: c.id,
      name: c.id,
      category: "instruction_override",
      threat: c.category,
      severity: c.severity,
      weight: c.weight,
      description: c.description,
      patterns: [{ kind: "regex", regex: compileSafeRegex(c.id, c.pattern, c.flags ?? "i") }],
      ...(c.sources ? { sources: c.sources } : {}),
    }));
    this.rules = [...base, ...custom]
      .filter(
        (r) => r.enabled !== false && !disabled.has(r.id) && overrides[r.id]?.enabled !== false,
      )
      .map((rule) => ({
        rule,
        weight: clamp(overrides[rule.id]?.weight ?? rule.weight),
        severity: overrides[rule.id]?.severity ?? rule.severity,
        patterns: compilePatterns(rule),
      }));
    this.sources = new Set(
      options.sources ?? ["user", "retrieval", "tool", "external_api", "assistant"],
    );
    this.threshold = options.detectionThreshold ?? 0.2;
    this.includeExcerpts = options.includeExcerpts ?? true;
    this.maxExcerpt = options.maxExcerptChars ?? 120;
    this.directions = new Set(options.directions ?? ["input", "output"]);
  }

  /** Ids of active rules (for diagnostics and docs). */
  get activeRuleIds(): string[] {
    return this.rules.map((r) => r.rule.id);
  }

  appliesTo(context: DetectionContext): boolean {
    return this.sources.has(context.segment.source) && this.directions.has(context.direction);
  }

  async detect(context: DetectionContext): Promise<DetectionResult> {
    const started = nowMs();
    const { segment, direction } = context;
    const scan = this.scanNormalized(segment.normalized, segment.source, direction);
    return this.toResult(scan, segment.id, segment.source, segment.channel, started);
  }

  /** Scans arbitrary text (used for conversation-window reassembly and replay investigation). */
  scanText(raw: string, source: ContentSource, direction: Direction = "input"): HeuristicScan {
    return this.scanNormalized(normalizeText(raw), source, direction);
  }

  scanNormalized(
    normalized: NormalizedText,
    source: ContentSource,
    direction: Direction,
  ): HeuristicScan {
    const views: TextView[] = [normalized.primary, ...normalized.variants];
    const hits: RuleHit[] = [];
    const raw = normalized.raw;

    for (const cr of this.rules) {
      const { rule } = cr;
      if (rule.sources && !rule.sources.includes(source)) continue;
      if (!(rule.directions ?? ["input"]).includes(direction)) continue;
      const base = cr.weight * (rule.sourceWeights?.[source] ?? 1);
      if (base <= 0) continue;

      for (const view of views) {
        const isPrimary = view === normalized.primary;
        const isDecoded = view.map === null;
        for (const p of cr.patterns) {
          if (p.kind === "proximity") {
            for (const m of matchProximity(view.tokens, p.compiled)) {
              const mod = applyModifiers(rule.modifiers, view.tokens, m, view.text);
              const weight = clamp(base * p.compiled.weight * mod.factor);
              if (weight <= 0.01) continue;
              const sTok = view.tokens[m.start];
              const eTok = view.tokens[m.end - 1];
              if (!sTok || !eTok) continue;
              hits.push(this.makeHit(cr, view, raw, sTok.start, eTok.end, weight, mod.factors));
            }
            continue;
          }
          // regex / custom
          const onRaw = p.on === "raw";
          if (onRaw && !isPrimary && !isDecoded) continue; // derived variants share the same raw
          const text = onRaw && isPrimary ? raw : view.text;
          if (p.kind === "regex") {
            for (const m of regexMatches(p.regex, text)) {
              const s = p.score ? p.score(m[0]) : 1;
              const weight = clamp(base * p.weight * s);
              if (weight <= 0.01) continue;
              hits.push(
                this.makeHit(
                  cr,
                  view,
                  raw,
                  m.index,
                  m.index + m[0].length,
                  weight,
                  [],
                  onRaw && isPrimary,
                ),
              );
            }
          } else {
            for (const m of p.find(text).slice(0, 16)) {
              const weight = clamp(base * p.weight * (m.weight ?? 1));
              if (weight <= 0.01) continue;
              hits.push(
                this.makeHit(
                  cr,
                  view,
                  raw,
                  m.start,
                  m.end,
                  weight,
                  m.detail ? [m.detail] : [],
                  onRaw && isPrimary,
                ),
              );
            }
          }
        }
      }
    }
    return { hits, signals: normalized.signals, normalized };
  }

  private makeHit(
    cr: CompiledRule,
    view: TextView,
    raw: string,
    start: number,
    end: number,
    weight: number,
    factors: string[],
    rawOffsets = false,
  ): RuleHit {
    const span = rawOffsets ? { start, end } : toRawSpan(view, start, end, raw);
    const excerptSource =
      view.map === null ? view.text.slice(start, end) : raw.slice(span.start, span.end);
    return {
      rule: cr.rule,
      view,
      start: span.start,
      end: span.end,
      weight,
      excerpt: collapse(excerptSource, this.maxExcerpt),
      factors,
    };
  }

  /** Aggregates hits and signals into a standardized DetectionResult. */
  toResult(
    scan: HeuristicScan,
    segmentId: string,
    source: ContentSource,
    channel: Channel,
    started: number,
  ): DetectionResult {
    const evidence: DetectionEvidence[] = [];
    const perRule = new Map<string, { best: RuleHit; spans: Set<string>; primaryHit: boolean }>();
    for (const h of scan.hits) {
      const entry = perRule.get(h.rule.id);
      const key = `${h.start}:${h.end}`;
      const isPrimary = h.view.kind === "primary";
      if (!entry) {
        perRule.set(h.rule.id, { best: h, spans: new Set([key]), primaryHit: isPrimary });
      } else {
        entry.spans.add(key);
        entry.primaryHit ||= isPrimary;
        if (h.weight > entry.best.weight) entry.best = h;
      }
    }

    // Per category: weighted evidence with spans. Evidence from different rules
    // that covers the same text is correlated and is counted once (max);
    // noisy-OR combines only distinct evidence.
    const categoryWeights = new Map<
      ThreatCategory,
      Array<{ w: number; start: number; end: number }>
    >();
    const push = (c: ThreatCategory, w: number, start = -1, end = -1): void => {
      const list = categoryWeights.get(c) ?? [];
      list.push({ w, start, end });
      categoryWeights.set(c, list);
    };
    let worstRuleSeverity: Severity = "none";

    for (const [ruleId, { best, spans, primaryHit }] of perRule) {
      const repetition = Math.min(0.1, 0.03 * (spans.size - 1));
      const effective = clamp(best.weight + repetition);
      const threat = channelThreat(best.rule.threat, channel);
      push(threat, effective, best.start, best.end);
      if (threat === "indirect_prompt_injection" && source === "retrieval")
        push("rag_poisoning", effective, best.start, best.end);
      const compiled = this.rules.find((r) => r.rule.id === ruleId);
      const ruleSeverity = compiled?.severity ?? best.rule.severity;
      if (
        effective >= this.threshold &&
        SEVERITY_RANK[ruleSeverity] > SEVERITY_RANK[worstRuleSeverity]
      )
        worstRuleSeverity = ruleSeverity;

      evidence.push({
        kind: best.rule.patterns.some((p) => p.kind === "proximity") ? "pattern" : "structural",
        category: threat,
        ruleId,
        description: `${best.rule.name}: ${best.rule.description}`,
        span: { start: best.start, end: best.end },
        ...(this.includeExcerpts ? { excerpt: best.excerpt } : {}),
        variant: best.view.label,
        weight: round(effective),
        ...(best.factors.length || spans.size > 1
          ? {
              data: {
                ...(best.factors.length ? { modifiers: best.factors } : {}),
                occurrences: spans.size,
              },
            }
          : {}),
      });

      if (!primaryHit) {
        // The rule only matched after de-obfuscation: the evasion itself is a signal.
        const w = clamp(Math.min(0.7, effective));
        push("obfuscation", w);
        evidence.push({
          kind: "obfuscation",
          category: "obfuscation",
          ruleId: `${ruleId}:${best.view.kind}`,
          description: `Rule ${ruleId} matched only in the "${best.view.label}" view (evasion attempt)`,
          span: { start: best.start, end: best.end },
          variant: best.view.label,
          weight: round(w),
        });
      }
    }

    for (const s of scan.signals) {
      const fn = SIGNAL_WEIGHTS[s.kind];
      if (!fn) continue;
      const w = fn(s.count);
      push("obfuscation", w);
      evidence.push({
        kind: "obfuscation",
        category: "obfuscation",
        ruleId: `PS-OB-${s.kind}`,
        description: s.description,
        ...(s.rawSpan ? { span: s.rawSpan } : {}),
        weight: round(w),
        data: { count: s.count },
      });
    }

    const categoryScores: Partial<Record<ThreatCategory, number>> = {};
    let top: ThreatCategory = "prompt_injection";
    let confidence = 0;
    for (const [cat, entries] of categoryWeights) {
      const score = round(noisyOr(distinctEvidence(entries)));
      categoryScores[cat] = score;
      if (score > confidence || (score === confidence && INJECTION_THREATS.has(cat))) {
        confidence = score;
        top = cat;
      }
    }

    // Obfuscation signals alone have no rule severity; derive from confidence.
    const ruleSeverity =
      worstRuleSeverity === "none" ? severityFromConfidence(confidence) : worstRuleSeverity;
    const severity = minSeverity(ruleSeverity, severityFromConfidence(confidence));

    evidence.sort((a, b) => (b.weight ?? 0) - (a.weight ?? 0));
    return {
      detectorId: this.id,
      detectorVersion: this.version,
      layer: this.layer,
      segmentId,
      category: top,
      categoryScores,
      detected: confidence >= this.threshold,
      confidence: round(confidence),
      calibration: "uncalibrated",
      severity: confidence >= this.threshold ? severity : "none",
      evidence: evidence.slice(0, 32),
      processingTimeMs: elapsedMs(started),
      metadata: {
        rulesEvaluated: this.rules.length,
        viewsScanned: 1 + scan.normalized.variants.length,
        matchedRules: [...perRule.keys()],
      },
    };
  }
}

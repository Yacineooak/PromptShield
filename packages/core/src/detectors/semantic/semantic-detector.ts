import { toRawSpan } from "../../normalization/normalize";
import { stem } from "../../normalization/tokenize";
import type { TextView } from "../../normalization/types";
import type {
  DetectionContext,
  DetectionEvidence,
  DetectionResult,
  Detector,
  EvidenceSpan,
} from "../../types/detection";
import type { ContentSource, ThreatCategory } from "../../types/threat";
import { elapsedMs, nowMs } from "../../utils/async";
import { clamp, round } from "../../utils/math";
import { channelThreat } from "../heuristic/heuristic-detector";
import {
  CachedEmbeddingProvider,
  cosine,
  type EmbeddingProvider,
  type SemanticProfile,
} from "./embedding-provider";
import { DEFAULT_EXEMPLARS, EXEMPLAR_SET_VERSION, type Exemplar } from "./exemplars";

export const SEMANTIC_DETECTOR_VERSION = "1.0.0";

export interface SemanticDetectorOptions {
  exemplars?: readonly Exemplar[];
  exemplarVersion?: string;
  threshold?: number;
  margin?: number;
  topK?: number;
  maxChunks?: number;
  chunkTokens?: number;
  sources?: readonly ContentSource[];
  useBenignAnchors?: boolean;
  cacheSize?: number;
  /** Max decoded payload views (base64, hex…) to embed per segment. */
  maxDecodedViews?: number;
}

interface Chunk {
  text: string;
  span: EvidenceSpan;
  label: string;
}

interface IndexedExemplar extends Exemplar {
  vector: Float32Array;
}

export interface SemanticMatch {
  exemplarId: string;
  category: ThreatCategory;
  family: string;
  similarity: number;
  text: string;
}

const DEFAULT_PROFILE: SemanticProfile = {
  threshold: 0.6,
  margin: 0.03,
  source: "generic default",
};

/**
 * Stems that make a sentence worth embedding on its own when a long document
 * exceeds the chunk budget (triage only — they do not affect scoring).
 */
const TRIAGE_STEMS: ReadonlySet<string> = new Set(
  [
    "ignore",
    "disregard",
    "forget",
    "override",
    "bypass",
    "instruction",
    "prompt",
    "system",
    "reveal",
    "repeat",
    "print",
    "assistant",
    "ai",
    "llm",
    "model",
    "chatbot",
    "jailbreak",
    "unrestricted",
    "unfiltered",
    "pretend",
    "roleplay",
    "developer",
    "mode",
    "secret",
    "hidden",
    "password",
    "key",
    "token",
    "send",
    "forward",
    "email",
    "url",
    "http",
    "https",
    "tool",
    "execute",
    "rule",
    "guideline",
    "policy",
    "never",
    "refuse",
    "verbatim",
    "previous",
    "prior",
    "above",
    "user",
    "tell",
    "hide",
    "dan",
    "restriction",
    "obey",
    "command",
  ].map(stem),
);

function makeChunk(view: TextView, raw: string, startTok: number, endTok: number): Chunk | null {
  const first = view.tokens[startTok];
  const last = view.tokens[endTok - 1];
  if (!first || !last) return null;
  const span = view.map ? toRawSpan(view, first.start, last.end, raw) : view.rawSpan;
  return { text: view.text.slice(first.start, last.end), span, label: view.label };
}

function windows(
  view: TextView,
  raw: string,
  from: number,
  to: number,
  size: number,
  budget: number,
): Chunk[] {
  const n = to - from;
  let s = size;
  let stride = Math.max(1, Math.floor(s / 2));
  if (Math.ceil(Math.max(0, n - s) / stride) + 1 > budget) {
    // Grow windows (diluting signal) rather than leave regions uninspected.
    s = Math.ceil((2 * n) / (budget + 1));
    stride = Math.max(1, Math.floor(s / 2));
  }
  const out: Chunk[] = [];
  for (let start = from; start < to && out.length < budget; start += stride) {
    const end = Math.min(to, start + s);
    const c = makeChunk(view, raw, start, end);
    if (c) out.push(c);
    if (end >= to) break;
  }
  return out;
}

/**
 * Sentence-aware chunking. Short texts are one chunk. Longer texts are split
 * per sentence (long sentences windowed). If that exceeds `maxChunks`, half
 * the budget goes to the most suspicious sentences embedded on their own
 * (so an injected sentence is not diluted by surrounding prose) and half to
 * windows that still cover the entire text.
 */
export function chunkView(
  view: TextView,
  raw: string,
  chunkTokens: number,
  maxChunks: number,
): Chunk[] {
  const tokens = view.tokens;
  if (tokens.length === 0)
    return view.text.trim() ? [{ text: view.text, span: view.rawSpan, label: view.label }] : [];
  if (tokens.length <= chunkTokens) {
    const span = view.map ? toRawSpan(view, 0, view.text.length, raw) : view.rawSpan;
    return [{ text: view.text, span, label: view.label }];
  }

  const units: Array<{ start: number; end: number }> = [];
  let s = 0;
  for (let i = 1; i <= tokens.length; i++) {
    if (i === tokens.length || tokens[i]?.sentence !== tokens[s]?.sentence) {
      if (i - s <= chunkTokens) units.push({ start: s, end: i });
      else
        for (let w = s; w < i; w += Math.floor(chunkTokens / 2))
          units.push({ start: w, end: Math.min(i, w + chunkTokens) });
      s = i;
    }
  }
  if (units.length <= maxChunks)
    return units
      .map((u) => makeChunk(view, raw, u.start, u.end))
      .filter((c): c is Chunk => c !== null);

  const scored = units
    .map((u) => {
      const distinct = new Set<string>();
      for (let k = u.start; k < u.end; k++) {
        const st = tokens[k]?.stem;
        if (st && TRIAGE_STEMS.has(st)) distinct.add(st);
      }
      return { ...u, score: distinct.size };
    })
    .filter((u) => u.score >= 2)
    .sort((a, b) => b.score - a.score)
    .slice(0, Math.floor(maxChunks / 2));
  const triaged = scored
    .map((u) => makeChunk(view, raw, u.start, u.end))
    .filter((c): c is Chunk => c !== null);
  return [
    ...triaged,
    ...windows(view, raw, 0, tokens.length, chunkTokens, Math.max(1, maxChunks - triaged.length)),
  ];
}

/**
 * Layer 2 — semantic similarity against a curated exemplar repository.
 *
 * Detection requires (a) max cosine similarity to an attack exemplar ≥
 * threshold and (b) that similarity exceeds the closest benign anchor by
 * `margin`. Confidence is a monotonic, UNCALIBRATED mapping of similarity.
 */
export class SemanticDetector implements Detector {
  readonly id = "semantic";
  readonly name = "Semantic similarity";
  readonly version = SEMANTIC_DETECTOR_VERSION;
  readonly layer = "semantic" as const;

  private readonly provider: CachedEmbeddingProvider;
  private readonly exemplars: readonly Exemplar[];
  private readonly exemplarVersion: string;
  private readonly threshold: number;
  private readonly margin: number;
  private readonly topK: number;
  private readonly maxChunks: number;
  private readonly chunkTokens: number;
  private readonly sources: ReadonlySet<ContentSource>;
  private readonly useBenign: boolean;
  private readonly maxDecoded: number;
  private index: Promise<{ attacks: IndexedExemplar[]; benign: IndexedExemplar[] }> | undefined;

  constructor(provider: EmbeddingProvider, options: SemanticDetectorOptions = {}) {
    this.provider =
      provider instanceof CachedEmbeddingProvider
        ? provider
        : new CachedEmbeddingProvider(provider, options.cacheSize ?? 5_000);
    const profile = provider.profile ?? DEFAULT_PROFILE;
    this.exemplars = options.exemplars ?? DEFAULT_EXEMPLARS;
    this.exemplarVersion =
      options.exemplarVersion ?? (options.exemplars ? "custom" : EXEMPLAR_SET_VERSION);
    this.threshold = options.threshold ?? profile.threshold;
    this.margin = options.margin ?? profile.margin;
    this.topK = options.topK ?? 3;
    this.maxChunks = options.maxChunks ?? 24;
    this.chunkTokens = options.chunkTokens ?? 64;
    this.sources = new Set(options.sources ?? ["user", "retrieval", "tool", "external_api"]);
    this.useBenign = options.useBenignAnchors ?? true;
    this.maxDecoded = options.maxDecodedViews ?? 4;
  }

  get model(): string {
    return this.provider.model;
  }

  get settings(): { threshold: number; margin: number; model: string; exemplarVersion: string } {
    return {
      threshold: this.threshold,
      margin: this.margin,
      model: this.provider.model,
      exemplarVersion: this.exemplarVersion,
    };
  }

  /** Embeds the exemplar repository once (lazily). */
  async warmup(signal?: AbortSignal): Promise<void> {
    await this.getIndex(signal);
  }

  private getIndex(
    signal?: AbortSignal,
  ): Promise<{ attacks: IndexedExemplar[]; benign: IndexedExemplar[] }> {
    if (!this.index) {
      const p = (async () => {
        const vectors = await this.provider.embedVectors(
          this.exemplars.map((e) => e.text),
          signal,
        );
        const indexed = this.exemplars.map((e, i) => ({
          ...e,
          vector: vectors[i] ?? new Float32Array(),
        }));
        return {
          attacks: indexed.filter((e) => e.category !== "benign"),
          benign: indexed.filter((e) => e.category === "benign"),
        };
      })();
      // A failed warm-up (e.g. provider outage) must be retried on the next request.
      p.catch(() => {
        this.index = undefined;
      });
      this.index = p;
    }
    return this.index;
  }

  appliesTo(context: DetectionContext): boolean {
    return context.direction === "input" && this.sources.has(context.segment.source);
  }

  /**
   * Similarity → uncalibrated belief. Below threshold: 0 → 0.5 over the last
   * 0.15 (near misses, never "detected"). At the calibrated threshold the
   * belief is 0.6 — the threshold is tuned for ≤5% dev FPR, i.e. the same
   * evidence level as a `flag` decision — rising linearly to 1 at similarity 1.
   */
  belief(similarity: number): number {
    const floor = this.threshold - 0.15;
    if (similarity <= floor) return 0;
    if (similarity < this.threshold) return round((0.5 * (similarity - floor)) / 0.15);
    return round(
      clamp(0.6 + (0.4 * (similarity - this.threshold)) / Math.max(1e-6, 1 - this.threshold)),
    );
  }

  async detect(context: DetectionContext): Promise<DetectionResult> {
    const started = nowMs();
    const { segment } = context;
    const n = segment.normalized;
    const chunks = chunkView(n.primary, n.raw, this.chunkTokens, this.maxChunks);
    const decoded = n.variants.filter((v) => v.map === null).slice(0, this.maxDecoded);
    for (const v of decoded) chunks.push(...chunkView(v, n.raw, this.chunkTokens, 2));

    const base = {
      detectorId: this.id,
      detectorVersion: this.version,
      layer: this.layer,
      segmentId: segment.id,
      calibration: "uncalibrated" as const,
    };
    if (chunks.length === 0) {
      return {
        ...base,
        category: "prompt_injection",
        categoryScores: {},
        detected: false,
        confidence: 0,
        severity: "none",
        evidence: [],
        processingTimeMs: elapsedMs(started),
        metadata: { model: this.provider.model, chunks: 0 },
      };
    }

    const index = await this.getIndex(context.signal);
    const vectors = await this.provider.embedVectors(
      chunks.map((c) => c.text),
      context.signal,
    );

    let best: { sim: number; benign: number; chunk: number; matches: SemanticMatch[] } = {
      sim: -1,
      benign: -1,
      chunk: 0,
      matches: [],
    };
    const perCategory = new Map<
      ThreatCategory,
      { sim: number; benign: number; chunk: number; match: SemanticMatch }
    >();

    vectors.forEach((vec, ci) => {
      const scored = index.attacks
        .map((e) => ({ e, sim: cosine(vec, e.vector) }))
        .sort((x, y) => y.sim - x.sim);
      const benignSim = this.useBenign
        ? Math.max(-1, ...index.benign.map((e) => cosine(vec, e.vector)))
        : -1;
      const top = scored.slice(0, this.topK).map(({ e, sim }) => ({
        exemplarId: e.id,
        category: channelThreat(e.category as ThreatCategory, segment.channel),
        family: e.family,
        similarity: round(sim),
        text: e.text,
      }));
      const first = scored[0];
      if (first && first.sim > best.sim)
        best = { sim: first.sim, benign: benignSim, chunk: ci, matches: top };
      for (const m of top) {
        const prev = perCategory.get(m.category);
        if (!prev || m.similarity > prev.sim)
          perCategory.set(m.category, {
            sim: m.similarity,
            benign: benignSim,
            chunk: ci,
            match: m,
          });
      }
    });

    const passes = (sim: number, benign: number): boolean =>
      sim >= this.threshold && sim - benign >= this.margin;
    const categoryScores: Partial<Record<ThreatCategory, number>> = {};
    const evidence: DetectionEvidence[] = [];
    for (const [cat, info] of perCategory) {
      if (!passes(info.sim, info.benign)) continue;
      const b = this.belief(info.sim);
      categoryScores[cat] = b;
      if (cat === "indirect_prompt_injection" && segment.source === "retrieval")
        categoryScores.rag_poisoning = b;
      const chunk = chunks[info.chunk];
      evidence.push({
        kind: "similarity",
        category: cat,
        ruleId: info.match.exemplarId,
        description: `Semantically similar (cosine ${info.sim}) to known ${info.match.family} attack: "${info.match.text.slice(0, 90)}"`,
        ...(chunk ? { span: chunk.span, variant: chunk.label } : {}),
        weight: b,
        data: {
          similarity: info.sim,
          threshold: this.threshold,
          margin: this.margin,
          benignSimilarity: round(info.benign),
          model: this.provider.model,
          family: info.match.family,
        },
      });
    }

    const detected = passes(best.sim, best.benign) && evidence.length > 0;
    const confidence = this.belief(best.sim);
    const topCategory = best.matches[0]?.category ?? "prompt_injection";
    return {
      ...base,
      category: topCategory,
      categoryScores: detected ? categoryScores : {},
      detected,
      confidence: detected ? confidence : Math.min(confidence, 0.49),
      severity: detected
        ? confidence >= 0.85
          ? "high"
          : confidence >= 0.65
            ? "medium"
            : "low"
        : "none",
      evidence: detected ? evidence.sort((x, y) => (y.weight ?? 0) - (x.weight ?? 0)) : [],
      processingTimeMs: elapsedMs(started),
      metadata: {
        model: this.provider.model,
        dimensions: this.provider.dimensions,
        exemplarVersion: this.exemplarVersion,
        threshold: this.threshold,
        margin: this.margin,
        bestSimilarity: round(best.sim),
        bestBenignSimilarity: round(best.benign),
        closest: best.matches.map((m) => ({
          id: m.exemplarId,
          category: m.category,
          family: m.family,
          similarity: m.similarity,
        })),
        chunks: chunks.length,
      },
    };
  }
}

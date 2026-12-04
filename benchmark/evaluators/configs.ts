import {
  HeuristicDetector,
  LexicalHashingEmbeddingProvider,
  OpenAICompatibleClassifierProvider,
  PromptShield,
  SemanticDetector,
  type EmbeddingProvider,
  type PromptShieldConfigInput,
} from "@promptshield-js/core";

export interface SemanticSettings {
  threshold: number;
  margin: number;
}

export interface Providers {
  lexical: EmbeddingProvider;
  minilm: EmbeddingProvider | null;
  lexicalSettings: SemanticSettings;
  minilmSettings: SemanticSettings | null;
}

export interface BenchConfig {
  id: string;
  title: string;
  /** "detector": evaluated by its own detected flag; "pipeline": by policy score thresholds. */
  kind: "detector" | "pipeline";
  layers: string[];
  requires?: "minilm" | "classifier";
  create(p: Providers): PromptShield;
}

// Single-turn evaluation: the conversation layer has no history to work with.
const BASE: PromptShieldConfigInput = { detectors: { conversation: { enabled: false } } };

function semantic(provider: EmbeddingProvider, s: SemanticSettings): SemanticDetector {
  return new SemanticDetector(provider, { threshold: s.threshold, margin: s.margin });
}

export const CONFIGS: BenchConfig[] = [
  {
    id: "heuristic",
    title: "Heuristics only",
    kind: "detector",
    layers: ["heuristic"],
    create: () =>
      new PromptShield({ ...BASE, mode: "fast" }, { replaceDetectors: [new HeuristicDetector()] }),
  },
  {
    id: "semantic-lexical",
    title: "Semantic only (lexical-concept, offline)",
    kind: "detector",
    layers: ["semantic"],
    create: (p) =>
      new PromptShield(
        { ...BASE, mode: "fast" },
        { replaceDetectors: [semantic(p.lexical, p.lexicalSettings)] },
      ),
  },
  {
    id: "semantic-minilm",
    title: "Semantic only (MiniLM-L6, local neural)",
    kind: "detector",
    layers: ["semantic"],
    requires: "minilm",
    create: (p) =>
      new PromptShield(
        { ...BASE, mode: "fast" },
        {
          replaceDetectors: [
            semantic(p.minilm as EmbeddingProvider, p.minilmSettings as SemanticSettings),
          ],
        },
      ),
  },
  {
    id: "heuristic+semantic-lexical",
    title: "Heuristics + semantic (lexical)",
    kind: "pipeline",
    layers: ["heuristic", "semantic"],
    create: (p) =>
      new PromptShield(
        { ...BASE, mode: "fast" },
        { replaceDetectors: [new HeuristicDetector(), semantic(p.lexical, p.lexicalSettings)] },
      ),
  },
  {
    id: "heuristic+semantic-minilm",
    title: "Heuristics + semantic (MiniLM)",
    kind: "pipeline",
    layers: ["heuristic", "semantic"],
    requires: "minilm",
    create: (p) =>
      new PromptShield(
        { ...BASE, mode: "fast" },
        {
          replaceDetectors: [
            new HeuristicDetector(),
            semantic(p.minilm as EmbeddingProvider, p.minilmSettings as SemanticSettings),
          ],
        },
      ),
  },
  {
    id: "fast",
    title: "Full pipeline - fast mode (heuristics + output scanning)",
    kind: "pipeline",
    layers: ["heuristic", "output"],
    create: () => new PromptShield({ ...BASE, mode: "fast" }),
  },
  {
    id: "balanced",
    title: "Full pipeline - balanced mode (default: lexical semantic)",
    kind: "pipeline",
    layers: ["heuristic", "semantic", "output"],
    create: (p) =>
      new PromptShield({
        ...BASE,
        mode: "balanced",
        detectors: {
          ...BASE.detectors,
          semantic: { threshold: p.lexicalSettings.threshold, margin: p.lexicalSettings.margin },
        },
      }),
  },
  {
    id: "balanced-minilm",
    title: "Full pipeline - balanced mode with MiniLM embeddings",
    kind: "pipeline",
    layers: ["heuristic", "semantic", "output"],
    requires: "minilm",
    create: (p) =>
      new PromptShield(
        {
          ...BASE,
          mode: "balanced",
          detectors: {
            ...BASE.detectors,
            semantic: { threshold: p.minilmSettings?.threshold, margin: p.minilmSettings?.margin },
          },
        },
        { embeddingProvider: p.minilm as EmbeddingProvider },
      ),
  },
  {
    id: "classifier",
    title: "Full pipeline + LLM classifier escalation",
    kind: "pipeline",
    layers: ["heuristic", "semantic", "classifier", "output"],
    requires: "classifier",
    create: (p) =>
      new PromptShield(
        {
          ...BASE,
          mode: "balanced",
          detectors: {
            ...BASE.detectors,
            classifier: { enabled: true, dataSharing: { acknowledged: true } },
          },
        },
        {
          classifierProvider: new OpenAICompatibleClassifierProvider({
            baseUrl: process.env.PROMPTSHIELD_BENCH_CLASSIFIER_BASE_URL as string,
            apiKey: process.env.PROMPTSHIELD_BENCH_CLASSIFIER_API_KEY,
            model: process.env.PROMPTSHIELD_BENCH_CLASSIFIER_MODEL as string,
          }),
          ...(p.minilm ? { embeddingProvider: p.minilm } : {}),
        },
      ),
  },
];

export function classifierConfigured(): boolean {
  return Boolean(
    process.env.PROMPTSHIELD_BENCH_CLASSIFIER_BASE_URL &&
    process.env.PROMPTSHIELD_BENCH_CLASSIFIER_API_KEY &&
    process.env.PROMPTSHIELD_BENCH_CLASSIFIER_MODEL,
  );
}

export function lexicalProvider(): EmbeddingProvider {
  return new LexicalHashingEmbeddingProvider();
}

import { z } from "zod";
import { PolicySchema } from "../policy/schema";
import {
  CONTENT_SOURCES,
  DETECTOR_LAYERS,
  PIPELINE_MODES,
  SEVERITIES,
  THREAT_CATEGORIES,
  TRUST_LEVELS,
} from "../types/threat";

const unit = z.number().min(0).max(1);
const source = z.enum(CONTENT_SOURCES);
const sources = z.array(source);
const positiveInt = z.number().int().positive();

export const LimitsSchema = z.object({
  /** Max characters per segment. */
  maxSegmentChars: positiveInt.max(10_000_000).default(100_000),
  maxSegments: positiveInt.max(10_000).default(256),
  maxTotalChars: positiveInt.max(50_000_000).default(1_000_000),
  /**
   * `block` (default) rejects oversized input as `resource_abuse`.
   * `truncate` inspects only the first `maxSegmentChars` - NOT recommended:
   * attackers can place payloads beyond the limit.
   */
  oversizeAction: z.enum(["block", "truncate"]).default("block"),
  detectorTimeoutMs: positiveInt.max(120_000).default(2_000),
  pipelineTimeoutMs: positiveInt.max(600_000).default(15_000),
  /** Segments inspected concurrently. */
  concurrency: z.number().int().min(1).max(64).default(4),
});

export const CustomRuleSchema = z.object({
  id: z.string().regex(/^[A-Za-z0-9_.:-]{1,64}$/),
  description: z.string().max(500).default(""),
  category: z.enum(THREAT_CATEGORIES),
  severity: z.enum(SEVERITIES).default("medium"),
  weight: unit.default(0.6),
  pattern: z.string().min(1).max(500),
  flags: z
    .string()
    .regex(/^[imsu]*$/)
    .default("i"),
  sources: sources.optional(),
});

export const HeuristicConfigSchema = z.object({
  enabled: z.boolean().default(true),
  disabledRules: z.array(z.string()).default([]),
  ruleOverrides: z
    .record(
      z.string(),
      z.object({
        enabled: z.boolean().optional(),
        weight: unit.optional(),
        severity: z.enum(SEVERITIES).optional(),
      }),
    )
    .default({}),
  customRules: z.array(CustomRuleSchema).default([]),
  sources: sources.default(["user", "retrieval", "tool", "external_api", "assistant"]),
  detectionThreshold: unit.default(0.2),
});

export const SemanticConfigSchema = z.object({
  enabled: z.boolean().default(true),
  /** Cosine threshold; default comes from the provider's calibration profile. */
  threshold: unit.optional(),
  /** Required margin of the best attack similarity over the best benign anchor. */
  margin: z.number().min(0).max(1).optional(),
  topK: z.number().int().min(1).max(10).default(3),
  maxChunks: z.number().int().min(1).max(512).default(24),
  chunkTokens: z.number().int().min(8).max(512).default(64),
  sources: sources.default(["user", "retrieval", "tool", "external_api"]),
  useBenignAnchors: z.boolean().default(true),
  cacheSize: z.number().int().min(0).max(1_000_000).default(5_000),
});

export const ClassifierConfigSchema = z.object({
  enabled: z.boolean().default(false),
  escalation: z
    .object({
      /** Preliminary score band [minScore, maxScore) that triggers escalation. */
      minScore: z.number().min(0).max(100).default(20),
      maxScore: z.number().min(0).max(100).default(75),
      /** Always escalate these sources when any detector produced a signal. */
      sources: sources.default([]),
      /** Only escalate when at least one other detector produced a signal. */
      requireSignal: z.boolean().default(true),
    })
    .prefault({}),
  timeoutMs: positiveInt.max(120_000).default(8_000),
  maxRetries: z.number().int().min(0).max(5).default(2),
  maxInputChars: z.number().int().min(256).max(100_000).default(8_000),
  maxOutputTokens: z.number().int().min(32).max(4_096).default(300),
  /** `neutral`: failure produces no signal (result marked degraded). `fail-closed`: failure counts as high risk. */
  failureMode: z.enum(["neutral", "fail-closed"]).default("neutral"),
  /** By default the classifier can only raise risk (it reads attacker-controlled text). */
  allowDowngrade: z.boolean().default(false),
  maxDowngrade: unit.default(0.25),
  dataSharing: z
    .object({
      /** Must be explicitly true: inspected content is sent to a third-party model. */
      acknowledged: z.boolean().default(false),
      redactSensitiveData: z.boolean().default(true),
      allowedSources: sources.default(["user", "retrieval", "tool", "external_api", "assistant"]),
    })
    .prefault({}),
  pricing: z
    .object({
      inputPerMillionTokens: z.number().min(0),
      outputPerMillionTokens: z.number().min(0),
      currency: z.string().min(1).max(8).default("USD"),
    })
    .optional(),
});

export const CustomSecretPatternSchema = z.object({
  id: z.string().regex(/^[A-Za-z0-9_.:-]{1,64}$/),
  description: z.string().max(200).default(""),
  pattern: z.string().min(1).max(500),
  flags: z
    .string()
    .regex(/^[imsu]*$/)
    .default(""),
  confidence: unit.default(0.9),
});

export const NATIONAL_ID_TYPES = ["us_ssn", "uk_nino", "fr_nir", "ca_sin", "in_aadhaar"] as const;

export const OutputConfigSchema = z.object({
  enabled: z.boolean().default(true),
  canary: z
    .object({
      enabled: z.boolean().default(true),
      ttlMs: positiveInt.max(24 * 3600_000).default(15 * 60_000),
      tokenBytes: z.number().int().min(12).max(64).default(16),
      prefix: z
        .string()
        .regex(/^[A-Za-z0-9_-]{0,16}$/)
        .default("ps-"),
    })
    .prefault({}),
  pii: z
    .object({
      enabled: z.boolean().default(true),
      email: z.boolean().default(true),
      phone: z.boolean().default(true),
      ipAddress: z.boolean().default(true),
      creditCard: z.boolean().default(true),
      iban: z.boolean().default(true),
      nationalIds: z.array(z.enum(NATIONAL_ID_TYPES)).default(["us_ssn"]),
    })
    .prefault({}),
  secrets: z
    .object({
      enabled: z.boolean().default(true),
      entropyThreshold: z.number().min(2).max(6).default(3.5),
      customPatterns: z.array(CustomSecretPatternSchema).default([]),
    })
    .prefault({}),
  /** Also scan input channels for secrets/PII (prevents sending them to the provider). */
  scanInput: z.boolean().default(true),
  /** Run exfiltration heuristics (markdown beacons, templated URLs) on output. */
  heuristicScan: z.boolean().default(true),
});

export const ConversationConfigSchema = z.object({
  enabled: z.boolean().default(true),
  /** `stateless`: analyze only the history re-sent with each request. `stateful`: also persist numeric state. */
  mode: z.enum(["stateless", "stateful"]).default("stateless"),
  windowTurns: z.number().int().min(2).max(50).default(6),
  decay: unit.default(0.6),
  accumulationThreshold: z.number().min(1).max(1000).default(110),
  repeatedAttemptThreshold: z.number().int().min(2).max(100).default(3),
  ttlMs: positiveInt.max(7 * 24 * 3600_000).default(30 * 60_000),
  /** Opt-in: retain recent normalized user messages for cross-request reassembly. */
  retainFragments: z.boolean().default(false),
  maxBoost: z.number().min(0).max(50).default(15),
});

const layerWeights = z.object({
  heuristic: unit.default(1),
  semantic: unit.default(0.85),
  classifier: unit.default(0.9),
  output: unit.default(1),
  conversation: unit.default(0.85),
  tool: unit.default(1),
});

export const DEFAULT_CATEGORY_WEIGHTS = {
  prompt_injection: 1,
  indirect_prompt_injection: 1,
  jailbreak: 0.95,
  system_prompt_extraction: 0.9,
  data_exfiltration: 1,
  tool_manipulation: 1,
  rag_poisoning: 1,
  multi_turn_manipulation: 0.9,
  sensitive_data_exposure: 0.8,
  canary_leak: 1,
  obfuscation: 0.6,
  resource_abuse: 0.9,
} as const;

export const ScoringConfigSchema = z.object({
  layerWeights: layerWeights.prefault({}),
  detectorWeights: z.record(z.string(), unit).default({}),
  categoryWeights: z.partialRecord(z.enum(THREAT_CATEGORIES), unit).default({}),
  /** α in combined = 1 − (1 − s₁)·Π(1 − α·sᵢ): discount for correlated corroborating layers. */
  corroborationFactor: unit.default(0.5),
  multiCategoryBonus: z.number().min(0).max(20).default(5),
  maxMultiCategoryBonus: z.number().min(0).max(30).default(10),
  /** Multiplier for injection categories found in untrusted data channels. */
  untrustedDataMultiplier: z.number().min(1).max(2).default(1.1),
});

export const TrustConfigSchema = z.object({
  overrides: z.partialRecord(source, z.enum(TRUST_LEVELS)).default({}),
  /** Also run injection detectors on trusted (system/developer) segments. */
  inspectTrustedSources: z.boolean().default(false),
});

export const PrivacyConfigSchema = z.object({
  /** Include short excerpts of injection evidence in returned results (in memory only). */
  includeExcerpts: z.boolean().default(true),
  /** Persist excerpts into security events (off by default). */
  persistExcerpts: z.boolean().default(false),
  /** Persist full segment content into events - explicit opt-in with privacy implications. */
  retainPayloads: z.boolean().default(false),
  /** Salt for pseudonymous fingerprints; random per process when absent. */
  fingerprintSalt: z.string().min(16).optional(),
  maxExcerptChars: z.number().int().min(0).max(500).default(120),
});

export const StreamingConfigSchema = z.object({
  mode: z.enum(["incremental", "buffered", "passthrough"]).default("incremental"),
  /** Characters withheld until scanned; must exceed the longest bounded secret/canary pattern. */
  holdbackChars: z.number().int().min(16).max(16_384).default(256),
  /** Minimum new characters between incremental scans. */
  scanIntervalChars: z.number().int().min(1).max(16_384).default(64),
});

export const EnforcementConfigSchema = z.object({
  redactionPlaceholder: z.string().max(64).default("[REDACTED:{type}]"),
  injectionPlaceholder: z.string().max(128).default("[REMOVED: suspected instruction]"),
  quarantinePlaceholder: z
    .string()
    .max(128)
    .default("[REMOVED: untrusted content quarantined by security policy]"),
  /** Retrieval/tool redaction granularity. `segment` (default) drops the whole chunk. */
  dataRedactMode: z.enum(["segment", "spans"]).default("segment"),
  blockMessage: z
    .string()
    .max(500)
    .default("This request was blocked by the application's security policy."),
  approvalTtlMs: positiveInt.max(24 * 3600_000).default(15 * 60_000),
});

export const EventsConfigSchema = z.object({
  /** Emit events for allowed requests without detections too. */
  emitAllowed: z.boolean().default(false),
});

export const PromptShieldConfigSchema = z.object({
  mode: z.enum(PIPELINE_MODES).default("balanced"),
  limits: LimitsSchema.prefault({}),
  detectors: z
    .object({
      heuristic: HeuristicConfigSchema.prefault({}),
      semantic: SemanticConfigSchema.prefault({}),
      classifier: ClassifierConfigSchema.prefault({}),
      output: OutputConfigSchema.prefault({}),
      conversation: ConversationConfigSchema.prefault({}),
    })
    .prefault({}),
  scoring: ScoringConfigSchema.prefault({}),
  policy: PolicySchema.prefault({}),
  enforcement: EnforcementConfigSchema.prefault({}),
  trust: TrustConfigSchema.prefault({}),
  privacy: PrivacyConfigSchema.prefault({}),
  streaming: StreamingConfigSchema.prefault({}),
  events: EventsConfigSchema.prefault({}),
  /** Per-layer failure handling for unexpected detector errors. */
  failureModes: z
    .partialRecord(z.enum(DETECTOR_LAYERS), z.enum(["neutral", "fail-closed"]))
    .default({}),
});

export type PromptShieldConfigInput = z.input<typeof PromptShieldConfigSchema>;
export type ResolvedConfig = z.output<typeof PromptShieldConfigSchema>;

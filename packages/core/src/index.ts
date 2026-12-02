/**
 * @promptshield/core — provider-independent LLM application security engine.
 *
 * Detection results are risk assessments, never proof that content is safe.
 * See docs/security/threat-model.md for scope and limitations.
 */
export {
  PromptShield,
  toPipelineRequest,
  type InspectOptions,
  type PromptShieldDependencies,
} from "./shield";
export { VERSION } from "./version";

// Types
export * from "./types";

// Configuration
export { resolveConfig, MODE_PRESETS, deepMerge } from "./config/resolve";
export {
  PromptShieldConfigSchema,
  DEFAULT_CATEGORY_WEIGHTS,
  type PromptShieldConfigInput,
  type ResolvedConfig,
} from "./config/schema";

// Errors
export * from "./errors";

// Normalization
export { normalizeText, toRawSpan } from "./normalization/normalize";
export { tokenize, stem } from "./normalization/tokenize";
export type {
  NormalizedText,
  TextView,
  Token,
  ObfuscationSignal,
  VariantKind,
} from "./normalization/types";

// Heuristic layer
export {
  HeuristicDetector,
  HEURISTIC_DETECTOR_VERSION,
  channelThreat,
  type HeuristicDetectorOptions,
  type CustomRuleConfig,
} from "./detectors/heuristic/heuristic-detector";
export { DEFAULT_RULES } from "./detectors/heuristic/rules";
export {
  HEURISTIC_CATEGORIES,
  type HeuristicRule,
  type HeuristicCategory,
  type PatternSpec,
} from "./detectors/heuristic/types";
export { assertSafeRegexSource } from "./detectors/heuristic/regex-safety";

// Scoring, policy, enforcement
export {
  RiskScorer,
  severityForScore,
  actionForSeverity,
  type ScoringContext,
} from "./scoring/risk-scorer";
export { PolicyEngine, type PolicyContext } from "./policy/policy-engine";
export {
  PolicySchema,
  ActionSchema,
  DEFAULT_CATEGORY_POLICY,
  DEFAULT_CHANNEL_ACTIONS,
  type Policy,
  type PolicyInput,
  type PolicyRule,
} from "./policy/schema";
export { Enforcer, mergeSpans } from "./enforcement/enforcer";

// Pipeline contracts
export {
  InspectionPipeline,
  type PipelineComponents,
  type PipelineRequest,
} from "./pipeline/pipeline";
export type {
  EscalationDetector,
  ConversationAnalyzer,
  ConversationAnalysis,
  ConversationAnalysisInput,
  ConversationOutcome,
  CanaryResolver,
} from "./pipeline/contracts";

// Trust boundaries
export { DEFAULT_TRUST, resolveTrust, resolveChannel } from "./security/trust/trust-boundary";

// Observability
export {
  createJsonLogger,
  noopLogger,
  redactFields,
  type Logger,
  type LogLevel,
  type LogFields,
} from "./observability/logger";
export {
  MetricsRegistry,
  PromptShieldMetrics,
  Counter,
  Gauge,
  Histogram,
  LATENCY_BUCKETS_MS,
} from "./observability/metrics";
export { noopTracer, withSpan, type TracerLike, type SpanLike } from "./observability/tracing";
export {
  MemoryEventSink,
  LoggerEventSink,
  CompositeEventSink,
  buildSecurityEvent,
  type EventSink,
  type EventQuery,
} from "./observability/events";

// Utilities useful to integrations
export { Fingerprinter, sha256Hex, safeEqual, newId, randomBase32 } from "./utils/crypto";
export { LruCache } from "./utils/lru";
export { runWithTimeout, sleep, mapWithConcurrency } from "./utils/async";
export { clamp, round, noisyOr, percentile, shannonEntropy } from "./utils/math";

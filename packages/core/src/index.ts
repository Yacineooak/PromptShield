/**
 * @promptshield-js/core - provider-independent LLM application security engine.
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

// Semantic layer
export {
  CachedEmbeddingProvider,
  cosine,
  l2normalize,
  type EmbeddingProvider,
  type SemanticProfile,
} from "./detectors/semantic/embedding-provider";
export { LexicalHashingEmbeddingProvider } from "./detectors/semantic/lexical-provider";
export {
  OpenAICompatibleEmbeddingProvider,
  type OpenAICompatibleEmbeddingOptions,
} from "./detectors/semantic/openai-compatible-embeddings";
export {
  SemanticDetector,
  SEMANTIC_DETECTOR_VERSION,
  chunkView,
  type SemanticDetectorOptions,
  type SemanticMatch,
} from "./detectors/semantic/semantic-detector";
export {
  ATTACK_EXEMPLARS,
  BENIGN_ANCHORS,
  DEFAULT_EXEMPLARS,
  EXEMPLAR_SET_VERSION,
  type Exemplar,
} from "./detectors/semantic/exemplars";

// Classifier layer
export {
  ClassifierDetector,
  CLASSIFIER_DETECTOR_VERSION,
} from "./detectors/classifier/classifier-detector";
export {
  OpenAICompatibleClassifierProvider,
  type OpenAICompatibleClassifierOptions,
} from "./detectors/classifier/openai-compatible-classifier";
export {
  ClassifierVerdictSchema,
  type ClassifierProvider,
  type ClassifierRequest,
  type ClassifierResponse,
  type ClassifierVerdict,
  type ClassifierSignal,
} from "./detectors/classifier/types";
export {
  buildClassifierMessages,
  defangDelimiters,
  boundContent,
  extractJsonObject,
  CLASSIFIER_SYSTEM_PROMPT,
} from "./detectors/classifier/prompt";

// Output layer
export { SensitiveDataDetector, SensitiveDataScanner } from "./detectors/output/sensitive-data";
export { luhnValid, ibanValid, type SensitiveFinding } from "./detectors/output/patterns";
export {
  CanaryDetector,
  CanaryManager,
  type CanaryRecord,
  type CanaryInjectionStrategy,
  type CanaryInjectionResult,
} from "./detectors/output/canary";

// Streaming
export {
  StreamGuard,
  type StreamGuardOptions,
  type StreamStep,
  type StreamFinal,
  type StreamMode,
  type OutputInspector,
} from "./pipeline/stream-guard";

// Agent security
export { ToolGateway, canonicalToolName } from "./security/tool-gateway/tool-gateway";
export {
  inspectUrl,
  reservedAddress,
  hostMatches,
  type EgressFinding,
} from "./security/tool-gateway/egress";
export type {
  ToolPolicy,
  ToolGatewayConfig,
  ToolCall,
  ToolCallContext,
  ToolCallDecision,
  ToolTaint,
  ToolRisk,
  ArgumentKind,
  ArgumentValidator,
  ApprovalRequest,
  ApprovalDecision,
} from "./security/tool-gateway/types";
export {
  ConversationTracker,
  type ConversationState,
} from "./security/conversation/conversation-tracker";
export {
  FixedWindowRateLimiter,
  UsageAnomalyTracker,
  type RateLimitResult,
  type RateLimiterOptions,
  type UsageSnapshot,
} from "./security/rate-limit/rate-limiter";

// Storage
export { MemoryStore, type KeyValueStore, type MemoryStoreOptions } from "./storage/kv";
export {
  RedisStore,
  FallbackStore,
  type RedisClientLike,
  type RedisStoreOptions,
  type FallbackStoreOptions,
} from "./storage/redis/redis-store";
export {
  PostgresEventSink,
  type PgQueryable,
  type PostgresEventSinkOptions,
} from "./storage/postgres/postgres-event-sink";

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

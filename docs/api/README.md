# API reference

Generated reference: `pnpm docs:api` writes TypeDoc HTML for every public
package to `docs/api/generated/` (not committed). This page summarises the
public surface with examples.

## Packages

| Import                       | Package                              | Contents                                                                      |
| ---------------------------- | ------------------------------------ | ----------------------------------------------------------------------------- |
| `promptshield-js`            | umbrella                             | Re-exports `@promptshield-js/core`                                            |
| `promptshield-js/express`    | `@promptshield-js/express`           | `promptShieldMiddleware`                                                      |
| `promptshield-js/fastify`    | `@promptshield-js/fastify`           | `promptShieldPlugin`                                                          |
| `promptshield-js/nestjs`     | `@promptshield-js/nestjs`            | `PromptShieldModule`, guard, interceptor, decorators, service                 |
| `promptshield-js/openai`     | `@promptshield-js/openai-compatible` | `createGuardedFetch`, message ↔ segment mapping, SSE parsing, guarded streams |
| `promptshield-js/embeddings` | `@promptshield-js/embeddings`        | `TransformersEmbeddingProvider` (local MiniLM)                                |
| `@promptshield-js/replay`    |                                      | Attack library, replay engine, investigation, regression scenarios, CLI       |

All packages ship ESM and CommonJS builds with type declarations and require
Node.js ≥ 22.

## `PromptShield`

```ts
class PromptShield {
  constructor(config?: PromptShieldConfigInput, deps?: PromptShieldDependencies);
  readonly config: ResolvedConfig;
  readonly metrics: PromptShieldMetrics;
  get detectors(): string[];

  warmup(): Promise<void>;
  inspect(input: InspectInput, options?: InspectOptions): Promise<InspectionResult>;
  inspectOutput(
    output: string | InspectSegmentInput | readonly InspectSegmentInput[],
    options?,
  ): Promise<InspectionResult>;
  assertAllowed(input: InspectInput, options?: InspectOptions): Promise<InspectionResult>; // throws PromptShieldBlockedError

  issueCanary(requestId: string): Promise<CanaryRecord>;
  injectCanary(
    messages,
    token,
    strategy?: "system-suffix" | "system-message",
  ): CanaryInjectionResult;
  createStreamGuard(options?: StreamGuardOptions): StreamGuard;

  validateToolCall(call: ToolCall, context?: ToolCallContext): Promise<ToolCallDecision>; // requires deps.tools
  taintFrom(result: InspectionResult): ToolTaint;
  reportFalsePositive(details: {
    requestId: string;
    categories: string[];
    eventId?: string;
    note?: string;
  }): void;
  close(): Promise<void>;
}
```

`InspectInput` accepts a string, a segment, an array of segments, or
`{ segments, direction?, requestId?, conversationId?, principal?, canaryTokens? }`.
`InspectOptions`: `direction`, `requestId`, `conversationId`, `principal`,
`canaryTokens`, `signal` (AbortSignal), `quiet` (no event, no request metrics).

## `InspectionResult`

```ts
interface InspectionResult {
  requestId: string;
  direction: "input" | "output";
  mode: "fast" | "balanced" | "maximum";
  allowed: boolean; // false for block / require_approval / escalate
  action: SecurityAction; // strictest action across segments
  risk: {
    score: number; // 0–100, deterministic, NOT a probability
    severity: "none" | "low" | "medium" | "high" | "critical";
    categories: ThreatCategory[]; // strongest first
    categoryScores: Partial<Record<ThreatCategory, number>>;
    triggeredDetectors: string[];
    explanation: string; // human-readable reasoning
    contributions: RiskContribution[];
  };
  decision: PolicyDecision; // action, reasons, matched rules, escalation
  segments: SegmentInspection[]; // per-segment detections, risk, decision, enforcement
  detections: DetectionResult[];
  sanitized: Array<{ id; source; content; modified }>; // use this content downstream
  degraded: boolean; // a detector failed or timed out
  failures: DetectorFailure[];
  classifier: { calls; inputTokens; outputTokens; estimatedCost; currency };
  timings: { totalMs; stages: Array<{ stage; durationMs }> };
  eventId?: string;
}
```

Each `DetectionResult` carries `layer`, `detectorId`, `detectorVersion`,
`category`, `categoryScores`, `confidence` with its `calibration`
(`deterministic`, `uncalibrated` or `model_reported`), `severity`,
`evidence[]` (rule id, description, span, excerpt, normalisation variant,
weight) and `processingTimeMs`.

## Errors

All errors extend `PromptShieldError` and carry a stable `code`.

| Error                           | `code`                      | When                                                                                        |
| ------------------------------- | --------------------------- | ------------------------------------------------------------------------------------------- |
| `ConfigurationError`            | `PS_CONFIG_INVALID`         | Invalid configuration (lists every issue)                                                   |
| `InvalidInputError`             | `PS_INVALID_INPUT`          | `inspect()` received an unsupported shape                                                   |
| `InputLimitError`               | `PS_INPUT_LIMIT`            | A size or count limit was exceeded where an exception is required                           |
| `PromptShieldBlockedError`      | `PS_BLOCKED`                | `assertAllowed` / guarded fetch with `onBlocked: "throw"`                                   |
| `TimeoutError` / `AbortedError` | `PS_TIMEOUT` / `PS_ABORTED` | Detector or pipeline timeouts; inside `inspect` they are recorded as `failures`, not thrown |
| `ProviderError`                 | `PS_PROVIDER_ERROR`         | Embedding or classifier provider failure                                                    |
| `StorageError`                  | `PS_STORAGE_ERROR`          | Redis/PostgreSQL failure surfaced to a fail-closed caller                                   |

## Extending

- **Detectors**: implement `Detector` (`id`, `layer`, `appliesTo(ctx)`,
  `detect(ctx)` returning a `DetectionResult`) and pass it in `deps.detectors`.
- **Embedding providers**: implement `EmbeddingProvider` (`model`,
  `dimensions`, `embed`, `embedBatch`, optional calibration `profile`).
- **Classifier providers**: implement `ClassifierProvider`, or use
  `OpenAICompatibleClassifierProvider` with any chat-completions endpoint.
- **Storage**: implement `KeyValueStore` (`get`, `set`, `incr`, `push`, …) or
  `EventSink` (`emit`).

See the [integration guide](../guides/integrations.md) for framework examples
and the [configuration reference](../guides/configuration.md) for every option.

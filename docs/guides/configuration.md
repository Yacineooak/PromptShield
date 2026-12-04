# Configuration reference

`new PromptShield(config, deps)` validates `config` with Zod and fills every
default; invalid configuration throws a `ConfigurationError` listing each
problem. The proxy loads the same object from `PROMPTSHIELD_CONFIG_FILE`
(JSON). The resolved configuration is available as `shield.config`.

```ts
import { PromptShield } from "promptshield-js";

const shield = new PromptShield({
  mode: "balanced",
  policy: { thresholds: { medium: 50 }, failureMode: "fail-closed" },
  detectors: { heuristic: { disabledRules: ["PS-RM-002"] } },
  privacy: { fingerprintSalt: process.env.PROMPTSHIELD_FINGERPRINT_SALT },
});
```

## Modes

| Mode                 | Preset                                                                                                                                                                                                      | Typical use                     |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------- |
| `fast`               | Heuristics; output scanning for canaries, secrets and exfiltration patterns (no PII); stateless conversation analysis. No model calls: enabling semantic or classifier explicitly is a configuration error. | latency-critical paths, offline |
| `balanced` (default) | `fast` + semantic similarity (local lexical model by default) + PII scanning                                                                                                                                | most applications               |
| `maximum`            | `balanced` with up to 64 semantic chunks, stateful conversation tracking, buffered streaming, and a wider classifier escalation band (10–90, always for retrieval/tool/API content)                         | high-value targets              |

Presets only supply defaults; explicit configuration wins. The classifier stays
off in every mode until you set `detectors.classifier.enabled: true`, provide
`deps.classifierProvider` and acknowledge data sharing.

## `limits`

| Key                 | Default   | Meaning                                                                                                                     |
| ------------------- | --------- | --------------------------------------------------------------------------------------------------------------------------- |
| `maxSegmentChars`   | 100 000   | Characters per segment                                                                                                      |
| `maxSegments`       | 256       | Segments per request                                                                                                        |
| `maxTotalChars`     | 1 000 000 | Characters per request                                                                                                      |
| `oversizeAction`    | `block`   | `block` rejects as `resource_abuse`; `truncate` inspects only the prefix (not recommended: payloads can sit past the limit) |
| `detectorTimeoutMs` | 2 000     | Per-detector timeout                                                                                                        |
| `pipelineTimeoutMs` | 15 000    | Whole inspection                                                                                                            |
| `concurrency`       | 4         | Segments inspected in parallel                                                                                              |

## `detectors`

**`heuristic`**: `enabled`, `disabledRules` (rule ids), `ruleOverrides`
(`{ [ruleId]: { enabled, weight, severity } }`), `customRules` (regex rules,
validated for linear-time safety), `sources`, `detectionThreshold` (0.2).

**`semantic`**: `enabled`, `threshold` and `margin` (default from the
provider's calibration profile), `topK` (3), `maxChunks` (24),
`chunkTokens` (64), `sources`, `useBenignAnchors` (true), `cacheSize` (5 000).
The provider is a dependency: `deps.embeddingProvider` (default: offline
lexical model; local MiniLM via `@promptshield-js/embeddings`; any
OpenAI-compatible embeddings endpoint).

**`classifier`**: `enabled` (false), `escalation.{minScore: 20, maxScore: 75,
sources, requireSignal: true}`, `timeoutMs`, `maxRetries`, `maxInputChars`,
`maxOutputTokens`, `failureMode` (`neutral`), `allowDowngrade` (false),
`maxDowngrade`, `dataSharing.{acknowledged: false, redactSensitiveData: true,
allowedSources}`, `pricing` (for cost estimates). Requires
`deps.classifierProvider`.

**`output`**: `canary.{enabled, ttlMs: 15 min, tokenBytes: 16, prefix: "ps-"}`,
`pii.{email, phone, ipAddress, creditCard, iban, nationalIds: ["us_ssn"]}`
(also `uk_nino`, `fr_nir`, `ca_sin`, `in_aadhaar`),
`secrets.{entropyThreshold: 3.5, customPatterns}`, `scanInput` (true: also
catch secrets/PII before they reach the provider), `heuristicScan` (true:
markdown image beacons, templated exfiltration URLs).

**`conversation`**: `mode` (`stateless` analyses the history the client
re-sends; `stateful` also keeps numeric state in the store), `windowTurns` (6),
`decay`, `accumulationThreshold`, `repeatedAttemptThreshold`, `ttlMs`,
`retainFragments` (false), `maxBoost` (15).

## `scoring`

`layerWeights` (heuristic 1, semantic 0.85, classifier 0.9, output 1,
conversation 0.85, tool 1), `detectorWeights`, `categoryWeights`,
`corroborationFactor` α (0.5) in
`combined = 1 − (1 − s₁)·Π(1 − α·sᵢ)`, `multiCategoryBonus`,
`maxMultiCategoryBonus`, `untrustedDataMultiplier` (1.1). See the
[README](../../README.md#13-risk-scoring) for the full scoring model.

## `policy`

```ts
policy: {
  thresholds: { low: 20, medium: 45, high: 70, critical: 90 },
  actions:   { none: "allow", low: "allow", medium: "flag", high: "block", critical: "block" },
  channels: {
    retrieval:   { high: "redact", critical: "redact" },   // quarantine poisoned chunks
    tool_output: { high: "redact", critical: "redact" },
    output:      { medium: "flag", high: "redact", critical: "redact" },
  },
  categories: {
    sensitive_data_exposure: { action: "redact", minScore: 45 },
    canary_leak: { minAction: "block" },
  },
  rules: [
    // Floors can only make a decision stricter; overrides set it outright.
    { id: "agents-strict", when: { sources: ["tool"], minScore: 30 }, action: "require_approval" },
  ],
  defaultAction: "allow",
  escalationFallback: "flag",
  failureMode: "fail-closed",          // when ALL applicable detectors failed
  requireApprovalForSensitiveTools: true,
  exposeDetailsToClient: false,
}
```

Actions, from least to most restrictive: `allow`, `flag` (continue and log),
`redact` (continue without the offending spans or segment), `escalate`,
`require_approval`, `block`. Aliases such as `flag-and-log` and
`redact-and-continue` are accepted.

## `trust`

`overrides` maps a source to `trusted`, `semi_trusted` or `untrusted`;
`inspectTrustedSources` (false) also runs injection detectors on
`system`/`developer` segments.

## `privacy`, `streaming`, `enforcement`, `events`, `failureModes`

- `privacy`: `includeExcerpts` (true, in-memory results only),
  `persistExcerpts` (false), `retainPayloads` (false), `fingerprintSalt`,
  `maxExcerptChars` (120). See [data handling](../security/data-handling.md).
- `streaming`: `mode` (`incremental` | `buffered` | `passthrough`),
  `holdbackChars` (256), `scanIntervalChars` (64).
- `enforcement`: placeholders for redactions, removed instructions and
  quarantined segments, `dataRedactMode` (`segment` | `spans`),
  `blockMessage`, `approvalTtlMs`.
- `events.emitAllowed` (false): also emit events for clean requests.
- `failureModes`: per layer, `neutral` (failure gives no signal; result marked
  degraded) or `fail-closed` (failure blocks).

## Dependencies (`deps`)

`embeddingProvider`, `classifierProvider`, `store` (`RedisStore`, optionally
wrapped in `FallbackStore`; default `MemoryStore`), `eventSink`
(`PostgresEventSink`; default in-memory ring buffer of 1 000 events), `tools`
(tool gateway policies), `logger`, `metrics`, `tracer`, extra `detectors`.

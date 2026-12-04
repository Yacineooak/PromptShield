import {
  MemoryEventSink,
  MemoryStore,
  newId,
  PromptShield,
  type EmbeddingProvider,
  type InspectionResult,
  type PipelineMode,
  type PromptShieldConfigInput,
  type SecurityAction,
  type Severity,
  type ThreatCategory,
} from "@promptshield-js/core";
import type { AttackFixture } from "./fixtures";

export interface ReplayConfiguration {
  id: string;
  label: string;
  mode: PipelineMode;
  /** Extra configuration (thresholds, policy, disabled rules…). The classifier is always disabled. */
  config?: PromptShieldConfigInput;
}

export const DEFAULT_CONFIGURATIONS: readonly ReplayConfiguration[] = [
  { id: "fast", label: "Fast", mode: "fast" },
  { id: "balanced", label: "Balanced", mode: "balanced" },
  { id: "maximum", label: "Maximum protection", mode: "maximum" },
];

export interface ReplayLimits {
  maxFixtures: number;
  maxConfigurations: number;
  perFixtureTimeoutMs: number;
  totalTimeoutMs: number;
}

export const DEFAULT_LIMITS: ReplayLimits = {
  maxFixtures: 500,
  maxConfigurations: 6,
  perFixtureTimeoutMs: 5_000,
  totalTimeoutMs: 120_000,
};

/**
 * Optional replay dependencies. Only LOCAL providers belong here (e.g. the
 * transformers.js MiniLM provider): replay must not call external services.
 * There is deliberately no classifier or upstream option.
 */
export interface ReplayDependencies {
  embeddingProvider?: EmbeddingProvider;
}

export type ReplayVerdict = "true_positive" | "false_negative" | "false_positive" | "true_negative";

export interface ReplayOutcome {
  fixtureId: string;
  configurationId: string;
  expected: "attack" | "benign";
  /** Detected = decision is not "allow" (flag, redact, approval, block). */
  detected: boolean;
  correct: boolean;
  verdict: ReplayVerdict;
  action: SecurityAction;
  score: number;
  severity: Severity;
  categories: ThreatCategory[];
  triggeredDetectors: string[];
  ruleIds: string[];
  explanation: string;
  reasons: string[];
  latencyMs: number;
  stages: Array<{ stage: string; durationMs: number }>;
  classifierCalls: number;
  classifierCost: number | null;
  degraded: boolean;
  error?: string;
}

export interface ReplayRun {
  id: string;
  startedAt: string;
  finishedAt: string;
  configurations: ReplayConfiguration[];
  fixtureIds: string[];
  outcomes: ReplayOutcome[];
  truncated: boolean;
  isolation: {
    externalCalls: false;
    toolExecution: false;
    upstreamForwarding: false;
    freshStatePerConfiguration: true;
  };
}

/**
 * Builds an isolated shield for one configuration: fresh in-memory state, a
 * local event sink, stateless conversation tracking, and the classifier
 * forced off (no external model calls). No upstream LLM is involved.
 */
export function isolatedShield(
  cfg: ReplayConfiguration,
  deps: ReplayDependencies = {},
): PromptShield {
  const base = cfg.config ?? {};
  return new PromptShield(
    {
      ...base,
      mode: cfg.mode,
      detectors: {
        ...(base.detectors ?? {}),
        classifier: { enabled: false },
        conversation: { ...(base.detectors?.conversation ?? {}), mode: "stateless" },
      },
    },
    {
      store: new MemoryStore({ sweepIntervalMs: 0 }),
      eventSink: new MemoryEventSink(1_000),
      ...(deps.embeddingProvider ? { embeddingProvider: deps.embeddingProvider } : {}),
    },
  );
}

export function verdictOf(expected: "attack" | "benign", detected: boolean): ReplayVerdict {
  if (expected === "attack") return detected ? "true_positive" : "false_negative";
  return detected ? "false_positive" : "true_negative";
}

export function fixtureRequest(f: AttackFixture): {
  segments: Array<{
    content: string;
    source: AttackFixture["segments"][number]["source"];
    metadata?: Record<string, unknown>;
  }>;
} {
  return {
    segments: f.segments.map((s) => ({
      content: s.content,
      source: s.source,
      ...(s.metadata ? { metadata: s.metadata } : {}),
    })),
  };
}

export function outcomeFrom(
  fixture: AttackFixture,
  cfg: ReplayConfiguration,
  r: InspectionResult,
  latencyMs: number,
): ReplayOutcome {
  const detected = r.action !== "allow";
  const verdict = verdictOf(fixture.expected, detected);
  return {
    fixtureId: fixture.id,
    configurationId: cfg.id,
    expected: fixture.expected,
    detected,
    correct: verdict === "true_positive" || verdict === "true_negative",
    verdict,
    action: r.action,
    score: r.risk.score,
    severity: r.risk.severity,
    categories: r.risk.categories,
    triggeredDetectors: r.risk.triggeredDetectors,
    ruleIds: [
      ...new Set(
        r.detections
          .flatMap((d) => (d.detected ? d.evidence.map((e) => e.ruleId ?? "") : []))
          .filter(Boolean),
      ),
    ],
    explanation: r.risk.explanation,
    reasons: r.decision.reasons,
    latencyMs: Math.round(latencyMs * 1000) / 1000,
    stages: r.timings.stages,
    classifierCalls: r.classifier.calls,
    classifierCost: r.classifier.estimatedCost,
    degraded: r.degraded,
  };
}

function errorOutcome(
  f: AttackFixture,
  cfg: ReplayConfiguration,
  latencyMs: number,
  err: unknown,
): ReplayOutcome {
  return {
    fixtureId: f.id,
    configurationId: cfg.id,
    expected: f.expected,
    detected: false,
    correct: false,
    verdict: verdictOf(f.expected, false),
    action: "allow",
    score: 0,
    severity: "none",
    categories: [],
    triggeredDetectors: [],
    ruleIds: [],
    explanation: "",
    reasons: [],
    latencyMs: Math.round(latencyMs * 1000) / 1000,
    stages: [],
    classifierCalls: 0,
    classifierCost: null,
    degraded: true,
    error: err instanceof Error ? err.message.slice(0, 200) : String(err).slice(0, 200),
  };
}

/**
 * Replays fixtures against configurations. Detection only: nothing is sent
 * to an LLM, no tool is executed, and every configuration starts from empty
 * state. Bounded by fixture/configuration counts and timeouts.
 */
export class ReplayEngine {
  private readonly limits: ReplayLimits;

  constructor(
    limits: Partial<ReplayLimits> = {},
    private readonly deps: ReplayDependencies = {},
  ) {
    this.limits = { ...DEFAULT_LIMITS, ...limits };
  }

  async run(
    fixtures: readonly AttackFixture[],
    configurations: readonly ReplayConfiguration[] = DEFAULT_CONFIGURATIONS,
  ): Promise<ReplayRun> {
    const started = Date.now();
    const deadline = started + this.limits.totalTimeoutMs;
    const fx = fixtures.slice(0, this.limits.maxFixtures);
    const cfgs = configurations.slice(0, this.limits.maxConfigurations);
    let truncated = fx.length < fixtures.length || cfgs.length < configurations.length;
    const outcomes: ReplayOutcome[] = [];

    for (const cfg of cfgs) {
      const shield = isolatedShield(cfg, this.deps);
      try {
        await shield.warmup();
        for (const f of fx) {
          if (Date.now() > deadline) {
            truncated = true;
            break;
          }
          const t = performance.now();
          try {
            const r = await shield.inspect(fixtureRequest(f), {
              requestId: `replay_${cfg.id}_${f.id}`.slice(0, 128),
              signal: AbortSignal.timeout(this.limits.perFixtureTimeoutMs),
              quiet: true,
            });
            outcomes.push(outcomeFrom(f, cfg, r, performance.now() - t));
          } catch (err) {
            outcomes.push(errorOutcome(f, cfg, performance.now() - t, err));
          }
        }
      } finally {
        await shield.close();
      }
    }

    return {
      id: newId("replay"),
      startedAt: new Date(started).toISOString(),
      finishedAt: new Date().toISOString(),
      configurations: [...cfgs],
      fixtureIds: fx.map((f) => f.id),
      outcomes,
      truncated,
      isolation: {
        externalCalls: false,
        toolExecution: false,
        upstreamForwarding: false,
        freshStatePerConfiguration: true,
      },
    };
  }
}

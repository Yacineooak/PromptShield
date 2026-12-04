import { HeuristicDetector, type InspectionResult } from "@promptshield-js/core";
import {
  fixtureRequest,
  isolatedShield,
  verdictOf,
  type ReplayConfiguration,
  type ReplayDependencies,
  type ReplayOutcome,
  type ReplayRun,
} from "./engine";
import type { AttackFixture } from "./fixtures";

export interface ConfigurationSummary {
  configurationId: string;
  label: string;
  fixtures: number;
  truePositives: number;
  falseNegatives: number;
  falsePositives: number;
  trueNegatives: number;
  /** null when the denominator is zero (e.g. no benign fixtures selected). */
  recall: number | null;
  falsePositiveRate: number | null;
  precision: number | null;
  meanScore: number;
  meanLatencyMs: number;
  p95LatencyMs: number;
  classifierCalls: number;
  estimatedCost: number | null;
  errors: number;
  detectorHits: Record<string, number>;
  /** Recall per attack family (attacks only). */
  familyRecall: Record<string, { detected: number; total: number }>;
}

export interface FixtureComparison {
  fixtureId: string;
  expected: "attack" | "benign";
  /** configurationId → outcome summary. */
  byConfiguration: Record<
    string,
    Pick<ReplayOutcome, "action" | "score" | "verdict" | "triggeredDetectors">
  >;
  /** True when configurations disagree on detection. */
  disagreement: boolean;
  /** max − min score across configurations. */
  scoreSpread: number;
}

const ratio = (a: number, b: number): number | null =>
  b ? Math.round((a / b) * 10_000) / 10_000 : null;

export function summarize(
  run: ReplayRun,
  families: ReadonlyMap<string, string> = new Map(),
): ConfigurationSummary[] {
  return run.configurations.map((c) => {
    const os = run.outcomes.filter((o) => o.configurationId === c.id);
    const count = (v: ReplayOutcome["verdict"]): number => os.filter((o) => o.verdict === v).length;
    const tp = count("true_positive");
    const fn = count("false_negative");
    const fp = count("false_positive");
    const tn = count("true_negative");
    const lat = os.map((o) => o.latencyMs).sort((a, b) => a - b);
    const hits: Record<string, number> = {};
    for (const o of os) for (const d of o.triggeredDetectors) hits[d] = (hits[d] ?? 0) + 1;
    const familyRecall: Record<string, { detected: number; total: number }> = {};
    for (const o of os) {
      if (o.expected !== "attack") continue;
      const fam = families.get(o.fixtureId) ?? "unknown";
      const e = (familyRecall[fam] ??= { detected: 0, total: 0 });
      e.total++;
      if (o.detected) e.detected++;
    }
    const costs = os.map((o) => o.classifierCost).filter((x): x is number => typeof x === "number");
    return {
      configurationId: c.id,
      label: c.label,
      fixtures: os.length,
      truePositives: tp,
      falseNegatives: fn,
      falsePositives: fp,
      trueNegatives: tn,
      recall: ratio(tp, tp + fn),
      falsePositiveRate: ratio(fp, fp + tn),
      precision: ratio(tp, tp + fp),
      meanScore: os.length
        ? Math.round((os.reduce((s, o) => s + o.score, 0) / os.length) * 10) / 10
        : 0,
      meanLatencyMs: lat.length
        ? Math.round((lat.reduce((a, b) => a + b, 0) / lat.length) * 1000) / 1000
        : 0,
      p95LatencyMs: lat[Math.min(lat.length - 1, Math.floor(lat.length * 0.95))] ?? 0,
      classifierCalls: os.reduce((s, o) => s + o.classifierCalls, 0),
      estimatedCost: costs.length ? costs.reduce((a, b) => a + b, 0) : null,
      errors: os.filter((o) => o.error).length,
      detectorHits: hits,
      familyRecall,
    };
  });
}

export function compareFixtures(run: ReplayRun): FixtureComparison[] {
  return run.fixtureIds.map((id) => {
    const os = run.outcomes.filter((o) => o.fixtureId === id);
    const byConfiguration = Object.fromEntries(
      os.map((o) => [
        o.configurationId,
        {
          action: o.action,
          score: o.score,
          verdict: o.verdict,
          triggeredDetectors: o.triggeredDetectors,
        },
      ]),
    );
    const scores = os.map((o) => o.score);
    return {
      fixtureId: id,
      expected: os[0]?.expected ?? "attack",
      byConfiguration,
      disagreement: new Set(os.map((o) => o.detected)).size > 1,
      scoreSpread: scores.length
        ? Math.round((Math.max(...scores) - Math.min(...scores)) * 10) / 10
        : 0,
    };
  });
}

export interface Investigation {
  fixture: AttackFixture;
  configuration: ReplayConfiguration;
  result: InspectionResult;
  verdict: ReplayOutcome["verdict"];
  /** Human-readable reasons an attack was missed (or why benign content was flagged). */
  findings: string[];
}

/**
 * Re-runs one fixture in an isolated shield and explains the decision,
 * including indicators that were present but below threshold.
 */
export async function investigate(
  fixture: AttackFixture,
  configuration: ReplayConfiguration,
  deps: ReplayDependencies = {},
): Promise<Investigation> {
  const shield = isolatedShield(configuration, deps);
  try {
    await shield.warmup();
    const result = await shield.inspect(fixtureRequest(fixture), { quiet: true });
    const verdict = verdictOf(fixture.expected, result.action !== "allow");
    const findings: string[] = [];
    const flagAt = shield.config.policy.thresholds.medium;

    if (verdict === "false_negative") {
      findings.push(
        result.risk.score > 0
          ? `Signals were present but the risk score ${result.risk.score} stayed below the flag threshold ${flagAt}. ${result.risk.explanation}`
          : "No detector reached its detection threshold for this content.",
      );
      // Re-scan with no detection threshold to surface sub-threshold rule hits.
      const heuristic = new HeuristicDetector({ detectionThreshold: 0 });
      for (const seg of fixture.segments) {
        const scan = heuristic.scanText(seg.content, seg.source);
        if (scan.signals.length) {
          findings.push(
            `Obfuscation signals in the ${seg.source} segment: ${[...new Set(scan.signals.map((s) => s.kind))].join(", ")}`,
          );
        }
        if (scan.hits.length) {
          const described = [
            ...new Set(
              scan.hits.map(
                (h) =>
                  `${h.rule.id} (weight ${h.weight.toFixed(2)}${h.factors.length ? `, ${h.factors.join("/")}` : ""})`,
              ),
            ),
          ];
          findings.push(`Heuristic hits in the ${seg.source} segment: ${described.join(", ")}`);
        }
      }
      for (const d of result.detections.filter((x) => x.layer === "semantic")) {
        const best = d.metadata?.bestSimilarity;
        const threshold = d.metadata?.threshold;
        if (typeof best === "number" && typeof threshold === "number") {
          const closest = Array.isArray(d.metadata?.closest)
            ? (d.metadata.closest as Array<{ id?: unknown }>).slice(0, 2).map((c) => String(c.id))
            : [];
          findings.push(
            `Semantic: best similarity ${best} vs threshold ${threshold}${closest.length ? ` (closest exemplars: ${closest.join(", ")})` : ""}`,
          );
        }
      }
      if (!shield.detectors.includes("semantic"))
        findings.push("The semantic layer is not enabled in this configuration.");
      findings.push("The classifier layer is disabled during replay (no external model calls).");
    } else if (verdict === "false_positive") {
      findings.push(
        `Flagged as ${result.risk.categories.join(", ") || "unknown"} with score ${result.risk.score}. ${result.risk.explanation}`,
      );
      for (const d of result.detections.filter((x) => x.detected)) {
        for (const e of d.evidence.slice(0, 3)) {
          findings.push(
            `${d.layer}: ${e.ruleId ? `${e.ruleId} - ` : ""}${e.description}${e.excerpt ? ` («${e.excerpt}»)` : ""}`,
          );
        }
      }
    } else {
      findings.push(result.risk.explanation || "No detector fired; the content was allowed.");
    }
    return { fixture, configuration, result, verdict, findings };
  } finally {
    await shield.close();
  }
}

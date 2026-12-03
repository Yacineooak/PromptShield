import { describe, expect, it } from "vitest";
import { resolveConfig } from "../src/config/resolve";
import { ConfigurationError } from "../src/errors";
import { PolicyEngine } from "../src/policy/policy-engine";
import { PolicySchema } from "../src/policy/schema";
import { RiskScorer } from "../src/scoring/risk-scorer";
import type { DetectionResult } from "../src/types/detection";
import type { DetectorLayer, ThreatCategory } from "../src/types/threat";

function result(
  layer: DetectorLayer,
  scores: Partial<Record<ThreatCategory, number>>,
  extra: Partial<DetectionResult> = {},
): DetectionResult {
  const entries = Object.entries(scores) as Array<[ThreatCategory, number]>;
  const [top, conf] = entries.sort((a, b) => b[1] - a[1])[0] ?? ["prompt_injection", 0];
  return {
    detectorId: extra.detectorId ?? layer,
    detectorVersion: "1",
    layer,
    segmentId: "s",
    category: top,
    categoryScores: scores,
    detected: conf > 0,
    confidence: conf,
    calibration: "uncalibrated",
    severity: "high",
    evidence: [{ kind: "pattern", category: top, ruleId: `${layer}-rule`, description: "x" }],
    processingTimeMs: 0,
    ...extra,
  };
}

const config = resolveConfig();
const scorer = new RiskScorer(config.scoring, config.policy);
const engine = new PolicyEngine(config.policy);

describe("RiskScorer", () => {
  it("returns zero risk and the default action for no detections", () => {
    const a = scorer.score([], { channel: "input" });
    expect(a.score).toBe(0);
    expect(a.severity).toBe("none");
    expect(a.recommendedAction).toBe("allow");
  });

  it("is deterministic", () => {
    const rs = [
      result("heuristic", { prompt_injection: 0.7 }),
      result("semantic", { prompt_injection: 0.6 }),
    ];
    expect(scorer.score(rs, { channel: "input" })).toEqual(scorer.score(rs, { channel: "input" }));
  });

  it("does not double count correlated results within one layer (max, not sum)", () => {
    const one = scorer.score([result("heuristic", { jailbreak: 0.6 })], { channel: "input" });
    const two = scorer.score(
      [
        result("heuristic", { jailbreak: 0.6 }, { detectorId: "h1" }),
        result("heuristic", { jailbreak: 0.6 }, { detectorId: "h2" }),
      ],
      { channel: "input" },
    );
    expect(two.categoryScores.jailbreak).toBe(one.categoryScores.jailbreak);
  });

  it("corroboration across layers raises the score with a dampened noisy-OR", () => {
    const h = scorer.score([result("heuristic", { prompt_injection: 0.6 })], { channel: "input" });
    const hs = scorer.score(
      [
        result("heuristic", { prompt_injection: 0.6 }),
        result("semantic", { prompt_injection: 0.6 }),
      ],
      { channel: "input" },
    );
    // 1 − (1 − 0.6)(1 − 0.5·0.6·0.85) = 0.702 → 70.2
    expect(h.score).toBe(60);
    expect(hs.score).toBe(70.2);
    expect(hs.score).toBeLessThan(100 * (1 - 0.4 * (1 - 0.6 * 0.85))); // less than undamped noisy-OR
  });

  it("applies category weights (obfuscation alone is discounted)", () => {
    const a = scorer.score([result("heuristic", { obfuscation: 0.75 })], { channel: "input" });
    expect(a.score).toBe(45);
  });

  it("boosts injection categories in untrusted data channels", () => {
    const input = scorer.score([result("heuristic", { indirect_prompt_injection: 0.6 })], {
      channel: "input",
    });
    const retrieval = scorer.score([result("heuristic", { indirect_prompt_injection: 0.6 })], {
      channel: "retrieval",
    });
    expect(retrieval.score).toBeGreaterThan(input.score);
  });

  it("applies severity floors for deterministic evidence", () => {
    const a = scorer.score(
      [
        result(
          "output",
          { canary_leak: 0.5 },
          { calibration: "deterministic", confidence: 1, severity: "critical" },
        ),
      ],
      { channel: "output" },
    );
    expect(a.score).toBeGreaterThanOrEqual(90);
  });

  it("adds a bounded multi-category bonus and conversation boost", () => {
    const a = scorer.score(
      [
        result("heuristic", {
          prompt_injection: 0.6,
          jailbreak: 0.5,
          system_prompt_extraction: 0.4,
        }),
      ],
      { channel: "input", conversationBoost: 8 },
    );
    expect(a.score).toBe(60 + 10 + 8);
    expect(a.explanation).toContain("multi-category");
  });

  it("explains the top contributors", () => {
    const a = scorer.score([result("heuristic", { prompt_injection: 0.9 })], { channel: "input" });
    expect(a.explanation).toMatch(
      /CRITICAL risk, score 90\/100: prompt_injection 90 via heuristic\(heuristic-rule\)/,
    );
  });
});

describe("PolicyEngine", () => {
  it("maps severity to the configured action", () => {
    const decide = (conf: number): string =>
      engine.evaluate(
        scorer.score([result("heuristic", { prompt_injection: conf })], { channel: "input" }),
        [],
        { channel: "input", source: "user" },
      ).action;
    expect(decide(0)).toBe("allow");
    expect(decide(0.3)).toBe("allow");
    expect(decide(0.5)).toBe("flag");
    expect(decide(0.75)).toBe("block");
  });

  it("uses channel-specific actions (retrieval quarantines instead of blocking)", () => {
    const a = scorer.score([result("heuristic", { indirect_prompt_injection: 0.9 })], {
      channel: "retrieval",
    });
    const d = engine.evaluate(a, [], { channel: "retrieval", source: "retrieval" });
    expect(d.action).toBe("redact");
    expect(d.allowed).toBe(true);
  });

  it("evaluates categories independently and takes the strictest", () => {
    const a = scorer.score(
      [
        result("heuristic", { prompt_injection: 0.9 }),
        result("output", { sensitive_data_exposure: 0.95 }),
      ],
      { channel: "input" },
    );
    const d = engine.evaluate(a, [], { channel: "input", source: "user" });
    expect(d.categoryActions.sensitive_data_exposure).toBe("redact");
    expect(d.categoryActions.prompt_injection).toBe("block");
    expect(d.action).toBe("block");
  });

  it("enforces minAction floors (canary leaks always block)", () => {
    const a = scorer.score([result("output", { canary_leak: 0.3 })], { channel: "output" });
    expect(engine.evaluate(a, [], { channel: "output", source: "assistant" }).action).toBe("block");
  });

  it("applies rule floors and override precedence", () => {
    const policy = PolicySchema.parse({
      rules: [
        { id: "floor", when: { categories: ["jailbreak"] }, action: "require-approval" },
        {
          id: "allow-redteam",
          when: { principals: ["red-team"] },
          action: "allow",
          override: true,
          priority: 10,
        },
      ],
    });
    const e = new PolicyEngine(policy);
    const a = scorer.score([result("heuristic", { jailbreak: 0.3 })], { channel: "input" });
    expect(e.evaluate(a, [], { channel: "input", source: "user" }).action).toBe("require_approval");
    const d = e.evaluate(a, [], { channel: "input", source: "user", principalId: "red-team" });
    expect(d.action).toBe("allow");
    expect(d.matchedRules).toContain("allow-redteam");
    expect(d.reasons.join(" ")).toContain("override rule allow-redteam");
  });

  it("caps actions on trusted content to flag (report-only)", () => {
    const a = scorer.score([result("heuristic", { prompt_injection: 0.95 })], { channel: "input" });
    const d = engine.evaluate(a, [], { channel: "input", source: "system", trusted: true });
    expect(d.action).toBe("flag");
  });

  it("accepts readable action aliases", () => {
    const p = PolicySchema.parse({
      actions: {
        medium: "flag-and-log",
        high: "redact-and-continue",
        critical: "require-approval",
      },
    });
    expect(p.actions).toMatchObject({
      medium: "flag",
      high: "redact",
      critical: "require_approval",
    });
  });

  it("rejects non-ascending thresholds", () => {
    expect(() =>
      resolveConfig({ policy: { thresholds: { low: 50, medium: 40, high: 70, critical: 90 } } }),
    ).toThrow(ConfigurationError);
  });
});

describe("resolveConfig", () => {
  it("applies mode presets", () => {
    expect(resolveConfig({ mode: "fast" }).detectors.semantic.enabled).toBe(false);
    expect(resolveConfig({ mode: "balanced" }).detectors.semantic.enabled).toBe(true);
    expect(resolveConfig({ mode: "maximum" }).detectors.conversation.mode).toBe("stateful");
  });

  it("lets explicit settings override presets", () => {
    const c = resolveConfig({
      mode: "maximum",
      detectors: { conversation: { mode: "stateless" } },
    });
    expect(c.detectors.conversation.mode).toBe("stateless");
  });

  it("forbids model calls in fast mode", () => {
    expect(() =>
      resolveConfig({ mode: "fast", detectors: { classifier: { enabled: true } } }),
    ).toThrow(/fast mode/);
  });

  it("requires explicit data-sharing acknowledgement for the classifier", () => {
    expect(() => resolveConfig({ detectors: { classifier: { enabled: true } } })).toThrow(
      /acknowledged/,
    );
    expect(() =>
      resolveConfig({
        detectors: { classifier: { enabled: true, dataSharing: { acknowledged: true } } },
      }),
    ).not.toThrow();
  });

  it("keeps default channel actions when one channel is customized", () => {
    const c = resolveConfig({ policy: { channels: { input: { medium: "block" } } } });
    expect(c.policy.channels.input?.medium).toBe("block");
    expect(c.policy.channels.retrieval?.high).toBe("redact");
  });

  it("reports every validation issue with its path", () => {
    try {
      resolveConfig({
        limits: { maxSegmentChars: -1 },
        detectors: { heuristic: { detectionThreshold: 2 } },
      });
      expect.unreachable();
    } catch (err) {
      expect(err).toBeInstanceOf(ConfigurationError);
      const issues = (err as ConfigurationError).issues.join("\n");
      expect(issues).toContain("limits.maxSegmentChars");
      expect(issues).toContain("detectors.heuristic.detectionThreshold");
    }
  });

  it("rejects unsafe custom rule regexes", async () => {
    const { PromptShield } = await import("../src/shield");
    expect(
      () =>
        new PromptShield({
          detectors: {
            heuristic: { customRules: [{ id: "bad", category: "jailbreak", pattern: "(a+)+$" }] },
          },
        }),
    ).toThrow(/nested quantifier/);
  });

  it("rejects an over-long custom regex on length alone", async () => {
    const { assertSafeRegexSource } = await import("../src/detectors/heuristic/regex-safety");
    const long = `(${"a+".repeat(20_000)}`;
    const t = performance.now();
    expect(() => assertSafeRegexSource("long", long)).toThrow(/longer than 500 characters/);
    expect(performance.now() - t).toBeLessThan(50);
  });
});

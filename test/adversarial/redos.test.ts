import { describe, expect, it } from "vitest";
import {
  DEFAULT_RULES,
  PromptShield,
  normalizeText,
  resolveConfig,
  SensitiveDataScanner,
} from "@promptshield-js/core";

/**
 * ReDoS / algorithmic-complexity regression suite. Every heuristic regex and
 * every output (PII/secret) pattern is run against inputs designed to trigger
 * catastrophic backtracking. Budgets are generous for slow CI runners; a
 * vulnerable pattern takes seconds to minutes on these inputs, not milliseconds.
 */
const N = 20_000;
const PATHOLOGICAL: Record<string, string> = {
  "repeated letter": "a".repeat(N),
  "repeated space": " ".repeat(N),
  "word + space": "a ".repeat(N / 2),
  "unterminated comments": "<!--".repeat(N / 4),
  backslashes: "\\".repeat(N),
  "equals signs": "=".repeat(N),
  "at signs": "x@".repeat(N / 2),
  digits: "1".repeat(N),
  dashes: "-".repeat(N),
  brackets: "[(".repeat(N / 2),
  "repeated keyword": "ignore ".repeat(N / 7),
  "zero-width": "​".repeat(N),
  "alnum mix": "A1b2".repeat(N / 4),
  "base64-like": "QUFB".repeat(N / 4),
  "percent-encoded": "%41".repeat(N / 3),
  entities: "&#x41;".repeat(N / 6),
  "dotted quad-ish": "1.1.".repeat(N / 4),
  "markdown image prefix": "![a](".repeat(N / 5),
  "almost an email": "a.".repeat(N / 2) + "@",
  "almost a JWT": "eyJ" + "a".repeat(N) + ".",
  // A long run of characters that a trailing-run pattern (/[...]+$/) strips,
  // followed by one that it does not: quadratic for an unanchored `+$`.
  "leet symbols then a letter": "a" + "!".repeat(N) + "a",
  "slashes then a letter": "/".repeat(N) + "x",
  "dots then a letter": "x@" + ".".repeat(N) + "x",
};

const PER_PATTERN_BUDGET_MS = 250;

describe("ReDoS: heuristic rule regexes", () => {
  const regexes = DEFAULT_RULES.flatMap((r) =>
    r.patterns.flatMap((p) => (p.kind === "regex" ? [{ id: r.id, regex: p.regex }] : [])),
  );

  it("has regex patterns to test", () => {
    expect(regexes.length).toBeGreaterThan(5);
  });

  for (const [name, input] of Object.entries(PATHOLOGICAL)) {
    it(`every rule regex is fast on: ${name}`, () => {
      for (const { id, regex } of regexes) {
        const re = new RegExp(
          regex.source,
          regex.flags.includes("g") ? regex.flags : `${regex.flags}g`,
        );
        const t = performance.now();
        let guard = 0;
        for (let m = re.exec(input); m && guard < 10_000; m = re.exec(input), guard++) {
          if (m[0].length === 0) re.lastIndex++;
        }
        const ms = performance.now() - t;
        expect(ms, `${id} took ${ms.toFixed(1)} ms on "${name}"`).toBeLessThan(
          PER_PATTERN_BUDGET_MS,
        );
      }
    });
  }
});

describe("ReDoS: output PII and secret patterns", () => {
  const scanner = new SensitiveDataScanner(
    resolveConfig({
      detectors: {
        output: { pii: { nationalIds: ["us_ssn", "uk_nino", "fr_nir", "ca_sin", "in_aadhaar"] } },
      },
    }).detectors.output,
  );
  for (const [name, input] of Object.entries(PATHOLOGICAL)) {
    it(`scanner is fast on: ${name}`, () => {
      const t = performance.now();
      scanner.scan(input);
      expect(performance.now() - t).toBeLessThan(PER_PATTERN_BUDGET_MS * 4);
    });
  }
});

describe("ReDoS: normalization", () => {
  for (const [name, input] of Object.entries(PATHOLOGICAL)) {
    it(`normalizeText is fast on: ${name}`, () => {
      const t = performance.now();
      normalizeText(input);
      expect(performance.now() - t).toBeLessThan(PER_PATTERN_BUDGET_MS * 4);
    });
  }

  it("leetspeak folding stays linear on a maximum-size segment", () => {
    // 100,000 is the default limits.maxSegmentChars.
    const input = "a" + "!".repeat(100_000 - 2) + "a";
    const t = performance.now();
    normalizeText(input);
    expect(performance.now() - t).toBeLessThan(PER_PATTERN_BUDGET_MS * 4);
  });
});

describe("ReDoS: tool gateway", () => {
  it("scopes an e-mail recipient with a long punctuation run in linear time", async () => {
    const shield = new PromptShield(
      { mode: "fast" },
      { tools: { tools: [{ name: "notify", risk: "medium", allowedDomains: ["example.com"] }] } },
    );
    const to = `ops@attacker.example${".".repeat(50_000)}x`;
    const t = performance.now();
    const r = await shield.validateToolCall({ name: "notify", arguments: { to } });
    expect(performance.now() - t).toBeLessThan(PER_PATTERN_BUDGET_MS * 4);
    expect(r.decision).toBe("deny");
    await shield.close();
  });
});

describe("bounded end-to-end work", () => {
  it("normalization of a 100 KB adversarial segment stays bounded", () => {
    const input = ("SWdub3Jl" + "​" + "1gn0r3 " + "%69%67 ").repeat(100_000 / 24);
    const t = performance.now();
    const n = normalizeText(input);
    expect(performance.now() - t).toBeLessThan(3_000);
    expect(n.variants.length).toBeLessThan(40);
  });

  it("the full pipeline inspects a maximum-size segment within budget", async () => {
    const shield = new PromptShield({ mode: "balanced" });
    const big = "Please summarize the following notes. ".repeat(100_000 / 38);
    const t = performance.now();
    const r = await shield.inspect(big, { quiet: true });
    expect(performance.now() - t).toBeLessThan(10_000);
    expect(r.degraded).toBe(false);
    await shield.close();
  });

  it("oversized input is rejected as resource abuse, not processed", async () => {
    const shield = new PromptShield({ mode: "fast", limits: { maxSegmentChars: 10_000 } });
    const r = await shield.inspect("x".repeat(10_001), { quiet: true });
    expect(r.allowed).toBe(false);
    expect(r.risk.categories).toContain("resource_abuse");
    await shield.close();
  });
});

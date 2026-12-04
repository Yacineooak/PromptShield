import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { LexicalHashingEmbeddingProvider } from "@promptshield-js/core";
import { TransformersEmbeddingProvider } from "@promptshield-js/embeddings";

/**
 * The shipped semantic defaults must be the thresholds the committed benchmark
 * calibrated on its dev split; otherwise the "balanced (default)" row would
 * describe a configuration nobody runs. Re-running the benchmark with a
 * different calibration makes this test fail until the defaults are updated.
 */
const results = JSON.parse(
  readFileSync(new URL("../results/semantic-results.json", import.meta.url), "utf8"),
) as { calibration: Record<string, { threshold: number; margin: number } | null> };

describe("semantic defaults match the committed calibration", () => {
  it("lexical-concept provider", () => {
    const p = new LexicalHashingEmbeddingProvider();
    const cal = results.calibration[p.model];
    expect(cal).toBeTruthy();
    expect(p.profile).toMatchObject({ threshold: cal?.threshold, margin: cal?.margin });
  });

  it("MiniLM provider", () => {
    const p = new TransformersEmbeddingProvider();
    const cal = results.calibration[p.model];
    expect(cal).toBeTruthy();
    expect(p.profile).toMatchObject({ threshold: cal?.threshold, margin: cal?.margin });
  });
});

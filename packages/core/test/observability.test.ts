import { describe, expect, it } from "vitest";
import { createJsonLogger, redactFields } from "../src/observability/logger";
import { MetricsRegistry } from "../src/observability/metrics";
import { mergeSpans } from "../src/enforcement/enforcer";

describe("logger", () => {
  it("writes JSON lines with level filtering and redacts sensitive keys", () => {
    const lines: string[] = [];
    const log = createJsonLogger({ level: "info", write: (l) => lines.push(l) });
    log.debug("hidden");
    log.info("hello", {
      apiKey: "sk-live-123",
      nested: { Authorization: "Bearer abc", ok: 1 },
      prompt: "user secret text",
    });
    expect(lines).toHaveLength(1);
    const entry = JSON.parse(lines[0] ?? "{}") as Record<string, unknown>;
    expect(entry.msg).toBe("hello");
    expect(entry.apiKey).toBe("[REDACTED]");
    expect(entry.prompt).toBe("[REDACTED]");
    expect((entry.nested as Record<string, unknown>).Authorization).toBe("[REDACTED]");
    expect((entry.nested as Record<string, unknown>).ok).toBe(1);
  });

  it("bounds recursion and string size", () => {
    const deep: Record<string, unknown> = {};
    let cur = deep;
    for (let i = 0; i < 20; i++) cur = cur.next = {} as Record<string, unknown>;
    expect(JSON.stringify(redactFields(deep))).toContain("MaxDepth");
    expect(String(redactFields("x".repeat(5_000))).length).toBeLessThan(2_100);
  });
});

describe("metrics registry", () => {
  it("renders Prometheus text format with escaped labels", () => {
    const r = new MetricsRegistry();
    r.counter("t_total", "help", ["a"]).inc({ a: 'x"y' }, 2);
    r.histogram("t_ms", "help", [], [1, 10]).observe({}, 5);
    const out = r.render();
    expect(out).toContain('t_total{a="x\\"y"} 2');
    expect(out).toContain('t_ms_bucket{le="1"} 0');
    expect(out).toContain('t_ms_bucket{le="10"} 1');
    expect(out).toContain('t_ms_bucket{le="+Inf"} 1');
    expect(out).toContain("t_ms_count 1");
  });

  it("rejects conflicting metric types", () => {
    const r = new MetricsRegistry();
    r.counter("dup", "h");
    expect(() => r.histogram("dup", "h")).toThrow();
  });
});

describe("mergeSpans", () => {
  it("merges overlapping spans and combines types", () => {
    expect(
      mergeSpans([
        { start: 10, end: 20, type: "a", sensitive: false },
        { start: 15, end: 25, type: "b", sensitive: true },
        { start: 30, end: 31, type: "a", sensitive: false },
      ]),
    ).toEqual([
      { start: 10, end: 25, type: "a+b", sensitive: true },
      { start: 30, end: 31, type: "a", sensitive: false },
    ]);
  });
});

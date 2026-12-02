/**
 * Dependency-free metrics registry with Prometheus text exposition (v0.0.4).
 * Label values must come from bounded sets (enums, detector ids) — never content.
 */
type Labels = Record<string, string>;

function labelKey(names: readonly string[], labels: Labels): string {
  return names.map((n) => labels[n] ?? "").join("\u0001");
}

function escapeLabel(v: string): string {
  return v.replace(/\\/g, "\\\\").replace(/\n/g, "\\n").replace(/"/g, '\\"');
}

function renderLabels(names: readonly string[], key: string, extra?: [string, string]): string {
  const values = key.split("\u0001");
  const pairs = names.map((n, i) => `${n}="${escapeLabel(values[i] ?? "")}"`);
  if (extra) pairs.push(`${extra[0]}="${escapeLabel(extra[1])}"`);
  return pairs.length ? `{${pairs.join(",")}}` : "";
}

const MAX_SERIES = 2_000;

abstract class Metric {
  constructor(
    readonly name: string,
    readonly help: string,
    readonly labelNames: readonly string[],
  ) {
    if (!/^[a-zA-Z_:][a-zA-Z0-9_:]*$/.test(name)) throw new Error(`Invalid metric name: ${name}`);
  }
  abstract render(): string;
}

export class Counter extends Metric {
  private readonly values = new Map<string, number>();

  inc(labels: Labels = {}, value = 1): void {
    if (!(value >= 0)) return;
    const key = labelKey(this.labelNames, labels);
    if (!this.values.has(key) && this.values.size >= MAX_SERIES) return;
    this.values.set(key, (this.values.get(key) ?? 0) + value);
  }

  get(labels: Labels = {}): number {
    return this.values.get(labelKey(this.labelNames, labels)) ?? 0;
  }

  render(): string {
    const lines = [`# HELP ${this.name} ${this.help}`, `# TYPE ${this.name} counter`];
    for (const [k, v] of this.values)
      lines.push(`${this.name}${renderLabels(this.labelNames, k)} ${v}`);
    return lines.join("\n");
  }
}

export class Gauge extends Metric {
  private readonly values = new Map<string, number>();

  set(labels: Labels, value: number): void {
    const key = labelKey(this.labelNames, labels);
    if (!this.values.has(key) && this.values.size >= MAX_SERIES) return;
    this.values.set(key, value);
  }

  render(): string {
    const lines = [`# HELP ${this.name} ${this.help}`, `# TYPE ${this.name} gauge`];
    for (const [k, v] of this.values)
      lines.push(`${this.name}${renderLabels(this.labelNames, k)} ${v}`);
    return lines.join("\n");
  }
}

interface HistogramSeries {
  buckets: number[];
  sum: number;
  count: number;
}

export class Histogram extends Metric {
  private readonly series = new Map<string, HistogramSeries>();

  constructor(
    name: string,
    help: string,
    labelNames: readonly string[],
    readonly buckets: readonly number[],
  ) {
    super(name, help, labelNames);
  }

  observe(labels: Labels, value: number): void {
    if (!Number.isFinite(value)) return;
    const key = labelKey(this.labelNames, labels);
    let s = this.series.get(key);
    if (!s) {
      if (this.series.size >= MAX_SERIES) return;
      s = { buckets: this.buckets.map(() => 0), sum: 0, count: 0 };
      this.series.set(key, s);
    }
    for (let i = 0; i < this.buckets.length; i++)
      if (value <= (this.buckets[i] ?? Infinity)) s.buckets[i] = (s.buckets[i] ?? 0) + 1;
    s.sum += value;
    s.count += 1;
  }

  snapshot(labels: Labels = {}): HistogramSeries | undefined {
    return this.series.get(labelKey(this.labelNames, labels));
  }

  render(): string {
    const lines = [`# HELP ${this.name} ${this.help}`, `# TYPE ${this.name} histogram`];
    for (const [k, s] of this.series) {
      this.buckets.forEach((b, i) =>
        lines.push(
          `${this.name}_bucket${renderLabels(this.labelNames, k, ["le", String(b)])} ${s.buckets[i] ?? 0}`,
        ),
      );
      lines.push(
        `${this.name}_bucket${renderLabels(this.labelNames, k, ["le", "+Inf"])} ${s.count}`,
      );
      lines.push(`${this.name}_sum${renderLabels(this.labelNames, k)} ${s.sum}`);
      lines.push(`${this.name}_count${renderLabels(this.labelNames, k)} ${s.count}`);
    }
    return lines.join("\n");
  }
}

export class MetricsRegistry {
  private readonly metrics = new Map<string, Metric>();

  counter(name: string, help: string, labelNames: readonly string[] = []): Counter {
    return this.getOrCreate(name, () => new Counter(name, help, labelNames), Counter);
  }

  gauge(name: string, help: string, labelNames: readonly string[] = []): Gauge {
    return this.getOrCreate(name, () => new Gauge(name, help, labelNames), Gauge);
  }

  histogram(
    name: string,
    help: string,
    labelNames: readonly string[] = [],
    buckets: readonly number[] = LATENCY_BUCKETS_MS,
  ): Histogram {
    return this.getOrCreate(name, () => new Histogram(name, help, labelNames, buckets), Histogram);
  }

  /** Prometheus text exposition format. */
  render(): string {
    return `${[...this.metrics.values()].map((m) => m.render()).join("\n")}\n`;
  }

  private getOrCreate<T extends Metric>(
    name: string,
    create: () => T,
    ctor: abstract new (...args: never[]) => T,
  ): T {
    const existing = this.metrics.get(name);
    if (existing) {
      if (!(existing instanceof ctor))
        throw new Error(`Metric ${name} already registered with a different type`);
      return existing;
    }
    const m = create();
    this.metrics.set(name, m);
    return m;
  }
}

export const LATENCY_BUCKETS_MS = [
  0.5, 1, 2, 5, 10, 15, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000,
];
export const SCORE_BUCKETS = [0, 10, 20, 30, 45, 60, 70, 80, 90, 100];

/** The standard PromptShield metric set. */
export class PromptShieldMetrics {
  readonly requests: Counter;
  readonly detections: Counter;
  readonly blocked: Counter;
  readonly actions: Counter;
  readonly detectorLatency: Histogram;
  readonly pipelineLatency: Histogram;
  readonly detectorFailures: Counter;
  readonly classifierCalls: Counter;
  readonly classifierCost: Counter;
  readonly riskScore: Histogram;
  readonly redactions: Counter;
  readonly upstreamErrors: Counter;
  readonly falsePositiveReports: Counter;
  readonly eventsDropped: Counter;
  readonly toolDecisions: Counter;

  constructor(readonly registry: MetricsRegistry = new MetricsRegistry()) {
    const r = registry;
    this.requests = r.counter("promptshield_requests_total", "Inspections performed", [
      "direction",
      "mode",
    ]);
    this.detections = r.counter(
      "promptshield_detections_total",
      "Detector results with detected=true",
      ["category", "layer"],
    );
    this.blocked = r.counter(
      "promptshield_blocked_requests_total",
      "Inspections whose decision did not allow processing",
      ["direction", "action"],
    );
    this.actions = r.counter("promptshield_actions_total", "Final actions by channel", [
      "channel",
      "action",
    ]);
    this.detectorLatency = r.histogram(
      "promptshield_detector_latency_ms",
      "Per-detector latency (ms)",
      ["detector"],
    );
    this.pipelineLatency = r.histogram(
      "promptshield_pipeline_latency_ms",
      "End-to-end inspection latency (ms)",
      ["direction", "mode"],
    );
    this.detectorFailures = r.counter(
      "promptshield_detector_failures_total",
      "Detector failures/timeouts",
      ["detector", "reason"],
    );
    this.classifierCalls = r.counter(
      "promptshield_classifier_calls_total",
      "Classifier escalations",
      ["outcome"],
    );
    this.classifierCost = r.counter(
      "promptshield_classifier_cost_total",
      "Estimated classifier cost",
      ["currency"],
    );
    this.riskScore = r.histogram(
      "promptshield_risk_score",
      "Request-level risk score distribution",
      ["direction"],
      SCORE_BUCKETS,
    );
    this.redactions = r.counter("promptshield_redactions_total", "Redactions applied", ["type"]);
    this.upstreamErrors = r.counter(
      "promptshield_upstream_errors_total",
      "Upstream provider errors (proxy)",
      ["kind"],
    );
    this.falsePositiveReports = r.counter(
      "promptshield_false_positive_reports_total",
      "False positives reported by operators/users",
      ["category"],
    );
    this.eventsDropped = r.counter(
      "promptshield_events_dropped_total",
      "Security events dropped by a failing/overflowing sink",
      ["sink"],
    );
    this.toolDecisions = r.counter("promptshield_tool_decisions_total", "Tool gateway decisions", [
      "decision",
    ]);
  }
}

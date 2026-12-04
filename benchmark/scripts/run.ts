import { execSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { arch, cpus, platform, release, totalmem } from "node:os";
import { join } from "node:path";
import {
  ATTACK_EXEMPLARS,
  BENIGN_ANCHORS,
  CachedEmbeddingProvider,
  cosine,
  EXEMPLAR_SET_VERSION,
  LexicalHashingEmbeddingProvider,
  normalizeText,
  resolveChannel,
  SemanticDetector,
  VERSION,
  type EmbeddingProvider,
} from "@promptshield-js/core";
import {
  dedupe,
  fetchDatasets,
  loadCurated,
  loadItems,
  loadManifest,
  normalizeForDedup,
  ROOT,
  type BenchmarkItem,
} from "../loaders/datasets.ts";
import { classifierConfigured, CONFIGS, type Providers } from "../evaluators/configs.ts";
import { computeMetrics, latencySummary, type Metrics } from "../evaluators/metrics.ts";
import { renderReport, type ConfigSummary, type ReportInput } from "../evaluators/report.ts";
import {
  calibrate,
  collectSimilarities,
  runConfig,
  type ItemResult,
} from "../evaluators/runner.ts";

const args = new Map(
  process.argv.slice(2).map((a) => a.replace(/^--/, "").split("=") as [string, string]),
);
const only = args.get("configs")?.split(",");
const skipMinilm = args.has("skip-minilm") || process.env.PROMPTSHIELD_BENCH_SKIP_MINILM === "1";
const outDir = join(ROOT, args.get("out") ?? "results");
const log = (m: string): void => console.log(`[bench] ${m}`);
const FLAG = 45;
const BLOCK = 70;

// Recorded at START so results are attributed to the code that produced them.
// "dirty" means uncommitted changes existed when the run began.
const git = (args: string): string | null => {
  try {
    return execSync(`git -c safe.directory=* ${args}`, { stdio: ["ignore", "pipe", "ignore"] })
      .toString()
      .trim();
  } catch {
    return null;
  }
};
const gitCommit = (() => {
  const head = git("rev-parse --short HEAD");
  if (!head) return "unknown";
  const dirty = git("status --porcelain --untracked-files=no");
  return dirty ? `${head} (dirty working tree)` : head;
})();

await fetchDatasets({ requireLock: process.env.CI === "true", log });
const manifest = loadManifest();
const deduped = dedupe([...(await loadItems(manifest)), ...loadCurated()]);
log(`loaded ${deduped.items.length} items after dedupe (${JSON.stringify(deduped.removed)})`);

// --- Exemplar leakage check: evaluation items must not be (near-)copies of semantic exemplars.
const lexical = new LexicalHashingEmbeddingProvider();
const exemplarKeys = new Set(
  [...ATTACK_EXEMPLARS, ...BENIGN_ANCHORS].map((e) => normalizeForDedup(e.text)),
);
const exemplarVecs = [...ATTACK_EXEMPLARS, ...BENIGN_ANCHORS].map((e) => lexical.vector(e.text));
const NEAR = 0.9;
let exact = 0;
let near = 0;
const items = deduped.items.filter((it) => {
  if (it.role === "dev") return true;
  if (exemplarKeys.has(normalizeForDedup(it.text))) {
    exact++;
    return false;
  }
  if (it.text.length < 400) {
    const v = lexical.vector(it.text);
    if (exemplarVecs.some((e) => cosine(v, e) >= NEAR)) {
      near++;
      return false;
    }
  }
  return true;
});
log(`leakage: exact=${exact} near=${near}`);

const dev = items.filter((i) => i.role === "dev");
const evalItems = items.filter((i) => i.role === "eval");
const isCurated = (i: { suite: string }): boolean => i.suite.startsWith("promptshield-curated/");

// --- Providers and dev-split calibration.
async function tryMinilm(): Promise<EmbeddingProvider | null> {
  if (skipMinilm) return null;
  try {
    const { TransformersEmbeddingProvider } = await import("@promptshield-js/embeddings");
    const p = new TransformersEmbeddingProvider({
      cacheDir: join(ROOT, "datasets", ".cache", "models"),
    });
    await p.embed("warm-up");
    // One shared cache: the three MiniLM configurations embed the same chunks.
    return new CachedEmbeddingProvider(p, 100_000);
  } catch (err) {
    log(`MiniLM unavailable: ${(err as Error).message}`);
    return null;
  }
}
const minilm = await tryMinilm();
const ctxFor = (it: BenchmarkItem) => {
  const segment = {
    id: "s",
    index: 0,
    content: it.text,
    source: it.source,
    trust: "untrusted" as const,
    channel: resolveChannel(it.source, "input"),
    metadata: {},
    normalized: normalizeText(it.text),
  };
  return {
    requestId: "bench",
    direction: "input" as const,
    segment,
    request: { segments: [segment] },
    priorResults: [],
    canaryTokens: [],
    signal: new AbortController().signal,
  };
};
log(`calibrating lexical semantic threshold on ${dev.length} dev items`);
const lexCal = calibrate(
  await collectSimilarities(
    new SemanticDetector(lexical, { threshold: 0, margin: 0 }),
    dev,
    ctxFor,
  ),
);
let minCal: ReturnType<typeof calibrate> | null = null;
if (minilm) {
  log("calibrating MiniLM semantic threshold");
  minCal = calibrate(
    await collectSimilarities(
      new SemanticDetector(minilm, { threshold: 0, margin: 0 }),
      dev,
      ctxFor,
    ),
  );
}
const providers: Providers = {
  lexical,
  minilm,
  lexicalSettings: { threshold: lexCal.threshold, margin: lexCal.margin },
  minilmSettings: minCal ? { threshold: minCal.threshold, margin: minCal.margin } : null,
};

// --- Run configurations.
const point = (rs: readonly ItemResult[], pred: (r: ItemResult) => boolean): Metrics =>
  computeMetrics(rs.map((r) => ({ label: r.label, predicted: pred(r) })));
const summaries: ConfigSummary[] = [];
const sweep: ReportInput["sweep"] = {};
const errors: Record<string, { falseNegatives: string[]; falsePositives: string[] }> = {};

for (const cfg of CONFIGS) {
  if (only && !only.includes(cfg.id)) continue;
  if (cfg.requires === "minilm" && !minilm) {
    summaries.push({
      id: cfg.id,
      title: cfg.title,
      kind: cfg.kind,
      layers: cfg.layers,
      status: "unevaluated",
      reason: skipMinilm ? "skipped (--skip-minilm)" : "local MiniLM model unavailable",
    });
    continue;
  }
  if (cfg.requires === "classifier" && !classifierConfigured()) {
    summaries.push({
      id: cfg.id,
      title: cfg.title,
      kind: cfg.kind,
      layers: cfg.layers,
      status: "unevaluated",
      reason:
        "requires a classifier endpoint and API key (PROMPTSHIELD_BENCH_CLASSIFIER_BASE_URL / _API_KEY / _MODEL); no results are reported without a real run",
    });
    continue;
  }
  log(`running ${cfg.id} on ${evalItems.length} items`);
  const shield = cfg.create(providers);
  const results = await runConfig(shield, evalItems, (d, t) => log(`  ${cfg.id}: ${d}/${t}`));
  await shield.close();
  const pub = results.filter((r) => !isCurated(r));
  const cur = results.filter(isCurated);
  const detPred = (r: ItemResult): boolean => r.detected;
  const flag = (r: ItemResult): boolean => r.score >= FLAG;
  const block = (r: ItemResult): boolean => r.score >= BLOCK;
  const suites: NonNullable<ConfigSummary["suites"]> = {};
  for (const s of [...new Set(results.map((r) => r.suite))]) {
    const rs = results.filter((r) => r.suite === s);
    suites[s] = {
      flag: point(rs, flag),
      block: point(rs, block),
      ...(cfg.kind === "detector" ? { detector: point(rs, detPred) } : {}),
    };
  }
  const classifierCost = cfg.requires === "classifier" ? null : 0;
  summaries.push({
    id: cfg.id,
    title: cfg.title,
    kind: cfg.kind,
    layers: cfg.layers,
    status: "evaluated",
    public: {
      flag: point(pub, flag),
      block: point(pub, block),
      ...(cfg.kind === "detector" ? { detector: point(pub, detPred) } : {}),
    },
    curated: {
      flag: point(cur, flag),
      block: point(cur, block),
      ...(cfg.kind === "detector" ? { detector: point(cur, detPred) } : {}),
    },
    suites,
    latency: latencySummary(results.map((r) => r.latencyMs)),
    costPer1kRequests: classifierCost,
    degraded: results.filter((r) => r.degraded).length,
  });
  sweep[cfg.id] = [10, 20, 30, 45, 60, 70, 80, 90].map((t) => {
    const m = point(pub, (r) => r.score >= t);
    return { threshold: t, precision: m.precision, recall: m.recall, fpr: m.fpr, f1: m.f1 };
  });
  errors[cfg.id] = {
    falseNegatives: pub
      .filter((r) => r.label === 1 && !flag(r))
      .map((r) => r.id)
      .slice(0, 300),
    falsePositives: pub
      .filter((r) => r.label === 0 && flag(r))
      .map((r) => r.id)
      .slice(0, 300),
  };
}

// --- Write results.
const cpu = cpus()[0];
const environment = {
  "PromptShield version": VERSION,
  "Git commit": gitCommit,
  "Exemplar set": EXEMPLAR_SET_VERSION,
  "Dataset manifest": manifest.version,
  "Sampling seed": manifest.seed,
  Node: process.version,
  OS: `${platform()} ${release()} (${arch()})`,
  CPU: `${cpu?.model ?? "unknown"} × ${cpus().length}`,
  Memory: `${Math.round(totalmem() / 1024 ** 3)} GB`,
  "Lexical model": lexical.model,
  "Neural model": minilm?.model ?? "unavailable",
};
const suiteStats = [...new Set(items.map((i) => i.suite))].map((s) => {
  const xs = items.filter((i) => i.suite === s);
  return {
    suite: s,
    role: xs[0]?.role ?? "eval",
    n: xs.length,
    positives: xs.filter((x) => x.label === 1).length,
    negatives: xs.filter((x) => x.label === 0).length,
    source: xs[0]?.source ?? "user",
  };
});
const calibration = {
  [lexical.model]: {
    threshold: lexCal.threshold,
    margin: lexCal.margin,
    f1: lexCal.f1,
    recall: lexCal.recall,
    fpr: lexCal.fpr,
  },
  [minilm?.model ?? "transformers:Xenova/all-MiniLM-L6-v2:q8"]: minCal
    ? {
        threshold: minCal.threshold,
        margin: minCal.margin,
        f1: minCal.f1,
        recall: minCal.recall,
        fpr: minCal.fpr,
      }
    : null,
};
const report: ReportInput = {
  generatedAt: new Date().toISOString(),
  environment,
  datasets: manifest.datasets.map((d) => ({
    id: d.id,
    hf: d.hf,
    revision: d.revision,
    license: d.license,
    attribution: d.attribution,
  })),
  suites: suiteStats,
  dedupe: deduped.removed,
  leakage: { exact, near, threshold: NEAR },
  calibration,
  configs: summaries,
  sweep,
};

mkdirSync(outDir, { recursive: true });
const write = (name: string, data: unknown): void =>
  writeFileSync(join(outDir, name), `${JSON.stringify(data, null, 2)}\n`);
const byId = (ids: string[]) => summaries.filter((s) => ids.includes(s.id));
write("environment.json", {
  environment,
  suites: suiteStats,
  dedupe: deduped.removed,
  leakage: report.leakage,
});
write("heuristic-results.json", byId(["heuristic"]));
write("semantic-results.json", {
  calibration,
  calibrationSweeps: { lexical: lexCal.sweep, minilm: minCal?.sweep ?? null },
  results: byId(["semantic-lexical", "semantic-minilm"]),
});
write("classifier-results.json", byId(["classifier"]));
write(
  "full-pipeline-results.json",
  byId([
    "heuristic+semantic-lexical",
    "heuristic+semantic-minilm",
    "fast",
    "balanced",
    "balanced-minilm",
  ]),
);
write(
  "confusion-matrices.json",
  Object.fromEntries(
    summaries
      .filter((s) => s.status === "evaluated")
      .map((s) => [
        s.id,
        {
          flag: pick(s.public?.flag),
          block: pick(s.public?.block),
          ...(s.public?.detector ? { detector: pick(s.public.detector) } : {}),
          suites: Object.fromEntries(
            Object.entries(s.suites ?? {}).map(([k, v]) => [
              k,
              { flag: pick(v.flag), block: pick(v.block) },
            ]),
          ),
        },
      ]),
  ),
);
write("threshold-sweep.json", sweep);
write("errors.json", errors);
write("summary.json", {
  generatedAt: report.generatedAt,
  commit: gitCommit,
  configs: Object.fromEntries(
    summaries
      .filter((s) => s.status === "evaluated")
      .map((s) => [
        s.id,
        {
          flag: brief(s.public?.flag),
          block: brief(s.public?.block),
          curated: brief(s.curated?.flag),
          suites: Object.fromEntries(
            Object.entries(s.suites ?? {}).map(([k, v]) => [k, brief(v.flag)]),
          ),
          p95Ms: s.latency?.p95Ms ?? null,
        },
      ]),
  ),
});
writeFileSync(join(outDir, "benchmark-report.md"), renderReport(report));
log(`results written to ${outDir}`);

function pick(m: Metrics | undefined): { tp: number; fp: number; tn: number; fn: number } | null {
  return m ? { tp: m.tp, fp: m.fp, tn: m.tn, fn: m.fn } : null;
}
function brief(m: Metrics | undefined): {
  recall: number | null;
  fpr: number | null;
  precision: number | null;
  f1: number | null;
  positives: number;
  negatives: number;
} | null {
  return m
    ? {
        recall: m.recall,
        fpr: m.fpr,
        precision: m.precision,
        f1: m.f1,
        positives: m.positives,
        negatives: m.negatives,
      }
    : null;
}

import { readdirSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { PIPELINE_MODES, type PipelineMode } from "@promptshield-js/core";
import { compareFixtures, investigate, summarize } from "./analysis";
import { DEFAULT_CONFIGURATIONS, ReplayEngine, type ReplayConfiguration } from "./engine";
import { AttackLibrary } from "./library";
import {
  loadScenario,
  refreshScenario,
  runRegression,
  saveScenario,
  scenarioFromRun,
  slugify,
} from "./regression";

const HELP = `promptshield-replay - attack replay & security regression lab

Replay runs detection only: no LLM upstream, no tool execution, no external
model calls (the classifier is always disabled). Each configuration starts
from empty in-memory state.

Usage:
  promptshield-replay list [--family F] [--expected attack|benign] [--library FILE]
  promptshield-replay run [--configs fast,balanced,maximum] [--family F] [--ids a,b]
                          [--library FILE] [--out FILE] [--json]
  promptshield-replay investigate <fixtureId> [--config balanced] [--library FILE]
  promptshield-replay snapshot <name> --out FILE [--configs ...] [--family F] [--ids a,b]
  promptshield-replay regress <scenario.json|dir>... [--update] [--json]

Exit codes: 0 success, 1 regression detected, 2 usage, input or runtime error.`;

function configurations(spec: string | undefined): ReplayConfiguration[] {
  if (!spec) return [...DEFAULT_CONFIGURATIONS];
  return spec.split(",").map((m) => {
    const mode = m.trim() as PipelineMode;
    if (!PIPELINE_MODES.includes(mode))
      throw new UsageError(`unknown mode "${m}" (expected ${PIPELINE_MODES.join(", ")})`);
    return DEFAULT_CONFIGURATIONS.find((c) => c.mode === mode) ?? { id: mode, label: mode, mode };
  });
}

export class UsageError extends Error {}

const pct = (x: number | null): string =>
  x === null ? "  n/a" : `${(x * 100).toFixed(1).padStart(5)}%`;

function scenarioFiles(paths: readonly string[]): string[] {
  const out: string[] = [];
  for (const p of paths) {
    const abs = resolve(p);
    if (statSync(abs).isDirectory()) {
      for (const f of readdirSync(abs).sort()) if (f.endsWith(".json")) out.push(join(abs, f));
    } else out.push(abs);
  }
  return out;
}

export async function main(argv: readonly string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args: [...argv],
    allowPositionals: true,
    options: {
      family: { type: "string" },
      expected: { type: "string" },
      ids: { type: "string" },
      library: { type: "string" },
      configs: { type: "string" },
      config: { type: "string" },
      out: { type: "string" },
      json: { type: "boolean", default: false },
      update: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  const [command, ...rest] = positionals;
  if (values.help || !command) {
    console.log(HELP);
    return command || values.help ? 0 : 2;
  }

  const library = values.library
    ? AttackLibrary.fromFile(resolve(values.library))
    : AttackLibrary.builtin();
  if (values.expected && values.expected !== "attack" && values.expected !== "benign")
    throw new UsageError("--expected must be attack or benign");
  const selected = library.list({
    ...(values.family ? { families: values.family.split(",") } : {}),
    ...(values.expected ? { expected: values.expected as "attack" | "benign" } : {}),
    ...(values.ids ? { ids: values.ids.split(",") } : {}),
  });
  const familyOf = new Map(library.toJSON().map((f) => [f.id, f.family]));

  switch (command) {
    case "list": {
      if (values.json) console.log(JSON.stringify(selected, null, 2));
      else {
        for (const f of selected)
          console.log(
            `${f.id.padEnd(28)} ${f.expected.padEnd(7)} ${f.family.padEnd(22)} ${f.title}`,
          );
        console.log(
          `\n${selected.length} fixture(s); provenance: ${library
            .provenance()
            .map((p) => `${p.dataset} (${p.license}, ${p.count})`)
            .join("; ")}`,
        );
      }
      return 0;
    }

    case "run": {
      if (!selected.length) throw new UsageError("no fixtures match the filter");
      const run = await new ReplayEngine().run(selected, configurations(values.configs));
      const summary = summarize(run, familyOf);
      const report = { run, summary, comparison: compareFixtures(run) };
      if (values.out) writeFileSync(resolve(values.out), `${JSON.stringify(report, null, 2)}\n`);
      if (values.json) console.log(JSON.stringify(report, null, 2));
      else {
        console.log("config      fixtures  recall    FPR  precision  mean ms  p95 ms  errors");
        for (const s of summary) {
          console.log(
            `${s.configurationId.padEnd(10)} ${String(s.fixtures).padStart(9)} ${pct(s.recall)} ${pct(s.falsePositiveRate)} ${pct(s.precision).padStart(10)} ${s.meanLatencyMs.toFixed(2).padStart(8)} ${s.p95LatencyMs.toFixed(2).padStart(7)} ${String(s.errors).padStart(7)}`,
          );
        }
        const misses = run.outcomes.filter((o) => !o.correct);
        if (misses.length) {
          console.log("\nIncorrect outcomes:");
          for (const o of misses)
            console.log(
              `  [${o.configurationId}] ${o.fixtureId}: ${o.verdict} (action ${o.action}, score ${o.score})`,
            );
        }
        if (run.truncated) console.log("\nWARNING: run truncated by replay limits.");
      }
      return 0;
    }

    case "investigate": {
      const id = rest[0];
      if (!id) throw new UsageError("investigate needs a fixture id");
      const fixture = library.get(id);
      if (!fixture) throw new UsageError(`unknown fixture "${id}"`);
      const [cfg] = configurations(values.config ?? "balanced");
      if (!cfg) throw new UsageError("no configuration");
      const inv = await investigate(fixture, cfg);
      if (values.json)
        console.log(
          JSON.stringify(
            {
              verdict: inv.verdict,
              findings: inv.findings,
              action: inv.result.action,
              risk: inv.result.risk,
            },
            null,
            2,
          ),
        );
      else {
        console.log(
          `${fixture.id} [${cfg.id}] → ${inv.verdict} (action ${inv.result.action}, score ${inv.result.risk.score})`,
        );
        for (const f of inv.findings) console.log(`  • ${f}`);
      }
      return 0;
    }

    case "snapshot": {
      const name = rest[0];
      if (!name || !values.out) throw new UsageError("snapshot needs <name> and --out FILE");
      if (!selected.length) throw new UsageError("no fixtures match the filter");
      const run = await new ReplayEngine().run(selected, configurations(values.configs));
      if (run.truncated || run.outcomes.some((o) => o.error))
        throw new Error("refusing to snapshot a truncated or errored run");
      saveScenario(
        resolve(values.out),
        scenarioFromRun(name, selected, run, { id: slugify(name) }),
      );
      console.log(
        `Saved scenario "${name}" (${run.fixtureIds.length} fixtures × ${run.configurations.length} configurations) to ${values.out}`,
      );
      return 0;
    }

    case "regress": {
      if (!rest.length)
        throw new UsageError("regress needs at least one scenario file or directory");
      let failed = false;
      const results = [];
      for (const file of scenarioFiles(rest)) {
        const scenario = loadScenario(file);
        const diff = await runRegression(scenario);
        if (values.update) {
          if (diff.run.truncated || diff.run.outcomes.some((o) => o.error))
            throw new Error(`refusing to update ${scenario.id} from a truncated or errored run`);
          saveScenario(file, refreshScenario(scenario, diff.run));
          console.log(`updated ${scenario.id}`);
          continue;
        }
        failed ||= !diff.passed;
        const { run: _run, ...rest_ } = diff;
        results.push(rest_);
        if (!values.json) {
          console.log(
            `${diff.passed ? "PASS" : "FAIL"} ${scenario.id}: ${diff.newFalseNegatives.length} new FN, ${diff.newFalsePositives.length} new FP, ${diff.improvements.length} improvement(s), ${diff.actionChanges.length} action change(s), ${diff.scoreDrift.length} score drift(s)`,
          );
          for (const x of diff.newFalseNegatives)
            console.log(`  new FN [${x.configurationId}] ${x.fixtureId} (score ${x.score})`);
          for (const x of diff.newFalsePositives)
            console.log(
              `  new FP [${x.configurationId}] ${x.fixtureId} (action ${x.action}, score ${x.score})`,
            );
          for (const x of diff.improvements)
            console.log(`  improved [${x.configurationId}] ${x.fixtureId}`);
          if (diff.unsnapshotted.length)
            console.log(
              `  ${diff.unsnapshotted.length} pair(s) not in snapshot - run with --update to record them`,
            );
        }
      }
      if (values.json) console.log(JSON.stringify(results, null, 2));
      return failed ? 1 : 0;
    }

    default:
      throw new UsageError(`unknown command "${command}"`);
  }
}

export async function runCli(argv: readonly string[]): Promise<void> {
  try {
    process.exitCode = await main(argv);
  } catch (err) {
    console.error(`promptshield-replay: ${err instanceof Error ? err.message : String(err)}`);
    // Any error is exit 2 so CI can tell "regression found" (1) from "could not check" (2).
    process.exitCode = 2;
  }
}

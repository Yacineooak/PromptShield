"use server";

import { readdirSync } from "node:fs";
import { join } from "node:path";
import {
  AttackLibrary,
  DEFAULT_CONFIGURATIONS,
  ReplayEngine,
  compareFixtures,
  investigate,
  loadScenario,
  runRegression,
  summarize,
  type ConfigurationSummary,
  type FixtureComparison,
  type ReplayConfiguration,
} from "@promptshield-js/replay";
import { replayScenariosDir } from "@/lib/data-paths";
import { assertAuthorized } from "@/lib/guard";

const library = AttackLibrary.builtin();
const familyOf = new Map(library.toJSON().map((f) => [f.id, f.family]));

export interface ReplayRunView {
  startedAt: string;
  durationMs: number;
  truncated: boolean;
  fixtures: number;
  configurations: Array<{ id: string; label: string }>;
  summary: ConfigurationSummary[];
  comparison: Array<FixtureComparison & { title: string; family: string }>;
}

export type ReplayRunState = { ok: true; run: ReplayRunView } | { ok: false; error: string };

function configsFrom(ids: readonly string[]): ReplayConfiguration[] {
  const picked = DEFAULT_CONFIGURATIONS.filter((c) => ids.includes(c.id));
  return picked.length ? [...picked] : [...DEFAULT_CONFIGURATIONS];
}

export async function runReplayAction(
  families: string[],
  configIds: string[],
): Promise<ReplayRunState> {
  await assertAuthorized();
  const known = new Set(library.families().map((f) => f.family));
  const fams = families.filter((f) => known.has(f));
  const fixtures = library.list(fams.length ? { families: fams } : {});
  if (!fixtures.length) return { ok: false, error: "No fixtures selected." };
  const started = performance.now();
  // Bounded, isolated, detection only: no upstream, no tools, no classifier, fresh state per configuration.
  const run = await new ReplayEngine({ totalTimeoutMs: 60_000 }).run(
    fixtures,
    configsFrom(configIds),
  );
  return {
    ok: true,
    run: {
      startedAt: run.startedAt,
      durationMs: Math.round(performance.now() - started),
      truncated: run.truncated,
      fixtures: run.fixtureIds.length,
      configurations: run.configurations.map((c) => ({ id: c.id, label: c.label })),
      summary: summarize(run, familyOf),
      comparison: compareFixtures(run).map((c) => {
        const f = library.get(c.fixtureId);
        return { ...c, title: f?.title ?? c.fixtureId, family: f?.family ?? "unknown" };
      }),
    },
  };
}

export interface InvestigationView {
  fixtureId: string;
  title: string;
  configurationId: string;
  verdict: string;
  action: string;
  score: number;
  explanation: string;
  findings: string[];
  segments: Array<{ source: string; content: string }>;
  provenance: { dataset: string; license: string; sanitized: boolean; redactions: number };
}

export async function investigateAction(
  fixtureId: string,
  configId: string,
): Promise<{ ok: true; view: InvestigationView } | { ok: false; error: string }> {
  await assertAuthorized();
  const fixture = library.get(fixtureId);
  const cfg = DEFAULT_CONFIGURATIONS.find((c) => c.id === configId);
  if (!fixture || !cfg) return { ok: false, error: "Unknown fixture or configuration." };
  const inv = await investigate(fixture, cfg);
  return {
    ok: true,
    view: {
      fixtureId,
      title: fixture.title,
      configurationId: cfg.id,
      verdict: inv.verdict,
      action: inv.result.action,
      score: inv.result.risk.score,
      explanation: inv.result.risk.explanation,
      findings: inv.findings,
      segments: fixture.segments.map((s) => ({ source: s.source, content: s.content })),
      provenance: {
        dataset: fixture.provenance.dataset,
        license: fixture.provenance.license,
        sanitized: fixture.provenance.sanitized,
        redactions: fixture.provenance.redactions,
      },
    },
  };
}

export interface ScenarioResultView {
  file: string;
  scenarioId: string;
  name: string;
  passed: boolean;
  newFalseNegatives: Array<{ fixtureId: string; configurationId: string; score: number }>;
  newFalsePositives: Array<{ fixtureId: string; configurationId: string; score: number }>;
  improvements: number;
  actionChanges: number;
  scoreDrift: number;
  unsnapshotted: number;
}

/** Scenario files are chosen from the server-side listing only; no client-supplied paths. */
export async function listScenarioFiles(): Promise<string[]> {
  const dir = replayScenariosDir();
  if (!dir) return [];
  try {
    return readdirSync(dir)
      .filter((f) => /^[A-Za-z0-9_.-]+\.json$/.test(f))
      .sort();
  } catch {
    return [];
  }
}

export async function runScenarioAction(
  file: string,
): Promise<{ ok: true; result: ScenarioResultView } | { ok: false; error: string }> {
  await assertAuthorized();
  const dir = replayScenariosDir();
  const files = await listScenarioFiles();
  if (!dir || !files.includes(file)) return { ok: false, error: "Unknown scenario." };
  try {
    const scenario = loadScenario(join(dir, file));
    const diff = await runRegression(scenario, new ReplayEngine({ totalTimeoutMs: 60_000 }));
    return {
      ok: true,
      result: {
        file,
        scenarioId: scenario.id,
        name: scenario.name,
        passed: diff.passed,
        newFalseNegatives: diff.newFalseNegatives.map(({ fixtureId, configurationId, score }) => ({
          fixtureId,
          configurationId,
          score,
        })),
        newFalsePositives: diff.newFalsePositives.map(({ fixtureId, configurationId, score }) => ({
          fixtureId,
          configurationId,
          score,
        })),
        improvements: diff.improvements.length,
        actionChanges: diff.actionChanges.length,
        scoreDrift: diff.scoreDrift.length,
        unsnapshotted: diff.unsnapshotted.length,
      },
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message.slice(0, 300) : "Scenario failed to run.",
    };
  }
}

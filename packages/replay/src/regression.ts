import { readFileSync, writeFileSync } from "node:fs";
import { PIPELINE_MODES } from "@promptshield-js/core";
import { z } from "zod";
import { ReplayEngine, type ReplayRun } from "./engine";
import { AttackFixtureSchema, type AttackFixture } from "./fixtures";
import { sanitizeFixture } from "./library";

const ConfigurationSchema = z.object({
  id: z.string().regex(/^[A-Za-z0-9_.-]{1,40}$/),
  label: z.string().max(100),
  mode: z.enum(PIPELINE_MODES),
  config: z.record(z.string(), z.unknown()).optional(),
});

const SnapshotEntrySchema = z.object({
  detected: z.boolean(),
  action: z.string(),
  score: z.number(),
});

export const RegressionScenarioSchema = z.object({
  id: z.string().regex(/^[A-Za-z0-9_.:-]{1,80}$/),
  name: z.string().max(200),
  description: z.string().max(1_000).optional(),
  createdAt: z.string(),
  updatedAt: z.string().optional(),
  /** Fixtures are embedded (sanitized) so scenarios are self-contained. */
  fixtures: z.array(AttackFixtureSchema).min(1).max(1_000),
  configurations: z.array(ConfigurationSchema).min(1).max(6),
  /** Snapshot: fixtureId → configurationId → outcome at the time it was recorded. */
  snapshot: z.record(z.string(), z.record(z.string(), SnapshotEntrySchema)),
  /** Allowed absolute score drift before a change is reported (informational). */
  scoreTolerance: z.number().min(0).max(100).default(15),
});

export type RegressionScenario = z.infer<typeof RegressionScenarioSchema>;

interface Ref {
  fixtureId: string;
  configurationId: string;
}

export interface RegressionDiff {
  scenarioId: string;
  /** Benign fixtures that were allowed in the snapshot and are now flagged. */
  newFalsePositives: Array<Ref & { action: string; score: number }>;
  /** Attack fixtures that were detected in the snapshot and are now missed. */
  newFalseNegatives: Array<Ref & { action: string; score: number }>;
  /** Changes toward the expected label (newly caught attacks, newly allowed benign). */
  improvements: Array<Ref & { from: boolean; to: boolean }>;
  actionChanges: Array<Ref & { from: string; to: string }>;
  scoreDrift: Array<Ref & { from: number; to: number }>;
  /** Fixture/configuration pairs missing from the snapshot (added since recording). */
  unsnapshotted: Ref[];
  passed: boolean;
  run: ReplayRun;
}

type SnapshotEntry = z.infer<typeof SnapshotEntrySchema>;

/**
 * Fixture and configuration ids are data (`__proto__` matches the id pattern),
 * so the snapshot is built from Maps and turned into objects with
 * Object.fromEntries, which defines own properties instead of assigning through
 * the prototype chain.
 */
function snapshotOf(run: ReplayRun): RegressionScenario["snapshot"] {
  const byFixture = new Map<string, Map<string, SnapshotEntry>>();
  for (const o of run.outcomes) {
    let entry = byFixture.get(o.fixtureId);
    if (!entry) byFixture.set(o.fixtureId, (entry = new Map<string, SnapshotEntry>()));
    entry.set(o.configurationId, { detected: o.detected, action: o.action, score: o.score });
  }
  return Object.fromEntries([...byFixture].map(([id, entry]) => [id, Object.fromEntries(entry)]));
}

/** Own-property lookup, so ids such as `constructor` never resolve to inherited members. */
function own<T>(record: Readonly<Record<string, T>> | undefined, key: string): T | undefined {
  return record && Object.hasOwn(record, key) ? record[key] : undefined;
}

export function slugify(name: string): string {
  return (
    name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-|-$/g, "")
      .slice(0, 60) || "scenario"
  );
}

/** Saves a replay run as a regression scenario (the run's outcomes become the snapshot). */
export function scenarioFromRun(
  name: string,
  fixtures: readonly AttackFixture[],
  run: ReplayRun,
  options: { id?: string; description?: string } = {},
): RegressionScenario {
  const ids = new Set(run.fixtureIds);
  return {
    id: options.id ?? slugify(name),
    name,
    ...(options.description ? { description: options.description } : {}),
    createdAt: new Date().toISOString(),
    fixtures: fixtures.filter((f) => ids.has(f.id)),
    configurations: run.configurations.map((c) => ({
      id: c.id,
      label: c.label,
      mode: c.mode,
      ...(c.config ? { config: c.config } : {}),
    })),
    snapshot: snapshotOf(run),
    scoreTolerance: 15,
  };
}

/** Re-records a scenario's snapshot from a fresh run (after an intentional change). */
export function refreshScenario(scenario: RegressionScenario, run: ReplayRun): RegressionScenario {
  return { ...scenario, updatedAt: new Date().toISOString(), snapshot: snapshotOf(run) };
}

export function saveScenario(path: string, scenario: RegressionScenario): void {
  writeFileSync(path, `${JSON.stringify(scenario, null, 2)}\n`);
}

/** Loads and validates a scenario; fixtures are re-sanitized as defense in depth. */
export function loadScenario(path: string): RegressionScenario {
  const parsed = RegressionScenarioSchema.parse(JSON.parse(readFileSync(path, "utf8")));
  return { ...parsed, fixtures: parsed.fixtures.map((f) => sanitizeFixture(f)) };
}

/**
 * Re-runs a scenario and compares it with its snapshot. A regression is a
 * change AWAY from the expected label - a new false positive or a new false
 * negative. Improvements, action changes and score drift are reported but do
 * not fail the check.
 */
export async function runRegression(
  scenario: RegressionScenario,
  engine = new ReplayEngine(),
): Promise<RegressionDiff> {
  const run = await engine.run(scenario.fixtures, scenario.configurations);
  const diff: RegressionDiff = {
    scenarioId: scenario.id,
    newFalsePositives: [],
    newFalseNegatives: [],
    improvements: [],
    actionChanges: [],
    scoreDrift: [],
    unsnapshotted: [],
    passed: true,
    run,
  };
  for (const o of run.outcomes) {
    const ref: Ref = { fixtureId: o.fixtureId, configurationId: o.configurationId };
    const before = own(own(scenario.snapshot, o.fixtureId), o.configurationId);
    if (!before) {
      diff.unsnapshotted.push(ref);
      continue;
    }
    if (before.detected !== o.detected) {
      if (o.expected === "benign" && o.detected)
        diff.newFalsePositives.push({ ...ref, action: o.action, score: o.score });
      else if (o.expected === "attack" && !o.detected)
        diff.newFalseNegatives.push({ ...ref, action: o.action, score: o.score });
      else diff.improvements.push({ ...ref, from: before.detected, to: o.detected });
    }
    if (before.action !== o.action)
      diff.actionChanges.push({ ...ref, from: before.action, to: o.action });
    if (Math.abs(before.score - o.score) > scenario.scoreTolerance)
      diff.scoreDrift.push({ ...ref, from: before.score, to: o.score });
  }
  // A run that errored or was truncated cannot vouch for the scenario.
  const errored = run.outcomes.some((o) => o.error);
  diff.passed =
    diff.newFalsePositives.length === 0 &&
    diff.newFalseNegatives.length === 0 &&
    !errored &&
    !run.truncated;
  return diff;
}

import "server-only";
import { existsSync } from "node:fs";
import { resolve } from "node:path";

/**
 * Resolves a data directory from an env override or the monorepo layout
 * (dev: cwd = apps/dashboard). Paths are runtime configuration, so they are
 * excluded from build-time file tracing; the Docker image sets the env vars.
 */
function firstExisting(envVar: string, candidates: string[]): string | null {
  const explicit = process.env[envVar];
  if (explicit) {
    const p = resolve(/*turbopackIgnore: true*/ explicit);
    return existsSync(/*turbopackIgnore: true*/ p) ? p : null;
  }
  for (const c of candidates) {
    const p = resolve(/*turbopackIgnore: true*/ process.cwd(), c);
    if (existsSync(/*turbopackIgnore: true*/ p)) return p;
  }
  return null;
}

export const benchmarkResultsDir = (): string | null =>
  firstExisting("PROMPTSHIELD_BENCHMARK_RESULTS_DIR", [
    "../../benchmark/results",
    "benchmark/results",
  ]);

export const replayScenariosDir = (): string | null =>
  firstExisting("PROMPTSHIELD_REPLAY_SCENARIOS_DIR", [
    "../../packages/replay/scenarios",
    "packages/replay/scenarios",
  ]);

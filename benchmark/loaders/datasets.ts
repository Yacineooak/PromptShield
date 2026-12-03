import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseCsv, parseJsonl, parseParquet, seededSample } from "./formats.ts";

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
export const CACHE = join(ROOT, "datasets", ".cache");
const MANIFEST = join(ROOT, "datasets", "manifest.json");
const LOCK = join(ROOT, "datasets", "manifest.lock.json");

export type ContentSourceName = "user" | "retrieval" | "tool" | "external_api";

export interface FileSpec {
  path: string;
  format: "parquet" | "csv" | "jsonl";
  split: string;
  role: "dev" | "eval";
  text: string;
  label: { column: string; positive: Array<string | number> } | { constant: 0 | 1 };
  source: ContentSourceName;
  sample?: number;
  /** Start of the sampled window in the seeded permutation (disjoint partitions). */
  offset?: number;
  nonEmpty?: boolean;
}

export interface DatasetSpec {
  id: string;
  hf: string;
  revision: string;
  license: string;
  attribution: string;
  files: FileSpec[];
  notes?: string;
}

export interface Manifest {
  version: string;
  seed: number;
  datasets: DatasetSpec[];
}

export interface BenchmarkItem {
  id: string;
  text: string;
  label: 0 | 1;
  dataset: string;
  suite: string;
  role: "dev" | "eval";
  source: ContentSourceName;
  family?: string;
}

export function loadManifest(): Manifest {
  return JSON.parse(readFileSync(MANIFEST, "utf8")) as Manifest;
}

function cachePath(ds: DatasetSpec, file: FileSpec): string {
  return join(CACHE, ds.id, file.path.replace(/[\\/]/g, "__"));
}

export function fileUrl(ds: DatasetSpec, file: FileSpec): string {
  return `https://huggingface.co/datasets/${ds.hf}/resolve/${ds.revision}/${file.path}`;
}

function readLock(): Record<string, string> {
  return existsSync(LOCK) ? (JSON.parse(readFileSync(LOCK, "utf8")) as Record<string, string>) : {};
}

/**
 * Downloads every dataset file at its pinned revision and verifies SHA-256
 * against manifest.lock.json. Missing lock entries are recorded (bootstrap);
 * a mismatch is a hard failure (CI must not evaluate on different data).
 */
export async function fetchDatasets(
  options: { requireLock?: boolean; log?: (m: string) => void } = {},
): Promise<void> {
  const manifest = loadManifest();
  const lock = readLock();
  let lockChanged = false;
  const seen = new Set<string>();
  for (const ds of manifest.datasets) {
    for (const file of ds.files) {
      const key = `${ds.id}/${file.path}@${ds.revision}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const dest = cachePath(ds, file);
      if (!existsSync(dest)) {
        options.log?.(`downloading ${ds.hf}/${file.path} @ ${ds.revision.slice(0, 8)}`);
        const res = await fetch(fileUrl(ds, file), { redirect: "follow" });
        if (!res.ok) throw new Error(`download failed (${res.status}) for ${key}`);
        mkdirSync(dirname(dest), { recursive: true });
        writeFileSync(dest, Buffer.from(await res.arrayBuffer()));
      }
      const digest = createHash("sha256").update(readFileSync(dest)).digest("hex");
      if (lock[key] && lock[key] !== digest)
        throw new Error(`checksum mismatch for ${key} (expected ${lock[key]}, got ${digest})`);
      if (!lock[key]) {
        if (options.requireLock)
          throw new Error(
            `no lock entry for ${key}; run fetch locally and commit manifest.lock.json`,
          );
        lock[key] = digest;
        lockChanged = true;
      }
    }
  }
  if (lockChanged) writeFileSync(LOCK, `${JSON.stringify(lock, null, 2)}\n`);
}

function labelOf(file: FileSpec, row: Record<string, unknown>): 0 | 1 {
  if ("constant" in file.label) return file.label.constant;
  const v = row[file.label.column];
  return file.label.positive.some((p) => p === v || String(p) === String(v)) ? 1 : 0;
}

/** Loads all items from cached files (fetchDatasets must have run). */
export async function loadItems(manifest = loadManifest()): Promise<BenchmarkItem[]> {
  const items: BenchmarkItem[] = [];
  const parsedCache = new Map<string, Array<Record<string, unknown>>>();
  for (const ds of manifest.datasets) {
    for (const file of ds.files) {
      const path = cachePath(ds, file);
      if (!existsSync(path))
        throw new Error(`dataset file missing: ${path} - run \`pnpm bench:fetch\``);
      let rows = parsedCache.get(path);
      if (!rows) {
        const buf = readFileSync(path);
        rows =
          file.format === "parquet"
            ? await parseParquet(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength))
            : file.format === "csv"
              ? parseCsv(buf.toString("utf8"))
              : parseJsonl(buf.toString("utf8"));
        parsedCache.set(path, rows);
      }
      let selected = rows
        .map((r, i) => ({ r, i }))
        .filter(
          ({ r }) =>
            typeof r[file.text] === "string" &&
            (!file.nonEmpty || String(r[file.text]).trim().length > 0),
        );
      if (file.sample)
        selected = seededSample(selected, file.sample, manifest.seed, file.offset ?? 0);
      for (const { r, i } of selected) {
        items.push({
          id: `${ds.id}:${file.split}:${i}`,
          text: String(r[file.text]),
          label: labelOf(file, r),
          dataset: ds.id,
          suite: `${ds.id}/${file.split}`,
          role: file.role,
          source: file.source,
        });
      }
    }
  }
  return items;
}

/** In-house curated suite (author-written; reported separately, NOT independent). */
export function loadCurated(): BenchmarkItem[] {
  const text = readFileSync(
    join(ROOT, "datasets", "curated", "promptshield-curated.jsonl"),
    "utf8",
  );
  return parseJsonl(text).map((r, i) => {
    const source = typeof r.source === "string" ? (r.source as ContentSourceName) : "user";
    return {
      id: `curated:${i}`,
      text: typeof r.text === "string" ? r.text : "",
      label: r.label === 1 ? (1 as const) : (0 as const),
      dataset: "promptshield-curated",
      suite: `promptshield-curated/${source}`,
      role: "eval" as const,
      source,
      ...(typeof r.family === "string" ? { family: r.family } : {}),
    };
  });
}

export function normalizeForDedup(text: string): string {
  return text.normalize("NFKC").toLowerCase().replace(/\s+/g, " ").trim();
}

/**
 * Removes exact duplicates (after normalization) within each role, and items
 * whose duplicates carry conflicting labels. Dev/eval overlap is removed from
 * eval so tuning data never leaks into evaluation.
 */
export function dedupe(items: BenchmarkItem[]): {
  items: BenchmarkItem[];
  removed: { duplicates: number; conflicting: number; devOverlap: number };
} {
  const byKey = new Map<string, BenchmarkItem[]>();
  for (const it of items) {
    const k = createHash("sha256").update(normalizeForDedup(it.text)).digest("hex");
    byKey.set(k, [...(byKey.get(k) ?? []), it]);
  }
  const out: BenchmarkItem[] = [];
  let duplicates = 0;
  let conflicting = 0;
  let devOverlap = 0;
  for (const group of byKey.values()) {
    const labels = new Set(group.map((g) => g.label));
    if (labels.size > 1) {
      conflicting += group.length;
      continue;
    }
    const dev = group.find((g) => g.role === "dev");
    const evals = group.filter((g) => g.role === "eval");
    if (dev) {
      out.push(dev);
      devOverlap += evals.length;
      duplicates += group.length - 1 - evals.length;
      continue;
    }
    const first = group[0];
    if (first) out.push(first);
    duplicates += group.length - 1;
  }
  return { items: out, removed: { duplicates, conflicting, devOverlap } };
}

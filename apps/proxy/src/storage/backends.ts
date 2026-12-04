import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { Logger, PgQueryable, RedisClientLike } from "@promptshield-js/core";

export interface RedisHandle {
  client: RedisClientLike & { ping(): Promise<string>; quit(): Promise<unknown> };
}

export interface PgHandle {
  pool: PgQueryable & { end(): Promise<void> };
}

/** Connects to Redis (lazy driver import; Redis is optional). */
export async function connectRedis(url: string, logger: Logger): Promise<RedisHandle> {
  const { Redis } = await import("ioredis");
  const client = new Redis(url, {
    lazyConnect: true,
    enableOfflineQueue: false,
    maxRetriesPerRequest: 1,
    connectTimeout: 2_000,
    retryStrategy: (times) => Math.min(times * 200, 5_000),
  });
  client.on("error", (err: Error) => logger.warn("redis error", { error: err.message }));
  await client.connect();
  return { client: client as unknown as RedisHandle["client"] };
}

/** Connects to PostgreSQL with a bounded pool. */
export async function connectPostgres(url: string, logger: Logger): Promise<PgHandle> {
  const pg = await import("pg");
  const Pool = (pg.default ?? pg).Pool;
  const pool = new Pool({
    connectionString: url,
    max: 5,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 3_000,
    statement_timeout: 5_000,
  });
  pool.on("error", (err: Error) => logger.warn("postgres pool error", { error: err.message }));
  await pool.query("SELECT 1");
  return { pool: pool as unknown as PgHandle["pool"] };
}

export function migrationsDir(): string {
  const here = dirname(fileURLToPath(import.meta.url));
  for (const candidate of [
    process.env.PROMPTSHIELD_MIGRATIONS_DIR,
    join(here, "../migrations"),
    join(here, "../../migrations"),
    join(here, "../../../infrastructure/postgres/migrations"),
    join(here, "../../../../infrastructure/postgres/migrations"),
  ]) {
    if (!candidate) continue;
    try {
      if (readdirSync(candidate).some((f) => f.endsWith(".sql"))) return resolve(candidate);
    } catch {
      // try next
    }
  }
  throw new Error("migrations directory not found (set PROMPTSHIELD_MIGRATIONS_DIR)");
}

/** Applies *.sql migrations in lexical order, once each, inside transactions. */
export async function migrate(
  pool: PgQueryable,
  dir = migrationsDir(),
  logger?: Logger,
): Promise<string[]> {
  await pool.query(
    "CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())",
  );
  const applied = new Set(
    (await pool.query("SELECT name FROM schema_migrations")).rows.map((r) =>
      String((r as { name: string }).name),
    ),
  );
  const done: string[] = [];
  for (const file of readdirSync(dir)
    .filter((f) => f.endsWith(".sql"))
    .sort()) {
    if (applied.has(file)) continue;
    const sql = readFileSync(join(dir, file), "utf8");
    await pool.query("BEGIN");
    try {
      await pool.query(sql);
      await pool.query("INSERT INTO schema_migrations (name) VALUES ($1)", [file]);
      await pool.query("COMMIT");
      done.push(file);
      logger?.info("migration applied", { migration: file });
    } catch (err) {
      await pool.query("ROLLBACK");
      throw err;
    }
  }
  return done;
}

export interface EventStats {
  windowHours: number;
  total: number;
  blocked: number;
  flagged: number;
  avgDurationMs: number;
  byCategory: Record<string, number>;
  bySeverity: Record<string, number>;
  byAction: Record<string, number>;
  hourly: Array<{ hour: string; total: number; blocked: number }>;
}

/** Aggregates stored events for dashboards (parameterized, bounded window). */
export async function eventStats(
  pool: PgQueryable,
  windowHours = 24,
  table = "security_events",
): Promise<EventStats> {
  const h = Math.min(24 * 90, Math.max(1, Math.floor(windowHours)));
  const since = `now() - ($1::int * interval '1 hour')`;
  const [totals, cats, sev, act, hourly] = await Promise.all([
    pool.query(
      `SELECT count(*)::int AS total, count(*) FILTER (WHERE NOT allowed)::int AS blocked, count(*) FILTER (WHERE action = 'flag')::int AS flagged, coalesce(avg(duration_ms),0)::float AS avg FROM ${table} WHERE occurred_at > ${since}`,
      [h],
    ),
    pool.query(
      `SELECT c AS key, count(*)::int AS n FROM ${table}, unnest(categories) AS c WHERE occurred_at > ${since} GROUP BY c`,
      [h],
    ),
    pool.query(
      `SELECT severity AS key, count(*)::int AS n FROM ${table} WHERE occurred_at > ${since} GROUP BY severity`,
      [h],
    ),
    pool.query(
      `SELECT action AS key, count(*)::int AS n FROM ${table} WHERE occurred_at > ${since} GROUP BY action`,
      [h],
    ),
    pool.query(
      `SELECT date_trunc('hour', occurred_at) AS hour, count(*)::int AS total, count(*) FILTER (WHERE NOT allowed)::int AS blocked FROM ${table} WHERE occurred_at > ${since} GROUP BY 1 ORDER BY 1`,
      [h],
    ),
  ]);
  const t = (totals.rows[0] ?? {}) as {
    total?: number;
    blocked?: number;
    flagged?: number;
    avg?: number;
  };
  const map = (rows: unknown[]): Record<string, number> =>
    Object.fromEntries(
      rows.map((r) => [String((r as { key: string }).key), Number((r as { n: number }).n)]),
    );
  return {
    windowHours: h,
    total: t.total ?? 0,
    blocked: t.blocked ?? 0,
    flagged: t.flagged ?? 0,
    avgDurationMs: Math.round((t.avg ?? 0) * 100) / 100,
    byCategory: map(cats.rows),
    bySeverity: map(sev.rows),
    byAction: map(act.rows),
    hourly: hourly.rows.map((r) => {
      const x = r as { hour: string | Date; total: number; blocked: number };
      return {
        hour: new Date(x.hour).toISOString(),
        total: Number(x.total),
        blocked: Number(x.blocked),
      };
    }),
  };
}

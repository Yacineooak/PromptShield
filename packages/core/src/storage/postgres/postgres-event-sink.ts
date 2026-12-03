import type { EventQuery, EventSink } from "../../observability/events";
import type { Logger } from "../../observability/logger";
import { noopLogger } from "../../observability/logger";
import type { SecurityEvent } from "../../types/events";

/** Structural subset of a `pg` Pool/Client. */
export interface PgQueryable {
  query(text: string, values?: unknown[]): Promise<{ rows: unknown[]; rowCount?: number | null }>;
}

export interface PostgresEventSinkOptions {
  table?: string;
  batchSize?: number;
  flushIntervalMs?: number;
  /** Max buffered events; beyond this the oldest are dropped (counted). */
  maxBuffer?: number;
  logger?: Logger;
  onDrop?: (count: number) => void;
}

const COLUMNS = [
  "id",
  "occurred_at",
  "event_type",
  "request_id",
  "principal_ref",
  "conversation_ref",
  "direction",
  "mode",
  "action",
  "allowed",
  "score",
  "severity",
  "categories",
  "detector_ids",
  "rule_ids",
  "duration_ms",
  "degraded",
  "segments",
  "metadata",
  "payload",
] as const;

function row(e: SecurityEvent): unknown[] {
  return [
    e.id,
    e.timestamp,
    e.type,
    e.requestId,
    e.principalRef ?? null,
    e.conversationRef ?? null,
    e.direction,
    e.mode,
    e.action,
    e.allowed,
    e.score,
    e.severity,
    e.categories,
    e.detectorIds,
    e.ruleIds,
    e.durationMs,
    e.degraded,
    JSON.stringify(e.segments),
    e.metadata ? JSON.stringify(e.metadata) : null,
    e.payload ? JSON.stringify(e.payload) : null,
  ];
}

/**
 * Batched, bounded PostgreSQL sink. Stores structured events only - no prompt
 * content unless `privacy.retainPayloads` populated `payload` upstream.
 * Schema: infrastructure/postgres/migrations/001_security_events.sql.
 */
export class PostgresEventSink implements EventSink {
  private buffer: SecurityEvent[] = [];
  private flushing: Promise<void> | null = null;
  private readonly timer: ReturnType<typeof setInterval>;
  private readonly table: string;
  private readonly logger: Logger;

  constructor(
    private readonly db: PgQueryable,
    private readonly options: PostgresEventSinkOptions = {},
  ) {
    this.table = options.table ?? "security_events";
    if (!/^[a-z_][a-z0-9_]{0,62}$/.test(this.table)) throw new Error("invalid table name");
    this.logger = options.logger ?? noopLogger;
    this.timer = setInterval(() => void this.flush(), options.flushIntervalMs ?? 1_000);
    this.timer.unref?.();
  }

  emit(event: SecurityEvent): void {
    this.buffer.push(event);
    const max = this.options.maxBuffer ?? 10_000;
    if (this.buffer.length > max) {
      const dropped = this.buffer.length - max;
      this.buffer.splice(0, dropped);
      this.options.onDrop?.(dropped);
    }
    if (this.buffer.length >= (this.options.batchSize ?? 50)) void this.flush();
  }

  async flush(): Promise<void> {
    if (this.flushing) return this.flushing;
    if (this.buffer.length === 0) return;
    const batch = this.buffer.splice(0, this.options.batchSize ?? 50);
    this.flushing = (async () => {
      const values: unknown[] = [];
      const tuples = batch.map((e, i) => {
        values.push(...row(e));
        return `(${COLUMNS.map((_, j) => `$${i * COLUMNS.length + j + 1}`).join(",")})`;
      });
      try {
        await this.db.query(
          `INSERT INTO ${this.table} (${COLUMNS.join(",")}) VALUES ${tuples.join(",")} ON CONFLICT (id) DO NOTHING`,
          values,
        );
      } catch (err) {
        this.options.onDrop?.(batch.length);
        this.logger.warn("postgres event sink insert failed", {
          error: err instanceof Error ? err.message : String(err),
          dropped: batch.length,
        });
      }
    })().finally(() => {
      this.flushing = null;
    });
    await this.flushing;
    if (this.buffer.length >= (this.options.batchSize ?? 50)) await this.flush();
  }

  /** Reads events for dashboards (newest first). Parameterized; bounded. */
  async query(q: EventQuery = {}): Promise<SecurityEvent[]> {
    const where: string[] = [];
    const values: unknown[] = [];
    if (q.severity?.length) {
      values.push(q.severity);
      where.push(`severity = ANY($${values.length})`);
    }
    if (q.categories?.length) {
      values.push(q.categories);
      where.push(`categories && $${values.length}::text[]`);
    }
    if (q.actions?.length) {
      values.push(q.actions);
      where.push(`action = ANY($${values.length})`);
    }
    if (q.since) {
      values.push(q.since);
      where.push(`occurred_at >= $${values.length}`);
    }
    if (q.search) {
      values.push(`%${q.search.replace(/[%_\\]/g, (c) => `\\${c}`)}%`);
      where.push(
        `(request_id ILIKE $${values.length} OR array_to_string(rule_ids, ',') ILIKE $${values.length})`,
      );
    }
    values.push(Math.min(1_000, Math.max(1, q.limit ?? 100)));
    const sql = `SELECT * FROM ${this.table}${where.length ? ` WHERE ${where.join(" AND ")}` : ""} ORDER BY occurred_at DESC LIMIT $${values.length}`;
    const res = await this.db.query(sql, values);
    return res.rows.map((r) => {
      const x = r as Record<string, unknown>;
      return {
        id: String(x.id),
        timestamp: new Date(x.occurred_at as string).toISOString(),
        type: x.event_type as SecurityEvent["type"],
        requestId: String(x.request_id),
        ...(typeof x.principal_ref === "string" ? { principalRef: x.principal_ref } : {}),
        ...(typeof x.conversation_ref === "string" ? { conversationRef: x.conversation_ref } : {}),
        direction: x.direction as SecurityEvent["direction"],
        mode: x.mode as SecurityEvent["mode"],
        action: x.action as SecurityEvent["action"],
        allowed: Boolean(x.allowed),
        score: Number(x.score),
        severity: x.severity as SecurityEvent["severity"],
        categories: (x.categories as SecurityEvent["categories"]) ?? [],
        detectorIds: (x.detector_ids as string[]) ?? [],
        ruleIds: (x.rule_ids as string[]) ?? [],
        segments: (typeof x.segments === "string"
          ? JSON.parse(x.segments)
          : x.segments) as SecurityEvent["segments"],
        durationMs: Number(x.duration_ms),
        degraded: Boolean(x.degraded),
        ...(x.metadata
          ? {
              metadata: (typeof x.metadata === "string"
                ? JSON.parse(x.metadata)
                : x.metadata) as Record<string, string | number | boolean>,
            }
          : {}),
      };
    });
  }

  async close(): Promise<void> {
    clearInterval(this.timer);
    await this.flush();
  }
}

import type { ResolvedConfig } from "../config/schema";
import type { SecurityEvent, SecurityEventSegment } from "../types/events";
import type { InspectionResult } from "../types/results";
import type { Severity, ThreatCategory } from "../types/threat";
import { newId, type Fingerprinter } from "../utils/crypto";
import type { Logger } from "./logger";

/** Destination for security events. Implementations must not throw synchronously. */
export interface EventSink {
  emit(event: SecurityEvent): void | Promise<void>;
  flush?(): Promise<void>;
  close?(): Promise<void>;
}

export interface EventQuery {
  limit?: number;
  severity?: readonly Severity[];
  categories?: readonly ThreatCategory[];
  actions?: readonly string[];
  since?: string;
  search?: string;
}

/** Bounded in-memory ring buffer (used by tests, the dashboard, and single-instance deployments). */
export class MemoryEventSink implements EventSink {
  private readonly events: SecurityEvent[] = [];

  constructor(private readonly capacity = 1_000) {}

  emit(event: SecurityEvent): void {
    this.events.push(event);
    if (this.events.length > this.capacity)
      this.events.splice(0, this.events.length - this.capacity);
  }

  /** Newest first. */
  list(query: EventQuery = {}): SecurityEvent[] {
    const search = query.search?.toLowerCase();
    return this.events
      .filter((e) => !query.severity || query.severity.includes(e.severity))
      .filter((e) => !query.categories || e.categories.some((c) => query.categories?.includes(c)))
      .filter((e) => !query.actions || query.actions.includes(e.action))
      .filter((e) => !query.since || e.timestamp >= query.since)
      .filter(
        (e) =>
          !search ||
          e.requestId.toLowerCase().includes(search) ||
          e.ruleIds.some((r) => r.toLowerCase().includes(search)) ||
          e.categories.some((c) => c.includes(search)),
      )
      .reverse()
      .slice(0, query.limit ?? 100);
  }

  get(id: string): SecurityEvent | undefined {
    return this.events.find((e) => e.id === id);
  }

  get size(): number {
    return this.events.length;
  }

  clear(): void {
    this.events.length = 0;
  }
}

/** Writes events as structured log lines. */
export class LoggerEventSink implements EventSink {
  constructor(private readonly logger: Logger) {}

  emit(event: SecurityEvent): void {
    this.logger.info("promptshield.security_event", { event });
  }
}

export class CompositeEventSink implements EventSink {
  constructor(private readonly sinks: readonly EventSink[]) {}

  async emit(event: SecurityEvent): Promise<void> {
    await Promise.allSettled(this.sinks.map(async (s) => s.emit(event)));
  }

  async flush(): Promise<void> {
    await Promise.allSettled(this.sinks.map(async (s) => s.flush?.()));
  }

  async close(): Promise<void> {
    await Promise.allSettled(this.sinks.map(async (s) => s.close?.()));
  }
}

const PROVENANCE_KEYS = ["documentId", "chunkIndex", "toolName", "messageIndex"] as const;

/**
 * Builds a privacy-preserving event from an inspection result. Content is
 * included only when `privacy.retainPayloads` is explicitly enabled; excerpts
 * only with `privacy.persistExcerpts`. Identifiers are pseudonymized.
 */
export function buildSecurityEvent(
  result: InspectionResult,
  privacy: ResolvedConfig["privacy"],
  fingerprinter: Fingerprinter,
  extras: {
    principalId?: string;
    contents?: ReadonlyMap<string, string>;
    metadata?: Record<string, string | number | boolean>;
  } = {},
): SecurityEvent {
  const ruleIds = new Set<string>();
  const detectorIds = new Set<string>();
  const segments: SecurityEventSegment[] = [];

  for (const s of result.segments) {
    const segRules = new Set<string>();
    for (const r of s.results) {
      if (!r.detected) continue;
      detectorIds.add(r.detectorId);
      for (const e of r.evidence) if (e.ruleId) segRules.add(e.ruleId);
    }
    segRules.forEach((r) => ruleIds.add(r));
    const interesting = s.decision.action !== "allow" || s.risk.score > 0;
    if (!interesting) continue;
    const provenance: Record<string, string | number> = {};
    for (const k of PROVENANCE_KEYS) {
      const v = s.metadata[k];
      if (typeof v === "string" || typeof v === "number")
        provenance[k] = typeof v === "string" ? v.slice(0, 200) : v;
    }
    const excerpts = privacy.persistExcerpts
      ? s.results
          .flatMap((r) =>
            r.evidence
              .filter(
                (e) => e.excerpt && e.kind !== "pii" && e.kind !== "secret" && e.kind !== "canary",
              )
              .map((e) => e.excerpt as string),
          )
          .slice(0, 5)
      : undefined;
    segments.push({
      segmentId: s.segmentId,
      source: s.source,
      channel: s.channel,
      action: s.decision.action,
      score: s.risk.score,
      categories: s.risk.categories,
      ruleIds: [...segRules].slice(0, 20),
      ...(Object.keys(provenance).length ? { provenance } : {}),
      ...(excerpts?.length ? { excerpts } : {}),
    });
  }

  return {
    id: newId("evt"),
    timestamp: new Date().toISOString(),
    type: "inspection",
    requestId: result.requestId,
    ...(result.conversationId
      ? { conversationRef: fingerprinter.fingerprint(`conv:${result.conversationId}`) }
      : {}),
    ...(extras.principalId
      ? { principalRef: fingerprinter.fingerprint(`principal:${extras.principalId}`) }
      : {}),
    direction: result.direction,
    mode: result.mode,
    action: result.action,
    allowed: result.allowed,
    score: result.risk.score,
    severity: result.risk.severity,
    categories: result.risk.categories,
    detectorIds: [...detectorIds],
    ruleIds: [...ruleIds].slice(0, 50),
    segments,
    durationMs: result.timings.totalMs,
    degraded: result.degraded,
    ...(extras.metadata ? { metadata: extras.metadata } : {}),
    ...(privacy.retainPayloads && extras.contents
      ? {
          payload: [...extras.contents.entries()].map(([segmentId, content]) => ({
            segmentId,
            content,
          })),
        }
      : {}),
  };
}

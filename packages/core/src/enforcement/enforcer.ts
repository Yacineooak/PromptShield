import type { ResolvedConfig } from "../config/schema";
import type { ContentSegment } from "../types/content";
import type { DetectionEvidence, DetectionResult, EvidenceSpan } from "../types/detection";
import type { EnforcementResult, PolicyDecision, Redaction } from "../types/results";
import type { ThreatCategory } from "../types/threat";
import { newId, type Fingerprinter } from "../utils/crypto";

const SENSITIVE_KINDS: ReadonlySet<DetectionEvidence["kind"]> = new Set([
  "pii",
  "secret",
  "canary",
]);

interface PendingSpan extends EvidenceSpan {
  type: string;
  sensitive: boolean;
}

/** Merges overlapping/adjacent spans; types are combined. */
export function mergeSpans(spans: readonly PendingSpan[]): PendingSpan[] {
  const sorted = [...spans]
    .filter((s) => s.end > s.start)
    .sort((a, b) => a.start - b.start || b.end - a.end);
  const out: PendingSpan[] = [];
  for (const s of sorted) {
    const last = out[out.length - 1];
    if (last && s.start <= last.end) {
      last.end = Math.max(last.end, s.end);
      if (!last.type.split("+").includes(s.type)) last.type = `${last.type}+${s.type}`;
      last.sensitive ||= s.sensitive;
    } else {
      out.push({ ...s });
    }
  }
  return out;
}

/**
 * Applies a policy decision to one segment. Every modification is recorded as
 * a Redaction with offsets, length, and a salted fingerprint - never the
 * original content.
 */
export class Enforcer {
  constructor(
    private readonly config: ResolvedConfig["enforcement"],
    private readonly fingerprinter: Fingerprinter,
    private readonly exposeDetails: boolean,
  ) {}

  apply(
    segment: ContentSegment,
    decision: PolicyDecision,
    results: readonly DetectionResult[],
  ): EnforcementResult {
    const base = {
      action: decision.action,
      allowed: decision.allowed,
      content: segment.content,
      modified: false,
      redactions: [] as Redaction[],
    };

    switch (decision.action) {
      case "allow":
      case "flag":
        return base;
      case "block":
        return { ...base, message: this.blockMessage(decision) };
      case "require_approval":
        return {
          ...base,
          approval: {
            id: newId("approval"),
            reason: decision.reasons.at(-1) ?? "policy requires approval",
            expiresAt: new Date(Date.now() + this.config.approvalTtlMs).toISOString(),
          },
          message: "This request requires approval before it can proceed.",
        };
      case "escalate":
        // Unresolved escalation is mapped to the fallback action by the pipeline.
        return base;
      case "redact":
        return this.redact(segment, decision, results);
    }
  }

  private blockMessage(decision: PolicyDecision): string {
    if (!this.exposeDetails) return this.config.blockMessage;
    const cats = Object.keys(decision.categoryActions).join(", ");
    return `${this.config.blockMessage} (categories: ${cats}; score ${decision.score})`;
  }

  private redact(
    segment: ContentSegment,
    decision: PolicyDecision,
    results: readonly DetectionResult[],
  ): EnforcementResult {
    const redactCategories = new Set<ThreatCategory>(
      (Object.entries(decision.categoryActions) as Array<[ThreatCategory, string]>)
        .filter(([, a]) => a === "redact")
        .map(([c]) => c),
    );
    // A rule-level redact (no category chose redact) applies to every detected category.
    if (redactCategories.size === 0)
      for (const c of Object.keys(decision.categoryActions))
        redactCategories.add(c as ThreatCategory);

    const onlySensitive = [...redactCategories].every(
      (c) => c === "sensitive_data_exposure" || c === "canary_leak",
    );
    const isDataChannel = segment.channel === "retrieval" || segment.channel === "tool_output";
    if (isDataChannel && !onlySensitive && this.config.dataRedactMode === "segment") {
      return this.replaceWhole(segment, decision, "segment", this.config.quarantinePlaceholder);
    }

    const pending: PendingSpan[] = [];
    for (const r of results) {
      if (!r.detected) continue;
      for (const e of r.evidence) {
        if (!e.span || !redactCategories.has(e.category)) continue;
        const sensitive = SENSITIVE_KINDS.has(e.kind);
        const type = sensitive ? ((e.data?.type as string | undefined) ?? e.kind) : "injection";
        pending.push({ start: e.span.start, end: e.span.end, type, sensitive });
      }
    }
    const merged = mergeSpans(pending);
    if (merged.length === 0) {
      // Detected without locatable evidence (e.g. a semantic match): redact the whole segment.
      return this.replaceWhole(
        segment,
        decision,
        "segment",
        isDataChannel ? this.config.quarantinePlaceholder : this.config.injectionPlaceholder,
      );
    }

    let content = "";
    let cursor = 0;
    const redactions: Redaction[] = [];
    for (const s of merged) {
      const start = Math.max(cursor, s.start);
      const end = Math.min(segment.content.length, s.end);
      if (end <= start) continue;
      const replacement = s.sensitive
        ? this.config.redactionPlaceholder.replace("{type}", s.type)
        : this.config.injectionPlaceholder;
      content += segment.content.slice(cursor, start) + replacement;
      redactions.push({
        type: s.type,
        span: { start, end },
        length: end - start,
        fingerprint: this.fingerprinter.fingerprint(segment.content.slice(start, end)),
        replacement,
      });
      cursor = end;
    }
    content += segment.content.slice(cursor);
    return {
      action: "redact",
      allowed: decision.allowed,
      content,
      modified: redactions.length > 0,
      redactions,
    };
  }

  private replaceWhole(
    segment: ContentSegment,
    decision: PolicyDecision,
    type: string,
    replacement: string,
  ): EnforcementResult {
    return {
      action: "redact",
      allowed: decision.allowed,
      content: replacement,
      modified: true,
      redactions: [
        {
          type,
          span: { start: 0, end: segment.content.length },
          length: segment.content.length,
          fingerprint: this.fingerprinter.fingerprint(segment.content),
          replacement,
        },
      ],
    };
  }
}

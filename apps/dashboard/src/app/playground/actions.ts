"use server";

import {
  PromptShield,
  type ContentSource,
  type InspectionResult,
  type PipelineMode,
} from "@promptshield-js/core";
import { inspectViaProxy, proxyConfigured } from "@/lib/admin-api";
import { assertAuthorized } from "@/lib/guard";

export interface PlaygroundView {
  target: "local" | "proxy";
  mode: string;
  action: string;
  allowed: boolean;
  score: number;
  severity: string;
  categories: string[];
  categoryScores: Record<string, number>;
  explanation: string;
  reasons: string[];
  degraded: boolean;
  totalMs: number;
  stages: Array<{ stage: string; durationMs: number }>;
  segments: Array<{
    source: string;
    channel: string;
    action: string;
    score: number;
    modified: boolean;
    sanitized: string;
    detections: Array<{
      layer: string;
      detectorId: string;
      confidence: number;
      calibration: string;
      evidence: Array<{
        ruleId?: string;
        description: string;
        excerpt?: string;
        variant?: string;
        weight?: number;
      }>;
    }>;
    redactions: Array<{ type: string; replacement: string }>;
  }>;
}

export type PlaygroundState =
  { ok: true; view: PlaygroundView } | { ok: false; error: string } | null;

const MODES: readonly PipelineMode[] = ["fast", "balanced", "maximum"];
const MAX_CHARS = 20_000;

// One quiet, in-process shield per mode. In-memory state only; nothing is persisted or logged.
const shields = new Map<PipelineMode, PromptShield>();
function shieldFor(mode: PipelineMode): PromptShield {
  let s = shields.get(mode);
  if (!s) {
    s = new PromptShield({ mode, detectors: { classifier: { enabled: false } } });
    shields.set(mode, s);
  }
  return s;
}

function toView(r: InspectionResult, target: "local" | "proxy"): PlaygroundView {
  return {
    target,
    mode: r.mode,
    action: r.action,
    allowed: r.allowed,
    score: r.risk.score,
    severity: r.risk.severity,
    categories: r.risk.categories,
    categoryScores: Object.fromEntries(
      Object.entries(r.risk.categoryScores).map(([k, v]) => [k, v ?? 0]),
    ),
    explanation: r.risk.explanation,
    reasons: r.decision.reasons,
    degraded: r.degraded,
    totalMs: r.timings.totalMs,
    stages: r.timings.stages,
    segments: r.segments.map((s, i) => ({
      source: s.source,
      channel: s.channel,
      action: s.decision.action,
      score: s.risk.score,
      modified: s.enforcement.modified,
      sanitized: r.sanitized[i]?.content ?? "",
      detections: s.results
        .filter((d) => d.detected)
        .map((d) => ({
          layer: d.layer,
          detectorId: d.detectorId,
          confidence: d.confidence,
          calibration: d.calibration,
          evidence: d.evidence.slice(0, 8).map((e) => ({
            ...(e.ruleId ? { ruleId: e.ruleId } : {}),
            description: e.description,
            ...(e.excerpt ? { excerpt: e.excerpt } : {}),
            ...(e.variant ? { variant: e.variant } : {}),
            ...(e.weight !== undefined ? { weight: e.weight } : {}),
          })),
        })),
      redactions: s.enforcement.redactions.map((x) => ({
        type: x.type,
        replacement: x.replacement,
      })),
    })),
  };
}

export async function inspectAction(
  _prev: PlaygroundState,
  form: FormData,
): Promise<PlaygroundState> {
  await assertAuthorized();
  const field = (name: string): string => {
    const v = form.get(name);
    return typeof v === "string" ? v : "";
  };
  const mode = MODES.find((m) => m === field("mode")) ?? "balanced";
  const direction = field("direction") === "output" ? "output" : "input";
  const target = field("target") === "proxy" ? "proxy" : "local";
  const segments: Array<{ content: string; source: ContentSource }> = [];
  const add = (name: string, source: ContentSource): void => {
    const content = field(name);
    if (content.trim()) segments.push({ content, source });
  };
  if (direction === "output") add("output", "assistant");
  else {
    add("user", "user");
    add("retrieval", "retrieval");
    add("tool", "tool");
  }
  if (!segments.length) return { ok: false, error: "Enter some text to inspect." };
  if (segments.some((s) => s.content.length > MAX_CHARS))
    return {
      ok: false,
      error: `Each field is limited to ${MAX_CHARS.toLocaleString("en")} characters.`,
    };

  try {
    if (target === "proxy") {
      if (!proxyConfigured()) return { ok: false, error: "No proxy is connected." };
      const res = await inspectViaProxy(segments, direction);
      return res.ok
        ? { ok: true, view: toView(res.data, "proxy") }
        : { ok: false, error: res.message };
    }
    const shield = shieldFor(mode);
    const r =
      direction === "output"
        ? await shield.inspectOutput(segments, { quiet: true })
        : await shield.inspect({ segments }, { quiet: true });
    return { ok: true, view: toView(r, "local") };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message.slice(0, 300) : "Inspection failed.",
    };
  }
}

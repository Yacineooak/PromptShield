import { HeuristicDetector } from "../src/detectors/heuristic/heuristic-detector";
import { normalizeText } from "../src/normalization/normalize";
import { resolveChannel } from "../src/security/trust/trust-boundary";
import type { DetectionContext, DetectionResult } from "../src/types/detection";
import type { ContentSource, Direction } from "../src/types/threat";

export const heuristic = new HeuristicDetector();

export function context(
  content: string,
  source: ContentSource = "user",
  direction: Direction = "input",
): DetectionContext {
  const segment = {
    id: "seg-0",
    index: 0,
    content,
    source,
    trust: source === "system" ? ("trusted" as const) : ("untrusted" as const),
    channel: resolveChannel(source, direction),
    metadata: {},
    normalized: normalizeText(content),
  };
  return {
    requestId: "req-test",
    direction,
    segment,
    request: { segments: [segment] },
    priorResults: [],
    canaryTokens: [],
    signal: new AbortController().signal,
  };
}

export async function scan(
  content: string,
  source: ContentSource = "user",
  direction: Direction = "input",
): Promise<DetectionResult> {
  return heuristic.detect(context(content, source, direction));
}

export function ruleIds(result: DetectionResult): string[] {
  return result.evidence.map((e) => e.ruleId ?? "");
}

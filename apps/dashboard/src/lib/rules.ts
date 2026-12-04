import "server-only";
import { DEFAULT_EXEMPLARS, DEFAULT_RULES } from "@promptshield-js/core";

const INFO = new Map<string, { name: string; threat?: string }>([
  ...DEFAULT_RULES.map((r) => [r.id, { name: r.name, threat: r.threat }] as const),
  ...DEFAULT_EXEMPLARS.filter((e) => e.category !== "benign").map(
    (e) => [e.id, { name: `Semantic match: ${e.family} exemplar`, threat: e.category }] as const,
  ),
]);

/** Human name and own threat category for a heuristic rule or semantic exemplar id. */
export function ruleInfo(id: string): { name: string; threat?: string } {
  return INFO.get(id) ?? { name: id };
}

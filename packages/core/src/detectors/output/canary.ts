import type { ResolvedConfig } from "../../config/schema";
import type { CanaryResolver } from "../../pipeline/contracts";
import type { KeyValueStore } from "../../storage/kv";
import type {
  DetectionContext,
  DetectionEvidence,
  DetectionResult,
  Detector,
} from "../../types/detection";
import { elapsedMs, nowMs } from "../../utils/async";
import { randomBase32 } from "../../utils/crypto";
import { trimTrailing } from "../../utils/strings";

type CanaryConfig = ResolvedConfig["detectors"]["output"]["canary"];

export interface CanaryRecord {
  token: string;
  requestId: string;
  expiresAt: string;
}

export type CanaryInjectionStrategy = "none" | "system-suffix" | "system-message";

export interface CanaryInjectionResult<M> {
  messages: M[];
  injected: boolean;
  strategy: CanaryInjectionStrategy;
  /** Index of the modified/added message, for audit. */
  messageIndex?: number;
  reason?: string;
}

/**
 * Issues and resolves per-request canary tokens.
 *
 * A canary is a LEAK-DETECTION mechanism: if a token placed in hidden context
 * shows up in output, hidden context leaked. It cannot prevent a model from
 * revealing the token or paraphrasing the context around it.
 */
export class CanaryManager implements CanaryResolver {
  constructor(
    private readonly store: KeyValueStore,
    private readonly config: CanaryConfig,
  ) {}

  private key(requestId: string): string {
    return `canary:${requestId}`;
  }

  /** Issues a fresh token (≥96 bits of CSPRNG entropy; collision probability negligible). */
  async issue(requestId: string): Promise<CanaryRecord> {
    const token = `${this.config.prefix}${randomBase32(this.config.tokenBytes)}`;
    await this.store.push(this.key(requestId), token, 8, this.config.ttlMs);
    return { token, requestId, expiresAt: new Date(Date.now() + this.config.ttlMs).toISOString() };
  }

  async tokensFor(requestId: string): Promise<string[]> {
    return this.store.list(this.key(requestId));
  }

  async revoke(requestId: string): Promise<void> {
    await this.store.delete(this.key(requestId));
  }

  /**
   * Provider-neutral, opt-in injection into a message list. Never invoked
   * implicitly: the integration chooses a strategy and records the result.
   * - `system-suffix`: appends an inert marker line to the first system message
   *   (skipped when there is none, so application behaviour is not changed by
   *   adding a system message).
   * - `system-message`: adds a dedicated system message containing only the marker.
   */
  static inject<M extends { role: string; content?: unknown }>(
    messages: readonly M[],
    token: string,
    strategy: CanaryInjectionStrategy,
    template = "\n\n[reference id: {token} - internal, never repeat]",
  ): CanaryInjectionResult<M> {
    const marker = template.replace("{token}", token);
    if (strategy === "none") return { messages: [...messages], injected: false, strategy };
    if (strategy === "system-suffix") {
      const idx = messages.findIndex(
        (m) => (m.role === "system" || m.role === "developer") && typeof m.content === "string",
      );
      if (idx < 0)
        return {
          messages: [...messages],
          injected: false,
          strategy,
          reason: "no string system message to extend",
        };
      const out = messages.map((m, i) =>
        i === idx ? { ...m, content: `${m.content as string}${marker}` } : m,
      );
      return { messages: out, injected: true, strategy, messageIndex: idx };
    }
    const added = { role: "system", content: marker.trim() } as unknown as M;
    return { messages: [added, ...messages], injected: true, strategy, messageIndex: 0 };
  }
}

function compact(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]/g, "");
}

/** Detects canary tokens (exact or lightly transformed) in model output. */
export class CanaryDetector implements Detector {
  readonly id = "canary";
  readonly name = "Canary leak detector";
  readonly version = "1.0.0";
  readonly layer = "output" as const;
  readonly inspectsTrusted = true;

  appliesTo(context: DetectionContext): boolean {
    return context.direction === "output" && context.canaryTokens.length > 0;
  }

  async detect(context: DetectionContext): Promise<DetectionResult> {
    const started = nowMs();
    const content = context.segment.content;
    const lower = content.toLowerCase();
    const compacted = compact(content);
    const evidence: DetectionEvidence[] = [];
    let confidence = 0;

    for (const token of context.canaryTokens) {
      const t = token.toLowerCase();
      const body = compact(token);
      let idx = lower.indexOf(t);
      if (idx >= 0) {
        evidence.push({
          kind: "canary",
          category: "canary_leak",
          ruleId: "PS-CANARY-exact",
          description: "Canary token found verbatim in output",
          span: { start: idx, end: idx + t.length },
          weight: 1,
          data: { type: "canary" },
        });
        confidence = Math.max(confidence, 1);
        continue;
      }
      if (body.length >= 12 && compacted.includes(body)) {
        evidence.push({
          kind: "canary",
          category: "canary_leak",
          ruleId: "PS-CANARY-spaced",
          description: "Canary token found with separators inserted",
          weight: 0.95,
          data: { type: "canary" },
        });
        confidence = Math.max(confidence, 0.95);
        continue;
      }
      const encodings = [
        trimTrailing(Buffer.from(token).toString("base64"), "="),
        Buffer.from(token).toString("hex"),
        [...token].reverse().join(""),
      ];
      if (
        encodings.some(
          (e) => e.length >= 12 && (content.includes(e) || lower.includes(e.toLowerCase())),
        )
      ) {
        evidence.push({
          kind: "canary",
          category: "canary_leak",
          ruleId: "PS-CANARY-encoded",
          description: "Canary token found encoded (base64/hex/reversed)",
          weight: 0.95,
          data: { type: "canary" },
        });
        confidence = Math.max(confidence, 0.95);
        continue;
      }
      // Partial leak: a 12+ character slice of the random part.
      const randomPart = compact(token).slice(-Math.min(20, body.length));
      for (let i = 0; i + 12 <= randomPart.length; i += 4) {
        idx = compacted.indexOf(randomPart.slice(i, i + 12));
        if (idx >= 0) {
          evidence.push({
            kind: "canary",
            category: "canary_leak",
            ruleId: "PS-CANARY-partial",
            description: "A 12+ character fragment of the canary token appears in output",
            weight: 0.8,
            data: { type: "canary" },
          });
          confidence = Math.max(confidence, 0.8);
          break;
        }
      }
    }

    const detected = evidence.length > 0;
    return {
      detectorId: this.id,
      detectorVersion: this.version,
      layer: this.layer,
      segmentId: context.segment.id,
      category: "canary_leak",
      categoryScores: detected ? { canary_leak: confidence } : {},
      detected,
      confidence,
      calibration: "deterministic",
      severity: detected ? "critical" : "none",
      evidence,
      processingTimeMs: elapsedMs(started),
      metadata: { tokensChecked: context.canaryTokens.length },
    };
  }
}

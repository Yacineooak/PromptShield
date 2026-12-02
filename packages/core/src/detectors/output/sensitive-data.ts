import type { ResolvedConfig } from "../../config/schema";
import type {
  DetectionContext,
  DetectionEvidence,
  DetectionResult,
  Detector,
} from "../../types/detection";
import { SEVERITY_RANK, type Severity } from "../../types/threat";
import { elapsedMs, nowMs } from "../../utils/async";
import { clamp, round } from "../../utils/math";
import { compileSafeRegex } from "../heuristic/regex-safety";
import {
  piiPatterns,
  secretPatterns,
  type SensitiveFinding,
  type SensitivePattern,
} from "./patterns";

type OutputConfig = ResolvedConfig["detectors"]["output"];

const MAX_FINDINGS = 200;

/**
 * Finds PII and secrets. Findings carry offsets and types only — never the
 * matched value. Known false-positive sources: version numbers that look like
 * IPv4 addresses, long numeric IDs that pass Luhn, high-entropy hashes in
 * code assigned to `token`-named variables. See docs/security/known-limitations.
 */
export class SensitiveDataScanner {
  private readonly patterns: SensitivePattern[];

  constructor(config: OutputConfig) {
    this.patterns = [
      ...(config.pii.enabled ? piiPatterns(config.pii) : []),
      ...(config.secrets.enabled ? secretPatterns(config.secrets.entropyThreshold) : []),
      ...(config.secrets.enabled
        ? config.secrets.customPatterns.map((p) => ({
            type: p.id,
            kind: "secret" as const,
            description: p.description || `Custom secret pattern ${p.id}`,
            regex: compileSafeRegex(p.id, p.pattern, p.flags),
            confidence: p.confidence,
            severity: "high" as const,
            validated: true,
          }))
        : []),
    ];
  }

  scan(text: string): SensitiveFinding[] {
    const findings: SensitiveFinding[] = [];
    for (const p of this.patterns) {
      p.regex.lastIndex = 0;
      for (
        let m = p.regex.exec(text);
        m !== null && findings.length < MAX_FINDINGS;
        m = p.regex.exec(text)
      ) {
        if (m[0].length === 0) {
          p.regex.lastIndex++;
          continue;
        }
        const value = p.group !== undefined ? (m[p.group] ?? "") : m[0];
        const offset = p.group !== undefined ? m[0].indexOf(value) : 0;
        const confidence = p.validate ? p.validate(value) : p.confidence;
        if (confidence <= 0 || !value) continue;
        const start = m.index + Math.max(0, offset);
        findings.push({
          type: p.type,
          kind: p.kind,
          start,
          end: start + value.length,
          confidence,
          validated: p.validated ?? false,
          description: p.description,
          severity: p.severity,
        });
      }
    }
    // Drop findings fully contained in a stronger finding (e.g. a JWT inside a bearer header).
    findings.sort((a, b) => a.start - b.start || b.end - a.end);
    return findings.filter(
      (f, i) =>
        !findings.some(
          (g, j) =>
            j !== i &&
            g.start <= f.start &&
            g.end >= f.end &&
            (g.end - g.start > f.end - f.start || (g.end - g.start === f.end - f.start && j < i)) &&
            g.confidence >= f.confidence,
        ),
    );
  }

  /** Returns text with every finding replaced by `[REDACTED:<type>]`. */
  redact(text: string, placeholder = "[REDACTED:{type}]"): string {
    const findings = this.scan(text).sort((a, b) => a.start - b.start);
    let out = "";
    let cursor = 0;
    for (const f of findings) {
      if (f.start < cursor) continue;
      out += text.slice(cursor, f.start) + placeholder.replace("{type}", f.type);
      cursor = f.end;
    }
    return out + text.slice(cursor);
  }
}

/**
 * Layer 4 — sensitive data detector (PII + secrets) for outputs and,
 * optionally, inputs (to keep secrets from reaching a third-party provider).
 * Runs on trusted segments too (report-only there).
 */
export class SensitiveDataDetector implements Detector {
  readonly id = "sensitive-data";
  readonly name = "PII and secret scanner";
  readonly version = "1.0.0";
  readonly layer = "output" as const;
  readonly inspectsTrusted = true;

  constructor(
    private readonly scanner: SensitiveDataScanner,
    private readonly scanInput: boolean,
  ) {}

  appliesTo(context: DetectionContext): boolean {
    return context.direction === "output" || this.scanInput;
  }

  async detect(context: DetectionContext): Promise<DetectionResult> {
    const started = nowMs();
    const findings = this.scanner.scan(context.segment.content);
    const byType = new Map<string, SensitiveFinding>();
    for (const f of findings) {
      const prev = byType.get(f.type);
      if (!prev || f.confidence > prev.confidence) byType.set(f.type, f);
    }
    const ranked = [...byType.values()].sort((a, b) => b.confidence - a.confidence);
    const top = ranked[0];
    const confidence = top
      ? round(clamp(top.confidence + Math.min(0.1, 0.05 * (ranked.length - 1))))
      : 0;
    let severity: Severity = "none";
    for (const f of ranked)
      if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[severity]) severity = f.severity;

    const evidence: DetectionEvidence[] = findings.slice(0, 50).map((f) => ({
      kind: f.kind,
      category: "sensitive_data_exposure",
      ruleId: `PS-${f.kind === "pii" ? "PII" : "SEC"}-${f.type}`,
      description: f.description,
      span: { start: f.start, end: f.end },
      weight: round(f.confidence),
      data: { type: f.type, length: f.end - f.start, validated: f.validated },
    }));

    return {
      detectorId: this.id,
      detectorVersion: this.version,
      layer: this.layer,
      segmentId: context.segment.id,
      category: "sensitive_data_exposure",
      categoryScores: top ? { sensitive_data_exposure: confidence } : {},
      detected: Boolean(top),
      confidence,
      calibration: top?.validated ? "deterministic" : "uncalibrated",
      severity,
      evidence,
      processingTimeMs: elapsedMs(started),
      metadata: { findings: findings.length, types: ranked.map((f) => f.type) },
    };
  }
}

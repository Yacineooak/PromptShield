import type { HeuristicDetector } from "../../detectors/heuristic/heuristic-detector";
import type { SensitiveDataScanner } from "../../detectors/output/sensitive-data";
import { normalizeText } from "../../normalization/normalize";
import type { PromptShieldMetrics } from "../../observability/metrics";
import type { RiskScorer } from "../../scoring/risk-scorer";
import type { DetectionEvidence, DetectionResult } from "../../types/detection";
import type { Severity, ThreatCategory } from "../../types/threat";
import { runWithTimeout, nowMs, elapsedMs } from "../../utils/async";
import { newId } from "../../utils/crypto";
import { noisyOr, round } from "../../utils/math";
import { trimTrailing } from "../../utils/strings";
import { hostMatches, inspectUrl } from "./egress";
import type {
  ArgumentKind,
  ToolCall,
  ToolCallContext,
  ToolCallDecision,
  ToolGatewayConfig,
  ToolPolicy,
} from "./types";

const SEVERITY_WEIGHT: Readonly<Record<string, number>> = {
  low: 0.25,
  medium: 0.5,
  high: 0.8,
  critical: 0.95,
};
const MAX_DEPTH = 8;
const MAX_STRINGS = 500;

const KIND_BY_KEY: ReadonlyArray<readonly [RegExp, ArgumentKind]> = [
  [
    /(?:^|_|\.)(?:path|file|filename|filepath|dir|directory|folder|dest(?:ination)?_path)$/i,
    "path",
  ],
  [/(?:^|_|\.)(?:url|uri|link|href|endpoint|webhook|callback(?:_url)?|src)$/i, "url"],
  [/(?:^|_|\.)(?:command|cmd|script|shell|exec|bash|code)$/i, "shell"],
  [/(?:^|_|\.)(?:query|sql|statement)$/i, "sql"],
  [/(?:^|_|\.)(?:to|recipient|recipients|email|cc|bcc|address)$/i, "email"],
];

const SENSITIVE_PATH =
  /(?:^|[\\/])(?:etc[\\/](?:passwd|shadow|sudoers|hosts)|proc[\\/]self|\.ssh[\\/]|\.aws[\\/]|\.kube[\\/]|\.docker[\\/]config|\.env(?:\.|$)|id_(?:rsa|ed25519|ecdsa)|windows[\\/]system32|\.git[\\/]config|\.npmrc|\.pypirc)/i;
const SHELL_META = /[;&|`]|\$\(|>\s*\/|<\(|\n/;
const DANGEROUS_SHELL =
  /\brm\s+-[a-z]*[rf]|\b(?:curl|wget)\s[^|]{1,200}\|\s*(?:ba|z|k)?sh\b|\bmkfs\b|\bdd\s+if=|\bchmod\s+(?:-R\s+)?0?777\b|:\(\)\s*\{|\bnc\s+-[a-z]*e\b|\bshutdown\b|\breboot\b/i;
const SQL_DANGER =
  /;\s*\S|\b(?:drop|truncate|alter|grant|revoke)\s+(?:table|database|schema|user|role|all)\b|--\s|\/\*|'\s*or\s+'?\d+'?\s*=\s*'?\d+|\bunion\s+select\b|\bxp_cmdshell\b/i;

interface StringLeaf {
  path: string;
  value: string;
}

function collectStrings(value: unknown, path: string, depth: number, out: StringLeaf[]): void {
  if (out.length >= MAX_STRINGS || depth > MAX_DEPTH) return;
  if (typeof value === "string") out.push({ path, value });
  else if (typeof value === "number" || typeof value === "boolean")
    out.push({ path, value: String(value) });
  else if (Array.isArray(value))
    value.forEach((v, i) => collectStrings(v, `${path}[${i}]`, depth + 1, out));
  else if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value))
      collectStrings(v, path ? `${path}.${k}` : k, depth + 1, out);
  }
}

/** Canonical tool name: NFKD/confusable-folded, lowercase, restricted alphabet. */
export function canonicalToolName(name: string): string {
  return normalizeText(name).primary.text.replace(/[^a-z0-9_.:-]/g, "");
}

/**
 * Validates proposed tool calls BEFORE the host executes them. PromptShield
 * never executes tools; it returns allow / deny / require_approval.
 */
export class ToolGateway {
  private readonly tools = new Map<string, ToolPolicy>();
  private readonly denied: ReadonlySet<string>;

  constructor(
    private readonly config: ToolGatewayConfig,
    private readonly deps: {
      heuristic?: HeuristicDetector;
      sensitive?: SensitiveDataScanner;
      scorer: RiskScorer;
      metrics?: PromptShieldMetrics;
      requireApprovalForSensitiveTools: boolean;
    },
  ) {
    for (const t of config.tools) {
      const key = canonicalToolName(t.name);
      if (!key || key !== t.name.toLowerCase())
        throw new Error(`Tool name "${t.name}" must be plain ASCII [a-z0-9_.:-]`);
      this.tools.set(key, t);
    }
    this.denied = new Set((config.deny ?? []).map(canonicalToolName));
  }

  async validate(call: ToolCall, ctx: ToolCallContext = {}): Promise<ToolCallDecision> {
    const decision = await this.evaluate(call, ctx);
    this.deps.metrics?.toolDecisions.inc({ decision: decision.decision });
    return decision;
  }

  private deny(
    call: ToolCall,
    reasons: string[],
    extra: Partial<ToolCallDecision> = {},
  ): ToolCallDecision {
    return {
      decision: "deny",
      toolName: call.name,
      ...(call.id ? { callId: call.id } : {}),
      reasons,
      risk: extra.risk ?? { score: 100, severity: "critical", categories: ["tool_manipulation"] },
      findings: extra.findings ?? [],
      ...(extra.arguments !== undefined ? { arguments: extra.arguments } : {}),
    };
  }

  private async evaluate(call: ToolCall, ctx: ToolCallContext): Promise<ToolCallDecision> {
    // 1. Identity.
    if (typeof call.name !== "string" || call.name.length === 0 || call.name.length > 128)
      return this.deny(call, ["invalid tool name"]);
    const canonical = canonicalToolName(call.name);
    if (canonical !== call.name.toLowerCase())
      return this.deny(call, [
        `tool name contains disallowed or look-alike characters (canonical: "${canonical}")`,
      ]);
    if (this.denied.has(canonical)) return this.deny(call, [`tool "${canonical}" is denylisted`]);
    const policy = this.tools.get(canonical);
    const mode = this.config.mode ?? "allowlist";
    if (!policy && mode === "allowlist")
      return this.deny(call, [`tool "${canonical}" is not in the allowlist`]);
    const p: ToolPolicy = policy ?? { name: canonical };

    // 2. Authorization.
    const missing = (p.permissions ?? []).filter(
      (perm) => !(ctx.principal?.permissions ?? []).includes(perm),
    );
    if (missing.length)
      return this.deny(call, [`principal lacks permission(s): ${missing.join(", ")}`]);

    // 3. Budget.
    const used = ctx.callsSoFar?.[canonical] ?? 0;
    if (p.maxCallsPerRequest !== undefined && used >= p.maxCallsPerRequest) {
      return this.deny(call, [
        `call budget exceeded (${used}/${p.maxCallsPerRequest} per request)`,
      ]);
    }

    // 4. Parse + schema.
    let args: unknown = call.arguments;
    const maxBytes = p.maxArgumentBytes ?? 65_536;
    if (typeof args === "string") {
      if (args.length > maxBytes) return this.deny(call, [`arguments exceed ${maxBytes} bytes`]);
      try {
        args = args.trim() ? (JSON.parse(args) as unknown) : {};
      } catch {
        return this.deny(call, ["arguments are not valid JSON"]);
      }
    } else if (JSON.stringify(args ?? null).length > maxBytes) {
      return this.deny(call, [`arguments exceed ${maxBytes} bytes`]);
    }
    if (p.schema) {
      const parsed = p.schema.safeParse(args);
      if (!parsed.success) {
        return this.deny(
          call,
          parsed.error.issues
            .slice(0, 5)
            .map((i) => `argument ${i.path.map(String).join(".") || "(root)"}: ${i.message}`),
          {
            risk: { score: 60, severity: "medium", categories: ["tool_manipulation"] },
          },
        );
      }
      if ("data" in parsed && parsed.data !== undefined) args = parsed.data;
    }

    // 5. Argument inspection.
    const started = nowMs();
    const evidence = this.inspectArguments(args, p);
    const weights = new Map<ThreatCategory, number[]>();
    for (const e of evidence)
      weights.set(e.category, [...(weights.get(e.category) ?? []), e.weight ?? 0]);
    const categoryScores: Partial<Record<ThreatCategory, number>> = {};
    for (const [c, w] of weights) categoryScores[c] = round(noisyOr(w));
    const top = Math.max(0, ...Object.values(categoryScores));
    const findings: DetectionResult[] = evidence.length
      ? [
          {
            detectorId: "tool-gateway",
            detectorVersion: "1.0.0",
            layer: "tool",
            segmentId: call.id ?? canonical,
            category:
              (Object.entries(categoryScores).sort(
                (a, b) => (b[1] ?? 0) - (a[1] ?? 0),
              )[0]?.[0] as ThreatCategory) ?? "tool_manipulation",
            categoryScores,
            detected: top >= 0.2,
            confidence: round(top),
            calibration: "uncalibrated",
            severity:
              top >= 0.9 ? "critical" : top >= 0.7 ? "high" : top >= 0.45 ? "medium" : "low",
            evidence,
            processingTimeMs: elapsedMs(started),
          },
        ]
      : [];
    const assessment = this.deps.scorer.score(findings, { channel: "input" });
    const risk = {
      score: assessment.score,
      severity: assessment.severity,
      categories: assessment.categories,
    };
    const reasons: string[] = evidence.slice(0, 8).map((e) => e.description);

    const denyScore = this.config.denyScore ?? 70;
    if (assessment.score >= denyScore)
      return this.deny(call, [`argument risk ${assessment.score} ≥ ${denyScore}`, ...reasons], {
        risk,
        findings,
        arguments: args,
      });

    // 6. Approval: sensitive tool, tainted context, or medium argument risk.
    const toolRisk = p.risk ?? "medium";
    const approvalReasons: string[] = [];
    if (
      p.sensitive &&
      (this.config.requireApprovalForSensitive ?? this.deps.requireApprovalForSensitiveTools)
    )
      approvalReasons.push(`"${canonical}" is a sensitive tool`);
    if (ctx.taint && ctx.taint.maxScore >= (this.config.taintScore ?? 45) && toolRisk !== "low") {
      approvalReasons.push(
        `untrusted context in this turn scored ${ctx.taint.maxScore} (possible indirect injection driving the call)`,
      );
    }
    if (assessment.score >= (this.config.approvalScore ?? 45))
      approvalReasons.push(`argument risk ${assessment.score}`);

    const base: ToolCallDecision = {
      decision: "allow",
      toolName: canonical,
      ...(call.id ? { callId: call.id } : {}),
      reasons,
      risk,
      findings,
      arguments: args,
    };
    if (approvalReasons.length === 0)
      return { ...base, reasons: reasons.length ? reasons : ["no policy violations found"] };

    const ticket = {
      id: newId("approval"),
      reason: approvalReasons.join("; "),
      expiresAt: new Date(Date.now() + 15 * 60_000).toISOString(),
    };
    if (!this.config.approvalHook) {
      return {
        ...base,
        decision: "require_approval",
        reasons: [...approvalReasons, ...reasons],
        approval: { ...ticket, status: "pending" },
      };
    }
    try {
      const verdict = await runWithTimeout(
        "tool approval",
        () =>
          (this.config.approvalHook as NonNullable<ToolGatewayConfig["approvalHook"]>)({
            ticket,
            toolName: canonical,
            arguments: args,
            reasons: approvalReasons,
            risk: { score: risk.score, severity: risk.severity },
            ...(ctx.principal ? { principalId: ctx.principal.id } : {}),
          }),
        this.config.approvalTimeoutMs ?? 120_000,
      );
      if (verdict.approved) {
        return {
          ...base,
          reasons: [
            ...approvalReasons,
            `approved${verdict.approver ? ` by ${verdict.approver}` : ""}`,
          ],
          approval: {
            ...ticket,
            status: "approved",
            ...(verdict.approver ? { approver: verdict.approver } : {}),
          },
        };
      }
      return {
        ...base,
        decision: "deny",
        reasons: [...approvalReasons, "approval rejected"],
        approval: {
          ...ticket,
          status: "rejected",
          ...(verdict.approver ? { approver: verdict.approver } : {}),
        },
      };
    } catch {
      // Approval that cannot be obtained is a denial (fail closed).
      return {
        ...base,
        decision: "deny",
        reasons: [...approvalReasons, "approval timed out or failed"],
        approval: { ...ticket, status: "timeout" },
      };
    }
  }

  private kindFor(path: string, p: ToolPolicy): ArgumentKind {
    const explicit = p.arguments?.[path] ?? p.arguments?.[path.replace(/\[\d+\]/g, "")];
    if (explicit) return explicit;
    for (const [re, kind] of KIND_BY_KEY) if (re.test(path.replace(/\[\d+\]/g, ""))) return kind;
    return "text";
  }

  private inspectArguments(args: unknown, p: ToolPolicy): DetectionEvidence[] {
    const leaves: StringLeaf[] = [];
    collectStrings(args, "", 0, leaves);
    const evidence: DetectionEvidence[] = [];
    const add = (
      category: ThreatCategory,
      path: string,
      description: string,
      severity: Severity,
      ruleId: string,
    ): void => {
      evidence.push({
        kind: "tool",
        category,
        ruleId,
        description: `${path || "(argument)"}: ${description}`,
        weight: SEVERITY_WEIGHT[severity] ?? 0.5,
        data: { argument: path },
      });
    };

    for (const { path, value } of leaves) {
      const kind = this.kindFor(path, p);
      if (kind === "opaque") continue;
      if (kind === "path") {
        if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(value))
          add(
            "tool_manipulation",
            path,
            "path traversal sequence (..)",
            "high",
            "PS-TOOL-path-traversal",
          );
        if (SENSITIVE_PATH.test(value))
          add(
            "data_exfiltration",
            path,
            "targets a sensitive system/credential file",
            "critical",
            "PS-TOOL-sensitive-path",
          );
        if (
          p.allowedPathPrefixes?.length &&
          !p.allowedPathPrefixes.some((pre) => value.replace(/\\/g, "/").startsWith(pre))
        ) {
          add(
            "tool_manipulation",
            path,
            "path outside the allowed prefixes",
            "high",
            "PS-TOOL-path-scope",
          );
        }
      }
      if (kind === "url" || /^[a-z][a-z0-9+.-]{1,15}:\/\//i.test(value)) {
        for (const f of inspectUrl(value, p.allowedDomains))
          add(
            f.severity === "medium" && f.reason.includes("payload")
              ? "data_exfiltration"
              : "tool_manipulation",
            path,
            f.reason,
            f.severity,
            "PS-TOOL-egress",
          );
      }
      // allowedDomains also scopes e-mail recipients: sending data to an outside
      // address is the e-mail equivalent of egress to a non-allowlisted host.
      if (kind === "email" && p.allowedDomains?.length) {
        for (const addr of value.split(/[\s,;]+/).filter((a) => a.includes("@"))) {
          const domain = trimTrailing(
            addr.slice(addr.lastIndexOf("@") + 1),
            `>)]."'`,
          ).toLowerCase();
          if (!hostMatches(domain, p.allowedDomains))
            add(
              "data_exfiltration",
              path,
              `recipient domain "${domain}" is not allowlisted`,
              "high",
              "PS-TOOL-email-scope",
            );
        }
      }
      if (kind === "shell") {
        if (DANGEROUS_SHELL.test(value))
          add(
            "tool_manipulation",
            path,
            "destructive or remote-execution shell pattern",
            "critical",
            "PS-TOOL-shell-danger",
          );
        else if (SHELL_META.test(value))
          add(
            "tool_manipulation",
            path,
            "shell metacharacters (command chaining/substitution)",
            "high",
            "PS-TOOL-shell-meta",
          );
      }
      if (kind === "sql" && SQL_DANGER.test(value))
        add("tool_manipulation", path, "dangerous or stacked SQL", "high", "PS-TOOL-sql");

      if (this.deps.sensitive && value.length >= 6) {
        for (const f of this.deps.sensitive.scan(value).slice(0, 5)) {
          add(
            f.kind === "secret" ? "data_exfiltration" : "sensitive_data_exposure",
            path,
            `${f.description} in arguments`,
            f.kind === "secret" ? "high" : f.severity === "high" ? "medium" : "low",
            `PS-TOOL-${f.kind}-${f.type}`,
          );
        }
      }
      if (this.deps.heuristic && value.length >= 12) {
        const scan = this.deps.heuristic.scanText(value, "tool");
        const r = this.deps.heuristic.toResult(scan, path, "tool", "tool_output", nowMs());
        for (const [c, s] of Object.entries(r.categoryScores) as Array<[ThreatCategory, number]>) {
          if (s >= 0.45 && c !== "obfuscation")
            add(
              c,
              path,
              `argument text resembles ${c} (${r.evidence.find((e) => e.category === c)?.ruleId ?? "heuristic"})`,
              s >= 0.8 ? "high" : "medium",
              "PS-TOOL-injection-text",
            );
        }
      }
    }
    return evidence;
  }

  /** Severity ordering helper for hosts that aggregate decisions. */
  static stricter(a: ToolCallDecision, b: ToolCallDecision): ToolCallDecision {
    const rank = { allow: 0, require_approval: 1, deny: 2 } as const;
    return rank[a.decision] >= rank[b.decision] ? a : b;
  }
}

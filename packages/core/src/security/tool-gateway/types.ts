import type { ApprovalTicket } from "../../types/results";
import type { DetectionResult } from "../../types/detection";
import type { ContentSource, Severity, ThreatCategory } from "../../types/threat";
import type { Principal } from "../../types/content";

export type ToolRisk = "low" | "medium" | "high" | "critical";
export type ArgumentKind =
  "text" | "path" | "url" | "shell" | "sql" | "email" | "identifier" | "opaque";

/** Structural subset of a Zod schema (any `safeParse`-compatible validator works). */
export interface ArgumentValidator {
  safeParse(value: unknown):
    | { success: true; data?: unknown }
    | {
        success: false;
        error: { issues: ReadonlyArray<{ path: ReadonlyArray<PropertyKey>; message: string }> };
      };
}

export interface ToolPolicy {
  name: string;
  description?: string;
  /** Inherent risk of the tool. Default "medium". */
  risk?: ToolRisk;
  /** Sensitive tools require human approval (when policy.requireApprovalForSensitiveTools). */
  sensitive?: boolean;
  /** Permissions the principal must hold, e.g. ["files:write"]. */
  permissions?: readonly string[];
  schema?: ArgumentValidator;
  /** Semantic kind per argument path ("path", "to", "options.url"). Inferred from key names otherwise. */
  arguments?: Readonly<Record<string, ArgumentKind>>;
  /** Path arguments must start with one of these prefixes. */
  allowedPathPrefixes?: readonly string[];
  /** URL hosts and e-mail recipients must be in these domains ("example.com", "*.example.com"). */
  allowedDomains?: readonly string[];
  maxCallsPerRequest?: number;
  maxArgumentBytes?: number;
}

export interface ApprovalRequest {
  ticket: ApprovalTicket;
  toolName: string;
  /** Validated arguments. The hook decides what to show a human. */
  arguments: unknown;
  reasons: readonly string[];
  risk: { score: number; severity: Severity };
  principalId?: string;
}

export interface ApprovalDecision {
  approved: boolean;
  approver?: string;
  note?: string;
}

export interface ToolGatewayConfig {
  /** `allowlist` (default): unknown tools are denied. `denylist`: everything except `deny`. */
  mode?: "allowlist" | "denylist";
  tools: readonly ToolPolicy[];
  deny?: readonly string[];
  requireApprovalForSensitive?: boolean;
  approvalHook?: (request: ApprovalRequest) => Promise<ApprovalDecision>;
  approvalTimeoutMs?: number;
  /** Argument risk score (0–100) at or above which calls are denied. Default 70. */
  denyScore?: number;
  /** Argument risk score requiring approval. Default 45. */
  approvalScore?: number;
  /** If untrusted context in the turn scored ≥ this, non-low-risk tools need approval. Default 45. */
  taintScore?: number;
}

export interface ToolCall {
  id?: string;
  name: string;
  /** Parsed object or a JSON string (as returned by most providers). */
  arguments: unknown;
}

/** What the model saw before proposing the call (for taint tracking). */
export interface ToolTaint {
  /** Highest risk score among untrusted segments (retrieval/tool/user) in the turn. */
  maxScore: number;
  categories?: readonly ThreatCategory[];
  sources?: readonly ContentSource[];
}

export interface ToolCallContext {
  requestId?: string;
  principal?: Principal;
  taint?: ToolTaint;
  /** Calls already made in this request, by tool name (for budgets). */
  callsSoFar?: Readonly<Record<string, number>>;
}

export interface ToolCallDecision {
  decision: "allow" | "deny" | "require_approval";
  toolName: string;
  callId?: string;
  reasons: string[];
  risk: { score: number; severity: Severity; categories: ThreatCategory[] };
  findings: DetectionResult[];
  /** Parsed, schema-validated arguments (only when parsing succeeded). */
  arguments?: unknown;
  approval?: ApprovalTicket & {
    status: "pending" | "approved" | "rejected" | "timeout";
    approver?: string;
  };
}

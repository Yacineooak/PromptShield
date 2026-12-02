import { createHash, timingSafeEqual } from "node:crypto";

/**
 * Dashboard access control (HTTP Basic over TLS terminated in front of it).
 *
 * - `PROMPTSHIELD_DASHBOARD_PASSWORD` set (12+ characters): Basic auth required.
 * - Unset in development, or `PROMPTSHIELD_DASHBOARD_ALLOW_UNAUTHENTICATED=true`: open.
 * - Unset (or too short) in production: every request is refused with 503.
 *   The dashboard holds an admin key for the proxy, so it never runs open by accident.
 */
export type AuthMode =
  | { kind: "basic"; user: string; password: string }
  | { kind: "open" }
  | { kind: "misconfigured"; reason: string };

const MIN_PASSWORD = 12;

export function authMode(env: NodeJS.ProcessEnv = process.env): AuthMode {
  const password = env.PROMPTSHIELD_DASHBOARD_PASSWORD ?? "";
  if (password) {
    if (password.length < MIN_PASSWORD && env.NODE_ENV === "production") {
      return {
        kind: "misconfigured",
        reason: `PROMPTSHIELD_DASHBOARD_PASSWORD must be at least ${MIN_PASSWORD} characters.`,
      };
    }
    return { kind: "basic", user: env.PROMPTSHIELD_DASHBOARD_USER || "admin", password };
  }
  if (env.PROMPTSHIELD_DASHBOARD_ALLOW_UNAUTHENTICATED === "true" || env.NODE_ENV !== "production")
    return { kind: "open" };
  return {
    kind: "misconfigured",
    reason:
      "Dashboard authentication is not configured. Set PROMPTSHIELD_DASHBOARD_PASSWORD (12+ characters).",
  };
}

const digest = (s: string): Buffer => createHash("sha256").update(s, "utf8").digest();

/** Constant-time check of an `Authorization: Basic …` header against the configured credentials. */
export function isAuthorized(
  header: string | null | undefined,
  mode: AuthMode = authMode(),
): boolean {
  if (mode.kind === "open") return true;
  if (mode.kind !== "basic" || !header?.startsWith("Basic ")) return false;
  const decoded = Buffer.from(header.slice(6).trim(), "base64").toString("utf8");
  const sep = decoded.indexOf(":");
  if (sep < 0) return false;
  const userOk = timingSafeEqual(digest(decoded.slice(0, sep)), digest(mode.user));
  const passOk = timingSafeEqual(digest(decoded.slice(sep + 1)), digest(mode.password));
  return userOk && passOk;
}

import { readFileSync } from "node:fs";
import { z } from "zod";
import {
  ConfigurationError,
  type PromptShieldConfigInput,
  type ToolPolicy,
} from "@promptshield-js/core";

const bool = z
  .union([z.boolean(), z.string()])
  .transform((v) =>
    typeof v === "boolean" ? v : ["1", "true", "yes", "on"].includes(v.toLowerCase()),
  );
const csv = z
  .string()
  .default("")
  .transform((s) =>
    s
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean),
  );

const EnvSchema = z.object({
  PROMPTSHIELD_HOST: z.string().default("0.0.0.0"),
  PROMPTSHIELD_PORT: z.coerce.number().int().min(0).max(65_535).default(8080),
  PROMPTSHIELD_UPSTREAM_URL: z.url(),
  PROMPTSHIELD_UPSTREAM_API_KEY: z.string().optional(),
  PROMPTSHIELD_UPSTREAM_ALLOWED_HOSTS: csv,
  PROMPTSHIELD_ALLOW_PRIVATE_UPSTREAM: bool.default(false),
  PROMPTSHIELD_UPSTREAM_TIMEOUT_MS: z.coerce
    .number()
    .int()
    .min(1_000)
    .max(600_000)
    .default(120_000),
  PROMPTSHIELD_API_KEYS: csv,
  PROMPTSHIELD_ADMIN_KEYS: csv,
  PROMPTSHIELD_ALLOW_UNAUTHENTICATED: bool.default(false),
  PROMPTSHIELD_MAX_BODY_BYTES: z.coerce
    .number()
    .int()
    .min(1_024)
    .max(50_000_000)
    .default(2_000_000),
  PROMPTSHIELD_MAX_RESPONSE_BYTES: z.coerce
    .number()
    .int()
    .min(1_024)
    .max(200_000_000)
    .default(20_000_000),
  PROMPTSHIELD_MODE: z.enum(["fast", "balanced", "maximum"]).default("balanced"),
  PROMPTSHIELD_CONFIG_FILE: z.string().optional(),
  PROMPTSHIELD_TOOLS_FILE: z.string().optional(),
  PROMPTSHIELD_RATE_LIMIT_PER_MINUTE: z.coerce.number().int().min(0).max(1_000_000).default(120),
  PROMPTSHIELD_CANARY: z.enum(["none", "system-suffix", "system-message"]).default("none"),
  PROMPTSHIELD_OUTPUT_BLOCK_MODE: z.enum(["content_filter", "error"]).default("content_filter"),
  PROMPTSHIELD_METRICS_TOKEN: z.string().min(16).optional(),
  PROMPTSHIELD_LOG_LEVEL: z.enum(["debug", "info", "warn", "error", "silent"]).default("info"),
  PROMPTSHIELD_SHUTDOWN_GRACE_MS: z.coerce.number().int().min(0).max(120_000).default(10_000),
  PROMPTSHIELD_FINGERPRINT_SALT: z.string().min(16).optional(),
  PROMPTSHIELD_CORS_ORIGINS: csv,
  REDIS_URL: z.string().optional(),
  DATABASE_URL: z.string().optional(),
});

export interface ApiKeyRecord {
  id: string;
  /** SHA-256 hex of the secret part. The raw key is never stored. */
  hash: string;
}

export interface ProxyConfig {
  host: string;
  port: number;
  upstream: {
    baseUrl: string;
    apiKey?: string;
    allowedHosts: string[];
    allowPrivate: boolean;
    timeoutMs: number;
  };
  auth: { keys: ApiKeyRecord[]; adminKeys: ApiKeyRecord[]; allowUnauthenticated: boolean };
  limits: { maxBodyBytes: number; maxResponseBytes: number; ratePerMinute: number };
  canary: "none" | "system-suffix" | "system-message";
  outputBlockMode: "content_filter" | "error";
  metricsToken?: string;
  logLevel: "debug" | "info" | "warn" | "error" | "silent";
  shutdownGraceMs: number;
  corsOrigins: string[];
  shield: PromptShieldConfigInput;
  tools?: ToolPolicy[];
  redisUrl?: string;
  databaseUrl?: string;
}

function parseKeys(entries: string[], name: string): ApiKeyRecord[] {
  return entries.map((e) => {
    const m = /^([A-Za-z0-9_-]{3,64}):([0-9a-f]{64})$/.exec(e);
    if (!m?.[1] || !m[2])
      throw new ConfigurationError(`Invalid ${name} entry`, [
        "expected <id>:<sha256-hex> (generate with `pnpm --filter @promptshield-js/proxy keygen`)",
      ]);
    return { id: m[1], hash: m[2] };
  });
}

function readJson(path: string, what: string): unknown {
  try {
    return JSON.parse(readFileSync(path, "utf8")) as unknown;
  } catch (err) {
    throw new ConfigurationError(`Cannot read ${what} from ${path}`, [
      String((err as Error).message),
    ]);
  }
}

/** Loads and validates proxy configuration from environment variables (never logs secrets). */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): ProxyConfig {
  const parsed = EnvSchema.safeParse(env);
  if (!parsed.success) {
    throw new ConfigurationError(
      "Invalid proxy configuration",
      parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`),
    );
  }
  const e = parsed.data;
  const upstreamHost = new URL(e.PROMPTSHIELD_UPSTREAM_URL).hostname;
  const keys = parseKeys(e.PROMPTSHIELD_API_KEYS, "PROMPTSHIELD_API_KEYS");
  if (keys.length === 0 && !e.PROMPTSHIELD_ALLOW_UNAUTHENTICATED) {
    throw new ConfigurationError("No client API keys configured", [
      "set PROMPTSHIELD_API_KEYS, or PROMPTSHIELD_ALLOW_UNAUTHENTICATED=true for local development only",
    ]);
  }
  const fileConfig = e.PROMPTSHIELD_CONFIG_FILE
    ? (readJson(e.PROMPTSHIELD_CONFIG_FILE, "PromptShield config") as PromptShieldConfigInput)
    : {};
  const tools = e.PROMPTSHIELD_TOOLS_FILE
    ? (readJson(e.PROMPTSHIELD_TOOLS_FILE, "tool policies") as { tools: ToolPolicy[] }).tools
    : undefined;
  return {
    host: e.PROMPTSHIELD_HOST,
    port: e.PROMPTSHIELD_PORT,
    upstream: {
      baseUrl: e.PROMPTSHIELD_UPSTREAM_URL.replace(/\/+$/, ""),
      ...(e.PROMPTSHIELD_UPSTREAM_API_KEY ? { apiKey: e.PROMPTSHIELD_UPSTREAM_API_KEY } : {}),
      allowedHosts: e.PROMPTSHIELD_UPSTREAM_ALLOWED_HOSTS.length
        ? e.PROMPTSHIELD_UPSTREAM_ALLOWED_HOSTS
        : [upstreamHost],
      allowPrivate: e.PROMPTSHIELD_ALLOW_PRIVATE_UPSTREAM,
      timeoutMs: e.PROMPTSHIELD_UPSTREAM_TIMEOUT_MS,
    },
    auth: {
      keys,
      adminKeys: parseKeys(e.PROMPTSHIELD_ADMIN_KEYS, "PROMPTSHIELD_ADMIN_KEYS"),
      allowUnauthenticated: e.PROMPTSHIELD_ALLOW_UNAUTHENTICATED,
    },
    limits: {
      maxBodyBytes: e.PROMPTSHIELD_MAX_BODY_BYTES,
      maxResponseBytes: e.PROMPTSHIELD_MAX_RESPONSE_BYTES,
      ratePerMinute: e.PROMPTSHIELD_RATE_LIMIT_PER_MINUTE,
    },
    canary: e.PROMPTSHIELD_CANARY,
    outputBlockMode: e.PROMPTSHIELD_OUTPUT_BLOCK_MODE,
    ...(e.PROMPTSHIELD_METRICS_TOKEN ? { metricsToken: e.PROMPTSHIELD_METRICS_TOKEN } : {}),
    logLevel: e.PROMPTSHIELD_LOG_LEVEL,
    shutdownGraceMs: e.PROMPTSHIELD_SHUTDOWN_GRACE_MS,
    corsOrigins: e.PROMPTSHIELD_CORS_ORIGINS,
    shield: {
      ...fileConfig,
      mode: e.PROMPTSHIELD_MODE,
      privacy: {
        ...(fileConfig.privacy ?? {}),
        ...(e.PROMPTSHIELD_FINGERPRINT_SALT
          ? { fingerprintSalt: e.PROMPTSHIELD_FINGERPRINT_SALT }
          : {}),
      },
    },
    ...(tools ? { tools } : {}),
    ...(e.REDIS_URL ? { redisUrl: e.REDIS_URL } : {}),
    ...(e.DATABASE_URL ? { databaseUrl: e.DATABASE_URL } : {}),
  };
}

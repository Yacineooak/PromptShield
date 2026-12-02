export type LogLevel = "debug" | "info" | "warn" | "error" | "silent";
export type LogFields = Record<string, unknown>;

export interface Logger {
  debug(message: string, fields?: LogFields): void;
  info(message: string, fields?: LogFields): void;
  warn(message: string, fields?: LogFields): void;
  error(message: string, fields?: LogFields): void;
  child(bindings: LogFields): Logger;
}

const LEVELS: Record<Exclude<LogLevel, "silent">, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
};

/** Keys whose values are never written to logs. */
const SENSITIVE_KEY =
  /(authorization|api[-_]?key|apikey|password|passwd|secret|token|cookie|credential|private[-_]?key|set-cookie|x-api-key|content|prompt|payload)$/i;

/** Recursively redacts sensitive keys (bounded depth/size). */
export function redactFields(value: unknown, depth = 0): unknown {
  if (depth > 6) return "[MaxDepth]";
  if (Array.isArray(value)) return value.slice(0, 50).map((v) => redactFields(v, depth + 1));
  if (value instanceof Error)
    return {
      name: value.name,
      message: value.message,
      ...("code" in value ? { code: (value as { code: unknown }).code } : {}),
    };
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    let n = 0;
    for (const [k, v] of Object.entries(value)) {
      if (n++ >= 100) break;
      out[k] =
        SENSITIVE_KEY.test(k) && (typeof v === "string" || typeof v === "number")
          ? "[REDACTED]"
          : redactFields(v, depth + 1);
    }
    return out;
  }
  if (typeof value === "string" && value.length > 2_000)
    return `${value.slice(0, 2_000)}…[truncated]`;
  return value;
}

export interface JsonLoggerOptions {
  level?: LogLevel;
  /** Output sink; defaults to process.stdout. */
  write?: (line: string) => void;
  bindings?: LogFields;
}

/** Structured JSON-lines logger with level filtering and sensitive-key redaction. */
export function createJsonLogger(options: JsonLoggerOptions = {}): Logger {
  const level = options.level ?? "info";
  const threshold = level === "silent" ? Infinity : LEVELS[level];
  const write = options.write ?? ((line: string) => process.stdout.write(`${line}\n`));
  const bindings = options.bindings ?? {};

  const log = (lvl: Exclude<LogLevel, "silent">, message: string, fields?: LogFields): void => {
    if (LEVELS[lvl] < threshold) return;
    const entry = {
      time: new Date().toISOString(),
      level: lvl,
      msg: message,
      ...(redactFields({ ...bindings, ...fields }) as LogFields),
    };
    try {
      write(JSON.stringify(entry));
    } catch {
      // Logging must never break request processing.
    }
  };

  return {
    debug: (m, f) => log("debug", m, f),
    info: (m, f) => log("info", m, f),
    warn: (m, f) => log("warn", m, f),
    error: (m, f) => log("error", m, f),
    child: (b) => createJsonLogger({ level, write, bindings: { ...bindings, ...b } }),
  };
}

export const noopLogger: Logger = {
  debug: () => undefined,
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
  child: () => noopLogger,
};

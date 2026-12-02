/**
 * Explicit error types. Every error carries a stable `code` so integrations
 * can map errors to HTTP responses without parsing messages.
 */
export class PromptShieldError extends Error {
  readonly code: string;

  constructor(code: string, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = new.target.name;
    this.code = code;
  }
}

/** Invalid configuration or policy. Thrown at construction, never at request time. */
export class ConfigurationError extends PromptShieldError {
  readonly issues: string[];

  constructor(message: string, issues: string[] = [], options?: { cause?: unknown }) {
    super(
      "PS_CONFIG_INVALID",
      issues.length ? `${message}:\n - ${issues.join("\n - ")}` : message,
      options,
    );
    this.issues = issues;
  }
}

/** Input violates configured size limits. */
export class InputLimitError extends PromptShieldError {
  constructor(message: string) {
    super("PS_INPUT_LIMIT", message);
  }
}

export class InvalidInputError extends PromptShieldError {
  constructor(message: string) {
    super("PS_INVALID_INPUT", message);
  }
}

export class TimeoutError extends PromptShieldError {
  readonly timeoutMs: number;

  constructor(operation: string, timeoutMs: number) {
    super("PS_TIMEOUT", `${operation} timed out after ${timeoutMs}ms`);
    this.timeoutMs = timeoutMs;
  }
}

export class AbortedError extends PromptShieldError {
  constructor(message = "Operation aborted") {
    super("PS_ABORTED", message);
  }
}

/** An external provider (embedding, classifier, upstream LLM) failed. */
export class ProviderError extends PromptShieldError {
  readonly status: number | undefined;
  readonly retryable: boolean;

  constructor(
    message: string,
    options: { status?: number; retryable?: boolean; cause?: unknown } = {},
  ) {
    super("PS_PROVIDER_ERROR", message, { cause: options.cause });
    this.status = options.status;
    this.retryable = options.retryable ?? false;
  }
}

export class StorageError extends PromptShieldError {
  constructor(message: string, options?: { cause?: unknown }) {
    super("PS_STORAGE_ERROR", message, options);
  }
}

/**
 * Thrown by convenience helpers (e.g. `shield.assertAllowed`, guarded fetch)
 * when a request is blocked. Carries only non-sensitive decision data.
 */
export class PromptShieldBlockedError extends PromptShieldError {
  readonly requestId: string;
  readonly action: string;
  readonly categories: readonly string[];
  readonly score: number;

  constructor(details: {
    requestId: string;
    action: string;
    categories: readonly string[];
    score: number;
    message?: string;
  }) {
    super("PS_BLOCKED", details.message ?? "Request blocked by PromptShield security policy");
    this.requestId = details.requestId;
    this.action = details.action;
    this.categories = details.categories;
    this.score = details.score;
  }
}

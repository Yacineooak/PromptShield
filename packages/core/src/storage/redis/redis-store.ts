import { StorageError } from "../../errors";
import type { Logger } from "../../observability/logger";
import { noopLogger } from "../../observability/logger";
import { runWithTimeout } from "../../utils/async";
import type { KeyValueStore } from "../kv";

/**
 * Structural subset of an ioredis client. PromptShield never imports a Redis
 * driver; the host passes an already-configured client (TLS, auth, pooling).
 */
export interface RedisClientLike {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, mode: "PX", ttlMs: number): Promise<unknown>;
  del(...keys: string[]): Promise<number>;
  eval(script: string, numKeys: number, ...args: Array<string | number>): Promise<unknown>;
  lrange(key: string, start: number, stop: number): Promise<string[]>;
  quit?(): Promise<unknown>;
}

const INCR_SCRIPT = `
local v = redis.call('INCRBY', KEYS[1], ARGV[1])
if v == tonumber(ARGV[1]) then redis.call('PEXPIRE', KEYS[1], ARGV[2]) end
return v`;

const PUSH_SCRIPT = `
redis.call('RPUSH', KEYS[1], ARGV[1])
redis.call('LTRIM', KEYS[1], -tonumber(ARGV[2]), -1)
redis.call('PEXPIRE', KEYS[1], ARGV[3])
return 1`;

export interface RedisStoreOptions {
  /** Key namespace. Default "ps:". */
  prefix?: string;
  /** Per-operation timeout. Default 250 ms. */
  timeoutMs?: number;
}

/** Redis-backed KeyValueStore (atomic counters and capped lists via Lua). */
export class RedisStore implements KeyValueStore {
  private readonly prefix: string;
  private readonly timeoutMs: number;

  constructor(
    private readonly client: RedisClientLike,
    options: RedisStoreOptions = {},
  ) {
    this.prefix = options.prefix ?? "ps:";
    this.timeoutMs = options.timeoutMs ?? 250;
  }

  private k(key: string): string {
    return `${this.prefix}${key}`;
  }

  private async op<T>(name: string, fn: () => Promise<T>): Promise<T> {
    try {
      return await runWithTimeout(`redis ${name}`, () => fn(), this.timeoutMs);
    } catch (err) {
      throw new StorageError(`redis ${name} failed`, { cause: err });
    }
  }

  get(key: string): Promise<string | null> {
    return this.op("get", () => this.client.get(this.k(key)));
  }

  async set(key: string, value: string, ttlMs: number): Promise<void> {
    await this.op("set", () =>
      this.client.set(this.k(key), value, "PX", Math.max(1, Math.round(ttlMs))),
    );
  }

  async delete(key: string): Promise<void> {
    await this.op("del", () => this.client.del(this.k(key)));
  }

  async incr(key: string, by: number, ttlMs: number): Promise<number> {
    const v = await this.op("incr", () =>
      this.client.eval(INCR_SCRIPT, 1, this.k(key), by, Math.max(1, Math.round(ttlMs))),
    );
    return Number(v);
  }

  async push(key: string, value: string, maxLength: number, ttlMs: number): Promise<void> {
    await this.op("push", () =>
      this.client.eval(
        PUSH_SCRIPT,
        1,
        this.k(key),
        value,
        maxLength,
        Math.max(1, Math.round(ttlMs)),
      ),
    );
  }

  list(key: string): Promise<string[]> {
    return this.op("lrange", () => this.client.lrange(this.k(key), 0, -1));
  }

  async close(): Promise<void> {
    await this.client.quit?.();
  }
}

export interface FallbackStoreOptions {
  /** `fallback` (default): use the secondary store; `throw`: surface the error (fail-closed callers). */
  onError?: "fallback" | "throw";
  /** Consecutive failures before the primary is bypassed. */
  failureThreshold?: number;
  /** How long the primary is bypassed once the breaker opens. */
  cooldownMs?: number;
  logger?: Logger;
  onDegrade?: (operation: string) => void;
}

/**
 * Graceful degradation: wraps a primary (Redis) and secondary (memory) store
 * with a simple circuit breaker. While degraded, state is per-instance only —
 * distributed rate limits and conversation state become approximate.
 */
export class FallbackStore implements KeyValueStore {
  private failures = 0;
  private openUntil = 0;
  private readonly logger: Logger;

  constructor(
    private readonly primary: KeyValueStore,
    private readonly secondary: KeyValueStore,
    private readonly options: FallbackStoreOptions = {},
  ) {
    this.logger = options.logger ?? noopLogger;
  }

  get degraded(): boolean {
    return Date.now() < this.openUntil;
  }

  private async run<T>(name: string, fn: (s: KeyValueStore) => Promise<T>): Promise<T> {
    if (!this.degraded) {
      try {
        const v = await fn(this.primary);
        this.failures = 0;
        return v;
      } catch (err) {
        this.failures++;
        if (this.failures >= (this.options.failureThreshold ?? 3)) {
          this.openUntil = Date.now() + (this.options.cooldownMs ?? 10_000);
          this.logger.warn("primary store circuit opened", { operation: name });
        }
        this.options.onDegrade?.(name);
        if (this.options.onError === "throw") throw err;
      }
    }
    return fn(this.secondary);
  }

  get(key: string): Promise<string | null> {
    return this.run("get", (s) => s.get(key));
  }
  set(key: string, value: string, ttlMs: number): Promise<void> {
    return this.run("set", (s) => s.set(key, value, ttlMs));
  }
  delete(key: string): Promise<void> {
    return this.run("delete", (s) => s.delete(key));
  }
  incr(key: string, by: number, ttlMs: number): Promise<number> {
    return this.run("incr", (s) => s.incr(key, by, ttlMs));
  }
  push(key: string, value: string, maxLength: number, ttlMs: number): Promise<void> {
    return this.run("push", (s) => s.push(key, value, maxLength, ttlMs));
  }
  list(key: string): Promise<string[]> {
    return this.run("list", (s) => s.list(key));
  }
  async close(): Promise<void> {
    await Promise.allSettled([this.primary.close?.(), this.secondary.close?.()]);
  }
}

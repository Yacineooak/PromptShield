import type { KeyValueStore } from "../../storage/kv";

export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  /** Milliseconds until the current window resets. */
  resetMs: number;
}

export interface RateLimiterOptions {
  limit: number;
  windowMs: number;
  prefix?: string;
  now?: () => number;
}

/**
 * Fixed-window rate limiter over any KeyValueStore. With RedisStore the
 * counter is atomic across instances; with MemoryStore it is per-process.
 */
export class FixedWindowRateLimiter {
  private readonly now: () => number;

  constructor(
    private readonly store: KeyValueStore,
    private readonly options: RateLimiterOptions,
  ) {
    if (options.limit < 1 || options.windowMs < 1)
      throw new RangeError("limit and windowMs must be ≥ 1");
    this.now = options.now ?? Date.now;
  }

  async consume(key: string, cost = 1): Promise<RateLimitResult> {
    const now = this.now();
    const windowStart = Math.floor(now / this.options.windowMs) * this.options.windowMs;
    const count = await this.store.incr(
      `${this.options.prefix ?? "rl"}:${key}:${windowStart}`,
      cost,
      this.options.windowMs + 1_000,
    );
    return {
      allowed: count <= this.options.limit,
      limit: this.options.limit,
      remaining: Math.max(0, this.options.limit - count),
      resetMs: windowStart + this.options.windowMs - now,
    };
  }
}

export interface UsageSnapshot {
  requests: number;
  blocked: number;
  blockRate: number;
  anomalous: boolean;
  reason?: string;
}

/**
 * Per-principal usage anomaly tracking ("excessive or suspicious usage"):
 * flags principals whose block rate or request volume in the window exceeds
 * thresholds - typical of automated jailbreak search.
 */
export class UsageAnomalyTracker {
  constructor(
    private readonly store: KeyValueStore,
    private readonly options: {
      windowMs: number;
      minRequests: number;
      maxBlockRate: number;
      maxRequests: number;
    },
  ) {}

  async record(principalRef: string, blocked: boolean): Promise<UsageSnapshot> {
    const window = Math.floor(Date.now() / this.options.windowMs);
    const ttl = this.options.windowMs * 2;
    const requests = await this.store.incr(`usage:${principalRef}:${window}:req`, 1, ttl);
    const blockedCount = blocked
      ? await this.store.incr(`usage:${principalRef}:${window}:blk`, 1, ttl)
      : Number((await this.store.get(`usage:${principalRef}:${window}:blk`)) ?? 0);
    const blockRate = requests > 0 ? blockedCount / requests : 0;
    if (requests > this.options.maxRequests)
      return {
        requests,
        blocked: blockedCount,
        blockRate,
        anomalous: true,
        reason: "request volume above threshold",
      };
    if (requests >= this.options.minRequests && blockRate > this.options.maxBlockRate) {
      return {
        requests,
        blocked: blockedCount,
        blockRate,
        anomalous: true,
        reason: `block rate ${(blockRate * 100).toFixed(0)}% above threshold`,
      };
    }
    return { requests, blocked: blockedCount, blockRate, anomalous: false };
  }
}

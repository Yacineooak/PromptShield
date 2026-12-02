/**
 * Minimal key-value contract for short-lived security state (conversation
 * risk, canaries, rate-limit counters). Every write carries a TTL.
 */
export interface KeyValueStore {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, ttlMs: number): Promise<void>;
  delete(key: string): Promise<void>;
  /** Atomic increment; the TTL is set when the key is created. Returns the new value. */
  incr(key: string, by: number, ttlMs: number): Promise<number>;
  /** Appends to a list capped at `maxLength` (oldest dropped) and refreshes the TTL. */
  push(key: string, value: string, maxLength: number, ttlMs: number): Promise<void>;
  list(key: string): Promise<string[]>;
  close?(): Promise<void>;
}

type Entry = { value: string | number | string[]; expiresAt: number };

export interface MemoryStoreOptions {
  /** Hard cap on keys (oldest evicted) to bound memory under attack. */
  maxEntries?: number;
  sweepIntervalMs?: number;
  now?: () => number;
}

/** In-process store with TTLs, periodic sweeping, and a bounded size. */
export class MemoryStore implements KeyValueStore {
  private readonly map = new Map<string, Entry>();
  private readonly maxEntries: number;
  private readonly now: () => number;
  private readonly timer: ReturnType<typeof setInterval> | undefined;

  constructor(options: MemoryStoreOptions = {}) {
    this.maxEntries = options.maxEntries ?? 100_000;
    this.now = options.now ?? Date.now;
    const interval = options.sweepIntervalMs ?? 30_000;
    if (interval > 0) {
      this.timer = setInterval(() => this.sweep(), interval);
      this.timer.unref?.();
    }
  }

  get size(): number {
    return this.map.size;
  }

  private live(key: string): Entry | undefined {
    const e = this.map.get(key);
    if (!e) return undefined;
    if (e.expiresAt <= this.now()) {
      this.map.delete(key);
      return undefined;
    }
    return e;
  }

  private put(key: string, entry: Entry): void {
    if (!this.map.has(key) && this.map.size >= this.maxEntries) {
      const oldest = this.map.keys().next();
      if (!oldest.done) this.map.delete(oldest.value);
    }
    this.map.set(key, entry);
  }

  sweep(): number {
    const now = this.now();
    let removed = 0;
    for (const [k, e] of this.map) {
      if (e.expiresAt <= now) {
        this.map.delete(k);
        removed++;
      }
    }
    return removed;
  }

  async get(key: string): Promise<string | null> {
    const e = this.live(key);
    if (!e) return null;
    return typeof e.value === "string"
      ? e.value
      : Array.isArray(e.value)
        ? JSON.stringify(e.value)
        : String(e.value);
  }

  async set(key: string, value: string, ttlMs: number): Promise<void> {
    this.put(key, { value, expiresAt: this.now() + ttlMs });
  }

  async delete(key: string): Promise<void> {
    this.map.delete(key);
  }

  async incr(key: string, by: number, ttlMs: number): Promise<number> {
    const e = this.live(key);
    const next = (typeof e?.value === "number" ? e.value : Number(e?.value ?? 0) || 0) + by;
    this.put(key, { value: next, expiresAt: e?.expiresAt ?? this.now() + ttlMs });
    return next;
  }

  async push(key: string, value: string, maxLength: number, ttlMs: number): Promise<void> {
    const e = this.live(key);
    const list = Array.isArray(e?.value) ? [...e.value, value] : [value];
    this.put(key, { value: list.slice(-maxLength), expiresAt: this.now() + ttlMs });
  }

  async list(key: string): Promise<string[]> {
    const e = this.live(key);
    return Array.isArray(e?.value) ? [...e.value] : [];
  }

  async close(): Promise<void> {
    if (this.timer) clearInterval(this.timer);
    this.map.clear();
  }
}

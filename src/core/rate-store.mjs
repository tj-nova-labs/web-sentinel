export class MemoryTokenBucketStore {
  #buckets = new Map();
  constructor({ maxBuckets = 10_000, ttlMs = 900_000 } = {}) {
    if (!Number.isInteger(maxBuckets) || maxBuckets < 1 || !Number.isFinite(ttlMs) || ttlMs < 1) throw new Error('INVALID_STORE_LIMITS');
    this.maxBuckets = maxBuckets; this.ttlMs = ttlMs;
  }
  #prune(now) {
    for (const [key, value] of this.#buckets) if (now - value.at > this.ttlMs) this.#buckets.delete(key);
    while (this.#buckets.size >= this.maxBuckets) this.#buckets.delete(this.#buckets.keys().next().value);
  }
  consume(key, config, now = Date.now()) {
    const capacity = Number(config.capacity);
    const refill = Number(config.refillPerSecond);
    if (!Number.isFinite(capacity) || capacity <= 0 || !Number.isFinite(refill) || refill < 0) throw new Error('INVALID_RATE_CONFIG');
    if (!this.#buckets.has(key)) this.#prune(now);
    const prior = this.#buckets.get(key) || { tokens: capacity, at: now };
    const tokens = Math.min(capacity, prior.tokens + Math.max(0, now - prior.at) / 1000 * refill);
    const allowed = tokens >= 1;
    this.#buckets.set(key, { tokens: allowed ? tokens - 1 : tokens, at: now });
    return { allowed, remaining: Math.max(0, Math.floor(allowed ? tokens - 1 : tokens)), retryAfter: allowed || refill === 0 ? 0 : Math.ceil((1 - tokens) / refill) };
  }
  clear() { this.#buckets.clear(); }
  get size() { return this.#buckets.size; }
}

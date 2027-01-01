const MIN_BURST_BYTES = 64 * 1_024;

export class RateLimiter {
	#rate = 0;
	#burst = 0;
	#tokens = 0;
	#last = performance.now();
	readonly #burstSeconds: number;

	constructor(bitsPerSecond = 0, burstSeconds = 0.25) {
		this.#burstSeconds = burstSeconds;
		this.setRate(bitsPerSecond);
	}

	get limited(): boolean {
		return this.#rate > 0;
	}

	get bitsPerSecond(): number {
		return this.#rate * 8;
	}

	setRate(bitsPerSecond: number): void {
		const rate = Number.isFinite(bitsPerSecond) && bitsPerSecond > 0 ? bitsPerSecond / 8 : 0;
		if (rate === this.#rate) return;
		const wasLimited = this.#rate > 0;
		this.#rate = rate;
		this.#burst = rate > 0 ? Math.max(MIN_BURST_BYTES, rate * this.#burstSeconds) : 0;
		this.#tokens = wasLimited ? Math.min(this.#tokens, this.#burst) : this.#burst;
		this.#last = performance.now();
	}

	#refill(now: number): void {
		const elapsed = now - this.#last;
		if (elapsed <= 0) return;
		this.#last = now;
		this.#tokens = Math.min(this.#burst, this.#tokens + (elapsed / 1_000) * this.#rate);
	}

	consume(bytes: number, now = performance.now()): number {
		if (this.#rate <= 0) return 0;
		this.#refill(now);
		this.#tokens -= bytes;
		return this.#tokens >= 0 ? 0 : (-this.#tokens / this.#rate) * 1_000;
	}

	has(bytes: number, now = performance.now()): boolean {
		if (this.#rate <= 0) return true;
		this.#refill(now);
		return this.#tokens >= bytes;
	}

	within(bytes: number, now = performance.now()): boolean {
		if (this.#rate <= 0) return true;
		this.#refill(now);
		return this.#tokens - bytes >= -this.#burst;
	}

	take(bytes: number): void {
		if (this.#rate > 0) this.#tokens -= bytes;
	}

	allow(bytes: number, now = performance.now()): boolean {
		if (!this.has(bytes, now)) return false;
		this.take(bytes);
		return true;
	}
}

export class LimiterPool {
	#entries = new Map<string, { limiter: RateLimiter; usedAt: number }>();
	readonly #burstSeconds: number;

	constructor(burstSeconds = 0.25) {
		this.#burstSeconds = burstSeconds;
	}

	get(key: string, bitsPerSecond: number): RateLimiter {
		let entry = this.#entries.get(key);
		if (!entry) {
			entry = { limiter: new RateLimiter(bitsPerSecond, this.#burstSeconds), usedAt: Date.now() };
			this.#entries.set(key, entry);
		} else {
			entry.limiter.setRate(bitsPerSecond);
			entry.usedAt = Date.now();
		}
		return entry.limiter;
	}

	touch(key: string): void {
		const entry = this.#entries.get(key);
		if (entry) entry.usedAt = Date.now();
	}

	prune(olderThanMs: number, now = Date.now()): void {
		for (const [key, entry] of this.#entries) if (now - entry.usedAt > olderThanMs) this.#entries.delete(key);
	}

	get size(): number {
		return this.#entries.size;
	}
}

export function throttleDelay(limiters: readonly RateLimiter[], bytes: number): number {
	let wait = 0;
	const now = performance.now();
	for (const limiter of limiters) wait = Math.max(wait, limiter.consume(bytes, now));
	return wait;
}

export function allowDatagram(limiters: readonly RateLimiter[], bytes: number): boolean {
	const now = performance.now();
	for (const limiter of limiters) if (!limiter.within(bytes, now)) return false;
	for (const limiter of limiters) limiter.take(bytes);
	return true;
}

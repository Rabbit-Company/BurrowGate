import { LimiterPool, throttleDelay, type RateLimiter } from "../tunnel/throttle.ts";
import { parseIp } from "../utils/ip.ts";

export const MIN_SPEED_LIMIT_MBPS = 0.01;
export const MAX_SPEED_LIMIT_MBPS = 100_000;

const IDLE_LIMITER_MS = 10 * 60 * 1_000;
const PRUNE_INTERVAL_MS = 60 * 1_000;
const MIN_SLICE_BYTES = 1_024;
const MAX_SLICE_BYTES = 64 * 1_024;
const SLICE_SECONDS = 0.1;
const NO_LIMITERS: readonly RateLimiter[] = Object.freeze([]);

export const SPEED_LIMIT_KEYS = ["downloadMbps", "uploadMbps", "totalDownloadMbps", "totalUploadMbps"] as const;
export type SpeedLimitKey = (typeof SPEED_LIMIT_KEYS)[number];

export type SpeedLimitPolicy = Record<SpeedLimitKey, number>;
export type RouteSpeedLimitPolicy = Record<SpeedLimitKey, number | null>;

export interface ResolvedSpeedLimitPolicy extends SpeedLimitPolicy {
	limited: boolean;
	scopes: Record<SpeedLimitKey, string>;
}

export interface SpeedLimiters {
	download: readonly RateLimiter[];
	upload: readonly RateLimiter[];
}

const SPEED_LIMIT_LABELS: Record<SpeedLimitKey, string> = {
	downloadMbps: "Download speed for each visitor",
	uploadMbps: "Upload speed for each visitor",
	totalDownloadMbps: "Total download speed",
	totalUploadMbps: "Total upload speed",
};

export function defaultSpeedLimitPolicy(): SpeedLimitPolicy {
	return { downloadMbps: 0, uploadMbps: 0, totalDownloadMbps: 0, totalUploadMbps: 0 };
}

export function defaultRouteSpeedLimitPolicy(): RouteSpeedLimitPolicy {
	return { downloadMbps: null, uploadMbps: null, totalDownloadMbps: null, totalUploadMbps: null };
}

function speedLimitNumber(value: unknown, label: string): number {
	const mbps = typeof value === "string" && value.trim() !== "" ? Number(value) : value;
	if (typeof mbps !== "number" || !Number.isFinite(mbps) || mbps < 0) {
		throw new Error(`${label} must be a number of megabits per second, or 0 for no limit`);
	}
	if (mbps === 0) return 0;
	if (mbps < MIN_SPEED_LIMIT_MBPS || mbps > MAX_SPEED_LIMIT_MBPS) {
		throw new Error(`${label} must be between ${MIN_SPEED_LIMIT_MBPS} and ${MAX_SPEED_LIMIT_MBPS} megabits per second, or 0 for no limit`);
	}
	return Math.round(mbps * 1_000) / 1_000;
}

function speedLimitInput(value: unknown): Record<string, unknown> {
	return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

export function parseSpeedLimitPolicy(value: unknown, fallback: SpeedLimitPolicy = defaultSpeedLimitPolicy()): SpeedLimitPolicy {
	const input = speedLimitInput(value);
	const policy = { ...fallback };
	for (const key of SPEED_LIMIT_KEYS) {
		const supplied = input[key];
		if (supplied === undefined) continue;
		policy[key] = supplied === null || supplied === "" ? 0 : speedLimitNumber(supplied, SPEED_LIMIT_LABELS[key]);
	}
	return policy;
}

export function parseRouteSpeedLimitPolicy(value: unknown): RouteSpeedLimitPolicy {
	const input = speedLimitInput(value);
	const policy = defaultRouteSpeedLimitPolicy();
	for (const key of SPEED_LIMIT_KEYS) {
		const supplied = input[key];
		if (supplied === undefined || supplied === null || supplied === "") continue;
		policy[key] = speedLimitNumber(supplied, `Route ${SPEED_LIMIT_LABELS[key].toLowerCase()}`);
	}
	return policy;
}

export function resolveSpeedLimitPolicy(
	site: SpeedLimitPolicy,
	siteScope: string,
	route: RouteSpeedLimitPolicy | null = null,
	routeScope: string | null = null,
): ResolvedSpeedLimitPolicy {
	const resolved = { limited: false, scopes: {} } as ResolvedSpeedLimitPolicy;
	for (const key of SPEED_LIMIT_KEYS) {
		const override = routeScope === null ? null : (route?.[key] ?? null);
		resolved[key] = override ?? site[key];
		resolved.scopes[key] = override === null ? siteScope : routeScope!;
		if (resolved[key] > 0) resolved.limited = true;
	}
	return resolved;
}

export function unlimitedSpeedLimitPolicy(scope = ""): ResolvedSpeedLimitPolicy {
	return resolveSpeedLimitPolicy(defaultSpeedLimitPolicy(), scope);
}

export function speedLimitVisitorKey(ip: string): string {
	const parsed = parseIp(ip);
	if (!parsed) return ip;
	if (parsed.version === 4) return ip;
	if (parsed.value >> 32n === 0xffffn) {
		const value = Number(parsed.value & 0xffffffffn);
		return `${value >>> 24}.${(value >>> 16) & 255}.${(value >>> 8) & 255}.${value & 255}`;
	}
	return `${(parsed.value >> 64n).toString(16)}/64`;
}

const pool = new LimiterPool();
let prunedAt = Date.now();

function limiter(key: string, mbps: number): RateLimiter {
	return pool.get(key, mbps * 1_000_000);
}

export function speedLimitersFor(policy: ResolvedSpeedLimitPolicy, ip: string): SpeedLimiters | null {
	if (!policy.limited) return null;
	const now = Date.now();
	if (now - prunedAt > PRUNE_INTERVAL_MS) {
		prunedAt = now;
		pool.prune(IDLE_LIMITER_MS, now);
	}
	const visitor = policy.downloadMbps > 0 || policy.uploadMbps > 0 ? speedLimitVisitorKey(ip) : "";
	const download: RateLimiter[] = [];
	const upload: RateLimiter[] = [];
	if (policy.downloadMbps > 0) download.push(limiter(`${policy.scopes.downloadMbps} down ${visitor}`, policy.downloadMbps));
	if (policy.totalDownloadMbps > 0) download.push(limiter(`${policy.scopes.totalDownloadMbps} down`, policy.totalDownloadMbps));
	if (policy.uploadMbps > 0) upload.push(limiter(`${policy.scopes.uploadMbps} up ${visitor}`, policy.uploadMbps));
	if (policy.totalUploadMbps > 0) upload.push(limiter(`${policy.scopes.totalUploadMbps} up`, policy.totalUploadMbps));
	return { download: download.length ? download : NO_LIMITERS, upload: upload.length ? upload : NO_LIMITERS };
}

export function clearSpeedLimiters(): void {
	pool.prune(-1);
}

export function speedLimiterCount(): number {
	return pool.size;
}

export function paceSliceBytes(limiters: readonly RateLimiter[]): number {
	let slice = MAX_SLICE_BYTES;
	for (const item of limiters) {
		if (item.limited) slice = Math.min(slice, Math.max(MIN_SLICE_BYTES, Math.floor((item.bitsPerSecond / 8) * SLICE_SECONDS)));
	}
	return slice;
}

export function paceDelay(limiters: readonly RateLimiter[], bytes: number): number {
	if (limiters.length === 0 || bytes <= 0) return 0;
	const wait = throttleDelay(limiters, bytes);
	return wait >= 1 ? wait : 0;
}

export function paceWait(ms: number): Promise<void> {
	return new Promise((resolve) => {
		const timer = setTimeout(resolve, ms);
		(timer as unknown as { unref?: () => void }).unref?.();
	});
}

export class PacedQueue<T> {
	#items: { item: T; bytes: number }[] = [];
	#bytes = 0;
	#timer: ReturnType<typeof setTimeout> | null = null;
	#closed = false;

	constructor(
		private readonly limiters: readonly RateLimiter[],
		private readonly maxBytes: number,
		private readonly deliver: (item: T) => void,
		private readonly overflow: () => void,
	) {}

	get queuedBytes(): number {
		return this.#bytes;
	}

	push(item: T, bytes: number): void {
		if (this.#closed) return;
		if (!this.#timer && this.#items.length === 0) {
			this.#send(item, bytes);
			return;
		}
		if (this.#bytes + bytes > this.maxBytes) {
			this.overflow();
			return;
		}
		this.#items.push({ item, bytes });
		this.#bytes += bytes;
	}

	close(): void {
		this.#closed = true;
		if (this.#timer) clearTimeout(this.#timer);
		this.#timer = null;
		this.#items = [];
		this.#bytes = 0;
	}

	#send(item: T, bytes: number): void {
		this.deliver(item);
		if (this.#closed) return;
		const wait = paceDelay(this.limiters, bytes);
		if (wait <= 0) return;
		this.#timer = setTimeout(() => {
			this.#timer = null;
			this.#drain();
		}, wait);
		(this.#timer as unknown as { unref?: () => void }).unref?.();
	}

	#drain(): void {
		while (!this.#closed && !this.#timer && this.#items.length) {
			const next = this.#items.shift()!;
			this.#bytes -= next.bytes;
			this.#send(next.item, next.bytes);
		}
	}
}

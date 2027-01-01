import { afterAll, afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { config } from "../src/config.ts";
import { connectionControlFor, withConnectionControl } from "../src/services/connection-control-service.ts";
import { resolveHttpPolicy, serializeRouteHttpPolicy, serializeSiteHttpPolicy, siteHttpPolicyView } from "../src/services/http-policy-service.ts";
import { proxyRequest } from "../src/services/proxy-service.ts";
import {
	PacedQueue,
	clearSpeedLimiters,
	paceSliceBytes,
	parseRouteSpeedLimitPolicy,
	parseSpeedLimitPolicy,
	resolveSpeedLimitPolicy,
	speedLimitVisitorKey,
	speedLimiterCount,
	speedLimitersFor,
} from "../src/services/speed-limit-service.ts";
import { serveStaticOrigin } from "../src/services/static-origin-service.ts";
import { resolveStreamSpeedLimit, serializeStreamBandwidthPolicy, storedStreamBandwidthPolicy } from "../src/services/stream-bandwidth-policy-service.ts";
import { StreamProxyManager } from "../src/services/stream-proxy-service.ts";
import { guardResponseBody, UploadDeadline } from "../src/services/transfer-timeout-service.ts";
import { attachWebSocketSpeedLimits, websocketProxyHandler, type WebSocketBridgeData } from "../src/services/websocket-proxy-service.ts";
import { RateLimiter } from "../src/tunnel/throttle.ts";
import type { RoutePolicyRecord, SiteOriginRecord, SiteRecord, StreamRecord } from "../src/types.ts";

const KIB = 1_024;

function siteRecord(id: string, speedLimit: Record<string, number>, originUrl = "http://127.0.0.1:1"): SiteRecord {
	return {
		id,
		name: id,
		public_host: "speed.test",
		origin_url: originUrl,
		origin_signing_secret: "test-signing-secret-that-is-at-least-32-characters",
		ip_extraction_preset: "direct",
		http_policy_json: serializeSiteHttpPolicy({ speedLimit }),
	} as SiteRecord;
}

function pattern(bytes: number): Uint8Array {
	const data = new Uint8Array(bytes);
	for (let index = 0; index < bytes; index += 1) data[index] = (index * 31 + 7) & 255;
	return data;
}

beforeEach(() => clearSpeedLimiters());

describe("speed limit policy", () => {
	test("sites default to no limit and keep the values that were saved", () => {
		const untouched = { id: "site-default", http_policy_json: null } as SiteRecord;
		expect(siteHttpPolicyView(untouched).speedLimit).toEqual({ downloadMbps: 0, uploadMbps: 0, totalDownloadMbps: 0, totalUploadMbps: 0 });
		expect(resolveHttpPolicy(untouched).speedLimit.limited).toBe(false);

		const saved = serializeSiteHttpPolicy({ speedLimit: { downloadMbps: 5, uploadMbps: "10", totalDownloadMbps: 0.5 } });
		const changed = serializeSiteHttpPolicy({ speedLimit: { uploadMbps: null } }, saved);
		expect(siteHttpPolicyView({ id: "site-saved", http_policy_json: changed } as SiteRecord).speedLimit).toEqual({
			downloadMbps: 5,
			uploadMbps: 0,
			totalDownloadMbps: 0.5,
			totalUploadMbps: 0,
		});
	});

	test("refuses values that are not a usable speed", () => {
		expect(() => parseSpeedLimitPolicy({ downloadMbps: -1 })).toThrow("megabits per second");
		expect(() => parseSpeedLimitPolicy({ downloadMbps: "fast" })).toThrow("megabits per second");
		expect(() => parseSpeedLimitPolicy({ uploadMbps: 0.001 })).toThrow("between 0.01 and 100000");
		expect(() => parseSpeedLimitPolicy({ totalUploadMbps: 100_001 })).toThrow("between 0.01 and 100000");
		expect(() => parseRouteSpeedLimitPolicy({ downloadMbps: true })).toThrow("megabits per second");
		expect(() => serializeSiteHttpPolicy({ speedLimit: { downloadMbps: Number.NaN } })).toThrow("megabits per second");
	});

	test("a route overrides single values and counts them separately from the site", () => {
		const site = siteRecord("site-route", { downloadMbps: 5, uploadMbps: 10, totalDownloadMbps: 100 });
		const route = {
			id: "route-uploads",
			http_policy_json: serializeRouteHttpPolicy({ speedLimit: { uploadMbps: 2, downloadMbps: 0 } }),
		} as RoutePolicyRecord;
		const resolved = resolveHttpPolicy(site, route).speedLimit;
		expect(resolved).toMatchObject({ downloadMbps: 0, uploadMbps: 2, totalDownloadMbps: 100, totalUploadMbps: 0, limited: true });
		expect(resolved.scopes).toEqual({
			downloadMbps: "route-uploads",
			uploadMbps: "route-uploads",
			totalDownloadMbps: "site-route",
			totalUploadMbps: "site-route",
		});

		const inherited = { id: "route-plain", http_policy_json: serializeRouteHttpPolicy({}) } as RoutePolicyRecord;
		expect(resolveHttpPolicy(site, inherited).speedLimit).toEqual(resolveHttpPolicy(site).speedLimit);

		const cleared = serializeRouteHttpPolicy({ speedLimit: { uploadMbps: null } }, route.http_policy_json);
		expect(resolveHttpPolicy(site, { ...route, http_policy_json: cleared }).speedLimit.uploadMbps).toBe(10);
	});

	test("streams keep their speed limit next to the bandwidth limit", () => {
		const first = serializeStreamBandwidthPolicy({ speedLimit: { downloadMbps: 20, totalUploadMbps: 50 } }, null);
		const second = serializeStreamBandwidthPolicy({ tcp: { enabled: true } }, first);
		const stored = storedStreamBandwidthPolicy(second);
		expect(stored.tcp.enabled).toBe(true);
		expect(stored.speedLimit).toEqual({ downloadMbps: 20, uploadMbps: 0, totalDownloadMbps: 0, totalUploadMbps: 50 });
		expect(() => serializeStreamBandwidthPolicy({ speedLimit: { downloadMbps: -5 } }, second)).toThrow("megabits per second");
		const stream = { id: "stream-speed-policy", bandwidth_policy_json: second } as StreamRecord;
		const resolved = resolveStreamSpeedLimit(stream, "tcp");
		expect(resolved).toMatchObject({ limited: true, downloadMbps: 20, totalUploadMbps: 50 });
		expect(resolved.scopes.downloadMbps).toBe("stream-speed-policy tcp");
		expect(resolveStreamSpeedLimit(stream, "udp").scopes.downloadMbps).toBe("stream-speed-policy udp");
		expect(speedLimitersFor(resolveStreamSpeedLimit(stream, "udp"), "203.0.113.9")!.download[0]).not.toBe(
			speedLimitersFor(resolved, "203.0.113.9")!.download[0]!,
		);
	});
});

describe("speed limit budgets", () => {
	test("IPv6 visitors are counted per /64 and mapped IPv4 addresses as IPv4", () => {
		expect(speedLimitVisitorKey("203.0.113.9")).toBe("203.0.113.9");
		expect(speedLimitVisitorKey("::ffff:203.0.113.9")).toBe("203.0.113.9");
		expect(speedLimitVisitorKey("2001:db8:1:2:aaaa::1")).toBe(speedLimitVisitorKey("2001:db8:1:2:bbbb::2"));
		expect(speedLimitVisitorKey("2001:db8:1:2::1")).not.toBe(speedLimitVisitorKey("2001:db8:1:3::1"));
		expect(speedLimitVisitorKey("unknown")).toBe("unknown");
	});

	test("connections of one visitor share a budget and other visitors get their own", () => {
		const policy = resolveSpeedLimitPolicy({ downloadMbps: 8, uploadMbps: 0, totalDownloadMbps: 0, totalUploadMbps: 0 }, "site-budget");
		const first = speedLimitersFor(policy, "203.0.113.9")!;
		const again = speedLimitersFor(policy, "203.0.113.9")!;
		const other = speedLimitersFor(policy, "203.0.113.10")!;
		expect(first.download).toHaveLength(1);
		expect(first.upload).toHaveLength(0);
		expect(again.download[0]).toBe(first.download[0]!);
		expect(other.download[0]).not.toBe(first.download[0]!);
		expect(speedLimitersFor(policy, "2001:db8::1")!.download[0]).toBe(speedLimitersFor(policy, "2001:db8::ffff")!.download[0]!);
	});

	test("the total is shared by every visitor and a route override gets its own", () => {
		const site = { downloadMbps: 8, uploadMbps: 4, totalDownloadMbps: 40, totalUploadMbps: 20 };
		const policy = resolveSpeedLimitPolicy(site, "site-total");
		const first = speedLimitersFor(policy, "203.0.113.9")!;
		const other = speedLimitersFor(policy, "198.51.100.4")!;
		expect(first.download).toHaveLength(2);
		expect(first.download[1]).toBe(other.download[1]!);
		expect(first.upload[1]).toBe(other.upload[1]!);
		expect(first.download[1]!.bitsPerSecond).toBe(40_000_000);
		expect(first.upload[0]!.bitsPerSecond).toBe(4_000_000);

		const route = { downloadMbps: null, uploadMbps: null, totalDownloadMbps: 10, totalUploadMbps: null };
		const routed = speedLimitersFor(resolveSpeedLimitPolicy(site, "site-total", route, "route-total"), "203.0.113.9")!;
		expect(routed.download[0]).toBe(first.download[0]!);
		expect(routed.download[1]).not.toBe(first.download[1]!);
		expect(routed.upload[1]).toBe(first.upload[1]!);
	});

	test("a changed limit applies to budgets that already exist", () => {
		const slow = resolveSpeedLimitPolicy({ downloadMbps: 1, uploadMbps: 0, totalDownloadMbps: 0, totalUploadMbps: 0 }, "site-change");
		const limiter = speedLimitersFor(slow, "203.0.113.9")!.download[0]!;
		const fast = resolveSpeedLimitPolicy({ downloadMbps: 50, uploadMbps: 0, totalDownloadMbps: 0, totalUploadMbps: 0 }, "site-change");
		expect(speedLimitersFor(fast, "203.0.113.9")!.download[0]).toBe(limiter);
		expect(limiter.bitsPerSecond).toBe(50_000_000);
	});

	test("an unlimited policy creates nothing", () => {
		expect(
			speedLimitersFor(resolveSpeedLimitPolicy({ downloadMbps: 0, uploadMbps: 0, totalDownloadMbps: 0, totalUploadMbps: 0 }, "site-none"), "203.0.113.9"),
		).toBeNull();
		expect(speedLimiterCount()).toBe(0);
	});

	test("slices follow the slowest limit", () => {
		expect(paceSliceBytes([new RateLimiter(80_000_000)])).toBe(64 * KIB);
		expect(paceSliceBytes([new RateLimiter(80_000_000), new RateLimiter(800_000)])).toBe(10_000);
		expect(paceSliceBytes([new RateLimiter(10_000)])).toBe(KIB);
	});
});

describe("paced queue", () => {
	test("delivers in order, holds back what is over the limit and gives up when the buffer is full", async () => {
		const delivered: string[] = [];
		let overflowed = 0;
		const limiter = new RateLimiter(800_000);
		const queue = new PacedQueue<string>(
			[limiter],
			40_000,
			(item) => delivered.push(item),
			() => (overflowed += 1),
		);
		queue.push("a", 64 * KIB);
		expect(delivered).toEqual(["a"]);
		queue.push("b", 20_000);
		expect(delivered).toEqual(["a", "b"]);
		queue.push("c", 10_000);
		queue.push("d", 10_000);
		expect(delivered).toEqual(["a", "b"]);
		expect(queue.queuedBytes).toBe(20_000);
		queue.push("e", 30_000);
		expect(overflowed).toBe(1);
		const started = performance.now();
		while (delivered.length < 4 && performance.now() - started < 3_000) await Bun.sleep(10);
		expect(delivered).toEqual(["a", "b", "c", "d"]);
		expect(performance.now() - started).toBeGreaterThan(150);
		queue.close();
		queue.push("f", 1);
		expect(delivered).toHaveLength(4);
	});
});

describe("timeouts leave deliberate pauses alone", () => {
	const saved = { timeoutMs: config.client.timeoutMs, minRate: config.client.minRateBytesPerSecond };
	afterEach(() => {
		config.client.timeoutMs = saved.timeoutMs;
		config.client.minRateBytesPerSecond = saved.minRate;
	});

	test("an upload deadline does not run while the gateway holds the upload back", async () => {
		config.client.timeoutMs = 150;
		let expired = false;
		const deadline = new UploadDeadline(() => (expired = true));
		deadline.pause();
		await Bun.sleep(350);
		expect(expired).toBe(false);
		deadline.resume();
		await Bun.sleep(60);
		expect(expired).toBe(false);
		await Bun.sleep(250);
		expect(expired).toBe(true);
	});

	test("a paced response is not closed as a slow client", async () => {
		config.client.timeoutMs = 100;
		config.client.minRateBytesPerSecond = 1_000_000;
		const limiter = new RateLimiter(800_000);
		limiter.consume(64 * KIB + 60_000);
		let aborted = false;
		const body = new Response(pattern(30_000)).body!;
		const guarded = guardResponseBody(body, {
			control: null,
			abortOrigin: () => (aborted = true),
			originIdleMs: 5_000,
			describe: {},
			limiters: [limiter],
		});
		const started = performance.now();
		const received = new Uint8Array(await new Response(guarded).arrayBuffer());
		expect(performance.now() - started).toBeGreaterThan(450);
		expect(aborted).toBe(false);
		expect(Buffer.from(received).equals(Buffer.from(pattern(30_000)))).toBe(true);
	});
});

describe("HTTP speed limits", () => {
	const payload = pattern(300 * KIB);
	let uploaded: Uint8Array[] = [];
	const origin = Bun.serve({
		hostname: "127.0.0.1",
		port: 0,
		idleTimeout: 0,
		maxRequestBodySize: 64 * 1_024 * KIB,
		async fetch(request) {
			if (request.method === "POST") {
				uploaded.push(new Uint8Array(await request.arrayBuffer()));
				return new Response("stored");
			}
			return new Response(payload);
		},
	});
	const originUrl = `http://127.0.0.1:${origin.port}`;
	const directory = mkdtempSync(join(tmpdir(), "burrowgate-speed-"));
	writeFileSync(join(directory, "file.bin"), payload);
	const sites = new Map<string, SiteRecord>([
		["download", siteRecord("site-speed-download", { downloadMbps: 1.6 }, originUrl)],
		["upload", siteRecord("site-speed-upload", { uploadMbps: 1.6 }, originUrl)],
		["total", siteRecord("site-speed-total", { totalDownloadMbps: 1.6 }, originUrl)],
		["static", siteRecord("site-speed-static", { downloadMbps: 1.6 }, originUrl)],
		["open", siteRecord("site-speed-open", {}, originUrl)],
	]);
	const gateway = Bun.serve({
		hostname: "127.0.0.1",
		port: 0,
		idleTimeout: 2,
		maxRequestBodySize: 64 * 1_024 * KIB,
		fetch: (request, server) =>
			withConnectionControl(connectionControlFor(request, server), async () => {
				const url = new URL(request.url);
				const site = sites.get(url.searchParams.get("site") ?? "open")!;
				const ip = url.searchParams.get("ip") ?? "203.0.113.50";
				const policy = resolveHttpPolicy(site);
				const speed = url.searchParams.has("exempt") ? null : speedLimitersFor(policy.speedLimit, ip);
				if (url.pathname.startsWith("/static/")) {
					const staticOrigin = { origin_url: directory, static_index_file: "index.html", static_spa_fallback: 0 } as SiteOriginRecord;
					const staticRequest = new Request(`http://speed.test/${url.pathname.slice("/static/".length)}`, { headers: request.headers });
					return await serveStaticOrigin(staticRequest, site, staticOrigin, ip, null, policy, speed);
				}
				const { response } = await proxyRequest(request, site, ip, null, undefined, null, false, null, site.origin_url, policy, null, speed);
				return response;
			}),
	});
	const base = `http://127.0.0.1:${gateway.port}`;

	beforeEach(() => {
		uploaded = [];
	});
	afterAll(() => {
		gateway.stop(true);
		origin.stop(true);
		rmSync(directory, { recursive: true, force: true });
	});

	async function timedDownload(path: string): Promise<{ ms: number; body: Uint8Array }> {
		const started = performance.now();
		const response = await fetch(`${base}${path}`);
		const body = new Uint8Array(await response.arrayBuffer());
		return { ms: performance.now() - started, body };
	}

	test("a site without a limit is not slowed", async () => {
		const { ms, body } = await timedDownload("/file?site=open");
		expect(Buffer.from(body).equals(Buffer.from(payload))).toBe(true);
		expect(ms).toBeLessThan(900);
	});

	test("a download is slowed to the visitor limit and arrives intact", async () => {
		const { ms, body } = await timedDownload("/file?site=download");
		expect(Buffer.from(body).equals(Buffer.from(payload))).toBe(true);
		expect(ms).toBeGreaterThan(900);
		expect(ms).toBeLessThan(6_000);
	}, 15_000);

	test("two downloads from one visitor share the limit", async () => {
		const started = performance.now();
		const results = await Promise.all([timedDownload("/file?site=download&ip=203.0.113.60"), timedDownload("/file?site=download&ip=203.0.113.60")]);
		for (const result of results) expect(result.body.byteLength).toBe(payload.byteLength);
		expect(performance.now() - started).toBeGreaterThan(2_300);
	}, 20_000);

	test("an exempt visitor is not slowed", async () => {
		const { ms, body } = await timedDownload("/file?site=download&exempt=1");
		expect(body.byteLength).toBe(payload.byteLength);
		expect(ms).toBeLessThan(900);
	});

	test("the site total is shared by different visitors", async () => {
		const started = performance.now();
		const results = await Promise.all([timedDownload("/file?site=total&ip=203.0.113.70"), timedDownload("/file?site=total&ip=198.51.100.70")]);
		for (const result of results) expect(Buffer.from(result.body).equals(Buffer.from(payload))).toBe(true);
		expect(performance.now() - started).toBeGreaterThan(2_300);
	}, 20_000);

	test("files from a static origin are slowed too, ranges included", async () => {
		const { ms, body } = await timedDownload("/static/file.bin?site=static&ip=203.0.113.80");
		expect(Buffer.from(body).equals(Buffer.from(payload))).toBe(true);
		expect(ms).toBeGreaterThan(900);

		const response = await fetch(`${base}/static/file.bin?site=static&ip=203.0.113.81`, { headers: { range: "bytes=1000-1999" } });
		expect(response.status).toBe(206);
		expect(Buffer.from(await response.arrayBuffer()).equals(Buffer.from(payload.subarray(1_000, 2_000)))).toBe(true);
	}, 15_000);

	test("a large upload is slowed and reaches the origin intact", async () => {
		const body = pattern(1_400 * KIB);
		const started = performance.now();
		const response = await fetch(`${base}/upload?site=upload&ip=203.0.113.90`, { method: "POST", body });
		expect(await response.text()).toBe("stored");
		expect(performance.now() - started).toBeGreaterThan(5_000);
		expect(uploaded).toHaveLength(1);
		expect(Buffer.from(uploaded[0]!).equals(Buffer.from(body))).toBe(true);
	}, 30_000);

	test("a small upload that fits in the burst is not delayed and a bigger one is", async () => {
		const small = await fetch(`${base}/upload?site=upload&ip=203.0.113.91`, { method: "POST", body: pattern(20 * KIB) });
		expect(await small.text()).toBe("stored");
		const started = performance.now();
		const bigger = await fetch(`${base}/upload?site=upload&ip=203.0.113.91`, { method: "POST", body: pattern(300 * KIB) });
		expect(await bigger.text()).toBe("stored");
		expect(performance.now() - started).toBeGreaterThan(900);
		expect(uploaded.map((item) => item.byteLength)).toEqual([20 * KIB, 300 * KIB]);
	}, 15_000);
});

describe("WebSocket speed limits", () => {
	function bridgeFor(upstreamBufferBytes: number) {
		const sent: string[] = [];
		const closes: number[] = [];
		const upstream = {
			readyState: WebSocket.OPEN,
			bufferedAmount: 0,
			send: (message: string) => sent.push(message),
			close: () => {},
		} as unknown as WebSocket;
		const site = siteRecord("site-speed-websocket", { uploadMbps: 0.8, downloadMbps: 0.8 });
		const bridge = {
			id: "bridge-speed",
			site,
			siteId: site.id,
			sessionId: null,
			clientIp: "203.0.113.40",
			countryCode: null,
			targetUrl: "ws://origin.example.test/ws",
			openedAt: Date.now(),
			upstream,
			downstream: null,
			preOpenQueue: [],
			preOpenQueueBytes: 0,
			closed: false,
			sessionExpiresAt: null,
			sessionExpiryTimer: null,
			idleTimer: null,
			websocketPolicy: {
				mode: "allow",
				connectTimeoutMs: 1_000,
				idleTimeoutSeconds: 10,
				maxPayloadBytes: 1_000_000,
				preOpenQueueBytes: 1_024,
				upstreamBufferBytes,
			},
			bandwidthLimit: { enabled: false, maxBytes: 1, windowSeconds: 60, banSeconds: 0, scopeId: site.id },
		} as WebSocketBridgeData;
		const received: string[] = [];
		const downstream = {
			data: bridge,
			readyState: WebSocket.OPEN,
			send: (message: string) => (received.push(message), message.length),
			close: (code: number) => closes.push(code),
		} as unknown as Bun.ServerWebSocket<WebSocketBridgeData>;
		bridge.downstream = downstream;
		attachWebSocketSpeedLimits(bridge, speedLimitersFor(resolveHttpPolicy(site).speedLimit, bridge.clientIp));
		return { bridge, downstream, sent, received, closes };
	}

	test("messages over the limit wait their turn and keep their order in both directions", async () => {
		const { bridge, downstream, sent, received } = bridgeFor(1_000_000);
		const first = "a".repeat(64 * KIB);
		const second = "b".repeat(20_000);
		websocketProxyHandler.message?.(downstream, first);
		websocketProxyHandler.message?.(downstream, second);
		websocketProxyHandler.message?.(downstream, "third");
		websocketProxyHandler.message?.(downstream, "fourth");
		expect(sent.map((message) => message.length)).toEqual([64 * KIB, 20_000]);
		expect(bridge.upstreamPace?.queuedBytes).toBe(11);

		bridge.downstreamPace!.push("x".repeat(64 * KIB + 10_000), 64 * KIB + 10_000);
		bridge.downstreamPace!.push("reply", 5);
		expect(received).toHaveLength(1);

		const started = performance.now();
		while ((sent.length < 4 || received.length < 2) && performance.now() - started < 3_000) await Bun.sleep(10);
		expect(sent.slice(2)).toEqual(["third", "fourth"]);
		expect(received[1]).toBe("reply");
		expect(performance.now() - started).toBeGreaterThan(80);
		websocketProxyHandler.close?.(downstream, 1000, "done");
		expect(bridge.closed).toBe(true);
	});

	test("a connection that keeps sending faster than its limit is closed once the buffer is full", () => {
		const { bridge, downstream, closes } = bridgeFor(50_000);
		websocketProxyHandler.message?.(downstream, "a".repeat(45_000));
		websocketProxyHandler.message?.(downstream, "b".repeat(45_000));
		websocketProxyHandler.message?.(downstream, "c".repeat(40_000));
		expect(bridge.closed).toBe(false);
		expect(bridge.upstreamPace?.queuedBytes).toBe(40_000);
		websocketProxyHandler.message?.(downstream, "d".repeat(40_000));
		expect(bridge.closed).toBe(true);
		expect(closes).toEqual([1013]);
	});
});

function streamRecord(id: string, speedLimit: Record<string, number>): StreamRecord {
	return {
		id,
		name: id,
		incoming_port: 12399,
		forward_host: "origin.test",
		forward_port: 23456,
		tcp_enabled: 1,
		udp_enabled: 0,
		proxy_protocol: "disabled",
		certificate_id: null,
		event_retention_days: 7,
		default_ip_action: "inherit",
		default_country_action: "inherit",
		max_connections_per_ip: 0,
		connection_rate_limit_enabled: 0,
		connection_rate_limit_algorithm: "sliding-window",
		connection_rate_limit_window_ms: 60_000,
		connection_rate_limit_max: 60,
		connection_rate_limit_refill_rate: 10,
		connection_rate_limit_refill_interval_ms: 1_000,
		connection_rate_limit_precision_ms: 100,
		udp_amplification_max_ratio: 0,
		protection_policy_json: null,
		bandwidth_policy_json: serializeStreamBandwidthPolicy({ speedLimit }, null),
		origin_health_check_enabled: 0,
		origin_health_check_interval_seconds: 10,
		origin_health_check_timeout_ms: 3_000,
		created_at: Date.now(),
		updated_at: Date.now(),
	} as StreamRecord;
}

function fakeSocket(address: string, port: number) {
	return {
		data: undefined as any,
		remoteAddress: address,
		remotePort: port,
		remoteFamily: "IPv4",
		localAddress: "192.0.2.20",
		localPort: 12399,
		localFamily: "IPv4",
		written: 0,
		paused: false,
		pauses: 0,
		write(data: Uint8Array) {
			this.written += data.byteLength;
			return data.byteLength;
		},
		end() {},
		terminate() {},
		pause() {
			this.paused = true;
			this.pauses += 1;
		},
		resume() {
			this.paused = false;
		},
		timeout() {},
	};
}

async function waitUntil(check: () => boolean, timeoutMs = 3_000): Promise<void> {
	const started = Date.now();
	while (!check()) {
		if (Date.now() - started > timeoutMs) throw new Error("Timed out waiting for condition");
		await Bun.sleep(5);
	}
}

describe("stream speed limits", () => {
	async function tcpPair(record: StreamRecord) {
		let listenOptions: any;
		let connectOptions: any;
		const client = fakeSocket("203.0.113.8", 45678);
		const upstream = fakeSocket("192.0.2.10", 23456);
		const manager = new StreamProxyManager({
			listen(options) {
				listenOptions = options;
				return { port: options.port, hostname: options.hostname, data: undefined, stop() {}, ref() {}, unref() {}, reload() {}, [Symbol.dispose]() {} } as any;
			},
			async connect(options) {
				connectOptions = options;
				upstream.data = options.data;
				await options.socket.open?.(upstream as any);
				return upstream as any;
			},
		});
		await manager.apply(record);
		await listenOptions.socket.open(client);
		await waitUntil(() => connectOptions !== undefined);
		await Bun.sleep(5);
		return {
			manager,
			client,
			upstream,
			fromClient: (data: Uint8Array) => listenOptions.socket.data(client, data),
			fromUpstream: (data: Uint8Array) => connectOptions.socket.data(upstream, data),
		};
	}

	test("TCP is held back in the limited direction only and continues afterwards", async () => {
		const pair = await tcpPair(streamRecord("stream-speed-tcp", { downloadMbps: 0.8 }));
		pair.fromUpstream(Buffer.alloc(64 * KIB));
		expect(pair.upstream.paused).toBe(false);
		pair.fromUpstream(Buffer.alloc(20_000));
		expect(pair.client.written).toBe(64 * KIB + 20_000);
		expect(pair.upstream.paused).toBe(true);

		pair.fromClient(Buffer.alloc(200_000));
		expect(pair.upstream.written).toBe(200_000);
		expect(pair.client.paused).toBe(false);

		const started = performance.now();
		await waitUntil(() => !pair.upstream.paused);
		expect(performance.now() - started).toBeGreaterThan(120);
		await pair.manager.remove("stream-speed-tcp");
	});

	test("a stream without a limit never pauses its sockets", async () => {
		const pair = await tcpPair(streamRecord("stream-speed-open", {}));
		pair.fromUpstream(Buffer.alloc(2_000_000));
		pair.fromClient(Buffer.alloc(2_000_000));
		expect(pair.upstream.pauses).toBe(0);
		expect(pair.client.pauses).toBe(0);
		await pair.manager.remove("stream-speed-open");
	});

	test("UDP datagrams over the limit are dropped and the flow recovers", async () => {
		let listenerOptions: any;
		let upstreamOptions: any;
		let toUpstream = 0;
		let toClient = 0;
		const manager = new StreamProxyManager({
			resolveHost: async () => "192.0.2.10",
			udpSocket: (async (options: any) => {
				if (options.connect) {
					upstreamOptions = options;
					return { send: () => ((toUpstream += 1), true), close() {} } as any;
				}
				listenerOptions = options;
				return { send: () => ((toClient += 1), true), close() {} } as any;
			}) as any,
		});
		await manager.apply({ ...streamRecord("stream-speed-udp", { uploadMbps: 0.8 }), tcp_enabled: 0, udp_enabled: 1 });
		const send = () => listenerOptions.socket.data(undefined, Buffer.alloc(1_200), 40_000, "203.0.113.20", { truncated: false });
		send();
		await waitUntil(() => upstreamOptions !== undefined);
		await Bun.sleep(10);
		for (let index = 0; index < 400; index += 1) send();
		await Bun.sleep(20);
		expect(toUpstream).toBeGreaterThan(80);
		expect(toUpstream).toBeLessThan(140);

		for (let index = 0; index < 50; index += 1) upstreamOptions.socket.data(undefined, Buffer.alloc(1_200), 0, "", { truncated: false });
		await Bun.sleep(10);
		expect(toClient).toBe(50);

		const before = toUpstream;
		await Bun.sleep(300);
		send();
		await Bun.sleep(10);
		expect(toUpstream).toBe(before + 1);
		await manager.remove("stream-speed-udp");
	});
});

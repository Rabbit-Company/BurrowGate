import { beforeAll, describe, expect, test } from "bun:test";
import { Web } from "@rabbit-company/web";
import { repository } from "../src/db/repository.ts";
import { registerAdminRoutes } from "../src/routes/admin-routes.ts";
import { createAdminUser } from "../src/services/admin-user-service.ts";
import { createAdminSession } from "../src/services/session-service.ts";
import { createSite } from "../src/services/site-service.ts";
import type { RequestEventRecord } from "../src/types.ts";

const HOUR = 3_600_000;
const START = Math.floor(Date.UTC(2026, 10, 3, 9, 0, 0) / HOUR) * HOUR;

let siteId: string;
let originId: string;

const app = new Web();
registerAdminRoutes(app);

async function adminGet(path: string, user: { username: string; id: string }): Promise<Response> {
	const { cookie } = await createAdminSession(new Request("http://admin.test/"), user.username, user.id);
	return app.handle(new Request(`http://admin.test/_burrowgate/api/admin/${path}`, { headers: { cookie: cookie.split(";")[0]! } }));
}

type ChartSlot = { type: string; datasets: Array<{ key: string; label: string }>; data: Array<Record<string, number | null>> };

function event(at: number, overrides: Partial<RequestEventRecord> = {}): RequestEventRecord {
	return {
		id: `graph-${crypto.randomUUID()}`,
		site_id: siteId,
		session_id: null,
		ip: "203.0.113.10",
		method: "GET",
		path: "/",
		status: 200,
		decision: "allowed",
		latency_ms: 20,
		country_code: "SI",
		asn: null,
		asn_org: null,
		origin_id: null,
		cache_status: "bypass",
		protection_status: null,
		protection_rule_id: null,
		protection_category: null,
		protection_severity: null,
		protection_ruleset_id: null,
		protection_ruleset_version: null,
		protection_matches_json: null,
		access_username: null,
		referer: null,
		referer_host: null,
		bot_id: null,
		bot_name: null,
		bot_category: null,
		bot_verified: null,
		network_privacy_json: null,
		created_at: at,
		...overrides,
	} as RequestEventRecord;
}

beforeAll(async () => {
	const created = await createSite({
		name: `Graph metrics ${crypto.randomUUID()}`,
		publicHost: `graphs-${crypto.randomUUID()}.test`,
		originUrl: "http://origin.test",
	});
	siteId = created.site.id;
	originId = (await repository.originsForSite(siteId))[0]!.id;
	const events = [
		event(START + 60_000, { status: 200, latency_ms: 10, cache_status: "hit" }),
		event(START + 120_000, { status: 204, latency_ms: 49, cache_status: "hit", ip: "203.0.113.11" }),
		event(START + 180_000, { status: 301, latency_ms: 50, cache_status: "miss" }),
		event(START + 240_000, { status: 404, latency_ms: 249 }),
		event(START + 300_000, { status: 403, latency_ms: 250, decision: "blocked" }),
		event(START + 360_000, { status: 429, latency_ms: 999, decision: "rate-limited" }),
		event(START + 420_000, { status: 502, latency_ms: 1_000 }),
		event(START + 480_000, { status: 101, latency_ms: 2_500 }),
		event(START + HOUR + 60_000, { status: 500, latency_ms: 120, ip: "203.0.113.12" }),
		event(START + 2 * HOUR + 60_000, { status: 200, latency_ms: 70 }),
	];
	for (const item of events) await repository.insertEvent(item);
	await repository.addOriginLatencyResult(originId, siteId, START, { timedOut: false, latencyMs: 12 });
	await repository.addOriginLatencyResult(originId, siteId, START + 60_000, { timedOut: false, latencyMs: 14 });
	await repository.addOriginLatencyResult(originId, siteId, START + HOUR, { timedOut: true, latencyMs: null });
	await repository.addOriginLatencyResult(originId, siteId, START + HOUR + 60_000, { timedOut: false, latencyMs: 20 });
	await repository.addOriginLatencyResult(originId, siteId, START + 3 * HOUR, { timedOut: true, latencyMs: null });
});

describe("status class and latency band series", () => {
	test("puts every response in exactly one status class", async () => {
		const metrics = await repository.trafficMetrics(siteId, START, START + 3 * HOUR - 1, HOUR);
		expect(metrics.statuses).toEqual([
			{ bucket: START, status2xx: 2, status3xx: 1, status4xx: 3, status5xx: 1, statusOther: 1 },
			{ bucket: START + HOUR, status2xx: 0, status3xx: 0, status4xx: 0, status5xx: 1, statusOther: 0 },
			{ bucket: START + 2 * HOUR, status2xx: 1, status3xx: 0, status4xx: 0, status5xx: 0, statusOther: 0 },
		]);
		for (const [index, point] of metrics.statuses.entries()) {
			const total = point.status2xx + point.status3xx + point.status4xx + point.status5xx + point.statusOther;
			expect(total).toBe(metrics.series[index]!.requests);
		}
	});

	test("counts a latency on a band edge in the higher band", async () => {
		const metrics = await repository.trafficMetrics(siteId, START, START + 3 * HOUR - 1, HOUR);
		expect(metrics.latencyBands[0]).toEqual({ bucket: START, under50: 2, from50: 1, from100: 1, from250: 1, from500: 1, from1000: 1, from2500: 1 });
		expect(metrics.latencyBands[1]).toEqual({ bucket: START + HOUR, under50: 0, from50: 0, from100: 1, from250: 0, from500: 0, from1000: 0, from2500: 0 });
	});
});

describe("overview comparison and trend", () => {
	test("totals a window on its own so it can be compared with the next one", async () => {
		const first = await repository.overviewTotals(siteId, START, START + HOUR - 1);
		expect(first).toMatchObject({ requests: 8, blocked: 2, errors: 1, cacheHits: 2, cacheMisses: 1, uniqueIps: 2 });
		const second = await repository.overviewTotals(siteId, START + HOUR, START + 2 * HOUR - 1);
		expect(second).toMatchObject({ requests: 1, blocked: 0, errors: 1, cacheHits: 0, cacheMisses: 0, uniqueIps: 1, averageLatency: 120 });
	});

	test("keeps the overview counters equal to the shared totals", async () => {
		const overview = await repository.overview(siteId, START, START + 3 * HOUR - 1);
		expect(overview).toMatchObject({ requests24h: 10, blocked24h: 2, errors24h: 2, uniqueIps24h: 3, errorRate24h: 20 });
		expect(overview.cacheHitRatio).toBeCloseTo(2 / 3, 5);
	});

	test("leaves latency and hit ratio empty in buckets that have nothing to measure", async () => {
		const trend = await repository.overviewTrend(siteId, START, START + 4 * HOUR - 1, HOUR);
		expect(trend.map((point) => point.requests)).toEqual([8, 1, 1, 0]);
		expect(trend.map((point) => point.blocked)).toEqual([2, 0, 0, 0]);
		expect(trend.map((point) => point.uniqueIps)).toEqual([2, 1, 1, 0]);
		expect(trend[0]!.cacheHitRatio).toBeCloseTo(2 / 3, 5);
		expect(trend[1]!.cacheHitRatio).toBeNull();
		expect(trend[3]).toMatchObject({ averageLatency: null, cacheHitRatio: null, challenges: 0 });
	});
});

describe("origin availability and hourly series", () => {
	test("reports the share of answered checks per origin and leaves unchecked intervals empty", async () => {
		const metrics = await repository.originAvailabilityMetrics(siteId, START, START + 4 * HOUR - 1, HOUR);
		expect(metrics.origins).toEqual([{ id: originId, siteId, checks: 5, timeouts: 2 }]);
		expect(metrics.series.map((point) => point.values[originId])).toEqual([100, 50, null, 0]);
	});

	test("returns one point per hour, including hours without traffic", async () => {
		const series = await repository.hourlyRequestMetrics(siteId, START, START + 4 * HOUR - 1);
		expect(series).toEqual([
			{ bucket: START, requests: 8, blocked: 2 },
			{ bucket: START + HOUR, requests: 1, blocked: 0 },
			{ bucket: START + 2 * HOUR, requests: 1, blocked: 0 },
			{ bucket: START + 3 * HOUR, requests: 0, blocked: 0 },
		]);
	});
});

describe("dashboard endpoints for the new graphs", () => {
	test("serves the status, latency, availability and hourly charts for one site", async () => {
		const admin = await createAdminUser({ username: `graphs-${crypto.randomUUID()}`, password: "password123", role: "administrator" }, "test-suite");
		const range = `siteId=${siteId}&from=${START}&to=${START + 4 * HOUR - 1}`;

		const traffic = (await (await adminGet(`metrics?section=traffic&${range}`, admin)).json()) as { statuses: ChartSlot; latencyBands: ChartSlot };
		expect(traffic.statuses.type).toBe("bar");
		expect(traffic.statuses.datasets.map((dataset) => dataset.key)).toEqual(["status2xx", "status3xx", "status4xx", "status5xx", "statusOther"]);
		expect(traffic.latencyBands.datasets).toHaveLength(7);
		expect(traffic.latencyBands.data.reduce((sum, point) => sum + Number(point.from2500), 0)).toBe(1);

		const health = (await (await adminGet(`metrics?section=health&${range}`, admin)).json()) as { availability: ChartSlot };
		expect(health.availability.type).toBe("strip");
		expect(health.availability.datasets).toHaveLength(1);
		expect(health.availability.datasets[0]!.key).toBe(originId);
		expect(health.availability.data.some((point) => point[originId] === null)).toBe(true);

		const hourly = (await (await adminGet(`metrics?section=hourly&${range}`, admin)).json()) as { bucketMs: number; primary: ChartSlot; secondary: ChartSlot };
		expect(hourly.bucketMs).toBe(HOUR);
		expect(hourly.primary.type).toBe("heatmap");
		expect(hourly.primary.data.reduce((sum, point) => sum + Number(point.requests), 0)).toBe(10);
		expect(hourly.secondary.datasets[0]!.key).toBe("blocked");
	});

	test("leaves the Other status class out when every response has a normal status", async () => {
		const admin = await createAdminUser({ username: `graphs-${crypto.randomUUID()}`, password: "password123", role: "administrator" }, "test-suite");
		const range = `siteId=${siteId}&from=${START + HOUR}&to=${START + 3 * HOUR - 1}`;
		const traffic = (await (await adminGet(`metrics?section=traffic&${range}`, admin)).json()) as { statuses: ChartSlot };
		expect(traffic.statuses.datasets.map((dataset) => dataset.key)).toEqual(["status2xx", "status3xx", "status4xx", "status5xx"]);
	});

	test("compares the overview with the previous period only while that period is still retained", async () => {
		const admin = await createAdminUser({ username: `graphs-${crypto.randomUUID()}`, password: "password123", role: "administrator" }, "test-suite");
		const recent = (
			await createSite({
				name: `Graph recent ${crypto.randomUUID()}`,
				publicHost: `graphs-recent-${crypto.randomUUID()}.test`,
				originUrl: "http://origin.test",
			})
		).site;
		const now = Date.now();
		for (const minutesAgo of [10, 20, 30]) await repository.insertEvent(event(now - minutesAgo * 60_000, { site_id: recent.id }));
		for (const minutesAgo of [70, 80]) await repository.insertEvent(event(now - minutesAgo * 60_000, { site_id: recent.id, status: 500 }));

		const current = (await (await adminGet(`overview?siteId=${recent.id}&from=${now - HOUR}&to=${now}`, admin)).json()) as {
			requests24h: number;
			previous: { requests24h: number; errors24h: number; cacheLookups: number } | null;
			trend: { bucketMs: number; points: Array<{ requests: number }> };
		};
		expect(current.requests24h).toBe(3);
		expect(current.previous).toMatchObject({ requests24h: 2, errors24h: 2, cacheLookups: 0 });
		expect(current.trend.points.reduce((sum, point) => sum + point.requests, 0)).toBe(3);
		expect(current.trend.points.length).toBeLessThanOrEqual(62);

		const old = (await (await adminGet(`overview?siteId=${siteId}&from=${START + HOUR}&to=${START + 2 * HOUR - 1}`, admin)).json()) as {
			requests24h: number;
			previous: unknown;
		};
		expect(old.requests24h).toBe(1);
		expect(old.previous).toBeNull();
	});

	test("shows a member only the origins of sites they can open", async () => {
		const other = (
			await createSite({ name: `Graph other ${crypto.randomUUID()}`, publicHost: `graphs-other-${crypto.randomUUID()}.test`, originUrl: "http://origin.test" })
		).site;
		const otherOrigin = (await repository.originsForSite(other.id))[0]!;
		await repository.addOriginLatencyResult(otherOrigin.id, other.id, START, { timedOut: true, latencyMs: null });
		const member = await createAdminUser(
			{ username: `graphs-${crypto.randomUUID()}`, password: "password123", role: "member", sitePermissions: [{ siteId, level: "viewer" }] },
			"test-suite",
		);
		const health = (await (await adminGet(`metrics?section=health&from=${START}&to=${START + 4 * HOUR - 1}`, member)).json()) as { availability: ChartSlot };
		expect(health.availability.datasets.map((dataset) => dataset.key)).toEqual([originId]);
		expect((await adminGet(`metrics?section=health&siteId=${other.id}&from=${START}&to=${START + HOUR}`, member)).status).toBe(403);
	});
});

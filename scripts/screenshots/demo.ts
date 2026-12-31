import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import type { DemoSite } from "./seed/sites.ts";
import type { DemoStream } from "./seed/streams.ts";

export const DEMO_USERNAME = "admin";
export const DEMO_PASSWORD = "burrowgate-demo-password";
const RANDOM_SEED = 20_261_231;
const RANGE_STEP_MS = 900_000;

export interface DemoOptions {
	port: number;
	log: (message: string) => void;
}

export interface Demo {
	baseUrl: string;
	range: { from: number; to: number };
	port: number;
	cookie: string;
	sites: DemoSite[];
	streams: DemoStream[];
	siteUrl(key: string, path?: string): string;
	stop(): void;
}

function configureEnvironment(port: number, dataDirectory: string): void {
	const root = resolve(import.meta.dir, "../..");
	for (const key of Object.keys(process.env)) if (key.startsWith("BG_") || key === "DATABASE_URL") delete process.env[key];
	Object.assign(process.env, {
		DATABASE_URL: ":memory:",
		BG_MASTER_KEY: "demo-master-key-used-only-for-website-screenshots",
		BG_DATA_DIR: dataDirectory,
		BG_HOST: "127.0.0.1",
		BG_HTTP_PORT: String(port),
		BG_HTTPS_PORT: String(port + 1),
		BG_HA_PORT: String(port + 2),
		BG_HA_NODE_NAME: "edge-fra1",
		BG_EVENT_RETENTION_DAYS: "30",
		BG_UPDATE_CHECK_ENABLED: "false",
		BG_FIREWALL_SYNC_ENABLED: "false",
		BG_FILE_LOGGING_ENABLED: "false",
		BG_SEED_DEFAULT_SITE: "false",
	});
	const country = join(root, "data", "geoip", "GeoLite2-Country.mmdb");
	const asn = join(root, "data", "geoip", "GeoLite2-ASN.mmdb");
	if (existsSync(country)) process.env.BG_GEOIP_DATABASE_PATH = country;
	if (existsSync(asn)) process.env.BG_GEOIP_ASN_DATABASE_PATH = asn;
}

export async function startDemo(options: DemoOptions): Promise<Demo> {
	const dataDirectory = mkdtempSync(join(tmpdir(), "burrowgate-demo-"));
	configureEnvironment(options.port, dataDirectory);
	process.chdir(resolve(import.meta.dir, "../.."));

	const { Levels } = await import("@rabbit-company/web-middleware/logger");
	const { Logger } = await import("../../src/logger.ts");
	Logger.setLevel(Levels.ERROR);
	await import("../../src/index.ts");

	const { listAdminUsers, createAdminUser, resetAdminUserPassword } = await import("../../src/services/admin-user-service.ts");
	const { createAdminSession } = await import("../../src/services/session-service.ts");
	const { updateCheckManager } = await import("../../src/services/update-check-service.ts");
	const { createRandom } = await import("./seed/random.ts");
	const { createClientPool } = await import("./seed/clients.ts");
	const { seedSites } = await import("./seed/sites.ts");
	const { seedTraffic } = await import("./seed/traffic.ts");
	const { seedBandwidth, seedChallenges, seedOriginHealth, seedSessions } = await import("./seed/activity.ts");
	const { backdateRules, seedAccessLists, seedCertificates, seedNetworkRules, seedRoutePolicies } = await import("./seed/policies.ts");
	const { seedRuntimeCache } = await import("./seed/cache.ts");
	const { seedStreamActivity, seedStreams } = await import("./seed/streams.ts");
	const { seedHostMetrics } = await import("./seed/host.ts");
	const { simulateLiveState } = await import("./seed/live.ts");
	const { seedOperations } = await import("./seed/operations.ts");
	const { config } = await import("../../src/config.ts");

	const baseUrl = `http://127.0.0.1:${options.port}`;
	const existing = (await listAdminUsers()).find((entry) => entry.username === DEMO_USERNAME);
	const user = existing ?? (await createAdminUser({ username: DEMO_USERNAME, password: DEMO_PASSWORD, role: "administrator" }, "screenshots"));
	if (existing) await resetAdminUserPassword(existing.id, DEMO_PASSWORD);
	const session = await createAdminSession(new Request(`${baseUrl}/`), user.username, user.id);
	const current = updateCheckManager.get();
	Object.assign(current, { checkedAt: Date.now(), latestVersion: current.currentVersion, releaseName: `v${current.currentVersion}`, releaseNotes: "" });

	const random = createRandom(RANDOM_SEED);
	const now = Date.now();
	const pool = createClientPool(random);
	const sites = await seedSites();
	options.log(`Created ${sites.length} sites`);
	const started = performance.now();
	const timed = async <T>(label: string, work: () => Promise<T>, describe: (result: T) => string): Promise<T> => {
		const result = await work();
		options.log(`${label}: ${describe(result)}`);
		return result;
	};
	const cookie = session.cookie.split(";")[0]!;
	await timed(
		"Requests",
		() => seedTraffic(random, sites, pool, now),
		(result) => `${result.events} in nine days, ${result.lastDay} in the last day`,
	);
	await timed("Challenges", () => seedChallenges(random, sites, pool, now), String);
	const members = await seedAccessLists(sites);
	await timed("Sessions", () => seedSessions(random, sites, pool, now, members), String);
	await timed("Bandwidth rows", () => seedBandwidth(random, sites, pool, now), String);
	await timed("Origin health checks", () => seedOriginHealth(random, sites, now), String);
	await timed("Network rules", () => seedNetworkRules(random, sites, pool, now), String);
	await timed("Route policies", () => seedRoutePolicies(sites), String);
	await timed("Certificates", () => seedCertificates(random, sites, now), String);
	const streams = await seedStreams(baseUrl, cookie, options.log);
	await timed("Stream events", () => seedStreamActivity(random, streams, pool, now), String);
	await backdateRules(random, now);
	await timed("Cached assets", () => seedRuntimeCache(random, sites), String);
	await timed("Host samples", () => seedHostMetrics(random, config.connectivityMonitor.targets, now), String);
	await timed("Alerts", () => seedOperations(random, sites, streams, now), String);
	await timed("Live stream connections", async () => simulateLiveState(random, streams, pool, config.connectivityMonitor.targets, now), String);
	options.log(`Demo data ready in ${((performance.now() - started) / 1000).toFixed(1)} s`);

	const rangeEnd = Math.floor((now - 60_000) / RANGE_STEP_MS) * RANGE_STEP_MS;
	return {
		baseUrl,
		range: { from: rangeEnd - 86_400_000, to: rangeEnd - 1 },
		port: options.port,
		cookie,
		sites,
		streams,
		siteUrl: (key, path = "/") => `http://${sites.find((site) => site.key === key)!.host}:${options.port}${path}`,
		stop: () => rmSync(dataDirectory, { recursive: true, force: true }),
	};
}

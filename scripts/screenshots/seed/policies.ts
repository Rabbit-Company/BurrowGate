import { db } from "../../../src/db/client.ts";
import { repository } from "../../../src/db/repository.ts";
import { createAccessUser, updateAccessSettings } from "../../../src/services/access-list-service.ts";
import { saveCertificate, updateTlsSettings } from "../../../src/services/certificate-service.ts";
import { addAsnRule, addCountryRule, addIpRule } from "../../../src/services/ip-rule-service.ts";
import { generateOriginCertificate } from "../../../src/services/origin-mtls-service.ts";
import { createRoutePolicy } from "../../../src/services/route-policy-service.ts";
import type { ClientPool } from "./clients.ts";
import type { Random } from "./random.ts";
import type { DemoSite } from "./sites.ts";

const HOUR = 3_600_000;
const DAY = 86_400_000;
const ISSUER = "C=US, O=Let's Encrypt, CN=E7";
const RULE_TABLES = ["ip_rules", "country_rules", "asn_rules", "stream_ip_rules", "stream_country_rules", "stream_asn_rules"] as const;
const BAN_REASONS = [
	"Managed protection match BG-CORE-2001",
	"Managed protection match BG-CORE-1002",
	"Repeated challenge failures",
	"Credential stuffing against /login",
	"Bandwidth limit exceeded",
	"Aggressive crawling of /products",
	"Scanner probing for exposed secrets",
];

export async function seedNetworkRules(random: Random, sites: DemoSite[], pool: ClientPool, now: number): Promise<number> {
	let count = 0;
	const offenders = [...pool.attackers].sort((first, second) => second.weight - first.weight);
	for (const site of sites) {
		const share = site.key === "shop" ? 16 : site.key === "app" ? 11 : site.key === "api" ? 9 : 3;
		for (let index = 0; index < share; index++) {
			const offender = offenders[(index * 7 + site.share) % offenders.length]!;
			const permanent = random.chance(0.2);
			await addIpRule(site.record.id, offender.ip, "block", random.pick(BAN_REASONS), permanent ? null : now + random.integer(2, 46) * HOUR);
			count++;
		}
		await addIpRule(site.record.id, "198.51.100.0/27", "allow", "Office network", null);
		await addIpRule(site.record.id, "2001:db8:a11::/48", "allow", "Monitoring probes", null);
		count += 2;
	}
	const shop = sites.find((site) => site.key === "shop")!;
	const app = sites.find((site) => site.key === "app")!;
	const api = sites.find((site) => site.key === "api")!;
	const grafana = sites.find((site) => site.key === "grafana")!;
	await addIpRule(shop.record.id, "203.0.113.128/26", "challenge", "Shared proxy range with mixed traffic", null);
	await addIpRule(api.record.id, "192.0.2.64/28", "pass", "Payment provider webhooks", null);
	await addCountryRule(shop.record.id, "KP", "block", "No customers and constant probing", null);
	await addCountryRule(shop.record.id, "RU", "challenge", "Elevated bot traffic", null);
	await addCountryRule(shop.record.id, "CN", "challenge", "Elevated bot traffic", null);
	await addCountryRule(app.record.id, "IR", "block", "Sanctions compliance", null);
	await addCountryRule(app.record.id, "VN", "challenge", "Credential stuffing wave", now + 6 * DAY);
	await addCountryRule(grafana.record.id, "SI", "allow", "Team location", null);
	await addCountryRule(grafana.record.id, "DE", "allow", "Team location", null);
	await addAsnRule(shop.record.id, 14061, "challenge", "Datacenter traffic is rarely a shopper", null);
	await addAsnRule(shop.record.id, 45090, "block", "Scraper fleet", null);
	await addAsnRule(app.record.id, 16276, "challenge", "Datacenter traffic", null);
	await addAsnRule(api.record.id, 16509, "pass", "Partner integrations", null);
	return count + 14;
}

export async function seedRoutePolicies(sites: DemoSite[]): Promise<number> {
	const policies: Record<string, readonly Record<string, unknown>[]> = {
		shop: [
			{ name: "Static assets", pathPattern: "/assets/*", accessMode: "bypass", priority: 10 },
			{ name: "Product images", pathPattern: "/images/*", accessMode: "bypass", priority: 20 },
			{
				name: "Checkout",
				pathPattern: "/checkout/*",
				accessMode: "challenge",
				rateLimitEnabled: true,
				rateLimitAlgorithm: "sliding-window",
				rateLimitWindowMs: 60_000,
				rateLimitMax: 20,
				rateLimitKeyMode: "session-or-ip",
				priority: 30,
			},
			{
				name: "Cart API",
				pathPattern: "/api/cart",
				methods: ["POST", "PUT", "DELETE"],
				accessMode: "inherit",
				rateLimitEnabled: true,
				rateLimitAlgorithm: "token-bucket",
				rateLimitMax: 60,
				rateLimitRefillRate: 1,
				rateLimitRefillIntervalMs: 1_000,
				priority: 40,
			},
			{ name: "Admin area", pathPattern: "/admin/*", accessMode: "block", priority: 50 },
		],
		app: [
			{ name: "Static assets", pathPattern: "/assets/*", accessMode: "bypass", priority: 10 },
			{
				name: "Sign in",
				pathPattern: "/login",
				methods: ["POST"],
				accessMode: "challenge",
				rateLimitEnabled: true,
				rateLimitAlgorithm: "fixed-window",
				rateLimitWindowMs: 300_000,
				rateLimitMax: 10,
				priority: 20,
			},
			{
				name: "Portal API",
				pathPattern: "/api/*",
				accessMode: "inherit",
				rateLimitEnabled: true,
				rateLimitAlgorithm: "sliding-window",
				rateLimitWindowMs: 60_000,
				rateLimitMax: 240,
				rateLimitKeyMode: "session-or-ip",
				priority: 30,
			},
		],
		api: [
			{ name: "Health check", pathPattern: "/health", accessMode: "bypass", priority: 10 },
			{
				name: "Token endpoint",
				pathPattern: "/v1/auth/token",
				methods: ["POST"],
				accessMode: "inherit",
				rateLimitEnabled: true,
				rateLimitAlgorithm: "fixed-window",
				rateLimitWindowMs: 60_000,
				rateLimitMax: 30,
				priority: 20,
			},
			{
				name: "Order writes",
				pathPattern: "/v1/orders",
				methods: ["POST"],
				accessMode: "inherit",
				rateLimitEnabled: true,
				rateLimitAlgorithm: "token-bucket",
				rateLimitMax: 120,
				rateLimitRefillRate: 2,
				rateLimitRefillIntervalMs: 1_000,
				rateLimitKeyMode: "header-or-ip",
				rateLimitKeyHeader: "x-api-key",
				priority: 30,
			},
			{ name: "Webhooks", pathPattern: "/v1/webhooks/*", methods: ["POST"], accessMode: "bypass", priority: 40 },
		],
	};
	let count = 0;
	for (const site of sites) {
		for (const policy of policies[site.key] ?? []) {
			await createRoutePolicy(site.record.id, { enabled: true, ...policy });
			count++;
		}
	}
	return count;
}

export async function seedAccessLists(sites: DemoSite[]): Promise<Map<string, string[]>> {
	const members = new Map<string, string[]>();
	for (const site of sites) {
		if (!site.members) continue;
		const ids: string[] = [];
		for (const username of site.members) {
			const user = await createAccessUser(site.record.id, { username, password: `Demo-${username}-9f2c7a41`, enabled: username !== "tom.becker" });
			ids.push(user.id);
		}
		await updateAccessSettings(site.record.id, { enabled: true, sendUsernameToUpstream: true });
		members.set(site.key, ids);
	}
	return members;
}

export async function seedCertificates(random: Random, sites: DemoSite[], now: number): Promise<number> {
	let count = 0;
	for (const site of sites) {
		const [origin] = await repository.originsForSite(site.record.id);
		if (!origin) continue;
		const pair = await generateOriginCertificate(site.record, origin, 90);
		const saved = await saveCertificate({
			site: site.record,
			source: "letsencrypt",
			certificatePem: pair.certificatePem,
			privateKeyPem: pair.privateKeyPem,
			lastAttemptAt: now,
		});
		const issuedAt = now - random.integer(8, 52) * DAY;
		await repository.saveCertificate({
			...saved,
			issuer: ISSUER,
			valid_from: issuedAt,
			expires_at: issuedAt + 90 * DAY,
			next_renewal_at: issuedAt + 60 * DAY,
			last_attempt_at: issuedAt,
			created_at: issuedAt,
			updated_at: issuedAt,
		});
		await updateTlsSettings(site.record, { mode: "letsencrypt", forceHttps: !site.challenge, acmeEmail: "ops@example.com" });
		const details = { hostname: site.host, directoryUrl: "https://acme-v02.api.letsencrypt.org/directory", challengeType: "http-01" };
		const history: Array<[number, string, unknown]> = [
			[issuedAt - 14_000, "Starting certificate issuance", details],
			[issuedAt - 9_000, "Published HTTP-01 challenge", { hostname: site.host, token: random.id("tok") }],
			[issuedAt, "Certificate issued successfully", { expiresAt: issuedAt + 90 * DAY, issuer: ISSUER }],
		];
		for (const [createdAt, message, eventDetails] of history) {
			await repository.insertCertificateEvent({
				id: random.id("cert_evt"),
				site_id: site.record.id,
				certificate_id: saved.id,
				level: "info",
				message,
				details_json: JSON.stringify(eventDetails),
				created_at: createdAt,
			});
		}
		count++;
	}
	return count;
}

export async function backdateRules(random: Random, now: number): Promise<void> {
	for (const table of RULE_TABLES) {
		const rows = (await db.unsafe(`SELECT id, action, expires_at FROM ${table}`)) as Array<{ id: string; action: string; expires_at: number | null }>;
		for (const row of rows) {
			const recent = row.action === "block" && (row.expires_at !== null || random.chance(0.4));
			const age = recent ? (random.chance(0.4) ? random.between(9, 10) : random.between(0.3, 23)) * HOUR : random.between(3, 70) * DAY;
			await db.unsafe(`UPDATE ${table} SET created_at = ? WHERE id = ?`, [Math.round(now - age), row.id]);
		}
	}
}

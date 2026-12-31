import { repository } from "../../../src/db/repository.ts";
import type { RequestEventRecord } from "../../../src/types.ts";
import type { Client, ClientPool } from "./clients.ts";
import type { Random } from "./random.ts";
import type { DemoSite, PathChoice } from "./sites.ts";
import { PROTECTION_RULES, REFERRERS } from "./world.ts";

const HOUR = 3_600_000;
const DAYS = 9;
const BASE_REQUESTS_PER_HOUR = 2_050;
const OLDER_DAY_DENSITY = 0.3;
const SCANNER_PATHS = [
	"/.env",
	"/wp-login.php",
	"/xmlrpc.php",
	"/admin/login",
	"/.git/HEAD",
	"/server-status",
	"/actuator/env",
	"/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
];

export interface TrafficSummary {
	events: number;
	lastDay: number;
}

interface Moment {
	hoursAgo: number;
	attack: boolean;
	incident: boolean;
	recent: boolean;
}

function hourlyVolume(random: Random, start: number, hoursAgo: number): number {
	const date = new Date(start);
	const hour = date.getHours() + date.getMinutes() / 60;
	const weekend = date.getDay() === 0 || date.getDay() === 6;
	const daily = 0.42 + 0.58 * Math.max(0, Math.sin(((hour - 6.5) / 24) * Math.PI * 2)) + 0.22 * Math.max(0, Math.sin(((hour - 15) / 24) * Math.PI * 2));
	const growth = hoursAgo < 24 ? 1.16 : hoursAgo < 48 ? 0.98 : 0.9;
	const campaign = hoursAgo >= 3 && hoursAgo < 5 ? 1.55 : 1;
	const attack = hoursAgo >= 9 && hoursAgo < 10 ? 1.9 : 1;
	const density = hoursAgo < 48 ? 1 : OLDER_DAY_DENSITY;
	return Math.round(BASE_REQUESTS_PER_HOUR * daily * (weekend ? 0.72 : 1) * growth * campaign * attack * density * random.between(0.9, 1.1));
}

function latency(random: Random, median: number): number {
	const spread = Math.exp(random.between(-1, 1) * 0.9 + (random.chance(0.04) ? random.between(1, 2.4) : 0));
	return Math.max(1, Math.round(median * spread));
}

function chooseSite(random: Random, sites: DemoSite[], client: Client): DemoSite {
	if (client.kind === "integration")
		return random.chance(0.86) ? sites.find((site) => site.key === "api")! : random.pick(sites.filter((site) => site.key === "status" || site.key === "docs"));
	if (client.kind === "bot")
		return random.weighted(
			sites.filter((site) => site.key !== "grafana" && site.key !== "app").map((site) => [site, site.key === "docs" ? 40 : site.share] as const),
		);
	return random.weighted(sites.map((site) => [site, site.share] as const));
}

const STATIC_ASSET = /\.(?:css|js|mjs|webp|avif|png|jpg|svg|ico|woff2)$/u;

function choosePath(random: Random, site: DemoSite): PathChoice {
	return random.weighted(site.paths.map((choice) => [choice, choice.weight] as const));
}

function baseEvent(random: Random, site: DemoSite, client: Client, createdAt: number): RequestEventRecord {
	return {
		id: random.id("evt"),
		site_id: site.record.id,
		session_id: null,
		ip: client.ip,
		method: "GET",
		path: "/",
		status: 200,
		decision: "proxied",
		latency_ms: 1,
		country_code: client.country,
		asn: client.network.asn,
		asn_org: client.network.org,
		origin_id: site.originId,
		cache_status: null,
		protection_status: null,
		protection_rule_id: null,
		protection_category: null,
		protection_severity: null,
		protection_ruleset_id: null,
		protection_ruleset_version: null,
		protection_matches_json: null,
		access_username: null,
		origin_username: null,
		referer: null,
		referer_host: null,
		bot_id: client.bot?.id ?? null,
		bot_name: client.bot?.name ?? null,
		bot_category: client.bot?.category ?? null,
		bot_verified: client.bot ? 1 : null,
		network_privacy_json: null,
		crowdsec_json: null,
		request_body: null,
		request_body_truncated: null,
		request_content_type: null,
		response_body: null,
		response_body_truncated: null,
		response_content_type: null,
		request_headers: null,
		request_headers_truncated: null,
		response_headers: null,
		response_headers_truncated: null,
		created_at: createdAt,
	};
}

function attackEvent(random: Random, site: DemoSite, client: Client, createdAt: number): RequestEventRecord {
	const event = baseEvent(random, site, client, createdAt);
	const kind = random.weighted([
		["managed", 36],
		["blocked", 26],
		["rate", 14],
		["challenge", 10],
		["privacy", 8],
		["crowdsec", 6],
	] as const);
	event.origin_id = null;
	event.latency_ms = random.integer(1, 6);
	if (kind === "managed") {
		const rule = random.weighted(PROTECTION_RULES.map((entry) => [entry, entry.weight] as const));
		event.path = random.pick(rule.paths);
		event.status = 403;
		event.decision = "managed-protection-blocked";
		event.protection_status = "blocked";
		event.protection_rule_id = rule.id;
		event.protection_category = rule.category;
		event.protection_severity = rule.severity;
		event.protection_ruleset_id = "burrowgate-core";
		event.protection_ruleset_version = "v1";
		event.protection_matches_json = JSON.stringify([
			{ ruleId: rule.id, category: rule.category, severity: rule.severity, action: "block", rulesetId: "burrowgate-core", rulesetVersion: "v1" },
		]);
		return event;
	}
	event.path = random.chance(0.6) ? random.pick(SCANNER_PATHS) : choosePath(random, site).path;
	if (kind === "blocked") {
		event.status = 403;
		event.decision = "blocked";
	} else if (kind === "rate") {
		event.status = 429;
		event.decision = "rate-limited";
		event.path = random.pick(["/login", "/api/session", "/v1/auth/token", "/checkout/payment"]);
		event.method = "POST";
	} else if (kind === "challenge") {
		event.status = 403;
		event.decision = "challenge-required";
	} else if (kind === "privacy") {
		event.status = 403;
		event.decision = "privacy-blocked";
		event.network_privacy_json = JSON.stringify({ categories: [random.pick(["vpn", "datacenter", "tor"])], action: "block" });
	} else {
		event.status = 403;
		event.decision = "crowdsec-blocked";
	}
	return event;
}

function regularEvent(random: Random, site: DemoSite, client: Client, createdAt: number, moment: Moment): RequestEventRecord {
	const event = baseEvent(random, site, client, createdAt);
	const choice = choosePath(random, site);
	event.path = choice.path;
	event.method = choice.method ?? "GET";
	const cached = site.cache && event.method === "GET" && STATIC_ASSET.test(choice.path);
	if (cached) {
		event.cache_status = random.weighted([
			["hit", moment.recent ? 74 : 61],
			["miss", moment.recent ? 18 : 29],
			["bypass", 8],
		] as const);
	}
	if (site.key === "grafana") {
		if (random.chance(0.05)) {
			event.decision = "access-login-required";
			event.status = 302;
			event.path = "/login";
			event.latency_ms = random.integer(1, 4);
			event.origin_id = null;
			return event;
		}
		event.decision = "proxied-authenticated";
		event.access_username = random.pick(site.members ?? ["admin"]);
	} else if (site.mode === "bypass") {
		event.decision = "proxied-unprotected";
	} else if (client.kind === "visitor" && random.chance(0.045)) {
		event.decision = "challenge-required";
		event.status = 403;
		event.latency_ms = random.integer(1, 5);
		event.origin_id = null;
		event.cache_status = null;
		return event;
	}
	if (client.kind === "bot" && site.key === "shop" && client.bot?.category.startsWith("ai") && random.chance(0.7)) {
		event.decision = "bot-blocked";
		event.status = 403;
		event.latency_ms = random.integer(1, 4);
		event.origin_id = null;
		event.cache_status = null;
		return event;
	}
	const failing = moment.incident && site.key === "api";
	event.status = failing
		? random.weighted([
				[200, 46],
				[502, 30],
				[504, 18],
				[500, 6],
			] as const)
		: random.weighted([
				[event.method === "POST" ? 201 : 200, 780],
				[304, cached ? 90 : 12],
				[204, 22],
				[301, 14],
				[302, 18],
				[404, 46],
				[401, 9],
				[403, 5],
				[500, 2.4],
				[502, 1.2],
				[503, 0.8],
			] as const);
	if (event.status >= 502) event.decision = "origin-error";
	const median = event.cache_status === "hit" ? 3 : site.key === "api" ? 34 : site.key === "grafana" ? 88 : site.key === "app" ? 62 : 48;
	event.latency_ms = latency(random, failing && event.status !== 200 ? 2_400 : failing ? median * 6 : median);
	if (client.kind === "visitor" && choice.landing && random.chance(0.42)) {
		const host = random.weighted(REFERRERS);
		event.referer = `https://${host}/`;
		event.referer_host = host;
	}
	if (event.cache_status && /\.(?:webp|avif)$/u.test(choice.path) && random.chance(0.16)) {
		const host = random.weighted(REFERRERS);
		event.referer = `https://${host}/`;
		event.referer_host = host;
	}
	event.protection_status = "clean";
	if (site.protection === "monitor" && random.chance(0.011)) monitoredMatch(random, event);
	return event;
}

function monitoredMatch(random: Random, event: RequestEventRecord): void {
	const rule = random.weighted(PROTECTION_RULES.map((entry) => [entry, entry.weight] as const));
	event.protection_status = "monitored";
	event.protection_rule_id = rule.id;
	event.protection_category = rule.category;
	event.protection_severity = rule.severity;
	event.protection_ruleset_id = "burrowgate-core";
	event.protection_ruleset_version = "v1";
	event.protection_matches_json = JSON.stringify([
		{ ruleId: rule.id, category: rule.category, severity: rule.severity, action: "monitor", rulesetId: "burrowgate-core", rulesetVersion: "v1" },
	]);
}

export async function seedTraffic(random: Random, sites: DemoSite[], pool: ClientPool, now: number): Promise<TrafficSummary> {
	let events = 0;
	let lastDay = 0;
	const end = now - 45_000;
	for (let hoursAgo = DAYS * 24 - 1; hoursAgo >= 0; hoursAgo--) {
		const start = end - (hoursAgo + 1) * HOUR;
		const moment: Moment = {
			hoursAgo,
			attack: hoursAgo >= 9 && hoursAgo < 10,
			incident: hoursAgo >= 14 && hoursAgo < 15,
			recent: hoursAgo < 24,
		};
		const count = hourlyVolume(random, start, hoursAgo);
		for (let index = 0; index < count; index++) {
			const createdAt = start + Math.floor(random.next() * HOUR);
			const roll = random.next();
			const attackShare = moment.attack ? 0.5 : 0.045;
			let event: RequestEventRecord;
			if (roll < attackShare) {
				const client = pool.pick(random, pool.attackers);
				event = attackEvent(random, random.weighted(sites.map((site) => [site, site.share] as const)), client, createdAt);
			} else {
				const kindRoll = random.next();
				const client =
					kindRoll < 0.1 ? pool.pick(random, pool.bots) : kindRoll < 0.31 ? pool.pick(random, pool.integrations) : pool.pick(random, pool.visitors);
				event = regularEvent(random, chooseSite(random, sites, client), client, createdAt, moment);
			}
			await repository.insertEvent(event);
			events++;
			if (hoursAgo < 24) lastDay++;
		}
	}
	return { events, lastDay };
}

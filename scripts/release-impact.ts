import { db } from "../src/db/client.ts";
import { repository } from "../src/db/repository.ts";
import { config } from "../src/config.ts";
import { loadBalancer } from "../src/services/load-balancer-service.ts";
import { inspectManagedRequest } from "../src/services/managed-protection-service.ts";
import { registerBundledRuleSets } from "../src/services/managed-ruleset-defaults.ts";
import { staticIndexFile } from "../src/services/origin-pool-service.ts";
import { parseRouteMethods, resolveRoutePolicy } from "../src/services/route-policy-service.ts";
import type { RoutePolicyRecord, SiteRecord } from "../src/types.ts";
import { parseCidr } from "../src/utils/ip.ts";

function option(name: string, fallback: number): number {
	const index = process.argv.indexOf(`--${name}`);
	const value = index >= 0 ? Number(process.argv[index + 1]) : fallback;
	return Number.isFinite(value) && value > 0 ? value : fallback;
}

if (process.argv.includes("--help")) {
	console.log(
		[
			"Shows what this checkout of BurrowGate would treat differently from BurrowGate 1.56.0 and earlier.",
			"Stored rules are checked against the current parsers, and recorded requests are replayed through",
			"the route matcher of 1.56.0 and the current one.",
			"It only reads. Point DATABASE_URL at a copy of the production database, or at a read-only account.",
			"",
			"  DATABASE_URL=sqlite:///path/to/copy.db bun scripts/release-impact.ts [--days 7] [--limit 250000] [--examples 5]",
		].join("\n"),
	);
	process.exit(0);
}

const DAYS = option("days", 7);
const LIMIT = option("limit", 250_000);
const EXAMPLES = option("examples", 5);
const MAX_REPLAY_PATH = 2_000;
const ACCESS_RANK: Record<string, number> = { bypass: 0, challenge: 1, block: 2 };

const previousMatchers = new Map<string, RegExp>();

function escapeRegex(value: string): string {
	return value.replace(/[.+^${}()|[\]\\]/gu, "\\$&");
}

function previousPatternMatches(pattern: string, pathname: string): boolean {
	let matcher = previousMatchers.get(pattern);
	if (!matcher) {
		const doubleStar = "\u0000";
		const singleStar = "\u0001";
		let source: string;
		if (pattern.endsWith("/**")) {
			source = `${escapeRegex(pattern.slice(0, -3)).replaceAll("*", singleStar).replaceAll(singleStar, "[^/]*")}(?:/.*)?`;
		} else {
			source = escapeRegex(pattern).replaceAll("**", doubleStar).replaceAll("*", singleStar).replaceAll(doubleStar, ".*").replaceAll(singleStar, "[^/]*");
		}
		matcher = new RegExp(`^${source}$`, "u");
		previousMatchers.set(pattern, matcher);
	}
	return matcher.test(pathname);
}

function storedMethods(policy: RoutePolicyRecord): string[] {
	try {
		return parseRouteMethods(JSON.parse(policy.methods_json));
	} catch {
		return [];
	}
}

function specificity(policy: RoutePolicyRecord): number {
	const literal = policy.path_pattern.replaceAll("**", "").replaceAll("*", "").length;
	return literal * 100 + (storedMethods(policy).length ? 10 : 0) - (policy.path_pattern.includes("**") ? 2 : 0);
}

function previousPolicy(policies: RoutePolicyRecord[], method: string, pathname: string): RoutePolicyRecord | null {
	const matches = policies.filter((policy) => {
		if (policy.enabled !== 1) return false;
		const methods = storedMethods(policy);
		if (methods.length > 0 && !methods.includes(method.toUpperCase())) return false;
		return previousPatternMatches(policy.path_pattern, pathname);
	});
	matches.sort(
		(left, right) =>
			Number(right.priority) - Number(left.priority) || specificity(right) - specificity(left) || Number(left.created_at) - Number(right.created_at),
	);
	return matches[0] ?? null;
}

function accessOf(site: SiteRecord, policy: RoutePolicyRecord | null): string {
	const mode = policy?.access_mode ?? "inherit";
	return mode === "inherit" ? String(site.default_access_mode) : mode;
}

function heading(title: string): void {
	console.log(`\n${title}\n${"-".repeat(title.length)}`);
}

function show(value: string): string {
	return JSON.stringify(value.length > 160 ? `${value.slice(0, 160)}...` : value);
}

interface Finding {
	events: number;
	requests: number;
	examples: string[];
}

function record(group: Map<string, Finding>, key: string, events: number, example: string): void {
	const finding = group.get(key) ?? { events: 0, requests: 0, examples: [] };
	finding.events += events;
	finding.requests += 1;
	if (finding.examples.length < EXAMPLES) finding.examples.push(example);
	group.set(key, finding);
}

function report(group: Map<string, Finding>, empty: string): void {
	if (group.size === 0) {
		console.log(`  ${empty}`);
		return;
	}
	for (const [key, finding] of [...group].sort((left, right) => right[1].events - left[1].events)) {
		console.log(`  ${key}: ${finding.events} recorded requests, ${finding.requests} distinct`);
		for (const example of finding.examples) console.log(`      ${example}`);
	}
}

console.log(`BurrowGate release impact, database: ${config.databaseUrl.split(":")[0]}`);
console.log("Nothing is written. Results describe this checkout compared with BurrowGate 1.56.0 and earlier.");

await loadBalancer.initialize();
const sites = await repository.allSites();
const siteById = new Map(sites.map((site) => [site.id, site]));
const policiesBySite = new Map<string, RoutePolicyRecord[]>();
for (const site of sites) policiesBySite.set(site.id, await repository.routePolicies(site.id));
const siteName = (id: string) => siteById.get(id)?.public_host ?? id;

heading("Stored IP rules this version does not accept");
let rejectedRules = 0;
for (const [table, owner, load] of [
	["ip_rules", "site_id", () => db`SELECT site_id AS owner, network_cidr FROM ip_rules`],
	["route_ip_rules", "route_policy_id", () => db`SELECT route_policy_id AS owner, network_cidr FROM route_ip_rules`],
	["stream_ip_rules", "stream_id", () => db`SELECT stream_id AS owner, network_cidr FROM stream_ip_rules`],
	["firewall_sync_whitelist_cidrs", "id", () => db`SELECT id AS owner, network_cidr FROM firewall_sync_whitelist_cidrs`],
] as const) {
	try {
		const rows = (await load()) as Array<{ owner: string; network_cidr: string }>;
		for (const row of rows) {
			if (parseCidr(String(row.network_cidr))) continue;
			rejectedRules += 1;
			console.log(`  ${table} (${owner} ${row.owner}): ${show(String(row.network_cidr))} will no longer match anything`);
		}
	} catch (error) {
		console.log(`  could not read ${table}: ${error instanceof Error ? error.message : String(error)}`);
	}
}
if (rejectedRules === 0) console.log("  none");

heading("Static origins whose index file is not a bare file name");
let badIndexFiles = 0;
try {
	const rows = (await db`SELECT site_id, static_index_file FROM site_origins WHERE static_index_file IS NOT NULL`) as Array<{
		site_id: string;
		static_index_file: string;
	}>;
	for (const row of rows) {
		let accepted: string | null = null;
		try {
			accepted = staticIndexFile(row.static_index_file, null);
		} catch {}
		if (accepted === row.static_index_file) continue;
		badIndexFiles += 1;
		console.log(`  ${siteName(row.site_id)}: ${show(String(row.static_index_file))} will not be served and cannot be migrated`);
	}
} catch (error) {
	console.log(`  could not read site_origins: ${error instanceof Error ? error.message : String(error)}`);
}
if (badIndexFiles === 0) console.log("  none");

heading("Route patterns that are read differently");
let notedPatterns = 0;
for (const site of sites) {
	for (const policy of policiesBySite.get(site.id) ?? []) {
		const pattern = policy.path_pattern;
		const notes: string[] = [];
		const body = pattern.endsWith("/**") ? pattern.slice(0, -3) : pattern;
		if (pattern.endsWith("/**") && body.includes("**")) notes.push("the inner ** now matches across path segments, so the pattern covers more paths");
		if (/%[0-9a-f]{2}/iu.test(pattern)) notes.push("percent-escapes in the pattern are now decoded before matching");
		if (/(^|[^*])\*([^*]|$)/u.test(body)) notes.push("a single * stops at an encoded slash, so a value with %2F under it is refused with 400");
		if (notes.length === 0) continue;
		notedPatterns += 1;
		console.log(`  ${site.public_host} ${show(pattern)} (${policy.name}, ${policy.enabled === 1 ? policy.access_mode : "disabled"})`);
		for (const note of notes) console.log(`      ${note}`);
	}
}
if (notedPatterns === 0) console.log("  none");

const since = Date.now() - DAYS * 86_400_000;
const rows =
	(await db`SELECT site_id, method, path, status, protection_status FROM request_events WHERE created_at >= ${since} ORDER BY created_at DESC LIMIT ${LIMIT}`) as Array<{
		site_id: string;
		method: string;
		path: string;
		status: number;
		protection_status: string | null;
	}>;

interface Replayed {
	siteId: string;
	method: string;
	path: string;
	events: number;
	clean: number;
	statuses: Map<number, number>;
}

const requests = new Map<string, Replayed>();
for (const row of rows) {
	const key = `${row.site_id}\n${row.method}\n${row.path}`;
	const entry = requests.get(key) ?? { siteId: row.site_id, method: String(row.method), path: String(row.path), events: 0, clean: 0, statuses: new Map() };
	entry.events += 1;
	if (row.protection_status === "clean") entry.clean += 1;
	entry.statuses.set(Number(row.status), (entry.statuses.get(Number(row.status)) ?? 0) + 1);
	requests.set(key, entry);
}

const refused = new Map<string, Finding>();
const stricter = new Map<string, Finding>();
const looser = new Map<string, Finding>();
const moved = new Map<string, Finding>();
const flagged = new Map<string, Finding>();
let replayed = 0;
let skipped = 0;
let unknownSite = 0;
const customRuleSets = new Set<string>();
registerBundledRuleSets();

for (const entry of requests.values()) {
	const site = siteById.get(entry.siteId);
	if (!site) {
		unknownSite += entry.events;
		continue;
	}
	const question = entry.path.indexOf("?");
	const pathname = question < 0 ? entry.path : entry.path.slice(0, question);
	if (!pathname.startsWith("/") || entry.path.length > MAX_REPLAY_PATH) {
		skipped += entry.events;
		continue;
	}
	replayed += entry.events;
	const before = previousPolicy(policiesBySite.get(site.id) ?? [], entry.method, pathname);
	const after = await resolveRoutePolicy(site, entry.method, pathname);
	const answered = [...entry.statuses]
		.sort((left, right) => right[1] - left[1])
		.slice(0, 3)
		.map(([status, count]) => `${status} x${count}`)
		.join(", ");
	const example = `${entry.method} ${show(entry.path)} (was answered ${answered})`;
	const beforeAccess = accessOf(site, before);
	const change = `${before?.name ?? "site default"} (${beforeAccess}) to ${after.policy?.name ?? "site default"} (${after.accessMode})`;

	if (after.ambiguousPath && beforeAccess !== "block") {
		record(refused, site.public_host, entry.events, example);
	} else if (!after.ambiguousPath && before?.id !== after.policy?.id) {
		const direction = (ACCESS_RANK[after.accessMode] ?? 0) - (ACCESS_RANK[beforeAccess] ?? 0);
		record(direction > 0 ? stricter : direction < 0 ? looser : moved, `${site.public_host}: ${change}`, entry.events, example);
	}

	if (entry.clean > 0 && after.http.protection.mode !== "disabled") {
		const ruleSetId = after.http.protection.rulesetId;
		if (ruleSetId !== "default" && ruleSetId !== "burrowgate-core") customRuleSets.add(`${site.public_host}: ${ruleSetId}`);
		try {
			const result = await inspectManagedRequest(new Request(`https://replay.invalid${entry.path}`), after.http.protection);
			if (result.primaryMatch) {
				const outcome = result.status === "blocked" ? "would be blocked" : "would be logged, not blocked";
				record(flagged, `${site.public_host}: rule ${result.primaryMatch.ruleId} (${result.primaryMatch.title}), ${outcome}`, entry.clean, example);
			}
		} catch {}
	}
}

heading(`Recorded traffic replayed: last ${DAYS} days, ${rows.length} requests, ${requests.size} distinct`);
console.log(
	`  replayed ${replayed}, skipped ${skipped} with a path over ${MAX_REPLAY_PATH} characters or no leading slash, ${unknownSite} for sites that no longer exist`,
);
if (rows.length >= LIMIT) console.log(`  the row limit of ${LIMIT} was reached, raise it with --limit to cover the whole period`);

heading("Requests that would now be refused with 400 ambiguous_path");
report(refused, "none");

heading("Requests that would now fall under a stricter access mode");
report(stricter, "none");

heading("Requests that would now fall under a more permissive access mode");
report(looser, "none");

heading("Requests that would now select a different policy with the same access mode");
report(moved, "none");

heading("Requests recorded as clean that managed protection would now flag");
report(flagged, "none");
console.log("  Only the path and query are replayed. Header rules cannot be checked because headers are not stored with every request.");
for (const item of customRuleSets) console.log(`  ${item} is not a bundled rule set, so the bundled default was used for this replay.`);

process.exit(0);

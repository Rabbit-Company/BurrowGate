import { challengeRegistry } from "../challenges/index.ts";
import { config } from "../config.ts";
import { repository, type SiteTemplateChange, type SiteTemplateTable } from "../db/repository.ts";
import type { ChallengePolicyStep, IpRuleAction, RoutePolicyRecord, SiteRecord } from "../types.ts";
import { APP_VERSION } from "../ui/layout.ts";
import { randomId } from "../utils/crypto.ts";
import { parseCidr } from "../utils/ip.ts";
import { DEFAULT_CHALLENGE_HTML_TEMPLATE } from "./challenge-page-service.ts";
import { DEFAULT_ERROR_HTML_TEMPLATE } from "./error-response-service.ts";
import type { HeaderMutationPolicy } from "./http-policy-service.ts";
import { invalidateNetworkPolicy } from "./ip-rule-service.ts";
import { managedRuleSetCatalog } from "./managed-protection-service.ts";
import { invalidateRouteRateLimiter } from "./rate-limit-service.ts";
import { invalidateRouteNetworkPolicy } from "./route-ip-rule-service.ts";
import {
	invalidateRoutePolicyCache,
	normalizePathPattern,
	parseRouteMethods,
	routePolicyRecordFromInput,
	routePolicyView,
	type RoutePolicyInput,
} from "./route-policy-service.ts";
import { isEncryptedSecret } from "./secret-encryption-service.ts";
import { assertSiteSettingsInput, createSite, parseChallengePolicy, siteView, updateSite, type SiteInput } from "./site-service.ts";
import { staticAssetCache } from "./static-cache-service.ts";
import { compareVersions } from "./update-check-service.ts";

export const SITE_TEMPLATE_FORMAT = "burrowgate-site-template";
export const SITE_TEMPLATE_VERSION = 1;
export const SITE_TEMPLATE_MAX_BYTES = 4 * 1_048_576;

const MAX_ROUTES = 500;
const MAX_RULES = 5_000;
const MAX_REASON_LENGTH = 500;
const MAX_DESCRIPTION_LENGTH = 2_000;
const RULE_ACTIONS: readonly string[] = ["allow", "pass", "block", "challenge"];
const CREDENTIAL_HEADER = /auth|token|secret|passw|key|credential|signature|session|cookie/iu;
const HEALTH_CHECK_KEYS = ["enabled", "path", "intervalSeconds", "timeoutMs", "failureThreshold", "recoveryThreshold", "failureMode"] as const;
const SITE_PLAIN_KEYS = [
	"sessionTtlSeconds",
	"defaultAccessMode",
	"challengeAutoBan",
	"defaultIpAction",
	"defaultCountryAction",
	"botPolicy",
	"networkPrivacyPolicy",
	"crowdSecPolicy",
] as const;
const ROUTE_PLAIN_KEYS = [
	"name",
	"pathPattern",
	"methods",
	"accessMode",
	"websocket",
	"defaultIpAction",
	"defaultCountryAction",
	"botPolicy",
	"networkPrivacyPolicy",
	"crowdSecPolicy",
	"priority",
	"enabled",
] as const;
const RATE_LIMIT_KEYS = {
	enabled: "rateLimitEnabled",
	algorithm: "rateLimitAlgorithm",
	windowMs: "rateLimitWindowMs",
	max: "rateLimitMax",
	refillRate: "rateLimitRefillRate",
	refillIntervalMs: "rateLimitRefillIntervalMs",
	precisionMs: "rateLimitPrecisionMs",
	keyMode: "rateLimitKeyMode",
	keyHeader: "rateLimitKeyHeader",
	scope: "rateLimitScope",
} as const;

type Json = Record<string, unknown>;
type RuleKind = "ip" | "country" | "asn";

export interface SiteTemplateRule {
	action: IpRuleAction;
	reason: string;
}

export interface SiteTemplateRules {
	ip?: Array<SiteTemplateRule & { cidr: string }>;
	country?: Array<SiteTemplateRule & { country: string }>;
	asn?: Array<SiteTemplateRule & { asn: number }>;
}

export interface SiteTemplate {
	format: typeof SITE_TEMPLATE_FORMAT;
	version: number;
	burrowgateVersion: string;
	name: string;
	description: string;
	site: Json;
	routes: Array<Json & { rules: SiteTemplateRules }>;
	rules: SiteTemplateRules;
}

export interface SiteTemplateExport {
	template: SiteTemplate;
	omitted: string[];
}

export type SiteTemplateKeys = Record<string, Record<string, string>>;

export interface SiteTemplateSetupItem {
	provider: string;
	keys: string[];
	usedBy: string[];
	existing: boolean;
}

export interface SiteTemplateResult {
	routesAdded: number;
	routesUpdated: number;
	routesRemoved: number;
	rulesAdded: number;
	rulesRemoved: number;
}

export interface SiteTemplateReview {
	name: string;
	description: string;
	burrowgateVersion: string | null;
	siteSettings: string[];
	counts: { routes: number; ipRules: number; countryRules: number; asnRules: number };
	changes: SiteTemplateResult | null;
	setup: SiteTemplateSetupItem[];
	warnings: string[];
	notes: string[];
	conflicts: string[];
}

interface RuleEntry {
	key: string;
	action: IpRuleAction;
	reason: string;
}

type ParsedRules = Record<RuleKind, RuleEntry[] | null>;

interface ParsedTemplate {
	name: string;
	description: string;
	burrowgateVersion: string | null;
	site: Json | null;
	routes: Array<{ raw: Json; rules: ParsedRules }>;
	rules: ParsedRules;
}

interface ExistingSite {
	site: SiteRecord;
	routes: RoutePolicyRecord[];
}

interface PreparedRoute {
	input: RoutePolicyInput;
	rules: ParsedRules;
	label: string;
	existing: RoutePolicyRecord | null;
}

interface Prepared {
	parsed: ParsedTemplate;
	siteInput: SiteInput;
	routes: PreparedRoute[];
	unmatched: RoutePolicyRecord[];
	setup: SiteTemplateSetupItem[];
	leftOut: string[];
	warnings: string[];
	notes: string[];
	conflicts: string[];
}

interface Plan {
	changes: SiteTemplateChange[];
	result: SiteTemplateResult;
	routeIds: string[];
}

interface StoredRule {
	id: string;
	key: string;
	action: string;
	permanent: boolean;
	manual: boolean;
}

const SITE_SETTING_LABELS: Record<string, string> = {
	sessionTtlSeconds: "session length",
	defaultAccessMode: "access mode",
	challengePolicy: "challenge chain",
	challengeAutoBan: "automatic bans after failed challenges",
	defaultIpAction: "default action for IP addresses",
	defaultCountryAction: "default action for countries",
	errorResponse: "error responses",
	challengePage: "verification page",
	healthCheck: "health check",
	websocket: "WebSocket settings",
	http: "headers, limits, cache, protection, bandwidth and speed limits",
	botPolicy: "bot settings",
	networkPrivacyPolicy: "privacy network settings",
	crowdSecPolicy: "CrowdSec settings",
};

function isObject(value: unknown): value is Json {
	return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function section(value: unknown, label: string): Json {
	if (!isObject(value)) throw new Error(`${label} in the template must be an object`);
	return value;
}

function message(error: unknown): string {
	return error instanceof Error ? error.message : "The template could not be read";
}

function privateKeysOf(provider: string): readonly string[] {
	return challengeRegistry.tryGet(provider)?.privateConfigKeys ?? [];
}

function looksSecret(value: unknown): boolean {
	return typeof value === "string" && (isEncryptedSecret(value) || value.startsWith("$argon2"));
}

function exportChain(steps: ChallengePolicyStep[] | null, where: string, omitted: Set<string>): ChallengePolicyStep[] | null {
	if (!steps) return null;
	return steps.map((step) => {
		const keys = privateKeysOf(step.provider);
		const kept = Object.entries(step.config).filter(([key, value]) => !keys.includes(key) && !looksSecret(value));
		if (kept.length !== Object.keys(step.config).length) omitted.add(`The keys of the ${step.provider} challenge (${where})`);
		return { provider: step.provider, config: Object.fromEntries(kept) };
	});
}

function exportHeaders(policy: HeaderMutationPolicy, where: string, omitted: Set<string>): HeaderMutationPolicy {
	return {
		set: policy.set.filter((assignment) => {
			if (!CREDENTIAL_HEADER.test(assignment.name)) return true;
			omitted.add(`The ${where} header ${assignment.name}, because its name suggests a credential`);
			return false;
		}),
		remove: policy.remove,
	};
}

function exportHttp<T extends { requestHeaders: HeaderMutationPolicy; responseHeaders: HeaderMutationPolicy; bodyCapture: unknown; headerCapture: unknown }>(
	http: T,
	where: string,
	omitted: Set<string>,
): Omit<T, "bodyCapture" | "headerCapture"> {
	const { bodyCapture: _bodyCapture, headerCapture: _headerCapture, ...rest } = http;
	return {
		...rest,
		requestHeaders: exportHeaders(http.requestHeaders, `${where} request`, omitted),
		responseHeaders: exportHeaders(http.responseHeaders, `${where} response`, omitted),
	};
}

function exportRules<T extends { action: IpRuleAction; reason: string; expires_at: number | null; rule_id?: string | null }, R>(
	records: T[],
	entry: (record: T) => R,
	skipped: { count: number },
): Array<R & SiteTemplateRule> {
	const result: Array<R & SiteTemplateRule> = [];
	for (const record of records) {
		if (record.expires_at !== null || record.rule_id) {
			skipped.count += 1;
			continue;
		}
		result.push({ ...entry(record), action: record.action, reason: record.reason ?? "" });
	}
	return result;
}

export async function exportSiteTemplate(siteId: string, options: { includeIpRules?: boolean; description?: string } = {}): Promise<SiteTemplateExport> {
	const site = await repository.siteById(siteId);
	if (!site) throw new Error("Site not found");
	const description = String(options.description ?? "").trim();
	if (description.length > MAX_DESCRIPTION_LENGTH) throw new Error(`The description must be at most ${MAX_DESCRIPTION_LENGTH} characters`);
	const includeIpRules = options.includeIpRules === true;
	const view = siteView(site);
	const omitted = new Set<string>();
	const skipped = { count: 0 };
	let ipRulesLeftOut = 0;

	const errorResponse: Json = { mode: view.errorResponse.mode, jsonFields: view.errorResponse.jsonFields };
	if (view.errorResponse.htmlTemplate !== DEFAULT_ERROR_HTML_TEMPLATE) errorResponse.htmlTemplate = view.errorResponse.htmlTemplate;
	const challengePage: Json = {
		templates: view.challengePage.templates,
		textOverrides: view.challengePage.textOverrides,
		cspOverrides: view.challengePage.cspOverrides,
	};
	if (view.challengePage.htmlTemplate !== DEFAULT_CHALLENGE_HTML_TEMPLATE) challengePage.htmlTemplate = view.challengePage.htmlTemplate;
	const { available: _available, ...websocket } = view.websocket;
	const { alerts: _alerts, ...healthCheck } = view.healthCheck;

	const siteIpRules = await repository.rules(siteId);
	const rules: SiteTemplateRules = {};
	if (includeIpRules) rules.ip = exportRules(siteIpRules, (rule) => ({ cidr: rule.network_cidr }), skipped);
	else ipRulesLeftOut += siteIpRules.filter((rule) => rule.expires_at === null && !rule.rule_id).length;
	rules.country = exportRules(await repository.countryRules(siteId), (rule) => ({ country: rule.country_code }), skipped);
	rules.asn = exportRules(await repository.asnRules(siteId), (rule) => ({ asn: Number(rule.asn) }), skipped);

	const routes: SiteTemplate["routes"] = [];
	for (const policy of await repository.routePolicies(siteId)) {
		const route = routePolicyView(policy);
		const label = `route policy ${route.name}`;
		const routeIpRules = await repository.routeIpRules(policy.id);
		const routeRules: SiteTemplateRules = {};
		if (includeIpRules) routeRules.ip = exportRules(routeIpRules, (rule) => ({ cidr: rule.network_cidr }), skipped);
		else ipRulesLeftOut += routeIpRules.filter((rule) => rule.expires_at === null).length;
		routeRules.country = exportRules(await repository.routeCountryRules(policy.id), (rule) => ({ country: rule.country_code }), skipped);
		routeRules.asn = exportRules(await repository.routeAsnRules(policy.id), (rule) => ({ asn: Number(rule.asn) }), skipped);
		routes.push({
			name: route.name,
			pathPattern: route.pathPattern,
			methods: route.methods,
			priority: route.priority,
			enabled: route.enabled,
			accessMode: route.accessMode,
			challengePolicy: exportChain(route.challengePolicy, label, omitted),
			rateLimit: route.rateLimit,
			defaultIpAction: route.defaultIpAction,
			defaultCountryAction: route.defaultCountryAction,
			websocket: route.websocket,
			http: exportHttp(route.http, label, omitted),
			botPolicy: route.botPolicy,
			networkPrivacyPolicy: route.networkPrivacyPolicy,
			crowdSecPolicy: route.crowdSecPolicy,
			rules: routeRules,
		});
	}

	if (skipped.count > 0) omitted.add(`${skipped.count} temporary or automatic ${skipped.count === 1 ? "rule" : "rules"}`);
	if (ipRulesLeftOut > 0) omitted.add(`${ipRulesLeftOut} IP ${ipRulesLeftOut === 1 ? "rule" : "rules"}, because IP rules were not selected`);

	return {
		template: {
			format: SITE_TEMPLATE_FORMAT,
			version: SITE_TEMPLATE_VERSION,
			burrowgateVersion: APP_VERSION,
			name: view.name,
			description,
			site: {
				defaultAccessMode: view.defaultAccessMode,
				sessionTtlSeconds: view.sessionTtlSeconds,
				challengePolicy: exportChain(view.challengePolicy, "site", omitted),
				challengeAutoBan: view.challengeAutoBan,
				defaultIpAction: view.defaultIpAction,
				defaultCountryAction: view.defaultCountryAction,
				errorResponse,
				challengePage,
				healthCheck,
				websocket,
				http: exportHttp(view.http, "site", omitted),
				botPolicy: view.botPolicy,
				networkPrivacyPolicy: view.networkPrivacyPolicy,
				crowdSecPolicy: view.crowdSecPolicy,
			},
			routes,
			rules,
		},
		omitted: [...omitted],
	};
}

function ruleKey(kind: RuleKind, entry: Json, where: string): string {
	if (kind === "ip") {
		const cidr = String(entry.cidr ?? "").trim();
		if (!cidr || cidr.length > 64 || !parseCidr(cidr)) throw new Error(`${where} has an IP rule with an invalid address or CIDR`);
		return cidr;
	}
	if (kind === "country") {
		const country = String(entry.country ?? "")
			.trim()
			.toUpperCase();
		if (!/^[A-Z]{2}$/u.test(country)) throw new Error(`${where} has a country rule without a two letter country code`);
		return country;
	}
	const asn = Number(entry.asn);
	if (!Number.isInteger(asn) || asn <= 0 || asn > 4_294_967_295) throw new Error(`${where} has an ASN rule without a valid AS number`);
	return String(asn);
}

function parseRuleList(value: unknown, kind: RuleKind, where: string): RuleEntry[] | null {
	if (value === undefined || value === null) return null;
	if (!Array.isArray(value) || value.length > MAX_RULES) throw new Error(`${where} must list its ${kind} rules as at most ${MAX_RULES} entries`);
	const seen = new Set<string>();
	return value.map((item) => {
		if (!isObject(item)) throw new Error(`${where} has a rule that is not an object`);
		const key = ruleKey(kind, item, where);
		if (seen.has(key)) throw new Error(`${where} lists the rule for ${key} twice`);
		seen.add(key);
		const action = String(item.action ?? "");
		if (!RULE_ACTIONS.includes(action)) throw new Error(`${where} has a rule for ${key} with an unknown action`);
		const reason = String(item.reason ?? "").trim();
		if (reason.length > MAX_REASON_LENGTH) throw new Error(`${where} has a rule reason longer than ${MAX_REASON_LENGTH} characters`);
		return { key, action: action as IpRuleAction, reason };
	});
}

function parseRules(value: unknown, where: string): ParsedRules {
	if (value === undefined || value === null) return { ip: null, country: null, asn: null };
	const rules = section(value, `The rules of ${where}`);
	return {
		ip: parseRuleList(rules.ip, "ip", where),
		country: parseRuleList(rules.country, "country", where),
		asn: parseRuleList(rules.asn, "asn", where),
	};
}

function parseTemplate(input: unknown): ParsedTemplate {
	let value = input;
	if (typeof value === "string") {
		try {
			value = JSON.parse(value);
		} catch {
			throw new Error("This file is not a BurrowGate site template");
		}
	}
	if (!isObject(value)) throw new Error("This file is not a BurrowGate site template");
	if (value.format === "burrowgate-site-migration") throw new Error("This is a full site export. Import it on the Migrations page.");
	if (value.format !== SITE_TEMPLATE_FORMAT) throw new Error("This file is not a BurrowGate site template");
	const version = Number(value.version);
	if (!Number.isInteger(version) || version < 1) throw new Error("The template has no valid format version");
	if (version > SITE_TEMPLATE_VERSION) throw new Error("This template uses a newer format. Update BurrowGate to import it.");
	const burrowgateVersion =
		typeof value.burrowgateVersion === "string" && /^\d+(?:\.\d+){0,3}$/u.test(value.burrowgateVersion) ? value.burrowgateVersion : null;
	if (burrowgateVersion && compareVersions(burrowgateVersion, APP_VERSION) > 0) {
		throw new Error(
			`This template was made with BurrowGate ${burrowgateVersion}, which is newer than this instance (${APP_VERSION}). Update BurrowGate to import it.`,
		);
	}
	const name = String(value.name ?? "").trim();
	if (name.length > 255) throw new Error("The template name must be at most 255 characters");
	const description = String(value.description ?? "").trim();
	if (description.length > MAX_DESCRIPTION_LENGTH) throw new Error(`The template description must be at most ${MAX_DESCRIPTION_LENGTH} characters`);
	const routeList = value.routes ?? [];
	if (!Array.isArray(routeList) || routeList.length > MAX_ROUTES) throw new Error(`The template must list its route policies as at most ${MAX_ROUTES} entries`);
	return {
		name,
		description,
		burrowgateVersion,
		site: value.site === undefined || value.site === null ? null : section(value.site, "The site settings"),
		routes: routeList.map((route, index) => {
			const raw = section(route, `Route policy ${index + 1}`);
			return { raw, rules: parseRules(raw.rules, `route policy ${clip(raw.name ?? index + 1)}`) };
		}),
		rules: parseRules(value.rules, "the site"),
	};
}

function routeKey(pathPattern: unknown, methods: unknown): string {
	return `${normalizePathPattern(pathPattern)} ${[...parseRouteMethods(methods)].sort().join(",")}`;
}

function storedChain(value: string | null | undefined): ChallengePolicyStep[] {
	if (!value) return [];
	try {
		return parseChallengePolicy(value, undefined, false);
	} catch {
		return [];
	}
}

function existingProviderKeys(existing: ExistingSite | null): Map<string, Json> {
	const found = new Map<string, Json>();
	if (!existing) return found;
	const chains = [storedChain(existing.site.challenge_policy_json), ...existing.routes.map((route) => storedChain(route.challenge_policy_json))];
	for (const step of chains.flat()) {
		const keys = privateKeysOf(step.provider);
		if (!keys.length || found.has(step.provider)) continue;
		if (keys.every((key) => typeof step.config[key] === "string" && step.config[key])) {
			found.set(step.provider, Object.fromEntries(keys.map((key) => [key, step.config[key]])));
		}
	}
	return found;
}

function headerNames(value: unknown): { set: string[]; remove: string[] } {
	if (!isObject(value)) return { set: [], remove: [] };
	const set = Array.isArray(value.set) ? value.set.map((item) => (isObject(item) ? String(item.name ?? "") : "")).filter(Boolean) : [];
	const remove = Array.isArray(value.remove) ? value.remove.map((item) => String(item)).filter(Boolean) : [];
	return { set, remove };
}

function clip(value: unknown, length = 80): string {
	return String(value ?? "").slice(0, length);
}

function shortList(values: string[]): string {
	const shown = values
		.slice(0, 8)
		.map((value) => clip(value))
		.join(", ");
	return values.length > 8 ? `${shown} and ${values.length - 8} more` : shown;
}

function headerWarning(value: unknown, subject: string, direction: string, warnings: string[]): void {
	const names = headerNames(value);
	if (!names.set.length && !names.remove.length) return;
	const parts: string[] = [];
	if (names.set.length) parts.push(`sets ${shortList(names.set)}`);
	if (names.remove.length) parts.push(`removes ${shortList(names.remove)}`);
	warnings.push(`${subject} changes ${direction} headers. It ${parts.join(" and ")}.`);
}

function httpWarnings(http: unknown, subject: string, warnings: string[]): void {
	if (!isObject(http)) return;
	if (isObject(http.protection)) {
		if (http.protection.mode === "disabled") warnings.push(`${subject} switches managed protection off.`);
		const excluded = Array.isArray(http.protection.excludedRuleIds) ? http.protection.excludedRuleIds.length : 0;
		if (excluded > 0) warnings.push(`${subject} switches off ${excluded} managed protection ${excluded === 1 ? "rule" : "rules"}.`);
	}
	if (isObject(http.cors) && http.cors.mode === "enabled") {
		const origins = Array.isArray(http.cors.allowedOrigins) ? http.cors.allowedOrigins.map(String) : [];
		if (origins.includes("*")) warnings.push(`${subject} lets every website read responses through CORS.`);
		else if (origins.length) warnings.push(`${subject} lets these websites read responses through CORS: ${shortList(origins)}.`);
		if (http.cors.allowCredentials === true) warnings.push(`${subject} allows CORS requests that carry cookies and credentials.`);
	}
	headerWarning(http.requestHeaders, subject, "request", warnings);
	headerWarning(http.responseHeaders, subject, "response", warnings);
}

function ruleWarnings(rules: ParsedRules, subject: string, warnings: string[]): void {
	const lenient: string[] = [];
	for (const kind of ["ip", "country", "asn"] as const) {
		for (const rule of rules[kind] ?? []) {
			if (rule.action === "allow" || rule.action === "pass") lenient.push(kind === "asn" ? `AS${rule.key}` : rule.key);
		}
	}
	if (lenient.length) warnings.push(`${subject} has rules that let visitors skip the challenge or every check: ${shortList(lenient)}.`);
}

function actionWarnings(source: Json, subject: string, warnings: string[]): void {
	if (source.defaultIpAction === "allow") warnings.push(`${subject} lets every IP address without a rule skip the challenge.`);
	if (source.defaultCountryAction === "allow") warnings.push(`${subject} lets every country without a rule skip the challenge.`);
}

async function prepare(input: unknown, existing: ExistingSite | null, keys: SiteTemplateKeys): Promise<Prepared> {
	const parsed = parseTemplate(input);
	const warnings: string[] = [];
	const notes = new Set<string>();
	const conflicts: string[] = [];
	const setup = new Map<string, SiteTemplateSetupItem>();
	const missing = new Set<string>();
	const reusable = existingProviderKeys(existing);
	const attempt = <T>(task: () => T): T | undefined => {
		try {
			return task();
		} catch (error) {
			conflicts.push(message(error));
			return undefined;
		}
	};

	const resolveChain = (value: unknown, where: string): ChallengePolicyStep[] | null => {
		const steps = parseChallengePolicy(value, undefined, false);
		const resolved: ChallengePolicyStep[] = [];
		for (const step of steps) {
			if (!challengeRegistry.tryGet(step.provider)) throw new Error(`${where} uses the challenge ${step.provider}, which this BurrowGate does not have`);
			const privateKeys = privateKeysOf(step.provider);
			if (!privateKeys.length) {
				resolved.push(step);
				continue;
			}
			if (privateKeys.some((key) => key in step.config)) notes.add(`The file carries keys for the ${step.provider} challenge. They are ignored.`);
			const rest = Object.fromEntries(Object.entries(step.config).filter(([key]) => !privateKeys.includes(key)));
			const supplied = isObject(keys[step.provider]) ? keys[step.provider]! : {};
			const complete = privateKeys.every((key) => typeof supplied[key] === "string" && supplied[key].trim());
			const item = setup.get(step.provider) ?? { provider: step.provider, keys: [...privateKeys], usedBy: [], existing: reusable.has(step.provider) };
			if (!item.usedBy.includes(where)) item.usedBy.push(where);
			setup.set(step.provider, item);
			if (complete)
				resolved.push({ provider: step.provider, config: { ...rest, ...Object.fromEntries(privateKeys.map((key) => [key, supplied[key]!.trim()])) } });
			else if (reusable.has(step.provider)) resolved.push({ provider: step.provider, config: { ...rest, ...reusable.get(step.provider) } });
			else missing.add(step.provider);
		}
		return resolved.length ? resolved : null;
	};

	const importHttp = (
		value: unknown,
		subject: string,
		current: { requestHeaders: HeaderMutationPolicy; responseHeaders: HeaderMutationPolicy } | null,
	): Json => {
		const { bodyCapture: _bodyCapture, headerCapture: _headerCapture, ...http } = section(value, `The HTTP settings of ${subject}`);
		if (isObject(http.protection) && typeof http.protection.rulesetId === "string" && http.protection.rulesetId !== "default") {
			const rulesetId = http.protection.rulesetId;
			if (!managedRuleSetCatalog().items.some((ruleSet) => ruleSet.id === rulesetId)) {
				notes.add(`The template asks for the managed ruleset ${clip(rulesetId)}, which this BurrowGate does not have. The default ruleset is used.`);
				http.protection = { ...http.protection, rulesetId: "default" };
			}
		}
		if (current) {
			for (const direction of ["requestHeaders", "responseHeaders"] as const) {
				const policy = http[direction];
				if (!isObject(policy) || !Array.isArray(policy.set)) continue;
				const named = new Set(headerNames(policy).set.map((name) => name.toLowerCase()));
				const kept = current[direction].set.filter((assignment) => CREDENTIAL_HEADER.test(assignment.name) && !named.has(assignment.name.toLowerCase()));
				if (!kept.length) continue;
				http[direction] = { ...policy, set: [...policy.set, ...kept] };
				notes.add(`Headers that look like credentials stay as they are: ${shortList(kept.map((assignment) => assignment.name))}.`);
			}
		}
		return http;
	};

	const siteInput: SiteInput = {};
	const site = parsed.site;
	if (site) {
		for (const key of SITE_PLAIN_KEYS) if (site[key] !== undefined) siteInput[key] = site[key];
		if (site.challengePolicy !== undefined && site.challengePolicy !== null) {
			attempt(() => {
				const chain = resolveChain(site.challengePolicy, "The site");
				if (chain) {
					siteInput.challengePolicy = chain;
				} else {
					siteInput.challengePolicy = [{ provider: "pow-sha256", config: { difficulty: config.defaultSite.powDifficulty } }];
					warnings.push("Every step of the site challenge chain needs keys. Without them the site uses the default proof of work challenge.");
				}
			});
		}
		if (site.errorResponse !== undefined) {
			attempt(() => {
				const errorResponse = section(site.errorResponse, "The error response settings");
				if (errorResponse.mode !== undefined) siteInput.errorResponseMode = errorResponse.mode;
				siteInput.errorHtmlTemplate = errorResponse.htmlTemplate ?? DEFAULT_ERROR_HTML_TEMPLATE;
				if (errorResponse.jsonFields !== undefined) siteInput.errorJsonFields = errorResponse.jsonFields;
				if (errorResponse.htmlTemplate !== undefined) {
					warnings.push("The template replaces the HTML of the error page. It runs in the browsers of your visitors on your hostname, so read it first.");
				}
			});
		}
		if (site.challengePage !== undefined) {
			attempt(() => {
				const challengePage = section(site.challengePage, "The verification page settings");
				siteInput.challengeHtmlTemplate = challengePage.htmlTemplate ?? DEFAULT_CHALLENGE_HTML_TEMPLATE;
				if (challengePage.templates !== undefined) siteInput.challengeHtmlTemplates = challengePage.templates;
				if (challengePage.textOverrides !== undefined) siteInput.challengeTextOverrides = challengePage.textOverrides;
				if (challengePage.cspOverrides !== undefined) siteInput.challengeCspOverrides = challengePage.cspOverrides;
				if (challengePage.htmlTemplate !== undefined || (isObject(challengePage.templates) && Object.keys(challengePage.templates).length > 0)) {
					warnings.push(
						"The template replaces the HTML of the verification page. It runs in the browsers of your visitors on your hostname, so read it first.",
					);
				}
				if (isObject(challengePage.cspOverrides) && Object.keys(challengePage.cspOverrides).length > 0) {
					warnings.push("The template lets the verification page load content from more places than usual.");
				}
			});
		}
		if (site.healthCheck !== undefined) {
			attempt(() => {
				const healthCheck = section(site.healthCheck, "The health check settings");
				siteInput.healthCheck = Object.fromEntries(HEALTH_CHECK_KEYS.filter((key) => healthCheck[key] !== undefined).map((key) => [key, healthCheck[key]]));
			});
		}
		if (site.websocket !== undefined) {
			attempt(() => {
				const { available: _available, ...websocket } = section(site.websocket, "The WebSocket settings");
				siteInput.websocket = websocket;
			});
		}
		if (site.http !== undefined) {
			attempt(() => {
				siteInput.http = importHttp(site.http, "the site", existing ? siteView(existing.site).http : null);
			});
		}
		if (site.defaultAccessMode === "bypass") warnings.push("The site lets every visitor through without a challenge.");
		actionWarnings(site, "The site", warnings);
		httpWarnings(site.http, "The site", warnings);
	}
	ruleWarnings(parsed.rules, "The site", warnings);

	const available = existing ? [...existing.routes] : [];
	const routes: PreparedRoute[] = [];
	for (const [index, route] of parsed.routes.entries()) {
		const raw = route.raw;
		const label = `Route policy ${clip(raw.name ?? index + 1)}`;
		const prepared = attempt(() => {
			const key = routeKey(raw.pathPattern, raw.methods);
			const matchIndex = available.findIndex((candidate) => {
				try {
					return routeKey(candidate.path_pattern, JSON.parse(candidate.methods_json)) === key;
				} catch {
					return false;
				}
			});
			const matched = matchIndex >= 0 ? available.splice(matchIndex, 1)[0]! : null;
			const routeInput: RoutePolicyInput = {};
			for (const name of ROUTE_PLAIN_KEYS) if (raw[name] !== undefined) routeInput[name] = raw[name];
			if (raw.rateLimit !== undefined) {
				const rateLimit = section(raw.rateLimit, `The rate limit of ${label}`);
				for (const [from, to] of Object.entries(RATE_LIMIT_KEYS)) if (rateLimit[from] !== undefined) routeInput[to as keyof RoutePolicyInput] = rateLimit[from];
			}
			if (raw.challengePolicy === null) routeInput.challengePolicy = null;
			else if (raw.challengePolicy !== undefined) routeInput.challengePolicy = resolveChain(raw.challengePolicy, label);
			if (raw.http !== undefined) routeInput.http = importHttp(raw.http, label, matched ? routePolicyView(matched).http : null);
			return { input: routeInput, rules: route.rules, label, existing: matched };
		});
		if (prepared) routes.push(prepared);
		if (raw.accessMode === "bypass") warnings.push(`${label} (${clip(raw.pathPattern, 120)}) lets every visitor through without a challenge.`);
		actionWarnings(raw, label, warnings);
		httpWarnings(raw.http, label, warnings);
		ruleWarnings(route.rules, label, warnings);
	}

	attempt(() => assertSiteSettingsInput(siteInput));

	return {
		parsed,
		siteInput,
		routes,
		unmatched: available,
		setup: [...setup.values()],
		leftOut: [...missing].map((provider) => `The ${provider} challenge was left out, because it needs your own keys.`),
		warnings,
		notes: [...notes],
		conflicts,
	};
}

function ruleRow(table: SiteTemplateTable, ownerId: string, rule: RuleEntry, now: number): Record<string, unknown> {
	const common = { action: rule.action, reason: rule.reason, created_at: now, expires_at: null };
	switch (table) {
		case "ip_rules":
			return { id: randomId("rule"), site_id: ownerId, network_cidr: rule.key, ...common, rule_id: null };
		case "country_rules":
			return { id: randomId("country-rule"), site_id: ownerId, country_code: rule.key, ...common };
		case "asn_rules":
			return { id: randomId("asn-rule"), site_id: ownerId, asn: Number(rule.key), ...common };
		case "route_ip_rules":
			return { id: randomId("route_rule"), route_policy_id: ownerId, network_cidr: rule.key, ...common };
		case "route_country_rules":
			return { id: randomId("route_country_rule"), route_policy_id: ownerId, country_code: rule.key, ...common };
		case "route_asn_rules":
			return { id: randomId("route_asn_rule"), route_policy_id: ownerId, asn: Number(rule.key), ...common };
		default:
			throw new Error(`A site template cannot write rules to ${table}`);
	}
}

function syncRules(
	plan: Plan,
	table: SiteTemplateTable,
	ownerId: string,
	stored: StoredRule[],
	wanted: RuleEntry[] | null,
	unique: boolean,
	replace: boolean,
	now: number,
): void {
	if (wanted === null) return;
	const wantedKeys = new Set(wanted.map((rule) => rule.key));
	for (const rule of wanted) {
		const sameKey = stored.filter((candidate) => candidate.key === rule.key);
		if (sameKey.some((candidate) => candidate.permanent && candidate.manual && candidate.action === rule.action)) continue;
		for (const candidate of sameKey) {
			if (unique || (candidate.permanent && candidate.manual)) plan.changes.push({ table, op: "delete", id: candidate.id });
		}
		const row = ruleRow(table, ownerId, rule, now);
		plan.changes.push({ table, op: "insert", id: row.id as string, row });
		plan.result.rulesAdded += 1;
	}
	if (!replace) return;
	for (const candidate of stored) {
		if (!candidate.permanent || !candidate.manual || wantedKeys.has(candidate.key)) continue;
		plan.changes.push({ table, op: "delete", id: candidate.id });
		plan.result.rulesRemoved += 1;
	}
}

function storedRules<T extends { id: string; action: string; expires_at: number | null; rule_id?: string | null }>(
	records: T[],
	key: (record: T) => string,
): StoredRule[] {
	return records.map((record) => ({ id: record.id, key: key(record), action: record.action, permanent: record.expires_at === null, manual: !record.rule_id }));
}

async function planChanges(siteId: string, prepared: Prepared, stored: boolean, replace: boolean): Promise<Plan> {
	const plan: Plan = { changes: [], result: { routesAdded: 0, routesUpdated: 0, routesRemoved: 0, rulesAdded: 0, rulesRemoved: 0 }, routeIds: [] };
	const now = Date.now();
	for (const route of prepared.routes) {
		const record = await routePolicyRecordFromInput(siteId, route.input, route.existing ?? undefined);
		plan.changes.push({ table: "route_policies", op: route.existing ? "update" : "insert", id: record.id, row: { ...record } });
		plan.routeIds.push(record.id);
		if (route.existing) plan.result.routesUpdated += 1;
		else plan.result.routesAdded += 1;
		const existingId = route.existing?.id;
		syncRules(
			plan,
			"route_ip_rules",
			record.id,
			existingId ? storedRules(await repository.routeIpRules(existingId), (rule) => rule.network_cidr) : [],
			route.rules.ip,
			false,
			replace,
			now,
		);
		syncRules(
			plan,
			"route_country_rules",
			record.id,
			existingId ? storedRules(await repository.routeCountryRules(existingId), (rule) => rule.country_code) : [],
			route.rules.country,
			true,
			replace,
			now,
		);
		syncRules(
			plan,
			"route_asn_rules",
			record.id,
			existingId ? storedRules(await repository.routeAsnRules(existingId), (rule) => String(Number(rule.asn))) : [],
			route.rules.asn,
			true,
			replace,
			now,
		);
	}
	if (replace) {
		for (const route of prepared.unmatched) {
			for (const rule of await repository.routeIpRules(route.id)) plan.changes.push({ table: "route_ip_rules", op: "delete", id: rule.id });
			for (const rule of await repository.routeCountryRules(route.id)) plan.changes.push({ table: "route_country_rules", op: "delete", id: rule.id });
			for (const rule of await repository.routeAsnRules(route.id)) plan.changes.push({ table: "route_asn_rules", op: "delete", id: rule.id });
			plan.changes.push({ table: "route_policies", op: "delete", id: route.id });
			plan.routeIds.push(route.id);
			plan.result.routesRemoved += 1;
		}
	}
	const rules = prepared.parsed.rules;
	syncRules(plan, "ip_rules", siteId, stored ? storedRules(await repository.rules(siteId), (rule) => rule.network_cidr) : [], rules.ip, false, replace, now);
	syncRules(
		plan,
		"country_rules",
		siteId,
		stored ? storedRules(await repository.countryRules(siteId), (rule) => rule.country_code) : [],
		rules.country,
		true,
		replace,
		now,
	);
	syncRules(
		plan,
		"asn_rules",
		siteId,
		stored ? storedRules(await repository.asnRules(siteId), (rule) => String(Number(rule.asn))) : [],
		rules.asn,
		true,
		replace,
		now,
	);
	return plan;
}

function refreshSiteCaches(siteId: string, routeIds: string[]): void {
	invalidateRoutePolicyCache(siteId);
	invalidateNetworkPolicy(siteId);
	staticAssetCache.purge({ siteId });
	for (const routeId of routeIds) {
		invalidateRouteNetworkPolicy(routeId);
		invalidateRouteRateLimiter(routeId);
	}
}

function ruleCount(parsed: ParsedTemplate, kind: RuleKind): number {
	return (parsed.rules[kind]?.length ?? 0) + parsed.routes.reduce((sum, route) => sum + (route.rules[kind]?.length ?? 0), 0);
}

async function existingSite(siteId: string): Promise<ExistingSite> {
	const site = await repository.siteById(siteId);
	if (!site) throw new Error("Site not found");
	return { site, routes: await repository.routePolicies(siteId) };
}

export async function reviewSiteTemplate(input: unknown, siteId: string | null, replace = false): Promise<SiteTemplateReview> {
	const existing = siteId ? await existingSite(siteId) : null;
	const prepared = await prepare(input, existing, {});
	let changes: SiteTemplateResult | null = null;
	try {
		const plan = await planChanges(siteId ?? "pending", prepared, Boolean(existing), replace);
		if (existing) changes = plan.result;
	} catch (error) {
		prepared.conflicts.push(message(error));
	}
	const parsed = prepared.parsed;
	return {
		name: parsed.name,
		description: parsed.description,
		burrowgateVersion: parsed.burrowgateVersion,
		siteSettings: parsed.site ? Object.keys(SITE_SETTING_LABELS).flatMap((key) => (parsed.site![key] === undefined ? [] : [SITE_SETTING_LABELS[key]!])) : [],
		counts: { routes: parsed.routes.length, ipRules: ruleCount(parsed, "ip"), countryRules: ruleCount(parsed, "country"), asnRules: ruleCount(parsed, "asn") },
		changes,
		setup: prepared.setup,
		warnings: prepared.warnings,
		notes: prepared.notes,
		conflicts: [...new Set(prepared.conflicts)],
	};
}

export async function createSiteFromTemplate(
	input: unknown,
	target: { name?: unknown; publicHost?: unknown; originUrl?: unknown },
	keys: SiteTemplateKeys = {},
): Promise<{ site: SiteRecord; generatedSigningSecret: string | null; result: SiteTemplateResult; notes: string[] }> {
	const prepared = await prepare(input, null, keys);
	if (prepared.conflicts.length) throw new Error(prepared.conflicts[0]);
	await planChanges("pending", prepared, false, false);
	const name = String(target.name ?? "").trim() || prepared.parsed.name;
	const created = await createSite({
		...prepared.siteInput,
		name,
		publicHost: target.publicHost,
		originType: "proxy",
		originUrl: target.originUrl,
		enabled: false,
	});
	let plan: Plan;
	let site: SiteRecord;
	try {
		plan = await planChanges(created.site.id, prepared, false, false);
		await repository.applySiteTemplateChanges(plan.changes);
		site = { ...created.site, enabled: 1, updated_at: Date.now() };
		await repository.updateSite(site);
	} catch (error) {
		await repository.deleteSiteCascade(created.site.id);
		refreshSiteCaches(created.site.id, []);
		throw error;
	}
	refreshSiteCaches(site.id, plan.routeIds);
	return { site, generatedSigningSecret: created.generatedSigningSecret, result: plan.result, notes: [...prepared.notes, ...prepared.leftOut] };
}

export async function applySiteTemplate(
	siteId: string,
	input: unknown,
	options: { keys?: SiteTemplateKeys; replace?: boolean; actor?: string | null } = {},
): Promise<{ site: SiteRecord; result: SiteTemplateResult; notes: string[] }> {
	const existing = await existingSite(siteId);
	const prepared = await prepare(input, existing, options.keys ?? {});
	if (prepared.conflicts.length) throw new Error(prepared.conflicts[0]);
	const plan = await planChanges(siteId, prepared, true, options.replace === true);
	const changesSite = Object.keys(prepared.siteInput).length > 0;
	const site = changesSite ? (await updateSite(siteId, prepared.siteInput, options.actor ?? null)).site : existing.site;
	try {
		await repository.applySiteTemplateChanges(plan.changes);
	} catch (error) {
		if (changesSite) await repository.updateSite(existing.site);
		refreshSiteCaches(siteId, []);
		throw error;
	}
	refreshSiteCaches(siteId, plan.routeIds);
	return { site, result: plan.result, notes: [...prepared.notes, ...prepared.leftOut] };
}

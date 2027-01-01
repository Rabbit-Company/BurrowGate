import { repository } from "../db/repository.ts";
import type {
	ChallengePolicyStep,
	DefaultNetworkAction,
	RateLimitAlgorithm,
	RateLimitKeyMode,
	RateLimitScope,
	RouteAccessMode,
	RoutePolicyRecord,
	SiteAccessMode,
	SiteRecord,
} from "../types.ts";
import { randomId } from "../utils/crypto.ts";
import { normalizeChallengePolicyForStorage, parseChallengePolicy, parseDefaultNetworkAction } from "./site-service.ts";
import { invalidateRouteNetworkPolicy } from "./route-ip-rule-service.ts";
import {
	resolveWebSocketPolicy,
	routeWebSocketPolicyView,
	serializeRouteWebSocketPolicy,
	type ResolvedWebSocketPolicy,
	type RouteWebSocketPolicyView,
} from "./websocket-policy-service.ts";
import { resolveHttpPolicy, routeHttpPolicyView, serializeRouteHttpPolicy, type ResolvedHttpPolicy, type RouteHttpPolicyView } from "./http-policy-service.ts";
import { staticAssetCache } from "./static-cache-service.ts";
import { loadBalancer } from "./load-balancer-service.ts";
import { serializeRouteBotPolicy, storedBotPolicy, type BotPolicy } from "./bot-service.ts";
import { serializeRouteNetworkPrivacyPolicy, storedNetworkPrivacyPolicy, type NetworkPrivacyPolicy } from "./network-privacy-service.ts";
import { serializeRouteCrowdSecPolicy, storedCrowdSecPolicy, type CrowdSecPolicy } from "./crowdsec-policy-service.ts";

const ALLOWED_METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);

const HTTP_TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/u;

export interface RoutePolicyInput {
	name?: unknown;
	pathPattern?: unknown;
	methods?: unknown;
	accessMode?: unknown;
	challengePolicy?: unknown;
	rateLimitEnabled?: unknown;
	rateLimitAlgorithm?: unknown;
	rateLimitWindowMs?: unknown;
	rateLimitMax?: unknown;
	rateLimitRefillRate?: unknown;
	rateLimitRefillIntervalMs?: unknown;
	rateLimitPrecisionMs?: unknown;
	rateLimitKeyMode?: unknown;
	rateLimitKeyHeader?: unknown;
	rateLimitScope?: unknown;
	priority?: unknown;
	enabled?: unknown;
	websocket?: unknown;
	http?: unknown;
	defaultIpAction?: unknown;
	defaultCountryAction?: unknown;
	botPolicy?: unknown;
	networkPrivacyPolicy?: unknown;
	crowdSecPolicy?: unknown;
}

export interface RoutePolicyView {
	id: string;
	siteId: string;
	name: string;
	pathPattern: string;
	methods: string[];
	accessMode: RouteAccessMode;
	challengePolicy: ChallengePolicyStep[] | null;
	rateLimit: {
		enabled: boolean;
		algorithm: RateLimitAlgorithm;
		windowMs: number;
		max: number;
		refillRate: number;
		refillIntervalMs: number;
		precisionMs: number;
		keyMode: RateLimitKeyMode;
		keyHeader: string | null;
		scope: RateLimitScope;
	};
	websocket: RouteWebSocketPolicyView;
	http: RouteHttpPolicyView;
	defaultIpAction: DefaultNetworkAction;
	defaultCountryAction: DefaultNetworkAction;
	botPolicy: BotPolicy | null;
	networkPrivacyPolicy: NetworkPrivacyPolicy | null;
	crowdSecPolicy: CrowdSecPolicy | null;
	priority: number;
	enabled: boolean;
	createdAt: number;
	updatedAt: number;
}

export interface ResolvedRoutePolicy {
	policy: RoutePolicyRecord | null;
	/** The path holds an encoded slash, an encoded backslash or a path parameter, and another common way of reading it selects a different policy. */
	ambiguousPath: boolean;
	accessMode: Exclude<RouteAccessMode, "inherit">;
	challengePolicy: ChallengePolicyStep[];
	websocket: ResolvedWebSocketPolicy;
	http: ResolvedHttpPolicy;
}

function requiredString(value: unknown, label: string, maximum: number): string {
	const result = String(value ?? "").trim();
	if (!result) throw new Error(`${label} is required`);
	if (result.length > maximum) throw new Error(`${label} must be at most ${maximum} characters`);
	return result;
}

function booleanValue(value: unknown, fallback: boolean): boolean {
	if (value === undefined) return fallback;
	if (typeof value === "boolean") return value;
	if (value === 1 || value === "1" || value === "true") return true;
	if (value === 0 || value === "0" || value === "false") return false;
	throw new Error("Boolean value expected");
}

function integerValue(value: unknown, label: string, fallback: number, minimum: number, maximum: number): number {
	const number = value === undefined || value === "" ? fallback : Number(value);
	if (!Number.isInteger(number) || number < minimum || number > maximum) {
		throw new Error(`${label} must be an integer from ${minimum} to ${maximum}`);
	}
	return number;
}

function accessMode(value: unknown, fallback: RouteAccessMode): RouteAccessMode {
	const mode = value === undefined ? fallback : String(value).trim().toLowerCase();
	if (["inherit", "challenge", "bypass", "block"].includes(mode)) return mode as RouteAccessMode;
	throw new Error("Access mode must be inherit, challenge, bypass, or block");
}

function algorithm(value: unknown, fallback: RateLimitAlgorithm): RateLimitAlgorithm {
	const result = value === undefined ? fallback : String(value).trim().toLowerCase();
	if (["fixed-window", "sliding-window", "token-bucket"].includes(result)) return result as RateLimitAlgorithm;
	throw new Error("Rate-limit algorithm must be fixed-window, sliding-window, or token-bucket");
}

function keyMode(value: unknown, fallback: RateLimitKeyMode): RateLimitKeyMode {
	const result = value === undefined ? fallback : String(value).trim().toLowerCase();
	if (["ip", "session-or-ip", "header-or-ip"].includes(result)) return result as RateLimitKeyMode;
	throw new Error("Rate-limit key mode must be ip, session-or-ip, or header-or-ip");
}

function scope(value: unknown, fallback: RateLimitScope): RateLimitScope {
	const result = value === undefined ? fallback : String(value).trim().toLowerCase();
	if (["policy", "path", "method-path"].includes(result)) return result as RateLimitScope;
	throw new Error("Rate-limit scope must be policy, path, or method-path");
}

export function normalizePathPattern(value: unknown): string {
	const pattern = requiredString(value, "Path pattern", 2_048);
	if (!pattern.startsWith("/")) throw new Error("Path pattern must start with /");
	if (pattern.includes("?") || pattern.includes("#")) {
		throw new Error("Path pattern must not contain a query string or fragment");
	}
	if (/\s/u.test(pattern)) throw new Error("Path pattern must not contain whitespace");
	return pattern;
}

export function parseRouteMethods(value: unknown): string[] {
	if (value === undefined || value === null || value === "") return [];
	const raw = Array.isArray(value) ? value : String(value).split(",");
	const methods = [...new Set(raw.map((item) => String(item).trim().toUpperCase()).filter(Boolean))];
	if (methods.includes("*")) return [];
	for (const method of methods) {
		if (!ALLOWED_METHODS.has(method)) throw new Error(`Unsupported HTTP method: ${method}`);
	}
	return methods;
}

function parseStoredMethods(policy: RoutePolicyRecord): string[] {
	try {
		return parseRouteMethods(JSON.parse(policy.methods_json));
	} catch {
		return [];
	}
}

function optionalChallengePolicy(value: unknown, fallback: ChallengePolicyStep[] | null): ChallengePolicyStep[] | null {
	if (value === undefined) return fallback;
	if (value === null || value === "") return null;
	return parseChallengePolicy(value);
}

function headerName(value: unknown, mode: RateLimitKeyMode, fallback: string | null): string | null {
	const raw =
		value === undefined
			? fallback
			: String(value ?? "")
					.trim()
					.toLowerCase();
	if (mode !== "header-or-ip") return null;
	if (!raw) throw new Error("Header name is required when rate limiting by header");
	if (raw.length > 128 || !HTTP_TOKEN.test(raw)) throw new Error("Rate-limit header name is invalid");
	return raw;
}

function parseStoredPolicy(value: string | null): ChallengePolicyStep[] | null {
	if (!value) return null;
	return parseChallengePolicy(value);
}

export function routePolicyView(policy: RoutePolicyRecord): RoutePolicyView {
	return {
		id: policy.id,
		siteId: policy.site_id,
		name: policy.name,
		pathPattern: policy.path_pattern,
		methods: parseStoredMethods(policy),
		accessMode: policy.access_mode,
		challengePolicy: parseStoredPolicy(policy.challenge_policy_json),
		rateLimit: {
			enabled: policy.rate_limit_enabled === 1,
			algorithm: policy.rate_limit_algorithm,
			windowMs: Number(policy.rate_limit_window_ms),
			max: Number(policy.rate_limit_max),
			refillRate: Number(policy.rate_limit_refill_rate),
			refillIntervalMs: Number(policy.rate_limit_refill_interval_ms),
			precisionMs: Number(policy.rate_limit_precision_ms),
			keyMode: policy.rate_limit_key_mode,
			keyHeader: policy.rate_limit_key_header,
			scope: policy.rate_limit_scope,
		},
		websocket: routeWebSocketPolicyView(policy),
		http: routeHttpPolicyView(policy),
		defaultIpAction: policy.default_ip_action ?? "inherit",
		defaultCountryAction: policy.default_country_action ?? "inherit",
		botPolicy: policy.bot_policy_json ? storedBotPolicy(policy.bot_policy_json) : null,
		networkPrivacyPolicy: policy.network_privacy_policy_json ? storedNetworkPrivacyPolicy(policy.network_privacy_policy_json) : null,
		crowdSecPolicy: policy.crowdsec_policy_json ? storedCrowdSecPolicy(policy.crowdsec_policy_json) : null,
		priority: Number(policy.priority),
		enabled: policy.enabled === 1,
		createdAt: Number(policy.created_at),
		updatedAt: Number(policy.updated_at),
	};
}

async function buildRecord(siteId: string, input: RoutePolicyInput, existing?: RoutePolicyRecord): Promise<RoutePolicyRecord> {
	const now = Date.now();
	const selectedKeyMode = keyMode(input.rateLimitKeyMode, existing?.rate_limit_key_mode ?? "ip");
	const selectedAccessMode = accessMode(input.accessMode, existing?.access_mode ?? "inherit");
	const selectedChallengePolicy = optionalChallengePolicy(input.challengePolicy, existing ? parseStoredPolicy(existing.challenge_policy_json) : null);
	const normalizedChallengePolicy = selectedChallengePolicy ? await normalizeChallengePolicyForStorage(selectedChallengePolicy) : null;

	// Validate route-specific challenge configuration at write time even when
	// the route is currently set to another mode. This lets administrators
	// prepare a policy before enabling it without persisting malformed JSON.
	if (selectedAccessMode === "challenge" && selectedChallengePolicy === null) {
		// Null intentionally means inherit the site's challenge chain.
	}

	return {
		id: existing?.id ?? randomId("route"),
		site_id: siteId,
		name: requiredString(input.name ?? existing?.name, "Policy name", 255),
		path_pattern: normalizePathPattern(input.pathPattern ?? existing?.path_pattern),
		methods_json: JSON.stringify(parseRouteMethods(input.methods ?? (existing ? parseStoredMethods(existing) : []))),
		access_mode: selectedAccessMode,
		challenge_policy_json: normalizedChallengePolicy ? JSON.stringify(normalizedChallengePolicy) : null,
		rate_limit_enabled: booleanValue(input.rateLimitEnabled, existing?.rate_limit_enabled === 1) ? 1 : 0,
		rate_limit_algorithm: algorithm(input.rateLimitAlgorithm, existing?.rate_limit_algorithm ?? "sliding-window"),
		rate_limit_window_ms: integerValue(input.rateLimitWindowMs, "Rate-limit window", existing?.rate_limit_window_ms ?? 60_000, 100, 86_400_000),
		rate_limit_max: integerValue(input.rateLimitMax, "Rate-limit maximum", existing?.rate_limit_max ?? 120, 1, 1_000_000),
		rate_limit_refill_rate: integerValue(input.rateLimitRefillRate, "Token refill rate", existing?.rate_limit_refill_rate ?? 10, 1, 1_000_000),
		rate_limit_refill_interval_ms: integerValue(
			input.rateLimitRefillIntervalMs,
			"Token refill interval",
			existing?.rate_limit_refill_interval_ms ?? 1_000,
			10,
			86_400_000,
		),
		rate_limit_precision_ms: integerValue(input.rateLimitPrecisionMs, "Sliding-window precision", existing?.rate_limit_precision_ms ?? 100, 10, 60_000),
		rate_limit_key_mode: selectedKeyMode,
		rate_limit_key_header: headerName(input.rateLimitKeyHeader, selectedKeyMode, existing?.rate_limit_key_header ?? null),
		rate_limit_scope: scope(input.rateLimitScope, existing?.rate_limit_scope ?? "policy"),
		websocket_policy_json: serializeRouteWebSocketPolicy(input.websocket, existing?.websocket_policy_json),
		http_policy_json: serializeRouteHttpPolicy(input.http, existing?.http_policy_json),
		default_ip_action: parseDefaultNetworkAction(input.defaultIpAction, existing?.default_ip_action ?? "inherit"),
		default_country_action: parseDefaultNetworkAction(input.defaultCountryAction, existing?.default_country_action ?? "inherit"),
		bot_policy_json: serializeRouteBotPolicy(input.botPolicy, existing?.bot_policy_json),
		network_privacy_policy_json: serializeRouteNetworkPrivacyPolicy(input.networkPrivacyPolicy, existing?.network_privacy_policy_json),
		crowdsec_policy_json: serializeRouteCrowdSecPolicy(input.crowdSecPolicy, existing?.crowdsec_policy_json),
		priority: integerValue(input.priority, "Priority", existing?.priority ?? 0, -100_000, 100_000),
		enabled: booleanValue(input.enabled, existing?.enabled === 1) ? 1 : 0,
		created_at: existing?.created_at ?? now,
		updated_at: now,
	};
}

/** Builds the row a save would write, after the same checks, without saving anything. */
export async function routePolicyRecordFromInput(siteId: string, input: RoutePolicyInput, existing?: RoutePolicyRecord): Promise<RoutePolicyRecord> {
	return await buildRecord(siteId, input, existing);
}

export async function createRoutePolicy(siteId: string, input: RoutePolicyInput): Promise<RoutePolicyRecord> {
	if (!(await repository.siteById(siteId))) throw new Error("Site not found");
	const policy = await buildRecord(siteId, input);
	await repository.insertRoutePolicy(policy);
	invalidateRoutePolicyCache(siteId);
	return policy;
}

export async function updateRoutePolicy(siteId: string, id: string, input: RoutePolicyInput): Promise<RoutePolicyRecord> {
	const existing = await repository.routePolicyById(id, siteId);
	if (!existing) throw new Error("Route policy not found");
	const policy = await buildRecord(siteId, input, existing);
	await repository.updateRoutePolicy(policy);
	staticAssetCache.purge({ siteId, routePolicyId: id });
	invalidateRoutePolicyCache(siteId);
	return policy;
}

export async function deleteRoutePolicy(siteId: string, id: string): Promise<void> {
	const existing = await repository.routePolicyById(id, siteId);
	if (!existing) throw new Error("Route policy not found");
	await repository.deleteRoutePolicy(id, siteId);
	staticAssetCache.purge({ siteId, routePolicyId: id });
	invalidateRoutePolicyCache(siteId);
	invalidateRouteNetworkPolicy(id);
}

/**
 * One way an origin can read a request path. An encoded slash is either text
 * inside its segment or a separator. An encoded backslash is text, a plain
 * character, or a separator. A ";" either belongs to its segment or starts a
 * path parameter that the origin drops before routing.
 */
export interface PathReading {
	slash: boolean;
	backslash: "text" | "character" | "separator";
	parameters: boolean;
}

const TEXT_READING: PathReading = { slash: false, backslash: "text", parameters: false };
const FILE_READING: PathReading = { slash: true, backslash: "character", parameters: false };
const KEY_READING: PathReading = { slash: true, backslash: "separator", parameters: true };

const ESCAPE_RUN = /(?:%[0-9a-f]{2})+/giu;
const ENCODED_SEPARATOR = /(%2f|%5c)/iu;

function decodeEscapeRun(run: string): string {
	const bytes = new Uint8Array(run.length / 3);
	for (let index = 0; index < bytes.length; index += 1) bytes[index] = Number.parseInt(run.slice(index * 3 + 1, index * 3 + 3), 16);
	let result = "";
	let index = 0;
	while (index < bytes.length) {
		const lead = bytes[index]!;
		const length = lead < 0x80 ? 1 : lead >= 0xc2 && lead <= 0xdf ? 2 : lead >= 0xe0 && lead <= 0xef ? 3 : lead >= 0xf0 && lead <= 0xf4 ? 4 : 0;
		let point = length === 1 ? lead : length === 2 ? lead & 0x1f : length === 3 ? lead & 0x0f : lead & 0x07;
		let valid = length > 0 && index + length <= bytes.length;
		for (let offset = 1; valid && offset < length; offset += 1) {
			const next = bytes[index + offset]!;
			if ((next & 0xc0) === 0x80) point = (point << 6) | (next & 0x3f);
			else valid = false;
		}
		if (length === 3 && (point < 0x800 || (point >= 0xd800 && point <= 0xdfff))) valid = false;
		if (length === 4 && (point < 0x10000 || point > 0x10ffff)) valid = false;
		if (valid) {
			result += String.fromCodePoint(point);
			index += length;
		} else {
			result += `%${lead.toString(16).toUpperCase().padStart(2, "0")}`;
			index += 1;
		}
	}
	return result;
}

function encodedSeparator(escape: string, reading: PathReading): string {
	if (escape.toUpperCase() === "%2F") return reading.slash ? "/" : "%2F";
	return reading.backslash === "text" ? "%5C" : reading.backslash === "character" ? "\\" : "/";
}

function decodePathEscapes(value: string, reading: PathReading): string {
	const decoded = value.includes("%")
		? value.replace(ESCAPE_RUN, (run) =>
				run
					.split(ENCODED_SEPARATOR)
					.map((part, index) => (index % 2 === 1 ? encodedSeparator(part, reading) : decodeEscapeRun(part)))
					.join(""),
			)
		: value;
	return reading.backslash === "separator" && decoded.includes("\\") ? decoded.replaceAll("\\", "/") : decoded;
}

function withoutParameters(pathname: string): string {
	return pathname
		.split("/")
		.map((segment) => {
			const cut = segment.indexOf(";");
			return cut < 0 ? segment : segment.slice(0, cut);
		})
		.join("/");
}

function readPath(pathname: string, reading: PathReading): string {
	const parameters = reading.parameters && pathname.includes(";");
	if (!parameters && !pathname.includes("%") && !pathname.includes("//") && !pathname.includes("/.")) return pathname;
	const decoded = decodePathEscapes(parameters ? withoutParameters(pathname) : pathname, reading);
	const segments: string[] = [];
	let directory = false;
	for (const segment of decoded.split("/")) {
		directory = false;
		if (segment === "" || segment === ".") {
			directory = true;
			continue;
		}
		if (segment === "..") {
			segments.pop();
			directory = true;
			continue;
		}
		segments.push(segment);
	}
	return `/${segments.join("/")}${directory && segments.length > 0 ? "/" : ""}`;
}

/**
 * The path a route policy is matched against. A request can spell one resource
 * many ways ("/%61dmin", "//admin", "/x/..%2fadmin"), so matching the raw path
 * lets a visitor step around a policy that the origin would still serve.
 *
 * Percent-escapes are decoded, repeated slashes are collapsed and dot segments
 * are resolved. An encoded slash or backslash stays encoded for a proxied origin,
 * which is how web servers commonly read it, and an encoded slash becomes a
 * separator for a static origin, which is how the built-in file server reads it.
 * The origin still receives the path exactly as the client sent it.
 */
export function policyPath(pathname: string, staticOrigin = false): string {
	return readPath(pathname, staticOrigin ? FILE_READING : TEXT_READING);
}

/** One key for every spelling of a path, for limits that are counted per path. */
export function rateLimitPath(pathname: string): string {
	const path = readPath(pathname, KEY_READING);
	return path.length > 1 && path.endsWith("/") ? path.slice(0, -1) : path;
}

const LITERAL = 0;
const STAR = 1;
const DOUBLE_STAR = 2;

interface PathMatcher {
	kinds: Uint8Array;
	codes: Uint16Array;
	subtree: boolean;
	literal: string | null;
}

function compilePathPattern(pattern: string, reading: PathReading): PathMatcher {
	const subtree = pattern.endsWith("/**");
	const kinds: number[] = [];
	const codes: number[] = [];
	let literal: string | null = "";
	for (const [index, chunk] of (subtree ? pattern.slice(0, -3) : pattern).split(/(\*+)/u).entries()) {
		if (index % 2 === 1) {
			kinds.push(chunk.length > 1 ? DOUBLE_STAR : STAR);
			codes.push(0);
			literal = null;
			continue;
		}
		const text = decodePathEscapes(chunk, reading);
		if (literal !== null) literal += text;
		for (let offset = 0; offset < text.length; offset += 1) {
			kinds.push(LITERAL);
			codes.push(text.charCodeAt(offset));
		}
	}
	return { kinds: Uint8Array.from(kinds), codes: Uint16Array.from(codes), subtree, literal };
}

/**
 * Walks the path once, tracking every position in the pattern that the text so
 * far can have reached. The work is bounded by path length times pattern length
 * whatever the pattern holds, which a backtracking regular expression is not.
 */
function pathMatcherAccepts(matcher: PathMatcher, path: string): boolean {
	const { kinds, codes, subtree, literal } = matcher;
	if (literal !== null) {
		if (path.length === literal.length || !subtree) return path === literal;
		return path.charCodeAt(literal.length) === 47 && path.startsWith(literal);
	}
	const end = kinds.length;
	let current = new Uint8Array(end + 1);
	let next = new Uint8Array(end + 1);
	current[0] = 1;
	for (let state = 0; state < end && kinds[state] !== LITERAL; state += 1) current[state + 1] = 1;
	for (let position = 0; position < path.length; position += 1) {
		const code = path.charCodeAt(position);
		if (subtree && current[end] === 1 && code === 47) return true;
		let alive = false;
		for (let state = 0; state < end; state += 1) {
			if (current[state] === 1) {
				if (kinds[state] === LITERAL) {
					if (codes[state] === code) next[state + 1] = 1;
				} else if (kinds[state] === DOUBLE_STAR || code !== 47) {
					next[state] = 1;
				}
			}
			if (next[state] === 1) {
				alive = true;
				if (kinds[state] !== LITERAL) next[state + 1] = 1;
			}
		}
		if (!alive && next[end] !== 1) return false;
		const spent = current;
		current = next;
		next = spent;
		next.fill(0);
	}
	return current[end] === 1;
}

const matcherCache = new Map<string, PathMatcher>();
const matcherKey = (pattern: string, reading: PathReading) => `${reading.slash ? "s" : "t"}${reading.backslash[0]}:${pattern}`;
const routePolicyCache = new Map<string, { expiresAt: number; policies: RoutePolicyRecord[] }>();
const ROUTE_POLICY_CACHE_TTL_MS = 5_000;

export function invalidateRoutePolicyCache(siteId: string): void {
	routePolicyCache.delete(siteId);
}

export function invalidateDeletedSiteRoutePolicies(siteId: string, patterns: string[]): void {
	routePolicyCache.delete(siteId);
	for (const pattern of patterns) {
		for (const slash of [false, true]) {
			for (const backslash of ["text", "character", "separator"] as const) matcherCache.delete(matcherKey(pattern, { slash, backslash, parameters: false }));
		}
	}
}

export function invalidateAllRoutePolicyCache(): void {
	routePolicyCache.clear();
}

async function policiesForSite(siteId: string): Promise<RoutePolicyRecord[]> {
	const cached = routePolicyCache.get(siteId);
	if (cached && cached.expiresAt > Date.now()) return cached.policies;
	const policies = await repository.routePolicies(siteId);
	routePolicyCache.set(siteId, { expiresAt: Date.now() + ROUTE_POLICY_CACHE_TTL_MS, policies });
	return policies;
}

export function pathPatternMatches(pattern: string, pathname: string, reading: PathReading = TEXT_READING): boolean {
	const key = matcherKey(pattern, reading);
	let matcher = matcherCache.get(key);
	if (!matcher) {
		matcher = compilePathPattern(pattern, reading);
		matcherCache.set(key, matcher);
	}
	return pathMatcherAccepts(matcher, pathname);
}

function specificity(policy: RoutePolicyRecord): number {
	const literal = policy.path_pattern.replaceAll("**", "").replaceAll("*", "").length;
	const methods = parseStoredMethods(policy);
	return literal * 100 + (methods.length ? 10 : 0) - (policy.path_pattern.includes("**") ? 2 : 0);
}

export function routePolicyMatches(policy: RoutePolicyRecord, method: string, pathname: string, reading: PathReading = TEXT_READING): boolean {
	if (policy.enabled !== 1) return false;
	const methods = parseStoredMethods(policy);
	if (methods.length > 0 && !methods.includes(method.toUpperCase())) return false;
	return pathPatternMatches(policy.path_pattern, pathname, reading);
}

export async function matchingRoutePolicy(
	siteId: string,
	method: string,
	pathname: string,
	reading: PathReading = TEXT_READING,
): Promise<RoutePolicyRecord | null> {
	const matches = (await policiesForSite(siteId)).filter((policy) => routePolicyMatches(policy, method, pathname, reading));
	matches.sort(
		(left, right) =>
			Number(right.priority) - Number(left.priority) || specificity(right) - specificity(left) || Number(left.created_at) - Number(right.created_at),
	);
	return matches[0] ?? null;
}

function siteChallengePolicy(site: SiteRecord): ChallengePolicyStep[] {
	return parseChallengePolicy(site.challenge_policy_json);
}

function siteReading(site: SiteRecord): PathReading {
	if (site.origin_type !== "static") return TEXT_READING;
	return loadBalancer.origins(site.id).every((origin) => origin.origin_type === "static") ? FILE_READING : TEXT_READING;
}

function alternativeReadings(pathname: string): PathReading[] {
	const slashes = /%2f/iu.test(pathname) ? [false, true] : [false];
	const backslashes = /%5c/iu.test(pathname) ? (["text", "separator"] as const) : (["text"] as const);
	const parameters = pathname.includes(";") ? [false, true] : [false];
	const readings: PathReading[] = [];
	for (const slash of slashes) {
		for (const backslash of backslashes) {
			for (const parameter of parameters) {
				if (slash || backslash !== "text" || parameter) readings.push({ slash, backslash, parameters: parameter });
			}
		}
	}
	return readings;
}

export async function resolveRoutePolicy(site: SiteRecord, method: string, pathname: string): Promise<ResolvedRoutePolicy> {
	const reading = siteReading(site);
	const policy = await matchingRoutePolicy(site.id, method, readPath(pathname, reading), reading);
	let ambiguousPath = false;
	if (reading === TEXT_READING) {
		for (const alternative of alternativeReadings(pathname)) {
			const other = await matchingRoutePolicy(site.id, method, readPath(pathname, alternative), alternative);
			if (other?.id !== policy?.id) ambiguousPath = true;
		}
	}
	const configuredMode = policy?.access_mode ?? "inherit";
	const accessMode = configuredMode === "inherit" ? (site.default_access_mode as SiteAccessMode) : configuredMode;
	return {
		policy,
		ambiguousPath,
		accessMode,
		challengePolicy: policy?.challenge_policy_json ? parseChallengePolicy(policy.challenge_policy_json) : siteChallengePolicy(site),
		websocket: resolveWebSocketPolicy(site, policy),
		http: resolveHttpPolicy(site, policy),
	};
}

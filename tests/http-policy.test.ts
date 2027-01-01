import { describe, expect, test } from "bun:test";
import type { RoutePolicyRecord, SiteRecord } from "../src/types.ts";
import {
	applyCorsResponseHeaders,
	applyHeaderPolicy,
	corsOptionsFromPolicy,
	hstsHeaderValue,
	isBodyCaptureActive,
	requestLimitViolation,
	resolveHttpPolicy,
	routeHttpPolicyView,
	serializeRouteHttpPolicy,
	serializeSiteHttpPolicy,
	siteHttpPolicyView,
	instanceBodyCaptureDefaults,
	instanceHeaderCaptureDefaults,
	instanceStaticCacheDefaults,
	isHeaderCaptureActive,
} from "../src/services/http-policy-service.ts";

const unlimited = {
	maxBodyBytes: 0,
	maxRequestTargetBytes: 0,
	maxHeaderBytes: 0,
	maxHeaderCount: 0,
	maxInputFields: 0,
	maxMultipartParts: 0,
	maxInputNestingDepth: 0,
};

function site(httpPolicy?: string | null): SiteRecord {
	return {
		id: "site_http_policy",
		name: "HTTP policy",
		public_host: "http.example.test",
		origin_url: "http://127.0.0.1:8080",
		origin_signing_secret: "test-signing-secret-that-is-at-least-32-characters",
		ip_extraction_preset: "direct",
		enabled: 1,
		session_ttl_seconds: 3_600,
		challenge_policy_json: "[]",
		challenge_auto_ban_enabled: 0,
		challenge_auto_ban_max_failures: 5,
		challenge_auto_ban_seconds: 3_600,
		default_access_mode: "bypass",
		event_retention_days: 7,
		default_ip_action: "inherit",
		default_country_action: "inherit",
		error_response_mode: "json",
		error_html_template: "",
		error_json_fields_json: "[]",
		challenge_html_template: "",
		http_policy_json: httpPolicy,
		created_at: 1,
		updated_at: 1,
	};
}

function route(httpPolicy?: string | null): RoutePolicyRecord {
	return {
		id: "route_http_policy",
		site_id: "site_http_policy",
		name: "Upload route",
		path_pattern: "/upload/**",
		methods_json: '["POST"]',
		access_mode: "inherit",
		challenge_policy_json: null,
		rate_limit_enabled: 0,
		rate_limit_algorithm: "sliding-window",
		rate_limit_window_ms: 60_000,
		rate_limit_max: 120,
		rate_limit_refill_rate: 10,
		rate_limit_refill_interval_ms: 1_000,
		rate_limit_precision_ms: 100,
		rate_limit_key_mode: "ip",
		rate_limit_key_header: null,
		rate_limit_scope: "policy",
		http_policy_json: httpPolicy,
		priority: 0,
		enabled: 1,
		created_at: 1,
		updated_at: 1,
	};
}

describe("HTTP header and request-limit policies", () => {
	test("defaults sites to no header changes and unlimited requests", () => {
		const { maxEntries: _maxEntries, maxBytes: _maxBytes, instanceMaxObjectBytes: _instanceMaxObjectBytes, ...cache } = instanceStaticCacheDefaults();
		const { instanceMaxBytesCeiling: _instanceMaxBytesCeiling, ...bodyCapture } = instanceBodyCaptureDefaults();
		const headerCapture = instanceHeaderCaptureDefaults();
		expect(siteHttpPolicyView(site(null))).toEqual({
			requestHeaders: { set: [], remove: [] },
			responseHeaders: { set: [], remove: [] },
			limits: unlimited,
			blockedMultipartFields: [],
			cache,
			protection: { mode: "monitor", rulesetId: "default", excludedRuleIds: [] },
			banDurations: { low: 0, medium: 600, high: 3_600, critical: 86_400 },
			bandwidthLimit: { enabled: false, maxBytes: 50 * 1_024 * 1_024, windowSeconds: 60, banSeconds: 3_600 },
			speedLimit: { downloadMbps: 0, uploadMbps: 0, totalDownloadMbps: 0, totalUploadMbps: 0 },
			bodyCapture,
			headerCapture,
			cors: {
				mode: "disabled",
				allowedOrigins: [],
				allowedMethods: ["GET", "HEAD", "POST"],
				allowedHeaders: ["content-type", "authorization"],
				exposedHeaders: [],
				allowCredentials: false,
				maxAgeSeconds: 86_400,
			},
			hsts: { mode: "disabled", maxAgeSeconds: 15_552_000, includeSubDomains: false, preload: false },
		});
	});

	test("inherits managed protection while adding route exclusions", () => {
		const sitePolicy = serializeSiteHttpPolicy({ protection: { mode: "monitor", excludedRuleIds: ["BG-CORE-1001"] } });
		const routePolicy = serializeRouteHttpPolicy({ protection: { mode: "block", excludedRuleIds: ["BG-CORE-2002"] } });
		expect(resolveHttpPolicy(site(sitePolicy), route(routePolicy)).protection).toEqual({
			mode: "block",
			rulesetId: "default",
			excludedRuleIds: ["BG-CORE-1001", "BG-CORE-2002"],
		});
		expect(() => serializeSiteHttpPolicy({ protection: { mode: "enforce" } })).toThrow("Managed protection mode");
	});

	test("bandwidth limit falls back to site values and uses the route policy ID as scope", () => {
		const sitePolicy = serializeSiteHttpPolicy({ bandwidthLimit: { enabled: true, maxBytes: 1_000, windowSeconds: 30, banSeconds: 900 } });
		const resolvedSiteOnly = resolveHttpPolicy(site(sitePolicy), null);
		expect(resolvedSiteOnly.bandwidthLimit).toEqual({ enabled: true, maxBytes: 1_000, windowSeconds: 30, banSeconds: 900, scopeId: "site_http_policy" });

		const routePolicy = serializeRouteHttpPolicy({ bandwidthLimit: { maxBytes: 2_000 } });
		const resolved = resolveHttpPolicy(site(sitePolicy), route(routePolicy));
		expect(resolved.bandwidthLimit).toEqual({ enabled: true, maxBytes: 2_000, windowSeconds: 30, banSeconds: 900, scopeId: "route_http_policy" });
	});

	test("inherits cache defaults while allowing safe route overrides", () => {
		const sitePolicy = serializeSiteHttpPolicy({ cache: { mode: "enabled", ttlSeconds: 7_200, maxObjectBytes: 10_000, extensions: [".css", ".png"] } });
		const routePolicy = serializeRouteHttpPolicy({ cache: { mode: "enabled", ttlSeconds: 300, extensions: [".css"] } });
		const resolved = resolveHttpPolicy(site(sitePolicy), route(routePolicy));
		expect(resolved.cache).toEqual({ mode: "enabled", ttlSeconds: 300, maxObjectBytes: 10_000, extensions: [".css"] });
		expect(() => serializeSiteHttpPolicy({ cache: { mode: "enabled", extensions: ["css"] } })).toThrow("Invalid static cache extension");
	});

	test("inherits site limits and lets route rules take precedence", () => {
		const sitePolicy = serializeSiteHttpPolicy({
			requestHeaders: { set: [{ name: "x-application", value: "site" }], remove: ["x-remove"] },
			responseHeaders: { set: [{ name: "x-frame-options", value: "DENY" }], remove: [] },
			limits: { maxBodyBytes: 10_000, maxRequestTargetBytes: 2_048, maxHeaderBytes: 4_096 },
		});
		const routePolicy = serializeRouteHttpPolicy({
			requestHeaders: { set: [{ name: "X-Application", value: "route" }], remove: [] },
			responseHeaders: { set: [], remove: ["x-frame-options"] },
			limits: { maxBodyBytes: 2_000 },
		});
		const resolved = resolveHttpPolicy(site(sitePolicy), route(routePolicy));

		expect(resolved.requestHeaders).toEqual({ set: [{ name: "x-application", value: "route" }], remove: ["x-remove"] });
		expect(resolved.responseHeaders).toEqual({ set: [], remove: ["x-frame-options"] });
		expect(resolved.limits).toEqual({ ...unlimited, maxBodyBytes: 2_000, maxRequestTargetBytes: 2_048, maxHeaderBytes: 4_096 });
	});

	test("keeps route limits nullable and supports an explicit unlimited override", () => {
		const policy = routeHttpPolicyView(route(serializeRouteHttpPolicy({ limits: { maxBodyBytes: 0 } })));
		expect(policy.limits).toEqual({
			maxBodyBytes: 0,
			maxRequestTargetBytes: null,
			maxHeaderBytes: null,
			maxHeaderCount: null,
			maxInputFields: null,
			maxMultipartParts: null,
			maxInputNestingDepth: null,
		});
	});

	test("preserves omitted fields during partial updates", () => {
		const existing = serializeSiteHttpPolicy({
			requestHeaders: { set: [{ name: "x-existing", value: "yes" }], remove: [] },
			limits: { maxBodyBytes: 100 },
		});
		const updated = serializeSiteHttpPolicy({ limits: { maxHeaderBytes: 200 } }, existing);
		const view = siteHttpPolicyView(site(updated));
		expect(view.requestHeaders.set).toEqual([{ name: "x-existing", value: "yes" }]);
		expect(view.limits).toEqual({ ...unlimited, maxBodyBytes: 100, maxHeaderBytes: 200 });
	});

	test("rejects changes to proxy-owned request headers", () => {
		expect(() => serializeSiteHttpPolicy({ requestHeaders: { set: [{ name: "X-Forwarded-For", value: "attacker" }], remove: [] } })).toThrow(
			"managed by BurrowGate",
		);
		expect(() => serializeRouteHttpPolicy({ requestHeaders: { set: [{ name: "X-BurrowGate-Verified", value: "true" }], remove: [] } })).toThrow(
			"managed by BurrowGate",
		);
	});

	test("applies set and remove operations", () => {
		const headers = new Headers({ "x-remove": "old", "x-keep": "yes" });
		applyHeaderPolicy(headers, { set: [{ name: "x-added", value: "new" }], remove: ["x-remove"] });
		expect(headers.get("x-added")).toBe("new");
		expect(headers.has("x-remove")).toBe(false);
		expect(headers.get("x-keep")).toBe("yes");
	});

	test("reports target, header, and declared body violations", () => {
		expect(requestLimitViolation(new Request("https://example.test/too-long"), { ...unlimited, maxRequestTargetBytes: 4 })?.status).toBe(414);
		expect(
			requestLimitViolation(new Request("https://example.test/", { headers: { "x-large": "1234567890" } }), { ...unlimited, maxHeaderBytes: 8 })?.status,
		).toBe(431);
		expect(
			requestLimitViolation(new Request("https://example.test/upload", { method: "POST", headers: { "content-length": "101" } }), {
				...unlimited,
				maxBodyBytes: 100,
			})?.status,
		).toBe(413);
	});
});

describe("body capture policy", () => {
	test("defaults to disabled with low byte caps and no expiration", () => {
		const view = siteHttpPolicyView(site(null));
		expect(view.bodyCapture.mode).toBe("disabled");
		expect(view.bodyCapture.expiresAt).toBeNull();
		expect(view.bodyCapture.maxRequestBytes).toBeGreaterThan(0);
		expect(view.bodyCapture.maxResponseBytes).toBeGreaterThan(0);
	});

	test("lets a route enable capture and override sizes while inheriting others", () => {
		const sitePolicy = serializeSiteHttpPolicy({
			bodyCapture: { mode: "disabled", maxRequestBytes: 2_048, maxResponseBytes: 8_192, expiresAt: null },
		});
		const routePolicy = serializeRouteHttpPolicy({ bodyCapture: { mode: "enabled", maxRequestBytes: 512 } });
		const resolved = resolveHttpPolicy(site(sitePolicy), route(routePolicy));
		expect(resolved.bodyCapture.mode).toBe("enabled");
		expect(resolved.bodyCapture.maxRequestBytes).toBe(512);
		expect(resolved.bodyCapture.maxResponseBytes).toBe(8_192);
	});

	test("clamps configured sizes to the instance-wide ceiling", () => {
		const ceiling = instanceBodyCaptureDefaults().instanceMaxBytesCeiling;
		const sitePolicy = serializeSiteHttpPolicy({
			bodyCapture: { mode: "enabled", maxRequestBytes: ceiling, maxResponseBytes: ceiling, expiresAt: null },
		});
		const resolved = resolveHttpPolicy(site(sitePolicy));
		expect(resolved.bodyCapture.maxRequestBytes).toBeLessThanOrEqual(ceiling);
		expect(resolved.bodyCapture.maxResponseBytes).toBeLessThanOrEqual(ceiling);
	});

	test("route without an override inherits the site's expiration", () => {
		const expiresAt = Date.now() + 3_600_000;
		const sitePolicy = serializeSiteHttpPolicy({ bodyCapture: { mode: "enabled", expiresAt } });
		const resolved = resolveHttpPolicy(site(sitePolicy), route(serializeRouteHttpPolicy({})));
		expect(resolved.bodyCapture.expiresAt).toBe(expiresAt);
	});

	test("rejects an invalid mode", () => {
		expect(() => serializeSiteHttpPolicy({ bodyCapture: { mode: "sometimes" } })).toThrow("Body capture mode");
		expect(() => serializeRouteHttpPolicy({ bodyCapture: { mode: "sometimes" } })).toThrow("Body capture mode");
	});

	test("defaults content types to a broad text-based list and lets an admin narrow it to just JSON", () => {
		const view = siteHttpPolicyView(site(null));
		expect(view.bodyCapture.contentTypes).toContain("application/json");
		expect(view.bodyCapture.contentTypes).toContain("text/html");

		const narrowed = serializeSiteHttpPolicy({ bodyCapture: { contentTypes: "application/json" } });
		expect(siteHttpPolicyView(site(narrowed)).bodyCapture.contentTypes).toEqual(["application/json"]);
	});

	test("a route can narrow content types independently of the site while inheriting sizes", () => {
		const sitePolicy = serializeSiteHttpPolicy({ bodyCapture: { mode: "enabled", contentTypes: "application/json, text/plain" } });
		const routePolicy = serializeRouteHttpPolicy({ bodyCapture: { contentTypes: "application/json" } });
		const resolved = resolveHttpPolicy(site(sitePolicy), route(routePolicy));
		expect(resolved.bodyCapture.contentTypes).toEqual(["application/json"]);
	});

	test("a route without its own content types inherits the site's list", () => {
		const sitePolicy = serializeSiteHttpPolicy({ bodyCapture: { contentTypes: "application/json" } });
		const resolved = resolveHttpPolicy(site(sitePolicy), route(serializeRouteHttpPolicy({})));
		expect(resolved.bodyCapture.contentTypes).toEqual(["application/json"]);
	});

	test("accepts the * wildcard for any text-based content type", () => {
		const view = siteHttpPolicyView(site(serializeSiteHttpPolicy({ bodyCapture: { contentTypes: "*" } })));
		expect(view.bodyCapture.contentTypes).toEqual(["*"]);
	});

	test("rejects binary or malformed content types", () => {
		expect(() => serializeSiteHttpPolicy({ bodyCapture: { contentTypes: "image/png" } })).toThrow("text-based content types");
		expect(() => serializeSiteHttpPolicy({ bodyCapture: { contentTypes: "not-a-content-type" } })).toThrow("text-based content types");
	});
});

describe("header capture policy", () => {
	test("defaults to disabled with auth redaction on", () => {
		const view = siteHttpPolicyView(site(null));
		expect(view.headerCapture.mode).toBe("disabled");
		expect(view.headerCapture.redactAuthHeaders).toBe(true);
		expect(view.headerCapture.redactedHeaders).toEqual([]);
		expect(view.headerCapture.expiresAt).toBeNull();
	});

	test("lets a route enable capture and override redaction while inheriting the extra redacted list", () => {
		const sitePolicy = serializeSiteHttpPolicy({ headerCapture: { mode: "disabled", redactedHeaders: "x-api-key" } });
		const routePolicy = serializeRouteHttpPolicy({ headerCapture: { mode: "enabled", redactAuthHeaders: false } });
		const resolved = resolveHttpPolicy(site(sitePolicy), route(routePolicy));
		expect(resolved.headerCapture.mode).toBe("enabled");
		expect(resolved.headerCapture.redactAuthHeaders).toBe(false);
		expect(resolved.headerCapture.redactedHeaders).toEqual(["x-api-key"]);
	});

	test("route without an override inherits the site's expiration", () => {
		const expiresAt = Date.now() + 3_600_000;
		const sitePolicy = serializeSiteHttpPolicy({ headerCapture: { mode: "enabled", expiresAt } });
		const resolved = resolveHttpPolicy(site(sitePolicy), route(serializeRouteHttpPolicy({})));
		expect(resolved.headerCapture.expiresAt).toBe(expiresAt);
	});

	test("rejects an invalid mode", () => {
		expect(() => serializeSiteHttpPolicy({ headerCapture: { mode: "sometimes" } })).toThrow("Header capture mode");
		expect(() => serializeRouteHttpPolicy({ headerCapture: { mode: "sometimes" } })).toThrow("Header capture mode");
	});

	test("normalizes redacted header names to lowercase and rejects invalid tokens", () => {
		const view = siteHttpPolicyView(site(serializeSiteHttpPolicy({ headerCapture: { redactedHeaders: "X-Api-Key, X-Internal-Token" } })));
		expect(view.headerCapture.redactedHeaders).toEqual(["x-api-key", "x-internal-token"]);
		expect(() => serializeSiteHttpPolicy({ headerCapture: { redactedHeaders: "bad@header" } })).toThrow();
	});
});

describe("CORS policy", () => {
	test("defaults to disabled with no allowed origins", () => {
		const view = siteHttpPolicyView(site(null));
		expect(view.cors.mode).toBe("disabled");
		expect(view.cors.allowedOrigins).toEqual([]);
	});

	test("rejects a wildcard origin combined with credentials", () => {
		expect(() => serializeSiteHttpPolicy({ cors: { allowedOrigins: "*", allowCredentials: true } })).toThrow("credentials");
		expect(() => serializeRouteHttpPolicy({ cors: { allowedOrigins: "*", allowCredentials: true } })).toThrow("credentials");
	});

	test("rejects mixing a wildcard with specific origins", () => {
		expect(() => serializeSiteHttpPolicy({ cors: { allowedOrigins: "*, https://app.example.com" } })).toThrow("mix");
	});

	test("rejects an invalid origin", () => {
		expect(() => serializeSiteHttpPolicy({ cors: { allowedOrigins: "not-an-origin" } })).toThrow("Invalid CORS origin");
	});

	test("normalizes methods to uppercase and headers to lowercase", () => {
		const view = siteHttpPolicyView(site(serializeSiteHttpPolicy({ cors: { allowedMethods: "get, post", allowedHeaders: "X-Api-Key" } })));
		expect(view.cors.allowedMethods).toEqual(["GET", "POST"]);
		expect(view.cors.allowedHeaders).toEqual(["x-api-key"]);
	});

	test("rejects an exposed header that BurrowGate manages", () => {
		expect(() => serializeSiteHttpPolicy({ cors: { exposedHeaders: "set-cookie" } })).toThrow("cannot expose");
		expect(() => serializeSiteHttpPolicy({ cors: { exposedHeaders: "x-burrowgate-request-id" } })).toThrow("cannot expose");
	});

	test("a route can enable CORS with its own allowed origins while inheriting the mode is not required", () => {
		const sitePolicy = serializeSiteHttpPolicy({ cors: { mode: "disabled" } });
		const routePolicy = serializeRouteHttpPolicy({ cors: { mode: "enabled", allowedOrigins: "https://app.example.com" } });
		const resolved = resolveHttpPolicy(site(sitePolicy), route(routePolicy));
		expect(resolved.cors.mode).toBe("enabled");
		expect(resolved.cors.allowedOrigins).toEqual(["https://app.example.com"]);
	});

	test("a route left on inherit follows the site's CORS policy", () => {
		const sitePolicy = serializeSiteHttpPolicy({ cors: { mode: "enabled", allowedOrigins: "https://app.example.com" } });
		const resolved = resolveHttpPolicy(site(sitePolicy), route(serializeRouteHttpPolicy({})));
		expect(resolved.cors.mode).toBe("enabled");
		expect(resolved.cors.allowedOrigins).toEqual(["https://app.example.com"]);
	});

	test("corsOptionsFromPolicy maps a wildcard origin to the string literal", () => {
		expect(corsOptionsFromPolicy({ ...siteHttpPolicyView(site(null)).cors, allowedOrigins: ["*"] }).origin).toBe("*");
		expect(corsOptionsFromPolicy({ ...siteHttpPolicyView(site(null)).cors, allowedOrigins: ["https://app.example.com"] }).origin).toEqual([
			"https://app.example.com",
		]);
	});

	test("applyCorsResponseHeaders does nothing when disabled or the origin is not allowed", () => {
		const policy = siteHttpPolicyView(site(serializeSiteHttpPolicy({ cors: { mode: "enabled", allowedOrigins: "https://app.example.com" } }))).cors;
		const disabledHeaders = new Headers();
		applyCorsResponseHeaders(disabledHeaders, new Request("https://http.example.test/", { headers: { origin: "https://app.example.com" } }), {
			...policy,
			mode: "disabled",
		});
		expect(disabledHeaders.has("access-control-allow-origin")).toBe(false);

		const deniedHeaders = new Headers();
		applyCorsResponseHeaders(deniedHeaders, new Request("https://http.example.test/", { headers: { origin: "https://evil.example.com" } }), policy);
		expect(deniedHeaders.has("access-control-allow-origin")).toBe(false);
	});

	test("applyCorsResponseHeaders echoes an allowed origin and appends Vary", () => {
		const policy = siteHttpPolicyView(
			site(serializeSiteHttpPolicy({ cors: { mode: "enabled", allowedOrigins: "https://app.example.com", allowCredentials: true } })),
		).cors;
		const headers = new Headers({ vary: "Accept-Encoding" });
		applyCorsResponseHeaders(headers, new Request("https://http.example.test/", { headers: { origin: "https://app.example.com" } }), policy);
		expect(headers.get("access-control-allow-origin")).toBe("https://app.example.com");
		expect(headers.get("access-control-allow-credentials")).toBe("true");
		expect(headers.get("vary")).toBe("Accept-Encoding, Origin");
	});

	test("applyCorsResponseHeaders uses the bare wildcard only without credentials", () => {
		const policy = siteHttpPolicyView(site(serializeSiteHttpPolicy({ cors: { mode: "enabled", allowedOrigins: "*" } }))).cors;
		const headers = new Headers();
		applyCorsResponseHeaders(headers, new Request("https://http.example.test/", { headers: { origin: "https://anyone.example.com" } }), policy);
		expect(headers.get("access-control-allow-origin")).toBe("*");
		expect(headers.has("vary")).toBe(false);
	});
});

describe("HSTS policy", () => {
	test("defaults to disabled", () => {
		expect(siteHttpPolicyView(site(null)).hsts.mode).toBe("disabled");
	});

	test("is site-only and has no route override", () => {
		const sitePolicy = serializeSiteHttpPolicy({ hsts: { mode: "enabled", maxAgeSeconds: 3_600 } });
		const resolved = resolveHttpPolicy(site(sitePolicy), route(serializeRouteHttpPolicy({})));
		expect(resolved.hsts.mode).toBe("enabled");
		expect(resolved.hsts.maxAgeSeconds).toBe(3_600);
	});

	test("rejects preload without include subdomains", () => {
		expect(() => serializeSiteHttpPolicy({ hsts: { preload: true, maxAgeSeconds: 31_536_000 } })).toThrow("preload");
	});

	test("rejects preload with too short a max age", () => {
		expect(() => serializeSiteHttpPolicy({ hsts: { preload: true, includeSubDomains: true, maxAgeSeconds: 1_000 } })).toThrow("preload");
	});

	test("accepts preload with include subdomains and a year-plus max age", () => {
		const view = siteHttpPolicyView(
			site(serializeSiteHttpPolicy({ hsts: { mode: "enabled", preload: true, includeSubDomains: true, maxAgeSeconds: 31_536_000 } })),
		);
		expect(view.hsts.preload).toBe(true);
	});

	test("hstsHeaderValue formats the directive", () => {
		expect(hstsHeaderValue({ mode: "enabled", maxAgeSeconds: 3_600, includeSubDomains: false, preload: false })).toBe("max-age=3600");
		expect(hstsHeaderValue({ mode: "enabled", maxAgeSeconds: 31_536_000, includeSubDomains: true, preload: true })).toBe(
			"max-age=31536000; includeSubDomains; preload",
		);
	});
});

describe("isBodyCaptureActive", () => {
	test("is false when disabled even without an expiration", () => {
		expect(isBodyCaptureActive({ mode: "disabled", maxRequestBytes: 4_096, maxResponseBytes: 4_096, expiresAt: null, contentTypes: [] })).toBe(false);
	});

	test("is true when enabled with no expiration", () => {
		expect(isBodyCaptureActive({ mode: "enabled", maxRequestBytes: 4_096, maxResponseBytes: 4_096, expiresAt: null, contentTypes: [] })).toBe(true);
	});

	test("is true when enabled and the expiration is in the future", () => {
		expect(isBodyCaptureActive({ mode: "enabled", maxRequestBytes: 4_096, maxResponseBytes: 4_096, expiresAt: Date.now() + 60_000, contentTypes: [] })).toBe(
			true,
		);
	});

	test("is false once the expiration has passed", () => {
		expect(isBodyCaptureActive({ mode: "enabled", maxRequestBytes: 4_096, maxResponseBytes: 4_096, expiresAt: Date.now() - 1_000, contentTypes: [] })).toBe(
			false,
		);
	});
});

describe("isHeaderCaptureActive", () => {
	test("is false when disabled even without an expiration", () => {
		expect(isHeaderCaptureActive({ mode: "disabled", redactAuthHeaders: true, redactedHeaders: [], expiresAt: null })).toBe(false);
	});

	test("is true when enabled with no expiration", () => {
		expect(isHeaderCaptureActive({ mode: "enabled", redactAuthHeaders: true, redactedHeaders: [], expiresAt: null })).toBe(true);
	});

	test("is false once the expiration has passed", () => {
		expect(isHeaderCaptureActive({ mode: "enabled", redactAuthHeaders: true, redactedHeaders: [], expiresAt: Date.now() - 1_000 })).toBe(false);
	});
});

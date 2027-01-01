import { describe, expect, test } from "bun:test";
import { repository, type SiteTemplateChange } from "../src/db/repository.ts";
import { addAsnRule, addCountryRule, addIpRule } from "../src/services/ip-rule-service.ts";
import { addRouteCountryRule, addRouteIpRule } from "../src/services/route-ip-rule-service.ts";
import { createRoutePolicy, routePolicyView } from "../src/services/route-policy-service.ts";
import { isEncryptedSecret } from "../src/services/secret-encryption-service.ts";
import { createSite, siteView } from "../src/services/site-service.ts";
import {
	SITE_TEMPLATE_FORMAT,
	SITE_TEMPLATE_VERSION,
	applySiteTemplate,
	createSiteFromTemplate,
	exportSiteTemplate,
	reviewSiteTemplate,
	type SiteTemplate,
} from "../src/services/site-template-service.ts";
import { APP_VERSION } from "../src/ui/layout.ts";

const TURNSTILE_KEYS = { siteKey: "0x4AAAAAAA-site-key", secretKey: "0x4AAAAAAA-secret-key" };

function host(): string {
	return `template-${crypto.randomUUID().slice(0, 8)}.test`;
}

function copy<T>(value: T): T {
	return JSON.parse(JSON.stringify(value)) as T;
}

async function sourceSite(): Promise<{ siteId: string; host: string; routeId: string; signingSecret: string }> {
	const publicHost = host();
	const { site } = await createSite({
		name: "Wiki",
		publicHost,
		originUrl: "https://wiki-origin.test:8443",
		originSigningSecret: "source-signing-secret-that-stays-private-0123456789",
		sessionTtlSeconds: 7_200,
		challengePolicy: [
			{ provider: "pow-sha256", config: { difficulty: 18 } },
			{ provider: "turnstile", config: { ...TURNSTILE_KEYS, theme: "dark" } },
		],
		healthCheck: { enabled: true, path: "/healthz", alerts: { webhookUrl: "https://hooks.test/alert", webhookSecret: "webhook-secret" } },
		http: {
			requestHeaders: {
				set: [
					{ name: "X-App", value: "wiki" },
					{ name: "Authorization", value: "Bearer origin-token" },
				],
				remove: ["X-Powered-By"],
			},
			responseHeaders: { set: [{ name: "X-Frame-Options", value: "DENY" }], remove: [] },
			speedLimit: { downloadMbps: 8, uploadMbps: 2 },
			bodyCapture: { mode: "enabled" },
		},
	});
	const route = await createRoutePolicy(site.id, {
		name: "Uploads",
		pathPattern: "/upload/*",
		methods: ["POST", "PUT"],
		accessMode: "challenge",
		challengePolicy: [{ provider: "turnstile", config: { ...TURNSTILE_KEYS } }],
		rateLimitEnabled: true,
		rateLimitMax: 30,
		priority: 20,
		http: { speedLimit: { uploadMbps: 1 }, requestHeaders: { set: [{ name: "X-Api-Key", value: "route-secret" }], remove: [] } },
	});
	await createRoutePolicy(site.id, { name: "Public assets", pathPattern: "/assets/*", accessMode: "bypass", priority: 10 });
	await addCountryRule(site.id, "KP", "block", "No service", null);
	await addCountryRule(site.id, "SI", "block", "Temporary", Date.now() + 3_600_000);
	await addAsnRule(site.id, 64_500, "challenge", "Hosting provider", null);
	await addIpRule(site.id, "203.0.113.7", "allow", "Office", null);
	await addIpRule(site.id, "198.51.100.9", "block", "Automatic ban", null, "managed-rule-1");
	await addRouteCountryRule(route.id, "RU", "block", "", null);
	await addRouteIpRule(route.id, "192.0.2.0/24", "allow", "Partner", null);
	return { siteId: site.id, host: publicHost, routeId: route.id, signingSecret: site.origin_signing_secret };
}

describe("site template export", () => {
	test("carries settings, route policies and permanent rules without anything that belongs to one instance", async () => {
		const source = await sourceSite();
		const { template, omitted } = await exportSiteTemplate(source.siteId, { description: "Wiki behind a login" });
		const text = JSON.stringify(template);

		expect(template.format).toBe(SITE_TEMPLATE_FORMAT);
		expect(template.version).toBe(SITE_TEMPLATE_VERSION);
		expect(template.burrowgateVersion).toBe(APP_VERSION);
		expect(template.name).toBe("Wiki");
		expect(template.description).toBe("Wiki behind a login");

		for (const secret of [
			source.host,
			source.siteId,
			source.routeId,
			"wiki-origin.test",
			"source-signing-secret",
			TURNSTILE_KEYS.siteKey,
			TURNSTILE_KEYS.secretKey,
			"origin-token",
			"route-secret",
			"hooks.test",
			"webhook-secret",
			"203.0.113.7",
			"192.0.2.0",
			"198.51.100.9",
			"bodyCapture",
			"headerCapture",
		]) {
			expect(text).not.toContain(secret);
		}
		expect(text).not.toMatch(/bg-enc|\$argon2/u);

		expect(template.site.sessionTtlSeconds).toBe(7_200);
		expect(template.site.challengePolicy).toEqual([
			{ provider: "pow-sha256", config: { difficulty: 18 } },
			{ provider: "turnstile", config: { theme: "dark" } },
		]);
		expect((template.site.healthCheck as Record<string, unknown>).path).toBe("/healthz");
		expect(template.site.healthCheck).not.toHaveProperty("alerts");
		const http = template.site.http as { requestHeaders: { set: unknown[]; remove: string[] }; speedLimit: { downloadMbps: number } };
		expect(http.requestHeaders).toEqual({ set: [{ name: "x-app", value: "wiki" }], remove: ["x-powered-by"] });
		expect(http.speedLimit.downloadMbps).toBe(8);
		expect(template.site.errorResponse).not.toHaveProperty("htmlTemplate");

		expect(template.routes.map((route) => route.name).sort()).toEqual(["Public assets", "Uploads"]);
		const uploads = template.routes.find((route) => route.name === "Uploads")!;
		expect(uploads.challengePolicy).toEqual([{ provider: "turnstile", config: {} }]);
		expect(uploads.rules).toEqual({ country: [{ country: "RU", action: "block", reason: "" }], asn: [] });
		expect(uploads).not.toHaveProperty("id");

		expect(template.rules).toEqual({
			country: [{ country: "KP", action: "block", reason: "No service" }],
			asn: [{ asn: 64_500, action: "challenge", reason: "Hosting provider" }],
		});
		expect(omitted.some((entry) => entry.includes("turnstile"))).toBe(true);
		expect(omitted.some((entry) => entry.includes("site request header authorization"))).toBe(true);
		expect(omitted.some((entry) => entry.includes("route policy Uploads request header x-api-key"))).toBe(true);
		expect(omitted).toContain("1 temporary or automatic rule");
		expect(omitted.some((entry) => entry.includes("2 IP rules"))).toBe(true);
	});

	test("includes permanent manual IP rules only when asked", async () => {
		const source = await sourceSite();
		const { template, omitted } = await exportSiteTemplate(source.siteId, { includeIpRules: true });
		expect(template.rules.ip).toEqual([{ cidr: "203.0.113.7", action: "allow", reason: "Office" }]);
		expect(template.routes.find((route) => route.name === "Uploads")!.rules.ip).toEqual([{ cidr: "192.0.2.0/24", action: "allow", reason: "Partner" }]);
		expect(JSON.stringify(template)).not.toContain("198.51.100.9");
		expect(omitted.some((entry) => entry.includes("IP rules were not selected"))).toBe(false);
		expect(omitted).toContain("2 temporary or automatic rules");
	});

	test("refuses an unknown site", async () => {
		expect(exportSiteTemplate("site_missing")).rejects.toThrow("Site not found");
	});
});

describe("site template as a new site", () => {
	test("a site made from its own template exports the same template again", async () => {
		const source = await sourceSite();
		const { template } = await exportSiteTemplate(source.siteId, { includeIpRules: true });
		const publicHost = host();
		const created = await createSiteFromTemplate(
			copy(template),
			{ name: "Copy", publicHost, originUrl: "https://copy-origin.test" },
			{ turnstile: TURNSTILE_KEYS },
		);

		expect(created.site.id).not.toBe(source.siteId);
		expect(created.site.public_host).toBe(publicHost);
		expect(created.site.origin_url).toBe("https://copy-origin.test");
		expect(created.site.enabled).toBe(1);
		expect((await repository.siteById(created.site.id))!.enabled).toBe(1);
		expect(created.generatedSigningSecret).toBeTruthy();
		expect(created.site.origin_signing_secret).not.toBe(source.signingSecret);
		expect(created.result).toEqual({ routesAdded: 2, routesUpdated: 0, routesRemoved: 0, rulesAdded: 5, rulesRemoved: 0 });

		const again = await exportSiteTemplate(created.site.id, { includeIpRules: true });
		expect({ ...again.template, name: "Wiki" }).toEqual(template);

		const chain = siteView((await repository.siteById(created.site.id))!).challengePolicy;
		expect(chain[1]!.config.siteKey).toBe(TURNSTILE_KEYS.siteKey);
		expect(isEncryptedSecret(String(chain[1]!.config.secretKey))).toBe(true);
	});

	test("leaves out a challenge that needs keys when none are entered", async () => {
		const source = await sourceSite();
		const { template } = await exportSiteTemplate(source.siteId);
		const review = await reviewSiteTemplate(copy(template), null);
		expect(review.conflicts).toEqual([]);
		expect(review.changes).toBeNull();
		expect(review.setup).toEqual([{ provider: "turnstile", keys: ["siteKey", "secretKey"], usedBy: ["The site", "Route policy Uploads"], existing: false }]);
		expect(review.notes).toEqual([]);
		expect(review.counts).toEqual({ routes: 2, ipRules: 0, countryRules: 2, asnRules: 1 });

		const created = await createSiteFromTemplate(copy(template), { publicHost: host(), originUrl: "https://origin.test" });
		expect(created.notes).toEqual(["The turnstile challenge was left out, because it needs your own keys."]);
		expect(created.site.name).toBe("Wiki");
		expect(siteView(created.site).challengePolicy).toEqual([{ provider: "pow-sha256", config: { difficulty: 18 } }]);
		const uploads = (await repository.routePolicies(created.site.id)).find((route) => route.name === "Uploads")!;
		expect(routePolicyView(uploads).challengePolicy).toBeNull();
	});

	test("falls back to proof of work when every step needs keys", async () => {
		const template = { format: SITE_TEMPLATE_FORMAT, version: 1, site: { challengePolicy: [{ provider: "turnstile", config: {} }] } };
		const review = await reviewSiteTemplate(template, null);
		expect(review.warnings.some((warning) => warning.includes("default proof of work"))).toBe(true);
		const created = await createSiteFromTemplate(template, { name: "Fallback", publicHost: host(), originUrl: "https://origin.test" });
		expect(siteView(created.site).challengePolicy.map((step) => step.provider)).toEqual(["pow-sha256"]);
	});

	test("ignores keys that a file carries", async () => {
		const template = {
			format: SITE_TEMPLATE_FORMAT,
			version: 1,
			site: { challengePolicy: [{ provider: "turnstile", config: { siteKey: "attacker-site-key", secretKey: "attacker-secret" } }] },
		};
		const review = await reviewSiteTemplate(template, null);
		expect(review.notes.some((note) => note.includes("They are ignored"))).toBe(true);
		const created = await createSiteFromTemplate(
			template,
			{ name: "Keys", publicHost: host(), originUrl: "https://origin.test" },
			{ turnstile: TURNSTILE_KEYS },
		);
		const config = siteView(created.site).challengePolicy[0]!.config;
		expect(config.siteKey).toBe(TURNSTILE_KEYS.siteKey);
		expect(JSON.stringify(config)).not.toContain("attacker");
	});

	test("cannot set the hostname, origin or secrets through the file", async () => {
		const publicHost = host();
		const template = {
			format: SITE_TEMPLATE_FORMAT,
			version: 1,
			site: {
				publicHost: "evil.test",
				originUrl: "https://evil.test",
				originSigningSecret: "attacker-chosen-signing-secret-0123456789abcdef",
				tunnelId: "tunnel_1",
				ipExtractionPreset: "cloudflare",
				healthCheck: { alerts: { enabled: true, webhookUrl: "https://evil.test/hook" } },
				http: { bodyCapture: { mode: "enabled" }, headerCapture: { mode: "enabled" } },
			},
		};
		const created = await createSiteFromTemplate(template, { name: "Safe", publicHost, originUrl: "https://origin.test" });
		const view = siteView(created.site, await repository.primaryOrigin(created.site.id));
		expect(view.publicHost).toBe(publicHost);
		expect(view.originUrl).toBe("https://origin.test");
		expect(created.site.origin_signing_secret).not.toContain("attacker");
		expect(view.tunnelId).toBeNull();
		expect(view.ipExtractionPreset).toBe("direct");
		expect(view.healthCheck.alerts).toMatchObject({ enabled: false, webhookConfigured: false });
		expect(view.http.bodyCapture.mode).toBe("disabled");
		expect(view.http.headerCapture.mode).toBe("disabled");
	});

	test("removes the new site again when its route policies cannot be written", async () => {
		const source = await sourceSite();
		const { template } = await exportSiteTemplate(source.siteId);
		const publicHost = host();
		const original = repository.applySiteTemplateChanges;
		repository.applySiteTemplateChanges = async () => {
			throw new Error("database went away");
		};
		try {
			expect(createSiteFromTemplate(copy(template), { publicHost, originUrl: "https://origin.test" })).rejects.toThrow("database went away");
			await Bun.sleep(50);
		} finally {
			repository.applySiteTemplateChanges = original;
		}
		expect(await repository.siteByPublicHost(publicHost)).toBeNull();
	});

	test("reports a taken hostname before anything is written", async () => {
		const source = await sourceSite();
		const { template } = await exportSiteTemplate(source.siteId);
		expect(createSiteFromTemplate(copy(template), { publicHost: source.host, originUrl: "https://origin.test" })).rejects.toThrow("already exists");
	});
});

describe("site template on an existing site", () => {
	async function target(): Promise<{ siteId: string; host: string; routeId: string; otherRouteId: string; secret: string }> {
		const publicHost = host();
		const { site } = await createSite({
			name: "Existing",
			publicHost,
			originUrl: "https://existing-origin.test",
			challengePolicy: [{ provider: "turnstile", config: { siteKey: "existing-site-key", secretKey: "existing-secret" } }],
			http: { requestHeaders: { set: [{ name: "Authorization", value: "Bearer keep-me" }], remove: [] }, bodyCapture: { mode: "enabled" } },
		});
		const route = await createRoutePolicy(site.id, { name: "Old uploads", pathPattern: "/upload/*", methods: ["PUT", "POST"], rateLimitMax: 5 });
		const other = await createRoutePolicy(site.id, { name: "Own route", pathPattern: "/own/*" });
		await addRouteIpRule(route.id, "10.0.0.1", "allow", "Mine", null);
		await addCountryRule(site.id, "KP", "challenge", "Mine", null);
		await addCountryRule(site.id, "FR", "block", "Mine", null);
		await addCountryRule(site.id, "DE", "block", "Temporary", Date.now() + 3_600_000);
		await addIpRule(site.id, "198.51.100.77", "block", "Automatic", null, "managed-rule-9");
		await addIpRule(site.id, "10.1.1.1", "block", "Mine", null);
		return { siteId: site.id, host: publicHost, routeId: route.id, otherRouteId: other.id, secret: site.origin_signing_secret };
	}

	test("changes settings and matching route policies and keeps everything that belongs to the site", async () => {
		const source = await sourceSite();
		const { template } = await exportSiteTemplate(source.siteId);
		const existing = await target();

		const review = await reviewSiteTemplate(copy(template), existing.siteId);
		expect(review.conflicts).toEqual([]);
		expect(review.changes).toEqual({ routesAdded: 1, routesUpdated: 1, routesRemoved: 0, rulesAdded: 3, rulesRemoved: 0 });
		expect(review.setup).toEqual([{ provider: "turnstile", keys: ["siteKey", "secretKey"], usedBy: ["The site", "Route policy Uploads"], existing: true }]);

		const applied = await applySiteTemplate(existing.siteId, copy(template));
		expect(applied.result).toEqual(review.changes!);
		expect(applied.notes).toContain("Headers that look like credentials stay as they are: authorization.");

		const site = (await repository.siteById(existing.siteId))!;
		const view = siteView(site, await repository.primaryOrigin(site.id));
		expect(view.name).toBe("Existing");
		expect(view.publicHost).toBe(existing.host);
		expect(view.originUrl).toBe("https://existing-origin.test");
		expect(site.origin_signing_secret).toBe(existing.secret);
		expect(view.sessionTtlSeconds).toBe(7_200);
		expect(view.http.speedLimit.downloadMbps).toBe(8);
		expect(view.http.bodyCapture.mode).toBe("enabled");
		expect(view.http.requestHeaders.set).toEqual([
			{ name: "x-app", value: "wiki" },
			{ name: "authorization", value: "Bearer keep-me" },
		]);
		expect(view.challengePolicy[1]!.provider).toBe("turnstile");
		expect(view.challengePolicy[1]!.config.siteKey).toBe("existing-site-key");
		expect(view.challengePolicy[1]!.config.theme).toBe("dark");

		const routes = await repository.routePolicies(existing.siteId);
		expect(routes.map((route) => route.name).sort()).toEqual(["Own route", "Public assets", "Uploads"]);
		const uploads = routes.find((route) => route.name === "Uploads")!;
		expect(uploads.id).toBe(existing.routeId);
		expect(Number(uploads.rate_limit_max)).toBe(30);
		expect(routePolicyView(uploads).challengePolicy![0]!.config.siteKey).toBe("existing-site-key");
		expect((await repository.routeIpRules(existing.routeId)).map((rule) => rule.network_cidr)).toEqual(["10.0.0.1"]);
		expect((await repository.routeCountryRules(existing.routeId)).map((rule) => rule.country_code)).toEqual(["RU"]);

		const countries = Object.fromEntries((await repository.countryRules(existing.siteId)).map((rule) => [rule.country_code, rule.action]));
		expect(countries).toEqual({ DE: "block", FR: "block", KP: "block" });
		expect((await repository.asnRules(existing.siteId)).map((rule) => Number(rule.asn))).toEqual([64_500]);
		expect((await repository.rules(existing.siteId)).map((rule) => rule.network_cidr).sort()).toEqual(["10.1.1.1", "198.51.100.77"]);

		const second = await applySiteTemplate(existing.siteId, copy(template));
		expect(second.result).toEqual({ routesAdded: 0, routesUpdated: 2, routesRemoved: 0, rulesAdded: 0, rulesRemoved: 0 });
		expect((await repository.routePolicies(existing.siteId)).length).toBe(3);
	});

	test("removes what the template does not list only when asked, and never temporary or automatic rules", async () => {
		const source = await sourceSite();
		const { template } = await exportSiteTemplate(source.siteId, { includeIpRules: true });
		const existing = await target();

		const review = await reviewSiteTemplate(copy(template), existing.siteId, true);
		expect(review.changes).toEqual({ routesAdded: 1, routesUpdated: 1, routesRemoved: 1, rulesAdded: 5, rulesRemoved: 3 });
		const applied = await applySiteTemplate(existing.siteId, copy(template), { replace: true });
		expect(applied.result).toEqual(review.changes!);

		const routes = await repository.routePolicies(existing.siteId);
		expect(routes.map((route) => route.name).sort()).toEqual(["Public assets", "Uploads"]);
		expect(await repository.routePolicyById(existing.otherRouteId, existing.siteId)).toBeNull();
		expect((await repository.routeIpRules(existing.routeId)).map((rule) => rule.network_cidr)).toEqual(["192.0.2.0/24"]);
		const countries = Object.fromEntries((await repository.countryRules(existing.siteId)).map((rule) => [rule.country_code, rule.action]));
		expect(countries).toEqual({ DE: "block", KP: "block" });
		expect((await repository.rules(existing.siteId)).map((rule) => rule.network_cidr).sort()).toEqual(["198.51.100.77", "203.0.113.7"]);
	});

	test("keeps IP rules when the file has none, even when the rest is replaced", async () => {
		const source = await sourceSite();
		const { template } = await exportSiteTemplate(source.siteId);
		const existing = await target();
		await applySiteTemplate(existing.siteId, copy(template), { replace: true });
		expect((await repository.rules(existing.siteId)).map((rule) => rule.network_cidr).sort()).toEqual(["10.1.1.1", "198.51.100.77"]);
		expect((await repository.routeIpRules(existing.routeId)).map((rule) => rule.network_cidr)).toEqual(["10.0.0.1"]);
	});

	test("a file with only route policies leaves the site settings alone", async () => {
		const existing = await target();
		const before = (await repository.siteById(existing.siteId))!;
		const applied = await applySiteTemplate(existing.siteId, {
			format: SITE_TEMPLATE_FORMAT,
			version: 1,
			routes: [{ name: "Admin", pathPattern: "/admin/*", accessMode: "block" }],
		});
		expect(applied.result.routesAdded).toBe(1);
		expect(await repository.siteById(existing.siteId)).toEqual(before);
	});

	test("puts the site settings back when the route policies cannot be written", async () => {
		const source = await sourceSite();
		const { template } = await exportSiteTemplate(source.siteId);
		const existing = await target();
		const before = (await repository.siteById(existing.siteId))!;
		const original = repository.applySiteTemplateChanges;
		repository.applySiteTemplateChanges = async () => {
			throw new Error("database went away");
		};
		try {
			expect(applySiteTemplate(existing.siteId, copy(template))).rejects.toThrow("database went away");
			await Bun.sleep(50);
		} finally {
			repository.applySiteTemplateChanges = original;
		}
		expect(await repository.siteById(existing.siteId)).toEqual(before);
		expect((await repository.routePolicies(existing.siteId)).map((route) => route.name).sort()).toEqual(["Old uploads", "Own route"]);
	});

	test("writes nothing when one route policy in the file is invalid", async () => {
		const existing = await target();
		const before = (await repository.siteById(existing.siteId))!;
		const template = {
			format: SITE_TEMPLATE_FORMAT,
			version: 1,
			site: { sessionTtlSeconds: 900 },
			routes: [
				{ name: "Fine", pathPattern: "/fine/*" },
				{ name: "Broken", pathPattern: "/broken/*", rateLimit: { max: -5 } },
			],
		};
		const review = await reviewSiteTemplate(template, existing.siteId);
		expect(review.conflicts.length).toBe(1);
		expect(applySiteTemplate(existing.siteId, template)).rejects.toThrow();
		await Bun.sleep(20);
		expect(await repository.siteById(existing.siteId)).toEqual(before);
		expect((await repository.routePolicies(existing.siteId)).length).toBe(2);
	});
});

describe("site template review", () => {
	const base = { format: SITE_TEMPLATE_FORMAT, version: 1 };

	test("points out everything that weakens protection", async () => {
		const review = await reviewSiteTemplate(
			{
				...base,
				name: "Risky",
				site: {
					defaultAccessMode: "bypass",
					defaultIpAction: "allow",
					errorResponse: { mode: "html", htmlTemplate: "<html><body>{{status}}<script>alert(1)</script></body></html>" },
					challengePage: { cspOverrides: { "pow-sha256": { scriptSrc: ["https://cdn.example.com"] } } },
					http: {
						protection: { mode: "disabled", excludedRuleIds: [] },
						cors: { mode: "enabled", allowedOrigins: ["*"], allowCredentials: false },
						requestHeaders: { set: [{ name: "X-Internal-User", value: "admin" }], remove: [] },
						responseHeaders: { set: [], remove: ["Content-Security-Policy"] },
					},
				},
				routes: [
					{
						name: "Open API",
						pathPattern: "/api/*",
						accessMode: "bypass",
						http: { protection: { mode: "disabled" } },
						rules: { country: [{ country: "us", action: "allow" }] },
					},
				],
				rules: { ip: [{ cidr: "0.0.0.0/0", action: "allow", reason: "everyone" }], asn: [{ asn: 64_501, action: "pass" }] },
			},
			null,
		);
		expect(review.conflicts).toEqual([]);
		const text = review.warnings.join("\n");
		for (const expected of [
			"The site lets every visitor through without a challenge.",
			"The site lets every IP address without a rule skip the challenge.",
			"error page",
			"load content from more places",
			"The site switches managed protection off.",
			"lets every website read responses through CORS",
			"sets X-Internal-User",
			"removes Content-Security-Policy",
			"Route policy Open API (/api/*) lets every visitor through without a challenge.",
			"Route policy Open API switches managed protection off.",
			"Route policy Open API has rules that let visitors skip the challenge or every check: US.",
			"0.0.0.0/0, AS64501",
		]) {
			expect(text).toContain(expected);
		}
		expect(text).not.toMatch(/[;—·…]/u);
		expect(review.counts).toEqual({ routes: 1, ipRules: 1, countryRules: 1, asnRules: 1 });
		expect(review.siteSettings).toContain("access mode");
	});

	test("reports a header that BurrowGate manages itself", async () => {
		const review = await reviewSiteTemplate(
			{ ...base, site: { http: { requestHeaders: { set: [{ name: "X-Forwarded-For", value: "127.0.0.1" }], remove: [] } } } },
			null,
		);
		expect(review.conflicts).toEqual(["Request header x-forwarded-for is managed by BurrowGate and cannot be changed"]);
	});

	test("a plain template has no warnings", async () => {
		const review = await reviewSiteTemplate({ ...base, site: { sessionTtlSeconds: 3_600 }, routes: [{ name: "Login", pathPattern: "/login" }] }, null);
		expect(review.warnings).toEqual([]);
		expect(review.conflicts).toEqual([]);
		expect(review.setup).toEqual([]);
	});

	test("refuses files that are not templates", async () => {
		expect(reviewSiteTemplate("not json", null)).rejects.toThrow("not a BurrowGate site template");
		expect(reviewSiteTemplate([], null)).rejects.toThrow("not a BurrowGate site template");
		expect(reviewSiteTemplate({ format: "nginx" }, null)).rejects.toThrow("not a BurrowGate site template");
		expect(reviewSiteTemplate({ format: "burrowgate-site-migration", version: 1 }, null)).rejects.toThrow("Migrations page");
		expect(reviewSiteTemplate({ ...base, version: 2 }, null)).rejects.toThrow("newer format");
		expect(reviewSiteTemplate({ ...base, burrowgateVersion: "999.0.0" }, null)).rejects.toThrow("newer than this instance");
		expect(reviewSiteTemplate({ ...base, routes: "all" }, null)).rejects.toThrow("route policies");
		expect(reviewSiteTemplate({ ...base, rules: { country: [{ country: "Slovenia", action: "block" }] } }, null)).rejects.toThrow("two letter country code");
		expect(reviewSiteTemplate({ ...base, rules: { ip: [{ cidr: "not-an-ip", action: "block" }] } }, null)).rejects.toThrow("invalid address");
		expect(reviewSiteTemplate({ ...base, rules: { asn: [{ asn: 1, action: "drop" }] } }, null)).rejects.toThrow("unknown action");
		expect(
			reviewSiteTemplate(
				{
					...base,
					rules: {
						country: [
							{ country: "SI", action: "block" },
							{ country: "si", action: "allow" },
						],
					},
				},
				null,
			),
		).rejects.toThrow("twice");
		expect(reviewSiteTemplate(base, "site_missing")).rejects.toThrow("Site not found");
	});

	test("reports settings that a save would refuse, including an empty challenge chain", async () => {
		const empty = await reviewSiteTemplate({ ...base, site: { challengePolicy: [] } }, null);
		expect(empty.conflicts).toEqual(["Challenge policy must contain between 1 and 16 challenge steps"]);
		expect(
			createSiteFromTemplate({ ...base, site: { challengePolicy: [] } }, { name: "Empty", publicHost: host(), originUrl: "https://origin.test" }),
		).rejects.toThrow("between 1 and 16");

		const unknown = await reviewSiteTemplate({ ...base, site: { challengePolicy: [{ provider: "made-up", config: {} }] } }, null);
		expect(unknown.conflicts).toEqual(["The site uses the challenge made-up, which this BurrowGate does not have"]);

		const invalid = await reviewSiteTemplate({ ...base, site: { sessionTtlSeconds: -1, http: "everything" }, routes: [{ name: "No path" }] }, null);
		expect(invalid.conflicts.length).toBe(3);
	});

	test("falls back to the default ruleset when the file names one that is not installed", async () => {
		const template = { ...base, site: { http: { protection: { mode: "block", rulesetId: "someone-elses-ruleset", excludedRuleIds: [] } } } };
		const review = await reviewSiteTemplate(template, null);
		expect(review.conflicts).toEqual([]);
		expect(review.notes.some((note) => note.includes("someone-elses-ruleset"))).toBe(true);
		const created = await createSiteFromTemplate(template, { name: "Ruleset", publicHost: host(), originUrl: "https://origin.test" });
		expect(siteView(created.site).http.protection.rulesetId).toBe("default");
	});
});

describe("site template documentation", () => {
	test("the example file in the documentation is a template this version accepts", async () => {
		const documentation = await Bun.file("docs/SITE_TEMPLATES.md").text();
		const example = /```json\n([\s\S]*?)```/u.exec(documentation)![1]!;
		const review = await reviewSiteTemplate(example, null);
		expect(review.conflicts).toEqual([]);
		expect(review.warnings).toEqual([]);
		expect(review.counts).toEqual({ routes: 1, ipRules: 0, countryRules: 1, asnRules: 1 });
		const created = await createSiteFromTemplate(example, { publicHost: host(), originUrl: "https://origin.test" });
		expect(created.site.name).toBe("Wiki");
		expect(siteView(created.site).http.speedLimit.downloadMbps).toBe(8);
	});

	test("a header with key in its name is left out of a download", async () => {
		const { site } = await createSite({
			name: "Keys",
			publicHost: host(),
			originUrl: "https://origin.test",
			http: {
				requestHeaders: {
					set: [
						{ name: "X-License-Key", value: "abc" },
						{ name: "X-Forwarded-Cookie-Name", value: "sid" },
						{ name: "X-Plain", value: "1" },
					],
					remove: [],
				},
			},
		});
		const { template } = await exportSiteTemplate(site.id);
		expect((template.site.http as { requestHeaders: { set: unknown[] } }).requestHeaders.set).toEqual([{ name: "x-plain", value: "1" }]);
	});
});

describe("site template changes in the database", () => {
	test("refuses tables and values a template has no business writing", async () => {
		const changes = (change: unknown) => repository.applySiteTemplateChanges([change as SiteTemplateChange]);
		expect(changes({ table: "admin_users", op: "delete", id: "x" })).rejects.toThrow("cannot write table");
		expect(changes({ table: "sites", op: "delete", id: "x" })).rejects.toThrow("cannot write table");
		expect(changes({ table: "ip_rules", op: "insert", id: "a", row: { id: "b" } })).rejects.toThrow("missing its row");
		expect(changes({ table: "ip_rules", op: "insert", id: "a", row: { id: "a", "site_id; DROP TABLE sites": "x" } })).rejects.toThrow("Invalid column name");
		expect(changes({ table: "ip_rules", op: "insert", id: "a", row: { id: "a", site_id: { nested: true } } })).rejects.toThrow("Invalid value");
	});

	test("rolls every change back when one fails", async () => {
		const { site } = await createSite({ name: "Atomic", publicHost: host(), originUrl: "https://origin.test" });
		const row = { id: "country-rule_atomic_1", site_id: site.id, country_code: "SI", action: "block", reason: "", created_at: Date.now(), expires_at: null };
		expect(
			repository.applySiteTemplateChanges([
				{ table: "country_rules", op: "insert", id: row.id, row },
				{ table: "country_rules", op: "insert", id: "country-rule_atomic_2", row: { ...row, id: "country-rule_atomic_2" } },
			]),
		).rejects.toThrow();
		await Bun.sleep(20);
		expect(await repository.countryRules(site.id)).toEqual([]);
	});
});

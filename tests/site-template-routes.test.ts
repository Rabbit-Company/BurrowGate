import { beforeAll, describe, expect, test } from "bun:test";
import { Web } from "@rabbit-company/web";
import { repository } from "../src/db/repository.ts";
import { registerSiteTemplateAdminRoutes } from "../src/routes/site-template-admin-routes.ts";
import { createAdminUser } from "../src/services/admin-user-service.ts";
import { createApiToken } from "../src/services/api-token-service.ts";
import { createRoutePolicy } from "../src/services/route-policy-service.ts";
import { createAdminSession } from "../src/services/session-service.ts";
import { createSite } from "../src/services/site-service.ts";
import { SITE_TEMPLATE_FORMAT, SITE_TEMPLATE_MAX_BYTES } from "../src/services/site-template-service.ts";

const app = new Web();
registerSiteTemplateAdminRoutes(app);

const BASE = "http://admin.test/_burrowgate/api/admin";

let admin = "";
let manager = "";
let viewer = "";
let stranger = "";
let adminId = "";
let siteId = "";

function host(): string {
	return `template-api-${crypto.randomUUID().slice(0, 8)}.test`;
}

async function account(role: "administrator" | "member") {
	const user = await createAdminUser({ username: `template-api-${crypto.randomUUID()}`, password: "password123", role }, "test-suite");
	const { cookie } = await createAdminSession(new Request("http://admin.test/"), user.username, user.id);
	return { id: user.id, cookie: cookie.split(";")[0]! };
}

function send(cookie: string | null, method: string, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<Response> {
	return app.handle(
		new Request(`${BASE}${path}`, {
			method,
			headers: {
				...(cookie ? { cookie } : {}),
				"x-burrowgate-admin": "1",
				...(body === undefined ? {} : { "content-type": "application/json" }),
				...headers,
			},
			body: body === undefined ? undefined : JSON.stringify(body),
		}),
	);
}

async function error(response: Response, status: number): Promise<string> {
	expect(response.status).toBe(status);
	return ((await response.json()) as { error: string }).error;
}

const TEMPLATE = {
	format: SITE_TEMPLATE_FORMAT,
	version: 1,
	name: "Shared",
	site: { sessionTtlSeconds: 1_800 },
	routes: [{ name: "Admin area", pathPattern: "/admin/*", accessMode: "block" }],
	rules: { country: [{ country: "KP", action: "block", reason: "" }] },
};

beforeAll(async () => {
	const administrator = await account("administrator");
	admin = administrator.cookie;
	adminId = administrator.id;
	const managing = await account("member");
	manager = managing.cookie;
	const viewing = await account("member");
	viewer = viewing.cookie;
	stranger = (await account("member")).cookie;
	const created = await createSite({ name: "Template API", publicHost: host(), originUrl: "https://origin.test", originSigningSecret: "x".repeat(48) });
	siteId = created.site.id;
	await createRoutePolicy(siteId, { name: "Login", pathPattern: "/login", rateLimitEnabled: true, rateLimitMax: 10 });
	await repository.replaceAdminSitePermissions(managing.id, [{ siteId, level: "manager" }]);
	await repository.replaceAdminSitePermissions(viewing.id, [{ siteId, level: "viewer" }]);
});

describe("site template download", () => {
	test("is open to everyone who can see the site and to nobody else", async () => {
		expect((await send(null, "GET", `/sites/${siteId}/template`)).status).toBe(401);
		expect((await send(stranger, "GET", `/sites/${siteId}/template`)).status).toBe(403);
		expect((await send(admin, "GET", "/sites/site_missing/template")).status).toBe(404);
		for (const cookie of [admin, manager, viewer]) {
			const response = await send(cookie, "GET", `/sites/${siteId}/template?description=${encodeURIComponent("For the wiki")}`);
			expect(response.status).toBe(200);
			const body = (await response.json()) as { template: { format: string; description: string; routes: Array<{ name: string }> }; omitted: string[] };
			expect(body.template.format).toBe(SITE_TEMPLATE_FORMAT);
			expect(body.template.description).toBe("For the wiki");
			expect(body.template.routes.map((route) => route.name)).toEqual(["Login"]);
			expect(JSON.stringify(body)).not.toContain("xxxxxxxx");
			expect(JSON.stringify(body)).not.toContain(siteId);
		}
	});

	test("refuses a description that is too long", async () => {
		expect(await error(await send(admin, "GET", `/sites/${siteId}/template?description=${"a".repeat(2_001)}`), 400)).toContain("2000 characters");
	});
});

describe("site template as a new site", () => {
	test("is for administrators only, in review and in creation", async () => {
		for (const cookie of [manager, viewer, stranger]) {
			expect((await send(cookie, "POST", "/site-templates/review", { template: TEMPLATE })).status).toBe(403);
			expect((await send(cookie, "POST", "/site-templates", { template: TEMPLATE, publicHost: host(), originUrl: "https://origin.test" })).status).toBe(403);
		}
		expect((await send(null, "POST", "/site-templates/review", { template: TEMPLATE })).status).toBe(401);
		expect((await send(null, "POST", "/site-templates", { template: TEMPLATE })).status).toBe(401);
	});

	test("refuses requests from another website and requests without the admin header", async () => {
		expect(await error(await send(admin, "POST", "/site-templates", { template: TEMPLATE }, { origin: "https://evil.example" }), 403)).toContain("CSRF");
		const withoutHeader = await app.handle(
			new Request(`${BASE}/site-templates`, {
				method: "POST",
				headers: { cookie: admin, "content-type": "application/json" },
				body: JSON.stringify({ template: TEMPLATE }),
			}),
		);
		expect(withoutHeader.status).toBe(403);
	});

	test("reviews first and then creates the site with its route policies and rules", async () => {
		const reviewed = await send(admin, "POST", "/site-templates/review", { template: TEMPLATE });
		expect(reviewed.status).toBe(200);
		const { review } = (await reviewed.json()) as {
			review: { name: string; counts: { routes: number; countryRules: number }; changes: unknown; conflicts: string[] };
		};
		expect(review).toMatchObject({ name: "Shared", counts: { routes: 1, countryRules: 1 }, changes: null, conflicts: [] });

		const publicHost = host();
		const created = await send(admin, "POST", "/site-templates", { template: TEMPLATE, publicHost, originUrl: "https://new-origin.test" });
		expect(created.status).toBe(201);
		const body = (await created.json()) as {
			site: { id: string; name: string; publicHost: string; originUrl: string; enabled: boolean; sessionTtlSeconds: number };
			generatedSigningSecret: string;
			result: { routesAdded: number; rulesAdded: number };
		};
		expect(body.site).toMatchObject({ name: "Shared", publicHost, originUrl: "https://new-origin.test", enabled: true, sessionTtlSeconds: 1_800 });
		expect(body.generatedSigningSecret.length).toBeGreaterThan(40);
		expect(body.result).toMatchObject({ routesAdded: 1, rulesAdded: 1 });
		expect((await repository.routePolicies(body.site.id)).map((route) => route.access_mode)).toEqual(["block"]);
		expect((await repository.countryRules(body.site.id)).map((rule) => rule.country_code)).toEqual(["KP"]);
	});

	test("accepts a full-access API token", async () => {
		const { token } = await createApiToken(adminId, { name: "templates", scope: "full" });
		const created = await app.handle(
			new Request(`${BASE}/site-templates`, {
				method: "POST",
				headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
				body: JSON.stringify({ template: TEMPLATE, name: "From a token", publicHost: host(), originUrl: "https://origin.test" }),
			}),
		);
		expect(created.status).toBe(201);
	});

	test("reports what is wrong with the request or the file", async () => {
		expect(await error(await send(admin, "POST", "/site-templates/review", {}), 400)).toBe("The request has no template");
		expect(await error(await send(admin, "POST", "/site-templates/review", { template: { format: "other" } }), 400)).toContain(
			"not a BurrowGate site template",
		);
		expect(await error(await send(admin, "POST", "/site-templates", { template: TEMPLATE, originUrl: "https://origin.test" }), 400)).toContain("Public host");
		expect(await error(await send(admin, "POST", "/site-templates", { template: TEMPLATE, publicHost: host() }), 400)).toBeTruthy();
		const notJson = await app.handle(
			new Request(`${BASE}/site-templates/review`, { method: "POST", headers: { cookie: admin, "x-burrowgate-admin": "1" }, body: "{not json" }),
		);
		expect(await error(notJson, 400)).toBe("The request is not valid JSON");
	});

	test("refuses a file larger than the limit before and while reading it", async () => {
		const declared = await send(admin, "POST", "/site-templates/review", { template: TEMPLATE }, { "content-length": String(SITE_TEMPLATE_MAX_BYTES + 1) });
		expect(declared.status).toBe(413);
		const padded = JSON.stringify({ template: { ...TEMPLATE, description: "a".repeat(SITE_TEMPLATE_MAX_BYTES) } });
		const streamed = await app.handle(
			new Request(`${BASE}/site-templates/review`, {
				method: "POST",
				headers: { cookie: admin, "x-burrowgate-admin": "1", "content-type": "application/json", "content-length": "100" },
				body: padded,
			}),
		);
		expect(streamed.status).toBe(413);
	});
});

describe("site template on an existing site", () => {
	test("needs manage access to the site", async () => {
		for (const cookie of [viewer, stranger]) {
			expect((await send(cookie, "POST", `/sites/${siteId}/template/review`, { template: TEMPLATE })).status).toBe(403);
			expect((await send(cookie, "POST", `/sites/${siteId}/template`, { template: TEMPLATE })).status).toBe(403);
		}
		expect((await send(null, "POST", `/sites/${siteId}/template`, { template: TEMPLATE })).status).toBe(401);
		expect((await send(admin, "POST", "/sites/site_missing/template", { template: TEMPLATE })).status).toBe(404);
		expect(await error(await send(manager, "POST", `/sites/${siteId}/template`, { template: TEMPLATE }, { origin: "https://evil.example" }), 403)).toContain(
			"CSRF",
		);
	});

	test("a site manager reviews and applies a template", async () => {
		const reviewed = await send(manager, "POST", `/sites/${siteId}/template/review`, { template: TEMPLATE, replace: true });
		expect(reviewed.status).toBe(200);
		const { review } = (await reviewed.json()) as { review: { changes: Record<string, number> } };
		expect(review.changes).toEqual({ routesAdded: 1, routesUpdated: 0, routesRemoved: 1, rulesAdded: 1, rulesRemoved: 0 });
		expect((await repository.routePolicies(siteId)).map((route) => route.name)).toEqual(["Login"]);

		const applied = await send(manager, "POST", `/sites/${siteId}/template`, { template: TEMPLATE });
		expect(applied.status).toBe(200);
		const body = (await applied.json()) as { site: { id: string; name: string; sessionTtlSeconds: number }; result: Record<string, number> };
		expect(body.site).toMatchObject({ id: siteId, name: "Template API", sessionTtlSeconds: 1_800 });
		expect(body.result).toEqual({ routesAdded: 1, routesUpdated: 0, routesRemoved: 0, rulesAdded: 1, rulesRemoved: 0 });
		expect((await repository.routePolicies(siteId)).map((route) => route.name).sort()).toEqual(["Admin area", "Login"]);
	});

	test("answers with the reason when the file cannot be applied", async () => {
		const broken = { ...TEMPLATE, routes: [{ name: "No path" }] };
		expect(await error(await send(manager, "POST", `/sites/${siteId}/template`, { template: broken }), 400)).toContain("Path pattern");
	});
});

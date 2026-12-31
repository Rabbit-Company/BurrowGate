import { afterEach, beforeAll, describe, expect, test } from "bun:test";
import { Web } from "@rabbit-company/web";
import { config } from "../src/config.ts";
import { haVersionWriteGuard } from "../src/routes/ha-version-write-guard.ts";
import { registerMonitoringRoutes } from "../src/routes/monitoring-routes.ts";
import { createAdminUser } from "../src/services/admin-user-service.ts";
import { createApiToken, fullAccessTokenBoundaryResponse } from "../src/services/api-token-service.ts";
import { isPrimaryAdminWriteRequest } from "../src/services/ha-write-barrier.ts";
import { routedPath } from "../src/utils/http.ts";

const ORIGIN = "http://gateway.test";
const MONITORING_PATHS = ["/_burrowgate/api/v1/sites", "/_burrowgate/api/v1/monitoring", "/_burrowgate/api/v1/openapi.json"];
const originalHa = { ...config.ha };

function spellings(path: string): string[] {
	const segments = path.split("/").filter(Boolean);
	const encoded = (segment: string) => `%${segment.charCodeAt(0).toString(16)}${segment.slice(1)}`;
	return [
		`/${path}`,
		`${path}/`,
		`/elsewhere/..${path}`,
		...segments.map((_, index) => `/${segments.map((segment, position) => (position === index ? encoded(segment) : segment)).join("/")}`),
		...segments.slice(1).map((_, index) => `/${[...segments.slice(0, index + 1), "", ...segments.slice(index + 1)].join("/")}`),
	];
}

afterEach(() => Object.assign(config.ha, originalHa));

describe("routedPath", () => {
	test("reads a path the way the router matches it", () => {
		for (const path of [...MONITORING_PATHS, "/_burrowgate/api/admin/sites/site-1"]) {
			for (const spelling of spellings(path)) expect(routedPath(new Request(ORIGIN + spelling)), spelling).toBe(path);
		}
		expect(routedPath(new Request(`${ORIGIN}/`))).toBe("/");
		expect(routedPath(new Request(`${ORIGIN}/shop/a%2Fb/%zz?x=//y`))).toBe("/shop/a%2Fb/%zz");
	});

	test("every spelling under test reaches the same route in the router", async () => {
		for (const path of MONITORING_PATHS) {
			const app = new Web();
			app.get(path, () => new Response("route"));
			app.get("/*", () => new Response("fallback"));
			for (const spelling of spellings(path)) {
				expect(await (await app.handle(new Request(ORIGIN + spelling))).text(), spelling).toBe("route");
			}
		}
	});
});

describe("monitoring API under alternative path spellings", () => {
	const app = new Web();
	const seenByEarlierMiddleware: Array<number | undefined> = [];
	app.use(async (_ctx, next) => {
		const result = await next();
		seenByEarlierMiddleware.push(result instanceof Response ? result.status : undefined);
		return result;
	});
	registerMonitoringRoutes(app);
	app.get("/*", () => new Response("origin"));
	let headers: Record<string, string>;

	beforeAll(async () => {
		const admin = await createAdminUser({ username: `routed-${crypto.randomUUID()}`, password: "password123", role: "administrator" }, "test-suite");
		const { token } = await createApiToken(admin.id, { name: "Routed reader", expiresInDays: null, scope: "monitoring" });
		headers = { authorization: `Bearer ${token}` };
	});

	test("no spelling of a monitoring endpoint answers without a token", async () => {
		for (const path of MONITORING_PATHS) {
			for (const spelling of [path, ...spellings(path)]) {
				const response = await app.handle(new Request(ORIGIN + spelling));
				expect(response.status, spelling).toBe(401);
				expect(await response.json(), spelling).toEqual({ error: "Invalid, expired, or revoked API token" });
			}
		}
	});

	test("every spelling still works with a token", async () => {
		for (const path of MONITORING_PATHS) {
			for (const spelling of [path, ...spellings(path)]) {
				expect((await app.handle(new Request(ORIGIN + spelling, { headers }))).status, spelling).toBe(200);
			}
		}
	});

	test("a monitoring token stays read-only and confined to its endpoints under every spelling", async () => {
		for (const spelling of spellings("/_burrowgate/api/v1/sites")) {
			expect((await app.handle(new Request(ORIGIN + spelling, { method: "POST", headers }))).status, spelling).toBe(403);
		}
		for (const spelling of spellings("/_burrowgate/api/v1/unknown")) {
			expect((await app.handle(new Request(ORIGIN + spelling))).status, spelling).toBe(403);
		}
	});

	test("the endpoints refuse to answer when the token check in front of them is missing", async () => {
		const bare = new Web();
		registerMonitoringRoutes(bare);
		for (const middleware of bare.getMiddlewares()) bare.removeMiddleware(middleware.id);
		expect(bare.getMiddlewares()).toEqual([]);
		for (const path of MONITORING_PATHS) {
			expect((await bare.handle(new Request(ORIGIN + path))).status, path).toBe(401);
			expect((await bare.handle(new Request(ORIGIN + path, { headers }))).status, path).toBe(200);
		}
	});

	test("middleware registered earlier sees the response", async () => {
		seenByEarlierMiddleware.length = 0;
		await app.handle(new Request(`${ORIGIN}/_burrowgate/api/v1/sites`, { headers }));
		await app.handle(new Request(`${ORIGIN}/_burrowgate/api/v1/monitoring?view=nope`, { headers }));
		await app.handle(new Request(`${ORIGIN}/somewhere-else`));
		expect(seenByEarlierMiddleware).toEqual([200, 400, 200]);
	});
});

describe("admin API guards under alternative path spellings", () => {
	test("the cluster version fence covers every spelling of an admin write", () => {
		config.ha.enabled = true;
		config.ha.role = "primary";
		config.ha.versionMismatchNodes = [{ nodeId: "old-node", name: "old replica", version: "0.0.1" }];
		for (const spelling of spellings("/_burrowgate/api/admin/sites")) {
			expect(haVersionWriteGuard(new Request(ORIGIN + spelling, { method: "POST" }))?.status, spelling).toBe(409);
		}
		for (const spelling of spellings("/_burrowgate/api/admin/ha/leave")) {
			expect(haVersionWriteGuard(new Request(ORIGIN + spelling, { method: "POST" })), spelling).toBeNull();
		}
	});

	test("the primary write barrier covers every spelling of an admin write", () => {
		for (const spelling of spellings("/_burrowgate/api/admin/sites/site-1")) {
			expect(isPrimaryAdminWriteRequest(new Request(ORIGIN + spelling, { method: "PUT" })), spelling).toBe(true);
		}
		for (const spelling of spellings("/_burrowgate/api/admin/logout")) {
			expect(isPrimaryAdminWriteRequest(new Request(ORIGIN + spelling, { method: "POST" })), spelling).toBe(false);
		}
	});

	test("full-access tokens are confined to the admin API under every spelling", () => {
		const bearer = { authorization: `Bearer bgat_${"a".repeat(43)}` };
		for (const spelling of spellings("/_burrowgate/api/admin/sites")) {
			expect(fullAccessTokenBoundaryResponse(new Request(ORIGIN + spelling, { headers: bearer })), spelling).toBeNull();
		}
		for (const spelling of spellings("/_burrowgate/api/v1/sites")) {
			expect(fullAccessTokenBoundaryResponse(new Request(ORIGIN + spelling, { headers: bearer }))?.status, spelling).toBe(403);
		}
	});
});

describe("middleware in the request chain", () => {
	test("hands the response back to the middleware before it", async () => {
		const offenders: string[] = [];
		for (const file of ["../src/index.ts", "../src/routes/monitoring-routes.ts"]) {
			const lines = (await Bun.file(new URL(file, import.meta.url)).text()).split("\n");
			lines.forEach((line, index) => {
				if (/\bnext\(\)/.test(line) && !/(\breturn\b|=> [^{])[^;]*\bnext\(\)/.test(line)) offenders.push(`${file}:${index + 1} ${line.trim()}`);
			});
		}
		expect(offenders, "A middleware that awaits next() without returning it hides the response from the request logger").toEqual([]);
	});
});

import { beforeAll, describe, expect, test } from "bun:test";
import { Web } from "@rabbit-company/web";
import { registerLogAdminRoutes } from "../src/routes/log-admin-routes.ts";
import { createAdminUser } from "../src/services/admin-user-service.ts";
import { createAdminSession } from "../src/services/session-service.ts";

const app = new Web();
registerLogAdminRoutes(app);
const BASE = "http://admin.test/_burrowgate/api/admin/logs";

describe("log admin routes require the dashboard CSRF proof", () => {
	let cookie: string;

	beforeAll(async () => {
		const user = await createAdminUser({ username: `logs-${crypto.randomUUID()}`, password: "password123", role: "administrator" }, "test-suite");
		cookie = (await createAdminSession(new Request("http://admin.test/"), user.username, user.id)).cookie.split(";")[0]!;
	});

	const mutations = [
		{ method: "PUT", url: `${BASE}/settings`, body: JSON.stringify({}) },
		{ method: "DELETE", url: `${BASE}/archives/1999-01-01.txt.gz` },
	];

	test("a session cookie alone is not enough to change log settings or delete an archive", async () => {
		for (const { method, url, body } of mutations) {
			const response = await app.handle(new Request(url, { method, body, headers: { cookie, "content-type": "application/json" } }));
			expect(response.status, `${method} ${url}`).toBe(403);
			expect(await response.json()).toEqual({ error: "CSRF validation failed" });
		}
	});

	test("a request from another origin is refused even with the dashboard header", async () => {
		for (const { method, url, body } of mutations) {
			const headers = { cookie, "content-type": "application/json", "x-burrowgate-admin": "1", origin: "https://elsewhere.test" };
			expect((await app.handle(new Request(url, { method, body, headers }))).status, `${method} ${url}`).toBe(403);
		}
	});

	test("the dashboard's own request still passes the guard", async () => {
		const response = await app.handle(new Request(`${BASE}/archives/1999-01-01.txt.gz`, { method: "DELETE", headers: { cookie, "x-burrowgate-admin": "1" } }));
		expect(response.status).toBe(404);
	});
});

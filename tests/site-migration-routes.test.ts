import { beforeAll, describe, expect, test } from "bun:test";
import { Web } from "@rabbit-company/web";
import { generateTOTP } from "@rabbit-company/totp";
import { repository } from "../src/db/repository.ts";
import { registerSiteMigrationAdminRoutes } from "../src/routes/site-migration-admin-routes.ts";
import { createAdminUser } from "../src/services/admin-user-service.ts";
import { createApiToken } from "../src/services/api-token-service.ts";
import { encryptSecret } from "../src/services/secret-encryption-service.ts";
import { createAdminSession } from "../src/services/session-service.ts";
import { generateSecret } from "../src/services/totp-service.ts";

const app = new Web();
registerSiteMigrationAdminRoutes(app);
const API = "http://admin.test/_burrowgate/api/admin/site-migrations";
const PASSWORD = "correct horse battery";

interface TestAdmin {
	cookie: string;
	userId: string;
	totpSecret: string;
}

async function signedInAdmin(role: "administrator" | "member" = "administrator", withTotp = true): Promise<TestAdmin> {
	const user = await createAdminUser({ username: `migrate-${crypto.randomUUID().slice(0, 8)}`, password: PASSWORD, role }, "test-suite");
	const totpSecret = generateSecret();
	if (withTotp) {
		const record = (await repository.adminUserById(user.id))!;
		await repository.updateAdminUser({ ...record, totp_secret_encrypted: await encryptSecret(totpSecret), totp_enrolled_at: Date.now() });
	}
	const { cookie } = await createAdminSession(new Request("http://admin.test/"), user.username, user.id);
	return { cookie: cookie.split(";")[0]!, userId: user.id, totpSecret };
}

function call(admin: TestAdmin | null, method: string, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<Response> {
	return app.handle(
		new Request(`${API}${path}`, {
			method,
			headers: {
				...(admin ? { cookie: admin.cookie } : {}),
				"x-burrowgate-admin": "1",
				...(body === undefined ? {} : { "content-type": "application/json" }),
				...headers,
			},
			body: body === undefined ? undefined : JSON.stringify(body),
		}),
	);
}

let admin: TestAdmin;
beforeAll(async () => {
	admin = await signedInAdmin();
});

describe("site migration admin routes", () => {
	test("are for administrators only", async () => {
		const user = await signedInAdmin("member");
		expect((await call(null, "GET", "")).status).toBe(401);
		expect((await call(user, "GET", "")).status).toBe(403);
		expect((await call(user, "POST", "/requests", { receiveUrl: "https://home.example" })).status).toBe(403);
		expect((await call(admin, "GET", "")).status).toBe(200);
	});

	test("refuse cross-site requests and requests without the admin header", async () => {
		expect((await call(admin, "POST", "/requests", { receiveUrl: "https://home.example" }, { origin: "https://evil.example" })).status).toBe(403);
		const withoutHeader = await app.handle(
			new Request(`${API}/requests`, {
				method: "POST",
				headers: { cookie: admin.cookie, "content-type": "application/json" },
				body: JSON.stringify({ receiveUrl: "https://home.example" }),
			}),
		);
		expect(withoutHeader.status).toBe(403);
	});

	test("refuse a full-access API token for any write, even an administrator's", async () => {
		const { token } = await createApiToken(admin.userId, { name: "migration", scope: "full" });
		const response = await call(null, "POST", "/requests", { receiveUrl: "https://home.example" }, { authorization: `Bearer ${token}` });
		expect(response.status).toBe(403);
		expect(((await response.json()) as { error: string }).error).toContain("API token");
	});

	test("create a code once, list it without the code, and revoke it", async () => {
		const created = await call(admin, "POST", "/requests", { receiveUrl: "https://home.example/" });
		expect(created.status).toBe(201);
		const { code, request } = (await created.json()) as { code: string; request: { id: string; state: string; receiveUrl: string } };
		expect(code).toStartWith("bgmig1.");
		expect(request.receiveUrl).toBe("https://home.example");

		const listed = await (await call(admin, "GET", "")).text();
		expect(listed).toContain(request.id);
		expect(listed).not.toContain(code);
		expect(listed).not.toContain(code.slice(7, 40));

		expect((await call(admin, "DELETE", `/requests/${request.id}`)).status).toBe(200);
		expect((await call(admin, "DELETE", `/requests/${request.id}`)).status).toBe(404);
	});

	test("sending requires the password and a current second factor", async () => {
		const code = ((await (await call(admin, "POST", "/requests", { receiveUrl: "https://home.example" })).json()) as { code: string }).code;
		const send = (confirmation: Record<string, string>) => call(admin, "POST", "/send", { migrationCode: code, siteIds: ["site_x"], ...confirmation });

		expect((await send({ password: "wrong password", totpCode: await generateTOTP(admin.totpSecret) })).status).toBe(401);
		expect((await send({ password: PASSWORD })).status).toBe(401);
		expect((await send({ password: PASSWORD, totpCode: "000000" })).status).toBe(401);
		// Confirmed, so it gets as far as the site list, which names a site that doesn't exist.
		const confirmed = await send({ password: PASSWORD, totpCode: await generateTOTP(admin.totpSecret) });
		expect(confirmed.status).toBe(404);
	});

	test("an administrator without any second factor cannot migrate", async () => {
		const bare = await signedInAdmin("administrator", false);
		const response = await call(bare, "POST", "/send", { migrationCode: "bgmig1.x", siteIds: ["site_x"], password: PASSWORD });
		expect(response.status).toBe(403);
		expect(((await response.json()) as { error: string }).error).toContain("two-factor");
	});

	test("the incoming endpoint refuses deliveries without a valid code", async () => {
		const response = await app.handle(new Request(`${API}/incoming`, { method: "POST", body: new Uint8Array(64) }));
		expect(response.status).toBe(401);
		const forged = await app.handle(
			new Request(`${API}/incoming`, {
				method: "POST",
				headers: { "x-burrowgate-migration-request": "smr_doesnotexist0000", authorization: `BurrowGate-Migration ${"a".repeat(64)}` },
				body: new Uint8Array(64),
			}),
		);
		expect(forged.status).toBe(401);
	});

	test("accept re-asks for the second factor and reports a missing offer", async () => {
		expect((await call(admin, "POST", "/offers/smo_missing/accept", { password: PASSWORD })).status).toBe(401);
		expect((await call(admin, "POST", "/offers/smo_missing/accept", { password: PASSWORD, totpCode: await generateTOTP(admin.totpSecret) })).status).toBe(404);
		expect((await call(admin, "POST", "/offers/smo_missing/reject")).status).toBe(404);
	});
});

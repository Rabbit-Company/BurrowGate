import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Web } from "@rabbit-company/web";
import { generateTOTP } from "@rabbit-company/totp";
import { config } from "../src/config.ts";
import { repository } from "../src/db/repository.ts";
import { registerSiteMigrationAdminRoutes } from "../src/routes/site-migration-admin-routes.ts";
import { createAdminUser } from "../src/services/admin-user-service.ts";
import { createApiToken } from "../src/services/api-token-service.ts";
import { encryptSecret } from "../src/services/secret-encryption-service.ts";
import { createAdminSession } from "../src/services/session-service.ts";
import { createSite } from "../src/services/site-service.ts";
import { generateSecret } from "../src/services/totp-service.ts";

const app = new Web();
registerSiteMigrationAdminRoutes(app);
const API = "http://admin.test/_burrowgate/api/admin/site-migrations";
const PASSWORD = "correct horse battery";
const PASSPHRASE = "a long passphrase for the export";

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
const ORIGINAL_DATA_DIRECTORY = config.dataDirectory;
let dataDirectory = "";
beforeAll(async () => {
	dataDirectory = mkdtempSync(join(tmpdir(), "bg-site-migration-routes-"));
	(config as { dataDirectory: string }).dataDirectory = dataDirectory;
	admin = await signedInAdmin();
});
afterAll(() => {
	(config as { dataDirectory: string }).dataDirectory = ORIGINAL_DATA_DIRECTORY;
	rmSync(dataDirectory, { recursive: true, force: true });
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

	test("exporting to a file requires the password, a second factor and a passphrase", async () => {
		const { site } = await createSite({ name: "Exported", publicHost: `export-${crypto.randomUUID().slice(0, 8)}.test`, originUrl: "https://origin.test" });
		const exportFile = (body: Record<string, unknown>) => call(admin, "POST", "/export-file", { siteIds: [site.id], ...body });

		expect((await exportFile({ password: PASSWORD, passphrase: PASSPHRASE })).status).toBe(401);
		expect((await exportFile({ password: "wrong password", totpCode: await generateTOTP(admin.totpSecret), passphrase: PASSPHRASE })).status).toBe(401);
		const weak = await exportFile({ password: PASSWORD, totpCode: await generateTOTP(admin.totpSecret), passphrase: "short" });
		expect(weak.status).toBe(400);
		expect(((await weak.json()) as { error: string }).error).toContain("at least 12 characters");

		const member = await signedInAdmin("member");
		expect((await call(member, "POST", "/export-file", { siteIds: [site.id], password: PASSWORD, passphrase: PASSPHRASE })).status).toBe(403);
		const { token } = await createApiToken(admin.userId, { name: "export", scope: "full" });
		expect((await call(null, "POST", "/export-file", { siteIds: [site.id], passphrase: PASSPHRASE }, { authorization: `Bearer ${token}` })).status).toBe(403);

		const exported = await exportFile({ password: PASSWORD, totpCode: await generateTOTP(admin.totpSecret), passphrase: PASSPHRASE });
		expect(exported.status).toBe(200);
		expect(exported.headers.get("content-type")).toBe("application/octet-stream");
		expect(exported.headers.get("content-disposition")).toMatch(/^attachment; filename="burrowgate-export-[0-9a-f]{8}\.test-\d{4}-\d{2}-\d{2}\.bgsites"$/u);
		expect(exported.headers.get("cache-control")).toBe("no-store");
		expect(exported.headers.get("x-burrowgate-export-fingerprint")).toMatch(/^[0-9A-F]{4}(-[0-9A-F]{4}){4}$/u);
		const file = new Uint8Array(await exported.arrayBuffer());
		expect(new TextDecoder().decode(file.subarray(0, 8))).toBe("BGSITES1");

		const upload = (passphrase: string, who: TestAdmin | null = admin, headers: Record<string, string> = {}) => {
			const form = new FormData();
			form.set("passphrase", passphrase);
			form.set("file", new Blob([file]), "export.bgsites");
			const request = new Request(`${API}/import-file`, {
				method: "POST",
				headers: { ...(who ? { cookie: who.cookie } : {}), "x-burrowgate-admin": "1", ...headers },
				body: form,
			});
			return request.arrayBuffer().then((body) =>
				app.handle(
					new Request(`${API}/import-file`, {
						method: "POST",
						headers: { ...Object.fromEntries(request.headers), "content-length": String(body.byteLength) },
						body,
					}),
				),
			);
		};
		expect((await upload(PASSPHRASE, null)).status).toBe(401);
		expect((await upload(PASSPHRASE, member)).status).toBe(403);
		expect((await upload(PASSPHRASE, admin, { origin: "https://evil.example" })).status).toBe(403);
		const wrong = await upload("not the passphrase");
		expect(wrong.status).toBe(400);
		expect(((await wrong.json()) as { error: string }).error).toContain("passphrase is wrong");

		const imported = await upload(PASSPHRASE);
		expect(imported.status).toBe(201);
		const { offer } = (await imported.json()) as {
			offer: { id: string; status: string; fromFile: boolean; fingerprint: string; manifest: { conflicts: string[] } };
		};
		expect(offer.status).toBe("pending");
		expect(offer.fromFile).toBe(true);
		expect(offer.fingerprint).toBe(exported.headers.get("x-burrowgate-export-fingerprint")!);
		expect(offer.manifest.conflicts.length).toBeGreaterThan(0);
		const listed = (await (await call(admin, "GET", "")).json()) as { offers: Array<{ id: string; fromFile: boolean }> };
		expect(listed.offers.find((candidate) => candidate.id === offer.id)?.fromFile).toBe(true);
		expect((await call(admin, "POST", `/offers/${offer.id}/reject`)).status).toBe(200);
	});

	test("the import refuses an upload that is not a form or has no file", async () => {
		const notForm = await call(admin, "POST", "/import-file", { passphrase: PASSPHRASE }, { "content-length": "40" });
		expect(notForm.status).toBe(400);
		const form = new FormData();
		form.set("passphrase", PASSPHRASE);
		const request = new Request(`${API}/import-file`, { method: "POST", headers: { cookie: admin.cookie, "x-burrowgate-admin": "1" }, body: form });
		const body = await request.arrayBuffer();
		const noFile = await app.handle(
			new Request(`${API}/import-file`, {
				method: "POST",
				headers: { ...Object.fromEntries(request.headers), "content-length": String(body.byteLength) },
				body,
			}),
		);
		expect(noFile.status).toBe(400);
		expect(((await noFile.json()) as { error: string }).error).toBe("Choose an export file");
		const tooLarge = await call(admin, "POST", "/import-file", {}, { "content-length": "999999999999" });
		expect(tooLarge.status).toBe(413);
	});

	test("accept re-asks for the second factor and reports a missing offer", async () => {
		expect((await call(admin, "POST", "/offers/smo_missing/accept", { password: PASSWORD })).status).toBe(401);
		expect((await call(admin, "POST", "/offers/smo_missing/accept", { password: PASSWORD, totpCode: await generateTOTP(admin.totpSecret) })).status).toBe(404);
		expect((await call(admin, "POST", "/offers/smo_missing/reject")).status).toBe(404);
	});
});

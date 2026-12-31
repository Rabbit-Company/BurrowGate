import { describe, expect, test } from "bun:test";
import { generateTOTP } from "@rabbit-company/totp";
import { Web } from "@rabbit-company/web";
import { repository } from "../src/db/repository.ts";
import { registerAdminRoutes } from "../src/routes/admin-routes.ts";
import { claimAccessTwoFactorAttempt, clearAccessTwoFactorFailures } from "../src/services/access-list-service.ts";
import { claimTwoFactorAttempt, clearTwoFactorFailures } from "../src/services/admin-auth-service.ts";
import { createAdminUser } from "../src/services/admin-user-service.ts";
import { encryptSecret } from "../src/services/secret-encryption-service.ts";
import { generateSecret } from "../src/services/totp-service.ts";

const app = new Web();
registerAdminRoutes(app);
const ORIGIN = "http://admin.test";
const PASSWORD = "correct horse battery staple";
const ATTEMPTS = 8;

async function administrator() {
	const username = `second-factor-${crypto.randomUUID()}`;
	const user = await createAdminUser({ username, password: PASSWORD, role: "administrator" }, "test-suite");
	const secret = generateSecret();
	const record = (await repository.adminUserById(user.id))!;
	await repository.updateAdminUser({ ...record, totp_secret_encrypted: await encryptSecret(secret), totp_enrolled_at: Date.now(), must_enroll_totp: 0 });
	return { id: user.id, username, secret };
}

async function passwordLogin(username: string): Promise<string> {
	const response = await app.handle(
		new Request(`${ORIGIN}/_burrowgate/admin/login`, { method: "POST", body: new URLSearchParams({ username, password: PASSWORD }) }),
	);
	expect(response.status).toBe(302);
	expect(response.headers.get("location")).toBe("/_burrowgate/admin/login/verify");
	return response.headers.get("set-cookie")!.split(";")[0]!;
}

async function submitCode(cookie: string, code: string): Promise<number> {
	const response = await app.handle(
		new Request(`${ORIGIN}/_burrowgate/admin/login/verify`, { method: "POST", headers: { cookie }, body: new URLSearchParams({ code }) }),
	);
	return response.status;
}

async function wrongCode(secret: string): Promise<string> {
	return String((Number(await generateTOTP(secret)) + 500_000) % 1_000_000).padStart(6, "0");
}

describe("dashboard second-factor attempt limit", () => {
	test("a new password login does not buy a new set of guesses", async () => {
		const admin = await administrator();
		const wrong = await wrongCode(admin.secret);
		for (let attempt = 0; attempt < ATTEMPTS; attempt += 1) {
			expect(await submitCode(await passwordLogin(admin.username), wrong), `attempt ${attempt + 1}`).toBe(401);
		}
		const fresh = await passwordLogin(admin.username);
		expect(await submitCode(fresh, wrong)).toBe(429);
		expect(await submitCode(fresh, await generateTOTP(admin.secret))).toBe(429);
	});

	test("guesses sent at the same moment are still counted one by one", async () => {
		const admin = await administrator();
		const wrong = await wrongCode(admin.secret);
		const cookie = await passwordLogin(admin.username);
		const statuses = await Promise.all(Array.from({ length: 60 }, () => submitCode(cookie, wrong)));
		expect(statuses.filter((status) => status === 401).length).toBe(ATTEMPTS);
		expect(statuses.filter((status) => status === 429).length).toBe(60 - ATTEMPTS);
	});

	test("one account running out of guesses does not affect another", async () => {
		const [first, second] = [await administrator(), await administrator()];
		const cookie = await passwordLogin(first.username);
		for (let attempt = 0; attempt < ATTEMPTS; attempt += 1) await submitCode(cookie, await wrongCode(first.secret));
		expect(await submitCode(cookie, await wrongCode(first.secret))).toBe(429);
		expect(await submitCode(await passwordLogin(second.username), await generateTOTP(second.secret))).toBe(302);
	});

	test("a correct code restores the full allowance", async () => {
		const admin = await administrator();
		const wrong = await wrongCode(admin.secret);
		for (let attempt = 0; attempt < ATTEMPTS - 1; attempt += 1) expect(await submitCode(await passwordLogin(admin.username), wrong)).toBe(401);
		expect(await submitCode(await passwordLogin(admin.username), await generateTOTP(admin.secret))).toBe(302);
		for (let attempt = 0; attempt < ATTEMPTS; attempt += 1) expect(await submitCode(await passwordLogin(admin.username), wrong)).toBe(401);
		expect(await submitCode(await passwordLogin(admin.username), wrong)).toBe(429);
	});
});

describe("recovery code regeneration", () => {
	async function signedIn() {
		const admin = await administrator();
		const response = await app.handle(
			new Request(`${ORIGIN}/_burrowgate/admin/login/verify`, {
				method: "POST",
				headers: { cookie: await passwordLogin(admin.username) },
				body: new URLSearchParams({ code: await generateTOTP(admin.secret) }),
			}),
		);
		expect(response.status).toBe(302);
		const cookie = response.headers
			.getSetCookie()
			.map((value) => value.split(";")[0]!)
			.join("; ");
		return { ...admin, cookie };
	}

	async function regenerate(cookie: string, code: string): Promise<Response> {
		return app.handle(
			new Request(`${ORIGIN}/_burrowgate/api/admin/me/recovery-codes/regenerate`, {
				method: "POST",
				headers: { cookie, origin: ORIGIN, "x-burrowgate-admin": "1", "content-type": "application/json" },
				body: JSON.stringify({ code }),
			}),
		);
	}

	test("guessing the code with a signed-in session runs into the same limit", async () => {
		const admin = await signedIn();
		const wrong = await wrongCode(admin.secret);
		for (let attempt = 0; attempt < ATTEMPTS; attempt += 1) expect((await regenerate(admin.cookie, wrong)).status, `attempt ${attempt + 1}`).toBe(400);
		const limited = await regenerate(admin.cookie, wrong);
		expect(limited.status).toBe(429);
		expect(Number(limited.headers.get("retry-after"))).toBeGreaterThan(0);
		expect((await regenerate(admin.cookie, await generateTOTP(admin.secret))).status).toBe(429);
	});

	test("a correct code still works after a few wrong ones and restores the allowance", async () => {
		const admin = await signedIn();
		const wrong = await wrongCode(admin.secret);
		for (let attempt = 0; attempt < 3; attempt += 1) expect((await regenerate(admin.cookie, wrong)).status).toBe(400);
		const response = await regenerate(admin.cookie, await generateTOTP(admin.secret));
		expect(response.status).toBe(200);
		expect(((await response.json()) as { codes: string[] }).codes.length).toBeGreaterThan(0);
		for (let attempt = 0; attempt < ATTEMPTS; attempt += 1) expect((await regenerate(admin.cookie, wrong)).status).toBe(400);
		expect((await regenerate(admin.cookie, wrong)).status).toBe(429);
	});
});

describe("second-factor attempt counters", () => {
	const counters = [
		{ name: "dashboard", claim: claimTwoFactorAttempt, clear: clearTwoFactorFailures },
		{ name: "access list", claim: claimAccessTwoFactorAttempt, clear: clearAccessTwoFactorFailures },
	];

	for (const { name, claim, clear } of counters) {
		test(`${name}: an attempt is counted when it is claimed, and the limit is per account`, () => {
			const account = `account-${crypto.randomUUID()}`;
			const other = `account-${crypto.randomUUID()}`;
			for (let attempt = 0; attempt < ATTEMPTS; attempt += 1) expect(claim(account)).toBe(0);
			expect(claim(account)).toBeGreaterThan(0);
			expect(claim(account)).toBeLessThanOrEqual(60);
			expect(claim(other)).toBe(0);
			clear(account);
			expect(claim(account)).toBe(0);
		});
	}
});

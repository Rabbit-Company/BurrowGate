import { afterEach, describe, expect, test } from "bun:test";
import { Web } from "@rabbit-company/web";
import { config } from "../src/config.ts";
import { repository } from "../src/db/repository.ts";
import { registerAdminRoutes } from "../src/routes/admin-routes.ts";
import { authenticateAccessUser, createAccessUser, updateAccessUser } from "../src/services/access-list-service.ts";
import { authenticateAdminPassword } from "../src/services/admin-auth-service.ts";
import { clearAllowlistFromEnvironment, createAdminUser, replaceOwnAllowlist } from "../src/services/admin-user-service.ts";
import { canonicalNetwork, normalizeAllowlist, signInAllowedFrom } from "../src/services/login-allowlist-service.ts";
import { createAdminSession } from "../src/services/session-service.ts";
import { createSite } from "../src/services/site-service.ts";

let requestIp = "192.0.2.10";
const app = new Web();
app.use(async (ctx, next) => {
	ctx.clientIp = requestIp;
	return next();
});
registerAdminRoutes(app);

async function sessionCookie(username: string, userId: string): Promise<string> {
	const { cookie } = await createAdminSession(new Request("http://admin.test/"), username, userId);
	return cookie.split(";")[0]!;
}

function adminRequest(path: string, cookie: string, method = "GET", body?: unknown): Request {
	return new Request(`http://admin.test/_burrowgate/api/admin${path}`, {
		method,
		headers: { cookie, "content-type": "application/json", "x-burrowgate-admin": "1" },
		body: body === undefined ? undefined : JSON.stringify(body),
	});
}

async function newAdmin(role: "administrator" | "member" = "administrator") {
	return createAdminUser({ username: `allowlist-${crypto.randomUUID()}`, password: "password123", role }, "test-suite");
}

afterEach(() => {
	requestIp = "192.0.2.10";
	config.admin.allowlistResetUsername = "";
});

describe("allowlist entries", () => {
	test("addresses and ranges are stored in canonical form", () => {
		expect(canonicalNetwork("203.0.113.7")).toBe("203.0.113.7");
		expect(canonicalNetwork(" 203.0.113.77/24 ")).toBe("203.0.113.0/24");
		expect(canonicalNetwork("2001:DB8:0:0::1/64")).toBe("2001:db8::/64");
		expect(canonicalNetwork("::ffff:198.51.100.4")).toBe("198.51.100.4");
		expect(normalizeAllowlist(["203.0.113.7", "203.0.113.7/32", "", "2001:db8::1"])).toEqual(["203.0.113.7", "2001:db8::1"]);
	});

	test("ranges that allow everyone and malformed entries are refused", () => {
		for (const bad of ["0.0.0.0/0", "::/0", "203.0.113.1/33", "203.0.113.1/2/3", "example.com", "203.0.113.256", "203.0.113.1/-1"]) {
			expect(canonicalNetwork(bad)).toBeNull();
		}
		expect(() => normalizeAllowlist(["203.0.113.7", "nope"])).toThrow('"nope" is not a valid IP address or range');
		expect(() => normalizeAllowlist(Array.from({ length: 51 }, (_, index) => `198.51.100.${index}`))).toThrow("At most 50");
	});

	test("matching covers ranges and IPv4-mapped clients, and a damaged list refuses everyone", () => {
		const stored = JSON.stringify(["203.0.113.0/24", "2001:db8::/48"]);
		expect(signInAllowedFrom(null, "198.51.100.1")).toBe(true);
		expect(signInAllowedFrom(stored, "203.0.113.200")).toBe(true);
		expect(signInAllowedFrom(stored, "::ffff:203.0.113.9")).toBe(true);
		expect(signInAllowedFrom(stored, "2001:db8:0:5::1")).toBe(true);
		expect(signInAllowedFrom(stored, "198.51.100.1")).toBe(false);
		expect(signInAllowedFrom(stored, "unknown")).toBe(false);
		expect(signInAllowedFrom("not json", "203.0.113.5")).toBe(false);
		expect(signInAllowedFrom(JSON.stringify(["0.0.0.0/0"]), "203.0.113.5")).toBe(false);
	});
});

describe("administrator sign-in", () => {
	test("a correct password from outside the list is refused like a wrong one", async () => {
		const admin = await newAdmin();
		const record = (await repository.adminUserById(admin.id))!;
		await repository.updateAdminUser({ ...record, allowed_ips: JSON.stringify(["203.0.113.0/24"]), updated_at: Date.now() });

		const outside = await authenticateAdminPassword("198.51.100.20", admin.username, "password123");
		expect(outside).toEqual({ user: null, retryAfterSeconds: 0 });
		const inside = await authenticateAdminPassword("203.0.113.20", admin.username, "password123");
		expect(inside.user?.id).toBe(admin.id);
	});

	test("saving your own list requires your password and your current address", async () => {
		const admin = await newAdmin("member");
		const cookie = await sessionCookie(admin.username, admin.id);

		const current = await app.handle(adminRequest("/me/allowed-ips", cookie));
		expect(await current.json()).toEqual({ allowedIps: [], currentIp: "192.0.2.10", passwordRequired: true });

		const lockout = await app.handle(adminRequest("/me/allowed-ips", cookie, "PUT", { allowedIps: ["203.0.113.0/24"], currentPassword: "password123" }));
		expect(lockout.status).toBe(400);
		expect(((await lockout.json()) as { error: string }).error).toContain("must include the IP address you are connecting from");

		const wrongPassword = await app.handle(adminRequest("/me/allowed-ips", cookie, "PUT", { allowedIps: ["192.0.2.0/24"], currentPassword: "nope" }));
		expect(wrongPassword.status).toBe(400);
		expect(((await wrongPassword.json()) as { error: string }).error).toBe("Current password is incorrect");

		const saved = await app.handle(
			adminRequest("/me/allowed-ips", cookie, "PUT", { allowedIps: ["192.0.2.0/24", "203.0.113.7"], currentPassword: "password123" }),
		);
		expect(saved.status).toBe(200);
		expect(await saved.json()).toEqual({ allowedIps: ["192.0.2.0/24", "203.0.113.7"] });
		expect((await repository.adminUserById(admin.id))?.allowed_ips).toBe(JSON.stringify(["192.0.2.0/24", "203.0.113.7"]));

		const cleared = await app.handle(adminRequest("/me/allowed-ips", cookie, "PUT", { allowedIps: [], currentPassword: "password123" }));
		expect(await cleared.json()).toEqual({ allowedIps: [] });
		expect((await repository.adminUserById(admin.id))?.allowed_ips).toBeNull();
	});

	test("an account created by single sign-on saves without a password", async () => {
		const admin = await newAdmin("member");
		const record = (await repository.adminUserById(admin.id))!;
		await repository.updateAdminUser({ ...record, auth_source: "sso", sso_subject: `subject-${admin.id}`, updated_at: Date.now() });
		expect(await replaceOwnAllowlist(admin.id, ["192.0.2.10"], undefined)).toEqual(["192.0.2.10"]);
	});

	test("only administrators can clear another user's list", async () => {
		const target = await newAdmin("member");
		const record = (await repository.adminUserById(target.id))!;
		await repository.updateAdminUser({ ...record, allowed_ips: JSON.stringify(["203.0.113.7"]), updated_at: Date.now() });
		const member = await newAdmin("member");
		const administrator = await newAdmin();

		const forbidden = await app.handle(adminRequest(`/users/${target.id}/allowed-ips`, await sessionCookie(member.username, member.id), "DELETE"));
		expect(forbidden.status).toBe(403);
		expect((await repository.adminUserById(target.id))?.allowed_ips).not.toBeNull();

		const cleared = await app.handle(adminRequest(`/users/${target.id}/allowed-ips`, await sessionCookie(administrator.username, administrator.id), "DELETE"));
		expect(cleared.status).toBe(200);
		expect((await repository.adminUserById(target.id))?.allowed_ips).toBeNull();

		const listed = await app.handle(adminRequest("/users", await sessionCookie(administrator.username, administrator.id)));
		const items = ((await listed.json()) as { items: unknown }).items as Array<{ id: string; allowedIps: string[] }>;
		expect(items.find((item) => item.id === target.id)?.allowedIps).toEqual([]);
	});

	test("BG_ADMIN_ALLOWLIST_RESET clears the named user's list at startup", async () => {
		const admin = await newAdmin();
		const record = (await repository.adminUserById(admin.id))!;
		await repository.updateAdminUser({ ...record, allowed_ips: JSON.stringify(["203.0.113.7"]), updated_at: Date.now() });
		config.admin.allowlistResetUsername = admin.username;
		await clearAllowlistFromEnvironment();
		expect((await repository.adminUserById(admin.id))?.allowed_ips).toBeNull();
	});
});

describe("access-list sign-in", () => {
	test("administrators set a member's list and sign-in from elsewhere is refused", async () => {
		const site = (await createSite({ name: "Allowlist site", publicHost: `allowlist-${crypto.randomUUID()}.test`, originUrl: "http://origin.test" })).site;
		const member = await createAccessUser(site.id, {
			username: `allowlist-member-${crypto.randomUUID()}`,
			password: "password123",
			allowedIps: ["203.0.113.0/24"],
		});
		expect(member.allowedIps).toEqual(["203.0.113.0/24"]);

		expect((await authenticateAccessUser(site.id, "198.51.100.30", member.username, "password123")).user).toBeNull();
		expect((await authenticateAccessUser(site.id, "203.0.113.30", member.username, "password123")).user?.id).toBe(member.id);

		await expect(updateAccessUser(site.id, member.id, { allowedIps: ["bad entry"] })).rejects.toThrow('"bad entry" is not a valid IP address or range');
		const kept = await updateAccessUser(site.id, member.id, { enabled: true });
		expect(kept.allowedIps).toEqual(["203.0.113.0/24"]);
		const opened = await updateAccessUser(site.id, member.id, { allowedIps: [] });
		expect(opened.allowedIps).toEqual([]);
		expect((await authenticateAccessUser(site.id, "198.51.100.31", member.username, "password123")).user?.id).toBe(member.id);
	});
});

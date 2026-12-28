import { describe, expect, test } from "bun:test";
import { authenticateAccessUser, createAccessUser } from "../src/services/access-list-service.ts";
import { authenticateAdminPassword } from "../src/services/admin-auth-service.ts";
import { createAdminUser } from "../src/services/admin-user-service.ts";
import { createSite } from "../src/services/site-service.ts";

describe("password login lockouts are scoped to the client address", () => {
	test("failed administrator logins from one address do not lock the account for another address", async () => {
		const admin = await createAdminUser({ username: `lockout-admin-${crypto.randomUUID()}`, password: "password123", role: "administrator" }, "test-suite");
		const attacker = "198.51.100.77";
		for (let attempt = 0; attempt < 12; attempt++) await authenticateAdminPassword(attacker, admin.username, "wrong-password");

		const blocked = await authenticateAdminPassword(attacker, admin.username, "password123");
		expect(blocked.user).toBeNull();
		expect(blocked.retryAfterSeconds).toBeGreaterThan(0);

		const owner = await authenticateAdminPassword("192.0.2.15", admin.username, "password123");
		expect(owner.retryAfterSeconds).toBe(0);
		expect(owner.user?.id).toBe(admin.id);
	});

	test("failed access-list logins from one address do not lock the member for another address", async () => {
		const site = (await createSite({ name: "Lockout scope site", publicHost: `lockout-${crypto.randomUUID()}.test`, originUrl: "http://origin.test" })).site;
		const member = await createAccessUser(site.id, { username: `lockout-member-${crypto.randomUUID()}`, password: "password123" });
		const attacker = "198.51.100.78";
		for (let attempt = 0; attempt < 12; attempt++) await authenticateAccessUser(site.id, attacker, member.username, "wrong-password");

		const blocked = await authenticateAccessUser(site.id, attacker, member.username, "password123");
		expect(blocked.user).toBeNull();
		expect(blocked.retryAfterSeconds).toBeGreaterThan(0);

		const owner = await authenticateAccessUser(site.id, "192.0.2.16", member.username, "password123");
		expect(owner.retryAfterSeconds).toBe(0);
		expect(owner.user?.id).toBe(member.id);
	});
});

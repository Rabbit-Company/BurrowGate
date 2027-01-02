import { afterEach, describe, expect, test } from "bun:test";
import { Web } from "@rabbit-company/web";
import { config, dashboardHostAllowed, isDashboardHost } from "../src/config.ts";
import { repository } from "../src/db/repository.ts";
import { registerAccessRoutes } from "../src/routes/access-routes.ts";
import { registerAdminRoutes } from "../src/routes/admin-routes.ts";
import { registerChallengeRoutes } from "../src/routes/challenge-routes.ts";
import {
	accessListView,
	authenticateAccessUser,
	resetAccessLoginRateLimits,
	createAccessUser,
	generateAccessUserApiToken,
	importAccessUsers,
	resolveApiTokenAccess,
	updateAccessSettings,
} from "../src/services/access-list-service.ts";
import { accessUserForSsoIdentity, siteSsoIdentityRefusal, siteSsoSettingsView, updateSiteSsoSettings } from "../src/services/access-sso-service.ts";
import { authenticateAdminPassword } from "../src/services/admin-auth-service.ts";
import { createAdminUser } from "../src/services/admin-user-service.ts";
import { createFlow } from "../src/services/challenge-service.ts";
import { captureHeaders, parseCapturedHeaders } from "../src/services/header-capture-service.ts";
import { upstreamHeaders } from "../src/services/proxy-service.ts";
import { createAccessSession, createAdminSession, findAccessSession, getAdminSession } from "../src/services/session-service.ts";
import { createSite } from "../src/services/site-service.ts";
import { handleWebSocketUpgrade } from "../src/services/websocket-proxy-service.ts";
import type { SiteSsoSettingsRecord } from "../src/types.ts";

const unique = () => crypto.randomUUID().slice(0, 8);

async function newSite(name: string, extra: Record<string, unknown> = {}) {
	return (await createSite({ name: `${name} ${unique()}`, publicHost: `${name}-${unique()}.test`, originUrl: "http://origin.test", ...extra })).site;
}

function cookieValue(setCookies: string[], name: string): string | null {
	const match = setCookies.find((cookie) => cookie.startsWith(`${name}=`));
	return match ? match.slice(name.length + 1).split(";")[0]! : null;
}

describe("visitor session cookies", () => {
	const accessApp = new Web();
	registerAccessRoutes(accessApp);

	test("a login gives the session a new token and the old one stops working", async () => {
		const site = await newSite("rotate");
		await createAccessUser(site.id, { username: `rotate-${unique()}@example.test`, password: "password123" });
		const users = await repository.accessUsersForSite(site.id);
		await updateAccessSettings(site.id, { enabled: true });
		const origin = `https://${site.public_host}`;
		const created = await createAccessSession(new Request(`${origin}/`), site, "198.51.100.10", "agent", { method: "test" });
		const before = created.cookie.split(";")[0]!;
		expect(before.startsWith("__Host-bg_session=")).toBe(true);

		const response = await accessApp.handle(
			new Request(`${origin}/_burrowgate/access/login`, {
				method: "POST",
				headers: { cookie: before, "content-type": "application/x-www-form-urlencoded" },
				body: new URLSearchParams({ username: users[0]!.username, password: "password123", return: "/" }).toString(),
			}),
		);
		expect(response.status).toBe(302);
		const rotated = cookieValue(response.headers.getSetCookie(), "__Host-bg_session");
		expect(rotated).toBeTruthy();
		expect(rotated).not.toBe(created.token);

		expect(await findAccessSession(new Request(`${origin}/`, { headers: { cookie: before } }), site, "198.51.100.10")).toBeNull();
		const session = await findAccessSession(new Request(`${origin}/`, { headers: { cookie: `__Host-bg_session=${rotated}` } }), site, "198.51.100.10");
		expect(session?.id).toBe(created.record.id);
		expect(session?.access_user_id).toBe(users[0]!.id);
	});

	test("a planted session is useless after the victim signs in", async () => {
		const site = await newSite("fixation");
		const username = `victim-${unique()}@example.test`;
		await createAccessUser(site.id, { username, password: "password123" });
		await updateAccessSettings(site.id, { enabled: true });
		const origin = `https://${site.public_host}`;
		const attacker = await createAccessSession(new Request(`${origin}/`), site, "203.0.113.66", "agent", { method: "test" });

		const response = await accessApp.handle(
			new Request(`${origin}/_burrowgate/access/login`, {
				method: "POST",
				headers: { cookie: `__Host-bg_session=${attacker.token}`, "content-type": "application/x-www-form-urlencoded" },
				body: new URLSearchParams({ username, password: "password123", return: "/" }).toString(),
			}),
		);
		expect(response.status).toBe(302);
		const replay = await findAccessSession(new Request(`${origin}/`, { headers: { cookie: `__Host-bg_session=${attacker.token}` } }), site, "203.0.113.66");
		expect(replay).toBeNull();
	});

	test("the plain cookie name is not read over HTTPS", async () => {
		const site = await newSite("cookie-name");
		const created = await createAccessSession(new Request(`https://${site.public_host}/`), site, "198.51.100.11", "agent", { method: "test" });
		const overHttps = (name: string) => new Request(`https://${site.public_host}/`, { headers: { cookie: `${name}=${created.token}` } });
		expect(await findAccessSession(overHttps("bg_session"), site, "198.51.100.11")).toBeNull();
		expect((await findAccessSession(overHttps("__Host-bg_session"), site, "198.51.100.11"))?.id).toBe(created.record.id);
	});

	test("the plain cookie name still works over HTTP", async () => {
		const site = await newSite("cookie-http");
		const created = await createAccessSession(new Request(`http://${site.public_host}/`), site, "198.51.100.12", "agent", { method: "test" });
		expect(created.cookie.startsWith("bg_session=")).toBe(true);
		const request = new Request(`http://${site.public_host}/`, { headers: { cookie: `bg_session=${created.token}` } });
		expect((await findAccessSession(request, site, "198.51.100.12"))?.id).toBe(created.record.id);
	});

	test("a session token sent in a header is not rotated", async () => {
		const site = await newSite("header-token");
		const username = `header-${unique()}@example.test`;
		await createAccessUser(site.id, { username, password: "password123" });
		await updateAccessSettings(site.id, { enabled: true });
		const origin = `https://${site.public_host}`;
		const created = await createAccessSession(new Request(`${origin}/`), site, "198.51.100.13", "agent", { method: "test" });
		const response = await accessApp.handle(
			new Request(`${origin}/_burrowgate/access/login`, {
				method: "POST",
				headers: { "x-burrow-token": created.token, "content-type": "application/x-www-form-urlencoded" },
				body: new URLSearchParams({ username, password: "password123", return: "/" }).toString(),
			}),
		);
		expect(response.status).toBe(302);
		expect(cookieValue(response.headers.getSetCookie(), "__Host-bg_session")).toBeNull();
		const session = await findAccessSession(new Request(`${origin}/`, { headers: { "x-burrow-token": created.token } }), site, "198.51.100.13");
		expect(session?.access_user_id).toBeTruthy();
	});

	test("an empty token header does not switch rotation off", async () => {
		const site = await newSite("empty-header");
		const username = `empty-${unique()}@example.test`;
		await createAccessUser(site.id, { username, password: "password123" });
		await updateAccessSettings(site.id, { enabled: true });
		const origin = `https://${site.public_host}`;
		const created = await createAccessSession(new Request(`${origin}/`), site, "198.51.100.14", "agent", { method: "test" });
		const response = await accessApp.handle(
			new Request(`${origin}/_burrowgate/access/login`, {
				method: "POST",
				headers: { cookie: created.cookie.split(";")[0]!, "x-burrow-token": "", "content-type": "application/x-www-form-urlencoded" },
				body: new URLSearchParams({ username, password: "password123", return: "/" }).toString(),
			}),
		);
		expect(response.status).toBe(302);
		expect(cookieValue(response.headers.getSetCookie(), "__Host-bg_session")).toBeTruthy();
	});

	test("the plain dashboard cookie name is not read over HTTPS", async () => {
		const admin = await createAdminUser({ username: `cookie-admin-${unique()}`, password: "password123", role: "administrator" }, "test-suite");
		const { token } = await createAdminSession(new Request("https://admin.test/"), admin.username, admin.id);
		expect(await getAdminSession(new Request("https://admin.test/", { headers: { cookie: `bg_admin=${token}` } }))).toBeNull();
		expect(await getAdminSession(new Request("https://admin.test/", { headers: { cookie: `__Host-bg_admin=${token}` } }))).not.toBeNull();
	});
});

describe("password attempt limit", () => {
	test("a burst of parallel guesses cannot pass the site login limit", async () => {
		resetAccessLoginRateLimits();
		const site = await newSite("burst");
		await createAccessUser(site.id, { username: `burst-${unique()}@example.test`, password: "password123" });
		const results = await Promise.all(
			Array.from({ length: 30 }, () => authenticateAccessUser(site.id, "198.51.100.40", "nobody@example.test", "wrong-password")),
		);
		expect(results.filter((result) => result.retryAfterSeconds === 0).length).toBe(8);
		expect(results.filter((result) => result.retryAfterSeconds > 0).length).toBe(22);
	});

	test("a correct password still clears the count", async () => {
		resetAccessLoginRateLimits();
		const site = await newSite("clear");
		const username = `clear-${unique()}@example.test`;
		await createAccessUser(site.id, { username, password: "password123" });
		for (let attempt = 0; attempt < 5; attempt += 1) await authenticateAccessUser(site.id, "198.51.100.41", username, "wrong-password");
		expect((await authenticateAccessUser(site.id, "198.51.100.41", username, "password123")).user).not.toBeNull();
		const results = await Promise.all(Array.from({ length: 8 }, () => authenticateAccessUser(site.id, "198.51.100.41", username, "wrong-password")));
		expect(results.every((result) => result.retryAfterSeconds === 0)).toBe(true);
	});

	test("addresses of one IPv6 /64 share the site login limit", async () => {
		resetAccessLoginRateLimits();
		const site = await newSite("ipv6");
		for (let attempt = 0; attempt < 8; attempt += 1) {
			await authenticateAccessUser(site.id, `2001:db8:1:2::${(attempt + 1).toString(16)}`, "nobody@example.test", "wrong-password");
		}
		expect((await authenticateAccessUser(site.id, "2001:db8:1:2::ffff", "nobody@example.test", "wrong-password")).retryAfterSeconds).toBeGreaterThan(0);
		expect((await authenticateAccessUser(site.id, "2001:db8:1:3::1", "nobody@example.test", "wrong-password")).retryAfterSeconds).toBe(0);
	});

	test("a burst of parallel guesses cannot pass the dashboard login limit", async () => {
		const ip = `198.51.100.${60 + Math.floor(Math.random() * 100)}`;
		const results = await Promise.all(Array.from({ length: 30 }, () => authenticateAdminPassword(ip, `nobody-${unique()}`, "wrong-password")));
		const allowed = results.filter((result) => result.retryAfterSeconds === 0).length;
		expect(allowed).toBeGreaterThan(0);
		expect(allowed).toBeLessThan(30);
		expect((await authenticateAdminPassword(ip, "nobody", "wrong-password")).retryAfterSeconds).toBeGreaterThan(0);
	});
});

describe("access-list API tokens and the origin", () => {
	test("a token BurrowGate accepted is removed before the origin", async () => {
		const site = await newSite("token");
		const user = await createAccessUser(site.id, { username: `token-${unique()}@example.test`, password: "password123" });
		await updateAccessSettings(site.id, { enabled: true });
		const { token } = await generateAccessUserApiToken(site.id, user.id);
		expect(token.startsWith("bgal_")).toBe(true);

		const request = new Request(`https://${site.public_host}/api`, { headers: { authorization: `Bearer ${token}` } });
		expect((await resolveApiTokenAccess(request, site, "198.51.100.20"))?.user.id).toBe(user.id);
		const headers = await upstreamHeaders(request, site, "198.51.100.20", null, "verified", "https");
		expect(headers.has("authorization")).toBe(false);
	});

	test("a token issued before the prefix existed is removed too", async () => {
		const site = await newSite("legacy-token");
		const user = await createAccessUser(site.id, { username: `legacy-${unique()}@example.test`, password: "password123" });
		await updateAccessSettings(site.id, { enabled: true });
		const legacy = "L".repeat(43);
		const stored = (await repository.accessUserForSite(site.id, user.id))!;
		await repository.updateAccessUser({
			...stored,
			api_token_hash: new Bun.CryptoHasher("sha256").update(legacy).digest("hex"),
			api_token_created_at: Date.now(),
		});
		const request = new Request(`https://${site.public_host}/api`, { headers: { authorization: `Bearer ${legacy}` } });
		expect((await resolveApiTokenAccess(request, site, "198.51.100.21"))?.user.id).toBe(user.id);
		expect((await upstreamHeaders(request, site, "198.51.100.21", null, "verified", "https")).has("authorization")).toBe(false);
	});

	test("a token of a user from another site is removed and does not sign in", async () => {
		const home = await newSite("token-home");
		const other = await newSite("token-other");
		const user = await createAccessUser(home.id, { username: `elsewhere-${unique()}@example.test`, password: "password123" });
		await createAccessUser(other.id, { username: `resident-${unique()}@example.test`, password: "password123" });
		await updateAccessSettings(other.id, { enabled: true });
		const { token } = await generateAccessUserApiToken(home.id, user.id);
		const request = new Request(`https://${other.public_host}/api`, { headers: { authorization: `Bearer ${token}` } });
		expect(await resolveApiTokenAccess(request, other, "198.51.100.22")).toBeNull();
		expect((await upstreamHeaders(request, other, "198.51.100.22", null, "verified", "https")).has("authorization")).toBe(false);
	});

	test("an older token is removed on a site that does not use an access list", async () => {
		const home = await newSite("legacy-home");
		const open = await newSite("legacy-open");
		const user = await createAccessUser(home.id, { username: `legacy-open-${unique()}@example.test`, password: "password123" });
		const legacy = "M".repeat(43);
		const stored = (await repository.accessUserForSite(home.id, user.id))!;
		await repository.updateAccessUser({
			...stored,
			api_token_hash: new Bun.CryptoHasher("sha256").update(legacy).digest("hex"),
			api_token_created_at: Date.now(),
		});
		const request = new Request(`https://${open.public_host}/api`, { headers: { authorization: `Bearer ${legacy}` } });
		expect((await upstreamHeaders(request, open, "198.51.100.24", null, "allowlisted", "https")).has("authorization")).toBe(false);
		const unknown = new Request(`https://${open.public_host}/api`, { headers: { authorization: `Bearer ${"N".repeat(43)}` } });
		expect((await upstreamHeaders(unknown, open, "198.51.100.24", null, "allowlisted", "https")).get("authorization")).toBe(`Bearer ${"N".repeat(43)}`);
	});

	test("an application's own bearer token still reaches the origin", async () => {
		const site = await newSite("app-token");
		await createAccessUser(site.id, { username: `resident-${unique()}@example.test`, password: "password123" });
		await updateAccessSettings(site.id, { enabled: true });
		const request = new Request(`https://${site.public_host}/api`, { headers: { authorization: "Bearer application-token-123" } });
		expect(await resolveApiTokenAccess(request, site, "198.51.100.23")).toBeNull();
		expect((await upstreamHeaders(request, site, "198.51.100.23", null, "verified", "https")).get("authorization")).toBe("Bearer application-token-123");
	});
});

describe("WebSocket upgrades", () => {
	const server = { requestIP: () => ({ address: "198.51.100.30" }), upgrade: () => false };
	const upgradeRequest = (host: string, userAgent: string) =>
		new Request(`http://${host}/socket`, {
			headers: {
				host,
				upgrade: "websocket",
				connection: "Upgrade",
				"sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ==",
				"sec-websocket-version": "13",
				"user-agent": userAgent,
			},
		});

	test("a blocked bot is refused on a WebSocket like on a page", async () => {
		const site = await newSite("ws-bot", { defaultAccessMode: "bypass", botPolicy: { blockedBots: ["gptbot"] } });
		const response = await handleWebSocketUpgrade(upgradeRequest(site.public_host, "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)"), server);
		expect(response?.status).toBe(403);
		expect(response?.headers.get("x-burrowgate-error-code")).toBe("bot_blocked");
	});

	test("a request target over the route limit is refused on a WebSocket", async () => {
		const site = await newSite("ws-limit", { defaultAccessMode: "bypass", http: { limits: { maxRequestTargetBytes: 64 } } });
		const request = new Request(`http://${site.public_host}/socket?${"x".repeat(200)}`, {
			headers: {
				host: site.public_host,
				upgrade: "websocket",
				connection: "Upgrade",
				"sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ==",
				"sec-websocket-version": "13",
			},
		});
		const response = await handleWebSocketUpgrade(request, server);
		expect(response?.status).toBe(414);
	});
});

describe("dashboard hostnames", () => {
	afterEach(() => {
		config.admin.hosts.length = 0;
	});

	test("every hostname is allowed while the setting is empty", () => {
		expect(dashboardHostAllowed("app.example.test")).toBe(true);
		expect(isDashboardHost("app.example.test")).toBe(false);
	});

	test("only listed hostnames are allowed once the setting is used", () => {
		config.admin.hosts.push("admin.example.test", "[2001:db8::1]");
		expect(dashboardHostAllowed("admin.example.test")).toBe(true);
		expect(dashboardHostAllowed("ADMIN.example.test:8443")).toBe(true);
		expect(dashboardHostAllowed("admin.example.test.")).toBe(true);
		expect(dashboardHostAllowed("[2001:db8::1]:443")).toBe(true);
		expect(dashboardHostAllowed("app.example.test")).toBe(false);
		expect(dashboardHostAllowed("admin.example.test.evil.test")).toBe(false);
		expect(dashboardHostAllowed("evil-admin.example.test")).toBe(false);
	});

	test("a site manager cannot move a site onto a dashboard hostname", async () => {
		config.admin.hosts.push("admin.example.test");
		const adminApp = new Web();
		registerAdminRoutes(adminApp);
		const site = await newSite("host-move");
		const manager = await createAdminUser(
			{ username: `host-manager-${unique()}`, password: "password123", role: "member", sitePermissions: [{ siteId: site.id, level: "manager" }] },
			"test-suite",
		);
		const { cookie } = await createAdminSession(new Request("http://admin.example.test/"), manager.username, manager.id);
		const response = await adminApp.handle(
			new Request(`http://admin.example.test/_burrowgate/api/admin/sites/${site.id}`, {
				method: "PUT",
				headers: { cookie: cookie.split(";")[0]!, "content-type": "application/json", "x-burrowgate-admin": "1" },
				body: JSON.stringify({ publicHost: "admin.example.test" }),
			}),
		);
		expect(response.status).toBe(403);
		expect((await repository.siteById(site.id))?.public_host).toBe(site.public_host);
	});

	test("another spelling of a dashboard hostname is refused as well", async () => {
		config.admin.hosts.push("admin.example.test", "10.0.0.5", "[::1]");
		const adminApp = new Web();
		registerAdminRoutes(adminApp);
		const site = await newSite("host-spelling");
		const manager = await createAdminUser(
			{ username: `spelling-manager-${unique()}`, password: "password123", role: "member", sitePermissions: [{ siteId: site.id, level: "manager" }] },
			"test-suite",
		);
		const { cookie } = await createAdminSession(new Request("http://admin.example.test/"), manager.username, manager.id);
		const spellings = [
			"admin.example.test/",
			"ADMIN.example.test",
			"admin.example.test.",
			"admin.example.test:8443",
			"admin%2eexample.test",
			"%61dmin.example.test",
			"ad\tmin.example.test",
			"admin\u3002example.test",
			"\uff41dmin.example.test",
			"10.5",
			"0xa000005",
			"167772165",
			"[0:0:0:0:0:0:0:1]",
		];
		for (const publicHost of spellings) {
			const response = await adminApp.handle(
				new Request(`http://admin.example.test/_burrowgate/api/admin/sites/${site.id}`, {
					method: "PUT",
					headers: { cookie: cookie.split(";")[0]!, "content-type": "application/json", "x-burrowgate-admin": "1" },
					body: JSON.stringify({ publicHost }),
				}),
			);
			expect([publicHost, response.status]).toEqual([publicHost, 403]);
			expect((await repository.siteById(site.id))?.public_host).toBe(site.public_host);
		}
		const allowed = await adminApp.handle(
			new Request(`http://admin.example.test/_burrowgate/api/admin/sites/${site.id}`, {
				method: "PUT",
				headers: { cookie: cookie.split(";")[0]!, "content-type": "application/json", "x-burrowgate-admin": "1" },
				body: JSON.stringify({ publicHost: `other-${unique()}.example.test` }),
			}),
		);
		expect(allowed.status).toBe(200);
	});

	test("a port in the list or in the request is not part of the match", () => {
		config.admin.hosts.length = 0;
		expect(isDashboardHost("admin.example.test")).toBe(false);
		config.admin.hosts.push("admin.example.test");
		expect(isDashboardHost("admin.example.test:8443")).toBe(true);
		expect(dashboardHostAllowed("")).toBe(false);
		expect(dashboardHostAllowed("admin.example.test@evil.test")).toBe(false);
		expect(dashboardHostAllowed("admin.example.test/x")).toBe(false);
	});
});

describe("site hostnames and site managers", () => {
	afterEach(() => {
		config.admin.hosts.length = 0;
	});
	const adminApp = new Web();
	registerAdminRoutes(adminApp);

	async function managerOf(siteId: string) {
		const manager = await createAdminUser(
			{ username: `hostname-manager-${unique()}`, password: "password123", role: "member", sitePermissions: [{ siteId, level: "manager" }] },
			"test-suite",
		);
		const { cookie } = await createAdminSession(new Request("http://admin.example.test/"), manager.username, manager.id);
		return (siteId: string, body: unknown) =>
			adminApp.handle(
				new Request(`http://admin.example.test/_burrowgate/api/admin/sites/${siteId}`, {
					method: "PUT",
					headers: { cookie: cookie.split(";")[0]!, "content-type": "application/json", "x-burrowgate-admin": "1" },
					body: JSON.stringify(body),
				}),
			);
	}

	test("a manager can still save a site an administrator placed on the dashboard hostname", async () => {
		const host = `dashboard-${unique()}.example.test`;
		const site = await newSite("on-dashboard", { publicHost: host });
		config.admin.hosts.push(host);
		const put = await managerOf(site.id);
		expect((await put(site.id, { publicHost: host, name: `Renamed ${unique()}` })).status).toBe(200);
		expect((await put(site.id, { publicHost: host.toUpperCase() })).status).toBe(200);
	});

	test("a manager cannot take the hostname of another site on a different port", async () => {
		const mine = await newSite("port-mine");
		const theirs = await newSite("port-theirs");
		const put = await managerOf(mine.id);
		for (const publicHost of [`${theirs.public_host}:8443`, `${theirs.public_host.toUpperCase()}:8443`, `${theirs.public_host}.:9000`]) {
			expect([publicHost, (await put(mine.id, { publicHost })).status]).toEqual([publicHost, 403]);
		}
		expect((await repository.siteById(mine.id))?.public_host).toBe(mine.public_host);
		expect((await put(mine.id, { publicHost: `${mine.public_host}:8443` })).status).toBe(200);
	});
});

describe("captured headers", () => {
	const open = { redactAuthHeaders: false, redactedHeaders: [] };
	const captured = (headers: Headers) =>
		Object.fromEntries(parseCapturedHeaders(captureHeaders(headers, open)!.json).map(([name, value]) => [name.toLowerCase(), value]));

	test("BurrowGate credentials are hidden even when redaction is turned off", () => {
		for (const value of [`Bearer bgal_${"a".repeat(43)}`, `bearer  bgat_${"a".repeat(20)}`, `Bearer ${"L".repeat(43)}`, "Burrow session-token-value"]) {
			expect([value, captured(new Headers({ authorization: value })).authorization]).toEqual([value, "[redacted]"]);
		}
		const headers = captured(
			new Headers({
				"x-burrow-token": "session-token-value",
				"x-burrowgate-session-assertion": "assertion-value",
				cookie: "theme=dark; __Host-bg_session=secret-session; bg_session=other-secret; cart=42; bg_admin=admin-secret",
			}),
		);
		expect(headers["x-burrow-token"]).toBe("[redacted]");
		expect(headers["x-burrowgate-session-assertion"]).toBe("[redacted]");
		expect(headers.cookie).toBe("theme=dark; __Host-bg_session=[redacted]; bg_session=[redacted]; cart=42; bg_admin=[redacted]");
	});

	test("an application's own credentials stay visible when redaction is turned off", () => {
		expect(captured(new Headers({ authorization: "Bearer application-token-123" })).authorization).toBe("Bearer application-token-123");
		expect(captured(new Headers({ authorization: "Basic YXBwOnNlY3JldA==" })).authorization).toBe("Basic YXBwOnNlY3JldA==");
		expect(captured(new Headers({ cookie: "sid=abc; theme=dark" })).cookie).toBe("sid=abc; theme=dark");
	});

	test("a session cookie set by BurrowGate is hidden in captured response headers", () => {
		const response = new Headers();
		response.append("set-cookie", "__Host-bg_session=secret-session; Path=/; Secure; HttpOnly");
		response.append("set-cookie", "sid=abc; Path=/");
		const values = parseCapturedHeaders(captureHeaders(response, open)!.json).map(([, value]) => value);
		expect(values).toContain("[redacted]");
		expect(values).toContain("sid=abc; Path=/");
		expect(values.join(" ")).not.toContain("secret-session");
	});

	test("default redaction still hides the whole header", () => {
		const json = captureHeaders(new Headers({ authorization: "Bearer application-token-123", cookie: "sid=abc" }), {
			redactAuthHeaders: true,
			redactedHeaders: [],
		})!.json;
		expect(json).not.toContain("application-token-123");
		expect(json).not.toContain("sid=abc");
	});
});

describe("challenge pages and hostnames", () => {
	const challengeApp = new Web();
	registerChallengeRoutes(challengeApp);

	test("a challenge page opens only on the hostname of its own site", async () => {
		const site = await newSite("flow-home");
		const other = await newSite("flow-other");
		const flow = await createFlow(site, "/", "198.51.100.70", "agent-hash");
		const open = (host: string, path: string) => challengeApp.handle(new Request(`http://${host}${path}?flow=${flow.id}`));

		expect((await open(site.public_host, "/_burrowgate/verify")).status).toBe(200);
		expect((await open(site.public_host, "/_burrowgate/api/challenge/state")).status).toBe(200);
		for (const host of [other.public_host, "admin.example.test", "unknown.example.test"]) {
			expect((await open(host, "/_burrowgate/verify")).status).toBe(410);
			expect((await open(host, "/_burrowgate/api/challenge/state")).status).toBe(410);
			const verify = await challengeApp.handle(
				new Request(`http://${host}/_burrowgate/api/challenge/verify`, {
					method: "POST",
					headers: { "content-type": "application/json" },
					body: JSON.stringify({ flowId: flow.id, answer: {} }),
				}),
			);
			expect(verify.status).toBe(400);
			expect(verify.headers.get("set-cookie")).toBeNull();
		}
	});
});

describe("site single sign-on filters", () => {
	const settings = (patch: Partial<SiteSsoSettingsRecord>): SiteSsoSettingsRecord => ({
		site_id: "site-filter",
		enabled: 1,
		enforce_sso: 0,
		issuer_url: "https://login.example.test",
		client_id: "client",
		client_secret_encrypted: "secret",
		scopes: "openid email profile",
		button_label: "Single sign-on",
		auto_provision: 1,
		allowed_email_domains: null,
		allowed_groups: null,
		created_at: 0,
		updated_at: 0,
		...patch,
	});
	const identity = (patch: Record<string, unknown> = {}) => ({
		subject: "subject-1",
		email: "ana@example.test",
		emailVerified: true,
		name: "Ana",
		sid: null,
		groups: ["staff"],
		...patch,
	});

	test("no filter lets every identity through", () => {
		expect(siteSsoIdentityRefusal(settings({}), identity({ email: "anyone@gmail.test", groups: [] }))).toBeNull();
	});

	test("an allowed domain needs a verified address in that domain", () => {
		const filtered = settings({ allowed_email_domains: "example.test\ncorp.example.test" });
		expect(siteSsoIdentityRefusal(filtered, identity())).toBeNull();
		expect(siteSsoIdentityRefusal(filtered, identity({ email: "ana@corp.example.test" }))).toBeNull();
		expect(siteSsoIdentityRefusal(filtered, identity({ email: "ana@gmail.test" }))).not.toBeNull();
		expect(siteSsoIdentityRefusal(filtered, identity({ email: "ana@example.test.evil.test" }))).not.toBeNull();
		expect(siteSsoIdentityRefusal(filtered, identity({ email: "ana@notexample.test" }))).not.toBeNull();
		expect(siteSsoIdentityRefusal(filtered, identity({ emailVerified: false }))).not.toBeNull();
		expect(siteSsoIdentityRefusal(filtered, identity({ email: null }))).not.toBeNull();
	});

	test("an allowed group needs one of the groups in the claim", () => {
		const filtered = settings({ allowed_groups: "staff\nWiki Editors" });
		expect(siteSsoIdentityRefusal(filtered, identity())).toBeNull();
		expect(siteSsoIdentityRefusal(filtered, identity({ groups: ["guests", "Wiki Editors"] }))).toBeNull();
		expect(siteSsoIdentityRefusal(filtered, identity({ groups: ["guests"] }))).not.toBeNull();
		expect(siteSsoIdentityRefusal(filtered, identity({ groups: [] }))).not.toBeNull();
	});

	test("the filters are saved, returned and validated", async () => {
		const site = await newSite("sso-filter");
		const saved = await updateSiteSsoSettings(site.id, {
			autoProvision: false,
			allowedEmailDomains: ["@Example.test", "example.test", "corp.example.test"],
			allowedGroups: "staff\nWiki Editors\n\nstaff",
		});
		expect(saved.autoProvision).toBe(false);
		expect(saved.allowedEmailDomains).toEqual(["example.test", "corp.example.test"]);
		expect(saved.allowedGroups).toEqual(["staff", "Wiki Editors"]);
		expect(await siteSsoSettingsView(site.id)).toMatchObject({ autoProvision: false, allowedEmailDomains: ["example.test", "corp.example.test"] });
		const stored = await repository.siteSsoSettings(site.id);
		expect(stored?.auto_provision).toBe(0);
		expect(stored?.allowed_groups).toBe("staff\nWiki Editors");

		await expect(updateSiteSsoSettings(site.id, { allowedEmailDomains: ["not a domain"] })).rejects.toThrow("not a valid email domain");
		const cleared = await updateSiteSsoSettings(site.id, { autoProvision: true, allowedEmailDomains: [], allowedGroups: [] });
		expect(cleared).toMatchObject({ autoProvision: true, allowedEmailDomains: [], allowedGroups: [] });
	});

	test("a site without saved settings creates accounts as before", async () => {
		const site = await newSite("sso-default");
		expect(await siteSsoSettingsView(site.id)).toMatchObject({ autoProvision: true, allowedEmailDomains: [], allowedGroups: [] });
	});
});

describe("site single sign-on and accounts of other sites", () => {
	const ssoSettings = (siteId: string, issuer: string, patch: Partial<SiteSsoSettingsRecord> = {}): SiteSsoSettingsRecord => ({
		site_id: siteId,
		enabled: 1,
		enforce_sso: 0,
		issuer_url: issuer,
		client_id: "client",
		client_secret_encrypted: "secret",
		scopes: "openid email profile",
		button_label: "Single sign-on",
		auto_provision: 1,
		allowed_email_domains: null,
		allowed_groups: null,
		created_at: 0,
		updated_at: 0,
		...patch,
	});
	const person = (subject: string, email: string, patch: Record<string, unknown> = {}) => ({
		subject,
		email,
		emailVerified: true,
		name: email,
		sid: null,
		groups: [],
		...patch,
	});
	const REAL = "https://login.example.test";
	const HOSTILE = "https://hostile.example.test";

	test("a provider chosen by another site cannot link or adopt an account by email", async () => {
		const mine = await newSite("sso-attacker");
		const theirs = await newSite("sso-victim");
		const victim = await createAccessUser(theirs.id, { username: `victim-${unique()}@example.test`, password: "password123" });

		await expect(accessUserForSsoIdentity(ssoSettings(mine.id, HOSTILE), person(`attacker-${unique()}`, victim.username))).rejects.toThrow("another site");
		const after = (await repository.accessUserById(victim.id))!;
		expect(after.sso_subject).toBeNull();
		expect(after.sso_issuer).toBeNull();
		expect(await repository.accessUserForSite(mine.id, victim.id)).toBeNull();
	});

	test("a plain username cannot be claimed as an email by another site's provider", async () => {
		const mine = await newSite("sso-plain-attacker");
		const theirs = await newSite("sso-plain-victim");
		const victim = await createAccessUser(theirs.id, { username: `plain${unique()}`, password: "password123" });
		await expect(accessUserForSsoIdentity(ssoSettings(mine.id, HOSTILE), person(`attacker-${unique()}`, victim.username))).rejects.toThrow("another site");
		expect((await repository.accessUserById(victim.id))!.sso_subject).toBeNull();
	});

	test("the same subject from another provider is a different identity", async () => {
		const mine = await newSite("sso-replay-attacker");
		const theirs = await newSite("sso-replay-victim");
		const subject = `subject-${unique()}`;
		const victim = await accessUserForSsoIdentity(ssoSettings(theirs.id, REAL), person(subject, `victim-${unique()}@example.test`));
		expect(victim.sso_issuer).toBe(REAL);

		const forged = await accessUserForSsoIdentity(ssoSettings(mine.id, HOSTILE), person(subject, `mallory-${unique()}@example.test`));
		expect(forged.id).not.toBe(victim.id);
		expect(forged.sso_issuer).toBe(HOSTILE);
		expect(await repository.accessUserForSite(theirs.id, forged.id)).toBeNull();
		expect(await repository.accessUserForSite(mine.id, victim.id)).toBeNull();

		const again = await accessUserForSsoIdentity(ssoSettings(theirs.id, REAL), person(subject, victim.username));
		expect(again.id).toBe(victim.id);
	});

	test("an existing account does not join another site by signing in", async () => {
		const first = await newSite("sso-join-first");
		const second = await newSite("sso-join-second");
		const subject = `subject-${unique()}`;
		const email = `ana-${unique()}@example.test`;
		const account = await accessUserForSsoIdentity(ssoSettings(first.id, REAL), person(subject, email));
		expect(await repository.accessUserForSite(first.id, account.id)).not.toBeNull();

		await expect(accessUserForSsoIdentity(ssoSettings(second.id, REAL), person(subject, email))).rejects.toThrow("another site");
		expect(await repository.accessUserForSite(second.id, account.id)).toBeNull();

		expect(await importAccessUsers(second.id, [account.id])).toBe(1);
		expect((await accessUserForSsoIdentity(ssoSettings(second.id, REAL), person(subject, email))).id).toBe(account.id);
	});

	test("a password set on one site does not follow the person to another site", async () => {
		resetAccessLoginRateLimits();
		const squatter = await newSite("sso-squat-first");
		const target = await newSite("sso-squat-second");
		const email = `alice-${unique()}@example.test`;
		const planted = await createAccessUser(squatter.id, { username: email, password: "known-password-1" });

		await expect(accessUserForSsoIdentity(ssoSettings(target.id, REAL), person(`subject-${unique()}`, email))).rejects.toThrow("another site");
		expect(await repository.accessUserForSite(target.id, planted.id)).toBeNull();
		expect((await authenticateAccessUser(target.id, "198.51.100.90", email, "known-password-1")).user).toBeNull();
	});

	test("a link made before the issuer was stored is kept on the account's own site only", async () => {
		const home = await newSite("sso-legacy-home");
		const other = await newSite("sso-legacy-other");
		const subject = `subject-${unique()}`;
		const created = await createAccessUser(home.id, { username: `legacy-${unique()}@example.test`, password: "password123" });
		await repository.updateAccessUser({ ...(await repository.accessUserById(created.id))!, sso_subject: subject, auth_source: "sso" });

		const forged = await accessUserForSsoIdentity(ssoSettings(other.id, HOSTILE), person(subject, `mallory-${unique()}@example.test`));
		expect(forged.id).not.toBe(created.id);
		expect((await repository.accessUserById(created.id))!.sso_issuer).toBeNull();

		const adopted = await accessUserForSsoIdentity(ssoSettings(home.id, `${REAL}/`), person(subject, created.username));
		expect(adopted.id).toBe(created.id);
		expect((await repository.accessUserById(created.id))!.sso_issuer).toBe(REAL);
		expect((await accessUserForSsoIdentity(ssoSettings(home.id, REAL), person(subject, created.username))).id).toBe(created.id);
	});

	test("a user added to the site beforehand is still linked by a verified email", async () => {
		const site = await newSite("sso-precreated");
		const created = await createAccessUser(site.id, { username: `invited-${unique()}@example.test`, password: "password123" });
		const closed = ssoSettings(site.id, REAL, { auto_provision: 0 });

		await expect(accessUserForSsoIdentity(closed, person(`subject-${unique()}`, created.username, { emailVerified: false }))).rejects.toThrow("verified");
		await expect(accessUserForSsoIdentity(closed, person(`subject-${unique()}`, `stranger-${unique()}@example.test`))).rejects.toThrow("has not been added");

		const subject = `subject-${unique()}`;
		const linked = await accessUserForSsoIdentity(closed, person(subject, created.username));
		expect(linked.id).toBe(created.id);
		expect(linked.sso_issuer).toBe(REAL);
		await expect(accessUserForSsoIdentity(closed, person(`other-${unique()}`, created.username))).rejects.toThrow("already linked");
	});

	test("a disabled account is not linked", async () => {
		const site = await newSite("sso-disabled");
		const created = await createAccessUser(site.id, { username: `disabled-${unique()}@example.test`, password: "password123" });
		await createAccessUser(site.id, { username: `active-${unique()}@example.test`, password: "password123" });
		await repository.updateAccessUser({ ...(await repository.accessUserById(created.id))!, enabled: 0 });
		await expect(accessUserForSsoIdentity(ssoSettings(site.id, REAL), person(`subject-${unique()}`, created.username))).rejects.toThrow("disabled");
		expect((await repository.accessUserById(created.id))!.sso_subject).toBeNull();
	});

	test("many accounts with the same subject from another provider do not hide the real one", async () => {
		const mine = await newSite("sso-flood-attacker");
		const theirs = await newSite("sso-flood-victim");
		const subject = `subject-${unique()}`;
		const now = Date.now();
		for (let index = 0; index < 105; index += 1) {
			await repository.insertAccessUser({
				id: `user_flood_${unique()}_${index}`,
				username: `flood-${unique()}-${index}@example.test`,
				password_hash: "x",
				enabled: 1,
				created_at: now - 10_000,
				updated_at: now,
				totp_required: 0,
				totp_secret_encrypted: null,
				totp_enrolled_at: null,
				api_token_hash: null,
				api_token_created_at: null,
				sso_subject: subject,
				sso_issuer: HOSTILE,
				auth_source: "sso",
				allowed_ips: null,
			});
		}
		const victim = await accessUserForSsoIdentity(ssoSettings(theirs.id, REAL), person(subject, `victim-${unique()}@example.test`));
		expect((await accessUserForSsoIdentity(ssoSettings(theirs.id, REAL), person(subject, victim.username))).id).toBe(victim.id);
		expect(await repository.accessUserForSite(mine.id, victim.id)).toBeNull();
	});

	test("a new person still gets an account on first sign-in", async () => {
		const site = await newSite("sso-new");
		const subject = `subject-${unique()}`;
		const email = `new-${unique()}@example.test`;
		const created = await accessUserForSsoIdentity(ssoSettings(site.id, REAL), person(subject, email));
		expect(created.username).toBe(email);
		expect(await repository.accessUserForSite(site.id, created.id)).not.toBeNull();
		expect((await accessUserForSsoIdentity(ssoSettings(site.id, REAL), person(subject, email))).id).toBe(created.id);
	});
});

describe("access-list users shared between sites", () => {
	const adminApp = new Web();
	registerAdminRoutes(adminApp);

	async function setup() {
		const mine = await newSite("shared-mine");
		const theirs = await newSite("shared-theirs");
		const local = await createAccessUser(mine.id, { username: `local-${unique()}@example.test`, password: "password123" });
		const foreign = await createAccessUser(theirs.id, { username: `foreign-${unique()}@example.test`, password: "password123" });
		const manager = await createAdminUser(
			{ username: `shared-manager-${unique()}`, password: "password123", role: "member", sitePermissions: [{ siteId: mine.id, level: "manager" }] },
			"test-suite",
		);
		const { cookie } = await createAdminSession(new Request("http://admin.test/"), manager.username, manager.id);
		const call = (method: string, path: string, body?: unknown) =>
			adminApp.handle(
				new Request(`http://admin.test/_burrowgate/api/admin/access-list${path}${path.includes("?") ? "&" : "?"}siteId=${mine.id}`, {
					method,
					headers: { cookie: cookie.split(";")[0]!, "content-type": "application/json", "x-burrowgate-admin": "1" },
					...(body === undefined ? {} : { body: JSON.stringify(body) }),
				}),
			);
		return { mine, theirs, local, foreign, manager, call };
	}

	test("a site manager does not see or import users of sites they do not manage", async () => {
		const { foreign, mine, call } = await setup();
		const list = (await (await call("GET", "")).json()) as { availableUsers: Array<{ id: string }> };
		expect(list.availableUsers.some((user) => user.id === foreign.id)).toBe(false);

		const response = await call("POST", "/import", { userIds: [foreign.id] });
		expect(response.status).toBe(400);
		expect(await repository.accessUserForSite(mine.id, foreign.id)).toBeNull();
	});

	test("an administrator still sees and imports every user", async () => {
		const { foreign, mine } = await setup();
		expect((await accessListView(mine.id)).availableUsers.some((user) => user.id === foreign.id)).toBe(true);
		expect(await importAccessUsers(mine.id, [foreign.id])).toBe(1);
	});

	test("a site manager cannot change a user that also belongs to another site", async () => {
		const { foreign, mine, theirs, call } = await setup();
		await importAccessUsers(mine.id, [foreign.id]);
		const before = (await repository.accessUserForSite(theirs.id, foreign.id))!;

		const list = (await (await call("GET", "")).json()) as { users: Array<{ id: string; managed: boolean; siteIds: string[] }> };
		const listed = list.users.find((user) => user.id === foreign.id)!;
		expect(listed.managed).toBe(false);
		expect(listed.siteIds).toEqual([mine.id]);

		expect((await call("PUT", `/users/${foreign.id}`, { password: "attacker-password" })).status).toBe(403);
		expect((await call("POST", `/users/${foreign.id}/totp`, { required: false })).status).toBe(403);
		expect((await call("POST", `/users/${foreign.id}/totp/reset`)).status).toBe(403);
		expect((await call("POST", `/users/${foreign.id}/api-token`)).status).toBe(403);
		expect((await call("DELETE", `/users/${foreign.id}/api-token`)).status).toBe(403);

		const after = (await repository.accessUserForSite(theirs.id, foreign.id))!;
		expect(after.password_hash).toBe(before.password_hash);
		expect(after.api_token_hash).toBeNull();
	});

	test("a site manager can still remove a shared user from their own site", async () => {
		const { foreign, mine, theirs, call } = await setup();
		await importAccessUsers(mine.id, [foreign.id]);
		expect((await call("DELETE", `/users/${foreign.id}`)).status).toBeLessThan(300);
		expect(await repository.accessUserForSite(mine.id, foreign.id)).toBeNull();
		expect(await repository.accessUserForSite(theirs.id, foreign.id)).not.toBeNull();
	});

	test("a user id from another site answers like an unknown one", async () => {
		const { foreign, call } = await setup();
		const unknown = await call("PUT", "/users/user_does_not_exist", { password: "new-password-123" });
		const other = await call("PUT", `/users/${foreign.id}`, { password: "new-password-123" });
		expect(other.status).toBe(unknown.status);
		expect(other.status).not.toBe(403);
		expect((await call("POST", `/users/${foreign.id}/api-token`)).status).toBe((await call("POST", "/users/user_does_not_exist/api-token")).status);
	});

	test("a site manager keeps full control of users that belong only to their sites", async () => {
		const { local, mine, call } = await setup();
		const list = (await (await call("GET", "")).json()) as { users: Array<{ id: string; managed: boolean }> };
		expect(list.users.find((user) => user.id === local.id)?.managed).toBe(true);
		expect((await call("PUT", `/users/${local.id}`, { password: "new-password-123" })).status).toBe(200);
		expect((await call("POST", `/users/${local.id}/api-token`)).status).toBeLessThan(300);
		expect((await repository.accessUserForSite(mine.id, local.id))?.api_token_hash).not.toBeNull();
	});
});

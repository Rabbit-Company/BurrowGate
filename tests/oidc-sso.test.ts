import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Web } from "@rabbit-company/web";
import { repository } from "../src/db/repository.ts";
import { registerAdminRoutes } from "../src/routes/admin-routes.ts";
import { createAccessUser } from "../src/services/access-list-service.ts";
import { beginAccessSsoLogin, completeAccessSsoLogin, handleAccessBackchannelLogout, updateSiteSsoSettings } from "../src/services/access-sso-service.ts";
import { updateAdminSsoSettings } from "../src/services/admin-sso-service.ts";
import { createSite } from "../src/services/site-service.ts";

const CLIENT_ID = "burrowgate";
const CLIENT_SECRET = "top secret+value";
const ORIGIN = "https://admin.test";
const LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout";

interface IdpUser {
	subject: string;
	email: string;
	emailVerified: boolean;
	sid: string;
}

type KeyPair = { privateKey: CryptoKey; publicKey: CryptoKey };

function base64Url(data: Uint8Array | string): string {
	return Buffer.from(data).toString("base64url");
}

class FakeIdentityProvider {
	readonly server: ReturnType<typeof Bun.serve>;
	readonly issuer: string;
	readonly #keys: KeyPair;
	readonly #jwk: Record<string, unknown>;
	readonly #codes = new Map<string, { user: IdpUser; nonce: string; challenge: string; redirectUri: string }>();
	readonly #accessTokens = new Map<string, IdpUser>();
	tokenRequests: { authorization: string | null; form: URLSearchParams }[] = [];
	discoveryRequests = 0;

	private constructor(keys: KeyPair, jwk: Record<string, unknown>) {
		this.#keys = keys;
		this.#jwk = jwk;
		this.server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: (request) => this.#handle(request) });
		this.issuer = `http://127.0.0.1:${this.server.port}`;
	}

	static async start(): Promise<FakeIdentityProvider> {
		const keys = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as KeyPair;
		const jwk = { ...(await crypto.subtle.exportKey("jwk", keys.publicKey)), kid: "test-key", alg: "ES256", use: "sig" };
		return new FakeIdentityProvider(keys, jwk);
	}

	async sign(payload: Record<string, unknown>, typ = "JWT"): Promise<string> {
		const signingInput = `${base64Url(JSON.stringify({ alg: "ES256", kid: "test-key", typ }))}.${base64Url(JSON.stringify(payload))}`;
		const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.#keys.privateKey, new TextEncoder().encode(signingInput));
		return `${signingInput}.${base64Url(new Uint8Array(signature))}`;
	}

	authorize(authorizationUrl: string, user: IdpUser): URL {
		const url = new URL(authorizationUrl);
		expect(url.origin).toBe(this.issuer);
		expect(url.searchParams.get("response_type")).toBe("code");
		expect(url.searchParams.get("client_id")).toBe(CLIENT_ID);
		expect(url.searchParams.get("code_challenge_method")).toBe("S256");
		expect(url.searchParams.get("scope")?.split(" ")).toContain("openid");
		const code = crypto.randomUUID();
		const redirectUri = url.searchParams.get("redirect_uri")!;
		this.#codes.set(code, { user, nonce: url.searchParams.get("nonce")!, challenge: url.searchParams.get("code_challenge")!, redirectUri });
		const callback = new URL(redirectUri);
		callback.searchParams.set("code", code);
		callback.searchParams.set("state", url.searchParams.get("state")!);
		callback.searchParams.set("iss", this.issuer);
		return callback;
	}

	async logoutToken(claims: Record<string, unknown>): Promise<string> {
		const now = Math.floor(Date.now() / 1000);
		return this.sign(
			{ iss: this.issuer, aud: CLIENT_ID, iat: now, exp: now + 120, jti: crypto.randomUUID(), events: { [LOGOUT_EVENT]: {} }, ...claims },
			"logout+jwt",
		);
	}

	async #handle(request: Request): Promise<Response> {
		const url = new URL(request.url);
		if (url.pathname === "/.well-known/openid-configuration") {
			this.discoveryRequests += 1;
			return Response.json({
				issuer: this.issuer,
				authorization_endpoint: `${this.issuer}/authorize`,
				token_endpoint: `${this.issuer}/token`,
				jwks_uri: `${this.issuer}/jwks`,
				userinfo_endpoint: `${this.issuer}/userinfo`,
				response_types_supported: ["code"],
				id_token_signing_alg_values_supported: ["ES256"],
				token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
				code_challenge_methods_supported: ["S256"],
				authorization_response_iss_parameter_supported: true,
				backchannel_logout_supported: true,
				backchannel_logout_session_supported: true,
			});
		}
		if (url.pathname === "/jwks") return Response.json({ keys: [this.#jwk] });
		if (url.pathname === "/token" && request.method === "POST") {
			const form = new URLSearchParams(await request.text());
			this.tokenRequests.push({ authorization: request.headers.get("authorization"), form });
			const grant = this.#codes.get(form.get("code") ?? "");
			this.#codes.delete(form.get("code") ?? "");
			const verifier = form.get("code_verifier") ?? "";
			const challenge = base64Url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
			if (
				!grant ||
				form.get("client_id") !== CLIENT_ID ||
				form.get("client_secret") !== CLIENT_SECRET ||
				form.get("redirect_uri") !== grant.redirectUri ||
				challenge !== grant.challenge
			) {
				return Response.json({ error: "invalid_grant" }, { status: 400 });
			}
			const now = Math.floor(Date.now() / 1000);
			const accessToken = crypto.randomUUID();
			this.#accessTokens.set(accessToken, grant.user);
			const idToken = await this.sign({
				iss: this.issuer,
				sub: grant.user.subject,
				aud: CLIENT_ID,
				iat: now,
				exp: now + 300,
				nonce: grant.nonce,
				sid: grant.user.sid,
				email: grant.user.email,
				email_verified: grant.user.emailVerified,
			});
			return Response.json({ access_token: accessToken, token_type: "Bearer", expires_in: 300, id_token: idToken });
		}
		if (url.pathname === "/userinfo") {
			const user = this.#accessTokens.get((request.headers.get("authorization") ?? "").replace(/^Bearer /u, ""));
			if (!user) return new Response(null, { status: 401 });
			return Response.json({ sub: user.subject, email: user.email, email_verified: user.emailVerified });
		}
		return new Response("Not found", { status: 404 });
	}
}

function newUser(overrides: Partial<IdpUser> = {}): IdpUser {
	const id = crypto.randomUUID();
	return { subject: `subject-${id}`, email: `person-${id}@company.test`, emailVerified: true, sid: `sid-${id}`, ...overrides };
}

function cookiePairs(response: Response): string {
	return response.headers
		.getSetCookie()
		.map((cookie) => cookie.split(";")[0]!)
		.filter((pair) => !pair.endsWith("="))
		.join("; ");
}

let idp: FakeIdentityProvider;
const app = new Web();
registerAdminRoutes(app);

beforeAll(async () => {
	idp = await FakeIdentityProvider.start();
});

afterAll(async () => {
	await updateAdminSsoSettings({ enabled: false });
	idp.server.stop(true);
});

async function enableAdminSso(): Promise<void> {
	await updateAdminSsoSettings({ enabled: true, issuerUrl: idp.issuer, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET });
}

async function startAdminLogin(): Promise<{ authorizationUrl: string; binding: string }> {
	const response = await app.handle(new Request(`${ORIGIN}/_burrowgate/admin/login/sso`));
	expect(response.status).toBe(302);
	return { authorizationUrl: response.headers.get("location")!, binding: cookiePairs(response) };
}

describe("dashboard single sign-on", () => {
	test("refuses an identity provider that is not served over https", async () => {
		await expect(
			updateAdminSsoSettings({ enabled: true, issuerUrl: "http://idp.example.test", clientId: CLIENT_ID, clientSecret: CLIENT_SECRET }),
		).rejects.toThrow("must use https");
	});

	test("signs in a new member through the provider and sends the secret in the form body", async () => {
		await enableAdminSso();
		const user = newUser();
		const { authorizationUrl, binding } = await startAdminLogin();
		expect(binding).toContain("bg_admin_sso=");
		const callback = idp.authorize(authorizationUrl, user);
		expect(callback.href.startsWith(`${ORIGIN}/_burrowgate/admin/sso/callback?`)).toBe(true);

		const response = await app.handle(new Request(callback.href, { headers: { cookie: binding } }));
		expect(response.status).toBe(302);
		expect(response.headers.get("location")).toBe("/_burrowgate/admin");

		const last = idp.tokenRequests.at(-1)!;
		expect(last.authorization).toBeNull();
		expect(last.form.get("client_secret")).toBe(CLIENT_SECRET);

		const account = await repository.adminUserBySsoSubject(user.subject);
		expect(account?.username).toBe(user.email);
		expect(account?.role).toBe("member");

		const dashboard = await app.handle(new Request(`${ORIGIN}/_burrowgate/admin`, { headers: { cookie: cookiePairs(response) } }));
		expect(dashboard.status).toBe(200);
	});

	test("refuses a callback from a browser that did not start the sign-in", async () => {
		await enableAdminSso();
		const { authorizationUrl } = await startAdminLogin();
		const response = await app.handle(new Request(idp.authorize(authorizationUrl, newUser()).href, { headers: { cookie: "bg_admin_sso=someone-else" } }));
		expect(response.status).toBe(400);
		expect(await response.text()).toContain("The sign-in attempt expired");
	});

	test("refuses a callback that is replayed", async () => {
		await enableAdminSso();
		const { authorizationUrl, binding } = await startAdminLogin();
		const callback = idp.authorize(authorizationUrl, newUser());
		expect((await app.handle(new Request(callback.href, { headers: { cookie: binding } }))).status).toBe(302);
		expect((await app.handle(new Request(callback.href, { headers: { cookie: binding } }))).status).toBe(400);
	});

	test("refuses a callback that names another issuer", async () => {
		await enableAdminSso();
		const { authorizationUrl, binding } = await startAdminLogin();
		const callback = idp.authorize(authorizationUrl, newUser());
		callback.searchParams.set("iss", "https://evil.example.test");
		const response = await app.handle(new Request(callback.href, { headers: { cookie: binding } }));
		expect(response.status).toBe(400);
	});

	test("back-channel logout ends the session that started with the provider session and refuses a replay", async () => {
		await enableAdminSso();
		const user = newUser();
		const { authorizationUrl, binding } = await startAdminLogin();
		const signedIn = await app.handle(new Request(idp.authorize(authorizationUrl, user).href, { headers: { cookie: binding } }));
		const session = cookiePairs(signedIn);
		expect((await app.handle(new Request(`${ORIGIN}/_burrowgate/admin`, { headers: { cookie: session } }))).status).toBe(200);

		const logoutToken = await idp.logoutToken({ sid: user.sid });
		const logout = () =>
			app.handle(
				new Request(`${ORIGIN}/_burrowgate/admin/sso/backchannel-logout`, {
					method: "POST",
					headers: { "content-type": "application/x-www-form-urlencoded" },
					body: new URLSearchParams({ logout_token: logoutToken }),
				}),
			);
		expect((await logout()).status).toBe(200);
		expect((await app.handle(new Request(`${ORIGIN}/_burrowgate/admin`, { headers: { cookie: session } }))).status).toBe(302);
		expect((await logout()).status).toBe(400);
	});

	test("shares the discovery document between callback addresses", async () => {
		await enableAdminSso();
		await startAdminLogin();
		const before = idp.discoveryRequests;
		for (const host of ["one.test", "two.test", "three.test"]) {
			const response = await app.handle(new Request(`https://${host}/_burrowgate/admin/login/sso`));
			expect(response.status).toBe(302);
			expect(new URL(response.headers.get("location")!).searchParams.get("redirect_uri")).toBe(`https://${host}/_burrowgate/admin/sso/callback`);
		}
		expect(idp.discoveryRequests).toBe(before);
	});

	test("refuses a logout token without the back-channel logout event", async () => {
		await enableAdminSso();
		const logoutToken = await idp.logoutToken({ sub: "someone", events: {} });
		const response = await app.handle(
			new Request(`${ORIGIN}/_burrowgate/admin/sso/backchannel-logout`, {
				method: "POST",
				headers: { "content-type": "application/x-www-form-urlencoded" },
				body: new URLSearchParams({ logout_token: logoutToken }),
			}),
		);
		expect(response.status).toBe(400);
	});
});

describe("access list single sign-on", () => {
	test("provisions a user for the site, links a verified email and refuses an unverified one", async () => {
		const { site } = await createSite({ name: "SSO site", publicHost: `sso-${crypto.randomUUID()}.test`, originUrl: "http://origin.test" });
		await updateSiteSsoSettings(site.id, { enabled: true, issuerUrl: idp.issuer, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET });
		const redirectUri = `https://${site.public_host}/_burrowgate/access/sso/callback`;

		const signIn = async (user: IdpUser, sessionId = crypto.randomUUID()) => {
			const url = await beginAccessSsoLogin(site.id, sessionId, "/dashboard", redirectUri);
			return completeAccessSsoLogin(site.id, sessionId, idp.authorize(url, user).searchParams);
		};

		const fresh = newUser();
		const created = await signIn(fresh);
		expect(created.returnPath).toBe("/dashboard");
		expect(created.sid).toBe(fresh.sid);
		expect(await repository.accessUserForSite(site.id, created.user.id)).not.toBeNull();

		const existing = await createAccessUser(site.id, { username: `local-${crypto.randomUUID()}@company.test`, password: "password123" });
		await expect(signIn(newUser({ email: existing.username, emailVerified: false }))).rejects.toThrow("did not confirm this email address is verified");
		const linked = await signIn(newUser({ email: existing.username }));
		expect(linked.user.id).toBe(existing.id);

		await handleAccessBackchannelLogout(site.id, await idp.logoutToken({ sub: fresh.subject }));
	});

	test("refuses a callback finished in another visitor session", async () => {
		const { site } = await createSite({ name: "SSO site 2", publicHost: `sso-${crypto.randomUUID()}.test`, originUrl: "http://origin.test" });
		await updateSiteSsoSettings(site.id, { enabled: true, issuerUrl: idp.issuer, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET });
		const url = await beginAccessSsoLogin(site.id, "session-a", "/", `https://${site.public_host}/_burrowgate/access/sso/callback`);
		await expect(completeAccessSsoLogin(site.id, "session-b", idp.authorize(url, newUser()).searchParams)).rejects.toThrow("The sign-in attempt expired");
	});
});

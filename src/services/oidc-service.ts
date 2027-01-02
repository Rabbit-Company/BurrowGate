import { OidcClient, OidcError, type OidcIdentity, type PendingLogin, type ReplayStore } from "@rabbit-company/oidc";
import { decryptSecret } from "./secret-encryption-service.ts";

export interface OidcProviderSettings {
	issuer_url: string | null;
	client_id: string | null;
	client_secret_encrypted: string | null;
	scopes: string;
}

export interface VerifiedOidcIdentity {
	subject: string;
	email: string | null;
	emailVerified: boolean;
	name: string | null;
	sid: string | null;
	groups: string[];
}

export interface BackchannelLogoutIdentity {
	subject: string | null;
	sid: string | null;
}

export type { PendingLogin };

const MAX_CLIENTS = 64;
const MAX_LOGOUT_TOKENS = 10_000;
const MAX_DISCOVERY_DOCUMENTS = 32;
const DISCOVERY_TTL_MS = 10 * 60_000;
const DISCOVERY_SUFFIX = "/.well-known/openid-configuration";
const VERIFY_ONLY_REDIRECT_URI = "http://127.0.0.1/_burrowgate/sso/callback";
const clients = new Map<string, OidcClient>();
const usedLogoutTokens = new Map<string, number>();
const discoveryDocuments = new Map<string, { body: string; expiresAt: number }>();

async function sharedFetch(input: string | URL | Request, init?: RequestInit): Promise<Response> {
	const url = input instanceof Request ? input.url : String(input);
	if (input instanceof Request || (init?.method ?? "GET").toUpperCase() !== "GET" || !url.endsWith(DISCOVERY_SUFFIX)) return fetch(input, init);
	const cached = discoveryDocuments.get(url);
	if (cached && cached.expiresAt > Date.now()) return new Response(cached.body, { status: 200, headers: { "content-type": "application/json" } });
	const response = await fetch(input, init);
	if (response.status !== 200) return response;
	const body = await response.text();
	discoveryDocuments.delete(url);
	if (discoveryDocuments.size >= MAX_DISCOVERY_DOCUMENTS) discoveryDocuments.delete(discoveryDocuments.keys().next().value!);
	discoveryDocuments.set(url, { body, expiresAt: Date.now() + DISCOVERY_TTL_MS });
	return new Response(body, { status: 200, headers: { "content-type": response.headers.get("content-type") ?? "application/json" } });
}

const logoutReplayStore: ReplayStore = {
	use(key, expiresAt) {
		const now = Date.now();
		for (const [entry, until] of usedLogoutTokens) if (until <= now) usedLogoutTokens.delete(entry);
		const until = usedLogoutTokens.get(key);
		if (until !== undefined && until > now) return false;
		if (usedLogoutTokens.size >= MAX_LOGOUT_TOKENS) usedLogoutTokens.delete(usedLogoutTokens.keys().next().value!);
		usedLogoutTokens.set(key, expiresAt);
		return true;
	},
};

function scopeList(scopes: string): string[] {
	const list = scopes.split(/\s+/u).filter(Boolean);
	return list.includes("openid") ? list : ["openid", ...list];
}

function buildClient(issuer: string, clientId: string, secret: string | null, scopes: string, redirectUri: string): OidcClient {
	return new OidcClient({
		issuer,
		clientId,
		...(secret ? { clientSecret: () => decryptSecret(secret) } : {}),
		redirectUri,
		scopes: scopeList(scopes),
		tokenEndpointAuthMethod: secret ? "client_secret_post" : "none",
		replayStore: logoutReplayStore,
		fetch: sharedFetch,
	});
}

function clientFor(settings: OidcProviderSettings, redirectUri: string): OidcClient {
	if (!settings.issuer_url || !settings.client_id) throw new Error("Single sign-on is not configured");
	const key = JSON.stringify([settings.issuer_url, settings.client_id, settings.client_secret_encrypted, settings.scopes, redirectUri]);
	let client = clients.get(key);
	if (client) {
		clients.delete(key);
	} else {
		client = buildClient(settings.issuer_url, settings.client_id, settings.client_secret_encrypted, settings.scopes, redirectUri);
		if (clients.size >= MAX_CLIENTS) clients.delete(clients.keys().next().value!);
	}
	clients.set(key, client);
	return client;
}

function friendlyError(error: unknown, fallback: string): Error {
	if (error instanceof OidcError) return new Error(error.message);
	return error instanceof Error ? error : new Error(fallback);
}

function verifiedIdentity(identity: OidcIdentity): VerifiedOidcIdentity {
	return {
		subject: identity.subject,
		email: identity.email ? identity.email.trim().toLowerCase() : null,
		emailVerified: identity.emailVerified,
		name: identity.name,
		sid: identity.sessionId,
		groups: identity.groups,
	};
}

export async function checkOidcProvider(issuerUrl: string, clientId: string): Promise<void> {
	try {
		await buildClient(issuerUrl, clientId, null, "openid", VERIFY_ONLY_REDIRECT_URI).metadata();
	} catch (error) {
		throw friendlyError(error, "Unable to reach the identity provider");
	}
}

export function forgetOidcIssuer(issuerUrl: string): void {
	for (const key of clients.keys()) if ((JSON.parse(key) as string[])[0] === issuerUrl) clients.delete(key);
	discoveryDocuments.delete(`${issuerUrl.trim().replace(/\/+$/u, "")}${DISCOVERY_SUFFIX}`);
}

export async function startOidcLogin(settings: OidcProviderSettings, redirectUri: string): Promise<{ url: string; pending: PendingLogin }> {
	try {
		const started = await clientFor(settings, redirectUri).startLogin();
		return { url: String(started.url), pending: started.pending };
	} catch (error) {
		throw friendlyError(error, "Unable to start single sign-on");
	}
}

export async function finishOidcLogin(settings: OidcProviderSettings, pending: PendingLogin, callback: URLSearchParams): Promise<VerifiedOidcIdentity> {
	try {
		const { identity } = await clientFor(settings, pending.redirectUri).finishLogin(pending, callback);
		return verifiedIdentity(identity);
	} catch (error) {
		throw friendlyError(error, "Single sign-on failed");
	}
}

export async function verifyOidcLogoutToken(settings: OidcProviderSettings, logoutToken: string): Promise<BackchannelLogoutIdentity> {
	try {
		const request = await clientFor(settings, VERIFY_ONLY_REDIRECT_URI).verifyLogoutToken(logoutToken);
		return { subject: request.subject, sid: request.sessionId };
	} catch (error) {
		throw friendlyError(error, "Unable to process logout token");
	}
}

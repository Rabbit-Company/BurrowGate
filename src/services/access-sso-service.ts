import { repository } from "../db/repository.ts";
import type { AccessUserRecord, SiteSsoSettingsRecord } from "../types.ts";
import { randomToken, sha256Hex } from "../utils/crypto.ts";
import { normalizeAccessUsername } from "./access-list-service.ts";
import {
	checkOidcProvider,
	finishOidcLogin,
	forgetOidcIssuer,
	startOidcLogin,
	verifyOidcLogoutToken,
	type PendingLogin,
	type VerifiedOidcIdentity,
} from "./oidc-service.ts";
import { encryptSecret } from "./secret-encryption-service.ts";

export interface SiteSsoSettingsView {
	enabled: boolean;
	enforceSso: boolean;
	issuerUrl: string;
	clientId: string;
	clientSecretConfigured: boolean;
	scopes: string;
	buttonLabel: string;
	autoProvision: boolean;
	allowedEmailDomains: string[];
	allowedGroups: string[];
}

export interface SiteSsoLoginInfo {
	enabled: boolean;
	enforceSso: boolean;
	buttonLabel: string;
}

function booleanValue(value: unknown, fallback: boolean): boolean {
	if (value === undefined) return fallback;
	if (typeof value === "boolean") return value;
	if (value === 1 || value === "1" || value === "true") return true;
	if (value === 0 || value === "0" || value === "false") return false;
	throw new Error("Boolean value expected");
}

const MAX_FILTER_ENTRIES = 100;

function storedList(value: string | null): string[] {
	return value ? value.split("\n").filter(Boolean) : [];
}

function listInput(value: unknown, label: string): string[] {
	const raw = Array.isArray(value) ? value.map((entry) => String(entry ?? "")) : String(value ?? "").split(/[\n,]/u);
	const entries = [...new Set(raw.map((entry) => entry.trim()).filter(Boolean))];
	if (entries.length > MAX_FILTER_ENTRIES) throw new Error(`${label} can hold at most ${MAX_FILTER_ENTRIES} entries`);
	for (const entry of entries) if (entry.length > 255) throw new Error(`${label} entries can be at most 255 characters long`);
	return entries;
}

function emailDomainsInput(value: unknown): string[] {
	const domains = listInput(value, "Allowed email domains").map((entry) => entry.toLowerCase().replace(/^@/u, ""));
	for (const domain of domains) {
		if (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/u.test(domain)) throw new Error(`"${domain}" is not a valid email domain`);
	}
	return [...new Set(domains)];
}

export function siteSsoIdentityRefusal(settings: SiteSsoSettingsRecord, identity: VerifiedOidcIdentity): string | null {
	const domains = storedList(settings.allowed_email_domains);
	if (domains.length > 0) {
		const domain = identity.email?.slice(identity.email.lastIndexOf("@") + 1) ?? "";
		if (!identity.email || !identity.emailVerified || !domains.includes(domain)) return "This account is not allowed to sign in to this site";
	}
	const groups = storedList(settings.allowed_groups);
	if (groups.length > 0 && !identity.groups.some((group) => groups.includes(group))) return "This account is not allowed to sign in to this site";
	return null;
}

function view(settings: SiteSsoSettingsRecord): SiteSsoSettingsView {
	return {
		enabled: settings.enabled === 1,
		enforceSso: settings.enforce_sso === 1,
		issuerUrl: settings.issuer_url ?? "",
		clientId: settings.client_id ?? "",
		clientSecretConfigured: settings.client_secret_encrypted !== null,
		scopes: settings.scopes,
		buttonLabel: settings.button_label,
		autoProvision: settings.auto_provision !== 0,
		allowedEmailDomains: storedList(settings.allowed_email_domains),
		allowedGroups: storedList(settings.allowed_groups),
	};
}

const SETTINGS_CACHE_TTL_MS = 5_000;
const settingsCache = new Map<string, { settings: SiteSsoSettingsRecord; expiresAt: number }>();

async function currentSettings(siteId: string): Promise<SiteSsoSettingsRecord> {
	const cached = settingsCache.get(siteId);
	if (cached && cached.expiresAt > Date.now()) return cached.settings;
	const settings = await repository.ensureSiteSsoSettings(siteId);
	settingsCache.set(siteId, { settings, expiresAt: Date.now() + SETTINGS_CACHE_TTL_MS });
	return settings;
}

export function invalidateSiteSso(siteId: string): void {
	settingsCache.delete(siteId);
}

export async function siteSsoSettingsView(siteId: string): Promise<SiteSsoSettingsView> {
	return view(await currentSettings(siteId));
}

export async function siteSsoLoginInfo(siteId: string): Promise<SiteSsoLoginInfo> {
	const settings = await currentSettings(siteId);
	return { enabled: settings.enabled === 1, enforceSso: settings.enforce_sso === 1, buttonLabel: settings.button_label };
}

export interface SiteSsoSettingsInput {
	enabled?: unknown;
	enforceSso?: unknown;
	issuerUrl?: unknown;
	clientId?: unknown;
	clientSecret?: unknown;
	scopes?: unknown;
	buttonLabel?: unknown;
	autoProvision?: unknown;
	allowedEmailDomains?: unknown;
	allowedGroups?: unknown;
}

export async function updateSiteSsoSettings(siteId: string, input: SiteSsoSettingsInput): Promise<SiteSsoSettingsView> {
	const existing = await repository.ensureSiteSsoSettings(siteId);
	const issuerUrl = input.issuerUrl === undefined ? (existing.issuer_url ?? "") : String(input.issuerUrl ?? "").trim();
	const clientId = input.clientId === undefined ? (existing.client_id ?? "") : String(input.clientId ?? "").trim();
	const scopes = input.scopes === undefined ? existing.scopes : String(input.scopes ?? "").trim() || "openid email profile";
	const buttonLabel = input.buttonLabel === undefined ? existing.button_label : String(input.buttonLabel ?? "").trim() || "Single sign-on";
	const enabled = booleanValue(input.enabled, existing.enabled === 1);
	const enforceSso = booleanValue(input.enforceSso, existing.enforce_sso === 1);
	const autoProvision = booleanValue(input.autoProvision, existing.auto_provision !== 0);
	const allowedEmailDomains =
		input.allowedEmailDomains === undefined ? storedList(existing.allowed_email_domains) : emailDomainsInput(input.allowedEmailDomains);
	const allowedGroups = input.allowedGroups === undefined ? storedList(existing.allowed_groups) : listInput(input.allowedGroups, "Allowed groups");
	let clientSecretEncrypted = existing.client_secret_encrypted;
	if (typeof input.clientSecret === "string" && input.clientSecret.trim()) {
		clientSecretEncrypted = await encryptSecret(input.clientSecret.trim());
	}
	if (enabled) {
		if (!issuerUrl) throw new Error("Issuer URL is required to enable SSO");
		if (!clientId) throw new Error("Client ID is required to enable SSO");
		if (!clientSecretEncrypted) throw new Error("Client secret is required to enable SSO");
		try {
			new URL(issuerUrl);
		} catch {
			throw new Error("Issuer URL must be a valid URL");
		}
		await checkOidcProvider(issuerUrl, clientId);
	}
	if (existing.issuer_url) forgetOidcIssuer(existing.issuer_url);
	const updated: SiteSsoSettingsRecord = {
		...existing,
		enabled: enabled ? 1 : 0,
		enforce_sso: enforceSso ? 1 : 0,
		issuer_url: issuerUrl || null,
		client_id: clientId || null,
		client_secret_encrypted: clientSecretEncrypted,
		scopes,
		button_label: buttonLabel,
		auto_provision: autoProvision ? 1 : 0,
		allowed_email_domains: allowedEmailDomains.length ? allowedEmailDomains.join("\n") : null,
		allowed_groups: allowedGroups.length ? allowedGroups.join("\n") : null,
		updated_at: Date.now(),
	};
	await repository.saveSiteSsoSettings(updated);
	settingsCache.set(siteId, { settings: updated, expiresAt: Date.now() + SETTINGS_CACHE_TTL_MS });
	return view(updated);
}

interface PendingAccessSso {
	siteId: string;
	sessionId: string;
	returnPath: string;
	login: PendingLogin;
	expiresAt: number;
}

const PENDING_SSO_TTL_MS = 5 * 60_000;
const pendingAccessSso = new Map<string, PendingAccessSso>();

function sweepPendingAccessSso(now: number): void {
	for (const [key, entry] of pendingAccessSso) if (entry.expiresAt <= now) pendingAccessSso.delete(key);
}

export async function beginAccessSsoLogin(siteId: string, sessionId: string, returnPath: string, redirectUri: string): Promise<string> {
	const settings = await repository.ensureSiteSsoSettings(siteId);
	if (settings.enabled !== 1 || !settings.issuer_url || !settings.client_id) throw new Error("Single sign-on is not configured for this site");
	const { url, pending } = await startOidcLogin(settings, redirectUri);
	const now = Date.now();
	sweepPendingAccessSso(now);
	pendingAccessSso.set(pending.state, { siteId, sessionId, returnPath, login: pending, expiresAt: now + PENDING_SSO_TTL_MS });
	return url;
}

const ACCOUNT_ON_ANOTHER_SITE_MESSAGE = "An account with this identity already exists on another site. Ask an administrator to add it to this site.";

function ssoIssuerKey(issuerUrl: string | null): string {
	return (issuerUrl ?? "").trim().replace(/\/+$/u, "");
}

async function linkedAccessUser(siteId: string, issuer: string, subject: string): Promise<AccessUserRecord | null> {
	const candidates = await repository.accessUsersBySsoSubject(subject, issuer);
	const linked = candidates.find((candidate) => candidate.sso_issuer === issuer);
	if (linked) return linked;
	for (const candidate of candidates) {
		if (candidate.sso_issuer !== null && candidate.sso_issuer !== "") continue;
		if (candidate.enabled !== 1 || !(await repository.accessUserForSite(siteId, candidate.id))) continue;
		const adopted: AccessUserRecord = { ...candidate, sso_issuer: issuer, updated_at: Date.now() };
		await repository.updateAccessUser(adopted);
		return adopted;
	}
	return null;
}

export async function accessUserForSsoIdentity(settings: SiteSsoSettingsRecord, identity: VerifiedOidcIdentity): Promise<AccessUserRecord> {
	const siteId = settings.site_id;
	const issuer = ssoIssuerKey(settings.issuer_url);
	if (!issuer) throw new Error("Single sign-on is not configured for this site");
	const refusal = siteSsoIdentityRefusal(settings, identity);
	if (refusal) throw new Error(refusal);
	const autoProvision = settings.auto_provision !== 0;
	const linked = await linkedAccessUser(siteId, issuer, identity.subject);
	if (linked) {
		if (!(await repository.accessUserForSite(siteId, linked.id))) {
			throw new Error(autoProvision ? ACCOUNT_ON_ANOTHER_SITE_MESSAGE : "This account has not been added to this site");
		}
		return linked;
	}
	if (!identity.email) throw new Error("The identity provider did not return an email address");
	const username = normalizeAccessUsername(identity.email);
	const existing = await repository.accessUserByUsername(username);
	if (existing) {
		if (!(await repository.accessUserForSite(siteId, existing.id))) {
			throw new Error(autoProvision ? ACCOUNT_ON_ANOTHER_SITE_MESSAGE : "This account has not been added to this site");
		}
		if (existing.enabled !== 1) throw new Error("This account is disabled");
		if (existing.sso_subject) throw new Error("This account is already linked to a different single sign-on identity");
		if (!identity.emailVerified)
			throw new Error("The identity provider did not confirm this email address is verified, so it cannot be linked to an existing account");
		const user: AccessUserRecord = { ...existing, sso_subject: identity.subject, sso_issuer: issuer, auth_source: "sso", updated_at: Date.now() };
		await repository.updateAccessUser(user);
		return user;
	}
	if (!autoProvision) throw new Error("This account has not been added to this site");
	const now = Date.now();
	const user: AccessUserRecord = {
		id: `user_sso_${(await sha256Hex(`${issuer}\n${identity.subject}`)).slice(0, 32)}`,
		username,
		password_hash: await Bun.password.hash(randomToken(32), { algorithm: "argon2id" }),
		enabled: 1,
		created_at: now,
		updated_at: now,
		totp_required: 0,
		totp_secret_encrypted: null,
		totp_enrolled_at: null,
		api_token_hash: null,
		api_token_created_at: null,
		sso_subject: identity.subject,
		sso_issuer: issuer,
		auth_source: "sso",
		allowed_ips: null,
	};
	await repository.insertAccessUser(user);
	await repository.assignAccessUser(siteId, user.id);
	return user;
}

export interface AccessSsoLoginResult {
	user: AccessUserRecord;
	returnPath: string;
	sid: string | null;
}

export async function completeAccessSsoLogin(siteId: string, sessionId: string, callback: URLSearchParams): Promise<AccessSsoLoginResult> {
	const state = callback.get("state") ?? "";
	const pending = pendingAccessSso.get(state);
	if (!pending || pending.expiresAt <= Date.now() || pending.siteId !== siteId || pending.sessionId !== sessionId)
		throw new Error("The sign-in attempt expired. Try again.");
	pendingAccessSso.delete(state);
	const settings = await repository.ensureSiteSsoSettings(siteId);
	if (settings.enabled !== 1 || !settings.issuer_url || !settings.client_id || !settings.client_secret_encrypted) {
		throw new Error("Single sign-on is not configured for this site");
	}
	const identity = await finishOidcLogin(settings, pending.login, callback);
	const user = await accessUserForSsoIdentity(settings, identity);
	if (user.enabled !== 1) throw new Error("This account is disabled");
	return { user, returnPath: pending.returnPath, sid: identity.sid };
}

export async function handleAccessBackchannelLogout(siteId: string, logoutToken: string): Promise<void> {
	const settings = await repository.ensureSiteSsoSettings(siteId);
	if (settings.enabled !== 1 || !settings.issuer_url || !settings.client_id) throw new Error("Single sign-on is not configured for this site");
	const { subject, sid } = await verifyOidcLogoutToken(settings, logoutToken);
	const now = Date.now();
	let revoked = 0;
	if (sid) revoked = await repository.revokeAccessSessionsBySsoSid(siteId, sid, now);
	if (revoked === 0 && subject) {
		const issuer = ssoIssuerKey(settings.issuer_url);
		for (const user of await repository.accessUsersBySsoSubject(subject, issuer)) {
			await repository.revokeSessionsForAccessUser(user.id, now, siteId);
		}
	}
}

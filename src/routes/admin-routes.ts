import { registerMonitoringRoutes } from "./monitoring-routes.ts";
import { ApiTokenValidationError, apiTokenView, createApiToken, isFullAccessTokenRequest } from "../services/api-token-service.ts";
import type { Web } from "@rabbit-company/web";
import { getClientIp } from "@rabbit-company/web-middleware/ip-extract";
import { challengeRegistry } from "../challenges/index.ts";
import {
	adminCookieName,
	adminCookieNames,
	config,
	cookieCanBeIssuedForRequest,
	insecureCookieConfigurationMessage,
	isDashboardHost,
	requestTransport,
	secureCookieForRequest,
} from "../config.ts";
import { repository, type SortDirection, type TabMetricsScope } from "../db/repository.ts";
import { Logger } from "../logger.ts";
import { addAsnRule, addCountryRule, addIpRule, invalidateNetworkPolicy } from "../services/ip-rule-service.ts";
import { addRouteAsnRule, addRouteCountryRule, addRouteIpRule, invalidateRouteNetworkPolicy } from "../services/route-ip-rule-service.ts";
import { ClusterUnavailableError } from "../cluster/gate.ts";
import { acceptLegacyMember, LEGACY_MIGRATION_PATH } from "../cluster/legacy.ts";
import { forwardToLeaderIfFollower } from "./cluster-forward.ts";
import { allowlistContains, normalizeAllowlist, signInAllowedFrom } from "../services/login-allowlist-service.ts";
import { searchParam } from "./search-param.ts";
import {
	auditLogSearchSchema,
	bandwidthSearchSchema,
	ipRuleSearchSchema,
	notificationSearchSchema,
	searchSchemaCatalog,
	sessionSearchSchema,
	trafficSearchSchema,
} from "../services/search-schemas.ts";
import {
	authenticateAdminPassword,
	beginPendingLogin,
	beginSelfServiceWebauthnChallenge,
	clearPendingLoginCookie,
	claimTwoFactorAttempt,
	clearTwoFactorFailures,
	consumePendingLogin,
	consumeSelfServiceWebauthnChallenge,
	pendingLoginCookie,
	resolvePendingLogin,
	setPendingLoginSecret,
	setPendingLoginWebauthnChallenge,
	type PendingLoginMode,
} from "../services/admin-auth-service.ts";
import { decryptSecret, encryptSecret } from "../services/secret-encryption-service.ts";
import { enrollmentUri, generateRecoveryCodes, generateSecret, normalizeRecoveryCode, qrSvg, verifyCode as verifyTotpCode } from "../services/totp-service.ts";
import { buildAuthenticationOptions, buildRegistrationOptions, verifyAuthentication, verifyRegistration } from "../services/webauthn-service.ts";
import { adminSessionTokens, createAdminSession, getAdminSession } from "../services/session-service.ts";
import {
	createSite,
	normalizePublicHost,
	parseDefaultNetworkAction,
	siteNotificationPolicy,
	siteView,
	updateSite,
	updateSiteNotificationPolicy,
	type SiteInput,
} from "../services/site-service.ts";
import { NOTIFICATION_EVENT_TYPES, NOTIFICATION_OUTBOX_STATUSES } from "../services/stream-notification-policy-service.ts";
import {
	createRoutePolicy,
	deleteRoutePolicy,
	invalidateDeletedSiteRoutePolicies,
	routePolicyView,
	updateRoutePolicy,
	type RoutePolicyInput,
} from "../services/route-policy-service.ts";
import { invalidateRouteRateLimiter } from "../services/rate-limit-service.ts";
import { issueLetsEncryptCertificate, siteCertificateIssuanceActive } from "../services/acme-service.ts";
import { recordCertificateEvent, saveCertificate, tlsView, updateTlsSettings } from "../services/certificate-service.ts";
import { geoIpStatus } from "../services/geoip-service.ts";
import {
	DEFAULT_ERROR_HTML_TEMPLATE,
	DEFAULT_ERROR_JSON_FIELDS,
	ERROR_JSON_FIELD_OPTIONS,
	ERROR_TEMPLATE_PLACEHOLDERS,
} from "../services/error-response-service.ts";
import { DEFAULT_CHALLENGE_HTML_TEMPLATE, CHALLENGE_TEMPLATE_PLACEHOLDERS, BASE_CHALLENGE_TEXTS } from "../services/challenge-page-service.ts";
import { requestTlsReload } from "../services/tls-listener-service.ts";
import {
	applyPendingChangeNow,
	cancelPendingChange,
	pendingChangeView,
	pendingChangesFor,
	pendingOrFailedChangeFor,
} from "../services/pending-change-service.ts";
import {
	SHARED_ACCESS_USER_MESSAGE,
	accessListView,
	accessUserIsManagedBy,
	type AccessListScope,
	createAccessUser,
	generateSessionVerificationToken,
	generateAccessUserApiToken,
	importAccessUsers,
	invalidateAccessSite,
	removeAccessUser,
	resetAccessUserTwoFactor,
	revokeAccessUserApiToken,
	revokeSessionVerificationToken,
	setAccessUserTotpRequired,
	updateAccessSettings,
	updateAccessUser,
} from "../services/access-list-service.ts";
import { siteSsoSettingsView, updateSiteSsoSettings } from "../services/access-sso-service.ts";
import type { DefaultNetworkAction, IpRuleAction, SiteOriginRecord, SiteRecord } from "../types.ts";
import { tunnelRateBps } from "../services/tunnel-service.ts";
import { adminPage, loginPage, totpRecoveryCodesPage, twoFactorEnrollPage, twoFactorVerifyPage } from "../ui/admin-page.ts";
import { serializeCookie } from "../utils/cookies.ts";
import { randomId, sha256Hex } from "../utils/crypto.ts";
import { appendSetCookies, htmlResponse, jsonResponse, readFormData, readJsonObject, requestHost, sameOriginRequest } from "../utils/http.ts";
import { blockSiteBandwidth, flushBandwidthMetrics, resumeSiteBandwidth } from "../services/bandwidth-service.ts";
import { blockSiteEvents, resumeSiteEvents } from "../services/event-service.ts";
import { updateCheckManager } from "../services/update-check-service.ts";
import { originHealthManager } from "../services/origin-health-service.ts";
import { loadBalancer } from "../services/load-balancer-service.ts";
import {
	createOrigin,
	deleteOrigin,
	generateOriginMtlsCertificate,
	generateOriginServerCertificate,
	listStaticRootChildren,
	originView,
	updateOrigin,
	type OriginInput,
} from "../services/origin-pool-service.ts";
import { instanceWebSocketDefaults } from "../services/websocket-policy-service.ts";
import { staticAssetCache } from "../services/static-cache-service.ts";
import { instanceBodyCaptureDefaults, instanceHeaderCaptureDefaults, instanceStaticCacheDefaults } from "../services/http-policy-service.ts";
import { resendCapturedRequest, ResendTargetError } from "../services/resend-service.ts";
import { BOT_CATALOG } from "../services/bot-service.ts";
import { networkPrivacyCategoryCatalog } from "../services/network-privacy-service.ts";
import { managedRuleSetCatalog } from "../services/managed-protection-service.ts";
import { buildOpenApiDocument } from "../services/openapi-service.ts";
import {
	isAdministrator,
	requireAdministrator,
	requireLevel,
	resolveRequestAdmin,
	siteAccessLevel,
	type AuthenticatedAdmin,
} from "../services/admin-permission-service.ts";
import {
	adminUserView,
	changeOwnPassword,
	clearAdminUserAllowlist,
	createAdminUser,
	deleteAdminUser,
	listAdminUsers,
	listOwnWebauthnCredentials,
	ownAllowlist,
	regenerateOwnRecoveryCodes,
	replaceOwnAllowlist,
	removeOwnWebauthnCredential,
	renameOwnWebauthnCredential,
	resetAdminUserPassword,
	resetAdminUserTwoFactor,
	updateAdminUser,
} from "../services/admin-user-service.ts";
import { pagedAdminAuditLog, purgeAdminAuditLog, recordAdminAudit } from "../services/admin-audit-service.ts";
import {
	adminSsoBinding,
	adminSsoBindingCookie,
	adminSsoLoginInfo,
	adminSsoSettingsView,
	beginAdminSsoLogin,
	clearAdminSsoBindingCookie,
	completeAdminSsoLogin,
	handleAdminBackchannelLogout,
	updateAdminSsoSettings,
} from "../services/admin-sso-service.ts";

async function guard(request: Request): Promise<Response | { user: AuthenticatedAdmin }> {
	const user = await resolveRequestAdmin(request);
	return user ? { user } : jsonResponse({ error: "Unauthorized" }, 401);
}

async function consumeAdminRecoveryCode(userId: string, codeHash: string): Promise<boolean> {
	try {
		return await repository.consumeAdminRecoveryCodeByHash(userId, codeHash, Date.now());
	} catch (error) {
		Logger.error("Failed to use up a recovery code, so the sign-in attempt fails instead of risking that the code works twice", { error });
		return false;
	}
}

function mutationGuard(request: Request): Response | null {
	if (isFullAccessTokenRequest(request)) return null;
	if (!sameOriginRequest(request) || request.headers.get("x-burrowgate-admin") !== "1") {
		return jsonResponse({ error: "CSRF validation failed" }, 403);
	}
	return null;
}

function webauthnRelyingParty(request: Request): { rpID: string; origin: string } {
	const url = new URL(request.url);
	return { rpID: url.hostname, origin: url.origin };
}

function integerParam(url: URL, name: string, fallback: number, minimum: number, maximum: number): number {
	const value = Number(url.searchParams.get(name));
	if (!Number.isInteger(value)) return fallback;
	return Math.min(maximum, Math.max(minimum, value));
}

function stringParam(url: URL, name: string): string | undefined {
	const value = url.searchParams.get(name)?.trim();
	return value || undefined;
}

function numberParam(url: URL, name: string): number | undefined {
	const value = Number(url.searchParams.get(name));
	return Number.isFinite(value) && url.searchParams.has(name) ? value : undefined;
}

function enumParam<T extends string>(url: URL, name: string, allowed: readonly T[], fallback?: T): T | undefined {
	const value = url.searchParams.get(name) as T | null;
	return value && allowed.includes(value) ? value : fallback;
}

function sortDirection(url: URL): SortDirection {
	return url.searchParams.get("sortDirection") === "asc" ? "asc" : "desc";
}

function notificationSortBy(url: URL): "created_at" | "occurred_at" | "type" | "status" {
	const value = url.searchParams.get("sortBy");
	return value === "occurred_at" || value === "type" || value === "status" ? value : "created_at";
}

function protectionMatches(value: string | null): unknown[] {
	if (!value) return [];
	try {
		const parsed = JSON.parse(value) as unknown;
		return Array.isArray(parsed) ? parsed : [];
	} catch {
		return [];
	}
}

function crowdSecDetail(value: string | null | undefined): Record<string, unknown> | null {
	if (!value) return null;
	try {
		const parsed = JSON.parse(value) as unknown;
		return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null;
	} catch {
		return null;
	}
}

function stringArray(value: string | null | undefined): string[] {
	if (!value) return [];
	try {
		const parsed = JSON.parse(value) as unknown;
		return Array.isArray(parsed) ? parsed.filter((item): item is string => typeof item === "string") : [];
	} catch {
		return [];
	}
}

const NO_ACCESS_SITE_ID = "__no-accessible-site__";

async function metricsScopeSiteId(selection: { site: SiteRecord | null }, user: AuthenticatedAdmin): Promise<string | string[] | undefined> {
	if (selection.site) return selection.site.id;
	const ids = await tabScopeSiteIds(user);
	if (ids === undefined) return undefined;
	return ids.length > 0 ? ids : NO_ACCESS_SITE_ID;
}

const TAB_METRICS_SCOPES: TabMetricsScope[] = ["requests", "blocked", "protection", "cache", "access", "routes", "sites", "bandwidth", "sessions"];

function tabMetricsScopeParam(url: URL): TabMetricsScope | null {
	const value = stringParam(url, "scope");
	return (TAB_METRICS_SCOPES as string[]).includes(value ?? "") ? (value as TabMetricsScope) : null;
}

async function tabScopeSiteIds(user: AuthenticatedAdmin): Promise<string[] | undefined> {
	if (isAdministrator(user)) return undefined;
	const sites = await sitesVisibleToUser(user);
	return sites.map((site) => site.id);
}

const DEFAULT_DATE_RANGE_MS = 24 * 3_600_000;
const MIN_DATE_RANGE_MS = 60_000;
const MAX_DATE_RANGE_MS = 366 * 24 * 3_600_000;
const METRIC_BUCKETS_MS = [
	60_000, 300_000, 900_000, 1_800_000, 3_600_000, 7_200_000, 10_800_000, 21_600_000, 43_200_000, 86_400_000, 172_800_000, 345_600_000, 604_800_000,
] as const;

function requestedDateRange(url: URL): { since: number; until: number; durationMs: number } {
	const now = Date.now();
	const rawUntil = Number(url.searchParams.get("to"));
	const rawSince = Number(url.searchParams.get("from"));
	let until = Number.isFinite(rawUntil) && rawUntil > 0 ? Math.min(rawUntil, now + 300_000) : now;
	let since = Number.isFinite(rawSince) && rawSince >= 0 ? rawSince : until - DEFAULT_DATE_RANGE_MS;
	if (until - since < MIN_DATE_RANGE_MS) since = until - MIN_DATE_RANGE_MS;
	if (until - since > MAX_DATE_RANGE_MS) since = until - MAX_DATE_RANGE_MS;
	if (since < 0) since = 0;
	return { since, until, durationMs: until - since };
}

function metricBucketSize(durationMs: number): number {
	const minimum = Math.max(60_000, Math.ceil(durationMs / 120));
	return METRIC_BUCKETS_MS.find((candidate) => candidate >= minimum) ?? 604_800_000;
}

function overviewTrendBucketSize(durationMs: number): number {
	const minimum = Math.max(60_000, Math.ceil(durationMs / 40));
	return METRIC_BUCKETS_MS.find((candidate) => candidate >= minimum) ?? 604_800_000;
}

const HOURLY_BUCKET_MS = 3_600_000;
const AVAILABILITY_ORIGIN_LIMIT = 12;

async function sitesVisibleToUser(user: AuthenticatedAdmin): Promise<SiteRecord[]> {
	return isAdministrator(user) ? repository.allSites() : repository.adminSitesForUser(user.id);
}

async function selectedSite(url: URL, user: AuthenticatedAdmin): Promise<{ site: SiteRecord | null; error: Response | null }> {
	const requestedId = stringParam(url, "siteId");
	if (!requestedId) return { site: null, error: null };
	const site = await repository.siteById(requestedId);
	if (!site) return { site: null, error: jsonResponse({ error: "Selected site was not found" }, 404) };
	if ((await siteAccessLevel(user, site.id)) === "none") return { site: null, error: jsonResponse({ error: "Forbidden" }, 403) };
	return { site, error: null };
}

async function requireSiteAccess(id: string, user: AuthenticatedAdmin, need: "view" | "manage"): Promise<{ site: SiteRecord } | { error: Response }> {
	const site = await repository.siteById(id);
	if (!site) return { error: jsonResponse({ error: "Site not found" }, 404) };
	const denied = requireLevel(await siteAccessLevel(user, site.id), need);
	if (denied) return { error: denied };
	return { site };
}

function providerViews() {
	return challengeRegistry.names().map((name) => {
		const provider = challengeRegistry.get(name);
		return {
			name: provider.name,
			title: provider.title,
			description: provider.description,
			defaultHtmlTemplate: provider.defaultHtmlTemplate ?? DEFAULT_CHALLENGE_HTML_TEMPLATE,
			extraPlaceholders: provider.extraPlaceholders ?? [],
			defaultTexts: provider.defaultTexts ?? [],
			cspSources: provider.cspSources ?? {},
		};
	});
}

async function parseSiteInput(request: Request): Promise<SiteInput> {
	const body = await request.json();
	if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error("Site payload must be an object");
	return body as SiteInput;
}

async function parseRoutePolicyInput(request: Request): Promise<RoutePolicyInput> {
	const body = await request.json();
	if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error("Route policy payload must be an object");
	return body as RoutePolicyInput;
}

async function parseOriginInput(request: Request): Promise<OriginInput> {
	const body = await request.json();
	if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error("Origin payload must be an object");
	return body as OriginInput;
}

function boundedAdminUsername(value: unknown): string {
	return String(value ?? "")
		.trim()
		.toLowerCase()
		.slice(0, 128);
}

function sameOriginTarget(requested: unknown, stored: string | null): boolean {
	const value = String(requested ?? "").trim();
	if (value === (stored ?? "")) return true;
	try {
		return new URL(value).href === new URL(stored ?? "").href;
	} catch {
		return false;
	}
}

function originTunnelChangeDenied(
	user: AuthenticatedAdmin,
	existing: SiteOriginRecord,
	input: { tunnelId?: unknown; tunnelToHomeMbps?: unknown; tunnelFromHomeMbps?: unknown; originUrl?: unknown },
): Response | null {
	if (isAdministrator(user)) return null;
	if (input.tunnelId !== undefined && String(input.tunnelId ?? "").trim() !== (existing.tunnel_id ?? "")) {
		return jsonResponse({ error: "Only administrators can change which tunnel an origin uses" }, 403);
	}
	if (!existing.tunnel_id) return null;
	if (input.originUrl !== undefined && !sameOriginTarget(input.originUrl, existing.origin_url)) {
		return jsonResponse({ error: "Only administrators can change where an origin on a tunnel points" }, 403);
	}
	const toHome = tunnelRateBps(input.tunnelToHomeMbps, Number(existing.tunnel_to_home_bps ?? 0), "The speed limit towards home");
	const fromHome = tunnelRateBps(input.tunnelFromHomeMbps, Number(existing.tunnel_from_home_bps ?? 0), "The speed limit from home");
	if (toHome !== Number(existing.tunnel_to_home_bps ?? 0) || fromHome !== Number(existing.tunnel_from_home_bps ?? 0)) {
		return jsonResponse({ error: "Only administrators can change the speed limits of an origin on a tunnel" }, 403);
	}
	return null;
}

function hostnameOfPublicHost(host: string): string {
	try {
		return new URL(`http://${host}`).hostname.toLowerCase().replace(/\.$/u, "");
	} catch {
		return "";
	}
}

async function publicHostChangeDenied(siteId: string, value: unknown): Promise<string | null> {
	let requested: string;
	try {
		requested = normalizePublicHost(value);
	} catch {
		return null;
	}
	const sites = await repository.allSites();
	if (sites.find((site) => site.id === siteId)?.public_host === requested) return null;
	if (isDashboardHost(requested)) return "This hostname is reserved for the dashboard. Only an administrator can use it for a site.";
	const hostname = hostnameOfPublicHost(requested);
	if (hostname && sites.some((site) => site.id !== siteId && hostnameOfPublicHost(site.public_host) === hostname)) {
		return "Another site already uses this hostname. Only an administrator can give it to a second site.";
	}
	return null;
}

export function registerAdminRoutes(app: Web<any>): void {
	registerMonitoringRoutes(app);
	app.get("/_burrowgate/admin/login", async (ctx) =>
		(await getAdminSession(ctx.req))
			? Response.redirect(new URL("/_burrowgate/admin", ctx.req.url).href, 302)
			: htmlResponse(loginPage(cookieCanBeIssuedForRequest(ctx.req) ? undefined : insecureCookieConfigurationMessage(), await adminSsoLoginInfo())),
	);

	app.post("/_burrowgate/admin/login", async (ctx) => {
		const form = await readFormData(ctx.req);
		if (!form) return htmlResponse("Invalid form submission.", 400);
		const username = String(form.get("username") ?? "");
		const password = String(form.get("password") ?? "");
		const ip = getClientIp(ctx) ?? "unknown";
		const { user, retryAfterSeconds } = await authenticateAdminPassword(ip, username, password);
		if (retryAfterSeconds > 0) {
			Logger.warn("Administrator password login was rate limited", { ip, username: boundedAdminUsername(username), retryAfterSeconds });
			return htmlResponse(loginPage("Too many failed attempts. Try again later.", await adminSsoLoginInfo()), 429);
		}
		if (!user) {
			Logger.debug("Administrator password login failed", { ip, username: boundedAdminUsername(username) });
			return htmlResponse(loginPage("Invalid username or password", await adminSsoLoginInfo()), 401);
		}
		if (!cookieCanBeIssuedForRequest(ctx.req)) {
			return htmlResponse(loginPage(insecureCookieConfigurationMessage(), await adminSsoLoginInfo()), 409);
		}
		const hasWebauthn = (await repository.adminWebauthnCredentialsForUser(user.id)).length > 0;
		const mode: PendingLoginMode = user.totp_secret_encrypted !== null || hasWebauthn ? "verify" : "enroll";
		Logger.debug("Administrator password verified; awaiting second-factor completion", { ip, userId: user.id, username: user.username, nextStep: mode });
		const token = beginPendingLogin(mode, user.id);
		const location = mode === "enroll" ? "/_burrowgate/admin/login/enroll" : "/_burrowgate/admin/login/verify";
		return new Response(null, { status: 302, headers: { location, "set-cookie": pendingLoginCookie(ctx.req, token) } });
	});

	app.get("/_burrowgate/admin/login/sso", async (ctx) => {
		if (await getAdminSession(ctx.req)) return Response.redirect(new URL("/_burrowgate/admin", ctx.req.url).href, 302);
		if (!cookieCanBeIssuedForRequest(ctx.req)) return htmlResponse(loginPage(insecureCookieConfigurationMessage(), await adminSsoLoginInfo()), 409);
		try {
			const redirectUri = new URL("/_burrowgate/admin/sso/callback", ctx.req.url).href;
			const { url, binding } = await beginAdminSsoLogin(redirectUri);
			return appendSetCookies(Response.redirect(url, 302), [adminSsoBindingCookie(ctx.req, binding)]);
		} catch (error) {
			return htmlResponse(loginPage(error instanceof Error ? error.message : "Unable to start single sign-on", await adminSsoLoginInfo()), 400);
		}
	});

	app.get("/_burrowgate/admin/sso/callback", async (ctx) => {
		const url = new URL(ctx.req.url);
		const code = url.searchParams.get("code") ?? "";
		const state = url.searchParams.get("state") ?? "";
		const idpError = url.searchParams.get("error");
		if (idpError || !code || !state) {
			return htmlResponse(loginPage("Single sign-on was cancelled or failed.", await adminSsoLoginInfo()), 400);
		}
		if (!cookieCanBeIssuedForRequest(ctx.req)) return htmlResponse(loginPage(insecureCookieConfigurationMessage(), await adminSsoLoginInfo()), 409);
		try {
			const { user, provisioned, sid } = await completeAdminSsoLogin(url.searchParams, adminSsoBinding(ctx.req));
			const ip = getClientIp(ctx) ?? "unknown";
			if (!signInAllowedFrom(user.allowed_ips, ip)) {
				Logger.warn("Administrator SSO sign-in blocked by the IP allowlist", { ip, userId: user.id, username: user.username });
				return appendSetCookies(htmlResponse(loginPage("Sign-in is not allowed from this IP address.", await adminSsoLoginInfo()), 403), [
					clearAdminSsoBindingCookie(ctx.req),
				]);
			}
			const session = await createAdminSession(ctx.req, user.username, user.id, sid);
			const actor: AuthenticatedAdmin = { id: user.id, username: user.username, role: user.role };
			await recordAdminAudit({
				actor,
				action: provisioned ? "admin_user.sso_provisioned" : "admin_user.sso_login",
				resourceType: "admin_user",
				resourceId: user.id,
				summary: provisioned ? `Provisioned user ${user.username} via single sign-on` : `Signed in via single sign-on as ${user.username}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			Logger.audit(provisioned ? "Administrator provisioned and signed in via SSO" : "Administrator signed in via SSO", {
				ip: getClientIp(ctx) ?? "unknown",
				userId: user.id,
				username: user.username,
				provisioned,
			});
			return appendSetCookies(new Response(null, { status: 302, headers: { location: "/_burrowgate/admin" } }), [
				session.cookie,
				clearAdminSsoBindingCookie(ctx.req),
			]);
		} catch (error) {
			Logger.warn("Administrator SSO callback failed", { error, ip: getClientIp(ctx) ?? "unknown" });
			return htmlResponse(loginPage(error instanceof Error ? error.message : "Single sign-on failed.", await adminSsoLoginInfo()), 400);
		}
	});

	app.get("/_burrowgate/admin/login/enroll", async (ctx) => {
		const loginUrl = new URL("/_burrowgate/admin/login", ctx.req.url).href;
		const pending = resolvePendingLogin(ctx.req, "enroll");
		if (!pending) return Response.redirect(loginUrl, 302);
		const user = await repository.adminUserById(pending.entry.userId);
		if (!user) return Response.redirect(loginUrl, 302);
		let secret = pending.entry.tentativeSecret;
		if (!secret) {
			secret = generateSecret();
			setPendingLoginSecret(pending.token, secret);
		}
		const uri = enrollmentUri(user.username, secret);
		return htmlResponse(twoFactorEnrollPage(uri, secret, qrSvg(uri)));
	});

	app.post("/_burrowgate/admin/login/enroll", async (ctx) => {
		const loginUrl = new URL("/_burrowgate/admin/login", ctx.req.url).href;
		const pending = resolvePendingLogin(ctx.req, "enroll");
		const secret = pending?.entry.tentativeSecret;
		if (!pending || !secret) return Response.redirect(loginUrl, 302);
		const user = await repository.adminUserById(pending.entry.userId);
		if (!user) return Response.redirect(loginUrl, 302);
		const form = await readFormData(ctx.req);
		if (!form) return htmlResponse("Invalid form submission.", 400);
		const code = String(form.get("code") ?? "");
		const uri = enrollmentUri(user.username, secret);
		if (!(await verifyTotpCode(secret, code))) {
			return htmlResponse(twoFactorEnrollPage(uri, secret, qrSvg(uri), "Invalid code, try again"), 401);
		}
		const now = Date.now();
		const recoveryCodes = await generateRecoveryCodes();
		try {
			await repository.updateAdminUser({
				...user,
				totp_secret_encrypted: await encryptSecret(secret),
				totp_enrolled_at: now,
				must_enroll_totp: 0,
				updated_at: now,
			});
			await repository.replaceAdminRecoveryCodes(
				user.id,
				recoveryCodes.map((recoveryCode) => ({ id: randomId("rc"), user_id: user.id, code_hash: recoveryCode.hash, created_at: now, used_at: null })),
			);
		} catch (error) {
			if (!(error instanceof ClusterUnavailableError)) throw error;
			return htmlResponse(
				twoFactorEnrollPage(
					uri,
					secret,
					qrSvg(uri),
					"This server cannot reach the cluster leader right now, so a second factor cannot be set up here. Sign in on the leader or try again once it is back.",
				),
				503,
			);
		}
		consumePendingLogin(pending.token);
		const session = await createAdminSession(ctx.req, user.username, user.id);
		Logger.audit("Administrator enrolled TOTP and signed in", { ip: getClientIp(ctx) ?? "unknown", userId: user.id, username: user.username });
		return appendSetCookies(htmlResponse(totpRecoveryCodesPage(recoveryCodes.map((recoveryCode) => recoveryCode.plaintext))), [
			session.cookie,
			clearPendingLoginCookie(ctx.req),
		]);
	});

	app.post("/_burrowgate/admin/login/webauthn/register/options", async (ctx) => {
		const pending = resolvePendingLogin(ctx.req, "enroll");
		if (!pending) return jsonResponse({ error: "No pending enrollment" }, 428);
		const user = await repository.adminUserById(pending.entry.userId);
		if (!user) return jsonResponse({ error: "No pending enrollment" }, 428);
		const { rpID } = webauthnRelyingParty(ctx.req);
		const existing = await repository.adminWebauthnCredentialsForUser(user.id);
		const options = await buildRegistrationOptions({
			rpID,
			userId: user.id,
			username: user.username,
			excludeCredentials: existing.map((credential) => ({
				credentialId: credential.credential_id,
				transports: credential.transports_json ? (JSON.parse(credential.transports_json) as string[]) : [],
			})),
		});
		setPendingLoginWebauthnChallenge(pending.token, options.challenge);
		return jsonResponse(options);
	});

	app.post("/_burrowgate/admin/login/webauthn/register/verify", async (ctx) => {
		if (!sameOriginRequest(ctx.req)) return jsonResponse({ error: "Request validation failed" }, 403);
		const pending = resolvePendingLogin(ctx.req, "enroll");
		if (!pending?.entry.webauthnChallenge) return jsonResponse({ error: "No pending enrollment" }, 428);
		const user = await repository.adminUserById(pending.entry.userId);
		if (!user) return jsonResponse({ error: "No pending enrollment" }, 428);
		const body = (await readJsonObject(ctx.req)) as { response?: unknown } | null;
		if (!body) return jsonResponse({ error: "Invalid JSON" }, 400);
		const { rpID, origin } = webauthnRelyingParty(ctx.req);
		let verified;
		try {
			verified = await verifyRegistration({
				response: body.response as any,
				expectedChallenge: pending.entry.webauthnChallenge,
				expectedOrigin: origin,
				expectedRPID: rpID,
			});
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Security key registration failed" }, 400);
		}
		const now = Date.now();
		await repository.insertAdminWebauthnCredential({
			id: randomId("wak"),
			user_id: user.id,
			rp_id: rpID,
			credential_id: verified.credentialId,
			credential_id_hash: verified.credentialIdHash,
			public_key: verified.publicKey,
			sign_count: verified.signCount,
			transports_json: JSON.stringify(verified.transports),
			aaguid: verified.aaguid,
			device_type: verified.deviceType,
			backed_up: verified.backedUp ? 1 : 0,
			nickname: null,
			created_at: now,
			last_used_at: null,
			updated_at: now,
		});
		await repository.updateAdminUser({ ...user, must_enroll_totp: 0, updated_at: now });
		const recoveryCodes = await generateRecoveryCodes();
		await repository.replaceAdminRecoveryCodes(
			user.id,
			recoveryCodes.map((recoveryCode) => ({ id: randomId("rc"), user_id: user.id, code_hash: recoveryCode.hash, created_at: now, used_at: null })),
		);
		consumePendingLogin(pending.token);
		const session = await createAdminSession(ctx.req, user.username, user.id);
		Logger.audit("Administrator enrolled a security key and signed in", { ip: getClientIp(ctx) ?? "unknown", userId: user.id, username: user.username });
		return appendSetCookies(jsonResponse({ recoveryCodes: recoveryCodes.map((recoveryCode) => recoveryCode.plaintext) }), [
			session.cookie,
			clearPendingLoginCookie(ctx.req),
		]);
	});

	app.get("/_burrowgate/admin/login/verify", async (ctx) => {
		const pending = resolvePendingLogin(ctx.req, "verify");
		if (!pending) return Response.redirect(new URL("/_burrowgate/admin/login", ctx.req.url).href, 302);
		const user = await repository.adminUserById(pending.entry.userId);
		if (!user) return Response.redirect(new URL("/_burrowgate/admin/login", ctx.req.url).href, 302);
		const hasWebauthn = (await repository.adminWebauthnCredentialsForUser(user.id)).length > 0;
		return htmlResponse(twoFactorVerifyPage({ hasWebauthn, hasTotp: user.totp_secret_encrypted !== null }));
	});

	app.post("/_burrowgate/admin/login/verify", async (ctx) => {
		const loginUrl = new URL("/_burrowgate/admin/login", ctx.req.url).href;
		const pending = resolvePendingLogin(ctx.req, "verify");
		if (!pending) return Response.redirect(loginUrl, 302);
		const user = await repository.adminUserById(pending.entry.userId);
		if (!user) return Response.redirect(loginUrl, 302);
		const hasWebauthn = (await repository.adminWebauthnCredentialsForUser(user.id)).length > 0;
		const methods = { hasWebauthn, hasTotp: user.totp_secret_encrypted !== null };
		const retryAfterSeconds = claimTwoFactorAttempt(user.id);
		if (retryAfterSeconds > 0) {
			Logger.warn("Administrator second-factor verification was rate limited", {
				ip: getClientIp(ctx) ?? "unknown",
				userId: user.id,
				username: user.username,
				retryAfterSeconds,
			});
			return htmlResponse(twoFactorVerifyPage(methods, "Too many failed attempts. Try again later."), 429);
		}
		const form = await readFormData(ctx.req);
		if (!form) return htmlResponse("Invalid form submission.", 400);
		const code = String(form.get("code") ?? "").trim();
		const recoveryCodeInput = form.get("recoveryCode");
		let valid = false;
		if (recoveryCodeInput) {
			const hash = await sha256Hex(normalizeRecoveryCode(recoveryCodeInput));
			try {
				valid = await consumeAdminRecoveryCode(user.id, hash);
			} catch (error) {
				if (!(error instanceof ClusterUnavailableError)) throw error;
				return htmlResponse(
					twoFactorVerifyPage(
						methods,
						"This server cannot reach the cluster leader right now, so recovery codes cannot be used here. Use your authenticator code or try again once the leader is back.",
					),
					503,
				);
			}
		} else if (code && user.totp_secret_encrypted) {
			valid = await verifyTotpCode(await decryptSecret(user.totp_secret_encrypted), code);
		}
		if (!valid) {
			Logger.warn("Administrator TOTP or recovery-code verification failed", { ip: getClientIp(ctx) ?? "unknown", userId: user.id, username: user.username });
			return htmlResponse(twoFactorVerifyPage(methods, "Invalid code"), 401);
		}
		clearTwoFactorFailures(user.id);
		consumePendingLogin(pending.token);
		const session = await createAdminSession(ctx.req, user.username, user.id);
		Logger.audit("Administrator signed in", {
			ip: getClientIp(ctx) ?? "unknown",
			userId: user.id,
			username: user.username,
			secondFactor: recoveryCodeInput ? "recovery-code" : "totp",
		});
		return appendSetCookies(new Response(null, { status: 302, headers: { location: "/_burrowgate/admin" } }), [
			session.cookie,
			clearPendingLoginCookie(ctx.req),
		]);
	});

	app.post("/_burrowgate/admin/login/webauthn/authenticate/options", async (ctx) => {
		const pending = resolvePendingLogin(ctx.req, "verify");
		if (!pending) return jsonResponse({ error: "No pending verification" }, 428);
		const user = await repository.adminUserById(pending.entry.userId);
		if (!user) return jsonResponse({ error: "No pending verification" }, 428);
		const { rpID } = webauthnRelyingParty(ctx.req);
		const credentials = await repository.adminWebauthnCredentialsForUser(user.id);
		if (credentials.length === 0) return jsonResponse({ error: "No security key registered" }, 400);
		const options = await buildAuthenticationOptions({
			rpID,
			allowCredentials: credentials.map((credential) => ({
				credentialId: credential.credential_id,
				transports: credential.transports_json ? (JSON.parse(credential.transports_json) as string[]) : [],
			})),
		});
		setPendingLoginWebauthnChallenge(pending.token, options.challenge);
		return jsonResponse(options);
	});

	app.post("/_burrowgate/admin/login/webauthn/authenticate/verify", async (ctx) => {
		if (!sameOriginRequest(ctx.req)) return jsonResponse({ error: "Request validation failed" }, 403);
		const pending = resolvePendingLogin(ctx.req, "verify");
		if (!pending?.entry.webauthnChallenge) return jsonResponse({ error: "No pending verification" }, 428);
		const user = await repository.adminUserById(pending.entry.userId);
		if (!user) return jsonResponse({ error: "No pending verification" }, 428);
		const retryAfterSeconds = claimTwoFactorAttempt(user.id);
		if (retryAfterSeconds > 0) {
			Logger.warn("Administrator security-key verification was rate limited", {
				ip: getClientIp(ctx) ?? "unknown",
				userId: user.id,
				username: user.username,
				retryAfterSeconds,
			});
			return jsonResponse({ error: "Too many failed attempts" }, 429, { "retry-after": String(retryAfterSeconds) });
		}
		const body = (await readJsonObject(ctx.req)) as { response?: { id?: unknown } } | null;
		if (!body) return jsonResponse({ error: "Invalid JSON" }, 400);
		const credentialIdHash = await sha256Hex(String(body.response?.id ?? ""));
		const credential = await repository.adminWebauthnCredentialByHash(credentialIdHash);
		if (!credential || credential.user_id !== user.id) {
			Logger.warn("Administrator security-key verification used an unknown credential", {
				ip: getClientIp(ctx) ?? "unknown",
				userId: user.id,
				username: user.username,
			});
			return jsonResponse({ error: "Unknown security key" }, 401);
		}
		const { rpID, origin } = webauthnRelyingParty(ctx.req);
		try {
			const result = await verifyAuthentication({
				response: body.response as any,
				expectedChallenge: pending.entry.webauthnChallenge,
				expectedOrigin: origin,
				expectedRPID: rpID,
				credential: {
					credentialId: credential.credential_id,
					publicKey: credential.public_key,
					signCount: credential.sign_count,
					transports: credential.transports_json ? (JSON.parse(credential.transports_json) as string[]) : [],
				},
			});
			await repository.touchAdminWebauthnCredential(credential.id, result.newCounter, Date.now());
		} catch (error) {
			Logger.warn("Administrator security-key verification failed", { error, ip: getClientIp(ctx) ?? "unknown", userId: user.id, username: user.username });
			return jsonResponse({ error: error instanceof Error ? error.message : "Security key verification failed" }, 401);
		}
		clearTwoFactorFailures(user.id);
		consumePendingLogin(pending.token);
		const session = await createAdminSession(ctx.req, user.username, user.id);
		Logger.audit("Administrator signed in", { ip: getClientIp(ctx) ?? "unknown", userId: user.id, username: user.username, secondFactor: "webauthn" });
		return appendSetCookies(jsonResponse({ ok: true }), [session.cookie, clearPendingLoginCookie(ctx.req)]);
	});

	app.post("/_burrowgate/admin/sso/backchannel-logout", async (ctx) => {
		try {
			const form = await readFormData(ctx.req);
			if (!form) return jsonResponse({ error: "invalid_request", error_description: "A form body is required" }, 400);
			const logoutToken = String(form.get("logout_token") ?? "");
			if (!logoutToken) return jsonResponse({ error: "invalid_request", error_description: "logout_token is required" }, 400);
			await handleAdminBackchannelLogout(logoutToken);
			return new Response(null, { status: 200 });
		} catch (error) {
			return jsonResponse({ error: "invalid_request", error_description: error instanceof Error ? error.message : "Unable to process logout token" }, 400);
		}
	});

	app.get("/_burrowgate/admin", async (ctx) =>
		(await getAdminSession(ctx.req)) ? htmlResponse(adminPage()) : Response.redirect(new URL("/_burrowgate/admin/login", ctx.req.url).href, 302),
	);

	app.get("/_burrowgate/static/world.svg", (ctx) => {
		const accepted = ctx.req.headers.get("accept-encoding") ?? "";
		const encoding = accepted.includes("br") ? "br" : accepted.includes("gzip") ? "gzip" : null;
		const file = encoding === "br" ? "public/world.svg.br" : encoding === "gzip" ? "public/world.svg.gz" : "public/world.svg";
		const headers: Record<string, string> = {
			"content-type": "image/svg+xml; charset=utf-8",
			"cache-control": "public, max-age=2592000, immutable",
			vary: "Accept-Encoding",
		};
		if (encoding) headers["content-encoding"] = encoding;
		return new Response(Bun.file(file), { headers });
	});

	app.get("/_burrowgate/api/admin/sites", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const sites = await sitesVisibleToUser(user);
		const primaryOriginBySiteId = new Map(
			(await repository.allOrigins()).filter((origin) => origin.is_primary === 1).map((origin) => [origin.site_id, origin]),
		);
		return jsonResponse({
			items: sites.map((site) => ({ ...siteView(site, primaryOriginBySiteId.get(site.id)), originHealth: originHealthManager.summary(site.id) })),
			pendingChanges: (
				await pendingChangesFor(
					"site",
					sites.map((site) => site.id),
				)
			).map(pendingChangeView),
			challengeProviders: providerViews(),
			defaultEventRetentionDays: config.eventRetentionDays,
			websocketDefaults: instanceWebSocketDefaults(),
			httpCacheDefaults: instanceStaticCacheDefaults(),
			bodyCaptureDefaults: instanceBodyCaptureDefaults(),
			headerCaptureDefaults: instanceHeaderCaptureDefaults(),
			managedProtection: managedRuleSetCatalog(),
			botCatalog: BOT_CATALOG,
			networkPrivacyCategories: networkPrivacyCategoryCatalog(),
			errorResponseDefaults: {
				mode: "json",
				htmlTemplate: DEFAULT_ERROR_HTML_TEMPLATE,
				jsonFields: DEFAULT_ERROR_JSON_FIELDS,
				jsonFieldOptions: ERROR_JSON_FIELD_OPTIONS,
				placeholders: ERROR_TEMPLATE_PLACEHOLDERS,
			},
			challengeDefaults: {
				htmlTemplate: DEFAULT_CHALLENGE_HTML_TEMPLATE,
				placeholders: CHALLENGE_TEMPLATE_PLACEHOLDERS,
				texts: BASE_CHALLENGE_TEXTS,
			},
		});
	});

	app.post("/_burrowgate/api/admin/sites", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const forbidden = requireAdministrator(user);
		if (forbidden) return forbidden;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const created = await createSite(await parseSiteInput(ctx.req));
			await loadBalancer.refreshSite(created.site.id);
			await originHealthManager.refreshSite(created.site.id);
			await recordAdminAudit({
				actor: user,
				action: "site.create",
				resourceType: "site",
				resourceId: created.site.id,
				summary: `Created site ${created.site.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse(
				{
					site: siteView(created.site, await repository.primaryOrigin(created.site.id)),
					generatedSigningSecret: created.generatedSigningSecret,
				},
				201,
			);
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to create site" }, 400);
		}
	});

	app.addRoute("PUT", "/_burrowgate/api/admin/sites/:id", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const denied = requireLevel(await siteAccessLevel(user, ctx.params.id), "manage");
		if (denied) return denied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const siteInput = await parseSiteInput(ctx.req);
			if (!isAdministrator(user) && siteInput.publicHost !== undefined) {
				const hostDenied = await publicHostChangeDenied(ctx.params.id, siteInput.publicHost);
				if (hostDenied) return jsonResponse({ error: hostDenied }, 403);
			}
			const primary = isAdministrator(user) ? null : await repository.primaryOrigin(ctx.params.id);
			const tunnelDenied = primary ? originTunnelChangeDenied(user, primary, siteInput) : null;
			if (tunnelDenied) return tunnelDenied;
			const { site, pendingChange } = await updateSite(ctx.params.id, siteInput, user.username);
			await loadBalancer.refreshSite(site.id);
			await originHealthManager.refreshSite(site.id);
			if (!pendingChange) await requestTlsReload();
			await recordAdminAudit({
				actor: user,
				action: "site.update",
				resourceType: "site",
				resourceId: site.id,
				summary: pendingChange ? `Updated site ${site.name} (${pendingChange.summary}, scheduled)` : `Updated site ${site.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({
				site: siteView(site, await repository.primaryOrigin(site.id)),
				pendingChange: pendingChange ? pendingChangeView(pendingChange) : null,
			});
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unable to update site";
			return jsonResponse({ error: message }, message === "Site not found" ? 404 : 400);
		}
	});

	app.post("/_burrowgate/api/admin/sites/:id/pending-change/apply-now", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const denied = requireLevel(await siteAccessLevel(user, ctx.params.id), "manage");
		if (denied) return denied;

		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const pending = await pendingOrFailedChangeFor("site", ctx.params.id);
			if (!pending) return jsonResponse({ error: "No pending change for this site" }, 404);
			await applyPendingChangeNow(pending.id);
			const site = await repository.siteById(ctx.params.id);
			await recordAdminAudit({
				actor: user,
				action: "site.pending-change.apply-now",
				resourceType: "site",
				resourceId: ctx.params.id,
				summary: `Applied scheduled change now: ${pending.summary}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ site: site ? siteView(site) : null });
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to apply the pending change" }, 400);
		}
	});

	app.delete("/_burrowgate/api/admin/sites/:id/pending-change", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const denied = requireLevel(await siteAccessLevel(user, ctx.params.id), "manage");
		if (denied) return denied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const pending = await pendingOrFailedChangeFor("site", ctx.params.id);
			if (!pending) return jsonResponse({ error: "No pending change for this site" }, 404);
			await cancelPendingChange(pending.id);
			await recordAdminAudit({
				actor: user,
				action: "site.pending-change.cancel",
				resourceType: "site",
				resourceId: ctx.params.id,
				summary: `Cancelled scheduled change: ${pending.summary}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ ok: true });
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to cancel the pending change" }, 400);
		}
	});

	app.get("/_burrowgate/api/admin/sites/:id/notification-policy", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const access = await requireSiteAccess(ctx.params.id, user, "view");
		if ("error" in access) return access.error;
		return jsonResponse(await siteNotificationPolicy(access.site.id));
	});

	app.addRoute("PUT", "/_burrowgate/api/admin/sites/:id/notification-policy", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const denied = requireLevel(await siteAccessLevel(user, ctx.params.id), "manage");
		if (denied) return denied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const body = await ctx.req.json();
			const policy = await updateSiteNotificationPolicy(ctx.params.id, body);
			await recordAdminAudit({
				actor: user,
				action: "site_notification_policy.update",
				resourceType: "site",
				resourceId: ctx.params.id,
				summary: `Updated notification policy for site ${ctx.params.id}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse(policy);
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unable to update notification policy";
			return jsonResponse({ error: message }, message === "Site not found" ? 404 : 400);
		}
	});

	app.delete("/_burrowgate/api/admin/sites/:id", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const forbidden = requireAdministrator(user);
		if (forbidden) return forbidden;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		const site = await repository.siteById(ctx.params.id);
		if (!site) return jsonResponse({ error: "Site not found" }, 404);
		if (siteCertificateIssuanceActive(site.id))
			return jsonResponse({ error: "Wait for the active certificate issuance to finish before deleting this site." }, 409);
		const certificate = await repository.certificateBySite(site.id);
		if (certificate) {
			const dependentStreams = await repository.streamsUsingCertificate(certificate.id);
			if (dependentStreams.length > 0) {
				const names = dependentStreams.map((stream) => `${stream.name} (port ${stream.incoming_port})`).join(", ");
				return jsonResponse(
					{
						error: `This site's TLS certificate is used by stream${dependentStreams.length === 1 ? "" : "s"} ${names}. Change or remove that certificate from the stream before deleting the site.`,
					},
					409,
				);
			}
		}
		const policies = await repository.routePolicies(site.id);
		await flushBandwidthMetrics();
		blockSiteBandwidth(site.id);
		blockSiteEvents(site.id);
		try {
			await repository.deleteSiteCascade(site.id);
		} catch (error) {
			resumeSiteBandwidth(site.id);
			resumeSiteEvents(site.id);
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to delete site" }, 500);
		}
		invalidateNetworkPolicy(site.id);
		invalidateAccessSite(site.id);
		invalidateDeletedSiteRoutePolicies(
			site.id,
			policies.map((policy) => policy.path_pattern),
		);
		for (const policy of policies) invalidateRouteRateLimiter(policy.id);
		loadBalancer.removeSite(site.id);
		originHealthManager.removeSite(site.id);
		staticAssetCache.removeSite(site.id);
		const tlsReload = await Promise.allSettled([requestTlsReload()]);
		const warning =
			tlsReload[0]?.status === "rejected" ? "The site was deleted, but TLS listener reload failed. Restart BurrowGate to refresh active certificates." : null;
		await recordAdminAudit({
			actor: user,
			action: "site.delete",
			resourceType: "site",
			resourceId: site.id,
			summary: `Deleted site ${site.name}`,
			ip: getClientIp(ctx) ?? "unknown",
		});
		return jsonResponse({ deleted: true, warning });
	});

	app.get("/_burrowgate/api/admin/sites/:id/health", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const access = await requireSiteAccess(ctx.params.id, user, "view");
		if ("error" in access) return access.error;
		const { site } = access;
		const originNames = new Map((await repository.originsForSite(site.id)).map((origin) => [origin.id, origin.name]));
		const limit = integerParam(new URL(ctx.req.url), "limit", 100, 1, 200);
		return jsonResponse({
			status: originHealthManager.summary(site.id),
			events: await originHealthManager.events(site.id, Math.min(50, limit)),
			backendEvents: (await originHealthManager.backendEvents(site.id, limit)).map((event) => ({
				...event,
				originName: originNames.get(event.origin_id) ?? event.origin_id,
			})),
		});
	});

	app.get("/_burrowgate/api/admin/sites/:id/notifications", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const access = await requireSiteAccess(ctx.params.id, user, "view");
		if ("error" in access) return access.error;
		const url = new URL(ctx.req.url);
		const search = searchParam(url, notificationSearchSchema);
		if (search instanceof Response) return search;
		const result = await repository.pagedNotificationsForSite({
			siteId: access.site.id,
			page: integerParam(url, "page", 1, 1, 1_000_000),
			pageSize: integerParam(url, "pageSize", 25, 10, 200),
			filter: search.node,
			type: enumParam(url, "type", NOTIFICATION_EVENT_TYPES),
			status: enumParam(url, "status", NOTIFICATION_OUTBOX_STATUSES),
			sortBy: notificationSortBy(url),
			sortDirection: sortDirection(url),
		});
		return jsonResponse({
			...result,
			searchWarnings: search.warnings,
			items: result.items.map((event) => ({
				id: event.id,
				type: event.type,
				severity: event.severity,
				summary: event.summary,
				status: event.delivery_status,
				attempts: Number(event.delivery_attempts),
				lastError: event.delivery_last_error,
				occurredAt: Number(event.occurred_at),
				createdAt: Number(event.created_at),
				deliveredAt: event.delivered_at === null ? null : Number(event.delivered_at),
			})),
		});
	});

	app.get("/_burrowgate/api/admin/search-fields", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		return jsonResponse({ schemas: searchSchemaCatalog() });
	});

	app.get("/_burrowgate/api/admin/static-roots", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		try {
			const listing = await listStaticRootChildren(new URL(ctx.req.url).searchParams.get("path"));
			return jsonResponse(listing);
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to list that folder" }, 400);
		}
	});

	app.get("/_burrowgate/api/admin/sites/:id/origins", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const originsAccess = await requireSiteAccess(ctx.params.id, user, "view");
		if ("error" in originsAccess) return originsAccess.error;
		const summaries = new Map((originHealthManager.summary(ctx.params.id).origins ?? []).map((origin) => [origin.id, origin]));
		return jsonResponse({
			items: (await repository.originsForSite(ctx.params.id)).map((origin) => ({ ...originView(origin), health: summaries.get(origin.id) ?? null })),
		});
	});

	app.post("/_burrowgate/api/admin/sites/:id/origins", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const originsAccess = await requireSiteAccess(ctx.params.id, user, "manage");
		if ("error" in originsAccess) return originsAccess.error;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const originInput = await parseOriginInput(ctx.req);
			if (originInput.tunnelId && !isAdministrator(user)) {
				return jsonResponse({ error: "Only administrators can choose which tunnel an origin uses" }, 403);
			}
			const origin = await createOrigin(ctx.params.id, originInput);
			staticAssetCache.purge({ siteId: ctx.params.id });
			await loadBalancer.refreshSite(ctx.params.id);
			await originHealthManager.refreshSite(ctx.params.id);
			await recordAdminAudit({
				actor: user,
				action: "origin.create",
				resourceType: "origin",
				resourceId: origin.id,
				summary: `Added origin ${origin.name} to site`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ origin: originView(origin) }, 201);
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unable to create origin";
			return jsonResponse({ error: message }, message === "Site not found" ? 404 : 400);
		}
	});

	app.addRoute("PUT", "/_burrowgate/api/admin/origins/:id", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		try {
			const existing = await repository.originById(ctx.params.id);
			if (!existing) return jsonResponse({ error: "Origin not found" }, 404);
			const denied = requireLevel(await siteAccessLevel(user, existing.site_id), "manage");
			if (denied) return denied;
			const forwarded = await forwardToLeaderIfFollower(ctx.req);
			if (forwarded) return forwarded;
			const originInput = await parseOriginInput(ctx.req);
			const tunnelDenied = originTunnelChangeDenied(user, existing, originInput);
			if (tunnelDenied) return tunnelDenied;
			const origin = await updateOrigin(existing.site_id, ctx.params.id, originInput);
			staticAssetCache.purge({ siteId: existing.site_id });
			await loadBalancer.refreshSite(existing.site_id);
			await originHealthManager.refreshSite(existing.site_id);
			await recordAdminAudit({
				actor: user,
				action: "origin.update",
				resourceType: "origin",
				resourceId: origin.id,
				summary: `Updated origin ${origin.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ origin: originView(origin) });
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unable to update origin";
			return jsonResponse({ error: message }, message === "Origin not found" ? 404 : 400);
		}
	});

	app.post("/_burrowgate/api/admin/origins/:id/mtls/generate", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		try {
			const existing = await repository.originById(ctx.params.id);
			if (!existing) return jsonResponse({ error: "Origin not found" }, 404);
			const denied = requireLevel(await siteAccessLevel(user, existing.site_id), "manage");
			if (denied) return denied;
			const forwarded = await forwardToLeaderIfFollower(ctx.req);
			if (forwarded) return forwarded;
			const origin = await generateOriginMtlsCertificate(existing.site_id, ctx.params.id);
			staticAssetCache.purge({ siteId: existing.site_id });
			await loadBalancer.refreshSite(existing.site_id);
			await originHealthManager.refreshSite(existing.site_id);
			await recordAdminAudit({
				actor: user,
				action: "origin.mtls_generate",
				resourceType: "origin",
				resourceId: origin.id,
				summary: `Generated an mTLS client certificate for origin ${origin.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ origin: originView(origin) });
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unable to generate a client certificate";
			return jsonResponse({ error: message }, message === "Origin not found" ? 404 : 400);
		}
	});

	app.get("/_burrowgate/api/admin/origins/:id/mtls/certificate", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const existing = await repository.originById(ctx.params.id);
		if (!existing) return jsonResponse({ error: "Origin not found" }, 404);
		const denied = requireLevel(await siteAccessLevel(user, existing.site_id), "view");
		if (denied) return denied;
		if (!existing.mtls_certificate_pem) return jsonResponse({ error: "No client certificate is configured for this origin" }, 404);
		const filename = `${existing.name.replace(/[^a-zA-Z0-9._-]+/gu, "-")}-client-cert.pem`;
		return new Response(existing.mtls_certificate_pem, {
			headers: { "content-type": "application/x-pem-file", "content-disposition": `attachment; filename="${filename}"` },
		});
	});

	app.post("/_burrowgate/api/admin/origins/:id/mtls/generate-origin-certificate", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		try {
			const existing = await repository.originById(ctx.params.id);
			if (!existing) return jsonResponse({ error: "Origin not found" }, 404);
			const denied = requireLevel(await siteAccessLevel(user, existing.site_id), "manage");
			if (denied) return denied;
			const site = await repository.siteById(existing.site_id);
			if (!site) return jsonResponse({ error: "Site not found" }, 404);
			const forwarded = await forwardToLeaderIfFollower(ctx.req);
			if (forwarded) return forwarded;
			const { origin, privateKeyPem } = await generateOriginServerCertificate(site, existing.site_id, ctx.params.id);
			staticAssetCache.purge({ siteId: existing.site_id });
			await loadBalancer.refreshSite(existing.site_id);
			await originHealthManager.refreshSite(existing.site_id);
			await recordAdminAudit({
				actor: user,
				action: "origin.mtls_generate_origin_certificate",
				resourceType: "origin",
				resourceId: origin.id,
				summary: `Generated an origin server certificate for origin ${origin.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ origin: originView(origin), certificatePem: origin.mtls_ca_pem, privateKeyPem });
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unable to generate an origin certificate";
			return jsonResponse({ error: message }, message === "Origin not found" || message === "Site not found" ? 404 : 400);
		}
	});

	app.get("/_burrowgate/api/admin/origins/:id/mtls/trusted-ca", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const existing = await repository.originById(ctx.params.id);
		if (!existing) return jsonResponse({ error: "Origin not found" }, 404);
		const denied = requireLevel(await siteAccessLevel(user, existing.site_id), "view");
		if (denied) return denied;
		if (!existing.mtls_ca_pem) return jsonResponse({ error: "No trusted CA is configured for this origin" }, 404);
		const filename = `${existing.name.replace(/[^a-zA-Z0-9._-]+/gu, "-")}-trusted-ca.pem`;
		return new Response(existing.mtls_ca_pem, {
			headers: { "content-type": "application/x-pem-file", "content-disposition": `attachment; filename="${filename}"` },
		});
	});

	app.delete("/_burrowgate/api/admin/origins/:id", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		try {
			const existing = await repository.originById(ctx.params.id);
			if (!existing) return jsonResponse({ error: "Origin not found" }, 404);
			const denied = requireLevel(await siteAccessLevel(user, existing.site_id), "manage");
			if (denied) return denied;
			const forwarded = await forwardToLeaderIfFollower(ctx.req);
			if (forwarded) return forwarded;
			await deleteOrigin(existing.site_id, ctx.params.id);
			staticAssetCache.purge({ siteId: existing.site_id });
			await loadBalancer.refreshSite(existing.site_id);
			await originHealthManager.refreshSite(existing.site_id);
			await recordAdminAudit({
				actor: user,
				action: "origin.delete",
				resourceType: "origin",
				resourceId: existing.id,
				summary: `Deleted origin ${existing.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ deleted: true });
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unable to delete origin";
			return jsonResponse({ error: message }, message === "Origin not found" ? 404 : 400);
		}
	});

	app.post("/_burrowgate/api/admin/origins/:id/check", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		try {
			const origin = await repository.originById(ctx.params.id);
			if (!origin) return jsonResponse({ error: "Origin not found" }, 404);
			const denied = requireLevel(await siteAccessLevel(user, origin.site_id), "manage");
			if (denied) return denied;
			return jsonResponse({ status: await originHealthManager.checkNow(origin.site_id, origin.id) });
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to check origin" }, 409);
		}
	});

	app.post("/_burrowgate/api/admin/sites/:id/health/check", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const healthCheckAccess = await requireSiteAccess(ctx.params.id, user, "manage");
		if ("error" in healthCheckAccess) return healthCheckAccess.error;
		try {
			return jsonResponse({ status: await originHealthManager.checkNow(ctx.params.id) });
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unable to run origin health check";
			return jsonResponse({ error: message }, message === "Site not found" ? 404 : 409);
		}
	});

	app.get("/_burrowgate/api/admin/route-policies", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ items: [] });
		return jsonResponse({
			items: (await repository.routePolicies(selection.site.id)).map(routePolicyView),
			site: siteView(selection.site),
		});
	});

	app.post("/_burrowgate/api/admin/route-policies", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Create a site before adding route policies" }, 400);
		const routePolicyDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (routePolicyDenied) return routePolicyDenied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const policy = await createRoutePolicy(selection.site.id, await parseRoutePolicyInput(ctx.req));
			await recordAdminAudit({
				actor: user,
				action: "route_policy.create",
				resourceType: "route_policy",
				resourceId: policy.id,
				summary: `Created route policy ${policy.name} on ${selection.site.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ policy: routePolicyView(policy) }, 201);
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to create route policy" }, 400);
		}
	});

	app.addRoute("PUT", "/_burrowgate/api/admin/route-policies/:id", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Selected site was not found" }, 404);
		const routePolicyDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (routePolicyDenied) return routePolicyDenied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const policy = await updateRoutePolicy(selection.site.id, ctx.params.id, await parseRoutePolicyInput(ctx.req));
			invalidateRouteRateLimiter(policy.id);
			await recordAdminAudit({
				actor: user,
				action: "route_policy.update",
				resourceType: "route_policy",
				resourceId: policy.id,
				summary: `Updated route policy ${policy.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ policy: routePolicyView(policy) });
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unable to update route policy";
			return jsonResponse({ error: message }, message === "Route policy not found" ? 404 : 400);
		}
	});

	app.addRoute("DELETE", "/_burrowgate/api/admin/route-policies/:id", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Selected site was not found" }, 404);
		const routePolicyDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (routePolicyDenied) return routePolicyDenied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			await deleteRoutePolicy(selection.site.id, ctx.params.id);
			invalidateRouteRateLimiter(ctx.params.id);
			await recordAdminAudit({
				actor: user,
				action: "route_policy.delete",
				resourceType: "route_policy",
				resourceId: ctx.params.id,
				summary: `Deleted a route policy on ${selection.site.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ ok: true });
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unable to delete route policy";
			return jsonResponse({ error: message }, message === "Route policy not found" ? 404 : 400);
		}
	});

	app.get("/_burrowgate/api/admin/route-policies/:id/network-rules", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Selected site was not found" }, 404);
		const routePolicy = await repository.routePolicyById(ctx.params.id, selection.site.id);
		if (!routePolicy) return jsonResponse({ error: "Route policy not found" }, 404);
		return jsonResponse({
			ipRules: await repository.routeIpRules(routePolicy.id),
			countryRules: await repository.routeCountryRules(routePolicy.id),
			asnRules: await repository.routeAsnRules(routePolicy.id),
			geoip: geoIpStatus(),
		});
	});

	app.post("/_burrowgate/api/admin/route-policies/:id/rules", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Selected site was not found" }, 404);
		const routePolicy = await repository.routePolicyById(ctx.params.id, selection.site.id);
		if (!routePolicy) return jsonResponse({ error: "Route policy not found" }, 404);
		const routeRuleDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (routeRuleDenied) return routeRuleDenied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		const body = (await ctx.req.json()) as { networkCidr?: string; action?: IpRuleAction; reason?: string; expiresAt?: number | string | null };
		if (!body.networkCidr || !["allow", "pass", "block", "challenge"].includes(body.action ?? "")) {
			return jsonResponse({ error: "Invalid rule" }, 400);
		}
		const parsedExpiresAt = body.expiresAt === null || body.expiresAt === undefined || body.expiresAt === "" ? null : Number(body.expiresAt);
		if (parsedExpiresAt !== null && (!Number.isFinite(parsedExpiresAt) || parsedExpiresAt <= Date.now())) {
			return jsonResponse({ error: "Expiration must be in the future" }, 400);
		}
		try {
			const rule = await addRouteIpRule(routePolicy.id, body.networkCidr, body.action!, body.reason ?? "", parsedExpiresAt);
			await recordAdminAudit({
				actor: user,
				action: "route_ip_rule.create",
				resourceType: "route_ip_rule",
				resourceId: rule.id,
				summary: `Added IP rule (${rule.action}) for ${rule.network_cidr} on route policy ${routePolicy.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse(rule, 201);
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Invalid rule" }, 400);
		}
	});

	app.addRoute("DELETE", "/_burrowgate/api/admin/route-policies/:id/rules/:ruleId", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Selected site was not found" }, 404);
		const routePolicy = await repository.routePolicyById(ctx.params.id, selection.site.id);
		if (!routePolicy) return jsonResponse({ error: "Route policy not found" }, 404);
		const routeRuleDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (routeRuleDenied) return routeRuleDenied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		await repository.deleteRouteIpRuleForRoute(ctx.params.ruleId, routePolicy.id);
		invalidateRouteNetworkPolicy(routePolicy.id);
		await recordAdminAudit({
			actor: user,
			action: "route_ip_rule.delete",
			resourceType: "route_ip_rule",
			resourceId: ctx.params.ruleId,
			summary: `Deleted an IP rule on route policy ${routePolicy.name}`,
			ip: getClientIp(ctx) ?? "unknown",
		});
		return jsonResponse({ deleted: true });
	});

	app.post("/_burrowgate/api/admin/route-policies/:id/country-rules", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Selected site was not found" }, 404);
		const routePolicy = await repository.routePolicyById(ctx.params.id, selection.site.id);
		if (!routePolicy) return jsonResponse({ error: "Route policy not found" }, 404);
		const routeRuleDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (routeRuleDenied) return routeRuleDenied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		const body = (await ctx.req.json()) as { countryCode?: string; action?: IpRuleAction; reason?: string; expiresAt?: number | string | null };
		if (!body.countryCode || !["allow", "pass", "block", "challenge"].includes(body.action ?? "")) {
			return jsonResponse({ error: "Invalid country rule" }, 400);
		}
		const expiresAt = body.expiresAt === null || body.expiresAt === undefined || body.expiresAt === "" ? null : Number(body.expiresAt);
		if (expiresAt !== null && (!Number.isFinite(expiresAt) || expiresAt <= Date.now())) {
			return jsonResponse({ error: "Expiration must be in the future" }, 400);
		}
		try {
			const rule = await addRouteCountryRule(routePolicy.id, body.countryCode, body.action!, body.reason ?? "", expiresAt);
			await recordAdminAudit({
				actor: user,
				action: "route_country_rule.create",
				resourceType: "route_country_rule",
				resourceId: rule.id,
				summary: `Added country rule (${rule.action}) for ${rule.country_code} on route policy ${routePolicy.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse(rule, 201);
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Invalid country rule" }, 400);
		}
	});

	app.addRoute("DELETE", "/_burrowgate/api/admin/route-policies/:id/country-rules/:ruleId", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Selected site was not found" }, 404);
		const routePolicy = await repository.routePolicyById(ctx.params.id, selection.site.id);
		if (!routePolicy) return jsonResponse({ error: "Route policy not found" }, 404);
		const routeRuleDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (routeRuleDenied) return routeRuleDenied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		await repository.deleteRouteCountryRuleForRoute(ctx.params.ruleId, routePolicy.id);
		invalidateRouteNetworkPolicy(routePolicy.id);
		await recordAdminAudit({
			actor: user,
			action: "route_country_rule.delete",
			resourceType: "route_country_rule",
			resourceId: ctx.params.ruleId,
			summary: `Deleted a country rule on route policy ${routePolicy.name}`,
			ip: getClientIp(ctx) ?? "unknown",
		});
		return jsonResponse({ deleted: true });
	});

	app.post("/_burrowgate/api/admin/route-policies/:id/asn-rules", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Selected site was not found" }, 404);
		const routePolicy = await repository.routePolicyById(ctx.params.id, selection.site.id);
		if (!routePolicy) return jsonResponse({ error: "Route policy not found" }, 404);
		const routeRuleDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (routeRuleDenied) return routeRuleDenied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		const body = (await ctx.req.json()) as { asn?: number | string; action?: IpRuleAction; reason?: string; expiresAt?: number | string | null };
		if (!body.asn || !["allow", "pass", "block", "challenge"].includes(body.action ?? "")) {
			return jsonResponse({ error: "Invalid ASN rule" }, 400);
		}
		const expiresAt = body.expiresAt === null || body.expiresAt === undefined || body.expiresAt === "" ? null : Number(body.expiresAt);
		if (expiresAt !== null && (!Number.isFinite(expiresAt) || expiresAt <= Date.now())) {
			return jsonResponse({ error: "Expiration must be in the future" }, 400);
		}
		try {
			const rule = await addRouteAsnRule(routePolicy.id, body.asn, body.action!, body.reason ?? "", expiresAt);
			await recordAdminAudit({
				actor: user,
				action: "route_asn_rule.create",
				resourceType: "route_asn_rule",
				resourceId: rule.id,
				summary: `Added ASN rule (${rule.action}) for AS${rule.asn} on route policy ${routePolicy.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse(rule, 201);
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Invalid ASN rule" }, 400);
		}
	});

	app.addRoute("DELETE", "/_burrowgate/api/admin/route-policies/:id/asn-rules/:ruleId", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Selected site was not found" }, 404);
		const routePolicy = await repository.routePolicyById(ctx.params.id, selection.site.id);
		if (!routePolicy) return jsonResponse({ error: "Route policy not found" }, 404);
		const routeRuleDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (routeRuleDenied) return routeRuleDenied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		await repository.deleteRouteAsnRuleForRoute(ctx.params.ruleId, routePolicy.id);
		invalidateRouteNetworkPolicy(routePolicy.id);
		await recordAdminAudit({
			actor: user,
			action: "route_asn_rule.delete",
			resourceType: "route_asn_rule",
			resourceId: ctx.params.ruleId,
			summary: `Deleted an ASN rule on route policy ${routePolicy.name}`,
			ip: getClientIp(ctx) ?? "unknown",
		});
		return jsonResponse({ deleted: true });
	});

	app.get("/_burrowgate/api/admin/cache", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ metrics: staticAssetCache.metrics(await tabScopeSiteIds(user)), site: null });
		return jsonResponse({ metrics: staticAssetCache.metrics(selection.site.id), site: siteView(selection.site) });
	});

	app.post("/_burrowgate/api/admin/cache/purge", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		try {
			const raw = (await ctx.req.json()) as unknown;
			if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("Cache purge payload must be an object");
			const body = raw as Record<string, unknown>;
			if (body.allSites === true) {
				const forbidden = requireAdministrator(user);
				if (forbidden) return forbidden;
				const purged = staticAssetCache.purge();
				return jsonResponse({ purged, metrics: staticAssetCache.metrics() });
			}
			const selection = await selectedSite(new URL(ctx.req.url), user);
			if (selection.error) return selection.error;
			if (!selection.site) return jsonResponse({ error: "Selected site was not found" }, 404);
			const cachePurgeDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
			if (cachePurgeDenied) return cachePurgeDenied;
			const routePolicyId = String(body.routePolicyId ?? "").trim() || undefined;
			if (routePolicyId && !(await repository.routePolicyById(routePolicyId, selection.site.id))) {
				return jsonResponse({ error: "Route policy was not found for the selected site" }, 404);
			}
			const pathPrefix = String(body.pathPrefix ?? "").trim() || undefined;
			if (
				pathPrefix &&
				(!pathPrefix.startsWith("/") || pathPrefix.startsWith("//") || pathPrefix.length > 2_048 || pathPrefix.includes("?") || pathPrefix.includes("#"))
			) {
				throw new Error("Cache purge path must begin with one slash and be at most 2048 characters");
			}
			const purged = staticAssetCache.purge({ siteId: selection.site.id, routePolicyId, pathPrefix });
			return jsonResponse({ purged, metrics: staticAssetCache.metrics(selection.site.id) });
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to purge static cache" }, 400);
		}
	});

	async function accessListScope(user: AuthenticatedAdmin): Promise<AccessListScope | null> {
		if (isAdministrator(user)) return null;
		const permissions = await repository.adminSitePermissionsForUser(user.id);
		return { managedSiteIds: new Set(permissions.filter((permission) => permission.level === "manager").map((permission) => permission.site_id)) };
	}

	async function sharedAccessUserDenied(user: AuthenticatedAdmin, siteId: string, accessUserId: string): Promise<Response | null> {
		const scope = await accessListScope(user);
		if (!scope || !(await repository.accessUserForSite(siteId, accessUserId))) return null;
		return (await accessUserIsManagedBy(scope, accessUserId)) ? null : jsonResponse({ error: SHARED_ACCESS_USER_MESSAGE }, 403);
	}

	app.get("/_burrowgate/api/admin/access-list", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Create a site before configuring access authentication" }, 400);
		return jsonResponse(await accessListView(selection.site.id, await accessListScope(user)));
	});

	app.addRoute("PUT", "/_burrowgate/api/admin/access-list", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Create a site before configuring access authentication" }, 400);
		const accessSettingsDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (accessSettingsDenied) return accessSettingsDenied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const body = (await ctx.req.json()) as any;
			await updateAccessSettings(selection.site.id, body ?? {});
			await recordAdminAudit({
				actor: user,
				action: "access_list.settings.update",
				resourceType: "site",
				resourceId: selection.site.id,
				summary: `Updated access-list settings for ${selection.site.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse(await accessListView(selection.site.id, await accessListScope(user)));
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to update access-list settings" }, 400);
		}
	});

	app.post("/_burrowgate/api/admin/access-list/session-verification-token", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Create a site before generating a verification token" }, 400);
		const denied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (denied) return denied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		const result = await generateSessionVerificationToken(selection.site.id);
		await recordAdminAudit({
			actor: user,
			action: "access_list.session_verification_token.generate",
			resourceType: "site",
			resourceId: selection.site.id,
			summary: `Generated a session verification token for ${selection.site.name}`,
			ip: getClientIp(ctx) ?? "unknown",
		});
		return jsonResponse(result, 201);
	});

	app.addRoute("DELETE", "/_burrowgate/api/admin/access-list/session-verification-token", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Selected site was not found" }, 404);
		const denied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (denied) return denied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		await revokeSessionVerificationToken(selection.site.id);
		await recordAdminAudit({
			actor: user,
			action: "access_list.session_verification_token.revoke",
			resourceType: "site",
			resourceId: selection.site.id,
			summary: `Revoked the session verification token for ${selection.site.name}`,
			ip: getClientIp(ctx) ?? "unknown",
		});
		return jsonResponse({ ok: true });
	});

	app.get("/_burrowgate/api/admin/access-list/sso", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Create a site before configuring single sign-on" }, 400);
		const denied = requireLevel(await siteAccessLevel(user, selection.site.id), "view");
		if (denied) return denied;
		return jsonResponse(await siteSsoSettingsView(selection.site.id));
	});

	app.addRoute("PUT", "/_burrowgate/api/admin/access-list/sso", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Create a site before configuring single sign-on" }, 400);
		const denied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (denied) return denied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const settings = await updateSiteSsoSettings(selection.site.id, (await ctx.req.json()) as any);
			await recordAdminAudit({
				actor: user,
				action: "access_list.sso.update",
				resourceType: "site",
				resourceId: selection.site.id,
				summary: `Updated single sign-on settings for ${selection.site.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse(settings);
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to update single sign-on settings" }, 400);
		}
	});

	app.post("/_burrowgate/api/admin/access-list/users", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Create a site before adding users" }, 400);
		const accessUserDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (accessUserDenied) return accessUserDenied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		const actor = user;
		try {
			const user = await createAccessUser(selection.site.id, (await ctx.req.json()) as any);
			await recordAdminAudit({
				actor,
				action: "access_user.create",
				resourceType: "access_user",
				resourceId: user.id,
				summary: `Created access-list user ${user.username} on ${selection.site.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ user }, 201);
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to create access user" }, 400);
		}
	});

	app.addRoute("PUT", "/_burrowgate/api/admin/access-list/users/:id", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Selected site was not found" }, 404);
		const accessUserDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (accessUserDenied) return accessUserDenied;
		const sharedDenied = await sharedAccessUserDenied(user, selection.site.id, ctx.params.id);
		if (sharedDenied) return sharedDenied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		const actor = user;
		try {
			const user = await updateAccessUser(selection.site.id, ctx.params.id, (await ctx.req.json()) as any);
			await recordAdminAudit({
				actor,
				action: "access_user.update",
				resourceType: "access_user",
				resourceId: user.id,
				summary: `Updated access-list user ${user.username}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ user });
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unable to update access user";
			return jsonResponse({ error: message }, message === "Access user not found" ? 404 : 400);
		}
	});

	app.addRoute("DELETE", "/_burrowgate/api/admin/access-list/users/:id", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Selected site was not found" }, 404);
		const accessUserDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (accessUserDenied) return accessUserDenied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const target = await repository.accessUserById(ctx.params.id);
			await removeAccessUser(selection.site.id, ctx.params.id);
			await recordAdminAudit({
				actor: user,
				action: "access_user.remove",
				resourceType: "access_user",
				resourceId: ctx.params.id,
				summary: `Removed access-list user ${target?.username ?? ctx.params.id} from ${selection.site.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ ok: true });
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unable to remove access user";
			return jsonResponse({ error: message }, message === "Access user not found" ? 404 : 400);
		}
	});

	app.post("/_burrowgate/api/admin/access-list/users/:id/totp", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Selected site was not found" }, 404);
		const accessUserDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (accessUserDenied) return accessUserDenied;
		const sharedDenied = await sharedAccessUserDenied(user, selection.site.id, ctx.params.id);
		if (sharedDenied) return sharedDenied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const body = (await ctx.req.json()) as { required?: unknown };
			const updated = await setAccessUserTotpRequired(selection.site.id, ctx.params.id, body.required === true);
			await recordAdminAudit({
				actor: user,
				action: "access_user.totp_required.update",
				resourceType: "access_user",
				resourceId: updated.id,
				summary: `${body.required === true ? "Required" : "No longer required"} two-factor authentication for access-list user ${updated.username}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ user: updated });
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unable to update two-factor requirement";
			return jsonResponse({ error: message }, message === "Access user not found" ? 404 : 400);
		}
	});

	app.post("/_burrowgate/api/admin/access-list/users/:id/totp/reset", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Selected site was not found" }, 404);
		const accessUserDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (accessUserDenied) return accessUserDenied;
		const sharedDenied = await sharedAccessUserDenied(user, selection.site.id, ctx.params.id);
		if (sharedDenied) return sharedDenied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const updated = await resetAccessUserTwoFactor(selection.site.id, ctx.params.id);
			await recordAdminAudit({
				actor: user,
				action: "access_user.totp.reset",
				resourceType: "access_user",
				resourceId: updated.id,
				summary: `Reset two-factor authentication for access-list user ${updated.username}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ user: updated });
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unable to reset two-factor authentication";
			return jsonResponse({ error: message }, message === "Access user not found" ? 404 : 400);
		}
	});

	app.post("/_burrowgate/api/admin/access-list/users/:id/api-token", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Selected site was not found" }, 404);
		const accessUserDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (accessUserDenied) return accessUserDenied;
		const sharedDenied = await sharedAccessUserDenied(user, selection.site.id, ctx.params.id);
		if (sharedDenied) return sharedDenied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const { view, token } = await generateAccessUserApiToken(selection.site.id, ctx.params.id);
			await recordAdminAudit({
				actor: user,
				action: "access_user.api_token.generate",
				resourceType: "access_user",
				resourceId: view.id,
				summary: `Generated an API token for access-list user ${view.username}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ user: view, token }, 201);
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unable to generate API token";
			return jsonResponse({ error: message }, message === "Access user not found" ? 404 : 400);
		}
	});

	app.addRoute("DELETE", "/_burrowgate/api/admin/access-list/users/:id/api-token", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Selected site was not found" }, 404);
		const accessUserDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (accessUserDenied) return accessUserDenied;
		const sharedDenied = await sharedAccessUserDenied(user, selection.site.id, ctx.params.id);
		if (sharedDenied) return sharedDenied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const updated = await revokeAccessUserApiToken(selection.site.id, ctx.params.id);
			await recordAdminAudit({
				actor: user,
				action: "access_user.api_token.revoke",
				resourceType: "access_user",
				resourceId: updated.id,
				summary: `Revoked the API token for access-list user ${updated.username}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ user: updated });
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unable to revoke API token";
			return jsonResponse({ error: message }, message === "Access user not found" ? 404 : 400);
		}
	});

	app.post("/_burrowgate/api/admin/access-list/import", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "Selected site was not found" }, 404);
		const accessUserDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (accessUserDenied) return accessUserDenied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const body = (await ctx.req.json()) as { userIds?: unknown };
			const imported = await importAccessUsers(selection.site.id, body?.userIds, await accessListScope(user));
			return jsonResponse({ imported }, 201);
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to import access users" }, 400);
		}
	});

	app.get("/_burrowgate/api/admin/geo-metrics-tab", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const url = new URL(ctx.req.url);
		const scope = tabMetricsScopeParam(url);
		if (!scope) return jsonResponse({ error: "Invalid scope" }, 400);
		const range = requestedDateRange(url);
		if (scope === "bandwidth") await flushBandwidthMetrics();
		if (scope === "sites") {
			const items = await repository.tabGeoMetrics(await tabScopeSiteIds(user), range.since, range.until, scope);
			return jsonResponse({ rangeFrom: range.since, rangeTo: range.until, rangeDurationMs: range.durationMs, status: geoIpStatus(), items });
		}
		const selection = await selectedSite(url, user);
		if (selection.error) return selection.error;
		const items = await repository.tabGeoMetrics(await metricsScopeSiteId(selection, user), range.since, range.until, scope);
		return jsonResponse({
			rangeFrom: range.since,
			rangeTo: range.until,
			rangeDurationMs: range.durationMs,
			site: selection.site ? siteView(selection.site) : null,
			status: geoIpStatus(),
			items,
		});
	});

	app.get("/_burrowgate/api/admin/asn-metrics-tab", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const url = new URL(ctx.req.url);
		const scope = tabMetricsScopeParam(url);
		if (!scope || scope === "bandwidth") return jsonResponse({ error: "Invalid scope" }, 400);
		const range = requestedDateRange(url);
		if (scope === "sites") {
			const items = await repository.tabAsnMetrics(await tabScopeSiteIds(user), range.since, range.until, scope);
			return jsonResponse({ rangeFrom: range.since, rangeTo: range.until, rangeDurationMs: range.durationMs, status: geoIpStatus(), items });
		}
		const selection = await selectedSite(url, user);
		if (selection.error) return selection.error;
		const items = await repository.tabAsnMetrics(await metricsScopeSiteId(selection, user), range.since, range.until, scope);
		return jsonResponse({
			rangeFrom: range.since,
			rangeTo: range.until,
			rangeDurationMs: range.durationMs,
			site: selection.site ? siteView(selection.site) : null,
			status: geoIpStatus(),
			items,
		});
	});

	app.get("/_burrowgate/api/admin/referer-metrics-tab", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const url = new URL(ctx.req.url);
		const scope = tabMetricsScopeParam(url);
		if (!scope || scope === "access" || scope === "bandwidth" || scope === "sessions") return jsonResponse({ error: "Invalid scope" }, 400);
		const range = requestedDateRange(url);
		if (scope === "sites") {
			const referrers = await repository.tabRefererMetrics(await tabScopeSiteIds(user), range.since, range.until, scope);
			return jsonResponse({ rangeFrom: range.since, rangeTo: range.until, rangeDurationMs: range.durationMs, referrers });
		}
		const selection = await selectedSite(url, user);
		if (selection.error) return selection.error;
		const referrers = await repository.tabRefererMetrics(await metricsScopeSiteId(selection, user), range.since, range.until, scope);
		return jsonResponse({
			rangeFrom: range.since,
			rangeTo: range.until,
			rangeDurationMs: range.durationMs,
			site: selection.site ? siteView(selection.site) : null,
			referrers,
		});
	});

	app.get("/_burrowgate/api/admin/bot-metrics-tab", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const url = new URL(ctx.req.url);
		const range = requestedDateRange(url);
		const selection = await selectedSite(url, user);
		if (selection.error) return selection.error;
		const bots = await repository.tabBotMetrics(await metricsScopeSiteId(selection, user), range.since, range.until);
		return jsonResponse({
			rangeFrom: range.since,
			rangeTo: range.until,
			rangeDurationMs: range.durationMs,
			site: selection.site ? siteView(selection.site) : null,
			bots,
		});
	});

	app.get("/_burrowgate/api/admin/ip-metrics-tab", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const url = new URL(ctx.req.url);
		const scope = stringParam(url, "scope");
		if (scope !== "blocked" && scope !== "routes") return jsonResponse({ error: "Invalid scope" }, 400);
		const range = requestedDateRange(url);
		const selection = await selectedSite(url, user);
		if (selection.error) return selection.error;
		const ips = await repository.tabIpMetrics(await metricsScopeSiteId(selection, user), range.since, range.until, scope);
		return jsonResponse({
			rangeFrom: range.since,
			rangeTo: range.until,
			rangeDurationMs: range.durationMs,
			site: selection.site ? siteView(selection.site) : null,
			ips,
		});
	});

	app.get("/_burrowgate/api/admin/ip-bandwidth-metrics-tab", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const url = new URL(ctx.req.url);
		const range = requestedDateRange(url);
		const selection = await selectedSite(url, user);
		if (selection.error) return selection.error;
		const ips = await repository.tabBandwidthIpMetrics(await metricsScopeSiteId(selection, user), range.since, range.until);
		return jsonResponse({
			rangeFrom: range.since,
			rangeTo: range.until,
			rangeDurationMs: range.durationMs,
			site: selection.site ? siteView(selection.site) : null,
			ips,
		});
	});

	app.get("/_burrowgate/api/admin/path-metrics-tab", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const url = new URL(ctx.req.url);
		const scope = stringParam(url, "scope");
		if (scope !== "protection" && scope !== "requests") return jsonResponse({ error: "Invalid scope" }, 400);
		const range = requestedDateRange(url);
		const selection = await selectedSite(url, user);
		if (selection.error) return selection.error;
		const paths = await repository.tabPathMetrics(await metricsScopeSiteId(selection, user), range.since, range.until, scope);
		return jsonResponse({
			rangeFrom: range.since,
			rangeTo: range.until,
			rangeDurationMs: range.durationMs,
			site: selection.site ? siteView(selection.site) : null,
			paths,
		});
	});

	app.get("/_burrowgate/api/admin/access-username-metrics", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const url = new URL(ctx.req.url);
		const selection = await selectedSite(url, user);
		if (selection.error) return selection.error;
		const range = requestedDateRange(url);
		const usernames = await repository.accessUsernameMetrics(await metricsScopeSiteId(selection, user), range.since, range.until);
		return jsonResponse({
			rangeFrom: range.since,
			rangeTo: range.until,
			rangeDurationMs: range.durationMs,
			site: selection.site ? siteView(selection.site) : null,
			usernames,
		});
	});

	app.get("/_burrowgate/api/admin/session-username-metrics", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const url = new URL(ctx.req.url);
		const selection = await selectedSite(url, user);
		if (selection.error) return selection.error;
		const range = requestedDateRange(url);
		const usernames = await repository.sessionUsernameMetrics(await metricsScopeSiteId(selection, user), range.since, range.until);
		return jsonResponse({
			rangeFrom: range.since,
			rangeTo: range.until,
			rangeDurationMs: range.durationMs,
			site: selection.site ? siteView(selection.site) : null,
			usernames,
		});
	});

	app.get("/_burrowgate/api/admin/overview", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const url = new URL(ctx.req.url);
		const selection = await selectedSite(url, user);
		if (selection.error) return selection.error;
		const range = requestedDateRange(url);
		const scopeSiteId = await metricsScopeSiteId(selection, user);
		const retentionDays = selection.site?.event_retention_days ?? config.eventRetentionDays;
		const previousSince = range.since - range.durationMs;
		const previousKept = previousSince >= Date.now() - retentionDays * 86_400_000;
		const trendBucketMs = overviewTrendBucketSize(range.durationMs);
		const [overview, previous, trend] = await Promise.all([
			repository.overview(scopeSiteId, range.since, range.until),
			previousKept ? repository.overviewTotals(scopeSiteId, previousSince, range.since - 1) : null,
			repository.overviewTrend(scopeSiteId, range.since, range.until, trendBucketMs),
		]);
		return jsonResponse({
			...overview,
			previous: previous
				? {
						requests24h: previous.requests,
						uniqueIps24h: previous.uniqueIps,
						blocked24h: previous.blocked,
						errors24h: previous.errors,
						averageLatency24h: Math.round(previous.averageLatency),
						challenges24h: previous.challenges,
						cacheLookups: previous.cacheHits + previous.cacheMisses,
						cacheHitRatio: previous.cacheHits + previous.cacheMisses > 0 ? previous.cacheHits / (previous.cacheHits + previous.cacheMisses) : 0,
						rangeFrom: previousSince,
						rangeTo: range.since - 1,
					}
				: null,
			trend: { bucketMs: trendBucketMs, points: trend },
			retentionDays,
			defaultPageSize: config.adminPageSize,
			site: selection.site ? siteView(selection.site) : null,
			originHealth: selection.site ? originHealthManager.summary(selection.site.id) : null,
		});
	});

	app.get("/_burrowgate/api/admin/update-status", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		return jsonResponse(updateCheckManager.get());
	});

	app.get("/_burrowgate/api/admin/metrics", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const url = new URL(ctx.req.url);
		const section =
			enumParam(
				url,
				"section",
				[
					"traffic",
					"bandwidth",
					"cache",
					"protection",
					"bots",
					"sessions",
					"rules",
					"routes",
					"access",
					"sites",
					"connectivity",
					"health",
					"hourly",
					"system-cpu",
					"system-memory",
					"system-disk",
					"system-network-download",
					"system-network-upload",
				] as const,
				"traffic",
			) ?? "traffic";
		if (section === "sites") {
			const forbidden = requireAdministrator(user);
			if (forbidden) return forbidden;
		}
		const globalSections = new Set(["sites", "connectivity", "system-cpu", "system-memory", "system-disk", "system-network-download", "system-network-upload"]);
		const selection = globalSections.has(section) ? { site: null, error: null } : await selectedSite(url, user);
		if (selection.error) return selection.error;
		const scopeSiteId = await metricsScopeSiteId(selection, user);
		const range = requestedDateRange(url);
		const bucketMs = metricBucketSize(range.durationMs);
		const since = range.since;
		const until = range.until;
		const firstBucket = Math.floor(since / bucketMs) * bucketMs;
		const finalBucket = Math.floor(until / bucketMs) * bucketMs;
		const bucketCount = Math.floor((finalBucket - firstBucket) / bucketMs) + 1;
		const base = {
			section,
			rangeFrom: range.since,
			rangeTo: range.until,
			rangeDurationMs: range.durationMs,
			bucketMs,
			bucketCount,
		};

		if (section === "connectivity") {
			const metrics = await repository.connectivityPingMetrics(config.connectivityMonitor.targets, since, until, bucketMs);
			return jsonResponse({
				...base,
				primary: {
					title: "Internet connectivity latency",
					subtitle: "Average ping round-trip time per interval",
					type: "line",
					timeSeries: true,
					valueFormat: "duration",
					emptyMessage: "No connectivity ping data in this range.",
					datasets: metrics.targets.map((target) => ({ key: target, label: target })),
					data: metrics.series.map((point) => ({ bucket: point.bucket, ...point.avg })),
				},
				secondary: {
					title: "Timed-out pings",
					subtitle: "Share of ping packets that never received a reply",
					type: "line",
					timeSeries: true,
					valueFormat: "percentage",
					emptyMessage: "No connectivity ping data in this range.",
					datasets: metrics.targets.map((target) => ({ key: target, label: target })),
					data: metrics.series.map((point) => ({ bucket: point.bucket, ...point.timeoutPct })),
				},
				breakdown: metrics.summary.map((entry) => ({ label: entry.target, count: Math.round(entry.avgLatencyMs ?? 0) })),
			});
		}

		if (section === "bots") {
			const metrics = await repository.botMetrics(scopeSiteId, since, until, bucketMs);
			return jsonResponse({
				...base,
				primary: {
					title: "Bot requests over time",
					subtitle: "Request counts for each identified crawler or AI bot",
					type: "line",
					timeSeries: true,
					valueFormat: "number",
					emptyMessage: "No bot requests in this range.",
					datasets: metrics.bots.map((bot) => ({ key: bot.key, label: bot.name })),
					data: metrics.series,
				},
				secondary: {
					title: "Requests by bot",
					subtitle: "Total identified requests in the selected range",
					type: "bar",
					timeSeries: false,
					valueFormat: "number",
					emptyMessage: "No bot requests in this range.",
					datasets: [{ key: "count", label: "Requests" }],
					data: metrics.bots.map((bot) => ({ label: bot.name, count: bot.count })),
				},
				breakdown: metrics.bots.map((bot) => ({ label: `${bot.name}${bot.verified ? " (IP verified)" : ""}`, count: bot.count })),
				bots: metrics.bots,
			});
		}

		if (section === "system-cpu") {
			const metrics = await repository.systemMetrics(since, until, bucketMs);
			const round1 = (value: number | null) => Math.round((value ?? 0) * 10) / 10;
			return jsonResponse({
				...base,
				secondary: {
					title: "CPU usage",
					subtitle: "Min / average / max utilization per interval",
					type: "line",
					timeSeries: true,
					valueFormat: "percentage",
					emptyMessage: "No CPU usage data in this range.",
					datasets: [
						{ key: "min", label: "Min" },
						{ key: "avg", label: "Average" },
						{ key: "max", label: "Max" },
					],
					data: metrics.series.map((point) => ({ bucket: point.bucket, min: point.cpuMinPct, avg: point.cpuAvgPct, max: point.cpuMaxPct })),
				},
				breakdown: [
					{ label: "Min (%)", count: round1(metrics.summary.cpuMinPct) },
					{ label: "Average (%)", count: round1(metrics.summary.cpuAvgPct) },
					{ label: "Max (%)", count: round1(metrics.summary.cpuMaxPct) },
				],
			});
		}

		if (section === "system-memory") {
			const metrics = await repository.systemMetrics(since, until, bucketMs);
			const toGiB = (bytes: number | null) => Math.round(((bytes ?? 0) / (1_024 * 1_024 * 1_024)) * 100) / 100;
			return jsonResponse({
				...base,
				secondary: {
					title: "Memory usage",
					subtitle: "Min / average / max memory used per interval",
					type: "line",
					timeSeries: true,
					valueFormat: "bytes",
					emptyMessage: "No memory usage data in this range.",
					datasets: [
						{ key: "min", label: "Min" },
						{ key: "avg", label: "Average" },
						{ key: "max", label: "Max" },
					],
					data: metrics.series.map((point) => ({ bucket: point.bucket, min: point.memoryMinBytes, avg: point.memoryAvgBytes, max: point.memoryMaxBytes })),
				},
				breakdown: [
					{ label: "Min used (GiB)", count: toGiB(metrics.summary.memoryMinBytes) },
					{ label: "Average used (GiB)", count: toGiB(metrics.summary.memoryAvgBytes) },
					{ label: "Max used (GiB)", count: toGiB(metrics.summary.memoryMaxBytes) },
					{ label: "Total (GiB)", count: toGiB(metrics.summary.memoryTotalBytes) },
				],
			});
		}

		if (section === "system-disk") {
			const metrics = await repository.systemMetrics(since, until, bucketMs);
			const toGiB = (bytes: number | null) => Math.round(((bytes ?? 0) / (1_024 * 1_024 * 1_024)) * 100) / 100;
			return jsonResponse({
				...base,
				secondary: {
					title: "Storage usage",
					subtitle: "Min / average / max disk used per interval",
					type: "line",
					timeSeries: true,
					valueFormat: "bytes",
					emptyMessage: "No storage usage data in this range.",
					datasets: [
						{ key: "min", label: "Min" },
						{ key: "avg", label: "Average" },
						{ key: "max", label: "Max" },
					],
					data: metrics.series.map((point) => ({ bucket: point.bucket, min: point.diskMinBytes, avg: point.diskAvgBytes, max: point.diskMaxBytes })),
				},
				breakdown: [
					{ label: "Min used (GiB)", count: toGiB(metrics.summary.diskMinBytes) },
					{ label: "Average used (GiB)", count: toGiB(metrics.summary.diskAvgBytes) },
					{ label: "Max used (GiB)", count: toGiB(metrics.summary.diskMaxBytes) },
					{ label: "Total (GiB)", count: toGiB(metrics.summary.diskTotalBytes) },
				],
			});
		}

		if (section === "system-network-download") {
			const metrics = await repository.systemMetrics(since, until, bucketMs);
			const toMbps = (bps: number | null) => Math.round((((bps ?? 0) * 8) / 1_000_000) * 100) / 100;
			return jsonResponse({
				...base,
				secondary: {
					title: "Network download",
					subtitle: "Min / average / max download rate per interval",
					type: "line",
					timeSeries: true,
					valueFormat: "bitrate",
					emptyMessage: "No network throughput data in this range.",
					datasets: [
						{ key: "min", label: "Min" },
						{ key: "avg", label: "Average" },
						{ key: "max", label: "Max" },
					],
					data: metrics.series.map((point) => ({
						bucket: point.bucket,
						min: point.networkRxMinBps === null ? null : point.networkRxMinBps * 8,
						avg: point.networkRxAvgBps === null ? null : point.networkRxAvgBps * 8,
						max: point.networkRxMaxBps === null ? null : point.networkRxMaxBps * 8,
					})),
				},
				breakdown: [
					{ label: "Min (Mbps)", count: toMbps(metrics.summary.networkRxMinBps) },
					{ label: "Average (Mbps)", count: toMbps(metrics.summary.networkRxAvgBps) },
					{ label: "Max (Mbps)", count: toMbps(metrics.summary.networkRxMaxBps) },
				],
			});
		}

		if (section === "system-network-upload") {
			const metrics = await repository.systemMetrics(since, until, bucketMs);
			const toMbps = (bps: number | null) => Math.round((((bps ?? 0) * 8) / 1_000_000) * 100) / 100;
			return jsonResponse({
				...base,
				secondary: {
					title: "Network upload",
					subtitle: "Min / average / max upload rate per interval",
					type: "line",
					timeSeries: true,
					valueFormat: "bitrate",
					emptyMessage: "No network throughput data in this range.",
					datasets: [
						{ key: "min", label: "Min" },
						{ key: "avg", label: "Average" },
						{ key: "max", label: "Max" },
					],
					data: metrics.series.map((point) => ({
						bucket: point.bucket,
						min: point.networkTxMinBps === null ? null : point.networkTxMinBps * 8,
						avg: point.networkTxAvgBps === null ? null : point.networkTxAvgBps * 8,
						max: point.networkTxMaxBps === null ? null : point.networkTxMaxBps * 8,
					})),
				},
				breakdown: [
					{ label: "Min (Mbps)", count: toMbps(metrics.summary.networkTxMinBps) },
					{ label: "Average (Mbps)", count: toMbps(metrics.summary.networkTxAvgBps) },
					{ label: "Max (Mbps)", count: toMbps(metrics.summary.networkTxMaxBps) },
				],
			});
		}

		if (section === "hourly") {
			const series = await repository.hourlyRequestMetrics(scopeSiteId, since, until);
			const heatmap = (title: string, subtitle: string, key: "requests" | "blocked", label: string) => ({
				title,
				subtitle,
				type: "heatmap",
				timeSeries: true,
				valueFormat: "number",
				emptyMessage: "No traffic in this range.",
				datasets: [{ key, label }],
				data: series,
			});
			return jsonResponse({
				...base,
				bucketMs: HOURLY_BUCKET_MS,
				bucketCount: series.length,
				primary: heatmap("Requests by hour and weekday", "Average requests in each hour of the week, in your time zone", "requests", "Requests"),
				secondary: heatmap("Blocked by hour and weekday", "Average blocked requests in each hour of the week, in your time zone", "blocked", "Blocked"),
				breakdown: [],
			});
		}

		if (section === "health") {
			const [metrics, availability, origins, sites] = await Promise.all([
				repository.originLatencyMetrics(scopeSiteId, since, until, bucketMs),
				repository.originAvailabilityMetrics(scopeSiteId, since, until, bucketMs),
				repository.allOrigins(),
				selection.site ? [selection.site] : repository.allSites(),
			]);
			const originNames = new Map(origins.map((origin) => [origin.id, origin.name]));
			const siteNames = new Map(sites.map((site) => [site.id, site.name]));
			const checkedOrigins = [...availability.origins].sort(
				(left, right) => right.timeouts / right.checks - left.timeouts / left.checks || left.id.localeCompare(right.id),
			);
			const shownOrigins = checkedOrigins.slice(0, AVAILABILITY_ORIGIN_LIMIT);
			const originLabel = (origin: { id: string; siteId: string }) => {
				const name = originNames.get(origin.id) ?? "Removed origin";
				return selection.site ? name : `${siteNames.get(origin.siteId) ?? "Removed site"} / ${name}`;
			};
			return jsonResponse({
				...base,
				primary: {
					title: "Origin health-check latency",
					subtitle: "Min / average / max response time per interval",
					type: "line",
					timeSeries: true,
					valueFormat: "duration",
					emptyMessage: "No health-check latency in this range.",
					datasets: [
						{ key: "minLatencyMs", label: "Min" },
						{ key: "avgLatencyMs", label: "Average" },
						{ key: "maxLatencyMs", label: "Max" },
					],
					data: metrics.series,
				},
				secondary: {
					title: "Timed-out health checks",
					subtitle: "Share of checks that never received a response",
					type: "line",
					timeSeries: true,
					valueFormat: "percentage",
					emptyMessage: "No health checks in this range.",
					datasets: [{ key: "timeoutPct", label: "Timeout %" }],
					data: metrics.series,
				},
				availability: {
					title: "Origin availability",
					subtitle:
						checkedOrigins.length > shownOrigins.length
							? `Share of health checks answered, for the ${shownOrigins.length} origins with the most failed checks out of ${checkedOrigins.length}`
							: "Share of health checks answered by each origin per interval",
					type: "strip",
					timeSeries: true,
					valueFormat: "percentage",
					emptyMessage: "No health checks in this range.",
					datasets: shownOrigins.map((origin) => ({ key: origin.id, label: originLabel(origin) })),
					data: availability.series.map((point) => ({
						bucket: point.bucket,
						...Object.fromEntries(shownOrigins.map((origin) => [origin.id, point.values[origin.id] ?? null])),
					})),
				},
				breakdown: [],
			});
		}

		if (section === "cache") {
			const metrics = await repository.cacheMetrics(scopeSiteId, since, until, bucketMs);
			return jsonResponse({
				...base,
				primary: {
					title: "Cache outcomes",
					subtitle: "Hits, misses, and bypassed requests per interval",
					type: "line",
					timeSeries: true,
					valueFormat: "number",
					emptyMessage: "No cache activity in this range.",
					datasets: [
						{ key: "hits", label: "Hits" },
						{ key: "misses", label: "Misses" },
						{ key: "bypasses", label: "Bypasses" },
					],
					data: metrics.series,
				},
				secondary: {
					title: "Cache hit ratio",
					subtitle: "Hits as a percentage of cacheable lookups",
					type: "line",
					timeSeries: true,
					valueFormat: "percentage",
					emptyMessage: "No cacheable lookups in this range.",
					datasets: [{ key: "hitRatio", label: "Hit ratio" }],
					data: metrics.series,
				},
				breakdown: [
					{ label: "Hits", count: metrics.totals.hits },
					{ label: "Misses", count: metrics.totals.misses },
					{ label: "Bypasses", count: metrics.totals.bypasses },
				],
				cache: metrics,
			});
		}

		if (section === "protection") {
			const metrics = await repository.protectionMetrics(scopeSiteId, since, until, bucketMs);
			return jsonResponse({
				...base,
				primary: {
					title: "Request protection outcomes",
					subtitle: "Clean, monitored, and blocked inspected requests",
					type: "line",
					timeSeries: true,
					valueFormat: "number",
					emptyMessage: "No requests were inspected in this range.",
					datasets: [
						{ key: "clean", label: "Clean" },
						{ key: "monitored", label: "Would block" },
						{ key: "blocked", label: "Blocked" },
					],
					data: metrics.series,
				},
				secondary: {
					title: "Top matched rules",
					subtitle: "Most frequent managed-rule matches in this range",
					type: "bar",
					timeSeries: false,
					valueFormat: "number",
					emptyMessage: "No managed rules matched in this range.",
					datasets: [
						{ key: "monitored", label: "Would block" },
						{ key: "blocked", label: "Blocked" },
					],
					data: metrics.topRules.slice(0, 8).map((rule) => ({ label: rule.ruleId, monitored: rule.monitored, blocked: rule.blocked })),
				},
				breakdown: [
					{ label: "Inspected", count: metrics.totals.inspected },
					{ label: "Would block", count: metrics.totals.monitored },
					{ label: "Blocked", count: metrics.totals.blocked },
				],
				protection: metrics,
				rulesets: managedRuleSetCatalog(),
			});
		}

		if (section === "bandwidth") {
			await flushBandwidthMetrics();
			const metrics = await repository.bandwidthMetrics(scopeSiteId, since, until, bucketMs);
			return jsonResponse({
				...base,
				primary: {
					title: "Client-side bandwidth",
					subtitle: "Payload bytes crossing between users and BurrowGate",
					type: "line",
					timeSeries: true,
					valueFormat: "bytes",
					emptyMessage: "No client bandwidth in this range.",
					datasets: [
						{ key: "clientDownload", label: "Sent to clients" },
						{ key: "clientUpload", label: "Received from clients" },
					],
					data: metrics.series,
				},
				secondary: {
					title: "Upstream bandwidth",
					subtitle: "Payload bytes crossing between BurrowGate and origin servers",
					type: "line",
					timeSeries: true,
					valueFormat: "bytes",
					emptyMessage: "No upstream bandwidth in this range.",
					datasets: [
						{ key: "upstreamDownload", label: "Received from origins" },
						{ key: "upstreamUpload", label: "Sent to origins" },
					],
					data: metrics.series,
				},
				breakdown: [],
				protocols: metrics.protocols,
			});
		}

		if (section === "sessions") {
			const metrics = await repository.sessionMetrics(scopeSiteId, since, until, bucketMs);
			return jsonResponse({
				...base,
				primary: {
					title: "Session lifecycle",
					subtitle: "New, expired, and revoked visitor sessions per interval",
					type: "line",
					timeSeries: true,
					valueFormat: "number",
					emptyMessage: "No session changes in this range.",
					datasets: [
						{ key: "created", label: "Created" },
						{ key: "expired", label: "Expired" },
						{ key: "revoked", label: "Revoked" },
					],
					data: metrics.series,
				},
				secondary: {
					title: "Active sessions",
					subtitle: "Sessions that remained valid at the end of each interval",
					type: "line",
					timeSeries: true,
					valueFormat: "number",
					emptyMessage: "No active sessions in this range.",
					datasets: [{ key: "active", label: "Active sessions" }],
					data: metrics.series,
				},
				breakdown: metrics.states,
			});
		}

		if (section === "rules") {
			const metrics = await repository.ruleMetrics(typeof scopeSiteId === "string" ? scopeSiteId : "", since, until, bucketMs);
			return jsonResponse({
				...base,
				primary: {
					title: "Network rules created",
					subtitle: "IP and country rules added per interval",
					type: "line",
					timeSeries: true,
					valueFormat: "number",
					emptyMessage: "No network rules were created in this range.",
					datasets: [
						{ key: "pass", label: "Allow and follow route" },
						{ key: "allow", label: "Allow and bypass" },
						{ key: "block", label: "Block" },
						{ key: "challenge", label: "Challenge" },
					],
					data: metrics.series,
				},
				secondary: {
					title: "Current rule state",
					subtitle: "Active and expired rules grouped by action",
					type: "bar",
					timeSeries: false,
					valueFormat: "number",
					emptyMessage: "No network rules are configured.",
					datasets: [
						{ key: "active", label: "Active" },
						{ key: "expired", label: "Expired" },
					],
					data: metrics.states,
				},
				breakdown: [],
			});
		}

		if (section === "routes") {
			const metrics = await repository.routeMetrics(typeof scopeSiteId === "string" ? scopeSiteId : "", since, until, bucketMs);
			return jsonResponse({
				...base,
				primary: {
					title: "Route outcomes",
					subtitle: "How route policies handled HTTP and WebSocket requests",
					type: "line",
					timeSeries: true,
					valueFormat: "number",
					emptyMessage: "No route activity in this range.",
					datasets: [
						{ key: "verified", label: "Verified" },
						{ key: "bypassed", label: "Bypassed" },
						{ key: "challenged", label: "Challenged" },
						{ key: "rateLimited", label: "Rate limited" },
						{ key: "blocked", label: "Blocked" },
					],
					data: metrics.series,
				},
				secondary: {
					title: "Route policy configuration",
					subtitle: "Current policies by access mode and rate-limit usage",
					type: "bar",
					timeSeries: false,
					valueFormat: "number",
					emptyMessage: "No route policies are configured.",
					datasets: [{ key: "count", label: "Policies" }],
					data: metrics.policies,
				},
				breakdown: [
					{ label: "Enabled policies", count: metrics.enabledPolicies },
					{ label: "Disabled policies", count: metrics.disabledPolicies },
				],
			});
		}

		if (section === "access") {
			const metrics = await repository.accessListMetrics(typeof scopeSiteId === "string" ? scopeSiteId : "", since, until, bucketMs);
			return jsonResponse({
				...base,
				primary: {
					title: "Access authentication",
					subtitle: "Authenticated requests and login outcomes",
					type: "line",
					timeSeries: true,
					valueFormat: "number",
					emptyMessage: "No access authentication activity in this range.",
					datasets: [
						{ key: "authenticated", label: "Authenticated" },
						{ key: "loginRequired", label: "Login required" },
						{ key: "failed", label: "Failed" },
						{ key: "rateLimited", label: "Rate limited" },
					],
					data: metrics.series,
				},
				secondary: {
					title: "Assigned users",
					subtitle: "Current users by state",
					type: "bar",
					timeSeries: false,
					valueFormat: "number",
					emptyMessage: "No users are assigned to this site.",
					datasets: [{ key: "count", label: "Users" }],
					data: [
						{ label: "Active", count: metrics.activeUsers },
						{ label: "Disabled", count: metrics.disabledUsers },
					],
				},
				breakdown: [
					{ label: "Active users", count: metrics.activeUsers },
					{ label: "Disabled users", count: metrics.disabledUsers },
				],
			});
		}

		if (section === "sites") {
			const metrics = await repository.siteMetrics(since, until, bucketMs);
			return jsonResponse({
				...base,
				primary: {
					title: "Traffic by site",
					subtitle: "Request volume across configured sites",
					type: "line",
					timeSeries: true,
					valueFormat: "number",
					emptyMessage: "No site traffic in this range.",
					datasets: metrics.sites.map((site) => ({ key: site.key, label: site.label })),
					data: metrics.series.map((point) => ({ bucket: point.bucket, ...point.values })),
				},
				secondary: {
					title: "Origin latency by site",
					subtitle: "Average origin response time over the selected range",
					type: "bar",
					timeSeries: false,
					valueFormat: "duration",
					emptyMessage: "No site latency data in this range.",
					datasets: [{ key: "averageLatency", label: "Average latency" }],
					data: metrics.sites,
				},
				breakdown: [
					{ label: "Enabled sites", count: metrics.enabledSites },
					{ label: "Disabled sites", count: metrics.disabledSites },
				],
			});
		}

		const metrics = await repository.trafficMetrics(scopeSiteId, since, until, bucketMs);
		return jsonResponse({
			...base,
			primary: {
				title: "Traffic volume",
				subtitle: "Requests, blocked requests, and origin errors",
				type: "line",
				timeSeries: true,
				valueFormat: "number",
				emptyMessage: "No traffic in this range.",
				datasets: [
					{ key: "requests", label: "Requests" },
					{ key: "blocked", label: "Blocked" },
					{ key: "errors", label: "5xx errors" },
				],
				data: metrics.series,
			},
			secondary: {
				title: "Origin latency",
				subtitle: "Average proxy response time per interval",
				type: "line",
				timeSeries: true,
				valueFormat: "duration",
				emptyMessage: "No latency data in this range.",
				datasets: [{ key: "averageLatency", label: "Average latency" }],
				data: metrics.series,
			},
			breakdown: metrics.decisions.map((item) => ({ label: item.decision, count: item.count })),
			statuses: {
				title: "Responses by status class",
				subtitle: "Responses grouped by the first digit of their status code",
				type: "bar",
				timeSeries: true,
				valueFormat: "number",
				emptyMessage: "No traffic in this range.",
				datasets: [
					{ key: "status2xx", label: "2xx success" },
					{ key: "status3xx", label: "3xx redirect" },
					{ key: "status4xx", label: "4xx client error" },
					{ key: "status5xx", label: "5xx server error" },
					...(metrics.statuses.some((point) => point.statusOther > 0) ? [{ key: "statusOther", label: "Other" }] : []),
				],
				data: metrics.statuses,
			},
			latencyBands: {
				title: "Latency distribution",
				subtitle: "Requests per interval, grouped by how long they took to answer",
				type: "bar",
				timeSeries: true,
				valueFormat: "number",
				emptyMessage: "No latency data in this range.",
				datasets: [
					{ key: "under50", label: "Under 50 ms" },
					{ key: "from50", label: "50 to 100 ms" },
					{ key: "from100", label: "100 to 250 ms" },
					{ key: "from250", label: "250 to 500 ms" },
					{ key: "from500", label: "500 ms to 1 s" },
					{ key: "from1000", label: "1 to 2.5 s" },
					{ key: "from2500", label: "Over 2.5 s" },
				],
				data: metrics.latencyBands,
			},
			methods: {
				title: "Requests by method",
				subtitle: "HTTP methods used in the selected range",
				type: "bar",
				timeSeries: false,
				valueFormat: "number",
				emptyMessage: "No traffic in this range.",
				datasets: [{ key: "count", label: "Requests" }],
				data: metrics.methods.map((item) => ({ label: item.method, count: item.count })),
			},
		});
	});

	app.get("/_burrowgate/api/admin/events", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const url = new URL(ctx.req.url);
		const selection = await selectedSite(url, user);
		if (selection.error) return selection.error;
		const scopeSiteId = await metricsScopeSiteId(selection, user);
		const range = requestedDateRange(url);
		const search = searchParam(url, trafficSearchSchema);
		if (search instanceof Response) return search;
		const decision = stringParam(url, "decision");
		const cacheStatus = enumParam(url, "cache", ["hit", "miss", "bypass"] as const);
		const protectionStatus = enumParam(url, "protection", ["clean", "monitored", "blocked"] as const);
		const originId = stringParam(url, "origin");
		const method = stringParam(url, "method");
		const statusGroup = enumParam(url, "status", ["1xx", "2xx", "3xx", "4xx", "5xx"] as const);
		const countryCode = stringParam(url, "country")?.toUpperCase();
		const asn = Number(stringParam(url, "asn"));
		const [page, origins] = await Promise.all([
			repository.pagedEvents({
				...(scopeSiteId ? { siteId: scopeSiteId } : {}),
				...(originId ? { originId } : {}),
				page: integerParam(url, "page", 1, 1, 1_000_000),
				pageSize: integerParam(url, "pageSize", config.adminPageSize, 10, 200),
				filter: search.node,
				...(decision ? { decision } : {}),
				...(cacheStatus ? { cacheStatus } : {}),
				...(protectionStatus ? { protectionStatus } : {}),
				...(method ? { method } : {}),
				...(statusGroup ? { statusGroup } : {}),
				...(countryCode && /^[A-Z]{2}$/u.test(countryCode) ? { countryCode } : {}),
				...(Number.isInteger(asn) && asn > 0 ? { asn } : {}),
				since: range.since,
				until: range.until,
				sortBy: enumParam(
					url,
					"sortBy",
					["created_at", "ip", "country_code", "asn", "method", "path", "status", "decision", "cache_status", "protection_status", "latency_ms"] as const,
					"created_at",
				)!,
				sortDirection: sortDirection(url),
			}),
			selection.site ? repository.originsForSite(selection.site.id) : Promise.resolve([]),
		]);
		const originNames = new Map(origins.map((origin) => [origin.id, origin.name]));
		return jsonResponse({
			...page,
			searchWarnings: search.warnings,
			items: page.items.map((event) => ({
				...event,
				protection_matches: protectionMatches(event.protection_matches_json),
				network_privacy: stringArray(event.network_privacy_json),
				crowdsec: crowdSecDetail(event.crowdsec_json),
				origin_name: event.origin_id ? (originNames.get(event.origin_id) ?? null) : null,
			})),
			origins: origins.map((origin) => ({ id: origin.id, name: origin.name })),
		});
	});

	app.get("/_burrowgate/api/admin/events/:id", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const event = await repository.eventById(ctx.params.id);
		if (!event) return jsonResponse({ error: "Event not found" }, 404);
		if ((await siteAccessLevel(user, event.site_id)) === "none") return jsonResponse({ error: "Forbidden" }, 403);
		const origin = event.origin_id ? await repository.originById(event.origin_id, event.site_id) : null;
		return jsonResponse({
			...event,
			protection_matches: protectionMatches(event.protection_matches_json),
			network_privacy: stringArray(event.network_privacy_json),
			crowdsec: crowdSecDetail(event.crowdsec_json),
			origin_name: origin?.name ?? null,
		});
	});

	app.post("/_burrowgate/api/admin/events/:id/resend", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const event = await repository.eventById(ctx.params.id);
		if (!event) return jsonResponse({ error: "Event not found" }, 404);
		const denied = requireLevel(await siteAccessLevel(user, event.site_id), "manage");
		if (denied) return denied;
		const site = await repository.siteById(event.site_id);
		if (!site) return jsonResponse({ error: "Site not found" }, 404);
		let input: { headers?: Record<string, string>; body?: string };
		try {
			input = await ctx.req.json();
		} catch {
			input = {};
		}
		try {
			const result = await resendCapturedRequest(event, site, { headers: input.headers, body: input.body });
			await recordAdminAudit({
				actor: user,
				action: "event.resend",
				resourceType: "site",
				resourceId: site.id,
				summary: `Resent captured request ${event.method} ${event.path} (site ${site.name})`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse(result);
		} catch (error) {
			if (error instanceof ResendTargetError) return jsonResponse({ error: error.message }, 502);
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to resend request" }, 400);
		}
	});

	app.get("/_burrowgate/api/admin/bandwidth", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const url = new URL(ctx.req.url);
		const selection = await selectedSite(url, user);
		if (selection.error) return selection.error;
		const scopeSiteId = await metricsScopeSiteId(selection, user);
		const range = requestedDateRange(url);
		const search = searchParam(url, bandwidthSearchSchema);
		if (search instanceof Response) return search;
		const countryCode = stringParam(url, "country")?.toUpperCase();
		const protocol = enumParam(url, "protocol", ["http", "websocket"] as const);
		await flushBandwidthMetrics();
		return jsonResponse({
			searchWarnings: search.warnings,
			...(await repository.pagedBandwidthIps({
				siteId: scopeSiteId,
				page: integerParam(url, "page", 1, 1, 1_000_000),
				pageSize: integerParam(url, "pageSize", config.adminPageSize, 10, 200),
				filter: search.node,
				...(countryCode && /^[A-Z]{2}$/u.test(countryCode) ? { countryCode } : {}),
				...(protocol ? { protocol } : {}),
				since: range.since,
				until: range.until,
				sortBy: enumParam(
					url,
					"sortBy",
					[
						"ip",
						"country_code",
						"client_received_bytes",
						"client_sent_bytes",
						"upstream_sent_bytes",
						"upstream_received_bytes",
						"client_total_bytes",
						"upstream_total_bytes",
					] as const,
					"client_total_bytes",
				)!,
				sortDirection: sortDirection(url),
			})),
		});
	});

	app.get("/_burrowgate/api/admin/sessions", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const url = new URL(ctx.req.url);
		const selection = await selectedSite(url, user);
		if (selection.error) return selection.error;
		const scopeSiteId = await metricsScopeSiteId(selection, user);
		const range = requestedDateRange(url);
		const search = searchParam(url, sessionSearchSchema);
		if (search instanceof Response) return search;
		const state = enumParam(url, "state", ["active", "expired", "revoked"] as const);
		const countryCode = stringParam(url, "country")?.toUpperCase();
		const asn = Number(stringParam(url, "asn"));
		return jsonResponse({
			searchWarnings: search.warnings,
			...(await repository.pagedSessions({
				...(scopeSiteId ? { siteId: scopeSiteId } : {}),
				page: integerParam(url, "page", 1, 1, 1_000_000),
				pageSize: integerParam(url, "pageSize", config.adminPageSize, 10, 200),
				filter: search.node,
				...(state ? { state } : {}),
				...(countryCode && /^[A-Z]{2}$/u.test(countryCode) ? { countryCode } : {}),
				...(Number.isInteger(asn) && asn > 0 ? { asn } : {}),
				since: range.since,
				until: range.until,
				sortBy: enumParam(
					url,
					"sortBy",
					["last_seen_at", "created_at", "expires_at", "request_count", "last_ip", "country_code", "asn"] as const,
					"last_seen_at",
				)!,
				sortDirection: sortDirection(url),
			})),
		});
	});

	app.get("/_burrowgate/api/admin/network-policy", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "No site configured" }, 400);
		return jsonResponse({
			defaultIpAction: selection.site.default_ip_action ?? "inherit",
			defaultCountryAction: selection.site.default_country_action ?? "inherit",
			countryRules: await repository.countryRules(selection.site.id),
			asnRules: await repository.asnRules(selection.site.id),
			geoip: geoIpStatus(),
		});
	});

	app.addRoute("PUT", "/_burrowgate/api/admin/network-policy", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "No site configured" }, 400);
		const networkPolicyDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (networkPolicyDenied) return networkPolicyDenied;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const body = (await ctx.req.json()) as { defaultIpAction?: DefaultNetworkAction; defaultCountryAction?: DefaultNetworkAction };
			const defaultIpAction = parseDefaultNetworkAction(body.defaultIpAction, selection.site.default_ip_action ?? "inherit");
			const defaultCountryAction = parseDefaultNetworkAction(body.defaultCountryAction, selection.site.default_country_action ?? "inherit");
			await repository.updateSiteNetworkDefaults(selection.site.id, defaultIpAction, defaultCountryAction, Date.now());
			invalidateNetworkPolicy(selection.site.id);
			await recordAdminAudit({
				actor: user,
				action: "network_policy.update",
				resourceType: "site",
				resourceId: selection.site.id,
				summary: `Updated default network policy for ${selection.site.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ defaultIpAction, defaultCountryAction });
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to update network policy" }, 400);
		}
	});

	app.post("/_burrowgate/api/admin/country-rules", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "No site configured" }, 400);
		const countryRuleDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (countryRuleDenied) return countryRuleDenied;
		const body = (await ctx.req.json()) as { countryCode?: string; action?: IpRuleAction; reason?: string; expiresAt?: number | string | null };
		if (!body.countryCode || !["allow", "pass", "block", "challenge"].includes(body.action ?? "")) {
			return jsonResponse({ error: "Invalid country rule" }, 400);
		}
		const expiresAt = body.expiresAt === null || body.expiresAt === undefined || body.expiresAt === "" ? null : Number(body.expiresAt);
		if (expiresAt !== null && (!Number.isFinite(expiresAt) || expiresAt <= Date.now())) {
			return jsonResponse({ error: "Expiration must be in the future" }, 400);
		}
		try {
			const rule = await addCountryRule(selection.site.id, body.countryCode, body.action!, body.reason ?? "", expiresAt);
			await recordAdminAudit({
				actor: user,
				action: "country_rule.create",
				resourceType: "country_rule",
				resourceId: rule.id,
				summary: `Added country rule (${rule.action}) for ${rule.country_code} on ${selection.site.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse(rule, 201);
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Invalid country rule" }, 400);
		}
	});

	app.delete("/_burrowgate/api/admin/country-rules/:id", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "No site configured" }, 400);
		const countryRuleDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (countryRuleDenied) return countryRuleDenied;
		await repository.deleteCountryRuleForSite(ctx.params.id!, selection.site.id);
		invalidateNetworkPolicy(selection.site.id);
		await recordAdminAudit({
			actor: user,
			action: "country_rule.delete",
			resourceType: "country_rule",
			resourceId: ctx.params.id!,
			summary: `Deleted a country rule on ${selection.site.name}`,
			ip: getClientIp(ctx) ?? "unknown",
		});
		return jsonResponse({ deleted: true });
	});

	app.post("/_burrowgate/api/admin/asn-rules", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "No site configured" }, 400);
		const asnRuleDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (asnRuleDenied) return asnRuleDenied;
		const body = (await ctx.req.json()) as { asn?: number | string; action?: IpRuleAction; reason?: string; expiresAt?: number | string | null };
		if (!body.asn || !["allow", "pass", "block", "challenge"].includes(body.action ?? "")) {
			return jsonResponse({ error: "Invalid ASN rule" }, 400);
		}
		const expiresAt = body.expiresAt === null || body.expiresAt === undefined || body.expiresAt === "" ? null : Number(body.expiresAt);
		if (expiresAt !== null && (!Number.isFinite(expiresAt) || expiresAt <= Date.now())) {
			return jsonResponse({ error: "Expiration must be in the future" }, 400);
		}
		try {
			const rule = await addAsnRule(selection.site.id, body.asn, body.action!, body.reason ?? "", expiresAt);
			await recordAdminAudit({
				actor: user,
				action: "asn_rule.create",
				resourceType: "asn_rule",
				resourceId: rule.id,
				summary: `Added ASN rule (${rule.action}) for AS${rule.asn} on ${selection.site.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse(rule, 201);
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Invalid ASN rule" }, 400);
		}
	});

	app.delete("/_burrowgate/api/admin/asn-rules/:id", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "No site configured" }, 400);
		const asnRuleDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (asnRuleDenied) return asnRuleDenied;
		await repository.deleteAsnRuleForSite(ctx.params.id!, selection.site.id);
		invalidateNetworkPolicy(selection.site.id);
		await recordAdminAudit({
			actor: user,
			action: "asn_rule.delete",
			resourceType: "asn_rule",
			resourceId: ctx.params.id!,
			summary: `Deleted an ASN rule on ${selection.site.name}`,
			ip: getClientIp(ctx) ?? "unknown",
		});
		return jsonResponse({ deleted: true });
	});

	app.get("/_burrowgate/api/admin/rules", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const url = new URL(ctx.req.url);
		const selection = await selectedSite(url, user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ items: [], page: 1, pageSize: config.adminPageSize, total: 0, totalPages: 1 });
		const search = searchParam(url, ipRuleSearchSchema);
		if (search instanceof Response) return search;
		const action = enumParam(url, "action", ["allow", "pass", "block", "challenge"] as const);
		const state = enumParam(url, "state", ["active", "expired"] as const);
		return jsonResponse({
			searchWarnings: search.warnings,
			...(await repository.pagedRules({
				siteId: selection.site.id,
				page: integerParam(url, "page", 1, 1, 1_000_000),
				pageSize: integerParam(url, "pageSize", config.adminPageSize, 10, 200),
				filter: search.node,
				...(action ? { action } : {}),
				...(state ? { state } : {}),
				sortBy: enumParam(url, "sortBy", ["created_at", "expires_at", "network_cidr", "action"] as const, "created_at")!,
				sortDirection: sortDirection(url),
			})),
		});
	});

	app.post("/_burrowgate/api/admin/rules", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "No site configured" }, 400);
		const ipRuleDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (ipRuleDenied) return ipRuleDenied;
		const body = (await ctx.req.json()) as { networkCidr?: string; action?: IpRuleAction; reason?: string; expiresAt?: number | string | null };
		if (!body.networkCidr || !["allow", "pass", "block", "challenge"].includes(body.action ?? "")) {
			return jsonResponse({ error: "Invalid rule" }, 400);
		}
		const parsedExpiresAt = body.expiresAt === null || body.expiresAt === undefined || body.expiresAt === "" ? null : Number(body.expiresAt);
		if (parsedExpiresAt !== null && (!Number.isFinite(parsedExpiresAt) || parsedExpiresAt <= Date.now())) {
			return jsonResponse({ error: "Expiration must be in the future" }, 400);
		}
		try {
			const rule = await addIpRule(selection.site.id, body.networkCidr, body.action!, body.reason ?? "", parsedExpiresAt);
			await recordAdminAudit({
				actor: user,
				action: "ip_rule.create",
				resourceType: "ip_rule",
				resourceId: rule.id,
				summary: `Added IP rule (${rule.action}) for ${rule.network_cidr} on ${selection.site.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse(rule, 201);
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Invalid rule" }, 400);
		}
	});

	app.delete("/_burrowgate/api/admin/rules/:id", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "No site configured" }, 400);
		const ipRuleDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (ipRuleDenied) return ipRuleDenied;
		await repository.deleteRuleForSite(ctx.params.id!, selection.site.id);
		invalidateNetworkPolicy(selection.site.id);
		await recordAdminAudit({
			actor: user,
			action: "ip_rule.delete",
			resourceType: "ip_rule",
			resourceId: ctx.params.id!,
			summary: `Deleted an IP rule on ${selection.site.name}`,
			ip: getClientIp(ctx) ?? "unknown",
		});
		return jsonResponse({ deleted: true });
	});

	app.post("/_burrowgate/api/admin/rules/bulk-delete", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "No site configured" }, 400);
		const ipRuleDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (ipRuleDenied) return ipRuleDenied;
		const body = (await ctx.req.json()) as { ids?: unknown };
		const ids = Array.isArray(body.ids) ? body.ids.filter((id): id is string => typeof id === "string") : [];
		if (ids.length === 0 || ids.length > 200) return jsonResponse({ error: "Provide 1 to 200 rule IDs" }, 400);
		const deleted = await repository.deleteRulesForSite(ids, selection.site.id);
		invalidateNetworkPolicy(selection.site.id);
		await recordAdminAudit({
			actor: user,
			action: "ip_rule.bulk_delete",
			resourceType: "site",
			resourceId: selection.site.id,
			summary: `Deleted ${deleted} IP rule(s) on ${selection.site.name}`,
			ip: getClientIp(ctx) ?? "unknown",
		});
		return jsonResponse({ deleted });
	});

	app.post("/_burrowgate/api/admin/sessions/:id/revoke", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const selection = await selectedSite(new URL(ctx.req.url), user);
		if (selection.error) return selection.error;
		if (!selection.site) return jsonResponse({ error: "No site configured" }, 400);
		const revokeDenied = requireLevel(await siteAccessLevel(user, selection.site.id), "manage");
		if (revokeDenied) return revokeDenied;
		await repository.revokeSessionForSite(ctx.params.id!, selection.site.id, Date.now());
		await recordAdminAudit({
			actor: user,
			action: "session.revoke",
			resourceType: "session",
			resourceId: ctx.params.id!,
			summary: `Revoked a visitor session on ${selection.site.name}`,
			ip: getClientIp(ctx) ?? "unknown",
		});
		return jsonResponse({ revoked: true });
	});

	app.get("/_burrowgate/api/admin/sites/:id/tls", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const access = await requireSiteAccess(ctx.params.id, user, "view");
		if ("error" in access) return access.error;
		return jsonResponse(await tlsView(access.site));
	});

	app.addRoute("PUT", "/_burrowgate/api/admin/sites/:id/tls", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const access = await requireSiteAccess(ctx.params.id, user, "manage");
		if ("error" in access) return access.error;
		const { site } = access;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const body = (await ctx.req.json()) as Record<string, unknown>;
			if ((body.acmeChallengeType === "dns-01" || body.acmeDnsProviderId) && !isAdministrator(user)) {
				return jsonResponse({ error: "Selecting a DNS provider for DNS-01 issuance requires administrator access" }, 403);
			}
			const current = await repository.ensureTlsSettings(site.id);
			const requestedMode = body.mode === undefined ? current.mode : String(body.mode);
			if (requestedMode === "uploaded" || requestedMode === "letsencrypt") {
				const certificate = await repository.certificateBySite(site.id);
				const certificateUsable = certificate?.status === "active" && Number(certificate.expires_at ?? 0) > Date.now();
				const sourceMatches = certificate?.source === requestedMode;
				if (!certificateUsable || !sourceMatches) {
					return jsonResponse({ error: "The selected TLS mode requires a matching active certificate" }, 400);
				}
			}
			await updateTlsSettings(site, body);
			await requestTlsReload();
			await recordAdminAudit({
				actor: user,
				action: "tls.update",
				resourceType: "site",
				resourceId: site.id,
				summary: `Updated TLS settings for ${site.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse(await tlsView(site));
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to update TLS settings" }, 400);
		}
	});

	app.post("/_burrowgate/api/admin/sites/:id/certificate/upload", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const access = await requireSiteAccess(ctx.params.id, user, "manage");
		if ("error" in access) return access.error;
		const { site } = access;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const body = (await ctx.req.json()) as { certificatePem?: string; privateKeyPem?: string; forceHttps?: boolean };
			if (!body.certificatePem || !body.privateKeyPem) throw new Error("Certificate and private-key PEM are required");
			const certificate = await saveCertificate({ site, source: "uploaded", certificatePem: body.certificatePem, privateKeyPem: body.privateKeyPem });
			await updateTlsSettings(site, { mode: "uploaded", forceHttps: Boolean(body.forceHttps) });
			await recordCertificateEvent(site.id, certificate.id, "info", "Uploaded certificate activated", { expiresAt: certificate.expires_at });
			await requestTlsReload();
			await recordAdminAudit({
				actor: user,
				action: "certificate.upload",
				resourceType: "site",
				resourceId: site.id,
				summary: `Uploaded a TLS certificate for ${site.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse(await tlsView(site), 201);
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to upload certificate" }, 400);
		}
	});

	app.post("/_burrowgate/api/admin/sites/:id/certificate/letsencrypt", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const access = await requireSiteAccess(ctx.params.id, user, "manage");
		if ("error" in access) return access.error;
		const { site } = access;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const body = (await ctx.req.json()) as {
				email?: string;
				directoryUrl?: string;
				forceHttps?: boolean;
				termsAccepted?: boolean;
				challengeType?: string;
				dnsProviderId?: string;
			};
			if ((body.challengeType === "dns-01" || body.dnsProviderId) && !isAdministrator(user)) {
				return jsonResponse({ error: "Selecting a DNS provider for DNS-01 issuance requires administrator access" }, 403);
			}
			await issueLetsEncryptCertificate(site, {
				...(body.email ? { email: body.email } : {}),
				...(body.directoryUrl ? { directoryUrl: body.directoryUrl } : {}),
				forceHttps: Boolean(body.forceHttps),
				termsAccepted: body.termsAccepted === true,
				...(body.challengeType === "http-01" || body.challengeType === "dns-01" ? { challengeType: body.challengeType } : {}),
				...(body.dnsProviderId ? { dnsProviderId: body.dnsProviderId } : {}),
			});
			await recordAdminAudit({
				actor: user,
				action: "certificate.issue",
				resourceType: "site",
				resourceId: site.id,
				summary: `Issued a Let's Encrypt certificate for ${site.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse(await tlsView(site), 201);
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Certificate issuance failed" }, 400);
		}
	});

	app.post("/_burrowgate/api/admin/sites/:id/certificate/renew", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const access = await requireSiteAccess(ctx.params.id, user, "manage");
		if ("error" in access) return access.error;
		const { site } = access;
		const certificate = await repository.certificateBySite(site.id);
		if (!certificate || certificate.source !== "letsencrypt") return jsonResponse({ error: "This site does not have a Let's Encrypt certificate" }, 400);
		const settings = await repository.ensureTlsSettings(site.id);
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			await issueLetsEncryptCertificate(site, {
				email: settings.acme_email,
				directoryUrl: settings.acme_directory_url,
				forceHttps: settings.force_https === 1,
				termsAccepted: true,
				renewal: true,
			});
			await recordAdminAudit({
				actor: user,
				action: "certificate.renew",
				resourceType: "site",
				resourceId: site.id,
				summary: `Renewed the Let's Encrypt certificate for ${site.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse(await tlsView(site));
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Certificate renewal failed" }, 400);
		}
	});

	app.delete("/_burrowgate/api/admin/sites/:id/certificate", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const access = await requireSiteAccess(ctx.params.id, user, "manage");
		if ("error" in access) return access.error;
		const { site } = access;
		const certificate = await repository.certificateBySite(site.id);
		if (certificate) {
			const streams = await repository.streamsUsingCertificate(certificate.id);
			if (streams.length) {
				return jsonResponse(
					{
						error: `This certificate is used by stream${streams.length === 1 ? "" : "s"} ${streams.map((stream) => `${stream.name} (port ${stream.incoming_port})`).join(", ")}`,
					},
					409,
				);
			}
		}
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		await repository.deleteCertificate(site.id);
		await updateTlsSettings(site, { mode: "disabled", forceHttps: false });
		await recordCertificateEvent(site.id, certificate?.id ?? null, "warning", "Certificate removed");
		await requestTlsReload();
		await recordAdminAudit({
			actor: user,
			action: "certificate.remove",
			resourceType: "site",
			resourceId: site.id,
			summary: `Removed the TLS certificate for ${site.name}`,
			ip: getClientIp(ctx) ?? "unknown",
		});
		return jsonResponse(await tlsView(site));
	});

	app.get("/_burrowgate/api/admin/openapi.json", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const serverOrigin = `${requestTransport(ctx.req)}://${requestHost(ctx.req)}`;
		return jsonResponse(buildOpenApiDocument(serverOrigin));
	});

	app.get("/_burrowgate/api/admin/me/api-tokens", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const result = jsonResponse({ tokens: (await repository.apiTokensForUser(guarded.user.id)).map(apiTokenView) });
		result.headers.set("cache-control", "no-store");
		return result;
	});

	app.post("/_burrowgate/api/admin/me/api-tokens", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const created = await createApiToken(user.id, await ctx.req.json());
			await recordAdminAudit({
				actor: user,
				action: "api_token.create",
				resourceType: "api_token",
				resourceId: created.id,
				summary: `Created ${created.scope === "full" ? "full-access" : "read-only monitoring"} API token ${created.name}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			const result = jsonResponse(created, 201);
			result.headers.set("cache-control", "no-store");
			return result;
		} catch (error) {
			if (error instanceof ApiTokenValidationError || error instanceof SyntaxError) return jsonResponse({ error: error.message }, 400);
			throw error;
		}
	});

	app.delete("/_burrowgate/api/admin/me/api-tokens/:id", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		const existing = (await repository.apiTokensForUser(user.id)).find((token) => token.id === ctx.params.id);
		if (!(await repository.deleteApiToken(ctx.params.id, user.id))) return jsonResponse({ error: "API token not found" }, 404);
		await recordAdminAudit({
			actor: user,
			action: "api_token.revoke",
			resourceType: "api_token",
			resourceId: ctx.params.id,
			summary: `Revoked ${existing?.scope === "full" ? "full-access" : "read-only monitoring"} API token`,
			ip: getClientIp(ctx) ?? "unknown",
		});
		return jsonResponse({ ok: true });
	});

	app.get("/_burrowgate/api/admin/me", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		return jsonResponse(await adminUserView(user.id));
	});

	app.post("/_burrowgate/api/admin/me/password", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const body = (await ctx.req.json()) as { currentPassword?: unknown; newPassword?: unknown };
			await changeOwnPassword(user.id, body.currentPassword, body.newPassword);
			return jsonResponse({ ok: true });
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to change password" }, 400);
		}
	});

	app.post("/_burrowgate/api/admin/me/recovery-codes/regenerate", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		const retryAfterSeconds = claimTwoFactorAttempt(user.id);
		if (retryAfterSeconds > 0) {
			return jsonResponse({ error: "Too many failed attempts. Try again later." }, 429, { "retry-after": String(retryAfterSeconds) });
		}
		try {
			const body = (await ctx.req.json()) as { code?: unknown };
			const codes = await regenerateOwnRecoveryCodes(user.id, body.code);
			clearTwoFactorFailures(user.id);
			return jsonResponse({ codes });
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to regenerate recovery codes" }, 400);
		}
	});

	app.get("/_burrowgate/api/admin/me/allowed-ips", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		return jsonResponse(await ownAllowlist(guarded.user.id, getClientIp(ctx) ?? "unknown"));
	});

	app.addRoute("PUT", "/_burrowgate/api/admin/me/allowed-ips", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		try {
			const body = ((await ctx.req.clone().json()) ?? {}) as { allowedIps?: unknown; currentPassword?: unknown };
			const ip = getClientIp(ctx) ?? "unknown";
			const networks = normalizeAllowlist(body.allowedIps);
			if (networks.length > 0 && !allowlistContains(networks, ip)) {
				return jsonResponse({ error: "The list must include the IP address you are connecting from, so you cannot lock yourself out" }, 400);
			}
			const forwarded = await forwardToLeaderIfFollower(ctx.req);
			if (forwarded) return forwarded;
			const allowedIps = await replaceOwnAllowlist(user.id, body.allowedIps, body.currentPassword);
			await recordAdminAudit({
				actor: user,
				action: "admin_user.allowed_ips_change",
				resourceType: "admin_user",
				resourceId: user.id,
				summary: allowedIps.length
					? `Limited sign-in to ${allowedIps.length} allowed ${allowedIps.length === 1 ? "entry" : "entries"}`
					: "Allowed sign-in from any IP address",
				ip,
			});
			return jsonResponse({ allowedIps });
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to save allowed IP addresses" }, 400);
		}
	});

	app.get("/_burrowgate/api/admin/me/webauthn", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		return jsonResponse(await listOwnWebauthnCredentials(guarded.user.id));
	});

	app.post("/_burrowgate/api/admin/me/webauthn/register/options", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const { rpID } = webauthnRelyingParty(ctx.req);
		const existing = await repository.adminWebauthnCredentialsForUser(user.id);
		const options = await buildRegistrationOptions({
			rpID,
			userId: user.id,
			username: user.username,
			excludeCredentials: existing.map((credential) => ({
				credentialId: credential.credential_id,
				transports: credential.transports_json ? (JSON.parse(credential.transports_json) as string[]) : [],
			})),
		});
		const challengeToken = beginSelfServiceWebauthnChallenge(user.id, options.challenge);
		return jsonResponse({ ...options, challengeToken });
	});

	app.post("/_burrowgate/api/admin/me/webauthn/register/verify", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const body = (await readJsonObject(ctx.req)) as { response?: unknown; nickname?: unknown; challengeToken?: unknown } | null;
		if (!body) return jsonResponse({ error: "Invalid JSON" }, 400);
		const challenge = consumeSelfServiceWebauthnChallenge(String(body.challengeToken ?? ""), user.id);
		if (!challenge) return jsonResponse({ error: "Registration challenge expired, try again" }, 428);
		const { rpID, origin } = webauthnRelyingParty(ctx.req);
		let verified;
		try {
			verified = await verifyRegistration({ response: body.response as any, expectedChallenge: challenge, expectedOrigin: origin, expectedRPID: rpID });
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Security key registration failed" }, 400);
		}
		const now = Date.now();
		const nickname = String(body.nickname ?? "").trim();
		await repository.insertAdminWebauthnCredential({
			id: randomId("wak"),
			user_id: user.id,
			rp_id: rpID,
			credential_id: verified.credentialId,
			credential_id_hash: verified.credentialIdHash,
			public_key: verified.publicKey,
			sign_count: verified.signCount,
			transports_json: JSON.stringify(verified.transports),
			aaguid: verified.aaguid,
			device_type: verified.deviceType,
			backed_up: verified.backedUp ? 1 : 0,
			nickname: nickname || null,
			created_at: now,
			last_used_at: null,
			updated_at: now,
		});
		await recordAdminAudit({
			actor: user,
			action: "admin_user.webauthn_registered",
			resourceType: "admin_user",
			resourceId: user.id,
			summary: `Registered a security key${nickname ? ` (${nickname})` : ""}`,
			ip: getClientIp(ctx) ?? "unknown",
		});
		return jsonResponse({ ok: true });
	});

	app.post("/_burrowgate/api/admin/me/webauthn/:id/rename", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const body = (await ctx.req.json()) as { nickname?: unknown };
			await renameOwnWebauthnCredential(user.id, ctx.params.id, body.nickname);
			return jsonResponse({ ok: true });
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to rename security key" }, 400);
		}
	});

	app.delete("/_burrowgate/api/admin/me/webauthn/:id", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			await removeOwnWebauthnCredential(user.id, ctx.params.id);
			return jsonResponse({ ok: true });
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to remove security key" }, 400);
		}
	});

	app.get("/_burrowgate/api/admin/sso", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const forbidden = requireAdministrator(guarded.user);
		if (forbidden) return forbidden;
		return jsonResponse(await adminSsoSettingsView());
	});

	app.addRoute("PUT", "/_burrowgate/api/admin/sso", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const forbidden = requireAdministrator(user);
		if (forbidden) return forbidden;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const settings = await updateAdminSsoSettings((await ctx.req.json()) as any);
			await recordAdminAudit({
				actor: user,
				action: "admin_sso.settings.update",
				summary: "Updated dashboard single sign-on settings",
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse(settings);
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to update single sign-on settings" }, 400);
		}
	});

	app.get("/_burrowgate/api/admin/users", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const forbidden = requireAdministrator(user);
		if (forbidden) return forbidden;
		const [items, sites, streams] = await Promise.all([listAdminUsers(), repository.allSites(), repository.allStreams()]);
		return jsonResponse({
			items,
			sites: sites.map((site) => ({ id: site.id, name: site.name })),
			streams: streams.map((stream) => ({
				id: stream.id,
				name: stream.name,
				incomingPort: stream.incoming_port,
				forwardHost: stream.forward_host,
				forwardPort: stream.forward_port,
			})),
		});
	});

	app.post("/_burrowgate/api/admin/users", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const forbidden = requireAdministrator(user);
		if (forbidden) return forbidden;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const created = await createAdminUser((await ctx.req.json()) as any, user.id);
			await recordAdminAudit({
				actor: user,
				action: "admin_user.create",
				resourceType: "admin_user",
				resourceId: created.id,
				summary: `Created user ${created.username} (${created.role})`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ user: created }, 201);
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to create user" }, 400);
		}
	});

	app.addRoute("PATCH", "/_burrowgate/api/admin/users/:id", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const forbidden = requireAdministrator(user);
		if (forbidden) return forbidden;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const updated = await updateAdminUser(ctx.params.id, (await ctx.req.json()) as any);
			await recordAdminAudit({
				actor: user,
				action: "admin_user.update",
				resourceType: "admin_user",
				resourceId: updated.id,
				summary: `Updated user ${updated.username}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ user: updated });
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unable to update user";
			return jsonResponse({ error: message }, message === "Admin user not found" ? 404 : 400);
		}
	});

	app.delete("/_burrowgate/api/admin/users/:id", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const forbidden = requireAdministrator(user);
		if (forbidden) return forbidden;
		if (ctx.params.id === user.id) return jsonResponse({ error: "You cannot delete your own account" }, 400);
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const target = await repository.adminUserById(ctx.params.id);
			await deleteAdminUser(ctx.params.id);
			await recordAdminAudit({
				actor: user,
				action: "admin_user.delete",
				resourceType: "admin_user",
				resourceId: ctx.params.id,
				summary: `Deleted user ${target?.username ?? ctx.params.id}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ deleted: true });
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unable to delete user";
			return jsonResponse({ error: message }, message === "Admin user not found" ? 404 : 400);
		}
	});

	app.post("/_burrowgate/api/admin/users/:id/reset-password", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const forbidden = requireAdministrator(user);
		if (forbidden) return forbidden;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const body = (await ctx.req.json()) as { password?: unknown };
			await resetAdminUserPassword(ctx.params.id, body.password);
			const target = await repository.adminUserById(ctx.params.id);
			await recordAdminAudit({
				actor: user,
				action: "admin_user.reset_password",
				resourceType: "admin_user",
				resourceId: ctx.params.id,
				summary: `Reset password for user ${target?.username ?? ctx.params.id}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ ok: true });
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unable to reset password";
			return jsonResponse({ error: message }, message === "Admin user not found" ? 404 : 400);
		}
	});

	app.post("/_burrowgate/api/admin/users/:id/totp/reset", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const forbidden = requireAdministrator(user);
		if (forbidden) return forbidden;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			await resetAdminUserTwoFactor(ctx.params.id);
			const target = await repository.adminUserById(ctx.params.id);
			await recordAdminAudit({
				actor: user,
				action: "admin_user.reset_totp",
				resourceType: "admin_user",
				resourceId: ctx.params.id,
				summary: `Reset two-factor authentication for user ${target?.username ?? ctx.params.id}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ ok: true });
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unable to reset two-factor authentication";
			return jsonResponse({ error: message }, message === "Admin user not found" ? 404 : 400);
		}
	});

	app.addRoute("DELETE", "/_burrowgate/api/admin/users/:id/allowed-ips", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const forbidden = requireAdministrator(user);
		if (forbidden) return forbidden;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const target = await clearAdminUserAllowlist(ctx.params.id);
			await recordAdminAudit({
				actor: user,
				action: "admin_user.allowed_ips_clear",
				resourceType: "admin_user",
				resourceId: target.id,
				summary: `Cleared the IP allowlist for user ${target.username}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ ok: true });
		} catch (error) {
			const message = error instanceof Error ? error.message : "Unable to clear allowed IP addresses";
			return jsonResponse({ error: message }, message === "Admin user not found" ? 404 : 400);
		}
	});

	app.get("/_burrowgate/api/admin/audit-log", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const { user } = guarded;
		const forbidden = requireAdministrator(user);
		if (forbidden) return forbidden;
		const url = new URL(ctx.req.url);
		const search = searchParam(url, auditLogSearchSchema);
		if (search instanceof Response) return search;
		return jsonResponse({
			searchWarnings: search.warnings,
			...(await pagedAdminAuditLog({
				page: integerParam(url, "page", 1, 1, 1_000_000),
				pageSize: integerParam(url, "pageSize", config.adminPageSize, 10, 200),
				filter: search.node,
				...(stringParam(url, "actorUserId") ? { actorUserId: stringParam(url, "actorUserId") } : {}),
				...(stringParam(url, "action") ? { action: stringParam(url, "action") } : {}),
				...(stringParam(url, "resourceType") ? { resourceType: stringParam(url, "resourceType") } : {}),
				...(stringParam(url, "resourceId") ? { resourceId: stringParam(url, "resourceId") } : {}),
				...(numberParam(url, "since") !== undefined ? { since: numberParam(url, "since") } : {}),
				...(numberParam(url, "until") !== undefined ? { until: numberParam(url, "until") } : {}),
				sortBy: enumParam(url, "sortBy", ["created_at", "action", "actor_username", "resource_type"] as const, "created_at")!,
				sortDirection: sortDirection(url),
			})),
		});
	});

	app.post("/_burrowgate/api/admin/audit-log/purge", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const forbidden = requireAdministrator(user);
		if (forbidden) return forbidden;
		try {
			const body = (await ctx.req.json()) as { olderThanDays?: unknown; all?: unknown };
			const purged = await purgeAdminAuditLog(user, getClientIp(ctx) ?? "unknown", {
				all: body.all === true,
				...(body.all === true ? {} : { olderThanDays: Number(body.olderThanDays) }),
			});
			return jsonResponse({ purged });
		} catch (error) {
			return jsonResponse({ error: error instanceof Error ? error.message : "Unable to purge audit log" }, 400);
		}
	});

	app.post("/_burrowgate/api/admin/logout", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		for (const token of adminSessionTokens(ctx.req)) {
			await repository.deleteAdmin(await sha256Hex(token));
		}
		const response = jsonResponse({ loggedOut: true });
		const secure = secureCookieForRequest(ctx.req);
		for (const name of adminCookieNames) {
			response.headers.append(
				"set-cookie",
				serializeCookie(name, "", {
					secure: name === adminCookieName(true) ? true : secure && name === adminCookieName(secure),
					maxAge: 0,
					sameSite: "Strict",
				}),
			);
		}
		return response;
	});

	app.post(LEGACY_MIGRATION_PATH, async (ctx) => await acceptLegacyMember(ctx.req));
}

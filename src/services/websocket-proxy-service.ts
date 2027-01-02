import { ipExtract, type IpExtractionPreset } from "@rabbit-company/web-middleware/ip-extract";
import { SUPPORTED_IP_EXTRACTION_PRESETS, config, supportedIpExtractionPreset, type RequestTransport } from "../config.ts";
import { repository } from "../db/repository.ts";
import type { AccessSessionRecord, SiteOriginRecord, SiteRecord } from "../types.ts";
import { jsonResponse, normalizeHost, requestHost } from "../utils/http.ts";
import { createFlow } from "./challenge-service.ts";
import { siteHostname } from "./certificate-service.ts";
import { recordEvent } from "./event-service.ts";
import { resolveRequestId, siteErrorResponse } from "./error-response-service.ts";
import { banIpForProtectionMatch, formatBanExpiry } from "./ip-rule-service.ts";
import { resolveNetworkDecision } from "./route-ip-rule-service.ts";
import { botIsBlocked, identifyBot } from "./bot-service.ts";
import {
	blockedNetworkPrivacyCategory,
	identifyNetworkPrivacy,
	networkPrivacyBlockIsBypassed,
	networkPrivacyCategoryLabel,
	resolvedNetworkPrivacyPolicy,
} from "./network-privacy-service.ts";
import { crowdSecEventDetail, crowdSecReason, evaluateCrowdSec, resolvedCrowdSecPolicy, type CrowdSecEventDetail } from "./crowdsec-policy-service.ts";
import { requestLimitViolation } from "./http-policy-service.ts";
import { upstreamHeaders, upstreamUrl, type OriginAccessStatus } from "./proxy-service.ts";
import { resolveRoutePolicy } from "./route-policy-service.ts";
import { applyRouteRateLimit } from "./rate-limit-service.ts";
import { findAccessSession, userAgentHash } from "./session-service.ts";
import {
	accessIdentityCookieNames,
	accessIdentitySetCookies,
	accessSettingsForSite,
	authenticatedAccessUser,
	clearAccessIdentityCookies,
} from "./access-list-service.ts";
import { resolveSiteForHost } from "./site-service.ts";
import type { HeadersInit } from "bun";
import { Logger } from "../logger.ts";
import { incomingProxyConnection, normalizeProxyAddress } from "./incoming-proxy-protocol.ts";
import { recordBandwidth } from "./bandwidth-service.ts";
import { recordBandwidthLimitBytes } from "./bandwidth-limit-service.ts";
import type { ResolvedHttpPolicy } from "./http-policy-service.ts";
import { originHealthManager } from "./origin-health-service.ts";
import { loadBalancer } from "./load-balancer-service.ts";
import type { ResolvedWebSocketPolicy } from "./websocket-policy-service.ts";
import { tunnelService } from "./tunnel-service.ts";
import { PacedQueue, speedLimitersFor, type SpeedLimiters } from "./speed-limit-service.ts";
import {
	inspectManagedRequest,
	type ManagedProtectionMatch,
	type ManagedProtectionSeverity,
	type ManagedProtectionStatus,
} from "./managed-protection-service.ts";

export type ProxiedWebSocketMessage = string | ArrayBuffer | Uint8Array;

export interface WebSocketBridgeData {
	id: string;
	site: SiteRecord;
	siteId: string;
	sessionId: string | null;
	clientIp: string;
	countryCode: string | null;
	targetUrl: string;
	openedAt: number;
	upstream: WebSocket;
	downstream: Bun.ServerWebSocket<WebSocketBridgeData> | null;
	preOpenQueue: ProxiedWebSocketMessage[];
	preOpenQueueBytes: number;
	closed: boolean;
	sessionExpiresAt: number | null;
	sessionExpiryTimer: ReturnType<typeof setTimeout> | null;
	idleTimer: ReturnType<typeof setTimeout> | null;
	websocketPolicy: ResolvedWebSocketPolicy;
	bandwidthLimit: ResolvedHttpPolicy["bandwidthLimit"];
	downstreamPace?: PacedQueue<ProxiedWebSocketMessage> | null;
	upstreamPace?: PacedQueue<ProxiedWebSocketMessage> | null;
}

export interface WebSocketUpgradeServer {
	requestIP(request: Request): { address: string } | null;
	upgrade(request: Request, options: { data: WebSocketBridgeData; headers?: HeadersInit }): boolean;
}

function connectionHasUpgrade(request: Request): boolean {
	const connection = request.headers.get("connection") ?? "";
	return connection.split(",").some((token) => token.trim().toLowerCase() === "upgrade");
}

export function isWebSocketUpgrade(request: Request): boolean {
	return request.method === "GET" && request.headers.get("upgrade")?.trim().toLowerCase() === "websocket" && connectionHasUpgrade(request);
}

export function websocketUpstreamUrl(site: SiteRecord, request: Request, originUrl = site.origin_url): URL {
	const target = upstreamUrl({ ...site, origin_url: originUrl }, request);
	if (target.protocol === "http:") target.protocol = "ws:";
	else if (target.protocol === "https:") target.protocol = "wss:";
	else throw new Error(`Unsupported WebSocket origin protocol: ${target.protocol}`);
	return target;
}

export async function websocketUpstreamHeaders(
	request: Request,
	site: SiteRecord,
	ip: string,
	session: AccessSessionRecord | null,
	accessStatus: OriginAccessStatus = session ? "verified" : "allowlisted",
	transport?: RequestTransport,
	authenticatedUsername: string | null = null,
	sendUsernameToUpstream = false,
	countryCode: string | null = null,
	target: URL = new URL(request.url),
): Promise<Headers> {
	const headers = await upstreamHeaders(
		request,
		site,
		ip,
		session,
		accessStatus,
		transport,
		authenticatedUsername,
		sendUsernameToUpstream,
		countryCode,
		target,
	);

	// Bun creates a fresh upstream WebSocket handshake. Never reuse key/version
	// or compression negotiation from the downstream handshake. Compression is
	// negotiated independently on each side of the bridge.
	headers.delete("accept-encoding");
	headers.delete("content-length");
	headers.delete("sec-websocket-key");
	headers.delete("sec-websocket-version");
	headers.delete("sec-websocket-extensions");

	return headers;
}

function headersObject(headers: Headers): Record<string, string> {
	return Object.fromEntries(headers.entries());
}

interface BunWebSocketConstructor {
	new (url: string, options: { headers: Record<string, string>; proxy?: string }): WebSocket;
}

class WebSocketOriginConnectionError extends Error {
	constructor(
		message: string,
		readonly failureKind: "transport" | "handshake-rejected" | "downstream-aborted",
	) {
		super(message);
		this.name = "WebSocketOriginConnectionError";
	}
}

export function isWebSocketHandshakeRejection(message: string): boolean {
	return /expected\s+101\s+status\s+code|(?:missing|mismatch)\s+(?:client\s+protocol|websocket\s+accept\s+header|upgrade\s+header|connection\s+header)/i.test(
		message,
	);
}

function isWebSocketOriginTransportFailure(error: unknown): boolean {
	return error instanceof WebSocketOriginConnectionError && error.failureKind === "transport";
}

function messageByteLength(message: ProxiedWebSocketMessage): number {
	if (typeof message === "string") return Buffer.byteLength(message);
	return message.byteLength;
}

function truncateCloseReason(reason: string): string {
	let value = reason;
	while (value && Buffer.byteLength(value) > 123) value = value.slice(0, -1);
	return value;
}

function downstreamCloseCode(code: number): number {
	if (code >= 1000 && code <= 4999 && ![1004, 1005, 1006, 1015].includes(code)) return code;
	return 1011;
}

function upstreamCloseCode(code: number): number {
	return code === 1000 || (code >= 3000 && code <= 4999) ? code : 1000;
}

function closeBridge(bridge: WebSocketBridgeData, code: number, reason: string, initiator: "upstream" | "downstream" | "proxy"): void {
	if (bridge.closed) return;
	bridge.closed = true;
	if (bridge.sessionExpiryTimer) {
		clearTimeout(bridge.sessionExpiryTimer);
		bridge.sessionExpiryTimer = null;
	}
	if (bridge.idleTimer) {
		clearTimeout(bridge.idleTimer);
		bridge.idleTimer = null;
	}
	bridge.downstreamPace?.close();
	bridge.upstreamPace?.close();
	const safeReason = truncateCloseReason(reason);

	if (initiator !== "upstream" && bridge.upstream.readyState < WebSocket.CLOSING) {
		try {
			bridge.upstream.close(upstreamCloseCode(code), safeReason);
		} catch {
			bridge.upstream.close();
		}
	}

	const downstream = bridge.downstream;
	if (initiator !== "downstream" && downstream && downstream.readyState < WebSocket.CLOSING) {
		try {
			downstream.close(downstreamCloseCode(code), safeReason);
		} catch {
			downstream.close(1011, "WebSocket proxy closed");
		}
	}
}

function touchBridgeActivity(bridge: WebSocketBridgeData): void {
	if (bridge.closed) return;
	if (bridge.idleTimer) clearTimeout(bridge.idleTimer);
	bridge.idleTimer = setTimeout(
		() => closeBridge(bridge, 1001, "WebSocket connection was idle for too long", "proxy"),
		bridge.websocketPolicy.idleTimeoutSeconds * 1_000,
	);
}

function forwardToDownstream(bridge: WebSocketBridgeData, message: ProxiedWebSocketMessage): void {
	if (bridge.closed) return;
	const size = messageByteLength(message);
	if (size > bridge.websocketPolicy.maxPayloadBytes) {
		closeBridge(bridge, 1009, "WebSocket message exceeds the configured limit", "proxy");
		return;
	}
	touchBridgeActivity(bridge);
	const downstream = bridge.downstream;
	if (!downstream || downstream.readyState !== WebSocket.OPEN) {
		if (bridge.preOpenQueueBytes + size > bridge.websocketPolicy.preOpenQueueBytes) {
			closeBridge(bridge, 1013, "WebSocket proxy pre-open queue exceeded", "proxy");
			return;
		}
		bridge.preOpenQueue.push(message);
		bridge.preOpenQueueBytes += size;
		return;
	}

	const result = downstream.send(message);
	// Bun returns 0 when a message was dropped. A -1 return value means the
	// message was accepted but backpressure is active, so it must not be resent.
	if (result === 0) closeBridge(bridge, 1011, "WebSocket downstream send failed", "proxy");
	else {
		const size = messageByteLength(message);
		recordBandwidth({ siteId: bridge.siteId, ip: bridge.clientIp, countryCode: bridge.countryCode, protocol: "websocket" }, { clientSentBytes: size });
		recordBandwidthLimitBytes(bridge.bandwidthLimit, bridge.site, bridge.clientIp, size);
	}
}

function queueToDownstream(bridge: WebSocketBridgeData, message: ProxiedWebSocketMessage): void {
	if (bridge.closed) return;
	if (bridge.downstreamPace) bridge.downstreamPace.push(message, messageByteLength(message));
	else forwardToDownstream(bridge, message);
}

function forwardToUpstream(bridge: WebSocketBridgeData, message: ProxiedWebSocketMessage): void {
	if (bridge.closed) return;
	if (bridge.upstream.readyState !== WebSocket.OPEN) {
		closeBridge(bridge, 1011, "WebSocket origin is unavailable", "proxy");
		return;
	}
	const size = messageByteLength(message);
	if (bridge.upstream.bufferedAmount + size > bridge.websocketPolicy.upstreamBufferBytes) {
		closeBridge(bridge, 1013, "WebSocket origin is receiving data too slowly", "proxy");
		return;
	}
	try {
		bridge.upstream.send(message);
		recordBandwidth({ siteId: bridge.siteId, ip: bridge.clientIp, countryCode: bridge.countryCode, protocol: "websocket" }, { upstreamSentBytes: size });
	} catch {
		closeBridge(bridge, 1011, "Unable to forward WebSocket message", "proxy");
	}
}

export function attachWebSocketSpeedLimits(bridge: WebSocketBridgeData, speed: SpeedLimiters | null): void {
	if (!speed) return;
	const overflow = () => closeBridge(bridge, 1013, "WebSocket data arrived faster than the speed limit allows", "proxy");
	if (speed.download.length > 0) {
		bridge.downstreamPace = new PacedQueue(
			speed.download,
			config.websocket.backpressureLimitBytes,
			(message) => forwardToDownstream(bridge, message),
			overflow,
		);
	}
	if (speed.upload.length > 0) {
		bridge.upstreamPace = new PacedQueue(speed.upload, bridge.websocketPolicy.upstreamBufferBytes, (message) => forwardToUpstream(bridge, message), overflow);
	}
}

function flushPreOpenQueue(bridge: WebSocketBridgeData): void {
	if (bridge.closed || !bridge.downstream) return;
	const queued = bridge.preOpenQueue;
	bridge.preOpenQueue = [];
	bridge.preOpenQueueBytes = 0;
	for (const message of queued) {
		forwardToDownstream(bridge, message);
		if (bridge.closed) break;
	}
}

const websocketIpExtractors = new Map<IpExtractionPreset, ReturnType<typeof ipExtract>>(
	SUPPORTED_IP_EXTRACTION_PRESETS.map((preset) => [preset, ipExtract(preset)]),
);

export async function clientIpForUpgrade(request: Request, server: WebSocketUpgradeServer, preset: IpExtractionPreset): Promise<string> {
	const proxyConnection = incomingProxyConnection(request);
	if (proxyConnection) return normalizeProxyAddress(proxyConnection.sourceAddress);
	const directIp = server.requestIP(request)?.address;
	const extractor = websocketIpExtractors.get(supportedIpExtractionPreset(preset))!;
	const context = { req: request, clientIp: directIp } as Parameters<typeof extractor>[0];

	try {
		await extractor(context, async () => {});
	} catch (error) {
		Logger.error("Failed to extract WebSocket client IP", { error });
	}

	return context.clientIp ?? directIp ?? "unknown";
}

export function offeredWebSocketProtocols(request: Request): string[] {
	const value = request.headers.get("sec-websocket-protocol");
	if (!value) return [];
	return value
		.split(",")
		.map((protocol) => protocol.trim())
		.filter(Boolean);
}

async function openUpstreamWebSocket(
	target: URL,
	headers: Headers,
	request: Request,
	connectTimeoutMs: number,
	origin: SiteOriginRecord | null = null,
): Promise<WebSocket> {
	return await new Promise<WebSocket>((resolve, reject) => {
		let settled = false;
		const BunWebSocket = WebSocket as unknown as BunWebSocketConstructor;
		const proxy = tunnelService.webSocketProxy(origin);
		const socket = new BunWebSocket(target.toString(), { headers: headersObject(headers), ...(proxy && { proxy }) });
		socket.binaryType = "arraybuffer";

		const finish = (error?: Error): void => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			request.signal.removeEventListener("abort", onAbort);
			socket.removeEventListener("open", onOpen);
			socket.removeEventListener("error", onError);
			socket.removeEventListener("close", onCloseBeforeOpen);
			if (error) reject(error);
			else resolve(socket);
		};
		const onOpen = (): void => finish();
		const onError = (event: Event): void => {
			const eventMessage = event instanceof ErrorEvent ? event.message : "";
			const detail = eventMessage ? `: ${eventMessage}` : "";
			finish(
				new WebSocketOriginConnectionError(
					`Unable to connect to WebSocket origin ${target.host}${detail}`,
					isWebSocketHandshakeRejection(eventMessage) ? "handshake-rejected" : "transport",
				),
			);
		};
		const onCloseBeforeOpen = (event: CloseEvent): void => {
			finish(
				new WebSocketOriginConnectionError(
					`WebSocket origin closed during handshake (${event.code || "no status"})${event.reason ? `: ${event.reason}` : ""}`,
					isWebSocketHandshakeRejection(event.reason) ? "handshake-rejected" : "transport",
				),
			);
		};
		const onAbort = (): void => {
			try {
				socket.close();
			} catch {}
			finish(new WebSocketOriginConnectionError("Downstream WebSocket request was aborted", "downstream-aborted"));
		};
		const timer = setTimeout(() => {
			try {
				socket.close();
			} catch {}
			finish(new WebSocketOriginConnectionError(`WebSocket origin handshake timed out after ${connectTimeoutMs} ms`, "transport"));
		}, connectTimeoutMs);

		socket.addEventListener("open", onOpen, { once: true });
		socket.addEventListener("error", onError, { once: true });
		socket.addEventListener("close", onCloseBeforeOpen, { once: true });
		request.signal.addEventListener("abort", onAbort, { once: true });
	});
}

function attachUpstreamBridgeEvents(bridge: WebSocketBridgeData): void {
	bridge.upstream.addEventListener("message", (event: MessageEvent) => {
		const value = event.data;
		if (typeof value === "string" || value instanceof ArrayBuffer) {
			recordBandwidth(
				{ siteId: bridge.siteId, ip: bridge.clientIp, countryCode: bridge.countryCode, protocol: "websocket" },
				{ upstreamReceivedBytes: messageByteLength(value) },
			);
			queueToDownstream(bridge, value);
			return;
		}
		if (ArrayBuffer.isView(value)) {
			const message = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
			recordBandwidth(
				{ siteId: bridge.siteId, ip: bridge.clientIp, countryCode: bridge.countryCode, protocol: "websocket" },
				{ upstreamReceivedBytes: message.byteLength },
			);
			queueToDownstream(bridge, message);
			return;
		}
		if (value instanceof Blob) {
			void value
				.arrayBuffer()
				.then((buffer) => {
					recordBandwidth(
						{ siteId: bridge.siteId, ip: bridge.clientIp, countryCode: bridge.countryCode, protocol: "websocket" },
						{ upstreamReceivedBytes: buffer.byteLength },
					);
					queueToDownstream(bridge, buffer);
				})
				.catch(() => closeBridge(bridge, 1011, "Unable to read upstream WebSocket message", "proxy"));
		}
	});
	bridge.upstream.addEventListener("close", (event: CloseEvent) => {
		closeBridge(bridge, downstreamCloseCode(event.code), event.reason || "WebSocket origin closed", "upstream");
	});
	bridge.upstream.addEventListener("error", () => {
		closeBridge(bridge, 1011, "WebSocket origin error", "upstream");
	});
}

export function selectedProtocolHeaders(upstream: Pick<WebSocket, "protocol">): HeadersInit | undefined {
	return upstream.protocol ? new Headers({ "sec-websocket-protocol": upstream.protocol }) : undefined;
}

function scheduleSessionExpiry(bridge: WebSocketBridgeData): void {
	if (bridge.closed || bridge.sessionExpiresAt === null) return;
	const remaining = bridge.sessionExpiresAt - Date.now();
	if (remaining <= 0) {
		closeBridge(bridge, 4001, "BurrowGate session expired", "proxy");
		return;
	}

	// JavaScript timers are commonly limited to a signed 32-bit delay. Re-arm
	// long sessions in chunks so a large configured TTL cannot overflow.
	bridge.sessionExpiryTimer = setTimeout(() => scheduleSessionExpiry(bridge), Math.min(remaining, 2_147_000_000));
}

export async function handleWebSocketUpgrade(
	request: Request,
	server: WebSocketUpgradeServer,
	transport: RequestTransport = new URL(request.url).protocol === "https:" ? "https" : "http",
): Promise<Response | undefined> {
	const started = performance.now();
	const incomingUrl = new URL(request.url);
	if (incomingUrl.pathname.startsWith("/_burrowgate/")) {
		return jsonResponse({ error: "No BurrowGate control-plane WebSocket is registered for this path" }, 404);
	}
	const host = normalizeHost(requestHost(request));
	const site = await resolveSiteForHost(host);
	if (!site) return jsonResponse({ error: `No BurrowGate site is configured for ${host}` }, 421);

	const ip = await clientIpForUpgrade(request, server, site.ip_extraction_preset ?? "direct");
	const url = incomingUrl;
	const requestId = resolveRequestId(request);
	const bot = identifyBot(request, ip);
	const eventBase: {
		siteId: string;
		ip: string;
		method: string;
		path: string;
		requestId: string;
		countryCode?: string | null;
		asn?: number | null;
		asnOrg?: string | null;
		botId?: string | null;
		botName?: string | null;
		botCategory?: string | null;
		botVerified?: boolean | null;
		networkPrivacy?: string[] | null;
		crowdsec?: CrowdSecEventDetail | null;
		protectionStatus?: ManagedProtectionStatus | null;
		protectionRuleId?: string | null;
		protectionCategory?: string | null;
		protectionSeverity?: ManagedProtectionSeverity | null;
		protectionRulesetId?: string | null;
		protectionRulesetVersion?: string | null;
		protectionMatches?: ManagedProtectionMatch[] | null;
	} = {
		siteId: site.id,
		ip,
		method: request.method,
		path: url.pathname + url.search,
		requestId,
		...(bot ? { botId: bot.id, botName: bot.name, botCategory: bot.category, botVerified: bot.verified } : {}),
	};

	if (!config.websocket.enabled) {
		await recordEvent({ ...eventBase, sessionId: null, status: 501, decision: "websocket-disabled", latencyMs: Math.round(performance.now() - started) });
		return siteErrorResponse(site, request, {
			status: 501,
			code: "websocket_disabled",
			error: "WebSocket proxying is disabled",
			clientIp: ip,
			reason: "This BurrowGate instance is not configured to proxy WebSocket connections.",
		});
	}

	if (transport === "http" && config.https.enabled) {
		const tlsSettings = await repository.ensureTlsSettings(site.id);
		if (tlsSettings.force_https === 1 && tlsSettings.mode !== "disabled") {
			const certificate = await repository.certificateBySite(site.id);
			if (certificate?.status === "active" && Number(certificate.expires_at ?? 0) > Date.now()) {
				const port = config.https.publicPort === 443 ? "" : `:${config.https.publicPort}`;
				const location = `https://${siteHostname(site)}${port}${url.pathname}${url.search}`;
				return new Response(null, { status: 308, headers: { location, "cache-control": "no-store" } });
			}
		}
	}

	if (originHealthManager.isMaintenanceMode(site.id)) {
		await recordEvent({
			...eventBase,
			sessionId: null,
			status: 503,
			decision: "origin-unhealthy",
			latencyMs: Math.round(performance.now() - started),
		});
		return siteErrorResponse(
			site,
			request,
			{
				status: 503,
				code: "origin_unhealthy",
				error: "Protected origin is temporarily unavailable",
				clientIp: ip,
				reason: "BurrowGate is online, but the configured origin did not pass its health checks.",
				retryAfterSeconds: Number(site.health_check_interval_seconds ?? 10),
			},
			{ "retry-after": String(site.health_check_interval_seconds ?? 10), "x-burrowgate-error-code": "origin_unhealthy" },
		);
	}

	const route = await resolveRoutePolicy(site, request.method, url.pathname);
	const ipRule = await resolveNetworkDecision(site, route.policy, ip);
	eventBase.countryCode = ipRule.countryCode;
	eventBase.asn = ipRule.asn;
	eventBase.asnOrg = ipRule.asnOrg;
	const networkPrivacyPolicy = resolvedNetworkPrivacyPolicy(site, route.policy);
	const networkPrivacy = identifyNetworkPrivacy(ip, ipRule.asn, networkPrivacyPolicy);
	if (networkPrivacy) eventBase.networkPrivacy = networkPrivacy.categories;
	if (ipRule.action === "block") {
		await recordEvent({ ...eventBase, sessionId: null, status: 403, decision: "blocked", latencyMs: Math.round(performance.now() - started) });
		const retryAfterSeconds = ipRule.expiresAt ? Math.max(1, Math.ceil((ipRule.expiresAt - Date.now()) / 1_000)) : null;
		const baseReason = ipRule.reason || "This request was blocked by network policy.";
		return siteErrorResponse(
			site,
			request,
			{
				status: 403,
				code: "network_blocked",
				error: "Access blocked by BurrowGate",
				clientIp: ip,
				routePolicy: route.policy?.name,
				reason: ipRule.expiresAt ? `${baseReason} This IP address will be automatically unblocked at ${formatBanExpiry(ipRule.expiresAt)}.` : baseReason,
				...(retryAfterSeconds !== null ? { retryAfterSeconds } : {}),
			},
			retryAfterSeconds !== null ? { "retry-after": String(retryAfterSeconds) } : undefined,
		);
	}

	if (route.ambiguousPath) {
		await recordEvent({ ...eventBase, sessionId: null, status: 400, decision: "blocked", latencyMs: Math.round(performance.now() - started) });
		return siteErrorResponse(
			site,
			request,
			{
				status: 400,
				code: "ambiguous_path",
				error: "Ambiguous request path",
				clientIp: ip,
				reason: "The path can be read in more than one way, and the readings select different route policies.",
			},
			{ "x-burrowgate-error-code": "ambiguous_path" },
		);
	}

	if (route.websocket.mode === "deny") {
		await recordEvent({
			...eventBase,
			sessionId: null,
			status: 403,
			decision: "websocket-policy-denied",
			latencyMs: Math.round(performance.now() - started),
		});
		return siteErrorResponse(site, request, {
			status: 403,
			code: "websocket_not_allowed",
			error: "WebSocket connections are not allowed for this route",
			clientIp: ip,
			routePolicy: route.policy?.name,
			reason: route.policy?.name ? `WebSocket access is denied by route policy ${route.policy.name}.` : "WebSocket access is disabled for this site.",
		});
	}
	const privacyBlock = blockedNetworkPrivacyCategory(networkPrivacy, networkPrivacyPolicy);
	if (privacyBlock && !networkPrivacyBlockIsBypassed(ipRule.source, ipRule.action)) {
		await recordEvent({ ...eventBase, sessionId: null, status: 403, decision: "privacy-blocked", latencyMs: Math.round(performance.now() - started) });
		return siteErrorResponse(
			site,
			request,
			{
				status: 403,
				code: "network_privacy_blocked",
				error: "Network category blocked by BurrowGate",
				clientIp: ip,
				routePolicy: route.policy?.name,
				reason: `This request was classified as ${networkPrivacyCategoryLabel(privacyBlock)} and blocked by network privacy policy.`,
			},
			{ "x-burrowgate-error-code": "network_privacy_blocked" },
		);
	}

	const crowdSec = evaluateCrowdSec(ip, ipRule.countryCode, ipRule.asn, resolvedCrowdSecPolicy(site, route.policy), ipRule.source, ipRule.action);
	if (crowdSec.decision) eventBase.crowdsec = crowdSecEventDetail(crowdSec);
	if (crowdSec.enforcement === "block" && crowdSec.decision) {
		await recordEvent({ ...eventBase, sessionId: null, status: 403, decision: "crowdsec-blocked", latencyMs: Math.round(performance.now() - started) });
		const retryAfterSeconds = crowdSec.decision.expiresAt ? Math.max(1, Math.ceil((crowdSec.decision.expiresAt - Date.now()) / 1_000)) : null;
		const baseReason = crowdSecReason(crowdSec.decision);
		return siteErrorResponse(
			site,
			request,
			{
				status: 403,
				code: "crowdsec_blocked",
				error: "Access blocked by BurrowGate",
				clientIp: ip,
				routePolicy: route.policy?.name,
				reason: crowdSec.decision.expiresAt ? `${baseReason} This decision expires at ${formatBanExpiry(crowdSec.decision.expiresAt)}.` : baseReason,
				...(retryAfterSeconds !== null ? { retryAfterSeconds } : {}),
			},
			{
				"x-burrowgate-error-code": "crowdsec_blocked",
				...(retryAfterSeconds !== null ? { "retry-after": String(retryAfterSeconds) } : {}),
			},
		);
	}

	if (botIsBlocked(bot, site, route.policy)) {
		await recordEvent({ ...eventBase, sessionId: null, status: 403, decision: "bot-blocked", latencyMs: Math.round(performance.now() - started) });
		return siteErrorResponse(
			site,
			request,
			{
				status: 403,
				code: "bot_blocked",
				error: "Automated crawler blocked by BurrowGate",
				clientIp: ip,
				routePolicy: route.policy?.name,
				reason: `${bot?.name ?? "This bot"} is blocked by bot policy.`,
			},
			{ "x-burrowgate-error-code": "bot_blocked" },
		);
	}

	if (route.accessMode === "block") {
		await recordEvent({ ...eventBase, sessionId: null, status: 403, decision: "route-blocked", latencyMs: Math.round(performance.now() - started) });
		return siteErrorResponse(site, request, {
			status: 403,
			code: "route_blocked",
			error: "This WebSocket route is blocked by BurrowGate",
			clientIp: ip,
			routePolicy: route.policy?.name,
			reason: route.policy?.name ? `Blocked by route policy ${route.policy.name}.` : "This WebSocket route is not available.",
		});
	}
	const limitViolation = requestLimitViolation(request, route.http.limits, route.http.blockedMultipartFields);
	if (limitViolation) {
		await recordEvent({
			...eventBase,
			sessionId: null,
			status: limitViolation.status,
			decision: "request-limited",
			latencyMs: Math.round(performance.now() - started),
		});
		return siteErrorResponse(site, request, {
			status: limitViolation.status,
			code: limitViolation.code,
			error: "Request limit exceeded",
			clientIp: ip,
			routePolicy: route.policy?.name,
			reason: limitViolation.message,
		});
	}
	const protection = await inspectManagedRequest(request, route.http.protection);
	if (protection.status !== "disabled") {
		eventBase.protectionStatus = protection.status;
		eventBase.protectionRuleId = protection.primaryMatch?.ruleId ?? null;
		eventBase.protectionCategory = protection.primaryMatch?.category ?? null;
		eventBase.protectionSeverity = protection.primaryMatch?.severity ?? null;
		eventBase.protectionRulesetId = protection.rulesetId;
		eventBase.protectionRulesetVersion = protection.rulesetVersion;
		eventBase.protectionMatches = protection.matches;
	}
	if (protection.status === "blocked") {
		const ban = protection.primaryMatch ? await banIpForProtectionMatch(site, ip, protection.primaryMatch, route.http.banDurations) : null;
		await recordEvent({
			...eventBase,
			sessionId: null,
			status: 403,
			decision: "managed-protection-blocked",
			latencyMs: Math.round(performance.now() - started),
		});
		const retryAfterSeconds = ban?.expires_at ? Math.max(1, Math.ceil((ban.expires_at - Date.now()) / 1_000)) : null;
		const baseReason = "The WebSocket handshake matched a managed request-protection rule.";
		return siteErrorResponse(
			site,
			request,
			{
				status: 403,
				code: "managed_request_blocked",
				error: "WebSocket request blocked by BurrowGate",
				clientIp: ip,
				routePolicy: route.policy?.name,
				reason: ban?.expires_at ? `${baseReason} This IP address will be automatically unblocked at ${formatBanExpiry(ban.expires_at)}.` : baseReason,
				...(retryAfterSeconds !== null ? { retryAfterSeconds } : {}),
			},
			retryAfterSeconds !== null ? { "retry-after": String(retryAfterSeconds) } : undefined,
		);
	}
	const accessSettings = await accessSettingsForSite(site.id);
	const accessAuthenticationEnabled = accessSettings.enabled === 1;

	const crowdSecChallenge = crowdSec.enforcement === "challenge";
	const needsSession =
		accessAuthenticationEnabled ||
		route.accessMode === "challenge" ||
		ipRule.action === "challenge" ||
		crowdSecChallenge ||
		route.policy?.rate_limit_key_mode === "session-or-ip" ||
		site.load_balancing_affinity !== 0;
	const candidateSession = needsSession ? await findAccessSession(request, site, ip) : null;

	const effectiveAccess = crowdSecChallenge
		? "challenge"
		: ipRule.action === "allow"
			? "bypass"
			: ipRule.action === "challenge"
				? "challenge"
				: route.accessMode;
	const session = effectiveAccess === "challenge" || accessAuthenticationEnabled ? candidateSession : null;
	if ((effectiveAccess === "challenge" || accessAuthenticationEnabled) && !session) {
		const flow = await createFlow(site, url.pathname + url.search, ip, await userAgentHash(request), route.challengePolicy);
		const verificationUrl = `/_burrowgate/verify?flow=${encodeURIComponent(flow.id)}`;
		await recordEvent({ ...eventBase, sessionId: null, status: 428, decision: "challenge-required", latencyMs: Math.round(performance.now() - started) });
		const headers = new Headers();
		headers.set("burrowgate-verification", verificationUrl);
		return siteErrorResponse(
			site,
			request,
			{
				status: 428,
				code: "verification_required",
				error: "Verification is required before opening this WebSocket",
				clientIp: ip,
				routePolicy: route.policy?.name,
				reason: "Complete verification before opening this WebSocket again.",
				verificationUrl,
			},
			headers,
		);
	}

	const accessUser = accessAuthenticationEnabled ? await authenticatedAccessUser(site.id, session) : null;
	if (accessAuthenticationEnabled && !accessUser) {
		const loginUrl = `/_burrowgate/access/login?return=${encodeURIComponent(url.pathname + url.search)}`;
		await recordEvent({
			...eventBase,
			sessionId: session?.id ?? null,
			status: 428,
			decision: "access-login-required",
			latencyMs: Math.round(performance.now() - started),
		});
		return siteErrorResponse(
			site,
			request,
			{
				status: 428,
				code: "access_login_required",
				error: "Sign-in is required before opening this WebSocket",
				clientIp: ip,
				routePolicy: route.policy?.name,
				reason: "Complete BurrowGate sign-in before opening this WebSocket again.",
				verificationUrl: loginUrl,
			},
			{ "burrowgate-login": loginUrl },
		);
	}

	const rateLimit = await applyRouteRateLimit(route.policy, request, ip, candidateSession);
	if (rateLimit.limited) {
		await recordEvent({
			...eventBase,
			sessionId: candidateSession?.id ?? null,
			status: 429,
			decision: "rate-limited",
			latencyMs: Math.round(performance.now() - started),
		});
		return siteErrorResponse(
			site,
			request,
			{
				status: 429,
				code: "rate_limited",
				error: "Too many requests",
				clientIp: ip,
				routePolicy: route.policy?.name,
				reason: "The WebSocket connection rate limit was exceeded.",
				retryAfterSeconds: rateLimit.retryAfterSeconds,
			},
			rateLimit.headers,
		);
	}

	const accessStatus: OriginAccessStatus = accessAuthenticationEnabled
		? "verified"
		: ipRule.action === "allow"
			? "allowlisted"
			: effectiveAccess === "bypass"
				? "bypass"
				: "verified";
	let selectedOrigin = await loadBalancer.selectOrigin(site, candidateSession, ip);
	if (selectedOrigin?.origin_type === "static") {
		selectedOrigin = await loadBalancer.selectOrigin(site, candidateSession, ip, { excludeOriginIds: new Set([selectedOrigin.id]) });
		if (selectedOrigin?.origin_type === "static") selectedOrigin = null;
	}
	if (!selectedOrigin) {
		await recordEvent({
			...eventBase,
			sessionId: session?.id ?? null,
			status: 503,
			decision: "origin-pool-unavailable",
			latencyMs: Math.round(performance.now() - started),
		});
		return siteErrorResponse(site, request, {
			status: 503,
			code: "origin_pool_unavailable",
			error: "No WebSocket origin is available",
			clientIp: ip,
			reason: "Every configured origin is unhealthy, disabled, draining, or serves static files.",
			retryAfterSeconds: Number(site.health_check_interval_seconds ?? 10),
		});
	}
	let target = websocketUpstreamUrl(site, request, selectedOrigin.origin_url);
	// Signed per target: each origin may have its own path prefix
	const headersFor = (upstreamTarget: URL) =>
		websocketUpstreamHeaders(
			request,
			site,
			ip,
			session,
			accessStatus,
			transport,
			accessUser?.username ?? null,
			accessSettings.send_username_to_upstream === 1,
			eventBase.countryCode ?? null,
			upstreamTarget,
		);
	try {
		const headers = await headersFor(target);
		let upstream: WebSocket;
		try {
			upstream = await openUpstreamWebSocket(target, headers, request, route.websocket.connectTimeoutMs, selectedOrigin);
			if (loadBalancer.clearPassiveFailure(selectedOrigin.id)) {
				Logger.info("Origin recovered from a passive WebSocket connection failure", {
					requestId: eventBase.requestId,
					siteId: site.id,
					siteName: site.name,
					originId: selectedOrigin.id,
					originName: selectedOrigin.name,
				});
			}
		} catch (firstError) {
			if (!isWebSocketOriginTransportFailure(firstError)) throw firstError;
			const failedOrigin = selectedOrigin;
			const newlyQuarantined = loadBalancer.reportPassiveFailure(failedOrigin.id);
			const replacement = await loadBalancer.selectOrigin(site, candidateSession, ip, { excludeOriginIds: new Set([failedOrigin.id]) });
			if (!replacement || replacement.origin_type === "static") throw firstError;
			if (newlyQuarantined) {
				Logger.warn("WebSocket origin connection failed; retrying another origin", {
					error: firstError,
					requestId: eventBase.requestId,
					siteId: site.id,
					siteName: site.name,
					failedOriginId: failedOrigin.id,
					failedOriginName: failedOrigin.name,
					replacementOriginId: replacement.id,
					replacementOriginName: replacement.name,
				});
			}
			selectedOrigin = replacement;
			target = websocketUpstreamUrl(site, request, selectedOrigin.origin_url);
			upstream = await openUpstreamWebSocket(target, await headersFor(target), request, route.websocket.connectTimeoutMs, selectedOrigin);
			loadBalancer.clearPassiveFailure(selectedOrigin.id);
			Logger.info("WebSocket origin failover succeeded", {
				requestId: eventBase.requestId,
				siteId: site.id,
				siteName: site.name,
				failedOriginId: failedOrigin.id,
				replacementOriginId: selectedOrigin.id,
				replacementOriginName: selectedOrigin.name,
			});
		}
		const offeredProtocols = offeredWebSocketProtocols(request);
		if (offeredProtocols.length > 0 && !upstream.protocol) {
			try {
				upstream.close(1000, "Upstream did not select a WebSocket subprotocol");
			} catch {}
			throw new Error(`WebSocket origin ${target.host} did not select any offered subprotocol`);
		}
		if (upstream.protocol && !offeredProtocols.includes(upstream.protocol)) {
			try {
				upstream.close(1002, "Invalid upstream WebSocket subprotocol");
			} catch {}
			throw new Error(`WebSocket origin selected an unoffered subprotocol: ${upstream.protocol}`);
		}

		const bridge: WebSocketBridgeData = {
			id: crypto.randomUUID(),
			site,
			siteId: site.id,
			sessionId: session?.id ?? null,
			clientIp: ip,
			countryCode: eventBase.countryCode ?? null,
			targetUrl: target.toString(),
			openedAt: Date.now(),
			upstream,
			downstream: null,
			preOpenQueue: [],
			preOpenQueueBytes: 0,
			closed: false,
			sessionExpiresAt: session?.expires_at ?? null,
			sessionExpiryTimer: null,
			idleTimer: null,
			websocketPolicy: route.websocket,
			bandwidthLimit: route.http.bandwidthLimit,
		};
		attachWebSocketSpeedLimits(bridge, ipRule.action === "allow" && ipRule.source === "ip-rule" ? null : speedLimitersFor(route.http.speedLimit, ip));
		attachUpstreamBridgeEvents(bridge);

		const upgradeHeaders = new Headers(rateLimit.headers);
		if (accessUser && session && accessSettings.send_username_to_upstream === 1) {
			for (const cookie of await accessIdentitySetCookies(request, site, session, accessUser.username)) upgradeHeaders.append("set-cookie", cookie);
		} else if (accessIdentityCookieNames.some((name) => request.headers.get("cookie")?.includes(`${name}=`))) {
			for (const cookie of clearAccessIdentityCookies(request)) upgradeHeaders.append("set-cookie", cookie);
		}
		if (upstream.protocol) upgradeHeaders.set("sec-websocket-protocol", upstream.protocol);
		upgradeHeaders.set("x-burrowgate-request-id", eventBase.requestId);
		const upgraded = server.upgrade(request, { data: bridge, headers: upgradeHeaders });
		if (!upgraded) {
			closeBridge(bridge, 1011, "BurrowGate could not upgrade the downstream connection", "proxy");
			await recordEvent({
				...eventBase,
				sessionId: session?.id ?? null,
				status: 400,
				decision: "websocket-upgrade-failed",
				originId: selectedOrigin.id,
				latencyMs: Math.round(performance.now() - started),
			});
			return siteErrorResponse(
				site,
				request,
				{
					status: 400,
					code: "websocket_upgrade_invalid",
					error: "Invalid WebSocket upgrade request",
					clientIp: ip,
					routePolicy: route.policy?.name,
					reason: "The downstream connection could not be upgraded to WebSocket.",
				},
				rateLimit.headers,
			);
		}

		const decision = accessUser
			? "websocket-authenticated"
			: accessStatus === "allowlisted"
				? "websocket-allowlisted"
				: accessStatus === "bypass"
					? "websocket-unprotected"
					: "websocket-proxied";
		await recordEvent({
			...eventBase,
			sessionId: session?.id ?? null,
			status: 101,
			decision,
			originId: selectedOrigin.id,
			latencyMs: Math.round(performance.now() - started),
		});
		return undefined;
	} catch (error) {
		if (isWebSocketOriginTransportFailure(error)) loadBalancer.reportPassiveFailure(selectedOrigin.id);
		await recordEvent({
			...eventBase,
			sessionId: session?.id ?? null,
			status: 502,
			decision: "websocket-origin-error",
			originId: selectedOrigin.id,
			latencyMs: Math.round(performance.now() - started),
		});
		const level = error instanceof WebSocketOriginConnectionError && error.failureKind !== "transport" ? "warn" : "error";
		Logger[level]("WebSocket proxy request failed", {
			error,
			requestId: eventBase.requestId,
			siteId: site.id,
			siteName: site.name,
			originId: selectedOrigin.id,
			originName: selectedOrigin.name,
			targetUrl: target.toString(),
			latencyMs: Math.round(performance.now() - started),
		});
		return siteErrorResponse(
			site,
			request,
			{
				status: 502,
				code: "websocket_origin_unavailable",
				error: "Protected WebSocket origin is unavailable",
				clientIp: ip,
				routePolicy: route.policy?.name,
				reason: "BurrowGate could not connect to the configured WebSocket origin.",
			},
			rateLimit.headers,
		);
	}
}

export const websocketProxyHandler: Bun.WebSocketHandler<WebSocketBridgeData> = {
	data: {} as WebSocketBridgeData,
	idleTimeout: config.websocket.idleTimeoutSeconds,
	maxPayloadLength: config.websocket.maxPayloadBytes,
	backpressureLimit: config.websocket.backpressureLimitBytes,
	closeOnBackpressureLimit: true,
	sendPings: true,
	perMessageDeflate: true,

	open(ws) {
		const bridge = ws.data;
		bridge.downstream = ws;
		if (bridge.closed || bridge.upstream.readyState !== WebSocket.OPEN) {
			ws.close(1011, "WebSocket origin is no longer available");
			return;
		}
		flushPreOpenQueue(bridge);
		scheduleSessionExpiry(bridge);
		touchBridgeActivity(bridge);
	},

	message(ws, message) {
		const bridge = ws.data;
		if (bridge.closed || bridge.upstream.readyState !== WebSocket.OPEN) {
			closeBridge(bridge, 1011, "WebSocket origin is unavailable", "proxy");
			return;
		}
		const size = messageByteLength(message);
		if (size > bridge.websocketPolicy.maxPayloadBytes) {
			closeBridge(bridge, 1009, "WebSocket message exceeds the configured limit", "proxy");
			return;
		}
		touchBridgeActivity(bridge);
		recordBandwidth({ siteId: bridge.siteId, ip: bridge.clientIp, countryCode: bridge.countryCode, protocol: "websocket" }, { clientReceivedBytes: size });
		recordBandwidthLimitBytes(bridge.bandwidthLimit, bridge.site, bridge.clientIp, size);
		if (bridge.upstreamPace) bridge.upstreamPace.push(typeof message === "string" ? message : new Uint8Array(message), size);
		else forwardToUpstream(bridge, message);
	},

	close(ws, code, reason) {
		closeBridge(ws.data, code, reason || "WebSocket client closed", "downstream");
	},

	drain(ws) {
		flushPreOpenQueue(ws.data);
	},
};

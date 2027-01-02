import { config, dashboardCookieNames, requestTransport, visitorCookieNames, type RequestTransport } from "../config.ts";
import type { AccessSessionRecord, SiteOriginRecord, SiteRecord } from "../types.ts";

export type OriginAccessStatus = "verified" | "allowlisted" | "bypass";
import { removeCookieFromHeader, setCookieInHeader } from "../utils/cookies.ts";
import { hmacSha256Hex } from "../utils/crypto.ts";
import { copyProxyHeaders, requestHost } from "../utils/http.ts";
import { resolveRequestId, siteErrorResponse } from "./error-response-service.ts";
import { UNKNOWN_COUNTRY_CODE } from "./geoip-service.ts";
import { accessIdentityCookieNames, accessIdentityCookieValues } from "./access-list-service.ts";
import { meteredBody, recordBandwidth, type BandwidthContext } from "./bandwidth-service.ts";
import { recordBandwidthLimitBytes } from "./bandwidth-limit-service.ts";
import { captureBufferedBody, tapBodyForCapture, type CapturedBody } from "./body-capture-service.ts";
import {
	applyCorsResponseHeaders,
	applyHeaderPolicy,
	isBodyCaptureActive,
	resolveHttpPolicy,
	type RequestLimitViolation,
	type ResolvedHttpPolicy,
} from "./http-policy-service.ts";
import { FormBodyInspector } from "./request-input-inspector.ts";
import { currentConnectionControl, type ConnectionControl } from "./connection-control-service.ts";
import { guardResponseBody, readBodyWithinDeadline, RequestBodyTimeoutError, UploadDeadline } from "./transfer-timeout-service.ts";
import { outboundFetchProtocolOption } from "./site-service.ts";
import { originMtlsFetchOptions } from "./origin-mtls-service.ts";
import { tunnelService } from "./tunnel-service.ts";
import { paceDelay, paceSliceBytes, paceWait, type SpeedLimiters } from "./speed-limit-service.ts";
import type { RateLimiter } from "../tunnel/throttle.ts";
import { rememberOriginResponse } from "./static-cache-service.ts";
import { ORIGIN_USER_HEADER, ORIGIN_USER_SIGNATURE_HEADER, verifiedOriginUser } from "./origin-user-service.ts";
import { authorizationIsLegacyAccessApiToken, requestCarriesAccessApiToken } from "./api-token-service.ts";

// Buffer ordinary forms and API payloads so Bun can derive an exact upstream
// Content-Length even after the incoming body has passed through the proxy.
// Larger uploads keep streaming to avoid unbounded per-request memory use.
const FIXED_LENGTH_BODY_BUFFER_LIMIT = 1 * 1_024 * 1_024;

export class RequestBodyTooLargeError extends Error {
	constructor(readonly maximumBytes: number) {
		super(`Request body exceeds the configured limit of ${maximumBytes} bytes`);
		this.name = "RequestBodyTooLargeError";
	}
}

/** A form body broke a structural input limit (field count, parts, nesting, blocked field). */
export class RequestInputRejectedError extends Error {
	constructor(readonly violation: RequestLimitViolation) {
		super(violation.message);
		this.name = "RequestInputRejectedError";
	}
}

export function upstreamUrl(site: SiteRecord, request: Request): URL {
	return upstreamUrlForOrigin(site.origin_url, request);
}

export function upstreamUrlForOrigin(originUrl: string, request: Request): URL {
	const incoming = new URL(request.url);
	const base = new URL(originUrl);
	const prefix = base.pathname.endsWith("/") ? base.pathname.slice(0, -1) : base.pathname;

	base.pathname = `${prefix}${incoming.pathname}` || "/";
	base.search = incoming.search;
	return base;
}

/**
 * Build the request headers sent to the protected origin.
 *
 * BurrowGate removes client-controlled forwarding headers and replaces them
 * with values derived from the actual incoming request. It also makes the
 * accepted response encodings explicit. Bun fetch() otherwise supplies its own
 * Accept-Encoding header when one is absent, which could make the origin send
 * an encoding that the downstream client never advertised.
 *
 * `target` is the URL the request is sent to. The signatures cover its path and
 * query (what the origin actually receives), so an origin URL with a path
 * prefix can still be verified. It defaults to the incoming request URL.
 */
export async function upstreamHeaders(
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
	const headers = copyProxyHeaders(request.headers);

	headers.delete("forwarded");
	headers.delete("x-forwarded-for");
	headers.delete("x-forwarded-host");
	headers.delete("x-forwarded-port");
	headers.delete("x-forwarded-proto");
	headers.delete("x-forwarded-protocol");
	headers.delete("x-real-ip");

	let cookie = headers.get("cookie");
	for (const name of visitorCookieNames) cookie = removeCookieFromHeader(cookie, name);
	for (const name of accessIdentityCookieNames) cookie = removeCookieFromHeader(cookie, name);
	for (const name of dashboardCookieNames) cookie = removeCookieFromHeader(cookie, name);
	if (sendUsernameToUpstream && authenticatedUsername && session) {
		const identity = await accessIdentityCookieValues(site, session, authenticatedUsername);
		cookie = setCookieInHeader(cookie, accessIdentityCookieNames[0], identity.username);
		cookie = setCookieInHeader(cookie, accessIdentityCookieNames[1], identity.signature);
	}
	if (cookie) headers.set("cookie", cookie);
	else headers.delete("cookie");

	// BurrowGate credentials authenticate the edge or admin API and must never be disclosed to a
	// protected origin. The route boundary rejects admin/monitoring tokens before proxying.
	const authorization = headers.get("authorization") ?? "";
	if (
		authorization.startsWith("Burrow ") ||
		/^Bearer\s+bg(?:at|ro|al)_/i.test(authorization) ||
		requestCarriesAccessApiToken(request) ||
		(await authorizationIsLegacyAccessApiToken(authorization))
	)
		headers.delete("authorization");
	headers.delete("x-burrow-token");
	// Identity assertions are owned by BurrowGate. Never allow a client to
	// provide or override them, even when identity forwarding is disabled.
	headers.delete("x-burrowgate-authenticated-user");
	headers.delete("x-burrowgate-identity-signature");

	const acceptedEncoding = request.headers.get("accept-encoding");
	headers.set("accept-encoding", acceptedEncoding?.trim() || "identity");

	const externalTransport = transport ?? requestTransport(request);
	const externalHost = requestHost(request);
	let externalPort = externalTransport === "https" ? "443" : "80";
	try {
		externalPort = new URL(`${externalTransport}://${externalHost}`).port || externalPort;
	} catch {
		// The site resolver validates request hosts before proxying. Retain the
		// transport's default port if a custom caller supplies an invalid host.
	}
	headers.set("host", externalHost);
	headers.set("x-real-ip", ip);
	headers.set("x-forwarded-for", ip);
	headers.set("x-forwarded-host", externalHost);
	headers.set("x-forwarded-port", externalPort);
	headers.set("x-forwarded-proto", externalTransport);
	headers.set("x-forwarded-protocol", externalTransport);
	headers.set("x-burrowgate-request-id", resolveRequestId(request));

	const timestamp = Math.floor(Date.now() / 1_000).toString();
	const sessionId = session?.id ?? accessStatus;
	const country = countryCode ?? UNKNOWN_COUNTRY_CODE;
	const signedPath = target.pathname + target.search;
	const canonical = [request.method, signedPath, sessionId, ip, country, timestamp].join("\n");

	headers.set("x-burrowgate-verified", accessStatus === "bypass" ? "false" : "true");
	headers.set("x-burrowgate-access-mode", accessStatus);
	headers.set("x-burrowgate-session-id", sessionId);
	headers.set("x-burrowgate-client-ip", ip);
	headers.set("x-burrowgate-country", country);
	headers.set("x-burrowgate-timestamp", timestamp);
	headers.set("x-burrowgate-signature", await hmacSha256Hex(site.origin_signing_secret, canonical));
	if (sendUsernameToUpstream && authenticatedUsername) {
		const identityCanonical = [request.method, signedPath, sessionId, ip, country, timestamp, authenticatedUsername].join("\n");
		headers.set("x-burrowgate-authenticated-user", authenticatedUsername);
		headers.set("x-burrowgate-identity-signature", await hmacSha256Hex(site.origin_signing_secret, identityCanonical));
	}

	return headers;
}

function downstreamHeaders(response: Response, target: URL, incoming: URL, transport: RequestTransport): Headers {
	const headers = copyProxyHeaders(response.headers);
	headers.delete(ORIGIN_USER_HEADER);
	headers.delete(ORIGIN_USER_SIGNATURE_HEADER);

	// Headers iteration can combine Set-Cookie values. Re-add them through Bun's
	// getSetCookie() extension so each cookie remains a separate response header.
	headers.delete("set-cookie");
	const getSetCookie = (
		response.headers as Headers & {
			getSetCookie?: () => string[];
		}
	).getSetCookie;

	for (const value of getSetCookie?.call(response.headers) ?? []) {
		headers.append("set-cookie", value);
	}

	const location = headers.get("location");
	if (location) {
		try {
			const parsed = new URL(location, target);
			if (parsed.host === target.host) {
				parsed.protocol = `${transport}:`;
				parsed.host = incoming.host;
				parsed.port = incoming.port;
				headers.set("location", parsed.toString());
			}
		} catch {
			// Preserve malformed or non-URL Location values exactly as received.
		}
	}

	return headers;
}

interface UpstreamRequestBody {
	body: RequestInit["body"];
	bufferedBytes: number;
	limitState: { exceeded: boolean; rejection: RequestInputRejectedError | null; timedOut: boolean; stop: () => void };
	capturedRequestBody: Promise<CapturedBody | null>;
}

async function upstreamRequestBody(
	request: Request,
	headers: Headers,
	bandwidth: BandwidthContext,
	site: SiteRecord,
	ip: string,
	bandwidthLimit: ResolvedHttpPolicy["bandwidthLimit"],
	maxBodyBytes: number,
	captureMaxBytes: number,
	captureContentTypes: readonly string[],
	inspector: FormBodyInspector | null,
	control: ConnectionControl | null,
	onUploaded: () => void,
	uploadLimiters: readonly RateLimiter[] = [],
): Promise<UpstreamRequestBody> {
	const limitState: UpstreamRequestBody["limitState"] = { exceeded: false, rejection: null, timedOut: false, stop: () => {} };
	if (["GET", "HEAD"].includes(request.method) || !request.body) {
		onUploaded();
		return { body: null, bufferedBytes: 0, limitState, capturedRequestBody: Promise.resolve(null) };
	}

	const contentType = request.headers.get("content-type");
	const contentEncoding = request.headers.get("content-encoding");
	const rawContentLength = request.headers.get("content-length");
	const contentLength = rawContentLength === null ? null : Number(rawContentLength);
	if (contentLength !== null && Number.isSafeInteger(contentLength) && contentLength >= 0 && contentLength <= FIXED_LENGTH_BODY_BUFFER_LIMIT) {
		const body = await readBodyWithinDeadline(request, contentLength, control);
		if (maxBodyBytes > 0 && body.byteLength > maxBodyBytes) {
			recordBandwidth(bandwidth, { clientReceivedBytes: body.byteLength });
			recordBandwidthLimitBytes(bandwidthLimit, site, ip, body.byteLength);
			throw new RequestBodyTooLargeError(maxBodyBytes);
		}
		const violation = inspector?.push(body);
		if (violation) {
			recordBandwidth(bandwidth, { clientReceivedBytes: body.byteLength });
			recordBandwidthLimitBytes(bandwidthLimit, site, ip, body.byteLength);
			throw new RequestInputRejectedError(violation);
		}
		headers.set("content-length", String(body.byteLength));
		const wait = paceDelay(uploadLimiters, body.byteLength);
		if (wait > 0) await paceWait(wait);
		onUploaded();
		return {
			body,
			bufferedBytes: body.byteLength,
			limitState,
			capturedRequestBody: captureBufferedBody(body, contentType, captureMaxBytes, contentEncoding, captureContentTypes),
		};
	}

	let receivedBytes = 0;
	let deadline: UploadDeadline | null = null;
	limitState.stop = () => deadline?.stop();
	const limited = request.body.pipeThrough(
		new TransformStream<Uint8Array, Uint8Array>({
			start(controller) {
				deadline = new UploadDeadline(() => {
					limitState.timedOut = true;
					control?.abort();
					controller.error(new RequestBodyTimeoutError());
				});
			},
			async transform(chunk, controller) {
				deadline?.received(chunk.byteLength);
				receivedBytes += chunk.byteLength;
				recordBandwidth(bandwidth, { clientReceivedBytes: chunk.byteLength });
				recordBandwidthLimitBytes(bandwidthLimit, site, ip, chunk.byteLength);
				if (maxBodyBytes > 0 && receivedBytes > maxBodyBytes) {
					limitState.exceeded = true;
					controller.error(new RequestBodyTooLargeError(maxBodyBytes));
					return;
				}
				// Inspected before enqueueing, so the chunk that breaks a limit never reaches the origin.
				const violation = inspector?.push(chunk);
				if (violation) {
					limitState.rejection = new RequestInputRejectedError(violation);
					controller.error(limitState.rejection);
					return;
				}
				if (uploadLimiters.length === 0) {
					recordBandwidth(bandwidth, { upstreamSentBytes: chunk.byteLength });
					controller.enqueue(chunk);
					return;
				}
				const sliceBytes = paceSliceBytes(uploadLimiters);
				for (let offset = 0; offset < chunk.byteLength; offset += sliceBytes) {
					const slice = chunk.subarray(offset, offset + sliceBytes);
					recordBandwidth(bandwidth, { upstreamSentBytes: slice.byteLength });
					controller.enqueue(slice);
					const wait = paceDelay(uploadLimiters, slice.byteLength);
					if (wait <= 0) continue;
					deadline?.pause();
					await paceWait(wait);
					deadline?.resume();
				}
			},
			flush() {
				deadline?.stop();
				onUploaded();
			},
		}),
	);
	const { body, captured } = tapBodyForCapture(limited, contentType, captureMaxBytes, contentEncoding, captureContentTypes);
	return {
		body,
		bufferedBytes: 0,
		limitState,
		capturedRequestBody: captured,
	};
}

export async function proxyRequest(
	request: Request,
	site: SiteRecord,
	ip: string,
	session: AccessSessionRecord | null,
	accessStatus: OriginAccessStatus = session ? "verified" : "allowlisted",
	authenticatedUsername: string | null = null,
	sendUsernameToUpstream = false,
	countryCode: string | null = null,
	originUrl: string = site.origin_url,
	httpPolicy: ResolvedHttpPolicy = resolveHttpPolicy(site),
	originRecord: SiteOriginRecord | null = null,
	speed: SpeedLimiters | null = null,
): Promise<{
	response: Response;
	capturedRequestBody: CapturedBody | null;
	capturedResponseBody: Promise<CapturedBody | null> | null;
	originUsername: string | null;
}> {
	if (request.headers.get("upgrade")?.toLowerCase() === "websocket") {
		// Upgrade requests are intercepted by TlsListenerManager before Web-JS
		// dispatch. This is only a defensive response if a custom listener calls
		// the HTTP proxy directly.
		const response = siteErrorResponse(
			site,
			request,
			{
				status: 426,
				code: "websocket_upgrade_required",
				error: "WebSocket upgrade required",
				clientIp: ip,
				reason: "WebSocket upgrades must be handled by the BurrowGate listener.",
			},
			{ upgrade: "websocket" },
		);
		return { response, capturedRequestBody: null, capturedResponseBody: null, originUsername: null };
	}

	const control = currentConnectionControl();
	control?.release();
	const origin = new AbortController();
	let headerTimer: ReturnType<typeof setTimeout> | null = null;
	const startHeaderTimer = () => {
		if (headerTimer || origin.signal.aborted) return;
		headerTimer = setTimeout(() => origin.abort(new DOMException("The operation timed out.", "TimeoutError")), config.originTimeoutMs);
		headerTimer.unref?.();
	};
	const incoming = new URL(request.url);
	const transport = requestTransport(request);
	const target = upstreamUrlForOrigin(originUrl, request);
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
	applyHeaderPolicy(headers, httpPolicy.requestHeaders);
	const bandwidth: BandwidthContext = { siteId: site.id, ip, countryCode, protocol: "http" };
	const bodyCaptureActive = isBodyCaptureActive(httpPolicy.bodyCapture);
	const requestBody = await upstreamRequestBody(
		request,
		headers,
		bandwidth,
		site,
		ip,
		httpPolicy.bandwidthLimit,
		httpPolicy.limits.maxBodyBytes,
		bodyCaptureActive ? httpPolicy.bodyCapture.maxRequestBytes : 0,
		httpPolicy.bodyCapture.contentTypes,
		FormBodyInspector.forRequest(request, httpPolicy.limits, httpPolicy.blockedMultipartFields),
		control,
		startHeaderTimer,
		speed?.upload,
	);

	let response: Response;
	try {
		response = await fetch(target, {
			method: request.method,
			headers,
			body: requestBody.body,
			redirect: "manual",
			signal: origin.signal,

			// A reverse proxy must preserve the representation received from the
			// origin. With Bun's default `decompress: true`, the body is decoded while
			// Content-Encoding/Content-Length still describe the compressed payload.
			// Forwarding that combination makes browsers attempt a second decode and
			// results in ERR_CONTENT_DECODING_FAILED.
			decompress: false,
			...tunnelService.fetchOptions(originRecord, outboundFetchProtocolOption(site)),
			...(await originMtlsFetchOptions(originRecord)),
		});
	} catch (error) {
		if (headerTimer) clearTimeout(headerTimer);
		requestBody.limitState.stop();
		if (requestBody.limitState.timedOut) throw new RequestBodyTimeoutError();
		if (requestBody.limitState.exceeded) throw new RequestBodyTooLargeError(httpPolicy.limits.maxBodyBytes);
		if (requestBody.limitState.rejection) throw requestBody.limitState.rejection;
		throw error;
	}
	if (headerTimer) clearTimeout(headerTimer);
	if (requestBody.bufferedBytes > 0) {
		recordBandwidth(bandwidth, {
			clientReceivedBytes: requestBody.bufferedBytes,
			upstreamSentBytes: requestBody.bufferedBytes,
		});
		recordBandwidthLimitBytes(httpPolicy.bandwidthLimit, site, ip, requestBody.bufferedBytes);
	}

	const { body: tappedBody, captured: capturedResponseBody } = tapBodyForCapture(
		response.body,
		response.headers.get("content-type"),
		bodyCaptureActive ? httpPolicy.bodyCapture.maxResponseBytes : 0,
		response.headers.get("content-encoding"),
		httpPolicy.bodyCapture.contentTypes,
	);
	const responseBody = meteredBody(
		tappedBody,
		bandwidth,
		(bytes) => ({ upstreamReceivedBytes: bytes, clientSentBytes: bytes }),
		(context, delta) => {
			recordBandwidth(context, delta);
			recordBandwidthLimitBytes(httpPolicy.bandwidthLimit, site, ip, delta.clientSentBytes ?? 0);
		},
	);
	const guardedBody = responseBody
		? guardResponseBody(responseBody, {
				control,
				abortOrigin: (reason) => origin.abort(reason),
				originIdleMs: config.originTimeoutMs,
				describe: { siteId: site.id, siteName: site.name, method: request.method, path: incoming.pathname },
				limiters: speed?.download,
			})
		: null;
	const originUsername = await verifiedOriginUser(site, headers.get("x-burrowgate-signature"), response.headers);
	const responseHeaders = downstreamHeaders(response, target, incoming, transport);
	applyHeaderPolicy(responseHeaders, httpPolicy.responseHeaders);
	applyCorsResponseHeaders(responseHeaders, request, httpPolicy.cors);
	return {
		response: rememberOriginResponse(
			new Response(guardedBody, {
				status: response.status,
				statusText: response.statusText,
				headers: responseHeaders,
			}),
			response,
		),
		capturedRequestBody: await requestBody.capturedRequestBody,
		capturedResponseBody: bodyCaptureActive && httpPolicy.bodyCapture.maxResponseBytes > 0 ? capturedResponseBody : null,
		originUsername,
	};
}

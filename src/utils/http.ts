import type { HeadersInit } from "bun";

const HOP_BY_HOP_HEADERS = new Set([
	"connection",
	"keep-alive",
	"proxy-authenticate",
	"proxy-authorization",
	"proxy-connection",
	"te",
	"trailer",
	"transfer-encoding",
	"upgrade",
]);

export function copyProxyHeaders(source: Headers): Headers {
	const target = new Headers();
	for (const [name, value] of source) {
		if (!HOP_BY_HOP_HEADERS.has(name.toLowerCase())) target.append(name, value);
	}
	return target;
}

export function jsonResponse(data: unknown, status = 200, headers?: HeadersInit): Response {
	const resultHeaders = new Headers(headers);
	resultHeaders.set("content-type", "application/json; charset=utf-8");
	resultHeaders.set("cache-control", "no-store");
	return new Response(JSON.stringify(data), { status, headers: resultHeaders });
}

const SMALL_BODY_LIMIT_BYTES = 65_536;

async function readSmallBody(request: Request, maxBytes: number): Promise<Uint8Array | null> {
	const declared = Number(request.headers.get("content-length") ?? 0);
	if (!Number.isFinite(declared) || declared > maxBytes) return null;
	if (!request.body) return new Uint8Array(0);
	const reader = request.body.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;
	try {
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			total += value.byteLength;
			if (total > maxBytes) {
				void reader.cancel().catch(() => {});
				return null;
			}
			chunks.push(value);
		}
	} catch {
		return null;
	}
	const body = new Uint8Array(total);
	let offset = 0;
	for (const chunk of chunks) {
		body.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return body;
}

export async function readFormData(request: Request, maxBytes = SMALL_BODY_LIMIT_BYTES): Promise<Awaited<ReturnType<Request["formData"]>> | null> {
	const body = await readSmallBody(request, maxBytes);
	if (!body) return null;
	try {
		return await new Response(body, { headers: { "content-type": request.headers.get("content-type") ?? "" } }).formData();
	} catch {
		return null;
	}
}

export async function readJsonObject(request: Request, maxBytes = SMALL_BODY_LIMIT_BYTES): Promise<Record<string, unknown> | null> {
	const body = await readSmallBody(request, maxBytes);
	if (!body) return null;
	try {
		const parsed: unknown = JSON.parse(new TextDecoder().decode(body));
		return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null;
	} catch {
		return null;
	}
}

export const DEFAULT_CSP =
	"default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

export function htmlResponse(html: string, status = 200, headers?: HeadersInit, csp: string = DEFAULT_CSP): Response {
	const resultHeaders = new Headers(headers);
	resultHeaders.set("content-type", "text/html; charset=utf-8");
	resultHeaders.set("cache-control", "no-store");
	resultHeaders.set("x-content-type-options", "nosniff");
	resultHeaders.set("referrer-policy", "same-origin");
	resultHeaders.set("content-security-policy", csp);
	return new Response(html, { status, headers: resultHeaders });
}

export function appendSetCookies(response: Response, cookies: string[]): Response {
	if (cookies.length === 0) return response;
	const headers = new Headers(response.headers);
	for (const cookie of cookies) headers.append("set-cookie", cookie);
	return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

const RETURN_PATH_BASE = "http://return-path.invalid";

export function safeReturnPath(value: string | null | undefined): string {
	if (!value || !value.startsWith("/") || value.startsWith("//") || /[\\\u0000-\u001f\u007f]/u.test(value)) return "/";
	try {
		if (new URL(value, RETURN_PATH_BASE).origin !== RETURN_PATH_BASE) return "/";
	} catch {
		return "/";
	}
	return value;
}

function routedSegment(segment: string): string {
	if (!segment.includes("%")) return segment;
	try {
		const decoded = decodeURIComponent(segment);
		return decoded.includes("/") ? segment : decoded;
	} catch {
		return segment;
	}
}

export function routedPath(request: Request): string {
	return `/${new URL(request.url).pathname.split("/").filter(Boolean).map(routedSegment).join("/")}`;
}

export function normalizeHost(value: string): string {
	return value.trim().toLowerCase().replace(/\.$/u, "");
}

export function requestHost(request: Request): string {
	return normalizeHost(request.headers.get("host") ?? new URL(request.url).host);
}

export function sameOriginRequest(request: Request): boolean {
	const origin = request.headers.get("origin");
	if (!origin) return true;
	try {
		return normalizeHost(new URL(origin).host) === requestHost(request);
	} catch {
		return false;
	}
}

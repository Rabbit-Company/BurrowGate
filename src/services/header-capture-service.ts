const DEFAULT_REDACTED_HEADERS = new Set(["authorization", "cookie", "set-cookie"]);
const ALWAYS_REDACTED_HEADERS = new Set(["x-burrow-token", "x-burrowgate-session-assertion"]);
const BURROWGATE_COOKIE_NAMES = new Set([
	"__host-bg_session",
	"bg_session",
	"__host-bg_admin",
	"bg_admin",
	"bg_admin_pending",
	"bg_admin_sso",
	"bg_authenticated_user",
	"bg_identity_signature",
]);
const BURROWGATE_AUTHORIZATION = /^(?:Burrow\s|Bearer\s+(?:bg(?:at|ro|al)_|[A-Za-z0-9_-]{43}$))/i;

function withoutBurrowGateCredentials(name: string, value: string): string {
	if (ALWAYS_REDACTED_HEADERS.has(name)) return REDACTED_PLACEHOLDER;
	if (name === "authorization") return BURROWGATE_AUTHORIZATION.test(value.trim()) ? REDACTED_PLACEHOLDER : value;
	if (name === "cookie") {
		return value
			.split(";")
			.map((part) => {
				const separator = part.indexOf("=");
				if (separator === -1) return part;
				return BURROWGATE_COOKIE_NAMES.has(part.slice(0, separator).trim().toLowerCase()) ? `${part.slice(0, separator)}=${REDACTED_PLACEHOLDER}` : part;
			})
			.join(";");
	}
	if (name === "set-cookie") {
		const separator = value.indexOf("=");
		if (separator !== -1 && BURROWGATE_COOKIE_NAMES.has(value.slice(0, separator).trim().toLowerCase())) return REDACTED_PLACEHOLDER;
	}
	return value;
}
const REDACTED_PLACEHOLDER = "[redacted]";
const CAPTURE_BYTE_CEILING = 8_192;

export interface CapturedHeaders {
	json: string;
	truncated: boolean;
}

export const REDACTED_HEADER_PLACEHOLDER = REDACTED_PLACEHOLDER;

export function parseCapturedHeaders(json: string | null | undefined): [string, string][] {
	if (!json) return [];
	try {
		const parsed = JSON.parse(json) as unknown;
		if (!Array.isArray(parsed)) return [];
		return parsed.filter(
			(entry): entry is [string, string] => Array.isArray(entry) && entry.length === 2 && typeof entry[0] === "string" && typeof entry[1] === "string",
		);
	} catch {
		return [];
	}
}

export function captureHeaders(headers: Headers, policy: { redactAuthHeaders: boolean; redactedHeaders: readonly string[] }): CapturedHeaders | null {
	const redacted = new Set(policy.redactedHeaders.map((name) => name.toLowerCase()));
	const entries: [string, string][] = [];
	for (const [name, value] of headers) {
		const lower = name.toLowerCase();
		const strip = (policy.redactAuthHeaders && DEFAULT_REDACTED_HEADERS.has(lower)) || redacted.has(lower);
		entries.push([name, strip ? REDACTED_PLACEHOLDER : withoutBurrowGateCredentials(lower, value)]);
	}
	if (entries.length === 0) return null;

	let json = JSON.stringify(entries);
	let truncated = false;
	if (new TextEncoder().encode(json).byteLength > CAPTURE_BYTE_CEILING) {
		truncated = true;
		while (entries.length > 0 && new TextEncoder().encode(JSON.stringify(entries)).byteLength > CAPTURE_BYTE_CEILING) entries.pop();
		json = JSON.stringify(entries);
	}
	return { json, truncated };
}

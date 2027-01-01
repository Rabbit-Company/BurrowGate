import { isIP } from "node:net";

const TOKEN_PREFIX = "bgt1_";
const MAX_ENDPOINTS = 16;

export interface TunnelToken {
	endpoints: string[];
	fingerprint: string;
	tunnelId: string;
	secret: string;
}

export interface TunnelEndpoint {
	host: string;
	port: number;
}

export function parseTunnelEndpoint(value: string): TunnelEndpoint {
	const raw = value.trim();
	const match = /^\[([^\]]+)\]:(\d{1,5})$/u.exec(raw) ?? /^([^:\s]+):(\d{1,5})$/u.exec(raw);
	if (!match) throw new Error(`"${value}" is not a host and port such as gateway.example.com:7844`);
	const host = match[1]!.toLowerCase();
	const port = Number(match[2]);
	if (!Number.isInteger(port) || port < 1 || port > 65_535) throw new Error(`"${value}" has an invalid port`);
	if (host.length > 253 || (!isIP(host) && !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/u.test(host))) {
		throw new Error(`"${value}" has an invalid host name`);
	}
	return { host, port };
}

export function formatTunnelEndpoint(host: string, port: number): string {
	const bare = host.replace(/^\[|\]$/gu, "").toLowerCase();
	return `${isIP(bare) === 6 ? `[${bare}]` : bare}:${port}`;
}

export function normalizeTunnelEndpoints(values: readonly string[]): string[] {
	const seen = new Set<string>();
	for (const value of values) {
		if (!value.trim()) continue;
		const endpoint = parseTunnelEndpoint(value);
		seen.add(formatTunnelEndpoint(endpoint.host, endpoint.port));
	}
	if (seen.size === 0) throw new Error("At least one server address is required");
	if (seen.size > MAX_ENDPOINTS) throw new Error(`A tunnel token holds at most ${MAX_ENDPOINTS} server addresses`);
	return [...seen];
}

export function encodeTunnelToken(token: TunnelToken): string {
	const body = JSON.stringify({ v: 1, e: normalizeTunnelEndpoints(token.endpoints), f: token.fingerprint, i: token.tunnelId, s: token.secret });
	return `${TOKEN_PREFIX}${Buffer.from(body, "utf8").toString("base64url")}`;
}

export function decodeTunnelToken(value: string): TunnelToken {
	const raw = value.trim();
	if (!raw.startsWith(TOKEN_PREFIX)) throw new Error("This is not a BurrowGate tunnel token");
	let parsed: Record<string, unknown>;
	try {
		parsed = JSON.parse(Buffer.from(raw.slice(TOKEN_PREFIX.length), "base64url").toString("utf8")) as Record<string, unknown>;
	} catch {
		throw new Error("The tunnel token is damaged. Copy it again from the dashboard");
	}
	if (!parsed || typeof parsed !== "object" || parsed.v !== 1) throw new Error("This tunnel token was made by a newer BurrowGate. Update the agent");
	const endpoints = Array.isArray(parsed.e) ? parsed.e.filter((entry): entry is string => typeof entry === "string") : [];
	const fingerprint = typeof parsed.f === "string" ? parsed.f.toLowerCase() : "";
	const tunnelId = typeof parsed.i === "string" ? parsed.i : "";
	const secret = typeof parsed.s === "string" ? parsed.s : "";
	if (!/^[a-f0-9]{64}$/u.test(fingerprint) || !tunnelId || secret.length < 32) throw new Error("The tunnel token is damaged. Copy it again from the dashboard");
	return { endpoints: normalizeTunnelEndpoints(endpoints), fingerprint, tunnelId, secret };
}

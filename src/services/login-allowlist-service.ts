import { formatIp, parseCidr, parseIp } from "../utils/ip.ts";

export const MAX_ALLOWED_NETWORKS = 50;

function clientAddress(ip: string): { version: 4 | 6; value: bigint } | null {
	const parsed = parseIp(ip.trim());
	if (!parsed) return null;
	if (parsed.version === 6 && parsed.value >> 32n === 0xffffn) return { version: 4, value: parsed.value & 0xffffffffn };
	return parsed;
}

export function canonicalClientIp(ip: string): string | null {
	const address = clientAddress(ip);
	return address ? formatIp(address.version, address.value) : null;
}

export function canonicalNetwork(input: string): string | null {
	const text = input.trim();
	if (!text || text.split("/").length > 2) return null;
	const [address, prefix] = text.split("/");
	if (prefix !== undefined && !/^\d{1,3}$/u.test(prefix)) return null;
	const mapped = address ? clientAddress(address) : null;
	if (!mapped) return null;
	const offset = mapped.version === 4 && parseIp(address!.trim())?.version === 6 ? 96 : 0;
	const bits = mapped.version === 4 ? 32 : 128;
	const prefixLength = prefix === undefined ? bits : Number(prefix) - offset;
	if (!Number.isInteger(prefixLength) || prefixLength < 1 || prefixLength > bits) return null;
	const parsed = parseCidr(`${formatIp(mapped.version, mapped.value)}/${prefixLength}`);
	if (!parsed) return null;
	const formatted = formatIp(parsed.version, parsed.network);
	return parsed.prefix === parsed.bits ? formatted : `${formatted}/${parsed.prefix}`;
}

export function storedAllowlist(value: string | null | undefined): string[] {
	if (!value) return [];
	try {
		const parsed = JSON.parse(value) as unknown;
		if (!Array.isArray(parsed)) return [];
		return parsed.filter((entry): entry is string => typeof entry === "string" && canonicalNetwork(entry) === entry);
	} catch {
		return [];
	}
}

export function serializeAllowlist(networks: string[]): string | null {
	return networks.length === 0 ? null : JSON.stringify(networks);
}

export function normalizeAllowlist(value: unknown): string[] {
	if (value === undefined || value === null || value === "") return [];
	const entries = Array.isArray(value) ? value : String(value).split(/[\s,]+/u);
	const networks: string[] = [];
	for (const entry of entries) {
		const text = String(entry ?? "").trim();
		if (!text) continue;
		const network = canonicalNetwork(text);
		if (!network) throw new Error(`"${text.slice(0, 64)}" is not a valid IP address or range`);
		if (!networks.includes(network)) networks.push(network);
	}
	if (networks.length > MAX_ALLOWED_NETWORKS) throw new Error(`At most ${MAX_ALLOWED_NETWORKS} IP addresses or ranges can be allowed`);
	return networks;
}

export function allowlistContains(networks: string[], ip: string): boolean {
	const address = clientAddress(ip);
	if (!address) return false;
	return networks.some((network) => {
		const parsed = parseCidr(network);
		if (!parsed || parsed.version !== address.version) return false;
		const shift = BigInt(parsed.bits - parsed.prefix);
		return (address.value >> shift) << shift === parsed.network;
	});
}

export function signInAllowedFrom(stored: string | null | undefined, ip: string): boolean {
	return !stored || allowlistContains(storedAllowlist(stored), ip);
}

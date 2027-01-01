import { execFile } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { clusterLeads } from "../cluster/gate.ts";
import { config } from "../config.ts";
import { repository } from "../db/repository.ts";
import { Logger } from "../logger.ts";
import { TunnelGateway, type TunnelDefinition, type TunnelSpeedTestResult, type TunnelStatus, type TunnelTarget } from "../tunnel/gateway.ts";
import { TUNNEL_SERVER_NAME, normalizeFingerprint } from "../tunnel/protocol.ts";
import { encodeTunnelToken, formatTunnelEndpoint, normalizeTunnelEndpoints } from "../tunnel/token.ts";
import type { SiteOriginRecord, StreamRecord, TunnelRecord, TunnelSettingsRecord } from "../types.ts";
import { randomId, randomToken, sha256Hex } from "../utils/crypto.ts";
import { APP_VERSION } from "../ui/layout.ts";
import { decryptSecret, encryptSecret } from "./secret-encryption-service.ts";

const execFileAsync = promisify(execFile);
const SETTINGS_ID = "instance";
const FLUSH_INTERVAL_MS = 10_000;
const CLEANUP_INTERVAL_MS = 60 * 60 * 1_000;
const MINUTE_MS = 60_000;
const MAX_RATE_MBPS = 100_000;
const MIN_RATE_MBPS = 0.1;
const CERTIFICATE_DAYS = 7_300;

export const TUNNEL_USAGE_RANGES = {
	"1h": { spanMs: 60 * MINUTE_MS, bucketMs: MINUTE_MS },
	"24h": { spanMs: 24 * 60 * MINUTE_MS, bucketMs: 5 * MINUTE_MS },
	"7d": { spanMs: 7 * 24 * 60 * MINUTE_MS, bucketMs: 30 * MINUTE_MS },
	"30d": { spanMs: 30 * 24 * 60 * MINUTE_MS, bucketMs: 2 * 60 * MINUTE_MS },
} as const;

export type TunnelUsageRange = keyof typeof TUNNEL_USAGE_RANGES;

export interface TunnelInput {
	name?: unknown;
	enabled?: unknown;
	addresses?: unknown;
	toHomeMbps?: unknown;
	fromHomeMbps?: unknown;
}

export class TunnelInputError extends Error {}

function booleanValue(value: unknown, fallback: boolean, label: string): boolean {
	if (value === undefined) return fallback;
	if (typeof value === "boolean") return value;
	if (value === 1 || value === "1" || value === "true") return true;
	if (value === 0 || value === "0" || value === "false") return false;
	throw new TunnelInputError(`${label} must be true or false`);
}

export function tunnelRateBps(value: unknown, fallbackBps: number, label: string): number {
	if (value === undefined) return fallbackBps;
	if (value === null || value === "") return 0;
	const mbps = Number(value);
	if (!Number.isFinite(mbps) || mbps < 0) throw new TunnelInputError(`${label} must be a number of megabits per second, or 0 for no limit`);
	if (mbps === 0) return 0;
	if (mbps < MIN_RATE_MBPS || mbps > MAX_RATE_MBPS) {
		throw new TunnelInputError(`${label} must be between ${MIN_RATE_MBPS} and ${MAX_RATE_MBPS} megabits per second, or 0 for no limit`);
	}
	return Math.round(mbps * 1_000_000);
}

export function tunnelRateMbps(bitsPerSecond: number | null | undefined): number {
	return Math.round((Number(bitsPerSecond ?? 0) / 1_000_000) * 1_000) / 1_000;
}

function addressList(value: unknown, fallback: string[] | null): string[] {
	if (value === undefined && fallback) return fallback;
	const entries = Array.isArray(value)
		? value.map((entry) => String(entry ?? ""))
		: String(value ?? "")
				.split(/[\s,]+/u)
				.filter(Boolean);
	const withPorts = entries
		.map((entry) => entry.trim())
		.filter(Boolean)
		.map((entry) => {
			if (/^\[[^\]]+\]$/u.test(entry)) return `${entry}:${config.tunnel.port}`;
			if (entry.split(":").length > 2 && !entry.startsWith("[")) return formatTunnelEndpoint(entry, config.tunnel.port);
			return /:\d{1,5}$/u.test(entry) ? entry : `${entry}:${config.tunnel.port}`;
		});
	try {
		return normalizeTunnelEndpoints(withPorts);
	} catch (error) {
		throw new TunnelInputError(error instanceof Error ? error.message : "The server addresses are invalid");
	}
}

function storedAddresses(record: TunnelRecord): string[] {
	try {
		const parsed = JSON.parse(record.addresses_json) as unknown;
		return Array.isArray(parsed) ? parsed.filter((entry): entry is string => typeof entry === "string") : [];
	} catch {
		return [];
	}
}

function definitionOf(record: TunnelRecord): TunnelDefinition {
	return {
		id: record.id,
		name: record.name,
		tokenHash: record.token_hash,
		enabled: record.enabled === 1,
		toHomeBps: Number(record.to_home_bps),
		fromHomeBps: Number(record.from_home_bps),
		endpoints: storedAddresses(record),
	};
}

async function generateCertificate(): Promise<{ certificatePem: string; privateKeyPem: string }> {
	const directory = await mkdtemp(join(tmpdir(), "burrowgate-tunnel-cert-"));
	const certPath = join(directory, "cert.pem");
	const keyPath = join(directory, "key.pem");
	try {
		try {
			await execFileAsync("openssl", [
				"req",
				"-x509",
				"-newkey",
				"ec",
				"-pkeyopt",
				"ec_paramgen_curve:prime256v1",
				"-sha256",
				"-nodes",
				"-days",
				String(CERTIFICATE_DAYS),
				"-subj",
				"/CN=BurrowGate tunnel",
				"-addext",
				`subjectAltName=DNS:${TUNNEL_SERVER_NAME}`,
				"-keyout",
				keyPath,
				"-out",
				certPath,
			]);
		} catch {
			throw new Error("Unable to generate the tunnel certificate. Ensure OpenSSL is installed on the BurrowGate host.");
		}
		const [certificatePem, privateKeyPem] = await Promise.all([readFile(certPath, "utf8"), readFile(keyPath, "utf8")]);
		return { certificatePem: certificatePem.trim(), privateKeyPem: privateKeyPem.trim() };
	} finally {
		await rm(directory, { recursive: true, force: true });
	}
}

function hostAndPort(url: string): { host: string; port: number } | null {
	let parsed: URL;
	try {
		parsed = new URL(url);
	} catch {
		return null;
	}
	if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
	const host = parsed.hostname.replace(/^\[|\]$/gu, "");
	if (!host) return null;
	return { host, port: parsed.port ? Number(parsed.port) : parsed.protocol === "https:" ? 443 : 80 };
}

class TunnelService {
	#gateway: TunnelGateway | null = null;
	#tunnels = new Map<string, TunnelRecord>();
	#loaded = false;
	#nodeId = "";
	#flushTimer: ReturnType<typeof setInterval> | null = null;
	#flushing: Promise<void> | null = null;
	#lastCleanupAt = 0;
	#certificate: Promise<{ cert: string; key: string; fingerprint: string }> | null = null;

	get gateway(): TunnelGateway {
		this.#gateway ??= new TunnelGateway({
			host: config.host,
			port: config.tunnel.port,
			nodeId: this.#nodeId || randomId("node"),
			version: APP_VERSION,
			poolSize: config.tunnel.poolSize,
			certificate: async () => await this.#loadCertificate(),
			log: Logger,
		});
		return this.#gateway;
	}

	async start(): Promise<void> {
		this.#nodeId = await repository.haNodeId().catch(() => "");
		await this.reload();
		if (!this.#flushTimer) {
			this.#flushTimer = setInterval(() => void this.flush(), FLUSH_INTERVAL_MS);
			this.#flushTimer.unref?.();
		}
	}

	async stop(): Promise<void> {
		if (this.#flushTimer) clearInterval(this.#flushTimer);
		this.#flushTimer = null;
		await this.flush();
		await this.#gateway?.stop();
		this.#gateway = null;
		this.#tunnels.clear();
		this.#loaded = false;
		this.#certificate = null;
	}

	async reload(): Promise<void> {
		const records = await repository.allTunnels();
		this.#tunnels = new Map(records.map((record) => [record.id, record]));
		this.#loaded = true;
		if (records.length === 0 && !this.#gateway) return;
		await this.gateway.configure(records.map(definitionOf));
	}

	async #loadCertificate(): Promise<{ cert: string; key: string; fingerprint: string }> {
		this.#certificate ??= (async () => {
			const settings = await this.#settings();
			return { cert: settings.certificate_pem, key: await decryptSecret(settings.encrypted_private_key), fingerprint: settings.fingerprint };
		})();
		try {
			return await this.#certificate;
		} catch (error) {
			this.#certificate = null;
			throw error;
		}
	}

	async #settings(): Promise<TunnelSettingsRecord> {
		const existing = await repository.tunnelSettings();
		if (existing) return existing;
		if (!clusterLeads()) throw new Error("The tunnel certificate has not reached this server yet");
		const generated = await generateCertificate();
		await repository.saveTunnelSettings({
			id: SETTINGS_ID,
			certificate_pem: generated.certificatePem,
			encrypted_private_key: await encryptSecret(generated.privateKeyPem),
			fingerprint: normalizeFingerprint(new X509Certificate(generated.certificatePem).fingerprint256),
			created_at: Date.now(),
		});
		const saved = await repository.tunnelSettings();
		if (!saved) throw new Error("The tunnel certificate could not be saved");
		return saved;
	}

	originTarget(origin: SiteOriginRecord | null | undefined): TunnelTarget | null {
		if (!origin?.tunnel_id || origin.origin_type !== "proxy") return null;
		const destination = hostAndPort(origin.origin_url);
		if (!destination) return null;
		return {
			key: `origin:${origin.id}`,
			tunnelId: origin.tunnel_id,
			host: destination.host,
			port: destination.port,
			toHomeBps: Number(origin.tunnel_to_home_bps ?? 0),
			fromHomeBps: Number(origin.tunnel_from_home_bps ?? 0),
		};
	}

	streamTarget(stream: StreamRecord | null | undefined): TunnelTarget | null {
		if (!stream?.tunnel_id) return null;
		return {
			key: `stream:${stream.id}`,
			tunnelId: stream.tunnel_id,
			host: stream.forward_host.replace(/^\[|\]$/gu, ""),
			port: Number(stream.forward_port),
			toHomeBps: Number(stream.tunnel_to_home_bps ?? 0),
			fromHomeBps: Number(stream.tunnel_from_home_bps ?? 0),
		};
	}

	fetchOptions(
		origin: SiteOriginRecord | null | undefined,
		protocol: Pick<BunFetchRequestInit, "protocol"> = {},
	): Partial<Pick<BunFetchRequestInit, "unix" | "protocol">> {
		const target = this.originTarget(origin);
		if (!target) return protocol;
		return { unix: this.gateway.socketPath(target) };
	}

	webSocketProxy(origin: SiteOriginRecord | null | undefined): string | undefined {
		const target = this.originTarget(origin);
		return target ? this.gateway.proxyUrl(target) : undefined;
	}

	name(tunnelId: string | null | undefined): string | null {
		return tunnelId ? (this.#tunnels.get(tunnelId)?.name ?? null) : null;
	}

	async #known(tunnelId: string): Promise<TunnelRecord | null> {
		if (!this.#loaded) await this.reload();
		return this.#tunnels.get(tunnelId) ?? (await repository.tunnelById(tunnelId));
	}

	async resolveAssignment(
		input: { tunnelId?: unknown; tunnelToHomeMbps?: unknown; tunnelFromHomeMbps?: unknown },
		existing?: { tunnel_id?: string | null; tunnel_to_home_bps?: number; tunnel_from_home_bps?: number } | null,
	): Promise<{ tunnel_id: string | null; tunnel_to_home_bps: number; tunnel_from_home_bps: number }> {
		let tunnelId = existing?.tunnel_id ?? null;
		if (input.tunnelId !== undefined) {
			const raw = input.tunnelId === null ? "" : String(input.tunnelId).trim();
			tunnelId = raw || null;
			if (tunnelId && tunnelId !== existing?.tunnel_id && !(await this.#known(tunnelId))) throw new TunnelInputError("The selected tunnel does not exist");
		}
		if (!tunnelId) return { tunnel_id: null, tunnel_to_home_bps: 0, tunnel_from_home_bps: 0 };
		return {
			tunnel_id: tunnelId,
			tunnel_to_home_bps: tunnelRateBps(input.tunnelToHomeMbps, Number(existing?.tunnel_to_home_bps ?? 0), "The speed limit towards home"),
			tunnel_from_home_bps: tunnelRateBps(input.tunnelFromHomeMbps, Number(existing?.tunnel_from_home_bps ?? 0), "The speed limit from home"),
		};
	}

	async #token(record: TunnelRecord, secret: string): Promise<string> {
		const certificate = await this.#loadCertificate();
		return encodeTunnelToken({ endpoints: storedAddresses(record), fingerprint: certificate.fingerprint, tunnelId: record.id, secret });
	}

	async create(input: TunnelInput): Promise<{ tunnel: TunnelRecord; token: string }> {
		const name = String(input.name ?? "").trim();
		if (!name) throw new TunnelInputError("A tunnel name is required");
		if (name.length > 255) throw new TunnelInputError("The tunnel name must be at most 255 characters");
		const existing = await repository.allTunnels();
		if (existing.some((tunnel) => tunnel.name.toLowerCase() === name.toLowerCase())) throw new TunnelInputError("A tunnel with this name already exists");
		const secret = randomToken(32);
		const now = Date.now();
		const record: TunnelRecord = {
			id: randomId("tunnel"),
			name,
			token_hash: await sha256Hex(secret),
			enabled: booleanValue(input.enabled, true, "Enabled") ? 1 : 0,
			to_home_bps: tunnelRateBps(input.toHomeMbps, 0, "The speed limit towards home"),
			from_home_bps: tunnelRateBps(input.fromHomeMbps, 0, "The speed limit from home"),
			addresses_json: JSON.stringify(addressList(input.addresses, null)),
			speed_test_json: null,
			speed_test_at: null,
			created_at: now,
			updated_at: now,
		};
		const token = await this.#token(record, secret);
		await repository.insertTunnel(record);
		await this.reload();
		return { tunnel: record, token };
	}

	async update(id: string, input: TunnelInput): Promise<TunnelRecord> {
		const existing = await repository.tunnelById(id);
		if (!existing) throw new TunnelInputError("Tunnel not found");
		const name = input.name === undefined ? existing.name : String(input.name ?? "").trim();
		if (!name) throw new TunnelInputError("A tunnel name is required");
		if (name.length > 255) throw new TunnelInputError("The tunnel name must be at most 255 characters");
		const others = await repository.allTunnels();
		if (others.some((tunnel) => tunnel.id !== id && tunnel.name.toLowerCase() === name.toLowerCase())) {
			throw new TunnelInputError("A tunnel with this name already exists");
		}
		const updated: TunnelRecord = {
			...existing,
			name,
			enabled: booleanValue(input.enabled, existing.enabled === 1, "Enabled") ? 1 : 0,
			to_home_bps: tunnelRateBps(input.toHomeMbps, Number(existing.to_home_bps), "The speed limit towards home"),
			from_home_bps: tunnelRateBps(input.fromHomeMbps, Number(existing.from_home_bps), "The speed limit from home"),
			addresses_json: JSON.stringify(addressList(input.addresses, storedAddresses(existing))),
			updated_at: Date.now(),
		};
		await repository.updateTunnel(updated);
		await this.reload();
		return updated;
	}

	async rotateToken(id: string): Promise<{ tunnel: TunnelRecord; token: string }> {
		const existing = await repository.tunnelById(id);
		if (!existing) throw new TunnelInputError("Tunnel not found");
		const secret = randomToken(32);
		const updated: TunnelRecord = { ...existing, token_hash: await sha256Hex(secret), updated_at: Date.now() };
		const token = await this.#token(updated, secret);
		await repository.updateTunnel(updated);
		await this.reload();
		return { tunnel: updated, token };
	}

	async usedBy(id: string): Promise<{ origins: SiteOriginRecord[]; streams: StreamRecord[] }> {
		const [origins, streams] = await Promise.all([repository.originsUsingTunnel(id), repository.streamsUsingTunnel(id)]);
		return { origins, streams };
	}

	async remove(id: string): Promise<TunnelRecord> {
		const existing = await repository.tunnelById(id);
		if (!existing) throw new TunnelInputError("Tunnel not found");
		const used = await this.usedBy(id);
		const count = used.origins.length + used.streams.length;
		if (count > 0) {
			throw new TunnelInputError(
				`This tunnel still carries ${used.origins.length} site ${used.origins.length === 1 ? "origin" : "origins"} and ${used.streams.length} ${used.streams.length === 1 ? "stream" : "streams"}. Move them off the tunnel first`,
			);
		}
		await repository.deleteTunnel(id);
		await repository.deleteTunnelHistory(id);
		await this.reload();
		return existing;
	}

	status(id: string): TunnelStatus {
		return this.gateway.status(id);
	}

	listener(): { port: number; listening: boolean; error: string | null } {
		const gateway = this.#gateway;
		return {
			port: config.tunnel.port,
			listening: gateway?.listening ?? false,
			error: gateway?.listenError ?? null,
		};
	}

	async speedTest(id: string, seconds?: number): Promise<TunnelSpeedTestResult> {
		const existing = await repository.tunnelById(id);
		if (!existing) throw new TunnelInputError("Tunnel not found");
		const result = await this.gateway.speedTest(id, seconds);
		await repository.recordTunnelSpeedTest(id, JSON.stringify(result), result.testedAt);
		const cached = this.#tunnels.get(id);
		if (cached) {
			cached.speed_test_json = JSON.stringify(result);
			cached.speed_test_at = result.testedAt;
		}
		return result;
	}

	async flush(): Promise<void> {
		if (!this.#gateway) return;
		this.#flushing ??= this.#flush().finally(() => {
			this.#flushing = null;
		});
		await this.#flushing;
	}

	async #flush(): Promise<void> {
		const gateway = this.#gateway;
		if (!gateway) return;
		const bucket = Math.floor(Date.now() / MINUTE_MS) * MINUTE_MS;
		try {
			await repository.addTunnelBandwidthDeltas(
				gateway
					.drainTraffic()
					.filter((sample) => sample.toHomeBytes > 0 || sample.fromHomeBytes > 0)
					.map((sample) => ({
						tunnel_id: sample.tunnelId,
						bucket_start: bucket,
						route_key: sample.key.slice(0, 96),
						protocol: sample.protocol,
						to_home_bytes: sample.toHomeBytes,
						from_home_bytes: sample.fromHomeBytes,
					})),
			);
			await repository.addTunnelLinkDeltas(
				gateway
					.drainLinkSamples()
					.filter((sample) => sample.rttSamples > 0 || sample.udpProbesSent > 0 || sample.disconnects > 0)
					.map((sample) => ({
						tunnel_id: sample.tunnelId,
						bucket_start: bucket,
						rtt_sum_us: Math.round(sample.rttSumMs * 1_000),
						rtt_samples: sample.rttSamples,
						udp_probes_sent: sample.udpProbesSent,
						udp_probes_lost: sample.udpProbesLost,
						disconnects: sample.disconnects,
					})),
			);
			if (Date.now() - this.#lastCleanupAt > CLEANUP_INTERVAL_MS) {
				this.#lastCleanupAt = Date.now();
				await repository.deleteTunnelHistoryBefore(Date.now() - config.tunnel.historyDays * 24 * 60 * MINUTE_MS);
			}
		} catch (error) {
			Logger.error("Tunnels: failed to store usage history", { error });
		}
	}

	async usage(id: string, range: TunnelUsageRange) {
		await this.flush();
		const { spanMs, bucketMs } = TUNNEL_USAGE_RANGES[range];
		const now = Date.now();
		const since = Math.floor((now - spanMs) / bucketMs) * bucketMs;
		const [minutes, routes, link] = await Promise.all([
			repository.tunnelBandwidthMinutes(id, since),
			repository.tunnelBandwidthByRoute(id, since),
			repository.tunnelLinkMinutes(id, since),
		]);
		const buckets = new Map<
			number,
			{ toHomeBytes: number; fromHomeBytes: number; rttSumUs: number; rttSamples: number; probesSent: number; probesLost: number; disconnects: number }
		>();
		const bucketFor = (at: number) => {
			const start = Math.floor(at / bucketMs) * bucketMs;
			let bucket = buckets.get(start);
			if (!bucket) {
				bucket = { toHomeBytes: 0, fromHomeBytes: 0, rttSumUs: 0, rttSamples: 0, probesSent: 0, probesLost: 0, disconnects: 0 };
				buckets.set(start, bucket);
			}
			return bucket;
		};
		for (const row of minutes) {
			const bucket = bucketFor(row.bucket_start);
			bucket.toHomeBytes += row.to_home_bytes;
			bucket.fromHomeBytes += row.from_home_bytes;
		}
		for (const row of link) {
			const bucket = bucketFor(row.bucket_start);
			bucket.rttSumUs += row.rtt_sum_us;
			bucket.rttSamples += row.rtt_samples;
			bucket.probesSent += row.udp_probes_sent;
			bucket.probesLost += row.udp_probes_lost;
			bucket.disconnects += row.disconnects;
		}
		const points: Array<{
			at: number;
			toHomeBytes: number;
			fromHomeBytes: number;
			toHomeBps: number;
			fromHomeBps: number;
			latencyMs: number | null;
			lossPercent: number | null;
			disconnects: number;
		}> = [];
		const seconds = bucketMs / 1_000;
		for (let at = since; at <= now; at += bucketMs) {
			const bucket = buckets.get(at);
			points.push({
				at,
				toHomeBytes: bucket?.toHomeBytes ?? 0,
				fromHomeBytes: bucket?.fromHomeBytes ?? 0,
				toHomeBps: Math.round(((bucket?.toHomeBytes ?? 0) * 8) / seconds),
				fromHomeBps: Math.round(((bucket?.fromHomeBytes ?? 0) * 8) / seconds),
				latencyMs: bucket && bucket.rttSamples > 0 ? Math.round(bucket.rttSumUs / bucket.rttSamples / 10) / 100 : null,
				lossPercent: bucket && bucket.probesSent > 0 ? Math.round((bucket.probesLost / bucket.probesSent) * 10_000) / 100 : null,
				disconnects: bucket?.disconnects ?? 0,
			});
		}
		const byRoute = new Map<string, { key: string; toHomeBytes: number; fromHomeBytes: number; tcpBytes: number; udpBytes: number }>();
		for (const row of routes) {
			let entry = byRoute.get(row.route_key);
			if (!entry) {
				entry = { key: row.route_key, toHomeBytes: 0, fromHomeBytes: 0, tcpBytes: 0, udpBytes: 0 };
				byRoute.set(row.route_key, entry);
			}
			entry.toHomeBytes += row.to_home_bytes;
			entry.fromHomeBytes += row.from_home_bytes;
			if (row.protocol === "udp") entry.udpBytes += row.to_home_bytes + row.from_home_bytes;
			else entry.tcpBytes += row.to_home_bytes + row.from_home_bytes;
		}
		const totals = points.reduce(
			(sum, point) => ({
				toHomeBytes: sum.toHomeBytes + point.toHomeBytes,
				fromHomeBytes: sum.fromHomeBytes + point.fromHomeBytes,
				disconnects: sum.disconnects + point.disconnects,
			}),
			{ toHomeBytes: 0, fromHomeBytes: 0, disconnects: 0 },
		);
		return {
			range,
			since,
			until: now,
			bucketMs,
			totals,
			points,
			routes: [...byRoute.values()].sort((left, right) => right.toHomeBytes + right.fromHomeBytes - (left.toHomeBytes + left.fromHomeBytes)),
		};
	}
}

export const tunnelService = new TunnelService();

export function tunnelSpeedTestView(record: TunnelRecord): TunnelSpeedTestResult | null {
	if (!record.speed_test_json) return null;
	try {
		return JSON.parse(record.speed_test_json) as TunnelSpeedTestResult;
	} catch {
		return null;
	}
}

export function tunnelView(record: TunnelRecord) {
	return {
		id: record.id,
		name: record.name,
		enabled: record.enabled === 1,
		addresses: storedAddresses(record),
		toHomeMbps: tunnelRateMbps(record.to_home_bps),
		fromHomeMbps: tunnelRateMbps(record.from_home_bps),
		speedTest: tunnelSpeedTestView(record),
		createdAt: Number(record.created_at),
		updatedAt: Number(record.updated_at),
	};
}

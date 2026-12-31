import { repository } from "../../../src/db/repository.ts";
import { addStreamAsnRule, addStreamCountryRule, addStreamIpRule } from "../../../src/services/stream-ip-rule-service.ts";
import type { StreamBandwidthMinuteRecord, StreamEventRecord, StreamProtocol } from "../../../src/types.ts";
import type { ClientPool } from "./clients.ts";
import type { Random } from "./random.ts";

const MINUTE = 60_000;
const HOUR = 3_600_000;

interface StreamDefinition {
	name: string;
	protocol: StreamProtocol;
	port: number;
	forwardHost: string;
	forwardPort: number;
	connectionsPerHour: number;
	sessionMinutes: number;
	toOrigin: number;
	toClient: number;
}

export interface DemoStream extends StreamDefinition {
	id: string;
}

const STREAM_DEFINITIONS: readonly StreamDefinition[] = [
	{
		name: "Minecraft",
		protocol: "tcp",
		port: 25565,
		forwardHost: "10.0.30.10",
		forwardPort: 25565,
		connectionsPerHour: 46,
		sessionMinutes: 38,
		toOrigin: 90_000,
		toClient: 2_400_000,
	},
	{
		name: "MQTT broker",
		protocol: "tcp",
		port: 8883,
		forwardHost: "10.0.30.30",
		forwardPort: 8883,
		connectionsPerHour: 30,
		sessionMinutes: 55,
		toOrigin: 40_000,
		toClient: 65_000,
	},
	{
		name: "PostgreSQL replica",
		protocol: "tcp",
		port: 6432,
		forwardHost: "10.0.30.21",
		forwardPort: 5432,
		connectionsPerHour: 14,
		sessionMinutes: 6,
		toOrigin: 30_000,
		toClient: 900_000,
	},
	{
		name: "Voice chat",
		protocol: "udp",
		port: 27015,
		forwardHost: "10.0.30.11",
		forwardPort: 27015,
		connectionsPerHour: 22,
		sessionMinutes: 24,
		toOrigin: 1_100_000,
		toClient: 1_300_000,
	},
];

export async function seedStreams(baseUrl: string, cookie: string, log: (message: string) => void): Promise<DemoStream[]> {
	const streams: DemoStream[] = [];
	for (const definition of STREAM_DEFINITIONS) {
		const response = await fetch(`${baseUrl}/_burrowgate/api/admin/streams`, {
			method: "POST",
			headers: { cookie, "content-type": "application/json", "x-burrowgate-admin": "1" },
			body: JSON.stringify({
				name: definition.name,
				incomingPort: definition.port,
				forwardHost: definition.forwardHost,
				forwardPort: definition.forwardPort,
				tcpEnabled: definition.protocol === "tcp",
				udpEnabled: definition.protocol === "udp",
				proxyProtocol: "disabled",
				incomingProxyProtocol: false,
				trustedProxyCidrs: [],
				certificateId: null,
				eventRetentionDays: 30,
				maxConnectionsPerIp: 8,
				connectionRateLimitEnabled: true,
				connectionRateLimitAlgorithm: "sliding-window",
				connectionRateLimitMax: 30,
				connectionRateLimitWindowMs: 60_000,
				connectionRateLimitPrecisionMs: 1_000,
				connectionRateLimitRefillRate: 1,
				connectionRateLimitRefillIntervalMs: 1_000,
				udpAmplificationMaxRatio: 10,
				effectiveAt: null,
			}),
		});
		const result = (await response.json()) as { stream?: { id: string }; error?: string };
		if (!response.ok || !result.stream) {
			log(`Skipped the ${definition.name} stream: ${result.error ?? `HTTP ${response.status}`}`);
			continue;
		}
		streams.push({ ...definition, id: result.stream.id });
	}
	return streams;
}

export async function seedStreamActivity(random: Random, streams: DemoStream[], pool: ClientPool, now: number): Promise<number> {
	let count = 0;
	let events: StreamEventRecord[] = [];
	let bandwidth: StreamBandwidthMinuteRecord[] = [];
	const flush = async () => {
		await repository.insertStreamEvents(events);
		await repository.addStreamBandwidthDeltas(bandwidth);
		count += events.length;
		events = [];
		bandwidth = [];
	};
	for (const stream of streams) {
		const event = (
			type: StreamEventRecord["event_type"],
			client: { ip: string; country: string; network: { asn: number; org: string } },
			createdAt: number,
		): StreamEventRecord => ({
			id: random.id("sevt"),
			stream_id: stream.id,
			incoming_port: stream.port,
			connection_id: null,
			protocol: stream.protocol,
			event_type: type,
			client_ip: client.ip,
			client_port: random.integer(32_768, 60_999),
			country_code: client.country,
			asn: client.network.asn,
			asn_org: client.network.org,
			network_privacy_json: null,
			crowdsec_json: null,
			reason: null,
			error: null,
			protection_rule_id: null,
			client_to_upstream_bytes: 0,
			upstream_to_client_bytes: 0,
			duration_ms: null,
			username: null,
			created_at: createdAt,
		});
		for (let hoursAgo = 9 * 24 - 1; hoursAgo >= 0; hoursAgo--) {
			const start = now - (hoursAgo + 1) * HOUR;
			const date = new Date(start);
			const evening = 0.35 + 0.65 * Math.max(0, Math.sin(((date.getHours() - 11) / 24) * Math.PI * 2));
			const flood = stream.name === "Minecraft" && hoursAgo >= 6 && hoursAgo < 7;
			const connections = Math.round(stream.connectionsPerHour * evening * (hoursAgo < 48 ? 1 : 0.4) * random.between(0.8, 1.2));
			for (let index = 0; index < connections; index++) {
				const client = pool.pick(random, pool.visitors);
				const connectedAt = start + Math.floor(random.next() * HOUR);
				const connectionId = random.id("conn");
				const opened = event("connected", client, connectedAt);
				opened.connection_id = connectionId;
				opened.reason = stream.protocol === "udp" ? "first datagram" : "raw TCP";
				events.push(opened);
				const duration = Math.round(stream.sessionMinutes * MINUTE * random.between(0.05, 2.4));
				if (connectedAt + duration >= now - 30_000) continue;
				const failed = random.chance(0.012);
				const closed = event(failed ? "upstream-error" : "disconnected", client, connectedAt + duration);
				closed.connection_id = connectionId;
				closed.client_port = opened.client_port;
				closed.duration_ms = duration;
				closed.client_to_upstream_bytes = Math.round(stream.toOrigin * random.between(0.1, 2.6));
				closed.upstream_to_client_bytes = Math.round(stream.toClient * random.between(0.1, 2.6));
				closed.error = failed ? "The origin closed the connection unexpectedly" : null;
				events.push(closed);
				const minutes = Math.max(1, Math.min(12, Math.round(duration / MINUTE)));
				for (let step = 0; step < minutes; step++) {
					bandwidth.push({
						stream_id: stream.id,
						incoming_port: stream.port,
						bucket_start: Math.floor((connectedAt + (duration * step) / minutes) / MINUTE) * MINUTE,
						ip: client.ip,
						country_code: client.country,
						protocol: stream.protocol,
						client_to_upstream_bytes: Math.round(closed.client_to_upstream_bytes / minutes),
						upstream_to_client_bytes: Math.round(closed.upstream_to_client_bytes / minutes),
					});
				}
			}
			const refused = Math.round((flood ? 190 : 2.2) * random.between(0.5, 1.5) * (hoursAgo < 48 ? 1 : 0.4));
			for (let index = 0; index < refused; index++) {
				const client = pool.pick(random, pool.attackers);
				const throttled = stream.protocol === "udp" && random.chance(0.5);
				const blocked = event(throttled ? "throttled" : "blocked", client, start + Math.floor(random.next() * HOUR));
				blocked.reason = throttled
					? "UDP amplification guard: reply throttled beyond 10x"
					: random.weighted([
							["Connection rate limit exceeded", flood ? 70 : 20],
							["IP rule", 30],
							[`Country rule: ${client.country}`, 22],
							["Too many connections from this address", 14],
							[`ASN rule: AS${client.network.asn}`, 8],
						] as const);
				events.push(blocked);
			}
			if (events.length >= 500) await flush();
		}
		for (let minutesAgo = 9 * 24 * 60; minutesAgo >= 0; minutesAgo -= minutesAgo > 30 * 60 ? 5 : 1) {
			if (stream.protocol !== "tcp") break;
			const hoursAgo = minutesAgo / 60;
			const down = stream.name === "PostgreSQL replica" && hoursAgo >= 20 && hoursAgo < 20.6;
			const timedOut = random.chance(down ? 0.95 : 0.002);
			await repository.addStreamOriginLatencyResult(stream.id, Math.floor(now / MINUTE) * MINUTE - minutesAgo * MINUTE, {
				timedOut,
				latencyMs: timedOut ? null : random.between(0.6, 3.4) + (random.chance(0.02) ? random.between(4, 20) : 0),
			});
		}
	}
	await flush();
	const minecraft = streams.find((stream) => stream.name === "Minecraft");
	if (minecraft) {
		const offenders = [...pool.attackers].sort((first, second) => second.weight - first.weight).slice(0, 14);
		for (const [index, offender] of offenders.entries()) {
			await addStreamIpRule(
				minecraft.id,
				offender.ip,
				"block",
				index % 3 === 0 ? "Connection flood" : "Repeated handshake abuse",
				index % 4 === 0 ? null : now + (index + 2) * 3 * HOUR,
			);
		}
		await addStreamIpRule(minecraft.id, "198.51.100.0/27", "allow", "Office network", null);
		await addStreamCountryRule(minecraft.id, "KP", "block", "No players and constant probing", null);
		await addStreamCountryRule(minecraft.id, "CN", "block", "Flood source during the last incident", now + 5 * 24 * HOUR);
		await addStreamAsnRule(minecraft.id, 14061, "block", "Datacenter addresses are not players", null);
	}
	return count;
}

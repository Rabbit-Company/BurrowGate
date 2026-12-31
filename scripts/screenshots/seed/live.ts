import { connectivityMonitor } from "../../../src/services/connectivity-monitor-service.ts";
import { streamProxyManager, type ActiveStreamConnection } from "../../../src/services/stream-proxy-service.ts";
import { systemMonitor } from "../../../src/services/system-monitor-service.ts";
import type { ClientPool } from "./clients.ts";
import type { Random } from "./random.ts";
import type { DemoStream } from "./streams.ts";

const GIB = 1024 ** 3;
const MINUTE = 60_000;

function liveConnections(random: Random, streams: DemoStream[], pool: ClientPool, now: number): ActiveStreamConnection[] {
	const connections: ActiveStreamConnection[] = [];
	for (const stream of streams) {
		const count = Math.max(2, Math.round((stream.connectionsPerHour * stream.sessionMinutes) / 60 / 2.4));
		for (let index = 0; index < count; index++) {
			const client = pool.pick(random, pool.visitors);
			const connectedAt = now - Math.round(random.between(0.5, stream.sessionMinutes * 2.2) * MINUTE);
			const minutes = (now - connectedAt) / MINUTE;
			connections.push({
				id: random.id("conn"),
				streamId: stream.id,
				incomingPort: stream.port,
				protocol: stream.protocol,
				clientIp: client.ip,
				clientPort: random.integer(32_768, 60_999),
				countryCode: client.country,
				asn: client.network.asn,
				asnOrg: client.network.org,
				networkPrivacy: [],
				connectedAt,
				lastActivityAt: now - random.integer(40, 9_000),
				clientToUpstreamBytes: Math.round(minutes * random.between(9_000, 140_000)),
				upstreamToClientBytes: Math.round(minutes * random.between(60_000, 1_900_000)),
				username: null,
			});
		}
	}
	return connections.sort((first, second) => second.connectedAt - first.connectedAt);
}

export function simulateLiveState(random: Random, streams: DemoStream[], pool: ClientPool, targets: readonly string[], now: number): number {
	const connections = liveConnections(random, streams, pool, now);
	const statuses = streamProxyManager.statusesView.bind(streamProxyManager);
	streamProxyManager.activeConnections = () => connections;
	streamProxyManager.statusesView = () =>
		statuses().map((status) => ({
			...status,
			activeTcpConnections: connections.filter((connection) => connection.streamId === status.id && connection.protocol === "tcp").length,
			activeUdpPeers: connections.filter((connection) => connection.streamId === status.id && connection.protocol === "udp").length,
		}));
	systemMonitor.getLatestSample = () => ({
		sample: {
			cpuPct: 17.4,
			memoryUsedBytes: 6.9 * GIB,
			memoryTotalBytes: 16 * GIB,
			diskUsedBytes: 98.5 * GIB,
			diskTotalBytes: 240 * GIB,
			networkRxBps: 8.6e6,
			networkTxBps: 41.2e6,
		},
		sampledAt: Date.now(),
	});
	connectivityMonitor.getLatestPings = () =>
		targets.map((target, index) => ({ target, latencyMs: 8.2 + index * 5.1, timedOut: false, checkedAt: Date.now(), state: "up" as const }));
	return connections.length;
}

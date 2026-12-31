import { repository } from "../../../src/db/repository.ts";
import type { AccessSessionRecord, BandwidthMinuteRecord, ChallengeFlowRecord } from "../../../src/types.ts";
import type { ClientPool } from "./clients.ts";
import type { Random } from "./random.ts";
import type { DemoSite } from "./sites.ts";

const MINUTE = 60_000;
const HOUR = 3_600_000;

function dayCurve(time: number): number {
	const date = new Date(time);
	const hour = date.getHours() + date.getMinutes() / 60;
	return 0.4 + 0.6 * Math.max(0, Math.sin(((hour - 6.5) / 24) * Math.PI * 2)) + 0.2 * Math.max(0, Math.sin(((hour - 15) / 24) * Math.PI * 2));
}

export async function seedChallenges(random: Random, sites: DemoSite[], pool: ClientPool, now: number): Promise<number> {
	const protectedSites = sites.filter((site) => site.mode === "challenge");
	let count = 0;
	for (let hoursAgo = 9 * 24 - 1; hoursAgo >= 0; hoursAgo--) {
		const start = now - (hoursAgo + 1) * HOUR;
		const spike = hoursAgo >= 9 && hoursAgo < 10 ? 3.2 : 1;
		const flows = Math.round(34 * dayCurve(start) * spike * (hoursAgo < 24 ? 1.2 : hoursAgo < 48 ? 1 : 0.35) * random.between(0.85, 1.15));
		for (let index = 0; index < flows; index++) {
			const createdAt = start + Math.floor(random.next() * HOUR);
			const hostile = random.chance(spike > 1 ? 0.6 : 0.12);
			const client = pool.pick(random, hostile ? pool.attackers : pool.visitors);
			const site = random.weighted(protectedSites.map((entry) => [entry, entry.share] as const));
			const status = hostile
				? random.weighted([
						["failed", 5],
						["expired", 4],
						["completed", 1],
					] as const)
				: random.weighted([
						["completed", 94],
						["expired", 4],
						["failed", 2],
					] as const);
			const flow: ChallengeFlowRecord = {
				id: random.id("flow"),
				site_id: site.record.id,
				return_path: random.pick(site.paths).path,
				client_ip: client.ip,
				user_agent_hash: random.id("ua"),
				current_step: status === "completed" ? 1 : 0,
				policy_json: site.record.challenge_policy_json,
				status,
				created_at: createdAt,
				expires_at: createdAt + 5 * MINUTE,
				completed_at: status === "completed" ? createdAt + random.integer(900, 4_200) : null,
			};
			await repository.insertFlow(flow);
			count++;
		}
	}
	return count;
}

export async function seedSessions(random: Random, sites: DemoSite[], pool: ClientPool, now: number, memberIds: Map<string, string[]>): Promise<number> {
	const protectedSites = sites.filter((site) => site.mode === "challenge");
	let count = 0;
	for (let index = 0; index < 184; index++) {
		const site = random.weighted(protectedSites.map((entry) => [entry, entry.share] as const));
		const client = pool.pick(random, pool.visitors);
		const createdAt = now - Math.floor(random.next() ** 1.6 * 20 * HOUR) - random.integer(20_000, 9 * MINUTE);
		const lastSeenAt = Math.min(now - random.integer(2_000, 40_000), createdAt + Math.floor(random.next() * (now - createdAt)));
		const members = memberIds.get(site.key) ?? [];
		const member = members.length ? random.pick(members) : null;
		const revoked = random.chance(0.05);
		const session: AccessSessionRecord = {
			id: random.id("sess"),
			site_id: site.record.id,
			token_hash: random.id("hash"),
			initial_ip: client.ip,
			last_ip: client.ip,
			user_agent_hash: random.id("ua"),
			created_at: createdAt,
			last_seen_at: lastSeenAt,
			expires_at: createdAt + site.record.session_ttl_seconds * 1_000,
			revoked_at: revoked ? lastSeenAt + random.integer(1_000, 60_000) : null,
			verification_summary_json: JSON.stringify({ providers: ["pow-sha256"] }),
			request_count: Math.max(1, Math.round(4 + random.next() ** 3 * 900)),
			country_code: client.country,
			asn: client.network.asn,
			asn_org: client.network.org,
			access_user_id: member,
			authenticated_at: member ? createdAt + random.integer(4_000, 40_000) : null,
			origin_id: site.originId,
			sso_sid: null,
		};
		await repository.insertSession(session);
		count++;
	}
	return count;
}

export async function seedBandwidth(random: Random, sites: DemoSite[], pool: ClientPool, now: number): Promise<number> {
	const end = Math.floor(now / MINUTE) * MINUTE;
	const sizes: Record<string, number> = { shop: 210_000, app: 64_000, api: 9_000, docs: 120_000, grafana: 38_000, status: 14_000 };
	let rows = 0;
	let batch: BandwidthMinuteRecord[] = [];
	const flush = async () => {
		await repository.addBandwidthDeltas(batch);
		rows += batch.length;
		batch = [];
	};
	for (let minutesAgo = 9 * 24 * 60; minutesAgo >= 0; minutesAgo -= minutesAgo > 30 * 60 ? 5 : 1) {
		const bucket = end - minutesAgo * MINUTE;
		const dense = minutesAgo <= 30 * 60;
		const active = Math.max(2, Math.round((dense ? 9 : 5) * dayCurve(bucket) * random.between(0.7, 1.3)));
		const seen = new Set<string>();
		for (let index = 0; index < active; index++) {
			const kind = random.next();
			const client = kind < 0.2 ? pool.pick(random, pool.integrations) : kind < 0.27 ? pool.pick(random, pool.bots) : pool.pick(random, pool.visitors);
			const site =
				client.kind === "integration" ? sites.find((entry) => entry.key === "api")! : random.weighted(sites.map((entry) => [entry, entry.share] as const));
			const websocket = site.key === "app" && random.chance(0.18);
			const key = `${site.key}|${client.ip}|${websocket}`;
			if (seen.has(key)) continue;
			seen.add(key);
			const requests = Math.max(1, Math.round((dense ? 6 : 30) * random.next() ** 2 * 6));
			const sent = Math.round(requests * sizes[site.key]! * random.between(0.25, 1.9) * (websocket ? 0.2 : 1));
			const received = Math.round(requests * random.between(500, 2_600) + (site.key === "api" ? requests * random.between(300, 4_000) : 0));
			batch.push({
				site_id: site.record.id,
				bucket_start: bucket,
				ip: client.ip,
				country_code: client.country,
				protocol: websocket ? "websocket" : "http",
				client_received_bytes: received,
				client_sent_bytes: sent,
				upstream_sent_bytes: Math.round(received * random.between(1.02, 1.12)),
				upstream_received_bytes: Math.round(sent * random.between(0.24, 0.98)),
			});
		}
		if (batch.length >= 400) await flush();
	}
	await flush();
	return rows;
}

export async function seedOriginHealth(random: Random, sites: DemoSite[], now: number): Promise<number> {
	const end = Math.floor(now / MINUTE) * MINUTE;
	let checks = 0;
	for (const [index, site] of sites.entries()) {
		if (!site.originId) continue;
		const base = 6 + index * 4;
		for (let minutesAgo = 9 * 24 * 60; minutesAgo >= 0; minutesAgo -= minutesAgo > 30 * 60 ? 5 : 1) {
			const hoursAgo = minutesAgo / 60;
			let failure = 0.0015;
			let slow = 1;
			if (site.key === "api" && hoursAgo >= 14 && hoursAgo < 14.9) {
				failure = 0.72;
				slow = 9;
			}
			if (site.key === "grafana" && hoursAgo >= 61 && hoursAgo < 63) failure = 1;
			if (site.key === "app" && hoursAgo >= 131 && hoursAgo < 131.6) failure = 0.4;
			const timedOut = random.chance(failure);
			await repository.addOriginLatencyResult(site.originId, site.record.id, end - minutesAgo * MINUTE, {
				timedOut,
				latencyMs: timedOut ? null : (base + random.between(0, 14) + (random.chance(0.03) ? random.between(20, 90) : 0)) * slow,
			});
			checks++;
		}
	}
	return checks;
}

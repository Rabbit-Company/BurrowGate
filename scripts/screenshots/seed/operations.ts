import { repository } from "../../../src/db/repository.ts";
import { createDnsProvider } from "../../../src/services/dns-provider-service.ts";
import type { FirewallSyncProviderRecord, NotificationEventType, NotificationSeverity } from "../../../src/types.ts";
import type { Random } from "./random.ts";
import type { DemoSite } from "./sites.ts";
import type { DemoStream } from "./streams.ts";

const MINUTE = 60_000;
const HOUR = 3_600_000;
const DAY = 86_400_000;

interface Alert {
	hoursAgo: number;
	type: NotificationEventType;
	severity: NotificationSeverity;
	summary: string;
	site?: string;
	stream?: string;
	failed?: boolean;
}

const ALERTS: readonly Alert[] = [
	{ hoursAgo: 0.4, type: "ip_banned", severity: "warning", summary: "203.0.113.77 was banned for 1 hour after repeated challenge failures", site: "shop" },
	{ hoursAgo: 2.1, type: "system_resource_normal", severity: "info", summary: "CPU usage is back to normal at 31%" },
	{ hoursAgo: 2.6, type: "system_resource_high", severity: "warning", summary: "CPU usage reached 91%" },
	{ hoursAgo: 9.2, type: "ip_banned", severity: "warning", summary: "198.51.100.143 was banned for 24 hours by rule BG-CORE-2001", site: "shop" },
	{ hoursAgo: 9.4, type: "ip_banned", severity: "warning", summary: "2001:db8:52b::c00d was banned for 24 hours by rule BG-CORE-1002", site: "app" },
	{
		hoursAgo: 9.5,
		type: "stream_ip_banned",
		severity: "warning",
		summary: "203.0.113.201 was banned after exceeding the connection rate",
		stream: "Minecraft",
	},
	{ hoursAgo: 14.1, type: "pool_recovered", severity: "info", summary: "All origins of Public API are healthy again", site: "api" },
	{ hoursAgo: 14.2, type: "origin_recovered", severity: "info", summary: "Origin 10.0.10.31:8000 recovered after 43 minutes", site: "api" },
	{ hoursAgo: 14.9, type: "pool_unhealthy", severity: "critical", summary: "Every origin of Public API is failing health checks", site: "api", failed: true },
	{ hoursAgo: 14.9, type: "origin_unhealthy", severity: "critical", summary: "Origin 10.0.10.31:8000 failed 3 health checks in a row", site: "api" },
	{
		hoursAgo: 31,
		type: "stream_origin_recovered",
		severity: "info",
		summary: "Upstream 10.0.30.12:5432 accepts connections again",
		stream: "PostgreSQL replica",
	},
	{
		hoursAgo: 31.3,
		type: "stream_origin_unhealthy",
		severity: "critical",
		summary: "Upstream 10.0.30.12:5432 refused 3 connections in a row",
		stream: "PostgreSQL replica",
	},
	{ hoursAgo: 52, type: "internet_up", severity: "info", summary: "Internet connectivity was restored after 12 minutes" },
	{ hoursAgo: 52.2, type: "internet_down", severity: "critical", summary: "Every connectivity target stopped answering" },
	{ hoursAgo: 61, type: "origin_recovered", severity: "info", summary: "Origin 10.0.20.5:3000 recovered after 2 hours", site: "grafana" },
	{ hoursAgo: 63, type: "origin_unhealthy", severity: "critical", summary: "Origin 10.0.20.5:3000 failed 3 health checks in a row", site: "grafana" },
];

export async function seedOperations(random: Random, sites: DemoSite[], streams: DemoStream[], now: number): Promise<number> {
	await createDnsProvider({
		name: "Internal BIND",
		type: "rfc2136",
		config: {
			server: "ns1.example.com",
			port: 53,
			zone: "example.com",
			tsigKeyName: "burrowgate-acme",
			tsigAlgorithm: "hmac-sha256",
			tsigSecret: random.id("tsig"),
		},
	});
	const whitelist: Array<[string, string]> = [
		["198.51.100.0/27", "Office network"],
		["2001:db8:a11::/48", "Monitoring probes"],
		["192.0.2.64/28", "Payment provider webhooks"],
	];
	for (const [index, [cidr, note]] of whitelist.entries()) {
		await repository.insertFirewallSyncWhitelistCidr({ id: random.id("fw_allow"), network_cidr: cidr, note, created_at: now - (40 - index * 9) * DAY });
	}
	const providers: Array<Pick<FirewallSyncProviderRecord, "name" | "type" | "max_entries" | "last_applied_count" | "config_json">> = [
		{
			name: "Edge firewall",
			type: "nftables",
			max_entries: 100_000,
			last_applied_count: 53,
			config_json: JSON.stringify({ table: "inet burrowgate", set: "banned" }),
		},
		{
			name: "Cloudflare account list",
			type: "cloudflare",
			max_entries: 10_000,
			last_applied_count: 53,
			config_json: JSON.stringify({ listName: "burrowgate_banned" }),
		},
		{
			name: "Office gateway",
			type: "unifi",
			max_entries: 2_000,
			last_applied_count: 53,
			config_json: JSON.stringify({ baseUrl: "https://unifi.example.com", site: "default" }),
		},
	];
	for (const [index, provider] of providers.entries()) {
		await repository.insertFirewallSyncProvider({
			id: random.id("firewall_sync_provider"),
			...provider,
			enabled: 1,
			acknowledged_no_whitelist: 0,
			last_checked_at: now - random.integer(2, 9) * 1_000,
			last_synced_at: now - (11 + index * 3) * MINUTE,
			last_sync_status: "ok",
			last_sync_error: null,
			last_applied_hash: random.id("hash"),
			created_at: now - (90 - index * 20) * DAY,
			updated_at: now - (12 - index * 3) * DAY,
		});
	}
	for (const alert of ALERTS) {
		const occurredAt = now - Math.round(alert.hoursAgo * HOUR);
		const siteId = alert.site ? sites.find((site) => site.key === alert.site)!.record.id : null;
		const streamId = alert.stream ? (streams.find((stream) => stream.name === alert.stream)?.id ?? null) : null;
		if (alert.stream && !streamId) continue;
		const targets: Array<{ site: string | null; stream: string | null }> =
			siteId || streamId
				? [{ site: siteId, stream: streamId }]
				: [{ site: sites[0]!.record.id, stream: null }, ...(streams[0] ? [{ site: null, stream: streams[0].id }] : [])];
		for (const target of targets) {
			const id = random.id("ntf");
			await repository.insertNotificationEvent({
				id,
				site_id: target.site,
				stream_id: target.stream,
				type: alert.type,
				severity: alert.severity,
				summary: alert.summary,
				payload_json: JSON.stringify({ summary: alert.summary }),
				occurred_at: occurredAt,
				created_at: occurredAt,
			});
			await repository.insertNotificationOutbox({
				id: random.id("out"),
				event_id: id,
				site_id: target.site,
				stream_id: target.stream,
				status: alert.failed ? "failed" : "delivered",
				attempts: alert.failed ? 5 : 1,
				next_attempt_at: occurredAt,
				last_error: alert.failed ? "Webhook answered with HTTP 503" : null,
				created_at: occurredAt,
				delivered_at: alert.failed ? null : occurredAt + random.integer(180, 900),
			});
		}
	}
	return ALERTS.length;
}

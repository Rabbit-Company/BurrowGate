import { Logger } from "../logger.ts";

async function services() {
	const [repository, network, balancer, originHealth, routeNetwork, routePolicy, staticCache, streamHealth, streamNetwork, streamProxy, tls] =
		await Promise.all([
			import("../db/repository.ts"),
			import("../services/ip-rule-service.ts"),
			import("../services/load-balancer-service.ts"),
			import("../services/origin-health-service.ts"),
			import("../services/route-ip-rule-service.ts"),
			import("../services/route-policy-service.ts"),
			import("../services/static-cache-service.ts"),
			import("../services/stream-health-service.ts"),
			import("../services/stream-ip-rule-service.ts"),
			import("../services/stream-proxy-service.ts"),
			import("../services/tls-listener-service.ts"),
		]);
	return {
		repository: repository.repository,
		invalidateAllNetworkPolicy: network.invalidateAllNetworkPolicy,
		loadBalancer: balancer.loadBalancer,
		originHealthManager: originHealth.originHealthManager,
		invalidateAllRouteNetworkPolicy: routeNetwork.invalidateAllRouteNetworkPolicy,
		invalidateAllRoutePolicyCache: routePolicy.invalidateAllRoutePolicyCache,
		staticAssetCache: staticCache.staticAssetCache,
		streamHealthManager: streamHealth.streamHealthManager,
		invalidateAllStreamNetworkPolicy: streamNetwork.invalidateAllStreamNetworkPolicy,
		streamProxyManager: streamProxy.streamProxyManager,
		requestTlsReload: tls.requestTlsReload,
	};
}

type Services = Awaited<ReturnType<typeof services>>;

export interface ClusterRefresh {
	everything: boolean;
	tables: Set<string>;
	streams: Set<string>;
}

let pending: ClusterRefresh | null = null;
let running: Promise<void> | null = null;

function report(error: unknown, message: string, extra?: Record<string, unknown>): void {
	Logger.error(`Cluster: ${message}`, { error, ...extra });
}

async function refreshStreams({ repository, streamProxyManager, streamHealthManager }: Services, ids: Iterable<string>): Promise<void> {
	for (const id of ids) {
		const stream = await repository.streamById(id);
		if (stream) await streamProxyManager.apply(stream).catch((error) => report(error, "failed to apply a stream that changed on another server", { id }));
		else await streamProxyManager.remove(id).catch((error) => report(error, "failed to remove a stream that was deleted on another server", { id }));
		await streamHealthManager.refresh(id).catch((error) => report(error, "failed to refresh stream health checks", { id }));
	}
}

async function refreshAllStreams({ repository, streamProxyManager, streamHealthManager }: Services): Promise<void> {
	const current = new Set((await repository.allStreams()).map((stream) => stream.id));
	for (const status of streamProxyManager.statusesView()) {
		if (!current.has(status.id)) await streamProxyManager.remove(status.id);
	}
	await streamProxyManager.start();
	await streamHealthManager.initialize();
}

async function apply(refresh: ClusterRefresh): Promise<void> {
	const loaded = await services();
	const {
		requestTlsReload,
		invalidateAllNetworkPolicy,
		invalidateAllRouteNetworkPolicy,
		invalidateAllRoutePolicyCache,
		loadBalancer,
		originHealthManager,
		staticAssetCache,
		invalidateAllStreamNetworkPolicy,
	} = loaded;
	const changed = (...tables: string[]): boolean => refresh.everything || tables.some((table) => refresh.tables.has(table));
	if (changed("certificates", "site_tls_settings", "sites")) {
		await requestTlsReload().catch((error) => report(error, "failed to reload the TLS listener after a change from another server"));
	}
	if (changed("ip_rules", "country_rules", "asn_rules")) invalidateAllNetworkPolicy();
	if (changed("route_ip_rules", "route_country_rules", "route_asn_rules")) invalidateAllRouteNetworkPolicy();
	if (changed("route_policies")) invalidateAllRoutePolicyCache();
	if (changed("site_origins", "sites")) {
		await loadBalancer.initialize().catch((error) => report(error, "failed to refresh the origin map after a change from another server"));
		await originHealthManager.initialize().catch((error) => report(error, "failed to refresh origin health checks after a change from another server"));
		staticAssetCache.purge({});
	}
	if (changed("stream_ip_rules", "stream_country_rules", "stream_asn_rules")) invalidateAllStreamNetworkPolicy();
	if (changed("crowdsec_settings")) {
		await import("../services/crowdsec-service.ts")
			.then(async ({ crowdSecService }) => await crowdSecService.reload())
			.catch((error) => report(error, "failed to reload CrowdSec after a change from another server"));
	}
	if (changed("tunnels", "tunnel_settings")) {
		await import("../services/tunnel-service.ts")
			.then(async ({ tunnelService }) => await tunnelService.reload())
			.catch((error) => report(error, "failed to reload tunnels after a change from another server"));
	}
	if (refresh.everything) await refreshAllStreams(loaded).catch((error) => report(error, "failed to refresh streams after loading a full copy"));
	else if (refresh.streams.size > 0) await refreshStreams(loaded, refresh.streams);
}

async function drain(): Promise<void> {
	while (pending) {
		const next = pending;
		pending = null;
		await apply(next).catch((error) => report(error, "failed to refresh runtime state after a change from another server"));
	}
}

export function queueClusterRefresh(change: { everything?: boolean; tables?: Iterable<string>; streams?: Iterable<string> }): Promise<void> {
	pending ??= { everything: false, tables: new Set(), streams: new Set() };
	if (change.everything) pending.everything = true;
	for (const table of change.tables ?? []) pending.tables.add(table);
	for (const id of change.streams ?? []) pending.streams.add(id);
	running ??= drain().finally(() => {
		running = null;
	});
	return running;
}

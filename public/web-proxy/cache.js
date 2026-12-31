import { byId, runWithButton, showToast } from "../admin-shared.js";
import { confirmAction } from "../ui/confirm.js";
import { api } from "./api.js";
import { formatBytes, formatNumber } from "./format.js";
import { loadMetrics } from "./metrics.js";
import { store } from "./store.js";

function renderCacheMetrics(metrics) {
	const value = metrics ?? {};
	byId("cacheHitRatio").textContent = `${(Number(value.hitRatio ?? 0) * 100).toFixed(2)}%`;
	byId("cacheLookups").textContent = `${formatNumber(value.hits)} / ${formatNumber(value.misses)}`;
	byId("cacheEntries").textContent = `${formatNumber(value.entries)} / ${formatNumber(value.maxEntries)}`;
	byId("cacheBytes").textContent = `${formatBytes(value.bytes)} / ${formatBytes(value.maxBytes)}`;
	byId("cacheBypasses").textContent = formatNumber(value.bypasses);
	byId("cacheStores").textContent = formatNumber(value.stores);
	byId("cacheEvictions").textContent = `${formatNumber(value.evictions)} / ${formatNumber(value.expired)}`;
	byId("cacheBytesServed").textContent = formatBytes(value.bytesServed);
}

export async function loadCacheMetrics(siteId = store.selectedSiteId) {
	const response = await api(siteId ? `/cache?siteId=${encodeURIComponent(siteId)}` : "/cache", {}, false);
	if (store.selectedSiteId !== siteId) return;
	renderCacheMetrics(response.metrics);
}

async function purgeSiteCache(allSites = false) {
	const siteId = store.selectedSiteId;
	if (!allSites && !siteId) return;
	const pathPrefix = allSites ? "" : byId("cachePurgePath").value.trim();
	const target = allSites ? "/cache/purge" : `/cache/purge?siteId=${encodeURIComponent(siteId)}`;
	const result = await api(
		target,
		{ method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(allSites ? { allSites: true } : { pathPrefix }) },
		false,
	);
	if (allSites) await loadCacheMetrics(siteId);
	else renderCacheMetrics(result.metrics);
	showToast(`Purged ${formatNumber(result.purged)} cached entr${result.purged === 1 ? "y" : "ies"}.`);
}

async function purgeRouteCache() {
	if (!store.editingRoutePolicyId) return;
	const result = await api("/cache/purge", {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({ routePolicyId: store.editingRoutePolicyId }),
	});
	showToast(`Purged ${formatNumber(result.purged)} cached entr${result.purged === 1 ? "y" : "ies"} for this route policy.`);
}

export function bindCacheActions() {
	byId("purgeRouteCache").addEventListener(
		"click",
		(event) =>
			void runWithButton(event.currentTarget, async () => {
				if (await confirmAction("Purge every cached response stored by this route policy?")) await purgeRouteCache();
			}),
	);
	byId("refreshCache").addEventListener(
		"click",
		(event) => void runWithButton(event.currentTarget, async () => await Promise.all([loadCacheMetrics(), loadMetrics()])),
	);
	byId("purgeCacheSite").addEventListener(
		"click",
		(event) =>
			void runWithButton(event.currentTarget, async () => {
				const prefix = byId("cachePurgePath").value.trim();
				if (await confirmAction(prefix ? `Purge cached entries whose path starts with ${prefix}?` : "Purge every cached response for this site?"))
					await purgeSiteCache(false);
			}),
	);
	byId("purgeCacheAll").addEventListener(
		"click",
		(event) =>
			void runWithButton(event.currentTarget, async () => {
				if (await confirmAction("Purge all in-memory static cache entries for every site?")) await purgeSiteCache(true);
			}),
	);
}

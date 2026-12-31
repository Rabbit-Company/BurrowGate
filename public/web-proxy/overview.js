import { byId } from "../admin-shared.js";
import { renderSparkline } from "../charts/chart.js";
import { api, queryString } from "./api.js";
import { rangeDurationLabel, rangeQuery } from "./date-range.js";
import { formatDuration, formatNumber } from "./format.js";
import { renderOriginHealthBanner } from "./origins.js";
import { tableState } from "./tables.js";
import { store } from "./store.js";

let overviewRequestId = 0;

const OVERVIEW_TILES = [
	{ name: "requests", key: "requests24h", trend: "requests", better: "none", format: formatNumber },
	{ name: "uniqueIps", key: "uniqueIps24h", trend: "uniqueIps", better: "none", format: formatNumber },
	{ name: "blocked", key: "blocked24h", trend: "blocked", better: "lower", format: formatNumber },
	{ name: "errors", key: "errors24h", trend: "errors", better: "lower", format: formatNumber },
	{ name: "latency", key: "averageLatency24h", trend: "averageLatency", better: "lower", format: formatDuration },
	{ name: "challenges", key: "challenges24h", trend: "challenges", better: "none", format: formatNumber },
	{ name: "cacheHitRatio", key: "cacheHitRatio", trend: "cacheHitRatio", better: "higher", format: (value) => `${(Number(value) * 100).toFixed(2)}%` },
];

function overviewChange(tile, overview, measuredNow) {
	const previous = overview.previous;
	if (!previous || !measuredNow) return null;
	const before = Number(previous[tile.key]);
	const now = Number(overview[tile.key]);
	if (!Number.isFinite(before) || !Number.isFinite(now)) return null;
	if (tile.name === "cacheHitRatio") {
		if (!(Number(previous.cacheLookups) > 0)) return null;
		return { amount: (now - before) * 100, unit: " pts", before };
	}
	if (tile.name === "latency" && !(Number(previous.requests24h) > 0)) return null;
	if (!(before > 0)) return null;
	return { amount: ((now - before) / before) * 100, unit: "%", before };
}

function overviewChangeText(change) {
	const size = Math.abs(change.amount);
	if (size < 0.05) return `0${change.unit}`;
	const figure = size < 10 ? size.toFixed(1) : formatNumber(Math.round(size));
	return `${change.amount > 0 ? "+" : "-"}${figure}${change.unit}`;
}

function renderOverviewComparison(overview) {
	const points = overview.trend?.points ?? [];
	const previousLabel = rangeDurationLabel(overview.rangeDurationMs ?? store.selectedRangeTo - store.selectedRangeFrom);
	for (const tile of OVERVIEW_TILES) {
		const series = points.map((point) => point[tile.trend]);
		const measuredNow = tile.name === "cacheHitRatio" || tile.name === "latency" ? series.some((value) => value !== null && value !== undefined) : true;
		renderSparkline(byId(`${tile.name}Trend`), series);
		const badge = byId(`${tile.name}Delta`);
		const change = overviewChange(tile, overview, measuredNow);
		badge.hidden = !change;
		if (!change) continue;
		const rising = change.amount >= 0.05;
		const falling = change.amount <= -0.05;
		const good = (tile.better === "lower" && falling) || (tile.better === "higher" && rising);
		const bad = (tile.better === "lower" && rising) || (tile.better === "higher" && falling);
		badge.textContent = overviewChangeText(change);
		badge.dataset.tone = good ? "good" : bad ? "bad" : "none";
		badge.title = `${tile.format(change.before)} in the previous ${previousLabel}`;
	}
}

export async function loadOverview() {
	const requestId = ++overviewRequestId;
	const selectedDuration = store.selectedRangeTo - store.selectedRangeFrom;
	const rangeLabel = rangeDurationLabel(selectedDuration);
	byId("requestsStatLabel").textContent = `Requests (${rangeLabel})`;
	byId("uniqueIpsStatLabel").textContent = `Unique IPs (${rangeLabel})`;
	byId("blockedStatLabel").textContent = `Blocked (${rangeLabel})`;
	byId("errorsStatLabel").textContent = `5xx errors (${rangeLabel})`;
	byId("latencyStatLabel").textContent = `Average latency (${rangeLabel})`;
	byId("challengesStatLabel").textContent = `Challenges (${rangeLabel})`;
	byId("cacheHitRatioStatLabel").textContent = `Cache hit ratio (${rangeLabel})`;

	const overview = await api(`/overview?${queryString(rangeQuery())}`);
	if (requestId !== overviewRequestId) return;

	const formatted = {
		requests24h: formatNumber(overview.requests24h),
		uniqueIps24h: formatNumber(overview.uniqueIps24h),
		blocked24h: formatNumber(overview.blocked24h),
		errors24h: formatNumber(overview.errors24h),
		averageLatency24h: formatDuration(overview.averageLatency24h),
		challenges24h: formatNumber(overview.challenges24h),
		activeSessions: formatNumber(overview.activeSessions),
		cacheHitRatioStat: `${(Number(overview.cacheHitRatio ?? 0) * 100).toFixed(2)}%`,
	};
	for (const [id, value] of Object.entries(formatted)) byId(id).textContent = value;
	renderOverviewComparison(overview);

	const resolvedRangeLabel = rangeDurationLabel(overview.rangeDurationMs ?? selectedDuration);
	byId("requestsStatLabel").textContent = `Requests (${resolvedRangeLabel})`;
	byId("uniqueIpsStatLabel").textContent = `Unique IPs (${resolvedRangeLabel})`;
	byId("blockedStatLabel").textContent = `Blocked (${resolvedRangeLabel})`;
	byId("errorsStatLabel").textContent = `5xx errors (${resolvedRangeLabel})`;
	byId("latencyStatLabel").textContent = `Average latency (${resolvedRangeLabel})`;
	byId("challengesStatLabel").textContent = `Challenges (${resolvedRangeLabel})`;
	byId("cacheHitRatioStatLabel").textContent = `Cache hit ratio (${resolvedRangeLabel})`;
	byId("errorRate24h").textContent = `${Number(overview.errorRate24h ?? 0).toFixed(2)}% error rate`;
	byId("retentionNote").textContent =
		`Only the selected page is loaded. Request events are retained for ${overview.retentionDays} day${overview.retentionDays === 1 ? "" : "s"}.`;
	if (overview.site) {
		const origin = overview.site.originType === "static" ? `${overview.site.staticRoot} (static)` : overview.site.originUrl;
		byId("siteDescription").textContent = `${overview.site.name} | ${overview.site.publicHost} → ${origin}`;
	}
	renderOriginHealthBanner(overview.originHealth);
	const defaultSize = String(overview.defaultPageSize ?? 50);
	for (const id of ["eventPageSize", "bandwidthPageSize", "sessionPageSize", "rulePageSize"]) {
		const select = byId(id);
		if ([...select.options].some((option) => option.value === defaultSize)) select.value = defaultSize;
	}
	tableState.traffic.pageSize = Number(byId("eventPageSize").value);
	tableState.bandwidth.pageSize = Number(byId("bandwidthPageSize").value);
	tableState.sessions.pageSize = Number(byId("sessionPageSize").value);
	tableState.rules.pageSize = Number(byId("rulePageSize").value);
}

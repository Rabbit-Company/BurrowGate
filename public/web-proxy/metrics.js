import { byId, escapeHtml, showToast } from "../admin-shared.js";
import { axisTimeLabel, renderBreakdown, renderChart, setChartWaiting, toBitrate } from "../charts/chart.js";
import { api, queryString } from "./api.js";
import { rangeQuery } from "./date-range.js";
import { formatBitrate, formatBytes, formatDate, formatDuration, formatNumber, truncate } from "./format.js";
import { applyDateRangeValues } from "./main.js";
import { store } from "./store.js";

function metricValueFormatter(format) {
	if (format === "duration") return (value) => formatDuration(Number(value));
	if (format === "bytes") return (value) => formatBytes(Number(value));
	if (format === "bitrate") return (value) => formatBitrate(Number(value));
	if (format === "percentage") return (value) => `${Number(value).toFixed(1)}%`;
	return (value) => formatNumber(Math.round(Number(value)));
}

const CHART_SERIES_COLORS = {
	requests: "blue",
	hits: "blue",
	created: "blue",
	verified: "blue",
	misses: "orange",
	monitored: "orange",
	challenge: "orange",
	challenged: "orange",
	expired: "orange",
	blocked: "red",
	block: "red",
	revoked: "red",
	errors: "red",
	maxLatencyMs: "red",
	timeoutPct: "red",
	status2xx: "green",
	status3xx: "blue",
	status4xx: "amber",
	status5xx: "red",
	statusOther: "slate",
	under50: "green",
	from50: "lime",
	from100: "amber",
	from250: "tangerine",
	from500: "orange",
	from1000: "red",
	from2500: "crimson",
	bypasses: "teal",
	bypassed: "teal",
	averageLatency: "teal",
	avgLatencyMs: "teal",
	hitRatio: "green",
	clean: "green",
	allow: "green",
	active: "green",
	minLatencyMs: "green",
	rateLimited: "amber",
};

function applyChartSelection(from, to) {
	const start = Math.max(store.selectedRangeFrom, from);
	const end = Math.min(store.selectedRangeTo, to);
	if (end - start < 60_000 || (start === store.selectedRangeFrom && end === store.selectedRangeTo)) return;
	void applyDateRangeValues(start, end, "Graph selection applied").catch((error) => showToast(error.message, "bad"));
}

function botChartDefinition(metrics, definition) {
	if (metrics.section !== "bots") return definition;
	if (!definition.timeSeries) {
		return {
			...definition,
			data: (definition.data ?? []).filter((point) => (definition.datasets ?? []).some((dataset) => Number(point[dataset.key]) > 0)),
		};
	}
	const activeKeys = new Set((metrics.bots ?? []).filter((bot) => Number(bot.count) > 0).map((bot) => bot.key));
	return { ...definition, datasets: (definition.datasets ?? []).filter((dataset) => activeKeys.has(dataset.key)) };
}

function siteChartDefinition(metrics, definition) {
	if (metrics.section !== "sites") return definition;
	const catalog = metrics.primary?.datasets ?? [];
	if (catalog.length <= 6) return definition;
	const selected = catalog.slice(0, 5);
	const remaining = catalog.slice(5);
	if (definition.timeSeries) {
		return {
			...definition,
			datasets: [...selected, { key: "__other__", label: `Other (${remaining.length})` }],
			data: (definition.data ?? []).map((point) => ({
				...point,
				__other__: remaining.reduce((sum, dataset) => sum + Number(point[dataset.key] ?? 0), 0),
			})),
		};
	}
	const selectedKeys = new Set(selected.map((dataset) => dataset.key));
	const selectedRows = (definition.data ?? []).filter((row) => selectedKeys.has(row.key));
	const otherRows = (definition.data ?? []).filter((row) => !selectedKeys.has(row.key));
	const otherRequests = otherRows.reduce((sum, row) => sum + Number(row.requests ?? 0), 0);
	const otherLatencyTotal = otherRows.reduce((sum, row) => sum + Number(row.averageLatency ?? 0) * Number(row.requests ?? 0), 0);
	return {
		...definition,
		data: [
			...selectedRows,
			{
				key: "__other__",
				label: `Other (${otherRows.length})`,
				requests: otherRequests,
				averageLatency: otherRequests > 0 ? Math.round(otherLatencyTotal / otherRequests) : 0,
			},
		],
	};
}

function parseChartViewKey(key) {
	const [section, slot, bitrate] = key.split(":");
	return { section, slot, isBitrate: bitrate === "bitrate" };
}

async function fetchSectionMetrics(section) {
	return api(`/metrics?${queryString({ ...rangeQuery(), section })}`, {}, section !== "sites");
}

let chartViewRequestId = 0;

async function refreshChartView() {
	const requestId = ++chartViewRequestId;
	const { section, slot, isBitrate } = parseChartViewKey(store.chartViewSelection);
	let metrics = store.latestMetrics;
	if (section !== store.latestMetrics?.section) {
		setChartWaiting(byId("trafficChart"));
		try {
			metrics = await fetchSectionMetrics(section);
		} catch (error) {
			if (requestId !== chartViewRequestId) return;
			showToast(error.message, "bad");
			store.chartViewSelection = `${store.activeTab}:primary`;
			byId("chartView").value = store.chartViewSelection;
			metrics = store.latestMetrics;
		}
	}
	if (requestId !== chartViewRequestId || !metrics) return;

	const definition = siteChartDefinition(metrics, botChartDefinition(metrics, metrics[slot] ?? metrics.primary));
	const display = isBitrate ? toBitrate(definition, metrics.bucketMs) : definition;
	const title = byId("chartView").selectedOptions[0]?.textContent ?? display.title;
	const rangeDurationMs = Number(metrics.rangeDurationMs ?? store.selectedRangeTo - store.selectedRangeFrom);
	const bucketMs = Number(metrics.bucketMs ?? 60_000);
	const hour12 = store.dateTimeFormat === "browser" ? undefined : store.dateTimeFormat === "mdy-12";
	byId("primaryChartTitle").textContent = title;
	byId("primaryChartSubtitle").textContent = display.subtitle;
	renderChart(byId("trafficChart"), display, {
		id: `web-proxy:${store.chartViewSelection}`,
		title,
		tools: byId("trafficChartTools"),
		format: metricValueFormatter(display.valueFormat),
		timeLabel: (bucket, detailed) => (detailed ? formatDate(new Date(Number(bucket))) : axisTimeLabel(bucket, rangeDurationMs, hour12)),
		bucketMs,
		grid: { bucketMs, bucketCount: metrics.bucketCount, end: store.selectedRangeTo },
		colors: CHART_SERIES_COLORS,
		onSelectRange: applyChartSelection,
	});
	renderBreakdown(byId("primarySummary"), slot === "secondary" ? metrics.breakdown : [], formatNumber);
}

function renderMetrics() {
	if (!store.latestMetrics) return;
	if (store.latestMetrics.section === "bandwidth") renderBandwidthDetails(store.latestMetrics);
	if (store.latestMetrics.section === "cache") renderCacheDetails(store.latestMetrics.cache);
	if (store.latestMetrics.section === "protection") renderProtectionDetails(store.latestMetrics);
	void refreshChartView();
}

function renderCacheDetails(cache) {
	const totals = cache?.totals ?? {};
	byId("cacheHistoryHitRatio").textContent = `${(Number(totals.hitRatio ?? 0) * 100).toFixed(2)}%`;
	byId("cacheHistoryLookups").textContent = `${formatNumber(totals.hits)} / ${formatNumber(totals.misses)}`;
	byId("cacheHistoryBypasses").textContent = formatNumber(totals.bypasses);
	byId("cacheHistoryAvoided").textContent = formatNumber(totals.originRequestsAvoided);
	const paths = cache?.topPaths ?? [];
	byId("cacheTopPaths").innerHTML =
		paths.length === 0
			? '<tr><td colspan="5" class="empty-cell">No cache activity exists in this range.</td></tr>'
			: paths
					.map(
						(item) => `<tr>
			<td class="path-cell" title="${escapeHtml(item.path)}">${escapeHtml(truncate(item.path, 100))}</td>
			<td>${formatNumber(item.hits)}</td>
			<td>${formatNumber(item.misses)}</td>
			<td>${formatNumber(item.bypasses)}</td>
			<td>${(Number(item.hitRatio ?? 0) * 100).toFixed(2)}%</td>
		</tr>`,
					)
					.join("");
}

function renderProtectionDetails(metrics) {
	const protection = metrics?.protection ?? {};
	const totals = protection.totals ?? {};
	byId("protectionInspected").textContent = formatNumber(totals.inspected);
	byId("protectionMonitored").textContent = formatNumber(totals.monitored);
	byId("protectionBlocked").textContent = formatNumber(totals.blocked);
	byId("protectionRuleCount").textContent = formatNumber(protection.topRules?.length ?? 0);
	const configured = store.sites.find((site) => site.id === store.selectedSiteId)?.http?.protection;
	const catalog = metrics.rulesets ?? store.managedProtection;
	const selectedRuleSetId = configured?.rulesetId === "default" || !configured?.rulesetId ? catalog.defaultRuleSetId : configured.rulesetId;
	const ruleSet = catalog.items?.find((item) => item.id === selectedRuleSetId);
	const mode = configured?.mode ?? "monitor";
	byId("protectionRulesetSummary").innerHTML = ruleSet
		? `<div class="row responsive"><span class="badge ${mode === "block" ? "bad" : mode === "monitor" ? "info" : "warn"}">${escapeHtml(mode)}</span><strong>${escapeHtml(ruleSet.title)} ${escapeHtml(ruleSet.version)}</strong><span class="muted">${escapeHtml(ruleSet.description)}</span></div>`
		: '<p class="muted">No managed ruleset metadata is available.</p>';
	const rules = protection.topRules ?? [];
	byId("protectionTopRules").innerHTML =
		rules.length === 0
			? '<tr><td colspan="6" class="empty-cell">No managed protection rules matched in this range.</td></tr>'
			: rules
					.map(
						(rule) => `<tr>
			<td><code>${escapeHtml(rule.ruleId)}</code></td>
			<td>${escapeHtml(rule.category)}</td>
			<td><span class="badge ${rule.severity === "critical" || rule.severity === "high" ? "bad" : rule.severity === "medium" ? "warn" : "info"}">${escapeHtml(rule.severity)}</span></td>
			<td>${formatNumber(rule.monitored)}</td>
			<td>${formatNumber(rule.blocked)}</td>
			<td>${formatNumber(rule.count)}</td>
		</tr>`,
					)
					.join("");
}

function renderBandwidthDetails(metrics) {
	const totals = (metrics.primary?.data ?? []).reduce(
		(result, point) => {
			for (const key of ["clientUpload", "clientDownload", "upstreamUpload", "upstreamDownload"]) result[key] += Number(point[key] ?? 0);
			return result;
		},
		{ clientUpload: 0, clientDownload: 0, upstreamUpload: 0, upstreamDownload: 0 },
	);
	byId("bandwidthClientDownload").textContent = formatBytes(totals.clientDownload);
	byId("bandwidthClientUpload").textContent = formatBytes(totals.clientUpload);
	byId("bandwidthUpstreamDownload").textContent = formatBytes(totals.upstreamDownload);
	byId("bandwidthUpstreamUpload").textContent = formatBytes(totals.upstreamUpload);

	const protocols = metrics.protocols ?? [];
	byId("bandwidthProtocols").innerHTML =
		protocols.length === 0
			? ""
			: protocols
					.map(
						(item) =>
							`<div class="breakdown-row"><div class="row between"><span>${escapeHtml(item.protocol === "websocket" ? "WebSocket" : "HTTP")}</span><strong>${formatBytes(item.clientBytes)} client / ${formatBytes(item.upstreamBytes)} upstream</strong></div></div>`,
					)
					.join("");
}

export async function loadMetrics() {
	const section = store.activeTab;
	try {
		const result = await api(
			`/metrics?${queryString({
				...rangeQuery(),
				section,
			})}`,
			{},
			section !== "sites",
		);
		if (store.activeTab !== section) return;
		store.latestMetrics = result;
		renderMetrics();
	} catch (error) {
		showToast(error.message, "bad");
	}
}

export function bindMetricsActions() {
	byId("chartView").addEventListener("change", (event) => {
		store.chartViewSelection = event.currentTarget.value;
		void refreshChartView();
	});
}

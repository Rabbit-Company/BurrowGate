import { byId, showToast } from "../admin-shared.js";
import { api, queryString } from "./api.js";
import { axisTimeLabel, renderChart, toBitrate } from "../charts/chart.js";
import { applyDateRangeValues, rangeQuery } from "./date-range.js";
import { formatBitrate, formatBytes, formatDate, formatLatencyMs, formatNumber } from "./format.js";
import { store } from "./store.js";

let latestStreamMetrics = null;

function streamValueFormatter(format) {
	if (format === "bytes") return (value) => formatBytes(Number(value));
	if (format === "bitrate") return (value) => formatBitrate(Number(value));
	if (format === "duration") return (value) => formatLatencyMs(Number(value));
	if (format === "percentage") return (value) => `${Number(value).toFixed(1)}%`;
	return (value) => formatNumber(Math.round(Number(value)));
}

function streamChartCatalog(data, longLivedData) {
	return {
		"connections:primary": {
			title: "Stream traffic volume",
			subtitle: "Connections, disconnections, blocked connections, and proxy errors",
			emptyMessage: "No stream lifecycle activity in this range.",
			valueFormat: "number",
			timeSeries: true,
			datasets: [
				{ key: "connected", label: "Connected" },
				{ key: "blocked", label: "Blocked" },
				{ key: "errors", label: "Errors" },
				{ key: "disconnected", label: "Disconnected" },
			],
			data,
		},
		"connections:filtered": {
			title: "Stream traffic volume (open ≥10s)",
			subtitle: "Connections and disconnections open for at least 10 seconds (short pings and health checks are excluded)",
			emptyMessage: "No connections open at least 10 seconds in this range.",
			valueFormat: "number",
			timeSeries: true,
			datasets: [
				{ key: "connected", label: "Connected" },
				{ key: "disconnected", label: "Disconnected" },
			],
			data: longLivedData,
		},
		"connections:secondary": {
			title: "Stream data volume",
			subtitle: "Payload bytes transferred in both proxy directions",
			emptyMessage: "No stream bandwidth in this range.",
			valueFormat: "bytes",
			timeSeries: true,
			datasets: [
				{ key: "clientToUpstreamBytes", label: "To origin" },
				{ key: "upstreamToClientBytes", label: "To clients" },
			],
			data,
		},
		"bandwidth:primary": {
			title: "Client to origin bandwidth",
			subtitle: "Payload bytes received from stream clients and forwarded to origin",
			emptyMessage: "No client-to-origin bandwidth in this range.",
			valueFormat: "bytes",
			timeSeries: true,
			datasets: [{ key: "clientToUpstreamBytes", label: "To origin" }],
			data,
		},
		"bandwidth:secondary": {
			title: "Origin to client bandwidth",
			subtitle: "Payload bytes received from origin and returned to stream clients",
			emptyMessage: "No origin-to-client bandwidth in this range.",
			valueFormat: "bytes",
			timeSeries: true,
			datasets: [{ key: "upstreamToClientBytes", label: "To clients" }],
			data,
		},
	};
}

function streamComparisonCatalog(comparison) {
	const streamLabel = (id) => {
		const stream = store.streams.find((item) => item.id === id);
		return stream ? `${stream.name} (port ${stream.incomingPort})` : id;
	};
	const byConnections = [...comparison].sort((a, b) => b.connections - a.connections).slice(0, 15);
	const byBytes = [...comparison].sort((a, b) => b.bytes - a.bytes).slice(0, 15);
	return {
		"compare:primary": {
			title: "Connections by stream",
			subtitle: "Total connections per stream in the selected range",
			type: "bar",
			timeSeries: false,
			valueFormat: "number",
			emptyMessage: "No stream connections in this range.",
			datasets: [{ key: "count", label: "Connections" }],
			data: byConnections.map((item) => ({ label: streamLabel(item.streamId), count: item.connections })),
		},
		"compare:secondary": {
			title: "Bandwidth by stream",
			subtitle: "Total bytes transferred per stream in the selected range",
			type: "bar",
			timeSeries: false,
			valueFormat: "bytes",
			emptyMessage: "No stream bandwidth in this range.",
			datasets: [{ key: "count", label: "Bytes" }],
			data: byBytes.map((item) => ({ label: streamLabel(item.streamId), count: item.bytes })),
		},
	};
}

function streamBlockReasonCatalog(blockReasons) {
	return {
		"protection:primary": {
			title: "Blocked connections by reason",
			subtitle: "Why connections were blocked in the selected range",
			type: "bar",
			timeSeries: false,
			valueFormat: "number",
			emptyMessage: "No blocked connections in this range.",
			datasets: [{ key: "count", label: "Blocked" }],
			data: blockReasons.map((item) => ({ label: item.reason, count: item.count })),
		},
	};
}

function streamProtocolCatalog(protocolBreakdown) {
	const label = (protocol) => protocol.toUpperCase();
	return {
		"protocol:primary": {
			title: "Connections by protocol",
			subtitle: "Total connections per protocol in the selected range",
			type: "bar",
			timeSeries: false,
			valueFormat: "number",
			emptyMessage: "No connections in this range.",
			datasets: [{ key: "count", label: "Connections" }],
			data: protocolBreakdown.map((item) => ({ label: label(item.protocol), count: item.connections })),
		},
		"protocol:secondary": {
			title: "Bandwidth by protocol",
			subtitle: "Total bytes transferred per protocol in the selected range",
			type: "bar",
			timeSeries: false,
			valueFormat: "bytes",
			emptyMessage: "No bandwidth in this range.",
			datasets: [{ key: "count", label: "Bytes" }],
			data: protocolBreakdown.map((item) => ({ label: label(item.protocol), count: item.bytes })),
		},
	};
}

function streamHealthCatalog(healthSeries) {
	return {
		"health:primary": {
			title: "Origin TCP connect latency",
			subtitle: "Min / average / max connect time per interval",
			timeSeries: true,
			valueFormat: "duration",
			emptyMessage: "No health-check latency in this range.",
			datasets: [
				{ key: "minLatencyMs", label: "Min" },
				{ key: "avgLatencyMs", label: "Average" },
				{ key: "maxLatencyMs", label: "Max" },
			],
			data: healthSeries,
		},
		"health:secondary": {
			title: "Timed-out connect attempts",
			subtitle: "Share of checks that never connected",
			timeSeries: true,
			valueFormat: "percentage",
			emptyMessage: "No health checks in this range.",
			datasets: [{ key: "timeoutPct", label: "Timeout %" }],
			data: healthSeries,
		},
	};
}

function applyChartSelection(from, to) {
	const start = Math.max(store.rangeFrom, from);
	const end = Math.min(store.rangeTo, to);
	if (end - start < 60_000 || (start === store.rangeFrom && end === store.rangeTo)) return;
	void applyDateRangeValues(start, end, "Graph selection applied").catch((error) => showToast(error.message, "bad"));
}

function parseStreamChartViewKey(key) {
	const [group, slot, bitrate] = key.split(":");
	return { base: `${group}:${slot}`, isBitrate: bitrate === "bitrate" };
}

export function renderStreamCharts() {
	if (!latestStreamMetrics) return;
	const data = latestStreamMetrics.series ?? [];
	const longLivedData = latestStreamMetrics.longLivedSeries ?? [];
	const catalog = {
		...streamChartCatalog(data, longLivedData),
		...streamComparisonCatalog(latestStreamMetrics.comparison ?? []),
		...streamBlockReasonCatalog(latestStreamMetrics.blockReasons ?? []),
		...streamProtocolCatalog(latestStreamMetrics.protocolBreakdown ?? []),
		...streamHealthCatalog(latestStreamMetrics.healthSeries ?? []),
	};
	const { base, isBitrate } = parseStreamChartViewKey(store.streamChartViewSelection);
	const definition = catalog[base] ?? catalog["connections:primary"];
	const display = isBitrate ? toBitrate(definition, latestStreamMetrics.bucketMs) : definition;
	const title = byId("streamChartView").selectedOptions[0]?.textContent ?? display.title;
	const rangeDurationMs = Number(latestStreamMetrics.rangeDurationMs ?? store.rangeTo - store.rangeFrom);
	const hour12 = store.dateTimeFormat === "browser" ? undefined : store.dateTimeFormat === "mdy-12";
	byId("primaryChartTitle").textContent = title;
	byId("primaryChartSubtitle").textContent = display.subtitle;
	renderChart(byId("streamTrafficChart"), display, {
		id: `streams:${store.streamChartViewSelection}`,
		title,
		tools: byId("streamTrafficChartTools"),
		format: streamValueFormatter(display.valueFormat),
		timeLabel: (bucket, detailed) => (detailed ? formatDate(new Date(Number(bucket))) : axisTimeLabel(bucket, rangeDurationMs, hour12)),
		bucketMs: Number(latestStreamMetrics.bucketMs ?? 60_000),
		onSelectRange: applyChartSelection,
	});
}

export async function loadStreamMetrics() {
	latestStreamMetrics = await api(`/streams/metrics?${queryString({ streamId: store.selectedStreamId, ...rangeQuery() })}`);
	renderStreamCharts();
}

export function bindMetricsActions() {
	byId("streamChartView").addEventListener("change", (event) => {
		store.streamChartViewSelection = event.currentTarget.value;
		renderStreamCharts();
	});
}

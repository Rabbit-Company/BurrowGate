import { showToast } from "./ui/toast.js";
import { axisTimeLabel, renderBreakdown, renderChart } from "./charts/chart.js";

const ADMIN_API = "/_burrowgate/api/admin";
const mutationHeaders = { "x-burrowgate-admin": "1" };
const DATE_TIME_FORMAT_STORAGE_KEY = "burrowgate.admin.date-time-format";
const DATE_TIME_FORMATS = new Set(["iso-24", "dmy-24", "mdy-12", "browser"]);

const SECTIONS = ["connectivity", "system-cpu", "system-memory", "system-disk", "system-network-download", "system-network-upload"];

const byId = (id) => document.getElementById(id);
const escapeHtml = (value) =>
	String(value ?? "").replace(
		/[&<>"']/g,
		(character) =>
			({
				"&": "&amp;",
				"<": "&lt;",
				">": "&gt;",
				'"': "&quot;",
				"'": "&#39;",
			})[character],
	);

function twoDigits(value) {
	return String(value).padStart(2, "0");
}

function formatNumber(value) {
	return Number(value ?? 0).toLocaleString();
}

function formatBytes(value) {
	const bytes = Math.max(0, Number(value ?? 0));
	if (!Number.isFinite(bytes) || bytes === 0) return "0 B";
	const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
	const index = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
	const scaled = bytes / 1024 ** index;
	return `${scaled >= 100 || index === 0 ? Math.round(scaled).toLocaleString() : scaled.toFixed(scaled >= 10 ? 1 : 2)} ${units[index]}`;
}

function formatBitrate(value) {
	const bits = Math.max(0, Number(value ?? 0));
	if (!Number.isFinite(bits) || bits === 0) return "0 bps";
	const units = ["bps", "Kbps", "Mbps", "Gbps", "Tbps"];
	const index = Math.min(units.length - 1, Math.floor(Math.log(bits) / Math.log(1000)));
	const scaled = bits / 1000 ** index;
	return `${scaled >= 100 || index === 0 ? Math.round(scaled).toLocaleString() : scaled.toFixed(scaled >= 10 ? 1 : 2)} ${units[index]}`;
}

function formatDuration(milliseconds) {
	const value = Number(milliseconds ?? 0);
	if (value < 1_000) return `${Math.round(value)} ms`;
	if (value < 60_000) return `${(value / 1_000).toFixed(1)} s`;
	return `${(value / 60_000).toFixed(1)} min`;
}

let dateTimeFormat = "iso-24";

function readDateTimeFormat() {
	try {
		const stored = localStorage.getItem(DATE_TIME_FORMAT_STORAGE_KEY);
		return DATE_TIME_FORMATS.has(stored) ? stored : "iso-24";
	} catch {
		return "iso-24";
	}
}

function initializeDateTimeFormat() {
	dateTimeFormat = readDateTimeFormat();
	byId("dateTimeFormat").value = dateTimeFormat;
}

function saveDateTimeFormat(value) {
	dateTimeFormat = DATE_TIME_FORMATS.has(value) ? value : "iso-24";
	try {
		localStorage.setItem(DATE_TIME_FORMAT_STORAGE_KEY, dateTimeFormat);
	} catch {
		// The preference still applies for this page when browser storage is unavailable.
	}
}

function formatDate(value) {
	if (value === null || value === undefined) return "Never";
	const date = value instanceof Date ? value : new Date(Number(value));
	if (Number.isNaN(date.getTime())) return "-";
	if (dateTimeFormat === "browser") return date.toLocaleString();
	const year = date.getFullYear();
	const month = twoDigits(date.getMonth() + 1);
	const day = twoDigits(date.getDate());
	const minutes = twoDigits(date.getMinutes());
	const seconds = twoDigits(date.getSeconds());
	if (dateTimeFormat === "mdy-12") {
		const suffix = date.getHours() >= 12 ? "PM" : "AM";
		const hours = twoDigits(date.getHours() % 12 || 12);
		return `${month}/${day}/${year} ${hours}:${minutes}:${seconds} ${suffix}`;
	}
	const time = `${twoDigits(date.getHours())}:${minutes}:${seconds}`;
	return dateTimeFormat === "dmy-24" ? `${day}/${month}/${year} ${time}` : `${year}-${month}-${day} ${time}`;
}

function formatTime(value = Date.now()) {
	const date = value instanceof Date ? value : new Date(Number(value));
	if (Number.isNaN(date.getTime())) return "-";
	if (dateTimeFormat === "browser") return date.toLocaleTimeString();
	const minutes = twoDigits(date.getMinutes());
	const seconds = twoDigits(date.getSeconds());
	if (dateTimeFormat === "mdy-12") {
		return `${twoDigits(date.getHours() % 12 || 12)}:${minutes}:${seconds} ${date.getHours() >= 12 ? "PM" : "AM"}`;
	}
	return `${twoDigits(date.getHours())}:${minutes}:${seconds}`;
}

function markUpdated(prefix = "Updated") {
	byId("lastUpdated").textContent = `${prefix} ${formatTime()}`;
}

let selectedRangeFrom = 0;
let selectedRangeTo = 0;
let dateRangeIsAutomatic = true;

function toDateTimeLocal(value) {
	const date = new Date(Number(value));
	const pad = (part) => String(part).padStart(2, "0");
	return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function setDateRangeInputs(from, to) {
	selectedRangeFrom = Number(from);
	selectedRangeTo = Number(to);
	byId("dateFrom").value = toDateTimeLocal(selectedRangeFrom);
	byId("dateTo").value = toDateTimeLocal(selectedRangeTo);
	const maximum = toDateTimeLocal(Date.now() + 300_000);
	byId("dateFrom").max = maximum;
	byId("dateTo").max = maximum;
}

function persistDateRange() {
	const url = new URL(location.href);
	url.searchParams.set("from", String(selectedRangeFrom));
	url.searchParams.set("to", String(selectedRangeTo));
	history.replaceState(null, "", `${url.pathname}${url.search}${url.hash}`);
}

function initializeDateRange() {
	const url = new URL(location.href);
	const now = Date.now();
	const requestedTo = Number(url.searchParams.get("to"));
	const requestedFrom = Number(url.searchParams.get("from"));
	const explicitRange = Number.isFinite(requestedTo) && requestedTo > 0 && Number.isFinite(requestedFrom) && requestedFrom >= 0 && requestedFrom < requestedTo;
	dateRangeIsAutomatic = !explicitRange;
	const to = explicitRange ? requestedTo : now;
	const from = explicitRange ? requestedFrom : to - 24 * 3_600_000;
	setDateRangeInputs(from, to);
	if (explicitRange) persistDateRange();
	else {
		url.searchParams.delete("from");
		url.searchParams.delete("to");
		history.replaceState(null, "", `${url.pathname}${url.search}${url.hash}`);
	}
}

function readDateRangeInputs() {
	const from = new Date(byId("dateFrom").value).getTime();
	const to = new Date(byId("dateTo").value).getTime();
	if (!Number.isFinite(from) || !Number.isFinite(to)) throw new Error("Select both From and To date/time values.");
	if (to - from < 60_000) throw new Error("The selected range must be at least one minute.");
	if (to - from > 366 * 24 * 3_600_000) throw new Error("The selected range cannot exceed 366 days.");
	return { from, to };
}

function rangeQuery() {
	return { from: selectedRangeFrom, to: selectedRangeTo };
}

function queryString(parameters) {
	const search = new URLSearchParams();
	for (const [key, value] of Object.entries(parameters)) {
		if (value !== "" && value !== undefined && value !== null) search.set(key, String(value));
	}
	return search.toString();
}

async function api(path, options = {}) {
	const response = await fetch(`${ADMIN_API}${path}`, { ...options, headers: { ...mutationHeaders, ...(options.headers ?? {}) } });
	if (response.status === 401) {
		location.href = "/_burrowgate/admin/login";
		throw new Error("Unauthorized");
	}
	const data = await response.json();
	if (!response.ok) throw new Error(data.error ?? "Request failed");
	return data;
}

async function runWithButton(button, task) {
	button.disabled = true;
	try {
		await task();
	} finally {
		button.disabled = false;
	}
}

function metricValueFormatter(format) {
	if (format === "duration") return (value) => formatDuration(Number(value));
	if (format === "bytes") return (value) => formatBytes(Number(value));
	if (format === "bitrate") return (value) => formatBitrate(Number(value));
	if (format === "percentage") return (value) => `${Number(value).toFixed(1)}%`;
	return (value) => formatNumber(Math.round(Number(value)));
}

const sectionCache = {};
let activeMetrics = null;
let chartViewSelection = "connectivity:primary";
let chartViewRequestId = 0;
let liveStatsRequestId = 0;
let liveErrorShownAt = 0;

const LIVE_REFRESH_STORAGE_KEY = "burrowgate.admin.host-live-refresh-ms";
const LIVE_REFRESH_OPTIONS = new Set([1_000, 3_000, 5_000, 10_000, 30_000]);
const DEFAULT_LIVE_REFRESH_MS = 3_000;
let livePollMs = DEFAULT_LIVE_REFRESH_MS;
let livePollTimer = null;
let livePollGeneration = 0;

function readLiveRefreshInterval() {
	try {
		const stored = Number(localStorage.getItem(LIVE_REFRESH_STORAGE_KEY));
		return LIVE_REFRESH_OPTIONS.has(stored) ? stored : DEFAULT_LIVE_REFRESH_MS;
	} catch {
		return DEFAULT_LIVE_REFRESH_MS;
	}
}

function initializeLiveRefreshInterval() {
	livePollMs = readLiveRefreshInterval();
	byId("liveRefreshInterval").value = String(livePollMs);
}

function saveLiveRefreshInterval(value) {
	livePollMs = LIVE_REFRESH_OPTIONS.has(Number(value)) ? Number(value) : DEFAULT_LIVE_REFRESH_MS;
	try {
		localStorage.setItem(LIVE_REFRESH_STORAGE_KEY, String(livePollMs));
	} catch {
		// The preference still applies for this page when browser storage is unavailable.
	}
}

async function fetchSection(section) {
	return api(`/metrics?${queryString({ ...rangeQuery(), section })}`);
}

async function fetchLiveStatus() {
	return api("/host/current");
}

function breakdownValue(metrics, prefix) {
	const entry = metrics?.breakdown?.find((item) => item.label.startsWith(prefix));
	return entry ? Number(entry.count) : null;
}

function renderRangeAverages() {
	const cpuAvg = breakdownValue(sectionCache["system-cpu"], "Average");
	byId("hostCpuDetail").textContent = cpuAvg === null ? "No data in this range" : `Avg in range: ${cpuAvg.toFixed(1)}%`;

	const downloadAvgMbps = breakdownValue(sectionCache["system-network-download"], "Average");
	byId("hostDownloadDetail").textContent = downloadAvgMbps === null ? "No data in this range" : `Avg in range: ${formatBitrate(downloadAvgMbps * 1_000_000)}`;

	const uploadAvgMbps = breakdownValue(sectionCache["system-network-upload"], "Average");
	byId("hostUploadDetail").textContent = uploadAvgMbps === null ? "No data in this range" : `Avg in range: ${formatBitrate(uploadAvgMbps * 1_000_000)}`;
}

function renderStats(status) {
	const cpuPct = status?.cpu?.pct;
	byId("hostCpuValue").textContent = cpuPct === null || cpuPct === undefined ? "-" : `${Number(cpuPct).toFixed(1)}%`;
	byId("hostCpuMeter").style.width = `${Math.max(0, Math.min(100, Number(cpuPct ?? 0)))}%`;

	const memUsed = status?.memory?.usedBytes;
	const memTotal = status?.memory?.totalBytes;
	const memPct = memUsed !== null && memUsed !== undefined && memTotal ? (memUsed / memTotal) * 100 : null;
	byId("hostMemoryValue").textContent = memPct === null ? "-" : `${memPct.toFixed(1)}%`;
	byId("hostMemoryDetail").textContent = memPct === null ? "No live data yet" : `${formatBytes(memUsed)} / ${formatBytes(memTotal)}`;
	byId("hostMemoryMeter").style.width = `${Math.max(0, Math.min(100, memPct ?? 0))}%`;

	const diskUsed = status?.disk?.usedBytes;
	const diskTotal = status?.disk?.totalBytes;
	const diskPct = diskUsed !== null && diskUsed !== undefined && diskTotal ? (diskUsed / diskTotal) * 100 : null;
	byId("hostDiskValue").textContent = diskPct === null ? "-" : `${diskPct.toFixed(1)}%`;
	byId("hostDiskDetail").textContent = diskPct === null ? "No live data yet" : `${formatBytes(diskUsed)} / ${formatBytes(diskTotal)}`;
	byId("hostDiskMeter").style.width = `${Math.max(0, Math.min(100, diskPct ?? 0))}%`;

	const rxBps = status?.network?.rxBps;
	const txBps = status?.network?.txBps;
	byId("hostDownloadValue").textContent = rxBps === null || rxBps === undefined ? "-" : formatBitrate(rxBps * 8);
	byId("hostUploadValue").textContent = txBps === null || txBps === undefined ? "-" : formatBitrate(txBps * 8);

	const pings = status?.connectivity ?? [];
	const checked = pings.filter((ping) => ping.checkedAt !== null);
	const latencies = checked.filter((ping) => !ping.timedOut && ping.latencyMs !== null).map((ping) => Number(ping.latencyMs));
	const avgLatency = latencies.length ? latencies.reduce((sum, value) => sum + value, 0) / latencies.length : null;
	byId("hostLatencyValue").textContent = avgLatency === null ? "-" : formatDuration(avgLatency);
	const timedOutCount = checked.filter((ping) => ping.timedOut).length;
	byId("hostLatencyDetail").textContent = checked.length ? `${((timedOutCount / checked.length) * 100).toFixed(1)}% timed out` : "No live data yet";
}

async function refreshLiveStats() {
	const requestId = ++liveStatsRequestId;
	try {
		const status = await fetchLiveStatus();
		if (requestId !== liveStatsRequestId) return;
		renderStats(status);
	} catch (error) {
		if (requestId !== liveStatsRequestId) return;
		const now = Date.now();
		if (now - liveErrorShownAt > 10_000) {
			liveErrorShownAt = now;
			showToast(error.message, "bad");
		}
	}
}

function startLivePolling() {
	const generation = ++livePollGeneration;
	clearTimeout(livePollTimer);
	const tick = async () => {
		if (generation !== livePollGeneration) return;
		await refreshLiveStats();
		if (generation !== livePollGeneration) return;
		livePollTimer = setTimeout(() => void tick(), livePollMs);
	};
	livePollTimer = setTimeout(() => void tick(), livePollMs);
}

function stopLivePolling() {
	livePollGeneration++;
	clearTimeout(livePollTimer);
	livePollTimer = null;
}

const CHART_PALETTE = ["blue", "teal", "orange", "green", "amber", "pink", "red", "slate"];
const CHART_SERIES_COLORS = { min: "green", avg: "blue", max: "red", timeoutPct: "red" };

function applyChartSelection(from, to) {
	const start = Math.max(selectedRangeFrom, from);
	const end = Math.min(selectedRangeTo, to);
	if (end - start < 60_000 || (start === selectedRangeFrom && end === selectedRangeTo)) return;
	void applyDateRangeValues(start, end, "Graph selection applied").catch((error) => showToast(error.message, "bad"));
}

function parseChartViewKey(key) {
	const [section, slot] = key.split(":");
	return { section, slot };
}

async function refreshChartView() {
	const requestId = ++chartViewRequestId;
	const { section, slot } = parseChartViewKey(chartViewSelection);
	const metrics = sectionCache[section];
	if (requestId !== chartViewRequestId || !metrics) return;
	activeMetrics = metrics;

	const definition = metrics[slot] ?? metrics.primary;
	const title = byId("chartView").selectedOptions[0]?.textContent ?? definition.title;
	const rangeDurationMs = Number(metrics.rangeDurationMs ?? selectedRangeTo - selectedRangeFrom);
	const bucketMs = Number(metrics.bucketMs ?? 60_000);
	const hour12 = dateTimeFormat === "browser" ? undefined : dateTimeFormat === "mdy-12";
	byId("primaryChartTitle").textContent = title;
	byId("primaryChartSubtitle").textContent = definition.subtitle;
	renderChart(
		byId("hostChart"),
		{ ...definition, timeSeries: true },
		{
			id: `host:${chartViewSelection}`,
			title,
			tools: byId("hostChartTools"),
			format: metricValueFormatter(definition.valueFormat),
			timeLabel: (bucket, detailed) => (detailed ? formatDate(new Date(Number(bucket))) : axisTimeLabel(bucket, rangeDurationMs, hour12)),
			bucketMs,
			grid: { bucketMs, bucketCount: metrics.bucketCount, end: selectedRangeTo },
			palette: CHART_PALETTE,
			colors: CHART_SERIES_COLORS,
			onSelectRange: applyChartSelection,
		},
	);
	renderBreakdown(byId("hostChartSummary"), slot === "secondary" ? metrics.breakdown : [], formatNumber);
}

async function loadAll() {
	const results = await Promise.allSettled(SECTIONS.map((section) => fetchSection(section)));
	results.forEach((result, index) => {
		if (result.status === "fulfilled") sectionCache[SECTIONS[index]] = result.value;
	});
	const failed = results.find((result) => result.status === "rejected");
	if (failed) showToast(failed.reason?.message ?? "Failed to load some host metrics.", "bad");
	renderRangeAverages();
	await refreshChartView();
}

async function applyDateRangeValues(from, to, updateLabel = "Dashboard updated") {
	dateRangeIsAutomatic = false;
	setDateRangeInputs(from, to);
	persistDateRange();
	await loadAll();
	markUpdated(updateLabel);
}

function bindActions() {
	byId("chartView").addEventListener("change", (event) => {
		chartViewSelection = event.currentTarget.value;
		void refreshChartView();
	});
	byId("dateTimeFormat").addEventListener("change", (event) => {
		saveDateTimeFormat(event.currentTarget.value);
		void loadAll()
			.then(() => showToast("Date format updated."))
			.catch((error) => showToast(error.message, "bad"));
	});
	byId("applyDateRange").addEventListener(
		"click",
		(event) =>
			void runWithButton(event.currentTarget, async () => {
				try {
					const range = readDateRangeInputs();
					await applyDateRangeValues(range.from, range.to);
				} catch (error) {
					showToast(error.message, "bad");
				}
			}),
	);
	byId("resetDateRange").addEventListener(
		"click",
		(event) =>
			void runWithButton(event.currentTarget, async () => {
				try {
					const to = Date.now();
					await applyDateRangeValues(to - 24 * 3_600_000, to, "Last 24 hours applied");
				} catch (error) {
					showToast(error.message, "bad");
				}
			}),
	);
	for (const id of ["dateFrom", "dateTo"]) {
		byId(id).addEventListener("keydown", (event) => {
			if (event.key === "Enter") byId("applyDateRange").click();
		});
	}
	byId("liveRefreshInterval").addEventListener("change", (event) => {
		saveLiveRefreshInterval(event.currentTarget.value);
		startLivePolling();
	});
	byId("refreshDashboard").addEventListener(
		"click",
		() =>
			void Promise.all([loadAll(), refreshLiveStats()])
				.then(() => markUpdated())
				.catch((error) => showToast(error.message, "bad")),
	);
	byId("logout").addEventListener("click", async () => {
		await api("/logout", { method: "POST" });
		location.href = "/_burrowgate/admin/login";
	});
	window.addEventListener(
		"pagehide",
		() => {
			stopLivePolling();
		},
		{ once: true },
	);
}

async function start() {
	initializeDateTimeFormat();
	initializeDateRange();
	initializeLiveRefreshInterval();
	bindActions();
	try {
		await Promise.all([loadAll(), refreshLiveStats()]);
		startLivePolling();
		markUpdated("Loaded");
	} catch (error) {
		showToast(error.message, "bad");
	}
}

void start();

import { loadCurrentAdmin } from "./account.js";
import { byId, placeAnalytics, rememberTab, requestedTab, showToast } from "../admin-shared.js";
import { loadBandwidth } from "./bandwidth.js";
import { loadConnections } from "./connections.js";
import { formatTime } from "./format.js";
import { renderGeoMap } from "./geo.js";
import { loadStreamHealth } from "./health.js";
import { loadStreamMetrics, renderStreamCharts } from "./metrics.js";
import { loadOverview } from "./overview.js";
import { loadStreamBandwidthLimit, loadStreamProtection } from "./protection.js";
import { loadStreamRules } from "./rules.js";
import { loadStreams, renderStreams } from "./streams.js";
import { loadStreamTopList } from "./top-list.js";
import { loadEvents } from "./traffic-log.js";
import { store } from "./store.js";

const TAB_NAMES = ["connections", "events", "bandwidth", "rules", "protection", "health", "streams"];

const SETTINGS_TABS = new Set(["rules", "protection", "health", "streams"]);

export function openRequestedTab() {
	const name = requestedTab(TAB_NAMES);
	if (name && name !== store.activeTab) setActiveTab(name);
}

export function showRequestedTab() {
	const name = requestedTab(TAB_NAMES);
	if (name && name !== store.activeTab) showTab(name);
}

function showTab(name) {
	store.activeTab = name;
	document.querySelectorAll(".tab").forEach((tab) => tab.classList.toggle("active", tab.dataset.tab === name));
	document.querySelectorAll(".tab-panel").forEach((panel) => panel.classList.add("hidden"));
	byId(`panel-${name}`).classList.remove("hidden");
	placeAnalytics(SETTINGS_TABS.has(name));
	rememberTab(name);
	const geoMode = {
		connections: "active",
		events: "events",
		bandwidth: "bandwidth",
		rules: "blocked",
		protection: "blocked",
		health: "active",
		streams: "active",
	}[name];
	byId("geoMetricMode").value = geoMode;
	renderGeoMap();
	store.streamChartViewSelection = {
		connections: "connections:primary",
		events: "connections:primary",
		bandwidth: "bandwidth:primary",
		rules: "protection:primary",
		protection: "protection:primary",
		health: "health:primary",
		streams: "connections:primary",
	}[name];
	byId("streamChartView").value = store.streamChartViewSelection;
	renderStreamCharts();
}

function loadSettingsTab(name) {
	if (name === "rules") void loadStreamRules();
	if (name === "protection") {
		void loadStreamProtection();
		void loadStreamBandwidthLimit();
	}
	if (name === "health") loadStreamHealth();
}

export function setActiveTab(name) {
	showTab(name);
	if (name === "events") void loadEvents();
	if (name === "bandwidth") void loadBandwidth();
	if (name === "connections") void loadConnections();
	if (name === "streams") void loadStreams();
	loadSettingsTab(name);
}

function loadActiveTab() {
	if (store.activeTab === "events") return loadEvents();
	if (store.activeTab === "bandwidth") return loadBandwidth();
	if (store.activeTab === "connections") return loadConnections();
	return null;
}

export async function refreshDashboard(updateLabel = "Updated") {
	try {
		if (store.currentAdmin) await loadStreams();
		else {
			await Promise.all([loadCurrentAdmin(), loadStreams()]);
			renderStreams();
			loadSettingsTab(store.activeTab);
		}
		await Promise.all([loadOverview(), loadStreamMetrics(), loadStreamTopList(), loadActiveTab()]);
		byId("lastUpdated").textContent = `${updateLabel} ${formatTime()}`;
	} catch (error) {
		showToast(error.message, "bad");
	}
}

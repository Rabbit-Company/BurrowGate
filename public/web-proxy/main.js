import { byId, placeAnalytics, rememberTab, requestedTab, showToast } from "../admin-shared.js";
import { loadAccessList } from "./access.js";
import { loadCurrentAdmin } from "./account.js";
import { loadBandwidth } from "./bandwidth.js";
import { loadCacheMetrics } from "./cache.js";
import { bindColumnsMenus, insertColumnsMenus } from "./columns.js";
import { initializeDateRange, persistDateRange, setDateRangeInputs } from "./date-range.js";
import { bindActions, bindSortButtons } from "./events.js";
import { formatTime, initializeDateTimeFormat } from "./format.js";
import { GEO_TAB_CONFIG, refreshGeoAndReferrers } from "./geo.js";
import { loadMetrics } from "./metrics.js";
import { loadOverview } from "./overview.js";
import { loadRoutePolicies, resetRoutePolicyForm } from "./routes.js";
import { loadRules } from "./rules.js";
import { loadSessions } from "./sessions.js";
import { resetSiteForm } from "./site-form.js";
import { loadSites } from "./sites.js";
import { tableState } from "./tables.js";
import { loadTraffic } from "./traffic.js";
import { store } from "./store.js";

const SETTINGS_TABS = new Set(["rules", "routes", "access", "sites"]);

export const loadedTabs = new Set(["traffic"]);

export async function applyDateRangeValues(from, to, updateLabel = "Dashboard updated") {
	store.dateRangeIsAutomatic = false;
	setDateRangeInputs(from, to);
	persistDateRange();
	tableState.traffic.page = 1;
	tableState.bandwidth.page = 1;
	tableState.sessions.page = 1;
	const tasks = [loadOverview(), loadMetrics(), refreshGeoAndReferrers()];
	if (loadedTabs.has("traffic")) tasks.push(loadTraffic());
	if (loadedTabs.has("bandwidth")) tasks.push(loadBandwidth());
	if (loadedTabs.has("sessions")) tasks.push(loadSessions());
	await Promise.all(tasks);
	markUpdated(updateLabel);
}

export function markUpdated(prefix = "Updated") {
	byId("lastUpdated").textContent = `${prefix} ${formatTime()}`;
}

export async function refreshDashboard() {
	const tasks = [loadOverview(), loadMetrics(), refreshGeoAndReferrers()];
	if (store.activeTab === "traffic") tasks.push(loadTraffic());
	if (store.activeTab === "bandwidth") tasks.push(loadBandwidth());
	if (store.activeTab === "cache") tasks.push(loadCacheMetrics());
	if (store.activeTab === "sessions") tasks.push(loadSessions());
	if (store.activeTab === "rules") tasks.push(loadRules());
	if (store.activeTab === "routes") tasks.push(loadRoutePolicies());
	if (store.activeTab === "access") tasks.push(loadAccessList());
	if (store.activeTab === "sites") tasks.push(loadSites());
	await Promise.all(tasks);
	markUpdated();
}

function showTab(name) {
	store.activeTab = name;
	document.querySelectorAll(".tab").forEach((tab) => tab.classList.toggle("active", tab.dataset.tab === name));
	document.querySelectorAll(".tab-panel").forEach((panel) => panel.classList.add("hidden"));
	byId(`panel-${name}`).classList.remove("hidden");
	placeAnalytics(SETTINGS_TABS.has(name));
	rememberTab(name);
	store.chartViewSelection = `${name}:primary`;
	byId("chartView").value = store.chartViewSelection;
	store.geoScopeSelection = GEO_TAB_CONFIG[name].geoScope;
	byId("geoMetricMode").value = store.geoScopeSelection;
	if (GEO_TAB_CONFIG[name].topList !== "none") {
		store.topListScopeSelection = GEO_TAB_CONFIG[name].geoScope;
		byId("topListMode").value = store.topListScopeSelection;
	}
	if (GEO_TAB_CONFIG[name].geoScope !== "bandwidth") {
		store.asnScopeSelection = GEO_TAB_CONFIG[name].geoScope;
		byId("asnMetricMode").value = store.asnScopeSelection;
	}
}

function loadTab(name) {
	void refreshGeoAndReferrers();
	void loadMetrics();
	if (name === "cache") void loadCacheMetrics();
	if (loadedTabs.has(name)) return;
	loadedTabs.add(name);
	if (name === "traffic") void loadTraffic();
	if (name === "bandwidth") void loadBandwidth();
	if (name === "sessions") void loadSessions();
	if (name === "rules") void loadRules();
	if (name === "routes") void loadRoutePolicies();
	if (name === "access") void loadAccessList();
	if (name === "sites") void loadSites();
}

export function setActiveTab(name) {
	showTab(name);
	loadTab(name);
}

async function start() {
	initializeDateTimeFormat();
	initializeDateRange();
	insertColumnsMenus({
		traffic: "trafficHeaderActions",
		bandwidth: "bandwidthHeaderActions",
		sessions: "sessionsHeaderActions",
		rules: "rulesHeaderActions",
	});
	bindColumnsMenus();
	bindSortButtons();

	bindActions();
	resetSiteForm();
	resetRoutePolicyForm();
	const requested = requestedTab(Object.keys(GEO_TAB_CONFIG));
	const direct = Boolean(requested) && requested !== store.activeTab;
	if (direct) {
		loadedTabs.delete(store.activeTab);
		showTab(requested);
	}
	try {
		await Promise.all([loadCurrentAdmin(), loadSites()]);
		if (direct) {
			if (requested === "sites") loadedTabs.add("sites");
			loadTab(requested);
			await loadOverview();
		} else {
			await Promise.all([loadOverview(), loadTraffic(), loadMetrics(), refreshGeoAndReferrers()]);
		}
		markUpdated("Loaded");
	} catch (error) {
		showToast(error.message, "bad");
	}
	window.addEventListener("hashchange", openRequestedTab);
}

function openRequestedTab() {
	const name = requestedTab(Object.keys(GEO_TAB_CONFIG));
	if (name && name !== store.activeTab) setActiveTab(name);
}

void start();

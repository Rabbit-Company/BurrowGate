import { bindAccountActions } from "./account.js";
import { byId, enhanceSearchInput } from "../admin-shared.js";
import { debounce } from "./api.js";
import { bindBandwidthActions, loadBandwidth } from "./bandwidth.js";
import { bindColumnsMenus, insertColumnsMenus } from "./columns.js";
import { bindConnectionsActions, loadConnections, renderActive } from "./connections.js";
import { bindDateRangeActions, initializeRange } from "./date-range.js";
import { initializeDateTimeFormat, saveDateTimeFormat } from "./format.js";
import { bindGeoActions } from "./geo.js";
import { bindHealthActions } from "./health.js";
import { bindMetricsActions } from "./metrics.js";
import { closeAllModals, closeModal } from "./modals.js";
import { openRequestedTab, refreshDashboard, setActiveTab, showRequestedTab } from "./navigation.js";
import { bindProtectionActions } from "./protection.js";
import { bindRulesActions, loadStreamRules } from "./rules.js";
import { bindStreamFormActions, resetForm } from "./stream-form.js";
import { bindStreamsActions } from "./streams.js";
import { tableState } from "./tables.js";
import { bindTopListActions } from "./top-list.js";
import { bindTrafficLogActions, loadEvents } from "./traffic-log.js";
import { store } from "./store.js";

function bindActions() {
	document.querySelectorAll(".tab").forEach((tab) => tab.addEventListener("click", () => setActiveTab(tab.dataset.tab)));
	document.querySelectorAll(".sort-button").forEach((button) => {
		button.addEventListener("click", () => {
			const panel = button.closest(".tab-panel");
			const name = panel.id.replace("panel-", "");
			const state = tableState[name];
			if (!state) return;
			const sortBy = button.dataset.sort;
			if (state.sortBy === sortBy) state.sortDirection = state.sortDirection === "asc" ? "desc" : "asc";
			else {
				state.sortBy = sortBy;
				state.sortDirection = ["protocol", "clientIp", "client_ip", "ip", "countryCode", "country_code", "event_type", "reason"].includes(sortBy)
					? "asc"
					: "desc";
			}
			if (name === "connections") {
				state.page = 1;
				renderActive(store.activeConnections);
			}
			if (name === "events") {
				store.eventPage = 1;
				void loadEvents();
			}
			if (name === "bandwidth") {
				store.bandwidthPage = 1;
				void loadBandwidth();
			}
			if (name === "rules") {
				state.page = 1;
				void loadStreamRules();
			}
		});
	});
	byId("refreshDashboard").addEventListener("click", () => void refreshDashboard());
	byId("dateTimeFormat").addEventListener("change", (event) => {
		saveDateTimeFormat(event.currentTarget.value);
		void refreshDashboard("Date format updated");
	});
	for (const [inputId, schemaId] of [
		["eventSearch", "stream-events"],
		["bandwidthSearch", "stream-bandwidth"],
		["streamRuleSearch", "stream-rules"],
		["auditSearch", "audit-log"],
	])
		enhanceSearchInput(inputId, schemaId);
	for (const [id, load] of [
		["eventSearch", loadEvents],
		["eventAsn", loadEvents],
		["bandwidthSearch", loadBandwidth],
	])
		byId(id).addEventListener(
			"input",
			debounce(() => {
				if (load === loadEvents) store.eventPage = 1;
				else store.bandwidthPage = 1;
				void load();
			}),
		);
	for (const [id, load] of [
		["eventProtocol", loadEvents],
		["eventType", loadEvents],
		["eventCountry", loadEvents],
		["bandwidthProtocol", loadBandwidth],
		["bandwidthCountry", loadBandwidth],
	])
		byId(id).addEventListener("change", () => {
			if (load === loadEvents) store.eventPage = 1;
			else store.bandwidthPage = 1;
			void load();
		});
	document.querySelectorAll(".modal-overlay").forEach((overlay) => {
		overlay.addEventListener("click", (event) => {
			if (event.target === overlay) closeModal(overlay.dataset.modal);
		});
		overlay.querySelector("[data-modal-close]").addEventListener("click", () => closeModal(overlay.dataset.modal));
	});
	document.addEventListener("keydown", (event) => {
		if (event.key === "Escape") closeAllModals();
	});
	bindStreamFormActions();
	bindGeoActions();
	bindMetricsActions();
	bindTopListActions();
	bindConnectionsActions();
	bindTrafficLogActions();
	bindBandwidthActions();
	bindStreamsActions();
	bindDateRangeActions();
	bindRulesActions();
	bindProtectionActions();
	bindHealthActions();
	bindAccountActions();
}

function start() {
	initializeDateTimeFormat();
	insertColumnsMenus({
		connections: "connectionsHeaderActions",
		events: "eventsHeaderActions",
		bandwidth: "bandwidthHeaderActions",
		rules: "rulesHeaderActions",
	});
	bindColumnsMenus();
	initializeRange();
	resetForm();
	bindActions();
	showRequestedTab();
	void refreshDashboard();
	window.addEventListener("hashchange", openRequestedTab);
	setInterval(() => {
		if (document.visibilityState === "visible") void loadConnections();
	}, 5_000);
}

start();

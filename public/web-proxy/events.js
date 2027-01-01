import { byId, enhanceSearchInput, runWithButton, showToast } from "../admin-shared.js";
import { bindAccessActions, handleAccessClick } from "./access.js";
import { bindAccountActions, handleAccountClick } from "./account.js";
import { api } from "./api.js";
import { bindBandwidthActions, handleBandwidthClick, loadBandwidth } from "./bandwidth.js";
import { bindCacheActions } from "./cache.js";
import { bindChallengeStepsActions, handleChallengeStepsClick, onChallengeStepProviderChange } from "./challenge-steps.js";
import { bindChallengeTemplatesActions } from "./challenge-templates.js";
import { readDateRangeInputs } from "./date-range.js";
import { saveDateTimeFormat } from "./format.js";
import { bindGeoActions } from "./geo.js";
import { bindHttpPolicyActions } from "./http-policy.js";
import { applyDateRangeValues, refreshDashboard, setActiveTab } from "./main.js";
import { bindMetricsActions } from "./metrics.js";
import { closeAllModals, closeModal } from "./modals.js";
import { bindOriginsActions, handleOriginsClick } from "./origins.js";
import { bindPolicyControlsActions } from "./policy-controls.js";
import { bindRequestDetail, handleRequestDetailClick } from "./request-detail.js";
import { bindRoutesActions, handleRoutesClick } from "./routes.js";
import { bindRulesActions, handleRulesClick, loadRules, selectedRuleIds, updateBulkUnbanRulesButton } from "./rules.js";
import { bindSessionsActions, handleSessionsClick, loadSessions } from "./sessions.js";
import { bindSiteFormActions, handleSiteFormClick } from "./site-form.js";
import { bindSiteTemplateActions } from "./site-templates.js";
import { bindSitesActions, handleSitesClick } from "./sites.js";
import { tableState } from "./tables.js";
import { bindTlsActions } from "./tls.js";
import { bindTrafficActions, handleTrafficClick, loadTraffic } from "./traffic.js";

export function bindSortButtons() {
	document.querySelectorAll(".sort-button").forEach((button) => {
		button.addEventListener("click", () => {
			const panel = button.closest(".tab-panel");
			const name = panel.id.replace("panel-", "");
			const state = tableState[name];
			const sortBy = button.dataset.sort;
			if (state.sortBy === sortBy) state.sortDirection = state.sortDirection === "asc" ? "desc" : "asc";
			else {
				state.sortBy = sortBy;
				state.sortDirection = ["network_cidr", "action", "last_ip", "ip", "country_code"].includes(sortBy) ? "asc" : "desc";
			}
			state.page = 1;
			if (name === "traffic") void loadTraffic();
			if (name === "bandwidth") void loadBandwidth();
			if (name === "sessions") void loadSessions();
			if (name === "rules") void loadRules();
		});
	});
}

async function handleBodyClick(event) {
	if (await handleTrafficClick(event)) return;
	if (await handleRequestDetailClick(event)) return;
	if (await handleBandwidthClick(event)) return;
	if (await handleSessionsClick(event)) return;
	if (await handleRulesClick(event)) return;
	if (await handleAccountClick(event)) return;
	if (await handleAccessClick(event)) return;
	if (await handleSiteFormClick(event)) return;
	if (await handleRoutesClick(event)) return;
	if (await handleSitesClick(event)) return;
	if (await handleChallengeStepsClick(event)) return;
	if (await handleOriginsClick(event)) return;
}

function handleBodyChange(event) {
	const challengeStepProvider = event.target.closest(".challenge-step-provider");
	if (challengeStepProvider) {
		onChallengeStepProviderChange(challengeStepProvider);
		return;
	}
	const ruleCheckbox = event.target.closest(".rule-select");
	if (ruleCheckbox) {
		if (ruleCheckbox.checked) selectedRuleIds.add(ruleCheckbox.dataset.ruleId);
		else selectedRuleIds.delete(ruleCheckbox.dataset.ruleId);
		updateBulkUnbanRulesButton();
		return;
	}
	if (event.target.id === "rulesSelectAll") {
		const checked = event.target.checked;
		for (const checkbox of document.querySelectorAll("#rules .rule-select")) {
			checkbox.checked = checked;
			if (checked) selectedRuleIds.add(checkbox.dataset.ruleId);
			else selectedRuleIds.delete(checkbox.dataset.ruleId);
		}
		updateBulkUnbanRulesButton();
	}
}

export function bindActions() {
	for (const [inputId, schemaId] of [
		["eventSearch", "traffic"],
		["bandwidthSearch", "bandwidth"],
		["sessionSearch", "sessions"],
		["ruleSearch", "ip-rules"],
		["auditSearch", "audit-log"],
	])
		enhanceSearchInput(inputId, schemaId);
	bindRequestDetail();
	document.querySelectorAll(".tab").forEach((tab) => tab.addEventListener("click", () => setActiveTab(tab.dataset.tab)));
	document.querySelectorAll(".modal-overlay").forEach((overlay) => {
		overlay.addEventListener("click", (event) => {
			if (event.target === overlay) closeModal(overlay.dataset.modal);
		});
		overlay.querySelector("[data-modal-close]").addEventListener("click", () => closeModal(overlay.dataset.modal));
	});
	document.addEventListener("keydown", (event) => {
		if (event.key === "Escape") closeAllModals();
	});
	byId("dateTimeFormat").addEventListener("change", (event) => {
		saveDateTimeFormat(event.currentTarget.value);
		void refreshDashboard()
			.then(() => showToast("Date format updated."))
			.catch((error) => showToast(error.message, "bad"));
	});
	byId("openCacheDashboard").addEventListener("click", () => setActiveTab("cache"));
	byId("openProtectionDashboard").addEventListener("click", () => setActiveTab("protection"));
	byId("refreshDashboard").addEventListener("click", (event) => void runWithButton(event.currentTarget, refreshDashboard));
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
	byId("logout").addEventListener("click", async () => {
		await api("/logout", { method: "POST" }, false);
		location.href = "/_burrowgate/admin/login";
	});
	document.body.addEventListener("click", handleBodyClick);
	document.body.addEventListener("change", handleBodyChange);
	bindTrafficActions();
	bindBandwidthActions();
	bindSessionsActions();
	bindRulesActions();
	bindAccountActions();
	bindAccessActions();
	bindSiteFormActions();
	bindSiteTemplateActions();
	bindRoutesActions();
	bindSitesActions();
	bindMetricsActions();
	bindGeoActions();
	bindPolicyControlsActions();
	bindChallengeStepsActions();
	bindCacheActions();
	bindHttpPolicyActions();
	bindOriginsActions();
	bindChallengeTemplatesActions();
	bindTlsActions();
}

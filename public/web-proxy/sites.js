import { byId, escapeHtml, showToast } from "../admin-shared.js";
import { loadAccessList, renderAccessList } from "./access.js";
import { api } from "./api.js";
import { loadBandwidth } from "./bandwidth.js";
import { loadCacheMetrics } from "./cache.js";
import { renderChallengeCspFields, renderChallengePlaceholders, renderChallengeTextFields } from "./challenge-templates.js";
import { applyColumnVisibility } from "./columns.js";
import { applyAutomaticDateRange } from "./date-range.js";
import { formatDate } from "./format.js";
import { refreshGeoAndReferrers } from "./geo.js";
import { updateSiteProtectionControls } from "./http-policy.js";
import { loadedTabs, markUpdated } from "./main.js";
import { loadMetrics } from "./metrics.js";
import { healthBadgeClass } from "./origins.js";
import { loadOverview } from "./overview.js";
import {
	renderBotPolicyLists,
	renderNetworkPrivacyControls,
	selectedBlockedBots,
	setBlockedBots,
	writeCrowdSecPolicy,
	writeNetworkPrivacyPolicy,
} from "./policy-controls.js";
import { loadRoutePolicies, resetRoutePolicyForm } from "./routes.js";
import { loadRules } from "./rules.js";
import { loadSessions } from "./sessions.js";
import { applyWebSocketInputLimits, editSite, renderErrorResponseOptions, resetSiteForm, selectedErrorJsonFields, setErrorJsonFields } from "./site-form.js";
import { tableState } from "./tables.js";
import { loadTraffic, setTrafficOriginVisibility } from "./traffic.js";
import { store } from "./store.js";

let sitePendingChanges = [];

let errorResponseOptionsLoaded = false;

export function selectedSite() {
	return store.sites.find((site) => site.id === store.selectedSiteId) ?? null;
}

function persistSiteSelection() {
	const url = new URL(location.href);
	if (store.selectedSiteId) url.searchParams.set("site", store.selectedSiteId);
	else url.searchParams.delete("site");
	history.replaceState(null, "", `${url.pathname}${url.search}${url.hash}`);
}

function renderSiteSelector() {
	const selector = byId("siteSelector");
	selector.disabled = store.sites.length === 0;
	selector.innerHTML =
		store.sites.length === 0
			? '<option value="">No sites configured</option>'
			: `<option value="">All websites</option>${store.sites
					.map(
						(site) =>
							`<option value="${escapeHtml(site.id)}"${site.id === store.selectedSiteId ? " selected" : ""}>${escapeHtml(site.name)}${site.enabled ? "" : " (disabled)"} | ${escapeHtml(site.publicHost)}</option>`,
					)
					.join("")}`;
	if (store.sites.length > 0) selector.value = store.selectedSiteId;
	applyColumnVisibility("traffic");
}

function pendingChangeForSite(id) {
	return sitePendingChanges.find((change) => change.entityId === id) ?? null;
}

function pendingChangeBadge(pending) {
	if (!pending) return "";
	const failed = pending.status === "failed";
	const label = failed ? "schedule failed" : `scheduled ${formatDate(pending.applyAt)}`;
	return `<span class="badge ${failed ? "bad" : "warn"}" title="${escapeHtml(pendingChangeSummaryText(pending))}">${escapeHtml(label)}</span>`;
}

function pendingChangeSummaryText(pending) {
	if (pending.status === "failed") {
		const reason = pending.lastError ? `: ${pending.lastError}` : "";
		return `${pending.summary} failed after ${pending.attempts} attempt${pending.attempts === 1 ? "" : "s"}${reason}`;
	}
	return `${pending.summary}, at ${formatDate(pending.applyAt)}`;
}

export function renderSitePendingChangeBanner(siteId) {
	byId("sitePendingChangeEffectiveAt").value = "";
	const pending = siteId ? pendingChangeForSite(siteId) : null;
	const banner = byId("sitePendingChangeBanner");
	banner.classList.toggle("hidden", !pending);
	if (!pending) return;
	const failed = pending.status === "failed";
	banner.classList.toggle("failed", failed);
	byId("sitePendingChangeLabel").textContent = failed ? "Scheduled change failed:" : "Scheduled change:";
	byId("sitePendingChangeSummary").textContent = pendingChangeSummaryText(pending);
	byId("sitePendingChangeApplyNow").textContent = failed ? "Retry now" : "Apply now";
	byId("sitePendingChangeCancel").textContent = failed ? "Dismiss" : "Cancel";
}

async function applySitePendingChangeNow() {
	if (!store.editingSiteId) return;
	const button = byId("sitePendingChangeApplyNow");
	button.disabled = true;
	try {
		await api(`/sites/${encodeURIComponent(store.editingSiteId)}/pending-change/apply-now`, { method: "POST" }, false);
		await loadSites();
		editSite(store.editingSiteId);
		await reloadSelectedSite();
		showToast("Scheduled change applied.");
	} catch (error) {
		showToast(error.message, "bad");
	} finally {
		button.disabled = false;
	}
}

async function cancelSitePendingChange() {
	if (!store.editingSiteId) return;
	const button = byId("sitePendingChangeCancel");
	button.disabled = true;
	try {
		await api(`/sites/${encodeURIComponent(store.editingSiteId)}/pending-change`, { method: "DELETE" }, false);
		await loadSites();
		editSite(store.editingSiteId);
		showToast("Scheduled change cancelled.");
	} catch (error) {
		showToast(error.message, "bad");
	} finally {
		button.disabled = false;
	}
}

export function renderSites() {
	const container = byId("sitesList");
	if (store.sites.length === 0) {
		container.innerHTML = '<div class="empty-state-inline">No sites are configured. Create the first protected site.</div>';
		return;
	}
	container.innerHTML = store.sites
		.map((site) => {
			const origin = site.originType === "static" ? `${site.staticRoot ?? ""} (static)` : (site.originUrl ?? "");
			return `<div class="site-list-item ${site.id === store.selectedSiteId ? "selected" : ""} ${site.enabled ? "" : "disabled"}">
    <div>
      <div class="site-list-title"><strong>${escapeHtml(site.name)}</strong><span class="badge ${site.enabled ? "ok" : "warn"}">${site.enabled ? "enabled" : "disabled"}</span><span class="badge info">${site.defaultAccessMode === "bypass" ? "unprotected" : "challenge"}</span>${site.websocket?.mode === "deny" ? '<span class="badge warn">WebSocket off</span>' : ""}${site.healthCheck?.enabled ? `<span class="badge ${healthBadgeClass(site.originHealth?.state)}">origin ${escapeHtml(site.originHealth?.state ?? "unknown")}</span>` : ""}${pendingChangeBadge(pendingChangeForSite(site.id))}</div>
      <div class="site-list-meta"><code title="${escapeHtml(site.publicHost)}">${escapeHtml(site.publicHost)}</code><span title="${escapeHtml(origin)}">${escapeHtml(origin)}</span></div>
    </div>
    <div class="site-list-actions"><button class="button secondary compact" type="button" data-site-select="${escapeHtml(site.id)}">Use</button><button class="button secondary compact" type="button" data-site-edit="${escapeHtml(site.id)}">Edit</button></div>
  </div>`;
		})
		.join("");
}

export async function loadSites() {
	const previousSiteBots = selectedBlockedBots("site");
	const previousRouteBots = selectedBlockedBots("route");
	const response = await api("/sites", {}, false);
	store.sites = response.items ?? [];
	sitePendingChanges = response.pendingChanges ?? [];
	store.defaultEventRetentionDays = Number(response.defaultEventRetentionDays ?? 7);
	store.websocketDefaults = response.websocketDefaults ?? store.websocketDefaults;
	store.httpCacheDefaults = response.httpCacheDefaults ?? store.httpCacheDefaults;
	store.bodyCaptureDefaults = response.bodyCaptureDefaults ?? store.bodyCaptureDefaults;
	store.headerCaptureDefaults = response.headerCaptureDefaults ?? store.headerCaptureDefaults;
	store.managedProtection = response.managedProtection ?? store.managedProtection;
	store.botCatalog = response.botCatalog ?? store.botCatalog;
	renderBotPolicyLists();
	setBlockedBots("site", store.sites.find((site) => site.id === store.editingSiteId)?.botPolicy?.blockedBots ?? previousSiteBots);
	setBlockedBots("route", store.routePolicies.find((policy) => policy.id === store.editingRoutePolicyId)?.botPolicy?.blockedBots ?? previousRouteBots);
	store.networkPrivacyCategories = response.networkPrivacyCategories ?? store.networkPrivacyCategories;
	renderNetworkPrivacyControls("siteNetworkPrivacySettings", "siteNetworkPrivacy");
	renderNetworkPrivacyControls("routeNetworkPrivacySettings", "routeNetworkPrivacy");
	writeNetworkPrivacyPolicy("siteNetworkPrivacy", store.sites.find((site) => site.id === store.editingSiteId)?.networkPrivacyPolicy ?? null);
	writeNetworkPrivacyPolicy(
		"routeNetworkPrivacy",
		store.routePolicies.find((policy) => policy.id === store.editingRoutePolicyId)?.networkPrivacyPolicy ?? null,
	);
	writeCrowdSecPolicy("route", store.routePolicies.find((policy) => policy.id === store.editingRoutePolicyId)?.crowdSecPolicy ?? null);
	writeCrowdSecPolicy("site", store.sites.find((site) => site.id === store.editingSiteId)?.crowdSecPolicy ?? null);
	const protectionRulesetSelect = byId("siteHttpProtectionRuleset");
	const selectedProtectionRuleset = protectionRulesetSelect.value;
	protectionRulesetSelect.innerHTML = `<option value="default">Default managed ruleset</option>${store.managedProtection.items
		.map((item) => `<option value="${escapeHtml(item.id)}">${escapeHtml(item.title)} ${escapeHtml(item.version)}</option>`)
		.join("")}`;
	if ([...protectionRulesetSelect.options].some((option) => option.value === selectedProtectionRuleset)) {
		protectionRulesetSelect.value = selectedProtectionRuleset;
	}
	updateSiteProtectionControls();
	applyWebSocketInputLimits();
	byId("routeHttpCacheMaxObject").max = String(store.httpCacheDefaults.instanceMaxObjectBytes);
	byId("routeHttpBodyCaptureMaxRequest").max = String(store.bodyCaptureDefaults.instanceMaxBytesCeiling);
	byId("routeHttpBodyCaptureMaxResponse").max = String(store.bodyCaptureDefaults.instanceMaxBytesCeiling);
	const firstErrorOptionsLoad = !errorResponseOptionsLoaded;
	const previousErrorJsonFields = errorResponseOptionsLoaded ? selectedErrorJsonFields() : null;
	store.errorResponseDefaults = response.errorResponseDefaults ?? store.errorResponseDefaults;
	renderErrorResponseOptions();
	store.challengeDefaults = response.challengeDefaults ?? store.challengeDefaults;
	store.challengeProviders = response.challengeProviders ?? store.challengeProviders;
	renderChallengePlaceholders(store.activeChallengeTemplateProvider);
	renderChallengeTextFields(store.activeChallengeTemplateProvider);
	renderChallengeCspFields(store.activeChallengeTemplateProvider);
	errorResponseOptionsLoaded = true;
	if (firstErrorOptionsLoad && !store.editingSiteId) resetSiteForm();
	else if (previousErrorJsonFields) setErrorJsonFields(previousErrorJsonFields);
	const requestedId = new URL(location.href).searchParams.get("site");
	const currentValid = store.selectedSiteId === "" || store.sites.some((site) => site.id === store.selectedSiteId);
	const requestedValid = requestedId !== null && store.sites.some((site) => site.id === requestedId);
	if (!currentValid) store.selectedSiteId = requestedValid ? requestedId : "";
	persistSiteSelection();
	applyAutomaticDateRange();
	renderSiteSelector();
	renderSites();
	if (loadedTabs.has("access")) renderAccessList();
	return response;
}

function resetSiteScopedPages() {
	tableState.traffic.page = 1;
	tableState.bandwidth.page = 1;
	tableState.sessions.page = 1;
	tableState.rules.page = 1;
	byId("eventOrigin").value = "";
	setTrafficOriginVisibility();
	applyColumnVisibility("traffic");
	store.latestMetrics = null;
	store.routePolicies = [];
	store.accessList = {
		settings: { enabled: false, sendUsernameToUpstream: false, sessionVerificationTokenEnabled: false, sessionVerificationTokenCreatedAt: null },
		users: [],
		availableUsers: [],
	};
	store.countryRules = [];
	store.asnRules = [];
	resetRoutePolicyForm();
}

export async function reloadSelectedSite() {
	resetSiteScopedPages();
	for (const name of ["bandwidth", "cache", "sessions", "rules", "routes", "access"]) loadedTabs.delete(name);
	const tasks = [loadOverview(), loadMetrics(), refreshGeoAndReferrers(), loadTraffic()];
	if (store.activeTab === "cache") {
		loadedTabs.add("cache");
		tasks.push(loadCacheMetrics());
	}
	if (store.activeTab === "bandwidth") {
		loadedTabs.add("bandwidth");
		tasks.push(loadBandwidth());
	}
	if (store.activeTab === "sessions") {
		loadedTabs.add("sessions");
		tasks.push(loadSessions());
	}
	if (store.activeTab === "rules") {
		loadedTabs.add("rules");
		tasks.push(loadRules());
	}
	if (store.activeTab === "routes") {
		loadedTabs.add("routes");
		tasks.push(loadRoutePolicies());
	}
	if (store.activeTab === "access") {
		loadedTabs.add("access");
		tasks.push(loadAccessList());
	}
	await Promise.all(tasks);
	renderSites();
	markUpdated("Site changed");
}

async function chooseSite(id) {
	if ((id !== "" && !store.sites.some((site) => site.id === id)) || store.selectedSiteId === id) return;
	store.selectedSiteId = id;
	persistSiteSelection();
	applyAutomaticDateRange();
	renderSiteSelector();
	await reloadSelectedSite();
}

export function bindSitesActions() {
	byId("siteSelector").addEventListener("change", (event) => void chooseSite(event.currentTarget.value));
	byId("sitePendingChangeApplyNow").addEventListener("click", applySitePendingChangeNow);
	byId("sitePendingChangeCancel").addEventListener("click", cancelSitePendingChange);
}

export async function handleSitesClick(event) {
	const selectSiteButton = event.target.closest("button[data-site-select]");
	if (selectSiteButton) {
		await chooseSite(selectSiteButton.dataset.siteSelect);
		return true;
	}
	return false;
}

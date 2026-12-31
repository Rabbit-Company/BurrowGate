import { byId, escapeHtml, reportSearch, runWithButton, setTableError, setTableLoading, showToast } from "../admin-shared.js";
import { confirmAction } from "../ui/confirm.js";
import { api, debounce, queryString } from "./api.js";
import { countryBadge, networkActionLabel } from "./badges.js";
import { isColumnVisible, visibleColumnCount } from "./columns.js";
import { formatDate, truncate } from "./format.js";
import { countryDisplayName } from "./geo.js";
import { markUpdated } from "./main.js";
import { loadMetrics } from "./metrics.js";
import { loadOverview } from "./overview.js";
import { renderSites, selectedSite } from "./sites.js";
import { tableState, updatePagination, updateSortIndicators } from "./tables.js";
import { store } from "./store.js";

export const selectedRuleIds = new Set();

export function ruleState(rule) {
	return rule.expires_at !== null && Number(rule.expires_at) <= Date.now() ? "expired" : "active";
}

export function updateBulkUnbanRulesButton() {
	const button = byId("bulkUnbanRules");
	button.disabled = selectedRuleIds.size === 0;
	button.textContent = `Unban selected (${selectedRuleIds.size})`;
	const rowCheckboxes = [...document.querySelectorAll("#rules .rule-select")];
	const selectAll = byId("rulesSelectAll");
	const selectedOnPage = rowCheckboxes.filter((checkbox) => selectedRuleIds.has(checkbox.dataset.ruleId));
	selectAll.checked = rowCheckboxes.length > 0 && selectedOnPage.length === rowCheckboxes.length;
	selectAll.indeterminate = selectedOnPage.length > 0 && selectedOnPage.length < rowCheckboxes.length;
}

function rulesColumnCount() {
	return visibleColumnCount("rules", 5);
}

export async function loadRules() {
	const state = tableState.rules;
	selectedRuleIds.clear();
	updateBulkUnbanRulesButton();
	if (!store.selectedSiteId) {
		byId("rules").innerHTML = `<tr><td colspan="${rulesColumnCount()}" class="empty-cell">Create or select a site before adding IP rules.</td></tr>`;
		byId("countryRules").innerHTML = '<tr><td colspan="7" class="empty-cell">Create or select a site before adding country rules.</td></tr>';
		byId("asnRules").innerHTML = '<tr><td colspan="7" class="empty-cell">Create or select a site before adding ASN rules.</td></tr>';
		byId("saveNetworkDefaults").disabled = true;
		return;
	}
	byId("saveNetworkDefaults").disabled = false;
	setTableLoading("rules", rulesColumnCount());
	setTableLoading("countryRules", 7);
	setTableLoading("asnRules", 7);
	updateSortIndicators("panel-rules", state);
	try {
		const [result, networkPolicy] = await Promise.all([
			api(
				`/rules?${queryString({
					page: state.page,
					pageSize: state.pageSize,
					sortBy: state.sortBy,
					sortDirection: state.sortDirection,
					search: byId("ruleSearch").value.trim(),
					action: byId("ruleAction").value,
					state: byId("ruleState").value,
				})}`,
			),
			api("/network-policy"),
		]);
		applyNetworkPolicy(networkPolicy);
		if (result.page > result.totalPages) {
			state.page = result.totalPages;
			return await loadRules();
		}
		byId("rules").innerHTML =
			result.items.length === 0
				? `<tr><td colspan="${rulesColumnCount()}" class="empty-cell">No IP rules match these filters.</td></tr>`
				: result.items
						.map((rule) => {
							const currentState = ruleState(rule);
							return `<tr class="rule-row ${currentState}">
          <td><input type="checkbox" class="rule-select" data-rule-id="${escapeHtml(rule.id)}"></td>
          <td><span class="badge ${currentState === "active" ? "ok" : "warn"}">${currentState}</span></td>
          <td class="ip-cell"><code>${escapeHtml(rule.network_cidr)}</code></td>
          <td><span class="badge action-${escapeHtml(rule.action)}">${escapeHtml(networkActionLabel(rule.action))}</span></td>
          ${isColumnVisible("rules", "reason") ? `<td title="${escapeHtml(rule.reason)}">${escapeHtml(truncate(rule.reason || "-", 56))}</td>` : ""}
          ${isColumnVisible("rules", "ruleId") ? `<td>${rule.rule_id ? `<code>${escapeHtml(rule.rule_id)}</code>` : '<span class="badge">Manual</span>'}</td>` : ""}
          ${isColumnVisible("rules", "created") ? `<td>${formatDate(rule.created_at)}</td>` : ""}
          ${isColumnVisible("rules", "expires") ? `<td>${rule.expires_at === null ? "Never" : formatDate(rule.expires_at)}</td>` : ""}
          <td><button class="button danger compact" data-rule-id="${escapeHtml(rule.id)}">Delete</button></td>
        </tr>`;
						})
						.join("");
		updatePagination("rules", result, loadRules);
		reportSearch("ruleSearch", result);
	} catch (error) {
		reportSearch("ruleSearch", null, error);
		setTableError("rules", rulesColumnCount(), error);
		setTableError("countryRules", 7, error);
		setTableError("asnRules", 7, error);
	}
}

function applyNetworkPolicy(policy) {
	byId("defaultIpAction").value = policy.defaultIpAction ?? "inherit";
	byId("defaultCountryAction").value = policy.defaultCountryAction ?? "inherit";
	store.countryRules = policy.countryRules ?? [];
	store.asnRules = policy.asnRules ?? [];
	const warning = byId("geoPolicyWarning");
	if (!policy.geoip?.enabled) {
		warning.textContent = "GeoIP is disabled. Country rules are stored but not enforced until GeoIP is enabled.";
		warning.classList.remove("hidden");
	} else if (!policy.geoip.available) {
		warning.textContent = policy.geoip.error || "The GeoIP database is unavailable. Country policy fails open until it becomes available.";
		warning.classList.remove("hidden");
	} else {
		warning.classList.add("hidden");
	}
	const asnWarning = byId("asnPolicyWarning");
	if (asnWarning) {
		if (!policy.geoip?.asn?.enabled) {
			asnWarning.textContent = "The ASN database is disabled. ASN rules are stored but not enforced until it is enabled.";
			asnWarning.classList.remove("hidden");
		} else if (!policy.geoip.asn.available) {
			asnWarning.textContent = policy.geoip.asn.error || "The ASN database is unavailable. ASN policy fails open until it becomes available.";
			asnWarning.classList.remove("hidden");
		} else {
			asnWarning.classList.add("hidden");
		}
	}
	renderCountryRules();
	renderAsnRules();
}

function renderCountryRules() {
	const body = byId("countryRules");
	if (!store.selectedSiteId) {
		body.innerHTML = '<tr><td colspan="7" class="empty-cell">Select a site before adding country rules.</td></tr>';
		return;
	}
	if (store.countryRules.length === 0) {
		body.innerHTML = '<tr><td colspan="7" class="empty-cell">No country rules are configured.</td></tr>';
		return;
	}
	body.innerHTML = store.countryRules
		.map((rule) => {
			const currentState = ruleState(rule);
			const code = String(rule.country_code || "ZZ").toUpperCase();
			return `<tr class="rule-row ${currentState}">
      <td><span class="badge ${currentState === "active" ? "ok" : "warn"}">${currentState}</span></td>
      <td>${countryBadge(code)} <span>${escapeHtml(countryDisplayName(code))}</span></td>
      <td><span class="badge action-${escapeHtml(rule.action)}">${escapeHtml(networkActionLabel(rule.action))}</span></td>
      <td title="${escapeHtml(rule.reason)}">${escapeHtml(truncate(rule.reason || "-", 56))}</td>
      <td>${formatDate(rule.created_at)}</td>
      <td>${rule.expires_at === null ? "Never" : formatDate(rule.expires_at)}</td>
      <td><button class="button danger compact" data-country-rule-id="${escapeHtml(rule.id)}">Delete</button></td>
    </tr>`;
		})
		.join("");
}

function renderAsnRules() {
	const body = byId("asnRules");
	if (!store.selectedSiteId) {
		body.innerHTML = '<tr><td colspan="7" class="empty-cell">Select a site before adding ASN rules.</td></tr>';
		return;
	}
	if (store.asnRules.length === 0) {
		body.innerHTML = '<tr><td colspan="7" class="empty-cell">No ASN rules are configured.</td></tr>';
		return;
	}
	body.innerHTML = store.asnRules
		.map((rule) => {
			const currentState = ruleState(rule);
			return `<tr class="rule-row ${currentState}">
      <td><span class="badge ${currentState === "active" ? "ok" : "warn"}">${currentState}</span></td>
      <td><code>AS${rule.asn}</code></td>
      <td><span class="badge action-${escapeHtml(rule.action)}">${escapeHtml(networkActionLabel(rule.action))}</span></td>
      <td title="${escapeHtml(rule.reason)}">${escapeHtml(truncate(rule.reason || "-", 56))}</td>
      <td>${formatDate(rule.created_at)}</td>
      <td>${rule.expires_at === null ? "Never" : formatDate(rule.expires_at)}</td>
      <td><button class="button danger compact" data-asn-rule-id="${escapeHtml(rule.id)}">Delete</button></td>
    </tr>`;
		})
		.join("");
}

async function saveNetworkDefaults() {
	const result = await api("/network-policy", {
		method: "PUT",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({
			defaultIpAction: byId("defaultIpAction").value,
			defaultCountryAction: byId("defaultCountryAction").value,
		}),
	});
	const site = selectedSite();
	if (site) {
		site.defaultIpAction = result.defaultIpAction;
		site.defaultCountryAction = result.defaultCountryAction;
		renderSites();
	}
	showToast("Default network actions saved.");
	await Promise.all([loadOverview(), loadMetrics()]);
}

async function handleBulkUnbanRules() {
	if (selectedRuleIds.size === 0) return;
	if (!(await confirmAction(`Unban ${selectedRuleIds.size} selected IP rule(s)?`))) return;
	const button = byId("bulkUnbanRules");
	button.disabled = true;
	try {
		await api("/rules/bulk-delete", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ ids: [...selectedRuleIds] }),
		});
		showToast("Selected IP rules unbanned.");
		await Promise.all([loadRules(), loadOverview(), loadMetrics()]);
	} catch (error) {
		showToast(error.message, "bad");
		updateBulkUnbanRulesButton();
	}
}

export function bindRulesActions() {
	const ruleSearch = debounce(() => {
		tableState.rules.page = 1;
		void loadRules();
	});
	byId("ruleSearch").addEventListener("input", ruleSearch);
	for (const id of ["ruleAction", "ruleState"]) {
		byId(id).addEventListener("change", () => {
			tableState.rules.page = 1;
			void loadRules();
		});
	}
	byId("rulePageSize").addEventListener("change", () => {
		tableState.rules.page = 1;
		tableState.rules.pageSize = Number(byId("rulePageSize").value);
		void loadRules();
	});
	byId("refreshRules").addEventListener(
		"click",
		(event) =>
			void runWithButton(event.currentTarget, async () => {
				await Promise.all([loadRules(), loadOverview(), loadMetrics()]);
				markUpdated("Rules updated");
			}),
	);
	byId("saveNetworkDefaults").addEventListener("click", (event) => void runWithButton(event.currentTarget, saveNetworkDefaults));
	byId("countryRuleForm").addEventListener("submit", async (event) => {
		event.preventDefault();
		const form = event.currentTarget;
		const submit = form.querySelector('button[type="submit"]');
		submit.disabled = true;
		const data = Object.fromEntries(new FormData(form));
		const expiration = String(data.expiresAt ?? "").trim();
		data.expiresAt = expiration ? new Date(expiration).getTime() : null;
		try {
			await api("/country-rules", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify(data),
			});
			form.reset();
			showToast("Country rule added.");
			await Promise.all([loadRules(), loadOverview(), loadMetrics()]);
		} catch (error) {
			showToast(error.message, "bad");
		} finally {
			submit.disabled = false;
		}
	});
	byId("asnRuleForm").addEventListener("submit", async (event) => {
		event.preventDefault();
		const form = event.currentTarget;
		const submit = form.querySelector('button[type="submit"]');
		submit.disabled = true;
		const data = Object.fromEntries(new FormData(form));
		const expiration = String(data.expiresAt ?? "").trim();
		data.expiresAt = expiration ? new Date(expiration).getTime() : null;
		try {
			await api("/asn-rules", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify(data),
			});
			form.reset();
			showToast("ASN rule added.");
			await Promise.all([loadRules(), loadOverview(), loadMetrics()]);
		} catch (error) {
			showToast(error.message, "bad");
		} finally {
			submit.disabled = false;
		}
	});
	byId("ruleForm").addEventListener("submit", async (event) => {
		event.preventDefault();
		const form = event.currentTarget;
		const submit = form.querySelector('button[type="submit"]');
		submit.disabled = true;
		const data = Object.fromEntries(new FormData(form));
		const expiration = String(data.expiresAt ?? "").trim();
		data.expiresAt = expiration ? new Date(expiration).getTime() : null;
		try {
			await api("/rules", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify(data),
			});
			form.reset();
			tableState.rules.page = 1;
			showToast("IP rule added.");
			await Promise.all([loadRules(), loadOverview(), loadMetrics()]);
		} catch (error) {
			showToast(error.message, "bad");
		} finally {
			submit.disabled = false;
		}
	});
	byId("bulkUnbanRules").addEventListener("click", () => void handleBulkUnbanRules());
}

export async function handleRulesClick(event) {
	const countryRuleButton = event.target.closest("button[data-country-rule-id]");
	if (countryRuleButton) {
		if (!(await confirmAction("Delete this country rule?"))) return true;
		countryRuleButton.disabled = true;
		try {
			await api(`/country-rules/${encodeURIComponent(countryRuleButton.dataset.countryRuleId)}`, { method: "DELETE" });
			showToast("Country rule deleted.");
			await Promise.all([loadRules(), loadOverview(), loadMetrics()]);
		} catch (error) {
			countryRuleButton.disabled = false;
			showToast(error.message, "bad");
		}
		return true;
	}
	const asnRuleButton = event.target.closest("button[data-asn-rule-id]");
	if (asnRuleButton) {
		if (!(await confirmAction("Delete this ASN rule?"))) return true;
		asnRuleButton.disabled = true;
		try {
			await api(`/asn-rules/${encodeURIComponent(asnRuleButton.dataset.asnRuleId)}`, { method: "DELETE" });
			showToast("ASN rule deleted.");
			await Promise.all([loadRules(), loadOverview(), loadMetrics()]);
		} catch (error) {
			asnRuleButton.disabled = false;
			showToast(error.message, "bad");
		}
		return true;
	}
	const ruleButton = event.target.closest("button[data-rule-id]");
	if (ruleButton) {
		if (!(await confirmAction("Delete this IP rule?"))) return true;
		ruleButton.disabled = true;
		try {
			await api(`/rules/${encodeURIComponent(ruleButton.dataset.ruleId)}`, { method: "DELETE" });
			showToast("IP rule deleted.");
			await Promise.all([loadRules(), loadOverview(), loadMetrics()]);
		} catch (error) {
			ruleButton.disabled = false;
			showToast(error.message, "bad");
		}
		return true;
	}
	return false;
}

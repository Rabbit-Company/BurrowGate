import { byId, escapeHtml, reportSearch, setTableError, setTableLoading, showToast } from "../admin-shared.js";
import { api, debounce, queryString } from "./api.js";
import { ruleState, streamActionLabel } from "./badges.js";
import { isColumnVisible, visibleColumnCount } from "./columns.js";
import { formatDate, truncate } from "./format.js";
import { countryDisplayName } from "./geo.js";
import { readStreamNetworkPrivacyPolicy } from "./policy-controls.js";
import { tableState, updatePagination, updateSortIndicators } from "./tables.js";
import { confirmAction } from "../ui/confirm.js";
import { store } from "./store.js";

let rulesStreamId = "";

let streamCountryRules = [];

let streamAsnRules = [];

const selectedStreamRuleIds = new Set();

export function renderRulesStreamSelector() {
	const selector = byId("rulesStreamSelector");
	if (!store.streams.some((stream) => stream.id === rulesStreamId)) rulesStreamId = store.selectedStreamId || store.streams[0]?.id || "";
	selector.innerHTML = store.streams.length
		? store.streams.map((stream) => `<option value="${escapeHtml(stream.id)}">${escapeHtml(stream.name)} (port ${stream.incomingPort})</option>`).join("")
		: '<option value="">No streams configured</option>';
	selector.value = rulesStreamId;
	selector.disabled = store.streams.length === 0;
}

function updateBulkDeleteStreamRulesButton() {
	const button = byId("bulkDeleteStreamRules");
	button.disabled = selectedStreamRuleIds.size === 0;
	button.textContent = `Delete selected (${selectedStreamRuleIds.size})`;
	const rowCheckboxes = [...document.querySelectorAll("#streamRules .rule-select")];
	const selectAll = byId("streamRulesSelectAll");
	const selectedOnPage = rowCheckboxes.filter((checkbox) => selectedStreamRuleIds.has(checkbox.dataset.ruleId));
	selectAll.checked = rowCheckboxes.length > 0 && selectedOnPage.length === rowCheckboxes.length;
	selectAll.indeterminate = selectedOnPage.length > 0 && selectedOnPage.length < rowCheckboxes.length;
}

function renderStreamCountryRulesTable() {
	const body = byId("streamCountryRules");
	if (!rulesStreamId) {
		body.innerHTML = '<tr><td colspan="7" class="empty-cell">Select a stream before adding country rules.</td></tr>';
		return;
	}
	if (streamCountryRules.length === 0) {
		body.innerHTML = '<tr><td colspan="7" class="empty-cell">No country rules are configured.</td></tr>';
		return;
	}
	body.innerHTML = streamCountryRules
		.map((rule) => {
			const currentState = ruleState(rule);
			const code = String(rule.country_code || "ZZ").toUpperCase();
			return `<tr class="rule-row ${currentState}">
      <td><span class="badge ${currentState === "active" ? "ok" : "warn"}">${currentState}</span></td>
      <td>${escapeHtml(code)} <span class="muted">${escapeHtml(countryDisplayName(code))}</span></td>
      <td><span class="badge action-${escapeHtml(rule.action)}">${escapeHtml(streamActionLabel(rule.action))}</span></td>
      <td title="${escapeHtml(rule.reason)}">${escapeHtml(truncate(rule.reason || "-", 56))}</td>
      <td>${escapeHtml(formatDate(rule.created_at))}</td>
      <td>${rule.expires_at === null ? "Never" : escapeHtml(formatDate(rule.expires_at))}</td>
      <td><button class="button danger compact" data-stream-country-rule-id="${escapeHtml(rule.id)}">Delete</button></td>
    </tr>`;
		})
		.join("");
}

function renderStreamAsnRulesTable() {
	const body = byId("streamAsnRules");
	if (!rulesStreamId) {
		body.innerHTML = '<tr><td colspan="7" class="empty-cell">Select a stream before adding ASN rules.</td></tr>';
		return;
	}
	if (streamAsnRules.length === 0) {
		body.innerHTML = '<tr><td colspan="7" class="empty-cell">No ASN rules are configured.</td></tr>';
		return;
	}
	body.innerHTML = streamAsnRules
		.map((rule) => {
			const currentState = ruleState(rule);
			return `<tr class="rule-row ${currentState}">
      <td><span class="badge ${currentState === "active" ? "ok" : "warn"}">${currentState}</span></td>
      <td><code>AS${rule.asn}</code></td>
      <td><span class="badge action-${escapeHtml(rule.action)}">${escapeHtml(streamActionLabel(rule.action))}</span></td>
      <td title="${escapeHtml(rule.reason)}">${escapeHtml(truncate(rule.reason || "-", 56))}</td>
      <td>${escapeHtml(formatDate(rule.created_at))}</td>
      <td>${rule.expires_at === null ? "Never" : escapeHtml(formatDate(rule.expires_at))}</td>
      <td><button class="button danger compact" data-stream-asn-rule-id="${escapeHtml(rule.id)}">Delete</button></td>
    </tr>`;
		})
		.join("");
}

function applyStreamNetworkPolicy(policy) {
	byId("streamDefaultIpAction").value = policy.defaultIpAction ?? "inherit";
	byId("streamDefaultCountryAction").value = policy.defaultCountryAction ?? "inherit";
	const privacy = policy.networkPrivacyPolicy ?? {};
	document.querySelectorAll('[data-network-privacy="streamNetworkPrivacy"]').forEach((select) => {
		select.value = privacy[select.dataset.networkPrivacyCategory] ?? "disabled";
	});
	const crowdSec = policy.crowdSecPolicy ?? {};
	byId("streamCrowdSecBan").value = crowdSec.ban ?? "monitor";
	byId("streamCrowdSecCaptcha").value = crowdSec.captcha ?? "monitor";
	streamCountryRules = policy.countryRules ?? [];
	streamAsnRules = policy.asnRules ?? [];
	const warning = byId("streamGeoPolicyWarning");
	if (!policy.geoip?.enabled) {
		warning.textContent = "GeoIP is disabled. Country rules are stored but not enforced until GeoIP is enabled.";
		warning.classList.remove("hidden");
	} else if (!policy.geoip.available) {
		warning.textContent = policy.geoip.error || "The GeoIP database is unavailable. Country policy fails open until it becomes available.";
		warning.classList.remove("hidden");
	} else {
		warning.classList.add("hidden");
	}
	const asnWarning = byId("streamAsnPolicyWarning");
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
	renderStreamCountryRulesTable();
	renderStreamAsnRulesTable();
}

function streamRulesColumnCount() {
	return visibleColumnCount("rules", 5);
}

export async function loadStreamRules() {
	const state = tableState.rules;
	selectedStreamRuleIds.clear();
	updateBulkDeleteStreamRulesButton();
	const disabled = !rulesStreamId;
	byId("saveStreamNetworkDefaults").disabled = disabled;
	if (disabled) {
		byId("streamRules").innerHTML = `<tr><td colspan="${streamRulesColumnCount()}" class="empty-cell">Create a stream before adding network rules.</td></tr>`;
		byId("streamCountryRules").innerHTML = '<tr><td colspan="7" class="empty-cell">Create a stream before adding network rules.</td></tr>';
		byId("streamAsnRules").innerHTML = '<tr><td colspan="7" class="empty-cell">Create a stream before adding network rules.</td></tr>';
		return;
	}
	setTableLoading("streamRules", streamRulesColumnCount());
	setTableLoading("streamCountryRules", 7);
	setTableLoading("streamAsnRules", 7);
	updateSortIndicators("panel-rules", state);
	try {
		const [result, networkPolicy] = await Promise.all([
			api(
				`/streams/ip-rules?${queryString({
					streamId: rulesStreamId,
					page: state.page,
					pageSize: state.pageSize,
					sortBy: state.sortBy,
					sortDirection: state.sortDirection,
					search: byId("streamRuleSearch").value.trim(),
					action: byId("streamRuleAction").value,
					state: byId("streamRuleState").value,
				})}`,
			),
			api(`/streams/network-policy?${queryString({ streamId: rulesStreamId })}`),
		]);
		applyStreamNetworkPolicy(networkPolicy);
		if (result.page > result.totalPages) {
			state.page = result.totalPages;
			return await loadStreamRules();
		}
		byId("streamRules").innerHTML = result.items.length
			? result.items
					.map((rule) => {
						const currentState = ruleState(rule);
						return `<tr class="rule-row ${currentState}">
          <td><input type="checkbox" class="rule-select" data-rule-id="${escapeHtml(rule.id)}"></td>
          <td><span class="badge ${currentState === "active" ? "ok" : "warn"}">${currentState}</span></td>
          <td class="ip-cell"><code>${escapeHtml(rule.network_cidr)}</code></td>
          <td><span class="badge action-${escapeHtml(rule.action)}">${escapeHtml(streamActionLabel(rule.action))}</span></td>
          ${isColumnVisible("rules", "reason") ? `<td title="${escapeHtml(rule.reason)}">${escapeHtml(truncate(rule.reason || "-", 56))}</td>` : ""}
          ${isColumnVisible("rules", "created") ? `<td>${escapeHtml(formatDate(rule.created_at))}</td>` : ""}
          ${isColumnVisible("rules", "expires") ? `<td>${rule.expires_at === null ? "Never" : escapeHtml(formatDate(rule.expires_at))}</td>` : ""}
          <td><button class="button danger compact" data-stream-rule-id="${escapeHtml(rule.id)}">Delete</button></td>
        </tr>`;
					})
					.join("")
			: `<tr><td colspan="${streamRulesColumnCount()}" class="empty-cell">No IP rules match these filters.</td></tr>`;
		updatePagination("streamRules", result, loadStreamRules);
		reportSearch("streamRuleSearch", result);
	} catch (error) {
		reportSearch("streamRuleSearch", null, error);
		setTableError("streamRules", streamRulesColumnCount(), error);
		setTableError("streamCountryRules", 7, error);
		setTableError("streamAsnRules", 7, error);
	}
}

async function saveStreamNetworkDefaults() {
	const result = await api(`/streams/network-policy?${queryString({ streamId: rulesStreamId })}`, {
		method: "PUT",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({
			defaultIpAction: byId("streamDefaultIpAction").value,
			defaultCountryAction: byId("streamDefaultCountryAction").value,
			networkPrivacyPolicy: readStreamNetworkPrivacyPolicy(),
			crowdSecPolicy: { ban: byId("streamCrowdSecBan").value, captcha: byId("streamCrowdSecCaptcha").value },
		}),
	});
	const stream = store.streams.find((item) => item.id === rulesStreamId);
	if (stream) {
		stream.defaultIpAction = result.defaultIpAction;
		stream.defaultCountryAction = result.defaultCountryAction;
		stream.networkPrivacyPolicy = result.networkPrivacyPolicy;
		stream.crowdSecPolicy = result.crowdSecPolicy;
	}
	showToast("Stream network policy saved.");
}

async function addStreamIpRule(event) {
	event.preventDefault();
	if (!rulesStreamId) return;
	const form = event.currentTarget;
	const data = new FormData(form);
	const expiresAtValue = data.get("expiresAt");
	try {
		await api(`/streams/ip-rules?${queryString({ streamId: rulesStreamId })}`, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({
				networkCidr: data.get("networkCidr").trim(),
				action: data.get("action"),
				reason: data.get("reason").trim(),
				expiresAt: expiresAtValue ? new Date(expiresAtValue).getTime() : null,
			}),
		});
		form.reset();
		showToast("IP rule added.");
		tableState.rules.page = 1;
		await loadStreamRules();
	} catch (error) {
		showToast(error.message, "bad");
	}
}

async function addStreamCountryRuleFromForm(event) {
	event.preventDefault();
	if (!rulesStreamId) return;
	const form = event.currentTarget;
	const data = new FormData(form);
	const expiresAtValue = data.get("expiresAt");
	try {
		await api(`/streams/country-rules?${queryString({ streamId: rulesStreamId })}`, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({
				countryCode: data.get("countryCode"),
				action: data.get("action"),
				reason: data.get("reason").trim(),
				expiresAt: expiresAtValue ? new Date(expiresAtValue).getTime() : null,
			}),
		});
		form.reset();
		showToast("Country rule added.");
		await loadStreamRules();
	} catch (error) {
		showToast(error.message, "bad");
	}
}

async function deleteStreamIpRule(id) {
	if (!rulesStreamId || !(await confirmAction("Delete this IP rule?"))) return;
	try {
		await api(`/streams/ip-rules/${id}?${queryString({ streamId: rulesStreamId })}`, { method: "DELETE" });
		showToast("IP rule deleted.");
		await loadStreamRules();
	} catch (error) {
		showToast(error.message, "bad");
	}
}

async function deleteStreamCountryRule(id) {
	if (!rulesStreamId || !(await confirmAction("Delete this country rule?"))) return;
	try {
		await api(`/streams/country-rules/${id}?${queryString({ streamId: rulesStreamId })}`, { method: "DELETE" });
		showToast("Country rule deleted.");
		await loadStreamRules();
	} catch (error) {
		showToast(error.message, "bad");
	}
}

async function addStreamAsnRuleFromForm(event) {
	event.preventDefault();
	if (!rulesStreamId) return;
	const form = event.currentTarget;
	const data = new FormData(form);
	const expiresAtValue = data.get("expiresAt");
	try {
		await api(`/streams/asn-rules?${queryString({ streamId: rulesStreamId })}`, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({
				asn: data.get("asn"),
				action: data.get("action"),
				reason: data.get("reason").trim(),
				expiresAt: expiresAtValue ? new Date(expiresAtValue).getTime() : null,
			}),
		});
		form.reset();
		showToast("ASN rule added.");
		await loadStreamRules();
	} catch (error) {
		showToast(error.message, "bad");
	}
}

async function deleteStreamAsnRule(id) {
	if (!rulesStreamId || !(await confirmAction("Delete this ASN rule?"))) return;
	try {
		await api(`/streams/asn-rules/${id}?${queryString({ streamId: rulesStreamId })}`, { method: "DELETE" });
		showToast("ASN rule deleted.");
		await loadStreamRules();
	} catch (error) {
		showToast(error.message, "bad");
	}
}

async function bulkDeleteStreamIpRules() {
	if (!rulesStreamId || selectedStreamRuleIds.size === 0) return;
	if (!(await confirmAction(`Delete ${selectedStreamRuleIds.size} selected IP rule(s)?`))) return;
	try {
		await api(`/streams/ip-rules/bulk-delete?${queryString({ streamId: rulesStreamId })}`, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ ids: [...selectedStreamRuleIds] }),
		});
		showToast("Selected IP rules deleted.");
		await loadStreamRules();
	} catch (error) {
		showToast(error.message, "bad");
	}
}

export function bindRulesActions() {
	byId("rulesStreamSelector").addEventListener("change", () => {
		rulesStreamId = byId("rulesStreamSelector").value;
		tableState.rules.page = 1;
		void loadStreamRules();
	});
	byId("saveStreamNetworkDefaults").addEventListener("click", () => void saveStreamNetworkDefaults());
	byId("streamRuleForm").addEventListener("submit", addStreamIpRule);
	byId("streamCountryRuleForm").addEventListener("submit", addStreamCountryRuleFromForm);
	byId("streamAsnRuleForm").addEventListener("submit", addStreamAsnRuleFromForm);
	byId("refreshStreamRules").addEventListener("click", () => void loadStreamRules());
	byId("bulkDeleteStreamRules").addEventListener("click", () => void bulkDeleteStreamIpRules());
	byId("streamRulesSelectAll").addEventListener("change", (event) => {
		document.querySelectorAll("#streamRules .rule-select").forEach((checkbox) => {
			if (event.currentTarget.checked) selectedStreamRuleIds.add(checkbox.dataset.ruleId);
			else selectedStreamRuleIds.delete(checkbox.dataset.ruleId);
			checkbox.checked = event.currentTarget.checked;
		});
		updateBulkDeleteStreamRulesButton();
	});
	byId("streamRules").addEventListener("click", (event) => {
		const remove = event.target.closest("[data-stream-rule-id]");
		if (remove) void deleteStreamIpRule(remove.dataset.streamRuleId);
		const checkbox = event.target.closest(".rule-select");
		if (checkbox) {
			if (checkbox.checked) selectedStreamRuleIds.add(checkbox.dataset.ruleId);
			else selectedStreamRuleIds.delete(checkbox.dataset.ruleId);
			updateBulkDeleteStreamRulesButton();
		}
	});
	byId("streamCountryRules").addEventListener("click", (event) => {
		const remove = event.target.closest("[data-stream-country-rule-id]");
		if (remove) void deleteStreamCountryRule(remove.dataset.streamCountryRuleId);
	});
	byId("streamAsnRules").addEventListener("click", (event) => {
		const remove = event.target.closest("[data-stream-asn-rule-id]");
		if (remove) void deleteStreamAsnRule(remove.dataset.streamAsnRuleId);
	});
	byId("streamRuleSearch").addEventListener(
		"input",
		debounce(() => {
			tableState.rules.page = 1;
			void loadStreamRules();
		}),
	);
	for (const id of ["streamRuleAction", "streamRuleState", "streamRulePageSize"])
		byId(id).addEventListener("change", () => {
			if (id === "streamRulePageSize") tableState.rules.pageSize = Number(byId(id).value);
			tableState.rules.page = 1;
			void loadStreamRules();
		});
}

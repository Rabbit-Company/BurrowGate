import { byId, escapeHtml, runWithButton, showToast } from "../admin-shared.js";
import { confirmAction } from "../ui/confirm.js";
import { api } from "./api.js";
import { countryBadge, networkActionLabel } from "./badges.js";
import { collectChallengeSteps, renderChallengeSteps, updateRouteChallengePolicyControls } from "./challenge-steps.js";
import { formatDate, formatDuration, formatNumber, optionalNumberInput, truncate } from "./format.js";
import { countryDisplayName } from "./geo.js";
import { readHttpPolicy, writeHttpPolicy } from "./http-policy.js";
import { markUpdated } from "./main.js";
import { loadMetrics } from "./metrics.js";
import {
	readCrowdSecPolicy,
	readNetworkPrivacyPolicy,
	selectedBlockedBots,
	setBlockedBots,
	updateRouteBotPolicyControls,
	updateRouteCrowdSecControls,
	updateRouteNetworkPrivacyControls,
	writeCrowdSecPolicy,
	writeNetworkPrivacyPolicy,
} from "./policy-controls.js";
import { ruleState } from "./rules.js";
import { store } from "./store.js";

let activeRouteEditorTab = "general";

let routeIpRules = [];

let routeCountryRules = [];

let routeAsnRules = [];

function setRouteEditorTab(name) {
	activeRouteEditorTab = name;
	document.querySelectorAll("[data-route-editor-panel]").forEach((panel) => {
		panel.classList.toggle("hidden", panel.dataset.routeEditorPanel !== name);
	});
	document.querySelectorAll("[data-route-editor-tab]").forEach((tab) => {
		const selected = tab.dataset.routeEditorTab === name;
		tab.classList.toggle("active", selected);
		tab.setAttribute("aria-selected", String(selected));
	});
	byId("routePolicyLayout").classList.toggle("network-tab-active", name === "network");
}

function routeAccessLabel(mode) {
	return { inherit: "inherit", challenge: "challenge", bypass: "unprotected", block: "blocked" }[mode] ?? mode;
}

function formatRateLimit(policy) {
	if (!policy.rateLimit?.enabled) return "No rate limit";
	if (policy.rateLimit.algorithm === "token-bucket") {
		return `${formatNumber(policy.rateLimit.max)} burst | +${formatNumber(policy.rateLimit.refillRate)} every ${formatDuration(policy.rateLimit.refillIntervalMs)}`;
	}
	return `${formatNumber(policy.rateLimit.max)} / ${formatDuration(policy.rateLimit.windowMs)}`;
}

function renderRoutePolicies() {
	const container = byId("routePolicyList");
	if (!store.selectedSiteId) {
		container.innerHTML = '<div class="empty-state-inline">Create or select a site before adding route policies.</div>';
		return;
	}
	if (store.routePolicies.length === 0) {
		container.innerHTML = '<div class="empty-state-inline">No route policies. The site default applies to every request.</div>';
		return;
	}
	container.innerHTML = store.routePolicies
		.map(
			(policy) => `<div class="route-policy-item ${policy.enabled ? "" : "disabled"}">
    <div class="route-policy-main">
      <div class="site-list-title"><strong>${escapeHtml(policy.name)}</strong><span class="badge ${policy.enabled ? "ok" : "warn"}">${policy.enabled ? "enabled" : "disabled"}</span><span class="badge ${policy.accessMode === "block" ? "bad" : policy.accessMode === "challenge" ? "warn" : "info"}">${escapeHtml(routeAccessLabel(policy.accessMode))}</span></div>
      <div class="route-policy-pattern"><code>${escapeHtml(policy.pathPattern)}</code><span>${policy.methods.length ? escapeHtml(policy.methods.join(", ")) : "All methods"}</span><span>Priority ${formatNumber(policy.priority)}</span></div>
      <div class="site-list-meta"><span>WebSocket: ${escapeHtml(policy.websocket?.mode ?? "inherit")}</span><span>Protection: ${escapeHtml(policy.http?.protection?.mode ?? "inherit")}</span><span>Cache: ${escapeHtml(policy.http?.cache?.mode ?? "inherit")}</span><span>${escapeHtml(formatRateLimit(policy))}</span><span>${escapeHtml(policy.rateLimit?.keyMode ?? "ip")} | ${escapeHtml(policy.rateLimit?.scope ?? "policy")}</span>${(policy.defaultIpAction ?? "inherit") !== "inherit" || (policy.defaultCountryAction ?? "inherit") !== "inherit" ? "<span>Network: custom</span>" : ""}${policy.challengePolicy ? `<span>${formatNumber(policy.challengePolicy.length)} custom challenge step${policy.challengePolicy.length === 1 ? "" : "s"}</span>` : ""}</div>
    </div>
    <div class="site-list-actions"><button class="button secondary compact" type="button" data-route-edit="${escapeHtml(policy.id)}">Edit</button><button class="button danger compact" type="button" data-route-delete="${escapeHtml(policy.id)}">Delete</button></div>
  </div>`,
		)
		.join("");
}

function updateRoutePolicyControls() {
	const rateEnabled = byId("routeRateEnabled").checked;
	byId("routeRateSettings").classList.toggle("hidden", !rateEnabled);
	const algorithm = byId("routeRateAlgorithm").value;
	document.querySelectorAll(".token-setting").forEach((element) => element.classList.toggle("hidden", algorithm !== "token-bucket"));
	document.querySelectorAll(".window-setting").forEach((element) => element.classList.toggle("hidden", algorithm === "token-bucket"));
	document.querySelectorAll(".precision-setting").forEach((element) => element.classList.toggle("hidden", algorithm !== "sliding-window"));
	byId("routeRateHeaderField").classList.toggle("hidden", byId("routeRateKeyMode").value !== "header-or-ip");
	byId("routeChallengeSettings").classList.toggle("hidden", byId("routePolicyAccessMode").value !== "challenge");
	byId("routeWebSocketSettings").classList.toggle("hidden", byId("routeWebSocketMode").value === "deny");
}

export function resetRoutePolicyForm() {
	store.editingRoutePolicyId = null;
	byId("routePolicyForm").reset();
	byId("routePolicyId").value = "";
	byId("routePolicyPath").value = "/api/**";
	byId("routePolicyPriority").value = "0";
	byId("routePolicyAccessMode").value = "inherit";
	byId("routePolicyEnabled").checked = true;
	byId("routeChallengePolicyMode").value = "inherit";
	renderChallengeSteps("route", []);
	updateRouteChallengePolicyControls();
	byId("routeDefaultIpAction").value = "inherit";
	byId("routeDefaultCountryAction").value = "inherit";
	byId("routeBotPolicyMode").value = "inherit";
	setBlockedBots("route", []);
	updateRouteBotPolicyControls();
	byId("routeNetworkPrivacyPolicyMode").value = "inherit";
	writeNetworkPrivacyPolicy("routeNetworkPrivacy", null);
	updateRouteNetworkPrivacyControls();
	byId("routeCrowdSecPolicyMode").value = "inherit";
	writeCrowdSecPolicy("route", null);
	updateRouteCrowdSecControls();
	routeIpRules = [];
	routeCountryRules = [];
	routeAsnRules = [];
	renderRouteIpRules();
	renderRouteCountryRules();
	renderRouteAsnRules();
	byId("routeIpRuleNetworkCidr").value = "";
	byId("routeIpRuleAction").value = "block";
	byId("routeIpRuleExpiresAt").value = "";
	byId("routeIpRuleReason").value = "";
	byId("routeCountryRuleCountry").value = "";
	byId("routeCountryRuleAction").value = "block";
	byId("routeCountryRuleExpiresAt").value = "";
	byId("routeCountryRuleReason").value = "";
	byId("routeAsnRuleAsn").value = "";
	byId("routeAsnRuleAction").value = "block";
	byId("routeAsnRuleExpiresAt").value = "";
	byId("routeAsnRuleReason").value = "";
	byId("routeNetworkRulesSection").classList.add("hidden");
	byId("routeNetworkRulesPlaceholder").classList.remove("hidden");
	byId("routeWebSocketMode").value = "inherit";
	byId("routeWebSocketConnectTimeout").value = "";
	byId("routeWebSocketIdleTimeout").value = "";
	byId("routeWebSocketMaxPayload").value = "";
	byId("routeWebSocketPreOpenQueue").value = "";
	byId("routeWebSocketUpstreamBuffer").value = "";
	writeHttpPolicy("routeHttp", null, true);
	byId("routeHttpCacheMaxObject").max = String(store.httpCacheDefaults.instanceMaxObjectBytes);
	byId("routeHttpBodyCaptureMaxRequest").max = String(store.bodyCaptureDefaults.instanceMaxBytesCeiling);
	byId("routeHttpBodyCaptureMaxResponse").max = String(store.bodyCaptureDefaults.instanceMaxBytesCeiling);
	byId("purgeRouteCache").classList.add("hidden");
	byId("routeRateEnabled").checked = false;
	byId("routeRateAlgorithm").value = "sliding-window";
	byId("routeRateMax").value = "120";
	byId("routeRateWindow").value = "60000";
	byId("routeRatePrecision").value = "100";
	byId("routeRateRefillRate").value = "10";
	byId("routeRateRefillInterval").value = "1000";
	byId("routeRateKeyMode").value = "ip";
	byId("routeRateKeyHeader").value = "";
	byId("routeRateScope").value = "policy";
	byId("routePolicyFormTitle").textContent = "Create route policy";
	byId("routePolicyFormSubtitle").textContent = "Configure route-specific verification and API limits.";
	byId("saveRoutePolicy").textContent = "Create";
	byId("cancelRoutePolicyEdit").classList.add("hidden");
	updateRoutePolicyControls();
	setRouteEditorTab("general");
}

function editRoutePolicy(id) {
	const policy = store.routePolicies.find((item) => item.id === id);
	if (!policy) return;
	store.editingRoutePolicyId = policy.id;
	byId("routePolicyId").value = policy.id;
	byId("routePolicyName").value = policy.name;
	byId("routePolicyPath").value = policy.pathPattern;
	byId("routePolicyMethods").value = policy.methods.join(", ");
	byId("routePolicyPriority").value = String(policy.priority);
	byId("routePolicyAccessMode").value = policy.accessMode;
	byId("routePolicyEnabled").checked = Boolean(policy.enabled);
	byId("routeChallengePolicyMode").value = policy.challengePolicy ? "override" : "inherit";
	renderChallengeSteps("route", policy.challengePolicy ?? []);
	updateRouteChallengePolicyControls();
	byId("routeDefaultIpAction").value = policy.defaultIpAction ?? "inherit";
	byId("routeDefaultCountryAction").value = policy.defaultCountryAction ?? "inherit";
	byId("routeBotPolicyMode").value = policy.botPolicy ? "override" : "inherit";
	setBlockedBots("route", policy.botPolicy?.blockedBots ?? []);
	updateRouteBotPolicyControls();
	byId("routeNetworkPrivacyPolicyMode").value = policy.networkPrivacyPolicy ? "override" : "inherit";
	writeNetworkPrivacyPolicy("routeNetworkPrivacy", policy.networkPrivacyPolicy);
	updateRouteNetworkPrivacyControls();
	byId("routeCrowdSecPolicyMode").value = policy.crowdSecPolicy ? "override" : "inherit";
	writeCrowdSecPolicy("route", policy.crowdSecPolicy);
	updateRouteCrowdSecControls();
	byId("routeNetworkRulesSection").classList.remove("hidden");
	byId("routeNetworkRulesPlaceholder").classList.add("hidden");
	void loadRouteNetworkRules();
	const websocket = policy.websocket ?? {};
	byId("routeWebSocketMode").value = websocket.mode ?? "inherit";
	byId("routeWebSocketConnectTimeout").value = websocket.connectTimeoutMs ?? "";
	byId("routeWebSocketIdleTimeout").value = websocket.idleTimeoutSeconds ?? "";
	byId("routeWebSocketMaxPayload").value = websocket.maxPayloadBytes ?? "";
	byId("routeWebSocketPreOpenQueue").value = websocket.preOpenQueueBytes ?? "";
	byId("routeWebSocketUpstreamBuffer").value = websocket.upstreamBufferBytes ?? "";
	writeHttpPolicy("routeHttp", policy.http, true);
	byId("routeHttpCacheMaxObject").max = String(store.httpCacheDefaults.instanceMaxObjectBytes);
	byId("routeHttpBodyCaptureMaxRequest").max = String(store.bodyCaptureDefaults.instanceMaxBytesCeiling);
	byId("routeHttpBodyCaptureMaxResponse").max = String(store.bodyCaptureDefaults.instanceMaxBytesCeiling);
	byId("purgeRouteCache").classList.remove("hidden");
	byId("routeRateEnabled").checked = Boolean(policy.rateLimit.enabled);
	byId("routeRateAlgorithm").value = policy.rateLimit.algorithm;
	byId("routeRateMax").value = String(policy.rateLimit.max);
	byId("routeRateWindow").value = String(policy.rateLimit.windowMs);
	byId("routeRatePrecision").value = String(policy.rateLimit.precisionMs);
	byId("routeRateRefillRate").value = String(policy.rateLimit.refillRate);
	byId("routeRateRefillInterval").value = String(policy.rateLimit.refillIntervalMs);
	byId("routeRateKeyMode").value = policy.rateLimit.keyMode;
	byId("routeRateKeyHeader").value = policy.rateLimit.keyHeader ?? "";
	byId("routeRateScope").value = policy.rateLimit.scope;
	byId("routePolicyFormTitle").textContent = `Edit ${policy.name}`;
	byId("routePolicyFormSubtitle").textContent = "Changes affect new requests immediately. In-memory counters reset when the limiter configuration changes.";
	byId("saveRoutePolicy").textContent = "Save policy";
	byId("cancelRoutePolicyEdit").classList.remove("hidden");
	updateRoutePolicyControls();
	setRouteEditorTab("general");
	byId("routePolicyName").focus();
}

export async function loadRoutePolicies() {
	if (!store.selectedSiteId) {
		store.routePolicies = [];
		renderRoutePolicies();
		return;
	}
	byId("routePolicyList").innerHTML = '<div class="empty-state-inline"><span class="spinner"></span> Loading route policies</div>';
	try {
		const response = await api("/route-policies");
		store.routePolicies = response.items ?? [];
		renderRoutePolicies();
	} catch (error) {
		byId("routePolicyList").innerHTML = `<div class="empty-state-inline error-text">${escapeHtml(error.message)}</div>`;
	}
}

function renderRouteIpRules() {
	const body = byId("routeIpRules");
	if (routeIpRules.length === 0) {
		body.innerHTML = '<tr><td colspan="6" class="empty-cell">No IP rules configured for this route.</td></tr>';
		return;
	}
	body.innerHTML = routeIpRules
		.map((rule) => {
			const currentState = ruleState(rule);
			return `<tr class="rule-row ${currentState}">
      <td><span class="badge ${currentState === "active" ? "ok" : "warn"}">${currentState}</span></td>
      <td class="ip-cell"><code>${escapeHtml(rule.network_cidr)}</code></td>
      <td><span class="badge action-${escapeHtml(rule.action)}">${escapeHtml(networkActionLabel(rule.action))}</span></td>
      <td title="${escapeHtml(rule.reason)}">${escapeHtml(truncate(rule.reason || "-", 56))}</td>
      <td>${rule.expires_at === null ? "Never" : formatDate(rule.expires_at)}</td>
      <td><button class="button danger compact" data-route-rule-id="${escapeHtml(rule.id)}">Delete</button></td>
    </tr>`;
		})
		.join("");
}

function renderRouteCountryRules() {
	const body = byId("routeCountryRules");
	if (routeCountryRules.length === 0) {
		body.innerHTML = '<tr><td colspan="6" class="empty-cell">No country rules configured for this route.</td></tr>';
		return;
	}
	body.innerHTML = routeCountryRules
		.map((rule) => {
			const currentState = ruleState(rule);
			const code = String(rule.country_code || "ZZ").toUpperCase();
			return `<tr class="rule-row ${currentState}">
      <td><span class="badge ${currentState === "active" ? "ok" : "warn"}">${currentState}</span></td>
      <td>${countryBadge(code)} <span>${escapeHtml(countryDisplayName(code))}</span></td>
      <td><span class="badge action-${escapeHtml(rule.action)}">${escapeHtml(networkActionLabel(rule.action))}</span></td>
      <td title="${escapeHtml(rule.reason)}">${escapeHtml(truncate(rule.reason || "-", 56))}</td>
      <td>${rule.expires_at === null ? "Never" : formatDate(rule.expires_at)}</td>
      <td><button class="button danger compact" data-route-country-rule-id="${escapeHtml(rule.id)}">Delete</button></td>
    </tr>`;
		})
		.join("");
}

function renderRouteAsnRules() {
	const body = byId("routeAsnRules");
	if (routeAsnRules.length === 0) {
		body.innerHTML = '<tr><td colspan="6" class="empty-cell">No ASN rules configured for this route.</td></tr>';
		return;
	}
	body.innerHTML = routeAsnRules
		.map((rule) => {
			const currentState = ruleState(rule);
			return `<tr class="rule-row ${currentState}">
      <td><span class="badge ${currentState === "active" ? "ok" : "warn"}">${currentState}</span></td>
      <td><code>AS${rule.asn}</code></td>
      <td><span class="badge action-${escapeHtml(rule.action)}">${escapeHtml(networkActionLabel(rule.action))}</span></td>
      <td title="${escapeHtml(rule.reason)}">${escapeHtml(truncate(rule.reason || "-", 56))}</td>
      <td>${rule.expires_at === null ? "Never" : formatDate(rule.expires_at)}</td>
      <td><button class="button danger compact" data-route-asn-rule-id="${escapeHtml(rule.id)}">Delete</button></td>
    </tr>`;
		})
		.join("");
}

async function loadRouteNetworkRules() {
	if (!store.editingRoutePolicyId) return;
	const requestedId = store.editingRoutePolicyId;
	try {
		const response = await api(`/route-policies/${encodeURIComponent(requestedId)}/network-rules`);
		if (store.editingRoutePolicyId !== requestedId) return;
		routeIpRules = response.ipRules ?? [];
		routeCountryRules = response.countryRules ?? [];
		routeAsnRules = response.asnRules ?? [];
		renderRouteIpRules();
		renderRouteCountryRules();
		renderRouteAsnRules();
	} catch (error) {
		showToast(error.message, "bad");
	}
}

async function saveRoutePolicy(event) {
	event.preventDefault();
	const submit = byId("saveRoutePolicy");
	const editorTabBeforeSave = activeRouteEditorTab;
	submit.disabled = true;
	let challengePolicy = null;
	if (byId("routeChallengePolicyMode").value === "override") {
		try {
			challengePolicy = collectChallengeSteps("route");
		} catch (error) {
			showToast(error.message, "bad");
			submit.disabled = false;
			return;
		}
	}
	let httpPolicy;
	try {
		httpPolicy = readHttpPolicy("routeHttp", true);
	} catch (error) {
		showToast(error.message, "bad");
		submit.disabled = false;
		return;
	}
	const payload = {
		name: byId("routePolicyName").value.trim(),
		pathPattern: byId("routePolicyPath").value.trim(),
		methods: byId("routePolicyMethods").value,
		priority: Number(byId("routePolicyPriority").value),
		accessMode: byId("routePolicyAccessMode").value,
		enabled: byId("routePolicyEnabled").checked,
		challengePolicy,
		defaultIpAction: byId("routeDefaultIpAction").value,
		defaultCountryAction: byId("routeDefaultCountryAction").value,
		botPolicy: byId("routeBotPolicyMode").value === "inherit" ? null : { blockedBots: selectedBlockedBots("route") },
		networkPrivacyPolicy: byId("routeNetworkPrivacyPolicyMode").value === "inherit" ? null : readNetworkPrivacyPolicy("routeNetworkPrivacy"),
		crowdSecPolicy: byId("routeCrowdSecPolicyMode").value === "inherit" ? null : readCrowdSecPolicy("route"),
		rateLimitEnabled: byId("routeRateEnabled").checked,
		rateLimitAlgorithm: byId("routeRateAlgorithm").value,
		rateLimitMax: Number(byId("routeRateMax").value),
		rateLimitWindowMs: Number(byId("routeRateWindow").value),
		rateLimitPrecisionMs: Number(byId("routeRatePrecision").value),
		rateLimitRefillRate: Number(byId("routeRateRefillRate").value),
		rateLimitRefillIntervalMs: Number(byId("routeRateRefillInterval").value),
		rateLimitKeyMode: byId("routeRateKeyMode").value,
		rateLimitKeyHeader: byId("routeRateKeyHeader").value.trim(),
		rateLimitScope: byId("routeRateScope").value,
		websocket: {
			mode: byId("routeWebSocketMode").value,
			connectTimeoutMs: optionalNumberInput("routeWebSocketConnectTimeout"),
			idleTimeoutSeconds: optionalNumberInput("routeWebSocketIdleTimeout"),
			maxPayloadBytes: optionalNumberInput("routeWebSocketMaxPayload"),
			preOpenQueueBytes: optionalNumberInput("routeWebSocketPreOpenQueue"),
			upstreamBufferBytes: optionalNumberInput("routeWebSocketUpstreamBuffer"),
		},
		http: httpPolicy,
	};
	try {
		const editing = Boolean(store.editingRoutePolicyId);
		const response = await api(editing ? `/route-policies/${encodeURIComponent(store.editingRoutePolicyId)}` : "/route-policies", {
			method: editing ? "PUT" : "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify(payload),
		});
		await Promise.all([loadRoutePolicies(), loadMetrics()]);
		editRoutePolicy(response.policy.id);
		if (editing) setRouteEditorTab(editorTabBeforeSave);
		showToast(editing ? "Route policy updated." : "Route policy created.");
	} catch (error) {
		showToast(error.message, "bad");
	} finally {
		submit.disabled = false;
	}
}

export function bindRoutesActions() {
	document.querySelectorAll("[data-route-editor-tab]").forEach((tab) => tab.addEventListener("click", () => setRouteEditorTab(tab.dataset.routeEditorTab)));
	byId("newRoutePolicy").addEventListener("click", () => {
		resetRoutePolicyForm();
		byId("routePolicyName").focus();
	});
	byId("cancelRoutePolicyEdit").addEventListener("click", resetRoutePolicyForm);
	byId("resetRoutePolicyForm").addEventListener("click", () =>
		store.editingRoutePolicyId ? editRoutePolicy(store.editingRoutePolicyId) : resetRoutePolicyForm(),
	);
	byId("routePolicyForm").addEventListener("submit", saveRoutePolicy);
	byId("routePolicyForm").addEventListener(
		"invalid",
		(event) => {
			const panel = event.target.closest("[data-route-editor-panel]");
			if (panel?.dataset.routeEditorPanel) setRouteEditorTab(panel.dataset.routeEditorPanel);
		},
		true,
	);
	byId("routeRateEnabled").addEventListener("change", updateRoutePolicyControls);
	byId("routeRateAlgorithm").addEventListener("change", updateRoutePolicyControls);
	byId("routeRateKeyMode").addEventListener("change", updateRoutePolicyControls);
	byId("routePolicyAccessMode").addEventListener("change", updateRoutePolicyControls);
	byId("routeWebSocketMode").addEventListener("change", updateRoutePolicyControls);
	byId("refreshRoutePolicies").addEventListener(
		"click",
		(event) =>
			void runWithButton(event.currentTarget, async () => {
				await Promise.all([loadRoutePolicies(), loadMetrics()]);
				markUpdated("Route policies updated");
			}),
	);
	byId("addRouteIpRule").addEventListener("click", async (event) => {
		if (!store.editingRoutePolicyId) return;
		const submit = event.currentTarget;
		if (!byId("routeIpRuleNetworkCidr").value.trim()) {
			showToast("Enter an IP address or CIDR.", "bad");
			return;
		}
		submit.disabled = true;
		const expiration = byId("routeIpRuleExpiresAt").value.trim();
		const data = {
			networkCidr: byId("routeIpRuleNetworkCidr").value,
			action: byId("routeIpRuleAction").value,
			reason: byId("routeIpRuleReason").value,
			expiresAt: expiration ? new Date(expiration).getTime() : null,
		};
		try {
			await api(`/route-policies/${encodeURIComponent(store.editingRoutePolicyId)}/rules`, {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify(data),
			});
			byId("routeIpRuleNetworkCidr").value = "";
			byId("routeIpRuleReason").value = "";
			byId("routeIpRuleExpiresAt").value = "";
			showToast("Route IP rule added.");
			await loadRouteNetworkRules();
		} catch (error) {
			showToast(error.message, "bad");
		} finally {
			submit.disabled = false;
		}
	});
	byId("addRouteCountryRule").addEventListener("click", async (event) => {
		if (!store.editingRoutePolicyId) return;
		const submit = event.currentTarget;
		if (!byId("routeCountryRuleCountry").value) {
			showToast("Select a country.", "bad");
			return;
		}
		submit.disabled = true;
		const expiration = byId("routeCountryRuleExpiresAt").value.trim();
		const data = {
			countryCode: byId("routeCountryRuleCountry").value,
			action: byId("routeCountryRuleAction").value,
			reason: byId("routeCountryRuleReason").value,
			expiresAt: expiration ? new Date(expiration).getTime() : null,
		};
		try {
			await api(`/route-policies/${encodeURIComponent(store.editingRoutePolicyId)}/country-rules`, {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify(data),
			});
			byId("routeCountryRuleCountry").value = "";
			byId("routeCountryRuleReason").value = "";
			byId("routeCountryRuleExpiresAt").value = "";
			showToast("Route country rule added.");
			await loadRouteNetworkRules();
		} catch (error) {
			showToast(error.message, "bad");
		} finally {
			submit.disabled = false;
		}
	});
	byId("addRouteAsnRule").addEventListener("click", async (event) => {
		if (!store.editingRoutePolicyId) return;
		const submit = event.currentTarget;
		if (!byId("routeAsnRuleAsn").value) {
			showToast("Enter an ASN.", "bad");
			return;
		}
		submit.disabled = true;
		const expiration = byId("routeAsnRuleExpiresAt").value.trim();
		const data = {
			asn: byId("routeAsnRuleAsn").value,
			action: byId("routeAsnRuleAction").value,
			reason: byId("routeAsnRuleReason").value,
			expiresAt: expiration ? new Date(expiration).getTime() : null,
		};
		try {
			await api(`/route-policies/${encodeURIComponent(store.editingRoutePolicyId)}/asn-rules`, {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify(data),
			});
			byId("routeAsnRuleAsn").value = "";
			byId("routeAsnRuleReason").value = "";
			byId("routeAsnRuleExpiresAt").value = "";
			showToast("Route ASN rule added.");
			await loadRouteNetworkRules();
		} catch (error) {
			showToast(error.message, "bad");
		} finally {
			submit.disabled = false;
		}
	});
}

export async function handleRoutesClick(event) {
	const editRouteButton = event.target.closest("button[data-route-edit]");
	if (editRouteButton) {
		editRoutePolicy(editRouteButton.dataset.routeEdit);
		return true;
	}
	const deleteRouteButton = event.target.closest("button[data-route-delete]");
	if (deleteRouteButton) {
		if (!(await confirmAction("Delete this route policy? Requests will immediately fall back to the next matching policy or the site default."))) return true;
		deleteRouteButton.disabled = true;
		try {
			await api(`/route-policies/${encodeURIComponent(deleteRouteButton.dataset.routeDelete)}`, { method: "DELETE" });
			if (store.editingRoutePolicyId === deleteRouteButton.dataset.routeDelete) resetRoutePolicyForm();
			showToast("Route policy deleted.");
			await Promise.all([loadRoutePolicies(), loadMetrics()]);
		} catch (error) {
			deleteRouteButton.disabled = false;
			showToast(error.message, "bad");
		}
		return true;
	}
	const routeRuleButton = event.target.closest("button[data-route-rule-id]");
	if (routeRuleButton && store.editingRoutePolicyId) {
		if (!(await confirmAction("Delete this route IP rule?"))) return true;
		routeRuleButton.disabled = true;
		try {
			await api(`/route-policies/${encodeURIComponent(store.editingRoutePolicyId)}/rules/${encodeURIComponent(routeRuleButton.dataset.routeRuleId)}`, {
				method: "DELETE",
			});
			showToast("Route IP rule deleted.");
			await loadRouteNetworkRules();
		} catch (error) {
			routeRuleButton.disabled = false;
			showToast(error.message, "bad");
		}
		return true;
	}
	const routeCountryRuleButton = event.target.closest("button[data-route-country-rule-id]");
	if (routeCountryRuleButton && store.editingRoutePolicyId) {
		if (!(await confirmAction("Delete this route country rule?"))) return true;
		routeCountryRuleButton.disabled = true;
		try {
			await api(
				`/route-policies/${encodeURIComponent(store.editingRoutePolicyId)}/country-rules/${encodeURIComponent(routeCountryRuleButton.dataset.routeCountryRuleId)}`,
				{ method: "DELETE" },
			);
			showToast("Route country rule deleted.");
			await loadRouteNetworkRules();
		} catch (error) {
			routeCountryRuleButton.disabled = false;
			showToast(error.message, "bad");
		}
		return true;
	}
	const routeAsnRuleButton = event.target.closest("button[data-route-asn-rule-id]");
	if (routeAsnRuleButton && store.editingRoutePolicyId) {
		if (!(await confirmAction("Delete this route ASN rule?"))) return true;
		routeAsnRuleButton.disabled = true;
		try {
			await api(
				`/route-policies/${encodeURIComponent(store.editingRoutePolicyId)}/asn-rules/${encodeURIComponent(routeAsnRuleButton.dataset.routeAsnRuleId)}`,
				{
					method: "DELETE",
				},
			);
			showToast("Route ASN rule deleted.");
			await loadRouteNetworkRules();
		} catch (error) {
			routeAsnRuleButton.disabled = false;
			showToast(error.message, "bad");
		}
		return true;
	}
	return false;
}

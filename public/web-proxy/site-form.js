import { byId, escapeHtml, showToast } from "../admin-shared.js";
import { promptAction } from "../ui/confirm.js";
import { api } from "./api.js";
import { collectChallengeSteps, defaultChallengePolicy, renderChallengeSteps } from "./challenge-steps.js";
import {
	collectChallengeCspOverrides,
	collectChallengeHtmlTemplates,
	collectChallengeTextOverrides,
	resetChallengeTemplateEditor,
} from "./challenge-templates.js";
import { datetimeLocalToEpochMs, formatDate } from "./format.js";
import { readHttpPolicy, writeHttpPolicy } from "./http-policy.js";
import { setActiveTab } from "./main.js";
import {
	applySiteHealthStatus,
	applySiteTunnel,
	loadOrigins,
	loadSiteHealth,
	resetOriginForm,
	siteTunnelPayload,
	updateHealthControls,
	updateSiteOriginTypeControls,
} from "./origins.js";
import {
	readCrowdSecPolicy,
	readNetworkPrivacyPolicy,
	selectedBlockedBots,
	setBlockedBots,
	writeCrowdSecPolicy,
	writeNetworkPrivacyPolicy,
} from "./policy-controls.js";
import { loadSites, reloadSelectedSite, renderSitePendingChangeBanner } from "./sites.js";
import { loadSiteTls } from "./tls.js";
import { store } from "./store.js";

export function renderErrorResponseOptions() {
	byId("errorPlaceholderList").innerHTML = (store.errorResponseDefaults.placeholders ?? [])
		.map(
			(placeholder) =>
				`<div class="placeholder-item"><code>&#123;&#123;${escapeHtml(placeholder.name)}&#125;&#125;</code><small>${escapeHtml(placeholder.description)}</small></div>`,
		)
		.join("");
	byId("errorJsonFieldList").innerHTML = (store.errorResponseDefaults.jsonFieldOptions ?? [])
		.map(
			(field) =>
				`<label class="json-field-option"><input type="checkbox" name="errorJsonField" value="${escapeHtml(field.name)}"><span><strong>${escapeHtml(field.label)}</strong><small>${escapeHtml(field.description)}</small></span></label>`,
		)
		.join("");
}

export function selectedErrorJsonFields() {
	return [...document.querySelectorAll('input[name="errorJsonField"]:checked')].map((input) => input.value);
}

export function setErrorJsonFields(fields) {
	const selected = new Set(fields ?? []);
	document.querySelectorAll('input[name="errorJsonField"]').forEach((input) => {
		input.checked = selected.has(input.value);
	});
}

function updateErrorResponseControls() {
	const htmlMode = byId("siteErrorResponseMode").value === "html";
	byId("siteErrorHtmlSettings").classList.toggle("hidden", !htmlMode);
	byId("siteErrorJsonSettings").classList.toggle("hidden", htmlMode);
}

function setSiteEditorTab(name) {
	if (name === "tls" && !store.editingSiteId) return;
	store.activeSiteEditorTab = name;
	document.querySelectorAll("[data-site-editor-panel]").forEach((panel) => {
		panel.classList.toggle("hidden", panel.dataset.siteEditorPanel !== name);
	});
	document.querySelectorAll("[data-site-editor-tab]").forEach((tab) => {
		const selected = tab.dataset.siteEditorTab === name;
		tab.classList.toggle("active", selected);
		tab.setAttribute("aria-selected", String(selected));
		if (tab.dataset.siteEditorTab === "tls") {
			tab.disabled = !store.editingSiteId;
			tab.title = store.editingSiteId ? "Manage HTTPS for this site" : "Save the site before configuring HTTPS";
		}
	});
	byId("siteFormActions").classList.toggle("hidden", name === "tls");
	byId("generatedSecretPanel").classList.toggle("hidden", name !== "general" || byId("generatedSecretPanel").dataset.available !== "true");
}

export function applyWebSocketInputLimits() {
	const limits = [
		["ConnectTimeout", store.websocketDefaults.connectTimeoutMs],
		["IdleTimeout", store.websocketDefaults.idleTimeoutSeconds],
		["MaxPayload", store.websocketDefaults.maxPayloadBytes],
		["PreOpenQueue", store.websocketDefaults.preOpenQueueBytes],
		["UpstreamBuffer", store.websocketDefaults.upstreamBufferBytes],
	];
	for (const [suffix, maximum] of limits) {
		byId(`siteWebSocket${suffix}`).max = String(maximum);
		byId(`routeWebSocket${suffix}`).max = String(maximum);
	}
}

function updateSiteWebSocketControls() {
	byId("siteWebSocketSettings").classList.toggle("hidden", byId("siteWebSocketMode").value === "deny");
	byId("siteWebSocketAvailability").textContent = store.websocketDefaults.available ? "Available" : "Instance disabled";
	byId("siteWebSocketAvailability").className = `badge ${store.websocketDefaults.available ? "ok" : "warn"}`;
	byId("siteWebSocketDisabledNotice").classList.toggle("hidden", store.websocketDefaults.available);
}

function openSelectedSiteCacheSettings() {
	setActiveTab("sites");
	if (store.selectedSiteId) editSite(store.selectedSiteId);
	setSiteEditorTab("http");
}

function openSelectedSiteProtectionSettings() {
	setActiveTab("sites");
	if (store.selectedSiteId) editSite(store.selectedSiteId);
	setSiteEditorTab("protection");
}

export function resetSiteForm() {
	store.editingSiteId = null;
	byId("siteForm").reset();
	byId("siteId").value = "";
	byId("siteSessionTtl").value = "43200";
	byId("siteEventRetentionDays").value = String(store.defaultEventRetentionDays);
	byId("siteEnabled").checked = true;
	byId("siteOriginType").value = "proxy";
	byId("siteStaticIndexFile").value = "";
	applySiteTunnel(null);
	updateSiteOriginTypeControls();
	byId("siteDefaultAccessMode").value = "challenge";
	byId("siteIpExtractionPreset").value = "direct";
	setBlockedBots("site", []);
	writeNetworkPrivacyPolicy("siteNetworkPrivacy", null);
	byId("siteLoadBalancingAlgorithm").value = "failover";
	byId("siteLoadBalancingAffinity").checked = true;
	byId("siteOutboundFetchProtocol").value = "http1";
	byId("siteWebSocketMode").value = store.websocketDefaults.mode ?? "allow";
	byId("siteWebSocketConnectTimeout").value = String(store.websocketDefaults.connectTimeoutMs);
	byId("siteWebSocketIdleTimeout").value = String(store.websocketDefaults.idleTimeoutSeconds);
	byId("siteWebSocketMaxPayload").value = String(store.websocketDefaults.maxPayloadBytes);
	byId("siteWebSocketPreOpenQueue").value = String(store.websocketDefaults.preOpenQueueBytes);
	byId("siteWebSocketUpstreamBuffer").value = String(store.websocketDefaults.upstreamBufferBytes);
	updateSiteWebSocketControls();
	writeHttpPolicy("siteHttp", null, false);
	byId("siteHttpCacheMaxObject").max = String(store.httpCacheDefaults.instanceMaxObjectBytes);
	byId("siteHttpBodyCaptureMaxRequest").max = String(store.bodyCaptureDefaults.instanceMaxBytesCeiling);
	byId("siteHttpBodyCaptureMaxResponse").max = String(store.bodyCaptureDefaults.instanceMaxBytesCeiling);
	byId("originPoolRuntime").classList.add("hidden");
	store.siteOrigins = [];
	resetOriginForm();
	byId("siteHealthEnabled").checked = false;
	byId("siteHealthPath").value = "/health";
	byId("siteHealthInterval").value = "30";
	byId("siteHealthTimeout").value = "3000";
	byId("siteHealthFailureThreshold").value = "3";
	byId("siteHealthRecoveryThreshold").value = "2";
	byId("siteHealthFailureMode").value = "monitor";
	byId("siteHealthRuntime").classList.add("hidden");
	applySiteHealthStatus({ state: "disabled" }, []);
	updateHealthControls();
	renderChallengeSteps("site", defaultChallengePolicy());
	byId("siteChallengeAutoBanEnabled").checked = false;
	byId("siteChallengeAutoBanMaxFailures").value = "5";
	byId("siteChallengeAutoBanSeconds").value = "3600";
	byId("siteErrorResponseMode").value = store.errorResponseDefaults.mode ?? "json";
	byId("siteErrorHtmlTemplate").value = store.errorResponseDefaults.htmlTemplate ?? "";
	setErrorJsonFields(store.errorResponseDefaults.jsonFields ?? []);
	updateErrorResponseControls();
	resetChallengeTemplateEditor(null);
	byId("siteSigningSecret").value = "";
	byId("siteSigningSecret").type = "password";
	byId("siteFormTitle").textContent = "Create site";
	byId("siteFormSubtitle").textContent = "Add another hostname and origin to BurrowGate.";
	byId("siteSecretHelp").textContent = "Leave blank to generate a secure secret. The generated value is shown once after creation.";
	byId("saveSite").textContent = "Create";
	byId("deleteSite").classList.add("hidden");
	byId("cancelSiteEdit").classList.add("hidden");
	byId("openSiteTemplate").classList.add("hidden");
	byId("generatedSecretPanel").classList.add("hidden");
	byId("generatedSecretPanel").dataset.available = "false";
	byId("siteTlsPanel").classList.add("hidden");
	store.currentTls = null;
	renderSitePendingChangeBanner(null);
	setSiteEditorTab("general");
}

export function editSite(id) {
	const site = store.sites.find((item) => item.id === id);
	if (!site) return;
	store.editingSiteId = site.id;
	byId("siteId").value = site.id;
	byId("siteName").value = site.name;
	byId("sitePublicHost").value = site.publicHost;
	byId("siteOriginType").value = site.originType ?? "proxy";
	byId("siteOriginUrl").value = site.originUrl ?? "";
	byId("siteStaticRoot").value = site.staticRoot ?? "";
	byId("siteStaticIndexFile").value = site.staticIndexFile ?? "";
	byId("siteStaticSpaFallback").checked = Boolean(site.staticSpaFallback);
	applySiteTunnel(site);
	updateSiteOriginTypeControls();
	byId("siteSessionTtl").value = String(site.sessionTtlSeconds);
	byId("siteEventRetentionDays").value = String(site.eventRetentionDays ?? store.defaultEventRetentionDays);
	byId("siteEnabled").checked = Boolean(site.enabled);
	byId("siteDefaultAccessMode").value = site.defaultAccessMode ?? "challenge";
	byId("siteIpExtractionPreset").value = site.ipExtractionPreset ?? "direct";
	setBlockedBots("site", site.botPolicy?.blockedBots ?? []);
	writeNetworkPrivacyPolicy("siteNetworkPrivacy", site.networkPrivacyPolicy);
	writeCrowdSecPolicy("site", site.crowdSecPolicy);
	byId("siteLoadBalancingAlgorithm").value = site.loadBalancer?.algorithm ?? "failover";
	byId("siteLoadBalancingAffinity").checked = site.loadBalancer?.affinity !== false;
	byId("siteOutboundFetchProtocol").value = site.outboundFetchProtocol ?? "http1";
	const websocket = site.websocket ?? store.websocketDefaults;
	byId("siteWebSocketMode").value = websocket.mode ?? "allow";
	byId("siteWebSocketConnectTimeout").value = String(websocket.connectTimeoutMs ?? store.websocketDefaults.connectTimeoutMs);
	byId("siteWebSocketIdleTimeout").value = String(websocket.idleTimeoutSeconds ?? store.websocketDefaults.idleTimeoutSeconds);
	byId("siteWebSocketMaxPayload").value = String(websocket.maxPayloadBytes ?? store.websocketDefaults.maxPayloadBytes);
	byId("siteWebSocketPreOpenQueue").value = String(websocket.preOpenQueueBytes ?? store.websocketDefaults.preOpenQueueBytes);
	byId("siteWebSocketUpstreamBuffer").value = String(websocket.upstreamBufferBytes ?? store.websocketDefaults.upstreamBufferBytes);
	updateSiteWebSocketControls();
	writeHttpPolicy("siteHttp", site.http, false);
	byId("siteHttpCacheMaxObject").max = String(store.httpCacheDefaults.instanceMaxObjectBytes);
	byId("siteHttpBodyCaptureMaxRequest").max = String(store.bodyCaptureDefaults.instanceMaxBytesCeiling);
	byId("siteHttpBodyCaptureMaxResponse").max = String(store.bodyCaptureDefaults.instanceMaxBytesCeiling);
	byId("originPoolRuntime").classList.remove("hidden");
	resetOriginForm();
	const health = site.healthCheck ?? {};
	byId("siteHealthEnabled").checked = Boolean(health.enabled);
	byId("siteHealthPath").value = health.path ?? "/health";
	byId("siteHealthInterval").value = String(health.intervalSeconds ?? 30);
	byId("siteHealthTimeout").value = String(health.timeoutMs ?? 3000);
	byId("siteHealthFailureThreshold").value = String(health.failureThreshold ?? 3);
	byId("siteHealthRecoveryThreshold").value = String(health.recoveryThreshold ?? 2);
	byId("siteHealthFailureMode").value = health.failureMode ?? "monitor";
	byId("siteHealthRuntime").classList.remove("hidden");
	updateHealthControls();
	applySiteHealthStatus(site.originHealth ?? { state: health.enabled ? "unknown" : "disabled" }, []);
	byId("siteSigningSecret").value = "";
	renderChallengeSteps("site", site.challengePolicy?.length ? site.challengePolicy : defaultChallengePolicy());
	const challengeAutoBan = site.challengeAutoBan ?? {};
	byId("siteChallengeAutoBanEnabled").checked = Boolean(challengeAutoBan.enabled);
	byId("siteChallengeAutoBanMaxFailures").value = String(challengeAutoBan.maxFailures ?? 5);
	byId("siteChallengeAutoBanSeconds").value = String(challengeAutoBan.banSeconds ?? 3600);
	byId("siteErrorResponseMode").value = site.errorResponse?.mode ?? "json";
	byId("siteErrorHtmlTemplate").value = site.errorResponse?.htmlTemplate ?? store.errorResponseDefaults.htmlTemplate ?? "";
	setErrorJsonFields(site.errorResponse?.jsonFields ?? store.errorResponseDefaults.jsonFields ?? []);
	updateErrorResponseControls();
	resetChallengeTemplateEditor(site);
	byId("siteFormTitle").textContent = `Edit ${site.name}`;
	byId("siteFormSubtitle").textContent = "Changes apply to new requests immediately. Existing session expiration timestamps are unchanged.";
	byId("siteSecretHelp").textContent = "Leave blank to keep the current secret, or enter a new value to rotate it.";
	byId("saveSite").textContent = "Save changes";
	byId("deleteSite").classList.remove("hidden");
	byId("cancelSiteEdit").classList.remove("hidden");
	byId("openSiteTemplate").classList.remove("hidden");
	byId("generatedSecretPanel").classList.add("hidden");
	byId("generatedSecretPanel").dataset.available = "false";
	renderSitePendingChangeBanner(site.id);
	setSiteEditorTab("general");
	byId("siteName").focus();
	void loadSiteTls(site.id);
	void loadSiteHealth(site.id);
	void loadOrigins(site.id);
}

function randomSecret(bytes = 48) {
	const data = new Uint8Array(bytes);
	crypto.getRandomValues(data);
	let binary = "";
	for (const value of data) binary += String.fromCharCode(value);
	return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/u, "");
}

async function saveSite(event) {
	event.preventDefault();
	const submit = byId("saveSite");
	const editorTabBeforeSave = store.activeSiteEditorTab;
	submit.disabled = true;
	byId("generatedSecretPanel").classList.add("hidden");
	byId("generatedSecretPanel").dataset.available = "false";
	let challengePolicy;
	try {
		challengePolicy = collectChallengeSteps("site");
	} catch (error) {
		setSiteEditorTab("access");
		showToast(error.message, "bad");
		submit.disabled = false;
		return;
	}
	let httpPolicy;
	try {
		httpPolicy = readHttpPolicy("siteHttp", false);
	} catch (error) {
		setSiteEditorTab("http");
		showToast(error.message, "bad");
		submit.disabled = false;
		return;
	}
	const errorResponseMode = byId("siteErrorResponseMode").value;
	const errorJsonFields = selectedErrorJsonFields();
	if (errorResponseMode === "json" && errorJsonFields.length === 0) {
		setSiteEditorTab("responses");
		showToast("Select at least one JSON error field.", "bad");
		submit.disabled = false;
		return;
	}
	if (errorResponseMode === "html" && !byId("siteErrorHtmlTemplate").value.trim()) {
		setSiteEditorTab("responses");
		showToast("HTML error template cannot be empty.", "bad");
		submit.disabled = false;
		return;
	}
	const payload = {
		name: byId("siteName").value.trim(),
		publicHost: byId("sitePublicHost").value.trim(),
		originType: byId("siteOriginType").value,
		originUrl: byId("siteOriginUrl").value.trim(),
		...siteTunnelPayload(),
		staticRoot: byId("siteStaticRoot").value.trim(),
		enabled: byId("siteEnabled").checked,
		defaultAccessMode: byId("siteDefaultAccessMode").value,
		ipExtractionPreset: byId("siteIpExtractionPreset").value,
		sessionTtlSeconds: Number(byId("siteSessionTtl").value),
		eventRetentionDays: Number(byId("siteEventRetentionDays").value),
		challengePolicy,
		challengeAutoBan: {
			enabled: byId("siteChallengeAutoBanEnabled").checked,
			maxFailures: Number(byId("siteChallengeAutoBanMaxFailures").value),
			banSeconds: Number(byId("siteChallengeAutoBanSeconds").value),
		},
		botPolicy: { blockedBots: selectedBlockedBots("site") },
		networkPrivacyPolicy: readNetworkPrivacyPolicy("siteNetworkPrivacy"),
		crowdSecPolicy: readCrowdSecPolicy("site"),
		originSigningSecret: byId("siteSigningSecret").value.trim(),
		errorResponseMode,
		errorHtmlTemplate: byId("siteErrorHtmlTemplate").value,
		errorJsonFields,
		challengeHtmlTemplates: collectChallengeHtmlTemplates(),
		challengeTextOverrides: collectChallengeTextOverrides(),
		challengeCspOverrides: collectChallengeCspOverrides(),
		healthCheck: {
			enabled: byId("siteHealthEnabled").checked,
			path: byId("siteHealthPath").value.trim(),
			intervalSeconds: Number(byId("siteHealthInterval").value),
			timeoutMs: Number(byId("siteHealthTimeout").value),
			failureThreshold: Number(byId("siteHealthFailureThreshold").value),
			recoveryThreshold: Number(byId("siteHealthRecoveryThreshold").value),
			failureMode: byId("siteHealthFailureMode").value,
		},
		loadBalancer: {
			algorithm: byId("siteLoadBalancingAlgorithm").value,
			affinity: byId("siteLoadBalancingAffinity").checked,
		},
		outboundFetchProtocol: byId("siteOutboundFetchProtocol").value,
		websocket: {
			mode: byId("siteWebSocketMode").value,
			connectTimeoutMs: Number(byId("siteWebSocketConnectTimeout").value),
			idleTimeoutSeconds: Number(byId("siteWebSocketIdleTimeout").value),
			maxPayloadBytes: Number(byId("siteWebSocketMaxPayload").value),
			preOpenQueueBytes: Number(byId("siteWebSocketPreOpenQueue").value),
			upstreamBufferBytes: Number(byId("siteWebSocketUpstreamBuffer").value),
		},
		http: httpPolicy,
		effectiveAt: datetimeLocalToEpochMs(byId("sitePendingChangeEffectiveAt").value),
	};
	const editing = Boolean(store.editingSiteId);
	payload.staticIndexFile = byId("siteStaticIndexFile").value.trim();
	payload.staticSpaFallback = byId("siteStaticSpaFallback").checked;
	try {
		const result = await api(
			editing ? `/sites/${encodeURIComponent(store.editingSiteId)}` : "/sites",
			{
				method: editing ? "PUT" : "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify(payload),
			},
			false,
		);
		const savedId = result.site.id;
		store.selectedSiteId = savedId;
		await loadSites();
		editSite(savedId);
		if (editing) setSiteEditorTab(editorTabBeforeSave);
		if (result.generatedSigningSecret) {
			byId("generatedSecretValue").textContent = result.generatedSigningSecret;
			byId("generatedSecretPanel").dataset.available = "true";
			byId("generatedSecretPanel").classList.remove("hidden");
		}
		await reloadSelectedSite();
		if (result.pendingChange) showToast(`Site updated. ${result.pendingChange.summary}, scheduled for ${formatDate(result.pendingChange.applyAt)}.`);
		else showToast(editing ? "Site updated." : "Site created.");
	} catch (error) {
		showToast(error.message, "bad");
	} finally {
		submit.disabled = false;
	}
}

async function deleteEditingSite() {
	const site = store.sites.find((item) => item.id === store.editingSiteId);
	if (!site) return;
	const confirmation = await promptAction(
		`Permanently delete ${site.name}? Its traffic, bandwidth, sessions, policies, rules, origins, health history, alerts, challenges, and TLS data are deleted with it.`,
		{ label: `Type ${site.name} to confirm`, expect: site.name, confirmLabel: "Delete site" },
	);
	if (confirmation === null) return;
	if (confirmation !== site.name) {
		showToast("The site name did not match. Nothing was deleted.", "bad");
		return;
	}
	const button = byId("deleteSite");
	button.disabled = true;
	try {
		const result = await api(`/sites/${encodeURIComponent(site.id)}`, { method: "DELETE" }, false);
		if (store.selectedSiteId === site.id) store.selectedSiteId = "";
		resetSiteForm();
		await loadSites();
		await reloadSelectedSite();
		showToast(result.warning || `${site.name} and its associated data were deleted.`, result.warning ? "bad" : "ok");
	} catch (error) {
		showToast(error.message, "bad");
	} finally {
		button.disabled = false;
	}
}

export function bindSiteFormActions() {
	document.querySelectorAll("[data-site-editor-tab]").forEach((tab) => tab.addEventListener("click", () => setSiteEditorTab(tab.dataset.siteEditorTab)));
	byId("newSite").addEventListener("click", () => {
		resetSiteForm();
		byId("siteName").focus();
	});
	byId("configureCache").addEventListener("click", openSelectedSiteCacheSettings);
	byId("configureProtection").addEventListener("click", openSelectedSiteProtectionSettings);
	byId("cancelSiteEdit").addEventListener("click", resetSiteForm);
	byId("resetSiteForm").addEventListener("click", () => (store.editingSiteId ? editSite(store.editingSiteId) : resetSiteForm()));
	byId("generateSiteSecret").addEventListener("click", () => {
		byId("siteSigningSecret").value = randomSecret();
		byId("siteSigningSecret").type = "text";
	});
	byId("copyGeneratedSecret").addEventListener("click", async () => {
		try {
			await navigator.clipboard.writeText(byId("generatedSecretValue").textContent);
			showToast("Signing secret copied.");
		} catch {
			showToast("Could not copy automatically. Select the secret and copy it manually.", "bad");
		}
	});
	byId("siteForm").addEventListener("submit", saveSite);
	byId("siteForm").addEventListener(
		"invalid",
		(event) => {
			const panel = event.target.closest("[data-site-editor-panel]");
			if (panel?.dataset.siteEditorPanel) setSiteEditorTab(panel.dataset.siteEditorPanel);
		},
		true,
	);
	byId("siteWebSocketMode").addEventListener("change", updateSiteWebSocketControls);
	byId("deleteSite").addEventListener("click", deleteEditingSite);
	byId("siteErrorResponseMode").addEventListener("change", updateErrorResponseControls);
	byId("resetErrorHtmlTemplate").addEventListener("click", () => {
		byId("siteErrorHtmlTemplate").value = store.errorResponseDefaults.htmlTemplate ?? "";
		showToast("Default HTML error template restored. Save the site to apply it.");
	});
}

export async function handleSiteFormClick(event) {
	const editSiteButton = event.target.closest("button[data-site-edit]");
	if (editSiteButton) {
		editSite(editSiteButton.dataset.siteEdit);
		return true;
	}
	return false;
}

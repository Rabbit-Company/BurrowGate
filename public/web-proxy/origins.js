import { byId, escapeHtml, runWithButton, showToast } from "../admin-shared.js";
import { confirmAction } from "../ui/confirm.js";
import { api } from "./api.js";
import { ADMIN_API } from "./config.js";
import { formatDate, formatDuration, formatNumber } from "./format.js";
import { closeModal, openModal } from "./modals.js";
import { loadOverview } from "./overview.js";
import { loadSites, renderSites } from "./sites.js";
import { store } from "./store.js";
import {
	fillTunnelSelect,
	knownTunnels,
	loadTunnelOptions,
	tunnelLabel,
	tunnelRateFromInput,
	tunnelRateSummary,
	tunnelRateValue,
} from "../ui/tunnel-options.js";

let editingOriginId = null;

let staticBrowserTarget = null;

let staticBrowserPath = "";

let staticBrowserParentPath = null;

export function healthBadgeClass(state) {
	return state === "healthy" ? "ok" : state === "unhealthy" ? "bad" : state === "degraded" ? "warn" : "info";
}

export function updateHealthControls() {
	byId("siteHealthSettings").classList.toggle("hidden", !byId("siteHealthEnabled").checked);
	updateHealthDetectionNotice();
}

const HEALTH_DETECTION_WARNING_SECONDS = 15;

function updateHealthDetectionNotice() {
	const interval = Number(byId("siteHealthInterval").value);
	const threshold = Number(byId("siteHealthFailureThreshold").value);
	const notice = byId("siteHealthDetectionNotice");
	const detectionSeconds = interval * threshold;
	if (interval > 0 && threshold > 0 && detectionSeconds < HEALTH_DETECTION_WARNING_SECONDS) {
		notice.textContent = `With this interval and failure threshold, an incident opens after only ${detectionSeconds}s of continuous failures, so a brief network blip could trigger a false alert. Consider a higher failure threshold.`;
		notice.classList.remove("hidden");
	} else {
		notice.classList.add("hidden");
	}
}

export function renderOriginHealthBanner(status) {
	const banner = byId("originHealthBanner");
	if (!status || status.state === "disabled") {
		banner.classList.add("hidden");
		return;
	}
	const badge = byId("originHealthBannerBadge");
	badge.className = `badge ${healthBadgeClass(status.state)}`;
	badge.textContent = status.state;
	byId("originHealthBannerTitle").textContent =
		status.state === "unhealthy" ? "Origin unavailable" : status.state === "degraded" ? "Origin health degraded" : "Origin health";
	byId("originHealthBannerMessage").textContent = status.lastCheckedAt
		? `Last checked ${formatDate(status.lastCheckedAt)}${status.lastStatus ? `, HTTP ${status.lastStatus}` : ""}${status.lastError ? `: ${status.lastError}` : ""}`
		: "Waiting for the first health check.";
	banner.classList.toggle("hidden", status.state === "healthy");
}

export function applySiteHealthStatus(status, events = [], backendEvents = []) {
	const state = status?.state ?? "disabled";
	const badge = byId("siteHealthStatusBadge");
	badge.className = `badge ${healthBadgeClass(state)}`;
	badge.textContent = state;
	byId("siteHealthLastChecked").textContent = formatDate(status?.lastCheckedAt);
	byId("siteHealthLastHealthy").textContent = formatDate(status?.lastHealthyAt);
	byId("siteHealthLastResponse").textContent = status?.lastStatus
		? `HTTP ${status.lastStatus}${status.lastLatencyMs !== null ? ` in ${formatDuration(status.lastLatencyMs)}` : ""}`
		: status?.lastLatencyMs !== null && status?.lastLatencyMs !== undefined
			? formatDuration(status.lastLatencyMs)
			: "-";
	byId("siteHealthFailures").textContent = formatNumber(status?.consecutiveFailures ?? 0);
	byId("siteHealthError").textContent = status?.lastError ?? (status?.lastCheckedAt ? "Latest health check passed." : "No health check has run yet.");
	const timeline = [
		...events.map((event) => ({ ...event, target: "Origin pool" })),
		...backendEvents.map((event) => ({ ...event, target: event.originName ?? event.origin_id ?? "Origin" })),
	].sort((left, right) => Number(right.created_at) - Number(left.created_at));
	byId("siteHealthEvents").innerHTML = timeline.length
		? timeline
				.map(
					(event) =>
						`<div class="health-event-item"><span>${formatDate(event.created_at)}</span><span class="badge ${healthBadgeClass(event.to_state)}">${escapeHtml(event.to_state)}</span><span><strong>${escapeHtml(event.target)}</strong>: ${escapeHtml(event.error ?? (event.status ? `HTTP ${event.status}` : `${event.from_state} to ${event.to_state}`))}</span></div>`,
				)
				.join("")
		: '<p class="muted">No health state changes yet.</p>';
}

export async function loadSiteHealth(siteId) {
	if (!siteId) return;
	try {
		const result = await api(`/sites/${encodeURIComponent(siteId)}/health`, {}, false);
		applySiteHealthStatus(result.status, result.events ?? [], result.backendEvents ?? []);
		const site = store.sites.find((item) => item.id === siteId);
		if (site) site.originHealth = result.status;
		renderSites();
		if (siteId === store.selectedSiteId) renderOriginHealthBanner(result.status);
	} catch (error) {
		byId("siteHealthError").textContent = error.message;
	}
}

async function checkOriginNow(siteId = store.selectedSiteId) {
	if (!siteId) throw new Error("Select a site first");
	await api(`/sites/${encodeURIComponent(siteId)}/health/check`, { method: "POST" }, false);
	await Promise.all([loadSiteHealth(siteId), loadOverview()]);
	showToast("Origin health check completed.");
}

function renderOriginPool() {
	const container = byId("originPoolList");
	container.innerHTML = store.siteOrigins.length
		? store.siteOrigins
				.map((origin) => {
					const isStatic = origin.originType === "static";
					const state = isStatic ? "disabled" : (origin.health?.state ?? (origin.enabled ? "unknown" : "disabled"));
					const address = isStatic ? `${escapeHtml(origin.staticRoot ?? "")} (static)` : escapeHtml(origin.originUrl ?? "");
					return `<div class="origin-pool-item"><div class="origin-pool-copy"><div class="origin-pool-title"><strong>${escapeHtml(origin.name)}</strong>${origin.isPrimary ? '<span class="badge info">primary</span>' : ""}${isStatic ? "" : `<span class="badge ${healthBadgeClass(state)}">${escapeHtml(state)}</span>`}${origin.draining ? '<span class="badge warn">draining</span>' : ""}${origin.enabled ? "" : '<span class="badge warn">disabled</span>'}${origin.mtls?.enabled ? '<span class="badge info">mtls</span>' : ""}${origin.tunnelId ? '<span class="badge info">tunnel</span>' : ""}</div><div class="origin-pool-meta"><code>${address}</code><span>Priority ${formatNumber(origin.priority)} | Weight ${formatNumber(origin.weight)}${isStatic ? "" : ` | Health path: ${escapeHtml(origin.healthCheckPath || "site default")}${origin.health?.lastLatencyMs !== null && origin.health?.lastLatencyMs !== undefined ? ` | ${formatDuration(origin.health.lastLatencyMs)}` : ""}`}${origin.tunnelId ? ` | Through ${escapeHtml(tunnelLabel(origin.tunnelId))}, ${escapeHtml(tunnelRateSummary(origin.tunnelFromHomeMbps, origin.tunnelToHomeMbps))}` : ""}</span></div></div><div class="origin-pool-actions">${isStatic ? "" : `<button class="button secondary compact" type="button" data-origin-check="${escapeHtml(origin.id)}">Check</button>`}<button class="button secondary compact" type="button" data-origin-edit="${escapeHtml(origin.id)}">Edit</button>${origin.isPrimary ? "" : `<button class="button danger compact" type="button" data-origin-delete="${escapeHtml(origin.id)}">Delete</button>`}</div></div>`;
				})
				.join("")
		: '<p class="muted">No origins are configured.</p>';
}

export function resetOriginForm() {
	editingOriginId = null;
	byId("originId").value = "";
	byId("originName").value = "";
	byId("originType").value = "proxy";
	byId("originUrl").value = "";
	byId("originStaticRoot").value = "";
	byId("originStaticIndexFile").value = "";
	byId("originStaticSpaFallback").checked = false;
	byId("originTunnelFromHome").value = "";
	byId("originTunnelToHome").value = "";
	void fillTunnelSelect(byId("originTunnel"), "").then(updateOriginTunnelControls);
	updateOriginTypeControls();
	byId("originPriority").value = "10";
	byId("originWeight").value = "1";
	byId("originHealthPath").value = "";
	byId("originEnabled").checked = true;
	byId("originDraining").checked = false;
	byId("originMtlsEnabled").checked = false;
	byId("originMtlsStatus").textContent = "";
	byId("originMtlsCertificatePem").value = "";
	byId("originMtlsPrivateKeyPem").value = "";
	byId("originMtlsCaPem").value = "";
	byId("originTrustedCaStatus").textContent = "";
	byId("originMtlsActions").classList.add("hidden");
	byId("downloadOriginMtlsCertificate").classList.add("hidden");
	byId("originTrustedCaActions").classList.add("hidden");
	byId("downloadOriginTrustedCa").classList.add("hidden");
	byId("generatedOriginKeyPanel").classList.add("hidden");
	byId("generatedOriginKeyValue").textContent = "";
	for (const input of byId("originForm").querySelectorAll("input")) input.disabled = true;
	byId("saveOrigin").textContent = "Add origin";
	byId("originForm").classList.add("hidden");
	updateOriginMtlsControls();
}

function updateOriginTunnelControls() {
	const isStatic = byId("originType").value === "static";
	const tunnelled = !isStatic && Boolean(byId("originTunnel").value);
	byId("originTunnelGroup").classList.toggle("hidden", isStatic || (knownTunnels().length === 0 && !byId("originTunnel").value));
	byId("originTunnelFromHomeGroup").classList.toggle("hidden", !tunnelled);
	byId("originTunnelToHomeGroup").classList.toggle("hidden", !tunnelled);
}

function updateOriginMtlsControls() {
	byId("originMtlsSettings").classList.toggle("hidden", !byId("originMtlsEnabled").checked);
}

function editOrigin(id) {
	const origin = store.siteOrigins.find((item) => item.id === id);
	if (!origin) return;
	editingOriginId = origin.id;
	byId("originId").value = origin.id;
	byId("originName").value = origin.name;
	byId("originType").value = origin.originType ?? "proxy";
	byId("originUrl").value = origin.originUrl ?? "";
	byId("originStaticRoot").value = origin.staticRoot ?? "";
	byId("originStaticIndexFile").value = origin.staticIndexFile ?? "";
	byId("originStaticSpaFallback").checked = Boolean(origin.staticSpaFallback);
	byId("originTunnelFromHome").value = tunnelRateValue(origin.tunnelFromHomeMbps);
	byId("originTunnelToHome").value = tunnelRateValue(origin.tunnelToHomeMbps);
	void fillTunnelSelect(byId("originTunnel"), origin.tunnelId ?? "").then(updateOriginTunnelControls);
	updateOriginTypeControls();
	byId("originPriority").value = String(origin.priority);
	byId("originWeight").value = String(origin.weight);
	byId("originHealthPath").value = origin.healthCheckPath ?? "";
	byId("originEnabled").checked = Boolean(origin.enabled);
	byId("originDraining").checked = Boolean(origin.draining);
	byId("originMtlsEnabled").checked = Boolean(origin.mtls?.enabled);
	byId("originMtlsCertificatePem").value = "";
	byId("originMtlsPrivateKeyPem").value = "";
	byId("originMtlsCaPem").value = "";
	byId("originMtlsStatus").textContent = origin.mtls?.configured ? "Client certificate configured." : "No client certificate configured yet.";
	byId("originTrustedCaStatus").textContent = origin.mtls?.caConfigured ? "Trusted CA / origin certificate configured." : "No trusted CA configured yet.";
	byId("originMtlsActions").classList.remove("hidden");
	byId("downloadOriginMtlsCertificate").classList.toggle("hidden", !origin.mtls?.configured);
	byId("originTrustedCaActions").classList.remove("hidden");
	byId("downloadOriginTrustedCa").classList.toggle("hidden", !origin.mtls?.caConfigured);
	byId("generatedOriginKeyPanel").classList.add("hidden");
	byId("generatedOriginKeyValue").textContent = "";
	for (const input of byId("originForm").querySelectorAll("input")) input.disabled = false;
	byId("saveOrigin").textContent = "Save origin";
	byId("originForm").classList.remove("hidden");
	updateOriginMtlsControls();
	byId("originName").focus();
}

async function generateOriginMtlsCertificate() {
	if (!editingOriginId) return;
	const origin = store.siteOrigins.find((item) => item.id === editingOriginId);
	if (
		origin?.mtls?.configured &&
		!(await confirmAction(
			"Regenerate the mTLS client certificate for this origin? The previous certificate will stop working immediately, so update the origin's trust store afterward.",
		))
	) {
		return;
	}
	const button = byId("generateOriginMtlsCertificate");
	button.disabled = true;
	try {
		await api(`/origins/${encodeURIComponent(editingOriginId)}/mtls/generate`, { method: "POST" }, false);
		await loadOrigins(store.editingSiteId);
		const refreshed = store.siteOrigins.find((item) => item.id === editingOriginId);
		if (refreshed) {
			byId("originMtlsEnabled").checked = Boolean(refreshed.mtls?.enabled);
			byId("originMtlsStatus").textContent = "Client certificate configured.";
			byId("downloadOriginMtlsCertificate").classList.remove("hidden");
			updateOriginMtlsControls();
		}
		showToast("Client certificate generated. Download it and install it on your origin server.");
		downloadOriginMtlsCertificate();
	} catch (error) {
		showToast(error.message, "bad");
	} finally {
		button.disabled = false;
	}
}

function downloadOriginMtlsCertificate() {
	if (!editingOriginId) return;
	window.location.href = `${ADMIN_API}/origins/${encodeURIComponent(editingOriginId)}/mtls/certificate`;
}

function downloadTextFile(filename, content) {
	const blob = new Blob([content], { type: "application/x-pem-file" });
	const url = URL.createObjectURL(blob);
	const link = document.createElement("a");
	link.href = url;
	link.download = filename;
	document.body.appendChild(link);
	link.click();
	link.remove();
	URL.revokeObjectURL(url);
}

async function generateOriginCertificate() {
	if (!editingOriginId) return;
	const origin = store.siteOrigins.find((item) => item.id === editingOriginId);
	if (
		origin?.mtls?.caConfigured &&
		!(await confirmAction(
			"Regenerate the origin server certificate for this origin? The previous certificate will stop being trusted immediately, so install the new certificate and key on the origin right after this.",
		))
	) {
		return;
	}
	const button = byId("generateOriginCertificate");
	button.disabled = true;
	try {
		const result = await api(`/origins/${encodeURIComponent(editingOriginId)}/mtls/generate-origin-certificate`, { method: "POST" }, false);
		await loadOrigins(store.editingSiteId);
		byId("originTrustedCaStatus").textContent = "Trusted CA / origin certificate configured.";
		byId("downloadOriginTrustedCa").classList.remove("hidden");
		byId("generatedOriginKeyValue").textContent = result.privateKeyPem;
		byId("generatedOriginKeyPanel").classList.remove("hidden");
		showToast("Origin certificate generated. Save the private key now and install both on your origin server.");
	} catch (error) {
		showToast(error.message, "bad");
	} finally {
		button.disabled = false;
	}
}

function downloadOriginTrustedCa() {
	if (!editingOriginId) return;
	window.location.href = `${ADMIN_API}/origins/${encodeURIComponent(editingOriginId)}/mtls/trusted-ca`;
}

export async function loadOrigins(siteId) {
	if (!siteId) return;
	try {
		const [result] = await Promise.all([api(`/sites/${encodeURIComponent(siteId)}/origins`, {}, false), loadTunnelOptions()]);
		store.siteOrigins = result.items ?? [];
		renderOriginPool();
	} catch (error) {
		byId("originPoolList").innerHTML = `<p class="error-text">${escapeHtml(error.message)}</p>`;
	}
}

export function updateSiteOriginTypeControls() {
	const isStatic = byId("siteOriginType").value === "static";
	byId("siteOriginUrlGroup").classList.toggle("hidden", isStatic);
	byId("siteStaticRootGroup").classList.toggle("hidden", !isStatic);
	byId("siteStaticIndexGroup").classList.toggle("hidden", !isStatic);
	byId("siteStaticSpaFallbackGroup").classList.toggle("hidden", !isStatic);
	byId("siteOriginUrl").required = !isStatic;
	byId("siteStaticRoot").required = isStatic;
	const tunnelled = !isStatic && Boolean(byId("siteTunnel").value);
	byId("siteTunnelGroup").classList.toggle("hidden", isStatic || (knownTunnels().length === 0 && !byId("siteTunnel").value));
	byId("siteTunnelFromHomeGroup").classList.toggle("hidden", !tunnelled);
	byId("siteTunnelToHomeGroup").classList.toggle("hidden", !tunnelled);
}

export async function refreshSiteTunnelOptions() {
	await fillTunnelSelect(byId("siteTunnel"), byId("siteTunnel").value);
	updateSiteOriginTypeControls();
}

export function applySiteTunnel(site) {
	byId("siteTunnelFromHome").value = tunnelRateValue(site?.tunnelFromHomeMbps);
	byId("siteTunnelToHome").value = tunnelRateValue(site?.tunnelToHomeMbps);
	void fillTunnelSelect(byId("siteTunnel"), site?.tunnelId ?? "").then(updateSiteOriginTypeControls);
}

export function siteTunnelPayload() {
	if (byId("siteOriginType").value === "static") return {};
	const tunnelId = byId("siteTunnel").value || null;
	return {
		tunnelId,
		tunnelFromHomeMbps: tunnelId ? tunnelRateFromInput(byId("siteTunnelFromHome")) : 0,
		tunnelToHomeMbps: tunnelId ? tunnelRateFromInput(byId("siteTunnelToHome")) : 0,
	};
}

function updateOriginTypeControls() {
	const isStatic = byId("originType").value === "static";
	byId("originUrlGroup").classList.toggle("hidden", isStatic);
	byId("originStaticRootGroup").classList.toggle("hidden", !isStatic);
	byId("originStaticIndexGroup").classList.toggle("hidden", !isStatic);
	byId("originStaticSpaFallbackGroup").classList.toggle("hidden", !isStatic);
	byId("originMtlsGroup").classList.toggle("hidden", isStatic);
	byId("originUrl").required = !isStatic;
	byId("originStaticRoot").required = isStatic;
	updateOriginTunnelControls();
}

function openStaticBrowser(target) {
	staticBrowserTarget = target;
	openModal("static-browser");
	void loadStaticBrowser("");
}

async function loadStaticBrowser(path) {
	byId("staticBrowserList").innerHTML = '<p class="muted">Loading folders</p>';
	try {
		const result = await api(`/static-roots?path=${encodeURIComponent(path)}`, {}, false);
		staticBrowserPath = result.relativePath ?? "";
		staticBrowserParentPath = result.parentPath;
		byId("staticBrowserPath").textContent = staticBrowserPath ? `/${staticBrowserPath}` : "/ (static-sites root)";
		byId("staticBrowserUp").disabled = staticBrowserParentPath === null;
		const entries = result.entries ?? [];
		byId("staticBrowserList").innerHTML = entries.length
			? entries
					.map(
						(entry) =>
							`<div class="origin-pool-item"><div class="origin-pool-copy"><div class="origin-pool-title"><strong>${escapeHtml(entry.name)}</strong>${entry.hasIndexFile ? '<span class="badge ok">index.html</span>' : ""}</div></div><div class="origin-pool-actions"><button class="button secondary compact" type="button" data-static-enter="${escapeHtml(entry.relativePath)}">Open</button></div></div>`,
					)
					.join("")
			: '<p class="muted">No subfolders here. Use "Use this folder" below to pick the current folder.</p>';
	} catch (error) {
		byId("staticBrowserList").innerHTML = `<p class="error-text">${escapeHtml(error.message)}</p>`;
	}
}

function selectStaticBrowserFolder() {
	const value = staticBrowserPath || ".";
	if (staticBrowserTarget === "site") byId("siteStaticRoot").value = value;
	else if (staticBrowserTarget === "origin") byId("originStaticRoot").value = value;
	closeModal("static-browser");
}

async function saveOrigin(event) {
	event.preventDefault();
	if (!store.editingSiteId) return;
	for (const input of byId("originForm").querySelectorAll("input")) {
		if (!input.reportValidity()) return;
	}
	const button = byId("saveOrigin");
	button.disabled = true;
	try {
		const originType = byId("originType").value;
		const payload = {
			name: byId("originName").value.trim(),
			originType,
			originUrl: byId("originUrl").value.trim(),
			staticRoot: byId("originStaticRoot").value.trim(),
			staticIndexFile: byId("originStaticIndexFile").value.trim(),
			staticSpaFallback: byId("originStaticSpaFallback").checked,
			priority: Number(byId("originPriority").value),
			weight: Number(byId("originWeight").value),
			healthCheckPath: byId("originHealthPath").value.trim(),
			enabled: byId("originEnabled").checked,
			draining: byId("originDraining").checked,
			mtlsEnabled: originType === "static" ? false : byId("originMtlsEnabled").checked,
			tunnelId: originType === "static" ? null : byId("originTunnel").value || null,
			tunnelFromHomeMbps: tunnelRateFromInput(byId("originTunnelFromHome")),
			tunnelToHomeMbps: tunnelRateFromInput(byId("originTunnelToHome")),
		};
		if (originType !== "static") {
			const mtlsCertificatePem = byId("originMtlsCertificatePem").value.trim();
			const mtlsPrivateKeyPem = byId("originMtlsPrivateKeyPem").value.trim();
			const mtlsCaPem = byId("originMtlsCaPem").value.trim();
			if (mtlsCertificatePem || mtlsPrivateKeyPem) {
				payload.mtlsCertificatePem = mtlsCertificatePem;
				payload.mtlsPrivateKeyPem = mtlsPrivateKeyPem;
			}
			if (mtlsCaPem) payload.mtlsCaPem = mtlsCaPem;
		}
		await api(
			editingOriginId ? `/origins/${encodeURIComponent(editingOriginId)}` : `/sites/${encodeURIComponent(store.editingSiteId)}/origins`,
			{ method: editingOriginId ? "PUT" : "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload) },
			false,
		);
		const wasEditing = Boolean(editingOriginId);
		resetOriginForm();
		await Promise.all([loadOrigins(store.editingSiteId), loadSites(), loadSiteHealth(store.editingSiteId)]);
		const refreshedSite = store.sites.find((site) => site.id === store.editingSiteId);
		if (refreshedSite) {
			byId("siteOriginType").value = refreshedSite.originType ?? "proxy";
			byId("siteOriginUrl").value = refreshedSite.originUrl ?? "";
			byId("siteStaticRoot").value = refreshedSite.staticRoot ?? "";
			byId("siteStaticIndexFile").value = refreshedSite.staticIndexFile ?? "";
			byId("siteStaticSpaFallback").checked = Boolean(refreshedSite.staticSpaFallback);
			applySiteTunnel(refreshedSite);
			updateSiteOriginTypeControls();
		}
		showToast(wasEditing ? "Origin updated." : "Origin added.");
	} catch (error) {
		showToast(error.message, "bad");
	} finally {
		button.disabled = false;
	}
}

export function bindOriginsActions() {
	byId("siteOriginType").addEventListener("change", updateSiteOriginTypeControls);
	byId("siteTunnel").addEventListener("change", updateSiteOriginTypeControls);
	byId("browseSiteStaticRoot").addEventListener("click", () => openStaticBrowser("site"));
	byId("saveOrigin").addEventListener("click", saveOrigin);
	byId("newOrigin").addEventListener("click", () => {
		resetOriginForm();
		for (const input of byId("originForm").querySelectorAll("input")) input.disabled = false;
		byId("originForm").classList.remove("hidden");
		byId("originName").focus();
	});
	byId("cancelOriginEdit").addEventListener("click", resetOriginForm);
	byId("originMtlsEnabled").addEventListener("change", updateOriginMtlsControls);
	byId("originType").addEventListener("change", updateOriginTypeControls);
	byId("originTunnel").addEventListener("change", updateOriginTunnelControls);
	void refreshSiteTunnelOptions();
	byId("browseOriginStaticRoot").addEventListener("click", () => openStaticBrowser("origin"));
	byId("staticBrowserUp").addEventListener("click", () => void loadStaticBrowser(staticBrowserParentPath ?? ""));
	byId("staticBrowserSelect").addEventListener("click", selectStaticBrowserFolder);
	byId("generateOriginMtlsCertificate").addEventListener("click", () => void generateOriginMtlsCertificate());
	byId("downloadOriginMtlsCertificate").addEventListener("click", downloadOriginMtlsCertificate);
	byId("generateOriginCertificate").addEventListener("click", () => void generateOriginCertificate());
	byId("downloadOriginTrustedCa").addEventListener("click", downloadOriginTrustedCa);
	byId("copyGeneratedOriginKey").addEventListener("click", async () => {
		try {
			await navigator.clipboard.writeText(byId("generatedOriginKeyValue").textContent);
			showToast("Private key copied.");
		} catch {
			showToast("Could not copy automatically. Select the key and copy it manually.", "bad");
		}
	});
	byId("downloadGeneratedOriginKey").addEventListener("click", () => {
		const origin = store.siteOrigins.find((item) => item.id === editingOriginId);
		const name = origin?.name?.replace(/[^a-zA-Z0-9._-]+/gu, "-") || "origin";
		downloadTextFile(`${name}-private-key.pem`, byId("generatedOriginKeyValue").textContent);
	});
	byId("siteHealthEnabled").addEventListener("change", updateHealthControls);
	byId("siteHealthInterval").addEventListener("input", updateHealthDetectionNotice);
	byId("siteHealthFailureThreshold").addEventListener("input", updateHealthDetectionNotice);
	byId("siteCheckOriginNow").addEventListener(
		"click",
		(event) => void runWithButton(event.currentTarget, () => checkOriginNow(store.editingSiteId)).catch((error) => showToast(error.message, "bad")),
	);
	byId("checkOriginNow").addEventListener(
		"click",
		(event) => void runWithButton(event.currentTarget, () => checkOriginNow(store.selectedSiteId)).catch((error) => showToast(error.message, "bad")),
	);
}

export async function handleOriginsClick(event) {
	const editOriginButton = event.target.closest("button[data-origin-edit]");
	if (editOriginButton) {
		editOrigin(editOriginButton.dataset.originEdit);
		return true;
	}
	const checkOriginButton = event.target.closest("button[data-origin-check]");
	if (checkOriginButton && store.editingSiteId) {
		checkOriginButton.disabled = true;
		try {
			await api(`/origins/${encodeURIComponent(checkOriginButton.dataset.originCheck)}/check`, { method: "POST" }, false);
			await Promise.all([loadOrigins(store.editingSiteId), loadSiteHealth(store.editingSiteId), loadOverview()]);
			showToast("Origin health check completed.");
		} catch (error) {
			showToast(error.message, "bad");
		} finally {
			checkOriginButton.disabled = false;
		}
		return true;
	}
	const deleteOriginButton = event.target.closest("button[data-origin-delete]");
	if (deleteOriginButton && store.editingSiteId) {
		if (!(await confirmAction("Delete this origin? Existing session assignments will select another healthy origin on their next request."))) return true;
		deleteOriginButton.disabled = true;
		try {
			await api(`/origins/${encodeURIComponent(deleteOriginButton.dataset.originDelete)}`, { method: "DELETE" }, false);
			if (editingOriginId === deleteOriginButton.dataset.originDelete) resetOriginForm();
			await Promise.all([loadOrigins(store.editingSiteId), loadSiteHealth(store.editingSiteId)]);
			showToast("Origin deleted.");
		} catch (error) {
			deleteOriginButton.disabled = false;
			showToast(error.message, "bad");
		}
		return true;
	}
	const enterStaticFolderButton = event.target.closest("button[data-static-enter]");
	if (enterStaticFolderButton) {
		await loadStaticBrowser(enterStaticFolderButton.dataset.staticEnter);
		return true;
	}
	return false;
}

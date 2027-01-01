import { byId, escapeHtml, showToast } from "../admin-shared.js";
import { api } from "./api.js";
import { applyColumnVisibility } from "./columns.js";
import { formatDate } from "./format.js";
import { renderHealthStreamSelector } from "./health.js";
import { refreshDashboard } from "./navigation.js";
import { renderNetworkPrivacyControls } from "./policy-controls.js";
import { renderProtectionStreamSelector } from "./protection.js";
import { renderRulesStreamSelector } from "./rules.js";
import { editStream, renderCertificateOptions } from "./stream-form.js";
import { tableState } from "./tables.js";
import { store } from "./store.js";

let streamPendingChanges = [];

function statusFor(id) {
	return store.statuses.find((status) => status.id === id) ?? { tcp: "disabled", udp: "disabled", error: null, activeTcpConnections: 0, activeUdpPeers: 0 };
}

function pendingChangeForStream(id) {
	return streamPendingChanges.find((change) => change.entityId === id) ?? null;
}

function pendingChangeSummaryText(pending) {
	if (pending.status === "failed") {
		const reason = pending.lastError ? `: ${pending.lastError}` : "";
		return `${pending.summary} failed after ${pending.attempts} attempt${pending.attempts === 1 ? "" : "s"}${reason}`;
	}
	return `${pending.summary}, at ${formatDate(pending.applyAt)}`;
}

function pendingChangeBadge(pending) {
	if (!pending) return "";
	const failed = pending.status === "failed";
	const label = failed ? "schedule failed" : `scheduled ${formatDate(pending.applyAt)}`;
	return `<span class="badge ${failed ? "bad" : "warn"}" title="${escapeHtml(pendingChangeSummaryText(pending))}">${escapeHtml(label)}</span>`;
}

export function renderStreamPendingChangeBanner(streamId) {
	byId("streamPendingChangeEffectiveAt").value = "";
	const pending = streamId ? pendingChangeForStream(streamId) : null;
	const banner = byId("streamPendingChangeBanner");
	banner.classList.toggle("hidden", !pending);
	if (!pending) return;
	const failed = pending.status === "failed";
	banner.classList.toggle("failed", failed);
	byId("streamPendingChangeLabel").textContent = failed ? "Scheduled change failed:" : "Scheduled change:";
	byId("streamPendingChangeSummary").textContent = pendingChangeSummaryText(pending);
	byId("streamPendingChangeApplyNow").textContent = failed ? "Retry now" : "Apply now";
	byId("streamPendingChangeCancel").textContent = failed ? "Dismiss" : "Cancel";
}

async function applyStreamPendingChangeNow() {
	const id = byId("streamId").value;
	if (!id) return;
	const button = byId("streamPendingChangeApplyNow");
	button.disabled = true;
	try {
		await api(`/streams/${id}/pending-change/apply-now`, { method: "POST" });
		await refreshDashboard();
		editStream(id);
		showToast("Scheduled change applied.");
	} catch (error) {
		showToast(error.message, "bad");
	} finally {
		button.disabled = false;
	}
}

async function cancelStreamPendingChange() {
	const id = byId("streamId").value;
	if (!id) return;
	const button = byId("streamPendingChangeCancel");
	button.disabled = true;
	try {
		await api(`/streams/${id}/pending-change`, { method: "DELETE" });
		await refreshDashboard();
		editStream(id);
		showToast("Scheduled change cancelled.");
	} catch (error) {
		showToast(error.message, "bad");
	} finally {
		button.disabled = false;
	}
}

function statusBadge(value) {
	return `<span class="badge ${value === "active" ? "ok" : value === "error" ? "bad" : "info"}">${escapeHtml(value)}</span>`;
}

function renderStreamSelector() {
	const selector = byId("streamSelector");
	selector.innerHTML = `<option value="">All streams</option>${store.streams.map((stream) => `<option value="${escapeHtml(stream.id)}">${escapeHtml(stream.name)} (port ${stream.incomingPort})</option>`).join("")}`;
	if (store.streams.some((stream) => stream.id === store.selectedStreamId)) selector.value = store.selectedStreamId;
	else store.selectedStreamId = "";
	applyColumnVisibility("connections");
	applyColumnVisibility("events");
}

export function renderStreams() {
	const list = byId("streamsList");
	if (!store.streams.length) {
		list.innerHTML = '<div class="empty-state-inline">No streams are configured.</div>';
		return;
	}
	const isAdministrator = store.currentAdmin?.role === "administrator";
	list.innerHTML = store.streams
		.map((stream) => {
			const status = statusFor(stream.id);
			const deleteButton = isAdministrator
				? `<button class="button danger compact" type="button" data-delete-stream="${escapeHtml(stream.id)}">Delete</button>`
				: "";
			const pendingBadge = pendingChangeBadge(pendingChangeForStream(stream.id));
			return `<div class="site-list-item ${status.error ? "disabled" : ""}"><div class="site-list-title"><strong>${escapeHtml(stream.name)}</strong>${pendingBadge}</div><div class="site-list-meta"><code>${escapeHtml(stream.forwardHost)}:${stream.forwardPort}</code>${stream.tunnelId ? "<span>Through a tunnel</span>" : ""}<span>Retention ${stream.eventRetentionDays}d</span></div><div class="stream-status-row">${stream.tcpEnabled ? `TCP ${statusBadge(status.tcp)}` : ""}${stream.udpEnabled ? `UDP ${statusBadge(status.udp)}` : ""}<span class="muted">${status.activeTcpConnections} TCP / ${status.activeUdpPeers} UDP active</span></div>${status.error ? `<p class="badge bad">${escapeHtml(status.error)}</p>` : ""}<div class="site-list-actions"><button class="button secondary compact" type="button" data-edit-stream="${escapeHtml(stream.id)}">Edit</button>${deleteButton}</div></div>`;
		})
		.join("");
}

export async function loadStreams() {
	const result = await api("/streams");
	store.streams = result.items;
	streamPendingChanges = result.pendingChanges ?? [];
	store.certificates = result.certificates;
	store.statuses = result.statuses;
	store.networkPrivacyCategories = result.networkPrivacyCategories ?? store.networkPrivacyCategories;
	renderNetworkPrivacyControls("streamNetworkPrivacySettings", "streamNetworkPrivacy");
	byId("udpPeerNotice").textContent = `UDP peers disconnect after ${result.defaults.udpPeerIdleTimeoutSeconds} seconds without a datagram.`;
	if (!byId("streamRetentionDays").value) byId("streamRetentionDays").value = String(result.defaults.retentionDays);
	renderStreamSelector();
	renderRulesStreamSelector();
	renderProtectionStreamSelector();
	renderHealthStreamSelector();
	renderCertificateOptions();
	renderStreams();
}

export function bindStreamsActions() {
	byId("streamSelector").addEventListener("change", () => {
		store.selectedStreamId = byId("streamSelector").value;
		applyColumnVisibility("connections");
		applyColumnVisibility("events");
		tableState.connections.page = 1;
		store.eventPage = 1;
		store.bandwidthPage = 1;
		void refreshDashboard();
	});
	byId("streamPendingChangeApplyNow").addEventListener("click", applyStreamPendingChangeNow);
	byId("streamPendingChangeCancel").addEventListener("click", cancelStreamPendingChange);
}

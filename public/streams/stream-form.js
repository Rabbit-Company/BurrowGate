import { byId, escapeHtml, showToast } from "../admin-shared.js";
import { api } from "./api.js";
import { datetimeLocalToEpochMs, formatDate } from "./format.js";
import { refreshDashboard } from "./navigation.js";
import { renderStreamPendingChangeBanner } from "./streams.js";
import { confirmAction } from "../ui/confirm.js";
import { store } from "./store.js";
import { fillTunnelSelect, knownTunnels, tunnelRateFromInput, tunnelRateValue } from "../ui/tunnel-options.js";

export function renderCertificateOptions() {
	const select = byId("streamCertificate");
	const selected = select.value;
	select.innerHTML = `<option value="">None / TLS passthrough</option>${store.certificates.map((certificate) => `<option value="${escapeHtml(certificate.id)}">${escapeHtml(certificate.primaryDomain)} | ${escapeHtml(certificate.siteName)} | expires ${escapeHtml(formatDate(certificate.expiresAt))}</option>`).join("")}`;
	if (store.certificates.some((certificate) => certificate.id === selected)) select.value = selected;
}

function updateTunnelControls() {
	const tunnelled = Boolean(byId("streamTunnel").value);
	byId("streamTunnelGroup").classList.toggle("hidden", knownTunnels().length === 0 && !tunnelled);
	byId("streamTunnelFromHomeGroup").classList.toggle("hidden", !tunnelled);
	byId("streamTunnelToHomeGroup").classList.toggle("hidden", !tunnelled);
}

function showTunnel(stream) {
	byId("streamTunnelFromHome").value = tunnelRateValue(stream?.tunnelFromHomeMbps);
	byId("streamTunnelToHome").value = tunnelRateValue(stream?.tunnelToHomeMbps);
	updateTunnelControls();
	void fillTunnelSelect(byId("streamTunnel"), stream?.tunnelId ?? "").then(updateTunnelControls);
}

function updateProtocolControls() {
	const valid = byId("streamTcp").checked || byId("streamUdp").checked;
	byId("streamProtocolError").classList.toggle("hidden", valid);
	byId("saveStream").disabled = !valid;
	byId("streamCertificate").disabled = !byId("streamTcp").checked;
	if (!byId("streamTcp").checked) byId("streamCertificate").value = "";
	const proxyV1Option = byId("streamProxyProtocol").querySelector('option[value="v1"]');
	proxyV1Option.disabled = !byId("streamTcp").checked;
	if (!byId("streamTcp").checked && byId("streamProxyProtocol").value === "v1") byId("streamProxyProtocol").value = "disabled";
	byId("streamIncomingProxyProtocol").disabled = !byId("streamTcp").checked;
	if (!byId("streamTcp").checked) byId("streamIncomingProxyProtocol").checked = false;
	byId("streamTrustedProxyCidrs").required = byId("streamIncomingProxyProtocol").checked;
	const rateEnabled = byId("streamRateLimitEnabled").checked;
	byId("streamRateLimitSettings").classList.toggle("hidden", !rateEnabled);
	const algorithm = byId("streamRateLimitAlgorithm").value;
	document.querySelectorAll("#streamRateLimitSettings .token-setting").forEach((element) => element.classList.toggle("hidden", algorithm !== "token-bucket"));
	document.querySelectorAll("#streamRateLimitSettings .window-setting").forEach((element) => element.classList.toggle("hidden", algorithm === "token-bucket"));
	document
		.querySelectorAll("#streamRateLimitSettings .precision-setting")
		.forEach((element) => element.classList.toggle("hidden", algorithm !== "sliding-window"));
}

export function resetForm() {
	byId("streamForm").reset();
	byId("streamId").value = "";
	byId("streamFormTitle").textContent = "Create stream";
	byId("saveStream").textContent = "Create";
	byId("cancelStreamEdit").classList.add("hidden");
	byId("streamTcp").checked = true;
	byId("streamUdp").checked = false;
	byId("streamProxyProtocol").value = "disabled";
	byId("streamIncomingProxyProtocol").checked = false;
	byId("streamTrustedProxyCidrs").value = "";
	byId("streamRetentionDays").value = "7";
	byId("streamMaxConnectionsPerIp").value = "0";
	byId("streamRateLimitEnabled").checked = false;
	byId("streamRateLimitAlgorithm").value = "sliding-window";
	byId("streamRateLimitMax").value = "60";
	byId("streamRateLimitWindow").value = "60000";
	byId("streamRateLimitPrecision").value = "100";
	byId("streamRateLimitRefillRate").value = "10";
	byId("streamRateLimitRefillInterval").value = "1000";
	byId("streamUdpAmplificationMaxRatio").value = "0";
	showTunnel(null);
	renderStreamPendingChangeBanner(null);
	updateProtocolControls();
}

export function editStream(id) {
	const stream = store.streams.find((item) => item.id === id);
	if (!stream) return;
	byId("streamId").value = stream.id;
	byId("streamName").value = stream.name ?? "";
	byId("incomingPort").value = stream.incomingPort;
	byId("forwardHost").value = stream.forwardHost;
	byId("forwardPort").value = stream.forwardPort;
	byId("streamRetentionDays").value = stream.eventRetentionDays;
	byId("streamMaxConnectionsPerIp").value = stream.maxConnectionsPerIp ?? 0;
	const rateLimit = stream.connectionRateLimit ?? {};
	byId("streamRateLimitEnabled").checked = Boolean(rateLimit.enabled);
	byId("streamRateLimitAlgorithm").value = rateLimit.algorithm ?? "sliding-window";
	byId("streamRateLimitMax").value = String(rateLimit.max ?? 60);
	byId("streamRateLimitWindow").value = String(rateLimit.windowMs ?? 60000);
	byId("streamRateLimitPrecision").value = String(rateLimit.precisionMs ?? 100);
	byId("streamRateLimitRefillRate").value = String(rateLimit.refillRate ?? 10);
	byId("streamRateLimitRefillInterval").value = String(rateLimit.refillIntervalMs ?? 1000);
	byId("streamUdpAmplificationMaxRatio").value = String(stream.udpAmplificationMaxRatio ?? 0);
	byId("streamTcp").checked = stream.tcpEnabled;
	byId("streamUdp").checked = stream.udpEnabled;
	byId("streamProxyProtocol").value = stream.proxyProtocol ?? "disabled";
	byId("streamIncomingProxyProtocol").checked = stream.incomingProxyProtocol === true;
	byId("streamTrustedProxyCidrs").value = (stream.trustedProxyCidrs ?? []).join("\n");
	byId("streamCertificate").value = stream.certificateId || "";
	showTunnel(stream);
	byId("streamFormTitle").textContent = `Edit ${stream.name}`;
	byId("saveStream").textContent = "Save";
	byId("cancelStreamEdit").classList.remove("hidden");
	renderStreamPendingChangeBanner(stream.id);
	updateProtocolControls();
}

async function saveStream(event) {
	event.preventDefault();
	const id = byId("streamId").value;
	const payload = {
		name: byId("streamName").value.trim(),
		incomingPort: Number(byId("incomingPort").value),
		forwardHost: byId("forwardHost").value.trim(),
		forwardPort: Number(byId("forwardPort").value),
		tunnelId: byId("streamTunnel").value || null,
		tunnelFromHomeMbps: tunnelRateFromInput(byId("streamTunnelFromHome")),
		tunnelToHomeMbps: tunnelRateFromInput(byId("streamTunnelToHome")),
		tcpEnabled: byId("streamTcp").checked,
		udpEnabled: byId("streamUdp").checked,
		proxyProtocol: byId("streamProxyProtocol").value,
		incomingProxyProtocol: byId("streamIncomingProxyProtocol").checked,
		trustedProxyCidrs: byId("streamTrustedProxyCidrs")
			.value.split(/[\s,]+/u)
			.filter(Boolean),
		certificateId: byId("streamCertificate").value || null,
		eventRetentionDays: Number(byId("streamRetentionDays").value),
		maxConnectionsPerIp: Number(byId("streamMaxConnectionsPerIp").value),
		connectionRateLimitEnabled: byId("streamRateLimitEnabled").checked,
		connectionRateLimitAlgorithm: byId("streamRateLimitAlgorithm").value,
		connectionRateLimitMax: Number(byId("streamRateLimitMax").value),
		connectionRateLimitWindowMs: Number(byId("streamRateLimitWindow").value),
		connectionRateLimitPrecisionMs: Number(byId("streamRateLimitPrecision").value),
		connectionRateLimitRefillRate: Number(byId("streamRateLimitRefillRate").value),
		connectionRateLimitRefillIntervalMs: Number(byId("streamRateLimitRefillInterval").value),
		udpAmplificationMaxRatio: Number(byId("streamUdpAmplificationMaxRatio").value),
		effectiveAt: datetimeLocalToEpochMs(byId("streamPendingChangeEffectiveAt").value),
	};
	try {
		const result = await api(id ? `/streams/${id}` : "/streams", {
			method: id ? "PUT" : "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify(payload),
		});
		if (result.pendingChange) showToast(`Stream updated. ${result.pendingChange.summary}, scheduled for ${formatDate(result.pendingChange.applyAt)}.`);
		else showToast(id ? "Stream updated" : "Stream created");
		await refreshDashboard();
		editStream(result.stream.id);
		store.activeTab = "streams";
	} catch (error) {
		showToast(error.message, "bad");
	}
}

async function deleteStream(id) {
	const stream = store.streams.find((item) => item.id === id);
	if (
		!stream ||
		!(await confirmAction(
			`Delete the ${stream.tcpEnabled && stream.udpEnabled ? "TCP/UDP" : stream.tcpEnabled ? "TCP" : "UDP"} stream ${stream.name} (port ${stream.incomingPort})? Monitoring history for this stream will also be deleted.`,
		))
	)
		return;
	try {
		await api(`/streams/${id}`, { method: "DELETE" });
		if (store.selectedStreamId === id) store.selectedStreamId = "";
		showToast("Stream deleted");
		await refreshDashboard();
	} catch (error) {
		showToast(error.message, "bad");
	}
}

export function bindStreamFormActions() {
	byId("streamIncomingProxyProtocol").addEventListener("change", updateProtocolControls);
	for (const id of ["streamTcp", "streamUdp", "incomingPort"]) byId(id).addEventListener("input", updateProtocolControls);
	for (const id of ["streamRateLimitEnabled", "streamRateLimitAlgorithm"]) byId(id).addEventListener("change", updateProtocolControls);
	byId("streamTunnel").addEventListener("change", updateTunnelControls);
	showTunnel(null);
	byId("streamForm").addEventListener("submit", saveStream);
	byId("newStream").addEventListener("click", resetForm);
	byId("resetStreamForm").addEventListener("click", resetForm);
	byId("cancelStreamEdit").addEventListener("click", resetForm);
	byId("streamsList").addEventListener("click", (event) => {
		const edit = event.target.closest("[data-edit-stream]");
		const remove = event.target.closest("[data-delete-stream]");
		if (edit) editStream(edit.dataset.editStream);
		if (remove) void deleteStream(remove.dataset.deleteStream);
	});
}

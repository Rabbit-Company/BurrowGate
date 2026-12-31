import { byId, escapeHtml, showToast } from "../admin-shared.js";
import { api } from "./api.js";
import { store } from "./store.js";

let healthStreamId = "";

export function renderHealthStreamSelector() {
	const selector = byId("healthStreamSelector");
	if (!store.streams.some((stream) => stream.id === healthStreamId)) healthStreamId = store.selectedStreamId || store.streams[0]?.id || "";
	selector.innerHTML = store.streams.length
		? store.streams.map((stream) => `<option value="${escapeHtml(stream.id)}">${escapeHtml(stream.name)} (port ${stream.incomingPort})</option>`).join("")
		: '<option value="">No streams configured</option>';
	selector.value = healthStreamId;
	selector.disabled = store.streams.length === 0;
}

function streamHealthOf(streamId) {
	return store.streams.find((stream) => stream.id === streamId) ?? null;
}

export function loadStreamHealth() {
	const stream = streamHealthOf(healthStreamId);
	const canCheck = Boolean(stream?.tcpEnabled);
	byId("streamHealthTcpNotice").classList.toggle("hidden", !stream || canCheck);
	byId("streamHealthSettings").classList.toggle("hidden", !canCheck);
	byId("saveStreamHealth").disabled = !canCheck;
	if (!stream) return;
	byId("streamHealthEnabled").checked = Boolean(stream.originHealthCheck?.enabled);
	byId("streamHealthInterval").value = String(stream.originHealthCheck?.intervalSeconds ?? 30);
	byId("streamHealthTimeout").value = String(stream.originHealthCheck?.timeoutMs ?? 3_000);
	byId("streamHealthFailureThreshold").value = String(stream.originHealthCheck?.failureThreshold ?? 3);
	byId("streamHealthRecoveryThreshold").value = String(stream.originHealthCheck?.recoveryThreshold ?? 2);
	updateStreamHealthDetectionNotice();
}

const HEALTH_DETECTION_WARNING_SECONDS = 15;

function updateStreamHealthDetectionNotice() {
	const interval = Number(byId("streamHealthInterval").value);
	const threshold = Number(byId("streamHealthFailureThreshold").value);
	const notice = byId("streamHealthDetectionNotice");
	const detectionSeconds = interval * threshold;
	if (interval > 0 && threshold > 0 && detectionSeconds < HEALTH_DETECTION_WARNING_SECONDS) {
		notice.textContent = `With this interval and failure threshold, an incident opens after only ${detectionSeconds}s of continuous failures, so a brief network blip could trigger a false alert. Consider a higher failure threshold.`;
		notice.classList.remove("hidden");
	} else {
		notice.classList.add("hidden");
	}
}

async function saveStreamHealth() {
	if (!healthStreamId) return;
	try {
		const updated = await api(`/streams/${encodeURIComponent(healthStreamId)}`, {
			method: "PUT",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({
				originHealthCheckEnabled: byId("streamHealthEnabled").checked,
				originHealthCheckIntervalSeconds: Number(byId("streamHealthInterval").value),
				originHealthCheckTimeoutMs: Number(byId("streamHealthTimeout").value),
				originHealthCheckFailureThreshold: Number(byId("streamHealthFailureThreshold").value),
				originHealthCheckRecoveryThreshold: Number(byId("streamHealthRecoveryThreshold").value),
			}),
		});
		const index = store.streams.findIndex((stream) => stream.id === healthStreamId);
		if (index >= 0) store.streams[index] = updated.stream;
		showToast("Health-check settings saved.");
	} catch (error) {
		showToast(error.message, "bad");
	}
}

export function bindHealthActions() {
	byId("healthStreamSelector").addEventListener("change", () => {
		healthStreamId = byId("healthStreamSelector").value;
		loadStreamHealth();
	});
	byId("saveStreamHealth").addEventListener("click", () => void saveStreamHealth());
	byId("streamHealthInterval").addEventListener("input", updateStreamHealthDetectionNotice);
	byId("streamHealthFailureThreshold").addEventListener("input", updateStreamHealthDetectionNotice);
}

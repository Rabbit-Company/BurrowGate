import { byId, escapeHtml, showToast } from "../admin-shared.js";
import { api, queryString } from "./api.js";
import { DEFAULT_BANDWIDTH_LIMIT } from "./config.js";
import { bytesToMib, mibToBytes } from "./format.js";
import { store } from "./store.js";

const STREAM_SPEED_LIMIT_FIELDS = [
	["downloadMbps", "Download"],
	["uploadMbps", "Upload"],
	["totalDownloadMbps", "TotalDownload"],
	["totalUploadMbps", "TotalUpload"],
];

let protectionStreamId = "";

let protectionCatalog = [];

export function renderProtectionStreamSelector() {
	const selector = byId("protectionStreamSelector");
	if (!store.streams.some((stream) => stream.id === protectionStreamId)) protectionStreamId = store.selectedStreamId || store.streams[0]?.id || "";
	selector.innerHTML = store.streams.length
		? store.streams.map((stream) => `<option value="${escapeHtml(stream.id)}">${escapeHtml(stream.name)} (port ${stream.incomingPort})</option>`).join("")
		: '<option value="">No streams configured</option>';
	selector.value = protectionStreamId;
	selector.disabled = store.streams.length === 0;
}

function renderProtectionCatalog(enabledIds) {
	const container = byId("protectionCatalogList");
	if (protectionCatalog.length === 0) {
		container.innerHTML = '<p class="muted">No stream-protection rulesets are loaded.</p>';
		return;
	}
	const enabled = new Set(enabledIds);
	container.innerHTML = protectionCatalog
		.map(
			(ruleset) =>
				`<label class="check-row compact-check"><input type="checkbox" class="protection-ruleset-checkbox" value="${escapeHtml(ruleset.id)}"${enabled.has(ruleset.id) ? " checked" : ""}><span><strong>${escapeHtml(ruleset.title)}</strong><small class="muted">${escapeHtml(ruleset.id)} | ${escapeHtml(ruleset.version)} | ${escapeHtml(ruleset.protocol)}${ruleset.description ? ` | ${escapeHtml(ruleset.description)}` : ""}</small></span></label>`,
		)
		.join("");
}

async function loadProtectionCatalog(enabledIds) {
	const result = await api("/streams/protection-catalog");
	protectionCatalog = result.items;
	renderProtectionCatalog(enabledIds);
}

function selectedProtectionRulesetIds() {
	return [...document.querySelectorAll(".protection-ruleset-checkbox:checked")].map((checkbox) => checkbox.value);
}

export async function loadStreamProtection() {
	if (!protectionStreamId) {
		byId("saveStreamProtection").disabled = true;
		byId("protectionCatalogList").innerHTML = '<p class="muted">Create a stream before configuring protection.</p>';
		return;
	}
	byId("saveStreamProtection").disabled = false;
	const policy = await api(`/streams/protection-policy?${queryString({ streamId: protectionStreamId })}`);
	byId("streamProtectionMode").value = policy.mode;
	byId("streamProtectionExcludedRules").value = (policy.excludedRuleIds ?? []).join("\n");
	byId("streamProtectionBanLow").value = String(policy.banDurations?.low ?? 0);
	byId("streamProtectionBanMedium").value = String(policy.banDurations?.medium ?? 600);
	byId("streamProtectionBanHigh").value = String(policy.banDurations?.high ?? 3600);
	byId("streamProtectionBanCritical").value = String(policy.banDurations?.critical ?? 86400);
	await loadProtectionCatalog(policy.rulesetIds ?? []);
}

async function saveStreamProtection() {
	if (!protectionStreamId) return;
	try {
		await api(`/streams/protection-policy?${queryString({ streamId: protectionStreamId })}`, {
			method: "PUT",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({
				mode: byId("streamProtectionMode").value,
				rulesetIds: selectedProtectionRulesetIds(),
				excludedRuleIds: byId("streamProtectionExcludedRules").value.trim(),
				banDurations: {
					low: Number(byId("streamProtectionBanLow").value),
					medium: Number(byId("streamProtectionBanMedium").value),
					high: Number(byId("streamProtectionBanHigh").value),
					critical: Number(byId("streamProtectionBanCritical").value),
				},
			}),
		});
		showToast("Protection settings saved.");
	} catch (error) {
		showToast(error.message, "bad");
	}
}

function writeStreamBandwidthLimitProtocol(prefix, limit) {
	byId(`streamBandwidthLimit${prefix}Enabled`).checked = !!limit?.enabled;
	byId(`streamBandwidthLimit${prefix}MaxMiB`).value = String(bytesToMib(limit?.maxBytes ?? DEFAULT_BANDWIDTH_LIMIT.maxBytes));
	byId(`streamBandwidthLimit${prefix}WindowSeconds`).value = String(limit?.windowSeconds ?? DEFAULT_BANDWIDTH_LIMIT.windowSeconds);
	byId(`streamBandwidthLimit${prefix}BanSeconds`).value = String(limit?.banSeconds ?? DEFAULT_BANDWIDTH_LIMIT.banSeconds);
}

function readStreamBandwidthLimitProtocol(prefix) {
	return {
		enabled: byId(`streamBandwidthLimit${prefix}Enabled`).checked,
		maxBytes: mibToBytes(Number(byId(`streamBandwidthLimit${prefix}MaxMiB`).value)),
		windowSeconds: Number(byId(`streamBandwidthLimit${prefix}WindowSeconds`).value),
		banSeconds: Number(byId(`streamBandwidthLimit${prefix}BanSeconds`).value),
	};
}

export async function loadStreamBandwidthLimit() {
	if (!protectionStreamId) {
		byId("saveStreamBandwidthLimit").disabled = true;
		return;
	}
	byId("saveStreamBandwidthLimit").disabled = false;
	const policy = await api(`/streams/bandwidth-limit-policy?${queryString({ streamId: protectionStreamId })}`);
	writeStreamBandwidthLimitProtocol("Tcp", policy.tcp);
	writeStreamBandwidthLimitProtocol("Udp", policy.udp);
	for (const [key, suffix] of STREAM_SPEED_LIMIT_FIELDS) byId(`streamSpeedLimit${suffix}`).value = String(policy.speedLimit?.[key] ?? 0);
}

async function saveStreamBandwidthLimit() {
	if (!protectionStreamId) return;
	try {
		await api(`/streams/bandwidth-limit-policy?${queryString({ streamId: protectionStreamId })}`, {
			method: "PUT",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({
				tcp: readStreamBandwidthLimitProtocol("Tcp"),
				udp: readStreamBandwidthLimitProtocol("Udp"),
				speedLimit: Object.fromEntries(STREAM_SPEED_LIMIT_FIELDS.map(([key, suffix]) => [key, Number(byId(`streamSpeedLimit${suffix}`).value || 0)])),
			}),
		});
		showToast("Bandwidth limit and speed limit settings saved.");
	} catch (error) {
		showToast(error.message, "bad");
	}
}

export function bindProtectionActions() {
	byId("protectionStreamSelector").addEventListener("change", () => {
		protectionStreamId = byId("protectionStreamSelector").value;
		void loadStreamProtection();
		void loadStreamBandwidthLimit();
	});
	byId("refreshProtectionCatalog").addEventListener("click", () => void loadStreamProtection());
	byId("saveStreamProtection").addEventListener("click", () => void saveStreamProtection());
	byId("saveStreamBandwidthLimit").addEventListener("click", () => void saveStreamBandwidthLimit());
}

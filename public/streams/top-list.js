import { byId, escapeHtml } from "../admin-shared.js";
import { api, queryString } from "./api.js";
import { rangeQuery } from "./date-range.js";
import { formatBytes, formatNumber, rangeDurationLabel, truncate } from "./format.js";
import { store } from "./store.js";

let streamTopListScopeSelection = "blocked";

let streamTopListData = null;

let streamTopListRequestId = 0;

const STREAM_TOP_LIST_KIND = {
	blocked: {
		endpoint: "streams/ip-metrics-tab?scope=blocked",
		field: "ips",
		itemKey: "ip",
		title: "Top blocked IPs",
		subtitle: (rangeLabel) => `Source IPs blocked most often in the selected range (${rangeLabel})`,
		empty: "No blocked connections in this range.",
		formatCount: formatNumber,
	},
	bandwidth: {
		endpoint: "streams/ip-bandwidth-metrics-tab",
		field: "ips",
		itemKey: "ip",
		title: "Top IPs by bandwidth",
		subtitle: (rangeLabel) => `Source IPs generating the most bandwidth in the selected range (${rangeLabel})`,
		empty: "No bandwidth activity in this range.",
		formatCount: formatBytes,
	},
	errors: {
		endpoint: "streams/error-metrics-tab",
		field: "errors",
		itemKey: "error",
		title: "Top error reasons",
		subtitle: (rangeLabel) => `Upstream and listener error messages seen most often in the selected range (${rangeLabel})`,
		empty: "No upstream or listener errors in this range.",
		formatCount: formatNumber,
	},
};

export async function loadStreamTopList() {
	const requestId = ++streamTopListRequestId;
	const kind = STREAM_TOP_LIST_KIND[streamTopListScopeSelection];
	const result = await api(`/${kind.endpoint}${kind.endpoint.includes("?") ? "&" : "?"}${queryString({ streamId: store.selectedStreamId, ...rangeQuery() })}`);
	if (requestId !== streamTopListRequestId) return;
	streamTopListData = result;
	renderStreamTopList();
}

function renderStreamTopList() {
	const kind = STREAM_TOP_LIST_KIND[streamTopListScopeSelection];
	if (!streamTopListData) return;
	const items = streamTopListData[kind.field] ?? [];
	const total = items.reduce((sum, item) => sum + Number(item.count), 0);
	const rangeLabel = rangeDurationLabel(streamTopListData.rangeDurationMs ?? store.rangeTo - store.rangeFrom);
	byId("streamRefererTitle").textContent = byId("streamTopListMode").selectedOptions[0]?.textContent ?? kind.title;
	byId("streamRefererSubtitle").textContent = kind.subtitle(rangeLabel);
	byId("streamRefererTotal").textContent = kind.formatCount(total);
	byId("streamRefererList").innerHTML =
		items.length === 0
			? `<p class="muted">${kind.empty}</p>`
			: items
					.map((item) => {
						const label = String(item[kind.itemKey] ?? "");
						const percentage = total > 0 ? (Number(item.count) / total) * 100 : 0;
						return `<div class="geo-country-row"><div class="row between"><span title="${escapeHtml(label)}">${escapeHtml(truncate(label, 60))}</span><strong>${kind.formatCount(item.count)}</strong></div><div class="breakdown-track"><div style="width:${Math.max(1, percentage)}%"></div></div></div>`;
					})
					.join("");
}

export function bindTopListActions() {
	byId("streamTopListMode").addEventListener("change", (event) => {
		streamTopListScopeSelection = event.currentTarget.value;
		void loadStreamTopList();
	});
}

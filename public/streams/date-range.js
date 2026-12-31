import { byId, showToast } from "../admin-shared.js";
import { toDateTimeLocal } from "./format.js";
import { refreshDashboard } from "./navigation.js";
import { store } from "./store.js";

export function initializeRange() {
	const url = new URL(location.href);
	const now = Date.now();
	store.rangeTo = Number(url.searchParams.get("to")) || now;
	store.rangeFrom = Number(url.searchParams.get("from")) || store.rangeTo - 86_400_000;
	if (store.rangeFrom >= store.rangeTo) store.rangeFrom = store.rangeTo - 86_400_000;
	byId("dateFrom").value = toDateTimeLocal(store.rangeFrom);
	byId("dateTo").value = toDateTimeLocal(store.rangeTo);
	persistDateRange();
}

function persistDateRange() {
	const url = new URL(location.href);
	url.searchParams.set("from", String(store.rangeFrom));
	url.searchParams.set("to", String(store.rangeTo));
	history.replaceState(null, "", `${url.pathname}${url.search}${url.hash}`);
}

export async function applyDateRangeValues(from, to, updateLabel = "Updated") {
	store.rangeFrom = Number(from);
	store.rangeTo = Number(to);
	byId("dateFrom").value = toDateTimeLocal(store.rangeFrom);
	byId("dateTo").value = toDateTimeLocal(store.rangeTo);
	persistDateRange();
	store.eventPage = 1;
	store.bandwidthPage = 1;
	await refreshDashboard(updateLabel);
}

export function rangeQuery() {
	return { from: store.rangeFrom, to: store.rangeTo };
}

export function bindDateRangeActions() {
	byId("applyDateRange").addEventListener("click", () => {
		const from = new Date(byId("dateFrom").value).getTime();
		const to = new Date(byId("dateTo").value).getTime();
		if (!Number.isFinite(from) || !Number.isFinite(to) || to - from < 60_000) return showToast("Select a valid range of at least one minute", "bad");
		void applyDateRangeValues(from, to);
	});
	byId("resetDateRange").addEventListener("click", () => {
		const to = Date.now();
		void applyDateRangeValues(to - 86_400_000, to, "Last 24 hours applied");
	});
}

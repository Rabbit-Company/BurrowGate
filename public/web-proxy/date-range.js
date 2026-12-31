import { byId } from "../admin-shared.js";
import { toDateTimeLocal } from "./format.js";
import { store } from "./store.js";

export function rangeDurationLabel(durationMs) {
	const totalMinutes = Math.max(1, Math.round(Number(durationMs) / 60_000));
	if (totalMinutes < 60) return `${totalMinutes}m`;
	const totalHours = totalMinutes / 60;
	if (totalHours < 48) {
		const hours = Math.floor(totalHours);
		const minutes = totalMinutes % 60;
		return minutes === 0 ? `${hours}h` : `${hours}h ${minutes}m`;
	}
	const days = Math.floor(totalHours / 24);
	const hours = Math.floor(totalHours % 24);
	return hours === 0 ? `${days}d` : `${days}d ${hours}h`;
}

export function rangeQuery() {
	return { from: store.selectedRangeFrom, to: store.selectedRangeTo };
}

export function persistDateRange() {
	const url = new URL(location.href);
	url.searchParams.set("from", String(store.selectedRangeFrom));
	url.searchParams.set("to", String(store.selectedRangeTo));
	history.replaceState(null, "", `${url.pathname}${url.search}${url.hash}`);
}

export function setDateRangeInputs(from, to) {
	store.selectedRangeFrom = Number(from);
	store.selectedRangeTo = Number(to);
	byId("dateFrom").value = toDateTimeLocal(store.selectedRangeFrom);
	byId("dateTo").value = toDateTimeLocal(store.selectedRangeTo);
	const maximum = toDateTimeLocal(Date.now() + 300_000);
	byId("dateFrom").max = maximum;
	byId("dateTo").max = maximum;
}

export function initializeDateRange() {
	const url = new URL(location.href);
	const now = Date.now();
	const requestedTo = Number(url.searchParams.get("to"));
	const requestedFrom = Number(url.searchParams.get("from"));
	const explicitRange = Number.isFinite(requestedTo) && requestedTo > 0 && Number.isFinite(requestedFrom) && requestedFrom >= 0 && requestedFrom < requestedTo;
	store.dateRangeIsAutomatic = !explicitRange;
	const to = explicitRange ? requestedTo : now;
	const from = explicitRange ? requestedFrom : to - 24 * 3_600_000;
	setDateRangeInputs(from, to);
	if (explicitRange) persistDateRange();
	else {
		url.searchParams.delete("from");
		url.searchParams.delete("to");
		history.replaceState(null, "", `${url.pathname}${url.search}${url.hash}`);
	}
}

export function applyAutomaticDateRange() {
	if (!store.dateRangeIsAutomatic) return;
	const to = Date.now();
	setDateRangeInputs(to - 24 * 3_600_000, to);
}

export function readDateRangeInputs() {
	const from = new Date(byId("dateFrom").value).getTime();
	const to = new Date(byId("dateTo").value).getTime();
	if (!Number.isFinite(from) || !Number.isFinite(to)) throw new Error("Select both From and To date/time values.");
	if (to - from < 60_000) throw new Error("The selected range must be at least one minute.");
	if (to - from > 366 * 24 * 3_600_000) throw new Error("The selected range cannot exceed 366 days.");
	return { from, to };
}

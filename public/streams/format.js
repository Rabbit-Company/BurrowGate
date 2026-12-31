import { byId } from "../admin-shared.js";
import { store } from "./store.js";

const DATE_TIME_FORMAT_STORAGE_KEY = "burrowgate.admin.date-time-format";

const DATE_TIME_FORMATS = new Set(["iso-24", "dmy-24", "mdy-12", "browser"]);

export function mibToBytes(mib) {
	return mib === null || mib === undefined ? null : Math.round(mib * 1024 * 1024);
}

export function bytesToMib(bytes) {
	return bytes === null || bytes === undefined ? null : bytes / (1024 * 1024);
}

export function truncate(value, length = 72) {
	const text = String(value ?? "");
	return text.length > length ? `${text.slice(0, length - 1)}...` : text;
}

export function formatNumber(value) {
	return Number(value ?? 0).toLocaleString();
}

export function formatBytes(value) {
	const bytes = Math.max(0, Number(value ?? 0));
	if (!Number.isFinite(bytes) || bytes === 0) return "0 B";
	const units = ["B", "KiB", "MiB", "GiB", "TiB"];
	const index = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
	const scaled = bytes / 1024 ** index;
	return `${scaled >= 100 || index === 0 ? Math.round(scaled).toLocaleString() : scaled.toFixed(scaled >= 10 ? 1 : 2)} ${units[index]}`;
}

export function formatBitrate(value) {
	const bits = Math.max(0, Number(value ?? 0));
	if (!Number.isFinite(bits) || bits === 0) return "0 bps";
	const units = ["bps", "Kbps", "Mbps", "Gbps", "Tbps"];
	const index = Math.min(units.length - 1, Math.floor(Math.log(bits) / Math.log(1000)));
	const scaled = bits / 1000 ** index;
	return `${scaled >= 100 || index === 0 ? Math.round(scaled).toLocaleString() : scaled.toFixed(scaled >= 10 ? 1 : 2)} ${units[index]}`;
}

function twoDigits(value) {
	return String(value).padStart(2, "0");
}

function readDateTimeFormat() {
	try {
		const stored = localStorage.getItem(DATE_TIME_FORMAT_STORAGE_KEY);
		return stored && DATE_TIME_FORMATS.has(stored) ? stored : "iso-24";
	} catch {
		return "iso-24";
	}
}

export function initializeDateTimeFormat() {
	store.dateTimeFormat = readDateTimeFormat();
	byId("dateTimeFormat").value = store.dateTimeFormat;
}

export function saveDateTimeFormat(value) {
	store.dateTimeFormat = DATE_TIME_FORMATS.has(value) ? value : "iso-24";
	try {
		localStorage.setItem(DATE_TIME_FORMAT_STORAGE_KEY, store.dateTimeFormat);
	} catch {
		// The preference still applies for this page when browser storage is unavailable.
	}
}

export function formatDate(value) {
	if (value === null || value === undefined) return "-";
	const date = value instanceof Date ? value : new Date(Number(value));
	if (Number.isNaN(date.getTime())) return "-";
	if (store.dateTimeFormat === "browser") return date.toLocaleString();
	const year = date.getFullYear();
	const month = twoDigits(date.getMonth() + 1);
	const day = twoDigits(date.getDate());
	const minutes = twoDigits(date.getMinutes());
	const seconds = twoDigits(date.getSeconds());
	if (store.dateTimeFormat === "mdy-12") {
		const suffix = date.getHours() >= 12 ? "PM" : "AM";
		const hours = twoDigits(date.getHours() % 12 || 12);
		return `${month}/${day}/${year} ${hours}:${minutes}:${seconds} ${suffix}`;
	}
	const time = `${twoDigits(date.getHours())}:${minutes}:${seconds}`;
	return store.dateTimeFormat === "dmy-24" ? `${day}/${month}/${year} ${time}` : `${year}-${month}-${day} ${time}`;
}

export function formatTime(value = Date.now()) {
	const date = value instanceof Date ? value : new Date(Number(value));
	if (Number.isNaN(date.getTime())) return "-";
	if (store.dateTimeFormat === "browser") return date.toLocaleTimeString();
	const minutes = twoDigits(date.getMinutes());
	const seconds = twoDigits(date.getSeconds());
	if (store.dateTimeFormat === "mdy-12") {
		return `${twoDigits(date.getHours() % 12 || 12)}:${minutes}:${seconds} ${date.getHours() >= 12 ? "PM" : "AM"}`;
	}
	return `${twoDigits(date.getHours())}:${minutes}:${seconds}`;
}

export function formatDuration(start, end = Date.now()) {
	const seconds = Math.max(0, Math.floor((Number(end) - Number(start)) / 1_000));
	if (seconds < 60) return `${seconds}s`;
	if (seconds < 3_600) return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
	return `${Math.floor(seconds / 3_600)}h ${Math.floor((seconds % 3_600) / 60)}m`;
}

export function rangeDurationLabel(milliseconds) {
	const totalMinutes = Math.max(1, Math.round(Number(milliseconds) / 60_000));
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

export function formatLatencyMs(milliseconds) {
	const value = Number(milliseconds ?? 0);
	if (value < 1_000) return `${Math.round(value)} ms`;
	if (value < 60_000) return `${(value / 1_000).toFixed(1)} s`;
	return `${(value / 60_000).toFixed(1)} min`;
}

export function toDateTimeLocal(value) {
	const date = new Date(value);
	const pad = (part) => String(part).padStart(2, "0");
	return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

export function datetimeLocalToEpochMs(value) {
	if (!value) return null;
	const parsed = new Date(value);
	return Number.isNaN(parsed.getTime()) ? null : parsed.getTime();
}

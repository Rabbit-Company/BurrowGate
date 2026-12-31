import { byId, escapeHtml } from "../admin-shared.js";
import { loadBandwidth } from "./bandwidth.js";
import { loadRules } from "./rules.js";
import { loadSessions } from "./sessions.js";
import { loadTraffic, setTrafficOriginVisibility } from "./traffic.js";
import { store } from "./store.js";

const COLUMN_VISIBILITY_STORAGE_KEY = "burrowgate.admin.column-visibility";

const COLUMN_REGISTRY = {
	traffic: [
		{ key: "site", label: "Website", defaultVisible: false },
		{ key: "country", label: "Country" },
		{ key: "asn", label: "ASN" },
		{ key: "bot", label: "Bot" },
		{ key: "privacy", label: "Network type", defaultVisible: false },
		{ key: "method", label: "Method" },
		{ key: "path", label: "Path" },
		{ key: "referer", label: "Referrer" },
		{ key: "origin", label: "Origin", apply: () => setTrafficOriginVisibility(store.trafficOrigins) },
		{ key: "status", label: "Status" },
		{ key: "decision", label: "Decision" },
		{ key: "cache", label: "Cache" },
		{ key: "protection", label: "Protection" },
		{ key: "latency", label: "Latency" },
	],
	bandwidth: [
		{ key: "country", label: "Country" },
		{ key: "toClient", label: "To client" },
		{ key: "fromClient", label: "From client" },
		{ key: "fromOrigin", label: "From origin" },
		{ key: "toOrigin", label: "To origin" },
		{ key: "clientTotal", label: "Client total" },
		{ key: "upstreamTotal", label: "Upstream total" },
	],
	sessions: [
		{ key: "country", label: "Country" },
		{ key: "asn", label: "ASN" },
		{ key: "created", label: "Created" },
		{ key: "lastSeen", label: "Last seen" },
		{ key: "expires", label: "Expires" },
		{ key: "requests", label: "Requests" },
	],
	rules: [
		{ key: "reason", label: "Reason" },
		{ key: "ruleId", label: "Rule ID" },
		{ key: "created", label: "Created" },
		{ key: "expires", label: "Expires" },
	],
};

function readColumnVisibility() {
	try {
		const stored = JSON.parse(localStorage.getItem(COLUMN_VISIBILITY_STORAGE_KEY) ?? "{}");
		return stored && typeof stored === "object" ? stored : {};
	} catch {
		return {};
	}
}

let columnVisibility = readColumnVisibility();

function saveColumnVisibility() {
	try {
		localStorage.setItem(COLUMN_VISIBILITY_STORAGE_KEY, JSON.stringify(columnVisibility));
	} catch {}
}

export function isColumnVisible(tableKey, columnKey) {
	const stored = columnVisibility[tableKey]?.[columnKey];
	if (stored !== undefined) return stored;
	return COLUMN_REGISTRY[tableKey]?.find((column) => column.key === columnKey)?.defaultVisible !== false;
}

function isColumnApplicable(tableKey, columnKey) {
	return !(tableKey === "traffic" && columnKey === "site" && store.selectedSiteId);
}

export function isColumnDisplayed(tableKey, columnKey) {
	return isColumnApplicable(tableKey, columnKey) && isColumnVisible(tableKey, columnKey);
}

const TABLE_RELOADERS = {
	traffic: () => loadTraffic(),
	bandwidth: () => loadBandwidth(),
	sessions: () => loadSessions(),
	rules: () => loadRules(),
};

function setColumnVisible(tableKey, columnKey, visible) {
	columnVisibility[tableKey] ??= {};
	columnVisibility[tableKey][columnKey] = visible;
	saveColumnVisibility();
	applyColumnVisibility(tableKey);
	TABLE_RELOADERS[tableKey]?.();
}

export function applyColumnVisibility(tableKey) {
	for (const column of COLUMN_REGISTRY[tableKey] ?? []) {
		const applicable = isColumnApplicable(tableKey, column.key);
		const toggle = document.querySelector(`[data-column-toggle="${tableKey}:${column.key}"]`);
		if (toggle instanceof HTMLInputElement) {
			toggle.disabled = !applicable;
			toggle.closest("label")?.toggleAttribute("title", !applicable);
			if (!applicable) toggle.closest("label")?.setAttribute("title", "Available when All websites is selected");
		}
		if (column.apply) {
			column.apply();
			continue;
		}
		const visible = isColumnDisplayed(tableKey, column.key);
		document.querySelectorAll(`[data-column="${tableKey}:${column.key}"]`).forEach((element) => element.classList.toggle("hidden", !visible));
	}
}

export function visibleColumnCount(tableKey, fixedCount, eligible = () => true) {
	const columns = COLUMN_REGISTRY[tableKey] ?? [];
	return fixedCount + columns.filter((column) => eligible(column.key) && isColumnDisplayed(tableKey, column.key)).length;
}

function columnsMenuMarkup(tableKey) {
	const columns = COLUMN_REGISTRY[tableKey] ?? [];
	if (columns.length === 0) return "";
	const items = columns
		.map(
			(column) =>
				`<label class="columns-menu-item"><input type="checkbox" data-column-toggle="${tableKey}:${column.key}"${isColumnVisible(tableKey, column.key) ? " checked" : ""}> ${escapeHtml(column.label)}</label>`,
		)
		.join("");
	return `<details class="columns-menu-details"><summary class="button secondary compact">Columns</summary><div class="columns-menu">${items}</div></details>`;
}

export function insertColumnsMenus(anchors) {
	for (const [tableKey, containerId] of Object.entries(anchors)) {
		const markup = columnsMenuMarkup(tableKey);
		if (!markup) continue;
		byId(containerId)?.insertAdjacentHTML("afterbegin", markup);
	}
	for (const tableKey of Object.keys(anchors)) applyColumnVisibility(tableKey);
}

export function bindColumnsMenus() {
	document.addEventListener("change", (event) => {
		const target = event.target;
		if (!(target instanceof HTMLInputElement) || !target.dataset.columnToggle) return;
		const [tableKey, columnKey] = target.dataset.columnToggle.split(":");
		setColumnVisible(tableKey, columnKey, target.checked);
	});
	document.addEventListener("click", (event) => {
		for (const details of document.querySelectorAll("details.columns-menu-details[open]")) {
			if (!details.contains(event.target)) details.removeAttribute("open");
		}
	});
}

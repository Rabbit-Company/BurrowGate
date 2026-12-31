import { byId, escapeHtml } from "../admin-shared.js";
import { loadBandwidth } from "./bandwidth.js";
import { renderActive } from "./connections.js";
import { loadStreamRules } from "./rules.js";
import { loadEvents } from "./traffic-log.js";
import { store } from "./store.js";

const COLUMN_VISIBILITY_STORAGE_KEY = "burrowgate.streams-admin.column-visibility";

const COLUMN_REGISTRY = {
	connections: [
		{ key: "stream", label: "Stream", defaultVisible: false },
		{ key: "country", label: "Country" },
		{ key: "asn", label: "ASN" },
		{ key: "privacy", label: "Network type", defaultVisible: false },
		{ key: "connected", label: "Connected" },
		{ key: "lastActivity", label: "Last activity" },
		{ key: "toOrigin", label: "To origin" },
		{ key: "toClient", label: "To client" },
	],
	events: [
		{ key: "stream", label: "Stream", defaultVisible: false },
		{ key: "country", label: "Country" },
		{ key: "asn", label: "ASN" },
		{ key: "privacy", label: "Network type", defaultVisible: false },
		{ key: "event", label: "Event" },
		{ key: "reason", label: "Reason" },
		{ key: "rule", label: "Rule" },
		{ key: "toOrigin", label: "To origin" },
		{ key: "toClient", label: "To client" },
		{ key: "connectionId", label: "Connection ID", defaultVisible: false },
	],
	bandwidth: [
		{ key: "country", label: "Country" },
		{ key: "toOrigin", label: "To origin" },
		{ key: "toClient", label: "To client" },
		{ key: "total", label: "Total" },
	],
	rules: [
		{ key: "reason", label: "Reason" },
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
	return !((tableKey === "connections" || tableKey === "events") && columnKey === "stream" && store.selectedStreamId);
}

export function isColumnDisplayed(tableKey, columnKey) {
	return isColumnApplicable(tableKey, columnKey) && isColumnVisible(tableKey, columnKey);
}

const TABLE_RELOADERS = {
	connections: () => renderActive(store.activeConnections),
	events: () => loadEvents(),
	bandwidth: () => loadBandwidth(),
	rules: () => loadStreamRules(),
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
			if (!applicable) toggle.closest("label")?.setAttribute("title", "Available when All streams is selected");
		}
		const visible = isColumnDisplayed(tableKey, column.key);
		document.querySelectorAll(`[data-column="${tableKey}:${column.key}"]`).forEach((element) => element.classList.toggle("hidden", !visible));
	}
}

export function visibleColumnCount(tableKey, fixedCount) {
	const columns = COLUMN_REGISTRY[tableKey] ?? [];
	return fixedCount + columns.filter((column) => isColumnDisplayed(tableKey, column.key)).length;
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

import { byId } from "../admin-shared.js";
import { store } from "./store.js";

export const tableState = {
	connections: { page: 1, pageSize: 50, sortBy: "connectedAt", sortDirection: "desc" },
	events: { sortBy: "created_at", sortDirection: "desc" },
	bandwidth: { sortBy: "total_bytes", sortDirection: "desc" },
	rules: { page: 1, pageSize: 50, sortBy: "created_at", sortDirection: "desc" },
	auditLog: { page: 1, pageSize: 50, sortBy: "created_at", sortDirection: "desc" },
};

export function updateSortIndicators(panelId, state) {
	document.querySelectorAll(`#${panelId} .sort-button`).forEach((button) => {
		const selected = button.dataset.sort === state.sortBy;
		button.classList.toggle("selected", selected);
		button.querySelector("span").textContent = selected ? (state.sortDirection === "asc" ? "↑" : "↓") : "";
	});
}

export function updatePagination(prefix, result, load) {
	byId(`${prefix}Summary`).textContent = result.total
		? `${(result.page - 1) * result.pageSize + 1}-${Math.min(result.page * result.pageSize, result.total)} of ${result.total}`
		: "No records";
	byId(`${prefix}Page`).textContent = `Page ${result.page} of ${result.totalPages}`;
	byId(`${prefix}Previous`).disabled = result.page <= 1;
	byId(`${prefix}Next`).disabled = result.page >= result.totalPages;
	const step = (delta) => {
		if (prefix === "events") store.eventPage += delta;
		else if (prefix === "bandwidth") store.bandwidthPage += delta;
		else if (prefix === "connections") tableState.connections.page += delta;
		else if (prefix === "auditLog") tableState.auditLog.page += delta;
		else tableState.rules.page += delta;
		void load();
	};
	byId(`${prefix}Previous`).onclick = () => step(-1);
	byId(`${prefix}Next`).onclick = () => step(1);
}

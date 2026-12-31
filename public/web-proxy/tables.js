import { byId } from "../admin-shared.js";
import { formatNumber } from "./format.js";

export const tableState = {
	traffic: { page: 1, pageSize: 50, sortBy: "created_at", sortDirection: "desc" },
	bandwidth: { page: 1, pageSize: 50, sortBy: "client_total_bytes", sortDirection: "desc" },
	sessions: { page: 1, pageSize: 50, sortBy: "last_seen_at", sortDirection: "desc" },
	rules: { page: 1, pageSize: 50, sortBy: "created_at", sortDirection: "desc" },
	auditLog: { page: 1, pageSize: 50, sortBy: "created_at", sortDirection: "desc" },
};

export function updatePagination(prefix, result, load) {
	byId(`${prefix}Summary`).textContent =
		result.total === 0
			? "No records"
			: `${formatNumber((result.page - 1) * result.pageSize + 1)}-${formatNumber(Math.min(result.page * result.pageSize, result.total))} of ${formatNumber(result.total)}`;
	byId(`${prefix}Page`).textContent = `Page ${formatNumber(result.page)} of ${formatNumber(result.totalPages)}`;
	const previous = byId(`${prefix}Previous`);
	const next = byId(`${prefix}Next`);
	previous.disabled = result.page <= 1;
	next.disabled = result.page >= result.totalPages;
	previous.onclick = () => {
		if (result.page <= 1) return;
		tableState[prefix === "events" ? "traffic" : prefix].page = result.page - 1;
		void load();
	};
	next.onclick = () => {
		if (result.page >= result.totalPages) return;
		tableState[prefix === "events" ? "traffic" : prefix].page = result.page + 1;
		void load();
	};
}

export function updateSortIndicators(panelId, state) {
	document.querySelectorAll(`#${panelId} .sort-button`).forEach((button) => {
		const indicator = button.querySelector("span");
		button.classList.toggle("selected", button.dataset.sort === state.sortBy);
		indicator.textContent = button.dataset.sort === state.sortBy ? (state.sortDirection === "asc" ? "\u2191" : "\u2193") : "";
	});
}

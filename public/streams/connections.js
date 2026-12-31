import { byId, escapeHtml } from "../admin-shared.js";
import { api, debounce } from "./api.js";
import { asnBadge, countryBadge, networkPrivacyBadge, streamCell } from "./badges.js";
import { applyColumnVisibility, isColumnDisplayed, isColumnVisible, visibleColumnCount } from "./columns.js";
import { formatBytes, formatDate, formatDuration, formatNumber } from "./format.js";
import { countryDisplayName, renderGeoMap } from "./geo.js";
import { renderStreams } from "./streams.js";
import { tableState, updatePagination, updateSortIndicators } from "./tables.js";
import { store } from "./store.js";

function filteredActive(items) {
	const search = byId("connectionsSearch").value.trim().toLowerCase();
	const protocol = byId("connectionsProtocol").value;
	const country = byId("connectionsCountry").value.trim().toUpperCase();
	const asn = Number(byId("connectionsAsn").value);
	return items.filter(
		(item) =>
			(!store.selectedStreamId || item.streamId === store.selectedStreamId) &&
			(!search || item.clientIp?.toLowerCase().includes(search) || item.username?.toLowerCase().includes(search)) &&
			(!protocol || item.protocol === protocol) &&
			(!country || String(item.countryCode || "").toUpperCase() === country) &&
			(!Number.isInteger(asn) || asn <= 0 || Number(item.asn) === asn),
	);
}

function compareValues(left, right, key) {
	const leftValue = left[key] ?? "";
	const rightValue = right[key] ?? "";
	if (typeof leftValue === "number" || typeof rightValue === "number") return Number(leftValue) - Number(rightValue);
	return String(leftValue).localeCompare(String(rightValue), undefined, { numeric: true, sensitivity: "base" });
}

function activeCountries(items) {
	const counts = new Map();
	for (const item of filteredActive(items)) {
		const code = String(item.countryCode || "ZZ").toUpperCase();
		counts.set(code, (counts.get(code) ?? 0) + 1);
	}
	return [...counts].map(([countryCode, count]) => ({ countryCode, count }));
}

function connectionsColumnCount() {
	return visibleColumnCount("connections", 3);
}

export function renderActive(items) {
	store.activeConnections = items;
	applyColumnVisibility("connections");
	const state = tableState.connections;
	const multiplier = state.sortDirection === "asc" ? 1 : -1;
	const filtered = [...filteredActive(items)].sort((left, right) => compareValues(left, right, state.sortBy) * multiplier);
	updateSortIndicators("panel-connections", state);
	byId("activeTcp").textContent = formatNumber(filtered.filter((item) => item.protocol === "tcp").length);
	byId("activeUdp").textContent = formatNumber(filtered.filter((item) => item.protocol === "udp").length);
	store.geoData.active = activeCountries(items);
	if (byId("geoMetricMode").value === "active") renderGeoMap();
	const total = filtered.length;
	const totalPages = Math.max(1, Math.ceil(total / state.pageSize));
	state.page = Math.min(Math.max(state.page, 1), totalPages);
	const pageItems = filtered.slice((state.page - 1) * state.pageSize, state.page * state.pageSize);
	byId("activeConnections").innerHTML = pageItems.length
		? pageItems
				.map(
					(item) => `<tr>
          <td><span class="badge info">${item.protocol.toUpperCase()}</span></td>
          <td><code>${item.incomingPort}</code></td>
          <td class="ip-cell"><code title="${escapeHtml(`${item.clientIp} (${countryDisplayName(item.countryCode || "ZZ")})`)}">${escapeHtml(item.clientIp)}:${item.clientPort}</code>${item.username ? `<span class="cell-subtext">${escapeHtml(item.username)}</span>` : ""}</td>
          ${isColumnDisplayed("connections", "stream") ? `<td>${streamCell(item.streamId)}</td>` : ""}
          ${isColumnVisible("connections", "country") ? `<td>${countryBadge(item.countryCode)}</td>` : ""}
          ${isColumnVisible("connections", "asn") ? `<td>${asnBadge(item.asn, item.asnOrg)}</td>` : ""}
          ${isColumnVisible("connections", "privacy") ? `<td>${networkPrivacyBadge(item.networkPrivacy)}</td>` : ""}
          ${isColumnVisible("connections", "connected") ? `<td title="${escapeHtml(formatDate(item.connectedAt))}">${formatDuration(item.connectedAt)}</td>` : ""}
          ${isColumnVisible("connections", "lastActivity") ? `<td>${escapeHtml(formatDate(item.lastActivityAt))}</td>` : ""}
          ${isColumnVisible("connections", "toOrigin") ? `<td>${formatBytes(item.clientToUpstreamBytes)}</td>` : ""}
          ${isColumnVisible("connections", "toClient") ? `<td>${formatBytes(item.upstreamToClientBytes)}</td>` : ""}
        </tr>`,
				)
				.join("")
		: `<tr><td colspan="${connectionsColumnCount()}" class="empty-cell">No active connections or UDP peers.</td></tr>`;
	updatePagination("connections", { page: state.page, pageSize: state.pageSize, total, totalPages }, () => renderActive(store.activeConnections));
}

export async function loadConnections() {
	const result = await api("/streams/active");
	store.statuses = result.statuses;
	renderActive(result.items);
	renderStreams();
}

export function bindConnectionsActions() {
	byId("refreshConnections").addEventListener("click", () => void loadConnections());
	byId("connectionsPageSize").addEventListener("change", () => {
		tableState.connections.pageSize = Number(byId("connectionsPageSize").value);
		tableState.connections.page = 1;
		renderActive(store.activeConnections);
	});
	for (const id of ["connectionsProtocol", "connectionsCountry"])
		byId(id).addEventListener("change", () => {
			tableState.connections.page = 1;
			renderActive(store.activeConnections);
		});
	for (const id of ["connectionsSearch", "connectionsAsn"])
		byId(id).addEventListener(
			"input",
			debounce(() => {
				tableState.connections.page = 1;
				renderActive(store.activeConnections);
			}),
		);
}

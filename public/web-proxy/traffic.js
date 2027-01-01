import { byId, escapeHtml, reportSearch, runWithButton, setTableError, setTableLoading } from "../admin-shared.js";
import { api, debounce, queryString } from "./api.js";
import { appSecBadge, asnBadge, countryBadge, crowdSecBadge, decisionClass, networkPrivacyBadge, refererLabel, statusClass, websiteCell } from "./badges.js";
import { applyColumnVisibility, isColumnDisplayed, isColumnVisible, visibleColumnCount } from "./columns.js";
import { rangeQuery } from "./date-range.js";
import { formatDate, formatDuration, truncate } from "./format.js";
import { countryDisplayName } from "./geo.js";
import { markUpdated } from "./main.js";
import { loadMetrics } from "./metrics.js";
import { loadOverview } from "./overview.js";
import { openRequestDetail } from "./request-detail.js";
import { tableState, updatePagination, updateSortIndicators } from "./tables.js";
import { store } from "./store.js";

let trafficHasMultipleOrigins = false;

let trafficRequestId = 0;

export function setTrafficOriginVisibility(origins = []) {
	store.trafficOrigins = origins;
	trafficHasMultipleOrigins = origins.length > 1;
	byId("eventOriginFilter").classList.toggle("hidden", !trafficHasMultipleOrigins);
	byId("eventOriginColumnHeader").classList.toggle("hidden", !trafficHasMultipleOrigins || !isColumnVisible("traffic", "origin"));
	if (!trafficHasMultipleOrigins) byId("eventOrigin").value = "";
}

function trafficColumnCount() {
	return visibleColumnCount("traffic", 2, (key) => key !== "origin" || trafficHasMultipleOrigins);
}

export async function loadTraffic() {
	const requestId = ++trafficRequestId;
	const state = tableState.traffic;
	applyColumnVisibility("traffic");
	setTableLoading("events", trafficColumnCount());
	updateSortIndicators("panel-traffic", state);
	try {
		const result = await api(
			`/events?${queryString({
				page: state.page,
				pageSize: state.pageSize,
				sortBy: state.sortBy,
				sortDirection: state.sortDirection,
				search: byId("eventSearch").value.trim(),
				decision: byId("eventDecision").value,
				cache: byId("eventCacheStatus").value,
				protection: byId("eventProtectionStatus").value,
				method: byId("eventMethod").value,
				status: byId("eventStatus").value,
				origin: byId("eventOrigin").value,
				country: byId("eventCountry").value,
				asn: byId("eventAsn").value,
				...rangeQuery(),
			})}`,
		);
		if (requestId !== trafficRequestId) return;
		if (result.page > result.totalPages) {
			state.page = result.totalPages;
			return await loadTraffic();
		}
		const originSelect = byId("eventOrigin");
		const selectedOriginId = originSelect.value;
		const origins = result.origins ?? [];
		originSelect.innerHTML = `<option value="">All origins</option>${origins
			.map((origin) => `<option value="${escapeHtml(origin.id)}">${escapeHtml(origin.name)}</option>`)
			.join("")}`;
		setTrafficOriginVisibility(origins);
		if (trafficHasMultipleOrigins && [...originSelect.options].some((option) => option.value === selectedOriginId)) originSelect.value = selectedOriginId;
		if (!trafficHasMultipleOrigins && selectedOriginId) {
			state.page = 1;
			return await loadTraffic();
		}
		byId("events").innerHTML =
			result.items.length === 0
				? `<tr><td colspan="${trafficColumnCount()}" class="empty-cell">No traffic matches these filters.</td></tr>`
				: result.items
						.map(
							(event) => `<tr class="clickable-row" data-event-id="${escapeHtml(event.id)}">
          <td>${formatDate(event.created_at)}</td>
          <td class="ip-cell"><code title="${escapeHtml(`${event.ip} (${countryDisplayName(event.country_code || "ZZ")})`)}">${escapeHtml(event.ip)}</code>${event.access_username || event.origin_username ? `<span class="cell-subtext">${escapeHtml(event.access_username || event.origin_username)}</span>` : ""}</td>
          ${isColumnDisplayed("traffic", "site") ? `<td>${websiteCell(event.site_id)}</td>` : ""}
          ${isColumnVisible("traffic", "country") ? `<td>${countryBadge(event.country_code)}</td>` : ""}
          ${isColumnVisible("traffic", "asn") ? `<td>${asnBadge(event.asn, event.asn_org)}</td>` : ""}
          ${isColumnVisible("traffic", "bot") ? `<td>${event.bot_id ? `<span class="badge ${event.bot_verified ? "ok" : "info"}" title="${escapeHtml(event.bot_category ?? "bot")}${event.bot_verified ? ", matched by User-Agent and verified IP" : ", matched by User-Agent only"}">${escapeHtml(event.bot_name ?? event.bot_id)}</span>` : '<span class="muted">-</span>'}</td>` : ""}
          ${isColumnVisible("traffic", "privacy") ? `<td>${networkPrivacyBadge(event.network_privacy)}</td>` : ""}
          ${isColumnVisible("traffic", "method") ? `<td><span class="method-badge">${escapeHtml(event.method)}</span></td>` : ""}
          ${isColumnVisible("traffic", "path") ? `<td class="path-cell" title="${escapeHtml(event.path)}">${escapeHtml(truncate(event.path))}</td>` : ""}
          ${isColumnVisible("traffic", "referer") ? `<td class="referrer-cell" title="${escapeHtml(event.referer || "No referrer")}">${refererLabel(event.referer_host)}</td>` : ""}
          ${trafficHasMultipleOrigins && isColumnVisible("traffic", "origin") ? `<td title="${escapeHtml(event.origin_id ?? "No origin selected")}">${event.origin_name ? escapeHtml(event.origin_name) : event.origin_id ? `<span class="muted">${escapeHtml(truncate(event.origin_id, 18))}</span>` : "-"}</td>` : ""}
          ${isColumnVisible("traffic", "status") ? `<td><span class="badge ${statusClass(Number(event.status))}">${Number(event.status)}</span></td>` : ""}
          ${isColumnVisible("traffic", "decision") ? `<td><span class="badge ${decisionClass(event.decision)}">${escapeHtml(event.decision)}</span></td>` : ""}
			${isColumnVisible("traffic", "cache") ? `<td>${event.cache_status ? `<span class="badge ${event.cache_status === "hit" ? "ok" : event.cache_status === "miss" ? "warn" : "info"}">${escapeHtml(event.cache_status)}</span>` : '<span class="muted">-</span>'}</td>` : ""}
			${isColumnVisible("traffic", "protection") ? `<td title="${escapeHtml(event.protection_rule_id ?? "No managed rule matched")}">${event.protection_status ? `<span class="badge ${event.protection_status === "blocked" ? "bad" : event.protection_status === "monitored" ? "warn" : "ok"}">${event.protection_status === "monitored" ? "would block" : escapeHtml(event.protection_status)}</span>` : '<span class="muted">-</span>'}${appSecBadge(event.crowdsec)}${crowdSecBadge(event.crowdsec)}</td>` : ""}
          ${isColumnVisible("traffic", "latency") ? `<td>${formatDuration(event.latency_ms)}</td>` : ""}
        </tr>`,
						)
						.join("");
		updatePagination("events", result, loadTraffic);
		reportSearch("eventSearch", result);
	} catch (error) {
		if (requestId !== trafficRequestId) return;
		reportSearch("eventSearch", null, error);
		setTableError("events", trafficColumnCount(), error);
	}
}

export function bindTrafficActions() {
	const trafficSearch = debounce(() => {
		tableState.traffic.page = 1;
		void loadTraffic();
	});
	byId("eventSearch").addEventListener("input", trafficSearch);
	byId("eventAsn").addEventListener("input", trafficSearch);
	for (const id of ["eventDecision", "eventCacheStatus", "eventProtectionStatus", "eventMethod", "eventStatus", "eventOrigin", "eventCountry"]) {
		byId(id).addEventListener("change", () => {
			tableState.traffic.page = 1;
			void loadTraffic();
		});
	}
	byId("eventPageSize").addEventListener("change", () => {
		tableState.traffic.page = 1;
		tableState.traffic.pageSize = Number(byId("eventPageSize").value);
		void loadTraffic();
	});
	byId("refreshTraffic").addEventListener(
		"click",
		(event) =>
			void runWithButton(event.currentTarget, async () => {
				await Promise.all([loadTraffic(), loadOverview(), loadMetrics()]);
				markUpdated("Traffic updated");
			}),
	);
}

export async function handleTrafficClick(event) {
	const eventRow = event.target.closest("tr[data-event-id]");
	if (!eventRow) return false;
	await openRequestDetail(eventRow.dataset.eventId);
	return true;
}

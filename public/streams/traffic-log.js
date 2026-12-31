import { byId, escapeHtml, reportSearch, setTableError } from "../admin-shared.js";
import { api, queryString } from "./api.js";
import { asnBadge, countryBadge, networkPrivacyBadge, streamCell } from "./badges.js";
import { applyColumnVisibility, isColumnDisplayed, isColumnVisible, visibleColumnCount } from "./columns.js";
import { rangeQuery } from "./date-range.js";
import { formatBytes, formatDate } from "./format.js";
import { countryDisplayName } from "./geo.js";
import { tableState, updatePagination, updateSortIndicators } from "./tables.js";
import { store } from "./store.js";

function eventsColumnCount() {
	return visibleColumnCount("events", 4);
}

export async function loadEvents() {
	const state = tableState.events;
	applyColumnVisibility("events");
	byId("streamEvents").innerHTML = `<tr><td colspan="${eventsColumnCount()}" class="empty-cell"><span class="spinner"></span> Loading</td></tr>`;
	let result;
	try {
		result = await api(
			`/streams/events?${queryString({ streamId: store.selectedStreamId, page: store.eventPage, pageSize: store.pageSize, sortBy: state.sortBy, sortDirection: state.sortDirection, search: byId("eventSearch").value.trim(), protocol: byId("eventProtocol").value, eventType: byId("eventType").value, country: byId("eventCountry").value.trim().toUpperCase(), asn: byId("eventAsn").value, ...rangeQuery() })}`,
		);
	} catch (error) {
		reportSearch("eventSearch", null, error);
		setTableError("streamEvents", eventsColumnCount(), error);
		return;
	}
	reportSearch("eventSearch", result);
	updateSortIndicators("panel-events", state);
	byId("streamEvents").innerHTML = result.items.length
		? result.items
				.map(
					(item) => `<tr>
          <td>${escapeHtml(formatDate(item.created_at))}</td>
          <td class="ip-cell"><code title="${item.client_ip ? escapeHtml(`${item.client_ip} (${countryDisplayName(item.country_code || "ZZ")})`) : ""}">${escapeHtml(item.client_ip || "-")}${item.client_port ? `:${item.client_port}` : ""}</code>${item.username ? `<span class="cell-subtext">${escapeHtml(item.username)}</span>` : ""}</td>
          ${isColumnDisplayed("events", "stream") ? `<td>${streamCell(item.stream_id)}</td>` : ""}
          ${isColumnVisible("events", "country") ? `<td>${countryBadge(item.country_code)}</td>` : ""}
          ${isColumnVisible("events", "asn") ? `<td>${asnBadge(item.asn, item.asn_org)}</td>` : ""}
          ${isColumnVisible("events", "privacy") ? `<td>${networkPrivacyBadge(item.network_privacy)}</td>` : ""}
          ${isColumnVisible("events", "event") ? `<td><span class="badge ${item.event_type.includes("error") || item.event_type === "blocked" ? "bad" : item.event_type === "throttled" || item.event_type === "monitored" ? "warn" : item.event_type === "connected" ? "ok" : "info"}">${escapeHtml(item.event_type)}</span></td>` : ""}
          <td class="protocol-column"><span class="protocol-badge">${item.protocol.toUpperCase()}</span></td>
          <td class="port-column"><code>${item.incoming_port}</code></td>
          ${isColumnVisible("events", "reason") ? `<td class="reason-cell" title="${escapeHtml(item.reason || item.error || "")}">${escapeHtml(item.reason || item.error || "-")}</td>` : ""}
          ${isColumnVisible("events", "rule") ? `<td>${item.protection_rule_id ? `<code>${escapeHtml(item.protection_rule_id)}</code>` : "-"}</td>` : ""}
          ${isColumnVisible("events", "toOrigin") ? `<td>${formatBytes(item.client_to_upstream_bytes)}</td>` : ""}
          ${isColumnVisible("events", "toClient") ? `<td>${formatBytes(item.upstream_to_client_bytes)}</td>` : ""}
          ${isColumnVisible("events", "connectionId") ? `<td>${item.connection_id ? `<code>${escapeHtml(item.connection_id)}</code>` : "-"}</td>` : ""}
        </tr>`,
				)
				.join("")
		: `<tr><td colspan="${eventsColumnCount()}" class="empty-cell">No stream events match these filters.</td></tr>`;
	updatePagination("events", result, loadEvents);
	updateEventsColumnVisibility();
}

function updateEventsColumnVisibility() {
	const stream = store.streams.find((item) => item.id === store.selectedStreamId);
	const singleStreamSelected = Boolean(store.selectedStreamId);
	const singleProtocol = singleStreamSelected && stream ? stream.tcpEnabled !== stream.udpEnabled : false;
	const wrap = byId("streamEvents").closest(".table-wrap");
	wrap.classList.toggle("hide-port-column", singleStreamSelected);
	wrap.classList.toggle("hide-protocol-column", singleProtocol);
	byId("eventProtocolFilter").classList.toggle("hidden", singleProtocol);
}

export function bindTrafficLogActions() {
	byId("refreshEvents").addEventListener("click", () => void loadEvents());
}

import { byId, escapeHtml, reportSearch, setTableError } from "../admin-shared.js";
import { api, queryString } from "./api.js";
import { countryBadge } from "./badges.js";
import { isColumnVisible, visibleColumnCount } from "./columns.js";
import { rangeQuery } from "./date-range.js";
import { formatBytes } from "./format.js";
import { countryDisplayName } from "./geo.js";
import { tableState, updatePagination, updateSortIndicators } from "./tables.js";
import { store } from "./store.js";

function streamsBandwidthColumnCount() {
	return visibleColumnCount("bandwidth", 2);
}

export async function loadBandwidth() {
	const state = tableState.bandwidth;
	byId("streamBandwidth").innerHTML = `<tr><td colspan="${streamsBandwidthColumnCount()}" class="empty-cell"><span class="spinner"></span> Loading</td></tr>`;
	let result;
	try {
		result = await api(
			`/streams/bandwidth?${queryString({ streamId: store.selectedStreamId, page: store.bandwidthPage, pageSize: store.pageSize, sortBy: state.sortBy, sortDirection: state.sortDirection, search: byId("bandwidthSearch").value.trim(), protocol: byId("bandwidthProtocol").value, country: byId("bandwidthCountry").value.trim().toUpperCase(), ...rangeQuery() })}`,
		);
	} catch (error) {
		reportSearch("bandwidthSearch", null, error);
		setTableError("streamBandwidth", streamsBandwidthColumnCount(), error);
		return;
	}
	reportSearch("bandwidthSearch", result);
	updateSortIndicators("panel-bandwidth", state);
	byId("streamBandwidth").innerHTML = result.items.length
		? result.items
				.map(
					(item) => `<tr>
          <td class="ip-cell"><code title="${escapeHtml(`${item.ip} (${countryDisplayName(item.country_code || "ZZ")})`)}">${escapeHtml(item.ip)}</code></td>
          ${isColumnVisible("bandwidth", "country") ? `<td>${countryBadge(item.country_code)}</td>` : ""}
          <td class="port-column"><code>${item.incoming_port}</code></td>
          ${isColumnVisible("bandwidth", "toOrigin") ? `<td>${formatBytes(item.client_to_upstream_bytes)}</td>` : ""}
          ${isColumnVisible("bandwidth", "toClient") ? `<td>${formatBytes(item.upstream_to_client_bytes)}</td>` : ""}
          ${isColumnVisible("bandwidth", "total") ? `<td><strong>${formatBytes(item.total_bytes)}</strong></td>` : ""}
        </tr>`,
				)
				.join("")
		: `<tr><td colspan="${streamsBandwidthColumnCount()}" class="empty-cell">No stream bandwidth matches these filters.</td></tr>`;
	updatePagination("bandwidth", result, loadBandwidth);
	updateBandwidthColumnVisibility();
}

function updateBandwidthColumnVisibility() {
	const wrap = byId("streamBandwidth").closest(".table-wrap");
	wrap.classList.toggle("hide-port-column", Boolean(store.selectedStreamId));
}

export function bindBandwidthActions() {
	byId("refreshBandwidth").addEventListener("click", () => void loadBandwidth());
}

import { byId, escapeHtml, reportSearch, runWithButton, setTableError, setTableLoading, showToast } from "../admin-shared.js";
import { confirmAction } from "../ui/confirm.js";
import { api, debounce, queryString } from "./api.js";
import { countryBadge } from "./badges.js";
import { isColumnVisible, visibleColumnCount } from "./columns.js";
import { rangeQuery } from "./date-range.js";
import { formatBytes } from "./format.js";
import { countryDisplayName, refreshGeoAndReferrers } from "./geo.js";
import { markUpdated } from "./main.js";
import { loadMetrics } from "./metrics.js";
import { loadOverview } from "./overview.js";
import { tableState, updatePagination, updateSortIndicators } from "./tables.js";

function bandwidthColumnCount() {
	return visibleColumnCount("bandwidth", 2);
}

export async function loadBandwidth() {
	const state = tableState.bandwidth;
	setTableLoading("bandwidthIps", bandwidthColumnCount());
	updateSortIndicators("panel-bandwidth", state);
	try {
		const result = await api(
			`/bandwidth?${queryString({
				page: state.page,
				pageSize: state.pageSize,
				sortBy: state.sortBy,
				sortDirection: state.sortDirection,
				search: byId("bandwidthSearch").value.trim(),
				protocol: byId("bandwidthProtocol").value,
				country: byId("bandwidthCountry").value,
				...rangeQuery(),
			})}`,
		);
		if (result.page > result.totalPages) {
			state.page = result.totalPages;
			return await loadBandwidth();
		}
		byId("bandwidthIps").innerHTML =
			result.items.length === 0
				? `<tr><td colspan="${bandwidthColumnCount()}" class="empty-cell">No client bandwidth matches these filters.</td></tr>`
				: result.items
						.map(
							(item) => `<tr>
          <td class="ip-cell"><code title="${escapeHtml(`${item.ip} (${countryDisplayName(item.country_code || "ZZ")})`)}">${escapeHtml(item.ip)}</code></td>
          ${isColumnVisible("bandwidth", "country") ? `<td>${countryBadge(item.country_code)}</td>` : ""}
          ${isColumnVisible("bandwidth", "toClient") ? `<td>${formatBytes(item.client_sent_bytes)}</td>` : ""}
          ${isColumnVisible("bandwidth", "fromClient") ? `<td>${formatBytes(item.client_received_bytes)}</td>` : ""}
          ${isColumnVisible("bandwidth", "fromOrigin") ? `<td>${formatBytes(item.upstream_received_bytes)}</td>` : ""}
          ${isColumnVisible("bandwidth", "toOrigin") ? `<td>${formatBytes(item.upstream_sent_bytes)}</td>` : ""}
          ${isColumnVisible("bandwidth", "clientTotal") ? `<td><strong>${formatBytes(item.client_total_bytes)}</strong></td>` : ""}
          ${isColumnVisible("bandwidth", "upstreamTotal") ? `<td>${formatBytes(item.upstream_total_bytes)}</td>` : ""}
          <td><button class="button danger compact" type="button" data-bandwidth-block="${escapeHtml(item.ip)}">Block IP</button></td>
        </tr>`,
						)
						.join("");
		updatePagination("bandwidth", result, loadBandwidth);
		reportSearch("bandwidthSearch", result);
	} catch (error) {
		reportSearch("bandwidthSearch", null, error);
		setTableError("bandwidthIps", bandwidthColumnCount(), error);
	}
}

export function bindBandwidthActions() {
	const bandwidthSearch = debounce(() => {
		tableState.bandwidth.page = 1;
		void loadBandwidth();
	});
	byId("bandwidthSearch").addEventListener("input", bandwidthSearch);
	for (const id of ["bandwidthProtocol", "bandwidthCountry"]) {
		byId(id).addEventListener("change", () => {
			tableState.bandwidth.page = 1;
			void loadBandwidth();
		});
	}
	byId("bandwidthPageSize").addEventListener("change", () => {
		tableState.bandwidth.page = 1;
		tableState.bandwidth.pageSize = Number(byId("bandwidthPageSize").value);
		void loadBandwidth();
	});
	byId("refreshBandwidth").addEventListener(
		"click",
		(event) =>
			void runWithButton(event.currentTarget, async () => {
				await Promise.all([loadBandwidth(), loadMetrics(), refreshGeoAndReferrers()]);
				markUpdated("Bandwidth updated");
			}),
	);
}

export async function handleBandwidthClick(event) {
	const bandwidthBlockButton = event.target.closest("button[data-bandwidth-block]");
	if (bandwidthBlockButton) {
		const ip = bandwidthBlockButton.dataset.bandwidthBlock;
		if (!(await confirmAction(`Block ${ip} from the selected site?`))) return true;
		bandwidthBlockButton.disabled = true;
		try {
			await api("/rules", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ networkCidr: ip, action: "block", reason: "Blocked from bandwidth monitor", expiresAt: null }),
			});
			showToast(`${ip} is now blocked for this site.`);
			await Promise.all([loadOverview(), loadMetrics()]);
		} catch (error) {
			bandwidthBlockButton.disabled = false;
			showToast(error.message, "bad");
		}
		return true;
	}
	return false;
}

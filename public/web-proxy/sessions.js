import { byId, escapeHtml, reportSearch, runWithButton, setTableError, setTableLoading, showToast } from "../admin-shared.js";
import { confirmAction } from "../ui/confirm.js";
import { api, debounce, queryString } from "./api.js";
import { asnBadge, countryBadge } from "./badges.js";
import { isColumnVisible, visibleColumnCount } from "./columns.js";
import { rangeQuery } from "./date-range.js";
import { formatDate, formatNumber, truncate } from "./format.js";
import { countryDisplayName } from "./geo.js";
import { markUpdated } from "./main.js";
import { loadMetrics } from "./metrics.js";
import { loadOverview } from "./overview.js";
import { tableState, updatePagination, updateSortIndicators } from "./tables.js";

function sessionState(session) {
	if (session.revoked_at !== null) return "revoked";
	if (Number(session.expires_at) <= Date.now()) return "expired";
	return "active";
}

function sessionsColumnCount() {
	return visibleColumnCount("sessions", 4);
}

export async function loadSessions() {
	const state = tableState.sessions;
	setTableLoading("sessions", sessionsColumnCount());
	updateSortIndicators("panel-sessions", state);
	try {
		const result = await api(
			`/sessions?${queryString({
				page: state.page,
				pageSize: state.pageSize,
				sortBy: state.sortBy,
				sortDirection: state.sortDirection,
				search: byId("sessionSearch").value.trim(),
				state: byId("sessionState").value,
				country: byId("sessionCountry").value,
				asn: byId("sessionAsn").value,
				...rangeQuery(),
			})}`,
		);
		if (result.page > result.totalPages) {
			state.page = result.totalPages;
			return await loadSessions();
		}
		byId("sessions").innerHTML =
			result.items.length === 0
				? `<tr><td colspan="${sessionsColumnCount()}" class="empty-cell">No sessions match these filters.</td></tr>`
				: result.items
						.map((session) => {
							const currentState = sessionState(session);
							return `<tr class="session-row ${currentState}">
          <td><span class="badge ${currentState === "active" ? "ok" : currentState === "expired" ? "warn" : "bad"}">${currentState}</span></td>
          <td><code title="${escapeHtml(session.id)}">${escapeHtml(truncate(session.id, 24))}</code>${session.access_username ? `<span class="cell-subtext">${escapeHtml(session.access_username)}</span>` : ""}</td>
          <td class="ip-cell"><code title="${escapeHtml(`${session.last_ip} (${countryDisplayName(session.country_code || "ZZ")})`)}">${escapeHtml(session.last_ip)}</code></td>
          ${isColumnVisible("sessions", "country") ? `<td>${countryBadge(session.country_code)}</td>` : ""}
          ${isColumnVisible("sessions", "asn") ? `<td>${asnBadge(session.asn, session.asn_org)}</td>` : ""}
          ${isColumnVisible("sessions", "created") ? `<td>${formatDate(session.created_at)}</td>` : ""}
          ${isColumnVisible("sessions", "lastSeen") ? `<td>${formatDate(session.last_seen_at)}</td>` : ""}
          ${isColumnVisible("sessions", "expires") ? `<td>${formatDate(session.expires_at)}</td>` : ""}
          ${isColumnVisible("sessions", "requests") ? `<td>${formatNumber(session.request_count)}</td>` : ""}
          <td>${currentState === "active" ? `<button class="button danger compact" data-session-id="${escapeHtml(session.id)}">Revoke</button>` : "-"}</td>
        </tr>`;
						})
						.join("");
		updatePagination("sessions", result, loadSessions);
		reportSearch("sessionSearch", result);
	} catch (error) {
		reportSearch("sessionSearch", null, error);
		setTableError("sessions", sessionsColumnCount(), error);
	}
}

export function bindSessionsActions() {
	const sessionSearch = debounce(() => {
		tableState.sessions.page = 1;
		void loadSessions();
	});
	byId("sessionSearch").addEventListener("input", sessionSearch);
	byId("sessionAsn").addEventListener("input", sessionSearch);
	for (const id of ["sessionState", "sessionCountry"])
		byId(id).addEventListener("change", () => {
			tableState.sessions.page = 1;
			void loadSessions();
		});
	byId("sessionPageSize").addEventListener("change", () => {
		tableState.sessions.page = 1;
		tableState.sessions.pageSize = Number(byId("sessionPageSize").value);
		void loadSessions();
	});
	byId("refreshSessions").addEventListener(
		"click",
		(event) =>
			void runWithButton(event.currentTarget, async () => {
				await Promise.all([loadSessions(), loadOverview(), loadMetrics()]);
				markUpdated("Sessions updated");
			}),
	);
}

export async function handleSessionsClick(event) {
	const sessionButton = event.target.closest("button[data-session-id]");
	if (sessionButton) {
		if (!(await confirmAction("Revoke this access session immediately?"))) return true;
		sessionButton.disabled = true;
		try {
			await api(`/sessions/${encodeURIComponent(sessionButton.dataset.sessionId)}/revoke`, { method: "POST" });
			showToast("Session revoked.");
			await Promise.all([loadSessions(), loadOverview(), loadMetrics()]);
		} catch (error) {
			sessionButton.disabled = false;
			showToast(error.message, "bad");
		}
		return true;
	}
	return false;
}

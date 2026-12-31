import { byId, escapeHtml, filterButtons, reportSearch, runWithButton, setTableError, setTableLoading } from "../admin-shared.js";
import { confirmAction } from "../ui/confirm.js";
import { api, debounce, queryString } from "./api.js";
import { appSecBadge, asnBadge, countryBadge, crowdSecBadge, decisionClass, networkPrivacyBadge, refererLabel, statusClass, websiteCell } from "./badges.js";
import { applyColumnVisibility, isColumnDisplayed, isColumnVisible, visibleColumnCount } from "./columns.js";
import { rangeQuery } from "./date-range.js";
import { formatDate, formatDuration, truncate } from "./format.js";
import { countryDisplayName } from "./geo.js";
import { parseHeaderAssignments } from "./http-policy.js";
import { markUpdated } from "./main.js";
import { loadMetrics } from "./metrics.js";
import { openModal } from "./modals.js";
import { loadOverview } from "./overview.js";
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

function bodySection(label, body, truncated, contentType) {
	if (body === null || body === undefined) {
		return `<div class="event-detail-body"><h3>${label}</h3><p class="muted">No ${label.toLowerCase()} was captured for this request. Body capture may be disabled, expired, or the content type isn't text-based.</p></div>`;
	}
	return `<div class="event-detail-body"><h3>${label}${truncated ? ' <span class="badge warn">truncated</span>' : ""}</h3>${
		contentType ? `<p class="muted">${escapeHtml(contentType)}</p>` : ""
	}<pre class="event-detail-pre">${escapeHtml(body)}</pre></div>`;
}

function parseCapturedHeadersJson(json) {
	if (!json) return [];
	try {
		const parsed = JSON.parse(json);
		return Array.isArray(parsed) ? parsed.filter((entry) => Array.isArray(entry) && entry.length === 2) : [];
	} catch {
		return [];
	}
}

function headersSection(label, headersJson, truncated) {
	const entries = parseCapturedHeadersJson(headersJson);
	if (entries.length === 0) {
		return `<div class="event-detail-body"><h3>${label}</h3><p class="muted">No ${label.toLowerCase()} were captured for this request. Header capture may be disabled or expired.</p></div>`;
	}
	const rows = entries
		.map(
			([name, value]) =>
				`<tr><td>${escapeHtml(name)}</td><td>${value === "[redacted]" ? '<span class="badge warn">redacted</span>' : escapeHtml(value)}</td></tr>`,
		)
		.join("");
	return `<div class="event-detail-body"><h3>${label}${truncated ? ' <span class="badge warn">truncated</span>' : ""}</h3><table class="event-detail-headers"><tbody>${rows}</tbody></table></div>`;
}

function resendPanel(event) {
	const method = event.method.toUpperCase();
	const requestHeaders = parseCapturedHeadersJson(event.request_headers);
	const headerFields = requestHeaders
		.map(([name, value]) => {
			const redacted = value === "[redacted]";
			return `<label class="resend-header-row"><span>${escapeHtml(name)}</span><input class="input" data-header-name="${escapeHtml(name)}" value="${
				redacted ? "" : escapeHtml(value)
			}" placeholder="${redacted ? "Redacted, enter a value to send" : ""}"></label>`;
		})
		.join("");
	return `<div class="event-detail-body">
    <h3>Resend</h3>
    <p class="muted">Replays this request back through BurrowGate with the headers and body below. Redacted headers are left blank and must be filled in.</p>
    ${requestHeaders.length ? `<div class="site-form-grid">${headerFields}</div>` : '<p class="muted">No request headers were captured to resend.</p>'}
    <div class="small-top-margin"><label><span>Additional / override headers</span><textarea id="resendExtraHeaders" class="input code-input compact-code-input" rows="3" spellcheck="false" placeholder="Content-Type: application/json"></textarea><small class="muted">One <code>Name: value</code> rule per line. Not needed if the header is already listed above.</small></label></div>
    <div class="small-top-margin"><label><span>Body</span><textarea id="resendBody" class="input code-input compact-code-input" rows="4">${escapeHtml(event.request_body ?? "")}</textarea></label></div>
    <button class="small-top-margin button${["GET", "HEAD"].includes(method) ? "" : " danger"}" type="button" data-resend-event="${escapeHtml(event.id)}" data-method="${escapeHtml(method)}">Resend ${escapeHtml(method)} request</button>
    <div id="resendResult"></div>
  </div>`;
}

const HOP_NOT_FOLLOWED_LABELS = {
	"redirect-limit": "redirect limit reached, not followed",
	"off-site": "points to a different host, not followed",
	"unparseable-location": "invalid location, not followed",
	"no-location": "redirect had no location header",
};

function hopChainSection(hops) {
	if (!hops || hops.length <= 1) return "";
	const rows = hops
		.map((hop, index) => {
			const note = !hop.followed && hop.notFollowedReason ? HOP_NOT_FOLLOWED_LABELS[hop.notFollowedReason] : "";
			return `<tr><td>Hop ${index + 1}${index === hops.length - 1 ? " (final)" : ""}<br><span class="muted">${escapeHtml(hop.method)} ${escapeHtml(hop.path)}</span></td><td><span class="badge ${statusClass(hop.status)}">${hop.status}</span>${
				hop.location ? `<br><span class="muted">${escapeHtml(hop.location)}</span>` : ""
			}${note ? `<br><span class="badge warn">${escapeHtml(note)}</span>` : ""}</td></tr>`;
		})
		.join("");
	return `<div class="event-detail-body"><h3>Redirect chain</h3><table class="event-detail-headers"><tbody>${rows}</tbody></table></div>`;
}

function renderResendResult(result) {
	const headerRows = result.headers.map(([name, value]) => `<tr><td>${escapeHtml(name)}</td><td>${escapeHtml(value)}</td></tr>`).join("");
	return `${hopChainSection(result.hops)}
  <div class="event-detail-body">
    <h3>Response <span class="badge ${statusClass(result.status)}">${result.status}</span></h3>
    <table class="event-detail-headers"><tbody>${headerRows}</tbody></table>
    <pre class="event-detail-pre">${escapeHtml(result.body)}${result.bodyTruncated ? "\n(truncated)" : ""}</pre>
  </div>`;
}

function severityBadgeClass(severity) {
	return severity === "critical" || severity === "high" ? "bad" : severity === "medium" ? "warn" : "info";
}

function protectionMatchesSection(matches) {
	if (!matches || matches.length === 0) return "";
	const rows = matches
		.map(
			(match) =>
				`<tr><td>${escapeHtml(match.ruleId ?? "-")}<br><span class="muted">${escapeHtml(match.title ?? "")}</span></td><td>${escapeHtml(match.category ?? "-")}</td><td><span class="badge ${severityBadgeClass(match.severity)}">${escapeHtml(match.severity ?? "-")}</span></td><td>${escapeHtml(match.location ?? "-")}</td></tr>`,
		)
		.join("");
	return `<div class="event-detail-body"><h3>Managed protection matches</h3><table class="event-detail-headers"><tbody>${rows}</tbody></table></div>`;
}

function renderEventDetail(event) {
	const rows = [
		["Request ID", escapeHtml(event.id)],
		["Time", escapeHtml(formatDate(event.created_at))],
		["Method", escapeHtml(event.method), ["method", event.method]],
		["Path", escapeHtml(event.path), ["path", event.path]],
		["Status", String(event.status), ["status", event.status]],
		["Decision", escapeHtml(event.decision), ["decision", event.decision]],
		["IP", escapeHtml(`${event.ip} (${countryDisplayName(event.country_code || "ZZ")})`), ["ip", event.ip]],
		["Country", escapeHtml(countryDisplayName(event.country_code || "ZZ")), ["country", event.country_code || "ZZ"]],
		["ASN", asnBadge(event.asn, event.asn_org), event.asn ? ["asn", event.asn] : null],
		[
			"Bot",
			event.bot_id
				? `${escapeHtml(event.bot_name ?? event.bot_id)} <span class="badge ${event.bot_verified ? "ok" : "info"}">${event.bot_verified ? "User-Agent + verified IP" : "User-Agent only"}</span>`
				: "-",
			["bot", event.bot_name ?? event.bot_id],
		],
		["Network type", networkPrivacyBadge(event.network_privacy)],
		["Session", event.session_id ? escapeHtml(event.session_id) : "-", ["session", event.session_id]],
		["User", event.access_username ? escapeHtml(event.access_username) : "-", ["access_user", event.access_username]],
		["Origin user", event.origin_username ? escapeHtml(event.origin_username) : "-", ["origin_user", event.origin_username]],
		[
			"Origin",
			event.origin_name ? escapeHtml(event.origin_name) : event.origin_id ? escapeHtml(event.origin_id) : "-",
			event.origin_id ? ["origin", event.origin_id] : null,
		],
		["Cache", event.cache_status ? escapeHtml(event.cache_status) : "-", ["cache", event.cache_status]],
		["Protection", event.protection_status ? escapeHtml(event.protection_status) : "-", ["protection", event.protection_status]],
		["CrowdSec decision", crowdSecBadge(event.crowdsec) || "-"],
		["CrowdSec scenario", event.crowdsec?.scenario ? escapeHtml(event.crowdsec.scenario) : "-"],
		["AppSec", appSecBadge(event.crowdsec) || "-"],
		["Protection rule", event.protection_rule_id ? escapeHtml(event.protection_rule_id) : "-", ["rule", event.protection_rule_id]],
		["Protection category", event.protection_category ? escapeHtml(event.protection_category) : "-"],
		["Protection severity", event.protection_severity ? escapeHtml(event.protection_severity) : "-"],
		["Protection ruleset", event.protection_ruleset_id ? escapeHtml(`${event.protection_ruleset_id} ${event.protection_ruleset_version ?? ""}`.trim()) : "-"],
		["Referrer", event.referer ? escapeHtml(event.referer) : "-", ["referer", event.referer_host]],
		["Latency", escapeHtml(formatDuration(event.latency_ms))],
	];
	return `
    <div class="event-detail-grid">${rows
			.map(
				([label, value, filter]) =>
					`<div><span class="muted">${label}</span><div class="event-detail-value"><span>${value}</span>${filter ? filterButtons("eventSearch", filter[0], filter[1]) : ""}</div></div>`,
			)
			.join("")}</div>
    ${protectionMatchesSection(event.protection_matches)}
    ${bodySection("Request body", event.request_body, event.request_body_truncated === 1, event.request_content_type)}
    ${bodySection("Response body", event.response_body, event.response_body_truncated === 1, event.response_content_type)}
    ${headersSection("Request headers", event.request_headers, event.request_headers_truncated === 1)}
    ${headersSection("Response headers", event.response_headers, event.response_headers_truncated === 1)}
    ${resendPanel(event)}
  `;
}

async function openEventDetail(id) {
	openModal("event");
	const container = byId("eventDetailBody");
	container.innerHTML = '<p class="muted"><span class="spinner"></span> Loading</p>';
	try {
		const event = await api(`/events/${encodeURIComponent(id)}`, {}, false);
		container.innerHTML = renderEventDetail(event);
	} catch (error) {
		container.innerHTML = `<p class="error-text">${escapeHtml(error.message)}</p>`;
	}
}

async function handleResendClick(button) {
	const method = button.dataset.method;
	if (!["GET", "HEAD"].includes(method)) {
		if (!(await confirmAction(`Resend this ${method} request? If the endpoint has side effects (creating or modifying data), this may repeat them.`))) return;
	}
	const panel = button.closest(".event-detail-body");
	const headers = {};
	for (const input of panel.querySelectorAll("[data-header-name]")) {
		if (input.value.trim() !== "") headers[input.dataset.headerName] = input.value;
	}
	const bodyField = panel.querySelector("#resendBody");
	const resultContainer = panel.querySelector("#resendResult");
	try {
		for (const { name, value } of parseHeaderAssignments("resendExtraHeaders", "Additional headers")) headers[name] = value;
	} catch (error) {
		resultContainer.innerHTML = `<p class="error-text">${escapeHtml(error.message)}</p>`;
		return;
	}
	button.disabled = true;
	resultContainer.innerHTML = '<p class="muted"><span class="spinner"></span> Sending</p>';
	try {
		const result = await api(
			`/events/${encodeURIComponent(button.dataset.resendEvent)}/resend`,
			{ method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ headers, body: bodyField ? bodyField.value : undefined }) },
			false,
		);
		resultContainer.innerHTML = renderResendResult(result);
	} catch (error) {
		resultContainer.innerHTML = `<p class="error-text">${escapeHtml(error.message)}</p>`;
	} finally {
		button.disabled = false;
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
	if (eventRow) {
		await openEventDetail(eventRow.dataset.eventId);
		return true;
	}
	const resendButton = event.target.closest("button[data-resend-event]");
	if (resendButton) {
		await handleResendClick(resendButton);
		return true;
	}
	return false;
}

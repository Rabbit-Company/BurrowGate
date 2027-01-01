import { byId, escapeHtml, filterButtons, showToast } from "../admin-shared.js";
import { confirmAction } from "../ui/confirm.js";
import { api } from "./api.js";
import { appSecBadge, countryBadge, crowdSecBadge, decisionClass, networkPrivacyBadge, statusClass } from "./badges.js";
import { formatDate, formatDuration } from "./format.js";
import { countryDisplayName } from "./geo.js";
import { parseHeaderAssignments } from "./http-policy.js";
import { closeModal, openModal } from "./modals.js";
import { store } from "./store.js";

const SEARCH_INPUT = "eventSearch";
const REDACTED = "[redacted]";
const TABS = [
	["overview", "Overview"],
	["request", "Request"],
	["response", "Response"],
	["resend", "Resend"],
];
const HOP_NOT_FOLLOWED_LABELS = {
	"redirect-limit": "redirect limit reached, not followed",
	"off-site": "points to a different host, not followed",
	"unparseable-location": "invalid location, not followed",
	"no-location": "redirect had no location header",
};
const PROTECTION_TONE = { blocked: "bad", monitored: "warn" };
const CACHE_TONE = { hit: "ok", miss: "warn" };

const copyValues = new Map();
let detailRequestId = 0;

function present(value) {
	return value !== null && value !== undefined && value !== "";
}

function code(value) {
	return `<code>${escapeHtml(value)}</code>`;
}

function badge(tone, label) {
	return `<span class="badge ${tone}">${escapeHtml(label)}</span>`;
}

function copyButton(key, value, label) {
	copyValues.set(key, { value, label });
	return `<button class="button secondary compact" type="button" data-detail-copy="${escapeHtml(key)}">Copy</button>`;
}

function row(label, value, filter) {
	return `<div class="detail-row"><dt>${label}</dt><dd><span class="detail-value">${value}</span>${
		filter ? filterButtons(SEARCH_INPUT, filter[0], filter[1]) : ""
	}</dd></div>`;
}

function group(title, rows, extra = "", wide = false) {
	return `<section class="detail-group${wide ? " detail-group-wide" : ""}"><h3>${title}</h3><dl class="detail-list">${rows.filter(Boolean).join("")}</dl>${extra}</section>`;
}

function section(title, tools, content) {
	return `<section class="detail-section"><div class="detail-section-head"><h3>${title}</h3><div class="detail-section-tools">${tools}</div></div>${content}</section>`;
}

function emptyNote(text) {
	return `<p class="detail-empty">${text}</p>`;
}

function parseCapturedHeaders(json) {
	if (!json) return [];
	try {
		const parsed = JSON.parse(json);
		return Array.isArray(parsed) ? parsed.filter((entry) => Array.isArray(entry) && entry.length === 2) : [];
	} catch {
		return [];
	}
}

function headerTable(entries) {
	return `<table class="detail-table detail-headers"><tbody>${entries
		.map(
			([name, value]) =>
				`<tr><th scope="row">${escapeHtml(name)}</th><td>${value === REDACTED ? '<span class="badge warn">redacted</span>' : escapeHtml(value)}</td></tr>`,
		)
		.join("")}</tbody></table>`;
}

function headersSection(key, subject, headersJson, truncated) {
	const entries = parseCapturedHeaders(headersJson);
	if (entries.length === 0) {
		return section("Headers", "", emptyNote(`No ${subject} headers were captured for this request. Header capture may be disabled or expired.`));
	}
	const text = entries.map(([name, value]) => `${name}: ${value}`).join("\n");
	const title = `Headers <span class="detail-count">${entries.length}</span>${truncated ? ' <span class="badge warn">truncated</span>' : ""}`;
	return section(title, copyButton(key, text, `${subject} headers`), headerTable(entries));
}

function bodySection(key, subject, body, truncated, contentType) {
	if (!present(body)) {
		return section(
			"Body",
			"",
			emptyNote(`No ${subject} body was captured for this request. Body capture may be disabled or expired, or the content type is not text based.`),
		);
	}
	const title = `Body${contentType ? ` <span class="detail-chip">${escapeHtml(contentType)}</span>` : ""}${truncated ? ' <span class="badge warn">truncated</span>' : ""}`;
	return section(title, copyButton(key, body, `${subject} body`), `<pre class="detail-pre">${escapeHtml(body)}</pre>`);
}

function protectionBadge(status) {
	return badge(PROTECTION_TONE[status] ?? "ok", status === "monitored" ? "would block" : status);
}

function severityTone(severity) {
	return severity === "critical" || severity === "high" ? "bad" : severity === "medium" ? "warn" : "info";
}

function protectionMatches(matches) {
	if (!Array.isArray(matches) || matches.length === 0) return "";
	const rows = matches
		.map(
			(match) =>
				`<tr><td>${code(match.ruleId ?? "-")}${match.title ? `<span class="cell-subtext">${escapeHtml(match.title)}</span>` : ""}</td><td>${escapeHtml(match.category ?? "-")}</td><td>${
					match.severity ? badge(severityTone(match.severity), match.severity) : "-"
				}</td><td>${match.location ? code(match.location) : "-"}</td></tr>`,
		)
		.join("");
	return `<div class="detail-subsection"><h4>Managed protection matches</h4><div class="detail-table-scroll"><table class="detail-table"><thead><tr><th>Rule</th><th>Category</th><th>Severity</th><th>Matched in</th></tr></thead><tbody>${rows}</tbody></table></div></div>`;
}

function decisionGroup(event) {
	const crowdsec = crowdSecBadge(event.crowdsec);
	const appsec = appSecBadge(event.crowdsec);
	const ruleset = present(event.protection_ruleset_id) ? `${event.protection_ruleset_id} ${event.protection_ruleset_version ?? ""}`.trim() : "";
	return group(
		"Decision",
		[
			row("Decision", badge(decisionClass(event.decision), event.decision), ["decision", event.decision]),
			present(event.protection_status) && row("Managed protection", protectionBadge(event.protection_status), ["protection", event.protection_status]),
			present(event.protection_rule_id) && row("Rule", code(event.protection_rule_id), ["rule", event.protection_rule_id]),
			present(event.protection_category) && row("Category", escapeHtml(event.protection_category)),
			present(event.protection_severity) && row("Severity", badge(severityTone(event.protection_severity), event.protection_severity)),
			ruleset && row("Ruleset", escapeHtml(ruleset)),
			crowdsec && row("CrowdSec", crowdsec),
			present(event.crowdsec?.scenario) && row("CrowdSec scenario", code(event.crowdsec.scenario)),
			appsec && row("AppSec", appsec),
		],
		protectionMatches(event.protection_matches),
		true,
	);
}

function siteLabel(siteId) {
	const site = store.sites.find((item) => item.id === siteId);
	if (!site) return present(siteId) ? code(siteId) : "";
	return `${escapeHtml(site.name)} <span class="muted">${escapeHtml(site.publicHost)}</span>`;
}

function requestGroup(event) {
	const site = siteLabel(event.site_id);
	const origin = event.origin_name ?? event.origin_id;
	return group("Request", [
		row("Time", escapeHtml(formatDate(event.created_at))),
		site && row("Website", site),
		row("Method", `<span class="method-badge">${escapeHtml(event.method)}</span>`, ["method", event.method]),
		row("Path", code(event.path), ["path", event.path]),
		row("Status", badge(statusClass(Number(event.status)), String(event.status)), ["status", event.status]),
		row("Latency", escapeHtml(formatDuration(event.latency_ms))),
		present(event.cache_status) && row("Cache", badge(CACHE_TONE[event.cache_status] ?? "info", event.cache_status), ["cache", event.cache_status]),
		present(origin) && row("Origin", escapeHtml(origin), ["origin", event.origin_id]),
		row("Referrer", present(event.referer) ? escapeHtml(event.referer) : '<span class="muted">Direct</span>', ["referer", event.referer_host]),
		row("Request ID", `${code(event.id)}${copyButton("id", event.id, "Request ID")}`),
	]);
}

function clientGroup(event) {
	const country = event.country_code || "ZZ";
	const bot = event.bot_name ?? event.bot_id;
	return group("Client", [
		row("IP address", code(event.ip), ["ip", event.ip]),
		row("Country", `${countryBadge(country)} ${escapeHtml(countryDisplayName(country))}`, ["country", country]),
		row(
			"Network",
			event.asn
				? `${code(`AS${event.asn}`)}${event.asn_org ? ` ${escapeHtml(event.asn_org)}` : ""}`
				: `<span class="muted">${escapeHtml(event.asn_org || "Unknown")}</span>`,
			event.asn ? ["asn", event.asn] : null,
		),
		Array.isArray(event.network_privacy) && event.network_privacy.length > 0 && row("Network type", networkPrivacyBadge(event.network_privacy)),
		present(event.bot_id) &&
			row("Bot", `${escapeHtml(bot)} ${badge(event.bot_verified ? "ok" : "info", event.bot_verified ? "User-Agent and verified IP" : "User-Agent only")}`, [
				"bot",
				bot,
			]),
		present(event.session_id) && row("Session", code(event.session_id), ["session", event.session_id]),
		present(event.access_username) && row("User", escapeHtml(event.access_username), ["access_user", event.access_username]),
		present(event.origin_username) && row("Origin user", escapeHtml(event.origin_username), ["origin_user", event.origin_username]),
	]);
}

function summary(event) {
	const facts = [
		["Latency", escapeHtml(formatDuration(event.latency_ms))],
		["Time", escapeHtml(formatDate(event.created_at))],
	];
	const site = store.sites.find((item) => item.id === event.site_id);
	if (site) facts.push(["Website", escapeHtml(site.publicHost)]);
	return `<header class="detail-summary">
    <div class="detail-request-line"><span class="method-badge">${escapeHtml(event.method)}</span><code class="detail-path" title="${escapeHtml(event.path)}">${escapeHtml(event.path)}</code></div>
    <div class="detail-facts">${badge(statusClass(Number(event.status)), String(event.status))}${badge(decisionClass(event.decision), event.decision)}${facts
			.map(([label, value]) => `<span class="detail-fact"><span class="muted">${label}</span> ${value}</span>`)
			.join("")}</div>
  </header>`;
}

function resendPanel(event) {
	const method = event.method.toUpperCase();
	const headers = parseCapturedHeaders(event.request_headers);
	const fields = headers
		.map(([name, value]) => {
			const redacted = value === REDACTED;
			return `<label class="resend-header"><span>${escapeHtml(name)}</span><input class="input" data-header-name="${escapeHtml(name)}" value="${
				redacted ? "" : escapeHtml(value)
			}" placeholder="${redacted ? "Redacted, enter a value to send" : ""}" spellcheck="false" autocomplete="off"></label>`;
		})
		.join("");
	return `<section class="detail-section">
    <div class="detail-section-head"><div><h3>Resend this request</h3><p class="muted">Replays this request back through BurrowGate with the headers and body below. Redacted headers are left blank and must be filled in.</p></div></div>
    ${headers.length ? `<div class="resend-headers">${fields}</div>` : emptyNote("No request headers were captured to resend.")}
    <div class="resend-fields">
      <label><span>Additional / override headers</span><textarea id="resendExtraHeaders" class="input code-input compact-code-input" rows="3" spellcheck="false" placeholder="Content-Type: application/json"></textarea><small class="muted">One <code>Name: value</code> rule per line. Not needed if the header is already listed above.</small></label>
      <label><span>Body</span><textarea id="resendBody" class="input code-input compact-code-input" rows="4" spellcheck="false">${escapeHtml(event.request_body ?? "")}</textarea></label>
    </div>
    <div class="resend-actions"><button class="button${["GET", "HEAD"].includes(method) ? "" : " danger"}" type="button" data-resend-event="${escapeHtml(event.id)}" data-method="${escapeHtml(method)}">Resend ${escapeHtml(method)} request</button></div>
  </section>
  <div id="resendResult" class="resend-result"></div>`;
}

function hopChain(hops) {
	if (!Array.isArray(hops) || hops.length <= 1) return "";
	const rows = hops
		.map((hop, index) => {
			const note = !hop.followed && hop.notFollowedReason ? HOP_NOT_FOLLOWED_LABELS[hop.notFollowedReason] : "";
			return `<tr><td>${index + 1}${index === hops.length - 1 ? ' <span class="muted">final</span>' : ""}</td><td><span class="method-badge">${escapeHtml(hop.method)}</span> ${code(hop.path)}</td><td>${badge(
				statusClass(hop.status),
				String(hop.status),
			)}</td><td>${hop.location ? code(hop.location) : ""}${note ? ` ${badge("warn", note)}` : ""}</td></tr>`;
		})
		.join("");
	return section(
		"Redirect chain",
		"",
		`<div class="detail-table-scroll"><table class="detail-table"><thead><tr><th>Hop</th><th>Request</th><th>Status</th><th>Location</th></tr></thead><tbody>${rows}</tbody></table></div>`,
	);
}

function resendResult(result) {
	const body = `${result.body}${result.bodyTruncated ? "\n(truncated)" : ""}`;
	const headersText = result.headers.map(([name, value]) => `${name}: ${value}`).join("\n");
	return `${hopChain(result.hops)}
  ${section(`Response headers ${badge(statusClass(result.status), String(result.status))}`, copyButton("resend-headers", headersText, "Response headers"), headerTable(result.headers))}
  ${section("Response body", copyButton("resend-body", result.body, "Response body"), `<pre class="detail-pre">${escapeHtml(body)}</pre>`)}`;
}

function renderDetail(event) {
	const panels = {
		overview: `<div class="detail-groups">${decisionGroup(event)}${requestGroup(event)}${clientGroup(event)}</div>`,
		request: `${headersSection("request-headers", "request", event.request_headers, event.request_headers_truncated === 1)}${bodySection(
			"request-body",
			"request",
			event.request_body,
			event.request_body_truncated === 1,
			event.request_content_type,
		)}`,
		response: `${headersSection("response-headers", "response", event.response_headers, event.response_headers_truncated === 1)}${bodySection(
			"response-body",
			"response",
			event.response_body,
			event.response_body_truncated === 1,
			event.response_content_type,
		)}`,
		resend: resendPanel(event),
	};
	return `${summary(event)}
  <div class="detail-tabs" role="tablist" aria-label="Request detail sections">${TABS.map(
		([name, label], index) =>
			`<button type="button" class="detail-tab${index === 0 ? " active" : ""}" role="tab" id="detailTab-${name}" aria-selected="${index === 0}" aria-controls="detailPanel-${name}" tabindex="${index === 0 ? 0 : -1}" data-detail-tab="${name}">${label}</button>`,
	).join("")}</div>
  <div class="detail-panels">${TABS.map(
		([name], index) =>
			`<div class="detail-panel" role="tabpanel" id="detailPanel-${name}" aria-labelledby="detailTab-${name}" data-detail-panel="${name}"${index === 0 ? "" : " hidden"}>${panels[name]}</div>`,
	).join("")}</div>`;
}

function selectTab(name, focus = false) {
	const container = byId("eventDetailBody");
	for (const tab of container.querySelectorAll("[data-detail-tab]")) {
		const active = tab.dataset.detailTab === name;
		tab.classList.toggle("active", active);
		tab.setAttribute("aria-selected", String(active));
		tab.tabIndex = active ? 0 : -1;
		if (active && focus) tab.focus();
	}
	for (const panel of container.querySelectorAll("[data-detail-panel]")) panel.hidden = panel.dataset.detailPanel !== name;
	const panels = container.querySelector(".detail-panels");
	if (panels) panels.scrollTop = 0;
}

function handleTabKey(event) {
	const tab = event.target instanceof Element ? event.target.closest("[data-detail-tab]") : null;
	if (!tab) return;
	const names = TABS.map(([name]) => name);
	const index = names.indexOf(tab.dataset.detailTab);
	const next =
		event.key === "ArrowRight"
			? (index + 1) % names.length
			: event.key === "ArrowLeft"
				? (index + names.length - 1) % names.length
				: event.key === "Home"
					? 0
					: event.key === "End"
						? names.length - 1
						: -1;
	if (next < 0) return;
	event.preventDefault();
	selectTab(names[next], true);
}

async function copyDetail(key) {
	const entry = copyValues.get(key);
	if (!entry) return;
	try {
		await navigator.clipboard.writeText(entry.value);
		showToast(`${entry.label.charAt(0).toUpperCase()}${entry.label.slice(1)} copied`);
	} catch {
		showToast("The browser did not allow copying", "bad");
	}
}

async function resend(button) {
	const method = button.dataset.method;
	if (!["GET", "HEAD"].includes(method)) {
		if (!(await confirmAction(`Resend this ${method} request? If the endpoint has side effects (creating or modifying data), this may repeat them.`))) return;
	}
	const panel = button.closest("[data-detail-panel]");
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
		resultContainer.innerHTML = resendResult(result);
		resultContainer.scrollIntoView({ block: "nearest", behavior: "smooth" });
	} catch (error) {
		resultContainer.innerHTML = `<p class="error-text">${escapeHtml(error.message)}</p>`;
	} finally {
		button.disabled = false;
	}
}

export async function openRequestDetail(id) {
	const requestId = ++detailRequestId;
	openModal("event");
	const container = byId("eventDetailBody");
	copyValues.clear();
	container.innerHTML = '<p class="detail-status muted"><span class="spinner"></span> Loading</p>';
	try {
		const event = await api(`/events/${encodeURIComponent(id)}`, {}, false);
		if (requestId !== detailRequestId) return;
		container.innerHTML = renderDetail(event);
	} catch (error) {
		if (requestId !== detailRequestId) return;
		container.innerHTML = `<p class="detail-status error-text">${escapeHtml(error.message)}</p>`;
	}
}

export function bindRequestDetail() {
	const container = byId("eventDetailBody");
	container.addEventListener("keydown", handleTabKey);
	container.addEventListener("search-clause-added", (event) => {
		closeModal("event");
		showToast(`Search updated: ${event.detail.clause}`);
	});
}

export async function handleRequestDetailClick(event) {
	const tab = event.target.closest("[data-detail-tab]");
	if (tab) {
		selectTab(tab.dataset.detailTab);
		return true;
	}
	const copy = event.target.closest("[data-detail-copy]");
	if (copy) {
		await copyDetail(copy.dataset.detailCopy);
		return true;
	}
	const resendButton = event.target.closest("button[data-resend-event]");
	if (resendButton) {
		await resend(resendButton);
		return true;
	}
	return false;
}

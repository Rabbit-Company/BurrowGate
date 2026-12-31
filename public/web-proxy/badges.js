import { escapeHtml } from "../admin-shared.js";
import { truncate } from "./format.js";
import { countryDisplayName } from "./geo.js";
import { networkPrivacyCategoryLabel } from "./policy-controls.js";
import { store } from "./store.js";

export function statusClass(status) {
	if (status >= 500) return "bad";
	if (status >= 400) return "warn";
	if (status >= 300) return "info";
	return "ok";
}

export function decisionClass(decision) {
	if (
		[
			"blocked",
			"route-blocked",
			"bot-blocked",
			"privacy-blocked",
			"crowdsec-blocked",
			"appsec-blocked",
			"appsec-unavailable",
			"origin-pool-unavailable",
			"managed-protection-blocked",
			"websocket-policy-denied",
			"origin-error",
			"websocket-origin-error",
			"websocket-upgrade-failed",
			"access-login-failed",
		].includes(decision)
	)
		return "bad";
	if (["challenge-required", "websocket-disabled", "rate-limited", "request-limited", "access-login-required", "access-login-rate-limited"].includes(decision))
		return "warn";
	if (["allowlisted", "websocket-allowlisted", "proxied-unprotected", "websocket-unprotected"].includes(decision)) return "info";
	return "ok";
}

export function networkActionLabel(action) {
	return (
		{
			pass: "allow / route policy",
			allow: "allow / bypass",
			block: "block",
			challenge: "challenge",
		}[action] ?? String(action ?? "-")
	);
}

export function countryBadge(codeInput) {
	const code = String(codeInput || "ZZ").toUpperCase();
	const name = countryDisplayName(code);
	return `<span class="country-badge" title="${escapeHtml(name)}" aria-label="${escapeHtml(name)}">${escapeHtml(code)}</span>`;
}

export function asnBadge(asn, org) {
	if (!asn) {
		const title = org || "Unknown";
		return `<span class="country-badge" title="${escapeHtml(title)}" aria-label="${escapeHtml(title)}">-</span>`;
	}
	const label = `AS${asn}`;
	const title = org ? `${label} - ${org}` : label;
	return `<span class="country-badge" title="${escapeHtml(title)}" aria-label="${escapeHtml(title)}">${escapeHtml(label)}</span>`;
}

const CROWDSEC_ENFORCEMENT_CLASS = { block: "bad", challenge: "warn", monitor: "warn", none: "ok" };

/** The decision that matched, if any. Monitor-mode matches show too, so "would have blocked" is visible. */
export function crowdSecBadge(detail) {
	if (!detail?.remediation) return "";
	const label = `${detail.remediation}${detail.scope ? ` (${detail.scope})` : ""}`;
	const title = [
		detail.value && `matched ${detail.value}`,
		detail.origin && `via ${detail.origin}`,
		detail.scenario,
		detail.bypassed && "overridden by an allow rule",
	]
		.filter(Boolean)
		.join(" - ");
	return `<span class="badge ${CROWDSEC_ENFORCEMENT_CLASS[detail.enforcement] ?? "info"}" title="${escapeHtml(title)}">CrowdSec: ${escapeHtml(label)}</span>`;
}

/** The AppSec verdict, kept separate from BurrowGate's own ruleset so the engine that fired is never ambiguous. */
export function appSecBadge(detail) {
	const appsec = detail?.appsec;
	if (!appsec?.status) return "";
	const tone = appsec.status === "blocked" ? (appsec.mode === "block" ? "bad" : "warn") : appsec.status === "error" ? "bad" : "ok";
	const label = appsec.status === "blocked" && appsec.mode !== "block" ? "would block" : appsec.status;
	const title = [appsec.action && `action ${appsec.action}`, `body ${appsec.body}`, `${appsec.durationMs}ms`].filter(Boolean).join(" - ");
	return `<span class="badge ${tone}" title="${escapeHtml(title)}">AppSec: ${escapeHtml(label)}</span>`;
}

export function networkPrivacyBadge(categories) {
	if (!Array.isArray(categories) || categories.length === 0) return '<span class="muted">-</span>';
	return categories.map((category) => `<span class="badge warn">${escapeHtml(networkPrivacyCategoryLabel(category))}</span>`).join(" ");
}

export function refererLabel(host) {
	if (!host) return '<span class="muted">Direct</span>';
	if (host === "(same site)") return '<span class="muted">Same site</span>';
	return escapeHtml(host);
}

export function websiteCell(siteId) {
	const site = store.sites.find((item) => item.id === siteId);
	if (!site) return siteId ? `<code title="${escapeHtml(siteId)}">${escapeHtml(truncate(siteId, 18))}</code>` : '<span class="muted">-</span>';
	return `${escapeHtml(site.name)}<span class="cell-subtext">${escapeHtml(site.publicHost)}</span>`;
}

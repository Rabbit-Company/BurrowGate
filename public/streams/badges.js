import { escapeHtml } from "../admin-shared.js";
import { truncate } from "./format.js";
import { countryDisplayName } from "./geo.js";
import { networkPrivacyCategoryLabel } from "./policy-controls.js";
import { store } from "./store.js";

export function streamCell(streamId) {
	const stream = store.streams.find((item) => item.id === streamId);
	if (!stream) return streamId ? `<code title="${escapeHtml(streamId)}">${escapeHtml(truncate(streamId, 18))}</code>` : '<span class="muted">-</span>';
	return escapeHtml(stream.name);
}

export function streamActionLabel(action) {
	return action === "allow" ? "allow" : action === "block" ? "block" : String(action ?? "-");
}

export function ruleState(rule) {
	return rule.expires_at !== null && Number(rule.expires_at) <= Date.now() ? "expired" : "active";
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

export function networkPrivacyBadge(categories) {
	if (!Array.isArray(categories) || categories.length === 0) return '<span class="muted">-</span>';
	return categories.map((category) => `<span class="badge warn">${escapeHtml(networkPrivacyCategoryLabel(category))}</span>`).join(" ");
}

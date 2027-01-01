import { byId, escapeHtml, runWithButton, showToast } from "../admin-shared.js";
import { api } from "./api.js";
import { closeModal, openModal } from "./modals.js";
import { editSite } from "./site-form.js";
import { loadSites, reloadSelectedSite } from "./sites.js";
import { store } from "./store.js";

const MAX_TEMPLATE_BYTES = 4 * 1_048_576;
const KEY_LABELS = { siteKey: "Site key", secretKey: "Secret key", password: "Password" };

let siteId = "";
let template = null;
let reviewed = null;
let reviewRun = 0;

function providerName(provider) {
	return provider.charAt(0).toUpperCase() + provider.slice(1);
}

function plural(count, one, many) {
	return `${count} ${count === 1 ? one : many}`;
}

function changeText(changes) {
	return [
		`${plural(changes.routesAdded, "route policy", "route policies")} added`,
		`${changes.routesUpdated} updated`,
		`${changes.routesRemoved} removed`,
		`${plural(changes.rulesAdded, "rule", "rules")} added`,
		`${changes.rulesRemoved} removed`,
	].join(", ");
}

function list(items, className = "") {
	return `<ul${className ? ` class="${className}"` : ""}>${items.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>`;
}

function renderReview(review) {
	const counts = review.counts;
	const carried = [
		plural(counts.routes, "route policy", "route policies"),
		plural(counts.countryRules, "country rule", "country rules"),
		plural(counts.asnRules, "ASN rule", "ASN rules"),
	];
	if (counts.ipRules) carried.push(plural(counts.ipRules, "IP rule", "IP rules"));
	const parts = [
		`<p><strong>${escapeHtml(review.name || "Unnamed template")}</strong>${review.burrowgateVersion ? ` <span class="muted">made with BurrowGate ${escapeHtml(review.burrowgateVersion)}</span>` : ""}</p>`,
	];
	if (review.description) parts.push(`<p class="muted">${escapeHtml(review.description)}</p>`);
	parts.push(
		`<p class="muted">Carries ${escapeHtml(carried.join(", "))}${review.siteSettings.length ? `, and these site settings: ${escapeHtml(review.siteSettings.join(", "))}` : ""}.</p>`,
	);
	if (review.changes) parts.push(`<p>On this site: ${escapeHtml(changeText(review.changes))}.</p>`);
	if (review.conflicts.length) parts.push(`<p class="error-text"><strong>This template cannot be used yet</strong></p>${list(review.conflicts, "error-text")}`);
	if (review.warnings.length) parts.push(`<p><strong>Read before you continue</strong></p>${list(review.warnings)}`);
	if (review.notes.length) parts.push(list(review.notes, "muted"));
	byId("siteTemplateReview").innerHTML = parts.join("");
	byId("siteTemplateReview").classList.remove("hidden");
}

function renderKeys(setup) {
	const container = byId("siteTemplateKeys");
	container.innerHTML = setup
		.map((item) => {
			const hint = item.existing
				? "This site already has keys for this challenge. Leave the fields empty to keep them."
				: "Without keys this challenge is left out.";
			const fields = item.keys
				.map(
					(key) =>
						`<label><span>${escapeHtml(providerName(item.provider))} ${escapeHtml((KEY_LABELS[key] ?? key).toLowerCase())}</span><input class="input" type="${key === "siteKey" ? "text" : "password"}" autocomplete="off" data-template-provider="${escapeHtml(item.provider)}" data-template-key="${escapeHtml(key)}"></label>`,
				)
				.join("");
			return `<p class="muted site-origin-field">The ${escapeHtml(item.provider)} challenge needs your own keys. ${hint}</p>${fields}`;
		})
		.join("");
	container.classList.toggle("hidden", setup.length === 0);
}

function enteredKeys() {
	const keys = {};
	byId("siteTemplateKeys")
		.querySelectorAll("[data-template-provider]")
		.forEach((input) => {
			if (!input.value.trim()) return;
			keys[input.dataset.templateProvider] ??= {};
			keys[input.dataset.templateProvider][input.dataset.templateKey] = input.value.trim();
		});
	return keys;
}

function clearReview() {
	template = null;
	reviewed = null;
	byId("siteTemplateReview").classList.add("hidden");
	byId("siteTemplateReview").innerHTML = "";
	byId("siteTemplateKeys").classList.add("hidden");
	byId("siteTemplateKeys").innerHTML = "";
	byId("siteTemplateTarget").classList.add("hidden");
	byId("siteTemplateReplaceRow").classList.add("hidden");
	byId("siteTemplateApply").disabled = true;
}

function post(path, body) {
	return api(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }, false);
}

async function review() {
	if (!template) return;
	const run = ++reviewRun;
	byId("siteTemplateApply").disabled = true;
	try {
		const body = { template, replace: byId("siteTemplateReplace").checked };
		const result = await post(siteId ? `/sites/${encodeURIComponent(siteId)}/template/review` : "/site-templates/review", body);
		if (run !== reviewRun) return;
		if (!reviewed) renderKeys(result.review.setup);
		reviewed = result.review;
		renderReview(reviewed);
		const usable = reviewed.conflicts.length === 0;
		byId("siteTemplateTarget").classList.toggle("hidden", Boolean(siteId) || !usable);
		byId("siteTemplateReplaceRow").classList.toggle("hidden", !siteId || !usable);
		byId("siteTemplateKeys").classList.toggle("hidden", !usable || reviewed.setup.length === 0);
		if (!siteId && usable && !byId("siteTemplateName").value) byId("siteTemplateName").value = reviewed.name;
		byId("siteTemplateApply").disabled = !usable;
	} catch (error) {
		if (run !== reviewRun) return;
		clearReview();
		showToast(error.message, "bad");
	}
}

async function readFile() {
	clearReview();
	const file = byId("siteTemplateFile").files[0];
	if (!file) return;
	if (file.size > MAX_TEMPLATE_BYTES) {
		showToast("This file is too large to be a site template.", "bad");
		return;
	}
	try {
		template = JSON.parse(await file.text());
	} catch {
		showToast("This file is not a BurrowGate site template.", "bad");
		return;
	}
	await review();
}

function open(forSiteId) {
	siteId = forSiteId;
	const site = store.sites.find((item) => item.id === forSiteId);
	byId("siteTemplateFile").value = "";
	byId("siteTemplateDescription").value = "";
	byId("siteTemplateIpRules").checked = false;
	byId("siteTemplateReplace").checked = false;
	byId("siteTemplateOmitted").classList.add("hidden");
	for (const id of ["siteTemplateName", "siteTemplateHost", "siteTemplateOrigin"]) byId(id).value = "";
	clearReview();
	byId("siteTemplateDownload").classList.toggle("hidden", !site);
	byId("siteTemplateTitle").textContent = site ? `Template for ${site.name}` : "Create a site from a template";
	byId("siteTemplateImportTitle").textContent = site ? "Apply a template" : "Template";
	byId("siteTemplateImportHelp").textContent = site
		? "Settings in the file replace the ones of this site. Its hostname, origins, certificates, secrets and access users stay as they are. A template can change how the site is protected, so use files from people you trust and read the summary."
		: "Choose a template file, then give the new site its own name, hostname and origin. A template can change how the site is protected, so use files from people you trust and read the summary.";
	byId("siteTemplateApply").textContent = site ? "Apply template" : "Create site";
	openModal("site-template");
}

async function download(button) {
	const site = store.sites.find((item) => item.id === siteId);
	if (!site) return;
	await runWithButton(button, async () => {
		const query = new URLSearchParams({ ipRules: byId("siteTemplateIpRules").checked ? "1" : "0", description: byId("siteTemplateDescription").value.trim() });
		const exported = await api(`/sites/${encodeURIComponent(site.id)}/template?${query}`, {}, false);
		const name =
			site.name
				.toLowerCase()
				.replace(/[^a-z0-9]+/g, "-")
				.replace(/^-+|-+$/g, "") || "site";
		const link = document.createElement("a");
		link.href = URL.createObjectURL(new Blob([`${JSON.stringify(exported.template, null, 2)}\n`], { type: "application/json" }));
		link.download = `${name}.burrowgate-template.json`;
		document.body.append(link);
		link.click();
		link.remove();
		setTimeout(() => URL.revokeObjectURL(link.href), 10_000);
		const omitted = byId("siteTemplateOmitted");
		omitted.innerHTML = exported.omitted.length
			? `<strong>Left out of this file</strong>${list(exported.omitted)}Read the file before you share it. A value typed into a setting, such as a header or a rule reason, is exported as it is.`
			: "Read the file before you share it. A value typed into a setting, such as a header or a rule reason, is exported as it is.";
		omitted.classList.remove("hidden");
		showToast("Template downloaded.");
	}).catch((error) => showToast(error.message, "bad"));
}

async function apply(button) {
	if (!template || !reviewed) return;
	await runWithButton(button, async () => {
		const body = { template, keys: enteredKeys() };
		let result;
		if (siteId) {
			result = await post(`/sites/${encodeURIComponent(siteId)}/template`, { ...body, replace: byId("siteTemplateReplace").checked });
		} else {
			result = await post("/site-templates", {
				...body,
				name: byId("siteTemplateName").value.trim(),
				publicHost: byId("siteTemplateHost").value.trim(),
				originUrl: byId("siteTemplateOrigin").value.trim(),
			});
		}
		const created = !siteId;
		closeModal("site-template");
		store.selectedSiteId = result.site.id;
		await loadSites();
		editSite(result.site.id);
		if (result.generatedSigningSecret) {
			byId("generatedSecretValue").textContent = result.generatedSigningSecret;
			byId("generatedSecretPanel").dataset.available = "true";
			byId("generatedSecretPanel").classList.remove("hidden");
		}
		await reloadSelectedSite();
		const notes = result.notes.length ? ` ${result.notes.join(" ")}` : "";
		showToast(
			`${created ? `Created ${result.site.name} from the template` : "Template applied"}, ${changeText(result.result)}.${notes}`,
			notes ? "warn" : "ok",
		);
	}).catch((error) => showToast(error.message, "bad"));
}

export function bindSiteTemplateActions() {
	byId("importSiteTemplate").addEventListener("click", () => open(""));
	byId("openSiteTemplate").addEventListener("click", () => open(store.editingSiteId ?? ""));
	byId("siteTemplateFile").addEventListener("change", () => void readFile());
	byId("siteTemplateReplace").addEventListener("change", () => void review());
	byId("siteTemplateDownloadButton").addEventListener("click", (event) => void download(event.currentTarget));
	byId("siteTemplateApply").addEventListener("click", (event) => void apply(event.currentTarget));
}

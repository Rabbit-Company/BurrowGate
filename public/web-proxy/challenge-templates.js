import { byId, escapeHtml, showToast } from "../admin-shared.js";
import { CHALLENGE_PROVIDER_SCHEMAS } from "./challenge-steps.js";
import { store } from "./store.js";

let challengeTemplateSite = null;

let challengeTemplateValues = {};

let challengeTemplateOriginal = {};

let challengeTextValues = {};

let challengeTextOriginal = {};

let challengeCspValues = {};

let challengeCspOriginal = {};

function challengeProviderEntry(providerName) {
	return store.challengeProviders.find((provider) => provider.name === providerName);
}

export function renderChallengePlaceholders(providerName) {
	const extra = challengeProviderEntry(providerName)?.extraPlaceholders ?? [];
	byId("challengePlaceholderList").innerHTML = [...(store.challengeDefaults.placeholders ?? []), ...extra]
		.map(
			(placeholder) =>
				`<div class="placeholder-item"><code>&#123;&#123;${escapeHtml(placeholder.name)}&#125;&#125;</code><small>${escapeHtml(placeholder.description)}</small></div>`,
		)
		.join("");
}

function challengeProviderTexts(providerName) {
	const merged = new Map((store.challengeDefaults.texts ?? []).map((text) => [text.key, text]));
	for (const text of challengeProviderEntry(providerName)?.defaultTexts ?? []) merged.set(text.key, text);
	return [...merged.values()];
}

function challengeEffectiveText(providerName, key, defaultValue) {
	return challengeTemplateSite?.challengePage?.textOverrides?.[providerName]?.[key] ?? defaultValue;
}

export function renderChallengeTextFields(providerName) {
	const texts = challengeProviderTexts(providerName);
	const values = challengeTextValues[providerName] ?? {};
	byId("challengeTextFields").innerHTML = texts
		.map(
			(text) =>
				`<label><span>${escapeHtml(text.label)}</span><input class="input" type="text" data-challenge-text-field="${escapeHtml(text.key)}" value="${escapeHtml(values[text.key] ?? text.default)}"></label>`,
		)
		.join("");
}

const CSP_FIELD_LABELS = {
	scriptSrc: "Script sources",
	styleSrc: "Style sources",
	imgSrc: "Image sources",
	connectSrc: "Connect sources",
	frameSrc: "Frame sources",
};

function challengeProviderBaseCspSources(providerName) {
	return challengeProviderEntry(providerName)?.cspSources ?? {};
}

function challengeEffectiveCsp(providerName, field) {
	const overrides = challengeTemplateSite?.challengePage?.cspOverrides?.[providerName]?.[field];
	return overrides?.length ? overrides.join(" ") : "";
}

export function renderChallengeCspFields(providerName) {
	const base = challengeProviderBaseCspSources(providerName);
	const values = challengeCspValues[providerName] ?? {};
	byId("challengeCspFields").innerHTML = Object.entries(CSP_FIELD_LABELS)
		.map(([field, label]) => {
			const baseSources = base[field]?.length ? base[field].join(" ") : "'self' only";
			return `<label><span>${escapeHtml(label)}</span><input class="input" type="text" data-challenge-csp-field="${escapeHtml(field)}" value="${escapeHtml(values[field] ?? "")}" placeholder="No extra sources"><small class="muted">Already allowed: ${escapeHtml(baseSources)}</small></label>`;
		})
		.join("");
}

function challengeInheritedTemplate(providerName) {
	const legacy = challengeTemplateSite?.challengePage?.htmlTemplate;
	if (legacy && legacy !== store.challengeDefaults.htmlTemplate) return legacy;
	return challengeProviderEntry(providerName)?.defaultHtmlTemplate ?? store.challengeDefaults.htmlTemplate ?? "";
}

function challengeEffectiveTemplate(providerName) {
	return challengeTemplateSite?.challengePage?.templates?.[providerName] ?? challengeInheritedTemplate(providerName);
}

function renderChallengeTemplateTabs() {
	byId("challengeTemplateTabs").innerHTML = store.challengeProviders
		.map((provider) => {
			const active = provider.name === store.activeChallengeTemplateProvider;
			const label = CHALLENGE_PROVIDER_SCHEMAS[provider.name]?.label ?? provider.name;
			return `<button class="site-editor-tab${active ? " active" : ""}" role="tab" type="button" data-challenge-template-tab="${escapeHtml(provider.name)}" aria-selected="${active}">${escapeHtml(label)}</button>`;
		})
		.join("");
}

function collectChallengeTextFieldValues() {
	const values = {};
	for (const input of document.querySelectorAll("[data-challenge-text-field]")) values[input.dataset.challengeTextField] = input.value;
	return values;
}

function collectChallengeCspFieldValues() {
	const values = {};
	for (const input of document.querySelectorAll("[data-challenge-csp-field]")) values[input.dataset.challengeCspField] = input.value;
	return values;
}

function switchChallengeTemplateTab(providerName) {
	if (store.activeChallengeTemplateProvider) {
		challengeTemplateValues[store.activeChallengeTemplateProvider] = byId("siteChallengeHtmlTemplate").value;
		challengeTextValues[store.activeChallengeTemplateProvider] = collectChallengeTextFieldValues();
		challengeCspValues[store.activeChallengeTemplateProvider] = collectChallengeCspFieldValues();
	}
	store.activeChallengeTemplateProvider = providerName;
	if (!(providerName in challengeTemplateValues)) {
		const effective = challengeEffectiveTemplate(providerName);
		challengeTemplateValues[providerName] = effective;
		challengeTemplateOriginal[providerName] = effective;
	}
	if (!(providerName in challengeTextValues)) {
		const texts = challengeProviderTexts(providerName);
		const effective = {};
		for (const text of texts) effective[text.key] = challengeEffectiveText(providerName, text.key, text.default);
		challengeTextValues[providerName] = effective;
		challengeTextOriginal[providerName] = { ...effective };
	}
	if (!(providerName in challengeCspValues)) {
		const effective = {};
		for (const field of Object.keys(CSP_FIELD_LABELS)) effective[field] = challengeEffectiveCsp(providerName, field);
		challengeCspValues[providerName] = effective;
		challengeCspOriginal[providerName] = { ...effective };
	}
	byId("siteChallengeHtmlTemplate").value = challengeTemplateValues[providerName];
	renderChallengeTemplateTabs();
	renderChallengePlaceholders(providerName);
	renderChallengeTextFields(providerName);
	renderChallengeCspFields(providerName);
}

export function resetChallengeTemplateEditor(site) {
	challengeTemplateSite = site;
	challengeTemplateValues = {};
	challengeTemplateOriginal = {};
	challengeTextValues = {};
	challengeTextOriginal = {};
	challengeCspValues = {};
	challengeCspOriginal = {};
	store.activeChallengeTemplateProvider = null;
	switchChallengeTemplateTab(store.challengeProviders[0]?.name ?? "pow-sha256");
}

export function collectChallengeHtmlTemplates() {
	if (store.activeChallengeTemplateProvider) {
		challengeTemplateValues[store.activeChallengeTemplateProvider] = byId("siteChallengeHtmlTemplate").value;
	}
	const result = {};
	for (const provider of store.challengeProviders) {
		const value = challengeTemplateValues[provider.name];
		if (value === undefined || value === challengeTemplateOriginal[provider.name]) continue;
		result[provider.name] = value;
	}
	return result;
}

export function collectChallengeTextOverrides() {
	if (store.activeChallengeTemplateProvider) {
		challengeTextValues[store.activeChallengeTemplateProvider] = collectChallengeTextFieldValues();
	}
	const result = {};
	for (const provider of store.challengeProviders) {
		const values = challengeTextValues[provider.name];
		if (!values) continue;
		const original = challengeTextOriginal[provider.name] ?? {};
		const changed = {};
		let hasChanged = false;
		for (const [key, value] of Object.entries(values)) {
			if (value === original[key]) continue;
			changed[key] = value;
			hasChanged = true;
		}
		if (hasChanged) result[provider.name] = changed;
	}
	return result;
}

export function collectChallengeCspOverrides() {
	if (store.activeChallengeTemplateProvider) {
		challengeCspValues[store.activeChallengeTemplateProvider] = collectChallengeCspFieldValues();
	}
	const result = {};
	for (const provider of store.challengeProviders) {
		const values = challengeCspValues[provider.name];
		if (!values) continue;
		const original = challengeCspOriginal[provider.name] ?? {};
		const changed = {};
		let hasChanged = false;
		for (const [field, value] of Object.entries(values)) {
			if (value === (original[field] ?? "")) continue;
			changed[field] = value;
			hasChanged = true;
		}
		if (hasChanged) result[provider.name] = changed;
	}
	return result;
}

export function bindChallengeTemplatesActions() {
	byId("resetChallengeHtmlTemplate").addEventListener("click", () => {
		if (!store.activeChallengeTemplateProvider) return;
		const providerDefault = challengeProviderEntry(store.activeChallengeTemplateProvider)?.defaultHtmlTemplate ?? store.challengeDefaults.htmlTemplate ?? "";
		challengeTemplateValues[store.activeChallengeTemplateProvider] = providerDefault;
		byId("siteChallengeHtmlTemplate").value = providerDefault;
		const defaultTexts = {};
		for (const text of challengeProviderTexts(store.activeChallengeTemplateProvider)) defaultTexts[text.key] = text.default;
		challengeTextValues[store.activeChallengeTemplateProvider] = defaultTexts;
		renderChallengeTextFields(store.activeChallengeTemplateProvider);
		const clearedCsp = {};
		for (const field of Object.keys(CSP_FIELD_LABELS)) clearedCsp[field] = "";
		challengeCspValues[store.activeChallengeTemplateProvider] = clearedCsp;
		renderChallengeCspFields(store.activeChallengeTemplateProvider);
		showToast("Defaults restored for this challenge. Save the site to apply them.");
	});
	byId("challengeTemplateTabs").addEventListener("click", (event) => {
		const button = event.target.closest("[data-challenge-template-tab]");
		if (button) switchChallengeTemplateTab(button.dataset.challengeTemplateTab);
	});
}

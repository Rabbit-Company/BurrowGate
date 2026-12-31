import { byId, escapeHtml } from "../admin-shared.js";
import { store } from "./store.js";

const BOT_CATEGORY_LABELS = {
	"search-engine": "Search engines",
	"ai-search": "AI search",
	"ai-assistant": "AI assistants",
	"ai-crawler": "AI crawlers",
	archiver: "Archivers",
	"page-preview": "Page preview and social",
	advertising: "Advertising",
	"seo-tool": "SEO Tools",
	other: "Other crawlers",
};

function botCategoryGroups() {
	const groups = new Map();
	for (const bot of store.botCatalog) {
		if (!groups.has(bot.category)) groups.set(bot.category, []);
		groups.get(bot.category).push(bot);
	}
	const order = ["ai-crawler", "ai-search", "ai-assistant", "search-engine", "archiver", "page-preview", "advertising", "seo-tool", "other"];
	return [...groups.entries()].sort(([left], [right]) => {
		const leftIndex = order.indexOf(left);
		const rightIndex = order.indexOf(right);
		return (leftIndex < 0 ? order.length : leftIndex) - (rightIndex < 0 ? order.length : rightIndex) || left.localeCompare(right);
	});
}

function syncBotCategoryControls(scope) {
	document.querySelectorAll(`[data-bot-category-policy="${scope}"]`).forEach((categoryInput) => {
		const inputs = [...document.querySelectorAll(`[data-bot-policy="${scope}"]`)].filter((input) => input.dataset.botCategory === categoryInput.value);
		const selected = inputs.filter((input) => input.checked).length;
		categoryInput.checked = inputs.length > 0 && selected === inputs.length;
		categoryInput.indeterminate = selected > 0 && selected < inputs.length;
		const count = document.querySelector(`[data-bot-category-count="${scope}:${categoryInput.value}"]`);
		if (count) count.textContent = `${selected} of ${inputs.length} blocked`;
	});
}

export function renderBotPolicyLists() {
	const markup = (scope) =>
		botCategoryGroups()
			.map(([category, bots]) => {
				const options = bots
					.map(
						(bot) =>
							`<label class="check-row"><input type="checkbox" data-bot-policy="${scope}" data-bot-category="${escapeHtml(category)}" value="${escapeHtml(bot.id)}"><span><strong>${escapeHtml(bot.name)}</strong><small class="muted">${bot.verification === "ip-range" ? "User-Agent + IP verification" : "User-Agent only"}</small></span></label>`,
					)
					.join("");
				return `<details class="bot-policy-category"><summary><span class="bot-policy-category-heading"><strong>${escapeHtml(BOT_CATEGORY_LABELS[category] ?? category)}</strong><small class="muted" data-bot-category-count="${scope}:${escapeHtml(category)}">0 of ${bots.length} blocked</small></span><label class="bot-policy-category-control" data-bot-category-control><input type="checkbox" data-bot-category-policy="${scope}" value="${escapeHtml(category)}"><span>Block all</span></label></summary><div class="bot-policy-options">${options}</div></details>`;
			})
			.join("");
	for (const scope of ["site", "route"]) {
		const container = byId(`${scope}BotPolicyList`);
		container.innerHTML = markup(scope);
		container.querySelectorAll("[data-bot-category-control]").forEach((control) => control.addEventListener("click", (event) => event.stopPropagation()));
		container.querySelectorAll(`[data-bot-category-policy="${scope}"]`).forEach((categoryInput) => {
			categoryInput.addEventListener("change", () => {
				container.querySelectorAll(`[data-bot-policy="${scope}"]`).forEach((input) => {
					if (input.dataset.botCategory === categoryInput.value) input.checked = categoryInput.checked;
				});
				syncBotCategoryControls(scope);
			});
		});
		container.querySelectorAll(`[data-bot-policy="${scope}"]`).forEach((input) => input.addEventListener("change", () => syncBotCategoryControls(scope)));
		syncBotCategoryControls(scope);
	}
}

export function setBlockedBots(scope, ids = []) {
	const selected = new Set(ids);
	document.querySelectorAll(`[data-bot-policy="${scope}"]`).forEach((input) => {
		input.checked = selected.has(input.value);
	});
	syncBotCategoryControls(scope);
}

export function selectedBlockedBots(scope) {
	return [...document.querySelectorAll(`[data-bot-policy="${scope}"]:checked`)].map((input) => input.value);
}

export function networkPrivacyCategoryLabel(id) {
	return store.networkPrivacyCategories.find((category) => category.id === id)?.label ?? id;
}

export function renderNetworkPrivacyControls(containerId, prefix) {
	const container = byId(containerId);
	container.innerHTML = store.networkPrivacyCategories
		.map((category) => {
			const description = category.description ? `<small class="muted">${escapeHtml(category.description)}</small>` : "";
			return `<label><span>${escapeHtml(category.label)}</span><select data-network-privacy="${prefix}" data-network-privacy-category="${escapeHtml(category.id)}" class="select"><option value="disabled">Disabled</option><option value="monitor">Identify only</option><option value="block">Identify and block</option></select>${description}</label>`;
		})
		.join("");
}

export function writeNetworkPrivacyPolicy(prefix, policy) {
	const value = policy ?? {};
	document.querySelectorAll(`[data-network-privacy="${prefix}"]`).forEach((select) => {
		select.value = value[select.dataset.networkPrivacyCategory] ?? "disabled";
	});
}

export function readNetworkPrivacyPolicy(prefix) {
	const result = {};
	document.querySelectorAll(`[data-network-privacy="${prefix}"]`).forEach((select) => {
		result[select.dataset.networkPrivacyCategory] = select.value;
	});
	return result;
}

const CROWDSEC_POLICY_DEFAULTS = { ban: "monitor", captcha: "monitor", appsec: "disabled" };

export function writeCrowdSecPolicy(prefix, policy) {
	const value = policy ?? CROWDSEC_POLICY_DEFAULTS;
	byId(`${prefix}CrowdSecBan`).value = value.ban ?? "monitor";
	byId(`${prefix}CrowdSecCaptcha`).value = value.captcha ?? "monitor";
	byId(`${prefix}CrowdSecAppsec`).value = value.appsec ?? "disabled";
}

export function readCrowdSecPolicy(prefix) {
	return {
		ban: byId(`${prefix}CrowdSecBan`).value,
		captcha: byId(`${prefix}CrowdSecCaptcha`).value,
		appsec: byId(`${prefix}CrowdSecAppsec`).value,
	};
}

export function updateRouteCrowdSecControls() {
	byId("routeCrowdSecSettings").classList.toggle("hidden", byId("routeCrowdSecPolicyMode").value === "inherit");
}

export function updateRouteNetworkPrivacyControls() {
	byId("routeNetworkPrivacySettings").classList.toggle("hidden", byId("routeNetworkPrivacyPolicyMode").value === "inherit");
}

export function updateRouteBotPolicyControls() {
	byId("routeBotPolicySettings").classList.toggle("hidden", byId("routeBotPolicyMode").value === "inherit");
}

export function bindPolicyControlsActions() {
	byId("routeBotPolicyMode").addEventListener("change", updateRouteBotPolicyControls);
	byId("routeNetworkPrivacyPolicyMode").addEventListener("change", updateRouteNetworkPrivacyControls);
	byId("routeCrowdSecPolicyMode").addEventListener("change", updateRouteCrowdSecControls);
}

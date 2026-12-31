import { byId, escapeHtml } from "../admin-shared.js";
import { store } from "./store.js";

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

export function readStreamNetworkPrivacyPolicy() {
	const result = {};
	document.querySelectorAll('[data-network-privacy="streamNetworkPrivacy"]').forEach((select) => {
		result[select.dataset.networkPrivacyCategory] = select.value;
	});
	return result;
}

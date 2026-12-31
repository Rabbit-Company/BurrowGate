import { setPendingDurabilityWarning } from "../admin-shared.js";
import { ADMIN_API, mutationHeaders } from "./config.js";
import { store } from "./store.js";

export function debounce(callback, delay = 300) {
	let timer;
	return (...args) => {
		clearTimeout(timer);
		timer = setTimeout(() => callback(...args), delay);
	};
}

export async function api(path, options = {}, siteScoped = true) {
	const target = new URL(`${ADMIN_API}${path}`, location.origin);
	if (siteScoped && store.selectedSiteId) target.searchParams.set("siteId", store.selectedSiteId);
	const response = await fetch(`${target.pathname}${target.search}`, {
		...options,
		headers: { ...mutationHeaders, ...(options.headers ?? {}) },
	});
	if (response.status === 401) {
		location.href = "/_burrowgate/admin/login";
		throw new Error("Unauthorized");
	}
	const data = await response.json();
	if (!response.ok) throw new Error(data.error ?? "Request failed");
	if (data && typeof data === "object" && "durabilityConfirmed" in data) setPendingDurabilityWarning(data.durabilityConfirmed === false);
	return data;
}

export function queryString(parameters) {
	const search = new URLSearchParams();
	for (const [key, value] of Object.entries(parameters)) {
		if (value !== "" && value !== undefined && value !== null) search.set(key, String(value));
	}
	return search.toString();
}

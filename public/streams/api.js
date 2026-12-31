import { setPendingDurabilityWarning } from "../admin-shared.js";
import { ADMIN_API, mutationHeaders } from "./config.js";

export function queryString(values) {
	const query = new URLSearchParams();
	for (const [key, value] of Object.entries(values)) if (value !== "" && value !== null && value !== undefined) query.set(key, String(value));
	return query.toString();
}

export async function api(path, options = {}) {
	const response = await fetch(`${ADMIN_API}${path}`, { ...options, headers: { ...mutationHeaders, ...(options.headers ?? {}) } });
	if (response.status === 401) {
		location.href = "/_burrowgate/admin/login";
		throw new Error("Unauthorized");
	}
	const data = await response.json();
	if (!response.ok) throw new Error(data.error ?? "Request failed");
	if (data && typeof data === "object" && "durabilityConfirmed" in data) setPendingDurabilityWarning(data.durabilityConfirmed === false);
	return data;
}

export function debounce(callback, delay = 300) {
	let timer;
	return (...args) => {
		clearTimeout(timer);
		timer = setTimeout(() => callback(...args), delay);
	};
}

const OPTIONS_URL = "/_burrowgate/api/admin/tunnels/options";

let known = [];
let loading = null;

export async function loadTunnelOptions(refresh = false) {
	if (!loading || refresh) {
		loading = fetch(OPTIONS_URL, { headers: { "x-burrowgate-admin": "1" } })
			.then(async (response) => (response.ok ? ((await response.json()).items ?? []) : []))
			.catch(() => [])
			.then((items) => {
				known = items;
				return items;
			});
	}
	return await loading;
}

export function knownTunnels() {
	return known;
}

export function tunnelLabel(id) {
	if (!id) return "";
	const tunnel = known.find((item) => item.id === id);
	return tunnel ? tunnel.name : "a tunnel that no longer exists";
}

function option(value, label) {
	const element = document.createElement("option");
	element.value = value;
	element.textContent = label;
	return element;
}

function render(select, items, selectedId) {
	const options = [option("", "No tunnel, connect directly")];
	for (const item of items) options.push(option(item.id, `${item.name}${item.enabled ? (item.connected ? "" : " (agent offline)") : " (disabled)"}`));
	if (selectedId && !items.some((item) => item.id === selectedId)) options.push(option(selectedId, "A tunnel that no longer exists"));
	select.replaceChildren(...options);
	select.value = selectedId;
}

export async function fillTunnelSelect(select, selectedId = "", refresh = false) {
	render(select, known, selectedId);
	const items = await loadTunnelOptions(refresh);
	render(select, items, select.value);
	return items;
}

export function tunnelRateValue(mbps) {
	return Number(mbps) > 0 ? String(mbps) : "";
}

export function tunnelRateFromInput(input) {
	const raw = input.value.trim();
	return raw === "" ? 0 : Number(raw);
}

export function tunnelRateSummary(fromHomeMbps, toHomeMbps) {
	const parts = [];
	if (Number(fromHomeMbps) > 0) parts.push(`${fromHomeMbps} Mbit/s from home`);
	if (Number(toHomeMbps) > 0) parts.push(`${toHomeMbps} Mbit/s towards home`);
	return parts.length ? parts.join(", ") : "no speed limit";
}

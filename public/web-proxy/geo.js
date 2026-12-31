import { byId, escapeHtml } from "../admin-shared.js";
import { api, queryString } from "./api.js";
import { rangeDurationLabel, rangeQuery } from "./date-range.js";
import { formatBytes, formatNumber, truncate } from "./format.js";
import { store } from "./store.js";

let geoMapGeometry = null;

let geoMetrics = null;

let topListData = null;

let geoZoom = null;

const GEO_ZOOM_MAX_SCALE = 8;

export const GEO_TAB_CONFIG = {
	traffic: { geoScope: "requests", label: "Requests", unit: "requests", topList: "referrers", refererScope: "requests" },
	bandwidth: { geoScope: "bandwidth", label: "Client bandwidth", unit: "bytes", topList: "none" },
	sessions: { geoScope: "sessions", label: "Sessions created", unit: "sessions", topList: "usernames", usernameSource: "sessions" },
	rules: { geoScope: "blocked", label: "Blocked requests", unit: "blocked requests", topList: "ips", ipScope: "blocked" },
	protection: { geoScope: "protection", label: "Matched requests", unit: "matched requests", topList: "paths", pathScope: "protection" },
	cache: { geoScope: "cache", label: "Cache hits", unit: "cache hits", topList: "referrers", refererScope: "cache" },
	access: { geoScope: "access", label: "Authentication events", unit: "auth events", topList: "usernames", usernameSource: "access" },
	routes: { geoScope: "routes", label: "Route enforcement actions", unit: "enforcement actions", topList: "ips", ipScope: "routes" },
	sites: { geoScope: "sites", label: "Requests (all sites)", unit: "requests", topList: "referrers", refererScope: "sites" },
};

const SUPPLEMENTAL_TOP_LIST_CONFIG = {
	topBots: { geoScope: "bots", topList: "bots" },
	topPathsAll: { geoScope: "paths-requests", topList: "paths", pathScope: "requests" },
	topIpsBandwidth: { geoScope: "bandwidth-ips", topList: "ipsBandwidth" },
};

function geoConfigForScope(scope) {
	const allEntries = [...Object.values(GEO_TAB_CONFIG), ...Object.values(SUPPLEMENTAL_TOP_LIST_CONFIG)];
	return allEntries.find((entry) => entry.geoScope === scope) ?? GEO_TAB_CONFIG.traffic;
}

let geoRequestId = 0;

let topListRequestId = 0;

let asnRequestId = 0;

let asnMetrics = null;

export function countryDisplayName(code, fallback = "") {
	if (code === "ZZ") return "Unknown";
	if (code === "XX") return "Local / private network";
	try {
		return new Intl.DisplayNames(["en"], { type: "region" }).of(code) ?? (fallback || code);
	} catch {
		return fallback || code;
	}
}

function populateCountrySelects() {
	if (!geoMapGeometry) return;
	const countries = [...geoMapGeometry.paths.entries()]
		.map(([code, path]) => ({ code, name: path.dataset.name || countryDisplayName(code) }))
		.sort((left, right) => left.name.localeCompare(right.name));
	countries.push({ code: "ZZ", name: "Unknown / unmapped" }, { code: "XX", name: "Local / private network" });
	const configurations = [
		["eventCountry", "All countries"],
		["bandwidthCountry", "All countries"],
		["sessionCountry", "All countries"],
		["countryRuleCountry", "Select country"],
		["routeCountryRuleCountry", "Select country"],
	];
	for (const [id, emptyLabel] of configurations) {
		const select = byId(id);
		if (!select) continue;
		const current = select.value;
		select.innerHTML = `<option value="">${emptyLabel}</option>${countries.map((country) => `<option value="${country.code}">${escapeHtml(country.name)} (${country.code})</option>`).join("")}`;
		if ([...select.options].some((option) => option.value === current)) select.value = current;
	}
}

function geoLevel(value, maximum) {
	if (value <= 0 || maximum <= 0) return 0;
	return Math.max(1, Math.min(5, Math.ceil(Math.pow(value / maximum, 0.4) * 5)));
}

function positionGeoTooltip(event, content) {
	const tooltip = byId("geoTooltip");
	const wrapper = tooltip.parentElement;
	const rect = wrapper.getBoundingClientRect();
	tooltip.innerHTML = content;
	tooltip.classList.remove("hidden");
	const x = event?.clientX ? event.clientX - rect.left + 12 : 16;
	const y = event?.clientY ? event.clientY - rect.top + 12 : 16;
	tooltip.style.left = `${Math.min(Math.max(8, x), Math.max(8, rect.width - 190))}px`;
	tooltip.style.top = `${Math.min(Math.max(8, y), Math.max(8, rect.height - 70))}px`;
}

function hideGeoTooltip() {
	byId("geoTooltip").classList.add("hidden");
}

function parseGeoViewBox(svg) {
	const [x, y, width, height] = (svg.getAttribute("viewBox") ?? "0 0 1010 666").split(/\s+/).map(Number);
	return { x, y, width, height };
}

function clampGeoZoom() {
	const { base, current } = geoZoom;
	current.width = Math.min(base.width, Math.max(base.width / GEO_ZOOM_MAX_SCALE, current.width));
	current.height = current.width * (base.height / base.width);
	current.x = Math.min(base.x + base.width - current.width, Math.max(base.x, current.x));
	current.y = Math.min(base.y + base.height - current.height, Math.max(base.y, current.y));
}

function applyGeoZoom() {
	const { base, current } = geoZoom;
	byId("geoMap").setAttribute("viewBox", `${current.x} ${current.y} ${current.width} ${current.height}`);
	const zoomed = current.width < base.width - 0.5;
	byId("geoMapWrap").classList.toggle("geo-zoomed", zoomed);
	byId("geoZoomOut").disabled = !zoomed;
	byId("geoZoomReset").disabled = !zoomed;
	byId("geoZoomIn").disabled = current.width <= base.width / GEO_ZOOM_MAX_SCALE + 0.5;
}

function zoomGeoMapAt(clientX, clientY, factor) {
	const svg = byId("geoMap");
	const rect = svg.getBoundingClientRect();
	if (!rect.width || !rect.height) return;
	const { current } = geoZoom;
	const pointX = current.x + ((clientX - rect.left) / rect.width) * current.width;
	const pointY = current.y + ((clientY - rect.top) / rect.height) * current.height;
	const newWidth = current.width * factor;
	const scaleChange = newWidth / current.width;
	current.width = newWidth;
	current.height = newWidth * (geoZoom.base.height / geoZoom.base.width);
	current.x = pointX - (pointX - current.x) * scaleChange;
	current.y = pointY - (pointY - current.y) * scaleChange;
	clampGeoZoom();
	applyGeoZoom();
}

function panGeoMap(deltaClientX, deltaClientY) {
	const svg = byId("geoMap");
	const rect = svg.getBoundingClientRect();
	if (!rect.width || !rect.height) return;
	const { current } = geoZoom;
	current.x -= (deltaClientX / rect.width) * current.width;
	current.y -= (deltaClientY / rect.height) * current.height;
	clampGeoZoom();
	applyGeoZoom();
}

function resetGeoZoom() {
	geoZoom.current = { ...geoZoom.base };
	applyGeoZoom();
}

function setupGeoMapZoom(svg) {
	geoZoom = { base: parseGeoViewBox(svg), current: parseGeoViewBox(svg) };
	applyGeoZoom();

	const wrap = byId("geoMapWrap");
	wrap.addEventListener(
		"wheel",
		(event) => {
			event.preventDefault();
			zoomGeoMapAt(event.clientX, event.clientY, event.deltaY < 0 ? 0.85 : 1 / 0.85);
		},
		{ passive: false },
	);

	let dragPointerId = null;
	let lastX = 0;
	let lastY = 0;
	svg.addEventListener("pointerdown", (event) => {
		if (event.button !== 0) return;
		dragPointerId = event.pointerId;
		lastX = event.clientX;
		lastY = event.clientY;
		svg.setPointerCapture(dragPointerId);
	});
	svg.addEventListener("pointermove", (event) => {
		if (event.pointerId !== dragPointerId) return;
		const deltaX = event.clientX - lastX;
		const deltaY = event.clientY - lastY;
		if (Math.abs(deltaX) < 1 && Math.abs(deltaY) < 1) return;
		hideGeoTooltip();
		panGeoMap(deltaX, deltaY);
		lastX = event.clientX;
		lastY = event.clientY;
	});
	const endGeoDrag = (event) => {
		if (event.pointerId !== dragPointerId) return;
		if (svg.hasPointerCapture(dragPointerId)) svg.releasePointerCapture(dragPointerId);
		dragPointerId = null;
	};
	svg.addEventListener("pointerup", endGeoDrag);
	svg.addEventListener("pointercancel", endGeoDrag);
	svg.addEventListener("dblclick", (event) => {
		event.preventDefault();
		zoomGeoMapAt(event.clientX, event.clientY, event.shiftKey ? 2 : 0.5);
	});

	byId("geoZoomIn").addEventListener("click", () => {
		const rect = svg.getBoundingClientRect();
		zoomGeoMapAt(rect.left + rect.width / 2, rect.top + rect.height / 2, 0.7);
	});
	byId("geoZoomOut").addEventListener("click", () => {
		const rect = svg.getBoundingClientRect();
		zoomGeoMapAt(rect.left + rect.width / 2, rect.top + rect.height / 2, 1 / 0.7);
	});
	byId("geoZoomReset").addEventListener("click", resetGeoZoom);
}

function renderGeoMap() {
	if (!geoMapGeometry || !geoMetrics) return;
	const config = geoConfigForScope(store.geoScopeSelection);
	const items = geoMetrics.items ?? [];
	const rangeDurationMs = geoMetrics.rangeDurationMs;
	const status = geoMetrics.status;
	const isBandwidth = config.unit === "bytes";
	const unit = config.unit;
	const metricTitle = config.label;
	const formatValue = isBandwidth ? formatBytes : formatNumber;
	const values = new Map(items.map((item) => [String(item.countryCode).toUpperCase(), Number(item.count)]));
	const maximum = Math.max(0, ...items.filter((item) => item.countryCode !== "ZZ" && item.countryCode !== "XX").map((item) => Number(item.count)));
	const total = items.reduce((sum, item) => sum + Number(item.count), 0);
	const rangeLabel = rangeDurationLabel(rangeDurationMs ?? store.selectedRangeTo - store.selectedRangeFrom);
	byId("geoSubtitle").textContent = `${metricTitle} by country (${rangeLabel})`;
	byId("geoTotal").textContent = isBandwidth ? formatBytes(total) : `${formatNumber(total)} ${unit}`;

	const svg = byId("geoMap");
	svg.setAttribute("aria-label", `World map showing ${unit} by country`);
	for (const [code, path] of geoMapGeometry.paths) {
		const value = values.get(code) ?? 0;
		const name = path.dataset.name ?? countryDisplayName(code);
		path.setAttribute("class", `geo-country geo-level-${geoLevel(value, maximum)}`);
		path.setAttribute("tabindex", value > 0 ? "0" : "-1");
		path.setAttribute("aria-label", `${name}: ${formatValue(value)}${isBandwidth ? "" : ` ${unit}`}`);
		path.dataset.value = String(value);
		path.dataset.unit = unit;
	}

	const sorted = [...items].sort((a, b) => Number(b.count) - Number(a.count));
	byId("geoCountryList").innerHTML =
		sorted.length === 0
			? '<p class="muted">No geographic data is available for this range.</p>'
			: sorted
					.slice(0, 10)
					.map((item) => {
						const code = String(item.countryCode).toUpperCase();
						const name = countryDisplayName(code);
						const percentage = total > 0 ? (Number(item.count) / total) * 100 : 0;
						return `<div class="geo-country-row"><div class="row between"><span><code>${escapeHtml(code)}</code> ${escapeHtml(name)}</span><strong>${formatValue(item.count)}</strong></div><div class="breakdown-track"><div style="width:${Math.max(1, percentage)}%"></div></div></div>`;
					})
					.join("");

	if (!status?.enabled) {
		byId("geoMapStatus").textContent = "GeoIP is disabled.";
		byId("geoMapStatus").classList.remove("hidden");
	} else if (!status.available) {
		byId("geoMapStatus").textContent = status.error ?? "GeoIP database is unavailable.";
		byId("geoMapStatus").classList.remove("hidden");
	} else {
		byId("geoMapStatus").classList.add("hidden");
	}
}

async function loadGeoMapGeometry() {
	if (geoMapGeometry) return;
	const response = await fetch("/_burrowgate/static/world.svg?v=2.0.0", { cache: "force-cache" });
	if (!response.ok) throw new Error("Unable to load world map");
	const documentNode = new DOMParser().parseFromString(await response.text(), "image/svg+xml");
	const sourceRoot = documentNode.documentElement;
	if (sourceRoot.nodeName.toLowerCase() === "parsererror") throw new Error("Invalid world map SVG");

	const svg = byId("geoMap");
	svg.setAttribute("viewBox", sourceRoot.getAttribute("viewBox") ?? "0 0 1010 666");
	svg.setAttribute("preserveAspectRatio", "xMidYMid meet");
	const fragment = document.createDocumentFragment();
	const paths = new Map();
	for (const sourcePath of sourceRoot.querySelectorAll("path")) {
		const code = String(sourcePath.id ?? "").toUpperCase();
		const data = sourcePath.getAttribute("d") ?? "";
		if (!code || !data) continue;
		const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
		const name = countryDisplayName(code, sourcePath.getAttribute("aria-label") ?? code);
		path.setAttribute("d", data);
		path.setAttribute("class", "geo-country geo-level-0");
		path.setAttribute("tabindex", "-1");
		path.dataset.code = code;
		path.dataset.name = name;
		path.dataset.value = "0";
		path.dataset.unit = "requests";
		const show = (event) =>
			positionGeoTooltip(
				event,
				`<strong>${escapeHtml(path.dataset.name)}</strong><span>${path.dataset.unit === "bytes" ? formatBytes(path.dataset.value) : `${formatNumber(path.dataset.value)} ${escapeHtml(path.dataset.unit)}`}</span>`,
			);
		path.addEventListener("pointerenter", show);
		path.addEventListener("pointermove", show);
		path.addEventListener("pointerleave", hideGeoTooltip);
		path.addEventListener("focus", show);
		path.addEventListener("blur", hideGeoTooltip);
		paths.set(code, path);
		fragment.append(path);
	}
	svg.replaceChildren(fragment);
	geoMapGeometry = { paths };
	populateCountrySelects();
	setupGeoMapZoom(svg);
}

async function loadGeoMetrics() {
	const requestId = ++geoRequestId;
	const config = geoConfigForScope(store.geoScopeSelection);
	await loadGeoMapGeometry();
	const result = await api(`/geo-metrics-tab?scope=${config.geoScope}&${queryString(rangeQuery())}`);
	if (requestId !== geoRequestId) return;
	geoMetrics = result;
	renderGeoMap();
}

async function loadAsnMetrics() {
	const requestId = ++asnRequestId;
	const scope = store.asnScopeSelection === "bandwidth" ? "requests" : store.asnScopeSelection;
	const result = await api(`/asn-metrics-tab?scope=${scope}&${queryString(rangeQuery())}`);
	if (requestId !== asnRequestId) return;
	asnMetrics = result;
	renderAsnList();
}

function renderAsnList() {
	if (!asnMetrics) return;
	const config = geoConfigForScope(store.asnScopeSelection === "bandwidth" ? "requests" : store.asnScopeSelection);
	const items = asnMetrics.items ?? [];
	const total = items.reduce((sum, item) => sum + Number(item.count), 0);
	const rangeLabel = rangeDurationLabel(asnMetrics.rangeDurationMs ?? store.selectedRangeTo - store.selectedRangeFrom);
	byId("asnSubtitle").textContent = `${config.label} by network provider (${rangeLabel})`;
	byId("asnTotal").textContent = `${formatNumber(total)} ${config.unit}`;
	byId("asnList").innerHTML =
		items.length === 0
			? '<p class="muted">No ASN data is available for this range.</p>'
			: items
					.map((item) => {
						const label = item.asn ? `AS${item.asn} ${item.org ?? ""}`.trim() : item.org || "Unknown";
						const percentage = total > 0 ? (Number(item.count) / total) * 100 : 0;
						return `<div class="geo-country-row"><div class="row between"><span title="${escapeHtml(label)}">${escapeHtml(truncate(label, 60))}</span><strong>${formatNumber(item.count)}</strong></div><div class="breakdown-track"><div style="width:${Math.max(1, percentage)}%"></div></div></div>`;
					})
					.join("");
	const status = asnMetrics.status;
	if (!status?.asn?.enabled) byId("asnSubtitle").title = "The ASN database is disabled.";
	else if (!status.asn.available) byId("asnSubtitle").title = status.asn.error ?? "The ASN database is unavailable.";
	else byId("asnSubtitle").title = "";
}

const TOP_LIST_KIND = {
	referrers: {
		endpoint: (config) => `referer-metrics-tab?scope=${config.refererScope}`,
		title: "Top referrers",
		field: "referrers",
		itemKey: "refererHost",
		subtitle: (rangeLabel) => `External referring domains for the selected range (${rangeLabel})`,
		empty: "No external referrers in this range.",
		totalUnit: "requests",
	},
	bots: {
		endpoint: () => "bot-metrics-tab",
		title: "Top bots",
		field: "bots",
		itemKey: "name",
		subtitle: (rangeLabel) => `Identified bot requests in the selected range (${rangeLabel})`,
		empty: "No identified bot requests in this range.",
		totalUnit: "requests",
	},
	usernames: {
		endpoint: (config) => (config.usernameSource === "sessions" ? "session-username-metrics" : "access-username-metrics"),
		title: "Top usernames",
		field: "usernames",
		itemKey: "username",
		subtitle: (rangeLabel) => `Most active usernames in the selected range (${rangeLabel})`,
		empty: "No activity in this range.",
		totalUnit: "events",
	},
	ips: {
		endpoint: (config) => `ip-metrics-tab?scope=${config.ipScope}`,
		title: "Top offending IPs",
		field: "ips",
		itemKey: "ip",
		subtitle: (rangeLabel) => `Source IPs generating the most activity in the selected range (${rangeLabel})`,
		empty: "No matching activity in this range.",
		totalUnit: "requests",
	},
	paths: {
		endpoint: (config) => `path-metrics-tab?scope=${config.pathScope}`,
		title: "Top targeted paths",
		field: "paths",
		itemKey: "path",
		subtitle: (rangeLabel) => `Paths generating the most activity in the selected range (${rangeLabel})`,
		empty: "No matching activity in this range.",
		totalUnit: "requests",
	},
	ipsBandwidth: {
		endpoint: () => "ip-bandwidth-metrics-tab",
		title: "Top IPs by bandwidth",
		field: "ips",
		itemKey: "ip",
		subtitle: (rangeLabel) => `Source IPs generating the most bandwidth in the selected range (${rangeLabel})`,
		empty: "No bandwidth activity in this range.",
		totalUnit: "bytes",
		formatCount: formatBytes,
	},
};

async function loadTopList() {
	const requestId = ++topListRequestId;
	const config = geoConfigForScope(store.topListScopeSelection);
	const kind = TOP_LIST_KIND[config.topList];
	const endpoint = kind.endpoint(config);
	const result = await api(`/${endpoint}${endpoint.includes("?") ? "&" : "?"}${queryString(rangeQuery())}`);
	if (requestId !== topListRequestId) return;
	topListData = result;
	renderRefererList();
}

export async function refreshGeoAndReferrers() {
	await Promise.all([loadGeoMetrics(), loadTopList(), loadAsnMetrics()]);
}

function renderRefererList() {
	const config = geoConfigForScope(store.topListScopeSelection);
	if (config.topList === "none" || !topListData) return;
	const kind = TOP_LIST_KIND[config.topList];
	const items = topListData[kind.field] ?? [];
	const visibleItems = config.topList === "bots" ? items.filter((item) => Number(item.count) > 0) : items;
	const total = items.reduce((sum, item) => sum + Number(item.count), 0);
	const rangeLabel = rangeDurationLabel(topListData.rangeDurationMs ?? store.selectedRangeTo - store.selectedRangeFrom);
	const formatCount = kind.formatCount ?? formatNumber;
	byId("refererTitle").textContent = byId("topListMode").selectedOptions[0]?.textContent ?? kind.title;
	byId("refererSubtitle").textContent = kind.subtitle(rangeLabel);
	byId("refererTotal").textContent = kind.formatCount ? formatCount(total) : `${formatNumber(total)} ${kind.totalUnit}`;
	byId("refererList").innerHTML =
		visibleItems.length === 0
			? `<p class="muted">${kind.empty}</p>`
			: visibleItems
					.map((item) => {
						const label = String(item[kind.itemKey] ?? "");
						const percentage = total > 0 ? (Number(item.count) / total) * 100 : 0;
						return `<div class="geo-country-row"><div class="row between"><span title="${escapeHtml(label)}">${escapeHtml(truncate(label, 60))}</span><strong>${formatCount(item.count)}</strong></div><div class="breakdown-track"><div style="width:${Math.max(1, percentage)}%"></div></div></div>`;
					})
					.join("");
}

export function bindGeoActions() {
	byId("geoMetricMode").addEventListener("change", (event) => {
		store.geoScopeSelection = event.currentTarget.value;
		void loadGeoMetrics();
	});
	byId("topListMode").addEventListener("change", (event) => {
		store.topListScopeSelection = event.currentTarget.value;
		void loadTopList();
	});
	byId("asnMetricMode").addEventListener("change", (event) => {
		store.asnScopeSelection = event.currentTarget.value;
		void loadAsnMetrics();
	});
}

import { byId, escapeHtml } from "../admin-shared.js";
import { formatBytes, formatNumber, rangeDurationLabel, truncate } from "./format.js";
import { store } from "./store.js";

let geoMapGeometry = null;

let geoZoom = null;

const GEO_ZOOM_MAX_SCALE = 8;

export function renderAsnList(asns) {
	const total = asns.reduce((sum, item) => sum + Number(item.connections), 0);
	byId("streamAsnTotal").textContent = formatNumber(total);
	byId("streamAsnList").innerHTML =
		asns.length === 0
			? '<p class="muted">No ASN data is available.</p>'
			: asns
					.map((item) => {
						const label = item.asn ? `AS${item.asn} ${item.org ?? ""}`.trim() : item.org || "Unknown";
						const percentage = total > 0 ? (Number(item.connections) / total) * 100 : 0;
						return `<div class="geo-country-row"><div class="row between"><span title="${escapeHtml(label)}">${escapeHtml(truncate(label, 60))}</span><strong>${formatNumber(item.connections)}</strong></div><div class="breakdown-track"><div style="width:${Math.max(1, percentage)}%"></div></div></div>`;
					})
					.join("");
}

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
		["connectionsCountry", "All countries"],
		["streamCountryRuleCountry", "Select country"],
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

export function renderGeoMap() {
	if (!geoMapGeometry) return;
	const mode = byId("geoMetricMode").value;
	const items = store.geoData[mode] ?? [];
	const values = new Map(items.map((item) => [String(item.countryCode).toUpperCase(), Number(item.count)]));
	const maximum = Math.max(0, ...items.filter((item) => item.countryCode !== "ZZ" && item.countryCode !== "XX").map((item) => Number(item.count)));
	const total = items.reduce((sum, item) => sum + Number(item.count), 0);
	const bandwidth = mode === "bandwidth";
	const title =
		mode === "active"
			? "Active connections"
			: mode === "events"
				? "Connections in traffic log"
				: mode === "blocked"
					? "Blocked connections"
					: "Proxied bandwidth";
	const unit = bandwidth ? "bytes" : mode === "active" ? "active connections" : mode === "blocked" ? "blocked connections" : "connections";
	const formatValue = bandwidth ? formatBytes : formatNumber;
	const rangeLabel = mode === "active" ? "live" : rangeDurationLabel(store.rangeTo - store.rangeFrom);
	byId("geoSubtitle").textContent = `${title} by country (${rangeLabel})`;
	byId("geoTotal").textContent = bandwidth ? formatBytes(total) : `${formatNumber(total)} ${unit}`;

	const svg = byId("geoMap");
	svg.setAttribute("aria-label", `World map showing ${unit} by country`);
	for (const [code, path] of geoMapGeometry.paths) {
		const value = values.get(code) ?? 0;
		const name = path.dataset.name ?? countryDisplayName(code);
		path.setAttribute("class", `geo-country geo-level-${geoLevel(value, maximum)}`);
		path.setAttribute("tabindex", value > 0 ? "0" : "-1");
		path.setAttribute("aria-label", `${name}: ${formatValue(value)}${bandwidth ? "" : ` ${unit}`}`);
		path.dataset.value = String(value);
		path.dataset.unit = unit;
		path.dataset.bandwidth = bandwidth ? "true" : "false";
	}

	const sorted = [...items].sort((left, right) => Number(right.count) - Number(left.count));
	byId("geoCountryList").innerHTML = sorted.length
		? sorted
				.slice(0, 10)
				.map((item) => {
					const code = String(item.countryCode).toUpperCase();
					const percentage = total > 0 ? (Number(item.count) / total) * 100 : 0;
					return `<div class="geo-country-row"><div class="row between"><span><code>${escapeHtml(code)}</code> ${escapeHtml(countryDisplayName(code))}</span><strong>${formatValue(item.count)}</strong></div><div class="breakdown-track"><div style="width:${Math.max(1, percentage)}%"></div></div></div>`;
				})
				.join("")
		: '<p class="muted">No geographic data is available for this view.</p>';

	if (!store.geoStatus?.enabled) {
		byId("geoMapStatus").textContent = "GeoIP is disabled.";
		byId("geoMapStatus").classList.remove("hidden");
	} else if (!store.geoStatus.available) {
		byId("geoMapStatus").textContent = store.geoStatus.error ?? "GeoIP database is unavailable.";
		byId("geoMapStatus").classList.remove("hidden");
	} else {
		byId("geoMapStatus").classList.add("hidden");
	}
}

export async function loadGeoMapGeometry() {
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
		path.setAttribute("d", data);
		path.setAttribute("class", "geo-country geo-level-0");
		path.setAttribute("tabindex", "-1");
		path.dataset.code = code;
		path.dataset.name = countryDisplayName(code, sourcePath.getAttribute("aria-label") ?? code);
		path.dataset.value = "0";
		path.dataset.unit = "connections";
		path.dataset.bandwidth = "false";
		const show = (event) =>
			positionGeoTooltip(
				event,
				`<strong>${escapeHtml(path.dataset.name)}</strong><span>${path.dataset.bandwidth === "true" ? formatBytes(path.dataset.value) : `${formatNumber(path.dataset.value)} ${escapeHtml(path.dataset.unit)}`}</span>`,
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

export function bindGeoActions() {
	byId("geoMetricMode").addEventListener("change", renderGeoMap);
}

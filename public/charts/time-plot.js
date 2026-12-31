import { axisTicks, niceMaximum, pointLabel } from "./chart-data.js";
import { element } from "./chart-tools.js";

const SVG = "http://www.w3.org/2000/svg";
const MARGIN = { top: 12, right: 14, bottom: 26 };
const DRAG_THRESHOLD = 6;
const HOLD_MS = 380;
const HOLD_TOLERANCE = 10;

function svg(name, attributes) {
	const node = document.createElementNS(SVG, name);
	for (const [key, value] of Object.entries(attributes)) {
		if (key === "style") node.style.cssText = value;
		else node.setAttribute(key, String(value));
	}
	return node;
}

function clamp(value, minimum, maximum) {
	return Math.min(maximum, Math.max(minimum, value));
}

function capture(node, pointerId) {
	try {
		node.setPointerCapture(pointerId);
	} catch {
		return;
	}
}

function leftMargin(labels) {
	const longest = Math.max(...labels.map((label) => label.length));
	return clamp(Math.round(longest * 6.4) + 16, 40, 104);
}

function barPath(left, bottom, barWidth, size, radius) {
	const top = bottom - size;
	return `M${left},${bottom} V${top + radius} Q${left},${top} ${left + radius},${top} H${left + barWidth - radius} Q${left + barWidth},${top} ${left + barWidth},${top + radius} V${bottom} Z`;
}

function drawBars(root, model, x, y, slot) {
	const barWidth = Math.max(2, Math.min(40, slot - 2));
	for (let index = 0; index < model.buckets.length; index += 1) {
		let base = 0;
		const top = model.series.findLastIndex((series) => (series.values[index] ?? 0) > 0);
		model.series.forEach((series, order) => {
			const value = series.values[index] ?? 0;
			if (value <= 0) return;
			const bottom = y(base);
			const size = Math.max(1, bottom - y(base + value) - (order === top ? 0 : 1));
			base += value;
			const radius = order === top ? Math.min(3, barWidth / 2, size) : 0;
			root.append(svg("path", { d: barPath(x(index) - barWidth / 2, bottom, barWidth, size, radius), style: `fill: ${series.color}` }));
		});
	}
}

function runs(values) {
	const found = [];
	let current = null;
	values.forEach((value, index) => {
		if (value === null) {
			current = null;
			return;
		}
		if (!current) {
			current = [];
			found.push(current);
		}
		current.push(index);
	});
	return found;
}

function drawLines(root, model, x, y) {
	const dots = [];
	const filled = model.series.length === 1;
	for (const series of model.series) {
		for (const run of runs(series.values)) {
			const points = run.map((index) => `${x(index).toFixed(1)},${y(series.values[index]).toFixed(1)}`);
			if (points.length === 1) {
				const [cx, cy] = points[0].split(",");
				root.append(svg("circle", { cx, cy, r: 2.5, style: `fill: ${series.color}` }));
				continue;
			}
			if (filled) {
				const first = x(run[0]).toFixed(1);
				const last = x(run[run.length - 1]).toFixed(1);
				root.append(svg("path", { class: "chart-area", d: `M${first},${y(0)} L${points.join(" L")} L${last},${y(0)} Z`, style: `fill: ${series.color}` }));
			}
			root.append(svg("path", { class: "chart-line", d: `M${points.join(" L")}`, style: `stroke: ${series.color}` }));
		}
		dots.push(svg("circle", { class: "chart-dot", r: 4, style: `fill: ${series.color}`, visibility: "hidden" }));
	}
	root.append(...dots);
	return dots;
}

function tooltipRow(color, value, label) {
	const line = element("div", "tooltip-row");
	const key = element("span", color ? "tooltip-key" : "tooltip-key empty");
	key.style.background = color;
	line.append(key, element("strong", "", value), element("span", "", label));
	return line;
}

export function drawTimePlot(plot, model, settings) {
	const width = Math.max(260, plot.clientWidth);
	const height = settings.height;
	const length = model.buckets.length;
	const stacked = model.kind === "bars";
	const selectable = typeof settings.onSelectRange === "function" && length >= 2;
	let highest = 0;
	for (let index = 0; index < length; index += 1) {
		const values = model.series.map((series) => series.values[index] ?? 0);
		highest = Math.max(highest, stacked ? values.reduce((sum, value) => sum + value, 0) : Math.max(0, ...values));
	}
	const maximum = niceMaximum(highest, model.valueFormat);
	const ticks = axisTicks(maximum);
	const tickLabels = ticks.map((value) => model.format(value));
	const left = leftMargin(tickLabels);
	const inner = { width: Math.max(40, width - left - MARGIN.right), height: height - MARGIN.top - MARGIN.bottom };
	const slot = inner.width / Math.max(1, length);
	const x = (index) => left + (stacked ? (index + 0.5) * slot : length > 1 ? (index / (length - 1)) * inner.width : inner.width / 2);
	const y = (value) => MARGIN.top + inner.height - (value / maximum) * inner.height;
	const root = svg("svg", {
		width,
		height,
		viewBox: `0 0 ${width} ${height}`,
		role: "img",
		tabindex: 0,
		class: selectable ? "chart-main selectable" : "chart-main",
	});
	root.setAttribute("aria-label", `${settings.description}. Use the left and right arrow keys to read each value.`);

	ticks.forEach((value, tick) => {
		root.append(svg("line", { class: tick === 0 ? "chart-axis" : "chart-grid", x1: left, x2: width - MARGIN.right, y1: y(value), y2: y(value) }));
		const label = svg("text", { class: "chart-tick", x: left - 8, y: y(value) + 4, "text-anchor": "end" });
		label.textContent = tickLabels[tick];
		root.append(label);
	});

	const labels = Math.max(1, Math.min(length, 8, Math.max(2, Math.floor(inner.width / 88))));
	let written = "";
	for (let position = 0; position < labels; position += 1) {
		const index = labels === 1 ? 0 : Math.round((position / (labels - 1)) * (length - 1));
		const text = pointLabel(model, index, false);
		if (text === written) continue;
		written = text;
		const anchor = labels === 1 ? "middle" : position === 0 ? "start" : position === labels - 1 ? "end" : "middle";
		const label = svg("text", {
			class: "chart-tick",
			x: anchor === "start" ? left : anchor === "end" ? width - MARGIN.right : x(index),
			y: height - 6,
			"text-anchor": anchor,
		});
		label.textContent = text;
		root.append(label);
	}

	const band = svg("rect", { class: "chart-band", y: MARGIN.top, height: inner.height, width: Math.max(2, slot), visibility: "hidden" });
	const crosshair = svg("line", { class: "chart-crosshair", y1: MARGIN.top, y2: MARGIN.top + inner.height, visibility: "hidden" });
	const selection = svg("rect", { class: "chart-selection", y: MARGIN.top, height: inner.height, visibility: "hidden" });
	root.append(stacked ? band : crosshair);
	let dots = [];
	if (stacked) drawBars(root, model, x, y, slot);
	else dots = drawLines(root, model, x, y);
	root.append(selection);

	const tooltip = element("div", "chart-tooltip");
	tooltip.hidden = true;
	let active = -1;
	let brush = null;
	let touch = null;
	let holdTimer = 0;

	const offsetOf = (clientX) => clamp(clientX - root.getBoundingClientRect().left - left, 0, inner.width);
	const indexAt = (clientX) => {
		const offset = offsetOf(clientX);
		return clamp(stacked ? Math.floor(offset / slot) : Math.round((offset / inner.width) * (length - 1)), 0, length - 1);
	};

	const hide = () => {
		active = -1;
		tooltip.hidden = true;
		band.setAttribute("visibility", "hidden");
		crosshair.setAttribute("visibility", "hidden");
		for (const dot of dots) dot.setAttribute("visibility", "hidden");
	};

	const show = (index) => {
		if (length === 0) return;
		active = clamp(index, 0, length - 1);
		const center = x(active);
		band.setAttribute("x", String(center - Math.max(2, slot) / 2));
		band.setAttribute("visibility", "visible");
		crosshair.setAttribute("x1", String(center));
		crosshair.setAttribute("x2", String(center));
		crosshair.setAttribute("visibility", "visible");
		model.series.forEach((series, order) => {
			const dot = dots[order];
			if (!dot) return;
			const value = series.values[active];
			dot.setAttribute("cx", String(center));
			dot.setAttribute("cy", String(y(value ?? 0)));
			dot.setAttribute("visibility", value === null ? "hidden" : "visible");
		});
		const ordered = stacked ? [...model.series].reverse() : model.series;
		tooltip.replaceChildren(
			element("div", "tooltip-title", pointLabel(model, active, true)),
			...ordered.map((series) => tooltipRow(series.color, model.format(series.values[active]), series.label)),
		);
		if (stacked && model.series.length > 1) {
			tooltip.append(tooltipRow("", model.format(model.series.reduce((sum, series) => sum + (series.values[active] ?? 0), 0)), "Total"));
		}
		tooltip.hidden = false;
		const tooltipWidth = tooltip.offsetWidth;
		const preferred = center + 14 + tooltipWidth > width ? center - 14 - tooltipWidth : center + 14;
		tooltip.style.left = `${clamp(preferred, 0, Math.max(0, width - tooltipWidth))}px`;
	};

	const drawSelection = (clientX) => {
		const from = left + offsetOf(Math.min(brush.from, clientX));
		const to = left + offsetOf(Math.max(brush.from, clientX));
		selection.setAttribute("x", String(from));
		selection.setAttribute("width", String(Math.max(0, to - from)));
		selection.setAttribute("visibility", "visible");
	};

	const clearHold = () => {
		clearTimeout(holdTimer);
		holdTimer = 0;
	};

	const finish = (event, apply) => {
		clearHold();
		touch = null;
		root.classList.remove("selecting");
		if (!brush) return;
		const from = brush.from;
		brush = null;
		selection.setAttribute("visibility", "hidden");
		if (!apply || Math.abs(event.clientX - from) <= DRAG_THRESHOLD) return;
		const low = offsetOf(Math.min(from, event.clientX));
		const high = offsetOf(Math.max(from, event.clientX));
		const first = clamp(stacked ? Math.floor(low / slot) : Math.floor((low / inner.width) * (length - 1)), 0, length - 1);
		const last = clamp(stacked ? Math.floor(high / slot) : Math.ceil((high / inner.width) * (length - 1)), first, length - 1);
		settings.onSelectRange(model.buckets[first], model.buckets[last] + model.bucketMs);
	};

	root.addEventListener("pointerdown", (event) => {
		if (event.pointerType === "mouse" && event.button !== 0) return;
		root.dataset.pointer = "true";
		root.focus({ preventScroll: true });
		show(indexAt(event.clientX));
		if (!selectable) return;
		if (event.pointerType === "touch") {
			touch = { id: event.pointerId, x: event.clientX, y: event.clientY };
			clearHold();
			holdTimer = setTimeout(() => {
				if (!touch) return;
				brush = { from: touch.x, id: touch.id };
				root.classList.add("selecting");
				capture(root, touch.id);
				drawSelection(touch.x);
			}, HOLD_MS);
			return;
		}
		event.preventDefault();
		capture(root, event.pointerId);
		brush = { from: event.clientX, id: event.pointerId };
	});
	root.addEventListener("pointermove", (event) => {
		if (touch && !brush && Math.hypot(event.clientX - touch.x, event.clientY - touch.y) > HOLD_TOLERANCE) clearHold();
		if (brush && event.pointerId === brush.id) {
			event.preventDefault();
			drawSelection(event.clientX);
		}
		show(indexAt(event.clientX));
	});
	root.addEventListener("pointerup", (event) => finish(event, true));
	root.addEventListener("pointercancel", (event) => finish(event, false));
	root.addEventListener("pointerleave", (event) => {
		if (!brush && event.pointerType === "mouse") hide();
	});
	root.addEventListener("contextmenu", (event) => {
		if (touch || brush) event.preventDefault();
	});
	root.addEventListener("blur", () => {
		delete root.dataset.pointer;
		hide();
	});
	root.addEventListener("keydown", (event) => {
		if (!["Shift", "Control", "Meta", "Alt"].includes(event.key)) delete root.dataset.pointer;
		if (event.key === "ArrowLeft" || event.key === "ArrowRight") {
			event.preventDefault();
			show(active === -1 ? length - 1 : active + (event.key === "ArrowLeft" ? -1 : 1));
		} else if (event.key === "Home") {
			event.preventDefault();
			show(0);
		} else if (event.key === "End") {
			event.preventDefault();
			show(length - 1);
		} else if (event.key === "Escape") {
			hide();
		}
	});

	const before = plot.querySelector("svg");
	const focused = before !== null && document.activeElement === before;
	if (focused && before.dataset.pointer) root.dataset.pointer = "true";
	plot.replaceChildren(root, tooltip);
	if (focused) root.focus({ preventScroll: true });
}

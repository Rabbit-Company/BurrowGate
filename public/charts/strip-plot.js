import { availabilityLabel, availabilityState, pointLabel, seriesFigures } from "./chart-data.js";
import { element } from "./chart-tools.js";

const RESERVED = 76;
const ROW_GAP = 8;
const STATES = ["healthy", "degraded", "down", "none"];
const STATE_NAMES = { healthy: "Healthy", degraded: "Some checks failed", down: "Down", none: "No checks" };

function clamp(value, minimum, maximum) {
	return Math.min(maximum, Math.max(minimum, value));
}

function tooltipRow(state, value, label) {
	const line = element("div", "tooltip-row");
	const key = element("span", "tooltip-key strip-key-swatch");
	key.dataset.state = state;
	line.append(key, element("strong", "", value), element("span", "", label));
	return line;
}

export function drawStripPlot(plot, model, settings) {
	const length = model.buckets.length;
	const root = element("div", "chart-strip");
	const tooltip = element("div", "chart-tooltip");
	const rows = [];
	let active = -1;

	const summary = model.series.map((series) => `${series.label} answered ${model.format(seriesFigures(model, series).average)} of checks`).join(". ");
	const rowHeight = clamp(Math.floor((settings.height - RESERVED) / Math.max(1, model.series.length)) - ROW_GAP, 24, 44);
	root.style.setProperty("--strip-row", `${rowHeight}px`);
	root.tabIndex = 0;
	root.setAttribute("role", "img");
	root.setAttribute("aria-label", `${settings.description}. ${summary}. Use the left and right arrow keys to read each interval.`);

	for (const series of model.series) {
		const row = element("div", "strip-row");
		const label = element("span", "strip-label", series.label);
		const cells = element("span", "strip-cells");
		label.title = series.label;
		const nodes = series.values.map((value) => {
			const cell = element("i", "strip-cell");
			cell.dataset.state = availabilityState(value);
			return cell;
		});
		cells.append(...nodes);
		row.append(label, cells, element("strong", "strip-figure", model.format(seriesFigures(model, series).average)));
		root.append(row);
		rows.push({ cells, nodes });
	}

	if (length > 0) {
		const axis = element("div", "strip-row strip-axis");
		const ends = element("span", "strip-ends");
		ends.append(element("span", "", pointLabel(model, 0, false)), element("span", "", pointLabel(model, length - 1, false)));
		axis.append(element("span"), ends, element("span"));
		root.append(axis);
	}

	const key = element("ul", "strip-key");
	for (const state of STATES) {
		const item = element("li");
		const swatch = element("span", "strip-key-swatch");
		swatch.dataset.state = state;
		item.append(swatch, document.createTextNode(STATE_NAMES[state]));
		key.append(item);
	}
	root.append(key);
	tooltip.hidden = true;

	const mark = (index, on) => {
		if (index < 0) return;
		for (const row of rows) row.nodes[index]?.classList.toggle("active", on);
	};

	const hide = () => {
		mark(active, false);
		active = -1;
		tooltip.hidden = true;
	};

	const show = (index) => {
		if (length === 0 || rows.length === 0) return;
		mark(active, false);
		active = clamp(index, 0, length - 1);
		mark(active, true);
		tooltip.replaceChildren(
			element("div", "tooltip-title", pointLabel(model, active, true)),
			...model.series.map((series) => {
				const value = series.values[active];
				return tooltipRow(availabilityState(value), value === null ? availabilityLabel(value) : model.format(value), series.label);
			}),
		);
		tooltip.hidden = false;
		const frame = plot.getBoundingClientRect();
		const cell = rows[0].nodes[active].getBoundingClientRect();
		const center = cell.left + cell.width / 2 - frame.left;
		const width = tooltip.offsetWidth;
		const preferred = center + 14 + width > frame.width ? center - 14 - width : center + 14;
		tooltip.style.left = `${clamp(preferred, 0, Math.max(0, frame.width - width))}px`;
		tooltip.style.top = `${rows[rows.length - 1].cells.getBoundingClientRect().bottom - frame.top + 8}px`;
	};

	const indexAt = (clientX) => {
		const frame = rows[0].cells.getBoundingClientRect();
		return clamp(Math.floor(((clientX - frame.left) / Math.max(1, frame.width)) * length), 0, length - 1);
	};

	root.addEventListener("pointermove", (event) => {
		if (rows.length > 0 && event.target instanceof Element && event.target.closest(".strip-cells")) show(indexAt(event.clientX));
		else if (event.pointerType === "mouse") hide();
	});
	root.addEventListener("pointerdown", (event) => {
		if (rows.length > 0 && event.target instanceof Element && event.target.closest(".strip-cells")) show(indexAt(event.clientX));
	});
	root.addEventListener("pointerleave", (event) => {
		if (event.pointerType === "mouse") hide();
	});
	root.addEventListener("blur", hide);
	root.addEventListener("keydown", (event) => {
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

	const focused = plot.contains(document.activeElement) && document.activeElement?.classList.contains("chart-strip");
	plot.replaceChildren(root, tooltip);
	if (focused) root.focus({ preventScroll: true });
}

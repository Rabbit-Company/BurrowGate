import { heatLevel, weekHourGrid } from "./chart-data.js";
import { element } from "./chart-tools.js";

const HOURS = 24;
const LABELLED_HOURS = 3;
const LEVELS = [1, 2, 3, 4, 5];

function clamp(value, minimum, maximum) {
	return Math.min(maximum, Math.max(minimum, value));
}

function hourLabel(hour) {
	return `${String(hour % HOURS).padStart(2, "0")}:00`;
}

export function drawHeatPlot(plot, model, settings) {
	const series = model.series[0];
	const root = element("div", "chart-heat");
	const tooltip = element("div", "chart-tooltip");
	tooltip.hidden = true;
	if (!series) {
		plot.replaceChildren(root, tooltip);
		return;
	}
	const grid = weekHourGrid(model, series);
	const table = element("div", "heat-grid");
	const nodes = [];
	let active = null;

	const rowHeight = Math.min(40, Math.max(22, Math.floor((settings.height - 80) / 7)));
	root.style.setProperty("--heat-row", `${rowHeight}px`);
	root.tabIndex = 0;
	plot.style.setProperty("--heat", series.color);
	root.setAttribute("role", "img");
	root.setAttribute(
		"aria-label",
		`${settings.description}. The busiest hour of the week averages ${model.format(grid.highest)}. Use the arrow keys to read each hour.`,
	);

	table.append(element("span"));
	for (let hour = 0; hour < HOURS; hour += 1) {
		table.append(element("span", "heat-hour", hour % LABELLED_HOURS === 0 ? String(hour).padStart(2, "0") : ""));
	}
	grid.days.forEach((day, dayIndex) => {
		table.append(element("span", "heat-day", day.slice(0, 3)));
		nodes.push(
			grid.cells[dayIndex].map((cell, hour) => {
				const node = element("i", "heat-cell");
				node.dataset.level = cell.average === null ? "none" : String(heatLevel(cell.average, grid.highest));
				node.dataset.day = String(dayIndex);
				node.dataset.hour = String(hour);
				table.append(node);
				return node;
			}),
		);
	});

	const key = element("div", "heat-key");
	key.append(element("span", "", "Fewer"));
	for (const level of LEVELS) {
		const swatch = element("i", "heat-cell");
		swatch.dataset.level = String(level);
		key.append(swatch);
	}
	key.append(element("span", "", `More, up to ${model.format(grid.highest)}`));
	root.append(table, key);

	const hide = () => {
		if (active) nodes[active.day][active.hour].classList.remove("active");
		active = null;
		tooltip.hidden = true;
	};

	const show = (day, hour) => {
		if (active) nodes[active.day][active.hour].classList.remove("active");
		active = { day: clamp(day, 0, grid.days.length - 1), hour: clamp(hour, 0, HOURS - 1) };
		const node = nodes[active.day][active.hour];
		const cell = grid.cells[active.day][active.hour];
		node.classList.add("active");
		const line = element("div", "tooltip-row");
		const swatch = element("span", "tooltip-key heat-cell");
		swatch.dataset.level = node.dataset.level;
		line.append(swatch, element("strong", "", model.format(cell.average)), element("span", "", series.label));
		tooltip.replaceChildren(element("div", "tooltip-title", `${grid.days[active.day]} ${hourLabel(active.hour)} to ${hourLabel(active.hour + 1)}`), line);
		if (cell.hours > 1) tooltip.append(element("div", "tooltip-note", `Average of ${cell.hours} ${grid.days[active.day]}s`));
		tooltip.hidden = false;
		const frame = plot.getBoundingClientRect();
		const box = node.getBoundingClientRect();
		const center = box.left + box.width / 2 - frame.left;
		const width = tooltip.offsetWidth;
		const preferred = center + 14 + width > frame.width ? center - 14 - width : center + 14;
		tooltip.style.left = `${clamp(preferred, 0, Math.max(0, frame.width - width))}px`;
		tooltip.style.top = `${box.bottom - frame.top + 8}px`;
	};

	const target = (event) => (event.target instanceof Element && event.target.dataset.day !== undefined ? event.target : null);

	root.addEventListener("pointermove", (event) => {
		const node = target(event);
		if (node) show(Number(node.dataset.day), Number(node.dataset.hour));
		else if (event.pointerType === "mouse") hide();
	});
	root.addEventListener("pointerdown", (event) => {
		const node = target(event);
		if (node) show(Number(node.dataset.day), Number(node.dataset.hour));
	});
	root.addEventListener("pointerleave", (event) => {
		if (event.pointerType === "mouse") hide();
	});
	root.addEventListener("blur", hide);
	root.addEventListener("keydown", (event) => {
		const moves = { ArrowLeft: [0, -1], ArrowRight: [0, 1], ArrowUp: [-1, 0], ArrowDown: [1, 0] };
		const move = moves[event.key];
		if (move) {
			event.preventDefault();
			const from = active ?? { day: 0, hour: 0 };
			show(from.day + (active ? move[0] : 0), from.hour + (active ? move[1] : 0));
		} else if (event.key === "Escape") {
			hide();
		}
	});

	const focused = plot.contains(document.activeElement) && document.activeElement?.classList.contains("chart-heat");
	plot.replaceChildren(root, tooltip);
	if (focused) root.focus({ preventScroll: true });
}

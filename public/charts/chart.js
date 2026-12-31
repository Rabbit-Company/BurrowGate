import { buildModel, csvRows, dataTable, hasData, hasTimeAxis, headlineLabel, seriesFigures, summaryTable, withSeries } from "./chart-data.js";
import { downloadCsv, element, expand, expandedHeight, expandedView, fileName, setTool, toolButton } from "./chart-tools.js";
import { drawCategoryPlot } from "./category-plot.js";
import { drawHeatPlot } from "./heat-plot.js";
import { drawStripPlot } from "./strip-plot.js";
import { drawTimePlot } from "./time-plot.js";

export { axisTimeLabel, toBitrate } from "./chart-data.js";
export { renderBreakdown } from "./breakdown.js";
export { renderSparkline } from "./sparkline.js";

const DEFAULT_HEIGHT = 260;
const COMPACT_HEIGHT = 210;
const COMPACT_WIDTH = 520;
const TALL_HEIGHT = 360;
const TALL_WIDTH = 860;
const LARGE_RESERVED = 250;
const LARGE_ROW = 38;
const LARGE_MINIMUM = 240;

const memory = new Map();
const mounted = new Map();
const observers = new WeakMap();

function remember(id) {
	let state = memory.get(id);
	if (!state) {
		state = { hidden: new Set(), table: false };
		memory.set(id, state);
	}
	return state;
}

function changed(id) {
	const live = (mounted.get(id) ?? []).filter((entry) => entry.container.isConnected);
	mounted.set(id, live);
	for (const entry of live) entry.render();
}

function htmlTable(table) {
	const node = element("table", "table");
	const head = node.createTHead().insertRow();
	for (const title of table.head) head.append(element("th", "", title));
	const body = node.createTBody();
	for (const cells of table.rows) {
		const row = body.insertRow();
		for (const cell of cells) row.insertCell().textContent = cell;
	}
	return node;
}

function summaryElement(model, blocks) {
	const table = summaryTable(model);
	const node = element("table", "table");
	const head = node.createTHead().insertRow();
	for (const title of table.head) head.append(element("th", "", title));
	const body = node.createTBody();
	for (const entry of table.rows) {
		const row = body.insertRow();
		const name = row.insertCell();
		name.className = "summary-name";
		if (entry.color && model.kind !== "strip") {
			const key = element("span", blocks ? "legend-key legend-block" : "legend-key");
			key.style.background = entry.color;
			name.append(key);
		}
		name.append(document.createTextNode(entry.label));
		for (const cell of entry.cells) row.insertCell().textContent = cell;
	}
	return node;
}

function legendItem(model, series, blocks, toggle) {
	const item = element("li");
	const control = element(toggle ? "button" : "span", toggle ? "legend-toggle" : "legend-toggle legend-static");
	const key = element("span", blocks ? "legend-key legend-block" : "legend-key");
	const figures = seriesFigures(model, series);
	key.style.background = series.color;
	control.append(key, element("span", "legend-label", series.label), element("span", "legend-figure", model.format(figures.headline)));
	control.title = `${headlineLabel(model)} ${model.format(figures.headline)}. Highest ${model.format(figures.peak)}.`;
	if (toggle) {
		control.type = "button";
		control.addEventListener("click", toggle);
	}
	item.append(control);
	return { item, control };
}

function plotHeight(plot, large, model) {
	if (large) {
		const rows = model.series.length + (!model.averaged && model.series.length > 1 ? 1 : 0);
		return Math.max(LARGE_MINIMUM, expandedHeight(LARGE_RESERVED + LARGE_ROW * Math.min(rows, 6)));
	}
	const width = plot.clientWidth;
	if (width > 0 && width < COMPACT_WIDTH) return COMPACT_HEIGHT;
	return width >= TALL_WIDTH ? TALL_HEIGHT : DEFAULT_HEIGHT;
}

function hint(model, selectable) {
	const fine = window.matchMedia("(pointer: fine)").matches;
	const parts = [];
	if (selectable) parts.push(fine ? "Drag across the chart to apply that period to the page." : "Press and hold, then drag, to apply a period to the page.");
	if (model.series.length > 1 && model.kind !== "strip") {
		parts.push(fine ? "Click a name above the chart to hide it." : "Tap a name above the chart to hide it.");
	}
	return parts.join(" ");
}

function mount(container, tools, model, options, large) {
	observers.get(container)?.disconnect();
	const id = options.id;
	const state = remember(id);
	const category = model.kind === "category";
	const timeAxis = hasTimeAxis(model);
	const blocks = model.kind !== "line";
	const filled = hasData(model);
	const selectable = timeAxis && typeof options.onSelectRange === "function" && model.buckets.length >= 2;
	const header = element("div", "chart-header");
	const keys = element("ul", "chart-legend");
	const stage = element("div", "chart-stage");
	const plot = element("div", category ? "chart-plot chart-plot-bars" : "chart-plot");
	const description = model.description || options.title;
	const empty = element("p", "chart-empty muted", model.emptyMessage);
	const tableView = element("div", "table-wrap chart-table");
	const summaryView = element("div", "table-wrap chart-summary");
	const tableTool = toolButton("table", "Show as table");
	const download = toolButton("download", "Download as CSV");
	const toggles = new Map();
	const labels = new Set(model.series.map((series) => series.label));

	for (const label of state.hidden) {
		if (!labels.has(label)) state.hidden.delete(label);
	}
	if (model.series.every((series) => state.hidden.has(series.label))) state.hidden.clear();

	const canToggle = model.series.length > 1 && model.kind !== "strip";
	for (const series of model.series) {
		const { item, control } = legendItem(
			model,
			series,
			blocks,
			canToggle
				? () => {
						if (state.hidden.has(series.label)) state.hidden.delete(series.label);
						else if (state.hidden.size < model.series.length - 1) state.hidden.add(series.label);
						changed(id);
					}
				: null,
		);
		if (canToggle) toggles.set(series.label, control);
		keys.append(item);
	}
	header.append(keys);
	header.hidden = model.series.length === 0 || model.kind === "strip" || (category && model.series.length < 2);
	stage.append(plot, empty);

	const render = () => {
		const shown = withSeries(model, (series) => !state.hidden.has(series.label));
		for (const [label, button] of toggles) button.setAttribute("aria-pressed", String(!state.hidden.has(label)));
		setTool(tableTool, state.table ? "chart" : "table", state.table ? "Show as chart" : "Show as table");
		stage.hidden = state.table;
		tableView.hidden = !state.table;
		empty.hidden = filled;
		plot.hidden = !timeAxis && !filled;
		if (large && !category) summaryView.replaceChildren(summaryElement(shown, blocks));
		if (state.table) {
			tableView.replaceChildren(htmlTable(dataTable(shown)));
		} else if (!filled && !timeAxis) {
			plot.replaceChildren();
		} else if (category) {
			drawCategoryPlot(plot, shown);
		} else if (model.kind === "strip") {
			drawStripPlot(plot, shown, { description, height: plotHeight(plot, false, shown) });
		} else if (model.kind === "heatmap") {
			drawHeatPlot(plot, shown, { description, height: plotHeight(plot, false, shown) });
		} else {
			drawTimePlot(plot, shown, {
				height: plotHeight(plot, large, shown),
				description,
				onSelectRange: selectable ? options.onSelectRange : null,
			});
		}
	};

	tableTool.addEventListener("click", () => {
		state.table = !state.table;
		changed(id);
	});
	download.addEventListener("click", () => downloadCsv(fileName(options.title), csvRows(model)));

	const actions = [tableTool, download];
	if (!large) {
		const open = toolButton("expand", "Show large view");
		open.dataset.expand = id;
		open.addEventListener("click", () => {
			const view = expand(id, options.title);
			mount(view.body, view.tools, model, options, true);
		});
		actions.push(open);
	}
	const focused = document.activeElement;
	const focusedTool = tools && focused ? [...tools.children].indexOf(focused) : -1;
	const focusedSeries = focused && container.contains(focused) ? focused.querySelector?.(".legend-label")?.textContent : null;
	tools?.replaceChildren(...actions);
	container.classList.remove("is-waiting");
	container.replaceChildren(header, stage, tableView);
	if (focusedTool >= 0) actions[Math.min(focusedTool, actions.length - 1)].focus({ preventScroll: true });
	if (focusedSeries) toggles.get(focusedSeries)?.focus({ preventScroll: true });
	if (large) {
		if (!category) container.append(summaryView);
		const text = hint(model, selectable);
		if (text) container.append(element("p", "chart-hint muted", text));
	}

	mounted.set(id, [...(mounted.get(id) ?? []).filter((entry) => entry.container !== container && entry.container.isConnected), { container, render }]);
	render();

	let lastWidth = plot.clientWidth;
	let scheduled = 0;
	const observer = new ResizeObserver(() => {
		if (!plot.isConnected) {
			observer.disconnect();
			return;
		}
		if (stage.hidden || plot.clientWidth === lastWidth || scheduled) return;
		scheduled = requestAnimationFrame(() => {
			scheduled = 0;
			if (!container.isConnected || stage.hidden || plot.clientWidth === lastWidth) return;
			lastWidth = plot.clientWidth;
			render();
		});
	});
	observer.observe(plot);
	observers.set(container, observer);
}

export function renderChart(container, definition, options) {
	const model = buildModel(definition, options);
	mount(container, options.tools ?? null, model, options, false);
	const view = expandedView(options.id);
	if (view) {
		view.heading.textContent = options.title;
		mount(view.body, view.tools, model, options, true);
	}
}

export function setChartWaiting(container) {
	container.classList.add("is-waiting");
}

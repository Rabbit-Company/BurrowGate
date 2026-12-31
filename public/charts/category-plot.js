import { element } from "./chart-tools.js";

export function drawCategoryPlot(plot, model) {
	const list = element("ol", "chart-bars");
	const totals = model.labels.map((_, index) => model.series.reduce((sum, series) => sum + series.values[index], 0));
	const highest = Math.max(0, ...totals);
	model.labels.forEach((label, index) => {
		const row = element("li", "chart-bar-row");
		const name = element("span", "chart-bar-label", label);
		name.title = label;
		const track = element("span", "chart-bar-track");
		for (const series of model.series) {
			const value = series.values[index];
			if (value <= 0 || highest <= 0) continue;
			const fill = element("span", "chart-bar-fill");
			fill.style.width = `${Math.max(0.5, (value / highest) * 100)}%`;
			fill.style.background = series.color;
			fill.title = `${series.label}: ${model.format(value)}`;
			track.append(fill);
		}
		row.append(name, track, element("strong", "chart-bar-value", model.format(totals[index])));
		list.append(row);
	});
	plot.replaceChildren(list);
}

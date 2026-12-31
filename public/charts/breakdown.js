import { element } from "./chart-tools.js";

export function renderBreakdown(container, items, format) {
	const visible = (items ?? []).filter((item) => Number(item.count) > 0);
	container.classList.toggle("hidden", visible.length === 0);
	if (visible.length === 0) {
		container.replaceChildren();
		return;
	}
	const highest = Math.max(...visible.map((item) => Number(item.count)));
	container.replaceChildren(
		...visible.map((item) => {
			const row = element("div", "breakdown-row");
			const line = element("div", "row between");
			const track = element("div", "breakdown-track");
			const fill = element("div");
			fill.style.width = `${Math.max(1, (Number(item.count) / highest) * 100)}%`;
			track.append(fill);
			line.append(element("span", "", String(item.label ?? "")), element("strong", "", format(item.count)));
			row.append(line, track);
			return row;
		}),
	);
}

const SVG = "http://www.w3.org/2000/svg";
const WIDTH = 100;
const HEIGHT = 26;
const INSET = 2;

export function sparklineGeometry(values, width = WIDTH, height = HEIGHT) {
	const points = (values ?? []).map((value) => (value === null || value === undefined || !Number.isFinite(Number(value)) ? null : Number(value)));
	const measured = points.filter((value) => value !== null);
	if (points.length < 2 || measured.length === 0) return null;
	const highest = Math.max(...measured);
	const lowest = Math.min(0, ...measured);
	const span = highest - lowest;
	const x = (index) => (index / (points.length - 1)) * width;
	const y = (value) => (span > 0 ? height - INSET - ((value - lowest) / span) * (height - INSET * 2) : height - INSET);
	const lines = [];
	const areas = [];
	let run = [];
	const close = () => {
		if (run.length === 0) return;
		const path = run.map(([px, py], index) => `${index === 0 ? "M" : "L"}${px.toFixed(2)},${py.toFixed(2)}`).join(" ");
		const first = run[0][0].toFixed(2);
		const last = run[run.length - 1][0].toFixed(2);
		lines.push(run.length === 1 ? `${path} h0.01` : path);
		if (run.length > 1) areas.push(`${path} L${last},${height} L${first},${height} Z`);
		run = [];
	};
	points.forEach((value, index) => {
		if (value === null) close();
		else run.push([x(index), y(value)]);
	});
	close();
	return { width, height, line: lines.join(" "), area: areas.join(" ") };
}

export function renderSparkline(container, values) {
	const geometry = sparklineGeometry(values);
	if (!geometry) {
		container.replaceChildren();
		return;
	}
	const root = document.createElementNS(SVG, "svg");
	root.setAttribute("viewBox", `0 0 ${geometry.width} ${geometry.height}`);
	root.setAttribute("preserveAspectRatio", "none");
	root.setAttribute("aria-hidden", "true");
	root.setAttribute("focusable", "false");
	if (geometry.area) {
		const area = document.createElementNS(SVG, "path");
		area.setAttribute("class", "spark-area");
		area.setAttribute("d", geometry.area);
		root.append(area);
	}
	const line = document.createElementNS(SVG, "path");
	line.setAttribute("class", "spark-line");
	line.setAttribute("d", geometry.line);
	root.append(line);
	container.replaceChildren(root);
}

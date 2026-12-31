const TICKS = 4;
const AVERAGED_FORMATS = new Set(["duration", "percentage", "bitrate"]);

export const PALETTE = ["blue", "orange", "red", "teal", "green", "amber", "pink", "slate"];

export const COLORS = {
	blue: "var(--chart-requests, #2f6fec)",
	orange: "var(--chart-blocked, #f47230)",
	red: "var(--chart-errors, #d0352b)",
	teal: "var(--chart-latency, #00a888)",
	green: "var(--chart-series-5, #1a9e52)",
	amber: "var(--chart-series-6, #d6960f)",
	pink: "var(--chart-series-7, #d9488a)",
	slate: "var(--chart-series-8, #6b7788)",
	lime: "color-mix(in srgb, var(--chart-series-5, #1a9e52) 50%, var(--chart-series-6, #d6960f))",
	tangerine: "color-mix(in srgb, var(--chart-series-6, #d6960f) 50%, var(--chart-blocked, #f47230))",
	crimson: "color-mix(in srgb, var(--chart-errors, #d0352b) 68%, var(--text, #1b2330))",
};

const KINDS = { strip: "strip", heatmap: "heatmap", bar: "bars" };
const WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

function finite(value) {
	const number = Number(value);
	return Number.isFinite(number) ? number : 0;
}

function measured(value) {
	if (value === null || value === undefined) return null;
	const number = Number(value);
	return Number.isFinite(number) ? number : null;
}

function emptyTimeGrid(grid) {
	const bucketMs = Math.max(1, finite(grid.bucketMs) || 60_000);
	const count = Math.max(1, Math.round(finite(grid.bucketCount)) || 1);
	const end = Math.floor(finite(grid.end) / bucketMs) * bucketMs;
	return Array.from({ length: count }, (_, index) => ({ bucket: end - (count - index - 1) * bucketMs }));
}

export function toBitrate(definition, bucketMs) {
	if (definition.valueFormat !== "bytes" || !bucketMs) return definition;
	const bucketSeconds = bucketMs / 1000;
	return {
		...definition,
		valueFormat: "bitrate",
		data: (definition.data ?? []).map((point) => {
			const converted = { ...point };
			for (const dataset of definition.datasets ?? []) {
				const value = measured(point[dataset.key]);
				converted[dataset.key] = value === null ? null : (value * 8) / bucketSeconds;
			}
			return converted;
		}),
	};
}

export function axisTimeLabel(bucket, rangeMs, hour12) {
	const date = new Date(Number(bucket));
	if (Number(rangeMs) >= 24 * 3_600_000) {
		return date.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12 });
	}
	return date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12 });
}

export function buildModel(definition, options) {
	const timeSeries = Boolean(definition.timeSeries);
	const datasets = definition.datasets ?? [];
	const palette = options.palette ?? PALETTE;
	let points = definition.data ?? [];
	if (timeSeries && points.length === 0 && options.grid) points = emptyTimeGrid(options.grid);
	const valueFormat = definition.valueFormat ?? "number";
	const format = options.format ?? ((value) => String(Math.round(value)));
	return {
		kind: timeSeries ? (Object.hasOwn(KINDS, definition.type) ? KINDS[definition.type] : "line") : "category",
		description: [definition.title, definition.subtitle].filter(Boolean).join(". "),
		valueFormat,
		averaged: AVERAGED_FORMATS.has(valueFormat),
		format: (value) => (value === null || value === undefined ? "No data" : format(value)),
		emptyMessage: options.emptyMessage ?? definition.emptyMessage ?? "No data in this range.",
		timeLabel: options.timeLabel ?? ((bucket) => new Date(bucket).toLocaleString()),
		bucketMs: Math.max(1, finite(options.bucketMs) || 60_000),
		buckets: timeSeries ? points.map((point) => finite(point.bucket)) : [],
		labels: timeSeries ? [] : points.map((point) => String(point.label ?? "")),
		series: datasets.map((dataset, index) => ({
			key: dataset.key,
			label: String(dataset.label ?? dataset.key),
			color: COLORS[options.colors?.[dataset.key] ?? palette[index % palette.length]] ?? COLORS.blue,
			values: points.map((point) => (timeSeries ? measured(point[dataset.key]) : finite(point[dataset.key]))),
		})),
	};
}

export function pointCount(model) {
	return model.kind === "category" ? model.labels.length : model.buckets.length;
}

export function hasData(model) {
	if (model.kind === "strip") return model.series.some((series) => series.values.some((value) => value !== null));
	return model.series.some((series) => series.values.some((value) => value > 0));
}

export function hasTimeAxis(model) {
	return model.kind === "line" || model.kind === "bars";
}

export function availabilityState(value) {
	if (value === null || value === undefined) return "none";
	if (value >= 100) return "healthy";
	return value > 0 ? "degraded" : "down";
}

export function availabilityLabel(value) {
	return { none: "No checks", healthy: "Healthy", degraded: "Degraded", down: "Down" }[availabilityState(value)];
}

function localSlot(bucket) {
	const date = new Date(bucket);
	return { day: (date.getDay() + 6) % 7, hour: date.getHours() };
}

export function weekHourGrid(model, series, locate = localSlot) {
	const cells = WEEKDAYS.map(() => Array.from({ length: 24 }, () => ({ total: 0, hours: 0, average: null })));
	model.buckets.forEach((bucket, index) => {
		const value = series.values[index];
		if (value === null || value === undefined) return;
		const slot = locate(bucket);
		const cell = cells[slot.day]?.[slot.hour];
		if (!cell) return;
		cell.total += value;
		cell.hours += 1;
		cell.average = cell.total / cell.hours;
	});
	const highest = Math.max(0, ...cells.flat().map((cell) => cell.average ?? 0));
	return { days: WEEKDAYS, cells, highest };
}

export function heatLevel(value, highest) {
	if (value === null || value === undefined || !(highest > 0) || !(value > 0)) return 0;
	return Math.max(1, Math.min(5, Math.ceil((value / highest) * 5)));
}

export function withSeries(model, keep) {
	return { ...model, series: model.series.filter(keep) };
}

export function seriesFigures(model, series) {
	const values = series.values.filter((value) => value !== null);
	const total = values.reduce((sum, value) => sum + value, 0);
	const average = values.length > 0 ? total / values.length : null;
	return {
		total,
		average,
		peak: values.length > 0 ? Math.max(...values) : null,
		lowest: values.length > 0 ? Math.min(...values) : null,
		latest: values[values.length - 1] ?? null,
		headline: model.averaged ? average : total,
	};
}

export function headlineLabel(model) {
	return model.averaged ? "Average" : "Total";
}

export function pointLabel(model, index, detailed = true) {
	return model.kind === "category" ? (model.labels[index] ?? "") : model.timeLabel(model.buckets[index], detailed);
}

export function summaryTable(model) {
	const head = model.averaged ? ["In this period", "Average", "Lowest", "Highest", "Latest"] : ["In this period", "Total", "Highest"];
	const rows = model.series.map((series) => {
		const figures = seriesFigures(model, series);
		const cells = model.averaged ? [figures.average, figures.lowest, figures.peak, figures.latest] : [figures.total, figures.peak];
		return { label: series.label, color: series.color, cells: cells.map((value) => model.format(value)) };
	});
	if (!model.averaged && model.series.length > 1) {
		const combined = Array.from({ length: pointCount(model) }, (_, index) => model.series.reduce((sum, series) => sum + (series.values[index] ?? 0), 0));
		const total = combined.reduce((sum, value) => sum + value, 0);
		rows.push({ label: "All together", color: "", cells: [model.format(total), model.format(combined.length > 0 ? Math.max(...combined) : 0)] });
	}
	return { head, rows };
}

export function dataTable(model) {
	const head = [model.kind === "category" ? "Name" : "Time", ...model.series.map((series) => series.label)];
	const count = pointCount(model);
	const order = Array.from({ length: count }, (_, index) => (model.kind === "category" ? index : count - index - 1));
	return { head, rows: order.map((index) => [pointLabel(model, index), ...model.series.map((series) => model.format(series.values[index]))]) };
}

export function csvRows(model) {
	const units = { bytes: " (bytes)", duration: " (ms)", percentage: " (%)", bitrate: " (bits per second)" };
	const unit = units[model.valueFormat] ?? "";
	const rows = [[model.kind === "category" ? "Name" : "Time", ...model.series.map((series) => `${series.label}${unit}`)]];
	for (let index = 0; index < pointCount(model); index += 1) {
		rows.push([
			model.kind === "category" ? model.labels[index] : new Date(model.buckets[index]).toISOString(),
			...model.series.map((series) => (series.values[index] === null ? "" : Number(series.values[index].toFixed(3)))),
		]);
	}
	return rows;
}

function niceStep(value) {
	const part = value / TICKS;
	const magnitude = 10 ** Math.floor(Math.log10(part));
	const steps = magnitude >= 1 ? [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10] : [1, 2, 5, 10];
	const step = steps.find((candidate) => candidate * magnitude >= part) ?? 10;
	return step * magnitude;
}

export function niceMaximum(value, valueFormat) {
	if (!(value > 0)) return TICKS;
	if (valueFormat === "percentage" && value > 50 && value <= 100) return 100;
	if (valueFormat === "bytes" || valueFormat === "bitrate") {
		const base = valueFormat === "bytes" ? 1024 : 1000;
		const scale = base ** Math.max(0, Math.floor(Math.log(Math.max(value, 1)) / Math.log(base)));
		return niceStep(value / scale) * TICKS * scale;
	}
	if (valueFormat === "duration") {
		const scale = value >= 60_000 ? 60_000 : value >= 1_000 ? 1_000 : 1;
		return niceStep(value / scale) * TICKS * scale;
	}
	const step = niceStep(value);
	return (valueFormat === "number" ? Math.max(1, Math.ceil(step)) : step) * TICKS;
}

export function axisTicks(maximum) {
	return Array.from({ length: TICKS + 1 }, (_, tick) => (maximum / TICKS) * tick);
}

import { describe, expect, test } from "bun:test";
import {
	availabilityLabel,
	availabilityState,
	axisTicks,
	buildModel,
	csvRows,
	dataTable,
	hasData,
	hasTimeAxis,
	heatLevel,
	niceMaximum,
	seriesFigures,
	summaryTable,
	toBitrate,
	weekHourGrid,
} from "../public/charts/chart-data.js";
import { sparklineGeometry } from "../public/charts/sparkline.js";
import { csvText, fileName } from "../public/charts/chart-tools.js";

const HOUR = 3_600_000;

function timeDefinition(overrides: Record<string, unknown> = {}) {
	return {
		title: "Traffic volume",
		timeSeries: true,
		valueFormat: "number",
		datasets: [
			{ key: "requests", label: "Requests" },
			{ key: "blocked", label: "Blocked" },
		],
		data: [
			{ bucket: 0, requests: 10, blocked: 1 },
			{ bucket: HOUR, requests: null, blocked: null },
			{ bucket: 2 * HOUR, requests: 30, blocked: 0 },
		],
		...overrides,
	};
}

describe("chart model", () => {
	test("keeps buckets without data as gaps instead of zeros", () => {
		const model = buildModel(timeDefinition(), { bucketMs: HOUR });
		expect(model.kind).toBe("line");
		expect(model.series[0]!.values).toEqual([10, null, 30]);
		expect(model.format(null)).toBe("No data");
	});

	test("totals counts and averages measured values only", () => {
		const counts = buildModel(timeDefinition(), { bucketMs: HOUR });
		expect(seriesFigures(counts, counts.series[0]!)).toMatchObject({ total: 40, peak: 30, headline: 40 });
		const latency = buildModel(timeDefinition({ valueFormat: "duration" }), { bucketMs: HOUR });
		expect(seriesFigures(latency, latency.series[0]!)).toMatchObject({ average: 20, lowest: 10, headline: 20 });
	});

	test("adds a combined row to the summary of counted series", () => {
		const summary = summaryTable(buildModel(timeDefinition(), { bucketMs: HOUR }));
		expect(summary.head).toEqual(["In this period", "Total", "Highest"]);
		expect(summary.rows.map((row: { label: string }) => row.label)).toEqual(["Requests", "Blocked", "All together"]);
		expect(summary.rows[2]!.cells).toEqual(["41", "30"]);
	});

	test("draws an empty time grid when the server sends no points", () => {
		const model = buildModel(timeDefinition({ data: [] }), { bucketMs: HOUR, grid: { bucketMs: HOUR, bucketCount: 4, end: 10 * HOUR } });
		expect(model.buckets).toEqual([7 * HOUR, 8 * HOUR, 9 * HOUR, 10 * HOUR]);
		expect(hasData(model)).toBe(false);
	});

	test("lists the newest bucket first in the table view", () => {
		const table = dataTable(buildModel(timeDefinition(), { bucketMs: HOUR, timeLabel: (bucket: number) => `t${bucket / HOUR}` }));
		expect(table.head).toEqual(["Time", "Requests", "Blocked"]);
		expect(table.rows.map((row) => row[0])).toEqual(["t2", "t1", "t0"]);
		expect(table.rows[1]).toEqual(["t1", "No data", "No data"]);
	});

	test("treats a chart without a time axis as categories", () => {
		const model = buildModel({ datasets: [{ key: "count", label: "Requests" }], data: [{ label: "/login", count: 4 }] }, {});
		expect(model.kind).toBe("category");
		expect(model.labels).toEqual(["/login"]);
	});

	test("converts bytes per bucket into bits per second", () => {
		const converted = toBitrate(
			{
				valueFormat: "bytes",
				datasets: [{ key: "sent" }],
				data: [
					{ bucket: 0, sent: 7_500 },
					{ bucket: 1, sent: null },
				],
			},
			60_000,
		);
		expect(converted.valueFormat).toBe("bitrate");
		expect(converted.data).toEqual([
			{ bucket: 0, sent: 1_000 },
			{ bucket: 1, sent: null },
		]);
	});
});

describe("chart axis", () => {
	test("never draws an axis shorter than its highest value", () => {
		for (const format of ["number", "bytes", "bitrate", "duration", "percentage"]) {
			for (const value of [0.4, 1, 3, 7, 49, 99, 100, 101, 1_023, 1_025, 59_999, 61_000, 123_456_789]) {
				expect(niceMaximum(value, format)).toBeGreaterThanOrEqual(value);
			}
		}
	});

	test("uses whole numbers for counts and caps percentages at 100", () => {
		expect(niceMaximum(0, "number")).toBe(4);
		expect(niceMaximum(3, "number")).toBe(4);
		expect(axisTicks(niceMaximum(3, "number")).every((tick) => Number.isInteger(tick))).toBe(true);
		expect(niceMaximum(87, "percentage")).toBe(100);
	});
});

describe("chart export", () => {
	test("writes ISO times, units in the header and blanks for gaps", () => {
		const rows = csvRows(buildModel(timeDefinition({ valueFormat: "duration" }), { bucketMs: HOUR }));
		expect(rows[0]).toEqual(["Time", "Requests (ms)", "Blocked (ms)"]);
		expect(rows[1]).toEqual(["1970-01-01T00:00:00.000Z", 10, 1]);
		expect(rows[2]).toEqual(["1970-01-01T01:00:00.000Z", "", ""]);
	});

	test("neutralises spreadsheet formulas and quotes separators", () => {
		const text = csvText([
			["Name", "Requests"],
			['=HYPERLINK("https://example.test")', 3],
			["+1", -4],
			["a,b", null],
		]);
		expect(text).toBe('Name,Requests\r\n"\'=HYPERLINK(""https://example.test"")",3\r\n\'+1,-4\r\n"a,b",\r\n');
	});

	test("derives a safe file name from the chart title", () => {
		expect(fileName("Traffic volume / Requests")).toBe("traffic-volume-requests.csv");
		expect(fileName("../../")).toBe("chart.csv");
	});
});

describe("availability strip and weekday heatmap", () => {
	const DAY = 24 * HOUR;
	const utcSlot = (bucket: number) => {
		const date = new Date(bucket);
		return { day: (date.getUTCDay() + 6) % 7, hour: date.getUTCHours() };
	};

	test("treats a fully failed interval as data, not as an empty chart", () => {
		const definition = { type: "strip", timeSeries: true, valueFormat: "percentage", datasets: [{ key: "a", label: "Primary" }] };
		const down = buildModel({ ...definition, data: [{ bucket: 0, a: 0 }] }, { bucketMs: HOUR });
		expect(down.kind).toBe("strip");
		expect(hasData(down)).toBe(true);
		expect(hasTimeAxis(down)).toBe(false);
		expect(hasData(buildModel({ ...definition, data: [{ bucket: 0, a: null }] }, { bucketMs: HOUR }))).toBe(false);
	});

	test("names each availability state", () => {
		expect([null, 100, 99.9, 0.1, 0].map((value) => availabilityState(value))).toEqual(["none", "healthy", "degraded", "degraded", "down"]);
		expect(availabilityLabel(null)).toBe("No checks");
	});

	test("averages the same hour of the same weekday across weeks", () => {
		const monday = Date.UTC(2026, 10, 2, 9);
		const model = buildModel(
			{
				type: "heatmap",
				timeSeries: true,
				datasets: [{ key: "requests", label: "Requests" }],
				data: [
					{ bucket: monday, requests: 10 },
					{ bucket: monday + 7 * DAY, requests: 30 },
					{ bucket: monday + DAY + 14 * HOUR, requests: 8 },
				],
			},
			{ bucketMs: HOUR },
		);
		expect(model.kind).toBe("heatmap");
		const grid = weekHourGrid(model, model.series[0]!, utcSlot);
		expect(grid.days[0]).toBe("Monday");
		expect(grid.cells[0]![9] as unknown).toEqual({ total: 40, hours: 2, average: 20 });
		expect(grid.cells[1]![23] as unknown).toEqual({ total: 8, hours: 1, average: 8 });
		expect(grid.cells[2]![0]).toEqual({ total: 0, hours: 0, average: null });
		expect(grid.highest).toBe(20);
	});

	test("keeps zero and missing hours out of the coloured levels", () => {
		expect(heatLevel(null, 20)).toBe(0);
		expect(heatLevel(0, 20)).toBe(0);
		expect(heatLevel(0.1, 20)).toBe(1);
		expect(heatLevel(20, 20)).toBe(5);
		expect(heatLevel(5, 0)).toBe(0);
	});

	test("falls back to a line chart for an unknown chart type", () => {
		expect(buildModel(timeDefinition({ type: "constructor" }), { bucketMs: HOUR }).kind).toBe("line");
		expect(buildModel(timeDefinition({ type: "bar" }), { bucketMs: HOUR }).kind).toBe("bars");
	});
});

describe("tile trend line", () => {
	test("draws nothing without at least two points and one measured value", () => {
		expect(sparklineGeometry([])).toBeNull();
		expect(sparklineGeometry([5])).toBeNull();
		expect(sparklineGeometry([null, null, null])).toBeNull();
	});

	test("stays inside its box and breaks the line at missing values", () => {
		const geometry = sparklineGeometry([0, 10, null, 5, 5], 100, 20)!;
		const numbers = [...geometry.line.matchAll(/(-?[\d.]+),(-?[\d.]+)/g)].map((match) => [Number(match[1]), Number(match[2])]);
		expect(geometry.line.match(/M/g)).toHaveLength(2);
		for (const [x, y] of numbers) {
			expect(x).toBeGreaterThanOrEqual(0);
			expect(x).toBeLessThanOrEqual(100);
			expect(y).toBeGreaterThanOrEqual(0);
			expect(y).toBeLessThanOrEqual(20);
		}
		expect(numbers[0]).toEqual([0, 18]);
		expect(numbers[1]).toEqual([25, 2]);
	});

	test("draws a flat line along the bottom when every value is zero", () => {
		const geometry = sparklineGeometry([0, 0, 0], 100, 20)!;
		expect(geometry.line).toBe("M0.00,18.00 L50.00,18.00 L100.00,18.00");
	});
});

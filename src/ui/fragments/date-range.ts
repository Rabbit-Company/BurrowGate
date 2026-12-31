import { dashboardScriptUrl } from "../assets.ts";
import { escapeHtml } from "../layout.ts";

type RangePreset = { hours: number; label: string };

export const SHORT_HISTORY_PRESETS: RangePreset[] = [
	{ hours: 1, label: "1 hour" },
	{ hours: 6, label: "6 hours" },
	{ hours: 72, label: "3 days" },
	{ hours: 168, label: "7 days" },
];

export const LONG_HISTORY_PRESETS: RangePreset[] = [
	{ hours: 1, label: "1 hour" },
	{ hours: 6, label: "6 hours" },
	{ hours: 168, label: "7 days" },
	{ hours: 720, label: "30 days" },
];

export function dateRangeBar(hint: string, presetList: RangePreset[] = SHORT_HISTORY_PRESETS, label = "Date range"): string {
	const presets = presetList
		.map((preset) => `<button class="button secondary compact" type="button" data-range-hours="${preset.hours}">${preset.label}</button>`)
		.join("");
	return `<section class="card range-bar" aria-label="${escapeHtml(label)}">
  <div class="range-fields">
    <label><span>From</span><input id="dateFrom" class="input" type="datetime-local" step="60"></label>
    <label><span>To</span><input id="dateTo" class="input" type="datetime-local" step="60"></label>
    <div class="range-actions"><button id="applyDateRange" class="button" type="button">Apply</button><button id="resetDateRange" class="button secondary" type="button">Last 24 hours</button></div>
  </div>
  <div class="range-presets" role="group" aria-label="Quick ranges">${presets}</div>
  <p class="range-hint muted" data-help>${escapeHtml(hint)}</p>
</section><script type="module" src="${dashboardScriptUrl("ui/range-presets.js")}"></script>`;
}

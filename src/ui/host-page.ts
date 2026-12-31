import { dateRangeBar, LONG_HISTORY_PRESETS } from "./fragments/date-range.ts";
import { help } from "./fragments/help.ts";
import { dashboardPage } from "./dashboard-shell.ts";

export function hostPage(): string {
	return dashboardPage({
		active: "host",
		title: "Host",
		subtitle: `Resource usage and internet connectivity for this host, independent of any single site or stream`,
		controls: `<label class="site-picker"><span>Live refresh</span><select id="liveRefreshInterval" class="select"><option value="1000">Every 1s</option><option value="3000" selected>Every 3s</option><option value="5000">Every 5s</option><option value="10000">Every 10s</option><option value="30000">Every 30s</option></select></label><label class="site-picker"><span>Date format</span><select id="dateTimeFormat" class="select"><option value="iso-24" selected>YYYY-MM-DD HH:mm:ss</option><option value="dmy-24">DD/MM/YYYY HH:mm:ss</option><option value="mdy-12">MM/DD/YYYY hh:mm:ss AM/PM</option><option value="browser">Browser default</option></select></label>`,
		status: true,
		content: `
${dateRangeBar("Applies to the graph below. Each tile shows the latest live reading, and its smaller line is an average over this range.", LONG_HISTORY_PRESETS)}

<div class="row between host-section-heading"><h2>Live host status</h2><span class="live-indicator"><i class="live-dot"></i>Live</span></div>
<section class="grid stats host-stats">
  <article class="card pad stat host-meter" data-accent="cpu"><span class="muted">CPU usage</span><strong id="hostCpuValue">-</strong><small id="hostCpuDetail" class="muted">-</small><div class="breakdown-track host-meter-track"><div id="hostCpuMeter" style="width:0%"></div></div></article>
  <article class="card pad stat host-meter" data-accent="memory"><span class="muted">Memory usage</span><strong id="hostMemoryValue">-</strong><small id="hostMemoryDetail" class="muted">-</small><div class="breakdown-track host-meter-track"><div id="hostMemoryMeter" style="width:0%"></div></div></article>
  <article class="card pad stat host-meter" data-accent="disk"><span class="muted">Storage usage</span><strong id="hostDiskValue">-</strong><small id="hostDiskDetail" class="muted">-</small><div class="breakdown-track host-meter-track"><div id="hostDiskMeter" style="width:0%"></div></div></article>
  <article class="card pad stat host-meter" data-accent="download"><span class="muted">Network download</span><strong id="hostDownloadValue">-</strong><small id="hostDownloadDetail" class="muted">-</small></article>
  <article class="card pad stat host-meter" data-accent="upload"><span class="muted">Network upload</span><strong id="hostUploadValue">-</strong><small id="hostUploadDetail" class="muted">-</small></article>
  <article class="card pad stat host-meter" data-accent="latency"><span class="muted">Internet latency</span>${help("Round trip time to the connectivity targets set for this node.")}<strong id="hostLatencyValue">-</strong><small id="hostLatencyDetail" class="muted">-</small></article>
</section>

<section class="grid charts-grid">
  <article class="card chart-card"><div class="chart-heading"><div class="chart-heading-text"><h2 id="primaryChartTitle">Internet connectivity latency</h2><p id="primaryChartSubtitle" class="muted">Average ping round-trip time per interval</p></div><div class="chart-heading-controls"><select id="chartView" class="select select-small"><option value="connectivity:primary">Internet connectivity latency</option><option value="connectivity:secondary">Timed-out pings</option><option value="system-cpu:secondary">CPU usage</option><option value="system-memory:secondary">Memory usage</option><option value="system-disk:secondary">Storage usage</option><option value="system-network-download:secondary">Network download</option><option value="system-network-upload:secondary">Network upload</option></select><div id="hostChartTools" class="chart-tools"></div></div></div><div class="chart-layout"><div id="hostChart" class="chart-body is-waiting"></div><aside id="hostChartSummary" class="chart-sidebar hidden"></aside></div></article>
</section>
`,
		module: "host-admin.js",
	});
}

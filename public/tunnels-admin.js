import { withBusyButton } from "./ui/busy.js";
import { showToast } from "./ui/toast.js";
import { confirmAction } from "./ui/confirm.js";
import { formatDateTime, storedDateTimeFormat } from "./ui/date-format.js";
import { axisTimeLabel, renderChart } from "./charts/chart.js";

const ADMIN_API = "/_burrowgate/api/admin/tunnels";
const AGENT_IMAGE = "rabbitcompany/burrowgate:latest";
const LIST_REFRESH_MS = 2_000;
const USAGE_REFRESH_MS = 30_000;
const RANGE_LABELS = { "1h": "the last hour", "24h": "the last 24 hours", "7d": "the last 7 days", "30d": "the last 30 days" };
const mutationHeaders = { "x-burrowgate-admin": "1" };
const byId = (id) => document.getElementById(id);

const escapeHtml = (value) =>
	String(value ?? "").replace(/[&<>"']/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[character]);

let tunnels = [];
let listener = null;
const SELECTED_STORAGE_KEY = "burrowgate.tunnels.selected";
let selectedId = null;
let renderedRows = "";
let usage = null;
let usageLoadedAt = 0;
let usageRequest = 0;
let editing = false;

async function api(path, options = {}) {
	const response = await fetch(`${ADMIN_API}${path}`, { ...options, headers: { ...mutationHeaders, ...(options.headers ?? {}) } });
	if (response.status === 401) {
		location.href = "/_burrowgate/admin/login";
		throw new Error("Unauthorized");
	}
	const data = await response.json();
	if (!response.ok) throw new Error(data.error ?? "Request failed");
	return data;
}

function jsonRequest(method, body) {
	return { method, headers: { "content-type": "application/json" }, body: JSON.stringify(body) };
}

function openModal(name) {
	byId(`modal-${name}`).classList.remove("hidden");
	document.body.classList.add("modal-open");
}

function closeModal(name) {
	byId(`modal-${name}`).classList.add("hidden");
	if (!document.querySelector(".modal-overlay:not(.hidden)")) document.body.classList.remove("modal-open");
	if (name === "tunnel") editing = false;
	if (name === "tunnel-token") {
		byId("tunnelTokenValue").textContent = "";
		byId("tunnelDockerCommand").textContent = "";
		byId("tunnelBunCommand").textContent = "";
	}
}

function formatBytes(value) {
	const bytes = Math.max(0, Number(value ?? 0));
	if (!Number.isFinite(bytes) || bytes === 0) return "0 B";
	const units = ["B", "KiB", "MiB", "GiB", "TiB"];
	const index = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
	const scaled = bytes / 1024 ** index;
	return `${scaled >= 100 || index === 0 ? Math.round(scaled).toLocaleString() : scaled.toFixed(scaled >= 10 ? 1 : 2)} ${units[index]}`;
}

function formatBitrate(value) {
	const bits = Math.max(0, Number(value ?? 0));
	if (!Number.isFinite(bits) || bits === 0) return "0 bps";
	const units = ["bps", "Kbps", "Mbps", "Gbps", "Tbps"];
	const index = Math.min(units.length - 1, Math.floor(Math.log(bits) / Math.log(1000)));
	const scaled = bits / 1000 ** index;
	return `${scaled >= 100 || index === 0 ? Math.round(scaled).toLocaleString() : scaled.toFixed(scaled >= 10 ? 1 : 2)} ${units[index]}`;
}

function formatMilliseconds(value) {
	if (value === null || value === undefined) return "-";
	const number = Number(value);
	if (number < 10) return `${number.toFixed(2)} ms`;
	if (number < 100) return `${number.toFixed(1)} ms`;
	return `${Math.round(number).toLocaleString()} ms`;
}

function formatPercent(value) {
	if (value === null || value === undefined) return "-";
	const number = Number(value);
	return `${number >= 10 || number === 0 ? Math.round(number) : number.toFixed(1)}%`;
}

function formatSince(timestamp) {
	const seconds = Math.max(0, Math.round((Date.now() - Number(timestamp)) / 1_000));
	if (seconds < 60) return `${seconds} s`;
	if (seconds < 3_600) return `${Math.floor(seconds / 60)} min`;
	if (seconds < 86_400) return `${Math.floor(seconds / 3_600)} h ${Math.floor((seconds % 3_600) / 60)} min`;
	return `${Math.floor(seconds / 86_400)} d ${Math.floor((seconds % 86_400) / 3_600)} h`;
}

function limitText(fromHomeMbps, toHomeMbps) {
	const parts = [];
	if (Number(fromHomeMbps) > 0) parts.push(`${fromHomeMbps} Mbit/s from home`);
	if (Number(toHomeMbps) > 0) parts.push(`${toHomeMbps} Mbit/s towards home`);
	return parts.length ? parts.join(", ") : "No limit";
}

function limitCell(fromHomeMbps, toHomeMbps) {
	const from = Number(fromHomeMbps) > 0 ? `${fromHomeMbps} Mbit/s from home` : "No limit from home";
	const to = Number(toHomeMbps) > 0 ? `${toHomeMbps} Mbit/s towards home` : "No limit towards home";
	if (!(Number(fromHomeMbps) > 0) && !(Number(toHomeMbps) > 0)) return "No limit";
	return `${escapeHtml(from)}<div class="muted tunnel-cell-detail">${escapeHtml(to)}</div>`;
}

function cipherLabel(cipher) {
	const match = /AES_(128|256)_GCM/.exec(cipher ?? "");
	if (match) return `AES-${match[1]}-GCM`;
	return /CHACHA20/.test(cipher ?? "") ? "ChaCha20-Poly1305" : (cipher ?? "-");
}

function versionLabel(version) {
	return version === "TLSv1.3" ? "TLS 1.3" : (version ?? "TLS");
}

function agentBadge(tunnel) {
	if (!tunnel.enabled) return '<span class="badge warn">disabled</span>';
	return tunnel.status.connected ? '<span class="badge ok">connected</span>' : '<span class="badge bad">offline</span>';
}

function agentSummary(tunnel) {
	const status = tunnel.status;
	if (status.connected) {
		const host = status.agent?.hostname ? `${status.agent.hostname}, ` : "";
		return `${host}connected for ${formatSince(status.connectedAt)}`;
	}
	if (status.lastDisconnectedAt) return `Last seen ${formatDateTime(status.lastDisconnectedAt)}`;
	return "The agent has not connected to this server yet";
}

function selectedTunnel() {
	return tunnels.find((tunnel) => tunnel.id === selectedId) ?? null;
}

function renderListener() {
	const target = byId("tunnelListener");
	if (!listener) {
		target.textContent = "";
		return;
	}
	if (listener.error) {
		target.innerHTML = `<span class="badge bad">not listening</span> BurrowGate could not open port ${escapeHtml(listener.port)} for agents. ${escapeHtml(listener.error)}`;
		return;
	}
	target.textContent = listener.listening
		? `Agents connect to port ${listener.port} over TCP and UDP. Allow both on this server's firewall.`
		: `Port ${listener.port} opens for agents once a tunnel is enabled.`;
}

function renderRows() {
	const rows = byId("tunnelRows");
	if (!tunnels.length) {
		renderedRows = "";
		rows.innerHTML =
			'<tr><td colspan="7" class="empty-cell"><strong>No tunnels yet</strong>Add one to reach a site or service in a network that accepts no incoming connections.</td></tr>';
		return;
	}
	const focused = rows.contains(document.activeElement) ? document.activeElement : null;
	const focusedRow = focused?.closest("tr[data-tunnel]")?.dataset.tunnel ?? null;
	const focusedAction = focused?.tagName === "BUTTON" ? (["edit", "token", "delete"].find((name) => focused.dataset[name]) ?? null) : null;
	const html = tunnels
		.map((tunnel) => {
			const status = tunnel.status;
			const carried = [];
			if (tunnel.usedBy.origins) carried.push(`${tunnel.usedBy.origins} ${tunnel.usedBy.origins === 1 ? "origin" : "origins"}`);
			if (tunnel.usedBy.streams) carried.push(`${tunnel.usedBy.streams} ${tunnel.usedBy.streams === 1 ? "stream" : "streams"}`);
			const id = escapeHtml(tunnel.id);
			return `<tr data-tunnel="${id}" tabindex="0" aria-selected="${tunnel.id === selectedId}"${tunnel.id === selectedId ? ' class="tunnel-row-selected"' : ""}>
        <td><strong>${escapeHtml(tunnel.name)}</strong></td>
        <td>${agentBadge(tunnel)}<div class="muted tunnel-cell-detail">${escapeHtml(agentSummary(tunnel))}</div></td>
        <td>${status.connected ? `${escapeHtml(formatBitrate(status.fromHomeBps))} from home<div class="muted tunnel-cell-detail">${escapeHtml(formatBitrate(status.toHomeBps))} towards home</div>` : "-"}</td>
        <td>${escapeHtml(formatBytes(tunnel.usage24h.fromHomeBytes))} from home<div class="muted tunnel-cell-detail">${escapeHtml(formatBytes(tunnel.usage24h.toHomeBytes))} towards home</div></td>
        <td>${limitCell(tunnel.fromHomeMbps, tunnel.toHomeMbps)}</td>
        <td>${carried.length ? `${escapeHtml(carried[0])}${carried[1] ? `<div class="muted tunnel-cell-detail">${escapeHtml(carried[1])}</div>` : ""}` : "Nothing yet"}</td>
        <td><div class="row">
          <button class="button secondary compact" type="button" data-edit="${id}">Edit</button>
          <button class="button secondary compact" type="button" data-token="${id}">Replace token</button>
          <button class="button secondary compact" type="button" data-delete="${id}">Delete</button>
        </div></td>
      </tr>`;
		})
		.join("");
	if (html === renderedRows) return;
	renderedRows = html;
	rows.innerHTML = html;
	if (!focusedRow) return;
	const row = [...rows.querySelectorAll("tr[data-tunnel]")].find((entry) => entry.dataset.tunnel === focusedRow);
	(focusedAction ? row?.querySelector(`button[data-${focusedAction}]`) : row)?.focus({ preventScroll: true });
}

function setStat(prefix, value, detail) {
	byId(`${prefix}Value`).textContent = value;
	byId(`${prefix}Detail`).textContent = detail;
}

function renderDetail() {
	const tunnel = selectedTunnel();
	byId("tunnelDetail").classList.toggle("hidden", !tunnel);
	if (!tunnel) return;
	const status = tunnel.status;
	byId("tunnelDetailTitle").textContent = tunnel.name;
	byId("tunnelSpeedTest").disabled = !status.connected || status.testing;
	if (!tunnel.enabled) setStat("tunnelAgent", "Disabled", "This tunnel refuses its agent until it is enabled again");
	else if (status.connected) {
		const agent = status.agent ?? {};
		setStat(
			"tunnelAgent",
			"Connected",
			[
				agent.hostname,
				agent.version ? `agent ${agent.version}` : null,
				status.remoteAddress ? `from ${status.remoteAddress}` : null,
				`for ${formatSince(status.connectedAt)}`,
			]
				.filter(Boolean)
				.join(", "),
		);
	} else {
		setStat(
			"tunnelAgent",
			"Offline",
			status.lastDisconnectedAt
				? `Last seen ${formatDateTime(status.lastDisconnectedAt)}${status.lastDisconnectReason ? `, ${status.lastDisconnectReason}` : ""}`
				: "The agent has not connected to this server yet",
		);
	}
	setStat(
		"tunnelLatency",
		status.connected ? formatMilliseconds(status.latencyMs) : "-",
		status.connected ? `${status.connects} ${status.connects === 1 ? "connection" : "connections"} since this server started` : "No agent connected",
	);
	if (!status.connected) setStat("tunnelUdp", "-", "No agent connected");
	else if (status.udp.path === "direct") {
		setStat(
			"tunnelUdp",
			"Direct",
			`Encrypted UDP, ${status.udp.lossPercent === null ? "loss not measured yet" : `${formatPercent(status.udp.lossPercent)} loss in the last minute`}${status.udpFlows ? `, ${status.udpFlows} active` : ""}`,
		);
	} else if (status.udp.path === "fallback") {
		setStat("tunnelUdp", "Over TCP", "The agent cannot reach the tunnel port over UDP, so UDP streams share the TCP connection");
	} else setStat("tunnelUdp", "Checking", "Waiting for the first UDP probe from the agent");
	if (status.connected && status.encryption) {
		const encryption = status.encryption;
		setStat(
			"tunnelEncryption",
			`${versionLabel(encryption.version)}, ${cipherLabel(encryption.cipher)}`,
			encryption.keyExchange
				? `Key exchange ${encryption.keyExchange}${encryption.postQuantum ? ", which resists quantum attacks" : ", which is not post-quantum"}`
				: "Key exchange not reported",
		);
	} else setStat("tunnelEncryption", "-", "No agent connected");
	const connections = `${status.activeConnections} open ${status.activeConnections === 1 ? "connection" : "connections"}, ${status.idleConnections} spare`;
	setStat(
		"tunnelFromHome",
		status.connected ? formatBitrate(status.fromHomeBps) : "-",
		tunnel.fromHomeMbps > 0 ? `Limit ${tunnel.fromHomeMbps} Mbit/s` : "No limit",
	);
	setStat(
		"tunnelToHome",
		status.connected ? formatBitrate(status.toHomeBps) : "-",
		`${tunnel.toHomeMbps > 0 ? `Limit ${tunnel.toHomeMbps} Mbit/s` : "No limit"}, ${connections}`,
	);
	renderSpeedTest(tunnel);
	if (byId("tunnelChartView").value === "live") renderChartView();
}

function speedRow(label, value) {
	return `<tr><th scope="row">${escapeHtml(label)}</th><td>${escapeHtml(value)}</td></tr>`;
}

function renderSpeedTest(tunnel) {
	const result = tunnel.speedTest;
	if (!result) {
		byId("tunnelSpeedRows").innerHTML = '<tr><td colspan="2" class="empty-cell">No speed test has run on this server yet.</td></tr>';
		return;
	}
	const udp = result.udp ?? {};
	const encryption = result.encryption ?? {};
	byId("tunnelSpeedRows").innerHTML = [
		speedRow("Tested", formatDateTime(result.testedAt)),
		speedRow("From home", result.fromHomeBps === null ? "Not measured" : formatBitrate(result.fromHomeBps)),
		speedRow("Towards home", result.toHomeBps === null ? "Not measured" : formatBitrate(result.toHomeBps)),
		speedRow(
			"Latency",
			result.latencyMs === null ? "Not measured" : `${formatMilliseconds(result.latencyMs)}, varying by ${formatMilliseconds(result.jitterMs ?? 0)}`,
		),
		speedRow(
			"UDP",
			udp.reachable
				? `Direct, ${formatPercent(udp.lossPercent)} loss, ${formatMilliseconds(udp.latencyMs)} latency, varying by ${formatMilliseconds(udp.jitterMs ?? 0)}`
				: "The agent could not be reached over UDP, so UDP streams travel over TCP",
		),
		speedRow(
			"Encryption",
			`${versionLabel(encryption.version)}, ${cipherLabel(encryption.cipher)}${encryption.keyExchange ? `, key exchange ${encryption.keyExchange}` : ""}`,
		),
	].join("");
}

function chartDefinition(view, tunnel) {
	if (view === "live") {
		const history = tunnel.status.rateHistory ?? [];
		const end = Math.floor(Date.now() / 1_000) * 1_000;
		return {
			title: "Live speed",
			subtitle: "Speed in each direction over the last minute",
			bucketMs: 1_000,
			rangeMs: 60_000,
			valueFormat: "bitrate",
			format: formatBitrate,
			datasets: [
				{ key: "fromHome", label: "From home" },
				{ key: "toHome", label: "Towards home" },
			],
			data: history.map((entry, index) => ({ bucket: end - (history.length - 1 - index) * 1_000, toHome: entry[0], fromHome: entry[1] })),
			grid: { bucketMs: 1_000, bucketCount: 60, end },
		};
	}
	const points = usage?.points ?? [];
	const bucketMs = usage?.bucketMs ?? 60_000;
	const grid = { bucketMs, bucketCount: Math.max(1, points.length), end: usage?.until ?? Date.now() };
	const rangeMs = (usage?.until ?? 0) - (usage?.since ?? 0);
	const range = RANGE_LABELS[byId("tunnelChartRange").value];
	if (view === "volume") {
		return {
			title: "Data volume",
			subtitle: `Data carried in each direction over ${range}`,
			bucketMs,
			rangeMs,
			valueFormat: "bytes",
			format: formatBytes,
			type: "bar",
			datasets: [
				{ key: "fromHome", label: "From home" },
				{ key: "toHome", label: "Towards home" },
			],
			data: points.map((point) => ({ bucket: point.at, fromHome: point.fromHomeBytes, toHome: point.toHomeBytes })),
			grid,
		};
	}
	if (view === "latency") {
		return {
			title: "Latency",
			subtitle: `Average round trip time to the agent over ${range}`,
			bucketMs,
			rangeMs,
			valueFormat: "duration",
			format: formatMilliseconds,
			datasets: [{ key: "latency", label: "Latency" }],
			data: points.map((point) => ({ bucket: point.at, latency: point.latencyMs })),
			grid,
		};
	}
	if (view === "loss") {
		return {
			title: "UDP packet loss",
			subtitle: `Share of UDP probes that went unanswered over ${range}`,
			bucketMs,
			rangeMs,
			valueFormat: "percentage",
			format: formatPercent,
			datasets: [{ key: "loss", label: "Packet loss" }],
			data: points.map((point) => ({ bucket: point.at, loss: point.lossPercent })),
			grid,
		};
	}
	return {
		title: "Speed",
		subtitle: `Average speed in each direction over ${range}`,
		bucketMs,
		rangeMs,
		valueFormat: "bitrate",
		format: formatBitrate,
		datasets: [
			{ key: "fromHome", label: "From home" },
			{ key: "toHome", label: "Towards home" },
		],
		data: points.map((point) => ({ bucket: point.at, fromHome: point.fromHomeBps, toHome: point.toHomeBps })),
		grid,
	};
}

function renderChartView() {
	const tunnel = selectedTunnel();
	if (!tunnel) return;
	const view = byId("tunnelChartView").value;
	byId("tunnelChartRange").classList.toggle("hidden", view === "live");
	if (view !== "live" && !usage) return;
	const definition = chartDefinition(view, tunnel);
	const format = storedDateTimeFormat();
	const hour12 = format === "browser" ? undefined : format === "mdy-12";
	byId("tunnelChartTitle").textContent = definition.title;
	byId("tunnelChartSubtitle").textContent = definition.subtitle;
	renderChart(
		byId("tunnelChart"),
		{
			title: definition.title,
			subtitle: definition.subtitle,
			timeSeries: true,
			type: definition.type,
			valueFormat: definition.valueFormat,
			datasets: definition.datasets,
			data: definition.data,
		},
		{
			id: `tunnel:${view}`,
			title: `${tunnel.name} ${definition.title.toLowerCase()}`,
			tools: byId("tunnelChartTools"),
			format: definition.format,
			timeLabel: (bucket, detailed) =>
				detailed
					? formatDateTime(Number(bucket))
					: view === "live"
						? new Date(Number(bucket)).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12 })
						: axisTimeLabel(bucket, definition.rangeMs, hour12),
			bucketMs: definition.bucketMs,
			grid: definition.grid,
			palette: ["teal", "blue"],
			emptyMessage: view === "live" ? "No traffic in the last minute." : "Nothing recorded in this range.",
		},
	);
}

function renderUsageRows() {
	const rows = byId("tunnelUsageRows");
	const tunnel = selectedTunnel();
	if (!usage || !tunnel) return;
	const range = RANGE_LABELS[usage.range] ?? "the selected range";
	byId("tunnelUsageSummary").textContent =
		`${formatBytes(usage.totals.fromHomeBytes)} from home and ${formatBytes(usage.totals.toHomeBytes)} towards home in ${range}` +
		(usage.totals.disconnects ? `, with ${usage.totals.disconnects} ${usage.totals.disconnects === 1 ? "disconnect" : "disconnects"}` : "") +
		". Each server in a cluster counts its own share.";
	const limits = new Map();
	for (const origin of detail?.usedBy?.origins ?? []) limits.set(`origin:${origin.id}`, limitText(origin.fromHomeMbps, origin.toHomeMbps));
	for (const stream of detail?.usedBy?.streams ?? []) limits.set(`stream:${stream.id}`, limitText(stream.fromHomeMbps, stream.toHomeMbps));
	const seen = new Set(usage.routes.map((route) => route.key));
	const idle = [
		...(detail?.usedBy?.origins ?? []).map((origin) => ({ key: `origin:${origin.id}`, label: `${origin.siteName} (${origin.name})` })),
		...(detail?.usedBy?.streams ?? []).map((stream) => ({ key: `stream:${stream.id}`, label: `${stream.name} (stream)` })),
	].filter((entry) => !seen.has(entry.key));
	const lines = [
		...usage.routes.map(
			(route) =>
				`<tr><td>${escapeHtml(route.label)}</td><td>${escapeHtml(formatBytes(route.fromHomeBytes))}</td><td>${escapeHtml(formatBytes(route.toHomeBytes))}</td><td>${escapeHtml(limits.get(route.key) ?? "-")}</td></tr>`,
		),
		...idle.map(
			(entry) =>
				`<tr><td>${escapeHtml(entry.label)}</td><td class="muted">0 B</td><td class="muted">0 B</td><td>${escapeHtml(limits.get(entry.key) ?? "-")}</td></tr>`,
		),
	];
	rows.innerHTML = lines.length
		? lines.join("")
		: '<tr><td colspan="4" class="empty-cell"><strong>Nothing uses this tunnel yet</strong>Pick it as the tunnel of a site origin or a stream to send traffic through it.</td></tr>';
}

let detail = null;

async function loadUsage() {
	const id = selectedId;
	if (!id) return;
	const request = ++usageRequest;
	try {
		const [nextUsage, nextDetail] = await Promise.all([
			api(`/${encodeURIComponent(id)}/usage?range=${encodeURIComponent(byId("tunnelChartRange").value)}`),
			api(`/${encodeURIComponent(id)}`),
		]);
		if (request !== usageRequest || id !== selectedId) return;
		usage = nextUsage;
		detail = nextDetail.tunnel;
		usageLoadedAt = Date.now();
		renderUsageRows();
		if (byId("tunnelChartView").value !== "live") renderChartView();
	} catch (error) {
		if (request === usageRequest) showToast(error.message, "bad");
	}
}

function rememberedTunnel() {
	try {
		return localStorage.getItem(SELECTED_STORAGE_KEY);
	} catch {
		return null;
	}
}

function selectTunnel(id) {
	if (id === selectedId) return;
	selectedId = id;
	try {
		localStorage.setItem(SELECTED_STORAGE_KEY, id);
	} catch {}
	usage = null;
	detail = null;
	byId("tunnelUsageRows").innerHTML = '<tr><td colspan="4" class="empty-cell">Loading usage</td></tr>';
	byId("tunnelChart").classList.add("is-waiting");
	renderRows();
	renderDetail();
	void loadUsage();
}

let loading = false;

async function loadTunnels(quiet = false) {
	if (loading) return;
	loading = true;
	try {
		const result = await api("");
		tunnels = result.items ?? [];
		listener = result.listener ?? null;
		if (selectedId && !tunnels.some((tunnel) => tunnel.id === selectedId)) selectedId = null;
		if (!selectedId && tunnels.length > 0) {
			const remembered = rememberedTunnel();
			const preferred = tunnels.find((tunnel) => tunnel.id === remembered) ?? tunnels.find((tunnel) => tunnel.status.connected) ?? tunnels[0];
			selectedId = preferred.id;
			void loadUsage();
		}
		renderListener();
		renderRows();
		renderDetail();
	} catch (error) {
		if (!quiet) showToast(error.message, "bad");
	} finally {
		loading = false;
	}
}

function openTunnelForm(tunnel) {
	editing = true;
	byId("tunnelId").value = tunnel?.id ?? "";
	byId("tunnelDialogTitle").textContent = tunnel ? "Edit tunnel" : "Add tunnel";
	byId("tunnelName").value = tunnel?.name ?? "";
	byId("tunnelEnabled").checked = tunnel ? tunnel.enabled : true;
	byId("tunnelAddresses").value = tunnel ? tunnel.addresses.join("\n") : location.hostname;
	byId("tunnelFromHome").value = tunnel && tunnel.fromHomeMbps > 0 ? String(tunnel.fromHomeMbps) : "";
	byId("tunnelToHome").value = tunnel && tunnel.toHomeMbps > 0 ? String(tunnel.toHomeMbps) : "";
	const port = listener?.port ?? 7844;
	byId("tunnelAddressesHint").textContent = tunnel
		? `Where the agent finds BurrowGate, one address per line. Port ${port} is used when none is given. A connected agent learns changed addresses on its own, so a new token is only needed when none of its old addresses works any more.`
		: `Where the agent finds BurrowGate, one address per line. Use a public host name or IP address of this server. Port ${port} is used when none is given. In a cluster, list every server so the agent connects to all of them.`;
	openModal("tunnel");
	byId("tunnelName").focus();
}

function rate(input) {
	const raw = input.value.trim();
	return raw === "" ? 0 : Number(raw);
}

function showToken(tunnel, token) {
	byId("tunnelTokenValue").textContent = token;
	byId("tunnelDockerCommand").textContent =
		`docker run -d --name burrowgate-agent --restart unless-stopped \\\n  --network host --no-healthcheck \\\n  -e BG_TUNNEL_TOKEN=${token} \\\n  ${AGENT_IMAGE} bun src/agent.ts`;
	byId("tunnelBunCommand").textContent = `BG_TUNNEL_TOKEN=${token} bun src/agent.ts`;
	byId("tunnelTokenPorts").textContent =
		`The agent connects out to ${tunnel.addresses.join(" and ")} over TCP and UDP. The BurrowGate server's firewall has to allow that port for both. Nothing needs to be opened in the agent's network.`;
	openModal("tunnel-token");
}

async function saveTunnel() {
	const id = byId("tunnelId").value;
	const name = byId("tunnelName").value.trim();
	if (!name) {
		showToast("Give the tunnel a name.", "warn");
		return;
	}
	const payload = {
		name,
		enabled: byId("tunnelEnabled").checked,
		addresses: byId("tunnelAddresses")
			.value.split(/[\s,]+/u)
			.filter(Boolean),
		fromHomeMbps: rate(byId("tunnelFromHome")),
		toHomeMbps: rate(byId("tunnelToHome")),
	};
	await withBusyButton(byId("tunnelSave"), async () => {
		try {
			const result = id ? await api(`/${encodeURIComponent(id)}`, jsonRequest("PUT", payload)) : await api("", jsonRequest("POST", payload));
			closeModal("tunnel");
			await loadTunnels();
			if (result.token) {
				selectTunnel(result.tunnel.id);
				showToken(result.tunnel, result.token);
			} else {
				showToast("Tunnel saved.");
				if (selectedId === id) void loadUsage();
			}
		} catch (error) {
			showToast(error.message, "bad");
		}
	});
}

async function replaceToken(id) {
	const tunnel = tunnels.find((item) => item.id === id);
	if (!tunnel) return;
	const confirmed = await confirmAction(
		`Replace the token of ${tunnel.name}? The agent using the current token is disconnected at once, and everything on this tunnel is unreachable until an agent starts with the new token.`,
	);
	if (!confirmed) return;
	try {
		const result = await api(`/${encodeURIComponent(id)}/token`, { method: "POST" });
		await loadTunnels();
		showToken(result.tunnel, result.token);
	} catch (error) {
		showToast(error.message, "bad");
	}
}

async function deleteTunnel(id) {
	const tunnel = tunnels.find((item) => item.id === id);
	if (!tunnel) return;
	if (!(await confirmAction(`Delete the tunnel ${tunnel.name}? Its agent is disconnected and its usage history is removed.`))) return;
	try {
		await api(`/${encodeURIComponent(id)}`, { method: "DELETE" });
		if (selectedId === id) selectedId = null;
		await loadTunnels();
		showToast("Tunnel deleted.");
	} catch (error) {
		showToast(error.message, "bad");
	}
}

async function runSpeedTest() {
	const id = selectedId;
	if (!id) return;
	await withBusyButton(byId("tunnelSpeedTest"), async () => {
		showToast("The speed test takes about 15 seconds.", "info");
		try {
			const { result } = await api(`/${encodeURIComponent(id)}/speed-test`, jsonRequest("POST", { seconds: 5 }));
			const tunnel = tunnels.find((item) => item.id === id);
			if (tunnel) tunnel.speedTest = result;
			renderDetail();
			showToast(`From home ${formatBitrate(result.fromHomeBps)}, towards home ${formatBitrate(result.toHomeBps)}.`);
		} catch (error) {
			showToast(error.message, "bad");
		}
	});
	renderDetail();
}

async function copyText(text, message) {
	try {
		await navigator.clipboard.writeText(text);
		showToast(message);
	} catch {
		showToast("Could not copy automatically. Select the text and copy it by hand.", "bad");
	}
}

byId("tunnelAdd").addEventListener("click", () => openTunnelForm(null));
byId("tunnelSave").addEventListener("click", () => void saveTunnel());
byId("tunnelSpeedTest").addEventListener("click", () => void runSpeedTest());
byId("tunnelChartView").addEventListener("change", renderChartView);
byId("tunnelChartRange").addEventListener("change", () => {
	byId("tunnelChart").classList.add("is-waiting");
	void loadUsage();
});
byId("tunnelTokenCopy").addEventListener("click", () => void copyText(byId("tunnelTokenValue").textContent, "Token copied."));
byId("tunnelDockerCopy").addEventListener("click", () => void copyText(byId("tunnelDockerCommand").textContent, "Command copied."));
byId("tunnelBunCopy").addEventListener("click", () => void copyText(byId("tunnelBunCommand").textContent, "Command copied."));
byId("tunnelRows").addEventListener("click", (event) => {
	const button = event.target.closest("button");
	if (!button) {
		const row = event.target.closest("tr[data-tunnel]");
		if (row) selectTunnel(row.dataset.tunnel);
		return;
	}
	if (button.dataset.edit) openTunnelForm(tunnels.find((tunnel) => tunnel.id === button.dataset.edit));
	else if (button.dataset.token) void replaceToken(button.dataset.token);
	else if (button.dataset.delete) void deleteTunnel(button.dataset.delete);
});

byId("tunnelRows").addEventListener("keydown", (event) => {
	if (event.key !== "Enter" && event.key !== " ") return;
	if (event.target.closest("button")) return;
	const row = event.target.closest("tr[data-tunnel]");
	if (!row) return;
	event.preventDefault();
	selectTunnel(row.dataset.tunnel);
});

document.querySelectorAll(".modal-overlay").forEach((overlay) => {
	overlay.addEventListener("click", (event) => {
		if (event.target === overlay && overlay.dataset.modal !== "tunnel-token") closeModal(overlay.dataset.modal);
	});
	overlay.querySelector("[data-modal-close]").addEventListener("click", () => closeModal(overlay.dataset.modal));
});

setInterval(() => {
	if (document.hidden || editing) return;
	void loadTunnels(true);
	if (selectedId && Date.now() - usageLoadedAt > USAGE_REFRESH_MS) void loadUsage();
}, LIST_REFRESH_MS);

void loadTunnels();

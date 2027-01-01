import { dashboardPage } from "./dashboard-shell.ts";
import { help } from "./fragments/help.ts";

export function tunnelsPage(): string {
	return dashboardPage({
		active: "tunnels",
		title: "Tunnels",
		subtitle: `Reach origins in another network through an agent that dials out to BurrowGate`,
		content: `
<section class="card firewall-section">
  <div class="pad section-heading"><div><h2>Tunnels</h2><p class="muted">A tunnel carries sites and streams to a network that accepts no incoming connections, such as a server at home. An agent in that network dials out to BurrowGate, so no port has to be opened there. Traffic between BurrowGate and the agent is always encrypted with TLS 1.3.</p></div><button id="tunnelAdd" class="button" type="button">Add tunnel</button></div>
  <div class="pad pad-topless">
    <p id="tunnelListener" class="muted"></p>
    <div class="table-wrap"><table class="table"><thead><tr><th>Name</th><th>Agent</th><th>Speed now</th><th>Last 24 hours</th><th>Speed limits</th><th>Carries</th><th></th></tr></thead><tbody id="tunnelRows"><tr><td colspan="7" class="empty-cell">Loading tunnels</td></tr></tbody></table></div>
  </div>
</section>

<div id="tunnelDetail" class="tunnel-detail hidden">
  <div class="row between host-section-heading"><h2 id="tunnelDetailTitle">Tunnel</h2><span class="live-indicator"><i class="live-dot"></i>Live</span></div>
  <section class="grid stats tunnel-stats">
    <article class="card pad stat"><span class="muted">Agent</span><strong id="tunnelAgentValue">-</strong><small id="tunnelAgentDetail" class="muted">-</small></article>
    <article class="card pad stat"><span class="muted">Latency</span>${help("Round trip time between BurrowGate and the agent, measured every five seconds.")}<strong id="tunnelLatencyValue">-</strong><small id="tunnelLatencyDetail" class="muted">-</small></article>
    <article class="card pad stat"><span class="muted">UDP path</span>${help("UDP streams travel as encrypted UDP packets when the agent can reach the tunnel port over UDP. Otherwise they fall back to the TCP connection, which still works but adds delay when packets are lost.")}<strong id="tunnelUdpValue">-</strong><small id="tunnelUdpDetail" class="muted">-</small></article>
    <article class="card pad stat"><span class="muted">Encryption</span><strong id="tunnelEncryptionValue">-</strong><small id="tunnelEncryptionDetail" class="muted">-</small></article>
    <article class="card pad stat"><span class="muted">From home now</span><strong id="tunnelFromHomeValue">-</strong><small id="tunnelFromHomeDetail" class="muted">-</small></article>
    <article class="card pad stat"><span class="muted">Towards home now</span><strong id="tunnelToHomeValue">-</strong><small id="tunnelToHomeDetail" class="muted">-</small></article>
  </section>

  <section class="grid charts-grid">
    <article class="card chart-card"><div class="chart-heading"><div class="chart-heading-text"><h2 id="tunnelChartTitle">Speed</h2><p id="tunnelChartSubtitle" class="muted">Average speed in each direction</p></div><div class="chart-heading-controls"><select id="tunnelChartView" class="select select-small"><option value="live">Live speed</option><option value="speed">Speed</option><option value="volume">Data volume</option><option value="latency">Latency</option><option value="loss">UDP packet loss</option></select><select id="tunnelChartRange" class="select select-small"><option value="1h">Last hour</option><option value="24h" selected>Last 24 hours</option><option value="7d">Last 7 days</option><option value="30d">Last 30 days</option></select><div id="tunnelChartTools" class="chart-tools"></div></div></div><div class="chart-layout"><div id="tunnelChart" class="chart-body is-waiting"></div></div></article>
  </section>

  <section class="card firewall-section">
    <div class="pad section-heading"><div><h2>Usage by site and stream</h2><p id="tunnelUsageSummary" class="muted">Data carried through this tunnel in the selected range.</p></div></div>
    <div class="pad pad-topless"><div class="table-wrap"><table class="table"><thead><tr><th>Site or stream</th><th>From home</th><th>Towards home</th><th>Speed limits</th></tr></thead><tbody id="tunnelUsageRows"><tr><td colspan="4" class="empty-cell">Nothing has used this tunnel in the selected range.</td></tr></tbody></table></div></div>
  </section>

  <section class="card firewall-section">
    <div class="pad section-heading"><div><h2>Speed test</h2><p class="muted">Measures the connection between BurrowGate and the agent in both directions, with the same encryption real traffic uses. The test ignores speed limits and uses the full line for a few seconds, so traffic on the tunnel slows down while it runs.</p></div><button id="tunnelSpeedTest" class="button secondary" type="button">Run speed test</button></div>
    <div class="pad pad-topless"><div class="table-wrap"><table class="table"><tbody id="tunnelSpeedRows"><tr><td colspan="2" class="empty-cell">No speed test has run on this server yet.</td></tr></tbody></table></div></div>
  </section>
</div>

<div id="modal-tunnel" class="modal-overlay hidden" data-modal="tunnel">
  <div class="modal">
    <div class="modal-header"><h2 id="tunnelDialogTitle">Add tunnel</h2><button class="button secondary icon-button modal-close" type="button" data-modal-close aria-label="Close">&times;</button></div>
    <div class="modal-body">
      <input type="hidden" id="tunnelId">
      <div class="site-form-grid">
        <label class="site-origin-field"><span>Name</span><input id="tunnelName" class="input" maxlength="255" placeholder="Home server" required></label>
        <label class="site-origin-field"><span>Server addresses</span><textarea id="tunnelAddresses" class="input" rows="2" placeholder="gateway.example.com"></textarea><small id="tunnelAddressesHint" class="muted"></small></label>
        <label><span>Speed limit from home (Mbit/s)</span><input id="tunnelFromHome" class="input" type="number" min="0" max="100000" step="0.1" placeholder="No limit"><small class="muted">Caps everything leaving the agent's network through this tunnel, which is the upload side of a home line. Leave blank for no limit.</small></label>
        <label><span>Speed limit towards home (Mbit/s)</span><input id="tunnelToHome" class="input" type="number" min="0" max="100000" step="0.1" placeholder="No limit"><small class="muted">Caps everything sent to the agent's network through this tunnel. Leave blank for no limit.</small></label>
        <p class="muted site-origin-field tunnel-form-note">These limits cover the whole tunnel. Each origin and stream can have a tighter limit of its own, set where the origin or stream is edited.</p>
        <label class="check-row site-origin-field"><input id="tunnelEnabled" type="checkbox" checked><span><strong>Enabled</strong><small class="muted">A disabled tunnel refuses its agent, and everything it carries is unreachable.</small></span></label>
      </div>
      <div class="row site-form-actions"><button id="tunnelSave" class="button" type="button">Save</button></div>
    </div>
  </div>
</div>

<div id="modal-tunnel-token" class="modal-overlay hidden" data-modal="tunnel-token">
  <div class="modal modal-large">
    <div class="modal-header"><h2>Connect the agent</h2><button class="button secondary icon-button modal-close" type="button" data-modal-close aria-label="Close">&times;</button></div>
    <div class="modal-body">
      <div class="secret-panel">
        <div>
          <strong>Copy this token now</strong>
          <p class="muted">It is shown once. BurrowGate keeps only a hash of it, so a lost token has to be replaced. Anyone holding it can connect as this tunnel's agent.</p>
          <code id="tunnelTokenValue"></code>
        </div>
        <button id="tunnelTokenCopy" class="button secondary" type="button">Copy token</button>
      </div>
      <div class="tunnel-steps">
        <h3>Run the agent inside the network you want to reach</h3>
        <p class="muted">With Docker, on any machine in that network.</p>
        <pre class="tunnel-command"><code id="tunnelDockerCommand"></code></pre>
        <div class="row"><button id="tunnelDockerCopy" class="button secondary compact" type="button">Copy command</button></div>
        <p class="muted">Without Docker, from a copy of BurrowGate with Bun installed.</p>
        <pre class="tunnel-command"><code id="tunnelBunCommand"></code></pre>
        <div class="row"><button id="tunnelBunCopy" class="button secondary compact" type="button">Copy command</button></div>
        <p id="tunnelTokenPorts" class="muted"></p>
        <p class="muted">Set <code>BG_AGENT_ALLOW</code> on the agent to limit which addresses it may reach, for example <code>192.168.1.10, 192.168.1.20:8080</code>. Without it the agent reaches any address its machine can.</p>
      </div>
    </div>
  </div>
</div>
`,
		module: "tunnels-admin.js",
	});
}

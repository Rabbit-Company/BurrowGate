import { dashboardPage } from "./dashboard-shell.ts";
import { help } from "./fragments/help.ts";

export function haClusterPage(): string {
	return dashboardPage({
		active: "cluster",
		title: "Cluster",
		subtitle: `Which BurrowGate instances are in this HA cluster and whether they're currently connected <span class="badge warn">Experimental</span>`,
		content: `
<section class="card firewall-section">
  <div class="pad section-heading"><div><h2>This node's identity</h2><p class="muted">Its display name and the address other nodes reach it at. Set this before generating a join code or promoting this node from elsewhere. Applies immediately, no restart.</p></div></div>
  <div class="pad pad-topless">
    <form id="identityForm" class="cluster-form">
      <div class="site-form-grid">
        <label><span>This node's name</span><input id="identityNodeName" class="input" name="nodeName" placeholder="e.g. primary-fra1"></label>
        <label><span>This node's admin URL</span><input id="identitySelfAdminUrl" class="input" name="selfAdminUrl" required placeholder="https://this-node.example.com"><small class="muted">Must be reachable by every other node in the cluster.</small></label>
      </div>
      <div class="row site-form-actions"><button class="button" type="submit">Save</button></div>
    </form>
  </div>
</section>

<section class="card firewall-section">
  <div class="pad section-heading"><div><h2>Join an existing cluster</h2><p class="muted">Converts this node into a replica. Works even if this node is currently the primary of its own cluster of one. Paste a join code from another primary's Cluster tab to link them together.</p></div></div>
  <div class="pad pad-topless">
    <form id="joinClusterForm" class="cluster-form">
      <div class="site-form-grid">
        <label class="field-full"><span>Join code</span><textarea id="joinCode" class="input" name="joinCode" rows="3" required placeholder="Paste the join code here"></textarea></label>
        <label><span>This node's admin URL</span><input id="joinSelfAdminUrl" class="input" name="selfAdminUrl" required placeholder="https://this-node.example.com"></label>
        <label><span>This node's name</span><input id="joinNodeName" class="input" name="nodeName" placeholder="e.g. replica-ams1"></label>
      </div>
      <p class="notice muted"><strong>Note:</strong> Joining replaces this node's data with a full copy of the cluster's data. Anything it has locally (including sites and configuration from being a standalone primary) is discarded.</p>
      <div class="row site-form-actions"><button class="button" type="submit">Join cluster (restarts this instance)</button></div>
    </form>
  </div>
</section>

<section class="card firewall-section">
  <div class="pad section-heading"><div><h2>This node</h2><p class="muted">The instance currently serving this dashboard page.</p></div></div>
  <div class="pad pad-topless">
    <div class="table-wrap"><table class="table">
      <tbody id="selfRows"><tr><td colspan="4" class="empty-cell">Loading</td></tr></tbody>
    </table></div>
    <div id="joinCodePanel" class="secret-panel hidden"><div><strong>Join code</strong><p class="muted">Paste this into another node's "Join an existing cluster" form. Expires in 15 minutes and can only be used once. Generate a fresh one if it isn't used in time.</p><code id="joinCodeValue"></code></div><button id="copyJoinCode" class="button secondary" type="button">Copy</button></div>
    <button id="viewJoinCode" class="button secondary hidden" type="button">Generate join code</button>
    <button id="leaveCluster" class="button secondary danger hidden" type="button">Leave cluster (restarts this instance)</button>
  </div>
</section>

<section class="card firewall-section">
  <div class="pad section-heading"><div><h2>Cluster nodes</h2><p class="muted">Registered replicas, including offline nodes whose last-known version still participates in the cluster write-safety check.</p></div></div>
  <div class="pad pad-topless">
    <p id="clusterNotice" class="muted hidden"></p>
    <div class="table-wrap"><table class="table"><thead><tr><th>Name</th><th>Role</th><th>Version</th><th>Connected since</th><th>Sync${help("Changes made on the primary that this node has not confirmed yet.")}</th><th></th></tr></thead><tbody id="nodeRows"><tr><td colspan="6" class="empty-cell">Loading</td></tr></tbody></table></div>
  </div>
</section>

<section class="card firewall-section">
  <div class="pad section-heading"><div><h2>Dropped replication events</h2><p class="muted">Multi-writer events (sessions, bans, identity changes) the primary could not apply at all and gave up on, rather than retrying forever and blocking every later event from that node.</p></div></div>
  <div class="pad pad-topless">
    <div class="table-wrap"><table class="table"><thead><tr><th>Node</th><th>Entity</th><th>Operation</th><th>Reason</th><th>When</th></tr></thead><tbody id="deadLetterRows"><tr><td colspan="5" class="empty-cell">Loading</td></tr></tbody></table></div>
  </div>
</section>

<div id="restartOverlay" class="restart-overlay hidden"><div class="restart-overlay-card"><p id="restartOverlayMessage">Restarting this instance to apply the change</p><p id="restartOverlayError" class="muted hidden"></p></div></div>`,
		module: "ha-cluster-admin.js",
	});
}

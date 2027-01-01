import { dashboardPage } from "./dashboard-shell.ts";
import { help } from "./fragments/help.ts";

export function clusterPage(): string {
	return dashboardPage({
		active: "cluster",
		title: "Cluster",
		subtitle: "Run several BurrowGate servers with the same sites, rules and sessions",
		content: `
<p id="clusterNotice" class="notice hidden"></p>

<section class="card firewall-section">
  <div class="pad section-heading"><div><h2>This server</h2><p class="muted">The server that shows you this page.</p></div></div>
  <div class="pad pad-topless">
    <div class="table-wrap"><table class="table">
      <tbody id="selfRows"><tr><td colspan="2" class="empty-cell">Loading</td></tr></tbody>
    </table></div>
    <form id="identityForm" class="cluster-form">
      <div class="site-form-grid">
        <label><span>Name</span><input id="identityNodeName" class="input" name="nodeName" placeholder="fra1"></label>
        <label><span>Address${help("The HTTPS address of this dashboard as the other servers reach it. They connect to the same host on the cluster port.")}</span><input id="identitySelfAdminUrl" class="input" name="selfAdminUrl" required placeholder="https://10.0.0.1:8443"></label>
      </div>
      <div class="row site-form-actions">
        <button class="button" type="submit">Save</button>
        <button id="createJoinCode" class="button secondary hidden" type="button">Create join code</button>
        <button id="takeOver" class="button secondary danger hidden" type="button">Take over as leader</button>
        <button id="leaveCluster" class="button secondary danger hidden" type="button">Leave cluster</button>
      </div>
    </form>
    <div id="joinCodePanel" class="secret-panel hidden"><div><strong>Join code</strong><p class="muted">Paste it into Join a cluster on the other server. It works once and expires after 15 minutes.</p></div><code id="joinCodeValue"></code></div>
  </div>
</section>

<section id="joinSection" class="card firewall-section hidden">
  <div class="pad section-heading"><div><h2>Join a cluster</h2><p class="muted">Paste a join code from the leader of the cluster this server should belong to.</p></div></div>
  <div class="pad pad-topless">
    <form id="joinClusterForm" class="cluster-form">
      <div class="site-form-grid">
        <label class="field-full"><span>Join code</span><textarea id="joinCode" class="input" name="joinCode" rows="3" required placeholder="Paste the join code here"></textarea></label>
      </div>
      <p class="notice muted">Joining replaces the sites, rules, users and sessions of this server with those of the cluster. You sign in again with an account of the cluster afterwards.</p>
      <div class="row site-form-actions"><button class="button" type="submit">Join cluster</button></div>
    </form>
  </div>
</section>

<section id="membersSection" class="card firewall-section hidden">
  <div class="pad section-heading"><div><h2>Servers</h2><p class="muted">Every server of this cluster. The leader saves changes and the others follow it.</p></div></div>
  <div class="pad pad-topless">
    <div class="table-wrap"><table class="table"><thead><tr><th>Name</th><th>Role</th><th>Version</th><th>Connection</th><th>Behind${help("Changes the leader made that this server has not confirmed yet.")}</th><th></th></tr></thead><tbody id="nodeRows"><tr><td colspan="6" class="empty-cell">Loading</td></tr></tbody></table></div>
  </div>
</section>`,
		module: "cluster-admin.js",
	});
}

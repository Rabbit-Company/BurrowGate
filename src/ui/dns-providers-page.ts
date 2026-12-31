import { dashboardPage } from "./dashboard-shell.ts";

export function dnsProvidersPage(): string {
	return dashboardPage({
		active: "dns-providers",
		title: "DNS Providers",
		subtitle: `TSIG-signed DNS servers used for Let's Encrypt DNS-01 issuance, when a site's port 80 isn't publicly reachable`,
		content: `
<section class="card firewall-section">
  <div class="pad section-heading"><div><h2>DNS providers</h2><p class="muted">Each provider is a self-hosted authoritative nameserver (such as BIND, PowerDNS, Technitium or Knot) configured to accept signed dynamic updates (RFC 2136). Pick one from a site's TLS panel to issue a certificate with DNS-01 instead of HTTP-01.</p></div><button id="providerAdd" class="button" type="button">Add provider</button></div>
  <div class="table-wrap"><table class="table"><thead><tr><th>Name</th><th>Server</th><th>Zone</th><th></th></tr></thead><tbody id="providerRows"><tr><td colspan="4" class="empty-cell"><strong>No DNS providers yet</strong>Add one to issue certificates with DNS-01 when port 80 on a site is not reachable.</td></tr></tbody></table></div>
</section>

<div id="modal-provider" class="modal-overlay hidden" data-modal="provider">
  <div class="modal">
    <div class="modal-header"><h2 id="providerDialogTitle">Add DNS provider</h2><button class="button secondary icon-button modal-close" type="button" data-modal-close aria-label="Close">&times;</button></div>
    <div class="modal-body">
      <input type="hidden" id="providerId">
      <div class="site-form-grid">
        <label><span>Name</span><input id="providerName" class="input" required placeholder="Home lab BIND"></label>
        <label><span>Nameserver</span><input id="providerServer" class="input" placeholder="ns1.example.com or an IP"></label>
        <label><span>Port</span><input id="providerPort" class="input" type="number" min="1" max="65535" placeholder="53"></label>
        <label><span>Zone</span><input id="providerZone" class="input" placeholder="example.com"><small class="muted">The zone this key is authorized to update. It must match an update-policy or allow-update grant on the server.</small></label>
        <label><span>TSIG key name</span><input id="providerTsigKeyName" class="input" placeholder="burrowgate-key"></label>
        <label><span>TSIG secret</span><input id="providerTsigSecret" class="input" type="password" autocomplete="new-password" placeholder="Leave blank to keep the current secret"><small class="muted">Standard base64, e.g. the <code>secret</code> value from <code>tsig-keygen -a hmac-sha256 burrowgate-key</code>. Only hmac-sha256 is supported.</small></label>
        <label><span>Propagation wait (seconds)</span><input id="providerPropagationSeconds" class="input" type="number" min="0" placeholder="30"><small class="muted">How long to wait after publishing the TXT record before asking Let's Encrypt to validate it.</small></label>
      </div>


      <div class="row site-form-actions">
        <button id="providerTest" class="button secondary" type="button">Test connection</button>
        <button id="providerSave" class="button" type="button">Save</button>
      </div>
    </div>
  </div>
</div>
`,
		module: "dns-providers-admin.js",
	});
}

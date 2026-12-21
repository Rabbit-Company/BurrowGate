import { APP_VERSION, dashboardSwitchNav, escapeHtml, page, tablerIcon } from "./layout.ts";

const CONFIRM_FIELDS = (prefix: string) => `
      <div class="site-form-grid">
        <label><span>Your password</span><input id="${prefix}Password" class="input" type="password" autocomplete="current-password" required></label>
        <label><span>Two-factor code</span><input id="${prefix}TotpCode" class="input" inputmode="numeric" autocomplete="one-time-code" placeholder="123456"><small class="muted">Or a recovery code below, if you can't use your authenticator.</small></label>
        <label><span>Recovery code</span><input id="${prefix}RecoveryCode" class="input" autocomplete="off" placeholder="Optional"></label>
      </div>`;

export function siteMigrationsPage(): string {
	return page(
		"Migrations",
		`<main class="shell dashboard-shell">
<header class="row between responsive dashboard-header">
  <div><div class="brand"><span class="mark"></span> BurrowGate<span class="version-tag">v${escapeHtml(APP_VERSION)}</span></div>${dashboardSwitchNav("migrations")}<p class="muted header-subtitle">Move sites, with their certificates, rules and traffic history, from one BurrowGate to another</p></div>
  <div class="dashboard-controls"><div class="row dashboard-actions"><button id="refreshDashboard" class="button secondary icon-button" type="button" aria-label="Refresh" title="Refresh">${tablerIcon("refresh")}</button><button id="logout" class="button secondary icon-button" type="button" aria-label="Log out" title="Log out">${tablerIcon("logout")}</button></div></div>
</header>

<section class="card firewall-section">
  <div class="pad section-heading"><div><h2>How it works</h2>
  <ol class="muted">
    <li>On the BurrowGate that will <strong>receive</strong> the sites, create a migration code below. It is valid for 15 minutes and for one delivery.</li>
    <li>On the BurrowGate that has the sites now, choose <strong>Send sites</strong>, paste the code and confirm with your password and two-factor code. The sites are encrypted for the receiving instance only and nothing changes on the sending one.</li>
    <li>Back here, review what arrived, compare its fingerprint with the one the sender was shown, and accept it, again with your password and two-factor code. Nothing is imported before that.</li>
    <li>Point DNS at the new instance, check the sites, then delete them from the old one.</li>
  </ol></div></div>
</section>

<section class="card firewall-section">
  <div class="pad section-heading"><div><h2>Arrived from another BurrowGate</h2><p class="muted">Offers that are not accepted within 24 hours are deleted.</p></div></div>
  <div id="offerList" class="pad"><p class="muted">Nothing has arrived.</p></div>
</section>

<section class="card firewall-section">
  <div class="pad section-heading"><div><h2>Receive sites</h2><p class="muted">A code lets one other BurrowGate send sites to this one. Treat it like a password until it is used.</p></div><button id="requestCreate" class="button" type="button">Create migration code</button></div>
  <div class="table-wrap"><table class="table"><thead><tr><th>Created</th><th>By</th><th>Address</th><th>State</th><th></th></tr></thead><tbody id="requestRows"><tr><td colspan="5" class="empty-cell">No migration codes.</td></tr></tbody></table></div>
</section>

<section class="card firewall-section">
  <div class="pad section-heading"><div><h2>Send sites</h2><p class="muted">Copies the selected sites to another BurrowGate. They keep running here until you delete them.</p></div><button id="sendOpen" class="button" type="button">Send sites</button></div>
</section>

<div id="modal-request" class="modal-overlay hidden" data-modal="request">
  <div class="modal">
    <div class="modal-header"><h2>Create migration code</h2><button class="button secondary icon-button modal-close" type="button" data-modal-close aria-label="Close">&times;</button></div>
    <div class="modal-body">
      <div id="requestForm">
        <label><span>Address the other BurrowGate reaches this one at</span><input id="requestReceiveUrl" class="input" placeholder="https://burrowgate.example.com"><small class="muted">Any hostname this instance serves its admin on. It must be HTTPS.</small></label>
        <div class="row site-form-actions"><button id="requestSubmit" class="button" type="button">Create code</button></div>
      </div>
      <div id="requestResult" class="hidden">
        <p>Paste this code into <strong>Send sites</strong> on the other BurrowGate within 15 minutes. It is shown only once.</p>
        <textarea id="requestCode" class="input mono" rows="5" readonly></textarea>
        <div class="row site-form-actions"><button id="requestCopy" class="button secondary" type="button">Copy</button></div>
      </div>
    </div>
  </div>
</div>

<div id="modal-send" class="modal-overlay hidden" data-modal="send">
  <div class="modal">
    <div class="modal-header"><h2>Send sites to another BurrowGate</h2><button class="button secondary icon-button modal-close" type="button" data-modal-close aria-label="Close">&times;</button></div>
    <div class="modal-body">
      <div id="sendForm">
        <label><span>Migration code from the receiving BurrowGate</span><textarea id="sendCode" class="input mono" rows="4" autocomplete="off" placeholder="bgmig1...."></textarea></label>
        <div><span>Sites</span><div id="sendSites" class="check-row-list"></div></div>
        <label class="check-row"><input id="sendHistory" type="checkbox" checked> <span>Include traffic history (requests, bandwidth, latency, certificate events)</span></label>
        ${CONFIRM_FIELDS("send")}
        <p class="muted">Sent along: certificates with their private keys, the sites' secrets, the DNS providers and access users they use. Not sent: administrator accounts, API tokens and active sessions.</p>
        <div class="row site-form-actions"><button id="sendSubmit" class="button" type="button">Send</button></div>
      </div>
      <div id="sendResult" class="hidden">
        <p id="sendSummary"></p>
        <p>Tell the administrator of the receiving BurrowGate this fingerprint. They should accept only if theirs is the same:</p>
        <p class="fingerprint mono" id="sendFingerprint"></p>
      </div>
    </div>
  </div>
</div>

<div id="modal-accept" class="modal-overlay hidden" data-modal="accept">
  <div class="modal">
    <div class="modal-header"><h2>Import these sites</h2><button class="button secondary icon-button modal-close" type="button" data-modal-close aria-label="Close">&times;</button></div>
    <div class="modal-body">
      <input type="hidden" id="acceptId">
      <p>Fingerprint: <strong class="mono" id="acceptFingerprint"></strong></p>
      <p class="muted">Accept only if the administrator who sent them was shown the same fingerprint. The sites start serving here as soon as they are imported, for any request that reaches this instance.</p>
      ${CONFIRM_FIELDS("accept")}
      <div class="row site-form-actions"><button id="acceptSubmit" class="button" type="button">Import</button></div>
    </div>
  </div>
</div>

<div id="toast" class="toast hidden" role="status"></div></main><script type="module" src="/_burrowgate/static/site-migrations-admin.js"></script><script src="/_burrowgate/static/update-check.js"></script>`,
	);
}

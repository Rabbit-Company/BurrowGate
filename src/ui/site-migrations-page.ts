import { dashboardPage } from "./dashboard-shell.ts";

const CONFIRM_FIELDS = (prefix: string) => `
      <div class="site-form-grid">
        <label><span>Your password</span><input id="${prefix}Password" class="input" type="password" autocomplete="current-password" required></label>
        <label><span>Two-factor code</span><input id="${prefix}TotpCode" class="input" inputmode="numeric" autocomplete="one-time-code" placeholder="123456"><small class="muted">Or a recovery code below, if you can't use your authenticator.</small></label>
        <label><span>Recovery code</span><input id="${prefix}RecoveryCode" class="input" autocomplete="off" placeholder="Optional"></label>
      </div>`;

export function siteMigrationsPage(): string {
	return dashboardPage({
		active: "migrations",
		title: "Migrations",
		subtitle: `Move sites, with their certificates, rules and traffic history, from one BurrowGate to another`,
		content: `
<section class="card firewall-section">
  <div class="pad section-heading"><div><h2>How it works</h2>
  <ol class="muted">
    <li>On the BurrowGate that will <strong>receive</strong> the sites, create a migration code below. It is valid for 15 minutes and for one delivery.</li>
    <li>On the BurrowGate that has the sites now, choose <strong>Send sites</strong>, paste the code and confirm with your password and two-factor code. The sites are encrypted for the receiving instance only and nothing changes on the sending one.</li>
    <li>Back here, review what arrived, compare its fingerprint with the one the sender was shown, and accept it, again with your password and two-factor code. Nothing is imported before that.</li>
    <li>Point DNS at the new instance, check the sites, then delete them from the old one.</li>
  </ol>
  <p class="muted">When the two cannot reach each other, export the sites to a file here and import that file on the other one. It goes through the same review.</p></div></div>
</section>

<section class="card firewall-section">
  <div class="pad section-heading"><div><h2>Arrived from another BurrowGate</h2><p class="muted">Offers that are not accepted within 24 hours are deleted.</p></div></div>
  <div id="offerList" class="pad"><p class="empty-block"><strong>Nothing has arrived</strong>Sites sent from another BurrowGate appear here for review.</p></div>
</section>

<section class="card firewall-section">
  <div class="pad section-heading"><div><h2>Receive sites</h2><p class="muted">A code lets one other BurrowGate send sites to this one. Treat it like a password until it is used.</p></div><button id="requestCreate" class="button" type="button">Create migration code</button></div>
  <div class="table-wrap"><table class="table"><thead><tr><th>Created</th><th>By</th><th>Address</th><th>State</th><th></th></tr></thead><tbody id="requestRows"><tr><td colspan="5" class="empty-cell"><strong>No migration codes</strong>Create one here, then enter it on the BurrowGate that sends the sites.</td></tr></tbody></table></div>
</section>

<section class="card firewall-section">
  <div class="pad section-heading"><div><h2>Send sites</h2><p class="muted">Copies the selected sites to another BurrowGate. They keep running here until you delete them.</p></div><button id="sendOpen" class="button" type="button">Send sites</button></div>
</section>

<section class="card firewall-section">
  <div class="pad section-heading"><div><h2>Export to a file</h2><p class="muted">Saves sites with their certificates, secrets and, if you want, their traffic history to one file that is encrypted with a passphrase. Use it as a backup, or to move sites when the two servers cannot reach each other.</p></div><button id="exportOpen" class="button" type="button">Export sites</button></div>
</section>

<section class="card firewall-section">
  <div class="pad section-heading"><div><h2>Import from a file</h2><p class="muted">Reads an export file. Its sites appear at the top of this page for review, and nothing is imported before you accept them.</p></div><button id="importOpen" class="button" type="button">Import a file</button></div>
</section>

<div id="modal-request" class="modal-overlay hidden" data-modal="request">
  <div class="modal">
    <div class="modal-header"><h2>Create migration code</h2><button class="button secondary icon-button modal-close" type="button" data-modal-close aria-label="Close">&times;</button></div>
    <div class="modal-body">
      <div id="requestForm" class="migration-form">
        <label class="migration-field"><span>Address the other BurrowGate reaches this one at</span><input id="requestReceiveUrl" class="input" placeholder="https://burrowgate.example.com"><small class="muted">Any hostname this instance serves its admin on. It must be HTTPS.</small></label>
        <div class="row site-form-actions"><button id="requestSubmit" class="button" type="button">Create code</button></div>
      </div>
      <div id="requestResult" class="migration-form hidden">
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
      <div id="sendForm" class="migration-form">
        <label class="migration-field"><span>Migration code from the receiving BurrowGate</span><textarea id="sendCode" class="input mono" rows="4" autocomplete="off" placeholder="Paste the migration code"></textarea></label>
        <div class="migration-field" data-help-inline><span>Sites</span><div id="sendSites" class="check-row-list"></div></div>
        <div class="migration-field" data-help-inline><span>Traffic history</span><label class="check-row"><input id="sendHistory" type="checkbox" checked><span><strong>Include traffic history</strong><small class="muted">Requests, bandwidth, latency and certificate events</small></span></label></div>
        ${CONFIRM_FIELDS("send")}
        <p class="muted">Sent along: certificates with their private keys, the sites' secrets, the DNS providers and access users they use. Not sent: administrator accounts, API tokens and active sessions.</p>
        <div class="row site-form-actions"><button id="sendSubmit" class="button" type="button">Send</button></div>
      </div>
      <div id="sendResult" class="migration-form hidden">
        <p id="sendSummary"></p>
        <p>Tell the administrator of the receiving BurrowGate this fingerprint. They should accept only if theirs is the same:</p>
        <p class="fingerprint mono" id="sendFingerprint"></p>
      </div>
    </div>
  </div>
</div>

<div id="modal-export" class="modal-overlay hidden" data-modal="export">
  <div class="modal">
    <div class="modal-header"><h2>Export sites to a file</h2><button class="button secondary icon-button modal-close" type="button" data-modal-close aria-label="Close">&times;</button></div>
    <div class="modal-body">
      <div id="exportForm" class="migration-form">
        <div class="migration-field" data-help-inline><span>Sites</span><div id="exportSites" class="check-row-list"></div></div>
        <div class="migration-field" data-help-inline><span>Traffic history</span><label class="check-row"><input id="exportHistory" type="checkbox"><span><strong>Include traffic history</strong><small class="muted">Requests, bandwidth, latency and certificate events</small></span></label></div>
        <div class="site-form-grid">
          <label data-help-inline><span>Passphrase for the file</span><input id="exportPassphrase" class="input" type="password" autocomplete="new-password" minlength="12"><small class="muted">At least 12 characters. BurrowGate does not keep it, and the file cannot be opened without it.</small></label>
          <label><span>Repeat the passphrase</span><input id="exportPassphraseRepeat" class="input" type="password" autocomplete="new-password"></label>
        </div>
        ${CONFIRM_FIELDS("export")}
        <p class="muted">The file holds certificates with their private keys, the secrets of the sites, and the DNS providers and access users they use. Traffic history holds the IP addresses of visitors. Keep the file and its passphrase apart, and share neither. To share only how a site is set up, download a template in the Sites tab instead.</p>
        <div class="row site-form-actions"><button id="exportSubmit" class="button" type="button">Export</button></div>
      </div>
      <div id="exportResult" class="migration-form hidden">
        <p id="exportSummary"></p>
        <p>When this file is imported, the same fingerprint is shown before anything is accepted:</p>
        <p class="fingerprint mono" id="exportFingerprint"></p>
      </div>
    </div>
  </div>
</div>

<div id="modal-import" class="modal-overlay hidden" data-modal="import">
  <div class="modal">
    <div class="modal-header"><h2>Import sites from a file</h2><button class="button secondary icon-button modal-close" type="button" data-modal-close aria-label="Close">&times;</button></div>
    <div class="modal-body migration-form">
      <div class="site-form-grid">
        <label><span>Export file</span><input id="importFile" class="input" type="file" accept=".bgsites"></label>
        <label><span>Passphrase of the file</span><input id="importPassphrase" class="input" type="password" autocomplete="off"></label>
      </div>
      <p class="muted">The file is checked and kept for review. Importing it asks for your password and two-factor code, like sites sent from another BurrowGate.</p>
      <div class="row site-form-actions"><button id="importSubmit" class="button" type="button">Read file</button></div>
    </div>
  </div>
</div>

<div id="modal-accept" class="modal-overlay hidden" data-modal="accept">
  <div class="modal">
    <div class="modal-header"><h2>Import these sites</h2><button class="button secondary icon-button modal-close" type="button" data-modal-close aria-label="Close">&times;</button></div>
    <div class="modal-body migration-form">
      <input type="hidden" id="acceptId">
      <p>Fingerprint: <strong class="mono" id="acceptFingerprint"></strong></p>
      <p class="muted" id="acceptHint">Accept only if the administrator who sent them was shown the same fingerprint. The sites start serving here as soon as they are imported, for any request that reaches this instance.</p>
      ${CONFIRM_FIELDS("accept")}
      <div class="row site-form-actions"><button id="acceptSubmit" class="button" type="button">Import</button></div>
    </div>
  </div>
</div>
`,
		module: "site-migrations-admin.js",
	});
}

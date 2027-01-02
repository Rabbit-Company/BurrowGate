import { byId, escapeHtml, runWithButton, showToast } from "../admin-shared.js";
import { confirmAction, revealSecret } from "../ui/confirm.js";
import { api } from "./api.js";
import { formatNumber } from "./format.js";
import { markUpdated } from "./main.js";
import { loadMetrics } from "./metrics.js";
import { store } from "./store.js";

let accessSso = {
	enabled: false,
	enforceSso: false,
	issuerUrl: "",
	clientId: "",
	clientSecretConfigured: false,
	scopes: "openid email profile",
	buttonLabel: "Single sign-on",
	autoProvision: true,
	allowedEmailDomains: [],
	allowedGroups: [],
};

function renderAccessImportUsers() {
	const sourceSiteId = byId("accessImportSite").value;
	const users = store.accessList.availableUsers.filter((user) => user.siteIds?.includes(sourceSiteId));
	byId("accessImportUsers").innerHTML =
		users.length === 0
			? '<option value="" disabled>No users available from this site</option>'
			: users.map((user) => `<option value="${escapeHtml(user.id)}">${escapeHtml(user.username)}${user.enabled ? "" : " (disabled)"}</option>`).join("");
}

export function renderAccessList() {
	byId("accessEnabled").checked = Boolean(store.accessList.settings.enabled);
	byId("accessSendUsername").checked = Boolean(store.accessList.settings.sendUsernameToUpstream);
	const verificationTokenEnabled = Boolean(store.accessList.settings.sessionVerificationTokenEnabled);
	byId("accessVerificationTokenStatus").textContent = verificationTokenEnabled ? "Verification token active" : "No verification token";
	byId("accessVerificationTokenStatus").className = `badge ${verificationTokenEnabled ? "ok" : ""}`;
	byId("generateAccessVerificationToken").textContent = verificationTokenEnabled ? "Regenerate token" : "Generate token";
	byId("revokeAccessVerificationToken").classList.toggle("hidden", !verificationTokenEnabled);
	const sourceIds = new Set(store.accessList.availableUsers.flatMap((user) => user.siteIds ?? []).filter((siteId) => siteId !== store.selectedSiteId));
	const source = byId("accessImportSite");
	const previousSource = source.value;
	source.innerHTML =
		'<option value="">Select a site</option>' +
		store.sites
			.filter((site) => sourceIds.has(site.id))
			.map((site) => `<option value="${escapeHtml(site.id)}">${escapeHtml(site.name)} | ${escapeHtml(site.publicHost)}</option>`)
			.join("");
	if (sourceIds.has(previousSource)) source.value = previousSource;
	renderAccessImportUsers();

	const container = byId("accessUserList");
	if (!store.selectedSiteId) {
		container.innerHTML = '<div class="empty-state-inline">Create or select a site before configuring access authentication.</div>';
		return;
	}
	if (store.accessList.users.length === 0) {
		container.innerHTML = '<div class="empty-state-inline">No users are assigned to this site.</div>';
		return;
	}
	container.innerHTML = store.accessList.users
		.map((user) => {
			const twoFactorEnrolled = user.totpEnrolled || user.webauthnCredentialCount > 0;
			const totpBadge = !user.totpRequired
				? '<span class="badge">2FA off</span>'
				: twoFactorEnrolled
					? '<span class="badge ok">2FA enrolled</span>'
					: '<span class="badge warn">2FA pending</span>';
			const webauthnBadge =
				user.webauthnCredentialCount > 0
					? `<span class="badge info">${formatNumber(user.webauthnCredentialCount)} security key${user.webauthnCredentialCount === 1 ? "" : "s"} (this site)</span>`
					: "";
			const tokenBadge = user.apiTokenEnabled ? '<span class="badge ok">API token active</span>' : "";
			const allowlistBadge = user.allowedIps?.length ? '<span class="badge info">IP allowlist</span>' : "";
			if (user.managed === false) {
				return `<div class="route-policy-item ${user.enabled ? "" : "disabled"}" data-access-user-row="${escapeHtml(user.id)}">
    <div class="route-policy-main access-user-fields">
      <div class="site-list-title"><strong>${escapeHtml(user.username)}</strong><span class="badge ${user.enabled ? "ok" : "warn"}">${user.enabled ? "enabled" : "disabled"}</span>${user.siteCount > 1 ? `<span class="badge info">${formatNumber(user.siteCount)} sites</span>` : ""}${totpBadge}${webauthnBadge}${tokenBadge}${allowlistBadge}<span class="badge warn">Shared with other sites</span></div>
      <p class="muted">This user also belongs to sites you do not manage. An administrator can change the account. You can remove it from this site.</p>
    </div>
    <div class="site-list-actions"><button class="button danger compact" type="button" data-access-remove="${escapeHtml(user.id)}">Remove</button></div>
  </div>`;
			}
			return `<div class="route-policy-item ${user.enabled ? "" : "disabled"}" data-access-user-row="${escapeHtml(user.id)}">
    <div class="route-policy-main access-user-fields">
      <div class="site-list-title"><strong>${escapeHtml(user.username)}</strong><span class="badge ${user.enabled ? "ok" : "warn"}">${user.enabled ? "enabled" : "disabled"}</span>${user.siteCount > 1 ? `<span class="badge info">${formatNumber(user.siteCount)} sites</span>` : ""}${totpBadge}${webauthnBadge}${tokenBadge}${allowlistBadge}</div>
      <div class="site-form-grid"><label><span>Username</span><input class="input" data-access-username value="${escapeHtml(user.username)}" maxlength="255"></label><label><span>New password</span><input class="input" data-access-password type="password" autocomplete="new-password" minlength="8" maxlength="1024" placeholder="Leave blank to keep current"></label><label class="field-full"><span>Allowed IP addresses</span><textarea class="input mono" rows="3" data-access-allowed-ips spellcheck="false" placeholder="Leave empty to allow sign-in from any address">${escapeHtml((user.allowedIps ?? []).join("\n"))}</textarea><small class="muted">One address or range per line, such as 203.0.113.7 or 203.0.113.0/24. Sign-in from anywhere else is refused on every assigned site. Existing sessions and API tokens keep working.</small></label></div>
      <label class="check-row"><input data-access-enabled type="checkbox"${user.enabled ? " checked" : ""}><span><strong>User enabled</strong><small class="muted">Changes to this shared identity apply on every assigned site.</small></span></label>
    </div>
    <div class="site-list-actions"><button class="button secondary compact" type="button" data-access-save="${escapeHtml(user.id)}">Save</button><button class="button danger compact" type="button" data-access-remove="${escapeHtml(user.id)}">Remove</button></div>
    <div class="site-list-actions security-actions">
      <button class="button secondary compact" type="button" data-access-totp-toggle="${escapeHtml(user.id)}" data-totp-required="${user.totpRequired}">${user.totpRequired ? "Don't require 2FA" : "Require 2FA"}</button>
      ${twoFactorEnrolled ? `<button class="button secondary compact" type="button" data-access-totp-reset="${escapeHtml(user.id)}">Reset 2FA</button>` : ""}
      <button class="button secondary compact" type="button" data-access-token-generate="${escapeHtml(user.id)}">${user.apiTokenEnabled ? "Regenerate API token" : "Generate API token"}</button>
      ${user.apiTokenEnabled ? `<button class="button danger compact" type="button" data-access-token-revoke="${escapeHtml(user.id)}">Revoke API token</button>` : ""}
    </div>
  </div>`;
		})
		.join("");
}

function lines(value) {
	return value
		.split("\n")
		.map((line) => line.trim())
		.filter(Boolean);
}

function updateAccessSsoWarning() {
	const open =
		byId("accessSsoEnabled").checked &&
		byId("accessSsoAutoProvision").checked &&
		lines(byId("accessSsoDomains").value).length === 0 &&
		lines(byId("accessSsoGroups").value).length === 0;
	byId("accessSsoOpenWarning").classList.toggle("hidden", !open);
}

function renderAccessSso() {
	byId("accessSsoEnabled").checked = Boolean(accessSso.enabled);
	byId("accessSsoEnforce").checked = Boolean(accessSso.enforceSso);
	byId("accessSsoIssuer").value = accessSso.issuerUrl ?? "";
	byId("accessSsoClientId").value = accessSso.clientId ?? "";
	byId("accessSsoClientSecret").value = "";
	byId("accessSsoScopes").value = accessSso.scopes || "openid email profile";
	byId("accessSsoButtonLabel").value = accessSso.buttonLabel || "Single sign-on";
	byId("accessSsoAutoProvision").checked = accessSso.autoProvision !== false;
	byId("accessSsoDomains").value = (accessSso.allowedEmailDomains ?? []).join("\n");
	byId("accessSsoGroups").value = (accessSso.allowedGroups ?? []).join("\n");
	updateAccessSsoWarning();
	byId("accessSsoSecretStatus").textContent = accessSso.clientSecretConfigured ? "A client secret is configured." : "No client secret is configured.";
	const site = store.sites.find((candidate) => candidate.id === store.selectedSiteId);
	byId("accessSsoRedirectUri").textContent = site ? `https://${site.publicHost}/_burrowgate/access/sso/callback` : "Select a site";
	byId("accessSsoBackchannelUri").textContent = site ? `https://${site.publicHost}/_burrowgate/access/sso/backchannel-logout` : "Select a site";
}

export async function loadAccessList() {
	if (!store.selectedSiteId) {
		store.accessList = {
			settings: {
				enabled: false,
				sendUsernameToUpstream: false,
				sessionVerificationTokenEnabled: false,
				sessionVerificationTokenCreatedAt: null,
			},
			users: [],
			availableUsers: [],
		};
		accessSso = {
			enabled: false,
			enforceSso: false,
			issuerUrl: "",
			clientId: "",
			clientSecretConfigured: false,
			scopes: "openid email profile",
			buttonLabel: "Single sign-on",
			autoProvision: true,
			allowedEmailDomains: [],
			allowedGroups: [],
		};
		renderAccessList();
		renderAccessSso();
		return;
	}
	byId("accessUserList").innerHTML = '<div class="empty-state-inline"><span class="spinner"></span> Loading access users</div>';
	try {
		[store.accessList, accessSso] = await Promise.all([api("/access-list"), api("/access-list/sso")]);
		renderAccessList();
		renderAccessSso();
	} catch (error) {
		byId("accessUserList").innerHTML = `<div class="empty-state-inline error-text">${escapeHtml(error.message)}</div>`;
	}
}

async function saveAccessSettings() {
	store.accessList = await api("/access-list", {
		method: "PUT",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({ enabled: byId("accessEnabled").checked, sendUsernameToUpstream: byId("accessSendUsername").checked }),
	});
	renderAccessList();
	showToast("Access authentication settings saved.");
}

async function generateAccessVerificationToken() {
	const regenerate = Boolean(store.accessList.settings.sessionVerificationTokenEnabled);
	if (regenerate && !(await confirmAction("Regenerate the session verification token? The previous backend token will stop working immediately."))) return;
	const result = await api("/access-list/session-verification-token", { method: "POST" });
	await loadAccessList();
	await revealSecret("Session verification token generated", "Copy it now. It will not be shown again.", result.token);
}

async function revokeAccessVerificationToken() {
	if (!(await confirmAction("Revoke the session verification token? Separate backends using it will stop accepting sessions immediately."))) return;
	await api("/access-list/session-verification-token", { method: "DELETE" });
	await loadAccessList();
	showToast("Session verification token revoked.");
}

async function saveAccessSso() {
	const button = byId("saveAccessSso");
	button.disabled = true;
	try {
		const secret = byId("accessSsoClientSecret").value;
		accessSso = await api("/access-list/sso", {
			method: "PUT",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({
				enabled: byId("accessSsoEnabled").checked,
				enforceSso: byId("accessSsoEnforce").checked,
				issuerUrl: byId("accessSsoIssuer").value,
				clientId: byId("accessSsoClientId").value,
				...(secret ? { clientSecret: secret } : {}),
				scopes: byId("accessSsoScopes").value,
				buttonLabel: byId("accessSsoButtonLabel").value,
				autoProvision: byId("accessSsoAutoProvision").checked,
				allowedEmailDomains: lines(byId("accessSsoDomains").value),
				allowedGroups: lines(byId("accessSsoGroups").value),
			}),
		});
		renderAccessSso();
		showToast("Single sign-on settings saved.");
	} catch (error) {
		showToast(error.message, "bad");
	} finally {
		button.disabled = false;
	}
}

async function createAccessUser(event) {
	event.preventDefault();
	const form = event.currentTarget;
	const submit = form.querySelector('button[type="submit"]');
	submit.disabled = true;
	try {
		await api("/access-list/users", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ username: byId("accessUsername").value, password: byId("accessPassword").value, enabled: byId("accessUserEnabled").checked }),
		});
		form.reset();
		byId("accessUserEnabled").checked = true;
		showToast("User created and assigned.");
		await loadAccessList();
	} catch (error) {
		showToast(error.message, "bad");
	} finally {
		submit.disabled = false;
	}
}

async function importSelectedAccessUsers() {
	const userIds = [...byId("accessImportUsers").selectedOptions].map((option) => option.value).filter(Boolean);
	const result = await api("/access-list/import", {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({ userIds }),
	});
	showToast(`${formatNumber(result.imported)} user${result.imported === 1 ? "" : "s"} added.`);
	await loadAccessList();
}

export function bindAccessActions() {
	byId("saveAccessSso").addEventListener("click", () => void saveAccessSso());
	for (const id of ["accessSsoEnabled", "accessSsoAutoProvision"]) byId(id).addEventListener("change", updateAccessSsoWarning);
	for (const id of ["accessSsoDomains", "accessSsoGroups"]) byId(id).addEventListener("input", updateAccessSsoWarning);
	byId("accessUserForm").addEventListener("submit", createAccessUser);
	byId("accessImportSite").addEventListener("change", renderAccessImportUsers);
	byId("saveAccessSettings").addEventListener(
		"click",
		(event) =>
			void runWithButton(event.currentTarget, async () => {
				try {
					await saveAccessSettings();
					await loadMetrics();
				} catch (error) {
					showToast(error.message, "bad");
				}
			}),
	);
	byId("generateAccessVerificationToken").addEventListener(
		"click",
		(event) =>
			void runWithButton(event.currentTarget, async () => {
				try {
					await generateAccessVerificationToken();
				} catch (error) {
					showToast(error.message, "bad");
				}
			}),
	);
	byId("revokeAccessVerificationToken").addEventListener(
		"click",
		(event) =>
			void runWithButton(event.currentTarget, async () => {
				try {
					await revokeAccessVerificationToken();
				} catch (error) {
					showToast(error.message, "bad");
				}
			}),
	);
	byId("importAccessUsers").addEventListener(
		"click",
		(event) =>
			void runWithButton(event.currentTarget, async () => {
				try {
					await importSelectedAccessUsers();
				} catch (error) {
					showToast(error.message, "bad");
				}
			}),
	);
	byId("refreshAccessList").addEventListener(
		"click",
		(event) =>
			void runWithButton(event.currentTarget, async () => {
				await Promise.all([loadAccessList(), loadMetrics()]);
				markUpdated("Access list updated");
			}),
	);
}

export async function handleAccessClick(event) {
	const saveAccessUserButton = event.target.closest("button[data-access-save]");
	if (saveAccessUserButton) {
		const row = saveAccessUserButton.closest("[data-access-user-row]");
		if (!row) return true;
		saveAccessUserButton.disabled = true;
		try {
			const response = await api(`/access-list/users/${encodeURIComponent(saveAccessUserButton.dataset.accessSave)}`, {
				method: "PUT",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({
					username: row.querySelector("[data-access-username]").value,
					password: row.querySelector("[data-access-password]").value,
					enabled: row.querySelector("[data-access-enabled]").checked,
					allowedIps: row
						.querySelector("[data-access-allowed-ips]")
						.value.split(/[\s,]+/)
						.filter(Boolean),
				}),
			});
			showToast(response.user.siteCount > 1 ? "Shared user updated on every assigned site." : "User updated.");
			await loadAccessList();
		} catch (error) {
			saveAccessUserButton.disabled = false;
			showToast(error.message, "bad");
		}
		return true;
	}
	const removeAccessUserButton = event.target.closest("button[data-access-remove]");
	if (removeAccessUserButton) {
		const user = store.accessList.users.find((item) => item.id === removeAccessUserButton.dataset.accessRemove);
		const message =
			Number(user?.siteCount ?? 1) > 1
				? "Remove this user from the selected site? The shared identity remains available on its other sites."
				: "Remove this user? Because this is its only assigned site, the identity will be permanently deleted.";
		if (!(await confirmAction(message))) return true;
		removeAccessUserButton.disabled = true;
		try {
			await api(`/access-list/users/${encodeURIComponent(removeAccessUserButton.dataset.accessRemove)}`, { method: "DELETE" });
			showToast("User removed from this site.");
			await loadAccessList();
		} catch (error) {
			removeAccessUserButton.disabled = false;
			showToast(error.message, "bad");
		}
		return true;
	}
	const totpToggleButton = event.target.closest("button[data-access-totp-toggle]");
	if (totpToggleButton) {
		const required = totpToggleButton.dataset.totpRequired !== "true";
		totpToggleButton.disabled = true;
		try {
			await api(`/access-list/users/${encodeURIComponent(totpToggleButton.dataset.accessTotpToggle)}/totp`, {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ required }),
			});
			showToast(required ? "Two-factor authentication is now required for this user." : "Two-factor authentication is no longer required.");
			await loadAccessList();
		} catch (error) {
			totpToggleButton.disabled = false;
			showToast(error.message, "bad");
		}
		return true;
	}
	const totpResetButton = event.target.closest("button[data-access-totp-reset]");
	if (totpResetButton) {
		if (!(await confirmAction("Reset two-factor authentication for this user? They will need to enroll again on next login."))) return true;
		totpResetButton.disabled = true;
		try {
			await api(`/access-list/users/${encodeURIComponent(totpResetButton.dataset.accessTotpReset)}/totp/reset`, { method: "POST" });
			showToast("Two-factor authentication reset.");
			await loadAccessList();
		} catch (error) {
			totpResetButton.disabled = false;
			showToast(error.message, "bad");
		}
		return true;
	}
	const tokenGenerateButton = event.target.closest("button[data-access-token-generate]");
	if (tokenGenerateButton) {
		const isRegenerate = tokenGenerateButton.textContent.startsWith("Regenerate");
		if (isRegenerate && !(await confirmAction("Regenerate this user's API token? The previous token will stop working immediately."))) return true;
		tokenGenerateButton.disabled = true;
		try {
			const result = await api(`/access-list/users/${encodeURIComponent(tokenGenerateButton.dataset.accessTokenGenerate)}/api-token`, { method: "POST" });
			await loadAccessList();
			await revealSecret("API token generated", "Copy it now. It will not be shown again.", result.token);
		} catch (error) {
			showToast(error.message, "bad");
		} finally {
			tokenGenerateButton.disabled = false;
		}
		return true;
	}
	const tokenRevokeButton = event.target.closest("button[data-access-token-revoke]");
	if (tokenRevokeButton) {
		if (!(await confirmAction("Revoke this user's API token? Any automated clients using it will stop working immediately."))) return true;
		tokenRevokeButton.disabled = true;
		try {
			await api(`/access-list/users/${encodeURIComponent(tokenRevokeButton.dataset.accessTokenRevoke)}/api-token`, { method: "DELETE" });
			showToast("API token revoked.");
			await loadAccessList();
		} catch (error) {
			tokenRevokeButton.disabled = false;
			showToast(error.message, "bad");
		}
		return true;
	}
	return false;
}

import {
	byId,
	createAllowedIpsController,
	createApiTokensController,
	createUsersController,
	escapeHtml,
	reportSearch,
	runWithButton,
	setTableError,
	setTableLoading,
	showToast,
} from "../admin-shared.js";
import { isWebauthnSupported, registerCredential } from "../webauthn-client.js";
import { confirmAction, promptAction } from "../ui/confirm.js";
import { api, debounce, queryString } from "./api.js";
import { formatDate } from "./format.js";
import { openModal } from "./modals.js";
import { tableState, updatePagination } from "./tables.js";

let currentAdmin = null;

export async function loadAdminSso() {
	try {
		const settings = await api("/sso", {}, false);
		byId("adminSsoEnabled").checked = Boolean(settings.enabled);
		byId("adminSsoEnforce").checked = Boolean(settings.enforceSso);
		byId("adminSsoIssuer").value = settings.issuerUrl ?? "";
		byId("adminSsoClientId").value = settings.clientId ?? "";
		byId("adminSsoClientSecret").value = "";
		byId("adminSsoScopes").value = settings.scopes || "openid email profile";
		byId("adminSsoButtonLabel").value = settings.buttonLabel || "Single sign-on";
		byId("adminSsoSecretStatus").textContent = settings.clientSecretConfigured ? "A client secret is configured." : "No client secret is configured.";
		byId("adminSsoRedirectUri").textContent = `${location.origin}/_burrowgate/admin/sso/callback`;
		byId("adminSsoBackchannelUri").textContent = `${location.origin}/_burrowgate/admin/sso/backchannel-logout`;
	} catch (error) {
		showToast(error.message, "bad");
	}
}

async function saveAdminSso() {
	const button = byId("saveAdminSso");
	button.disabled = true;
	try {
		const secret = byId("adminSsoClientSecret").value;
		await api(
			"/sso",
			{
				method: "PUT",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({
					enabled: byId("adminSsoEnabled").checked,
					enforceSso: byId("adminSsoEnforce").checked,
					issuerUrl: byId("adminSsoIssuer").value,
					clientId: byId("adminSsoClientId").value,
					...(secret ? { clientSecret: secret } : {}),
					scopes: byId("adminSsoScopes").value,
					buttonLabel: byId("adminSsoButtonLabel").value,
				}),
			},
			false,
		);
		await loadAdminSso();
		showToast("Single sign-on settings saved.");
	} catch (error) {
		showToast(error.message, "bad");
	} finally {
		button.disabled = false;
	}
}

export async function loadCurrentAdmin() {
	currentAdmin = await api("/me", {}, false);
	applyCurrentAdminVisibility();
	return currentAdmin;
}

function applyCurrentAdminVisibility() {
	const isAdministrator = currentAdmin?.role === "administrator";
	byId("openUsers").classList.toggle("hidden", !isAdministrator);
	byId("openAudit").classList.toggle("hidden", !isAdministrator);
	byId("openSso").classList.toggle("hidden", !isAdministrator);
}

const scopelessApi = (path, options) => api(path, options, false);

export const usersController = createUsersController({ api: scopelessApi });

export const apiTokensController = createApiTokensController({ api: scopelessApi });

const allowedIpsController = createAllowedIpsController({ api: scopelessApi });

export async function loadAccount() {
	const me = currentAdmin ?? (await loadCurrentAdmin());
	byId("accountSummary").textContent =
		`Signed in as ${me.username} (${me.role === "administrator" ? "Administrator" : "Member"}). Two-factor authentication: ${me.totpEnrolled || me.webauthnCredentialCount > 0 ? "enrolled" : "not enrolled"}.`;
	byId("apiTokensCard").classList.remove("hidden");
	const monitoringOption = byId("apiTokenScope").querySelector('option[value="monitoring"]');
	monitoringOption.disabled = me.role !== "administrator";
	monitoringOption.hidden = me.role !== "administrator";
	await apiTokensController.loadApiTokens();
	await allowedIpsController.load();
	await loadWebauthnCredentials();
	byId("webauthnRegisterButton").disabled = !isWebauthnSupported();
}

async function loadWebauthnCredentials() {
	const list = byId("webauthnCredentialList");
	try {
		const credentials = await api("/me/webauthn", {}, false);
		list.innerHTML =
			credentials
				.map(
					(credential) => `<li class="site-list-item">
      <div class="site-list-title"><strong>${escapeHtml(credential.nickname || "Security key")}</strong></div>
      <div class="site-list-meta"><span>Registered ${new Date(credential.createdAt).toLocaleString()}</span>${credential.lastUsedAt ? `<span>Last used ${new Date(credential.lastUsedAt).toLocaleString()}</span>` : ""}</div>
      <div class="site-list-actions"><button class="button danger compact" type="button" data-webauthn-remove="${escapeHtml(credential.id)}">Remove</button></div>
    </li>`,
				)
				.join("") || '<li class="empty-state-inline">No security keys registered.</li>';
	} catch (error) {
		list.innerHTML = `<li class="empty-state-inline error-text">${escapeHtml(error.message)}</li>`;
	}
}

async function registerWebauthnCredential() {
	const button = byId("webauthnRegisterButton");
	button.disabled = true;
	try {
		const options = await api("/me/webauthn/register/options", { method: "POST" }, false);
		const credential = await registerCredential(options);
		const nickname =
			(await promptAction("Name this security key", { label: "Name (optional)", required: false, confirmLabel: "Save", cancelLabel: "Skip" })) ?? "";
		await api(
			"/me/webauthn/register/verify",
			{
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ response: credential, nickname, challengeToken: options.challengeToken }),
			},
			false,
		);
		showToast("Security key registered.");
		await loadWebauthnCredentials();
	} catch (error) {
		showToast(error.message, "bad");
	} finally {
		button.disabled = !isWebauthnSupported();
	}
}

async function changePassword(event) {
	event.preventDefault();
	const form = event.currentTarget;
	const payload = Object.fromEntries(new FormData(form));
	try {
		await api("/me/password", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload) }, false);
		showToast("Password changed. Please log in again.");
		setTimeout(() => {
			location.href = "/_burrowgate/admin/login";
		}, 1_500);
	} catch (error) {
		showToast(error.message, "bad");
	}
}

async function regenerateRecoveryCodes(event) {
	event.preventDefault();
	const form = event.currentTarget;
	const payload = Object.fromEntries(new FormData(form));
	try {
		const result = await api(
			"/me/recovery-codes/regenerate",
			{ method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload) },
			false,
		);
		form.reset();
		const list = byId("newRecoveryCodes");
		list.innerHTML = result.codes.map((code) => `<li><code>${escapeHtml(code)}</code></li>`).join("");
		list.classList.remove("hidden");
		showToast("Recovery codes regenerated.");
	} catch (error) {
		showToast(error.message, "bad");
	}
}

function renderAuditLog(items) {
	byId("auditLog").innerHTML = items.length
		? items
				.map((entry) => {
					const resource = entry.resource_type ? (entry.resource_id ? `${entry.resource_type} (${entry.resource_id})` : entry.resource_type) : "";
					return `<tr>
        <td>${escapeHtml(formatDate(entry.created_at))}</td>
        <td>${escapeHtml(entry.actor_username)}</td>
        <td>${escapeHtml(entry.action)}</td>
        <td class="truncate-cell" title="${escapeHtml(resource)}">${escapeHtml(resource)}</td>
        <td class="truncate-cell" title="${escapeHtml(entry.summary)}">${escapeHtml(entry.summary)}</td>
        <td>${escapeHtml(entry.ip)}</td>
      </tr>`;
				})
				.join("")
		: '<tr><td colspan="6" class="empty-cell">No audit log entries.</td></tr>';
}

export async function loadAuditLog() {
	setTableLoading("auditLog", 6);
	try {
		const state = tableState.auditLog;
		const params = queryString({
			page: state.page,
			pageSize: state.pageSize,
			search: byId("auditSearch").value,
			sortBy: state.sortBy,
			sortDirection: state.sortDirection,
		});
		const result = await api(`/audit-log?${params}`, {}, false);
		renderAuditLog(result.items);
		updatePagination("auditLog", result, loadAuditLog);
		reportSearch("auditSearch", result);
	} catch (error) {
		reportSearch("auditSearch", null, error);
		setTableError("auditLog", 6, error);
	}
}

async function purgeAuditLog() {
	const choice = await promptAction("Purge old audit log entries? Entries older than the number of days you enter are removed. Enter 0 to purge all entries.", {
		label: "Older than (days)",
		type: "number",
		value: "90",
		confirmLabel: "Continue",
		danger: false,
	});
	if (choice === null) return;
	const days = Number(choice.trim());
	if (!Number.isFinite(days) || days < 0) {
		showToast("Enter a non-negative number of days.", "bad");
		return;
	}
	let confirmMessage = "Purge the entire audit log? This cannot be undone.";
	if (days > 0) {
		try {
			const cutoff = Date.now() - days * 86_400_000;
			const preview = await api(`/audit-log?until=${cutoff}&pageSize=1`, {}, false);
			confirmMessage =
				preview.total > 0
					? `This will purge ${preview.total} entr${preview.total === 1 ? "y" : "ies"} older than ${days} day(s). Continue?`
					: `No entries are older than ${days} day(s) yet, so nothing will be purged. Continue anyway?`;
		} catch {
			confirmMessage = `Purge audit log entries older than ${days} day(s)?`;
		}
	}
	if (!(await confirmAction(confirmMessage))) return;
	try {
		const payload = days === 0 ? { all: true } : { olderThanDays: days };
		const result = await api("/audit-log/purge", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload) }, false);
		showToast(`Purged ${result.purged} entr${result.purged === 1 ? "y" : "ies"}.`);
		tableState.auditLog.page = 1;
		await loadAuditLog();
	} catch (error) {
		showToast(error.message, "bad");
	}
}

export function bindAccountActions() {
	byId("openUsers").addEventListener("click", () => openModal("users"));
	byId("openAudit").addEventListener("click", () => openModal("audit"));
	byId("openAccount").addEventListener("click", () => openModal("account"));
	byId("openSso").addEventListener("click", () => openModal("sso"));
	byId("saveAdminSso").addEventListener("click", () => void saveAdminSso());
	byId("userForm").addEventListener("submit", usersController.createUser);
	byId("refreshUsers").addEventListener("click", () => void usersController.loadUsers());
	byId("closeUserPermissions").addEventListener("click", () => usersController.closePermissionsEditor());
	byId("saveUserPermissions").addEventListener("click", () => void usersController.saveUserPermissions());
	byId("passwordForm").addEventListener("submit", changePassword);
	byId("apiTokenForm").addEventListener("submit", (event) => void apiTokensController.createApiToken(event).catch((error) => showToast(error.message, "bad")));
	byId("dismissApiToken").addEventListener("click", apiTokensController.clearApiTokenSecret);
	allowedIpsController.bind();
	byId("copyApiToken").addEventListener("click", async () => {
		try {
			await navigator.clipboard.writeText(byId("apiTokenSecret").value);
			showToast("Token copied.");
		} catch {
			byId("apiTokenSecret").select();
			showToast("Select and copy the token manually.", "bad");
		}
	});
	byId("apiTokenList").addEventListener("click", async (event) => {
		const button = event.target.closest("button[data-api-token-revoke]");
		if (!button || !(await confirmAction("Revoke this token? Any integration using it will stop refreshing."))) return;
		await runWithButton(button, async () => {
			await api(`/me/api-tokens/${encodeURIComponent(button.dataset.apiTokenRevoke)}`, { method: "DELETE" }, false);
			apiTokensController.clearApiTokenSecret();
			await apiTokensController.loadApiTokens();
			showToast("API token revoked.");
		}).catch((error) => showToast(error.message, "bad"));
	});
	byId("recoveryCodesForm").addEventListener("submit", regenerateRecoveryCodes);
	byId("webauthnRegisterButton").addEventListener("click", registerWebauthnCredential);
	byId("refreshAuditLog").addEventListener("click", () => void loadAuditLog());
	byId("purgeAuditLog").addEventListener("click", () => void purgeAuditLog());
	byId("auditSearch").addEventListener(
		"input",
		debounce(() => {
			tableState.auditLog.page = 1;
			void loadAuditLog();
		}),
	);
}

export async function handleAccountClick(event) {
	const userPermissionsButton = event.target.closest("button[data-user-permissions]");
	if (userPermissionsButton) {
		usersController.openUserPermissions(userPermissionsButton.dataset.userPermissions);
		return true;
	}
	const userResetPasswordButton = event.target.closest("button[data-user-reset-password]");
	if (userResetPasswordButton) {
		const password = await promptAction("Reset this user's password? The user is signed out everywhere.", {
			label: "New password (minimum 8 characters)",
			type: "password",
			minLength: 8,
			confirmLabel: "Reset password",
		});
		if (!password) return true;
		userResetPasswordButton.disabled = true;
		try {
			await api(
				`/users/${encodeURIComponent(userResetPasswordButton.dataset.userResetPassword)}/reset-password`,
				{ method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ password }) },
				false,
			);
			showToast("Password reset. The user has been signed out everywhere.");
		} catch (error) {
			showToast(error.message, "bad");
		} finally {
			userResetPasswordButton.disabled = false;
		}
		return true;
	}
	const userClearAllowedIpsButton = event.target.closest("button[data-user-clear-allowed-ips]");
	if (userClearAllowedIpsButton) {
		await usersController.clearAllowedIps(userClearAllowedIpsButton);
		return true;
	}
	const userResetTotpButton = event.target.closest("button[data-user-reset-totp]");
	if (userResetTotpButton) {
		if (!(await confirmAction("Reset two-factor authentication for this user? They will need to enroll again on next login."))) return true;
		userResetTotpButton.disabled = true;
		try {
			await api(`/users/${encodeURIComponent(userResetTotpButton.dataset.userResetTotp)}/totp/reset`, { method: "POST" }, false);
			showToast("Two-factor authentication reset.");
			await usersController.loadUsers();
		} catch (error) {
			userResetTotpButton.disabled = false;
			showToast(error.message, "bad");
		}
		return true;
	}
	const userDeleteButton = event.target.closest("button[data-user-delete]");
	if (userDeleteButton) {
		if (!(await confirmAction("Delete this user? This cannot be undone."))) return true;
		userDeleteButton.disabled = true;
		try {
			await api(`/users/${encodeURIComponent(userDeleteButton.dataset.userDelete)}`, { method: "DELETE" }, false);
			showToast("User deleted.");
			await usersController.loadUsers();
		} catch (error) {
			userDeleteButton.disabled = false;
			showToast(error.message, "bad");
		}
		return true;
	}
	const webauthnRemoveButton = event.target.closest("button[data-webauthn-remove]");
	if (webauthnRemoveButton) {
		if (!(await confirmAction("Remove this security key?"))) return true;
		webauthnRemoveButton.disabled = true;
		try {
			await api(`/me/webauthn/${encodeURIComponent(webauthnRemoveButton.dataset.webauthnRemove)}`, { method: "DELETE" }, false);
			showToast("Security key removed.");
			await loadWebauthnCredentials();
		} catch (error) {
			webauthnRemoveButton.disabled = false;
			showToast(error.message, "bad");
		}
		return true;
	}
	return false;
}

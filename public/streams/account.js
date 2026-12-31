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
import { api, debounce, queryString } from "./api.js";
import { formatDate } from "./format.js";
import { openModal } from "./modals.js";
import { tableState, updatePagination } from "./tables.js";
import { confirmAction, promptAction } from "../ui/confirm.js";
import { store } from "./store.js";

export async function loadCurrentAdmin() {
	store.currentAdmin = await api("/me");
	applyCurrentAdminVisibility();
	return store.currentAdmin;
}

function applyCurrentAdminVisibility() {
	const isAdministrator = store.currentAdmin?.role === "administrator";
	byId("newStream").classList.toggle("hidden", !isAdministrator);
	byId("openUsers").classList.toggle("hidden", !isAdministrator);
	byId("openAudit").classList.toggle("hidden", !isAdministrator);
	byId("openSso").classList.toggle("hidden", !isAdministrator);
}

export async function loadAdminSso() {
	try {
		const settings = await api("/sso");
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
		await api("/sso", {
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
		});
		await loadAdminSso();
		showToast("Single sign-on settings saved.");
	} catch (error) {
		showToast(error.message, "bad");
	} finally {
		button.disabled = false;
	}
}

export const usersController = createUsersController({ api });

export const apiTokensController = createApiTokensController({ api });

const allowedIpsController = createAllowedIpsController({ api });

export async function loadAccount() {
	const me = store.currentAdmin ?? (await loadCurrentAdmin());
	byId("accountSummary").textContent =
		`Signed in as ${me.username} (${me.role === "administrator" ? "Administrator" : "Member"}). Two-factor authentication: ${me.totpEnrolled ? "enrolled" : "not enrolled"}.`;
	byId("apiTokensCard").classList.remove("hidden");
	const monitoringOption = byId("apiTokenScope").querySelector('option[value="monitoring"]');
	monitoringOption.disabled = me.role !== "administrator";
	monitoringOption.hidden = me.role !== "administrator";
	await apiTokensController.loadApiTokens();
	await allowedIpsController.load();
}

async function changePassword(event) {
	event.preventDefault();
	const form = event.currentTarget;
	const payload = Object.fromEntries(new FormData(form));
	try {
		await api("/me/password", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload) });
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
		const result = await api("/me/recovery-codes/regenerate", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify(payload),
		});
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
		const result = await api(`/audit-log?${params}`);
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
			const preview = await api(`/audit-log?until=${cutoff}&pageSize=1`);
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
		const result = await api("/audit-log/purge", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload) });
		showToast(`Purged ${result.purged} entr${result.purged === 1 ? "y" : "ies"}.`);
		tableState.auditLog.page = 1;
		await loadAuditLog();
	} catch (error) {
		showToast(error.message, "bad");
	}
}

export function bindAccountActions() {
	byId("logout").addEventListener("click", async () => {
		await api("/logout", { method: "POST" });
		location.href = "/_burrowgate/admin/login";
	});
	byId("openUsers").addEventListener("click", () => openModal("users"));
	byId("openAudit").addEventListener("click", () => openModal("audit"));
	byId("openAccount").addEventListener("click", () => openModal("account"));
	byId("openSso").addEventListener("click", () => openModal("sso"));
	byId("saveAdminSso").addEventListener("click", () => void saveAdminSso());
	byId("userForm").addEventListener("submit", usersController.createUser);
	byId("refreshUsers").addEventListener("click", () => void usersController.loadUsers());
	byId("closeUserPermissions").addEventListener("click", () => usersController.closePermissionsEditor());
	byId("saveUserPermissions").addEventListener("click", () => void usersController.saveUserPermissions());
	byId("users").addEventListener("click", async (event) => {
		const permissionsButton = event.target.closest("button[data-user-permissions]");
		if (permissionsButton) {
			usersController.openUserPermissions(permissionsButton.dataset.userPermissions);
			return;
		}
		const resetPasswordButton = event.target.closest("button[data-user-reset-password]");
		if (resetPasswordButton) {
			const password = await promptAction("Reset this user's password? The user is signed out everywhere.", {
				label: "New password (minimum 8 characters)",
				type: "password",
				minLength: 8,
				confirmLabel: "Reset password",
			});
			if (!password) return;
			resetPasswordButton.disabled = true;
			api(`/users/${encodeURIComponent(resetPasswordButton.dataset.userResetPassword)}/reset-password`, {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({ password }),
			})
				.then(() => showToast("Password reset. The user has been signed out everywhere."))
				.catch((error) => showToast(error.message, "bad"))
				.finally(() => {
					resetPasswordButton.disabled = false;
				});
			return;
		}
		const clearAllowedIpsButton = event.target.closest("button[data-user-clear-allowed-ips]");
		if (clearAllowedIpsButton) {
			void usersController.clearAllowedIps(clearAllowedIpsButton);
			return;
		}
		const resetTotpButton = event.target.closest("button[data-user-reset-totp]");
		if (resetTotpButton) {
			if (!(await confirmAction("Reset two-factor authentication for this user? They will need to enroll again on next login."))) return;
			resetTotpButton.disabled = true;
			api(`/users/${encodeURIComponent(resetTotpButton.dataset.userResetTotp)}/totp/reset`, { method: "POST" })
				.then(() => {
					showToast("Two-factor authentication reset.");
					return usersController.loadUsers();
				})
				.catch((error) => {
					resetTotpButton.disabled = false;
					showToast(error.message, "bad");
				});
			return;
		}
		const deleteButton = event.target.closest("button[data-user-delete]");
		if (deleteButton) {
			if (!(await confirmAction("Delete this user? This cannot be undone."))) return;
			deleteButton.disabled = true;
			api(`/users/${encodeURIComponent(deleteButton.dataset.userDelete)}`, { method: "DELETE" })
				.then(() => {
					showToast("User deleted.");
					return usersController.loadUsers();
				})
				.catch((error) => {
					deleteButton.disabled = false;
					showToast(error.message, "bad");
				});
		}
	});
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
			await api(`/me/api-tokens/${encodeURIComponent(button.dataset.apiTokenRevoke)}`, { method: "DELETE" });
			apiTokensController.clearApiTokenSecret();
			await apiTokensController.loadApiTokens();
			showToast("API token revoked.");
		}).catch((error) => showToast(error.message, "bad"));
	});
	byId("passwordForm").addEventListener("submit", changePassword);
	byId("recoveryCodesForm").addEventListener("submit", regenerateRecoveryCodes);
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

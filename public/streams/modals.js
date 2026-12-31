import { apiTokensController, loadAccount, loadAdminSso, loadAuditLog, usersController } from "./account.js";
import { byId } from "../admin-shared.js";

export function openModal(name) {
	byId(`modal-${name}`).classList.remove("hidden");
	document.body.classList.add("modal-open");
	if (name === "users") void usersController.loadUsers();
	if (name === "audit") void loadAuditLog();
	if (name === "account") void loadAccount();
	if (name === "sso") void loadAdminSso();
}

export function closeModal(name) {
	if (name === "account") apiTokensController.clearApiTokenSecret();
	byId(`modal-${name}`).classList.add("hidden");
	if (!document.querySelector(".modal-overlay:not(.hidden)")) document.body.classList.remove("modal-open");
	if (name === "users") usersController.closePermissionsEditor();
}

export function closeAllModals() {
	document.querySelectorAll(".modal-overlay:not(.hidden)").forEach((overlay) => closeModal(overlay.dataset.modal));
}

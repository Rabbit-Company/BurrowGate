import { formatDateTime } from "./ui/date-format.js";
import { showToast } from "./ui/toast.js";
import { confirmAction } from "./ui/confirm.js";
const ADMIN_API = "/_burrowgate/api/admin/site-migrations";
const mutationHeaders = { "x-burrowgate-admin": "1" };
const byId = (id) => document.getElementById(id);

const escapeHtml = (value) =>
	String(value ?? "").replace(/[&<>"']/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[character]);

async function api(path, options = {}) {
	const response = await fetch(`${ADMIN_API}${path}`, { ...options, headers: { ...mutationHeaders, ...(options.headers ?? {}) } });
	if (!response.ok) await fail(response);
	return await response.json().catch(() => ({}));
}

// A wrong password or two-factor code also answers with 401, and that one belongs in front of the person who typed it.
async function fail(response) {
	const data = await response.json().catch(() => ({}));
	if (response.status === 401 && (!data.error || data.error === "Unauthorized")) location.href = "/_burrowgate/admin/login";
	throw new Error(data.error ?? `Request failed (HTTP ${response.status})`);
}

const postJson = (path, body) => api(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

function openModal(name) {
	byId(`modal-${name}`).classList.remove("hidden");
	document.body.classList.add("modal-open");
}

function closeModal(name) {
	byId(`modal-${name}`).classList.add("hidden");
	if (!document.querySelector(".modal-overlay:not(.hidden)")) document.body.classList.remove("modal-open");
	// Credentials and codes never linger in a closed dialog.
	for (const input of byId(`modal-${name}`).querySelectorAll("input[type=password], input[autocomplete=one-time-code], textarea")) input.value = "";
}

async function withButton(button, task) {
	button.disabled = true;
	try {
		await task();
	} catch (error) {
		showToast(error.message, "bad");
	} finally {
		button.disabled = false;
	}
}

const formatTime = (value) => (value ? formatDateTime(value) : "-");
const formatBytes = (value) => (value >= 1_048_576 ? `${(value / 1_048_576).toFixed(1)} MiB` : `${Math.max(1, Math.round(value / 1024))} KiB`);

function confirmation(prefix) {
	return {
		password: byId(`${prefix}Password`).value,
		totpCode: byId(`${prefix}TotpCode`).value.trim(),
		recoveryCode: byId(`${prefix}RecoveryCode`).value.trim(),
	};
}

let state = { requests: [], offers: [], sites: [] };

const STATE_BADGE = { active: "ok", used: "", revoked: "bad", expired: "", pending: "warn", importing: "warn", imported: "ok", rejected: "bad", failed: "bad" };

function renderRequests() {
	byId("requestRows").innerHTML = state.requests.length
		? state.requests
				.map(
					(request) => `<tr>
        <td>${escapeHtml(formatTime(request.createdAt))}</td>
        <td>${escapeHtml(request.createdBy)}</td>
        <td>${escapeHtml(request.receiveUrl)}</td>
        <td><span class="badge ${STATE_BADGE[request.state] ?? ""}">${escapeHtml(request.state)}</span>${request.state === "active" ? ` <span class="muted">until ${escapeHtml(formatTime(request.expiresAt))}</span>` : ""}</td>
        <td>${request.state === "active" ? `<button class="button secondary compact" type="button" data-revoke="${escapeHtml(request.id)}">Revoke</button>` : ""}</td>
      </tr>`,
				)
				.join("")
		: '<tr><td colspan="5" class="empty-cell"><strong>No migration codes</strong>Create one here, then enter it on the BurrowGate that sends the sites.</td></tr>';
	byId("requestRows")
		.querySelectorAll("[data-revoke]")
		.forEach((button) =>
			button.addEventListener("click", () =>
				withButton(button, async () => {
					await api(`/requests/${encodeURIComponent(button.dataset.revoke)}`, { method: "DELETE" });
					showToast("Migration code revoked.");
					await load();
				}),
			),
		);
}

function historyText(history) {
	const total = Object.values(history ?? {}).reduce((sum, count) => sum + count, 0);
	return total ? `, ${total.toLocaleString()} history rows` : "";
}

function renderOffer(offer) {
	const manifest = offer.manifest;
	const decidable = offer.status === "pending";
	const conflicts = manifest.conflicts.length
		? `<p class="error-text"><strong>Cannot be imported yet:</strong></p><ul>${manifest.conflicts.map((conflict) => `<li class="error-text">${escapeHtml(conflict)}</li>`).join("")}</ul>`
		: "";
	const warnings = manifest.warnings.length ? `<ul>${manifest.warnings.map((warning) => `<li class="muted">${escapeHtml(warning)}</li>`).join("")}</ul>` : "";
	const lastError = offer.status === "pending" && offer.result?.error ? `<p class="error-text">Last attempt failed: ${escapeHtml(offer.result.error)}</p>` : "";
	const shared = [
		...manifest.dnsProviders.map((provider) => `DNS provider ${escapeHtml(provider.name)}${provider.existing ? " (already here, kept)" : ""}`),
		...manifest.accessUsers.map((user) => `access user ${escapeHtml(user.username)}${user.existing ? " (already here, kept)" : ""}`),
	];
	return `<div class="migration-offer">
    <div class="row between"><strong>${offer.fromFile ? "From a file exported by" : "From"} ${escapeHtml(manifest.source.name || "another BurrowGate")} (v${escapeHtml(offer.sourceVersion)}, ${offer.fromFile ? "uploaded from " : ""}${escapeHtml(offer.sourceIp)})</strong><span class="badge ${STATE_BADGE[offer.status] ?? ""}">${escapeHtml(offer.status)}</span></div>
    <p class="muted">Arrived ${escapeHtml(formatTime(offer.receivedAt))}, ${escapeHtml(formatBytes(offer.bytes))}. Fingerprint <strong class="mono">${escapeHtml(offer.fingerprint)}</strong>${decidable ? `. Expires ${escapeHtml(formatTime(offer.expiresAt))}.` : offer.decidedBy ? `. ${escapeHtml(offer.status)} by ${escapeHtml(offer.decidedBy)} ${escapeHtml(formatTime(offer.decidedAt))}.` : "."}</p>
    <ul>${manifest.sites
			.map(
				(site) =>
					`<li><strong>${escapeHtml(site.publicHost)}</strong> <span class="muted">${escapeHtml(site.name)}: ${site.origins} origin(s), ${site.routePolicies} route(s), ${site.rules} rule(s), ${site.certificates} certificate(s)${historyText(site.history)}</span></li>`,
			)
			.join("")}</ul>
    ${shared.length ? `<p class="muted">Also: ${shared.join(", ")}.</p>` : ""}
    ${conflicts}${warnings}${lastError}
    ${
			decidable
				? `<div class="row site-form-actions"><button class="button secondary" type="button" data-reject="${escapeHtml(offer.id)}">Reject</button><button class="button" type="button" data-accept="${escapeHtml(offer.id)}"${manifest.conflicts.length ? " disabled" : ""}>Review and import</button></div>`
				: ""
		}
  </div>`;
}

function renderOffers() {
	byId("offerList").innerHTML = state.offers.length
		? state.offers.map(renderOffer).join("")
		: '<p class="empty-block"><strong>Nothing has arrived</strong>Sites sent from another BurrowGate appear here for review.</p>';
	byId("offerList")
		.querySelectorAll("[data-accept]")
		.forEach((button) =>
			button.addEventListener("click", () => {
				const offer = state.offers.find((candidate) => candidate.id === button.dataset.accept);
				byId("acceptId").value = offer.id;
				byId("acceptFingerprint").textContent = offer.fingerprint;
				byId("acceptHint").textContent = offer.fromFile
					? "This is the fingerprint that was shown when the file was exported. The sites start serving here as soon as they are imported, for any request that reaches this instance."
					: "Accept only if the administrator who sent them was shown the same fingerprint. The sites start serving here as soon as they are imported, for any request that reaches this instance.";
				openModal("accept");
			}),
		);
	byId("offerList")
		.querySelectorAll("[data-reject]")
		.forEach((button) =>
			button.addEventListener("click", () =>
				withButton(button, async () => {
					const offer = state.offers.find((candidate) => candidate.id === button.dataset.reject);
					const question = offer?.fromFile
						? "Reject these sites? What was read from the file is deleted here. The file itself stays as it is."
						: "Reject these sites? What arrived is deleted, and the other BurrowGate has to send them again with a new code.";
					if (!(await confirmAction(question))) return;
					await api(`/offers/${encodeURIComponent(button.dataset.reject)}/reject`, { method: "POST" });
					showToast("Rejected.");
					await load();
				}),
			),
		);
}

async function load() {
	try {
		state = await api("");
		renderRequests();
		renderOffers();
	} catch (error) {
		showToast(error.message, "bad");
	}
}

byId("requestCreate").addEventListener("click", () => {
	byId("requestForm").classList.remove("hidden");
	byId("requestResult").classList.add("hidden");
	byId("requestReceiveUrl").value = location.origin;
	openModal("request");
});

byId("requestSubmit").addEventListener("click", (event) =>
	withButton(event.currentTarget, async () => {
		const { code } = await postJson("/requests", { receiveUrl: byId("requestReceiveUrl").value.trim() });
		byId("requestCode").value = code;
		byId("requestForm").classList.add("hidden");
		byId("requestResult").classList.remove("hidden");
		await load();
	}),
);

byId("requestCopy").addEventListener("click", async () => {
	try {
		await navigator.clipboard.writeText(byId("requestCode").value);
		showToast("Copied.");
	} catch {
		byId("requestCode").select();
	}
});

byId("sendOpen").addEventListener("click", () => {
	byId("sendForm").classList.remove("hidden");
	byId("sendResult").classList.add("hidden");
	byId("sendSites").innerHTML = state.sites.length
		? state.sites
				.map(
					(site) =>
						`<label class="check-row"><input type="checkbox" value="${escapeHtml(site.id)}"><span><strong>${escapeHtml(site.publicHost)}</strong><small class="muted">${escapeHtml(site.name)}</small></span></label>`,
				)
				.join("")
		: '<p class="muted">There are no sites to send.</p>';
	openModal("send");
});

byId("sendSubmit").addEventListener("click", (event) =>
	withButton(event.currentTarget, async () => {
		const siteIds = [...byId("sendSites").querySelectorAll("input:checked")].map((input) => input.value);
		if (!siteIds.length) throw new Error("Choose at least one site.");
		const sent = await postJson("/send", {
			migrationCode: byId("sendCode").value.trim(),
			siteIds,
			includeHistory: byId("sendHistory").checked,
			...confirmation("send"),
		});
		byId("sendSummary").textContent =
			`Sent ${sent.sites.map((site) => site.publicHost).join(", ")} (${formatBytes(sent.bytes)}${sent.historyRows ? `, ${sent.historyRows.toLocaleString()} history rows` : ""}) to ${sent.destination}. They are waiting there for an administrator to accept them.`;
		byId("sendFingerprint").textContent = sent.fingerprint;
		byId("sendForm").classList.add("hidden");
		byId("sendResult").classList.remove("hidden");
		for (const id of ["sendCode", "sendPassword", "sendTotpCode", "sendRecoveryCode"]) byId(id).value = "";
	}),
);

function siteChecklist(containerId, emptyText) {
	byId(containerId).innerHTML = state.sites.length
		? state.sites
				.map(
					(site) =>
						`<label class="check-row"><input type="checkbox" value="${escapeHtml(site.id)}"><span><strong>${escapeHtml(site.publicHost)}</strong><small class="muted">${escapeHtml(site.name)}</small></span></label>`,
				)
				.join("")
		: `<p class="muted">${escapeHtml(emptyText)}</p>`;
}

byId("exportOpen").addEventListener("click", () => {
	byId("exportForm").classList.remove("hidden");
	byId("exportResult").classList.add("hidden");
	byId("exportHistory").checked = false;
	siteChecklist("exportSites", "There are no sites to export.");
	openModal("export");
});

byId("exportSubmit").addEventListener("click", (event) =>
	withButton(event.currentTarget, async () => {
		const siteIds = [...byId("exportSites").querySelectorAll("input:checked")].map((input) => input.value);
		if (!siteIds.length) throw new Error("Choose at least one site.");
		const passphrase = byId("exportPassphrase").value;
		if (passphrase.length < 12) throw new Error("The passphrase must have at least 12 characters.");
		if (passphrase !== byId("exportPassphraseRepeat").value) throw new Error("The two passphrases are not the same.");
		const response = await fetch(`${ADMIN_API}/export-file`, {
			method: "POST",
			headers: { ...mutationHeaders, "content-type": "application/json" },
			body: JSON.stringify({ siteIds, includeHistory: byId("exportHistory").checked, passphrase, ...confirmation("export") }),
		});
		if (!response.ok) await fail(response);
		const file = await response.blob();
		const filename = /filename="([^"]+)"/.exec(response.headers.get("content-disposition") ?? "")?.[1] ?? "burrowgate-sites.bgsites";
		const link = document.createElement("a");
		link.href = URL.createObjectURL(file);
		link.download = filename;
		document.body.append(link);
		link.click();
		link.remove();
		setTimeout(() => URL.revokeObjectURL(link.href), 10_000);
		const historyRows = Number(response.headers.get("x-burrowgate-export-history-rows") ?? 0);
		byId("exportSummary").textContent =
			`Saved ${siteIds.length === 1 ? "1 site" : `${siteIds.length} sites`} to ${filename} (${formatBytes(file.size)}${historyRows ? `, ${historyRows.toLocaleString()} history rows` : ""}). Nothing changed on this BurrowGate.`;
		byId("exportFingerprint").textContent = response.headers.get("x-burrowgate-export-fingerprint") ?? "";
		byId("exportForm").classList.add("hidden");
		byId("exportResult").classList.remove("hidden");
		for (const id of ["exportPassphrase", "exportPassphraseRepeat", "exportPassword", "exportTotpCode", "exportRecoveryCode"]) byId(id).value = "";
	}),
);

byId("importOpen").addEventListener("click", () => {
	byId("importFile").value = "";
	openModal("import");
});

byId("importSubmit").addEventListener("click", (event) =>
	withButton(event.currentTarget, async () => {
		const file = byId("importFile").files[0];
		if (!file) throw new Error("Choose an export file.");
		if (!byId("importPassphrase").value) throw new Error("Enter the passphrase of the file.");
		const form = new FormData();
		form.set("passphrase", byId("importPassphrase").value);
		form.set("file", file);
		const { offer } = await api("/import-file", { method: "POST", body: form });
		closeModal("import");
		await load();
		const blocked = offer.manifest.conflicts.length;
		showToast(
			blocked
				? "The file was read, but its sites cannot be imported yet. See the reasons at the top of this page."
				: "The file was read. Review its sites at the top of this page.",
			blocked ? "warn" : "ok",
		);
		document.getElementById("offerList").scrollIntoView({ behavior: "smooth", block: "start" });
	}),
);

byId("acceptSubmit").addEventListener("click", (event) =>
	withButton(event.currentTarget, async () => {
		const result = await postJson(`/offers/${encodeURIComponent(byId("acceptId").value)}/accept`, confirmation("accept"));
		closeModal("accept");
		const problems = result.historyErrors?.length ? ` Some history could not be imported: ${result.historyErrors.join("; ")}` : "";
		showToast(`Imported ${result.sites.map((site) => site.publicHost).join(", ")}.${problems}`, problems ? "warn" : "ok");
		await load();
	}),
);

document.querySelectorAll(".modal-overlay").forEach((overlay) => {
	overlay.addEventListener("click", (event) => {
		if (event.target === overlay) closeModal(overlay.dataset.modal);
	});
	overlay.querySelector("[data-modal-close]").addEventListener("click", () => closeModal(overlay.dataset.modal));
});

byId("refreshDashboard").addEventListener("click", () => void load());
byId("logout").addEventListener("click", async () => {
	await fetch("/_burrowgate/api/admin/logout", { method: "POST", headers: mutationHeaders });
	location.href = "/_burrowgate/admin/login";
});

void load();

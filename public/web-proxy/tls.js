import { byId, escapeHtml, runWithButton, showToast } from "../admin-shared.js";
import { confirmAction } from "../ui/confirm.js";
import { api } from "./api.js";
import { formatDate } from "./format.js";
import { store } from "./store.js";

function certificateStatusClass(certificate) {
	if (!certificate) return "";
	if (certificate.status === "active" && Number(certificate.expiresAt) > Date.now()) return "ok";
	if (certificate.status === "renewal-failed") return "warn";
	return "bad";
}

let dnsProviders = [];

async function loadDnsProviders() {
	try {
		dnsProviders = (await api("/dns-providers", {}, false)).items ?? [];
	} catch {
		dnsProviders = [];
	}
	const select = byId("acmeDnsProvider");
	const currentValue = select.value;
	select.innerHTML = dnsProviders.map((provider) => `<option value="${escapeHtml(provider.id)}">${escapeHtml(provider.name)}</option>`).join("");
	if (dnsProviders.some((provider) => provider.id === currentValue)) select.value = currentValue;
	byId("acmeDnsProviderHint").innerHTML =
		dnsProviders.length === 0 ? 'No DNS providers configured yet. Add one on the <a href="/_burrowgate/admin/dns-providers">DNS Providers</a> page.' : "";
}

function updateAcmeChallengeTypeFields() {
	byId("acmeDnsProviderRow").classList.toggle("hidden", byId("acmeChallengeType").value !== "dns-01");
}

function renderTls(data) {
	store.currentTls = data;
	const settings = data.settings;
	const certificate = data.certificate;
	byId("tlsMode").value = settings.mode;
	byId("tlsForceHttps").checked = Boolean(settings.forceHttps);
	byId("acmeEmail").value = settings.acmeEmail ?? data.defaults.acmeEmail ?? "";
	byId("acmeDirectoryUrl").value = settings.acmeDirectoryUrl ?? data.defaults.acmeDirectoryUrl;
	byId("acmeChallengeType").value = settings.acmeChallengeType ?? "http-01";
	byId("acmeDnsProvider").value = settings.acmeDnsProviderId ?? "";
	updateAcmeChallengeTypeFields();
	byId("acmeForceHttps").checked = Boolean(settings.forceHttps || !certificate);
	byId("uploadedForceHttps").checked = Boolean(settings.forceHttps);

	byId("tlsSummaryMode").textContent = settings.mode === "letsencrypt" ? "Let's Encrypt" : settings.mode === "uploaded" ? "Uploaded" : "Disabled";
	byId("tlsSummaryCertificate").textContent = certificate ? `${certificate.source} | ${certificate.status}` : "None";
	byId("tlsSummaryExpires").textContent = certificate?.expiresAt ? formatDate(certificate.expiresAt) : "-";
	byId("tlsSummaryIssuer").textContent = certificate?.issuer || "-";
	const badge = byId("tlsStatusBadge");
	badge.className = `badge ${certificateStatusClass(certificate)}`;
	badge.textContent = certificate ? certificate.status : "Not configured";
	byId("tlsLastError").textContent = certificate?.lastError || "";
	byId("tlsLastError").classList.toggle("hidden", !certificate?.lastError);
	byId("renewAcmeCertificate").classList.toggle("hidden", certificate?.source !== "letsencrypt");
	byId("removeCertificate").classList.toggle("hidden", !certificate);

	const bootstrapState =
		data.listener.bootstrapTlsEnabled && !certificate
			? " A temporary self-signed bootstrap certificate is active until a managed certificate is installed."
			: "";
	const httpsState = data.listener.httpsEnabled
		? `HTTPS listener: internal port ${data.listener.httpsPort}, public port ${data.listener.publicHttpsPort}.${bootstrapState}`
		: "HTTPS listener is disabled. Set BG_HTTPS_ENABLED=true and restart BurrowGate before activating a certificate.";
	const httpState = data.listener.httpEnabled
		? ` HTTP listener: internal port ${data.listener.httpPort}, public port ${data.listener.publicHttpPort}.`
		: " HTTP is disabled, so HTTP-01 issuance cannot work.";
	byId("tlsListenerNotice").textContent = `${httpsState}${httpState}`;

	const directory = byId("acmeDirectoryUrl").value;
	byId("acmeEnvironmentWarning").textContent = directory.includes("staging")
		? "Staging mode. The issued certificate will not be trusted by browsers. Use this while testing ACME integration."
		: "Production ACME directory selected. Failed or repeated orders can consume provider rate limits.";

	const events = data.events ?? [];
	byId("certificateEvents").innerHTML =
		events.length === 0
			? '<p class="muted">No certificate activity yet.</p>'
			: events
					.map(
						(event) =>
							`<div class="certificate-event"><span class="badge ${event.level === "error" ? "bad" : event.level === "warning" ? "warn" : "ok"}">${escapeHtml(event.level)}</span><div>${escapeHtml(event.message)}</div><time class="muted">${formatDate(event.createdAt)}</time></div>`,
					)
					.join("");
}

export async function loadSiteTls(siteId = store.editingSiteId) {
	if (!siteId) return;
	if (store.activeSiteEditorTab === "tls") byId("siteTlsPanel").classList.remove("hidden");
	const [data] = await Promise.all([api(`/sites/${encodeURIComponent(siteId)}/tls`, {}, false), loadDnsProviders()]);
	if (store.editingSiteId === siteId) renderTls(data);
}

async function saveTlsSettings(event) {
	event.preventDefault();
	if (!store.editingSiteId) return;
	const button = byId("saveTlsSettings");
	await runWithButton(button, async () => {
		const data = await api(
			`/sites/${encodeURIComponent(store.editingSiteId)}/tls`,
			{
				method: "PUT",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({
					mode: byId("tlsMode").value,
					forceHttps: byId("tlsForceHttps").checked,
					acmeChallengeType: byId("acmeChallengeType").value,
					acmeDnsProviderId: byId("acmeDnsProvider").value || null,
				}),
			},
			false,
		);
		renderTls(data);
		showToast("HTTPS settings saved.");
	});
}

async function requestAcmeCertificate(event) {
	event.preventDefault();
	if (!store.editingSiteId) return;
	const button = byId("requestAcmeCertificate");
	await runWithButton(button, async () => {
		const data = await api(
			`/sites/${encodeURIComponent(store.editingSiteId)}/certificate/letsencrypt`,
			{
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({
					email: byId("acmeEmail").value.trim(),
					directoryUrl: byId("acmeDirectoryUrl").value.trim(),
					forceHttps: byId("acmeForceHttps").checked,
					termsAccepted: byId("acmeTermsAccepted").checked,
					challengeType: byId("acmeChallengeType").value,
					dnsProviderId: byId("acmeDnsProvider").value || null,
				}),
			},
			false,
		);
		renderTls(data);
		byId("acmeTermsAccepted").checked = false;
		showToast("Certificate issued and HTTPS listener reloaded.");
	});
}

async function uploadCertificate(event) {
	event.preventDefault();
	if (!store.editingSiteId) return;
	const button = byId("uploadCertificate");
	await runWithButton(button, async () => {
		const data = await api(
			`/sites/${encodeURIComponent(store.editingSiteId)}/certificate/upload`,
			{
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({
					certificatePem: byId("uploadedCertificatePem").value,
					privateKeyPem: byId("uploadedPrivateKeyPem").value,
					forceHttps: byId("uploadedForceHttps").checked,
				}),
			},
			false,
		);
		renderTls(data);
		byId("uploadedCertificatePem").value = "";
		byId("uploadedPrivateKeyPem").value = "";
		showToast("Certificate uploaded and activated.");
	});
}

async function renewAcmeCertificate() {
	if (!store.editingSiteId) return;
	const button = byId("renewAcmeCertificate");
	await runWithButton(button, async () => {
		const data = await api(`/sites/${encodeURIComponent(store.editingSiteId)}/certificate/renew`, { method: "POST" }, false);
		renderTls(data);
		showToast("Certificate renewed.");
	});
}

async function removeCertificate() {
	if (!store.editingSiteId || !(await confirmAction("Remove this site's certificate and disable HTTPS for it?"))) return;
	const button = byId("removeCertificate");
	await runWithButton(button, async () => {
		const data = await api(`/sites/${encodeURIComponent(store.editingSiteId)}/certificate`, { method: "DELETE" }, false);
		renderTls(data);
		showToast("Certificate removed.");
	});
}

export function bindTlsActions() {
	byId("tlsSettingsForm").addEventListener("submit", (event) => void saveTlsSettings(event).catch((error) => showToast(error.message, "bad")));
	byId("acmeForm").addEventListener("submit", (event) => void requestAcmeCertificate(event).catch((error) => showToast(error.message, "bad")));
	byId("acmeChallengeType").addEventListener("change", updateAcmeChallengeTypeFields);
	byId("uploadCertificateForm").addEventListener("submit", (event) => void uploadCertificate(event).catch((error) => showToast(error.message, "bad")));
	byId("renewAcmeCertificate").addEventListener("click", () => void renewAcmeCertificate().catch((error) => showToast(error.message, "bad")));
	byId("removeCertificate").addEventListener("click", () => void removeCertificate().catch((error) => showToast(error.message, "bad")));
	byId("acmeDirectoryUrl").addEventListener("input", () => {
		byId("acmeEnvironmentWarning").textContent = byId("acmeDirectoryUrl").value.includes("staging")
			? "Staging mode. The issued certificate will not be trusted by browsers. Use this while testing ACME integration."
			: "Production ACME directory selected. Failed or repeated orders can consume provider rate limits.";
	});
}

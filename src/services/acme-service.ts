import { clusterLeads } from "../cluster/gate.ts";
import { lookup, resolveCname, resolveNs, resolveTxt, Resolver } from "node:dns/promises";
import { isIP } from "node:net";
import { AcmeClient, AcmeError, generateKey, type Challenge, type KeyInput } from "@rabbit-company/acme";
import { config } from "../config.ts";
import { repository } from "../db/repository.ts";
import type { AcmeAccountRecord, AcmeChallengeType, AcmeHttpChallengeRecord, SiteRecord } from "../types.ts";
import { randomId } from "../utils/crypto.ts";
import { recordCertificateEvent, saveCertificate, updateTlsSettings } from "./certificate-service.ts";
import { dnsProviderAdapter } from "./dns-provider-service.ts";
import { normalizeDnsName } from "./dns-01/rfc2136-adapter.ts";
import { assertSecretEncryptionConfigured, decryptSecret, encryptSecret } from "./secret-encryption-service.ts";
import { requestTlsReload } from "./tls-listener-service.ts";
import { Logger } from "../logger.ts";

const issuanceLocks = new Set<string>();

export function siteCertificateIssuanceActive(siteId: string): boolean {
	return issuanceLocks.has(siteId);
}

function pemText(key: KeyInput): string {
	if (typeof key !== "string") throw new Error("The ACME client returned a private key that is not PEM text");
	return key;
}

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

function validateAcmeHostname(site: SiteRecord): string {
	const parsed = new URL(`http://${site.public_host}`);
	const hostname = parsed.hostname.toLowerCase();
	if (parsed.port) throw new Error("Let's Encrypt HTTP-01 requires a public hostname without a custom port");
	if (hostname === "localhost" || hostname.endsWith(".local") || hostname.endsWith(".localhost") || isIP(hostname)) {
		throw new Error("Let's Encrypt requires a publicly reachable DNS hostname; use an uploaded development certificate for local addresses");
	}
	return hostname;
}

const USER_AGENT = "BurrowGate";
const HTTP_CHECK_ATTEMPTS = 3;
const HTTP_CHECK_DELAY_MS = 2_000;
const HTTP_CHECK_TIMEOUT_MS = 10_000;

const AUTHORITATIVE_TIMEOUT_MS = 3_000;
const MISSING_RECORD_CODES = new Set(["ENODATA", "ENOTFOUND"]);

async function authoritativeServers(name: string): Promise<string[]> {
	const labels = name.replace(/\.$/u, "").split(".");
	for (let index = 0; index < labels.length - 1; index++) {
		const hosts = await resolveNs(labels.slice(index).join(".")).catch(() => [] as string[]);
		if (hosts.length === 0) continue;
		const addresses = (await Promise.all(hosts.map((host) => lookup(host, { all: true }).catch(() => [])))).flat().map((entry) => entry.address);
		return [...new Set(addresses)];
	}
	return [];
}

async function txtFromServer(address: string, name: string): Promise<string[] | null> {
	const resolver = new Resolver({ timeout: AUTHORITATIVE_TIMEOUT_MS, tries: 1 });
	resolver.setServers([address]);
	try {
		return (await resolver.resolveTxt(name)).map((parts) => parts.join(""));
	} catch (error) {
		return MISSING_RECORD_CODES.has((error as { code?: string }).code ?? "") ? [] : null;
	}
}

async function challengeTxtRecords(name: string): Promise<string[]> {
	const target = (await resolveCname(name).catch(() => [] as string[]))[0] ?? name;
	const servers = await authoritativeServers(target);
	if (servers.length === 0) return (await resolveTxt(target)).map((parts) => parts.join(""));
	const answers = (await Promise.all(servers.map((address) => txtFromServer(address, target)))).filter((answer): answer is string[] => answer !== null);
	if (answers.length === 0) throw new Error(`No authoritative name server for ${target} answered`);
	return answers[0]!.filter((value) => answers.every((answer) => answer.includes(value)));
}

async function verifyHttpChallenge(hostname: string, token: string, keyAuthorization: string): Promise<void> {
	const url = `http://${hostname}/.well-known/acme-challenge/${token}`;
	let problem = "";
	for (let attempt = 0; attempt < HTTP_CHECK_ATTEMPTS; attempt++) {
		if (attempt > 0) await Bun.sleep(HTTP_CHECK_DELAY_MS);
		try {
			const response = await fetch(url, { signal: AbortSignal.timeout(HTTP_CHECK_TIMEOUT_MS) });
			const body = (await response.text()).trim();
			if (response.ok && body === keyAuthorization) return;
			problem = response.ok ? "it answered with a different value" : `it answered HTTP ${response.status}`;
		} catch (error) {
			problem = errorMessage(error);
		}
	}
	throw new Error(
		`BurrowGate could not reach its own HTTP-01 challenge at ${url}: ${problem}. Check that port 80 reaches BurrowGate, or set BG_ACME_SKIP_INTERNAL_CHALLENGE_VERIFICATION=true when the server cannot reach its own public address`,
	);
}

async function createAccount(directoryUrl: string, email: string): Promise<AcmeClient> {
	const keyPem = await generateKey();
	const client = new AcmeClient({ directoryUrl, accountKey: keyPem, userAgent: USER_AGENT });
	const created = await client.createAccount({ termsOfServiceAgreed: true, contact: [email] });
	const previous = await repository.acmeAccount(directoryUrl);
	const now = Date.now();
	const account: AcmeAccountRecord = {
		id: previous?.id ?? randomId("acme_account"),
		directory_url: directoryUrl,
		email,
		account_url: created.url,
		encrypted_account_key: await encryptSecret(keyPem),
		terms_accepted_at: now,
		created_at: previous?.created_at ?? now,
		updated_at: now,
	};
	await repository.saveAcmeAccount(account);
	return client;
}

async function clientFor(directoryUrl: string, email: string): Promise<AcmeClient> {
	const existing = await repository.acmeAccount(directoryUrl);
	if (!existing) return await createAccount(directoryUrl, email);

	const client = new AcmeClient({
		directoryUrl,
		accountKey: await decryptSecret(existing.encrypted_account_key),
		userAgent: USER_AGENT,
		...(existing.account_url ? { accountUrl: existing.account_url } : {}),
	});
	let account = existing;
	if (!account.account_url) {
		const found = await client.findAccount();
		account = { ...account, account_url: found.url, updated_at: Date.now() };
		await repository.saveAcmeAccount(account);
	}
	if (account.email !== email) {
		await client.updateAccount([email]);
		account = { ...account, email, updated_at: Date.now() };
		await repository.saveAcmeAccount(account);
	}
	return client;
}

export async function issueLetsEncryptCertificate(
	site: SiteRecord,
	input: {
		email?: string | null;
		directoryUrl?: string | null;
		forceHttps?: boolean;
		termsAccepted: boolean;
		renewal?: boolean;
		challengeType?: AcmeChallengeType | null;
		dnsProviderId?: string | null;
	},
): Promise<void> {
	if (!input.termsAccepted && !input.renewal) throw new Error("You must accept the ACME provider's terms of service");
	if (issuanceLocks.has(site.id)) throw new Error("Certificate issuance is already running for this site");
	issuanceLocks.add(site.id);
	const attemptedAt = Date.now();
	const existingCertificate = await repository.certificateBySite(site.id);
	const settings = await repository.ensureTlsSettings(site.id);
	let storedCertificateId: string | null = null;
	const email = (input.email ?? settings.acme_email ?? config.acme.email)?.trim();
	const directoryUrl = (input.directoryUrl ?? settings.acme_directory_url ?? config.acme.directoryUrl)?.trim();
	const challengeType: AcmeChallengeType = input.challengeType ?? settings.acme_challenge_type ?? "http-01";
	const dnsProviderId = input.dnsProviderId ?? settings.acme_dns_provider_id ?? null;
	try {
		if (challengeType === "http-01") {
			if (!config.http.enabled) {
				throw new Error("HTTP-01 issuance requires BurrowGate's HTTP listener to be enabled");
			}
			if (config.http.publicPort !== 80) {
				throw new Error("HTTP-01 issuance requires BG_HTTP_PUBLIC_PORT=80 so the hostname is reachable from the internet on port 80");
			}
		}
		if (!email || !/^\S+@\S+\.\S+$/u.test(email)) throw new Error("A valid ACME contact email is required");
		if (!directoryUrl) throw new Error("An ACME directory URL is required");
		let parsedDirectory: URL;
		try {
			parsedDirectory = new URL(directoryUrl);
		} catch {
			throw new Error("ACME directory URL is invalid");
		}
		if (parsedDirectory.protocol !== "https:") throw new Error("ACME directory URL must use HTTPS");
		const hostname = validateAcmeHostname(site);
		let dnsProvider: Awaited<ReturnType<typeof repository.dnsProviderById>> = null;
		if (challengeType === "dns-01") {
			if (!dnsProviderId) throw new Error("A DNS provider is required for DNS-01 issuance");
			dnsProvider = await repository.dnsProviderById(dnsProviderId);
			if (!dnsProvider) throw new Error("The selected DNS provider was not found");
		}
		await assertSecretEncryptionConfigured();
		await recordCertificateEvent(
			site.id,
			existingCertificate?.id ?? null,
			"info",
			input.renewal ? "Starting certificate renewal" : "Starting certificate issuance",
			{ hostname, directoryUrl, challengeType },
		);
		Logger.info(input.renewal ? "ACME certificate renewal started" : "ACME certificate issuance started", {
			siteId: site.id,
			siteName: site.name,
			publicHost: site.public_host,
			challengeType,
			dnsProviderId,
		});

		const replaces =
			input.renewal && existingCertificate?.source === "letsencrypt" && existingCertificate.certificate_pem ? existingCertificate.certificate_pem : undefined;
		const verify = !config.acme.skipInternalChallengeVerification;
		const issue = (client: AcmeClient) =>
			client.issue({
				identifiers: [hostname],
				challengeTypes: [challengeType],
				...(replaces && { replaces }),
				...(challengeType === "dns-01" && verify && { checkDns: { resolveTxt: challengeTxtRecords } }),
				setChallenge: async (challenge: Challenge) => {
					if (challenge.identifier.toLowerCase() !== hostname) throw new Error("ACME authorization hostname does not match the site hostname");
					if (challenge.type === "http-01") {
						const now = Date.now();
						const record: AcmeHttpChallengeRecord = {
							token: challenge.token,
							site_id: site.id,
							hostname,
							key_authorization: challenge.keyAuthorization,
							created_at: now,
							expires_at: now + config.acme.challengeTtlSeconds * 1_000,
						};
						await repository.saveAcmeChallenge(record);
						await recordCertificateEvent(site.id, existingCertificate?.id ?? null, "info", "Published HTTP-01 challenge", { hostname, token: record.token });
						if (verify) await verifyHttpChallenge(hostname, challenge.token, challenge.keyAuthorization);
						return;
					}
					if (!dnsProvider) throw new Error("A DNS provider is required for DNS-01 issuance");
					const recordName = `_acme-challenge.${normalizeDnsName(hostname)}`;
					await dnsProviderAdapter(dnsProvider.type).createTxtRecord(dnsProvider.config_json, recordName, challenge.value);
					await recordCertificateEvent(site.id, existingCertificate?.id ?? null, "info", "Published DNS-01 TXT record", { hostname, recordName });
				},
				clearChallenge: async (challenge: Challenge) => {
					if (challenge.type === "http-01") {
						await repository.deleteAcmeChallenge(challenge.token);
						return;
					}
					if (!dnsProvider) return;
					const recordName = `_acme-challenge.${normalizeDnsName(challenge.identifier)}`;
					await dnsProviderAdapter(dnsProvider.type).deleteTxtRecord(dnsProvider.config_json, recordName, challenge.value);
				},
			});

		let issued: Awaited<ReturnType<typeof issue>>;
		try {
			issued = await issue(await clientFor(directoryUrl, email));
		} catch (error) {
			if (!(error instanceof AcmeError) || error.code !== "accountDoesNotExist") throw error;
			Logger.warn("The stored ACME account no longer exists, creating a new one", { siteId: site.id, directoryUrl });
			issued = await issue(await createAccount(directoryUrl, email));
		}

		const certificate = await saveCertificate({
			site,
			source: "letsencrypt",
			certificatePem: issued.certificate,
			privateKeyPem: pemText(issued.privateKey),
			lastAttemptAt: attemptedAt,
		});
		storedCertificateId = certificate.id;
		await updateTlsSettings(site, {
			mode: "letsencrypt",
			forceHttps: input.forceHttps ?? settings.force_https === 1,
			acmeEmail: email,
			acmeDirectoryUrl: directoryUrl,
			acmeChallengeType: challengeType,
			acmeDnsProviderId: dnsProviderId,
		});
		await repository.deleteAcmeChallengesForSite(site.id);
		await recordCertificateEvent(site.id, certificate.id, "info", input.renewal ? "Certificate renewed successfully" : "Certificate issued successfully", {
			expiresAt: certificate.expires_at,
			issuer: certificate.issuer,
		});
		try {
			await requestTlsReload();
			Logger.info(input.renewal ? "ACME certificate renewal completed" : "ACME certificate issuance completed", {
				siteId: site.id,
				siteName: site.name,
				publicHost: site.public_host,
				certificateId: certificate.id,
				expiresAt: certificate.expires_at,
				issuer: certificate.issuer,
				challengeType,
				durationMs: Date.now() - attemptedAt,
			});
		} catch (error) {
			const message = `Certificate was stored, but TLS listener activation failed: ${errorMessage(error)}`;
			await repository.updateCertificateAttempt(site.id, Date.now(), message);
			await recordCertificateEvent(site.id, certificate.id, "error", "TLS listener activation failed", { error: message });
			throw new Error(message, { cause: error });
		}
	} catch (error) {
		if (storedCertificateId === null) {
			const message = errorMessage(error);
			await repository.updateCertificateAttempt(site.id, attemptedAt, message);
			await recordCertificateEvent(
				site.id,
				existingCertificate?.id ?? null,
				"error",
				input.renewal ? "Certificate renewal failed" : "Certificate issuance failed",
				{ error: message },
			);
		}
		Logger.error(input.renewal ? "ACME certificate renewal failed" : "ACME certificate issuance failed", {
			error,
			siteId: site.id,
			siteName: site.name,
			publicHost: site.public_host,
			challengeType,
			dnsProviderId,
			durationMs: Date.now() - attemptedAt,
		});
		throw error;
	} finally {
		await repository.deleteAcmeChallengesForSite(site.id).catch(() => undefined);
		issuanceLocks.delete(site.id);
	}
}

export async function renewDueCertificates(): Promise<void> {
	if (!clusterLeads()) return;
	const records = await repository.dueAcmeCertificates(Date.now());
	for (const record of records) {
		const site = await repository.siteById(record.site_id);
		if (!site || issuanceLocks.has(site.id)) continue;
		const settings = await repository.ensureTlsSettings(site.id);
		try {
			await issueLetsEncryptCertificate(site, {
				email: settings.acme_email,
				directoryUrl: settings.acme_directory_url,
				forceHttps: settings.force_https === 1,
				termsAccepted: true,
				renewal: true,
				challengeType: settings.acme_challenge_type,
				dnsProviderId: settings.acme_dns_provider_id,
			});
		} catch {}
	}
}

/**
 * Moving sites from one BurrowGate instance to another.
 *
 * The flow needs a decision on both instances:
 *
 * 1. The destination mints a one-time code. It holds the destination's address,
 *    a request ID, an ECDH P-256 public key and a 256-bit secret. The secret
 *    and the private key are stored encrypted with the master key. The secret
 *    never travels again: the sender proves it holds it with an HMAC.
 * 2. An administrator on the source pastes the code, picks sites and confirms
 *    with their password and a second factor. The source encrypts the bundle so
 *    only the destination can read it, with a key that also depends on the
 *    secret, so only someone who holds the code can produce one.
 * 3. The destination checks the sender's proof before it reads the body, then
 *    decrypts, validates and stores the bundle encrypted under its own master
 *    key. Nothing is imported yet.
 * 4. An administrator on the destination reviews what arrived and accepts it,
 *    again with their password and a second factor.
 *
 * The bundle's security does not depend on TLS: a proxy or network attacker in
 * between can neither read it nor produce one the destination would accept. The
 * source is never changed by a migration. Its administrator removes the site
 * there once traffic has moved.
 */
import { scrypt } from "node:crypto";
import { mkdir, rm } from "node:fs/promises";
import { join } from "node:path";
import { clusterLeads } from "../cluster/gate.ts";
import { config } from "../config.ts";
import {
	SITE_MIGRATION_CONFIG_TABLES,
	SITE_MIGRATION_HISTORY_TABLES,
	SITE_MIGRATION_SHARED_TABLES,
	repository,
	type SiteMigrationConfigTable,
	type SiteMigrationHistoryTable,
	type SiteMigrationImportRow,
	type SiteMigrationSharedTable,
} from "../db/repository.ts";
import { Logger } from "../logger.ts";
import type { AdminUserRecord, SiteMigrationOfferRecord, SiteMigrationRequestRecord } from "../types.ts";
import { APP_VERSION } from "../ui/layout.ts";
import { fromBase64Url, hmacSha256Hex, randomId, sha256Bytes, sha256Hex, timingSafeEqualText, toBase64Url, toHex } from "../utils/crypto.ts";
import { parseCidr } from "../utils/ip.ts";
import { authenticateAdminPassword, claimTwoFactorAttempt, clearTwoFactorFailures } from "./admin-auth-service.ts";
import { invalidateAllNetworkPolicy } from "./ip-rule-service.ts";
import { loadBalancer } from "./load-balancer-service.ts";
import { originHealthManager } from "./origin-health-service.ts";
import { staticIndexFile, staticRootIsJailed } from "./origin-pool-service.ts";
import { invalidateAllRouteNetworkPolicy } from "./route-ip-rule-service.ts";
import { invalidateAllRoutePolicyCache } from "./route-policy-service.ts";
import { decryptBytesAtRest, decryptSecret, encryptBytesAtRest, encryptSecret, isEncryptedSecret } from "./secret-encryption-service.ts";
import { normalizePublicHost, parseChallengePolicy } from "./site-service.ts";
import { staticAssetCache } from "./static-cache-service.ts";
import { requestTlsReload } from "./tls-listener-service.ts";
import { normalizeRecoveryCode, verifyCode as verifyTotpCode } from "./totp-service.ts";
import { compareVersions } from "./update-check-service.ts";

export const SITE_MIGRATION_CODE_PREFIX = "bgmig1.";
export const SITE_MIGRATION_RECEIVE_PATH = "/_burrowgate/api/admin/site-migrations/incoming";
export const SITE_MIGRATION_REQUEST_HEADER = "x-burrowgate-migration-request";
const AUTHORIZATION_SCHEME = "BurrowGate-Migration";
const BUNDLE_FORMAT = "burrowgate-site-migration";
const BUNDLE_VERSION = 1;
const ENVELOPE_MAGIC = new TextEncoder().encode("BGM1");
const PUBLIC_KEY_BYTES = 65;
const HKDF_INFO = "burrowgate-site-migration-v1";

export const SITE_MIGRATION_REQUEST_TTL_MS = 15 * 60_000;
export const SITE_MIGRATION_OFFER_TTL_MS = 24 * 60 * 60_000;
/** A code is burned after this many failed deliveries, so it cannot be brute forced even within its 15 minutes. */
export const SITE_MIGRATION_MAX_FAILED_ATTEMPTS = 5;
const MAX_SITES_PER_MIGRATION = 50;
const HISTORY_PAGE_SIZE = 5_000;
const HISTORY_INSERT_BATCH = 500;
/** An import interrupted by a restart is reported as failed after this long, instead of staying "importing" forever. */
const INTERRUPTED_IMPORT_MS = 60 * 60_000;

export class SiteMigrationError extends Error {
	constructor(
		message: string,
		readonly status = 400,
	) {
		super(message);
		this.name = "SiteMigrationError";
	}
}

// --- Identity confirmation ---------------------------------------------------

export interface MigrationConfirmation {
	password?: unknown;
	code?: unknown;
	recoveryCode?: unknown;
}

/**
 * Asks the administrator to prove it is them again before a site leaves or
 * arrives: their password and a TOTP or recovery code. A session alone is not
 * enough, and an API token never is, since a migration carries private keys.
 */
export async function confirmMigrationAdministrator(user: AdminUserRecord, input: MigrationConfirmation, ip: string): Promise<void> {
	if (user.role !== "administrator" || user.enabled !== 1) throw new SiteMigrationError("Administrator access required", 403);
	if (user.auth_source === "sso") {
		throw new SiteMigrationError("Site migration needs an administrator who signs in with a password and two-factor code, not single sign-on", 403);
	}

	const password = await authenticateAdminPassword(ip, user.username, input.password);
	if (password.retryAfterSeconds > 0) throw new SiteMigrationError(`Too many failed attempts. Try again in ${password.retryAfterSeconds} seconds.`, 429);
	if (!password.user || password.user.id !== user.id) throw new SiteMigrationError("The password is incorrect", 401);

	const throttleKey = `site-migration:${user.id}`;
	const retryAfter = claimTwoFactorAttempt(throttleKey);
	if (retryAfter > 0) throw new SiteMigrationError(`Too many failed attempts. Try again in ${retryAfter} seconds.`, 429);

	const code = String(input.code ?? "").trim();
	const recoveryCode = normalizeRecoveryCode(input.recoveryCode);
	let valid = false;
	if (code && user.totp_secret_encrypted) {
		valid = await verifyTotpCode(await decryptSecret(user.totp_secret_encrypted), code);
	} else if (recoveryCode) {
		valid = await repository.consumeAdminRecoveryCodeByHash(user.id, await sha256Hex(recoveryCode), Date.now());
	} else if (!user.totp_secret_encrypted && (await repository.unusedAdminRecoveryCodeCount(user.id)) === 0) {
		throw new SiteMigrationError("Turn on two-factor sign-in for this account before migrating sites", 403);
	}
	if (!valid) throw new SiteMigrationError("The two-factor code is incorrect", 401);
	clearTwoFactorFailures(throttleKey);
}

// --- Codes -------------------------------------------------------------------

interface MigrationCode {
	url: string;
	requestId: string;
	publicKey: Uint8Array<ArrayBuffer>;
	secret: Uint8Array<ArrayBuffer>;
}

function isLoopbackHost(hostname: string): boolean {
	return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}

/** HTTPS only, except loopback for testing. No credentials, path or query: the receive path is fixed. */
export function normalizeReceiveUrl(value: unknown): string {
	let url: URL;
	try {
		url = new URL(String(value ?? "").trim());
	} catch {
		throw new SiteMigrationError("Enter the full address this BurrowGate is reachable at, for example https://gateway.example.com");
	}
	if (url.username || url.password) throw new SiteMigrationError("The address must not contain a user name or password");
	if (url.protocol !== "https:" && !(url.protocol === "http:" && isLoopbackHost(url.hostname))) {
		throw new SiteMigrationError("The address must use https://");
	}
	return url.origin;
}

function encodeCode(code: MigrationCode): string {
	const json = JSON.stringify({ u: code.url, r: code.requestId, k: toBase64Url(code.publicKey), s: toBase64Url(code.secret) });
	return SITE_MIGRATION_CODE_PREFIX + toBase64Url(new TextEncoder().encode(json));
}

export function parseMigrationCode(value: unknown): MigrationCode {
	const text = String(value ?? "").replace(/\s+/gu, "");
	if (!text.startsWith(SITE_MIGRATION_CODE_PREFIX)) throw new SiteMigrationError("This is not a BurrowGate site migration code");
	let parsed: { u?: unknown; r?: unknown; k?: unknown; s?: unknown };
	try {
		parsed = JSON.parse(new TextDecoder().decode(fromBase64Url(text.slice(SITE_MIGRATION_CODE_PREFIX.length))));
	} catch {
		throw new SiteMigrationError("The migration code is damaged. Copy it again from the other BurrowGate.");
	}
	const publicKey = typeof parsed.k === "string" ? fromBase64Url(parsed.k) : new Uint8Array(0);
	const secret = typeof parsed.s === "string" ? fromBase64Url(parsed.s) : new Uint8Array(0);
	if (typeof parsed.r !== "string" || !/^smr_[A-Za-z0-9_-]{8,64}$/u.test(parsed.r) || publicKey.byteLength !== PUBLIC_KEY_BYTES || secret.byteLength !== 32) {
		throw new SiteMigrationError("The migration code is damaged. Copy it again from the other BurrowGate.");
	}
	return { url: normalizeReceiveUrl(parsed.u), requestId: parsed.r, publicKey, secret };
}

/** Proof that the sender holds the code, checked before the destination reads a single byte of the body. */
async function uploadProof(secret: Uint8Array, requestId: string): Promise<string> {
	return await hmacSha256Hex(toBase64Url(secret), `bgmig1-upload|${requestId}`);
}

export async function createMigrationRequest(createdBy: string, receiveUrl: unknown): Promise<{ code: string; request: SiteMigrationRequestRecord }> {
	const url = normalizeReceiveUrl(receiveUrl);
	const keyPair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
	const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
	const privateKey = new Uint8Array(await crypto.subtle.exportKey("pkcs8", keyPair.privateKey));
	const secret = crypto.getRandomValues(new Uint8Array(32));
	const now = Date.now();
	const request: SiteMigrationRequestRecord = {
		id: randomId("smr"),
		secret_encrypted: await encryptSecret(toBase64Url(secret)),
		private_key_encrypted: await encryptSecret(toBase64Url(privateKey)),
		public_key: toBase64Url(publicKey),
		receive_url: url,
		created_by: createdBy,
		created_at: now,
		expires_at: now + SITE_MIGRATION_REQUEST_TTL_MS,
		failed_attempts: 0,
		used_at: null,
		revoked_at: null,
	};
	await repository.insertSiteMigrationRequest(request);
	return { code: encodeCode({ url, requestId: request.id, publicKey, secret }), request };
}

// --- Transport encryption ----------------------------------------------------

/**
 * The key depends on an ECDH secret only the destination can compute and on
 * the code's secret only the code's holder knows, so a bundle can be read only
 * by the destination and produced only by whoever was given the code.
 */
async function transportKey(sharedBits: Uint8Array, secret: Uint8Array, requestId: string, ephemeralPublicKey: Uint8Array): Promise<CryptoKey> {
	const material = new Uint8Array(sharedBits.byteLength + secret.byteLength);
	material.set(sharedBits, 0);
	material.set(secret, sharedBits.byteLength);
	const hkdf = await crypto.subtle.importKey("raw", material, "HKDF", false, ["deriveKey"]);
	return await crypto.subtle.deriveKey(
		{
			name: "HKDF",
			hash: "SHA-256",
			salt: await sha256Bytes(requestId),
			info: new TextEncoder().encode(`${HKDF_INFO}|${toBase64Url(ephemeralPublicKey)}`),
		},
		hkdf,
		{ name: "AES-GCM", length: 256 },
		false,
		["encrypt", "decrypt"],
	);
}

async function sealForDestination(plaintext: Uint8Array, code: MigrationCode): Promise<Uint8Array> {
	const destination = await crypto.subtle.importKey("raw", code.publicKey, { name: "ECDH", namedCurve: "P-256" }, false, []);
	const ephemeral = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
	const ephemeralPublic = new Uint8Array(await crypto.subtle.exportKey("raw", ephemeral.publicKey));
	const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: destination }, ephemeral.privateKey, 256));
	const key = await transportKey(shared, code.secret, code.requestId, ephemeralPublic);
	const nonce = crypto.getRandomValues(new Uint8Array(12));
	const ciphertext = new Uint8Array(
		await crypto.subtle.encrypt(
			{ name: "AES-GCM", iv: nonce, additionalData: new TextEncoder().encode(code.requestId) },
			key,
			plaintext as Uint8Array<ArrayBuffer>,
		),
	);
	const envelope = new Uint8Array(ENVELOPE_MAGIC.byteLength + PUBLIC_KEY_BYTES + nonce.byteLength + ciphertext.byteLength);
	envelope.set(ENVELOPE_MAGIC, 0);
	envelope.set(ephemeralPublic, ENVELOPE_MAGIC.byteLength);
	envelope.set(nonce, ENVELOPE_MAGIC.byteLength + PUBLIC_KEY_BYTES);
	envelope.set(ciphertext, ENVELOPE_MAGIC.byteLength + PUBLIC_KEY_BYTES + nonce.byteLength);
	return envelope;
}

async function openFromSource(envelope: Uint8Array, request: SiteMigrationRequestRecord, secret: Uint8Array): Promise<Uint8Array> {
	const header = ENVELOPE_MAGIC.byteLength + PUBLIC_KEY_BYTES + 12;
	if (envelope.byteLength < header + 16 || !ENVELOPE_MAGIC.every((byte, index) => envelope[index] === byte)) {
		throw new SiteMigrationError("The migration data is not in a format this BurrowGate understands");
	}
	const ephemeralPublic = envelope.slice(ENVELOPE_MAGIC.byteLength, ENVELOPE_MAGIC.byteLength + PUBLIC_KEY_BYTES);
	const nonce = envelope.slice(ENVELOPE_MAGIC.byteLength + PUBLIC_KEY_BYTES, header);
	const privateKey = await crypto.subtle.importKey(
		"pkcs8",
		fromBase64Url(await decryptSecret(request.private_key_encrypted)),
		{ name: "ECDH", namedCurve: "P-256" },
		false,
		["deriveBits"],
	);
	let sender: CryptoKey;
	try {
		sender = await crypto.subtle.importKey("raw", ephemeralPublic, { name: "ECDH", namedCurve: "P-256" }, false, []);
	} catch {
		throw new SiteMigrationError("The migration data could not be decrypted");
	}
	const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: sender }, privateKey, 256));
	const key = await transportKey(shared, secret, request.id, ephemeralPublic);
	try {
		return new Uint8Array(
			await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: new TextEncoder().encode(request.id) }, key, envelope.slice(header)),
		);
	} catch {
		throw new SiteMigrationError("The migration data could not be decrypted");
	}
}

/** Decompresses with a ceiling, so a small upload cannot expand into gigabytes of memory. */
async function gunzipLimited(data: Uint8Array, maxBytes: number): Promise<Uint8Array> {
	const stream = new Blob([data as Uint8Array<ArrayBuffer>]).stream().pipeThrough(new DecompressionStream("gzip"));
	const reader = stream.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;
	try {
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			total += value.byteLength;
			if (total > maxBytes) {
				await reader.cancel().catch(() => undefined);
				throw new SiteMigrationError("The migration data is larger than this BurrowGate accepts", 413);
			}
			chunks.push(value);
		}
	} catch (error) {
		if (error instanceof SiteMigrationError) throw error;
		throw new SiteMigrationError("The migration data is damaged");
	}
	const output = new Uint8Array(total);
	let offset = 0;
	for (const chunk of chunks) {
		output.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return output;
}

// --- Secrets inside rows -----------------------------------------------------
//
// Encrypted values are found by trying them rather than from a list of columns:
// a value in BurrowGate's encrypted format that decrypts under this master key
// is a secret, and AES-GCM makes a false positive impossible. Columns added
// later are handled without changing this file, and so are secrets stored
// inside JSON, such as captcha provider keys in a challenge policy.

type Plain = string | number | boolean | null | Plain[] | { [key: string]: Plain };
type SecretNode = { __bgSecret: string };
type JsonNode = { __bgJson: Plain };

function isSecretNode(value: unknown): value is SecretNode {
	return (
		typeof value === "object" &&
		value !== null &&
		!Array.isArray(value) &&
		Object.keys(value).length === 1 &&
		typeof (value as SecretNode).__bgSecret === "string"
	);
}

function isJsonNode(value: unknown): value is JsonNode {
	return typeof value === "object" && value !== null && !Array.isArray(value) && Object.keys(value).length === 1 && "__bgJson" in value;
}

async function revealString(value: string): Promise<{ value: Plain | SecretNode; found: boolean }> {
	if (!isEncryptedSecret(value)) return { value, found: false };
	try {
		return { value: { __bgSecret: await decryptSecret(value) }, found: true };
	} catch {
		// Looks like ciphertext but is not ours, such as the version "v1.2.3".
		return { value, found: false };
	}
}

async function revealNested(value: Plain): Promise<{ value: Plain; found: boolean }> {
	if (typeof value === "string") {
		const revealed = await revealString(value);
		return { value: revealed.value as Plain, found: revealed.found };
	}
	if (Array.isArray(value)) {
		let found = false;
		const items: Plain[] = [];
		for (const item of value) {
			const result = await revealNested(item);
			found ||= result.found;
			items.push(result.value);
		}
		return { value: items, found };
	}
	if (value && typeof value === "object") {
		let found = false;
		const entries: Record<string, Plain> = {};
		for (const [key, item] of Object.entries(value)) {
			const result = await revealNested(item);
			found ||= result.found;
			entries[key] = result.value;
		}
		return { value: entries, found };
	}
	return { value, found: false };
}

/** Replaces this instance's ciphertext with marked plaintext. The whole bundle is then encrypted for the destination. */
async function revealRowSecrets(row: Record<string, unknown>): Promise<{ row: Record<string, unknown>; secrets: number }> {
	const output: Record<string, unknown> = {};
	let secrets = 0;
	for (const [column, value] of Object.entries(row)) {
		if (typeof value !== "string") {
			output[column] = typeof value === "bigint" ? Number(value) : value;
			continue;
		}
		const direct = await revealString(value);
		if (direct.found) {
			output[column] = direct.value;
			secrets++;
			continue;
		}
		const trimmed = value.trimStart();
		if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
			try {
				const nested = await revealNested(JSON.parse(value) as Plain);
				if (nested.found) {
					output[column] = { __bgJson: nested.value } satisfies JsonNode;
					secrets++;
					continue;
				}
			} catch {
				// Not JSON after all. Kept exactly as it was.
			}
		}
		output[column] = value;
	}
	return { row: output, secrets };
}

async function sealNested(value: unknown): Promise<Plain> {
	if (isSecretNode(value)) return await encryptSecret(value.__bgSecret);
	if (Array.isArray(value)) return await Promise.all(value.map(sealNested));
	if (value && typeof value === "object") {
		const entries: Record<string, Plain> = {};
		for (const [key, item] of Object.entries(value)) entries[key] = await sealNested(item);
		return entries;
	}
	return value as Plain;
}

/** Encrypts marked plaintext with this instance's master key. Anything else that is not a plain value is refused. */
async function sealRowSecrets(table: string, row: Record<string, unknown>): Promise<Record<string, unknown>> {
	const output: Record<string, unknown> = {};
	for (const [column, value] of Object.entries(row)) {
		if (isSecretNode(value)) output[column] = await encryptSecret(value.__bgSecret);
		else if (isJsonNode(value)) output[column] = JSON.stringify(await sealNested(value.__bgJson));
		else if (value === null || typeof value === "string" || typeof value === "number" || typeof value === "boolean") output[column] = value;
		else throw new SiteMigrationError(`The migration data has an invalid value for ${table}.${column}`);
	}
	return output;
}

// --- Bundle ------------------------------------------------------------------

type Rows = Record<string, unknown>[];

interface BundleSite {
	id: string;
	name: string;
	publicHost: string;
	config: Partial<Record<SiteMigrationConfigTable, Rows>>;
}

export interface SiteMigrationBundle {
	format: typeof BUNDLE_FORMAT;
	version: typeof BUNDLE_VERSION;
	source: { name: string; version: string; exportedAt: number };
	sites: BundleSite[];
	shared: Partial<Record<SiteMigrationSharedTable, Rows>>;
	history: Partial<Record<SiteMigrationHistoryTable, Rows>> | null;
}

function historyRowKey(table: SiteMigrationHistoryTable, row: Record<string, unknown>): string {
	if (table === "bandwidth_minutes") return [row.site_id, row.bucket_start, row.ip, row.country_code, row.protocol].join("|");
	if (table === "origin_latency_minutes") return [row.origin_id, row.bucket_start].join("|");
	return String(row.id);
}

function plainRow(row: Record<string, unknown>): Record<string, unknown> {
	const output: Record<string, unknown> = {};
	for (const [column, value] of Object.entries(row)) output[column] = typeof value === "bigint" ? Number(value) : value;
	return output;
}

/** Everything that makes up these sites on this instance, with secrets revealed for re-encryption. */
export async function exportSites(siteIds: string[], includeHistory: boolean): Promise<{ bundle: SiteMigrationBundle; secrets: number }> {
	const unique = [...new Set(siteIds.map(String))];
	if (unique.length === 0) throw new SiteMigrationError("Choose at least one site to migrate");
	if (unique.length > MAX_SITES_PER_MIGRATION) throw new SiteMigrationError(`At most ${MAX_SITES_PER_MIGRATION} sites can be migrated at once`);

	let secrets = 0;
	const sites: BundleSite[] = [];
	const dnsProviderIds = new Set<string>();
	const accessUserIds = new Set<string>();

	for (const siteId of unique) {
		const site = await repository.siteById(siteId);
		if (!site) throw new SiteMigrationError(`Site ${siteId} does not exist`, 404);
		const configRows: BundleSite["config"] = {};
		const routePolicyIds = (await repository.siteMigrationRows("route_policies", "site_id", [siteId])).map((row) => String(row.id));
		for (const spec of SITE_MIGRATION_CONFIG_TABLES) {
			const values = spec.scope === "route_policy_id" ? routePolicyIds : [siteId];
			const rows: Rows = [];
			for (const row of await repository.siteMigrationRows(spec.table, spec.scope, values)) {
				const revealed = await revealRowSecrets(row);
				secrets += revealed.secrets;
				rows.push(revealed.row);
			}
			configRows[spec.table] = rows;
		}
		for (const row of configRows.site_tls_settings ?? []) if (typeof row.acme_dns_provider_id === "string") dnsProviderIds.add(row.acme_dns_provider_id);
		for (const row of [...(configRows.site_access_users ?? []), ...(configRows.access_webauthn_credentials ?? [])]) {
			if (typeof row.user_id === "string") accessUserIds.add(row.user_id);
		}
		sites.push({ id: site.id, name: site.name, publicHost: site.public_host, config: configRows });
	}

	const shared: SiteMigrationBundle["shared"] = {};
	for (const [table, ids] of [
		["dns_providers", dnsProviderIds],
		["access_users", accessUserIds],
	] as const) {
		const rows: Rows = [];
		for (const row of await repository.siteMigrationRows(table, "id", [...ids])) {
			const revealed = await revealRowSecrets(row);
			secrets += revealed.secrets;
			rows.push(revealed.row);
		}
		shared[table] = rows;
	}

	let history: SiteMigrationBundle["history"] = null;
	if (includeHistory) {
		history = {};
		for (const table of SITE_MIGRATION_HISTORY_TABLES) {
			const rows: Rows = [];
			const seen = new Set<string>();
			for (const siteId of unique) {
				for (let offset = 0; ; offset += HISTORY_PAGE_SIZE) {
					const page = await repository.siteMigrationHistoryPage(table, siteId, offset, HISTORY_PAGE_SIZE);
					for (const row of page) {
						// Live traffic and retention pruning can shift pages while
						// this runs, so a row may appear twice. Each is sent once.
						const key = historyRowKey(table, row);
						if (seen.has(key)) continue;
						seen.add(key);
						rows.push(plainRow(row));
					}
					if (page.length < HISTORY_PAGE_SIZE) break;
				}
			}
			history[table] = rows;
		}
	}

	return {
		bundle: {
			format: BUNDLE_FORMAT,
			version: BUNDLE_VERSION,
			source: { name: config.ha.nodeName, version: APP_VERSION, exportedAt: Date.now() },
			sites,
			shared,
			history,
		},
		secrets,
	};
}

function rowsOf(value: unknown, label: string): Rows {
	if (!Array.isArray(value)) throw new SiteMigrationError(`The migration data is missing ${label}`);
	for (const row of value) {
		if (!row || typeof row !== "object" || Array.isArray(row)) throw new SiteMigrationError(`The migration data has an invalid row in ${label}`);
	}
	return value as Rows;
}

/**
 * Checks that a bundle only describes the sites it names. Every row must belong
 * to one of them, so a crafted bundle cannot add a certificate, a rule or a
 * route to a site that already exists here, and shared records are only
 * accepted when a migrated row refers to them.
 */
function assertMigratedOrigin(row: Record<string, unknown>, siteId: string): void {
	const type = row.origin_type ?? "proxy";
	const target = typeof row.origin_url === "string" ? row.origin_url : "";
	const indexFile = row.static_index_file;
	if (indexFile !== undefined && indexFile !== null) {
		let accepted: string | null = null;
		try {
			accepted = typeof indexFile === "string" ? staticIndexFile(indexFile, null) : null;
		} catch {}
		if (accepted !== indexFile) {
			throw new SiteMigrationError(`Site ${siteId} names an index file this BurrowGate cannot use: ${String(indexFile).slice(0, 200) || "(empty)"}`);
		}
	}
	if (type === "static") {
		if (!staticRootIsJailed(target)) {
			throw new SiteMigrationError(
				`Site ${siteId} serves files from ${target.slice(0, 200) || "an unnamed folder"}, which is outside this BurrowGate's static site folder`,
			);
		}
		return;
	}
	let protocol = "";
	try {
		protocol = new URL(target).protocol;
	} catch {}
	if (type !== "proxy" || !["http:", "https:"].includes(protocol)) {
		throw new SiteMigrationError(`Site ${siteId} has an origin this BurrowGate cannot use: ${target.slice(0, 200) || "(empty)"}`);
	}
}

function usableChallengeChain(value: unknown): boolean {
	// A chain that holds a secret travels as parsed JSON, see revealRowSecrets.
	const chain = value && typeof value === "object" && "__bgJson" in value ? (value as { __bgJson: unknown }).__bgJson : value;
	if (typeof chain !== "string" && !Array.isArray(chain)) return false;
	try {
		parseChallengePolicy(chain, undefined, false);
		return true;
	} catch {
		return false;
	}
}

/**
 * Rows are imported as written, so anything the dashboard would refuse on a
 * normal save has to be refused here: where an origin points, what a network
 * rule matches, and which host the site answers on.
 */
function assertMigratedSiteContent(site: SiteMigrationBundle["sites"][number]): void {
	const siteRow = site.config.sites![0]!;
	let normalizedHost: string | null = null;
	try {
		normalizedHost = normalizePublicHost(siteRow.public_host);
	} catch {}
	if (normalizedHost === null || normalizedHost !== siteRow.public_host) {
		throw new SiteMigrationError(`Site ${site.id} has a public host this BurrowGate cannot use: ${String(siteRow.public_host ?? "").slice(0, 200)}`);
	}
	if (siteRow.origin_url !== undefined && siteRow.origin_url !== null) assertMigratedOrigin(siteRow, site.id);
	// A site without a challenge chain cannot be shown or edited afterwards, so it is refused here instead of breaking the site list.
	if (!usableChallengeChain(siteRow.challenge_policy_json)) throw new SiteMigrationError(`Site ${site.id} has no usable challenge chain`);
	for (const row of site.config.route_policies ?? []) {
		if (row.challenge_policy_json !== null && row.challenge_policy_json !== undefined && !usableChallengeChain(row.challenge_policy_json)) {
			throw new SiteMigrationError(`Site ${site.id} has a route policy without a usable challenge chain`);
		}
	}
	for (const row of site.config.site_origins ?? []) assertMigratedOrigin(row, site.id);
	for (const row of [...(site.config.ip_rules ?? []), ...(site.config.route_ip_rules ?? [])]) {
		if (typeof row.network_cidr !== "string" || !parseCidr(row.network_cidr)) {
			throw new SiteMigrationError(`Site ${site.id} has a network rule that is not a valid address or range: ${String(row.network_cidr ?? "").slice(0, 80)}`);
		}
	}
	for (const row of site.config.site_tls_settings ?? []) {
		const directory = row.acme_directory_url;
		if (directory === null || directory === undefined || directory === "") continue;
		let protocol = "";
		try {
			protocol = new URL(String(directory)).protocol;
		} catch {}
		if (protocol !== "https:") throw new SiteMigrationError(`Site ${site.id} has a certificate authority address that is not an https:// URL`);
	}
}

export function validateBundle(value: unknown): SiteMigrationBundle {
	const bundle = value as SiteMigrationBundle;
	if (!bundle || typeof bundle !== "object" || bundle.format !== BUNDLE_FORMAT) throw new SiteMigrationError("This is not BurrowGate site migration data");
	if (bundle.version !== BUNDLE_VERSION) throw new SiteMigrationError(`Site migration format ${String(bundle.version)} is not supported by this BurrowGate`);
	if (!bundle.source || typeof bundle.source.name !== "string" || typeof bundle.source.version !== "string") {
		throw new SiteMigrationError("The migration data does not say where it came from");
	}
	if (!Array.isArray(bundle.sites) || bundle.sites.length === 0 || bundle.sites.length > MAX_SITES_PER_MIGRATION) {
		throw new SiteMigrationError("The migration data must contain between 1 and 50 sites");
	}

	const siteIds = new Set<string>();
	const dnsProviderIds = new Set<string>();
	const accessUserIds = new Set<string>();
	for (const site of bundle.sites) {
		if (!site || typeof site.id !== "string" || !site.config || typeof site.config !== "object")
			throw new SiteMigrationError("The migration data has an invalid site");
		if (siteIds.has(site.id)) throw new SiteMigrationError(`Site ${site.id} appears twice in the migration data`);
		siteIds.add(site.id);
		const extra = Object.keys(site.config).filter((table) => !SITE_MIGRATION_CONFIG_TABLES.some((spec) => spec.table === table));
		if (extra.length > 0) throw new SiteMigrationError(`The migration data contains tables this BurrowGate does not migrate: ${extra.join(", ")}`);

		const siteRows = rowsOf(site.config.sites, `the site row for ${site.id}`);
		if (siteRows.length !== 1 || siteRows[0]!.id !== site.id)
			throw new SiteMigrationError(`The migration data for ${site.id} must contain exactly that one site`);
		site.name = String(siteRows[0]!.name ?? "");
		site.publicHost = String(siteRows[0]!.public_host ?? "");

		const routePolicyIds = new Set(rowsOf(site.config.route_policies ?? [], "route policies").map((row) => String(row.id)));
		for (const spec of SITE_MIGRATION_CONFIG_TABLES) {
			const rows = rowsOf(site.config[spec.table] ?? [], spec.table);
			site.config[spec.table] = rows;
			for (const row of rows) {
				const owner = row[spec.scope];
				const owned = spec.scope === "route_policy_id" ? typeof owner === "string" && routePolicyIds.has(owner) : owner === site.id;
				if (!owned) throw new SiteMigrationError(`The migration data has a ${spec.table} row that does not belong to site ${site.id}`);
				if (spec.table !== "sites" && spec.table !== "site_access_users" && typeof spec.entityId(row) !== "string") {
					throw new SiteMigrationError(`The migration data has a ${spec.table} row without an ID`);
				}
			}
		}
		assertMigratedSiteContent(site);
		for (const row of site.config.site_tls_settings ?? []) if (typeof row.acme_dns_provider_id === "string") dnsProviderIds.add(row.acme_dns_provider_id);
		for (const row of [...(site.config.site_access_users ?? []), ...(site.config.access_webauthn_credentials ?? [])]) {
			if (typeof row.user_id === "string") accessUserIds.add(row.user_id);
		}
	}

	const shared = bundle.shared ?? {};
	const extraShared = Object.keys(shared).filter((table) => !SITE_MIGRATION_SHARED_TABLES.some((spec) => spec.table === table));
	if (extraShared.length > 0) throw new SiteMigrationError(`The migration data contains tables this BurrowGate does not migrate: ${extraShared.join(", ")}`);
	for (const [table, referenced] of [
		["dns_providers", dnsProviderIds],
		["access_users", accessUserIds],
	] as const) {
		const rows = rowsOf(shared[table] ?? [], table);
		shared[table] = rows;
		for (const row of rows) {
			if (typeof row.id !== "string" || !referenced.has(row.id))
				throw new SiteMigrationError(`The migration data has a ${table} row that no migrated site uses`);
		}
	}
	bundle.shared = shared;

	if (bundle.history !== null && bundle.history !== undefined) {
		const extraHistory = Object.keys(bundle.history).filter((table) => !(SITE_MIGRATION_HISTORY_TABLES as readonly string[]).includes(table));
		if (extraHistory.length > 0)
			throw new SiteMigrationError(`The migration data contains tables this BurrowGate does not migrate: ${extraHistory.join(", ")}`);
		for (const table of SITE_MIGRATION_HISTORY_TABLES) {
			const rows = rowsOf(bundle.history[table] ?? [], table);
			bundle.history[table] = rows;
			for (const row of rows) {
				if (typeof row.site_id !== "string" || !siteIds.has(row.site_id))
					throw new SiteMigrationError(`The migration data has ${table} history for a site it does not migrate`);
				for (const cell of Object.values(row)) {
					if (cell !== null && typeof cell === "object") throw new SiteMigrationError(`The migration data has an invalid ${table} value`);
				}
			}
		}
	} else {
		bundle.history = null;
	}
	return bundle;
}

// --- Review ------------------------------------------------------------------

export interface SiteMigrationManifest {
	source: { name: string; version: string; exportedAt: number };
	sites: Array<{
		id: string;
		name: string;
		publicHost: string;
		origins: number;
		routePolicies: number;
		certificates: number;
		rules: number;
		history: Record<string, number>;
	}>;
	dnsProviders: Array<{ id: string; name: string; existing: boolean }>;
	accessUsers: Array<{ id: string; username: string; existing: boolean }>;
	historyIncluded: boolean;
	conflicts: string[];
	warnings: string[];
}

/** What arrived and what stands in its way, recomputed right before an import as well as on arrival. */
export async function reviewBundle(bundle: SiteMigrationBundle): Promise<SiteMigrationManifest> {
	const conflicts: string[] = [];
	const warnings: string[] = [];
	if (compareVersions(bundle.source.version, APP_VERSION) > 0) {
		conflicts.push(`The source runs BurrowGate ${bundle.source.version}, which is newer than this instance (${APP_VERSION}). Upgrade this instance first.`);
	}

	const sites: SiteMigrationManifest["sites"] = [];
	for (const site of bundle.sites) {
		if (await repository.siteById(site.id)) conflicts.push(`A site with ID ${site.id} already exists here`);
		const sameHost = await repository.siteByPublicHost(site.publicHost);
		if (sameHost) conflicts.push(`${site.publicHost} is already served here by the site "${sameHost.name}"`);
		for (const spec of SITE_MIGRATION_CONFIG_TABLES) {
			if (spec.table === "sites") continue;
			const rows = site.config[spec.table] ?? [];
			if (!rows.some((row) => typeof row.id === "string")) continue;
			const existing = await repository.siteMigrationExistingIds(
				spec.table,
				"id",
				rows.map((row) => String(row.id)),
			);
			if (existing.size > 0) conflicts.push(`${existing.size} ${spec.table.replaceAll("_", " ")} of ${site.name} already exist here`);
		}
		const history: Record<string, number> = {};
		for (const table of SITE_MIGRATION_HISTORY_TABLES) {
			history[table] = (bundle.history?.[table] ?? []).filter((row) => row.site_id === site.id).length;
		}
		sites.push({
			id: site.id,
			name: site.name,
			publicHost: site.publicHost,
			origins: site.config.site_origins?.length ?? 0,
			routePolicies: site.config.route_policies?.length ?? 0,
			certificates: site.config.certificates?.length ?? 0,
			rules:
				(site.config.ip_rules?.length ?? 0) +
				(site.config.country_rules?.length ?? 0) +
				(site.config.asn_rules?.length ?? 0) +
				(site.config.route_ip_rules?.length ?? 0) +
				(site.config.route_country_rules?.length ?? 0) +
				(site.config.route_asn_rules?.length ?? 0),
			history,
		});
	}

	const dnsProviders: SiteMigrationManifest["dnsProviders"] = [];
	for (const row of bundle.shared.dns_providers ?? []) {
		const existing = await repository.dnsProviderById(String(row.id));
		dnsProviders.push({ id: String(row.id), name: String(row.name ?? ""), existing: existing !== null });
		if (existing) warnings.push(`The DNS provider "${existing.name}" already exists here and will be reused as it is`);
	}

	const accessUsers: SiteMigrationManifest["accessUsers"] = [];
	for (const row of bundle.shared.access_users ?? []) {
		const id = String(row.id);
		const username = String(row.username ?? "");
		const byId = await repository.accessUserById(id);
		const byName = await repository.accessUserByUsername(username);
		if (byId && byId.username !== username) conflicts.push(`Access user ${id} exists here under a different name, "${byId.username}"`);
		else if (byName && byName.id !== id) {
			// Linking a different person who happens to share a name would give them access to this site.
			conflicts.push(`An access user named "${username}" already exists here and is a different account. Rename one of them first.`);
		}
		accessUsers.push({ id, username, existing: byId !== null });
	}

	warnings.push("Administrator permissions, scheduled changes and visitor sessions are not migrated. Visitors pass a challenge again once.");
	if (bundle.history) warnings.push("Traffic that reaches the source after it was exported is not included.");
	return { source: bundle.source, sites, dnsProviders, accessUsers, historyIncluded: bundle.history !== null, conflicts, warnings };
}

// --- Receiving ---------------------------------------------------------------

function bundleDirectory(): string {
	return join(config.dataDirectory, "site-migrations");
}

function bundlePath(offerId: string): string {
	return join(bundleDirectory(), `${offerId}.bin`);
}

async function readBodyLimited(request: Request, maxBytes: number): Promise<Uint8Array> {
	const declared = Number(request.headers.get("content-length") ?? 0);
	if (!Number.isFinite(declared) || declared > maxBytes) throw new SiteMigrationError("The migration data is larger than this BurrowGate accepts", 413);
	if (!request.body) throw new SiteMigrationError("The migration data is empty");
	const reader = request.body.getReader();
	const chunks: Uint8Array[] = [];
	let total = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		total += value.byteLength;
		if (total > maxBytes) {
			await reader.cancel().catch(() => undefined);
			throw new SiteMigrationError("The migration data is larger than this BurrowGate accepts", 413);
		}
		chunks.push(value);
	}
	const body = new Uint8Array(total);
	let offset = 0;
	for (const chunk of chunks) {
		body.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return body;
}

/** One reply for every unusable code, so a caller cannot tell an unknown code from a spent, revoked or expired one. */
const INVALID_CODE = "This migration code is not valid. Create a new one on the receiving BurrowGate.";

/** Where an offer came from when it was read from an export file instead of being sent with a migration code. */
export const SITE_MIGRATION_FILE_SOURCE = "file";

/** Keeps a validated bundle, encrypted at rest, as an offer that waits for an administrator to review and accept it. */
async function storeOffer(
	bundle: SiteMigrationBundle,
	compressed: Uint8Array,
	requestId: string,
	sourceIp: string,
): Promise<{ offer: SiteMigrationOfferRecord; manifest: SiteMigrationManifest }> {
	const manifest = await reviewBundle(bundle);
	const offerId = randomId("smo");
	await mkdir(bundleDirectory(), { recursive: true, mode: 0o700 });
	await Bun.write(bundlePath(offerId), await encryptBytesAtRest(compressed, offerId), { mode: 0o600 });
	const offer: SiteMigrationOfferRecord = {
		id: offerId,
		request_id: requestId,
		source_name: bundle.source.name.slice(0, 255),
		source_version: bundle.source.version.slice(0, 64),
		source_ip: sourceIp.slice(0, 128),
		manifest_json: JSON.stringify(manifest),
		bundle_path: bundlePath(offerId),
		bundle_sha256: toHex(await sha256Bytes(compressed as Uint8Array<ArrayBuffer>)),
		bundle_bytes: compressed.byteLength,
		status: "pending",
		received_at: Date.now(),
		expires_at: Date.now() + SITE_MIGRATION_OFFER_TTL_MS,
		decided_by: null,
		decided_at: null,
		result_json: null,
	};
	await repository.insertSiteMigrationOffer(offer);
	return { offer, manifest };
}

export async function receiveOffer(request: Request, sourceIp: string): Promise<{ offer: SiteMigrationOfferRecord; manifest: SiteMigrationManifest }> {
	if (!clusterLeads()) {
		throw new SiteMigrationError("This BurrowGate server does not lead its cluster. Send the migration to the address of the leader instead.", 409);
	}
	await sweepSiteMigrations();

	const requestId = request.headers.get(SITE_MIGRATION_REQUEST_HEADER) ?? "";
	const authorization = request.headers.get("authorization") ?? "";
	const proof = authorization.startsWith(`${AUTHORIZATION_SCHEME} `) ? authorization.slice(AUTHORIZATION_SCHEME.length + 1).trim() : "";
	const record = /^smr_[A-Za-z0-9_-]{8,64}$/u.test(requestId) ? await repository.siteMigrationRequestById(requestId) : null;
	const now = Date.now();
	if (!record || record.used_at !== null || record.revoked_at !== null || record.expires_at <= now || !proof) {
		throw new SiteMigrationError(INVALID_CODE, 401);
	}

	// Checked before a single byte of the body is read, so nobody without the
	// code can make this instance buffer, decrypt or parse anything.
	const secret = fromBase64Url(await decryptSecret(record.secret_encrypted));
	if (!(await timingSafeEqualText(await uploadProof(secret, record.id), proof))) {
		const failures = await repository.recordSiteMigrationRequestFailure(record.id);
		if (failures >= SITE_MIGRATION_MAX_FAILED_ATTEMPTS) await repository.revokeSiteMigrationRequest(record.id, now);
		Logger.warn("Site migration delivery with a wrong proof", { requestId: record.id, sourceIp, failures });
		throw new SiteMigrationError(INVALID_CODE, 401);
	}

	const envelope = await readBodyLimited(request, config.siteMigration.maxBundleBytes);
	let compressed: Uint8Array;
	try {
		compressed = await openFromSource(envelope, record, secret);
	} catch (error) {
		const failures = await repository.recordSiteMigrationRequestFailure(record.id);
		if (failures >= SITE_MIGRATION_MAX_FAILED_ATTEMPTS) await repository.revokeSiteMigrationRequest(record.id, now);
		throw error;
	}
	const expanded = await gunzipLimited(compressed, config.siteMigration.maxExpandedBytes);
	let bundle: SiteMigrationBundle;
	try {
		bundle = validateBundle(JSON.parse(new TextDecoder().decode(expanded)));
	} catch (error) {
		if (error instanceof SiteMigrationError) throw error;
		throw new SiteMigrationError("The migration data is damaged");
	}

	// Spend the code only once the delivery is known to be good, and only once:
	// a second delivery racing this one loses here.
	if (!(await repository.consumeSiteMigrationRequest(record.id, Date.now()))) throw new SiteMigrationError(INVALID_CODE, 401);

	const { offer, manifest } = await storeOffer(bundle, compressed, record.id, sourceIp);
	Logger.audit("Site migration received and waiting for review", {
		offerId: offer.id,
		requestId: record.id,
		sourceIp,
		source: bundle.source.name,
		sites: bundle.sites.map((site) => site.publicHost),
	});
	return { offer, manifest };
}

// --- Export to a file ---------------------------------------------------------

/**
 * The same bundle a migration sends, kept as a file. Nothing on the other side
 * holds a key for it, so it is encrypted with a key derived from a passphrase
 * the administrator chooses:
 *
 *   magic (8) | log2 N (1) | r (1) | p (1) | salt (16) | nonce (12) | AES-256-GCM(gzip(bundle))
 *
 * The header is authenticated as additional data, so nobody can swap in weaker
 * key derivation settings without the decryption failing.
 */
const EXPORT_MAGIC = new TextEncoder().encode("BGSITES1");
const EXPORT_SCRYPT = { logN: 17, r: 8, p: 1 };
const EXPORT_SALT_BYTES = 16;
const EXPORT_NONCE_BYTES = 12;
const EXPORT_HEADER_BYTES = EXPORT_MAGIC.byteLength + 3 + EXPORT_SALT_BYTES + EXPORT_NONCE_BYTES;
export const SITE_EXPORT_MIN_PASSPHRASE_LENGTH = 12;
const SITE_EXPORT_MAX_PASSPHRASE_LENGTH = 1_024;

async function exportFileKey(passphrase: string, salt: Uint8Array, logN: number, r: number, p: number): Promise<CryptoKey> {
	const bytes = await new Promise<Buffer>((resolve, reject) => {
		scrypt(passphrase.normalize("NFKC"), salt, 32, { N: 2 ** logN, r, p, maxmem: 256 * 2 ** logN * r }, (error, key) => (error ? reject(error) : resolve(key)));
	});
	return await crypto.subtle.importKey("raw", new Uint8Array(bytes), "AES-GCM", false, ["encrypt", "decrypt"]);
}

/** Deriving a key takes about 128 MiB for a moment, so file exports and imports run one at a time. */
let fileOperationRunning = false;
async function oneFileOperation<T>(task: () => Promise<T>): Promise<T> {
	if (fileOperationRunning) throw new SiteMigrationError("Another export or import of a file is still running. Try again in a moment.", 429);
	fileOperationRunning = true;
	try {
		return await task();
	} finally {
		fileOperationRunning = false;
	}
}

export interface SiteExportFile {
	file: Uint8Array;
	filename: string;
	fingerprint: string;
	sites: Array<{ id: string; name: string; publicHost: string }>;
	historyRows: number;
}

export async function exportSitesToFile(siteIds: string[], includeHistory: boolean, passphraseInput: unknown): Promise<SiteExportFile> {
	const passphrase = typeof passphraseInput === "string" ? passphraseInput : "";
	if (passphrase.length < SITE_EXPORT_MIN_PASSPHRASE_LENGTH) {
		throw new SiteMigrationError(`The passphrase must have at least ${SITE_EXPORT_MIN_PASSPHRASE_LENGTH} characters`);
	}
	if (passphrase.length > SITE_EXPORT_MAX_PASSPHRASE_LENGTH) throw new SiteMigrationError("The passphrase is too long");
	return await oneFileOperation(async () => {
		const { bundle } = await exportSites(siteIds, includeHistory);
		const compressed = Bun.gzipSync(new TextEncoder().encode(JSON.stringify(bundle)));
		// The file comes back as an upload, and Bun accepts no larger request body than this.
		if (compressed.byteLength + EXPORT_HEADER_BYTES + 65_536 > config.siteMigration.maxBundleBytes) {
			throw new SiteMigrationError(
				`These sites come to ${Math.ceil(compressed.byteLength / 1_048_576)} MiB, more than the ${Math.floor(config.siteMigration.maxBundleBytes / 1_048_576)} MiB that can be imported from one file. Export them without traffic history, or fewer sites at a time.`,
				413,
			);
		}
		const header = new Uint8Array(EXPORT_HEADER_BYTES);
		header.set(EXPORT_MAGIC, 0);
		header.set([EXPORT_SCRYPT.logN, EXPORT_SCRYPT.r, EXPORT_SCRYPT.p], EXPORT_MAGIC.byteLength);
		const salt = crypto.getRandomValues(new Uint8Array(EXPORT_SALT_BYTES));
		const nonce = crypto.getRandomValues(new Uint8Array(EXPORT_NONCE_BYTES));
		header.set(salt, EXPORT_MAGIC.byteLength + 3);
		header.set(nonce, EXPORT_MAGIC.byteLength + 3 + EXPORT_SALT_BYTES);
		const key = await exportFileKey(passphrase, salt, EXPORT_SCRYPT.logN, EXPORT_SCRYPT.r, EXPORT_SCRYPT.p);
		const sealed = new Uint8Array(
			await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: header }, key, compressed as Uint8Array<ArrayBuffer>),
		);
		const file = new Uint8Array(header.byteLength + sealed.byteLength);
		file.set(header, 0);
		file.set(sealed, header.byteLength);
		const label = bundle.sites.length === 1 ? bundle.sites[0]!.publicHost.replace(/[^a-z0-9.-]+/giu, "-").slice(0, 80) : `${bundle.sites.length}-sites`;
		return {
			file,
			filename: `burrowgate-${label}-${new Date().toISOString().slice(0, 10)}.bgsites`,
			fingerprint: migrationFingerprint(toHex(await sha256Bytes(compressed as Uint8Array<ArrayBuffer>))),
			sites: bundle.sites.map((site) => ({ id: site.id, name: site.name, publicHost: site.publicHost })),
			historyRows: Object.values(bundle.history ?? {}).reduce((total, rows) => total + (rows?.length ?? 0), 0),
		};
	});
}

/** Reads an export file into an offer. Nothing is imported here: the offer waits for the same review and confirmation as one that was sent. */
export async function importSitesFromFile(
	file: Uint8Array,
	passphraseInput: unknown,
	sourceIp: string,
): Promise<{ offer: SiteMigrationOfferRecord; manifest: SiteMigrationManifest }> {
	if (!clusterLeads()) {
		throw new SiteMigrationError("This BurrowGate server does not lead its cluster. Import the file on the leader instead.", 409);
	}
	await sweepSiteMigrations();
	if (file.byteLength > config.siteMigration.maxBundleBytes) throw new SiteMigrationError("The file is larger than this BurrowGate accepts", 413);
	const magic = file.subarray(0, EXPORT_MAGIC.byteLength);
	if (file.byteLength <= EXPORT_HEADER_BYTES + 16 || !EXPORT_MAGIC.every((byte, index) => magic[index] === byte)) {
		const start = new TextDecoder().decode(file.subarray(0, 4_096));
		if (start.includes("burrowgate-site-template")) {
			throw new SiteMigrationError("This is a site template. Import it from the Sites tab of the dashboard.");
		}
		throw new SiteMigrationError("This is not a BurrowGate site export file");
	}
	const passphrase = typeof passphraseInput === "string" ? passphraseInput : "";
	if (!passphrase || passphrase.length > SITE_EXPORT_MAX_PASSPHRASE_LENGTH) throw new SiteMigrationError("Enter the passphrase the file was exported with");
	const [logN, r, p] = file.subarray(EXPORT_MAGIC.byteLength, EXPORT_MAGIC.byteLength + 3) as unknown as [number, number, number];
	// The settings come from the file, so they are held to a range that cannot be used to exhaust memory or to make the key cheap to guess.
	if (logN < 15 || logN > 18 || r !== 8 || p !== 1) throw new SiteMigrationError("This export file uses settings this BurrowGate does not support");
	const header = file.subarray(0, EXPORT_HEADER_BYTES);
	const salt = file.subarray(EXPORT_MAGIC.byteLength + 3, EXPORT_MAGIC.byteLength + 3 + EXPORT_SALT_BYTES);
	const nonce = file.subarray(EXPORT_MAGIC.byteLength + 3 + EXPORT_SALT_BYTES, EXPORT_HEADER_BYTES);
	return await oneFileOperation(async () => {
		const key = await exportFileKey(passphrase, salt, logN, r, p);
		let compressed: Uint8Array;
		try {
			compressed = new Uint8Array(
				await crypto.subtle.decrypt(
					{ name: "AES-GCM", iv: nonce as Uint8Array<ArrayBuffer>, additionalData: header as Uint8Array<ArrayBuffer> },
					key,
					file.subarray(EXPORT_HEADER_BYTES) as Uint8Array<ArrayBuffer>,
				),
			);
		} catch {
			throw new SiteMigrationError("The passphrase is wrong or the file is damaged");
		}
		const expanded = await gunzipLimited(compressed, config.siteMigration.maxExpandedBytes);
		let bundle: SiteMigrationBundle;
		try {
			bundle = validateBundle(JSON.parse(new TextDecoder().decode(expanded)));
		} catch (error) {
			if (error instanceof SiteMigrationError) throw error;
			throw new SiteMigrationError("The export file is damaged");
		}
		const stored = await storeOffer(bundle, compressed, SITE_MIGRATION_FILE_SOURCE, sourceIp);
		Logger.audit("Site export file read and waiting for review", {
			offerId: stored.offer.id,
			sourceIp,
			source: bundle.source.name,
			sites: bundle.sites.map((site) => site.publicHost),
		});
		return stored;
	});
}

// --- Sending -----------------------------------------------------------------

type Transport = (url: string, init: RequestInit) => Promise<Response>;
let transport: Transport = (url, init) => fetch(url, init);

/** Lets tests deliver a migration to an in-process destination. */
export function setSiteMigrationTransport(value: Transport | null): void {
	transport = value ?? ((url, init) => fetch(url, init));
}

/**
 * A short form of the bundle's hash for the two administrators to compare, by
 * phone or chat, before the receiving one accepts: it proves that what arrived
 * is what was sent, from this instance and no other.
 */
export function migrationFingerprint(sha256Hex: string): string {
	return sha256Hex.slice(0, 20).toUpperCase().match(/.{4}/gu)!.join("-");
}

export interface SentMigration {
	offerId: string;
	destination: string;
	fingerprint: string;
	sites: Array<{ id: string; name: string; publicHost: string }>;
	bytes: number;
	historyRows: number;
}

export async function sendSites(codeInput: unknown, siteIds: string[], includeHistory: boolean): Promise<SentMigration> {
	const code = parseMigrationCode(codeInput);
	const { bundle } = await exportSites(siteIds, includeHistory);
	const compressed = Bun.gzipSync(new TextEncoder().encode(JSON.stringify(bundle)));
	const envelope = await sealForDestination(compressed, code);
	if (envelope.byteLength > config.siteMigration.maxBundleBytes) {
		throw new SiteMigrationError(
			`These sites come to ${Math.ceil(envelope.byteLength / 1_048_576)} MiB, more than the ${Math.floor(config.siteMigration.maxBundleBytes / 1_048_576)} MiB that can be sent at once. Send them without traffic history, or fewer at a time.`,
			413,
		);
	}

	let response: Response;
	try {
		response = await transport(code.url + SITE_MIGRATION_RECEIVE_PATH, {
			method: "POST",
			headers: {
				"content-type": "application/octet-stream",
				[SITE_MIGRATION_REQUEST_HEADER]: code.requestId,
				authorization: `${AUTHORIZATION_SCHEME} ${await uploadProof(code.secret, code.requestId)}`,
			},
			body: envelope as Uint8Array<ArrayBuffer>,
			redirect: "error",
			signal: AbortSignal.timeout(10 * 60_000),
		});
	} catch (error) {
		throw new SiteMigrationError(`Could not reach ${code.url}: ${error instanceof Error ? error.message : String(error)}`, 502);
	}
	let body: { offerId?: unknown; error?: unknown } = {};
	try {
		body = (await response.json()) as typeof body;
	} catch {
		// Reported below.
	}
	if (!response.ok || typeof body.offerId !== "string") {
		throw new SiteMigrationError(
			`${code.url} refused the migration: ${typeof body.error === "string" ? body.error : `HTTP ${response.status}`}`,
			response.status >= 500 ? 502 : 400,
		);
	}
	return {
		offerId: body.offerId,
		destination: code.url,
		fingerprint: migrationFingerprint(toHex(await sha256Bytes(compressed as Uint8Array<ArrayBuffer>))),
		sites: bundle.sites.map((site) => ({ id: site.id, name: site.name, publicHost: site.publicHost })),
		bytes: envelope.byteLength,
		historyRows: Object.values(bundle.history ?? {}).reduce((total, rows) => total + (rows?.length ?? 0), 0),
	};
}

// --- Accepting ---------------------------------------------------------------

async function loadOfferBundle(offer: SiteMigrationOfferRecord): Promise<SiteMigrationBundle> {
	if (!offer.bundle_path) throw new SiteMigrationError("The migration data for this offer is no longer stored", 410);
	const file = Bun.file(offer.bundle_path);
	if (!(await file.exists())) throw new SiteMigrationError("The migration data for this offer is no longer stored", 410);
	const compressed = await decryptBytesAtRest(new Uint8Array(await file.arrayBuffer()), offer.id);
	if (toHex(await sha256Bytes(compressed as Uint8Array<ArrayBuffer>)) !== offer.bundle_sha256) {
		throw new SiteMigrationError("The stored migration data does not match what was received", 500);
	}
	return validateBundle(JSON.parse(new TextDecoder().decode(await gunzipLimited(compressed, config.siteMigration.maxExpandedBytes))));
}

async function importRows(bundle: SiteMigrationBundle): Promise<SiteMigrationImportRow[]> {
	const rows: SiteMigrationImportRow[] = [];
	for (const spec of SITE_MIGRATION_SHARED_TABLES) {
		for (const row of bundle.shared[spec.table] ?? []) {
			const id = String(row.id);
			const existing = spec.table === "dns_providers" ? await repository.dnsProviderById(id) : await repository.accessUserById(id);
			if (existing) continue;
			rows.push({ table: spec.table, entityType: spec.entityType, entityId: id, row: await sealRowSecrets(spec.table, row) });
		}
	}
	for (const site of bundle.sites) {
		for (const spec of SITE_MIGRATION_CONFIG_TABLES) {
			for (const row of site.config[spec.table] ?? []) {
				rows.push({ table: spec.table, entityType: spec.entityType, entityId: spec.entityId(row), row: await sealRowSecrets(spec.table, row) });
			}
		}
	}
	return rows;
}

async function refreshRuntime(siteIds: string[]): Promise<void> {
	invalidateAllNetworkPolicy();
	invalidateAllRouteNetworkPolicy();
	invalidateAllRoutePolicyCache();
	for (const siteId of siteIds) {
		await loadBalancer.refreshSite(siteId);
		await originHealthManager.refreshSite(siteId);
	}
	staticAssetCache.purge({});
	await requestTlsReload();
}

export interface AcceptedMigration {
	sites: Array<{ id: string; name: string; publicHost: string }>;
	historyImported: Record<string, number>;
	historyErrors: string[];
}

export async function acceptOffer(offerId: string, decidedBy: string): Promise<AcceptedMigration> {
	await sweepSiteMigrations();
	const offer = await repository.siteMigrationOfferById(offerId);
	if (!offer) throw new SiteMigrationError("No such migration", 404);
	if (!(await repository.transitionSiteMigrationOffer(offerId, "pending", { status: "importing", decided_by: decidedBy, decided_at: Date.now() }))) {
		throw new SiteMigrationError(`This migration is ${offer.status} and can no longer be accepted`, 409);
	}

	let bundle: SiteMigrationBundle;
	try {
		bundle = await loadOfferBundle(offer);
		const manifest = await reviewBundle(bundle);
		if (manifest.conflicts.length > 0) throw new SiteMigrationError(manifest.conflicts.join(" "), 409);
		await repository.importSiteMigrationConfig(await importRows(bundle));
	} catch (error) {
		// Nothing was written: the configuration goes in as one transaction. The
		// offer stays open, so it can be accepted again once a conflict is fixed.
		const message = error instanceof Error ? error.message : String(error);
		await repository.transitionSiteMigrationOffer(offerId, "importing", { status: "pending", result_json: JSON.stringify({ error: message }) });
		throw error instanceof SiteMigrationError ? error : new SiteMigrationError(`The import failed and nothing was changed: ${message}`, 500);
	}

	const siteIds = bundle.sites.map((site) => site.id);
	await refreshRuntime(siteIds).catch((error) => Logger.error("Site migration: refreshing runtime state failed", { error, offerId }));

	const historyImported: Record<string, number> = {};
	const historyErrors: string[] = [];
	for (const table of SITE_MIGRATION_HISTORY_TABLES) {
		const rows = bundle.history?.[table] ?? [];
		historyImported[table] = 0;
		for (let offset = 0; offset < rows.length; offset += HISTORY_INSERT_BATCH) {
			const batch = rows.slice(offset, offset + HISTORY_INSERT_BATCH);
			try {
				await repository.insertSiteMigrationHistory(table, batch);
				historyImported[table] += batch.length;
			} catch (error) {
				historyErrors.push(`${table}: ${error instanceof Error ? error.message : String(error)}`);
				break;
			}
		}
	}

	const result: AcceptedMigration = {
		sites: bundle.sites.map((site) => ({ id: site.id, name: site.name, publicHost: site.publicHost })),
		historyImported,
		historyErrors,
	};
	await rm(bundlePath(offerId), { force: true }).catch(() => undefined);
	await repository.transitionSiteMigrationOffer(offerId, "importing", { status: "imported", result_json: JSON.stringify(result), bundle_path: null });
	return result;
}

export async function rejectOffer(offerId: string, decidedBy: string): Promise<void> {
	const offer = await repository.siteMigrationOfferById(offerId);
	if (!offer) throw new SiteMigrationError("No such migration", 404);
	if (
		!(await repository.transitionSiteMigrationOffer(offerId, "pending", {
			status: "rejected",
			decided_by: decidedBy,
			decided_at: Date.now(),
			bundle_path: null,
		}))
	) {
		throw new SiteMigrationError(`This migration is ${offer.status} and can no longer be rejected`, 409);
	}
	await rm(bundlePath(offerId), { force: true }).catch(() => undefined);
}

// --- Housekeeping ------------------------------------------------------------

/** Expires offers nobody decided on, deletes their data, and keeps a month of records for the audit trail. */
export async function sweepSiteMigrations(now = Date.now()): Promise<void> {
	for (const offer of await repository.listSiteMigrationOffers()) {
		if (offer.status === "pending" && offer.expires_at <= now) {
			if (await repository.transitionSiteMigrationOffer(offer.id, "pending", { status: "expired", bundle_path: null })) {
				await rm(bundlePath(offer.id), { force: true }).catch(() => undefined);
			}
		} else if (offer.status === "importing" && (offer.decided_at ?? offer.received_at) + INTERRUPTED_IMPORT_MS <= now) {
			const failed = await repository.transitionSiteMigrationOffer(offer.id, "importing", {
				status: "failed",
				bundle_path: null,
				result_json: JSON.stringify({ error: "The import was interrupted. Check which of its sites exist here, then send the rest again." }),
			});
			if (failed) await rm(bundlePath(offer.id), { force: true }).catch(() => undefined);
		}
	}
	await repository.deleteSiteMigrationRequestsBefore(now - 7 * 24 * 60 * 60_000);
	await repository.deleteSiteMigrationOffersBefore(now - 30 * 24 * 60 * 60_000);
}

export function requestView(record: SiteMigrationRequestRecord, now = Date.now()) {
	const state =
		record.used_at !== null
			? "used"
			: record.revoked_at !== null
				? "revoked"
				: record.expires_at <= now
					? "expired"
					: ("active" as "used" | "revoked" | "expired" | "active");
	return { id: record.id, receiveUrl: record.receive_url, createdBy: record.created_by, createdAt: record.created_at, expiresAt: record.expires_at, state };
}

export function offerView(offer: SiteMigrationOfferRecord) {
	return {
		id: offer.id,
		sourceName: offer.source_name,
		sourceVersion: offer.source_version,
		sourceIp: offer.source_ip,
		fromFile: offer.request_id === SITE_MIGRATION_FILE_SOURCE,
		status: offer.status,
		receivedAt: offer.received_at,
		expiresAt: offer.expires_at,
		bytes: offer.bundle_bytes,
		fingerprint: migrationFingerprint(offer.bundle_sha256),
		decidedBy: offer.decided_by,
		decidedAt: offer.decided_at,
		manifest: JSON.parse(offer.manifest_json) as SiteMigrationManifest,
		result: offer.result_json ? (JSON.parse(offer.result_json) as Record<string, unknown>) : null,
	};
}

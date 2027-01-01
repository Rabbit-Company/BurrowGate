import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { config } from "../src/config.ts";
import { db } from "../src/db/client.ts";
import { repository } from "../src/db/repository.ts";
import { createDnsProvider } from "../src/services/dns-provider-service.ts";
import { addIpRule } from "../src/services/ip-rule-service.ts";
import { createRoutePolicy } from "../src/services/route-policy-service.ts";
import { addRouteIpRule } from "../src/services/route-ip-rule-service.ts";
import { decryptSecret, encryptSecret, resetMasterKeyCache } from "../src/services/secret-encryption-service.ts";
import {
	SITE_MIGRATION_MAX_FAILED_ATTEMPTS,
	SITE_MIGRATION_RECEIVE_PATH,
	SITE_MIGRATION_REQUEST_HEADER,
	SiteMigrationError,
	acceptOffer,
	createMigrationRequest,
	exportSites,
	exportSitesToFile,
	importSitesFromFile,
	offerView,
	parseMigrationCode,
	receiveOffer,
	rejectOffer,
	reviewBundle,
	sendSites,
	setSiteMigrationTransport,
	sweepSiteMigrations,
	validateBundle,
} from "../src/services/site-migration-service.ts";
import { createSite } from "../src/services/site-service.ts";
import { randomId } from "../src/utils/crypto.ts";

const SOURCE_KEY = "source-instance-master-key-at-least-32-characters";
const DESTINATION_KEY = "destination-instance-master-key-at-least-32-chars";
const ORIGINAL_KEY = config.masterKey;

function useKey(key: string): void {
	config.masterKey = key;
	resetMasterKeyCache();
}

afterEach(() => {
	setSiteMigrationTransport(null);
	useKey(ORIGINAL_KEY!);
});
const ORIGINAL_DATA_DIRECTORY = config.dataDirectory;
let dataDirectory = "";
beforeAll(() => {
	dataDirectory = mkdtempSync(join(tmpdir(), "bg-site-migration-"));
	(config as { dataDirectory: string }).dataDirectory = dataDirectory;
});
afterAll(() => {
	useKey(ORIGINAL_KEY!);
	(config as { dataDirectory: string }).dataDirectory = ORIGINAL_DATA_DIRECTORY;
	rmSync(dataDirectory, { recursive: true, force: true });
});

interface SourceSite {
	siteId: string;
	host: string;
	dnsProviderId: string;
	routePolicyId: string;
}

/** A site with something secret in every place a secret can live, created under the source's master key. */
async function createSourceSite(): Promise<SourceSite> {
	useKey(SOURCE_KEY);
	const host = `migrate-${crypto.randomUUID().slice(0, 8)}.test`;
	const { site } = await createSite({
		name: `Migrated ${host}`,
		publicHost: host,
		originUrl: "https://origin.test",
		healthCheck: { alerts: { webhookUrl: "https://hooks.test/alert", webhookSecret: "webhook-signing-secret" } },
	});
	const provider = await createDnsProvider({
		name: `DNS ${host}`,
		type: "rfc2136",
		config: { server: "ns1.example.com", port: 53, zone: "example.com", tsigKeyName: "key", tsigSecret: "c2VjcmV0LWJ5dGVz" },
	} as never);
	await db`UPDATE site_tls_settings SET acme_dns_provider_id=${provider.id}, acme_challenge_type='dns-01' WHERE site_id=${site.id}`;

	const now = Date.now();
	await repository.saveCertificate({
		id: randomId("cert"),
		site_id: site.id,
		source: "uploaded",
		status: "active",
		primary_domain: host,
		alternative_names_json: JSON.stringify([host]),
		certificate_pem: "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----",
		encrypted_private_key: await encryptSecret("-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----"),
		issuer: "Test CA",
		serial_number: "01",
		valid_from: now,
		expires_at: now + 86_400_000,
		next_renewal_at: null,
		last_attempt_at: null,
		last_error: null,
		created_at: now,
		updated_at: now,
	});
	const route = await createRoutePolicy(site.id, { name: "API", pathPattern: "/api/**", accessMode: "inherit" } as never);
	await addRouteIpRule(route.id, "198.51.100.0/24", "block", "route rule", null);
	await addIpRule(site.id, "203.0.113.0/24", "block", "site rule", null);

	// A secret nested inside JSON, and a value that only looks like ciphertext.
	await db`UPDATE sites SET challenge_policy_json=${JSON.stringify([{ provider: "turnstile", config: { siteKey: "captcha-site-key", secretKey: await encryptSecret("captcha-secret"), rulesetVersion: "v1.2.3" } }])} WHERE id=${site.id}`;

	for (let index = 0; index < 1_234; index++) {
		await db`INSERT INTO request_events (id, site_id, ip, method, path, status, decision, latency_ms, created_at)
			VALUES (${randomId("evt")}, ${site.id}, '192.0.2.1', 'GET', ${`/post-${index}`}, 200, 'allow', 5, ${now - index})`;
	}
	await db`INSERT INTO bandwidth_minutes (site_id, bucket_start, ip, country_code, protocol, client_received_bytes, client_sent_bytes, upstream_sent_bytes, upstream_received_bytes)
		VALUES (${site.id}, ${now - 60_000}, '192.0.2.1', 'SI', 'https', 10, 20, 30, 40)`;
	return { siteId: site.id, host, dnsProviderId: provider.id, routePolicyId: route.id };
}

/** Removes every trace of the site, standing in for "this is another instance that never had it". */
async function forgetSite(source: SourceSite): Promise<void> {
	for (const table of ["sites"]) await db`DELETE FROM ${db(table)} WHERE id=${source.siteId}`;
	for (const table of [
		"site_origins",
		"site_tls_settings",
		"certificates",
		"route_policies",
		"ip_rules",
		"country_rules",
		"asn_rules",
		"site_access_settings",
		"site_sso_settings",
		"site_access_users",
		"access_webauthn_credentials",
		"request_events",
		"bandwidth_minutes",
		"origin_latency_minutes",
		"certificate_events",
	]) {
		await db`DELETE FROM ${db(table)} WHERE site_id=${source.siteId}`;
	}
	await db`DELETE FROM route_ip_rules WHERE route_policy_id=${source.routePolicyId}`;
	await db`DELETE FROM dns_providers WHERE id=${source.dnsProviderId}`;
}

/** Delivers to this same process as if it were the other instance: its own master key, and without the site. */
function deliverLocally(source: SourceSite | null, mutate?: (body: Uint8Array) => Uint8Array) {
	const deliveries: string[] = [];
	setSiteMigrationTransport(async (url, init) => {
		deliveries.push(url);
		useKey(DESTINATION_KEY);
		if (source) await forgetSite(source);
		const body = new Uint8Array(init.body as Uint8Array);
		try {
			const { offer } = await receiveOffer(new Request(url, { ...init, body: mutate ? mutate(body) : body }), "198.51.100.7");
			return Response.json({ offerId: offer.id }, { status: 202 });
		} catch (error) {
			const status = error instanceof SiteMigrationError ? error.status : 500;
			return Response.json({ error: error instanceof Error ? error.message : String(error) }, { status });
		} finally {
			useKey(SOURCE_KEY);
		}
	});
	return deliveries;
}

async function destinationCode(): Promise<string> {
	useKey(DESTINATION_KEY);
	const { code } = await createMigrationRequest("dest-admin", "https://home.example");
	useKey(SOURCE_KEY);
	return code;
}

describe("site migration end to end", () => {
	test("moves a site with its secrets re-encrypted for the destination, the same IDs and its history", async () => {
		const source = await createSourceSite();
		const before = (await db`SELECT * FROM sites WHERE id=${source.siteId}`)[0] as Record<string, unknown>;
		const code = await destinationCode();
		const deliveries = deliverLocally(source);

		const sent = await sendSites(code, [source.siteId], true);
		expect(deliveries).toEqual([`https://home.example${SITE_MIGRATION_RECEIVE_PATH}`]);
		expect(sent.historyRows).toBe(1_235);

		useKey(DESTINATION_KEY);
		const offer = await repository.siteMigrationOfferById(sent.offerId);
		expect(offer?.status).toBe("pending");
		// What the receiving administrator is shown matches what the sender saw.
		expect(offerView(offer!).fingerprint).toBe(sent.fingerprint);
		expect(sent.fingerprint).toMatch(/^[0-9A-F]{4}(-[0-9A-F]{4}){4}$/u);
		// Arrived, but nothing is imported before an administrator accepts it.
		expect(await repository.siteById(source.siteId)).toBeNull();

		const result = await acceptOffer(sent.offerId, "dest-admin");
		expect(result.historyErrors).toEqual([]);
		expect(result.historyImported.request_events).toBe(1_234);
		expect(result.historyImported.bandwidth_minutes).toBe(1);

		const site = await repository.siteById(source.siteId);
		expect(site?.public_host).toBe(source.host);
		expect(site?.origin_signing_secret).toBe(before.origin_signing_secret as string);
		expect(await decryptSecret(site!.health_alert_webhook_secret!)).toBe("webhook-signing-secret");
		expect(await decryptSecret(site!.health_alert_webhook_url!)).toBe("https://hooks.test/alert");

		const policy = JSON.parse(site!.challenge_policy_json) as Array<{ config: { secretKey: string; rulesetVersion: string } }>;
		expect(await decryptSecret(policy[0]!.config.secretKey)).toBe("captcha-secret");
		expect(policy[0]!.config.rulesetVersion).toBe("v1.2.3");

		const certificate = (await db`SELECT * FROM certificates WHERE site_id=${source.siteId}`)[0] as { encrypted_private_key: string };
		expect(await decryptSecret(certificate.encrypted_private_key)).toContain("SECRET");

		const provider = await repository.dnsProviderById(source.dnsProviderId);
		const providerConfig = JSON.parse(provider!.config_json) as { tsigSecretEncrypted: string };
		expect(await decryptSecret(providerConfig.tsigSecretEncrypted)).toBe("c2VjcmV0LWJ5dGVz");

		expect((await db`SELECT id FROM route_ip_rules WHERE route_policy_id=${source.routePolicyId}`).length).toBe(1);
		expect((await db`SELECT id FROM ip_rules WHERE site_id=${source.siteId}`).length).toBe(1);

		// None of the source's ciphertext survives: it would not decrypt here.
		useKey(SOURCE_KEY);
		await expect(decryptSecret(certificate.encrypted_private_key)).rejects.toThrow();

		useKey(DESTINATION_KEY);
		const done = await repository.siteMigrationOfferById(sent.offerId);
		expect(done?.status).toBe("imported");
		expect(done?.bundle_path).toBeNull();
		expect(await Bun.file(offer!.bundle_path!).exists()).toBe(false);
	});
});

describe("site migration delivery security", () => {
	test("refuses a delivery whose proof was made without the code, and burns the code after repeated failures", async () => {
		const code = await destinationCode();
		const parsed = parseMigrationCode(code);
		useKey(DESTINATION_KEY);
		for (let attempt = 1; attempt <= SITE_MIGRATION_MAX_FAILED_ATTEMPTS; attempt++) {
			const request = new Request(`https://home.example${SITE_MIGRATION_RECEIVE_PATH}`, {
				method: "POST",
				headers: { [SITE_MIGRATION_REQUEST_HEADER]: parsed.requestId, authorization: `BurrowGate-Migration ${"0".repeat(64)}` },
				body: new Uint8Array(32),
			});
			await expect(receiveOffer(request, "198.51.100.9")).rejects.toThrow("not valid");
		}
		const record = await repository.siteMigrationRequestById(parsed.requestId);
		expect(record?.revoked_at).not.toBeNull();
	});

	test("refuses a second delivery with the same code", async () => {
		const first = await createSourceSite();
		const code = await destinationCode();
		deliverLocally(first);
		await sendSites(code, [first.siteId], false);

		useKey(SOURCE_KEY);
		const second = await createSourceSite();
		deliverLocally(second);
		await expect(sendSites(code, [second.siteId], false)).rejects.toThrow("not valid");
	});

	test("refuses a bundle that was altered on the way", async () => {
		const source = await createSourceSite();
		const code = await destinationCode();
		deliverLocally(source, (body) => {
			body[body.length - 1]! ^= 0x01;
			return body;
		});
		await expect(sendSites(code, [source.siteId], false)).rejects.toThrow("could not be decrypted");
	});

	test("refuses an expired code", async () => {
		const source = await createSourceSite();
		const code = await destinationCode();
		await db`UPDATE site_migration_requests SET expires_at=${Date.now() - 1} WHERE id=${parseMigrationCode(code).requestId}`;
		deliverLocally(source);
		await expect(sendSites(code, [source.siteId], false)).rejects.toThrow("not valid");
	});

	test("refuses to send to a plain-HTTP address that is not loopback", async () => {
		await expect(createMigrationRequest("admin", "http://home.example")).rejects.toThrow("https://");
		await expect(createMigrationRequest("admin", "https://user:pass@home.example")).rejects.toThrow("user name or password");
	});
});

describe("bundle validation", () => {
	async function bundleFor(source: SourceSite) {
		return structuredClone((await exportSites([source.siteId], true)).bundle);
	}

	test("refuses a row that belongs to a site the bundle does not migrate", async () => {
		const source = await createSourceSite();
		const bundle = await bundleFor(source);
		bundle.sites[0]!.config.ip_rules!.push({ ...bundle.sites[0]!.config.ip_rules![0]!, id: randomId("rule"), site_id: "some-existing-site" });
		expect(() => validateBundle(bundle)).toThrow("does not belong");
	});

	test("refuses a route rule for a route the bundle does not contain", async () => {
		const source = await createSourceSite();
		const bundle = await bundleFor(source);
		bundle.sites[0]!.config.route_ip_rules![0]!.route_policy_id = "route_elsewhere";
		expect(() => validateBundle(bundle)).toThrow("does not belong");
	});

	test("refuses a static origin that points outside this instance's static site folder", async () => {
		const source = await createSourceSite();
		for (const root of ["/", "/etc", "/proc/self/cwd/data", "../..", "", `${config.staticSites.rootDirectory}/../secrets`]) {
			const bundle = await bundleFor(source);
			Object.assign(bundle.sites[0]!.config.site_origins![0]!, { origin_type: "static", origin_url: root });
			expect(() => validateBundle(bundle), root).toThrow("outside this BurrowGate's static site folder");

			const viaSiteRow = await bundleFor(source);
			Object.assign(viaSiteRow.sites[0]!.config.sites![0]!, { origin_type: "static", origin_url: root });
			expect(() => validateBundle(viaSiteRow), root).toThrow("outside this BurrowGate's static site folder");
		}
	});

	test("accepts a static origin inside this instance's static site folder", async () => {
		const source = await createSourceSite();
		const bundle = await bundleFor(source);
		const root = resolve(config.staticSites.rootDirectory, "migrated-blog");
		Object.assign(bundle.sites[0]!.config.site_origins![0]!, { origin_type: "static", origin_url: root });
		Object.assign(bundle.sites[0]!.config.sites![0]!, { origin_type: "static", origin_url: root });
		expect(() => validateBundle(bundle)).not.toThrow();
	});

	test("refuses an index file that is not a bare file name", async () => {
		const source = await createSourceSite();
		const root = resolve(config.staticSites.rootDirectory, "migrated-blog");
		for (const indexFile of ["../../etc/passwd", "../bootstrap-admin-password.txt", "/etc/passwd", "sub/index.html", "..\\secret.txt", "", " index.html", 7]) {
			const asStatic = await bundleFor(source);
			Object.assign(asStatic.sites[0]!.config.site_origins![0]!, { origin_type: "static", origin_url: root, static_index_file: indexFile });
			expect(() => validateBundle(asStatic), String(indexFile)).toThrow("names an index file this BurrowGate cannot use");

			const asProxy = await bundleFor(source);
			Object.assign(asProxy.sites[0]!.config.site_origins![0]!, { static_index_file: indexFile });
			expect(() => validateBundle(asProxy), String(indexFile)).toThrow("names an index file this BurrowGate cannot use");
		}
		for (const indexFile of ["index.html", "home.htm", null]) {
			const bundle = await bundleFor(source);
			Object.assign(bundle.sites[0]!.config.site_origins![0]!, { origin_type: "static", origin_url: root, static_index_file: indexFile });
			expect(() => validateBundle(bundle), String(indexFile)).not.toThrow();
		}
	});

	test("refuses an origin that is not an HTTP or HTTPS address", async () => {
		const source = await createSourceSite();
		for (const target of ["file:///etc/passwd", "ftp://files.internal/", "not a url", ""]) {
			const bundle = await bundleFor(source);
			bundle.sites[0]!.config.site_origins![0]!.origin_url = target;
			expect(() => validateBundle(bundle), target).toThrow("has an origin this BurrowGate cannot use");
		}
		const unknownType = await bundleFor(source);
		unknownType.sites[0]!.config.site_origins![0]!.origin_type = "exec";
		expect(() => validateBundle(unknownType)).toThrow("has an origin this BurrowGate cannot use");
	});

	test("refuses a network rule that is not a valid address or range", async () => {
		const source = await createSourceSite();
		for (const cidr of ["0.0.0.0/", "8.8.8.8/32/extra", "8.8.8.8/32\n}", "everyone"]) {
			const siteRule = await bundleFor(source);
			siteRule.sites[0]!.config.ip_rules![0]!.network_cidr = cidr;
			expect(() => validateBundle(siteRule), cidr).toThrow("not a valid address or range");

			const routeRule = await bundleFor(source);
			routeRule.sites[0]!.config.route_ip_rules![0]!.network_cidr = cidr;
			expect(() => validateBundle(routeRule), cidr).toThrow("not a valid address or range");
		}
	});

	test("refuses a public host that is not in the form this instance stores", async () => {
		const source = await createSourceSite();
		for (const host of ["Example.COM", "example.com/path", "http://example.com", "exa mple.com", "example.com.", ""]) {
			const bundle = await bundleFor(source);
			bundle.sites[0]!.config.sites![0]!.public_host = host;
			expect(() => validateBundle(bundle), host).toThrow("public host this BurrowGate cannot use");
		}
	});

	test("refuses a certificate authority address that is not HTTPS", async () => {
		const source = await createSourceSite();
		const bundle = await bundleFor(source);
		const settings = (bundle.sites[0]!.config.site_tls_settings ??= []);
		if (settings.length === 0) settings.push({ site_id: source.siteId });
		settings[0]!.acme_directory_url = "http://169.254.169.254/latest/meta-data/";
		expect(() => validateBundle(bundle)).toThrow("not an https:// URL");
	});

	test("refuses shared records no migrated site refers to", async () => {
		const source = await createSourceSite();
		const bundle = await bundleFor(source);
		bundle.shared.access_users = [{ id: "access_stranger", username: "stranger" }];
		expect(() => validateBundle(bundle)).toThrow("no migrated site uses");
	});

	test("refuses tables it does not migrate, such as administrator accounts", async () => {
		const source = await createSourceSite();
		const bundle = (await bundleFor(source)) as unknown as { shared: Record<string, unknown> };
		bundle.shared.admin_users = [{ id: "admin_evil" }];
		expect(() => validateBundle(bundle)).toThrow("does not migrate");
	});

	test("refuses history for another site", async () => {
		const source = await createSourceSite();
		const bundle = await bundleFor(source);
		bundle.history!.request_events![0]!.site_id = "some-existing-site";
		expect(() => validateBundle(bundle)).toThrow("does not migrate");
	});
});

describe("export to a file", () => {
	const PASSPHRASE = "a long passphrase for the export";

	test("moves a site through a passphrase-protected file, with the same review and import as a sent migration", async () => {
		const source = await createSourceSite();
		const before = (await db`SELECT * FROM sites WHERE id=${source.siteId}`)[0] as Record<string, unknown>;
		const exported = await exportSitesToFile([source.siteId], true, PASSPHRASE);
		expect(exported.filename).toBe(`burrowgate-${source.host}-${new Date().toISOString().slice(0, 10)}.bgsites`);
		expect(exported.historyRows).toBe(1_235);
		expect(new TextDecoder().decode(exported.file.subarray(0, 8))).toBe("BGSITES1");
		const readable = new TextDecoder().decode(exported.file);
		for (const secret of [source.host, "captcha-secret", "webhook-signing-secret", "PRIVATE KEY", "origin.test"]) expect(readable).not.toContain(secret);

		useKey(DESTINATION_KEY);
		await forgetSite(source);
		const { offer, manifest } = await importSitesFromFile(exported.file, PASSPHRASE, "198.51.100.7");
		expect(offer.status).toBe("pending");
		expect(offerView(offer).fromFile).toBe(true);
		expect(offerView(offer).fingerprint).toBe(exported.fingerprint);
		expect(manifest.sites.map((site) => site.publicHost)).toEqual([source.host]);
		expect(await repository.siteById(source.siteId)).toBeNull();

		const result = await acceptOffer(offer.id, "dest-admin");
		expect(result.historyErrors).toEqual([]);
		expect(result.historyImported.request_events).toBe(1_234);
		const site = await repository.siteById(source.siteId);
		expect(site?.public_host).toBe(source.host);
		expect(site?.origin_signing_secret).toBe(before.origin_signing_secret as string);
		expect(await decryptSecret(site!.health_alert_webhook_secret!)).toBe("webhook-signing-secret");
		const certificate = (await db`SELECT * FROM certificates WHERE site_id=${source.siteId}`)[0] as { encrypted_private_key: string };
		expect(await decryptSecret(certificate.encrypted_private_key)).toContain("SECRET");
		expect((await db`SELECT id FROM route_ip_rules WHERE route_policy_id=${source.routePolicyId}`).length).toBe(1);
	});

	test("two exports of the same site share nothing an attacker could compare", async () => {
		const source = await createSourceSite();
		const first = await exportSitesToFile([source.siteId], false, PASSPHRASE);
		const second = await exportSitesToFile([source.siteId], false, PASSPHRASE);
		expect(Buffer.from(first.file.subarray(11, 39)).equals(Buffer.from(second.file.subarray(11, 39)))).toBe(false);
		expect(Buffer.from(first.file.subarray(39, 103)).equals(Buffer.from(second.file.subarray(39, 103)))).toBe(false);
	});

	test("refuses a weak passphrase, a wrong one and a file that was changed", async () => {
		const source = await createSourceSite();
		await expect(exportSitesToFile([source.siteId], false, "short")).rejects.toThrow("at least 12 characters");
		await expect(exportSitesToFile([source.siteId], false, undefined)).rejects.toThrow("at least 12 characters");
		const exported = await exportSitesToFile([source.siteId], false, PASSPHRASE);

		useKey(DESTINATION_KEY);
		await forgetSite(source);
		const offersBefore = (await repository.listSiteMigrationOffers()).length;
		await expect(importSitesFromFile(exported.file, "not the right passphrase", "198.51.100.7")).rejects.toThrow("passphrase is wrong or the file is damaged");
		await expect(importSitesFromFile(exported.file, "", "198.51.100.7")).rejects.toThrow("Enter the passphrase");

		const flipped = exported.file.slice();
		flipped[flipped.byteLength - 20]! ^= 0x01;
		await expect(importSitesFromFile(flipped, PASSPHRASE, "198.51.100.7")).rejects.toThrow("passphrase is wrong or the file is damaged");

		const weakened = exported.file.slice();
		weakened[8] = 15;
		await expect(importSitesFromFile(weakened, PASSPHRASE, "198.51.100.7")).rejects.toThrow("passphrase is wrong or the file is damaged");
		const unsupported = exported.file.slice();
		unsupported[8] = 4;
		await expect(importSitesFromFile(unsupported, PASSPHRASE, "198.51.100.7")).rejects.toThrow("does not support");
		const greedy = exported.file.slice();
		greedy[8] = 30;
		await expect(importSitesFromFile(greedy, PASSPHRASE, "198.51.100.7")).rejects.toThrow("does not support");

		await expect(importSitesFromFile(new TextEncoder().encode("not an export"), PASSPHRASE, "198.51.100.7")).rejects.toThrow(
			"not a BurrowGate site export file",
		);
		await expect(
			importSitesFromFile(new TextEncoder().encode(JSON.stringify({ format: "burrowgate-site-template", version: 1 })), PASSPHRASE, "198.51.100.7"),
		).rejects.toThrow("site template");
		expect((await repository.listSiteMigrationOffers()).length).toBe(offersBefore);
	});

	test("runs one file operation at a time", async () => {
		const source = await createSourceSite();
		const first = exportSitesToFile([source.siteId], false, PASSPHRASE);
		await expect(exportSitesToFile([source.siteId], false, PASSPHRASE)).rejects.toThrow("still running");
		await first;
		await exportSitesToFile([source.siteId], false, PASSPHRASE);
	});

	test("refuses a site without a usable challenge chain", async () => {
		const source = await createSourceSite();
		const bundle = structuredClone((await exportSites([source.siteId], false)).bundle);
		bundle.sites[0]!.config.sites![0]!.challenge_policy_json = "[]";
		expect(() => validateBundle(bundle)).toThrow("no usable challenge chain");
		bundle.sites[0]!.config.sites![0]!.challenge_policy_json = JSON.stringify({ steps: [] });
		expect(() => validateBundle(bundle)).toThrow("no usable challenge chain");
		bundle.sites[0]!.config.sites![0]!.challenge_policy_json = JSON.stringify([{ provider: "pow-sha256", config: {} }]);
		bundle.sites[0]!.config.route_policies![0]!.challenge_policy_json = "[]";
		expect(() => validateBundle(bundle)).toThrow("route policy without a usable challenge chain");
		bundle.sites[0]!.config.route_policies![0]!.challenge_policy_json = null;
		expect(() => validateBundle(bundle)).not.toThrow();
	});
});

describe("reviewing and accepting", () => {
	let source: SourceSite;
	let offerId: string;

	beforeEach(async () => {
		source = await createSourceSite();
		const code = await destinationCode();
		deliverLocally(source);
		offerId = (await sendSites(code, [source.siteId], false)).offerId;
		useKey(DESTINATION_KEY);
	});

	test("does not import into a hostname that is already served here, and leaves the offer open", async () => {
		await createSite({ name: "Already here", publicHost: source.host, originUrl: "https://other.test" });
		await expect(acceptOffer(offerId, "dest-admin")).rejects.toThrow("already served here");
		expect(await repository.siteById(source.siteId)).toBeNull();
		const offer = await repository.siteMigrationOfferById(offerId);
		expect(offer?.status).toBe("pending");
		expect(offer?.result_json).toContain("already served here");
	});

	test("can be accepted only once", async () => {
		await acceptOffer(offerId, "dest-admin");
		await expect(acceptOffer(offerId, "dest-admin")).rejects.toThrow("can no longer be accepted");
	});

	test("rejecting deletes the stored data and imports nothing", async () => {
		const offer = await repository.siteMigrationOfferById(offerId);
		await rejectOffer(offerId, "dest-admin");
		expect(await Bun.file(offer!.bundle_path!).exists()).toBe(false);
		expect((await repository.siteMigrationOfferById(offerId))?.status).toBe("rejected");
		await expect(acceptOffer(offerId, "dest-admin")).rejects.toThrow("can no longer be accepted");
	});

	test("expires an offer nobody decided on", async () => {
		const offer = await repository.siteMigrationOfferById(offerId);
		await sweepSiteMigrations(Date.now() + 25 * 60 * 60_000);
		expect((await repository.siteMigrationOfferById(offerId))?.status).toBe("expired");
		expect(await Bun.file(offer!.bundle_path!).exists()).toBe(false);
	});

	test("refuses a bundle from a newer BurrowGate, whose rows this version may not understand", async () => {
		useKey(SOURCE_KEY);
		const other = await createSourceSite();
		const { bundle } = await exportSites([other.siteId], false);
		useKey(DESTINATION_KEY);
		await forgetSite(other);
		const review = await reviewBundle(validateBundle({ ...structuredClone(bundle), source: { name: "future", version: "999.0.0", exportedAt: 0 } }));
		expect(review.conflicts.some((conflict) => conflict.includes("newer"))).toBe(true);
	});
});

import { type IpExtractionPreset } from "@rabbit-company/web-middleware/ip-extract";
import { AsyncLocalStorage } from "node:async_hooks";
import { hostname } from "node:os";
import {
	HA_AUTO_FAILOVER_ENABLED,
	HA_AUTO_FAILOVER_MIN_MEMBERS,
	HA_ELECTION_TIMEOUT_BASE_MS,
	HA_ELECTION_TIMEOUT_JITTER_MS,
	HA_QUORUM_FENCE_SCHEDULING_MARGIN_MS,
	HA_QUORUM_LOSS_FENCE_MS,
	HA_REPLICA_LIVENESS_TIMEOUT_MS,
} from "./ha-timing.ts";
import { isSecureHaUrl } from "./ha-url.ts";
import { parseTrustedProxyCidrs } from "./services/incoming-proxy-protocol.ts";

export type CookieSecureMode = "auto" | "always" | "never";
export type RequestTransport = "http" | "https";

const requestTransportContext = new AsyncLocalStorage<RequestTransport>();

function envNumber(name: string, fallback: number, min = Number.MIN_SAFE_INTEGER, max = Number.MAX_SAFE_INTEGER): number {
	const raw = process.env[name];
	if (!raw) return fallback;
	const value = Number(raw);
	if (!Number.isFinite(value) || value < min || value > max) {
		throw new Error(`${name} must be a number between ${min} and ${max}`);
	}
	return value;
}

function envBoolean(name: string, fallback: boolean): boolean {
	const raw = process.env[name];
	if (!raw) return fallback;
	if (["1", "true", "yes", "on"].includes(raw.toLowerCase())) return true;
	if (["0", "false", "no", "off"].includes(raw.toLowerCase())) return false;
	throw new Error(`${name} must be true or false`);
}

/**
 * Presets BurrowGate offers, pinned rather than derived from the library's own list. A preset
 * decides which forwarding headers are believed, so admitting one is a security decision: the
 * library's `burrowgate` preset, for example, trusts `x-burrowgate-client-ip` from any caller,
 * which lets a visitor of an internet-facing site choose their own IP. Deriving this list meant
 * every preset a library release added was accepted here without review.
 *
 * `satisfies` keeps the names honest, so a typo or a preset the library drops fails to compile.
 * Anything added here must also be listed in the dashboard's site form and in the OpenAPI schema,
 * which tests/ip-extraction-presets.test.ts enforces.
 */
export const SUPPORTED_IP_EXTRACTION_PRESETS = [
	"direct",
	"cloudflare",
	"aws",
	"gcp",
	"azure",
	"vercel",
	"nginx",
	"development",
] as const satisfies readonly IpExtractionPreset[];

export type SupportedIpExtractionPreset = (typeof SUPPORTED_IP_EXTRACTION_PRESETS)[number];

/**
 * Resolves a stored preset without throwing, for the request path. A row written before a preset
 * was withdrawn, or edited outside the API, must not break the site it belongs to. Falling back to
 * "direct" believes no forwarding header, which is the safe direction when the intent is unclear.
 */
export function supportedIpExtractionPreset(value: unknown): SupportedIpExtractionPreset {
	const preset = String(value ?? "")
		.trim()
		.toLowerCase();
	return (SUPPORTED_IP_EXTRACTION_PRESETS as readonly string[]).includes(preset) ? (preset as SupportedIpExtractionPreset) : "direct";
}

export function parseIpExtractionPreset(value: unknown, fallback: IpExtractionPreset = "direct", label = "IP extraction preset"): IpExtractionPreset {
	const preset = String(value ?? fallback)
		.trim()
		.toLowerCase() as IpExtractionPreset;
	if (!(SUPPORTED_IP_EXTRACTION_PRESETS as readonly string[]).includes(preset)) {
		throw new Error(`Unsupported ${label}: ${preset}`);
	}
	return preset;
}

function siteAccessMode(value: string | undefined): "challenge" | "bypass" {
	const mode = (value ?? "challenge").trim().toLowerCase();
	if (mode === "challenge" || mode === "bypass") return mode;
	throw new Error("BG_DEFAULT_ACCESS_MODE must be challenge or bypass");
}

function cookieSecureMode(value: string | undefined): CookieSecureMode {
	const normalized = (value ?? "auto").trim().toLowerCase();
	if (["auto"].includes(normalized)) return "auto";
	if (["1", "true", "yes", "on", "always"].includes(normalized)) return "always";
	if (["0", "false", "no", "off", "never"].includes(normalized)) return "never";
	throw new Error("BG_COOKIE_SECURE must be auto, true, or false");
}

export type HaRole = "primary" | "replica";

function haRole(value: string | undefined): HaRole {
	if (!value || !value.trim()) return "primary";
	const role = value.trim().toLowerCase();
	if (role === "primary" || role === "replica") return role;
	throw new Error("BG_HA_ROLE must be primary or replica");
}

const legacyPort = envNumber("BG_PORT", 80, 1, 65535);
const dataDirectory = process.env.BG_DATA_DIR?.trim() || "./data";

function logLevel(value: string | undefined): "error" | "warn" | "audit" | "info" | "http" | "debug" | "verbose" | "silly" {
	const normalized = (value ?? "info").trim().toLowerCase();
	if (["error", "warn", "audit", "info", "http", "debug", "verbose", "silly"].includes(normalized)) {
		return normalized as "error" | "warn" | "audit" | "info" | "http" | "debug" | "verbose" | "silly";
	}
	throw new Error("BG_LOG_LEVEL must be error, warn, audit, info, http, debug, verbose, or silly");
}

export const config = {
	environment: process.env.BG_ENV ?? "production",
	host: process.env.BG_HOST ?? "0.0.0.0",
	dataDirectory,
	logging: {
		directory: process.env.BG_LOG_DIRECTORY?.trim() || `${dataDirectory}/logs`,
		fileEnabled: envBoolean("BG_FILE_LOGGING_ENABLED", false),
		level: logLevel(process.env.BG_LOG_LEVEL),
		compressAfterDays: envNumber("BG_LOG_COMPRESS_AFTER_DAYS", 1, 1, 3_649),
		retentionDays: envNumber("BG_LOG_RETENTION_DAYS", 30, 2, 3_650),
	},
	// BG_PORT remains a backwards-compatible alias for the HTTP listener.
	port: legacyPort,
	http: {
		enabled: envBoolean("BG_HTTP_ENABLED", true),
		port: envNumber("BG_HTTP_PORT", legacyPort, 1, 65535),
		publicPort: envNumber("BG_HTTP_PUBLIC_PORT", 80, 1, 65535),
		proxyProtocol: envBoolean("BG_HTTP_PROXY_PROTOCOL", false),
	},
	https: {
		enabled: envBoolean("BG_HTTPS_ENABLED", true),
		port: envNumber("BG_HTTPS_PORT", 443, 1, 65535),
		publicPort: envNumber("BG_HTTPS_PUBLIC_PORT", 443, 1, 65535),
		proxyProtocol: envBoolean("BG_HTTPS_PROXY_PROTOCOL", false),
		listenerDrainTimeoutMs: envNumber("BG_TLS_LISTENER_DRAIN_TIMEOUT_MS", 5_000, 100, 60_000),
		http2Enabled: envBoolean("BG_HTTP2_ENABLED", false),
		http3Enabled: envBoolean("BG_HTTP3_ENABLED", false),
	},
	proxyProtocol: {
		allowDirect: envBoolean("BG_PROXY_PROTOCOL_ALLOW_DIRECT", true),
		trustedCidrs: parseTrustedProxyCidrs((process.env.BG_PROXY_PROTOCOL_TRUSTED_CIDRS ?? "").split(/[\s,]+/u).filter(Boolean)),
	},
	databaseUrl: process.env.DATABASE_URL ?? "sqlite://./data/burrowgate.db",
	dashboardProxyPreset: parseIpExtractionPreset(process.env.BG_PROXY_PRESET, "direct", "BG_PROXY_PRESET"),
	cookieSecureMode: cookieSecureMode(process.env.BG_COOKIE_SECURE),
	originTimeoutMs: envNumber("BG_ORIGIN_TIMEOUT_MS", 30_000, 1_000, 300_000),
	client: {
		timeoutMs: envNumber("BG_CLIENT_TIMEOUT_SECONDS", 20, 1, 300) * 1_000,
		minRateBytesPerSecond: envNumber("BG_CLIENT_MIN_RATE_BYTES_PER_SECOND", 500, 1, 1_073_741_824),
	},
	websocket: {
		enabled: envBoolean("BG_WEBSOCKET_ENABLED", true),
		connectTimeoutMs: envNumber("BG_WEBSOCKET_CONNECT_TIMEOUT_MS", 15_000, 1_000, 120_000),
		idleTimeoutSeconds: envNumber("BG_WEBSOCKET_IDLE_TIMEOUT_SECONDS", 120, 10, 960),
		maxPayloadBytes: envNumber("BG_WEBSOCKET_MAX_PAYLOAD_BYTES", 16 * 1_024 * 1_024, 1_024, 256 * 1_024 * 1_024),
		backpressureLimitBytes: envNumber("BG_WEBSOCKET_BACKPRESSURE_LIMIT_BYTES", 16 * 1_024 * 1_024, 1_024, 256 * 1_024 * 1_024),
		upstreamBufferLimitBytes: envNumber("BG_WEBSOCKET_UPSTREAM_BUFFER_LIMIT_BYTES", 16 * 1_024 * 1_024, 1_024, 256 * 1_024 * 1_024),
		preOpenQueueLimitBytes: envNumber("BG_WEBSOCKET_PREOPEN_QUEUE_LIMIT_BYTES", 1 * 1_024 * 1_024, 1_024, 64 * 1_024 * 1_024),
	},
	challengeTtlSeconds: envNumber("BG_CHALLENGE_TTL_SECONDS", 180, 30, 86_400),
	challengeMinDisplayMs: envNumber("BG_CHALLENGE_MIN_DISPLAY_MS", 0, 0, 86_400_000),
	maxChallengeAttempts: envNumber("BG_MAX_CHALLENGE_ATTEMPTS", 8, 1, 100),
	eventRetentionDays: envNumber("BG_EVENT_RETENTION_DAYS", 7, 1, 365),
	bandwidth: {
		flushIntervalMs: envNumber("BG_BANDWIDTH_FLUSH_INTERVAL_MS", 10_000, 1_000, 300_000),
		maxPendingKeys: envNumber("BG_BANDWIDTH_MAX_PENDING_KEYS", 50_000, 100, 1_000_000),
	},
	httpCache: {
		maxEntries: envNumber("BG_HTTP_CACHE_MAX_ENTRIES", 2_048, 1, 100_000),
		maxBytes: envNumber("BG_HTTP_CACHE_MAX_BYTES", 256 * 1_024 * 1_024, 1 * 1_024 * 1_024, 16 * 1_024 * 1_024 * 1_024),
		maxObjectBytes: envNumber("BG_HTTP_CACHE_MAX_OBJECT_BYTES", 32 * 1_024 * 1_024, 1_024, 1 * 1_024 * 1_024 * 1_024),
	},
	bodyCapture: {
		maxBytesCeiling: envNumber("BG_BODY_CAPTURE_MAX_BYTES_CEILING", 1 * 1_024 * 1_024, 1_024, 16 * 1_024 * 1_024),
	},
	accessLoginMaxFailureKeys: envNumber("BG_ACCESS_LOGIN_MAX_FAILURE_KEYS", 50_000, 100, 1_000_000),
	accessSessionAssertionTtlSeconds: envNumber("BG_ACCESS_SESSION_ASSERTION_TTL_SECONDS", 300, 30, 900),
	streams: {
		connectTimeoutSeconds: envNumber("BG_STREAM_CONNECT_TIMEOUT_SECONDS", 15, 1, 300),
		idleTimeoutSeconds: envNumber("BG_STREAM_IDLE_TIMEOUT_SECONDS", 300, 10, 86_400),
		udpPeerIdleTimeoutSeconds: envNumber("BG_STREAM_UDP_PEER_IDLE_TIMEOUT_SECONDS", 60, 5, 3_600),
		maxBufferedBytes: envNumber("BG_STREAM_MAX_BUFFERED_BYTES", 1 * 1_024 * 1_024, 1_024, 64 * 1_024 * 1_024),
		maxUdpPeersPerStream: envNumber("BG_STREAM_MAX_UDP_PEERS", 10_000, 1, 1_000_000),
		maxPendingDatagrams: envNumber("BG_STREAM_MAX_PENDING_DATAGRAMS", 256, 1, 65_536),
		maxPendingEvents: envNumber("BG_STREAM_MAX_PENDING_EVENTS", 100_000, 100, 1_000_000),
		udpAmplificationGraceBytes: envNumber("BG_STREAM_UDP_AMPLIFICATION_GRACE_BYTES", 512, 0, 1_048_576),
	},
	connectivityMonitor: {
		enabled: envBoolean("BG_CONNECTIVITY_MONITOR_ENABLED", true),
		targets: (process.env.BG_CONNECTIVITY_MONITOR_TARGETS?.trim() || "1.1.1.1,8.8.8.8")
			.split(",")
			.map((target) => target.trim())
			.filter((target) => target.length > 0),
		intervalSeconds: envNumber("BG_CONNECTIVITY_MONITOR_INTERVAL_SECONDS", 3, 1, 3_600),
		timeoutMs: envNumber("BG_CONNECTIVITY_MONITOR_TIMEOUT_MS", 2_000, 200, 30_000),
		retentionDays: envNumber("BG_CONNECTIVITY_MONITOR_RETENTION_DAYS", 30, 1, 365),
		failureThreshold: envNumber("BG_CONNECTIVITY_MONITOR_FAILURE_THRESHOLD", 3, 1, 20),
		recoveryThreshold: envNumber("BG_CONNECTIVITY_MONITOR_RECOVERY_THRESHOLD", 2, 1, 20),
	},
	systemMonitor: {
		enabled: envBoolean("BG_SYSTEM_MONITOR_ENABLED", true),
		intervalSeconds: envNumber("BG_SYSTEM_MONITOR_INTERVAL_SECONDS", 3, 1, 300),
		retentionDays: envNumber("BG_SYSTEM_MONITOR_RETENTION_DAYS", 30, 1, 365),
		cpuThresholdPct: envNumber("BG_SYSTEM_MONITOR_CPU_THRESHOLD_PCT", 90, 1, 100),
		memoryThresholdPct: envNumber("BG_SYSTEM_MONITOR_MEMORY_THRESHOLD_PCT", 90, 1, 100),
		diskThresholdPct: envNumber("BG_SYSTEM_MONITOR_DISK_THRESHOLD_PCT", 85, 1, 100),
		// 0 disables network threshold alerting - link capacity can't be auto-detected, so it must be set explicitly.
		networkThresholdMbps: envNumber("BG_SYSTEM_MONITOR_NETWORK_THRESHOLD_MBPS", 0, 0, 1_000_000),
		failureThreshold: envNumber("BG_SYSTEM_MONITOR_FAILURE_THRESHOLD", 2, 1, 60),
		recoveryThreshold: envNumber("BG_SYSTEM_MONITOR_RECOVERY_THRESHOLD", 2, 1, 60),
	},
	geoip: {
		enabled: envBoolean("BG_GEOIP_ENABLED", true),
		databasePath: process.env.BG_GEOIP_DATABASE_PATH?.trim() || `${dataDirectory}/geoip/GeoLite2-Country.mmdb`,
		cacheEntries: envNumber("BG_GEOIP_CACHE_ENTRIES", 4_096, 1, 1_000_000),
		backfillBatchSize: envNumber("BG_GEOIP_BACKFILL_BATCH_SIZE", 500, 0, 10_000),
		retrySeconds: envNumber("BG_GEOIP_RETRY_SECONDS", 30, 5, 3_600),
		asnEnabled: envBoolean("BG_GEOIP_ASN_ENABLED", envBoolean("BG_GEOIP_ENABLED", true)),
		asnDatabasePath: process.env.BG_GEOIP_ASN_DATABASE_PATH?.trim() || `${dataDirectory}/geoip/GeoLite2-ASN.mmdb`,
	},
	openMetrics: {
		enabled: envBoolean("BG_OPENMETRICS_ENABLED", false),
		token: process.env.BG_OPENMETRICS_TOKEN?.trim() || null,
	},
	updateCheck: {
		enabled: envBoolean("BG_UPDATE_CHECK_ENABLED", true),
		intervalHours: envNumber("BG_UPDATE_CHECK_INTERVAL_HOURS", 1, 1, 168),
	},
	maintenance: {
		intervalSeconds: envNumber("BG_MAINTENANCE_INTERVAL_SECONDS", 3_600, 60, 86_400),
		cleanupIntervalSeconds: envNumber("BG_MAINTENANCE_CLEANUP_INTERVAL_SECONDS", 60, 10, 86_400),
		cleanupBatchSize: envNumber("BG_MAINTENANCE_CLEANUP_BATCH_SIZE", 250, 10, 1_000),
		cleanupPauseMs: envNumber("BG_MAINTENANCE_CLEANUP_PAUSE_MS", 25, 0, 5_000),
		cleanupTimeBudgetMs: envNumber("BG_MAINTENANCE_CLEANUP_TIME_BUDGET_MS", 5_000, 100, 60_000),
	},
	pendingChanges: {
		pollIntervalSeconds: envNumber("BG_PENDING_CHANGE_POLL_INTERVAL_SECONDS", 15, 5, 300),
		maxAttempts: envNumber("BG_PENDING_CHANGE_MAX_ATTEMPTS", 5, 1, 20),
		retryBackoffSeconds: envNumber("BG_PENDING_CHANGE_RETRY_BACKOFF_SECONDS", 60, 5, 3_600),
	},
	firewallSync: {
		enabled: envBoolean("BG_FIREWALL_SYNC_ENABLED", true),
		intervalMs: envNumber("BG_FIREWALL_SYNC_INTERVAL_MS", 10_000, 1_000, 300_000),
		requestTimeoutMs: envNumber("BG_FIREWALL_SYNC_REQUEST_TIMEOUT_MS", 10_000, 1_000, 60_000),
		nftTimeoutMs: envNumber("BG_FIREWALL_SYNC_NFT_TIMEOUT_MS", 5_000, 500, 60_000),
		defaultUnifiMaxEntries: envNumber("BG_FIREWALL_SYNC_UNIFI_DEFAULT_MAX_ENTRIES", 2_000, 1, 1_000_000),
		defaultNftablesMaxEntries: envNumber("BG_FIREWALL_SYNC_NFTABLES_DEFAULT_MAX_ENTRIES", 100_000, 1, 10_000_000),
	},
	crowdsec: {
		enabled: envBoolean("BG_CROWDSEC_ENABLED", true),
		maxDecisions: envNumber("BG_CROWDSEC_MAX_DECISIONS", 1_000_000, 1_000, 20_000_000),
		snapshotChunkSize: envNumber("BG_CROWDSEC_SNAPSHOT_CHUNK_SIZE", 4_000, 100, 200_000),
		sweepIntervalMs: envNumber("BG_CROWDSEC_SWEEP_INTERVAL_MS", 300_000, 10_000, 3_600_000),
	},
	ha: {
		enabled: true,
		role: haRole(process.env.BG_HA_ROLE),
		port: envNumber("BG_HA_PORT", 7443, 1, 65535),
		primaryUrl: process.env.BG_HA_PRIMARY_URL?.trim() || (null as string | null),
		primaryAdminUrl: process.env.BG_HA_PRIMARY_ADMIN_URL?.trim() || (null as string | null),
		sharedToken: process.env.BG_HA_SHARED_TOKEN?.trim() || (null as string | null),
		reconnectMinDelayMs: envNumber("BG_HA_RECONNECT_MIN_DELAY_MS", 1_000, 100, 60_000),
		reconnectMaxDelayMs: envNumber("BG_HA_RECONNECT_MAX_DELAY_MS", 30_000, 1_000, 300_000),
		disconnectedReadyGraceSeconds: envNumber("BG_HA_DISCONNECTED_READY_GRACE_SECONDS", 60, 0, 86_400),
		maxSyncStalenessSeconds: envNumber("BG_HA_MAX_SYNC_STALENESS_SECONDS", 30, 5, 86_400),
		changelogPageSize: envNumber("BG_HA_CHANGELOG_PAGE_SIZE", 500, 10, 5_000),
		changelogRetentionDays: envNumber("BG_HA_CHANGELOG_RETENTION_DAYS", 30, 1, 3_650),
		tlsCertFile: process.env.BG_HA_TLS_CERT_FILE?.trim() || (null as string | null),
		tlsKeyFile: process.env.BG_HA_TLS_KEY_FILE?.trim() || (null as string | null),
		caFile: process.env.BG_HA_CA_FILE?.trim() || (null as string | null),
		nodeName: process.env.BG_HA_NODE_NAME?.trim() || hostname(),
		selfAdminUrl: null as string | null,
		fencedForPromotion: false,
		authorityFence: null as null | { observedEpoch: number; sourceNodeId: string; observedAt: number },
		versionMismatchNodes: [] as Array<{ nodeId: string; name: string; version: string }>,
		epoch: 0,
		autoFailoverEnabled: HA_AUTO_FAILOVER_ENABLED,
		autoFailoverMinMembers: HA_AUTO_FAILOVER_MIN_MEMBERS,
		electionTimeoutBaseSeconds: HA_ELECTION_TIMEOUT_BASE_MS / 1_000,
		electionTimeoutJitterMs: HA_ELECTION_TIMEOUT_JITTER_MS,
		quorumLossFenceSeconds: HA_QUORUM_LOSS_FENCE_MS / 1_000,
		quorumFenced: false,
		lastMajorityConfirmedAt: Date.now(),
		quorumTrackingActive: false,
		electionInProgress: false,
	},
	adminPageSize: envNumber("BG_ADMIN_PAGE_SIZE", 50, 10, 200),
	siteMigration: {
		// Compressed and encrypted, as sent. Capped at 128 MiB because that is
		// Bun's own request body limit on every listener.
		maxBundleBytes: envNumber("BG_SITE_MIGRATION_MAX_BYTES", 134_217_728, 1_048_576, 134_217_728),
		// Once decompressed. Guards against a compression bomb and keeps the
		// bundle within what one JSON document can safely hold in memory.
		maxExpandedBytes: envNumber("BG_SITE_MIGRATION_MAX_EXPANDED_BYTES", 536_870_912, 1_048_576, 1_073_741_824),
	},
	masterKey: process.env.BG_MASTER_KEY?.trim() || (null as string | null),
	masterKeyFile: process.env.BG_MASTER_KEY_FILE?.trim() || (null as string | null),
	masterKeyAutoGenerated: false,
	bootstrapTls: envBoolean("BG_BOOTSTRAP_TLS_ENABLED", true),
	acme: {
		directoryUrl: process.env.BG_ACME_DIRECTORY_URL?.trim() || "https://acme-v02.api.letsencrypt.org/directory",
		email: process.env.BG_ACME_EMAIL?.trim() || null,
		checkIntervalSeconds: envNumber("BG_ACME_CHECK_INTERVAL_SECONDS", 43_200, 300, 86_400),
		renewBeforeDays: envNumber("BG_ACME_RENEW_BEFORE_DAYS", 30, 1, 60),
		challengeTtlSeconds: envNumber("BG_ACME_CHALLENGE_TTL_SECONDS", 900, 60, 3_600),
		skipInternalChallengeVerification: envBoolean("BG_ACME_SKIP_INTERNAL_CHALLENGE_VERIFICATION", false),
	},
	admin: {
		username: process.env.BG_ADMIN_USERNAME?.trim() || "admin",
		password: process.env.BG_ADMIN_PASSWORD?.trim() || "",
		sessionTtlSeconds: envNumber("BG_ADMIN_SESSION_TTL_SECONDS", 28_800, 300, 604_800),
		loginMaxFailureKeys: envNumber("BG_ADMIN_LOGIN_MAX_FAILURE_KEYS", 10_000, 100, 1_000_000),
		allowlistResetUsername: process.env.BG_ADMIN_ALLOWLIST_RESET?.trim().toLowerCase() || "",
		pendingLoginTtlSeconds: envNumber("BG_ADMIN_PENDING_LOGIN_TTL_SECONDS", 300, 60, 3_600),
	},
	staticSites: {
		rootDirectory: process.env.BG_STATIC_ROOT_DIR?.trim() || `${dataDirectory}/static-sites`,
	},
	seedDefaultSite: envBoolean("BG_SEED_DEFAULT_SITE", false),
	defaultSite: {
		name: process.env.BG_DEFAULT_SITE_NAME ?? "Default site",
		publicHost: (process.env.BG_DEFAULT_PUBLIC_HOST ?? "localhost").toLowerCase(),
		originUrl: process.env.BG_DEFAULT_ORIGIN ?? "http://127.0.0.1:3000",
		sessionTtlSeconds: envNumber("BG_DEFAULT_SESSION_TTL_SECONDS", 43_200, 60, 2_592_000),
		powDifficulty: envNumber("BG_DEFAULT_POW_DIFFICULTY", 18, 8, 63),
		accessMode: siteAccessMode(process.env.BG_DEFAULT_ACCESS_MODE),
	},
};

export function validateHaConfig(ha: typeof config.ha): void {
	if (!ha.sharedToken) throw new Error("BG_HA_SHARED_TOKEN must be set");
	if (ha.role === "replica" && (!ha.primaryUrl || !ha.primaryAdminUrl)) {
		throw new Error("BG_HA_PRIMARY_URL and BG_HA_PRIMARY_ADMIN_URL must be set when BG_HA_ROLE is replica");
	}
	if (ha.primaryUrl && !isSecureHaUrl(ha.primaryUrl)) throw new Error("BG_HA_PRIMARY_URL must be a valid absolute HTTPS URL without embedded credentials");
	if (ha.primaryAdminUrl && !isSecureHaUrl(ha.primaryAdminUrl))
		throw new Error("BG_HA_PRIMARY_ADMIN_URL must be a valid absolute HTTPS URL without embedded credentials");
	if (ha.selfAdminUrl && !isSecureHaUrl(ha.selfAdminUrl))
		throw new Error("This node's HA admin URL must be a valid absolute HTTPS URL without embedded credentials");

	if (
		ha.autoFailoverEnabled &&
		HA_REPLICA_LIVENESS_TIMEOUT_MS + ha.quorumLossFenceSeconds * 1_000 + HA_QUORUM_FENCE_SCHEDULING_MARGIN_MS >= ha.electionTimeoutBaseSeconds * 1_000
	) {
		throw new Error(
			"Unsafe HA failover timing constants: HA_QUORUM_LOSS_FENCE_MS plus replica-liveness detection must be shorter than HA_ELECTION_TIMEOUT_BASE_MS so an old primary fences before replicas can elect a replacement",
		);
	}
}

/**
 * Run request handling with the listener transport attached to the current
 * asynchronous execution context. This preserves Bun's original Request object
 * for server.requestIP() and WebSocket upgrades while avoiding dependence on
 * framework URL reconstruction or spoofable forwarded headers.
 */
export function withRequestTransport<T>(transport: RequestTransport, callback: () => T): T {
	return requestTransportContext.run(transport, callback);
}

export function requestTransport(request: Request): RequestTransport {
	const listenerTransport = requestTransportContext.getStore();
	if (listenerTransport) return listenerTransport;
	return new URL(request.url).protocol === "https:" ? "https" : "http";
}

export function requestIsSecure(request: Request): boolean {
	return requestTransport(request) === "https";
}

export function secureCookieForRequest(request: Request): boolean {
	if (config.cookieSecureMode === "always") return true;
	if (config.cookieSecureMode === "never") return false;
	return requestIsSecure(request);
}

export function cookieCanBeIssuedForRequest(request: Request): boolean {
	return config.cookieSecureMode !== "always" || requestIsSecure(request);
}

export function insecureCookieConfigurationMessage(): string {
	return "This request uses HTTP, but BG_COOKIE_SECURE is set to true/always. Use HTTPS or change BG_COOKIE_SECURE to auto if this site must support HTTP.";
}

export function visitorCookieName(secure: boolean): string {
	return secure ? "__Host-bg_session" : "bg_session";
}

export function adminCookieName(secure: boolean): string {
	return secure ? "__Host-bg_admin" : "bg_admin";
}

export const visitorCookieNames = ["__Host-bg_session", "bg_session"] as const;
export const adminCookieNames = ["__Host-bg_admin", "bg_admin"] as const;
export const adminPendingCookieName = "bg_admin_pending";
export const adminSsoBindingCookieName = "bg_admin_sso";
export const dashboardCookieNames = [...adminCookieNames, adminPendingCookieName, adminSsoBindingCookieName] as const;

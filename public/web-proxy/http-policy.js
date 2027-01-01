import { byId, showToast } from "../admin-shared.js";
import { DEFAULT_BANDWIDTH_LIMIT, DEFAULT_BAN_DURATIONS, DEFAULT_CORS, DEFAULT_HSTS } from "./config.js";
import { bytesToMib, mibToBytes, optionalNumberInput, parseDateTimeLocal, toDateTimeLocal } from "./format.js";
import { store } from "./store.js";

const SPEED_LIMIT_FIELDS = [
	["downloadMbps", "Download"],
	["uploadMbps", "Upload"],
	["totalDownloadMbps", "TotalDownload"],
	["totalUploadMbps", "TotalUpload"],
];

export function parseHeaderAssignments(id, label) {
	return byId(id)
		.value.split(/\r?\n/u)
		.map((line) => line.trim())
		.filter(Boolean)
		.map((line, index) => {
			const separator = line.indexOf(":");
			if (separator < 1) throw new Error(`${label} line ${index + 1} must use Name: value`);
			return { name: line.slice(0, separator).trim(), value: line.slice(separator + 1).trim() };
		});
}

function parseHeaderNames(id) {
	return byId(id)
		.value.split(/[\r\n,]+/u)
		.map((name) => name.trim())
		.filter(Boolean);
}

function formatHeaderAssignments(assignments) {
	return (assignments ?? []).map((assignment) => `${assignment.name}: ${assignment.value}`).join("\n");
}

function formatHeaderNames(names) {
	return (names ?? []).join("\n");
}

function parseCacheExtensions(id, nullable) {
	const extensions = [
		...new Set(
			byId(id)
				.value.split(/[\s,]+/u)
				.map((value) => value.trim().toLowerCase())
				.filter(Boolean),
		),
	];
	if (extensions.length > 0) return extensions;
	return nullable ? null : [...store.httpCacheDefaults.extensions];
}

function parseBodyCaptureContentTypes(id, nullable) {
	const contentTypes = [
		...new Set(
			byId(id)
				.value.split(/[\s,]+/u)
				.map((value) => value.trim().toLowerCase())
				.filter(Boolean),
		),
	];
	if (contentTypes.length > 0) return contentTypes;
	return nullable ? null : [...store.bodyCaptureDefaults.contentTypes];
}

function parseHeaderCaptureRedactedHeaders(id, nullable) {
	const names = [
		...new Set(
			byId(id)
				.value.split(/[\s,]+/u)
				.map((value) => value.trim().toLowerCase())
				.filter(Boolean),
		),
	];
	if (names.length > 0) return names;
	return nullable ? null : [];
}

function parseBlockedMultipartFields(id, nullable) {
	const names = [
		...new Set(
			byId(id)
				.value.split(/\s+/u)
				.map((value) => value.trim())
				.filter(Boolean),
		),
	];
	if (names.length > 0) return names;
	return nullable ? null : [];
}

const PHP_HARDENING_PRESET = {
	MaxBodyBytes: 8 * 1024 * 1024,
	MaxHeaderCount: 100,
	MaxInputFields: 1000,
	MaxMultipartParts: 1000,
	MaxInputNestingDepth: 16,
};

function applyPhpHardeningPreset() {
	for (const [suffix, value] of Object.entries(PHP_HARDENING_PRESET)) byId(`siteHttp${suffix}`).value = String(value);
	const blocked = byId("siteHttpBlockedMultipartFields");
	if (!/(^|\s)PHP_SESSION_UPLOAD_PROGRESS(\s|$)/iu.test(blocked.value))
		blocked.value = [blocked.value.trim(), "PHP_SESSION_UPLOAD_PROGRESS"].filter(Boolean).join("\n");
	showToast("PHP hardening limits filled in. Save the site to apply them.");
}

function parseRuleIds(id) {
	return [
		...new Set(
			byId(id)
				.value.split(/[\s,]+/u)
				.map((value) => value.trim().toUpperCase())
				.filter(Boolean),
		),
	];
}

function parseCorsOrigins(id, nullable) {
	const origins = [
		...new Set(
			byId(id)
				.value.split(/[\s,]+/u)
				.map((value) => value.trim())
				.filter(Boolean),
		),
	];
	if (origins.length > 0) return origins;
	return nullable ? null : [];
}

function parseCorsMethods(id, nullable) {
	const methods = [
		...new Set(
			byId(id)
				.value.split(/[\s,]+/u)
				.map((value) => value.trim().toUpperCase())
				.filter(Boolean),
		),
	];
	if (methods.length > 0) return methods;
	return nullable ? null : [...DEFAULT_CORS.allowedMethods];
}

function parseCorsHeaderNames(id, nullable) {
	const names = [
		...new Set(
			byId(id)
				.value.split(/[\s,]+/u)
				.map((value) => value.trim().toLowerCase())
				.filter(Boolean),
		),
	];
	if (names.length > 0) return names;
	return nullable ? null : [];
}

export function readHttpPolicy(prefix, routeOverrides) {
	return {
		requestHeaders: {
			set: parseHeaderAssignments(`${prefix}RequestHeadersSet`, "Request header policy"),
			remove: parseHeaderNames(`${prefix}RequestHeadersRemove`),
		},
		responseHeaders: {
			set: parseHeaderAssignments(`${prefix}ResponseHeadersSet`, "Response header policy"),
			remove: parseHeaderNames(`${prefix}ResponseHeadersRemove`),
		},
		limits: {
			maxBodyBytes: routeOverrides ? optionalNumberInput(`${prefix}MaxBodyBytes`) : Number(byId(`${prefix}MaxBodyBytes`).value),
			maxRequestTargetBytes: routeOverrides ? optionalNumberInput(`${prefix}MaxRequestTargetBytes`) : Number(byId(`${prefix}MaxRequestTargetBytes`).value),
			maxHeaderBytes: routeOverrides ? optionalNumberInput(`${prefix}MaxHeaderBytes`) : Number(byId(`${prefix}MaxHeaderBytes`).value),
			maxHeaderCount: routeOverrides ? optionalNumberInput(`${prefix}MaxHeaderCount`) : Number(byId(`${prefix}MaxHeaderCount`).value),
			maxInputFields: routeOverrides ? optionalNumberInput(`${prefix}MaxInputFields`) : Number(byId(`${prefix}MaxInputFields`).value),
			maxMultipartParts: routeOverrides ? optionalNumberInput(`${prefix}MaxMultipartParts`) : Number(byId(`${prefix}MaxMultipartParts`).value),
			maxInputNestingDepth: routeOverrides ? optionalNumberInput(`${prefix}MaxInputNestingDepth`) : Number(byId(`${prefix}MaxInputNestingDepth`).value),
		},
		blockedMultipartFields: parseBlockedMultipartFields(`${prefix}BlockedMultipartFields`, routeOverrides),
		cache: routeOverrides
			? {
					mode: byId(`${prefix}CacheMode`).value,
					ttlSeconds: optionalNumberInput(`${prefix}CacheTtl`),
					maxObjectBytes: optionalNumberInput(`${prefix}CacheMaxObject`),
					extensions: parseCacheExtensions(`${prefix}CacheExtensions`, true),
				}
			: {
					mode: byId(`${prefix}CacheEnabled`).checked ? "enabled" : "disabled",
					ttlSeconds: Number(byId(`${prefix}CacheTtl`).value),
					maxObjectBytes: Number(byId(`${prefix}CacheMaxObject`).value),
					extensions: parseCacheExtensions(`${prefix}CacheExtensions`, false),
				},
		protection: routeOverrides
			? { mode: byId(`${prefix}ProtectionMode`).value, excludedRuleIds: parseRuleIds(`${prefix}ProtectionExcludedRules`) }
			: {
					mode: byId(`${prefix}ProtectionMode`).value,
					rulesetId: byId(`${prefix}ProtectionRuleset`).value,
					excludedRuleIds: parseRuleIds(`${prefix}ProtectionExcludedRules`),
				},
		banDurations: {
			low: routeOverrides ? optionalNumberInput(`${prefix}BanDurationLow`) : Number(byId(`${prefix}BanDurationLow`).value),
			medium: routeOverrides ? optionalNumberInput(`${prefix}BanDurationMedium`) : Number(byId(`${prefix}BanDurationMedium`).value),
			high: routeOverrides ? optionalNumberInput(`${prefix}BanDurationHigh`) : Number(byId(`${prefix}BanDurationHigh`).value),
			critical: routeOverrides ? optionalNumberInput(`${prefix}BanDurationCritical`) : Number(byId(`${prefix}BanDurationCritical`).value),
		},
		bandwidthLimit: routeOverrides
			? {
					enabled: byId(`${prefix}BandwidthLimitEnabled`).value === "" ? null : byId(`${prefix}BandwidthLimitEnabled`).value === "true",
					maxBytes: mibToBytes(optionalNumberInput(`${prefix}BandwidthLimitMaxMiB`)),
					windowSeconds: optionalNumberInput(`${prefix}BandwidthLimitWindowSeconds`),
					banSeconds: optionalNumberInput(`${prefix}BandwidthLimitBanSeconds`),
				}
			: {
					enabled: byId(`${prefix}BandwidthLimitEnabled`).checked,
					maxBytes: mibToBytes(Number(byId(`${prefix}BandwidthLimitMaxMiB`).value)),
					windowSeconds: Number(byId(`${prefix}BandwidthLimitWindowSeconds`).value),
					banSeconds: Number(byId(`${prefix}BandwidthLimitBanSeconds`).value),
				},
		speedLimit: Object.fromEntries(
			SPEED_LIMIT_FIELDS.map(([key, suffix]) => [
				key,
				routeOverrides ? optionalNumberInput(`${prefix}SpeedLimit${suffix}`) : Number(byId(`${prefix}SpeedLimit${suffix}`).value || 0),
			]),
		),
		bodyCapture: {
			mode: routeOverrides ? byId(`${prefix}BodyCaptureMode`).value : byId(`${prefix}BodyCaptureEnabled`).checked ? "enabled" : "disabled",
			maxRequestBytes: routeOverrides ? optionalNumberInput(`${prefix}BodyCaptureMaxRequest`) : Number(byId(`${prefix}BodyCaptureMaxRequest`).value),
			maxResponseBytes: routeOverrides ? optionalNumberInput(`${prefix}BodyCaptureMaxResponse`) : Number(byId(`${prefix}BodyCaptureMaxResponse`).value),
			expiresAt: parseDateTimeLocal(`${prefix}BodyCaptureExpiresAt`),
			contentTypes: parseBodyCaptureContentTypes(`${prefix}BodyCaptureContentTypes`, routeOverrides),
		},
		headerCapture: {
			mode: routeOverrides ? byId(`${prefix}HeaderCaptureMode`).value : byId(`${prefix}HeaderCaptureEnabled`).checked ? "enabled" : "disabled",
			redactAuthHeaders: routeOverrides
				? byId(`${prefix}HeaderCaptureRedactAuth`).value === ""
					? null
					: byId(`${prefix}HeaderCaptureRedactAuth`).value === "true"
				: byId(`${prefix}HeaderCaptureRedactAuth`).checked,
			redactedHeaders: parseHeaderCaptureRedactedHeaders(`${prefix}HeaderCaptureRedactedHeaders`, routeOverrides),
			expiresAt: parseDateTimeLocal(`${prefix}HeaderCaptureExpiresAt`),
		},
		cors: routeOverrides
			? {
					mode: byId(`${prefix}CorsMode`).value,
					allowedOrigins: parseCorsOrigins(`${prefix}CorsOrigins`, true),
					allowedMethods: parseCorsMethods(`${prefix}CorsMethods`, true),
					allowedHeaders: parseCorsHeaderNames(`${prefix}CorsHeaders`, true),
					exposedHeaders: parseCorsHeaderNames(`${prefix}CorsExposedHeaders`, true),
					allowCredentials: byId(`${prefix}CorsCredentials`).value === "" ? null : byId(`${prefix}CorsCredentials`).value === "true",
					maxAgeSeconds: optionalNumberInput(`${prefix}CorsMaxAge`),
				}
			: {
					mode: byId(`${prefix}CorsEnabled`).checked ? "enabled" : "disabled",
					allowedOrigins: parseCorsOrigins(`${prefix}CorsOrigins`, false),
					allowedMethods: parseCorsMethods(`${prefix}CorsMethods`, false),
					allowedHeaders: parseCorsHeaderNames(`${prefix}CorsHeaders`, false),
					exposedHeaders: parseCorsHeaderNames(`${prefix}CorsExposedHeaders`, false),
					allowCredentials: byId(`${prefix}CorsCredentials`).checked,
					maxAgeSeconds: Number(byId(`${prefix}CorsMaxAge`).value),
				},
		...(routeOverrides
			? {}
			: {
					hsts: {
						mode: byId(`${prefix}HstsEnabled`).checked ? "enabled" : "disabled",
						maxAgeSeconds: Number(byId(`${prefix}HstsMaxAge`).value),
						includeSubDomains: byId(`${prefix}HstsIncludeSubDomains`).checked,
						preload: byId(`${prefix}HstsPreload`).checked,
					},
				}),
	};
}

export function writeHttpPolicy(prefix, policy, routeOverrides) {
	const http = policy ?? {};
	byId(`${prefix}RequestHeadersSet`).value = formatHeaderAssignments(http.requestHeaders?.set);
	byId(`${prefix}RequestHeadersRemove`).value = formatHeaderNames(http.requestHeaders?.remove);
	byId(`${prefix}ResponseHeadersSet`).value = formatHeaderAssignments(http.responseHeaders?.set);
	byId(`${prefix}ResponseHeadersRemove`).value = formatHeaderNames(http.responseHeaders?.remove);
	for (const [suffix, key] of [
		["MaxBodyBytes", "maxBodyBytes"],
		["MaxRequestTargetBytes", "maxRequestTargetBytes"],
		["MaxHeaderBytes", "maxHeaderBytes"],
		["MaxHeaderCount", "maxHeaderCount"],
		["MaxInputFields", "maxInputFields"],
		["MaxMultipartParts", "maxMultipartParts"],
		["MaxInputNestingDepth", "maxInputNestingDepth"],
	]) {
		const value = http.limits?.[key];
		byId(`${prefix}${suffix}`).value = routeOverrides && (value === null || value === undefined) ? "" : String(value ?? 0);
	}
	byId(`${prefix}BlockedMultipartFields`).value = http.blockedMultipartFields?.join("\n") ?? "";
	const cache = http.cache ?? (routeOverrides ? { mode: "inherit", ttlSeconds: null, maxObjectBytes: null, extensions: null } : store.httpCacheDefaults);
	if (routeOverrides) byId(`${prefix}CacheMode`).value = cache.mode ?? "inherit";
	else byId(`${prefix}CacheEnabled`).checked = cache.mode === "enabled";
	byId(`${prefix}CacheTtl`).value = routeOverrides && cache.ttlSeconds == null ? "" : String(cache.ttlSeconds ?? store.httpCacheDefaults.ttlSeconds);
	byId(`${prefix}CacheMaxObject`).value =
		routeOverrides && cache.maxObjectBytes == null ? "" : String(cache.maxObjectBytes ?? store.httpCacheDefaults.maxObjectBytes);
	byId(`${prefix}CacheExtensions`).value = cache.extensions?.join(", ") ?? "";
	const protection =
		http.protection ?? (routeOverrides ? { mode: "inherit", excludedRuleIds: [] } : { mode: "monitor", rulesetId: "default", excludedRuleIds: [] });
	byId(`${prefix}ProtectionMode`).value = protection.mode ?? (routeOverrides ? "inherit" : "monitor");
	if (!routeOverrides) byId(`${prefix}ProtectionRuleset`).value = protection.rulesetId ?? "default";
	byId(`${prefix}ProtectionExcludedRules`).value = protection.excludedRuleIds?.join("\n") ?? "";
	const banDurations = http.banDurations ?? {};
	for (const [suffix, key] of [
		["BanDurationLow", "low"],
		["BanDurationMedium", "medium"],
		["BanDurationHigh", "high"],
		["BanDurationCritical", "critical"],
	]) {
		const value = banDurations[key];
		byId(`${prefix}${suffix}`).value = routeOverrides && (value === null || value === undefined) ? "" : String(value ?? DEFAULT_BAN_DURATIONS[key]);
	}
	const bandwidthLimit =
		http.bandwidthLimit ?? (routeOverrides ? { enabled: null, maxBytes: null, windowSeconds: null, banSeconds: null } : DEFAULT_BANDWIDTH_LIMIT);
	if (routeOverrides) {
		byId(`${prefix}BandwidthLimitEnabled`).value =
			bandwidthLimit.enabled === null || bandwidthLimit.enabled === undefined ? "" : String(bandwidthLimit.enabled);
	} else {
		byId(`${prefix}BandwidthLimitEnabled`).checked = !!bandwidthLimit.enabled;
	}
	byId(`${prefix}BandwidthLimitMaxMiB`).value =
		routeOverrides && bandwidthLimit.maxBytes == null ? "" : String(bytesToMib(bandwidthLimit.maxBytes ?? DEFAULT_BANDWIDTH_LIMIT.maxBytes));
	byId(`${prefix}BandwidthLimitWindowSeconds`).value =
		routeOverrides && bandwidthLimit.windowSeconds == null ? "" : String(bandwidthLimit.windowSeconds ?? DEFAULT_BANDWIDTH_LIMIT.windowSeconds);
	byId(`${prefix}BandwidthLimitBanSeconds`).value =
		routeOverrides && bandwidthLimit.banSeconds == null ? "" : String(bandwidthLimit.banSeconds ?? DEFAULT_BANDWIDTH_LIMIT.banSeconds);
	for (const [key, suffix] of SPEED_LIMIT_FIELDS) {
		const value = http.speedLimit?.[key];
		byId(`${prefix}SpeedLimit${suffix}`).value = value === null || value === undefined ? (routeOverrides ? "" : "0") : String(value);
	}
	const bodyCapture =
		http.bodyCapture ??
		(routeOverrides ? { mode: "inherit", maxRequestBytes: null, maxResponseBytes: null, expiresAt: null, contentTypes: null } : store.bodyCaptureDefaults);
	if (routeOverrides) byId(`${prefix}BodyCaptureMode`).value = bodyCapture.mode ?? "inherit";
	else byId(`${prefix}BodyCaptureEnabled`).checked = bodyCapture.mode === "enabled";
	byId(`${prefix}BodyCaptureMaxRequest`).value =
		routeOverrides && bodyCapture.maxRequestBytes == null ? "" : String(bodyCapture.maxRequestBytes ?? store.bodyCaptureDefaults.maxRequestBytes);
	byId(`${prefix}BodyCaptureMaxResponse`).value =
		routeOverrides && bodyCapture.maxResponseBytes == null ? "" : String(bodyCapture.maxResponseBytes ?? store.bodyCaptureDefaults.maxResponseBytes);
	byId(`${prefix}BodyCaptureExpiresAt`).value = bodyCapture.expiresAt == null ? "" : toDateTimeLocal(bodyCapture.expiresAt);
	byId(`${prefix}BodyCaptureContentTypes`).value =
		routeOverrides && bodyCapture.contentTypes == null ? "" : (bodyCapture.contentTypes ?? store.bodyCaptureDefaults.contentTypes).join(", ");
	const headerCapture =
		http.headerCapture ?? (routeOverrides ? { mode: "inherit", redactAuthHeaders: null, redactedHeaders: null, expiresAt: null } : store.headerCaptureDefaults);
	if (routeOverrides) byId(`${prefix}HeaderCaptureMode`).value = headerCapture.mode ?? "inherit";
	else byId(`${prefix}HeaderCaptureEnabled`).checked = headerCapture.mode === "enabled";
	if (routeOverrides) {
		byId(`${prefix}HeaderCaptureRedactAuth`).value =
			headerCapture.redactAuthHeaders === null || headerCapture.redactAuthHeaders === undefined ? "" : String(headerCapture.redactAuthHeaders);
	} else {
		byId(`${prefix}HeaderCaptureRedactAuth`).checked = headerCapture.redactAuthHeaders ?? store.headerCaptureDefaults.redactAuthHeaders;
	}
	byId(`${prefix}HeaderCaptureExpiresAt`).value = headerCapture.expiresAt == null ? "" : toDateTimeLocal(headerCapture.expiresAt);
	byId(`${prefix}HeaderCaptureRedactedHeaders`).value = (headerCapture.redactedHeaders ?? []).join(", ");
	const cors =
		http.cors ??
		(routeOverrides
			? { mode: "inherit", allowedOrigins: null, allowedMethods: null, allowedHeaders: null, exposedHeaders: null, allowCredentials: null, maxAgeSeconds: null }
			: DEFAULT_CORS);
	if (routeOverrides) byId(`${prefix}CorsMode`).value = cors.mode ?? "inherit";
	else byId(`${prefix}CorsEnabled`).checked = cors.mode === "enabled";
	byId(`${prefix}CorsOrigins`).value = (cors.allowedOrigins ?? (routeOverrides ? [] : DEFAULT_CORS.allowedOrigins)).join(", ");
	byId(`${prefix}CorsMethods`).value = (cors.allowedMethods ?? (routeOverrides ? [] : DEFAULT_CORS.allowedMethods)).join(", ");
	byId(`${prefix}CorsHeaders`).value = (cors.allowedHeaders ?? (routeOverrides ? [] : DEFAULT_CORS.allowedHeaders)).join(", ");
	byId(`${prefix}CorsExposedHeaders`).value = (cors.exposedHeaders ?? (routeOverrides ? [] : DEFAULT_CORS.exposedHeaders)).join(", ");
	if (routeOverrides) {
		byId(`${prefix}CorsCredentials`).value = cors.allowCredentials === null || cors.allowCredentials === undefined ? "" : String(cors.allowCredentials);
	} else {
		byId(`${prefix}CorsCredentials`).checked = cors.allowCredentials ?? DEFAULT_CORS.allowCredentials;
	}
	byId(`${prefix}CorsMaxAge`).value = routeOverrides && cors.maxAgeSeconds == null ? "" : String(cors.maxAgeSeconds ?? DEFAULT_CORS.maxAgeSeconds);
	if (!routeOverrides) {
		const hsts = http.hsts ?? DEFAULT_HSTS;
		byId(`${prefix}HstsEnabled`).checked = hsts.mode === "enabled";
		byId(`${prefix}HstsMaxAge`).value = String(hsts.maxAgeSeconds ?? DEFAULT_HSTS.maxAgeSeconds);
		byId(`${prefix}HstsIncludeSubDomains`).checked = hsts.includeSubDomains ?? DEFAULT_HSTS.includeSubDomains;
		byId(`${prefix}HstsPreload`).checked = hsts.preload ?? DEFAULT_HSTS.preload;
	}
	if (!routeOverrides) updateSiteHttpCacheControls();
	if (!routeOverrides) updateSiteHttpBodyCaptureControls();
	if (!routeOverrides) updateSiteHttpHeaderCaptureControls();
	if (!routeOverrides) updateSiteHttpCorsControls();
	if (!routeOverrides) updateSiteHttpHstsControls();
	if (!routeOverrides) updateSiteProtectionControls();
}

function updateSiteHttpCacheControls() {
	byId("siteHttpCacheSettings").classList.toggle("hidden", !byId("siteHttpCacheEnabled").checked);
}

function updateSiteHttpBodyCaptureControls() {
	byId("siteHttpBodyCaptureSettings").classList.toggle("hidden", !byId("siteHttpBodyCaptureEnabled").checked);
}

function updateSiteHttpHeaderCaptureControls() {
	byId("siteHttpHeaderCaptureSettings").classList.toggle("hidden", !byId("siteHttpHeaderCaptureEnabled").checked);
}

function updateSiteHttpCorsControls() {
	byId("siteHttpCorsSettings").classList.toggle("hidden", !byId("siteHttpCorsEnabled").checked);
	const wildcard = byId("siteHttpCorsOrigins")
		.value.split(/[\s,]+/u)
		.map((value) => value.trim())
		.includes("*");
	byId("siteHttpCorsCredentialsWarning").classList.toggle("hidden", !(wildcard && byId("siteHttpCorsCredentials").checked));
}

function updateSiteHttpHstsControls() {
	byId("siteHttpHstsSettings").classList.toggle("hidden", !byId("siteHttpHstsEnabled").checked);
	const maxAge = Number(byId("siteHttpHstsMaxAge").value) || 0;
	byId("siteHttpHstsMaxAgeDays").textContent = `About ${(maxAge / 86_400).toFixed(1)} days.`;
}

export function updateSiteProtectionControls() {
	const mode = byId("siteHttpProtectionMode").value;
	const badge = byId("siteProtectionModeBadge");
	badge.textContent = mode === "block" ? "Blocking" : mode === "monitor" ? "Monitor" : "Disabled";
	badge.className = `badge ${mode === "block" ? "bad" : mode === "monitor" ? "info" : "warn"}`;
	const selectedId = byId("siteHttpProtectionRuleset").value === "default" ? store.managedProtection.defaultRuleSetId : byId("siteHttpProtectionRuleset").value;
	const ruleSet = store.managedProtection.items.find((item) => item.id === selectedId);
	byId("siteProtectionRulesetHelp").textContent = ruleSet
		? `${ruleSet.title} ${ruleSet.version} - ${ruleSet.description}`
		: "The active default ruleset is loaded by BurrowGate.";
}

export function bindHttpPolicyActions() {
	byId("siteHttpCacheEnabled").addEventListener("change", updateSiteHttpCacheControls);
	byId("siteHttpBodyCaptureEnabled").addEventListener("change", updateSiteHttpBodyCaptureControls);
	byId("siteHttpHeaderCaptureEnabled").addEventListener("change", updateSiteHttpHeaderCaptureControls);
	byId("siteHttpCorsEnabled").addEventListener("change", updateSiteHttpCorsControls);
	byId("siteHttpCorsOrigins").addEventListener("input", updateSiteHttpCorsControls);
	byId("siteHttpCorsCredentials").addEventListener("change", updateSiteHttpCorsControls);
	byId("siteHttpHstsEnabled").addEventListener("change", updateSiteHttpHstsControls);
	byId("siteHttpHstsMaxAge").addEventListener("input", updateSiteHttpHstsControls);
	byId("siteHttpProtectionMode").addEventListener("change", updateSiteProtectionControls);
	byId("siteHttpProtectionRuleset").addEventListener("change", updateSiteProtectionControls);
	byId("siteHttpApplyPhpPreset").addEventListener("click", applyPhpHardeningPreset);
}

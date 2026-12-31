export const ADMIN_API = "/_burrowgate/api/admin";

export const mutationHeaders = { "x-burrowgate-admin": "1" };

export const DEFAULT_BAN_DURATIONS = { low: 0, medium: 600, high: 3600, critical: 86400 };

export const DEFAULT_BANDWIDTH_LIMIT = { enabled: false, maxBytes: 50 * 1024 * 1024, windowSeconds: 60, banSeconds: 3600 };

export const DEFAULT_CORS = {
	mode: "disabled",
	allowedOrigins: [],
	allowedMethods: ["GET", "HEAD", "POST"],
	allowedHeaders: ["content-type", "authorization"],
	exposedHeaders: [],
	allowCredentials: false,
	maxAgeSeconds: 86400,
};

export const DEFAULT_HSTS = { mode: "disabled", maxAgeSeconds: 15552000, includeSubDomains: false, preload: false };

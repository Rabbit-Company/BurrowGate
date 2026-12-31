export const ADMIN_API = "/_burrowgate/api/admin";

export const mutationHeaders = { "x-burrowgate-admin": "1" };

export const DEFAULT_BANDWIDTH_LIMIT = { enabled: false, maxBytes: 50 * 1024 * 1024, windowSeconds: 60, banSeconds: 3600 };

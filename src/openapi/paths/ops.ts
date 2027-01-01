import { SEARCH_PARAMETER_DESCRIPTION } from "./search.ts";
import { errorResponse, jsonBody, jsonResponse, ref, type OperationObject, type PathItemObject, type ResponseObject } from "../types.ts";

const gzipResponse = (description: string): ResponseObject => ({
	description,
	content: { "application/gzip": { schema: { type: "string", format: "binary" } } },
});

const haPaths: Record<string, PathItemObject> = {
	"/ha/status": {
		get: {
			summary: "Get the cluster status of this server",
			description:
				"Returns whether this server runs on its own or belongs to a cluster, its role, the current leader and every server of the cluster as this server sees it. A follower answers from its own view.",
			tags: ["HA cluster"],
			operationId: "getHaStatus",
			responses: {
				"200": jsonResponse("", ref("ClusterStatus")),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required."),
			},
		},
	},
	"/ha/identity": {
		put: {
			summary: "Update the name and address of this server",
			description:
				"Changes the name this server shows to the cluster and the HTTPS address the other servers reach it at. The other servers connect to the same host on the cluster port. A new name shows on the other servers after this server restarts.",
			tags: ["HA cluster"],
			operationId: "updateHaIdentity",
			requestBody: jsonBody({
				type: "object",
				required: ["selfAdminUrl"],
				properties: {
					nodeName: { type: "string" },
					selfAdminUrl: { type: "string", description: "The HTTPS address of this dashboard as the other servers reach it." },
				},
			}),
			responses: {
				"200": jsonResponse("", { type: "object", required: ["ok"], properties: { ok: { type: "boolean", const: true } } }),
				"400": errorResponse("selfAdminUrl is missing or is not a full HTTPS address."),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required, or CSRF validation failed."),
			},
		},
	},
	"/ha/join": {
		post: {
			summary: "Join a cluster",
			description:
				"Uses a join code from the leader (see POST .../ha/join-code) and makes this server a follower. The sites, rules, users and sessions of this server are replaced with those of the cluster, so the session that made the request ends. The server does not restart.",
			tags: ["HA cluster"],
			operationId: "joinHaCluster",
			requestBody: jsonBody({
				type: "object",
				required: ["joinCode", "selfAdminUrl"],
				properties: {
					joinCode: { type: "string", description: "One-time code from POST .../ha/join-code on the leader." },
					selfAdminUrl: { type: "string", description: "The HTTPS address of this dashboard as the other servers reach it." },
					nodeName: { type: "string" },
				},
			}),
			responses: {
				"200": jsonResponse("Joined. Sign in again with an account of the cluster.", {
					type: "object",
					required: ["ok", "signedOut"],
					properties: { ok: { type: "boolean", const: true }, signedOut: { type: "boolean", const: true } },
				}),
				"400": errorResponse(
					"Missing joinCode or selfAdminUrl, an invalid or expired join code, a master key that differs from the cluster, a database other than SQLite, or the cluster could not be reached.",
				),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required, or CSRF validation failed."),
			},
		},
	},
	"/ha/leave": {
		post: {
			summary: "Leave the cluster",
			description:
				"Takes this server out of its cluster. It keeps the settings it has at that moment and runs on its own from then on. A leader hands the lead to another server first. The server does not restart.",
			tags: ["HA cluster"],
			operationId: "leaveHaCluster",
			responses: {
				"200": jsonResponse("Left the cluster.", { type: "object", required: ["ok"], properties: { ok: { type: "boolean", const: true } } }),
				"400": errorResponse("This server does not belong to a cluster, or it leads and no other server could take over."),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required, or CSRF validation failed."),
			},
		},
	},
	"/ha/join-code": {
		post: {
			summary: "Create a one-time join code",
			description:
				"Creates a code another server uses with POST .../ha/join. A server that runs on its own starts a cluster of one first. A request received on a follower is handed to the leader. The code works once and expires after 15 minutes.",
			tags: ["HA cluster"],
			operationId: "createHaJoinCode",
			responses: {
				"200": jsonResponse("", { type: "object", required: ["joinCode"], properties: { joinCode: { type: "string" } } }),
				"400": errorResponse("This server has no address saved, or it uses a database other than SQLite."),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required, or CSRF validation failed."),
				"503": errorResponse("No leader can be reached right now."),
			},
		},
	},
	"/ha/take-over": {
		post: {
			summary: "Make this server the leader without the agreement of the others",
			description:
				"For a follower whose leader is gone for good. Changes the old leader saved after it lost contact are lost, and the old leader has to leave and join again before it returns. With three or more servers a new leader is chosen without this call.",
			tags: ["HA cluster"],
			operationId: "takeOverHaCluster",
			responses: {
				"200": jsonResponse("", { type: "object", required: ["ok"], properties: { ok: { type: "boolean", const: true } } }),
				"400": errorResponse("This server does not belong to a cluster."),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required, or CSRF validation failed."),
			},
		},
	},
	"/ha/promote/{nodeId}": {
		post: {
			summary: "Hand the lead to another server",
			description: "Makes the named server the leader. A request received on a follower is handed to the leader. No server restarts.",
			tags: ["HA cluster"],
			operationId: "promoteHaNode",
			parameters: [{ name: "nodeId", in: "path", required: true, schema: { type: "string" } }],
			responses: {
				"200": jsonResponse("", { type: "object", required: ["ok"], properties: { ok: { type: "boolean", const: true } } }),
				"400": errorResponse("The named server is not connected or could not take over."),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required, or CSRF validation failed."),
				"503": errorResponse("No leader can be reached right now."),
			},
		},
	},
	"/ha/nodes/{nodeId}": {
		delete: {
			summary: "Remove a server from the cluster",
			description:
				"Takes the named server out of the cluster. A request received on a follower is handed to the leader. Use POST .../ha/leave on that server before it joins again.",
			tags: ["HA cluster"],
			operationId: "forgetHaNode",
			parameters: [{ name: "nodeId", in: "path", required: true, schema: { type: "string" } }],
			responses: {
				"200": jsonResponse("", { type: "object", required: ["ok"], properties: { ok: { type: "boolean", const: true } } }),
				"400": errorResponse("Unable to remove the server."),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required, or CSRF validation failed."),
				"503": errorResponse("No leader can be reached right now."),
			},
		},
	},
};

const hostPaths: Record<string, PathItemObject> = {
	"/host/current": {
		get: {
			summary: "Get the current host resource snapshot",
			description:
				"CPU, memory, disk, and network usage for the host (or container/cgroup) BurrowGate is running in, plus the latest outbound-connectivity check results.",
			tags: ["Host monitoring"],
			operationId: "getHostCurrent",
			responses: {
				"200": jsonResponse("", ref("HostSnapshot")),
				"401": errorResponse("Not signed in."),
			},
		},
	},
};

const logQueryOperation: OperationObject = {
	summary: "Query stored log entries",
	description:
		"Reads BurrowGate's own on-disk NDJSON log files (only entries within the still-uncompressed retention window are searchable). Returns one page of matching entries plus a per-bucket count series across the full range, for rendering a histogram.",
	tags: ["Logging"],
	operationId: "queryLogs",
	parameters: [
		{ name: "from", in: "query", required: true, description: "Unix milliseconds, range start.", schema: { type: "integer" } },
		{ name: "to", in: "query", required: true, description: "Unix milliseconds, range end. The range cannot exceed 366 days.", schema: { type: "integer" } },
		{ name: "search", in: "query", description: SEARCH_PARAMETER_DESCRIPTION, schema: { type: "string" } },
		{
			name: "level",
			in: "query",
			description: "Restrict to a single level. Omit (or leave blank) for every level.",
			schema: { type: "string", enum: ["error", "warn", "audit", "info", "http", "debug", "verbose", "silly"] },
		},
		{ name: "page", in: "query", description: "1-based. Default 1.", schema: { type: "integer", minimum: 1, maximum: 200 } },
		{ name: "pageSize", in: "query", description: "Default 50.", schema: { type: "integer", minimum: 10, maximum: 200 } },
	],
	responses: {
		"200": jsonResponse("", ref("LogQueryResult")),
		"400": errorResponse("Invalid or missing from/to, or a range exceeding 366 days."),
		"401": errorResponse("Not signed in."),
	},
};

const opsPathsSource: Record<string, PathItemObject> = {
	...haPaths,
	...hostPaths,
	"/logs/settings": {
		get: {
			summary: "Get file-logging settings",
			tags: ["Logging"],
			operationId: "getLogSettings",
			responses: {
				"200": jsonResponse("", {
					allOf: [ref("LogSettings")],
					type: "object",
					required: ["directory", "canManage"],
					properties: {
						directory: { type: "string", description: "Absolute path logs are written under." },
						canManage: { type: "boolean", description: "Whether the caller may change these settings (administrator only)." },
					},
				}),
				"401": errorResponse("Not signed in."),
			},
		},
		put: {
			summary: "Update file-logging settings",
			description: "Administrator only. Fields are merged onto the current settings; omitted fields keep their existing value.",
			tags: ["Logging"],
			operationId: "updateLogSettings",
			requestBody: jsonBody(ref("LogSettingsInput")),
			responses: {
				"200": jsonResponse("", ref("LogSettings")),
				"400": errorResponse("Invalid settings (e.g. compressAfterDays not less than retentionDays, or an out-of-range value)."),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required."),
			},
		},
	},
	"/logs": { get: logQueryOperation },
	"/logs/archives": {
		get: {
			summary: "List compressed log archives",
			tags: ["Logging"],
			operationId: "listLogArchives",
			responses: {
				"200": jsonResponse("", {
					type: "object",
					required: ["items", "canManage"],
					properties: {
						items: { type: "array", items: ref("LogArchive") },
						canManage: { type: "boolean", description: "Whether the caller may delete archives (administrator only)." },
					},
				}),
				"401": errorResponse("Not signed in."),
			},
		},
	},
	"/logs/archives/{name}": {
		get: {
			summary: "Download a compressed log archive",
			description: "Returns the raw gzip file (`application/gzip`), not JSON.",
			tags: ["Logging"],
			operationId: "downloadLogArchive",
			parameters: [{ name: "name", in: "path", required: true, description: "Archive filename, e.g. 2026-08-30.txt.gz.", schema: { type: "string" } }],
			responses: {
				"200": gzipResponse("The gzip-compressed daily log file."),
				"401": errorResponse("Not signed in."),
				"404": errorResponse("No archive with this name."),
			},
		},
		delete: {
			summary: "Delete a compressed log archive",
			description: "Administrator only.",
			tags: ["Logging"],
			operationId: "deleteLogArchive",
			parameters: [{ name: "name", in: "path", required: true, schema: { type: "string" } }],
			responses: {
				"200": jsonResponse("", { type: "object", required: ["ok"], properties: { ok: { type: "boolean", const: true } } }),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required."),
				"404": errorResponse("No archive with this name."),
			},
		},
	},
};

export const opsPaths: Record<string, PathItemObject> = opsPathsSource;

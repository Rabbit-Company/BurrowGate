import { errorResponse, jsonBody, jsonResponse, type JsonSchema, type PathItemObject } from "../types.ts";

const TAG = ["Site migration"];
/** Writes need a signed-in administrator: a full-access API token is refused, because sending or importing re-asks for the password and second factor. */
const SESSION_ONLY: readonly Record<string, readonly string[]>[] = [{ AdminSession: [] }, { AdminSessionHttp: [] }];
const ID_PARAMETER = [{ name: "id", in: "path" as const, required: true, schema: { type: "string" } as JsonSchema }];

const CONFIRMATION_PROPERTIES = {
	password: { type: "string", description: "The signed-in administrator's password." },
	totpCode: { type: "string", description: "A current two-factor code. Either this or recoveryCode is required." },
	recoveryCode: { type: "string", description: "An unused recovery code, consumed on success." },
} as const;

const MIGRATION_REQUEST: JsonSchema = {
	type: "object",
	required: ["id", "receiveUrl", "createdBy", "createdAt", "expiresAt", "state"],
	properties: {
		id: { type: "string" },
		receiveUrl: { type: "string" },
		createdBy: { type: "string" },
		createdAt: { type: "integer" },
		expiresAt: { type: "integer" },
		state: { type: "string", enum: ["active", "used", "revoked", "expired"] },
	},
};

const SITE_SUMMARY: JsonSchema = {
	type: "object",
	required: ["id", "name", "publicHost"],
	properties: { id: { type: "string" }, name: { type: "string" }, publicHost: { type: "string" } },
};

const MIGRATION_OFFER: JsonSchema = {
	type: "object",
	required: ["id", "sourceName", "sourceVersion", "sourceIp", "fromFile", "status", "receivedAt", "expiresAt", "bytes", "fingerprint", "manifest"],
	properties: {
		id: { type: "string" },
		sourceName: { type: "string" },
		sourceVersion: { type: "string" },
		sourceIp: { type: "string" },
		fromFile: { type: "boolean", description: "True when the offer was read from an export file instead of being sent with a migration code." },
		status: { type: "string", enum: ["pending", "importing", "imported", "rejected", "expired", "failed"] },
		receivedAt: { type: "integer" },
		expiresAt: { type: "integer" },
		bytes: { type: "integer" },
		fingerprint: { type: "string", description: "Compare with the fingerprint the sending administrator was shown before accepting." },
		decidedBy: { type: ["string", "null"] },
		decidedAt: { type: ["integer", "null"] },
		manifest: {
			type: "object",
			description: "What arrived: the sites with row counts, the shared DNS providers and access users, and any conflicts that block the import.",
			properties: {
				conflicts: { type: "array", items: { type: "string" } },
				warnings: { type: "array", items: { type: "string" } },
			},
		},
		result: { type: ["object", "null"], description: "The import's outcome, or the error of the last failed attempt." },
	},
};

export const siteMigrationPaths: Record<string, PathItemObject> = {
	"/site-migrations": {
		get: {
			summary: "List migration codes, offers that arrived, and the sites that can be sent",
			description: "Administrator only. Served by the HA primary, where migrations are kept.",
			tags: TAG,
			operationId: "listSiteMigrations",
			responses: {
				"200": jsonResponse("", {
					type: "object",
					required: ["requests", "offers", "sites"],
					properties: {
						requests: { type: "array", items: MIGRATION_REQUEST },
						offers: { type: "array", items: MIGRATION_OFFER },
						sites: { type: "array", items: SITE_SUMMARY },
					},
				}),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required."),
			},
		},
	},
	"/site-migrations/requests": {
		post: {
			summary: "Create a code that lets another BurrowGate send sites here",
			description:
				"Administrator only. The code is valid for 15 minutes and for a single delivery, and is returned only in this response. It holds the public key the sites are encrypted to and a secret that authenticates the delivery.",
			tags: TAG,
			operationId: "createSiteMigrationRequest",
			security: SESSION_ONLY,
			requestBody: jsonBody({
				type: "object",
				required: ["receiveUrl"],
				properties: { receiveUrl: { type: "string", description: "The https:// origin the sending instance reaches this one at." } },
			}),
			responses: {
				"201": jsonResponse("", { type: "object", required: ["code", "request"], properties: { code: { type: "string" }, request: MIGRATION_REQUEST } }),
				"400": errorResponse("The address is not an https:// origin."),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required, CSRF validation failed, or an API token was used."),
			},
		},
	},
	"/site-migrations/requests/{id}": {
		delete: {
			summary: "Revoke an unused migration code",
			description: "Administrator only.",
			tags: TAG,
			operationId: "revokeSiteMigrationRequest",
			security: SESSION_ONLY,
			parameters: ID_PARAMETER,
			responses: {
				"200": jsonResponse("", { type: "object", required: ["ok"], properties: { ok: { type: "boolean", const: true } } }),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required, CSRF validation failed, or an API token was used."),
				"404": errorResponse("No active migration code with this ID."),
			},
		},
	},
	"/site-migrations/send": {
		post: {
			summary: "Send sites to another BurrowGate",
			description:
				"Administrator only, re-confirmed with the password and a second factor. Exports the sites, encrypts them for the instance that issued the code and delivers them there, where they wait for an administrator to accept them. Nothing changes on this instance.",
			tags: TAG,
			operationId: "sendSiteMigration",
			security: SESSION_ONLY,
			requestBody: jsonBody({
				type: "object",
				required: ["migrationCode", "siteIds", "password"],
				properties: {
					migrationCode: { type: "string" },
					siteIds: { type: "array", items: { type: "string" }, minItems: 1, maxItems: 50 },
					includeHistory: { type: "boolean", description: "Also send request events, bandwidth, origin latency and certificate events." },
					...CONFIRMATION_PROPERTIES,
				},
			}),
			responses: {
				"200": jsonResponse("", {
					type: "object",
					required: ["offerId", "destination", "fingerprint", "sites", "bytes", "historyRows"],
					properties: {
						offerId: { type: "string" },
						destination: { type: "string" },
						fingerprint: { type: "string", description: "Give it to the receiving administrator, who should accept only if theirs matches." },
						sites: { type: "array", items: SITE_SUMMARY },
						bytes: { type: "integer" },
						historyRows: { type: "integer" },
					},
				}),
				"400": errorResponse("Invalid code or site list, or the receiving instance refused the delivery."),
				"401": errorResponse("Not signed in, or the password or second factor is wrong."),
				"403": errorResponse("Administrator access required, CSRF validation failed, an API token was used, or the account has no second factor."),
				"413": errorResponse("Too large to send at once."),
				"429": errorResponse("Too many failed confirmations."),
				"502": errorResponse("The receiving instance could not be reached or failed."),
			},
		},
	},
	"/site-migrations/export-file": {
		post: {
			summary: "Export sites to a passphrase-protected file",
			description:
				"Administrator only, re-confirmed with the password and a second factor. The file holds what a migration sends: the sites with the same IDs, their certificates with private keys, their secrets, the DNS providers and access users they use, and optionally their traffic history. It is encrypted with AES-256-GCM under a key derived from the passphrase with scrypt, and it is returned in the response without being stored on the server. Nothing changes on this instance.",
			tags: TAG,
			operationId: "exportSitesToFile",
			security: SESSION_ONLY,
			requestBody: jsonBody({
				type: "object",
				required: ["siteIds", "passphrase", "password"],
				properties: {
					siteIds: { type: "array", items: { type: "string" }, minItems: 1, maxItems: 50 },
					includeHistory: { type: "boolean", description: "Also export request events, bandwidth, origin latency and certificate events." },
					passphrase: { type: "string", minLength: 12, description: "Needed again to import the file. BurrowGate does not keep it." },
					...CONFIRMATION_PROPERTIES,
				},
			}),
			responses: {
				"200": {
					description:
						"The export file. The x-burrowgate-export-fingerprint header holds the fingerprint that the importing instance shows for the same file, and x-burrowgate-export-history-rows the number of history rows in it.",
					content: { "application/octet-stream": { schema: { type: "string", contentEncoding: "binary" } as JsonSchema } },
				},
				"400": errorResponse("Invalid site list, or the passphrase is shorter than 12 characters."),
				"401": errorResponse("Not signed in, or the password or second factor is wrong."),
				"403": errorResponse("Administrator access required, CSRF validation failed, an API token was used, or the account has no second factor."),
				"404": errorResponse("A site in the list does not exist."),
				"413": errorResponse("Too large for one file."),
				"429": errorResponse("Too many failed confirmations, or another file export or import is still running."),
			},
		},
	},
	"/site-migrations/import-file": {
		post: {
			summary: "Read an export file into an offer",
			description:
				"Administrator only. Decrypts and checks the file and keeps it as an offer, exactly like sites that another BurrowGate sent. Nothing is imported until the offer is accepted, which asks for the password and a second factor.",
			tags: TAG,
			operationId: "importSitesFromFile",
			security: SESSION_ONLY,
			requestBody: {
				required: true,
				content: {
					"multipart/form-data": {
						schema: {
							type: "object",
							required: ["file", "passphrase"],
							properties: { file: { type: "string", contentEncoding: "binary" } as JsonSchema, passphrase: { type: "string" } },
						},
					},
				},
			},
			responses: {
				"201": jsonResponse("", { type: "object", required: ["offer"], properties: { offer: MIGRATION_OFFER } }),
				"400": errorResponse("Not an export file, a wrong passphrase, a damaged file, or rows that may not be imported."),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required, CSRF validation failed, or an API token was used."),
				"409": errorResponse("This server does not lead its cluster."),
				"411": errorResponse("The upload does not state its size."),
				"413": errorResponse("The file is too large."),
				"429": errorResponse("Another file export or import is still running."),
			},
		},
	},
	"/site-migrations/incoming": {
		post: {
			summary: "Receive sites from another BurrowGate",
			description:
				"Called by the sending BurrowGate, not by people. Authenticated by the migration code: the `x-burrowgate-migration-request` header names the code and `Authorization: BurrowGate-Migration <proof>` proves the sender holds it. The body is the encrypted bundle. It is stored, still encrypted, until an administrator accepts or rejects it.",
			tags: TAG,
			operationId: "receiveSiteMigration",
			security: [],
			requestBody: { required: true, content: { "application/octet-stream": { schema: { type: "string", contentEncoding: "binary" } as JsonSchema } } },
			responses: {
				"202": jsonResponse("", {
					type: "object",
					required: ["offerId", "status", "sites"],
					properties: { offerId: { type: "string" }, status: { type: "string" }, sites: { type: "integer" } },
				}),
				"400": errorResponse("The bundle is malformed or contains rows it may not."),
				"401": errorResponse("The code is not valid: unknown, used, revoked, expired, or the proof is wrong."),
				"413": errorResponse("The bundle is too large."),
				"429": errorResponse("Too many deliveries."),
			},
		},
	},
	"/site-migrations/offers/{id}/accept": {
		post: {
			summary: "Import sites that arrived from another BurrowGate",
			description:
				"Administrator only, re-confirmed with the password and a second factor. Refused while the offer has conflicts, for example a hostname or ID that already exists here. Existing sites are never changed. The configuration is imported in one transaction, then the traffic history.",
			tags: TAG,
			operationId: "acceptSiteMigration",
			security: SESSION_ONLY,
			parameters: ID_PARAMETER,
			requestBody: jsonBody({ type: "object", required: ["password"], properties: CONFIRMATION_PROPERTIES }),
			responses: {
				"200": jsonResponse("", {
					type: "object",
					required: ["sites", "historyImported", "historyErrors"],
					properties: {
						sites: { type: "array", items: SITE_SUMMARY },
						historyImported: { type: "object", additionalProperties: { type: "integer" } },
						historyErrors: { type: "array", items: { type: "string" } },
					},
				}),
				"401": errorResponse("Not signed in, or the password or second factor is wrong."),
				"403": errorResponse("Administrator access required, CSRF validation failed, an API token was used, or the account has no second factor."),
				"404": errorResponse("No offer with this ID."),
				"409": errorResponse("The offer has conflicts, or was already accepted, rejected or expired."),
				"429": errorResponse("Too many failed confirmations."),
			},
		},
	},
	"/site-migrations/offers/{id}/reject": {
		post: {
			summary: "Reject sites that arrived from another BurrowGate",
			description: "Administrator only. Deletes what arrived.",
			tags: TAG,
			operationId: "rejectSiteMigration",
			security: SESSION_ONLY,
			parameters: ID_PARAMETER,
			responses: {
				"200": jsonResponse("", { type: "object", required: ["ok"], properties: { ok: { type: "boolean", const: true } } }),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required, CSRF validation failed, or an API token was used."),
				"404": errorResponse("No offer with this ID."),
				"409": errorResponse("The offer was already decided or expired."),
			},
		},
	},
};

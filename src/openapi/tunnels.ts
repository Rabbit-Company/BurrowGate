import { errorResponse, jsonBody, jsonResponse, ref, type JsonSchema, type PathItemObject } from "./types.ts";

const idParameter = [{ name: "id", in: "path" as const, required: true, schema: { type: "string" as const } }];

const encryption: JsonSchema = {
	type: "object",
	required: ["version", "cipher", "keyExchange", "postQuantum"],
	properties: {
		version: { type: ["string", "null"], description: "Always TLSv1.3 on an accepted connection." },
		cipher: { type: ["string", "null"], description: "The negotiated cipher suite, such as TLS_AES_128_GCM_SHA256." },
		keyExchange: { type: ["string", "null"], description: "The negotiated key exchange group as the agent reports it, such as X25519MLKEM768." },
		postQuantum: { type: "boolean", description: "Whether the key exchange group is a post-quantum hybrid." },
	},
};

export const tunnelSchemas: Record<string, JsonSchema> = {
	TunnelSpeedTest: {
		type: "object",
		description: "The result of one speed test. Speeds are measured with the same encryption real traffic uses and ignore speed limits.",
		required: ["testedAt", "seconds", "latencyMs", "jitterMs", "toHomeBps", "fromHomeBps", "udp", "encryption"],
		properties: {
			testedAt: { type: "integer", description: "Unix time in milliseconds." },
			seconds: { type: "integer", description: "How long each direction was measured." },
			latencyMs: { type: ["number", "null"] },
			jitterMs: { type: ["number", "null"] },
			toHomeBps: { type: ["number", "null"], description: "Measured speed towards the agent in bits per second." },
			fromHomeBps: { type: ["number", "null"], description: "Measured speed from the agent in bits per second." },
			udp: {
				type: "object",
				required: ["reachable", "lossPercent", "latencyMs", "jitterMs"],
				properties: {
					reachable: { type: "boolean", description: "False when the agent cannot reach the tunnel port over UDP and UDP streams fall back to TCP." },
					lossPercent: { type: ["number", "null"] },
					latencyMs: { type: ["number", "null"] },
					jitterMs: { type: ["number", "null"] },
				},
			},
			encryption,
		},
	},
	TunnelStatus: {
		type: "object",
		description: "Live state of a tunnel on the server that answers the request. Each server in a cluster reports its own connection.",
		required: [
			"tunnelId",
			"connected",
			"connectedAt",
			"lastConnectedAt",
			"lastDisconnectedAt",
			"lastDisconnectReason",
			"connects",
			"remoteAddress",
			"agent",
			"latencyMs",
			"udp",
			"encryption",
			"activeConnections",
			"idleConnections",
			"udpFlows",
			"toHomeBps",
			"fromHomeBps",
			"droppedDatagrams",
			"servers",
			"rateHistory",
			"testing",
		],
		properties: {
			tunnelId: { type: "string" },
			connected: { type: "boolean" },
			connectedAt: { type: ["integer", "null"] },
			lastConnectedAt: { type: ["integer", "null"] },
			lastDisconnectedAt: { type: ["integer", "null"] },
			lastDisconnectReason: { type: ["string", "null"] },
			connects: { type: "integer", description: "Connections since this server started." },
			remoteAddress: { type: ["string", "null"], description: "The address the agent connects from." },
			agent: {
				type: ["object", "null"],
				properties: {
					version: { type: ["string", "null"] },
					hostname: { type: ["string", "null"] },
					platform: { type: ["string", "null"] },
				},
			},
			latencyMs: { type: ["number", "null"] },
			udp: {
				type: "object",
				required: ["path", "lossPercent", "latencyMs"],
				properties: {
					path: { type: "string", enum: ["direct", "fallback", "unknown"], description: "direct is encrypted UDP, fallback is the TCP control connection." },
					lossPercent: { type: ["number", "null"] },
					latencyMs: { type: ["number", "null"] },
				},
			},
			encryption: { anyOf: [encryption, { type: "null" }] },
			activeConnections: { type: "integer" },
			idleConnections: { type: "integer", description: "Spare connections the agent keeps open for the next visitor." },
			udpFlows: { type: "integer" },
			toHomeBps: { type: "number", description: "Current speed towards the agent in bits per second." },
			fromHomeBps: { type: "number", description: "Current speed from the agent in bits per second." },
			droppedDatagrams: { type: "integer", description: "UDP packets dropped by a speed limit since this server started." },
			servers: { type: "array", items: { type: "string" }, description: "Server addresses the agent reports it is connected to." },
			rateHistory: {
				type: "array",
				description: "One entry per second for the last minute, each holding bits per second towards the agent and from the agent.",
				items: { type: "array", items: { type: "number" }, minItems: 2, maxItems: 2 },
			},
			testing: { type: "boolean", description: "Whether a speed test is running." },
		},
	},
	TunnelListener: {
		type: "object",
		required: ["port", "listening", "error"],
		properties: {
			port: { type: "integer", description: "The TCP and UDP port agents connect to." },
			listening: { type: "boolean", description: "The port is open only while at least one tunnel is enabled." },
			error: { type: ["string", "null"], description: "Why the port could not be opened, when it could not." },
		},
	},
	Tunnel: {
		type: "object",
		required: ["id", "name", "enabled", "addresses", "toHomeMbps", "fromHomeMbps", "speedTest", "createdAt", "updatedAt"],
		properties: {
			id: { type: "string" },
			name: { type: "string", maxLength: 255 },
			enabled: { type: "boolean" },
			addresses: { type: "array", items: { type: "string" }, description: "Where the agent finds BurrowGate, as host:port." },
			toHomeMbps: { type: "number", description: "Speed limit for the whole tunnel towards the agent in Mbit/s. 0 means no limit." },
			fromHomeMbps: { type: "number", description: "Speed limit for the whole tunnel from the agent in Mbit/s. 0 means no limit." },
			speedTest: { anyOf: [ref("TunnelSpeedTest"), { type: "null" }], description: "The last speed test this server ran." },
			createdAt: { type: "integer" },
			updatedAt: { type: "integer" },
		},
	},
	TunnelUsedBy: {
		type: "object",
		required: ["origins", "streams"],
		properties: {
			origins: {
				type: "array",
				items: {
					type: "object",
					required: ["id", "name", "siteId", "siteName", "url", "toHomeMbps", "fromHomeMbps"],
					properties: {
						id: { type: "string" },
						name: { type: "string" },
						siteId: { type: "string" },
						siteName: { type: "string" },
						url: { type: ["string", "null"] },
						toHomeMbps: { type: "number" },
						fromHomeMbps: { type: "number" },
					},
				},
			},
			streams: {
				type: "array",
				items: {
					type: "object",
					required: ["id", "name", "incomingPort", "target", "toHomeMbps", "fromHomeMbps"],
					properties: {
						id: { type: "string" },
						name: { type: "string" },
						incomingPort: { type: "integer" },
						target: { type: "string" },
						toHomeMbps: { type: "number" },
						fromHomeMbps: { type: "number" },
					},
				},
			},
		},
	},
	TunnelDetail: {
		allOf: [ref("Tunnel"), { type: "object", required: ["status", "usedBy"], properties: { status: ref("TunnelStatus"), usedBy: ref("TunnelUsedBy") } }],
	},
	TunnelSummary: {
		allOf: [
			ref("Tunnel"),
			{
				type: "object",
				required: ["status", "usage24h", "usedBy"],
				properties: {
					status: ref("TunnelStatus"),
					usage24h: {
						type: "object",
						required: ["toHomeBytes", "fromHomeBytes"],
						properties: { toHomeBytes: { type: "integer" }, fromHomeBytes: { type: "integer" } },
					},
					usedBy: {
						type: "object",
						required: ["origins", "streams"],
						properties: { origins: { type: "integer" }, streams: { type: "integer" } },
					},
				},
			},
		],
	},
	TunnelInput: {
		type: "object",
		description: "Every field is optional on update and keeps its stored value when left out. name and addresses are required on create.",
		properties: {
			name: { type: "string", maxLength: 255 },
			enabled: { type: "boolean", default: true, description: "A disabled tunnel refuses its agent." },
			addresses: {
				description:
					"Where the agent finds BurrowGate. A list, or one string with addresses separated by line breaks, spaces or commas. The tunnel port is added when an address has none. At least one and at most 16. Required on create.",
				anyOf: [{ type: "array", items: { type: "string" }, maxItems: 16 }, { type: "string" }],
			},
			toHomeMbps: { type: "number", minimum: 0, maximum: 100_000, default: 0, description: "From 0.1 up. 0 means no limit." },
			fromHomeMbps: { type: "number", minimum: 0, maximum: 100_000, default: 0, description: "From 0.1 up. 0 means no limit." },
		},
	},
	TunnelUsage: {
		type: "object",
		description: "Traffic and link history as the answering server recorded it. Each server in a cluster keeps its own history.",
		required: ["range", "since", "until", "bucketMs", "totals", "points", "routes"],
		properties: {
			range: { type: "string", enum: ["1h", "24h", "7d", "30d"] },
			since: { type: "integer" },
			until: { type: "integer" },
			bucketMs: { type: "integer", description: "The width of each point in milliseconds." },
			totals: {
				type: "object",
				required: ["toHomeBytes", "fromHomeBytes", "disconnects"],
				properties: { toHomeBytes: { type: "integer" }, fromHomeBytes: { type: "integer" }, disconnects: { type: "integer" } },
			},
			points: {
				type: "array",
				items: {
					type: "object",
					required: ["at", "toHomeBytes", "fromHomeBytes", "toHomeBps", "fromHomeBps", "latencyMs", "lossPercent", "disconnects"],
					properties: {
						at: { type: "integer" },
						toHomeBytes: { type: "integer" },
						fromHomeBytes: { type: "integer" },
						toHomeBps: { type: "number", description: "Average speed over the point." },
						fromHomeBps: { type: "number", description: "Average speed over the point." },
						latencyMs: { type: ["number", "null"] },
						lossPercent: { type: ["number", "null"], description: "UDP packet loss." },
						disconnects: { type: "integer" },
					},
				},
			},
			routes: {
				type: "array",
				description: "Traffic per origin and stream in the range.",
				items: {
					type: "object",
					required: ["key", "toHomeBytes", "fromHomeBytes", "tcpBytes", "udpBytes", "label", "kind"],
					properties: {
						key: { type: "string", description: "origin:<id> or stream:<id>." },
						toHomeBytes: { type: "integer" },
						fromHomeBytes: { type: "integer" },
						tcpBytes: { type: "integer" },
						udpBytes: { type: "integer" },
						label: { type: "string" },
						kind: { type: "string", enum: ["origin", "stream"] },
					},
				},
			},
		},
	},
};

const tokenResponse: JsonSchema = {
	type: "object",
	required: ["tunnel", "token"],
	properties: {
		tunnel: ref("TunnelDetail"),
		token: { type: "string", description: "The agent's join token. Returned only here. BurrowGate stores a hash of its secret." },
	},
};

export const tunnelPaths: Record<string, PathItemObject> = {
	"/tunnels/options": {
		get: {
			summary: "List tunnels for a picker",
			description: "Any signed-in user. Returns only what a tunnel picker in the origin and stream forms needs.",
			tags: ["Tunnels"],
			operationId: "listTunnelOptions",
			responses: {
				"200": jsonResponse("", {
					type: "object",
					required: ["items"],
					properties: {
						items: {
							type: "array",
							items: {
								type: "object",
								required: ["id", "name", "enabled", "connected"],
								properties: { id: { type: "string" }, name: { type: "string" }, enabled: { type: "boolean" }, connected: { type: "boolean" } },
							},
						},
					},
				}),
				"401": errorResponse("Not signed in."),
			},
		},
	},
	"/tunnels": {
		get: {
			summary: "List tunnels",
			description: "Administrator only. Live state and the last 24 hours of traffic come from the server that answers.",
			tags: ["Tunnels"],
			operationId: "listTunnels",
			responses: {
				"200": jsonResponse("", {
					type: "object",
					required: ["items", "listener"],
					properties: { items: { type: "array", items: ref("TunnelSummary") }, listener: ref("TunnelListener") },
				}),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required."),
			},
		},
		post: {
			summary: "Create a tunnel",
			description: "Administrator only. The response holds the join token for the agent, which is not shown again.",
			tags: ["Tunnels"],
			operationId: "createTunnel",
			requestBody: jsonBody(ref("TunnelInput")),
			responses: {
				"201": jsonResponse("", tokenResponse),
				"400": errorResponse("Invalid input, such as a missing name, a malformed address or a speed limit out of range."),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required, or CSRF validation failed."),
			},
		},
	},
	"/tunnels/{id}": {
		get: {
			summary: "Get a tunnel",
			description: "Administrator only.",
			tags: ["Tunnels"],
			operationId: "getTunnel",
			parameters: idParameter,
			responses: {
				"200": jsonResponse("", {
					type: "object",
					required: ["tunnel", "listener"],
					properties: { tunnel: ref("TunnelDetail"), listener: ref("TunnelListener") },
				}),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required."),
				"404": errorResponse("No tunnel with this ID."),
			},
		},
		put: {
			summary: "Update a tunnel",
			description:
				"Administrator only. Changed speed limits and addresses reach a connected agent at once. Disabling a tunnel disconnects its agent and makes everything it carries unreachable.",
			tags: ["Tunnels"],
			operationId: "updateTunnel",
			parameters: idParameter,
			requestBody: jsonBody(ref("TunnelInput")),
			responses: {
				"200": jsonResponse("", { type: "object", required: ["tunnel"], properties: { tunnel: ref("TunnelDetail") } }),
				"400": errorResponse("Invalid input."),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required, or CSRF validation failed."),
				"404": errorResponse("No tunnel with this ID."),
			},
		},
		delete: {
			summary: "Delete a tunnel",
			description: "Administrator only. Refused while any origin or stream still uses the tunnel.",
			tags: ["Tunnels"],
			operationId: "deleteTunnel",
			parameters: idParameter,
			responses: {
				"200": jsonResponse("", { type: "object", required: ["ok"], properties: { ok: { type: "boolean", const: true } } }),
				"400": errorResponse("Origins or streams still use this tunnel. The message says how many."),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required, or CSRF validation failed."),
				"404": errorResponse("No tunnel with this ID."),
			},
		},
	},
	"/tunnels/{id}/token": {
		post: {
			summary: "Replace a tunnel's token",
			description: "Administrator only. The old token stops working at once and the connected agent is disconnected. The new token is returned only here.",
			tags: ["Tunnels"],
			operationId: "replaceTunnelToken",
			parameters: idParameter,
			responses: {
				"200": jsonResponse("", tokenResponse),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required, or CSRF validation failed."),
				"404": errorResponse("No tunnel with this ID."),
			},
		},
	},
	"/tunnels/{id}/speed-test": {
		post: {
			summary: "Run a tunnel speed test",
			description:
				"Administrator only. Measures both directions between the answering server and the agent, one after the other, and stores the result on that server. The test ignores speed limits, so other traffic on the tunnel slows down while it runs. The request stays open for roughly twice the test length.",
			tags: ["Tunnels"],
			operationId: "runTunnelSpeedTest",
			parameters: idParameter,
			requestBody: {
				required: false,
				content: {
					"application/json": {
						schema: {
							type: "object",
							properties: { seconds: { type: "integer", minimum: 1, maximum: 30, default: 5, description: "How long to measure each direction." } },
						},
					},
				},
			},
			responses: {
				"200": jsonResponse("", { type: "object", required: ["result"], properties: { result: ref("TunnelSpeedTest") } }),
				"400": errorResponse("Invalid test length, or a test is already running."),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required, or CSRF validation failed."),
				"404": errorResponse("No tunnel with this ID."),
				"409": errorResponse("The agent is not connected to this server."),
			},
		},
	},
	"/tunnels/{id}/usage": {
		get: {
			summary: "Get a tunnel's traffic and link history",
			description: "Administrator only.",
			tags: ["Tunnels"],
			operationId: "getTunnelUsage",
			parameters: [
				...idParameter,
				{ name: "range", in: "query", required: false, schema: { type: "string", enum: ["1h", "24h", "7d", "30d"], default: "24h" } },
			],
			responses: {
				"200": jsonResponse("", ref("TunnelUsage")),
				"400": errorResponse("Unknown range."),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required."),
				"404": errorResponse("No tunnel with this ID."),
			},
		},
	},
};

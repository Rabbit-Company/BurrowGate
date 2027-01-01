import { errorResponse, jsonBody, jsonResponse, ref, type JsonSchema, type PathItemObject } from "../types.ts";

const TAG = ["Site templates"];
const ID_PARAMETER = [{ name: "id", in: "path" as const, required: true, schema: { type: "string" } as JsonSchema }];

const RULE_ACTION: JsonSchema = { type: "string", enum: ["allow", "pass", "block", "challenge"] };

const RULES: JsonSchema = {
	type: "object",
	description: "Permanent rules that a person added. A list that is left out is not touched when the template is applied.",
	properties: {
		ip: {
			type: "array",
			description: "Only present when the template was downloaded with IP rules.",
			items: { type: "object", required: ["cidr", "action"], properties: { cidr: { type: "string" }, action: RULE_ACTION, reason: { type: "string" } } },
		},
		country: {
			type: "array",
			items: {
				type: "object",
				required: ["country", "action"],
				properties: { country: { type: "string", description: "Two letter country code." }, action: RULE_ACTION, reason: { type: "string" } },
			},
		},
		asn: {
			type: "array",
			items: { type: "object", required: ["asn", "action"], properties: { asn: { type: "integer" }, action: RULE_ACTION, reason: { type: "string" } } },
		},
	},
};

const KEYS: JsonSchema = {
	type: "object",
	description:
		"Your own keys for challenges that need them, by challenge name and key name, for example turnstile with siteKey and secretKey. A challenge without keys is left out, unless the site already has keys for it.",
	additionalProperties: { type: "object", additionalProperties: { type: "string" } },
};

const RESULT: JsonSchema = {
	type: "object",
	required: ["routesAdded", "routesUpdated", "routesRemoved", "rulesAdded", "rulesRemoved"],
	properties: {
		routesAdded: { type: "integer" },
		routesUpdated: { type: "integer" },
		routesRemoved: { type: "integer" },
		rulesAdded: { type: "integer" },
		rulesRemoved: { type: "integer" },
	},
};

export const siteTemplateSchemas: Record<string, JsonSchema> = {
	SiteTemplate: {
		type: "object",
		description:
			"The settings of a site in a form that can be shared. It holds no hostname, origin address, certificate, key, secret, access user or traffic history. A setting that is left out keeps its current value when the template is applied, or its default on a new site.",
		required: ["format", "version"],
		properties: {
			format: { type: "string", const: "burrowgate-site-template" },
			version: { type: "integer", const: 1 },
			burrowgateVersion: { type: "string", description: "The BurrowGate version that wrote the file. A file from a newer version is refused." },
			name: { type: "string", description: "The name of the site the template was made from. Suggested as the name of a new site." },
			description: { type: "string", maxLength: 2000 },
			site: {
				type: "object",
				description:
					"Site settings in the shape the sites endpoint returns them: defaultAccessMode, sessionTtlSeconds, challengePolicy, challengeAutoBan, defaultIpAction, defaultCountryAction, errorResponse, challengePage, healthCheck without alerts, websocket, http without bodyCapture and headerCapture, botPolicy, networkPrivacyPolicy and crowdSecPolicy.",
				additionalProperties: true,
			},
			routes: {
				type: "array",
				maxItems: 500,
				description:
					"Route policies in the shape the route policies endpoint returns them, without IDs, each with its own rules. A route policy matches an existing one when the path pattern and the methods are the same.",
				items: { type: "object", additionalProperties: true, properties: { rules: RULES } },
			},
			rules: RULES,
		},
	},
	SiteTemplateReview: {
		type: "object",
		description: "What a template would do, worked out without changing anything.",
		required: ["name", "description", "burrowgateVersion", "siteSettings", "counts", "changes", "setup", "warnings", "notes", "conflicts"],
		properties: {
			name: { type: "string" },
			description: { type: "string" },
			burrowgateVersion: { type: ["string", "null"] },
			siteSettings: { type: "array", items: { type: "string" }, description: "The groups of site settings the file carries." },
			counts: {
				type: "object",
				required: ["routes", "ipRules", "countryRules", "asnRules"],
				properties: { routes: { type: "integer" }, ipRules: { type: "integer" }, countryRules: { type: "integer" }, asnRules: { type: "integer" } },
			},
			changes: { anyOf: [RESULT, { type: "null" }], description: "What would change on the site. Null when the template is reviewed for a new site." },
			setup: {
				type: "array",
				description: "Challenges that need your own keys.",
				items: {
					type: "object",
					required: ["provider", "keys", "usedBy", "existing"],
					properties: {
						provider: { type: "string" },
						keys: { type: "array", items: { type: "string" } },
						usedBy: { type: "array", items: { type: "string" } },
						existing: { type: "boolean", description: "True when the site already has keys for this challenge, which are used when none are sent." },
					},
				},
			},
			warnings: { type: "array", items: { type: "string" }, description: "Settings that weaken protection or run in the browsers of visitors." },
			notes: { type: "array", items: { type: "string" } },
			conflicts: { type: "array", items: { type: "string" }, description: "Reasons the template cannot be used as it is. Empty when it can." },
		},
	},
	SiteTemplateResult: RESULT,
};

export const siteTemplatePaths: Record<string, PathItemObject> = {
	"/sites/{id}/template": {
		get: {
			summary: "Download the settings of a site as a template",
			description:
				"Anyone who can view the site. The template can be shared. It leaves out the hostname, origin addresses, certificates, every key and secret, access users, capture settings, temporary and automatic rules and all traffic history.",
			tags: TAG,
			operationId: "exportSiteTemplate",
			parameters: [
				...ID_PARAMETER,
				{
					name: "ipRules",
					in: "query",
					description: "Set to 1 to include permanent IP rules that a person added.",
					schema: { type: "string", enum: ["0", "1"] },
				},
				{ name: "description", in: "query", description: "A note for the people who receive the template.", schema: { type: "string", maxLength: 2000 } },
			],
			responses: {
				"200": jsonResponse("", {
					type: "object",
					required: ["template", "omitted"],
					properties: {
						template: ref("SiteTemplate"),
						omitted: { type: "array", items: { type: "string" }, description: "What this site has that was left out of the template." },
					},
				}),
				"400": errorResponse("The description is too long."),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("No access to this site."),
				"404": errorResponse("No site with this ID."),
			},
		},
		post: {
			summary: "Apply a template to a site",
			description:
				"Needs manage access to the site. The hostname, origins, certificates, secrets and access users of the site stay as they are. Site settings in the file replace the current ones. A route policy with the same path pattern and methods is updated in place and other route policies in the file are added. Nothing is removed unless replace is true. Temporary and automatic rules are never touched. The site settings are saved first and put back when the route policies and rules cannot be written, which are written in one transaction.",
			tags: TAG,
			operationId: "applySiteTemplate",
			parameters: ID_PARAMETER,
			requestBody: jsonBody({
				type: "object",
				required: ["template"],
				properties: {
					template: ref("SiteTemplate"),
					keys: KEYS,
					replace: {
						type: "boolean",
						description: "Also remove route policies that are not in the file, and permanent rules of a kind the file lists that are not in it.",
					},
				},
			}),
			responses: {
				"200": jsonResponse("", {
					type: "object",
					required: ["site", "result", "notes"],
					properties: { site: ref("Site"), result: ref("SiteTemplateResult"), notes: { type: "array", items: { type: "string" } } },
				}),
				"400": errorResponse("The file is not a usable template, or a setting in it would be refused on a normal save."),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("No manage access to this site, or CSRF validation failed."),
				"404": errorResponse("No site with this ID."),
				"413": errorResponse("The template is larger than 4 MiB."),
			},
		},
	},
	"/sites/{id}/template/review": {
		post: {
			summary: "Review what a template would change on a site",
			description: "Needs manage access to the site. Changes nothing.",
			tags: TAG,
			operationId: "reviewSiteTemplateForSite",
			parameters: ID_PARAMETER,
			requestBody: jsonBody({
				type: "object",
				required: ["template"],
				properties: { template: ref("SiteTemplate"), replace: { type: "boolean", description: "Review the changes as they would be with replace." } },
			}),
			responses: {
				"200": jsonResponse("", { type: "object", required: ["review"], properties: { review: ref("SiteTemplateReview") } }),
				"400": errorResponse("The file is not a BurrowGate site template, or it was made by a newer version."),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("No manage access to this site, or CSRF validation failed."),
				"404": errorResponse("No site with this ID."),
				"413": errorResponse("The template is larger than 4 MiB."),
			},
		},
	},
	"/site-templates/review": {
		post: {
			summary: "Review a template before a new site is made from it",
			description: "Administrator only. Changes nothing.",
			tags: TAG,
			operationId: "reviewSiteTemplate",
			requestBody: jsonBody({ type: "object", required: ["template"], properties: { template: ref("SiteTemplate") } }),
			responses: {
				"200": jsonResponse("", { type: "object", required: ["review"], properties: { review: ref("SiteTemplateReview") } }),
				"400": errorResponse("The file is not a BurrowGate site template, or it was made by a newer version."),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required, or CSRF validation failed."),
				"413": errorResponse("The template is larger than 4 MiB."),
			},
		},
	},
	"/site-templates": {
		post: {
			summary: "Create a site from a template",
			description:
				"Administrator only. The site gets new IDs and a new origin signing secret, which is returned once. It starts serving only after its route policies and rules are in place, and it is removed again when they cannot be written.",
			tags: TAG,
			operationId: "createSiteFromTemplate",
			requestBody: jsonBody({
				type: "object",
				required: ["template", "publicHost", "originUrl"],
				properties: {
					template: ref("SiteTemplate"),
					name: { type: "string", description: "Defaults to the name in the template." },
					publicHost: { type: "string" },
					originUrl: { type: "string" },
					keys: KEYS,
				},
			}),
			responses: {
				"201": jsonResponse("", {
					type: "object",
					required: ["site", "generatedSigningSecret", "result", "notes"],
					properties: {
						site: ref("Site"),
						generatedSigningSecret: { type: ["string", "null"] },
						result: ref("SiteTemplateResult"),
						notes: { type: "array", items: { type: "string" } },
					},
				}),
				"400": errorResponse("The file is not a usable template, a setting in it would be refused on a normal save, or the hostname or origin is not valid."),
				"401": errorResponse("Not signed in."),
				"403": errorResponse("Administrator access required, or CSRF validation failed."),
				"413": errorResponse("The template is larger than 4 MiB."),
			},
		},
	},
};

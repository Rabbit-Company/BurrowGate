import type { Web } from "@rabbit-company/web";
import { getClientIp } from "@rabbit-company/web-middleware/ip-extract";
import { repository } from "../db/repository.ts";
import { recordAdminAudit } from "../services/admin-audit-service.ts";
import { requireAdministrator, requireLevel, resolveRequestAdmin, siteAccessLevel, type AuthenticatedAdmin } from "../services/admin-permission-service.ts";
import { isFullAccessTokenRequest } from "../services/api-token-service.ts";
import { loadBalancer } from "../services/load-balancer-service.ts";
import { originHealthManager } from "../services/origin-health-service.ts";
import { siteView } from "../services/site-service.ts";
import {
	SITE_TEMPLATE_MAX_BYTES,
	applySiteTemplate,
	createSiteFromTemplate,
	exportSiteTemplate,
	reviewSiteTemplate,
	type SiteTemplateKeys,
	type SiteTemplateResult,
} from "../services/site-template-service.ts";
import type { SiteRecord } from "../types.ts";
import { jsonResponse, sameOriginRequest } from "../utils/http.ts";
import { forwardToLeaderIfFollower } from "./cluster-forward.ts";

class TemplateRequestError extends Error {
	constructor(
		message: string,
		readonly status = 400,
	) {
		super(message);
	}
}

async function guard(request: Request): Promise<Response | { user: AuthenticatedAdmin }> {
	const user = await resolveRequestAdmin(request);
	return user ? { user } : jsonResponse({ error: "Unauthorized" }, 401);
}

function mutationGuard(request: Request): Response | null {
	if (isFullAccessTokenRequest(request)) return null;
	if (!sameOriginRequest(request) || request.headers.get("x-burrowgate-admin") !== "1") {
		return jsonResponse({ error: "CSRF validation failed" }, 403);
	}
	return null;
}

async function siteFor(id: string, user: AuthenticatedAdmin, need: "view" | "manage"): Promise<SiteRecord | Response> {
	const site = await repository.siteById(id);
	if (!site) return jsonResponse({ error: "Site not found" }, 404);
	return requireLevel(await siteAccessLevel(user, site.id), need) ?? site;
}

async function readBody(request: Request): Promise<Record<string, unknown>> {
	const limit = SITE_TEMPLATE_MAX_BYTES;
	const declared = Number(request.headers.get("content-length") ?? 0);
	if (!Number.isFinite(declared) || declared > limit) throw new TemplateRequestError("The template is larger than BurrowGate accepts", 413);
	if (!request.body) throw new TemplateRequestError("The request has no template");
	const reader = request.body.getReader();
	const decoder = new TextDecoder();
	let text = "";
	let total = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		total += value.byteLength;
		if (total > limit) {
			await reader.cancel().catch(() => undefined);
			throw new TemplateRequestError("The template is larger than BurrowGate accepts", 413);
		}
		text += decoder.decode(value, { stream: true });
	}
	text += decoder.decode();
	let body: unknown;
	try {
		body = JSON.parse(text);
	} catch {
		throw new TemplateRequestError("The request is not valid JSON");
	}
	if (!body || typeof body !== "object" || Array.isArray(body)) throw new TemplateRequestError("The request must be an object");
	const record = body as Record<string, unknown>;
	if (record.template === undefined || record.template === null) throw new TemplateRequestError("The request has no template");
	return record;
}

function keysFrom(value: unknown): SiteTemplateKeys {
	const keys: SiteTemplateKeys = {};
	if (!value || typeof value !== "object" || Array.isArray(value)) return keys;
	for (const [provider, entries] of Object.entries(value as Record<string, unknown>)) {
		if (!entries || typeof entries !== "object" || Array.isArray(entries)) continue;
		const provided: Record<string, string> = {};
		for (const [key, entry] of Object.entries(entries as Record<string, unknown>)) {
			if (typeof entry === "string" && entry.trim()) provided[key] = entry;
		}
		keys[provider] = provided;
	}
	return keys;
}

function failure(error: unknown, fallback: string): Response {
	if (error instanceof TemplateRequestError) return jsonResponse({ error: error.message }, error.status);
	const message = error instanceof Error ? error.message : fallback;
	return jsonResponse({ error: message }, message === "Site not found" ? 404 : 400);
}

function changeSummary(result: SiteTemplateResult): string {
	const parts = [
		`${result.routesAdded} route policies added`,
		`${result.routesUpdated} updated`,
		`${result.routesRemoved} removed`,
		`${result.rulesAdded} rules added`,
		`${result.rulesRemoved} removed`,
	];
	return parts.join(", ");
}

export function registerSiteTemplateAdminRoutes(app: Web<any>): void {
	app.get("/_burrowgate/api/admin/sites/:id/template", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const site = await siteFor(ctx.params.id, guarded.user, "view");
		if (site instanceof Response) return site;
		const query = new URL(ctx.req.url).searchParams;
		try {
			const exported = await exportSiteTemplate(site.id, {
				includeIpRules: ["1", "true"].includes(query.get("ipRules") ?? ""),
				description: query.get("description") ?? "",
			});
			return jsonResponse(exported);
		} catch (error) {
			return failure(error, "Unable to export the site template");
		}
	});

	app.post("/_burrowgate/api/admin/site-templates/review", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const forbidden = requireAdministrator(guarded.user);
		if (forbidden) return forbidden;
		try {
			const body = await readBody(ctx.req);
			return jsonResponse({ review: await reviewSiteTemplate(body.template, null) });
		} catch (error) {
			return failure(error, "Unable to read the site template");
		}
	});

	app.post("/_burrowgate/api/admin/site-templates", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const forbidden = requireAdministrator(user);
		if (forbidden) return forbidden;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const body = await readBody(ctx.req);
			const created = await createSiteFromTemplate(
				body.template,
				{ name: body.name, publicHost: body.publicHost, originUrl: body.originUrl },
				keysFrom(body.keys),
			);
			await loadBalancer.refreshSite(created.site.id);
			await originHealthManager.refreshSite(created.site.id);
			await recordAdminAudit({
				actor: user,
				action: "site_template.create",
				resourceType: "site",
				resourceId: created.site.id,
				summary: `Created site ${created.site.name} from a template (${changeSummary(created.result)})`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse(
				{
					site: siteView(created.site, await repository.primaryOrigin(created.site.id)),
					generatedSigningSecret: created.generatedSigningSecret,
					result: created.result,
					notes: created.notes,
				},
				201,
			);
		} catch (error) {
			return failure(error, "Unable to create a site from the template");
		}
	});

	app.post("/_burrowgate/api/admin/sites/:id/template/review", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const site = await siteFor(ctx.params.id, guarded.user, "manage");
		if (site instanceof Response) return site;
		try {
			const body = await readBody(ctx.req);
			return jsonResponse({ review: await reviewSiteTemplate(body.template, site.id, body.replace === true) });
		} catch (error) {
			return failure(error, "Unable to read the site template");
		}
	});

	app.post("/_burrowgate/api/admin/sites/:id/template", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const site = await siteFor(ctx.params.id, user, "manage");
		if (site instanceof Response) return site;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const body = await readBody(ctx.req);
			const applied = await applySiteTemplate(site.id, body.template, { keys: keysFrom(body.keys), replace: body.replace === true, actor: user.username });
			await loadBalancer.refreshSite(site.id);
			await originHealthManager.refreshSite(site.id);
			await recordAdminAudit({
				actor: user,
				action: "site_template.apply",
				resourceType: "site",
				resourceId: site.id,
				summary: `Applied a template to site ${applied.site.name} (${changeSummary(applied.result)})`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({
				site: siteView(applied.site, await repository.primaryOrigin(site.id)),
				result: applied.result,
				notes: applied.notes,
			});
		} catch (error) {
			return failure(error, "Unable to apply the site template");
		}
	});
}

import type { Web } from "@rabbit-company/web";
import { getClientIp } from "@rabbit-company/web-middleware/ip-extract";
import { config } from "../config.ts";
import { repository } from "../db/repository.ts";
import { Logger } from "../logger.ts";
import { recordAdminAudit } from "../services/admin-audit-service.ts";
import { requireAdministrator, resolveRequestAdmin, type AuthenticatedAdmin } from "../services/admin-permission-service.ts";
import { isFullAccessTokenRequest } from "../services/api-token-service.ts";
import { getAdminSession } from "../services/session-service.ts";
import {
	SITE_MIGRATION_RECEIVE_PATH,
	SiteMigrationError,
	acceptOffer,
	confirmMigrationAdministrator,
	createMigrationRequest,
	offerView,
	exportSitesToFile,
	importSitesFromFile,
	receiveOffer,
	rejectOffer,
	requestView,
	sendSites,
	sweepSiteMigrations,
} from "../services/site-migration-service.ts";
import { siteMigrationsPage } from "../ui/site-migrations-page.ts";
import { htmlResponse, jsonResponse, readJsonObject, sameOriginRequest } from "../utils/http.ts";
import { forwardToLeaderIfFollower, tryForwardToLeader } from "./cluster-forward.ts";

/** Sending or importing a site with its history can take minutes on the leader. */
const LONG_FORWARD_TIMEOUT_MS = 15 * 60_000;

async function guard(request: Request): Promise<Response | { user: AuthenticatedAdmin }> {
	const user = await resolveRequestAdmin(request);
	if (!user) return jsonResponse({ error: "Unauthorized" }, 401);
	const forbidden = requireAdministrator(user);
	return forbidden ?? { user };
}

/**
 * Every write here needs a signed-in administrator in a browser. API tokens are
 * refused outright: a migration carries certificates' private keys, and the
 * password and two-factor confirmation are what stand between a stolen token
 * and those keys.
 */
async function writeGuard(request: Request): Promise<Response | { user: AuthenticatedAdmin }> {
	if (isFullAccessTokenRequest(request)) return jsonResponse({ error: "Site migration cannot be done with an API token" }, 403);
	if (!sameOriginRequest(request) || request.headers.get("x-burrowgate-admin") !== "1") return jsonResponse({ error: "CSRF validation failed" }, 403);
	return await guard(request);
}

function failure(error: unknown, fallback: string): Response {
	if (error instanceof SiteMigrationError) return jsonResponse({ error: error.message }, error.status);
	Logger.error(`Site migration: ${fallback}`, { error });
	return jsonResponse({ error: error instanceof Error ? error.message : fallback }, 500);
}

async function confirmation(ctx: { req: Request }, user: AuthenticatedAdmin): Promise<Record<string, unknown>> {
	const body = await readJsonObject(ctx.req);
	if (!body) throw new SiteMigrationError("Invalid request body");
	const record = await repository.adminUserById(user.id);
	if (!record) throw new SiteMigrationError("Unauthorized", 401);
	await confirmMigrationAdministrator(
		record,
		{ password: body.password, code: body.totpCode, recoveryCode: body.recoveryCode },
		getClientIp(ctx as never) ?? "unknown",
	);
	return body;
}

export function registerSiteMigrationAdminRoutes(app: Web<any>): void {
	app.get("/_burrowgate/admin/migrations", async (ctx) =>
		(await getAdminSession(ctx.req)) ? htmlResponse(siteMigrationsPage()) : Response.redirect(new URL("/_burrowgate/admin/login", ctx.req.url).href, 302),
	);

	app.get("/_burrowgate/api/admin/site-migrations", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		// Codes and offers live on the leader, so a follower shows the leader's view.
		const forwarded = await tryForwardToLeader(ctx.req);
		if (forwarded) return forwarded;
		await sweepSiteMigrations().catch((error) => Logger.warn("Site migration: housekeeping failed", { error }));
		const [requests, offers, sites] = await Promise.all([repository.listSiteMigrationRequests(), repository.listSiteMigrationOffers(), repository.allSites()]);
		return jsonResponse({
			requests: requests.map((request) => requestView(request)),
			offers: offers.map(offerView),
			sites: sites.map((site) => ({ id: site.id, name: site.name, publicHost: site.public_host })),
		});
	});

	app.post("/_burrowgate/api/admin/site-migrations/requests", async (ctx) => {
		const guarded = await writeGuard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const body = await readJsonObject(ctx.req);
			const { code, request } = await createMigrationRequest(guarded.user.username, body?.receiveUrl);
			await recordAdminAudit({
				actor: guarded.user,
				action: "site_migration.code.create",
				resourceType: "site_migration_request",
				resourceId: request.id,
				summary: `Created a code to receive sites at ${request.receive_url}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ code, request: requestView(request) }, 201);
		} catch (error) {
			return failure(error, "Unable to create a migration code");
		}
	});

	app.addRoute("DELETE", "/_burrowgate/api/admin/site-migrations/requests/:id", async (ctx: any) => {
		const guarded = await writeGuard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		if (!(await repository.revokeSiteMigrationRequest(String(ctx.params.id), Date.now()))) {
			return jsonResponse({ error: "No active migration code with this ID" }, 404);
		}
		await recordAdminAudit({
			actor: guarded.user,
			action: "site_migration.code.revoke",
			resourceType: "site_migration_request",
			resourceId: String(ctx.params.id),
			summary: "Revoked a site migration code",
			ip: getClientIp(ctx) ?? "unknown",
		});
		return jsonResponse({ ok: true });
	});

	app.post("/_burrowgate/api/admin/site-migrations/send", async (ctx) => {
		const guarded = await writeGuard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const forwarded = await forwardToLeaderIfFollower(ctx.req, LONG_FORWARD_TIMEOUT_MS);
		if (forwarded) return forwarded;
		try {
			const body = await confirmation(ctx, guarded.user);
			const siteIds = Array.isArray(body.siteIds) ? body.siteIds.map(String) : [];
			const sent = await sendSites(body.migrationCode, siteIds, body.includeHistory === true);
			await recordAdminAudit({
				actor: guarded.user,
				action: "site_migration.send",
				resourceType: "site",
				resourceId: sent.sites.map((site) => site.id).join(","),
				summary: `Sent ${sent.sites.map((site) => site.publicHost).join(", ")} to ${sent.destination}`,
				detail: { destination: sent.destination, offerId: sent.offerId, bytes: sent.bytes, historyRows: sent.historyRows },
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse(sent);
		} catch (error) {
			return failure(error, "Unable to send the sites");
		}
	});

	// The file leaves as the response body, so it goes to the browser that asked and is never written to disk here.
	app.post("/_burrowgate/api/admin/site-migrations/export-file", async (ctx) => {
		const guarded = await writeGuard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const forwarded = await forwardToLeaderIfFollower(ctx.req, LONG_FORWARD_TIMEOUT_MS);
		if (forwarded) return forwarded;
		try {
			const body = await confirmation(ctx, guarded.user);
			const siteIds = Array.isArray(body.siteIds) ? body.siteIds.map(String) : [];
			const exported = await exportSitesToFile(siteIds, body.includeHistory === true, body.passphrase);
			await recordAdminAudit({
				actor: guarded.user,
				action: "site_migration.export_file",
				resourceType: "site",
				resourceId: exported.sites.map((site) => site.id).join(","),
				summary: `Exported ${exported.sites.map((site) => site.publicHost).join(", ")} to a file`,
				detail: { bytes: exported.file.byteLength, historyRows: exported.historyRows, fingerprint: exported.fingerprint },
				ip: getClientIp(ctx) ?? "unknown",
			});
			return new Response(exported.file as Uint8Array<ArrayBuffer>, {
				headers: {
					"content-type": "application/octet-stream",
					"content-disposition": `attachment; filename="${exported.filename}"`,
					"cache-control": "no-store",
					"x-burrowgate-export-fingerprint": exported.fingerprint,
					"x-burrowgate-export-history-rows": String(exported.historyRows),
				},
			});
		} catch (error) {
			return failure(error, "Unable to export the sites");
		}
	});

	app.post("/_burrowgate/api/admin/site-migrations/import-file", async (ctx) => {
		const guarded = await writeGuard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const forwarded = await forwardToLeaderIfFollower(ctx.req, LONG_FORWARD_TIMEOUT_MS);
		if (forwarded) return forwarded;
		try {
			const declared = Number(ctx.req.headers.get("content-length") ?? Number.NaN);
			if (!Number.isFinite(declared)) return jsonResponse({ error: "The upload does not say how large it is" }, 411);
			if (declared > config.siteMigration.maxBundleBytes) return jsonResponse({ error: "The file is larger than this BurrowGate accepts" }, 413);
			const form = await ctx.req.formData().catch(() => null);
			if (!form) return jsonResponse({ error: "The upload must be a form with the file and its passphrase" }, 400);
			const file = form.get("file");
			if (!(file instanceof Blob)) return jsonResponse({ error: "Choose an export file" }, 400);
			const { offer, manifest } = await importSitesFromFile(new Uint8Array(await file.arrayBuffer()), form.get("passphrase"), getClientIp(ctx) ?? "unknown");
			await recordAdminAudit({
				actor: guarded.user,
				action: "site_migration.import_file",
				resourceType: "site_migration_offer",
				resourceId: offer.id,
				summary: `Read an export file with ${manifest.sites.map((site) => site.publicHost).join(", ")}`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ offer: offerView(offer) }, 201);
		} catch (error) {
			return failure(error, "Unable to read the export file");
		}
	});

	// Authenticated by the migration code, not by an admin session: the caller is
	// the other BurrowGate. See receiveOffer for the checks, which run before the
	// body is read.
	app.post(SITE_MIGRATION_RECEIVE_PATH, async (ctx) => {
		try {
			const { offer, manifest } = await receiveOffer(ctx.req, getClientIp(ctx) ?? "unknown");
			return jsonResponse({ offerId: offer.id, status: offer.status, sites: manifest.sites.length }, 202);
		} catch (error) {
			return failure(error, "Unable to receive the migration");
		}
	});

	app.post("/_burrowgate/api/admin/site-migrations/offers/:id/accept", async (ctx: any) => {
		const guarded = await writeGuard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const forwarded = await forwardToLeaderIfFollower(ctx.req, LONG_FORWARD_TIMEOUT_MS);
		if (forwarded) return forwarded;
		try {
			await confirmation(ctx, guarded.user);
			const result = await acceptOffer(String(ctx.params.id), guarded.user.username);
			await recordAdminAudit({
				actor: guarded.user,
				action: "site_migration.accept",
				resourceType: "site",
				resourceId: result.sites.map((site) => site.id).join(","),
				summary: `Imported ${result.sites.map((site) => site.publicHost).join(", ")} from another BurrowGate`,
				detail: { offerId: String(ctx.params.id), historyImported: result.historyImported, historyErrors: result.historyErrors },
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse(result);
		} catch (error) {
			return failure(error, "Unable to import the sites");
		}
	});

	app.post("/_burrowgate/api/admin/site-migrations/offers/:id/reject", async (ctx: any) => {
		const guarded = await writeGuard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			await rejectOffer(String(ctx.params.id), guarded.user.username);
			await recordAdminAudit({
				actor: guarded.user,
				action: "site_migration.reject",
				resourceType: "site_migration_offer",
				resourceId: String(ctx.params.id),
				summary: "Rejected sites sent from another BurrowGate",
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ ok: true });
		} catch (error) {
			return failure(error, "Unable to reject the migration");
		}
	});
}

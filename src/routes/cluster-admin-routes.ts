import type { Web } from "@rabbit-company/web";
import { getClientIp } from "@rabbit-company/web-middleware/ip-extract";
import { abandonLegacyCluster, saveClusterIdentity } from "../cluster/legacy.ts";
import { clusterRuntime } from "../cluster/runtime.ts";
import { recordAdminAudit } from "../services/admin-audit-service.ts";
import { requireAdministrator, resolveRequestAdmin, type AuthenticatedAdmin } from "../services/admin-permission-service.ts";
import { isFullAccessTokenRequest } from "../services/api-token-service.ts";
import { getAdminSession } from "../services/session-service.ts";
import { clusterPage } from "../ui/cluster-page.ts";
import { htmlResponse, jsonResponse, sameOriginRequest } from "../utils/http.ts";
import { forwardToLeaderIfFollower } from "./cluster-forward.ts";

async function administrator(request: Request, mutation: boolean): Promise<Response | AuthenticatedAdmin> {
	const user = await resolveRequestAdmin(request);
	if (!user) return jsonResponse({ error: "Unauthorized" }, 401);
	if (mutation && !isFullAccessTokenRequest(request) && (!sameOriginRequest(request) || request.headers.get("x-burrowgate-admin") !== "1")) {
		return jsonResponse({ error: "CSRF validation failed" }, 403);
	}
	return requireAdministrator(user) ?? user;
}

function failure(error: unknown, fallback: string): Response {
	return jsonResponse({ error: error instanceof Error ? error.message : fallback }, 400);
}

export function registerClusterAdminRoutes(app: Web<any>): void {
	app.get("/_burrowgate/admin/cluster", async (ctx) =>
		(await getAdminSession(ctx.req)) ? htmlResponse(clusterPage()) : Response.redirect(new URL("/_burrowgate/admin/login", ctx.req.url).href, 302),
	);

	app.get("/_burrowgate/api/admin/ha/status", async (ctx) => {
		const user = await administrator(ctx.req, false);
		if (user instanceof Response) return user;
		return jsonResponse(clusterRuntime.status());
	});

	app.addRoute("PUT", "/_burrowgate/api/admin/ha/identity", async (ctx) => {
		const user = await administrator(ctx.req, true);
		if (user instanceof Response) return user;
		try {
			const body = (await ctx.req.json()) as { nodeName?: string; selfAdminUrl?: string };
			if (!body.selfAdminUrl) return jsonResponse({ error: "The address of this server is required" }, 400);
			await saveClusterIdentity({ nodeName: body.nodeName, selfAdminUrl: body.selfAdminUrl });
			await recordAdminAudit({
				actor: user,
				action: "ha.update_identity",
				resourceType: "ha_cluster_config",
				resourceId: "self",
				summary: "Updated the name and address of this server in the cluster",
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ ok: true });
		} catch (error) {
			return failure(error, "Unable to save the name and address of this server");
		}
	});

	app.post("/_burrowgate/api/admin/ha/join-code", async (ctx) => {
		const user = await administrator(ctx.req, true);
		if (user instanceof Response) return user;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			const joinCode = await clusterRuntime.createJoinCode();
			await recordAdminAudit({
				actor: user,
				action: "ha.create_join_code",
				resourceType: "ha_cluster_config",
				resourceId: "self",
				summary: "Created a join code for another server",
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ joinCode });
		} catch (error) {
			return failure(error, "Unable to create a join code");
		}
	});

	app.post("/_burrowgate/api/admin/ha/join", async (ctx) => {
		const user = await administrator(ctx.req, true);
		if (user instanceof Response) return user;
		try {
			const body = (await ctx.req.json()) as { joinCode?: string; selfAdminUrl?: string; nodeName?: string };
			if (!body.joinCode || !body.selfAdminUrl) return jsonResponse({ error: "The join code and the address of this server are required" }, 400);
			await saveClusterIdentity({ nodeName: body.nodeName, selfAdminUrl: body.selfAdminUrl });
			await clusterRuntime.join(body.joinCode);
			await recordAdminAudit({
				actor: user,
				action: "ha.join_cluster",
				resourceType: "ha_cluster_config",
				resourceId: "self",
				summary: "Joined a cluster",
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ ok: true, signedOut: true });
		} catch (error) {
			return failure(error, "Unable to join the cluster");
		}
	});

	app.post("/_burrowgate/api/admin/ha/leave", async (ctx) => {
		const user = await administrator(ctx.req, true);
		if (user instanceof Response) return user;
		try {
			if (clusterRuntime.waiting) await abandonLegacyCluster();
			else await clusterRuntime.leave();
			await recordAdminAudit({
				actor: user,
				action: "ha.leave_cluster",
				resourceType: "ha_cluster_config",
				resourceId: "self",
				summary: "Left the cluster and runs on its own",
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ ok: true });
		} catch (error) {
			return failure(error, "Unable to leave the cluster");
		}
	});

	app.post("/_burrowgate/api/admin/ha/take-over", async (ctx) => {
		const user = await administrator(ctx.req, true);
		if (user instanceof Response) return user;
		try {
			await clusterRuntime.forceLeader();
			await recordAdminAudit({
				actor: user,
				action: "ha.take_over",
				resourceType: "ha_cluster_config",
				resourceId: "self",
				summary: "Made this server the leader without the agreement of the others",
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ ok: true });
		} catch (error) {
			return failure(error, "Unable to take over as the leader");
		}
	});

	app.addRoute("POST", "/_burrowgate/api/admin/ha/promote/:nodeId", async (ctx: any) => {
		const user = await administrator(ctx.req, true);
		if (user instanceof Response) return user;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			await clusterRuntime.transferLeadership(ctx.params.nodeId);
			await recordAdminAudit({
				actor: user,
				action: "ha.promote_node",
				resourceType: "ha_cluster_node",
				resourceId: ctx.params.nodeId,
				summary: `Made server ${ctx.params.nodeId} the leader`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ ok: true });
		} catch (error) {
			return failure(error, "Unable to hand the lead to that server");
		}
	});

	app.addRoute("DELETE", "/_burrowgate/api/admin/ha/nodes/:nodeId", async (ctx: any) => {
		const user = await administrator(ctx.req, true);
		if (user instanceof Response) return user;
		const forwarded = await forwardToLeaderIfFollower(ctx.req);
		if (forwarded) return forwarded;
		try {
			await clusterRuntime.removeMember(ctx.params.nodeId);
			await recordAdminAudit({
				actor: user,
				action: "ha.forget_node",
				resourceType: "ha_cluster_node",
				resourceId: ctx.params.nodeId,
				summary: `Removed server ${ctx.params.nodeId} from the cluster`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ ok: true });
		} catch (error) {
			return failure(error, "Unable to remove that server");
		}
	});
}

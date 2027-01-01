import type { Web } from "@rabbit-company/web";
import { getClientIp } from "@rabbit-company/web-middleware/ip-extract";
import { repository } from "../db/repository.ts";
import { recordAdminAudit } from "../services/admin-audit-service.ts";
import { requireAdministrator, resolveRequestAdmin, type AuthenticatedAdmin } from "../services/admin-permission-service.ts";
import { isFullAccessTokenRequest } from "../services/api-token-service.ts";
import { getAdminSession } from "../services/session-service.ts";
import { TUNNEL_USAGE_RANGES, TunnelInputError, tunnelService, tunnelView, type TunnelInput, type TunnelUsageRange } from "../services/tunnel-service.ts";
import { TunnelUnavailableError } from "../tunnel/gateway.ts";
import type { TunnelRecord } from "../types.ts";
import { tunnelsPage } from "../ui/tunnels-page.ts";
import { htmlResponse, jsonResponse, sameOriginRequest } from "../utils/http.ts";
import { forwardToLeaderIfFollower } from "./cluster-forward.ts";

const DAY_MS = 24 * 60 * 60 * 1_000;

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

async function input(request: Request): Promise<TunnelInput> {
	const body = (await request.json().catch(() => null)) as unknown;
	if (!body || typeof body !== "object" || Array.isArray(body)) throw new TunnelInputError("The tunnel payload must be an object");
	return body as TunnelInput;
}

function failure(error: unknown, fallback: string): Response {
	if (error instanceof TunnelInputError) return jsonResponse({ error: error.message }, error.message === "Tunnel not found" ? 404 : 400);
	if (error instanceof TunnelUnavailableError) return jsonResponse({ error: error.message }, 409);
	return jsonResponse({ error: error instanceof Error ? error.message : fallback }, 400);
}

async function usedByView(id: string) {
	const used = await tunnelService.usedBy(id);
	const sites = new Map<string, string>();
	for (const origin of used.origins) {
		if (!sites.has(origin.site_id)) sites.set(origin.site_id, (await repository.siteById(origin.site_id))?.name ?? "Unknown site");
	}
	return {
		origins: used.origins.map((origin) => ({
			id: origin.id,
			name: origin.name,
			siteId: origin.site_id,
			siteName: sites.get(origin.site_id) ?? "Unknown site",
			url: origin.origin_url,
			toHomeMbps: Number(origin.tunnel_to_home_bps ?? 0) / 1_000_000,
			fromHomeMbps: Number(origin.tunnel_from_home_bps ?? 0) / 1_000_000,
		})),
		streams: used.streams.map((stream) => ({
			id: stream.id,
			name: stream.name,
			incomingPort: Number(stream.incoming_port),
			target: `${stream.forward_host}:${stream.forward_port}`,
			toHomeMbps: Number(stream.tunnel_to_home_bps ?? 0) / 1_000_000,
			fromHomeMbps: Number(stream.tunnel_from_home_bps ?? 0) / 1_000_000,
		})),
	};
}

async function detailView(record: TunnelRecord) {
	return { ...tunnelView(record), status: tunnelService.status(record.id), usedBy: await usedByView(record.id) };
}

export function registerTunnelAdminRoutes(app: Web<any>): void {
	app.get("/_burrowgate/admin/tunnels", async (ctx) =>
		(await getAdminSession(ctx.req)) ? htmlResponse(tunnelsPage()) : Response.redirect(new URL("/_burrowgate/admin/login", ctx.req.url).href, 302),
	);

	app.get("/_burrowgate/api/admin/tunnels/options", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const tunnels = await repository.allTunnels();
		return jsonResponse({
			items: tunnels.map((tunnel) => ({
				id: tunnel.id,
				name: tunnel.name,
				enabled: tunnel.enabled === 1,
				connected: tunnelService.status(tunnel.id).connected,
			})),
		});
	});

	app.get("/_burrowgate/api/admin/tunnels", async (ctx) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const forbidden = requireAdministrator(guarded.user);
		if (forbidden) return forbidden;
		await tunnelService.flush();
		const [tunnels, totals] = await Promise.all([repository.allTunnels(), repository.tunnelBandwidthTotals(Date.now() - DAY_MS)]);
		const usage = new Map(totals.map((row) => [row.tunnel_id, row]));
		const items = [];
		for (const tunnel of tunnels) {
			const used = await tunnelService.usedBy(tunnel.id);
			items.push({
				...tunnelView(tunnel),
				status: tunnelService.status(tunnel.id),
				usage24h: {
					toHomeBytes: usage.get(tunnel.id)?.to_home_bytes ?? 0,
					fromHomeBytes: usage.get(tunnel.id)?.from_home_bytes ?? 0,
				},
				usedBy: { origins: used.origins.length, streams: used.streams.length },
			});
		}
		return jsonResponse({ items, listener: tunnelService.listener() });
	});

	app.post("/_burrowgate/api/admin/tunnels", async (ctx) => {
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
			const created = await tunnelService.create(await input(ctx.req));
			await recordAdminAudit({
				actor: user,
				action: "tunnel.create",
				resourceType: "tunnel",
				resourceId: created.tunnel.id,
				summary: `Added tunnel "${created.tunnel.name}"`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ tunnel: await detailView(created.tunnel), token: created.token }, 201);
		} catch (error) {
			return failure(error, "Unable to create the tunnel");
		}
	});

	app.get("/_burrowgate/api/admin/tunnels/:id", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const forbidden = requireAdministrator(guarded.user);
		if (forbidden) return forbidden;
		const tunnel = await repository.tunnelById(ctx.params.id);
		if (!tunnel) return jsonResponse({ error: "Tunnel not found" }, 404);
		return jsonResponse({ tunnel: await detailView(tunnel), listener: tunnelService.listener() });
	});

	app.addRoute("PUT", "/_burrowgate/api/admin/tunnels/:id", async (ctx: any) => {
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
			const updated = await tunnelService.update(ctx.params.id, await input(ctx.req));
			await recordAdminAudit({
				actor: user,
				action: "tunnel.update",
				resourceType: "tunnel",
				resourceId: updated.id,
				summary: `Updated tunnel "${updated.name}"`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ tunnel: await detailView(updated) });
		} catch (error) {
			return failure(error, "Unable to update the tunnel");
		}
	});

	app.delete("/_burrowgate/api/admin/tunnels/:id", async (ctx: any) => {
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
			const removed = await tunnelService.remove(ctx.params.id);
			await recordAdminAudit({
				actor: user,
				action: "tunnel.delete",
				resourceType: "tunnel",
				resourceId: removed.id,
				summary: `Deleted tunnel "${removed.name}"`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ ok: true });
		} catch (error) {
			return failure(error, "Unable to delete the tunnel");
		}
	});

	app.post("/_burrowgate/api/admin/tunnels/:id/token", async (ctx: any) => {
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
			const rotated = await tunnelService.rotateToken(ctx.params.id);
			await recordAdminAudit({
				actor: user,
				action: "tunnel.token.rotate",
				resourceType: "tunnel",
				resourceId: rotated.tunnel.id,
				summary: `Replaced the token of tunnel "${rotated.tunnel.name}"`,
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ tunnel: await detailView(rotated.tunnel), token: rotated.token });
		} catch (error) {
			return failure(error, "Unable to replace the tunnel token");
		}
	});

	app.post("/_burrowgate/api/admin/tunnels/:id/speed-test", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const csrf = mutationGuard(ctx.req);
		if (csrf) return csrf;
		const { user } = guarded;
		const forbidden = requireAdministrator(user);
		if (forbidden) return forbidden;
		try {
			const body = (await ctx.req.json().catch(() => ({}))) as { seconds?: unknown };
			const seconds = body?.seconds === undefined ? undefined : Number(body.seconds);
			if (seconds !== undefined && (!Number.isInteger(seconds) || seconds < 1 || seconds > 30)) {
				throw new TunnelInputError("The test length must be a whole number of seconds from 1 to 30");
			}
			const result = await tunnelService.speedTest(ctx.params.id, seconds);
			await recordAdminAudit({
				actor: user,
				action: "tunnel.speed_test",
				resourceType: "tunnel",
				resourceId: ctx.params.id,
				summary: "Ran a tunnel speed test",
				ip: getClientIp(ctx) ?? "unknown",
			});
			return jsonResponse({ result });
		} catch (error) {
			return failure(error, "Unable to run the speed test");
		}
	});

	app.get("/_burrowgate/api/admin/tunnels/:id/usage", async (ctx: any) => {
		const guarded = await guard(ctx.req);
		if (guarded instanceof Response) return guarded;
		const forbidden = requireAdministrator(guarded.user);
		if (forbidden) return forbidden;
		const tunnel = await repository.tunnelById(ctx.params.id);
		if (!tunnel) return jsonResponse({ error: "Tunnel not found" }, 404);
		const requested = new URL(ctx.req.url).searchParams.get("range") ?? "24h";
		if (!(requested in TUNNEL_USAGE_RANGES)) return jsonResponse({ error: "The range must be 1h, 24h, 7d or 30d" }, 400);
		const usage = await tunnelService.usage(tunnel.id, requested as TunnelUsageRange);
		const used = await usedByView(tunnel.id);
		const labels = new Map<string, string>();
		for (const origin of used.origins) labels.set(`origin:${origin.id}`, `${origin.siteName} (${origin.name})`);
		for (const stream of used.streams) labels.set(`stream:${stream.id}`, `${stream.name} (stream)`);
		return jsonResponse({
			...usage,
			routes: usage.routes.map((route) => ({
				...route,
				label: labels.get(route.key) ?? (route.key.startsWith("stream:") ? "Stream no longer on this tunnel" : "Origin no longer on this tunnel"),
				kind: route.key.startsWith("stream:") ? "stream" : "origin",
			})),
		});
	});
}

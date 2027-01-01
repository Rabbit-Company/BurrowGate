import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Web } from "@rabbit-company/web";
import { repository } from "../src/db/repository.ts";
import { registerAdminRoutes } from "../src/routes/admin-routes.ts";
import { registerStreamAdminRoutes } from "../src/routes/stream-admin-routes.ts";
import { createAdminUser } from "../src/services/admin-user-service.ts";
import { createAdminSession } from "../src/services/session-service.ts";
import { createSite, siteView } from "../src/services/site-service.ts";
import { streamProxyManager } from "../src/services/stream-proxy-service.ts";
import { tunnelService } from "../src/services/tunnel-service.ts";
import { unusedStreamPort } from "./helpers/stream-port.ts";

const app = new Web();
registerAdminRoutes(app);
registerStreamAdminRoutes(app);

const BASE = "http://admin.test/_burrowgate/api/admin";
const ORIGIN_URL = "http://192.168.50.10:8080";

let admin = "";
let member = "";
let tunnelId = "";
let siteId = "";
let originId = "";
let streamId = "";
let forwardPort = 0;

async function account(role: "administrator" | "member") {
	const user = await createAdminUser({ username: `tunnel-perm-${crypto.randomUUID()}`, password: "password123", role }, "test-suite");
	const { cookie } = await createAdminSession(new Request("http://admin.test/"), user.username, user.id);
	return { id: user.id, cookie: cookie.split(";")[0]! };
}

function send(cookie: string, method: string, path: string, body: unknown): Promise<Response> {
	return app.handle(
		new Request(`${BASE}${path}`, {
			method,
			headers: { cookie, "x-burrowgate-admin": "1", "content-type": "application/json" },
			body: JSON.stringify(body),
		}),
	);
}

async function refusal(response: Response): Promise<string> {
	expect(response.status).toBe(403);
	return ((await response.json()) as { error: string }).error;
}

beforeAll(async () => {
	const administrator = await account("administrator");
	const manager = await account("member");
	admin = administrator.cookie;
	member = manager.cookie;
	tunnelId = (await tunnelService.create({ name: `Permissions ${crypto.randomUUID()}`, addresses: "127.0.0.1", enabled: false })).tunnel.id;
	const created = await createSite({
		name: "Tunnel permissions",
		publicHost: `tunnel-permissions-${crypto.randomUUID()}.test`,
		originUrl: ORIGIN_URL,
		tunnelId,
		tunnelFromHomeMbps: 5,
	});
	siteId = created.site.id;
	originId = (await repository.primaryOrigin(siteId))!.id;
	forwardPort = await unusedStreamPort("0.0.0.0");
	const stream = await send(admin, "POST", "/streams", {
		name: "Tunnel permissions stream",
		incomingPort: await unusedStreamPort("0.0.0.0"),
		forwardHost: "192.168.50.10",
		forwardPort,
		tunnelId,
		tunnelFromHomeMbps: 5,
	});
	expect(stream.status).toBe(201);
	streamId = ((await stream.json()) as { stream: { id: string } }).stream.id;
	await repository.replaceAdminSitePermissions(manager.id, [{ siteId, level: "manager" }]);
	await repository.replaceAdminStreamPermissions(manager.id, [{ streamId, level: "manager" }]);
});

afterAll(async () => {
	await streamProxyManager.remove(streamId);
	await repository.deleteStream(streamId);
	await tunnelService.stop();
});

describe("tunnel settings of an origin", () => {
	test("a site manager keeps ordinary control of an origin on a tunnel", async () => {
		const response = await send(member, "PUT", `/origins/${originId}`, { originUrl: ORIGIN_URL, tunnelId, tunnelFromHomeMbps: 5, weight: 3 });
		expect(response.status).toBe(200);
		const origin = (await repository.originById(originId))!;
		expect(origin.weight).toBe(3);
		expect(origin.tunnel_id).toBe(tunnelId);
		expect(Number(origin.tunnel_from_home_bps)).toBe(5_000_000);
	});

	test("a site manager cannot point an origin on a tunnel somewhere else", async () => {
		expect(await refusal(await send(member, "PUT", `/origins/${originId}`, { originUrl: "http://192.168.50.1" }))).toContain(
			"where an origin on a tunnel points",
		);
		expect(await refusal(await send(member, "PUT", `/sites/${siteId}`, { originUrl: "http://192.168.50.1" }))).toContain("where an origin on a tunnel points");
		expect((await repository.originById(originId))!.origin_url).toBe(ORIGIN_URL);
		expect((await repository.siteById(siteId))!.origin_url).toBe(ORIGIN_URL);
	});

	test("a site manager cannot change the tunnel or its speed limits", async () => {
		expect(await refusal(await send(member, "PUT", `/origins/${originId}`, { tunnelId: null }))).toContain("which tunnel an origin uses");
		expect(await refusal(await send(member, "PUT", `/origins/${originId}`, { tunnelFromHomeMbps: 500 }))).toContain("speed limits");
		expect(await refusal(await send(member, "PUT", `/origins/${originId}`, { tunnelToHomeMbps: 1 }))).toContain("speed limits");
		expect(await refusal(await send(member, "POST", `/sites/${siteId}/origins`, { name: "Second", originUrl: "http://192.168.50.2", tunnelId }))).toContain(
			"which tunnel an origin uses",
		);
		const origin = (await repository.originById(originId))!;
		expect(origin.tunnel_id).toBe(tunnelId);
		expect(Number(origin.tunnel_from_home_bps)).toBe(5_000_000);
		expect(Number(origin.tunnel_to_home_bps)).toBe(0);
	});

	test("a site manager may still rename the site and add a direct origin", async () => {
		expect((await send(member, "PUT", `/sites/${siteId}`, { name: "Tunnel permissions renamed", originUrl: ORIGIN_URL })).status).toBe(200);
		expect((await send(member, "POST", `/sites/${siteId}/origins`, { name: "Direct", originUrl: "http://direct.test" })).status).toBe(201);
	});

	test("the site form shows and changes the tunnel of the first origin", async () => {
		const site = siteView((await repository.siteById(siteId))!, await repository.primaryOrigin(siteId));
		expect(site.tunnelId).toBe(tunnelId);
		expect(site.tunnelFromHomeMbps).toBe(5);
		expect(await refusal(await send(member, "PUT", `/sites/${siteId}`, { tunnelId: null }))).toContain("which tunnel an origin uses");
		expect(await refusal(await send(member, "PUT", `/sites/${siteId}`, { tunnelFromHomeMbps: 500 }))).toContain("speed limits");
		expect((await send(member, "PUT", `/sites/${siteId}`, { originUrl: ORIGIN_URL, tunnelId, tunnelFromHomeMbps: 5, tunnelToHomeMbps: 0 })).status).toBe(200);
		expect((await send(admin, "PUT", `/sites/${siteId}`, { tunnelId, tunnelFromHomeMbps: 12, tunnelToHomeMbps: 3 })).status).toBe(200);
		let origin = (await repository.originById(originId))!;
		expect(Number(origin.tunnel_from_home_bps)).toBe(12_000_000);
		expect(Number(origin.tunnel_to_home_bps)).toBe(3_000_000);
		expect((await send(admin, "PUT", `/sites/${siteId}`, { tunnelId: null })).status).toBe(200);
		origin = (await repository.originById(originId))!;
		expect(origin.tunnel_id).toBeNull();
		expect(Number(origin.tunnel_from_home_bps)).toBe(0);
		expect((await send(admin, "PUT", `/sites/${siteId}`, { tunnelId: "tunnel_missing" })).status).toBe(400);
		expect((await send(admin, "PUT", `/sites/${siteId}`, { tunnelId, tunnelFromHomeMbps: 5 })).status).toBe(200);
		origin = (await repository.originById(originId))!;
		expect(origin.tunnel_id).toBe(tunnelId);
		expect(Number(origin.tunnel_from_home_bps)).toBe(5_000_000);
		expect(Number(origin.tunnel_to_home_bps)).toBe(0);
	});

	test("an administrator changes all of it", async () => {
		const response = await send(admin, "PUT", `/origins/${originId}`, { originUrl: "http://192.168.50.11:8080", tunnelFromHomeMbps: 20, tunnelToHomeMbps: 40 });
		expect(response.status).toBe(200);
		const origin = (await repository.originById(originId))!;
		expect(origin.origin_url).toBe("http://192.168.50.11:8080");
		expect(Number(origin.tunnel_from_home_bps)).toBe(20_000_000);
		expect(Number(origin.tunnel_to_home_bps)).toBe(40_000_000);
	});
});

describe("tunnel settings of a stream", () => {
	test("a stream manager keeps ordinary control of a stream on a tunnel", async () => {
		const response = await send(member, "PUT", `/streams/${streamId}`, { name: "Renamed by a manager", tunnelId, tunnelFromHomeMbps: 5 });
		expect(response.status).toBe(200);
		expect((await repository.streamById(streamId))!.name).toBe("Renamed by a manager");
	});

	test("a stream manager cannot change the tunnel, the destination or the speed limits", async () => {
		expect(await refusal(await send(member, "PUT", `/streams/${streamId}`, { tunnelId: null }))).toContain("which tunnel a stream uses");
		expect(await refusal(await send(member, "PUT", `/streams/${streamId}`, { forwardHost: "192.168.50.1" }))).toContain("where a stream on a tunnel points");
		expect(await refusal(await send(member, "PUT", `/streams/${streamId}`, { forwardPort: forwardPort === 22 ? 23 : 22 }))).toContain(
			"where a stream on a tunnel points",
		);
		expect(await refusal(await send(member, "PUT", `/streams/${streamId}`, { tunnelFromHomeMbps: 500 }))).toContain("speed limits");
		const stream = (await repository.streamById(streamId))!;
		expect(stream.tunnel_id).toBe(tunnelId);
		expect(stream.forward_host).toBe("192.168.50.10");
		expect(Number(stream.forward_port)).toBe(forwardPort);
		expect(Number(stream.tunnel_from_home_bps)).toBe(5_000_000);
	});

	test("an administrator changes all of it", async () => {
		const response = await send(admin, "PUT", `/streams/${streamId}`, { forwardHost: "192.168.50.12", tunnelFromHomeMbps: 25 });
		expect(response.status).toBe(200);
		const stream = (await repository.streamById(streamId))!;
		expect(stream.forward_host).toBe("192.168.50.12");
		expect(Number(stream.tunnel_from_home_bps)).toBe(25_000_000);
	});
});

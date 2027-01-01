import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Web } from "@rabbit-company/web";
import { createHash, randomBytes } from "node:crypto";
import { config } from "../src/config.ts";
import { repository } from "../src/db/repository.ts";
import { registerTunnelAdminRoutes } from "../src/routes/tunnel-admin-routes.ts";
import { createAdminUser } from "../src/services/admin-user-service.ts";
import { createOrigin, originView, updateOrigin } from "../src/services/origin-pool-service.ts";
import { proxyRequest } from "../src/services/proxy-service.ts";
import { createAdminSession } from "../src/services/session-service.ts";
import { createSite } from "../src/services/site-service.ts";
import { StreamProxyManager } from "../src/services/stream-proxy-service.ts";
import { buildStream, streamRestartDiffers, streamView } from "../src/services/stream-service.ts";
import { tunnelService } from "../src/services/tunnel-service.ts";
import { TunnelAgent } from "../src/tunnel/agent.ts";
import type { SiteOriginRecord, SiteRecord } from "../src/types.ts";
import { unusedStreamPort } from "./helpers/stream-port.ts";

const HOME_NAME = "home-server.internal";
const body = randomBytes(2 * 1_024 * 1_024);
const sha = (value: Uint8Array) => createHash("sha256").update(value).digest("hex");
const log = { info() {}, warn() {}, error() {} };
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

async function until(condition: () => boolean, timeoutMs = 5_000): Promise<boolean> {
	const started = Date.now();
	while (!condition() && Date.now() - started < timeoutMs) await sleep(20);
	return condition();
}

let seenHost: string | null = null;
const home = Bun.serve({
	hostname: "127.0.0.1",
	port: 0,
	async fetch(request, server) {
		if (request.headers.get("upgrade") === "websocket") return server.upgrade(request) ? undefined : new Response("no", { status: 400 });
		const url = new URL(request.url);
		seenHost = request.headers.get("host");
		if (url.pathname === "/big") return new Response(body);
		if (url.pathname === "/upload") return Response.json({ sha: sha(new Uint8Array(await request.arrayBuffer())) });
		return Response.json({ path: url.pathname, host: request.headers.get("host") });
	},
	websocket: {
		message(socket, message) {
			socket.send(message);
		},
	},
});
const tcpHome = Bun.listen({
	hostname: "127.0.0.1",
	port: 0,
	allowHalfOpen: true,
	socket: {
		data(socket, data) {
			socket.write(data);
		},
		end(socket) {
			socket.end("bye");
		},
		close() {},
		error() {},
	},
});
const udpHome = await Bun.udpSocket({
	hostname: "127.0.0.1",
	port: tcpHome.port,
	binaryType: "buffer",
	socket: {
		data(socket, data, port, address) {
			socket.send(Buffer.concat([Buffer.from("echo:"), data]), port, address);
		},
	},
});

const app = new Web();
registerTunnelAdminRoutes(app);

let site: SiteRecord;
let origin: SiteOriginRecord;
let tunnelId = "";
let token = "";
let agent: TunnelAgent;
let cookie = "";
const managers: Array<{ manager: StreamProxyManager; id: string }> = [];

function startAgent(value: string): TunnelAgent {
	const started = new TunnelAgent({ token: value, version: "test", log, resolve: async (host) => (host === HOME_NAME ? "127.0.0.1" : host) });
	started.start();
	return started;
}

function api(path: string, init: RequestInit = {}): Request {
	const headers: Record<string, string> = { ...(init.headers as Record<string, string>), cookie };
	if (init.method && init.method !== "GET") headers["x-burrowgate-admin"] = "1";
	return new Request(`http://admin.test/_burrowgate/api/admin/tunnels${path}`, { ...init, headers });
}

function proxied(path: string, init: RequestInit = {}, record = origin) {
	return proxyRequest(
		new Request(`http://tunnel-site.test${path}`, init),
		site,
		"127.0.0.1",
		null,
		undefined,
		null,
		false,
		null,
		record.origin_url,
		undefined,
		record,
	);
}

beforeAll(async () => {
	config.tunnel.port = await unusedStreamPort();
	const user = await createAdminUser({ username: `tunnel-admin-${crypto.randomUUID()}`, password: "password123", role: "administrator" }, "test-suite");
	cookie = (await createAdminSession(new Request("http://admin.test/"), user.username, user.id)).cookie.split(";")[0]!;
	const created = await app.handle(
		api("", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ name: "Home", addresses: "127.0.0.1" }) }),
	);
	expect(created.status).toBe(201);
	const payload = (await created.json()) as { tunnel: { id: string; addresses: string[] }; token: string };
	tunnelId = payload.tunnel.id;
	token = payload.token;
	expect(payload.tunnel.addresses).toEqual([`127.0.0.1:${config.tunnel.port}`]);
	site = (await createSite({ name: "Tunnel site", publicHost: "tunnel-site.test", originUrl: `http://${HOME_NAME}:${home.port}`, tunnelId })).site;
	origin = (await repository.primaryOrigin(site.id))!;
	expect(origin.tunnel_id).toBe(tunnelId);
	agent = startAgent(token);
	expect(await until(() => tunnelService.status(tunnelId).connected)).toBe(true);
});

afterAll(async () => {
	for (const { manager, id } of managers) {
		await manager.remove(id);
		await repository.deleteStream(id);
	}
	await agent?.stop();
	await tunnelService.stop();
	await home.stop(true);
	tcpHome.stop(true);
	udpHome.close();
});

describe("home tunnel", () => {
	test("the listing needs an administrator and never returns the token or its hash", async () => {
		const anonymous = await app.handle(new Request("http://admin.test/_burrowgate/api/admin/tunnels"));
		expect(anonymous.status).toBe(401);
		const member = await createAdminUser({ username: `tunnel-member-${crypto.randomUUID()}`, password: "password123", role: "member" }, "test-suite");
		const memberCookie = (await createAdminSession(new Request("http://admin.test/"), member.username, member.id)).cookie.split(";")[0]!;
		const forbidden = await app.handle(new Request("http://admin.test/_burrowgate/api/admin/tunnels", { headers: { cookie: memberCookie } }));
		expect(forbidden.status).toBe(403);
		const noCsrf = await app.handle(
			new Request("http://admin.test/_burrowgate/api/admin/tunnels", {
				method: "POST",
				headers: { cookie, "content-type": "application/json" },
				body: JSON.stringify({ name: "Nope", addresses: "127.0.0.1" }),
			}),
		);
		expect(noCsrf.status).toBe(403);
		const listed = await app.handle(api(""));
		const text = await listed.text();
		expect(listed.status).toBe(200);
		expect(text).not.toContain("token");
		expect(text).not.toContain((await repository.tunnelById(tunnelId))!.token_hash);
		const parsed = JSON.parse(text) as { items: Array<{ id: string; status: { connected: boolean; encryption: { cipher: string; postQuantum: boolean } } }> };
		const item = parsed.items.find((entry) => entry.id === tunnelId)!;
		expect(item.status.connected).toBe(true);
		expect(item.status.encryption.cipher).toMatch(/AES_(128|256)_GCM/u);
		expect(item.status.encryption.postQuantum).toBe(true);
	});

	test("an HTTP request reaches a home origin that only the agent can resolve", async () => {
		const { response } = await proxied("/hello?x=1");
		expect(response.status).toBe(200);
		expect(((await response.json()) as { path: string }).path).toBe("/hello");
		expect(seenHost).toBe("tunnel-site.test");
		expect(originView(origin).tunnelId).toBe(tunnelId);
	});

	test("large bodies survive in both directions", async () => {
		const download = await proxied("/big");
		expect(sha(new Uint8Array(await download.response.arrayBuffer()))).toBe(sha(body));
		const upload = await proxied("/upload", { method: "POST", body, headers: { "content-length": String(body.byteLength) } });
		expect(((await upload.response.json()) as { sha: string }).sha).toBe(sha(body));
	});

	test("the same origin without a tunnel is fetched directly and fails to resolve", async () => {
		await expect(proxied("/hello", {}, { ...origin, tunnel_id: null })).rejects.toThrow();
		expect(tunnelService.fetchOptions({ ...origin, tunnel_id: null }, { protocol: "http2" } as never)).toEqual({ protocol: "http2" } as never);
		expect(tunnelService.fetchOptions(origin, { protocol: "http3" } as never).protocol).toBeUndefined();
		expect(tunnelService.fetchOptions(origin, { protocol: "http2" } as never).protocol).toBeUndefined();
		expect(tunnelService.webSocketProxy({ ...origin, tunnel_id: null })).toBeUndefined();
	});

	test("a WebSocket reaches the home origin through the tunnel", async () => {
		const proxy = tunnelService.webSocketProxy(origin)!;
		expect(proxy.startsWith("http://")).toBe(true);
		const echoed = await new Promise<string>((resolve) => {
			const socket = new (WebSocket as unknown as new (url: string, options: { proxy: string }) => WebSocket)(`ws://${HOME_NAME}:${home.port}/ws`, { proxy });
			const timer = setTimeout(() => resolve("timeout"), 4_000);
			socket.onopen = () => socket.send("over the tunnel");
			socket.onmessage = (event) => {
				clearTimeout(timer);
				resolve(String(event.data));
				socket.close();
			};
			socket.onerror = () => {
				clearTimeout(timer);
				resolve("error");
			};
		});
		expect(echoed).toBe("over the tunnel");
	});

	test("the local WebSocket proxy refuses callers without its secret", async () => {
		const proxy = new URL(tunnelService.webSocketProxy(origin)!);
		const reply = await new Promise<string>((resolve) => {
			let received = "";
			void Bun.connect({
				hostname: proxy.hostname,
				port: Number(proxy.port),
				socket: {
					open(socket) {
						socket.write(
							`CONNECT ${HOME_NAME}:${home.port} HTTP/1.1\r\nHost: ${HOME_NAME}\r\nProxy-Authorization: Basic ${btoa(`${proxy.username}:wrong`)}\r\n\r\n`,
						);
					},
					data(_socket, data) {
						received += data.toString();
					},
					close() {
						resolve(received);
					},
					error() {
						resolve(received);
					},
				},
			});
			setTimeout(() => resolve(received), 3_000);
		});
		expect(reply.startsWith("HTTP/1.1 403")).toBe(true);
	});

	test("a speed limit from home slows a download to the configured rate", async () => {
		const limited = await updateOrigin(site.id, origin.id, { tunnelFromHomeMbps: 8 });
		expect(originView(limited).tunnelFromHomeMbps).toBe(8);
		const started = performance.now();
		const { response } = await proxied("/big", {}, limited);
		expect((await response.arrayBuffer()).byteLength).toBe(body.byteLength);
		const seconds = (performance.now() - started) / 1_000;
		expect(seconds).toBeGreaterThan(1.2);
		expect(seconds).toBeLessThan(4);
		origin = await updateOrigin(site.id, origin.id, { tunnelFromHomeMbps: 0 });
	}, 15_000);

	test("speed limits are validated", async () => {
		await expect(updateOrigin(site.id, origin.id, { tunnelToHomeMbps: -1 })).rejects.toThrow("megabits");
		await expect(updateOrigin(site.id, origin.id, { tunnelToHomeMbps: 0.01 })).rejects.toThrow("between");
		await expect(createOrigin(site.id, { name: "Ghost", originUrl: "http://10.0.0.9", tunnelId: "tunnel_missing" })).rejects.toThrow("does not exist");
	});

	test("TCP and UDP streams reach home through the tunnel", async () => {
		const port = await unusedStreamPort();
		const record = await buildStream({
			name: `tunnel-stream-${crypto.randomUUID()}`,
			incomingPort: port,
			forwardHost: HOME_NAME,
			forwardPort: tcpHome.port,
			tcpEnabled: true,
			udpEnabled: true,
			tunnelId,
		});
		expect(streamView(record).tunnelId).toBe(tunnelId);
		expect(streamRestartDiffers(record, { ...record, tunnel_id: null })).toBe(true);
		expect(streamRestartDiffers(record, { ...record, tunnel_from_home_bps: "0" as unknown as number })).toBe(false);
		await repository.saveStream(record);
		const manager = new StreamProxyManager();
		managers.push({ manager, id: record.id });
		await manager.apply(record);

		const tcp = await new Promise<string>((resolve) => {
			let received = "";
			const timer = setTimeout(() => resolve(`${received}<timeout>`), 4_000);
			void Bun.connect({
				hostname: "127.0.0.1",
				port,
				allowHalfOpen: true,
				socket: {
					open(socket) {
						socket.write("hello");
					},
					data(socket, data) {
						received += data.toString();
						if (received === "hello") socket.end();
					},
					close() {
						clearTimeout(timer);
						resolve(received);
					},
					error() {},
				},
			});
		});
		expect(tcp).toBe("hello");

		const halfClosed = await new Promise<string>((resolve) => {
			let received = "";
			const timer = setTimeout(() => resolve(`${received}<timeout>`), 4_000);
			void Bun.connect({
				unix: tunnelService.gateway.socketPath(tunnelService.streamTarget(record)!),
				allowHalfOpen: true,
				socket: {
					open(socket) {
						socket.write("hello");
						setTimeout(() => socket.shutdown(), 100);
					},
					data(_socket, data) {
						received += data.toString();
					},
					end(socket) {
						socket.end();
					},
					close() {
						clearTimeout(timer);
						resolve(received);
					},
					error() {},
				},
			});
		});
		expect(halfClosed).toBe("hellobye");

		const replies: string[] = [];
		const client = await Bun.udpSocket({
			hostname: "127.0.0.1",
			port: 0,
			binaryType: "buffer",
			socket: {
				data(_socket, data) {
					replies.push(data.toString());
				},
			},
		});
		client.send("one", port, "127.0.0.1");
		expect(await until(() => replies.length === 1, 4_000)).toBe(true);
		client.send("two", port, "127.0.0.1");
		expect(await until(() => replies.length === 2, 4_000)).toBe(true);
		client.close();
		expect(replies).toEqual(["echo:one", "echo:two"]);

		const removal = await app.handle(api(`/${tunnelId}`, { method: "DELETE" }));
		expect(removal.status).toBe(400);
		expect(((await removal.json()) as { error: string }).error).toContain("Move them off the tunnel first");
	});

	test("usage is recorded per origin and stream", async () => {
		const response = await app.handle(api(`/${tunnelId}/usage?range=1h`));
		expect(response.status).toBe(200);
		const usage = (await response.json()) as {
			totals: { toHomeBytes: number; fromHomeBytes: number };
			points: unknown[];
			routes: Array<{ key: string; label: string; kind: string; fromHomeBytes: number; udpBytes: number }>;
		};
		expect(usage.totals.fromHomeBytes).toBeGreaterThan(body.byteLength * 2);
		expect(usage.totals.toHomeBytes).toBeGreaterThan(body.byteLength);
		expect(usage.points.length).toBeGreaterThanOrEqual(60);
		const originRoute = usage.routes.find((route) => route.key === `origin:${origin.id}`)!;
		expect(originRoute.label).toContain("Tunnel site");
		expect(originRoute.kind).toBe("origin");
		const streamRoute = usage.routes.find((route) => route.kind === "stream")!;
		expect(streamRoute.udpBytes).toBeGreaterThan(0);
		expect((await app.handle(api(`/${tunnelId}/usage?range=2y`))).status).toBe(400);
	});

	test("a speed test measures both directions and is stored with the tunnel", async () => {
		const response = await app.handle(
			api(`/${tunnelId}/speed-test`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ seconds: 1 }) }),
		);
		expect(response.status).toBe(200);
		const { result } = (await response.json()) as {
			result: { toHomeBps: number; fromHomeBps: number; latencyMs: number; udp: { reachable: boolean; lossPercent: number } };
		};
		expect(result.toHomeBps).toBeGreaterThan(10_000_000);
		expect(result.fromHomeBps).toBeGreaterThan(10_000_000);
		expect(result.latencyMs).toBeGreaterThanOrEqual(0);
		expect(result.udp.reachable).toBe(true);
		const detail = (await (await app.handle(api(`/${tunnelId}`))).json()) as { tunnel: { speedTest: { toHomeBps: number } } };
		expect(detail.tunnel.speedTest.toHomeBps).toBe(result.toHomeBps);
	}, 20_000);

	test("requests fail cleanly while the agent is away and recover when it returns", async () => {
		await agent.stop();
		expect(await until(() => !tunnelService.status(tunnelId).connected)).toBe(true);
		await expect(proxied("/hello")).rejects.toThrow();
		agent = startAgent(token);
		expect(await until(() => tunnelService.status(tunnelId).connected)).toBe(true);
		const { response } = await proxied("/back");
		expect(((await response.json()) as { path: string }).path).toBe("/back");
	});

	test("replacing the token disconnects the old agent and only the new token connects", async () => {
		const rotated = await app.handle(api(`/${tunnelId}/token`, { method: "POST" }));
		expect(rotated.status).toBe(200);
		const next = ((await rotated.json()) as { token: string }).token;
		expect(next).not.toBe(token);
		expect(await until(() => !tunnelService.status(tunnelId).connected)).toBe(true);
		await sleep(1_500);
		expect(tunnelService.status(tunnelId).connected).toBe(false);
		expect(agent.status().servers[0]!.state).toBe("refused");
		await agent.stop();
		token = next;
		agent = startAgent(token);
		expect(await until(() => tunnelService.status(tunnelId).connected)).toBe(true);
	}, 15_000);

	test("a disabled tunnel drops its agent and the listener closes when nothing needs it", async () => {
		const disabled = await app.handle(
			api(`/${tunnelId}`, { method: "PUT", headers: { "content-type": "application/json" }, body: JSON.stringify({ enabled: false }) }),
		);
		expect(disabled.status).toBe(200);
		expect(tunnelService.status(tunnelId).connected).toBe(false);
		expect(tunnelService.listener().listening).toBe(false);
		const enabled = await app.handle(
			api(`/${tunnelId}`, { method: "PUT", headers: { "content-type": "application/json" }, body: JSON.stringify({ enabled: true, fromHomeMbps: 50 }) }),
		);
		expect(((await enabled.json()) as { tunnel: { fromHomeMbps: number } }).tunnel.fromHomeMbps).toBe(50);
		expect(tunnelService.listener().listening).toBe(true);
		expect(await until(() => tunnelService.status(tunnelId).connected, 40_000)).toBe(true);
	}, 50_000);
});

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import type { Subprocess } from "bun";

const ROOT = resolve(import.meta.dir, "../..");
const HELPER = join(import.meta.dir, "cluster-node.ts");

let nextPort = 20_000 + Math.floor(Math.random() * 2_000) * 4;

function portsFree(first: number, count: number): boolean {
	for (let port = first; port < first + count; port += 1) {
		try {
			Bun.listen({ hostname: "0.0.0.0", port, socket: { data() {} } }).stop(true);
		} catch {
			return false;
		}
	}
	return true;
}

export interface ClusterTestServer {
	name: string;
	directory: string;
	http: number;
	https: number;
	mesh: number;
	adminUrl: string;
	process: Subprocess<"pipe", "pipe", "inherit"> | null;
	pending: Map<string, (value: unknown) => void>;
	log: string[];
}

export function createServer(name: string): ClusterTestServer {
	while (!portsFree(nextPort, 4)) nextPort += 4;
	const http = nextPort;
	nextPort += 4;
	return {
		name,
		directory: mkdtempSync(join(tmpdir(), `burrowgate-cluster-${name}-`)),
		http,
		https: http + 1,
		mesh: http + 2,
		adminUrl: `https://127.0.0.1:${http + 1}`,
		process: null,
		pending: new Map(),
		log: [],
	};
}

export function serverEnvironment(server: ClusterTestServer): Record<string, string> {
	const environment: Record<string, string> = {};
	for (const [key, value] of Object.entries(process.env)) {
		if (value !== undefined && !key.startsWith("BG_") && key !== "DATABASE_URL") environment[key] = value;
	}
	return {
		...environment,
		DATABASE_URL: `sqlite://${join(server.directory, "burrowgate.db")}`,
		BG_MASTER_KEY: "cluster-test-master-key-with-enough-characters",
		BG_DATA_DIR: server.directory,
		BG_HOST: "127.0.0.1",
		BG_HTTP_PORT: String(server.http),
		BG_HTTPS_PORT: String(server.https),
		BG_HA_PORT: String(server.mesh),
		BG_HA_NODE_NAME: server.name,
		BG_UPDATE_CHECK_ENABLED: "false",
		BG_CONNECTIVITY_MONITOR_ENABLED: "false",
		BG_FIREWALL_SYNC_ENABLED: "false",
		BG_FILE_LOGGING_ENABLED: "false",
		BG_GEOIP_ENABLED: "false",
		BG_CROWDSEC_ENABLED: "false",
		BG_SEED_DEFAULT_SITE: "true",
	};
}

export async function startServer(server: ClusterTestServer): Promise<void> {
	const child = Bun.spawn(["bun", HELPER], { cwd: ROOT, env: serverEnvironment(server), stdin: "pipe", stdout: "pipe", stderr: "inherit" });
	server.process = child;
	let ready!: () => void;
	const started = new Promise<void>((resolveReady) => {
		ready = resolveReady;
	});
	void (async () => {
		let buffer = "";
		const decoder = new TextDecoder();
		for await (const chunk of child.stdout) {
			buffer += decoder.decode(chunk, { stream: true });
			for (;;) {
				const end = buffer.indexOf("\n");
				if (end < 0) break;
				const line = buffer.slice(0, end);
				buffer = buffer.slice(end + 1);
				if (line === "@@ready") ready();
				else if (line.startsWith("@@")) {
					const message = JSON.parse(line.slice(2)) as { id: string; value: unknown };
					server.pending.get(message.id)?.(message.value);
					server.pending.delete(message.id);
				} else server.log.push(line);
			}
		}
	})();
	const exited = child.exited.then((code) => {
		throw new Error(`${server.name} exited with code ${code} before it was ready\n${server.log.slice(-20).join("\n")}`);
	});
	await Promise.race([started, exited]);
}

export async function stopServer(server: ClusterTestServer): Promise<void> {
	const child = server.process;
	if (!child) return;
	server.process = null;
	child.kill("SIGKILL");
	await child.exited.catch(() => undefined);
}

export function removeServer(server: ClusterTestServer): void {
	rmSync(server.directory, { recursive: true, force: true });
}

export async function command<T = unknown>(server: ClusterTestServer, name: string, argument = ""): Promise<T> {
	const child = server.process;
	if (!child) throw new Error(`${server.name} is not running`);
	const id = crypto.randomUUID();
	const answer = new Promise<unknown>((resolveAnswer) => server.pending.set(id, resolveAnswer));
	child.stdin.write(`${id} ${name} ${argument}\n`);
	await child.stdin.flush();
	const value = await answer;
	if (value && typeof value === "object" && "error" in value) throw new Error(String((value as { error: unknown }).error));
	return value as T;
}

export async function api<T = any>(
	server: ClusterTestServer,
	cookie: string,
	method: string,
	path: string,
	body?: unknown,
): Promise<{ status: number; body: T }> {
	const response = await fetch(`http://127.0.0.1:${server.http}/_burrowgate/api/admin${path}`, {
		method,
		headers: {
			cookie,
			"x-burrowgate-admin": "1",
			origin: `http://127.0.0.1:${server.http}`,
			...(body !== undefined && { "content-type": "application/json" }),
		},
		body: body === undefined ? undefined : JSON.stringify(body),
	});
	return { status: response.status, body: (await response.json().catch(() => null)) as T };
}

export async function waitFor<T>(what: string, probe: () => Promise<T | null | undefined | false>, timeoutMs = 45_000): Promise<T> {
	const deadline = Date.now() + timeoutMs;
	let last: unknown;
	for (;;) {
		try {
			const value = await probe();
			if (value) return value;
		} catch (error) {
			last = error;
		}
		if (Date.now() > deadline) throw new Error(`Timed out waiting for ${what}${last ? `: ${last instanceof Error ? last.message : String(last)}` : ""}`);
		await Bun.sleep(200);
	}
}

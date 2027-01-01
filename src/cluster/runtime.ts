import { Database } from "bun:sqlite";
import { AsyncLocalStorage } from "node:async_hooks";
import { appendFile, chmod, mkdir, rename, rm } from "node:fs/promises";
import { join } from "node:path";
import { ClusterError, ClusterNode, type ClusterStatus } from "@rabbit-company/cluster";
import { loadIdentity, readRoster, writeRoster } from "@rabbit-company/cluster/files";
import { LeaderCalls, RequestForwarder } from "@rabbit-company/cluster/leader";
import { Mesh, fingerprintOf, joinCluster, type Roster } from "@rabbit-company/cluster/mesh";
import { SqliteLogStore, removeSqliteLog, type SqliteChange, type SqliteLogStoreOptions } from "@rabbit-company/cluster/sqlite";
import { config, type RequestTransport } from "../config.ts";
import { migrate } from "../db/migrate.ts";
import { repository } from "../db/repository.ts";
import { Logger } from "../logger.ts";
import {
	decryptSecret,
	encryptSecret,
	hasOperatorConfiguredMasterKey,
	installMasterKeyFromPrimary,
	masterSecretForReplication,
} from "../services/secret-encryption-service.ts";
import type { AdminSessionRecord } from "../types.ts";
import { APP_VERSION } from "../ui/layout.ts";
import { decodeClusterValue, describeClusterError, encodeClusterValue, reviveClusterError, type ClusterErrorShape } from "./codec.ts";
import { CLUSTER_WRITE_METHODS, ClusterUnavailableError, installClusterGate, type ClusterGate } from "./gate.ts";
import { queueClusterRefresh } from "./refresh.ts";
import { CLUSTER_ENTITY_TABLES, CLUSTER_LOCAL_COLUMNS, CLUSTER_TABLES } from "./tables.ts";

const REPOSITORY_CALL = "burrowgate/repository";
const ADMIN_SESSION_CALL = "burrowgate/admin-session";
const LEAVE_CALL = "burrowgate/leave";
const KEY_REQUEST = "burrowgate/master-key";
const KEY_CHECK_PLAINTEXT = "burrowgate-cluster-key-check";
const FORWARDED_HEADERS = ["cookie", "authorization", "x-burrowgate-admin", "content-type"];
const JOIN_CODE_TTL_MS = 15 * 60 * 1000;
const FIRST_COPY_TIMEOUT_MS = 10_000;
const TICK_INTERVAL_MS = 50;
const FLUSH_INTERVAL_MS = 100;
const ELECTION_TIMEOUT_MS = 10_000;
const CONFIRM_TIMEOUT_MS = 15_000;
const WRITE_TIMEOUT_MS = 15_000;
const LEADERLESS_WRITE_TIMEOUT_MS = 3_000;
const OFFLINE_WRITE_TIMEOUT_MS = 2_500;
const KEY_WAIT_MS = 30_000;

const OUTBOX_LIMIT = 20_000;
const OUTBOX_INTERVAL_MS = 2_000;
const OFFLINE_INSERTS: Record<string, string> = {
	insertSession: "access_sessions",
	insertAdmin: "admin_sessions",
	insertRule: "ip_rules",
	insertStreamRule: "stream_ip_rules",
};

const KEPT_WITHOUT_LEADER = new Set(["cluster_no_leader", "cluster_unconfirmed", "cluster_upgrade_pending"]);

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export interface ClusterNodeSettings {
	id: string;
	address?: string;
	legacyMembers?: number;
}

export interface ClusterMemberView {
	id: string;
	name: string | null;
	version: string | null;
	adminUrl: string | null;
	address: string | null;
	self: boolean;
	leader: boolean;
	voter: boolean;
	connected: boolean;
	sameVersion: boolean;
	roundTripMs: number | null;
	behind: number | null;
}

export interface ClusterStatusView {
	supported: boolean;
	mode: "off" | "waiting" | "on";
	role: "standalone" | "leader" | "follower" | "candidate" | "waiting";
	nodeId: string;
	nodeName: string;
	selfAdminUrl: string | null;
	version: string;
	port: number;
	leaderId: string | null;
	leaderName: string | null;
	leaderReachable: boolean;
	term: number;
	degraded: boolean;
	writable: boolean;
	notice: string | null;
	members: ClusterMemberView[];
}

interface WriteScope {
	tables: Set<string>;
	streams: Set<string>;
}

interface Active {
	settings: ClusterNodeSettings;
	connection: Database;
	store: SqliteLogStore;
	node: ClusterNode;
	mesh: Mesh;
	calls: LeaderCalls;
	forwarder: RequestForwarder;
	ticker: ReturnType<typeof setInterval>;
	flusher: ReturnType<typeof setInterval>;
	flushedMark: number;
	flushing: boolean;
	lastLeaderAt: number;
	wasLeader: boolean;
}

type ForwardedHandler = (request: Request, transport: RequestTransport) => Promise<Response>;
type WritableRepository = Record<string, (...args: unknown[]) => Promise<unknown>>;

function directory(): string {
	return join(config.dataDirectory, "cluster");
}

function settingsPath(): string {
	return join(directory(), "node.json");
}

function rosterPath(): string {
	return join(directory(), "roster.json");
}

function outboxPath(): string {
	return join(config.dataDirectory, "cluster-outbox.jsonl");
}

function identityPath(): string {
	return join(directory(), "identity.json");
}

export function clusterDatabaseFile(): string | null {
	const url = config.databaseUrl;
	if (url.includes(":memory:")) return null;
	const match = /^(?:sqlite|file):(?:\/\/)?(.*)$/u.exec(url);
	if (!match) return null;
	const path = (match[1] ?? "").split("?")[0];
	return path || null;
}

async function readSettings(): Promise<ClusterNodeSettings | null> {
	const file = Bun.file(settingsPath());
	if (!(await file.exists())) return null;
	const parsed = (await file.json()) as Partial<ClusterNodeSettings>;
	if (typeof parsed.id !== "string" || !parsed.id) throw new Error(`${settingsPath()} does not name this server, so the cluster cannot start`);
	return {
		id: parsed.id,
		...(typeof parsed.address === "string" && parsed.address && { address: parsed.address }),
		...(typeof parsed.legacyMembers === "number" && parsed.legacyMembers > 0 && { legacyMembers: parsed.legacyMembers }),
	};
}

async function writeSettings(settings: ClusterNodeSettings): Promise<void> {
	await mkdir(directory(), { recursive: true, mode: 0o700 });
	const temporary = `${settingsPath()}.tmp-${crypto.randomUUID()}`;
	await Bun.write(temporary, JSON.stringify(settings, null, "\t"));
	await chmod(temporary, 0o600);
	await rename(temporary, settingsPath());
}

async function keepIdentity(identity: { certificate: string; privateKey: string }): Promise<void> {
	if (await Bun.file(identityPath()).exists()) return;
	try {
		const fingerprint = await fingerprintOf(identity.certificate);
		const temporary = `${identityPath()}.tmp-${crypto.randomUUID()}`;
		await Bun.write(temporary, JSON.stringify({ certificate: identity.certificate, privateKey: identity.privateKey, fingerprint }));
		await chmod(temporary, 0o600);
		await rename(temporary, identityPath());
	} catch (error) {
		Logger.warn("Cluster: the certificate of the previous cluster could not be kept, so this server uses a new one", { error });
	}
}

async function confirmedSoon<T>(confirmation: Promise<T>): Promise<T> {
	let timer: ReturnType<typeof setTimeout> | undefined;
	confirmation.catch(() => undefined);
	try {
		return await Promise.race([
			confirmation,
			new Promise<never>((_resolve, reject) => {
				timer = setTimeout(() => reject(new ClusterError("timeout", "The change was not confirmed in time")), OFFLINE_WRITE_TIMEOUT_MS);
			}),
		]);
	} finally {
		clearTimeout(timer);
	}
}

export function clusterAddressFor(adminUrl: string, port: number): string {
	const host = new URL(adminUrl).hostname;
	return `${host.includes(":") && !host.startsWith("[") ? `[${host}]` : host}:${port}`;
}

function unavailable(error: unknown, led = false): Error {
	if (!(error instanceof ClusterError)) return error instanceof Error ? error : new Error(String(error));
	if (error.code === "timeout" && led) {
		return new ClusterUnavailableError(
			"The other servers did not confirm this change in time. It is kept on this server and becomes final once they are reachable again, or is dropped if another server takes over. Check whether it was applied before trying again.",
			"cluster_unconfirmed",
		);
	}
	if (error.code === "unknown_outcome") {
		return new ClusterUnavailableError(
			"The cluster changed its leader while this change was being saved. Check whether the change was applied before trying again.",
			"cluster_unknown_outcome",
		);
	}
	if (["not_leader", "not_ready", "transferring", "unreachable", "timeout", "discarded"].includes(error.code)) {
		return new ClusterUnavailableError("No cluster leader can be reached right now, so the change was not saved. Try again in a moment.", "cluster_no_leader");
	}
	return error;
}

export async function clearLegacyClusterState(): Promise<void> {
	await repository.updateHaClusterConfigAndResetMembership({
		enabled: true,
		role: "primary",
		nodeName: config.ha.nodeName,
		primaryUrl: null,
		primaryAdminUrl: null,
		sharedTokenEncrypted: null,
		selfAdminUrl: config.ha.selfAdminUrl,
		clusterEpoch: 0,
	});
}

class ClusterRuntime {
	#active: Active | null = null;
	#waiting: string | null = null;
	#starting: Promise<void> | null = null;
	#bootedAt = Date.now();
	#rejection: string | null = null;
	#forwardedHandler: ForwardedHandler | null = null;
	readonly #scope = new AsyncLocalStorage<WriteScope>();
	readonly #confirmedOnly = new AsyncLocalStorage<boolean>();
	readonly #clients = new WeakMap<Request, string>();
	readonly #forwardedClients = new WeakMap<Request, string>();
	readonly #peerNames = new Map<string, Record<string, string>>();
	#outbox: number | null = null;
	#outboxQueue: Promise<void> = Promise.resolve();
	#outboxCheckedAt = 0;
	#delivering = false;

	get supported(): boolean {
		return clusterDatabaseFile() !== null;
	}

	get enabled(): boolean {
		return this.#active !== null;
	}

	get waiting(): boolean {
		return this.#waiting !== null;
	}

	get nodeId(): string | null {
		return this.#active?.settings.id ?? null;
	}

	leads(): boolean {
		if (this.#waiting) return false;
		const active = this.#active;
		if (!active) return true;
		return active.node.status().role === "leader" && this.#fence(active) === null;
	}

	async boot(runMigrations: () => Promise<void> = migrate): Promise<void> {
		this.#bootedAt = Date.now();
		const settings = this.supported ? await readSettings() : null;
		if (!settings) {
			await this.#forgetLeftovers();
			await runMigrations();
			return;
		}
		await this.#start(settings, runMigrations);
	}

	async #forgetLeftovers(): Promise<void> {
		const file = clusterDatabaseFile();
		if (!file || !(await Bun.file(file).exists())) return;
		const connection = new Database(file);
		try {
			if (!removeSqliteLog(connection)) return;
		} finally {
			connection.close();
		}
		await rm(outboxPath(), { force: true }).catch(() => undefined);
		Logger.warn("Cluster: the database still belonged to a cluster but this server's cluster folder is gone, so it runs on its own with the data it has");
	}

	setWaiting(reason: string | null): void {
		this.#waiting = reason;
		if (reason !== null && !this.#active) installClusterGate(this.#waitingGate(reason));
		if (reason === null && !this.#active) installClusterGate(null);
	}

	onForwardedRequest(handler: ForwardedHandler): void {
		this.#forwardedHandler = handler;
	}

	rememberClient(request: Request, address: string | undefined | null): void {
		if (address) this.#clients.set(request, address);
	}

	forwardedClient(request: Request): string | null {
		return this.#forwardedClients.get(request) ?? null;
	}

	ready(): boolean {
		const active = this.#active;
		if (!active) return true;
		const status = active.node.status();
		if (status.role === "leader") return true;
		if (this.#leaderReachable(active)) return true;
		const upgrading = active.mesh.status().peers.some((peer) => peer.connected && peer.info?.version !== APP_VERSION);
		if (upgrading) return true;
		return Date.now() - Math.max(active.lastLeaderAt, this.#bootedAt) <= config.ha.disconnectedReadyGraceSeconds * 1_000;
	}

	async enable(settings: ClusterNodeSettings, identity?: { certificate: string; privateKey: string }): Promise<void> {
		if (this.#active) return;
		if (!this.supported) throw new Error("A cluster needs the SQLite database. This server uses another database, so it runs on its own.");
		await writeSettings(settings);
		try {
			if (identity) await keepIdentity(identity);
			await this.#start(settings, null);
		} catch (error) {
			await rm(directory(), { recursive: true, force: true }).catch(() => undefined);
			throw error;
		}
	}

	async createJoinCode(): Promise<string> {
		if (this.#waiting) throw new Error(this.#waiting);
		if (!this.supported) throw new Error("A cluster needs the SQLite database. This server uses another database, so it runs on its own.");
		if (!config.ha.selfAdminUrl) throw new Error("Save the address of this server first, so other servers know where to reach it");
		const address = clusterAddressFor(config.ha.selfAdminUrl, config.ha.port);
		if (!this.#active) await this.enable({ id: await repository.haNodeId(), address });
		const active = this.#active!;
		for (let waited = 0; waited < 3_000 && active.node.status().role !== "leader" && !active.node.status().leaderId; waited += 50) await Bun.sleep(50);
		if (active.node.status().role !== "leader")
			throw new Error("Only the leader hands out join codes. Open the dashboard of the leader and create the code there.");
		if (active.settings.address !== address) {
			await active.node.setMemberAddress(active.settings.id, address);
			active.settings.address = address;
			await writeSettings(active.settings);
		}
		return active.mesh.createJoinCode({ address, ttl: JOIN_CODE_TTL_MS });
	}

	async join(code: string): Promise<void> {
		if (this.#waiting) throw new Error(this.#waiting);
		if (!this.supported) throw new Error("A cluster needs the SQLite database. This server uses another database, so it runs on its own.");
		if (this.#active) {
			if (this.#active.node.status().config.members.length > 1) {
				throw new Error("This server already belongs to a cluster. Leave that cluster first, then join the new one.");
			}
			await this.leave();
		}
		if (!config.ha.selfAdminUrl) throw new Error("Save the address of this server first, so other servers know where to reach it");
		const id = await repository.haNodeId();
		const address = clusterAddressFor(config.ha.selfAdminUrl, config.ha.port);
		await mkdir(directory(), { recursive: true, mode: 0o700 });
		try {
			const identity = await loadIdentity(identityPath(), id);
			let roster: Roster;
			try {
				roster = await joinCluster({ code: code.trim(), id, identity, address, timeout: 20_000 });
			} catch (error) {
				throw new Error(
					error instanceof ClusterError && error.code === "invalid"
						? "That join code is not valid. Check that it was copied in full."
						: `The cluster did not accept this server. ${error instanceof Error ? error.message : String(error)}`,
				);
			}
			await this.#adoptMasterKey(id, identity, roster);
			await writeRoster(rosterPath(), roster);
			const settings: ClusterNodeSettings = { id, address };
			await writeSettings(settings);
			await this.#start(settings, null);
			await this.#firstCopy();
		} catch (error) {
			if (!this.#active) await rm(directory(), { recursive: true, force: true }).catch(() => undefined);
			throw error;
		}
	}

	async #firstCopy(): Promise<void> {
		const deadline = Date.now() + FIRST_COPY_TIMEOUT_MS;
		while (Date.now() < deadline) {
			const active = this.#active;
			if (!active) return;
			if (active.node.status().commitIndex > 0 && this.#leaderReachable(active)) return;
			await Bun.sleep(25);
		}
		Logger.warn("Cluster: this server joined, but the first copy from the leader has not arrived yet");
	}

	async adopt(settings: ClusterNodeSettings, roster: Roster): Promise<void> {
		await mkdir(directory(), { recursive: true, mode: 0o700 });
		await writeRoster(rosterPath(), roster);
		await writeSettings(settings);
		this.#waiting = null;
		await this.#start(settings, null);
	}

	async admit(member: { id: string; address: string; fingerprint: string }): Promise<Roster> {
		const active = this.#require();
		const node = this.#leading(active);
		const existing = node.status().config.members.find((item) => item.id === member.id);
		if (existing && existing.fingerprint !== member.fingerprint)
			throw new Error("A server with that name already belongs to the cluster with another identity");
		if (!existing) await node.addMember({ id: member.id, kind: "node", address: member.address, fingerprint: member.fingerprint });
		const status = node.status();
		return { generation: status.config.generation, index: status.configIndex, members: status.config.members };
	}

	async identity(id: string): Promise<{ fingerprint: string }> {
		await mkdir(directory(), { recursive: true, mode: 0o700 });
		const identity = await loadIdentity(identityPath(), id);
		return { fingerprint: identity.fingerprint };
	}

	async leave(): Promise<void> {
		const active = this.#active;
		if (!active) throw new Error("This server does not belong to a cluster");
		const status = active.node.status();
		const others = status.config.members.filter((member) => member.id !== active.settings.id);
		if (others.length > 0) {
			let announce = true;
			if (status.role === "leader") {
				try {
					await active.node.transferLeadership();
				} catch (error) {
					announce = false;
					Logger.warn(
						"Cluster: this server led the cluster and no other server could take over, so the others are left without a leader. Use Take over or Leave cluster on each of them",
						{ error },
					);
				}
			}
			if (announce) {
				try {
					await active.calls.call(LEAVE_CALL, encoder.encode(active.settings.id), { timeout: 10_000, catchUp: false });
				} catch (error) {
					Logger.warn("Cluster: the leader could not be told that this server leaves, so remove it from the list on the leader", { error });
				}
			}
		}
		await this.#teardown(true);
		await clearLegacyClusterState();
		Logger.warn("Cluster: this server left its cluster and runs on its own again");
	}

	async removeMember(id: string): Promise<void> {
		const active = this.#require();
		if (id === active.settings.id) throw new Error("Use Leave cluster on this server instead of removing it from its own list");
		await this.#leading(active).removeMember(id);
	}

	async transferLeadership(id?: string): Promise<void> {
		const active = this.#require();
		await this.#leading(active).transferLeadership(id);
	}

	async forceLeader(): Promise<void> {
		const active = this.#require();
		if (active.node.status().role === "leader") return;
		await active.node.forceLeader();
	}

	async setAddress(adminUrl: string): Promise<void> {
		const active = this.#active;
		if (!active) return;
		const address = clusterAddressFor(adminUrl, config.ha.port);
		if (active.settings.address === address) return;
		const change = encodeClusterValue({ id: active.settings.id, address });
		await active.calls.call("burrowgate/address", change, { timeout: 10_000 }).catch((error) => {
			throw unavailable(error);
		});
		active.settings.address = address;
		await writeSettings(active.settings);
	}

	async forward(request: Request, timeoutMs = 10_000): Promise<Response | null> {
		if (this.#waiting) return Response.json({ error: this.#waiting, code: "cluster_upgrade_pending" }, { status: 503 });
		const active = this.#active;
		if (!active || this.#forwardedClients.has(request)) return null;
		if (active.node.status().role === "leader") return null;
		if (!this.#leaderReachable(active)) timeoutMs = Math.min(timeoutMs, LEADERLESS_WRITE_TIMEOUT_MS);
		const headers = new Headers();
		for (const name of FORWARDED_HEADERS) {
			const value = request.headers.get(name);
			if (value) headers.set(name, value);
		}
		const hasBody = request.method !== "GET" && request.method !== "HEAD";
		const copy = new Request(request.url, { method: request.method, headers, body: hasBody ? await request.clone().arrayBuffer() : undefined });
		const transport: RequestTransport = new URL(request.url).protocol === "https:" ? "https" : "http";
		try {
			const response = await Promise.race([
				active.forwarder.forward(copy, { client: `${transport}|${this.#clients.get(request) ?? ""}` }),
				new Promise<never>((_, reject) => setTimeout(() => reject(new ClusterError("timeout", "The leader did not answer in time")), timeoutMs)),
			]);
			const responseHeaders = new Headers(response.headers);
			responseHeaders.delete("content-encoding");
			responseHeaders.delete("content-length");
			return new Response(await response.arrayBuffer(), { status: response.status, headers: responseHeaders });
		} catch (error) {
			Logger.error("Cluster: failed to hand a dashboard change to the leader", { error, url: request.url });
			return Response.json(
				{ error: "No cluster leader can be reached right now, so this server cannot save changes. Try again in a moment.", code: "cluster_no_leader" },
				{ status: 503 },
			);
		}
	}

	async resolveAdminSession(tokenHash: string): Promise<AdminSessionRecord | null> {
		const active = this.#active;
		if (!active || active.node.status().role === "leader") return null;
		try {
			const answer = decodeClusterValue(await active.calls.call(ADMIN_SESSION_CALL, encoder.encode(tokenHash), { timeout: 3_000, catchUp: false })) as {
				session: AdminSessionRecord | null;
			};
			return answer.session?.token_hash === tokenHash ? answer.session : null;
		} catch {
			return null;
		}
	}

	status(): ClusterStatusView {
		const active = this.#active;
		const base = {
			supported: this.supported,
			nodeId: active?.settings.id ?? "",
			nodeName: config.ha.nodeName,
			selfAdminUrl: config.ha.selfAdminUrl,
			version: APP_VERSION,
			port: config.ha.port,
		};
		if (!active) {
			return {
				...base,
				mode: this.#waiting ? "waiting" : "off",
				role: this.#waiting ? "waiting" : "standalone",
				leaderId: null,
				leaderName: null,
				leaderReachable: false,
				term: 0,
				degraded: false,
				writable: !this.#waiting,
				notice: this.#waiting,
				members: [],
			};
		}
		const status = active.node.status();
		const peers = new Map(active.mesh.status().peers.map((peer) => [peer.id, peer]));
		const members: ClusterMemberView[] = status.members.map((member) => {
			const self = member.id === active.settings.id;
			const peer = peers.get(member.id);
			const info = self ? this.#info() : (peer?.info ?? this.#peerNames.get(member.id));
			return {
				id: member.id,
				name: info?.name ?? null,
				version: info?.version ?? null,
				adminUrl: info?.admin ?? null,
				address: member.address ?? null,
				self,
				leader: status.leaderId === member.id,
				voter: member.voter,
				connected: self || peer?.connected === true,
				sameVersion: self || !info?.version || info.version === APP_VERSION,
				roundTripMs: peer?.roundTrip ?? null,
				behind: status.role === "leader" && !self && member.matchIndex !== undefined ? Math.max(0, status.lastIndex - member.matchIndex) : null,
			};
		});
		const fence = this.#fence(active);
		const reachable = this.#leaderReachable(active);
		const role = status.role === "leader" ? "leader" : status.role === "candidate" ? "candidate" : "follower";
		return {
			...base,
			mode: "on",
			role,
			leaderId: status.leaderId,
			leaderName: members.find((member) => member.id === status.leaderId)?.name ?? null,
			leaderReachable: reachable,
			term: status.term,
			degraded: status.degraded,
			writable: fence === null && reachable,
			notice: fence ?? this.#notice(status, members, reachable),
			members,
		};
	}

	async stop(): Promise<void> {
		await this.#teardown(false);
	}

	#require(): Active {
		if (!this.#active) throw new Error("This server does not belong to a cluster");
		return this.#active;
	}

	#leading(active: Active): ClusterNode {
		if (active.node.status().role !== "leader") throw new Error("Only the leader changes the cluster. Open the dashboard of the leader and try again.");
		return active.node;
	}

	#info(): Record<string, string> {
		return {
			name: config.ha.nodeName.slice(0, 128),
			version: APP_VERSION.slice(0, 128),
			...(config.ha.selfAdminUrl && config.ha.selfAdminUrl.length <= 128 && { admin: config.ha.selfAdminUrl }),
		};
	}

	#sameVersion(active: { mesh: Mesh }, id: string): boolean {
		const peer = active.mesh.status().peers.find((item) => item.id === id);
		return peer?.info?.version === APP_VERSION;
	}

	#fence(active: Active): string | null {
		const legacy = active.settings.legacyMembers;
		if (!legacy || legacy < 3) return null;
		const joined = active.node.status().config.members.length;
		if (joined >= Math.floor(legacy / 2) + 1) return null;
		return `This server waits for the other servers of its cluster to finish the upgrade. ${joined} of ${legacy} run the new version so far, and changes are saved again once most of them do. If the others already run the new version, another server took over before this one was upgraded. In that case use Leave cluster here, then join the cluster again with a join code.`;
	}

	#notice(status: ClusterStatus, members: ClusterMemberView[], reachable: boolean): string | null {
		const mismatched = members.filter((member) => !member.sameVersion);
		if (mismatched.length > 0) {
			const list = mismatched.map((member) => `${member.name ?? member.id} (${member.version})`).join(", ");
			return `These servers run another version and receive no changes until every server runs the same one. ${list}`;
		}
		if (!reachable) {
			if (this.#rejection) return this.#rejection;
			return "This server cannot reach the leader right now. It keeps serving traffic with the settings it has, and changes are saved again once a leader is back.";
		}
		if (status.degraded) return "No other server holds a copy right now, so changes are kept on this server alone.";
		return null;
	}

	#waitingGate(reason: string): ClusterGate {
		return {
			write: async (method, args, run) => {
				if (!(method in OFFLINE_INSERTS)) throw new ClusterUnavailableError(reason, "cluster_upgrade_pending");
				const result = await run();
				await this.#outboxAdd(method, args);
				return result;
			},
			note: () => undefined,
			leads: () => false,
		};
	}

	#gate(active: Active): ClusterGate {
		return {
			write: async (method, args, run) => {
				if (this.#scope.getStore()) return await run();
				const offline = method in OFFLINE_INSERTS;
				for (let attempt = 0; ; attempt += 1) {
					let led = false;
					try {
						if (active.node.status().role === "leader") {
							const fence = this.#fence(active);
							if (fence) throw new ClusterUnavailableError(fence, "cluster_upgrade_pending");
							led = true;
							return await active.store.write(
								offline ? { confirm: async (index: number, term: number) => await confirmedSoon(active.node.confirm(index, term)) } : active.node,
								async () => await this.#scope.run({ tables: new Set(), streams: new Set() }, async () => await run()),
							);
						}
						const reachable = this.#leaderReachable(active);
						if (offline && !reachable && (await this.#offline(active, method, args))) return undefined;
						return await this.#remoteWrite(
							active,
							method,
							args,
							offline ? OFFLINE_WRITE_TIMEOUT_MS : reachable ? WRITE_TIMEOUT_MS : LEADERLESS_WRITE_TIMEOUT_MS,
						);
					} catch (error) {
						const retry = error instanceof ClusterError && (error.code === "discarded" || error.code === "not_leader") && attempt === 0;
						if (retry) continue;
						const failure = unavailable(error, led);
						const keepable = failure instanceof ClusterUnavailableError && KEPT_WITHOUT_LEADER.has(failure.code);
						if (keepable && !this.#confirmedOnly.getStore() && (await this.#offline(active, method, args))) return undefined;
						throw failure;
					}
				}
			},
			note: (entityType, entityId) => {
				const scope = this.#scope.getStore();
				if (!scope) return;
				const table = CLUSTER_ENTITY_TABLES[entityType];
				if (table) scope.tables.add(table);
				if (entityType === "stream") scope.streams.add(entityId);
			},
			leads: () => this.leads(),
		};
	}

	#leaderReachable(active: Active): boolean {
		const leader = active.node.status().leaderId;
		if (!leader) return false;
		return leader === active.settings.id || active.mesh.status().peers.some((peer) => peer.id === leader && peer.connected);
	}

	async #remoteWrite(active: Active, method: string, args: unknown[], timeout = WRITE_TIMEOUT_MS): Promise<unknown> {
		const answer = decodeClusterValue(await active.calls.call(REPOSITORY_CALL, encodeClusterValue({ method, args }), { timeout, catchUp: true })) as
			{ ok: true; result: unknown } | { ok: false; error: ClusterErrorShape };
		if (!answer.ok) {
			if (answer.error.code === "cluster_upgrade_pending") throw new ClusterUnavailableError(answer.error.message, "cluster_upgrade_pending");
			throw reviveClusterError(answer.error);
		}
		return answer.result;
	}

	async #offline(active: Active, method: string, args: unknown[]): Promise<boolean> {
		const table = OFFLINE_INSERTS[method];
		const record = args[0] as Record<string, unknown> | undefined;
		if (!table || !record || typeof record !== "object") return false;
		const columns = Object.keys(record).filter((name) => record[name] !== undefined);
		if (columns.length === 0 || columns.some((name) => !/^[a-z][a-z0-9_]*$/u.test(name))) return false;
		try {
			await active.store.unlogged((database) => {
				(database as unknown as Database)
					.prepare(`INSERT OR REPLACE INTO ${table} (${columns.join(",")}) VALUES (${columns.map(() => "?").join(",")})`)
					.run(...columns.map((name) => record[name] as string | number | null));
			});
			await this.#outboxAdd(method, args);
			return true;
		} catch (error) {
			Logger.warn("Cluster: could not keep a change on this server while no leader can be reached", { error, method });
			return false;
		}
	}

	async #outboxSize(): Promise<number> {
		if (this.#outbox === null) {
			const file = Bun.file(outboxPath());
			this.#outbox = (await file.exists()) ? (await file.text()).split("\n").filter(Boolean).length : 0;
		}
		return this.#outbox;
	}

	async #outboxFile<T>(task: () => Promise<T>): Promise<T> {
		const result = this.#outboxQueue.then(task);
		this.#outboxQueue = result.then(
			() => undefined,
			() => undefined,
		);
		return await result;
	}

	async #outboxAdd(method: string, args: unknown[]): Promise<void> {
		await this.#outboxFile(async () => {
			if ((await this.#outboxSize()) >= OUTBOX_LIMIT) {
				Logger.warn("Cluster: too many changes wait for a leader, so this one stays on this server only", { method });
				return;
			}
			await appendFile(outboxPath(), `${decoder.decode(encodeClusterValue({ method, args }))}\n`, { mode: 0o600 });
			this.#outbox = (this.#outbox ?? 0) + 1;
		});
	}

	async #deliver(active: Active): Promise<void> {
		if (this.#delivering || Date.now() - this.#outboxCheckedAt < OUTBOX_INTERVAL_MS) return;
		this.#outboxCheckedAt = Date.now();
		const status = active.node.status();
		if (status.role === "leader" ? !status.leaseValid || this.#fence(active) !== null : !status.leaderId) return;
		if ((await this.#outboxSize()) === 0) return;
		this.#delivering = true;
		try {
			const lines = (await Bun.file(outboxPath()).text()).split("\n").filter(Boolean);
			let done = 0;
			for (const line of lines) {
				let entry: { method: string; args: unknown[] };
				try {
					entry = decodeClusterValue(encoder.encode(line)) as { method: string; args: unknown[] };
				} catch {
					done += 1;
					continue;
				}
				try {
					if (active.node.status().role === "leader") await this.#deliverAsLeader(active, entry.method, entry.args);
					else await this.#remoteWrite(active, entry.method, entry.args);
				} catch (error) {
					const failure = unavailable(error);
					if (failure instanceof ClusterUnavailableError) break;
					Logger.debug("Cluster: a change kept while no leader could be reached was not needed any more", { error, method: entry.method });
				}
				done += 1;
			}
			await this.#outboxFile(async () => {
				if (!(await Bun.file(outboxPath()).exists())) {
					this.#outbox = 0;
					return;
				}
				const rest = (await Bun.file(outboxPath()).text()).split("\n").filter(Boolean).slice(done);
				if (rest.length === 0) await rm(outboxPath(), { force: true });
				else await Bun.write(outboxPath(), `${rest.join("\n")}\n`);
				this.#outbox = rest.length;
			});
			if (done > 0) Logger.info(`Cluster: handed ${done} change(s) to the leader that were kept while no leader could be reached`);
		} catch (error) {
			Logger.warn("Cluster: could not hand the changes kept on this server to the leader, trying again", { error });
		} finally {
			this.#delivering = false;
		}
	}

	async #deliverAsLeader(active: Active, method: string, args: unknown[]): Promise<void> {
		const table = OFFLINE_INSERTS[method];
		const id = (args[0] as { id?: unknown } | undefined)?.id;
		const implementation = (repository as unknown as WritableRepository)[method];
		if (!table || typeof id !== "string" || !implementation) return;
		await active.store.unlogged((database) => {
			(database as unknown as Database).prepare(`DELETE FROM ${table} WHERE id = ?`).run(id);
		});
		await this.#confirmedOnly.run(true, async () => await implementation.apply(repository, args));
	}

	async #start(settings: ClusterNodeSettings, runMigrations: (() => Promise<void>) | null): Promise<void> {
		if (this.#active) return;
		this.#starting ??= this.#open(settings, runMigrations).finally(() => {
			this.#starting = null;
		});
		await this.#starting;
	}

	async #open(settings: ClusterNodeSettings, runMigrations: (() => Promise<void>) | null): Promise<void> {
		const file = clusterDatabaseFile();
		if (!file) throw new Error("A cluster needs the SQLite database");
		await mkdir(directory(), { recursive: true, mode: 0o700 });
		const identity = await loadIdentity(identityPath(), settings.id);
		const roster = await readRoster(rosterPath());
		const connection = new Database(file);
		const existing = new Set(
			(connection.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as Array<{ name: string }>).map((row) => row.name),
		);
		const options: SqliteLogStoreOptions = {
			database: connection,
			tables: runMigrations ? CLUSTER_TABLES.filter((table) => existing.has(table)) : [...CLUSTER_TABLES],
			localColumns: CLUSTER_LOCAL_COLUMNS,
		};
		const store = new SqliteLogStore(options);
		const link: { mesh: Mesh | null } = { mesh: null };
		const sameVersion = (id: string): boolean => link.mesh?.status().peers.find((peer) => peer.id === id)?.info?.version === APP_VERSION;
		const node = new ClusterNode({
			id: settings.id,
			store,
			transport: {
				send: (to, message) => {
					if (sameVersion(to)) link.mesh?.transport.send(to, message);
				},
			},
			...(settings.address && { address: settings.address }),
			fingerprint: identity.fingerprint,
			bootstrap: !roster,
			electionTimeout: ELECTION_TIMEOUT_MS,
			confirmTimeout: CONFIRM_TIMEOUT_MS,
			onEvent: (event) => {
				if (event.type === "role") Logger.info(`Cluster: this server is now ${event.role}`);
				if (event.type === "degraded") {
					Logger.warn(
						event.degraded
							? "Cluster: no other server holds a copy right now, so changes are kept on this server alone"
							: "Cluster: another server holds a copy again",
					);
				}
				if (event.type === "halted") {
					Logger.error("Cluster: stopped after a failure and restarts", { error: event.error });
					void import("../services/process-lifecycle-service.ts").then(
						async ({ processLifecycle }) => await processLifecycle.gracefulRestart("the cluster stopped after a failure", 1),
					);
				}
			},
		});
		let mesh: Mesh;
		try {
			await node.start();
			if (runMigrations) {
				await store.migrate(async () => {
					await runMigrations();
					options.tables = [...CLUSTER_TABLES];
				});
			}
			mesh = new Mesh({
				id: settings.id,
				identity,
				listen: { port: config.ha.port, hostname: config.host },
				...(roster && { roster }),
				info: this.#info(),
				onEvent: (event) => {
					if (event.type === "roster") void writeRoster(rosterPath(), event.roster).catch(() => undefined);
					if (event.type === "connected" && event.info) this.#peerNames.set(event.id, event.info);
					if (event.type === "connected" || event.type === "disconnected") this.#announce(event.type, event.id);
					if (event.type === "rejected") {
						this.#rejection = `Another server turned this one away (${event.reason}). If this server was removed from the cluster, use Leave cluster here.`;
						Logger.warn(`Cluster: this server was turned away by ${event.id ?? "another server"}: ${event.reason}`);
					}
				},
			});
			link.mesh = mesh;
			const fenced = new Proxy(node, {
				get: (target, property) => {
					if (property === "receive") {
						return async (from: string, message: Parameters<ClusterNode["receive"]>[1]): Promise<void> => {
							if (sameVersion(from)) await target.receive(from, message);
						};
					}
					const value = Reflect.get(target, property, target) as unknown;
					return typeof value === "function" ? (value as (...args: unknown[]) => unknown).bind(target) : value;
				},
			});
			mesh.attach(fenced);
			await mesh.start();
		} catch (error) {
			await link.mesh?.stop().catch(() => undefined);
			await node.stop().catch(() => undefined);
			connection.close();
			throw error;
		}
		const calls = new LeaderCalls({ node, mesh });
		const forwarder = new RequestForwarder({
			calls,
			handler: async (request, info) => await this.#handleForwarded(mesh, request, info),
		});
		const active: Active = {
			settings,
			connection,
			store,
			node,
			mesh,
			calls,
			forwarder,
			ticker: setInterval(() => void this.#tick(), TICK_INTERVAL_MS),
			flusher: setInterval(() => void this.#flush(), FLUSH_INTERVAL_MS),
			flushedMark: store.mark(),
			flushing: false,
			lastLeaderAt: Date.now(),
			wasLeader: false,
		};
		this.#handlers(active);
		store.subscribe((change) => this.#changed(change));
		this.#active = active;
		this.#rejection = null;
		installClusterGate(this.#gate(active));
		Logger.info(`Cluster: server ${settings.id} listens for other servers on ${config.host}:${config.ha.port}`);
	}

	#handlers(active: Active): void {
		const { calls, mesh, node, store } = active;
		const member = (id: string): boolean => node.status().config.members.some((item) => item.id === id);
		const sameVersion = (from: string): void => {
			if (from !== active.settings.id && !this.#sameVersion(active, from)) {
				throw new ClusterError("not_ready", "This server runs another version, so it takes no changes from that server yet");
			}
		};
		calls.handle(REPOSITORY_CALL, async (body, from) => {
			sameVersion(from);
			const { method, args } = decodeClusterValue(body) as { method: string; args: unknown[] };
			const implementation = (repository as unknown as WritableRepository)[method];
			if (!CLUSTER_WRITE_METHODS.has(method) || typeof implementation !== "function" || !Array.isArray(args)) {
				throw new ClusterError("refused", `The cluster does not carry out ${method} for other servers`);
			}
			const fence = this.#fence(active);
			if (fence) return encodeClusterValue({ ok: false, error: { name: "ClusterUnavailableError", message: fence, code: "cluster_upgrade_pending" } });
			const scope: WriteScope = { tables: new Set(), streams: new Set() };
			let result: unknown;
			try {
				result = await store.write(node, async () => await this.#scope.run(scope, async () => await implementation.apply(repository, args)));
			} catch (error) {
				if (error instanceof ClusterError) throw error;
				return encodeClusterValue({ ok: false, error: describeClusterError(error) });
			}
			if (scope.tables.size > 0 || scope.streams.size > 0) await queueClusterRefresh({ tables: scope.tables, streams: scope.streams });
			return encodeClusterValue({ ok: true, result });
		});
		calls.handle(ADMIN_SESSION_CALL, async (body) => {
			const tokenHash = decoder.decode(body);
			if (!/^[a-f0-9]{64}$/u.test(tokenHash)) throw new ClusterError("refused", "That is not a session");
			const session = await repository.adminByHash(tokenHash);
			return encodeClusterValue({ session: session && session.expires_at > Date.now() ? session : null });
		});
		calls.handle(LEAVE_CALL, async (body, from) => {
			const id = decoder.decode(body);
			if (id !== from) throw new ClusterError("refused", "A server only takes itself out of the cluster");
			if (member(id)) await node.removeMember(id);
			return new Uint8Array();
		});
		calls.handle("burrowgate/address", async (body, from) => {
			const change = decodeClusterValue(body) as { id: string; address: string };
			if (change.id !== from || typeof change.address !== "string") throw new ClusterError("refused", "A server only changes its own address");
			await node.setMemberAddress(change.id, change.address);
			return new Uint8Array();
		});
		mesh.handle(KEY_REQUEST, async (from) => {
			if (!member(from)) throw new ClusterError("refused", "Only servers of the cluster receive the master key");
			return encodeClusterValue({ key: await masterSecretForReplication(), check: await encryptSecret(KEY_CHECK_PLAINTEXT) });
		});
	}

	async #handleForwarded(mesh: Mesh, request: Request, info: { from: string; client: string | null }): Promise<Response> {
		if (!this.#sameVersion({ mesh }, info.from)) {
			return Response.json(
				{ error: "The leader runs another version. Changes are saved again once every server runs the same version.", code: "cluster_version_mismatch" },
				{ status: 503 },
			);
		}
		if (!this.#forwardedHandler) return Response.json({ error: "The leader is still starting" }, { status: 503 });
		const [transport, client] = (info.client ?? "").split("|", 2);
		this.#forwardedClients.set(request, client || "0.0.0.0");
		return await this.#forwardedHandler(request, transport === "http" ? "http" : "https");
	}

	async #adoptMasterKey(id: string, identity: Awaited<ReturnType<typeof loadIdentity>>, roster: Roster): Promise<void> {
		const probe = new Mesh({ id, identity, roster });
		const deadline = Date.now() + KEY_WAIT_MS;
		await probe.start();
		try {
			for (;;) {
				for (const peer of probe.status().peers) {
					if (!peer.connected) continue;
					let answer: { key: string; check: string };
					try {
						answer = decodeClusterValue(await probe.request(peer.id, KEY_REQUEST, undefined, { timeout: 5_000 })) as { key: string; check: string };
					} catch {
						continue;
					}
					if (!hasOperatorConfiguredMasterKey()) {
						await installMasterKeyFromPrimary(answer.key, async () => undefined);
						return;
					}
					const plaintext = await decryptSecret(answer.check).catch(() => null);
					if (plaintext !== KEY_CHECK_PLAINTEXT) {
						throw new Error("BG_MASTER_KEY on this server differs from the one the cluster uses. Set the same key on every server, then join again.");
					}
					return;
				}
				if (Date.now() > deadline) throw new Error("No server of the cluster handed over the master key in time. Check that the servers reach each other.");
				await Bun.sleep(250);
			}
		} finally {
			await probe.stop().catch(() => undefined);
		}
	}

	async #tick(): Promise<void> {
		const active = this.#active;
		if (!active) return;
		await active.node.tick().catch(() => undefined);
		const status = active.node.status();
		const leader = status.role === "leader";
		if (leader || this.#leaderReachable(active)) active.lastLeaderAt = Date.now();
		if (leader !== active.wasLeader) {
			active.wasLeader = leader;
			if (leader) active.flushedMark = active.store.mark();
		}
		void this.#deliver(active);
		if (leader && active.settings.legacyMembers && this.#fence(active) === null) {
			delete active.settings.legacyMembers;
			await writeSettings(active.settings).catch(() => undefined);
		}
	}

	async #flush(): Promise<void> {
		const active = this.#active;
		if (!active || active.flushing || active.node.status().role !== "leader") return;
		const mark = active.store.mark();
		if (mark === active.flushedMark) return;
		active.flushing = true;
		try {
			await active.store.flush(active.flushedMark);
			active.flushedMark = mark;
		} catch {
			active.flushedMark = active.store.mark();
		} finally {
			active.flushing = false;
		}
	}

	#changed(change: SqliteChange): void {
		if (change.cause === "snapshot") {
			void queueClusterRefresh({ everything: true });
			return;
		}
		const streams = change.rows.filter((row) => row.table === "streams").map((row) => String(row.key[0]));
		void queueClusterRefresh({ tables: change.tables, streams });
	}

	#announce(type: "connected" | "disconnected", id: string): void {
		const active = this.#active;
		if (!active || active.node.status().role !== "leader") return;
		const name = this.#peerNames.get(id)?.name ?? id;
		const up = type === "connected";
		void import("../services/notification-service.ts")
			.then(
				async ({ notificationService }) =>
					await notificationService.recordGlobalEvent(
						up ? "ha_node_up" : "ha_node_down",
						up ? "info" : "warning",
						up ? `Cluster server ${name} is connected again` : `Cluster server ${name} is not reachable`,
						{ role: "leader" },
						Date.now(),
					),
			)
			.catch((error) => Logger.error("Cluster: failed to record a notification", { error }));
	}

	async #teardown(forget: boolean): Promise<void> {
		const active = this.#active;
		if (!active) return;
		this.#active = null;
		clearInterval(active.ticker);
		clearInterval(active.flusher);
		if (forget) installClusterGate(null);
		await active.mesh.stop().catch(() => undefined);
		await active.node.stop().catch(() => undefined);
		active.store.close();
		if (forget) {
			try {
				removeSqliteLog(active.connection);
			} catch (error) {
				Logger.error("Cluster: failed to remove the cluster's own tables from the database", { error });
			}
		}
		active.connection.close();
		if (forget) {
			await rm(directory(), { recursive: true, force: true }).catch(() => undefined);
			await this.#outboxFile(async () => {
				await rm(outboxPath(), { force: true });
				this.#outbox = 0;
			}).catch(() => undefined);
		}
	}
}

export const clusterRuntime = new ClusterRuntime();

import type { Socket, TCPSocketListener, UnixSocketListener, udp } from "bun";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatagramOpener, DatagramSealer, datagramTag } from "./datagram.ts";
import { Link, linkHandlers, pipe } from "./link.ts";
import {
	DATAGRAM_DATA,
	DATAGRAM_PROBE,
	DATAGRAM_PROBE_REPLY,
	DEFAULT_POOL_SIZE,
	FALLBACK_QUEUE_LIMIT_BYTES,
	FRAME_DATAGRAM,
	FrameReader,
	HANDSHAKE_TIMEOUT_MS,
	IDLE_CONNECTION_TIMEOUT_MS,
	MAX_CONTROL_FRAME_BYTES,
	MAX_DATA_CONNECTIONS,
	MAX_HANDSHAKE_FRAME_BYTES,
	MAX_SPEED_TEST_SECONDS,
	MAX_UDP_FLOWS,
	OPEN_TIMEOUT_MS,
	PEER_SILENCE_TIMEOUT_MS,
	PENDING_LIMIT_BYTES,
	PING_INTERVAL_MS,
	TUNNEL_MAGIC,
	TUNNEL_PROTOCOL_VERSION,
	TunnelProtocolError,
	UDP_STALE_MS,
	decodeDatagramFrame,
	describeTlsSession,
	encodeDatagramFrame,
	encodeJsonFrame,
	frameJson,
	messageInteger,
	tlsSessionProblem,
	type TunnelMessage,
} from "./protocol.ts";
import { LimiterPool, RateLimiter, allowDatagram } from "./throttle.ts";

const MAX_HANDSHAKES = 256;
const MAX_HANDSHAKES_PER_ADDRESS = 32;
const AUTH_FAILURE_LIMIT = 10;
const AUTH_FAILURE_WINDOW_MS = 60_000;
const CONTROL_QUEUE_LIMIT_BYTES = 16 * 1_024 * 1_024;
const ROUTE_IDLE_MS = 60 * 60 * 1_000;
const RATE_HISTORY_SECONDS = 120;
const LISTEN_RETRY_MS = 5_000;
const SPEED_TEST_CHUNK_BYTES = 64 * 1_024;
const SPEED_TEST_PROBES = 100;
const SPEED_TEST_PROBE_BYTES = 1_200;
const SPEED_TEST_PROBE_INTERVAL_MS = 20;
const SOCKET_DIRECTORY_PREFIX = "bg-tunnel-";

export interface TunnelDefinition {
	id: string;
	name: string;
	tokenHash: string;
	enabled: boolean;
	toHomeBps: number;
	fromHomeBps: number;
	endpoints: string[];
}

export interface TunnelTarget {
	key: string;
	tunnelId: string;
	host: string;
	port: number;
	toHomeBps: number;
	fromHomeBps: number;
}

export interface TunnelLogger {
	info(message: string, meta?: Record<string, unknown>): void;
	warn(message: string, meta?: Record<string, unknown>): void;
	error(message: string, meta?: Record<string, unknown>): void;
}

export interface TunnelTrafficSample {
	tunnelId: string;
	key: string;
	protocol: "tcp" | "udp";
	toHomeBytes: number;
	fromHomeBytes: number;
}

export interface TunnelLinkSample {
	tunnelId: string;
	rttSumMs: number;
	rttSamples: number;
	udpProbesSent: number;
	udpProbesLost: number;
	disconnects: number;
}

export interface TunnelSpeedTestResult {
	testedAt: number;
	seconds: number;
	latencyMs: number | null;
	jitterMs: number | null;
	toHomeBps: number | null;
	fromHomeBps: number | null;
	udp: { reachable: boolean; lossPercent: number | null; latencyMs: number | null; jitterMs: number | null };
	encryption: { version: string | null; cipher: string | null; keyExchange: string | null; postQuantum: boolean };
}

export interface TunnelStatus {
	tunnelId: string;
	connected: boolean;
	connectedAt: number | null;
	lastConnectedAt: number | null;
	lastDisconnectedAt: number | null;
	lastDisconnectReason: string | null;
	connects: number;
	remoteAddress: string | null;
	agent: { version: string | null; hostname: string | null; platform: string | null } | null;
	latencyMs: number | null;
	udp: { path: "direct" | "fallback" | "unknown"; lossPercent: number | null; latencyMs: number | null };
	encryption: { version: string | null; cipher: string | null; keyExchange: string | null; postQuantum: boolean } | null;
	activeConnections: number;
	idleConnections: number;
	udpFlows: number;
	toHomeBps: number;
	fromHomeBps: number;
	droppedDatagrams: number;
	servers: string[];
	rateHistory: Array<[number, number]>;
	testing: boolean;
}

export interface TunnelGatewayOptions {
	host: string;
	port: number;
	nodeId: string;
	version: string;
	certificate: () => Promise<{ cert: string; key: string }>;
	log: TunnelLogger;
	poolSize?: number;
}

export interface TunnelUdpFlow {
	send(data: Uint8Array): boolean;
	close(): void;
}

export interface TunnelUdpHandlers {
	data(payload: Buffer): void;
	error(error: Error): void;
}

export class TunnelUnavailableError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "TunnelUnavailableError";
	}
}

interface DataConnection {
	link: Link;
	reader: FrameReader;
	session: Session;
	seenAt: number;
	busy: boolean;
}

interface Waiter {
	resolve(connection: DataConnection): void;
	reject(error: Error): void;
	timer: ReturnType<typeof setTimeout>;
}

interface Flow {
	id: number;
	target: TunnelTarget;
	handlers: TunnelUdpHandlers;
	limiter: RateLimiter;
	closed: boolean;
}

interface PendingFlow {
	resolve(): void;
	reject(error: Error): void;
	timer: ReturnType<typeof setTimeout>;
}

interface Route {
	id: string;
	mapKey: string;
	target: TunnelTarget;
	path: string;
	listener: UnixSocketListener<Link>;
	usedAt: number;
	active: number;
}

interface TunnelHistory {
	connects: number;
	lastConnectedAt: number | null;
	lastDisconnectedAt: number | null;
	lastDisconnectReason: string | null;
	pendingDisconnects: number;
}

interface TlsSummary {
	version: string | null;
	cipher: string | null;
	keyExchange: string | null;
	postQuantum: boolean;
}

function sha256Hex(value: string): string {
	return createHash("sha256").update(value).digest("hex");
}

function safeEqual(left: string, right: string): boolean {
	return timingSafeEqual(createHash("sha256").update(left).digest(), createHash("sha256").update(right).digest());
}

function median(values: number[]): number | null {
	if (values.length === 0) return null;
	const sorted = [...values].sort((a, b) => a - b);
	const middle = sorted.length >> 1;
	return sorted.length % 2 === 1 ? sorted[middle]! : (sorted[middle - 1]! + sorted[middle]!) / 2;
}

function jitter(values: number[]): number | null {
	if (values.length < 2) return null;
	let total = 0;
	for (let index = 1; index < values.length; index++) total += Math.abs(values[index]! - values[index - 1]!);
	return total / (values.length - 1);
}

function round(value: number | null, digits = 2): number | null {
	if (value === null || !Number.isFinite(value)) return null;
	const factor = 10 ** digits;
	return Math.round(value * factor) / factor;
}

function sleep(ms: number): Promise<void> {
	return new Promise((resolve) => setTimeout(resolve, ms));
}

class Session {
	readonly id = randomBytes(16).toString("hex");
	readonly dataKey = randomBytes(32).toString("base64url");
	readonly tag = randomBytes(8);
	readonly keyToHome = randomBytes(32);
	readonly keyFromHome = randomBytes(32);
	readonly sealer = new DatagramSealer(this.keyToHome, this.tag);
	readonly opener = new DatagramOpener(this.keyFromHome, this.tag);
	readonly reader = new FrameReader(MAX_CONTROL_FRAME_BYTES);
	readonly idle: DataConnection[] = [];
	readonly waiters: Waiter[] = [];
	readonly connections = new Set<DataConnection>();
	readonly flows = new Map<number, Flow>();
	readonly pendingFlows = new Map<number, PendingFlow>();
	readonly pings = new Map<number, number>();
	readonly probes = new Map<number, (latencyMs: number) => void>();
	readonly tests = new Map<string, (message: TunnelMessage) => void>();
	readonly toHome: RateLimiter;
	readonly connectedAt = Date.now();
	readonly history: Array<[number, number]> = [];
	nextFlow = 1;
	pingSeq = 0;
	seenAt = performance.now();
	latencyMs: number | null = null;
	latencySamples: number[] = [];
	udpAddress: string | null = null;
	udpPort = 0;
	udpSeenAt = 0;
	agentUdp: { direct: boolean; sent: number; received: number; latencyMs: number | null } | null = null;
	udpWindow: Array<[number, number]> = [];
	servers: string[] = [];
	toHomeBytes = 0;
	fromHomeBytes = 0;
	sampledToHome = 0;
	sampledFromHome = 0;
	droppedDatagrams = 0;
	rttSumMs = 0;
	rttSamples = 0;
	udpProbesSent = 0;
	udpProbesLost = 0;
	testing = false;
	closed = false;
	attached = false;

	constructor(
		public definition: TunnelDefinition,
		readonly control: Link,
		readonly remoteAddress: string,
		readonly agent: { version: string | null; hostname: string | null; platform: string | null },
		readonly tls: TlsSummary,
	) {
		this.toHome = new RateLimiter(definition.toHomeBps);
	}

	send(message: TunnelMessage): void {
		if (!this.closed) this.control.write(encodeJsonFrame(message));
	}

	udpDirect(now = performance.now()): boolean {
		return this.udpAddress !== null && now - this.udpSeenAt < UDP_STALE_MS;
	}
}

export class TunnelGateway {
	readonly #options: TunnelGatewayOptions;
	#definitions = new Map<string, TunnelDefinition>();
	readonly #sessions = new Map<string, Session>();
	readonly #sessionsById = new Map<string, Session>();
	readonly #sessionsByTag = new Map<string, Session>();
	readonly #history = new Map<string, TunnelHistory>();
	readonly #routes = new Map<string, Route>();
	readonly #routesById = new Map<string, Route>();
	readonly #routeLimiters = new LimiterPool();
	readonly #traffic = new Map<string, TunnelTrafficSample>();
	readonly #authFailures = new Map<string, { count: number; resetAt: number }>();
	readonly #handshakes = new Map<string, number>();
	readonly #warned = new Map<string, number>();
	readonly #proxySecret = randomBytes(24).toString("base64url");
	#handshaking = 0;
	#listener: TCPSocketListener<Link> | null = null;
	#udp: udp.Socket<"buffer"> | null = null;
	#proxy: TCPSocketListener<Link> | null = null;
	#directory: string | null = null;
	#routeSeq = 0;
	#tick: ReturnType<typeof setInterval> | null = null;
	#sampler: ReturnType<typeof setInterval> | null = null;
	#retry: ReturnType<typeof setTimeout> | null = null;
	#mutations: Promise<void> = Promise.resolve();
	#listenError: string | null = null;
	#stopped = false;
	#ticks = 0;

	constructor(options: TunnelGatewayOptions) {
		this.#options = options;
	}

	get port(): number {
		return this.#listener?.port ?? this.#options.port;
	}

	get listening(): boolean {
		return this.#listener !== null;
	}

	get listenError(): string | null {
		return this.#listenError;
	}

	configure(definitions: TunnelDefinition[]): Promise<void> {
		const run = this.#mutations.then(async () => await this.#configure(definitions));
		this.#mutations = run.catch(() => undefined);
		return run;
	}

	async #configure(definitions: TunnelDefinition[]): Promise<void> {
		if (this.#stopped) return;
		const next = new Map(definitions.map((definition) => [definition.id, definition]));
		for (const session of [...this.#sessions.values()]) {
			const definition = next.get(session.definition.id);
			if (!definition) this.#drop(session, "the tunnel was deleted");
			else if (!definition.enabled) this.#drop(session, "the tunnel was disabled");
			else if (definition.tokenHash !== session.definition.tokenHash) this.#drop(session, "the tunnel token was replaced");
			else {
				const changed =
					definition.toHomeBps !== session.definition.toHomeBps ||
					definition.fromHomeBps !== session.definition.fromHomeBps ||
					definition.endpoints.join(",") !== session.definition.endpoints.join(",");
				session.definition = definition;
				session.toHome.setRate(definition.toHomeBps);
				if (changed) {
					session.send({ type: "config", toHomeBps: definition.toHomeBps, fromHomeBps: definition.fromHomeBps, endpoints: definition.endpoints });
				}
			}
		}
		this.#definitions = next;
		for (const id of this.#history.keys()) if (!next.has(id)) this.#history.delete(id);
		const wanted = definitions.some((definition) => definition.enabled);
		if (wanted) await this.#startListeners();
		else this.#stopListeners();
	}

	async #startListeners(): Promise<void> {
		if (this.#retry) clearTimeout(this.#retry);
		this.#retry = null;
		try {
			if (!this.#listener) {
				const certificate = await this.#options.certificate();
				this.#listener = Bun.listen<Link>({
					hostname: this.#options.host,
					port: this.#options.port,
					tls: { cert: certificate.cert, key: certificate.key },
					allowHalfOpen: true,
					socket: { ...linkHandlers, open: (socket) => this.#accept(socket) },
				});
				this.#options.log.info(`Tunnels: listening for agents on ${this.#options.host}:${this.#listener.port} (TCP)`);
			}
			if (!this.#udp) {
				this.#udp = await Bun.udpSocket({
					hostname: this.#options.host,
					port: this.#listener.port,
					binaryType: "buffer",
					socket: {
						data: (_socket, data, port, address) => this.#datagram(data, port, address),
						error: (_socket, error) => this.#options.log.warn("Tunnels: the UDP socket reported an error", { error }),
					},
				});
				this.#options.log.info(`Tunnels: listening for agents on ${this.#options.host}:${this.#listener.port} (UDP)`);
			}
			this.#listenError = null;
		} catch (error) {
			const message = error instanceof Error ? error.message : String(error);
			if (this.#listenError !== message) this.#options.log.error("Tunnels: unable to listen for agents", { error });
			this.#listenError = message;
			this.#retry = setTimeout(() => void this.configure([...this.#definitions.values()]).catch(() => undefined), LISTEN_RETRY_MS);
			this.#retry.unref?.();
		}
		if (!this.#tick) {
			this.#tick = setInterval(() => this.#maintain(), PING_INTERVAL_MS);
			this.#tick.unref?.();
		}
		if (!this.#sampler) {
			this.#sampler = setInterval(() => this.#sample(), 1_000);
			this.#sampler.unref?.();
		}
	}

	#stopListeners(): void {
		if (this.#retry) clearTimeout(this.#retry);
		this.#retry = null;
		for (const session of [...this.#sessions.values()]) this.#drop(session, "the tunnel listener stopped");
		if (this.#listener) {
			this.#listener.stop(true);
			this.#listener = null;
			this.#options.log.info("Tunnels: no tunnel is enabled, so the agent listener is closed");
		}
		this.#udp?.close();
		this.#udp = null;
		if (this.#tick) clearInterval(this.#tick);
		if (this.#sampler) clearInterval(this.#sampler);
		this.#tick = null;
		this.#sampler = null;
		this.#listenError = null;
	}

	async stop(): Promise<void> {
		await this.#mutations;
		this.#stopped = true;
		this.#stopListeners();
		for (const route of [...this.#routes.values()]) this.#closeRoute(route);
		this.#proxy?.stop(true);
		this.#proxy = null;
		if (this.#directory) rmSync(this.#directory, { recursive: true, force: true });
		this.#directory = null;
	}

	#blocked(address: string): boolean {
		const entry = this.#authFailures.get(address);
		if (!entry) return false;
		if (entry.resetAt <= Date.now()) {
			this.#authFailures.delete(address);
			return false;
		}
		return entry.count >= AUTH_FAILURE_LIMIT;
	}

	#authFailed(address: string): void {
		const now = Date.now();
		const entry = this.#authFailures.get(address);
		if (!entry || entry.resetAt <= now) this.#authFailures.set(address, { count: 1, resetAt: now + AUTH_FAILURE_WINDOW_MS });
		else entry.count++;
	}

	#warn(key: string, message: string, meta?: Record<string, unknown>): void {
		const now = Date.now();
		if (now - (this.#warned.get(key) ?? 0) < 30_000) return;
		this.#warned.set(key, now);
		this.#options.log.warn(message, meta);
	}

	#accept(socket: Socket<Link>): void {
		const address = socket.remoteAddress;
		const perAddress = this.#handshakes.get(address) ?? 0;
		if (this.#blocked(address) || this.#handshaking >= MAX_HANDSHAKES || perAddress >= MAX_HANDSHAKES_PER_ADDRESS) {
			socket.terminate();
			return;
		}
		const tls = describeTlsSession(socket);
		const problem = tlsSessionProblem(tls);
		if (problem) {
			this.#warn(`tls:${address}`, `Tunnels: refused a connection from ${address}. ${problem}`);
			socket.terminate();
			return;
		}
		const link = new Link().attach(socket);
		socket.timeout(0);
		this.#handshaking++;
		this.#handshakes.set(address, perAddress + 1);
		const reader = new FrameReader(MAX_HANDSHAKE_FRAME_BYTES);
		let greeted = false;
		let settled = false;
		const settle = (): void => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			this.#handshaking--;
			const remaining = (this.#handshakes.get(address) ?? 1) - 1;
			if (remaining > 0) this.#handshakes.set(address, remaining);
			else this.#handshakes.delete(address);
		};
		const timer = setTimeout(() => link.destroy(), HANDSHAKE_TIMEOUT_MS);
		timer.unref?.();
		link.onClose = settle;
		link.onData = (chunk) => {
			try {
				reader.push(chunk);
				if (!greeted) {
					const magic = reader.takeBytes(TUNNEL_MAGIC.byteLength);
					if (!magic) return;
					if (!magic.equals(TUNNEL_MAGIC)) throw new TunnelProtocolError("Unexpected greeting");
					greeted = true;
				}
				const frame = reader.next();
				if (!frame) return;
				const hello = frameJson(frame);
				settle();
				link.onData = () => link.destroy();
				link.onClose = () => {};
				if (hello.kind === "control")
					this.#control(link, reader, hello, address, { ...tls, keyExchange: tls.group, postQuantum: /MLKEM|KYBER/iu.test(tls.group ?? "") });
				else if (hello.kind === "data") this.#data(link, reader, hello);
				else throw new TunnelProtocolError("Unknown connection kind");
			} catch {
				link.destroy();
			}
		};
	}

	#refuse(link: Link, message: string): void {
		link.write(encodeJsonFrame({ type: "error", message }));
		link.end(2_000);
	}

	#control(link: Link, reader: FrameReader, hello: TunnelMessage, address: string, tls: TlsSummary & { group?: string | null }): void {
		const tunnelId = typeof hello.tunnel === "string" ? hello.tunnel : "";
		const secret = typeof hello.secret === "string" ? hello.secret : "";
		const definition = this.#definitions.get(tunnelId);
		const expected = definition?.tokenHash ?? sha256Hex(this.#proxySecret);
		const matches = safeEqual(sha256Hex(secret), expected);
		if (!definition || !definition.enabled || !matches) {
			this.#authFailed(address);
			this.#warn(`auth:${address}`, `Tunnels: refused an agent from ${address} because its token was not accepted`);
			this.#refuse(link, "The tunnel token was not accepted. It may have been replaced, or the tunnel is disabled or deleted");
			return;
		}
		if (hello.v !== TUNNEL_PROTOCOL_VERSION) {
			this.#refuse(link, `This agent speaks tunnel protocol ${String(hello.v)} and the server speaks ${TUNNEL_PROTOCOL_VERSION}. Update the older of the two`);
			return;
		}
		const agentInfo = (hello.agent && typeof hello.agent === "object" ? hello.agent : {}) as Record<string, unknown>;
		const text = (value: unknown): string | null => (typeof value === "string" && value.length > 0 ? value.slice(0, 128) : null);
		const keyExchange = tls.keyExchange ?? text(agentInfo.keyExchange);
		const session = new Session(
			definition,
			link,
			address,
			{ version: text(agentInfo.version), hostname: text(agentInfo.hostname), platform: text(agentInfo.platform) },
			{ version: tls.version, cipher: tls.cipher, keyExchange, postQuantum: /MLKEM|KYBER/iu.test(keyExchange ?? "") },
		);
		const timer = setTimeout(() => link.destroy(), HANDSHAKE_TIMEOUT_MS);
		timer.unref?.();
		link.onClose = () => clearTimeout(timer);
		link.onData = (chunk) => {
			try {
				reader.push(chunk);
				const frame = reader.next();
				if (!frame) return;
				if (frameJson(frame).type !== "attach") throw new TunnelProtocolError("Expected the agent to attach");
				clearTimeout(timer);
				reader.maxFrameBytes = MAX_CONTROL_FRAME_BYTES;
				session.reader.push(reader.take());
				this.#install(session);
			} catch {
				link.destroy();
			}
		};
		link.write(
			encodeJsonFrame({
				type: "welcome",
				node: this.#options.nodeId,
				version: this.#options.version,
				session: session.id,
				dataKey: session.dataKey,
				pool: this.#options.poolSize ?? DEFAULT_POOL_SIZE,
				toHomeBps: definition.toHomeBps,
				fromHomeBps: definition.fromHomeBps,
				udp: {
					port: this.#udp ? this.port : 0,
					tag: session.tag.toString("hex"),
					keyToHome: session.keyToHome.toString("base64"),
					keyFromHome: session.keyFromHome.toString("base64"),
				},
				endpoints: definition.endpoints,
			}),
		);
	}

	#install(session: Session): void {
		const tunnelId = session.definition.id;
		const current = this.#definitions.get(tunnelId);
		if (!current || !current.enabled || current.tokenHash !== session.definition.tokenHash) {
			session.control.destroy();
			return;
		}
		const previous = this.#sessions.get(tunnelId);
		if (previous) this.#drop(previous, "the agent connected again");
		session.attached = true;
		session.seenAt = performance.now();
		this.#sessions.set(tunnelId, session);
		this.#sessionsById.set(session.id, session);
		this.#sessionsByTag.set(session.tag.toString("hex"), session);
		const history = this.#historyFor(tunnelId);
		history.connects++;
		history.lastConnectedAt = Date.now();
		session.control.onClose = (error) => this.#drop(session, error?.message ? `the connection closed (${error.message})` : "the agent disconnected");
		session.control.onEnd = () => this.#drop(session, "the agent disconnected");
		session.control.onData = (chunk) => {
			try {
				session.reader.push(chunk);
				this.#readControl(session);
			} catch (error) {
				this.#drop(session, error instanceof Error ? error.message : "the agent sent something unexpected");
			}
		};
		this.#options.log.info(`Tunnels: agent for "${session.definition.name}" connected from ${session.remoteAddress}`, {
			tunnelId,
			agentVersion: session.agent.version,
			cipher: session.tls.cipher,
			keyExchange: session.tls.keyExchange,
		});
		try {
			this.#readControl(session);
		} catch {
			this.#drop(session, "the agent sent something unexpected");
		}
	}

	#historyFor(tunnelId: string): TunnelHistory {
		let history = this.#history.get(tunnelId);
		if (!history) {
			history = { connects: 0, lastConnectedAt: null, lastDisconnectedAt: null, lastDisconnectReason: null, pendingDisconnects: 0 };
			this.#history.set(tunnelId, history);
		}
		return history;
	}

	#readControl(session: Session): void {
		for (let frame = session.reader.next(); frame; frame = session.reader.next()) {
			if (session.closed) return;
			session.seenAt = performance.now();
			if (frame.type === FRAME_DATAGRAM) {
				const { flow, payload } = decodeDatagramFrame(frame);
				this.#fromHome(session, flow, payload);
				continue;
			}
			const message = frameJson(frame);
			switch (message.type) {
				case "pong": {
					const sentAt = this.#takePing(session, message);
					if (sentAt !== null) {
						const latency = performance.now() - sentAt;
						session.latencyMs = latency;
						session.latencySamples.push(latency);
						if (session.latencySamples.length > 32) session.latencySamples.shift();
						session.rttSumMs += latency;
						session.rttSamples++;
					}
					break;
				}
				case "udp-opened": {
					const flow = messageInteger(message, "flow", 1, 0xffff_ffff);
					const pending = session.pendingFlows.get(flow);
					if (!pending) break;
					session.pendingFlows.delete(flow);
					clearTimeout(pending.timer);
					if (message.ok === true) pending.resolve();
					else pending.reject(new Error(typeof message.error === "string" ? message.error.slice(0, 300) : "The agent could not open the UDP target"));
					break;
				}
				case "udp-closed": {
					const flow = session.flows.get(messageInteger(message, "flow", 1, 0xffff_ffff));
					if (flow && !flow.closed) {
						flow.closed = true;
						session.flows.delete(flow.id);
						flow.handlers.error(new Error(typeof message.error === "string" ? message.error.slice(0, 300) : "The agent closed the UDP target"));
					}
					break;
				}
				case "stats": {
					const agentUdp = (message.udp && typeof message.udp === "object" ? message.udp : {}) as Record<string, unknown>;
					const sent = Number(agentUdp.sent) || 0;
					const received = Number(agentUdp.received) || 0;
					const previous = session.agentUdp;
					session.agentUdp = {
						direct: agentUdp.direct === true,
						sent,
						received,
						latencyMs: typeof agentUdp.latencyMs === "number" ? agentUdp.latencyMs : null,
					};
					const sentDelta = Math.max(0, sent - (previous?.sent ?? 0));
					const receivedDelta = Math.max(0, received - (previous?.received ?? 0));
					const lostDelta = Math.min(sentDelta, Math.max(0, sentDelta - receivedDelta));
					session.udpProbesSent += sentDelta;
					session.udpProbesLost += lostDelta;
					session.udpWindow.push([sentDelta, lostDelta]);
					if (session.udpWindow.length > 6) session.udpWindow.shift();
					session.servers = Array.isArray(message.servers) ? message.servers.filter((entry): entry is string => typeof entry === "string").slice(0, 32) : [];
					break;
				}
				case "test-result": {
					const id = typeof message.id === "string" ? message.id : "";
					const waiter = session.tests.get(id);
					if (waiter) {
						session.tests.delete(id);
						waiter(message);
					}
					break;
				}
				default:
					break;
			}
		}
	}

	#takePing(session: Session, message: TunnelMessage): number | null {
		const id = typeof message.id === "number" ? message.id : -1;
		const sentAt = session.pings.get(id);
		if (sentAt === undefined) return null;
		session.pings.delete(id);
		return sentAt;
	}

	#drop(session: Session, reason: string): void {
		if (session.closed) return;
		session.closed = true;
		const tunnelId = session.definition.id;
		if (session.attached) {
			if (this.#sessions.get(tunnelId) === session) this.#sessions.delete(tunnelId);
			this.#sessionsById.delete(session.id);
			this.#sessionsByTag.delete(session.tag.toString("hex"));
			const history = this.#historyFor(tunnelId);
			history.lastDisconnectedAt = Date.now();
			history.lastDisconnectReason = reason;
			history.pendingDisconnects++;
			this.#options.log.warn(`Tunnels: agent for "${session.definition.name}" disconnected because ${reason}`, { tunnelId });
		}
		const failure = new TunnelUnavailableError("The tunnel disconnected");
		for (const waiter of session.waiters.splice(0)) {
			clearTimeout(waiter.timer);
			waiter.reject(failure);
		}
		for (const [id, pending] of session.pendingFlows) {
			clearTimeout(pending.timer);
			session.pendingFlows.delete(id);
			pending.reject(failure);
		}
		for (const flow of [...session.flows.values()]) {
			if (flow.closed) continue;
			flow.closed = true;
			try {
				flow.handlers.error(failure);
			} catch {}
		}
		session.flows.clear();
		for (const waiter of session.tests.values()) waiter({ type: "test-result", failed: true });
		session.tests.clear();
		for (const connection of [...session.connections]) connection.link.destroy();
		session.connections.clear();
		session.idle.length = 0;
		if (!session.control.closed) {
			session.control.write(encodeJsonFrame({ type: "close", reason }));
			session.control.end(2_000);
		}
	}

	#data(link: Link, reader: FrameReader, hello: TunnelMessage): void {
		const session = typeof hello.session === "string" ? this.#sessionsById.get(hello.session) : undefined;
		const key = typeof hello.key === "string" ? hello.key : "";
		if (!session || session.closed || !safeEqual(key, session.dataKey) || session.connections.size >= MAX_DATA_CONNECTIONS) {
			link.destroy();
			return;
		}
		const connection: DataConnection = { link, reader, session, seenAt: performance.now(), busy: false };
		session.connections.add(connection);
		this.#park(connection);
		const waiter = session.waiters.shift();
		if (waiter) {
			clearTimeout(waiter.timer);
			connection.busy = true;
			waiter.resolve(connection);
		} else session.idle.push(connection);
	}

	#park(connection: DataConnection): void {
		const { link, reader, session } = connection;
		const forget = (): void => {
			session.connections.delete(connection);
			const index = session.idle.indexOf(connection);
			if (index >= 0) session.idle.splice(index, 1);
		};
		link.onClose = forget;
		link.onEnd = () => link.destroy();
		link.onData = (chunk) => {
			try {
				reader.push(chunk);
				for (let frame = reader.next(); frame; frame = reader.next()) {
					if (frameJson(frame).type !== "keepalive") throw new TunnelProtocolError("Unexpected message on an idle connection");
					connection.seenAt = performance.now();
				}
			} catch {
				link.destroy();
			}
		};
	}

	#acquire(session: Session, timeoutMs: number): Promise<DataConnection> {
		while (session.idle.length > 0) {
			const connection = session.idle.pop()!;
			if (connection.link.closed) continue;
			connection.busy = true;
			return Promise.resolve(connection);
		}
		return new Promise<DataConnection>((resolve, reject) => {
			const waiter: Waiter = {
				resolve,
				reject,
				timer: setTimeout(() => {
					const index = session.waiters.indexOf(waiter);
					if (index >= 0) session.waiters.splice(index, 1);
					reject(new TunnelUnavailableError("The agent did not open a connection in time"));
				}, timeoutMs),
			};
			session.waiters.push(waiter);
			session.send({ type: "need", count: 1 });
		});
	}

	async #open(session: Session, request: TunnelMessage, timeoutMs = OPEN_TIMEOUT_MS): Promise<{ connection: DataConnection; rest: Buffer }> {
		const started = performance.now();
		const connection = await this.#acquire(session, timeoutMs);
		const { link, reader } = connection;
		return await new Promise((resolve, reject) => {
			let settled = false;
			const fail = (error: Error): void => {
				if (settled) return;
				settled = true;
				clearTimeout(timer);
				session.connections.delete(connection);
				link.destroy();
				reject(error);
			};
			const timer = setTimeout(
				() => fail(new TunnelUnavailableError("The agent did not answer in time")),
				Math.max(1_000, timeoutMs - (performance.now() - started)),
			);
			link.onClose = () => fail(new TunnelUnavailableError("The tunnel connection closed before the target answered"));
			link.onEnd = () => fail(new TunnelUnavailableError("The tunnel connection closed before the target answered"));
			link.onData = (chunk) => {
				if (settled) return;
				try {
					reader.push(chunk);
					for (let frame = reader.next(); frame; frame = reader.next()) {
						const message = frameJson(frame);
						if (message.type === "keepalive") continue;
						if (message.type !== "opened") {
							fail(new TunnelUnavailableError(typeof message.error === "string" ? message.error.slice(0, 300) : "The agent could not reach the target"));
							return;
						}
						settled = true;
						clearTimeout(timer);
						link.onData = () => {};
						link.onClose = () => session.connections.delete(connection);
						link.onEnd = () => {};
						link.pause();
						resolve({ connection, rest: reader.take() });
						return;
					}
				} catch (error) {
					fail(error instanceof Error ? error : new Error(String(error)));
				}
			};
			link.write(encodeJsonFrame(request));
		});
	}

	#directoryPath(): string {
		if (this.#directory) return this.#directory;
		const base = tmpdir().length <= 40 ? tmpdir() : "/tmp";
		try {
			for (const entry of readdirSync(base)) {
				const match = new RegExp(`^${SOCKET_DIRECTORY_PREFIX}(\\d+)-`, "u").exec(entry);
				if (!match) continue;
				let alive = true;
				try {
					process.kill(Number(match[1]), 0);
				} catch (error) {
					alive = (error as NodeJS.ErrnoException).code === "EPERM";
				}
				if (!alive) rmSync(join(base, entry), { recursive: true, force: true });
			}
		} catch {}
		this.#directory = mkdtempSync(join(base, `${SOCKET_DIRECTORY_PREFIX}${process.pid}-`));
		return this.#directory;
	}

	#route(target: TunnelTarget): Route {
		const mapKey = `${target.key}|${target.tunnelId}|${target.host}|${target.port}`;
		const existing = this.#routes.get(mapKey);
		if (existing) {
			if (existing.target.toHomeBps !== target.toHomeBps || existing.target.fromHomeBps !== target.fromHomeBps) {
				this.#routeLimiters.get(target.key, target.toHomeBps);
				this.#sessions.get(target.tunnelId)?.send({ type: "limits", key: target.key, toHomeBps: target.toHomeBps, fromHomeBps: target.fromHomeBps });
			}
			existing.target = target;
			existing.usedAt = Date.now();
			return existing;
		}
		const id = `r${++this.#routeSeq}`;
		const path = join(this.#directoryPath(), `${id}.sock`);
		const route: Route = { id, mapKey, target, path, usedAt: Date.now(), active: 0, listener: null as unknown as UnixSocketListener<Link> };
		route.listener = Bun.listen<Link>({
			unix: path,
			allowHalfOpen: true,
			socket: {
				...linkHandlers,
				open: (socket) => {
					const link = new Link().attach(socket);
					socket.timeout(0);
					this.#serve(route, link, null, null);
				},
			},
		});
		this.#routes.set(mapKey, route);
		this.#routesById.set(id, route);
		return route;
	}

	#closeRoute(route: Route): void {
		this.#routes.delete(route.mapKey);
		this.#routesById.delete(route.id);
		try {
			route.listener.stop(true);
		} catch {}
		rmSync(route.path, { force: true });
	}

	socketPath(target: TunnelTarget): string {
		return this.#route(target).path;
	}

	proxyUrl(target: TunnelTarget): string {
		const route = this.#route(target);
		if (!this.#proxy) {
			this.#proxy = Bun.listen<Link>({
				hostname: "127.0.0.1",
				port: 0,
				allowHalfOpen: true,
				socket: {
					...linkHandlers,
					open: (socket) => {
						const link = new Link().attach(socket);
						socket.timeout(0);
						this.#acceptProxy(link);
					},
				},
			});
		}
		return `http://${route.id}:${this.#proxySecret}@127.0.0.1:${this.#proxy.port}`;
	}

	#acceptProxy(link: Link): void {
		let head = Buffer.alloc(0);
		const timer = setTimeout(() => link.destroy(), HANDSHAKE_TIMEOUT_MS);
		timer.unref?.();
		link.onClose = () => clearTimeout(timer);
		link.onData = (chunk) => {
			head = Buffer.concat([head, chunk]);
			const end = head.indexOf("\r\n\r\n");
			if (end < 0) {
				if (head.byteLength > MAX_HANDSHAKE_FRAME_BYTES) link.destroy();
				return;
			}
			clearTimeout(timer);
			const text = head.subarray(0, end).toString("latin1");
			const rest = head.subarray(end + 4);
			const authorization = /^proxy-authorization:[ \t]*basic[ \t]+([A-Za-z0-9+/=]+)[ \t]*$/imu.exec(text)?.[1] ?? "";
			const [routeId = "", secret = ""] = Buffer.from(authorization, "base64").toString("utf8").split(":");
			const route = this.#routesById.get(routeId);
			const reply = (status: string): void => {
				link.write(Buffer.from(`HTTP/1.1 ${status}\r\n\r\n`, "latin1"));
			};
			link.onData = () => {};
			if (!/^CONNECT[ \t]+\S+[ \t]+HTTP\/1\.[01]$/imu.test(text.split("\r\n")[0] ?? "") || !route || !safeEqual(secret, this.#proxySecret)) {
				reply("403 Forbidden");
				link.end(2_000);
				return;
			}
			route.usedAt = Date.now();
			this.#serve(route, link, rest.byteLength > 0 ? Buffer.from(rest) : null, (ready) => {
				if (ready) reply("200 Connection Established");
				else {
					reply("502 Bad Gateway");
					link.end(2_000);
				}
			});
		};
	}

	#serve(route: Route, local: Link, prefix: Buffer | null, ready: ((ok: boolean) => void) | null): void {
		const target = route.target;
		const session = this.#sessions.get(target.tunnelId);
		const refuse = (message: string): void => {
			this.#warn(`route:${target.key}`, `Tunnels: could not reach ${target.host}:${target.port} through the tunnel. ${message}`, {
				tunnelId: target.tunnelId,
				route: target.key,
			});
			if (ready) ready(false);
			else local.destroy();
		};
		if (!session) {
			refuse("The agent is not connected");
			return;
		}
		const pending: Buffer[] = prefix ? [prefix] : [];
		let pendingBytes = prefix?.byteLength ?? 0;
		let localClosed = false;
		let opened: DataConnection | null = null;
		local.onData = (chunk) => {
			pending.push(Buffer.from(chunk));
			pendingBytes += chunk.byteLength;
			if (pendingBytes >= PENDING_LIMIT_BYTES) local.pause();
		};
		local.onEnd = () => {};
		local.onClose = () => {
			localClosed = true;
			opened?.link.destroy();
		};
		route.active++;
		route.usedAt = Date.now();
		this.#open(session, {
			type: "open",
			host: target.host,
			port: target.port,
			key: target.key,
			toHomeBps: target.toHomeBps,
			fromHomeBps: target.fromHomeBps,
		}).then(
			({ connection, rest }) => {
				opened = connection;
				if (localClosed || session.closed) {
					route.active--;
					session.connections.delete(connection);
					connection.link.destroy();
					local.destroy();
					return;
				}
				ready?.(true);
				local.resume();
				connection.link.resume();
				pipe({
					a: local,
					b: connection.link,
					limitAToB: [session.toHome, this.#routeLimiters.get(target.key, target.toHomeBps)],
					pendingA: pending,
					pendingB: rest.byteLength > 0 ? [rest] : [],
					onBytes: (direction, bytes) => {
						if (direction === "a-to-b") this.#count(session, target.key, "tcp", bytes, 0);
						else this.#count(session, target.key, "tcp", 0, bytes);
					},
					onClose: () => {
						route.active--;
						session.connections.delete(connection);
					},
				});
			},
			(error: Error) => {
				route.active--;
				if (!localClosed) refuse(error.message);
			},
		);
	}

	async probe(target: TunnelTarget, timeoutMs: number): Promise<number> {
		const session = this.#sessions.get(target.tunnelId);
		if (!session) throw new TunnelUnavailableError("The agent is not connected");
		const started = performance.now();
		const { connection } = await this.#open(
			session,
			{ type: "open", host: target.host, port: target.port, key: target.key, toHomeBps: 0, fromHomeBps: 0 },
			timeoutMs,
		);
		const latency = performance.now() - started;
		session.connections.delete(connection);
		connection.link.destroy();
		return latency;
	}

	#count(session: Session, key: string, protocol: "tcp" | "udp", toHome: number, fromHome: number): void {
		session.toHomeBytes += toHome;
		session.fromHomeBytes += fromHome;
		const tunnelId = session.definition.id;
		const id = `${tunnelId}\n${key}\n${protocol}`;
		const sample = this.#traffic.get(id);
		if (sample) {
			sample.toHomeBytes += toHome;
			sample.fromHomeBytes += fromHome;
		} else if (this.#traffic.size < 100_000) this.#traffic.set(id, { tunnelId, key, protocol, toHomeBytes: toHome, fromHomeBytes: fromHome });
	}

	drainTraffic(): TunnelTrafficSample[] {
		const samples = [...this.#traffic.values()];
		this.#traffic.clear();
		return samples;
	}

	drainLinkSamples(): TunnelLinkSample[] {
		const samples: TunnelLinkSample[] = [];
		const seen = new Set<string>();
		for (const session of this.#sessions.values()) {
			const history = this.#historyFor(session.definition.id);
			seen.add(session.definition.id);
			samples.push({
				tunnelId: session.definition.id,
				rttSumMs: session.rttSumMs,
				rttSamples: session.rttSamples,
				udpProbesSent: session.udpProbesSent,
				udpProbesLost: session.udpProbesLost,
				disconnects: history.pendingDisconnects,
			});
			session.rttSumMs = 0;
			session.rttSamples = 0;
			session.udpProbesSent = 0;
			session.udpProbesLost = 0;
			history.pendingDisconnects = 0;
		}
		for (const [tunnelId, history] of this.#history) {
			if (seen.has(tunnelId) || history.pendingDisconnects === 0) continue;
			samples.push({ tunnelId, rttSumMs: 0, rttSamples: 0, udpProbesSent: 0, udpProbesLost: 0, disconnects: history.pendingDisconnects });
			history.pendingDisconnects = 0;
		}
		return samples.filter((sample) => sample.rttSamples > 0 || sample.udpProbesSent > 0 || sample.disconnects > 0);
	}

	#datagram(data: Buffer, port: number, address: string): void {
		const tag = datagramTag(data);
		const session = tag ? this.#sessionsByTag.get(tag) : undefined;
		if (!session || session.closed) return;
		const opened = session.opener.open(data);
		if (!opened) return;
		session.udpAddress = address;
		session.udpPort = port;
		session.udpSeenAt = performance.now();
		if (opened.type === DATAGRAM_PROBE) {
			try {
				this.#udp?.send(session.sealer.seal(DATAGRAM_PROBE_REPLY, 0, opened.payload), port, address);
			} catch {}
		} else if (opened.type === DATAGRAM_PROBE_REPLY) {
			if (opened.payload.byteLength >= 4) session.probes.get(opened.payload.readUInt32BE(0))?.(0);
		} else if (opened.type === DATAGRAM_DATA) this.#fromHome(session, opened.flow, opened.payload);
	}

	#fromHome(session: Session, flowId: number, payload: Buffer): void {
		const flow = session.flows.get(flowId);
		if (!flow || flow.closed) return;
		this.#count(session, flow.target.key, "udp", 0, payload.byteLength);
		try {
			flow.handlers.data(payload);
		} catch (error) {
			this.#options.log.warn("Tunnels: a UDP handler failed", { error });
		}
	}

	#sendDatagram(session: Session, type: number, flow: number, payload: Uint8Array): boolean {
		if (this.#udp && session.udpDirect()) {
			try {
				return this.#udp.send(session.sealer.seal(type, flow, payload), session.udpPort, session.udpAddress!);
			} catch {
				return false;
			}
		}
		if (type !== DATAGRAM_DATA || session.control.queuedBytes > FALLBACK_QUEUE_LIMIT_BYTES) return false;
		session.control.write(encodeDatagramFrame(flow, payload));
		return true;
	}

	async openUdpFlow(target: TunnelTarget, handlers: TunnelUdpHandlers): Promise<TunnelUdpFlow> {
		const session = this.#sessions.get(target.tunnelId);
		if (!session) throw new TunnelUnavailableError("The agent is not connected");
		if (session.flows.size >= MAX_UDP_FLOWS) throw new TunnelUnavailableError("The tunnel carries too many UDP flows");
		let id = session.nextFlow;
		while (session.flows.has(id) || id === 0) id = id >= 0xffff_ffff ? 1 : id + 1;
		session.nextFlow = id >= 0xffff_ffff ? 1 : id + 1;
		const flow: Flow = { id, target, handlers, limiter: this.#routeLimiters.get(target.key, target.toHomeBps), closed: false };
		session.flows.set(id, flow);
		try {
			await new Promise<void>((resolve, reject) => {
				const timer = setTimeout(() => {
					session.pendingFlows.delete(id);
					reject(new TunnelUnavailableError("The agent did not open the UDP target in time"));
				}, OPEN_TIMEOUT_MS);
				session.pendingFlows.set(id, { resolve, reject, timer });
				session.send({ type: "udp-open", flow: id, host: target.host, port: target.port, key: target.key, fromHomeBps: target.fromHomeBps });
			});
		} catch (error) {
			flow.closed = true;
			session.flows.delete(id);
			session.send({ type: "udp-close", flow: id });
			throw error;
		}
		return {
			send: (data) => {
				if (flow.closed || session.closed) return false;
				if (!allowDatagram([session.toHome, flow.limiter], data.byteLength) || !this.#sendDatagram(session, DATAGRAM_DATA, id, data)) {
					session.droppedDatagrams++;
					return true;
				}
				this.#count(session, target.key, "udp", data.byteLength, 0);
				return true;
			},
			close: () => {
				if (flow.closed) return;
				flow.closed = true;
				session.flows.delete(id);
				session.send({ type: "udp-close", flow: id });
			},
		};
	}

	#maintain(): void {
		const now = performance.now();
		this.#ticks++;
		for (const session of [...this.#sessions.values()]) {
			if (now - session.seenAt > PEER_SILENCE_TIMEOUT_MS) {
				this.#drop(session, "it stopped answering");
				continue;
			}
			if (session.control.queuedBytes > CONTROL_QUEUE_LIMIT_BYTES) {
				this.#drop(session, "it fell too far behind");
				continue;
			}
			const id = ++session.pingSeq;
			for (const [pending, sentAt] of session.pings) if (now - sentAt > PEER_SILENCE_TIMEOUT_MS) session.pings.delete(pending);
			session.pings.set(id, now);
			session.send({ type: "ping", id });
			for (const connection of [...session.idle]) if (now - connection.seenAt > IDLE_CONNECTION_TIMEOUT_MS) connection.link.destroy();
		}
		if (this.#ticks % 60 === 0) {
			const wall = Date.now();
			for (const route of [...this.#routes.values()]) if (route.active <= 0 && wall - route.usedAt > ROUTE_IDLE_MS) this.#closeRoute(route);
			for (const route of this.#routes.values()) if (route.active > 0) this.#routeLimiters.touch(route.target.key);
			for (const session of this.#sessions.values()) for (const flow of session.flows.values()) this.#routeLimiters.touch(flow.target.key);
			this.#routeLimiters.prune(ROUTE_IDLE_MS);
			for (const [address, entry] of this.#authFailures) if (entry.resetAt <= wall) this.#authFailures.delete(address);
			for (const [key, at] of this.#warned) if (wall - at > 600_000) this.#warned.delete(key);
		}
	}

	#sample(): void {
		for (const session of this.#sessions.values()) {
			session.history.push([session.toHomeBytes - session.sampledToHome, session.fromHomeBytes - session.sampledFromHome]);
			session.sampledToHome = session.toHomeBytes;
			session.sampledFromHome = session.fromHomeBytes;
			if (session.history.length > RATE_HISTORY_SECONDS) session.history.shift();
		}
	}

	status(tunnelId: string): TunnelStatus {
		const session = this.#sessions.get(tunnelId);
		const history = this.#historyFor(tunnelId);
		const base = {
			tunnelId,
			lastConnectedAt: history.lastConnectedAt,
			lastDisconnectedAt: history.lastDisconnectedAt,
			lastDisconnectReason: history.lastDisconnectReason,
			connects: history.connects,
		};
		if (!session) {
			return {
				...base,
				connected: false,
				connectedAt: null,
				remoteAddress: null,
				agent: null,
				latencyMs: null,
				udp: { path: "unknown", lossPercent: null, latencyMs: null },
				encryption: null,
				activeConnections: 0,
				idleConnections: 0,
				udpFlows: 0,
				toHomeBps: 0,
				fromHomeBps: 0,
				droppedDatagrams: 0,
				servers: [],
				rateHistory: [],
				testing: false,
			};
		}
		const recent = session.history.slice(-5);
		const seconds = Math.max(1, recent.length);
		const agentUdp = session.agentUdp;
		const direct = session.udpDirect() && agentUdp?.direct !== false;
		const windowSent = session.udpWindow.reduce((total, entry) => total + entry[0], 0);
		const windowLost = session.udpWindow.reduce((total, entry) => total + entry[1], 0);
		return {
			...base,
			connected: true,
			connectedAt: session.connectedAt,
			remoteAddress: session.remoteAddress,
			agent: session.agent,
			latencyMs: round(median(session.latencySamples)),
			udp: {
				path: direct ? "direct" : "fallback",
				lossPercent: windowSent > 0 ? round((windowLost / windowSent) * 100) : null,
				latencyMs: round(agentUdp?.latencyMs ?? null),
			},
			encryption: session.tls,
			activeConnections: session.connections.size - session.idle.length,
			idleConnections: session.idle.length,
			udpFlows: session.flows.size,
			toHomeBps: Math.round((recent.reduce((total, entry) => total + entry[0], 0) * 8) / seconds),
			fromHomeBps: Math.round((recent.reduce((total, entry) => total + entry[1], 0) * 8) / seconds),
			droppedDatagrams: session.droppedDatagrams,
			servers: session.servers,
			rateHistory: session.history.slice(-60).map((entry) => [entry[0] * 8, entry[1] * 8]),
			testing: session.testing,
		};
	}

	connected(tunnelId: string): boolean {
		return this.#sessions.has(tunnelId);
	}

	async speedTest(tunnelId: string, seconds = 5): Promise<TunnelSpeedTestResult> {
		const session = this.#sessions.get(tunnelId);
		if (!session) throw new TunnelUnavailableError("The agent is not connected, so there is nothing to measure");
		if (session.testing) throw new Error("A speed test is already running for this tunnel");
		const duration = Math.min(MAX_SPEED_TEST_SECONDS, Math.max(1, Math.round(seconds)));
		session.testing = true;
		try {
			const latencies = await this.#measureLatency(session);
			const toHomeBps = await this.#measureToHome(session, duration);
			const fromHomeBps = await this.#measureFromHome(session, duration);
			const udp = await this.#measureUdp(session);
			return {
				testedAt: Date.now(),
				seconds: duration,
				latencyMs: round(median(latencies)),
				jitterMs: round(jitter(latencies)),
				toHomeBps: toHomeBps === null ? null : Math.round(toHomeBps),
				fromHomeBps: fromHomeBps === null ? null : Math.round(fromHomeBps),
				udp,
				encryption: session.tls,
			};
		} finally {
			session.testing = false;
		}
	}

	async #measureLatency(session: Session): Promise<number[]> {
		const results: number[] = [];
		for (let index = 0; index < 10 && !session.closed; index++) {
			const id = ++session.pingSeq;
			const sentAt = performance.now();
			session.pings.set(id, sentAt);
			session.send({ type: "ping", id });
			for (let waited = 0; waited < 2_000 && session.pings.has(id) && !session.closed; waited += 10) await sleep(10);
			if (!session.pings.has(id) && session.latencyMs !== null) results.push(session.latencyMs);
			await sleep(50);
		}
		return results;
	}

	async #measureToHome(session: Session, seconds: number): Promise<number | null> {
		const id = randomBytes(8).toString("hex");
		const result = new Promise<TunnelMessage>((resolve) => session.tests.set(id, resolve));
		const { connection } = await this.#open(session, { type: "test", mode: "sink", id, seconds });
		const link = connection.link;
		const chunk = randomBytes(SPEED_TEST_CHUNK_BYTES);
		const deadline = performance.now() + seconds * 1_000;
		link.resume();
		await new Promise<void>((resolve) => {
			const pump = (): void => {
				let burst = 0;
				while (!link.closed && performance.now() < deadline) {
					if (!link.write(chunk)) return;
					burst += chunk.byteLength;
					if (burst >= 8 * 1_024 * 1_024) {
						setImmediate(pump);
						return;
					}
				}
				link.onDrain = () => {};
				resolve();
			};
			link.onDrain = pump;
			link.onClose = () => {
				session.connections.delete(connection);
				resolve();
			};
			const guard = setTimeout(resolve, seconds * 1_000 + 500);
			guard.unref?.();
			pump();
		});
		link.end(15_000);
		const timeout = setTimeout(() => session.tests.get(id)?.({ type: "test-result", failed: true }), 15_000);
		const message = await result;
		clearTimeout(timeout);
		session.tests.delete(id);
		session.connections.delete(connection);
		const bytes = Number(message.bytes);
		const elapsed = Number(message.ms);
		if (message.failed === true || !Number.isFinite(bytes) || !Number.isFinite(elapsed) || elapsed <= 0) return null;
		return (bytes * 8 * 1_000) / elapsed;
	}

	async #measureFromHome(session: Session, seconds: number): Promise<number | null> {
		const { connection, rest } = await this.#open(session, { type: "test", mode: "source", seconds });
		const link = connection.link;
		let bytes = rest.byteLength;
		let first = rest.byteLength > 0 ? performance.now() : 0;
		let last = first;
		await new Promise<void>((resolve) => {
			const guard = setTimeout(
				() => {
					link.destroy();
					resolve();
				},
				seconds * 1_000 + 15_000,
			);
			guard.unref?.();
			const done = (): void => {
				clearTimeout(guard);
				resolve();
			};
			link.onData = (chunk) => {
				const now = performance.now();
				if (first === 0) first = now;
				last = now;
				bytes += chunk.byteLength;
			};
			link.onEnd = () => {
				link.end(2_000);
				done();
			};
			link.onClose = done;
			link.resume();
		});
		session.connections.delete(connection);
		if (!link.closed) link.end(2_000);
		const elapsed = last - first;
		return bytes > 0 && elapsed > 0 ? (bytes * 8 * 1_000) / elapsed : null;
	}

	async #measureUdp(session: Session): Promise<TunnelSpeedTestResult["udp"]> {
		if (!this.#udp || !session.udpDirect()) return { reachable: false, lossPercent: null, latencyMs: null, jitterMs: null };
		const sentAt = new Map<number, number>();
		const latencies: number[] = [];
		const base = randomBytes(4).readUInt32BE(0) >>> 8;
		for (let index = 0; index < SPEED_TEST_PROBES && !session.closed; index++) {
			const sequence = (base + index) >>> 0;
			const payload = Buffer.alloc(SPEED_TEST_PROBE_BYTES);
			payload.writeUInt32BE(sequence, 0);
			sentAt.set(sequence, performance.now());
			session.probes.set(sequence, () => {
				const started = sentAt.get(sequence);
				if (started !== undefined) latencies.push(performance.now() - started);
				session.probes.delete(sequence);
			});
			this.#sendDatagram(session, DATAGRAM_PROBE, 0, payload);
			await sleep(SPEED_TEST_PROBE_INTERVAL_MS);
		}
		await sleep(1_000);
		for (const sequence of sentAt.keys()) session.probes.delete(sequence);
		const received = latencies.length;
		return {
			reachable: received > 0,
			lossPercent: round(((sentAt.size - received) / Math.max(1, sentAt.size)) * 100),
			latencyMs: round(median(latencies)),
			jitterMs: round(jitter(latencies)),
		};
	}
}

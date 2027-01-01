import type { Socket, SocketHandler } from "bun";
import { throttleDelay, type RateLimiter } from "./throttle.ts";

const DEFAULT_HIGH_WATER_BYTES = 1_024 * 1_024;
const CLOSE_GUARD_MS = 60_000;

const ignore = (): void => {};

export class Link {
	socket: Socket<Link> | null = null;
	onData: (chunk: Buffer) => void = ignore;
	onDrain: () => void = ignore;
	onEnd: () => void = ignore;
	onClose: (error?: Error) => void = ignore;
	onTimeout: () => void = ignore;
	closed = false;
	remoteEnded = false;
	queuedBytes = 0;
	lastError: Error | null = null;
	#queue: Buffer[] = [];
	#mode: "open" | "half" | "full" = "open";
	#sent: "none" | "half" | "full" = "none";
	#paused = false;
	#guard: ReturnType<typeof setTimeout> | null = null;

	attach(socket: Socket<Link>): this {
		this.socket = socket;
		socket.data = this;
		return this;
	}

	get writable(): boolean {
		return !this.closed && this.#mode === "open" && this.socket !== null;
	}

	get paused(): boolean {
		return this.#paused;
	}

	write(chunk: Uint8Array): boolean {
		if (!this.writable) return false;
		if (this.#queue.length > 0) {
			this.#enqueue(chunk, 0);
			return false;
		}
		let written: number;
		try {
			written = this.socket!.write(chunk);
		} catch (error) {
			this.#fail(error);
			return false;
		}
		if (written < 0) return false;
		if (written < chunk.byteLength) {
			this.#enqueue(chunk, written);
			return false;
		}
		return true;
	}

	#enqueue(chunk: Uint8Array, offset: number): void {
		const rest = Buffer.from(chunk.subarray(offset));
		this.#queue.push(rest);
		this.queuedBytes += rest.byteLength;
	}

	#fail(error: unknown): void {
		this.lastError = error instanceof Error ? error : new Error(String(error));
		this.destroy();
	}

	flush(): boolean {
		if (this.closed || !this.socket) return false;
		while (this.#queue.length > 0) {
			const head = this.#queue[0]!;
			let written: number;
			try {
				written = this.socket.write(head);
			} catch (error) {
				this.#fail(error);
				return false;
			}
			if (written < 0) return false;
			if (written < head.byteLength) {
				this.#queue[0] = head.subarray(written);
				this.queuedBytes -= written;
				return false;
			}
			this.#queue.shift();
			this.queuedBytes -= head.byteLength;
		}
		if (this.#mode !== "open") this.#finish();
		return true;
	}

	#finish(): void {
		try {
			if (this.#mode === "half" && this.#sent === "none") {
				this.#sent = "half";
				this.socket?.shutdown();
			} else if (this.#mode === "full" && this.#sent !== "full") {
				this.#sent = "full";
				this.socket?.end();
			}
		} catch {}
	}

	end(guardMs = CLOSE_GUARD_MS): void {
		if (this.closed || !this.socket) return;
		if (this.#mode !== "full") {
			this.#mode = "full";
			if (this.#queue.length === 0) this.#finish();
		}
		if (!this.#guard) {
			this.#guard = setTimeout(() => this.destroy(), guardMs);
			this.#guard.unref?.();
		}
	}

	halfClose(): void {
		if (this.closed || !this.socket || this.#mode !== "open") return;
		this.#mode = "half";
		if (this.#queue.length === 0) this.#finish();
	}

	destroy(): void {
		if (this.closed) return;
		try {
			this.socket?.terminate();
		} catch {}
	}

	pause(): void {
		if (this.closed || this.#paused || !this.socket) return;
		this.#paused = true;
		try {
			this.socket.pause();
		} catch {}
	}

	resume(): void {
		if (this.closed || !this.#paused || !this.socket) return;
		this.#paused = false;
		try {
			this.socket.resume();
		} catch {}
	}

	handleDrain(): void {
		if (this.flush()) this.onDrain();
	}

	handleEnd(): void {
		if (this.remoteEnded) return;
		this.remoteEnded = true;
		this.onEnd();
	}

	handleClose(error?: Error): void {
		if (this.closed) return;
		this.closed = true;
		if (this.#guard) clearTimeout(this.#guard);
		this.#guard = null;
		this.#queue = [];
		this.queuedBytes = 0;
		if (error) this.lastError = error;
		this.onClose(error ?? this.lastError ?? undefined);
	}
}

export const linkHandlers: SocketHandler<Link> = {
	data(socket, chunk) {
		socket.data?.onData(chunk);
	},
	drain(socket) {
		socket.data?.handleDrain();
	},
	end(socket) {
		socket.data?.handleEnd();
	},
	close(socket, error) {
		socket.data?.handleClose(error);
	},
	error(socket, error) {
		if (socket.data) socket.data.lastError = error;
	},
	timeout(socket) {
		if (socket.data) socket.data.onTimeout();
		else socket.terminate();
	},
};

export interface PipeOptions {
	a: Link;
	b: Link;
	limitAToB?: readonly RateLimiter[];
	limitBToA?: readonly RateLimiter[];
	onBytes?: (direction: "a-to-b" | "b-to-a", bytes: number) => void;
	onClose?: () => void;
	highWaterBytes?: number;
	pendingA?: readonly Buffer[];
	pendingB?: readonly Buffer[];
}

export interface Pipe {
	close(): void;
}

export function pipe(options: PipeOptions): Pipe {
	const highWater = options.highWaterBytes ?? DEFAULT_HIGH_WATER_BYTES;
	const timers = new Set<ReturnType<typeof setTimeout>>();
	let finished = false;

	const finish = (): void => {
		if (finished) return;
		finished = true;
		for (const timer of timers) clearTimeout(timer);
		timers.clear();
		options.onClose?.();
	};

	const direct = (source: Link, target: Link, limiters: readonly RateLimiter[], direction: "a-to-b" | "b-to-a"): void => {
		let blocked = false;
		let timer: ReturnType<typeof setTimeout> | null = null;
		const resume = (): void => {
			if (!blocked && !timer) source.resume();
		};
		source.onData = (chunk) => {
			if (target.closed) {
				source.destroy();
				return;
			}
			options.onBytes?.(direction, chunk.byteLength);
			const flushed = target.write(chunk);
			if (!flushed && !blocked && target.queuedBytes >= highWater) {
				blocked = true;
				source.pause();
			}
			if (limiters.length === 0) return;
			const wait = throttleDelay(limiters, chunk.byteLength);
			if (wait >= 1 && !timer) {
				source.pause();
				timer = setTimeout(() => {
					timers.delete(timer!);
					timer = null;
					resume();
				}, wait);
				timers.add(timer);
			}
		};
		target.onDrain = () => {
			if (!blocked) return;
			blocked = false;
			resume();
		};
		source.onEnd = () => target.halfClose();
		source.onClose = () => {
			target.end();
			if (target.closed) finish();
		};
	};

	direct(options.a, options.b, options.limitAToB ?? [], "a-to-b");
	direct(options.b, options.a, options.limitBToA ?? [], "b-to-a");
	for (const chunk of options.pendingA ?? []) options.a.onData(chunk);
	for (const chunk of options.pendingB ?? []) options.b.onData(chunk);
	if (options.a.closed) options.b.end();
	if (options.b.closed) options.a.end();
	if (options.a.closed && options.b.closed) finish();
	else {
		if (options.a.remoteEnded) options.b.halfClose();
		if (options.b.remoteEnded) options.a.halfClose();
	}

	return {
		close() {
			options.a.destroy();
			options.b.destroy();
		},
	};
}

import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

const BROWSER_NAMES = [
	"chromium",
	"chromium-browser",
	"google-chrome",
	"google-chrome-stable",
	"chrome",
	"chrome-headless-shell",
	"brave-browser",
	"microsoft-edge",
];
const CACHED_BROWSER_PATTERNS = [
	"chromium_headless_shell-*/chrome-headless-shell-*/chrome-headless-shell",
	"chromium-*/chrome-linux*/chrome",
	"chromium-*/chrome-mac*/Chromium.app/Contents/MacOS/Chromium",
];
const APPLICATION_PATHS = [
	"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
	"/Applications/Chromium.app/Contents/MacOS/Chromium",
	"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
];
const THUMBNAIL_RATIO = 10 / 16;
const FOCUS_MARGIN = 12;
const MAX_IMAGE_SIDE = 16_000;
const STEADY_STYLE =
	"*,*::before,*::after{transition:none!important;animation:none!important;caret-color:transparent!important;scroll-behavior:auto!important}";

export type Theme = "dark" | "light";
export type Capture = "page" | "viewport" | { selector: string; padding?: number };

export interface Viewport {
	width: number;
	height: number;
	scale: number;
	mobile?: boolean;
}

export function findBrowser(): string {
	const configured = process.env.BG_SCREENSHOT_BROWSER?.trim();
	if (configured) {
		const resolved = existsSync(configured) ? configured : Bun.which(configured);
		if (!resolved) throw new Error(`BG_SCREENSHOT_BROWSER points to ${configured}, which was not found`);
		return resolved;
	}
	for (const name of BROWSER_NAMES) {
		const resolved = Bun.which(name);
		if (resolved) return resolved;
	}
	for (const path of APPLICATION_PATHS) if (existsSync(path)) return path;
	const caches = [process.env.PLAYWRIGHT_BROWSERS_PATH, join(homedir(), ".cache", "ms-playwright"), join(homedir(), "Library", "Caches", "ms-playwright")];
	for (const cache of caches) {
		if (!cache || !existsSync(cache)) continue;
		for (const pattern of CACHED_BROWSER_PATTERNS) {
			const matches = [...new Bun.Glob(pattern).scanSync({ cwd: cache, onlyFiles: true })].sort().reverse();
			if (matches[0]) return join(cache, matches[0]);
		}
	}
	throw new Error(
		"No Chromium based browser was found. Install Chromium or Chrome, run `bunx playwright install chromium-headless-shell`, or set BG_SCREENSHOT_BROWSER to a browser binary.",
	);
}

interface Pending {
	resolve: (value: any) => void;
	reject: (error: Error) => void;
}

class Connection {
	private nextId = 1;
	private readonly pending = new Map<number, Pending>();
	private readonly listeners = new Set<(method: string, params: any, sessionId: string | undefined) => void>();

	private constructor(private readonly socket: WebSocket) {
		socket.addEventListener("message", (event) => {
			const message = JSON.parse(String(event.data)) as {
				id?: number;
				result?: unknown;
				error?: { message: string };
				method?: string;
				params?: unknown;
				sessionId?: string;
			};
			if (message.id !== undefined) {
				const entry = this.pending.get(message.id);
				if (!entry) return;
				this.pending.delete(message.id);
				if (message.error) entry.reject(new Error(message.error.message));
				else entry.resolve(message.result);
				return;
			}
			if (message.method) for (const listener of this.listeners) listener(message.method, message.params, message.sessionId);
		});
		socket.addEventListener("close", () => {
			for (const entry of this.pending.values()) entry.reject(new Error("The browser closed the connection"));
			this.pending.clear();
		});
	}

	static open(url: string): Promise<Connection> {
		return new Promise((resolve, reject) => {
			const socket = new WebSocket(url);
			socket.addEventListener("open", () => resolve(new Connection(socket)), { once: true });
			socket.addEventListener("error", () => reject(new Error(`Could not connect to the browser at ${url}`)), { once: true });
		});
	}

	send<T = any>(method: string, params: Record<string, unknown> = {}, sessionId?: string): Promise<T> {
		const id = this.nextId++;
		return new Promise<T>((resolve, reject) => {
			this.pending.set(id, { resolve, reject });
			this.socket.send(JSON.stringify({ id, method, params, sessionId }));
		});
	}

	once(method: string, sessionId: string, timeoutMs: number): Promise<any> {
		return new Promise((resolve, reject) => {
			const timer = setTimeout(() => {
				this.listeners.delete(listener);
				reject(new Error(`Timed out waiting for ${method}`));
			}, timeoutMs);
			const listener = (name: string, params: any, session: string | undefined) => {
				if (name !== method || session !== sessionId) return;
				clearTimeout(timer);
				this.listeners.delete(listener);
				resolve(params);
			};
			this.listeners.add(listener);
		});
	}

	on(listener: (method: string, params: any, sessionId: string | undefined) => void): void {
		this.listeners.add(listener);
	}

	close(): void {
		this.socket.close();
	}
}

export class Page {
	readonly errors: string[] = [];
	private viewport: Viewport = { width: 1440, height: 900, scale: 2 };

	constructor(
		private readonly connection: Connection,
		private readonly sessionId: string,
		private readonly targetId: string,
	) {
		connection.on((method, params, sessionId) => {
			if (sessionId !== this.sessionId) return;
			if (method === "Runtime.exceptionThrown")
				this.errors.push(params.exceptionDetails?.exception?.description ?? params.exceptionDetails?.text ?? "Script error");
		});
	}

	private send<T = any>(method: string, params: Record<string, unknown> = {}): Promise<T> {
		return this.connection.send<T>(method, params, this.sessionId);
	}

	async close(): Promise<void> {
		await this.connection.send("Target.closeTarget", { targetId: this.targetId });
	}

	async prepare(): Promise<void> {
		await this.send("Page.enable");
		await this.send("Runtime.enable");
		await this.send("Network.enable");
	}

	async setViewport(viewport: Viewport): Promise<void> {
		this.viewport = viewport;
		await this.send("Emulation.setDeviceMetricsOverride", {
			width: viewport.width,
			height: viewport.height,
			deviceScaleFactor: viewport.scale,
			mobile: viewport.mobile ?? false,
		});
	}

	async setTheme(theme: Theme): Promise<void> {
		await this.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] });
		await this.send("Page.addScriptToEvaluateOnNewDocument", {
			source: `try{localStorage.setItem("burrowgate-theme",${JSON.stringify(theme)})}catch{}`,
		});
	}

	async setCookie(url: string, cookie: string): Promise<void> {
		const separator = cookie.indexOf("=");
		await this.send("Network.setCookie", { url, name: cookie.slice(0, separator), value: cookie.slice(separator + 1) });
	}

	async clearCookies(): Promise<void> {
		await this.send("Network.clearBrowserCookies");
	}

	async goto(url: string, timeoutMs = 30_000): Promise<void> {
		const loaded = this.connection.once("Page.loadEventFired", this.sessionId, timeoutMs);
		loaded.catch(() => {});
		const result = await this.send<{ errorText?: string }>("Page.navigate", { url });
		if (result.errorText) throw new Error(`Could not open ${url}: ${result.errorText}`);
		await loaded;
		await this.evaluate(
			`(() => { const style = document.createElement("style"); style.textContent = ${JSON.stringify(STEADY_STYLE)}; document.head.append(style); })()`,
		);
	}

	async evaluate<T = unknown>(expression: string): Promise<T> {
		const result = await this.send<{ result: { value: T }; exceptionDetails?: { text: string; exception?: { description?: string } } }>("Runtime.evaluate", {
			expression,
			awaitPromise: true,
			returnByValue: true,
		});
		if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description ?? result.exceptionDetails.text);
		return result.result.value;
	}

	async waitFor(expression: string, timeoutMs = 15_000): Promise<void> {
		const deadline = Date.now() + timeoutMs;
		for (;;) {
			if (await this.evaluate<boolean>(`Boolean(${expression})`)) return;
			if (Date.now() > deadline) throw new Error(`Timed out waiting for ${expression}`);
			await Bun.sleep(100);
		}
	}

	async waitForSelector(selector: string, timeoutMs = 15_000): Promise<void> {
		await this.waitFor(`document.querySelector(${JSON.stringify(selector)})`, timeoutMs);
	}

	async settle(ms = 400): Promise<void> {
		await this.evaluate(
			`new Promise((resolve) => { const done = () => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(resolve, ${ms}))); if (document.fonts?.ready) document.fonts.ready.then(done); else done(); })`,
		);
	}

	async click(selector: string): Promise<void> {
		const found = await this.evaluate<boolean>(
			`(() => { const element = document.querySelector(${JSON.stringify(selector)}); if (!element) return false; element.scrollIntoView({ block: "center" }); element.dispatchEvent(new MouseEvent("mousedown", { bubbles: true, cancelable: true })); element.click(); return true; })()`,
		);
		if (!found) throw new Error(`Nothing matches ${selector}`);
	}

	async select(selector: string, value: string): Promise<void> {
		const found = await this.evaluate<boolean>(
			`(() => { const element = document.querySelector(${JSON.stringify(selector)}); if (!element) return false; element.value = ${JSON.stringify(value)}; element.dispatchEvent(new Event("input", { bubbles: true })); element.dispatchEvent(new Event("change", { bubbles: true })); return true; })()`,
		);
		if (!found) throw new Error(`Nothing matches ${selector}`);
	}

	async hover(selector: string, offsetX = 0.5, offsetY = 0.5): Promise<void> {
		const point = await this.evaluate<{ x: number; y: number } | null>(
			`(() => { const element = document.querySelector(${JSON.stringify(selector)}); if (!element) return null; element.scrollIntoView({ block: "center" }); const box = element.getBoundingClientRect(); return { x: box.left + box.width * ${offsetX}, y: box.top + box.height * ${offsetY} }; })()`,
		);
		if (!point) throw new Error(`Nothing matches ${selector}`);
		await this.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: point.x, y: point.y });
	}

	private async expandToPage(): Promise<void> {
		const original = this.viewport;
		const limit = Math.floor(MAX_IMAGE_SIDE / original.scale);
		const measure = "Math.ceil(Math.max(document.documentElement.scrollHeight, document.body.scrollHeight))";
		await this.evaluate("window.scrollTo(0, 0)");
		for (let attempt = 0; attempt < 2; attempt++) {
			const height = Math.min(limit, Math.max(original.height, await this.evaluate<number>(measure)));
			if (height === this.viewport.height) break;
			await this.setViewport({ ...this.viewport, height });
			await this.settle(250);
		}
	}

	async screenshot(capture: Capture, quality: number, thumbnailScale = 0, focus?: string): Promise<{ image: Uint8Array; thumbnail: Uint8Array | null }> {
		const original = this.viewport;
		if (capture !== "viewport") await this.expandToPage();
		let region = { x: 0, y: 0, width: this.viewport.width, height: this.viewport.height };
		if (capture === "viewport") {
			const scroll = await this.evaluate<{ x: number; y: number }>("({ x: window.scrollX, y: window.scrollY })");
			region = { ...region, x: scroll.x, y: scroll.y };
		} else if (capture !== "page") {
			const padding = capture.padding ?? 0;
			const box = await this.evaluate<{ x: number; y: number; width: number; height: number } | null>(
				`(() => { const element = document.querySelector(${JSON.stringify(capture.selector)}); if (!element) return null; const box = element.getBoundingClientRect(); return { x: box.left + window.scrollX, y: box.top + window.scrollY, width: box.width, height: box.height }; })()`,
			);
			if (!box) throw new Error(`Nothing matches ${capture.selector}`);
			region = { x: Math.max(0, box.x - padding), y: Math.max(0, box.y - padding), width: box.width + padding * 2, height: box.height + padding * 2 };
		}
		const grab = async (clip: { x: number; y: number; width: number; height: number; scale: number }): Promise<Uint8Array> => {
			const result = await this.send<{ data: string }>("Page.captureScreenshot", { format: "webp", quality, clip });
			return Buffer.from(result.data, "base64");
		};
		const image = await grab({ ...region, scale: 1 });
		const scale = Math.min(1, thumbnailScale);
		const windowed = capture === "viewport" || capture === "page";
		let thumbnail: Uint8Array | null = null;
		if (scale > 0 && !windowed) thumbnail = await grab({ ...region, height: Math.min(region.height, region.width * THUMBNAIL_RATIO), scale });
		if (capture !== "viewport") await this.setViewport(original);
		if (scale > 0 && windowed) {
			if (capture === "page") await this.scrollToFocus(focus);
			const scroll = await this.evaluate<{ x: number; y: number }>("({ x: window.scrollX, y: window.scrollY })");
			thumbnail = await grab({ x: scroll.x, y: scroll.y, width: original.width, height: original.height, scale });
		}
		return { image, thumbnail };
	}

	private async scrollToFocus(selector?: string): Promise<void> {
		const found = await this.evaluate<boolean>(
			`(() => {
				const selector = ${JSON.stringify(selector ?? null)};
				if (!selector) { window.scrollTo({ top: 0, behavior: "instant" }); return true; }
				const element = document.querySelector(selector);
				if (!element) return false;
				const top = () => element.getBoundingClientRect().top + window.scrollY;
				window.scrollTo({ top: Math.max(0, top() - ${FOCUS_MARGIN}), behavior: "instant" });
				const box = element.getBoundingClientRect();
				let covered = 0;
				const reach = window.innerHeight * 0.4;
				for (let y = 1; y < reach; y += 4) {
					for (const candidate of document.elementsFromPoint(box.left + box.width / 2, y)) {
						if (element.contains(candidate)) continue;
						const position = getComputedStyle(candidate).position;
						const bounds = candidate.getBoundingClientRect();
						if ((position === "sticky" || position === "fixed") && bounds.top < reach) covered = Math.max(covered, bounds.bottom);
					}
				}
				window.scrollTo({ top: Math.max(0, top() - covered - ${FOCUS_MARGIN}), behavior: "instant" });
				return true;
			})()`,
		);
		if (!found) throw new Error(`Nothing matches ${selector}`);
		await this.settle(300);
	}
}

export class Browser {
	private constructor(
		private readonly process: Bun.Subprocess,
		private readonly connection: Connection,
		private readonly profile: string,
		readonly path: string,
	) {}

	static async launch(): Promise<Browser> {
		const path = findBrowser();
		const profile = mkdtempSync(join(tmpdir(), "burrowgate-screenshots-"));
		const process = Bun.spawn(
			[
				path,
				"--headless",
				"--remote-debugging-port=0",
				`--user-data-dir=${profile}`,
				"--no-first-run",
				"--no-default-browser-check",
				"--disable-gpu",
				"--hide-scrollbars",
				"--force-color-profile=srgb",
				"--disable-background-networking",
				"--disable-component-update",
				"--disable-sync",
				"--host-resolver-rules=MAP * 127.0.0.1",
				"--blink-settings=primaryPointerType=4,availablePointerTypes=4,primaryHoverType=2,availableHoverTypes=2",
				"about:blank",
			],
			{ stdout: "ignore", stderr: "pipe" },
		);
		const endpoint = await Browser.endpoint(process);
		const connection = await Connection.open(endpoint);
		return new Browser(process, connection, profile, path);
	}

	private static async endpoint(process: Bun.Subprocess): Promise<string> {
		const reader = (process.stderr as ReadableStream<Uint8Array>).getReader();
		const decoder = new TextDecoder();
		const deadline = Date.now() + 20_000;
		let output = "";
		while (Date.now() < deadline) {
			const { value, done } = await reader.read();
			if (done) break;
			output += decoder.decode(value, { stream: true });
			const match = output.match(/DevTools listening on (ws:\/\/\S+)/);
			if (match) {
				void (async () => {
					while (!(await reader.read()).done);
				})();
				return match[1]!;
			}
		}
		process.kill();
		throw new Error(`The browser did not start. Output: ${output.trim().slice(0, 400)}`);
	}

	async page(): Promise<Page> {
		const { targetId } = await this.connection.send<{ targetId: string }>("Target.createTarget", { url: "about:blank" });
		const { sessionId } = await this.connection.send<{ sessionId: string }>("Target.attachToTarget", { targetId, flatten: true });
		const page = new Page(this.connection, sessionId, targetId);
		await page.prepare();
		return page;
	}

	async close(): Promise<void> {
		try {
			await this.connection.send("Browser.close");
		} catch {}
		this.connection.close();
		this.process.kill();
		await this.process.exited;
		rmSync(this.profile, { recursive: true, force: true });
	}
}

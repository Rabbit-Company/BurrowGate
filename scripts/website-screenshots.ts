import { mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { Browser, type Theme } from "./screenshots/browser.ts";
import { DEMO_PASSWORD, DEMO_USERNAME, startDemo } from "./screenshots/demo.ts";
import { SHOTS } from "./screenshots/shots.ts";

const HELP = `Capture the dashboard screenshots shown on burrowgate.org.

The script starts a throwaway BurrowGate instance on an in-memory database, fills it with
fictional sites and traffic, and photographs it with a headless Chromium based browser.
It never reads or changes a real BurrowGate database.

Usage: bun scripts/website-screenshots.ts [options]

  --out <dir>        Folder for the images (default website-screenshots)
  --only <names>     Comma separated screenshot names to capture
  --theme <theme>    dark or light for screenshots that do not set their own (default dark)
  --width <px>       Viewport width in CSS pixels (default 1440)
  --height <px>      Viewport height in CSS pixels (default 900)
  --scale <factor>   Device pixel ratio (default 2)
  --quality <1-100>  WebP quality (default 82)
  --thumbs <px>      Width of the gallery previews saved as <name>-thumb.webp, 0 for none (default 1440)
  --port <port>      First of three local ports the instance uses (default 47600)
  --list             Print the screenshot names and exit
  --serve            Start the demo instance and keep it running for a manual look
  --help             Show this text

Set BG_SCREENSHOT_BROWSER to use a specific browser binary.`;

function option(name: string): string | undefined {
	const index = process.argv.indexOf(`--${name}`);
	return index >= 0 ? process.argv[index + 1] : undefined;
}

function numberOption(name: string, fallback: number, min: number, max: number): number {
	const raw = option(name);
	if (raw === undefined) return fallback;
	const value = Number(raw);
	if (!Number.isFinite(value) || value < min || value > max) throw new Error(`--${name} must be between ${min} and ${max}`);
	return value;
}

function log(message: string): void {
	console.log(message);
}

async function main(): Promise<number> {
	if (process.argv.includes("--help")) {
		log(HELP);
		return 0;
	}
	if (process.argv.includes("--list")) {
		for (const shot of SHOTS) log(`${shot.name.padEnd(24)} ${shot.title}`);
		return 0;
	}
	const only = option("only")
		?.split(",")
		.map((name) => name.trim())
		.filter(Boolean);
	const unknown = only?.filter((name) => !SHOTS.some((shot) => shot.name === name)) ?? [];
	if (unknown.length) throw new Error(`Unknown screenshot: ${unknown.join(", ")}. Run with --list to see the names.`);
	const theme = (option("theme") ?? "dark") as Theme;
	if (theme !== "dark" && theme !== "light") throw new Error("--theme must be dark or light");
	const width = numberOption("width", 1440, 320, 3840);
	const height = numberOption("height", 900, 320, 4000);
	const scale = numberOption("scale", 2, 1, 3);
	const quality = numberOption("quality", 82, 1, 100);
	const thumbs = numberOption("thumbs", 1440, 0, 3840);
	const port = numberOption("port", 47_600, 1024, 65_000);
	const output = resolve(option("out") ?? "website-screenshots");

	const demo = await startDemo({ port, log });
	if (process.argv.includes("--serve")) {
		log(`Demo instance: ${demo.baseUrl}/_burrowgate/admin`);
		log(`Sign in as ${DEMO_USERNAME} with the password ${DEMO_PASSWORD}`);
		log("Press Ctrl+C to stop");
		await new Promise(() => {});
	}

	mkdirSync(output, { recursive: true });
	const browser = await Browser.launch();
	log(`Browser: ${browser.path}`);
	const failures: string[] = [];
	try {
		for (const shot of SHOTS) {
			if (only && !only.includes(shot.name)) continue;
			const page = await browser.page();
			try {
				await page.setViewport({ width, height, scale, ...shot.viewport });
				await page.setTheme(shot.theme ?? theme);
				if (shot.signedOut) await page.clearCookies();
				else await page.setCookie(demo.baseUrl, demo.cookie);
				await page.goto(shot.url(demo));
				if (shot.ready) await page.waitForSelector(shot.ready);
				await page.settle(900);
				await shot.prepare?.(page, demo);
				await page.settle(500);
				const { image, thumbnail } = await page.screenshot(shot.capture, quality, thumbs / (width * scale), shot.focus);
				await Bun.write(join(output, `${shot.name}.webp`), image);
				if (thumbnail) await Bun.write(join(output, `${shot.name}-thumb.webp`), thumbnail);
				const note = page.errors.length ? `, ${page.errors.length} script errors: ${page.errors[0]}` : "";
				log(`${shot.name}.webp ${(image.length / 1024).toFixed(0)} KiB${note}`);
				if (page.errors.length) failures.push(shot.name);
			} catch (error) {
				failures.push(shot.name);
				log(`${shot.name} failed: ${error instanceof Error ? error.message : String(error)}`);
			} finally {
				await page.close();
			}
		}
	} finally {
		await browser.close();
		demo.stop();
	}
	log(failures.length ? `Finished with problems in: ${failures.join(", ")}` : `Saved to ${output}`);
	return failures.length ? 1 : 0;
}

try {
	process.exit(await main());
} catch (error) {
	console.error(error instanceof Error ? error.message : error);
	process.exit(1);
}

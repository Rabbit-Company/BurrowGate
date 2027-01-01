import { SQL } from "bun";
import { mkdir } from "node:fs/promises";
import { dirname } from "node:path";
import { config } from "../config.ts";

async function ensureSqliteDirectory(url: string): Promise<void> {
	if (!url.startsWith("sqlite://./") && !url.startsWith("file://./")) return;
	const path = url.replace(/^(sqlite|file):\/\//u, "").split("?")[0];
	if (path) await mkdir(dirname(path), { recursive: true });
}

await ensureSqliteDirectory(config.databaseUrl);
export const db = new SQL(config.databaseUrl);

if (config.databaseUrl.startsWith("sqlite") || config.databaseUrl.startsWith("file") || config.databaseUrl === ":memory:") {
	const begin = db.begin.bind(db) as (...args: unknown[]) => Promise<unknown>;
	(db as unknown as { begin: (...args: unknown[]) => Promise<unknown> }).begin = async (...args: unknown[]) =>
		typeof args[0] === "function" ? await begin("IMMEDIATE", args[0]) : await begin(...args);
	await db.unsafe("PRAGMA busy_timeout = 10000");
}

import { readFileSync } from "node:fs";
import packageMetadata from "../package.json" with { type: "json" };
import { TunnelAgent, parseAllowRules, type AgentAllowRule } from "./tunnel/agent.ts";
import type { TunnelLogger } from "./tunnel/gateway.ts";

const HELP = `BurrowGate tunnel agent ${packageMetadata.version}

Runs inside the private network and dials out to BurrowGate, so no port has to be opened at home.

Usage
  bun src/agent.ts [--token <token>] [--token-file <path>] [--allow <list>]

Settings
  BG_TUNNEL_TOKEN        The token shown in the dashboard when the tunnel was created
  BG_TUNNEL_TOKEN_FILE   A file that holds the token, for Docker secrets
  BG_AGENT_ALLOW         Destinations this agent may reach, separated by commas or spaces.
                         Each entry is a host name, an address or a network, with an optional port.
                         Example: 192.168.1.0/24, nas.lan:443, 127.0.0.1:8080
                         Leave it empty to allow every destination the agent can reach.
  BG_AGENT_LOG_LEVEL     info (default), warn or error
`;

function argument(name: string): string | undefined {
	const index = process.argv.indexOf(`--${name}`);
	if (index >= 0) return process.argv[index + 1];
	const prefixed = process.argv.find((entry) => entry.startsWith(`--${name}=`));
	return prefixed?.slice(name.length + 3);
}

function fail(message: string): never {
	console.error(`${new Date().toISOString()} ERROR ${message}`);
	process.exit(1);
}

if (process.argv.includes("--help") || process.argv.includes("-h")) {
	console.log(HELP);
	process.exit(0);
}
if (process.argv.includes("--version")) {
	console.log(packageMetadata.version);
	process.exit(0);
}

const LEVELS = { info: 0, warn: 1, error: 2 } as const;
const levelName = (process.env.BG_AGENT_LOG_LEVEL ?? "info").trim().toLowerCase();
if (!(levelName in LEVELS)) fail("BG_AGENT_LOG_LEVEL must be info, warn or error");
const threshold = LEVELS[levelName as keyof typeof LEVELS];

function write(level: keyof typeof LEVELS, message: string, meta?: Record<string, unknown>): void {
	if (LEVELS[level] < threshold) return;
	const details = meta ? ` ${JSON.stringify(meta, (_key, value: unknown) => (value instanceof Error ? value.message : value))}` : "";
	const line = `${new Date().toISOString()} ${level.toUpperCase()} ${message}${details}`;
	if (level === "info") console.log(line);
	else console.error(line);
}

const log: TunnelLogger = {
	info: (message, meta) => write("info", message, meta),
	warn: (message, meta) => write("warn", message, meta),
	error: (message, meta) => write("error", message, meta),
};

let token = argument("token") ?? process.env.BG_TUNNEL_TOKEN ?? "";
const tokenFile = argument("token-file") ?? process.env.BG_TUNNEL_TOKEN_FILE ?? "";
if (!token.trim() && tokenFile.trim()) {
	try {
		token = readFileSync(tokenFile.trim(), "utf8");
	} catch (error) {
		fail(`The token file ${tokenFile.trim()} could not be read. ${error instanceof Error ? error.message : String(error)}`);
	}
}
if (!token.trim()) fail("No tunnel token was given. Set BG_TUNNEL_TOKEN to the token shown in the BurrowGate dashboard. Run with --help for every setting");

let allow: AgentAllowRule[] = [];
try {
	allow = parseAllowRules(argument("allow") ?? process.env.BG_AGENT_ALLOW ?? "");
} catch (error) {
	fail(`BG_AGENT_ALLOW is invalid. ${error instanceof Error ? error.message : String(error)}`);
}

let agent: TunnelAgent;
try {
	agent = new TunnelAgent({ token, version: packageMetadata.version, log, allow });
} catch (error) {
	fail(error instanceof Error ? error.message : String(error));
}

log.info(`Tunnel agent ${packageMetadata.version} starting`, {
	servers: agent.token.endpoints,
	destinations: allow.length > 0 ? `${allow.length} allowed` : "every destination this machine can reach",
});
agent.start();

let stopping = false;
async function shutdown(signal: string): Promise<void> {
	if (stopping) return;
	stopping = true;
	log.info(`Tunnel agent stopping (${signal})`);
	await agent.stop();
	setTimeout(() => process.exit(0), 250);
}

process.on("SIGTERM", () => void shutdown("SIGTERM"));
process.on("SIGINT", () => void shutdown("SIGINT"));
process.on("unhandledRejection", (error) => log.error("Tunnel agent: an operation failed unexpectedly", { error }));
process.on("uncaughtException", (error) => log.error("Tunnel agent: an operation failed unexpectedly", { error }));

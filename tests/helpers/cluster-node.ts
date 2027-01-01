import { Levels } from "@rabbit-company/web-middleware/logger";
import { Logger } from "../../src/logger.ts";

Logger.setLevel(Levels.WARN);

const outsideFetch = globalThis.fetch;
globalThis.fetch = Object.assign((input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
	const host = new URL(input instanceof Request ? input.url : String(input)).hostname;
	if (host !== "127.0.0.1" && host !== "localhost") return Promise.reject(new Error(`Cluster test servers make no outside requests (${host})`));
	return outsideFetch(input, init);
}, outsideFetch);

await import("../../src/index.ts");

const { clusterLeads } = await import("../../src/cluster/gate.ts");
const { clusterRuntime } = await import("../../src/cluster/runtime.ts");
const { db } = await import("../../src/db/client.ts");
const { repository } = await import("../../src/db/repository.ts");
const { createAdminUser, listAdminUsers } = await import("../../src/services/admin-user-service.ts");
const { encryptSecret } = await import("../../src/services/secret-encryption-service.ts");
const { createAdminSession } = await import("../../src/services/session-service.ts");
const { randomId } = await import("../../src/utils/crypto.ts");

const baseUrl = `http://127.0.0.1:${process.env.BG_HTTP_PORT}`;

function reply(id: string, value: unknown): void {
	console.log(`@@${JSON.stringify({ id, value })}`);
}

async function run(command: string, argument: string): Promise<unknown> {
	if (command === "session") {
		const user = (await listAdminUsers()).find((entry) => entry.username === "admin");
		if (!user) throw new Error("no admin user");
		const session = await createAdminSession(new Request(baseUrl), user.username, user.id);
		return session.cookie.split(";")[0];
	}
	if (command === "seed") {
		if ((await listAdminUsers()).length === 0) await createAdminUser({ username: "admin", password: "cluster-test-password-1", role: "administrator" }, "test");
		return true;
	}
	if (command === "ban") {
		const sites = await repository.allSites();
		await repository.insertRule({
			id: randomId("rule"),
			site_id: sites[0]!.id,
			network_cidr: argument,
			action: "block",
			reason: "cluster test",
			created_at: Date.now(),
			expires_at: Date.now() + 3_600_000,
			rule_id: null,
		});
		return true;
	}
	if (command === "rules")
		return ((await db`SELECT network_cidr FROM ip_rules ORDER BY network_cidr`) as Array<{ network_cidr: string }>).map((rule) => rule.network_cidr);
	if (command === "users") return (await listAdminUsers()).map((user) => user.username).sort();
	if (command === "status") return clusterRuntime.status();
	if (command === "node-id") return await repository.haNodeId();
	if (command === "encrypt") return await encryptSecret(argument);
	if (command === "add-user") {
		await createAdminUser({ username: argument, password: "cluster-test-password-1", role: "administrator" }, "test");
		return true;
	}
	if (command === "leads") return clusterLeads();
	throw new Error(`unknown command ${command}`);
}

let buffer = "";
process.stdin.on("data", (chunk) => {
	buffer += String(chunk);
	for (;;) {
		const end = buffer.indexOf("\n");
		if (end < 0) break;
		const line = buffer.slice(0, end);
		buffer = buffer.slice(end + 1);
		const [id = "", command = "", argument = ""] = line.split(" ");
		run(command, argument).then(
			(value) => reply(id, value),
			(error) => reply(id, { error: error instanceof Error ? error.message : String(error) }),
		);
	}
});

console.log("@@ready");

import { afterEach, describe, expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { copyFileSync, existsSync, mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { api, command, createServer, removeServer, startServer, stopServer, waitFor, type ClusterTestServer } from "./helpers/cluster-harness.ts";

interface Status {
	mode: string;
	role: string;
	writable: boolean;
	notice: string | null;
	leaderName: string | null;
	members: Array<{ name: string | null; leader: boolean; connected: boolean; voter: boolean }>;
}

const servers: ClusterTestServer[] = [];

function server(name: string): ClusterTestServer {
	const created = createServer(name);
	servers.push(created);
	return created;
}

function copyDatabase(from: ClusterTestServer, to: ClusterTestServer): void {
	const source = new Database(join(from.directory, "burrowgate.db"));
	source.exec("PRAGMA wal_checkpoint(TRUNCATE)");
	source.close();
	copyFileSync(join(from.directory, "burrowgate.db"), join(to.directory, "burrowgate.db"));
}

async function sha256(value: string): Promise<string> {
	return Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value))).toString("hex");
}

async function connected(target: ClusterTestServer, count: number): Promise<Status> {
	return await waitFor(`${count} connected servers on ${target.name}`, async () => {
		const status = await command<Status>(target, "status");
		return status.members.length === count && status.members.every((member) => member.connected) && status.members.some((member) => member.leader)
			? status
			: null;
	});
}

afterEach(async () => {
	for (const item of servers.splice(0)) {
		await stopServer(item);
		removeServer(item);
	}
});

describe("cluster", () => {
	test("two servers form a cluster, share changes and keep working while the leader is gone", async () => {
		const alpha = server("alpha");
		const beta = server("beta");
		await Promise.all([startServer(alpha), startServer(beta)]);
		await command(alpha, "seed");
		await command(beta, "seed");
		await command(beta, "add-user", "beta-only");
		const alphaCookie = await command<string>(alpha, "session");
		const betaCookie = await command<string>(beta, "session");
		expect((await command<Status>(alpha, "status")).role).toBe("standalone");

		expect((await api(alpha, alphaCookie, "PUT", "/ha/identity", { nodeName: "alpha", selfAdminUrl: alpha.adminUrl })).status).toBe(200);
		const code = await api<{ joinCode: string }>(alpha, alphaCookie, "POST", "/ha/join-code");
		expect(code.status).toBe(200);
		const joined = await api(beta, betaCookie, "POST", "/ha/join", { joinCode: code.body.joinCode, nodeName: "beta", selfAdminUrl: beta.adminUrl });
		expect(joined.status).toBe(200);
		expect(await command<string[]>(beta, "users")).toEqual(["admin"]);

		const status = await connected(alpha, 2);
		expect(status.members.map((member) => [member.name, member.leader])).toEqual([
			["alpha", true],
			["beta", false],
		]);
		expect(await command<string[]>(beta, "users")).toEqual(["admin"]);
		expect((await command<Status>(beta, "status")).role).toBe("follower");
		expect(await command<boolean>(beta, "leads")).toBe(false);

		const created = await api(beta, alphaCookie, "POST", "/users", { username: "second", password: "cluster-test-password-2", role: "administrator" });
		expect(created.status).toBe(201);
		expect(await command<string[]>(alpha, "users")).toEqual(["admin", "second"]);
		expect(await command<string[]>(beta, "users")).toEqual(["admin", "second"]);

		await command(beta, "ban", "203.0.113.7/32");
		expect(await command<string[]>(alpha, "rules")).toEqual(["203.0.113.7/32"]);
		expect(await command<string[]>(beta, "rules")).toEqual(["203.0.113.7/32"]);

		await stopServer(alpha);
		const alone = await waitFor("beta to notice", async () => {
			const seen = await command<Status>(beta, "status");
			return seen.members.some((member) => !member.connected) ? seen : null;
		});
		expect(alone.writable).toBe(false);
		expect(alone.notice).toContain("cannot reach the leader");
		const started = Date.now();
		await command(beta, "ban", "203.0.113.8/32");
		const offlineCookie = await command<string>(beta, "session");
		expect(Date.now() - started).toBeLessThan(8_000);
		expect(await command<string[]>(beta, "rules")).toEqual(["203.0.113.7/32", "203.0.113.8/32"]);
		expect((await api(beta, offlineCookie, "GET", "/ha/status")).status).toBe(200);
		expect((await fetch(`http://127.0.0.1:${beta.http}/_burrowgate/health`)).status).toBe(200);
		const refused = await api<{ code: string }>(beta, offlineCookie, "POST", "/users", {
			username: "third",
			password: "cluster-test-password-3",
			role: "administrator",
		});
		expect(refused.status).toBe(503);
		expect(refused.body.code).toBe("cluster_no_leader");

		await startServer(alpha);
		await connected(alpha, 2);
		await waitFor("the ban kept on beta", async () => (await command<string[]>(alpha, "rules")).includes("203.0.113.8/32"));
		await waitFor("the session kept on beta", async () => (await api(alpha, offlineCookie, "GET", "/ha/status")).status === 200);

		expect((await api(beta, offlineCookie, "POST", "/ha/leave")).status).toBe(200);
		expect((await command<Status>(beta, "status")).role).toBe("standalone");
		await command(beta, "ban", "203.0.113.9/32");
		expect(await command<string[]>(beta, "rules")).toContain("203.0.113.9/32");
		await waitFor("alpha to drop beta", async () => (await command<Status>(alpha, "status")).members.length === 1);
		expect(await command<string[]>(alpha, "rules")).not.toContain("203.0.113.9/32");
	}, 120_000);

	test("three servers choose a new leader on their own and take the old one back as a follower", async () => {
		const one = server("one");
		const two = server("two");
		const three = server("three");
		await Promise.all([startServer(one), startServer(two), startServer(three)]);
		for (const item of [one, two, three]) await command(item, "seed");
		const cookie = await command<string>(one, "session");
		await api(one, cookie, "PUT", "/ha/identity", { nodeName: "one", selfAdminUrl: one.adminUrl });
		for (const item of [two, three]) {
			const code = await api<{ joinCode: string }>(item === two ? one : two, cookie, "POST", "/ha/join-code");
			expect(code.status).toBe(200);
			const own = await command<string>(item, "session");
			expect((await api(item, own, "POST", "/ha/join", { joinCode: code.body.joinCode, nodeName: item.name, selfAdminUrl: item.adminUrl })).status).toBe(200);
			await connected(one, item === two ? 2 : 3);
		}
		await waitFor("every server to get its vote", async () => (await command<Status>(one, "status")).members.every((member) => member.voter));

		await stopServer(one);
		const next = await waitFor(
			"a new leader",
			async () => {
				const status = await command<Status>(two, "status");
				return status.writable && status.leaderName !== "one" ? status : null;
			},
			60_000,
		);
		expect(["two", "three"]).toContain(next.leaderName!);
		const created = await api(three, cookie, "POST", "/users", { username: "after-failover", password: "cluster-test-password-2", role: "administrator" });
		expect(created.status).toBe(201);
		expect(await command<string[]>(two, "users")).toContain("after-failover");

		await startServer(one);
		await waitFor("the old leader to follow", async () => {
			const status = await command<Status>(one, "status");
			return status.role === "follower" && status.writable;
		});
		await waitFor("the old leader to catch up", async () => (await command<string[]>(one, "users")).includes("after-failover"));

		const oneId = (await command<{ nodeId: string }>(one, "status")).nodeId;
		expect((await api(two, cookie, "POST", `/ha/promote/${oneId}`)).status).toBe(200);
		await waitFor("the lead to move back", async () => (await command<Status>(one, "status")).role === "leader");
		expect((await api(one, cookie, "DELETE", `/ha/nodes/${(await command<{ nodeId: string }>(three, "status")).nodeId}`)).status).toBe(200);
		await waitFor("the removal", async () => (await command<Status>(one, "status")).members.length === 2);
	}, 120_000);

	test("a primary and a replica of the previous version carry over when the replica is upgraded first", async () => {
		const primary = server("primary");
		const replica = server("replica");
		await startServer(primary);
		await command(primary, "seed");
		await command(primary, "add-user", "from-primary");
		const primaryId = await command<string>(primary, "node-id");
		const token = "credential-of-the-replica-in-the-old-cluster";
		const encrypted = await command<string>(primary, "encrypt", token);
		await stopServer(primary);

		const replicaId = crypto.randomUUID();
		const now = Date.now();
		copyDatabase(primary, replica);
		const primaryDatabase = new Database(join(primary.directory, "burrowgate.db"));
		primaryDatabase.prepare("UPDATE ha_cluster_config SET role='primary', self_admin_url=?, cluster_epoch=3 WHERE id=1").run(primary.adminUrl);
		const insert = primaryDatabase.prepare(
			"INSERT INTO ha_cluster_members (node_id,name,version,admin_url,first_seen_at,last_seen_at,credential_hash,activated_at,revoked_at) VALUES (?,?,?,?,?,?,?,?,NULL)",
		);
		insert.run(replicaId, "replica", "1.58.0", replica.adminUrl, now, now, await sha256(token), now);
		insert.run(primaryId, "primary", "1.58.0", primary.adminUrl, now, now, null, now);
		primaryDatabase.close();
		const replicaDatabase = new Database(join(replica.directory, "burrowgate.db"));
		replicaDatabase.prepare("UPDATE ha_node_identity SET node_uuid=? WHERE id=1").run(replicaId);
		replicaDatabase
			.prepare(
				"UPDATE ha_cluster_config SET role='replica', node_name='replica', primary_url=?, primary_admin_url=?, shared_token_encrypted=?, self_admin_url=?, cluster_epoch=3 WHERE id=1",
			)
			.run(`https://127.0.0.1:${primary.mesh}`, primary.adminUrl, encrypted, replica.adminUrl);
		replicaDatabase.close();
		mkdirSync(join(replica.directory, "tls"), { recursive: true });
		copyFileSync(join(primary.directory, "tls", "ha-cert.pem"), join(replica.directory, "tls", "ha-primary-ca.pem"));

		await startServer(replica);
		const waiting = await command<Status>(replica, "status");
		expect(waiting.mode).toBe("waiting");
		expect(waiting.writable).toBe(false);
		expect(await command<boolean>(replica, "leads")).toBe(false);
		const replicaCookie = await command<string>(replica, "session");
		await command(replica, "ban", "198.51.100.1/32");
		expect((await api(replica, replicaCookie, "GET", "/ha/status")).status).toBe(200);
		expect((await fetch(`http://127.0.0.1:${replica.http}/_burrowgate/health`)).status).toBe(200);
		const refused = await api<{ code: string }>(replica, replicaCookie, "POST", "/users", {
			username: "nope",
			password: "cluster-test-password-2",
			role: "administrator",
		});
		expect(refused.status).toBe(503);
		expect(refused.body.code).toBe("cluster_upgrade_pending");

		await startServer(primary);
		const leading = await waitFor("the primary to lead", async () => {
			const status = await command<Status>(primary, "status");
			return status.role === "leader" ? status : null;
		});
		expect(leading.writable).toBe(true);
		await command(primary, "add-user", "while-waiting");

		const status = await connected(primary, 2);
		expect(status.members.map((member) => [member.name, member.leader])).toEqual([
			["primary", true],
			["replica", false],
		]);
		await waitFor("the copy on the replica", async () => (await command<string[]>(replica, "users")).includes("while-waiting"));
		expect((await command<Status>(replica, "status")).role).toBe("follower");
		await waitFor("the ban made while waiting", async () => (await command<string[]>(primary, "rules")).includes("198.51.100.1/32"));
		await waitFor("the session made while waiting", async () => (await api(primary, replicaCookie, "GET", "/ha/status")).status === 200);
		expect(await command<string[]>(replica, "rules")).toEqual(["198.51.100.1/32"]);

		const created = await api(replica, replicaCookie, "POST", "/users", {
			username: "after-upgrade",
			password: "cluster-test-password-2",
			role: "administrator",
		});
		expect(created.status).toBe(201);
		expect(await command<string[]>(primary, "users")).toContain("after-upgrade");

		await stopServer(replica);
		await stopServer(primary);
		await startServer(primary);
		await startServer(replica);
		await connected(primary, 2);
		expect((await command<Status>(replica, "status")).mode).toBe("on");
	}, 120_000);

	test("a primary upgraded first carries over a replica that lost its pin and campaigned, and only a valid proof is accepted", async () => {
		const primary = server("primary");
		const replica = server("replica");
		await startServer(primary);
		await command(primary, "seed");
		const primaryId = await command<string>(primary, "node-id");
		const token = "credential-of-the-replica-in-the-old-cluster";
		const encrypted = await command<string>(primary, "encrypt", token);
		await stopServer(primary);

		const replicaId = crypto.randomUUID();
		const now = Date.now();
		copyDatabase(primary, replica);
		const primaryDatabase = new Database(join(primary.directory, "burrowgate.db"));
		primaryDatabase.prepare("UPDATE ha_cluster_config SET role='primary', self_admin_url=?, cluster_epoch=3 WHERE id=1").run(primary.adminUrl);
		const insert = primaryDatabase.prepare(
			"INSERT INTO ha_cluster_members (node_id,name,version,admin_url,first_seen_at,last_seen_at,credential_hash,activated_at,revoked_at) VALUES (?,?,?,?,?,?,?,?,NULL)",
		);
		insert.run(replicaId, "replica", "1.58.0", replica.adminUrl, now, now, await sha256(token), now);
		insert.run(crypto.randomUUID(), "absent", "1.58.0", "https://127.0.0.1:9", now, now, await sha256("credential-of-the-absent-replica"), now);
		insert.run(primaryId, "primary", "1.58.0", primary.adminUrl, now, now, null, now);
		primaryDatabase.close();
		const replicaDatabase = new Database(join(replica.directory, "burrowgate.db"));
		replicaDatabase.prepare("UPDATE ha_node_identity SET node_uuid=? WHERE id=1").run(replicaId);
		replicaDatabase
			.prepare(
				"UPDATE ha_cluster_config SET role='replica', node_name='replica', primary_url=?, primary_admin_url=?, shared_token_encrypted=?, self_admin_url=?, cluster_epoch=9 WHERE id=1",
			)
			.run(`https://127.0.0.1:${primary.mesh}`, primary.adminUrl, encrypted, replica.adminUrl);
		replicaDatabase.close();

		await startServer(primary);
		const fenced = await waitFor("the primary to lead", async () => {
			const status = await command<Status>(primary, "status");
			return status.role === "leader" ? status : null;
		});
		expect(fenced.writable).toBe(false);
		const cookie = await command<string>(primary, "session");
		expect((await api(primary, cookie, "GET", "/ha/status")).status).toBe(200);
		await command(primary, "ban", "198.51.100.9/32");
		const refused = await api<{ code: string }>(primary, cookie, "POST", "/users", {
			username: "nope",
			password: "cluster-test-password-2",
			role: "administrator",
		});
		expect(refused.status).toBe(503);
		expect(refused.body.code).toBe("cluster_upgrade_pending");

		const carryOver = async (body: unknown, headers: Record<string, string> = {}): Promise<number> =>
			(
				await fetch(`http://127.0.0.1:${primary.http}/_burrowgate/api/admin/ha/migrate-member`, {
					method: "POST",
					headers: { "content-type": "application/json", ...headers },
					body: JSON.stringify(body),
				})
			).status;
		const request = JSON.stringify({ nodeId: replicaId, fingerprint: "x".repeat(43), address: "127.0.0.1:9", epoch: 3, nonce: "n".repeat(43) });
		expect(await carryOver({ request, proof: "0".repeat(64) })).toBe(401);
		expect(await carryOver({ nodeId: replicaId, fingerprint: "x".repeat(43), address: "127.0.0.1:9", epoch: 3 }, { authorization: `Bearer ${token}` })).toBe(
			400,
		);
		expect((await command<Status>(primary, "status")).members.length).toBe(1);

		await startServer(replica);
		await connected(primary, 2);
		await waitFor("the replica to follow", async () => (await command<Status>(replica, "status")).role === "follower");
		await waitFor("the primary to save again", async () => (await command<Status>(primary, "status")).writable);
		await waitFor("the ban kept while the primary waited", async () => (await command<string[]>(replica, "rules")).includes("198.51.100.9/32"));
		await waitFor("the session kept while the primary waited", async () => (await api(replica, cookie, "GET", "/ha/status")).status === 200);
		const created = await api(replica, cookie, "POST", "/users", { username: "after-upgrade", password: "cluster-test-password-2", role: "administrator" });
		expect(created.status).toBe(201);
		expect(await command<string[]>(primary, "users")).toContain("after-upgrade");
	}, 120_000);

	test("a leader cut off from both followers keeps bans and sessions, reports an unconfirmed change and loses nothing", async () => {
		const one = server("one");
		const two = server("two");
		const three = server("three");
		await Promise.all([startServer(one), startServer(two), startServer(three)]);
		for (const item of [one, two, three]) await command(item, "seed");
		const cookie = await command<string>(one, "session");
		await api(one, cookie, "PUT", "/ha/identity", { nodeName: "one", selfAdminUrl: one.adminUrl });
		for (const item of [two, three]) {
			const code = await api<{ joinCode: string }>(one, cookie, "POST", "/ha/join-code");
			const own = await command<string>(item, "session");
			expect((await api(item, own, "POST", "/ha/join", { joinCode: code.body.joinCode, nodeName: item.name, selfAdminUrl: item.adminUrl })).status).toBe(200);
		}
		await waitFor("every server to get its vote", async () => {
			const status = await command<Status>(one, "status");
			return status.members.length === 3 && status.members.every((member) => member.connected && member.voter);
		});

		await stopServer(two);
		await stopServer(three);
		await command(one, "ban", "198.51.100.40/32");
		const alone = await command<string>(one, "session");
		expect((await api(one, alone, "GET", "/ha/status")).status).toBe(200);
		const unconfirmed = await api<{ code: string }>(one, cookie, "POST", "/users", {
			username: "unconfirmed",
			password: "cluster-test-password-2",
			role: "administrator",
		});
		expect(unconfirmed.status).toBe(503);
		expect(unconfirmed.body.code).toBe("cluster_unconfirmed");
		await command(one, "ban", "198.51.100.41/32");

		await Promise.all([startServer(two), startServer(three)]);
		await waitFor(
			"both bans on every server",
			async () =>
				(await Promise.all([one, two, three].map((item) => command<string[]>(item, "rules")))).every(
					(rules) => JSON.stringify(rules) === JSON.stringify(["198.51.100.40/32", "198.51.100.41/32"]),
				),
			90_000,
		);
		await waitFor("the session on another server", async () => (await api(two, alone, "GET", "/ha/status")).status === 200);
		const users = await Promise.all([one, two, three].map((item) => command<string[]>(item, "users")));
		expect(users[1]).toEqual(users[0]!);
		expect(users[2]).toEqual(users[0]!);
	}, 180_000);

	test("a cluster that fell apart is left on every server, built again and survives a cluster folder deleted by hand", async () => {
		const alpha = server("alpha");
		const beta = server("beta");
		await Promise.all([startServer(alpha), startServer(beta)]);
		await command(alpha, "seed");
		await command(beta, "seed");
		const alphaCookie = await command<string>(alpha, "session");
		expect((await api(alpha, alphaCookie, "PUT", "/ha/identity", { nodeName: "alpha", selfAdminUrl: alpha.adminUrl })).status).toBe(200);
		const code = await api<{ joinCode: string }>(alpha, alphaCookie, "POST", "/ha/join-code");
		const joined = await api(beta, await command<string>(beta, "session"), "POST", "/ha/join", {
			joinCode: code.body.joinCode,
			nodeName: "beta",
			selfAdminUrl: beta.adminUrl,
		});
		expect(joined.status).toBe(200);
		await connected(alpha, 2);
		expect((await api(alpha, alphaCookie, "POST", "/users", { username: "shared", password: "cluster-test-password-2", role: "administrator" })).status).toBe(
			201,
		);

		await stopServer(alpha);
		await waitFor("beta to notice", async () => (await command<Status>(beta, "status")).members.some((member) => !member.connected));
		await command(beta, "ban", "203.0.113.20/32");
		const betaCookie = await command<string>(beta, "session");
		expect(existsSync(join(beta.directory, "cluster-outbox.jsonl"))).toBe(true);
		expect((await api(beta, betaCookie, "POST", "/ha/leave")).status).toBe(200);
		expect((await command<Status>(beta, "status")).mode).toBe("off");
		expect(existsSync(join(beta.directory, "cluster-outbox.jsonl"))).toBe(false);
		expect(await command<string[]>(beta, "users")).toEqual(["admin", "shared"]);
		expect(await command<string[]>(beta, "rules")).toEqual(["203.0.113.20/32"]);
		expect((await api(beta, betaCookie, "POST", "/users", { username: "beta-alone", password: "cluster-test-password-3", role: "administrator" })).status).toBe(
			201,
		);

		await startServer(alpha);
		const stranded = await waitFor("alpha to lead again", async () => {
			const seen = await command<Status>(alpha, "status");
			return seen.role === "leader" ? seen : null;
		});
		expect(stranded.members.length).toBe(2);
		expect(stranded.members.some((member) => !member.connected)).toBe(true);
		const restarted = await command<string>(alpha, "session");
		expect((await api(alpha, restarted, "POST", "/ha/leave")).status).toBe(200);
		expect((await command<Status>(alpha, "status")).mode).toBe("off");
		expect(
			(await api(alpha, restarted, "POST", "/users", { username: "alpha-alone", password: "cluster-test-password-4", role: "administrator" })).status,
		).toBe(201);

		const rebuilt = await api<{ joinCode: string }>(beta, betaCookie, "POST", "/ha/join-code");
		expect(rebuilt.status).toBe(200);
		const rejoined = await api(alpha, restarted, "POST", "/ha/join", { joinCode: rebuilt.body.joinCode, nodeName: "alpha", selfAdminUrl: alpha.adminUrl });
		expect(rejoined.status).toBe(200);
		const whole = await connected(beta, 2);
		expect(whole.members.find((member) => member.leader)?.name).toBe("beta");
		expect(await command<string[]>(alpha, "users")).toEqual(["admin", "beta-alone", "shared"]);
		expect(await command<string[]>(alpha, "rules")).toEqual(["203.0.113.20/32"]);
		expect((await api(alpha, betaCookie, "POST", "/users", { username: "rebuilt", password: "cluster-test-password-5", role: "administrator" })).status).toBe(
			201,
		);
		expect(await command<string[]>(beta, "users")).toContain("rebuilt");

		await stopServer(alpha);
		rmSync(join(alpha.directory, "cluster"), { recursive: true, force: true });
		await startServer(alpha);
		const alone = await command<Status>(alpha, "status");
		expect(alone.mode).toBe("off");
		expect(alone.writable).toBe(true);
		expect(await command<string[]>(alpha, "users")).toContain("rebuilt");
		await command(alpha, "add-user", "by-hand");
		expect(await command<string[]>(alpha, "users")).toContain("by-hand");
	}, 120_000);

	test("a replica is turned away when it followed another primary before the upgrade", async () => {
		const primary = server("primary");
		const replica = server("replica");
		await startServer(primary);
		await command(primary, "seed");
		const token = "credential-of-the-replica-in-the-old-cluster";
		const encrypted = await command<string>(primary, "encrypt", token);
		await stopServer(primary);

		const replicaId = crypto.randomUUID();
		const now = Date.now();
		copyDatabase(primary, replica);
		const primaryDatabase = new Database(join(primary.directory, "burrowgate.db"));
		primaryDatabase.prepare("UPDATE ha_cluster_config SET role='primary', self_admin_url=?, cluster_epoch=3 WHERE id=1").run(primary.adminUrl);
		primaryDatabase
			.prepare(
				"INSERT INTO ha_cluster_members (node_id,name,version,admin_url,first_seen_at,last_seen_at,credential_hash,activated_at,revoked_at) VALUES (?,?,?,?,?,?,?,?,NULL)",
			)
			.run(replicaId, "replica", "1.58.0", replica.adminUrl, now, now, await sha256(token), now);
		primaryDatabase.close();
		const replicaDatabase = new Database(join(replica.directory, "burrowgate.db"));
		replicaDatabase.prepare("UPDATE ha_node_identity SET node_uuid=? WHERE id=1").run(replicaId);
		replicaDatabase
			.prepare(
				"UPDATE ha_cluster_config SET role='replica', primary_url=?, primary_admin_url=?, shared_token_encrypted=?, self_admin_url=?, cluster_epoch=4 WHERE id=1",
			)
			.run(`https://127.0.0.1:${primary.mesh}`, primary.adminUrl, encrypted, replica.adminUrl);
		replicaDatabase.close();
		mkdirSync(join(replica.directory, "tls"), { recursive: true });
		copyFileSync(join(primary.directory, "tls", "ha-cert.pem"), join(replica.directory, "tls", "ha-primary-ca.pem"));

		await Promise.all([startServer(primary), startServer(replica)]);
		const refused = await waitFor("the refusal", async () => {
			const status = await command<Status>(replica, "status");
			return status.notice?.includes("did not carry this server over") ? status : null;
		});
		expect(refused.mode).toBe("waiting");
		expect((await command<Status>(primary, "status")).members.length).toBe(1);

		const cookie = await command<string>(replica, "session");
		expect((await api(replica, cookie, "POST", "/ha/leave")).status).toBe(200);
		const alone = await command<Status>(replica, "status");
		expect(alone.mode).toBe("off");
		expect(alone.writable).toBe(true);
		await command(replica, "add-user", "alone-again");
	}, 120_000);
});

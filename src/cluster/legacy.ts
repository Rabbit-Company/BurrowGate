import { isRoster, type Roster } from "@rabbit-company/cluster/mesh";
import { config } from "../config.ts";
import { repository, type HaClusterConfigRow } from "../db/repository.ts";
import { Logger } from "../logger.ts";
import { haTlsCertificate, pinnedHaTlsOptions } from "../services/ha-tls-service.ts";
import { resolveSharedTokenPlaintext } from "../services/secret-encryption-service.ts";
import { hmacSha256Hex, randomToken, sha256Hex, timingSafeEqualText } from "../utils/crypto.ts";
import { jsonResponse } from "../utils/http.ts";
import { clearLegacyClusterState, clusterAddressFor, clusterRuntime } from "./runtime.ts";

export const LEGACY_MIGRATION_PATH = "/_burrowgate/api/admin/ha/migrate-member";

const POLL_INTERVAL_MS = 5_000;
const UNRECOGNISED_ATTEMPTS = 6;
const UNRECOGNISED_BY_PRIMARY =
	"The primary does not recognise this server as a member of its cluster. Use Leave cluster here, then join the cluster again with a join code.";
const REQUEST_LABEL = "burrowgate cluster carry-over request v1";
const ANSWER_LABEL = "burrowgate cluster carry-over answer v1";
const MAX_REQUEST_LENGTH = 4_096;
const MAJORITY_FENCED_MEMBERS = 3;
const WAITING_FOR_PRIMARY =
	"This server belongs to a cluster of the previous version and waits for its primary to be upgraded. It keeps serving traffic with the settings it has, and changes are saved again once the primary runs this version.";

let poller: ReturnType<typeof setTimeout> | null = null;
let unrecognised = 0;
let pinUsable = true;
let stopped = false;

export async function loadClusterIdentity(): Promise<HaClusterConfigRow | null> {
	const row = await repository.haClusterConfigRow();
	if (!row) {
		await repository.insertHaClusterConfig({
			enabled: true,
			role: "primary",
			nodeName: config.ha.nodeName,
			primaryUrl: null,
			primaryAdminUrl: null,
			sharedTokenEncrypted: null,
			selfAdminUrl: null,
			clusterEpoch: 0,
		});
		return null;
	}
	config.ha.nodeName = row.node_name;
	config.ha.selfAdminUrl = row.self_admin_url;
	return row;
}

export async function saveClusterIdentity(input: { nodeName?: string; selfAdminUrl: string }): Promise<void> {
	const selfAdminUrl = requireAdminUrl(input.selfAdminUrl);
	const nodeName = input.nodeName?.trim() || config.ha.nodeName;
	await repository.updateHaClusterConfig({ nodeName, selfAdminUrl });
	config.ha.nodeName = nodeName;
	config.ha.selfAdminUrl = selfAdminUrl;
	await clusterRuntime.setAddress(selfAdminUrl);
}

export function requireAdminUrl(value: string): string {
	const trimmed = value.trim();
	let url: URL | null = null;
	try {
		url = new URL(trimmed);
	} catch {}
	if (!url || url.protocol !== "https:" || !url.hostname || url.username || url.password) {
		throw new Error("The address of this server must be a full HTTPS address without a user name or password");
	}
	return trimmed.replace(/\/+$/u, "");
}

export async function startLegacyClusterMigration(): Promise<void> {
	if (clusterRuntime.enabled || !clusterRuntime.supported) return;
	const row = await repository.haClusterConfigRow();
	if (!row) return;
	const id = await repository.haNodeId();
	if (row.role === "replica") {
		clusterRuntime.setWaiting(WAITING_FOR_PRIMARY);
		Logger.warn("Cluster: this server was a replica of a cluster of the previous version and waits for its primary to be upgraded");
		stopped = false;
		schedule(row, id, 0);
		return;
	}
	const others = (await repository.haClusterMembers()).filter((member) => member.node_id !== id);
	if (others.length === 0) return;
	if (row.authority_fenced) {
		clusterRuntime.setWaiting(
			"Another server took over as the primary before this one was upgraded, so this server does not carry the cluster over. Use Leave cluster here, then join the cluster again with a join code.",
		);
		Logger.error("Cluster: this server was replaced as the primary before the upgrade, so it does not start the new cluster");
		return;
	}
	if (!row.self_admin_url) {
		clusterRuntime.setWaiting(
			"This server led a cluster of the previous version but has no address saved for itself. Use Leave cluster here, then build the cluster again with join codes.",
		);
		return;
	}
	const previous = await haTlsCertificate().catch(() => null);
	await clusterRuntime.enable(
		{ id, address: clusterAddressFor(row.self_admin_url, config.ha.port), legacyMembers: others.length + 1 },
		previous ? { certificate: previous.cert, privateKey: previous.key } : undefined,
	);
	Logger.warn(`Cluster: carried the cluster of the previous version over, waiting for ${others.length} other server(s) to be upgraded`);
}

export function stopLegacyClusterMigration(): void {
	stopped = true;
	if (poller) clearTimeout(poller);
	poller = null;
}

export async function abandonLegacyCluster(): Promise<void> {
	stopLegacyClusterMigration();
	await clearLegacyClusterState();
	clusterRuntime.setWaiting(null);
	Logger.warn("Cluster: this server left the cluster of the previous version and runs on its own");
}

function schedule(row: HaClusterConfigRow, id: string, delay: number): void {
	if (stopped) return;
	poller = setTimeout(() => {
		void attempt(row, id)
			.then((done) => {
				if (!done) schedule(row, id, POLL_INTERVAL_MS);
			})
			.catch((error) => {
				Logger.warn("Cluster: asking the primary to carry this server over failed, trying again", { error });
				schedule(row, id, POLL_INTERVAL_MS);
			});
	}, delay);
	poller.unref?.();
}

async function attempt(row: HaClusterConfigRow, id: string): Promise<boolean> {
	if (stopped || clusterRuntime.enabled) return true;
	if (!row.primary_admin_url || !row.shared_token_encrypted || !row.self_admin_url) {
		clusterRuntime.setWaiting(
			"This server was a replica of a cluster of the previous version, but what it needs to reach its primary is missing. Use Leave cluster here, then join the cluster again with a join code.",
		);
		return true;
	}
	const key = await sha256Hex(await resolveSharedTokenPlaintext(row.shared_token_encrypted));
	const address = clusterAddressFor(row.self_admin_url, config.ha.port);
	const { fingerprint } = await clusterRuntime.identity(id);
	const nonce = randomToken();
	const request = JSON.stringify({ nodeId: id, fingerprint, address, epoch: row.cluster_epoch, nonce });
	const pinned = pinUsable ? await pinnedHaTlsOptions() : undefined;
	let response: Response;
	try {
		response = await fetch(new URL(LEGACY_MIGRATION_PATH, row.primary_admin_url), {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({ request, proof: await hmacSha256Hex(key, `${REQUEST_LABEL}\n${request}`) }),
			redirect: "manual",
			signal: AbortSignal.timeout(15_000),
			tls: pinned ?? { rejectUnauthorized: false },
		});
	} catch (error) {
		if (pinned && certificateFailure(error)) pinUsable = false;
		return false;
	}
	const envelope = (await response.json().catch(() => null)) as { answer?: unknown; proof?: unknown } | null;
	const answer = await provenAnswer(envelope, key, nonce, response.status);
	if (!answer) {
		unrecognised = response.status === 401 ? unrecognised + 1 : 0;
		if (unrecognised === UNRECOGNISED_ATTEMPTS) {
			clusterRuntime.setWaiting(UNRECOGNISED_BY_PRIMARY);
			Logger.error("Cluster: the primary does not recognise this server, so it is not carried over");
		} else if (unrecognised === 0) clusterRuntime.setWaiting(WAITING_FOR_PRIMARY);
		return false;
	}
	unrecognised = 0;
	if (response.status === 200) {
		if (!isRoster(answer.roster)) return false;
		await clusterRuntime.adopt({ id, address }, answer.roster);
		Logger.warn("Cluster: the primary carried this server over to the new cluster");
		return true;
	}
	if (response.status === 401 || response.status === 403 || response.status === 409) {
		if (answer.code === "cluster_not_ready") return false;
		const reason = typeof answer.error === "string" ? answer.error : "It did not recognise this server.";
		clusterRuntime.setWaiting(`The primary did not carry this server over. ${reason} Use Leave cluster here, then join the cluster again with a join code.`);
		Logger.error("Cluster: the primary refused to carry this server over to the new cluster", { status: response.status, error: answer.error });
		return true;
	}
	return false;
}

async function provenAnswer(
	envelope: { answer?: unknown; proof?: unknown } | null,
	key: string,
	nonce: string,
	status: number,
): Promise<{ roster?: unknown; error?: unknown; code?: unknown } | null> {
	if (!envelope || typeof envelope.answer !== "string" || typeof envelope.proof !== "string") return null;
	if (!(await timingSafeEqualText(envelope.proof, await hmacSha256Hex(key, `${ANSWER_LABEL}\n${envelope.answer}`)))) return null;
	let answer: { nonce?: unknown; status?: unknown; roster?: unknown; error?: unknown; code?: unknown } | null;
	try {
		answer = JSON.parse(envelope.answer);
	} catch {
		return null;
	}
	if (!answer || typeof answer !== "object" || answer.nonce !== nonce || answer.status !== status) return null;
	return answer;
}

function certificateFailure(error: unknown): boolean {
	const failure = error as { code?: unknown; message?: unknown } | null;
	const text = `${typeof failure?.code === "string" ? failure.code : ""} ${typeof failure?.message === "string" ? failure.message : ""}`;
	return /certificate|CERT_|self.signed|unable to verify/iu.test(text);
}

export async function acceptLegacyMember(request: Request): Promise<Response> {
	const envelope = (await request.json().catch(() => null)) as { request?: unknown; proof?: unknown } | null;
	if (!envelope || typeof envelope.request !== "string" || typeof envelope.proof !== "string" || envelope.request.length > MAX_REQUEST_LENGTH) {
		return jsonResponse({ error: "The request is incomplete" }, 400);
	}
	let body: { nodeId?: unknown; fingerprint?: unknown; address?: unknown; epoch?: unknown; nonce?: unknown } | null;
	try {
		body = JSON.parse(envelope.request);
	} catch {
		return jsonResponse({ error: "The request is incomplete" }, 400);
	}
	if (
		!body ||
		typeof body !== "object" ||
		typeof body.nodeId !== "string" ||
		typeof body.fingerprint !== "string" ||
		typeof body.address !== "string" ||
		typeof body.nonce !== "string" ||
		body.nonce.length < 32 ||
		body.nonce.length > 128
	) {
		return jsonResponse({ error: "The request is incomplete" }, 400);
	}
	const member = await repository.haMemberCredential(body.nodeId);
	const key = member?.credential_hash ?? "";
	const proven = await timingSafeEqualText(envelope.proof, await hmacSha256Hex(key || randomToken(), `${REQUEST_LABEL}\n${envelope.request}`));
	if (!key || !proven) return jsonResponse({ error: "Unauthorized" }, 401);
	const { nodeId, fingerprint, address, nonce } = body as { nodeId: string; fingerprint: string; address: string; nonce: string };
	const answer = async (status: number, payload: Record<string, unknown>): Promise<Response> => {
		const text = JSON.stringify({ ...payload, nonce, status });
		return jsonResponse({ answer: text, proof: await hmacSha256Hex(key, `${ANSWER_LABEL}\n${text}`) }, status);
	};
	if (!member?.active) return await answer(401, { error: "This server is not an active member of the cluster." });
	const row = await repository.haClusterConfigRow();
	if (!row || row.role !== "primary" || !clusterRuntime.enabled) {
		return await answer(409, { error: "This server does not lead the new cluster yet", code: "cluster_not_ready" });
	}
	const campaigned =
		typeof body.epoch === "number" && body.epoch > row.cluster_epoch && (await repository.haClusterMembers()).length >= MAJORITY_FENCED_MEMBERS;
	if (body.epoch !== row.cluster_epoch && !campaigned) {
		return await answer(409, { error: "This server followed another primary before the upgrade, so its data cannot be carried over as it is." });
	}
	try {
		const roster: Roster = await clusterRuntime.admit({ id: nodeId, address, fingerprint });
		Logger.warn(`Cluster: carried server ${nodeId} of the previous version over to the new cluster`);
		return await answer(200, { roster });
	} catch (error) {
		Logger.warn("Cluster: could not carry a server of the previous version over yet", { error, nodeId });
		return await answer(409, { error: error instanceof Error ? error.message : "The cluster is not ready", code: "cluster_not_ready" });
	}
}

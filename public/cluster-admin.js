import { showToast } from "./ui/toast.js";
import { confirmAction } from "./ui/confirm.js";

const ADMIN_API = "/_burrowgate/api/admin/ha";
const REFRESH_INTERVAL_MS = 5000;
const byId = (id) => document.getElementById(id);

const escapeHtml = (value) =>
	String(value ?? "").replace(/[&<>"']/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[character]);

const ROLE_LABELS = {
	standalone: "On its own",
	leader: "Leader",
	follower: "Follower",
	candidate: "Looking for a leader",
	waiting: "Waiting for the upgrade",
};

let current = null;
let identityTouched = false;

async function api(path, init = {}) {
	const response = await fetch(`${ADMIN_API}${path}`, { ...init, headers: { "x-burrowgate-admin": "1", ...(init.headers ?? {}) } });
	if (response.status === 401) {
		location.href = "/_burrowgate/admin/login";
		throw new Error("Unauthorized");
	}
	const data = await response.json();
	if (!response.ok) throw new Error(data.error ?? "Request failed");
	return data;
}

function badge(kind, label) {
	return `<span class="badge ${kind}">${escapeHtml(label)}</span>`;
}

function shortId(id) {
	return id.length > 13 ? id.slice(0, 13) : id;
}

function renderSelf(status) {
	const rows = [
		["Role", badge(status.role === "leader" || status.role === "standalone" ? "ok" : status.role === "follower" ? "info" : "warn", ROLE_LABELS[status.role])],
		["Version", escapeHtml(status.version)],
	];
	if (status.mode === "on") {
		const leaderName = status.leaderId ? escapeHtml(status.leaderName ?? shortId(status.leaderId)) : "None right now";
		const leader = status.leaderId && !status.leaderReachable ? `${leaderName} ${badge("bad", "Not reachable")}` : leaderName;
		rows.push(["Leader", leader]);
		rows.push(["Server ID", `<code>${escapeHtml(status.nodeId)}</code>`]);
		rows.push(["Cluster port", escapeHtml(status.port)]);
	}
	if (!status.supported) rows.push(["Cluster", "Needs the SQLite database, so this server runs on its own"]);
	byId("selfRows").innerHTML = rows.map(([label, value]) => `<tr><th>${label}</th><td>${value}</td></tr>`).join("");
}

function renderMembers(status) {
	const leading = status.role === "leader";
	byId("nodeRows").innerHTML = status.members
		.map((member) => {
			const name = escapeHtml(member.name ?? shortId(member.id));
			const link =
				member.adminUrl && !member.self
					? `<a href="${escapeHtml(member.adminUrl)}/_burrowgate/admin/cluster" target="_blank" rel="noopener">${name}</a>`
					: name;
			const role = member.leader ? badge("ok", "Leader") : badge("info", "Follower");
			const version = member.version ? `${escapeHtml(member.version)}${member.sameVersion ? "" : ` ${badge("warn", "Differs")}`}` : "Unknown";
			const connection = member.self
				? "This server"
				: member.connected
					? `${badge("ok", "Connected")}${member.roundTripMs === null ? "" : ` <span class="muted">${Math.round(member.roundTripMs)} ms</span>`}`
					: badge("bad", "Not reachable");
			const behind = member.self || member.leader ? "" : member.behind === null ? "" : member.behind === 0 ? "Up to date" : `${member.behind} changes`;
			const actions = [];
			if (leading && !member.self && member.connected && member.sameVersion) {
				actions.push(`<button class="button secondary small" type="button" data-promote="${escapeHtml(member.id)}" data-name="${name}">Make leader</button>`);
			}
			if (leading && !member.self) {
				actions.push(`<button class="button secondary danger small" type="button" data-remove="${escapeHtml(member.id)}" data-name="${name}">Remove</button>`);
			}
			return `<tr><td>${link}${member.self ? ` <span class="muted">(this server)</span>` : ""}</td><td>${role}</td><td>${version}</td><td>${connection}</td><td>${behind}</td><td class="actions-cell">${actions.join(" ")}</td></tr>`;
		})
		.join("");
}

function render(status) {
	current = status;
	renderSelf(status);
	const notice = byId("clusterNotice");
	notice.textContent = status.notice ?? "";
	notice.classList.toggle("hidden", !status.notice);
	if (!identityTouched) {
		byId("identityNodeName").value = status.nodeName ?? "";
		byId("identitySelfAdminUrl").value = status.selfAdminUrl ?? "";
	}
	const alone = status.mode === "off" || (status.mode === "on" && status.members.length <= 1);
	const clustered = status.mode === "on" && status.members.length > 1;
	byId("joinSection").classList.toggle("hidden", !status.supported || !alone);
	byId("membersSection").classList.toggle("hidden", !clustered);
	byId("createJoinCode").classList.toggle("hidden", !status.supported || status.mode === "waiting" || (status.mode === "on" && status.role !== "leader"));
	byId("leaveCluster").classList.toggle("hidden", !(clustered || status.mode === "waiting"));
	byId("takeOver").classList.toggle("hidden", !(clustered && status.role !== "leader" && !status.leaderReachable));
	if (clustered) renderMembers(status);
}

async function refresh() {
	try {
		render(await api("/status"));
	} catch (error) {
		if (!current) showToast(error.message, "bad");
	}
}

async function saveIdentity() {
	await api("/identity", {
		method: "PUT",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({ nodeName: byId("identityNodeName").value.trim(), selfAdminUrl: byId("identitySelfAdminUrl").value.trim() }),
	});
	identityTouched = false;
}

for (const id of ["identityNodeName", "identitySelfAdminUrl"]) {
	byId(id).addEventListener("input", () => {
		identityTouched = true;
	});
}

byId("identityForm").addEventListener("submit", async (event) => {
	event.preventDefault();
	try {
		await saveIdentity();
		showToast("Saved");
		await refresh();
	} catch (error) {
		showToast(error.message, "bad");
	}
});

byId("createJoinCode").addEventListener("click", async () => {
	try {
		if (identityTouched || !current?.selfAdminUrl) await saveIdentity();
		const { joinCode } = await api("/join-code", { method: "POST" });
		byId("joinCodeValue").textContent = joinCode;
		byId("joinCodePanel").classList.remove("hidden");
		await refresh();
	} catch (error) {
		showToast(error.message, "bad");
	}
});

byId("joinClusterForm").addEventListener("submit", async (event) => {
	event.preventDefault();
	const confirmed = await confirmAction(
		"Join this cluster?\n\nThe sites, rules, users and sessions of this server are replaced with those of the cluster. You sign in again afterwards.",
	);
	if (!confirmed) return;
	const button = event.target.querySelector("button[type=submit]");
	button.disabled = true;
	try {
		await api("/join", {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify({
				joinCode: byId("joinCode").value.trim(),
				nodeName: byId("identityNodeName").value.trim(),
				selfAdminUrl: byId("identitySelfAdminUrl").value.trim(),
			}),
		});
		showToast("Joined the cluster. Sign in again with an account of the cluster.");
		setTimeout(() => {
			location.href = "/_burrowgate/admin/login";
		}, 2500);
	} catch (error) {
		showToast(error.message, "bad");
		button.disabled = false;
	}
});

byId("leaveCluster").addEventListener("click", async () => {
	const stranded = current?.role === "leader" && !current.members.some((member) => !member.self && member.connected);
	const confirmed = await confirmAction(
		`Leave this cluster?\n\nThis server keeps the settings it has now and runs on its own from then on. Changes made on the other servers no longer reach it.${
			stranded
				? "\n\nThis server leads the cluster and no other server is connected to take over. The others stay without a leader until you use Take over or Leave cluster on each of them."
				: ""
		}`,
	);
	if (!confirmed) return;
	try {
		await api("/leave", { method: "POST" });
		byId("joinCodePanel").classList.add("hidden");
		showToast("This server left the cluster");
		await refresh();
	} catch (error) {
		showToast(error.message, "bad");
	}
});

byId("takeOver").addEventListener("click", async () => {
	const confirmed = await confirmAction(
		"Take over as leader?\n\nUse this only when the leader is gone for good or cannot come back soon. Changes the old leader saved after it lost contact are lost, and it has to leave and join again before it returns.",
	);
	if (!confirmed) return;
	try {
		await api("/take-over", { method: "POST" });
		showToast("This server is the leader now");
		await refresh();
	} catch (error) {
		showToast(error.message, "bad");
	}
});

byId("nodeRows").addEventListener("click", async (event) => {
	const button = event.target.closest("button");
	if (!button) return;
	const name = button.dataset.name;
	try {
		if (button.dataset.promote) {
			if (!(await confirmAction(`Make ${name} the leader?\n\nIt saves the changes from then on and this server follows it.`))) return;
			await api(`/promote/${encodeURIComponent(button.dataset.promote)}`, { method: "POST" });
			showToast(`${name} is the leader now`);
		} else if (button.dataset.remove) {
			if (!(await confirmAction(`Remove ${name} from the cluster?\n\nIt no longer receives changes. Use Leave cluster on that server before it joins again.`)))
				return;
			await api(`/nodes/${encodeURIComponent(button.dataset.remove)}`, { method: "DELETE" });
			showToast(`${name} was removed`);
		}
		await refresh();
	} catch (error) {
		showToast(error.message, "bad");
	}
});

await refresh();
setInterval(refresh, REFRESH_INTERVAL_MS);

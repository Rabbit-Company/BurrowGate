# High Availability (Experimental)

Several BurrowGate servers can run as one cluster behind a load balancer. Every server holds the same sites, rules, certificates, users and sessions, and every server proxies traffic. The cluster is built on [`@rabbit-company/cluster`](https://github.com/Rabbit-Company/Cluster-JS).

A cluster needs the built-in SQLite database. A server that uses MySQL or PostgreSQL runs on its own.

**This feature is experimental.** Its automated tests run real servers against each other, but it has not seen wide production use yet. Test it against your own setup before you rely on it and keep backups.

## How it works

One server is the **leader**. It saves every change and hands it to the other servers, the **followers**. A change counts as saved once a second server holds it.

A follower serves traffic from its own copy of the database, so no proxied request waits on another server. When something has to be saved through a follower (a dashboard change, a new session, an automatic ban), the follower hands it to the leader over the cluster connection and answers once its own copy has caught up.

The servers talk to each other over TLS 1.3 on the cluster port (`BG_HA_PORT`, default `7443`). Each server has its own certificate, and the others accept it by its fingerprint. Nothing else is reachable on that port.

A server that never joins or starts a cluster does none of this. It listens on no cluster port and saves changes directly.

## What the servers share

Sites, origins, route policies, network rules for sites, routes and streams, streams, certificates and ACME accounts, ACME HTTP challenges, TLS settings, DNS providers, access lists and their users, administrators with their passkeys, recovery codes and permissions, API tokens, single sign-on settings, CrowdSec and Firewall Sync settings, tunnels with their tokens, scheduled changes, and the sessions of visitors and administrators.

## What each server keeps for itself

- Traffic logs, charts, bandwidth and latency history, notifications and audit logs.
- Rate limit counters and second-factor attempt counters.
- CrowdSec decisions. Every server polls the Local API itself.
- The last result of a Firewall Sync or CrowdSec run, and when a session or passkey was last used.
- Site migration codes and offers. They live on the leader.
- The connection to a [tunnel](TUNNELS.md) agent, its traffic history and its last speed test. The agent connects to every server, so list every server in the tunnel's addresses.

## Setting it up

Every server needs the same BurrowGate version and must reach the others on the cluster port.

1. On the first server open **Cluster**, enter a name and the HTTPS address of its dashboard as the other servers reach it, and save.
2. Press **Create join code**. The server starts a cluster of one and shows a code. The code works once and expires after 15 minutes.
3. On the second server open **Cluster**, enter its own name and address, paste the code under **Join a cluster** and confirm.

Joining replaces the sites, rules, users and sessions of the joining server with those of the cluster. Sign in again with an account of the cluster afterwards. No server restarts.

The master key has to be the same on every server. A server with an automatically created key receives the key of the cluster when it joins. When `BG_MASTER_KEY` is set by hand it has to match on every server, and a server with a different key is turned away.

Repeat steps 2 and 3 for every further server. A code requested on a follower is created by the leader.

## Load balancer

Send traffic to every server. Use `GET /_burrowgate/health` as the health check.

- A leader answers `200`.
- A follower answers `200` while it is connected to the leader, and for `BG_HA_DISCONNECTED_READY_GRACE_SECONDS` (default 60) after it lost the connection. After that it answers `503` until the leader is back.
- A follower stays ready while another server runs a different version, so a rolling upgrade takes no server out of rotation.

## When the leader is gone

**Three or more servers.** The remaining servers choose a new leader on their own once they have not heard from the old one for 10 to 20 seconds. This needs more than half of the servers, so a group that is cut off from the majority never chooses a leader of its own. A server that just joined gets its vote a moment later, once it holds its copy.

A leader that is cut off from the others cannot confirm a dashboard change. It answers with an error that says so and keeps the change for itself. The change becomes final once the others are reachable again, or is dropped when another server takes over.

**Two servers.** The follower never takes over by itself, because it cannot tell a dead leader from a broken connection. It keeps serving traffic. When the leader is gone for good, open **Cluster** on the follower and press **Take over as leader**. Changes the old leader saved after it lost contact are lost. Before the old leader returns, use **Leave cluster** on it and let it join again with a new code.

While a follower cannot reach a leader:

- Traffic is proxied as before with the settings the follower has.
- Visitors who pass a challenge still receive a session, and automatic bans still apply. The follower keeps them locally and hands them to the leader once it is back.
- Administrators who are signed in stay signed in and can read logs and charts.
- Dashboard changes, access list sign-ins and sign-outs answer with an error until a leader is back.

The first change a leader saves after its last follower dropped out waits up to 2 seconds. After that the leader keeps changes on its own and the Cluster page says so.

To move the lead on purpose, press **Make leader** next to a follower on the Cluster page. Nothing restarts.

## Upgrading

Servers on different versions do not exchange changes, because a new version can change the database. The Cluster page names the servers that differ.

Upgrade one server at a time and finish within a short window.

- **Two servers.** Upgrade the follower, then the leader. Until the leader is upgraded, make dashboard changes on the leader. The follower answers them with an error and receives what it missed once both servers run the same version.
- **Three or more servers.** Upgrade the followers one after another, then the leader. Once the servers on the new version are the majority, they choose a leader among themselves after 10 to 20 seconds and the old leader stops saving changes. It follows the new leader as soon as it is upgraded.

Visitor sessions and automatic bans a server creates while it is cut off by its version are kept on that server and handed over afterwards.

Traffic is proxied on every server throughout.

## Upgrading from the built-in cluster (1.58 and older)

Earlier versions had their own primary and replica replication. The first version with the new cluster carries such a cluster over by itself. No join codes are needed.

1. Upgrade the replicas first. An upgraded replica waits for its primary. It keeps proxying traffic with the data it has, its health check stays green, visitors still pass challenges, and dashboard changes through it answer with an error.
2. Upgrade the primary last. It starts the new cluster as the leader.
3. Each waiting replica asks the primary every 5 seconds to be carried over. The replica and the primary prove to each other that they know the credential the replica received when it joined the old cluster. The credential itself is never sent. The primary adds the replica, and the replica replaces its copy with the data of the leader.

Dashboard changes through a waiting replica answer with an error until the primary runs the new version. The old primary of a two-server cluster keeps saving changes until it is upgraded, and the replica receives them when it is carried over.

With three or more servers the old primary stops saving changes and stops answering its health check about 10 seconds after more than half of the cluster waits for it, so upgrade it right after the replicas. The new leader saves changes again once more than half of the old cluster has been carried over.

**If the primary is upgraded first**, the cluster still carries over, but the replicas have a harder time until they are upgraded too:

- A replica on the old version cannot reach its primary. It keeps proxying traffic, takes no dashboard changes and answers its health check with `503` after `BG_HA_DISCONNECTED_READY_GRACE_SECONDS`.
- Sessions and automatic bans it creates in that time are lost when it is carried over.
- With three or more servers the upgraded primary saves no changes until more than half of the cluster runs the new version.
- With three or more servers, replicas that stay on the old version for longer than 45 seconds can choose a new primary among themselves. The server that was upgraded first then says so on its Cluster page and has to leave and join again.

Do not promote a replica while the upgrade is running. A replica that followed a different primary than the one it asks is turned away. The same holds for a primary that was replaced before it was upgraded. The Cluster page of such a server says so and offers **Leave cluster**, after which the server runs on its own and can join with a join code.

The cluster port stays the same (`BG_HA_PORT`). The new cluster speaks its own protocol on it, so servers of the old and the new version do not connect to each other.

These settings of the old cluster are no longer read and can be removed: `BG_HA_ROLE`, `BG_HA_PRIMARY_URL`, `BG_HA_PRIMARY_ADMIN_URL`, `BG_HA_SHARED_TOKEN`, `BG_HA_CHANGELOG_RETENTION_DAYS`, `BG_HA_CHANGELOG_PAGE_SIZE`, `BG_HA_MAX_SYNC_STALENESS_SECONDS`, `BG_HA_RECONNECT_MIN_DELAY_MS` and `BG_HA_RECONNECT_MAX_DELAY_MS`.

### Going back to an older version

Use **Leave cluster** on every server before you install the older version. Leaving removes what the cluster added to the database. A server that is downgraded without leaving keeps those additions and can refuse to save changes. After the downgrade build the cluster again with the join codes of the old version.

## Leaving and removing

- **Leave cluster** on a server takes it out. It keeps the settings it has at that moment and runs on its own. A leader hands the lead to another server first. When no other server is connected to take over, it leaves anyway and the others stay without a leader until **Take over** or **Leave cluster** is used on each of them.
- **Remove** next to a server on the Cluster page of the leader takes out a server that is gone. Use **Leave cluster** on that server before it joins again.

## Starting over

A cluster that cannot be brought back can be taken apart and built again. Every server keeps serving traffic with the settings it has while you do this.

1. Pick the server whose settings you want to keep. This is normally the leader, or the server that led last.
2. Use **Leave cluster** on every server. It works in every state, also when no leader can be reached and on a server that still waits for a cluster of the previous version to finish its upgrade. Each server then runs on its own with the settings it has.
3. Create a join code on the server from step 1 and enter it on each of the other servers, as described in [Setting it up](#setting-it-up).

A server that joins takes over the shared settings of the cluster it joins. Changes and sign-ins that existed only on the other servers are replaced, so make those changes again on the new leader.

### Leaving without the dashboard

Signing in with a password and an authenticator code works on every server, also when no leader can be reached. Setting up a second factor for the first time and signing in with a recovery code need the leader.

An administrator who cannot sign in on a server that is cut off can take it out of the cluster by hand. Stop the server, delete the `cluster/` folder inside the data directory and start the server again. It starts on its own with the settings it has and writes a warning about it to the log. Use **Remove** on the leader afterwards if the cluster still lists that server.

A server that still waits for a cluster of the previous version has no such folder and leaves through the dashboard only.

## Files

The cluster keeps its files in `cluster/` inside the data directory (`BG_DATA_DIR`).

| File                    | Content                                                         |
| ----------------------- | --------------------------------------------------------------- |
| `cluster/identity.json` | The certificate and private key this server uses in the cluster |
| `cluster/roster.json`   | The servers of the cluster and their fingerprints               |
| `cluster/node.json`     | The ID and address of this server                               |

Back them up together with the database. The log of changes lives in the database itself.

## Settings

| Variable                                 | Default   | Description                                                                    |
| ---------------------------------------- | --------- | ------------------------------------------------------------------------------ |
| `BG_HA_PORT`                             | `7443`    | Port the servers of a cluster use to talk to each other                        |
| `BG_HA_NODE_NAME`                        | host name | Name of this server until one is saved on the Cluster page                     |
| `BG_HA_DISCONNECTED_READY_GRACE_SECONDS` | `60`      | How long a follower stays ready for the load balancer after it lost the leader |

## Checking that it works

- The Cluster page of every server lists all servers as connected and names the same leader.
- **Behind** on the leader shows `Up to date` for every follower.
- A change made in the dashboard of a follower shows up on the leader right away.
- The notification events `ha_node_down` and `ha_node_up` report a server that dropped out or came back.

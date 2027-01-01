# Tunnels

A tunnel lets BurrowGate reach a site or stream that lives in a network which accepts no incoming connections, such as a server at home behind a router. A small agent runs inside that network and dials out to BurrowGate. Nothing is opened or forwarded on the home router, and the home address is never published.

A common setup is BurrowGate on a rented server with a public address and a fast line, and the real services at home. Visitors talk to BurrowGate. BurrowGate talks to the agent. The agent talks to the services next to it.

## How it works

The agent opens a TLS 1.3 connection to BurrowGate's tunnel port and proves who it is with a token. BurrowGate proves who it is with a certificate whose fingerprint is inside that token. From then on the agent keeps a few spare connections open. When a visitor arrives, BurrowGate takes a spare connection, tells the agent which address to open and then passes bytes in both directions. Every visitor connection gets a tunnel connection of its own, so one slow download does not hold up the others.

UDP streams travel as UDP between BurrowGate and the agent. Each packet is encrypted with AES-256-GCM using a key that was exchanged over the TLS connection. When the agent cannot reach the tunnel port over UDP, packets travel inside the TLS connection instead.

Sites, WebSockets, TCP streams and UDP streams all work through a tunnel. Protection rules, challenges, access lists, caching, logging and everything else BurrowGate does happen before the tunnel, exactly as for an origin that is reached directly.

## Setting it up

### 1. Allow the tunnel port on the BurrowGate server

Agents connect to port `7844` over TCP and UDP (`BG_TUNNEL_PORT`). Allow both in the server's firewall and in the firewall of the hosting provider. BurrowGate listens on this port only while at least one tunnel is enabled.

When only TCP is allowed everything still works. UDP streams then travel inside the TLS connection, which adds delay whenever a packet is lost.

### 2. Create the tunnel

Open **Tunnels** in the dashboard and choose **Add tunnel**. Only administrators see this page.

- **Name** is how the tunnel appears in the origin and stream forms.
- **Server addresses** are where the agent finds BurrowGate, one per line. Use a host name or an address that reaches the server directly. An address behind a CDN or an HTTP proxy does not work, because the tunnel is not HTTP. The tunnel port is added when an address has none.
- **Speed limits** cover everything the tunnel carries. See [Speed limits](#speed-limits).

BurrowGate then shows the **token**. It is shown once. BurrowGate stores only a hash of it, so a lost token has to be replaced. Anyone who holds the token can connect as the agent of this tunnel, which lets them answer for every site and stream on it. Treat it like a password.

### 3. Run the agent

The agent is part of the BurrowGate image and repository. It needs the token and nothing else. It keeps no files and listens on no port.

With Docker:

```sh
docker run -d --name burrowgate-agent --restart unless-stopped \
  --network host --no-healthcheck \
  -e BG_TUNNEL_TOKEN=bgt1_... \
  rabbitcompany/burrowgate:latest bun src/agent.ts
```

With Docker Compose:

```yaml
services:
  burrowgate-agent:
    image: rabbitcompany/burrowgate:latest
    container_name: burrowgate-agent
    restart: unless-stopped
    init: true
    network_mode: host
    command: ["bun", "src/agent.ts"]
    environment:
      BG_TUNNEL_TOKEN: "bgt1_..."
      BG_AGENT_ALLOW: "192.168.1.10, 192.168.1.20:8080"
    healthcheck:
      disable: true
```

The image's health check asks for BurrowGate's own health page, which an agent does not serve. Turn it off as shown, otherwise Docker reports the agent as unhealthy.

Host networking lets the agent reach services on the same machine at `127.0.0.1` and everything else on the home network. Without it the agent reaches other containers on its Docker network by name and the home network through Docker's own routing.

Without Docker, from a copy of BurrowGate with [Bun](https://bun.sh) installed:

```sh
BG_TUNNEL_TOKEN=bgt1_... bun src/agent.ts
```

`bun run build:agent` builds a single file at `dist/burrowgate-agent` that runs without Bun installed.

The agent reads these settings:

| Setting                | Meaning                                                                                                        |
| ---------------------- | -------------------------------------------------------------------------------------------------------------- |
| `BG_TUNNEL_TOKEN`      | The token from the dashboard. `--token` on the command line does the same.                                     |
| `BG_TUNNEL_TOKEN_FILE` | A file that holds the token, for Docker secrets. `--token-file` does the same.                                 |
| `BG_AGENT_ALLOW`       | The destinations the agent may reach. See [Limiting what the agent reaches](#limiting-what-the-agent-reaches). |
| `BG_AGENT_LOG_LEVEL`   | `info` (default), `warn` or `error`.                                                                           |

Once the agent is running, the tunnel shows as **Connected** on the Tunnels page within a few seconds.

Run one agent per tunnel. A second agent with the same token takes the place of the first, and the two keep replacing each other.

### 4. Put a site or stream on the tunnel

- For a site, choose the tunnel under the origin URL in the site's general settings, when you create the site or later. A site with more than one origin has the same field on every origin in its **Origins** tab.
- For a stream, choose the tunnel in the stream form.

The origin URL or forward host is the address **as the agent sees it**. `http://127.0.0.1:8080` means port 8080 on the machine that runs the agent. `http://nas.lan` is looked up by the agent with the DNS of the home network, so names that exist only at home work.

A site can mix origins. One origin can go through a tunnel while another is reached directly, and load balancing, health checks and failover treat them alike.

## Speed limits

A home line is usually much slower than the server BurrowGate runs on, and slower going out than coming in. Speed limits keep tunnel traffic from filling it.

Every limit has two directions:

- **From home** is what leaves the agent's network towards BurrowGate. This is the upload side of a home line and covers what visitors download.
- **Towards home** is what BurrowGate sends to the agent. This is the download side of a home line and covers what visitors upload.

Limits are in megabits per second, from 0.1 up. An empty field means no limit.

There are two levels:

- The **tunnel** has a limit for everything it carries.
- Each **origin** and each **stream** on the tunnel can have a limit of its own.

Traffic has to fit under both. With a tunnel limit of 8 Mbit/s from home and a site limited to 5 Mbit/s from home, that site never takes more than 5, and all sites together never take more than 8.

A limit slows traffic down. It does not refuse or drop connections. All connections of one origin or stream share its limit, so ten visitors downloading from a site limited to 5 Mbit/s get 5 Mbit/s between them. UDP cannot be slowed down, so packets above a limit are dropped instead, which is what a full line would do as well.

The agent enforces the from-home direction before data leaves the home network. BurrowGate enforces the towards-home direction before data leaves the server. A short burst of about a quarter of a second at full speed is allowed, so small responses are not held back.

Changing the limit of a tunnel or an origin applies at once, including to connections that are already open. Changing the limit of a stream restarts that stream's listener, like a change of its forward port does. That can be [scheduled](SCHEDULED_CHANGES.md).

These limits are separate from the per-visitor [bandwidth limits](BANDWIDTH.md), which count how much one IP address has transferred and ban it above a threshold. They are also separate from the [speed limits](BANDWIDTH.md#speed-limits) for visitors, which slow each IP address down on any site or stream, with or without a tunnel. Where several limits apply, traffic has to fit under all of them.

## Speed test

The Tunnels page has a **Run speed test** button for the selected tunnel. It measures, one after the other:

- the speed towards home and the speed from home, five seconds each,
- the round trip time and how much it varies,
- whether UDP gets through, and how many UDP packets are lost.

The test runs between BurrowGate and the agent with the same encryption real traffic uses, so the result is what a site or stream can get at best. It does not include the step from the agent to the service behind it.

The test ignores speed limits and uses the whole line for about ten seconds. Other traffic on the tunnel slows down while it runs. The result is a good starting point for choosing limits. Leave some room below what the line measured.

## Monitoring

The Tunnels page lists every tunnel with its agent, current speed and the last 24 hours. Click a tunnel in the list to see its details below. The page opens on the tunnel you looked at last.

The details show:

- whether the agent is connected, from which address, its host name and version,
- the current speed in both directions and how much was carried in the last 24 hours,
- the round trip time, measured every five seconds,
- whether UDP travels directly or falls back to the TLS connection, and recent UDP packet loss,
- the TLS version, cipher and key exchange of the connection.

The chart shows live speed for the last minute, or speed, data volume, round trip time and UDP packet loss over the last hour, day, week or month. The table under it lists how much each site and stream carried in the chosen range.

History is kept for 30 days (`BG_TUNNEL_HISTORY_DAYS`). Traffic through a tunnel also appears in the normal traffic logs, charts and bandwidth pages of its site or stream.

## Encryption

Everything between BurrowGate and the agent is encrypted. There is no setting that turns it off.

- TCP traffic and the control connection use TLS 1.3. The cipher is AES-GCM when both machines have AES instructions in their processor, which nearly all servers and desktops do. Otherwise it is ChaCha20-Poly1305.
- UDP packets use AES-256-GCM with a fresh key for every agent connection. Replayed or reordered packets outside a window of 2048 are dropped.
- The key exchange is `X25519MLKEM768`, a hybrid of X25519 and ML-KEM-768. A recording of today's traffic stays unreadable even to someone who later has a quantum computer. The Tunnels page shows the key exchange that was negotiated.
- The agent accepts only the server certificate whose fingerprint is in its token. No certificate authority is involved, and a valid certificate for the same host name from anywhere else is refused.

Some small ARM boards, such as the Raspberry Pi 4 and older, have no AES instructions. TLS 1.3 picks ChaCha20-Poly1305 for them, which is as strong and much faster on those processors. Such an agent connects like any other, and the Tunnels page shows the cipher each agent negotiated. UDP packets use AES-256-GCM on every machine.

The tunnel protects the path between BurrowGate and the agent. The last step from the agent to the service is whatever the origin URL says. Use an `https://` origin when that step crosses a network you do not trust.

## Limiting what the agent reaches

By default the agent opens any address BurrowGate asks for, as long as its own machine can reach it. `BG_AGENT_ALLOW` on the agent narrows that to a list, separated by commas or spaces. Each entry is a host name, an address or a network, with an optional port:

```sh
BG_AGENT_ALLOW="192.168.1.10, 192.168.1.20:8080, nas.lan:443, 10.0.5.0/24"
```

Anything else is refused by the agent, whatever BurrowGate asks for. A host name entry matches that name as it is written in the origin URL. An address or network entry matches the address a name resolves to.

Set this on every agent. It is enforced in the home network, so it still holds when the BurrowGate server or an administrator account is taken over.

## Who can change what

- Creating, editing and deleting tunnels, replacing tokens and running speed tests need an administrator.
- Only an administrator can put an origin or stream on a tunnel or take it off.
- While an origin or stream is on a tunnel, only an administrator can change where it points and what its speed limits are.

Users who manage a single site or stream keep control of everything else about it. They cannot use a tunnel to reach other addresses in the home network.

A tunnel cannot be deleted while an origin or stream still uses it. Disabling it is always possible. A disabled tunnel refuses its agent, and everything on it answers as an unreachable origin.

**Replace token** makes the old token useless at once and disconnects the agent. Start the agent with the new token afterwards.

## What is different through a tunnel

- **HTTP/1.1 only.** The site setting for HTTP/2 or HTTP/3 towards the origin is ignored for origins on a tunnel. Visitors still get HTTP/2 and HTTP/3 from BurrowGate itself.
- **Origin TLS and mTLS work as before.** An `https://` origin is verified by BurrowGate through the tunnel, with the same trusted CA and client certificate settings. The agent only passes bytes.
- **Health checks go through the tunnel.** An origin is unhealthy while its agent is disconnected, so failover to another origin works.
- **When the agent is away**, a site answers with its usual bad gateway response and a stream closes new connections. Connections that were open end. The agent reconnects on its own, after one second at first and up to thirty seconds between later attempts.
- **PROXY protocol** towards the origin passes through the tunnel unchanged, for TCP and UDP.
- **UDP packets grow by 37 bytes** inside the tunnel. Packets above roughly 1400 bytes are split by the network on a standard line, which works but loses more on a poor connection.
- **The agent makes the connection**, so the service at home sees the agent's address as its peer. The visitor's address arrives in the `X-Forwarded-For` header for sites and through PROXY protocol for streams, as it does without a tunnel.

## Clusters

Tunnels and their tokens are shared by every server of a [cluster](HIGH_AVAILABILITY.md). Each server accepts agents on its own tunnel port.

- List the address of **every server** in the tunnel's server addresses. The agent connects to all of them at the same time, so whichever server the load balancer picks can reach home. An address that points at the load balancer reaches only one server and is not enough.
- A connected agent learns changed addresses on its own. A new token is needed only when none of the addresses the agent knows still works.
- Limits from home are enforced by the agent and hold for all servers together. Limits towards home are enforced by each server for the traffic that server sends.
- Each server keeps its own traffic history and its own last speed test. The Tunnels page shows what the server that answered has seen.
- The certificate agents trust is created once and shared, so a token works on every server.

## Site migration

A [migrated site](SITE_MIGRATION.md) keeps the reference to its tunnel, but tunnels themselves are not migrated. On a BurrowGate that does not have that tunnel the origin is unreachable until an administrator edits it and chooses a tunnel there or sets it to connect directly. It does not fall back to a direct connection by itself.

## Settings

These are set on the BurrowGate server.

| Variable                 | Default | Meaning                                                                                  |
| ------------------------ | ------- | ---------------------------------------------------------------------------------------- |
| `BG_TUNNEL_PORT`         | `7844`  | TCP and UDP port agents connect to. Opened only while a tunnel is enabled.               |
| `BG_TUNNEL_POOL_SIZE`    | `4`     | Spare connections each agent keeps open, so a new visitor does not wait for a handshake. |
| `BG_TUNNEL_HISTORY_DAYS` | `30`    | How long tunnel traffic and link history is kept.                                        |

Changing `BG_TUNNEL_PORT` later means editing the server addresses of every tunnel as well.

## When something does not work

**The tunnel stays offline.** Look at the agent's log first.

- `cannot reach ...` means the agent gets no answer. Check the server address, the firewall on the BurrowGate server and the provider's firewall for TCP port 7844.
- `the server presented a certificate that does not match the tunnel token` means something between the agent and BurrowGate answers in its place, or the address belongs to another server.
- `The tunnel token was not accepted` means the token was replaced, or the tunnel is disabled or deleted.

**The tunnel is connected but the site answers with a bad gateway error.** The agent's log names the address it could not open. The origin URL has to be correct from the agent's point of view, and `BG_AGENT_ALLOW` has to include it.

**UDP path shows "Fallback".** The agent cannot reach the tunnel port over UDP. Allow UDP port 7844 on the BurrowGate server. Streams keep working in the meantime.

**A stream or site is slower than expected.** Run the speed test. If the line is fast, check the limits of the tunnel and of the origin or stream.

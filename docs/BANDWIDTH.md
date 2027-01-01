# Bandwidth monitoring

BurrowGate records proxied payload bandwidth separately for its two network sides:

- **Client received**: payload bytes received by BurrowGate from a user.
- **Client sent**: payload bytes BurrowGate sends to a user.
- **Upstream sent**: payload bytes BurrowGate sends to an origin server.
- **Upstream received**: payload bytes BurrowGate receives from an origin server.

The dashboard's **Bandwidth** tab charts the client and upstream sides independently and provides a server-paginated client-IP table for the selected site and date range. The table supports search, country and protocol filters, sortable byte columns, configurable page sizes, and immediate addition of an IP to the site's existing network block rules with **Block IP**.

The geographic map has a **Client bandwidth** mode. It groups client-received plus client-sent bytes by the country resolved for each client IP. Upstream bandwidth is deliberately not used on this map because the country represents the visitor, not the origin server.

Switching to the **Traffic**, **Sessions**, or **Bandwidth** tab automatically selects the matching Requests, Sessions, or Client bandwidth map mode. The map dropdown remains available for manual comparisons.

## What is counted

For HTTP, BurrowGate counts body chunks as they pass through the proxy. Compressed origin responses stay compressed, so the compressed representation delivered to the browser is counted. For WebSockets, it counts application message payloads in both directions. Only proxied application traffic is included. Dashboard, challenge, access-login, generated error responses, and other BurrowGate control-plane responses are not included.

The counters intentionally exclude HTTP headers, WebSocket framing, TCP/IP overhead, TLS overhead, retransmissions, and WebSocket compression effects. They are therefore stable per-site application-bandwidth measurements, not exact network-interface or hosting-provider billing counters.

## Storage and efficiency

Counting happens in streaming paths and does not buffer request or response bodies. Deltas are accumulated in memory by site, minute, IP, country, and protocol, then flushed to `bandwidth_minutes` in batches. The default flush interval is 10 seconds.

If the pending-key limit is reached during a high-cardinality attack, already tracked IPs remain exact while new IPs are folded into `__other__` rows for their country and protocol. Site and country totals remain complete, while unbounded unique source addresses cannot create unbounded pending memory. Configure this behavior with:

- `BG_BANDWIDTH_FLUSH_INTERVAL_MS`
- `BG_BANDWIDTH_MAX_PENDING_KEYS`

Bandwidth buckets use the same per-site retention period as request traffic events. Dashboard bandwidth queries flush pending counters first, so recent completed stream chunks appear without waiting for the periodic timer.

## Multiple BurrowGate instances

Each process aggregates its own live counters, while the database upserts safely add deltas from every instance. Reporting is shared when instances use the same database. The pending-key ceiling applies independently to each process.

## Bandwidth limit temp-bans

Independent of the reporting above, a site (with optional per-route override) can auto-ban a client IP that pushes more than a configured amount of bandwidth through in a time window. It is disabled by default. Configure it on the site's or route's **Protection** panel, next to Auto temp-ban durations:

- **Enforcement**: off by default.
- **Threshold**: bytes (entered in MiB) allowed per window before a ban triggers.
- **Window**: the fixed time window the threshold applies to, up to 3,600 seconds.
- **Ban duration**: how long the IP is added to the site's IP rules as a temporary `block`, the same mechanism used by managed protection auto-bans.

Detection uses a lightweight in-memory counter, separate from the reporting counters above, keyed per route (or the site when no route override applies) and IP. It is checked inline as request/response and WebSocket message bytes are already being counted, so it adds no extra I/O to the request path. Both directions count toward the threshold (bytes an IP sends to BurrowGate and bytes BurrowGate sends back to it), including cached responses (so an attacker cannot dodge the limit by requesting a large file in a loop instead of uploading). Because the counter is a fixed window checked per process, detection is not instantaneous and, like BurrowGate's other in-memory rate limiters, is not shared across multiple instances. Each process tracks its own traffic independently. The current request or connection that crosses the threshold is allowed to finish. The ban only affects subsequent requests, which are rejected by the same IP-rule check described in [NETWORK_POLICIES.md](NETWORK_POLICIES.md).

Use the per-route override to raise or disable the limit for routes that are expected to carry heavy legitimate traffic, such as a download API or a path pattern like `/assets/**`, without loosening the default everywhere else.

The equivalent setting for TCP/UDP streams is documented in [STREAMS.md](STREAMS.md).

## Speed limits

A speed limit slows traffic down and bans nobody. It is meant for sites such as a file host, where one visitor on a fast line would otherwise use the whole connection and make the site slow for everybody else.

There are four values. All of them are in megabits per second and off by default:

- **Download per visitor**: how fast one IP address can receive data from the site.
- **Upload per visitor**: how fast one IP address can send data to the site.
- **Total download**: how fast all visitors together can receive data.
- **Total upload**: how fast all visitors together can send data.

Set them on the site's **Protection** panel, below the bandwidth limit. A value of 0 means no limit. Values from 0.01 to 100000 are accepted, so 0.5 is half a megabit per second.

### How a limit behaves

All connections from one IP address share that visitor's budget. A visitor who opens eight parallel downloads gets the same total speed as with one. IPv6 visitors are counted per /64 network, because one home connection usually owns a whole /64 and could otherwise use a new address for every download.

Traffic has to fit under the visitor limit and the total limit at the same time. With a download limit of 5 Mbit/s per visitor and a total of 50 Mbit/s, ten busy visitors get 5 Mbit/s each and twenty busy visitors share the 50 between them.

A burst of about a quarter of a second at full speed is allowed. The burst is at least 64 KiB, so pages, API calls and small files are not held back.

Nothing is refused. The limit covers proxied responses, files from static origins, responses served from the static cache, request bodies and WebSocket messages in both directions. Pages that BurrowGate produces itself, such as challenge and error pages, are not limited.

### Who is not limited

A visitor that matches an **allow** rule for an IP address or network is not slowed down and does not use up the total. Allow rules for a country or an ASN do not have this effect, since they can cover most of a site's visitors.

### Route overrides

Each of the four values can be overridden on a route policy. A blank field inherits the site's value and 0 removes the limit for that route. A route with its own value is counted separately from the rest of the site. A visitor limited to 2 Mbit/s on `/downloads/**` and 10 Mbit/s elsewhere can use both at the same time.

### Things to know

- Uploads are slowed by reading the request body more slowly. The visitor's connection fills up and their browser then sends at the speed of the limit. The first few megabytes can leave the browser faster because the operating systems on both ends buffer data. The upload as a whole still takes as long as the limit allows.
- A slowed request keeps its connection to the origin open for longer. An origin with a short timeout for receiving a request body can give up on a very slow upload.
- Request bodies up to 1 MiB are read in full before they are forwarded, as they are without a limit. A body larger than the burst is held for the time it would have taken at the limit and then goes to the origin in one piece.
- WebSocket messages cannot be held back at the sender. BurrowGate queues messages that arrive faster than the limit and delivers them in order. The queue is as large as the site's WebSocket upstream buffer for messages to the origin, and as large as `BG_WEBSOCKET_BACKPRESSURE_LIMIT_BYTES` for messages to the visitor. A connection that fills its queue is closed with code 1013.
- The timeouts that close slow clients do not count the time BurrowGate itself holds a transfer back.
- A changed limit applies at once, also to transfers that are already running.
- Budgets are kept in memory on each server. In a [cluster](HIGH_AVAILABILITY.md) every node enforces the limit for the traffic it handles, so a visitor whose connections reach two nodes can use the limit on each of them.
- Speed limits are independent of the bandwidth limit temp-bans above and of the [tunnel speed limits](TUNNELS.md#speed-limits). Where several apply, traffic has to fit under all of them.

The same limits for TCP/UDP streams are documented in [STREAMS.md](STREAMS.md#speed-limits).

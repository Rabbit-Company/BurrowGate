# BurrowGate

BurrowGate is a self-hosted reverse proxy and access gateway built with Bun. It protects websites and APIs from bots, scrapers, and malicious requests using route‑level policies, GeoIP network controls, browser challenges, rate limiting, managed request protection (WAF rules), header manipulation, request limits, WebSocket transport controls, static asset caching with purge support, TLS termination, and live traffic monitoring. It also limits transfer speed per visitor, reaches origins in a home network through its own tunnel, and lets you share the setup of a site as a template.

![BurrowGate Dashboard](https://cdn.rabbit-company.com/burrowgate/screenshots/traffic.webp)

## Features

- Native HTTP and HTTPS listeners on ports 80 and 443
- Multi-site reverse proxy routing by hostname
- Automatic Let's Encrypt certificates using ACME HTTP-01 or DNS-01 (RFC 2136 dynamic updates)
- Uploaded PEM certificate support
- SNI certificate selection for multiple domains
- Transparent HTTP, HTTPS, WebSocket, and secure WebSocket proxying
- Managed request protection with monitor/block modes, per-route overrides, rule exclusions, and auditable outcomes
- [Request and form input limits](docs/REQUEST_LIMITS.md) for body size, headers, query and form field counts, multipart parts, field nesting depth, and blocked multipart fields, enforced while the body streams, with a one-click PHP hardening preset
- [Field search](docs/SEARCH.md) on every dashboard list that can exclude values (`-path:/health*`), find empty fields (`-user:*`), compare numbers (`status:>=500`) and combine terms with AND, OR and NOT, with filters addable from a request in one click
- Native TCP and UDP stream proxying, including optional incoming TCP TLS termination
- Scheduled application of listener-affecting Site and Stream changes (hostname, port, forward target, certificate, protocol mode), so an edit doesn't land in the middle of active connections
- Per-site and per-route access policies
- Category-aware [bot identification and blocking](docs/BOT_MANAGEMENT.md) for 55 search, social, SEO, archive, and AI agents, with per-site/per-route policies, optional IP-range verification, per-bot graphs, and a Top bots view
- Opt-in [Tor and ASN network category detection](docs/NETWORK_PRIVACY.md) (VPN, datacenter, ISP/telecom, and more, discovered dynamically from a published category list), with monitor/block modes per site, route, or TCP/UDP stream, daily refreshes, and explicit IP/ASN allowlist precedence
- Fixed-window, sliding-window, and token-bucket rate limits
- Safe bounded static-asset caching with per-site/route controls, metrics, and scoped purge
- Pluggable challenge providers and ordered challenge chains
- SHA-256 browser proof of work, hCaptcha, Cloudflare Turnstile, Google reCAPTCHA (v2 and v3), interactive Snake, drag-slider, and path-trace game challenges, a shared-password challenge, and a configurable multiple-choice quiz challenge (admin-authored question pool, adjustable questions-per-round and pass threshold), with optional per-site auto-ban after repeated challenge failures from the same IP
- Opaque and revocable visitor sessions
- TOTP and WebAuthn (security key) two-factor authentication for dashboard and access-list accounts, with per-site WebAuthn credential scoping
- IPv4, IPv6, CIDR, ASN, and country pass, bypass, block, and challenge rules
- Site-wide and per-route default IP and country actions for allowlists and blocklists, with route rules taking precedence over the site's
- Signed origin verification headers
- Optional per-site/per-route request and response body capture, bounded by size and content type with a self-expiring window, viewable per request from Recent Traffic
- Optional per-site/per-route request and response header capture, with default redaction of Authorization/Cookie/Set-Cookie plus a configurable extra redaction list
- Per-site/per-route CORS policy, answering cross-origin preflight requests directly ahead of verification and access-list sign-in
- Per-site HSTS (`Strict-Transport-Security`) with optional includeSubDomains and preload
- Resend any captured Recent Traffic request from the dashboard, with editable headers and body, automatic same-site redirect following, and a full hop-by-hop chain in the result
- Structured administrative audit trail with actor, source IP, action, resource, timestamp, searchable history, and application-level append-only records
- Permission-scoped full-access API tokens for automating the dashboard API, with a live OpenAPI 3.2 document, plus separate read-only tokens for monitoring integrations
- Paginated traffic, session, route, rule, and site monitoring
- Separate client-side and upstream bandwidth monitoring with per-site, per-IP, protocol, and country totals
- Speed limits per visitor IP address and per site in total, for downloads and uploads, on sites, routes and TCP/UDP streams
- Stream connection logs, live TCP/UDP peers, GeoIP and ASN enrichment, and bandwidth by IP and incoming port
- Per-site traffic retention
- Country-level GeoIP analytics with an interactive SVG world map, and a "Top ASNs" list by network provider
- Country codes, ASNs, country filters, ASN filters, and country/ASN tooltips in traffic and session tables
- Per-site customizable HTML or JSON error responses
- High Availability (Experimental): run several BurrowGate servers as one cluster with a leader and followers, automatic failover from three servers, join codes, and a Cluster dashboard tab. See [High Availability](#high-availability-experimental)
- Multi-origin load balancing with priority failover, round robin, weighted round robin, session affinity, and deterministic IP fallback
- Static file origins: serve a folder directly from disk instead of proxying to a backend, with clean URLs, SPA fallback, and HTTP range support, mixable with proxy origins in the same load-balanced pool
- Optional per-origin mTLS (client certificate) to the origin, generated by BurrowGate for one-click download or uploaded from your own PKI
- Optional per-origin trusted CA / BurrowGate-issued origin server certificate, usable independently of mTLS for origins that can't verify client certificates
- Per-origin health checks, automatic unhealthy-origin removal, and optional 503 maintenance mode
- Unified notification system for sites and Streams: origin health, internet-connectivity, system-resource-threshold, and IP auto-ban webhooks to ntfy, Slack, Discord, or signed generic JSON, with per-event-type subscriptions, durable ordered retries, and a searchable delivery log
- [CrowdSec integration](docs/CROWDSEC.md): act as a CrowdSec remediation component, pulling decisions from a Local API in stream mode and enforcing them per site, per route, and per TCP/UDP stream, with `captcha` decisions served by the built-in challenge chain over HTTP, live stream connections re-checked when new decisions arrive, monitor mode by default, allowlist precedence, and node-local decisions so a replica keeps enforcing without the primary
- Firewall sync: pushes auto-banned and manually-blocked IPs to a UniFi controller, local nftables, OVH's per-IP edge firewall, an AWS VPC Network ACL, or a Cloudflare IP list blocked at Cloudflare's edge, with a never-ban whitelist, automatic private-range exclusion, and per-provider entry caps with oldest-first eviction
- Customizable HTML challenge pages, per challenge type as well as per site. Each provider ships its own tailored default with documented `data-*` hooks so controls (like Snake's arrow keys) can be restyled or remapped without forking the whole page. Snake/Slider/Trace's canvas colors and Slider's piece shape are editable too, every visitor-facing string is translatable per challenge, and a per-provider Content-Security-Policy editor lets a custom page load its own images/scripts/fonts
- Prometheus and OpenTelemetry Collector export through an OpenMetrics endpoint
- In-dashboard update notifications, checking GitHub Releases hourly for a newer stable version
- [Tunnels](docs/TUNNELS.md) to origins in a network that accepts no incoming connections, such as a server at home. An agent in that network dials out to BurrowGate, so no port is opened there. Sites, WebSockets and TCP and UDP streams travel through it with TLS 1.3 and a post-quantum key exchange, with speed limits per tunnel, origin and stream, a built-in speed test and traffic and link monitoring
- [Site migration](docs/SITE_MIGRATION.md) between BurrowGate instances: move sites with their certificates, rules, secrets and traffic history, encrypted end to end for the receiving instance, confirmed with a password and second factor on both sides, with a fingerprint to compare and nothing imported over existing sites
- [Site templates](docs/SITE_TEMPLATES.md) to share how a site is set up. Download the settings, route policies and rules of a site as a JSON file without any hostname, origin, key, secret or traffic history, and let others create a site from it or apply it to a site they already have, after a summary of everything that would weaken protection
- Export of whole sites to a passphrase-protected file, with certificates, secrets and optional traffic history, as a backup or to move sites between instances that cannot reach each other (see [Site migration](docs/SITE_MIGRATION.md))
- SQLite by default with PostgreSQL, MySQL, and MariaDB support
- Docker Compose deployment

## How BurrowGate Compares

These projects overlap, but they optimize for different jobs:

| Tool                                                      | What it fundamentally is                                                                                        |
| --------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| [**BurrowGate**](https://burrowgate.org)                  | A dashboard-managed reverse proxy and access gateway with integrated protection, analytics, and experimental HA |
| [**Traefik**](https://traefik.io/traefik)                 | A cloud-native application proxy focused on discovering services from providers such as Docker and Kubernetes   |
| [**Nginx Proxy Manager**](https://nginxproxymanager.com/) | A web GUI for managing common nginx reverse-proxy, certificate, access-list, and stream-forwarding tasks        |
| [**Caddy**](https://caddyserver.com/)                     | A general-purpose web server and application proxy best known for automatic HTTPS                               |
| [**Nginx**](https://nginx.org/)                           | A general-purpose web server and proxy with a large configuration and module ecosystem                          |
| [**Apache HTTP Server**](https://httpd.apache.org/)       | A general-purpose, module-based web server that can also act as a capable HTTP proxy                            |

This is a capability comparison, not a performance or security benchmark. It compares the free/community distributions and their standard first-party modules. Paid editions and third-party extensions are called out rather than counted as built in. Features vary by version and packaging, and this section was reviewed against upstream documentation in September 2026. The rows for site configuration export, speed limits and tunnels were added in January 2027.

Legend:

- ✅ First-party capability
- ⚠️ Partial, limited, paid, or requires an external component or third-party extension
- ❌ No comparable first-party capability

A feature can still require configuration when marked ✅.

### Setup & TLS

|                                            | BurrowGate                                                                                                                       | Traefik                                           | Nginx Proxy Manager                         | Caddy                         | Nginx                                                         | Apache                      |
| ------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------- | ------------------------------------------- | ----------------------------- | ------------------------------------------------------------- | --------------------------- |
| Primary configuration surface              | Web dashboard                                                                                                                    | Files, labels, CRDs                               | Web dashboard                               | Caddyfile or JSON API         | Text files                                                    | Text files                  |
| Configuration automation through JSON/API  | ✅ complete permission-scoped dashboard API (OpenAPI 3.2)                                                                        | ⚠️ status API is read-only (writes use providers) | ✅ bearer-token API (OpenAPI 3.1)           | ✅ native JSON config API     | ⚠️ JSON control/reload API (configuration remains file-based) | ❌ files and reload signals |
| Config as code / GitOps                    | ⚠️ site templates as JSON files applied through the API, live state stays in the database                                        | ✅                                                | ❌ dashboard/database state                 | ✅                            | ✅                                                            | ✅                          |
| Site configuration export and import       | ✅ shareable JSON templates without hostnames, keys or secrets, and encrypted full exports with certificates and traffic history | ✅ files and labels                               | ⚠️ API scripts or a copy of the data volume | ✅ Caddyfile or JSON          | ✅ text files                                                 | ✅ text files               |
| Docker/Kubernetes service discovery        | ❌ manual origins                                                                                                                | ✅ provider integrations                          | ❌ manual hosts                             | ❌                            | ❌                                                            | ❌                          |
| Automatic ACME certificates                | ✅ HTTP-01, RFC 2136 DNS-01 (no wildcard issuance)                                                                               | ✅ HTTP-01, DNS-01, TLS-ALPN                      | ✅ HTTP-01 and DNS plugins                  | ✅ automatic, DNS via modules | ⚠️ optional official ACME module or Certbot                   | ✅ `mod_md`                 |
| Custom PEM certificates / multi-domain SNI | ✅                                                                                                                               | ✅                                                | ✅                                          | ✅                            | ✅                                                            | ✅                          |
| Scheduled listener-affecting changes       | ✅ dashboard scheduler                                                                                                           | ❌                                                | ❌                                          | ❌                            | ❌                                                            | ❌                          |

BurrowGate and Nginx Proxy Manager prioritize point-and-click administration. BurrowGate's database-backed state is not declarative GitOps, but it is fully automatable: every admin JSON endpoint is available to permission-scoped full-access tokens, and the live OpenAPI document is tested against the registered route set. A [site template](docs/SITE_TEMPLATES.md) narrows the gap. It is a JSON file with the settings, route policies and rules of one site that can be kept in a repository and applied again through the dashboard or the API, while hostnames, origins and certificates stay in the database. Traefik, Caddy, Nginx, and Apache are better fits when version-controlled declarative configuration is a requirement. Traefik is the clear specialist when routes should follow a changing container or Kubernetes fleet automatically. See [API tokens and OpenAPI](docs/API_TOKENS.md).

### Security & Access Control

|                                                                | BurrowGate                                                                                      | Traefik                                  | Nginx Proxy Manager                         | Caddy                                   | Nginx                                 | Apache                             |
| -------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- | ---------------------------------------- | ------------------------------------------- | --------------------------------------- | ------------------------------------- | ---------------------------------- |
| Bundled request-protection rules                               | ✅ small managed ruleset                                                                        | ⚠️ plugin or paid Traefik Hub WAF        | ⚠️ external/custom nginx build              | ⚠️ third-party module                   | ⚠️ ModSecurity module                 | ⚠️ ModSecurity module              |
| Browser challenge / proof of work                              | ✅ SHA-256 PoW, hCaptcha, Turnstile, reCAPTCHA, Snake, Slider, Trace, password, pluggable chain | ❌                                       | ❌                                          | ❌                                      | ❌                                    | ❌                                 |
| Maintained bot catalog, blocking, and analytics                | ✅ category/site/route controls, IP verification, bot graphs                                    | ⚠️ manual `HeaderRegexp` routing         | ⚠️ custom nginx configuration               | ⚠️ manual header matchers               | ⚠️ manual User-Agent rules            | ⚠️ manual `BrowserMatch`/`Require` |
| Tor/VPN/datacenter/ISP detection and blocking                  | ✅ opt-in, dynamic categories, site/route/stream modes                                          | ⚠️ middleware/plugin or external data    | ⚠️ custom nginx configuration               | ⚠️ external data and matchers           | ⚠️ GeoIP/custom maps                  | ⚠️ external data/custom rules      |
| CrowdSec remediation component                                 | ✅ built in, HTTP and TCP/UDP, ban/captcha/AppSec per site/route/stream                         | ⚠️ third-party plugin                    | ❌                                          | ⚠️ third-party module                   | ⚠️ official bouncer                   | ⚠️ third-party bouncer             |
| IP/CIDR access rules                                           | ✅ per site and route                                                                           | ✅ `IPAllowList` middleware              | ✅ per-host Access Lists                    | ✅ request matchers                     | ✅ `allow`/`deny`                     | ✅ `Require ip`                    |
| ASN/country policy                                             | ✅ per site and route                                                                           | ⚠️ plugin/external GeoIP                 | ⚠️ custom nginx configuration               | ⚠️ third-party module                   | ⚠️ GeoIP2 module                      | ⚠️ GeoIP module                    |
| Request rate limiting                                          | ✅ fixed/sliding/token-bucket, dashboard-managed                                                | ✅ rate-limit middleware                 | ⚠️ custom nginx configuration               | ⚠️ third-party module                   | ✅ `limit_req`                        | ⚠️ third-party module              |
| Protected-app users with TOTP/WebAuthn                         | ✅                                                                                              | ⚠️ external identity provider            | ⚠️ HTTP Basic Access Lists                  | ⚠️ basic auth or external auth          | ⚠️ basic auth or external auth        | ⚠️ basic/digest or external auth   |
| OIDC SSO for dashboard and protected apps                      | ✅ admin-wide and per-site SSO, auto-provisioning, back-channel logout                          | ⚠️ paid Hub or external ForwardAuth      | ⚠️ external authentication gateway          | ⚠️ `forward_auth` plus external gateway | ⚠️ external service/module            | ⚠️ external module/service         |
| Signed upstream identity / cross-site authentication           | ✅ HMAC-signed identity headers and browser/backend SDK                                         | ⚠️ ForwardAuth/external identity service | ⚠️ custom configuration or external gateway | ⚠️ `forward_auth` plus external gateway | ⚠️ `auth_request` plus custom signing | ⚠️ external module/custom signing  |
| Firewall sync (push bans to UniFi/nftables/OVH/AWS/Cloudflare) | ✅                                                                                              | ⚠️ external automation                   | ⚠️ external automation                      | ⚠️ external automation                  | ⚠️ external automation                | ⚠️ external automation             |

BurrowGate's distinction is the integration: bot and privacy-network identity and blocking, protection decisions, browser challenges, local or OIDC-backed access accounts, signed upstream identity, bans, traffic records, and firewall updates share one policy and audit surface. Its bundled request-protection rules are intentionally small and do not inspect request bodies. They are not a replacement for the OWASP Core Rule Set. See [Bot identification and blocking](docs/BOT_MANAGEMENT.md), [Tor and ASN network category detection](docs/NETWORK_PRIVACY.md), [Single Sign-On](docs/SSO.md), [Cross-site authentication](docs/CROSS_SITE_AUTH.md), and [Managed request protection](docs/MANAGED_PROTECTION.md).

### Traffic Management

|                                             | BurrowGate                                                                                                                       | Traefik                                                  | Nginx Proxy Manager            | Caddy                                                | Nginx                                                                                                | Apache                                     |
| ------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------- | ------------------------------ | ---------------------------------------------------- | ---------------------------------------------------------------------------------------------------- | ------------------------------------------ |
| HTTP load balancing                         | ✅ priority, round robin, weighted, sticky sessions                                                                              | ✅ round robin, weighted, sticky cookies                 | ❌ one upstream per host UI    | ✅ multiple policies and sticky cookies              | ✅ multiple policies                                                                                 | ✅ `mod_proxy_balancer`                    |
| Active origin health checks                 | ✅ with maintenance fallback                                                                                                     | ✅                                                       | ❌                             | ✅ built in                                          | ⚠️ active checks in NGINX Plus, passive in OSS                                                       | ✅ `mod_proxy_hcheck`                      |
| TCP/UDP proxying                            | ✅ TLS termination and health checks                                                                                             | ✅ TCP/UDP routers                                       | ✅ TCP/UDP streams             | ⚠️ third-party layer4 module                         | ✅ stream module                                                                                     | ❌                                         |
| TCP/UDP protection and per-client analytics | ✅ IP/CIDR/ASN/country policy, connection limits, managed rules, bandwidth auto-bans, live peers, GeoIP, UDP amplification guard | ⚠️ IP allowlists/connection limits, external analytics   | ❌ stream forwarding only      | ⚠️ third-party layer4 modules and external analytics | ⚠️ stream access/limit modules plus external analytics                                               | ❌ no generic stream proxy                 |
| Transfer speed limits                       | ✅ per visitor IP and per site in total, downloads and uploads, on sites, routes and streams                                     | ⚠️ third-party plugin (built-in limiter counts requests) | ⚠️ custom nginx configuration  | ⚠️ third-party module                                | ✅ `limit_rate` per request for HTTP downloads, upload and download rates per connection for streams | ✅ `mod_ratelimit`, downloads per response |
| Built-in tunnel to origins behind NAT       | ✅ outbound agent for sites, WebSockets, TCP and UDP with TLS 1.3, speed limits and a speed test                                 | ⚠️ external VPN or tunnel tool                           | ⚠️ external VPN or tunnel tool | ⚠️ external VPN or tunnel tool                       | ⚠️ external VPN or tunnel tool                                                                       | ⚠️ external VPN or tunnel tool             |
| Static file serving from disk               | ✅ folder picker, SPA fallback, mixable with proxy origins                                                                       | ❌                                                       | ❌                             | ✅                                                   | ✅                                                                                                   | ✅                                         |
| Reverse-proxy response caching              | ✅ bounded cache with dashboard purge                                                                                            | ⚠️ plugin or paid product                                | ⚠️ custom nginx configuration  | ⚠️ third-party module                                | ✅ `proxy_cache`                                                                                     | ✅ `mod_cache`                             |

Caddy, Nginx, and Apache offer deeper, more mature general-purpose web-server configuration. BurrowGate instead exposes a narrower set of static serving, caching, origin health, failover, and unusually broad TCP/UDP protection and telemetry controls through the same dashboard used by its proxy and access features. Speed limits count per visitor IP address across all of its connections, where Nginx and Apache limit each request or connection on its own. A [tunnel](docs/TUNNELS.md) reaches origins in a network without an open port, which the other tools leave to a VPN or a separate tunnel program. See [Streams](docs/STREAMS.md) and [Bandwidth](docs/BANDWIDTH.md).

### Observability & Alerting

|                                                     | BurrowGate                                                                                      | Traefik                                             | Nginx Proxy Manager         | Caddy                        | Nginx                                   | Apache                        |
| --------------------------------------------------- | ----------------------------------------------------------------------------------------------- | --------------------------------------------------- | --------------------------- | ---------------------------- | --------------------------------------- | ----------------------------- |
| Traffic/session/bandwidth analytics dashboard       | ✅                                                                                              | ⚠️ routing dashboard, external analytics            | ❌                          | ❌                           | ❌                                      | ❌                            |
| GeoIP map / ASN breakdown                           | ✅ interactive map, per country/ASN                                                             | ❌                                                  | ❌                          | ❌                           | ❌                                      | ❌                            |
| Request/response capture and resend                 | ✅ bounded, redacted, dashboard resend                                                          | ⚠️ access logs only                                 | ⚠️ log files only           | ⚠️ access logs only          | ⚠️ access logs only                     | ⚠️ access logs only           |
| Structured administrative audit trail               | ✅ actor, IP, action, resource, time, search                                                    | ⚠️ external Git/orchestrator audit or paid platform | ✅ built-in audit log       | ⚠️ external config/API audit | ⚠️ OS/Git/SIEM or paid management plane | ⚠️ OS/Git/SIEM                |
| Prometheus-compatible metrics                       | ✅ OpenMetrics endpoint                                                                         | ✅                                                  | ❌                          | ✅ OpenMetrics               | ⚠️ exporter or paid API                 | ⚠️ `mod_status` plus exporter |
| Host/container and internet-connectivity monitoring | ✅ CPU, memory, disk, network, reachability, thresholds, history                                | ⚠️ external host monitoring                         | ⚠️ external host monitoring | ⚠️ external host monitoring  | ⚠️ external host monitoring             | ⚠️ external host monitoring   |
| Durable operational alerts and delivery history     | ✅ ordered retries, searchable log, recovery events, signed ntfy/Slack/Discord/generic webhooks | ⚠️ external monitoring                              | ⚠️ external monitoring      | ⚠️ external monitoring       | ⚠️ external monitoring                  | ⚠️ external monitoring        |

Traefik and Caddy provide strong metrics for Prometheus, OpenTelemetry, or Grafana-based stacks. BurrowGate's advantage is immediate local visibility and debugging, including the gateway host's resources and internet reachability, plus a structured administrative audit trail and durable alert delivery in its own dashboard. An external telemetry stack is typically the better choice for long-term, cross-service observability. See [Logging and audit trail](docs/LOGGING.md), [System monitoring](docs/SYSTEM_MONITORING.md), and [Notifications](docs/NOTIFICATIONS.md).

**Audit-control alignment:** BurrowGate's audit trail can contribute technical evidence toward [NIST SP 800-53](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) AU-2/AU-3/AU-6, [ISO/IEC 27001:2022](https://www.iso.org/standard/27001) Annex A 8.15/8.16, [SOC 2 Trust Services Criteria](https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022) monitoring and change-management controls, [PCI DSS 4.0.1](https://www.pcisecuritystandards.org/document_library/?class=pcidss&doc=pci_dss) Requirement 10, [HIPAA Security Rule](https://www.hhs.gov/hipaa/for-professionals/compliance-enforcement/audit/protocol-edited/index.html) §164.312(b), and [GDPR](https://eur-lex.europa.eu/eli/reg/2016/679/oj) Articles 5(2) and 32. This is not a claim that BurrowGate or a deployment is certified, attested, or compliant. Each framework requires additional technical controls, policies, operational evidence, scope definition, and, where applicable, independent assessment.

### Availability & Ecosystem

|                                                | BurrowGate                                                                                          | Traefik                                       | Nginx Proxy Manager                          | Caddy                                    | Nginx                             | Apache                        |
| ---------------------------------------------- | --------------------------------------------------------------------------------------------------- | --------------------------------------------- | -------------------------------------------- | ---------------------------------------- | --------------------------------- | ----------------------------- |
| Multi-instance config replication and failover | ✅ leader/follower replication and majority election (experimental), external front-end LB required | ⚠️ external orchestrator/LB and shared config | ⚠️ external DB/storage/LB, no native cluster | ⚠️ external config automation/storage/LB | ⚠️ external automation/LB         | ⚠️ external automation/LB     |
| Maturity & community                           | ⚠️ new v1.x project, small community                                                                | ✅ mature, broad cloud-native adoption        | ✅ mature, large homelab community           | ✅ mature                                | ✅ long-established               | ✅ long-established           |
| Extension ecosystem                            | ⚠️ provider interface, no loadable general plugin system                                            | ✅ middleware/plugin catalog                  | ⚠️ nginx custom configuration                | ✅ module ecosystem                      | ✅ extensive module ecosystem     | ✅ extensive module ecosystem |
| License                                        | EUPL-1.2                                                                                            | MIT                                           | MIT                                          | Apache-2.0                               | 2-clause BSD (Plus is commercial) | Apache-2.0                    |

This is the central trade-off: BurrowGate is the youngest project here, with the smallest community and a narrower extension story. Its experimental HA integrates configuration and identity-state replication plus failover elections, but deployments still need a load balancer in front and should be tested carefully. See [High Availability](docs/HIGH_AVAILABILITY.md).

### Which one should you use?

- **Reach for BurrowGate** if you want one dashboard-managed gateway that terminates TLS, applies integrated request and network protections, gates access behind logins with 2FA, load-balances origins, limits transfer speed per visitor, reaches origins at home through its own tunnel, exposes the complete control surface through a permission-scoped JSON API, and shows you what happened without assembling several companion services.
- **Reach for Traefik** if you're running Kubernetes or a large, fast-changing Docker fleet and want routing to auto-discover services from labels/CRDs, since its dynamic-configuration model is more mature for that specific job.
- **Reach for Nginx Proxy Manager** if you want a focused GUI for common homelab proxy hosts, certificates, access lists, and TCP/UDP forwarding.
- **Reach for Caddy** if you want automatic HTTPS, a concise configuration, and a highly capable general-purpose web server without an integrated management dashboard.
- **Reach for Nginx or Apache directly** if you value long operational histories, exact low-level control, or a mature module the others don't provide, and you're comfortable integrating authentication, protection, and monitoring separately when needed.

## Quick Start

Requirements:

- A Linux VPS with Docker and Docker Compose
- Public TCP ports 80 and 443
- A domain pointing to the VPS for trusted TLS certificates

Create a directory for BurrowGate and download only the Compose file:

```bash
mkdir burrowgate && cd burrowgate
curl -fsSLO https://raw.githubusercontent.com/Rabbit-Company/BurrowGate/main/docker-compose.yml
```

Alternatively, create a `docker-compose.yml` file and copy the following content into it:

```yaml
services:
  burrowgate:
    image: rabbitcompany/burrowgate:latest
    container_name: burrowgate
    restart: unless-stopped
    init: true
    network_mode: host
    env_file:
      - path: .env
        required: false
    cap_add:
      - NET_BIND_SERVICE
      - NET_ADMIN
    volumes:
      - ./data:/app/data
    healthcheck:
      test: ["CMD", "bun", "-e", "const response = await fetch('http://127.0.0.1/_burrowgate/health'); if (!response.ok) process.exit(1)"]
      interval: 30s
      timeout: 5s
      start_period: 20s
      retries: 3

  geoipupdate:
    image: ghcr.io/maxmind/geoipupdate
    container_name: geoipupdate
    restart: unless-stopped
    profiles: ["geoip"]
    environment:
      GEOIPUPDATE_ACCOUNT_ID: "${MAXMIND_ACCOUNT_ID:-}"
      GEOIPUPDATE_LICENSE_KEY: "${MAXMIND_LICENSE_KEY:-}"
      GEOIPUPDATE_EDITION_IDS: GeoLite2-Country GeoLite2-ASN
      GEOIPUPDATE_FREQUENCY: "${GEOIPUPDATE_FREQUENCY:-72}"
    volumes:
      - ./data/geoip:/usr/share/GeoIP

  crowdsec:
    image: crowdsecurity/crowdsec:latest
    container_name: crowdsec
    restart: unless-stopped
    profiles: ["crowdsec"]
    environment:
      COLLECTIONS: "${CROWDSEC_COLLECTIONS:-crowdsecurity/linux}"
      ENROLL_KEY: "${CROWDSEC_ENROLL_KEY:-}"
      ENROLL_INSTANCE_NAME: "${CROWDSEC_ENROLL_INSTANCE_NAME:-burrowgate}"
    ports:
      - "127.0.0.1:8080:8080"
      - "127.0.0.1:7422:7422"
    volumes:
      - ./data/crowdsec-engine/config:/etc/crowdsec
      - ./data/crowdsec-engine/data:/var/lib/crowdsec/data
    healthcheck:
      test: ["CMD", "cscli", "lapi", "status"]
      interval: 30s
      timeout: 10s
      start_period: 30s
      retries: 3
```

Start BurrowGate:

```bash
docker compose up -d
docker compose logs burrowgate
```

BurrowGate generates a dashboard password, encryption key, and temporary self-signed certificate on the first startup. Read the generated dashboard password with:

```bash
docker compose exec burrowgate cat /app/data/bootstrap-admin-password.txt
```

Open the dashboard:

```text
https://SERVER_IP/_burrowgate/admin
```

The browser will warn about the temporary certificate until a trusted certificate is uploaded or issued.

Create a site from the **Sites** tab:

```text
Name: Sonarr
Public host: sonarr.example.com
Origin URL: http://10.0.0.20:8989
```

Point `sonarr.example.com` to the VPS, open the site's TLS settings, and request a Let's Encrypt certificate.

For a runnable two-site authentication demonstration with a protected frontend, separate API, session assertions, backend introspection, caching, and logout, see [`examples/cross-site-auth`](examples/cross-site-auth/README.md).

## Docker Deployment

The default Compose configuration is production ready:

- `network_mode: host` runs BurrowGate directly on the host network, so it binds host ports 80 and 443 (or whatever `BG_HTTP_PORT`/`BG_HTTPS_PORT` are set to) with no Docker port mapping or NAT in between
- origins running on the same host are reachable at `localhost`/`127.0.0.1` with no extra Docker networking configuration
- runtime data is stored in the `./data` directory
- BurrowGate runs as the unprivileged `bun` user (UID and GID 1000). The container starts as root only to hand the data directory to that user, then drops to it before BurrowGate starts. Set `PUID` and `PGID` to run it under other IDs, for example those of the host user that owns `./data`
- `NET_BIND_SERVICE` is added for low-port binding, and `NET_ADMIN` for the optional local-nftables Firewall Sync provider (see [`docs/FIREWALL_SYNC.md`](docs/FIREWALL_SYNC.md)). File capabilities (`setcap`) in the image give the first one to the `bun` binary and the second one to the `nft` binary only, so the BurrowGate process itself cannot change the host network
- the image installs its dependencies from `bun.lock` with `--frozen-lockfile`, so a build always gets the versions that were tested

Host networking only works on Linux Docker hosts (the only supported deployment target) and gives the container full access to the host's network interfaces, so firewall the host as if BurrowGate's configured ports were running outside of Docker.

On the first start after an upgrade from 1.60 or older, the files in `./data` change owner to UID 1000, or to `PUID` and `PGID` when they are set. The `crowdsec-engine` and `geoip` folders inside `./data` belong to other containers and keep their owner. The owner is corrected again whenever those values change. Files that BurrowGate reads from other mounted folders, such as a static site folder, must be readable by that user. Set `PUID=0` to keep the old behaviour and run BurrowGate as root inside the container.

Two hardened setups behave differently. With `security_opt: no-new-privileges` BurrowGate still binds ports 80 and 443 as the `bun` user, but the `nft` binary loses its capability, so the local-nftables Firewall Sync provider needs `PUID=0`. With `cap_drop: ALL` the container is not allowed to switch users, so BurrowGate keeps running as root with only the capabilities you add back and says so in the log.

An `.env` file is optional. Copy the example file only when overriding defaults:

```bash
cp .env.example .env
nano .env
docker compose up -d --build --force-recreate
```

## High Availability (Experimental)

Several BurrowGate servers can run as one cluster behind a load balancer. Sites, sessions, certificates and bans are the same on every server, and the servers talk to each other over TLS 1.3 with pinned certificates. Each server proxies traffic from its own copy of the database, so requests keep flowing while the servers cannot reach each other. The cluster is built on [`@rabbit-company/cluster`](https://github.com/Rabbit-Company/Cluster-JS).

**This feature is experimental.** Its automated tests run real servers against each other, but it has not seen wide production use yet. Test it against your own setup before you rely on it and keep backups.

- **Leader and followers:** one server is the leader and saves every change. A change made through a follower is handed to the leader and is on the follower before the answer goes out
- **Automatic failover:** with three or more servers the others choose a new leader on their own when the old one is gone. Two servers rely on a manual take-over
- **Split-brain protection:** a new leader needs more than half of the servers behind it, and the follower of a two-server cluster never takes over by itself, so two servers never accept changes at the same time
- **No shared database:** every server keeps its own SQLite database, so no proxied request waits on the network and no single database can take the cluster down. A cluster needs SQLite. MySQL and PostgreSQL stay available for a server that runs on its own
- **Join codes and a Cluster dashboard tab:** add a server with a one-time join code, then move the lead, remove a server or watch the cluster from the same tab without a restart

A server that never joins a cluster runs on its own with none of this turned on. A cluster from version 1.58 or older is carried over by itself when you upgrade its replicas first and its primary last. See [`docs/HIGH_AVAILABILITY.md`](docs/HIGH_AVAILABILITY.md) for the setup, the load balancer health check, failover and upgrades.

## Upgrading

Pull the new image and recreate the container:

```bash
docker compose pull
docker compose down
docker compose up -d
```

The default Compose file tracks the `latest` tag, so `docker compose pull` always fetches the newest release. Runtime data, certificates, and the encryption key live in `./data` and are preserved across upgrades.

To upgrade deliberately instead of always tracking `latest`, pin the image to a specific version or major line:

```yaml
services:
  burrowgate:
    image: rabbitcompany/burrowgate:1.9.0 # exact version
    # image: rabbitcompany/burrowgate:1     # latest 1.x release
```

Check the [releases page](https://github.com/Rabbit-Company/BurrowGate/releases) for what changed before upgrading, especially across major versions.

## Update Notifications

BurrowGate checks GitHub Releases for a newer stable version every hour (`BG_UPDATE_CHECK_INTERVAL_HOURS`, default `1`) and shows the result beside the version number at the bottom of the dashboard sidebar: **Up to date**, or the newer version when one is found. Clicking it opens the release notes and a link to the release on GitHub. There is no automatic download or restart. Disable the check entirely with `BG_UPDATE_CHECK_ENABLED=false`, useful for air-gapped deployments. See [`docs/UPDATE_CHECKS.md`](docs/UPDATE_CHECKS.md).

## Configuration

| Variable                                  | Default                              | Description                                                                                                                |
| ----------------------------------------- | ------------------------------------ | -------------------------------------------------------------------------------------------------------------------------- |
| `BG_ENV`                                  | `production`                         | Runtime environment                                                                                                        |
| `BG_HOST`                                 | `0.0.0.0`                            | Listener address                                                                                                           |
| `BG_HTTP_ENABLED`                         | `true`                               | Enable the HTTP listener                                                                                                   |
| `BG_HTTP_PORT`                            | `80`                                 | Internal HTTP port                                                                                                         |
| `BG_HTTP_PUBLIC_PORT`                     | `80`                                 | Public HTTP port used in redirects and ACME validation                                                                     |
| `BG_HTTPS_ENABLED`                        | `true`                               | Enable the HTTPS listener                                                                                                  |
| `BG_HTTPS_PORT`                           | `443`                                | Internal HTTPS port                                                                                                        |
| `BG_HTTPS_PUBLIC_PORT`                    | `443`                                | Public HTTPS port used in redirects                                                                                        |
| `BG_TLS_LISTENER_DRAIN_TIMEOUT_MS`        | `5000`                               | Grace period before the previous HTTPS listener is force-closed after a certificate reload                                 |
| `BG_HTTP_PROXY_PROTOCOL`                  | `false`                              | Accept incoming PROXY v1/v2 on the shared HTTP listener from trusted load balancers                                        |
| `BG_HTTPS_PROXY_PROTOCOL`                 | `false`                              | Accept incoming PROXY v1/v2 before TLS on the shared HTTPS listener                                                        |
| `BG_PROXY_PROTOCOL_TRUSTED_CIDRS`         | empty                                | Load balancer IPs or CIDRs, separated by commas or whitespace. Required when enabled                                       |
| `BG_PROXY_PROTOCOL_ALLOW_DIRECT`          | `true`                               | Allow direct connections alongside incoming PROXY traffic on Sites and Streams                                             |
| `BG_HTTP2_ENABLED`                        | `false`                              | (Experimental) Serve HTTP/2 over the same HTTPS port/connection via TLS ALPN. See `docs/TLS.md`                            |
| `BG_HTTP3_ENABLED`                        | `false`                              | (Experimental) Add a UDP HTTP/3 listener next to HTTPS. See `docs/TLS.md`                                                  |
| `BG_ORIGIN_TIMEOUT_MS`                    | `30000`                              | Longest wait for an origin's response headers, and longest silence while it sends the body                                 |
| `BG_CLIENT_TIMEOUT_SECONDS`               | `20`                                 | Longest pause a client may take while sending a body or reading a response                                                 |
| `BG_CLIENT_MIN_RATE_BYTES_PER_SECOND`     | `500`                                | Slowest average rate a client may upload or read at before BurrowGate closes the connection                                |
| `DATABASE_URL`                            | `sqlite://./data/burrowgate.db`      | Bun.SQL database URL                                                                                                       |
| `BG_ADMIN_USERNAME`                       | `admin`                              | Dashboard username                                                                                                         |
| `BG_ADMIN_PASSWORD`                       | generated                            | Dashboard password                                                                                                         |
| `BG_ADMIN_ALLOWLIST_RESET`                | unset                                | Username whose allowed IP addresses are cleared at startup. See `docs/ALLOWED_IPS.md`                                      |
| `BG_ADMIN_HOSTS`                          | unset                                | Hostnames the dashboard and its API answer on. Unset means every hostname. See [Dashboard hostnames](#dashboard-hostnames) |
| `PUID`, `PGID`                            | `1000`                               | Docker image only. User and group ID BurrowGate runs as inside the container. `PUID=0` keeps it running as root            |
| `BG_COOKIE_SECURE`                        | `auto`                               | Use secure cookies on HTTPS and ordinary cookies on HTTP                                                                   |
| `BG_MASTER_KEY`                           | generated                            | Encrypts certificate and ACME private keys                                                                                 |
| `BG_FILE_LOGGING_ENABLED`                 | `false`                              | Store structured application logs in node-local daily text files                                                           |
| `BG_LOG_LEVEL`                            | `info`                               | Console and file threshold: error, warn, audit, info, http, debug, verbose, or silly                                       |
| `BG_LOG_DIRECTORY`                        | `./data/logs`                        | Directory for daily log files, compressed archives, and node-local logging settings                                        |
| `BG_LOG_COMPRESS_AFTER_DAYS`              | `1`                                  | Compress plain-text daily logs after this many calendar days                                                               |
| `BG_LOG_RETENTION_DAYS`                   | `30`                                 | Delete daily logs and compressed archives after this many calendar days                                                    |
| `BG_EVENT_RETENTION_DAYS`                 | `7`                                  | Default monitoring retention assigned to new sites and streams                                                             |
| `BG_BANDWIDTH_FLUSH_INTERVAL_MS`          | `10000`                              | Interval for flushing aggregated bandwidth counters to the database                                                        |
| `BG_BANDWIDTH_MAX_PENDING_KEYS`           | `50000`                              | Maximum exact in-memory site/IP/minute keys before new IPs use country overflow buckets                                    |
| `BG_HTTP_CACHE_MAX_ENTRIES`               | `2048`                               | Maximum static-asset cache entries held by one BurrowGate process                                                          |
| `BG_HTTP_CACHE_MAX_BYTES`                 | `268435456`                          | Maximum total in-memory static-asset cache size                                                                            |
| `BG_HTTP_CACHE_MAX_OBJECT_BYTES`          | `33554432`                           | Instance ceiling for one cacheable response body                                                                           |
| `BG_BODY_CAPTURE_MAX_BYTES_CEILING`       | `1048576`                            | Instance ceiling for one captured request or response body                                                                 |
| `BG_ACCESS_LOGIN_MAX_FAILURE_KEYS`        | `50000`                              | Maximum access-login failure keys retained in memory                                                                       |
| `BG_ACCESS_SESSION_ASSERTION_TTL_SECONDS` | `300`                                | Lifetime of short-lived assertions used for cross-site session introspection                                               |
| `BG_MAINTENANCE_INTERVAL_SECONDS`         | `3600`                               | Interval between GeoIP and certificate housekeeping runs                                                                   |
| `BG_MAINTENANCE_CLEANUP_INTERVAL_SECONDS` | `60`                                 | Interval between short incremental retention-cleanup runs                                                                  |
| `BG_MAINTENANCE_CLEANUP_BATCH_SIZE`       | `250`                                | Maximum rows removed by one cleanup write                                                                                  |
| `BG_MAINTENANCE_CLEANUP_PAUSE_MS`         | `25`                                 | Event-loop pause between cleanup writes                                                                                    |
| `BG_MAINTENANCE_CLEANUP_TIME_BUDGET_MS`   | `5000`                               | Maximum incremental-cleanup time per maintenance run                                                                       |
| `BG_PENDING_CHANGE_POLL_INTERVAL_SECONDS` | `15`                                 | Interval between checks for due scheduled Site/Stream changes                                                              |
| `BG_GEOIP_ENABLED`                        | `true`                               | Enable country-level GeoIP enrichment                                                                                      |
| `BG_GEOIP_DATABASE_PATH`                  | `./data/geoip/GeoLite2-Country.mmdb` | Local MaxMind database path                                                                                                |
| `BG_GEOIP_CACHE_ENTRIES`                  | `4096`                               | Maximum GeoIP/ASN reader cache entries                                                                                     |
| `BG_GEOIP_RETRY_SECONDS`                  | `30`                                 | Retry interval when a MMDB file is not available yet                                                                       |
| `BG_GEOIP_ASN_ENABLED`                    | same as `BG_GEOIP_ENABLED`           | Enable ASN enrichment                                                                                                      |
| `BG_GEOIP_ASN_DATABASE_PATH`              | `./data/geoip/GeoLite2-ASN.mmdb`     | Local MaxMind ASN database path                                                                                            |
| `BG_OPENMETRICS_ENABLED`                  | `false`                              | Expose `/_burrowgate/metrics` for Prometheus-compatible scraping                                                           |
| `BG_OPENMETRICS_TOKEN`                    | empty                                | Optional bearer token protecting the OpenMetrics endpoint                                                                  |
| `BG_UPDATE_CHECK_ENABLED`                 | `true`                               | Check GitHub Releases for a newer version and show a dashboard badge                                                       |
| `BG_UPDATE_CHECK_INTERVAL_HOURS`          | `1`                                  | How often to check for a newer version                                                                                     |
| `BG_DEFAULT_POW_DIFFICULTY`               | `18`                                 | Default SHA-256 challenge difficulty                                                                                       |
| `BG_WEBSOCKET_ENABLED`                    | `true`                               | Enable WebSocket proxying                                                                                                  |
| `BG_WEBSOCKET_IDLE_TIMEOUT_SECONDS`       | `120`                                | WebSocket idle timeout from 10 to 960 seconds                                                                              |
| `BG_STREAM_IDLE_TIMEOUT_SECONDS`          | `300`                                | Idle timeout for established TCP streams                                                                                   |
| `BG_STREAM_UDP_PEER_IDLE_TIMEOUT_SECONDS` | `60`                                 | Inactivity interval used to close a synthetic UDP peer session                                                             |
| `BG_STREAM_MAX_BUFFERED_BYTES`            | `1048576`                            | Maximum queued TCP data per proxied connection                                                                             |
| `BG_STREAM_MAX_UDP_PEERS`                 | `10000`                              | Maximum tracked UDP peers per configured stream                                                                            |
| `BG_STREAM_MAX_PENDING_EVENTS`            | `100000`                             | Maximum queued Stream lifecycle events during a database outage                                                            |
| `BG_ACME_DIRECTORY_URL`                   | Let's Encrypt production             | ACME directory URL                                                                                                         |
| `BG_ACME_EMAIL`                           | empty                                | Default ACME contact email                                                                                                 |
| `BG_HA_PORT`                              | `7443`                               | Port the servers of a cluster use to talk to each other (see `docs/HIGH_AVAILABILITY.md`)                                  |
| `BG_HA_DISCONNECTED_READY_GRACE_SECONDS`  | `60`                                 | How long a follower stays "ready" behind the load balancer after it lost the leader                                        |
| `BG_TUNNEL_PORT`                          | `7844`                               | Port tunnel agents connect to over TCP and UDP (see `docs/TUNNELS.md`)                                                     |
| `BG_TUNNEL_POOL_SIZE`                     | `4`                                  | Spare connections each tunnel agent keeps open for the next visitor                                                        |
| `BG_TUNNEL_HISTORY_DAYS`                  | `30`                                 | How long tunnel traffic and link history is kept                                                                           |
| `BG_SITE_MIGRATION_MAX_BYTES`             | `134217728`                          | Largest encrypted site migration sent or received (see `docs/SITE_MIGRATION.md`)                                           |
| `BG_SITE_MIGRATION_MAX_EXPANDED_BYTES`    | `536870912`                          | Largest site migration accepted once decompressed (see `docs/SITE_MIGRATION.md`)                                           |

See [`.env.example`](.env.example) for every available setting.

### Dashboard hostnames

By default the dashboard at `/_burrowgate/admin` and its API answer on every hostname that reaches BurrowGate, including the hostnames of protected sites. Set `BG_ADMIN_HOSTS` to limit them to the hostnames you choose:

```env
BG_ADMIN_HOSTS=gateway.example.com,10.0.0.5
```

Separate several hostnames with commas or spaces. A port is not part of the match, so `gateway.example.com` also covers `gateway.example.com:8443`. Every other hostname answers `404` for the dashboard, its API and the monitoring API. Sign-in pages, challenges and the health check of protected sites are not affected.

Use a hostname that no site manager can point somewhere else. Only an administrator can give a listed hostname to a site, or give a site the hostname of another site on a different port. BurrowGate refuses to start when an entry is not a plain hostname. In a cluster, set the same value on every server. Check the value before you restart, because a wrong hostname hides the dashboard until the variable is corrected.

### Database URLs

```env
DATABASE_URL=sqlite://./data/burrowgate.db
DATABASE_URL=postgres://user:password@postgres:5432/burrowgate
DATABASE_URL=mysql://user:password@mysql:3306/burrowgate
```

Bun.SQL selects the database adapter from the URL.

## Sites

Each site contains:

- a public hostname and optional port
- an HTTP or HTTPS origin URL
- an enabled state
- a default access mode
- default IP and country actions
- a visitor session lifetime
- a traffic retention period
- a challenge policy
- a signing secret for origin verification headers
- TLS and force-HTTPS settings
- HTML or JSON error-response settings
- origin health-check interval, timeout, thresholds, and failure behavior (webhook notifications are configured separately, on the Notifications dashboard)
- a load-balancing algorithm, sticky affinity behavior, and an origin pool with per-origin priority, weight, drain state, and health-path override
- HTTP request/response header policies and request-size limits, with route-level overrides

The selected site is stored in the dashboard URL. Traffic, sessions, network rules, route policies, and actions are scoped to that site.

Changing the public hostname of a site with an active certificate rebuilds the HTTPS listener, which can be scheduled for a chosen time instead of applying immediately. See [`docs/SCHEDULED_CHANGES.md`](docs/SCHEDULED_CHANGES.md).

Editing a site exposes a permanent delete action protected by typed-name confirmation. Deletion removes the site's request and bandwidth history, sessions, access memberships and settings, challenges, route and network policies, origins, health history, notification events and deliveries, ACME challenges, TLS settings, certificate, and certificate events in one transaction. Global access users and ACME accounts are preserved because they may be shared. A site cannot be deleted while its certificate is assigned to a TCP Stream or while certificate issuance is active.

Environment-based site seeding is disabled by default. It can be enabled for automated deployments:

```env
BG_SEED_DEFAULT_SITE=true
BG_DEFAULT_SITE_NAME=Sonarr
BG_DEFAULT_PUBLIC_HOST=sonarr.example.com
BG_DEFAULT_ORIGIN=http://10.0.0.20:8989
```

Environment settings only seed an empty database. Existing sites are managed from the dashboard.

## Site Templates and Export Files

A site can leave BurrowGate as a file in two ways.

A **site template** is a readable JSON file with the settings, route policies and rules of a site. It holds no hostname, origin address, certificate, key, secret or traffic history, so it is safe to publish next to the application it was made for. Choose **Template** in the site editor to download one. Choose **Import** in the **Sites** tab to create a site from a template, or **Template** in the editor of an existing site to apply one to it. A summary lists every setting that would weaken protection before anything changes, and challenges that need keys ask for your own. See [`docs/SITE_TEMPLATES.md`](docs/SITE_TEMPLATES.md).

An **export file** holds whole sites with their certificates, secrets and, if you want, their traffic history. It is encrypted with a passphrase and is meant as a backup or for moving sites between instances that cannot reach each other. Create one under **Migrations** with **Export sites** and read it in with **Import a file**. The import goes through the same review and confirmation with password and second factor as a direct migration. See [`docs/SITE_MIGRATION.md`](docs/SITE_MIGRATION.md).

## GeoIP Analytics

BurrowGate can store an ISO country code and an ASN (with organization name) with each request event, visitor session, and stream event. Bandwidth buckets keep the country code only. The dashboard renders an interactive SVG world map for request volume, newly created sessions, and client bandwidth by country, plus a "Top ASNs" list by network provider.

Lookups use local `GeoLite2-Country.mmdb` and `GeoLite2-ASN.mmdb` files. BurrowGate reuses one reader per database, keeps a bounded LRU cache for each, and stores only the two-letter country code, the ASN, and its organization name. It does not call an external GeoIP API for each request. Either database can be enabled independently. A missing or disabled ASN database just means ASN rules never match and no ASN data is recorded, without affecting country lookups.

The included optional Compose profile runs MaxMind's official database updater for both databases:

```env
MAXMIND_ACCOUNT_ID=123456
MAXMIND_LICENSE_KEY=replace-with-license-key
```

```bash
docker compose --profile geoip up -d --build
```

See [`docs/GEOIP.md`](docs/GEOIP.md).

Third-party map and data attribution is documented in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

## CrowdSec

BurrowGate can act as a CrowdSec remediation component, pulling decisions from a CrowdSec Local API in stream mode and enforcing them per site and per route. A `ban` returns 403. A `captcha` runs the site's own challenge chain, so a suspected visitor can still prove themselves instead of being dropped.

Optionally, requests can also be sent to CrowdSec's AppSec component, the CrowdSec WAF. That one inspects the live request rather than matching a known address, so it costs a round-trip and is off by default, opted into per site or per route.

TCP and UDP streams enforce the same decisions. A stream has no challenge, so a captcha decision there is either identified or blocked, and live connections are re-checked when a poll brings in decisions that newly cover them.

Decisions are held in memory and indexed so a lookup costs the same at half a million decisions as at ten thousand, and nothing on the request path waits on the Local API. They are kept by each server and never shared, so a follower keeps enforcing while the leader is unreachable.

An optional Compose profile runs a CrowdSec engine alongside BurrowGate, with its Local API bound to loopback:

```bash
docker compose --profile crowdsec up -d
docker compose exec crowdsec cscli bouncers add burrowgate
```

Paste the key into the dashboard's **CrowdSec** tab. Every site starts in monitor mode, so enabling the integration surfaces matches in Recent traffic without changing what any visitor experiences until you opt a site in.

See [`docs/CROWDSEC.md`](docs/CROWDSEC.md).

## Bandwidth Monitoring

The **Bandwidth** tab separates payload traffic between users and BurrowGate from traffic between BurrowGate and origin servers. It provides time-series charts, HTTP/WebSocket totals, the busiest client IPs, one-click site blocking, and client bandwidth by country. Counters are streamed without buffering bodies and persisted as efficient one-minute aggregates.

A site, a route or a stream can also have speed limits. They slow each visitor IP address, or all visitors together, down to a set download and upload speed and ban nobody.

See [`docs/BANDWIDTH.md`](docs/BANDWIDTH.md).

## Network Policies

Each site, and each route policy, can define a default IP action, a default country action, explicit IP or CIDR rules, explicit ASN rules, and explicit country rules. This supports blocklists, deny-by-default allowlists, and trusted clients that bypass browser verification, either site-wide or scoped to a single route, such as allowing one trusted IP on an API endpoint while blocking everyone else.

A route's network policy is checked first and takes precedence over the site's for requests matching that route. A route with nothing configured falls back to the site's policy:

1. Longest matching IP or CIDR rule
2. Explicit ASN rule
3. Explicit country rule
4. Default country action
5. Default IP action
6. Route policy access mode

There is no default ASN action, only explicit ASN allow/block/challenge/pass rules, falling through to country policy and the defaults when no ASN rule matches. Country and ASN policy each fail open independently when their respective GeoIP database is unavailable. IP rules and the default IP action continue to apply regardless.

See [`docs/NETWORK_POLICIES.md`](docs/NETWORK_POLICIES.md).

## Route Policies

Route policies can override a site's default behavior by path and HTTP method.

Available access modes:

- `inherit`: use the site default
- `challenge`: require the site or route challenge chain
- `bypass`: proxy without browser verification
- `block`: return HTTP 403 without contacting the origin

Example JSON API policy:

```text
Name: JSON API
Path: /api/**
Access mode: Bypass browser verification
Rate limiter: Sliding window
Maximum: 120
Window: 60000 ms
Identity: IP address
```

This allows non-browser API clients to work normally while BurrowGate applies request limits at the edge.

Rate limits can use the client IP, a verified BurrowGate session, or a selected application header. Counters can be shared across the policy or separated by path and method.

### Header policies and request limits

The site's **HTTP** tab can set or remove request headers before an origin request and response headers before the origin response is returned to the client. Route policies can add their own rules. A route rule for the same header takes precedence over the site rule. Connection framing, public-host forwarding, client-IP forwarding, and signed `X-BurrowGate-*` identity headers remain proxy-managed and cannot be overridden.

Each site can also limit request-body bytes, request-target bytes (path plus query string), and combined parsed request-header bytes. A value of `0` is unlimited. Route limits are blank when inherited and can use `0` to explicitly remove the site limit. BurrowGate rejects violations with `413`, `414`, or `431`, records a `request-limited` traffic event, and counts streamed request bodies so chunked uploads cannot bypass the configured maximum.

### Safe static-asset caching

Static caching is disabled by default and can be enabled from the site's **HTTP** tab, with per-route enable, disable, TTL, object-size, and extension overrides. Entries live only in bounded process memory and are isolated by site, route-policy version, URL query, and accepted encoding. Origin `max-age` or `s-maxage` can shorten the configured TTL.

BurrowGate only considers `GET` assets with an allowed extension. Authorization, application cookies, range and conditional requests, explicit refreshes, non-200 responses, HTML or JSON, `Set-Cookie`, attachments, `Content-Range`, unsafe `Vary`, and `private`, `no-store`, or `no-cache` responses bypass storage. These checks use the original origin headers, so a downstream header policy cannot turn a private response into a cacheable response. `HEAD` can reuse an existing cached `GET` without storing a body.

Responses expose `X-BurrowGate-Cache: HIT`, `MISS`, or `BYPASS`. The dedicated **Cache** dashboard tab reports historical outcomes, hit ratio, origin requests avoided, top paths, runtime entries, memory, stores, evictions, expiry, and bytes served. Administrators can purge a site, a path prefix, one route policy, or every site. Site, route, and origin configuration changes purge affected entries automatically. Every applicable traffic event stores `hit`, `miss`, or `bypass` independently from its access decision, so a cache hit still remains classified as verified, authenticated, allowlisted, or unprotected traffic.

See [`docs/ROUTE_POLICIES.md`](docs/ROUTE_POLICIES.md).

### Body capture

Body capture is disabled by default and can be enabled from the site's **HTTP** tab, with per-route enable, disable, size, content-type, and expiration overrides. Request and response bodies are limited independently in bytes, filtered to a configurable content-type allow-list (text-based types only, e.g. `application/json`), and can be given an expiration so capture stops automatically without leaving it on indefinitely. An instance-wide byte ceiling caps every configured limit.

Compressed bodies (gzip, deflate, brotli, zstd) are decompressed only for the captured copy. The response forwarded to the client is always the original, untouched bytes. A captured body is stored unredacted, so avoid enabling it on routes that handle credentials or other sensitive data unless that's the intent.

Click any row in **Recent Traffic** to open its full detail, including the captured request and response bodies when present, with a truncation indicator when a body exceeded its configured limit.

See [`docs/BODY_CAPTURE.md`](docs/BODY_CAPTURE.md).

### Header capture

Header capture is disabled by default and can be enabled from the site's **HTTP** tab, with the same per-route enable, disable, and expiration overrides as body capture. `Authorization`, `Cookie`, and `Set-Cookie` are redacted by default (the header name is stored, the value isn't). This can be turned off, and an additional list of header names to redact can be configured, per site or per route.

See [`docs/HEADER_CAPTURE.md`](docs/HEADER_CAPTURE.md).

### CORS

CORS is disabled by default and can be enabled from the site's **HTTP** tab, with a per-route enable, disable, or inherit override. When enabled, BurrowGate answers cross-origin preflight (`OPTIONS`) requests directly. It skips the browser-verification challenge and access-list sign-in, since neither can complete during a preflight, and adds the matching `Access-Control-*` headers to real responses. A wildcard allowed origin cannot be combined with allowed credentials.

See [`docs/CORS.md`](docs/CORS.md).

### HSTS

HSTS is disabled by default and can be enabled from the site's **HTTP** tab. Unlike other HTTP policies it is site-only, since `Strict-Transport-Security` is a per-hostname browser directive rather than a per-path one. Once enabled, `Strict-Transport-Security` is added to every HTTPS response for that site, including cached, blocked, and error responses. Preload requires include-subdomains and a max age of at least one year.

See [`docs/HSTS.md`](docs/HSTS.md).

### Resend

Any row in **Recent Traffic** can be replayed from the **Resend** tab of its detail view with **manage** access to the site. Captured headers and body are editable before sending, a redacted header can be filled in or overridden, and a same-site redirect is followed automatically (up to 10 hops) so testing a "created, fetch the result here" endpoint doesn't need a second manual resend. A redirect to a different host is left unfollowed, and the full hop-by-hop chain is shown in the result either way. Resending anything other than `GET`/`HEAD` prompts for confirmation first.

See [`docs/RESEND.md`](docs/RESEND.md).

## Custom Error Responses

Each site can choose HTML or JSON for errors generated by BurrowGate. HTML mode provides an editable template with escaped placeholders and a reset-to-default action. JSON mode allows the administrator to select exactly which response fields are exposed.

Custom responses cover network blocks, route blocks, rate limits, verification-required API requests, origin failures, and WebSocket handshake failures. They do not replace successful origin responses. Configured HTTP header and cache policies can still adjust their headers.

## Origin Health Checks

Each site can probe a path such as `/health` with a direct `GET` request to every enabled origin in its pool. A response from 200 through 299 is healthy. Redirects, timeouts, connection errors, and other status codes are failures. Checks use a configurable interval (minimum 3 seconds), timeout, failure threshold, and recovery threshold. Individual origins can override the site health path.

Unhealthy origins are removed from normal selection while another usable origin exists. The default **Keep proxying and alert** behavior still attempts an origin if every health check is unhealthy. The optional maintenance behavior skips new HTTP and WebSocket origin connections when the complete pool is unhealthy and returns the site's custom error response with status `503`, `Retry-After`, and error code `origin_unhealthy`. Unknown and degraded states never activate maintenance mode.

Every health-check result also feeds a per-minute latency graph (minimum, average, and maximum response time, plus a timed-out-checks percentage) shown on the site's Health tab, so a transient network issue between BurrowGate and an origin is visible in the data rather than only inferred from state transitions.

## Notifications

A dedicated **Notifications** dashboard (separate from the Site and Stream editors) configures a webhook per site and per Stream, with per-event-type subscriptions: individual origin up/down, whole-pool up/down, the BurrowGate host's own internet connectivity going down or recovering, and IP auto-bans. Deliveries go out to ntfy, Slack, Discord, or a signed generic JSON webhook, retry durably in order (a slow-to-recover event never gets overtaken by a later one to the same destination), and are recorded in a paginated, filterable log regardless of whether delivery succeeded.

See [`docs/NOTIFICATIONS.md`](docs/NOTIFICATIONS.md).

## Firewall Sync

A dedicated **Firewall Sync** dashboard pushes BurrowGate's own IP block rules out to an external firewall, so blocked traffic is dropped before it costs this host bandwidth or CPU. Every 10 seconds (configurable) it aggregates active block rules across every site and stream, dedupes them, and reconciles the result against each enabled provider, capped to that provider's own entry limit with oldest-bans-first eviction. UniFi Controller, local nftables, OVH's per-IP edge firewall, AWS VPC Network ACLs, and Cloudflare IP lists are supported today.

Private/loopback ranges are never pushed, and an admin-managed whitelist adds another layer of protection against accidentally locking yourself out of the VPS. A provider cannot be enabled without at least one whitelist entry or an explicit acknowledgment of the risk.

See [`docs/FIREWALL_SYNC.md`](docs/FIREWALL_SYNC.md).

## Load Balancing

Every site keeps its original URL as the primary origin and can add more origins from the site editor. Available algorithms are priority failover, round robin, and smooth weighted round robin. Priority failover chooses the lowest healthy priority number, and weight controls proportional selection in weighted mode. An origin can be drained to keep existing sticky sessions while preventing new assignments.

With sticky affinity enabled, BurrowGate stores an origin ID on an existing visitor session. Requests without a valid session (including unprotected API calls) use a deterministic client-IP assignment without storing additional per-IP load-balancer state. If the assigned origin becomes unavailable, BurrowGate selects another origin and updates the session assignment. Safe `GET` and `HEAD` requests receive one connection-level failover retry. Non-idempotent requests are never replayed automatically.

Each origin can also optionally present a client certificate (mTLS) when BurrowGate connects to it over HTTPS, and/or trust a specific certificate for validating that origin's server identity. The two are independent, so an origin whose software can't verify client certificates still benefits from origin-certificate trust alone. Both are disabled by default. BurrowGate can generate either certificate for you: the client certificate's private key never leaves BurrowGate, while a generated origin certificate's private key is handed to you once (to install on the origin) and is never stored. Either can also be uploaded from your own PKI instead.

See [`docs/ERROR_RESPONSES.md`](docs/ERROR_RESPONSES.md) and [`docs/ORIGIN_MTLS.md`](docs/ORIGIN_MTLS.md).

## Static File Origins

Any origin (a site's primary origin or an additional one in its pool) can serve files straight from disk instead of proxying to a backend, so a plain static site or SPA doesn't need its own web server process. Folders are picked from a dashboard file browser confined to BurrowGate's static-sites directory (`BG_STATIC_ROOT_DIR`, created automatically on startup), never an arbitrary filesystem path.

Serving supports a configurable index file, optional SPA fallback (serves the index file for any unmatched path), clean URLs (`/report` resolves to `report.html` when there's no exact match), HTTP range requests for partial content, and conditional requests (`ETag`/`Last-Modified`, returning `304 Not Modified` when unchanged). Static and proxy origins can be mixed in the same load-balanced pool. Static origins are never health-checked (there's no backend to probe) and are always treated as available. Response headers still go through the site/route header policy and CORS/HSTS settings, and static responses are eligible for the same edge cache as proxied ones. BurrowGate doesn't set its own `Cache-Control` for static files, so caching stays fully under your control.

See [`docs/STATIC_SITES.md`](docs/STATIC_SITES.md).

## Access Lists

Each protected site can require a BurrowGate user login after the browser challenge. Users are global identities and can be linked to multiple sites without copying password hashes. Passwords are Argon2id-hashed, login attempts are rate limited, and password changes or disabling a user revoke their authenticated sessions.

Proxy authentication uses the existing HTTP-only BurrowGate session, so an application's `Authorization: Basic` or `Authorization: Bearer` header remains available to the origin. A BurrowGate API token of an access-list user is the one exception. It is removed before the request reaches the origin. An optional setting sends the authenticated username in client-spoof-resistant, HMAC-signed identity headers and browser-readable signed cookies. Passwords are never forwarded.

See [`docs/ACCESS_LISTS.md`](docs/ACCESS_LISTS.md), [`docs/TWO_FACTOR_AUTH.md`](docs/TWO_FACTOR_AUTH.md), [`docs/ALLOWED_IPS.md`](docs/ALLOWED_IPS.md), and the separate frontend/API flow in [`docs/CROSS_SITE_AUTH.md`](docs/CROSS_SITE_AUTH.md).

## Challenge Providers

A site or route stores an ordered challenge policy:

```json
[
	{
		"provider": "pow-sha256",
		"config": {
			"difficulty": 18
		}
	}
]
```

The challenge registry is designed to support additional providers such as CAPTCHA services without changing the proxy or session flow.

See [`docs/ADDING_CHALLENGES.md`](docs/ADDING_CHALLENGES.md).

## TLS Certificates

Each site supports:

- disabled TLS
- an uploaded certificate chain and private key
- automatic Let's Encrypt certificates

BurrowGate serves ACME HTTP-01 challenges directly from port 80 before redirects, route policies, IP rules, sessions, or browser challenges.

Private keys are encrypted with AES-256-GCM before they are stored in SQL. The encryption key is read from `BG_MASTER_KEY`, `BG_MASTER_KEY_FILE`, or the generated `data/master.key` file.

Back up the database and master key together. Losing the master key makes stored private keys unusable.

See [`docs/TLS.md`](docs/TLS.md).

## Tunnels

A tunnel reaches origins in a network that accepts no incoming connections. Run BurrowGate on a server with a public address, run the agent next to the services at home, and put a site's origin or a stream on the tunnel. The agent dials out, so the home router needs no open port and the home address stays private.

1. Allow TCP and UDP port `7844` on the BurrowGate server.
2. Open **Tunnels** in the dashboard, add a tunnel and copy its token.
3. Start the agent in the home network:

```sh
docker run -d --name burrowgate-agent --restart unless-stopped \
  --network host --no-healthcheck \
  -e BG_TUNNEL_TOKEN=bgt1_... \
  rabbitcompany/burrowgate:latest bun src/agent.ts
```

4. Choose the tunnel in the origin or stream form. The origin address is the one the agent sees, such as `http://127.0.0.1:8080`.

Traffic between BurrowGate and the agent always uses TLS 1.3 with a post-quantum key exchange. The cipher is AES-GCM, or ChaCha20-Poly1305 on machines without AES instructions. Each tunnel, origin and stream can have a speed limit in each direction, so a slow home line is not filled by one site. The Tunnels page has a speed test and shows live speed, traffic per site and stream, round trip time and UDP packet loss.

See [`docs/TUNNELS.md`](docs/TUNNELS.md).

## TCP and UDP Streams

Open the **Streams** dashboard from the switcher at the top of the control panel. Each stream has a name (used throughout the dashboard instead of a bare port number) and configures an incoming port, forward host and port, TCP and/or UDP, optional TCP TLS termination, an optional TCP origin health check, and its own monitoring-retention period.

The dashboard provides live TCP connections and UDP peers, connect/disconnect and error logs, client country and ASN, and payload totals grouped by IP, incoming port, and protocol. Because UDP has no transport connection lifecycle, BurrowGate opens a synthetic peer session on the first datagram and closes it after the configured inactivity timeout.

With the default `network_mode: host` Compose configuration, every stream port you create from the dashboard is immediately reachable on the host with no Compose changes or container restart. Firewall the host to only expose the ports you intend to publish.

Selecting a certificate terminates incoming TCP TLS and forwards decrypted bytes. Leaving the certificate empty performs raw TCP forwarding and therefore supports TLS passthrough. TLS/DTLS termination is not available for UDP.

Changing the incoming port, forward host/port, certificate, outgoing or incoming PROXY protocol settings, or a TCP/UDP toggle swaps the stream's listener. That can be scheduled for a chosen time instead of applying immediately, so it doesn't land in the middle of active connections. Every other stream setting still applies immediately. See [`docs/SCHEDULED_CHANGES.md`](docs/SCHEDULED_CHANGES.md).

Sites and TCP Streams can also accept incoming PROXY v1/v2 from a trusted load balancer, including before TLS termination. The forwarded client IP is used for logging, network policies, rate limits, and upstream forwarding. Direct HA/admin and health-check connections remain available by default. See [`docs/PROXY_PROTOCOL.md`](docs/PROXY_PROTOCOL.md) for load balancer configuration.

See [`docs/STREAMS.md`](docs/STREAMS.md).

## WebSocket Proxying

WebSocket upgrades pass through the same site, route, IP, bot, CrowdSec, network privacy, rate-limit, and session checks as normal HTTP requests.

Protocol mapping is automatic:

```text
http://origin.example.com  -> ws://origin.example.com
https://origin.example.com -> wss://origin.example.com
```

BurrowGate forwards application cookies, authentication headers, binary messages, text messages, and negotiated subprotocols. BurrowGate credentials are removed before the upstream handshake.

## Admin API, OpenAPI, monitoring API, and TRMNL

Any signed-in user can create a **Full access** token under **Account**, **API tokens**. It authenticates as that user against the normal dashboard API at `/_burrowgate/api/admin/...`, inheriting exactly the owner's role and site/stream permissions. It can perform the same reads and mutations that the owner can perform in the dashboard, without requiring a browser session or CSRF header.

An authenticated OpenAPI 3.2 document for the admin API is available from `GET /_burrowgate/api/admin/openapi.json`. Its server URL reflects the origin used to request the document, while its paths contain the complete `/_burrowgate/api/admin/...` routes, so it can be imported directly into API clients and code generators.

Administrators can also create **Read-only monitoring** tokens. These instance-wide credentials can only access aggregate site and system metrics through `GET /_burrowgate/api/v1/sites` and `GET /_burrowgate/api/v1/monitoring`, described by their own OpenAPI 3.2 document at `GET /_burrowgate/api/v1/openapi.json`. They cannot modify BurrowGate or read secrets, raw requests, or sessions. Token plaintext is shown once, only its SHA-256 hash is stored, and every token can be given an expiry or revoked individually. See [API tokens and OpenAPI](docs/API_TOKENS.md).

The [TRMNL recipe](trmnl/README.md) accepts an instance URL and monitoring token, with selectable traffic, blocked requests, bandwidth, cache, protection, latency, geography, and system views. It supports full screens and all three mashup sizes.

## Visitor Sessions and Protected-Application Tokens

After a successful challenge, BurrowGate creates a random opaque token and stores only its SHA-256 hash. Browsers receive an HTTP-only cookie.

These credentials authenticate visitors to a protected application. They are separate from the full-access and monitoring tokens created under **Account**, **API tokens**.

API clients can use:

```http
Authorization: Burrow <token>
```

or:

```http
X-Burrow-Token: <token>
```

Sessions can be monitored and revoked from the dashboard.

Each website's monitoring-retention setting also governs expired/revoked sessions, challenge-flow history, expired network rules, certificate activity, origin health transitions, and notification events and deliveries. Challenge step secrets and expired admin sessions are removed as soon as incremental maintenance reaches them. Cleanup runs in small round-robin batches with pauses and a per-run time budget so retention work does not create a large database-latency spike.

## Origin Verification

BurrowGate signs origin headers with the site's signing secret:

```http
X-BurrowGate-Verified: true
X-BurrowGate-Access-Mode: verified
X-BurrowGate-Session-Id: sess_...
X-BurrowGate-Client-Ip: 203.0.113.10
X-BurrowGate-Country: US
X-BurrowGate-Timestamp: 1785681000
X-BurrowGate-Signature: <HMAC-SHA256>
```

`X-BurrowGate-Country` is `XX` for private/local addresses and `ZZ` when GeoIP is disabled or the country cannot be resolved.

Origins should reject direct public traffic. Use a private network, firewall allowlist, WireGuard, or mutual TLS so requests cannot bypass BurrowGate.

### Reporting the origin's user

An origin with its own accounts can tell BurrowGate who made each request by adding two response headers:

```http
X-BurrowGate-Origin-User: ziga
X-BurrowGate-Origin-User-Signature: <HMAC-SHA256>
```

The signature uses the site's origin signing secret over the request's `X-BurrowGate-Signature` and the username:

```text
<x-burrowgate-signature>\n
<username>
```

It is tied to that one request, so it cannot be replayed onto another. BurrowGate records a correctly signed username on the request event, where it shows as **Origin user** in traffic details and can be searched. A missing or wrong signature is ignored. Both headers are always removed before the response reaches the client, and responses that carry them are never stored in the static cache. The username can be 1 to 255 characters without control characters.

`signOriginUser()` from `@rabbit-company/burrowgate-auth` builds both headers:

```ts
import { signOriginUser } from "@rabbit-company/burrowgate-auth";

const headers = await signOriginUser(request, process.env.BURROWGATE_ORIGIN_SECRET!, user.username);
if (headers) for (const [name, value] of Object.entries(headers)) response.headers.set(name, value);
```

## Monitoring

The dashboard includes:

- request volume, blocked requests, errors, and latency
- active, expired, and revoked sessions
- IP-rule activity and current rule state
- route-policy outcomes and configuration totals
- challenge-gated access lists with reusable users and signed upstream identity
- cross-site request and latency comparison
- an "All websites"/"All streams" option in the site and Stream selectors, combining statistics, graphs, and tables across every site or Stream a user can access
- interactive country map for requests and newly created sessions, plus a "Top ASNs" list by network provider
- server-side pagination, search, filters, and sorting
- exact From and To date-time selection shared by statistics, graphs, maps, traffic, and sessions, defaulting to the last 24 hours on load and on every site/Stream switch regardless of configured retention, so opening the dashboard never triggers a full-retention query
- drag-to-select time ranges directly on time-series graphs
- click-through detail on every Recent Traffic row, including captured request/response bodies and headers when enabled, with a Resend action to replay the request from the dashboard (see [Resend](#resend))
- origin and Stream health-check latency graphs (minimum, average, maximum, and timed-out-check percentage)
- a dedicated **Host** dashboard page for everything scoped to the machine rather than a single site or stream: live-updating CPU, memory, disk, and network usage tiles (refresh interval configurable down to 1 second) alongside historical minimum/average/maximum graphs, and internet connectivity latency pinging public DNS resolvers directly from the BurrowGate host to help distinguish an origin problem from a network problem, both with their own threshold-based webhook notifications (see [Notifications](#notifications) and [`docs/SYSTEM_MONITORING.md`](docs/SYSTEM_MONITORING.md)), and working correctly in both bare-metal and Docker deployments

BurrowGate automatically selects a suitable graph bucket size for the chosen interval and limits the result to roughly 120 points. Missing intervals are returned as zero values so graphs remain stable during quiet periods. Dragging across a time-series graph applies the highlighted interval to the full dashboard.

Operational metrics can also be exposed in OpenMetrics format for Prometheus or an OpenTelemetry Collector. The exporter covers request volume and latency, payload bytes, Stream events and active connections, listener health, origin health checks and notification delivery, connectivity ping checks, Stream origin health checks, host/container CPU/memory/disk/network usage, monitoring queues, persistence failures, retention cleanup, database availability, GeoIP and ASN database status, and process memory. It deliberately excludes paths, client IPs, countries, ASNs, sessions, and usernames from labels. See [`docs/OPENMETRICS.md`](docs/OPENMETRICS.md).

Managed request protection defaults to monitor mode and can be configured per site or overridden per route. Its dashboard separates clean, would-block, and blocked traffic and records versioned rule metadata without storing matching input values. See [`docs/MANAGED_PROTECTION.md`](docs/MANAGED_PROTECTION.md).

Traffic retention is configured per site from 1 to 365 days. Maintenance removes expired events automatically.

## Development

Install dependencies:

```bash
bun install
```

Start BurrowGate in watch mode:

```bash
bun run dev
```

Start the example origin server:

```bash
bun run origin
```

Run tests and TypeScript checks:

```bash
bun test
bun run typecheck
```

Format the code, or only check that it is formatted:

```bash
bun run format
bun run format:check
```

Regenerate the compressed world map assets after changing `public/world.svg`:

```bash
bun run build:map
```

The project uses `.editorconfig` and `.prettierrc.json` with tabs and a width of 2. YAML files use two spaces.

## Current Limitations

- ACME issues single-hostname certificates through HTTP-01 or DNS-01. Wildcard certificates such as `*.example.com` are not supported, even with DNS-01. You can still upload a wildcard certificate as a PEM.
- DNS-01 only works through RFC 2136 dynamic updates to a nameserver you run yourself. There is no built-in Cloudflare, Route53 or other cloud DNS API integration.
- Route rate-limit counters are stored in memory and reset when the process restarts.
- Multiple gateway nodes do not share rate-limit counters, even with [High Availability](docs/HIGH_AVAILABILITY.md) enabled, each node enforces rate limits against only the traffic it personally sees.
- Detailed request events are stored in SQL. Very high traffic deployments should use an external log store.

## License

BurrowGate is licensed under the European Union Public Licence v1.2 (EUPL-1.2). See [`LICENSE`](LICENSE).

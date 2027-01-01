# Site templates

A site template is a JSON file that holds how a site is set up: its settings, its route policies and its rules. It is meant to be shared, in the way people share a web server configuration for an application. The developer of an application sets up one site, downloads its template and publishes the file. Everyone who runs the same application imports it and gets the same route policies, limits and protection.

A template holds nothing that belongs to one installation. It has no hostname, no origin address, no certificate, no key, no secret and no traffic history.

To move or back up a whole site with its certificates, secrets and history, use an export file instead. See [Site migration](SITE_MIGRATION.md).

## What a template holds

| In the template                                                                                      | Left out                                                                                       |
| ---------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| Access mode, session length and the challenge chain                                                  | The public hostname and every ID                                                               |
| Route policies with paths, methods, access mode, rate limits and their own overrides                 | Origin addresses, load balancing, tunnels, the origin protocol and the address extraction mode |
| Request and response header rules, request limits, blocked form fields                               | Certificates, private keys and TLS settings                                                    |
| Static cache, CORS, HSTS, managed protection mode, excluded rules and ban durations                  | The origin signing secret                                                                      |
| Bandwidth limits and speed limits                                                                    | Keys and passwords of challenges, such as captcha keys                                         |
| WebSocket settings                                                                                   | Health alert webhooks and their secrets                                                        |
| Error responses and the verification page, including custom HTML, texts and content security sources | Login settings, SSO settings, access users and passkeys                                        |
| Health check path, interval, thresholds and failure mode                                             | Body capture and header capture settings                                                       |
| Bot settings, privacy network settings and CrowdSec settings                                         | Temporary rules and rules that BurrowGate added by itself, such as bans                        |
| Permanent country and ASN rules of the site and of each route policy                                 | Event retention                                                                                |
| Permanent IP rules that a person added, only when you ask for them                                   | Requests, bandwidth, sessions, latency and every other kind of history                         |

Header rules need a second look. A header that BurrowGate sets towards the origin can carry a credential, for example an `Authorization` header with a token. A header is left out of the template when its name suggests a credential, which covers names that contain `auth`, `token`, `secret`, `key`, `passw`, `credential`, `signature`, `session` or `cookie`. The download dialog lists every header it left out.

BurrowGate cannot know what a value means. A header with a harmless name, a rule reason or a piece of custom HTML is exported as you typed it. Read the file before you publish it.

## Download a template

1. Open **Web Proxy**, go to the **Sites** tab and choose **Edit** on the site.
2. Choose **Template** next to the title of the editor.
3. Add a description if you want to tell others what the template is for.
4. Leave **Include IP rules** off for a template you share. IP addresses can point to people and networks.
5. Choose **Download template**.

The file is named after the site and ends in `.burrowgate-template.json`. The dialog then lists what this site has that was left out.

Anyone who can view a site can download its template, because the file holds only what the dashboard already shows them.

## Create a site from a template

1. Open the **Sites** tab and choose **Import**.
2. Choose the template file. BurrowGate reads it and shows a summary. Nothing is created yet.
3. Read the summary, and the section **Read before you continue** in particular.
4. Enter a name, the public hostname and the origin URL of your own installation.
5. Enter your own keys for challenges that need them.
6. Choose **Create site**.

The new site gets its own IDs and its own origin signing secret, which is shown once. It starts serving only after all its route policies and rules are in place. If they cannot be written, the new site is removed again.

Only administrators can create a site, with or without a template.

## Apply a template to an existing site

1. Open the **Sites** tab, choose **Edit** on the site and then **Template**.
2. Choose the template file under **Apply a template**.
3. Read the summary. The line **On this site** shows how many route policies and rules would be added, updated and removed.
4. Choose **Apply template**.

Applying needs manage access to the site.

What stays as it is:

- The name, the hostname, the origins and their tunnels
- Certificates and TLS settings
- The origin signing secret, health alert webhooks, login settings, SSO settings and access users
- Body capture and header capture settings
- Temporary rules and automatic bans
- Headers whose name suggests a credential, unless the template sets the same header

What changes:

- Site settings in the file replace the current ones.
- A route policy in the file updates the route policy of the site that has the same path pattern and the same methods. It keeps its ID, so its rules stay attached.
- Every other route policy in the file is added.
- A rule in the file is added. When the site has a rule for the same country, AS number or address with another action, the rule from the file replaces it.

Nothing is removed unless you turn on **Remove what the template does not list**. With it, route policies that are not in the file are deleted, and so are permanent rules of a kind the file lists. A file without IP rules never removes IP rules.

Applying the same template twice adds nothing the second time, so a newer version of a template can be applied over an older one.

The site settings are saved first. The route policies and rules are then written in one database transaction. If that fails, the site settings are put back.

## Challenges that need keys

Some challenges work only with an account of your own, for example Turnstile, hCaptcha and reCAPTCHA. The password challenge needs a password. A template never holds these values, and values that someone put into a file by hand are ignored. Keys from another person would let that person decide who passes the challenge on your site.

The import dialog asks for the keys of each such challenge.

- When you enter them, the step is set up with your keys.
- When you leave them empty and the site already has keys for the same challenge, those are kept.
- Otherwise the step is left out, and the result says so. A site whose whole chain was left out uses the default proof of work challenge. A route policy whose whole chain was left out inherits the chain of the site.

## What the summary warns about

A template is a configuration from someone else. It can weaken the protection of a site as easily as it can strengthen it. BurrowGate checks the file with the same rules as a normal save, and the summary points out these settings:

- The site or a route policy lets every visitor through without a challenge.
- The default action for IP addresses or countries is `allow`.
- Rules with the action `allow` or `pass`, with the countries, AS numbers and addresses they match.
- Managed protection is switched off, or single rules of it are switched off.
- CORS is open to other websites, or allows credentials.
- Request or response headers are set or removed, with their names.
- Custom HTML for the error page or the verification page. It runs in the browsers of your visitors on your hostname.
- Additional content security sources for the verification page.

A template cannot be used while it has a setting that a normal save would refuse, names a challenge this BurrowGate does not have, or comes from a newer BurrowGate version. The summary gives the reason. When a template names a managed ruleset that is not installed, the default ruleset is used and the summary says so.

## File format

```json
{
	"format": "burrowgate-site-template",
	"version": 1,
	"burrowgateVersion": "1.60.0",
	"name": "Wiki",
	"description": "Wiki with a slower download route",
	"site": {
		"defaultAccessMode": "challenge",
		"sessionTtlSeconds": 86400,
		"challengePolicy": [{ "provider": "pow-sha256", "config": { "difficulty": 18 } }],
		"http": {
			"speedLimit": { "downloadMbps": 8, "uploadMbps": 2.5, "totalDownloadMbps": 40, "totalUploadMbps": 0 }
		}
	},
	"routes": [
		{
			"name": "Downloads",
			"pathPattern": "/downloads/*",
			"methods": ["GET"],
			"accessMode": "inherit",
			"rateLimit": { "enabled": true, "max": 30, "windowMs": 60000 },
			"http": { "speedLimit": { "downloadMbps": 2 } },
			"rules": { "country": [{ "country": "KP", "action": "block", "reason": "" }] }
		}
	],
	"rules": {
		"country": [],
		"asn": [{ "asn": 64500, "action": "challenge", "reason": "Hosting provider" }]
	}
}
```

The settings under `site` have the shape that `GET /_burrowgate/api/admin/sites` returns, and the entries under `routes` have the shape of `GET /_burrowgate/api/admin/route-policies`. A downloaded template lists every setting. The example above is shortened.

A file you write by hand may leave settings out. A setting that is missing keeps its current value when the template is applied, and gets its default on a new site. A file with only `routes` adds route policies and touches nothing else. A rule list that is missing is not touched either, which is different from an empty list when you remove what the template does not list.

`version` is the version of the format. `burrowgateVersion` is the BurrowGate version that wrote the file. A file from a newer BurrowGate version is refused, because it may hold settings this version would silently ignore.

## Limits

A template can be at most 4 MiB. It can hold 500 route policies and 5,000 rules in each list.

## API

| Request                                                  | Access          | What it does                                     |
| -------------------------------------------------------- | --------------- | ------------------------------------------------ |
| `GET /_burrowgate/api/admin/sites/{id}/template`         | View the site   | Returns the template and what was left out       |
| `POST /_burrowgate/api/admin/site-templates/review`      | Administrator   | Reviews a template for a new site                |
| `POST /_burrowgate/api/admin/site-templates`             | Administrator   | Creates a site from a template                   |
| `POST /_burrowgate/api/admin/sites/{id}/template/review` | Manage the site | Reviews what a template would change on the site |
| `POST /_burrowgate/api/admin/sites/{id}/template`        | Manage the site | Applies a template to the site                   |

The download takes the query parameters `ipRules=1` and `description`. The other requests take a JSON body with `template`, and optionally `keys` and `replace`. See the OpenAPI document at `/_burrowgate/api/admin/openapi.json` for the details.

Creating a site and applying a template are recorded in the admin audit log as `site_template.create` and `site_template.apply`.

## High availability

In a cluster, creating a site and applying a template are forwarded to the leader, like every other change. The result reaches the other servers in the usual way.

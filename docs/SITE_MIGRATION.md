# Site migration

Moves sites from one BurrowGate instance to another: for example from a rented server to one at home. A site arrives with the same configuration, the same IDs and, if you choose, its traffic history. It works without the two instances being in an HA cluster, and it never touches sites that already run on the receiving instance.

## What moves

| Moves                                                                                                     | Does not move                                                            |
| --------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| The site and its origins, TLS settings and certificates (with their private keys)                         | Administrator accounts, their permissions, API tokens and sessions       |
| Route policies and their IP, country and ASN rules                                                        | Visitors' access sessions and challenge progress: visitors sign in again |
| The site's IP, country and ASN rules, access settings, SSO settings and access-user assignments, passkeys | Pending scheduled changes and in-flight ACME challenges                  |
| The DNS providers and access users the site uses, when the receiving instance doesn't have them yet       | Origin health state: the receiving instance checks the origins itself    |
| Optionally: request events, bandwidth, origin latency and certificate events                              | Logs, system monitoring and notification history                         |

Secrets, such as certificate keys, webhook secrets, TSIG secrets and challenge keys, are decrypted on the sending instance and encrypted again with the receiving instance's master key. The two instances never need to share a master key.

## Moving a site

1. **On the receiving instance** open **Migrations** and choose **Create migration code**. Enter the address the sending instance can reach this one at. It must be `https://`. Plain `http://` is allowed only for loopback addresses. The code is shown once, is valid for 15 minutes and works for a single delivery.
2. **On the sending instance** open **Migrations**, choose **Send sites**, paste the code, select the sites and whether to include traffic history, and confirm with your password and a two-factor code. The sending instance encrypts the sites for the receiving one and delivers them. Nothing changes on the sending instance, and its sites keep serving.
3. The sending instance shows a **fingerprint**. Tell it to the administrator of the receiving instance.
4. **On the receiving instance** the sites appear under **Arrived from another BurrowGate**, with what they contain and anything that blocks the import. Check that the fingerprint matches, then choose **Review and import** and confirm with your password and a two-factor code. The sites start serving as soon as the import finishes.
5. Point DNS (or your port forward) at the receiving instance and check the sites.
6. Delete the sites from the sending instance once you no longer need them there.

An offer that nobody accepts within 24 hours is deleted. **Reject** deletes it straight away.

### Moving Bloggy, or any site with a local origin

Only BurrowGate's own data moves. If the origin moves too, for example an app with a SQLite database that you now run at home, move the app first and then edit the migrated site's origin URL on the receiving instance before you point DNS at it. Until then the receiving instance proxies to the origin URL the site had on the sending instance.

## Export to a file

A site can also leave as a file. Use it as a backup, or when the two instances cannot reach each other. The file holds exactly what a migration sends, so the table above applies to it as well.

1. **On the instance that has the sites** open **Migrations** and choose **Export sites**. Select the sites and whether to include traffic history.
2. Enter a passphrase of at least 12 characters, twice, and confirm with your password and a two-factor code.
3. Your browser saves a file that ends in `.bgsites`. The dialog shows its **fingerprint**. Nothing changes on this instance.
4. **On the other instance** open **Migrations**, choose **Import a file**, select the file and enter its passphrase.
5. The sites appear under **Arrived from another BurrowGate**, marked as coming from a file. From here on everything works as with sites that were sent. You review them, compare the fingerprint, and confirm the import with your password and a two-factor code.

The passphrase is the only key to the file. BurrowGate does not keep it, and nobody can open the file without it. Store the passphrase apart from the file.

An export file holds private keys, secrets and, with history, the IP addresses of your visitors. It is not meant to be shared. To give others the setup of a site without any of that, download a [site template](SITE_TEMPLATES.md).

A file can be imported on the instance it came from only after the sites were deleted there, because a site with the same ID or hostname blocks the import.

## Conflicts

The receiving instance refuses to import, and changes nothing, while any of these is true:

- A site here already has the same ID or the same public hostname.
- A row with the same ID already exists, for example because the site was migrated here before and then deleted only partly.
- An access user has the same username as a different account here, or the same ID with a different username.
- The sending instance runs a newer BurrowGate version. Upgrade the receiving instance first.

DNS providers and access users that already exist here with the same ID are kept as they are, and the migrated site uses them.

Conflicts are checked when the sites arrive and again immediately before the import. A failed attempt leaves the offer pending, so you can resolve the conflict and accept the same offer again.

## Security

Each step needs something an attacker would not have:

- **Creating a code and accepting sites** require a signed-in administrator on the receiving instance. **Sending** requires one on the sending instance. API tokens cannot do any of the three, and the admin page's CSRF protections apply.
- **Sending and accepting both ask again for the password and a second factor** (a TOTP code or a recovery code), even within a signed-in session. An administrator account without a second factor cannot migrate sites, and neither can an account that signs in only through SSO. Failed confirmations are throttled.
- **The code** carries the receiving instance's address, a fresh P-256 public key and a 256-bit secret. The sending instance encrypts the sites with a key agreed through ECDH with that public key, mixed through HKDF with the secret. It then encrypts them with AES-256-GCM, bound to the code's ID. Only the instance that created the code holds the matching private key, and it stores that key encrypted with its master key.
- **The delivery** is authenticated with an HMAC of the secret, which never itself travels with the delivery. It is checked before the body is read. A code works once, expires after 15 minutes, and is revoked after 5 deliveries with a wrong proof. The endpoint is also rate-limited.
- **What arrived** is checked before it is stored. Every row must belong to one of the sites being moved, and only the tables listed above are accepted: a bundle cannot carry an administrator account or change another site. Shared records are accepted only if a migrated site refers to them. The content of each site is checked as well. Its hostname must be a normalized public hostname. A proxied origin must use an `http://` or `https://` address. A static origin must point inside the receiving instance's static sites directory, and its index file must be a bare file name. Every IP rule must be a valid address or CIDR, and an ACME directory must use `https://`. A bundle that fails any of these is refused as a whole.
- **Until it is accepted**, the delivery is stored encrypted under the receiving instance's master key, in `BG_DATA_DIR/site-migrations` (mode 0600). It is deleted when the offer is accepted, rejected or expires.
- **An export file** is encrypted with AES-256-GCM. The key comes from the passphrase through scrypt (N = 2^17, r = 8, p = 1) with a random salt, so guessing passphrases is slow and costs 128 MiB of memory for each guess. The settings and the salt are part of what is authenticated, so a changed file or weaker settings make the decryption fail. Exporting asks for the password and a second factor, like sending. The file goes straight to your browser and is never written to the disk of the server. Reading a file in needs a signed-in administrator, and the import itself asks for the password and a second factor again. Only one file is exported or read at a time.
- **The fingerprint** is part of the hash of what was sent. Comparing it with the sending administrator shows that what you are about to import came from them.
- The import is one database transaction, so either all of a site's configuration arrives or none does. History is imported afterwards, in batches. If any history fails, the error is reported and the configuration stays in place.

Every step is recorded in the admin audit log on its instance: `site_migration.code.create`, `site_migration.code.revoke`, `site_migration.send`, `site_migration.accept`, `site_migration.reject`, `site_migration.export_file`, `site_migration.import_file`.

## High availability

Migrations are kept on the leader. On a follower, the Migrations page shows the codes and offers of the leader, and every action is forwarded to the leader. Imported configuration reaches the other servers like any other change. Imported traffic history stays on the leader, because every server keeps its own history.

Sending from a cluster is forwarded to the leader too, so the sites and their history come from the database of the leader.

Exporting to a file and reading a file in are forwarded to the leader in the same way.

## Limits

| Setting                                | Default     | Meaning                                                                |
| -------------------------------------- | ----------- | ---------------------------------------------------------------------- |
| `BG_SITE_MIGRATION_MAX_BYTES`          | `134217728` | Largest delivery, encrypted and compressed (128 MiB, also the maximum) |
| `BG_SITE_MIGRATION_MAX_EXPANDED_BYTES` | `536870912` | Largest delivery once decompressed (512 MiB, at most 1 GiB)            |

One delivery holds at most 50 sites. If the history makes a delivery too large, send the sites in smaller groups, or without history. History older than the receiving instance's retention (`BG_EVENT_RETENTION_DAYS` and related settings) is imported and then removed at the next cleanup.

A reverse proxy in front of the receiving instance must accept request bodies this large on `/_burrowgate/api/admin/site-migrations/incoming`.

An export file has the same size limit as a delivery, because it comes back as an upload. A reverse proxy in front of the instance that reads it must accept request bodies this large on `/_burrowgate/api/admin/site-migrations/import-file`.

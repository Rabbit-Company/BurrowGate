# Update notifications

BurrowGate periodically checks GitHub Releases for a newer version and surfaces it in the dashboard. It never downloads or installs anything itself.

## How it works

Once per interval, BurrowGate makes an unauthenticated `GET` request to `https://api.github.com/repos/Rabbit-Company/BurrowGate/releases/latest` and compares the release's tag against the running version. Draft and pre-release releases are ignored, so the check only ever surfaces a published stable release.

The result is shown beside the version number at the bottom of the dashboard sidebar, so it appears on every dashboard page:

- **Up to date** when the running version is the latest published release.
- **v1.2.3 available** when a newer release exists, with that release's version.
- **Releases**, a plain link to the releases page on GitHub, when no check has completed yet or the check is disabled.

Clicking **Up to date** or the available version opens a dialog with the release name, its notes, and a link to the release on GitHub. There is no in-app upgrade action. Upgrading is still the manual process described in [Upgrading](../README.md#upgrading).

The check result is cached in memory per BurrowGate process. It is not persisted to the database and resets on restart. The first check runs shortly after startup, then again every `BG_UPDATE_CHECK_INTERVAL_HOURS`.

## Configuration

- `BG_UPDATE_CHECK_ENABLED` (default `true`): set to `false` to disable the check entirely, e.g. for an air-gapped deployment with no outbound internet access.
- `BG_UPDATE_CHECK_INTERVAL_HOURS` (default `1`, range `1` to `168`): how often to re-check GitHub Releases.

## Privacy

The request to GitHub's API carries no site data, traffic data, or identifying information, only a generic `User-Agent` header, which is required by GitHub's API. Nothing about the deployment is reported anywhere.

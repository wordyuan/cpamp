<!-- ip-stats:start -->
# CPAMP · `ip-stats` fork

[简体中文](README_CN.md) · [Docker deployment and upgrades](#docker-deployment-and-upgrades) · [IP databases](#client-ip-location) · [Switch back to upstream](#client-ip-filtering-and-rollback) · [Upstream README](#upstream-readme)

> [!IMPORTANT]
> Use **`ghcr.io/wordyuan/cpamp:latest`** for this fork. The installation scripts, images and online demo in the upstream README below are for the upstream version.

## What this fork adds

Compared with the merged upstream `maint/1.14` branch, **New** marks a new page or tab and **Enhanced** marks changes to an existing page.

| Type | Where to find it | What you can do |
| --- | --- | --- |
| **New** | Usage Analytics → Client IP Analysis | Rank IPs by cost, review requests, tokens, models, locations and ISPs, and open the requests for an IP. |
| **New** | [Security Center](deploy/security-center/README.md) | Review security events and management audits separately. Group suspected forwarded requests before pagination, clear history by scope and optionally manage bans through Fail2ban. |
| **New** | [IP databases](#client-ip-location) | Choose official or custom data separately for IPv4 and IPv6. Upload XDB files, map fields, compare lookups and switch databases without restarting. |
| **Enhanced** | Request Monitor | Filter by client IP and view IP and session ID in separate columns. Live requests show the Fast flag and client and upstream protocols. |
| **Enhanced** | Credential Management | Edit weights in list or card view and check whether the current routing strategy uses them. |
| **Enhanced** | System → [Software updates](docs/update-check.md) | Check this fork or an upstream release channel. Changing the channel affects checks and notifications only. The deployed image stays the same. |

### Docker deployment and upgrades

Existing installations of this fork can keep their ports, keys and writable `/data` mount. If you use the [sample Compose file](docker-compose.manager.yml) or the upstream examples below, set `image` for **`cpa-manager-plus`** to `ghcr.io/wordyuan/cpamp:latest`. Keep the CPA gateway image unchanged.

<details>
<summary>Upgrade command, settings password and trusted proxy settings</summary>

This fork publishes images manually through [GitHub Actions](.github/workflows/docker-publish.yml). Once the image is published, run the command below from the deployment directory. If you use `-f`, specify the same Compose and override files as before.

```bash
docker compose up -d --pull always --no-build --no-deps cpa-manager-plus
```

- **Security Center** is off by default. Start in observation mode to review logs. Upgrading removes the old independent collection policy and preserves enabled log sources and history. Host bans require the [Fail2ban bridge](deploy/security-center/README.md).
- **Security settings password** is optional. The sample service already includes `CPAMP_SECURITY_CLEANUP_PASSWORD: "${CPAMP_SECURITY_CLEANUP_PASSWORD:-}"` under `environment`. Add that line to older Compose files if needed. Set the variable in the deployment directory’s `.env` and recreate the container to require a password when opening Security Center settings. Access lasts up to 8 hours in the same tab. Clearing history still requires preview and confirmation. Leave it unset or empty to skip the extra password prompt.
- **Trusted proxies** are configured separately. For Usage Analytics and Request Monitor, set `USAGE_TRUSTED_PROXY_IP` only for a single dedicated trusted proxy, using the peer IP seen by CPA. For management audits, [test the client IP](deploy/security-center/README.md#面板客户端-ip) in the CPAMP log source settings.

</details>

### Client IP location

Usage Analytics and Security Center share local [ip2region](https://github.com/lionsoul2014/ip2region) data. By default, the first line shows the location through the district and the second shows the ISP and AS organization. Hover or tap truncated text to read it in full. For rankings with more than eight IPs, Usage Analytics looks up only visible rows. Search still covers all IPs. Regional rankings group IPs by city. Lookups never send IPs to third parties or modify stored events. The location and ISP may refer to a proxy exit.

<details>
<summary>Official updates, custom XDB field mapping and storage</summary>

Open **IP databases** from the sidebar or client IP ranking. Under **IP location display**, choose geographic and network fields, a separator, layout, duplicate handling and truncation. The preview starts with sample data. Run a test lookup at the top of the page to preview that IP. When you map fields for the same file, the column list also shows values from the lookup. Saving applies the settings to both IP versions for all panel users. Preferences are stored in `ipregion/display.json` under the data directory. Test lookups and city rankings are unchanged.

Configure data sources and field mapping separately for IPv4 and IPv6.

- **Official** uses an installed snapshot and falls back to the bundled files if the snapshot is missing or invalid. **Check IP database** contacts the official GitHub repository on demand. **Update now** downloads only changed files. Keep the page open while the server verifies file sizes, Git object IDs and test lookups. Failed updates preserve the previous files. Active custom databases remain in use.
- **Custom** accepts one XDB file per upload, up to 512 MiB. Check the reverse proxy upload limit. Compare Official and Custom using the same public IP. When replacing a custom file, compare **Active** and **Pending** results. Review the raw fields and select **Save and apply**. No restart is required. Failed validation keeps the previous database active. Only inactive files can be deleted.

The progress bar shows bytes sent by the browser, the percentage sent and upload speed. At 100%, wait for server validation. The server allows five minutes to read the request body. To investigate slow uploads, look for `ip2region upload` in the server logs. Compare `receive` (transfer, file writes and hashing), `sync_close` (file sync and close) and `validate_save` (test lookups and configuration save).

| Field layout | Column order, separated by `\|` |
| --- | --- |
| Standard · 5 fields | Country, province, city, ISP, country code |
| Legacy · 5 fields | Country, region, province, city, ISP |
| Extended · 6 fields | Country, province, city, district, town, ISP |
| ASN · 7 fields | Country, province, city, district, ISP, ASN, AS organization |
| ASN · 8 fields | Country, province, city, district, ISP, ASN, AS organization, company |

The preview defaults to Standard for five fields, Extended for six and the corresponding ASN preset for seven or eight. For other field counts or orders, choose **Custom mapping**. Number columns from 1, counting empty fields. Select at least one column and use each column only once. Test lookups can also show the town, two-letter country code, ASN, AS organization, company, currency, longitude and latitude.

The eight-field preset requires an eight-column upload sample. During lookup it treats a seven-column row as having an empty trailing company. Keep separators for empty intermediate columns to avoid shifting fields. By default, pages show locations through district level, ISP and AS organization. You can enable ASN and company in the display settings.

For `中国|华东|山东省|济南市|历下区|泉城路街道|117.1|36.7|中国联通`, map country to 1, province to 3, city to 4, district to 5, town to 6, longitude to 7, latitude to 8 and ISP to 9. Skip column 2 and leave country code and ASN unmapped.

Persist `ipregion/` in the data directory (default `/data/ipregion/` in Docker) for settings, uploads and official snapshots. Each IP version keeps the latest upload and retains the active file until the switch. Allow space for both files. If a custom database cannot be restored at startup, the service falls back to the official source and displays a warning.

Docker includes a bundled snapshot. For native deployments, point `CPAMP_IP2REGION_DIR` to a directory containing the official five-field `ip2region_v4.xdb` and `ip2region_v6.xdb` files. Missing databases leave public addresses of the affected IP version unknown. Local addresses remain identifiable.

</details>

### Client IP filtering and rollback

When downgrading to a release that supports custom databases but does not recognize `asn_8`, the affected IP version falls back to the official database at startup. The server logs a warning and the management page indicates the fallback. Without a usable official database, public IP locations for that version appear as unknown. Before downgrading, you can select the official source or a preset the older release supports.

> [!WARNING]
> **Run cleanup only when switching back to an upstream image.** Stop Manager Server, back up the data directory and use this fork’s image to remove the client IP index. With a trusted proxy, the index depends on a SQLite function provided by this fork. Upstream versions may fail to write events without it. Upgrading this fork or merging upstream code requires no cleanup.

<details>
<summary>Index behavior and rollback commands</summary>

After HTTP starts listening, the server builds a SQLite expression index using the same `USAGE_TRUSTED_PROXY_IP` rules as the request filters. Initial creation and changes to the trusted proxy, including removal, scan historical events and hold a write lock. This can delay collector startup. Unchanged configurations reuse the index. If creation fails, the server logs the error and filters still resolve addresses using the current configuration.

```bash
docker compose run --rm --no-deps cpa-manager-plus cleanup-derived --drop-client-ip-index --db-path /data/usage.sqlite
```

For native installs, run `cpa-manager-plus cleanup-derived --drop-client-ip-index --db-path <database-path>`. This option removes only this fork’s client IP index. Switch versions immediately after success. Restarting this fork recreates the index.

</details>

---

## Upstream README

The original CPAMP instructions follow. To deploy this fork, use [this fork’s image and upgrade steps](#docker-deployment-and-upgrades).

<!-- ip-stats:end -->

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="logo-white.svg">
  <img src="logo.svg" alt="CPAMP" width="480">
</picture>

# CPA Manager Plus

[![Release](https://img.shields.io/github/v/release/seakee/CPA-Manager-Plus?style=flat-square)](https://github.com/seakee/CPA-Manager-Plus/releases/latest)
[![License](https://img.shields.io/github/license/seakee/CPA-Manager-Plus?style=flat-square&color=blue)](https://github.com/seakee/CPA-Manager-Plus/blob/main/LICENSE)
[![Docker Pulls](https://img.shields.io/docker/pulls/seakee/cpa-manager-plus?style=flat-square)](https://hub.docker.com/r/seakee/cpa-manager-plus)
[![Stars](https://img.shields.io/github/stars/seakee/CPA-Manager-Plus?style=flat-square&label=stars)](https://github.com/seakee/CPA-Manager-Plus/stargazers)

A self-hosted CPA / CLIProxyAPI management panel and AI gateway observability dashboard for requests, usage, cost, quota, failures, and account health.

Operate providers, credentials, OAuth, plugins, and configuration while keeping persistent request history, cost analytics, and account automation in local storage.

[中文](README_CN.md) ｜ [Live Demo](https://cpamp-demo.seakee.dev/) ｜ [Documentation](https://cpamp-docs.seakee.dev/en/) ｜ [Homepage](https://cpamp.seakee.dev/) ｜ [Install](#quick-start)

</div>

> [!IMPORTANT]
> **1.x Maintenance Branch (`maint/1.14`) — CPAMP v2.0.0 Is Now Available:** This branch tracks the 1.x release line, which is now in a **90-day limited maintenance window through 2027-03-30**. Upstream CLIProxyAPI will remove `/v0/management` on **2027-01-01 00:00 UTC**, after which 1.x cannot manage newer CPA versions.
>
> See the [v1 → v2 Upgrade Guide](https://cpamp-docs.seakee.dev/en/operations/update.html) to migrate, or browse the [1.x Legacy Docs](https://cpamp-docs.seakee.dev/v1/en/).

> **Sponsor:** Interested in sponsoring CPAMP? [Become a sponsor](mailto:seakee23@gmail.com?subject=CPAMP%20Sponsorship) · [Telegram](https://t.me/cpa_mp)

## What Can CPAMP Help You Answer?

- **Why are requests failing?** Inspect failure rates, status codes, affected models/accounts, and redacted evidence in persistent request history.
- **Where is the cost going?** Break down tokens and estimated cost by model, provider, account, API key, project, channel, and time range.
- **Are accounts and quotas healthy?** Review credential state, quota windows, reset evidence, and controlled automation for Codex and xAI accounts.

## Screenshots

<table>
  <tr>
    <td align="center">
      <strong>Dashboard</strong><br>
      <img src="img/dashboard.png" alt="CPA CLIProxyAPI management and observability dashboard" width="420">
    </td>
    <td align="center">
      <strong>Request Monitoring</strong><br>
      <img src="img/monitoring.png" alt="CPA request monitoring and failure diagnosis dashboard" width="420">
    </td>
  </tr>
  <tr>
    <td align="center">
      <strong>Usage Analytics</strong><br>
      <img src="img/usage-analytics.png" alt="CPA usage and cost analytics by model and account" width="420">
    </td>
    <td align="center">
      <strong>Credential List</strong><br>
      <img src="img/credential-table.png" alt="CPA credential list with availability, usage, quota, and actions" width="420">
    </td>
  </tr>
  <tr>
    <td align="center">
      <strong>Credential Cards</strong><br>
      <img src="img/credential-card.png" alt="CPA credential cards with health, usage, quota, and actions" width="420">
    </td>
    <td align="center">
      <strong>Credential Detail</strong><br>
      <img src="img/credential-detail.png" alt="CPA credential detail with availability, quota, status, and request activity" width="420">
    </td>
  </tr>
  <tr>
    <td align="center">
      <strong>Credential Health Inspection</strong><br>
      <img src="img/credential-health.png" alt="CPA credential health inspection status, history, and results" width="420">
    </td>
    <td align="center">
      <strong>Credential Quota</strong><br>
      <img src="img/credential-quota.png" alt="CPA credential quota windows, usage, forecasts, and reset evidence" width="420">
    </td>
  </tr>
</table>

## Which Panel Should You Choose?

CPA / CLIProxyAPI can serve either the official Management Center or the CPAMP Lightweight Panel directly on `:8317`. The lightweight panel replaces the official UI without adding another service. Deploy CPAMP Full Mode when you also need persistent observability and long-running operations.

| Option                                                                                                       | Best for                                                    | Entry                                   |
| ------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------- | --------------------------------------- |
| Official [CLI Proxy API Management Center](https://github.com/router-for-me/Cli-Proxy-API-Management-Center) | Keeping the upstream UI maintained by the CPA project       | CPA `:8317/management.html`             |
| CPAMP Lightweight Panel                                                                                      | Replacing only the UI without another service or database   | CPA `:8317/management.html`             |
| CPAMP Full Mode                                                                                              | Request history, cost analytics, inspection, and automation | Manager Server `:18317/management.html` |

See [Choosing A CPA Panel](https://cpamp-docs.seakee.dev/en/guide/choosing-a-panel.html) for the comparison, or [install the CPAMP Lightweight Panel](https://cpamp-docs.seakee.dev/en/deployment/cpa-panel.html) directly in CPA.

## Core Capabilities

### CPA Gateway Management

- Manage CPA provider configurations, including Gemini, Codex, Claude, Vertex, xAI, Devin, Muse / Meta, and OpenAI-compatible providers.
- Maintain auth files, OAuth logins, API keys, model aliases, priorities, plugins, logs, and system settings. Muse / Meta supports Device Flow credentials separately from `meta-api-key` inference providers.
- Import official Sub2API OpenAI OAuth exports and split multiple accounts into separate CPA Codex auth files.

### Request Monitoring And Failure Diagnosis

- Persist requests from the CPA usage queue in local SQLite and search account, client API key, and realtime request views.
- Inspect status, latency, token, cache, trace, and redacted failure evidence without exposing raw failure bodies.
- Export or import request history as JSONL.
- Open the [Monitoring Demo](https://cpamp-demo.seakee.dev/#/demo/monitoring).

### Cost And Usage Analytics

- Break down calls, tokens, cost, latency, and failures by model, provider, account, credential, API key, project, channel, and time range.
- Track input, output, reasoning, cache, service tier, and long-context pricing semantics.
- Sync model prices from models.dev first, with LiteLLM and OpenRouter fallbacks plus local overrides for aliases or internal models.
- Open the [Usage Analytics Demo](https://cpamp-demo.seakee.dev/#/demo/usage-analytics).

### Account Health, Quota, And Automation

- Inspect Codex and xAI accounts locally or on a Manager Server schedule.
- Read quota windows, reset evidence, credential state, workspace state, and provider-specific health signals when available.
- Apply controlled quota cooldowns and route credential failures into an account action queue for review and recovery.
- Open the unified [Accounts Demo](https://cpamp-demo.seakee.dev/#/demo/accounts).

### Production Operations

- Run CPAMP Full Mode as one Docker container or a native Linux, macOS, or Windows package for amd64/arm64; the full stack can run alongside CPA.
- Keep request history, Manager configuration, automation state, and model prices in local files with no account registration or telemetry SDK.
- Back up SQLite files together with `data.key` to preserve encrypted CPA Management Keys.
- If you harden the runtime with a read-only root filesystem or a non-root user, give SQLite a writable temporary directory and a writable database file; see [Read-Only Root Filesystem](https://cpamp-docs.seakee.dev/en/deployment/docker.html).

Want to preview the interface first? Open the [Live Demo](https://cpamp-demo.seakee.dev/). The demo uses fictional data only. It is not a deployment or runtime mode and cannot connect to, manage, or monitor a real CPA instance.

CPAMP manages and observes traffic through CPA / CLIProxyAPI. It is not a replacement proxy and does not forward model traffic by itself.

## Quick Start

### Installer

For a guided full-stack or CPAMP-only deployment:

```bash
curl -fsSLO https://raw.githubusercontent.com/seakee/CPA-Manager-Plus/main/bin/install-cpamp.sh
bash install-cpamp.sh
```

Preview without deploying:

```bash
CPAMP_DRY_RUN=1 bash install-cpamp.sh
```

See [One-Click Installer](https://cpamp-docs.seakee.dev/en/deployment/installer.html) for upgrade, repair, and admin-key recovery behavior.

### CPA + CPAMP Together

```yaml
services:
  cli-proxy-api:
    image: eceasy/cli-proxy-api:latest
    restart: unless-stopped
    ports:
      - '8317:8317'
    volumes:
      - cpa-data:/app/data

  cpa-manager-plus:
    image: seakee/cpa-manager-plus:latest
    restart: unless-stopped
    ports:
      - '18317:18317'
    volumes:
      - cpa-manager-plus-data:/data

volumes:
  cpa-data:
  cpa-manager-plus-data:
```

```bash
docker compose up -d
```

Open `http://<host>:18317/management.html`, retrieve the CPAMP Admin Key from the Manager Server log, then enter the CPA URL and CPA Management Key during setup.

### CPAMP Only

If CPA is already running:

```bash
docker run -d \
  --name cpa-manager-plus \
  --restart unless-stopped \
  -p 18317:18317 \
  -v cpa-manager-plus-data:/data \
  seakee/cpa-manager-plus:latest
```

Recommended CPA version: `v7.3.4+`. The HTTP usage queue needs `v6.10.8+`.

## Documentation

| Task                                                      | Guide                                                                                                                                                                                                                                                                      |
| --------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Choose the right panel and deployment mode                | [Choosing A CPA Panel](https://cpamp-docs.seakee.dev/en/guide/choosing-a-panel.html)                                                                                                                                                                      |
| Replace the official UI without deploying another service | [CPAMP Lightweight Panel](https://cpamp-docs.seakee.dev/en/deployment/cpa-panel.html)                                                                                                                                                                     |
| Install and complete first setup                          | [Getting Started](https://cpamp-docs.seakee.dev/en/guide/getting-started.html)                                                                                                                                                                            |
| Understand supported features and modes                   | [Capability Matrix](https://cpamp-docs.seakee.dev/en/reference/capability-matrix.html)                                                                                                                                                                    |
| Understand runtime ports, keys, and request flow          | [Runtime Model](https://cpamp-docs.seakee.dev/en/guide/runtime-model.html)                                                                                                                                                                                |
| Configure providers, credentials, quota, and plugins      | [AI Providers](https://cpamp-docs.seakee.dev/en/manual/ai-providers.html), [Accounts](https://cpamp-docs.seakee.dev/en/manual/accounts.html), [Plugin Management](https://cpamp-docs.seakee.dev/en/manual/plugins.html) |
| Operate Manager Server, backups, upgrades, and migrations | [Manager Server Guide](https://cpamp-docs.seakee.dev/en/operations/manager-server.html)                                                                                                                                                                   |
| Back up data or recover a lost admin key                  | [Backup And Restore](https://cpamp-docs.seakee.dev/en/operations/backup.html), [Reset Admin Key](https://cpamp-docs.seakee.dev/en/operations/reset-admin-key.html)                                                                       |
| Migrate from the legacy CPA-Manager                       | [Migration From CPA-Manager](https://cpamp-docs.seakee.dev/en/migration/from-cpa-manager.html)                                                                                                                                                            |
| Diagnose empty monitoring or queue problems               | [Troubleshooting](https://cpamp-docs.seakee.dev/en/troubleshooting/request-monitoring.html)                                                                                                                                                               |

## Data, Privacy, And Security

- CPAMP does not phone home, include analytics SDKs, or require account registration.
- External calls are limited to the CPA gateway and integrations you explicitly configure or trigger, such as OAuth, provider checks, plugin releases, and model price sync.
- Request history, configuration, model prices, inspection history, and automation state stay in local files.
- CPA Management Keys are encrypted before SQLite persistence; backups require the SQLite files and `data.key`.
- Normal APIs and JSONL exports expose redacted failure summaries, never raw failure bodies or stored raw JSON.
- CPAMP is intended for traffic and credentials you are authorized to operate.
- Suspect a security vulnerability? [Report it privately](https://github.com/seakee/CPA-Manager-Plus/security/advisories/new) and follow the [Security Policy](SECURITY.md); do not disclose unpatched exploit details in public Issues.

## Development

```bash
npm install
npm run dev
npm run type-check
npm run lint
npm run test
npm run build
```

The documentation site lives in
[`cpamp-hq/docs`](https://github.com/cpamp-hq/docs) (1.x → `main`, v2 → `next`);
build it there with `npm install && npm run docs:build`.

Manager Server:

```bash
cd apps/manager-server
go test ./...
go test -race ./...
go vet ./...
go run ./cmd/cpa-manager-plus
```

Build the Docker stack locally:

```bash
docker compose -f docker-compose.manager.yml up --build
```

## Release

- `npm run build` creates a single-file `apps/web/dist/index.html`.
- `bin/release/package-native.sh` embeds the panel into native packages.
- Create release notes through `release/<version> -> dev -> main`, then push a
  strict `vX.Y.Z` or prerelease tag from the verified `main` promotion merge.
- `npm run release:validate -- --tag <tag> --content-only` checks the three
  required release files before a tag is created.
- `.github/workflows/release.yml` offers a `workflow_dispatch` dry-run from
  `main`; it validates and builds without publishing a GitHub Release,
  container image, or Telegram message.
- Release assets include `management.html`, native packages, and Docker images for `linux/amd64` and `linux/arm64`.
- Release publishing is serialized and has no automatic commit-log fallback;
  missing or mismatched notes fail closed. See [`docs/release.md`](docs/release.md)
  for recovery and required repository protections.

## Acknowledgements

- Thanks to [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) and the official [CLI Proxy API Management Center](https://github.com/router-for-me/Cli-Proxy-API-Management-Center) for the runtime and WebUI foundation.
- Thanks to the [Linux.do](https://linux.do/) community for project promotion and feedback.

## More Projects

<table>
  <tr>
    <td width="204" align="center" valign="middle">
      <a href="https://github.com/seakee/MaskRail">
        <picture>
          <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/seakee/MaskRail/main/assets/readme/maskrail-logo-dark.svg">
          <img src="https://raw.githubusercontent.com/seakee/MaskRail/main/assets/readme/maskrail-logo.svg" alt="MaskRail" width="164">
        </picture>
      </a>
    </td>
    <td valign="middle">
      <p><strong><a href="https://github.com/seakee/MaskRail">MaskRail</a></strong> · <code>AGPL-3.0</code> · <a href="https://github.com/seakee/MaskRail">GitHub</a> · <a href="https://www.maskrail.com/">Website</a> · <a href="https://doc.maskrail.com/">Docs</a></p>
      <p>Local-first privacy &amp; secret redaction toolkit for logs, configs, W3C HAR traces, screenshots, and PDFs — 0 uploads, 20 built-in rule packs / 116 rules, Web / CLI / MCP. Pair <strong>CPAMP</strong> with <strong>MaskRail</strong> to locally sanitize logs, configs, and screenshots before sharing issues or prompting AI.</p>
    </td>
  </tr>
</table>

## License

[MIT](https://github.com/seakee/CPA-Manager-Plus/blob/main/LICENSE) — Copyright 2026 Seakee.

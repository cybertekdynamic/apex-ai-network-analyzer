# Apex AI Network Analyzer — Application Guide

This guide covers deploying, configuring, operating, and integrating Apex AI Network Analyzer. It describes the application as shipped in this repository; firewall permissions, network reachability, and model quality still depend on your environment.

For upgrade-specific migration precautions and database compatibility, also see [UPGRADE.md](./UPGRADE.md).

## 1. What the application does

Apex collects syslog over UDP, stores normalized events and findings in SQLite, enriches events with local asset and optional offline intelligence, and can ask a local Ollama model to triage them. A FastAPI service exposes the single-page dashboard and JSON API.

```text
OPNsense / servers / containers / switches
          │ syslog over UDP
          ▼
  FastAPI ingestion pipeline ───► SQLite database (WAL)
          │                              │
          ├── parser, category, dedup     ├── dashboard and API
          ├── optional enrichment         ├── incident correlation
          └── triage queue ───► Ollama   └── reports and retention
                                      │
                               optional firewall /
                               notification actions
```

The project intentionally remains a single application service. SQLite is the system of record. Ollama is optional for collection and dashboard availability but is required for model-based triage, natural-language log search, chat, and AI-authored digests.

### Supported inputs and event categories

The parser recognizes RFC 3164 syslog, RFC 5424 syslog, OPNsense `filterlog`, Suricata EVE JSON, and unstructured/raw messages. Unknown or partially malformed messages still use the raw fallback.

| Category | Domain | Typical events | Can be eligible for firewall blocking? |
| --- | --- | --- | --- |
| `firewall_ids` | Network & Firewall | Filterlog, Suricata, firewall and packet-filter events | Yes, subject to all guardrails |
| `auth_access` | Network & Firewall | SSH, authentication failures, access events | Yes, subject to all guardrails |
| `host_system` | Servers & Apps | Kernel, storage, host and system health | No |
| `app_service` | Servers & Apps | Docker, web applications and services | No |
| `general` | Servers & Apps | Events without a more specific classification | No |

Classification uses parser format, application name, facility, message signatures, and configured source rules. A label override can change a future event's displayed category, but an authentication failure keeps its authentication category. A category is a triage and display classification, not proof that an event is malicious.

## 2. Deployment

### Requirements

- Docker Engine with Docker Compose, or an equivalent container runtime that supports the provided image.
- A persistent writable data directory mounted at `/app/data`.
- Network reachability from the container to the configured Ollama service if AI features are desired.
- Network reachability from log sources to the host's UDP syslog port.
- Optional: an OPNsense API account and alias, a notification endpoint, public feed URLs, or GeoIP database files.

The image uses Python 3.12 and installs the dependencies in `requirements.txt`. GeoIP, reverse DNS, and MAC-vendor libraries are optional at runtime; missing optional data or services should not prevent basic collection.

### Docker Compose quick start

From the project directory:

```powershell
New-Item -ItemType Directory -Force .\data | Out-Null
docker compose pull
docker compose up -d
docker compose ps
curl http://localhost:18420/healthz
```

The Compose file publishes:

| Host port | Container port | Protocol | Purpose |
| --- | --- | --- | --- |
| `18420` | `18420` | TCP | Dashboard and REST API |
| `15514` | `15514` | UDP | Syslog ingestion |

The database path defaults to `/app/data/alerts.db`. In Compose, `./data` is mounted there. The container runs as UID `99`, GID `100` (the common Unraid `nobody:users` mapping); ensure the mounted directory is writable by that identity. For a Linux host:

```sh
mkdir -p ./data
sudo chown 99:100 ./data
```

If you change a **host-side** published port, change the left side only. If you change the container listener port, keep the container-side mapping and the corresponding `APP_PORT` or `SYSLOG_PORT` environment variable in sync. `WEB_PORT` remains a higher-priority legacy override. For Unraid, use the [CA template](./unraid/apex-ai-network-analyzer.xml) and preserve the `/app/data` bind mount. See [README.md](./README.md) for first-time installation and local image builds.

### Connect Ollama

Set `OLLAMA_URL` to an address reachable **from inside the container**, and `OLLAMA_MODEL` to an installed model tag. The Compose default is:

```yaml
OLLAMA_URL: "http://host.docker.internal:11434"
OLLAMA_MODEL: "hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF:Q4_K_M"
```

Compose includes a `host.docker.internal:host-gateway` mapping for Linux and Unraid. Ensure Ollama is listening on an interface the container can reach; an Ollama process bound only to host loopback may not be reachable from Docker. Pull the model on the Ollama host using the appropriate Ollama command for your installation, then check the dashboard's Ollama status. Do not publish Ollama's API to untrusted networks.

Collection, browsing, and manual rule configuration can still be used while Ollama is offline. Automated triage waits for Ollama; queues are persisted and can resume after it returns.

### Configure syslog senders

Configure each sender to send syslog to the Docker host's reachable address, UDP, on the published syslog port (default `15514`). The receiver binds to all container interfaces. Confirm host and network firewalls allow inbound UDP and that the source has a route to the host.

Syslog over UDP is unencrypted and does not guarantee delivery. Use a trusted management network or a secure syslog relay/VPN when logs cross an untrusted segment. Avoid exposing the UDP port to the public Internet.

Use the dashboard's **Reporting system** and **Log format** filters to confirm events are arriving and being parsed. `/healthz` reports listener readiness and ingestion queue errors, but it does not prove that a particular sender is configured correctly.

### Time zone

Scheduled digest and maintenance use the container's local time zone. The published image and Compose default to `America/Chicago`. Set `TZ` in the Compose environment if you want another zone:

```yaml
TZ: "America/Chicago"
```

The app's stored event timestamps are UTC. A schedule uses the container's local wall-clock hour; daylight-saving transitions are governed by the selected time zone.

### Production network and access controls

The dashboard and REST API do **not** implement user authentication. Anyone able to reach them may view logs, change rules/settings, start manual actions, or request firewall operations. Do not expose port `18420` directly to an untrusted network. Place it on a trusted management LAN or behind a reverse proxy that enforces authentication and TLS. Restrict proxy access to trusted administrators, and do not let an untrusted client bypass the proxy and reach the container directly.

Syslog content can contain usernames, hostnames, IP addresses, URLs, and other operational or personal data. Protect the data volume and backups accordingly. Avoid putting credentials in Compose files committed to version control; prefer a protected deployment secret mechanism and the Settings & Rules drawer.

## 3. Persistent data and upgrades

### Data layout

| Location | Contents |
| --- | --- |
| `/app/data/alerts.db` | Main SQLite database, including logs, findings, settings, assets, rules, incidents, blocks and digests |
| `/app/data/alerts.db-wal`, `/app/data/alerts.db-shm` | SQLite write-ahead log support files while the database is running |
| `/app/data/geoip/` | Optional offline GeoIP `.mmdb` files |
| `/app/data/feeds/` | Optional local text/CIDR threat feeds (`.txt`, `.list`, `.cidr`) |
| `/app/data/threat_intel.json` | Compatible threat-feed cache file |
| `/app/data/learned_context.txt` | Locally distilled analyst/network context, if generated |
| `/app/data/mac-vendors.txt` | Optional local IEEE OUI/vendor data |

Do not delete or replace the database to upgrade. Startup migrations create missing tables and add missing columns after checking the existing schema; existing log data is retained. The database is in WAL mode. Run one application worker; multiple Uvicorn workers are not supported for this in-process pipeline and its scheduled workers.

### Backup and restore

1. Stop the container cleanly before taking a file-level backup, or use a SQLite-aware online backup procedure. Do not copy only `alerts.db` while ignoring active `-wal` data.
2. Back up the entire persistent `/app/data` directory, including optional local feeds and GeoIP files.
3. Keep at least one tested backup outside the host or storage device that runs the container.
4. To restore, stop the container, restore the data directory with correct ownership and permissions, then start the application and inspect `/healthz` and the dashboard.

Before an upgrade, review [UPGRADE.md](./UPGRADE.md) for the migration and compatibility checklist. After deployment, verify the existing alerts, settings, and firewall alias configuration before enabling active response.

## 4. First-run checklist

1. Start the container and confirm `/healthz` returns HTTP 200 with `database`, `syslog`, and `ingest_writer` set to true.
2. Open the dashboard and check **Ollama** and **Syslog** status. Fix reachability issues before relying on AI triage.
3. Send a benign test event from a syslog source. Confirm its source, format, category, and timestamp in **All logs**.
4. Inspect **Settings & Rules → Asset Inventory & Subnets**. New installs start empty; add your protected assets and any nonstandard lab networks before enabling firewall actions.
5. Review **Settings & Rules → Mutes & Suppressions** and **Device & Label Overrides**. Remove or adjust any incorrect local rules.
6. Configure offline GeoIP data or threat-feed URLs only if you need those features.
7. Configure notifications and use **Test** before relying on delivery.
8. Configure OPNsense only after creating the alias and firewall rule, and verifying API permissions. Keep auto-block disabled while testing manual actions.
9. Enable heartbeat monitoring for selected sources only after setting realistic intervals.
10. Review retention and schedule settings. Keep regular backups.

## 5. Dashboard operations

### Status and overview

The header displays local Ollama connectivity, firewall connectivity, syslog listener status, and system refresh state. The collapsible **System & Tools** footer in the sidebar contains the Auto-Scan toggle, AI queue state, **Daily Digest**, the selected model, and export actions. These indicators report runtime state, not test-suite results.

The sidebar organizes the workspace:

- **Dashboard** shows total events, open Critical/High threats, AI-triaged completion percentage (with exact triaged and pending counts in the subtitle), active blocked IPs, the world map, and a four-row live telemetry preview. The preview follows the current feed filters and opens the full event when selected. Sparklines plot observed timeline and block history rather than invented trends. Unconfigured or unavailable firewall data is shown explicitly, not as zero blocks.
- **Live Log Stream** retains the full findings feed, hourly timeline, busiest devices, severity/format breakdowns, and all filtering and triage actions.
- **World Threat Map** opens a larger offline map. **Filters** exposes severity, flow-arc, blocked-IP, and collapse controls. Use the zoom buttons or mouse wheel to zoom, and drag the map background to pan. Country and source-IP selections open matching logs. The ASN overlay ranks organizations by observed occurrence counts; missing GeoIP data is identified rather than replaced with sample locations.
- **AI Triage Copilot** provides **Ask Across Logs** and correlated incidents alongside the chat. The copilot also stays available beside the other workspaces on wider screens and stacks below them on smaller screens. **Suggested questions** expands the existing quick prompts.
- **OPNsense Rules** (named for the configured firewall provider) opens the existing active-block and block-history controls; it is not an editor for arbitrary firewall rules. Configure firewall credentials and auto-blocking in your Docker / Unraid container settings.
- **Asset Inventory** opens discovered devices, search, and trust controls. **Settings**, **Daily Digest**, and **System & Tools** remain available from the sidebar.

The global time-window buttons apply across views. Navigation preserves feed filters and the chat conversation. The live stream, map, inventory, copilot, and firewall views can be bookmarked with `#feed`, `#map`, `#assets`, `#copilot`, and `#firewall`; the root URL opens the overview.

In **Live Log Stream**, use:

- **Network & Firewall / Servers & Apps** to separate network/security events from host and application events.
- **Reporting system** to focus on a device label/source.
- **Log format** to isolate a parser or sender format.
- **Search logs** for text and the subnet field for source/destination CIDR matches.
- **Finding status** to show open, resolved, or all findings.
- **AI findings / All logs** to switch between triage findings and the full event stream.
- **Purge Untriaged Info** only when you intend to delete eligible low-value informational rows. It is not a substitute for configured retention.

The dashboard refreshes its feed and statistics periodically. A row is an event group in some views, not necessarily one datagram; check its occurrence count and first/last timestamps.

### Triage queue and manual analysis

Auto-Scan is a persistent setting that controls whether the background triage queue is processed. When paused, queued events remain stored; they are not discarded. An operator can select **Analyze with AI** on an individual event to request an immediate analysis. Opening a queued finding prioritizes it.

Ollama outputs a structured severity, attack vector, diagnosis, root cause, recommended actions, and false-positive estimate. Treat this as analyst assistance, not an authoritative decision. Verify recommendations against raw logs, firewall state, and other telemetry before taking action.

An event can be **open**, **acknowledged**, or **resolved**. Acknowledgment records workflow state but does not mean the underlying finding is fixed. Resolve a finding when it has been investigated or remediated. Reopen it if it needs more work.

### Finding feedback and mutes

Use **True Threat** or **False Positive** to submit feedback. Feedback corrects the finding's severity and provides examples for future local triage. Multiple consistent false-positive votes can produce a suggested/automatic mute pattern.

**Mute Similar** creates a summary-pattern rule. A mute applies to matching stored and future events, keeps them out of AI findings, and can be edited in **Settings & Rules → Mutes & Suppressions**. Rules can be disabled or given an expiration. Disabled/expired rules do not suppress events. Deleting a mute restores the previously hidden events and their pre-mute triage state where available. Prefer narrow, reviewed patterns; broad wildcards can hide meaningful future events.

### Ask Across Logs and SOC chat

Open **AI Triage Copilot** for **Ask Across Logs**. It converts a natural-language question into a constrained filter object (time range, severity, category, host, IP, country, keyword, and result limit), runs a parameterized SQLite query, and asks Ollama to summarize only returned matches. The model cannot submit SQL. If Ollama returns an invalid filter or summary, the endpoint fails rather than executing generated SQL.

The SOC chat is grounded in live statistics, recent findings, active feed filters, and optionally a focus log. A per-log follow-up uses that event as its context. Log content is untrusted input; model responses can still be wrong or incomplete.

### Correlated incidents

The correlator links public source IP evidence from a firewall/IDS scan or qualifying blocked-port burst with an authentication failure from another host/application in the configured time window. It creates a combined timeline and unified triage item. Severity is elevated to at least High, or Critical when Suricata priority is 1 or 2.

Correlation is heuristic. It is evidence to investigate, not proof that events share an actor. A repeated auth group with multiple source IPs is marked ambiguous to avoid unsafe blocking of an arbitrary representative address.

### Daily Digest

Open **Daily Digest** to review stored digests. The daily scheduler defaults to 07:00 container-local time. A digest covers the preceding 24 hours and includes event/incident metrics, blocked IP/country data, Suricata activity, and selected service warnings. It is stored even when push is disabled. A built-in fallback summary is labeled if Ollama is unavailable.

Use **Run digest** to generate one immediately. If configured, push delivery follows the digest push setting. A notification failure does not discard the stored digest.

### Heartbeat monitoring

The app observes syslog hosts and selected application services and makes them available in **Settings & Rules → Monitoring & Storage**. Each new source is disabled for heartbeat alerting until explicitly enabled. Set a source's expected interval based on its normal log frequency, not an arbitrary short value.

An enabled source that remains silent beyond its expected interval generates one heartbeat-missed finding. New logs recover/resolve the missed-heartbeat finding. Silence can indicate network loss, a stopped service, a configuration change, or simply a quiet host; investigate before concluding the device is down. Heartbeat checks run approximately every 60 seconds.

### Assets, labels, and inventory

- **Device & Label Overrides** maps an exact source hostname, application name, or syslog sender IP to a custom badge label and optional category. The newest enabled matching rule wins.
- **Asset Inventory & Subnets** associates an IP/CIDR with a hostname, friendly name, VLAN, and role. Matching assets are shown on cards and supplied as context to triage.
- More-specific matching subnets determine the displayed asset label. However, any matching inventory entry marked protected is sufficient to block an active-response attempt.
- New installs do not seed site-specific assets or labels. Create exact hostname/application labels for your own services. Existing saved entries are preserved on upgrade.

## 6. Event processing and feature behavior

### Deduplication

The default configurable sliding window is 900 seconds. Open, unacknowledged events with matching keys are grouped:

- Firewall/IDS keys use source host, source/destination IP, destination port, action, and protocol.
- Other categories use source host, application, and a normalized message with volatile numbers, UUIDs, request IDs, and timestamps masked.

Each repeat increments occurrence counts and advances `last_seen`; the initial `first_seen` remains. Already triaged groups do not cause repeated redundant triage. Acknowledged/resolved events do not merge as open events. Similar messages may merge by design; check raw message details and source-IP ambiguity when a group matters.

### Offline enrichment and threat feeds

GeoIP lookups are local when `.mmdb` databases are installed. External, public IPs may be tagged with country, city, and ASN; private/lab addresses are not looked up. Missing databases leave those fields absent. No IP is sent to a remote GeoIP lookup service.

Threat feeds can be sourced from built-in feeds, local files under `/app/data/feeds/`, and up to 20 configured public HTTP(S) text/CIDR URLs. Local files accept one IP or CIDR per line; lines beginning with `#` are comments. Public feeds require outbound HTTPS/HTTP access. Failed refreshes retain the prior cache and update timestamps and report errors. Internal ranges and overly broad networks are excluded from matching.

### Blocking and safe active response

Blocking is off by default. Manual blocking can be initiated from an eligible finding or through the API after configuring the firewall provider. Auto-blocking only considers qualified external addresses from the `firewall_ids` and `auth_access` categories, at or above the configured severity, subject to rate limits and safety checks.

The following are never eligible for block actions: RFC1918 private ranges, loopback, link-local, multicast, protected inventory entries, configured device-map/protected firewall addresses, whitelisted ranges, hostnames, and other non-public addresses. Add nonstandard lab/infrastructure ranges to protected inventory and the whitelist; no site-specific public range is treated as internal by default. The guard is enforced in code before firewall HTTP operations and rechecked under the firewall-operation lock. Do not rely on the AI to enforce this rule; it is enforced by the application.

Every action has an audit outcome. Active blocks receive a TTL and an expiry worker attempts removal. If the firewall is unavailable, expired blocks remain recorded and are retried; review the audit and firewall state. Unblocking a protected IP is allowed as a corrective action for a prior block.

#### OPNsense prerequisites

1. Create a firewall alias of type **Host(s)** using the configured alias name (new installs default to `apex_blocked_ips`).
2. Create and review a firewall rule that references that alias. The application adds/removes alias members; it does not design your policy or decide where the rule belongs.
3. Create a dedicated API credential with only the permissions needed to manage alias members, apply the filter, and check status. Store its key and secret in your Docker / Unraid container settings (or a deployment secret store).
4. Set `FIREWALL_PROVIDER=opnsense`, `FIREWALL_URL`, `FIREWALL_API_KEY`, `FIREWALL_API_SECRET`, `FIREWALL_BLOCK_TARGET`, and `FIREWALL_VERIFY_SSL` in your container environment. Use a trusted certificate and enable verification where practical. Disabling verification accepts an untrusted/self-signed certificate and weakens protection against interception.
5. Click the OPNsense status pill in the top bar to test the connection, and inspect the alias/rule behavior with a controlled, public test address before enabling auto-block.
6. Set `AUTO_BLOCK_TTL_HOURS`, `AUTO_BLOCK_MIN_SEVERITY`, and `AUTO_BLOCK_WHITELIST` in your container environment. Keep `AUTO_BLOCK_ENABLED=false` until you have validated the full behavior and recovery path.

Unblock active addresses before changing `FIREWALL_URL` or `FIREWALL_BLOCK_TARGET` in your container settings.

### Notifications

Supported destinations are ntfy, Discord, Home Assistant webhook, and generic JSON webhook. An optional Bearer token can be configured. Severity threshold is High or Critical; auto-block, heartbeat, and digest push behavior have separate switches. Use the notification test action after saving settings.

Notification delivery is asynchronous for event/heartbeat workflows. Delivery failure is logged and surfaced in status; it does not undo a finding or a stored digest. Protect webhook URLs and tokens like credentials.

### Retention and SQLite maintenance

Defaults in the feature settings:

| Data class | Default retention |
| --- | ---: |
| Raw/Info/Low and untriaged low-priority data | 14 days |
| Resolved non-Critical findings | 30 days |
| Critical findings and other open findings | 90 days |

Queued triage rows are spared from pruning. Critical retention takes precedence over resolved retention. Retention uses last activity for grouped events. The nightly maintenance task defaults to 03:00 container-local time; it also expires eligible firewall blocks, runs SQLite optimize/checkpoint maintenance, and reports errors. Manual maintenance can be run from its API endpoint.

SQLite `wal_checkpoint(TRUNCATE)` clears checkpointed WAL content when possible. This is not a promise that the main database file will shrink. Do not delete `-wal` or `-shm` files from a running database.

## 7. Configuration reference

Environment variables are primarily startup/deployment settings. Application feature settings are stored in SQLite and managed through **Settings & Rules**. Environment integration values seed missing database settings; once saved in SQLite, UI settings persist through container rebuilds. Back up the database to preserve them.

### Runtime and collection variables

| Variable | Default | Description |
| --- | --- | --- |
| `APP_PORT` | `18420` | Dashboard/API listener port inside the container. |
| `WEB_PORT` | unset | Legacy override that takes precedence over `APP_PORT`. |
| `SYSLOG_PORT` | `15514` | UDP syslog listener port inside the container. |
| `DATA_DIR` | `/app/data` | Default data directory. |
| `DB_PATH` | `alerts.db` under `DATA_DIR` | SQLite path override; keep it on persistent storage. |
| `OLLAMA_URL` | `http://localhost:11434` | Image/runtime default; Compose overrides it with `http://host.docker.internal:11434`. |
| `OLLAMA_MODEL` | `hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF:Q4_K_M` | Model tag requested for local analysis and chat. |
| `OLLAMA_TIMEOUT` | `300` seconds | Maximum model operation timeout. |
| `OLLAMA_HEALTH_TIMEOUT` | `15.0` seconds | Ollama health/model-list request timeout. |
| `OLLAMA_NUM_CTX` | `8192` | Requested Ollama context size; supported range is clamped by the app. |
| `AUTO_SCAN_DEFAULT` | `true` | Initial Auto-Scan value only when the database has no saved value. |
| `TZ` | `America/Chicago` in the image | Time zone for daily digest and maintenance schedules. |
| `LOG_LEVEL` | `INFO` | Application log level. |
| `DEVICE_MAP` | empty | Optional source IP/hostname to device label/role mapping; accepts JSON or compact entries. |
| `SYSLOG_SOURCE_MAP` | empty | Category fallback per source; accepted values are the five category keys. |
| `DNS_SERVER` | `system` | Resolver for optional reverse DNS; `system` uses the container resolver, blank/`off` disables it. |
| `NEW_DEVICE_ALERT` | `true` | Whether newly observed MAC assets can generate findings. |
| `HEARTBEAT_TIMEOUT_HOURS` | `6` | Legacy `DEVICE_MAP` staleness display threshold; `0` disables this watchdog. Per-source monitoring is configured in the UI. |
| `RETENTION_DAYS` | `30` | Legacy retention setting; feature settings and scheduled maintenance use the new tiered SQLite settings. |
| `LOG_RETENTION_DAYS` | fallback | Older alias used when `RETENTION_DAYS` is absent. |

`DEVICE_MAP` roles include firewall, switch, AP, or host. Example:

```yaml
DEVICE_MAP: "192.168.1.1=OPNsense Firewall:firewall,192.168.1.2=Core switch:switch"
```

`SYSLOG_SOURCE_MAP` example:

```yaml
SYSLOG_SOURCE_MAP: "192.168.1.1=firewall_ids,192.168.1.20=host_system"
```

The source map is a fallback when the application/message does not identify a category. It does not override strong parser or message signals.

### Optional enrichment and legacy integration variables

| Variable | Default | Description |
| --- | --- | --- |
| `GEOIP_COUNTRY_DB` | `/app/data/GeoLite2-Country.mmdb` | Optional local Country or City MaxMind database. |
| `GEOIP_ASN_DB` | `/app/data/GeoLite2-ASN.mmdb` | Optional local ASN database. |
| `GEOIP_CITY_DB` | `/app/data/geoip/GeoLite2-City.mmdb` | City edition used for country, city, and source coordinates; legacy root-level paths are also checked. |
| `MAXMIND_ACCOUNT_ID`, `MAXMIND_LICENSE_KEY` | empty | Optional MaxMind credentials for automatic City and ASN downloads. They can also be saved under **Settings & Rules → Notifications & GeoIP → GeoIP & Map**; credentials are redacted by the settings API. |
| `THREAT_INTEL_ENABLED` | `true` | Enables the built-in/local threat feed service. |
| `DISCORD_WEBHOOK_URL` | empty | Legacy initial notification destination; use the current notification settings UI for new configuration. |
| `NOTIFY_MIN_SEVERITY` | `Critical` | Legacy initial threshold: `Critical` or `High`. |
| `DAILY_DIGEST_HOUR` | `7` | Initial local-hour digest setting; `-1` disables scheduled digests. |

Alternatively, place City/Country and ASN databases under `/app/data/geoip/`. Database paths explicitly configured in environment take precedence when present. GeoIP files are optional and are not bundled in the container.

### Firewall provider settings

The Unraid template uses one set of `FIREWALL_*` fields for all providers; all firewall connection and auto-blocking settings are configured through container environment variables rather than the web UI. Keep secrets out of committed Compose files.

| Variable | Default | Description |
| --- | --- | --- |
| `FIREWALL_PROVIDER` | `opnsense` | Select `opnsense`, `pfsense`, `unifi`, or `webhook`. Unblock active entries before switching providers. |
| `FIREWALL_URL` | empty | Firewall base URL, or the full block URL for a webhook. Do not embed credentials in the URL's authority. |
| `FIREWALL_API_KEY`, `FIREWALL_API_SECRET` | empty | Credentials for the selected provider. UniFi uses only the key. |
| `FIREWALL_BLOCK_TARGET` | `apex_blocked_ips` | Universal target used for both block and unblock actions: existing OPNsense/pfSense alias, UniFi group name or ID, or webhook target label. |
| `FIREWALL_VERIFY_SSL` | `false` | Verify the provider's TLS certificate; enable with a trusted certificate. |
| `AUTO_BLOCK_ENABLED` | `false` | Auto-block switch. Remains off until deliberately enabled. |
| `AUTO_BLOCK_MIN_SEVERITY` | `Critical` | Minimum threshold: `Critical` or `High`. |
| `AUTO_BLOCK_TTL_HOURS` | `24` | Block time-to-live, from 1 hour to 1 year. |
| `AUTO_BLOCK_WHITELIST` | empty | Additional comma-separated IP/CIDR exclusions. Built-in safety ranges cannot be overridden. |
| `UNIFI_SITE` | `default` | Site name for the relevant UniFi integration. |
| `WEBHOOK_UNBLOCK_URL` | empty | Unblock callback URL for the webhook firewall provider. |

Older templates may still show `OPNSENSE_*` connection fields. Each is a fallback for its blank `FIREWALL_*` counterpart, including when a different provider is selected. See the [upgrade guide](./UPGRADE.md#before-rebuilding) before removing them.

### Settings & Rules values

| Setting | Default | Range / notes |
| --- | --- | --- |
| Dedup window | 900 seconds | 1–86,400 seconds. |
| Notification provider | Discord-compatible type | `ntfy`, `discord`, `homeassistant`, or `generic`. |
| Notification severity | High | High or Critical. |
| Digest schedule | 07:00 local | Hour 0–23; `-1` disables. |
| Digest push | Off | Digest is still stored if push is disabled. |
| Retention | 14 / 30 / 90 days | Raw/Low, resolved non-Critical, Critical/open tiers respectively. |
| Threat feed URLs | empty | Up to 20 HTTP(S) URLs. |
| Local Network map anchor | `0, 0` | Neutral placeholder; configure your latitude, longitude, and label locally. Existing saved coordinates are preserved. |

Secrets and webhook URLs are redacted from `GET /api/settings`. When using `PATCH /api/settings`, omitted secret fields retain the saved value; explicitly sending an empty string clears it. GeoLite2 City and ASN databases are downloaded atomically under `/app/data/geoip/` and hot-reloaded; refresh checks run in the background.

## 8. REST API reference

The API is served from the same origin as the dashboard and is **not authenticated by the application**. Protect all endpoints with network controls and an authenticated reverse proxy as appropriate. Request/response bodies are JSON unless noted. FastAPI validation errors generally return HTTP 422; unavailable integrations or model failures can return 4xx/5xx.

FastAPI's interactive API schema is available at `/docs`, with the raw schema at `/openapi.json`. These endpoints are subject to the same access-control warning as the dashboard.

### Health, status, feeds, and statistics

| Method and path | Purpose |
| --- | --- |
| `GET /healthz` | Readiness: database, syslog listener, ingestion writer, error and dropped-message counters. HTTP 503 indicates degraded readiness. |
| `GET /api/stats` | Dashboard metrics, queue state, Ollama health, pipeline counters, enrichment, notifications, and learning status. |
| `GET /api/status` | Feature configuration and integration health, including stale devices, digest state, threat-intel status, and firewall status. |
| `GET /api/timeline?hours=24` | Hourly event/finding buckets for 1–720 hours. |
| `GET /api/geo-map?hours=24` | Aggregated public-origin-to-internal-destination flows, block state, GeoIP availability, and the saved Home Lab anchor. |
| `GET /api/leaderboard?hours=24` | Top blocked source IPs, blocked destination ports, and reporting devices; `hours` 1–48. |
| `GET /api/subnets?limit=12` | Most active IPv4 `/24` subnets; `limit` 1–50. |
| `GET /api/blocklist.txt` | Plain-text public source IPs from recent Critical/High findings; can be used as an OPNsense URL-table source. Apply your own policy review before using it in a production rule. |
| `GET /api/assets` | Observed MAC asset inventory. |
| `PATCH /api/assets/{mac}/ack` | Acknowledge a discovered MAC asset. |

### Logs, findings, triage, and chat

| Method and path | Purpose |
| --- | --- |
| `GET /api/logs` | Event feed. Supports `severity`, `format`, `q`, `subnet`, `device_type`, `device_label`, `status`, `finding_status`, `category`, `source_host`, `country`, `hours`, `hide_blocked`, `time_start`, `time_end`, `limit` (1–500), and cursor/legacy pagination. |
| `GET /api/alerts` | Backward-compatible alert feed; same event data with the `alerts` response key and category counts. Existing consumers remain supported; new fields are additive. |
| `GET /api/logs/grouped` | Open findings clustered by category, application, and normalized signature. |
| `POST /api/logs/groups/{group_id}/status` | Acknowledge or resolve a signature group. |
| `POST /api/logs/bulk-resolve-blocked` | Resolve open triaged findings whose source IP is actively blocked. |
| `GET /api/logs/{log_id}` | Get one event/finding with enrichment. |
| `PATCH /api/logs/{log_id}/status` | JSON `{"status":"open"}`, `{"status":"acknowledged"}`, or `{"status":"resolved"}`. |
| `POST /api/logs/{log_id}/prioritize` | Move queued event toward the front of the triage queue. |
| `POST /api/logs/{log_id}/triage` | Immediately run or rerun Ollama analysis for one event. |
| `POST /api/logs/{log_id}/feedback` | JSON `{"verdict":"true_threat"}` or `{"verdict":"false_positive","note":"..."}`. |
| `POST /api/logs/{log_id}/ask` | Ask a follow-up about a single event: `{"question":"...","history":[]}`. |
| `POST /api/chat` | SOC chat grounded in recent stats/findings; supports scope/filter fields and optional `log_id`, with optional streaming. |
| `POST /api/logs/nl-query` | Natural-language search. JSON `{"question":"Show failed logins from external IPs in the last 24 hours"}`; returns validated filters, matching `alerts`, summary, and `limit_reached`. |
| `POST /api/settings/auto-scan` | JSON `{"enabled":true}` to enable/disable background triage. |
| `DELETE /api/logs/noise` | Delete eligible untriaged Info noise. Destructive; use deliberately. |

`GET /api/logs` and `/api/alerts` accept comma-separated severities such as `Critical,High`. Formats are `filterlog`, `suricata`, `rfc5424`, `rfc3164`, and `raw`. Categories are one of the five category keys or domains `network` / `servers`. Use `status` for triage scope (`all`, `findings`, `triaged`, `queued`, `untriaged`, `muted`) and `finding_status` for workflow state (`all`, `open`, `resolved`).

Example:

```text
GET /api/alerts?severity=Critical,High&category=network&finding_status=open&limit=50
```

### Settings, rules, inventory, sources, and incidents

| Method and path | Purpose |
| --- | --- |
| `GET /api/settings` | Read feature settings. Sensitive values are blanked; `configured` indicates which secrets are saved. |
| `PATCH /api/settings` | Validate/persist a partial settings object. Invalid settings return 422; changing OPNsense URL/alias while active blocks exist returns 409. |
| `GET /api/rules/suppressions` | List suppression rules and counts. |
| `POST /api/rules/suppressions` | Create a legacy-compatible mute: `{"app_name":"nextcloud","pattern":"failed login"}`. |
| `PATCH /api/rules/suppressions/{rule_id}` | Set `enabled` and `expires_at`; use a timezone-qualified ISO timestamp or `null`. |
| `DELETE /api/rules/suppressions/{rule_id}` | Delete rule and restore previously muted findings where available. |
| `GET /api/rules/labels` | List label/category overrides. |
| `POST /api/rules/labels` | Create `{match_field, match_value, label, category?, enabled?}`. Match field: `source_host`, `app_name`, or `ip`. |
| `PUT /api/rules/labels/{rule_id}` | Replace a label override. |
| `DELETE /api/rules/labels/{rule_id}` | Delete an override. |
| `GET /api/inventory` | List internal assets/subnets. |
| `POST /api/inventory` | Add `{ip_or_cidr, hostname?, friendly_name, vlan_tag?, device_role?, protected_from_block?}`. |
| `PUT /api/inventory/{asset_id}` | Replace an inventory entry. |
| `DELETE /api/inventory/{asset_id}` | Delete an inventory entry. |
| `GET /api/monitored-sources` | List observed heartbeat sources. |
| `PUT /api/monitored-sources/{source_key}` | Configure `{display_name, expected_interval_sec, enabled}`. Source must have sent a log first; interval 60–2,592,000 seconds. |
| `GET /api/incidents` | List correlated incidents. |
| `GET /api/incidents/{incident_id}` | Get one incident with its combined evidence timeline. |

### Firewall blocks and audit

| Method and path | Purpose |
| --- | --- |
| `GET /api/blocks` | Active blocks, expiry countdown, recent history and firewall status. |
| `POST /api/blocks` | Manually block an IP: `{"ip":"203.0.113.10","reason":"...","severity":"High"}`. Safety validation still applies. |
| `DELETE /api/blocks/{ip}` | Remove an address blocked by this app. |
| `GET /api/blocks/audit` | Audited block/unblock actions, including rejected and failed attempts. |
| `POST /api/opnsense/ping` or `POST /api/firewall/ping` | Force a firewall API connectivity check. |

An IP in examples is illustrative; documentation ranges such as `203.0.113.0/24` are reserved and should not be used as a live test target. Do not test active blocks against production systems without an approved test plan.

### Threat feeds, notifications, digest, and maintenance

| Method and path | Purpose |
| --- | --- |
| `POST /api/threat-intel/refresh` | Refresh local and configured public feed cache. Feed/network errors are reported and prior entries are retained for failed feeds. |
| `POST /api/notifications/test` | Send a test notification using saved settings. |
| `GET /api/digests` | Read stored daily digests and push status. |
| `POST /api/digest/run` | Generate/store a digest now and apply configured push preference. |
| `POST /api/maintenance/run` | Run feature retention, block expiry, optimization, and WAL checkpoint now. Errors can yield HTTP 503 with details. |
| `POST /api/digest/send-now` | Legacy immediate digest-send endpoint. |
| `POST /api/test-webhook` | Legacy webhook test endpoint. |
| `POST /api/geoip/update` | Trigger the existing GeoIP data update workflow when configured. |
| `POST /api/maintenance/cleanup` | Legacy cleanup endpoint. |

### Mutes and learning compatibility endpoints

| Method and path | Purpose |
| --- | --- |
| `GET /api/mute` | Legacy mute listing. |
| `POST /api/mute` | Legacy mute creation; accepts `app_name`, `pattern`, and optional `log_id`. |
| `DELETE /api/mute/{rule_id}` | Legacy mute deletion. |
| `POST /api/learning/distill` | Manually distill analyst verdicts into the local learned-context file. Requires usable verdict examples. |

### API conventions and operational notes

- Use the application origin, e.g. `http://analyzer-host:18420`, subject to your TLS/authenticated reverse-proxy setup.
- Send JSON with `Content-Type: application/json` for JSON request bodies.
- Timestamps supplied as filter bounds or suppression expirations must include a time zone.
- `GET /api/settings` never returns stored secrets. Avoid logging request bodies that contain credentials or tokens.
- `GET /api/alerts` keeps the legacy top-level `alerts` key; extra fields are additive.
- Treat 404 as a missing/expired/deleted row or rule, 409 as a conflicting workflow/config change, 422 as invalid input or a safety rejection, and 502/503 as an upstream/service failure requiring review.

## 9. Troubleshooting

| Symptom | Checks |
| --- | --- |
| `/healthz` is 503 | Inspect `docker compose logs --tail=200`; verify writable `/app/data`, SQLite health, UDP listener startup, and ingestion-writer task. |
| Dashboard opens but no logs arrive | Verify sender destination IP, UDP port mapping, host firewall, VLAN routing, and sender configuration. Confirm the sender is not targeting the container port incorrectly. |
| Logs arrive as `raw` | Inspect the raw message and sender format; confirm the device sends standard RFC 3164/5424 or supported filterlog/EVE structure. Unknown messages intentionally fall back to raw. |
| Wrong device or category badge | Add/adjust `DEVICE_MAP`, `SYSLOG_SOURCE_MAP`, or a Settings & Rules label/category override. Check the actual syslog header hostname and UDP sender IP. |
| Ollama shows offline/model missing | Check `OLLAMA_URL` from the container network, Ollama bind address, installed model tag, available memory/VRAM, and container logs. |
| Queue is growing | Check Ollama health, model response time, queue/backpressure counters in `/api/stats`, and whether Auto-Scan is enabled. Triage manually only as operationally appropriate. |
| No GeoIP badge | Confirm optional `geoip2` dependency is installed and the MMDB path exists, is readable, and contains that external IP range. Private/lab IPs are deliberately skipped. |
| Threat feed refresh fails | Check outbound DNS/HTTP(S), URL validity, upstream availability, and `/api/status`/container logs. Failed feeds retain their last good entries. |
| OPNsense reports unconfigured | Review Settings & Rules URL, credentials, alias name, provider, and API permissions; use the connection test. Ensure the configured alias exists and the firewall rule references it. |
| OPNsense call fails or expires repeatedly | Inspect `/api/blocks/audit`, OPNsense API permissions, TLS certificate validation, firewall reachability, alias state, and apply permission. Failed expiry attempts remain auditable and are retried. |
| Notification test fails | Verify provider type, URL/topic, token, outbound access, provider-specific payload expectations, and logs. A test failure does not imply a finding or digest was lost. |
| Heartbeat false positives | Disable monitoring for intentionally quiet sources or raise the expected interval. Verify the source continues sending syslog at the expected cadence. |
| Disk usage increases | Review retention settings and `/api/maintenance/run`; check database, WAL, local feed, and GeoIP file sizes. Ensure storage has free space and is backed up. |
| After upgrade, settings seem unchanged | SQLite settings take precedence after initial seeding. Review the Settings & Rules values rather than assuming environment changes override saved configuration. |

Useful commands:

```powershell
docker compose ps
docker compose logs --tail=200 apex-ai-network-analyzer
curl http://localhost:18420/healthz
curl http://localhost:18420/api/status
curl http://localhost:18420/api/stats
```

Use PowerShell's `Invoke-RestMethod` or `Invoke-WebRequest` if `curl` is unavailable or aliased in your shell.

## 10. Development and verification

The repository includes backend tests using temporary SQLite databases and mocked Ollama/firewall/notification HTTP interactions. They do not prove that your real firewall, webhook, MMDB files, or model will work.

With dependencies from `requirements.txt` installed in a Python 3.12 environment:

```powershell
python -m py_compile main.py
python -m unittest discover -s tests -q
```

When editing the inline dashboard script, also run a JavaScript syntax check (for example `node --check` on the extracted script) and validate the Unraid XML after editing its template. Test UI/API behavior against a disposable database; never point validation at production `/app/data/alerts.db` or a live firewall.

## 11. Safety and limitations summary

- AI triage is fallible; review the evidence and raw event before acting.
- The dashboard/API has no built-in authentication.
- Syslog UDP is unencrypted and can lose or spoof packets on an untrusted network.
- Auto-block is off by default and has explicit public-IP/internal-asset guardrails, but must still be tested with your policy and OPNsense rule placement.
- Notifications and public feed refreshes require outbound network access and can disclose event summaries/IPs to configured third parties. Choose endpoints and data sharing deliberately.
- GeoIP is offline when using local MMDB files; its accuracy and freshness depend on the database.
- Heartbeat silence is not conclusive proof of service failure.
- SQLite persistence, feed caches, and learned context contain operational data; protect them and their backups.
- The service is designed for one worker and one SQLite-backed deployment, not horizontally scaled multi-worker ingestion.


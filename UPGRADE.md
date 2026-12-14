# Upgrade guide

For complete installation, configuration, dashboard, API, safety, and troubleshooting guidance, see [GUIDE.md](./GUIDE.md).

## Before rebuilding

1. Stop the container and back up the **entire existing data volume**, including any SQLite WAL/SHM files. Do not replace `alerts.db` with an empty database.
2. Keep the existing bind mount to `/app/data` and its uid 99 / gid 100 write permissions. Keep any existing firewall alias name explicitly configured during the first upgraded startup.
3. Pull the published image with `docker compose pull`, then run `docker compose up -d`. For a source build, see [README.md](./README.md). Run one worker, as before.
4. Open **Settings & Rules**. Review retention, the container's `TZ`, integrations, and monitoring before enabling automated actions. The dashboard has administrative capabilities; keep it on a trusted management network or behind an authenticated reverse proxy.

**Existing Unraid firewall settings:** The current template publishes only the shared `FIREWALL_*` fields. A saved user template can still contain the five `OPNSENSE_*` fields, and the application still reads them. If keeping the same firewall, migrate any values you rely on before removing the old fields: `OPNSENSE_URL`, `OPNSENSE_API_KEY`, `OPNSENSE_API_SECRET`, and `OPNSENSE_VERIFY_SSL` map to the same suffix under `FIREWALL_`; `OPNSENSE_BLOCK_ALIAS` maps to `FIREWALL_BLOCK_TARGET`. Firewall and auto-block settings are now controlled strictly by container environment variables (`FIREWALL_*` / `AUTO_BLOCK_*`), not saved dashboard settings.

If switching providers, disable auto-block and unblock active entries on the old firewall first. Set the new provider's own connection details and remove stale legacy values in the same container edit: a blank shared field can otherwise inherit an old endpoint or secret. Test the new connection before enabling blocking.

No new service or mandatory dependency was added. The existing optional `geoip2` dependency supplies offline enrichment. No real firewall or notification endpoint is contacted by the regression tests.

## Public-release defaults

- The canonical Unraid template is now [unraid/apex-ai-network-analyzer.xml](./unraid/apex-ai-network-analyzer.xml); the old local-only root template has been replaced.
- New databases no longer receive site-specific assets or label overrides. Saved inventory and rules are not deleted or rewritten.
- Built-in internal ranges now cover standard private/local networks only. Before upgrading a nonstandard lab, disable automatic blocking and explicitly protect its networks in inventory and `AUTO_BLOCK_WHITELIST`. Existing saved protection still applies, but custom public-address space is no longer classified as internal solely by a built-in exemption.
- New map settings use a neutral `(0, 0)` anchor. Existing saved coordinates are preserved; configure the local anchor in the dashboard.
- `APP_PORT` and `DATA_DIR` are the public deployment defaults. Explicit `WEB_PORT` and `DB_PATH` overrides remain supported.
- The default model is now `hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF:Q4_K_M`; set `OLLAMA_MODEL` explicitly to keep your previous model. The image defaults to `America/Chicago`; set `TZ` explicitly to retain a different schedule.
- No credential defaults are baked into the image. Existing runtime variables and SQLite integration settings remain supported.

## Persistent data and migrations

`/app/data/alerts.db` remains the only database, in WAL mode. Startup adds columns with `PRAGMA table_info` checks and creates missing tables without dropping existing logs:

- `logs`: `occurrence_count`, `first_seen`, `dedup_key`, country/city/ASN metadata, source latitude/longitude, stored threat-intel match, asset context, correlated incident ID, and an ambiguous-source flag. Existing `hit_count` and `last_seen` remain compatible.
- `app_settings`, `suppression_rules`, `label_overrides`, `asset_inventory`, `monitored_sources`, `threat_intel_ips`, `correlated_incidents`, `incident_alerts`, `correlation_signals`, `ip_blocks`, and `daily_digests`.
- Existing `muted_patterns`, `active_blocks`, `block_history`, parsers, categories, device map, feedback, and API response shapes remain available. Legacy mute creation/deletion synchronizes suppression rules. User-configured labels and assets survive restart; new installations start without site-specific entries.

Optional files:

| Path | Purpose |
| --- | --- |
| `/app/data/geoip/GeoLite2-City.mmdb` | Offline country and city lookup |
| `/app/data/geoip/GeoLite2-Country.mmdb` | Country-only alternative |
| `/app/data/geoip/GeoLite2-ASN.mmdb` | ASN organization |
| `/app/static/countries-110m.json` | Bundled offline vector geometry for the Threat Map (included in the Docker image) |
| `/app/data/feeds/*.txt`, `*.list`, `*.cidr` | Local IP/CIDR blocklists, one entry per line; `#` comments |
| `/app/data/threat_intel.json` | Existing feed cache, imported into SQLite when needed and still maintained |
| `/app/data/learned_context.txt` | Existing local learning file, unchanged |

Existing root-level `/app/data/GeoLite2-*.mmdb` files remain readable. The updater installs the City and ASN editions into `/app/data/geoip/`, refreshes them in the background, and hot-reloads readers. Configure credentials and the Home Lab coordinates in **Settings & Rules → Notifications & GeoIP → GeoIP & Map**. Missing MMDB files simply leave enrichment absent. The map uses only the bundled vector file; it requests no external map tiles or GeoIP service.

## Behavior and safe defaults

- **Deduplication:** 900-second configurable sliding window, open/unacknowledged rows only. Both count fields increase and `last_seen` extends on every repeat. An acknowledged/resolved recurrence starts another row. Existing rows retain their original first timestamp and counts; old rows without a dedup key are not retroactively regrouped.
- **Correlation:** every 60 seconds, a public IP with IDS/scan evidence and a failed authentication from a different host/application within 15 minutes creates a linked incident and a durable unified Ollama queue entry. A blocked-port scan requires at least three distinct ports, or explicit scan wording. Suricata priority 1/2 raises the floor to Critical; otherwise High. New evidence updates the timeline. Auto-Scan must be enabled to consume the queue.
- **Heartbeat:** observed hosts and application services are auto-inventoried with monitoring **off** until enabled. Set a realistic expected interval (default six hours); log silence does not prove a machine is down. One missed-heartbeat alert is created per outage and resolved on resumed ingestion.
- **Threat intel:** built-in Spamhaus/Feodo feeds plus local files and UI-configured public text/CIDR URLs. Refresh daily, retry failed feeds hourly, or trigger manually. Failed feeds retain their cache and original update timestamps and report errors. IPv4 and IPv6 are supported; internal and overly broad entries are excluded.
- **Blocking:** off by default. All actions validate the IP before HTTP, and revalidate under the firewall operation lock. RFC1918, loopback, link-local, multicast, non-public addresses, device-map/whitelisted ranges, firewall IPs, and any protected inventory entry cannot be blocked. Hostnames are not valid block targets. Auth groups spanning multiple source IPs cannot auto-block. Manual cards retain the existing non-Info triaged-finding requirement.
- **OPNsense:** create the alias and a rule referencing it first. The new-install alias default is `apex_blocked_ips`; existing configured names are retained. Membership changes use `alias_util/add` / `alias_util/delete`, followed by `/api/firewall/filter/apply` (not an alias reconfigure that can reset runtime membership). TTL expiry retries failed removals without discarding their records. Audit includes rejected and failed actions. Unblocking a previously protected address is allowed as a corrective action. Do not change firewall URL/alias with active blocks; the settings API rejects that change.
- **Notifications:** ntfy topic URL, Discord, Home Assistant webhook, or generic JSON webhook. Optional Bearer token; thresholds High/Critical; independent heartbeat and auto-block toggles. Async delivery does not stall ingestion. Test uses the saved configuration. API settings responses never return saved secrets or webhook URLs; omit a secret on PATCH to retain it, or send an empty string to clear it.
- **Rules:** exact case-insensitive host/application/source-IP labels; most recently created enabled matching rule wins. Create labels for your own hosts and applications in the dashboard. Label changes display immediately; category overrides affect new events, while authentication failures keep their auth category. Any protected matching subnet wins over an unprotected narrower asset.
- **Hunting:** Ollama produces a validated filter object, not SQL. All values are bound SQLite parameters; unknown keys and invalid limits are rejected. Limit is 1-200, default 50; default window is 24 hours. Group matching uses last activity. Filters and result-limit warnings are shown with the summary.
- **Digest:** 07:00 container local time by default, persisted even without notifications. Optional push is off by default. Model outages produce an explicitly labeled built-in summary. Failed push leaves the stored digest and reports an error.
- **Maintenance:** 03:00 container local time. Raw/Info/Low: 14 days; resolved non-Critical: 30; Critical and other open findings: 90. Age is last activity; Critical retention wins even when resolved, and queued rows are spared. UI settings supersede the legacy `RETENTION_DAYS` schedule. Expired firewall records are retained until remote removal succeeds. `wal_checkpoint(TRUNCATE)` reports reclaimed WAL bytes and reusable database pages; it does not shrink the main file with a blocking VACUUM.

Integration environment variables seed **missing** SQLite settings; subsequent UI settings survive rebuilds. Existing non-OPNsense firewall providers keep their provider selection; OPNsense credential controls apply only with `FIREWALL_PROVIDER=opnsense`.

## API additions

All existing endpoints, including `GET /api/alerts`, remain available. New alert fields are additive.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET / PATCH | `/api/settings` | Read redacted settings / validate and persist updates |
| GET / POST | `/api/rules/suppressions` | List / create mute rules; legacy `/api/mute` still works |
| PATCH / DELETE | `/api/rules/suppressions/{id}` | Toggle, set `expires_at` (timezone-qualified ISO or null), delete |
| GET / POST | `/api/rules/labels` | List / create label/category overrides |
| PUT / DELETE | `/api/rules/labels/{id}` | Replace / delete a label rule |
| GET / POST | `/api/inventory` | List / create protected assets and subnets |
| PUT / DELETE | `/api/inventory/{id}` | Replace / delete an inventory entry |
| GET | `/api/monitored-sources` | Observed hosts/services and heartbeat state |
| PUT | `/api/monitored-sources/{source_key}` | Set display name, interval, enabled state |
| GET | `/api/incidents` / `/api/incidents/{id}` | Incident list / combined linked timeline |
| GET | `/api/blocks/audit` | Recent block/unblock attempts, outcomes and errors |
| POST | `/api/threat-intel/refresh` | Refresh local and public feed cache |
| POST | `/api/notifications/test` | Test the configured notification destination |
| POST | `/api/logs/nl-query` | Body: `{"question":"Show failed logins in the last 24 hours"}`; returns filters, alerts, summary |
| GET | `/api/digests` | Persisted digests, metrics and push status |
| POST | `/api/digest/run` | Generate/store digest; optionally push per settings |
| POST | `/api/maintenance/run` | Retention, expired blocks, optimize and WAL checkpoint |

Existing `POST /api/blocks`, `DELETE /api/blocks/{ip}`, `POST /api/opnsense/ping`, `/api/firewall/ping`, `/api/test-webhook`, `/api/digest/send-now`, and `/api/maintenance/cleanup` remain supported.

## Validation

```text
python3 -m py_compile main.py
python3 -m unittest discover -s tests -q
```

Tests use temporary SQLite databases and mocked HTTP/Ollama responses. Live OPNsense permissions, webhook delivery, real MMDB contents, and model quality still require the configured deployment's Test Connection buttons and sample logs after rebuilding.

# Apex AI Network Analyzer

Local AI-assisted syslog analysis for OPNsense, Suricata, switches, servers, and applications.

- FastAPI dashboard and API with SQLite persistence.
- Ollama triage, analyst chat, event correlation, and scheduled digests.
- Offline threat map with optional MaxMind City/ASN enrichment.
- Grouped findings, time-range filters, suppression rules, and asset inventory.
- Optional firewall response and notifications; automatic blocking is off by default.

**Image:** `ghcr.io/cybertekdynamic/apex-ai-network-analyzer:latest`  
**Platform:** `linux/amd64`  
**Ports:** `18420/tcp` dashboard; `15514/udp` syslog and Suricata EVE  
**Persistent data:** `/app/data`, writable by UID `99` / GID `100`

> The dashboard/API has no built-in authentication. Use a trusted management network or an authenticated TLS reverse proxy. Do not expose either port to the public Internet. AI conclusions require human verification. Logs and saved integration credentials in AppData are sensitive.

## Install on Unraid

### Community Applications

Once this repository has been published and accepted into Community Applications:

1. Open **Apps**, search for **Apex AI Network Analyzer**, and select **Install**.
2. Keep the Web UI mapping at `18420/tcp` and syslog at `15514/udp`, or change only the host-side ports.
3. Keep AppData at `/mnt/user/appdata/apex-ai-network-analyzer`, mapped to `/app/data`.
4. Enter the full URL of your Ollama server in `OLLAMA_URL`, including the scheme and port (normally `11434`). This required field starts blank; use an address reachable from the analyzer container.
5. Keep the model tag identical to the model installed in Ollama. MaxMind and firewall credentials are optional. For firewall response, open the advanced settings, select `FIREWALL_PROVIDER`, and fill in the shared `FIREWALL_*` fields for that provider only.
6. Apply the template and open **WebUI**. Confirm listener readiness and Ollama connectivity.

The [CA template](./unraid/apex-ai-network-analyzer.xml) and [512px icon](./unraid/icon.png) are included. Creating these files does **not** automatically publish a CA listing.

### Manual template installation

After the GitHub repository and GHCR image are public, run in the **Unraid terminal**:

```sh
mkdir -p /boot/config/plugins/dockerMan/templates-user
curl -fL https://raw.githubusercontent.com/cybertekdynamic/apex-ai-network-analyzer/main/unraid/apex-ai-network-analyzer.xml \
  -o /boot/config/plugins/dockerMan/templates-user/my-apex-ai-network-analyzer.xml
mkdir -p /mnt/user/appdata/apex-ai-network-analyzer
chown 99:100 /mnt/user/appdata/apex-ai-network-analyzer
```

Then open **Docker -> Add Container**, select the user template, and configure it as above. The container is not privileged and runs as numeric UID/GID `99:100` (the Unraid `nobody:users` ownership convention). Masked template fields conceal input in the UI; they are not encryption.

## Install with Docker Compose

On a Linux Docker host, after the first image has been published:

```sh
git clone https://github.com/cybertekdynamic/apex-ai-network-analyzer
cd apex-ai-network-analyzer
mkdir -p data
sudo chown 99:100 data
docker compose pull
docker compose up -d
docker compose ps
curl -f http://localhost:18420/healthz
```

Open `http://YOUR_DOCKER_HOST:18420/`. On Docker Desktop, create the data directory using the host OS; Linux `chown` is not a Windows command.

The supplied [Compose file](./docker-compose.yml) pulls the GHCR image. Its Ollama default is `http://host.docker.internal:11434`, with a Linux host-gateway mapping. If Ollama runs elsewhere, set `OLLAMA_URL` in an untracked `.env` file:

```dotenv
OLLAMA_URL=http://ollama.example.internal:11434
OLLAMA_MODEL=hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF:Q4_K_M
OLLAMA_NUM_CTX=8192
TZ=America/Chicago
```

Replace the example hostname. Ollama must listen on an interface reachable from the container, not only host loopback. `localhost` **inside a bridge-network container refers to that container**, not the Docker host. The image's standalone `OLLAMA_URL` default is `http://localhost:11434`; Compose and Unraid provide deployment-specific overrides.

Optional credentials can be entered in **Settings & Rules** after startup instead of committing them to Compose. Saved integration settings take precedence over their initial environment values.

### Build locally

From a source checkout with Docker installed:

```sh
docker build --check .
docker build --platform linux/amd64 -t ghcr.io/cybertekdynamic/apex-ai-network-analyzer:latest .
docker compose up -d --pull never
```

The image contains the application, templates, static map, and installed Python dependencies, not your data, tests, XML templates, `.env`, or GeoIP databases. No credential is declared as a Dockerfile `ENV` or `ARG`; supply credentials only at runtime.

## OPNsense syslog and Suricata EVE

1. In OPNsense, open **System -> Settings -> Logging / Targets** and add an enabled remote destination.
2. Choose **UDP**, enter the analyzer host's reachable address, and set destination port **15514** (or your published host UDP port).
3. Forward application `filterlog` for firewall events and `suricata` for IDS events. Include **info** level for EVE alerts; a warning-only severity filter will miss them. Forward additional system/authentication applications if desired.
4. Enable logging on the firewall rules whose traffic you want to collect. A remote target cannot forward events that the firewall never logs.
5. In **Services -> Intrusion Detection -> Administration**, configure Suricata interfaces/rules as appropriate and enable **EVE syslog output**. Apply the settings.
6. Confirm events appear under **All logs**, with formats `filterlog` and `suricata`. EVE is JSON; the separate fast-format **syslog alerts** option is not a substitute and may create duplicate alerts.

The OPNsense [IDS/IPS documentation](https://docs.opnsense.org/manual/ips.html) specifically describes EVE forwarding through a logging target with application `suricata` and level `info`. The analyzer accepts raw EVE JSON and EVE inside a syslog envelope on the same UDP port.

Allow inbound UDP only from trusted sources. UDP is unencrypted and best-effort; use a secure relay or VPN across untrusted networks. Dashboard health proves receiver readiness, not end-to-end sender delivery.

## Ollama models

Install Ollama separately and pull the selected model **on the Ollama server**:

```sh
ollama pull hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF:Q4_K_M
ollama list
```

The default is [Foundation-Sec-8B-Reasoning Q4_K_M](https://huggingface.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF), a security-oriented reasoning model. Its weights are roughly 5 GB; allow additional RAM/VRAM for the context cache and inference runtime. `OLLAMA_NUM_CTX=8192` is the starting context size, not a memory guarantee.

For comparison, a general instruction model such as `qwen2.5:7b-instruct` or `llama3.1:8b` can be selected after pulling it. Benchmark accuracy, JSON compliance, and latency against your own benign sample logs. CPU-only inference works but can be slow; increase `OLLAMA_TIMEOUT` if needed. No model is downloaded into the analyzer image.

Collection and the dashboard remain available without Ollama; model-based triage and chat require it. Keep the Ollama API private.

## Optional MaxMind GeoLite2

1. Obtain a MaxMind account and a license key with access to GeoLite2 downloads.
2. In **Settings & Rules -> Notifications & GeoIP -> GeoIP & Map**, enter the account ID and license key, then request a database update. Alternatively supply `MAXMIND_ACCOUNT_ID` and `MAXMIND_LICENSE_KEY` as runtime variables on first installation.
3. City and ASN databases are installed under `/app/data/geoip/`. Downloads use authenticated HTTPS, atomic file replacement, and reader reloads.
4. Configure your map's local-network label and anchor coordinates. New installs use the neutral placeholder `(0, 0)`, not a real location.

Existing root-level `GeoLite2-*.mmdb` files remain supported. You can also install licensed database files manually; they are intentionally excluded from Git and Docker build context. Lookups and map rendering are local after provisioning, with no external map tiles. Database updates and enabled public threat feeds still require outbound Internet access.

Never publish a populated template, `.env`, AppData, or a database backup. Settings API responses redact credentials, but the saved SQLite database and Docker runtime environment must still be protected.

## Optional firewall response and upgrades

Create a dedicated OPNsense API account, a Host(s) alias (default `apex_blocked_ips`), and a reviewed rule referencing that alias before configuring firewall response. Prefer verified TLS. Keep auto-block disabled until manual block/unblock and expiry behavior have been tested.

RFC1918/local addresses, protected inventory, the configured firewall, device-map addresses, and whitelisted ranges are guarded. **There are no site-specific network exemptions or seeded assets in new installs.** Add your own protected inventory and whitelist, especially if a lab uses addresses outside standard private ranges.

Back up the complete AppData directory before upgrading. Existing saved assets, labels, credentials, and settings are preserved. See [UPGRADE.md](./UPGRADE.md) for migration precautions and [GUIDE.md](./GUIDE.md) for the full configuration/API reference.

## Optional Authentication (Local Accounts or Okta OIDC)

Authentication is disabled by default (`AUTH_MODE=none`) for frictionless local deployments behind a trusted LAN or reverse proxy. Set any of the optional environment variables below to protect dashboard views and REST API endpoints:

- `AUTH_MODE`: `none` (default), `local`, or `okta` (auto-detects `local` when `ADMIN_USERNAME`/`ADMIN_PASSWORD` are set, or `okta` when `OKTA_ISSUER`/`OKTA_CLIENT_ID` are set).
- `SESSION_SECRET`: Secret for signing `HttpOnly`, `SameSite=Lax` session cookies (if unset, a random secret is automatically persisted to `/app/data/.session_secret`).
- `ADMIN_USERNAME` / `ADMIN_PASSWORD`: Optional bootstrap local admin credentials hashed with Argon2id/scrypt on startup. When `AUTH_MODE=local` and these are omitted, the first visit opens an interactive `/setup` screen to create your admin account.
- `APP_API_TOKEN`: Optional static Bearer / `X-API-Token` secret for scripts or webhooks when authentication is enabled.
- `OKTA_ISSUER`, `OKTA_CLIENT_ID`, `OKTA_CLIENT_SECRET`, `OKTA_REDIRECT_URI`, `OKTA_ALLOWED_GROUPS`: Optional Okta OIDC SSO with Authorization Code + PKCE (never called unless Okta is configured).

## Maintainer & Support

- Website: [Cybertek Dynamics LLC](https://cybertekdynamics.com)
- Unraid Support Forum: [Apex AI Network Analyzer support thread](https://forums.unraid.net/topic/201613-support-cybertek-dynamics-apex-ai-network-analyzer/)
- Bug reports: [GitHub Issues](https://github.com/cybertekdynamic/apex-ai-network-analyzer/issues)
- Support / Donate: [Support Apex AI Network Analyzer development](https://buy.stripe.com/8x24gA1ana1K8dH9dKgbm00)

## Publishing checklist

1. Make sure the [GitHub repository](https://github.com/cybertekdynamic/apex-ai-network-analyzer) is public and the [MIT license](./LICENSE) and [CA maintainer profile](./ca_profile.xml) are at its root.
2. Push `main`. The [Docker workflow](./.github/workflows/docker-publish.yml) uses `GITHUB_TOKEN` with `packages: write` to build `linux/amd64` and publish `:latest`.
3. After the first successful build, set the GHCR package visibility to **Public** in its package settings. Verify a pull without registry credentials before announcing the image or submitting to CA.
4. Push a version tag such as `v1.0.0` to publish `:1.0.0`, `:1.0`, and `:1`. Tag builds do not move `:latest`; `main` does.
5. Submit the repository through the [Community Applications submission flow](https://ca.unraid.net/submit/new). Run **Validate** and **Scan** against the published template and follow the review process. CA approval is separate from GitHub/GHCR publication.

For local verification:

```sh
python -m pip install -r requirements.txt
python -m py_compile main.py
python -c "import xml.etree.ElementTree as ET; ET.parse('ca_profile.xml'); ET.parse('unraid/apex-ai-network-analyzer.xml'); print('Both XML files are valid')"
python -m unittest discover -s tests -q
```

The dashboard's dependency-free JavaScript regression tests use Node.js 18 or newer:

```powershell
node --test .\tests\dashboard.test.cjs
```

## Third-party map data

The bundled `countries-110m.json` comes from [world-atlas](https://github.com/topojson/world-atlas), derived from Natural Earth public-domain data. Its permissive copyright notice is included in [static/LICENSE-world-atlas.txt](./static/LICENSE-world-atlas.txt). MaxMind databases are not distributed with this project; their own license terms apply.

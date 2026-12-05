# ASP Docker Compose Deployment

Chinese version: [README.zh.md](README.zh.md)

This package deploys ASP on a single Linux host with Docker Compose.

> Run every command from a deployment directory named `asp-compose`. Do not rename it, because the Docker Compose project name and named volume names would change.

## First deployment

Initialize and start ASP:

```bash
./scripts/init.sh
```

`init.sh` creates runtime directories, `compose.override.yaml`, and `.env`; generates random Django, PostgreSQL, Redis, and RustFS credentials; pulls images; runs database migrations; and starts services.

Check the deployment:

```bash
./scripts/doctor.sh
```

Create an administrator:

```bash
docker compose exec asp-web python manage.py createsuperuser
```

## Environment variables

Deployment settings are stored in `.env`. The generated random service credentials do not need to be changed manually. After initialization, do not change only the PostgreSQL, Redis, or RustFS password in `.env`, because application and server credentials would no longer match.

Set `WEBHOOK_SHARED_SECRET` (generate one with `openssl rand -hex 32`) and configure the same value as the `X-Webhook-Secret` header on Splunk, Kibana, and Wazuh webhook requests. Webhook requests are rejected when this secret is unset. Configure the senders and `.env` before restarting the application services.

After changing other `.env` settings, run:

```bash
docker compose up -d
./scripts/doctor.sh
```

## Local Wazuh demo

Start ASP Compose first and set `WEBHOOK_SHARED_SECRET` in its `.env`. Then, from `deploy/wazuh-lab`, start the local Wazuh Manager, Indexer, and Dashboard:

```powershell
docker compose --env-file ..\asp-compose\.env --profile setup run --rm wazuh-certs-generator
docker compose --env-file ..\asp-compose\.env --profile setup run --rm --no-deps wazuh-certs-permissions
docker compose --env-file ..\asp-compose\.env up -d
.\configure-integration.ps1
```

Generate certificates on the first launch; on later restarts, skip the first two commands. The integration forwards Wazuh alerts at level 3 or higher to ASP. The Wazuh Dashboard is available at `https://localhost:8444` (demo login `admin` / `SecretPassword`); ASP remains at `https://localhost:8443`. This password is for local demonstration only; do not expose these ports publicly. Send a simulated alert directly to the ASP webhook with:

```powershell
$env:WEBHOOK_SHARED_SECRET = (Select-String '^WEBHOOK_SHARED_SECRET=' ..\asp-compose\.env).Line.Split('=', 2)[1]
python .\simulate_wazuh_alerts.py --scenario brute_force
Remove-Item Env:\WEBHOOK_SHARED_SECRET
```

The simulator sends a Wazuh-shaped alert directly to ASP; it does not mean a Wazuh Agent is enrolled or that a real detection event was generated. The sender and ASP must use the same `WEBHOOK_SHARED_SECRET`.

## Elastic alerts and reports

In ASP, open **System Settings → SIEM → ELK**, enter the Elastic host and a dedicated API key, then use **Test** to verify the connection. Enable **Process alerts from index** and set **Action index** to the Elastic Security alert index (for example, `.alerts-security.alerts-*`). For a Kibana Action Connector, enter its corresponding index. The API key needs the permissions required by the connection test and to read the target index.

**Test** also checks that the Action index can be searched. If no indices match, create or select the actual alert index in Elastic and update this setting. Reading restricted indices such as `.alerts-*` also requires the API key to have the corresponding restricted-index read privilege. Ordinary `logs-*` documents do not become ASP alerts automatically; configure an Elastic Security alert index or a Kibana Action Connector alert index.

Check that these background services are running:

```bash
docker compose ps asp-worker-elk-action asp-worker-module asp-worker-case-analysis asp-worker-dashboard-cache
```

The Module worker acknowledges a Redis message only after successful processing. Failed messages remain pending and are reclaimed after five idle minutes; malformed JSON is written to the corresponding `<stream>:dead-letter` stream. If Redis trims a still-pending message because of the stream length limit, `XAUTOCLAIM` records its ID and reason in the dead-letter stream, but the original payload cannot be recovered. Use worker logs and Redis monitoring to investigate.

On first enable, the worker starts from the most recent polling interval. For a historical backfill, begin with a short time range and expand it as needed; each new alert may create a Case and queue an AI investigation, which uses the configured model quota. The date below is an example; replace it with the desired UTC start time:

```bash
docker compose run --rm asp-worker-elk-action python manage.py run_elk_action_worker --once --start-time 2026-11-29T00:00:00Z
```

First-time initialization and the upgrade script run database migrations. After real alerts arrive, allow the ELK, Module, Case Analysis, and Dashboard Cache workers to process them. The Dashboard exports aggregate CSV reports for 24 hours, 7 days, or 30 days; each Case page shows its AI investigation report.

AI investigation reports need an enabled LLM provider tagged `structured_output`. Add your own compatible provider under **System Settings → LLM Providers**, select that tag, test the connection, and save. You can also store your own provider environment variables in the deployment `.env`, then run `docker compose run --rm asp-migrate` to sync them and restart the Case Analysis worker. Do not use shared API keys or put real credentials in example files or Git.

Configure OTX, OpenCTI, and AbuseIPDB under **System Settings → Threat Intelligence**. AbuseIPDB checks public IP addresses only. Create your own API key with AbuseIPDB, then save and test it in the settings page. Do not put API keys in source code or commit them to Git.

## HTTPS certificates

The default HTTPS entrypoint is:

```text
https://<server>:443
```

If `certs/asp.crt` and `certs/asp.key` do not exist, the frontend generates a self-signed certificate on first start. For production, place the certificate files at:

```text
certs/asp.crt
certs/asp.key
```

Restart the frontend after replacing them:

```bash
docker compose restart asp-frontend
```

## Management UIs

- Redis Stack UI: `http://<server>:8001`
- RustFS Console: `http://<server>:9001`

The bind address and ports are controlled by `ASP_MANAGEMENT_BIND`, `ASP_REDIS_UI_PORT`, and `ASP_RUSTFS_CONSOLE_PORT` in `.env`. Restrict production access with a firewall or VPN.

## Custom content

`init.sh` creates:

```text
custom/modules/
custom/playbooks/
custom/data/modules/
custom/data/siem/
custom/data/playbooks/
custom/requirements.txt
```

After changing only Module, Playbook, or SIEM YAML definitions, run `Refresh / Validate` in the ASP Custom Console.

For new Python dependencies, update `custom/requirements.txt` and run:

```bash
docker compose run --rm asp-custom-deps
docker compose restart asp-web asp-worker-module asp-worker-playbook
./scripts/doctor.sh
```

## Compose customization

Keep supported settings in `.env`. Edit `compose.override.yaml` for service-level additions such as volumes, environment variables, or command overrides.

Do not edit the official `compose.yaml` directly; the latest release package overlays it during upgrades. Release packages do not contain `.env`, `compose.override.yaml`, `custom/`, `certs/`, or `logs/`.

## Operations

Check status and run complete diagnostics:

```bash
docker compose ps
./scripts/doctor.sh
```

View service logs:

```bash
docker compose logs --tail=100 <service>
docker compose logs -f <service>
```

Nginx and backend process logs are also written under `logs/`.

Restart, stop, and start services:

```bash
docker compose restart
docker compose stop
docker compose up -d
```

Do not run `docker compose down -v` unless you explicitly intend to delete all persistent data.

## Backup & Restore

Create a stopped full backup:

```bash
./scripts/backup.sh
```

Use a different backup root:

```bash
./scripts/backup.sh /mnt/asp-backups
```

Restore a full backup:

```bash
./scripts/restore.sh /path/to/asp-full-backup
```

A restore replaces the current deployment files and Docker named volumes. Before stopping services, the script verifies the backup manifest, SHA-256 checksums, archives, and Compose configuration.

## Upgrade

First create a full backup from the current deployment directory:

```bash
./scripts/backup.sh
```

Return to the parent directory, download and overlay the latest release package, then run the upgrade script from the new package:

```bash
cd ..
curl -fL -o asp-compose.tar.gz https://github.com/FunnyWolf/agentic-soc-platform/releases/latest/download/asp-compose.tar.gz &&
tar -xzf asp-compose.tar.gz &&
rm asp-compose.tar.gz &&
cd asp-compose &&
./scripts/upgrade.sh
```

The upgrade script updates images, stops the current application services, runs target-release upgrade operations and database migrations, starts services, and runs `doctor.sh`. Upgrades do not roll back automatically; use the full backup when a complete restore is required.

# Academic SOC — Stage 1 Setup Guide

A fully containerized, pedagogical Security Operations Center. Stage 1 brings up
the 7-service core stack on a single Docker network. No frontend, no shortcuts.

| Service          | Role                                   | Image                                |
| ---------------- | -------------------------------------- | ------------------------------------ |
| Wazuh Manager    | SIEM engine (agent + API + analysis)   | `wazuh/wazuh-manager:4.7.4`          |
| Wazuh Indexer    | OpenSearch log storage                 | `wazuh/wazuh-indexer:4.7.4`          |
| Wazuh Dashboard  | Alert UI                               | `wazuh/wazuh-dashboard:4.7.4`        |
| Elasticsearch    | Backend for Cortex only (internal)     | `elasticsearch:7.17.15`              |
| TheHive          | Incident / case management             | `strangebee/thehive:5.2`             |
| Cortex           | Automated observable analysis          | `thehiveproject/cortex:3.1.7`        |
| Grafana          | SOC dashboards                         | `grafana/grafana:10.4.2`             |

---

## 1. Prerequisites

| Resource          | Minimum             | Recommended         |
| ----------------- | ------------------- | ------------------- |
| RAM               | 8 GB                | 16 GB               |
| Free disk         | 30 GB               | 50 GB+              |
| CPU               | 4 vCPU              | 8 vCPU              |
| Docker Engine     | 20.10+              | 24.x or newer       |
| Docker Compose    | v2.0+               | v2.20+ (plugin)     |
| OS                | Linux / WSL2        | Linux               |

> The Wazuh Indexer, Elasticsearch, and TheHive are all JVM services. Running
> all three at once is what drives the 8 GB RAM floor. On a laptop, close other
> heavy apps before `docker compose up`.

---

## 2. Bring-up — exact commands in order

### 2.1 Clone and enter the infrastructure directory

```bash
git clone <your-repo-url> Acedemic-SOC
cd Acedemic-SOC/infrastructure
```

### 2.2 Create your secrets file

```bash
cp .env.example .env
# Edit .env and replace every ChangeMe_* value.
# INDEXER_PASSWORD MUST contain an uppercase letter AND a special character.
# Generate the Cortex secret with:
openssl rand -base64 64 | tr -d '\n'   # paste result into CORTEX_SECRET
```

### 2.3 Raise the kernel map-count limit (required by OpenSearch / Elasticsearch)

```bash
# Apply now (lost on reboot):
sudo sysctl -w vm.max_map_count=262144

# Persist across reboots:
echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-wazuh.conf
sudo sysctl -p /etc/sysctl.d/99-wazuh.conf
```

> **WSL2 users:** set this inside the WSL distro. If it resets, add it to
> `/etc/wsl.conf` or run the `sysctl -w` command each session.

### 2.4 Generate the TLS certificates (one-shot)

```bash
# Runs the wazuh-certs-generator container, which exits when done.
docker compose up wazuh-certs-generator

# Confirm it completed successfully:
docker compose ps -a wazuh-certs-generator   # State should be "Exited (0)"
```

### 2.5 Start the full stack

```bash
docker compose up -d

# Watch them come up (indexer first, then manager, then dashboard):
docker compose ps
docker compose logs -f wazuh.indexer
```

First boot takes several minutes: images pull, the security index initializes,
and Grafana installs the OpenSearch plugin. Be patient on the first run.

The stack includes three one-shot helper containers that **run once and exit 0**
— this is expected, not an error:

| Helper                    | Job                                                          |
| ------------------------- | ----------------------------------------------------------- |
| `wazuh-certs-generator`   | Generates the TLS certs into the `wazuh-certs` volume.      |
| `wazuh-security-init`     | Applies the custom `.env` passwords to the indexer security index (the image ships only demo password hashes), so nothing credential-bearing is committed to any config file. |
| `thehive-init`            | Fixes ownership (uid 1000) of TheHive's data volumes so JanusGraph/BerkeleyDB can start. |

```bash
docker compose ps -a    # the three helpers should show "Exited (0)"
```

> **Changing passwords later:** because `wazuh-security-init` seeds the indexer
> security index on first init, rotating `INDEXER_PASSWORD` / `DASHBOARD_PASSWORD`
> in `.env` requires re-running the init against a fresh security index — the
> simplest reset is `docker compose down -v && docker compose up -d`.

### 2.6 Tear down (data survives) / wipe (data destroyed)

```bash
docker compose down              # stops containers, KEEPS named volumes
docker compose down -v           # ALSO deletes volumes — full reset
```

---

## 3. Port & credentials reference

| UI               | URL                          | Default user   | Password (from `.env`) |
| ---------------- | ---------------------------- | -------------- | ---------------------- |
| Wazuh Dashboard  | https://localhost:443        | `admin`        | `INDEXER_PASSWORD`     |
| TheHive          | http://localhost:9000        | `admin@thehive.local` | `secret` (1st login, then change) |
| Cortex           | http://localhost:9001        | created on first launch | set during web setup |
| Grafana          | http://localhost:3000        | `admin`        | `GRAFANA_PASSWORD`     |

Other (non-UI) ports:

| Port   | Service        | Purpose                              |
| ------ | -------------- | ------------------------------------ |
| 1514   | Wazuh Manager  | Agent event ingestion (TCP)          |
| 1515   | Wazuh Manager  | Agent enrollment / registration      |
| 514    | Wazuh Manager  | Syslog (UDP)                         |
| 55000  | Wazuh Manager  | REST API                             |
| 9200   | Wazuh Indexer  | OpenSearch REST API (TLS)            |

> The Wazuh Dashboard serves **HTTPS with a self-signed cert** — your browser
> will warn on first visit. Accept the exception to proceed.

---

## 4. TheHive ↔ Cortex API key pairing

Cortex analyzes observables; TheHive sends them. They authenticate with an API
key you generate in Cortex and paste into TheHive.

### 4.1 First-time Cortex setup

1. Open **http://localhost:9001**.
2. Click **Update Database** (migrates the Elasticsearch index) — wait for green.
3. Create the **superadmin** account when prompted; log in.
4. Go to **Organizations → Add organization** (e.g. `soc-lab`).
5. Inside that org, **Add user** with the role **`read, analyze`**
   (e.g. `thehive-integration`).
6. On that user, click **Create API Key**, then **Reveal** and copy it.

### 4.2 Wire the key into TheHive

**Option A — config file (already scaffolded):**

1. Edit `config/thehive/application.conf`.
2. Replace `CORTEX_API_KEY_PLACEHOLDER` with the key from step 4.1.6.
3. Restart TheHive only:
   ```bash
   docker compose restart thehive
   ```

**Option B — TheHive UI:**

1. Log into TheHive (**http://localhost:9000**) as an org admin.
2. **Admin → Platform management → Cortex** (or org settings → Cortex).
3. Add server `http://cortex:9001`, paste the API key, **Test connection**.

### 4.3 Verify the link

In TheHive, open any case → add an observable (e.g. an IP) → **Analyze**.
The configured Cortex analyzers should appear as runnable jobs.

---

## 5. Health checks

Run these after the stack has been up for a few minutes.

```bash
# --- Wazuh Indexer (expects cluster JSON, 401 means it's up but auth-gated) ---
curl -sk -u admin:"$INDEXER_PASSWORD" https://localhost:9200/_cluster/health?pretty

# --- Wazuh Manager REST API (get a token) ------------------------------------
curl -sk -u wazuh-wui:"$API_PASSWORD" \
  -X POST "https://localhost:55000/security/user/authenticate?raw=true"

# --- Wazuh Dashboard ---------------------------------------------------------
curl -sk -o /dev/null -w "%{http_code}\n" https://localhost:443   # expect 200/302

# --- TheHive -----------------------------------------------------------------
curl -s http://localhost:9000/api/status | head        # expect JSON with versions

# --- Cortex ------------------------------------------------------------------
curl -s http://localhost:9001/api/status | head        # expect JSON

# --- Grafana -----------------------------------------------------------------
curl -s http://localhost:3000/api/health                # expect {"database":"ok"...}
```

Load `INDEXER_PASSWORD` / `API_PASSWORD` into your shell first:
```bash
set -a; source .env; set +a
```

---

## 6. Troubleshooting — the four most common failures

### 6.1 Wazuh Indexer exits immediately (`max_map_count`)
**Symptom:** `wazuh.indexer` container restarts in a loop; logs show
`max virtual memory areas vm.max_map_count [65530] is too low`.
**Fix:** you skipped step 2.3.
```bash
sudo sysctl -w vm.max_map_count=262144
docker compose up -d wazuh.indexer
```

### 6.2 Certificate errors on the Dashboard
**Symptom:** dashboard logs show
`unable to verify the first certificate` or `no such file ...certs/...pem`.
**Fix:** the cert generator never ran (or ran after the services started).
```bash
# Regenerate certs, then recreate the Wazuh services so they re-read them:
docker compose up wazuh-certs-generator
docker compose up -d --force-recreate wazuh.indexer wazuh.manager wazuh.dashboard
```
If you wiped volumes, certs live in the `wazuh-certs` volume — re-run the
generator after `docker compose down -v`.

### 6.3 TheHive JVM out-of-memory
**Symptom:** `thehive` exits with `OutOfMemoryError` or is OOM-killed (exit 137).
**Fix:** give the host more RAM or lower TheHive's heap. The heap is set via
`JVM_OPTS` in `docker-compose.yml`:
```yaml
environment:
  - JVM_OPTS=-Xms1g -Xmx1g     # raise to 2g if you have headroom, lower to 512m if not
```
Then `docker compose up -d thehive`. Also confirm Docker Desktop/WSL has enough
memory allocated (Settings → Resources, or `.wslconfig`).

### 6.4 "Port is already allocated"
**Symptom:** `Bind for 0.0.0.0:443 failed: port is already in use` (or 3000, 9000…).
**Fix:** something else owns the port.
```bash
sudo ss -ltnp | grep -E ':(443|3000|9000|9001|9200|55000)\b'   # find the offender
```
Stop that process, or remap the host side of the port in `docker-compose.yml`
(e.g. change `"443:5601"` to `"8443:5601"`), then `docker compose up -d`.

### 6.5 Indexer / Dashboard return `Unauthorized` with the custom password
**Symptom:** `curl -u admin:$INDEXER_PASSWORD ...` returns `Unauthorized`, or the
dashboard logs `Unable to retrieve version information from OpenSearch nodes`.
**Fix:** the `wazuh-security-init` step hasn't applied the custom passwords yet
(the indexer ships demo hashes). Check it ran:
```bash
docker compose logs wazuh-security-init   # expect "applied successfully"
docker compose up -d wazuh-security-init  # re-run if needed (idempotent)
```

### 6.6 Manager has no `ossec.conf` / all daemons down
**Symptom:** `wazuh-control status` shows everything "not running" and the log
says `Error reading XML file 'etc/ossec.conf'`.
**Cause:** something made `/var/ossec/etc` non-empty on first boot, so the image
skipped restoring its default config. Custom rules/integrations must therefore
be staged via `/wazuh-config-mount/...` (as this compose does), **not** mounted
directly into `/var/ossec/etc`. If you hit this, reset the manager state:
```bash
docker compose rm -sf wazuh.manager
docker volume rm infrastructure_wazuh-manager-config
docker compose up -d wazuh.manager
```

### 6.7 `analysisd` CRITICAL: "Error loading the rules"
**Symptom:** the manager starts but `wazuh-analysisd` exits with
`Group without any rule` / `Error loading the rules: custom_soc_rules.xml`.
**Cause:** a custom rules file with an **empty** `<group>` is invalid. Keep at
least one `<rule>` (the shipped placeholder is a valid no-op). After editing the
file, re-stage it (see §7.1).

---

## 7.1 Editing the Stage 3 rules / Stage 4 integration

Both files are staged through the image's `/wazuh-config-mount` directory, which
is copied into `/var/ossec` on container start. After editing the host file:

```bash
# NOTE: use --force-recreate, not `restart`. On Docker Desktop/WSL, editing a
# bind-mounted file invalidates the cached mount, so a plain `restart` fails.
docker compose up -d --force-recreate wazuh.manager
```

The files land at their target paths inside the container:
`/var/ossec/etc/rules/custom_soc_rules.xml` and
`/var/ossec/integrations/custom-thehive`.

---

## 7. Stage 1 deliverables checklist

- [ ] `infrastructure/` directory structure created exactly as specified
- [ ] `docker-compose.yml` validates: `docker compose config` exits 0
- [ ] `.env` created from `.env.example`; `.env` is git-ignored
- [ ] All 5 required secrets set in `.env` (INDEXER/API/DASHBOARD/GRAFANA/CORTEX)
- [ ] `vm.max_map_count=262144` applied
- [ ] `wazuh-certs-generator` runs once and exits `0`
- [ ] All 7 services reach a running state on `soc-network` (172.20.0.0/24)
- [ ] Wazuh Dashboard reachable at https://localhost:443
- [ ] TheHive reachable at http://localhost:9000 (BerkeleyDB, no Cassandra)
- [ ] Cortex reachable at http://localhost:9001 (Elasticsearch backend)
- [ ] Grafana reachable at http://localhost:3000 with OpenSearch plugin installed
- [ ] TheHive ↔ Cortex API key paired and analyzers visible
- [ ] Health-check curls in §5 all return success
- [ ] `wazuh-rules/custom_soc_rules.xml` mounted (placeholder for Stage 3)
- [ ] `integrations/wazuh_thehive.py` mounted (placeholder for Stage 4)
- [ ] Named volumes survive `docker compose down` (data persists)

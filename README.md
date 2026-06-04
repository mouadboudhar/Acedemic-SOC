# Academic SOC — Open-Source Security Operations Center

A fully containerized, end-to-end **Security Operations Center** built as a 4th-year
cybersecurity engineering capstone. It chains open-source tooling into a complete
**detection → response → threat-intelligence → visualization** pipeline and ships
with five custom detection rules, automated incident-case creation, automated
threat-intel enrichment, a live dashboard, and five reproducible attack
simulations.

```
   Endpoints            SIEM                Response            Threat Intel        Visualization
 ┌────────────┐    ┌──────────────┐    ┌──────────────┐    ┌──────────────┐    ┌──────────────┐
 │ linux-agent│    │ Wazuh Manager│    │   TheHive    │    │    Cortex    │    │   Grafana    │
 │  1 and 2   │──► │  + Indexer   │──► │   (cases)    │──► │  VirusTotal  │    │  SOC live    │
 │ (Wazuh     │    │  (rules,     │    │  auto-opened │    │  AbuseIPDB   │    │  dashboard   │
 │  agents)   │    │  alerts)     │    │  per alert   │    │  enrichment  │    │              │
 └────────────┘    └──────┬───────┘    └──────────────┘    └──────────────┘    └──────┬───────┘
                          └──────────────────── alerts indexed (OpenSearch) ──────────┘
```

---

## What it does

| Capability | Implementation |
| --- | --- |
| **Detection** | 5 custom Wazuh rules (SSH brute force, sudo privilege escalation, recon tooling, file-integrity tampering, web scanning), each mapped to MITRE ATT&CK |
| **Response** | A Wazuh integration auto-creates a **TheHive case** for every SOC alert, attaching the source IP as an observable |
| **Threat Intel** | An analyst runs **Cortex** analyzers (VirusTotal + AbuseIPDB) on the case's observables in one click |
| **Visualization** | A provisioned **Grafana** dashboard: alert volume, top rules, agent status, MITRE tactic breakdown, live critical-alert feed |
| **Validation** | 5 single-command attack simulations + a jury demo runner, each verifying the alert fired and the case opened |

---

## The stack

| Service | Role | Image | URL |
| --- | --- | --- | --- |
| Wazuh Manager | SIEM engine (agents, API, analysis) | `wazuh/wazuh-manager:4.7.4` | — (API `:55000`) |
| Wazuh Indexer | OpenSearch alert storage | `wazuh/wazuh-indexer:4.7.4` | `:9200` |
| Wazuh Dashboard | Alert exploration UI | `wazuh/wazuh-dashboard:4.7.4` | https://localhost:443 |
| TheHive | Incident / case management | `strangebee/thehive:5.2` | http://localhost:9000 |
| Cortex | Observable analysis (analyzers) | `thehiveproject/cortex:3.1.7` | http://localhost:9001 |
| Elasticsearch | Backend for Cortex only (internal) | `elasticsearch:7.17.15` | — |
| Grafana | SOC dashboards | `grafana/grafana:10.4.2` | http://localhost:3000 |
| linux-agent-1 / 2 | Monitored endpoints (attack targets) | built from `ubuntu:22.04` | SSH `:2221` / `:2222` |

All services share one Docker bridge network (`soc-network`) and persist to named volumes.

---

## Bring it up — one command

**Prerequisites:** Docker Engine 20.10+, Docker Compose v2, ~8 GB RAM free, and
`vm.max_map_count=262144` (the script raises it if it can).

```bash
git clone <your-repo-url> Acedemic-SOC
cd Acedemic-SOC

# 1. create your secrets file and fill in the values (passwords + the two
#    free-tier threat-intel API keys)
cp infrastructure/.env.example infrastructure/.env
#    edit infrastructure/.env  (VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY, *_PASSWORD…)

# 2. bring the whole environment up + run all bootstrap steps
./start.sh
```

`./start.sh` starts the stack, waits for every service, bootstraps the TheHive and
Cortex organisations/users/keys, wires the Wazuh→TheHive case integration, enables
the VirusTotal + AbuseIPDB analyzers from `.env`, and prints the access URLs. First
run pulls images and builds the agents (10–15 min); it is idempotent and safe to
re-run.

### Run the live attack demo

```bash
cd infrastructure/scenarios
./run_demo.sh            # interactive — press Enter between scenarios
./run_demo.sh --auto     # hands-free, fixed pauses
```

Each scenario launches an attack, then **verifies** the expected Wazuh rule fired
and the TheHive case opened.

---

## Access & credentials

| UI | URL | Login |
| --- | --- | --- |
| Grafana (SOC dashboard) | http://localhost:3000 | `admin` / `GRAFANA_PASSWORD` → folder **SOC** |
| TheHive (cases) | http://localhost:9000 | `wazuh@thehive.local` / `SocLab_TheHive2026!` (SOC analyst) |
| Cortex (analyzers) | http://localhost:9001 | `admin` / `SocLab_Cortex2026!` |
| Wazuh Dashboard | https://localhost:443 | `admin` / `INDEXER_PASSWORD` |

> Passwords come from `infrastructure/.env`. The `SocLab_*` values above are the
> lab defaults set during bootstrap — change them for anything beyond the lab.
> TheHive also has the built-in super-admin `admin@thehive.local` / `secret`
> (in the `admin` org; it cannot see SOC cases).

---

## Repository layout

```
Acedemic-SOC/
├── start.sh                       # one-command bring-up + bootstrap
├── README.md                      # this file
├── docs/
│   ├── technical_report.md        # full capstone technical report
│   ├── mitre_mapping.md           # rule → MITRE ATT&CK mapping table
│   └── runbooks/                  # 5 analyst runbooks (one per scenario)
└── infrastructure/
    ├── docker-compose.yml         # the 12-container stack
    ├── .env / .env.example        # secrets (git-ignored)
    ├── README-SETUP.md            # detailed manual setup reference
    ├── wazuh-rules/
    │   └── custom_soc_rules.xml   # the 5 custom detection rules
    ├── integrations/
    │   ├── wazuh_thehive.py        # Wazuh → TheHive case integration
    │   ├── setup_thehive.sh        # TheHive org/user/key bootstrap
    │   └── setup_cortex.sh         # Cortex org/user/key + analyzer bootstrap
    ├── grafana/provisioning/       # datasources + SOC dashboard JSON
    ├── endpoints/                  # the two monitored Ubuntu agents
    └── scenarios/                  # 5 attack simulations + run_demo.sh
```

---

## Documentation

- **[docs/technical_report.md](docs/technical_report.md)** — architecture, every rule
  explained, the integration walkthrough, dashboard design, results, lessons learned.
- **[docs/runbooks/](docs/runbooks/)** — analyst runbooks: triage, TheHive
  investigation, Cortex interpretation, escalation, and remediation, per scenario.
- **[docs/mitre_mapping.md](docs/mitre_mapping.md)** — the rule-to-ATT&CK mapping.
- **[infrastructure/README-SETUP.md](infrastructure/README-SETUP.md)** — manual,
  step-by-step bring-up if you prefer not to use `start.sh`.

---

## Teardown

```bash
cd infrastructure
docker compose down              # stop containers, keep data volumes
docker compose down -v           # also wipe all data (full reset)
```

> ⚠️ This is a **lab**. It runs with self-signed certificates, default-ish
> credentials, an unauthenticated demo posture (e.g. Cortex CSRF disabled for
> headless bootstrap), and deliberately vulnerable agents. Do not expose it to a
> network or reuse its configuration in production.

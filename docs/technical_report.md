# Academic SOC — Technical Report

**Project:** End-to-end open-source Security Operations Center
**Context:** 4th-year cybersecurity engineering capstone
**Stack:** Wazuh 4.7.4 · TheHive 5.2 · Cortex 3.1.7 · Grafana 10.4 · Docker Compose

---

## 1. Executive summary

This project delivers a complete, reproducible **Security Operations Center (SOC)**
that takes a security event from raw endpoint log all the way to an enriched,
analyst-ready incident — entirely with open-source tooling and a single
`docker compose` stack.

The platform implements the four pillars of SOC operations:

1. **Detection** — Wazuh agents on two Linux endpoints ship logs and file-integrity
   events to a Wazuh Manager, where **five custom correlation rules** (mapped to
   MITRE ATT&CK) detect SSH brute force, sudo-based privilege escalation, network
   reconnaissance tooling, sensitive-file tampering, and web scanning.
2. **Response** — every SOC alert is automatically converted into a **TheHive case**
   by a custom Wazuh integration, with the attack's source IP attached as an
   observable, giving an analyst an actionable incident with zero manual entry.
3. **Threat intelligence** — from inside the case, an analyst runs **Cortex**
   analyzers (VirusTotal and AbuseIPDB) against the observables in one click and
   gets reputation/abuse scoring back on the case.
4. **Visualization** — a provisioned **Grafana** dashboard gives a real-time SOC
   overview: alert volume, top rules, agent health, MITRE-tactic breakdown, and a
   live feed of critical alerts.

The whole pipeline is validated by **five single-command attack simulations** plus a
jury demo runner; in testing, all five scenarios fire their rule, open a case, and
appear on the dashboard — **5/5**. The platform is brought up from scratch with one
command (`./start.sh`) that also performs all service bootstrapping.

The value of the project is not only the working stack but the **engineering
required to make heterogeneous tools cooperate reliably** — documented in
§7 (Lessons learned), which covers the non-obvious failures solved along the way
(log-pipeline ownership, agent re-enrollment, correlation-rule interference,
headless API bootstrap, and dockerized-analyzer file sharing).

---

## 2. Architecture

### 2.1 Component overview

The stack is 12 containers on a single Docker bridge network (`soc-network`),
persisted to named volumes. Three are one-shot bootstrap jobs that exit `0`.

| Tier | Container | Role |
| --- | --- | --- |
| Endpoints | `linux-agent-1`, `linux-agent-2` | Ubuntu 22.04 + Wazuh agent; deliberately exposed SSH/Apache/recon tooling as attack targets |
| SIEM | `wazuh.manager` | Log analysis, the 5 custom rules, alerting, REST API, the TheHive integration |
| SIEM | `wazuh.indexer` | OpenSearch — stores `wazuh-alerts-*` and `wazuh-monitoring-*` |
| SIEM | `wazuh.dashboard` | Wazuh/OpenSearch-Dashboards alert UI |
| Response | `thehive` | Case management; one case per SOC alert |
| Threat Intel | `cortex` | Runs analyzer containers via the host Docker socket |
| Threat Intel | `elasticsearch` | Dedicated Cortex backend (internal only) |
| Visualization | `grafana` | SOC dashboard, provisioned from JSON |
| Bootstrap | `wazuh-certs-generator` | Generates the indexer/manager/dashboard TLS certs |
| Bootstrap | `wazuh-security-init` | Applies the `.env` passwords to the indexer security index |
| Bootstrap | `thehive-init` | Fixes data-volume ownership for TheHive's JanusGraph/Lucene |

### 2.2 Data flow

```
  ATTACK                                                          ANALYST
    │                                                                ▲
    ▼                                                                │
┌─────────────┐   logs (syslog/auth.log,    ┌──────────────────────────────────┐
│ linux-agent │   apache access.log) +      │           Wazuh Manager          │
│  (endpoint) │── FIM (syscheck, realtime) ►│  decoders → rules (incl. 5 custom)│
└─────────────┘   encrypted 1514/tcp        │            → ALERT                │
                                            └───────┬───────────────┬──────────┘
                                                    │               │
                           level ≥ 7 &              │               │  every alert
                           group soc_pedagogique     │               │  (filebeat)
                                                    ▼               ▼
                                       ┌──────────────────┐  ┌──────────────────┐
                                       │ wazuh-integratord│  │  Wazuh Indexer   │
                                       │  custom-thehive  │  │  (OpenSearch)    │
                                       └────────┬─────────┘  └────────┬─────────┘
                                  POST /api/v1/case │                  │ datasource
                                  + IP observable   ▼                  ▼
                                       ┌──────────────────┐  ┌──────────────────┐
                                       │     TheHive      │  │     Grafana      │
                                       │   (the CASE)     │  │  SOC dashboard   │
                                       └────────┬─────────┘  └──────────────────┘
                          analyst clicks "analyze" │ ▲ report
                                                   ▼ │
                                       ┌──────────────────┐    docker run analyzer
                                       │      Cortex      │──► VirusTotal / AbuseIPDB
                                       └──────────────────┘    (container per job)
```

**Two parallel sinks** branch off every alert: (1) `wazuh-integratord` invokes the
`custom-thehive` script for SOC-group alerts to open a case, and (2) Filebeat ships
**all** alerts to the Indexer, which Grafana reads. This separation means the
analyst-facing case workflow and the metrics dashboard are decoupled and each
fail independently.

### 2.3 Trust and transport

- Wazuh agent ↔ manager: AES-encrypted over `1514/tcp`, enrollment over `1515/tcp`.
- Indexer / dashboard / Grafana ↔ indexer: TLS (self-signed lab CA) on `9200`.
- Manager ↔ TheHive and TheHive ↔ Cortex: HTTP + bearer **API keys** on the
  internal network (`thehive:9000`, `cortex:9001`), never exposed to the host
  except via the published UI ports.

---

## 3. Detection rules

All five rules live in `infrastructure/wazuh-rules/custom_soc_rules.xml`, IDs
`≥ 100000` to avoid clashing with Wazuh built-ins. None of Wazuh's shipped rule
files are modified — each custom rule **extends** a built-in parent via `<if_sid>`
or `<if_matched_sid>`. Every rule carries the group tag `soc_pedagogique` (plus a
scenario tag), a `<mitre><id>`, and a plain-French `<info>`.

| ID | Name | Parent | Level | MITRE | Tactic |
| --- | --- | --- | --- | --- | --- |
| 100001 | SSH brute force | 5710 | 12 | T1110.001 | Credential Access |
| 100002 | Privilege escalation (sudo) | 5402 | 12 | T1548 | Privilege Escalation |
| 100003 | Suspicious process (nmap/nc) | 5400 | 9 | T1046 | Discovery |
| 100004 | File integrity violation | 550/554 | 15 | T1098 | Persistence |
| 100005 | Web error flood | 31101 | 8 | T1595 | Reconnaissance |

### 100001 — SSH Brute Force · T1110.001
```xml
<rule id="100001" level="12" frequency="6" timeframe="120">
  <if_matched_sid>5710</if_matched_sid>
  <same_source_ip/>
  ...
</rule>
```
Fires when the built-in *"attempt to login using a non-existent user"* (5710) is seen
**6+ times from the same source IP within 120 s** — the classic brute-force signature
(password guessing). `<same_source_ip/>` ties the events to one attacker.

### 100002 — Privilege Escalation via sudo · T1548
Child of 5402 (*successful sudo to root*); matches the command being `sudo -l`
(rights enumeration → `COMMAND=list`) or `sudo cat /etc/passwd` (account-file read).
These are reconnaissance steps an attacker performs after a foothold, before
escalating. Detection works through `auth.log`, because the agents do not run
`auditd` — running the recon command via `sudo` is what lands it in the log.

### 100003 — Suspicious Process · T1046
Child of 5400 (the sudo decoder group); a `<match>` on `nmap|nc -` flags execution
of network-discovery tooling. Detects internal port scanning / service enumeration.

### 100004 — File Integrity Violation · T1098
Child of the syscheck rules 550 (*integrity changed*) / 554 (*file added*), filtered
to `/etc/passwd`, `/etc/hosts`, or `/etc/sudoers`. Level **15 (critical)** — tampering
with account/authorisation files is account manipulation / persistence. Relies on
Wazuh **realtime FIM** (inotify), which is why the agents run `privileged`.

### 100005 — Web Error Flood · T1595
Frequency rule on 31101 (*web server 400 error*) with `<same_source_ip/>` — many 4xx
errors from one IP in a short window indicate active scanning / vulnerability probing.

> **Engineering note on the threshold.** Wazuh ships rule **31151** ("multiple web
> 400 errors from same IP", `frequency=14`) which correlates on the *same* parent
> 31101 and **flushes the shared per-SID event buffer at 14 matches**. Any custom
> rule with `frequency ≥ 14` on 31101 can therefore never accumulate enough events
> to fire. 100005 is set to **`frequency=13`** — the highest threshold that reliably
> fires *before* the built-in flush. (See §7.)

---

## 4. Response — Wazuh → TheHive integration

**File:** `infrastructure/integrations/wazuh_thehive.py` (mounted as
`/var/ossec/integrations/custom-thehive`).

When an alert matches the `<integration>` block in the manager's `ossec.conf`
(`<group>soc_pedagogique</group>`, `<alert_format>json</alert_format>`),
`wazuh-integratord` invokes the script with `argv = [alert_file, api_key, hook_url]`.
The script (standard library only — no `pip install` inside the manager):

1. Reads the alert JSON and keeps only alerts with `rule.level ≥ 7` (the floor for
   the SOC group — all five rules qualify).
2. Maps the Wazuh level to a TheHive severity (`≥15 → Critical`, `≥12 → High`,
   `≥7 → Medium`).
3. `POST /api/v1/case` with a French markdown description (rule, level, agent,
   source IP, timestamp, MITRE technique, raw log) and tags
   (`wazuh`, `rule_id:…`, `mitre:…`, the rule groups, `srcip:…`).
4. Best-effort attaches the **source IP as an `ip` observable** on the case
   (`POST /api/v1/case/{id}/observable`) — the artifact the analyst then enriches.
5. Logs the outcome to `/var/ossec/logs/integrations.log`
   (`OK: rule 100001 (level 12) -> case #6`), which the simulations grep to confirm.

**Bootstrap** (`setup_thehive.sh`): a fresh TheHive 5 only has the built-in `admin`
org (which cannot hold cases). The script creates the **`SOC`** organisation, an
`org-admin` user (`wazuh@thehive.local`) with an **API key**, sets a UI password, and
(`--wire`) injects the `<integration>` block into the manager and reloads it. The
API key lives in `ossec.conf` (manager volume), never in git.

### Cortex enrichment

**Bootstrap** (`setup_cortex.sh`): migrates the Cortex DB, creates the superadmin,
the **`SOC`** org and a `read/analyze/orgadmin` user with an API key, and enables the
**VirusTotal_GetReport** and **AbuseIPDB** analyzers configured with the API keys read
from `.env`. The Cortex org key is written to `.env` as `CORTEX_API_KEY` and passed to
TheHive (`docker-compose env → ${?CORTEX_API_KEY}` in `application.conf`) so the
**TheHive↔Cortex connector** comes up paired.

**Analyst path:** open a case → on its IP observable, *Analyze* → pick AbuseIPDB or
VirusTotal → TheHive submits the job to Cortex → Cortex launches the analyzer as a
sibling Docker container → the report (e.g. *AbuseIPDB score 100, 44 reports*; *VT
0/91*) syncs back onto the observable inside the case.

> The lab's attack source is the Docker gateway (a **private** IP), which threat-intel
> feeds have no data on; to demonstrate real reputation data, analyze a known-bad
> **public** IP observable.

---

## 5. Grafana dashboard

**Provisioned** from `infrastructure/grafana/provisioning/dashboards/soc-overview.json`
(folder **SOC**, auto-loaded on every `up`, **30 s auto-refresh**, default range 24 h).
Two provisioned OpenSearch datasources with fixed UIDs: `wazuh-alerts`
(`wazuh-alerts-*`) and `wazuh-monitoring` (`wazuh-monitoring-*`).

| Panel | Type | Query |
| --- | --- | --- |
| Alert volume over time | time-series (bars) | `count` over a `date_histogram(timestamp)` |
| Top triggered rules | table + gauge | `terms(rule.description)`, size 10 |
| Agent status | donut | `cardinality(id)` per `terms(status)`, monitoring DS, 30-min window |
| Alerts by MITRE tactic | pie | `terms(rule.mitre.tactic)` |
| Live critical-alert feed | table | `raw_data` filtered `rule.level:>=12`, key columns only |
| Header stats | 3× stat | total alerts, critical alerts, active agents |

**Design choices.** (1) **Agent status comes from a different index** — connection
state is not in `wazuh-alerts`, so that panel reads `wazuh-monitoring-*` (per-agent
`status`) via a second datasource, counting *unique agents per status* (cardinality)
to avoid double-counting periodic snapshots, with a 30-minute panel-level time
override so it always reflects current state. (2) **Stats reuse a histogram +
reducer** because the OpenSearch datasource rejects a bare metric with no bucket
aggregation. (3) The **live feed** uses `raw_data` plus a `filterFieldsByName`
transformation to keep only Time / Agent / Level / Rule / MITRE / Source-IP out of
the ~50 raw fields, with level-based colour thresholds. Every panel query was
validated against Grafana's `/api/ds/query` before shipping.

---

## 6. Attack simulation results

Five scripts in `infrastructure/scenarios/` (one per rule) plus `run_demo.sh`. Each
prints step-by-step output, triggers the attack, and **verifies** both the Wazuh
alert (Indexer search + `alerts.json`) and the TheHive case (`integrations.log`).

| # | Script | Attack | Rule | Result |
| --- | --- | --- | --- | --- |
| 1 | `01_ssh_bruteforce.sh` | 8× failed SSH login | 100001 | ✅ alert + case |
| 2 | `02_privilege_escalation.sh` | `sudo -l`, `sudo cat /etc/passwd` | 100002 | ✅ alert + case |
| 3 | `03_suspicious_process.sh` | `sudo nmap`, `sudo nc` | 100003 | ✅ alert + case |
| 4 | `04_file_integrity.sh` | append to `/etc/hosts` | 100004 | ✅ alert + case |
| 5 | `05_web_flood.sh` | 18× HTTP 404 | 100005 | ✅ alert + case |

Final validated run: **5/5 scenarios** fired their rule and opened a case
(cases #6, #9, #10, #12, #13), all visible in the live dashboard feed.
`run_demo.sh` chains the five with pauses (interactive or `--auto`), an environment
pre-flight, and a summary — sized for a ~10-minute presentation.

---

## 7. Lessons learned

The detection logic was the *easy* part; making four independent tools cooperate on
a Docker-Desktop/WSL2 host surfaced several non-obvious failures, each of which is a
genuine engineering lesson.

1. **A silent log pipeline breaks everything downstream.** Three of five rules
   depend on `/var/log/auth.log`, but `rsyslog` drops privileges to the `syslog`
   user while the agent entrypoint pre-created the log files as `root` — so rsyslog
   could not write them and the files stayed empty. The agent shipped nothing and
   the rules never fired, with *no error anywhere*. Fix: `chown syslog:adm` the log
   files in the entrypoint. **Lesson:** validate the data path end-to-end, not just
   the rule.

2. **Correlation rules interfere through shared state.** Custom rule 100005 could not
   fire at the spec'd "20 in 60 s" because Wazuh's built-in 31151 flushes the shared
   per-SID buffer at 14. **Lesson:** when extending a built-in correlation rule,
   account for *other* rules already correlating on the same parent.

3. **Ephemeral agents need force re-enrollment.** Rebuilding an agent wipes its key;
   the manager then rejects re-registration as a *duplicate agent name* and the agent
   silently ships nothing while still showing "Active". Fix: a `<force>` block in the
   manager `authd` config. **Lesson:** container immutability assumptions break
   stateful enrollment.

4. **Headless API bootstrap fights browser-oriented security.** Cortex pins a CSRF
   filter via `play.http.filters`, blocking REST bootstrap; it had to be disabled
   (`NoHttpFilters`) for the lab so org/user/key creation could be scripted (bearer
   auth, which TheHive uses, is unaffected). **Lesson:** automation-friendliness is a
   real selection criterion for SOC tooling.

5. **Dockerized analyzers need identical host/container paths.** Cortex launches each
   analyzer as a *sibling* container via the Docker socket and bind-mounts the job
   directory by absolute path; with a named volume the analyzer received an empty
   `/job` and died on `json.load(sys.stdin)`. Fix: a host bind mount at the **same
   path** (`/tmp/cortex-jobs`). **Lesson:** the Docker-socket pattern only works when
   the path means the same thing to the daemon and the caller.

6. **Editing bind-mounted files on Docker Desktop/WSL2 invalidates the mount.**
   In-place edits change the inode and stale the mount, so `restart`/`cp` fail; the
   workaround is `up -d --force-recreate` or streaming content via `docker exec … tee`.
   **Lesson:** know your runtime's file-sharing semantics.

7. **Tool-fit beats feature lists.** TheHive↔Cortex pairing, MITRE-tagged Wazuh rules,
   and Grafana's OpenSearch datasource each had quirks (org isolation, `frequency`
   off-by-context, "no bare count") that only the documentation and source revealed.
   **Lesson:** budget integration time, not just configuration time.

### Future work

- Promote TheHive **alerts** (deduplicated, analyst-triaged) instead of direct cases.
- Add **active response** (Wazuh `active-response`) to auto-block brute-force IPs.
- Grafana **alerting** on critical-alert spikes; ship logs to long-term storage.
- A second analyst tier of Cortex analyzers and **Cortex responders**.
- Re-enable CSRF and rotate all lab credentials for any non-lab deployment.

---

## Appendix — key paths

| What | Path |
| --- | --- |
| Stack definition | `infrastructure/docker-compose.yml` |
| Custom rules | `infrastructure/wazuh-rules/custom_soc_rules.xml` |
| TheHive integration | `infrastructure/integrations/wazuh_thehive.py` |
| Bootstrap scripts | `infrastructure/integrations/setup_thehive.sh`, `setup_cortex.sh` |
| Dashboard | `infrastructure/grafana/provisioning/dashboards/soc-overview.json` |
| Simulations | `infrastructure/scenarios/` |
| One-command bring-up | `start.sh` |
| MITRE mapping | `docs/mitre_mapping.md` |
| Runbooks | `docs/runbooks/` |

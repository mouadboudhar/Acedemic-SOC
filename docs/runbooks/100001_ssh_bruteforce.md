# Runbook — SSH Brute Force (Rule 100001)

| | |
| --- | --- |
| **Wazuh rule** | 100001 — *Force brute SSH detectée depuis une même adresse IP source* |
| **MITRE ATT&CK** | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) — Brute Force: Password Guessing |
| **Tactic** | Credential Access (TA0006) |
| **Severity** | Wazuh level 12 (High) → TheHive **High** |
| **Detection logic** | ≥ 6 failed SSH logins (parent rule 5710, *invalid user*) from the **same source IP** within **120 s** |

## What triggered this alert
An external source made repeated failed SSH authentication attempts against a
monitored endpoint (`linux-agent-1` / `linux-agent-2`), characteristic of automated
password guessing. A TheHive case was opened automatically with the source IP as an
`ip` observable.

## 1. Initial triage
1. Open the case in TheHive (**http://localhost:9000**, user `wazuh@thehive.local`).
2. Read the case description: note **Source IP**, **Agent**, **Timestamp**, and the
   raw log line (`Invalid user <name> from <ip>`).
3. Confirm scope in the Wazuh Dashboard / Grafana live feed — filter `rule.id:100001`:
   - **How many** failed attempts, over what window?
   - **One IP or many?** (credential stuffing vs. distributed brute force)
   - Targeted **usernames** — generic (`admin`, `root`, `test`) vs. real accounts.
4. Decide quickly: is this internet background noise (single IP, generic users, no
   success) or a focused attack (real usernames, sustained, or followed by a success)?

## 2. Investigation workflow in TheHive
1. On the case, open the **source IP observable**.
2. Search Wazuh for any **successful** login from the same IP after the failures:
   `rule.groups:authentication_success AND data.srcip:<ip>` — a success after a
   brute-force run is a likely **compromise**.
3. Check whether the **same IP** triggered other rules (recon 100003, sudo 100002) —
   pivot on `data.srcip:<ip>` across all rules; chained tactics raise confidence.
4. Add findings as **case tasks**/notes (timeline, accounts targeted, success y/n).

## 3. Interpreting Cortex results
Run **AbuseIPDB** and **VirusTotal** on the source IP observable (*Analyze*):
- **AbuseIPDB** *Abuse Confidence Score*:
  - **0** and *Usage: Reserved/Private* → the lab's Docker gateway (expected here).
  - **1–25** → low/uncertain; weigh other signals.
  - **> 50**, many *Reports* → known abusive host → **treat as malicious**.
- **VirusTotal** — detections / passive-DNS resolutions; a flagged IP with many
  malicious resolutions corroborates a real threat.
- A high AbuseIPDB score + a successful login = strong evidence of compromise.

## 4. Escalation criteria
Escalate to incident response (Tier 2 / on-call) if **any** of:
- A **successful** authentication from the brute-forcing IP.
- The IP has a **high AbuseIPDB score** *and* targeted **valid** accounts.
- The same source chained into other tactics (recon, privilege escalation, FIM).
- The targeted host is production / holds sensitive data.

Otherwise (single noisy IP, generic users, no success) handle as **low-priority** —
block and close.

## 5. Remediation
**Containment**
- Block the source IP at the host/network firewall (or Wazuh active-response).
- If a login succeeded: isolate the host, **force-reset** the affected account's
  password, and revoke its sessions/keys.

**Hardening**
- Enforce key-based SSH and set `PasswordAuthentication no`.
- `PermitRootLogin no`; restrict SSH to a bastion / allow-list.
- Deploy `fail2ban` or Wazuh active-response to auto-ban repeat offenders.
- Enforce MFA on remote access where possible.

**Closure**
- Document the IP, accounts, window, and verdict on the case; set resolution
  (True Positive / False Positive) and close.

## False positives / tuning
- A misconfigured backup job or monitoring probe hammering SSH can trigger this.
  Confirm the source is not an internal service before blocking; allow-list known
  scanners. Generic internet background scanning is a **true positive but low
  priority** — it is a real brute-force attempt that simply did not succeed.

# Runbook — Suspicious Process: Network Recon (Rule 100003)

| | |
| --- | --- |
| **Wazuh rule** | 100003 — *Processus suspect : outil de découverte réseau (nmap ou netcat)* |
| **MITRE ATT&CK** | [T1046](https://attack.mitre.org/techniques/T1046/) — Network Service Discovery |
| **Tactic** | Discovery (TA0007) |
| **Severity** | Wazuh level 9 (Medium) → TheHive **Medium** |
| **Detection logic** | Child of rule 5400 (sudo decoder group); command matches `nmap` or `nc -` |

## What triggered this alert
A network-discovery tool (**nmap** or **netcat**) was executed on a monitored
endpoint. After gaining a foothold, attackers map reachable hosts and services to
plan lateral movement — running scanners from *inside* the network is a strong
post-compromise indicator.

## 1. Initial triage
1. Open the case; note the **command/arguments**, the **invoking user**, and the
   **agent**.
2. Read the arguments — what was the **target/port range**?
   - `127.0.0.1` / localhost → low impact (possibly a sysadmin self-check).
   - **Internal subnets** (`10.0.0.0/8`, `172.16/12`, `192.168/16`) or many hosts →
     active **internal reconnaissance**, higher concern.
3. Is the user a **network/sysadmin** with a legitimate reason, or an account that has
   no business running scanners?

## 2. Investigation workflow in TheHive
1. Review the command and user in the case.
2. Pivot in Wazuh on the **agent** and **user**:
   - **How did the tool get there / get run?** Preceded by a suspicious login, brute
     force (100001), or sudo enumeration (100002)?
   - Other recon in the same window (repeated scans, sweeping ports/hosts).
   - Any **outbound netcat** sessions (possible reverse shell / C2) — inspect
     `nc` arguments for `-e`, listener mode (`-l`), or connections to external IPs.
3. Build a timeline; if a **scan target IP** is external, add it as an observable.

## 3. Interpreting Cortex results
- For host-local scans there is no useful IP to enrich — the verdict rests on
  **user + intent + sequencing**.
- If netcat connected to an **external** IP (possible exfil/C2), add that IP as an
  observable and run **AbuseIPDB / VirusTotal**; a flagged destination strongly
  suggests malicious tooling rather than admin troubleshooting.

## 4. Escalation criteria
Escalate if **any**:
- The scan targets **internal subnets / multiple hosts** (lateral-movement prep).
- Netcat is used as a **reverse shell / listener**, or connects to a flagged external
  IP.
- The activity **chains** from a prior intrusion signal (100001/100002).
- The invoking account should not be running recon tooling.

A single localhost `nmap` by a known admin is usually a **benign true positive**.

## 5. Remediation
**Containment**
- If malicious: isolate the host, terminate the offending process and any netcat
  sessions, and block external destinations observed.
- Preserve the binary/args for forensics before cleanup.

**Hardening**
- Remove recon tooling (`nmap`, `netcat`) from production images; ship minimal hosts.
- Restrict who can run such tools (sudo scoping); enable command/process auditing
  (`auditd`/execve logging) for higher-fidelity future detection.
- Network segmentation + egress filtering to limit scan reach and C2.

**Closure**
- Document target scope, tool, user, and verdict; close.

## False positives / tuning
- Sysadmins and monitoring tools legitimately use `nmap`/`nc`. Tune by allow-listing
  known admin hosts/accounts; keep the rule for unexpected users or internal-subnet
  targets. Note: because detection is via `sudo`, only sudo-run tooling is caught —
  enabling `auditd` would broaden coverage to non-sudo execution.

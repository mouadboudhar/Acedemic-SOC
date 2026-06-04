# Runbook — Privilege Escalation via sudo (Rule 100002)

| | |
| --- | --- |
| **Wazuh rule** | 100002 — *Tentative d'élévation de privilèges (sudo -l ou sudo cat /etc/passwd)* |
| **MITRE ATT&CK** | [T1548](https://attack.mitre.org/techniques/T1548/) — Abuse Elevation Control Mechanism |
| **Tactic** | Privilege Escalation (TA0004) |
| **Severity** | Wazuh level 12 (High) → TheHive **High** |
| **Detection logic** | Child of rule 5402 (*successful sudo to root*); command is `sudo -l` (rights enumeration) or `sudo cat /etc/passwd` (account-file read) |

## What triggered this alert
A user invoked `sudo` to **enumerate their privileges** (`sudo -l`) or to **read the
account file** (`sudo cat /etc/passwd`). On its own this is reconnaissance that
typically *precedes* a privilege-escalation attempt — frequently a sign that an
attacker who has gained a foothold is mapping their options.

## 1. Initial triage
1. Open the case; note the **invoking user** (`srcuser` in the raw log), the **agent**,
   and the **command**.
2. Is the user a **human admin** doing legitimate work, an **automation account**, or a
   **low-privilege / service** account that should never run these commands?
3. Correlate timing: did this **follow a brute force (100001)** or a suspicious login
   from the same host/IP? A foothold + sudo enumeration is a classic kill-chain step.

## 2. Investigation workflow in TheHive
1. Review the case description (user, command, timestamp, agent).
2. Pivot in Wazuh on the **agent** and **user**:
   - Prior auth events — how/when did this user log in? From where?
   - Other sudo activity by the same user (`rule.groups:sudo AND data.srcuser:<user>`)
     — look for escalation attempts *after* the enumeration (`sudo su`, editing
     `/etc/sudoers`, `sudo bash`).
   - Recon tooling (rule 100003) or FIM changes (100004) on the same host.
3. Capture the user's expected role (least-privilege baseline) as a case note.

## 3. Interpreting Cortex results
This alert has **no network observable** by default (it is host-local). Enrichment
focuses on **context**, not IP reputation:
- If the session originated from a remote IP (visible via the preceding login event),
  add that IP as an observable and run **AbuseIPDB / VirusTotal**.
- Otherwise, the decision is driven by **user legitimacy + sequencing**, not Cortex.

## 4. Escalation criteria
Escalate if **any**:
- The invoking account is **not supposed** to have/use sudo, or is a service account.
- The enumeration is **followed by** an actual escalation (`/etc/sudoers` edit, shell
  as root, new privileged user) — combine with rule **100004** if `/etc/sudoers`
  changed.
- It chains from a prior intrusion signal (brute force, anomalous login).
- The host is production / sensitive.

Routine `sudo -l` by a known administrator during normal hours is typically a
**benign true positive** — verify and close.

## 5. Remediation
**Containment**
- If illegitimate: suspend/lock the account, kill its sessions, isolate the host.
- Review `sudoers` for unauthorized grants; revert any unauthorized changes.

**Hardening**
- Apply **least privilege** — remove unnecessary sudo rights; scope `sudoers`
  commands instead of `ALL`.
- Require **password** (not NOPASSWD) for sensitive sudo; enable sudo I/O logging.
- Alert on `sudoers` modification (rule 100004 already covers `/etc/sudoers`).

**Closure**
- Record the user, command, legitimacy verdict, and any privilege changes; close.

## False positives / tuning
- Administrators legitimately run `sudo -l` and read `/etc/passwd`. The signal value
  is in **who** runs it and **what surrounds it** — tune by allow-listing known admin
  accounts/hosts if volume is high, but keep the rule for service/low-priv accounts.

# Runbook — File Integrity Violation (Rule 100004)

| | |
| --- | --- |
| **Wazuh rule** | 100004 — *Violation d'intégrité sur un fichier système sensible (/etc/passwd, /etc/hosts, /etc/sudoers)* |
| **MITRE ATT&CK** | [T1098](https://attack.mitre.org/techniques/T1098/) — Account Manipulation |
| **Tactic** | Persistence (TA0003) |
| **Severity** | Wazuh level **15 (Critical)** → TheHive **Critical** |
| **Detection logic** | Child of syscheck rules 550 (*integrity changed*) / 554 (*file added*), filtered to `/etc/passwd`, `/etc/hosts`, `/etc/sudoers` (realtime FIM) |

## What triggered this alert
Wazuh's File Integrity Monitoring detected a **modification or addition** to a
sensitive system file that governs **accounts and authorisation**. Tampering with
these files is a common **persistence / privilege** technique (adding a user, granting
sudo, hijacking name resolution). This is **critical** — treat with urgency.

## 1. Initial triage
1. Open the case; note **which file** changed, the **agent**, and the **timestamp**.
2. Identify the change: in the Wazuh Dashboard, open the syscheck event for the file —
   it shows **before/after hashes**, size, and modification time. With
   `report_changes` enabled, the **diff** of the content is available.
3. Was there a **change window**? Correlate with any **legitimate change** (package
   update, user-management task, configuration management run) at that time.
4. Per-file meaning:
   - `/etc/passwd` → a **new/modified account** (possible backdoor user).
   - `/etc/sudoers` → a **privilege grant** (possible escalation/persistence).
   - `/etc/hosts` → **name-resolution hijack** (redirect updates/traffic, defeat
     blocklists).

## 2. Investigation workflow in TheHive
1. Review the case (file, agent, time).
2. Pivot in Wazuh on the **agent** around the change time:
   - **Who** made the change? Look for preceding `sudo` (rule 100002), a shell, or a
     `useradd`/`usermod`/`visudo` event.
   - A **chain** — login → sudo enumeration → `/etc/sudoers` edit — is a high-confidence
     intrusion.
3. Inspect the actual diff: a **new UID-0 account**, an unexpected `NOPASSWD: ALL`
   sudoers line, or a malicious `/etc/hosts` entry are immediate red flags.
4. Record the exact change and attribution as case notes.

## 3. Interpreting Cortex results
- This is a **host integrity** event; there is usually no IP to enrich directly.
- If a **malicious `/etc/hosts` entry** points to an external IP/domain, add that
  **IP/domain as an observable** and run **VirusTotal / AbuseIPDB** — a flagged
  destination confirms intent (e.g. redirecting to attacker infrastructure).

## 4. Escalation criteria
**Escalate immediately** (this is critical by default) if **any**:
- A **new privileged account** or **sudoers grant** was added.
- The change is **not** tied to an approved change/automation.
- It chains from another intrusion signal (100001/100002/100003).
- `/etc/hosts` was pointed at suspicious infrastructure.

Only de-escalate if the change is **conclusively** matched to an approved, attributed
maintenance action.

## 5. Remediation
**Containment**
- **Isolate the host** if attribution is unknown or malicious.
- **Revert** the file to a known-good version (configuration management / backup);
  remove backdoor accounts (`userdel`), unauthorized sudoers entries, and rogue
  `/etc/hosts` lines.
- Rotate credentials/keys on the host; hunt for additional persistence
  (cron, systemd units, SSH `authorized_keys`).

**Hardening**
- Restrict write access to these files; consider immutable attributes where viable.
- Keep realtime FIM enabled on all sensitive paths; baseline and alert on drift.
- Enforce change management so legitimate edits are pre-approved and attributable.

**Closure**
- Document the file, exact change, attribution, remediation, and root cause; close
  as True/False positive.

## False positives / tuning
- Legitimate admin actions and automation (Ansible, package post-install) modify
  these files. The discriminator is **attribution + approval**, not the event itself.
  Suppress only *specific, attributed* change windows — never blanket-disable FIM on
  account/authorisation files.

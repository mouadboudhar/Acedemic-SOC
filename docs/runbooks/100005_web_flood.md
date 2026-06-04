# Runbook — Web Error Flood / Scanning (Rule 100005)

| | |
| --- | --- |
| **Wazuh rule** | 100005 — *Flood d'erreurs web 4xx depuis une même adresse IP source (scan actif)* |
| **MITRE ATT&CK** | [T1595](https://attack.mitre.org/techniques/T1595/) — Active Scanning |
| **Tactic** | Reconnaissance (TA0043) |
| **Severity** | Wazuh level 8 (Medium) → TheHive **Medium** |
| **Detection logic** | Frequency rule on 31101 (*web 400 error*) with `same_source_ip`: ≥ 13 HTTP 4xx errors from one IP within 60 s |

## What triggered this alert
A single source generated a burst of HTTP **4xx** errors against the Apache server on
a monitored endpoint — the signature of **active scanning**: a vulnerability scanner
or directory brute-forcer probing for hidden paths, admin panels, or exploitable
endpoints. This is usually **pre-attack reconnaissance**.

> Note: Wazuh's built-in rule **31151** also fires on this pattern at 14 events;
> 100005 is tuned to **13** to fire just before the built-in flushes the shared
> counter (see the technical report). Expect both to appear for heavy floods.

## 1. Initial triage
1. Open the case; note the **source IP**, the **agent**, and the **timestamp**.
2. Characterise the scan in the Wazuh Dashboard / Grafana (`rule.id:100005` or the web
   access logs for that IP):
   - **Volume & rate** — how many 4xx, how fast?
   - **URL patterns** — random 404s (dir brute force: `/admin`, `/.env`, `/wp-login`),
     or targeted probes for known CVEs?
   - Any **2xx/3xx** mixed in → the scanner **found** something that exists.
3. Is the source **external** (internet scanner) or **internal** (potential
   post-compromise lateral recon)?

## 2. Investigation workflow in TheHive
1. Review the case (source IP, agent, time).
2. On the **source IP observable**, pivot in Wazuh:
   - Did the same IP later get a **2xx on a sensitive path**, attempt **SQLi/LFI/RCE**
     (rules 31103/31104+), or move to **SSH brute force (100001)**?
   - Is this IP scanning **multiple agents**?
3. Check the targeted app: are the probed paths present/vulnerable? Note any path that
   returned success.

## 3. Interpreting Cortex results
Run **AbuseIPDB** and **VirusTotal** on the source IP:
- **AbuseIPDB** high score with a *Web App Attack / Brute-Force* category → a known
  scanning host → confirms malicious intent.
- **VirusTotal** flagged IP / malicious resolutions corroborates.
- Many scanners are **opportunistic internet noise** (low/medium score) — real, but
  low priority unless they found something. A **private** source IP (the lab gateway)
  returns no intel; for a real demo, enrich a public scanner IP.

## 4. Escalation criteria
Escalate if **any**:
- The scan **transitioned to exploitation** (SQLi/LFI/RCE attempts, a 2xx on an
  admin/sensitive path).
- The source has a **high AbuseIPDB score** *and* targeted a real/vulnerable app.
- The source is **internal** (suggests an already-compromised host doing recon).
- The web app is production / internet-facing with sensitive data.

Generic internet scanning with only 404s and no follow-up is a **true positive, low
priority** — block and monitor.

## 5. Remediation
**Containment**
- Block / rate-limit the source IP at the WAF / reverse proxy / firewall (or Wazuh
  active-response).
- If exploitation succeeded: isolate the app, preserve logs, and begin web-incident
  response on the affected endpoint.

**Hardening**
- Put the app behind a **WAF**; enable rate-limiting and request throttling.
- Remove/secure exposed sensitive paths; ensure proper 401/403 on protected routes.
- Patch the web stack; reduce information disclosure in error pages.
- Use a reputation/geo blocklist for known scanners where appropriate.

**Closure**
- Document the source IP, scan profile (paths/volume), whether anything was found,
  and verdict; close.

## False positives / tuning
- Legitimate crawlers, uptime monitors, and broken links produce 4xx bursts. Confirm
  the source/user-agent before blocking and allow-list known good crawlers. The rule
  is intentionally noise-tolerant (a single burst is low severity); prioritise sources
  that **progress** from scanning to exploitation.

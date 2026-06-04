# Analyst Runbooks

Operational response procedures for each custom SOC detection rule. Every runbook
follows the same structure: **what triggered it → initial triage → TheHive
investigation → interpreting Cortex results → escalation criteria → remediation →
false positives**.

| Rule | Scenario | MITRE | Severity | Runbook |
| --- | --- | --- | --- | --- |
| 100001 | SSH brute force | T1110.001 — Brute Force | High | [100001_ssh_bruteforce.md](100001_ssh_bruteforce.md) |
| 100002 | Privilege escalation (sudo) | T1548 — Abuse Elevation Control | High | [100002_privilege_escalation.md](100002_privilege_escalation.md) |
| 100003 | Suspicious process (nmap/nc) | T1046 — Network Service Discovery | Medium | [100003_suspicious_process.md](100003_suspicious_process.md) |
| 100004 | File integrity violation | T1098 — Account Manipulation | Critical | [100004_file_integrity.md](100004_file_integrity.md) |
| 100005 | Web error flood | T1595 — Active Scanning | Medium | [100005_web_flood.md](100005_web_flood.md) |

## Standing references
- **TheHive** (cases): http://localhost:9000 — `wazuh@thehive.local` / `SocLab_TheHive2026!`
- **Cortex** (analyzers): http://localhost:9001 — `admin` / `SocLab_Cortex2026!`
- **Grafana** (SOC dashboard): http://localhost:3000 — folder **SOC**
- **Wazuh Dashboard** (alert hunting): https://localhost:443

## Triage at a glance
1. Open the TheHive case → read description (rule, agent, source IP, timestamp, raw log).
2. Confirm scope in Wazuh/Grafana → pivot on the **source IP** / **agent** / **user**.
3. Run **Cortex** analyzers on any **network observable** (public IPs only return
   useful intel).
4. Apply the rule's **escalation criteria**; escalate chained/successful attacks.
5. **Contain → harden → close** with a verdict (True/False Positive).

> See [`../technical_report.md`](../technical_report.md) for architecture and detection
> logic, and [`../mitre_mapping.md`](../mitre_mapping.md) for the full ATT&CK mapping.

#!/usr/bin/env python3
# =============================================================================
# Wazuh -> TheHive 5 integration (Stage 4).
#
# Mounted into the Wazuh Manager at /var/ossec/integrations/custom-thehive and
# invoked by wazuh-integratord when an alert matches the <integration> block in
# ossec.conf. When a HIGH-severity SOC alert fires, this script creates a Case
# in TheHive 5 via its REST API, carrying the alert title, severity, source IP
# and timestamp.
#
# wazuh-integratord calls the script with positional arguments:
#     argv[1] = path to the alert file (JSON)
#     argv[2] = API key   (from <api_key> in the ossec.conf <integration> block)
#     argv[3] = hook URL   (from <hook_url>, e.g. http://thehive:9000)
#
# Implementation notes:
#   - Standard library only (no `requests`) so no pip install is needed inside
#     the manager container.
#   - Only alerts with rule.level >= MIN_LEVEL become cases. The <integration>
#     block already scopes delivery to the `soc_pedagogique` group (our five
#     Stage 3 SOC rules), so MIN_LEVEL is just a floor — set to 7 so every SOC
#     scenario (levels 8..15) opens a case for the Stage 7 demo.
#   - Everything is logged to /var/ossec/logs/integrations.log for debugging.
# =============================================================================
import sys
import json
from datetime import datetime, timezone
from urllib import request, error

# --- Wazuh integratord argument positions (see slack.py: ALERT_INDEX=1, etc.)
ALERT_INDEX = 1
APIKEY_INDEX = 2
HOOK_INDEX = 3

LOG_FILE = "/var/ossec/logs/integrations.log"
MIN_LEVEL = 7             # floor for the soc_pedagogique group: all 5 SOC rules
HTTP_TIMEOUT = 10         # seconds


def log(message: str) -> None:
    """Append a timestamped line to the Wazuh integrations log."""
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    try:
        with open(LOG_FILE, "a") as handle:
            handle.write(f"{stamp} custom-thehive: {message}\n")
    except OSError:
        pass


def severity_from_level(level: int) -> int:
    """Map a Wazuh rule level (0-15) to a TheHive severity (1..4)."""
    if level >= 15:
        return 4   # Critical
    if level >= 12:
        return 3   # High
    if level >= 7:
        return 2   # Medium
    return 1       # Low


def find_srcip(alert: dict) -> str:
    """Best-effort extraction of a source IP from common alert locations."""
    data = alert.get("data", {}) or {}
    for key in ("srcip", "src_ip"):
        value = data.get(key)
        if value:
            return str(value)
    if alert.get("srcip"):
        return str(alert["srcip"])
    return ""


def build_case(alert: dict):
    """Translate a Wazuh alert dict into a TheHive 5 case payload + srcip."""
    rule = alert.get("rule", {}) or {}
    agent = alert.get("agent", {}) or {}

    level = int(rule.get("level", 0))
    rule_id = str(rule.get("id", "?"))
    description = rule.get("description", "Wazuh alert")
    groups = rule.get("groups", []) or []
    mitre_ids = ((rule.get("mitre", {}) or {}).get("id", [])) or []
    agent_name = agent.get("name", "?")
    timestamp = alert.get("timestamp", "")
    srcip = find_srcip(alert)
    full_log = (alert.get("full_log", "") or "").strip()

    # ---- tags (deduplicated, order-preserving) ------------------------------
    tags = ["wazuh", f"rule_id:{rule_id}", f"wazuh_level:{level}",
            f"agent:{agent_name}"]
    tags += [f"mitre:{m}" for m in mitre_ids]
    tags += list(groups)
    if srcip:
        tags.append(f"srcip:{srcip}")
    seen, unique_tags = set(), []
    for tag in tags:
        if tag not in seen:
            seen.add(tag)
            unique_tags.append(tag)

    # ---- markdown description ----------------------------------------------
    body = [
        f"**Règle Wazuh :** {rule_id} — {description}",
        f"**Sévérité Wazuh :** niveau {level}",
        f"**Agent :** {agent_name}",
        f"**Adresse IP source :** {srcip or 'N/A'}",
        f"**Horodatage :** {timestamp or 'N/A'}",
        f"**MITRE ATT&CK :** {', '.join(mitre_ids) if mitre_ids else 'N/A'}",
        f"**Groupes :** {', '.join(groups) if groups else 'N/A'}",
    ]
    if full_log:
        body.append("\n**Log brut :**\n```\n" + full_log[:2000] + "\n```")

    case = {
        "title": f"[Wazuh] {description}",
        "description": "\n\n".join(body),
        "severity": severity_from_level(level),
        "tlp": 2,
        "pap": 2,
        "flag": level >= 15,
        "tags": unique_tags,
    }
    return case, srcip


def http_post(url: str, api_key: str, payload: dict):
    """POST JSON to TheHive with bearer auth. Returns (status, body)."""
    data = json.dumps(payload).encode("utf-8")
    req = request.Request(url, data=data, method="POST")
    req.add_header("Authorization", f"Bearer {api_key}")
    req.add_header("Content-Type", "application/json")
    try:
        with request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (error.URLError, OSError) as exc:
        return 0, str(exc)


def main(argv) -> None:
    if len(argv) < 4:
        log(f"ERROR: wrong arguments: {argv}")
        sys.exit(1)

    alert_file = argv[ALERT_INDEX]
    api_key = argv[APIKEY_INDEX]
    hook_url = argv[HOOK_INDEX].rstrip("/")

    try:
        with open(alert_file) as handle:
            alert = json.load(handle)
    except (OSError, ValueError) as exc:
        log(f"ERROR: cannot read alert file '{alert_file}': {exc}")
        sys.exit(1)

    rule = alert.get("rule", {}) or {}
    level = int(rule.get("level", 0))
    rule_id = rule.get("id", "?")

    if level < MIN_LEVEL:
        log(f"skip: rule {rule_id} level {level} < {MIN_LEVEL} (not high severity)")
        return

    payload, srcip = build_case(alert)
    status, body = http_post(f"{hook_url}/api/v1/case", api_key, payload)

    if status in (200, 201):
        try:
            parsed = json.loads(body)
            case_id = parsed.get("_id", "?")
            case_no = parsed.get("number", "?")
        except ValueError:
            case_id = case_no = "?"
        log(f"OK: rule {rule_id} (level {level}) -> case #{case_no} ({case_id})")

        # Best-effort: attach the source IP as an observable (IOC) on the case.
        if srcip and case_id != "?":
            obs = {"dataType": "ip", "data": srcip, "tlp": 2,
                   "message": f"Source IP from Wazuh rule {rule_id}",
                   "tags": ["wazuh", f"rule_id:{rule_id}"]}
            o_status, _ = http_post(f"{hook_url}/api/v1/case/{case_id}/observable",
                                    api_key, obs)
            log(f"observable ip={srcip} on case {case_id} -> HTTP {o_status}")
    else:
        log(f"ERROR: rule {rule_id} -> TheHive HTTP {status}: {body[:500]}")
        sys.exit(1)


if __name__ == "__main__":
    main(sys.argv)

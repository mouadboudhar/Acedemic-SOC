#!/usr/bin/env bash
# =============================================================================
# Stage 4 — TheHive 5 bootstrap for the Wazuh -> TheHive integration.
#
# A fresh TheHive 5 only ships the built-in `admin` org (which cannot hold
# cases). This script idempotently creates:
#   - an organisation "SOC"
#   - a user  "wazuh@thehive.local"  (org-admin)  with an API key
# and prints the API key plus the exact <integration> block to drop into the
# Wazuh manager's ossec.conf.
#
# Run it after `docker compose up -d` whenever TheHive's data volume is fresh
# (e.g. after `docker compose down -v`). Re-running it just rotates the key.
#
# Usage:   ./setup_thehive.sh [--wire]
#   --wire : also inject the <integration> block into the running wazuh.manager
#            and restart it (otherwise the block is only printed).
# =============================================================================
set -euo pipefail

THEHIVE_URL="${THEHIVE_URL:-http://localhost:9000}"
ADMIN_USER="${THEHIVE_ADMIN_USER:-admin@thehive.local}"
ADMIN_PASS="${THEHIVE_ADMIN_PASS:-secret}"
ORG_NAME="${THEHIVE_ORG:-SOC}"
INT_USER="${THEHIVE_INT_USER:-wazuh@thehive.local}"
MANAGER_CONTAINER="${MANAGER_CONTAINER:-wazuh.manager}"
HOOK_URL_IN_NET="${HOOK_URL_IN_NET:-http://thehive:9000}"
COOKIE="$(mktemp)"
trap 'rm -f "${COOKIE}"' EXIT

say() { printf '[setup-thehive] %s\n' "$1"; }

# --- 1. Admin session --------------------------------------------------------
code=$(curl -s -o /dev/null -w '%{http_code}' -c "${COOKIE}" -X POST \
  "${THEHIVE_URL}/api/v1/login" -H 'Content-Type: application/json' \
  -d "{\"user\":\"${ADMIN_USER}\",\"password\":\"${ADMIN_PASS}\"}")
[ "${code}" = "200" ] || { echo "ERROR: admin login failed (HTTP ${code})"; exit 1; }
say "authenticated as ${ADMIN_USER}"

# --- 2. Organisation (idempotent) -------------------------------------------
curl -s -b "${COOKIE}" -X POST "${THEHIVE_URL}/api/v1/organisation" \
  -H 'Content-Type: application/json' \
  -d "{\"name\":\"${ORG_NAME}\",\"description\":\"SOC pedagogique - Wazuh/TheHive\"}" \
  >/dev/null || true
say "organisation '${ORG_NAME}' present"

# --- 3. Integration user (idempotent) ---------------------------------------
curl -s -b "${COOKIE}" -X POST "${THEHIVE_URL}/api/v1/user" \
  -H 'Content-Type: application/json' \
  -d "{\"login\":\"${INT_USER}\",\"name\":\"Wazuh Integration\",\"organisation\":\"${ORG_NAME}\",\"profile\":\"org-admin\"}" \
  >/dev/null || true
say "user '${INT_USER}' present"

# --- 4. (Re)generate the API key --------------------------------------------
API_KEY=$(curl -s -b "${COOKIE}" -X POST \
  "${THEHIVE_URL}/api/v1/user/${INT_USER}/key/renew" -H 'Content-Type: application/json')
[ -n "${API_KEY}" ] || { echo "ERROR: could not obtain API key"; exit 1; }
say "API key generated"

# --- 4b. UI password so the SOC org's cases are viewable in the web UI -------
INT_PASS="${THEHIVE_INT_PASS:-SocLab_TheHive2026!}"
curl -s -o /dev/null -b "${COOKIE}" -X POST \
  "${THEHIVE_URL}/api/v1/user/${INT_USER}/password/set" \
  -H 'Content-Type: application/json' -d "{\"password\":\"${INT_PASS}\"}" || true
say "UI login: ${INT_USER} / ${INT_PASS}"

BLOCK="  <integration>
    <name>custom-thehive</name>
    <hook_url>${HOOK_URL_IN_NET}</hook_url>
    <api_key>${API_KEY}</api_key>
    <group>soc_pedagogique</group>
    <alert_format>json</alert_format>
  </integration>"

echo
echo "================================================================"
echo " TheHive API key : ${API_KEY}"
echo "================================================================"
echo " Add this <integration> block inside <ossec_config> in the Wazuh"
echo " manager's /var/ossec/etc/ossec.conf, then restart the manager:"
echo
echo "${BLOCK}"
echo

# --- 5. Optional: wire it into the running manager --------------------------
if [ "${1:-}" = "--wire" ]; then
  say "injecting integration block into ${MANAGER_CONTAINER} ..."
  docker exec -i "${MANAGER_CONTAINER}" /var/ossec/framework/python/bin/python3 - "${API_KEY}" "${HOOK_URL_IN_NET}" <<'PYEOF'
import sys
api_key, hook = sys.argv[1], sys.argv[2]
path = "/var/ossec/etc/ossec.conf"
block = f"""  <integration>
    <name>custom-thehive</name>
    <hook_url>{hook}</hook_url>
    <api_key>{api_key}</api_key>
    <group>soc_pedagogique</group>
    <alert_format>json</alert_format>
  </integration>

"""
s = open(path).read()
import re
s = re.sub(r"[ \t]*<integration>.*?</integration>\n*", "", s, flags=re.S)  # drop old
idx = s.index("</ossec_config>")
open(path, "w").write(s[:idx] + block + s[idx:])
print("[setup-thehive] integration block written")
PYEOF
  docker exec "${MANAGER_CONTAINER}" /var/ossec/bin/wazuh-control restart >/dev/null 2>&1 || true
  say "manager restarted — integration active"
fi

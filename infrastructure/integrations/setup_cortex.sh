#!/usr/bin/env bash
# =============================================================================
# Stage 5 — Cortex bootstrap + analyzer enablement for the SOC pipeline.
#
# Idempotently:
#   1. migrates the Cortex DB (first run) and creates the superadmin
#   2. creates organisation "SOC" and an org user with an API key
#   3. writes that key to .env as CORTEX_API_KEY (TheHive<->Cortex pairing)
#   4. enables the VirusTotal_GetReport and AbuseIPDB analyzers, configured
#      with VIRUSTOTAL_API_KEY / ABUSEIPDB_API_KEY read from .env
#
# Re-run it any time you change the analyzer keys in .env — it updates the
# existing analyzer configuration in place.
#
# Prereqs: stack up; VIRUSTOTAL_API_KEY + ABUSEIPDB_API_KEY set in .env.
# After running, recreate TheHive so it picks up CORTEX_API_KEY:
#     docker compose up -d --force-recreate thehive
# =============================================================================
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${SCRIPT_DIR}/../.env"
CORTEX_URL="${CORTEX_URL:-http://localhost:9001}"
ADMIN_USER="admin"
ADMIN_PASS="${CORTEX_ADMIN_PASS:-SocLab_Cortex2026!}"
ORG="SOC"
ORG_USER="thehive"
CJ="$(mktemp)"; trap 'rm -f "$CJ"' EXIT

[ -f "$ENV_FILE" ] || { echo "FATAL: $ENV_FILE not found"; exit 1; }
set -a; source "$ENV_FILE"; set +a
say() { printf '[setup-cortex] %s\n' "$1"; }

# --- 1. migrate + superadmin (idempotent) -----------------------------------
curl -s -o /dev/null -X POST "${CORTEX_URL}/api/maintenance/migrate"; sleep 2
# create superadmin only if login fails
if ! curl -s -o /dev/null -X POST "${CORTEX_URL}/api/login" -H 'Content-Type: application/json' \
       -d "{\"user\":\"${ADMIN_USER}\",\"password\":\"${ADMIN_PASS}\"}" -w '%{http_code}' | grep -q 200; then
  curl -s -o /dev/null -X POST "${CORTEX_URL}/api/user" -H 'Content-Type: application/json' \
    -d "{\"login\":\"${ADMIN_USER}\",\"name\":\"Administrator\",\"roles\":[\"superadmin\"],\"password\":\"${ADMIN_PASS}\"}"
  say "superadmin created"
fi
curl -s -c "$CJ" -o /dev/null -X POST "${CORTEX_URL}/api/login" -H 'Content-Type: application/json' \
  -d "{\"user\":\"${ADMIN_USER}\",\"password\":\"${ADMIN_PASS}\"}"
grep -q . "$CJ" || { echo "FATAL: cannot authenticate to Cortex as ${ADMIN_USER}"; exit 1; }
say "authenticated as superadmin"
S=(-s -b "$CJ" -H 'Content-Type: application/json')

# --- 2. org + user (idempotent: ignore 'already exists') --------------------
curl "${S[@]}" -o /dev/null -X POST "${CORTEX_URL}/api/organization" \
  -d "{\"name\":\"${ORG}\",\"description\":\"SOC pedagogique\",\"status\":\"Active\"}"
curl "${S[@]}" -o /dev/null -X POST "${CORTEX_URL}/api/user" \
  -d "{\"login\":\"${ORG_USER}\",\"name\":\"TheHive Connector\",\"roles\":[\"read\",\"analyze\",\"orgadmin\"],\"organization\":\"${ORG}\"}"
say "org '${ORG}' and user '${ORG_USER}' present"

# --- 3. API key: reuse the one in .env if still valid, else (re)generate -----
## Cortex only supports renewing keys (no "get existing"), and renewing
## invalidates the old one — which would break the TheHive pairing on every
## re-run. So reuse a working CORTEX_API_KEY and only mint a new one if needed.
CORTEX_KEY=""
if [ -n "${CORTEX_API_KEY:-}" ] && \
   curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${CORTEX_API_KEY}" \
        "${CORTEX_URL}/api/user/current" | grep -q 200; then
  CORTEX_KEY="${CORTEX_API_KEY}"
  say "reusing existing CORTEX_API_KEY from .env"
else
  CORTEX_KEY=$(curl "${S[@]}" -X POST "${CORTEX_URL}/api/user/${ORG_USER}/key/renew")
  case "$CORTEX_KEY" in *'"type"'*|'') echo "FATAL: could not get API key: $CORTEX_KEY"; exit 1;; esac
  if grep -q '^CORTEX_API_KEY=' "$ENV_FILE"; then
    sed -i "s|^CORTEX_API_KEY=.*|CORTEX_API_KEY=${CORTEX_KEY}|" "$ENV_FILE"
  else
    printf '\nCORTEX_API_KEY=%s\n' "${CORTEX_KEY}" >> "$ENV_FILE"
  fi
  say "new API key written to .env — recreate TheHive to load it"
fi

# --- 4. enable / update analyzers with keys from .env -----------------------
sleep 2  # let the freshly-renewed key propagate before using it
KH=(-s -H "Authorization: Bearer ${CORTEX_KEY}" -H 'Content-Type: application/json')
enable_analyzer() {  # $1 workerDefinitionId, $2 config-json
  local def="$1" cfg="$2"
  local inst
  # GET must NOT carry Content-Type: application/json (Cortex then tries to
  # parse an empty body and 400s), so use an auth-only header here.
  inst=$(curl -s -H "Authorization: Bearer ${CORTEX_KEY}" "${CORTEX_URL}/api/analyzer?range=all" \
    | python3 -c "import sys,json;print(next((a['id'] for a in json.load(sys.stdin) if a.get('workerDefinitionId')=='${def}'),''))" 2>/dev/null)
  if [ -n "$inst" ]; then
    curl "${KH[@]}" -o /dev/null -w "  update ${def} -> %{http_code}\n" \
      -X PATCH "${CORTEX_URL}/api/analyzer/${inst}" -d "{\"configuration\":${cfg}}"
  else
    curl "${KH[@]}" -o /dev/null -w "  enable ${def} -> %{http_code}\n" \
      -X POST "${CORTEX_URL}/api/organization/analyzer/${def}" \
      -d "{\"name\":\"${def}\",\"configuration\":${cfg},\"rate\":null,\"rateUnit\":null,\"jobCache\":null}"
  fi
}

[ "${VIRUSTOTAL_API_KEY:-}" = "CHANGEME_virustotal_key" ] && say "WARNING: VIRUSTOTAL_API_KEY is still a placeholder"
[ "${ABUSEIPDB_API_KEY:-}" = "CHANGEME_abuseipdb_key" ]   && say "WARNING: ABUSEIPDB_API_KEY is still a placeholder"

say "enabling analyzers (keys from .env):"
enable_analyzer "AbuseIPDB_2_0" \
  "{\"key\":\"${ABUSEIPDB_API_KEY}\",\"days\":30,\"check_tlp\":false,\"max_tlp\":2,\"check_pap\":false,\"max_pap\":2,\"auto_extract_artifacts\":false,\"jobTimeout\":30}"
enable_analyzer "VirusTotal_GetReport_3_1" \
  "{\"key\":\"${VIRUSTOTAL_API_KEY}\",\"polling_interval\":60,\"check_tlp\":false,\"max_tlp\":2,\"check_pap\":false,\"max_pap\":2,\"auto_extract_artifacts\":false,\"jobTimeout\":30}"

echo
say "done. Cortex org API key: ${CORTEX_KEY}"
say "next: docker compose up -d --force-recreate thehive   (to load the key)"

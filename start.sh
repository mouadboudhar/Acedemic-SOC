#!/usr/bin/env bash
# =============================================================================
# Academic SOC — one-command bring-up (Stage 8).
#
#   ./start.sh
#
# Brings the full stack up from scratch and runs every bootstrap step:
#   1. pre-flight (docker, .env, vm.max_map_count)
#   2. docker compose up   (certs → indexer → manager → dashboard → TheHive →
#                           Cortex → Grafana → 2 monitored agents)
#   3. wait for the core services to answer
#   4. TheHive bootstrap   (SOC org + user + key, wire the Wazuh→TheHive case
#                           integration into the manager)
#   5. Cortex bootstrap    (SOC org + user + key, enable VirusTotal & AbuseIPDB
#                           analyzers with the keys from .env, pair with TheHive)
#   6. print the access URLs and credentials
#
# Idempotent: safe to re-run. First run pulls images + builds agents and can
# take 10-15 minutes. Requires VIRUSTOTAL_API_KEY / ABUSEIPDB_API_KEY in .env
# for live Cortex results (the stack still comes up without them).
# =============================================================================
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${ROOT}/infrastructure"

c(){ printf '\e[%sm%s\e[0m' "$1" "$2"; }
say(){ printf '\n%s %s\n' "$(c '1;36' '==>')" "$(c 1 "$1")"; }
ok(){  printf '    %s %s\n' "$(c '1;32' '✓')" "$1"; }
warn(){ printf '    %s %s\n' "$(c '1;33' '!')" "$1"; }

wait_http(){ # $1 name  $2 url  $3 expected-codes-regex  $4 tries
  local n="$1" url="$2" re="$3" tries="${4:-60}" i code
  printf '    waiting for %s ' "$n"
  for ((i=0;i<tries;i++)); do
    code="$(curl -s -k -o /dev/null -w '%{http_code}' "$url" 2>/dev/null)"
    if [[ "$code" =~ $re ]]; then printf ' %s\n' "$(c '1;32' "up ($code)")"; return 0; fi
    printf '.'; sleep 5
  done
  printf ' %s\n' "$(c '1;33' 'timeout')"; return 1
}

# --- 1. pre-flight -----------------------------------------------------------
say "Pre-flight"
command -v docker >/dev/null || { echo "docker not found"; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "docker compose v2 required"; exit 1; }
ok "docker + compose present"

if [[ ! -f .env ]]; then
  cp .env.example .env
  warn "created .env from .env.example — edit it and set the *_PASSWORD, CORTEX_SECRET,"
  warn "VIRUSTOTAL_API_KEY and ABUSEIPDB_API_KEY values, then re-run ./start.sh"
  exit 1
fi
ok ".env present"

mmc="$(sysctl -n vm.max_map_count 2>/dev/null || echo 0)"
if (( mmc < 262144 )); then
  warn "vm.max_map_count=$mmc is below 262144 (required by OpenSearch/Elasticsearch)"
  if sysctl -w vm.max_map_count=262144 >/dev/null 2>&1; then ok "raised vm.max_map_count to 262144"
  else warn "run:  sudo sysctl -w vm.max_map_count=262144   then re-run ./start.sh"; fi
else ok "vm.max_map_count=$mmc"; fi

set -a; source .env; set +a

# --- 2. bring up the stack ---------------------------------------------------
say "Starting the stack (this can take a while on first run)"
docker compose up -d --build
ok "compose up issued"

# --- 3. wait for core services ----------------------------------------------
say "Waiting for core services"
wait_http "Wazuh Indexer"  "https://localhost:9200"            '^(200|401)$' 80 || true
wait_http "Wazuh Manager"  "https://localhost:55000/"          '^(200|401)$' 60 || true
wait_http "TheHive"        "http://localhost:9000/api/status"  '^200$'       80 || true
wait_http "Cortex"         "http://localhost:9001/api/status"  '^200$'       60 || true
wait_http "Grafana"        "http://localhost:3000/api/health"  '^200$'       60 || true

printf '    waiting for agents to enroll '
for ((i=0;i<40;i++)); do
  a=$(docker exec wazuh.manager /var/ossec/bin/agent_control -l 2>/dev/null | grep -c "Active")
  (( a >= 2 )) && { printf ' %s\n' "$(c '1;32' "$((a-1)) agent(s) active")"; break; }
  printf '.'; sleep 5
done

# --- 4. TheHive bootstrap + Wazuh→TheHive integration ------------------------
say "Bootstrapping TheHive (org, user, key) and wiring the case integration"
./integrations/setup_thehive.sh --wire || warn "setup_thehive.sh reported an issue"

# --- 5. Cortex bootstrap + analyzers + pairing -------------------------------
say "Bootstrapping Cortex (org, user, key) and enabling analyzers from .env"
./integrations/setup_cortex.sh || warn "setup_cortex.sh reported an issue"
say "Reloading TheHive to load the Cortex API key"
docker compose up -d --force-recreate thehive >/dev/null 2>&1 || true
wait_http "TheHive" "http://localhost:9000/api/status" '^200$' 60 || true

# --- 6. summary --------------------------------------------------------------
say "Environment ready"
cat <<EOF
    $(c 1 'Wazuh Dashboard') https://localhost:443    admin / \$INDEXER_PASSWORD
    $(c 1 'TheHive        ') http://localhost:9000     wazuh@thehive.local / \$ (see .env / docs)
    $(c 1 'Cortex         ') http://localhost:9001     admin / \$ (Cortex admin pass)
    $(c 1 'Grafana        ') http://localhost:3000     admin / \$GRAFANA_PASSWORD  (folder: SOC)

    Run the attack demo:   cd infrastructure/scenarios && ./run_demo.sh
EOF

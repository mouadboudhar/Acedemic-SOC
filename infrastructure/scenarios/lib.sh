#!/usr/bin/env bash
# =============================================================================
# Stage 7 — shared library for the SOC attack-simulation scenarios.
#
# Sourced by each scenario script and by run_demo.sh. Provides:
#   - presentation helpers (banners, coloured step/ok/fail/info lines)
#   - the attack-surface setup (non-root sudo user on the target agent)
#   - verification of (a) the expected Wazuh alert and (b) the TheHive case
#
# Verification mirrors Stage 3 (indexer search + alerts.json) and Stage 4
# (integrations.log "OK: rule <id> -> case #N"), so no TheHive/Cortex creds
# are needed at demo time.
# =============================================================================
set -u

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${LIB_DIR}/../.env"

# --- Topology ----------------------------------------------------------------
MANAGER_CONTAINER="wazuh.manager"
AGENT_CONTAINER="linux-agent-1"
AGENT_NAME="linux-agent-1"
SSH_HOST="localhost"
SSH_PORT="2221"                 # linux-agent-1 published SSH port
INDEXER_URL="https://localhost:9200"
SUDO_USER_NAME="socanalyst"     # non-root user for the sudo-based scenarios
RECENCY_WINDOW=180              # indexer search window (seconds)
VERIFY_RETRIES=8                # polls (x5s) while waiting for the alert

# --- Credentials -------------------------------------------------------------
if [[ -f "${ENV_FILE}" ]]; then set -a; source "${ENV_FILE}"; set +a; fi
: "${INDEXER_PASSWORD:=}"

# --- Colours / presentation --------------------------------------------------
if [[ -t 1 ]]; then
  C_RST=$'\e[0m'; C_BOLD=$'\e[1m'; C_DIM=$'\e[2m'
  C_RED=$'\e[31m'; C_GRN=$'\e[32m'; C_YEL=$'\e[33m'; C_BLU=$'\e[34m'; C_CYN=$'\e[36m'
else
  C_RST=""; C_BOLD=""; C_DIM=""; C_RED=""; C_GRN=""; C_YEL=""; C_BLU=""; C_CYN=""
fi

banner() {  # $1 scenario no, $2 title, $3 rule id, $4 mitre
  local sep="══════════════════════════════════════════════════════════════════════"
  printf '\n%s%s%s\n' "${C_CYN}${C_BOLD}" "${sep}" "${C_RST}"
  printf '%s  SCÉNARIO %s — %s%s\n' "${C_CYN}${C_BOLD}" "$1" "$2" "${C_RST}"
  printf '%s  Règle Wazuh %s   |   MITRE ATT&CK %s   |   Cible %s%s\n' \
         "${C_DIM}" "$3" "$4" "${AGENT_NAME}" "${C_RST}"
  printf '%s%s%s\n' "${C_CYN}${C_BOLD}" "${sep}" "${C_RST}"
}
step() { printf '\n%s▶ %s%s\n'   "${C_BLU}${C_BOLD}" "$*" "${C_RST}"; }
info() { printf '   %s%s%s\n'     "${C_DIM}" "$*" "${C_RST}"; }
cmd()  { printf '   %s$ %s%s\n'   "${C_YEL}" "$*" "${C_RST}"; }
ok()   { printf '%s✓ %s%s\n'      "${C_GRN}${C_BOLD}" "$*" "${C_RST}"; }
fail() { printf '%s✗ %s%s\n'      "${C_RED}${C_BOLD}" "$*" "${C_RST}"; }

countdown() {  # $1 seconds, $2 message
  local s="$1"
  while (( s > 0 )); do
    printf '\r   %s⏳ %s (%ds)…%s ' "${C_DIM}" "$2" "$s" "${C_RST}"
    sleep 1; ((s--))
  done
  printf '\r%*s\r' 60 ''
}

# --- Attack-surface prep -----------------------------------------------------
ensure_sudo_user() {
  docker exec "${AGENT_CONTAINER}" bash -c "
    id ${SUDO_USER_NAME} >/dev/null 2>&1 || useradd -m -s /bin/bash ${SUDO_USER_NAME}
    echo '${SUDO_USER_NAME} ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/${SUDO_USER_NAME}
    chmod 440 /etc/sudoers.d/${SUDO_USER_NAME}
  " >/dev/null 2>&1
  # Consume the built-in 'first time user executed sudo' (rule 5403) so the real
  # privilege-escalation trigger is not shadowed by it.
  docker exec -u "${SUDO_USER_NAME}" "${AGENT_CONTAINER}" sudo -n true >/dev/null 2>&1 || true
}

# --- Baselines (capture BEFORE the attack) -----------------------------------
alerts_json_lines() {
  docker exec "${MANAGER_CONTAINER}" sh -c \
    'wc -l < /var/ossec/logs/alerts/alerts.json 2>/dev/null || echo 0' | tr -d ' '
}
intlog_lines() {
  docker exec "${MANAGER_CONTAINER}" sh -c \
    'wc -l < /var/ossec/logs/integrations.log 2>/dev/null || echo 0' | tr -d ' '
}

# --- Verification ------------------------------------------------------------
_indexer_hits() {  # $1 rule id
  curl -s -k -u "admin:${INDEXER_PASSWORD}" "${INDEXER_URL}/wazuh-alerts-*/_search" \
    -H 'Content-Type: application/json' \
    -d "{\"size\":0,\"query\":{\"bool\":{\"must\":[{\"term\":{\"rule.id\":\"$1\"}},{\"range\":{\"timestamp\":{\"gte\":\"now-${RECENCY_WINDOW}s\"}}}]}}}" \
    2>/dev/null | grep -oE '"total":[{ ]*"value":[0-9]+' | grep -oE '[0-9]+$' | head -1
}
_alerts_json_since() {  # $1 baseline linecount, $2 rule id
  docker exec "${MANAGER_CONTAINER}" sh -c \
    "tail -n +$(($1 + 1)) /var/ossec/logs/alerts/alerts.json 2>/dev/null" \
    | grep -c "\"id\":\"$2\""
}

# verify_wazuh_alert <rule_id> <alerts_baseline> : prints status, returns 0/1
verify_wazuh_alert() {
  local rid="$1" base="$2" t ix aj
  for (( t = 0; t <= VERIFY_RETRIES; t++ )); do
    ix="$(_indexer_hits "${rid}")"; ix="${ix:-0}"
    aj="$(_alerts_json_since "${base}" "${rid}")"; aj="${aj:-0}"
    if (( ix > 0 || aj > 0 )); then
      ok "Alerte Wazuh ${rid} DÉCLENCHÉE  (indexer=${ix}, alerts.json=${aj})"
      return 0
    fi
    sleep 5
  done
  fail "Alerte Wazuh ${rid} NON détectée (indexer=0, alerts.json=0)"
  return 1
}

# verify_thehive_case <rule_id> <intlog_baseline> : prints status, returns 0/1
verify_thehive_case() {
  local rid="$1" base="$2" line
  line="$(docker exec "${MANAGER_CONTAINER}" sh -c \
    "tail -n +$(($2 + 1)) /var/ossec/logs/integrations.log 2>/dev/null" \
    | grep -m1 "OK: rule ${rid} ")"
  if [[ -n "${line}" ]]; then
    ok "Cas TheHive créé      ($(echo "${line}" | grep -oE 'case #[0-9]+'))"
    return 0
  fi
  fail "Cas TheHive non confirmé pour la règle ${rid}"
  return 1
}

# Convenience: capture baselines into globals before triggering.
arm_verification() { BASE_ALERTS="$(alerts_json_lines)"; BASE_INTLOG="$(intlog_lines)"; }

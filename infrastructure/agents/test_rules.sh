#!/usr/bin/env bash
# =============================================================================
# Stage 3 — Custom SOC rule validation harness.
#
# Triggers the 5 Stage 6 attack scenarios against linux-agent-1 and verifies
# that each expected custom rule (100001..100005) actually fired, then prints
# PASS / FAIL per rule.
#
# Where alerts are checked:
#   - The Wazuh MANAGER API (https://localhost:55000) authenticates the run and
#     confirms the target agent is active. NOTE: the Manager API does NOT expose
#     an alert-search endpoint — alert data lives in the Wazuh INDEXER.
#   - Rule firing is therefore verified two ways (PASS if EITHER succeeds):
#       1. Wazuh Indexer search  (https://localhost:9200, wazuh-alerts-*)
#       2. The manager's alerts.json  (immediate, no indexing latency) — used as
#          a robust fallback so the test does not flake on Filebeat lag.
#
# Credentials come from infrastructure/.env (INDEXER_PASSWORD, API_PASSWORD,
# WAZUH_API_USER). Run after `docker compose up -d` with both agents Active.
#
# -----------------------------------------------------------------------------
# !! MANUAL PREREQUISITE — File Integrity Monitoring (rule 100004) !!
#   Rule 100004 only fires if syscheck/FIM is enabled on the agent. Verify the
#   agent's /var/ossec/etc/ossec.conf has, inside <syscheck>:
#       <disabled>no</disabled>
#       <directories ... realtime="yes">/etc/passwd</directories>
#       <directories ... realtime="yes">/etc/hosts</directories>
#       <directories ... realtime="yes">/etc/sudoers</directories>
#   Realtime FIM needs the agent container to run privileged (inotify) — the
#   compose file already sets `privileged: true`. This script prints the live
#   <syscheck> block so you can eyeball it before the FIM test.
# =============================================================================
set -u

# --- Configuration -----------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${SCRIPT_DIR}/../.env"

MANAGER_CONTAINER="wazuh.manager"
AGENT_CONTAINER="linux-agent-1"
AGENT_NAME="linux-agent-1"
SSH_HOST="localhost"
SSH_PORT="2221"                       # linux-agent-1 published SSH port
API_URL="https://localhost:55000"
INDEXER_URL="https://localhost:9200"

SUDO_USER_NAME="socanalyst"           # non-root user used for sudo scenarios
WAIT_AFTER_TRIGGER=10                 # seconds to wait after each trigger
CHECK_RETRIES=6                       # extra polls (x5s) to absorb indexing lag
RECENCY_WINDOW=180                    # indexer search window (seconds)

# --- Load credentials from .env ----------------------------------------------
if [[ ! -f "${ENV_FILE}" ]]; then
  echo "FATAL: ${ENV_FILE} not found." >&2; exit 1
fi
set -a; # shellcheck disable=SC1090
source "${ENV_FILE}"; set +a
WAZUH_API_USER="${WAZUH_API_USER:-wazuh-wui}"
WAZUH_API_PASSWORD="${WAZUH_API_PASSWORD:-${API_PASSWORD:-}}"
: "${INDEXER_PASSWORD:?INDEXER_PASSWORD missing from .env}"

PASS_COUNT=0; FAIL_COUNT=0
declare -A RESULTS

c_green=$'\e[32m'; c_red=$'\e[31m'; c_yellow=$'\e[33m'; c_reset=$'\e[0m'

hr() { printf '%s\n' "------------------------------------------------------------------"; }

# --- Wazuh Manager API: authenticate + confirm the agent is active -----------
api_token=""
manager_api_login() {
  api_token="$(curl -s -k -u "${WAZUH_API_USER}:${WAZUH_API_PASSWORD}" \
      -X POST "${API_URL}/security/user/authenticate?raw=true" 2>/dev/null)"
  [[ -n "${api_token}" && "${api_token}" != *"Invalid"* && "${api_token}" != *"error"* ]]
}

agent_is_active() {
  curl -s -k -H "Authorization: Bearer ${api_token}" \
      "${API_URL}/agents?name=${AGENT_NAME}&select=status&status=active" 2>/dev/null \
      | grep -q '"total_affected_items": *[1-9]' \
  || curl -s -k -H "Authorization: Bearer ${api_token}" \
      "${API_URL}/agents?name=${AGENT_NAME}" 2>/dev/null | grep -q '"status": *"active"'
}

# --- Alert verification helpers ----------------------------------------------
# 1) Indexer (the real alert store). Returns the hit count for rule.id in window.
indexer_hits() {
  local rid="$1"
  curl -s -k -u "admin:${INDEXER_PASSWORD}" \
      "${INDEXER_URL}/wazuh-alerts-*/_search" \
      -H 'Content-Type: application/json' \
      -d "{\"size\":0,\"query\":{\"bool\":{\"must\":[{\"term\":{\"rule.id\":\"${rid}\"}},{\"range\":{\"timestamp\":{\"gte\":\"now-${RECENCY_WINDOW}s\"}}}]}}}" \
      2>/dev/null | grep -oE '"total":[{ ]*"value":[0-9]+' | grep -oE '[0-9]+$' | head -1
}

# 2) alerts.json fallback — count occurrences of the rule id in lines appended
#    since the marker (immediate, no Filebeat/indexer latency).
alerts_json_lines() { docker exec "${MANAGER_CONTAINER}" sh -c \
  'wc -l < /var/ossec/logs/alerts/alerts.json 2>/dev/null || echo 0' | tr -d ' '; }
alerts_json_since() {
  local from="$1" rid="$2"
  docker exec "${MANAGER_CONTAINER}" sh -c \
    "tail -n +$((from + 1)) /var/ossec/logs/alerts/alerts.json 2>/dev/null" \
    | grep -c "\"id\":\"${rid}\""
}

# Poll both sources; PASS if either reports the rule fired.
verify_rule() {
  local rid="$1" baseline="$2" tries
  for (( tries = 0; tries <= CHECK_RETRIES; tries++ )); do
    local ix; ix="$(indexer_hits "${rid}")"; ix="${ix:-0}"
    local aj; aj="$(alerts_json_since "${baseline}" "${rid}")"; aj="${aj:-0}"
    if [[ "${ix}" -gt 0 || "${aj}" -gt 0 ]]; then
      echo "indexer=${ix} alerts.json=${aj}"; return 0
    fi
    sleep 5
  done
  echo "indexer=0 alerts.json=0"; return 1
}

record() {
  local name="$1" ok="$2" detail="$3"
  if [[ "${ok}" == "0" ]]; then
    RESULTS["${name}"]="${c_green}PASS${c_reset}  (${detail})"; ((PASS_COUNT++))
  else
    RESULTS["${name}"]="${c_red}FAIL${c_reset}  (${detail})"; ((FAIL_COUNT++))
  fi
}

# --- Pre-flight --------------------------------------------------------------
echo "=================================================================="
echo " Stage 3 — Custom SOC rule validation  (target: ${AGENT_CONTAINER})"
echo "=================================================================="

if manager_api_login; then
  echo "[api] Authenticated to Wazuh Manager API as '${WAZUH_API_USER}'."
  if agent_is_active; then
    echo "[api] Agent '${AGENT_NAME}' is ACTIVE."
  else
    echo "${c_yellow}[api] WARNING: agent '${AGENT_NAME}' is not reported active — alerts may not flow.${c_reset}"
  fi
else
  echo "${c_yellow}[api] WARNING: Manager API auth failed; continuing with alerts.json checks only.${c_reset}"
fi

echo
echo "[fim] Live <syscheck> block on ${AGENT_CONTAINER} (verify it is enabled):"
docker exec "${AGENT_CONTAINER}" sed -n '/<syscheck>/,/<\/syscheck>/p' \
  /var/ossec/etc/ossec.conf 2>/dev/null | sed 's/^/      /' \
  || echo "      (could not read ossec.conf)"

# Idempotently create a NON-ROOT user with passwordless sudo for the sudo-based
# scenarios (100002/100003). Recon run via sudo is the supported detection path
# because auditd is not running in the container (only auth.log is shipped).
docker exec "${AGENT_CONTAINER}" bash -c "
  id ${SUDO_USER_NAME} >/dev/null 2>&1 || useradd -m -s /bin/bash ${SUDO_USER_NAME}
  echo '${SUDO_USER_NAME} ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/${SUDO_USER_NAME}
  chmod 440 /etc/sudoers.d/${SUDO_USER_NAME}
" >/dev/null 2>&1

# =============================================================================
# Scenario 1 — SSH Brute Force  -> rule 100001  (T1110.001)
# =============================================================================
echo; hr; echo "[1] SSH brute force  (expect rule 100001)"
base="$(alerts_json_lines)"
echo "    8x failed SSH login as invalid user against ${SSH_HOST}:${SSH_PORT} ..."
for n in $(seq 1 8); do
  if command -v sshpass >/dev/null 2>&1; then
    sshpass -p "wrongpass${n}" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 \
      -o PreferredAuthentications=password -o PubkeyAuthentication=no \
      "hacker@${SSH_HOST}" -p "${SSH_PORT}" true 2>/dev/null
  else
    ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 -o BatchMode=yes \
      "hacker@${SSH_HOST}" -p "${SSH_PORT}" true 2>/dev/null
  fi
done
echo "    waiting ${WAIT_AFTER_TRIGGER}s ..."; sleep "${WAIT_AFTER_TRIGGER}"
detail="$(verify_rule 100001 "${base}")"; record "100001 SSH brute force" "$?" "${detail}"

# =============================================================================
# Scenario 2 — Privilege Escalation  -> rule 100002  (T1548)
# =============================================================================
echo; hr; echo "[2] Privilege escalation  (expect rule 100002)"
base="$(alerts_json_lines)"
# Warm-up sudo first: the very first sudo by a user matches Wazuh's built-in
# 5403 ("first time user executed sudo") which would shadow 100002. Consuming
# it here ensures the real triggers below are NOT first-time events.
docker exec -u "${SUDO_USER_NAME}" "${AGENT_CONTAINER}" sudo -n true 2>/dev/null
echo "    ${SUDO_USER_NAME} runs 'sudo -l' and 'sudo cat /etc/passwd' ..."
docker exec -u "${SUDO_USER_NAME}" "${AGENT_CONTAINER}" sudo -n -l            >/dev/null 2>&1
docker exec -u "${SUDO_USER_NAME}" "${AGENT_CONTAINER}" sudo -n cat /etc/passwd >/dev/null 2>&1
echo "    waiting ${WAIT_AFTER_TRIGGER}s ..."; sleep "${WAIT_AFTER_TRIGGER}"
detail="$(verify_rule 100002 "${base}")"; record "100002 Privilege escalation" "$?" "${detail}"

# =============================================================================
# Scenario 3 — Suspicious Process (recon)  -> rule 100003  (T1046)
# =============================================================================
echo; hr; echo "[3] Suspicious process: nmap / netcat  (expect rule 100003)"
base="$(alerts_json_lines)"
echo "    ${SUDO_USER_NAME} runs 'sudo nmap' and 'sudo nc -' ..."
docker exec -u "${SUDO_USER_NAME}" "${AGENT_CONTAINER}" sudo -n nmap -p 22,80 127.0.0.1 >/dev/null 2>&1
docker exec -u "${SUDO_USER_NAME}" "${AGENT_CONTAINER}" sudo -n nc -nv -w 1 127.0.0.1 22  >/dev/null 2>&1
echo "    waiting ${WAIT_AFTER_TRIGGER}s ..."; sleep "${WAIT_AFTER_TRIGGER}"
detail="$(verify_rule 100003 "${base}")"; record "100003 Suspicious process" "$?" "${detail}"

# =============================================================================
# Scenario 4 — File Integrity Violation  -> rule 100004  (T1098)
# =============================================================================
echo; hr; echo "[4] FIM violation on /etc/hosts  (expect rule 100004)"
echo "    (requires syscheck/realtime FIM enabled — see the block printed above)"
base="$(alerts_json_lines)"
echo "    appending a marker line to /etc/hosts on ${AGENT_CONTAINER} ..."
docker exec "${AGENT_CONTAINER}" bash -c \
  'echo "10.0.0.99 soc-fim-test-$(date +%s)" >> /etc/hosts' 2>/dev/null
# FIM realtime is usually a few seconds; give it a little longer than the rest.
echo "    waiting $((WAIT_AFTER_TRIGGER + 5))s for realtime FIM ..."; sleep "$((WAIT_AFTER_TRIGGER + 5))"
detail="$(verify_rule 100004 "${base}")"; record "100004 File integrity violation" "$?" "${detail}"

# =============================================================================
# Scenario 5 — Web Error Flood  -> rule 100005  (T1595)
# =============================================================================
echo; hr; echo "[5] Web error flood  (expect rule 100005)"
base="$(alerts_json_lines)"
echo "    18x HTTP 404 against the agent's local Apache ..."
docker exec "${AGENT_CONTAINER}" bash -c '
  command -v curl >/dev/null 2>&1 || exit 0
  for i in $(seq 1 18); do
    curl -s -o /dev/null "http://127.0.0.1/soc-scan-does-not-exist-$i" || true
  done' 2>/dev/null
echo "    waiting ${WAIT_AFTER_TRIGGER}s ..."; sleep "${WAIT_AFTER_TRIGGER}"
detail="$(verify_rule 100005 "${base}")"; record "100005 Web error flood" "$?" "${detail}"

# --- Summary -----------------------------------------------------------------
echo; echo "=================================================================="
echo " RESULTS"
echo "=================================================================="
for rid in "100001 SSH brute force" "100002 Privilege escalation" \
           "100003 Suspicious process" "100004 File integrity violation" \
           "100005 Web error flood"; do
  printf '  %-34s %b\n' "${rid}" "${RESULTS[$rid]:-${c_red}FAIL${c_reset}  (not run)}"
done
hr
echo "  ${PASS_COUNT} passed, ${FAIL_COUNT} failed."
echo "=================================================================="
[[ "${FAIL_COUNT}" -eq 0 ]]

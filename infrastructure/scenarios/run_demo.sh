#!/usr/bin/env bash
# =============================================================================
# Stage 7 — SOC live-demo runner.
#
# Runs the 5 attack scenarios in sequence with pauses, suitable for a ~10-minute
# jury presentation. Each scenario triggers a custom Wazuh rule, opens a TheHive
# case, and becomes visible in the Grafana dashboard.
#
#   ./run_demo.sh             interactive — press Enter between scenarios
#   ./run_demo.sh --auto      hands-free  — fixed pause between scenarios
#   ./run_demo.sh --auto 5    hands-free with a 5s pause
# =============================================================================
set -u
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${DIR}/lib.sh"

AUTO=0; PAUSE=8
[[ "${1:-}" == "--auto" ]] && { AUTO=1; [[ -n "${2:-}" ]] && PAUSE="$2"; }

SCENARIOS=(
  "01_ssh_bruteforce.sh|Force brute SSH|100001"
  "02_privilege_escalation.sh|Élévation de privilèges|100002"
  "03_suspicious_process.sh|Processus suspect|100003"
  "04_file_integrity.sh|Violation d'intégrité|100004"
  "05_web_flood.sh|Flood d'erreurs web|100005"
)
declare -a RESULTS

pause_between() {
  if (( AUTO )); then countdown "${PAUSE}" "scénario suivant dans"
  else
    printf '\n%s   ⏸  Appuyez sur [Entrée] pour lancer le scénario suivant…%s ' "${C_YEL}" "${C_RST}"
    read -r _ </dev/tty || true
  fi
}

# --- Intro -------------------------------------------------------------------
clear 2>/dev/null || true
cat <<EOF

${C_CYN}${C_BOLD}╔══════════════════════════════════════════════════════════════════════╗
║   SOC ACADÉMIQUE — DÉMONSTRATION DE LA CHAÎNE DÉTECTION → RÉPONSE      ║
║   Wazuh  →  TheHive  →  Cortex  →  Grafana                             ║
╚══════════════════════════════════════════════════════════════════════╝${C_RST}

 5 scénarios d'attaque seront simulés contre ${C_BOLD}${AGENT_NAME}${C_RST}. Pour chacun :
   ${C_BLU}1.${C_RST} exécution de l'attaque
   ${C_BLU}2.${C_RST} détection par une règle Wazuh personnalisée (vérifiée automatiquement)
   ${C_BLU}3.${C_RST} création automatique d'un cas dans TheHive
   ${C_BLU}4.${C_RST} visibilité temps réel dans le tableau de bord Grafana
EOF

# --- Pre-flight --------------------------------------------------------------
step "Vérification de l'environnement"
active=$(docker exec "${MANAGER_CONTAINER}" /var/ossec/bin/agent_control -l 2>/dev/null | grep -c "${AGENT_NAME}.*Active")
if (( active >= 1 )); then ok "Agent ${AGENT_NAME} actif et connecté au manager"
else fail "Agent ${AGENT_NAME} NON actif — démarrez la stack (docker compose up -d) et patientez."; fi
intd=$(docker exec "${MANAGER_CONTAINER}" /var/ossec/bin/wazuh-control status 2>/dev/null | grep -c "wazuh-integratord is running")
(( intd >= 1 )) && ok "Intégration TheHive (wazuh-integratord) active" || info "wazuh-integratord non actif — les cas TheHive peuvent manquer."
curl -s -o /dev/null -w '' http://localhost:3000/api/health 2>/dev/null && ok "Grafana joignable — http://localhost:3000" || info "Grafana non joignable."
curl -s -o /dev/null http://localhost:9000/api/status 2>/dev/null && ok "TheHive joignable — http://localhost:9000" || info "TheHive non joignable."

if (( ! AUTO )); then
  printf '\n%s   ⏸  Prêt. Appuyez sur [Entrée] pour démarrer la démonstration…%s ' "${C_YEL}" "${C_RST}"
  read -r _ </dev/tty || true
fi

# --- Run scenarios -----------------------------------------------------------
i=0
for entry in "${SCENARIOS[@]}"; do
  script="${entry%%|*}"; rest="${entry#*|}"; name="${rest%%|*}"; rid="${rest##*|}"
  bash "${DIR}/${script}"; rc=$?
  if (( rc == 0 )); then RESULTS+=("${C_GRN}✓ RÉUSSI${C_RST}|${rid}|${name}")
  else RESULTS+=("${C_RED}✗ ÉCHEC${C_RST}|${rid}|${name}"); fi
  (( ++i < ${#SCENARIOS[@]} )) && pause_between
done

# --- Summary -----------------------------------------------------------------
sep="══════════════════════════════════════════════════════════════════════"
printf '\n%s%s%s\n' "${C_CYN}${C_BOLD}" "${sep}" "${C_RST}"
printf '%s  RÉCAPITULATIF DE LA DÉMONSTRATION%s\n' "${C_CYN}${C_BOLD}" "${C_RST}"
printf '%s%s%s\n' "${C_CYN}${C_BOLD}" "${sep}" "${C_RST}"
pass=0
for r in "${RESULTS[@]}"; do
  IFS='|' read -r st rid nm <<< "$r"
  printf '  %b  règle %s  —  %s\n' "$st" "$rid" "$nm"
  [[ "$st" == *RÉUSSI* ]] && ((pass++))
done
printf '%s%s%s\n' "${C_DIM}" "${sep}" "${C_RST}"
printf '  %s%d/5 scénarios détectés.%s\n' "${C_BOLD}" "$pass" "${C_RST}"
cat <<EOF

 Pour la suite de la démonstration :
   ${C_BLU}•${C_RST} Cas d'incident   →  ${C_BOLD}http://localhost:9000${C_RST}  (wazuh@thehive.local / SocLab_TheHive2026!)
   ${C_BLU}•${C_RST} Enrichissement   →  lancer un analyseur Cortex (VirusTotal / AbuseIPDB) sur l'IP source d'un cas
   ${C_BLU}•${C_RST} Vue temps réel   →  ${C_BOLD}http://localhost:3000${C_RST}  → dossier SOC → « Vue d'ensemble temps réel »
EOF
(( pass == 5 ))

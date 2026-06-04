#!/usr/bin/env bash
# Scenario 3 — Suspicious process execution (nmap / netcat)  (Wazuh rule 100003)
set -u
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

banner "3/5" "Processus suspect (nmap / netcat)" "100003" "T1046 — Network Service Discovery"

step "Contexte"
info "Après compromission, l'attaquant lance des outils de découverte réseau"
info "(nmap, netcat) pour cartographier les services internes."

step "Préparation : utilisateur non root '${SUDO_USER_NAME}' sur ${AGENT_CONTAINER}"
ensure_sudo_user

step "Armement de la vérification"
arm_verification

step "Exécution de l'attaque : scan nmap puis sonde netcat"
cmd "sudo nmap -p 22,80 127.0.0.1"
docker exec -u "${SUDO_USER_NAME}" "${AGENT_CONTAINER}" sudo -n nmap -p 22,80 127.0.0.1 >/dev/null 2>&1
printf '   %s→ scan de ports (nmap)%s\n' "${C_DIM}" "${C_RST}"
cmd "sudo nc -nv -w 1 127.0.0.1 22"
docker exec -u "${SUDO_USER_NAME}" "${AGENT_CONTAINER}" sudo -n nc -nv -w 1 127.0.0.1 22 >/dev/null 2>&1
printf '   %s→ connexion netcat (nc -)%s\n' "${C_DIM}" "${C_RST}"

step "Attente de la corrélation Wazuh"
countdown 12 "propagation agent → manager → analysisd"

step "Vérification"
verify_wazuh_alert 100003 "${BASE_ALERTS}"; A=$?
verify_thehive_case 100003 "${BASE_INTLOG}"; C=$?
exit $A

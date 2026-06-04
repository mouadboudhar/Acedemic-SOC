#!/usr/bin/env bash
# Scenario 2 — Privilege escalation via sudo enumeration  (Wazuh rule 100002)
set -u
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

banner "2/5" "Élévation de privilèges (sudo)" "100002" "T1548 — Abuse Elevation Control"

step "Contexte"
info "Un utilisateur non privilégié énumère ses droits sudo et lit le fichier"
info "des comptes — reconnaissance classique avant une élévation de privilèges."

step "Préparation : utilisateur non root '${SUDO_USER_NAME}' sur ${AGENT_CONTAINER}"
ensure_sudo_user
info "utilisateur prêt (sudo NOPASSWD, 'first sudo' neutralisé)"

step "Armement de la vérification"
arm_verification

step "Exécution de l'attaque : sudo -l puis sudo cat /etc/passwd"
cmd "sudo -l"
docker exec -u "${SUDO_USER_NAME}" "${AGENT_CONTAINER}" sudo -n -l >/dev/null 2>&1
printf '   %s→ énumération des droits sudo%s\n' "${C_DIM}" "${C_RST}"
cmd "sudo cat /etc/passwd"
docker exec -u "${SUDO_USER_NAME}" "${AGENT_CONTAINER}" sudo -n cat /etc/passwd >/dev/null 2>&1
printf '   %s→ lecture du fichier des comptes%s\n' "${C_DIM}" "${C_RST}"

step "Attente de la corrélation Wazuh"
countdown 12 "propagation agent → manager → analysisd"

step "Vérification"
verify_wazuh_alert 100002 "${BASE_ALERTS}"; A=$?
verify_thehive_case 100002 "${BASE_INTLOG}"; C=$?
exit $A

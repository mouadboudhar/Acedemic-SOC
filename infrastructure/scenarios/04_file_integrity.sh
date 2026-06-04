#!/usr/bin/env bash
# Scenario 4 — File integrity violation on a sensitive system file  (rule 100004)
set -u
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

banner "4/5" "Violation d'intégrité de fichier (FIM)" "100004" "T1098 — Account Manipulation"

step "Contexte"
info "L'attaquant modifie un fichier système sensible (/etc/passwd, /etc/hosts,"
info "/etc/sudoers) pour persister. Le module FIM (syscheck) le détecte en temps réel."

step "Armement de la vérification"
arm_verification

step "Exécution de l'attaque : ajout d'une ligne dans /etc/hosts"
MARK="10.0.0.66 soc-fim-demo-$(date +%s)"
cmd "echo '${MARK}' >> /etc/hosts   (sur ${AGENT_CONTAINER})"
docker exec "${AGENT_CONTAINER}" bash -c "echo '${MARK}' >> /etc/hosts" 2>/dev/null
printf '   %s→ fichier système surveillé modifié%s\n' "${C_DIM}" "${C_RST}"

step "Attente de la détection FIM temps réel (inotify)"
countdown 17 "syscheck → manager → analysisd"

step "Vérification"
verify_wazuh_alert 100004 "${BASE_ALERTS}"; A=$?
verify_thehive_case 100004 "${BASE_INTLOG}"; C=$?
if (( A != 0 )); then
  info "Astuce : le FIM temps réel exige syscheck activé + conteneur 'privileged'."
fi
exit $A

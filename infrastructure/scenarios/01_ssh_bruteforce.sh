#!/usr/bin/env bash
# Scenario 1 — SSH brute force against linux-agent-1  (Wazuh rule 100001)
set -u
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

banner "1/5" "Force brute SSH" "100001" "T1110.001 — Password Guessing"

step "Contexte"
info "Un attaquant tente de deviner un mot de passe SSH en enchaînant les"
info "connexions échouées. Wazuh corrèle 6+ échecs d'une même IP en < 120 s."

step "Armement de la vérification (capture de la ligne de base des alertes)"
arm_verification
info "alerts.json @ ligne ${BASE_ALERTS}"

step "Exécution de l'attaque : 8 connexions SSH échouées (utilisateur 'hacker')"
cmd "for i in 1..8: ssh hacker@${SSH_HOST}:${SSH_PORT}  (mauvais identifiants)"
for n in $(seq 1 8); do
  if command -v sshpass >/dev/null 2>&1; then
    sshpass -p "wrongpass${n}" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 \
      -o PreferredAuthentications=password -o PubkeyAuthentication=no \
      "hacker@${SSH_HOST}" -p "${SSH_PORT}" true 2>/dev/null
  else
    ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 -o BatchMode=yes \
      "hacker@${SSH_HOST}" -p "${SSH_PORT}" true 2>/dev/null
  fi
  printf '   %stentative %d/8 envoyée%s\n' "${C_DIM}" "${n}" "${C_RST}"
done

step "Attente de la corrélation Wazuh (fréquence/timeframe)"
countdown 12 "propagation agent → manager → analysisd"

step "Vérification"
verify_wazuh_alert 100001 "${BASE_ALERTS}"; A=$?
verify_thehive_case 100001 "${BASE_INTLOG}"; C=$?
exit $A

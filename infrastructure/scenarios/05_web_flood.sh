#!/usr/bin/env bash
# Scenario 5 — Web error flood against apache2  (Wazuh rule 100005)
set -u
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

banner "5/5" "Flood d'erreurs web (scan)" "100005" "T1595 — Active Scanning"

step "Contexte"
info "Un scan de vulnérabilités web génère une rafale d'erreurs HTTP 4xx."
info "Wazuh corrèle 13+ erreurs d'une même IP en < 60 s (sous le seuil natif 31151)."

step "Armement de la vérification"
arm_verification

step "Exécution de l'attaque : 18 requêtes HTTP vers des URL inexistantes"
cmd "for i in 1..18: curl http://127.0.0.1/soc-scan-<i>   (→ 404)"
docker exec "${AGENT_CONTAINER}" bash -c '
  for i in $(seq 1 18); do
    curl -s -o /dev/null "http://127.0.0.1/soc-scan-does-not-exist-$i" || true
  done' 2>/dev/null
printf '   %s→ 18 erreurs 404 générées sur apache2%s\n' "${C_DIM}" "${C_RST}"

step "Attente de la corrélation Wazuh"
countdown 12 "logcollector → manager → analysisd"

step "Vérification"
verify_wazuh_alert 100005 "${BASE_ALERTS}"; A=$?
verify_thehive_case 100005 "${BASE_INTLOG}"; C=$?
if (( A != 0 )); then
  info "Astuce : si vide après rebuild de l'agent, redémarrer son logcollector"
  info "(docker exec ${AGENT_CONTAINER} /var/ossec/bin/wazuh-control restart)."
fi
exit $A

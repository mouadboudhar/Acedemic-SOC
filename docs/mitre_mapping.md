# Cartographie MITRE ATT&CK — Règles SOC personnalisées (Stage 3)

Ce document cartographie les 5 règles de détection personnalisées
(`infrastructure/wazuh-rules/custom_soc_rules.xml`) vers le framework
**MITRE ATT&CK**. Chaque règle correspond à un scénario d'attaque simulé au
Stage 6 et étend une règle native de Wazuh sans jamais la modifier.

| Rule ID | Rule Name | MITRE Tactic | MITRE Technique | Severity | Description (FR) |
|---------|-----------|--------------|-----------------|----------|------------------|
| **100001** | SSH Brute Force | Credential Access (TA0006) | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) — Brute Force: Password Guessing | Niveau 12 — Élevée | Force brute SSH : au moins 6 échecs d'authentification provenant d'une même IP source en moins de 120 secondes (devinette de mot de passe). |
| **100002** | Privilege Escalation | Privilege Escalation (TA0004) | [T1548](https://attack.mitre.org/techniques/T1548/) — Abuse Elevation Control Mechanism | Niveau 12 — Élevée | Abus de `sudo` par un utilisateur non root : exécution de `sudo -l` (énumération des droits) ou `sudo cat /etc/passwd` (lecture des comptes), reconnaissance avant élévation de privilèges. |
| **100003** | Suspicious Process | Discovery (TA0007) | [T1046](https://attack.mitre.org/techniques/T1046/) — Network Service Discovery | Niveau 9 — Moyenne | Exécution d'un outil de découverte réseau (`nmap` ou `netcat`/`nc -`) via `sudo` par un utilisateur non root : phase de scan / reconnaissance du réseau interne. |
| **100004** | File Integrity Violation | Persistence (TA0003) | [T1098](https://attack.mitre.org/techniques/T1098/) — Account Manipulation | Niveau 15 — Critique | Modification ou ajout sur un fichier système sensible (`/etc/passwd`, `/etc/hosts`, `/etc/sudoers`) détecté par le module FIM (syscheck) : manipulation de comptes ou persistance. |
| **100005** | Web Error Flood | Reconnaissance (TA0043) | [T1595](https://attack.mitre.org/techniques/T1595/) — Active Scanning | Niveau 8 — Moyenne | Balayage actif d'un serveur web : au moins 13 erreurs HTTP 4xx depuis une même IP source en moins de 60 secondes (scan de vulnérabilités / énumération de ressources). |

## Échelle de sévérité Wazuh

| Niveau Wazuh | Libellé | Règles concernées |
|--------------|---------|-------------------|
| 15 | Critique | 100004 |
| 12 | Élevée | 100001, 100002 |
| 9  | Moyenne | 100003 |
| 8  | Moyenne | 100005 |

## Règles natives Wazuh utilisées comme parents

| Règle perso | Parent natif | Rôle du parent |
|-------------|--------------|----------------|
| 100001 | 5710 | `sshd`: tentative de connexion avec un utilisateur inexistant |
| 100002 | 5402 | `sudo` exécuté avec succès vers root |
| 100003 | 5400 | Groupe initial des messages `sudo` (`decoded_as sudo`) |
| 100004 | 550 / 554 | syscheck : intégrité modifiée / fichier ajouté |
| 100005 | 31101 | Serveur web : code d'erreur 4xx |

## Notes d'implémentation importantes

- **Tags de groupe** — chaque règle porte `soc_pedagogique` plus un tag de
  scénario (`brute_force`, `privilege_escalation`, `suspicious_process`,
  `file_integrity`, `web_scan`) afin de filtrer facilement dans le Dashboard
  (`rule.groups: soc_pedagogique`).

- **Détection via `sudo` (100002 / 100003)** — les conteneurs agents
  n'exécutent pas `auditd`, donc l'exécution de commandes brutes n'est pas
  journalisée ; seul `/var/log/auth.log` est expédié au manager. La détection
  des outils de reconnaissance passe donc par leur exécution via `sudo`
  (entrées `COMMAND=...` dans `auth.log`).

- **Seuil de 100005 fixé à 13 (et non 20)** — Wazuh embarque la règle native
  **31151** (« Multiple web server 400 errors from same IP », également T1595,
  `frequency="14"`) qui corrèle sur la même règle parente 31101. Lorsqu'elle se
  déclenche à 14 événements, elle **purge le tampon d'événements partagé** de
  31101 ; une règle personnalisée dont le seuil est ≥ 14 ne peut donc jamais
  atteindre son compte. Le seuil est fixé à **13** — la valeur maximale qui se
  déclenche de façon fiable juste avant la purge native. La règle native 31151
  reste un signal complémentaire pour les floods plus intenses.

- **FIM (100004)** — nécessite que `syscheck` soit activé sur l'agent et que le
  conteneur tourne en mode `privileged` (inotify pour le temps réel). La
  configuration `docker-compose` positionne déjà `privileged: true`.

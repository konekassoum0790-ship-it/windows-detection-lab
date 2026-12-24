# Matrice de détection

Chaque technique a été exécutée avec Atomic Red Team sur la machine Windows,
puis recherchée dans Wazuh. Le statut indique si une alerte s'est déclenchée
(Détecté), si l'événement existe dans les journaux sans alerte (Partiel), ou
si rien n'est remonté (Non).

| Technique MITRE | Description | Événement observé | Alerte Wazuh | Statut |
|---|---|---|---|---|
| T1562.001 | Désactivation de l'antivirus (protection temps réel) | Defender Event 5001 | Règle 62152 (niveau 5) | Détecté |
| T1087.001 | Découverte des comptes locaux (net user, net localgroup) | Sysmon Event 1 (cmd, net, net1, cmdkey) | Règles 92031 / 92036 (niveau 3) | Détecté |
| T1059.001 | Exécution PowerShell obfusquée (Base64) | Sysmon Event 1 + PowerShell Event 4104 | Script Block Logging | Détecté |
| T1053.005 | Persistance par tâche planifiée (schtasks) | Sysmon Event 1 (schtasks /create) | Règle shell suspect (niveau 3) | Détecté |
| T1003.001 | Vol d'identifiants - dump de la mémoire de LSASS (procdump) | Alerte Defender + canal collecté | HackTool:Win32/DumpLsass | Détecté (bloqué par l'antivirus) |
| T1070.001 | Effacement des journaux d'événements (wevtutil cl) | Windows Event 104 | "A Windows log file was cleared" | Détecté |

## Observations

- **T1059.001 (obfuscation)** : la ligne de commande ne montre que du Base64
  illisible (`powershell.exe -e JgAgACgA...`). C'est le PowerShell Script
  Block Logging (Event 4104) qui révèle le code réel, car il est journalisé
  après décodage, au moment de l'exécution. Sans ce journal, la détection
  passe à côté.

- **T1003.001 (LSASS)** : l'attaque a été bloquée par Microsoft Defender
  (classée HackTool:Win32/DumpLsass). C'est un bon exemple de défense en
  profondeur : la télémétrie Sysmon voit l'action, mais c'est la protection
  active qui l'arrête. Un attaquant commencerait par désactiver l'antivirus
  (T1562.001) avant de dumper LSASS.

- **T1070.001 (effacement)** : effacer un journal génère lui-même un
  événement (Event 104). Et comme le SIEM reçoit les journaux en temps réel,
  il les a déjà stockés avant l'effacement. Effacer le journal local ne sert
  donc plus à rien.

- **Découverte interne (T1087.001)** : détectée, mais au niveau 3, noyée dans
  le bruit. C'est le point de départ de la règle de corrélation écrite en
  partie détection (voir `rules/local_rules.xml`), qui escalade ce
  comportement au niveau 12.

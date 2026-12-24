# Matrice de detection

Chaque technique a ete executee avec Atomic Red Team sur la machine Windows,
puis recherchee dans Wazuh. Le statut indique si une alerte s'est declenchee
(Detecte), si l'evenement existe dans les journaux sans alerte (Partiel), ou
si rien n'est remonte (Non).

| Technique MITRE | Description | Evenement observe | Alerte Wazuh | Statut |
|---|---|---|---|---|
| T1562.001 | Desactivation de l'antivirus (protection temps reel) | Defender Event 5001 | Regle 62152 (niveau 5) | Detecte |
| T1087.001 | Decouverte des comptes locaux (net user, net localgroup) | Sysmon Event 1 (cmd, net, net1, cmdkey) | Regles 92031 / 92036 (niveau 3) | Detecte |
| T1059.001 | Execution PowerShell obfusquee (Base64) | Sysmon Event 1 + PowerShell Event 4104 | Script Block Logging | Detecte |
| T1053.005 | Persistance par tache planifiee (schtasks) | Sysmon Event 1 (schtasks /create) | Regle shell suspect (niveau 3) | Detecte |
| T1003.001 | Vol d'identifiants - dump de la memoire de LSASS (procdump) | Alerte Defender + canal collecte | HackTool:Win32/DumpLsass | Detecte (bloque par l'antivirus) |
| T1070.001 | Effacement des journaux d'evenements (wevtutil cl) | Windows Event 104 | "A Windows log file was cleared" | Detecte |

## Observations

- **T1059.001 (obfuscation)** : la ligne de commande ne montre que du Base64
  illisible (`powershell.exe -e JgAgACgA...`). C'est le PowerShell Script
  Block Logging (Event 4104) qui revele le code reel, car il est journalise
  apres decodage, au moment de l'execution. Sans ce journal, la detection
  passe a cote.

- **T1003.001 (LSASS)** : l'attaque a ete bloquee par Microsoft Defender
  (classee HackTool:Win32/DumpLsass). C'est un bon exemple de defense en
  profondeur : la telemetrie Sysmon voit l'action, mais c'est la protection
  active qui l'arrete. Un attaquant commencerait par desactiver l'antivirus
  (T1562.001) avant de dumper LSASS.

- **T1070.001 (effacement)** : effacer un journal genere lui-meme un
  evenement (Event 104). Et comme le SIEM recoit les journaux en temps reel,
  il les a deja stockes avant l'effacement. Effacer le journal local ne sert
  donc plus a rien.

- **Decouverte interne (T1087.001)** : detectee, mais au niveau 3, noyee dans
  le bruit. C'est le point de depart de la regle de correlation ecrite en
  partie detection (voir `rules/local_rules.xml`), qui escalade ce
  comportement au niveau 12.

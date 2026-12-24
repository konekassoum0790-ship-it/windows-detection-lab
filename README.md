# Lab de détection d'attaques Windows (Sysmon, Wazuh, Atomic Red Team)

Projet personnel réalisé pendant les vacances de décembre 2026, dans le cadre
de mon Master 2 Sécurité Informatique (SIRAV).

L'objectif était de monter un petit SOC de A à Z, d'y jouer de vraies
techniques d'attaque Windows et de mesurer ce que la détection voit, ou ne
voit pas. L'intérêt n'est pas d'installer un outil de plus, mais de comprendre
la chaîne complète : quel événement est généré, comment il remonte au SIEM, et
pourquoi une alerte se déclenche ou non.

## Ce que j'ai appris à faire

- Déployer et configurer un SIEM (Wazuh) et instrumenter un poste Windows
  avec Sysmon.
- Comprendre la différence entre les journaux Windows natifs et la télémétrie
  Sysmon, et savoir reconstituer une chaîne de processus (parent / enfant).
- Jouer des techniques MITRE ATT&CK avec Atomic Red Team et les relier aux
  événements collectés.
- Écrire et tester une règle de détection Wazuh, y compris une règle de
  corrélation.
- Diagnostiquer les pannes d'un serveur Linux (disque saturé, service bloqué).

## Architecture

Tout tourne dans VirtualBox, sur deux réseaux :

- **LabNet** (réseau NAT, 10.10.10.0/24) : réseau isolé du lab. Les machines
  s'y voient entre elles et sortent sur Internet, mais restent inaccessibles
  depuis le réseau physique.
- **Host-Only** (192.168.56.0/24) : réseau d'administration, pour accéder au
  serveur depuis le PC hôte (SSH, dashboard).

| Machine | Rôle | Adresse |
|---|---|---|
| wazuh-srv | Ubuntu Server 24.04 + Wazuh 4.14 (manager, indexer, dashboard) | 10.10.10.10 |
| win-victim | Windows 11 Enterprise + Sysmon + agent Wazuh | 10.10.10.20 |

## Télémétrie collectée

Sur la machine Windows, l'agent Wazuh remonte six sources :

- Journaux Windows natifs : Security, System, Application
- **Sysmon** (configuration SwiftOnSecurity) : création de processus,
  connexions réseau, accès mémoire, registre, DNS
- **PowerShell Script Block Logging** (Event 4104)
- Canal Microsoft Defender

Les archives Wazuh ont été activées pour conserver tous les événements, pas
seulement les alertes, ce qui permet d'analyser aussi ce qui ne déclenche
aucune règle.

## Méthode

Pour chaque technique d'attaque :

1. Lire ce que le test va faire (`Invoke-AtomicTest ... -ShowDetails`).
2. L'exécuter sur la machine Windows, puis nettoyer.
3. Chercher la trace dans Wazuh (événement brut et alerte).
4. Remplir la matrice de détection.

## Résultats

Six techniques testées, les six détectées. Le détail est dans
[`detection-matrix.md`](detection-matrix.md).

| Technique | Statut |
|---|---|
| T1562.001 - Désactivation de l'antivirus | Détecté |
| T1087.001 - Découverte des comptes locaux | Détecté |
| T1059.001 - PowerShell obfusqué (Base64) | Détecté (via Event 4104) |
| T1053.005 - Tâche planifiée (persistance) | Détecté |
| T1003.001 - Dump de LSASS | Détecté (bloqué par Defender) |
| T1070.001 - Effacement des journaux | Détecté |

## Règle de détection écrite

La règle Wazuh native pour la reconnaissance interne (92031) se déclenche au
niveau 3 et passe inaperçue dans le bruit. J'ai écrit une règle de
**corrélation** qui compte ses déclenchements et lève une alerte de niveau 12
quand au moins trois commandes de découverte sont exécutées en 15 secondes,
ce qui correspond au comportement d'un attaquant en phase de reconnaissance.

Le fichier est dans [`rules/local_rules.xml`](rules/local_rules.xml).

Deux problèmes rencontrés et résolus pendant l'écriture :

- `wazuh-logtest` décode le JSON collé avec le décodeur générique `json`, pas
  avec `windows_eventchannel` comme en production. La règle se teste donc en
  conditions réelles.
- Un événement ne déclenche qu'une seule règle, celle de plus haut niveau. Une
  première version au niveau 2 ne se déclenchait jamais car la règle native
  92031 (niveau 3) gagnait. La solution a été de construire la corrélation
  par-dessus 92031 plutôt qu'à côté.

## Captures

Les captures d'écran des détections sont dans le dossier
[`screenshots/`](screenshots/) :

| Fichier | Contenu |
|---|---|
| 01 | Dashboard Wazuh, agent Windows actif |
| 02 | Événements Sysmon (création de processus) dans Wazuh |
| 03 | Désactivation de l'antivirus détectée (Event 5001) |
| 04 | Chaîne de processus d'une commande de découverte |
| 05 | Alertes de découverte (règles 92031 / 92036) |
| 06 | PowerShell obfusqué : la ligne de commande en Base64 |
| 07 | Le même code révélé en clair par l'Event 4104 |
| 08 | Dump de LSASS bloqué par Defender (HackTool:Win32/DumpLsass) |
| 09 | L'alerte LSASS remontée dans Wazuh avec la commande exacte |
| 10 | Effacement du journal détecté (Event 104) |
| 11 | La règle de corrélation dans local_rules.xml |
| 12 | L'alerte de corrélation déclenchée (règle 100101, niveau 12) |

## Limites

- Defender a été désactivé sur la machine Windows pour permettre l'exécution
  des tests ; sa réactivation automatique a parfois bloqué certains tests.
- L'enrôlement des agents Wazuh se fait sans mot de passe sur le port 1515 :
  acceptable dans un lab isolé, à durcir en production.
- L'archive d'installation contenant les mots de passe reste sur le serveur :
  à supprimer ou déplacer en production.
- Pas d'Active Directory ni de scan de vulnérabilités dans cette première
  version (pistes pour la suite).

## Pistes de suite

- Ajouter un contrôleur de domaine Active Directory et tester des attaques AD
  (Kerberoasting, password spraying).
- Comparer mes règles avec les règles Sigma correspondantes.
- Ajouter un scan de vulnérabilités (OpenVAS) sur une cible dédiée.

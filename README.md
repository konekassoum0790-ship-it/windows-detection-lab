# Lab de detection d'attaques Windows (Sysmon, Wazuh, Atomic Red Team)

Projet personnel realise pendant les vacances de decembre 2026, dans le cadre
de mon Master 2 Securite Informatique (SIRAV).

L'objectif etait de monter un petit SOC de A a Z, d'y jouer de vraies
techniques d'attaque Windows et de mesurer ce que la detection voit, ou ne
voit pas. L'interet n'est pas d'installer un outil de plus, mais de comprendre
la chaine complete : quel evenement est genere, comment il remonte au SIEM, et
pourquoi une alerte se declenche ou non.

## Ce que j'ai appris a faire

- Deployer et configurer un SIEM (Wazuh) et instrumenter un poste Windows
  avec Sysmon.
- Comprendre la difference entre les journaux Windows natifs et la telemetrie
  Sysmon, et savoir reconstituer une chaine de processus (parent / enfant).
- Jouer des techniques MITRE ATT&CK avec Atomic Red Team et les relier aux
  evenements collectes.
- Ecrire et tester une regle de detection Wazuh, y compris une regle de
  correlation.
- Diagnostiquer les pannes d'un serveur Linux (disque sature, service bloque).

## Architecture

Tout tourne dans VirtualBox, sur deux reseaux :

- **LabNet** (reseau NAT, 10.10.10.0/24) : reseau isole du lab. Les machines
  s'y voient entre elles et sortent sur Internet, mais restent inaccessibles
  depuis le reseau physique.
- **Host-Only** (192.168.56.0/24) : reseau d'administration, pour acceder au
  serveur depuis le PC hote (SSH, dashboard).

| Machine | Role | Adresse |
|---|---|---|
| wazuh-srv | Ubuntu Server 24.04 + Wazuh 4.14 (manager, indexer, dashboard) | 10.10.10.10 |
| win-victim | Windows 11 Enterprise + Sysmon + agent Wazuh | 10.10.10.20 |

## Telemetrie collectee

Sur la machine Windows, l'agent Wazuh remonte cinq sources :

- Journaux Windows natifs : Security, System, Application
- **Sysmon** (configuration SwiftOnSecurity) : creation de processus,
  connexions reseau, acces memoire, registre, DNS
- **PowerShell Script Block Logging** (Event 4104)
- Canal Microsoft Defender

Les archives Wazuh ont ete activees pour conserver tous les evenements, pas
seulement les alertes, ce qui permet d'analyser aussi ce qui ne declenche
aucune regle.

## Methode

Pour chaque technique d'attaque :

1. Lire ce que le test va faire (`Invoke-AtomicTest ... -ShowDetails`).
2. L'executer sur la machine Windows, puis nettoyer.
3. Chercher la trace dans Wazuh (evenement brut et alerte).
4. Remplir la matrice de detection.

## Resultats

Six techniques testees, les six detectees. Le detail est dans
[`detection-matrix.md`](detection-matrix.md).

| Technique | Statut |
|---|---|
| T1562.001 - Desactivation de l'antivirus | Detecte |
| T1087.001 - Decouverte des comptes locaux | Detecte |
| T1059.001 - PowerShell obfusque (Base64) | Detecte (via Event 4104) |
| T1053.005 - Tache planifiee (persistance) | Detecte |
| T1003.001 - Dump de LSASS | Detecte (bloque par Defender) |
| T1070.001 - Effacement des journaux | Detecte |

## Regle de detection ecrite

La regle Wazuh native pour la reconnaissance interne (92031) se declenche au
niveau 3 et passe inapercue dans le bruit. J'ai ecrit une regle de
**correlation** qui compte ses declenchements et leve une alerte de niveau 12
quand au moins trois commandes de decouverte sont executees en 15 secondes,
ce qui correspond au comportement d'un attaquant en phase de reconnaissance.

Le fichier est dans [`rules/local_rules.xml`](rules/local_rules.xml).

Deux problemes rencontres et resolus pendant l'ecriture :

- `wazuh-logtest` decode le JSON colle avec le decodeur generique `json`, pas
  avec `windows_eventchannel` comme en production. La regle se teste donc en
  conditions reelles.
- Un evenement ne declenche qu'une seule regle, celle de plus haut niveau. Une
  premiere version au niveau 2 ne se declenchait jamais car la regle native
  92031 (niveau 3) gagnait. La solution a ete de construire la correlation
  par-dessus 92031 plutot qu'a cote.

## Captures

Les captures d'ecran des detections sont dans le dossier
[`screenshots/`](screenshots/) :

| Fichier | Contenu |
|---|---|
| 01 | Dashboard Wazuh, agent Windows actif |
| 02 | Evenements Sysmon (creation de processus) dans Wazuh |
| 03 | Desactivation de l'antivirus detectee (Event 5001) |
| 04 | Chaine de processus d'une commande de decouverte |
| 05 | Alertes de decouverte (regles 92031 / 92036) |
| 06 | PowerShell obfusque : la ligne de commande en Base64 |
| 07 | Le meme code revele en clair par l'Event 4104 |
| 08 | Dump de LSASS bloque par Defender (HackTool:Win32/DumpLsass) |
| 09 | L'alerte LSASS remontee dans Wazuh avec la commande exacte |
| 10 | Effacement du journal detecte (Event 104) |
| 11 | La regle de correlation dans local_rules.xml |
| 12 | L'alerte de correlation declenchee (regle 100101, niveau 12) |

## Limites

- Defender a ete desactive sur la machine Windows pour permettre l'execution
  des tests ; sa reactivation automatique a parfois bloque certains tests.
- L'enrolement des agents Wazuh se fait sans mot de passe sur le port 1515 :
  acceptable dans un lab isole, a durcir en production.
- L'archive d'installation contenant les mots de passe reste sur le serveur :
  a supprimer ou deplacer en production.
- Pas d'Active Directory ni de scan de vulnerabilites dans cette premiere
  version (pistes pour la suite).

## Pistes de suite

- Ajouter un controleur de domaine Active Directory et tester des attaques AD
  (Kerberoasting, password spraying).
- Comparer mes regles avec les regles Sigma correspondantes.
- Ajouter un scan de vulnerabilites (OpenVAS) sur une cible dediee.

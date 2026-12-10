# 1. Présentation de POLARIS

> POLARIS observe un cœur de réseau mobile, 5G SA et LTE, à partir de ses captures.
> Il en tire des sessions, des procédures et des KPI.
> Aucune identité n'est exposée en clair hors des écrans autorisés.

## 1.1 La chaîne des données

| Étape | Ce qui se passe |
|---|---|
| 1. Capture | La sonde enregistre chaque interface du réseau en segments pcap. |
| 2. Décodage | Chaque message devient un **event** : interface, protocole, nom, paramètres, paquet d'origine. |
| 3. Sessions | Les events sont regroupés par UE, puis par session PDU en 5G. |
| 4. Publication | À chaque cycle, une nouvelle **génération** est préparée, puis servie. |
| 5. Procédures et KPI | Le registre des procédures compte tentatives, succès et échecs ; les KPI en découlent. |
| 6. Web | Liste des sessions, call flow, requêtes et tableaux de KPI. |

Exemple : un UE s'enregistre puis ouvre une session PDU. Ses messages N2 et N3 forment une session ; la Registration et la PDU Session y sont deux procédures réussies.

*Source : `session-engine/src/lib.rs` (`discover_sessions_with_progress`) ; `apps/api/src/procedure_kpis.rs` (`build_ledger`).*

## 1.2 Ce que l'on trouve dans cette documentation

| Chapitre | Pour savoir |
|---|---|
| [2. Prise en main](prise-en-main.md) | comment ouvrir un dataset, chercher une session et lire un call flow |
| [3. Sessions et colonnes](colonnes-sessions.md) | ce que contient chaque colonne de la liste |
| [4. Critères de requête](criteres-requete.md) | comment filtrer les sessions |
| [5. Procédures](procedures.md) | comment une procédure est reconnue et jugée |
| [6. KPI](kpi.md) | la définition et le calcul de chaque KPI |
| [7. Classification du trafic](classification.md) | comment un flux de données est classé |
| [8. Interfaces et décodeurs](decodeurs.md) | ce que chaque décodeur lit |
| [9. Données fictives](donnees-fictives.md) | comment tester avec des scénarios inventés |
| [10. Limites connues et versions](limites.md) | ce qui n'est pas encore exact, et l'historique |
| [11. Glossaire](glossaire.md) | les termes employés |

## 1.3 Identités

| Donnée | Traitement |
|---|---|
| IMSI ou SUPI, GUTI ou TMSI, IMEI, MSISDN | transformés en **pseudonymes** dès le décodage |
| Valeurs en clair | lues dans un coffre, pour les seuls écrans autorisés |
| Clés (K, OPc, clés de session) | jamais conservées |

## 1.4 Disponibilité

- **Publication :** pendant une publication, la génération déjà prête reste servie. La liste et le filtre des sessions (critères protocolaires compris), le catalogue par défaut ou par technologie et la liste des paquets répondent normalement.
- **Routes encore en 503 pendant une publication**, avec `Retry-After` : la recherche dans le catalogue, le catalogue sur une autre portée (période, interfaces, run), le détail d'un paramètre du catalogue, les colonnes protocolaires et le détail d'un paquet. Elles relisent toutes les sessions et ne doivent pas s'ajouter à la mémoire de la publication.
- **Après un redémarrage :** la dernière génération est rechargée depuis un instantané sur disque, si elle correspond encore aux données. Les routes répondent alors en quelques secondes. Sinon, certaines routes répondent 503 jusqu'à la première publication.
- **Paquets :** la lecture des paquets est limitée à une requête à la fois (429 sinon).

Le Web affiche alors « Publication en cours » et réessaie.

## 1.5 Données fictives

Des scénarios inventés, avec un réseau de test et des adresses de documentation, peuvent être importés. Ils sont marqués et exclus des vues réelles par défaut. Voir [9. Données fictives](donnees-fictives.md).

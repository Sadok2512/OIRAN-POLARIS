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

- **Publication :** pendant une publication, les routes lourdes attendent ou répondent 503 avec `Retry-After`.
- **Après un redémarrage :** tant que la première publication n'est pas prête, certaines routes répondent 503.
- **Paquets :** la lecture des paquets est limitée à une requête à la fois (429 sinon).

Le Web affiche alors « Publication en cours » et réessaie.

## 1.5 Données fictives

Des scénarios inventés, avec un réseau de test et des adresses de documentation, peuvent être importés. Ils sont marqués et exclus des vues réelles par défaut. Voir [9. Données fictives](donnees-fictives.md).

# Vue d'ensemble

POLARIS observe un cœur de réseau mobile (5G SA et LTE) à partir de ses captures. Il en tire des **sessions**, des **procédures** et des **KPI**, sans jamais exposer d'identité en clair hors des écrans autorisés.

- **Version décrite :** celle de l'Analyzer qui sert cette page (`GET /api/v1/docs`, champ `analyzer_version`). Les lignes de code citées ont été relevées sur le commit `a13bc7e` (2.62.0) et le Web 2.11.4.

## Chaîne des données

1. **Capture.** La sonde capture chaque interface du lab dans des segments pcap tournants (N2, N3, N4, N6, SBI, S1-MME, S1-U, S11, S5, S6a, IMS…).
2. **Import continu.** Les segments fermés sont décodés par les décodeurs de l'Analyzer (voir [Décodeurs et couverture](decodeurs.md)). Chaque message décodé devient un **event**, avec son interface, son protocole, son nom, son arbre d'IE et sa référence de paquet (capture et numéro de paquet).
3. **Sessions.** Les events sont regroupés par **contexte UE** (identifiants NGAP ou S1AP, sur une même association SCTP), puis par **PDU Session ID** en 5G. Une session est donc un couple (contexte UE, PDU) (`OIRAN/session-engine/src/lib.rs`, `discover_sessions_with_progress`). Les events NAS se rattachent à l'event NGAP qui les porte, et ceux du plan utilisateur (GTP-U, PFCP) par les tunnels et les sessions PFCP.
4. **Publication par génération.** À chaque cycle, une nouvelle **génération** est publiée. Le **préchauffage** prépare l'index des filtres, les lignes de session et le catalogue, puis la génération est servie. Les routes répondent depuis la génération prête, jamais depuis un calcul en cours.
5. **Registre des procédures et KPI.** Pour chaque session, le registre des procédures (voir [Procédures](procedures.md)) compte les tentatives, les succès, les échecs et les libérations. Les KPI sont calculés à partir de ce registre (voir [KPI](kpi.md)).
6. **Web.** Le Web affiche la liste des sessions (voir [Colonnes de la liste des sessions](colonnes-sessions.md)), le call flow, les requêtes (voir [Critères de requête](criteres-requete.md)) et les tableaux de KPI.

## Identités

- **Pseudonymes :** les identités d'abonné (IMSI ou SUPI, GUTI ou TMSI, IMEI, MSISDN) sont **transformées en pseudonymes** dès le décodage.
- **Coffre :** les valeurs en clair ne sont lues que dans un coffre, et seulement pour les écrans autorisés.
- **Clés :** aucune clé (K, OPc, clés de session) n'est conservée.

## Mémoire et disponibilité

- **Publication sous verrou :** une publication tient le **verrou mémoire en écriture**. Les routes lourdes attendent ou répondent 503 avec `Retry-After`.
- **Fenêtre froide :** après un redémarrage, tant que la première publication n'a pas préchauffé les caches, une **fenêtre froide** limite les routes qui reconstruiraient des index hors verrou.
- **`/packets` :** un garde-fou limite la route à **une requête à la fois**, jamais pendant une publication (429 ou 503).

## Données fictives

Des scénarios fictifs, avec un PLMN de test, des IMSI `00101…` et des adresses de documentation, peuvent être importés pour tester ce que le lab ne produit pas. Ils sont marqués et **exclus des vues réelles par défaut** (voir [Données fictives](donnees-fictives.md)).

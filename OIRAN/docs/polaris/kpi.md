# 6. KPI

> Tous les KPI du catalogue POLARIS, avec leur définition et leur calcul.
> Chaque fiche dit si la valeur est calculée, et pourquoi sinon.
> La page est générée depuis la table du code : elle suit toujours la version servie.

## 6.1 Lire une fiche

| Rubrique | Contenu |
|---|---|
| Définition | Ce que mesure le KPI. |
| Calcul | Numérateur et dénominateur, ou la grandeur comptée ; l'état de calcul. |
| Exemple | Une lecture de la valeur. |
| Limites | L'écart connu entre la définition et le calcul servi. |
| Référence 3GPP | La norme qui définit le KPI, ou « — ». |

| État | Sens |
|---|---|
| calculé | Servi par `GET /api/v1/kpi/series?kpi=<code>`. |
| servi ailleurs | Une autre route le donne ; elle est nommée. |
| non calculé | Calculable avec le décodage actuel, mais pas encore servi. |
| non décodé | Le décodage nécessaire manque. |

Hors « calculé », la valeur est `null`, jamais 0. Les règles d'ouverture et de fermeture des procédures sont au chapitre [5. Procédures](procedures.md). Les KPI APP sont expliqués au chapitre [7. Classification du trafic](classification.md). Les écarts connus sont regroupés au chapitre [10. Limites connues](limites.md).

*Source : `OIRAN/apps/api/src/kpi_catalog.rs`, table `SECTIONS`.*

## 6.2 PLT — Santé sonde

| KPI | Nom | État |
|---|---|---|
| [PLT-001](#plt-probes-online) | Sondes en ligne | servi ailleurs |
| [PLT-002](#plt-capture-throughput) | Débit capturé | non calculé |
| [PLT-003](#plt-capture-pps) | Paquets capturés | non calculé |
| [PLT-004](#plt-capture-drop-rate) | Taux de pertes de capture | non décodé |
| [PLT-005](#plt-import-lag) | Retard d'import | servi ailleurs |
| [PLT-006](#plt-segments-quarantined) | Segments en quarantaine | servi ailleurs |
| [PLT-007](#plt-ingest-fail-rate) | Taux d'échec d'ingestion | servi ailleurs |
| [PLT-008](#plt-decode-rate) | Taux de décodage | calculé |
| [PLT-009](#plt-unknown-traffic-share) | Part de trafic inconnu | non calculé |
| [PLT-010](#plt-import-stock) | Stock d'import | servi ailleurs |
| [PLT-011](#plt-disk-headroom) | Marge disque | servi ailleurs |
| [PLT-012](#plt-last-ue-event) | Dernier événement UE | servi ailleurs |
| [PLT-013](#plt-api-latency-p95) | Latence API p95 | servi ailleurs |

<a id="plt-probes-online"></a>
### 6.2.1 PLT-001 · Sondes en ligne

- **Définition :** Sondes actives / sondes déclarées.
- **Calcul :** Numérateur : sondes actives ; dénominateur : sondes déclarées. État : **servi ailleurs** — /api/v1/metrics probes_online, probes_total.
- **Exemple :** Lire le champ indiqué sur la route citée ci-dessus.
- **Limites :** aucune connue.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:102`*

<a id="plt-capture-throughput"></a>
### 6.2.2 PLT-002 · Débit capturé

- **Définition :** Bit/s capturés par interface.
- **Calcul :** Bit/s capturés (compte, durée ou répartition, sans dénominateur). État : **non calculé**.
- **Exemple :** La valeur reste `null` tant que le KPI n'est pas calculé.
- **Limites :** Octets par interface non publiés par la sonde ; débit global sur /api/v1/metrics bitrate_bps. Voir [10. Limites connues](limites.md#kpi-non-calcules).
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:103`*

<a id="plt-capture-pps"></a>
### 6.2.3 PLT-003 · Paquets capturés

- **Définition :** Paquets/s par interface.
- **Calcul :** Paquets/s capturés (compte, durée ou répartition, sans dénominateur). État : **non calculé**.
- **Exemple :** La valeur reste `null` tant que le KPI n'est pas calculé.
- **Limites :** Paquets par interface non publiés par la sonde ; global sur /api/v1/metrics packet_rate_pps. Voir [10. Limites connues](limites.md#kpi-non-calcules).
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:104`*

<a id="plt-capture-drop-rate"></a>
### 6.2.4 PLT-004 · Taux de pertes de capture

- **Définition :** Paquets perdus / reçus.
- **Calcul :** Numérateur : paquets perdus ; dénominateur : paquets reçus. État : **non décodé**.
- **Exemple :** La valeur reste `null` tant que le KPI n'est pas calculé.
- **Limites :** Pertes de capture par interface non mesurées. Voir [10. Limites connues](limites.md#kpi-non-calcules).
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:105`*

<a id="plt-import-lag"></a>
### 6.2.5 PLT-005 · Retard d'import

- **Définition :** Maintenant − dernier segment publié (s)
- **Calcul :** Maintenant − dernier segment publié (compte, durée ou répartition, sans dénominateur). État : **servi ailleurs** — /api/v1/metrics last_ingested_epoch_ms.
- **Exemple :** Lire le champ indiqué sur la route citée ci-dessus.
- **Limites :** aucune connue.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:106`*

<a id="plt-segments-quarantined"></a>
### 6.2.6 PLT-006 · Segments en quarantaine

- **Définition :** Segments exclus de l'ingestion.
- **Calcul :** Segments en quarantaine (compte, durée ou répartition, sans dénominateur). État : **servi ailleurs** — /api/v1/metrics quarantined_segments.
- **Exemple :** Lire le champ indiqué sur la route citée ci-dessus.
- **Limites :** aucune connue.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:107`*

<a id="plt-ingest-fail-rate"></a>
### 6.2.7 PLT-007 · Taux d'échec d'ingestion

- **Définition :** Segments en échec / segments clos.
- **Calcul :** Numérateur : segments en échec ; dénominateur : segments clos. État : **servi ailleurs** — /api/v1/metrics ingestion_failures, segments_ingested.
- **Exemple :** Lire le champ indiqué sur la route citée ci-dessus.
- **Limites :** Servis en comptes ; le ratio se lit ingestion_failures / segments_ingested.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:108`*

<a id="plt-decode-rate"></a>
### 6.2.8 PLT-008 · Taux de décodage

- **Définition :** Messages décodés / vus, par protocole.
- **Calcul :** Numérateur : messages décodés ; dénominateur : messages vus. État : **calculé**, code `PLT_DECODE_RATE`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Events publiés DECODED / events publiés, pas les trames vues par la sonde.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:109`*

<a id="plt-unknown-traffic-share"></a>
### 6.2.9 PLT-009 · Part de trafic inconnu

- **Définition :** Trames non classées / total.
- **Calcul :** Numérateur : trames non classées ; dénominateur : trames. État : **non calculé**.
- **Exemple :** La valeur reste `null` tant que le KPI n'est pas calculé.
- **Limites :** Trames non classées non comptées par la sonde (decode_reports ne les porte pas) Voir [10. Limites connues](limites.md#kpi-non-calcules).
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:110`*

<a id="plt-import-stock"></a>
### 6.2.10 PLT-010 · Stock d'import

- **Définition :** Capture_owned_bytes (Gio)
- **Calcul :** Octets possédés par l'import (compte, durée ou répartition, sans dénominateur). État : **servi ailleurs** — /api/v1/metrics capture_owned_bytes.
- **Exemple :** Lire le champ indiqué sur la route citée ci-dessus.
- **Limites :** aucune connue.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:111`*

<a id="plt-disk-headroom"></a>
### 6.2.11 PLT-011 · Marge disque

- **Définition :** Espace libre partition de capture (%)
- **Calcul :** Numérateur : espace libre ; dénominateur : taille de la partition. État : **servi ailleurs** — /api/v1/metrics disk.usage_percent.
- **Exemple :** Lire le champ indiqué sur la route citée ci-dessus.
- **Limites :** Partition du stockage de l'Analyzer (marge = 100 − usage_percent), à confirmer comme partition de capture.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:112`*

<a id="plt-last-ue-event"></a>
### 6.2.12 PLT-012 · Dernier événement UE

- **Définition :** Last_ue_event_at.
- **Calcul :** Horodatage du dernier event UE (compte, durée ou répartition, sans dénominateur). État : **servi ailleurs** — /api/v1/health last_ue_event_ns, last_ue_event_at.
- **Exemple :** Lire le champ indiqué sur la route citée ci-dessus.
- **Limites :** aucune connue.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:113`*

<a id="plt-api-latency-p95"></a>
### 6.2.13 PLT-013 · Latence API p95

- **Définition :** P95 /sessions et /sessions/filter (ms)
- **Calcul :** P95 de la durée de requête (compte, durée ou répartition, sans dénominateur). État : **servi ailleurs** — /api/v1/metrics session_routes.sessions.p95_ms, session_routes.sessions_filter.p95_ms (Operator).
- **Exemple :** Lire le champ indiqué sur la route citée ci-dessus.
- **Limites :** P95 au rang le plus proche sur les 1 000 dernières requêtes mesurées de chaque route, depuis le démarrage du service.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:114`*

## 6.3 GLB — Global

| KPI | Nom | État |
|---|---|---|
| [GLB-001](#glb-total-sessions) | Sessions totales | calculé |
| [GLB-002](#glb-distinct-ue) | UE distincts | calculé |
| [GLB-003](#glb-session-sr) | Taux de succès des sessions | calculé |
| [GLB-004](#glb-session-dr) | Taux de coupure global | calculé |
| [GLB-005](#glb-rat-share) | Répartition technologie | calculé |
| [GLB-006](#glb-session-duration-avg) | Durée moyenne de session | calculé |
| [GLB-007](#glb-top-failure-causes) | Top causes d'échec | calculé |
| [GLB-008](#glb-data-drop-rate) | Data Drop Rate | calculé |

<a id="glb-total-sessions"></a>
### 6.3.1 GLB-001 · Sessions totales

- **Définition :** Nombre de sessions, toutes technologies.
- **Calcul :** Sessions, à leur premier event (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `GLB_TOTAL_SESSIONS`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** aucune connue.
- **Référence 3GPP :** TS 28.554 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:121`*

<a id="glb-distinct-ue"></a>
### 6.3.2 GLB-002 · UE distincts

- **Définition :** IMSI pseudonymisés distincts.
- **Calcul :** Pseudonymes IMSI distincts (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `GLB_DISTINCT_UE`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Pseudonymes d'abonné (IE subscriber_pseudonym, imsi_pseudonym) distincts des sessions qui commencent dans la tranche ; un UE vu en 4G et en 5G sous deux pseudonymes compte deux fois.
- **Référence 3GPP :** TS 28.554 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:122`*

<a id="glb-session-sr"></a>
### 6.3.3 GLB-003 · Taux de succès des sessions

- **Définition :** Sessions réussies / sessions fermées.
- **Calcul :** Numérateur : sessions sans échec ; dénominateur : sessions. État : **calculé**, code `GLB_SESSION_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Dénominateur = toutes les sessions de la tranche (une session ouverte n'est pas distinguée d'une session fermée)
- **Référence 3GPP :** TS 28.554 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:123`*

<a id="glb-session-dr"></a>
### 6.3.4 GLB-004 · Taux de coupure global

- **Définition :** Anormales / (normales + anormales)
- **Calcul :** Numérateur : fins anormales ; dénominateur : fins normales + anormales. État : **calculé**, code `GLB_SESSION_DR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Fins d'appel classées par leur statut SIP final (486, 487 normales ; 408, 5xx anormales réseau) ; un BYE est une fin normale (en-tête Reason Q.850 non publié) ; bearers de données : tous.
- **Référence 3GPP :** TS 28.554 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:124`*

<a id="glb-rat-share"></a>
### 6.3.5 GLB-005 · Répartition technologie

- **Définition :** Part 4G / 5G SA / 5G NSA.
- **Calcul :** Numérateur : sessions par technologie ; dénominateur : sessions. État : **calculé**, code `GLB_RAT_SHARE`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Technologie = interfaces portées (S1-MME → LTE, N2 → NR SA, les deux → lte_and_nr) ; 5G NSA non séparable de LTE.
- **Référence 3GPP :** TS 28.554 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:125`*

<a id="glb-session-duration-avg"></a>
### 6.3.6 GLB-006 · Durée moyenne de session

- **Définition :** Moyenne fin − début (s)
- **Calcul :** Numérateur : Σ (dernier event − premier event) ; dénominateur : sessions. État : **calculé**, code `GLB_SESSION_DURATION_AVG`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Bornes = premier et dernier event publié de la session.
- **Référence 3GPP :** TS 28.554 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:126`*

<a id="glb-top-failure-causes"></a>
### 6.3.7 GLB-007 · Top causes d'échec

- **Définition :** 10 causes d'échec les plus fréquentes.
- **Calcul :** Sessions par cause d'échec (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `GLB_TOP_FAILURE_CAUSES`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** aucune connue.
- **Référence 3GPP :** TS 28.554 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:127`*

<a id="glb-data-drop-rate"></a>
### 6.3.8 GLB-008 · Data Drop Rate

- **Définition :** Sessions data (PDU 5G + E-RAB LTE par défaut) libérées en classe anormale / (normales + anormales). Mobilité, refus, administratif exclus.
- **Calcul :** Numérateur : bearers libérés en classe anormale (radio + réseau) ; dénominateur : bearers libérés en classe normale ou anormale. État : **calculé**, code `GLB_DATA_DROP_RATE`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** 5G : PDU sessions IMS (5QI 1, 2 ou 5) exclues ; LTE : E-RAB IMS (QCI 1, 2 ou 5) exclus, sauf un E-RAB GBR (QCI 1, 2) dont la liste n'est pas décodée ; une E-RAB Release Indication compte comme un E-RAB de données.
- **Référence 3GPP :** TS 28.554 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:128`*

## 6.4 LTE — LTE

| KPI | Nom | État |
|---|---|---|
| [LTE-001](#lte-total-sessions) | Sessions LTE totales | calculé |
| [LTE-002](#lte-attach-sr) | Taux de succès Attach | calculé |
| [LTE-003](#lte-tau-sr) | Taux de succès TAU | calculé |
| [LTE-004](#lte-service-req-sr) | Taux de succès Service Request | calculé |
| [LTE-005](#lte-ics-sr) | Taux de succès Initial Context Setup | calculé |
| [LTE-006](#lte-erab-setup-sr) | Taux de succès établissement E-RAB | calculé |
| [LTE-007](#lte-erab-dr) | Taux de coupure E-RAB | calculé |
| [LTE-008](#lte-s1-ho-sr) | Taux de succès handover S1 | calculé |
| [LTE-009](#lte-create-session-sr) | Taux de succès Create Session | calculé |
| [LTE-010](#lte-auth-sr) | Taux de succès authentification | calculé |
| [LTE-011](#lte-attach-t) | Temps d'Attach | calculé |
| [LTE-012](#lte-ue-ctx-release-by-cause) | Libérations par cause | calculé |
| [LTE-013](#lte-data-drop-rate) | Data Drop Rate LTE | calculé |
| [LTE-014](#lte-x2-ho-prep-sr) | Taux de préparation handover X2 | calculé |
| [LTE-015](#lte-endc-sgnb-add-sr) | Taux de succès d'ajout du SgNB (EN-DC) | calculé |

<a id="lte-total-sessions"></a>
### 6.4.1 LTE-001 · Sessions LTE totales

- **Définition :** Nombre de sessions LTE.
- **Calcul :** Sessions portant l'interface S1-MME (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `LTE_TOTAL_SESSIONS`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Session LTE = session portant l'interface S1-MME.
- **Référence 3GPP :** TS 32.425 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:135`*

<a id="lte-attach-sr"></a>
### 6.4.2 LTE-002 · Taux de succès Attach

- **Définition :** Attach Accept / Attach Request.
- **Calcul :** Numérateur : Attach Accept ; dénominateur : Attach Request. État : **calculé**, code `LTE_ATTACH_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Succès lu sur la S1AP InitialContextSetupResponse : l'Attach Accept part chiffré ; échec = Attach Reject.
- **Référence 3GPP :** TS 32.425 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:136`*

<a id="lte-tau-sr"></a>
### 6.4.3 LTE-003 · Taux de succès TAU

- **Définition :** TAU Accept / TAU Request.
- **Calcul :** Numérateur : TAU Accept ; dénominateur : TAU Request. État : **calculé**, code `LTE_TAU_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Un TAU Accept chiffré n'est pas lu : la tentative reste en attente, hors dénominateur.
- **Référence 3GPP :** TS 32.425 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:137`*

<a id="lte-service-req-sr"></a>
### 6.4.4 LTE-004 · Taux de succès Service Request

- **Définition :** Contexte établi / Service Request.
- **Calcul :** Numérateur : contextes établis ; dénominateur : Service Request. État : **calculé**, code `LTE_SERVICE_REQ_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** « EPS Service Request » court (corps publié par decoder-nas) ou Extended Service Request ; succès = S1AP InitialContextSetupResponse, échec = Service Reject EPS (avant « EPS Service Request » sans corps)
- **Référence 3GPP :** TS 32.425 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:138`*

<a id="lte-ics-sr"></a>
### 6.4.5 LTE-005 · Taux de succès Initial Context Setup

- **Définition :** ICS Response / ICS Request.
- **Calcul :** Numérateur : S1AP InitialContextSetupResponse ; dénominateur : S1AP InitialContextSetupRequest fermées. État : **calculé**, code `LTE_ICS_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Liste d'échec de la réponse non lue : une réponse compte en succès.
- **Référence 3GPP :** TS 32.425 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:139`*

<a id="lte-erab-setup-sr"></a>
### 6.4.6 LTE-006 · Taux de succès établissement E-RAB

- **Définition :** E-RAB établis / demandés.
- **Calcul :** Numérateur : E-RABSetupResponse ; dénominateur : E-RABSetupRequest fermées. État : **calculé**, code `LTE_ERAB_SETUP_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Liste d'échec de la réponse non lue : une réponse compte en succès.
- **Référence 3GPP :** TS 32.425 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:140`*

<a id="lte-erab-dr"></a>
### 6.4.7 LTE-007 · Taux de coupure E-RAB

- **Définition :** Libérations E-RAB anormales / (normales + anormales)
- **Calcul :** Numérateur : E-RAB libérés en classe anormale (radio + réseau) ; dénominateur : E-RAB libérés en classe normale ou anormale. État : **calculé**, code `LTE_ERAB_DR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** aucune connue.
- **Référence 3GPP :** TS 32.425 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:141`*

<a id="lte-s1-ho-sr"></a>
### 6.4.8 LTE-008 · Taux de succès handover S1

- **Définition :** Handover Notify / Handover Required.
- **Calcul :** Numérateur : Handover Notify ; dénominateur : Handover Required. État : **calculé**, code `LTE_S1_HO_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Vu côté source dans la session ; lab mono-cellule : null sans tentative.
- **Référence 3GPP :** TS 32.425 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:142`*

<a id="lte-create-session-sr"></a>
### 6.4.9 LTE-009 · Taux de succès Create Session

- **Définition :** Response acceptée / Request (S11)
- **Calcul :** Numérateur : Create Session Response acceptées ; dénominateur : Create Session Request. État : **calculé**, code `LTE_CREATE_SESSION_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Cause 16 à 63 acceptée ; réponses appariées dans l'ordre ; seules les sessions qui portent S11 sont vues.
- **Référence 3GPP :** TS 32.425 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:143`*

<a id="lte-auth-sr"></a>
### 6.4.10 LTE-010 · Taux de succès authentification

- **Définition :** Authentication Response / Request.
- **Calcul :** Numérateur : Authentication Response ; dénominateur : Authentication Request. État : **calculé**, code `LTE_AUTH_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** aucune connue.
- **Référence 3GPP :** TS 32.425 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:144`*

<a id="lte-attach-t"></a>
### 6.4.11 LTE-011 · Temps d'Attach

- **Définition :** Attach Request → Attach Complete (ms)
- **Calcul :** Numérateur : Σ (Attach Complete − Attach Request) ; dénominateur : Attach réussis. État : **calculé**, code `LTE_ATTACH_T`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Attach Request → S1AP InitialContextSetupResponse (l'Attach Complete part chiffré)
- **Référence 3GPP :** TS 32.425 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:145`*

<a id="lte-ue-ctx-release-by-cause"></a>
### 6.4.12 LTE-012 · Libérations par cause

- **Définition :** Libérations contexte UE S1AP par classe et cause.
- **Calcul :** E-RAB libérés par (classe, cause) (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `LTE_UE_CTX_RELEASE_BY_CAUSE`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues.
- **Référence 3GPP :** TS 36.413 §9.2.1.3 ; TS 24.301

*Source : `kpi_catalog.rs:146`*

<a id="lte-data-drop-rate"></a>
### 6.4.13 LTE-013 · Data Drop Rate LTE

- **Définition :** E-RAB par défaut (data) libérés en classe anormale / (normales + anormales)
- **Calcul :** Numérateur : E-RAB libérés en classe anormale (radio + réseau) ; dénominateur : E-RAB libérés en classe normale ou anormale. État : **calculé**, code `LTE_DATA_DROP_RATE`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Tous les E-RAB : le QCI publié sert l'exclusion IMS de GLB_DATA_DROP_RATE ; E-RAB par défaut non distingué ; même calcul que LTE_ERAB_DR.
- **Référence 3GPP :** TS 32.425 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:147`*

<a id="lte-x2-ho-prep-sr"></a>
### 6.4.14 LTE-014 · Taux de préparation handover X2

- **Définition :** HandoverRequestAcknowledge / HandoverRequest X2AP fermés
- **Calcul :** Numérateur : HandoverRequest X2AP fermés par un HandoverRequestAcknowledge ; dénominateur : HandoverRequest X2AP fermés (Acknowledge ou HandoverPreparationFailure). État : **calculé**, code `LTE_X2_HO_PREP_SR`.
- **Exemple :** une préparation acceptée et une refusée donnent 0,5, soit 50 %.
- **Limites :** vu sur X2-C dans la session LTE de l'UE (rattachement par le `mME-UE-S1AP-ID` du HandoverRequest, puis la paire Old/New eNB UE X2AP ID) ; une requête sans réponse reste en attente, hors du taux.
- **Référence 3GPP :** TS 36.423 V17.4.0 §8.2.1

*Source : `kpi_catalog.rs:149`*

<a id="lte-endc-sgnb-add-sr"></a>
### 6.4.15 LTE-015 · Taux de succès d'ajout du SgNB (EN-DC)

- **Définition :** SgNBAdditionRequestAcknowledge / SgNBAdditionRequest fermés
- **Calcul :** Numérateur : SgNBAdditionRequest X2AP fermés par un Acknowledge ; dénominateur : SgNBAdditionRequest fermés (Acknowledge ou Reject). État : **calculé**, code `LTE_ENDC_SGNB_ADD_SR`.
- **Exemple :** un ajout accepté et un refusé donnent 0,5, soit 50 %.
- **Limites :** ajout en PDCP au SgNB rattaché à la session LTE par le TEID S1-U montant (IE 205) ; en PDCP au MeNB (aucune clé S1), ou avec un TEID qu'aucun contexte LTE unique ne porte (raison `sgnb_addition_without_unique_context`, 2.67.14), compté par le registre hors session.
- **Référence 3GPP :** TS 36.423 V17.4.0 §8.7.4

*Source : `kpi_catalog.rs:151`*

## 6.5 NR — NR

| KPI | Nom | État |
|---|---|---|
| [NR-001](#nr-total-sessions) | Sessions NR totales | calculé |
| [NR-002](#nr-reg-initial-sr) | Taux de succès Registration initiale | calculé |
| [NR-003](#nr-reg-all-sr) | Taux de succès Registration (tous types) | calculé |
| [NR-004](#nr-pdu-setup-sr) | Taux de succès établissement PDU | calculé |
| [NR-005](#nr-service-req-sr) | Taux de succès Service Request | calculé |
| [NR-006](#nr-ics-sr) | Taux de succès Initial Context Setup | calculé |
| [NR-007](#nr-pdu-dr) | Taux de coupure session PDU | calculé |
| [NR-008](#nr-pfcp-est-sr) | Taux de succès PFCP Establishment | calculé |
| [NR-009](#nr-pfcp-mod-sr) | Taux de succès PFCP Modification | calculé |
| [NR-010](#nr-ho-sr) | Taux de succès handover | calculé |
| [NR-011](#nr-eps-fallback-rate) | Taux de repli EPS | calculé |
| [NR-012](#nr-reg-t) | Temps de Registration | calculé |
| [NR-013](#nr-pdu-setup-t) | Temps d'établissement PDU | calculé |
| [NR-014](#nr-sbi-sr) | Taux de succès SBI | non décodé |
| [NR-015](#nr-ue-ctx-release-by-cause) | Libérations par cause | calculé |
| [NR-016](#nr-data-drop-rate) | Data Drop Rate NR | calculé |
| [NR-017](#nr-pdu-mod-sr) | Taux de succès modification PDU | calculé |
| [NR-018](#nr-pdu-mod-ind-sr) | Taux de succès modification PDU demandée par le NG-RAN | calculé |
| [NR-019](#nr-paging-response-rate) | Taux de réponse au paging | calculé |
| [NR-020](#nr-ue-ctx-mod-sr) | Taux de succès UE Context Modification | calculé |
| [NR-021](#nr-ue-ctx-suspend-sr) | Taux de succès UE Context Suspend | calculé |
| [NR-022](#nr-ue-ctx-resume-sr) | Taux de succès UE Context Resume | calculé |
| [NR-023](#nr-ho-t) | Temps de handover NR | calculé |
| [NR-024](#nr-err-ind) | Error Indication NGAP | calculé |
| [NR-025](#nr-nas-ndlv-rate) | Taux de non-remise NAS | calculé |
| [NR-026](#nr-srat-vol-ul) | Volume montant du RAT secondaire | calculé |
| [NR-027](#nr-srat-vol-dl) | Volume descendant du RAT secondaire | calculé |
| [NR-028](#nr-xn-ho-prep-sr) | Taux de préparation handover Xn | calculé |

<a id="nr-total-sessions"></a>
### 6.5.1 NR-001 · Sessions NR totales

- **Définition :** Nombre de sessions 5G SA.
- **Calcul :** Sessions portant l'interface N2 (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `NR_TOTAL_SESSIONS`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Session NR = session portant l'interface N2.
- **Référence 3GPP :** TS 28.552 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:154`*

<a id="nr-reg-initial-sr"></a>
### 6.5.2 NR-002 · Taux de succès Registration initiale

- **Définition :** Registration Accept / Request (initial)
- **Calcul :** Numérateur : Registration Request initiales fermées en succès ; dénominateur : Registration Request initiales fermées. État : **calculé**, code `NR_REG_INITIAL_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Succès lu sur l'InitialContextSetupResponse en clair quand l'Accept NAS est chiffré.
- **Référence 3GPP :** TS 28.552 §5.2.2.1 RM.RegInitReq / RM.RegInitSucc

*Source : `kpi_catalog.rs:155`*

<a id="nr-reg-all-sr"></a>
### 6.5.3 NR-003 · Taux de succès Registration (tous types)

- **Définition :** Registration Accept / Request.
- **Calcul :** Numérateur : Registration Request fermées en succès ; dénominateur : Registration Request fermées. État : **calculé**, code `NR_REG_ALL_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Succès lu sur l'InitialContextSetupResponse en clair quand l'Accept NAS est chiffré.
- **Référence 3GPP :** TS 28.552 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:156`*

<a id="nr-pdu-setup-sr"></a>
### 6.5.4 NR-004 · Taux de succès établissement PDU

- **Définition :** PDU Session Establishment Accept / Request, y compris via ICS.
- **Calcul :** Numérateur : PDU sessions établies (IE 75 / 72) ; dénominateur : PDU sessions établies ou refusées (IE 58 / 55). État : **calculé**, code `NR_PDU_SETUP_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** aucune connue.
- **Référence 3GPP :** TS 28.552 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:157`*

<a id="nr-service-req-sr"></a>
### 6.5.5 NR-005 · Taux de succès Service Request

- **Définition :** Service Accept / Service Request.
- **Calcul :** Numérateur : Service Request fermées en succès ; dénominateur : Service Request fermées. État : **calculé**, code `NR_SERVICE_REQ_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Succès lu sur l'InitialContextSetupResponse en clair quand l'Accept NAS est chiffré.
- **Référence 3GPP :** TS 28.552 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:158`*

<a id="nr-ics-sr"></a>
### 6.5.6 NR-006 · Taux de succès Initial Context Setup

- **Définition :** ICS Response / ICS Request.
- **Calcul :** Numérateur : NGAP InitialContextSetupResponse ; dénominateur : NGAP InitialContextSetupRequest fermées. État : **calculé**, code `NR_ICS_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** aucune connue.
- **Référence 3GPP :** TS 28.552 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:159`*

<a id="nr-pdu-dr"></a>
### 6.5.7 NR-007 · Taux de coupure session PDU

- **Définition :** Libérations AN anormales / toutes libérations AN.
- **Calcul :** Numérateur : libérations anormales de ressources PDU (AN) ; dénominateur : toutes les libérations de ressources PDU (AN, dont inactivité). État : **calculé**, code `NR_PDU_DR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Définition par classe de libération (anormales / normales + anormales, mobilité exclue) ; PDU sessions IMS comprises.
- **Référence 3GPP :** TS 28.552 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:160`*

<a id="nr-pfcp-est-sr"></a>
### 6.5.8 NR-008 · Taux de succès PFCP Establishment

- **Définition :** Response acceptée / Request (N4)
- **Calcul :** Numérateur : PFCP Session Establishment Response acceptées (cause 1 à 63) ; dénominateur : PFCP Session Establishment Request fermées. État : **calculé**, code `NR_PFCP_EST_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Réponses appariées dans l'ordre des requêtes de la session, sans numéro de séquence.
- **Référence 3GPP :** TS 29.244 §8.2.1

*Source : `kpi_catalog.rs:161`*

<a id="nr-pfcp-mod-sr"></a>
### 6.5.9 NR-009 · Taux de succès PFCP Modification

- **Définition :** Response acceptée / Request (N4)
- **Calcul :** Numérateur : PFCP Session Modification Response acceptées (cause 1 à 63) ; dénominateur : PFCP Session Modification Request fermées. État : **calculé**, code `NR_PFCP_MOD_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Réponses appariées dans l'ordre des requêtes de la session, sans numéro de séquence.
- **Référence 3GPP :** TS 29.244 §8.2.1

*Source : `kpi_catalog.rs:162`*

<a id="nr-ho-sr"></a>
### 6.5.10 NR-010 · Taux de succès handover

- **Définition :** Notify / Required (N2 + Xn)
- **Calcul :** Numérateur : Handover Notify ; dénominateur : Handover Required. État : **calculé**, code `NR_HO_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** N2 et Xn ; events antérieurs non comptés ; lab mono-cellule : null sans tentative.
- **Référence 3GPP :** TS 28.552 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:163`*

<a id="nr-eps-fallback-rate"></a>
### 6.5.11 NR-011 · Taux de repli EPS

- **Définition :** Repli EPS voix / appels initiés sur NR.
- **Calcul :** Numérateur : replis EPS voix ; dénominateur : appels initiés sur NR. État : **calculé**, code `NR_EPS_FALLBACK_RATE`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Cause NGAP de premier niveau radioNetwork 36 dans les 30 s d'un INVITE de la session N2.
- **Référence 3GPP :** TS 28.552 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:164`*

<a id="nr-reg-t"></a>
### 6.5.12 NR-012 · Temps de Registration

- **Définition :** Registration Request → Accept (ms)
- **Calcul :** Numérateur : Σ (succès − Registration Request) ; dénominateur : Registration réussies. État : **calculé**, code `NR_REG_T`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Succès = Registration Accept, ou InitialContextSetupResponse quand l'Accept est chiffré.
- **Référence 3GPP :** TS 28.552 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:165`*

<a id="nr-pdu-setup-t"></a>
### 6.5.13 NR-013 · Temps d'établissement PDU

- **Définition :** PDU Request → Accept (ms)
- **Calcul :** Numérateur : Σ (établissement − demande) ; dénominateur : PDU sessions établies. État : **calculé**, code `NR_PDU_SETUP_T`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** aucune connue.
- **Référence 3GPP :** TS 28.552 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:166`*

<a id="nr-sbi-sr"></a>
### 6.5.14 NR-014 · Taux de succès SBI

- **Définition :** Réponses 2xx / requêtes, par NF.
- **Calcul :** Numérateur : réponses 2xx ; dénominateur : requêtes. État : **non décodé**.
- **Exemple :** La valeur reste `null` tant que le KPI n'est pas calculé.
- **Limites :** HTTP/2 SBI non apparié requête / réponse dans les sessions. Voir [10. Limites connues](limites.md#kpi-non-calcules).
- **Référence 3GPP :** TS 28.552 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:167`*

<a id="nr-ue-ctx-release-by-cause"></a>
### 6.5.15 NR-015 · Libérations par cause

- **Définition :** Libérations contexte UE NGAP par classe et cause.
- **Calcul :** Bearers libérés par (classe, cause) (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `NR_UE_CTX_RELEASE_BY_CAUSE`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues.
- **Référence 3GPP :** TS 38.413 §9.3.1.2 ; TS 24.501

*Source : `kpi_catalog.rs:168`*

<a id="nr-data-drop-rate"></a>
### 6.5.16 NR-016 · Data Drop Rate NR

- **Définition :** Sessions PDU (data, hors IMS) libérées en classe anormale / (normales + anormales)
- **Calcul :** Numérateur : PDU sessions libérées en classe anormale (radio + réseau) ; dénominateur : PDU sessions libérées en classe normale ou anormale. État : **calculé**, code `NR_DATA_DROP_RATE`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** PDU session IMS = un flux QoS demandé en 5QI 1, 2 ou 5 (IE 74 ou 71), exclue ; une Release Command retire un ID établi arbitraire.
- **Référence 3GPP :** TS 28.552 (§ à confirmer au texte)

*Source : `kpi_catalog.rs:169`*

<a id="nr-pdu-mod-sr"></a>
### 6.5.17 NR-017 · Taux de succès modification PDU

- **Définition :** PDU Session Resource Modify Response : sessions modifiées / demandées (initiée par l'AMF)
- **Calcul :** Numérateur : PDU sessions modifiées (IE 65) ; dénominateur : PDU sessions demandées en modification et réglées (IE 64). État : **calculé**, code `NR_PDU_MOD_SR`.
- **Exemple :** 9 sessions modifiées sur 10 demandées donnent 0,9, soit 90 %.
- **Limites :** une PDU absente de la Response (ni IE 65 ni IE 54) compte en échec ; le contenu des transfers n'est pas lu.
- **Référence 3GPP :** TS 38.413 V17.4.0 §8.2.3

*Source : `kpi_catalog.rs:170`*

<a id="nr-pdu-mod-ind-sr"></a>
### 6.5.18 NR-018 · Taux de succès modification PDU demandée par le NG-RAN

- **Définition :** PDU Session Resource Modify Confirm : sessions confirmées / demandées par la Modify Indication
- **Calcul :** Numérateur : PDU sessions confirmées (IE 62) ; dénominateur : PDU sessions demandées par le NG-RAN et réglées (IE 63). État : **calculé**, code `NR_PDU_MOD_IND_SR`.
- **Exemple :** 1 session confirmée sur 1 demandée donne 1, soit 100 %.
- **Limites :** une PDU absente du Confirm (ni IE 62 ni IE 131) compte en échec.
- **Référence 3GPP :** TS 38.413 V17.4.0 §8.2.5

*Source : `kpi_catalog.rs:171`*

<a id="nr-paging-response-rate"></a>
### 6.5.19 NR-019 · Taux de réponse au paging

- **Définition :** Paging suivis d'une réponse de l'UE / Paging
- **Calcul :** Numérateur : Paging suivis d'un InitialUEMessage du même 5G-S-TMSI ; dénominateur : Paging NGAP (sessions et registre hors session). État : **calculé**, code `NR_PAGING_RESPONSE_RATE`.
- **Exemple :** 9 Paging suivis d'une réponse sur 10 donnent 0,9, soit 90 %.
- **Limites :** la réponse est cherchée en ordre de capture, avant le Paging suivant du même 5G-S-TMSI, sans horloge (pas de T3513) ; un Paging sans réponse n'est dans aucune session : il vient du registre hors session de la génération, borné à 100 000 tentatives. Le 5G-S-TMSI n'est lu que sous forme de jeton pseudonymisé.
- **Référence 3GPP :** TS 38.413 V17.4.0 §8.5.1

*Source : `kpi_catalog.rs:173`*

<a id="nr-ue-ctx-mod-sr"></a>
### 6.5.20 NR-020 · Taux de succès UE Context Modification

- **Définition :** UEContextModificationResponse / UEContextModificationRequest fermées
- **Calcul :** Numérateur : UEContextModificationRequest fermées en succès (UEContextModificationResponse) ; dénominateur : UEContextModificationRequest fermées (UEContextModificationResponse ou UEContextModificationFailure). État : **calculé**, code `NR_UE_CTX_MOD_SR`.
- **Exemple :** 9 succès sur 10 requêtes fermées donnent 0,9, soit 90 %.
- **Limites :** une requête sans réponse dans la session reste en attente, hors du taux.
- **Référence 3GPP :** TS 38.413 V17.4.0 §8.3.4

*Source : `kpi_catalog.rs:175`*

<a id="nr-ue-ctx-suspend-sr"></a>
### 6.5.21 NR-021 · Taux de succès UE Context Suspend

- **Définition :** UEContextSuspendResponse / UEContextSuspendRequest fermées
- **Calcul :** Numérateur : UEContextSuspendRequest fermées en succès (UEContextSuspendResponse) ; dénominateur : UEContextSuspendRequest fermées (UEContextSuspendResponse ou UEContextSuspendFailure). État : **calculé**, code `NR_UE_CTX_SUSPEND_SR`.
- **Exemple :** 9 succès sur 10 requêtes fermées donnent 0,9, soit 90 %.
- **Limites :** une requête sans réponse dans la session reste en attente, hors du taux.
- **Référence 3GPP :** TS 38.413 V17.4.0 §8.3.7

*Source : `kpi_catalog.rs:176`*

<a id="nr-ue-ctx-resume-sr"></a>
### 6.5.22 NR-022 · Taux de succès UE Context Resume

- **Définition :** UEContextResumeResponse / UEContextResumeRequest fermées
- **Calcul :** Numérateur : UEContextResumeRequest fermées en succès (UEContextResumeResponse) ; dénominateur : UEContextResumeRequest fermées (UEContextResumeResponse ou UEContextResumeFailure). État : **calculé**, code `NR_UE_CTX_RESUME_SR`.
- **Exemple :** 9 succès sur 10 requêtes fermées donnent 0,9, soit 90 %.
- **Limites :** une requête sans réponse dans la session reste en attente, hors du taux.
- **Référence 3GPP :** TS 38.413 V17.4.0 §8.3.6

*Source : `kpi_catalog.rs:177`*

<a id="nr-ho-t"></a>
### 6.5.23 NR-023 · Temps de handover NR

- **Définition :** HandoverRequired (ou PathSwitchRequest) → HandoverNotify (ou Acknowledge), ms
- **Calcul :** moyenne de (fin − début) des handovers NR réussis, en ms. État : **calculé**, code `NR_HO_T`.
- **Exemple :** deux handovers de 50 et 60 ms donnent 55 ms.
- **Limites :** handovers réussis seulement ; N2 : Required → Notify ; Xn : PathSwitchRequest → Acknowledge.
- **Référence 3GPP :** TS 38.413 V17.4.0 §8.4

*Source : `kpi_catalog.rs:179`*

<a id="nr-err-ind"></a>
### 6.5.24 NR-024 · Error Indication NGAP

- **Définition :** Error Indication par tranche, par côté émetteur et par session.
- **Calcul :** chaque Error Indication de l'index à son instant ; la valeur est leur nombre, avec `from_ran`, `from_amf`, `unknown_side` et `sessions` (sessions qui en portent dans la tranche). État : **calculé**, code `NR_ERR_IND`.
- **Exemple :** deux UE, une Error Indication du gNB chacun : 2, dont 2 `from_ran`, sur 2 sessions.
- **Limites :** côté lu sur le sens publié de l'event ; une Error Indication sans identifiant d'UE n'est dans aucune session.
- **Référence 3GPP :** TS 38.413 V17.4.0 §8.7.5

*Source : `kpi_catalog.rs:181`*

<a id="nr-nas-ndlv-rate"></a>
### 6.5.25 NR-025 · Taux de non-remise NAS

- **Définition :** NASNonDeliveryIndication / DownlinkNASTransport
- **Calcul :** les deux messages rangés à leur instant ; `null` sans DownlinkNASTransport. État : **calculé**, code `NR_NAS_NDLV_RATE`.
- **Exemple :** 4 DownlinkNASTransport et 2 NASNonDeliveryIndication donnent 0,5.
- **Limites :** dénominateur : les seuls DownlinkNASTransport, pas les NAS portés par d'autres messages NGAP.
- **Référence 3GPP :** TS 38.413 V17.4.0 §8.6.2, §8.6.3

*Source : `kpi_catalog.rs:182`*

<a id="nr-srat-vol-ul"></a>
### 6.5.26 NR-026 · Volume montant du RAT secondaire

- **Définition :** octets montants déclarés par les Secondary RAT Data Usage Report, par RAT (EN-DC, NR-DC).
- **Calcul :** pour chaque élément de l'IE 142, somme des `usageCountUL` des périodes du rapport de session PDU, à l'instant du rapport ; total et `by_rat`. État : **calculé**, code `NR_SRAT_VOL_UL`.
- **Exemple :** deux périodes de 1 000 000 et 234 567 octets donnent 1 234 567.
- **Limites :** rangé à l'instant du rapport, pas aux périodes ; rapports par flux QoS non additionnés.
- **Référence 3GPP :** TS 38.413 V17.4.0 §8.2.5, §9.3.1.115

*Source : `kpi_catalog.rs:183`*

<a id="nr-srat-vol-dl"></a>
### 6.5.27 NR-027 · Volume descendant du RAT secondaire

- **Définition :** octets descendants déclarés par les Secondary RAT Data Usage Report, par RAT (EN-DC, NR-DC).
- **Calcul :** comme NR-026, avec `usageCountDL`. État : **calculé**, code `NR_SRAT_VOL_DL`.
- **Exemple :** deux périodes de 4 000 000 000 et 5 876 543 210 octets donnent 9 876 543 210.
- **Limites :** comme NR-026.
- **Référence 3GPP :** TS 38.413 V17.4.0 §8.2.5, §9.3.1.115

*Source : `kpi_catalog.rs:184`*

<a id="nr-xn-ho-prep-sr"></a>
### 6.5.28 NR-028 · Taux de préparation handover Xn

- **Définition :** HandoverRequestAcknowledge / HandoverRequest XnAP fermés
- **Calcul :** Numérateur : HandoverRequest XnAP fermés par un HandoverRequestAcknowledge ; dénominateur : HandoverRequest XnAP fermés (Acknowledge ou HandoverPreparationFailure). État : **calculé**, code `NR_XN_HO_PREP_SR`.
- **Exemple :** une préparation acceptée et une refusée donnent 0,5, soit 50 %.
- **Limites :** vu sur Xn-C dans la session 5G de l'UE (rattachement par le `ng-c-UE-reference` du HandoverRequest, puis la paire d'ID XnAP) ; une requête sans réponse reste en attente, hors du taux.
- **Référence 3GPP :** TS 38.423 V17.4.0 §8.2.1

*Source : `kpi_catalog.rs:190`*

## 6.6 VOX — Voix & IMS

| KPI | Nom | État |
|---|---|---|
| [VOX-001](#vox-total-calls) | Appels totaux | calculé |
| [VOX-002](#vox-call-setup-sr) | Call Setup SR (global) | calculé |
| [VOX-003](#vox-call-dr) | Taux de coupure d'appel (global) | calculé |
| [VOX-004](#vox-pdd-t) | Délai de sonnerie | calculé |
| [VOX-005](#vox-call-setup-t) | Temps d'établissement d'appel | calculé |
| [VOX-006](#vox-ims-reg-sr) | Taux d'enregistrement IMS | calculé |
| [VOX-007](#vox-rtp-loss) | Perte RTP | non décodé |
| [VOX-008](#vox-rtp-jitter) | Gigue RTP | non décodé |
| [VOX-009](#vox-mos-est) | MOS estimé | non décodé |
| [VOX-010](#vox-call-duration-avg) | Durée moyenne d'appel | calculé |
| [VOX-011](#volte-call-setup-sr) | VoLTE Call Setup SR | calculé |
| [VOX-012](#vonr-call-setup-sr) | VoNR Call Setup SR | calculé |
| [VOX-013](#volte-drop-rate) | VoLTE Drop Rate | calculé |
| [VOX-014](#vonr-drop-rate) | VoNR Drop Rate | calculé |

<a id="vox-total-calls"></a>
### 6.6.1 VOX-001 · Appels totaux

- **Définition :** Nombre d'INVITE initiaux.
- **Calcul :** INVITE (Call-ID + CSeq) hors défi 401 / 407 et abandon 487 (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `VOX_TOTAL_CALLS`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Un INVITE défié (401 / 407) ne compte pas, son INVITE ré-émis compte ; un INVITE abandonné (487) ne compte pas.
- **Référence 3GPP :** RFC 3261

*Source : `kpi_catalog.rs:176`*

<a id="vox-call-setup-sr"></a>
### 6.6.2 VOX-002 · Call Setup SR (global)

- **Définition :** INVITE suivis d'un 200 OK / INVITE initiaux (hors CANCEL appelant, 486 occupé, 480/487 non-réponse comptés à part)
- **Calcul :** Numérateur : INVITE fermés par 2xx ; dénominateur : INVITE fermés par 2xx, 3xx ou 4xx-6xx. État : **calculé**, code `VOX_CALL_SETUP_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** 401, 407 et 487 exclus ; 486 (occupé) et 480 (sans réponse) hors du dénominateur, servis à part dans busy et no_answer.
- **Référence 3GPP :** RFC 3261

*Source : `kpi_catalog.rs:177`*

<a id="vox-call-dr"></a>
### 6.6.3 VOX-003 · Taux de coupure d'appel (global)

- **Définition :** Fins anormales / appels établis.
- **Calcul :** Numérateur : fins anormales ; dénominateur : appels établis. État : **calculé**, code `VOX_CALL_DR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Fin anormale = BYE avec Reason Q.850 38, 41 ou 102 ; BYE sans Reason = normale ; coupure RTP et libération anormale du bearer voix non lues.
- **Référence 3GPP :** RFC 3261

*Source : `kpi_catalog.rs:178`*

<a id="vox-pdd-t"></a>
### 6.6.4 VOX-004 · Délai de sonnerie

- **Définition :** INVITE → 180 Ringing (ms)
- **Calcul :** Numérateur : Σ (180 − INVITE) ; dénominateur : appels avec 180. État : **calculé**, code `VOX_PDD_T`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** 180 Ringing seul ; un 183 Session Progress n'est pas compté.
- **Référence 3GPP :** RFC 3261

*Source : `kpi_catalog.rs:179`*

<a id="vox-call-setup-t"></a>
### 6.6.5 VOX-005 · Temps d'établissement d'appel

- **Définition :** INVITE → 200 OK (ms)
- **Calcul :** Numérateur : Σ (2xx − INVITE) ; dénominateur : appels établis. État : **calculé**, code `VOX_CALL_SETUP_T`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** aucune connue.
- **Référence 3GPP :** RFC 3261

*Source : `kpi_catalog.rs:180`*

<a id="vox-ims-reg-sr"></a>
### 6.6.6 VOX-006 · Taux d'enregistrement IMS

- **Définition :** REGISTER 200 / REGISTER.
- **Calcul :** Numérateur : REGISTER fermés par 2xx ; dénominateur : REGISTER fermés par une réponse finale (défi 401 / 407 exclu). État : **calculé**, code `VOX_IMS_REG_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Le défi 401 / 407 sort du dénominateur : le REGISTER ré-émis porte la tentative.
- **Référence 3GPP :** RFC 3261 §10

*Source : `kpi_catalog.rs:181`*

<a id="vox-rtp-loss"></a>
### 6.6.7 VOX-007 · Perte RTP

- **Définition :** Paquets perdus / attendus (%)
- **Calcul :** Numérateur : paquets RTP perdus ; dénominateur : paquets RTP attendus. État : **non décodé**.
- **Exemple :** La valeur reste `null` tant que le KPI n'est pas calculé.
- **Limites :** Perte et gigue RTP non décodées. Voir [10. Limites connues](limites.md#kpi-non-calcules).
- **Référence 3GPP :** RFC 3550

*Source : `kpi_catalog.rs:182`*

<a id="vox-rtp-jitter"></a>
### 6.6.8 VOX-008 · Gigue RTP

- **Définition :** Gigue moyenne (ms)
- **Calcul :** Gigue (compte, durée ou répartition, sans dénominateur). État : **non décodé**.
- **Exemple :** La valeur reste `null` tant que le KPI n'est pas calculé.
- **Limites :** Perte et gigue RTP non décodées. Voir [10. Limites connues](limites.md#kpi-non-calcules).
- **Référence 3GPP :** RFC 3550

*Source : `kpi_catalog.rs:183`*

<a id="vox-mos-est"></a>
### 6.6.9 VOX-009 · MOS estimé

- **Définition :** MOS à partir de perte et gigue.
- **Calcul :** MOS estimé (compte, durée ou répartition, sans dénominateur). État : **non décodé**.
- **Exemple :** La valeur reste `null` tant que le KPI n'est pas calculé.
- **Limites :** Perte et gigue RTP non décodées. Voir [10. Limites connues](limites.md#kpi-non-calcules).
- **Référence 3GPP :** ITU-T G.107

*Source : `kpi_catalog.rs:184`*

<a id="vox-call-duration-avg"></a>
### 6.6.10 VOX-010 · Durée moyenne d'appel

- **Définition :** 200 OK → BYE (s)
- **Calcul :** Numérateur : Σ (BYE − 200 OK) ; dénominateur : appels établis terminés. État : **calculé**, code `VOX_CALL_DURATION_AVG`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Appels établis terminés par un BYE de même Call-ID, rangés à leur INVITE.
- **Référence 3GPP :** RFC 3261

*Source : `kpi_catalog.rs:185`*

<a id="volte-call-setup-sr"></a>
### 6.6.11 VOX-011 · VoLTE Call Setup SR

- **Définition :** Même formule que VOX-002, appels dont le côté accès est LTE (S1/EPS)
- **Calcul :** Numérateur : INVITE VoLTE fermés par 2xx ; dénominateur : INVITE VoLTE fermés. État : **calculé**, code `VOLTE_CALL_SETUP_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Accès LTE = la session porte S1-MME sans N2 ; 486 et 480 à part.
- **Référence 3GPP :** RFC 3261

*Source : `kpi_catalog.rs:186`*

<a id="vonr-call-setup-sr"></a>
### 6.6.12 VOX-012 · VoNR Call Setup SR

- **Définition :** Même formule que VOX-002, appels dont le côté accès est NR (N2/5GS)
- **Calcul :** Numérateur : INVITE VoNR fermés par 2xx ; dénominateur : INVITE VoNR fermés. État : **calculé**, code `VONR_CALL_SETUP_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Accès NR = la session porte N2 sans S1-MME ; 486 et 480 à part.
- **Référence 3GPP :** RFC 3261

*Source : `kpi_catalog.rs:187`*

<a id="volte-drop-rate"></a>
### 6.6.13 VOX-013 · VoLTE Drop Rate

- **Définition :** Appels VoLTE établis terminés en classe anormale (BYE après coupure RTP, 408, 5xx, Q.850 38/41/102, ou libération E-RAB QCI 1 anormale) / appels VoLTE établis.
- **Calcul :** Numérateur : appels VoLTE terminés en classe anormale ; dénominateur : appels VoLTE établis. État : **calculé**, code `VOLTE_DROP_RATE`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Accès LTE = la session porte S1-MME sans N2 ; fin anormale = Reason Q.850 38, 41 ou 102 ; RTP, 408 / 5xx en cours d'appel et E-RAB QCI 1 non lus.
- **Référence 3GPP :** RFC 3261 ; Q.850

*Source : `kpi_catalog.rs:188`*

<a id="vonr-drop-rate"></a>
### 6.6.14 VOX-014 · VoNR Drop Rate

- **Définition :** Appels VoNR établis terminés en classe anormale (mêmes critères SIP, ou libération QoS flow 5QI 1 anormale) / appels VoNR établis.
- **Calcul :** Numérateur : appels VoNR terminés en classe anormale ; dénominateur : appels VoNR établis. État : **calculé**, code `VONR_DROP_RATE`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Accès NR = la session porte N2 sans S1-MME ; fin anormale = Reason Q.850 38, 41 ou 102 ; RTP, 408 / 5xx en cours d'appel et QoS flow 5QI 1 non lus.
- **Référence 3GPP :** RFC 3261 ; Q.850

*Source : `kpi_catalog.rs:189`*

## 6.7 APP — Services & Usages

| KPI | Nom | État |
|---|---|---|
| [APP-001](#app-video-streaming) | Streaming vidéo | calculé |
| [APP-002](#app-ott-voice-video) | Voix/visio OTT | calculé |
| [APP-003](#app-messaging) | Messagerie | calculé |
| [APP-004](#app-social) | Réseaux sociaux | calculé |
| [APP-005](#app-web) | Web / navigation | calculé |
| [APP-006](#app-download-cloud) | Téléchargement / cloud | calculé |
| [APP-007](#app-gaming) | Jeux | calculé |
| [APP-008](#app-vpn) | VPN / tunnel | calculé |
| [APP-009](#app-infra) | Infrastructure | calculé |
| [APP-010](#app-unclassified) | Non classé | calculé |

<a id="app-video-streaming"></a>
### 6.7.1 APP-001 · Streaming vidéo

- **Définition :** CDN vidéo, DASH/HLS.
- **Calcul :** _VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `APP_VIDEO_STREAMING`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Catégorie lue dans le SNI TLS ou la requête DNS (table versionnée d'oiran-decode)
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:196`*

<a id="app-ott-voice-video"></a>
### 6.7.2 APP-002 · Voix/visio OTT

- **Définition :** WebRTC, SRTP.
- **Calcul :** _VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `APP_OTT_VOICE_VIDEO`.
- **Exemple :** un appel par STUN puis SRTP sur le même port UE compte comme un flux voix et visio.
- **Limites :** catégorie VoiceVideo : nom du serveur (TLS ou QUIC) des domaines de la table, STUN puis SRTP du même port UE, ou port 3478. Voir [7. Classification](classification.md#limites).
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:197`*

<a id="app-messaging"></a>
### 6.7.3 APP-003 · Messagerie

- **Définition :** Messagerie, push.
- **Calcul :** _VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `APP_MESSAGING`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Catégorie lue dans le SNI TLS ou la requête DNS (table versionnée d'oiran-decode)
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:198`*

<a id="app-social"></a>
### 6.7.4 APP-004 · Réseaux sociaux

- **Définition :** Domaines sociaux (catégorie)
- **Calcul :** _VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `APP_SOCIAL`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Catégorie lue dans le SNI TLS ou la requête DNS (table versionnée d'oiran-decode)
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:199`*

<a id="app-web"></a>
### 6.7.5 APP-005 · Web / navigation

- **Définition :** HTTPS générique.
- **Calcul :** _VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `APP_WEB`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** SNI « Web », SNI hors table (HTTPS générique) et HTTP en clair (TCP 80, 8080)
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:200`*

<a id="app-download-cloud"></a>
### 6.7.6 APP-006 · Téléchargement / cloud

- **Définition :** Stockage, mises à jour.
- **Calcul :** _VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `APP_DOWNLOAD_CLOUD`.
- **Exemple :** une mise à jour du système téléchargée depuis un domaine de mises à jour compte ici.
- **Limites :** catégorie Download : magasins, mises à jour et stockage de la table, par le nom du serveur ou l'adresse apprise par DNS. Voir [7. Classification](classification.md#limites).
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:201`*

<a id="app-gaming"></a>
### 6.7.7 APP-007 · Jeux

- **Définition :** UDP petits paquets réguliers.
- **Calcul :** _VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `APP_GAMING`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Catégorie lue dans le SNI TLS ou la requête DNS (table versionnée d'oiran-decode) ; pas d'heuristique « petits paquets UDP »
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:202`*

<a id="app-vpn"></a>
### 6.7.8 APP-008 · VPN / tunnel

- **Définition :** IPsec, WireGuard, OpenVPN.
- **Calcul :** _VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `APP_VPN`.
- **Exemple :** un tunnel WireGuard reconnu à sa poignée de main compte ici.
- **Limites :** IKE (UDP 500, 4500) et OpenVPN (1194) par le port ; WireGuard par sa poignée de main ou le port 51820. ESP n'est pas suivi. Voir [7. Classification](classification.md#limites).
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:203`*

<a id="app-infra"></a>
### 6.7.9 APP-009 · Infrastructure

- **Définition :** DNS, NTP.
- **Calcul :** _VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `APP_INFRA`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** DNS (53), NTP (123) et domaines « System »
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:204`*

<a id="app-unclassified"></a>
### 6.7.10 APP-010 · Non classé

- **Définition :** Chiffré sans SNI lisible.
- **Calcul :** _VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `APP_UNCLASSIFIED`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** TLS ou QUIC sans SNI lisible, ports hors heuristique.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:205`*

## 6.8 TRP — Qualité de transport

| KPI | Nom | État |
|---|---|---|
| [TRP-001](#trp-protocol-share) | Répartition TCP/UDP/QUIC | calculé |
| [TRP-002](#trp-tcp-rtt-net) | Établissement TCP côté réseau | calculé |
| [TRP-003](#trp-tcp-rtt-ue) | Établissement TCP côté UE | calculé |
| [TRP-004](#trp-tcp-retrans-rate) | Taux de retransmission TCP | calculé |
| [TRP-005](#trp-tcp-ooo-rate) | Taux hors ordre | calculé |
| [TRP-006](#trp-tcp-zero-win) | Fenêtres nulles | calculé |
| [TRP-007](#trp-tcp-rst-rate) | Taux de fermeture par RST | calculé |
| [TRP-008](#trp-tcp-setup-sr) | Taux de succès d'ouverture TCP | calculé |
| [TRP-009](#trp-tls-handshake-t) | Temps de négociation TLS | calculé |
| [TRP-010](#trp-dns-sr) | Taux de succès DNS | calculé |
| [TRP-011](#trp-dns-t) | Temps de réponse DNS | calculé |
| [TRP-012](#trp-user-tput-dl) | Débit utile DL | calculé |
| [TRP-013](#trp-user-tput-ul) | Débit utile UL | calculé |
| [TRP-014](#trp-volume-by-qos) | Volume par QoS | non calculé |

<a id="trp-protocol-share"></a>
### 6.8.1 TRP-001 · Répartition TCP/UDP/QUIC

- **Définition :** Volume par protocole.
- **Calcul :** Numérateur : octets par protocole ; dénominateur : octets. État : **calculé**, code `TRP_PROTOCOL_SHARE`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** QUIC = UDP vers le port 443 ; volume rangé au début du flux N6 ; seuls les flux N6 rattachés à une session sont lus.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:212`*

<a id="trp-tcp-rtt-net"></a>
### 6.8.2 TRP-002 · Établissement TCP côté réseau

- **Définition :** SYN → SYN/ACK (ms)
- **Calcul :** Numérateur : Σ (SYN/ACK − SYN) ; dénominateur : ouvertures. État : **calculé**, code `TRP_TCP_RTT_NET`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Vu de la sonde N6 ; seuls les flux N6 rattachés à une session sont lus.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:213`*

<a id="trp-tcp-rtt-ue"></a>
### 6.8.3 TRP-003 · Établissement TCP côté UE

- **Définition :** SYN/ACK → ACK (ms)
- **Calcul :** Numérateur : Σ (ACK − SYN/ACK) ; dénominateur : ouvertures. État : **calculé**, code `TRP_TCP_RTT_UE`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Vu de la sonde N6 ; seuls les flux N6 rattachés à une session sont lus.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:214`*

<a id="trp-tcp-retrans-rate"></a>
### 6.8.4 TRP-004 · Taux de retransmission TCP

- **Définition :** Retransmis / segments.
- **Calcul :** Numérateur : segments retransmis ; dénominateur : segments. État : **calculé**, code `TRP_TCP_RETRANS_RATE`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Vu de la sonde N6 ; seuls les flux N6 rattachés à une session sont lus.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:215`*

<a id="trp-tcp-ooo-rate"></a>
### 6.8.5 TRP-005 · Taux hors ordre

- **Définition :** Hors ordre / segments.
- **Calcul :** Numérateur : segments hors ordre ; dénominateur : segments. État : **calculé**, code `TRP_TCP_OOO_RATE`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Vu de la sonde N6 ; seuls les flux N6 rattachés à une session sont lus.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:216`*

<a id="trp-tcp-zero-win"></a>
### 6.8.6 TRP-006 · Fenêtres nulles

- **Définition :** Zero window par flux.
- **Calcul :** Numérateur : fenêtres nulles ; dénominateur : flux. État : **calculé**, code `TRP_TCP_ZERO_WIN`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Vu de la sonde N6 ; seuls les flux N6 rattachés à une session sont lus.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:217`*

<a id="trp-tcp-rst-rate"></a>
### 6.8.7 TRP-007 · Taux de fermeture par RST

- **Définition :** Flux fermés par RST / flux.
- **Calcul :** Numérateur : flux fermés par RST ; dénominateur : flux. État : **calculé**, code `TRP_TCP_RST_RATE`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Vu de la sonde N6 ; seuls les flux N6 rattachés à une session sont lus.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:218`*

<a id="trp-tcp-setup-sr"></a>
### 6.8.8 TRP-008 · Taux de succès d'ouverture TCP

- **Définition :** Flux établis / SYN.
- **Calcul :** Numérateur : flux établis ; dénominateur : SYN. État : **calculé**, code `TRP_TCP_SETUP_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Vu de la sonde N6 ; seuls les flux N6 rattachés à une session sont lus.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:219`*

<a id="trp-tls-handshake-t"></a>
### 6.8.9 TRP-009 · Temps de négociation TLS

- **Définition :** ClientHello → fin de négociation (ms)
- **Calcul :** Numérateur : Σ (fin de négociation − ClientHello) ; dénominateur : négociations. État : **calculé**, code `TRP_TLS_HANDSHAKE_T`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Vu de la sonde N6 ; seuls les flux N6 rattachés à une session sont lus.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:220`*

<a id="trp-dns-sr"></a>
### 6.8.10 TRP-010 · Taux de succès DNS

- **Définition :** Réponses sans erreur / requêtes.
- **Calcul :** Numérateur : réponses sans erreur ; dénominateur : requêtes. État : **calculé**, code `TRP_DNS_SR`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Vu de la sonde N6 ; seuls les flux N6 rattachés à une session sont lus.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:221`*

<a id="trp-dns-t"></a>
### 6.8.11 TRP-011 · Temps de réponse DNS

- **Définition :** Requête → réponse (ms)
- **Calcul :** Numérateur : Σ (réponse − requête) ; dénominateur : réponses. État : **calculé**, code `TRP_DNS_T`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Vu de la sonde N6 ; seuls les flux N6 rattachés à une session sont lus.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:222`*

<a id="trp-user-tput-dl"></a>
### 6.8.12 TRP-012 · Débit utile DL

- **Définition :** Octets DL / temps actif, N3 (Mbit/s)
- **Calcul :** Numérateur : octets DL ; dénominateur : temps actif. État : **calculé**, code `TRP_USER_TPUT_DL`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Mesuré sur N6, pas sur N3 ; durée active = dernier − premier paquet du flux.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:223`*

<a id="trp-user-tput-ul"></a>
### 6.8.13 TRP-013 · Débit utile UL

- **Définition :** Octets UL / temps actif, N3 (Mbit/s)
- **Calcul :** Numérateur : octets UL ; dénominateur : temps actif. État : **calculé**, code `TRP_USER_TPUT_UL`.
- **Exemple :** 45 pour un dénominateur de 50 donnent 0,9, soit 90 %.
- **Limites :** Mesuré sur N6, pas sur N3 ; durée active = dernier − premier paquet du flux.
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:224`*

<a id="trp-volume-by-qos"></a>
### 6.8.14 TRP-014 · Volume par QoS

- **Définition :** Octets par QFI / 5QI (QCI en LTE)
- **Calcul :** Octets par QFI (compte, durée ou répartition, sans dénominateur). État : **non calculé**.
- **Exemple :** La valeur reste `null` tant que le KPI n'est pas calculé.
- **Limites :** N6 ne porte pas de QFI ; le QFI du GTP-U N3 n'est pas rattaché aux flux. Voir [10. Limites connues](limites.md#kpi-non-calcules).
- **Référence 3GPP :** —

*Source : `kpi_catalog.rs:225`*

## 6.9 REL — Causes de libération

| KPI | Nom | État |
|---|---|---|
| [REL-001](#rel-lte-normal) | Libérations LTE normales | calculé |
| [REL-002](#rel-lte-mobility) | Libérations LTE mobilité | calculé |
| [REL-003](#rel-lte-abn-radio) | Libérations LTE anormales radio | calculé |
| [REL-004](#rel-lte-abn-core) | Libérations LTE anormales réseau | calculé |
| [REL-005](#rel-lte-admin) | Libérations LTE administratives | calculé |
| [REL-006](#rel-nr-normal) | Libérations NR normales | calculé |
| [REL-007](#rel-nr-mobility) | Libérations NR mobilité | calculé |
| [REL-008](#rel-nr-abn-radio) | Libérations NR anormales radio | calculé |
| [REL-009](#rel-nr-abn-core) | Libérations NR anormales réseau | calculé |
| [REL-010](#rel-nr-reject-sub) | Refus abonnement NR | calculé |
| [REL-011](#rel-nr-admin) | Libérations NR administratives | calculé |
| [REL-012](#rel-vox-normal) | Fins d'appel normales | calculé |
| [REL-013](#rel-vox-no-answer) | Appels sans réponse | calculé |
| [REL-014](#rel-vox-abn-radio) | Fins d'appel anormales radio | non décodé |
| [REL-015](#rel-vox-abn-core) | Fins d'appel anormales réseau | calculé |

<a id="rel-lte-normal"></a>
### 6.9.1 REL-001 · Libérations LTE normales

- **Définition :** User-inactivity (20), nas normal-release (0), detach (2), ESM #36.
- **Calcul :** E-RAB libérés en classe normale (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `REL_LTE_NORMAL`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues.
- **Référence 3GPP :** TS 36.413 §9.2.1.3 ; TS 24.301

*Source : `kpi_catalog.rs:232`*

<a id="rel-lte-mobility"></a>
### 6.9.2 REL-002 · Libérations LTE mobilité

- **Définition :** Successful-handover (2), x2-ho (35), s1-ho (33/34), interrat-redirection (28), cs-fallback (23)
- **Calcul :** E-RAB libérés en classe mobilité (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `REL_LTE_MOBILITY`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues.
- **Référence 3GPP :** TS 36.413 §9.2.1.3 ; TS 24.301

*Source : `kpi_catalog.rs:233`*

<a id="rel-lte-abn-radio"></a>
### 6.9.3 REL-003 · Libérations LTE anormales radio

- **Définition :** Radio-connection-with-ue-lost (21), failure-in-radio-interface (26), radio-resources-not-available (25), eutran-generated (3), unspecified (0)
- **Calcul :** E-RAB libérés en classe anormale radio (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `REL_LTE_ABN_RADIO`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues.
- **Référence 3GPP :** TS 36.413 §9.2.1.3 ; TS 24.301

*Source : `kpi_catalog.rs:234`*

<a id="rel-lte-abn-core"></a>
### 6.9.4 REL-004 · Libérations LTE anormales réseau

- **Définition :** Transport-resource-unavailable, authentication-failure (1), overload, UP resources, hardware-failure, ESM #26 / #38.
- **Calcul :** E-RAB libérés en classe anormale réseau (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `REL_LTE_ABN_CORE`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues.
- **Référence 3GPP :** TS 36.413 §9.2.1.3 ; TS 24.301

*Source : `kpi_catalog.rs:235`*

<a id="rel-lte-admin"></a>
### 6.9.5 REL-005 · Libérations LTE administratives

- **Définition :** Om-intervention (3)
- **Calcul :** E-RAB libérés en classe administrative (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `REL_LTE_ADMIN`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues.
- **Référence 3GPP :** TS 36.413 §9.2.1.3 ; TS 24.301

*Source : `kpi_catalog.rs:236`*

<a id="rel-nr-normal"></a>
### 6.9.6 REL-006 · Libérations NR normales

- **Définition :** User-inactivity (20), nas normal-release (0), deregister (2), 5GSM #36 / #39.
- **Calcul :** PDU sessions libérées en classe normale (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `REL_NR_NORMAL`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues.
- **Référence 3GPP :** TS 38.413 §9.3.1.2 ; TS 24.501

*Source : `kpi_catalog.rs:237`*

<a id="rel-nr-mobility"></a>
### 6.9.7 REL-007 · Libérations NR mobilité

- **Définition :** Successful-handover (2), xn-ho (33), ng-ho (31/32), redirection (41), ue-context-transfer (35), ims-voice-eps-fallback (36)
- **Calcul :** PDU sessions libérées en classe mobilité (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `REL_NR_MOBILITY`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues.
- **Référence 3GPP :** TS 38.413 §9.3.1.2 ; TS 24.501

*Source : `kpi_catalog.rs:238`*

<a id="rel-nr-abn-radio"></a>
### 6.9.8 REL-008 · Libérations NR anormales radio

- **Définition :** Radio-connection-with-ue-lost (21), failure-in-radio-interface (24), radio-resources-not-available (22), ngran-generated (3), rrc-inactive-not-reachable (40)
- **Calcul :** PDU sessions libérées en classe anormale radio (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `REL_NR_ABN_RADIO`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues.
- **Référence 3GPP :** TS 38.413 §9.3.1.2 ; TS 24.501

*Source : `kpi_catalog.rs:239`*

<a id="rel-nr-abn-core"></a>
### 6.9.9 REL-009 · Libérations NR anormales réseau

- **Définition :** 5gc-generated (4), slice-not-supported (39), resources-for-slice (42), auth-failure, overload, hardware, 5GSM #26/#67/#69, 5GMM #22.
- **Calcul :** PDU sessions libérées en classe anormale réseau (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `REL_NR_ABN_CORE`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues.
- **Référence 3GPP :** TS 38.413 §9.3.1.2 ; TS 24.501

*Source : `kpi_catalog.rs:240`*

<a id="rel-nr-reject-sub"></a>
### 6.9.10 REL-010 · Refus abonnement NR

- **Définition :** 5GSM #27/#29/#33, 5GMM #7/#11/#12/#62.
- **Calcul :** PDU sessions libérées en classe refus (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `REL_NR_REJECT_SUB`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Seules les causes NAS portées par le message qui libère sont lues ; un refus sans bearer établi n'est pas une libération vue.
- **Référence 3GPP :** TS 38.413 §9.3.1.2 ; TS 24.501

*Source : `kpi_catalog.rs:241`*

<a id="rel-nr-admin"></a>
### 6.9.11 REL-011 · Libérations NR administratives

- **Définition :** Om-intervention.
- **Calcul :** PDU sessions libérées en classe administrative (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `REL_NR_ADMIN`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues.
- **Référence 3GPP :** TS 38.413 §9.3.1.2 ; TS 24.501

*Source : `kpi_catalog.rs:242`*

<a id="rel-vox-normal"></a>
### 6.9.12 REL-012 · Fins d'appel normales

- **Définition :** BYE Q.850 16/31, CANCEL / 487, 486 / Q.850 17.
- **Calcul :** Fins d'appel en classe normale (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `REL_VOX_NORMAL`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Statut final 487 ou 486, ou BYE d'un appel établi : Reason Q.850 16, 31 ou 17, ou sans Reason.
- **Référence 3GPP :** RFC 3261 ; Q.850

*Source : `kpi_catalog.rs:243`*

<a id="rel-vox-no-answer"></a>
### 6.9.13 REL-013 · Appels sans réponse

- **Définition :** 480, Q.850 18/19.
- **Calcul :** Appels en classe sans réponse (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `REL_VOX_NO_ANSWER`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Statut final 480, ou BYE avec Reason Q.850 18 ou 19.
- **Référence 3GPP :** RFC 3261 ; Q.850

*Source : `kpi_catalog.rs:244`*

<a id="rel-vox-abn-radio"></a>
### 6.9.14 REL-014 · Fins d'appel anormales radio

- **Définition :** BYE après coupure RTP.
- **Calcul :** Fins d'appel en classe anormale radio (compte, durée ou répartition, sans dénominateur). État : **non décodé**.
- **Exemple :** La valeur reste `null` tant que le KPI n'est pas calculé.
- **Limites :** Perte et gigue RTP non décodées. Voir [10. Limites connues](limites.md#kpi-non-calcules).
- **Référence 3GPP :** RFC 3261 ; Q.850

*Source : `kpi_catalog.rs:245`*

<a id="rel-vox-abn-core"></a>
### 6.9.15 REL-015 · Fins d'appel anormales réseau

- **Définition :** 408, 5xx, Q.850 38/41/102.
- **Calcul :** Fins d'appel en classe anormale réseau (compte, durée ou répartition, sans dénominateur). État : **calculé**, code `REL_VOX_ABN_CORE`.
- **Exemple :** La valeur est un compte sur la période choisie, par exemple 12.
- **Limites :** Statut final 408 ou 5xx, ou BYE avec Reason Q.850 38, 41 ou 102.
- **Référence 3GPP :** RFC 3261 ; Q.850

*Source : `kpi_catalog.rs:246`*

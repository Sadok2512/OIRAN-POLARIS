# KPI

Cette page liste **tous les KPI du catalogue POLARIS** : formule, numérateur, dénominateur, référence, état de calcul et écart déclaré. Elle est **générée depuis la table du code**, sans liste écrite à la main.

- **Version décrite :** celle de l'Analyzer qui sert cette page (`GET /api/v1/docs`, champ `analyzer_version`). Les lignes de code citées ont été relevées sur le commit `a13bc7e` (2.62.0).
- **Source qui fait foi :** `OIRAN/apps/api/src/kpi_catalog.rs`, table `SECTIONS`. Chaque fiche cite la ligne de son entrée. Le catalogue est servi par `GET /api/v1/kpi/catalog`, et une série se demande par `GET /api/v1/kpi/series?kpi=<code>`.
- **États** (`kpi_catalog.rs` l. 1-12) :
  - **calculé** : servi par `/kpi/series`, depuis l'index de la génération ;
  - **servi ailleurs** : la route et le champ sont nommés ;
  - **non calculé** : calculable avec le décodé actuel, mais ouvert ;
  - **non décodé** : le décodage manque.
  
  **Hors « calculé », la valeur est `null`, jamais 0.**
- **Règles des procédures** sous-jacentes (ouverture, succès, échec, exclusions) : voir la page [Procédures](procedures.md).

## PLT — Santé sonde

<a id="plt-probes-online"></a>
### PLT-001 · Sondes en ligne (`PLT_PROBES_ONLINE`)

- **Définition :** Sondes actives / sondes déclarées
- **Numérateur :** sondes actives ; **dénominateur :** sondes déclarées
- **Référence :** —
- **État :** servi ailleurs — /api/v1/metrics probes_online, probes_total
- **Source :** `kpi_catalog.rs` l. 102

<a id="plt-capture-throughput"></a>
### PLT-002 · Débit capturé (`PLT_CAPTURE_THROUGHPUT`)

- **Définition :** bit/s capturés par interface
- **Numérateur :** bit/s capturés (compte, durée ou répartition, sans dénominateur)
- **Référence :** —
- **État :** non calculé (ouvert) — octets par interface non publiés par la sonde ; débit global sur /api/v1/metrics bitrate_bps
- **Source :** `kpi_catalog.rs` l. 103

<a id="plt-capture-pps"></a>
### PLT-003 · Paquets capturés (`PLT_CAPTURE_PPS`)

- **Définition :** Paquets/s par interface
- **Numérateur :** paquets/s capturés (compte, durée ou répartition, sans dénominateur)
- **Référence :** —
- **État :** non calculé (ouvert) — paquets par interface non publiés par la sonde ; global sur /api/v1/metrics packet_rate_pps
- **Source :** `kpi_catalog.rs` l. 104

<a id="plt-capture-drop-rate"></a>
### PLT-004 · Taux de pertes de capture (`PLT_CAPTURE_DROP_RATE`)

- **Définition :** Paquets perdus / reçus
- **Numérateur :** paquets perdus ; **dénominateur :** paquets reçus
- **Référence :** —
- **État :** non décodé — pertes de capture par interface non mesurées
- **Source :** `kpi_catalog.rs` l. 105

<a id="plt-import-lag"></a>
### PLT-005 · Retard d'import (`PLT_IMPORT_LAG`)

- **Définition :** Maintenant − dernier segment publié (s)
- **Numérateur :** maintenant − dernier segment publié (compte, durée ou répartition, sans dénominateur)
- **Référence :** —
- **État :** servi ailleurs — /api/v1/metrics last_ingested_epoch_ms
- **Source :** `kpi_catalog.rs` l. 106

<a id="plt-segments-quarantined"></a>
### PLT-006 · Segments en quarantaine (`PLT_SEGMENTS_QUARANTINED`)

- **Définition :** Segments exclus de l'ingestion
- **Numérateur :** segments en quarantaine (compte, durée ou répartition, sans dénominateur)
- **Référence :** —
- **État :** servi ailleurs — /api/v1/metrics quarantined_segments
- **Source :** `kpi_catalog.rs` l. 107

<a id="plt-ingest-fail-rate"></a>
### PLT-007 · Taux d'échec d'ingestion (`PLT_INGEST_FAIL_RATE`)

- **Définition :** Segments en échec / segments clos
- **Numérateur :** segments en échec ; **dénominateur :** segments clos
- **Référence :** —
- **État :** servi ailleurs — /api/v1/metrics ingestion_failures, segments_ingested
- **Écart déclaré :** servis en comptes ; le ratio se lit ingestion_failures / segments_ingested
- **Source :** `kpi_catalog.rs` l. 108

<a id="plt-decode-rate"></a>
### PLT-008 · Taux de décodage (`PLT_DECODE_RATE`)

- **Définition :** Messages décodés / vus, par protocole
- **Numérateur :** messages décodés ; **dénominateur :** messages vus
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.decode.success_ratio`
- **Écart déclaré :** events publiés DECODED / events publiés, pas les trames vues par la sonde
- **Source :** `kpi_catalog.rs` l. 109

<a id="plt-unknown-traffic-share"></a>
### PLT-009 · Part de trafic inconnu (`PLT_UNKNOWN_TRAFFIC_SHARE`)

- **Définition :** Trames non classées / total
- **Numérateur :** trames non classées ; **dénominateur :** trames
- **Référence :** —
- **État :** non calculé (ouvert) — trames non classées non comptées par la sonde (decode_reports ne les porte pas)
- **Source :** `kpi_catalog.rs` l. 110

<a id="plt-import-stock"></a>
### PLT-010 · Stock d'import (`PLT_IMPORT_STOCK`)

- **Définition :** capture_owned_bytes (Gio)
- **Numérateur :** octets possédés par l'import (compte, durée ou répartition, sans dénominateur)
- **Référence :** —
- **État :** servi ailleurs — /api/v1/metrics capture_owned_bytes
- **Source :** `kpi_catalog.rs` l. 111

<a id="plt-disk-headroom"></a>
### PLT-011 · Marge disque (`PLT_DISK_HEADROOM`)

- **Définition :** Espace libre partition de capture (%)
- **Numérateur :** espace libre ; **dénominateur :** taille de la partition
- **Référence :** —
- **État :** servi ailleurs — /api/v1/metrics disk.usage_percent
- **Écart déclaré :** partition du stockage de l'Analyzer (marge = 100 − usage_percent), à confirmer comme partition de capture
- **Source :** `kpi_catalog.rs` l. 112

<a id="plt-last-ue-event"></a>
### PLT-012 · Dernier événement UE (`PLT_LAST_UE_EVENT`)

- **Définition :** last_ue_event_at
- **Numérateur :** horodatage du dernier event UE (compte, durée ou répartition, sans dénominateur)
- **Référence :** —
- **État :** servi ailleurs — /api/v1/health last_ue_event_ns, last_ue_event_at
- **Source :** `kpi_catalog.rs` l. 113

<a id="plt-api-latency-p95"></a>
### PLT-013 · Latence API p95 (`PLT_API_LATENCY_P95`)

- **Définition :** p95 /sessions et /sessions/filter (ms)
- **Numérateur :** p95 de la durée de requête (compte, durée ou répartition, sans dénominateur)
- **Référence :** —
- **État :** servi ailleurs — /api/v1/metrics session_routes.sessions.p95_ms, session_routes.sessions_filter.p95_ms (Operator)
- **Écart déclaré :** p95 au rang le plus proche sur les 1 000 dernières requêtes mesurées de chaque route, depuis le démarrage du service
- **Source :** `kpi_catalog.rs` l. 114

## GLB — Global

<a id="glb-total-sessions"></a>
### GLB-001 · Sessions totales (`GLB_TOTAL_SESSIONS`)

- **Définition :** Nombre de sessions, toutes technologies
- **Numérateur :** sessions, à leur premier event (compte, durée ou répartition, sans dénominateur)
- **Référence :** TS 28.554 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.sessions.total`
- **Source :** `kpi_catalog.rs` l. 121

<a id="glb-distinct-ue"></a>
### GLB-002 · UE distincts (`GLB_DISTINCT_UE`)

- **Définition :** IMSI pseudonymisés distincts
- **Numérateur :** pseudonymes IMSI distincts (compte, durée ou répartition, sans dénominateur)
- **Référence :** TS 28.554 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.sessions.distinct_ue`
- **Écart déclaré :** pseudonymes d'abonné (IE subscriber_pseudonym, imsi_pseudonym) distincts des sessions qui commencent dans la tranche ; un UE vu en 4G et en 5G sous deux pseudonymes compte deux fois
- **Source :** `kpi_catalog.rs` l. 122

<a id="glb-session-sr"></a>
### GLB-003 · Taux de succès des sessions (`GLB_SESSION_SR`)

- **Définition :** Sessions réussies / sessions fermées
- **Numérateur :** sessions sans échec ; **dénominateur :** sessions
- **Référence :** TS 28.554 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.sessions.success_ratio`
- **Écart déclaré :** dénominateur = toutes les sessions de la tranche (une session ouverte n'est pas distinguée d'une session fermée)
- **Source :** `kpi_catalog.rs` l. 123

<a id="glb-session-dr"></a>
### GLB-004 · Taux de coupure global (`GLB_SESSION_DR`)

- **Définition :** Anormales / (normales + anormales)
- **Numérateur :** fins anormales ; **dénominateur :** fins normales + anormales
- **Référence :** TS 28.554 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.release.global.drop_ratio`
- **Écart déclaré :** fins d'appel classées par leur statut SIP final (486, 487 normales ; 408, 5xx anormales réseau) ; un BYE est une fin normale (en-tête Reason Q.850 non publié) ; bearers de données : tous
- **Source :** `kpi_catalog.rs` l. 124

<a id="glb-rat-share"></a>
### GLB-005 · Répartition technologie (`GLB_RAT_SHARE`)

- **Définition :** Part 4G / 5G SA / 5G NSA
- **Numérateur :** sessions par technologie ; **dénominateur :** sessions
- **Référence :** TS 28.554 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.sessions.rat_share`
- **Écart déclaré :** technologie = interfaces portées (S1-MME → LTE, N2 → NR SA, les deux → lte_and_nr) ; 5G NSA non séparable de LTE
- **Source :** `kpi_catalog.rs` l. 125

<a id="glb-session-duration-avg"></a>
### GLB-006 · Durée moyenne de session (`GLB_SESSION_DURATION_AVG`)

- **Définition :** Moyenne fin − début (s)
- **Numérateur :** Σ (dernier event − premier event) ; **dénominateur :** sessions
- **Référence :** TS 28.554 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.sessions.duration_s`
- **Écart déclaré :** bornes = premier et dernier event publié de la session
- **Source :** `kpi_catalog.rs` l. 126

<a id="glb-top-failure-causes"></a>
### GLB-007 · Top causes d'échec (`GLB_TOP_FAILURE_CAUSES`)

- **Définition :** 10 causes d'échec les plus fréquentes
- **Numérateur :** sessions par cause d'échec (compte, durée ou répartition, sans dénominateur)
- **Référence :** TS 28.554 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.causes.top`
- **Source :** `kpi_catalog.rs` l. 127

<a id="glb-data-drop-rate"></a>
### GLB-008 · Data Drop Rate (`GLB_DATA_DROP_RATE`)

- **Définition :** Sessions data (PDU 5G + E-RAB LTE par défaut) libérées en classe anormale / (normales + anormales). Mobilité, refus, administratif exclus
- **Numérateur :** bearers libérés en classe anormale (radio + réseau) ; **dénominateur :** bearers libérés en classe normale ou anormale
- **Référence :** TS 28.554 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.release.data.drop_ratio`
- **Écart déclaré :** 5G : PDU sessions IMS (5QI 1, 2 ou 5) exclues ; LTE : E-RAB IMS (QCI 1, 2 ou 5, decoder-s1ap 0.3.4) exclus, sauf un E-RAB GBR (QCI 1, 2) dont la liste n'est pas décodée ; une E-RAB Release Indication compte comme un E-RAB de données
- **Source :** `kpi_catalog.rs` l. 128

## LTE — LTE

<a id="lte-total-sessions"></a>
### LTE-001 · Sessions LTE totales (`LTE_TOTAL_SESSIONS`)

- **Définition :** Nombre de sessions LTE
- **Numérateur :** sessions portant l'interface S1-MME (compte, durée ou répartition, sans dénominateur)
- **Référence :** TS 32.425 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.sessions.lte.total`
- **Écart déclaré :** session LTE = session portant l'interface S1-MME
- **Source :** `kpi_catalog.rs` l. 135

<a id="lte-attach-sr"></a>
### LTE-002 · Taux de succès Attach (`LTE_ATTACH_SR`)

- **Définition :** Attach Accept / Attach Request
- **Numérateur :** Attach Accept ; **dénominateur :** Attach Request
- **Référence :** TS 32.425 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.attach.success_ratio`
- **Écart déclaré :** succès lu sur la S1AP InitialContextSetupResponse : l'Attach Accept part chiffré ; échec = Attach Reject
- **Source :** `kpi_catalog.rs` l. 136

<a id="lte-tau-sr"></a>
### LTE-003 · Taux de succès TAU (`LTE_TAU_SR`)

- **Définition :** TAU Accept / TAU Request
- **Numérateur :** TAU Accept ; **dénominateur :** TAU Request
- **Référence :** TS 32.425 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.tau.success_ratio`
- **Écart déclaré :** un TAU Accept chiffré n'est pas lu : la tentative reste en attente, hors dénominateur
- **Source :** `kpi_catalog.rs` l. 137

<a id="lte-service-req-sr"></a>
### LTE-004 · Taux de succès Service Request (`LTE_SERVICE_REQ_SR`)

- **Définition :** Contexte établi / Service Request
- **Numérateur :** contextes établis ; **dénominateur :** Service Request
- **Référence :** TS 32.425 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.service_request.lte.success_ratio`
- **Écart déclaré :** 2.46.0 : « EPS Service Request » court (corps publié par decoder-nas) ou Extended Service Request ; succès = S1AP InitialContextSetupResponse, échec = Service Reject EPS (avant decoder-nas 0.4.5 : « EPS Service Request » sans corps)
- **Source :** `kpi_catalog.rs` l. 138

<a id="lte-ics-sr"></a>
### LTE-005 · Taux de succès Initial Context Setup (`LTE_ICS_SR`)

- **Définition :** ICS Response / ICS Request
- **Numérateur :** S1AP InitialContextSetupResponse ; **dénominateur :** S1AP InitialContextSetupRequest fermées
- **Référence :** TS 32.425 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.erab.ics.success_ratio`
- **Écart déclaré :** liste d'échec de la réponse non lue : une réponse compte en succès
- **Source :** `kpi_catalog.rs` l. 139

<a id="lte-erab-setup-sr"></a>
### LTE-006 · Taux de succès établissement E-RAB (`LTE_ERAB_SETUP_SR`)

- **Définition :** E-RAB établis / demandés
- **Numérateur :** E-RABSetupResponse ; **dénominateur :** E-RABSetupRequest fermées
- **Référence :** TS 32.425 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.erab.add.success_ratio`
- **Écart déclaré :** liste d'échec de la réponse non lue : une réponse compte en succès
- **Source :** `kpi_catalog.rs` l. 140

<a id="lte-erab-dr"></a>
### LTE-007 · Taux de coupure E-RAB (`LTE_ERAB_DR`)

- **Définition :** Libérations E-RAB anormales / (normales + anormales)
- **Numérateur :** E-RAB libérés en classe anormale (radio + réseau) ; **dénominateur :** E-RAB libérés en classe normale ou anormale
- **Référence :** TS 32.425 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.release.lte.drop_ratio`
- **Source :** `kpi_catalog.rs` l. 141

<a id="lte-s1-ho-sr"></a>
### LTE-008 · Taux de succès handover S1 (`LTE_S1_HO_SR`)

- **Définition :** Handover Notify / Handover Required
- **Numérateur :** Handover Notify ; **dénominateur :** Handover Required
- **Référence :** TS 32.425 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.handover.lte.success_ratio`
- **Écart déclaré :** vu côté source dans la session ; lab mono-cellule : null sans tentative
- **Source :** `kpi_catalog.rs` l. 142

<a id="lte-create-session-sr"></a>
### LTE-009 · Taux de succès Create Session (`LTE_CREATE_SESSION_SR`)

- **Définition :** Response acceptée / Request (S11)
- **Numérateur :** Create Session Response acceptées ; **dénominateur :** Create Session Request
- **Référence :** TS 32.425 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.create_session.success_ratio`
- **Écart déclaré :** cause 16 à 63 acceptée ; réponses appariées dans l'ordre ; seules les sessions qui portent S11 sont vues
- **Source :** `kpi_catalog.rs` l. 143

<a id="lte-auth-sr"></a>
### LTE-010 · Taux de succès authentification (`LTE_AUTH_SR`)

- **Définition :** Authentication Response / Request
- **Numérateur :** Authentication Response ; **dénominateur :** Authentication Request
- **Référence :** TS 32.425 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.authentication.lte.success_ratio`
- **Source :** `kpi_catalog.rs` l. 144

<a id="lte-attach-t"></a>
### LTE-011 · Temps d'Attach (`LTE_ATTACH_T`)

- **Définition :** Attach Request → Attach Complete (ms)
- **Numérateur :** Σ (Attach Complete − Attach Request) ; **dénominateur :** Attach réussis
- **Référence :** TS 32.425 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.attach.setup_ms`
- **Écart déclaré :** Attach Request → S1AP InitialContextSetupResponse (l'Attach Complete part chiffré)
- **Source :** `kpi_catalog.rs` l. 145

<a id="lte-ue-ctx-release-by-cause"></a>
### LTE-012 · Libérations par cause (`LTE_UE_CTX_RELEASE_BY_CAUSE`)

- **Définition :** Libérations contexte UE S1AP par classe et cause
- **Numérateur :** E-RAB libérés par (classe, cause) (compte, durée ou répartition, sans dénominateur)
- **Référence :** TS 36.413 §9.2.1.3 ; TS 24.301
- **État :** calculé (`/kpi/series`) ; `kpi.release.lte.by_cause`
- **Écart déclaré :** bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues
- **Source :** `kpi_catalog.rs` l. 146

<a id="lte-data-drop-rate"></a>
### LTE-013 · Data Drop Rate LTE (`LTE_DATA_DROP_RATE`)

- **Définition :** E-RAB par défaut (data) libérés en classe anormale / (normales + anormales)
- **Numérateur :** E-RAB libérés en classe anormale (radio + réseau) ; **dénominateur :** E-RAB libérés en classe normale ou anormale
- **Référence :** TS 32.425 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.release.lte.drop_ratio`
- **Écart déclaré :** tous les E-RAB : le QCI publié (decoder-s1ap 0.3.4) sert l'exclusion IMS de GLB_DATA_DROP_RATE ; E-RAB par défaut non distingué ; même calcul que LTE_ERAB_DR
- **Source :** `kpi_catalog.rs` l. 147

## NR — NR

<a id="nr-total-sessions"></a>
### NR-001 · Sessions NR totales (`NR_TOTAL_SESSIONS`)

- **Définition :** Nombre de sessions 5G SA
- **Numérateur :** sessions portant l'interface N2 (compte, durée ou répartition, sans dénominateur)
- **Référence :** TS 28.552 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.sessions.nr.total`
- **Écart déclaré :** session NR = session portant l'interface N2
- **Source :** `kpi_catalog.rs` l. 154

<a id="nr-reg-initial-sr"></a>
### NR-002 · Taux de succès Registration initiale (`NR_REG_INITIAL_SR`)

- **Définition :** Registration Accept / Request (initial)
- **Numérateur :** Registration Request initiales fermées en succès ; **dénominateur :** Registration Request initiales fermées
- **Référence :** TS 28.552 §5.2.2.1 RM.RegInitReq / RM.RegInitSucc
- **État :** calculé (`/kpi/series`) ; `kpi.registration.initial.success_ratio`
- **Écart déclaré :** succès lu sur l'InitialContextSetupResponse en clair quand l'Accept NAS est chiffré
- **Source :** `kpi_catalog.rs` l. 155

<a id="nr-reg-all-sr"></a>
### NR-003 · Taux de succès Registration (tous types) (`NR_REG_ALL_SR`)

- **Définition :** Registration Accept / Request
- **Numérateur :** Registration Request fermées en succès ; **dénominateur :** Registration Request fermées
- **Référence :** TS 28.552 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.registration.all.success_ratio`
- **Écart déclaré :** succès lu sur l'InitialContextSetupResponse en clair quand l'Accept NAS est chiffré
- **Source :** `kpi_catalog.rs` l. 156

<a id="nr-pdu-setup-sr"></a>
### NR-004 · Taux de succès établissement PDU (`NR_PDU_SETUP_SR`)

- **Définition :** PDU Session Establishment Accept / Request, y compris via ICS
- **Numérateur :** PDU sessions établies (IE 75 / 72) ; **dénominateur :** PDU sessions établies ou refusées (IE 58 / 55)
- **Référence :** TS 28.552 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.pdu.success_ratio`
- **Source :** `kpi_catalog.rs` l. 157

<a id="nr-service-req-sr"></a>
### NR-005 · Taux de succès Service Request (`NR_SERVICE_REQ_SR`)

- **Définition :** Service Accept / Service Request
- **Numérateur :** Service Request fermées en succès ; **dénominateur :** Service Request fermées
- **Référence :** TS 28.552 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.service_request.success_ratio`
- **Écart déclaré :** succès lu sur l'InitialContextSetupResponse en clair quand l'Accept NAS est chiffré
- **Source :** `kpi_catalog.rs` l. 158

<a id="nr-ics-sr"></a>
### NR-006 · Taux de succès Initial Context Setup (`NR_ICS_SR`)

- **Définition :** ICS Response / ICS Request
- **Numérateur :** NGAP InitialContextSetupResponse ; **dénominateur :** NGAP InitialContextSetupRequest fermées
- **Référence :** TS 28.552 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.ics.success_ratio`
- **Source :** `kpi_catalog.rs` l. 159

<a id="nr-pdu-dr"></a>
### NR-007 · Taux de coupure session PDU (`NR_PDU_DR`)

- **Définition :** Libérations AN anormales / toutes libérations AN
- **Numérateur :** libérations anormales de ressources PDU (AN) ; **dénominateur :** toutes les libérations de ressources PDU (AN, dont inactivité)
- **Référence :** TS 28.552 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.release.nr.drop_ratio`
- **Écart déclaré :** 2.45.0 : définition par classe de libération (anormales / normales + anormales, mobilité exclue), qui remplace celle de 2.40.1 (kpi.pdu.drop_ratio, toujours servi par son identifiant interne) ; PDU sessions IMS comprises
- **Source :** `kpi_catalog.rs` l. 160

<a id="nr-pfcp-est-sr"></a>
### NR-008 · Taux de succès PFCP Establishment (`NR_PFCP_EST_SR`)

- **Définition :** Response acceptée / Request (N4)
- **Numérateur :** PFCP Session Establishment Response acceptées (cause 1 à 63) ; **dénominateur :** PFCP Session Establishment Request fermées
- **Référence :** TS 29.244 §8.2.1
- **État :** calculé (`/kpi/series`) ; `kpi.pfcp.establishment.success_ratio`
- **Écart déclaré :** réponses appariées dans l'ordre des requêtes de la session, sans numéro de séquence
- **Source :** `kpi_catalog.rs` l. 161

<a id="nr-pfcp-mod-sr"></a>
### NR-009 · Taux de succès PFCP Modification (`NR_PFCP_MOD_SR`)

- **Définition :** Response acceptée / Request (N4)
- **Numérateur :** PFCP Session Modification Response acceptées (cause 1 à 63) ; **dénominateur :** PFCP Session Modification Request fermées
- **Référence :** TS 29.244 §8.2.1
- **État :** calculé (`/kpi/series`) ; `kpi.pfcp.modification.success_ratio`
- **Écart déclaré :** réponses appariées dans l'ordre des requêtes de la session, sans numéro de séquence
- **Source :** `kpi_catalog.rs` l. 162

<a id="nr-ho-sr"></a>
### NR-010 · Taux de succès handover (`NR_HO_SR`)

- **Définition :** Notify / Required (N2 + Xn)
- **Numérateur :** Handover Notify ; **dénominateur :** Handover Required
- **Référence :** TS 28.552 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.handover.nr.success_ratio`
- **Écart déclaré :** N2 et Xn ; decoder-ngap 0.8.3 : events antérieurs non comptés ; lab mono-cellule : null sans tentative
- **Source :** `kpi_catalog.rs` l. 163

<a id="nr-eps-fallback-rate"></a>
### NR-011 · Taux de repli EPS (`NR_EPS_FALLBACK_RATE`)

- **Définition :** Repli EPS voix / appels initiés sur NR
- **Numérateur :** replis EPS voix ; **dénominateur :** appels initiés sur NR
- **Référence :** TS 28.552 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.call.eps_fallback_ratio`
- **Écart déclaré :** Cause NGAP de premier niveau radioNetwork 36 dans les 30 s d'un INVITE de la session N2
- **Source :** `kpi_catalog.rs` l. 164

<a id="nr-reg-t"></a>
### NR-012 · Temps de Registration (`NR_REG_T`)

- **Définition :** Registration Request → Accept (ms)
- **Numérateur :** Σ (succès − Registration Request) ; **dénominateur :** Registration réussies
- **Référence :** TS 28.552 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.registration.setup_ms`
- **Écart déclaré :** succès = Registration Accept, ou InitialContextSetupResponse quand l'Accept est chiffré
- **Source :** `kpi_catalog.rs` l. 165

<a id="nr-pdu-setup-t"></a>
### NR-013 · Temps d'établissement PDU (`NR_PDU_SETUP_T`)

- **Définition :** PDU Request → Accept (ms)
- **Numérateur :** Σ (établissement − demande) ; **dénominateur :** PDU sessions établies
- **Référence :** TS 28.552 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.pdu.setup_ms`
- **Source :** `kpi_catalog.rs` l. 166

<a id="nr-sbi-sr"></a>
### NR-014 · Taux de succès SBI (`NR_SBI_SR`)

- **Définition :** Réponses 2xx / requêtes, par NF
- **Numérateur :** réponses 2xx ; **dénominateur :** requêtes
- **Référence :** TS 28.552 (§ à confirmer au texte)
- **État :** non décodé — HTTP/2 SBI non apparié requête / réponse dans les sessions
- **Source :** `kpi_catalog.rs` l. 167

<a id="nr-ue-ctx-release-by-cause"></a>
### NR-015 · Libérations par cause (`NR_UE_CTX_RELEASE_BY_CAUSE`)

- **Définition :** Libérations contexte UE NGAP par classe et cause
- **Numérateur :** bearers libérés par (classe, cause) (compte, durée ou répartition, sans dénominateur)
- **Référence :** TS 38.413 §9.3.1.2 ; TS 24.501
- **État :** calculé (`/kpi/series`) ; `kpi.release.nr.by_cause`
- **Écart déclaré :** bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues
- **Source :** `kpi_catalog.rs` l. 168

<a id="nr-data-drop-rate"></a>
### NR-016 · Data Drop Rate NR (`NR_DATA_DROP_RATE`)

- **Définition :** Sessions PDU (data, hors IMS) libérées en classe anormale / (normales + anormales)
- **Numérateur :** PDU sessions libérées en classe anormale (radio + réseau) ; **dénominateur :** PDU sessions libérées en classe normale ou anormale
- **Référence :** TS 28.552 (§ à confirmer au texte)
- **État :** calculé (`/kpi/series`) ; `kpi.release.nr.data.drop_ratio`
- **Écart déclaré :** PDU session IMS = un flux QoS demandé en 5QI 1, 2 ou 5 (IE 74 ou 71), exclue ; une Release Command retire un ID établi arbitraire
- **Source :** `kpi_catalog.rs` l. 169

## VOX — Voix & IMS

<a id="vox-total-calls"></a>
### VOX-001 · Appels totaux (`VOX_TOTAL_CALLS`)

- **Définition :** Nombre d'INVITE initiaux
- **Numérateur :** INVITE (Call-ID + CSeq) hors défi 401 / 407 et abandon 487 (compte, durée ou répartition, sans dénominateur)
- **Référence :** RFC 3261
- **État :** calculé (`/kpi/series`) ; `kpi.call.total`
- **Écart déclaré :** un INVITE défié (401 / 407) ne compte pas, son INVITE ré-émis compte ; un INVITE abandonné (487) ne compte pas
- **Source :** `kpi_catalog.rs` l. 176

<a id="vox-call-setup-sr"></a>
### VOX-002 · Call Setup SR (global) (`VOX_CALL_SETUP_SR`)

- **Définition :** INVITE suivis d'un 200 OK / INVITE initiaux (hors CANCEL appelant, 486 occupé, 480/487 non-réponse comptés à part)
- **Numérateur :** INVITE fermés par 2xx ; **dénominateur :** INVITE fermés par 2xx, 3xx ou 4xx-6xx
- **Référence :** RFC 3261
- **État :** calculé (`/kpi/series`) ; `kpi.call.setup_success_ratio`
- **Écart déclaré :** 401, 407 et 487 exclus ; 486 (occupé) et 480 (sans réponse) hors du dénominateur, servis à part dans busy et no_answer
- **Source :** `kpi_catalog.rs` l. 177

<a id="vox-call-dr"></a>
### VOX-003 · Taux de coupure d'appel (global) (`VOX_CALL_DR`)

- **Définition :** Fins anormales / appels établis
- **Numérateur :** fins anormales ; **dénominateur :** appels établis
- **Référence :** RFC 3261
- **État :** calculé (`/kpi/series`) ; `kpi.call.drop_ratio`
- **Écart déclaré :** fin anormale = BYE avec Reason Q.850 38, 41 ou 102 ; BYE sans Reason = normale ; coupure RTP et libération anormale du bearer voix non lues
- **Source :** `kpi_catalog.rs` l. 178

<a id="vox-pdd-t"></a>
### VOX-004 · Délai de sonnerie (`VOX_PDD_T`)

- **Définition :** INVITE → 180 Ringing (ms)
- **Numérateur :** Σ (180 − INVITE) ; **dénominateur :** appels avec 180
- **Référence :** RFC 3261
- **État :** calculé (`/kpi/series`) ; `kpi.call.pdd_ms`
- **Écart déclaré :** 180 Ringing seul ; un 183 Session Progress n'est pas compté
- **Source :** `kpi_catalog.rs` l. 179

<a id="vox-call-setup-t"></a>
### VOX-005 · Temps d'établissement d'appel (`VOX_CALL_SETUP_T`)

- **Définition :** INVITE → 200 OK (ms)
- **Numérateur :** Σ (2xx − INVITE) ; **dénominateur :** appels établis
- **Référence :** RFC 3261
- **État :** calculé (`/kpi/series`) ; `kpi.call.setup_ms`
- **Source :** `kpi_catalog.rs` l. 180

<a id="vox-ims-reg-sr"></a>
### VOX-006 · Taux d'enregistrement IMS (`VOX_IMS_REG_SR`)

- **Définition :** REGISTER 200 / REGISTER
- **Numérateur :** REGISTER fermés par 2xx ; **dénominateur :** REGISTER fermés par une réponse finale (défi 401 / 407 exclu)
- **Référence :** RFC 3261 §10
- **État :** calculé (`/kpi/series`) ; `kpi.ims.registration.success_ratio`
- **Écart déclaré :** le défi 401 / 407 sort du dénominateur : le REGISTER ré-émis porte la tentative
- **Source :** `kpi_catalog.rs` l. 181

<a id="vox-rtp-loss"></a>
### VOX-007 · Perte RTP (`VOX_RTP_LOSS`)

- **Définition :** Paquets perdus / attendus (%)
- **Numérateur :** paquets RTP perdus ; **dénominateur :** paquets RTP attendus
- **Référence :** RFC 3550
- **État :** non décodé — perte et gigue RTP non décodées
- **Source :** `kpi_catalog.rs` l. 182

<a id="vox-rtp-jitter"></a>
### VOX-008 · Gigue RTP (`VOX_RTP_JITTER`)

- **Définition :** Gigue moyenne (ms)
- **Numérateur :** gigue (compte, durée ou répartition, sans dénominateur)
- **Référence :** RFC 3550
- **État :** non décodé — perte et gigue RTP non décodées
- **Source :** `kpi_catalog.rs` l. 183

<a id="vox-mos-est"></a>
### VOX-009 · MOS estimé (`VOX_MOS_EST`)

- **Définition :** MOS à partir de perte et gigue
- **Numérateur :** MOS estimé (compte, durée ou répartition, sans dénominateur)
- **Référence :** ITU-T G.107
- **État :** non décodé — perte et gigue RTP non décodées
- **Source :** `kpi_catalog.rs` l. 184

<a id="vox-call-duration-avg"></a>
### VOX-010 · Durée moyenne d'appel (`VOX_CALL_DURATION_AVG`)

- **Définition :** 200 OK → BYE (s)
- **Numérateur :** Σ (BYE − 200 OK) ; **dénominateur :** appels établis terminés
- **Référence :** RFC 3261
- **État :** calculé (`/kpi/series`) ; `kpi.call.duration_s`
- **Écart déclaré :** appels établis terminés par un BYE de même Call-ID, rangés à leur INVITE
- **Source :** `kpi_catalog.rs` l. 185

<a id="volte-call-setup-sr"></a>
### VOX-011 · VoLTE Call Setup SR (`VOLTE_CALL_SETUP_SR`)

- **Définition :** Même formule que VOX-002, appels dont le côté accès est LTE (S1/EPS)
- **Numérateur :** INVITE VoLTE fermés par 2xx ; **dénominateur :** INVITE VoLTE fermés
- **Référence :** RFC 3261
- **État :** calculé (`/kpi/series`) ; `kpi.call.volte.setup_success_ratio`
- **Écart déclaré :** accès LTE = la session porte S1-MME sans N2 ; 486 et 480 à part
- **Source :** `kpi_catalog.rs` l. 186

<a id="vonr-call-setup-sr"></a>
### VOX-012 · VoNR Call Setup SR (`VONR_CALL_SETUP_SR`)

- **Définition :** Même formule que VOX-002, appels dont le côté accès est NR (N2/5GS)
- **Numérateur :** INVITE VoNR fermés par 2xx ; **dénominateur :** INVITE VoNR fermés
- **Référence :** RFC 3261
- **État :** calculé (`/kpi/series`) ; `kpi.call.vonr.setup_success_ratio`
- **Écart déclaré :** accès NR = la session porte N2 sans S1-MME ; 486 et 480 à part
- **Source :** `kpi_catalog.rs` l. 187

<a id="volte-drop-rate"></a>
### VOX-013 · VoLTE Drop Rate (`VOLTE_DROP_RATE`)

- **Définition :** Appels VoLTE établis terminés en classe anormale (BYE après coupure RTP, 408, 5xx, Q.850 38/41/102, ou libération E-RAB QCI 1 anormale) / appels VoLTE établis
- **Numérateur :** appels VoLTE terminés en classe anormale ; **dénominateur :** appels VoLTE établis
- **Référence :** RFC 3261 ; Q.850
- **État :** calculé (`/kpi/series`) ; `kpi.call.volte.drop_ratio`
- **Écart déclaré :** accès LTE = la session porte S1-MME sans N2 ; fin anormale = Reason Q.850 38, 41 ou 102 ; RTP, 408 / 5xx en cours d'appel et E-RAB QCI 1 non lus
- **Source :** `kpi_catalog.rs` l. 188

<a id="vonr-drop-rate"></a>
### VOX-014 · VoNR Drop Rate (`VONR_DROP_RATE`)

- **Définition :** Appels VoNR établis terminés en classe anormale (mêmes critères SIP, ou libération QoS flow 5QI 1 anormale) / appels VoNR établis
- **Numérateur :** appels VoNR terminés en classe anormale ; **dénominateur :** appels VoNR établis
- **Référence :** RFC 3261 ; Q.850
- **État :** calculé (`/kpi/series`) ; `kpi.call.vonr.drop_ratio`
- **Écart déclaré :** accès NR = la session porte N2 sans S1-MME ; fin anormale = Reason Q.850 38, 41 ou 102 ; RTP, 408 / 5xx en cours d'appel et QoS flow 5QI 1 non lus
- **Source :** `kpi_catalog.rs` l. 189

## APP — Services & Usages

**Classification d'un flux (depuis l'Analyzer 2.67.0, oiran-decode 0.17.0).** Chaque event `N6-FLOW` porte :
- `app_category` ;
- `app_name`, une application de la table version 2, **jamais un domaine** ;
- `classification_method` ;
- `classification_confidence`.

Les méthodes, appliquées dans cet ordre :
1. `sni` : SNI TLS (confiance haute) ;
2. `quic_sni` : SNI du premier Initial QUIC, dont les clés sont dérivées du DCID selon RFC 9001 (confiance haute) ;
3. `heuristic` : STUN, ou WireGuard (confiance moyenne) ;
4. `dns` : sur le flux DNS lui-même, le nom demandé ; sur un flux **sans SNI**, l'adresse donnée par une réponse DNS d'un nom classé (confiance moyenne) ;
5. `heuristic` : le même port UE qu'un STUN (SRTP) ;
6. `port` : port seul (confiance basse).

Le flux DNS lui-même reste en Infrastructure. Les noms et les adresses ne sont jamais publiés.

<a id="app-video-streaming"></a>
### APP-001 · Streaming vidéo (`APP_VIDEO_STREAMING`)

- **Définition :** CDN vidéo, DASH/HLS
- **Numérateur :** _VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG (compte, durée ou répartition, sans dénominateur)
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.app.video`
- **Écart déclaré :** catégorie lue dans le SNI TLS ou la requête DNS (table versionnée d'oiran-decode)
- **Source :** `kpi_catalog.rs` l. 196

<a id="app-ott-voice-video"></a>
### APP-002 · Voix/visio OTT (`APP_OTT_VOICE_VIDEO`)

- **Définition :** WebRTC, SRTP
- **Numérateur :** _VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG (compte, durée ou répartition, sans dénominateur)
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.app.ott_voice_video` (depuis l'Analyzer 2.67.0)
- **Écart déclaré :** catégorie `VoiceVideo` d'oiran-decode 0.17.0. Elle vient du SNI TLS ou QUIC des domaines voix et visio de la table version 2 (Zoom, Teams, Meet, FaceTime, Webex), d'un STUN (cookie magique) puis du SRTP du même port UE, ou du port 3478. Les appels WhatsApp passent par STUN.
- **Source :** `kpi_catalog.rs` l. 197

<a id="app-messaging"></a>
### APP-003 · Messagerie (`APP_MESSAGING`)

- **Définition :** Messagerie, push
- **Numérateur :** _VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG (compte, durée ou répartition, sans dénominateur)
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.app.messaging`
- **Écart déclaré :** catégorie lue dans le SNI TLS ou la requête DNS (table versionnée d'oiran-decode)
- **Source :** `kpi_catalog.rs` l. 198

<a id="app-social"></a>
### APP-004 · Réseaux sociaux (`APP_SOCIAL`)

- **Définition :** Domaines sociaux (catégorie)
- **Numérateur :** _VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG (compte, durée ou répartition, sans dénominateur)
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.app.social`
- **Écart déclaré :** catégorie lue dans le SNI TLS ou la requête DNS (table versionnée d'oiran-decode)
- **Source :** `kpi_catalog.rs` l. 199

<a id="app-web"></a>
### APP-005 · Web / navigation (`APP_WEB`)

- **Définition :** HTTPS générique
- **Numérateur :** _VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG (compte, durée ou répartition, sans dénominateur)
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.app.web`
- **Écart déclaré :** SNI « Web », SNI hors table (HTTPS générique) et HTTP en clair (TCP 80, 8080)
- **Source :** `kpi_catalog.rs` l. 200

<a id="app-download-cloud"></a>
### APP-006 · Téléchargement / cloud (`APP_DOWNLOAD_CLOUD`)

- **Définition :** Stockage, mises à jour
- **Numérateur :** _VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG (compte, durée ou répartition, sans dénominateur)
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.app.download` (depuis l'Analyzer 2.67.0)
- **Écart déclaré :** catégorie `Download` d'oiran-decode 0.17.0. Elle vient du SNI TLS ou QUIC, ou de l'adresse apprise par DNS, des domaines de magasins, de mises à jour et de stockage de la table version 2. `windowsupdate.com` et `mzstatic.com`, en System dans la version 1, y sont passés.
- **Source :** `kpi_catalog.rs` l. 201

<a id="app-gaming"></a>
### APP-007 · Jeux (`APP_GAMING`)

- **Définition :** UDP petits paquets réguliers
- **Numérateur :** _VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG (compte, durée ou répartition, sans dénominateur)
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.app.gaming`
- **Écart déclaré :** catégorie lue dans le SNI TLS ou la requête DNS (table versionnée d'oiran-decode) ; pas d'heuristique « petits paquets UDP »
- **Source :** `kpi_catalog.rs` l. 202

<a id="app-vpn"></a>
### APP-008 · VPN / tunnel (`APP_VPN`)

- **Définition :** IPsec, WireGuard, OpenVPN
- **Numérateur :** _VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG (compte, durée ou répartition, sans dénominateur)
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.app.vpn` (depuis l'Analyzer 2.67.0)
- **Écart déclaré :** IKE (UDP 500, 4500) et OpenVPN (1194), par le port, avec une confiance basse. WireGuard est reconnu par sa signature d'initiation (148 octets, type 1), avec une confiance moyenne, ou par le port UDP 51820. **ESP (protocole IP 50) n'est pas suivi** : l'agrégateur ne lit que TCP et UDP.
- **Source :** `kpi_catalog.rs` l. 203

<a id="app-infra"></a>
### APP-009 · Infrastructure (`APP_INFRA`)

- **Définition :** DNS, NTP
- **Numérateur :** _VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG (compte, durée ou répartition, sans dénominateur)
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.app.infrastructure`
- **Écart déclaré :** DNS (53), NTP (123) et domaines « System »
- **Source :** `kpi_catalog.rs` l. 204

<a id="app-unclassified"></a>
### APP-010 · Non classé (`APP_UNCLASSIFIED`)

- **Définition :** Chiffré sans SNI lisible
- **Numérateur :** _VOL_DL, _VOL_UL, _SESSIONS, _TPUT_AVG (compte, durée ou répartition, sans dénominateur)
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.app.unclassified`
- **Écart déclaré :** TLS ou QUIC sans SNI lisible, ports hors heuristique
- **Source :** `kpi_catalog.rs` l. 205

## TRP — Qualité de transport

<a id="trp-protocol-share"></a>
### TRP-001 · Répartition TCP/UDP/QUIC (`TRP_PROTOCOL_SHARE`)

- **Définition :** Volume par protocole
- **Numérateur :** octets par protocole ; **dénominateur :** octets
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.transport.volume.by_protocol`
- **Écart déclaré :** QUIC = UDP vers le port 443 ; volume rangé au début du flux N6 ; seuls les flux N6 rattachés à une session sont lus
- **Source :** `kpi_catalog.rs` l. 212

<a id="trp-tcp-rtt-net"></a>
### TRP-002 · Établissement TCP côté réseau (`TRP_TCP_RTT_NET`)

- **Définition :** SYN → SYN/ACK (ms)
- **Numérateur :** Σ (SYN/ACK − SYN) ; **dénominateur :** ouvertures
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.transport.tcp.rtt_network_ms`
- **Écart déclaré :** vu de la sonde N6 (oiran-decode 0.15.0) ; seuls les flux N6 rattachés à une session sont lus
- **Source :** `kpi_catalog.rs` l. 213

<a id="trp-tcp-rtt-ue"></a>
### TRP-003 · Établissement TCP côté UE (`TRP_TCP_RTT_UE`)

- **Définition :** SYN/ACK → ACK (ms)
- **Numérateur :** Σ (ACK − SYN/ACK) ; **dénominateur :** ouvertures
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.transport.tcp.rtt_ue_ms`
- **Écart déclaré :** vu de la sonde N6 (oiran-decode 0.15.0) ; seuls les flux N6 rattachés à une session sont lus
- **Source :** `kpi_catalog.rs` l. 214

<a id="trp-tcp-retrans-rate"></a>
### TRP-004 · Taux de retransmission TCP (`TRP_TCP_RETRANS_RATE`)

- **Définition :** Retransmis / segments
- **Numérateur :** segments retransmis ; **dénominateur :** segments
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.transport.tcp.retransmission_ratio`
- **Écart déclaré :** vu de la sonde N6 (oiran-decode 0.15.0) ; seuls les flux N6 rattachés à une session sont lus
- **Source :** `kpi_catalog.rs` l. 215

<a id="trp-tcp-ooo-rate"></a>
### TRP-005 · Taux hors ordre (`TRP_TCP_OOO_RATE`)

- **Définition :** Hors ordre / segments
- **Numérateur :** segments hors ordre ; **dénominateur :** segments
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.transport.tcp.out_of_order_ratio`
- **Écart déclaré :** vu de la sonde N6 (oiran-decode 0.15.0) ; seuls les flux N6 rattachés à une session sont lus
- **Source :** `kpi_catalog.rs` l. 216

<a id="trp-tcp-zero-win"></a>
### TRP-006 · Fenêtres nulles (`TRP_TCP_ZERO_WIN`)

- **Définition :** Zero window par flux
- **Numérateur :** fenêtres nulles ; **dénominateur :** flux
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.transport.tcp.zero_window_per_flow`
- **Écart déclaré :** vu de la sonde N6 (oiran-decode 0.15.0) ; seuls les flux N6 rattachés à une session sont lus
- **Source :** `kpi_catalog.rs` l. 217

<a id="trp-tcp-rst-rate"></a>
### TRP-007 · Taux de fermeture par RST (`TRP_TCP_RST_RATE`)

- **Définition :** Flux fermés par RST / flux
- **Numérateur :** flux fermés par RST ; **dénominateur :** flux
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.transport.tcp.rst_ratio`
- **Écart déclaré :** vu de la sonde N6 (oiran-decode 0.15.0) ; seuls les flux N6 rattachés à une session sont lus
- **Source :** `kpi_catalog.rs` l. 218

<a id="trp-tcp-setup-sr"></a>
### TRP-008 · Taux de succès d'ouverture TCP (`TRP_TCP_SETUP_SR`)

- **Définition :** Flux établis / SYN
- **Numérateur :** flux établis ; **dénominateur :** SYN
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.transport.tcp.setup_success_ratio`
- **Écart déclaré :** vu de la sonde N6 (oiran-decode 0.15.0) ; seuls les flux N6 rattachés à une session sont lus
- **Source :** `kpi_catalog.rs` l. 219

<a id="trp-tls-handshake-t"></a>
### TRP-009 · Temps de négociation TLS (`TRP_TLS_HANDSHAKE_T`)

- **Définition :** ClientHello → fin de négociation (ms)
- **Numérateur :** Σ (fin de négociation − ClientHello) ; **dénominateur :** négociations
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.transport.tls.handshake_ms`
- **Écart déclaré :** vu de la sonde N6 (oiran-decode 0.15.0) ; seuls les flux N6 rattachés à une session sont lus
- **Source :** `kpi_catalog.rs` l. 220

<a id="trp-dns-sr"></a>
### TRP-010 · Taux de succès DNS (`TRP_DNS_SR`)

- **Définition :** Réponses sans erreur / requêtes
- **Numérateur :** réponses sans erreur ; **dénominateur :** requêtes
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.transport.dns.success_ratio`
- **Écart déclaré :** vu de la sonde N6 (oiran-decode 0.15.0) ; seuls les flux N6 rattachés à une session sont lus
- **Source :** `kpi_catalog.rs` l. 221

<a id="trp-dns-t"></a>
### TRP-011 · Temps de réponse DNS (`TRP_DNS_T`)

- **Définition :** Requête → réponse (ms)
- **Numérateur :** Σ (réponse − requête) ; **dénominateur :** réponses
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.transport.dns.response_ms`
- **Écart déclaré :** vu de la sonde N6 (oiran-decode 0.15.0) ; seuls les flux N6 rattachés à une session sont lus
- **Source :** `kpi_catalog.rs` l. 222

<a id="trp-user-tput-dl"></a>
### TRP-012 · Débit utile DL (`TRP_USER_TPUT_DL`)

- **Définition :** Octets DL / temps actif, N3 (Mbit/s)
- **Numérateur :** octets DL ; **dénominateur :** temps actif
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.transport.throughput.dl_mbps`
- **Écart déclaré :** mesuré sur N6, pas sur N3 ; durée active = dernier − premier paquet du flux
- **Source :** `kpi_catalog.rs` l. 223

<a id="trp-user-tput-ul"></a>
### TRP-013 · Débit utile UL (`TRP_USER_TPUT_UL`)

- **Définition :** Octets UL / temps actif, N3 (Mbit/s)
- **Numérateur :** octets UL ; **dénominateur :** temps actif
- **Référence :** —
- **État :** calculé (`/kpi/series`) ; `kpi.transport.throughput.ul_mbps`
- **Écart déclaré :** mesuré sur N6, pas sur N3 ; durée active = dernier − premier paquet du flux
- **Source :** `kpi_catalog.rs` l. 224

<a id="trp-volume-by-qos"></a>
### TRP-014 · Volume par QoS (`TRP_VOLUME_BY_QOS`)

- **Définition :** Octets par QFI / 5QI (QCI en LTE)
- **Numérateur :** octets par QFI (compte, durée ou répartition, sans dénominateur)
- **Référence :** —
- **État :** non calculé (ouvert) — N6 ne porte pas de QFI ; le QFI du GTP-U N3 n'est pas rattaché aux flux
- **Source :** `kpi_catalog.rs` l. 225

## REL — Causes de libération

<a id="rel-lte-normal"></a>
### REL-001 · Libérations LTE normales (`REL_LTE_NORMAL`)

- **Définition :** user-inactivity (20), nas normal-release (0), detach (2), ESM #36
- **Numérateur :** E-RAB libérés en classe normale (compte, durée ou répartition, sans dénominateur)
- **Référence :** TS 36.413 §9.2.1.3 ; TS 24.301
- **État :** calculé (`/kpi/series`) ; `kpi.release.lte.normal`
- **Écart déclaré :** bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues
- **Source :** `kpi_catalog.rs` l. 232

<a id="rel-lte-mobility"></a>
### REL-002 · Libérations LTE mobilité (`REL_LTE_MOBILITY`)

- **Définition :** successful-handover (2), x2-ho (35), s1-ho (33/34), interrat-redirection (28), cs-fallback (23)
- **Numérateur :** E-RAB libérés en classe mobilité (compte, durée ou répartition, sans dénominateur)
- **Référence :** TS 36.413 §9.2.1.3 ; TS 24.301
- **État :** calculé (`/kpi/series`) ; `kpi.release.lte.mobility`
- **Écart déclaré :** bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues
- **Source :** `kpi_catalog.rs` l. 233

<a id="rel-lte-abn-radio"></a>
### REL-003 · Libérations LTE anormales radio (`REL_LTE_ABN_RADIO`)

- **Définition :** radio-connection-with-ue-lost (21), failure-in-radio-interface (26), radio-resources-not-available (25), eutran-generated (3), unspecified (0)
- **Numérateur :** E-RAB libérés en classe anormale radio (compte, durée ou répartition, sans dénominateur)
- **Référence :** TS 36.413 §9.2.1.3 ; TS 24.301
- **État :** calculé (`/kpi/series`) ; `kpi.release.lte.abnormal_radio`
- **Écart déclaré :** bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues
- **Source :** `kpi_catalog.rs` l. 234

<a id="rel-lte-abn-core"></a>
### REL-004 · Libérations LTE anormales réseau (`REL_LTE_ABN_CORE`)

- **Définition :** transport-resource-unavailable, authentication-failure (1), overload, UP resources, hardware-failure, ESM #26 / #38
- **Numérateur :** E-RAB libérés en classe anormale réseau (compte, durée ou répartition, sans dénominateur)
- **Référence :** TS 36.413 §9.2.1.3 ; TS 24.301
- **État :** calculé (`/kpi/series`) ; `kpi.release.lte.abnormal_core`
- **Écart déclaré :** bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues
- **Source :** `kpi_catalog.rs` l. 235

<a id="rel-lte-admin"></a>
### REL-005 · Libérations LTE administratives (`REL_LTE_ADMIN`)

- **Définition :** om-intervention (3)
- **Numérateur :** E-RAB libérés en classe administrative (compte, durée ou répartition, sans dénominateur)
- **Référence :** TS 36.413 §9.2.1.3 ; TS 24.301
- **État :** calculé (`/kpi/series`) ; `kpi.release.lte.administrative`
- **Écart déclaré :** bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues
- **Source :** `kpi_catalog.rs` l. 236

<a id="rel-nr-normal"></a>
### REL-006 · Libérations NR normales (`REL_NR_NORMAL`)

- **Définition :** user-inactivity (20), nas normal-release (0), deregister (2), 5GSM #36 / #39
- **Numérateur :** PDU sessions libérées en classe normale (compte, durée ou répartition, sans dénominateur)
- **Référence :** TS 38.413 §9.3.1.2 ; TS 24.501
- **État :** calculé (`/kpi/series`) ; `kpi.release.nr.normal`
- **Écart déclaré :** bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues
- **Source :** `kpi_catalog.rs` l. 237

<a id="rel-nr-mobility"></a>
### REL-007 · Libérations NR mobilité (`REL_NR_MOBILITY`)

- **Définition :** successful-handover (2), xn-ho (33), ng-ho (31/32), redirection (41), ue-context-transfer (35), ims-voice-eps-fallback (36)
- **Numérateur :** PDU sessions libérées en classe mobilité (compte, durée ou répartition, sans dénominateur)
- **Référence :** TS 38.413 §9.3.1.2 ; TS 24.501
- **État :** calculé (`/kpi/series`) ; `kpi.release.nr.mobility`
- **Écart déclaré :** bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues
- **Source :** `kpi_catalog.rs` l. 238

<a id="rel-nr-abn-radio"></a>
### REL-008 · Libérations NR anormales radio (`REL_NR_ABN_RADIO`)

- **Définition :** radio-connection-with-ue-lost (21), failure-in-radio-interface (24), radio-resources-not-available (22), ngran-generated (3), rrc-inactive-not-reachable (40)
- **Numérateur :** PDU sessions libérées en classe anormale radio (compte, durée ou répartition, sans dénominateur)
- **Référence :** TS 38.413 §9.3.1.2 ; TS 24.501
- **État :** calculé (`/kpi/series`) ; `kpi.release.nr.abnormal_radio`
- **Écart déclaré :** bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues
- **Source :** `kpi_catalog.rs` l. 239

<a id="rel-nr-abn-core"></a>
### REL-009 · Libérations NR anormales réseau (`REL_NR_ABN_CORE`)

- **Définition :** 5gc-generated (4), slice-not-supported (39), resources-for-slice (42), auth-failure, overload, hardware, 5GSM #26/#67/#69, 5GMM #22
- **Numérateur :** PDU sessions libérées en classe anormale réseau (compte, durée ou répartition, sans dénominateur)
- **Référence :** TS 38.413 §9.3.1.2 ; TS 24.501
- **État :** calculé (`/kpi/series`) ; `kpi.release.nr.abnormal_core`
- **Écart déclaré :** bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues
- **Source :** `kpi_catalog.rs` l. 240

<a id="rel-nr-reject-sub"></a>
### REL-010 · Refus abonnement NR (`REL_NR_REJECT_SUB`)

- **Définition :** 5GSM #27/#29/#33, 5GMM #7/#11/#12/#62
- **Numérateur :** PDU sessions libérées en classe refus (compte, durée ou répartition, sans dénominateur)
- **Référence :** TS 38.413 §9.3.1.2 ; TS 24.501
- **État :** calculé (`/kpi/series`) ; `kpi.release.nr.reject`
- **Écart déclaré :** seules les causes NAS portées par le message qui libère sont lues ; un refus sans bearer établi n'est pas une libération vue
- **Source :** `kpi_catalog.rs` l. 241

<a id="rel-nr-admin"></a>
### REL-011 · Libérations NR administratives (`REL_NR_ADMIN`)

- **Définition :** om-intervention
- **Numérateur :** PDU sessions libérées en classe administrative (compte, durée ou répartition, sans dénominateur)
- **Référence :** TS 38.413 §9.3.1.2 ; TS 24.501
- **État :** calculé (`/kpi/series`) ; `kpi.release.nr.administrative`
- **Écart déclaré :** bearers libérés (poids) ; seules les libérations d'au moins un bearer établi sont vues
- **Source :** `kpi_catalog.rs` l. 242

<a id="rel-vox-normal"></a>
### REL-012 · Fins d'appel normales (`REL_VOX_NORMAL`)

- **Définition :** BYE Q.850 16/31, CANCEL / 487, 486 / Q.850 17
- **Numérateur :** fins d'appel en classe normale (compte, durée ou répartition, sans dénominateur)
- **Référence :** RFC 3261 ; Q.850
- **État :** calculé (`/kpi/series`) ; `kpi.release.vox.normal`
- **Écart déclaré :** statut final 487 ou 486, ou BYE d'un appel établi : Reason Q.850 16, 31 ou 17, ou sans Reason (decoder-sip 0.3.2)
- **Source :** `kpi_catalog.rs` l. 243

<a id="rel-vox-no-answer"></a>
### REL-013 · Appels sans réponse (`REL_VOX_NO_ANSWER`)

- **Définition :** 480, Q.850 18/19
- **Numérateur :** appels en classe sans réponse (compte, durée ou répartition, sans dénominateur)
- **Référence :** RFC 3261 ; Q.850
- **État :** calculé (`/kpi/series`) ; `kpi.release.vox.no_answer`
- **Écart déclaré :** statut final 480, ou BYE avec Reason Q.850 18 ou 19
- **Source :** `kpi_catalog.rs` l. 244

<a id="rel-vox-abn-radio"></a>
### REL-014 · Fins d'appel anormales radio (`REL_VOX_ABN_RADIO`)

- **Définition :** BYE après coupure RTP
- **Numérateur :** fins d'appel en classe anormale radio (compte, durée ou répartition, sans dénominateur)
- **Référence :** RFC 3261 ; Q.850
- **État :** non décodé — perte et gigue RTP non décodées
- **Source :** `kpi_catalog.rs` l. 245

<a id="rel-vox-abn-core"></a>
### REL-015 · Fins d'appel anormales réseau (`REL_VOX_ABN_CORE`)

- **Définition :** 408, 5xx, Q.850 38/41/102
- **Numérateur :** fins d'appel en classe anormale réseau (compte, durée ou répartition, sans dénominateur)
- **Référence :** RFC 3261 ; Q.850
- **État :** calculé (`/kpi/series`) ; `kpi.release.vox.abnormal_core`
- **Écart déclaré :** statut final 408 ou 5xx, ou BYE avec Reason Q.850 38, 41 ou 102
- **Source :** `kpi_catalog.rs` l. 246

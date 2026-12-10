# Colonnes de la liste des sessions

Cette page décrit chaque clé d'une ligne de la liste des sessions : son type, les producteurs qui la publient et la fonction qui la calcule. Une clé n'est **jamais inventée** : un producteur qui n'a pas vu la valeur ne publie pas la clé, et le Web affiche alors « — ».

- **Version décrite :** celle de l'Analyzer qui sert cette page (`GET /api/v1/docs`, champ `analyzer_version`). Les lignes de code citées ont été relevées sur le commit `a13bc7e` (2.62.0).
- **Catalogue des colonnes :** `OIRAN/apps/api/src/session_catalog.rs`, `columns_catalog` (l. 56-317). Les clés toujours présentes sont listées dans `ALWAYS_PRESENT_COLUMNS` (l. 43-48).
- **Producteurs** (`OIRAN/apps/api/src/lib.rs`) :
  - `session_summary` (l. 6083), pour l'historique 5G ;
  - `live_session_summary` (l. 6210), pour les captures en direct et l'import continu ;
  - `lte_session_summary` (l. 6329), pour les preuves LTE.
- **Projection `columns` de `POST /sessions/filter` :** une clé hors catalogue y est refusée (400 `UNKNOWN_COLUMN`, `lib.rs` l. 9143-9151).

| Clé | Type | Producteurs |
|---|---|---|
| [`session_id`](#session_id) | texte | 5G, live, LTE |
| [`dataset_id`](#dataset_id) | texte | 5G, live, LTE |
| [`dataset_kind`](#dataset_kind) | texte | 5G, live, LTE |
| [`technology`](#technology) | texte | 5G, live, LTE |
| [`ue_pseudonym`](#ue_pseudonym) | texte | 5G, live, LTE |
| [`subscriber_pseudonym`](#subscriber_pseudonym) | texte | 5G, live, LTE |
| [`ue_context_id`](#ue_context_id) | texte | 5G, live |
| [`pdu_session_id`](#pdu_session_id) | texte | 5G, live, LTE |
| [`serving_node`](#serving_node) | texte | 5G, live, LTE |
| [`serving_ran_node`](#serving_ran_node) | texte | 5G, live, LTE |
| [`core_node`](#core_node) | texte | 5G, live, LTE |
| [`procedure`](#procedure) | texte | 5G, live, LTE |
| [`start_timestamp`](#start_timestamp) | texte | 5G, live, LTE |
| [`end_timestamp`](#end_timestamp) | texte | 5G, live, LTE |
| [`interfaces`](#interfaces) | liste | 5G, live, LTE |
| [`message_count`](#message_count) | entier | 5G, live, LTE |
| [`source_event_count`](#source_event_count) | entier | 5G, live, LTE |
| [`background_event_count`](#background_event_count) | entier | 5G, live, LTE |
| [`correlation_status`](#correlation_status) | texte | 5G, live, LTE |
| [`decode_completeness`](#decode_completeness) | objet | 5G, live, LTE |
| [`state`](#state) | texte | 5G, live, LTE |
| [`runtime_evidence`](#runtime_evidence) | objet | live |
| [`identities`](#identities) | objet | 5G, live, LTE |
| [`subscriber_session_count`](#subscriber_session_count) | entier | 5G, live |
| [`previous_session_id`](#previous_session_id) | texte | 5G, live |
| [`next_session_id`](#next_session_id) | texte | 5G, live |
| [`cell`](#cell) | texte | 5G, live |
| [`cell_scope`](#cell_scope) | texte | 5G, live |
| [`result`](#result) | texte | 5G, live |
| [`failure_causes`](#failure_causes) | liste | 5G, live |
| [`failure_step`](#failure_step) | texte | 5G, live |
| [`session_type`](#session_type) | texte | 5G, live |
| [`tac`](#tac) | texte | 5G, live |
| [`dnn`](#dnn) | texte | 5G, live |
| [`qfi`](#qfi) | texte | 5G, live |
| [`registration_setup_ms`](#registration_setup_ms) | entier | 5G, live |
| [`pdu_setup_ms`](#pdu_setup_ms) | entier | 5G, live |
| [`interface_events`](#interface_events) | liste | 5G, live |
| [`traffic`](#traffic) | liste | 5G, live |
| [`traffic_main`](#traffic_main) | texte | 5G, live |
| [`app_main`](#app_main) | texte | 5G, live |
| [`app_categories`](#app_categories) | liste | 5G, live |
| [`user_plane_packets`](#user_plane_packets) | entier | LTE |
| [`limitations`](#limitations) | liste | LTE |
| [`core_type`](#core_type) | texte | 5G, live |
| [`amf_id`](#amf_id) | texte | 5G, live |
| [`snssai`](#snssai) | texte | 5G, live |
| [`qos`](#qos) | texte | 5G, live |
| [`apn`](#apn) | texte | 5G, live |
| [`ebi`](#ebi) | texte | 5G, live |
| [`pdu_session_type`](#pdu_session_type) | texte | 5G, live |
| [`registration_type`](#registration_type) | texte | 5G, live |
| [`cell_first`](#cell_first) | texte | 5G, live |
| [`cell_plmn`](#cell_plmn) | texte | 5G, live |
| [`handover_count`](#handover_count) | entier | 5G, live |
| [`release_cause`](#release_cause) | texte | 5G, live |
| [`release_cause_kind`](#release_cause_kind) | texte | 5G, live |
| [`release_cause_label`](#release_cause_label) | texte | 5G, live |

<a id="session_id"></a>
## `session_id`

- **Type :** texte. **Producteurs :** 5G, live, LTE.
- Identifiant canonique de la session. Toujours présent.
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210), `lte_session_summary` (l. 6329).

<a id="dataset_id"></a>
## `dataset_id`

- **Type :** texte. **Producteurs :** 5G, live, LTE.
- Dataset propriétaire de la session. Toujours présent.
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210), `lte_session_summary` (l. 6329).

<a id="dataset_kind"></a>
## `dataset_kind`

- **Type :** texte. **Producteurs :** 5G, live, LTE.
- Nature du dataset : HISTORICAL, CAPTURED_LIVE, EVIDENCE, DERIVED, RECOVERED, ou SYNTHETIC pour un dataset fictif. Toujours présent.
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210), `lte_session_summary` (l. 6329).

<a id="technology"></a>
## `technology`

- **Type :** texte. **Producteurs :** 5G, live, LTE.
- « 5G SA » ou « LTE ». Toujours présent.
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210), `lte_session_summary` (l. 6329).

<a id="ue_pseudonym"></a>
## `ue_pseudonym`

- **Type :** texte. **Producteurs :** 5G, live, LTE.
- Pseudonyme de l'UE dans la session.
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210), `lte_session_summary` (l. 6329).

<a id="subscriber_pseudonym"></a>
## `subscriber_pseudonym`

- **Type :** texte. **Producteurs :** 5G, live, LTE.
- Pseudonyme de l'abonné, commun à ses sessions.
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210), `lte_session_summary` (l. 6329).

<a id="ue_context_id"></a>
## `ue_context_id`

- **Type :** texte. **Producteurs :** 5G, live.
- Contexte UE 5G (contexte NGAP).
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210).

<a id="pdu_session_id"></a>
## `pdu_session_id`

- **Type :** texte. **Producteurs :** 5G, live, LTE.
- PDU Session ID en 5G, EPS Bearer ID en LTE.
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210), `lte_session_summary` (l. 6329).

<a id="serving_node"></a>
## `serving_node`

- **Type :** texte. **Producteurs :** 5G, live, LTE.
- Résumé du nœud radio. Conservé pour compatibilité, égal à `serving_ran_node`.
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210), `lte_session_summary` (l. 6329).

<a id="serving_ran_node"></a>
## `serving_ran_node`

- **Type :** texte. **Producteurs :** 5G, live, LTE.
- Nœud radio (gNB ou eNB).
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210), `lte_session_summary` (l. 6329).

<a id="core_node"></a>
## `core_node`

- **Type :** texte. **Producteurs :** 5G, live, LTE.
- Nœud cœur (AMF ou MME).
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210), `lte_session_summary` (l. 6329).

<a id="procedure"></a>
## `procedure`

- **Type :** texte. **Producteurs :** 5G, live, LTE.
- Noms des groupes de procédures de la session, joints par « + », sans « Background / Lifecycle ». Ce sont les libellés grossiers de `procedure_group`, à ne pas confondre avec le registre des procédures (page Procédures).
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210) ; `OIRAN/apps/api/src/lib.rs` l. 6198.

<a id="start_timestamp"></a>
## `start_timestamp`

- **Type :** texte. **Producteurs :** 5G, live, LTE.
- Début de la session, en ISO 8601.
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210), `lte_session_summary` (l. 6329).

<a id="end_timestamp"></a>
## `end_timestamp`

- **Type :** texte. **Producteurs :** 5G, live, LTE.
- Fin de la session, en ISO 8601.
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210), `lte_session_summary` (l. 6329).

<a id="interfaces"></a>
## `interfaces`

- **Type :** liste. **Producteurs :** 5G, live, LTE.
- Interfaces observées (N2, N3, N4, SBI, S1-MME, S1-U, S11…).
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210), `lte_session_summary` (l. 6329).

<a id="message_count"></a>
## `message_count`

- **Type :** entier. **Producteurs :** 5G, live, LTE.
- Nombre d'events rattachés à la session.
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210), `lte_session_summary` (l. 6329).

<a id="source_event_count"></a>
## `source_event_count`

- **Type :** entier. **Producteurs :** 5G, live, LTE.
- Nombre d'events vus avant le rattachement.
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210), `lte_session_summary` (l. 6329).

<a id="background_event_count"></a>
## `background_event_count`

- **Type :** entier. **Producteurs :** 5G, live, LTE.
- Nombre d'events de cycle de vie (arrière-plan).
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210), `lte_session_summary` (l. 6329).

<a id="correlation_status"></a>
## `correlation_status`

- **Type :** texte. **Producteurs :** 5G, live, LTE.
- Résultat de la corrélation de bout en bout.
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210), `lte_session_summary` (l. 6329).

<a id="decode_completeness"></a>
## `decode_completeness`

- **Type :** objet. **Producteurs :** 5G, live, LTE.
- `{decoded, partial, unresolved_fields}`. Le Web l'affiche en pourcentage.
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210), `lte_session_summary` (l. 6329).

<a id="state"></a>
## `state`

- **Type :** texte. **Producteurs :** 5G, live, LTE.
- ACTIVE_WITH_USER_PLANE, RELEASED, INCOMPLETE, HISTORICAL_CONTEXT ou UNKNOWN.
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210), `lte_session_summary` (l. 6329).

<a id="runtime_evidence"></a>
## `runtime_evidence`

- **Type :** objet. **Producteurs :** live.
- Contexte de capture en direct : époque observée, provenance, adresse UE, TEID, sens.
- **Source :** `live_session_summary` (l. 6210).

<a id="identities"></a>
## `identities`

- **Type :** objet. **Producteurs :** 5G, live, LTE.
- Résumé des identités, en pseudonymes (SUPI, GUTI, TMSI, IMEI).
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210), `lte_session_summary` (l. 6329).

<a id="subscriber_session_count"></a>
## `subscriber_session_count`

- **Type :** entier. **Producteurs :** 5G, live.
- Nombre de sessions du même abonné.
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210).

<a id="previous_session_id"></a>
## `previous_session_id`

- **Type :** texte. **Producteurs :** 5G, live.
- Session précédente du même abonné.
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210).

<a id="next_session_id"></a>
## `next_session_id`

- **Type :** texte. **Producteurs :** 5G, live.
- Session suivante du même abonné.
- **Source :** `session_summary` (l. 6083), `live_session_summary` (l. 6210).

<a id="cell"></a>
## `cell`

- **Type :** texte. **Producteurs :** 5G, live.
- Dernière cellule NR vue (NCI, ULI).
- **Source :** `add_session_cell` (l. 5882-5887).

<a id="cell_scope"></a>
## `cell_scope`

- **Type :** texte. **Producteurs :** 5G, live.
- Portée de `cell` : `last_seen`.
- **Source :** `add_session_cell` (l. 5882-5887).

<a id="result"></a>
## `result`

- **Type :** texte. **Producteurs :** 5G, live.
- FAILURE si un échec est observé, sinon NO_FAILURE_OBSERVED.
- **Source :** `add_session_xdr` (l. 5775-5823).

<a id="failure_causes"></a>
## `failure_causes`

- **Type :** liste. **Producteurs :** 5G, live.
- Causes d'échec, en `{domain, value}`. Les fins normales n'y sont pas.
- **Source :** `add_session_xdr` (l. 5775-5823).

<a id="failure_step"></a>
## `failure_step`

- **Type :** texte. **Producteurs :** 5G, live.
- Première procédure en échec.
- **Source :** `add_session_xdr` (l. 5775-5823).

<a id="session_type"></a>
## `session_type`

- **Type :** texte. **Producteurs :** 5G, live.
- DATA si une session PDU est vue, sinon SIGNALLING.
- **Source :** `add_session_xdr` (l. 5775-5823).

<a id="tac"></a>
## `tac`

- **Type :** texte. **Producteurs :** 5G, live.
- TAC de la dernière ULI.
- **Source :** `add_session_xdr` (l. 5775-5823).

<a id="dnn"></a>
## `dnn`

- **Type :** texte. **Producteurs :** 5G, live.
- Dernier DNN vu (NAS).
- **Source :** `add_session_xdr` (l. 5775-5823).

<a id="qfi"></a>
## `qfi`

- **Type :** texte. **Producteurs :** 5G, live.
- Dernier QFI vu (GTP-U).
- **Source :** `add_session_xdr` (l. 5775-5823).

<a id="registration_setup_ms"></a>
## `registration_setup_ms`

- **Type :** entier. **Producteurs :** 5G, live.
- Délai de Registration Request à Registration Accept.
- **Source :** `add_session_xdr` (l. 5775-5823).

<a id="pdu_setup_ms"></a>
## `pdu_setup_ms`

- **Type :** entier. **Producteurs :** 5G, live.
- Délai de PDU Session Establishment Request à Accept.
- **Source :** `add_session_xdr` (l. 5775-5823).

<a id="interface_events"></a>
## `interface_events`

- **Type :** liste. **Producteurs :** 5G, live.
- Nombre d'events par interface.
- **Source :** `add_session_xdr` (l. 5775-5823).

<a id="traffic"></a>
## `traffic`

- **Type :** liste. **Producteurs :** 5G, live.
- Trafic N6 par catégorie (octets montants et descendants, flux).
- **Source :** `add_session_xdr` (l. 5775-5823).

<a id="traffic_main"></a>
## `traffic_main`

- **Type :** texte. **Producteurs :** 5G, live.
- Catégorie de trafic principale, déduite des ports.
- **Source :** `add_session_xdr` (l. 5775-5823).

<a id="app_main"></a>
## `app_main`

- **Type :** texte. **Producteurs :** 5G, live.
- Application principale, déduite du SNI ou du DNS.
- **Source :** `add_session_xdr` (l. 5775-5823).

<a id="app_categories"></a>
## `app_categories`

- **Type :** liste. **Producteurs :** 5G, live. **Depuis l'Analyzer 2.67.0.**
- Catégories d'application vues dans la session (`app_category` des flux `N6-FLOW`, table version 2), triées par nom et sans doublon. Absente si aucun flux n'est classé.
- **Source :** `session_traffic` et `add_session_xdr` (`lib.rs`).

<a id="user_plane_packets"></a>
## `user_plane_packets`

- **Type :** entier. **Producteurs :** LTE.
- Nombre de paquets du plan utilisateur LTE.
- **Source :** `lte_session_summary` (l. 6329).

<a id="limitations"></a>
## `limitations`

- **Type :** liste. **Producteurs :** LTE.
- Limites déclarées de la preuve LTE.
- **Source :** `lte_session_summary` (l. 6329).

<a id="core_type"></a>
## `core_type`

- **Type :** texte. **Producteurs :** 5G, live.
- « 5GC » si du NGAP est vu ; « EPC » si du S1AP ou du GTPv2-C est vu.
- **Source :** `add_session_investigation` (l. 5974-6081). Ajoutée en 2.60.0.

<a id="amf_id"></a>
## `amf_id`

- **Type :** texte. **Producteurs :** 5G, live.
- Dernier GUAMI, au format `région/set/pointeur`.
- **Source :** `add_session_investigation` (l. 5974-6081). Ajoutée en 2.60.0.

<a id="snssai"></a>
## `snssai`

- **Type :** texte. **Producteurs :** 5G, live.
- S-NSSAI vue dans le NAS : `sst` ou `sst-sd`.
- **Source :** `add_session_investigation` (l. 5974-6081). Ajoutée en 2.60.0.

<a id="qos"></a>
## `qos`

- **Type :** texte. **Producteurs :** 5G, live.
- `5QI=<n>` (NGAP), sinon `QCI=<n>` (S1AP).
- **Source :** `add_session_investigation` (l. 5974-6081). Ajoutée en 2.60.0.

<a id="apn"></a>
## `apn`

- **Type :** texte. **Producteurs :** 5G, live.
- APN GTPv2-C.
- **Source :** `add_session_investigation` (l. 5974-6081). Ajoutée en 2.60.0.

<a id="ebi"></a>
## `ebi`

- **Type :** texte. **Producteurs :** 5G, live.
- EBI GTPv2-C.
- **Source :** `add_session_investigation` (l. 5974-6081). Ajoutée en 2.60.0.

<a id="pdu_session_type"></a>
## `pdu_session_type`

- **Type :** texte. **Producteurs :** 5G, live.
- Type de PDU dans le NAS : IPv4, IPv6, IPv4v6, Unstructured ou Ethernet.
- **Source :** `add_session_investigation` (l. 5974-6081). Ajoutée en 2.60.0.

<a id="registration_type"></a>
## `registration_type`

- **Type :** texte. **Producteurs :** 5G, live.
- Premier type de registration 5GS, sinon type d'attach EPS.
- **Source :** `add_session_investigation` (l. 5974-6081). Ajoutée en 2.60.0.

<a id="cell_first"></a>
## `cell_first`

- **Type :** texte. **Producteurs :** 5G, live.
- Première cellule NR vue (`cell` garde la dernière).
- **Source :** `add_session_investigation` (l. 5974-6081). Ajoutée en 2.60.0.

<a id="cell_plmn"></a>
## `cell_plmn`

- **Type :** texte. **Producteurs :** 5G, live.
- PLMN de la dernière ULI, au format `mcc-mnc`.
- **Source :** `add_session_investigation` (l. 5974-6081). Ajoutée en 2.60.0.

<a id="handover_count"></a>
## `handover_count`

- **Type :** entier. **Producteurs :** 5G, live.
- Nombre de HandoverNotify et de PathSwitchRequest vus. Absent s'il n'y en a aucun.
- **Source :** `add_session_investigation` (l. 5974-6081). Ajoutée en 2.60.0.

<a id="release_cause"></a>
## `release_cause`

- **Type :** texte. **Producteurs :** 5G, live.
- **Dernière** cause vue dans la session, échec ou fin normale, au format `domaine:valeur`.
- **Source :** `add_session_investigation` (l. 5974-6081) ; `session_last_cause`, `session_filters.rs`. Ajoutée en 2.60.0.

<a id="release_cause_kind"></a>
## `release_cause_kind`

- **Type :** texte. **Producteurs :** 5G, live.
- `normal` ou `failure`, selon la nature de `release_cause`.
- **Source :** `add_session_investigation` (l. 5974-6081). Ajoutée en 2.60.0.

<a id="release_cause_label"></a>
## `release_cause_label`

- **Type :** texte. **Producteurs :** 5G, live.
- Le libellé 3GPP de `release_cause`, par exemple `radioNetwork · handover-desirable-for-radio-reason (16)` pour une cause S1AP publiée en `cause_aper=0x0200`. Absente si la valeur n'est pas dans une énumération connue.
- **La valeur `release_cause` ne change pas** : filtres, critères et KPI la lisent telle quelle. Chaque entrée de `failure_causes` porte de même un `label`, et l'IE `Cause` de l'arbre servi aussi.
- **Source :** `enumerations::cause_label`, appelée par `add_session_investigation`. Ajoutée en 2.66.0 (cœur OIRAN-POLARIS #14 7569649162 §2, décision C2).

<a id="limites-connues"></a>
## Limites connues

- **Corrigé en Analyzer 2.63.1 :** les 13 clés ajoutées en 2.60.0 (`core_type`, `amf_id`, `snssai`, `qos`, `apn`, `ebi`, `pdu_session_type`, `registration_type`, `cell_first`, `cell_plmn`, `handover_count`, `release_cause`, `release_cause_kind`) figurent dans `columns_catalog` (`session_catalog.rs`). `GET /sessions/catalog` les annonce et la projection `columns` les accepte. Une garde vérifie que chaque clé publiée sur une ligne y figure (`every_published_session_key_is_in_the_columns_catalog_2_63_1`).
- **Colonnes du référentiel des cellules** (`city`, `plaque`, `dor`, `vendor`, `site_type`, `arcep_category`, `height`, `azimuth`) et **filtres par colonne** `col.<clé>` : prévus en Analyzer 2.60.2. Ils ne sont pas servis dans la version décrite.

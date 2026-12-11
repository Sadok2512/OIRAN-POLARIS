# 3. Sessions et colonnes

> Ce que contient chaque colonne de la liste des sessions.
> Pour chaque clé : sa définition, son producteur, un exemple et ses limites.
> Une clé n'est jamais inventée : si la valeur n'a pas été vue, la colonne affiche « — ».

## 3.1 Une session

Une session est un contexte UE et une session PDU (5G), ou une session LTE. Elle porte les messages, les procédures et les causes vus pour cet UE. Les procédures sont décrites au chapitre [5. Procédures](procedures.md).

## 3.2 Producteurs

| Producteur | Sessions concernées |
|---|---|
| 5G | Historique 5G publié. |
| live | Captures en direct et import continu. |
| LTE | Sessions LTE construites hors ligne. |

Le menu « Colonnes » du Web propose les clés du catalogue de colonnes. Une clé hors catalogue est refusée par la projection `columns` de `POST /sessions/filter` (400 `UNKNOWN_COLUMN`).

*Source : `apps/api/src/session_catalog.rs` (`columns_catalog`) ; `apps/api/src/lib.rs` (`session_summary`, `live_session_summary`, `lte_session_summary`).*

## 3.3 Liste des colonnes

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

## 3.4 Fiches

<a id="session_id"></a>
### 3.4.1 `session_id`

- **Définition :** Identifiant canonique de la session. Toujours présent.
- **Calcul :** Texte, publié par : 5G, live, LTE.
- **Exemple :** `5g-ctx-…-pdu-1`
- **Limites :** aucune : la clé est toujours présente.
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`), `lte_session_summary` (`lib.rs:6467`)*

<a id="dataset_id"></a>
### 3.4.2 `dataset_id`

- **Définition :** Dataset propriétaire de la session. Toujours présent.
- **Calcul :** Texte, publié par : 5G, live, LTE.
- **Exemple :** —
- **Limites :** aucune : la clé est toujours présente.
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`), `lte_session_summary` (`lib.rs:6467`)*

<a id="dataset_kind"></a>
### 3.4.3 `dataset_kind`

- **Définition :** Nature du dataset : HISTORICAL, CAPTURED_LIVE, EVIDENCE, DERIVED, RECOVERED, ou SYNTHETIC pour un dataset fictif. Toujours présent.
- **Calcul :** Texte, publié par : 5G, live, LTE.
- **Exemple :** `HISTORICAL`
- **Limites :** aucune : la clé est toujours présente.
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`), `lte_session_summary` (`lib.rs:6467`)*

<a id="technology"></a>
### 3.4.4 `technology`

- **Définition :** « 5G SA » ou « LTE ». Toujours présent.
- **Calcul :** Texte, publié par : 5G, live, LTE.
- **Exemple :** `5G SA`
- **Limites :** aucune : la clé est toujours présente.
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`), `lte_session_summary` (`lib.rs:6467`)*

<a id="ue_pseudonym"></a>
### 3.4.5 `ue_pseudonym`

- **Définition :** Pseudonyme de l'UE dans la session.
- **Calcul :** Texte, publié par : 5G, live, LTE.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`), `lte_session_summary` (`lib.rs:6467`)*

<a id="subscriber_pseudonym"></a>
### 3.4.6 `subscriber_pseudonym`

- **Définition :** Pseudonyme de l'abonné, commun à ses sessions.
- **Calcul :** Texte, publié par : 5G, live, LTE.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`), `lte_session_summary` (`lib.rs:6467`)*

<a id="ue_context_id"></a>
### 3.4.7 `ue_context_id`

- **Définition :** Contexte UE 5G (contexte NGAP).
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`)*

<a id="pdu_session_id"></a>
### 3.4.8 `pdu_session_id`

- **Définition :** PDU Session ID en 5G, EPS Bearer ID en LTE.
- **Calcul :** Texte, publié par : 5G, live, LTE.
- **Exemple :** `1`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`), `lte_session_summary` (`lib.rs:6467`)*

<a id="serving_node"></a>
### 3.4.9 `serving_node`

- **Définition :** Résumé du nœud radio. Conservé pour compatibilité, égal à `serving_ran_node`.
- **Calcul :** Texte, publié par : 5G, live, LTE.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`), `lte_session_summary` (`lib.rs:6467`)*

<a id="serving_ran_node"></a>
### 3.4.10 `serving_ran_node`

- **Définition :** Nœud radio (gNB ou eNB).
- **Calcul :** Texte, publié par : 5G, live, LTE.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`), `lte_session_summary` (`lib.rs:6467`)*

<a id="core_node"></a>
### 3.4.11 `core_node`

- **Définition :** Nœud cœur (AMF ou MME).
- **Calcul :** Texte, publié par : 5G, live, LTE.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`), `lte_session_summary` (`lib.rs:6467`)*

<a id="procedure"></a>
### 3.4.12 `procedure`

- **Définition :** Noms des groupes de procédures de la session, joints par « + », sans « Background / Lifecycle ». Ce sont les libellés grossiers de `procedure_group`, à ne pas confondre avec le registre des procédures (page Procédures).
- **Calcul :** Texte, publié par : 5G, live, LTE.
- **Exemple :** `PDU Session Establishment`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`) ; `OIRAN/apps/api/src/lib.rs` l. 6198*

<a id="start_timestamp"></a>
### 3.4.13 `start_timestamp`

- **Définition :** Début de la session, en ISO 8601.
- **Calcul :** Texte, publié par : 5G, live, LTE.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`), `lte_session_summary` (`lib.rs:6467`)*

<a id="end_timestamp"></a>
### 3.4.14 `end_timestamp`

- **Définition :** Fin de la session, en ISO 8601.
- **Calcul :** Texte, publié par : 5G, live, LTE.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`), `lte_session_summary` (`lib.rs:6467`)*

<a id="interfaces"></a>
### 3.4.15 `interfaces`

- **Définition :** Interfaces observées (N2, N3, N4, SBI, S1-MME, S1-U, S11…).
- **Calcul :** Liste, publié par : 5G, live, LTE.
- **Exemple :** `["N2", "N3"]`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`), `lte_session_summary` (`lib.rs:6467`)*

<a id="message_count"></a>
### 3.4.16 `message_count`

- **Définition :** Nombre d'events rattachés à la session.
- **Calcul :** Entier, publié par : 5G, live, LTE.
- **Exemple :** `14`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`), `lte_session_summary` (`lib.rs:6467`)*

<a id="source_event_count"></a>
### 3.4.17 `source_event_count`

- **Définition :** Nombre d'events vus avant le rattachement.
- **Calcul :** Entier, publié par : 5G, live, LTE.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`), `lte_session_summary` (`lib.rs:6467`)*

<a id="background_event_count"></a>
### 3.4.18 `background_event_count`

- **Définition :** Nombre d'events de cycle de vie (arrière-plan).
- **Calcul :** Entier, publié par : 5G, live, LTE.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`), `lte_session_summary` (`lib.rs:6467`)*

<a id="correlation_status"></a>
### 3.4.19 `correlation_status`

- **Définition :** Résultat de la corrélation de bout en bout.
- **Calcul :** Texte, publié par : 5G, live, LTE.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`), `lte_session_summary` (`lib.rs:6467`)*

<a id="decode_completeness"></a>
### 3.4.20 `decode_completeness`

- **Définition :** `{decoded, partial, unresolved_fields}`. Le Web l'affiche en pourcentage.
- **Calcul :** Objet, publié par : 5G, live, LTE.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`), `lte_session_summary` (`lib.rs:6467`)*

<a id="state"></a>
### 3.4.21 `state`

- **Définition :** ACTIVE_WITH_USER_PLANE, RELEASED, INCOMPLETE, HISTORICAL_CONTEXT ou UNKNOWN.
- **Calcul :** Texte, publié par : 5G, live, LTE.
- **Exemple :** `CLOSED`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`), `lte_session_summary` (`lib.rs:6467`)*

<a id="runtime_evidence"></a>
### 3.4.22 `runtime_evidence`

- **Définition :** Contexte de capture en direct : époque observée, provenance, adresse UE, TEID, sens.
- **Calcul :** Objet, publié par : live.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `live_session_summary` (`lib.rs:6348`)*

<a id="identities"></a>
### 3.4.23 `identities`

- **Définition :** Résumé des identités, en pseudonymes (SUPI, GUTI, TMSI, IMEI).
- **Calcul :** Objet, publié par : 5G, live, LTE.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`), `lte_session_summary` (`lib.rs:6467`)*

<a id="subscriber_session_count"></a>
### 3.4.24 `subscriber_session_count`

- **Définition :** Nombre de sessions du même abonné.
- **Calcul :** Entier, publié par : 5G, live.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`)*

<a id="previous_session_id"></a>
### 3.4.25 `previous_session_id`

- **Définition :** Session précédente du même abonné.
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`)*

<a id="next_session_id"></a>
### 3.4.26 `next_session_id`

- **Définition :** Session suivante du même abonné.
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_summary` (`lib.rs:6221`), `live_session_summary` (`lib.rs:6348`)*

<a id="cell"></a>
### 3.4.27 `cell`

- **Définition :** Dernière cellule NR vue (NCI, ULI).
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_cell` (`lib.rs:6016`)*

<a id="cell_scope"></a>
### 3.4.28 `cell_scope`

- **Définition :** Portée de `cell` : `last_seen`.
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_cell` (`lib.rs:6016`)*

<a id="result"></a>
### 3.4.29 `result`

- **Définition :** FAILURE si un échec est observé, sinon NO_FAILURE_OBSERVED.
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** `SUCCESS`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_xdr` (`lib.rs:5905`)*

<a id="failure_causes"></a>
### 3.4.30 `failure_causes`

- **Définition :** Causes d'échec, en `{domain, value}`. Les fins normales n'y sont pas.
- **Calcul :** Liste, publié par : 5G, live.
- **Exemple :** `[{"domain": "5GMM", "value": "7"}]`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_xdr` (`lib.rs:5905`)*

<a id="failure_step"></a>
### 3.4.31 `failure_step`

- **Définition :** Première procédure en échec.
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_xdr` (`lib.rs:5905`)*

<a id="session_type"></a>
### 3.4.32 `session_type`

- **Définition :** DATA si une session PDU est vue, sinon SIGNALLING.
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** `DATA`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_xdr` (`lib.rs:5905`)*

<a id="tac"></a>
### 3.4.33 `tac`

- **Définition :** TAC de la dernière ULI.
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** `000001`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_xdr` (`lib.rs:5905`)*

<a id="dnn"></a>
### 3.4.34 `dnn`

- **Définition :** Dernier DNN vu (NAS).
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** `internet`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_xdr` (`lib.rs:5905`)*

<a id="qfi"></a>
### 3.4.35 `qfi`

- **Définition :** Dernier QFI vu (GTP-U).
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** `1`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_xdr` (`lib.rs:5905`)*

<a id="registration_setup_ms"></a>
### 3.4.36 `registration_setup_ms`

- **Définition :** Délai de Registration Request à Registration Accept.
- **Calcul :** Entier, publié par : 5G, live.
- **Exemple :** `40`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_xdr` (`lib.rs:5905`)*

<a id="pdu_setup_ms"></a>
### 3.4.37 `pdu_setup_ms`

- **Définition :** Délai de PDU Session Establishment Request à Accept.
- **Calcul :** Entier, publié par : 5G, live.
- **Exemple :** `120`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_xdr` (`lib.rs:5905`)*

<a id="interface_events"></a>
### 3.4.38 `interface_events`

- **Définition :** Nombre d'events par interface.
- **Calcul :** Liste, publié par : 5G, live.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_xdr` (`lib.rs:5905`)*

<a id="traffic"></a>
### 3.4.39 `traffic`

- **Définition :** Trafic N6 par catégorie (octets montants et descendants, flux).
- **Calcul :** Liste, publié par : 5G, live.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_xdr` (`lib.rs:5905`)*

<a id="traffic_main"></a>
### 3.4.40 `traffic_main`

- **Définition :** Catégorie de trafic principale, déduite des ports.
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** `Web (TLS)`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_xdr` (`lib.rs:5905`)*

<a id="app_main"></a>
### 3.4.41 `app_main`

- **Définition :** Application principale, déduite du SNI ou du DNS.
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** `Video`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_xdr` (`lib.rs:5905`)*

<a id="app_categories"></a>
### 3.4.41.1 `app_categories`

- **Définition :** catégories d'usage vues dans les flux de la session.
- **Calcul :** liste, publiée par : 5G, live. Triée par nom, sans doublon. Voir [7. Classification](classification.md).
- **Exemple :** `["Video", "Web"]`
- **Limites :** absente quand aucun flux n'est classé ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `session_traffic` et `add_session_xdr` (`apps/api/src/lib.rs`)*

<a id="user_plane_packets"></a>
### 3.4.42 `user_plane_packets`

- **Définition :** Nombre de paquets du plan utilisateur LTE.
- **Calcul :** Entier, publié par : LTE.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `lte_session_summary` (`lib.rs:6467`)*

<a id="limitations"></a>
### 3.4.43 `limitations`

- **Définition :** Limites déclarées de la preuve LTE.
- **Calcul :** Liste, publié par : LTE.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `lte_session_summary` (`lib.rs:6467`)*

<a id="core_type"></a>
### 3.4.44 `core_type`

- **Définition :** « 5GC » si du NGAP est vu ; « EPC » si du S1AP ou du GTPv2-C est vu.
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** `5GC`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_investigation` (`lib.rs:6108`).60.0*

<a id="amf_id"></a>
### 3.4.45 `amf_id`

- **Définition :** Dernier GUAMI, au format `région/set/pointeur`.
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_investigation` (`lib.rs:6108`).60.0*

<a id="snssai"></a>
### 3.4.46 `snssai`

- **Définition :** S-NSSAI vue dans le NAS : `sst` ou `sst-sd`.
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** `1-000001`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_investigation` (`lib.rs:6108`).60.0*

<a id="qos"></a>
### 3.4.47 `qos`

- **Définition :** `5QI=<n>` (NGAP), sinon `QCI=<n>` (S1AP).
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** `9`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_investigation` (`lib.rs:6108`).60.0*

<a id="apn"></a>
### 3.4.48 `apn`

- **Définition :** APN GTPv2-C.
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_investigation` (`lib.rs:6108`).60.0*

<a id="ebi"></a>
### 3.4.49 `ebi`

- **Définition :** EBI GTPv2-C.
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_investigation` (`lib.rs:6108`).60.0*

<a id="pdu_session_type"></a>
### 3.4.50 `pdu_session_type`

- **Définition :** Type de PDU dans le NAS : IPv4, IPv6, IPv4v6, Unstructured ou Ethernet.
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** `IPv4`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_investigation` (`lib.rs:6108`).60.0*

<a id="registration_type"></a>
### 3.4.51 `registration_type`

- **Définition :** Premier type de registration 5GS, sinon type d'attach EPS.
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** `initial`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_investigation` (`lib.rs:6108`).60.0*

<a id="cell_first"></a>
### 3.4.52 `cell_first`

- **Définition :** Première cellule NR vue (`cell` garde la dernière).
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** —
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_investigation` (`lib.rs:6108`).60.0*

<a id="cell_plmn"></a>
### 3.4.53 `cell_plmn`

- **Définition :** PLMN de la dernière ULI, au format `mcc-mnc`.
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** `001-01`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_investigation` (`lib.rs:6108`).60.0*

<a id="handover_count"></a>
### 3.4.54 `handover_count`

- **Définition :** Nombre de HandoverNotify et de PathSwitchRequest vus. Absent s'il n'y en a aucun.
- **Calcul :** Entier, publié par : 5G, live.
- **Exemple :** `2`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_investigation` (`lib.rs:6108`).60.0*

<a id="release_cause"></a>
### 3.4.55 `release_cause`

- **Définition :** **Dernière** cause vue dans la session, échec ou fin normale, au format `domaine:valeur`.
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** `NGAP:radioNetwork/user-inactivity`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_investigation` (`lib.rs:6108`) ; `session_last_cause`, `session_filters.rs`.60.0*

<a id="release_cause_kind"></a>
### 3.4.56 `release_cause_kind`

- **Définition :** `normal` ou `failure`, selon la nature de `release_cause`.
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** `normal`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `add_session_investigation` (`lib.rs:6108`).60.0*

<a id="release_cause_label"></a>
### 3.4.57 `release_cause_label`

- **Définition :** Le libellé 3GPP de `release_cause`, par exemple `radioNetwork · handover-desirable-for-radio-reason (16)` pour une cause S1AP publiée en `cause_aper=0x0200`. Absente si la valeur n'est pas dans une énumération connue. **La valeur `release_cause` ne change pas** : filtres, critères et KPI la lisent telle quelle. Chaque entrée de `failure_causes` porte de même un `label`, et l'IE `Cause` de l'arbre servi aussi.
- **Calcul :** Texte, publié par : 5G, live.
- **Exemple :** `radioNetwork · user-inactivity (20)`
- **Limites :** absente quand la valeur n'a pas été vue ; voir aussi [10. Limites connues](limites.md#colonnes).
- **Référence 3GPP :** —

*Source : `enumerations::cause_label`, appelée par `add_session_investigation`.66.0*

<a id="limites-connues"></a>
## 3.5 Limites connues

Les limites des colonnes sont regroupées au chapitre [10. Limites connues](limites.md#colonnes).

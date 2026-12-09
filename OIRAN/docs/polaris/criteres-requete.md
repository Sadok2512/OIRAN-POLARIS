# Critères de requête

Cette page décrit les critères de `POST /api/v1/sessions/filter` : ce que chaque critère compare, et comment les critères se combinent.

- **Version décrite :** celle de l'Analyzer qui sert cette page (`GET /api/v1/docs`, champ `analyzer_version`). Les lignes de code citées ont été relevées sur le commit `a13bc7e` (2.62.0).
- **Requête :** structure `SessionsFilterRequest`, dans `OIRAN/apps/api/src/lib.rs`, l. 8535.
- **Index interrogé :** `OIRAN/apps/api/src/session_filters.rs`, méthode `matching_keys`, l. 629-671.

## Combinaison des critères

- **Entre familles de critères :** **ET**. Une session doit satisfaire chaque famille renseignée : messages, causes, résultat, identité, technologies, états, plage horaire… (`matching_keys`, l. 629-671 ; familles étendues 2.19.0, `lib.rs` l. 8567-8573).
- **À l'intérieur d'une famille :** **OU**. Par exemple, deux messages demandés : une session qui contient l'un **ou** l'autre passe (l. 642-650).
- **Critères protocolaires** (`criteria`) : ils sont combinés en **ET** par défaut, ou en **OU** si `combinator: "or"` (`session_catalog.rs`, `FilterCombinator`, l. 860-863).
- **Population :** seules les sessions de la génération servie sont interrogées. Les datasets fictifs (`SYNTH-*`) sont exclus par défaut.

<a id="procedure"></a>
## Procédure

- **Depuis l'Analyzer 2.64.0** (cœur OIRAN-POLARIS #14 7566091985, 7566121377) : `procedures: [{ "name": "<procédure>", "outcome": "success" | "failure" | "any" }]`.
  - `name` est le libellé exact, en minuscules, renvoyé par `GET /sessions/available_procedures` (`registration-initial`, `registration-other`, `service-request`, `ics-5g`, `pdu-session`, `handover-nr`, `deregistration`, `attach`, `service-request-lte`, `ics-lte`, `erab-setup`, `tau`, `authentication-lte`, `create-session`, `handover-lte`, `detach`, `pfcp-establishment`, `pfcp-modification`, `ims-registration`, `call`). Un nom inconnu donne 400 `UNKNOWN_PROCEDURE`.
  - `outcome` absent ou `"any"` : toute session qui a **au moins une tentative** de la procédure, quelle qu'en soit l'issue (en attente et exclue comprises). `"success"` : au moins une tentative réussie. `"failure"` : au moins une tentative en échec. Toute autre valeur donne 400 `INVALID_PROCEDURE_OUTCOME`.
  - **OU** entre les entrées de `procedures`, **ET** avec les autres familles (messages, causes, identité, `failures_only`…).
  - Le filtre lit le **registre des procédures** de la génération (`ProcedureLedger`, `SessionFilterIndex::procedures_match`), jamais le libellé grossier `procedure_group`.
- **`GET /sessions/available_procedures`** : les procédures vues dans la génération, dans l'ordre ci-dessus, avec `session_count`, `success_session_count`, `failure_session_count` et `doc_anchor` (l'ancre de leur fiche). Une procédure jamais vue n'y figure pas. La liste est calculée une fois par génération.
- **Règles de chaque procédure :** voir la page [Procédures](procedures.md).

<a id="resultat"></a>
## Résultat

- **Champ :** `failures_only: true`.
- **Effet :** ne garde que les sessions qui ont **au moins un event en échec** (`matching_keys`, l. 639).
- **Ce qui est « en échec »** (`semantic_status`, `OIRAN/callflow-schema/src/lib.rs` l. 872-895) :
  - un message **décodé** dont le nom contient `Reject` ou `Failure` ;
  - **ou** un message décodé qui porte une IE `…Cause` de valeur différente de `cause=1`.
  
  Un message qui n'est pas entièrement décodé est `PARTIAL`, et ne compte jamais comme échec.
- **Prévu en 2.64.0 :** un résultat **par procédure** (`outcome`), plus précis que ce drapeau de session.

<a id="cause"></a>
## Cause

- **Champ :** `causes: [{ "value": "<valeur>", "domain": "<domaine>" }]`, où `domain` est facultatif.
- **Effet :** une session passe si **l'une** des causes demandées figure parmi ses causes. La valeur est comparée exactement. Le domaine n'est comparé que s'il est donné (`matching_keys`, l. 652-661).
- **Causes d'une session :** elles sont extraites des events décodés (`extract_event_causes`, `session_filters.rs` l. 820 ; `extract_causes_with`, l. 846). Chaque cause est un triplet (domaine, valeur, échec ou fin normale).
- **Valeurs proposées :** `GET /sessions/available_causes` liste les causes présentes, avec leur nombre de sessions (`available_causes`, l. 675).

<a id="identite"></a>
## Identité

- **Champ :** `identity: { "kind": "<nature>", "value": "<valeur>" }`. **Réservé à l'opérateur** (403 sinon).
- **Natures acceptées** (`IdentityKind::parse`, `session_filters.rs` l. 133-141) : `supi_or_imsi`, `imei_or_pei`, `guti_or_tmsi` (ou `guti_or_five_g_s_tmsi`), `s_tmsi`, `msisdn_or_gpsi`.
- **Traitement de la valeur :** elle est **transformée tout de suite en pseudonyme** avec la clé courante. Elle n'est jamais journalisée, jamais stockée et jamais renvoyée. La comparaison porte sur les pseudonymes de la session (`matching_keys`, l. 662-666).
- **Raccourci `search` :** une valeur composée uniquement de chiffres, d'au moins 14 caractères, est traitée comme un IMSI (même règle, opérateur seulement). Sinon, `search` est une recherche de texte, sans tenir compte de la casse, sur les noms de messages et les valeurs d'IE (`lib.rs`, champ `search`).

<a id="interface-protocole-message"></a>
## Interface · Protocole · Message

Deux formes existent.

- **Messages** (`messages: [{ "name": "<message>", "interface": "<interface>" }]`, où `interface` est facultative) :
  - une session passe si elle contient **l'un** des messages demandés ;
  - un nom composé (« initialUEMessage · Registration Request ») est reconnu par **chacune de ses parties** (`message_name_matches`, `session_filters.rs` l. 816-818).
- **Critères protocolaires** (`criteria`, `session_catalog.rs` `FilterCriterion`, l. 843-856) :
  - ciblage `{ interface?, protocol?, message, param_path?, op, value | values }` ;
  - opérateurs (`apply_op`, l. 937-963) : `eq`, `ne`, `gt` et `lt` (sur un nombre lu dans la valeur), `contains` (texte), `in` (liste de valeurs) ;
  - un critère sur une **identité** ou un **matériau de clé** est refusé : 400 `FIELD_NOT_EXPOSABLE` (`unexposable_criterion`, l. 1186) ;
  - chaque ligne de résultat publie `matched_criteria`.
- **Arbre proposé à l'écran :** il vient de `GET /sessions/catalog` (`protocol_tree`). **Depuis l'Analyzer 2.65.0, c'est l'union** du référentiel des décodeurs (tables `const` de NGAP, S1AP, NAS 5GMM/5GSM/EMM/ESM, GTPv2-C, PFCP et Diameter, lues aussi par les décodeurs eux-mêmes) et des données observées. Chaque nœud message porte `observed_sessions` (sessions distinctes, **0 s'il n'a jamais été vu**) et `decodable: true` ; un message jamais vu a `occurrences: 0` et aucun paramètre. Un nom décodable est « vu » si un message observé du même protocole le porte exactement ou comme partie d'un nom composé (« a · b »). Chaque protocole porte `decodable_attributes` (IE ou AVP nommés, hors identités et matériau de clé, avec `observed_sessions`). SBI, SIP/SDP, RTP et GTP-U n'ont pas de table énumérée : ils restent tirés des données. Voir la page [Décodeurs et couverture](decodeurs.md).

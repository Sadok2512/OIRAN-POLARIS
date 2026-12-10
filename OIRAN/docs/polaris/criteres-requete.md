# 4. Critères de requête

> Les critères qui filtrent la liste des sessions, et comment ils se combinent.
> Chaque critère a sa fiche : ce qu'il compare, un exemple et ses limites.
> La requête est `POST /api/v1/sessions/filter`.

## 4.1 Combinaison des critères

| Où | Règle |
|---|---|
| Entre familles de critères | **ET** : la session doit satisfaire chaque famille renseignée. |
| Dans une même famille | **OU** : une valeur parmi celles demandées suffit. |
| Critères protocolaires (`criteria`) | **ET** par défaut, **OU** avec `combinator: "or"`. |
| Population | Les sessions de la génération servie ; les datasets fictifs sont exclus par défaut. |

Exemple : deux messages demandés et une cause. Une session passe si elle contient l'un des deux messages **et** la cause.

*Source : `session_filters.rs` (`matching_keys`) ; `lib.rs` (`SessionsFilterRequest`) ; `session_catalog.rs` (`FilterCombinator`).*

<a id="procedure"></a>
## 4.2 Procédure

- **Définition :** garde les sessions qui ont au moins une tentative d'une procédure, avec l'issue demandée.
- **Calcul :** `procedures: [{ "name": "<procédure>", "outcome": "success" | "failure" | "any" }]`. Le nom est un libellé de `GET /sessions/available_procedures`. Sans `outcome`, ou avec `"any"`, toute tentative compte, en attente comprise. OU entre les entrées, ET avec les autres familles. Le filtre lit le registre des procédures de la génération.
- **Exemple :** `{"name": "registration-initial", "outcome": "failure"}` garde les sessions dont une Registration initiale a échoué.
- **Limites :** un nom inconnu donne 400 `UNKNOWN_PROCEDURE` ; une issue inconnue donne 400 `INVALID_PROCEDURE_OUTCOME`.
- **Référence 3GPP :** voir chaque procédure au chapitre [5. Procédures](procedures.md).

| Libellé | Procédure |
|---|---|
| `registration-initial`, `registration-other` | Registration 5G |
| `service-request`, `ics-5g`, `pdu-session`, `handover-nr`, `deregistration` | autres procédures 5G |
| `attach`, `service-request-lte`, `ics-lte`, `erab-setup`, `tau`, `authentication-lte`, `create-session`, `handover-lte`, `detach` | procédures LTE |
| `pfcp-establishment`, `pfcp-modification` | sessions PFCP |
| `ims-registration`, `call` | IMS |

`GET /sessions/available_procedures` donne, pour chaque procédure vue, `session_count`, `success_session_count`, `failure_session_count` et `doc_anchor`.

*Source : `session_filters.rs` (`procedures_match`, `available_procedures`) ; `procedure_kpis.rs` (`ProcedureKind::label`).*

<a id="resultat"></a>
## 4.3 Résultat

- **Définition :** garde les sessions qui ont au moins un message en échec.
- **Calcul :** `failures_only: true`. Un message est en échec s'il est décodé et que son nom contient `Reject` ou `Failure`, ou s'il porte une cause différente de « accepté ».
- **Exemple :** une session avec un Registration Reject passe ; une session sans aucun échec ne passe pas.
- **Limites :** un message partiellement décodé ne compte jamais comme échec. Pour l'issue d'une procédure précise, utiliser le critère [Procédure](#procedure).
- **Référence 3GPP :** —

*Source : `session_filters.rs` (`matching_keys`) ; `callflow-schema/src/lib.rs` (`semantic_status`).*

<a id="cause"></a>
## 4.4 Cause

- **Définition :** garde les sessions qui portent l'une des causes demandées.
- **Calcul :** `causes: [{ "value": "<valeur>", "domain": "<domaine>" }]`. La valeur est comparée exactement ; le domaine seulement s'il est donné.
- **Exemple :** `{"domain": "5GMM", "value": "7"}` garde les sessions où un rejet 5GMM #7 a été vu.
- **Limites :** une cause non décodée n'est pas vue. La liste proposée vient de `GET /sessions/available_causes`, avec le nombre de sessions de chaque cause.
- **Référence 3GPP :** TS 24.501 (5GMM, 5GSM) ; TS 24.301 (EMM, ESM) ; TS 38.413 (NGAP) ; TS 36.413 (S1AP).

*Source : `session_filters.rs` (`extract_event_causes`, `available_causes`).*

<a id="identite"></a>
## 4.5 Identité

- **Définition :** garde les sessions d'un abonné ou d'un équipement donné.
- **Calcul :** `identity: { "kind": "<nature>", "value": "<valeur>" }`. La valeur est aussitôt transformée en pseudonyme, puis comparée aux pseudonymes des sessions.
- **Exemple :** `{"kind": "supi_or_imsi", "value": "<IMSI>"}` garde les sessions de cet abonné.
- **Limites :** réservé à l'opérateur (403 sinon). La valeur n'est jamais journalisée, stockée ni renvoyée.
- **Référence 3GPP :** TS 23.003 (identités).

| Nature | Identité |
|---|---|
| `supi_or_imsi` | SUPI ou IMSI |
| `imei_or_pei` | IMEI ou PEI |
| `guti_or_tmsi` | GUTI ou TMSI |
| `s_tmsi` | S-TMSI |
| `msisdn_or_gpsi` | MSISDN ou GPSI |

Raccourci : dans la recherche libre `search`, une valeur de 14 chiffres ou plus est traitée comme un IMSI, avec la même règle.

*Source : `session_filters.rs` (`IdentityKind::parse`, `matching_keys`).*

<a id="interface-protocole-message"></a>
## 4.6 Interface · Protocole · Message

- **Définition :** garde les sessions qui contiennent un message, avec en option une condition sur l'un de ses paramètres.
- **Calcul :** deux formes.
  - `messages: [{ "name": "<message>", "interface": "<interface>" }]` : l'un des messages suffit. Un nom composé, comme « initialUEMessage · Registration Request », est reconnu par chacune de ses parties.
  - `criteria` : `{ interface, protocol, message, param_path, op, value | values }`, avec `op` parmi `eq`, `ne`, `gt`, `lt`, `contains` et `in`.
- **Exemple :** `{"protocol": "NGAP", "message": "InitialUEMessage", "param_path": "<paramètre de l'arbre>", "op": "eq", "value": "<valeur>"}` ; le chemin du paramètre se lit dans l'arbre de `GET /sessions/catalog`.
- **Limites :** un critère sur une identité ou une clé est refusé (400 `FIELD_NOT_EXPOSABLE`). SBI, SIP, RTP et GTP-U n'ont pas de liste de messages connue à l'avance : seuls les messages observés sont proposés.
- **Référence 3GPP :** la spécification de chaque protocole, au chapitre [8. Interfaces et décodeurs](decodeurs.md).

L'arbre proposé à l'écran vient de `GET /sessions/catalog`. Il réunit les messages que les décodeurs savent nommer et ceux qui ont été observés. Chaque message porte `observed_sessions` (0 s'il n'a jamais été vu) et `decodable`.

*Source : `session_catalog.rs` (`FilterCriterion`, `apply_op`, `protocol_tree`, `decodable_messages`) ; `session_filters.rs` (`message_name_matches`).*

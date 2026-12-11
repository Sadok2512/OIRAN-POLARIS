# 5. Procédures

> Comment l'Analyzer reconnaît une procédure dans une session.
> Pour chacune : ce qui ouvre une tentative, ce qui la ferme en succès ou en échec, et un exemple.
> Ces règles alimentent le critère [Procédure](criteres-requete.md#procedure) et les [KPI](kpi.md).

## 5.1 Règles communes

| Règle | Contenu |
|---|---|
| Tentative | Une procédure ouverte dans une session ; elle finit en succès, en échec, en attente ou exclue. |
| Dénominateur | Succès et échecs comptent ; « en attente » et « exclue » restent hors dénominateur. |
| Ordre de lecture | L'ordre des paquets dans la capture, puis l'ordre du message dans le flux. L'horodatage sert seulement à dater. |
| Durée | Du message qui ouvre au message qui ferme. Une réponse datée avant sa requête ferme sans durée. |
| Appariement | Une réponse ferme la tentative de même clé : même UE, même séquence GTPv2-C ou PFCP. |
| Message fermant | Chaque tentative fermée garde le nom du message qui l'a fermée (`closed_by`). |
| Nom composé | « initialUEMessage · Registration Request » est reconnu par chacune de ses parties. |
| Un paquet, une tentative | Un message NAS vu deux fois dans le même paquet n'ouvre qu'une tentative. |

Exclue : défi d'authentification, abandon, occupé ou sans réponse (IMS).

Plan 5G : protocole NGAP, NAS 5G, ou interface N2. Un NAS EPS n'est jamais au plan 5G.

Les écarts connus de ces règles sont au chapitre [10. Limites connues](limites.md#procedures).

*Source : `build_ledger` (`procedure_kpis.rs:766`) ; `take_open` (`procedure_kpis.rs:719`) ; `close_attempt` (`procedure_kpis.rs:1496`) ; `has_part` (`procedure_kpis.rs:450`) ; `is_5g_plane` (`procedure_kpis.rs:443`).*

## 5.2 Procédures 5G

<a id="registration"></a>
### 5.2.1 Registration (initiale ou autre)

- **Définition :** l'enregistrement d'un UE auprès de l'AMF. Il est « initial » si le type d'enregistrement vaut 1.
- **Calcul :**
  - ouverture : `Registration Request` ;
  - succès : `Registration Accept` du même UE ;
  - échec : `Registration Reject` du même UE ;
  - l'ICS Response ferme aussi en succès, à titre provisoire : un Accept ou un Reject arrivé ensuite décide.
- **Exemple :** Request, puis ICS Response, puis Registration Reject #10 : la tentative est en échec, fermée par `registration-reject`.
- **Limites :** voir [10. Limites connues](limites.md#procedures).
- **Référence 3GPP :** TS 24.501 §5.5.1.

*Source : `build_ledger` (`procedure_kpis.rs:766`) ; `registration_is_initial` (`procedure_kpis.rs:636`) ; `override_provisional` (`procedure_kpis.rs:742`).*

<a id="service-request"></a>
### 5.2.2 Service Request (5G)

- **Définition :** le retour d'un UE inactif en mode connecté.
- **Calcul :**
  - ouverture : `Service Request` au plan 5G ;
  - succès : `Service Accept` ; échec : `Service Reject` ;
  - l'ICS Response ferme aussi en succès, à titre provisoire.
- **Exemple :** Service Request puis ICS Request portant le Service Accept : succès.
- **Limites :** l'issue est lue sur le message NAS seul.
- **Référence 3GPP :** TS 24.501 §5.6.1.

*Source : `fiveg_service_outcome` (`procedure_kpis.rs:477`) ; `build_ledger` (`procedure_kpis.rs:766`).*

<a id="ics-5g"></a>
### 5.2.3 Initial Context Setup (5G)

- **Définition :** l'établissement du contexte de l'UE dans le gNB.
- **Calcul :** ouverture : `InitialContextSetupRequest` ; succès : `InitialContextSetupResponse` ; échec : `InitialContextSetupFailure`. Appariement sur l'UE.
- **Exemple :** Request puis Response 5 ms plus tard : succès en 5 ms.
- **Limites :** aucune connue.
- **Référence 3GPP :** TS 38.413 §8.3.1.

*Source : `build_ledger` (`procedure_kpis.rs:766`).*

<a id="pdu-session"></a>
### 5.2.4 PDU Session

- **Définition :** l'établissement d'une session PDU. Une tentative par identifiant de session demandé.
- **Calcul :**
  - ouverture : l'identifiant figure dans `PDUSessionResourceSetupRequest` (IE 74) ou dans l'ICS Request (IE 71) ;
  - succès : il figure dans la liste des succès de la réponse (IE 75 ou IE 72) ;
  - échec : il figure dans la liste des échecs (IE 55), ou une liste d'échecs est présente (IE 58) ; si l'ICS échoue, ses PDU échouent avec lui.
- **Exemple :** deux sessions demandées, une seule établie : un succès et un échec.
- **Limites :** une PDU demandée avec un 5QI IMS (1, 2 ou 5) est marquée IMS ; les libérations sont en [5.6](#liberations).
- **Libellés internes (2.67.11, cœur OIRAN-POLARIS #14 7625408879) :** `PDUSessionResourceSetupFailure` (code 29) et `PDUSessionResourceReleaseFailure` (code 28) sont des **libellés internes, pas des messages 3GPP** : ces procédures n'ont pas d'issue en échec dans TS 38.413 V17.4.0 (l'échec d'une session passe par la liste des échecs de la réponse). `decoder-ngap` garde ces deux entrées parce que l'interface et `session_filters` les lisent ; un vrai message ne les produit pas.
- **Référence 3GPP :** TS 38.413 §8.2.1 ; TS 24.501 §6.4.1.

*Source : `settle_pdu` (`procedure_kpis.rs:1517`) ; `ims_pdu_session_ids` (`procedure_kpis.rs:580`) ; `pdu_session_ids` (`procedure_kpis.rs:613`).*

<a id="pdu-session-modify"></a>
### 5.2.4.1 Modification de session PDU (demandée par l'AMF)

- **Définition :** la modification d'une session PDU établie, initiée par l'AMF. Une tentative par identifiant de session.
- **Calcul :**
  - ouverture : l'identifiant figure dans `PDUSessionResourceModifyRequest` (IE 64) ;
  - succès : il figure dans la liste des sessions modifiées de la réponse (IE 65) ;
  - échec : il figure dans la liste des échecs (IE 54), ou il est absent de la réponse.
- **Exemple :** deux sessions à modifier, une modifiée et une en échec : un succès et un échec.
- **Limites :** le contenu des transfers (flux QoS, cause d'échec) n'est pas lu.
- **Référence 3GPP :** TS 38.413 V17.4.0 §8.2.3.

*Source : `build_ledger` (`procedure_kpis.rs:1304`).*

<a id="pdu-session-modify-indication"></a>
### 5.2.4.2 Modification de session PDU (demandée par le NG-RAN)

- **Définition :** la modification d'une session PDU demandée par le NG-RAN et confirmée par l'AMF. Une tentative par identifiant de session.
- **Calcul :**
  - ouverture : l'identifiant figure dans `PDUSessionResourceModifyIndication` (IE 63) ;
  - succès : il figure dans la liste confirmée du `PDUSessionResourceModifyConfirm` (IE 62) ;
  - échec : il figure dans la liste des échecs (IE 131), ou il est absent du Confirm.
- **Exemple :** une session demandée et confirmée : un succès.
- **Limites :** le contenu des transfers n'est pas lu.
- **Référence 3GPP :** TS 38.413 V17.4.0 §8.2.5.

*Source : `build_ledger` (`procedure_kpis.rs:1304`).*

<a id="paging"></a>
### 5.2.4.3 Paging

- **Définition :** la recherche d'un UE en veille par l'AMF, et sa réponse. Une tentative par Paging.
- **Calcul :**
  - rattachement : un Paging (sans identifiant d'UE NGAP) rejoint la session dont l'`InitialUEMessage` porte le même 5G-S-TMSI, sous forme de jeton canonique pseudonymisé : le premier en ordre de capture après le Paging et avant le Paging suivant du même 5G-S-TMSI ;
  - succès : l'`InitialUEMessage` qui suit le Paging dans la session ;
  - échec : un Paging sans réponse, hors de toute session, compté par le registre hors session de l'index (et non rattaché, raison `paging_without_response`).
- **Exemple :** deux UE appelés, un seul répond : un succès et un échec.
- **Limites :** aucune horloge (pas de T3513) ; registre hors session borné à 100 000 tentatives par génération.
- **Référence 3GPP :** TS 38.413 V17.4.0 §8.5.1.

*Source : `build_ledger` (`procedure_kpis.rs:1332`).*

<a id="ue-context-modification"></a>
### 5.2.4.4 UEContextModification

- **Définition :** la procédure NGAP `UEContextModification` (TS 38.413 V17.4.0 §8.3.4). Une tentative par requête.
- **Calcul :** ouverture : `UEContextModificationRequest` ; succès : `UEContextModificationResponse` ; échec : `UEContextModificationFailure`.
- **Exemple :** une requête suivie de sa réponse : un succès.
- **Limites :** une requête sans réponse dans la session reste en attente, hors du taux.
- **Référence 3GPP :** TS 38.413 V17.4.0 §8.3.4.

*Source : `build_ledger` (`procedure_kpis.rs:1347`).*

<a id="ue-context-suspend"></a>
### 5.2.4.5 UEContextSuspend

- **Définition :** la procédure NGAP `UEContextSuspend` (TS 38.413 V17.4.0 §8.3.7). Une tentative par requête.
- **Calcul :** ouverture : `UEContextSuspendRequest` ; succès : `UEContextSuspendResponse` ; échec : `UEContextSuspendFailure`.
- **Exemple :** une requête suivie de sa réponse : un succès.
- **Limites :** une requête sans réponse dans la session reste en attente, hors du taux.
- **Référence 3GPP :** TS 38.413 V17.4.0 §8.3.7.

*Source : `build_ledger` (`procedure_kpis.rs:1347`).*

<a id="ue-context-resume"></a>
### 5.2.4.6 UEContextResume

- **Définition :** la procédure NGAP `UEContextResume` (TS 38.413 V17.4.0 §8.3.6). Une tentative par requête.
- **Calcul :** ouverture : `UEContextResumeRequest` ; succès : `UEContextResumeResponse` ; échec : `UEContextResumeFailure`.
- **Exemple :** une requête suivie de sa réponse : un succès.
- **Limites :** une requête sans réponse dans la session reste en attente, hors du taux.
- **Référence 3GPP :** TS 38.413 V17.4.0 §8.3.6.

*Source : `build_ledger` (`procedure_kpis.rs:1347`).*

<a id="handover-nr"></a>
### 5.2.5 Handover NR (N2 et Xn)

- **Définition :** le passage d'un UE d'un gNB à un autre.
- **Calcul :** ouverture : `HandoverRequired` (N2) ou `PathSwitchRequest` (Xn), côté source ; succès : `HandoverNotify` ou `PathSwitchRequestAcknowledge` ; échec : `HandoverPreparationFailure`, `HandoverCancel` ou `PathSwitchRequestFailure`.
- **Exemple :** Required, Request, Acknowledge, Command, puis Notify : succès.
- **Limites :** appariement par ordre, sans identifiant, parce que les identifiants changent côté cible. Le repli EPS demandé par le gNB est relevé à part.
- **Référence 3GPP :** TS 38.413 §8.4.

*Source : `build_ledger` (`procedure_kpis.rs:766`).*

<a id="deregistration"></a>
### 5.2.6 Deregistration

- **Définition :** le désenregistrement d'un UE, à son initiative ou à celle du réseau.
- **Calcul :** ouverture : `Deregistration Request` au plan 5G ; succès : `Deregistration Accept`. Aucun cas d'échec n'est défini.
- **Exemple :** Request de l'UE puis Accept de l'AMF : succès.
- **Limites :** sans Accept (par exemple à l'extinction), la tentative reste en attente, hors dénominateur. L'ICS Response ne la ferme jamais.
- **Référence 3GPP :** TS 24.501 §5.5.2.

*Source : `build_ledger` (`procedure_kpis.rs:766`).*

## 5.3 Procédures LTE

<a id="attach"></a>
### 5.3.1 Attach

- **Définition :** l'enregistrement d'un UE auprès de la MME, avec son premier bearer.
- **Calcul :** ouverture : `Attach Request` ; succès : l'ICS Response S1AP du même UE, à titre provisoire ; échec : `Attach Reject` du même UE, qui ne ferme qu'un Attach.
- **Exemple :** Attach Request, Service Request, puis Attach Reject : l'Attach est en échec, le Service Request reste en attente.
- **Limites :** voir [10. Limites connues](limites.md#procedures).
- **Référence 3GPP :** TS 24.301 §5.5.1.

*Source : `build_ledger` (`procedure_kpis.rs:766`).*

<a id="service-request-lte"></a>
### 5.3.2 Service Request (EPS)

- **Définition :** le retour d'un UE LTE inactif en mode connecté.
- **Calcul :** ouverture : Service Request EPS, court ou étendu ; échec : `Service Reject` ; succès : l'ICS Response S1AP.
- **Exemple :** Service Request court puis ICS Response : succès.
- **Limites :** aucune connue.
- **Référence 3GPP :** TS 24.301 §5.6.1.

*Source : `is_eps_service_request` (`procedure_kpis.rs:514`) ; `is_eps_service_reject` (`procedure_kpis.rs:529`).*

<a id="ics-lte"></a>
### 5.3.3 Initial Context Setup (LTE)

- **Définition :** l'établissement du contexte de l'UE dans l'eNB.
- **Calcul :** ouverture : `InitialContextSetupRequest` ; succès : `InitialContextSetupResponse` ; échec : `InitialContextSetupFailure`.
- **Exemple :** Request puis Response : succès.
- **Limites :** aucune connue.
- **Référence 3GPP :** TS 36.413 §8.3.1.

*Source : `build_ledger` (`procedure_kpis.rs:766`).*

<a id="erab-setup"></a>
### 5.3.4 E-RAB Setup

- **Définition :** l'établissement de bearers supplémentaires.
- **Calcul :** ouverture : `E-RABSetupRequest` ; succès : `E-RABSetupResponse` avec au moins un E-RAB établi (IE 28) ; échec : la réponse ne liste que des E-RAB en échec (IE 29).
- **Exemple :** deux bearers demandés, un établi et un refusé : succès partiel, compté en succès.
- **Limites :** un échec n'ajoute aucun bearer établi.
- **Référence 3GPP :** TS 36.413 §8.2.1.

*Source : `build_ledger` (`procedure_kpis.rs:766`).*

<a id="tau"></a>
### 5.3.5 Tracking Area Update

- **Définition :** la mise à jour de la zone de suivi d'un UE LTE.
- **Calcul :** ouverture : `Tracking Area Update Request` ; succès : `Tracking Area Update Accept` ; échec : `Tracking Area Update Reject`.
- **Exemple :** Request puis Accept : succès.
- **Limites :** un Accept chiffré n'est pas lu ; la tentative reste en attente, hors dénominateur.
- **Référence 3GPP :** TS 24.301 §5.5.3.

*Source : `build_ledger` (`procedure_kpis.rs:766`).*

<a id="detach"></a>
### 5.3.6 Detach

- **Définition :** le détachement d'un UE LTE, à son initiative ou à celle du réseau.
- **Calcul :** ouverture : `Detach Request` hors plan 5G ; succès : `Detach Accept`. Aucun cas d'échec n'est défini.
- **Exemple :** Detach Request du réseau puis Accept de l'UE : succès.
- **Limites :** sans Accept, la tentative reste en attente. L'ICS Response ne la ferme jamais.
- **Référence 3GPP :** TS 24.301 §5.5.2.

*Source : `build_ledger` (`procedure_kpis.rs:766`).*

<a id="authentication-lte"></a>
### 5.3.7 Authentification (EPS)

- **Définition :** l'authentification d'un UE LTE par la MME.
- **Calcul :** ouverture : `Authentication Request` ; succès : `Authentication Response` ; échec : `Authentication Failure` ou `Authentication Reject`.
- **Exemple :** Request puis Response : succès.
- **Limites :** aucune connue.
- **Référence 3GPP :** TS 24.301 §5.4.2.

*Source : `is_eps_authentication_failure` (`procedure_kpis.rs:503`) ; `build_ledger` (`procedure_kpis.rs:766`).*

<a id="create-session"></a>
### 5.3.8 Create Session (S11)

- **Définition :** la création d'une session sur la SGW, par la MME.
- **Calcul :** ouverture : `CreateSessionRequest` ; fermeture : la `CreateSessionResponse` de même séquence. Cause 16 à 63 : succès ; autre cause : échec ; aucune cause lisible : en attente.
- **Exemple :** deux requêtes, la seconde refusée (cause 78) avant que la première soit acceptée : chaque réponse ferme sa propre requête.
- **Limites :** une réponse sans requête de même séquence ne ferme rien.
- **Référence 3GPP :** TS 29.274 §7.2.1.

*Source : `gtpv2_outcome` (`procedure_kpis.rs:552`) ; `build_ledger` (`procedure_kpis.rs:766`).*

<a id="handover-lte"></a>
### 5.3.9 Handover LTE (S1)

- **Définition :** le passage d'un UE d'un eNB à un autre, par la MME.
- **Calcul :** ouverture : `HandoverRequired` côté source ; succès : `HandoverNotify` ; échec : `HandoverPreparationFailure` ou `HandoverCancel`.
- **Exemple :** Required, Request, Acknowledge, Command, puis Notify : succès.
- **Limites :** le handover X2 (`PathSwitchRequest` S1AP) n'est pas compté ; voir [10. Limites connues](limites.md#procedures).
- **Ajout du SgNB, EN-DC (2.67.13, lot X2-2) :** le `SgNBAdditionRequest` X2AP ouvre une tentative `endc-sgnb-addition` ; son `Acknowledge` la règle en succès, son `Reject` en échec (TS 36.423 V17.4.0 §8.7.4). En PDCP au SgNB, rattaché à la session LTE par le TEID S1-U montant de l'IE 205 ; en PDCP au MeNB (aucune clé S1), hors session, au registre hors session. KPI LTE-015.
- **Préparation X2 (2.67.12, lot X2-1) :** sur X2-C, le `HandoverRequest` X2AP ouvre une tentative `handover-x2-preparation` ; son `HandoverRequestAcknowledge` la règle en succès, la `HandoverPreparationFailure` en échec (TS 36.423 V17.4.0 §8.2.1). KPI LTE-014.
- **Référence 3GPP :** TS 36.413 §8.4.

*Source : `build_ledger` (`procedure_kpis.rs:766`).*

## 5.4 Plan usager et cœur (PFCP)

<a id="pfcp-establishment"></a>
### 5.4.1 PFCP Session Establishment

- **Définition :** la création d'une session dans l'UPF, par le SMF.
- **Calcul :** ouverture : `PFCP Session Establishment Request` ; fermeture : la `Response` de même séquence. Cause 1 à 63 : succès ; 64 et plus : échec ; aucune cause lisible : en attente.
- **Exemple :** Request puis Response « Request accepted » : succès.
- **Limites :** aucune connue.
- **Référence 3GPP :** TS 29.244 §7.5.2.

*Source : `pfcp_outcome` (`procedure_kpis.rs:658`) ; `build_ledger` (`procedure_kpis.rs:766`).*

<a id="pfcp-modification"></a>
### 5.4.2 PFCP Session Modification

- **Définition :** la modification d'une session dans l'UPF.
- **Calcul :** mêmes règles que l'établissement, pour `PFCP Session Modification Request` et `Response`.
- **Exemple :** Request puis Response acceptée : succès.
- **Limites :** aucune connue.
- **Référence 3GPP :** TS 29.244 §7.5.4.

*Source : `pfcp_outcome` (`procedure_kpis.rs:658`).*

## 5.5 IMS

<a id="ims-registration"></a>
### 5.5.1 Enregistrement IMS (SIP REGISTER)

- **Définition :** l'enregistrement d'un UE auprès du cœur IMS.
- **Calcul :** une tentative par couple (Call-ID, CSeq) ; fermeture par la première réponse finale. 2xx : succès ; 401 et 407 : exclue (défi) ; autre code final : échec.
- **Exemple :** REGISTER, 401, REGISTER, 200 : une tentative exclue, puis un succès.
- **Limites :** voir [10. Limites connues](limites.md#procedures).
- **Référence 3GPP :** TS 24.229 ; RFC 3261.

*Source : `build_ledger` (`procedure_kpis.rs:766`).*

<a id="call"></a>
### 5.5.2 Appel (SIP INVITE)

- **Définition :** l'établissement d'un appel voix ou visio.
- **Calcul :** une tentative par couple (Call-ID, CSeq), sans rouvrir sur une retransmission. Le premier 180 date la sonnerie. 2xx : succès ; 401, 407, 480, 486 et 487 : exclue ; 3xx à 6xx : échec. La fin d'un appel établi vient du BYE et de l'en-tête `Reason`.
- **Exemple :** INVITE, 100, 180, 200 : succès ; sonnerie à la réception du 180.
- **Limites :** voir [10. Limites connues](limites.md#procedures).
- **Référence 3GPP :** TS 24.229 ; RFC 3261 ; Q.850.

*Source : `build_ledger` (`procedure_kpis.rs:766`).*

<a id="liberations"></a>
## 5.6 Libérations

| Libération | Règle | Poids |
|---|---|---|
| Contexte (5G et LTE) | `UEContextReleaseRequest` puis `UEContextReleaseCommand` : une seule libération. | nombre de bearers établis |
| Session PDU (5G) | `PDUSessionResourceReleaseCommand` retire les sessions listées (IE 79). | sessions retirées, au moins 1 |
| E-RAB (LTE) | `E-RABReleaseIndication`. | 1 |

Exemple : deux sessions PDU, dont une IMS ; la Release Command de la session IMS seule compte une libération IMS.

Sans IE 79 lisible, une session établie quelconque est retirée, avec un poids de 1.

*Source : `release_context` (`procedure_kpis.rs:1556`) ; `build_ledger` (`procedure_kpis.rs:766`).*

<a id="limites-connues"></a>
## 5.7 Limites connues

Les écarts connus des règles de procédures sont regroupés au chapitre [10. Limites connues](limites.md#procedures).

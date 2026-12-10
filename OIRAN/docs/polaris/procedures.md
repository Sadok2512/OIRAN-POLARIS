# Procédures

Cette page décrit **comment l'Analyzer reconnaît une procédure** dans une session : ce qui ouvre une tentative, ce qui la ferme en succès ou en échec, et ce qui l'exclut du dénominateur. Chaque règle renvoie au code qui fait foi.

- **Version décrite :** celle de l'Analyzer qui sert cette page (`GET /api/v1/docs`, champ `analyzer_version`). Les lignes de code citées ont été relevées sur le commit `a13bc7e` (2.62.0).
- **Source :** `OIRAN/apps/api/src/procedure_kpis.rs`, fonction `build_ledger` (l. 612-1217), appelée **session par session**.
- **Mise à jour :** un lot qui change l'une de ces règles met à jour cette page dans le même lot.

## Règles communes

- **Ordre de lecture (depuis 2.66.2).** Les events d'une session sont lus dans l'ordre canonique `(capture_id, numéro du premier paquet)`. Entre deux captures, cet ordre suit le **nom** de la capture (ordre lexical de `capture_id`) : il suppose des noms qui croissent avec le temps. Dans un même paquet, l'ordre du callflow départage : le parent passe avant l'enfant. `timestamp_ns` ne sert qu'à dater la tentative. Une réponse datée **avant** sa requête la ferme quand même, mais **sans durée**. Un event dont l'horodatage ne se lit pas comme un entier reste **ignoré**.
- **Appariement par identifiant (depuis 2.66.2).** Une réponse ne ferme qu'une tentative **de même clé** :
  - séquence GTPv2-C (`gtpv2c_sequence`) pour Create Session ;
  - séquence PFCP (`pfcp_sequence`) pour l'établissement et la modification PFCP ;
  - clé UE NGAP (`ran_ue_ngap_id`) pour le NAS 5G et l'ICS 5G ;
  - clé UE S1AP (`enb_ue_s1ap_id`) pour le NAS EMM, l'ICS LTE et l'E-RAB Setup.

  Si la clé manque d'un côté, l'appariement se fait comme avant : par pile pour le NAS, par file pour les autres (`take_open`).
- **Message fermant (`closed_by`, depuis 2.66.2).** Chaque tentative fermée garde le nom du message qui l'a fermée, par exemple `registration-accept` ou `ics-response`.
- **Reconnaissance d'un message.** Un nom de message peut être composé, par exemple « initialUEMessage · Registration Request ». Une règle s'applique si **l'une des parties** du nom vaut exactement le message cherché (`has_part`, l. 372-374).
- **Un même paquet n'ouvre qu'une tentative.** Un message NAS apparaît deux fois, une fois dans le nom composé NGAP ou S1AP et une fois comme event NAS enfant. Il ne compte qu'une fois par paquet (`first_time`, l. 656-666 ; `registrations_by_packet`, l. 667).
- **Issues possibles** (`Outcome`, l. 68) :
  - **Succès** et **Échec** entrent au dénominateur des KPI ;
  - **En attente** : la tentative n'est jamais fermée ;
  - **Exclu** : défi d'authentification, abandon, occupé ou sans réponse. Ces deux dernières issues restent **hors dénominateur**.
- **Plan 5G et plan LTE.** Un event est au plan 5G si son protocole commence par `NAS-5G`, s'il s'agit de `NGAP`, ou si son interface est `N2`. Un protocole `NAS-EPS…` n'est jamais au plan 5G (`is_5g_plane`, l. 365-370).

## Procédures 5G

<a id="registration"></a>
### Registration (initiale ou autre)

- **Ouverture :** `Registration Request` (l. 686-703). La tentative est **initiale** si l'IE porte `registration_type=1` (`registration_is_initial`, l. 558-575).
- **Succès :**
  - `Registration Accept`, qui ferme la Registration ouverte la plus récente (l. 711-718) ;
  - **ou** la NGAP `InitialContextSetupResponse`, qui ferme en succès la tentative NAS 5G la plus récente **du même UE** (`closed_by` = `ics-response`). Cette fermeture est **provisoire** : un `Registration Accept` ou un `Registration Reject` du même UE arrivé ensuite la remplace (2.66.2).
- **Échec :** `Registration Reject`, qui ferme la Registration ouverte la plus récente du même UE (l. 719-726).
- **Appariement :** par pile (la plus récente), sur la clé UE NGAP.

<a id="service-request"></a>
### Service Request (5G)

- **Ouverture :** `Service Request` au plan 5G (l. 706-710).
- **Succès ou échec :** `Service Accept` (succès) ou `Service Reject` (échec), lus sur l'event NAS-5GMM seul (`fiveg_service_outcome`, l. 399-417 ; fermeture l. 730-740). Pour `decoder-nas` avant 0.4.6, les deux étaient inversés à la source, et la règle les remet dans le bon sens.
- **Succès aussi par la NGAP `InitialContextSetupResponse`**, qui ferme la tentative NAS 5G la plus récente du même UE. Cette fermeture est provisoire : un `Service Accept` ou un `Service Reject` arrivé ensuite la remplace (2.66.2).
- **Appariement :** par pile, sur la clé UE NGAP.

<a id="ics-5g"></a>
### Initial Context Setup (5G)

- **Ouverture :** NGAP `InitialContextSetupRequest` (l. 835-837).
- **Succès :** `InitialContextSetupResponse` (l. 847-851).
- **Échec :** `InitialContextSetupFailure` (l. 881-884).
- **Appariement :** par file (la plus ancienne), sur la clé UE NGAP.

<a id="pdu-session"></a>
### PDU Session

- **Ouverture :** **une tentative par PDU Session ID** demandé :
  - dans `PDUSessionResourceSetupRequest`, IE 74 (l. 899-906) ;
  - ou dans `InitialContextSetupRequest`, IE 71 (l. 838-845).
- **Succès :** l'ID figure dans la liste des succès, IE 75 de la `PDUSessionResourceSetupResponse` (l. 907-922) ou IE 72 de l'ICS Response (l. 856-880).
- **Échec :** l'ID figure dans la liste des échecs (IE 55 de l'ICS Response), ou une liste d'échecs est présente (IE 58 ou IE 55). Si l'ICS échoue, toutes ses PDU échouent avec lui (l. 881-898). Le règlement se fait dans `settle_pdu` (l. 1247-1279).
- **Session IMS :** une PDU demandée avec un 5QI IMS est marquée IMS (`ims_pdu_session_ids`, l. 502).
- **Libération :** voir [Libérations](#liberations).
- **Appariement :** par **PDU Session ID**.

<a id="handover-nr"></a>
### Handover NR (N2 et Xn)

- **Ouverture :** NGAP `HandoverRequired` (N2) ou `PathSwitchRequest` (Xn), vus côté source (l. 1023-1036).
- **Succès :** `HandoverNotify` ou `PathSwitchRequestAcknowledge` (l. 1037-1064).
- **Échec :** `HandoverPreparationFailure`, `HandoverCancel` ou `PathSwitchRequestFailure` (l. 1037-1064).
- **Repli EPS** demandé par le gNB : relevé à part, par la Cause de premier niveau (l. 1065-1071).
- **Appariement :** par pile, sans identifiant.

## Procédures LTE

<a id="deregistration"></a>
### Deregistration (5GMM)

- **Depuis l'Analyzer 2.64.0.** Libellé du critère : `deregistration`.
- **Ouverture :** `Deregistration Request` sur le plan 5G (UE ou réseau).
- **Succès :** `Deregistration Accept`, qui ferme la tentative Deregistration la plus récente.
- **Échec :** aucun cas d'échec n'est défini. Sans Accept, la tentative reste **en attente**, hors dénominateur.
- **Appariement :** liste propre à la Deregistration ; l'ICS Response ne la ferme jamais.

<a id="attach"></a>
### Attach

- **Ouverture :** `Attach Request` (l. 742-745).
- **Succès :** la S1AP `InitialContextSetupResponse` ferme en succès la tentative EMM la plus récente du même UE. Cette fermeture est provisoire : un `Attach Reject` arrivé ensuite la remplace (2.66.2).
- **Échec :** `Attach Reject` ne ferme **qu'un Attach** du même UE (2.66.2). Un Service Request EPS ouvert reste en attente.
- **Appariement :** par pile, sur la clé UE S1AP.

<a id="service-request-lte"></a>
### Service Request (EPS)

- **Ouverture :** Service Request EPS, court ou étendu (`is_eps_service_request`, l. 436 ; ouverture l. 749-752).
- **Échec :** Service Reject EPS (`is_eps_service_reject`, l. 451 ; fermeture l. 753-761).
- **Succès :** la S1AP `InitialContextSetupResponse` (l. 962-964).

<a id="ics-lte"></a>
### Initial Context Setup (LTE)

- **Ouverture :** S1AP `InitialContextSetupRequest` (l. 950-954).
- **Succès :** `InitialContextSetupResponse` (l. 955-961).
- **Échec :** `InitialContextSetupFailure` (l. 966-969).
- **Appariement :** par file, sans identifiant.

<a id="erab-setup"></a>
### E-RAB Setup

- **Ouverture :** `E-RABSetupRequest` (l. 970-974).
- **Succès :** `E-RABSetupResponse` (l. 975-980).
- **Échec (depuis 2.66.2) :** la réponse porte la liste des E-RAB en échec (IE 29, `E-RABFailedToSetupListBearerSURes`, décodée par `decoder-s1ap` 0.7.0) **sans aucun** E-RAB établi (IE 28). Un établissement partiel compte en succès au niveau de la procédure. Un échec n'ajoute aucun bearer établi.
- **Appariement :** par file, sur la clé UE S1AP.

<a id="tau"></a>
### Tracking Area Update

- **Ouverture :** `Tracking Area Update Request`, hors plan 5G (l. 769-773).
- **Succès :** `Tracking Area Update Accept`. **Échec :** `Tracking Area Update Reject` (l. 774-791).
- **Accept chiffré :** un Accept que l'Analyzer ne peut pas lire laisse la tentative **en attente**, hors dénominateur.

<a id="detach"></a>
### Detach (EMM)

- **Depuis l'Analyzer 2.64.0.** Libellé du critère : `detach`.
- **Ouverture :** `Detach Request`, hors plan 5G (UE ou réseau).
- **Succès :** `Detach Accept`, qui ferme la tentative Detach la plus récente.
- **Échec :** aucun cas d'échec n'est défini. Sans Accept, la tentative reste **en attente**, hors dénominateur.
- **Appariement :** liste propre au Detach ; l'ICS Response ne la ferme jamais.

<a id="authentication-lte"></a>
### Authentification (EPS)

- **Ouverture :** `Authentication Request`, hors plan 5G (l. 792-795).
- **Succès :** `Authentication Response`.
- **Échec :** Authentication Failure (`is_eps_authentication_failure`, l. 425) ou `Authentication Reject` (l. 796-820).

<a id="create-session"></a>
### Create Session (S11)

- **Ouverture :** GTPv2-C `CreateSessionRequest` (l. 823-827).
- **Fermeture :** `CreateSessionResponse` (l. 828-831), selon la cause :
  - cause 16 à 63 : succès ;
  - toute autre cause : échec ;
  - aucune cause lisible : en attente (`gtpv2_outcome`, l. 474-483).
- **Appariement :** par file, sur la séquence GTPv2-C (2.66.2). Une réponse sans requête de même séquence ne ferme rien.

<a id="handover-lte"></a>
### Handover LTE (S1)

- **Ouverture :** S1AP `HandoverRequired`, vu côté source (l. 1031-1036).
- **Succès :** `HandoverNotify`. **Échec :** `HandoverPreparationFailure` ou `HandoverCancel` (l. 1037-1064).
- **Le HO X2** (S1AP `PathSwitchRequest`) **n'est pas compté**. Voir [limite 6](#limites-connues).

## Plan utilisateur et cœur (PFCP)

<a id="pfcp-establishment"></a>
### PFCP Session Establishment

- **Ouverture :** `PFCP Session Establishment Request`. **Fermeture :** la `Response` (l. 1080-1104), selon la cause :
  - cause 1 à 63 : succès ;
  - 64 et plus : échec ;
  - aucune cause lisible : en attente (`pfcp_outcome`, l. 580-590).
- **Appariement :** par file, sur la séquence PFCP (2.66.2).

<a id="pfcp-modification"></a>
### PFCP Session Modification

- **Mêmes règles** que l'établissement, pour `PFCP Session Modification Request` et `Response` (l. 1080-1104).

## IMS

<a id="ims-registration"></a>
### Enregistrement IMS (SIP REGISTER)

- **Ouverture :** `REGISTER`, une tentative par couple (Call-ID, CSeq) (l. 1106-1116).
- **Fermeture :** la première réponse finale (code 200 ou plus) du même couple (l. 1117-1126) :
  - **2xx : succès** ;
  - **401 et 407 : exclue**, car c'est un défi d'authentification et le REGISTER suivant porte la tentative ;
  - **tout autre code final : échec**.

<a id="call"></a>
### Appel (SIP INVITE)

- **Ouverture :** `INVITE`, une tentative par couple (Call-ID, CSeq). Une retransmission ne rouvre pas la tentative (l. 1145-1154).
- **Sonnerie :** l'instant du premier `180` est relevé, ce qui sert au délai d'établissement (l. 1156-1166).
- **Fermeture :** la réponse finale (l. 1167-1200) :
  - **2xx : succès** ;
  - **401, 407 (défi), 487 (abandon), 486 (occupé) et 480 (sans réponse) : exclue** ;
  - **3xx, 4xx, 5xx et 6xx : échec**.
- **Fin d'appel :** le `BYE` d'un appel établi. La classe de fin vient de l'en-tête `Reason` (Q.850) quand il est présent (l. 1129-1144).

<a id="liberations"></a>
## Libérations

- **Libération de contexte, 5G et LTE :** `UEContextReleaseRequest` (venant du nœud radio) puis `UEContextReleaseCommand` comptent pour **une seule** libération. Elle libère tous les bearers établis, en tenant compte de leur nombre (`release_context`, l. 1285-1313).
- **Libération d'une PDU 5G (depuis 2.66.2) :** `PDUSessionResourceReleaseCommand` retire les PDU Session ID de son IE 79 (`PDUSessionResourceToReleaseListRelCmd`). Le poids vaut le nombre d'ID établis retirés, avec au moins 1, et le marquage IMS porte sur ces ID. Sans IE 79 lisible, un ID établi quelconque est retiré, avec un poids de 1.
- **E-RAB LTE :** `E-RABReleaseIndication` compte pour 1 (l. 981-986).

<a id="limites-connues"></a>
## Limites connues

Ces écarts ont été relevés par le cœur dans OIRAN-POLARIS #14 7566203475, puis vérifiés par CLAUDE1 en 7566312158. Les points 1 à 5 et 8 sont corrigés par l'Analyzer 2.66.2 « règles de procédures ».

1. **Ordre : corrigé en 2.66.2.** La lecture suit l'ordre canonique `(capture_id, numéro de paquet)`. Un horodatage illisible écarte toujours l'event.
2. **Appariement par identifiant : corrigé en 2.66.2**, pour Create Session, PFCP, le NAS, l'ICS et l'E-RAB Setup. Les **handovers** restent appariés par pile, sans identifiant, parce que les ID côté cible diffèrent.
3. **Fermeture par l'ICS Response : corrigé en 2.66.2.** Elle ne vise que le même UE, elle est provisoire, et `closed_by` la distingue.
4. **Attach Reject : corrigé en 2.66.2.** Il ne ferme qu'un Attach.
5. **E-RAB Setup : corrigé en 2.66.2.** L'échec est lu dans l'IE 29.
6. **HO X2 :** il n'est pas compté, parce que le `PathSwitchRequest` S1AP n'ouvre rien (l. 1031-1032, 1059).
7. **Deregistration et Detach : corrigé en Analyzer 2.64.0.** Ils sont des procédures du registre (`ProcedureKind::Deregistration`, `ProcedureKind::Detach`) : voir [Deregistration](#deregistration) et [Detach](#detach).
8. **Release Command PDU : corrigé en 2.66.2.** Elle retire les ID de l'IE 79.
9. **IE absentes des callflows compactés : corrigé en 2.66.3.** Le représentant de publication (`session-engine` `compact_publication_event`) garde les IE que lit le registre :
   - toute cause ;
   - les listes NGAP 55, 58, 71, 72, 74, 75 et 79 ;
   - les listes S1AP 16, 24, 28, 29 et 48 ;
   - le type d'enregistrement 5GMM ;
   - le corps du Service Request EPS court ;
   - toutes les IE `N6-FLOW`.

   Les occurrences S1AP, NAS EPS et `N6-FLOW` ne sont plus fusionnées. La `CreateSessionRequest` entre dans la session LTE par sa transaction GTPv2-C, et une Create Session refusée y entre par la F-TEID de contrôle S11.
10. **SIP sur les callflows compactés :** les IE SIP (`CSeq`, `Reason`) et l'identifiant `sip_call_id` ne sont pas gardés par la compaction. Les appels et les enregistrements IMS d'un petit dataset n'y sont donc pas comptés. C'est hors de la 2.66.3.

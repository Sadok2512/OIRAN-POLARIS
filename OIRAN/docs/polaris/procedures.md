# Procédures

Cette page décrit **comment l'Analyzer reconnaît une procédure** dans une session : ce qui ouvre une tentative, ce qui la ferme en succès ou en échec, et ce qui l'exclut du dénominateur. Chaque règle renvoie au code qui fait foi.

- **Version décrite :** celle de l'Analyzer qui sert cette page (`GET /api/v1/docs`, champ `analyzer_version`). Les lignes de code citées ont été relevées sur le commit `a13bc7e` (2.62.0).
- **Source :** `OIRAN/apps/api/src/procedure_kpis.rs`, fonction `build_ledger` (l. 612-1217), appelée **session par session**.
- **Mise à jour :** un lot qui change l'une de ces règles met à jour cette page dans le même lot.

## Règles communes

- **Ordre de lecture.** Les events d'une session sont lus dans l'ordre de leur horodatage `timestamp_ns`. En cas d'égalité, l'ordre d'origine départage (l. 613-624). Un event dont l'horodatage ne se lit pas comme un entier est **ignoré** (l. 616-621). Voir [Limites connues](#limites-connues), points 1 et 2.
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
  - **ou** la NGAP `InitialContextSetupResponse`, qui ferme en succès la tentative NAS 5G la plus récente (l. 852-855). Voir [limite 3](#limites-connues).
- **Échec :** `Registration Reject`, qui ferme la Registration ouverte la plus récente (l. 719-726).
- **Appariement :** par pile (la plus récente), sans identifiant.

<a id="service-request"></a>
### Service Request (5G)

- **Ouverture :** `Service Request` au plan 5G (l. 706-710).
- **Succès ou échec :** `Service Accept` (succès) ou `Service Reject` (échec), lus sur l'event NAS-5GMM seul (`fiveg_service_outcome`, l. 399-417 ; fermeture l. 730-740). Pour `decoder-nas` avant 0.4.6, les deux étaient inversés à la source, et la règle les remet dans le bon sens.
- **Succès aussi par la NGAP `InitialContextSetupResponse`**, qui ferme la tentative NAS 5G la plus récente (l. 852-855).
- **Appariement :** par pile, sans identifiant.

<a id="ics-5g"></a>
### Initial Context Setup (5G)

- **Ouverture :** NGAP `InitialContextSetupRequest` (l. 835-837).
- **Succès :** `InitialContextSetupResponse` (l. 847-851).
- **Échec :** `InitialContextSetupFailure` (l. 881-884).
- **Appariement :** par file (la plus ancienne), sans identifiant.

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
- **Succès :** la S1AP `InitialContextSetupResponse` ferme en succès la tentative EMM la plus récente (l. 962-964).
- **Échec :** `Attach Reject` ferme la tentative EMM la plus récente, **quelle que soit sa nature** (l. 762-766). Voir [limite 4](#limites-connues).
- **Appariement :** par pile, sans identifiant.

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
- **Échec :** **aucun cas** dans la version décrite. Voir [limite 5](#limites-connues).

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
- **Appariement :** par file, **sans la séquence GTPv2**. Voir [limite 2](#limites-connues).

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
- **Appariement :** par file, **sans la séquence PFCP**.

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
- **Libération d'une PDU 5G :** `PDUSessionResourceReleaseCommand` compte pour 1 (l. 923-935). Voir [limite 8](#limites-connues).
- **E-RAB LTE :** `E-RABReleaseIndication` compte pour 1 (l. 981-986).

<a id="limites-connues"></a>
## Limites connues

Ces limites sont relevées dans la version décrite et seront corrigées par le lot Analyzer 2.66.1 « règles de procédures ». Décision du cœur : OIRAN-POLARIS #14 7566203475, vérifié par CLAUDE1 en 7566312158.

1. **Ordre :** le tri se fait sur `timestamp_ns`, pas sur l'ordre canonique `(capture_id, numéro de paquet)`. Un horodatage illisible écarte l'event (l. 613-624).
2. **Appariement sans identifiant :** les tentatives NAS sont appariées par pile, et celles de Create Session, PFCP et ICS par file, **sans** la séquence GTPv2 ou PFCP ni les identifiants UE NGAP ou S1AP. Deux procédures simultanées dans une même session peuvent se croiser (l. 712-738, 828-830, 849, 957, 1060, 1099-1101).
3. **Fermeture par l'ICS Response :** la tentative NAS la plus récente est fermée en succès, **qu'il s'agisse d'une Registration, d'un Attach ou d'un Service Request** (l. 852-855, 962-964).
4. **Attach Reject :** il ferme la tentative EMM la plus récente, **même un Service Request EPS** (l. 762-766).
5. **E-RAB Setup :** il n'a pas d'échec. La liste des E-RAB en échec (IE 29) n'est pas non plus nommée par le décodeur S1AP (l. 970-980).
6. **HO X2 :** il n'est pas compté, parce que le `PathSwitchRequest` S1AP n'ouvre rien (l. 1031-1032, 1059).
7. **Deregistration et Detach : corrigé en Analyzer 2.64.0.** Ils sont des procédures du registre (`ProcedureKind::Deregistration`, `ProcedureKind::Detach`) : voir [Deregistration](#deregistration) et [Detach](#detach).
8. **Release Command PDU :** elle retire le plus petit ID établi, pas ceux de l'IE 79. Le total reste juste, mais le marquage IMS de la libération peut viser la mauvaise session (l. 923-934).

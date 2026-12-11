# 8. Interfaces et décodeurs

> Ce que chaque décodeur de l'Analyzer sait lire, interface par interface.
> Pour chacun : les messages et les paramètres nommés, un exemple et les limites.
> La fin du chapitre liste les interfaces qui n'ont pas encore de décodeur.

## 8.1 Vue d'ensemble

| Décodeur | Interfaces | Messages nommés | Paramètres nommés |
|---|---|---:|---|
| [NGAP](#ngap) | N2 | 31 | 40 IE |
| [S1AP](#s1ap) | S1-MME | 95 | 35 IE |
| [NAS 5GS](#nas-5gs) | N2, dans le NAS-PDU | 26 (5GMM) + 16 (5GSM) | IE par IEI |
| [NAS EPS](#nas-eps) | S1-MME, dans le NAS-PDU | 32 (EMM) + 19 (ESM) | IE par IEI |
| [GTPv2-C](#gtpv2-c) | S11, S5-C | 17 | 21 IE |
| [GTP-U](#gtp-u) | N3, S1-U, S5-U | 7 types | en-têtes d'extension |
| [PFCP](#pfcp) | N4, Sxab | 12 | 62 IE |
| [Diameter](#diameter) | S6a | 14 commandes | 36 AVP |
| [SBI HTTP/2](#sbi) | SBI | environ 50 opérations | champs JSON |
| [SIP et SDP](#sip-sdp) | IMS, N6 | 11 méthodes | en-têtes, SDP |
| [RTP](#rtp) | N6, IMS | flux | mesures de flux |
| [Flux N6](#n6) | N6 | flux | volumes, TCP, DNS, catégorie |

Un message non nommé est gardé sous un nom générique, par exemple `UnknownNGAPProcedure`. Il n'est pas reconnu comme procédure. Les noms des tables servent aussi à l'arbre des messages du [critère Message](criteres-requete.md#interface-protocole-message).

*Source : `udp_route` (`oiran-decode/src/lib.rs:109`) ; `sctp_route` (`oiran-decode/src/lib.rs:132`).*

<a id="ngap"></a>
## 8.2 NGAP

- **Définition :** la signalisation entre le gNB et l'AMF.
- **Comment c'est lu :** SCTP, PPID 60, sur N2. 31 messages élémentaires et 40 IE nommés. Les sous-champs, comme la cellule et la zone de suivi, sont lus par des fonctions dédiées.
- **Exemple :** `InitialUEMessage` porte le NAS de la Registration et la cellule de l'UE.
- **Limites :** Paging, NGReset, ErrorIndication et les mises à jour de configuration AMF et RAN ne sont pas nommés.
- **Référence 3GPP :** TS 38.413.

*Source : `MESSAGES` (`decoder-ngap/src/lib.rs:1896`) ; `IES` (`decoder-ngap/src/lib.rs:1944`).*

<a id="s1ap"></a>
## 8.3 S1AP

- **Définition :** la signalisation entre l'eNB et la MME.
- **Comment c'est lu :** SCTP, PPID 18, sur S1-MME. 95 messages et 35 IE nommés, dont les listes d'E-RAB en échec (IE 29 et 48, avec l'E-RAB et la catégorie de cause).
- **Exemple :** `E-RABSetupResponse` porte les E-RAB établis (IE 28) et refusés (IE 29).
- **Limites :** aucune connue sur les messages nommés.
- **Référence 3GPP :** TS 36.413.

*Source : `MESSAGES` (`decoder-s1ap/src/lib.rs:679`) ; `IES` (`decoder-s1ap/src/lib.rs:795`).*

<a id="nas-5gs"></a>
## 8.4 NAS 5GS

- **Définition :** la signalisation entre l'UE et le cœur 5G (5GMM pour la mobilité, 5GSM pour les sessions).
- **Comment c'est lu :** dans le NAS-PDU des messages NGAP. 26 noms 5GMM (sur 28 types : Deregistration Request et Accept ont chacun deux types) et 16 noms 5GSM. Les IE optionnelles sont nommées par leur IEI.
- **Exemple :** `Registration Request` donne le type d'enregistrement et l'identité, aussitôt pseudonymisée.
- **Limites :** un NAS protégé n'est pas déchiffré ; seul le NAS en clair est lu.
- **Référence 3GPP :** TS 24.501.

*Source : `MM_5GS_MESSAGES` (`decoder-nas/src/lib.rs:1076`) ; `SM_5GS_MESSAGES` (`decoder-nas/src/lib.rs:1136`).*

<a id="nas-eps"></a>
## 8.5 NAS EPS

- **Définition :** la signalisation entre l'UE et le cœur LTE (EMM pour la mobilité, ESM pour les bearers).
- **Comment c'est lu :** dans le NAS-PDU des messages S1AP. 32 noms EMM et 19 noms ESM ; le Service Request court est reconnu.
- **Exemple :** `Attach Request` porte la PDN Connectivity Request dans son conteneur ESM.
- **Limites :** un NAS protégé n'est pas déchiffré.
- **Référence 3GPP :** TS 24.301.

*Source : `EMM_MESSAGES` (`decoder-nas/src/lib.rs:1768`) ; `ESM_MESSAGES` (`decoder-nas/src/lib.rs:1833`).*

<a id="gtpv2-c"></a>
## 8.6 GTPv2-C

- **Définition :** le contrôle des sessions entre MME, SGW et PGW.
- **Comment c'est lu :** UDP 2123, sur S11 et S5-C. 17 messages et 21 IE nommés.
- **Exemple :** `CreateSessionResponse` porte la cause, l'adresse de l'UE et les tunnels du bearer.
- **Limites :** la QoS du bearer (IE 80) n'est pas décodée.
- **Référence 3GPP :** TS 29.274.

*Source : `MESSAGES` (`decoder-gtpv2c/src/lib.rs:326`) ; `IES` (`decoder-gtpv2c/src/lib.rs:352`).*

<a id="gtp-u"></a>
## 8.7 GTP-U

- **Définition :** le transport des données de l'UE dans un tunnel.
- **Comment c'est lu :** UDP 2152, sur N3, S1-U et S5-U. 7 types de messages, les en-têtes d'extension (dont le QFI) et un classement du trafic interne.
- **Exemple :** un G-PDU avec PDU Session Container donne le QFI du flux.
- **Limites :** le trafic interne n'est classé que par port ; la classification par nom est au [chapitre 7](classification.md).
- **Référence 3GPP :** TS 29.281 ; TS 38.415.

*Source : `name` (`decoder-gtpu/src/lib.rs:510`).*

<a id="pfcp"></a>
## 8.8 PFCP

- **Définition :** le contrôle de l'UPF par le SMF.
- **Comment c'est lu :** UDP 8805, sur N4 et Sxab. 12 messages et 62 IE nommés ; l'adresse de l'UE est pseudonymisée.
- **Exemple :** `PFCP Session Establishment Response` porte le tunnel N3 alloué par l'UPF.
- **Limites :** aucune connue sur les messages nommés.
- **Référence 3GPP :** TS 29.244.

*Source : `MESSAGES` (`decoder-pfcp/src/lib.rs:545`) ; `IES` (`decoder-pfcp/src/lib.rs:565`).*

<a id="diameter"></a>
## 8.9 Diameter

- **Définition :** l'échange entre la MME et le HSS.
- **Comment c'est lu :** S6a seulement, en SCTP ou en TCP 3868. 14 commandes (CER, DWR, ULR, CLR, AIR, PUR, NOR et leurs réponses) et 36 AVP nommés.
- **Exemple :** `Update-Location-Answer` porte le résultat et le profil d'abonnement.
- **Limites :** les AVP de clés sont effacés à la source. Gx et Rx ne sont pas routés ; voir [8.14](#manques).
- **Référence 3GPP :** TS 29.272.

*Source : `COMMANDS` (`decoder-diameter/src/lib.rs:301`) ; `AVPS` (`decoder-diameter/src/lib.rs:328`) ; `is_s6a_diameter_tcp` (`oiran-decode/src/lib.rs:155`).*

<a id="sbi"></a>
## 8.10 SBI HTTP/2

- **Définition :** les échanges entre fonctions du cœur 5G (AMF, SMF, UDM…).
- **Comment c'est lu :** HTTP/2 sur TCP. Le service vient du chemin ; environ 50 opérations sont reconnues par le chemin et la méthode. Les champs JSON du corps sont gardés.
- **Exemple :** `CreateSMContext` est reconnu sur le service de gestion des sessions du SMF.
- **Limites :** un chemin inconnu est publié en `UnsupportedSbiOperation`, jamais deviné. La fonction réseau d'une cible désignée par son adresse vient de la configuration.
- **Référence 3GPP :** TS 29.500 ; TS 29.502 ; TS 29.518.

*Source : `classify` (`decoder-sbi/src/lib.rs:1321`) ; `service_from_path` (`decoder-sbi/src/lib.rs:1623`).*

<a id="sip-sdp"></a>
## 8.11 SIP et SDP

- **Définition :** la signalisation de la voix et de la visio sur IMS.
- **Comment c'est lu :** UDP 5060, sur IMS et N6. 11 méthodes (REGISTER, INVITE, BYE, ACK, CANCEL, OPTIONS, PRACK, UPDATE, MESSAGE, SUBSCRIBE, NOTIFY) et les réponses par code. Les en-têtes et un résumé SDP sont gardés.
- **Exemple :** un `INVITE` porte le codec proposé dans son SDP.
- **Limites :** voir [10. Limites connues](limites.md#procedures) pour l'IMS sur les petits datasets.
- **Référence 3GPP :** TS 24.229 ; RFC 3261 ; RFC 4566.

*Source : `SdpSummary` (`decoder-sip/src/lib.rs:88`).*

<a id="rtp"></a>
## 8.12 RTP

- **Définition :** le transport de la voix et de la vidéo.
- **Comment c'est lu :** sur les ports négociés par SDP. L'unité est le flux : paquets, pertes, gigue et type de codec.
- **Exemple :** un flux AMR-WB de 500 paquets, 2 pertes, gigue de 4 ms.
- **Limites :** la perte et la gigue ne sont pas encore servies en KPI ; voir [6. KPI](kpi.md).
- **Référence 3GPP :** RFC 3550.

*Source : `decoder-rtp/src/lib.rs`, documentation du module.*

<a id="n6"></a>
## 8.13 Flux N6

- **Définition :** le trafic de données d'un UE vers un serveur, regroupé par adresses et ports.
- **Comment c'est lu :** sur une capture N6. Chaque flux donne ses volumes, la qualité TCP (ouverture, retransmissions, hors ordre, fenêtres nulles, RST), les réponses DNS et sa classification : catégorie, application, méthode et confiance. Les méthodes sont décrites au [chapitre 7](classification.md).
- **Exemple :** un flux TLS vers un serveur vidéo donne la catégorie Video et 2 Mo descendants.
- **Limites :** un flux n'est rattaché à une session que par l'adresse UE vue dans le PFCP. Voir [10. Limites connues](limites.md#trafic).
- **Référence 3GPP :** RFC 9293 (TCP) ; RFC 1035 (DNS).

*Source : `APP_TABLE` et `TrafficFlowAggregator` (`oiran-decode/src/n6_traffic.rs`) ; `initial_client_hello` (`oiran-decode/src/quic.rs`) ; `traffic_category_of` (`oiran-decode/src/n6_traffic.rs`).*

<a id="manques"></a>
## 8.14 Interfaces sans décodeur

| Interface | Manque | Effet |
|---|---|---|
| X2AP (X2-C) | `decoder-x2ap` 0.3.0 (2.67.14, lot X2-3) : les 107 messages des 59 procédures de TS 36.423 V17.4.0 sont nommés ; IE lues seulement pour le handover X2 et l'EN-DC ; IE 14 (KeNB*) et IE 203 (S-KgNB) retenues | les procédures hors handover et EN-DC (X2 Setup, charge, SeNB, MBS…) gardent le conteneur d'IE générique |
| XnAP (Xn-C) | `decoder-xnap` 0.1.0 (2.67.19, lot Xn-1) : seul le handover Xn est nommé (codes 0, 1, 2, 6, 21) ; IE 83 retenue (KgNB*), seul son `ng-c-UE-reference` est lu | les autres procédures (dual connectivity, Xn Setup…) sortent `UnknownXnAPProcedure` jusqu'aux lots Xn-2 et Xn-3 |
| Diameter Gx et Rx | non routés | pas de contrôle de politique ni de session IMS côté PCRF |
| NGAP, procédures | Paging, NGReset, ErrorIndication, mises à jour de configuration | messages publiés sous un nom générique |
| N6 applicatif | pas de lecture HTTP au-delà du nom du serveur | la classification s'arrête au nom et au port |

Chaque nouveau décodeur est livré avec des scénarios du [générateur de données fictives](donnees-fictives.md).

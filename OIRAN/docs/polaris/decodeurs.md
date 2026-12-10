# Décodeurs et couverture

Cette page liste **ce que chaque décodeur de l'Analyzer sait décoder** : interface, protocole, messages nommés et attributs nommés, avec la table du code qui fait foi. Elle signale aussi **les interfaces sans décodeur**.

- **Version décrite :** celle de l'Analyzer qui sert cette page (`GET /api/v1/docs`, champ `analyzer_version`). Les lignes de code citées ont été relevées sur le commit `a13bc7e` (2.62.0).
- **Routage des interfaces :** `OIRAN/oiran-decode/src/lib.rs`, `udp_route` (l. 109-130) et `sctp_route` (l. 132-153).
- **Lecture des comptes :** ils viennent des tables des décodeurs, tests exclus. Un message non nommé est publié sous un nom générique (par exemple `UnknownNGAPProcedure`). Il est conservé, mais il n'est pas reconnu comme procédure.
- **Mise à jour :** un lot qui ajoute un décodeur, un message ou un attribut met à jour cette page dans le même lot.

| Décodeur | Interfaces | Messages nommés | Attributs nommés |
|---|---|---:|---|
| [NGAP](#ngap) | N2 | 32 | 40 IE |
| [S1AP](#s1ap) | S1-MME | 95 | 33 IE |
| [NAS-5GS](#nas-5gs) | N2, dans le NAS-PDU | 27 + 17 | table IEI commune |
| [NAS-EPS](#nas-eps) | S1-MME, dans le NAS-PDU | 33 + 20 | 75 IEI + 29 IE obligatoires |
| [GTPv2-C](#gtpv2-c) | S11, S5-C | 18 | 21 IE |
| [GTP-U](#gtp-u) | N3, S1-U, S5-U | 7 types | en-têtes d'extension |
| [PFCP](#pfcp) | N4, Sxab | 13 | 62 IE |
| [Diameter](#diameter) | S6a | 15 commandes | 36 AVP |
| [SBI HTTP/2](#sbi) | SBI | environ 50 opérations | champs JSON |
| [SIP/SDP](#sip-sdp) | IMS, N6 | 11 méthodes | en-têtes, SDP |
| [RTP](#rtp) | N6, IMS | flux | mesures de flux |

<a id="ngap"></a>
## NGAP

- **Interface :** N2, SCTP PPID 60 (`sctp_route`, l. 134).
- **Messages :** 31 messages élémentaires nommés. Ils couvrent NG Setup, Initial UE, NAS Transport, Initial Context Setup, PDU Session Resource Setup et Release, UE Context Release, Handover N2 (Required, Request, Command, Notify, Cancel) et Path Switch (Xn). Table : `OIRAN/decoder-ngap/src/lib.rs`, `MESSAGES` (lue par `message_name` et par le catalogue, depuis l'Analyzer 2.65.0).
- **Attributs :** 40 IE nommées (table `IES`, lue par `ie_name` et par le catalogue). Les sous-champs, par exemple `nr_cell_id` et `tac` sous `UserLocationInformation`, sont produits par les fonctions `decode_*` du même fichier.
- **Non nommés :** Paging, NGReset, ErrorIndication, AMF Configuration Update et RAN Configuration Update sont publiés en `UnknownNGAPProcedure`.

<a id="s1ap"></a>
## S1AP

- **Interface :** S1-MME, SCTP PPID 18 (`sctp_route`, l. 149).
- **Messages :** 95 noms. Table : `OIRAN/decoder-s1ap/src/lib.rs`, `MESSAGES` (lue par `message_name` et par le catalogue).
- **Attributs :** 33 IE nommées (table `IES`). La liste des E-RAB en échec (IE 29 et IE 48) n'est pas nommée.

<a id="nas-5gs"></a>
## NAS-5GS

- **Transport :** dans le NAS-PDU NGAP. En clair seulement : un NAS protégé n'est pas déchiffré.
- **Messages :** 5GMM 26 noms (`OIRAN/decoder-nas/src/lib.rs`, table `MM_5GS_MESSAGES`, 28 types : Deregistration Request et Accept ont chacun deux types) et 5GSM 16 (table `SM_5GS_MESSAGES`).
- **Attributs :** les IE obligatoires sont nommées dans les fonctions de décodage. Les IE optionnelles le sont par leur IEI (`parse_optional_tlvs`, l. 728 ; table IEI commune avec EPS, l. 773-1887).

<a id="nas-eps"></a>
## NAS-EPS

- **Transport :** dans le NAS-PDU S1AP. En clair seulement.
- **Messages :** EMM 32 (table `EMM_MESSAGES`) et ESM 19 (table `ESM_MESSAGES`).
- **Attributs :** 75 IEI nommés dans la table commune 5GS et EPS (l. 773-1887), plus 29 IE obligatoires nommées par `ie("…")`.

<a id="gtpv2-c"></a>
## GTPv2-C

- **Interfaces :** S11 et S5-C, UDP 2123 (`udp_route`, l. 115 et 120).
- **Messages :** 17 (`OIRAN/decoder-gtpv2c/src/lib.rs`, table `MESSAGES`).
- **Attributs :** 21 IE nommées (table `IES`). La Bearer QoS (IE 80) n'est pas décodée.

<a id="gtp-u"></a>
## GTP-U

- **Interfaces :** N3, S1-U et S5-U, UDP 2152 (`udp_route`, l. 112, 114 et 119).
- **Messages :** 7 types (`OIRAN/decoder-gtpu/src/lib.rs`, `name`, l. 510-520).
- **Attributs :** en-têtes d'extension, dont le PDU Session Container (QFI), et classement du trafic interne.

<a id="pfcp"></a>
## PFCP

- **Interfaces :** N4 et Sxab, UDP 8805 (`udp_route`, l. 113 et 121).
- **Messages :** 12 (`OIRAN/decoder-pfcp/src/lib.rs`, table `MESSAGES`).
- **Attributs :** 62 IE nommées (table `IES`).

<a id="diameter"></a>
## Diameter

- **Interface :** **S6a seulement**, en SCTP quel que soit le PPID ou en TCP 3868 (`sctp_route`, l. 150 ; `is_s6a_diameter_tcp`).
- **Commandes :** 14, soit CER, DWR, ULR, CLR, AIR, PUR et NOR avec leurs réponses (`OIRAN/decoder-diameter/src/lib.rs`, table `COMMANDS`, 14 entrées).
- **Attributs :** 36 AVP nommés (table `AVPS`). Les AVP de clés sont effacés à la source (`wipe_key_avps`).

<a id="sbi"></a>
## SBI HTTP/2

- **Interface :** SBI, en TCP.
- **Services :** tout segment `n…-…` du chemin est pris comme nom de service (`OIRAN/decoder-sbi/src/lib.rs`, `service_from_path`, l. 1623). C'est une règle générique, pas une liste.
- **Opérations :** environ 50 opérations classées à partir du chemin et de la méthode (`classify`, l. 1321-1622). Un chemin inconnu est publié en `UnsupportedSbiOperation`, jamais deviné.
- **Attributs :** champs JSON du corps, nommés tels quels (`json_fields`, l. 1687).

<a id="sip-sdp"></a>
## SIP et SDP

- **Interfaces :** IMS et N6, UDP 5060 (`udp_route`, l. 123 et 127).
- **Messages :** 11 méthodes (REGISTER, INVITE, BYE, ACK, CANCEL, OPTIONS, PRACK, UPDATE, MESSAGE, SUBSCRIBE, NOTIFY ; `OIRAN/decoder-sip/src/lib.rs`, l. 348) et les réponses par code de statut.
- **Attributs :** en-têtes (Call-ID, CSeq, From, To…) et résumé SDP (`SdpSummary`, l. 88).

<a id="rtp"></a>
## RTP

- **Interfaces :** N6 et IMS, sur les ports négociés par SDP.
- **Messages :** aucun. L'unité est le flux.
- **Mesures :** `packets`, `loss`, `jitter_ns` (RFC 3550) et `codec_payload_type` (`OIRAN/decoder-rtp/src/lib.rs`, documentation du module, l. 25-40).

<a id="manques"></a>
## Interfaces sans décodeur

Ces interfaces sont **le vrai manque à combler**. Le chantier « décodeurs manquants » est décidé par le cœur (OIRAN-POLARIS #14 7566079341 §C), dans cet ordre :

1. **X2AP** (X2-C, SCTP PPID 27) : aucun décodeur ni route. Le handover X2 n'est vu que par le Path Switch S1AP.
2. **XnAP** (Xn-C, SCTP PPID 61) : aucun décodeur ni route. Le handover Xn n'est vu que par le Path Switch NGAP.
3. **Diameter Gx et Rx** : le Diameter n'est routé que sur S6a, et aucune commande Gx ou Rx n'est nommée (CCR/CCA, RAR/RAA, AAR/AAA, STR/STA, ASR/ASA). Côté S6a, IDR, DSR et RSR manquent aussi.
4. **NGAP, procédures manquantes :** Paging, NGReset, ErrorIndication, AMF Configuration Update et RAN Configuration Update.
5. **N6 hors SIP et RTP :** pas de décodeur applicatif complet du trafic vers le réseau de données. Depuis l'Analyzer 2.67.0 (oiran-decode 0.17.0), chaque flux N6 est **classé** (`OIRAN/oiran-decode/src/n6_traffic.rs`, table `APP_TABLE` version 2, et `quic.rs`).
   - **Méthodes :** SNI TLS, SNI QUIC, DNS (nom, puis adresses des réponses), STUN, WireGuard, ports IKE, OpenVPN et 3478.
   - **Limites :**
     - un ClientHello QUIC réparti sur plusieurs paquets n'est pas lu ;
     - l'étiquette AEAD du paquet Initial n'est pas vérifiée ;
     - ESP n'est pas suivi ;
     - seule une capture de l'**interface N6** produit des flux : le trafic interne de N3 n'est pas agrégé (lot 2.67.1 proposé).

Chaque nouveau décodeur est livré avec des pcap fictifs du générateur (voir la page « Données fictives »).

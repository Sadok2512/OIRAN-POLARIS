# Changelog — tools/synthetic-pcap

## 0.9.2 — `5g-nas-segment-bench` : le banc NAS avec des copies du N2 et du SBI coupées entre deux UE (cœur OIRAN-POLARIS #17 r296, r297 ; Analyzer 2.68.1)

- **Scénario `5g-nas-segment-bench`** (module `synthpcap/segment_bench.py`) : `N2.pcap`, `SBI.pcap`, `N3.pcap`, `N4.pcap` et `N6.pcap` sont ceux de `5g-nas-ciphered-bench` à graine et nombre d'UE égaux. Il y ajoute `N2-1.pcap` / `N2-2.pcap` et `SBI-1.pcap` / `SBI-2.pcap`, des copies du N2 et du SBI coupées au début de l'attache de l'UE `ues // 2`.
- **Copies octet pour octet** : chaque copie est une suite de trames du fichier entier, et les deux copies mises bout à bout le redonnent.
- **Manifeste** `expected.segments` :
  - `copies` : le plan de chaque copie ;
  - `cuts` : les deux moitiés de chaque plan ;
  - `boundary_ue` ;
  - `variants` : A (N2 et SBI entiers), B (N2 coupé, SBI entier), C (N2 et SBI coupés), ce que l'Analyzer rejoue.
- **Clés** : jeu de test 1 de TS 35.208 seulement, comme le banc NAS.
- **Oracle tshark** : une copie est contrôlée (isolement par plan), mais n'est ni comptée ni additionnée une seconde fois (`_copies`). Le compte des paquets par plan l'exclut aussi.
- **Gardes** : `NasSegmentBench`, 2 tests :
  - les copies redonnent le fichier entier, et le contrôle passe ;
  - tshark trouve des attaches entières dans chaque copie N2.
- Les autres scénarios ne changent pas : 63 pcap identiques à la 0.8.1, 71 identiques à la 0.9.1. Les 35 manifestes ne diffèrent que par `generator_version`.

## 0.9.1 — `ipsec-esp-bench` : chaque capture ESP porte des attaches entières (cœur OIRAN-POLARIS #17 r295 ; Analyzer 2.68.0)

- En 0.9.0, le N2 était coupé à la moitié de ses messages : à 1 UE, une attache passait d'un fichier à l'autre. L'Analyzer, rejouant chaque fichier comme un segment, perd alors le pseudonyme de la session e2e. Cet écart antérieur est mesuré sur le code en service, sans ESP (`E2E_PSEUDONYM_LOST_ACROSS_N2_SEGMENTS`, DEV 8202084105).
- La coupure tombe maintenant entre deux UE : `N2-esp-gcm.pcap` porte le NG Setup et les UE 0 à `ues // 2 - 1`, `N2-esp-cbc.pcap` porte les autres. Le banc de l'Analyzer prend 2 UE (graine 1) : un par capture.
- Le SBI est coupé au même instant (`SBI-1.pcap`, `SBI-2.pcap`), comme au lab où les plans de la node CONTROL tournent ensemble. Avec un seul segment SBI face à deux segments N2, l'Analyzer laisse le NAS de l'UE du second segment N2 en `NO_AUTH_SEEN`. Cet écart antérieur est mesuré sur le code en service, sans ESP (`NAS_NO_AUTH_SEEN_WHEN_N2_AND_SBI_SEGMENTS_MISALIGNED`). `expected.ipsec.segments` donne l'ordre des segments du N2 et du SBI.
- Garde : dans `test_tshark_opens_every_esp_packet_with_the_public_sas`, chaque fichier porte autant d'InitialUEMessage que de PDUSessionResourceSetupResponse, soit le nombre d'UE attendu.
- Les autres scénarios ne changent pas. Seul `generator_version` passe à 0.9.1.

## 0.9.0 — `ipsec-esp-bench` : la preuve du déchiffrement ESP sur banc, avec les seuls vecteurs publics (cœur OIRAN-POLARIS #17 r294 ; Analyzer 2.68.0)

- **Scénario `ipsec-esp-bench`** (module `synthpcap/ipsec_bench.py`) : le banc NAS de la 0.8.0, dont le N2 passe sous ESP en mode tunnel (RFC 4303), une SA par sens.
  - `N2-esp-gcm.pcap` : la première moitié des messages NGAP, AES-GCM-128 vers l'AMF, AES-GCM-256 vers le gNB (RFC 4106, ICV de 16 octets). Deux messages IKE (en-tête IKE_SA_INIT seul, UDP 500) au début.
  - `N2-esp-cbc.pcap` : la seconde moitié, AES-CBC-128 avec HMAC-SHA1-96 vers l'AMF et HMAC-SHA-256-128 vers le gNB (RFC 3602, 2404, 4868). Un rejeu exact d'un paquet à la fin.
  - Dans chacun : deux paquets à ICV faux (un par sens), au contenu intègre et au numéro de séquence neuf, et un paquet d'un SPI sans SA (`0x0000dead`, bourrage déterministe).
  - `N3-esp.pcap` : le GTP-U du N3 sous ESP (AES-GCM-128), pour la sonde ADDITIONAL.
  - `N3`, `N4`, `N6`, `SBI` : en clair, octet pour octet ceux de `5g-nas-ciphered-bench` (graine 1, 1 UE).
- **Clés : vecteurs publics seulement.** AES-GCM-128 : cas 3 de [GCM], auquel renvoie le §9 de la RFC 4106. AES-GCM-256 et la clé du N3 : paquets 3 et 1 de draft-mcgrew-gcm-test-01 (la clé du N3 n'est pas nulle : l'Analyzer peut la chercher sur son disque). AES-CBC : cas 1 et 2 de la RFC 3602 §4. HMAC-SHA1-96 : cas 1 de la RFC 2202, à laquelle renvoie la RFC 2404 (qui n'a pas de vecteurs propres). HMAC-SHA-256-128 : AUTH256-1 de la RFC 4868. Les IV dérivent du numéro de séquence.
- **Manifeste** : `expected.ipsec.control` (esp_seen 20, esp_decrypted 13, esp_auth_failed 4, esp_no_sa 2, esp_replay_dropped 1, ike_seen 2 à la graine 1, 1 UE), `expected.ipsec.additional` (tout l'ESP sans SA), `expected.ipsec.sas` (les SA et leur ligne au format de l'Analyzer), `expected.ipsec.files` (le plan de chaque fichier ESP), `identities.ipsec`.
- **`check.py`** : un paquet ESP est déchiffré avec les SA du banc, et son paquet intérieur passe les mêmes contrôles qu'un paquet en clair. Un ICV faux n'est admis que s'il est la corruption déclarée (dernier octet inversé). Un SPI sans SA n'est admis que s'il est celui du banc et ne porte que son bourrage. L'IKE n'est admis que sous la forme de l'en-tête du banc. `check_files` contrôle ensemble les fichiers d'un même plan, dans l'ordre de leur première trame : le N2 coupé en deux garde ses SUCI. `generate.py` s'en sert.
- **Oracle tshark** : pour ce scénario, tshark déchiffre l'ESP avec les mêmes SA (table `esp_sa` dans un profil temporaire), ICV vérifié. L'isolement par interface lit le plan des fichiers ESP. Les volumes N6 ne lisent pas `N3-esp`, copie sous ESP du N3, que `IpsecEspBench` contrôle à part.
- **Schéma** : `scenario_id` admet le préfixe `ipsec`. Dans `files[]`, `interfaces` porte le plan du fichier (`N2` pour `N2-esp-gcm.pcap`) ; `test_manifest_sha256_and_packet_count_match_file` lit le fichier par son nom.
- **Gardes** : `IpsecEspBench` (4 tests : clés égales aux vecteurs publics recopiés et ligne au format de l'Analyzer ; comptes égaux aux paquets écrits ; corruption non déclarée, SPI inconnu, bourrage changé et IKE altéré refusés par le contrôle ; tshark ouvre chaque paquet, compte les ICV faux, les SPI sans SA, l'IKE et le rejeu, et retrouve tous les messages NGAP du manifeste). `test_manifest_sha256_and_packet_count_match_file` compte les NGAP déchiffrés du N2 sous ESP.
- **Aucun pcap existant ne change** : les autres scénarios sont identiques, seul `generator_version` passe à 0.9.0.

## 0.8.1 — oracle tshark réaligné sur les 6 scénarios antérieurs, contenu généré inchangé (cœur OIRAN-POLARIS #17 r289, arbitrage r290 V1)

- **Oracle périmé, corrigé (A)** : la table d'isolement par interface reçoit `X2` et `Xn` (KeyError caché derrière l'échec précédent) ; l'oracle lit aussi les causes NGAP `misc` et `protocol` (`ngap.misc`, `ngap.protocol`, noms tirés de pycrate).
- **Trames malformées dans un conteneur nommé (B1)** : une trame malformée n'est admise que si l'exception de tshark tombe dans l'un des 5 conteneurs opaques que le générateur remplit d'un seul octet `00` : `rRC-Context`, `TargeteNBtoSource-eNBTransparentContainer`, `MeNBtoSgNBContainer`, `SgNBtoMeNBContainer` et `nG-RAN-Cell`. Il faut aussi que la valeur soit exactement `00` et que tshark y ouvre le type interne attendu. Le compte est fixé par scénario, par graine et par interface (`PLACEHOLDER_BREAKS`), à la graine du test (7, 4 UE) comme à la génération par défaut (1, 10 UE). Toute autre trame malformée ou en erreur reste un écart (`HORS:…`).
- **NAS non annoncé, exclusion déclarée (B2)** : `5g-errors-quality` : par UE, la PDU Session Release Command (cause 5GSM 36) dans un DownlinkNASTransport, puis son écho par NASNonDeliveryIndication (`nas_unannounced`). L'oracle compare tshark au manifeste augmenté de cette exclusion, clé par clé (`declared_gap`), et vérifie les deux porteurs. Tout autre NAS non annoncé, ou un compte en trop, reste rouge. Le manifeste ne change pas.
- **Gardes** : `OracleGuards` (malformée hors conteneur nommé, valeur autre que `00`, erreur sans exception ; NAS non annoncé, compte en trop, exclusion hors de son scénario) ; `test_placeholder_breaks_at_the_default_generation`.
- **Écarts ouverts** : `PLACEHOLDER_RRC_CONTAINERS` (tshark abandonne ces trames à l'exception, il ne lit pas les IE qui suivent ; l'enveloppe X2AP/XnAP reste contrôlée par pycrate dans `check.py`) ; `NAS_MANIFEST_OMITS_RELEASE_ECHO` (le manifeste de `5g-errors-quality` n'annonce pas ces NAS). La voie V2 (contenu corrigé, fixtures de l'Analyzer régénérées) est possible mais non engagée.
- `TSHARK_ORACLE_STALE` (0.8.0) est fermé.
- **Aucun pcap ne change** : le générateur n'est pas modifié. Seul `generator_version` du manifeste passe à 0.8.1.

## 0.8.0 — `5g-nas-ciphered-bench` : la preuve NAS et de bout en bout sur banc, avec les seuls jeux de test publics de 3GPP (cœur OIRAN-POLARIS #16 r286 ; Analyzer 2.67.70-n)

- **Clés : jeu de test 1 de TS 35.208 seulement** (module `synthpcap/aka5g.py`). Milenage (TS 35.206) vérifié sur les 8 sorties publiées du jeu ; dérivations 5G de TS 33.501 annexe A (K_AUSF, RES*, HXRES*, K_SEAF, K_AMF, K_NASenc, K_NASint) ; 128-NEA2 et 128-NIA2 vérifiés sur les vecteurs de TS 33.401 annexe C. Aucune clé du lab, aucune clé tirée au hasard ; rien n'est lu d'un fichier de clés.
- **SBI** (module `synthpcap/http2.py`) : HTTP/2 clair (h2c, TCP 7777), poignée de main TCP avec sommes de contrôle, préface, SETTINGS, HEADERS (HPACK littéral sans indexation ni Huffman) et DATA.
- **Scénario `5g-nas-ciphered-bench`** (module `synthpcap/nas_bench.py`), par UE :
  - N2 : Registration Request (SUCI au schéma nul), Authentication Request et Response (5G-AKA), Security Mode Command (en-tête 3), Security Mode Complete (en-tête 4), puis Registration Accept, Registration Complete et la session PDU chiffrés en NEA2 (en-tête 2), MAC NIA2 juste ;
  - SBI : Nausf_UEAuthentication, création (201, `5gAuthData`), puis confirmation 5G-AKA (200, `supi` et `kseaf`), comme sur le réseau réel ;
  - N4 : PFCP Session Establishment ; N3 et N6 : échos ICMP.
  - Manifeste : `expected.nas_security` (5 NAS chiffrés par UE, `expected_nas_deciphered`, `expected_nas_ciphered_no_key` = 0), `sbi_messages`, `identities.nas_security`.
- **`nas5g.py`** : Authentication Request et Response, Security Mode Command et Complete.
- **`check.py`** : un NAS 5GMM protégé n'est admis que s'il est vérifiable sur place (clés du jeu de test 1 pour un SUCI 001/01 vu plus tôt dans le fichier, MAC NIA2 juste, contenu déchiffré contrôlé comme un NAS en clair). Le SBI est lu : trames entières, HPACK du générateur, SUPI sous 00101, aucune clé longue terme ni intermédiaire (K, OP, OPc, CK, IK, K_AUSF, XRES), adresses RFC 5737. Schéma : interface `SBI`.
- **Règle de fiction changée pour ce seul scénario** (r286) : NAS protégé et K_SEAF présents, dérivés du jeu de test public. Les autres scénarios restent en clair.
- **Gardes** : `NasCipheredBench` (6 tests : jeu 1 de TS 35.208, vecteurs KDF/NEA2/NIA2, reproductibilité et contrôle, K_SEAF dans le SBI sans clé longue terme, MAC altéré ou abonné inconnu refusés, fiction SBI). L'oracle tshark lit le SBI et compte les NAS lisibles en clair du banc.
- **Gardes réparées, en échec déjà en 0.7.19** : `test_manifest_sha256_and_packet_count_match_file` ignorait les G-PDU S1-U dans `gtpu_packets` ; `test_tshark_counts_equal_manifest` n'avait pas d'entrée `S1-U` (KeyError).
- **Oracle tshark par scénario** (`subTest`) : un échec n'arrête plus le contrôle des scénarios suivants. Le `KeyError` S1-U l'arrêtait depuis 0.7.8. Le sens montant S1-U (vers le SGW-U) est reconnu.
- **Écart ouvert, `TSHARK_ORACLE_STALE`** : l'oracle, enfin parcouru jusqu'au bout, échoue sur 6 scénarios antérieurs jamais contrôlés jusqu'ici : `5g-node-messages` (cause NGAP `misc` non lue), `5g-errors-quality` (comptes NAS), `4g-handover-x2ap`, `4g-endc-sgnb`, `4g-endc-sgnb-teid-ambiguous` et `5g-handover-xnap` (trames signalées par tshark). `5g-nas-ciphered-bench` y passe. Non corrigé dans ce lot.
- **Aucun pcap existant ne change.**

## 0.7.19 — `5g-handover-xnap` : handover Xn vu sur Xn-C et par l'AMF (lot Xn-1 de l'Analyzer 2.67.19 ; cœur OIRAN-POLARIS #14 7637524716)

- `synthpcap/ngap.py` : `path_switch_request` (code 25, IE 100 `SourceAMF-UE-NGAP-ID`) et `path_switch_request_acknowledge`.
- Module `synthpcap/xnap.py` (TS 38.423 V17.4.0, pycrate `XnAP`) : HandoverRequest (IE 73, 7, 78, 15, 83 `UEContextInfoHORequest` avec `ng-c-UE-reference` et une clé KgNB* nulle fictive, 88), HandoverRequestAcknowledge, HandoverPreparationFailure, SNStatusTransfer, UEContextRelease.
- Scénario `5g-handover-xnap` (module `synthpcap/handover_xnap.py`) : Registration et PDU sur gNB-1 ; UE pairs : HO Xn réussi (XnAP Request, Ack, SN Status Transfer, Path Switch NGAP du gNB-2, XnAP UE Context Release, libération sur gNB-2) ; UE impairs : Preparation Failure. **ID XnAP réutilisés.** Fichiers `N2.pcap` et `Xn.pcap` (SCTP PPID 61, port 38422). `check.py` vérifie XnAP ; schéma : interface `Xn`, `xnap_messages`.
- **Aucun pcap existant ne change.** Garde `HandoverXnap`.

## 0.7.18 — `4g-endc-sgnb-teid-ambiguous` : un ajout de SgNB dont le TEID S1-U est porté par deux contextes (Analyzer 2.67.14 ; cœur OIRAN-POLARIS #14 7629103213)

- `endc_sgnb(shared_teid=True)` : tous les UE reçoivent le même TEID S1-U montant du SGW ; seul l'UE 0 ajoute un SgNB (PDCP au SgNB, ce TEID, Acknowledge, Reconfiguration Complete, Release). Manifeste : `sgnb_addition_without_unique_context = 1`, aucun message EN-DC en session, l'ajout dans `x2ap_messages_outside_session`. Les blocs EN-DC passent dans `_sgnb` sans changer l'ordre des tirages.
- **Aucun pcap existant ne change** (`4g-endc-sgnb` octet pour octet identique à la 0.7.17). Garde `EndcSgnbTeidAmbiguous`.

## 0.7.17 — `4g-endc-sgnb` : EN-DC, ajout du SgNB sur X2-C (lot X2-2 de l'Analyzer 2.67.13 ; cœur OIRAN-POLARIS #14 7628065279)

- `synthpcap/x2ap.py` : SgNB Addition Request (IE 111, 248, 203 `SgNBSecurityKey` nulle fictive, 204, 205 en PDCP au SgNB avec `s1-UL-GTPtunnelEndpoint` ou en PDCP au MeNB, 206, 279 ; variante `full` avec tous les champs optionnels de la branche), Acknowledge, Reject, Reconfiguration Complete, Release Request et Acknowledge.
- Scénario `4g-endc-sgnb` (module `synthpcap/endc_sgnb.py`) : attach sur le MeNB ; UE pairs : ajout en PDCP au SgNB (TEID S1-U montant du SGW), Acknowledge, Reconfiguration Complete, puis Release ; UE impairs : ajout en PDCP au MeNB et Reject, hors session. **MeNB et SgNB UE X2AP ID réutilisés.** Fichiers `X2.pcap`, `S1-MME.pcap`, `S11.pcap`.
- **Aucun pcap existant ne change.** Garde `EndcSgnb`.

## 0.7.16 — `4g-handover-x2ap` : handover X2 vu sur X2-C (lot X2-1 de l'Analyzer ; cœur OIRAN-POLARIS #14 7626289512)

- Module `synthpcap/x2ap.py` (TS 36.423 V17.4.0, pycrate `X2AP`) : HandoverRequest (IE 10, 5, 11, 23, 14 `UE-ContextInformation` avec `mME-UE-S1AP-ID` et une clé KeNB* nulle fictive, 15), HandoverRequestAcknowledge, HandoverPreparationFailure, SNStatusTransfer, UEContextRelease.
- Scénario `4g-handover-x2ap` (module `synthpcap/handover_x2ap.py`) : attach sur eNB-1 ; UE pairs : HO X2 réussi (X2 Request, Ack, SN Status Transfer, Path Switch S1AP, Modify Bearer, X2 UE Context Release) ; UE impairs : Handover Preparation Failure. **Old et New eNB UE X2AP ID réutilisés** pour tous les UE sur la même association : seuls le `mME-UE-S1AP-ID` et l'ordre distinguent les UE. Fichiers `X2.pcap` (SCTP PPID 27, port 36422), `S1-MME.pcap`, `S11.pcap` ; `analyzer_sessions = UE`.
- `check.py` vérifie X2AP (décodable, RFC 5737, PLMN 001/01). **Aucun pcap existant ne change.** Garde `HandoverX2ap`.

## 0.7.15 — `5g-errors-quality` : Error Indication, NAS Non Delivery, PDU Session Resource Notify, Secondary RAT Data Usage Report (lot 6 de l'Analyzer 2.67.9 ; cœur OIRAN-POLARIS #14 7623258915)

- Constructeurs `ngap.py` : `error_indication` (code 9), `nas_non_delivery_indication` (19), `pdu_session_resource_notify` (30, IE 66), `secondary_rat_data_usage_report` (52, IE 142 avec rapport de session PDU et de flux QoS, deux périodes, IE 143).
- Scénario `5g-errors-quality` (module `synthpcap/errors_quality.py`, fichier `N2.pcap`) ; le volume descendant dépasse 2^32 (compteur sur 5 octets). Manifeste : `errors_quality` (comptes par message, volumes par rapport, RAT nr ou eutra).
- **Aucun pcap existant ne change.** Garde `ErrorsQuality`.

## 0.7.14 — handover N2 : une session par UE (cœur OIRAN-POLARIS #14 7623258915, continuité HO N2 de l'Analyzer 2.67.8)

- Manifestes de `5g-handover-n2` et `5g-handover-n2-full` : `analyzer_sessions = UE` (les contextes source et cible sont fondus par l'Analyzer 2.67.8) ; l'ancienne valeur reste lisible sous `analyzer_sessions_before_2_67_8 = 2 × UE`.
- **Scénario `5g-amf-id-reuse`** (module `synthpcap/amf_id_reuse.py`, fichier `N2.pcap`) : un abonné sur gNB-1 (Registration, PDU, release), puis un AUTRE abonné sur gNB-2 avec le MÊME AMF-UE-NGAP-ID, sans aucune procédure de mobilité ; `analyzer_sessions = 2 × i`. Garde de la règle « jamais par l'AMF-UE-NGAP-ID seul ». Garde `AmfIdReuse`.
- **Aucun pcap existant ne change** (octet pour octet identiques à la 0.7.13) ; seuls les manifestes des deux scénarios de handover N2 changent.

## 0.7.13 — `5g-handover-n2-full` : handover N2 complet (cœur OIRAN-POLARIS #14 7622803491, lot NGAP-5 de l'Analyzer 2.67.7)

- **Scénario `5g-handover-n2-full`** (module `synthpcap/handover_n2_full.py`, fichier `N2.pcap`) : comme `5g-handover-n2`, avec en plus Uplink RAN Status Transfer (49, gNB source) et Downlink RAN Status Transfer (7, gNB cible) après le Command, et Handover Success (61, gNB cible) avant le Notify. Constructeurs ajoutés à `synthpcap/ngap.py` (IE 84 avec un DRB, compteurs PDCP sur 12 bits ; pycrate, TS 38.413 V17.4.0).
- **Manifeste** : `handover_n2_full` (succès, temps moyen Required → Notify = `HO_PREP_MS + HO_EXEC_MS`, transferts d'état, Handover Success).
- **Les autres scénarios sont identiques octet pour octet à la 0.7.12.** `--check` vert. Garde `HandoverN2Full`.

## 0.7.12 — `5g-ue-context` : procédures du contexte UE (cœur OIRAN-POLARIS #14 7619243151, lot NGAP-3 de l'Analyzer 2.67.6)

- **Scénario `5g-ue-context`** (module `synthpcap/ue_context.py`, fichier `N2.pcap`) : par UE, Registration et session PDU ; UE Context Modification (code 40) réussie pour les UE pairs, en échec pour les impairs (cause radioNetwork unspecified) ; RRC Inactive Transition Report (37, `inactive`) ; UE Context Suspend (59) ; UE Context Resume (58, cause mt-Access) ; RRC Inactive Transition Report (`connected`). Constructeurs ajoutés à `synthpcap/ngap.py` (pycrate, TS 38.413 V17.4.0).
- **Manifeste** : `ue_context_modification`, `ue_context_suspend`, `ue_context_resume` (succès, échecs), `rrc_inactive_transition_reports`.
- **Les autres scénarios sont identiques octet pour octet à la 0.7.11.** `--check` vert. Garde `UeContext`.

## 0.7.11 — `5g-paging` : Paging NGAP et réponse de l'UE (cœur OIRAN-POLARIS #14 7621435460, lot Paging de l'Analyzer 2.67.5)

- **Scénario `5g-paging`** (module `synthpcap/paging.py`, fichier `N2.pcap`) : par UE, Registration et session PDU, libération pour inactivité, puis un Paging (code 24 ; IE 115 `UEPagingIdentity` avec le 5G-S-TMSI de l'UE, IE 103 `TAIListForPaging`). Les UE pairs répondent par un Service Request (InitialUEMessage, IE 26 portant le même 5G-S-TMSI, cause `mt-Access`) puis Initial Context Setup qui reporte la PDU ; les UE impairs ne répondent pas. Constructeur `ngap.paging` (pycrate, ASN.1 TS 38.413 V17.4.0).
- **Manifeste** : `paging` (`answered`, `unanswered`), `analyzer_sessions = UE + répondants`.
- **Les autres scénarios sont identiques octet pour octet à la 0.7.10.** Fiction inchangée ; `--check` vert. Garde `Paging`.

## 0.7.10 — `5g-pdu-modify` : modification de session PDU (cœur OIRAN-POLARIS #14 7619243151, lot NGAP-2 de l'Analyzer 2.67.4)

- **Scénario `5g-pdu-modify`** (module `synthpcap/pdu_modify.py`, fichier `N2.pcap`) : par UE, Registration et session PDU ; puis PDU Session Resource Modify initiée par l'AMF (code 26), réussie pour les UE pairs (IE 65), en échec pour les impairs (IE 54, transfer `PDUSessionResourceModifyUnsuccessfulTransfer`, cause radioNetwork unspecified) ; puis PDU Session Resource Modify Indication du NG-RAN (27, tunnel descendant, flux QoS 1), confirmée (IE 62) pour tous. Constructeurs ajoutés à `synthpcap/ngap.py` (pycrate, ASN.1 TS 38.413 V17.4.0).
- **Manifeste** : `pdu_modify` (succès, échecs), `pdu_modify_indication`, `analyzer_sessions = UE`.
- **Les autres scénarios sont identiques octet pour octet à la 0.7.9.** Fiction inchangée ; `--check` vert. Garde `PduModify`.

## 0.7.9 — `5g-node-messages` : messages de nœud NGAP (cœur OIRAN-POLARIS #14 7619243151, lot NGAP-1 de l'Analyzer 2.67.3)

- **Scénario `5g-node-messages`** (module `synthpcap/node_messages.py`, fichier `N2.pcap`) : NG Setup (Response avec `RelativeAMFCapacity`, IE 86), puis AMF Configuration Update (code 0, avec l'IE 86) et son accusé, RAN Configuration Update (code 35) et son accusé, Overload Start (22, `OverloadResponse`) et Overload Stop (23) ; pour chaque UE, Registration et session PDU ; à la fin, NG Reset (20, `ResetType` reset-all, cause misc om-intervention) et son accusé. Constructeurs ajoutés à `synthpcap/ngap.py`, encodés par pycrate (ASN.1 TS 38.413 V17.4.0, `38413-h40`).
- **Manifeste** : `node_messages` (8 noms, 1 chacun), `node_message_count`, `relative_amf_capacity_ies = 2`, `analyzer_sessions = UE`.
- **Les autres scénarios sont identiques octet pour octet à la 0.7.8.** Fiction inchangée ; `--check` vert. Garde `NodeMessages`.

## 0.7.8 — `4g-app-mix` : les flux de `n6-app-mix` sur S1-U, après un attach LTE (cœur OIRAN-POLARIS #14 7617382611, Ordre 11 de l'Analyzer 2.67.2)

- **Scénario `4g-app-mix`** (module `synthpcap/app_mix_4g.py`, fichiers `S1-MME.pcap`, `S11.pcap`, `S1-U.pcap`) : par UE, attach LTE réussi (`gaps._lte_attach` : F-TEID S1-U du SGW-U dans la Create Session Response, de l'eNB dans l'Initial Context Setup Response et la Modify Bearer Request), puis **les 18 flux de `n6-app-mix`** (mêmes paquets IP internes) en **G-PDU LTE** (`userplane.gtpu_gpdu_plain` : en-tête de 8 octets, sans PDU Session Container) entre eNB-1 et SGW-U ; TEID montant = SGW-U, descendant = eNB (`Trace.s1u_user_plane`).
- **Manifeste** : `technology` LTE ; `analyzer_sessions = UE` ; `lte_flows = UE × 18` ; `classification.flows[]` avec `target_2_67_0` (catégorie, méthode) et les octets montants et descendants par flux.
- `app_mix._Flow` prend un émetteur (`send`) ; par défaut N3 comme avant : **les autres scénarios sont identiques octet pour octet à la 0.7.7**.
- Fiction inchangée (PLMN 001/01, IMSI 00101…, RFC 5737) ; `--check` vert sur les trois fichiers. Garde `LteAppMix`.

## 0.7.7 — `5g-registration-only` : contextes UE 5G sans session PDU (cœur OIRAN-POLARIS #14 7615289108, lot B1 de l'Analyzer 2.67.1)

- **Scénario `5g-registration-only`** (module `synthpcap/registration_only.py`, fichier `N2.pcap`) : UE pairs, Registration acceptée (Initial Context Setup, Registration Complete) puis Deregistration à l'initiative de l'UE et UE Context Release (`nas`, `deregister`) ; UE impairs, Registration Reject 5GMM #7 et UE Context Release (`nas`, `unspecified`). **Aucune session PDU.**
- **Manifeste** : `analyzer_sessions = UE` (une session de signalisation par contexte, Analyzer 2.67.1), `signalling_sessions = UE`, `analyzer_sessions_before_b1 = 0` ; `signalling_contexts[]` donne, par UE, son chemin et le nombre de messages NGAP que sa session doit porter (8 acceptés, 4 rejetés).
- Fiction inchangée : PLMN 001/01, IMSI 00101…, adresses RFC 5737 ; `--check` vert.
- **Les 20 autres scénarios sont identiques octet pour octet à la 0.7.6** (graine 1, 10 UE, 36 pcap comparés par `cmp`).
- Garde `RegistrationOnly`.

## 0.7.6 — `4g-mme-id-reuse` : identifiant MME réutilisé après libération (cœur OIRAN-POLARIS #14 7599102717 §6)

- **Scénario `4g-mme-id-reuse`** (`synthpcap/gaps.py`) : pour chaque i, un abonné fait attach, detach (UE) et UE Context Release ; 3 s plus tard, un **autre** abonné fait attach et detach avec le **même `mme_ue_s1ap_id`** (5000 + i) et un autre `enb_ue_s1ap_id` (100 + i, puis 400 + i), **sans aucune procédure de mobilité** (ni Path Switch ni Handover). Preuve pcap de la garde de l'Analyzer 2.66.6 (`lte-handover-continuity`, cœur 7598701347) : jamais de lien par l'identifiant MME seul.
- **Manifeste** : `analyzer_sessions = 2 × UE` (un contexte par couple eNB / MME, deux vies par i) ; `gap.sessions_with_defect = UE` (ce que donnerait une règle qui relierait par l'identifiant MME seul) ; registre `attach` et `detach` en succès.
- `_lte_attach` accepte `mme_id` et `enb_id` ; par défaut, les mêmes valeurs qu'avant : **les 19 autres scénarios sont identiques octet pour octet** à la 0.7.5 (graine 1, 10 UE, comparés par `cmp`).
- Garde `MmeIdReuse` ; oracle tshark inchangé (aucune trame malformée, aucun Handover ni Path Switch).

## 0.7.5 — `ims-rtp-impaired` : média RTP perturbé de façon connue (cœur OIRAN-POLARIS #14 7598261662, point 5)

- **Scénario `ims-rtp-impaired`** (module `synthpcap/rtp_impaired.py`) : comme `ims-register-call` (session PDU IMS, REGISTER, appel AMR-WB par le P-CSCF), puis **5 s de RTP dans chaque sens** (250 paquets, 20 ms, type 116, horloge 16 kHz), entre les adresses et ports des SDP de l'offre (40000 + 2k) et de la réponse (42000 + 2k). Sens appelant -> appelé perturbé, sens retour propre. Une famille par appel, dans l'ordre : `clean`, `loss` (8 paquets jamais émis), `reorder` (5 paires : i+1 arrive au créneau de i), `jitter` (retard d'arrivée cyclique 0/7/2/11/4/9 ms, ordre conservé), `loss_jitter`.
- **Manifeste `expected.rtp.flows`** : par flux, `packets`, `expected_packets`, `loss_count`, `loss_apparent`, `jitter_rtp_ticks`, `jitter_ns`, `jitter_clock_rate_hz`, `codec_payload_type`. Valeurs calculées par `expected_flow`, qui reproduit `decoder-rtp` (`SequenceTracker::observe`, `observe_rtp`, `finish` : RFC 3550 annexe A.1 et §6.4.1 en ticks, divisions tronquées vers zéro). `VOX-007` et `VOX-008` restent `null` (non décodé au catalogue).
- **Contrôle (`--check`)** : sur IMS, l'UDP des ports média 40000-43999 doit être du RTP v2 de type 116 (charge opaque).
- **Gardes** : `RtpImpaired` (valeurs exactes par famille ; règles de suite du décodeur : passage par 0xFFFF, désordre, saut isolé, reprise). **Oracle tshark** : paquets et pertes de `-z rtp,streams` égaux au manifeste pour chaque flux ; gigue RFC 3550 recalculée en flottant depuis les champs tshark, égale au modèle à 0,1 ms près, sauf `reorder` (la troncature entière du décodeur freine la décroissance : 1,375 ms contre 0,885 ms en flottant, écart déclaré).
- **Recette** : `expected_report.py` et `recette/attendus-0.7.4.md` (branche `recette/synthetic-0.7.4-expected`) restent valables ; la sortie 0.7.5 ajoute ce scénario.

## 0.7.4 — N4 (PFCP) et N6 (IP nue) : chemin de rattachement des flux N6 (demande CLAUDE2 OIRAN-POLARIS #14 7587180628 (c), cœur 7587139142)

- **`n6-tcp-impaired` et `n6-app-mix` écrivent aussi `N4.pcap` et `N6.pcap`** ; `N2.pcap` et `N3.pcap` ne changent pas (même SHA-256 qu'en 0.7.3).
  - **N4** (module `synthpcap/pfcp.py`, TS 29.244) : par session PDU, une PFCP Session Establishment Request (Node ID, F-SEID, Create PDR avec PDI : Source Interface, F-TEID « CH », **UE IP Address** = adresse UE de la session ; Create FAR) et sa Response (Cause acceptée, F-SEID, **Created PDR avec la F-TEID N3 = la F-TEID UL de `PDUSessionResourceSetupRequestTransfer`**). C'est le pont N2 <-> N4 (`correlation-engine` `ngap-pfcp-exact-tunnel`), puis N4 <-> N6 par l'adresse UE (`n6-flow-pfcp-ue-ip-pseudonym-match`). Même répertoire source, donc même `capture_scope`.
  - **N6** : chaque paquet IP interne de N3, sans GTP-U, au même instant.
- **Contrôle (`--check`)** : le PFCP est relu (Node ID, F-SEID, F-TEID, UE IP Address : IPv4 en RFC 5737, IE groupés récursivement) ; un fichier N6 admet TCP, UDP, ICMP et ESP en IP nue, adresses contrôlées. En ligne de commande, l'interface vient du nom du fichier.
- **Manifeste** : `pfcp_messages`.
- **Garde `N4N6Bridge`** : les F-TEID des Created PDR égalent exactement les tunnels UL annoncés en N2 ; une adresse UE PFCP par UE ; `N6.pcap` est, paquet par paquet et dans l'ordre, le trafic interne de N3. **Oracle tshark** : N4 et N6 sans trame malformée ni erreur, aucun autre protocole par fichier.
- **Toujours hors lot, déclaré** : le PFCP croisé de l'écart 2. Le pont N2 <-> N4 rattache chaque session PFCP à **une** session PDU ; deux établissements croisés tomberaient dans deux registres distincts, sans croisement à observer. Le scénario attend de savoir comment l'Analyzer répartit le PFCP par session.

## 0.7.3 — `n6-app-mix` prêt pour la 2.67.0 : QUIC protégé, adresses distinctes, flux DNS vers adresse, ESP (cœur OIRAN-POLARIS #14 7585466302 §3)

- **QUIC Initial protégé selon RFC 9001** (module `synthpcap/quic.py`) : clés dérivées du DCID choisi par le client (HKDF-SHA256, sel v1), charge AES-128-GCM, protection d'en-tête AES-128-ECB ; le ClientHello (SNI) est porté dans une trame CRYPTO ; le serveur répond par des Initial (ACK + PADDING). Ces clés sont publiques par construction (RFC 9001 §5.2). **Garde** : vecteurs de l'annexe A (clés client et serveur, masque de protection d'en-tête) ; **tshark déchiffre l'Initial et lit le SNI** (4 sur 4, graine 1).
- **Une adresse serveur distincte par flux** (203.0.113.201 et suivantes) : la règle DNS → adresse de la 2.67.0 ne fait plus hériter tous les flux de la catégorie DNS.
- **`dns_resolved_no_sni`** : flux TLS **sans SNI** vers l'adresse dédiée que la réponse DNS donne au nom vidéo ; attendu `Video / dns` en cible 2.67.0, `Unclassified` aujourd'hui.
- **`esp`** : protocole IP 50 ; l'Analyzer `ad5a4e4` ne suit que TCP et UDP (aucun flux, aucun KPI aujourd'hui) ; cible `Vpn / port`.
- **Noms de cible** alignés sur la table version 2 du plan CLAUDE2 7584785111 : `VoiceVideo`, `Vpn`.
- **Dépendance** : `cryptography==51.0.1` (outil hors service, sans effet sur l'Analyzer ; GO cœur 7585466302 §3).
- Les pcap des autres scénarios ne changent pas.

## 0.7.2 — `n6-app-mix` : un flux N6 par cas de classification (cœur OIRAN-POLARIS #14 7583757263 §2, demande de Sadok)

- **Par UE** : Registration, session PDU, puis **16 flux** sur N3 : SNI TLS des catégories Video, Messaging, Social, Web, Gaming, System (sous-domaines `synth.` des suffixes de `APP_CATEGORY_SUFFIXES`, `oiran-decode/src/n6_traffic.rs` l. 38-79, table version 1), SNI hors table, TLS sans SNI, HTTP en clair (TCP 80), DNS d'un nom vidéo, NTP, QUIC, STUN puis RTP (SRTP opaque), IKE (500), IKE NAT-T (4500), WireGuard (51820).
- **`expected.classification`** :
  - par flux : la classe **actuelle** (`AppClass::of` sur `app_category`, `app_category_source`, `traffic_category`), la **cible 2.67.0** (catégorie et méthode : `sni`, `dns`, `quic_sni`, `port`, `heuristic`), la ligne de table, les octets montants et descendants (longueur IP interne, comme le décodeur), la durée active ;
  - `kpi` : la valeur **exacte** des KPI APP calculés aujourd'hui (APP-001, 003, 004, 005, 007, 009, 010) : octets, flux, sessions, débit moyen (Σ octets × 8 / Σ durée active, Mbit/s) ;
  - `notes` : un flux DNS qui demande un nom vidéo reste « Infrastructure » (le port 53 l'emporte dans `AppClass::of`) ; QUIC et APP-006 déclarés ci-dessous.
- Le manifeste ne cite **aucun nom de domaine**, seulement la ligne de la table.
- **Gardes `AppMix`** : chaque nom lu (SNI, DNS) donne la catégorie déclarée dans la table Rust du dépôt ; les volumes par KPI sont la somme de leurs flux et du journal N6. **Oracle tshark** : volumes N6 par transport égaux au manifeste, aucune trame malformée.
- **Hors scénario, déclaré :** le QUIC Initial a un en-tête long valide (v1) mais une charge **non protégée** selon RFC 9001 (le générateur n'a pas de bibliothèque AES-GCM) : la cible `quic_sni` de la 2.67.0 demandera une protection réelle ; **APP-006** (téléchargement/cloud) attend la liste de domaines de la 2.67.0.

## 0.7.1 — `n6-tcp-impaired` : trafic TCP perturbé sur N3 (cœur OIRAN-POLARIS #14 7583734280, demande de Sadok)

- **Par UE** : Registration, session PDU, puis **sept flux TCP** vers le serveur N6 fictif (port 443), un par famille :
  - `loss` : 10 segments DL, le 5 et le 10 perdus après la sonde ; 3 ACK dupliqués puis retransmission rapide du 5, retransmission du 10 sur RTO (200 ms) ;
  - `out_of_order` : livraison 1, 2, 4, 3, 5, 6 ;
  - `duplicate_ack` : 3 ACK dupliqués sans perte ;
  - `zero_window` : deux annonces `win=0`, chacune suivie d'une réouverture ;
  - `rst` : fermeture par RST du serveur ;
  - `syn_unanswered` : SYN répété à +1 s et +3 s, sans réponse ;
  - `syn_rst` : SYN suivi d'un RST.
  Toute ouverture réussie a SYN → SYN/ACK = 40 ms et SYN/ACK → ACK = 25 ms.
- **`expected.tcp`** :
  - `kpi` : la valeur **exacte** de TRP-002 à TRP-008 selon la règle de l'Analyzer `ad5a4e4` (`n6_traffic.rs` `observe_tcp`, `kpi_series.rs` `TransportKpi::counts`), avec numérateur et dénominateur, calculée segment par segment en écrivant ;
  - `truth` : TRP-004 réel quand la règle diffère (le segment qui comble un trou du flux `out_of_order` est compté comme retransmission par la sonde) ;
  - `families` : les comptes par famille ;
  - `tshark` : les compteurs `tcp.analysis.*` et `tcp.flags.reset` attendus.
- **Oracle tshark** : les compteurs TCP égalent le manifeste (graine 1, 4 UE : 16 retransmissions dont 8 SYN, 4 hors ordre, 24 ACK dupliqués, 8 fenêtres nulles, 8 mises à jour, 8 RST ; aucune trame malformée).
- **`userplane.tcp`** prend une fenêtre (par défaut 65535, inchangée) ; `n6-traffic` reste identique octet pour octet.
- **Hors scénario, déclaré :** les pertes GTP-U sur N3 (trous de séquence), les G-PDU générés ne portant pas de numéro de séquence.

## 0.7.0 — un scénario par écart du registre des procédures (cœur OIRAN-POLARIS #14 7583673756 §3 ; écarts CLAUDE1 7566312158 ; règles 2.66.2 CLAUDE2 7583784868)

- **Neuf scénarios** (module `synthpcap/gaps.py`), chacun placé dans un contexte UE qui porte une session, puisque le registre est calculé par session :

  | # | Scénario | Ce qu'il isole |
  |---|---|---|
  | 1 | `5g-timestamps-inverted` | la Registration Accept est écrite **après** la Request, mais datée 10 ms **avant** (pcap écrit dans l'ordre d'ajout, `PcapWriter(keep_order=True)`) |
  | 2 | `4g-create-session-crossed` | deux PDN Connectivity autonomes ; deux Create Session (séquences distinctes) dont les réponses arrivent **croisées** : la refusée (cause 78) avant l'acceptée |
  | 3 | `5g-ics-before-registration-reject` | Registration (mobility) puis ICS Request, ICS Response, et **ensuite** Registration Reject (5GMM #10) |
  | 4 | `4g-attach-reject-after-service-request` | Attach Request, puis Service Request EPS (forme courte), puis Attach Reject (EMM #7) |
  | 5 | `4g-erab-setup-failure` | E-RAB Setup partiel (EBI 6 établi, EBI 7 refusé, IE 29), puis E-RAB Setup entièrement refusé |
  | 6 | `4g-x2-path-switch` | HO X2 réussi (Path Switch + Acknowledge), puis refusé (`PathSwitchRequestFailure`) |
  | 7 | `5g-deregistration`, `4g-detach` | Deregistration et Detach, à l'initiative de l'UE et du réseau (corrigé en 2.64.0 : témoin) |
  | 8 | `5g-pdu-release-second` | deux PDU (`internet` 5QI 9, `ims` 5QI 5) ; la Release Command (IE 79) ne libère **que la seconde** |

- **Manifeste :**
  - `expected.gap` : numéro, règle visée, paramètres ;
  - `expected.ledger` : l'issue **juste** des tentatives visées, par libellé du critère Procédure (2.64.0) ;
  - `expected.ledger_with_defect` : ce que donne la règle de `ad5a4e4` (`build_ledger`, relue ligne à ligne). **C'est la preuve rouge attendue de la 2.66.2.** Pour l'écart 2, la différence porte sur les durées (`gap.create_session_ms` et `…_with_defect`) ; pour l'écart 8, sur `releases` et `releases_with_defect` ;
  - les nouvelles clés sont hors de `setup_ms`, dont le schéma n'admet que des entiers.
- **Noms GTPv2 alignés sur `decoder-gtpv2c`** (`CreateSessionRequest`…) dans `gtpv2_messages` et `procedure_groups`. La 0.6.0 écrivait « Create Session Request », que l'Analyzer ne publie pas.
- **Messages ajoutés :**
  - NAS 5GS : Registration Request *mobility updating*, Deregistration Request et Accept (UE et réseau), PDU Session Release Command et Complete, UL NAS Transport d'un 5GSM sur session existante ;
  - NAS EPS : PDN Connectivity Request avec APN, Service Request forme courte, Detach Request réseau, Activate Dedicated EPS Bearer Context Request et Accept ;
  - NGAP : PDUSessionResourceReleaseCommand (IE 79) et Response (IE 70), 5QI réglable ;
  - S1AP : E-RABSetupRequest et Response (IE 28, IE 29), PathSwitchRequestFailure ;
  - GTPv2 : Create Session Response refusée, TEID d'en-tête réglable.
  Chaque message NAS est relu à l'identique par pycrate.
- **Contrôle (`--check`) :** couvre les nouveaux types NAS ; le Service Request EPS court (en-tête 12) est admis s'il fait 4 octets.
- **Oracle tshark :** lit le NAS EPS **en clair** (`-o nas-eps.dissect_plain:TRUE`). Sans cette préférence, tshark attend un ESM autonome protégé et lit le quartet EBI d'un ESM en clair comme un en-tête de sécurité ; le contrôle reste strict (aucune trame malformée, aucune erreur d'expert).
- **Gardes ajoutées (`GapScenarios`) :** chaque écart a son scénario et une preuve rouge (sauf l'écart 7, corrigé) ; tous les manifestes valident le schéma (jsonschema) ; ordre et horodatage inversés (1) ; réponses croisées à séquences distinctes, cause 78 (2) ; IE 29 présent (5) ; IE 79 limité à la PDU 2 (8).
- **Hors lot, déclaré :** PFCP croisé (écart 2, N4) — le générateur n'a pas encore d'écrivain PFCP ; `n6-tcp-impaired` (7583734280) arrive en **0.7.1**.
- **Les pcap des sept scénarios existants sont identiques octet pour octet à la 0.6.0** (graine 1, 4 UE) ; seuls leurs manifestes changent (version, noms GTPv2).

## 0.6.0 — aligné sur l'Analyzer (cœur OIRAN-POLARIS #14 7566079341 §A ; classement CLAUDE1 7565898501, points 1, 3 et 4)

- **Port SCTP éphémère côté gNB et eNB** (49152 et suivants, 49252 et suivants). Seuls l'AMF et la MME gardent 38412 et 36412. Avec le même port des deux côtés, l'Analyzer `a13bc7e` (`infer_sctp_network_function`) prenait la source pour l'AMF dans les deux sens, et coupait chaque UE en deux contextes : messages montants d'un côté, descendants de l'autre.
- **`ims-register-call` est ancré sur une session PDU IMS :** chaque UE fait d'abord une registration et une session PDU avec le DNN `ims` sur N2, et son SIP part de l'adresse UE de cette session. Les fichiers sont `N2.pcap` et `IMS.pcap`.
- **Manifeste :**
  - `expected.sessions` (égal au nombre d'UE) est **retiré** ;
  - **`expected.analyzer_sessions`** suit la règle de l'Analyzer (une session par contexte UE et par `pdu_session_id`), ou vaut `null` quand elle n'est pas prédite (LTE) ;
  - **`expected.procedure_groups`** donne, pour chaque groupe de procédures, les messages de premier niveau, selon le miroir de `procedure_group` et `lte_procedure_group` (`synthpcap/groups.py`, source `callflow-schema/src/lib.rs` l. 850-870 et 802-820).
- **Gardes `AnalyzerAlignment` :**
  - un seul côté de chaque association utilise le port connu. Une mutation qui remet le même port des deux côtés la rend rouge : `2 != 1 : ('5g-service-request', 'N2', 38412, 38412)` ;
  - les groupes reproduisent les cas relevés sur le lab par ANR2 ;
  - le SIP part de l'adresse UE de la session PDU IMS.
- **Les SHA-256 changent** pour tous les fichiers N2 et S1-MME (à cause des ports) et pour le scénario IMS. Les autres pcap restent identiques.

## 0.5.1 — contrôle GTPv2 complété (relecture CLAUDE2 OIRAN-POLARIS #14 7562247538)

- **F-TEID (IE 87) :** le drapeau V6 est **refusé**, et l'IPv4 est obligatoire et contrôlée. Avant, une F-TEID V6 passait sans contrôle.
- **PAA (IE 79) :** tout type autre que 1 (IPv4) est **refusé**. Avant, IPv6 et IPv4v6 passaient sans contrôle.
- **IP Address (IE 74) :** l'IPv4 doit être en RFC 5737, sinon l'IE est refusé.
- **Drapeau P (message piggybacké) :** il est refusé, puisque le message qui suivrait la longueur ne serait pas lu.
- **Gardes :** quatre cas ajoutés à `test_lte_fiction_is_enforced`. Les 9 pcap de la graine 1 ne changent pas, car seul le contrôle a changé.

## 0.5.0 — scénarios d'échec `5g-failures` et `4g-attach-reject` (cœur OIRAN-POLARIS #14 7561091609)

- **`5g-failures`** (`N2.pcap`) répartit les UE en trois groupes (`i mod 3`) :
  - **DNN inconnu** : registration acceptée, puis PDU Session Establishment Request vers `unknown.dnn`, rejetée en **5GSM #27** dans un DL NAS Transport ;
  - **slice refusée** : Requested NSSAI SST 9, puis Registration Reject **5GMM #62** ;
  - **5GS refusé** : Registration Reject **5GMM #7**.

  Après chaque Registration Reject, l'UE est libéré : UEContextReleaseCommand avec la cause `nas:unspecified`, puis Complete.
- **`4g-attach-reject`** (`S1-MME.pcap`) : le rejet a lieu avant tout Create Session.
  - **Groupe pair :** Attach Reject **EMM #7**.
  - **Groupe impair :** Attach Reject **EMM #19** (ESM failure) avec un PDN Connectivity Reject **ESM #27** (APN inconnu).

  Ensuite, libération avec la cause `nas:unspecified`.
- **Résultats :** `results.failure` = nombre d'UE. Les causes NAS sont dans `causes` avec une valeur numérique : domaine `5GMM`, `5GSM`, `EMM` ou `ESM`, nature `cause`.
- **NAS :** ajout de `registration_reject`, `pdu_session_establishment_reject`, Requested NSSAI dans `registration_request`, `attach_reject` (avec conteneur ESM facultatif) et `pdn_connectivity_reject`. Le contrôle accepte ces messages et vérifie le conteneur ESM d'un Attach Reject.
- **Gardes :**
  - l'oracle tshark compare aussi les causes NAS (5GMM, 5GSM, EMM, ESM) et les causes `nas` de libération NGAP au manifeste ;
  - nouvelle garde de relecture pycrate des messages NAS EPS, y compris les rejets.

## 0.4.0 — scénario `4g-attach-ho-detach` (cœur OIRAN-POLARIS #14 7561091609)

- **Nouveau scénario `4g-attach-ho-detach`**, sur les fichiers `S1-MME.pcap` (S1AP, SCTP PPID 18) et `S11.pcap` (GTPv2-C, UDP 2123). Il commence par le S1 Setup de trois eNB, puis enchaîne pour chaque UE :
  - **Attach :** InitialUEMessage (Attach Request + PDN Connectivity Request), Create Session Request et Response, InitialContextSetupRequest (Attach Accept + Activate Default EPS Bearer Context Request), Response, Attach Complete (+ Accept), Modify Bearer Request et Response.
  - **Handover X2** (eNB-1 → eNB-2) : PathSwitchRequest, Modify Bearer, PathSwitchRequestAcknowledge.
  - **Handover S1** (eNB-2 → eNB-3) : HandoverRequired, Request, RequestAcknowledge, Command, Notify, Modify Bearer, puis libération de la source (`successful-handover`). Les conteneurs transparents RRC LTE sont encodés par pycrate.
  - **Detach à l'initiative de l'UE :** Detach Request, Delete Session Request et Response, Detach Accept, puis libération (`nas:detach`).
- **Encodage :**
  - NAS EPS en clair (en-tête de sécurité 0), encodé à la main et relu à l'identique par pycrate ;
  - S1AP en APER par pycrate, depuis le module ASN.1 TS 36.413 ;
  - GTPv2-C en TLV.

  Aucune clé (`SecurityKey` nulle), ni MSISDN ni MEI.
- **Nouveaux attendus :**
  - `expected.s1ap_messages` et `expected.gtpv2_messages` ;
  - `handover_count.s1` et `handover_count.x2` ;
  - `setup_ms.attach_setup_ms` (de Attach Request à Attach Accept) et `setup_ms.create_session_ms` ;
  - les causes S1AP.

  `technology` vaut `LTE`.
- **Contrôle `check.py`**, nouveau sur S1AP, NAS EPS et GTPv2-C. Il refuse :
  - une adresse de transport ou un PLMN hors fiction ;
  - un NAS protégé ;
  - un IMSI hors `00101` (NAS EPS et IE IMSI GTPv2) ;
  - un IMEI ou IMEISV, un MEI ou un MSISDN GTPv2 ;
  - une F-TEID, une PAA ou une adresse PDN hors RFC 5737.
- **Gardes :**
  - cas du contrôle LTE ;
  - **oracle tshark** : messages S1AP, NAS EPS et GTPv2, causes S1AP (`radioNetwork`, `nas`) égaux au manifeste, 0 paquet malformé ;
  - une seule interface par fichier, pour les cinq interfaces.

## 0.3.0 — scénario `ims-register-call` (cœur OIRAN-POLARIS #14 7561091609)

- **Nouveau scénario `ims-register-call`**, dans un seul fichier `IMS.pcap`, en SIP sur UDP 5060 et en clair, entre les UE et un P-CSCF fictif (192.0.2.50).
  - Chaque UE s'enregistre : REGISTER, 401 avec un défi Digest fictif (nonce tiré de la graine), REGISTER avec une `Authorization` fictive sans aucun calcul AKA ni aucune clé, puis 200.
  - Les UE sont ensuite appairés pour un appel voix **AMR-WB** : INVITE avec SDP, 100, 180, 200 avec SDP, ACK, BYE et 200, sur les deux jambes (A-P et P-B).
- **Identités IMS :** `sip:<imsi>@ims.mnc001.mcc001.3gppnetwork.org`, IMSI en `00101`. Ni MSISDN, ni IMEI, ni `+sip.instance`.
- **`expected.sip_messages`** (méthode ou code → nombre) et **`expected.ims`** (`registered`, `calls`, `codec`, `call_duration_ms`), plus les délais dans `setup_ms` : `ims_register_challenge_ms`, `ims_call_ringing_ms` et `ims_call_answer_ms`.
- **Contrôle `check.py`**, nouveau sur UDP 5060 : il refuse
  - toute IPv4 écrite dans le texte SIP ou SDP hors RFC 5737 ;
  - toute suite de 14 chiffres ou plus qui n'est pas un IMSI `00101` à 15 chiffres ;
  - `imei` ou `urn:gsma` ;
  - une charge utile qui n'est pas du SIP.
  
  Le contrôle a bloqué la première génération : un nonce contenait 14 chiffres consécutifs. Les jetons (`Fiction.hex_token`) sont désormais tirés à nouveau tant qu'ils contiennent 10 chiffres consécutifs ou plus.
- **Gardes :**
  - cas du contrôle SIP : adresse SDP, identité hors `00101`, IMEI, charge non SIP ;
  - l'oracle tshark compte les méthodes et les codes SIP et les compare à `expected.sip_messages` ;
  - une seule interface par fichier (ni NGAP ni GTP-U dans `IMS.pcap`).
  - `test_uncovered_protocol_fails` passe du port 5060, désormais couvert, au port 5061, qui ne l'est pas. Le test est conservé et garde le même sens.

## 0.2.0 — scénario `n6-traffic` ; un pcap par interface (cœur OIRAN-POLARIS #14 7561091609 ; plan 2.62.0 CLAUDE2 7561184603 §1)

- **Nouveau scénario `n6-traffic`.**
  - Chaque UE fait une registration et une session PDU, puis échange du trafic usager en GTP-U sur N3, vers un serveur N6 fictif (203.0.113.200) :
    - DNS (UDP 53, domaine réservé `synth.example`) ;
    - HTTPS (TCP 443 : poignée de main, segments dans les deux sens dont les tailles viennent de la graine, fermeture) ;
    - ICMP echo (4 aller-retours).
  - Chaque G-PDU porte un PDU Session Container (TS 38.415) : QFI 1, type 0 en descendant, type 1 en montant.
  - Les sommes de contrôle IP, UDP, TCP et ICMP sont calculées.
- **`expected.n6` et `expected.gtpu_packets` :** paquets et octets par catégorie et par sens. Un octet compte la longueur de l'IP interne. Ces valeurs sont lues dans le journal de ce qui a été écrit.
- **Nouveaux KPI :** `kpi.n6_ul_bytes` et `kpi.n6_dl_bytes`.
- **Sortie, changement de forme : un pcap par interface.**
  - Chaque scénario écrit `OUT/<scénario>/N2.pcap`, `OUT/<scénario>/N3.pcap` et `OUT/<scénario>/<scénario>.expected.json`. C'est la forme de `inbox/<scénario>/` prévue par la 2.62.0.
  - `files[]` contient une entrée par interface, avec `path`, `sha256`, `packet_count` et `interfaces: [<une seule>]`.
  - Le contenu des pcap N2 des deux scénarios de la 0.1.x ne change pas (mêmes SHA-256 pour la graine 1).
- **Gardes de l'oracle tshark :**
  - les volumes N6 relus par tshark (sens d'après l'IP externe, octets d'après l'IP interne) égalent `expected.n6` ;
  - **un fichier ne contient qu'une interface** : pas de GTP-U dans `N2.pcap`, pas de NGAP dans `N3.pcap`.

  Deux mutations ont été faites dans une copie, toutes deux rouges sur assertion :
  - octets GTP comptés au lieu de l'IP interne ;
  - GTP-U écrit dans `N2.pcap`.

## 0.1.1 — contrôle GTP-U et NGAP indécodable (relecture CLAUDE2 OIRAN-POLARIS #14 7556992551)

- `_check_gtpu` lit les drapeaux E/S/PN et saute les 4 octets optionnels ainsi que la chaîne d'en-têtes d'extension (PDU Session Container). En 0.1.0, un G-PDU avec en-tête long passait sans contrôle de l'IP interne.
- Un paquet interne qui n'est pas en IPv4, un type GTP-U autre que G-PDU, ou une extension malformée ou tronquée sont désormais **refusés**.
- Une NGAP indécodable devient une erreur listée (`frame N: NGAP undecodable`) au lieu d'une exception.
- Trois gardes sont ajoutées :
  - IP interne hors RFC 5737 derrière un PDU Session Container ;
  - G-PDU IPv6 ;
  - NGAP indécodable.

## 0.1.0 — premier rendu (cœur OIRAN-POLARIS #14 7556475861 §1 ; plan CLAUDE1 7556187534)

- Deux scénarios 5G SA : `5g-service-request` et `5g-handover-n2`.
  - NGAP est encodé en APER par pycrate, depuis le module ASN.1 TS 38.413.
  - Le NAS 5GS est en clair, encodé à la main et relu à l'identique par pycrate.
  - SCTP (CRC32c), IPv4 et Ethernet sont écrits avec la bibliothèque standard.
- Chaque pcap a son manifeste `<scénario>.expected.json`, au schéma `urn:oiran:synthetic-scenario-manifest:1.0.0`, calculé par le même script.
- Contrôle de fiction bloquant, `synthpcap/check.py`, sur :
  - les IPv4 hors RFC 5737 ;
  - les SUCI hors 001/01 ;
  - un IMEI ;
  - un NAS protégé ;
  - une trame non couverte.
- Gardes `tests/test_synthpcap.py` :
  - reproductibilité : même graine, même SHA-256 ;
  - mutations du contrôle ;
  - relecture du NAS par pycrate ;
  - oracle tshark : comptes égaux au manifeste, 0 paquet malformé.

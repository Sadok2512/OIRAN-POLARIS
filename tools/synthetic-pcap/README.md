# tools/synthetic-pcap — générateur de pcap fictifs

Outil **hors service**, sans lien avec `apps/api` (ordre du cœur, OIRAN-POLARIS #14 7556475861 §1 ; plan CLAUDE1 7556187534). Il produit des pcap
**entièrement fictifs**. Ils couvrent les procédures absentes des captures du lab, d'après l'inventaire d'ANR2 (7556397047) : Service Request, handover, N6, IMS, LTE et échecs.

## Règles de fiction, contrôlées à chaque génération

| Élément | Valeur |
|---|---|
| PLMN | 001/01, le PLMN de test |
| IMSI | `00101` suivi de 10 chiffres tirés de la graine, porté en SUCI au schéma nul |
| IPv4 | 192.0.2.0/24 pour la signalisation, 198.51.100.0/24 pour N3, 203.0.113.0/24 pour les UE et N6 (RFC 5737 uniquement) |
| IMEI / IMEISV | absents |
| K / OPc / clés | absents : NAS en clair (en-tête de sécurité 0), `SecurityKey` NGAP nulle |
| Banc NAS (0.8.0) | `5g-nas-ciphered-bench` seul : NAS protégé (NEA2/NIA2) et K_SEAF dans la confirmation SBI, dérivés du **jeu de test 1 de TS 35.208** (public), jamais d'une clé du lab |
| Banc IPsec (0.9.0) | `ipsec-esp-bench` seul : N2 sous ESP en mode tunnel, clés des **vecteurs publics** des RFC 3602, 2202 et 4868, de [GCM] (RFC 4106 §9) et de draft-mcgrew-gcm-test-01, jamais d'une clé du lab |
| Noms de nœuds | `SYNTH-AMF-1`, `SYNTH-gNB-1`, `SYNTH-gNB-2` |

`synthpcap/check.py` relit chaque pcap **avant écriture** et fait échouer la génération (code 2) dans les cas suivants :
- une IPv4 sort des plages RFC 5737 : en-tête externe, IP interne GTP-U, adresse de transport NGAP ou adresse UE du NAS ;
- un SUCI est hors 001/01 ;
- un IMEI est présent ;
- un NAS est protégé ;
- une trame est d'un type que le contrôle ne sait pas lire.

## Utilisation

```sh
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt   # pycrate 0.7.8
.venv/bin/python generate.py --out OUT --seed 1 --ues 10              # tous les scénarios
.venv/bin/python generate.py --out OUT --scenario 5g-handover-n2
.venv/bin/python generate.py --check OUT/*/*.pcap                     # contrôle seul, code 2 si échec
.venv/bin/python -m unittest discover -s tests -v                     # gardes
```

Chaque scénario écrit un répertoire `OUT/<scénario>/`, qui a la forme de `inbox/<scénario>/` de l'Analyzer 2.62.0 :
- un pcap **par interface** (libpcap, Ethernet), dont chaque fichier ne porte qu'une interface : `N2.pcap` pour NGAP, `N3.pcap` pour GTP-U, `IMS.pcap` pour SIP, `S1-MME.pcap` pour S1AP, `S11.pcap` pour GTPv2-C ;
- `<scénario>.expected.json` : schéma `schema/synthetic-scenario-manifest.schema.json`, avec une entrée de `files[]` par interface.

Une même graine produit toujours le même SHA-256.

## Scénarios livrés

| Scénario | Contenu par UE | Attendus clés |
|---|---|---|
| `5g-service-request` | Registration, PDU session, UE Context Release (`user-inactivity`), puis Service Request et Service Accept dans InitialContextSetup, avec rétablissement de la session PDU | `registration_setup_ms` 40, `pdu_setup_ms` 120, `service_request_ms` 30 |
| `5g-handover-n2` | Registration et PDU session sur gNB-1, puis HandoverRequired → Request → RequestAcknowledge → Command → Notify vers gNB-2, puis libération de la source (`successful-handover`) | `handover_count.n2` = UE, `handover_execution_ms` 55 |
| `5g-failures` (0.5.0) | `N2.pcap`, trois groupes : DNN inconnu (PDU Session Establishment Reject 5GSM #27), slice refusée (Registration Reject 5GMM #62), 5GS refusé (5GMM #7) | `results.failure`, causes 5GSM et 5GMM |
| `4g-attach-reject` (0.5.0) | `S1-MME.pcap` : Attach Reject EMM #7, ou EMM #19 avec PDN Connectivity Reject ESM #27 (APN inconnu) | causes EMM, ESM et S1AP |
| `4g-attach-ho-detach` (0.4.0) | `S1-MME.pcap` et `S11.pcap` : attach (Create Session, bearer par défaut), HO X2 (Path Switch), HO S1 (Required → Notify, libération de la source), puis detach (Delete Session) | `handover_count.s1/x2`, `attach_setup_ms` 50, `s1ap_messages` et `gtpv2_messages` |
| `ims-register-call` (0.3.0, ancré en 0.6.0) | `N2.pcap` (registration et session PDU IMS, DNN `ims`) et `IMS.pcap` : REGISTER, 401, REGISTER et 200 par UE, depuis l'adresse UE de la session, puis un appel AMR-WB par paire d'UE (INVITE, 100, 180, 200, ACK, BYE, 200 sur les deux jambes) par un P-CSCF fictif | `expected.ims` (inscrits, appels, codec) et `expected.sip_messages` |
| `n6-traffic` (0.2.0) | Registration et PDU session, puis trafic GTP-U sur N3 avec PDU Session Container : DNS, HTTPS (TCP 443 complet) et ICMP echo, vers un serveur N6 fictif | `expected.n6` : paquets et octets IP internes par catégorie et par sens |
| `n6-app-mix` (0.7.2, complété en 0.7.3) | Registration, PDU, puis 18 flux N6, chacun vers sa propre adresse : SNI de six catégories, SNI hors table, TLS sans SNI, HTTP en clair, DNS, TLS sans SNI vers l'adresse donnée par le DNS, NTP, QUIC (Initial protégé RFC 9001), STUN et RTP, IKE, IKE NAT-T, WireGuard, ESP | `expected.classification` : classe actuelle et cible 2.67.0 par flux, KPI APP exacts |
| `n6-tcp-impaired` (0.7.1) | Registration, PDU, puis sept flux TCP perturbés (pertes et retransmissions, hors ordre, ACK dupliqués, fenêtre nulle, RST, SYN sans réponse, SYN puis RST) ; SYN → SYN/ACK 40 ms, SYN/ACK → ACK 25 ms | `expected.tcp` : TRP-002 à TRP-008 exacts, `truth`, compteurs tshark |
| `5g-timestamps-inverted` (0.7.0, écart 1) | Registration Accept écrite après la Request, datée 10 ms avant ; puis PDU | `gap`, `ledger`, `ledger_with_defect` |
| `4g-create-session-crossed` (0.7.0, écart 2) | Attach, puis deux PDN Connectivity ; Create Session croisées (refus cause 78 avant l'acceptation) | `gap.create_session_ms` et `…_with_defect` |
| `5g-ics-before-registration-reject` (0.7.0, écart 3) | Registration mobility, ICS Request et Response, puis Registration Reject 5GMM #10 | `ledger.registration-other` |
| `4g-attach-reject-after-service-request` (0.7.0, écart 4) | Attach, puis Attach Request, Service Request EPS court, Attach Reject EMM #7 | `ledger.attach`, `ledger.service-request-lte` |
| `4g-erab-setup-failure` (0.7.0, écart 5) | E-RAB Setup partiel (IE 29), puis entièrement refusé | `gap.erab` |
| `4g-x2-path-switch` (0.7.0, écart 6) | HO X2 réussi, puis PathSwitchRequestFailure | `ledger.handover-lte` |
| `5g-deregistration`, `4g-detach` (0.7.0, écart 7) | Deregistration et Detach, UE et réseau | témoin (corrigé en 2.64.0) |
| `5g-pdu-release-second` (0.7.0, écart 8) | PDU `internet` et PDU `ims` (5QI 5) ; Release Command de la seule PDU 2 (IE 79) | `releases` et `releases_with_defect` |
| `4g-mme-id-reuse` (0.7.6, garde 2.66.6) | Deux abonnés successifs avec le même `mme_ue_s1ap_id`, autre `enb_ue_s1ap_id`, sans mobilité | `analyzer_sessions` = 2 par UE, `gap.sessions_with_defect` |
| `5g-nas-ciphered-bench` (0.8.0) | `N2.pcap` (Registration, 5G-AKA, Security Mode, puis NAS chiffré NEA2), `SBI.pcap` (Nausf_UEAuthentication, confirmation portant SUPI et K_SEAF), `N4.pcap`, `N3.pcap`, `N6.pcap` | `nas_security` : NAS chiffrés, déchiffrements attendus |
| `ipsec-esp-bench` (0.9.0, 0.9.1) | Le banc NAS, dont le N2 passe sous ESP tunnel, une SA par sens : `N2-esp-gcm.pcap` (NG Setup et première moitié des UE, AES-GCM-128 / -256), `N2-esp-cbc.pcap` (seconde moitié des UE, AES-CBC + HMAC-SHA1-96 / HMAC-SHA-256-128), sans jamais couper une attache, avec dans chacun deux ICV faux, un SPI sans SA, et IKE ou un rejeu ; `N3-esp.pcap` (le GTP-U sous ESP, pour la sonde ADDITIONAL) ; `N3`, `N4`, `N6`, `SBI` en clair, identiques au banc NAS à graine et nombre d'UE égaux | `ipsec.control` et `ipsec.additional` : comptes ESP attendus ; `ipsec.sas` : les SA publiques, et leur ligne au format de l'Analyzer ; `ipsec.files` : le plan de chaque fichier ESP |
| `5g-nas-segment-bench` (0.9.2) | Le banc NAS (`N2`, `SBI`, `N3`, `N4`, `N6`), plus des copies du N2 et du SBI coupées entre deux UE (`N2-1`/`N2-2`, `SBI-1`/`SBI-2`), octet pour octet | `segments` : copies, coupures, variantes A, B et C rejouées par l'Analyzer |

Les durées suivent la définition de l'API (`setup_ms`, de Request à Accept). Le manifeste est calculé par le même script, à partir du journal des messages réellement écrits : `expected.ngap_messages` et `expected.nas_messages`.

## Média RTP perturbé (0.7.5)

`ims-rtp-impaired` reprend `ims-register-call` et ajoute 5 s de RTP AMR-WB dans chaque sens de chaque appel, entre les ports des SDP. Le sens appelant -> appelé porte une perturbation connue (`clean`, `loss`, `reorder`, `jitter`, `loss_jitter`, une par appel). `expected.rtp.flows` donne, par flux, ce que `decoder-rtp` doit publier : paquets, pertes (`loss_count`, `loss_apparent`) et gigue (`jitter_ns`, RFC 3550, calculée comme le décodeur).

## Rattachement N6 (0.7.4)

`n6-tcp-impaired` et `n6-app-mix` écrivent aussi `N4.pcap` (PFCP : UE IP Address dans le PDI, Created PDR dont la F-TEID égale la F-TEID UL de la NGAP) et `N6.pcap` (le trafic interne de N3, en IP nue), pour que l'Analyzer rattache les flux N6 à la session (N2 <-> N4 par tunnel, N4 <-> N6 par adresse UE).

## Écarts du registre (0.7.0)

Chaque scénario d'écart porte `expected.ledger` (issue juste) et `expected.ledger_with_defect` (règle de l'Analyzer `ad5a4e4`) : importé avant le correctif, l'Analyzer doit donner le second ; après, le premier. Les libellés sont ceux du critère Procédure (`/sessions/available_procedures`, 2.64.0).

## Alignement sur l'Analyzer (0.6.0)

- Seuls l'AMF et la MME utilisent le port SCTP connu (38412 ou 36412). Le gNB et l'eNB ont un port éphémère, comme sur le lab.
- `expected.analyzer_sessions` donne le nombre de sessions attendu selon la règle de l'Analyzer : une session par contexte UE et par `pdu_session_id`. La valeur est `null` quand elle n'est pas prédite.
- `expected.procedure_groups` donne les groupes de procédures de l'Analyzer, recopiés dans `synthpcap/groups.py`.

## Oracle indépendant

Si `tshark` est installé, le test `TsharkOracle` vérifie deux choses :
- aucun paquet n'est malformé, sauf dans les 5 conteneurs opaques remplis d'un octet `00` (0.8.1), au compte fixé par scénario et par graine (`PLACEHOLDER_BREAKS`). tshark n'y lit pas les IE qui suivent : écart ouvert `PLACEHOLDER_RRC_CONTAINERS` ;
- les comptes de messages NGAP et NAS décodés par tshark, et les causes, **égalent** le manifeste, plus les NAS non annoncés déclarés par scénario (`nas_unannounced`, écart ouvert `NAS_MANIFEST_OMITS_RELEASE_ECHO`).

Le décodage par les décodeurs OIRAN (Rust) se fait **sur Back100 uniquement**, par les tests des décodeurs, avant la 2.62.0. Rien ne va au lab avant la pose de la 2.62.0.

## Couverture

Les quatre familles demandées par le cœur (7561091609) sont livrées : N6 GTP-U, IMS, LTE et échecs. La suite dépend des besoins d'import de l'Analyzer 2.62.0.

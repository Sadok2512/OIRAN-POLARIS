# Données fictives

Les données fictives servent à **tester ce que le lab ne produit pas**, ou pas encore : handovers, Service Request, trafic N6, IMS, LTE et échecs. Elles sont **entièrement inventées**, marquées comme telles, et **exclues des vues réelles par défaut**.

- **Versions décrites :** générateur `tools/synthetic-pcap` 0.7.4 et Analyzer 2.66.1 (commit `ad5a4e4`).

## Le générateur

- **Emplacement :** `tools/synthetic-pcap/`. C'est un outil Python **hors service** : rien de ce qu'il contient n'est chargé par l'Analyzer.
- **Commande :** `python3 generate.py --out OUT --seed 1 --ues 10`. Pour chaque scénario, elle crée un répertoire `OUT/<scénario>/` avec :
  - **un pcap par interface** (`N2.pcap`, `N3.pcap`, `N4.pcap`, `N6.pcap`, `IMS.pcap`, `S1-MME.pcap`, `S11.pcap`), chaque fichier ne portant qu'une interface ;
  - le **manifeste d'attendus** `<scénario>.expected.json` (schéma `urn:oiran:synthetic-scenario-manifest:1.0.0`).
- **Reproductible :** une même graine donne toujours les mêmes octets, donc la même empreinte SHA-256.
- **Encodage :** depuis la 0.7.3, le QUIC Initial est protégé selon RFC 9001 (clés publiques dérivées du DCID, bibliothèque `cryptography`). NGAP et S1AP sont encodés par pycrate à partir des modules ASN.1 3GPP. Le NAS 5GS et le NAS EPS sont **en clair** (sans protection, sans clé). GTPv2-C, GTP-U, SIP et SDP sont écrits directement.
- **Scénarios livrés :**

  | Scénario | Contenu |
  |---|---|
  | `5g-service-request` | Registration, session PDU, libération, Service Request |
  | `5g-handover-n2` | handover N2 d'un gNB à l'autre |
  | `n6-traffic` | trafic GTP-U (DNS, HTTPS, ICMP) |
  | `ims-register-call` | session PDU IMS, REGISTER et appel AMR-WB |
  | `4g-attach-ho-detach` | attach, HO X2, HO S1 et detach |
  | `5g-failures` | DNN inconnu, slice refusée, 5GMM #7 |
  | `4g-attach-reject` | EMM #7, EMM #19 avec ESM #27 |
  | `n6-app-mix` (0.7.2, 0.7.3) | un flux N6 par cas de classification, chacun vers sa propre adresse : SNI de six catégories, SNI hors table, TLS sans SNI, HTTP en clair, DNS et flux sans SNI vers l'adresse qu'il donne, NTP, QUIC (Initial protégé selon RFC 9001), STUN et RTP, IKE, WireGuard, ESP |
  | `n6-tcp-impaired` (0.7.1) | sept flux TCP perturbés : pertes et retransmissions, hors ordre, ACK dupliqués, fenêtre nulle, RST, SYN sans réponse, SYN puis RST |
  | `5g-timestamps-inverted` (0.7.0) | écart 1 : Registration Accept écrite après la Request, datée avant |
  | `4g-create-session-crossed` (0.7.0) | écart 2 : deux Create Session aux réponses croisées (refus cause 78 en premier) |
  | `5g-ics-before-registration-reject` (0.7.0) | écart 3 : ICS Response avant un Registration Reject |
  | `4g-attach-reject-after-service-request` (0.7.0) | écart 4 : Attach, Service Request EPS, puis Attach Reject |
  | `4g-erab-setup-failure` (0.7.0) | écart 5 : E-RAB Setup partiel (IE 29), puis entièrement refusé |
  | `4g-x2-path-switch` (0.7.0) | écart 6 : HO X2 réussi, puis PathSwitchRequestFailure |
  | `5g-deregistration`, `4g-detach` (0.7.0) | écart 7 : Deregistration et Detach, UE et réseau |
  | `5g-pdu-release-second` (0.7.0) | écart 8 : Release Command de la seule PDU IMS (IE 79) |

  Les écarts sont ceux du registre des procédures, décrits dans [Procédures](procedures.md#limites-connues).

## Règles de fiction

- **PLMN :** 001/01, le PLMN de test.
- **IMSI :** `00101` suivi de 10 chiffres, porté en SUCI au schéma nul en 5G.
- **Adresses IPv4 :** uniquement dans les plages de documentation RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
- **Interdits :** aucun IMEI, aucun MSISDN, aucune clé. Le NAS est en clair, et la `SecurityKey` NGAP ou S1AP est nulle.
- **Contrôle bloquant** (`synthpcap/check.py`) : il relit chaque pcap **avant écriture** et fait échouer la génération dans les cas suivants :
  - une IPv4 hors des plages : en-têtes, paquet interne GTP-U, adresses de transport NGAP ou S1AP, F-TEID, PAA, adresse PDN, texte SIP ou SDP ;
  - un IMSI ou un SUCI hors `00101` ;
  - un IMEI ou un IMEISV, un MEI ou un MSISDN GTPv2 ;
  - un NAS protégé ;
  - une trame d'un type qu'il ne sait pas lire.

## Le manifeste d'attendus

Il est **calculé par le même script** que les pcap, à partir de ce qui a réellement été écrit. Il contient :
- les fichiers, avec leur empreinte et leur nombre de paquets ;
- les messages par protocole et les causes attendues ;
- les délais de setup ;
- les volumes N6 et les attendus IMS ;
- **`analyzer_sessions`**, le nombre de sessions selon la règle de l'Analyzer (une par contexte UE et par PDU Session ID), ou `null` quand il n'est pas prédit ;
- **`procedure_groups`**, les groupes de procédures de l'Analyzer, recopiés de `OIRAN/callflow-schema/src/lib.rs` l. 802-820 et 850-870 ;
- **pour les scénarios d'écart (0.7.0)** :
  - `gap`, le numéro de l'écart, la règle visée et ses paramètres ;
  - `ledger`, l'issue **juste** des tentatives visées, par libellé du critère Procédure ;
  - `ledger_with_defect`, l'issue que donne la règle de l'Analyzer `ad5a4e4` : c'est la **preuve rouge** attendue d'un correctif (avant : `ledger_with_defect` ; après : `ledger`).

- **pour `n6-tcp-impaired` (0.7.1)** : `tcp.kpi`, la valeur exacte de TRP-002 à TRP-008 selon la règle de la sonde N6 de l'Analyzer (voir [KPI](kpi.md)), avec numérateur et dénominateur ; `tcp.truth` quand cette règle diffère de la réalité (sans réassemblage, un segment qui comble un trou compte comme retransmission) ; `tcp.tshark`, les compteurs d'analyse TCP attendus de tshark.

- **pour `n6-app-mix` (0.7.2)** : `classification.flows`, la classe actuelle et la cible de la classification du trafic par flux, et `classification.kpi`, la valeur exacte des KPI APP calculés (voir [KPI](kpi.md)). Le manifeste ne cite aucun nom de domaine, seulement la ligne de la table d'`oiran-decode`.

**Rattachement des flux N6 (0.7.4).** `n6-tcp-impaired` et `n6-app-mix` écrivent aussi `N4.pcap` (PFCP : l'adresse UE dans le PDI, et un Created PDR dont la F-TEID égale la F-TEID UL de la NGAP) et `N6.pcap` (le trafic interne de N3, en IP nue). L'Analyzer rattache ainsi un flux N6 à sa session : N2 et N4 par le tunnel, N4 et N6 par l'adresse UE.

Les noms GTPv2 du manifeste sont ceux de `decoder-gtpv2c` (`CreateSessionRequest`…) depuis la 0.7.0.

## Import dans l'Analyzer

- **Racine :** `OIRAN_SYNTHETIC_ROOT`, par défaut `/var/lib/oiran/synthetic`. Elle est distincte des captures, et l'import est désactivé si elle n'existe pas.
- **Dépôt :** le répertoire d'un scénario est copié dans `<racine>/inbox/<scénario>/`, sous LAB_LOCK.
- **Import :** `POST /api/v1/datasets/synthetic` avec `{"scenario": "<nom>"}`, réservé à l'opérateur et protégé par CSRF. Le décodage passe par **la même chaîne que les captures réelles**. Le résultat est le dataset `SYNTH-<scénario>`, inscrit dans `<racine>/registry.json` et rechargé au démarrage (`OIRAN/live-probe/src/lib.rs`, `import_synthetic_dataset`).
- **Refus (422) :** l'Analyzer refait son propre contrôle d'adresses, en-têtes et paquet interne GTP-U (`synthetic_pcap_violations`). En cas de refus, **rien n'est enregistré**.
- **Marquage :** le dataset et chacune de ses sessions portent `synthetic: true`.
- **Exclusion par défaut :** les vues réelles, les caches, les générations et les KPI ne voient pas les datasets fictifs. `GET /sessions?include_synthetic=true` et `GET /datasets?include_synthetic=true` les montrent.
- **Une requête qui expire côté client** laisse l'import se poursuivre côté serveur. **Ne pas relancer** le même scénario avant de l'avoir vu dans `GET /datasets?include_synthetic=true`.

## Suppression

- **Depuis l'Analyzer 2.63.1 :** `DELETE /api/v1/datasets/<id>` (opérateur + CSRF) supprime un dataset **fictif** :
  - **409 `DATASET_NOT_SYNTHETIC`** pour tout dataset réel, qui n'est jamais touché ;
  - 404 pour un dataset inconnu ;
  - 409 `SYNTHETIC_IMPORT_IN_PROGRESS` pendant son import.
  Le dataset est retiré du registre, puis des jeux servis (caches rafraîchis), puis du disque, sous `<OIRAN_SYNTHETIC_ROOT>/datasets/<id>` seulement (`CaptureManager::delete_synthetic_dataset`). Au lab, le retrait reste un geste d'ANR2 **sous LAB_LOCK**.
- **Import en double :** un second `POST /datasets/synthetic` du même scénario, pendant que le premier tourne, reçoit 409 `SYNTHETIC_IMPORT_IN_PROGRESS`.
- **Détail d'une session `SYNTH-*`** (`/sessions/:id`, `/events`, `/callflow`, `/procedures`…) : servi avec `dataset_id=SYNTH-…` ; sans `dataset_id`, la session reste exclue.

## Limites connues

- Une **registration ou un attach rejeté** ne crée pas de session, puisque les sessions sont créées par PDU. Correction prévue en 2.66.0, avec les sessions de signalisation.

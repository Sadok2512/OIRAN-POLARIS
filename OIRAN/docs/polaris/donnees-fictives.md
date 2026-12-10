# 9. Données fictives

> Des scénarios entièrement inventés, pour tester ce que le réseau ne produit pas encore.
> Ils sont générés par un outil hors service, importés par la même chaîne que les captures, et exclus des vues réelles par défaut.
> Chaque scénario porte ses résultats attendus.

## 9.1 Le générateur

| Point | Contenu |
|---|---|
| Emplacement | `tools/synthetic-pcap/`, outil Python hors service : rien n'est chargé par l'Analyzer. |
| Commande | `python3 generate.py --out OUT --seed 1 --ues 10` |
| Sortie | un répertoire `OUT/<scénario>/` : un pcap par interface et le manifeste `<scénario>.expected.json`. |
| Reproductible | même graine, mêmes octets, même empreinte SHA-256. |
| Encodage | NGAP et S1AP par pycrate (ASN.1 3GPP) ; NAS en clair ; GTPv2-C, GTP-U, PFCP, SIP, SDP et TCP écrits directement ; QUIC Initial protégé selon RFC 9001. |

Exemple : `python3 generate.py --out OUT --scenario 5g-service-request` écrit `OUT/5g-service-request/N2.pcap` et son manifeste.

*Source : `tools/synthetic-pcap/generate.py` ; `tools/synthetic-pcap/synthpcap/`.*

## 9.2 Scénarios

| Scénario | Contenu |
|---|---|
| `5g-service-request` | Registration, session PDU, libération, Service Request |
| `5g-handover-n2` | handover N2 d'un gNB à l'autre |
| `5g-failures` | DNN inconnu, slice refusée, rejet 5GMM #7 |
| `5g-deregistration` | Deregistration à l'initiative de l'UE et du réseau |
| `5g-timestamps-inverted` | une réponse écrite après sa requête mais datée avant |
| `5g-ics-before-registration-reject` | ICS Response avant un Registration Reject |
| `5g-pdu-release-second` | deux sessions PDU ; libération de la seule session IMS |
| `4g-attach-ho-detach` | attach, handover X2, handover S1 et detach |
| `4g-attach-reject` | rejets EMM #7, EMM #19 avec ESM #27 |
| `4g-detach` | Detach à l'initiative de l'UE et du réseau |
| `4g-create-session-crossed` | deux Create Session aux réponses croisées |
| `4g-attach-reject-after-service-request` | Attach, Service Request, puis Attach Reject |
| `4g-erab-setup-failure` | E-RAB Setup partiel, puis entièrement refusé |
| `4g-x2-path-switch` | handover X2 réussi, puis refusé |
| `ims-register-call` | session PDU IMS, REGISTER et appel AMR-WB |
| `n6-traffic` | trafic GTP-U : DNS, HTTPS, ICMP |
| `n6-tcp-impaired` | sept flux TCP perturbés : pertes, hors ordre, ACK dupliqués, fenêtre nulle, RST, échecs d'ouverture |
| `n6-app-mix` | un flux par cas de classification, chacun vers sa propre adresse |

Les scénarios `5g-timestamps-inverted` à `4g-x2-path-switch` isolent chacun une règle du chapitre [5. Procédures](procedures.md). Les scénarios `n6-*` alimentent les KPI de transport et le chapitre [7. Classification du trafic](classification.md).

## 9.3 Règles de fiction

| Élément | Règle |
|---|---|
| Réseau | PLMN de test 001/01 |
| IMSI | `00101` suivi de 10 chiffres, en SUCI au schéma nul en 5G |
| Adresses IPv4 | plages de documentation RFC 5737 seulement : 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 |
| Interdits | IMEI, MSISDN, clés ; le NAS est en clair et la clé de sécurité NGAP ou S1AP est nulle |

Un contrôle relit chaque pcap avant écriture. Il fait échouer la génération pour une adresse hors des plages, un IMSI hors `00101`, un IMEI, un NAS protégé ou une trame qu'il ne sait pas lire.

*Source : `tools/synthetic-pcap/synthpcap/fiction.py` ; `tools/synthetic-pcap/synthpcap/check.py`.*

## 9.4 Le manifeste d'attendus

Il est calculé par le même script que les pcap, à partir de ce qui a été écrit.

| Clé | Contenu |
|---|---|
| `files` | chaque pcap, avec son empreinte et son nombre de paquets |
| `expected.*_messages`, `causes` | messages par protocole et causes attendues |
| `setup_ms` | délais attendus |
| `analyzer_sessions` | nombre de sessions selon la règle de l'Analyzer, ou `null` |
| `procedure_groups` | groupes de procédures de l'Analyzer |
| `ledger`, `ledger_with_defect` | issue juste des procédures visées, et issue d'une règle fautive |
| `tcp` | valeur exacte des KPI TRP-002 à TRP-008, valeur réelle et compteurs tshark |
| `classification` | classe de chaque flux et valeur exacte des KPI APP |

Exemple : pour `n6-tcp-impaired`, `tcp.kpi.TRP-002.value_ms` vaut 40.

## 9.5 Rattachement des flux N6

Les scénarios `n6-tcp-impaired` et `n6-app-mix` écrivent aussi `N4.pcap` et `N6.pcap`.

| Fichier | Rôle |
|---|---|
| `N4.pcap` | établissement PFCP : adresse de l'UE, et tunnel égal à celui annoncé côté N2 |
| `N6.pcap` | le trafic de l'UE en IP nue, paquet par paquet identique au trafic interne de N3 |

L'Analyzer relie ainsi N2 et N4 par le tunnel, puis N4 et N6 par l'adresse de l'UE.

## 9.6 Import dans l'Analyzer

- **Racine :** `OIRAN_SYNTHETIC_ROOT`, par défaut `/var/lib/oiran/synthetic`. Sans racine, l'import est désactivé.
- **Dépôt :** le répertoire d'un scénario est copié dans `<racine>/inbox/<scénario>/`.
- **Import :** `POST /api/v1/datasets/synthetic` avec `{"scenario": "<nom>"}`, réservé à l'opérateur. Le décodage suit la même chaîne que les captures réelles. Le résultat est le dataset `SYNTH-<scénario>`.
- **Refus (422) :** une adresse hors des plages de documentation ; rien n'est alors enregistré.
- **Marquage :** le dataset et ses sessions portent `synthetic: true`.
- **Exclusion :** les vues, les générations et les KPI réels ignorent les datasets fictifs. `include_synthetic=true` les montre.
- **Détail d'une session fictive :** servi avec `dataset_id=SYNTH-…`.

Exemple : `POST /api/v1/datasets/synthetic {"scenario": "n6-app-mix"}` crée `SYNTH-n6-app-mix`.

*Source : `live-probe/src/lib.rs` (`import_synthetic_dataset`, `delete_synthetic_dataset`).*

## 9.7 Suppression

| Requête | Réponse |
|---|---|
| `DELETE /api/v1/datasets/<id>` d'un dataset fictif | retiré du registre, des jeux servis, puis du disque |
| même requête sur un dataset réel | 409 `DATASET_NOT_SYNTHETIC`, rien n'est touché |
| dataset inconnu | 404 |
| pendant son import | 409 `SYNTHETIC_IMPORT_IN_PROGRESS` |

Un second import du même scénario, pendant que le premier tourne, reçoit aussi 409 `SYNTHETIC_IMPORT_IN_PROGRESS`.

## 9.8 Limites

Les limites des données fictives sont au chapitre [10. Limites connues](limites.md#donnees-fictives).

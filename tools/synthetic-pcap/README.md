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
.venv/bin/python generate.py --check OUT/*.pcap                       # contrôle seul, code 2 si échec
.venv/bin/python -m unittest discover -s tests -v                     # gardes
```

Chaque scénario écrit deux fichiers :
- `OUT/<scénario>.pcap` : libpcap, Ethernet ;
- `OUT/<scénario>.expected.json` : schéma `schema/synthetic-scenario-manifest.schema.json`.

Une même graine produit toujours le même SHA-256.

## Scénarios livrés (v0.1.0)

| Scénario | Contenu par UE | Attendus clés |
|---|---|---|
| `5g-service-request` | Registration, PDU session, UE Context Release (`user-inactivity`), puis Service Request et Service Accept dans InitialContextSetup, avec rétablissement de la session PDU | `registration_setup_ms` 40, `pdu_setup_ms` 120, `service_request_ms` 30 |
| `5g-handover-n2` | Registration et PDU session sur gNB-1, puis HandoverRequired → Request → RequestAcknowledge → Command → Notify vers gNB-2, puis libération de la source (`successful-handover`) | `handover_count.n2` = UE, `handover_execution_ms` 55 |

Les durées suivent la définition de l'API (`setup_ms`, de Request à Accept). Le manifeste est calculé par le même script, à partir du journal des messages réellement écrits : `expected.ngap_messages` et `expected.nas_messages`.

## Oracle indépendant

Si `tshark` est installé, le test `TsharkOracle` vérifie deux choses :
- aucun paquet n'est malformé ;
- les comptes de messages NGAP et NAS décodés par tshark **égalent** le manifeste.

Le décodage par les décodeurs OIRAN (Rust) se fait **sur Back100 uniquement**, par les tests des décodeurs, avant la 2.62.0. Rien ne va au lab avant la pose de la 2.62.0.

## Prochains scénarios, dans l'ordre du cœur

1. Handover Xn (PathSwitchRequest).
2. Trafic N6 GTP-U, avec des volumes UL/DL exacts.
3. IMS REGISTER et INVITE.
4. LTE : attach, handover S1/X2, detach.
5. Échecs : DNN refusé (5GSM #27), slice refusée, cause 5GMM, cause EMM.

# Changelog — tools/synthetic-pcap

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

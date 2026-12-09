# Changelog — tools/synthetic-pcap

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

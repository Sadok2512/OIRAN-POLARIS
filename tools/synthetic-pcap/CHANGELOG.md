# Changelog — tools/synthetic-pcap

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

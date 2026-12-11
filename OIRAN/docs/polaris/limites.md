# 10. Limites connues et versions

> Ce que l'Analyzer ne fait pas encore, ou fait de façon approchée.
> Chaque limite renvoie au chapitre concerné.
> La fin du chapitre donne l'historique, une ligne par version.

<a id="procedures"></a>
## 10.1 Procédures

| Limite | Effet | Chapitre |
|---|---|---|
| Handover X2 (LTE) | le `PathSwitchRequest` S1AP n'ouvre aucune tentative : le handover X2 n'est pas compté | [5.3.9](procedures.md#handover-lte) |
| Appariement des handovers | par ordre, sans identifiant, car les identifiants changent côté cible | [5.2.5](procedures.md#handover-nr) |
| IMS sur les petits datasets | les en-têtes SIP utiles (CSeq, Reason, Call-ID) ne sont pas gardés à la publication : appels et enregistrements IMS n'y sont pas comptés | [5.5](procedures.md#call) |
| Horodatage illisible | l'event est ignoré par le registre | [5.1](procedures.md) |
| Ordre entre deux captures | il suit le nom des captures ; il suppose des noms croissants dans le temps | [5.1](procedures.md) |
| Deregistration, Detach sans Accept | la tentative reste en attente, hors dénominateur | [5.2.6](procedures.md#deregistration) |
| TAU avec Accept chiffré | la tentative reste en attente, hors dénominateur | [5.3.5](procedures.md#tau) |

<a id="kpi-non-calcules"></a>
## 10.2 KPI non calculés

Leur valeur est `null`, jamais 0.

| KPI | Nom | État | Raison |
|---|---|---|---|
| [PLT-002](kpi.md#plt-capture-throughput) | Débit capturé | non calculé | Octets par interface non publiés par la sonde ; débit global sur /api/v1/metrics bitrate_bps. |
| [PLT-003](kpi.md#plt-capture-pps) | Paquets capturés | non calculé | Paquets par interface non publiés par la sonde ; global sur /api/v1/metrics packet_rate_pps. |
| [PLT-004](kpi.md#plt-capture-drop-rate) | Taux de pertes de capture | non décodé | Pertes de capture par interface non mesurées. |
| [PLT-009](kpi.md#plt-unknown-traffic-share) | Part de trafic inconnu | non calculé | Trames non classées non comptées par la sonde (decode_reports ne les porte pas). |
| [NR-014](kpi.md#nr-sbi-sr) | Taux de succès SBI | non décodé | HTTP/2 SBI non apparié requête / réponse dans les sessions. |
| [VOX-007](kpi.md#vox-rtp-loss) | Perte RTP | non décodé | Perte et gigue RTP non décodées. |
| [VOX-008](kpi.md#vox-rtp-jitter) | Gigue RTP | non décodé | Perte et gigue RTP non décodées. |
| [VOX-009](kpi.md#vox-mos-est) | MOS estimé | non décodé | Perte et gigue RTP non décodées. |
| [APP-002](kpi.md#app-ott-voice-video) | Voix/visio OTT | non calculé | Aucune catégorie voix/visio OTT dans la table de catégories d'oiran-decode. |
| [APP-006](kpi.md#app-download-cloud) | Téléchargement / cloud | non calculé | Aucune catégorie téléchargement/cloud dans la table de catégories d'oiran-decode. |
| [APP-008](kpi.md#app-vpn) | VPN / tunnel | non calculé | Aucune heuristique IPsec (500, 4500), WireGuard (51820) ni OpenVPN (1194) dans oiran-decode. |
| [TRP-014](kpi.md#trp-volume-by-qos) | Volume par QoS | non calculé | N6 ne porte pas de QFI ; le QFI du GTP-U N3 n'est pas rattaché aux flux. |
| [REL-014](kpi.md#rel-vox-abn-radio) | Fins d'appel anormales radio | non décodé | Perte et gigue RTP non décodées. |

Les écarts entre la définition et le calcul des KPI calculés sont donnés dans la rubrique « Limites » de chaque fiche du chapitre [6. KPI](kpi.md).

<a id="colonnes"></a>
## 10.3 Colonnes

| Limite | Effet |
|---|---|
| Valeur non vue | la clé est absente de la ligne ; le Web affiche « — ». |
| Référentiel des cellules | les colonnes ville, plaque, fournisseur, type de site, hauteur et azimut ne sont pas servies. |
| Libellé de cause | `release_cause_label` est absent si la valeur n'appartient à aucune énumération connue. |

<a id="trafic"></a>
## 10.4 Trafic et classification

| Limite | Effet |
|---|---|
| Rattachement des flux N6 | un flux n'est compté que s'il est relié à une session par l'adresse de l'UE vue dans le PFCP. |
| Trafic de N3 | le trafic de l'UE vu dans les tunnels N3 ne produit pas de flux N6. |
| QUIC sur deux paquets | un ClientHello réparti sur deux paquets Initial donne « sans nom ». |
| Réponse DNS | elle ne classe que les flux du même UE dans la même capture ; la table est bornée. |
| Ports seuls | IKE, OpenVPN et ESP sont classés par le port, avec une confiance `low`. |
| TLS sans nom | sans réponse DNS ni signature, le flux reste Non classé. |

<a id="donnees-fictives"></a>
## 10.5 Données fictives

| Limite | Effet |
|---|---|
| Sessions LTE | leur nombre n'est pas prédit par le manifeste (`analyzer_sessions` vaut `null`). |
| Rejet sans session PDU | un Registration ou un Attach rejeté sans session ne crée pas de ligne. |
| PFCP croisé | deux établissements PFCP aux réponses croisées ne sont pas générés. |
| Téléchargement et cloud | aucun flux tant que la table de catégories ne liste pas ces domaines. |

<a id="decodeurs"></a>
## 10.6 Décodeurs

Les interfaces sans décodeur sont listées en [8.14](decodeurs.md#manques).

<a id="versions"></a>
## 10.7 Versions

### Analyzer

| Version | Changement |
|---|---|
| 2.60.0 | Treize colonnes d'investigation : cœur, slice, QoS, APN, cellule, handovers, cause de fin. |
| 2.62.0 | Import de datasets fictifs, exclus par défaut. |
| 2.63.0 | Index des paquets par génération : recherche de paquets rapide. |
| 2.63.1 | Suppression des datasets fictifs ; les treize colonnes entrent au catalogue. |
| 2.63.2 | Fonctions réseau SBI lues dans la configuration, plus aucune adresse dans le code. |
| 2.63.3 | Documentation servie par l'Analyzer (`/docs`). |
| 2.64.0 | Critère Procédure ; Deregistration et Detach entrent au registre. |
| 2.65.0 | Catalogue complet : messages que les décodeurs savent nommer, même jamais vus. |
| 2.66.0 | Rôle SCTP lu sur le message ; libellé 3GPP des causes S1AP. |
| 2.66.2 | Règles de procédures : ordre de capture, appariement par identifiant, échecs E-RAB, libération par IE 79. |
| 2.66.3 | La publication garde les paramètres lus par le registre ; Create Session rattachée à la session LTE. |
| 2.66.4 | Chaque flux N6 a son identifiant et rejoint sa session par le PFCP. |
| 2.67.0 | Classification par flux : catégorie, application, méthode et confiance ; QUIC, DNS, STUN et VPN ; APP-002, APP-006 et APP-008 calculés. |

### Générateur de données fictives

| Version | Changement |
|---|---|
| 0.6.0 | Aligné sur l'Analyzer : ports SCTP, session PDU IMS, groupes de procédures. |
| 0.7.0 | Un scénario par écart du registre des procédures. |
| 0.7.1 | Trafic TCP perturbé et valeurs exactes des KPI de transport. |
| 0.7.2 | Un flux par cas de classification et valeurs exactes des KPI APP. |
| 0.7.3 | QUIC protégé, une adresse par flux, ESP. |
| 0.7.4 | Fichiers N4 et N6 pour rattacher les flux N6 aux sessions. |

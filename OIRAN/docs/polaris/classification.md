# 7. Classification du trafic

> Chaque flux de données d'un UE reçoit une catégorie d'usage, une application, une méthode et un niveau de confiance.
> La catégorie vient du nom du serveur (TLS ou QUIC), d'une réponse DNS, d'une signature ou du port.
> Elle alimente les KPI APP-001 à APP-010 et les colonnes `app_main` et `app_categories`.

## 7.1 Ce que porte un flux

| Paramètre | Valeurs | Sens |
|---|---|---|
| `app_category` | Video, VoiceVideo, Messaging, Social, Web, Download, Gaming, Vpn, Infrastructure, Unclassified | catégorie d'usage |
| `app_name` | une application de la table | jamais un nom de domaine |
| `classification_method` | `sni`, `quic_sni`, `dns`, `port`, `heuristic` | comment la catégorie a été trouvée |
| `classification_confidence` | `high`, `medium`, `low` | fiabilité de la méthode |

Les quatre paramètres apparaissent dans l'arbre de l'event `N6-FLOW`. Aucun nom de domaine n'est publié, ni dans l'event, ni dans les journaux.

*Source : `TrafficFlowAggregator::finish` (`oiran-decode/src/n6_traffic.rs:862`) ; `published_category` (`oiran-decode/src/n6_traffic.rs:295`) ; `sni_classification` (`oiran-decode/src/n6_traffic.rs:191`) ; `quic_classification` (`oiran-decode/src/n6_traffic.rs:210`).*

<a id="methodes"></a>
## 7.2 Méthodes de classification

| Méthode | Quand | Confiance |
|---|---|---|
| `sni` | le nom du serveur est lu dans le ClientHello TLS | `high` |
| `quic_sni` | le nom du serveur est lu dans le premier paquet Initial QUIC du client | `high` |
| `dns` | le flux, sans nom lu, vise une adresse donnée par une réponse DNS de la même session | `medium` |
| `heuristic` | une signature est reconnue (STUN, poignée de main WireGuard), ou un flux TLS sans nom reste Non classé | `medium` pour une signature, `low` pour le TLS sans nom |
| `port` | seul le port ou le protocole IP décide | `low` |

### 7.2.1 Nom du serveur, TLS et QUIC

- **Définition :** le nom annoncé par le client au début d'une connexion chiffrée.
- **Comment c'est calculé :** le nom est comparé à la table ([7.3](#table)). En QUIC, les clés du paquet Initial sont dérivées de l'identifiant de connexion, comme le prévoit la norme. Ce ne sont pas des secrets.
- **Exemple :** un Initial QUIC vers un serveur vidéo donne Video, méthode `quic_sni`.
- **Limites :** un ClientHello réparti sur deux paquets QUIC donne « sans nom ».
- **Référence 3GPP :** — (RFC 6066 pour le SNI ; RFC 9000 et RFC 9001 pour QUIC).

### 7.2.2 Réponse DNS

- **Définition :** une réponse DNS associe un nom à une adresse ; un flux suivant vers cette adresse reprend la catégorie du nom.
- **Comment c'est calculé :** les adresses A et AAAA des réponses sont gardées en mémoire seulement, par UE et par capture, dans une table bornée. Le flux DNS lui-même reste Infrastructure.
- **Exemple :** une requête DNS d'un nom vidéo, puis une connexion TLS sans nom vers l'adresse obtenue : le flux TLS est Video, méthode `dns`.
- **Limites :** ni l'adresse ni le nom ne sont publiés. Une réponse vue dans une autre capture ne compte pas.
- **Référence 3GPP :** — (RFC 1035).

### 7.2.3 Signatures

- **Définition :** une forme de paquet propre à un protocole.
- **Comment c'est calculé :**
  - STUN ou TURN : cookie magique `0x2112A442`, ou port 3478. Le flux est VoiceVideo. Un flux UDP suivant du **même port UE**, comme le média SRTP, hérite de cette classe.
  - WireGuard : message d'initiation de type 1, de 148 octets, aux champs réservés nuls. Le flux est Vpn.
- **Exemple :** STUN puis SRTP sur le même port de l'UE : deux flux VoiceVideo.
- **Limites :** la table des ports UE vus en STUN est bornée.
- **Référence 3GPP :** — (RFC 8489 pour STUN).

### 7.2.4 Ports et protocoles

| Port ou protocole | Catégorie |
|---|---|
| UDP 53 (DNS), UDP 123 (NTP), sans autre catégorie lue | Infrastructure |
| TCP 80 et 8080 (HTTP en clair) | Web |
| UDP 500 et 4500 (IKE) | Vpn |
| UDP 1194 (OpenVPN) | Vpn |
| protocole IP 50 (ESP) | Vpn |

*Source : `port_classification` (`oiran-decode/src/n6_traffic.rs:304`) ; `dns_answer_addresses` (`oiran-decode/src/n6_traffic.rs:344`) ; `is_stun` (`oiran-decode/src/n6_traffic.rs:217`) ; `is_wireguard_initiation` (`oiran-decode/src/n6_traffic.rs:223`).*

<a id="table"></a>
## 7.3 Table des catégories

Un nom est reconnu s'il est égal à un suffixe de la table, ou s'il finit par « . » suivi de ce suffixe. La comparaison ignore la casse. Un nom lu mais absent de la table donne Web. La table est versionnée : chaque modification change sa version.

<!-- table-categories:debut — régénérée par OIRAN/scripts/docs/classification_table.py, ne pas éditer à la main -->
Version de la table : 2.

| Catégorie | Application | Suffixes |
|---|---|---|
| Video | YouTube | youtube.com, googlevideo.com, ytimg.com |
| Video | Netflix | netflix.com, nflxvideo.net |
| Video | Twitch | twitch.tv |
| Video | Dailymotion | dailymotion.com |
| Video | Vimeo | vimeo.com |
| Social | Facebook | facebook.com, fbcdn.net |
| Social | Instagram | instagram.com, cdninstagram.com |
| Social | TikTok | tiktok.com, tiktokcdn.com |
| Social | X | twitter.com, x.com, twimg.com |
| Social | Snapchat | snapchat.com |
| Social | LinkedIn | linkedin.com |
| Messaging | WhatsApp | whatsapp.net, whatsapp.com |
| Messaging | Telegram | telegram.org |
| Messaging | Signal | signal.org |
| Messaging | Messenger | messenger.com |
| Web | Google | google.com |
| Web | Bing | bing.com |
| Web | Wikipedia | wikipedia.org |
| Web | DuckDuckGo | duckduckgo.com |
| Infrastructure | Apple | apple.com |
| Infrastructure | iCloud | icloud.com |
| Infrastructure | Microsoft | microsoft.com |
| Infrastructure | Android | android.com |
| Infrastructure | Google | gstatic.com, googleapis.com |
| Gaming | Steam | steampowered.com |
| Gaming | Epic Games | epicgames.com |
| Gaming | Xbox | xboxlive.com |
| Gaming | PlayStation | playstation.net |
| VoiceVideo | Zoom | zoom.us, zoom.com |
| VoiceVideo | Teams | teams.microsoft.com, teams.live.com |
| VoiceVideo | Meet | meet.google.com |
| VoiceVideo | FaceTime | facetime.apple.com |
| VoiceVideo | Webex | webex.com |
| Download | Windows Update | windowsupdate.com |
| Download | App Store | mzstatic.com |
| Download | Apple Update | swcdn.apple.com |
| Download | Google Play | play.googleapis.com |
| Download | Google | dl.google.com |
| Download | Dropbox | dropbox.com, dropboxusercontent.com |
| Download | Google Drive | drive.google.com |
| Download | OneDrive | onedrive.live.com |
| Download | iCloud | icloud-content.com |
| Download | Steam | steamcontent.com |
<!-- table-categories:fin -->

*Source : `APP_TABLE` (`oiran-decode/src/n6_traffic.rs:42`) ; `APP_CATEGORY_TABLE_VERSION` (`oiran-decode/src/n6_traffic.rs:27`).*

## 7.4 Classe retenue pour les KPI

- **Définition :** la classe qui range un flux dans un KPI APP.
- **Comment c'est calculé :** dans cet ordre.
  1. La catégorie donnée par le décodeur.
  2. Sans catégorie lue : DNS et NTP sont Infrastructure.
  3. Le reste : Web pour le HTTP en clair, Non classé sinon.
- **Exemple :** un flux TLS sans nom, vers une adresse qu'aucune réponse DNS n'a donnée, est Non classé.
- **Limites :** un flux publié par un décodeur plus ancien, sans `classification_method`, garde la règle de son époque.
- **Référence 3GPP :** —

*Source : `AppClass::of` (`procedure_kpis.rs:278`).*

<a id="exemples"></a>
## 7.5 Exemples

Ces cas sont ceux du scénario fictif `n6-app-mix` ([9. Données fictives](donnees-fictives.md)).

| Flux | Transport | Catégorie | Méthode | Confiance |
|---|---|---|---|---|
| nom vidéo en TLS | TCP 443 | Video | `sni` | `high` |
| nom de messagerie en TLS | TCP 443 | Messaging | `sni` | `high` |
| nom de réseau social en TLS | TCP 443 | Social | `sni` | `high` |
| nom de recherche web en TLS | TCP 443 | Web | `sni` | `high` |
| nom de jeu en TLS | TCP 443 | Gaming | `sni` | `high` |
| nom système en TLS | TCP 443 | Infrastructure | `sni` | `high` |
| nom hors table en TLS | TCP 443 | Web | `sni` | `high` |
| TLS sans nom | TCP 443 | Unclassified | `heuristic` | `low` |
| HTTP en clair | TCP 80 | Web | `port` | `low` |
| requête DNS d'un nom vidéo | UDP 53 | Infrastructure | `port` | `low` |
| TLS sans nom vers l'adresse de cette réponse | TCP 443 | Video | `dns` | `medium` |
| NTP | UDP 123 | Infrastructure | `port` | `low` |
| QUIC avec nom vidéo | UDP 443 | Video | `quic_sni` | `high` |
| STUN puis SRTP | UDP 3478 | VoiceVideo | `heuristic` | `medium` |
| IKE | UDP 500 | Vpn | `port` | `low` |
| IKE NAT-T | UDP 4500 | Vpn | `port` | `low` |
| WireGuard | UDP 51820 | Vpn | `heuristic` | `medium` |
| ESP | IP 50 | Vpn | `port` | `low` |

## 7.6 KPI APP

| KPI | Classe |
|---|---|
| [APP-001](kpi.md#app-video-streaming) | Video |
| [APP-002](kpi.md#app-ott-voice-video) | VoiceVideo |
| [APP-003](kpi.md#app-messaging) | Messaging |
| [APP-004](kpi.md#app-social) | Social |
| [APP-005](kpi.md#app-web) | Web |
| [APP-006](kpi.md#app-download-cloud) | Download |
| [APP-007](kpi.md#app-gaming) | Gaming |
| [APP-008](kpi.md#app-vpn) | Vpn |
| [APP-009](kpi.md#app-infra) | Infrastructure |
| [APP-010](kpi.md#app-unclassified) | Unclassified |

- **Définition :** pour chaque classe, les octets des flux (montants et descendants), le nombre de flux, le nombre de sessions et le débit moyen.
- **Comment c'est calculé :** débit moyen = somme des octets × 8 / somme des durées actives, en Mbit/s. Un flux d'un seul instant est exclu du débit.
- **Exemple :** 10 flux vidéo de 57 070 octets au total sur 1,1 s actives donnent 0,415 Mbit/s.
- **Limites :** seuls les flux N6 rattachés à une session sont comptés ; voir [7.8](#limites).
- **Référence 3GPP :** —

*Source : `AppClass` (`procedure_kpis.rs:278`) ; `kpi_series.rs` (`VolumeKpi::App`).*

<a id="colonnes"></a>
## 7.7 Colonnes de la liste des sessions

| Colonne | Contenu |
|---|---|
| `app_main` | la catégorie qui a le plus d'octets dans la session |
| `app_categories` | la liste triée des catégories vues dans la session |

Leur fiche est au chapitre [3. Sessions et colonnes](colonnes-sessions.md).

<a id="limites"></a>
## 7.8 Limites

| Limite | Effet |
|---|---|
| Rattachement | un flux N6 n'est compté que s'il est relié à une session par l'adresse de l'UE vue dans le PFCP. |
| QUIC sur deux paquets | un ClientHello réparti sur deux paquets Initial donne « sans nom ». |
| Réponse DNS | elle ne vaut que dans la même capture et pour le même UE ; la table est bornée. |
| Ports seuls | IKE, OpenVPN et ESP sont classés par le port, avec une confiance `low`. |
| TLS sans nom | sans réponse DNS ni signature, le flux reste Non classé, méthode `heuristic`, confiance `low`. |

Ces limites sont aussi listées au chapitre [10. Limites connues](limites.md#trafic).

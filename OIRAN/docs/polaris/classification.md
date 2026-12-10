# 7. Classification du trafic

> Comment un flux de données d'un UE est rangé dans une catégorie d'usage.
> La catégorie vient du nom du serveur, de la requête DNS ou du port.
> Elle alimente les KPI APP-001 à APP-010.

## 7.1 Classification d'un flux

- **Définition :** chaque flux N6 reçoit une catégorie, une application quand la table la connaît, une méthode et une confiance. Aucun nom de domaine ni aucune adresse n'est publié.
- **Calcul :** la première méthode qui répond décide.

| Ordre | Méthode | Ce qui est lu | Confiance |
|---|---|---|---|
| 1 | `sni` | nom du serveur dans un ClientHello TLS, sur tout port TCP | haute |
| 2 | `quic_sni` | nom du serveur dans le premier paquet Initial QUIC du client | haute |
| 3 | `heuristic` | message STUN (cookie magique) ou poignée de main WireGuard | moyenne |
| 4 | `dns` | adresse du serveur donnée par une réponse DNS d'un nom de la table, pour un flux sans nom lisible | moyenne |
| 5 | `heuristic` | même port UE qu'un flux STUN : SRTP opaque | moyenne |
| 6 | `port` | port du serveur : DNS et NTP, HTTP en clair, 3478, IKE, OpenVPN, WireGuard | basse |

- **Classe d'usage :** un flux DNS ou NTP est **Infrastructure**. Sinon la catégorie décide. Un nom lu mais absent de la table donne **Web**, en TLS comme en QUIC. Un flux sans rien d'identifiable est **Non classé**, sans méthode.
- **QUIC :** les clés du paquet Initial sont dérivées de l'identifiant de connexion que le client envoie en clair. Elles sont publiques par construction.
- **Exemple :** un flux TLS sans nom vers l'adresse qu'une réponse DNS a donnée pour un nom vidéo est classé Video, méthode `dns`, confiance moyenne.
- **Limites :** voir [7.4](#limites).
- **Référence 3GPP :** — (RFC 6066 pour le SNI TLS ; RFC 9000 et RFC 9001 pour QUIC ; RFC 8489 pour STUN ; RFC 1035 pour le DNS).

*Source : `TrafficFlowAggregator::observe_with` et `finish` (`oiran-decode/src/n6_traffic.rs`) ; `initial_client_hello` (`oiran-decode/src/quic.rs`) ; `AppClass::of` (`apps/api/src/procedure_kpis.rs`).*

## 7.2 Table des catégories

Un nom est reconnu s'il est égal à un suffixe de la table, ou s'il finit par « . » suivi de ce suffixe. Le suffixe le plus long l'emporte. La comparaison ignore la casse.

| Catégorie | Classe | Applications (suffixes) |
|---|---|---|
| Video | Video | YouTube (youtube.com, googlevideo.com, ytimg.com), Netflix (netflix.com, nflxvideo.net), Twitch, Dailymotion, Vimeo |
| Social | Social | Facebook (facebook.com, fbcdn.net), Instagram (instagram.com, cdninstagram.com), TikTok (tiktok.com, tiktokcdn.com), X (twitter.com, x.com, twimg.com), Snapchat, LinkedIn |
| Messaging | Messaging | WhatsApp (whatsapp.net, whatsapp.com), Telegram, Signal, Messenger |
| Web | Web | Google (google.com), Bing, Wikipedia, DuckDuckGo |
| System | Infrastructure | Apple (apple.com), iCloud (icloud.com), Microsoft (microsoft.com), Android, Google (gstatic.com, googleapis.com) |
| Gaming | Gaming | Steam (steampowered.com), Epic Games, Xbox, PlayStation |
| VoiceVideo | Voix et visio OTT | Zoom (zoom.us, zoom.com), Teams (teams.microsoft.com, teams.live.com), Meet (meet.google.com), FaceTime (facetime.apple.com), Webex |
| Download | Téléchargement et cloud | Windows Update (windowsupdate.com), App Store (mzstatic.com), Apple Update (swcdn.apple.com), Google Play (play.googleapis.com), Google (dl.google.com), Dropbox, Google Drive (drive.google.com), OneDrive (onedrive.live.com), iCloud (icloud-content.com), Steam (steamcontent.com) |

La table est versionnée (version 2) : chaque modification change sa version.

*Source : `APP_TABLE` et `classify_name` (`oiran-decode/src/n6_traffic.rs`) ; `APP_CATEGORY_TABLE_VERSION`.*

## 7.3 KPI APP

| KPI | Classe | État |
|---|---|---|
| [APP-001](kpi.md#app-video-streaming) | Video | calculé |
| [APP-002](kpi.md#app-ott-voice-video) | Voix et visio OTT | calculé |
| [APP-003](kpi.md#app-messaging) | Messaging | calculé |
| [APP-004](kpi.md#app-social) | Social | calculé |
| [APP-005](kpi.md#app-web) | Web | calculé |
| [APP-006](kpi.md#app-download-cloud) | Téléchargement et cloud | calculé |
| [APP-007](kpi.md#app-gaming) | Gaming | calculé |
| [APP-008](kpi.md#app-vpn) | VPN et tunnel | calculé |
| [APP-009](kpi.md#app-infra) | Infrastructure | calculé |
| [APP-010](kpi.md#app-unclassified) | Non classé | calculé |

- **Définition :** pour chaque classe, les octets des flux (montants et descendants), le nombre de flux, le nombre de sessions et le débit moyen.
- **Calcul :** débit moyen = somme des octets × 8 / somme des durées actives, en Mbit/s. Un flux d'un seul instant est exclu du débit.
- **Exemple :** 4 flux vidéo de 22 828 octets au total sur 0,44 s actives donnent 0,415 Mbit/s.
- **Limites :** seuls les flux N6 rattachés à une session sont comptés ; voir [7.4](#limites).
- **Référence 3GPP :** —

*Source : `AppClass` (`procedure_kpis.rs:278`) ; `kpi_series.rs` (`VolumeKpi::App`).*

<a id="limites"></a>
## 7.4 Limites

| Limite | Effet |
|---|---|
| Trafic de N3 | seule une capture N6 produit des flux ; le trafic des tunnels N3 n'est pas encore regroupé. |
| QUIC | seul le premier paquet Initial est lu ; un ClientHello sur plusieurs paquets laisse le flux sans nom. L'étiquette d'authentification n'est pas vérifiée. |
| ESP | les flux IPsec (protocole IP 50) ne sont pas suivis : seuls TCP et UDP le sont. |
| Ports seuls | IKE, OpenVPN, 3478 et WireGuard par port ont une confiance basse : un autre service sur ce port serait mal classé. |
| Adresses apprises par DNS | gardées pour la durée de la capture, en nombre borné ; une adresse partagée par plusieurs services prend la catégorie du nom résolu. |
| Rattachement | un flux N6 n'est compté que s'il est rattaché à une session par l'adresse UE vue dans le PFCP. |

Ces limites sont aussi listées au chapitre [10. Limites connues](limites.md#trafic).

# 7. Classification du trafic

> Comment un flux de données d'un UE est rangé dans une catégorie d'usage.
> La catégorie vient du nom du serveur, de la requête DNS ou du port.
> Elle alimente les KPI APP-001 à APP-010.

## 7.1 Classification d'un flux

- **Définition :** chaque flux N6 reçoit une classe d'usage : vidéo, messagerie, réseau social, web, jeux, infrastructure ou non classé.
- **Calcul :** dans cet ordre.
  1. Un flux DNS (port 53) ou NTP (port 123) est **Infrastructure**.
  2. Sinon, la catégorie lue dans le nom du serveur (SNI TLS) ou dans la requête DNS du flux décide.
  3. Un nom lu mais absent de la table donne **Web** ; le HTTP en clair (TCP 80 et 8080) aussi.
  4. Le reste, par exemple du TLS ou du QUIC sans nom lisible, est **Non classé**.
- **Exemple :** une connexion TLS dont le nom finit par `googlevideo.com` est classée Video.
- **Limites :** voir [7.4](#limites).
- **Référence 3GPP :** — (RFC 6066 pour le SNI TLS ; RFC 1035 pour le DNS).

*Source : `sni_app_category` (`oiran-decode/src/n6_traffic.rs:120`) ; `dns_query_app_category` (`oiran-decode/src/n6_traffic.rs:169`) ; `traffic_category_of` (`oiran-decode/src/n6_traffic.rs:104`) ; `AppClass::of` (`procedure_kpis.rs:278`).*

## 7.2 Table des catégories

Un nom est reconnu s'il est égal à un suffixe de la table ou s'il finit par « . » suivi de ce suffixe. La comparaison ignore la casse. Aucun nom n'est publié : seule la catégorie l'est.

| Catégorie | Suffixes |
|---|---|
| Video | youtube.com, googlevideo.com, ytimg.com, netflix.com, nflxvideo.net, twitch.tv, dailymotion.com, vimeo.com |
| Social | facebook.com, fbcdn.net, instagram.com, cdninstagram.com, tiktok.com, tiktokcdn.com, twitter.com, x.com, twimg.com, snapchat.com, linkedin.com |
| Messaging | whatsapp.net, whatsapp.com, telegram.org, signal.org, messenger.com |
| Web | google.com, bing.com, wikipedia.org, duckduckgo.com |
| System (classe Infrastructure) | apple.com, icloud.com, mzstatic.com, microsoft.com, windowsupdate.com, android.com, gstatic.com, googleapis.com |
| Gaming | steampowered.com, epicgames.com, xboxlive.com, playstation.net |

La table est versionnée : chaque modification change sa version.

*Source : `APP_CATEGORY_SUFFIXES` (`oiran-decode/src/n6_traffic.rs:38`) ; `APP_CATEGORY_TABLE_VERSION` (`oiran-decode/src/n6_traffic.rs:27`).*

## 7.3 KPI APP

| KPI | Classe | État |
|---|---|---|
| [APP-001](kpi.md#app-video-streaming) | Video | calculé |
| [APP-002](kpi.md#app-ott-voice-video) | Voix et visio OTT | non calculé |
| [APP-003](kpi.md#app-messaging) | Messaging | calculé |
| [APP-004](kpi.md#app-social) | Social | calculé |
| [APP-005](kpi.md#app-web) | Web | calculé |
| [APP-006](kpi.md#app-download-cloud) | Téléchargement et cloud | non calculé |
| [APP-007](kpi.md#app-gaming) | Gaming | calculé |
| [APP-008](kpi.md#app-vpn) | VPN et tunnel | non calculé |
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
| Voix et visio OTT, téléchargement, VPN | aucune catégorie dans la table : APP-002, APP-006 et APP-008 restent `null`. |
| Nom lu dans une requête DNS | le flux DNS reste Infrastructure ; la catégorie n'est pas reportée sur les flux suivants. |
| QUIC | le nom du serveur n'est pas lu : un flux QUIC est Non classé. |
| Rattachement | un flux N6 n'est compté que s'il est rattaché à une session par l'adresse UE vue dans le PFCP. |

Ces limites sont aussi listées au chapitre [10. Limites connues](limites.md#trafic).

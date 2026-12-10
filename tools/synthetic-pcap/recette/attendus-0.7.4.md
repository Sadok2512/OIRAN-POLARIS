# Recette des données fictives : obtenu / attendu

Générateur 0.7.4 · 18 scénarios. Les attendus sont recopiés des manifestes, sans recalcul. La colonne « Obtenu » se remplit depuis l'Analyzer, un dataset à la fois.

| Scénario | Technologie | Sessions attendues | Sessions obtenues |
|---|---|---|---|
| 4g-attach-ho-detach | LTE | 10 (Analyzer 2.66.6 et plus) ; 40 avant |  |
| 4g-attach-reject-after-service-request | LTE | — (non prédit) |  |
| 4g-attach-reject | LTE | — (non prédit) |  |
| 4g-create-session-crossed | LTE | — (non prédit) |  |
| 4g-detach | LTE | — (non prédit) |  |
| 4g-erab-setup-failure | LTE | — (non prédit) |  |
| 4g-x2-path-switch | LTE | 10 (Analyzer 2.66.6 et plus) ; 30 avant |  |
| 5g-deregistration | 5G_SA | 10 |  |
| 5g-failures | 5G_SA | 4 |  |
| 5g-handover-n2 | 5G_SA | 20 |  |
| 5g-ics-before-registration-reject | 5G_SA | 20 |  |
| 5g-pdu-release-second | 5G_SA | 20 |  |
| 5g-service-request | 5G_SA | 20 |  |
| 5g-timestamps-inverted | 5G_SA | 10 |  |
| ims-register-call | 5G_SA | 10 |  |
| n6-app-mix | 5G_SA | 10 |  |
| n6-tcp-impaired | 5G_SA | 10 |  |
| n6-traffic | 5G_SA | 10 |  |

## 4g-attach-ho-detach

Technologie : LTE · UE : 10 · graine : 1 · générateur 0.7.4

| Sessions | Attendu | Obtenu |
|---|---|---|
| nombre de sessions (`POST /datasets/synthetic`) | 10 (Analyzer 2.66.6 et plus) ; 40 avant |  |

| Procédure (générateur) | Occurrences attendues | Obtenu |
|---|---|---|
| `attach` | 10 |  |
| `default_bearer` | 10 |  |
| `detach` | 10 |  |
| `handover_s1` | 10 |  |
| `handover_x2` | 10 |  |

| Cause (domaine / type / valeur) | Occurrences attendues | Obtenu |
|---|---|---|
| S1AP / radioNetwork / handover-desirable-for-radio-reason | 20 |  |
| S1AP / radioNetwork / successful-handover | 10 |  |
| S1AP / nas / detach | 10 |  |

## 4g-attach-reject-after-service-request

Technologie : LTE · UE : 10 · graine : 1 · générateur 0.7.4

| Sessions | Attendu | Obtenu |
|---|---|---|
| nombre de sessions (`POST /datasets/synthetic`) | — (non prédit) |  |

| Procédure (générateur) | Occurrences attendues | Obtenu |
|---|---|---|
| `attach` | 20 |  |
| `attach_rejected` | 10 |  |
| `default_bearer` | 10 |  |
| `service_request_lte` | 10 |  |

Registre des procédures (`GET /sessions/<id>/procedures`, cumul du dataset) :

| Procédure (Analyzer) | Issue | Attendu | Valeur si la règle est fautive | Obtenu |
|---|---|---|---|---|
| `attach` | success | 10 | 10 |  |
| `attach` | failure | 10 | 0 |  |
| `attach` | pending | 0 | 10 |  |
| `service-request-lte` | success | 0 | 0 |  |
| `service-request-lte` | failure | 0 | 10 |  |
| `service-request-lte` | pending | 10 | 0 |  |

| Cause (domaine / type / valeur) | Occurrences attendues | Obtenu |
|---|---|---|
| EMM / cause / 7 | 10 |  |
| S1AP / nas / unspecified | 10 |  |

## 4g-attach-reject

Technologie : LTE · UE : 10 · graine : 1 · générateur 0.7.4

| Sessions | Attendu | Obtenu |
|---|---|---|
| nombre de sessions (`POST /datasets/synthetic`) | — (non prédit) |  |

| Procédure (générateur) | Occurrences attendues | Obtenu |
|---|---|---|
| `attach` | 10 |  |
| `attach_rejected` | 10 |  |

| Cause (domaine / type / valeur) | Occurrences attendues | Obtenu |
|---|---|---|
| EMM / cause / 7 | 5 |  |
| EMM / cause / 19 | 5 |  |
| ESM / cause / 27 | 5 |  |
| S1AP / nas / unspecified | 10 |  |

## 4g-create-session-crossed

Technologie : LTE · UE : 10 · graine : 1 · générateur 0.7.4

| Sessions | Attendu | Obtenu |
|---|---|---|
| nombre de sessions (`POST /datasets/synthetic`) | — (non prédit) |  |

| Procédure (générateur) | Occurrences attendues | Obtenu |
|---|---|---|
| `attach` | 10 |  |
| `create_session` | 30 |  |
| `default_bearer` | 20 |  |
| `erab_setup` | 10 |  |
| `pdn_connectivity_rejected` | 10 |  |

Registre des procédures (`GET /sessions/<id>/procedures`, cumul du dataset) :

| Procédure (Analyzer) | Issue | Attendu | Valeur si la règle est fautive | Obtenu |
|---|---|---|---|---|
| `create-session` | success | 20 | 20 |  |
| `create-session` | failure | 10 | 10 |  |
| `create-session` | pending | 0 | 0 |  |
| `erab-setup` | success | 10 | 10 |  |
| `erab-setup` | failure | 0 | 0 |  |
| `erab-setup` | pending | 0 | 0 |  |

| Cause (domaine / type / valeur) | Occurrences attendues | Obtenu |
|---|---|---|
| ESM / cause / 27 | 10 |  |

## 4g-detach

Technologie : LTE · UE : 10 · graine : 1 · générateur 0.7.4

| Sessions | Attendu | Obtenu |
|---|---|---|
| nombre de sessions (`POST /datasets/synthetic`) | — (non prédit) |  |

| Procédure (générateur) | Occurrences attendues | Obtenu |
|---|---|---|
| `attach` | 10 |  |
| `default_bearer` | 10 |  |
| `detach` | 10 |  |
| `detach_network` | 5 |  |
| `detach_ue_originating` | 5 |  |

Registre des procédures (`GET /sessions/<id>/procedures`, cumul du dataset) :

| Procédure (Analyzer) | Issue | Attendu | Valeur si la règle est fautive | Obtenu |
|---|---|---|---|---|
| `detach` | success | 10 | 10 |  |
| `detach` | failure | 0 | 0 |  |
| `detach` | pending | 0 | 0 |  |

| Cause (domaine / type / valeur) | Occurrences attendues | Obtenu |
|---|---|---|
| EMM / cause / 7 | 5 |  |
| S1AP / nas / detach | 10 |  |

## 4g-erab-setup-failure

Technologie : LTE · UE : 10 · graine : 1 · générateur 0.7.4

| Sessions | Attendu | Obtenu |
|---|---|---|
| nombre de sessions (`POST /datasets/synthetic`) | — (non prédit) |  |

| Procédure (générateur) | Occurrences attendues | Obtenu |
|---|---|---|
| `attach` | 10 |  |
| `default_bearer` | 10 |  |
| `erab_setup` | 20 |  |

Registre des procédures (`GET /sessions/<id>/procedures`, cumul du dataset) :

| Procédure (Analyzer) | Issue | Attendu | Valeur si la règle est fautive | Obtenu |
|---|---|---|---|---|
| `erab-setup` | success | 10 | 20 |  |
| `erab-setup` | failure | 10 | 0 |  |
| `erab-setup` | pending | 0 | 0 |  |

| Cause (domaine / type / valeur) | Occurrences attendues | Obtenu |
|---|---|---|
| S1AP / radioNetwork / radio-resources-not-available | 20 |  |

## 4g-x2-path-switch

Technologie : LTE · UE : 10 · graine : 1 · générateur 0.7.4

| Sessions | Attendu | Obtenu |
|---|---|---|
| nombre de sessions (`POST /datasets/synthetic`) | 10 (Analyzer 2.66.6 et plus) ; 30 avant |  |

| Procédure (générateur) | Occurrences attendues | Obtenu |
|---|---|---|
| `attach` | 10 |  |
| `default_bearer` | 10 |  |
| `handover_x2` | 20 |  |
| `handover_x2_failed` | 10 |  |

Registre des procédures (`GET /sessions/<id>/procedures`, cumul du dataset) :

| Procédure (Analyzer) | Issue | Attendu | Valeur si la règle est fautive | Obtenu |
|---|---|---|---|---|
| `handover-lte` | success | 10 | 0 |  |
| `handover-lte` | failure | 10 | 0 |  |
| `handover-lte` | pending | 0 | 0 |  |

| Cause (domaine / type / valeur) | Occurrences attendues | Obtenu |
|---|---|---|
| S1AP / radioNetwork / ho-target-not-allowed | 10 |  |

## 5g-deregistration

Technologie : 5G_SA · UE : 10 · graine : 1 · générateur 0.7.4

| Sessions | Attendu | Obtenu |
|---|---|---|
| nombre de sessions (`POST /datasets/synthetic`) | 10 |  |

| Procédure (générateur) | Occurrences attendues | Obtenu |
|---|---|---|
| `deregistration` | 10 |  |
| `deregistration_network` | 5 |  |
| `deregistration_ue_originating` | 5 |  |
| `pdu_session_establishment` | 10 |  |
| `registration` | 10 |  |

Registre des procédures (`GET /sessions/<id>/procedures`, cumul du dataset) :

| Procédure (Analyzer) | Issue | Attendu | Valeur si la règle est fautive | Obtenu |
|---|---|---|---|---|
| `deregistration` | success | 10 | 10 |  |
| `deregistration` | failure | 0 | 0 |  |
| `deregistration` | pending | 0 | 0 |  |

| Cause (domaine / type / valeur) | Occurrences attendues | Obtenu |
|---|---|---|
| NGAP / nas / deregister | 10 |  |
| 5GMM / cause / 10 | 5 |  |

## 5g-failures

Technologie : 5G_SA · UE : 10 · graine : 1 · générateur 0.7.4

| Sessions | Attendu | Obtenu |
|---|---|---|
| nombre de sessions (`POST /datasets/synthetic`) | 4 |  |

| Procédure (générateur) | Occurrences attendues | Obtenu |
|---|---|---|
| `pdu_session_establishment` | 4 |  |
| `pdu_session_rejected` | 4 |  |
| `registration` | 10 |  |
| `registration_rejected` | 6 |  |

| Cause (domaine / type / valeur) | Occurrences attendues | Obtenu |
|---|---|---|
| 5GSM / cause / 27 | 4 |  |
| 5GMM / cause / 62 | 3 |  |
| 5GMM / cause / 7 | 3 |  |
| NGAP / nas / unspecified | 6 |  |

## 5g-handover-n2

Technologie : 5G_SA · UE : 10 · graine : 1 · générateur 0.7.4

| Sessions | Attendu | Obtenu |
|---|---|---|
| nombre de sessions (`POST /datasets/synthetic`) | 20 |  |

| Procédure (générateur) | Occurrences attendues | Obtenu |
|---|---|---|
| `handover_n2` | 10 |  |
| `pdu_session_establishment` | 10 |  |
| `registration` | 10 |  |

| Cause (domaine / type / valeur) | Occurrences attendues | Obtenu |
|---|---|---|
| NGAP / radioNetwork / handover-desirable-for-radio-reason | 20 |  |
| NGAP / radioNetwork / successful-handover | 10 |  |

## 5g-ics-before-registration-reject

Technologie : 5G_SA · UE : 10 · graine : 1 · générateur 0.7.4

| Sessions | Attendu | Obtenu |
|---|---|---|
| nombre de sessions (`POST /datasets/synthetic`) | 20 |  |

| Procédure (générateur) | Occurrences attendues | Obtenu |
|---|---|---|
| `pdu_session_establishment` | 10 |  |
| `registration` | 20 |  |
| `registration_rejected` | 10 |  |
| `ue_context_release` | 20 |  |

Registre des procédures (`GET /sessions/<id>/procedures`, cumul du dataset) :

| Procédure (Analyzer) | Issue | Attendu | Valeur si la règle est fautive | Obtenu |
|---|---|---|---|---|
| `ics-5g` | success | 20 | 20 |  |
| `ics-5g` | failure | 0 | 0 |  |
| `ics-5g` | pending | 0 | 0 |  |
| `registration-initial` | success | 10 | 10 |  |
| `registration-initial` | failure | 0 | 0 |  |
| `registration-initial` | pending | 0 | 0 |  |
| `registration-other` | success | 0 | 10 |  |
| `registration-other` | failure | 10 | 0 |  |
| `registration-other` | pending | 0 | 0 |  |

| Cause (domaine / type / valeur) | Occurrences attendues | Obtenu |
|---|---|---|
| NGAP / radioNetwork / user-inactivity | 20 |  |
| NGAP / nas / deregister | 10 |  |
| 5GMM / cause / 10 | 10 |  |

## 5g-pdu-release-second

Technologie : 5G_SA · UE : 10 · graine : 1 · générateur 0.7.4

| Sessions | Attendu | Obtenu |
|---|---|---|
| nombre de sessions (`POST /datasets/synthetic`) | 20 |  |

| Procédure (générateur) | Occurrences attendues | Obtenu |
|---|---|---|
| `pdu_session_establishment` | 20 |  |
| `pdu_session_release` | 10 |  |
| `registration` | 10 |  |
| `ue_context_release` | 10 |  |

Registre des procédures (`GET /sessions/<id>/procedures`, cumul du dataset) :

| Procédure (Analyzer) | Issue | Attendu | Valeur si la règle est fautive | Obtenu |
|---|---|---|---|---|
| `pdu-session` | success | 20 | 20 |  |
| `pdu-session` | failure | 0 | 0 |  |
| `pdu-session` | pending | 0 | 0 |  |

| Cause (domaine / type / valeur) | Occurrences attendues | Obtenu |
|---|---|---|
| NGAP / radioNetwork / user-inactivity | 20 |  |
| NGAP / nas / normal-release | 10 |  |
| 5GSM / cause / 36 | 10 |  |

## 5g-service-request

Technologie : 5G_SA · UE : 10 · graine : 1 · générateur 0.7.4

| Sessions | Attendu | Obtenu |
|---|---|---|
| nombre de sessions (`POST /datasets/synthetic`) | 20 |  |

| Procédure (générateur) | Occurrences attendues | Obtenu |
|---|---|---|
| `pdu_session_establishment` | 10 |  |
| `registration` | 10 |  |
| `service_request` | 10 |  |
| `ue_context_release` | 10 |  |

| Cause (domaine / type / valeur) | Occurrences attendues | Obtenu |
|---|---|---|
| NGAP / radioNetwork / user-inactivity | 20 |  |

## 5g-timestamps-inverted

Technologie : 5G_SA · UE : 10 · graine : 1 · générateur 0.7.4

| Sessions | Attendu | Obtenu |
|---|---|---|
| nombre de sessions (`POST /datasets/synthetic`) | 10 |  |

| Procédure (générateur) | Occurrences attendues | Obtenu |
|---|---|---|
| `pdu_session_establishment` | 10 |  |
| `registration` | 10 |  |

Registre des procédures (`GET /sessions/<id>/procedures`, cumul du dataset) :

| Procédure (Analyzer) | Issue | Attendu | Valeur si la règle est fautive | Obtenu |
|---|---|---|---|---|
| `pdu-session` | success | 10 | 10 |  |
| `pdu-session` | failure | 0 | 0 |  |
| `pdu-session` | pending | 0 | 0 |  |
| `registration-initial` | success | 10 | 0 |  |
| `registration-initial` | failure | 0 | 0 |  |
| `registration-initial` | pending | 0 | 10 |  |

## ims-register-call

Technologie : 5G_SA · UE : 10 · graine : 1 · générateur 0.7.4

| Sessions | Attendu | Obtenu |
|---|---|---|
| nombre de sessions (`POST /datasets/synthetic`) | 10 |  |

| Procédure (générateur) | Occurrences attendues | Obtenu |
|---|---|---|
| `ims_call` | 5 |  |
| `ims_registration` | 10 |  |
| `pdu_session_establishment` | 10 |  |
| `registration` | 10 |  |

## n6-app-mix

Technologie : 5G_SA · UE : 10 · graine : 1 · générateur 0.7.4

| Sessions | Attendu | Obtenu |
|---|---|---|
| nombre de sessions (`POST /datasets/synthetic`) | 10 |  |

| Procédure (générateur) | Occurrences attendues | Obtenu |
|---|---|---|
| `n6_flows` | 180 |  |
| `pdu_session_establishment` | 10 |  |
| `registration` | 10 |  |

KPI APP (`GET /kpi/series?kpi=<code>`) :

| KPI | Classe | Octets attendus | Flux | Sessions | Débit (Mbit/s) | Obtenu |
|---|---|---|---|---|---|---|
| APP-001 | Video | 57070 | 10 | 10 | 0.415055 |  |
| APP-002 | Voix et visio OTT | `null` | — | — | — |  |
| APP-003 | Messaging | 57040 | 10 | 10 | 0.414836 |  |
| APP-004 | Social | 57050 | 10 | 10 | 0.414909 |  |
| APP-005 | Web | 138030 | 30 | 10 | 0.36808 |  |
| APP-006 | Téléchargement et cloud | `null` | — | — | — |  |
| APP-007 | Gaming | 57080 | 10 | 10 | 0.415127 |  |
| APP-008 | VPN et tunnel | `null` | — | — | — |  |
| APP-009 | Infrastructure | 60040 | 30 | 10 | 0.369477 |  |
| APP-010 | Non classé | 194660 | 70 | 10 | 0.296625 |  |

## n6-tcp-impaired

Technologie : 5G_SA · UE : 10 · graine : 1 · générateur 0.7.4

| Sessions | Attendu | Obtenu |
|---|---|---|
| nombre de sessions (`POST /datasets/synthetic`) | 10 |  |

| Procédure (générateur) | Occurrences attendues | Obtenu |
|---|---|---|
| `pdu_session_establishment` | 10 |  |
| `registration` | 10 |  |
| `tcp_flows` | 70 |  |

KPI de transport (`GET /kpi/series?kpi=<code>`, dataset entier) :

| KPI | Libellé | Attendu | Détail | Obtenu |
|---|---|---|---|---|
| TRP-002 | Délai SYN → SYN-ACK | 40 ms | count=50, sum_ms=2000 |  |
| TRP-003 | Délai SYN-ACK → ACK | 25 ms | count=50, sum_ms=1250 |  |
| TRP-004 | Taux de retransmission | 0.085714 ratio | denominator=350, numerator=30 |  |
| TRP-005 | Taux de segments hors ordre | 0.028571 ratio | denominator=350, numerator=10 |  |
| TRP-006 | Fenêtres nulles par flux | 0.285714 ratio | tcp_flows=70, zero_window_segments=20 |  |
| TRP-007 | Taux de RST | 0.285714 ratio | denominator=70, numerator=20 |  |
| TRP-008 | Taux d'ouverture réussie | 0.714286 ratio | denominator=70, numerator=50 |  |

## n6-traffic

Technologie : 5G_SA · UE : 10 · graine : 1 · générateur 0.7.4

| Sessions | Attendu | Obtenu |
|---|---|---|
| nombre de sessions (`POST /datasets/synthetic`) | 10 |  |

| Procédure (générateur) | Occurrences attendues | Obtenu |
|---|---|---|
| `pdu_session_establishment` | 10 |  |
| `registration` | 10 |  |


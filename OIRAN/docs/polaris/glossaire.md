# Glossaire

| Terme | Définition |
|---|---|
| **Event** | Un message décodé, avec son interface, son protocole, son nom, son arbre d'IE et sa référence de paquet (capture et numéro de paquet). |
| **Session** | Un couple (contexte UE, PDU Session ID) en 5G, ou une session LTE. C'est une ligne de la liste des sessions. |
| **Contexte UE** | L'ensemble des events d'un UE sur une association SCTP, identifié par ses identifiants RAN et AMF (NGAP) ou eNB et MME (S1AP). |
| **Procédure** | Une tentative du registre des procédures (Registration, PDU Session, Attach, Handover…), avec son issue. Voir [Procédures](procedures.md). |
| **Groupe de procédures** | Libellé grossier tiré du nom d'un message (« UE Registration and Context », « PDU Session Resource Setup »…). Il sert à l'affichage du call flow, pas aux KPI. |
| **Issue** | Le résultat d'une tentative : succès, échec, en attente ou exclue. Les deux dernières sont hors dénominateur. |
| **Cause** | Une cause décodée (NGAP, S1AP, 5GMM, 5GSM, EMM, ESM, GTPv2, SIP), en `domaine:valeur`, classée en échec ou en fin normale. |
| **Génération** | L'état publié et servi d'un cycle de publication : index des filtres, lignes de session et catalogue. |
| **Préchauffage** | La préparation d'une génération sous le verrou mémoire, avant qu'elle soit servie. |
| **Fenêtre froide** | La période qui suit un redémarrage, avant le premier préchauffage d'une publication. Les routes qui reconstruiraient des index hors verrou y sont limitées. |
| **Pseudonyme** | La forme non réversible d'une identité d'abonné (`psn-…`). Le clair n'est lu que dans le coffre. |
| **Dataset** | Un ensemble publié de sessions : HISTORICAL, CAPTURED_LIVE, EVIDENCE, DERIVED, RECOVERED, ou SYNTHETIC pour un dataset fictif. |
| **Données fictives** | Des datasets `SYNTH-*` produits par le générateur, marqués `synthetic: true` et exclus par défaut. Voir [Données fictives](donnees-fictives.md). |
| **ULI** | User Location Information : la cellule (NCI) et le TAC portés par la signalisation. |
| **KPI** | Un indicateur du catalogue POLARIS, avec sa formule et son état de calcul. Voir [KPI](kpi.md). |
| **RFC 5737** | Les plages d'adresses réservées à la documentation (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), seules autorisées dans les données fictives. |

Adresse de test : 10.99.0.1

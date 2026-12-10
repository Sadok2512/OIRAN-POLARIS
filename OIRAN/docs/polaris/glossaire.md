# 11. Glossaire

> Les termes employés dans cette documentation, par ordre alphabétique.
> Chaque terme renvoie au chapitre qui le détaille.

## 11.1 Termes

| Terme | Définition |
|---|---|
| **Cause** | Une cause décodée (NGAP, S1AP, 5GMM, 5GSM, EMM, ESM, GTPv2, SIP), en `domaine:valeur`, classée en échec ou en fin normale. Voir [4.4](criteres-requete.md#cause). |
| **Classification** | La catégorie d'usage d'un flux de données (vidéo, messagerie, web…). Voir [7](classification.md). |
| **Contexte UE** | Les events d'un UE sur une association, repérés par ses identifiants NGAP ou S1AP. |
| **Dataset** | Un ensemble publié de sessions : HISTORICAL, CAPTURED_LIVE, EVIDENCE, DERIVED, RECOVERED ou SYNTHETIC. |
| **Données fictives** | Des datasets `SYNTH-*` inventés, marqués et exclus par défaut. Voir [9](donnees-fictives.md). |
| **Event** | Un message décodé : interface, protocole, nom, paramètres et paquet d'origine. |
| **Flux N6** | Le trafic de données d'un UE vers un serveur, regroupé par adresses et ports. Voir [7](classification.md). |
| **Génération** | L'état publié d'un cycle : index des filtres, lignes de session et catalogue. |
| **Groupe de procédures** | Un libellé tiré du nom d'un message, utilisé pour l'affichage du call flow, pas pour les KPI. |
| **Issue** | Le résultat d'une tentative : succès, échec, en attente ou exclue. Les deux dernières sont hors dénominateur. |
| **KPI** | Un indicateur du catalogue, avec sa formule et son état de calcul. Voir [6](kpi.md). |
| **Préchauffage** | La préparation d'une génération avant qu'elle soit servie. |
| **Procédure** | Une tentative du registre : Registration, PDU Session, Attach, Handover… Voir [5](procedures.md). |
| **Pseudonyme** | La forme non réversible d'une identité d'abonné (`psn-…`). |
| **RFC 5737** | Les plages d'adresses de documentation, seules autorisées dans les données fictives. |
| **Session** | Un couple (contexte UE, session PDU) en 5G, ou une session LTE : une ligne de la liste. Voir [3](colonnes-sessions.md). |
| **SNI** | Le nom du serveur annoncé au début d'une connexion TLS ou QUIC ; il sert à classer un flux. |
| **ULI** | User Location Information : la cellule et la zone de suivi portées par la signalisation. |

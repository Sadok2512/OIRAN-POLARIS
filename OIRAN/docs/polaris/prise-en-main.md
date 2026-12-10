# 2. Prise en main de l'Analyzer

> Les gestes de base : trouver une session, lire son call flow, construire une requête et suivre un KPI.
> Chaque geste renvoie au chapitre qui le détaille.
> La dernière section liste les routes de l'API utiles pour automatiser.

## 2.1 Trouver une session

1. Ouvrir la liste des sessions. Chaque ligne est une session : un UE et une session PDU en 5G, ou une session LTE.
2. Choisir les colonnes dans le menu « Colonnes ». Leur sens est au chapitre [3. Sessions et colonnes](colonnes-sessions.md).
3. Filtrer une colonne depuis son en-tête, ou depuis une cellule avec « Appliquer comme filtre ».

Exemple : filtrer la colonne `release_cause_kind` sur `failure` montre les sessions terminées en échec.

## 2.2 Construire une requête

Le Query Builder combine plusieurs familles de critères. Entre familles, c'est un ET ; dans une famille, un OU.

| Famille de critères | Pour filtrer sur | Chapitre |
|---|---|---|
| Interface · Protocole · Message | un message, et en option l'un de ses paramètres | [4.6](criteres-requete.md#interface-protocole-message) |
| Procédure · Résultat · Cause | une procédure et son issue, un échec, une cause | [4.2](criteres-requete.md#procedure), [4.3](criteres-requete.md#resultat), [4.4](criteres-requete.md#cause) |
| Identité | un abonné ou un équipement (opérateur seulement) | [4.5](criteres-requete.md#identite) |

Exemple : Procédure « registration-initial », issue « en échec », et cause 5GMM #7 : les sessions dont la Registration initiale a été rejetée pour ce motif.

## 2.3 Lire une session

| Vue | Contenu |
|---|---|
| Call flow | les messages dans l'ordre, entre les nœuds du réseau |
| Événement | les paramètres décodés d'un message |
| Paquets | le paquet d'origine, à la demande |
| Procédures | les tentatives de la session, avec leur issue et leur durée (`GET /api/v1/sessions/<id>/procedures`) |

Les règles qui jugent une procédure sont au chapitre [5. Procédures](procedures.md).

## 2.4 Suivre un KPI

1. Ouvrir les tableaux de KPI, ou afficher un KPI depuis une requête avec « Afficher le KPI ».
2. Enregistrer une requête comme KPI avec « Enregistrer comme KPI ».
3. Lire la définition du KPI au chapitre [6. KPI](kpi.md).

Exemple : la requête « Procédure registration-initial » enregistrée comme KPI suit le nombre de Registrations initiales dans le temps.

## 2.5 Pendant une publication

Quand une nouvelle génération se prépare, la liste, le filtre et le catalogue restent servis par la génération précédente. Seules les vues qui relisent toutes les sessions (recherche dans le catalogue, colonnes protocolaires, détail d'un paquet) affichent « Publication en cours » et réessaient d'elles-mêmes. Il suffit d'attendre.

## 2.6 Aide

Le lien « ? » d'un écran ouvre le chapitre de cette documentation qui s'y rapporte. La page Documentation offre une recherche dans tous les chapitres.

## 2.7 Routes de l'API

| Route | Usage |
|---|---|
| `GET /api/v1/datasets` | les datasets publiés |
| `POST /api/v1/sessions/filter` | les sessions qui satisfont une requête |
| `GET /api/v1/sessions/catalog` | l'arbre des protocoles, messages et paramètres |
| `GET /api/v1/sessions/available_procedures` | les procédures vues, avec leurs comptes |
| `GET /api/v1/sessions/available_causes` | les causes vues, avec leurs comptes |
| `GET /api/v1/kpi/catalog` | le catalogue des KPI |
| `GET /api/v1/kpi/series?kpi=<code>` | la série d'un KPI |
| `GET /api/v1/docs` et `GET /api/v1/docs/<chapitre>` | cette documentation |

Exemple : `GET /api/v1/kpi/series?kpi=GLB_SESSION_SR` rend la série du taux de succès des sessions.

*Source : `apps/api/src/lib.rs` (`router`).*

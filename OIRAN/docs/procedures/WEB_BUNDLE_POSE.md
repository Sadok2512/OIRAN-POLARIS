# Pose d'un bundle web Analyzer — leçons de la pose 2.14.8

Ordre #13 7330456964 §1. Complète le mode p900 d'ANR2 (nouveau dossier de
release, nouveau drop-in, ancien bundle conservé comme retour arrière).

## 1. Modes de fichiers

Une archive extraite par root garde ses modes d'origine, parfois `0700`/`0600` :
le service `oiran-polaris-preview` ne lit alors pas le bundle (EACCES, premier
échec du 02/12, 7330421551). **Toujours**, sur le **seul** nouveau dossier :

```bash
tar --no-same-owner --no-same-permissions -xzf <artefact> -C <nouveau dossier>
find <nouveau dossier> -type d -exec chmod 0755 {} +
find <nouveau dossier> -type f -exec chmod 0644 {} +
namei -l <nouveau dossier>/analyzer/index.html     # lisible par le compte du service
```
Ne jamais toucher aux modes d'un dossier existant.

## 2. Base servie

Avant un rouge, **identifier le commit servi** par le nom et l'empreinte de
l'asset principal (`assets/index-*.js`), pas par `index.html` : le serveur
modifie la page (ajout de `/shared/operator-login.js`, 7330316353).

## 3. Gate navigateur

Ce que le gate attend doit être ce que la version **doit** afficher **au lab**.
Exemple : en mono-sonde, la carte des sondes 2.14.8 n'affiche **aucune** ligne
de worker. Une page qui fait une requête de plus (`/api/v1/health`) peut produire
une erreur réseau en console sans être cassée : la publier avec son URL et son
code avant de conclure.

# Première déclaration d'une sonde — procédure

Ordre #10 7322050182 §3. Document seul : **rien n'a été exécuté**. Règles lues
au code servi, Analyzer `1c0acb1` (2.26.2), et à Control `ed40c58` (0.39.9, à
poser). Registre des barrières : #10 7319528199.

**Amendée le 01/12** (ordres #10 7325988707 et 7326042179). Décisions de Sadok :
aucune seconde sonde pour l'instant (D1), on s'arrête à l'**étape A** ; D2, D5
et D6 acceptées ; **D3 refusée** : la lecture vTAP actuelle ne s'arrête pas.
L'étape A exige donc un binaire qui contient **P20** (`inherit_vtap`) et **P15**.

## 1. Ce qu'on déclare, et ce qu'on ne déclare pas

« Déclarer une sonde » touche **trois endroits indépendants** :

| Endroit | Effet | Lu |
|---|---|---|
| `polaris.toml` de l'Analyzer | un worker continu par sonde non locale qui a une `source_root` (ou un `out_dir` vTAP) | au démarrage seulement |
| registre de sondes de l'Analyzer (fichier, `POST /probes`) | seul contrôle de l'import LTE (`LTE_CAPTURE_PROBE_UNKNOWN`) | à chaque import |
| déclarations de sondes de Control | sondes portées par les campagnes, l'enveloppe et l'historique | Control |

Déclarer dans `polaris.toml` **n'inscrit pas** la sonde au registre, et
inversement : les deux listes sont à tenir égales à la main.

Une sonde est, pour l'Analyzer, **un répertoire local** de segments fermés
(`source_root`). L'acheminement des segments depuis une machine distante n'est
pas fourni et n'est pas couvert ici. Pas de sonde vTAP ni AF_XDP dans cette
première déclaration.

## 2. Pièges établis au code

1. **`/etc/polaris.toml` ne doit jamais être posé.** Sans variable
   `POLARIS_CONFIG`, sa seule présence l'active au **prochain démarrage, même
   accidentel**. Cette procédure pose le fichier **ailleurs**, où il est inerte,
   et l'active par un drop-in systemd qui fixe `POLARIS_CONFIG`. Une variable
   vers un fichier absent fait échouer le démarrage : c'est voulu.
2. **Un fichier invalide, ou un worker qui ne démarre pas, empêche TOUTE l'API
   de démarrer** (échec fermé, 2f-ii) : la sonde locale s'arrête aussi.
3. **La lecture vTAP actuelle s'arrête dès qu'un `polaris.toml` existe**, même
   avec la seule sonde locale. Sans fichier, le worker local lit
   `OIRAN_VTAP_OUT_DIRS`, ou `/var/lib/oiran/vtap` par défaut ; avec fichier,
   seulement l'`out_dir` déclaré de sa propre sonde. **P20** : la clé
   `inherit_vtap = true` de la sonde locale garde exactement la lecture d'avant
   (mêmes répertoires, toute sonde de manifeste). Refusée avec une sonde vTAP.
4. **L'identifiant de la sonde locale doit rester celui du registre**, sinon
   `PROBE_REGISTRY_LOCAL_ID_MISMATCH` et l'API ne démarre pas. Attendu :
   `oiran-vprobe-local-01`, à relire.
5. **Le retour arrière du binaire ne retire pas la déclaration.** `rollback.sh`
   de release laisserait le drop-in en place. Et un binaire **sans P20 ignore
   la clé sans erreur** : il accepterait le fichier et **arrêterait la lecture
   vTAP**. Tout retour de binaire commence donc par retirer le drop-in (§7).
6. **Le jeu de la sonde survit au retrait** : `dataset-continuous-<sonde>` reste
   sur disque et reste visible (recharge des captures continues). Le supprimer
   est un geste séparé, sur GO nominatif.
7. **Publications sérielles** : deux workers publient l'un après l'autre. Le
   délai de chacun s'allonge ; le plafond d'octets possédés est **par worker**,
   donc l'espace disque possible double.
8. **Inscrire une seconde sonde au registre change l'historique servi.** Les
   événements à valeur par défaut d'avant 30a (`oiran-vprobe-01`,
   `local-vprobe`) sont ramenés à la sonde du registre **tant qu'il en compte
   exactement une**. À la seconde, ils reprennent leur ancienne valeur, avec la
   provenance `legacy_default`. Lecture seulement : rien n'est réécrit sur
   disque, mais l'attribution affichée change sur toutes les routes.
9. **Le registre n'a pas de suppression** (`list`, `get`, `create`). Y revenir,
   c'est remettre le fichier d'avant, API arrêtée.
10. **Droits.** L'unité du dépôt tourne en root **sans capacités** : un fichier
    ou une `source_root` illisible par permissions arrête toute l'API.
    `PrivateTmp` : une `source_root` sous `/tmp` serait un autre répertoire.
    L'unité **réelle** peut différer (son `MemoryMax` diffère déjà) : à relever.
11. **Relance en boucle.** `Restart=on-failure`, toutes les 5 s : un fichier
    invalide relance l'API sans fin, sans jamais servir.
12. **Une inscription peut empêcher le redémarrage.** `POST /probes` accepte une
    sonde `host = localhost` **et** `mgmt_ip = 127.0.0.1`, valeurs naturelles
    pour une source locale ; au démarrage suivant, `check_local_id` la refuse
    (`PROBE_REGISTRY_LOCAL_ID_MISMATCH`) et l'API ne démarre pas. Fixer ces deux
    valeurs **avant**, différentes de ce couple. **P15** le refuse (409, même
    code) : fermé une fois P15 **servi**, pas avant.

## 3. Préconditions (toutes requises)

| # | Précondition | Preuve attendue | État au 01/12 |
|---|---|---|---|
| B2-a | Control 0.39.9 posé | rapport de pose | OUVERT |
| B2-b | interop M1b **avec** sonde : six critères de 7303556725 §3 | rapport, six PASS | OUVERT |
| B2-c | accord de Sadok (§8) | message de Sadok | OUVERT |
| B3 | aucune sonde vTAP dans le fichier | relecture du fichier | tenu par cette procédure |
| B4 | `polaris.toml` : propriétaire root, écriture root seul, répertoire compris | `stat` | à vérifier |
| P1 | vTAP, la lecture ne doit pas changer (D3 refusée) : répertoires lus, pcap publiés / en échec / absents, sondes des manifestes, agent actif ou non | comptes et classes, par empreinte (7326042179 §3) | variable absente, dernier fichier du 19/11 (7325690258) ; 36 manifestes, tous `lab-vtap`, agent inactif ; 36 pcap : 11 publiés, 1 en échec, **24 absents non expliqués, OUVERT** (7326080372, relevé demandé en 7326114907) |
| P2 | identifiant local du registre | lecture du registre, identifiant seul | conforme (7325690258), à relire |
| P3 | C8 : pic mémoire par publication, part récupérable | M3 d'ANR2 | OUVERT |
| P4 | C11 : trois cycles à ±20 % de 56 s | relevé ANR2 | tenu : 49,3, 47,6 et 52,7 s (7325690258) |
| P5 | place disque pour un second jeu | `df`, seuils de la politique de disque | 24,88 Go libres à 21:09Z (7325837878), plancher 20 : à relire |
| P6 | la source de la seconde sonde est choisie (§8, D1), **neuve ou bornée** : un historique ferait un premier cycle très long sous la garde mémoire unique, qui retarderait le local | chemin, nombre et octets de segments, clôtures `capture-rotation.jsonl` | OUVERT |
| P7 | `/etc/polaris.toml` **et** `POLARIS_CONFIG` absents | `test`, environnement du service | conforme (7325690258), à relire |
| P8 | unité **réelle** : compte, capacités, `PrivateTmp`, `ProtectHome`, `Restart` ; lecture du fichier et de la source par ce compte | `systemctl show`, en lecture | root sans capacités, pièges 10 et 11 confirmés (7325690258) ; accès au fichier **à relever** |
| P9 | événements à valeur par défaut historique (piège 8) | compte par jeu, sans valeur | 354 556 sur 383 985 dans le jeu servi (7325690258) ; sans effet en A |
| P10 | le binaire **servi** contient P15 et P20 | `git merge-base --is-ancestor` de leurs têtes sur le SHA servi, puis exécutable du processus | OUVERT |

Une précondition OUVERTE suffit à ne pas commencer.

## 4. Contenu minimal

Fichier à un chemin **inerte** (par exemple `/etc/oiran/probes/polaris.toml`,
B4), activé par un drop-in `Environment=POLARIS_CONFIG=…`.

Étape A, sonde locale seule :

```toml
[[probes]]
id     = "oiran-vprobe-local-01"   # identifiant du registre (P2)
local  = true
engine = "pcap_rotating"
inherit_vtap = true                # garde la lecture vTAP d'avant (P20, D3)
```

Étape B, le même fichier plus :

```toml
[[probes]]
id          = "<sonde-b>"          # 3 à 48 caractères (le registre refuse plus,
                                   # polaris.toml accepte 63), première lettre
                                   # minuscule, minuscules, chiffres, tirets ; pas
                                   # de « segment-… », pas de 6 chiffres de suite,
                                   # aucune identité d'abonné
engine      = "pcap_rotating"
source_root = "<répertoire absolu, existant>"
```

`inherit_vtap` reste en B. Une sonde vTAP dans le fichier le rend invalide, donc
empêche l'API de démarrer (piège 2).

`source_root` n'est pas sous `/tmp` et ne recoupe ni `OIRAN_CONTINUOUS_IMPORT_SOURCE`, ni la racine de
capture, ni une autre racine. Pas d'`[endpoints]` : hors de cette procédure.

## 5. Étapes

Quatre poses séparées, A, B, C et D, chacune avec son LAB_LOCK et son gate, dans
cet ordre. **A ne doit rien changer d'observable**, lecture vTAP comprise ; sinon
retour arrière, et B n'a pas lieu. Seule A est autorisée aujourd'hui (D1).

0. **Sur banc, hors service** : `m3d2_two_probe_bench.sh` (branche de banc,
   `9880a93`), phases C6 et C2C3C4C8, avec le binaire **servi**. Ce banc écrit
   **son propre** `polaris.toml` : il prouve le mode à deux sondes, pas le
   fichier de B. Le fichier de B se vérifie à part, en le faisant charger par le
   binaire servi dans un espace de banc où ses chemins existent. Le binaire y
   écrit une clé jetable : exécutant selon 7315879446 §2.
1. **Relevé d'avant** (§6).
2. **Étape A** : d'abord, charger **ce fichier** hors service par le binaire
   servi (exécutant selon 7315879446 §2). Puis poser le fichier local seul, le
   drop-in, redémarrer, gate A.
3. Attendre **deux publications** en A.
4. **Étape B** : fichier à deux sondes à un **autre** chemin, drop-in changé,
   redémarrer, gate B. Les deux fichiers restent lisibles côte à côte.
5. **Étape C, registre de l'Analyzer** (D8) : pose à part, après D5, copie du
   registre d'avant prise API arrêtée, gate C.
6. **Étape D, Control** : pose à part, après C. Control ne doit jamais envoyer
   une sonde que l'Analyzer ne connaît pas.

## 6. Vérifications

Relevé d'avant, puis après A et après B, en comptes et empreintes seulement :

Totaux globaux (`/events`, `/packets`, `/sessions`) et `/subscribers` : relevés
à chaque étape. Leur **hausse en B est attendue** et annoncée avant ; elle n'est
pas un écart de parité, qui se juge sur le jeu local.

| Contrôle | Après A | Après B |
|---|---|---|
| Parité des sessions du jeu local (procédure 7318226065, exclusions 7318547856) | 0 écart à événements inchangés | 0 écart à événements inchangés |
| Jobs continus actifs | 1 | 2 |
| Verrous de worker tenus par l'API | 1 | 2 |
| `CONTINUOUS_WORKER_LOCK_HELD` | 0 | 0 |
| `/health` `continuous_workers` | absent | les deux, et eux seuls |
| dumpcap, état de capture | 13, CAPTURING | 13, CAPTURING |
| vTAP : couples (fichier, code) en échec dans **une** publication (`CONTINUOUS_VTAP_INGESTION_FAILED`, `VTAP_PROBE_NOT_DECLARED`), et entrées de `failed_ingestions` | mêmes ensembles qu'avant, comparés par empreintes et comptes. Pas le nombre de lignes du journal : un échec connu s'y répète à chaque publication (`deduplicated`) | idem |
| vTAP : un pcap fermé **après** la bascule est publié | si l'agent en produit un ; sinon **non observé**, à écrire tel quel | idem |
| Sonde apposée aux nouveaux événements | locale | locale dans le jeu local, `<sonde-b>` dans le sien |
| Captures étrangères entre les deux jeux | — | 0 |
| Cycle de publication du local | ±20 % | relevé ; seuil : D4 |
| Pic mémoire, `oom`, `pending` | relevé | relevé, `pending` borné sur trois cycles |
| `session_id` communs aux deux jeux (C7) | — | compte publié, sans verdict |

**Gate C (registre)** : parité du jeu local **hors** `probe_id` et
`probe_id_provenance` ; les seuls événements dont ces champs changent sont ceux
comptés en P9, et leur nombre est **égal** ; registre : deux entrées ; API prête.
Un redémarrage n'est pas nécessaire à `POST /probes` : le gate se fait avant et
après un redémarrage, pour prouver la relecture. Avant l'inscription : la copie
du registre portant la nouvelle entrée est d'abord chargée **sur banc** par le
binaire servi (piège 12), puis seulement inscrite sur le service.

**Gate D (Control)** : « aucun changement observable en mono-sonde » pour les
campagnes sans seconde sonde ; un import d'une campagne à la seconde sonde n'est
pas refusé `LTE_CAPTURE_PROBE_UNKNOWN`.

**C7 n'est pas une erreur** : une même session vue par deux sondes donne deux
entrées `(jeu, session)`. Le compte dit seulement l'ampleur.

## 7. Retour arrière

**Critères, sans attendre d'arbitrage :** l'API n'est pas prête après un délai
fixé **avant** (66 s mesurées à vide en mono-sonde ; proposition : 180 s en A,
300 s en B), ou a redémarré seule une fois ; un écart de
parité à événements inchangés ; un événement apposé à la mauvaise sonde ; une
capture étrangère ; le job local non actif ou dumpcap ≠ 13 ; un arrêt par
mémoire ; `pending` qui croît sur trois cycles ; un refus vTAP nouveau ; en C, un champ qui change hors
de ceux prévus.

**Geste A et B**, à écrire et éprouver **avant** l'étape A : retirer ou remettre
le drop-in, `daemon-reload`, redémarrer, attendre CAPTURING, vérifier
l'environnement effectif, l'empreinte du fichier et l'exécutable servi. Le
binaire **ne change pas** : `rollback.sh` de release n'est pas le geste. S'il
faut **aussi** revenir à un binaire plus ancien, le drop-in se retire **avant**
(piège 5).

**Geste C** : arrêter l'API, remettre le fichier de registre d'avant (empreinte,
mode 0600), démarrer. Toute sonde inscrite entre-temps est perdue : le dire.

**Ordre de retour : de D vers l'étape en défaut, incluse.** Un défaut en D retire
D seul ; un défaut en B retire D, C, puis B. Jamais une étape plus basse en
laissant une plus haute : vérifier **ensemble** Control, registre et drop-in
avant de rendre le lab.

Après retour arrière : le jeu de la sonde B est **conservé** (piège 6), ses
routes sont relevées en comptes, et rien n'est supprimé.

**Irréversible :** les événements déjà publiés gardent leur sonde et leur jeu.

## 8. Ce que Sadok doit décider

| # | Décision | Proposition |
|---|---|---|
| D1 | **Quelle sonde, quelle source ?** | **décidé** : aucune pour l'instant, étape A seule |
| D2 | Accepter que l'API entière refuse de démarrer sur une sonde en échec | **accepté**, avec le geste du §7 éprouvé avant A |
| D3 | vTAP : arrêt de la lecture actuelle | **refusé** : `inherit_vtap` (P20) |
| D4 | Allongement de cycle accepté à deux sondes | à fixer après P3 et P4 |
| D5 | Durée d'observation en B avant Control | **accepté** : 24 h |
| D6 | Sort du jeu de la sonde B après un retour arrière | **accepté** : conservé |
| D7 | Bundle web 3c, qui montre les deux workers | avant B, sinon l'interface ne les montre pas |
| D8 | Inscrire la sonde au registre, donc changer l'attribution affichée des événements historiques (piège 8) | à décider sur P9 (92 % des événements du jeu servi) ; sans effet en A ; sans inscription, pas d'import LTE de cette sonde |

## 9. Non couvert, non prouvé

- Le mode à deux sondes n'est prouvé **que** par un banc synthétique d'une
  session ; jamais avec un trafic réel, ni pendant des heures.
- `inherit_vtap` n'est gardé que par des tests : aucune publication vTAP de bout
  en bout, et rien sur le service.
- L'acheminement et l'horloge d'une sonde distante.
- La sécurité du fichier au-delà de B4 : `source_root` autorise l'API à lire ce
  répertoire.
- `dataset-restore` et la réparation n'ont pas d'option de sonde, et restent
  interdites au lab (B1).

## 10. Étape A, prête à poser (ordre #13 7330456964)

**Rien n'est posé : B2-c (accord de Sadok) reste OUVERT.** Fichiers dans
`step-a/` :

| Fichier | Rôle | SHA-256 |
|---|---|---|
| `polaris.toml` | sonde locale seule, `inherit_vtap = true` ; posé à `/etc/oiran/probes/polaris.toml` | `6ad68f0bc5cb4bcb4ab47852d187967de84e6cad103a4f82dfee36e0cf86c30e` |
| `60-polaris-config.conf` | drop-in `Environment=POLARIS_CONFIG=…` ; posé à `/etc/systemd/system/oiran-api.service.d/` | `b38a55360998737f219de37c74785c8a9e478c820a353ae327aba94d07cce9fd` |
| `step-a.sh` | `releve` (lecture seule), `pose <sha> <sha>`, `retour` | — |

**Préconditions relues au code servi (`0c9a0a6`, 2.26.4)** : P15 (`1f66b72`) et
P20 (`d0e3d64`) y sont (`git merge-base --is-ancestor`) : **P10 tenue au dépôt**,
à confirmer par l'exécutable du processus (`releve`). Le fichier n'agit que sur
l'identité de sonde : ni les interfaces capturées, ni dumpcap n'en dépendent
(`polaris_config` n'est lu que pour `probe_identity` et les racines source).
**Effet de bord, déclaré** : avec un fichier, chaque publication **relit le
fichier d'état d'import** (`is_configured`, lecture de `failed_ingestions`) ;
coût à relever au gate (durée de cycle).

**`pose`** : empreintes ; `/etc/polaris.toml` absent ; `POLARIS_CONFIG` absent du
processus ; drop-in absent ; **un `polaris.toml` déjà présent à
`/etc/oiran/probes` n'est jamais remplacé** : d'une autre empreinte, ou pas un
fichier ordinaire, ARRÊT sans rien toucher ; de la bonne empreinte, laissé tel
quel (CLAUDE1 7345058520) ; état sain (CAPTURING, 13 dumpcap). Puis fichier et
drop-in (root, 0644 ; un répertoire **absent** est créé en 0755, un répertoire
**présent** garde son mode et son propriétaire, `oiran-api.service.d` en 750 au
lab, ANR2 7344573585), `daemon-reload`, redémarrage. **Écart =
retour automatique** : pas prêt en 180 s, `POLARIS_CONFIG` du processus différent
de `/etc/oiran/probes/polaris.toml`, exécutable changé, `continuous_workers`
présent dans `/health`, relance automatique (`NRestarts`). **Un échec de
l'installation du drop-in, de `daemon-reload` ou du redémarrage revient aussi
en arrière** : `set -e` n'y sort jamais sans retour (ANR2 7344085609).

**`retour`** : **ne supprime rien**. Il écarte **ce seul** drop-in, s'il a
l'empreinte de celui du dépôt, en le **déplaçant** vers
`60-polaris-config.conf.disabled-<horodatage UTC>`, destination libre vérifiée
avant et déplacement vérifié après ; systemd ne charge plus un nom sans `.conf`.
Puis `daemon-reload`, redémarrage, et les mêmes contrôles avec `POLARIS_CONFIG`
**absent**. Un drop-in d'une autre empreinte n'est pas touché : ARRÊT. Le
`polaris.toml` reste, inerte, et est listé. Un retour qui échoue, `systemctl`
compris : ARRÊT, rapport immédiat (code 3).

**Éprouvé sur banc, sans service** (Back100, `systemctl`, `curl`, `pgrep`,
`install` et `/proc` factices, `STEP_A_ROOT`) : pose saine → posée ; retour →
drop-in **écarté** (un fichier `.disabled-…`, aucun supprimé) ; pose avec service
non prêt, **service arrêté**, relance automatique, **échec de `daemon-reload`**
ou **échec du redémarrage** → **retour fait, code 2, drop-in écarté** ; retour
face à un drop-in d'une autre empreinte → **ARRÊT, code 3, fichier laissé** ; exécutable changé et
resté changé après le retour (autre geste que le nôtre) → **ARRÊT, code 3** ;
service sans processus avant la pose, empreinte fausse ou `/etc/polaris.toml`
présent → ARRÊT avant tout geste. Le retour compare à l'exécutable relevé
**avant la pose** (CLAUDE1 7330563598). **Non éprouvé** : le vrai
`systemd`, le vrai service, la durée réelle de démarrage.

**Gate A** : le tableau du §6, colonne « Après A », plus la parité du jeu local
(`gate-next.py` d'ANR2, même version d'Analyzer avant et après). Avant la pose :
**charger ce fichier hors service** par le binaire servi, dans un banc isolé
selon les conditions de CLAUDE1 (7329529178), `POLARIS_CONFIG` vers ce fichier.

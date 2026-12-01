# Première déclaration d'une sonde — procédure

Ordre #10 7322050182 §3. Document seul : **rien n'a été exécuté**. Règles lues
au code servi, Analyzer `1c0acb1` (2.26.2), et à Control `ed40c58` (0.39.9, à
poser). Registre des barrières : #10 7319528199.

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

1. **Le fichier suffit.** Sans variable `POLARIS_CONFIG`, la seule présence de
   `/etc/polaris.toml` l'active au **prochain démarrage, même accidentel**. Le
   poser, c'est déjà déclarer.
2. **Un fichier invalide, ou un worker qui ne démarre pas, empêche TOUTE l'API
   de démarrer** (échec fermé, 2f-ii) : la sonde locale s'arrête aussi.
3. **La lecture vTAP actuelle s'arrête dès qu'un `polaris.toml` existe**, même
   avec la seule sonde locale. Sans fichier, le worker local lit
   `OIRAN_VTAP_OUT_DIRS`, ou `/var/lib/oiran/vtap` par défaut ; avec fichier,
   seulement l'`out_dir` déclaré de sa propre sonde.
4. **L'identifiant de la sonde locale doit rester celui du registre**, sinon
   `PROBE_REGISTRY_LOCAL_ID_MISMATCH` et l'API ne démarre pas. Attendu :
   `oiran-vprobe-local-01`, à relire.
5. **Le retour arrière du binaire ne retire pas le fichier.** `rollback.sh`
   seul laisserait la déclaration en place.
6. **Le jeu de la sonde survit au retrait** : `dataset-continuous-<sonde>` reste
   sur disque et reste visible (recharge des captures continues). Le supprimer
   est un geste séparé, sur GO nominatif.
7. **Publications sérielles** : deux workers publient l'un après l'autre. Le
   délai de chacun s'allonge ; le plafond d'octets possédés est **par worker**,
   donc l'espace disque possible double.

## 3. Préconditions (toutes requises)

| # | Précondition | Preuve attendue | État au 01/12 |
|---|---|---|---|
| B2-a | Control 0.39.9 posé | rapport de pose | OUVERT |
| B2-b | interop M1b **avec** sonde : six critères de 7303556725 §3 | rapport, six PASS | OUVERT |
| B2-c | accord de Sadok (§8) | message de Sadok | OUVERT |
| B3 | aucune sonde vTAP dans le fichier | relecture du fichier | tenu par cette procédure |
| B4 | `polaris.toml` : propriétaire root, écriture root seul, répertoire compris | `stat` | à vérifier |
| P1 | vTAP : aucun pcap vTAP ingéré aujourd'hui, ou arrêt accepté par Sadok (piège 3) | environnement du service, contenu des répertoires, en comptes | **à relever** |
| P2 | identifiant local du registre | lecture du registre, identifiant seul | **à relever** |
| P3 | C8 : pic mémoire par publication, part récupérable | M3 d'ANR2 | OUVERT |
| P4 | C11 : trois cycles à ±20 % de 56 s | relevé ANR2 | OUVERT |
| P5 | place disque pour un second jeu | `df`, seuils de la politique de disque | à relever |
| P6 | la source de la seconde sonde est choisie (§8, D1) | chemin, droits de lecture du service, clôtures `capture-rotation.jsonl` | OUVERT |

Une précondition OUVERTE suffit à ne pas commencer.

## 4. Contenu minimal

Étape A, sonde locale seule :

```toml
[[probes]]
id     = "oiran-vprobe-local-01"   # identifiant du registre (P2)
local  = true
engine = "pcap_rotating"
```

Étape B, le même fichier plus :

```toml
[[probes]]
id          = "<sonde-b>"          # 3 à 63 caractères, minuscules, chiffres,
                                   # tirets ; pas de « segment-… », pas de 6
                                   # chiffres de suite, aucune identité d'abonné
engine      = "pcap_rotating"
source_root = "<répertoire absolu, existant>"
```

`source_root` ne recoupe ni `OIRAN_CONTINUOUS_IMPORT_SOURCE`, ni la racine de
capture, ni une autre racine. Pas d'`[endpoints]` : hors de cette procédure.

## 5. Étapes

Deux poses séparées, chacune avec son LAB_LOCK et son gate. **A avant B** : si A
change quoi que ce soit, B n'a pas lieu.

0. **Sur banc, hors service** : `m3d2_two_probe_bench.sh` (branche de banc,
   `9880a93`), phases C6 et C2C3C4C8, avec le binaire **servi**. Ce banc écrit
   **son propre** `polaris.toml` : il prouve le mode à deux sondes, pas le
   fichier de B. Le fichier de B se vérifie à part, en le faisant charger par le
   binaire servi dans un espace de banc où ses chemins existent. Le binaire y
   écrit une clé jetable : exécutant selon 7315879446 §2.
1. **Relevé d'avant** (§6).
2. **Étape A** : poser le fichier local seul, redémarrer, gate A.
3. Attendre **deux publications** en A.
4. **Étape B** : poser le fichier à deux sondes, redémarrer, gate B.
5. **Registre de l'Analyzer**, puis **Control**, dans cet ordre : Control ne doit
   jamais envoyer une sonde que l'Analyzer ne connaît pas. Chacun est un geste à
   part, après une journée en B.

## 6. Vérifications

Relevé d'avant, puis après A et après B, en comptes et empreintes seulement :

| Contrôle | Après A | Après B |
|---|---|---|
| Parité des sessions du jeu local (procédure 7318226065, exclusions 7318547856) | 0 écart à événements inchangés | 0 écart à événements inchangés |
| Jobs continus actifs | 1 | 2 |
| Verrous de worker tenus par l'API | 1 | 2 |
| `CONTINUOUS_WORKER_LOCK_HELD` | 0 | 0 |
| `/health` `continuous_workers` | absent | les deux, et eux seuls |
| dumpcap, état de capture | 13, CAPTURING | 13, CAPTURING |
| Sonde apposée aux nouveaux événements | locale | locale dans le jeu local, `<sonde-b>` dans le sien |
| Captures étrangères entre les deux jeux | — | 0 |
| Cycle de publication du local | ±20 % | relevé ; seuil : D4 |
| Pic mémoire, `oom`, `pending` | relevé | relevé, `pending` borné sur trois cycles |
| `session_id` communs aux deux jeux (C7) | — | compte publié, sans verdict |

**C7 n'est pas une erreur** : une même session vue par deux sondes donne deux
entrées `(jeu, session)`. Le compte dit seulement l'ampleur.

## 7. Retour arrière

**Critères, sans attendre d'arbitrage :** l'API ne démarre pas ; un écart de
parité à événements inchangés ; un événement apposé à la mauvaise sonde ; une
capture étrangère ; le job local non actif ou dumpcap ≠ 13 ; un arrêt par
mémoire ; `pending` qui croît sur trois cycles.

**Geste**, à écrire et éprouver **avant** l'étape A : remettre le fichier
d'avant (ou son absence), redémarrer, attendre CAPTURING, vérifier l'empreinte
du fichier et l'exécutable servi. Le binaire **ne change pas** dans cette
procédure : `rollback.sh` de release n'est pas le geste.

Après retour arrière : le jeu de la sonde B est **conservé** (piège 6), ses
routes sont relevées en comptes, et rien n'est supprimé.

**Irréversible :** les événements déjà publiés gardent leur sonde et leur jeu.

## 8. Ce que Sadok doit décider

| # | Décision | Proposition |
|---|---|---|
| D1 | **Quelle sonde, quelle source ?** Aucune seconde source n'existe au dossier | à nommer par Sadok ; sans elle, s'arrêter à l'étape A |
| D2 | Accepter que l'API entière refuse de démarrer sur une sonde en échec | oui, avec le geste du §7 éprouvé |
| D3 | vTAP : arrêt de la lecture actuelle si elle sert (P1) | décider après le relevé P1 |
| D4 | Allongement de cycle accepté à deux sondes | à fixer après P3 et P4 |
| D5 | Durée d'observation en B avant Control | 24 h |
| D6 | Sort du jeu de la sonde B après un retour arrière | conservé |
| D7 | Bundle web 3c, qui montre les deux workers | avant B, sinon l'interface ne les montre pas |

## 9. Non couvert, non prouvé

- Le mode à deux sondes n'est prouvé **que** par un banc synthétique d'une
  session ; jamais avec un trafic réel, ni pendant des heures.
- L'acheminement et l'horloge d'une sonde distante.
- La sécurité du fichier au-delà de B4 : `source_root` autorise l'API à lire ce
  répertoire.
- `dataset-restore` et la réparation n'ont pas d'option de sonde, et restent
  interdites au lab (B1).

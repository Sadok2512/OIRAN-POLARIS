# R1 — test d'une sonde distante au lab (runbook)

Cœur OIRAN-POLARIS #14 7674448383 et 7674692034, pour le binaire **2.67.61**. Exécuté par LAB1, mot pour mot,
sous LAB_LOCK, **après** la pose de 2.67.61 ordonnée par le cœur. Aucune
adresse ni clé dans ce fichier : chaque valeur propre au lab est une variable
posée à l'étape 0. Aucun geste Open5GS, gNB ou UE. Rien sous `/opt`, rien
dans les releases ni les rollbacks, aucun accès à `/var/lib/oiran/captures`.

## État du code, à connaître avant de commencer

- `oiran-probe` lit un **anneau de fichiers pcapng** dans `OIRAN_PROBE_SOURCE`,
  nommés `{plan}_{run}_{seq}_{horodatage}.pcapng` (`n2_…`, `n3_…`, `n4_…`),
  toutes les 5 s. Chaque fichier nouveau est décodé, pseudonymisé avec la clé
  du paquet d'enrôlement, mis au spool puis envoyé au central en HTTPS mTLS.
  Il n'écoute pas lui-même une interface : sa source est un répertoire.
- **Source de ce test : les trois pcapng du jeu de référence du dépôt**
  (`OIRAN/datasets/OIRAN_5G_PDU_SESSION_DATA_V1/{N2,N3,N4}.pcapng` : NGAP + NAS,
  PFCP, GTP-U), copiés sous des noms d'anneau. Aucun pcap n'est capturé.
  `tools/synthetic-pcap` (branche `tools/synthetic-pcap-0.7.19-handover-xnap`)
  pourrait servir de seconde source ; il n'est pas nécessaire ici.
- **Rétention du jeu (2.67.67-a, relevés LAB1 7814493672) :** quand
  `OIRAN_DATASET_RETENTION_DAYS` est posé pour `oiran-api`, chaque publication
  archive les captures dont le DERNIER PAQUET est plus vieux que la fenêtre.
  Les pcaps de ce test sont datés (24/10/2026 et 20/11/2026) : tels quels, le
  jeu de la sonde ne garde que l'event SBI horodaté 0 de chaque run, sans
  session. L'étape 4.4 les redate donc d'abord (`oiran-probe redate`, un appel
  par ensemble : un seul décalage, écarts conservés).
- **Import des sondes distantes (2.67.61) :** quand `OIRAN_INGEST_ROOT` est
  configuré, l'API parcourt cette racine au démarrage puis toutes les
  `OIRAN_REMOTE_PROBE_SCAN_SECONDS` (30 s par défaut). Pour chaque sonde du
  registre qui a un `status.json`, elle démarre son import : un jeu par sonde,
  publié par le chemin de publication continue. Le jeu de la sonde principale
  n'est pas touché.
- **Même UE vu par les deux sondes** (ici, le même jeu de référence que la
  sonde principale, avec la même clé de déploiement) : aucune session de bout
  en bout de plus. Chaque session e2e concernée devient une session **à deux
  sondes**, où chaque sonde apporte ses sessions partielles une seule fois
  (garde `a_remote_probe_enrolled_from_the_app_feeds_its_end_to_end_sessions_2_67_61`).

## 0. Variables et sauvegarde (LAB1)

```sh
# Valeurs du lab, jamais écrites dans le dépôt ni dans #14 :
BUILD=<arbre de 2.67.61 déjà compilé pour la pose>          # contient OIRAN/
API=<URL locale de l'API, schéma compris, sans / final>
TOKEN_FILE=<fichier du jeton Operator, lu, jamais affiché>
INGEST_LISTEN=<adresse de boucle locale>:<port libre non privilégié>
CENTRAL_NAME=central.oiran-r1.invalid                     # nom TLS, pas un nom à résoudre
PROBE=lab-r1-test
T=/var/lib/oiran-r1-test                                    # tout ce que ce test crée hors des StateDirectory
TOKEN=$(cat "$TOKEN_FILE")
CSRF=$(printf 'oiran-csrf-v1:%s' "$TOKEN" | sha256sum | cut -d' ' -f1)
REGISTRY=<valeur effective de OIRAN_PROBE_REGISTRY_PATH de l'API>

mkdir -p "$T/backup"
cp -p "$REGISTRY" "$T/backup/probe-registry.json"
sha256sum "$REGISTRY" > "$T/backup/probe-registry.json.sha256"
df -B1 / > "$T/backup/df-before.txt"
```

Attendu : la copie du registre et sa somme existent. Elles servent au retour
arrière (étape 5).

## 1. `oiran-ingest` en service

Binaires du test, copiés hors de `/opt` :

```sh
cd "$BUILD/OIRAN" && cargo build --offline --locked --release -j 2 -p oiran-ingest -p oiran-probe
mkdir -p "$T/bin"
install -m 0755 "$BUILD/target/release/oiran-ingest" "$BUILD/target/release/oiran-enroll" \
                "$BUILD/target/release/oiran-probe" "$T/bin/"
```

(Si la pose compile dans `--target-dir ../../target`, prendre ce même
répertoire cible.) Attendu : trois binaires dans `$T/bin`.

AC du déploiement de test, certificat du central, registre `issued.json`,
dans le répertoire privé que l'API utilisera pour enrôler (étape 2) :

```sh
"$T/bin/oiran-enroll" init --dir /var/lib/oiran/probe-enroll --central-name "$CENTRAL_NAME"
```

Attendu : une ligne JSON avec `ca` et `central_certificate`, et dans
`/var/lib/oiran/probe-enroll` (0700) : `ca.key`, `ca.pem`, `ca.json`,
`central.key`, `central.pem`, `issued.json` (`[]`). `ca.key` ne quitte jamais
ce répertoire.

Utilisateur dédié, configuration et unité :

```sh
useradd --system --no-create-home --shell /usr/sbin/nologin oiran-r1-ingest
install -d -m 0750 /etc/oiran
cat > /etc/oiran/r1-ingest.env <<EOF
OIRAN_INGEST_BIND=$INGEST_LISTEN
OIRAN_INGEST_ROOT=/var/lib/oiran-ingest/received
OIRAN_INGEST_CA=/var/lib/oiran-ingest/tls/ca.pem
OIRAN_INGEST_CERT=/var/lib/oiran-ingest/tls/central.pem
OIRAN_INGEST_KEY=/var/lib/oiran-ingest/tls/central.key
OIRAN_INGEST_MAX_SEGMENT_BYTES=67108864
EOF
chmod 0640 /etc/oiran/r1-ingest.env
install -d -m 0750 /var/lib/oiran-ingest/tls
install -m 0644 /var/lib/oiran/probe-enroll/ca.pem /var/lib/oiran/probe-enroll/central.pem /var/lib/oiran-ingest/tls/
install -m 0600 /var/lib/oiran/probe-enroll/central.key /var/lib/oiran-ingest/tls/
sed -e 's|^ExecStart=.*|ExecStart=/var/lib/oiran-r1-test/bin/oiran-ingest|' \
    -e 's|^User=.*|User=oiran-r1-ingest|' -e 's|^Group=.*|Group=oiran-r1-ingest|' \
    -e 's|^EnvironmentFile=.*|EnvironmentFile=/etc/oiran/r1-ingest.env|' \
    -e 's|^Description=.*|Description=OIRAN R1 lab test ingest (HTTPS mTLS)|' \
    -e 's|^UMask=.*|UMask=0027|' \
    "$BUILD/OIRAN/deployment/oiran-ingest.service" > /etc/systemd/system/oiran-r1-ingest.service
chown -R oiran-r1-ingest:oiran-r1-ingest /var/lib/oiran-ingest
systemctl daemon-reload
systemctl start oiran-r1-ingest.service
systemctl is-active oiran-r1-ingest.service
```

Attendu : `active`. L'unité reprend le modèle `deployment/oiran-ingest.service`
(StateDirectory `oiran-ingest`, `ProtectSystem=strict`, mTLS obligatoire) ;
seuls le binaire, l'utilisateur, le fichier d'environnement et le masque
changent.

**Lecture par l'API (2.67.66, cœur #16 7737165733).** `oiran-api` tourne en
`root` **sans aucune capacité** (`CapabilityBoundingSet=` vide dans
`deployment/oiran-api.service`) : il ne lit que ce que les modes lui ouvrent.
Le modèle d'ingest écrit en `UMask=0077` (fichiers 0600, répertoires 0700) :
l'API ne pourrait rien lire. D'où, pour le test seulement :

- l'ingest de test écrit en `UMask=0027` (ci-dessus) : fichiers 0640,
  répertoires 0750, groupe `oiran-r1-ingest` ; **aucune écriture** pour le
  groupe ;
- `oiran-api` reçoit le groupe `oiran-r1-ingest` en groupe supplémentaire
  (drop-in de l'étape 2). Ce n'est pas une capacité ; rien d'autre ne change
  dans son unité ;
- ni `chgrp` ni ACL : `StateDirectory` remet `oiran-r1-ingest:oiran-r1-ingest`
  et le mode 0750 sur `/var/lib/oiran-ingest` à chaque démarrage, ce qui
  déferait un `chgrp` du haut de l'arborescence, et `setfacl` n'est pas
  installé au lab ;
- fichiers déjà reçus sous l'ancien masque (relance sur une racine existante) :

```sh
chmod -R g+rX /var/lib/oiran-ingest/received
```

`tls/` reste 0750 et `central.key` 0600 : l'API ne lit pas la clé du central.
La vérification se fait après le redémarrage d'`oiran-api` (fin de l'étape 2).

## 2. Configuration d'`oiran-api` (drop-in, 0640)

```sh
install -d -m 0755 /etc/systemd/system/oiran-api.service.d
cat > /etc/systemd/system/oiran-api.service.d/r1-remote-probe.conf <<'EOF'
[Service]
Environment=OIRAN_PROBE_ENROLL_DIR=/var/lib/oiran/probe-enroll
Environment=OIRAN_INGEST_ROOT=/var/lib/oiran-ingest/received
ReadWritePaths=/var/lib/oiran/probe-enroll
SupplementaryGroups=oiran-r1-ingest
EOF
chmod 0640 /etc/systemd/system/oiran-api.service.d/r1-remote-probe.conf
systemctl daemon-reload
```

Le redémarrage d'`oiran-api` suit **la règle de bascule de la pose**
(`pending ≤ 5`, aucune publication en cours, `MemAvailable ≥ 8 Gio`) : ce
drop-in est posé avant la bascule de 2.67.61, ou appliqué par un
redémarrage sous les mêmes règles. Attendu après le démarrage :
`GET /health` sain, et `systemctl show oiran-api -p Environment` porte les deux
variables. Les deux chemins sont dans la liste autorisée de l'API
(`/var/lib/oiran`, `/var/lib/oiran-ingest`) ; sinon l'API refuse de démarrer.

**Vérification des droits de lecture** (après le redémarrage, et de nouveau
après le premier segment reçu à l'étape 4) :

```sh
PID=$(systemctl show -p MainPID --value oiran-api)
G=$(getent group oiran-r1-ingest | cut -d: -f3)
grep -E '^(Uid|Gid|Groups|CapEff)' /proc/$PID/status
namei -l /var/lib/oiran-ingest/received
F=$(find /var/lib/oiran-ingest/received -name 'seg-*.jsonl' | head -1)
[ -n "$F" ] && namei -l "$F"
setpriv --reuid=0 --regid=0 --groups="$G" --bounding-set=-all --inh-caps=-all --ambient-caps=-all \
  sh -c 'R=/var/lib/oiran-ingest/received
         find "$R" -type d ! \( -readable -executable \) -print 2>&1 | sed "s|^|TRAVERSAL KO |"
         find "$R" -type f ! -readable -print 2>&1 | sed "s|^|NON LISIBLE |"
         find "$R" -writable -print 2>&1 | sed "s|^|ECRIVABLE |"
         test -r /var/lib/oiran-ingest/tls/central.key && echo "CLE LISIBLE"
         echo fin'
```

Attendu : `Groups` contient `$G`, `CapEff` à 0 ; `namei` montre chaque
répertoire en `rwxr-x---` et le segment en `rw-r-----`, groupe
`oiran-r1-ingest` ; la commande `setpriv` (même identité que l'API, sans
capacité) n'affiche que `fin`. Toute ligne `NON LISIBLE`, `ECRIVABLE`,
`TRAVERSAL KO` ou `CLE LISIBLE` arrête le test.

## 3. Deuxième sonde, isolée

```sh
useradd --system --no-create-home --shell /usr/sbin/nologin oiran-r1-probe
install -d -m 0750 /var/lib/oiran-r1-probe /var/lib/oiran-r1-probe/ring
cat > /etc/oiran/r1-probe.env <<EOF
OIRAN_PROBE_ID=$PROBE
OIRAN_PROBE_SOURCE=/var/lib/oiran-r1-probe/ring
OIRAN_PROBE_SPOOL=/var/lib/oiran-r1-probe/spool
OIRAN_PROBE_KEY_FILE=/var/lib/oiran-r1-probe/root/var/lib/oiran-probe/enroll/deployment.key
OIRAN_PROBE_MAX_SEGMENT_BYTES=67108864
OIRAN_PROBE_SPOOL_MAX_BYTES=268435456
OIRAN_PROBE_CENTRAL=$INGEST_LISTEN
OIRAN_PROBE_CENTRAL_NAME=$CENTRAL_NAME
OIRAN_PROBE_CA=/var/lib/oiran-r1-probe/root/var/lib/oiran-probe/enroll/ca.pem
OIRAN_PROBE_CERT=/var/lib/oiran-r1-probe/root/var/lib/oiran-probe/enroll/probe.pem
OIRAN_PROBE_TLS_KEY=/var/lib/oiran-r1-probe/root/var/lib/oiran-probe/enroll/probe.key
EOF
chmod 0640 /etc/oiran/r1-probe.env
sed -e 's|/opt/oiran-probe/current/bin/oiran-probe|/var/lib/oiran-r1-test/bin/oiran-probe|g' \
    -e 's|^User=.*|User=oiran-r1-probe|' -e 's|^Group=.*|Group=oiran-r1-probe|' \
    -e 's|^EnvironmentFile=.*|EnvironmentFile=/etc/oiran/r1-probe.env|' \
    -e 's|^StateDirectory=.*|StateDirectory=oiran-r1-probe|' \
    -e 's|^ReadWritePaths=.*|ReadWritePaths=/var/lib/oiran-r1-probe|' \
    -e 's|^IPAddressDeny=any|IPAddressDeny=any\nIPAddressAllow=localhost|' \
    -e 's|^Description=.*|Description=OIRAN R1 lab test probe|' \
    "$BUILD/OIRAN/deployment/oiran-probe.service" > /etc/systemd/system/oiran-r1-probe.service
systemctl daemon-reload
```

La sonde de test a son utilisateur, son répertoire, son spool, son unité, et
le réseau limité à la boucle locale (`IPAddressAllow=localhost`). La clé de
pseudonyme est **celle du paquet d'enrôlement** (étape 4.3), donc celle du
déploiement. Elle n'est pas démarrée à cette étape.

## 4. Parcours de test

**4.1 Enregistrer la sonde.**

```sh
curl -sS -X POST "$API/api/v1/probes" -H "Authorization: Bearer $TOKEN" -H "x-csrf-token: $CSRF" \
  -H 'content-type: application/json' \
  -d "{\"probe_id\":\"$PROBE\",\"probe_type\":\"virtual\",\"name\":\"R1 lab test\",\"host\":\"lab-r1-test\",\"mgmt_ip\":\"<adresse de gestion de l'hôte>\",\"site\":\"lab\",\"interfaces\":[{\"interface\":\"ring\",\"role\":\"N2\",\"bpf_filter\":\"sctp\"}]}"
```

Attendu : 201. Un second appel répondrait 409 `PROBE_ALREADY_EXISTS`.
`interfaces` et `bpf_filter` sont obligatoires et non vides (validation du
registre) ; ils sont descriptifs ici : la sonde de test lit son anneau.

**4.2 Enrôler.**

```sh
curl -sS -X POST "$API/api/v1/probes/$PROBE/enroll" -H "Authorization: Bearer $TOKEN" -H "x-csrf-token: $CSRF" > "$T/enroll.json"
jq -r '.data | {certificate_sha256, expires_in_seconds, single_use, install_command}' "$T/enroll.json"
```

Attendu : 201, `expires_in_seconds: 900`, `single_use: true`,
`install_command` = `oiran-probe-install.sh enroll --bundle oiran-probe-lab-r1-test-enroll.tar`.
La réponse ne contient ni PEM ni clé.

**4.3 Télécharger et installer le paquet (dans les 15 min).**

```sh
URL=$(jq -r .data.bundle_url "$T/enroll.json")
cd "$T" && curl -sS -o oiran-probe-$PROBE-enroll.tar -H "Authorization: Bearer $TOKEN" "$API$URL"
sh "$BUILD/OIRAN/deployment/oiran-probe-install.sh" enroll --bundle "$T/oiran-probe-$PROBE-enroll.tar" --root /var/lib/oiran-r1-probe/root
chown -R oiran-r1-probe:oiran-r1-probe /var/lib/oiran-r1-probe
curl -sS -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOKEN" "$API$URL"
rm -f "$T/enroll.json"
```

Attendu :
- le script affiche `enrollment bundle installed, downloaded file erased`, puis `systemd skipped` (racine de test) ;
- `oiran-probe-$PROBE-enroll.tar` n'existe plus ;
- `/var/lib/oiran-r1-probe/root/var/lib/oiran-probe/enroll` (0700) contient `ca.pem`, `probe.pem`, `probe.key`, `deployment.key`, tous en 0600 ;
- le second téléchargement répond **404** (lien à usage unique).

**4.4 Démarrer la sonde, puis lui donner ses paquets.**

```sh
systemctl start oiran-r1-probe.service
systemctl is-active oiran-r1-probe.service
R=/var/lib/oiran-r1-probe/ring
# 2.67.67-a : chaque ensemble est redaté (dernier paquet à maintenant, écarts
# conservés) AVANT d'entrer dans l'anneau ; sinon la rétention du jeu
# l'archive dans la publication même qui l'ingère (voir « État du code »).
for p in N2 N3 N4; do
  l=$(echo $p | tr A-Z a-z)
  cp "$BUILD/OIRAN/datasets/OIRAN_5G_PDU_SESSION_DATA_V1/$p.pcapng" "$R/.$l.tmp"
done
"$T/bin/oiran-probe" redate "$R/.n2.tmp" "$R/.n3.tmp" "$R/.n4.tmp"
for l in n2 n3 n4; do
  chown oiran-r1-probe:oiran-r1-probe "$R/.$l.tmp"
  mv "$R/.$l.tmp" "$R/${l}_20261213T000000Z_00001_20261213000001.pcapng"
done
# NAS chiffré : K_SEAF dans le fichier SBI, messages dans le fichier N2, même seq.
# Le SBI d'abord, pour qu'un passage de la sonde entre les deux ne voie jamais le N2 seul.
for p in SBI N2; do
  l=$(echo $p | tr A-Z a-z)
  cp "$BUILD/OIRAN/oiran-probe/tests/fixtures/nas_scope/$p.pcap" "$R/.$l.tmp"
done
"$T/bin/oiran-probe" redate "$R/.sbi.tmp" "$R/.n2.tmp"
for l in sbi n2; do
  chown oiran-r1-probe:oiran-r1-probe "$R/.$l.tmp"
  mv "$R/.$l.tmp" "$R/${l}_20261213T000000Z_00002_20261213000002.pcapng"
done
journalctl -u oiran-r1-probe --since -2min | grep -E 'PROBE_SEGMENT_SPOOLED|PROBE_SEND|PROBE_STOPPED'
```

Les deux fichiers `nas_scope` (2.67.63) sont fabriqués : adresses de
documentation (RFC 5737), identité et K_SEAF du vecteur de test public de
srsRAN. Aucune donnée du lab.

Chaque `redate` écrit une ligne `{"event":"PROBE_REDATE","files":…,"packets":…,"latest_before_s":…,"shift_s":…,"now_s":…}`
et rend 0 ; `shift_s > 0`. Un fichier illisible fait échouer l'appel sans rien
écrire : ne pas continuer.

Attendu : `active` (`--check` passe en `ExecStartPre`), puis cinq
`PROBE_SEGMENT_SPOOLED` dans les 10 s. Aucun `PROBE_SEND_STOPPED` ni
`PROBE_STOPPED`. Un `PROBE_SEND_RETRY` isolé, suivi d'un succès, est accepté.
Côté central : `/var/lib/oiran-ingest/received/lab-r1-test/<run>/seg-*.jsonl`
avec leur `.sha256`, et `/var/lib/oiran-ingest/received/lab-r1-test/status.json`.

**4.5 État de la sonde (dans les 2 min qui suivent le dernier segment).**

```sh
curl -sS -H "Authorization: Bearer $TOKEN" "$API/api/v1/probes/$PROBE" | jq '.data | {ingest, e2e_sessions_url}'
```

Attendu (en moins de 30 s pour l'import, plus la publication) :
`ingest.state = "ONLINE"`, `ingest.online = true`, `ingest.import.state = "RUNNING"`,
`ingest.segments_received ≥ 1` (un segment de spool par fichier de l'anneau,
donc 5), `ingest.last_segment` avec `run` et `seq`, `ingest.last_refusal = null`,
`e2e_sessions_url = "/api/v1/e2e-sessions?probe_id=lab-r1-test"`.
Au-delà de 2 min sans nouveau segment : `state = "OFFLINE"`, ce qui est
attendu. Pour revoir `ONLINE`, il suffit de déposer un fichier d'anneau de plus
(`seq` suivant).

**4.6 Sessions de bout en bout de la sonde.**

```sh
curl -sS -H "Authorization: Bearer $TOKEN" "$API/api/v1/e2e-sessions?probe_id=$PROBE" | jq '{n: (.data|length), meta}'
curl -sS -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $TOKEN" "$API/api/v1/e2e-sessions?probe_id=Bad_Name"
```

Attendu avec 2.67.61 : 200, **`n > 0`**, `meta.probe_id = "lab-r1-test"`,
`meta.matching = n`, chaque ligne ayant `"lab-r1-test"` dans `probes`, puis
**422** pour le nom invalide.

**Si `matching = 0` (2.67.67, cœur #16 7739594979)** : relever, après la
publication de la sonde et `SESSIONS_FILTER_PREWARM_READY`, ces compteurs
(lecture seule, sans identité) :

```sh
# 1. Jeux lus et sessions du dernier calcul e2e
journalctl -u oiran-api --since "<heure de la publication>" --grep E2E_SESSIONS_TIMING -o cat | tail -1
# 2. Jeu de la sonde : sessions publiées, découverte présente
M=/var/lib/oiran/captures/continuous-lab-r1-test/dataset/dataset_manifest.json
jq '{sessions: (.session_ids|length), discovery: (.discovery != null)}' "$M"
# 3. Noms de sonde portés par les events reçus
cat /var/lib/oiran-ingest/received/$PROBE/*/seg-*.jsonl | grep -o '"probe_id":"[^"]*"' | sort | uniq -c
# 4. Noms de sonde dans le rapport
curl -sS -H "Authorization: Bearer $TOKEN" "$API/api/v1/e2e-sessions" | jq '[.data[].probes[]] | group_by(.) | map({(.[0]): length}) | add'
```

Attendu : `datasets` = 2 ; `sessions > 0` et `discovery: true` ; tous les
events en `"probe_id":"lab-r1-test"` ; `lab-r1-test` parmi les noms de sonde.
Un jeu sauté (1) ou vide (2) désigne l'import ou la publication du jeu
distant ; un autre nom (3, 4) désigne le nommage des events (le nom d'une
sonde est celui du premier event lu de son jeu, à défaut l'identifiant du
jeu). Poster ces compteurs seulement.

**NAS déchiffré par la sonde de test (2.67.63).** Le message chiffré du fichier
N2 `seq` 2 n'est lisible qu'avec la K_SEAF du fichier SBI :

```sh
cat /var/lib/oiran-ingest/received/$PROBE/*/seg-*.jsonl | grep -c 'Configuration Update Command'
```

Attendu : **1** (0 avec une sonde 2.67.62 ou antérieure). Ne poster que ce compte.

Le jeu de référence étant aussi un trafic que la
sonde principale a pu voir, une ligne peut porter les deux sondes. Si le lab
n'a jamais vu ce trafic, les lignes ne portent que `lab-r1-test`. Avant de
rendre le verdict, relever `GET /e2e-sessions` sans paramètre (`meta.total`,
avant et après) et le nombre de lignes à deux sondes.

## 5. Retour arrière

Sous LAB_LOCK. Arrêt d'abord :

```sh
systemctl stop oiran-r1-probe.service oiran-r1-ingest.service
systemctl disable oiran-r1-probe.service oiran-r1-ingest.service 2>/dev/null
```

**Retrait de la sonde du registre**, avant toute suppression (la route lit
`status.json` sous la racine de réception), et au moins 2 min après son dernier
segment :

```sh
curl -sS -X DELETE -H "Authorization: Bearer $TOKEN" -H "x-csrf-token: $CSRF" "$API/api/v1/probes/$PROBE"
```

Attendu : 200 `{"removed":"lab-r1-test","import_stopped":true}`. Tant que la
sonde est `ONLINE` : 409 `PROBE_ONLINE`. La sonde principale ne se retire
jamais : 409 `PROBE_IS_LOCAL`. Le jeu déjà publié par l'import de la sonde de
test reste sur disque, sous la racine de capture (`continuous-lab-r1-test`).
Son retrait suit la règle de suppression du lab, sur ordre du cœur.
La copie `$T/backup/probe-registry.json` n'est restaurée qu'en cas d'échec de
la route.

Suppressions par **liste figée**, chemin par chemin, avec SHA-256 de la liste,
`lsof` en deux passes et `df` avant et après (règle du cœur) :

```sh
cat > "$T/backup/rollback.list" <<'EOF'
/etc/systemd/system/oiran-r1-probe.service
/etc/systemd/system/oiran-r1-ingest.service
/etc/systemd/system/oiran-api.service.d/r1-remote-probe.conf
/etc/oiran/r1-probe.env
/etc/oiran/r1-ingest.env
/var/lib/oiran-r1-probe
/var/lib/oiran-ingest
/var/lib/oiran/probe-enroll
EOF
sha256sum "$T/backup/rollback.list"
df -B1 /
for pass in 1 2; do while read -r p; do lsof +D "$p" 2>/dev/null | tail -n +2; done < "$T/backup/rollback.list"; done
while read -r p; do rm -rf -- "$p"; done < "$T/backup/rollback.list"
systemctl daemon-reload
userdel oiran-r1-probe; userdel oiran-r1-ingest
df -B1 /
```

Attendu : `lsof` ne liste rien aux deux passes. L'ordre compte : le drop-in
d'`oiran-api` (qui nomme le groupe `oiran-r1-ingest`) est retiré, et
`daemon-reload` fait, **avant** `userdel oiran-r1-ingest` ; une unité qui nomme
un groupe absent ne démarre plus. Le processus d'`oiran-api` en service garde
ce groupe jusqu'à son prochain redémarrage, sans effet : la racine n'existe
plus.

Enfin, retirer `$T` (`/var/lib/oiran-r1-test`) par la même méthode, une fois
la copie du registre devenue inutile.

## 6. Garde-fous

- Ni l'import continu existant ni la sonde principale ne sont touchés. **Une
  exception, à connaître** : l'import de la sonde de test crée son propre
  répertoire de jeu sous la racine de capture de l'API, soit
  `/var/lib/oiran/captures/continuous-lab-r1-test`, à côté du jeu principal,
  sans le lire ni l'écrire. C'est le seul ajout sous `/var/lib/oiran/captures`.
  Rien d'autre n'y est créé ni modifié.
- Mémoire : l'import de la sonde de test publie son petit jeu (5 segments) dans
  le processus d'`oiran-api`, possiblement pendant une publication du jeu
  principal. La règle hôte (`MemAvailable`) s'applique pendant tout le test.
  Ce test ne crée que les chemins listés à l'étape 5, plus `$T` et ce
  répertoire de jeu.
- Aucune capture : la source est le jeu de référence du dépôt.
- La sonde de test pseudonymise avec la clé du paquet d'enrôlement (la clé du
  déploiement). Ses events vont dans **son propre jeu** : le jeu et les
  empreintes de la sonde principale ne changent pas (garde 2.67.61). Les deux
  sondes ne se rejoignent qu'au niveau des sessions de bout en bout.
- Le jeton Operator est lu dans `$TOKEN_FILE` et n'est jamais affiché. Le lien
  du paquet n'est ni journalisé ni posté. `ca.key` reste dans
  `/var/lib/oiran/probe-enroll`.

#!/usr/bin/env bash
# M3d-2 — banc à deux sondes du gate commun 2c à 2h (ordre #10 7315556786 §4).
#
# Lignes du registre 7311394515 mesurées, une mesure et un critère chacune :
#   C2  segments entrelacés : aucun événement de B dans A (par capture, puis
#       par sonde apposée) ;
#   C3  deux publications simultanées : la seconde attend la première (traces
#       `PUBLICATION_RSS_TRACE … capture_id=` en blocs contigus) ;
#   C4  routes sœurs : même population de couples (dataset_id, session_id)
#       sur `/sessions`, `/sessions/filter` et `/datasets/:id/sessions` ;
#       `/health` liste les deux workers ; `/subscribers` couvre les deux jeux ;
#   C6  échec fermé : verrou tenu sur la base de B → l'API ne démarre pas ;
#   C8  N maximal : pic mémoire par publication, rapporté au plafond du
#       service (`MemoryMax`, lecture seule) ;
#   C9  coupure d'historique vTAP : un pcap vTAP publié avant 2h reste dans le
#       jeu local ; après 2h, le suivant va dans `dataset-continuous-<vtap>`.
#
# Données : uniquement le jeu synthétique du dépôt
# `datasets/OIRAN_5G_PDU_SESSION_DATA_V1` (une session d'UE synthétique) ; la
# sonde B en reçoit une copie aux horodatages décalés d'un jour (empreintes
# distinctes, aucune valeur nouvelle). Clé de pseudonymisation neuve, propre au
# banc. Tout vit dans un répertoire privé de /dev/shm, effacé à la sortie. Ne
# sortent que des comptes, des empreintes SHA-256, des identifiants de capture
# (empreintes de fichiers), de jeu et de sonde : aucune valeur d'abonné.
#
# Aucun geste sur le service en production : binaires lancés hors service, sur
# 127.0.0.1, dans un espace de travail privé. Lecture seule de `MemoryMax`.
#
# Usage :
#   CAND_BIN=…/oiran-api   # tête 3b : C4 lit `continuous_workers` de `/health`, qui
#                          # n'existe qu'à partir de 3b (F1, 7315791683). Avec 2i
#                          # (2b1fd3c, 7316454552), C9 doit mesurer
#                          # `first_replayed_into_vtap=False` ; sans 2i (af4a192), True.
#   V3_BIN=…/oiran-api     # pour C9 seulement : tête de 2g (e978e7c), vTAP en V3
#   REPO=…/OIRAN           # arbre du dépôt (jeu synthétique)
#   bash m3d2_two_probe_bench.sh [C6] [C2C3C4C8] [C9]   # défaut : les trois
set -euo pipefail

: "${CAND_BIN:?CAND_BIN: binaire oiran-api candidat}"
: "${REPO:?REPO: répertoire OIRAN du dépôt}"
FIXTURE="$REPO/datasets/OIRAN_5G_PDU_SESSION_DATA_V1"
PORT="${BENCH_PORT:-49262}"
TOKEN="m3d2-bench-operator"
PHASES=("$@")
[ ${#PHASES[@]} -eq 0 ] && PHASES=(C6 C2C3C4C8 C9)

WORK=$(mktemp -d -p /dev/shm m3d2-bench.XXXXXX)
chmod 700 "$WORK"
API_PID=""
HOLDER_PID=""
cleanup() {
    [ -n "$API_PID" ] && kill -INT "$API_PID" 2>/dev/null && wait "$API_PID" 2>/dev/null || true
    [ -n "$HOLDER_PID" ] && kill "$HOLDER_PID" 2>/dev/null || true
    rm -rf -- "$WORK"
}
trap cleanup EXIT

token_sha=$(printf '%s' "$TOKEN" | sha256sum | cut -d' ' -f1)
csrf=$(printf 'oiran-csrf-v1:%s' "$TOKEN" | sha256sum | cut -d' ' -f1)

# Espace de travail neuf : racine de capture, registre, coffre, clé, sources.
new_workspace() {
    local name=$1 ws="$WORK/$1"
    # `benchmarks/E2E_002` : racine d'import dérivé attendue au démarrage
    # (ENOENT sinon, relevé par ANR1 en 7316162546).
    mkdir -p "$ws/runtime/live-captures" "$ws/runtime/vault" "$ws/src-a" "$ws/src-b" "$ws/vtap-v" \
        "$ws/benchmarks/E2E_002"
    chmod 700 "$ws/runtime/vault"
    for plane in N2 N3 N4; do mkdir -p "$ws/src-a/$plane" "$ws/src-b/$plane"; done
    echo "$ws"
}

polaris_two_probes() {
    cat >"$1/polaris.toml" <<EOF
[[probes]]
id = "lab-a"
local = true
engine = "pcap_rotating"
source_root = "$1/src-a"

[[probes]]
id = "probe-b"
engine = "pcap_rotating"
source_root = "$1/src-b"
EOF
}

polaris_vtap() {
    cat >"$1/polaris.toml" <<EOF
[[probes]]
id = "lab-a"
local = true
engine = "pcap_rotating"
source_root = "$1/src-a"

[[probes]]
id = "vtap-v"
engine = "vtap"
out_dir = "$1/vtap-v"
EOF
}

# Lance un binaire hors service ; le journal (stderr) reste dans le banc.
start_api() {
    local bin=$1 ws=$2
    OIRAN_WORKSPACE="$ws" \
    OIRAN_API_BIND="127.0.0.1:$PORT" \
    OIRAN_CAPTURE_ROOT="$ws/runtime/live-captures" \
    OIRAN_PROBE_REGISTRY_PATH="$ws/runtime/probe-registry.json" \
    OIRAN_IDENTITY_VAULT_PATH="$ws/runtime/vault/identity-vault.json" \
    OIRAN_PSEUDONYM_KEY_PATH="$ws/runtime/pseudonym.key" \
    OIRAN_CONTINUOUS_IMPORT_ENABLED=1 \
    OIRAN_CONTINUOUS_NATIVE_CAPTURE=0 \
    OIRAN_CONTINUOUS_IMPORT_SOURCE="$ws/src-a" \
    OIRAN_OPERATOR_TOKEN_SHA256="$token_sha" \
    POLARIS_CONFIG="$ws/polaris.toml" \
        "$bin" >"$ws/api.out" 2>"$ws/api.err" &
    API_PID=$!
}

stop_api() {
    [ -n "$API_PID" ] || return 0
    kill -INT "$API_PID" 2>/dev/null || true
    wait "$API_PID" 2>/dev/null || true
    API_PID=""
}

wait_ready() {
    for _ in $(seq 1 120); do
        curl -fsS "http://127.0.0.1:$PORT/api/v1/health" >/dev/null 2>&1 && return 0
        kill -0 "$API_PID" 2>/dev/null || return 1
        sleep 0.5
    done
    return 1
}

api_get() {
    curl -fsS -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/api/v1$1"
}

api_post() {
    curl -fsS -X POST -H "Authorization: Bearer $TOKEN" -H "x-csrf-token: $csrf" \
        -H 'Content-Type: application/json' -d "$2" "http://127.0.0.1:$PORT/api/v1$1"
}

# Dépose les trois plans d'un jeu dans une source collecteur et les déclare
# fermés (journal de rotation, comme `write_rotation_closures` des tests).
drop_segment() {
    local src=$1 from=$2 tag=$3
    for plane in N2 N3 N4; do
        cp -- "$from/$plane.pcapng" "$src/$plane/$tag-$plane.pcapng"
        printf '{"timestamp":"2026-12-01T00:00:00Z","interface":"br-oiran-%s","plane":"%s","exit_code":0,"packets_captured":0,"packets_dropped":0}\n' \
            "${plane,,}" "${plane,,}" >>"$src/capture-rotation.jsonl"
    done
}

# Copie du jeu synthétique aux horodatages décalés de N jours (pcapng EPB) :
# mêmes paquets, empreintes distinctes. Chaque dépôt a son propre décalage,
# pour qu'aucun fichier ne soit commun à deux sondes.
shift_fixture() {
    mkdir -p "$1"
    python3 -I - "$FIXTURE" "$1" "$2" <<'PY'
import struct, sys
from pathlib import Path
src, dst = Path(sys.argv[1]), Path(sys.argv[2])
DAY_US = int(sys.argv[3]) * 86_400 * 1_000_000
for plane in ("N2", "N3", "N4"):
    data = bytearray((src / f"{plane}.pcapng").read_bytes())
    offset, endian = 0, "<"
    while offset + 12 <= len(data):
        block_type = struct.unpack_from(endian + "I", data, offset)[0]
        if block_type == 0x0A0D0D0A:
            magic = struct.unpack_from("<I", data, offset + 8)[0]
            endian = "<" if magic == 0x1A2B3C4D else ">"
        length = struct.unpack_from(endian + "I", data, offset + 4)[0]
        if block_type == 6 and length >= 28:
            high, low = struct.unpack_from(endian + "II", data, offset + 12)
            stamp = ((high << 32) | low) + DAY_US
            struct.pack_into(endian + "II", data, offset + 12, stamp >> 32, stamp & 0xFFFFFFFF)
        if length < 12:
            raise SystemExit(f"pcapng block length {length} at {offset}")
        offset += length
    (dst / f"{plane}.pcapng").write_bytes(bytes(data))
PY
}

dataset_published() {
    api_get /datasets 2>/dev/null | python3 -I -c '
import json, sys
wanted = set(sys.argv[1:])
data = json.load(sys.stdin).get("data") or []
ready = {d.get("dataset_id") for d in data if (d.get("event_count") or 0) > 0}
sys.exit(0 if wanted <= ready else 1)' "$@"
}

wait_published() {
    for _ in $(seq 1 360); do
        dataset_published "$@" && return 0
        sleep 0.5
    done
    return 1
}

# Événements d'un jeu, lus sur disque : capture → nombre, sonde → nombre.
dataset_events() {
    python3 -I - "$1" <<'PY'
import collections, json, sys
from pathlib import Path
base = Path(sys.argv[1]) / "dataset"
manifest = json.loads((base / "dataset_manifest.json").read_text())
paths = [base / s["path"] for s in manifest.get("event_shards") or []] or [base / "oiran_events.jsonl"]
captures, probes = collections.Counter(), collections.Counter()
for path in paths:
    for line in path.read_text().splitlines():
        if line.strip():
            event = json.loads(line)
            captures[event.get("capture_id")] += 1
            probes[event.get("probe_id")] += 1
print(json.dumps({"captures": captures, "probes": probes}, sort_keys=True))
PY
}

report() { printf '%s %s\n' "$1" "$2"; }

phase_c6() {
    local ws
    ws=$(new_workspace c6)
    polaris_two_probes "$ws"
    drop_segment "$ws/src-a" "$FIXTURE" a1
    local lock="$ws/runtime/live-captures/continuous-probe-b/.worker.lock"
    mkdir -p "$(dirname "$lock")"
    # F2 (7315860835) : le sous-shell prend le verrou sur le descripteur 9 puis
    # DEVIENT `sleep` par `exec` ; `$!` est donc le seul porteur, et le tuer
    # ferme le descripteur et libère le verrou.
    ( flock -n 9 || exit 1; exec sleep 600 ) 9>"$lock" &
    HOLDER_PID=$!
    sleep 0.5
    if flock -n "$lock" true; then
        report C6 "FAIL the bench could not hold the worker lock of B"
        kill "$HOLDER_PID" 2>/dev/null || true
        HOLDER_PID=""
        return 1
    fi
    start_api "$CAND_BIN" "$ws"
    local status=0
    for _ in $(seq 1 120); do
        kill -0 "$API_PID" 2>/dev/null || break
        sleep 0.5
    done
    if kill -0 "$API_PID" 2>/dev/null; then
        stop_api
        report C6 "FAIL api still running with the base of B locked"
        kill "$HOLDER_PID" 2>/dev/null || true
        HOLDER_PID=""
        return 1
    fi
    wait "$API_PID" || status=$?
    API_PID=""
    kill "$HOLDER_PID" 2>/dev/null || true
    wait "$HOLDER_PID" 2>/dev/null || true
    HOLDER_PID=""
    # Preuve de libération : le verrou se prend de nouveau.
    if ! flock -n "$lock" true; then
        report C6 "FAIL the worker lock of B is still held after the holder was killed"
        return 1
    fi
    if [ "$status" -ne 0 ] && grep -q 'CONTINUOUS_WORKER_LOCK_HELD' "$ws/api.err"; then
        report C6 "PASS exit=$status refusal=CONTINUOUS_WORKER_LOCK_HELD"
    else
        report C6 "FAIL exit=$status"
        return 1
    fi
}

phase_c2_c3_c4_c8() {
    local ws
    ws=$(new_workspace main)
    polaris_two_probes "$ws"
    shift_fixture "$ws/fixture-b1" 1
    shift_fixture "$ws/fixture-a2" 2
    shift_fixture "$ws/fixture-b2" 3
    start_api "$CAND_BIN" "$ws"
    wait_ready || { report C2 "FAIL api did not start"; return 1; }
    local rss_before
    rss_before=$(awk '/^VmRSS:/ {print $2}' "/proc/$API_PID/status")
    # Entrelacement à la seconde : A, B, A, B ; puis un tour simultané (C3).
    drop_segment "$ws/src-a" "$FIXTURE" a1
    sleep 1
    drop_segment "$ws/src-b" "$ws/fixture-b1" b1
    wait_published dataset-continuous-lab-import dataset-continuous-probe-b ||
        { report C2 "FAIL datasets not published"; return 1; }
    # `wait` sur ces deux dépôts SEULEMENT : un `wait` nu attendrait aussi
    # l'API (relevé par ANR1 en 7316162546).
    drop_segment "$ws/src-a" "$ws/fixture-a2" a2 &
    local deposit_a=$!
    drop_segment "$ws/src-b" "$ws/fixture-b2" b2 &
    local deposit_b=$!
    wait "$deposit_a" "$deposit_b"
    # R1 (7315791683) : chaque dépôt (a1, a2, b1, b2) doit être ingéré par SA
    # sonde, vu par son empreinte dans le manifeste de son jeu.
    local cap="$ws/runtime/live-captures"
    all_ingested() {
        python3 -I - "$cap" "$ws" <<'PY'
import hashlib, json, sys
from pathlib import Path
cap, ws = Path(sys.argv[1]), Path(sys.argv[2])
def checksums(name):
    path = cap / name / "dataset" / "dataset_manifest.json"
    try:
        return set(json.loads(path.read_text()).get("checksums", {}).values())
    except Exception:
        return set()
def files(src):
    return {hashlib.sha256(p.read_bytes()).hexdigest() for p in (ws / src).glob("N*/*.pcapng")}
ok = files("src-a") <= checksums("continuous-lab-import") and files("src-b") <= checksums("continuous-probe-b")
sys.exit(0 if ok else 1)
PY
    }
    local ingested=1
    for _ in $(seq 1 360); do
        all_ingested && { ingested=0; break; }
        sleep 0.5
    done
    [ "$ingested" -eq 0 ] || { report C2 "FAIL not every deposit was ingested by its own probe"; return 1; }
    local hwm
    hwm=$(awk '/^VmHWM:/ {print $2}' "/proc/$API_PID/status")
    local a b
    a=$(dataset_events "$cap/continuous-lab-import")
    b=$(dataset_events "$cap/continuous-probe-b")
    local sha_a sha_b
    sha_a=$(cd "$ws/src-a" && sha256sum */*.pcapng | awk '{print "sha256:" $1}' | sort | paste -sd,)
    sha_b=$(cd "$ws/src-b" && sha256sum */*.pcapng | awk '{print "sha256:" $1}' | sort | paste -sd,)
    # Un FAIL de C2, C3 ou C4 n'interrompt pas la phase : C8 est mesuré quand même.
    local failed=0
    python3 -I - "$a" "$b" "$sha_a" "$sha_b" <<'PY' || failed=1
import json, sys
a, b = json.loads(sys.argv[1]), json.loads(sys.argv[2])
sha_a, sha_b = set(sys.argv[3].split(",")), set(sys.argv[4].split(","))
caps_a, caps_b = set(a["captures"]), set(b["captures"])
ok = caps_a <= sha_a and caps_b <= sha_b and not (caps_a & caps_b) \
    and set(a["probes"]) == {"lab-a"} and set(b["probes"]) == {"probe-b"}
print(f"C2 {'PASS' if ok else 'FAIL'} events_a={sum(a['captures'].values())} "
      f"events_b={sum(b['captures'].values())} captures_a={len(caps_a)} captures_b={len(caps_b)} "
      f"foreign_in_a={len(caps_a - sha_a)} foreign_in_b={len(caps_b - sha_b)} "
      f"probes_a={sorted(a['probes'])} probes_b={sorted(b['probes'])}")
sys.exit(0 if ok else 1)
PY
    # C3 — garde sérielle : toutes les traces RSS d'une publication sont
    # émises sous la garde mémoire, de « 00a-before-heap-release » à
    # « 13-after-release-pages » ; aucune ligne d'un autre worker entre les deux.
    python3 -I - "$ws/api.err" <<'PY' || failed=1
import re, sys
lines = re.findall(r"^PUBLICATION_RSS_TRACE phase=(\S+) .* capture_id=(\S+)$",
                   open(sys.argv[1]).read(), re.M)
current, broken, publications = None, 0, {}
for phase, capture in lines:
    if phase.startswith("00a-"):
        current = capture
        publications[capture] = publications.get(capture, 0) + 1
    elif current is not None and capture != current:
        broken += 1
    if phase.startswith("13-"):
        current = None
both = {"continuous-lab-import", "continuous-probe-b"} <= set(publications)
ok = both and broken == 0
print(f"C3 {'PASS' if ok else 'FAIL'} trace_lines={len(lines)} publications={publications} "
      f"foreign_lines_inside_a_publication={broken}")
sys.exit(0 if ok else 1)
PY
    # C4 — routes sœurs.
    api_get '/sessions?page_size=500' >"$ws/r-sessions.json"
    api_post /sessions/filter '{}' >"$ws/r-filter.json"
    api_get '/datasets/dataset-continuous-lab-import/sessions?page_size=500' >"$ws/r-ds-a.json"
    api_get '/datasets/dataset-continuous-probe-b/sessions?page_size=500' >"$ws/r-ds-b.json"
    api_get /health >"$ws/r-health.json"
    # `/subscribers` puis `/subscribers/<pseudo>/journey` (7316222413 §2) :
    # lus par Python, pseudonymes en mémoire seulement, jamais écrits.
    BENCH_TOKEN="$TOKEN" BENCH_PORT="$PORT" python3 -I - "$ws" <<'PY' || failed=1
import hashlib, json, os, sys, urllib.parse, urllib.request
from pathlib import Path
ws = Path(sys.argv[1])
def pairs(value, out):
    if isinstance(value, dict):
        if isinstance(value.get("session_id"), str) and isinstance(value.get("dataset_id"), str):
            out.add((value["dataset_id"], value["session_id"]))
        for item in value.values():
            pairs(item, out)
    elif isinstance(value, list):
        for item in value:
            pairs(item, out)
    return out
def load(name):
    return json.loads((ws / name).read_text())
def datasets(value, out):
    if isinstance(value, dict):
        if isinstance(value.get("dataset_id"), str):
            out.add(value["dataset_id"])
        for item in value.values():
            datasets(item, out)
    elif isinstance(value, list):
        for item in value:
            datasets(item, out)
    return out
digest = lambda s: hashlib.sha256(json.dumps(sorted(s)).encode()).hexdigest()[:16]
global_pairs = pairs(load("r-sessions.json"), set())
filter_pairs = pairs(load("r-filter.json"), set())
per_dataset = pairs(load("r-ds-a.json"), set()) | pairs(load("r-ds-b.json"), set())
workers = load("r-health.json").get("data", {}).get("continuous_workers") or []
worker_ids = sorted(w.get("capture_id") for w in workers)
# C4, `/subscribers` (7316208306, 7316222413 §2) : un `SubscriberRecord` ne
# porte pas de `dataset_id` ; les couples se lisent dans le parcours de
# chaque abonné, dont chaque session porte `dataset_id`.
def api(path):
    request = urllib.request.Request(
        f"http://127.0.0.1:{os.environ['BENCH_PORT']}/api/v1{path}",
        headers={"Authorization": f"Bearer {os.environ['BENCH_TOKEN']}"},
    )
    # Une erreur ne doit jamais imprimer l'URL : elle porte un pseudonyme.
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return json.loads(response.read())
    except Exception as error:
        status = getattr(error, "code", type(error).__name__)
        raise SystemExit(f"C4 FAIL route={path.split('?')[0].split('/')[1]} error={status}") from None
subscribers, page = [], 1
while True:
    body = api(f"/subscribers?page={page}&page_size=100")
    subscribers += body.get("data") or []
    if page >= (body.get("meta") or {}).get("total_pages", 1):
        break
    page += 1
journey_pairs, session_count_sum = set(), 0
for row in subscribers:
    session_count_sum += row["session_count"]
    pseudo = urllib.parse.quote(row["subscriber_pseudonym"], safe="")
    for session in (api(f"/subscribers/{pseudo}/journey").get("data") or {}).get("sessions") or []:
        if isinstance(session.get("dataset_id"), str):
            journey_pairs.add((session["dataset_id"], session["session_id"]))
subscribers_ok = journey_pairs == global_pairs and session_count_sum == len(journey_pairs)
two = {"dataset-continuous-lab-import", "dataset-continuous-probe-b"}
ok = (global_pairs == filter_pairs == per_dataset and {d for d, _ in global_pairs} == two
      and worker_ids == ["continuous-lab-import", "continuous-probe-b"] and subscribers_ok)
print(f"C4 {'PASS' if ok else 'FAIL'} pairs_sessions={len(global_pairs)}:{digest(global_pairs)} "
      f"pairs_filter={len(filter_pairs)}:{digest(filter_pairs)} pairs_per_dataset={len(per_dataset)}:{digest(per_dataset)} "
      f"health_workers={worker_ids} subscribers={len(subscribers)} "
      f"journey_pairs={len(journey_pairs)}:{digest(journey_pairs)} session_count_sum={session_count_sum}")
sys.exit(0 if ok else 1)
PY
    # C8 — pic mémoire et plafond du service (lecture seule).
    local max
    max=$(systemctl show oiran-api -p MemoryMax --value 2>/dev/null || echo infinity)
    python3 -I - "$rss_before" "$hwm" "$max" <<'PY'
import sys
before, hwm, cap = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
growth_kb = max(hwm - before, 1)
if cap.isdigit():
    n_max = (int(cap) // 1024 - before) // growth_kb
    # R2 (7315791683) : mesure seule, sans verdict ; C8 reste OUVERT au
    # registre et se mesure en production (`cgroup_peak_kb` par cycle).
    print(f"C8 MEASURED rss_before_kb={before} vmhwm_kb={hwm} growth_kb={growth_kb} "
          f"memorymax_kb={int(cap) // 1024} n_max_estimate={n_max}")
else:
    print(f"C8 MEASURED rss_before_kb={before} vmhwm_kb={hwm} growth_kb={growth_kb} memorymax={cap} n_max=unbounded")
PY
    stop_api
    return "$failed"
}

phase_c9() {
    : "${V3_BIN:?V3_BIN: binaire de la tête de 2g (vTAP en V3) pour C9}"
    local ws
    ws=$(new_workspace c9)
    polaris_vtap "$ws"
    local manifest='{"schema":"polaris.vtap.manifest.v1","probe_id":"vtap-v","probe_type":"vtap","interface":"SBI","timestamp_source":"ebpf_monotonic","pcap":"%s","counters":{},"connections":[],"open_items":[]}'
    # Phase 1 — avant 2h (V3) : le worker local lit l'out_dir déclaré.
    start_api "$V3_BIN" "$ws"
    wait_ready || { report C9 "FAIL v3 api did not start"; return 1; }
    printf "$manifest" vtap_SBI_20261201T150000Z.pcap >"$ws/vtap-v/vtap_SBI_20261201T150000Z.pcap.vtap.json"
    # Copie décalée (5 jours) : distincte du segment N4 déposé dans la source A.
    # R3 (7315791683) : N4 en pcapng sert déjà de pcap vTAP au test
    # `closed_vtap_pcap_triggers_publication_without_new_dumpcap_segment`, qui
    # exige son empreinte au manifeste. Un FAIL de C9 se lit d'abord dans le
    # journal vTAP du banc (`api.err`).
    shift_fixture "$ws/fixture-v1" 5
    cp -- "$ws/fixture-v1/N4.pcapng" "$ws/vtap-v/vtap_SBI_20261201T150000Z.pcap"
    drop_segment "$ws/src-a" "$FIXTURE" c1
    local first
    first=$(sha256sum "$ws/vtap-v/vtap_SBI_20261201T150000Z.pcap" | cut -d' ' -f1)
    local cap="$ws/runtime/live-captures"
    in_manifest() {
        python3 -I -c 'import json, sys
try:
    m = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(1)
sys.exit(0 if sys.argv[2] in set((m.get("checksums") or {}).values()) else 1)' "$1" "$2"
    }
    local seen=1
    for _ in $(seq 1 240); do
        in_manifest "$cap/continuous-lab-import/dataset/dataset_manifest.json" "$first" && { seen=0; break; }
        sleep 0.5
    done
    [ "$seen" -eq 0 ] || { report C9 "FAIL v3 local did not publish the first vTAP pcap"; return 1; }
    stop_api
    # Phase 2 — après 2h : le worker vTAP seul publie le pcap suivant.
    start_api "$CAND_BIN" "$ws"
    wait_ready || { report C9 "FAIL candidate api did not start"; return 1; }
    shift_fixture "$ws/fixture-v" 4
    printf "$manifest" vtap_SBI_20261201T151000Z.pcap >"$ws/vtap-v/vtap_SBI_20261201T151000Z.pcap.vtap.json"
    cp -- "$ws/fixture-v/N4.pcapng" "$ws/vtap-v/vtap_SBI_20261201T151000Z.pcap"
    local second
    second=$(sha256sum "$ws/vtap-v/vtap_SBI_20261201T151000Z.pcap" | cut -d' ' -f1)
    local published=1
    for _ in $(seq 1 240); do
        in_manifest "$cap/continuous-vtap-v/dataset/dataset_manifest.json" "$second" && { published=0; break; }
        sleep 0.5
    done
    [ "$published" -eq 0 ] || { report C9 "FAIL vtap worker did not publish the second pcap"; return 1; }
    python3 -I - "$cap" "$first" "$second" <<'PY' || return 1
import json, sys
from pathlib import Path
cap, first, second = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
def checksums(name):
    path = cap / name / "dataset" / "dataset_manifest.json"
    return set(json.loads(path.read_text()).get("checksums", {}).values()) if path.is_file() else set()
local, vtap = checksums("continuous-lab-import"), checksums("continuous-vtap-v")
# Critère du registre : l'ancien reste dans le jeu local, le nouveau va dans
# le jeu vTAP et pas dans le local. `first_in_vtap` est MESURÉ, pas exigé :
# un pcap ancien resté dans l'out_dir est réingéré par le worker vTAP (rejeu
# de l'historique présent sur disque) — à rapporter au cœur s'il est vrai.
ok = first in local and second in vtap and second not in local
print(f"C9 {'PASS' if ok else 'FAIL'} first_in_local={first in local} second_in_vtap={second in vtap} "
      f"second_in_local={second in local} first_replayed_into_vtap={first in vtap}")
sys.exit(0 if ok else 1)
PY
    stop_api
}

status=0
for phase in "${PHASES[@]}"; do
    case "$phase" in
        C6) phase_c6 || status=1 ;;
        C2C3C4C8) phase_c2_c3_c4_c8 || status=1 ;;
        C9) phase_c9 || status=1 ;;
        *) echo "unknown phase $phase" >&2; status=2 ;;
    esac
done
df -B1 --output=avail /dev/shm | tail -1 | sed 's/^/shm_avail_bytes /'
exit "$status"

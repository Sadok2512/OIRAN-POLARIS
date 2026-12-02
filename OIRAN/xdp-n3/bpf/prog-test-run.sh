#!/usr/bin/env bash
# POLARIS X4a — banc BPF_PROG_TEST_RUN du programme XDP N3, sous root.
#
# Compile xdp_n3.bpf.c (clang), le charge et l'épingle dans un répertoire
# privé de bpffs SANS L'ATTACHER à aucune interface, exécute chaque trame
# synthétique du test hôte par `bpftool prog run`, puis lit les compteurs
# `n3_stats`. Les objets épinglés sont retirés à la sortie.
#
# Attendu : chaque exécution rend XDP_PASS (2) — aucune socket n'est inscrite
# dans `xsks`, la redirection retombe donc sur XDP_PASS — et les compteurs
# valent exactement le nombre de trames GTP-U ([0]) et de trames passées ([1]).
# Sortie 0 = PASS. Requiert : root, clang, bpftool, cc.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
[ "$(id -u)" = 0 ] || { echo "prog-test-run: root requis" >&2; exit 2; }
for tool in "${CLANG:-clang}" bpftool "${CC:-cc}" python3; do
    command -v "$tool" >/dev/null || { echo "prog-test-run: $tool absent" >&2; exit 2; }
done
work="$(mktemp -d)"
pin="/sys/fs/bpf/xdp-n3-bench-$$"
cleanup() { rm -rf "$pin" "$work"; }
trap cleanup EXIT
"${CLANG:-clang}" -target bpf -O2 -g -Wall -Werror -I "$here" -c "$here/xdp_n3.bpf.c" -o "$work/xdp_n3.bpf.o"
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -O1 -I "$here" "$here/test_classify.c" -o "$work/test_classify"
mkdir -p "$work/frames" "$pin"
"$work/test_classify" --dump "$work/frames" >/dev/null
bpftool prog load "$work/xdp_n3.bpf.o" "$pin/prog" type xdp pinmaps "$pin"
redirect=0
pass=0
for frame in "$work/frames"/*.bin; do
    wanted="${frame%.bin}"
    wanted="${wanted##*.}"
    retval="$(bpftool -j prog run pinned "$pin/prog" data_in "$frame" repeat 1 \
        | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["retval"])')"
    if [ "$retval" != 2 ]; then
        echo "FAIL $(basename "$frame"): retval=$retval, attendu 2 (XDP_PASS)" >&2
        exit 1
    fi
    if [ "$wanted" = 1 ]; then redirect=$((redirect + 1)); else pass=$((pass + 1)); fi
done
counter() {
    bpftool -j map lookup pinned "$pin/n3_stats" key "$1" 0 0 0 | python3 -I -c '
import json, sys
entry = json.load(sys.stdin)
value = entry.get("formatted", {}).get("value", entry.get("value"))
if isinstance(value, list):
    value = int.from_bytes(bytes(int(b, 16) for b in value), "little")
print(int(value))'
}
got_redirect="$(counter 0)"
got_pass="$(counter 1)"
if [ "$got_redirect" = "$redirect" ] && [ "$got_pass" = "$pass" ]; then
    echo "PASS xdp_n3 prog-test-run gtpu=$got_redirect passed=$got_pass"
else
    echo "FAIL xdp_n3 compteurs gtpu=$got_redirect/$redirect passed=$got_pass/$pass" >&2
    exit 1
fi

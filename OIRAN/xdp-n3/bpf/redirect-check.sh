#!/usr/bin/env bash
# POLARIS X4b-3 (ordre #13 7329992018 §4) — garde de redirection (R1), root.
#
# ⚠ ATTACHE un programme XDP : à la seule interface r0 d'une paire veth créée
# dans un espace réseau, de montage et de processus PRIVÉ et sans nom. Rien
# dans l'espace racine. Ne pas lancer sans l'accord d'attache de Sadok.
#
# Deux passes : l'objet donné (attendu PASS), puis le même source muté en
# `return XDP_PASS` (attendu ROUGE). Tout disparaît avec l'espace : veth,
# attache, programme, bpffs privé.
#
# Objet muté : même source, `return (int)bpf_redirect_map(...)` remplacé par
# `return XDP_PASS;`, construit par la même commande que l'objet (7328755836).
#
# Usage : redirect-check.sh <xdp_n3.bpf.o> <sha256> <xdp_n3_muté.bpf.o> <sha256>
#         <xsk_redirect_check> <sha256>
set -euo pipefail
shopt -s inherit_errexit
umask 077
[ "$(id -u)" = 0 ] || { echo "ARRET root requis"; exit 1; }
[ $# = 6 ] || { echo "ARRET six arguments"; exit 1; }
for pair in "$1 $2" "$3 $4" "$5 $6"; do
    read -r file sum <<<"$pair"
    echo "$sum  $file" | sha256sum -c --status || { echo "ARRET empreinte de $file"; exit 1; }
done
inside() { # objet, exemple ; dans l'espace privé
    set -euo pipefail
    # Rien d'autre que la boucle locale : sinon, ce n'est pas l'espace privé.
    [ "$(ip -o link show | wc -l)" = 1 ] || { echo "ARRET espace non privé"; return 1; }
    # Une étape en échec se nomme, sans journal du vérifieur.
    step() { local name=$1; shift; "$@" >/dev/null 2>&1 || { echo "ETAPE $name : échec"; return 1; }; }
    step montage-sys mount -t sysfs sysfs /sys
    step montage-bpf mount -t bpf bpf /sys/fs/bpf
    for scope in all default; do echo 1 >"/proc/sys/net/ipv6/conf/$scope/disable_ipv6"; done
    step paire ip link add g0 type veth peer name r0
    step lien-g0 ip link set g0 arp off up
    step lien-r0 ip link set r0 arp off up
    step chargement bpftool prog load "$1" /sys/fs/bpf/x4b3 type xdp pinmaps /sys/fs/bpf/maps
    step attache bpftool net attach xdp pinned /sys/fs/bpf/x4b3 dev r0
    # Seule la ligne de comptes sort ; le code de l'exemple est ignoré ici.
    timeout -k 5 30 "$2" /sys/fs/bpf/maps/xsks 32 2>/dev/null | tail -n 1 || true
}
export -f inside
run() {
    timeout -k 5 60 unshare --net --mount --pid --fork --kill-child --mount-proc \
        --propagation private bash -c 'inside "$1" "$2"' _ "$1" "$2"
}
# Les quatre comptes de l'exemple, ou le nom de l'étape en échec.
counts() {
    python3 -I -c '
import json, sys
line = sys.stdin.read().strip().splitlines()[-1:] or [""]
try:
    seen = json.loads(line[0])
    print(*(seen[key] for key in ("sent_each", "xsk_gtpu", "xsk_other", "passed_gtpu", "passed_other")))
except (ValueError, KeyError, TypeError):
    print("SANS-COMPTES", line[0])'
}
good=$(run "$1" "$5" | counts) || good="SANS-COMPTES"
muted=$(run "$3" "$5" | counts) || muted="SANS-COMPTES"
echo "objet : $good (attendu 32 32 0 0 32)"
echo "muté return XDP_PASS : $muted (attendu 32 0 0 32 32)"
# Le rouge attendu a son motif : tout est passé au noyau, rien à la socket.
# Un objet muté qui ne se charge pas, ou toute autre sortie, est un ECHEC.
[ "$good" = "32 32 0 0 32" ] && [ "$muted" = "32 0 0 32 32" ] && echo "VERDICT PASS" || { echo "VERDICT ECHEC"; exit 1; }

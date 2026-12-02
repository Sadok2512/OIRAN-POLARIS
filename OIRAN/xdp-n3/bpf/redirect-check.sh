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
    mount -t sysfs sysfs /sys
    mount -t bpf bpf /sys/fs/bpf
    for scope in all default; do echo 1 >"/proc/sys/net/ipv6/conf/$scope/disable_ipv6"; done
    ip link add g0 type veth peer name r0
    ip link set g0 arp off up
    ip link set r0 arp off up
    bpftool prog load "$1" /sys/fs/bpf/x4b3 type xdp pinmaps /sys/fs/bpf/maps
    bpftool net attach xdp pinned /sys/fs/bpf/x4b3 dev r0
    timeout 30 "$2" /sys/fs/bpf/maps/xsks 32
}
export -f inside
run() {
    timeout 60 unshare --net --mount --pid --fork --kill-child --mount-proc \
        --propagation private bash -c 'inside "$1" "$2"' _ "$1" "$2"
}
if run "$1" "$5"; then good=PASS; else good=ROUGE; fi
if run "$3" "$5"; then muted=PASS; else muted=ROUGE; fi
echo "objet : $good (attendu PASS) ; muté return XDP_PASS : $muted (attendu ROUGE)"
[ "$good $muted" = "PASS ROUGE" ] && echo "VERDICT PASS" || { echo "VERDICT ECHEC"; exit 1; }

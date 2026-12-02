#!/usr/bin/env bash
# Étape A (FIRST_PROBE_DECLARATION.md §5) : poser, ou retirer, la déclaration
# de la sonde locale. Root, sous LAB_LOCK, et SEULEMENT sur accord de Sadok
# (B2-c). Le binaire ne change jamais ici.
#
#   step-a.sh releve                 lecture seule : préconditions et état
#   step-a.sh pose <sha toml> <sha drop-in>
#   step-a.sh retour                 retire le drop-in, redémarre, vérifie
#
# `pose` revient seul en arrière au premier écart. Le fichier polaris.toml,
# inerte sans drop-in, reste en place après un retour : il est listé.
# STEP_A_ROOT préfixe les chemins de fichiers (banc seulement).
set -euo pipefail
shopt -s inherit_errexit
umask 022
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=${STEP_A_ROOT:-}
UNIT=oiran-api
TOML=$ROOT/etc/oiran/probes/polaris.toml
DROPIN=$ROOT/etc/systemd/system/$UNIT.service.d/60-polaris-config.conf
DEFAULT=$ROOT/etc/polaris.toml
SERVED=/etc/oiran/probes/polaris.toml
HEALTH=http://localhost:49152/api/v1/health
READY_SECONDS=${STEP_A_READY_SECONDS:-180}

fin() { echo "VERDICT $1"; exit "$2"; }
pid() {
    local p; p=$(systemctl show "$UNIT" -p MainPID --value)
    [[ $p =~ ^[1-9][0-9]*$ ]] || return 1
    echo "$p"
}
# POLARIS_CONFIG du processus servi, ou « absent ».
process_config() {
    local p; p=$(pid)
    tr '\0' '\n' <"${STEP_A_PROC:-/proc}/$p/environ" | sed -n 's/^POLARIS_CONFIG=//p' | grep . || echo absent
}
# Exécutable servi ; échec explicite si le service n'a pas de processus.
exe() { local p; p=$(pid) || return 1; readlink -f "${STEP_A_PROC:-/proc}/$p/exe"; }
state() { curl -fsS --max-time 5 "$HEALTH" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["data"]["continuous_import"]["state"])'; }
workers() { curl -fsS --max-time 5 "$HEALTH" | python3 -I -c 'import json,sys; print(len(json.load(sys.stdin)["data"].get("continuous_workers") or []))'; }
dumpcaps() { pgrep -cx dumpcap || true; }
# Prêt : CAPTURING et 13 dumpcap, dans le délai fixé avant (§7 : 180 s).
ready() {
    local start=$SECONDS
    while (( SECONDS - start < READY_SECONDS )); do
        if [ "$(state 2>/dev/null || true)" = CAPTURING ] && [ "$(dumpcaps)" = 13 ]; then
            return 0
        fi
        sleep 2
    done
    return 1
}
restarts() { systemctl show "$UNIT" -p NRestarts --value; }

releve() {
    echo "exécutable $(exe)"
    echo "POLARIS_CONFIG du processus : $(process_config)"
    echo "POLARIS_CONFIG de l'unité : $(systemctl show "$UNIT" -p Environment --value | tr ' ' '\n' | sed -n 's/^POLARIS_CONFIG=//p' | grep . || echo absent)"
    echo "/etc/polaris.toml : $([ -e "$DEFAULT" ] && echo PRÉSENT || echo absent)"
    echo "drop-in A : $([ -e "$DROPIN" ] && echo présent || echo absent)"
    echo "polaris.toml A : $([ -e "$TOML" ] && sha256sum "$TOML" | cut -c1-64 || echo absent)"
    echo "état $(state || echo inconnu) ; dumpcap $(dumpcaps) ; workers listés $(workers) ; relances $(restarts)"
}

# Écart après une pose ou un retour : vide si aucun.
ecart() { # attendu : chemin de config du processus, ou « absent »
    local wanted=$1 exe_before=$2 restarts_before=$3
    ready || { echo "pas prêt en ${READY_SECONDS} s"; return; }
    [ "$(process_config)" = "$wanted" ] || { echo "POLARIS_CONFIG du processus : $(process_config)"; return; }
    if [ "$exe_before" != inconnu ] && [ "$(exe || echo absent)" != "$exe_before" ]; then
        echo "exécutable changé"; return
    fi
    [ "$(workers)" = 0 ] || { echo "workers listés dans /health"; return; }
    # Une relance de plus que le redémarrage demandé : redémarrée seule (§7).
    [ "$(restarts)" = "$restarts_before" ] || echo "relance automatique"
}

retour() { # code de sortie si le retour réussit ; message ; exécutable d'avant la pose
    local code=${1:-0} message=${2:-RETOUR A fait}
    # Relevé au retour seulement s'il n'est pas transmis ; service arrêté : inconnu.
    local exe_before=${3:-$(exe || echo inconnu)} restarts_before
    restarts_before=$(restarts)
    if [ -e "$DROPIN" ]; then
        rm -f -- "$DROPIN"
    fi
    systemctl daemon-reload
    systemctl restart "$UNIT"
    local gap; gap=$(ecart absent "$exe_before" "$restarts_before") || gap="relevé impossible"
    [ -z "$gap" ] || fin "ECHEC du retour : $gap ; ARRET, rapport immédiat" 3
    echo "polaris.toml laissé, inerte : $([ -e "$TOML" ] && echo "$TOML" || echo absent)"
    fin "$message" "$code"
}

pose() {
    local toml_sha=$1 dropin_sha=$2
    echo "$toml_sha  $HERE/polaris.toml" | sha256sum -c --status || fin "ARRET empreinte polaris.toml" 1
    echo "$dropin_sha  $HERE/60-polaris-config.conf" | sha256sum -c --status || fin "ARRET empreinte drop-in" 1
    # Préconditions P7, P10 (binaire sans changement), état sain.
    [ ! -e "$DEFAULT" ] || fin "ARRET /etc/polaris.toml présent (piège 1)" 1
    [ "$(process_config)" = absent ] || fin "ARRET POLARIS_CONFIG déjà défini" 1
    [ ! -e "$DROPIN" ] || fin "ARRET drop-in déjà présent" 1
    [ "$(state || echo inconnu)" = CAPTURING ] && [ "$(dumpcaps)" = 13 ] || fin "ARRET état d'avant non sain" 1
    local exe_before restarts_before
    exe_before=$(exe) || fin "ARRET service sans processus" 1
    restarts_before=$(restarts)
    install -d -m 0755 -o root -g root "$(dirname "$TOML")" "$(dirname "$DROPIN")"
    install -m 0644 -o root -g root "$HERE/polaris.toml" "$TOML"
    install -m 0644 -o root -g root "$HERE/60-polaris-config.conf" "$DROPIN"
    systemctl daemon-reload
    systemctl restart "$UNIT"
    local gap; gap=$(ecart "$SERVED" "$exe_before" "$restarts_before") || gap="relevé impossible"
    if [ -n "$gap" ]; then
        echo "ECART : $gap ; retour arrière A"
        retour 2 "POSE A en échec ($gap), retour A fait" "$exe_before"
    fi
    fin "POSE A faite ; gate A à jouer (FIRST_PROBE_DECLARATION.md §6)" 0
}

[ "$(id -u)" = 0 ] || fin "ARRET root requis" 1
case "${1:-}" in
    releve) releve ;;
    pose) [ $# = 3 ] || fin "ARRET pose <sha toml> <sha drop-in>" 1; pose "$2" "$3" ;;
    retour) retour ;;
    *) fin "ARRET usage : releve | pose <sha toml> <sha drop-in> | retour" 1 ;;
esac

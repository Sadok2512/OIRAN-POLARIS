#!/usr/bin/env bash
# Étape A (FIRST_PROBE_DECLARATION.md §5) : poser, ou retirer, la déclaration
# de la sonde locale. Root, sous LAB_LOCK, et SEULEMENT sur accord de Sadok
# (B2-c). Le binaire ne change jamais ici.
#
#   step-a.sh releve                 lecture seule : préconditions et état
#   step-a.sh pose <sha toml> <sha drop-in>
#   step-a.sh retour                 écarte le drop-in, redémarre, vérifie
#
# `pose` revient seul en arrière au premier écart, y compris quand une
# commande de la pose échoue. Le retour ne supprime rien : il déplace le
# drop-in, s'il est bien celui de l'étape A, vers un nom libre que systemd ne
# charge plus. Le fichier polaris.toml, inerte sans drop-in, reste en place
# après un retour : il est listé.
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

# Écarte le drop-in A sans le supprimer (ANR2 7344085609, CLAUDE1 7344114992) :
# empreinte vérifiée contre celle du dépôt, destination libre, déplacement
# vérifié. Un fichier inattendu n'est pas touché.
ecarte_dropin() {
    [ -e "$DROPIN" ] || [ -L "$DROPIN" ] || return 0
    local found wanted aside
    found=$(sha256sum "$DROPIN" | cut -c1-64) || fin "ECHEC du retour : empreinte du drop-in illisible ; ARRET, rapport immédiat" 3
    wanted=$(sha256sum "$HERE/60-polaris-config.conf" | cut -c1-64)
    [ "$found" = "$wanted" ] || fin "ECHEC du retour : drop-in inattendu ($found), laissé en place ; ARRET, rapport immédiat" 3
    aside="$DROPIN.disabled-$(date -u +%Y%m%dT%H%M%SZ)"
    if [ -e "$aside" ] || [ -L "$aside" ]; then
        fin "ECHEC du retour : destination occupée $aside ; ARRET, rapport immédiat" 3
    fi
    mv -n -- "$DROPIN" "$aside" || fin "ECHEC du retour : déplacement du drop-in ; ARRET, rapport immédiat" 3
    if [ -e "$DROPIN" ] || [ ! -e "$aside" ]; then
        fin "ECHEC du retour : déplacement non vérifié ; ARRET, rapport immédiat" 3
    fi
    echo "drop-in A écarté vers $aside"
}

retour() { # code de sortie si le retour réussit ; message ; exécutable d'avant la pose
    local code=${1:-0} message=${2:-RETOUR A fait}
    # Relevé au retour seulement s'il n'est pas transmis ; service arrêté : inconnu.
    local exe_before=${3:-$(exe || echo inconnu)} restarts_before
    restarts_before=$(restarts || echo inconnu)
    ecarte_dropin
    systemctl daemon-reload || fin "ECHEC du retour : daemon-reload ; ARRET, rapport immédiat" 3
    systemctl restart "$UNIT" || fin "ECHEC du retour : restart ; ARRET, rapport immédiat" 3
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
    # Un polaris.toml déjà présent n'est jamais remplacé (CLAUDE1 7345058520) :
    # d'une autre empreinte, ARRÊT sans rien toucher ; de la bonne, laissé tel quel.
    local toml_present=0
    if [ -e "$TOML" ] || [ -L "$TOML" ]; then
        [ -f "$TOML" ] && [ ! -L "$TOML" ] || fin "ARRET $TOML présent, pas un fichier ordinaire" 1
        [ "$(sha256sum "$TOML" | cut -c1-64)" = "$toml_sha" ] || fin "ARRET $TOML présent, autre empreinte" 1
        toml_present=1
    fi
    [ "$(state || echo inconnu)" = CAPTURING ] && [ "$(dumpcaps)" = 13 ] || fin "ARRET état d'avant non sain" 1
    local exe_before restarts_before
    exe_before=$(exe) || fin "ARRET service sans processus" 1
    restarts_before=$(restarts)
    # Un répertoire absent est créé ; un répertoire présent garde son mode et
    # son propriétaire (`install -d -m` les réécrirait : 750 → 755 au lab,
    # ANR2 7344573585). Le retour ne touche à aucun répertoire.
    local directory
    for directory in "$(dirname "$TOML")" "$(dirname "$DROPIN")"; do
        [ -d "$directory" ] && continue
        install -d -m 0755 -o root -g root "$directory" || fin "ARRET création de $directory" 1
    done
    if [ "$toml_present" = 0 ]; then
        install -m 0644 -o root -g root "$HERE/polaris.toml" "$TOML" || fin "ARRET install de polaris.toml" 1
    fi
    # À partir d'ici, tout échec revient en arrière : `set -e` n'y sort jamais.
    install -m 0644 -o root -g root "$HERE/60-polaris-config.conf" "$DROPIN" \
        || retour 2 "POSE A en échec (install du drop-in), retour A fait" "$exe_before"
    systemctl daemon-reload \
        || retour 2 "POSE A en échec (daemon-reload), retour A fait" "$exe_before"
    systemctl restart "$UNIT" || retour 2 "POSE A en échec (restart), retour A fait" "$exe_before"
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

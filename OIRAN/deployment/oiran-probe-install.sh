#!/bin/sh
# 2.67.42 (lot P, cœur OIRAN-POLARIS #14 7651348778) — installation d'une
# sonde OIRAN à partir de son paquet signé (`oiran-package build`).
#
#   oiran-probe-install.sh install <oiran-probe-VERSION.tar> [--pubkey PEM] [--root R]
#   oiran-probe-install.sh rollback [--root R]
#   oiran-probe-install.sh enroll --bundle <oiran-probe-ID-enroll.tar> [--root R]
#
# 2.67.57 (R1, cœur OIRAN-POLARIS #14 7670286011) — `--bundle` installe le
# paquet d'enrôlement téléchargé depuis l'API (`ca.pem`, `probe.pem`,
# `probe.key`, `deployment.key`, rien d'autre) dans
# R/var/lib/oiran-probe/enroll (0700, fichiers 0600), puis EFFACE le fichier
# téléchargé. Accepté aussi avec `install`. Un paquet refusé n'installe rien.
#
# * Vérifie la SHA-256 (`<tar>.sha256`) puis la signature ed25519
#   (`<tar>.sig`, `openssl pkeyutl -verify -rawin`) avec la clé publique du
#   déploiement (défaut : R/etc/oiran/oiran-probe-signing.pub.pem). Refus :
#   rien n'est écrit.
# * Installe dans R/opt/oiran-probe/releases/<VERSION> ; une release déjà
#   installée avec la même somme est réutilisée (idempotent), avec une autre
#   somme elle est refusée.
# * Lance `<release>/bin/oiran-probe --check` avec R/etc/oiran/probe.env AVANT
#   toute bascule : en échec, le lien `current` ne bouge pas et la release
#   créée par cet appel est retirée.
# * Bascule le lien `current` (atomique) et garde l'ancienne cible dans le lien
#   `previous`, pour `rollback`. Aucune release n'est supprimée.
# * Installe l'unité, et les modèles (env, complément réseau) sans jamais
#   écraser la configuration de l'opérateur.
# * systemd (daemon-reload, restart) seulement sur la vraie racine (R vide).
# * Aucun SSH : la copie du paquet sur la sonde est un geste opérateur.
set -eu

usage() {
    echo "usage: $0 install <package.tar> [--pubkey PEM] [--bundle TAR] [--root R] | enroll --bundle TAR [--root R] | rollback [--root R]" >&2
    exit 2
}

refuse() {
    echo "oiran-probe-install: $1" >&2
    exit "${2:-1}"
}

[ $# -ge 1 ] || usage
command=$1
shift
package=""
if [ "$command" = install ]; then
    [ $# -ge 1 ] || usage
    package=$1
    shift
fi
root=""
pubkey=""
bundle=""
while [ $# -gt 0 ]; do
    case "$1" in
        --root) [ $# -ge 2 ] || usage; root=${2%/}; shift 2 ;;
        --pubkey) [ $# -ge 2 ] || usage; pubkey=$2; shift 2 ;;
        --bundle) [ $# -ge 2 ] || usage; bundle=$2; shift 2 ;;
        *) usage ;;
    esac
done
[ -n "$pubkey" ] || pubkey="$root/etc/oiran/oiran-probe-signing.pub.pem"

base="$root/opt/oiran-probe"
releases="$base/releases"
envfile="$root/etc/oiran/probe.env"

run_check() {
    # --check du binaire de la release $1 avec l'environnement de l'opérateur.
    [ -f "$envfile" ] || { echo "oiran-probe-install: $envfile missing" >&2; return 1; }
    (
        set -a
        # shellcheck disable=SC1090
        . "$envfile"
        set +a
        "$1/bin/oiran-probe" --check
    )
}

restart_service() {
    if [ -z "$root" ] && command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload
        systemctl restart oiran-probe
    else
        echo "oiran-probe-install: systemd skipped (root $root)"
    fi
}

switch_current() {
    # Bascule `current` vers $1 ; l'ancienne cible devient `previous`.
    old=$(readlink "$base/current" 2>/dev/null || true)
    [ "$old" = "$1" ] && return 0
    ln -sfn "$1" "$base/current.next"
    mv -T "$base/current.next" "$base/current"
    if [ -n "$old" ]; then
        ln -sfn "$old" "$base/previous.next"
        mv -T "$base/previous.next" "$base/previous"
    fi
}

install_bundle() {
    # Paquet d'enrôlement : exactement les quatre noms attendus, puis
    # effacement du fichier téléchargé.
    [ -f "$bundle" ] || refuse "bundle $bundle missing"
    names=$(tar -tf "$bundle" 2>/dev/null | sort | tr '\n' ' ') || refuse "BUNDLE_INVALID" 3
    [ "$names" = "ca.pem deployment.key probe.key probe.pem " ] || refuse "BUNDLE_INVALID" 3
    enroll="$root/var/lib/oiran-probe/enroll"
    mkdir -p "$enroll"
    chmod 700 "$enroll"
    bstaging=$(umask 077 && mktemp -d "$enroll/.staging.XXXXXX")
    (umask 077 && tar -xf "$bundle" -C "$bstaging")
    for name in ca.pem probe.pem probe.key deployment.key; do
        chmod 600 "$bstaging/$name"
        mv -f "$bstaging/$name" "$enroll/$name"
    done
    rmdir "$bstaging"
    rm -f -- "$bundle"
    echo "oiran-probe-install: enrollment bundle installed, downloaded file erased"
}

case "$command" in
enroll)
    [ -n "$bundle" ] || usage
    install_bundle
    restart_service
    ;;
install)
    [ -z "$bundle" ] || install_bundle
    [ -f "$package" ] || refuse "package $package missing"
    [ -f "$package.sha256" ] || refuse "checksum $package.sha256 missing"
    [ -f "$package.sig" ] || refuse "signature $package.sig missing"
    [ -f "$pubkey" ] || refuse "public key $pubkey missing"
    expected=$(tr -d ' \n' < "$package.sha256")
    actual=$(sha256sum "$package" | cut -d' ' -f1)
    [ "$expected" = "$actual" ] || refuse "PACKAGE_SHA256_MISMATCH" 3
    openssl pkeyutl -verify -pubin -inkey "$pubkey" -rawin -in "$package" -sigfile "$package.sig" >/dev/null 2>&1 \
        || refuse "PACKAGE_SIGNATURE_INVALID" 3
    # Noms du paquet : relatifs, sans remontée.
    if tar -tf "$package" | grep -Eq '(^/|(^|/)\.\.(/|$))'; then
        refuse "PACKAGE_PATH_INVALID" 3
    fi
    mkdir -p "$releases"
    staging=$(mktemp -d "$base/.staging.XXXXXX")
    trap 'rm -rf "$staging"' EXIT
    tar -xf "$package" -C "$staging"
    version=$(tr -d '\n' < "$staging/VERSION")
    printf '%s' "$version" | grep -Eq '^[0-9][0-9A-Za-z.+-]{0,63}$' || refuse "VERSION_INVALID" 3
    release="$releases/$version"
    created=0
    if [ -d "$release" ]; then
        recorded=$(cat "$release/.package.sha256" 2>/dev/null || true)
        [ "$recorded" = "$actual" ] || refuse "RELEASE_EXISTS_WITH_ANOTHER_PACKAGE: $version" 3
    else
        printf '%s\n' "$actual" > "$staging/.package.sha256"
        mv -T "$staging" "$release"
        created=1
    fi
    if ! run_check "$release"; then
        [ "$created" = 1 ] && rm -rf "$release"
        refuse "CHECK_FAILED: current unchanged" 4
    fi
    switch_current "$release"
    mkdir -p "$root/etc/systemd/system/oiran-probe.service.d" "$root/etc/oiran"
    cp "$release/share/oiran-probe.service" "$root/etc/systemd/system/oiran-probe.service"
    cp "$release/share/oiran-probe.central.conf.example" "$root/etc/systemd/system/oiran-probe.service.d/central.conf.example"
    cp "$release/share/oiran-probe.env.example" "$root/etc/oiran/probe.env.example"
    restart_service
    echo "oiran-probe-install: installed $version"
    ;;
rollback)
    previous=$(readlink "$base/previous" 2>/dev/null || true)
    [ -n "$previous" ] && [ -d "$previous" ] || refuse "NO_PREVIOUS_RELEASE" 5
    run_check "$previous" || refuse "CHECK_FAILED: current unchanged" 4
    switch_current "$previous"
    cp "$previous/share/oiran-probe.service" "$root/etc/systemd/system/oiran-probe.service"
    restart_service
    echo "oiran-probe-install: rolled back to $(basename "$previous")"
    ;;
*)
    usage
    ;;
esac

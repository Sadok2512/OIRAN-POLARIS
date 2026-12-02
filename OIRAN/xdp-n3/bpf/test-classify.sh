#!/usr/bin/env bash
# POLARIS X4a — test hôte de la classification XDP N3 (sans privilège).
# Compile test_classify.c avec ASan et UBSan dans un répertoire temporaire
# privé, l'exécute, puis l'efface. Sortie 0 = PASS.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -O1 -g \
    -fsanitize=address,undefined -fno-sanitize-recover=all \
    -I "$here" "$here/test_classify.c" -o "$work/test_classify"
"$work/test_classify"

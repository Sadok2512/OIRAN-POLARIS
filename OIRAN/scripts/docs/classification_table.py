"""Régénère la table des catégories du chapitre 7 depuis le code.

    python3 OIRAN/scripts/docs/classification_table.py [--check]

Lit `APP_TABLE` (avant 2.67.0 : `APP_CATEGORY_SUFFIXES`) et `APP_CATEGORY_TABLE_VERSION` dans
`OIRAN/oiran-decode/src/n6_traffic.rs` (entrées `(suffixe, catégorie)` ou
`(suffixe, catégorie, application)`) et réécrit le bloc compris entre les
marqueurs `table-categories:debut` et `table-categories:fin` de
`OIRAN/docs/polaris/classification.md`. Avec `--check`, échoue si la page
n'est pas à jour (rien n'est écrit).
"""
import collections
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'oiran-decode' / 'src' / 'n6_traffic.rs'
PAGE = ROOT / 'docs' / 'polaris' / 'classification.md'
START = '<!-- table-categories:debut'
END = '<!-- table-categories:fin -->'


def read_table(text):
    # 2.67.0 : la table s'appelle `APP_TABLE` (avant : `APP_CATEGORY_SUFFIXES`).
    name = 'const APP_TABLE' if 'const APP_TABLE' in text else 'APP_CATEGORY_SUFFIXES'
    start = text.index(name)
    end = text.index('];', start)
    entries = re.findall(r'\(\s*"([^"]+)"\s*,\s*"([^"]+)"\s*(?:,\s*"([^"]+)"\s*)?\)', text[start:end])
    if not entries:
        sys.exit('APP_CATEGORY_SUFFIXES: aucune entrée lue')
    version = re.search(r'APP_CATEGORY_TABLE_VERSION\s*:\s*[^=]+=\s*"?(\d+)"?', text)
    return entries, version.group(1) if version else '?'


def render(entries, version):
    by_category = collections.OrderedDict()
    with_app = any(app for _, _, app in entries)
    for suffix, category, app in entries:
        # 2.67.0 (doc 7.1) — la catégorie « System » de la table est publiée
        # « Infrastructure ».
        category = 'Infrastructure' if category == 'System' else category
        by_category.setdefault(category, []).append((suffix, app))
    lines = [f'Version de la table : {version}.', '']
    if with_app:
        lines += ['| Catégorie | Application | Suffixes |', '|---|---|---|']
        for category, items in by_category.items():
            apps = collections.OrderedDict()
            for suffix, app in items:
                apps.setdefault(app or '—', []).append(suffix)
            for app, suffixes in apps.items():
                lines.append(f'| {category} | {app} | {", ".join(suffixes)} |')
    else:
        lines += ['| Catégorie | Suffixes |', '|---|---|']
        for category, items in by_category.items():
            lines.append(f'| {category} | {", ".join(suffix for suffix, _ in items)} |')
    return lines


def main():
    entries, version = read_table(SOURCE.read_text(encoding='utf-8'))
    page = PAGE.read_text(encoding='utf-8')
    head, rest = page.split(START, 1)
    marker_line, rest = rest.split('\n', 1)
    _, tail = rest.split(END, 1)
    updated = head + START + marker_line + '\n' + '\n'.join(render(entries, version)) + '\n' + END + tail
    if '--check' in sys.argv:
        if updated != page:
            sys.exit('classification.md : table des catégories à régénérer')
        print('classification.md : table à jour')
        return
    PAGE.write_text(updated, encoding='utf-8')
    print(f'{len(entries)} suffixes, version {version}')


if __name__ == '__main__':
    main()

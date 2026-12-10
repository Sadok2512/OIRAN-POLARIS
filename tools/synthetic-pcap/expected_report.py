"""Tableaux « obtenu / attendu » de la recette des données fictives.

    python3 expected_report.py <répertoire de sortie de generate.py> > attendus.md

Lit uniquement les manifestes `<scénario>.expected.json` : aucune valeur n'est
recalculée ici, chaque attendu est celui que le générateur a écrit avec les
pcap. La colonne « Obtenu » reste vide, à remplir depuis l'Analyzer.
"""
import glob
import json
import os
import sys

APP_NAMES = {
    'APP-001': 'Video', 'APP-002': 'Voix et visio OTT', 'APP-003': 'Messaging',
    'APP-004': 'Social', 'APP-005': 'Web', 'APP-006': 'Téléchargement et cloud',
    'APP-007': 'Gaming', 'APP-008': 'VPN et tunnel', 'APP-009': 'Infrastructure',
    'APP-010': 'Non classé',
}
TRP_NAMES = {
    'TRP-002': ('Délai SYN → SYN-ACK', 'value_ms', 'ms'),
    'TRP-003': ('Délai SYN-ACK → ACK', 'value_ms', 'ms'),
    'TRP-004': ('Taux de retransmission', 'value', 'ratio'),
    'TRP-005': ('Taux de segments hors ordre', 'value', 'ratio'),
    'TRP-006': ('Fenêtres nulles par flux', 'value', 'ratio'),
    'TRP-007': ('Taux de RST', 'value', 'ratio'),
    'TRP-008': ('Taux d\'ouverture réussie', 'value', 'ratio'),
}


# Sessions LTE attendues selon la version de l'Analyzer (le manifeste ne les
# prédit pas : `analyzer_sessions` = null). Avant 2.66.6, chaque handover coupe
# la session (contexte par `enb_ue_s1ap_id`) ; à partir de 2.66.6, l'arête
# `lte-handover-continuity` en fait une seule session par UE (cœur
# OIRAN-POLARIS #14 7598701347, diagnostic CLAUDE2 7598632866 / 7598638832).
LTE_SESSIONS_BY_VERSION = {
    '4g-attach-ho-detach': {'before_2_66_6': 4, 'from_2_66_6': 1},
    '4g-x2-path-switch': {'before_2_66_6': 3, 'from_2_66_6': 1},
}


def expected_sessions(manifest) -> str:
    """Attendu de la colonne « Sessions » : le manifeste, sinon la règle par version."""
    sessions = manifest['expected'].get('analyzer_sessions')
    if sessions is not None:
        return fmt(sessions)
    rule = LTE_SESSIONS_BY_VERSION.get(manifest['scenario_id'])
    if rule:
        ues = manifest['expected']['ue_count']
        return f'{rule["from_2_66_6"] * ues} (Analyzer 2.66.6 et plus) ; {rule["before_2_66_6"] * ues} avant'
    return '— (non prédit)'


def fmt(value):
    if value is None:
        return '`null`'
    if isinstance(value, float):
        return f'{value:.6f}'.rstrip('0').rstrip('.')
    return str(value)


def table(header, rows):
    out = ['| ' + ' | '.join(header) + ' |', '|' + '---|' * len(header)]
    out += ['| ' + ' | '.join(str(cell) for cell in row) + ' |' for row in rows]
    return out


def scenario(manifest):
    e = manifest['expected']
    name = manifest['scenario_id']
    out = [f'## {name}', '']
    out.append(f'Technologie : {manifest.get("technology", "—")} · UE : {e.get("ue_count", "—")} · '
               f'graine : {manifest.get("seed")} · générateur {manifest.get("generator_version")}')
    out.append('')
    out += table(['Sessions', 'Attendu', 'Obtenu'],
                 [['nombre de sessions (`POST /datasets/synthetic`)', expected_sessions(manifest), '']])
    out.append('')
    procedures = e.get('procedures') or {}
    if procedures:
        out += table(['Procédure (générateur)', 'Occurrences attendues', 'Obtenu'],
                     [[f'`{key}`', value, ''] for key, value in sorted(procedures.items())])
        out.append('')
    ledger = e.get('ledger') or {}
    if ledger:
        defect = e.get('ledger_with_defect') or {}
        rows = []
        for proc, outcome in sorted(ledger.items()):
            wrong = defect.get(proc, {})
            for key in ('success', 'failure', 'pending'):
                rows.append([f'`{proc}`', key, outcome.get(key, 0), wrong.get(key, '—'), ''])
        out.append('Registre des procédures (`GET /sessions/<id>/procedures`, cumul du dataset) :')
        out.append('')
        out += table(['Procédure (Analyzer)', 'Issue', 'Attendu', 'Valeur si la règle est fautive', 'Obtenu'], rows)
        out.append('')
    causes = e.get('causes') or []
    if causes:
        out += table(['Cause (domaine / type / valeur)', 'Occurrences attendues', 'Obtenu'],
                     [[f'{c["domain"]} / {c["kind"]} / {c["value"]}', c['count'], ''] for c in causes])
        out.append('')
    tcp = (e.get('tcp') or {}).get('kpi') or {}
    if tcp:
        rows = []
        for code, (label, key, unit) in TRP_NAMES.items():
            kpi = tcp.get(code)
            if kpi is None:
                rows.append([code, label, '`null`', '', ''])
                continue
            detail = ', '.join(f'{k}={fmt(v)}' for k, v in kpi.items() if k != key)
            rows.append([code, label, f'{fmt(kpi[key])} {unit}'.strip(), detail, ''])
        out.append('KPI de transport (`GET /kpi/series?kpi=<code>`, dataset entier) :')
        out.append('')
        out += table(['KPI', 'Libellé', 'Attendu', 'Détail', 'Obtenu'], rows)
        out.append('')
    classification = (e.get('classification') or {}).get('kpi') or {}
    if classification:
        rows = []
        for code, label in APP_NAMES.items():
            kpi = classification.get(code)
            if kpi is None:
                rows.append([code, label, '`null`', '—', '—', '—', ''])
                continue
            rows.append([code, label, kpi['value_bytes'], kpi['flows'], kpi['sessions'],
                         fmt(kpi['throughput_mbps']), ''])
        out.append('KPI APP (`GET /kpi/series?kpi=<code>`) :')
        out.append('')
        out += table(['KPI', 'Classe', 'Octets attendus', 'Flux', 'Sessions', 'Débit (Mbit/s)', 'Obtenu'], rows)
        out.append('')
    return out


def main(root):
    manifests = [json.load(open(path, encoding='utf-8'))
                 for path in sorted(glob.glob(os.path.join(root, '*', '*.expected.json')))]
    if not manifests:
        sys.exit(f'aucun manifeste sous {root}')
    versions = sorted({m.get('generator_version') for m in manifests})
    out = ['# Recette des données fictives : obtenu / attendu', '']
    out.append(f'Générateur {", ".join(versions)} · {len(manifests)} scénarios. '
               'Les attendus sont recopiés des manifestes, sans recalcul. '
               'La colonne « Obtenu » se remplit depuis l\'Analyzer, un dataset à la fois.')
    out.append('')
    rows = [[m['scenario_id'], m.get('technology', '—'), expected_sessions(m), ''] for m in manifests]
    out += table(['Scénario', 'Technologie', 'Sessions attendues', 'Sessions obtenues'], rows)
    out.append('')
    for manifest in manifests:
        out += scenario(manifest)
    print('\n'.join(out))


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else 'OUT')

#!/usr/bin/env python3
"""Générateur de pcap fictifs OIRAN (outil hors service).

    python3 generate.py --out DIR [--seed 1] [--ues 10] [--scenario NOM ...]
    python3 generate.py --check FICHIER.pcap ...

Pour chaque scénario, un répertoire `DIR/<scénario>/` : un pcap par interface
(`N2.pcap`, `N3.pcap`…, chaque fichier ne porte qu'une interface) et
`<scénario>.expected.json` — la forme de `inbox/<scénario>/` de la 2.62.0
(plan CLAUDE2 OIRAN-POLARIS #14 7561184603 §1).
Le pcap est contrôlé avant écriture (`synthpcap.check`) ; tout écart
(IP hors RFC 5737, IMSI hors 00101, IMEI, NAS protégé, trame non lue)
fait échouer la génération (code 2). Même graine ⇒ même SHA-256.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from synthpcap import check, manifest  # noqa: E402
from synthpcap.scenarios import SCENARIOS  # noqa: E402


def generate(scenario_id: str, seed: int, ues: int):
    trace, expected = SCENARIOS[scenario_id](seed, ues)
    files = {}
    pcaps = {interface: writer.to_bytes() for interface, writer in sorted(trace.writers.items())}
    # 0.9.0 — les fichiers d'un même plan (`plane_of`) sont contrôlés ensemble.
    checked = check.check_files(pcaps, getattr(trace, 'plane_of', {}))
    for interface, pcap in pcaps.items():
        errors = checked[interface]
        if errors:
            raise SystemExit(f'{scenario_id}/{interface}: check failed:\n  ' + '\n  '.join(errors[:20]))
        files[interface] = (f'{interface}.pcap', pcap)
    return files, manifest.build(scenario_id, seed, files, trace, expected)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--out')
    parser.add_argument('--seed', type=int, default=1)
    parser.add_argument('--ues', type=int, default=10)
    parser.add_argument('--scenario', action='append', choices=sorted(SCENARIOS))
    parser.add_argument('--check', nargs='+', metavar='PCAP')
    args = parser.parse_args(argv)
    if args.check:
        failed = 0
        for path in args.check:
            with open(path, 'rb') as handle:
                # 0.7.4 — l'interface vient du nom du fichier (`N6.pcap`…).
                errors = check.check_pcap(handle.read(), os.path.splitext(os.path.basename(path))[0])
            print(f'{path}: {"OK" if not errors else "FAIL"}')
            for error in errors[:20]:
                print(f'  {error}')
            failed += bool(errors)
        return 2 if failed else 0
    if not args.out:
        parser.error('--out is required to generate')
    os.makedirs(args.out, exist_ok=True)
    for scenario_id in args.scenario or sorted(SCENARIOS):
        files, doc = generate(scenario_id, args.seed, args.ues)
        directory = os.path.join(args.out, scenario_id)
        os.makedirs(directory, exist_ok=True)
        for name, pcap in files.values():
            with open(os.path.join(directory, name), 'wb') as handle:
                handle.write(pcap)
        with open(os.path.join(directory, f'{scenario_id}.expected.json'), 'w') as handle:
            json.dump(doc, handle, indent=2, sort_keys=True)
            handle.write('\n')
        for entry in doc['files']:
            print(f'{scenario_id}/{entry["path"]}: {entry["packet_count"]} packets sha256={entry["sha256"]}')
    return 0


if __name__ == '__main__':
    sys.exit(main())

#!/usr/bin/env python3
"""Générateur de pcap fictifs OIRAN (outil hors service).

    python3 generate.py --out DIR [--seed 1] [--ues 10] [--scenario NOM ...]
    python3 generate.py --check FICHIER.pcap ...

Pour chaque scénario : `DIR/<scénario>.pcap` et `DIR/<scénario>.expected.json`.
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
    pcap = trace.pcap.to_bytes()
    errors = check.check_pcap(pcap)
    if errors:
        raise SystemExit(f'{scenario_id}: check failed:\n  ' + '\n  '.join(errors[:20]))
    name = f'{scenario_id}.pcap'
    return pcap, manifest.build(scenario_id, seed, name, pcap, trace, expected)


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
                errors = check.check_pcap(handle.read())
            print(f'{path}: {"OK" if not errors else "FAIL"}')
            for error in errors[:20]:
                print(f'  {error}')
            failed += bool(errors)
        return 2 if failed else 0
    if not args.out:
        parser.error('--out is required to generate')
    os.makedirs(args.out, exist_ok=True)
    for scenario_id in args.scenario or sorted(SCENARIOS):
        pcap, doc = generate(scenario_id, args.seed, args.ues)
        with open(os.path.join(args.out, f'{scenario_id}.pcap'), 'wb') as handle:
            handle.write(pcap)
        with open(os.path.join(args.out, f'{scenario_id}.expected.json'), 'w') as handle:
            json.dump(doc, handle, indent=2, sort_keys=True)
            handle.write('\n')
        print(f'{scenario_id}: {doc["files"][0]["packet_count"]} packets sha256={doc["files"][0]["sha256"]}')
    return 0


if __name__ == '__main__':
    sys.exit(main())

"""0.9.2 — `5g-nas-segment-bench` : le banc NAS de la 0.8.0, avec des copies
du N2 et du SBI coupées entre deux UE (cœur OIRAN-POLARIS #17 r296, r297 ;
Analyzer 2.68.1).

* `N2.pcap`, `SBI.pcap`, `N3.pcap`, `N4.pcap`, `N6.pcap` : ceux de
  `5g-nas-ciphered-bench` à la même graine et au même nombre d'UE ;
* `N2-1.pcap`, `N2-2.pcap` : le N2 coupé au début de l'attache de l'UE
  `ues // 2` (NG Setup et premiers UE, puis les autres) ;
* `SBI-1.pcap`, `SBI-2.pcap` : le SBI coupé au même instant.

Ce sont des copies : chaque trame d'une copie est une trame de `N2.pcap` ou
de `SBI.pcap`, octet pour octet. L'Analyzer rejoue trois variantes : A (N2 et
SBI entiers), B (N2 coupé, SBI entier), C (N2 et SBI coupés). Clés : jeu de
test 1 de TS 35.208 seulement, comme le banc NAS.
"""
from .nas_bench import nas_ciphered_bench
from .pcapw import PcapWriter
from .scenarios import BASE_EPOCH_US, UE_SPACING_MS


def _cut(writer, boundary_us):
    frames = sorted(writer.frames)
    parts = []
    for keep in (lambda ts: ts < boundary_us, lambda ts: ts >= boundary_us):
        part = PcapWriter()
        part.frames = [(ts, index, frame) for index, (ts, _o, frame) in enumerate(f for f in frames if keep(f[0]))]
        parts.append(part)
    return parts


def nas_segment_bench(seed: int, ues: int) -> tuple:
    trace, expected = nas_ciphered_bench(seed, ues)
    boundary_us = BASE_EPOCH_US + (100 + (ues // 2) * UE_SPACING_MS) * 1000
    copies = {}
    for plane in ('N2', 'SBI'):
        first, second = _cut(trace.writers[plane], boundary_us)
        trace.writers[f'{plane}-1'] = first
        trace.writers[f'{plane}-2'] = second
        copies[f'{plane}-1.pcap'] = plane
        copies[f'{plane}-2.pcap'] = plane
    trace.plane_of = {name[:-len('.pcap')]: plane for name, plane in copies.items()}
    expected['segments'] = {
        # Fichier -> plan ; ces fichiers sont des copies coupées de N2.pcap et
        # SBI.pcap : un oracle ne les compte pas une seconde fois.
        'copies': copies,
        'cuts': {'N2': ['N2-1.pcap', 'N2-2.pcap'], 'SBI': ['SBI-1.pcap', 'SBI-2.pcap']},
        'boundary_ue': ues // 2,
        # Ce que l'Analyzer doit donner dans chaque variante.
        'variants': {'A': {'N2': ['N2.pcap'], 'SBI': ['SBI.pcap']},
                     'B': {'N2': ['N2-1.pcap', 'N2-2.pcap'], 'SBI': ['SBI.pcap']},
                     'C': {'N2': ['N2-1.pcap', 'N2-2.pcap'], 'SBI': ['SBI-1.pcap', 'SBI-2.pcap']}},
    }
    return trace, expected

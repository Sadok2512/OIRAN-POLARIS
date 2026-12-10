"""0.7.5 — scénario `ims-rtp-impaired` : appels voix IMS dont le média RTP est
perturbé de façon connue (pertes, désordre, gigue), avec les valeurs exactes
que `decoder-rtp` doit publier par flux (`packets`, `loss_count`,
`loss_apparent`, `jitter_ns`).

Le modèle `expected_flow` reproduit pas à pas `decoder-rtp`
(`OIRAN/decoder-rtp/src/lib.rs`, `SequenceTracker::observe`, `observe_rtp`,
`finish`) : suite RFC 3550 annexe A.1, gigue RFC 3550 §6.4.1 calculée en
ticks d'horloge RTP, en entiers, divisions tronquées vers zéro comme en Rust.
"""
import struct

from . import scenarios as SC
from . import sip as SIP
from .fiction import PCSCF_IP

RTP_PAYLOAD_TYPE = 116          # SDP : a=rtpmap:116 AMR-WB/16000/1
RTP_CLOCK_HZ = 16_000
FRAME_MS = 20
TICKS_PER_FRAME = RTP_CLOCK_HZ * FRAME_MS // 1000   # 320
PACKETS_PER_FLOW = 250          # 5 s de voix par sens
MEDIA_DELAY_MS = 40             # après le 200 OK vu par l'appelant
CALLER_MEDIA_PORT = 40_000      # SIP.invite : 40000 + 2k (offre)
CALLEE_MEDIA_PORT = 42_000      # _ims_call : 42000 + 2k (réponse)

MAX_DROPOUT = 3_000             # decoder-rtp, RFC 3550 annexe A.1
MAX_MISORDER = 100

# Une famille par appel (l'appel k prend la famille k modulo 5). Le sens
# appelant -> appelé est perturbé ; le sens retour reste propre.
LOST = (10, 11, 50, 100, 150, 151, 152, 200)
SWAPPED = (20, 60, 120, 180, 220)          # le paquet i+1 arrive avant i
JITTER_MS = (0, 7, 2, 11, 4, 9)            # retard d'arrivée, cyclique (< 20 ms : ordre conservé)
FAMILIES = ('clean', 'loss', 'reorder', 'jitter', 'loss_jitter')


AMR_WB_MODE = 8                 # 23,85 kbit/s
AMR_WB_SPEECH_BITS = 477        # RFC 4867, tableau des modes AMR-WB


def amr_wb_frame(seq: int) -> bytes:
    """Une trame AMR-WB en mode « bandwidth-efficient » (RFC 4867 §4.3, le
    mode par défaut du SDP sans `octet-align`) : CMR = 15 (aucune demande),
    F = 0, FT = 8, Q = 1, puis 477 bits de parole (opaques, déterministes),
    complétés à l'octet. 61 octets."""
    bits = '1111' + '0' + format(AMR_WB_MODE, '04b') + '1'
    bits += ''.join('1' if ((seq * 31 + i) * 2654435761 >> 7) & 1 else '0' for i in range(AMR_WB_SPEECH_BITS))
    bits += '0' * (-len(bits) % 8)
    return int(bits, 2).to_bytes(len(bits) // 8, 'big')


def rtp_packet(seq: int, timestamp: int, ssrc: int) -> bytes:
    header = struct.pack('!BBHII', 0x80, RTP_PAYLOAD_TYPE, seq & 0xFFFF, timestamp & 0xFFFFFFFF, ssrc)
    return header + amr_wb_frame(seq)


def schedule(family: str, start_us: int, first_seq: int, first_ts: int):
    """Paquets dans l'ordre d'ARRIVÉE : (arrivée µs, numéro, horodatage RTP)."""
    out = []
    for i in range(PACKETS_PER_FLOW):
        if family in ('loss', 'loss_jitter') and i in LOST:
            continue
        delay_ms = JITTER_MS[i % len(JITTER_MS)] if family in ('jitter', 'loss_jitter') else 0
        out.append([start_us + (i * FRAME_MS + delay_ms) * 1000, first_seq + i, first_ts + i * TICKS_PER_FRAME, i])
    if family == 'reorder':
        for i in SWAPPED:
            a = next(n for n, p in enumerate(out) if p[3] == i)
            b = a + 1
            # Échange des contenus, pas des instants : i+1 arrive au créneau de i.
            out[a][1:], out[b][1:] = out[b][1:], out[a][1:]
    return [(arrival, seq & 0xFFFF, ts & 0xFFFFFFFF) for arrival, seq, ts, _i in out]


def _trunc_div(a: int, b: int) -> int:
    """Division entière tronquée vers zéro (Rust), pas vers -inf (Python)."""
    q = abs(a) // abs(b)
    return q if (a >= 0) == (b > 0) else -q


def expected_flow(packets) -> dict:
    """Ce que `decoder-rtp` publie pour un flux reçu dans cet ordre."""
    extent = None            # (first, last), étendus au-delà de 16 bits
    closed_expected = 0
    resume_at = None
    unplaced = 0
    last_ts = last_arrival = None
    jitter = None
    for arrival_us, seq, ts in packets:
        arrival_ns = arrival_us * 1000
        if extent is None:
            extent = [seq, seq]
            step = 'start'
        else:
            first, last = extent
            advance = (seq - last) & 0xFFFF
            if advance < MAX_DROPOUT:
                extent[1] = last + advance
                step = 'placed'
            else:
                behind = (last - seq) & 0xFFFF
                if behind < MAX_MISORDER:
                    if first - (last - behind) > 0:
                        unplaced += 1
                    step = 'placed'
                elif resume_at != seq:
                    resume_at = (seq + 1) & 0xFFFF
                    unplaced += 1
                    step = 'jump'
                else:
                    closed_expected += last - first + 1
                    unplaced -= 1
                    resume_at = None
                    extent = [seq - 1, seq]
                    step = 'start'
        if step == 'placed' and last_ts is not None and last_arrival is not None:
            r_ticks = _trunc_div((arrival_ns - last_arrival) * RTP_CLOCK_HZ, 1_000_000_000)
            s_delta = (ts - last_ts) & 0xFFFFFFFF
            if s_delta >= 0x80000000:
                s_delta -= 0x1_0000_0000
            d = abs(r_ticks - s_delta)
            prev = jitter or 0
            jitter = max(0, prev + _trunc_div(d - prev, 16))
        if step != 'jump':
            last_ts, last_arrival = ts, arrival_ns
    received = len(packets)
    expected = closed_expected + extent[1] - extent[0] + 1
    placed = received - unplaced
    jitter_ns = None if jitter is None else jitter * 1_000_000_000 // RTP_CLOCK_HZ
    return {
        'packets': received,
        'expected_packets': expected,
        'loss_count': max(0, expected - placed),
        'loss_apparent': expected - placed,
        'jitter_rtp_ticks': jitter,
        'jitter_ns': jitter_ns,
        'jitter_clock_rate_hz': RTP_CLOCK_HZ,
        'codec_payload_type': RTP_PAYLOAD_TYPE,
    }


def rtp_impaired(seed: int, ues: int) -> tuple:
    """IMS : comme `ims-register-call` (REGISTER, appel AMR-WB par le P-CSCF),
    puis 5 s de média RTP dans chaque sens, entre les adresses et ports des
    SDP de l'offre et de la réponse. Une famille de perturbation par appel.
    Fichiers `N2.pcap` et `IMS.pcap` (SIP sur UDP 5060, RTP sur les ports SDP)."""
    if ues < 2:
        raise ValueError('ims-rtp-impaired needs at least 2 UEs')
    trace, expected = SC.ims_register_call(seed, ues)
    ims_start = 100 + ues * SC.UE_SPACING_MS + 1_000
    members = trace.ues
    flows = []
    for k in range(ues // 2):
        caller, callee = members[2 * k], members[2 * k + 1]
        family = FAMILIES[k % len(FAMILIES)]
        call_start = ims_start + 10_000 + k * 30_000
        answer = call_start + SC.IMS_RINGING_MS + SC.IMS_ANSWER_MS
        start_us = SC.BASE_EPOCH_US + (answer + MEDIA_DELAY_MS) * 1000
        legs = (
            ('caller_to_callee', caller['ue_ip'], CALLER_MEDIA_PORT + 2 * k,
             callee['ue_ip'], CALLEE_MEDIA_PORT + 2 * k, family),
            ('callee_to_caller', callee['ue_ip'], CALLEE_MEDIA_PORT + 2 * k,
             caller['ue_ip'], CALLER_MEDIA_PORT + 2 * k, 'clean'),
        )
        for direction, src, sport, dst, dport, leg_family in legs:
            ssrc = trace.fiction.rng.getrandbits(32)
            first_seq = trace.fiction.rng.randrange(0, 0x10000 - PACKETS_PER_FLOW - 1)
            first_ts = trace.fiction.rng.getrandbits(31)
            packets = schedule(leg_family, start_us + (5_000 if direction == 'callee_to_caller' else 0),
                               first_seq, first_ts)
            for arrival_us, seq, ts in packets:
                trace.writer('IMS').add_udp(arrival_us, src, sport, dst, dport, rtp_packet(seq, ts, ssrc))
            flow = {'call': k, 'direction': direction, 'family': leg_family,
                    'source_port': sport, 'destination_port': dport, 'sent': PACKETS_PER_FLOW}
            flow.update(expected_flow(packets))
            flows.append(flow)
    expected['rtp'] = {
        'flows': flows,
        'families': {
            'clean': 'aucune perturbation',
            'loss': f'{len(LOST)} paquets jamais émis (numéros {list(LOST)} de la suite)',
            'reorder': f'{len(SWAPPED)} paires échangées : le paquet i+1 arrive au créneau de i (i = {list(SWAPPED)})',
            'jitter': f'retard d\'arrivée cyclique {list(JITTER_MS)} ms, ordre conservé',
            'loss_jitter': 'pertes et gigue ensemble',
        },
        'model': 'OIRAN/decoder-rtp/src/lib.rs : SequenceTracker::observe, observe_rtp, finish (RFC 3550 A.1, 6.4.1)',
        'kpi': {'VOX-007': None, 'VOX-008': None,
                'note': 'VOX-007 et VOX-008 sont « non décodé » au catalogue : la valeur reste null ; '
                        'les valeurs par flux ci-dessus sont celles des events RTP publiés'},
    }
    expected['procedures']['rtp_flows'] = len(flows)
    expected['rtp_packets'] = sum(flow['packets'] for flow in flows)
    return trace, expected

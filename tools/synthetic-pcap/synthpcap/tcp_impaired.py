"""0.7.1 — `n6-tcp-impaired` : trafic TCP perturbé sur N3 (ordre du cœur
OIRAN-POLARIS #14 7583734280, demande de Sadok).

Par UE : Registration, session PDU, puis sept flux TCP vers le serveur N6
fictif (port 443), un par famille de perturbation, en nombre connu :

| Famille | Flux | Ce que voit la sonde N3 |
|---|---|---|
| `loss` | 1 | 10 segments DL ; le 5 est perdu après la sonde (3 ACK dupliqués, retransmission rapide), le 10 aussi (retransmis sur RTO, 200 ms) |
| `out_of_order` | 1 | 6 segments DL livrés dans l'ordre 1, 2, 4, 3, 5, 6 (le 3 en retard de 1 ms) |
| `duplicate_ack` | 1 | 4 segments DL, puis 3 ACK dupliqués de l'UE, sans perte |
| `zero_window` | 1 | l'UE annonce deux fois `win=0`, puis rouvre (mise à jour de fenêtre) |
| `rst` | 1 | flux fermé par un RST du serveur après les données |
| `syn_unanswered` | 1 | SYN sans SYN/ACK, répété à +1 s et +3 s |
| `syn_rst` | 1 | SYN suivi d'un RST du serveur |

Toutes les ouvertures réussies ont SYN → SYN/ACK = 40 ms (côté réseau) et
SYN/ACK → ACK = 25 ms (côté UE).

Le manifeste `expected.tcp` donne :
- les comptes par famille, calculés en écrivant ;
- `kpi` : la valeur EXACTE de TRP-002 à TRP-008 selon la règle de l'Analyzer
  `ad5a4e4` (`oiran-decode` `n6_traffic.rs` `TransportQuality::observe_tcp`,
  `apps/api` `kpi_series.rs` `TransportKpi::counts`), avec numérateur et
  dénominateur ;
- `truth` : quand la règle de la sonde (sans réassemblage) diffère de la
  réalité, la valeur réelle (le segment 3 du flux `out_of_order` comble un
  trou : la règle le compte comme retransmission, ce n'en est pas une) ;
- `tshark` : les compteurs `tcp.analysis.*` et `tcp.flags.reset` attendus,
  contrôlés par l'oracle indépendant.

Hors scénario, déclaré : les pertes GTP-U sur N3 (trous de séquence GTP-U),
les G-PDU générés ne portant pas de numéro de séquence (S = 0).
"""
from . import userplane as U
from .fiction import N6_SERVER_IP
from .scenarios import PDU_ACCEPT_MS, REG_ACCEPT_MS, UE_SPACING_MS, Trace, _new_ue, _ng_setup, _register_and_pdu

SERVER_PORT = 443
SYN_TO_SYNACK_MS = 40
SYNACK_TO_ACK_MS = 25
SEGMENT_BYTES = 1_000
REQUEST_BYTES = 300
RTO_MS = 200
SYN_RETRIES_MS = (1_000, 3_000)
FAMILIES = ('loss', 'out_of_order', 'duplicate_ack', 'zero_window', 'rst', 'syn_unanswered', 'syn_rst')
FLOW_SPACING_MS = 5_000


class _Flow:
    """Un flux TCP de l'UE vers le serveur N6 ; tient les numéros de séquence
    et les comptes de la règle de l'Analyzer, segment par segment."""

    def __init__(self, trace: Trace, ue: dict, sport: int, stats: dict):
        self.trace, self.ue, self.sport, self.stats = trace, ue, sport, stats
        self.cseq, self.sseq = 1_000, 7_000
        # Règle `observe_tcp` : fin la plus haute par sens (UL, DL).
        self.highest = [None, None]

    def _send(self, t: int, uplink: bool, seq: int, ack: int, flags: int, data: bytes = b'', window: int = 65535):
        ue_ip = self.ue['ue_ip']
        src, dst, sp, dp = ((ue_ip, N6_SERVER_IP, self.sport, SERVER_PORT) if uplink
                            else (N6_SERVER_IP, ue_ip, SERVER_PORT, self.sport))
        self.trace.user_plane(t, self.ue, uplink, 'https',
                              U.tcp(src, dst, sp, dp, seq, ack, flags, data, self.trace.next_ident(), window))
        if window == 0 and not flags & (U.TCP_RST | U.TCP_SYN):
            self.stats['zero_window'] += 1
        if data:
            self.stats['data_segments'] += 1
            direction = 0 if uplink else 1
            end = (seq + len(data)) & 0xFFFFFFFF
            highest = self.highest[direction]
            if highest is None:
                self.highest[direction] = end
            elif ((seq - highest) & 0xFFFFFFFF) and ((seq - highest) & 0xFFFFFFFF) < 0x80000000:
                self.stats['out_of_order'] += 1
                self.highest[direction] = end
            elif ((end - highest) & 0xFFFFFFFF) == 0 or ((end - highest) & 0xFFFFFFFF) >= 0x80000000:
                self.stats['retransmissions'] += 1
            else:
                self.highest[direction] = end

    def handshake(self, t: int) -> int:
        self._send(t, True, self.cseq, 0, U.TCP_SYN)
        self._send(t + SYN_TO_SYNACK_MS, False, self.sseq, self.cseq + 1, U.TCP_SYN | U.TCP_ACK)
        self._send(t + SYN_TO_SYNACK_MS + SYNACK_TO_ACK_MS, True, self.cseq + 1, self.sseq + 1, U.TCP_ACK)
        self.cseq += 1
        self.sseq += 1
        self.stats['syn_flows'] += 1
        self.stats['established'] += 1
        self.stats['rtt_network_ms'].append(SYN_TO_SYNACK_MS)
        self.stats['rtt_ue_ms'].append(SYNACK_TO_ACK_MS)
        return t + SYN_TO_SYNACK_MS + SYNACK_TO_ACK_MS

    def request(self, t: int):
        self._send(t, True, self.cseq, self.sseq, U.TCP_ACK | U.TCP_PSH, bytes(REQUEST_BYTES))
        self.cseq += REQUEST_BYTES

    def down(self, t: int, index: int, base: int):
        """Segment DL n° `index` (1-based) à partir de la séquence `base`."""
        seq = base + (index - 1) * SEGMENT_BYTES
        self._send(t, False, seq, self.cseq, U.TCP_ACK | U.TCP_PSH, bytes(SEGMENT_BYTES))

    def ack(self, t: int, ack: int, window: int = 65535):
        self._send(t, True, self.cseq, ack, U.TCP_ACK, window=window)

    def close(self, t: int):
        self._send(t, True, self.cseq, self.sseq, U.TCP_ACK | U.TCP_FIN)
        self._send(t + 5, False, self.sseq, self.cseq + 1, U.TCP_ACK | U.TCP_FIN)
        self._send(t + 10, True, self.cseq + 1, self.sseq + 1, U.TCP_ACK)


def _loss(flow: _Flow, t: int, tshark: dict):
    t = flow.handshake(t)
    flow.request(t + 5)
    base = flow.sseq
    end = lambda n: base + n * SEGMENT_BYTES
    for n in range(1, 5):
        flow.down(t + 10 + n, n, base)
    flow.ack(t + 16, end(4))
    for n in range(5, 9):
        flow.down(t + 16 + n, n, base)          # le 5 est perdu APRÈS la sonde
    for k in range(3):
        flow.ack(t + 30 + k, end(4))            # 3 ACK dupliqués (reçus 6, 7, 8)
    tshark['duplicate_ack'] += 3
    flow.down(t + 34, 5, base)                  # retransmission rapide
    tshark['retransmission'] += 1
    flow.ack(t + 36, end(8))
    flow.down(t + 38, 9, base)
    flow.down(t + 39, 10, base)                 # perdu après la sonde
    flow.ack(t + 42, end(9))
    flow.down(t + 39 + RTO_MS, 10, base)        # retransmission sur RTO
    tshark['retransmission'] += 1
    flow.sseq = end(10)
    flow.ack(t + 45 + RTO_MS, end(10))
    flow.close(t + 50 + RTO_MS)


def _out_of_order(flow: _Flow, t: int, tshark: dict, truth: dict):
    t = flow.handshake(t)
    flow.request(t + 5)
    base = flow.sseq
    for offset, n in enumerate((1, 2, 4, 3, 5, 6)):
        flow.down(t + 10 + offset, n, base)
    tshark['out_of_order'] += 1
    truth['out_of_order'] += 1
    flow.sseq = base + 6 * SEGMENT_BYTES
    flow.ack(t + 20, flow.sseq)
    flow.close(t + 25)


def _duplicate_ack(flow: _Flow, t: int, tshark: dict):
    t = flow.handshake(t)
    flow.request(t + 5)
    base = flow.sseq
    for n in range(1, 5):
        flow.down(t + 10 + n, n, base)
    flow.sseq = base + 4 * SEGMENT_BYTES
    flow.ack(t + 20, flow.sseq)
    for k in range(3):
        flow.ack(t + 25 + 5 * k, flow.sseq)
    tshark['duplicate_ack'] += 3
    flow.close(t + 45)


def _zero_window(flow: _Flow, t: int, tshark: dict):
    t = flow.handshake(t)
    flow.request(t + 5)
    base = flow.sseq
    for n in range(1, 4):
        flow.down(t + 10 + n, n, base)
    flow.ack(t + 20, base + 3 * SEGMENT_BYTES, window=0)
    flow.ack(t + 120, base + 3 * SEGMENT_BYTES)        # réouverture
    for n in (4, 5):
        flow.down(t + 120 + n, n, base)
    flow.ack(t + 130, base + 5 * SEGMENT_BYTES, window=0)
    flow.ack(t + 230, base + 5 * SEGMENT_BYTES)        # réouverture
    tshark['zero_window'] += 2
    tshark['window_update'] += 2
    flow.sseq = base + 5 * SEGMENT_BYTES
    flow.close(t + 235)


def _rst(flow: _Flow, t: int, tshark: dict):
    t = flow.handshake(t)
    flow.request(t + 5)
    base = flow.sseq
    for n in range(1, 4):
        flow.down(t + 10 + n, n, base)
    flow.sseq = base + 3 * SEGMENT_BYTES
    flow.ack(t + 20, flow.sseq)
    flow._send(t + 25, False, flow.sseq, flow.cseq, U.TCP_RST | U.TCP_ACK)
    flow.stats['rst'] += 1
    tshark['reset'] += 1


def _syn_unanswered(flow: _Flow, t: int, tshark: dict):
    flow._send(t, True, flow.cseq, 0, U.TCP_SYN)
    for delay in SYN_RETRIES_MS:
        flow._send(t + delay, True, flow.cseq, 0, U.TCP_SYN)
        tshark['retransmission'] += 1
    flow.stats['syn_flows'] += 1


def _syn_rst(flow: _Flow, t: int, tshark: dict):
    flow._send(t, True, flow.cseq, 0, U.TCP_SYN)
    flow._send(t + SYN_TO_SYNACK_MS, False, 0, flow.cseq + 1, U.TCP_RST | U.TCP_ACK)
    flow.stats['syn_flows'] += 1
    flow.stats['rst'] += 1
    tshark['reset'] += 1


def _ratio(numerator: int, denominator: int) -> dict:
    return {'numerator': numerator, 'denominator': denominator,
            'value': None if denominator == 0 else round(numerator / denominator, 6)}


def _mean(values: list) -> dict:
    return {'sum_ms': sum(values), 'count': len(values),
            'value_ms': None if not values else round(sum(values) / len(values), 6)}


def tcp_impaired(seed: int, ues: int) -> tuple:
    trace = Trace(seed)
    # 0.7.4 — N4 (PFCP) et N6 (IP nue) : chemin de rattachement des flux N6 à la session.
    trace.n6_mirror = True
    _ng_setup(trace, 0, 0)
    stats = {'flows': 0, 'syn_flows': 0, 'established': 0, 'data_segments': 0, 'retransmissions': 0,
             'out_of_order': 0, 'zero_window': 0, 'rst': 0, 'rtt_network_ms': [], 'rtt_ue_ms': []}
    tshark = {'retransmission': 0, 'out_of_order': 0, 'duplicate_ack': 0, 'zero_window': 0, 'window_update': 0,
              'reset': 0}
    truth = {'out_of_order': 0}
    families = {}
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        t = _register_and_pdu(trace, ue, 100 + i * UE_SPACING_MS * 40, n4=True) + 500
        for k, family in enumerate(FAMILIES):
            before = dict(stats, rtt_network_ms=None, rtt_ue_ms=None)
            flow = _Flow(trace, ue, 50_000 + 10 * ue['index'] + k, stats)
            start = t + k * FLOW_SPACING_MS
            if family == 'loss':
                _loss(flow, start, tshark)
            elif family == 'out_of_order':
                _out_of_order(flow, start, tshark, truth)
            elif family == 'duplicate_ack':
                _duplicate_ack(flow, start, tshark)
            elif family == 'zero_window':
                _zero_window(flow, start, tshark)
            elif family == 'rst':
                _rst(flow, start, tshark)
            elif family == 'syn_unanswered':
                _syn_unanswered(flow, start, tshark)
            else:
                _syn_rst(flow, start, tshark)
            stats['flows'] += 1
            entry = families.setdefault(family, {key: 0 for key in ('flows', 'data_segments', 'retransmissions',
                                                                    'out_of_order', 'zero_window', 'rst')})
            entry['flows'] += 1
            for key in ('data_segments', 'retransmissions', 'out_of_order', 'zero_window', 'rst'):
                entry[key] += stats[key] - before[key]
    # Le segment 3 du flux `out_of_order` comble un trou : la règle de la sonde
    # (sans réassemblage) le compte comme retransmission ; ce n'en est pas une.
    true_retransmissions = stats['retransmissions'] - truth['out_of_order']
    expected = {
        'ue_count': ues, 'analyzer_sessions': ues,
        'procedures': {'registration': ues, 'pdu_session_establishment': ues, 'tcp_flows': stats['flows']},
        'results': {'success': ues, 'failure': 0},
        'causes': [],
        'setup_ms': {'registration_setup_ms': REG_ACCEPT_MS, 'pdu_setup_ms': PDU_ACCEPT_MS,
                     'tcp_rtt_network_ms': SYN_TO_SYNACK_MS, 'tcp_rtt_ue_ms': SYNACK_TO_ACK_MS},
        'handover_count': {'n2': 0, 'xn': 0},
        'tcp': {
            'server_port': SERVER_PORT,
            'flows': stats['flows'], 'syn_flows': stats['syn_flows'], 'established': stats['established'],
            'data_segments': stats['data_segments'],
            'families': families,
            'kpi': {
                'TRP-002': _mean(stats['rtt_network_ms']),
                'TRP-003': _mean(stats['rtt_ue_ms']),
                'TRP-004': _ratio(stats['retransmissions'], stats['data_segments']),
                'TRP-005': _ratio(stats['out_of_order'], stats['data_segments']),
                # Moyenne par flux TCP des segments à fenêtre nulle (hors SYN et RST).
                'TRP-006': {'zero_window_segments': stats['zero_window'], 'tcp_flows': stats['flows'],
                            'value': round(stats['zero_window'] / stats['flows'], 6)},
                'TRP-007': _ratio(stats['rst'], stats['flows']),
                'TRP-008': _ratio(stats['established'], stats['syn_flows']),
            },
            'truth': {'TRP-004': _ratio(true_retransmissions, stats['data_segments']),
                      'reason': 'the out_of_order family fills a gap: the probe rule (no reassembly) counts it as a '
                                'retransmission'},
            'tshark': tshark,
            'not_generated': 'GTP-U losses on N3 (sequence gaps): the generated G-PDUs carry no GTP-U sequence '
                             'number (S = 0)',
        },
    }
    return trace, expected

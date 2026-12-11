"""0.7.2 — `n6-app-mix` : un flux N6 par cas de classification du trafic
(ordre du cœur OIRAN-POLARIS #14 7583757263 §2, demande de Sadok).

Par UE : Registration, session PDU, puis un flux par cas, sur N3 (GTP-U avec
PDU Session Container), vers le serveur N6 fictif. Les noms de domaine lus
par l'Analyzer (SNI TLS, requête DNS) sont des sous-domaines `synth.` des
suffixes de la table d'`oiran-decode` (`n6_traffic.rs`,
`APP_CATEGORY_SUFFIXES` l. 38-79, version de table 1) ; le manifeste ne
cite pas les noms, seulement la ligne de la table.

Pour chaque flux, le manifeste `expected.classification` donne :
- `current` : la classe que donne l'Analyzer `ad5a4e4`
  (`n6_traffic.rs` `sni_app_category` / `dns_query_app_category` /
  `traffic_category_of`, puis `procedure_kpis.rs` `AppClass::of`) ;
- `target_2_67_0` : la catégorie et la méthode visées par le plan
  « classification du trafic » (cœur 7583757263 §1) ;
- les octets montants et descendants (longueur IP interne, comme le
  décodeur), la durée active (dernier − premier paquet).
Et `kpi` : la valeur EXACTE de chaque KPI APP calculé aujourd'hui (APP-001,
003, 004, 005, 007, 009, 010) : octets, flux, sessions, débit moyen
(Σ octets × 8 / Σ durée active, Mbit/s), selon `kpi_series.rs`.

Hors scénario, déclaré :
- 0.7.3 : QUIC Initial PROTÉGÉ selon RFC 9001 (module `quic`), une adresse
  serveur par flux, un flux TLS sans SNI vers l'adresse donnée par le DNS,
  un flux ESP (protocole IP 50) ;
- téléchargement/cloud (APP-006) : la liste de domaines n'existe pas encore
  dans la table ; le flux sera ajouté avec la table de la 2.67.0.
"""
import struct

from . import quic as Q
from . import userplane as U
from .scenarios import PDU_ACCEPT_MS, REG_ACCEPT_MS, UE_SPACING_MS, Trace, _new_ue, _ng_setup, _register_and_pdu

FLOW_SPACING_MS = 2_000
STEP_MS = 10


def client_hello(server_name=None) -> bytes:
    """ClientHello TLS 1.2/1.3 minimal : aléa nul, une suite, extension
    server_name (0) facultative."""
    extensions = b''
    if server_name is not None:
        name = server_name.encode('ascii')
        entry = b'\x00' + struct.pack('!H', len(name)) + name
        sni = struct.pack('!H', len(entry)) + entry
        extensions = struct.pack('!HH', 0, len(sni)) + sni
    body = (b'\x03\x03' + bytes(32) + b'\x00' + struct.pack('!H', 2) + b'\x13\x01' + b'\x01\x00'
            + struct.pack('!H', len(extensions)) + extensions)
    handshake = b'\x01' + len(body).to_bytes(3, 'big') + body
    return b'\x16\x03\x01' + struct.pack('!H', len(handshake)) + handshake


def tls_record(kind: int, size: int) -> bytes:
    return bytes([kind, 0x03, 0x03]) + struct.pack('!H', size) + bytes(size)


def ntp_packet(mode: int) -> bytes:
    return bytes([(4 << 3) | mode]) + bytes(47)


def stun_binding(request: bool, transaction: bytes) -> bytes:
    """STUN Binding Request (0x0001) ou Success Response (0x0101), cookie
    magique RFC 5389, sans attribut."""
    return struct.pack('!HHI', 0x0001 if request else 0x0101, 0, 0x2112A442) + transaction


def rtp(sequence: int, timestamp: int, ssrc: int, size: int) -> bytes:
    """RTP v2, type 96 (dynamique, charge SRTP opaque)."""
    return struct.pack('!BBHII', 0x80, 96, sequence, timestamp, ssrc) + bytes(size)


def ike_header(exchange: int, response: bool, spi: bytes) -> bytes:
    """En-tête IKEv2 seul (RFC 7296 §3.1) : aucun payload (next payload 0),
    longueur 28."""
    flags = 0x20 if response else 0x08
    return spi + (spi[::-1] if response else bytes(8)) + bytes([0, 0x20, exchange, flags]) + struct.pack('!II', 0, 28)


def wireguard(message_type: int, size: int) -> bytes:
    return bytes([message_type, 0, 0, 0]) + bytes(size - 4)


# (nom, transport, port serveur, classe actuelle, app_category, source, traffic_category,
#  catégorie cible 2.67.0, méthode cible, ligne de la table)
FLOWS = [
    ('video_sni', 'tcp', 443, 'Video', 'Video', 'sni', 'Web (TLS)', 'Video', 'sni', 40),
    ('messaging_sni', 'tcp', 443, 'Messaging', 'Messaging', 'sni', 'Web (TLS)', 'Messaging', 'sni', 58),
    ('social_sni', 'tcp', 443, 'Social', 'Social', 'sni', 'Web (TLS)', 'Social', 'sni', 49),
    ('web_sni', 'tcp', 443, 'Web', 'Web', 'sni', 'Web (TLS)', 'Web', 'sni', 65),
    ('gaming_sni', 'tcp', 443, 'Gaming', 'Gaming', 'sni', 'Web (TLS)', 'Gaming', 'sni', 75),
    ('system_sni', 'tcp', 443, 'Infrastructure', 'System', 'sni', 'Web (TLS)', 'Infrastructure', 'sni', 68),
    ('sni_out_of_table', 'tcp', 443, 'Web', 'Other', 'sni', 'Web (TLS)', 'Web', 'sni', None),
    ('tls_without_sni', 'tcp', 443, 'Unclassified', None, None, 'Web (TLS)', 'Unclassified', 'heuristic', None),
    ('http_clear', 'tcp', 80, 'Web', None, None, 'Web', 'Web', 'port', None),
    ('dns_video_name', 'udp', 53, 'Infrastructure', 'Video', 'dns', 'DNS', 'Infrastructure', 'port', 40),
    # 0.7.3 — flux TLS SANS SNI vers l'adresse que la réponse DNS a donnée au nom vidéo.
    ('dns_resolved_no_sni', 'tcp', 443, 'Unclassified', None, None, 'Web (TLS)', 'Video', 'dns', 40),
    ('ntp', 'udp', 123, 'Infrastructure', None, None, 'System (NTP)', 'Infrastructure', 'port', None),
    ('quic', 'udp', 443, 'Unclassified', None, None, 'Web (QUIC)', 'Video', 'quic_sni', 40),
    ('stun_srtp', 'udp', 3478, 'Unclassified', None, None, 'Other', 'VoiceVideo', 'heuristic', None),
    ('ike_500', 'udp', 500, 'Unclassified', None, None, 'Other', 'Vpn', 'port', None),
    ('ike_nat_t_4500', 'udp', 4500, 'Unclassified', None, None, 'Other', 'Vpn', 'port', None),
    ('wireguard', 'udp', 51820, 'Unclassified', None, None, 'Other', 'Vpn', 'heuristic', None),
    # 0.7.3 — ESP (protocole IP 50) : l'Analyzer `ad5a4e4` ne suit que TCP et UDP (aucun flux publié).
    ('esp', 'esp', None, None, None, None, None, 'Vpn', 'port', None),
]

# 0.7.3 (cœur 7585466302 §3) — une adresse serveur DISTINCTE par flux (RFC 5737),
# et une adresse dédiée que la réponse DNS donne au nom vidéo.
SERVER_IP_BASE = 201
DNS_RESOLVED_IP = '203.0.113.230'

# Noms lus par l'Analyzer : sous-domaines `synth.` des suffixes de la table.
_NAMES = {'video_sni': 'synth.googlevideo.com', 'messaging_sni': 'synth.whatsapp.net',
          'social_sni': 'synth.instagram.com', 'web_sni': 'synth.wikipedia.org',
          'gaming_sni': 'synth.steampowered.com', 'system_sni': 'synth.icloud.com',
          'sni_out_of_table': 'synth.example', 'dns_video_name': 'synth.googlevideo.com',
          'quic': 'synth.googlevideo.com'}

APP_KPIS = {'APP-001': 'Video', 'APP-003': 'Messaging', 'APP-004': 'Social', 'APP-005': 'Web', 'APP-007': 'Gaming',
            'APP-009': 'Infrastructure', 'APP-010': 'Unclassified'}


class _Flow:
    def __init__(self, trace: Trace, ue: dict, l4: str, ue_port: int, server_port: int, server_ip: str, send=None):
        self.trace, self.ue, self.l4, self.server_ip = trace, ue, l4, server_ip
        # 0.7.8 — `send(t, montant, catégorie, paquet IP)` : N3 (défaut) ou S1-U (`4g-app-mix`).
        self.send = send or (lambda t, uplink, category, inner: trace.user_plane(t, ue, uplink, category, inner))
        self.ue_port, self.server_port = ue_port, server_port
        self.ul_bytes = self.dl_bytes = 0
        self.first = self.last = None
        self.cseq, self.sseq = 1_000, 9_000

    def packet(self, t: int, uplink: bool, payload: bytes = b'', flags: int = U.TCP_ACK | U.TCP_PSH):
        ue_ip = self.ue['ue_ip']
        src, dst, sp, dp = ((ue_ip, self.server_ip, self.ue_port, self.server_port) if uplink
                            else (self.server_ip, ue_ip, self.server_port, self.ue_port))
        if self.l4 == 'esp':
            inner = U.inner_ipv4(src, dst, 50, payload, self.trace.next_ident())
        elif self.l4 == 'udp':
            inner = U.udp(src, dst, sp, dp, payload, self.trace.next_ident())
        else:
            seq, ack = (self.cseq, self.sseq) if uplink else (self.sseq, self.cseq)
            inner = U.tcp(src, dst, sp, dp, seq, ack, flags, payload, self.trace.next_ident())
            if uplink:
                self.cseq += len(payload) + (1 if flags & (U.TCP_SYN | U.TCP_FIN) else 0)
            else:
                self.sseq += len(payload) + (1 if flags & (U.TCP_SYN | U.TCP_FIN) else 0)
        # Catégorie du journal N6 : le transport (l'oracle tshark classe par protocole IP).
        self.send(t, uplink, self.l4, inner)
        if uplink:
            self.ul_bytes += len(inner)
        else:
            self.dl_bytes += len(inner)
        self.first = t if self.first is None else self.first
        self.last = t


def _tcp_flow(flow: _Flow, t: int, first_ul: bytes, dl_sizes, ul_sizes, tls: bool) -> int:
    flow.packet(t, True, flags=U.TCP_SYN)
    flow.packet(t + STEP_MS, False, flags=U.TCP_SYN | U.TCP_ACK)
    flow.packet(t + 2 * STEP_MS, True, flags=U.TCP_ACK)
    t += 3 * STEP_MS
    flow.packet(t, True, first_ul)
    for size in dl_sizes:
        t += STEP_MS
        flow.packet(t, False, tls_record(23, size) if tls else bytes(size))
    for size in ul_sizes:
        t += STEP_MS
        flow.packet(t, True, tls_record(23, size) if tls else bytes(size))
    t += STEP_MS
    flow.packet(t, True, flags=U.TCP_ACK | U.TCP_FIN)
    flow.packet(t + STEP_MS, False, flags=U.TCP_ACK | U.TCP_FIN)
    flow.packet(t + 2 * STEP_MS, True, flags=U.TCP_ACK)
    return t + 2 * STEP_MS


def _run(flow: _Flow, name: str, t: int, index: int):
    tls_dl, tls_ul = (1_200, 1_400, 1_400, 900), (220,)
    if name in ('tls_without_sni', 'dns_resolved_no_sni'):
        _tcp_flow(flow, t, client_hello(None), tls_dl, tls_ul, True)
    elif name.endswith('_sni') or name == 'sni_out_of_table':
        _tcp_flow(flow, t, client_hello(_NAMES[name]), tls_dl, tls_ul, True)
    elif name == 'http_clear':
        request = b'GET / HTTP/1.1\r\nHost: synth.example\r\n\r\n'
        _tcp_flow(flow, t, request, (1_000, 1_000), (), False)
    elif name == 'dns_video_name':
        txid = 0x2000 + index
        flow.packet(t, True, U.dns_query(txid, _NAMES[name]))
        flow.packet(t + STEP_MS, False, U.dns_response(txid, _NAMES[name], DNS_RESOLVED_IP))
    elif name == 'ntp':
        flow.packet(t, True, ntp_packet(3))
        flow.packet(t + STEP_MS, False, ntp_packet(4))
    elif name == 'quic':
        # 0.7.3 — Initial client PROTÉGÉ (RFC 9001) portant le ClientHello (SNI) dans une
        # trame CRYPTO ; réponses Initial du serveur (ACK + PADDING), clés du même DCID.
        dcid, client_cid, server_cid = (bytes([0x51, index & 0xFF]) + bytes(6), bytes([0x53, index & 0xFF]) + bytes(6),
                                        bytes([0x52, index & 0xFF]) + bytes(6))
        hello = client_hello(_NAMES[name])[5:]  # message Handshake, sans en-tête d'enregistrement TLS
        flow.packet(t, True, Q.initial_packet(dcid, dcid, client_cid, True, Q.crypto_frame(hello)))
        for k in range(3):
            flow.packet(t + (k + 1) * STEP_MS, False,
                        Q.initial_packet(dcid, client_cid, server_cid, False, Q.ack_frame(), packet_number=k))
    elif name == 'esp':
        for k in range(4):
            spi = struct.pack('!I', 0x1000 + index)
            flow.packet(t + k * STEP_MS, True, spi + struct.pack('!I', k + 1) + bytes(120))
            flow.packet(t + k * STEP_MS + 5, False, struct.pack('!I', 0x2000 + index) + struct.pack('!I', k + 1)
                        + bytes(200))
    elif name == 'stun_srtp':
        transaction = bytes([index & 0xFF]) + bytes(11)
        flow.packet(t, True, stun_binding(True, transaction))
        flow.packet(t + STEP_MS, False, stun_binding(False, transaction))
        for k in range(10):
            flow.packet(t + (k + 2) * 20, True, rtp(k, 160 * k, 0x1000 + index, 60))
            flow.packet(t + (k + 2) * 20 + 5, False, rtp(k, 160 * k, 0x2000 + index, 60))
    elif name in ('ike_500', 'ike_nat_t_4500'):
        spi = bytes([0x11, index & 0xFF]) + bytes(5) + b'\x01'
        marker = b'' if name == 'ike_500' else bytes(4)   # non-ESP marker (RFC 3948)
        flow.packet(t, True, marker + ike_header(34 if name == 'ike_500' else 35, False, spi))
        flow.packet(t + STEP_MS, False, marker + ike_header(34 if name == 'ike_500' else 35, True, spi))
    else:  # wireguard
        flow.packet(t, True, wireguard(1, 148))
        flow.packet(t + STEP_MS, False, wireguard(2, 92))
        flow.packet(t + 2 * STEP_MS, True, wireguard(4, 120))
        flow.packet(t + 3 * STEP_MS, False, wireguard(4, 400))


def app_mix(seed: int, ues: int) -> tuple:
    trace = Trace(seed)
    # 0.7.4 — N4 (PFCP) et N6 (IP nue) : chemin de rattachement des flux N6 à la session.
    trace.n6_mirror = True
    _ng_setup(trace, 0, 0)
    per_flow = {}
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        t = _register_and_pdu(trace, ue, 100 + i * UE_SPACING_MS * 40, n4=True) + 500
        for k, spec in enumerate(FLOWS):
            name, l4, port = spec[0], spec[1], spec[2]
            server_ip = DNS_RESOLVED_IP if name == 'dns_resolved_no_sni' else f'203.0.113.{SERVER_IP_BASE + k}'
            flow = _Flow(trace, ue, l4, 40_000 + 100 * ue['index'] + k, port, server_ip)
            _run(flow, name, t + k * FLOW_SPACING_MS, ue['index'])
            entry = per_flow.setdefault(name, {'flows': 0, 'ul_bytes': 0, 'dl_bytes': 0, 'active_ms': 0})
            entry['flows'] += 1
            entry['ul_bytes'] += flow.ul_bytes
            entry['dl_bytes'] += flow.dl_bytes
            entry['active_ms'] += flow.last - flow.first
    flows = []
    kpi = {code: {'ul_bytes': 0, 'dl_bytes': 0, 'flows': 0, 'active_ms': 0} for code in APP_KPIS}
    for name, l4, port, current, category, source, traffic, target, method, line in FLOWS:
        values = per_flow[name]
        flows.append({'flow': name, 'l4': l4, 'server_port': port,
                      'current': {'app_class': current, 'app_category': category, 'app_category_source': source,
                                  'traffic_category': traffic},
                      'target_2_67_0': {'category': target, 'method': method},
                      'table_line': None if line is None else f'OIRAN/oiran-decode/src/n6_traffic.rs:{line}',
                      **values})
        if current is None:
            continue  # ESP : aucun flux publié par l'Analyzer `ad5a4e4`
        code = next(code for code, cls in APP_KPIS.items() if cls == current)
        for key in ('ul_bytes', 'dl_bytes', 'flows', 'active_ms'):
            kpi[code][key] += values[key]
    for code, values in kpi.items():
        values['value_bytes'] = values['ul_bytes'] + values['dl_bytes']
        values['sessions'] = ues if values['flows'] else 0
        values['throughput_mbps'] = (None if not values['active_ms'] else
                                     round(values['value_bytes'] * 8 / (values['active_ms'] / 1_000) / 1_000_000, 6))
    expected = {
        'ue_count': ues, 'analyzer_sessions': ues,
        'procedures': {'registration': ues, 'pdu_session_establishment': ues, 'n6_flows': ues * len(FLOWS)},
        'results': {'success': ues, 'failure': 0},
        'causes': [],
        'setup_ms': {'registration_setup_ms': REG_ACCEPT_MS, 'pdu_setup_ms': PDU_ACCEPT_MS},
        'handover_count': {'n2': 0, 'xn': 0},
        'classification': {
            'table': 'OIRAN/oiran-decode/src/n6_traffic.rs APP_CATEGORY_SUFFIXES, APP_CATEGORY_TABLE_VERSION 1',
            'flows': flows,
            'kpi': kpi,
            'notes': [
                'dns_video_name: the DNS flow carries app_category Video (source dns), but AppClass::of puts every '
                'port-53 flow in Infrastructure first; no video volume comes from DNS',
                'dns_resolved_no_sni: TLS without SNI to the address the DNS answer gave the video name; target '
                '2.67.0 Video / dns (address learned from the DNS answer), Unclassified today',
                'quic: client Initial protected per RFC 9001 (keys from the client DCID, AES-128-GCM, header '
                'protection), ClientHello with SNI in a CRYPTO frame; Web (QUIC) port today, so Unclassified',
                'esp: IP protocol 50; ad5a4e4 tracks TCP and UDP only, so no flow and no KPI today; target Vpn / port',
                'APP-006 download/cloud: no flow until the 2.67.0 table lists its domains',
            ],
        },
    }
    return trace, expected

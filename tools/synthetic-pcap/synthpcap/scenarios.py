"""Scénarios 5G SA fictifs. Chaque scénario écrit ses paquets ET tient le
journal exact de ce qu'il a écrit ; le manifeste d'attendus est calculé
depuis ce journal (même script, aucun chiffre saisi à la main).

Délais fixes (en millisecondes) : les durées attendues sont exactes.
`registration_setup_ms` et `pdu_setup_ms` suivent la définition de l'API
(`OIRAN/apps/api/src/lib.rs`, `setup_ms` : Request → Accept).
"""
from collections import Counter

from . import nas5g as N
from . import ngap as G
from . import userplane as U
from .fiction import AMF_IP, GNB_IPS, GNB_N3_IPS, N6_SERVER_IP, UPF_N3_IP, Fiction
from .pcapw import SCTP_PORT_NGAP, SCTP_PPID_NGAP, UDP_PORT_GTPU, PcapWriter, SctpAssociation

BASE_EPOCH_US = 1_767_225_600_000_000  # 2026-01-01T00:00:00Z, fixe
UE_SPACING_MS = 1_000
SST = 1
DNN = 'internet'
PSI = 1

# Délais (ms) entre messages d'une même procédure.
REG_ACCEPT_MS = 40          # Registration Request → Registration Accept
REG_COMPLETE_MS = 10
PDU_ACCEPT_MS = 120         # PDU Session Establishment Request → Accept
PDU_RESPONSE_MS = 15
INACTIVITY_MS = 10_000      # session établie → UE Context Release (inactivité)
SERVICE_ACCEPT_MS = 30      # Service Request → Service Accept
HO_PREP_MS = 20
HO_EXEC_MS = 35


class Trace:
    """Écrit les messages NGAP et journalise ce qui est réellement écrit."""

    def __init__(self, seed: int):
        self.fiction = Fiction(seed)
        # Un pcap par interface (plan 2.62.0, CLAUDE2 7561184603 §1) : chaque
        # fichier ne porte qu'une interface.
        self.writers = {}
        self.assocs = {}
        self.ngap = Counter()
        self.nas = Counter()
        self.ues = []
        self.interfaces = set()
        # Plan usager : catégorie -> compteurs (octets = longueur IP interne).
        self.n6 = {}
        self.gtpu_packets = 0
        self.inner_ident = 1

    def writer(self, interface: str) -> PcapWriter:
        return self.writers.setdefault(interface, PcapWriter())

    def assoc(self, gnb_index: int) -> SctpAssociation:
        if gnb_index not in self.assocs:
            self.assocs[gnb_index] = SctpAssociation(
                GNB_IPS[gnb_index], SCTP_PORT_NGAP, AMF_IP, SCTP_PORT_NGAP, 0x5E000000 + gnb_index)
        return self.assocs[gnb_index]

    def send(self, t_ms: int, gnb_index: int, uplink: bool, ngap_name: str, pdu: bytes, nas=(), stream=1):
        src = GNB_IPS[gnb_index] if uplink else AMF_IP
        self.writer('N2').add_sctp(BASE_EPOCH_US + t_ms * 1000, self.assoc(gnb_index), src, pdu, stream, SCTP_PPID_NGAP)
        self.ngap[ngap_name] += 1
        self.interfaces.add('N2')
        for name in nas:
            self.nas[name] += 1

    def next_ident(self) -> int:
        self.inner_ident += 1
        return self.inner_ident

    def user_plane(self, t_ms: int, ue: dict, uplink: bool, category: str, inner: bytes, qfi: int = 1):
        """Un G-PDU sur N3 (gNB <-> UPF), journalisé par catégorie et sens."""
        gnb_ip = GNB_N3_IPS[ue['gnb']]
        teid = ue['ul_teid'] if uplink else ue['dl_teid']
        payload = U.gtpu_gpdu(teid, qfi, uplink, inner)
        src, dst = (gnb_ip, UPF_N3_IP) if uplink else (UPF_N3_IP, gnb_ip)
        self.writer('N3').add_udp(BASE_EPOCH_US + t_ms * 1000, src, UDP_PORT_GTPU, dst, UDP_PORT_GTPU, payload)
        self.interfaces.add('N3')
        self.gtpu_packets += 1
        entry = self.n6.setdefault(category, {'ul_packets': 0, 'dl_packets': 0, 'ul_bytes': 0, 'dl_bytes': 0})
        way = 'ul' if uplink else 'dl'
        entry[f'{way}_packets'] += 1
        entry[f'{way}_bytes'] += len(inner)


def _ng_setup(trace: Trace, gnb_index: int, t_ms: int):
    gnb_id = gnb_index + 1
    trace.send(t_ms, gnb_index, True, 'NGSetupRequest',
               G.ng_setup_request(gnb_id, f'SYNTH-gNB-{gnb_id}', SST), stream=0)
    trace.send(t_ms + 5, gnb_index, False, 'NGSetupResponse', G.ng_setup_response(SST), stream=0)


def _register_and_pdu(trace: Trace, ue: dict, t: int) -> int:
    """Registration + PDU session sur le gNB `ue['gnb']`. Rend l'instant final."""
    g, amf_id, ran_id, nci = ue['gnb'], ue['amf_id'], ue['ran_id'], ue['nci']
    trace.send(t, g, True, 'InitialUEMessage',
               G.initial_ue_message(ran_id, N.registration_request(ue['imsi']), nci, 'mo-Signalling'),
               nas=['Registration Request'])
    t += REG_ACCEPT_MS
    accept = N.registration_accept(G.AMF_REGION, G.AMF_SET, G.AMF_POINTER, ue['tmsi'])
    trace.send(t, g, False, 'InitialContextSetupRequest',
               G.initial_context_setup_request(amf_id, ran_id, SST, nas=accept), nas=['Registration Accept'])
    trace.send(t + 5, g, True, 'InitialContextSetupResponse', G.initial_context_setup_response(amf_id, ran_id))
    t += REG_COMPLETE_MS
    trace.send(t, g, True, 'UplinkNASTransport',
               G.uplink_nas_transport(amf_id, ran_id, N.registration_complete(), nci),
               nas=['Registration Complete'])
    t += 5
    sm_req = N.pdu_session_establishment_request(PSI, 1)
    trace.send(t, g, True, 'UplinkNASTransport',
               G.uplink_nas_transport(amf_id, ran_id, N.ul_nas_transport(sm_req, PSI, SST, DNN), nci),
               nas=['UL NAS Transport', 'PDU Session Establishment Request'])
    t += PDU_ACCEPT_MS
    sm_acc = N.pdu_session_establishment_accept(PSI, 1, ue['ue_ip'], SST, DNN)
    trace.send(t, g, False, 'PDUSessionResourceSetupRequest',
               G.pdu_session_resource_setup_request(amf_id, ran_id, PSI, SST, N.dl_nas_transport(sm_acc, PSI),
                                                    UPF_N3_IP, ue['ul_teid']),
               nas=['DL NAS Transport', 'PDU Session Establishment Accept'])
    t += PDU_RESPONSE_MS
    trace.send(t, g, True, 'PDUSessionResourceSetupResponse',
               G.pdu_session_resource_setup_response(amf_id, ran_id, PSI, GNB_N3_IPS[g], ue['dl_teid']))
    return t


def _new_ue(trace: Trace, index: int, gnb_index: int) -> dict:
    ue = {
        'index': index, 'gnb': gnb_index, 'imsi': trace.fiction.imsi(), 'tmsi': trace.fiction.tmsi(),
        'ue_ip': trace.fiction.ue_ip(index), 'ul_teid': trace.fiction.teid(), 'dl_teid': trace.fiction.teid(),
        'amf_id': 1000 + index, 'ran_id': 1 + index, 'nci': ((gnb_index + 1) << 14) | 1,
    }
    trace.ues.append(ue)
    return ue


def _release_inactivity(trace: Trace, ue: dict, t: int) -> int:
    g, amf_id, ran_id = ue['gnb'], ue['amf_id'], ue['ran_id']
    cause = ('radioNetwork', 'user-inactivity')
    trace.send(t, g, True, 'UEContextReleaseRequest', G.ue_context_release_request(amf_id, ran_id, PSI, cause))
    trace.send(t + 5, g, False, 'UEContextReleaseCommand', G.ue_context_release_command(amf_id, ran_id, cause))
    trace.send(t + 10, g, True, 'UEContextReleaseComplete', G.ue_context_release_complete(amf_id, ran_id, ue['nci']))
    return t + 10


def service_request(seed: int, ues: int) -> tuple:
    """Registration + PDU, libération pour inactivité, puis Service Request
    (CM-IDLE → CM-CONNECTED) sur le même gNB, avec rétablissement N3."""
    trace = Trace(seed)
    _ng_setup(trace, 0, 0)
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        t = 100 + i * UE_SPACING_MS
        t = _register_and_pdu(trace, ue, t)
        t = _release_inactivity(trace, ue, t + INACTIVITY_MS)
        # Nouveau RAN-UE-NGAP-ID après retour en CM-CONNECTED.
        ue['ran_id'] += 500
        t += 1_000
        srq = N.service_request(G.AMF_SET, G.AMF_POINTER, ue['tmsi'])
        trace.send(t, 0, True, 'InitialUEMessage',
                   G.initial_ue_message(ue['ran_id'], srq, ue['nci'], 'mo-Data',
                                        (G.AMF_SET, G.AMF_POINTER, ue['tmsi'])),
                   nas=['Service Request'])
        t += SERVICE_ACCEPT_MS
        trace.send(t, 0, False, 'InitialContextSetupRequest',
                   G.initial_context_setup_request(ue['amf_id'], ue['ran_id'], SST, nas=N.service_accept(),
                                                   pdu=(PSI, UPF_N3_IP, ue['ul_teid'])),
                   nas=['Service Accept'])
        trace.send(t + 5, 0, True, 'InitialContextSetupResponse',
                   G.initial_context_setup_response(ue['amf_id'], ue['ran_id'], pdu=(PSI, GNB_N3_IPS[0], ue['dl_teid'])))
    expected = {
        'ue_count': ues,
        'procedures': {'registration': ues, 'pdu_session_establishment': ues,
                       'ue_context_release': ues, 'service_request': ues},
        'results': {'success': ues, 'failure': 0},
        # Une occurrence par message porteur : UEContextReleaseRequest + Command.
        'causes': [{'domain': 'NGAP', 'kind': 'radioNetwork', 'value': 'user-inactivity', 'count': 2 * ues}],
        'setup_ms': {'registration_setup_ms': REG_ACCEPT_MS, 'pdu_setup_ms': PDU_ACCEPT_MS,
                     'service_request_ms': SERVICE_ACCEPT_MS},
        'handover_count': {'n2': 0, 'xn': 0},
    }
    return trace, expected


def handover_n2(seed: int, ues: int) -> tuple:
    """Registration + PDU sur gNB-1, puis handover N2 intra-5GS vers gNB-2
    (HandoverRequired → Request → RequestAcknowledge → Command → Notify)."""
    trace = Trace(seed)
    _ng_setup(trace, 0, 0)
    _ng_setup(trace, 1, 10)
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        t = 100 + i * UE_SPACING_MS
        t = _register_and_pdu(trace, ue, t)
        t += 500
        amf_id, src_ran = ue['amf_id'], ue['ran_id']
        target_ran = 2_000 + i
        new_dl_teid = trace.fiction.teid()
        target_nci = (2 << 14) | 1
        trace.send(t, 0, True, 'HandoverRequired', G.handover_required(amf_id, src_ran, 2, PSI, ue['nci'], target_nci))
        t += HO_PREP_MS
        trace.send(t, 1, False, 'HandoverRequest', G.handover_request(amf_id, SST, PSI, UPF_N3_IP, ue['ul_teid'],
                                                                    ue['nci'], target_nci))
        trace.send(t + 10, 1, True, 'HandoverRequestAcknowledge',
                   G.handover_request_acknowledge(amf_id, target_ran, PSI, GNB_N3_IPS[1], new_dl_teid))
        trace.send(t + 15, 0, False, 'HandoverCommand', G.handover_command(amf_id, src_ran, PSI))
        t += HO_EXEC_MS
        trace.send(t, 1, True, 'HandoverNotify', G.handover_notify(amf_id, target_ran, target_nci))
        cause = ('radioNetwork', 'successful-handover')
        trace.send(t + 5, 0, False, 'UEContextReleaseCommand', G.ue_context_release_command(amf_id, src_ran, cause))
        trace.send(t + 10, 0, True, 'UEContextReleaseComplete',
                   G.ue_context_release_complete(amf_id, src_ran, ue['nci']))
    expected = {
        'ue_count': ues,
        'procedures': {'registration': ues, 'pdu_session_establishment': ues, 'handover_n2': ues},
        'results': {'success': ues, 'failure': 0},
        'causes': [
            {'domain': 'NGAP', 'kind': 'radioNetwork', 'value': 'handover-desirable-for-radio-reason',
             'count': 2 * ues},
            {'domain': 'NGAP', 'kind': 'radioNetwork', 'value': 'successful-handover', 'count': ues}],
        'setup_ms': {'registration_setup_ms': REG_ACCEPT_MS, 'pdu_setup_ms': PDU_ACCEPT_MS,
                     'handover_execution_ms': HO_PREP_MS + HO_EXEC_MS},
        'handover_count': {'n2': ues, 'xn': 0},
    }
    return trace, expected


N6_DNS_NAME = 'synth.example'   # domaine réservé (RFC 2606)
N6_HTTPS_UL_SEGMENTS = 3
N6_HTTPS_DL_SEGMENTS = 6
N6_ICMP_ECHOES = 4


def _dns(trace: Trace, ue: dict, t: int) -> int:
    txid = 0x1000 + ue['index']
    sport = 40000 + ue['index']
    trace.user_plane(t, ue, True, 'dns', U.udp(ue['ue_ip'], N6_SERVER_IP, sport, 53,
                                               U.dns_query(txid, N6_DNS_NAME), trace.next_ident()))
    trace.user_plane(t + 8, ue, False, 'dns', U.udp(N6_SERVER_IP, ue['ue_ip'], 53, sport,
                                                    U.dns_response(txid, N6_DNS_NAME, N6_SERVER_IP),
                                                    trace.next_ident()))
    return t + 8


def _https(trace: Trace, ue: dict, t: int) -> int:
    """Une connexion TCP 443 complète : poignée de main, données dans les deux
    sens (tailles tirées de la graine), fermeture."""
    rng = trace.fiction.rng
    ue_ip, sport, dport = ue['ue_ip'], 50000 + ue['index'], 443
    up = lambda seq, ack, flags, data=b'': U.tcp(ue_ip, N6_SERVER_IP, sport, dport, seq, ack, flags, data,
                                                 trace.next_ident())
    down = lambda seq, ack, flags, data=b'': U.tcp(N6_SERVER_IP, ue_ip, dport, sport, seq, ack, flags, data,
                                                   trace.next_ident())
    cseq, sseq = 1000, 5000
    trace.user_plane(t, ue, True, 'https', up(cseq, 0, U.TCP_SYN)); cseq += 1
    trace.user_plane(t + 10, ue, False, 'https', down(sseq, cseq, U.TCP_SYN | U.TCP_ACK)); sseq += 1
    trace.user_plane(t + 20, ue, True, 'https', up(cseq, sseq, U.TCP_ACK))
    t += 20
    for _ in range(N6_HTTPS_UL_SEGMENTS):
        data = bytes(rng.randrange(200, 600))
        t += 5
        trace.user_plane(t, ue, True, 'https', up(cseq, sseq, U.TCP_ACK | U.TCP_PSH, data)); cseq += len(data)
    for _ in range(N6_HTTPS_DL_SEGMENTS):
        data = bytes(rng.randrange(800, 1400))
        t += 5
        trace.user_plane(t, ue, False, 'https', down(sseq, cseq, U.TCP_ACK | U.TCP_PSH, data)); sseq += len(data)
    t += 5
    trace.user_plane(t, ue, True, 'https', up(cseq, sseq, U.TCP_ACK | U.TCP_FIN)); cseq += 1
    trace.user_plane(t + 10, ue, False, 'https', down(sseq, cseq, U.TCP_ACK | U.TCP_FIN)); sseq += 1
    trace.user_plane(t + 20, ue, True, 'https', up(cseq, sseq, U.TCP_ACK))
    return t + 20


def _icmp(trace: Trace, ue: dict, t: int) -> int:
    for seq in range(1, N6_ICMP_ECHOES + 1):
        data = bytes(56)
        trace.user_plane(t, ue, True, 'icmp', U.icmp_echo(ue['ue_ip'], N6_SERVER_IP, True, ue['index'], seq, data,
                                                          trace.next_ident()))
        trace.user_plane(t + 12, ue, False, 'icmp', U.icmp_echo(N6_SERVER_IP, ue['ue_ip'], False, ue['index'], seq,
                                                                data, trace.next_ident()))
        t += 1_000
    return t


def n6_traffic(seed: int, ues: int) -> tuple:
    """Registration + PDU session, puis trafic usager GTP-U sur N3 vers un
    serveur N6 fictif : DNS (UDP 53), HTTPS (TCP 443), ICMP echo. Les volumes
    attendus (paquets et octets IP internes, par catégorie et par sens) sont
    lus dans le journal de ce qui a été écrit."""
    trace = Trace(seed)
    _ng_setup(trace, 0, 0)
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        t = 100 + i * UE_SPACING_MS * 10
        t = _register_and_pdu(trace, ue, t)
        t = _dns(trace, ue, t + 50)
        t = _https(trace, ue, t + 50)
        _icmp(trace, ue, t + 50)
    expected = {
        'ue_count': ues,
        'procedures': {'registration': ues, 'pdu_session_establishment': ues},
        'results': {'success': ues, 'failure': 0},
        'causes': [],
        'setup_ms': {'registration_setup_ms': REG_ACCEPT_MS, 'pdu_setup_ms': PDU_ACCEPT_MS},
        'handover_count': {'n2': 0, 'xn': 0},
    }
    return trace, expected


SCENARIOS = {
    '5g-service-request': service_request,
    '5g-handover-n2': handover_n2,
    'n6-traffic': n6_traffic,
}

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
from . import groups as PG
from . import gtpv2 as V2
from . import pfcp as P
from . import nas4g as E
from . import s1ap as A
from . import sip as SIP
from . import userplane as U
from .fiction import (AMF_IP, ENB_IPS, ENB_S1U_IPS, GNB_IPS, GNB_N3_IPS, MME_IP, N6_SERVER_IP, PCSCF_IP,
                      SGW_C_IP, SGW_U_IP, SMF_N4_IP, UPF_N3_IP, UPF_N4_IP, Fiction)
from .pcapw import SCTP_PORT_NGAP, SCTP_PPID_NGAP, SCTP_PPID_S1AP, UDP_PORT_GTPU, PcapWriter, SctpAssociation

SCTP_PORT_S1AP = 36412
# 0.6.0 (cœur OIRAN-POLARIS #14 7566079341 §A ; classement CLAUDE1 7565898501
# point 1) — côté gNB / eNB, port SCTP éphémère : seul l'AMF / la MME garde
# 38412 / 36412. Avec le même port des deux côtés, l'Analyzer `a13bc7e`
# (`infer_sctp_network_function`) prenait la source pour l'AMF dans les deux
# sens et coupait chaque UE en deux contextes.
GNB_SCTP_PORT_BASE = 49152
ENB_SCTP_PORT_BASE = 49252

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
PFCP_REQUEST_MS = 20        # PDU Session Establishment Request -> PFCP Session Establishment Request
PFCP_RESPONSE_MS = 40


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
        # SIP : méthode ou code de statut -> nombre de messages écrits.
        self.sip = Counter()
        self.s1ap = Counter()
        self.gtpv2 = Counter()
        self.s1_assocs = {}
        # Groupe de procédure Analyzer -> messages de premier niveau écrits.
        self.groups = {}
        self.inner_ident = 1
        # 0.7.4 — N4 (PFCP) et copie N6 (IP nue côté DN) des paquets N3.
        self.pfcp = Counter()
        self.pfcp_sequence = 1
        self.n6_mirror = False

    def writer(self, interface: str) -> PcapWriter:
        return self.writers.setdefault(interface, PcapWriter())

    def assoc(self, gnb_index: int) -> SctpAssociation:
        if gnb_index not in self.assocs:
            self.assocs[gnb_index] = SctpAssociation(
                GNB_IPS[gnb_index], GNB_SCTP_PORT_BASE + gnb_index, AMF_IP, SCTP_PORT_NGAP, 0x5E000000 + gnb_index)
        return self.assocs[gnb_index]

    def send(self, t_ms: int, gnb_index: int, uplink: bool, ngap_name: str, pdu: bytes, nas=(), stream=1):
        src = GNB_IPS[gnb_index] if uplink else AMF_IP
        self.writer('N2').add_sctp(BASE_EPOCH_US + t_ms * 1000, self.assoc(gnb_index), src, pdu, stream, SCTP_PPID_NGAP)
        self.ngap[ngap_name] += 1
        self._group(PG.procedure_group('NGAP', ngap_name), ngap_name)
        self.interfaces.add('N2')
        for name in nas:
            self.nas[name] += 1

    def _group(self, group: str, message: str):
        self.groups.setdefault(group, set()).add(message)

    def next_ident(self) -> int:
        self.inner_ident += 1
        return self.inner_ident

    def s1(self, t_ms: int, enb_index: int, uplink: bool, name: str, pdu: bytes, nas=(), stream=1):
        """Un message S1AP (fichier S1-MME), eNB <-> MME, journalisé."""
        if enb_index not in self.s1_assocs:
            self.s1_assocs[enb_index] = SctpAssociation(ENB_IPS[enb_index], ENB_SCTP_PORT_BASE + enb_index, MME_IP, SCTP_PORT_S1AP,
                                                        0x51000000 + enb_index)
        src = ENB_IPS[enb_index] if uplink else MME_IP
        self.writer('S1-MME').add_sctp(BASE_EPOCH_US + t_ms * 1000, self.s1_assocs[enb_index], src, pdu, stream,
                                       SCTP_PPID_S1AP)
        self.interfaces.add('S1-MME')
        self.s1ap[name] += 1
        self._group(PG.lte_procedure_group('S1AP', name), name)
        for item in nas:
            self.nas[item] += 1

    def s11(self, t_ms: int, to_sgw: bool, payload: bytes):
        """Un message GTPv2-C (fichier S11), MME <-> SGW-C, journalisé."""
        src, dst = (MME_IP, SGW_C_IP) if to_sgw else (SGW_C_IP, MME_IP)
        self.writer('S11').add_udp(BASE_EPOCH_US + t_ms * 1000, src, V2.UDP_PORT_GTPV2, dst, V2.UDP_PORT_GTPV2, payload)
        self.interfaces.add('S11')
        self.gtpv2[V2.MESSAGE_NAMES[payload[1]]] += 1
        self._group(PG.lte_procedure_group('GTPv2-C', V2.MESSAGE_NAMES[payload[1]]), V2.MESSAGE_NAMES[payload[1]])

    def n4(self, t_ms: int, to_upf: bool, payload: bytes):
        """0.7.4 — un message PFCP (fichier N4), SMF <-> UPF, journalisé."""
        src, dst = (SMF_N4_IP, UPF_N4_IP) if to_upf else (UPF_N4_IP, SMF_N4_IP)
        self.writer('N4').add_udp(BASE_EPOCH_US + t_ms * 1000, src, P.UDP_PORT_PFCP, dst, P.UDP_PORT_PFCP, payload)
        self.interfaces.add('N4')
        name = P.MESSAGE_NAMES[payload[1]]
        self.pfcp[name] += 1
        self._group(PG.procedure_group('PFCP', name), name)

    def sip_message(self, t_ms: int, src: str, dst: str, payload: bytes):
        """Un message SIP sur UDP 5060 (fichier IMS), journalisé par méthode
        ou par code de statut."""
        self.writer('IMS').add_udp(BASE_EPOCH_US + t_ms * 1000, src, SIP.SIP_PORT, dst, SIP.SIP_PORT, payload)
        self.interfaces.add('IMS')
        first = payload.split(b'\r\n', 1)[0].decode()
        self.sip[first.split(' ')[1] if first.startswith('SIP/2.0') else first.split(' ')[0]] += 1

    def s1u_user_plane(self, t_ms: int, ctx: dict, uplink: bool, category: str, inner: bytes):
        """0.7.8 — un G-PDU sur S1-U (eNB-1 <-> SGW-U), journalisé comme
        `user_plane`. TEID montant : celui du SGW-U (F-TEID S1-U de la Create
        Session Response) ; descendant : celui de l'eNB (Initial Context Setup
        Response, Modify Bearer Request)."""
        teid = ctx['sgw_u'] if uplink else ctx['enb_u']
        payload = U.gtpu_gpdu_plain(teid, inner)
        src, dst = (ENB_S1U_IPS[0], SGW_U_IP) if uplink else (SGW_U_IP, ENB_S1U_IPS[0])
        self.writer('S1-U').add_udp(BASE_EPOCH_US + t_ms * 1000, src, UDP_PORT_GTPU, dst, UDP_PORT_GTPU, payload)
        self.interfaces.add('S1-U')
        self.gtpu_packets += 1
        self._group(PG.lte_procedure_group('GTP-U', 'G-PDU'), 'G-PDU')
        entry = self.n6.setdefault(category, {'ul_packets': 0, 'dl_packets': 0, 'ul_bytes': 0, 'dl_bytes': 0})
        way = 'ul' if uplink else 'dl'
        entry[f'{way}_packets'] += 1
        entry[f'{way}_bytes'] += len(inner)

    def user_plane(self, t_ms: int, ue: dict, uplink: bool, category: str, inner: bytes, qfi: int = 1):
        """Un G-PDU sur N3 (gNB <-> UPF), journalisé par catégorie et sens."""
        gnb_ip = GNB_N3_IPS[ue['gnb']]
        teid = ue['ul_teid'] if uplink else ue['dl_teid']
        payload = U.gtpu_gpdu(teid, qfi, uplink, inner)
        src, dst = (gnb_ip, UPF_N3_IP) if uplink else (UPF_N3_IP, gnb_ip)
        self.writer('N3').add_udp(BASE_EPOCH_US + t_ms * 1000, src, UDP_PORT_GTPU, dst, UDP_PORT_GTPU, payload)
        self.interfaces.add('N3')
        if self.n6_mirror:
            # 0.7.4 — le même paquet IP, vu côté DN (N6), sans GTP-U.
            self.writer('N6').add_raw_ip(BASE_EPOCH_US + t_ms * 1000, inner)
            self.interfaces.add('N6')
        self.gtpu_packets += 1
        self._group(PG.procedure_group('GTP-U', 'G-PDU'), 'G-PDU')
        entry = self.n6.setdefault(category, {'ul_packets': 0, 'dl_packets': 0, 'ul_bytes': 0, 'dl_bytes': 0})
        way = 'ul' if uplink else 'dl'
        entry[f'{way}_packets'] += 1
        entry[f'{way}_bytes'] += len(inner)


def _ng_setup(trace: Trace, gnb_index: int, t_ms: int):
    gnb_id = gnb_index + 1
    trace.send(t_ms, gnb_index, True, 'NGSetupRequest',
               G.ng_setup_request(gnb_id, f'SYNTH-gNB-{gnb_id}', SST), stream=0)
    trace.send(t_ms + 5, gnb_index, False, 'NGSetupResponse', G.ng_setup_response(SST), stream=0)


def _register_and_pdu(trace: Trace, ue: dict, t: int, dnn: str = DNN, n4: bool = False) -> int:
    """Registration + PDU session sur le gNB `ue['gnb']`. Rend l'instant final.
    0.7.4 — `n4=True` : la session PFCP de l'UPF (fichier N4), dont le Created
    PDR porte la F-TEID UL que la NGAP annonce (pont N2 <-> N4) et le PDI
    l'adresse UE (pont N4 <-> N6) ; le fichier N2 ne change pas."""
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
               G.uplink_nas_transport(amf_id, ran_id, N.ul_nas_transport(sm_req, PSI, SST, dnn), nci),
               nas=['UL NAS Transport', 'PDU Session Establishment Request'])
    if n4:
        sequence = trace.pfcp_sequence
        trace.pfcp_sequence += 1
        cp_seid, up_seid = 0x1000 + ue['index'], 0x2000 + ue['index']
        trace.n4(t + PFCP_REQUEST_MS, True, P.session_establishment_request(sequence, cp_seid, SMF_N4_IP, ue['ue_ip']))
        trace.n4(t + PFCP_RESPONSE_MS, False,
                 P.session_establishment_response(sequence, cp_seid, up_seid, UPF_N4_IP, UPF_N3_IP, ue['ul_teid']))
    t += PDU_ACCEPT_MS
    sm_acc = N.pdu_session_establishment_accept(PSI, 1, ue['ue_ip'], SST, dnn)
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
        # Règle de l'Analyzer `a13bc7e` : une session = (contexte UE, pdu_session_id)
        # (`session-engine` `discover_sessions_with_progress`). un contexte pour l'enregistrement et la PDU, puis un nouveau contexte (nouvel RAN-UE-NGAP-ID) pour le Service Request qui reporte la PDU.
        'analyzer_sessions': 2 * ues,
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
        # 0.7.14 — Analyzer 2.67.8 (continuité HO N2, cœur 7623258915) : les
        # contextes source (gNB-1) et cible (gNB-2) sont fondus, une session par
        # UE. Avant (`a13bc7e` à 2.67.7) : deux sessions par UE.
        'analyzer_sessions': ues,
        'analyzer_sessions_before_2_67_8': 2 * ues,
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
        # Règle de l'Analyzer `a13bc7e` : une session = (contexte UE, pdu_session_id)
        # (`session-engine` `discover_sessions_with_progress`). un contexte et une PDU par UE ; le GTP-U s'attache à la session, il n'en crée pas.
        'analyzer_sessions': ues,
        'procedures': {'registration': ues, 'pdu_session_establishment': ues},
        'results': {'success': ues, 'failure': 0},
        'causes': [],
        'setup_ms': {'registration_setup_ms': REG_ACCEPT_MS, 'pdu_setup_ms': PDU_ACCEPT_MS},
        'handover_count': {'n2': 0, 'xn': 0},
    }
    return trace, expected


IMS_DNN = 'ims'
IMS_REGISTER_CHALLENGE_MS = 15   # REGISTER -> 401
IMS_REGISTER_OK_MS = 25          # second REGISTER -> 200
IMS_TRYING_MS = 5
IMS_RINGING_MS = 180             # INVITE (appelant) -> 180 vu par l'appelant
IMS_ANSWER_MS = 3_000            # 180 -> 200 OK (décroché)
IMS_CALL_HOLD_MS = 20_000        # durée de la communication


def _ims_register(trace: Trace, ue: dict, t: int) -> int:
    imsi, ue_ip = ue['imsi'], ue['ue_ip']
    call_id = f'reg-{trace.fiction.hex_token(8)}@{ue_ip}'
    first = SIP.register(ue_ip, PCSCF_IP, imsi, 1, trace.fiction.hex_token(6), call_id)
    trace.sip_message(t, ue_ip, PCSCF_IP, first)
    nonce = trace.fiction.hex_token(16)
    challenge = SIP.response(401, 'Unauthorized', first, to_tag=trace.fiction.hex_token(4), extra=[
        f'WWW-Authenticate: Digest realm="{SIP.IMS_DOMAIN}",nonce="{nonce}",algorithm=AKAv1-MD5,qop="auth"'])
    trace.sip_message(t + IMS_REGISTER_CHALLENGE_MS, PCSCF_IP, ue_ip, challenge)
    # Réponse fictive (aucun calcul AKA, aucune clé) : une empreinte tirée de la graine.
    authorization = (f'Authorization: Digest username="{imsi}@{SIP.IMS_DOMAIN}",realm="{SIP.IMS_DOMAIN}",'
                     f'nonce="{nonce}",uri="sip:{SIP.IMS_DOMAIN}",response="{trace.fiction.hex_token(16)}",'
                     f'algorithm=AKAv1-MD5,qop=auth,nc=00000001,cnonce="{trace.fiction.hex_token(8)}"')
    second = SIP.register(ue_ip, PCSCF_IP, imsi, 2, trace.fiction.hex_token(6), call_id, authorization)
    t += IMS_REGISTER_CHALLENGE_MS + 10
    trace.sip_message(t, ue_ip, PCSCF_IP, second)
    t += IMS_REGISTER_OK_MS
    trace.sip_message(t, PCSCF_IP, ue_ip, SIP.response(200, 'OK', second, to_tag=trace.fiction.hex_token(4),
                                                         extra=['Service-Route: <sip:orig@192.0.2.50:5060;lr>']))
    return t


def _ims_call(trace: Trace, caller: dict, callee: dict, t: int, index: int) -> int:
    """Appel A -> B par le P-CSCF ; les deux jambes (A-P et P-B) sont capturées."""
    a_ip, b_ip = caller['ue_ip'], callee['ue_ip']
    call_id = f'call-{trace.fiction.hex_token(8)}@{a_ip}'
    session_id = 1000 + index
    invite_a = SIP.invite(a_ip, caller['imsi'], callee['imsi'], PCSCF_IP, trace.fiction.hex_token(6), call_id,
                          40000 + 2 * index, session_id)
    trace.sip_message(t, a_ip, PCSCF_IP, invite_a)
    trace.sip_message(t + IMS_TRYING_MS, PCSCF_IP, a_ip, SIP.response(100, 'Trying', invite_a))
    invite_b = SIP.invite(PCSCF_IP, caller['imsi'], callee['imsi'], b_ip, trace.fiction.hex_token(6), call_id,
                          40000 + 2 * index, session_id)
    trace.sip_message(t + 20, PCSCF_IP, b_ip, invite_b)
    to_tag = f'b{session_id}'
    trace.sip_message(t + IMS_RINGING_MS - 10, b_ip, PCSCF_IP, SIP.response(180, 'Ringing', invite_b, to_tag))
    trace.sip_message(t + IMS_RINGING_MS, PCSCF_IP, a_ip, SIP.response(180, 'Ringing', invite_a, to_tag))
    answer = t + IMS_RINGING_MS + IMS_ANSWER_MS
    sdp_b = SIP.sdp(b_ip, 42000 + 2 * index, session_id + 500)
    trace.sip_message(answer - 10, b_ip, PCSCF_IP, SIP.response(200, 'OK', invite_b, to_tag, body=sdp_b))
    trace.sip_message(answer, PCSCF_IP, a_ip, SIP.response(200, 'OK', invite_a, to_tag, body=sdp_b))
    from_tag = f'a{session_id}'
    trace.sip_message(answer + 20, a_ip, PCSCF_IP, SIP.in_dialog('ACK', 1, a_ip, caller['imsi'], callee['imsi'],
                                                                 from_tag, to_tag, trace.fiction.hex_token(6), call_id))
    trace.sip_message(answer + 30, PCSCF_IP, b_ip, SIP.in_dialog('ACK', 1, PCSCF_IP, caller['imsi'],
                                                                 callee['imsi'], from_tag, to_tag,
                                                                 trace.fiction.hex_token(6), call_id))
    end = answer + IMS_CALL_HOLD_MS
    bye_a = SIP.in_dialog('BYE', 2, a_ip, caller['imsi'], callee['imsi'], from_tag, to_tag,
                          trace.fiction.hex_token(6), call_id)
    trace.sip_message(end, a_ip, PCSCF_IP, bye_a)
    bye_b = SIP.in_dialog('BYE', 2, PCSCF_IP, caller['imsi'], callee['imsi'], from_tag, to_tag,
                          trace.fiction.hex_token(6), call_id)
    trace.sip_message(end + 10, PCSCF_IP, b_ip, bye_b)
    trace.sip_message(end + 30, b_ip, PCSCF_IP, SIP.response(200, 'OK', bye_b))
    trace.sip_message(end + 40, PCSCF_IP, a_ip, SIP.response(200, 'OK', bye_a))
    return end + 40


def ims_register_call(seed: int, ues: int) -> tuple:
    """IMS : chaque UE s'enregistre (REGISTER, 401, REGISTER, 200), puis les
    UE sont appairés (0->1, 2->3…) pour un appel voix AMR-WB par le P-CSCF
    fictif : INVITE, 100, 180, 200 (SDP), ACK, BYE, 200 sur les deux jambes.
    0.6.0 (cœur 7566079341 §A ; classement CLAUDE1 7565898501 point 3) :
    chaque UE ouvre d'abord une session PDU IMS sur N2 (DNN `ims`), et son
    SIP part de l'adresse UE de cette session, comme sur le lab. Fichiers
    `N2.pcap` et `IMS.pcap` (SIP sur UDP 5060, en clair)."""
    if ues < 2:
        raise ValueError('ims-register-call needs at least 2 UEs')
    trace = Trace(seed)
    _ng_setup(trace, 0, 0)
    members = [_new_ue(trace, i, 0) for i in range(ues)]
    for ue in members:
        _register_and_pdu(trace, ue, 100 + ue['index'] * UE_SPACING_MS, IMS_DNN)
    ims_start = 100 + ues * UE_SPACING_MS + 1_000
    for ue in members:
        _ims_register(trace, ue, ims_start + ue['index'] * 200)
    calls = ues // 2
    for k in range(calls):
        _ims_call(trace, members[2 * k], members[2 * k + 1], ims_start + 10_000 + k * 30_000, k)
    expected = {
        'ue_count': ues,
        # Règle de l'Analyzer `a13bc7e` : une session = (contexte UE, pdu_session_id)
        # (`session-engine` `discover_sessions_with_progress`). un contexte et une PDU IMS par UE ; le SIP s'attache par l'adresse UE, il n'en crée pas.
        'analyzer_sessions': ues,
        'procedures': {'registration': ues, 'pdu_session_establishment': ues, 'ims_registration': ues,
                       'ims_call': calls},
        'results': {'success': ues + calls, 'failure': 0},
        'causes': [],
        'setup_ms': {'registration_setup_ms': REG_ACCEPT_MS, 'pdu_setup_ms': PDU_ACCEPT_MS,
                     'ims_register_challenge_ms': IMS_REGISTER_CHALLENGE_MS,
                     'ims_call_ringing_ms': IMS_RINGING_MS,
                     'ims_call_answer_ms': IMS_RINGING_MS + IMS_ANSWER_MS},
        'handover_count': {'n2': 0, 'xn': 0},
        'ims': {'registered': ues, 'calls': calls, 'codec': 'AMR-WB',
                'call_duration_ms': IMS_CALL_HOLD_MS},
    }
    return trace, expected


LTE_EBI = 5
LTE_QCI = 9
LTE_APN = 'internet'
LTE_CREATE_SESSION_MS = 20     # Create Session Request -> Response
LTE_ATTACH_ACCEPT_MS = 50      # Attach Request -> Attach Accept
LTE_X2_AT_MS = 2_000
LTE_S1_AT_MS = 4_000
LTE_DETACH_AT_MS = 8_000


def lte_attach_ho_detach(seed: int, ues: int) -> tuple:
    """4G : S1 Setup des trois eNB ; par UE, attach avec bearer par défaut
    (S1AP + NAS EPS + S11 Create Session / Modify Bearer), handover X2 de
    eNB-1 vers eNB-2 (Path Switch + Modify Bearer), handover S1 de eNB-2
    vers eNB-3 (Required, Request, Ack, Command, Notify, Modify Bearer,
    libération de la source), puis detach à l'initiative de l'UE (Delete
    Session, Detach Accept, libération). Fichiers `S1-MME.pcap` et `S11.pcap`."""
    trace = Trace(seed)
    for enb in range(3):
        trace.s1(enb * 5, enb, True, 'S1SetupRequest', A.s1_setup_request(enb + 1, f'SYNTH-eNB-{enb + 1}'), stream=0)
        trace.s1(enb * 5 + 3, enb, False, 'S1SetupResponse', A.s1_setup_response(), stream=0)
    seq = 1
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        mme_id, enb_ids = 5000 + i, [100 + i, 200 + i, 300 + i]
        eci = [((enb + 1) << 8) | 1 for enb in range(3)]
        mme_cp, sgw_cp = 0x10000 + i, 0x20000 + i
        sgw_u, enb_u = trace.fiction.teid(), [trace.fiction.teid() for _ in range(3)]
        guti = E.eps_guti(A.MMEGI, A.MMEC, ue['tmsi'])
        t = 100 + i * 10_000
        trace.s1(t, 0, True, 'InitialUEMessage', A.initial_ue_message(enb_ids[0], E.attach_request(ue['imsi'], 1), eci[0]),
                 nas=['Attach Request', 'PDN Connectivity Request'])
        trace.s11(t + 10, True, V2.create_session_request(seq, ue['imsi'], mme_cp, MME_IP, LTE_APN, LTE_EBI, LTE_QCI))
        trace.s11(t + 10 + LTE_CREATE_SESSION_MS, False,
                  V2.create_session_response(seq, mme_cp, sgw_cp, SGW_C_IP, ue['ue_ip'], LTE_EBI, sgw_u, SGW_U_IP))
        seq += 1
        accept = E.attach_accept(1, E.activate_default_bearer_request(LTE_EBI, 1, LTE_APN, ue['ue_ip'], LTE_QCI), guti)
        trace.s1(t + LTE_ATTACH_ACCEPT_MS, 0, False, 'InitialContextSetupRequest',
                 A.initial_context_setup_request(mme_id, enb_ids[0], LTE_EBI, LTE_QCI, SGW_U_IP, sgw_u, accept),
                 nas=['Attach Accept', 'Activate Default EPS Bearer Context Request'])
        trace.s1(t + 70, 0, True, 'InitialContextSetupResponse',
                 A.initial_context_setup_response(mme_id, enb_ids[0], LTE_EBI, ENB_S1U_IPS[0], enb_u[0]))
        trace.s1(t + 80, 0, True, 'UplinkNASTransport',
                 A.uplink_nas_transport(mme_id, enb_ids[0], E.attach_complete(LTE_EBI), eci[0]),
                 nas=['Attach Complete', 'Activate Default EPS Bearer Context Accept'])
        trace.s11(t + 85, True, V2.modify_bearer_request(seq, sgw_cp, LTE_EBI, enb_u[0], ENB_S1U_IPS[0]))
        trace.s11(t + 95, False, V2.modify_bearer_response(seq, mme_cp, LTE_EBI))
        seq += 1
        # Handover X2 : eNB-1 -> eNB-2, puis bascule du chemin S1-U.
        h = t + LTE_X2_AT_MS
        trace.s1(h, 1, True, 'PathSwitchRequest',
                 A.path_switch_request(enb_ids[1], mme_id, LTE_EBI, ENB_S1U_IPS[1], enb_u[1], eci[1]))
        trace.s11(h + 10, True, V2.modify_bearer_request(seq, sgw_cp, LTE_EBI, enb_u[1], ENB_S1U_IPS[1]))
        trace.s11(h + 20, False, V2.modify_bearer_response(seq, mme_cp, LTE_EBI))
        seq += 1
        trace.s1(h + 30, 1, False, 'PathSwitchRequestAcknowledge', A.path_switch_request_acknowledge(mme_id, enb_ids[1]))
        # Handover S1 : eNB-2 -> eNB-3.
        h = t + LTE_S1_AT_MS
        trace.s1(h, 1, True, 'HandoverRequired', A.handover_required(mme_id, enb_ids[1], 3, eci[1], eci[2]))
        trace.s1(h + 10, 2, False, 'HandoverRequest', A.handover_request(mme_id, LTE_EBI, LTE_QCI, SGW_U_IP, sgw_u, eci[1], eci[2]))
        trace.s1(h + 25, 2, True, 'HandoverRequestAcknowledge',
                 A.handover_request_acknowledge(mme_id, enb_ids[2], LTE_EBI, ENB_S1U_IPS[2], enb_u[2]))
        trace.s1(h + 35, 1, False, 'HandoverCommand', A.handover_command(mme_id, enb_ids[1]))
        trace.s1(h + 70, 2, True, 'HandoverNotify', A.handover_notify(mme_id, enb_ids[2], eci[2]))
        trace.s11(h + 75, True, V2.modify_bearer_request(seq, sgw_cp, LTE_EBI, enb_u[2], ENB_S1U_IPS[2]))
        trace.s11(h + 85, False, V2.modify_bearer_response(seq, mme_cp, LTE_EBI))
        seq += 1
        trace.s1(h + 90, 1, False, 'UEContextReleaseCommand',
                 A.ue_context_release_command(mme_id, enb_ids[1], ('radioNetwork', 'successful-handover')))
        trace.s1(h + 95, 1, True, 'UEContextReleaseComplete', A.ue_context_release_complete(mme_id, enb_ids[1]))
        # Detach à l'initiative de l'UE sur eNB-3.
        d = t + LTE_DETACH_AT_MS
        trace.s1(d, 2, True, 'UplinkNASTransport',
                 A.uplink_nas_transport(mme_id, enb_ids[2], E.detach_request_mo(guti), eci[2]), nas=['Detach Request'])
        trace.s11(d + 10, True, V2.delete_session_request(seq, sgw_cp, LTE_EBI))
        trace.s11(d + 25, False, V2.delete_session_response(seq, mme_cp))
        seq += 1
        trace.s1(d + 30, 2, False, 'DownlinkNASTransport',
                 A.downlink_nas_transport(mme_id, enb_ids[2], E.detach_accept()), nas=['Detach Accept'])
        trace.s1(d + 40, 2, False, 'UEContextReleaseCommand',
                 A.ue_context_release_command(mme_id, enb_ids[2], ('nas', 'detach')))
        trace.s1(d + 45, 2, True, 'UEContextReleaseComplete', A.ue_context_release_complete(mme_id, enb_ids[2]))
    expected = {
        'ue_count': ues,
        # Règle de l'Analyzer `a13bc7e` : une session = (contexte UE, pdu_session_id)
        # (`session-engine` `discover_sessions_with_progress`). non prédit : découpage LTE propre à l'Analyzer (sessions `lte-session-*`).
        'analyzer_sessions': None,
        'procedures': {'attach': ues, 'default_bearer': ues, 'handover_x2': ues, 'handover_s1': ues,
                       'detach': ues},
        'results': {'success': ues, 'failure': 0},
        'causes': [
            {'domain': 'S1AP', 'kind': 'radioNetwork', 'value': 'handover-desirable-for-radio-reason',
             'count': 2 * ues},
            {'domain': 'S1AP', 'kind': 'radioNetwork', 'value': 'successful-handover', 'count': ues},
            {'domain': 'S1AP', 'kind': 'nas', 'value': 'detach', 'count': ues}],
        'setup_ms': {'attach_setup_ms': LTE_ATTACH_ACCEPT_MS, 'create_session_ms': LTE_CREATE_SESSION_MS},
        'handover_count': {'n2': 0, 'xn': 0, 's1': ues, 'x2': ues},
    }
    return trace, expected


CAUSE_5GSM_MISSING_OR_UNKNOWN_DNN = 27
CAUSE_5GMM_NO_NETWORK_SLICES = 62
CAUSE_5GMM_5GS_SERVICES_NOT_ALLOWED = 7
CAUSE_EMM_EPS_SERVICES_NOT_ALLOWED = 7
CAUSE_EMM_ESM_FAILURE = 19
CAUSE_ESM_MISSING_OR_UNKNOWN_APN = 27
REJECT_MS = 30          # requête -> rejet
UNKNOWN_DNN = 'unknown.dnn'
UNKNOWN_SST = 9


def _registration_rejected(trace: Trace, ue: dict, t: int, cause: int, requested_sst=None):
    g, amf_id, ran_id, nci = ue['gnb'], ue['amf_id'], ue['ran_id'], ue['nci']
    trace.send(t, g, True, 'InitialUEMessage',
               G.initial_ue_message(ran_id, N.registration_request(ue['imsi'], requested_sst), nci, 'mo-Signalling'),
               nas=['Registration Request'])
    trace.send(t + REJECT_MS, g, False, 'DownlinkNASTransport',
               G.downlink_nas_transport(amf_id, ran_id, N.registration_reject(cause)), nas=['Registration Reject'])
    release = ('nas', 'unspecified')
    trace.send(t + REJECT_MS + 5, g, False, 'UEContextReleaseCommand', G.ue_context_release_command(amf_id, ran_id, release))
    trace.send(t + REJECT_MS + 10, g, True, 'UEContextReleaseComplete', G.ue_context_release_complete(amf_id, ran_id, nci))


def _pdu_rejected_unknown_dnn(trace: Trace, ue: dict, t: int):
    """Registration acceptée, puis PDU Session Establishment Request vers un
    DNN inconnu, rejetée en 5GSM #27 dans un DL NAS Transport."""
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
    trace.send(t, g, True, 'UplinkNASTransport', G.uplink_nas_transport(amf_id, ran_id, N.registration_complete(), nci),
               nas=['Registration Complete'])
    t += 5
    request = N.ul_nas_transport(N.pdu_session_establishment_request(PSI, 1), PSI, SST, UNKNOWN_DNN)
    trace.send(t, g, True, 'UplinkNASTransport', G.uplink_nas_transport(amf_id, ran_id, request, nci),
               nas=['UL NAS Transport', 'PDU Session Establishment Request'])
    reject = N.dl_nas_transport(N.pdu_session_establishment_reject(PSI, 1, CAUSE_5GSM_MISSING_OR_UNKNOWN_DNN), PSI)
    trace.send(t + REJECT_MS, g, False, 'DownlinkNASTransport', G.downlink_nas_transport(amf_id, ran_id, reject),
               nas=['DL NAS Transport', 'PDU Session Establishment Reject'])


def failures_5g(seed: int, ues: int) -> tuple:
    """5G SA, échecs : les UE sont répartis en trois groupes (i mod 3) :
    0 = DNN inconnu (registration acceptée, PDU session rejetée 5GSM #27),
    1 = slice refusée (Requested NSSAI SST 9, Registration Reject 5GMM #62),
    2 = 5GS refusé (Registration Reject 5GMM #7). Fichier `N2.pcap`."""
    if ues < 3:
        raise ValueError('5g-failures needs at least 3 UEs')
    trace = Trace(seed)
    _ng_setup(trace, 0, 0)
    groups = Counter()
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        t = 100 + i * UE_SPACING_MS
        group = i % 3
        groups[group] += 1
        if group == 0:
            _pdu_rejected_unknown_dnn(trace, ue, t)
        elif group == 1:
            _registration_rejected(trace, ue, t, CAUSE_5GMM_NO_NETWORK_SLICES, UNKNOWN_SST)
        else:
            _registration_rejected(trace, ue, t, CAUSE_5GMM_5GS_SERVICES_NOT_ALLOWED)
    rejected = groups[1] + groups[2]
    expected = {
        'ue_count': ues,
        # Règle de l'Analyzer `a13bc7e` : une session = (contexte UE, pdu_session_id)
        # (`session-engine` `discover_sessions_with_progress`). seuls les UE « DNN inconnu » ont une PDU ; les Registration Reject n'ont pas de session tant que la 2.66.0 (sessions de signalisation) n'est pas servie.
        'analyzer_sessions': groups[0],
        'procedures': {'registration': ues, 'registration_rejected': rejected,
                       'pdu_session_establishment': groups[0], 'pdu_session_rejected': groups[0]},
        'results': {'success': 0, 'failure': ues},
        'causes': [c for c in [
            {'domain': '5GSM', 'kind': 'cause', 'value': CAUSE_5GSM_MISSING_OR_UNKNOWN_DNN, 'count': groups[0]},
            {'domain': '5GMM', 'kind': 'cause', 'value': CAUSE_5GMM_NO_NETWORK_SLICES, 'count': groups[1]},
            {'domain': '5GMM', 'kind': 'cause', 'value': CAUSE_5GMM_5GS_SERVICES_NOT_ALLOWED, 'count': groups[2]},
            {'domain': 'NGAP', 'kind': 'nas', 'value': 'unspecified', 'count': rejected},
        ] if c['count']],
        'setup_ms': {'registration_setup_ms': REG_ACCEPT_MS, 'reject_ms': REJECT_MS},
        'handover_count': {'n2': 0, 'xn': 0},
    }
    return trace, expected


def attach_reject_4g(seed: int, ues: int) -> tuple:
    """4G, échecs d'attach : groupe pair = Attach Reject EMM #7 (EPS refusé) ;
    groupe impair = Attach Reject EMM #19 (ESM failure) avec PDN Connectivity
    Reject ESM #27 (APN inconnu). Rejet avant tout Create Session : fichier
    `S1-MME.pcap` seul."""
    if ues < 2:
        raise ValueError('4g-attach-reject needs at least 2 UEs')
    trace = Trace(seed)
    trace.s1(0, 0, True, 'S1SetupRequest', A.s1_setup_request(1, 'SYNTH-eNB-1'), stream=0)
    trace.s1(3, 0, False, 'S1SetupResponse', A.s1_setup_response(), stream=0)
    emm7 = esm27 = 0
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        mme_id, enb_id, eci = 5000 + i, 100 + i, (1 << 8) | 1
        t = 100 + i * UE_SPACING_MS
        trace.s1(t, 0, True, 'InitialUEMessage', A.initial_ue_message(enb_id, E.attach_request(ue['imsi'], 1), eci),
                 nas=['Attach Request', 'PDN Connectivity Request'])
        if i % 2 == 0:
            reject = E.attach_reject(CAUSE_EMM_EPS_SERVICES_NOT_ALLOWED)
            names = ['Attach Reject']
            emm7 += 1
        else:
            reject = E.attach_reject(CAUSE_EMM_ESM_FAILURE, E.pdn_connectivity_reject(1, CAUSE_ESM_MISSING_OR_UNKNOWN_APN))
            names = ['Attach Reject', 'PDN Connectivity Reject']
            esm27 += 1
        trace.s1(t + REJECT_MS, 0, False, 'DownlinkNASTransport', A.downlink_nas_transport(mme_id, enb_id, reject),
                 nas=names)
        trace.s1(t + REJECT_MS + 5, 0, False, 'UEContextReleaseCommand',
                 A.ue_context_release_command(mme_id, enb_id, ('nas', 'unspecified')))
        trace.s1(t + REJECT_MS + 10, 0, True, 'UEContextReleaseComplete', A.ue_context_release_complete(mme_id, enb_id))
    expected = {
        'ue_count': ues,
        # Règle de l'Analyzer `a13bc7e` : une session = (contexte UE, pdu_session_id)
        # (`session-engine` `discover_sessions_with_progress`). non prédit : découpage LTE propre à l'Analyzer.
        'analyzer_sessions': None,
        'procedures': {'attach': ues, 'attach_rejected': ues},
        'results': {'success': 0, 'failure': ues},
        'causes': [
            {'domain': 'EMM', 'kind': 'cause', 'value': CAUSE_EMM_EPS_SERVICES_NOT_ALLOWED, 'count': emm7},
            {'domain': 'EMM', 'kind': 'cause', 'value': CAUSE_EMM_ESM_FAILURE, 'count': esm27},
            {'domain': 'ESM', 'kind': 'cause', 'value': CAUSE_ESM_MISSING_OR_UNKNOWN_APN, 'count': esm27},
            {'domain': 'S1AP', 'kind': 'nas', 'value': 'unspecified', 'count': ues},
        ],
        'setup_ms': {'reject_ms': REJECT_MS},
        'handover_count': {'n2': 0, 'xn': 0},
    }
    return trace, expected


SCENARIOS = {
    '5g-service-request': service_request,
    '5g-handover-n2': handover_n2,
    'n6-traffic': n6_traffic,
    'ims-register-call': ims_register_call,
    '4g-attach-ho-detach': lte_attach_ho_detach,
    '5g-failures': failures_5g,
    '4g-attach-reject': attach_reject_4g,
}


# 0.7.0 — un scénario par écart du registre des procédures (module `gaps`).
from .gaps import GAP_SCENARIOS  # noqa: E402

SCENARIOS.update(GAP_SCENARIOS)

# 0.7.1 — trafic TCP perturbé sur N3 (module `tcp_impaired`).
from .tcp_impaired import tcp_impaired  # noqa: E402

SCENARIOS['n6-tcp-impaired'] = tcp_impaired

# 0.7.2 — un flux N6 par cas de classification (module `app_mix`).
from .app_mix import app_mix  # noqa: E402

SCENARIOS['n6-app-mix'] = app_mix

# 0.7.5 — média RTP perturbé de façon connue (module `rtp_impaired`).
from .rtp_impaired import rtp_impaired  # noqa: E402

SCENARIOS['ims-rtp-impaired'] = rtp_impaired

# 0.7.7 — contextes UE 5G sans session PDU (module `registration_only`).
from .registration_only import registration_only  # noqa: E402

SCENARIOS['5g-registration-only'] = registration_only

# 0.7.8 — les flux de `n6-app-mix` sur S1-U, après un attach LTE (module `app_mix_4g`).
from .app_mix_4g import lte_app_mix  # noqa: E402

SCENARIOS['4g-app-mix'] = lte_app_mix

# 0.7.9 — messages de nœud NGAP (module `node_messages`).
from .node_messages import node_messages  # noqa: E402

SCENARIOS['5g-node-messages'] = node_messages

# 0.7.10 — modification de session PDU (module `pdu_modify`).
from .pdu_modify import pdu_modify  # noqa: E402

SCENARIOS['5g-pdu-modify'] = pdu_modify

# 0.7.11 — Paging et réponse de l'UE (module `paging`).
from .paging import paging_scenario  # noqa: E402

SCENARIOS['5g-paging'] = paging_scenario

# 0.7.12 — procédures du contexte UE (module `ue_context`).
from .ue_context import ue_context  # noqa: E402

SCENARIOS['5g-ue-context'] = ue_context

# 0.7.13 — handover N2 complet (module `handover_n2_full`).
from .handover_n2_full import handover_n2_full  # noqa: E402

SCENARIOS['5g-handover-n2-full'] = handover_n2_full

# 0.7.14 — AMF-UE-NGAP-ID réutilisé sans handover (module `amf_id_reuse`).
from .amf_id_reuse import amf_id_reuse  # noqa: E402

SCENARIOS['5g-amf-id-reuse'] = amf_id_reuse

# 0.7.15 — erreurs et qualité, codes 9, 19, 30, 52 (module `errors_quality`).
from .errors_quality import errors_quality  # noqa: E402

SCENARIOS['5g-errors-quality'] = errors_quality

# 0.7.16 — handover X2 vu sur X2-C (module `handover_x2ap`).
from .handover_x2ap import handover_x2ap  # noqa: E402

SCENARIOS['4g-handover-x2ap'] = handover_x2ap

# 0.7.17 — EN-DC, ajout du SgNB sur X2-C (module `endc_sgnb`).
from .endc_sgnb import endc_sgnb  # noqa: E402

SCENARIOS['4g-endc-sgnb'] = endc_sgnb

# 0.7.18 — EN-DC, TEID S1-U porté par deux contextes (module `endc_sgnb`).
from .endc_sgnb import endc_sgnb_teid_ambiguous  # noqa: E402

SCENARIOS['4g-endc-sgnb-teid-ambiguous'] = endc_sgnb_teid_ambiguous

# 0.7.19 — handover Xn vu sur Xn-C et par l'AMF (module `handover_xnap`).
from .handover_xnap import handover_xnap  # noqa: E402

SCENARIOS['5g-handover-xnap'] = handover_xnap

# 0.8.0 — preuve NAS et de bout en bout sur banc, NAS chiffré avec le jeu de
# test 1 de TS 35.208 et K_SEAF lue sur le SBI (module `nas_bench`).
from .nas_bench import nas_ciphered_bench  # noqa: E402

SCENARIOS['5g-nas-ciphered-bench'] = nas_ciphered_bench

# 0.9.0 — preuve du déchiffrement ESP sur banc : N2 sous ESP (GCM, CBC +
# HMAC), vecteurs publics seulement (module `ipsec_bench`, cœur #17 r294).
from .ipsec_bench import ipsec_esp_bench  # noqa: E402

SCENARIOS['ipsec-esp-bench'] = ipsec_esp_bench

# 0.9.2 — banc NAS avec copies du N2 et du SBI coupées entre deux UE
# (module `segment_bench`, cœur #17 r296, r297 ; Analyzer 2.68.1).
from .segment_bench import nas_segment_bench  # noqa: E402

SCENARIOS['5g-nas-segment-bench'] = nas_segment_bench

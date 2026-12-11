"""0.7.17 — `4g-endc-sgnb` : EN-DC, ajout du SgNB sur X2-C (lot X2-2 de
l'Analyzer 2.67.13, cœur OIRAN-POLARIS #14 7628065279).

Par UE, attach sur eNB-1 (le MeNB ; S1AP + NAS EPS + S11) puis, sur
l'association X2 MeNB <-> en-gNB :
- UE pairs : SgNB Addition Request en PDCP au SgNB (l'IE 205 porte en
  `s1-UL-GTPtunnelEndpoint` le TEID S1-U montant du SGW, celui de l'Initial
  Context Setup), Acknowledge, Reconfiguration Complete ; avant le detach,
  SgNB Release Request et son Acknowledge ;
- UE impairs : SgNB Addition Request en PDCP au MeNB (aucune clé S1) et son
  Reject : hors de toute session.
Les MeNB et SgNB UE X2AP ID sont LES MÊMES pour tous les UE (réutilisés).
Fichiers `S1-MME.pcap`, `S11.pcap`, `X2.pcap`."""
from . import gtpv2 as V2
from . import nas4g as E
from . import s1ap as A
from . import x2ap as X
from .fiction import ENB_IPS, ENB_S1U_IPS, GNB_IPS, GNB_N3_IPS, MME_IP, SGW_C_IP, SGW_U_IP
from .pcapw import SCTP_PPID_X2AP, SctpAssociation
from .scenarios import (BASE_EPOCH_US, LTE_APN, LTE_ATTACH_ACCEPT_MS, LTE_CREATE_SESSION_MS, LTE_DETACH_AT_MS,
                        LTE_EBI, LTE_QCI, Trace, _new_ue)

SCTP_PORT_X2AP = 36422
MENB_ID = 3
SGNB_ID = 4
ENDC_AT_MS = 1_000
SGNB_ACK_MS = 20
SGNB_REJECT_MS = 15


def _x2(trace: Trace, t_ms: int, from_menb: bool, name: str, pdu: bytes):
    if not hasattr(trace, 'x2_assoc'):
        trace.x2_assoc = SctpAssociation(ENB_IPS[0], SCTP_PORT_X2AP, GNB_IPS[0], SCTP_PORT_X2AP, 0x58000002)
        trace.x2ap = {}
    src = ENB_IPS[0] if from_menb else GNB_IPS[0]
    trace.writer('X2').add_sctp(BASE_EPOCH_US + t_ms * 1000, trace.x2_assoc, src, pdu, 1, SCTP_PPID_X2AP)
    trace.interfaces.add('X2')
    trace.x2ap[name] = trace.x2ap.get(name, 0) + 1


def endc_sgnb(seed: int, ues: int, shared_teid: bool = False) -> tuple:
    """`shared_teid` (0.7.18, `4g-endc-sgnb-teid-ambiguous`) : tous les UE
    reçoivent le MÊME TEID S1-U montant du SGW ; seul l'UE 0 ajoute un SgNB
    (PDCP au SgNB, ce TEID) : deux contextes LTE portent ce TEID, l'ajout
    n'a pas de contexte unique."""
    if ues < 2:
        raise ValueError('4g-endc-sgnb needs at least 2 UEs')
    shared = None
    trace = Trace(seed)
    trace.s1(0, 0, True, 'S1SetupRequest', A.s1_setup_request(1, 'SYNTH-eNB-1'), stream=0)
    trace.s1(3, 0, False, 'S1SetupResponse', A.s1_setup_response(), stream=0)
    seq = 1
    success = failure = 0
    in_session, outside = [], []
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        mme_id, enb_id, eci = 5000 + i, 100 + i, (1 << 8) | 1
        mme_cp, sgw_cp = 0x10000 + i, 0x20000 + i
        sgw_u, enb_u = trace.fiction.teid(), trace.fiction.teid()
        if shared_teid:
            shared = shared or sgw_u
            sgw_u = shared
        guti = E.eps_guti(A.MMEGI, A.MMEC, ue['tmsi'])
        t = 100 + i * 10_000
        trace.s1(t, 0, True, 'InitialUEMessage', A.initial_ue_message(enb_id, E.attach_request(ue['imsi'], 1), eci),
                 nas=['Attach Request', 'PDN Connectivity Request'])
        trace.s11(t + 10, True, V2.create_session_request(seq, ue['imsi'], mme_cp, MME_IP, LTE_APN, LTE_EBI, LTE_QCI))
        trace.s11(t + 10 + LTE_CREATE_SESSION_MS, False,
                  V2.create_session_response(seq, mme_cp, sgw_cp, SGW_C_IP, ue['ue_ip'], LTE_EBI, sgw_u, SGW_U_IP))
        seq += 1
        accept = E.attach_accept(1, E.activate_default_bearer_request(LTE_EBI, 1, LTE_APN, ue['ue_ip'], LTE_QCI), guti)
        trace.s1(t + LTE_ATTACH_ACCEPT_MS, 0, False, 'InitialContextSetupRequest',
                 A.initial_context_setup_request(mme_id, enb_id, LTE_EBI, LTE_QCI, SGW_U_IP, sgw_u, accept),
                 nas=['Attach Accept', 'Activate Default EPS Bearer Context Request'])
        trace.s1(t + 70, 0, True, 'InitialContextSetupResponse',
                 A.initial_context_setup_response(mme_id, enb_id, LTE_EBI, ENB_S1U_IPS[0], enb_u))
        trace.s1(t + 80, 0, True, 'UplinkNASTransport',
                 A.uplink_nas_transport(mme_id, enb_id, E.attach_complete(LTE_EBI), eci),
                 nas=['Attach Complete', 'Activate Default EPS Bearer Context Accept'])
        trace.s11(t + 85, True, V2.modify_bearer_request(seq, sgw_cp, LTE_EBI, enb_u, ENB_S1U_IPS[0]))
        trace.s11(t + 95, False, V2.modify_bearer_response(seq, mme_cp, LTE_EBI))
        seq += 1
        h = t + ENDC_AT_MS
        pdcp_at_sgnb = i % 2 == 0
        # 0.7.18 — TEID partagé : seul l'UE 0 ajoute un SgNB.
        if not (shared_teid and i > 0):
            success, failure = _sgnb(trace, h, t, i, pdcp_at_sgnb, sgw_u, eci, success, failure, in_session, outside,
                                     shared_teid)
        d = t + LTE_DETACH_AT_MS
        trace.s1(d, 0, True, 'UplinkNASTransport',
                 A.uplink_nas_transport(mme_id, enb_id, E.detach_request_mo(guti), eci), nas=['Detach Request'])
        trace.s11(d + 10, True, V2.delete_session_request(seq, sgw_cp, LTE_EBI))
        trace.s11(d + 25, False, V2.delete_session_response(seq, mme_cp))
        seq += 1
        trace.s1(d + 30, 0, False, 'DownlinkNASTransport',
                 A.downlink_nas_transport(mme_id, enb_id, E.detach_accept()), nas=['Detach Accept'])
        trace.s1(d + 40, 0, False, 'UEContextReleaseCommand', A.ue_context_release_command(mme_id, enb_id, ('nas', 'detach')))
        trace.s1(d + 45, 0, True, 'UEContextReleaseComplete', A.ue_context_release_complete(mme_id, enb_id))
    expected = {
        'ue_count': ues,
        # 0.7.18 — `shared_teid` : l'ajout porte un TEID de deux contextes
        # (raison `sgnb_addition_without_unique_context` de l'Analyzer 2.67.14).
        'sgnb_addition_without_unique_context': 1 if shared_teid else 0,
        # Analyzer X2-2 : une session LTE par UE ; l'EN-DC en PDCP au SgNB y
        # entre par le TEID S1-U, celui en PDCP au MeNB reste hors session.
        'analyzer_sessions': ues,
        'endc_sgnb': {
            # 0.7.18 — hors session : PDCP au MeNB, ou TEID sans contexte unique.
            'addition': {'success': success, 'failure': failure},
            'x2ap_messages_in_session': in_session,
            'x2ap_messages_outside_session': outside,
            'reused_x2ap_ids': {'menb': MENB_ID, 'sgnb': SGNB_ID},
        },
        'x2ap_messages': dict(sorted(trace.x2ap.items())),
        'procedures': {'attach': ues, 'detach': ues},
        'results': {'success': ues, 'failure': 0},
        'causes': [{'domain': 'S1AP', 'kind': 'nas', 'value': 'detach', 'count': ues}],
        'setup_ms': {},
        'handover_count': {'n2': 0, 'xn': 0, 's1': 0, 'x2': 0},
    }
    return trace, expected


def _sgnb(trace, h, t, i, pdcp_at_sgnb, sgw_u, eci, success, failure, in_session, outside, ambiguous):
    """Un ajout de SgNB et sa suite (0.7.17), rendu sous forme de compteurs."""
    _x2(trace, h, True, 'SgNBAdditionRequest',
        X.sgnb_addition_request(MENB_ID, LTE_EBI, LTE_QCI, pdcp_at_sgnb, SGW_U_IP, sgw_u, ENB_S1U_IPS[0],
                                trace.fiction.teid(), eci))
    x2 = ['SgNBAdditionRequest']
    if pdcp_at_sgnb:
        _x2(trace, h + SGNB_ACK_MS, False, 'SgNBAdditionRequestAcknowledge',
            X.sgnb_addition_request_acknowledge(MENB_ID, SGNB_ID, LTE_EBI, GNB_N3_IPS[0], trace.fiction.teid()))
        _x2(trace, h + 30, True, 'SgNBReconfigurationComplete', X.sgnb_reconfiguration_complete(MENB_ID, SGNB_ID))
        r = t + LTE_DETACH_AT_MS - 200
        _x2(trace, r, True, 'SgNBReleaseRequest',
            X.sgnb_release_request(MENB_ID, SGNB_ID, ('radioNetwork', 'normal-release')))
        _x2(trace, r + 10, False, 'SgNBReleaseRequestAcknowledge',
            X.sgnb_release_request_acknowledge(MENB_ID, SGNB_ID))
        x2 += ['SgNBAdditionRequestAcknowledge', 'SgNBReconfigurationComplete', 'SgNBReleaseRequest',
               'SgNBReleaseRequestAcknowledge']
        (outside if ambiguous else in_session).append(x2)
        success += 1
    else:
        _x2(trace, h + SGNB_REJECT_MS, False, 'SgNBAdditionRequestReject',
            X.sgnb_addition_request_reject(MENB_ID, ('radioNetwork', 'no-radio-resources-available')))
        outside.append(x2 + ['SgNBAdditionRequestReject'])
        failure += 1
    return success, failure


def endc_sgnb_teid_ambiguous(seed: int, ues: int) -> tuple:
    """0.7.18 — `4g-endc-sgnb-teid-ambiguous` (cœur OIRAN-POLARIS #14
    7629103213) : voir `endc_sgnb(shared_teid=True)`."""
    return endc_sgnb(seed, ues, shared_teid=True)

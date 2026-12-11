"""0.7.16 — `4g-handover-x2ap` : handover X2 vu sur X2-C (TS 36.423) en plus
du Path Switch S1AP (lot X2-1 de l'Analyzer, cœur OIRAN-POLARIS #14
7626289512).

Par UE, attach sur eNB-1 (S1AP + NAS EPS + S11) puis :
- UE pairs : X2 HandoverRequest (eNB-1 -> eNB-2), Acknowledge, SN Status
  Transfer ; Path Switch S1AP par eNB-2 et Modify Bearer S11 ; X2 UE Context
  Release (eNB-2 -> eNB-1) ; detach sur eNB-2 ;
- UE impairs : X2 HandoverRequest, Handover Preparation Failure ; detach sur
  eNB-1.
Les Old et New eNB UE X2AP ID sont LES MÊMES pour tous les UE (réutilisés
après chaque fin de procédure, sur la même association X2) : seul le
`mME-UE-S1AP-ID` du HandoverRequest et l'ordre des messages distinguent les
UE. Fichiers `S1-MME.pcap`, `S11.pcap` et `X2.pcap` (SCTP PPID 27, port
36422 des deux côtés)."""
from . import gtpv2 as V2
from . import nas4g as E
from . import s1ap as A
from . import x2ap as X
from .fiction import ENB_IPS, ENB_S1U_IPS, MME_IP, SGW_C_IP, SGW_U_IP
from .pcapw import SCTP_PPID_X2AP, SctpAssociation
from .scenarios import (BASE_EPOCH_US, LTE_APN, LTE_ATTACH_ACCEPT_MS, LTE_CREATE_SESSION_MS, LTE_EBI, LTE_QCI,
                        LTE_X2_AT_MS, LTE_DETACH_AT_MS, Trace, _new_ue)

SCTP_PORT_X2AP = 36422
OLD_X2_ID = 7
NEW_X2_ID = 9
X2_ACK_MS = 15
X2_FAILURE_MS = 12


def _x2(trace: Trace, t_ms: int, from_source: bool, name: str, pdu: bytes, stream: int = 1):
    if not hasattr(trace, 'x2_assoc'):
        trace.x2_assoc = SctpAssociation(ENB_IPS[0], SCTP_PORT_X2AP, ENB_IPS[1], SCTP_PORT_X2AP, 0x58000001)
        trace.x2ap = {}
    src = ENB_IPS[0] if from_source else ENB_IPS[1]
    trace.writer('X2').add_sctp(BASE_EPOCH_US + t_ms * 1000, trace.x2_assoc, src, pdu, stream, SCTP_PPID_X2AP)
    trace.interfaces.add('X2')
    trace.x2ap[name] = trace.x2ap.get(name, 0) + 1


def handover_x2ap(seed: int, ues: int) -> tuple:
    if ues < 2:
        raise ValueError('4g-handover-x2ap needs at least 2 UEs')
    trace = Trace(seed)
    for enb in range(2):
        trace.s1(enb * 5, enb, True, 'S1SetupRequest', A.s1_setup_request(enb + 1, f'SYNTH-eNB-{enb + 1}'), stream=0)
        trace.s1(enb * 5 + 3, enb, False, 'S1SetupResponse', A.s1_setup_response(), stream=0)
    seq = 1
    success = failure = 0
    per_ue = []
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        mme_id, enb_ids = 5000 + i, [100 + i, 200 + i]
        eci = [((enb + 1) << 8) | 1 for enb in range(2)]
        mme_cp, sgw_cp = 0x10000 + i, 0x20000 + i
        sgw_u, enb_u = trace.fiction.teid(), [trace.fiction.teid() for _ in range(2)]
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
        h = t + LTE_X2_AT_MS
        _x2(trace, h, True, 'HandoverRequest',
            X.handover_request(OLD_X2_ID, mme_id, LTE_EBI, LTE_QCI, SGW_U_IP, sgw_u, eci[1], eci[0]))
        x2 = ['HandoverRequest']
        if i % 2 == 0:
            _x2(trace, h + X2_ACK_MS, False, 'HandoverRequestAcknowledge',
                X.handover_request_acknowledge(OLD_X2_ID, NEW_X2_ID, LTE_EBI, ENB_S1U_IPS[1], enb_u[1]))
            _x2(trace, h + 20, True, 'SNStatusTransfer', X.sn_status_transfer(OLD_X2_ID, NEW_X2_ID, LTE_EBI))
            trace.s1(h + 40, 1, True, 'PathSwitchRequest',
                     A.path_switch_request(enb_ids[1], mme_id, LTE_EBI, ENB_S1U_IPS[1], enb_u[1], eci[1]))
            trace.s11(h + 50, True, V2.modify_bearer_request(seq, sgw_cp, LTE_EBI, enb_u[1], ENB_S1U_IPS[1]))
            trace.s11(h + 60, False, V2.modify_bearer_response(seq, mme_cp, LTE_EBI))
            seq += 1
            trace.s1(h + 70, 1, False, 'PathSwitchRequestAcknowledge',
                     A.path_switch_request_acknowledge(mme_id, enb_ids[1]))
            _x2(trace, h + 80, False, 'UEContextRelease', X.ue_context_release(OLD_X2_ID, NEW_X2_ID))
            x2 += ['HandoverRequestAcknowledge', 'SNStatusTransfer', 'UEContextRelease']
            serving, enb_id, cell = 1, enb_ids[1], eci[1]
            success += 1
        else:
            _x2(trace, h + X2_FAILURE_MS, False, 'HandoverPreparationFailure',
                X.handover_preparation_failure(OLD_X2_ID, ('radioNetwork', 'no-radio-resources-available-in-target-cell')))
            x2 += ['HandoverPreparationFailure']
            serving, enb_id, cell = 0, enb_ids[0], eci[0]
            failure += 1
        per_ue.append(x2)
        d = t + LTE_DETACH_AT_MS
        trace.s1(d, serving, True, 'UplinkNASTransport',
                 A.uplink_nas_transport(mme_id, enb_id, E.detach_request_mo(guti), cell), nas=['Detach Request'])
        trace.s11(d + 10, True, V2.delete_session_request(seq, sgw_cp, LTE_EBI))
        trace.s11(d + 25, False, V2.delete_session_response(seq, mme_cp))
        seq += 1
        trace.s1(d + 30, serving, False, 'DownlinkNASTransport',
                 A.downlink_nas_transport(mme_id, enb_id, E.detach_accept()), nas=['Detach Accept'])
        trace.s1(d + 40, serving, False, 'UEContextReleaseCommand',
                 A.ue_context_release_command(mme_id, enb_id, ('nas', 'detach')))
        trace.s1(d + 45, serving, True, 'UEContextReleaseComplete', A.ue_context_release_complete(mme_id, enb_id))
    expected = {
        'ue_count': ues,
        # Analyzer X2-1 : une session LTE par UE, X2 + S1 + S11 (la cible d'un
        # handover réussi rejoint la source par la règle 2.66.6).
        'analyzer_sessions': ues,
        'handover_x2ap': {
            'preparation': {'success': success, 'failure': failure},
            'x2ap_messages_per_ue': per_ue,
            'reused_x2ap_ids': {'old': OLD_X2_ID, 'new': NEW_X2_ID},
            'mme_ue_s1ap_ids': [5000 + i for i in range(ues)],
        },
        'x2ap_messages': dict(sorted(trace.x2ap.items())),
        'procedures': {'attach': ues, 'detach': ues, 'handover_x2': success},
        'results': {'success': ues, 'failure': 0},
        'causes': [{'domain': 'S1AP', 'kind': 'nas', 'value': 'detach', 'count': ues}],
        'setup_ms': {},
        'handover_count': {'n2': 0, 'xn': 0, 's1': 0, 'x2': success},
    }
    return trace, expected

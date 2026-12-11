"""0.7.19 — `5g-handover-xnap` : handover Xn vu sur Xn-C (TS 38.423) et par
l'AMF (Path Switch NGAP) (lot Xn-1 de l'Analyzer 2.67.19, cœur
OIRAN-POLARIS #14 7637524716).

Par UE, Registration et session PDU sur gNB-1 puis :
- UE pairs : XnAP HandoverRequest (gNB-1 -> gNB-2, `ng-c-UE-reference` =
  l'AMF-UE-NGAP-ID de l'UE), Acknowledge, SN Status Transfer ; NGAP Path
  Switch Request du gNB-2 (nouveau RAN-UE-NGAP-ID, IE 100 = l'AMF-UE-NGAP-ID
  de la source) et son Acknowledge ; XnAP UE Context Release (gNB-2 ->
  gNB-1) ; libération sur gNB-2 ;
- UE impairs : XnAP HandoverRequest et Handover Preparation Failure ;
  libération sur gNB-1.
Les NG-RAN node UE XnAP ID source et cible sont LES MÊMES pour tous les UE.
Fichiers `N2.pcap` et `Xn.pcap` (SCTP PPID 61, port 38422)."""
from . import ngap as G
from . import xnap as X
from .fiction import AMF_IP, GNB_IPS, GNB_N3_IPS, UPF_N3_IP
from .pcapw import SCTP_PPID_XNAP, SctpAssociation
from .scenarios import (BASE_EPOCH_US, PDU_ACCEPT_MS, PSI, REG_ACCEPT_MS, SST, UE_SPACING_MS, Trace, _new_ue,
                        _ng_setup, _register_and_pdu, _release_inactivity)

SCTP_PORT_XNAP = 38422
SOURCE_XN_ID = 5
TARGET_XN_ID = 9
XN_AT_MS = 1_000


def _xn(trace: Trace, t_ms: int, from_source: bool, name: str, pdu: bytes):
    if not hasattr(trace, 'xn_assoc'):
        trace.xn_assoc = SctpAssociation(GNB_IPS[0], SCTP_PORT_XNAP, GNB_IPS[1], SCTP_PORT_XNAP, 0x58000003)
        trace.xnap = {}
    src = GNB_IPS[0] if from_source else GNB_IPS[1]
    trace.writer('Xn').add_sctp(BASE_EPOCH_US + t_ms * 1000, trace.xn_assoc, src, pdu, 1, SCTP_PPID_XNAP)
    trace.interfaces.add('Xn')
    trace.xnap[name] = trace.xnap.get(name, 0) + 1


def handover_xnap(seed: int, ues: int) -> tuple:
    if ues < 2:
        raise ValueError('5g-handover-xnap needs at least 2 UEs')
    trace = Trace(seed)
    _ng_setup(trace, 0, 0)
    _ng_setup(trace, 1, 10)
    success = failure = 0
    per_ue = []
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        t = _register_and_pdu(trace, ue, 100 + i * UE_SPACING_MS * 10) + XN_AT_MS
        amf_id = ue['amf_id']
        target_nci = (2 << 14) | 1
        _xn(trace, t, True, 'HandoverRequest',
            X.handover_request(SOURCE_XN_ID, amf_id, PSI, SST, UPF_N3_IP, ue['ul_teid'], AMF_IP, target_nci, ue['nci']))
        xn = ['HandoverRequest']
        if i % 2 == 0:
            _xn(trace, t + 15, False, 'HandoverRequestAcknowledge',
                X.handover_request_acknowledge(SOURCE_XN_ID, TARGET_XN_ID, PSI))
            _xn(trace, t + 20, True, 'SNStatusTransfer', X.sn_status_transfer(SOURCE_XN_ID, TARGET_XN_ID))
            target_ran = 2_000 + i
            dl_teid = trace.fiction.teid()
            trace.send(t + 40, 1, True, 'PathSwitchRequest',
                       G.path_switch_request(target_ran, amf_id, PSI, GNB_N3_IPS[1], dl_teid, target_nci))
            trace.send(t + 60, 1, False, 'PathSwitchRequestAcknowledge',
                       G.path_switch_request_acknowledge(amf_id, target_ran, PSI, SST, UPF_N3_IP, ue['ul_teid']))
            _xn(trace, t + 80, False, 'UEContextRelease', X.ue_context_release(SOURCE_XN_ID, TARGET_XN_ID))
            xn += ['HandoverRequestAcknowledge', 'SNStatusTransfer', 'UEContextRelease']
            ue.update({'gnb': 1, 'ran_id': target_ran, 'nci': target_nci})
            success += 1
        else:
            _xn(trace, t + 12, False, 'HandoverPreparationFailure',
                X.handover_preparation_failure(SOURCE_XN_ID, ('radioNetwork', 'no-radio-resources-available-in-target-cell')))
            xn += ['HandoverPreparationFailure']
            failure += 1
        per_ue.append(xn)
        _release_inactivity(trace, ue, t + 2_000)
    expected = {
        'ue_count': ues,
        # Analyzer Xn-1 (2.67.19) : une session par UE, N2 + Xn (la cible d'un
        # HO Xn réussi rejoint la source par la continuité Xn en 5G, IE 100).
        'analyzer_sessions': ues,
        'handover_xnap': {
            'preparation': {'success': success, 'failure': failure},
            'xnap_messages_per_ue': per_ue,
            'reused_xnap_ids': {'source': SOURCE_XN_ID, 'target': TARGET_XN_ID},
            'path_switch': success,
        },
        'xnap_messages': dict(sorted(trace.xnap.items())),
        'procedures': {'registration': ues, 'pdu_session_establishment': ues, 'handover_xn': success},
        'results': {'success': ues, 'failure': 0},
        'causes': [{'domain': 'NGAP', 'kind': 'radioNetwork', 'value': 'user-inactivity', 'count': 2 * ues}],
        'setup_ms': {'registration_setup_ms': REG_ACCEPT_MS, 'pdu_setup_ms': PDU_ACCEPT_MS},
        'handover_count': {'n2': 0, 'xn': success},
    }
    return trace, expected

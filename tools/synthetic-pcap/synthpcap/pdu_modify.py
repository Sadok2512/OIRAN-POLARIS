"""0.7.10 — `5g-pdu-modify` : modification de session PDU (lot NGAP-2 de
l'Analyzer 2.67.4, cœur OIRAN-POLARIS #14 7619243151).

Par UE : Registration et session PDU ; puis PDU Session Resource Modify
initiée par l'AMF (code 26), réussie pour les UE pairs (IE 65), en échec pour
les UE impairs (IE 54, cause radio unspecified) ; puis Modify Indication du
NG-RAN (27), confirmée (IE 62) pour tous. Fichier `N2.pcap`."""
from . import ngap as G
from .fiction import GNB_N3_IPS, UPF_N3_IP
from .scenarios import PDU_ACCEPT_MS, PSI, REG_ACCEPT_MS, UE_SPACING_MS, Trace, _new_ue, _ng_setup, _register_and_pdu

MODIFY_AFTER_MS = 300
MODIFY_RESPONSE_MS = 15


def pdu_modify(seed: int, ues: int) -> tuple:
    if ues < 2:
        raise ValueError('5g-pdu-modify needs at least 2 UEs')
    trace = Trace(seed)
    _ng_setup(trace, 0, 0)
    succeeded = failed = 0
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        t = _register_and_pdu(trace, ue, 100 + i * UE_SPACING_MS) + MODIFY_AFTER_MS
        g, amf_id, ran_id = ue['gnb'], ue['amf_id'], ue['ran_id']
        success = i % 2 == 0
        trace.send(t, g, False, 'PDUSessionResourceModifyRequest', G.pdu_session_resource_modify_request(amf_id, ran_id, PSI))
        trace.send(t + MODIFY_RESPONSE_MS, g, True, 'PDUSessionResourceModifyResponse',
                   G.pdu_session_resource_modify_response(amf_id, ran_id, PSI, success))
        succeeded += success
        failed += not success
        t += MODIFY_AFTER_MS
        trace.send(t, g, True, 'PDUSessionResourceModifyIndication',
                   G.pdu_session_resource_modify_indication(amf_id, ran_id, PSI, GNB_N3_IPS[g], ue['dl_teid']))
        trace.send(t + MODIFY_RESPONSE_MS, g, False, 'PDUSessionResourceModifyConfirm',
                   G.pdu_session_resource_modify_confirm(amf_id, ran_id, PSI, UPF_N3_IP, ue['ul_teid']))
    expected = {
        'ue_count': ues,
        'analyzer_sessions': ues,
        # Registre de l'Analyzer 2.67.4 : une tentative par PDU demandée.
        'pdu_modify': {'success': succeeded, 'failure': failed},
        'pdu_modify_indication': {'success': ues, 'failure': 0},
        'procedures': {'registration': ues, 'pdu_session_establishment': ues,
                       'pdu_session_modify': ues, 'pdu_session_modify_indication': ues},
        'results': {'success': ues, 'failure': 0},
        'causes': [c for c in [{'domain': 'NGAP', 'kind': 'radioNetwork', 'value': 'unspecified', 'count': failed}]
                   if c['count']],
        'setup_ms': {'registration_setup_ms': REG_ACCEPT_MS, 'pdu_setup_ms': PDU_ACCEPT_MS},
        'handover_count': {'n2': 0, 'xn': 0},
    }
    return trace, expected

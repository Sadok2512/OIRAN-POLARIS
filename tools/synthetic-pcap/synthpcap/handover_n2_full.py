"""0.7.13 — `5g-handover-n2-full` : handover N2 complet (lot NGAP-5 de
l'Analyzer 2.67.7, cœur OIRAN-POLARIS #14 7622803491).

Comme `5g-handover-n2` (Required → Request → Acknowledge → Command →
Notify, gNB-1 → gNB-2), avec en plus l'Uplink RAN Status Transfer du gNB
source (code 49) et le Downlink RAN Status Transfer vers le gNB cible (7)
après le Command, et le Handover Success du gNB cible (61) avant le Notify.
Fichier `N2.pcap`. Temps de handover attendu (Required → Notify) :
`HO_PREP_MS + HO_EXEC_MS`."""
from . import ngap as G
from .fiction import GNB_N3_IPS, UPF_N3_IP
from .scenarios import (HO_EXEC_MS, HO_PREP_MS, PDU_ACCEPT_MS, PSI, REG_ACCEPT_MS, SST, UE_SPACING_MS, Trace,
                        _new_ue, _ng_setup, _register_and_pdu)


def handover_n2_full(seed: int, ues: int) -> tuple:
    trace = Trace(seed)
    _ng_setup(trace, 0, 0)
    _ng_setup(trace, 1, 10)
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        t = _register_and_pdu(trace, ue, 100 + i * UE_SPACING_MS) + 500
        amf_id, src_ran = ue['amf_id'], ue['ran_id']
        target_ran = 2_000 + i
        target_nci = (2 << 14) | 1
        start = t
        trace.send(t, 0, True, 'HandoverRequired', G.handover_required(amf_id, src_ran, 2, PSI, ue['nci'], target_nci))
        t += HO_PREP_MS
        trace.send(t, 1, False, 'HandoverRequest', G.handover_request(amf_id, SST, PSI, UPF_N3_IP, ue['ul_teid'],
                                                                    ue['nci'], target_nci))
        trace.send(t + 10, 1, True, 'HandoverRequestAcknowledge',
                   G.handover_request_acknowledge(amf_id, target_ran, PSI, GNB_N3_IPS[1], trace.fiction.teid()))
        trace.send(t + 15, 0, False, 'HandoverCommand', G.handover_command(amf_id, src_ran, PSI))
        trace.send(t + 17, 0, True, 'UplinkRANStatusTransfer', G.uplink_ran_status_transfer(amf_id, src_ran))
        trace.send(t + 19, 1, False, 'DownlinkRANStatusTransfer', G.downlink_ran_status_transfer(amf_id, target_ran))
        t += HO_EXEC_MS
        trace.send(t - 2, 1, True, 'HandoverSuccess', G.handover_success(amf_id, target_ran))
        trace.send(t, 1, True, 'HandoverNotify', G.handover_notify(amf_id, target_ran, target_nci))
        assert t - start == HO_PREP_MS + HO_EXEC_MS
        cause = ('radioNetwork', 'successful-handover')
        trace.send(t + 5, 0, False, 'UEContextReleaseCommand', G.ue_context_release_command(amf_id, src_ran, cause))
        trace.send(t + 10, 0, True, 'UEContextReleaseComplete', G.ue_context_release_complete(amf_id, src_ran, ue['nci']))
    expected = {
        'ue_count': ues,
        # 0.7.14 — Analyzer 2.67.8 : une session par UE (avant : deux).
        'analyzer_sessions': ues,
        'analyzer_sessions_before_2_67_8': 2 * ues,
        'procedures': {'registration': ues, 'pdu_session_establishment': ues, 'handover_n2': ues},
        'results': {'success': ues, 'failure': 0},
        'causes': [
            {'domain': 'NGAP', 'kind': 'radioNetwork', 'value': 'handover-desirable-for-radio-reason', 'count': 2 * ues},
            {'domain': 'NGAP', 'kind': 'radioNetwork', 'value': 'successful-handover', 'count': ues}],
        'setup_ms': {'registration_setup_ms': REG_ACCEPT_MS, 'pdu_setup_ms': PDU_ACCEPT_MS,
                     'handover_execution_ms': HO_PREP_MS + HO_EXEC_MS},
        'handover_count': {'n2': ues, 'xn': 0},
        'handover_n2_full': {'success': ues, 'mean_handover_ms': HO_PREP_MS + HO_EXEC_MS,
                             'ran_status_transfers': 2 * ues, 'handover_success': ues},
    }
    return trace, expected

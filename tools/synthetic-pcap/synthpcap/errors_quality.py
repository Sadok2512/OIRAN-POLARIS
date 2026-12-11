"""0.7.15 — `5g-errors-quality` : erreurs et qualité (lot 6 de l'Analyzer
2.67.9, cœur OIRAN-POLARIS #14 7623258915 ; audit 7618915318 point 6).

Par UE : Registration et session PDU ; Secondary RAT Data Usage Report (52)
avec deux périodes de volumes (UL, DL), RAT `nr` pour les UE pairs, `eutra`
pour les impairs ; PDU Session Resource Notify (30, flux 1 non tenu) ;
Downlink NAS Transport puis NAS Non Delivery Indication (19) qui le renvoie ;
Error Indication (9) du gNB. Fichier `N2.pcap`."""
from . import nas5g as N
from . import ngap as G
from .scenarios import PDU_ACCEPT_MS, PSI, REG_ACCEPT_MS, UE_SPACING_MS, Trace, _new_ue, _ng_setup, _register_and_pdu

STEP_MS = 200
# Deux périodes ; le descendant dépasse 2^32 pour exercer un compteur sur 5 octets.
VOLUMES = [(1_000_000, 4_000_000_000), (234_567, 5_876_543_210)]
QFI = 1


def errors_quality(seed: int, ues: int) -> tuple:
    trace = Trace(seed)
    _ng_setup(trace, 0, 0)
    rats = {'nr': 0, 'eutra': 0}
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        t = _register_and_pdu(trace, ue, 100 + i * UE_SPACING_MS * 3) + STEP_MS
        g, amf_id, ran_id = ue['gnb'], ue['amf_id'], ue['ran_id']
        rat = 'nr' if i % 2 == 0 else 'eutra'
        rats[rat] += 1
        trace.send(t, g, True, 'SecondaryRATDataUsageReport',
                   G.secondary_rat_data_usage_report(amf_id, ran_id, PSI, rat, VOLUMES, QFI))
        t += STEP_MS
        trace.send(t, g, True, 'PDUSessionResourceNotify', G.pdu_session_resource_notify(amf_id, ran_id, PSI, QFI))
        t += STEP_MS
        nas = N.dl_nas_transport(N.pdu_session_release_command(PSI, 0, 36), PSI)
        trace.send(t, g, False, 'DownlinkNASTransport', G.downlink_nas_transport(amf_id, ran_id, nas))
        trace.send(t + 10, g, True, 'NASNonDeliveryIndication',
                   G.nas_non_delivery_indication(amf_id, ran_id, nas, ('radioNetwork', 'radio-connection-with-ue-lost')))
        t += STEP_MS
        trace.send(t, g, True, 'ErrorIndication',
                   G.error_indication(amf_id, ran_id, ('protocol', 'message-not-compatible-with-receiver-state')))
    expected = {
        'ue_count': ues,
        'analyzer_sessions': ues,
        'errors_quality': {
            'error_indication': ues, 'nas_non_delivery': ues, 'pdu_session_resource_notify': ues,
            'secondary_rat_reports': ues, 'secondary_rat_by_type': rats,
            'usage_ul_octets_per_report': sum(ul for ul, _ in VOLUMES),
            'usage_dl_octets_per_report': sum(dl for _, dl in VOLUMES),
        },
        'procedures': {'registration': ues, 'pdu_session_establishment': ues},
        'results': {'success': ues, 'failure': 0},
        'causes': [
            {'domain': 'NGAP', 'kind': 'radioNetwork', 'value': 'radio-connection-with-ue-lost', 'count': ues},
            {'domain': 'NGAP', 'kind': 'protocol', 'value': 'message-not-compatible-with-receiver-state', 'count': ues}],
        'setup_ms': {'registration_setup_ms': REG_ACCEPT_MS, 'pdu_setup_ms': PDU_ACCEPT_MS},
        'handover_count': {'n2': 0, 'xn': 0},
    }
    return trace, expected

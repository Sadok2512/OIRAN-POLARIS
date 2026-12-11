"""0.7.11 — `5g-paging` : Paging NGAP et réponse de l'UE (lot Paging de
l'Analyzer 2.67.5, cœur OIRAN-POLARIS #14 7621435460, option (d1)).

Par UE : Registration et session PDU, libération pour inactivité, puis un
Paging (code 24) qui porte le 5G-S-TMSI de l'UE. Les UE pairs répondent :
Service Request dans un InitialUEMessage (IE 26 : le même 5G-S-TMSI), puis
Initial Context Setup qui reporte la PDU. Les UE impairs ne répondent pas.
Fichier `N2.pcap`."""
from . import nas5g as N
from . import ngap as G
from .fiction import GNB_N3_IPS, UPF_N3_IP
from .scenarios import (PDU_ACCEPT_MS, PSI, REG_ACCEPT_MS, SST, UE_SPACING_MS, Trace, _new_ue, _ng_setup,
                        _register_and_pdu, _release_inactivity)

INACTIVITY_MS = 2_000
PAGING_AFTER_MS = 1_000
RESPONSE_MS = 120
ACCEPT_MS = 30


def paging_scenario(seed: int, ues: int) -> tuple:
    if ues < 2:
        raise ValueError('5g-paging needs at least 2 UEs')
    trace = Trace(seed)
    _ng_setup(trace, 0, 0)
    answered = unanswered = 0
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        t = _register_and_pdu(trace, ue, 100 + i * UE_SPACING_MS * 6)
        t = _release_inactivity(trace, ue, t + INACTIVITY_MS) + PAGING_AFTER_MS
        trace.send(t, 0, False, 'Paging', G.paging(G.AMF_SET, G.AMF_POINTER, ue['tmsi']), stream=0)
        if i % 2 == 0:
            answered += 1
            ue['ran_id'] += 500
            t += RESPONSE_MS
            srq = N.service_request(G.AMF_SET, G.AMF_POINTER, ue['tmsi'])
            trace.send(t, 0, True, 'InitialUEMessage',
                       G.initial_ue_message(ue['ran_id'], srq, ue['nci'], 'mt-Access',
                                            (G.AMF_SET, G.AMF_POINTER, ue['tmsi'])),
                       nas=['Service Request'])
            t += ACCEPT_MS
            trace.send(t, 0, False, 'InitialContextSetupRequest',
                       G.initial_context_setup_request(ue['amf_id'], ue['ran_id'], SST, nas=N.service_accept(),
                                                       pdu=(PSI, UPF_N3_IP, ue['ul_teid'])),
                       nas=['Service Accept'])
            trace.send(t + 5, 0, True, 'InitialContextSetupResponse',
                       G.initial_context_setup_response(ue['amf_id'], ue['ran_id'],
                                                        pdu=(PSI, GNB_N3_IPS[0], ue['dl_teid'])))
        else:
            unanswered += 1
    expected = {
        'ue_count': ues,
        # Une session PDU par contexte : l'enregistrement, puis le Service
        # Request des UE qui répondent.
        'analyzer_sessions': ues + answered,
        'paging': {'answered': answered, 'unanswered': unanswered},
        'procedures': {'registration': ues, 'pdu_session_establishment': ues, 'ue_context_release': ues,
                       'paging': ues, 'service_request': answered},
        'results': {'success': ues, 'failure': 0},
        'causes': [{'domain': 'NGAP', 'kind': 'radioNetwork', 'value': 'user-inactivity', 'count': 2 * ues}],
        'setup_ms': {'registration_setup_ms': REG_ACCEPT_MS, 'pdu_setup_ms': PDU_ACCEPT_MS},
        'handover_count': {'n2': 0, 'xn': 0},
    }
    return trace, expected

"""0.7.12 — `5g-ue-context` : procédures du contexte UE (lot NGAP-3 de
l'Analyzer 2.67.6, cœur OIRAN-POLARIS #14 7619243151).

Par UE : Registration et session PDU ; UE Context Modification (code 40),
réussie pour les UE pairs, en échec pour les impairs (cause radioNetwork
unspecified) ; RRC Inactive Transition Report (37, `inactive`) ; UE Context
Suspend (59, PDU 1) ; UE Context Resume (58, PDU 1) ; RRC Inactive Transition
Report (`connected`). Fichier `N2.pcap`."""
from . import ngap as G
from .scenarios import PDU_ACCEPT_MS, PSI, REG_ACCEPT_MS, UE_SPACING_MS, Trace, _new_ue, _ng_setup, _register_and_pdu

STEP_MS = 200
ANSWER_MS = 10


def ue_context(seed: int, ues: int) -> tuple:
    if ues < 2:
        raise ValueError('5g-ue-context needs at least 2 UEs')
    trace = Trace(seed)
    _ng_setup(trace, 0, 0)
    succeeded = failed = 0
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        t = _register_and_pdu(trace, ue, 100 + i * UE_SPACING_MS * 3) + STEP_MS
        g, amf_id, ran_id, nci = ue['gnb'], ue['amf_id'], ue['ran_id'], ue['nci']
        trace.send(t, g, False, 'UEContextModificationRequest', G.ue_context_modification_request(amf_id, ran_id))
        if i % 2 == 0:
            trace.send(t + ANSWER_MS, g, True, 'UEContextModificationResponse',
                       G.ue_context_modification_response(amf_id, ran_id))
            succeeded += 1
        else:
            trace.send(t + ANSWER_MS, g, True, 'UEContextModificationFailure',
                       G.ue_context_modification_failure(amf_id, ran_id, ('radioNetwork', 'unspecified')))
            failed += 1
        t += STEP_MS
        trace.send(t, g, True, 'RRCInactiveTransitionReport', G.rrc_inactive_transition_report(amf_id, ran_id, 'inactive', nci))
        t += STEP_MS
        trace.send(t, g, True, 'UEContextSuspendRequest', G.ue_context_suspend_request(amf_id, ran_id, PSI))
        trace.send(t + ANSWER_MS, g, False, 'UEContextSuspendResponse', G.ue_context_suspend_response(amf_id, ran_id))
        t += STEP_MS
        trace.send(t, g, True, 'UEContextResumeRequest', G.ue_context_resume_request(amf_id, ran_id, PSI))
        trace.send(t + ANSWER_MS, g, False, 'UEContextResumeResponse', G.ue_context_resume_response(amf_id, ran_id, PSI))
        t += STEP_MS
        trace.send(t, g, True, 'RRCInactiveTransitionReport', G.rrc_inactive_transition_report(amf_id, ran_id, 'connected', nci))
    expected = {
        'ue_count': ues,
        'analyzer_sessions': ues,
        # Registre de l'Analyzer 2.67.6 : une tentative par requête.
        'ue_context_modification': {'success': succeeded, 'failure': failed},
        'ue_context_suspend': {'success': ues, 'failure': 0},
        'ue_context_resume': {'success': ues, 'failure': 0},
        'rrc_inactive_transition_reports': 2 * ues,
        'procedures': {'registration': ues, 'pdu_session_establishment': ues},
        'results': {'success': ues, 'failure': 0},
        'causes': [c for c in [{'domain': 'NGAP', 'kind': 'radioNetwork', 'value': 'unspecified', 'count': failed}]
                   if c['count']],
        'setup_ms': {'registration_setup_ms': REG_ACCEPT_MS, 'pdu_setup_ms': PDU_ACCEPT_MS},
        'handover_count': {'n2': 0, 'xn': 0},
    }
    return trace, expected

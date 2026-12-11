"""0.7.14 — `5g-amf-id-reuse` : un AMF-UE-NGAP-ID réutilisé après
libération, sur un autre gNB, SANS handover (garde de la continuité HO N2 de
l'Analyzer 2.67.8, cœur OIRAN-POLARIS #14 7623258915).

Pour chaque i : un abonné fait Registration et session PDU sur gNB-1, puis
UE Context Release (inactivité) ; ensuite un AUTRE abonné fait Registration
et session PDU sur gNB-2 avec le MÊME AMF-UE-NGAP-ID (1000 + i). Aucune
procédure de mobilité : deux contextes, deux sessions. Fichier `N2.pcap`."""
from .scenarios import (INACTIVITY_MS, PDU_ACCEPT_MS, REG_ACCEPT_MS, UE_SPACING_MS, Trace, _new_ue, _ng_setup,
                        _register_and_pdu, _release_inactivity)

REUSE_GAP_MS = 3_000


def amf_id_reuse(seed: int, ues: int) -> tuple:
    trace = Trace(seed)
    _ng_setup(trace, 0, 0)
    _ng_setup(trace, 1, 10)
    for i in range(ues):
        first = _new_ue(trace, i, 0)
        t = _register_and_pdu(trace, first, 100 + i * UE_SPACING_MS * 10)
        t = _release_inactivity(trace, first, t + INACTIVITY_MS) + REUSE_GAP_MS
        second = _new_ue(trace, ues + i, 1)
        second['amf_id'] = first['amf_id']
        _register_and_pdu(trace, second, t)
    expected = {
        'ue_count': 2 * ues,
        'analyzer_sessions': 2 * ues,
        'reused_amf_ue_ngap_ids': ues,
        'procedures': {'registration': 2 * ues, 'pdu_session_establishment': 2 * ues, 'ue_context_release': ues},
        'results': {'success': 2 * ues, 'failure': 0},
        'causes': [{'domain': 'NGAP', 'kind': 'radioNetwork', 'value': 'user-inactivity', 'count': 2 * ues}],
        'setup_ms': {'registration_setup_ms': REG_ACCEPT_MS, 'pdu_setup_ms': PDU_ACCEPT_MS},
        'handover_count': {'n2': 0, 'xn': 0},
    }
    return trace, expected

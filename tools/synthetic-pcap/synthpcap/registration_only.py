"""0.7.7 — `5g-registration-only` : des contextes UE 5G sans aucune session PDU
(cœur OIRAN-POLARIS #14 7615289108, lot B1 de l'Analyzer 2.67.1 « sessions de
signalisation seule »).

UE pairs : Registration acceptée (Initial Context Setup, Registration
Complete), puis Deregistration à l'initiative de l'UE et UE Context Release.
UE impairs : Registration Reject 5GMM #7 et UE Context Release. Aucun UE
n'ouvre de session PDU : tous les events de chaque contexte sont de la
signalisation. Fichier `N2.pcap`."""
from . import nas5g as N
from . import ngap as G
from .scenarios import (REG_ACCEPT_MS, REG_COMPLETE_MS, SST, UE_SPACING_MS, Trace, _new_ue, _ng_setup,
                        _registration_rejected, CAUSE_5GMM_5GS_SERVICES_NOT_ALLOWED, REJECT_MS)

DEREGISTRATION_AFTER_MS = 500

# Messages NGAP d'un contexte, par chemin (ce que la session de signalisation
# de ce contexte doit porter).
ACCEPTED_NGAP = ['InitialUEMessage', 'InitialContextSetupRequest', 'InitialContextSetupResponse',
                 'UplinkNASTransport', 'UplinkNASTransport', 'DownlinkNASTransport',
                 'UEContextReleaseCommand', 'UEContextReleaseComplete']
REJECTED_NGAP = ['InitialUEMessage', 'DownlinkNASTransport', 'UEContextReleaseCommand', 'UEContextReleaseComplete']


def _registered_then_deregistered(trace: Trace, ue: dict, t: int) -> int:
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
    t += DEREGISTRATION_AFTER_MS
    request = N.deregistration_request_ue_originating(G.AMF_REGION, G.AMF_SET, G.AMF_POINTER, ue['tmsi'])
    trace.send(t, g, True, 'UplinkNASTransport', G.uplink_nas_transport(amf_id, ran_id, request, nci),
               nas=['Deregistration Request'])
    trace.send(t + 20, g, False, 'DownlinkNASTransport',
               G.downlink_nas_transport(amf_id, ran_id, N.deregistration_accept_ue_originating()),
               nas=['Deregistration Accept'])
    trace.send(t + 25, g, False, 'UEContextReleaseCommand',
               G.ue_context_release_command(amf_id, ran_id, ('nas', 'deregister')))
    trace.send(t + 30, g, True, 'UEContextReleaseComplete', G.ue_context_release_complete(amf_id, ran_id, nci))
    return t + 30


def registration_only(seed: int, ues: int) -> tuple:
    if ues < 2:
        raise ValueError('5g-registration-only needs at least 2 UEs')
    trace = Trace(seed)
    _ng_setup(trace, 0, 0)
    accepted = rejected = 0
    contexts = []
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        t = 100 + i * UE_SPACING_MS
        if i % 2 == 0:
            _registered_then_deregistered(trace, ue, t)
            accepted += 1
            contexts.append({'ue': i, 'path': 'registered_deregistered', 'ngap_messages': len(ACCEPTED_NGAP)})
        else:
            _registration_rejected(trace, ue, t, CAUSE_5GMM_5GS_SERVICES_NOT_ALLOWED)
            rejected += 1
            contexts.append({'ue': i, 'path': 'registration_rejected', 'ngap_messages': len(REJECTED_NGAP)})
    expected = {
        'ue_count': ues,
        # Analyzer 2.67.1 (B1) : une session de signalisation par contexte UE
        # sans PDU ; avant (`74dce04f`), aucune.
        'analyzer_sessions': ues,
        'signalling_sessions': ues,
        'analyzer_sessions_before_b1': 0,
        'signalling_contexts': contexts,
        'procedures': {'registration': ues, 'registration_rejected': rejected, 'deregistration': accepted,
                       'deregistration_ue_originating': accepted, 'pdu_session_establishment': 0},
        'results': {'success': accepted, 'failure': rejected},
        'causes': [c for c in [
            {'domain': '5GMM', 'kind': 'cause', 'value': CAUSE_5GMM_5GS_SERVICES_NOT_ALLOWED, 'count': rejected},
            {'domain': 'NGAP', 'kind': 'nas', 'value': 'unspecified', 'count': rejected},
            {'domain': 'NGAP', 'kind': 'nas', 'value': 'deregister', 'count': accepted},
        ] if c['count']],
        'setup_ms': {'registration_setup_ms': REG_ACCEPT_MS, 'reject_ms': REJECT_MS},
        'handover_count': {'n2': 0, 'xn': 0},
    }
    return trace, expected

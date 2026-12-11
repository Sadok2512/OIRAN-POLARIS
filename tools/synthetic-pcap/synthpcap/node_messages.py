"""0.7.9 — `5g-node-messages` : les messages de nœud NGAP du lot NGAP-1 de
l'Analyzer 2.67.3 (cœur OIRAN-POLARIS #14 7619243151).

NG Setup (Response avec RelativeAMFCapacity, IE 86), puis, pour chaque UE,
Registration et session PDU ; entre les UE et à la fin, des messages de nœud
(non associés à un UE) : AMF Configuration Update (code 0, avec l'IE 86) et
son accusé, RAN Configuration Update (code 35) et son accusé, NG Reset
(code 20) et son accusé, Overload Start (22) et Overload Stop (23). Aucun de
ces messages ne porte d'identifiant d'UE : ils sont de l'arrière-plan, jamais
rattachés à une session. Fichier `N2.pcap`."""
from . import ngap as G
from .scenarios import PDU_ACCEPT_MS, REG_ACCEPT_MS, UE_SPACING_MS, Trace, _new_ue, _ng_setup, _register_and_pdu

# (nom, montant gNB -> AMF, constructeur)
NODE_MESSAGES = [
    ('AMFConfigurationUpdate', False, lambda: G.amf_configuration_update(128)),
    ('AMFConfigurationUpdateAcknowledge', True, G.amf_configuration_update_acknowledge),
    ('RANConfigurationUpdate', True, lambda: G.ran_configuration_update('SYNTH-gNB-1')),
    ('RANConfigurationUpdateAcknowledge', False, G.ran_configuration_update_acknowledge),
    ('OverloadStart', False, G.overload_start),
    ('OverloadStop', False, G.overload_stop),
]
RESET = [('NGReset', True, G.ng_reset), ('NGResetAcknowledge', False, G.ng_reset_acknowledge)]


def node_messages(seed: int, ues: int) -> tuple:
    trace = Trace(seed)
    _ng_setup(trace, 0, 0)
    t = 50
    for name, uplink, build in NODE_MESSAGES:
        trace.send(t, 0, uplink, name, build(), stream=0)
        t += 5
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        _register_and_pdu(trace, ue, 200 + i * UE_SPACING_MS)
    t = 200 + ues * UE_SPACING_MS
    for name, uplink, build in RESET:
        trace.send(t, 0, uplink, name, build(), stream=0)
        t += 5
    node = [name for name, _, _ in NODE_MESSAGES + RESET]
    expected = {
        'ue_count': ues,
        'analyzer_sessions': ues,
        # Messages de nœud : arrière-plan, jamais rattachés ni non rattachés.
        'node_messages': {name: 1 for name in node},
        'node_message_count': len(node),
        # IE 86 (RelativeAMFCapacity) : NGSetupResponse et AMFConfigurationUpdate.
        'relative_amf_capacity_ies': 2,
        'procedures': {'registration': ues, 'pdu_session_establishment': ues},
        'results': {'success': ues, 'failure': 0},
        'causes': [{'domain': 'NGAP', 'kind': 'misc', 'value': 'om-intervention', 'count': 1}],
        'setup_ms': {'registration_setup_ms': REG_ACCEPT_MS, 'pdu_setup_ms': PDU_ACCEPT_MS},
        'handover_count': {'n2': 0, 'xn': 0},
    }
    return trace, expected

"""0.8.0 — `5g-nas-ciphered-bench` : la preuve NAS et de bout en bout sur
banc (cœur OIRAN-POLARIS #16 r286).

Par UE, une attache 5G SA complète :
* N2 : Registration Request (SUCI au schéma nul), Authentication Request et
  Response (5G-AKA), Security Mode Command (intégrité, nouveau contexte,
  en-tête 3), Security Mode Complete (en-tête 4), puis Registration Accept,
  Registration Complete et la session PDU, chiffrés en 128-NEA2 (en-tête 2)
  et protégés en 128-NIA2 ;
* SBI (h2c, TCP 7777) : Nausf_UEAuthentication, création puis confirmation
  5G-AKA ; la réponse de confirmation porte le SUPI et K_SEAF, comme sur le
  réseau réel ; c'est là, et là seulement, que l'Analyzer lit la clé ;
* N4 : PFCP Session Establishment ; N3 et N6 : échos ICMP.

Clés : uniquement le jeu de test 1 de TS 35.208 (`aka5g.TEST_SET_1`). Le
SUPI est fictif (`imsi-00101…`). Le vecteur d'authentification est le même
pour chaque UE ; K_AMF et donc K_NASenc diffèrent par le SUPI.
"""
import json

from . import aka5g as K
from . import http2 as H
from . import nas5g as N
from . import ngap as G
from . import pfcp as P
from .fiction import AMF_IP, GNB_N3_IPS, SMF_N4_IP, UPF_N3_IP, UPF_N4_IP
from .scenarios import (BASE_EPOCH_US, DNN, PFCP_REQUEST_MS, PFCP_RESPONSE_MS, PSI, SST, UE_SPACING_MS, Trace,
                        _icmp, _new_ue, _ng_setup)

AUSF_IP = '192.0.2.70'
AMF_SBI_PORT_BASE = 40000
NGKSI = 0
NAS_SECURITY = 'bench: 5G-AKA (TS 35.208 test set 1), 128-NEA2 / 128-NIA2, security headers 2, 3 and 4'
AUTH_MS = 10
SMC_MS = 10
REG_ACCEPT_AFTER_SMC_MS = 10
PDU_ACCEPT_MS = 120


class SbiTrace:
    """Les flux SBI AMF → AUSF d'une trace, journalisés par opération."""

    def __init__(self, trace: Trace):
        self.trace = trace
        trace.sbi = getattr(trace, 'sbi', {})

    def exchange(self, t_ms: int, flow: H.TcpFlow, stream: int, method: str, path: str, request_body: dict,
                 status: int, response_body: dict, operation: str, location: str = None):
        writer = self.trace.writer('SBI')
        body = json.dumps(request_body, separators=(',', ':'), sort_keys=True).encode()
        flow.send(writer, BASE_EPOCH_US + t_ms * 1000, True, H.request(stream, method, f'{AUSF_IP}:7777', path, body))
        answer = json.dumps(response_body, separators=(',', ':'), sort_keys=True).encode()
        flow.send(writer, BASE_EPOCH_US + t_ms * 1000 + 2_000, False, H.response(stream, status, answer, location))
        self.trace.interfaces.add('SBI')
        self.trace.sbi[operation] = self.trace.sbi.get(operation, 0) + 1


def _suci_text(imsi: str) -> str:
    # TS 29.503 §5.4.2 : suci-<type>-<mcc>-<mnc>-<routing>-<scheme>-<home key>-<msin>.
    return f'suci-0-001-01-0000-0-0-{imsi[5:]}'


def _attach(trace: Trace, sbi: SbiTrace, ue: dict, t: int) -> tuple:
    g, amf_id, ran_id, nci = ue['gnb'], ue['amf_id'], ue['ran_id'], ue['nci']
    vector = K.authentication_vector(ue['imsi'])
    security = K.NasSecurity(vector)
    ciphered = integrity_only = 0
    trace.send(t, g, True, 'InitialUEMessage',
               G.initial_ue_message(ran_id, N.registration_request(ue['imsi']), nci, 'mo-Signalling'),
               nas=['Registration Request'])
    # SBI : création du contexte d'authentification (5G_AKA), puis plus bas
    # la confirmation, qui porte SUPI et K_SEAF.
    flow = H.TcpFlow(AMF_IP, AMF_SBI_PORT_BASE + ue['index'], AUSF_IP, H.TCP_PORT_SBI,
                     0x10000000 + ue['index'] * 0x1000, 0x20000000 + ue['index'] * 0x1000)
    writer = trace.writer('SBI')
    flow.handshake(writer, BASE_EPOCH_US + (t + 2) * 1000)
    flow.send(writer, BASE_EPOCH_US + (t + 2) * 1000 + 300, True, H.client_preface())
    flow.send(writer, BASE_EPOCH_US + (t + 2) * 1000 + 400, False, H.server_settings())
    flow.send(writer, BASE_EPOCH_US + (t + 2) * 1000 + 500, True, H.frame(H.FRAME_SETTINGS, H.FLAG_ACK, 0))
    context = f'synth-ctx-{ue["index"]:04d}'
    confirmation = f'/nausf-auth/v1/ue-authentications/{context}/5g-aka-confirmation'
    sbi.exchange(t + 3, flow, 1, 'POST', '/nausf-auth/v1/ue-authentications',
                 {'servingNetworkName': K.SERVING_NETWORK_NAME.decode(), 'supiOrSuci': _suci_text(ue['imsi'])},
                 201, {'authType': '5G_AKA',
                       '5gAuthData': {'rand': vector['rand'].hex(), 'autn': vector['autn'].hex(),
                                      'hxresStar': vector['hxres_star'].hex()},
                       '_links': {'5g-aka': {'href': f'http://{AUSF_IP}:7777{confirmation}'}}},
                 'ue-authentications', location=f'http://{AUSF_IP}:7777/nausf-auth/v1/ue-authentications/{context}')
    t += AUTH_MS
    trace.send(t, g, False, 'DownlinkNASTransport',
               G.downlink_nas_transport(amf_id, ran_id,
                                        N.authentication_request(NGKSI, vector['abba'], vector['rand'], vector['autn'])),
               nas=['Authentication Request'])
    t += AUTH_MS
    trace.send(t, g, True, 'UplinkNASTransport',
               G.uplink_nas_transport(amf_id, ran_id, N.authentication_response(vector['res_star']), nci),
               nas=['Authentication Response'])
    sbi.exchange(t + 2, flow, 3, 'PUT', confirmation, {'resStar': vector['res_star'].hex()},
                 200, {'authResult': 'AUTHENTICATION_SUCCESS', 'kseaf': vector['k_seaf'].hex(),
                       'supi': f'imsi-{ue["imsi"]}'},
                 '5g-aka-confirmation')
    t += SMC_MS
    smc = security.protect(N.security_mode_command(K.NEA2, K.NIA2, NGKSI), 3, True)
    integrity_only += 1
    trace.send(t, g, False, 'DownlinkNASTransport', G.downlink_nas_transport(amf_id, ran_id, smc),
               nas=['Security Mode Command'])
    t += SMC_MS
    complete = security.protect(N.security_mode_complete(), 4, False)
    ciphered += 1
    trace.send(t, g, True, 'UplinkNASTransport', G.uplink_nas_transport(amf_id, ran_id, complete, nci),
               nas=['Security Mode Complete'])
    registration_request_at = t - 2 * SMC_MS - 2 * AUTH_MS
    t += REG_ACCEPT_AFTER_SMC_MS
    accept = security.protect(N.registration_accept(G.AMF_REGION, G.AMF_SET, G.AMF_POINTER, ue['tmsi']), 2, True)
    ciphered += 1
    trace.send(t, g, False, 'InitialContextSetupRequest',
               G.initial_context_setup_request(amf_id, ran_id, SST, nas=accept), nas=['Registration Accept'])
    registration_ms = t - registration_request_at
    trace.send(t + 5, g, True, 'InitialContextSetupResponse', G.initial_context_setup_response(amf_id, ran_id))
    t += 10
    reg_complete = security.protect(N.registration_complete(), 2, False)
    ciphered += 1
    trace.send(t, g, True, 'UplinkNASTransport', G.uplink_nas_transport(amf_id, ran_id, reg_complete, nci),
               nas=['Registration Complete'])
    t += 5
    sm_req = N.pdu_session_establishment_request(PSI, 1)
    ul = security.protect(N.ul_nas_transport(sm_req, PSI, SST, DNN), 2, False)
    ciphered += 1
    trace.send(t, g, True, 'UplinkNASTransport', G.uplink_nas_transport(amf_id, ran_id, ul, nci),
               nas=['UL NAS Transport', 'PDU Session Establishment Request'])
    sequence = trace.pfcp_sequence
    trace.pfcp_sequence += 1
    cp_seid, up_seid = 0x1000 + ue['index'], 0x2000 + ue['index']
    trace.n4(t + PFCP_REQUEST_MS, True, P.session_establishment_request(sequence, cp_seid, SMF_N4_IP, ue['ue_ip']))
    trace.n4(t + PFCP_RESPONSE_MS, False,
             P.session_establishment_response(sequence, cp_seid, up_seid, UPF_N4_IP, UPF_N3_IP, ue['ul_teid']))
    t += PDU_ACCEPT_MS
    sm_acc = N.pdu_session_establishment_accept(PSI, 1, ue['ue_ip'], SST, DNN)
    dl = security.protect(N.dl_nas_transport(sm_acc, PSI), 2, True)
    ciphered += 1
    trace.send(t, g, False, 'PDUSessionResourceSetupRequest',
               G.pdu_session_resource_setup_request(amf_id, ran_id, PSI, SST, dl, UPF_N3_IP, ue['ul_teid']),
               nas=['DL NAS Transport', 'PDU Session Establishment Accept'])
    t += 15
    trace.send(t, g, True, 'PDUSessionResourceSetupResponse',
               G.pdu_session_resource_setup_response(amf_id, ran_id, PSI, GNB_N3_IPS[g], ue['dl_teid']))
    return t, ciphered, integrity_only, registration_ms


def nas_ciphered_bench(seed: int, ues: int) -> tuple:
    trace = Trace(seed)
    trace.n6_mirror = True
    trace.nas_security = NAS_SECURITY
    sbi = SbiTrace(trace)
    _ng_setup(trace, 0, 0)
    ciphered = integrity_only = 0
    registration_ms = None
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        t = 100 + i * UE_SPACING_MS
        t, c, n, registration_ms = _attach(trace, sbi, ue, t)
        ciphered += c
        integrity_only += n
        _icmp(trace, ue, t + 50)
    expected = {
        'ue_count': ues,
        'analyzer_sessions': ues,
        'procedures': {'registration': ues, 'pdu_session_establishment': ues, 'authentication': ues,
                       'security_mode': ues},
        'results': {'success': ues, 'failure': 0},
        'causes': [],
        'setup_ms': {'registration_setup_ms': registration_ms, 'pdu_setup_ms': PDU_ACCEPT_MS},
        'handover_count': {'n2': 0, 'xn': 0},
        # Ce que la node CONTROL de l'Analyzer doit compter avec la clé lue
        # sur le SBI : chaque NAS chiffré déchiffré, aucun sans clé.
        'nas_security': {
            'ciphered_5gmm': ciphered, 'integrity_only_5gmm': integrity_only,
            'expected_nas_deciphered': ciphered, 'expected_nas_ciphered_no_key': 0,
            'cipher': '128-NEA2', 'integrity': '128-NIA2', 'keys': 'TS 35.208 test set 1',
        },
        'sbi_operations': dict(sorted(trace.sbi.items())),
    }
    return trace, expected

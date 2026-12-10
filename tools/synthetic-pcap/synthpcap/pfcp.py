"""0.7.4 — messages PFCP (TS 29.244) sur N4 (SMF <-> UPF), construits en TLV
(ordre du cœur OIRAN-POLARIS #14 7587139142 ; demande CLAUDE2 7587180628 (c)).

Une Session Establishment Request porte un Create PDR dont le PDI donne
l'adresse UE (UE IP Address, IE 93) ; la Response porte le Created PDR avec
la F-TEID N3 allouée par l'UPF (IE 21), égale à la F-TEID UL que la NGAP
`PDUSessionResourceSetupRequestTransfer` annonce : c'est le pont N2 <-> N4
(`correlation-engine` `ngap-pfcp-exact-tunnel`), puis N4 <-> N6 par l'adresse
UE (`n6-flow-pfcp-ue-ip-pseudonym-match`). Adresses RFC 5737 uniquement.
"""
import struct

from .pcapw import ipv4_bytes

UDP_PORT_PFCP = 8805

IE_CREATE_PDR, IE_PDI, IE_CREATE_FAR, IE_CREATED_PDR = 1, 2, 3, 8
IE_CAUSE, IE_SOURCE_INTERFACE, IE_F_TEID, IE_PRECEDENCE = 19, 20, 21, 29
IE_APPLY_ACTION, IE_PDR_ID, IE_F_SEID, IE_NODE_ID = 44, 56, 57, 60
IE_UE_IP_ADDRESS, IE_FAR_ID = 93, 108

CAUSE_ACCEPTED = 1
MESSAGE_NAMES = {50: 'PFCP Session Establishment Request', 51: 'PFCP Session Establishment Response'}


def ie(ie_type: int, value: bytes) -> bytes:
    return struct.pack('!HH', ie_type, len(value)) + value


def message(msg_type: int, seid: int, sequence: int, ies: bytes) -> bytes:
    """En-tête PFCP v1 avec SEID (S = 1)."""
    body = struct.pack('!Q', seid) + struct.pack('!I', (sequence & 0xFFFFFF) << 8) + ies
    return struct.pack('!BBH', 0x21, msg_type, len(body)) + body


def node_id(address: str) -> bytes:
    return ie(IE_NODE_ID, b'\x00' + ipv4_bytes(address))


def f_seid(seid: int, address: str) -> bytes:
    return ie(IE_F_SEID, b'\x02' + struct.pack('!Q', seid) + ipv4_bytes(address))


def f_teid(teid: int, address: str) -> bytes:
    return ie(IE_F_TEID, b'\x01' + struct.pack('!I', teid) + ipv4_bytes(address))


def f_teid_choose() -> bytes:
    """F-TEID avec CH = 1 : l'UPF choisit (TS 29.244 §8.2.3)."""
    return ie(IE_F_TEID, b'\x05')


def ue_ip_address(address: str) -> bytes:
    """UE IP Address, V4, S/D = 0 (adresse source du trafic montant)."""
    return ie(IE_UE_IP_ADDRESS, b'\x02' + ipv4_bytes(address))


def session_establishment_request(sequence: int, cp_seid: int, smf_ip: str, ue_ip: str) -> bytes:
    pdi = ie(IE_PDI, ie(IE_SOURCE_INTERFACE, b'\x00') + f_teid_choose() + ue_ip_address(ue_ip))
    create_pdr = ie(IE_CREATE_PDR, ie(IE_PDR_ID, struct.pack('!H', 1)) + ie(IE_PRECEDENCE, struct.pack('!I', 255))
                    + pdi + ie(IE_FAR_ID, struct.pack('!I', 1)))
    create_far = ie(IE_CREATE_FAR, ie(IE_FAR_ID, struct.pack('!I', 1)) + ie(IE_APPLY_ACTION, b'\x02'))
    return message(50, 0, sequence, node_id(smf_ip) + f_seid(cp_seid, smf_ip) + create_pdr + create_far)


def session_establishment_response(sequence: int, cp_seid: int, up_seid: int, upf_ip: str, n3_ip: str,
                                   ul_teid: int) -> bytes:
    created_pdr = ie(IE_CREATED_PDR, ie(IE_PDR_ID, struct.pack('!H', 1)) + f_teid(ul_teid, n3_ip))
    return message(51, cp_seid, sequence, node_id(upf_ip) + ie(IE_CAUSE, bytes([CAUSE_ACCEPTED]))
                   + f_seid(up_seid, upf_ip) + created_pdr)

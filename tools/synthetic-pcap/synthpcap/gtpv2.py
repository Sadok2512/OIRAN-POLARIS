"""Messages GTPv2-C (TS 29.274) sur S11 (MME <-> SGW), construits en TLV.
IMSI de test `00101…` seulement, adresses RFC 5737, ni MSISDN ni MEI.
"""
import struct

from .nas5g import bcd
from .pcapw import ipv4_bytes

UDP_PORT_GTPV2 = 2123

IE_IMSI, IE_CAUSE, IE_APN, IE_EBI, IE_MEI, IE_MSISDN = 1, 2, 71, 73, 75, 76
IE_PAA, IE_BEARER_QOS, IE_RAT_TYPE, IE_FTEID, IE_BEARER_CONTEXT = 79, 80, 82, 87, 93

# Types d'interface F-TEID (TS 29.274 §8.22).
IF_S1U_ENB, IF_S1U_SGW, IF_S11_MME, IF_S11_SGW = 0, 1, 10, 11

CAUSE_ACCEPTED = 16
CAUSE_MISSING_OR_UNKNOWN_APN = 78

# 0.7.0 — noms de `decoder-gtpv2c` (`MESSAGES`), ceux que l'Analyzer publie et
# que son registre lit (`CreateSessionRequest`…) ; 0.6.0 écrivait « Create
# Session Request » dans le manifeste.
MESSAGE_NAMES = {32: 'CreateSessionRequest', 33: 'CreateSessionResponse', 34: 'ModifyBearerRequest',
                 35: 'ModifyBearerResponse', 36: 'DeleteSessionRequest', 37: 'DeleteSessionResponse'}


def ie(ie_type: int, value: bytes, instance: int = 0) -> bytes:
    return struct.pack('!BHB', ie_type, len(value), instance & 0x0F) + value


def message(msg_type: int, teid: int, seq: int, ies: bytes) -> bytes:
    body = struct.pack('!I', teid) + struct.pack('!I', (seq & 0xFFFFFF) << 8) + ies
    return struct.pack('!BBH', 0x48, msg_type, len(body)) + body


def imsi(value: str) -> bytes:
    return ie(IE_IMSI, bcd(value))


def fteid(interface: int, teid: int, ip: str, instance: int = 0) -> bytes:
    return ie(IE_FTEID, bytes([0x80 | interface]) + struct.pack('!I', teid) + ipv4_bytes(ip), instance)


def cause(value: int = CAUSE_ACCEPTED) -> bytes:
    return ie(IE_CAUSE, bytes([value, 0x00]))


def ebi(value: int) -> bytes:
    return ie(IE_EBI, bytes([value & 0x0F]))


def apn(value: str) -> bytes:
    return ie(IE_APN, b''.join(bytes([len(p)]) + p.encode('ascii') for p in value.split('.')))


def paa(ue_ip: str) -> bytes:
    return ie(IE_PAA, bytes([0x01]) + ipv4_bytes(ue_ip))


def bearer_qos(qci: int) -> bytes:
    # ARP (PL 8, PCI/PVI 0), QCI, puis MBR/GBR UL/DL à 0 (5 octets chacun).
    return ie(IE_BEARER_QOS, bytes([8 << 2, qci]) + b'\x00' * 20)


def bearer_context(*ies: bytes, instance: int = 0) -> bytes:
    return ie(IE_BEARER_CONTEXT, b''.join(ies), instance)


def create_session_request(seq, imsi_value, mme_cp_teid, mme_ip, apn_value, ebi_value, qci, teid: int = 0) -> bytes:
    return message(32, teid, seq, imsi(imsi_value) + ie(IE_RAT_TYPE, b'\x06') + fteid(IF_S11_MME, mme_cp_teid, mme_ip)
                   + apn(apn_value) + bearer_context(ebi(ebi_value), bearer_qos(qci)))


def create_session_response(seq, mme_cp_teid, sgw_cp_teid, sgw_ip, ue_ip, ebi_value, sgw_u_teid, sgw_u_ip) -> bytes:
    return message(33, mme_cp_teid, seq, cause() + fteid(IF_S11_SGW, sgw_cp_teid, sgw_ip) + paa(ue_ip)
                   + bearer_context(ebi(ebi_value), cause(), fteid(IF_S1U_SGW, sgw_u_teid, sgw_u_ip)))


def modify_bearer_request(seq, sgw_cp_teid, ebi_value, enb_teid, enb_ip) -> bytes:
    return message(34, sgw_cp_teid, seq, bearer_context(ebi(ebi_value), fteid(IF_S1U_ENB, enb_teid, enb_ip)))


def modify_bearer_response(seq, mme_cp_teid, ebi_value) -> bytes:
    return message(35, mme_cp_teid, seq, cause() + bearer_context(ebi(ebi_value), cause()))


def delete_session_request(seq, sgw_cp_teid, ebi_value) -> bytes:
    return message(36, sgw_cp_teid, seq, ebi(ebi_value))


def delete_session_response(seq, mme_cp_teid) -> bytes:
    return message(37, mme_cp_teid, seq, cause())


def create_session_response_rejected(seq, mme_cp_teid, cause_value) -> bytes:
    """Create Session Response refusée (TS 29.274 §7.2.2) : cause seule."""
    return message(33, mme_cp_teid, seq, cause(cause_value))

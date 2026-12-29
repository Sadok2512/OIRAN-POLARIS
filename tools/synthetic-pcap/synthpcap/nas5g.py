"""Messages NAS 5GS en CLAIR (en-tête de sécurité 0, TS 24.501 §9) :
aucune protection d'intégrité ni chiffrement, donc aucune clé.
Seuls les messages des scénarios sont encodés ; l'encodage est relu par
pycrate dans les tests (`tests/test_synthpcap.py`).
"""
import struct

from .fiction import TEST_PLMN_BYTES

EPD_5GMM = 0x7E
EPD_5GSM = 0x2E


def bcd(digits: str) -> bytes:
    if len(digits) % 2:
        digits += 'f'
    return bytes((int(digits[i + 1], 16) << 4) | int(digits[i], 16) for i in range(0, len(digits), 2))


def _mm(msg_type: int, body: bytes) -> bytes:
    return bytes([EPD_5GMM, 0x00, msg_type]) + body


def _lve(iei, value: bytes) -> bytes:
    head = b'' if iei is None else bytes([iei])
    return head + struct.pack('!H', len(value)) + value


def _lv(iei, value: bytes) -> bytes:
    head = b'' if iei is None else bytes([iei])
    return head + bytes([len(value)]) + value


def suci_null_scheme(imsi: str) -> bytes:
    """5GS mobile identity, SUCI au schéma nul (le MSIN fictif en clair)."""
    msin = imsi[5:]
    return bytes([0x01]) + TEST_PLMN_BYTES + b'\x00\x00' + b'\x00\x00' + bcd(msin)


def guti(amf_region: int, amf_set: int, amf_pointer: int, tmsi: int) -> bytes:
    set_ptr = ((amf_set & 0x3FF) << 6) | (amf_pointer & 0x3F)
    return bytes([0xF2]) + TEST_PLMN_BYTES + bytes([amf_region]) + struct.pack('!H', set_ptr) + struct.pack('!I', tmsi)


def s_tmsi(amf_set: int, amf_pointer: int, tmsi: int) -> bytes:
    set_ptr = ((amf_set & 0x3FF) << 6) | (amf_pointer & 0x3F)
    return bytes([0xF4]) + struct.pack('!H', set_ptr) + struct.pack('!I', tmsi)


REGISTRATION_INITIAL = 1
REGISTRATION_MOBILITY = 2


def registration_request(imsi: str, requested_sst: int = None, reg_type: int = REGISTRATION_INITIAL) -> bytes:
    # ngKSI = 7 (aucune clé), FOR = 1, type = 1 (initial) ou 2 (mobility updating).
    body = bytes([0x78 | reg_type]) + _lve(None, suci_null_scheme(imsi))
    if requested_sst is not None:
        # IEI 0x2F, Requested NSSAI : une S-NSSAI (longueur 1, SST).
        body += bytes([0x2F, 0x02, 0x01, requested_sst])
    return _mm(0x41, body)


def registration_reject(cause: int) -> bytes:
    """Registration Reject (TS 24.501 §8.2.9), cause 5GMM."""
    return _mm(0x44, bytes([cause]))


def registration_accept(amf_region: int, amf_set: int, amf_pointer: int, tmsi: int) -> bytes:
    return _mm(0x42, _lv(None, b'\x01') + _lve(0x77, guti(amf_region, amf_set, amf_pointer, tmsi)))


def registration_complete() -> bytes:
    return _mm(0x43, b'')


def service_request(amf_set: int, amf_pointer: int, tmsi: int) -> bytes:
    # ngKSI = 7, service type = 1 (data).
    return _mm(0x4C, bytes([0x71]) + _lve(None, s_tmsi(amf_set, amf_pointer, tmsi)))


def service_accept() -> bytes:
    return _mm(0x4E, b'')


def _snssai_sst(sst: int) -> bytes:
    return bytes([sst])


def _dnn(dnn: str) -> bytes:
    labels = b''.join(bytes([len(label)]) + label.encode('ascii') for label in dnn.split('.'))
    return labels


def pdu_session_establishment_request(psi: int, pti: int) -> bytes:
    # Integrity protection maximum data rate : FF FF ; PDU session type IPv4.
    return bytes([EPD_5GSM, psi, pti, 0xC1, 0xFF, 0xFF, 0x91])


def pdu_session_establishment_reject(psi: int, pti: int, cause: int) -> bytes:
    """PDU Session Establishment Reject (TS 24.501 §8.3.3), cause 5GSM."""
    return bytes([EPD_5GSM, psi, pti, 0xC3, cause])


def pdu_session_establishment_accept(psi: int, pti: int, ue_ip: str, sst: int, dnn: str) -> bytes:
    # QoS rule 1 : création, règle par défaut, un filtre « match-all », QFI 1.
    rule = bytes([0x31, 0x31, 0x01, 0x01, 0xFF, 0x01])
    qos_rules = bytes([0x01]) + struct.pack('!H', len(rule)) + rule
    ambr = bytes([0x06, 0x00, 0x64, 0x06, 0x00, 0x64])  # 100 Mbps / 100 Mbps
    address = bytes([0x01]) + bytes(int(p) for p in ue_ip.split('.'))
    body = (bytes([0x11])  # SSC mode 1, PDU session type IPv4
            + _lve(None, qos_rules)
            + _lv(None, ambr)
            + _lv(0x29, address)
            + _lv(0x22, _snssai_sst(sst))
            + _lv(0x25, _dnn(dnn)))
    return bytes([EPD_5GSM, psi, pti, 0xC2]) + body


def ul_nas_transport(sm: bytes, psi: int, sst: int, dnn: str) -> bytes:
    body = (bytes([0x01])  # payload container type : N1 SM
            + _lve(None, sm)
            + bytes([0x12, psi])
            + bytes([0x81])  # request type : initial request
            + _lv(0x22, _snssai_sst(sst))
            + _lv(0x25, _dnn(dnn)))
    return _mm(0x67, body)


def dl_nas_transport(sm: bytes, psi: int) -> bytes:
    return _mm(0x68, bytes([0x01]) + _lve(None, sm) + bytes([0x12, psi]))


# ---- 0.7.0 : Deregistration (TS 24.501 §8.2.12-15) et PDU Session Release (§8.3.14-15) ----

def deregistration_request_ue_originating(amf_region: int, amf_set: int, amf_pointer: int, tmsi: int) -> bytes:
    # ngKSI = 7 | switch off = 0 | re-registration = 0 | access type 1 (3GPP), puis le 5G-GUTI.
    return _mm(0x45, bytes([0x71]) + _lve(None, guti(amf_region, amf_set, amf_pointer, tmsi)))


def deregistration_accept_ue_originating() -> bytes:
    return _mm(0x46, b'')


def deregistration_request_ue_terminated(cause: int) -> bytes:
    # spare | re-registration not required | access type 1, puis 5GMM cause (TV, IEI 0x58).
    return _mm(0x47, bytes([0x01, 0x58, cause]))


def deregistration_accept_ue_terminated() -> bytes:
    return _mm(0x48, b'')


def pdu_session_release_command(psi: int, pti: int, cause: int) -> bytes:
    return bytes([EPD_5GSM, psi, pti, 0xD3, cause])


def pdu_session_release_complete(psi: int, pti: int) -> bytes:
    return bytes([EPD_5GSM, psi, pti, 0xD4])


def ul_nas_transport_sm(sm: bytes, psi: int) -> bytes:
    """UL NAS Transport d'un message 5GSM sur une session existante (sans
    type de requête, S-NSSAI ni DNN)."""
    return _mm(0x67, bytes([0x01]) + _lve(None, sm) + bytes([0x12, psi]))


# 0.8.0 (cœur OIRAN-POLARIS #16 r286) — authentification 5G-AKA et Security
# Mode Command du banc NAS (TS 24.501 §8.2.1, §8.2.2, §8.2.25, §8.2.26). Ces
# messages sont en clair ; la protection (intégrité, chiffrement) est posée
# par `aka5g.NasSecurity.protect`.
def authentication_request(ngksi: int, abba: bytes, rand: bytes, autn: bytes) -> bytes:
    """ngKSI (demi-octet), ABBA (LV), RAND (IEI 0x21, TV 16), AUTN (IEI 0x20, TLV)."""
    return _mm(0x56, bytes([ngksi & 0x0F]) + _lv(None, abba) + bytes([0x21]) + rand + _lv(0x20, autn))


def authentication_response(res_star: bytes) -> bytes:
    """Authentication response parameter (IEI 0x2D, TLV) : RES*."""
    return _mm(0x57, _lv(0x2D, res_star))


def security_mode_command(cipher: int, integrity: int, ngksi: int) -> bytes:
    """Algorithmes choisis (chiffrement en demi-octet haut), ngKSI, puis
    capacités de sécurité de l'UE rejouées (5G-EA0..3, 5G-IA0..3)."""
    return _mm(0x5D, bytes([((cipher & 0x0F) << 4) | (integrity & 0x0F), ngksi & 0x0F]) + _lv(None, b'\xf0\xf0'))


def security_mode_complete() -> bytes:
    return _mm(0x5E, b'')

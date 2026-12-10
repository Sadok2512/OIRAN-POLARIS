"""Messages NAS EPS en CLAIR (en-tête de sécurité 0, TS 24.301 §9) : aucune
protection, aucune clé. Encodés à la main, relus à l'identique par pycrate
dans les tests. IMSI de test `00101…` seulement (Attach Request) ; ensuite
le GUTI fictif.
"""
import struct

from .fiction import TEST_PLMN_BYTES
from .nas5g import bcd

PD_EMM = 0x07
PD_ESM = 0x02


def _emm(msg_type: int, body: bytes) -> bytes:
    return bytes([PD_EMM, msg_type]) + body


def _lv(value: bytes) -> bytes:
    return bytes([len(value)]) + value


def _lve(value: bytes) -> bytes:
    return struct.pack('!H', len(value)) + value


def eps_imsi(imsi: str) -> bytes:
    """EPS mobile identity, type IMSI (TS 24.301 §9.9.3.12)."""
    odd = len(imsi) % 2
    first = (int(imsi[0]) << 4) | (odd << 3) | 0x01
    return bytes([first]) + bcd(imsi[1:])


def eps_guti(mmegi: int, mmec: int, m_tmsi: int) -> bytes:
    return bytes([0xF6]) + TEST_PLMN_BYTES + struct.pack('!HBI', mmegi, mmec, m_tmsi)


def _apn(apn: str) -> bytes:
    return b''.join(bytes([len(label)]) + label.encode('ascii') for label in apn.split('.'))


def pdn_connectivity_request(pti: int, apn: str = None) -> bytes:
    # EBI 0 | PD ESM, PTI, type 0xD0, PDN type IPv4 (1) | request type initial (1),
    # APN facultatif (TLV, IEI 0x28) pour une demande hors attach.
    return bytes([PD_ESM, pti, 0xD0, 0x11]) + (bytes([0x28]) + _lv(_apn(apn)) if apn else b'')


def activate_default_bearer_request(ebi: int, pti: int, apn: str, ue_ip: str, qci: int) -> bytes:
    address = bytes([0x01]) + bytes(int(p) for p in ue_ip.split('.'))
    return (bytes([(ebi << 4) | PD_ESM, pti, 0xC1])
            + _lv(bytes([qci]))
            + _lv(_apn(apn))
            + _lv(address))


def activate_default_bearer_accept(ebi: int) -> bytes:
    return bytes([(ebi << 4) | PD_ESM, 0x00, 0xC2])


def attach_request(imsi: str, pti: int) -> bytes:
    # NAS KSI 7 (aucune clé) | EPS attach type 1 (EPS attach).
    return _emm(0x41, bytes([0x71]) + _lv(eps_imsi(imsi)) + _lv(b'\x80\x80') + _lve(pdn_connectivity_request(pti)))


def attach_accept(tac: int, esm: bytes, guti: bytes) -> bytes:
    tai_list = bytes([0x00]) + TEST_PLMN_BYTES + struct.pack('!H', tac)
    return _emm(0x42, bytes([0x01, 0x21]) + _lv(tai_list) + _lve(esm) + bytes([0x50]) + _lv(guti))


def pdn_connectivity_reject(pti: int, cause: int) -> bytes:
    """PDN Connectivity Reject (TS 24.301 §8.3.19), cause ESM."""
    return bytes([PD_ESM, pti, 0xD1, cause])


def attach_reject(cause: int, esm: bytes = None) -> bytes:
    """Attach Reject (TS 24.301 §8.2.3), cause EMM, conteneur ESM facultatif (IEI 0x78)."""
    return _emm(0x44, bytes([cause]) + (bytes([0x78]) + _lve(esm) if esm is not None else b''))


def attach_complete(ebi: int) -> bytes:
    return _emm(0x43, _lve(activate_default_bearer_accept(ebi)))


def detach_request_mo(guti: bytes) -> bytes:
    # NAS KSI 7 | détache type 1 (EPS), sans « switch off ».
    return _emm(0x45, bytes([0x71]) + _lv(guti))


def detach_accept() -> bytes:
    return _emm(0x46, b'')


# ---- 0.7.0 ----

def service_request_short(ksi: int, sequence: int) -> bytes:
    """Service Request, forme courte (TS 24.301 §9.3.1a, en-tête 1100) : KSI,
    numéro de séquence court, MAC court nul (aucune clé)."""
    return bytes([0xC0 | PD_EMM, ((ksi & 0x07) << 5) | (sequence & 0x1F), 0x00, 0x00])


def detach_request_mt(cause: int) -> bytes:
    """Detach Request à l'initiative du réseau (TS 24.301 §8.2.11.2) :
    « re-attach not required » (2), cause EMM (TV, IEI 0x53)."""
    return _emm(0x45, bytes([0x02, 0x53, cause]))


def activate_dedicated_bearer_request(ebi: int, linked_ebi: int, qci: int) -> bytes:
    """Activate Dedicated EPS Bearer Context Request (§8.3.3) : EBI lié, QoS
    (QCI seul), TFT « créer », un filtre bidirectionnel « protocole UDP »."""
    tft = bytes([0x21, 0x31, 0x00, 0x02, 0x30, 0x11])
    return bytes([(ebi << 4) | PD_ESM, 0x00, 0xC5, linked_ebi & 0x0F]) + _lv(bytes([qci])) + _lv(tft)


def activate_dedicated_bearer_accept(ebi: int) -> bytes:
    return bytes([(ebi << 4) | PD_ESM, 0x00, 0xC6])

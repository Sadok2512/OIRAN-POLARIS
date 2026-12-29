"""Contrôle d'un pcap généré : il ÉCHOUE (liste d'erreurs non vide) si
- une adresse IPv4 (en-tête externe, en-tête interne GTP-U, adresse de
  transport NGAP, adresse UE du NAS 5GSM) sort des plages RFC 5737 ;
- une identité d'abonné (SUCI) n'est pas sous le PLMN de test 001/01,
  c'est-à-dire un IMSI hors du préfixe `00101` ;
- une identité porte un IMEI/IMEISV, ou un SUCI chiffré (schéma ≠ nul) ;
- une trame n'est pas d'un type que le contrôle sait lire entièrement
  (pas de trame non vérifiée) : NGAP indécodable, G-PDU dont le paquet
  interne n'est pas en IPv4, en-tête GTP-U ou extension malformés.

0.8.0 (cœur OIRAN-POLARIS #16 r286) — un NAS 5GMM protégé (en-têtes 1 à 4)
n'est admis que s'il est vérifiable ici même : ses clés se dérivent du jeu de
test 1 de TS 35.208 et d'un SUCI 001/01 vu plus tôt dans le même fichier, son
MAC 128-NIA2 est juste, et son contenu, déchiffré en 128-NEA2, passe les
mêmes contrôles qu'un NAS en clair. Le SBI (HTTP/2 clair, TCP 7777) est lu :
trames entières, HPACK du générateur, JSON dont le SUPI est sous 00101,
aucune clé longue terme (K, OP, OPc), aucune adresse hors RFC 5737.
"""
import hashlib
import json
import re
import struct

from . import aka5g
from . import http2

from pycrate_asn1dir import NGAP, S1AP, X2AP, XnAP

from .fiction import TEST_PLMN_BYTES, is_documentation_ip
from .pcapw import SCTP_PPID_NGAP, SCTP_PPID_S1AP, SCTP_PPID_X2AP, SCTP_PPID_XNAP, UDP_PORT_GTPU, UDP_PORT_PFCP

UDP_PORT_SIP = 5060
# 0.9.0 — IKE du banc IPsec (RFC 7296).
UDP_PORT_IKE = 500
UDP_PORT_GTPV2 = 2123
_S1AP_PDU = S1AP.S1AP_PDU_Descriptions.S1AP_PDU
_X2AP_PDU = X2AP.X2AP_PDU_Descriptions.X2AP_PDU
_XNAP_PDU = XnAP.XnAP_PDU_Descriptions.XnAP_PDU
_IPV4_TEXT = re.compile(rb'(?<![0-9.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![0-9.])')
_DIGITS_14 = re.compile(rb'\d{14,}')

_PDU = NGAP.NGAP_PDU_Descriptions.NGAP_PDU


def _ip(raw: bytes) -> str:
    return '.'.join(str(b) for b in raw)


def iter_frames(data: bytes):
    magic, = struct.unpack_from('<I', data, 0)
    if magic != 0xA1B2C3D4:
        raise ValueError('not a little-endian microsecond pcap')
    off = 24
    index = 0
    while off < len(data):
        _sec, _usec, incl, _orig = struct.unpack_from('<IIII', data, off)
        off += 16
        index += 1
        yield index, data[off:off + incl]
        off += incl


def _walk(value, path=()):
    """Parcourt une valeur pycrate (dict / list / tuple) en profondeur."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield path + (key,), item
            yield from _walk(item, path + (key,))
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield path, item
            yield from _walk(item, path)


# 0.8.0 — SUCI (IMSI 00101…) vus dans le fichier en cours de contrôle : les
# seuls abonnés dont un NAS protégé peut être vérifié.
_SEEN_IMSIS = []


def _unprotect_bench_nas(nas: bytes):
    """Le NAS en clair d'un NAS protégé du banc, ou None s'il n'est vérifiable
    avec aucune clé du jeu de test 1 pour les SUCI vus (MAC 128-NIA2 faux)."""
    if len(nas) < 8:
        return None
    header, mac, sequenced = nas[1] & 0x0F, nas[2:6], nas[6:]
    count = sequenced[0]
    for imsi in _SEEN_IMSIS:
        vector = aka5g.authentication_vector(imsi)
        for direction in (0, 1):
            if aka5g.nia2(vector['k_nas_int'], count, aka5g.NAS_BEARER, direction, sequenced) != mac:
                continue
            body = sequenced[1:]
            if header in (2, 4):
                body = aka5g.nea2(vector['k_nas_enc'], count, aka5g.NAS_BEARER, direction, body)
            return body
    return None


def _check_nas(nas: bytes, where: str, errors: list):
    """Identités et adresse UE dans un NAS 5GS en clair."""
    if len(nas) < 3:
        errors.append(f'{where}: NAS too short')
        return
    epd, sec = nas[0], nas[1] & 0x0F
    if epd == 0x7E and sec != 0:
        plain = _unprotect_bench_nas(nas) if sec in (1, 2, 3, 4) else None
        if plain is None:
            errors.append(f'{where}: protected NAS (security header {sec}) is not allowed')
            return
        if plain[:2] != b'\x7e\x00':
            errors.append(f'{where}: protected NAS does not hold a plain 5GMM message')
            return
        _check_nas(plain, where + '/protected', errors)
        return
    if epd == 0x7E:
        mt = nas[2]
        if mt == 0x41:  # Registration Request : 5GS mobile identity
            _check_identity(nas[6:6 + struct.unpack_from('!H', nas, 4)[0]], where, errors)
        elif mt in (0x67, 0x68):  # UL/DL NAS transport : conteneur 5GSM
            length, = struct.unpack_from('!H', nas, 4)
            _check_nas(nas[6:6 + length], where + '/5GSM', errors)
        elif mt in (0x42, 0x43, 0x44, 0x4C, 0x4E, 0x46, 0x47, 0x48):
            pass  # GUTI / S-TMSI / cause / vide : aucune identité permanente
        elif mt in (0x56, 0x57, 0x5D, 0x5E):
            pass  # 0.8.0 — 5G-AKA et Security Mode : RAND, AUTN, RES*, algorithmes, aucune identité
        elif mt == 0x45:  # Deregistration Request (UE originating) : 5GS mobile identity
            _check_identity(nas[6:6 + struct.unpack_from('!H', nas, 4)[0]], where, errors)
        else:
            errors.append(f'{where}: 5GMM message type 0x{mt:02x} not covered by the checker')
    elif epd == 0x2E:
        mt = nas[3]
        if mt == 0xC2:  # PDU Session Establishment Accept : IEI 0x29 PDU address
            _check_pdu_address(nas, where, errors)
        elif mt not in (0xC1, 0xC3, 0xD3, 0xD4):
            errors.append(f'{where}: 5GSM message type 0x{mt:02x} not covered by the checker')
    else:
        errors.append(f'{where}: unknown NAS EPD 0x{epd:02x}')


def _check_identity(ident: bytes, where: str, errors: list):
    kind = ident[0] & 0x07
    if kind in (3, 5):
        errors.append(f'{where}: IMEI/IMEISV identity is forbidden')
    elif kind == 1:
        if ident[0] & 0x70:
            errors.append(f'{where}: SUCI format other than IMSI')
        elif ident[1:4] != TEST_PLMN_BYTES:
            errors.append(f'{where}: SUCI outside test PLMN 001/01 (IMSI prefix 00101)')
        elif ident[6] & 0x0F != 0:
            errors.append(f'{where}: SUCI protection scheme is not null')
        else:
            imsi = '00101' + _bcd_digits(ident[8:])
            if imsi not in _SEEN_IMSIS:
                _SEEN_IMSIS.append(imsi)
    elif kind not in (0, 2, 4):
        errors.append(f'{where}: identity type {kind} not covered by the checker')


def _check_pdu_address(nas: bytes, where: str, errors: list):
    i = nas.find(b'\x29\x05\x01')
    if i < 0:
        errors.append(f'{where}: PDU address IE not found')
        return
    address = _ip(nas[i + 3:i + 7])
    if not is_documentation_ip(address):
        errors.append(f'{where}: UE address outside RFC 5737')


def _check_ngap(payload: bytes, where: str, errors: list):
    # Une NGAP indécodable est une erreur listée, pas une exception
    # (CLAUDE2 OIRAN-POLARIS #14 7556992551 §2).
    try:
        _PDU.from_aper(payload)
        value = _PDU.get_val()
    except Exception as exc:  # pycrate lève plusieurs types d'erreur
        errors.append(f'{where}: NGAP undecodable ({type(exc).__name__})')
        return
    for path, item in _walk(value):
        if not path:
            continue
        key = path[-1]
        if key == 'transportLayerAddress' and isinstance(item, tuple):
            bits, width = item
            if width != 32:
                errors.append(f'{where}: non-IPv4 transport address')
            elif not is_documentation_ip(_ip(bits.to_bytes(4, 'big'))):
                errors.append(f'{where}: NGAP transport address outside RFC 5737')
        elif key == 'pLMNIdentity' and item != TEST_PLMN_BYTES:
            errors.append(f'{where}: PLMN outside 001/01')
        elif key in ('NAS-PDU', 'pDUSessionNAS-PDU') and isinstance(item, bytes):
            _check_nas(item, where, errors)
        elif key == 'value' and isinstance(item, tuple) and item and item[0] == 'NAS-PDU':
            _check_nas(item[1], where, errors)
        elif key == 'value' and isinstance(item, tuple) and item and item[0] in (
                'PDUSessionResourceSetupRequestTransfer', 'PDUSessionResourceSetupResponseTransfer'):
            pass


def _check_gtpu(payload: bytes, where: str, errors: list):
    """GTPv1-U (TS 29.281 §5.1) : en-tête de 8 octets, plus 4 octets si
    l'un des drapeaux E/S/PN est posé, plus la chaîne d'en-têtes
    d'extension si E est posé. Le paquet interne d'un G-PDU doit être en
    IPv4 et ses deux adresses en RFC 5737 ; tout autre cas est une erreur
    (CLAUDE2 OIRAN-POLARIS #14 7556992551 §1)."""
    if len(payload) < 8 or payload[0] >> 5 != 1 or not payload[0] & 0x10:
        errors.append(f'{where}: not GTPv1-U')
        return
    flags, msg_type = payload[0] & 0x07, payload[1]
    off = 8
    if flags:
        if len(payload) < 12:
            errors.append(f'{where}: truncated GTP-U optional fields')
            return
        next_ext = payload[11]
        off = 12
        while flags & 0x04 and next_ext:
            if off >= len(payload) or payload[off] == 0:
                errors.append(f'{where}: malformed GTP-U extension header')
                return
            ext_len = payload[off] * 4
            if off + ext_len > len(payload):
                errors.append(f'{where}: truncated GTP-U extension header')
                return
            next_ext = payload[off + ext_len - 1]
            off += ext_len
    if msg_type != 0xFF:
        errors.append(f'{where}: GTP-U message type {msg_type} not covered')
        return
    inner = payload[off:]
    if len(inner) < 20 or inner[0] >> 4 != 4:
        errors.append(f'{where}: G-PDU inner packet is not IPv4')
        return
    for address in (_ip(inner[12:16]), _ip(inner[16:20])):
        if not is_documentation_ip(address):
            errors.append(f'{where}: inner IPv4 outside RFC 5737')


def _check_sip(payload: bytes, where: str, errors: list):
    """SIP/SDP en clair : toute IPv4 écrite dans le texte (Via, Contact, SDP
    `c=`/`o=`…) doit être en RFC 5737 ; toute suite de 14 chiffres ou plus
    est une identité possible et doit être un IMSI `00101` + 10 chiffres ;
    aucun IMEI (`imei`, `urn:gsma`) ; un message qui n'est pas du SIP est
    refusé."""
    first = payload.split(b'\r\n', 1)[0]
    if not (first.startswith(b'SIP/2.0 ') or first.endswith(b' SIP/2.0')):
        errors.append(f'{where}: UDP 5060 payload is not SIP')
        return
    for match in _IPV4_TEXT.finditer(payload):
        if any(int(part) > 255 for part in match.groups()):
            continue
        if not is_documentation_ip(match.group(0).decode()):
            errors.append(f'{where}: SIP/SDP IPv4 outside RFC 5737')
    for match in _DIGITS_14.finditer(payload):
        digits = match.group(0)
        if len(digits) != 15 or not digits.startswith(b'00101'):
            errors.append(f'{where}: SIP identity outside IMSI prefix 00101')
    lowered = payload.lower()
    if b'imei' in lowered or b'urn:gsma' in lowered:
        errors.append(f'{where}: IMEI in SIP is forbidden')


def _bcd_digits(raw: bytes) -> str:
    digits = ''
    for byte in raw:
        for nibble in (byte & 0x0F, byte >> 4):
            if nibble == 0x0F:
                return digits
            digits += str(nibble)
    return digits


def _check_imsi_digits(imsi: str, where: str, errors: list):
    if len(imsi) != 15 or not imsi.startswith('00101'):
        errors.append(f'{where}: IMSI outside prefix 00101')


def _check_eps_nas(nas: bytes, where: str, errors: list):
    """NAS EPS en clair : en-tête de sécurité 0, IMSI `00101`, ni IMEI ni
    IMEISV, adresse PDN en RFC 5737."""
    if len(nas) < 2:
        errors.append(f'{where}: EPS NAS too short')
        return
    pd, sec = nas[0] & 0x0F, nas[0] >> 4
    if pd == 0x07 and sec == 12:
        # Service Request, forme courte (TS 24.301 §9.3.1a) : KSI, séquence,
        # MAC court ; ni identité ni clé.
        if len(nas) != 4:
            errors.append(f'{where}: EPS short Service Request is not 4 octets')
        return
    if pd == 0x07:
        if sec != 0:
            errors.append(f'{where}: protected EPS NAS (security header {sec}) is not allowed')
            return
        mt = nas[1]
        if mt == 0x41:  # Attach Request : EPS mobile identity (LV) puis UE net cap, ESM (LV-E)
            length = nas[3]
            identity = nas[4:4 + length]
            kind = identity[0] & 0x07
            if kind in (2, 3):
                errors.append(f'{where}: IMEI/IMEISV identity is forbidden')
            elif kind == 1:
                _check_imsi_digits(str(identity[0] >> 4) + _bcd_digits(identity[1:]), where, errors)
            elif kind != 6:
                errors.append(f'{where}: EPS identity type {kind} not covered by the checker')
        elif mt == 0x42:  # Attach Accept : résultat, T3412, TAI list (LV), ESM (LV-E)
            off = 4 + nas[4] + 1
            esm_len = struct.unpack_from('!H', nas, off)[0]
            _check_eps_nas(nas[off + 2:off + 2 + esm_len], where + '/ESM', errors)
        elif mt == 0x44:  # Attach Reject : cause, conteneur ESM facultatif (IEI 0x78, LV-E)
            if len(nas) > 3 and nas[3] == 0x78:
                esm_len = struct.unpack_from('!H', nas, 4)[0]
                _check_eps_nas(nas[6:6 + esm_len], where + '/ESM', errors)
        elif mt not in (0x43, 0x45, 0x46):
            errors.append(f'{where}: EMM message type 0x{mt:02x} not covered by the checker')
    elif pd == 0x02:
        mt = nas[2]
        if mt == 0xC1:  # Activate default EPS bearer context request : QoS, APN, PDN address (LV)
            off = 3
            off += 1 + nas[off]
            off += 1 + nas[off]
            address = nas[off + 1:off + 1 + nas[off]]
            if len(address) != 5 or address[0] != 0x01 or not is_documentation_ip(_ip(address[1:5])):
                errors.append(f'{where}: PDN address outside RFC 5737')
        elif mt not in (0xC2, 0xC5, 0xC6, 0xD0, 0xD1):
            errors.append(f'{where}: ESM message type 0x{mt:02x} not covered by the checker')
    else:
        errors.append(f'{where}: unknown EPS NAS protocol discriminator {pd}')


def _check_x2ap(payload: bytes, where: str, errors: list):
    """0.7.16 — X2AP (TS 36.423) : décodable, adresses RFC 5737, PLMN 001/01."""
    try:
        _X2AP_PDU.from_aper(payload)
        value = _X2AP_PDU.get_val()
    except Exception as exc:  # pycrate lève plusieurs types d'erreur
        errors.append(f'{where}: X2AP undecodable ({type(exc).__name__})')
        return
    for path, item in _walk(value):
        if not path:
            continue
        key = path[-1]
        if key == 'transportLayerAddress' and isinstance(item, tuple):
            bits, width = item
            if width != 32 or not is_documentation_ip(_ip(bits.to_bytes(4, 'big'))):
                errors.append(f'{where}: X2AP transport address outside RFC 5737')
        elif key == 'pLMN-Identity' and item != TEST_PLMN_BYTES:
            errors.append(f'{where}: PLMN outside 001/01')


def _check_xnap(payload: bytes, where: str, errors: list):
    """0.7.19 — XnAP (TS 38.423) : décodable, adresses RFC 5737, PLMN 001/01."""
    try:
        _XNAP_PDU.from_aper(payload)
        value = _XNAP_PDU.get_val()
    except Exception as exc:  # pycrate lève plusieurs types d'erreur
        errors.append(f'{where}: XnAP undecodable ({type(exc).__name__})')
        return
    for path, item in _walk(value):
        if not path:
            continue
        key = path[-1]
        if key in ('tnl-address', 'endpointIPAddress') and isinstance(item, tuple):
            bits, width = item
            if width != 32 or not is_documentation_ip(_ip(bits.to_bytes(4, 'big'))):
                errors.append(f'{where}: XnAP transport address outside RFC 5737')
        elif key in ('plmn-id', 'plmn-ID') and item != TEST_PLMN_BYTES:
            errors.append(f'{where}: PLMN outside 001/01')


def _check_s1ap(payload: bytes, where: str, errors: list):
    try:
        _S1AP_PDU.from_aper(payload)
        value = _S1AP_PDU.get_val()
    except Exception as exc:  # pycrate lève plusieurs types d'erreur
        errors.append(f'{where}: S1AP undecodable ({type(exc).__name__})')
        return
    for path, item in _walk(value):
        if not path:
            continue
        key = path[-1]
        if key == 'transportLayerAddress' and isinstance(item, tuple):
            bits, width = item
            if width != 32 or not is_documentation_ip(_ip(bits.to_bytes(4, 'big'))):
                errors.append(f'{where}: S1AP transport address outside RFC 5737')
        elif key == 'pLMNidentity' and item != TEST_PLMN_BYTES:
            errors.append(f'{where}: PLMN outside 001/01')
        elif key == 'nAS-PDU' and isinstance(item, bytes):
            _check_eps_nas(item, where, errors)
        elif key == 'value' and isinstance(item, tuple) and item and item[0] == 'NAS-PDU':
            _check_eps_nas(item[1], where, errors)


def _check_gtpv2_ies(ies: bytes, where: str, errors: list):
    off = 0
    while off < len(ies):
        if off + 4 > len(ies):
            errors.append(f'{where}: truncated GTPv2 IE')
            return
        ie_type, length = ies[off], struct.unpack_from('!H', ies, off + 1)[0]
        value = ies[off + 4:off + 4 + length]
        if len(value) != length:
            errors.append(f'{where}: truncated GTPv2 IE {ie_type}')
            return
        if ie_type == 1:
            _check_imsi_digits(_bcd_digits(value), where, errors)
        elif ie_type in (75, 76):
            errors.append(f'{where}: GTPv2 MEI/MSISDN is forbidden')
        elif ie_type == 87:
            # F-TEID : IPv4 seule (drapeau V4), contrôlée ; IPv6 refusée
            # (CLAUDE2 OIRAN-POLARIS #14 7562247538 §1).
            if not value or value[0] & 0x40:
                errors.append(f'{where}: F-TEID without IPv4 only (IPv6 is refused)')
            elif not value[0] & 0x80 or len(value) < 9 or not is_documentation_ip(_ip(value[5:9])):
                errors.append(f'{where}: F-TEID address outside RFC 5737')
        elif ie_type == 79:
            # PAA : type 1 (IPv4) seul ; IPv6 / IPv4v6 refusés (§2).
            if value[:1] != b'\x01' or len(value) < 5:
                errors.append(f'{where}: PAA type other than IPv4 is refused')
            elif not is_documentation_ip(_ip(value[1:5])):
                errors.append(f'{where}: PAA outside RFC 5737')
        elif ie_type == 74:
            # IP Address : IPv4 en RFC 5737, sinon refus (§3).
            if len(value) != 4 or not is_documentation_ip(_ip(value)):
                errors.append(f'{where}: GTPv2 IP Address outside RFC 5737 or not IPv4')
        elif ie_type == 93:
            _check_gtpv2_ies(value, where, errors)
        off += 4 + length


def _check_gtpv2(payload: bytes, where: str, errors: list):
    if len(payload) < 12 or payload[0] >> 5 != 2 or not payload[0] & 0x08:
        errors.append(f'{where}: not GTPv2-C with TEID')
        return
    if payload[0] & 0x10:
        # Drapeau P : un message piggybacké suivrait la longueur (§3).
        errors.append(f'{where}: piggybacked GTPv2 message is refused')
        return
    length = struct.unpack_from('!H', payload, 2)[0]
    _check_gtpv2_ies(payload[12:4 + length], where, errors)


def _check_pfcp_ies(ies: bytes, where: str, errors: list):
    """0.7.4 — IE PFCP : adresses (Node ID, F-SEID, F-TEID, UE IP Address)
    en RFC 5737, IPv4 seule ; IE groupés relus récursivement."""
    off = 0
    while off < len(ies):
        if off + 4 > len(ies):
            errors.append(f'{where}: truncated PFCP IE')
            return
        ie_type, length = struct.unpack_from('!HH', ies, off)
        value = ies[off + 4:off + 4 + length]
        if len(value) != length:
            errors.append(f'{where}: truncated PFCP IE {ie_type}')
            return
        address = None
        if ie_type == 60:                       # Node ID : type 0 (IPv4)
            address = value[1:5] if value[:1] == b'\x00' else None
            if value[:1] != b'\x00':
                errors.append(f'{where}: PFCP Node ID other than IPv4 is refused')
        elif ie_type == 57:                     # F-SEID : V4 seul
            address = value[9:13] if value[:1] == b'\x02' else None
            if value[:1] != b'\x02':
                errors.append(f'{where}: PFCP F-SEID other than IPv4 is refused')
        elif ie_type == 21 and value[:1] != b'\x05':   # F-TEID, sauf CH (choix de l'UPF)
            address = value[5:9] if value[:1] == b'\x01' else None
            if value[:1] != b'\x01':
                errors.append(f'{where}: PFCP F-TEID other than IPv4 is refused')
        elif ie_type == 93:                     # UE IP Address : V4 seul
            address = value[1:5] if value[:1] in (b'\x02', b'\x06') else None
            if address is None:
                errors.append(f'{where}: PFCP UE IP Address other than IPv4 is refused')
        elif ie_type in (1, 2, 3, 8):           # Create PDR, PDI, Create FAR, Created PDR
            _check_pfcp_ies(value, where, errors)
        if address is not None and (len(address) != 4 or not is_documentation_ip(_ip(address))):
            errors.append(f'{where}: PFCP address outside RFC 5737')
        off += 4 + length


def _check_pfcp(payload: bytes, where: str, errors: list):
    if len(payload) < 16 or payload[0] >> 5 != 1 or not payload[0] & 0x01:
        errors.append(f'{where}: not PFCP v1 with SEID')
        return
    length = struct.unpack_from('!H', payload, 2)[0]
    _check_pfcp_ies(payload[16:4 + length], where, errors)


# 0.7.4 — N6 : IP nue côté DN (TCP, UDP, ICMP, ESP), seules les adresses sont contrôlées.
N6_PROTOCOLS = (1, 6, 17, 50)


# 0.7.5 — RTP sur IMS : ports média des SDP fictifs (offre 40000 + 2k,
# réponse 42000 + 2k), RTP v2 de type 116 (a=rtpmap:116 AMR-WB/16000/1).
RTP_MEDIA_PORTS = range(40_000, 44_000)
RTP_PAYLOAD_TYPES = {116}


def _check_rtp(payload: bytes, where: str, errors: list):
    """RTP v2, sans CSRC ni extension, d'un type annoncé par le SDP fictif.
    La charge est opaque : aucune identité ne peut y être lue."""
    if len(payload) < 12 or payload[0] != 0x80:
        errors.append(f'{where}: RTP header is not v2 without CSRC/extension')
        return
    if payload[1] & 0x7F not in RTP_PAYLOAD_TYPES:
        errors.append(f'{where}: RTP payload type {payload[1] & 0x7F} not announced by the SDP')


_SBI_FORBIDDEN_FIELDS = {'k', 'op', 'opc', 'ki', 'xres', 'xresstar', 'ck', 'ik', 'kausf'}


def _check_sbi_text(text: str, where: str, errors: list):
    for match in _DIGITS_14.finditer(text.encode()):
        if not match.group().startswith(b'00101'):
            errors.append(f'{where}: SBI identity outside IMSI prefix 00101')
    for match in _IPV4_TEXT.finditer(text.encode()):
        if not is_documentation_ip(match.group().decode()):
            errors.append(f'{where}: SBI address outside RFC 5737')


def _check_sbi_json(value, where: str, errors: list):
    if isinstance(value, dict):
        for key, item in value.items():
            if key.lower() in _SBI_FORBIDDEN_FIELDS:
                errors.append(f'{where}: SBI field {key} (long-term or intermediate key) is forbidden')
            if key == 'supi' and not (isinstance(item, str) and re.fullmatch(r'imsi-00101\d{10}', item)):
                errors.append(f'{where}: SBI SUPI outside IMSI prefix 00101')
            _check_sbi_json(item, where, errors)
    elif isinstance(value, list):
        for item in value:
            _check_sbi_json(item, where, errors)
    elif isinstance(value, str):
        _check_sbi_text(value, where, errors)


def _check_sbi(payload: bytes, where: str, errors: list):
    """0.8.0 — un segment TCP du SBI : trames HTTP/2 entières, HPACK du
    générateur, corps JSON contrôlés."""
    try:
        frames = list(http2.iter_frames(payload))
    except ValueError as exc:
        errors.append(f'{where}: SBI {exc}')
        return
    for kind, _flags, _stream, body in frames:
        if kind == http2.FRAME_HEADERS:
            try:
                headers = http2.hpack_decode_literal(body)
            except (ValueError, IndexError, UnicodeDecodeError) as exc:
                errors.append(f'{where}: SBI HPACK not readable ({exc})')
                continue
            for _name, value in headers:
                _check_sbi_text(value, where, errors)
        elif kind == http2.FRAME_DATA:
            try:
                _check_sbi_json(json.loads(body), where, errors)
            except ValueError:
                errors.append(f'{where}: SBI body is not JSON')
        elif kind != http2.FRAME_SETTINGS:
            errors.append(f'{where}: HTTP/2 frame type {kind} not covered')


def _check_esp(body: bytes, where: str, errors: list, interface: str):
    """0.9.0 — un paquet ESP du banc IPsec : déchiffré avec les SA publiques
    du banc, son paquet intérieur passe les mêmes contrôles qu'un paquet en
    clair. Un ICV faux n'est admis que s'il est la corruption déclarée du
    banc (dernier octet inversé) ; un SPI sans SA, que s'il est celui du banc
    et ne porte que son bourrage déterministe."""
    from . import ipsec_bench as B
    if len(body) < 8:
        errors.append(f'{where}: ESP too short')
        return
    spi, seq = struct.unpack_from('!II', body, 0)
    if spi == B.NO_SA_SPI:
        filler = hashlib.sha256(b'synthpcap ipsec no-sa %d' % seq).digest() * 2
        if body[8:] != filler:
            errors.append(f'{where}: ESP without SA carries more than the bench filler')
        return
    sa = B.sa_by_spi(spi)
    if sa is None:
        errors.append(f'{where}: ESP SPI 0x{spi:08x} has no bench SA')
        return
    opened, good = B.open_esp(sa, body, verify=False)
    if not good:
        restored = body[:-1] + bytes([body[-1] ^ 0x01])
        if not B.open_esp(sa, restored)[1]:
            errors.append(f'{where}: ESP ICV wrong, and not the bench corruption')
            return
    inner, next_header = opened
    if next_header != B.NEXT_HEADER_IPV4 or len(inner) < 20 or inner[0] >> 4 != 4:
        errors.append(f'{where}: ESP payload is not an inner IPv4 packet')
        return
    _check_ip(inner, where + '/esp', errors, interface)


def _check_ike(body: bytes, where: str, errors: list):
    """0.9.0 — l'IKE du banc : un en-tête IKE_SA_INIT seul, sans charge."""
    if len(body) != 28 or body[16] != 0 or body[17] != 0x20 or body[18] != 34 or struct.unpack_from('!I', body, 24)[0] != 28:
        errors.append(f'{where}: IKE other than the bench IKE_SA_INIT header')


def _check_ip(ip: bytes, where: str, errors: list, interface: str):
    ihl = (ip[0] & 0x0F) * 4
    for address in (_ip(ip[12:16]), _ip(ip[16:20])):
        if not is_documentation_ip(address):
            errors.append(f'{where}: IPv4 {address.split(".")[0]}.x.x.x outside RFC 5737')
    proto, body = ip[9], ip[ihl:]
    if interface == 'N6':
        if proto not in N6_PROTOCOLS:
            errors.append(f'{where}: N6 IP protocol {proto} not covered')
        return
    if proto == 132:
        off = 12
        while off + 16 <= len(body):
            ctype, _flags, clen = struct.unpack_from('!BBH', body, off)
            if ctype != 0:
                errors.append(f'{where}: SCTP chunk type {ctype} not covered')
                break
            ppid, = struct.unpack_from('!I', body, off + 12)
            if ppid == SCTP_PPID_NGAP:
                _check_ngap(body[off + 16:off + clen], where, errors)
            elif ppid == SCTP_PPID_S1AP:
                _check_s1ap(body[off + 16:off + clen], where, errors)
            elif ppid == SCTP_PPID_X2AP:
                _check_x2ap(body[off + 16:off + clen], where, errors)
            elif ppid == SCTP_PPID_XNAP:
                _check_xnap(body[off + 16:off + clen], where, errors)
            else:
                errors.append(f'{where}: SCTP PPID {ppid} not covered')
            off += clen + ((-clen) % 4)
    elif proto == 6:
        sport, dport = struct.unpack_from('!HH', body, 0)
        if http2.TCP_PORT_SBI not in (sport, dport):
            errors.append(f'{where}: TCP port {dport} not covered')
            return
        offset = (body[12] >> 4) * 4
        if len(body) > offset:
            _check_sbi(body[offset:], where, errors)
    elif proto == 17:
        _sport, dport = struct.unpack_from('!HH', body, 0)
        if dport == UDP_PORT_GTPU:
            _check_gtpu(body[8:], where, errors)
        elif dport == UDP_PORT_GTPV2:
            _check_gtpv2(body[8:], where, errors)
        elif dport == UDP_PORT_SIP:
            _check_sip(body[8:], where, errors)
        elif UDP_PORT_PFCP in (_sport, dport):
            _check_pfcp(body[8:], where, errors)
        elif interface == 'IMS' and dport in RTP_MEDIA_PORTS:
            _check_rtp(body[8:], where, errors)
        elif dport == UDP_PORT_IKE and _sport == UDP_PORT_IKE:
            _check_ike(body[8:], where, errors)
        else:
            errors.append(f'{where}: UDP port {dport} not covered')
    elif proto == 50:
        _check_esp(body, where, errors, interface)
    else:
        errors.append(f'{where}: IP protocol {proto} not covered')


def check_pcap(data: bytes, interface: str = None) -> list:
    _SEEN_IMSIS.clear()
    return _check_frames(data, interface)


def check_files(pcaps: dict, plane_of: dict) -> dict:
    """0.9.0 — nom de fichier -> erreurs. Les fichiers d'un même plan
    (`plane_of`, le N2 du banc IPsec coupé en deux) sont lus dans l'ordre de
    leur première trame : les SUCI vus dans l'un servent au suivant, comme
    dans un seul fichier."""
    out = {}
    planes = {}
    for name, data in pcaps.items():
        planes.setdefault(plane_of.get(name, name), []).append(name)
    for plane, names in planes.items():
        _SEEN_IMSIS.clear()
        first = lambda name: struct.unpack_from('<II', pcaps[name], 24) if len(pcaps[name]) > 24 else (0, 0)
        for name in sorted(names, key=first):
            out[name] = _check_frames(pcaps[name], plane)
    return out


def _check_frames(data: bytes, interface: str) -> list:
    errors = []
    for index, frame in iter_frames(data):
        where = f'frame {index}'
        if len(frame) < 34 or frame[12:14] != b'\x08\x00':
            errors.append(f'{where}: not Ethernet/IPv4')
            continue
        _check_ip(frame[14:], where, errors, interface)
    return errors

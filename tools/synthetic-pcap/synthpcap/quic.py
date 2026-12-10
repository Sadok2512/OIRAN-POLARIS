"""0.7.3 — paquets QUIC v1 Initial PROTÉGÉS selon RFC 9001 (ordre du cœur
OIRAN-POLARIS #14 7585466302 §3) : clés dérivées du DCID choisi par le
client (§5.2), charge AES-128-GCM (§5.3), protection d'en-tête AES-128-ECB
(§5.4). Ces clés sont publiques par construction (RFC 9001 §5.2) : ce ne
sont pas des secrets. Contrôlé par le vecteur de l'annexe A
(`tests/test_synthpcap.py`).
"""
import struct

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

INITIAL_SALT_V1 = bytes.fromhex('38762cf7f55934b34d179ae6a4c80cadccbb7f0a')
PN_LENGTH = 4


def _hmac(key: bytes, data: bytes) -> bytes:
    mac = hmac.HMAC(key, hashes.SHA256())
    mac.update(data)
    return mac.finalize()


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return _hmac(salt, ikm)


def hkdf_expand_label(secret: bytes, label: str, length: int) -> bytes:
    """HKDF-Expand-Label de TLS 1.3 (RFC 8446 §7.1), contexte vide."""
    full = b'tls13 ' + label.encode('ascii')
    info = struct.pack('!H', length) + bytes([len(full)]) + full + b'\x00'
    out, block, counter = b'', b'', 1
    while len(out) < length:
        block = _hmac(secret, block + info + bytes([counter]))
        out += block
        counter += 1
    return out[:length]


def initial_keys(dcid: bytes, client: bool) -> dict:
    """(clé, IV, clé de protection d'en-tête) Initial d'un côté (§5.2)."""
    initial_secret = hkdf_extract(INITIAL_SALT_V1, dcid)
    secret = hkdf_expand_label(initial_secret, 'client in' if client else 'server in', 32)
    return {'key': hkdf_expand_label(secret, 'quic key', 16), 'iv': hkdf_expand_label(secret, 'quic iv', 12),
            'hp': hkdf_expand_label(secret, 'quic hp', 16)}


def _varint(value: int) -> bytes:
    if value < 0x40:
        return bytes([value])
    if value < 0x4000:
        return struct.pack('!H', 0x4000 | value)
    return struct.pack('!I', 0x80000000 | value)


def initial_packet(original_dcid: bytes, dcid: bytes, scid: bytes, client: bool, frames: bytes,
                   packet_number: int = 0, datagram: int = 1200) -> bytes:
    """Un paquet Initial protégé ; `frames` est complété de PADDING pour que
    le datagramme fasse `datagram` octets (RFC 9000 §14.1)."""
    keys = initial_keys(original_dcid, client)
    first = 0xC0 | (PN_LENGTH - 1)          # en-tête long, bit fixe, type Initial
    prefix = (bytes([first]) + struct.pack('!I', 1) + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid
              + _varint(0))                 # jeton vide
    overhead = len(prefix) + 2 + PN_LENGTH + 16
    payload = frames + bytes(max(0, datagram - overhead - len(frames)))
    header = prefix + struct.pack('!H', 0x4000 | (PN_LENGTH + len(payload) + 16)) + packet_number.to_bytes(
        PN_LENGTH, 'big')
    nonce = (int.from_bytes(keys['iv'], 'big') ^ packet_number).to_bytes(12, 'big')
    sealed = AESGCM(keys['key']).encrypt(nonce, payload, header)
    pn_offset = len(header) - PN_LENGTH
    sample = sealed[4 - PN_LENGTH:4 - PN_LENGTH + 16]
    encryptor = Cipher(algorithms.AES(keys['hp']), modes.ECB()).encryptor()
    mask = encryptor.update(sample) + encryptor.finalize()
    protected = bytearray(header)
    protected[0] ^= mask[0] & 0x0F
    for i in range(PN_LENGTH):
        protected[pn_offset + i] ^= mask[1 + i]
    return bytes(protected) + sealed


def crypto_frame(data: bytes) -> bytes:
    """Trame CRYPTO (type 0x06), décalage 0."""
    return b'\x06' + _varint(0) + _varint(len(data)) + data


def ack_frame() -> bytes:
    """Trame ACK (type 0x02) du paquet 0 : plus grand 0, délai 0, aucune plage supplémentaire."""
    return b'\x02\x00\x00\x00\x00'


def unprotect(original_dcid: bytes, packet: bytes, client: bool) -> bytes:
    """Retire les protections (pour les tests) et rend la charge en clair."""
    keys = initial_keys(original_dcid, client)
    dcid_len = packet[5]
    offset = 6 + dcid_len
    offset += 1 + packet[offset]            # SCID
    offset += 1                              # jeton vide
    length = struct.unpack_from('!H', packet, offset)[0] & 0x3FFF
    pn_offset = offset + 2
    sample = packet[pn_offset + 4:pn_offset + 20]
    encryptor = Cipher(algorithms.AES(keys['hp']), modes.ECB()).encryptor()
    mask = encryptor.update(sample) + encryptor.finalize()
    header = bytearray(packet[:pn_offset + PN_LENGTH])
    header[0] ^= mask[0] & 0x0F
    for i in range(PN_LENGTH):
        header[pn_offset + i] ^= mask[1 + i]
    packet_number = int.from_bytes(header[pn_offset:pn_offset + PN_LENGTH], 'big')
    nonce = (int.from_bytes(keys['iv'], 'big') ^ packet_number).to_bytes(12, 'big')
    body = packet[pn_offset + PN_LENGTH:pn_offset + length]
    return AESGCM(keys['key']).decrypt(nonce, body, bytes(header))

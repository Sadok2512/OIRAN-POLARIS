"""Plan usager fictif : paquets IP internes (UDP, TCP, ICMP) encapsulés en
GTP-U (TS 29.281) avec un PDU Session Container (TS 38.415, QFI).
Adresses internes : UE et serveur N6 en 203.0.113.0/24 (RFC 5737).
"""
import struct

from .pcapw import _ip_checksum, ipv4_bytes


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b'\x00'
    return _ip_checksum(data)


def inner_ipv4(src: str, dst: str, proto: int, payload: bytes, ident: int) -> bytes:
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), ident & 0xFFFF, 0x4000, 64, proto, 0,
                         ipv4_bytes(src), ipv4_bytes(dst))
    header = header[:10] + struct.pack('!H', _ip_checksum(header)) + header[12:]
    return header + payload


def _pseudo(src: str, dst: str, proto: int, length: int) -> bytes:
    return ipv4_bytes(src) + ipv4_bytes(dst) + struct.pack('!BBH', 0, proto, length)


def udp(src: str, dst: str, sport: int, dport: int, data: bytes, ident: int) -> bytes:
    segment = struct.pack('!HHHH', sport, dport, 8 + len(data), 0) + data
    checksum = _checksum(_pseudo(src, dst, 17, len(segment)) + segment) or 0xFFFF
    segment = segment[:6] + struct.pack('!H', checksum) + segment[8:]
    return inner_ipv4(src, dst, 17, segment, ident)


TCP_SYN, TCP_ACK, TCP_PSH, TCP_FIN, TCP_RST = 0x02, 0x10, 0x08, 0x01, 0x04


def tcp(src: str, dst: str, sport: int, dport: int, seq: int, ack: int, flags: int, data: bytes, ident: int,
        window: int = 65535) -> bytes:
    segment = struct.pack('!HHIIBBHHH', sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags,
                          window, 0, 0) + data
    checksum = _checksum(_pseudo(src, dst, 6, len(segment)) + segment)
    segment = segment[:16] + struct.pack('!H', checksum) + segment[18:]
    return inner_ipv4(src, dst, 6, segment, ident)


def icmp_echo(src: str, dst: str, request: bool, ident: int, seq: int, data: bytes, ip_ident: int) -> bytes:
    message = struct.pack('!BBHHH', 8 if request else 0, 0, 0, ident, seq) + data
    message = message[:2] + struct.pack('!H', _checksum(message)) + message[4:]
    return inner_ipv4(src, dst, 1, message, ip_ident)


def gtpu_gpdu_plain(teid: int, inner: bytes) -> bytes:
    """0.7.8 — G-PDU LTE (S1-U, TS 29.281) : en-tête de 8 octets, sans
    extension (pas de PDU Session Container en 4G)."""
    return struct.pack('!BBHI', 0x30, 0xFF, len(inner), teid) + inner


def gtpu_gpdu(teid: int, qfi: int, uplink: bool, inner: bytes) -> bytes:
    """G-PDU avec E=1 et un PDU Session Container (type 0x85) :
    DL PDU SESSION INFORMATION (type 0) ou UL (type 1), QFI."""
    container = bytes([0x01, 0x10 if uplink else 0x00, qfi & 0x3F, 0x00])
    optional = struct.pack('!HBB', 0, 0, 0x85)
    body = optional + container + inner
    return struct.pack('!BBHI', 0x34, 0xFF, len(body), teid) + body


def dns_query(txid: int, name: str) -> bytes:
    labels = b''.join(bytes([len(p)]) + p.encode('ascii') for p in name.split('.')) + b'\x00'
    return struct.pack('!HHHHHH', txid, 0x0100, 1, 0, 0, 0) + labels + struct.pack('!HH', 1, 1)


def dns_response(txid: int, name: str, address: str) -> bytes:
    labels = b''.join(bytes([len(p)]) + p.encode('ascii') for p in name.split('.')) + b'\x00'
    question = labels + struct.pack('!HH', 1, 1)
    answer = struct.pack('!HHHIH', 0xC00C, 1, 1, 300, 4) + ipv4_bytes(address)
    return struct.pack('!HHHHHH', txid, 0x8180, 1, 1, 0, 0) + question + answer

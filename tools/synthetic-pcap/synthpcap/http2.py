"""0.8.0 (cœur OIRAN-POLARIS #16 r286) — SBI en HTTP/2 clair (h2c, « prior
knowledge », RFC 9113) sur TCP, pour le banc NAS : poignée de main TCP,
préface, SETTINGS, HEADERS (HPACK, RFC 7541) et DATA.

HPACK : champs littéraux sans indexation, nom littéral, sans Huffman
(RFC 7541 §6.2.2) ; aucune table dynamique, donc aucun état à perdre.
Tout est déterministe : ISN, ports et horodatages viennent de l'appelant.
"""
import struct

from .pcapw import ipv4_bytes

TCP_PORT_SBI = 7777
PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'
FRAME_DATA = 0x0
FRAME_HEADERS = 0x1
FRAME_SETTINGS = 0x4
FLAG_END_STREAM = 0x1
FLAG_END_HEADERS = 0x4
FLAG_ACK = 0x1
TCP_SYN, TCP_ACK, TCP_PSH = 0x02, 0x10, 0x08


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b'\x00'
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def tcp_segment(src: str, dst: str, sport: int, dport: int, seq: int, ack: int, flags: int,
                payload: bytes = b'') -> bytes:
    header = struct.pack('!HHIIBBHHH', sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags,
                         65535, 0, 0)
    pseudo = ipv4_bytes(src) + ipv4_bytes(dst) + struct.pack('!BBH', 0, 6, len(header) + len(payload))
    checksum = _checksum(pseudo + header + payload)
    return header[:16] + struct.pack('!H', checksum) + header[18:] + payload


class TcpFlow:
    """Une connexion TCP client → serveur, numéros de séquence suivis."""

    def __init__(self, client: str, client_port: int, server: str, server_port: int,
                 client_isn: int, server_isn: int):
        self.ends = {True: (client, client_port), False: (server, server_port)}
        self.next_seq = {True: client_isn, False: server_isn}

    def _add(self, writer, ts_us: int, from_client: bool, flags: int, payload: bytes = b''):
        (src, sport), (dst, dport) = self.ends[from_client], self.ends[not from_client]
        seq = self.next_seq[from_client]
        ack = self.next_seq[not from_client] if flags & TCP_ACK else 0
        writer.add_ip(ts_us, src, dst, 6, tcp_segment(src, dst, sport, dport, seq, ack, flags, payload))
        self.next_seq[from_client] = seq + len(payload) + (1 if flags & TCP_SYN else 0)

    def handshake(self, writer, ts_us: int):
        self._add(writer, ts_us, True, TCP_SYN)
        self._add(writer, ts_us + 100, False, TCP_SYN | TCP_ACK)
        self._add(writer, ts_us + 200, True, TCP_ACK)

    def send(self, writer, ts_us: int, from_client: bool, payload: bytes):
        self._add(writer, ts_us, from_client, TCP_PSH | TCP_ACK, payload)


def _hpack_integer(value: int, prefix_bits: int, first: int = 0) -> bytes:
    limit = (1 << prefix_bits) - 1
    if value < limit:
        return bytes([first | value])
    out = [first | limit]
    value -= limit
    while value >= 128:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def hpack_block(headers: list) -> bytes:
    """Champs littéraux sans indexation, nom littéral (0x00), sans Huffman."""
    out = b''
    for name, value in headers:
        name_bytes, value_bytes = name.encode(), value.encode()
        out += b'\x00' + _hpack_integer(len(name_bytes), 7) + name_bytes
        out += _hpack_integer(len(value_bytes), 7) + value_bytes
    return out


def frame(kind: int, flags: int, stream: int, payload: bytes = b'') -> bytes:
    return struct.pack('!I', len(payload))[1:] + bytes([kind, flags]) + struct.pack('!I', stream & 0x7FFFFFFF) + payload


def request(stream: int, method: str, authority: str, path: str, body: bytes) -> bytes:
    headers = [(':method', method), (':scheme', 'http'), (':authority', authority), (':path', path),
               ('content-type', 'application/json')]
    return (frame(FRAME_HEADERS, FLAG_END_HEADERS, stream, hpack_block(headers))
            + frame(FRAME_DATA, FLAG_END_STREAM, stream, body))


def response(stream: int, status: int, body: bytes, location: str = None) -> bytes:
    headers = [(':status', str(status)), ('content-type', 'application/json')]
    if location:
        headers.append(('location', location))
    return (frame(FRAME_HEADERS, FLAG_END_HEADERS, stream, hpack_block(headers))
            + frame(FRAME_DATA, FLAG_END_STREAM, stream, body))


def client_preface() -> bytes:
    return PREFACE + frame(FRAME_SETTINGS, 0, 0)


def server_settings() -> bytes:
    return frame(FRAME_SETTINGS, 0, 0) + frame(FRAME_SETTINGS, FLAG_ACK, 0)


def iter_frames(payload: bytes):
    """Les trames HTTP/2 d'un segment (préface sautée) : (type, drapeaux,
    flux, charge). Lève ValueError sur une trame tronquée."""
    offset = len(PREFACE) if payload.startswith(PREFACE) else 0
    while offset < len(payload):
        if offset + 9 > len(payload):
            raise ValueError('truncated HTTP/2 frame header')
        length = int.from_bytes(payload[offset:offset + 3], 'big')
        kind, flags = payload[offset + 3], payload[offset + 4]
        stream = int.from_bytes(payload[offset + 5:offset + 9], 'big') & 0x7FFFFFFF
        body = payload[offset + 9:offset + 9 + length]
        if len(body) != length:
            raise ValueError('truncated HTTP/2 frame')
        yield kind, flags, stream, body
        offset += 9 + length


def hpack_decode_literal(block: bytes) -> list:
    """Décode les seuls champs que `hpack_block` écrit ; ValueError sinon."""
    headers, offset = [], 0

    def integer(prefix_bits: int):
        nonlocal offset
        limit = (1 << prefix_bits) - 1
        value = block[offset] & limit
        offset += 1
        if value < limit:
            return value
        shift = 0
        while True:
            byte = block[offset]
            offset += 1
            value += (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                return value

    while offset < len(block):
        if block[offset] != 0x00:
            raise ValueError('HPACK representation not written by the generator')
        offset += 1
        fields = []
        for _ in range(2):
            if block[offset] & 0x80:
                raise ValueError('Huffman literal not written by the generator')
            length = integer(7)
            fields.append(block[offset:offset + length].decode())
            offset += length
        headers.append(tuple(fields))
    return headers

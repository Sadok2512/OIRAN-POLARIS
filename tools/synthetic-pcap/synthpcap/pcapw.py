"""Écriture pcap (libpcap classique, DLT_EN10MB) et encapsulation
Ethernet / IPv4 / SCTP / UDP, sans dépendance externe.

Tout est déterministe : aucune horloge, aucun aléa ici ; les horodatages
et les identifiants viennent de l'appelant.
"""
import struct

LINKTYPE_ETHERNET = 1
SCTP_PPID_NGAP = 60
SCTP_PPID_S1AP = 18
# 0.7.16 — X2AP (TS 36.422 §7).
SCTP_PPID_X2AP = 27
# 0.7.19 — XnAP (TS 38.422 ; valeur IANA).
SCTP_PPID_XNAP = 61
UDP_PORT_GTPU = 2152
UDP_PORT_PFCP = 8805
SCTP_PORT_NGAP = 38412


def _crc32c_table():
    poly = 0x82F63B78
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ poly if crc & 1 else crc >> 1
        table.append(crc)
    return table


_CRC32C = _crc32c_table()


def crc32c(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for byte in data:
        crc = _CRC32C[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def _ip_checksum(header: bytes) -> int:
    total = 0
    for i in range(0, len(header), 2):
        total += (header[i] << 8) + header[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ipv4_bytes(address: str) -> bytes:
    return bytes(int(part) for part in address.split('.'))


def mac_for(address: str) -> bytes:
    """MAC locale administrée, dérivée de l'adresse IPv4 (02:00:a.b.c.d)."""
    return b'\x02\x00' + ipv4_bytes(address)


def ipv4_packet(src: str, dst: str, proto: int, payload: bytes, ident: int) -> bytes:
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), ident & 0xFFFF,
                         0x4000, 64, proto, 0, ipv4_bytes(src), ipv4_bytes(dst))
    checksum = _ip_checksum(header)
    header = header[:10] + struct.pack('!H', checksum) + header[12:]
    return header + payload


def ethernet_frame(src_ip: str, dst_ip: str, ip_packet: bytes) -> bytes:
    return mac_for(dst_ip) + mac_for(src_ip) + b'\x08\x00' + ip_packet


def udp_datagram(sport: int, dport: int, payload: bytes) -> bytes:
    # Somme de contrôle UDP à 0 : autorisée en IPv4 (RFC 768).
    return struct.pack('!HHHH', sport, dport, 8 + len(payload), 0) + payload


class SctpAssociation:
    """Une association SCTP (un sens = un TSN propre), chunk DATA seul."""

    def __init__(self, a_ip: str, a_port: int, b_ip: str, b_port: int, vtag: int):
        self.ends = {a_ip: (a_port, 1000), b_ip: (b_port, 50000)}
        self.peer = {a_ip: b_ip, b_ip: a_ip}
        self.vtag = vtag
        self.ssn = {}

    def data_chunk(self, src_ip: str, payload: bytes, stream: int, ppid: int) -> bytes:
        dst_ip = self.peer[src_ip]
        sport, tsn = self.ends[src_ip]
        dport, _ = self.ends[dst_ip]
        self.ends[src_ip] = (sport, tsn + 1)
        key = (src_ip, stream)
        ssn = self.ssn.get(key, 0)
        self.ssn[key] = ssn + 1
        pad = (-len(payload)) % 4
        chunk = struct.pack('!BBHIHHI', 0, 0x03, 16 + len(payload), tsn, stream, ssn, ppid) + payload + b'\x00' * pad
        common = struct.pack('!HHII', sport, dport, self.vtag, 0)
        packet = common + chunk
        checksum = crc32c(packet)
        packet = packet[:8] + struct.pack('<I', checksum) + packet[12:]
        return dst_ip, packet


class PcapWriter:
    """Accumule les trames, puis écrit un pcap trié par horodatage.

    0.7.0 — `keep_order=True` écrit les trames dans l'ordre d'ajout, même si
    leurs horodatages ne sont pas croissants (scénario `5g-timestamps-inverted`,
    écart 1 de CLAUDE1 OIRAN-POLARIS #14 7566312158)."""

    def __init__(self, keep_order: bool = False):
        self.frames = []
        self.ident = 1
        self.keep_order = keep_order

    def add_ip(self, ts_us: int, src: str, dst: str, proto: int, payload: bytes):
        frame = ethernet_frame(src, dst, ipv4_packet(src, dst, proto, payload, self.ident))
        self.ident += 1
        self.frames.append((ts_us, len(self.frames), frame))

    def add_sctp(self, ts_us: int, assoc: SctpAssociation, src: str, payload: bytes, stream: int, ppid: int):
        dst, packet = assoc.data_chunk(src, payload, stream, ppid)
        self.add_ip(ts_us, src, dst, 132, packet)

    def add_raw_ip(self, ts_us: int, ip_packet: bytes):
        """0.7.4 — un paquet IPv4 déjà construit (trafic N6, IP nue)."""
        src = '.'.join(str(b) for b in ip_packet[12:16])
        dst = '.'.join(str(b) for b in ip_packet[16:20])
        self.frames.append((ts_us, len(self.frames), ethernet_frame(src, dst, ip_packet)))

    def add_udp(self, ts_us: int, src: str, sport: int, dst: str, dport: int, payload: bytes):
        self.add_ip(ts_us, src, dst, 17, udp_datagram(sport, dport, payload))

    def to_bytes(self) -> bytes:
        out = [struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET)]
        for ts_us, _order, frame in (self.frames if self.keep_order else sorted(self.frames)):
            out.append(struct.pack('<IIII', ts_us // 1_000_000, ts_us % 1_000_000, len(frame), len(frame)))
            out.append(frame)
        return b''.join(out)

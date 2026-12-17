#!/usr/bin/env python3
"""0.4.4 (Analyzer 2.67.67a) — battements NRF `UpdateNFInstance` en HTTP/2 clair.

Écrit un pcap Ethernet/IPv4/TCP. Adresses de documentation seulement
(RFC 5737, 192.0.2.0/24). Aucun identifiant d'abonné.

    python3 -I generate.py SBI.pcap            # fixture de la garde
    python3 -I generate.py out.pcap NF BEATS [START]   # banc : NF fonctions, BEATS battements
                                                       # chacune, horloge décalée de START s

Fixture : trois NF vers le NRF (192.0.2.10:7777), chacune avec un
RegisterNFInstance (PUT) puis 20 battements PATCH :
  * NF 192.0.2.11 : le 5e battement reçoit 500 (statut changé) ;
  * NF 192.0.2.12 : le 9e battement passe nfStatus à SUSPENDED (corps changé) ;
  * NF 192.0.2.13 : 20 battements identiques sur deux connexions TCP.
"""
import struct
import sys
import uuid

NRF = "192.0.2.10"
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def hpack_int(value, prefix_bits, first=0):
    limit = (1 << prefix_bits) - 1
    if value < limit:
        return bytes([first | value])
    out = [first | limit]
    value -= limit
    while value >= 128:
        out.append((value % 128) + 128)
        value //= 128
    out.append(value)
    return bytes(out)


def hpack_block(headers):
    block = b""
    for name, value in headers:
        name, value = name.encode(), value.encode()
        block += b"\x00" + hpack_int(len(name), 7) + name + hpack_int(len(value), 7) + value
    return block


def frame(kind, flags, stream, payload):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + payload


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ip(text):
    return bytes(int(part) for part in text.split("."))


class Pcap:
    def __init__(self, path, start=0):
        self.file = open(path, "wb")
        self.file.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        self.clock = (1_797_000_000 + start) * 1_000_000

    def packet(self, source, destination, sport, dport, seq, ack, flags, payload=b""):
        tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
        pseudo = ip(source) + ip(destination) + struct.pack(">BBH", 0, 6, len(tcp))
        tcp = tcp[:16] + struct.pack(">H", checksum(pseudo + tcp)) + tcp[18:]
        header = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0x4000, 64, 6, 0, ip(source), ip(destination))
        header = header[:10] + struct.pack(">H", checksum(header)) + header[12:]
        ethernet = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
        data = ethernet + header + tcp
        self.clock += 1000
        self.file.write(struct.pack("<IIII", self.clock // 1_000_000, self.clock % 1_000_000, len(data), len(data)) + data)


class Connection:
    def __init__(self, pcap, client, port):
        self.pcap, self.client, self.port = pcap, client, port
        self.client_seq, self.server_seq, self.stream = 1000, 5000, 1
        pcap.packet(client, NRF, port, 7777, self.client_seq - 1, 0, 0x02)
        pcap.packet(NRF, client, 7777, port, self.server_seq - 1, self.client_seq, 0x12)
        pcap.packet(client, NRF, port, 7777, self.client_seq, self.server_seq, 0x10)
        self.send(PREFACE + frame(4, 0, 0, b""))
        self.answer(frame(4, 0, 0, b"") + frame(4, 1, 0, b""))

    def send(self, payload):
        self.pcap.packet(self.client, NRF, self.port, 7777, self.client_seq, self.server_seq, 0x18, payload)
        self.client_seq += len(payload)

    def answer(self, payload):
        self.pcap.packet(NRF, self.client, 7777, self.port, self.server_seq, self.client_seq, 0x18, payload)
        self.server_seq += len(payload)

    def exchange(self, method, path, body, status):
        stream = self.stream
        self.stream += 2
        headers = [(":method", method), (":scheme", "http"), (":authority", "nrf.fixture"), (":path", path),
                   ("content-type", "application/json-patch+json" if method == "PATCH" else "application/json")]
        self.send(frame(1, 0x04, stream, hpack_block(headers)) + frame(0, 0x01, stream, body))
        self.answer(frame(1, 0x05, stream, hpack_block([(":status", str(status))])))


def patch(status="REGISTERED"):
    return ('[{"op":"replace","path":"/nfStatus","value":"%s"}]' % status).encode()


def instance(index):
    return str(uuid.UUID(int=0x2667A000 + index))


def fixture(path):
    pcap = Pcap(path)
    for index, client in enumerate(["192.0.2.11", "192.0.2.12", "192.0.2.13"]):
        nf = f"/nnrf-nfm/v1/nf-instances/{instance(index)}"
        connection = Connection(pcap, client, 40000 + index)
        connection.exchange("PUT", nf, b'{"nfStatus":"REGISTERED"}', 201)
        for beat in range(1, 21):
            if index == 2 and beat == 11:
                connection = Connection(pcap, client, 41000 + index)
            status = 500 if index == 0 and beat == 5 else 204
            body = patch("SUSPENDED") if index == 1 and beat == 9 else patch()
            connection.exchange("PATCH", nf, body, status)


def bench(path, functions, beats, start=0):
    pcap = Pcap(path, start)
    connections = [Connection(pcap, f"192.0.2.{20 + index}", 42000 + index) for index in range(functions)]
    for beat in range(beats):
        for index, connection in enumerate(connections):
            connection.exchange("PATCH", f"/nnrf-nfm/v1/nf-instances/{instance(100 + index)}", patch(), 204)


if __name__ == "__main__":
    if len(sys.argv) == 2:
        fixture(sys.argv[1])
    else:
        bench(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]) if len(sys.argv) > 4 else 0)

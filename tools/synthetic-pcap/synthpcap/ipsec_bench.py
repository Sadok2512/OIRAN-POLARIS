"""0.9.0 — `ipsec-esp-bench` : la preuve du déchiffrement ESP sur banc
(cœur OIRAN-POLARIS #17 r294 §4, lot B de l'Analyzer 2.68.0).

Le banc NAS de la 0.8.0 (`5g-nas-ciphered-bench`), dont le N2 passe sous ESP
en mode tunnel (RFC 4303), une SA par sens :
* `N2-esp-gcm.pcap` : le NG Setup et les UE de la première moitié (indices
  0 à `ues // 2 - 1`), AES-GCM-128 vers l'AMF et AES-GCM-256 vers le gNB
  (RFC 4106, ICV de 16 octets) ;
* `N2-esp-cbc.pcap` : les UE de la seconde moitié, AES-CBC-128 avec
  HMAC-SHA1-96 vers l'AMF et HMAC-SHA-256-128 vers le gNB (RFC 3602, 2404,
  4868) ;
* 0.9.1 : une attache n'est jamais coupée entre les deux fichiers (l'e2e de
  l'Analyzer perd le pseudonyme d'une attache coupée par un segment, écart
  `E2E_PSEUDONYM_LOST_ACROSS_N2_SEGMENTS`) ;
* dans chacun : deux paquets dont l'ICV est faux (un par sens, contenu
  intègre, numéro de séquence neuf : s'ils étaient décodés, un message NGAP
  de plus apparaîtrait), un paquet d'un SPI sans SA ; dans le premier, deux
  messages IKE (UDP 500) ; dans le second, un rejeu exact d'un paquet ;
* `N3-esp.pcap` : le GTP-U du N3 sous ESP (AES-GCM-128), pour la sonde
  ADDITIONAL, où aucune SA n'est admise : tout y reste sans SA ;
* `SBI-1.pcap`, `SBI-2.pcap` : le SBI en clair, coupé au même instant que le
  N2 (0.9.1), comme au lab où les plans de la node CONTROL tournent
  ensemble : l'Analyzer ne déchiffre pas le NAS d'un N2 qui tombe dans un
  segment ultérieur à celui du SBI qui porte sa clé (écart antérieur
  `NAS_NO_AUTH_SEEN_WHEN_N2_AND_SBI_SEGMENTS_MISALIGNED`) ;
* `N3.pcap`, `N4.pcap`, `N6.pcap` : inchangés, en clair, pour l'e2e CONTROL →
  SESSION → ADDITIONAL.

Clés : uniquement des vecteurs publics (`SAS`), jamais une clé du lab :
* AES-GCM-128 : clé et sel du cas 3 de [GCM] (annexe B, à laquelle renvoie
  le §9 de la RFC 4106) ; AES-GCM-256 : clé et sel du 3e paquet de
  draft-mcgrew-gcm-test-01 ; N3 : clé et sel de son 1er paquet (une clé non
  nulle, que l'Analyzer peut chercher sur son disque) ;
* AES-CBC-128 : clés des cas 1 et 2 de la RFC 3602 §4 ;
* HMAC-SHA1-96 : clé du cas 1 de la RFC 2202 (à laquelle renvoie la RFC
  2404) ; HMAC-SHA-256-128 : clé du cas AUTH256-1 de la RFC 4868 §2.7.2.1.
Les IV sont dérivés du numéro de séquence : le pcap est déterministe.
"""
import hashlib
import hmac
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .fiction import AMF_IP, GNB_IPS, GNB_N3_IPS, UPF_N3_IP
from .nas_bench import nas_ciphered_bench
from .pcapw import PcapWriter, ethernet_frame, ipv4_packet, udp_datagram
from .scenarios import BASE_EPOCH_US, UE_SPACING_MS

IPSEC = 'bench: ESP tunnel (RFC 4303), AES-GCM-128/256 (RFC 4106), AES-CBC-128 + HMAC-SHA1-96 / HMAC-SHA-256-128 (RFC 3602, 2404, 4868); public test vectors only'
NO_SA_SPI = 0x0000DEAD
NEXT_HEADER_IPV4 = 4
UDP_PORT_IKE = 500

# Les SA du banc, telles que l'opérateur les remet à l'Analyzer (memfd).
SAS = [
    {'spi': 0x00001001, 'dst': AMF_IP, 'mode': 'tunnel', 'enc': 'aes-gcm-128',
     'enc_key': 'feffe9928665731c6d6a8f9467308308' 'cafebabe', 'source': '[GCM] test case 3, RFC 4106 section 9'},
    {'spi': 0x00001002, 'dst': GNB_IPS[0], 'mode': 'tunnel', 'enc': 'aes-gcm-256',
     'enc_key': 'abbccddef00112233445566778899aab' * 2 + '11223344', 'source': 'draft-mcgrew-gcm-test-01 packet 3'},
    {'spi': 0x00001003, 'dst': AMF_IP, 'mode': 'tunnel', 'enc': 'aes-cbc-128', 'enc_key': '06a9214036b8a15b512e03d534120006',
     'auth': 'hmac-sha1-96', 'auth_key': '0b' * 20, 'source': 'RFC 3602 case 1, RFC 2202 case 1'},
    {'spi': 0x00001004, 'dst': GNB_IPS[0], 'mode': 'tunnel', 'enc': 'aes-cbc-128', 'enc_key': 'c286696d887c9aa0611bbb3e2025a45a',
     'auth': 'hmac-sha256-128', 'auth_key': '0b' * 32, 'source': 'RFC 3602 case 2, RFC 4868 AUTH256-1'},
    {'spi': 0x00001005, 'dst': UPF_N3_IP, 'mode': 'tunnel', 'enc': 'aes-gcm-128',
     'enc_key': '4c80cdefbb5d10da906ac73c3613a634' '2e443b68', 'source': 'draft-mcgrew-gcm-test-01 packet 1'},
    {'spi': 0x00001006, 'dst': GNB_N3_IPS[0], 'mode': 'tunnel', 'enc': 'aes-gcm-128',
     'enc_key': '4c80cdefbb5d10da906ac73c3613a634' '2e443b68', 'source': 'draft-mcgrew-gcm-test-01 packet 1'},
]


def sa_by_spi(spi: int):
    return next((sa for sa in SAS if sa['spi'] == spi), None)


def sa_line(sa: dict) -> str:
    """La ligne de la SA au format que lit l'Analyzer (`ipsec-esp`)."""
    fields = [f'spi=0x{sa["spi"]:08x}', f'dst={sa["dst"]}', f'mode={sa["mode"]}', f'enc={sa["enc"]}',
              f'enc_key={sa["enc_key"]}']
    if 'auth' in sa:
        fields += [f'auth={sa["auth"]}', f'auth_key={sa["auth_key"]}']
    return ' '.join(fields)


def _trailer(inner: bytes, next_header: int, block: int) -> bytes:
    pad = (block - (len(inner) + 2) % block) % block
    return inner + bytes(range(1, pad + 1)) + bytes([pad, next_header])


def _icv(sa: dict, covered: bytes) -> bytes:
    digest, size = (hashlib.sha1, 12) if sa['auth'] == 'hmac-sha1-96' else (hashlib.sha256, 16)
    return hmac.new(bytes.fromhex(sa['auth_key']), covered, digest).digest()[:size]


def seal(sa: dict, seq: int, inner: bytes, next_header: int = NEXT_HEADER_IPV4) -> bytes:
    """Le paquet ESP (du SPI à l'ICV) d'un paquet intérieur."""
    header = struct.pack('!II', sa['spi'], seq)
    key = bytes.fromhex(sa['enc_key'])
    if sa['enc'].startswith('aes-gcm'):
        aes, salt = key[:-4], key[-4:]
        iv = struct.pack('!Q', seq)
        return header + iv + AESGCM(aes).encrypt(salt + iv, _trailer(inner, next_header, 4), header)
    iv = hashlib.sha256(header).digest()[:16]
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    body = header + iv + encryptor.update(_trailer(inner, next_header, 16)) + encryptor.finalize()
    return body + _icv(sa, body)


def open_esp(sa: dict, esp: bytes, verify: bool = True):
    """(paquet intérieur, ICV juste) ; le contrôle du générateur s'en sert."""
    header = esp[:8]
    key = bytes.fromhex(sa['enc_key'])
    if sa['enc'].startswith('aes-gcm'):
        aes, salt = key[:-4], key[-4:]
        iv, body = esp[8:16], esp[16:]
        try:
            plain, good = AESGCM(aes).decrypt(salt + iv, body, header), True
        except Exception:
            if verify:
                return None, False
            # Contenu d'un ICV faux du banc : chiffrement CTR sans l'étiquette.
            counter = salt + iv + b'\x00\x00\x00\x02'
            decryptor = Cipher(algorithms.AES(aes), modes.CTR(counter)).decryptor()
            plain, good = decryptor.update(body[:-16]) + decryptor.finalize(), False
    else:
        size = 12 if sa['auth'] == 'hmac-sha1-96' else 16
        covered, icv = esp[:-size], esp[-size:]
        good = hmac.compare_digest(_icv(sa, covered), icv)
        if verify and not good:
            return None, False
        decryptor = Cipher(algorithms.AES(key), modes.CBC(esp[8:24])).decryptor()
        plain = decryptor.update(covered[24:]) + decryptor.finalize()
    pad, next_header = plain[-2], plain[-1]
    return (plain[:-2 - pad], next_header), good


class _EspWriter:
    """Un pcap d'ESP : chaque paquet IPv4 en clair devient un paquet ESP entre
    les mêmes adresses (mode tunnel), sous la SA de sa destination."""

    def __init__(self, sas_by_dst: dict):
        self.writer = PcapWriter()
        self.sas_by_dst = sas_by_dst
        self.seq = {}
        self.ident = 1
        self.esp = 0
        self.last = {}

    def _add(self, ts_us: int, src: str, dst: str, esp: bytes):
        self.writer.frames.append((ts_us, len(self.writer.frames),
                                   ethernet_frame(src, dst, ipv4_packet(src, dst, 50, esp, self.ident))))
        self.ident += 1
        self.esp += 1

    def protect(self, ts_us: int, frame: bytes):
        ip = frame[14:]
        src, dst = '.'.join(map(str, ip[12:16])), '.'.join(map(str, ip[16:20]))
        sa = self.sas_by_dst[dst]
        self.seq[sa['spi']] = self.seq.get(sa['spi'], 0) + 1
        esp = seal(sa, self.seq[sa['spi']], ip)
        self.last[dst] = (src, ip)
        self._add(ts_us, src, dst, esp)
        return esp

    def bad_icv(self, ts_us: int, dst: str):
        """Le dernier paquet vers `dst`, rescellé sous un numéro neuf, ICV faux."""
        src, ip = self.last[dst]
        sa = self.sas_by_dst[dst]
        self.seq[sa['spi']] += 1
        esp = bytearray(seal(sa, self.seq[sa['spi']], ip))
        esp[-1] ^= 0x01
        self._add(ts_us, src, dst, bytes(esp))

    def no_sa(self, ts_us: int, src: str, dst: str, index: int):
        filler = hashlib.sha256(b'synthpcap ipsec no-sa %d' % index).digest() * 2
        self._add(ts_us, src, dst, struct.pack('!II', NO_SA_SPI, index) + filler)

    def replay(self, ts_us: int, src: str, dst: str, esp: bytes):
        self._add(ts_us, src, dst, esp)

    def ike(self, ts_us: int, src: str, dst: str, initiator: bool):
        """Un en-tête IKEv2 IKE_SA_INIT seul (RFC 7296 §3.1), sans charge."""
        spi_i, spi_r = 0x5359_4E54_4845_5449, (0 if initiator else 0x4B45_5932_4D41_4E59)
        flags = 0x08 if initiator else 0x20
        header = struct.pack('!QQBBBBII', spi_i, spi_r, 0, 0x20, 34, flags, 0, 28)
        self.writer.frames.append((ts_us, len(self.writer.frames),
                                   ethernet_frame(src, dst, ipv4_packet(src, dst, 17, udp_datagram(
                                       UDP_PORT_IKE, UDP_PORT_IKE, header), self.ident))))
        self.ident += 1


def ipsec_esp_bench(seed: int, ues: int) -> tuple:
    trace, expected = nas_ciphered_bench(seed, ues)
    n2 = sorted(trace.writers.pop('N2').frames)
    # 0.9.1 — coupure entre deux UE : l'attache de l'UE `ues // 2` commence à
    # 100 + i × UE_SPACING_MS (`nas_ciphered_bench`).
    boundary_us = BASE_EPOCH_US + (100 + (ues // 2) * UE_SPACING_MS) * 1000
    half = sum(1 for ts_us, _, _ in n2 if ts_us < boundary_us)
    by_spi = {sa['spi']: sa for sa in SAS}
    gcm = _EspWriter({AMF_IP: by_spi[0x1001], GNB_IPS[0]: by_spi[0x1002]})
    cbc = _EspWriter({AMF_IP: by_spi[0x1003], GNB_IPS[0]: by_spi[0x1004]})
    gnb, amf = GNB_IPS[0], AMF_IP
    first_us = n2[0][0]
    gcm.ike(first_us - 2_000, gnb, amf, True)
    gcm.ike(first_us - 1_000, amf, gnb, False)
    for ts_us, _order, frame in n2[:half]:
        gcm.protect(ts_us, frame)
    replayed = None
    for ts_us, _order, frame in n2[half:]:
        esp = cbc.protect(ts_us, frame)
        replayed = replayed or (ts_us, esp)
    for writer, frames in ((gcm, n2[:half]), (cbc, n2[half:])):
        end_us = frames[-1][0]
        writer.bad_icv(end_us + 1_000, amf)
        writer.bad_icv(end_us + 2_000, gnb)
        writer.no_sa(end_us + 3_000, gnb, amf, 1 if writer is gcm else 2)
    # Le rejeu : le premier paquet du second segment, à l'identique.
    first_cbc = n2[half][2][14:]
    cbc.replay(n2[-1][0] + 4_000, '.'.join(map(str, first_cbc[12:16])), '.'.join(map(str, first_cbc[16:20])),
               replayed[1])
    n3 = _EspWriter({UPF_N3_IP: by_spi[0x1005], GNB_N3_IPS[0]: by_spi[0x1006]})
    for ts_us, _order, frame in sorted(trace.writers['N3'].frames):
        n3.protect(ts_us, frame)
    # 0.9.1 — le SBI coupé au même instant que le N2.
    sbi = sorted(trace.writers.pop('SBI').frames)
    for name, frames in (('SBI-1', [f for f in sbi if f[0] < boundary_us]), ('SBI-2', [f for f in sbi if f[0] >= boundary_us])):
        writer = PcapWriter()
        writer.frames = [(ts_us, index, frame) for index, (ts_us, _order, frame) in enumerate(frames)]
        trace.writers[name] = writer
    trace.writers['N2-esp-gcm'] = gcm.writer
    trace.writers['N2-esp-cbc'] = cbc.writer
    trace.writers['N3-esp'] = n3.writer
    trace.plane_of = {'N2-esp-gcm': 'N2', 'N2-esp-cbc': 'N2', 'N3-esp': 'N3', 'SBI-1': 'SBI', 'SBI-2': 'SBI'}
    trace.ipsec = IPSEC
    expected['ipsec'] = {
        # Ce que la node CONTROL doit compter (N2-esp-gcm puis N2-esp-cbc).
        'control': {'esp_seen': gcm.esp + cbc.esp, 'esp_decrypted': len(n2), 'esp_auth_failed': 4,
                    'esp_no_sa': 2, 'esp_replay_dropped': 1, 'esp_malformed': 0, 'ike_seen': 2},
        # La sonde ADDITIONAL n'a aucune SA : tout son ESP reste sans SA.
        'additional': {'esp_seen': n3.esp, 'esp_decrypted': 0, 'esp_auth_failed': 0, 'esp_no_sa': n3.esp,
                       'esp_replay_dropped': 0, 'esp_malformed': 0, 'ike_seen': 0},
        'files': {'N2-esp-gcm.pcap': 'N2', 'N2-esp-cbc.pcap': 'N2', 'N3-esp.pcap': 'N3', 'SBI-1.pcap': 'SBI',
                  'SBI-2.pcap': 'SBI'},
        # 0.9.1 — l'ordre des segments de chaque plan de la node CONTROL.
        'segments': {'N2': ['N2-esp-gcm.pcap', 'N2-esp-cbc.pcap'], 'SBI': ['SBI-1.pcap', 'SBI-2.pcap']},
        'no_sa_spi': NO_SA_SPI,
        'sas': [dict(sa, line=sa_line(sa)) for sa in SAS],
    }
    return trace, expected

"""Gardes du générateur (unittest, bibliothèque standard + pycrate).

    python3 -m unittest discover -s tests -v      (depuis tools/synthetic-pcap)

- reproductibilité : même graine ⇒ même SHA-256, graine différente ⇒ autre SHA ;
- contrôle : chaque pcap généré passe `check_pcap` ;
- mutations : une IPv4 hors RFC 5737 (y compris derrière un PDU Session
  Container GTP-U), un SUCI hors 001/01, un IMEI, un NAS protégé, un
  protocole non couvert, un G-PDU IPv6, une NGAP indécodable ⇒ `check_pcap`
  échoue avec un motif listé ;
- NAS : chaque message encodé à la main est relu à l'identique par pycrate ;
- oracle indépendant : si `tshark` est présent, les comptes de messages NGAP
  et NAS décodés par tshark égalent le manifeste, sans paquet malformé.
"""
import collections
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import generate  # noqa: E402
from synthpcap import check, nas5g as N, ngap as G  # noqa: E402
from synthpcap.check import iter_frames  # noqa: E402
from synthpcap.pcapw import PcapWriter, SctpAssociation  # noqa: E402
from synthpcap.scenarios import SCENARIOS  # noqa: E402

UES = 4


def _generated(scenario_id, seed=7):
    pcap, doc = generate.generate(scenario_id, seed, UES)
    return pcap, doc


def _single_ngap_pcap(pdu: bytes, src='192.0.2.21', dst='192.0.2.10') -> bytes:
    writer = PcapWriter()
    writer.add_sctp(0, SctpAssociation(src, 38412, dst, 38412, 1), src, pdu, 1, 60)
    return writer.to_bytes()


def _replace_frame_ip(pcap: bytes, frame_no: int, new_src: bytes) -> bytes:
    """Remplace l'adresse IPv4 source de la trame `frame_no` (1-based)."""
    off = 24
    for index, frame in iter_frames(pcap):
        if index == frame_no:
            start = off + 16 + 14 + 12
            return pcap[:start] + new_src + pcap[start + 4:]
        off += 16 + len(frame)
    raise AssertionError('frame not found')


class Reproducibility(unittest.TestCase):
    def test_same_seed_same_sha256(self):
        for scenario_id in SCENARIOS:
            a, _ = _generated(scenario_id)
            b, _ = _generated(scenario_id)
            self.assertEqual(hashlib.sha256(a).hexdigest(), hashlib.sha256(b).hexdigest(), scenario_id)

    def test_other_seed_other_sha256(self):
        for scenario_id in SCENARIOS:
            a, _ = _generated(scenario_id, seed=7)
            b, _ = _generated(scenario_id, seed=8)
            self.assertNotEqual(hashlib.sha256(a).hexdigest(), hashlib.sha256(b).hexdigest(), scenario_id)

    def test_manifest_sha256_and_packet_count_match_file(self):
        for scenario_id in SCENARIOS:
            pcap, doc = _generated(scenario_id)
            entry = doc['files'][0]
            self.assertEqual(entry['sha256'], hashlib.sha256(pcap).hexdigest())
            self.assertEqual(entry['packet_count'], sum(1 for _ in iter_frames(pcap)))
            self.assertIs(doc['synthetic'], True)
            self.assertEqual(sum(doc['expected']['ngap_messages'].values()), entry['packet_count'])


class Checker(unittest.TestCase):
    def test_generated_pcaps_pass(self):
        for scenario_id in SCENARIOS:
            pcap, _ = _generated(scenario_id)
            self.assertEqual(check.check_pcap(pcap), [], scenario_id)

    def test_outer_ip_outside_rfc5737_fails(self):
        pcap, _ = _generated('5g-service-request')
        mutated = _replace_frame_ip(pcap, 3, bytes([240, 0, 0, 1]))
        errors = check.check_pcap(mutated)
        self.assertTrue(any('outside RFC 5737' in e for e in errors), errors)

    def test_ngap_transport_address_outside_rfc5737_fails(self):
        pdu = G.pdu_session_resource_setup_response(1, 1, 1, '240.0.0.1', 0x100)
        errors = check.check_pcap(_single_ngap_pcap(pdu))
        self.assertTrue(any('NGAP transport address' in e for e in errors), errors)

    def test_ue_address_outside_rfc5737_fails(self):
        sm = N.pdu_session_establishment_accept(1, 1, '240.0.0.1', 1, 'internet')
        pdu = G.downlink_nas_transport(1, 1, N.dl_nas_transport(sm, 1))
        errors = check.check_pcap(_single_ngap_pcap(pdu))
        self.assertTrue(any('UE address' in e for e in errors), errors)

    def test_suci_outside_test_plmn_fails(self):
        nas = bytearray(N.registration_request('001010000000001'))
        nas[7:10] = b'\x09\xf9\x99'  # PLMN 999/99 au lieu de 001/01
        pdu = G.initial_ue_message(1, bytes(nas), 0x10, 'mo-Signalling')
        errors = check.check_pcap(_single_ngap_pcap(pdu))
        self.assertTrue(any('SUCI outside test PLMN' in e for e in errors), errors)

    def test_imei_identity_fails(self):
        imei = bytes([0x03]) + b'\x00' * 7  # type 3 = IMEI (valeur nulle)
        nas = bytes([0x7E, 0x00, 0x41, 0x79]) + struct.pack('!H', len(imei)) + imei
        pdu = G.initial_ue_message(1, nas, 0x10, 'mo-Signalling')
        errors = check.check_pcap(_single_ngap_pcap(pdu))
        self.assertTrue(any('IMEI' in e for e in errors), errors)

    def test_protected_nas_fails(self):
        nas = bytearray(N.registration_complete())
        nas[1] = 0x02
        pdu = G.uplink_nas_transport(1, 1, bytes(nas), 0x10)
        errors = check.check_pcap(_single_ngap_pcap(pdu))
        self.assertTrue(any('protected NAS' in e for e in errors), errors)

    def test_uncovered_protocol_fails(self):
        writer = PcapWriter()
        writer.add_udp(0, '192.0.2.1', 5060, '192.0.2.2', 5060, b'OPTIONS sip:x SIP/2.0\r\n\r\n')
        errors = check.check_pcap(writer.to_bytes())
        self.assertTrue(any('not covered' in e for e in errors), errors)

    def _gtpu_pcap(self, gtpu: bytes) -> bytes:
        writer = PcapWriter()
        writer.add_udp(0, '198.51.100.21', 2152, '198.51.100.30', 2152, gtpu)
        return writer.to_bytes()

    @staticmethod
    def _inner_ipv4(src: bytes, dst: bytes) -> bytes:
        return bytes([0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0]) + src + dst

    def test_gtpu_with_pdu_session_container_is_checked(self):
        # E=1 : 4 octets optionnels (next ext = 0x85, PDU Session Container),
        # extension de 4 octets (QFI 1), fin de chaîne.
        bad_inner = self._inner_ipv4(bytes([203, 0, 113, 1]), bytes([240, 0, 0, 1]))
        ext = bytes([0x01, 0x10, 0x01, 0x00])
        gtpu = bytes([0x34, 0xFF]) + struct.pack('!HI', 4 + len(ext) + len(bad_inner), 1) \
            + b'\x00\x00\x00\x85' + ext + bad_inner
        errors = check.check_pcap(self._gtpu_pcap(gtpu))
        self.assertTrue(any('inner IPv4 outside RFC 5737' in e for e in errors), errors)
        good_inner = self._inner_ipv4(bytes([203, 0, 113, 1]), bytes([203, 0, 113, 200]))
        gtpu_ok = bytes([0x34, 0xFF]) + struct.pack('!HI', 4 + len(ext) + len(good_inner), 1) \
            + b'\x00\x00\x00\x85' + ext + good_inner
        self.assertEqual(check.check_pcap(self._gtpu_pcap(gtpu_ok)), [])

    def test_gtpu_inner_ipv6_fails(self):
        inner = bytes([0x60]) + b'\x00' * 39
        gtpu = bytes([0x30, 0xFF]) + struct.pack('!HI', len(inner), 1) + inner
        errors = check.check_pcap(self._gtpu_pcap(gtpu))
        self.assertTrue(any('not IPv4' in e for e in errors), errors)

    def test_undecodable_ngap_is_a_listed_error(self):
        errors = check.check_pcap(_single_ngap_pcap(b'\xff\xff\xff'))
        self.assertTrue(any('NGAP undecodable' in e for e in errors), errors)

    def test_cli_check_exit_code(self):
        tmp = tempfile.mkdtemp()
        try:
            pcap, _ = _generated('5g-handover-n2')
            good, bad = os.path.join(tmp, 'good.pcap'), os.path.join(tmp, 'bad.pcap')
            with open(good, 'wb') as handle:
                handle.write(pcap)
            with open(bad, 'wb') as handle:
                handle.write(_replace_frame_ip(pcap, 1, bytes([240, 0, 0, 1])))
            self.assertEqual(generate.main(['--check', good]), 0)
            self.assertEqual(generate.main(['--check', bad]), 2)
        finally:
            shutil.rmtree(tmp)


class NasEncoding(unittest.TestCase):
    def test_pycrate_reparses_every_nas_message_identically(self):
        from pycrate_mobile.NAS5G import parse_NAS5G
        messages = [
            N.registration_request('001010000000001'),
            N.registration_accept(2, 1, 0, 0x01020304),
            N.registration_complete(),
            N.service_request(1, 0, 0x01020304),
            N.service_accept(),
            N.pdu_session_establishment_request(1, 1),
            N.pdu_session_establishment_accept(1, 1, '203.0.113.1', 1, 'internet'),
            N.ul_nas_transport(N.pdu_session_establishment_request(1, 1), 1, 1, 'internet'),
            N.dl_nas_transport(N.pdu_session_establishment_accept(1, 1, '203.0.113.1', 1, 'internet'), 1),
        ]
        for raw in messages:
            msg, err = parse_NAS5G(raw)
            self.assertEqual(err, 0, raw.hex())
            self.assertEqual(msg.to_bytes(), raw, raw.hex())


NAS_MM_NAMES = {0x41: 'Registration Request', 0x42: 'Registration Accept', 0x43: 'Registration Complete',
                0x4C: 'Service Request', 0x4E: 'Service Accept', 0x67: 'UL NAS Transport',
                0x68: 'DL NAS Transport'}
NAS_SM_NAMES = {0xC1: 'PDU Session Establishment Request', 0xC2: 'PDU Session Establishment Accept'}


def _radio_network_causes():
    from pycrate_asn1dir import NGAP
    return list(NGAP.NGAP_IEs.CauseRadioNetwork._cont.keys())


RADIO_NETWORK_CAUSES = _radio_network_causes()


@unittest.skipIf(shutil.which('tshark') is None, 'tshark absent : oracle indépendant non exécuté')
class TsharkOracle(unittest.TestCase):
    def _fields(self, path, *fields, display_filter=None):
        cmd = ['tshark', '-r', path, '-T', 'fields']
        for field in fields:
            cmd += ['-e', field]
        if display_filter:
            cmd += ['-Y', display_filter]
        out = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
        return [line.split('\t') for line in out.splitlines()]

    def test_tshark_counts_equal_manifest(self):
        tmp = tempfile.mkdtemp()
        try:
            for scenario_id in SCENARIOS:
                pcap, doc = _generated(scenario_id)
                path = os.path.join(tmp, f'{scenario_id}.pcap')
                with open(path, 'wb') as handle:
                    handle.write(pcap)
                bad = self._fields(path, 'frame.number', display_filter='_ws.malformed || _ws.expert.severity >= error')
                self.assertEqual(bad, [], scenario_id)
                ngap = collections.Counter(row[0].split(',')[0] for row in self._fields(path, '_ws.col.Info'))
                self.assertEqual(dict(ngap), doc['expected']['ngap_messages'], scenario_id)
                nas = collections.Counter()
                for mm, sm in self._fields(path, 'nas_5gs.mm.message_type', 'nas_5gs.sm.message_type'):
                    for value in filter(None, mm.split(',')):
                        nas[NAS_MM_NAMES[int(value, 16)]] += 1
                    for value in filter(None, sm.split(',')):
                        nas[NAS_SM_NAMES[int(value, 16)]] += 1
                self.assertEqual(dict(nas), doc['expected']['nas_messages'], scenario_id)
                causes = collections.Counter()
                for (value,) in self._fields(path, 'ngap.radioNetwork'):
                    for index in filter(None, value.split(',')):
                        causes[RADIO_NETWORK_CAUSES[int(index)]] += 1
                expected = {c['value']: c['count'] for c in doc['expected']['causes']
                            if c['domain'] == 'NGAP' and c['kind'] == 'radioNetwork'}
                self.assertEqual(dict(causes), expected, scenario_id)
        finally:
            shutil.rmtree(tmp)


if __name__ == '__main__':
    unittest.main()

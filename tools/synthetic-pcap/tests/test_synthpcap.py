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
  et NAS, les causes NGAP radioNetwork et les volumes N6 (paquets et octets
  IP internes, par catégorie et par sens) décodés par tshark égalent le
  manifeste, sans paquet malformé.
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
    """(interface -> octets du pcap, manifeste)."""
    files, doc = generate.generate(scenario_id, seed, UES)
    return {interface: pcap for interface, (_, pcap) in files.items()}, doc


def _n2(scenario_id, seed=7) -> bytes:
    return _generated(scenario_id, seed)[0]['N2']


def _digests(pcaps: dict) -> dict:
    return {interface: hashlib.sha256(pcap).hexdigest() for interface, pcap in pcaps.items()}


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
            self.assertEqual(_digests(a), _digests(b), scenario_id)

    def test_other_seed_other_sha256(self):
        for scenario_id in SCENARIOS:
            a, _ = _generated(scenario_id, seed=7)
            b, _ = _generated(scenario_id, seed=8)
            for interface in a:
                self.assertNotEqual(_digests(a)[interface], _digests(b)[interface], (scenario_id, interface))

    def test_manifest_sha256_and_packet_count_match_file(self):
        for scenario_id in SCENARIOS:
            pcaps, doc = _generated(scenario_id)
            self.assertEqual(sorted(entry['interfaces'][0] for entry in doc['files']), sorted(pcaps))
            for entry in doc['files']:
                interface = entry['interfaces'][0]
                self.assertEqual(entry['path'], f'{interface}.pcap')
                self.assertEqual(entry['sha256'], hashlib.sha256(pcaps[interface]).hexdigest())
                self.assertEqual(entry['packet_count'], sum(1 for _ in iter_frames(pcaps[interface])))
            self.assertIs(doc['synthetic'], True)
            counts = {entry['interfaces'][0]: entry['packet_count'] for entry in doc['files']}
            expected = doc['expected']
            self.assertEqual(sum(expected['ngap_messages'].values()), counts.get('N2', 0))
            self.assertEqual(expected['gtpu_packets'], counts.get('N3', 0))
            self.assertEqual(sum(expected['sip_messages'].values()), counts.get('IMS', 0))
            self.assertEqual(sum(expected['s1ap_messages'].values()), counts.get('S1-MME', 0))
            self.assertEqual(sum(expected['gtpv2_messages'].values()), counts.get('S11', 0))


class Checker(unittest.TestCase):
    def test_generated_pcaps_pass(self):
        for scenario_id in SCENARIOS:
            pcaps, _ = _generated(scenario_id)
            for interface, pcap in pcaps.items():
                self.assertEqual(check.check_pcap(pcap), [], (scenario_id, interface))

    def test_outer_ip_outside_rfc5737_fails(self):
        mutated = _replace_frame_ip(_n2('5g-service-request'), 3, bytes([240, 0, 0, 1]))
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
        # 0.3.0 : SIP (5060) est désormais couvert ; un port UDP non couvert reste refusé.
        writer.add_udp(0, '192.0.2.1', 5061, '192.0.2.2', 5061, b'OPTIONS sip:x SIP/2.0\r\n\r\n')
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

    @staticmethod
    def _sip_pcap(text: str) -> bytes:
        writer = PcapWriter()
        writer.add_udp(0, '203.0.113.1', 5060, '192.0.2.50', 5060, text.encode())
        return writer.to_bytes()

    def test_generated_sip_passes_and_fiction_is_enforced(self):
        good = 'REGISTER sip:ims.example SIP/2.0\r\nFrom: <sip:001010000000001@ims.example>\r\n\r\n'
        self.assertEqual(check.check_pcap(self._sip_pcap(good)), [])
        cases = {
            'SDP address': ('INVITE sip:x SIP/2.0\r\n\r\nc=IN IP4 240.0.0.1\r\n', 'SIP/SDP IPv4 outside RFC 5737'),
            'identity': ('REGISTER sip:x SIP/2.0\r\nFrom: <sip:999990000000001@x>\r\n\r\n', 'IMSI prefix 00101'),
            'IMEI': ('REGISTER sip:x SIP/2.0\r\nContact: <sip:x>;+sip.instance="<urn:gsma:imei:0>"\r\n\r\n',
                     'IMEI in SIP'),
            'not SIP': ('hello\r\n\r\n', 'not SIP'),
        }
        for name, (text, reason) in cases.items():
            errors = check.check_pcap(self._sip_pcap(text))
            self.assertTrue(any(reason in e for e in errors), (name, errors))

    def _s11_pcap(self, payload: bytes) -> bytes:
        writer = PcapWriter()
        writer.add_udp(0, '192.0.2.30', 2123, '192.0.2.40', 2123, payload)
        return writer.to_bytes()

    @staticmethod
    def _s1ap_pcap(pdu: bytes) -> bytes:
        writer = PcapWriter()
        writer.add_sctp(0, SctpAssociation('192.0.2.31', 36412, '192.0.2.30', 36412, 1), '192.0.2.31', pdu, 1, 18)
        return writer.to_bytes()

    def test_lte_fiction_is_enforced(self):
        from synthpcap import gtpv2 as V2, nas4g as E, s1ap as A
        cases = {
            'EPS IMSI': (self._s1ap_pcap(A.initial_ue_message(1, E.attach_request('999990000000001', 1), 16)),
                         'IMSI outside prefix 00101'),
            'S1AP address': (self._s1ap_pcap(A.initial_context_setup_response(1, 1, 5, '240.0.0.1', 7)),
                             'S1AP transport address'),
            'GTPv2 IMSI': (self._s11_pcap(V2.create_session_request(1, '999990000000001', 1, '192.0.2.30',
                                                                    'internet', 5, 9)), 'IMSI outside prefix 00101'),
            'GTPv2 MSISDN': (self._s11_pcap(V2.message(32, 0, 1, V2.ie(V2.IE_MSISDN, b'\x00'))), 'MEI/MSISDN'),
            'F-TEID': (self._s11_pcap(V2.modify_bearer_request(1, 1, 5, 7, '240.0.0.1')), 'F-TEID address'),
            # 0.5.1 (CLAUDE2 7562247538) — F-TEID V6, PAA non IPv4, IE 74, drapeau P.
            'F-TEID V6': (self._s11_pcap(V2.message(34, 1, 1, V2.ie(V2.IE_FTEID, bytes([0x40]) + b'\x00' * 20))),
                          'IPv6 is refused'),
            'PAA IPv6': (self._s11_pcap(V2.message(33, 1, 1, V2.ie(V2.IE_PAA, bytes([0x02]) + b'\x00' * 17))),
                         'PAA type other than IPv4'),
            'IP Address': (self._s11_pcap(V2.message(34, 1, 1, V2.ie(74, bytes([240, 0, 0, 1])))),
                           'GTPv2 IP Address'),
            'piggyback': (self._s11_pcap(bytes([0x58]) + V2.message(32, 0, 1, b'')[1:]), 'piggybacked'),
        }
        for name, (pcap, reason) in cases.items():
            errors = check.check_pcap(pcap)
            self.assertTrue(any(reason in e for e in errors), (name, errors))
        good = self._s1ap_pcap(A.initial_ue_message(1, E.attach_request('001010000000001', 1), 16))
        self.assertEqual(check.check_pcap(good), [])

    def test_cli_check_exit_code(self):
        tmp = tempfile.mkdtemp()
        try:
            pcap = _n2('5g-handover-n2')
            good, bad = os.path.join(tmp, 'good.pcap'), os.path.join(tmp, 'bad.pcap')
            with open(good, 'wb') as handle:
                handle.write(pcap)
            with open(bad, 'wb') as handle:
                handle.write(_replace_frame_ip(pcap, 1, bytes([240, 0, 0, 1])))
            self.assertEqual(generate.main(['--check', good]), 0)
            self.assertEqual(generate.main(['--check', bad]), 2)
        finally:
            shutil.rmtree(tmp)


class AnalyzerAlignment(unittest.TestCase):
    """0.6.0 (cœur OIRAN-POLARIS #14 7566079341 §A ; classement CLAUDE1 7565898501)."""

    @staticmethod
    def _sctp_ports(pcap: bytes):
        for _, frame in iter_frames(pcap):
            ip = frame[14:]
            if ip[9] != 132:
                continue
            body = ip[(ip[0] & 0x0F) * 4:]
            yield struct.unpack_from('!HH', body, 0)

    def test_only_the_core_side_uses_the_well_known_sctp_port(self):
        """Point 1 : un seul côté de chaque association porte 38412 (N2) ou
        36412 (S1) ; le gNB / l'eNB a un port éphémère, sinon l'Analyzer
        prend la source pour l'AMF dans les deux sens."""
        for scenario_id in SCENARIOS:
            pcaps, _ = _generated(scenario_id)
            for interface, server in (('N2', 38412), ('S1-MME', 36412)):
                if interface not in pcaps:
                    continue
                ports = list(self._sctp_ports(pcaps[interface]))
                self.assertTrue(ports, (scenario_id, interface))
                for source, destination in ports:
                    self.assertEqual((source == server) + (destination == server), 1,
                                     (scenario_id, interface, source, destination))

    def test_groups_mirror_the_analyzer(self):
        """Point 4 : cas relevés sur le lab par ANR2 (7565843443)."""
        from synthpcap import groups as PG
        cases_5g = {'InitialUEMessage': 'UE Registration and Context',
                    'InitialContextSetupRequest': 'UE Registration and Context',
                    'PDUSessionResourceSetupResponse': 'PDU Session Resource Setup',
                    'UEContextReleaseComplete': 'Background / Lifecycle'}
        for name, group in cases_5g.items():
            self.assertEqual(PG.procedure_group('NGAP', name), group, name)
        cases_lte = {'InitialUEMessage': 'S1 Signalling', 'PathSwitchRequest': 'S1 Signalling',
                     'InitialContextSetupRequest': 'E-RAB and Context', 'UEContextReleaseComplete': 'EPS Release'}
        for name, group in cases_lte.items():
            self.assertEqual(PG.lte_procedure_group('S1AP', name), group, name)
        self.assertEqual(PG.lte_procedure_group('GTPv2-C', 'Create Session Request'), 'S11 Bearer Control')
        _, doc = _generated('5g-service-request')
        self.assertIn('PDU Session Resource Setup', doc['expected']['procedure_groups'])

    def test_ims_sip_comes_from_the_ims_pdu_session_address(self):
        """Point 3 : chaque UE IMS a une session PDU IMS sur N2, et son SIP part
        de l'adresse UE de cette session."""
        from pycrate_mobile.NAS5G import parse_NAS5G
        from synthpcap.check import _ip
        from synthpcap.fiction import PCSCF_IP
        pcaps, doc = _generated('ims-register-call')
        self.assertIn('N2', pcaps)
        self.assertEqual(doc['expected']['analyzer_sessions'], UES)
        sip_sources = set()
        for _, frame in iter_frames(pcaps['IMS']):
            ip = frame[14:]
            sip_sources.add(_ip(ip[12:16]))
        sip_sources.discard(PCSCF_IP)
        self.assertEqual(len(sip_sources), UES)
        self.assertTrue(all(address.startswith('203.0.113.') for address in sip_sources))
        dnn = b'\x03ims'
        self.assertIn(dnn, pcaps['N2'])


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
            N.registration_request('001010000000001', 9),
            N.registration_reject(62),
            N.pdu_session_establishment_reject(1, 1, 27),
        ]
        for raw in messages:
            msg, err = parse_NAS5G(raw)
            self.assertEqual(err, 0, raw.hex())
            self.assertEqual(msg.to_bytes(), raw, raw.hex())

    def test_pycrate_reparses_every_eps_nas_message_identically(self):
        from pycrate_mobile.NASLTE import parse_NASLTE_MO, parse_NASLTE_MT
        from synthpcap import nas4g as E
        guti = E.eps_guti(0x8001, 1, 0x01020304)
        uplink = [E.attach_request('001010000000001', 1), E.attach_complete(5), E.detach_request_mo(guti),
                  E.pdn_connectivity_request(1), E.activate_default_bearer_accept(5)]
        downlink = [E.attach_accept(1, E.activate_default_bearer_request(5, 1, 'internet', '203.0.113.1', 9), guti),
                    E.detach_accept(), E.attach_reject(7), E.attach_reject(19, E.pdn_connectivity_reject(1, 27)),
                    E.activate_default_bearer_request(5, 1, 'internet', '203.0.113.1', 9),
                    E.pdn_connectivity_reject(1, 27)]
        for parse, messages in ((parse_NASLTE_MO, uplink), (parse_NASLTE_MT, downlink)):
            for raw in messages:
                msg, err = parse(raw)
                self.assertEqual(err, 0, raw.hex())
                self.assertEqual(msg.to_bytes(), raw, raw.hex())


NAS_MM_NAMES = {0x41: 'Registration Request', 0x42: 'Registration Accept', 0x43: 'Registration Complete',
                0x44: 'Registration Reject',
                0x4C: 'Service Request', 0x4E: 'Service Accept', 0x67: 'UL NAS Transport',
                0x68: 'DL NAS Transport'}
NAS_SM_NAMES = {0xC1: 'PDU Session Establishment Request', 0xC2: 'PDU Session Establishment Accept',
                0xC3: 'PDU Session Establishment Reject'}
EPS_EMM_NAMES = {0x41: 'Attach Request', 0x42: 'Attach Accept', 0x43: 'Attach Complete', 0x44: 'Attach Reject',
                 0x45: 'Detach Request',
                 0x46: 'Detach Accept'}
EPS_ESM_NAMES = {0xD0: 'PDN Connectivity Request', 0xC1: 'Activate Default EPS Bearer Context Request',
                 0xC2: 'Activate Default EPS Bearer Context Accept', 0xD1: 'PDN Connectivity Reject'}
# Causes NAS relues par tshark : (domaine, nature) -> champ.
NAS_CAUSE_FIELDS = {('5GMM', 'cause'): 'nas_5gs.mm.5gmm_cause', ('5GSM', 'cause'): 'nas_5gs.sm.5gsm_cause',
                    ('EMM', 'cause'): 'nas_eps.emm.cause', ('ESM', 'cause'): 'nas_eps.esm.cause'}
GTPV2_NAMES = {32: 'Create Session Request', 33: 'Create Session Response', 34: 'Modify Bearer Request',
               35: 'Modify Bearer Response', 36: 'Delete Session Request', 37: 'Delete Session Response'}


def _radio_network_causes():
    from pycrate_asn1dir import NGAP
    return list(NGAP.NGAP_IEs.CauseRadioNetwork._cont.keys())


def _s1ap_causes(kind):
    from pycrate_asn1dir import S1AP
    return list(getattr(S1AP.S1AP_IEs, kind)._cont.keys())


RADIO_NETWORK_CAUSES = _radio_network_causes()
S1AP_CAUSES = {'radioNetwork': _s1ap_causes('CauseRadioNetwork'), 'nas': _s1ap_causes('CauseNas')}


def _ngap_nas_causes():
    from pycrate_asn1dir import NGAP
    return list(NGAP.NGAP_IEs.CauseNas._cont.keys())


NGAP_NAS_CAUSES = _ngap_nas_causes()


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
                pcaps, doc = _generated(scenario_id)
                ngap, nas, causes, n6 = collections.Counter(), collections.Counter(), collections.Counter(), {}
                sip, s1ap, gtpv2 = collections.Counter(), collections.Counter(), collections.Counter()
                for interface, pcap in pcaps.items():
                    path = os.path.join(tmp, f'{scenario_id}-{interface}.pcap')
                    with open(path, 'wb') as handle:
                        handle.write(pcap)
                    where = (scenario_id, interface)
                    bad = self._fields(path, 'frame.number',
                                       display_filter='_ws.malformed || _ws.expert.severity >= error')
                    self.assertEqual(bad, [], where)
                    # Un fichier = une interface : ni GTP-U dans N2, ni NGAP dans N3.
                    other = {'N2': 'gtp || sip || s1ap || gtpv2', 'N3': 'ngap || sip || s1ap || gtpv2',
                             'IMS': 'ngap || gtp || s1ap || gtpv2', 'S1-MME': 'ngap || gtp || sip || gtpv2',
                             'S11': 'ngap || gtp || sip || s1ap'}[interface]
                    self.assertEqual(self._fields(path, 'frame.number', display_filter=other), [], where)
                    ngap.update(row[0].split(',')[0]
                                for row in self._fields(path, '_ws.col.Info', display_filter='ngap'))
                    for mm, sm in self._fields(path, 'nas_5gs.mm.message_type', 'nas_5gs.sm.message_type'):
                        for value in filter(None, mm.split(',')):
                            nas[NAS_MM_NAMES[int(value, 16)]] += 1
                        for value in filter(None, sm.split(',')):
                            nas[NAS_SM_NAMES[int(value, 16)]] += 1
                    for (value,) in self._fields(path, 'ngap.radioNetwork'):
                        for index in filter(None, value.split(',')):
                            causes[('NGAP', 'radioNetwork', RADIO_NETWORK_CAUSES[int(index)])] += 1
                    for (value,) in self._fields(path, 'ngap.nas'):
                        for index in filter(None, value.split(',')):
                            causes[('NGAP', 'nas', NGAP_NAS_CAUSES[int(index)])] += 1
                    for key, field in NAS_CAUSE_FIELDS.items():
                        for (value,) in self._fields(path, field):
                            for code in filter(None, value.split(',')):
                                causes[key + (int(code),)] += 1
                    for kind in ('radioNetwork', 'nas'):
                        for (value,) in self._fields(path, f's1ap.{kind}'):
                            for index in filter(None, value.split(',')):
                                causes[('S1AP', kind, S1AP_CAUSES[kind][int(index)])] += 1
                    s1ap.update(row[0].split(' ')[0].split(',')[0].split('[')[0]
                                for row in self._fields(path, '_ws.col.Info', display_filter='s1ap'))
                    for emm, esm in self._fields(path, 'nas_eps.nas_msg_emm_type', 'nas_eps.nas_msg_esm_type'):
                        for value in filter(None, emm.split(',')):
                            nas[EPS_EMM_NAMES[int(value, 16)]] += 1
                        for value in filter(None, esm.split(',')):
                            nas[EPS_ESM_NAMES[int(value, 16)]] += 1
                    for (value,) in self._fields(path, 'gtpv2.message_type', display_filter='gtpv2'):
                        gtpv2[GTPV2_NAMES[int(value)]] += 1
                    for method, status in self._fields(path, 'sip.Method', 'sip.Status-Code', display_filter='sip'):
                        sip[method or status] += 1
                    for category, values in self._n6_from_tshark(path).items():
                        entry = n6.setdefault(category, collections.Counter())
                        entry.update(values)
                self.assertEqual(dict(ngap), doc['expected']['ngap_messages'], scenario_id)
                self.assertEqual(dict(nas), doc['expected']['nas_messages'], scenario_id)
                expected = {(c['domain'], c['kind'], c['value']): c['count'] for c in doc['expected']['causes']}
                self.assertEqual(dict(causes), expected, scenario_id)
                self.assertEqual(dict(s1ap), doc['expected']['s1ap_messages'], scenario_id)
                self.assertEqual(dict(gtpv2), doc['expected']['gtpv2_messages'], scenario_id)
                self.assertEqual({k: dict(v) for k, v in n6.items()}, doc['expected']['n6'], scenario_id)
                self.assertEqual(dict(sip), doc['expected']['sip_messages'], scenario_id)
        finally:
            shutil.rmtree(tmp)

    def _n6_from_tshark(self, path):
        """Volumes N6 relus par tshark : sens d'après l'IP externe (vers l'UPF
        = montant), catégorie d'après le protocole interne, octets = longueur
        de l'IP interne (dernière valeur de `ip.len`)."""
        from synthpcap.fiction import UPF_N3_IP
        categories = {'17': 'dns', '6': 'https', '1': 'icmp'}
        n6 = {}
        for outer_dst, lengths, protos in self._fields(path, 'ip.dst', 'ip.len', 'ip.proto', display_filter='gtp'):
            way = 'ul' if outer_dst.split(',')[0] == UPF_N3_IP else 'dl'
            category = categories[protos.split(',')[-1]]
            entry = n6.setdefault(category, {'ul_packets': 0, 'dl_packets': 0, 'ul_bytes': 0, 'dl_bytes': 0})
            entry[f'{way}_packets'] += 1
            entry[f'{way}_bytes'] += int(lengths.split(',')[-1])
        return n6


if __name__ == '__main__':
    unittest.main()

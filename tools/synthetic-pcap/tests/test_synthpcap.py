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
  manifeste, sans paquet malformé ;
- 0.9.0 : banc IPsec (`IpsecEspBench`), tshark déchiffre l'ESP avec les SA
  publiques du manifeste.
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
                # 0.7.4 — `N6.pcap` ne porte que le trafic IP de l'UE (tailles fixes, adresses par
                # index) : rien n'y dépend de la graine ; son jumeau N3 (TEID tirés) change, lui.
                if interface == 'N6':
                    continue
                self.assertNotEqual(_digests(a)[interface], _digests(b)[interface], (scenario_id, interface))

    def test_manifest_sha256_and_packet_count_match_file(self):
        for scenario_id in SCENARIOS:
            pcaps, doc = _generated(scenario_id)
            # 0.9.0 — un fichier par nom (`N2-esp-gcm`), son plan dans `interfaces`.
            name_of = lambda entry: entry['path'][:-len('.pcap')]
            self.assertEqual(sorted(name_of(entry) for entry in doc['files']), sorted(pcaps))
            for entry in doc['files']:
                interface = name_of(entry)
                self.assertEqual(entry['interfaces'], [_plane_of(doc).get(interface, interface)])
                self.assertEqual(entry['sha256'], hashlib.sha256(pcaps[interface]).hexdigest())
                self.assertEqual(entry['packet_count'], sum(1 for _ in iter_frames(pcaps[interface])))
            self.assertIs(doc['synthetic'], True)
            counts = {name_of(entry): entry['packet_count'] for entry in doc['files']
                      if entry['path'] not in _copies(doc)}
            expected = doc['expected']
            # 0.9.0 — le N2 du banc IPsec est sous ESP : ses messages NGAP sont
            # les paquets déchiffrés (les autres sont IKE, ICV faux, sans SA, rejeu).
            decrypted = expected.get('ipsec', {}).get('control', {}).get('esp_decrypted', 0)
            self.assertEqual(sum(expected['ngap_messages'].values()), counts.get('N2', 0) + decrypted)
            # 0.8.0 — `gtpu_packets` compte aussi les G-PDU S1-U (`s1u_user_plane`,
            # depuis 0.7.8) : la garde ne lisait que N3 (échec déjà en 0.7.19).
            self.assertEqual(expected['gtpu_packets'], counts.get('N3', 0) + counts.get('S1-U', 0))
            # 0.7.5 — IMS porte le SIP et, pour `ims-rtp-impaired`, le média RTP.
            self.assertEqual(sum(expected['sip_messages'].values()) + expected.get('rtp_packets', 0), counts.get('IMS', 0))
            self.assertEqual(sum(expected['s1ap_messages'].values()), counts.get('S1-MME', 0))
            self.assertEqual(sum(expected['gtpv2_messages'].values()), counts.get('S11', 0))


def _plane_of(doc) -> dict:
    """0.9.0 — fichier (sans `.pcap`) -> plan, pour les fichiers d'un plan découpé.
    0.9.2 — et les copies coupées du banc de segments."""
    files = dict(doc['expected'].get('ipsec', {}).get('files', {}))
    files.update(_copies(doc))
    return {name[:-len('.pcap')]: plane for name, plane in files.items()}


def _copies(doc) -> dict:
    """0.9.2 — fichiers qui ne sont que des copies coupées d'un autre : ni
    comptés ni additionnés une seconde fois."""
    return doc['expected'].get('segments', {}).get('copies', {})


class Checker(unittest.TestCase):
    def test_generated_pcaps_pass(self):
        for scenario_id in SCENARIOS:
            pcaps, doc = _generated(scenario_id)
            # 0.9.0 — les fichiers d'un même plan sont contrôlés ensemble.
            for interface, errors in check.check_files(pcaps, _plane_of(doc)).items():
                self.assertEqual(errors, [], (scenario_id, interface))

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
        self.assertEqual(PG.lte_procedure_group('GTPv2-C', 'CreateSessionRequest'), 'S11 Bearer Control')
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
            # 0.7.0
            N.registration_request('001010000000001', reg_type=N.REGISTRATION_MOBILITY),
            N.deregistration_request_ue_originating(2, 1, 0, 0x01020304),
            N.deregistration_accept_ue_originating(),
            N.deregistration_request_ue_terminated(10),
            N.deregistration_accept_ue_terminated(),
            N.dl_nas_transport(N.pdu_session_release_command(2, 0, 36), 2),
            N.ul_nas_transport_sm(N.pdu_session_release_complete(2, 0), 2),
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
                  E.pdn_connectivity_request(1), E.activate_default_bearer_accept(5),
                  # 0.7.0
                  E.pdn_connectivity_request(2, 'ims'), E.service_request_short(7, 1), E.detach_accept(),
                  E.activate_dedicated_bearer_accept(6)]
        downlink = [E.attach_accept(1, E.activate_default_bearer_request(5, 1, 'internet', '203.0.113.1', 9), guti),
                    E.detach_accept(), E.attach_reject(7), E.attach_reject(19, E.pdn_connectivity_reject(1, 27)),
                    E.activate_default_bearer_request(5, 1, 'internet', '203.0.113.1', 9),
                    E.pdn_connectivity_reject(1, 27),
                    # 0.7.0
                    E.detach_request_mt(7), E.activate_dedicated_bearer_request(6, 5, 1)]
        for parse, messages in ((parse_NASLTE_MO, uplink), (parse_NASLTE_MT, downlink)):
            for raw in messages:
                msg, err = parse(raw)
                self.assertEqual(err, 0, raw.hex())
                self.assertEqual(msg.to_bytes(), raw, raw.hex())



def _records(pcap: bytes):
    """(horodatage en µs, trame) dans l'ordre du fichier."""
    off, out = 24, []
    while off < len(pcap):
        sec, usec, incl, _orig = struct.unpack_from('<IIII', pcap, off)
        out.append((sec * 1_000_000 + usec, pcap[off + 16:off + 16 + incl]))
        off += 16 + incl
    return out


def _ngap_pdus(pcap: bytes):
    """(nom NGAP, valeur pycrate) de chaque trame N2, dans l'ordre du fichier."""
    from pycrate_asn1dir import NGAP
    pdu = NGAP.NGAP_PDU_Descriptions.NGAP_PDU
    out = []
    for _, frame in iter_frames(pcap):
        body = frame[14 + 20:]
        pdu.from_aper(body[12 + 16:12 + struct.unpack_from('!H', body, 12 + 2)[0]])
        value = pdu.get_val()
        out.append((value[1]['value'][0], value[1]['value'][1]))
    return out


def _s1ap_pdus(pcap: bytes):
    from pycrate_asn1dir import S1AP
    pdu = S1AP.S1AP_PDU_Descriptions.S1AP_PDU
    out = []
    for _, frame in iter_frames(pcap):
        body = frame[14 + 20:]
        pdu.from_aper(body[12 + 16:12 + struct.unpack_from('!H', body, 12 + 2)[0]])
        value = pdu.get_val()
        out.append((value[1]['value'][0], value[1]['value'][1]))
    return out


GAP_IDS = ['5g-timestamps-inverted', '4g-create-session-crossed', '5g-ics-before-registration-reject',
           '4g-attach-reject-after-service-request', '4g-erab-setup-failure', '4g-x2-path-switch',
           '5g-deregistration', '4g-detach', '5g-pdu-release-second']


class GapScenarios(unittest.TestCase):
    """0.7.0 — un scénario par écart du registre (CLAUDE1 7566312158)."""

    def test_every_gap_has_its_scenario_and_a_red_proof(self):
        numbers = set()
        for scenario_id in GAP_IDS:
            _, doc = _generated(scenario_id)
            expected = doc['expected']
            numbers.add(expected['gap']['number'])
            self.assertIn('ledger', expected, scenario_id)
            self.assertIn('ledger_with_defect', expected, scenario_id)
            fixed = 'fixed_in' in expected['gap']
            differs = (expected['ledger'] != expected['ledger_with_defect']
                       or expected.get('releases') != expected.get('releases_with_defect')
                       or expected['gap'].get('create_session_ms') != expected['gap'].get('create_session_ms_with_defect'))
            # Un écart encore ouvert a une preuve rouge ; un écart corrigé (7) n'en a pas.
            self.assertEqual(differs, not fixed, scenario_id)
        self.assertEqual(numbers, set(range(1, 9)))

    def test_manifests_match_the_schema(self):
        import json
        import jsonschema
        with open(os.path.join(os.path.dirname(HERE), 'schema', 'synthetic-scenario-manifest.schema.json')) as handle:
            schema = json.load(handle)
        for scenario_id in SCENARIOS:
            _, doc = _generated(scenario_id)
            jsonschema.validate(doc, schema)

    def test_gap1_accept_is_written_after_the_request_with_an_earlier_timestamp(self):
        pcaps, _ = _generated('5g-timestamps-inverted')
        records = _records(pcaps['N2'])
        names = [name for name, _ in _ngap_pdus(pcaps['N2'])]
        inverted = 0
        for index, name in enumerate(names):
            if name == 'DownlinkNASTransport' and names[index - 1] == 'InitialUEMessage':
                self.assertLess(records[index][0], records[index - 1][0])
                inverted += 1
        self.assertEqual(inverted, UES)
        self.assertNotEqual([ts for ts, _ in records], sorted(ts for ts, _ in records))

    def test_gap2_rejected_response_precedes_the_accepted_one_with_distinct_sequences(self):
        pcaps, doc = _generated('4g-create-session-crossed')
        sequence = []
        for _, frame in iter_frames(pcaps['S11']):
            gtp = frame[14 + 20 + 8:]
            # En-tête avec TEID (12 octets), puis le premier IE (Cause : type, longueur, instance, valeur).
            sequence.append((gtp[1], struct.unpack_from('!I', gtp, 8)[0] >> 8, gtp[16] if gtp[1] == 33 else None))
        crossed = 0
        for index in range(len(sequence) - 3):
            window = sequence[index:index + 4]
            if [w[0] for w in window] == [32, 32, 33, 33]:
                (_, s_ims, _), (_, s_unknown, _), (_, first, cause), (_, second, ok) = window
                self.assertEqual((first, second), (s_unknown, s_ims))
                self.assertEqual(cause, 78)
                self.assertEqual(ok, 16)
                crossed += 1
        self.assertEqual(crossed, UES)
        self.assertEqual(doc['expected']['gap']['create_session_ms']['success'], [20, 40])

    def test_gap5_erab_responses_carry_the_failed_list(self):
        pcaps, _ = _generated('4g-erab-setup-failure')
        responses = [value for name, value in _s1ap_pdus(pcaps['S1-MME']) if name == 'E-RABSetupResponse']
        self.assertEqual(len(responses), 2 * UES)
        for value in responses:
            ids = {ie['id'] for ie in value['protocolIEs']}
            self.assertIn(29, ids)
        self.assertEqual(sum(28 in {ie['id'] for ie in value['protocolIEs']} for value in responses), UES)

    def test_gap8_release_command_lists_only_the_ims_session(self):
        pcaps, doc = _generated('5g-pdu-release-second')
        commands = [value for name, value in _ngap_pdus(pcaps['N2']) if name == 'PDUSessionResourceReleaseCommand']
        self.assertEqual(len(commands), UES)
        for value in commands:
            [items] = [ie['value'][1] for ie in value['protocolIEs'] if ie['id'] == 79]
            self.assertEqual([item['pDUSessionID'] for item in items], [2])
        setups = [value for name, value in _ngap_pdus(pcaps['N2']) if name == 'PDUSessionResourceSetupRequest']
        self.assertEqual(len(setups), 2 * UES)
        self.assertEqual(doc['expected']['analyzer_sessions'], 2 * UES)



class TcpImpaired(unittest.TestCase):
    """0.7.1 — `n6-tcp-impaired` (cœur 7583734280)."""

    def test_kpi_values_follow_the_probe_rule_and_the_truth_is_declared(self):
        _, doc = _generated('n6-tcp-impaired')
        tcp = doc['expected']['tcp']
        per_ue = {'flows': 7, 'syn_flows': 7, 'established': 5, 'data_segments': 35}
        for key, value in per_ue.items():
            self.assertEqual(tcp[key], value * UES, key)
        kpi = tcp['kpi']
        self.assertEqual(kpi['TRP-002']['value_ms'], 40.0)
        self.assertEqual(kpi['TRP-003']['value_ms'], 25.0)
        # Règle de la sonde : 2 retransmissions réelles + le segment qui comble un trou.
        self.assertEqual((kpi['TRP-004']['numerator'], kpi['TRP-004']['denominator']), (3 * UES, 35 * UES))
        self.assertEqual(tcp['truth']['TRP-004']['numerator'], 2 * UES)
        self.assertEqual(kpi['TRP-005']['numerator'], UES)
        self.assertEqual(kpi['TRP-006']['zero_window_segments'], 2 * UES)
        self.assertEqual((kpi['TRP-007']['numerator'], kpi['TRP-008']['numerator']), (2 * UES, 5 * UES))
        self.assertEqual(set(tcp['families']), {'loss', 'out_of_order', 'duplicate_ack', 'zero_window', 'rst',
                                                'syn_unanswered', 'syn_rst'})



class AppMix(unittest.TestCase):
    """0.7.2 — `n6-app-mix` (cœur 7583757263 §2)."""

    def _table(self):
        """Table `APP_CATEGORY_SUFFIXES` lue dans le code de l'Analyzer du dépôt."""
        import re
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(HERE))),
                            'OIRAN', 'oiran-decode', 'src', 'n6_traffic.rs')
        with open(path) as handle:
            source = handle.read()
        block = source[source.index('const APP_CATEGORY_SUFFIXES'):]
        block = block[:block.index('];')]
        return re.findall(r'\("([^"]+)", "([^"]+)"\)', block)

    def _category(self, name, table):
        for suffix, category in table:
            if name == suffix or name.endswith('.' + suffix):
                return category
        return 'Other'

    def test_names_take_the_declared_category_in_the_analyzer_table(self):
        from synthpcap.app_mix import FLOWS, _NAMES
        table = self._table()
        for name, _l4, _port, _current, category, source, *_ in FLOWS:
            if source in ('sni', 'dns'):
                self.assertEqual(self._category(_NAMES[name], table), category, name)

    def test_kpi_volumes_are_the_sum_of_their_flows(self):
        _, doc = _generated('n6-app-mix')
        classification = doc['expected']['classification']
        totals = collections.Counter()
        for flow in classification['flows']:
            if flow['current']['app_class'] is None:
                continue
            code = {'Video': 'APP-001', 'Messaging': 'APP-003', 'Social': 'APP-004', 'Web': 'APP-005',
                    'Gaming': 'APP-007', 'Infrastructure': 'APP-009',
                    'Unclassified': 'APP-010'}[flow['current']['app_class']]
            totals[code] += flow['ul_bytes'] + flow['dl_bytes']
            self.assertEqual(flow['flows'], UES, flow['flow'])
        for code, values in classification['kpi'].items():
            self.assertEqual(values['value_bytes'], totals[code], code)
        from synthpcap.app_mix import FLOWS
        published = sum(1 for spec in FLOWS if spec[3] is not None)   # ESP n'a pas de flux publié
        self.assertEqual(sum(v['flows'] for v in classification['kpi'].values()), published * UES)
        n6 = doc['expected']['n6']
        esp = next(flow for flow in classification['flows'] if flow['flow'] == 'esp')
        self.assertEqual(sum(v['ul_bytes'] + v['dl_bytes'] for v in n6.values()),
                         sum(totals.values()) + esp['ul_bytes'] + esp['dl_bytes'])

    def test_quic_initial_follows_rfc_9001_appendix_a_and_carries_the_sni(self):
        from synthpcap import quic as Q
        from synthpcap.app_mix import client_hello
        keys = Q.initial_keys(bytes.fromhex('8394c8f03e515708'), True)
        self.assertEqual(keys['key'].hex(), '1f369613dd76d5467730efcbe3b1a22d')
        self.assertEqual(keys['iv'].hex(), 'fa044b2f42a3fd3b46fb255c')
        self.assertEqual(keys['hp'].hex(), '9f50449e04a0e810283a1e9933adedd2')
        server = Q.initial_keys(bytes.fromhex('8394c8f03e515708'), False)
        self.assertEqual(server['key'].hex(), 'cf3a5331653c364c88f0f379b6067e37')
        dcid = bytes(range(8))
        hello = client_hello('synth.googlevideo.com')[5:]
        packet = Q.initial_packet(dcid, dcid, bytes(8), True, Q.crypto_frame(hello))
        self.assertEqual(len(packet), 1200)
        self.assertNotIn(b'googlevideo', packet)            # protégé
        self.assertIn(b'googlevideo', Q.unprotect(dcid, packet, True))

    def test_flows_use_distinct_server_addresses_and_dns_points_to_the_dedicated_one(self):
        from synthpcap.app_mix import DNS_RESOLVED_IP
        pcaps, _ = _generated('n6-app-mix')
        from synthpcap.check import _ip
        from synthpcap.fiction import Fiction
        ue_ips = {Fiction(0).ue_ip(i) for i in range(UES)}
        servers = set()
        for _, frame in iter_frames(pcaps['N3']):
            inner = frame[14 + 20 + 8 + 16:]   # Ethernet, IP, UDP, GTP-U avec PDU Session Container
            servers.update({_ip(inner[12:16]), _ip(inner[16:20])} - ue_ips)
        self.assertIn(DNS_RESOLVED_IP, servers)
        self.assertEqual(len(servers), 18)     # 17 flux à adresse propre + l'adresse donnée par le DNS



class N4N6Bridge(unittest.TestCase):
    """0.7.4 — chemin de rattachement des flux N6 (demande CLAUDE2 7587180628 (c))."""

    def test_pfcp_bridges_n2_and_n6_and_n6_mirrors_n3(self):
        from pycrate_asn1dir import NGAP
        from synthpcap import pfcp as P
        from synthpcap.check import _ip
        for scenario_id in ('n6-tcp-impaired', 'n6-app-mix'):
            pcaps, doc = _generated(scenario_id)
            self.assertEqual(doc['expected']['pfcp_messages'],
                             {P.MESSAGE_NAMES[50]: UES, P.MESSAGE_NAMES[51]: UES}, scenario_id)
            # N2 : F-TEID UL annoncée par chaque PDUSessionResourceSetupRequestTransfer.
            transfer = NGAP.NGAP_IEs.PDUSessionResourceSetupRequestTransfer
            ngap_tunnels = set()
            for name, value in _ngap_pdus(pcaps['N2']):
                if name != 'PDUSessionResourceSetupRequest':
                    continue
                for ie in value['protocolIEs']:
                    if ie['id'] == 74:
                        for item in ie['value'][1]:
                            content = item['pDUSessionResourceSetupRequestTransfer']
                            if isinstance(content, (bytes, bytearray)):
                                transfer.from_aper(content)
                                content = transfer.get_val()
                            elif isinstance(content, tuple):     # conteneur déjà décodé : (nom, valeur)
                                content = content[1]
                            for sub in content['protocolIEs']:
                                if sub['id'] == 139:
                                    tunnel = sub['value'][1][1]
                                    ngap_tunnels.add((_ip(tunnel['transportLayerAddress'][0].to_bytes(4, 'big')),
                                                      int.from_bytes(tunnel['gTP-TEID'], 'big')))
            # N4 : UE IP Address (Request) et F-TEID du Created PDR (Response).
            ue_ips, pfcp_tunnels = set(), set()
            for _, frame in iter_frames(pcaps['N4']):
                message = frame[14 + 20 + 8:]
                body = message[16:]
                if message[1] == 50:
                    i = body.find(struct.pack('!HH', 93, 5))
                    ue_ips.add(_ip(body[i + 5:i + 9]))
                else:
                    i = body.find(struct.pack('!HH', 21, 9))
                    pfcp_tunnels.add((_ip(body[i + 9:i + 13]), struct.unpack_from('!I', body, i + 5)[0]))
            self.assertEqual(pfcp_tunnels, ngap_tunnels, scenario_id)
            self.assertEqual(len(ue_ips), UES, scenario_id)
            # N6 : chaque paquet interne de N3, dans le même ordre ; adresses UE = celles du PFCP.
            n3_inner = [frame[14 + 20 + 8 + 16:] for _, frame in iter_frames(pcaps['N3'])]
            n6_ip = [frame[14:] for _, frame in iter_frames(pcaps['N6'])]
            self.assertEqual(n6_ip, n3_inner, scenario_id)
            n6_ues = {_ip(packet[12:16]) for packet in n6_ip} & ue_ips
            self.assertEqual(n6_ues, ue_ips, scenario_id)


NAS_MM_NAMES = {0x41: 'Registration Request', 0x42: 'Registration Accept', 0x43: 'Registration Complete',
                0x44: 'Registration Reject', 0x45: 'Deregistration Request', 0x46: 'Deregistration Accept',
                0x47: 'Deregistration Request', 0x48: 'Deregistration Accept',
                0x4C: 'Service Request', 0x4E: 'Service Accept', 0x67: 'UL NAS Transport',
                0x68: 'DL NAS Transport',
                # 0.8.0 — 5G-AKA et Security Mode du banc NAS.
                0x56: 'Authentication Request', 0x57: 'Authentication Response',
                0x5D: 'Security Mode Command', 0x5E: 'Security Mode Complete'}
NAS_SM_NAMES = {0xC1: 'PDU Session Establishment Request', 0xC2: 'PDU Session Establishment Accept',
                0xC3: 'PDU Session Establishment Reject', 0xD3: 'PDU Session Release Command',
                0xD4: 'PDU Session Release Complete'}
EPS_EMM_NAMES = {0x41: 'Attach Request', 0x42: 'Attach Accept', 0x43: 'Attach Complete', 0x44: 'Attach Reject',
                 0x45: 'Detach Request',
                 0x46: 'Detach Accept'}
EPS_ESM_NAMES = {0xD0: 'PDN Connectivity Request', 0xC1: 'Activate Default EPS Bearer Context Request',
                 0xC2: 'Activate Default EPS Bearer Context Accept', 0xD1: 'PDN Connectivity Reject',
                 0xC5: 'Activate Dedicated EPS Bearer Context Request',
                 0xC6: 'Activate Dedicated EPS Bearer Context Accept'}
# Causes NAS relues par tshark : (domaine, nature) -> champ.
NAS_CAUSE_FIELDS = {('5GMM', 'cause'): 'nas_5gs.mm.5gmm_cause', ('5GSM', 'cause'): 'nas_5gs.sm.5gsm_cause',
                    ('EMM', 'cause'): 'nas_eps.emm.cause', ('ESM', 'cause'): 'nas_eps.esm.cause'}
# 0.7.0 — les noms de `decoder-gtpv2c`, ceux que publie l'Analyzer.
from synthpcap.gtpv2 import MESSAGE_NAMES as GTPV2_NAMES  # noqa: E402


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



def _ngap_causes(name):
    from pycrate_asn1dir import NGAP
    return list(getattr(NGAP.NGAP_IEs, name)._cont.keys())


# 0.8.1 (cœur OIRAN-POLARIS #17 r290, A) — l'oracle ne lisait que `radioNetwork` et `nas`.
NGAP_MISC_CAUSES = _ngap_causes('CauseMisc')
NGAP_PROTOCOL_CAUSES = _ngap_causes('CauseProtocol')

# 0.8.1 (r290, B1, écart ouvert `PLACEHOLDER_RRC_CONTAINERS`) — les 5 conteneurs opaques
# que le générateur remplit d'un seul octet `00` : tshark y lève une exception et
# abandonne la trame. Conteneur -> type interne que tshark y ouvre.
PLACEHOLDER_CONTAINERS = {
    'rRC-Context': 'HandoverPreparationInformation',
    'TargeteNBtoSource-eNBTransparentContainer': 'HandoverCommand',
    'MeNBtoSgNBContainer': 'CG-ConfigInfo',
    'SgNBtoMeNBContainer': 'CG-Config',
    'nG-RAN-Cell': 'LastVisitedNGRANCellInformation',
}
# Comptes attendus par (scénario, graine, UE) puis interface : graine du test (7, UES)
# et génération par défaut de `generate.py` (1, 10). Aucune autre trame malformée.
PLACEHOLDER_BREAKS = {
    ('4g-handover-x2ap', 7, 4): {'X2': {'rRC-Context': 4, 'TargeteNBtoSource-eNBTransparentContainer': 2}},
    ('4g-endc-sgnb', 7, 4): {'X2': {'MeNBtoSgNBContainer': 4, 'SgNBtoMeNBContainer': 2}},
    ('4g-endc-sgnb-teid-ambiguous', 7, 4): {'X2': {'MeNBtoSgNBContainer': 1, 'SgNBtoMeNBContainer': 1}},
    ('5g-handover-xnap', 7, 4): {'Xn': {'nG-RAN-Cell': 4}},
    ('4g-handover-x2ap', 1, 10): {'X2': {'rRC-Context': 10, 'TargeteNBtoSource-eNBTransparentContainer': 5}},
    ('4g-endc-sgnb', 1, 10): {'X2': {'MeNBtoSgNBContainer': 10, 'SgNBtoMeNBContainer': 5}},
    ('4g-endc-sgnb-teid-ambiguous', 1, 10): {'X2': {'MeNBtoSgNBContainer': 1, 'SgNBtoMeNBContainer': 1}},
    ('5g-handover-xnap', 1, 10): {'Xn': {'nG-RAN-Cell': 10}},
}


def placeholder_breaks(verbose):
    """0.8.1 (r290, B1) — `tshark -V` des trames malformées ou en erreur -> compte par
    conteneur nommé. Une trame n'est rangée sous un conteneur que si l'exception tombe
    dans son sous-arbre (indentation), que sa valeur est exactement `00` et que tshark
    y ouvre le type interne attendu ; sinon elle compte sous `HORS:<dernière ligne>`."""
    counts = collections.Counter()
    frames, current = [], None
    for line in verbose.splitlines():
        if line.startswith('Frame '):
            current = []
            frames.append(current)
        elif current is not None:
            current.append(line)
    for lines in frames:
        marks = [i for i, line in enumerate(lines) if line.startswith('[Malformed Packet')]
        if len(marks) != 1:
            counts['HORS:sans exception unique'] += 1
            continue
        body = [line for line in lines[:marks[0]] if line.strip()]
        last = body[-1].strip() if body else ''
        found, floor = None, None
        for i in range(len(body) - 1, -1, -1):
            indent = len(body[i]) - len(body[i].lstrip())
            if floor is not None and indent >= floor:
                continue  # pas un ancêtre de la ligne où tombe l'exception
            floor = indent
            name, _, value = body[i].strip().partition(': ')
            if name in PLACEHOLDER_CONTAINERS:
                if value == '00' and i + 1 < len(body) and body[i + 1].strip() == PLACEHOLDER_CONTAINERS[name]:
                    found = name
                break
        counts[found or f'HORS:{last}'] += 1
    return counts


# 0.8.1 (r290, B2, écart ouvert `NAS_MANIFEST_OMITS_RELEASE_ECHO`) — NAS lus par tshark
# que le manifeste n'annonce pas, déclarés et chiffrés par scénario (fonction du nombre
# d'UE). 5g-errors-quality : par UE, la PDU Session Release Command (cause 5GSM 36) dans
# un DownlinkNASTransport, puis son écho par NASNonDeliveryIndication.
def nas_unannounced(scenario_id, ues):
    if scenario_id == '5g-errors-quality':
        return {'nas': {'DL NAS Transport': 2 * ues, 'PDU Session Release Command': 2 * ues},
                'causes': {('5GSM', 'cause', 36): 2 * ues},
                'release_carriers': {'DownlinkNASTransport': ues, 'NASNonDeliveryIndication': ues}}
    return {'nas': {}, 'causes': {}, 'release_carriers': {}}


def declared_gap(seen, announced, declared):
    """Écart entre ce que lit tshark et manifeste + exclusion déclarée, clé par clé :
    {clé: (lu, attendu)}. Vide seulement si tout est égal ; un NAS non annoncé ou un
    compte en trop reste un écart."""
    total = collections.Counter(announced)
    total.update(declared)
    keys = set(seen) | set(total)
    return {key: (seen.get(key), total.get(key)) for key in keys
            if key not in seen or key not in total or seen[key] != total[key]}


class MmeIdReuse(unittest.TestCase):
    """0.7.6 — `4g-mme-id-reuse` (cœur 7599102717 §6), garde de la 2.66.6."""

    def test_two_subscribers_share_one_mme_id_without_mobility(self):
        pcaps, doc = _generated('4g-mme-id-reuse')
        self.assertEqual(check.check_pcap(pcaps['S1-MME'], 'S1-MME'), [])
        expected = doc['expected']
        self.assertEqual(expected['analyzer_sessions'], 2 * UES)
        self.assertEqual(expected['gap']['sessions_with_defect'], UES)
        self.assertEqual(doc['expected']['s1ap_messages'].get('PathSwitchRequest', 0), 0)
        self.assertFalse(any(name.startswith('Handover') for name in doc['expected']['s1ap_messages']))
        # Les deux vies d'un même i : même MME UE S1AP ID, eNB UE S1AP ID différent,
        # et la seconde ne commence qu'après la libération de la première.
        from synthpcap import gaps
        self.assertGreater(gaps.MME_ID_REUSE_GAP_MS, 1_000 + 45)

    def test_other_scenarios_are_unchanged_by_the_mme_id_parameter(self):
        """Paramètres `mme_id` et `enb_id` de `_lte_attach` : par défaut, les
        mêmes octets qu'avant pour `4g-detach`."""
        before, _ = _generated('4g-detach')
        self.assertEqual(hashlib.sha256(before['S1-MME']).hexdigest(),
                         hashlib.sha256(_generated('4g-detach')[0]['S1-MME']).hexdigest())


class RegistrationOnly(unittest.TestCase):
    """0.7.7 — `5g-registration-only` (cœur 7615289108, lot B1 de l'Analyzer 2.67.1)."""

    def test_no_context_opens_a_pdu_session(self):
        pcaps, doc = _generated('5g-registration-only')
        self.assertEqual(check.check_pcap(pcaps['N2'], 'N2'), [])
        expected = doc['expected']
        self.assertEqual(expected['analyzer_sessions'], UES)
        self.assertEqual(expected['signalling_sessions'], UES)
        self.assertEqual(expected['analyzer_sessions_before_b1'], 0)
        ngap = expected['ngap_messages']
        self.assertFalse(any(name.startswith('PDUSession') for name in ngap))
        self.assertNotIn('PDU Session Establishment Request', expected['nas_messages'])
        # Chaque contexte porte exactement les messages NGAP de son chemin.
        per_context = sum(context['ngap_messages'] for context in expected['signalling_contexts'])
        self.assertEqual(per_context, sum(ngap.values()) - ngap['NGSetupRequest'] - ngap['NGSetupResponse'])
        self.assertEqual(expected['nas_messages']['Registration Reject'], UES // 2)


class LteAppMix(unittest.TestCase):
    """0.7.8 — `4g-app-mix` (cœur 7617382611, Ordre 11, Analyzer 2.67.2)."""

    def test_flows_ride_lte_gpdus_on_s1u(self):
        pcaps, doc = _generated('4g-app-mix')
        for interface in ('S1-MME', 'S11', 'S1-U'):
            self.assertEqual(check.check_pcap(pcaps[interface], interface), [])
        self.assertEqual(doc['technology'], 'LTE')
        expected = doc['expected']
        self.assertEqual(expected['analyzer_sessions'], UES)
        self.assertEqual(expected['lte_flows'], UES * 18)
        self.assertEqual(len(expected['classification']['flows']), 18)
        # G-PDU LTE : en-tête GTP-U de 8 octets, sans extension (pas de PDU Session Container).
        records = _records(pcaps['S1-U'])
        self.assertTrue(records)
        for _, frame in records[:20]:
            gtpu = frame[14 + 20 + 8:]
            self.assertEqual((gtpu[0], gtpu[1]), (0x30, 0xFF))

    def test_n6_app_mix_is_unchanged_by_the_sender(self):
        """0.7.8 — `_Flow` prend un émetteur ; par défaut N3 : mêmes octets."""
        pcaps, _ = _generated('n6-app-mix')
        again, _ = _generated('n6-app-mix')
        self.assertEqual(hashlib.sha256(pcaps['N3']).hexdigest(), hashlib.sha256(again['N3']).hexdigest())


class NodeMessages(unittest.TestCase):
    """0.7.9 — `5g-node-messages` (cœur 7619243151, lot NGAP-1 de l'Analyzer 2.67.3)."""

    def test_node_messages_carry_no_ue_identity(self):
        pcaps, doc = _generated('5g-node-messages')
        self.assertEqual(check.check_pcap(pcaps['N2'], 'N2'), [])
        expected = doc['expected']
        self.assertEqual(expected['node_message_count'], 8)
        for name, count in expected['node_messages'].items():
            self.assertEqual(expected['ngap_messages'][name], count, name)
        names = [name for name, _ in _ngap_pdus(pcaps['N2'])]
        for name in expected['node_messages']:
            self.assertIn(name, names)


class PduModify(unittest.TestCase):
    """0.7.10 — `5g-pdu-modify` (cœur 7619243151, lot NGAP-2 de l'Analyzer 2.67.4)."""

    def test_modify_outcomes_alternate(self):
        pcaps, doc = _generated('5g-pdu-modify')
        self.assertEqual(check.check_pcap(pcaps['N2'], 'N2'), [])
        expected = doc['expected']
        self.assertEqual(expected['pdu_modify'], {'success': UES // 2, 'failure': UES - UES // 2})
        self.assertEqual(expected['pdu_modify_indication'], {'success': UES, 'failure': 0})
        ngap = expected['ngap_messages']
        for name in ('PDUSessionResourceModifyRequest', 'PDUSessionResourceModifyResponse',
                     'PDUSessionResourceModifyIndication', 'PDUSessionResourceModifyConfirm'):
            self.assertEqual(ngap[name], UES, name)


class Paging(unittest.TestCase):
    """0.7.11 — `5g-paging` (cœur 7621435460, lot Paging de l'Analyzer 2.67.5)."""

    def test_even_ues_answer_the_paging(self):
        pcaps, doc = _generated('5g-paging')
        self.assertEqual(check.check_pcap(pcaps['N2'], 'N2'), [])
        expected = doc['expected']
        self.assertEqual(expected['paging'], {'answered': (UES + 1) // 2, 'unanswered': UES // 2})
        self.assertEqual(expected['ngap_messages']['Paging'], UES)
        self.assertEqual(expected['nas_messages']['Service Request'], (UES + 1) // 2)


class UeContext(unittest.TestCase):
    """0.7.12 — `5g-ue-context` (cœur 7619243151, lot NGAP-3 de l'Analyzer 2.67.6)."""

    def test_ue_context_procedures(self):
        pcaps, doc = _generated('5g-ue-context')
        self.assertEqual(check.check_pcap(pcaps['N2'], 'N2'), [])
        expected = doc['expected']
        self.assertEqual(expected['ue_context_modification'], {'success': (UES + 1) // 2, 'failure': UES // 2})
        ngap = expected['ngap_messages']
        self.assertEqual(ngap['RRCInactiveTransitionReport'], 2 * UES)
        for name in ('UEContextSuspendRequest', 'UEContextSuspendResponse', 'UEContextResumeRequest',
                     'UEContextResumeResponse', 'UEContextModificationRequest'):
            self.assertEqual(ngap[name], UES, name)


class HandoverN2Full(unittest.TestCase):
    """0.7.13 — `5g-handover-n2-full` (cœur 7622803491, lot NGAP-5 de l'Analyzer 2.67.7)."""

    def test_status_transfers_and_success_are_present(self):
        pcaps, doc = _generated('5g-handover-n2-full')
        self.assertEqual(check.check_pcap(pcaps['N2'], 'N2'), [])
        ngap = doc['expected']['ngap_messages']
        for name in ('UplinkRANStatusTransfer', 'DownlinkRANStatusTransfer', 'HandoverSuccess', 'HandoverNotify'):
            self.assertEqual(ngap[name], UES, name)


class AmfIdReuse(unittest.TestCase):
    """0.7.14 — `5g-amf-id-reuse` (cœur 7623258915, garde de la continuité HO N2)."""

    def test_reused_amf_id_without_mobility(self):
        pcaps, doc = _generated('5g-amf-id-reuse')
        self.assertEqual(check.check_pcap(pcaps['N2'], 'N2'), [])
        expected = doc['expected']
        self.assertEqual(expected['analyzer_sessions'], 2 * UES)
        self.assertFalse(any(name.startswith('Handover') for name in expected['ngap_messages']))


class RtpImpaired(unittest.TestCase):
    """0.7.5 — `ims-rtp-impaired` (cœur 7598261662 point 5)."""

    def test_each_family_gives_its_exact_loss_and_jitter(self):
        from synthpcap import rtp_impaired as R
        files, doc = generate.generate('ims-rtp-impaired', 7, 10)
        self.assertEqual(check.check_pcap(files['IMS'][1], 'IMS'), [])
        flows = doc['expected']['rtp']['flows']
        self.assertEqual(len(flows), 10)
        impaired = {f['family']: f for f in flows if f['direction'] == 'caller_to_callee'}
        self.assertEqual(set(impaired), set(R.FAMILIES))
        for flow in flows:
            self.assertEqual((flow['codec_payload_type'], flow['jitter_clock_rate_hz']), (116, 16_000))
            self.assertEqual(flow['sent'], R.PACKETS_PER_FLOW)
        for flow in (f for f in flows if f['family'] == 'clean'):
            self.assertEqual((flow['packets'], flow['loss_count'], flow['jitter_ns']), (250, 0, 0))
        self.assertEqual((impaired['loss']['packets'], impaired['loss']['loss_count']), (242, 8))
        self.assertEqual(impaired['loss']['jitter_ns'], 0)
        self.assertEqual((impaired['reorder']['loss_count'], impaired['reorder']['loss_apparent']), (0, 0))
        self.assertGreater(impaired['reorder']['jitter_ns'], 0)
        self.assertEqual(impaired['jitter']['jitter_rtp_ticks'], 112)
        self.assertEqual(impaired['jitter']['jitter_ns'], 7_000_000)
        self.assertEqual((impaired['loss_jitter']['loss_count'], impaired['loss_jitter']['packets']), (8, 242))

    def test_model_follows_the_decoder_sequence_rules(self):
        """Mêmes règles que `decoder-rtp` (RFC 3550 annexe A.1) : passage par
        0xFFFF, désordre, saut isolé hors de la suite, reprise confirmée."""
        from synthpcap.rtp_impaired import expected_flow
        flow = lambda seqs: expected_flow([(i * 20_000, s, i * 320) for i, s in enumerate(seqs)])
        self.assertEqual((flow([65534, 65535, 0, 1])['expected_packets'], flow([65534, 65535, 0, 1])['loss_count']), (4, 0))
        self.assertEqual(flow([1, 2, 4, 3, 5])['loss_count'], 0)
        self.assertEqual(flow([1, 2, 5])['loss_count'], 2)
        isolated = flow([1, 2, 3, 40000, 4, 5])
        self.assertEqual((isolated['packets'], isolated['expected_packets'], isolated['loss_count']), (6, 5, 0))
        resumed = flow([1, 2, 3, 40000, 40001, 40002])
        self.assertEqual((resumed['expected_packets'], resumed['loss_count']), (6, 0))
        # Gigue : écart signé, moyenne /16 tronquée vers zéro (Rust).
        self.assertEqual(expected_flow([(0, 1, 0), (30_000, 2, 320)])['jitter_rtp_ticks'], 10)


@unittest.skipIf(shutil.which('tshark') is None, 'tshark absent : oracle indépendant non exécuté')
class OracleGuards(unittest.TestCase):
    """0.8.1 (cœur OIRAN-POLARIS #17 r290) — gardes de l'oracle tshark : une trame
    malformée hors d'un conteneur nommé et un NAS non annoncé restent rouges."""

    def test_a_malformed_frame_outside_a_named_container_stays_red(self):
        tmp = tempfile.mkdtemp()
        try:
            files, _ = generate.generate('4g-handover-x2ap', 7, UES)
            path = os.path.join(tmp, 'X2.pcap')
            with open(path, 'wb') as handle:
                handle.write(files['X2'][1])
            text = subprocess.run(['tshark', '-r', path, '-V', '-Y', 'frame.number == 1'], check=True,
                                  capture_output=True, text=True).stdout
            self.assertEqual(dict(placeholder_breaks(text)), {'rRC-Context': 1})
            # Le conteneur ne porte plus le seul octet `00` : rouge.
            changed = text.replace('rRC-Context: 00\n', 'rRC-Context: 0000\n')
            self.assertNotEqual(changed, text)
            self.assertEqual(list(placeholder_breaks(changed)), ['HORS:handoverPreparationInformation-r8'])
            # L'exception tombe hors du sous-arbre du conteneur : rouge.
            mark = text.index('[Malformed Packet')
            outside = text[:mark] + '        sctp.chunk_length: 999\n' + text[mark:]
            self.assertEqual(list(placeholder_breaks(outside)), ['HORS:sctp.chunk_length: 999'])
            # Une erreur sans exception de dissection : rouge.
            plain = '\n'.join(line for line in text.splitlines() if not line.startswith('[Malformed Packet'))
            self.assertEqual(list(placeholder_breaks(plain)), ['HORS:sans exception unique'])
        finally:
            shutil.rmtree(tmp)

    def test_an_unannounced_nas_stays_red(self):
        declared = nas_unannounced('5g-errors-quality', UES)
        announced = {'DL NAS Transport': UES, 'Registration Request': UES}
        seen = collections.Counter({'DL NAS Transport': 3 * UES, 'Registration Request': UES,
                                    'PDU Session Release Command': 2 * UES})
        self.assertEqual(declared_gap(seen, announced, declared['nas']), {})
        # Un NAS que ni le manifeste ni l'exclusion n'annoncent.
        extra = seen + collections.Counter({'Deregistration Request (UE originating)': 1})
        self.assertEqual(declared_gap(extra, announced, declared['nas']),
                         {'Deregistration Request (UE originating)': (1, None)})
        # Un compte au-delà de l'exclusion chiffrée.
        more = seen + collections.Counter({'PDU Session Release Command': 1})
        self.assertEqual(declared_gap(more, announced, declared['nas']),
                         {'PDU Session Release Command': (2 * UES + 1, 2 * UES)})
        # L'exclusion ne vaut que pour son scénario.
        other = nas_unannounced('5g-pdu-release-second', UES)
        self.assertNotEqual(declared_gap(seen, announced, other['nas']), {})


class TsharkOracle(unittest.TestCase):
    def _fields(self, path, *fields, display_filter=None):
        # 0.7.0 — NAS EPS lu en clair : sans cette préférence, tshark attend un ESM
        # autonome protégé et lit le quartet EBI d'un ESM en clair comme un en-tête
        # de sécurité (TS 24.301 §9.3.1 : c'est l'EBI ; `decoder-nas` le lit ainsi).
        cmd = ['tshark', '-o', 'nas-eps.dissect_plain:TRUE'] + self._esp_prefs() + ['-r', path, '-T', 'fields']
        for field in fields:
            cmd += ['-e', field]
        if display_filter:
            cmd += ['-Y', display_filter]
        out = subprocess.run(cmd, check=True, capture_output=True, text=True, env=self._esp_env()).stdout
        return [line.split('\t') for line in out.splitlines()]

    # 0.9.0 — banc IPsec : tshark déchiffre l'ESP avec les SA publiques du
    # manifeste (table `esp_sa` dans un profil temporaire), ICV vérifié.
    _esp_config = None

    def _esp_prefs(self):
        return ['-o', 'esp.enable_encryption_decode:TRUE', '-o', 'esp.enable_authentication_check:TRUE'] \
            if self._esp_config else []

    def _esp_env(self):
        return dict(os.environ, XDG_CONFIG_HOME=self._esp_config) if self._esp_config else None

    def _use_esp_sas(self, tmp, doc):
        self._esp_config = None
        sas = doc['expected'].get('ipsec', {}).get('sas')
        if sas:
            self._esp_config = os.path.join(tmp, 'xdg')
            os.makedirs(os.path.join(self._esp_config, 'wireshark'), exist_ok=True)
            with open(os.path.join(self._esp_config, 'wireshark', 'esp_sa'), 'w') as handle:
                handle.write(esp_sa_table(sas))

    def test_tshark_reads_rtp_flows_as_the_manifest_says(self):
        """0.7.5 — tshark lit chaque flux RTP de `ims-rtp-impaired` (via le SDP) :
        paquets et pertes égaux au manifeste ; gigue RFC 3550 recalculée en
        flottant depuis ses champs, égale au modèle à 0,1 ms près hors désordre
        (le décodeur tronque ses divisions : écart déclaré pour `reorder`)."""
        tmp = tempfile.mkdtemp()
        try:
            files, doc = generate.generate('ims-rtp-impaired', 7, 10)
            path = os.path.join(tmp, 'IMS.pcap')
            with open(path, 'wb') as handle:
                handle.write(files['IMS'][1])
            out = subprocess.run(['tshark', '-r', path, '-q', '-z', 'rtp,streams'], check=True,
                                 capture_output=True, text=True).stdout
            streams = {}
            for line in out.splitlines():
                cols = line.split()
                # Début, fin, source, port, destination, port, SSRC, charge, paquets, pertes…
                if len(cols) > 9 and cols[7] == 'AMR-WB':
                    streams[(int(cols[3]), int(cols[5]))] = (int(cols[8]), int(cols[9]))
            rows = self._fields(path, 'frame.time_epoch', 'udp.srcport', 'udp.dstport', 'rtp.timestamp',
                                display_filter='rtp')
            packets = collections.defaultdict(list)
            for t, sport, dport, ts in rows:
                packets[(int(sport), int(dport))].append((float(t), int(ts)))
            for flow in doc['expected']['rtp']['flows']:
                key = (flow['source_port'], flow['destination_port'])
                self.assertEqual(streams[key], (flow['packets'], flow['loss_count']), key)
                jitter, previous = 0.0, None
                for t, ts in packets[key]:
                    if previous:
                        d = (t - previous[0]) * 16_000 - (ts - previous[1])
                        jitter += (abs(d) - jitter) / 16
                    previous = (t, ts)
                if flow['family'] != 'reorder':
                    self.assertLess(abs(jitter / 16 - flow['jitter_ns'] / 1e6), 0.1, flow)
        finally:
            shutil.rmtree(tmp)

    def test_tshark_counts_equal_manifest(self):
        tmp = tempfile.mkdtemp()
        try:
            for scenario_id in SCENARIOS:
                # 0.8.0 — un sous-test par scénario : un échec n'arrête plus le contrôle
                # des scénarios suivants (le KeyError S1-U masquait tout depuis 0.7.8).
                with self.subTest(scenario=scenario_id):
                    pcaps, doc = _generated(scenario_id)
                    self._use_esp_sas(tmp, doc)
                    planes = _plane_of(doc)
                    ngap, nas, causes, n6 = collections.Counter(), collections.Counter(), collections.Counter(), {}
                    sip, s1ap, gtpv2 = collections.Counter(), collections.Counter(), collections.Counter()
                    release_carriers = collections.Counter()
                    declared = nas_unannounced(scenario_id, UES)
                    for interface, pcap in pcaps.items():
                        path = os.path.join(tmp, f'{scenario_id}-{interface}.pcap')
                        with open(path, 'wb') as handle:
                            handle.write(pcap)
                        where = (scenario_id, interface)
                        # 0.8.1 (r290, B1) — une trame malformée n'est admise que dans un
                        # conteneur nommé, au compte fixé ; toute autre reste un écart.
                        self.assertEqual(dict(self._malformed(path)),
                                         PLACEHOLDER_BREAKS.get((scenario_id, 7, UES), {}).get(interface, {}), where)
                        # Un fichier = une interface : ni GTP-U dans N2, ni NGAP dans N3.
                        other = {'N2': 'gtp || sip || s1ap || gtpv2 || pfcp', 'N3': 'ngap || sip || s1ap || gtpv2 || pfcp',
                                 'IMS': 'ngap || gtp || s1ap || gtpv2 || pfcp', 'S1-MME': 'ngap || gtp || sip || gtpv2 || pfcp',
                                 'S11': 'ngap || gtp || sip || s1ap || pfcp', 'N4': 'ngap || gtp || sip || s1ap || gtpv2',
                                 'N6': 'ngap || gtp || s1ap || gtpv2 || pfcp',
                                 # 0.8.0 — S1-U (0.7.8) manquait : KeyError déjà en 0.7.19.
                                 'S1-U': 'ngap || sip || s1ap || gtpv2 || pfcp',
                                 # 0.8.0 — le SBI (h2c, TCP 7777) du banc NAS.
                                 'SBI': 'ngap || gtp || sip || s1ap || gtpv2 || pfcp',
                                 # 0.8.1 (r290, A) — X2 et Xn manquaient : KeyError caché.
                                 'X2': 'ngap || gtp || sip || s1ap || gtpv2 || pfcp || xnap',
                                 'Xn': 'ngap || gtp || sip || s1ap || gtpv2 || pfcp || x2ap'}[planes.get(interface, interface)]
                        self.assertEqual(self._fields(path, 'frame.number', display_filter=other), [], where)
                        # 0.9.2 — une copie coupée n'est pas comptée une seconde fois.
                        if f'{interface}.pcap' in _copies(doc):
                            continue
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
                        # 0.8.1 (r290, A) — causes NGAP `misc` et `protocol`.
                        for kind, names in (('misc', NGAP_MISC_CAUSES), ('protocol', NGAP_PROTOCOL_CAUSES)):
                            for (value,) in self._fields(path, f'ngap.{kind}'):
                                for index in filter(None, value.split(',')):
                                    causes[('NGAP', kind, names[int(index)])] += 1
                        for (info,) in self._fields(path, '_ws.col.Info', display_filter='nas_5gs.sm.message_type == 0xd3'):
                            release_carriers[info.split(',')[0]] += 1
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
                        # 0.7.0 — Service Request EPS en forme courte (en-tête 12) : sans type de message.
                        for (value,) in self._fields(path, 'nas_eps.security_header_type'):
                            for v in filter(None, value.split(',')):
                                if int(v, 0) == 12:
                                    nas['EPS Service Request'] += 1
                        for emm, esm in self._fields(path, 'nas_eps.nas_msg_emm_type', 'nas_eps.nas_msg_esm_type'):
                            for value in filter(None, emm.split(',')):
                                nas[EPS_EMM_NAMES[int(value, 16)]] += 1
                            for value in filter(None, esm.split(',')):
                                nas[EPS_ESM_NAMES[int(value, 16)]] += 1
                        for (value,) in self._fields(path, 'gtpv2.message_type', display_filter='gtpv2'):
                            gtpv2[GTPV2_NAMES[int(value)]] += 1
                        for method, status in self._fields(path, 'sip.Method', 'sip.Status-Code', display_filter='sip'):
                            sip[method or status] += 1
                        by_transport = 'classification' in doc['expected']
                        # 0.9.0 — `N3-esp` est la copie sous ESP du N3 (pour la sonde
                        # ADDITIONAL, qui ne déchiffre pas) : tshark la déchiffre, ses
                        # volumes doubleraient ceux du N3. `IpsecEspBench` la contrôle.
                        if planes.get(interface, interface) != interface:
                            continue
                        for category, values in self._n6_from_tshark(path, by_transport).items():
                            entry = n6.setdefault(category, collections.Counter())
                            entry.update(values)
                    self.assertEqual(dict(ngap), doc['expected']['ngap_messages'], scenario_id)
                    expected_nas = doc['expected']['nas_messages']
                    if doc['identities']['nas_security'].startswith('bench'):
                        # 0.8.0 — tshark ne lit que les NAS en clair et le Security
                        # Mode Command (intégrité seule) ; les NAS chiffrés lui
                        # restent opaques, l'Analyzer les compte (`nas_security`).
                        visible = {'Registration Request', 'Authentication Request', 'Authentication Response',
                                   'Security Mode Command'}
                        expected_nas = {name: count for name, count in expected_nas.items() if name in visible}
                    # 0.8.1 (r290, B2) — manifeste + exclusion déclarée, comparés exactement.
                    self.assertEqual(declared_gap(nas, expected_nas, declared['nas']), {}, scenario_id)
                    if declared['release_carriers']:
                        self.assertEqual(dict(release_carriers), declared['release_carriers'], scenario_id)
                    expected = {(c['domain'], c['kind'], c['value']): c['count'] for c in doc['expected']['causes']}
                    self.assertEqual(declared_gap(causes, expected, declared['causes']), {}, scenario_id)
                    self.assertEqual(dict(s1ap), doc['expected']['s1ap_messages'], scenario_id)
                    self.assertEqual(dict(gtpv2), doc['expected']['gtpv2_messages'], scenario_id)
                    self.assertEqual({k: dict(v) for k, v in n6.items()}, doc['expected']['n6'], scenario_id)
                    self.assertEqual(dict(sip), doc['expected']['sip_messages'], scenario_id)
                    if 'tcp' in doc['expected']:
                        self.assertEqual(self._tcp_from_tshark(tmp, scenario_id, pcaps), doc['expected']['tcp']['tshark'],
                                         scenario_id)
        finally:
            self._esp_config = None
            shutil.rmtree(tmp)

    def _malformed(self, path):
        """0.8.1 (r290, B1) — trames malformées ou en erreur, rangées par conteneur nommé."""
        cmd = ['tshark', '-o', 'nas-eps.dissect_plain:TRUE'] + self._esp_prefs() + ['-r', path, '-V',
               '-Y', '_ws.malformed || _ws.expert.severity >= error']
        return placeholder_breaks(subprocess.run(cmd, check=True, capture_output=True, text=True,
                                                 env=self._esp_env()).stdout)

    def test_placeholder_breaks_at_the_default_generation(self):
        """0.8.1 (r290, B1) — mêmes conteneurs, compte fixé, à la génération par défaut
        de `generate.py` (graine 1, 10 UE)."""
        tmp = tempfile.mkdtemp()
        try:
            for (scenario_id, seed, ues), by_interface in PLACEHOLDER_BREAKS.items():
                if (seed, ues) != (1, 10):
                    continue
                files, _ = generate.generate(scenario_id, seed, ues)
                for interface, (_, pcap) in files.items():
                    path = os.path.join(tmp, f'{scenario_id}-{interface}.pcap')
                    with open(path, 'wb') as handle:
                        handle.write(pcap)
                    self.assertEqual(dict(self._malformed(path)), by_interface.get(interface, {}),
                                     (scenario_id, interface))
        finally:
            shutil.rmtree(tmp)

    def _tcp_from_tshark(self, tmp, scenario_id, pcaps):
        """0.7.1 — compteurs d'analyse TCP de tshark sur le fichier N3."""
        path = os.path.join(tmp, f'{scenario_id}-N3.pcap')
        fields = {'retransmission': 'tcp.analysis.retransmission', 'out_of_order': 'tcp.analysis.out_of_order',
                  'duplicate_ack': 'tcp.analysis.duplicate_ack', 'zero_window': 'tcp.analysis.zero_window',
                  'window_update': 'tcp.analysis.window_update', 'reset': 'tcp.flags.reset == 1'}
        return {name: len(self._fields(path, 'frame.number', display_filter=flt)) for name, flt in fields.items()}

    def _n6_from_tshark(self, path, by_transport=False):
        """Volumes N6 relus par tshark : sens d'après l'IP externe (vers l'UPF
        = montant), catégorie d'après le protocole interne, octets = longueur
        de l'IP interne (dernière valeur de `ip.len`)."""
        from synthpcap.fiction import SGW_U_IP, UPF_N3_IP
        # 0.8.0 — sur S1-U (0.7.8), le sens montant va au SGW-U, pas à l'UPF :
        # caché jusqu'ici par l'absence d'entrée S1-U (KeyError).
        # 0.7.2 — `n6-app-mix` journalise par transport (tcp, udp).
        categories = {'17': 'udp', '6': 'tcp', '50': 'esp'} if by_transport else {'17': 'dns', '6': 'https', '1': 'icmp'}
        n6 = {}
        for outer_dst, lengths, protos in self._fields(path, 'ip.dst', 'ip.len', 'ip.proto', display_filter='gtp'):
            way = 'ul' if outer_dst.split(',')[0] in (UPF_N3_IP, SGW_U_IP) else 'dl'
            category = categories[protos.split(',')[-1]]
            entry = n6.setdefault(category, {'ul_packets': 0, 'dl_packets': 0, 'ul_bytes': 0, 'dl_bytes': 0})
            entry[f'{way}_packets'] += 1
            entry[f'{way}_bytes'] += int(lengths.split(',')[-1])
        return n6

class ErrorsQuality(unittest.TestCase):
    """0.7.15 — `5g-errors-quality` (cœur 7623258915, lot 6 de l'Analyzer 2.67.9)."""

    def test_error_and_quality_messages(self):
        pcaps, doc = _generated('5g-errors-quality')
        self.assertEqual(check.check_pcap(pcaps['N2'], 'N2'), [])
        ngap = doc['expected']['ngap_messages']
        for name in ('ErrorIndication', 'NASNonDeliveryIndication', 'PDUSessionResourceNotify',
                     'SecondaryRATDataUsageReport'):
            self.assertEqual(ngap[name], UES, name)
        reports = [value for name, value in _ngap_pdus(pcaps['N2']) if name == 'SecondaryRATDataUsageReport']
        self.assertEqual(len(reports), UES)

class HandoverX2ap(unittest.TestCase):
    """0.7.16 — `4g-handover-x2ap` (cœur 7626289512, lot X2-1 de l'Analyzer)."""

    def test_x2ap_messages_and_reused_ids(self):
        pcaps, doc = _generated('4g-handover-x2ap')
        for interface in ('X2', 'S1-MME', 'S11'):
            self.assertEqual(check.check_pcap(pcaps[interface], interface), [], interface)
        expected = doc['expected']
        self.assertEqual(expected['analyzer_sessions'], UES)
        x2 = expected['x2ap_messages']
        self.assertEqual(x2['HandoverRequest'], UES)
        prep = expected['handover_x2ap']['preparation']
        self.assertEqual(prep['success'] + prep['failure'], UES)
        self.assertEqual(x2.get('HandoverRequestAcknowledge', 0), prep['success'])
        self.assertEqual(x2.get('HandoverPreparationFailure', 0), prep['failure'])

class EndcSgnb(unittest.TestCase):
    """0.7.17 — `4g-endc-sgnb` (cœur 7628065279, lot X2-2 de l'Analyzer)."""

    def test_sgnb_addition_with_and_without_s1_key(self):
        pcaps, doc = _generated('4g-endc-sgnb')
        for interface in ('X2', 'S1-MME', 'S11'):
            self.assertEqual(check.check_pcap(pcaps[interface], interface), [], interface)
        endc = doc['expected']['endc_sgnb']
        self.assertEqual(endc['addition']['success'] + endc['addition']['failure'], UES)
        self.assertEqual(doc['expected']['x2ap_messages']['SgNBAdditionRequest'], UES)
        self.assertEqual(len(endc['x2ap_messages_in_session']), endc['addition']['success'])

class EndcSgnbTeidAmbiguous(unittest.TestCase):
    """0.7.18 — `4g-endc-sgnb-teid-ambiguous` (cœur 7629103213, Analyzer 2.67.14)."""

    def test_one_addition_whose_teid_two_contexts_share(self):
        pcaps, doc = _generated('4g-endc-sgnb-teid-ambiguous')
        for interface in ('X2', 'S1-MME', 'S11'):
            self.assertEqual(check.check_pcap(pcaps[interface], interface), [], interface)
        expected = doc['expected']
        self.assertEqual(expected['sgnb_addition_without_unique_context'], 1)
        self.assertEqual(expected['endc_sgnb']['x2ap_messages_in_session'], [])
        self.assertEqual(expected['x2ap_messages']['SgNBAdditionRequest'], 1)

class HandoverXnap(unittest.TestCase):
    """0.7.19 — `5g-handover-xnap` (cœur 7637524716, lot Xn-1 de l'Analyzer 2.67.19)."""

    def test_xnap_messages_path_switch_and_reused_ids(self):
        pcaps, doc = _generated('5g-handover-xnap')
        for interface in ('Xn', 'N2'):
            self.assertEqual(check.check_pcap(pcaps[interface], interface), [], interface)
        expected = doc['expected']
        self.assertEqual(expected['analyzer_sessions'], UES)
        xn = expected['xnap_messages']
        self.assertEqual(xn['HandoverRequest'], UES)
        prep = expected['handover_xnap']['preparation']
        self.assertEqual(prep['success'] + prep['failure'], UES)
        self.assertEqual(expected['ngap_messages'].get('PathSwitchRequest', 0), prep['success'])



class NasCipheredBench(unittest.TestCase):
    """0.8.0 — `5g-nas-ciphered-bench` (cœur OIRAN-POLARIS #16 r286) : jeux de
    test publics seulement, NAS protégé vérifiable, SBI porteur de K_SEAF."""

    def test_milenage_matches_ts_35_208_test_set_1(self):
        from synthpcap import aka5g as K
        t = K.TEST_SET_1
        self.assertEqual(K.opc_from_op(t['K'], t['OP']), t['OPc'])
        outputs = K.milenage(t['K'], t['OPc'], t['RAND'], t['SQN'], t['AMF'])
        for name in ('f1', 'f1*', 'f2', 'f3', 'f4', 'f5', 'f5*'):
            self.assertEqual(outputs[name], t[name], name)

    def test_kdf_nea2_nia2_match_published_vectors(self):
        from synthpcap import aka5g as K
        h = bytes.fromhex
        # K_AMF : vecteurs srsRAN repris par `decoder-nas` (test_generate_k_amf).
        self.assertEqual(K.kdf(h('6c50bfa5f32a89ade1ee6c707de6dcfea0790afb6d14f9e55943aeda58334548'), 0x6D,
                               b'901700000021309', b'\x00\x00').hex(),
                         '46237ef051d6a16a3927525fa65cc39544cdfd7990b946ad796530e6d787a0da')
        # 128-NEA2, TS 33.401 annexe C.1 jeu 3 (253 bits) ; 128-NIA2, C.2 jeu 2.
        out = K.nea2(h('d3c5d592327fb11c4035c6680af8c6d1'), 0x398A59B4, 0x15, 1,
                     h('981ba6824c1bfb1ab485472029b71d808ce33e2cc3c0b5fc1f3de8a6dc66b1f0'))
        expected = h('e9fed8a63d155304d71df20bf3e82214b20ed7dad2f233dc3c22d7bdeeed8e78')
        self.assertEqual(out[:-1], expected[:-1])
        self.assertEqual(out[-1] & 0xF8, expected[-1] & 0xF8)
        self.assertEqual(K.nia2(h('d3c5d592327fb11c4035c6680af8c6d1'), 0x398A59B4, 0x1A, 1,
                                h('484583d5afe082ae')).hex(), 'b93787e6')

    def test_bench_is_reproducible_checked_and_counted(self):
        first, doc = _generated('5g-nas-ciphered-bench')
        second, _ = _generated('5g-nas-ciphered-bench')
        self.assertEqual(_digests(first), _digests(second), 'même graine, même empreinte')
        self.assertEqual(set(first), {'N2', 'N3', 'N4', 'N6', 'SBI'})
        for interface, pcap in first.items():
            self.assertEqual(check.check_pcap(pcap, interface), [], interface)
        security = doc['expected']['nas_security']
        self.assertEqual(security['ciphered_5gmm'], 5 * UES)
        self.assertEqual(security['expected_nas_deciphered'], 5 * UES)
        self.assertEqual(security['expected_nas_ciphered_no_key'], 0)
        self.assertEqual(doc['expected']['sbi_messages'], {'5g-aka-confirmation': UES, 'ue-authentications': UES})
        self.assertTrue(doc['identities']['nas_security'].startswith('bench: 5G-AKA (TS 35.208 test set 1)'))

    def test_sbi_carries_k_seaf_of_the_test_set_and_no_long_term_key(self):
        from synthpcap import aka5g as K
        pcaps, _ = _generated('5g-nas-ciphered-bench')
        sbi = pcaps['SBI']
        vector = K.authentication_vector('0010100000000000')
        self.assertIn(b'"kseaf":"', sbi)
        t = K.TEST_SET_1
        for secret in (t['K'], t['OP'], t['OPc']):
            self.assertNotIn(secret.hex().encode(), sbi, 'aucune clé longue terme dans le SBI')
        self.assertNotIn(vector['k_ausf'].hex().encode(), sbi)

    def test_tampered_mac_or_unknown_subscriber_fails(self):
        pcaps, _ = _generated('5g-nas-ciphered-bench')
        n2 = bytearray(pcaps['N2'])
        # Le premier NAS en en-tête 4 (Security Mode Complete) : un octet de
        # MAC change, le contrôle ne le vérifie plus.
        offset = bytes(n2).find(b'\x7e\x04')
        self.assertGreater(offset, 0)
        n2[offset + 2] ^= 0x01
        errors = check.check_pcap(bytes(n2), 'N2')
        self.assertTrue(any('protected NAS' in e for e in errors), errors)
        # Sans le SUCI qui le précède, un NAS protégé n'est pas vérifiable.
        protected = bytes(pcaps['N2'])[offset:offset + 9]
        pdu = G.uplink_nas_transport(1, 1, protected, 0x10)
        errors = check.check_pcap(_single_ngap_pcap(pdu))
        self.assertTrue(any('protected NAS' in e for e in errors), errors)

    def test_sbi_fiction_is_enforced(self):
        from synthpcap import http2 as H
        def sbi_pcap(body: bytes) -> bytes:
            writer = PcapWriter()
            flow = H.TcpFlow('192.0.2.10', 40000, '192.0.2.70', 7777, 1, 2)
            flow.send(writer, 0, False, H.response(1, 200, body))
            return writer.to_bytes()
        self.assertEqual(check.check_pcap(sbi_pcap(b'{"supi":"imsi-001010000000001"}'), 'SBI'), [])
        errors = check.check_pcap(sbi_pcap(b'{"supi":"imsi-208930000000001"}'), 'SBI')
        self.assertTrue(any('SUPI outside' in e for e in errors), errors)
        errors = check.check_pcap(sbi_pcap(b'{"opc":"00"}'), 'SBI')
        self.assertTrue(any('long-term' in e for e in errors), errors)
        errors = check.check_pcap(sbi_pcap(b'{"x":"http://10.1.2.3:7777"}'), 'SBI')
        self.assertTrue(any('RFC 5737' in e for e in errors), errors)

def esp_sa_table(sas) -> str:
    """0.9.0 — la table `esp_sa` de tshark pour les SA du manifeste."""
    enc = {'aes-gcm-128': 'AES-GCM with 16 octet ICV [RFC4106]', 'aes-gcm-256': 'AES-GCM with 16 octet ICV [RFC4106]',
           'aes-cbc-128': 'AES-CBC [RFC3602]'}
    auth = {'hmac-sha1-96': 'HMAC-SHA-1-96 [RFC2404]', 'hmac-sha256-128': 'HMAC-SHA-256-128 [RFC4868]'}
    return ''.join('"IPv4","*","%s","0x%08x","%s","0x%s","%s","%s"\n' % (
        sa['dst'], sa['spi'], enc[sa['enc']], sa['enc_key'], auth.get(sa.get('auth'), 'NULL'),
        '0x' + sa['auth_key'] if sa.get('auth') else '') for sa in sas)


class NasSegmentBench(unittest.TestCase):
    """0.9.2 — `5g-nas-segment-bench` (cœur OIRAN-POLARIS #17 r296, r297) :
    copies coupées du N2 et du SBI, octet pour octet, entre deux UE."""

    def test_copies_are_the_whole_files_cut_between_two_ues(self):
        pcaps, doc = _generated('5g-nas-segment-bench')
        segments = doc['expected']['segments']
        frames = lambda name: [frame for _, frame in iter_frames(pcaps[name])]
        for plane, (first, second) in segments['cuts'].items():
            first, second = first[:-len('.pcap')], second[:-len('.pcap')]
            self.assertEqual(frames(first) + frames(second), frames(plane), plane)
            self.assertTrue(frames(first) and frames(second), plane)
        # La coupure tombe entre deux attaches (contrôlé par tshark ci-dessous).
        self.assertEqual(segments['boundary_ue'], UES // 2)
        self.assertEqual(set(segments['variants']), {'A', 'B', 'C'})
        self.assertEqual(segments['variants']['C'], {'N2': ['N2-1.pcap', 'N2-2.pcap'], 'SBI': ['SBI-1.pcap', 'SBI-2.pcap']})
        for name, errors in check.check_files(pcaps, _plane_of(doc)).items():
            self.assertEqual(errors, [], name)

    def test_tshark_finds_whole_attaches_in_each_n2_copy(self):
        tmp = tempfile.mkdtemp()
        try:
            pcaps, _ = _generated('5g-nas-segment-bench')
            oracle = TsharkOracle()
            for name, ues in (('N2-1', UES // 2), ('N2-2', UES - UES // 2)):
                path = os.path.join(tmp, f'{name}.pcap')
                with open(path, 'wb') as handle:
                    handle.write(pcaps[name])
                info = collections.Counter(row[0].split(',')[0] for row in oracle._fields(path, '_ws.col.Info', display_filter='ngap'))
                self.assertEqual((info['InitialUEMessage'], info['PDUSessionResourceSetupResponse']), (ues, ues), (name, dict(info)))
        finally:
            shutil.rmtree(tmp)


class IpsecEspBench(unittest.TestCase):
    """0.9.0 — `ipsec-esp-bench` (cœur OIRAN-POLARIS #17 r294 §4) : vecteurs
    publics seulement, ESP vérifiable par le contrôle et par tshark."""

    # Les vecteurs publics, recopiés de leur source (RFC 3602 §4 cas 1 et 2 ;
    # [GCM] cas 3 ; draft-mcgrew-gcm-test-01 paquets 3 et 1 ; RFC 2202 cas 1 ;
    # RFC 4868 AUTH256-1).
    PUBLIC = {
        0x1001: ('feffe9928665731c6d6a8f9467308308cafebabe', None),
        0x1002: ('abbccddef00112233445566778899aababbccddef00112233445566778899aab11223344', None),
        0x1003: ('06a9214036b8a15b512e03d534120006', '0b' * 20),
        0x1004: ('c286696d887c9aa0611bbb3e2025a45a', '0b' * 32),
        0x1005: ('4c80cdefbb5d10da906ac73c3613a634' '2e443b68', None),
        0x1006: ('4c80cdefbb5d10da906ac73c3613a634' '2e443b68', None),
    }

    def test_keys_are_the_public_vectors_and_the_lines_are_the_analyzer_format(self):
        _, doc = _generated('ipsec-esp-bench')
        sas = doc['expected']['ipsec']['sas']
        self.assertEqual({sa['spi']: (sa['enc_key'], sa.get('auth_key')) for sa in sas}, self.PUBLIC)
        line = sas[2]['line']
        self.assertEqual(line, 'spi=0x00001003 dst=192.0.2.10 mode=tunnel enc=aes-cbc-128 '
                               'enc_key=06a9214036b8a15b512e03d534120006 auth=hmac-sha1-96 auth_key=' + '0b' * 20)
        self.assertTrue(doc['identities']['ipsec'].startswith('bench: ESP tunnel (RFC 4303)'))

    def test_counts_follow_the_written_packets(self):
        pcaps, doc = _generated('ipsec-esp-bench')
        ipsec = doc['expected']['ipsec']
        self.assertEqual(set(pcaps), {'N2-esp-gcm', 'N2-esp-cbc', 'N3', 'N3-esp', 'N4', 'N6', 'SBI-1', 'SBI-2'})
        # 0.9.1 — chaque segment SBI porte les UE de son segment N2.
        self.assertEqual(ipsec['segments'], {'N2': ['N2-esp-gcm.pcap', 'N2-esp-cbc.pcap'], 'SBI': ['SBI-1.pcap', 'SBI-2.pcap']})
        frames = lambda name: [frame for _, frame in iter_frames(pcaps[name])]
        n2 = frames('N2-esp-gcm') + frames('N2-esp-cbc')
        esp = [frame[34:] for frame in n2 if frame[23] == 50]
        control = ipsec['control']
        self.assertEqual(len(esp), control['esp_seen'])
        self.assertEqual(sum(1 for frame in n2 if frame[23] == 17), control['ike_seen'])
        self.assertEqual(sum(1 for body in esp if body[:4] == struct.pack('!I', ipsec['no_sa_spi'])), control['esp_no_sa'])
        heads = [body[:8] for body in esp if body[:4] != struct.pack('!I', ipsec['no_sa_spi'])]
        self.assertEqual(len(heads) - len(set(heads)), control['esp_replay_dropped'])
        self.assertEqual(control['esp_decrypted'], sum(doc['expected']['ngap_messages'].values()))
        self.assertEqual(control['esp_seen'], control['esp_decrypted'] + control['esp_auth_failed']
                         + control['esp_no_sa'] + control['esp_replay_dropped'])
        self.assertEqual(ipsec['additional']['esp_seen'], len(frames('N3-esp')))
        self.assertEqual(len(frames('N3-esp')), len(frames('N3')))

    def test_checker_refuses_an_undeclared_corruption_an_unknown_spi_and_a_filler_change(self):
        pcaps, doc = _generated('ipsec-esp-bench')
        planes = _plane_of(doc)
        def mutated(name, predicate, change):
            data = bytearray(pcaps[name])
            off = 24
            for _, frame in iter_frames(pcaps[name]):
                if predicate(frame):
                    change(data, off + 16)
                    return dict(pcaps, **{name: bytes(data)})
                off += 16 + len(frame)
            raise AssertionError('no frame')
        esp_of = lambda spi: lambda frame: frame[23] == 50 and frame[34:38] == struct.pack('!I', spi)
        def flip(at):
            def change(data, start):
                data[start + 34 + at] ^= 0x01
            return change
        def errors(files):
            return [e for found in check.check_files(files, planes).values() for e in found]
        self.assertEqual(errors(pcaps), [])
        # Un octet du chiffré (et non le dernier de l'ICV) : ICV faux non déclaré.
        found = errors(mutated('N2-esp-cbc', esp_of(0x1003), flip(30)))
        self.assertTrue(any('not the bench corruption' in e for e in found), found)
        found = errors(mutated('N2-esp-gcm', esp_of(0x1001), flip(3)))
        self.assertTrue(any('has no bench SA' in e for e in found), found)
        found = errors(mutated('N2-esp-gcm', esp_of(0xDEAD), flip(12)))
        self.assertTrue(any('more than the bench filler' in e for e in found), found)
        found = errors(mutated('N2-esp-gcm', lambda frame: frame[23] == 17, flip(8 + 18)))
        self.assertTrue(any('IKE other than' in e for e in found), found)

    def test_tshark_opens_every_esp_packet_with_the_public_sas(self):
        tmp = tempfile.mkdtemp()
        try:
            pcaps, doc = _generated('ipsec-esp-bench')
            ipsec = doc['expected']['ipsec']
            oracle = TsharkOracle()
            oracle._use_esp_sas(tmp, doc)
            good = bad = ike = no_sa = 0
            ngap = collections.Counter()
            seen = collections.Counter()
            # 0.9.1 — chaque fichier porte des attaches entières : UES // 2
            # dans le premier, le reste dans le second.
            whole = {'N2-esp-gcm': UES // 2, 'N2-esp-cbc': UES - UES // 2}
            for name in ('N2-esp-gcm', 'N2-esp-cbc'):
                path = os.path.join(tmp, f'{name}.pcap')
                with open(path, 'wb') as handle:
                    handle.write(pcaps[name])
                for spi, seq, icv_good, icv_bad, isakmp in oracle._fields(
                        path, 'esp.spi', 'esp.sequence', 'esp.icv_good', 'esp.icv_bad', 'isakmp.ispi'):
                    ike += bool(isakmp)
                    no_sa += spi == f'0x{ipsec["no_sa_spi"]:08x}'
                    good += icv_good == '1'
                    bad += icv_bad == '1'
                    if icv_good == '1':
                        seen[(spi, seq)] += 1
                in_file = collections.Counter(row[0].split(',')[0] for row in oracle._fields(
                    path, '_ws.col.Info', display_filter='ngap && esp.icv_good == 1'))
                for first, last in (('InitialUEMessage', 'PDUSessionResourceSetupResponse'),):
                    self.assertEqual((in_file[first], in_file[last]), (whole[name], whole[name]), (name, dict(in_file)))
                ngap.update(in_file)
            control = ipsec['control']
            self.assertEqual((ike, no_sa, bad), (control['ike_seen'], control['esp_no_sa'], control['esp_auth_failed']))
            self.assertEqual(sum(count - 1 for count in seen.values()), control['esp_replay_dropped'])
            self.assertEqual(good - control['esp_replay_dropped'], control['esp_decrypted'])
            self.assertEqual(dict(ngap), doc['expected']['ngap_messages'])
            path = os.path.join(tmp, 'N3-esp.pcap')
            with open(path, 'wb') as handle:
                handle.write(pcaps['N3-esp'])
            rows = oracle._fields(path, 'esp.icv_good', 'gtp.teid')
            self.assertEqual(len(rows), ipsec['additional']['esp_seen'])
            self.assertTrue(all(icv == '1' and teid for icv, teid in rows), rows)
        finally:
            shutil.rmtree(tmp)


if __name__ == '__main__':
    unittest.main()

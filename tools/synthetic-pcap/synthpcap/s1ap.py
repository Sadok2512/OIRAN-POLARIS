"""Messages S1AP (TS 36.413) encodés en APER par pycrate depuis le module
ASN.1 officiel. Valeurs fictives : PLMN 001/01, IPv4 RFC 5737, clé de
sécurité nulle, conteneurs transparents RRC minimaux.
"""
from pycrate_asn1dir import RRCLTE, S1AP

from .fiction import TEST_PLMN_BYTES
from .pcapw import ipv4_bytes

_PDU = S1AP.S1AP_PDU_Descriptions.S1AP_PDU
_IES = S1AP.S1AP_IEs

MME_NAME = 'SYNTH-MME-1'
MMEGI = 0x8001
MMEC = 1
TAC = b'\x00\x01'


def encode_pdu(value) -> bytes:
    _PDU.set_val(value)
    return _PDU.to_aper()


def _encode_ie(type_name: str, value) -> bytes:
    t = getattr(_IES, type_name.replace('-', '_'))
    t.set_val(value)
    return t.to_aper()


def _ie(ie_id: int, crit: str, type_name: str, value) -> dict:
    return {'id': ie_id, 'criticality': crit, 'value': (type_name, value)}


def _initiating(code: int, name: str, ies: list, crit: str = 'reject'):
    return ('initiatingMessage', {'procedureCode': code, 'criticality': crit, 'value': (name, {'protocolIEs': ies})})


def _successful(code: int, name: str, ies: list):
    return ('successfulOutcome', {'procedureCode': code, 'criticality': 'reject', 'value': (name, {'protocolIEs': ies})})


def _ids(mme_id: int, enb_id: int, crit: str = 'reject') -> list:
    return [_ie(0, crit, 'MME-UE-S1AP-ID', mme_id), _ie(8, crit, 'ENB-UE-S1AP-ID', enb_id)]


def _tai() -> dict:
    return {'pLMNidentity': TEST_PLMN_BYTES, 'tAC': TAC}


def _ecgi(eci: int) -> dict:
    return {'pLMNidentity': TEST_PLMN_BYTES, 'cell-ID': (eci, 28)}


def _global_enb(enb_id: int) -> dict:
    return {'pLMNidentity': TEST_PLMN_BYTES, 'eNB-ID': ('macroENB-ID', (enb_id, 20))}


def _address(ip: str) -> tuple:
    return (int.from_bytes(ipv4_bytes(ip), 'big'), 32)


def _qos(qci: int) -> dict:
    return {'qCI': qci, 'allocationRetentionPriority': {
        'priorityLevel': 8, 'pre-emptionCapability': 'shall-not-trigger-pre-emption',
        'pre-emptionVulnerability': 'not-pre-emptable'}}


def _security_capabilities() -> dict:
    return {'encryptionAlgorithms': (0, 16), 'integrityProtectionAlgorithms': (0, 16)}


def _ambr() -> dict:
    return {'uEaggregateMaximumBitRateDL': 100_000_000, 'uEaggregateMaximumBitRateUL': 50_000_000}


# ---- non associés à un UE ----

def s1_setup_request(enb_id: int, name: str) -> bytes:
    return encode_pdu(_initiating(17, 'S1SetupRequest', [
        _ie(59, 'reject', 'Global-ENB-ID', _global_enb(enb_id)),
        _ie(60, 'ignore', 'ENBname', name),
        _ie(64, 'reject', 'SupportedTAs', [{'tAC': TAC, 'broadcastPLMNs': [TEST_PLMN_BYTES]}]),
        _ie(137, 'ignore', 'PagingDRX', 'v128'),
    ]))


def s1_setup_response() -> bytes:
    return encode_pdu(_successful(17, 'S1SetupResponse', [
        _ie(61, 'ignore', 'MMEname', MME_NAME),
        _ie(105, 'reject', 'ServedGUMMEIs', [{
            'servedPLMNs': [TEST_PLMN_BYTES], 'servedGroupIDs': [MMEGI.to_bytes(2, 'big')],
            'servedMMECs': [bytes([MMEC])]}]),
        _ie(87, 'ignore', 'RelativeMMECapacity', 255),
    ]))


# ---- associés à un UE ----

def initial_ue_message(enb_id: int, nas: bytes, eci: int) -> bytes:
    return encode_pdu(_initiating(12, 'InitialUEMessage', [
        _ie(8, 'reject', 'ENB-UE-S1AP-ID', enb_id),
        _ie(26, 'reject', 'NAS-PDU', nas),
        _ie(67, 'reject', 'TAI', _tai()),
        _ie(100, 'ignore', 'EUTRAN-CGI', _ecgi(eci)),
        _ie(134, 'ignore', 'RRC-Establishment-Cause', 'mo-Signalling'),
    ], 'ignore'))


def downlink_nas_transport(mme_id: int, enb_id: int, nas: bytes) -> bytes:
    return encode_pdu(_initiating(11, 'DownlinkNASTransport', _ids(mme_id, enb_id) + [
        _ie(26, 'reject', 'NAS-PDU', nas)], 'ignore'))


def uplink_nas_transport(mme_id: int, enb_id: int, nas: bytes, eci: int) -> bytes:
    return encode_pdu(_initiating(13, 'UplinkNASTransport', _ids(mme_id, enb_id) + [
        _ie(26, 'reject', 'NAS-PDU', nas),
        _ie(100, 'ignore', 'EUTRAN-CGI', _ecgi(eci)),
        _ie(67, 'ignore', 'TAI', _tai())], 'ignore'))


def initial_context_setup_request(mme_id, enb_id, ebi, qci, sgw_ip, ul_teid, nas) -> bytes:
    return encode_pdu(_initiating(9, 'InitialContextSetupRequest', _ids(mme_id, enb_id) + [
        _ie(66, 'reject', 'UEAggregateMaximumBitrate', _ambr()),
        _ie(24, 'reject', 'E-RABToBeSetupListCtxtSUReq', [{
            'id': 52, 'criticality': 'reject', 'value': ('E-RABToBeSetupItemCtxtSUReq', {
                'e-RAB-ID': ebi, 'e-RABlevelQoSParameters': _qos(qci),
                'transportLayerAddress': _address(sgw_ip), 'gTP-TEID': ul_teid.to_bytes(4, 'big'),
                'nAS-PDU': nas})}]),
        _ie(107, 'reject', 'UESecurityCapabilities', _security_capabilities()),
        # Clé nulle : aucune clé réelle (NAS en clair).
        _ie(73, 'reject', 'SecurityKey', (0, 256)),
    ]))


def initial_context_setup_response(mme_id, enb_id, ebi, enb_ip, dl_teid) -> bytes:
    return encode_pdu(_successful(9, 'InitialContextSetupResponse', _ids(mme_id, enb_id, 'ignore') + [
        _ie(51, 'ignore', 'E-RABSetupListCtxtSURes', [{
            'id': 50, 'criticality': 'ignore', 'value': ('E-RABSetupItemCtxtSURes', {
                'e-RAB-ID': ebi, 'transportLayerAddress': _address(enb_ip), 'gTP-TEID': dl_teid.to_bytes(4, 'big')})}]),
    ]))


def ue_context_release_command(mme_id: int, enb_id: int, cause: tuple) -> bytes:
    return encode_pdu(_initiating(23, 'UEContextReleaseCommand', [
        _ie(99, 'reject', 'UE-S1AP-IDs', ('uE-S1AP-ID-pair', {'mME-UE-S1AP-ID': mme_id, 'eNB-UE-S1AP-ID': enb_id})),
        _ie(2, 'ignore', 'Cause', cause)]))


def ue_context_release_complete(mme_id: int, enb_id: int) -> bytes:
    return encode_pdu(_successful(23, 'UEContextReleaseComplete', _ids(mme_id, enb_id, 'ignore')))


# ---- handover X2 (Path Switch, §8.4.4) ----

def path_switch_request(enb_id, mme_id, ebi, enb_ip, dl_teid, eci) -> bytes:
    return encode_pdu(_initiating(3, 'PathSwitchRequest', [
        _ie(8, 'reject', 'ENB-UE-S1AP-ID', enb_id),
        _ie(22, 'reject', 'E-RABToBeSwitchedDLList', [{
            'id': 23, 'criticality': 'reject', 'value': ('E-RABToBeSwitchedDLItem', {
                'e-RAB-ID': ebi, 'transportLayerAddress': _address(enb_ip), 'gTP-TEID': dl_teid.to_bytes(4, 'big')})}]),
        _ie(88, 'reject', 'MME-UE-S1AP-ID', mme_id),
        _ie(100, 'ignore', 'EUTRAN-CGI', _ecgi(eci)),
        _ie(67, 'ignore', 'TAI', _tai()),
        _ie(107, 'ignore', 'UESecurityCapabilities', _security_capabilities()),
    ]))


def path_switch_request_acknowledge(mme_id, enb_id) -> bytes:
    return encode_pdu(_successful(3, 'PathSwitchRequestAcknowledge', _ids(mme_id, enb_id, 'ignore') + [
        _ie(40, 'reject', 'SecurityContext', {'nextHopChainingCount': 1, 'nextHopParameter': (0, 256)})]))


# ---- handover S1 (§8.4.1-8.4.3) ----

def _source_to_target(source_eci: int, target_eci: int) -> bytes:
    """SourceeNB-ToTargeteNB-TransparentContainer (TS 36.413 §9.2.1.56) avec
    un HandoverPreparationInformation RRC (TS 36.331) minimal."""
    hpi = RRCLTE.EUTRA_InterNodeDefinitions.HandoverPreparationInformation
    hpi.set_val({'criticalExtensions': ('c1', ('handoverPreparationInformation-r8',
                                                {'ue-RadioAccessCapabilityInfo': []}))})
    return _encode_ie('SourceeNB-ToTargeteNB-TransparentContainer', {
        'rRC-Container': hpi.to_uper(),
        'targetCell-ID': _ecgi(target_eci),
        'uE-HistoryInformation': [('e-UTRAN-Cell', {
            'global-Cell-ID': _ecgi(source_eci), 'cellType': {'cell-Size': 'small'}, 'time-UE-StayedInCell': 10})],
    })


def _target_to_source() -> bytes:
    """TargeteNB-ToSourceeNB-TransparentContainer : HandoverCommand RRC qui
    porte un RRCConnectionReconfiguration minimal."""
    message = RRCLTE.EUTRA_RRC_Definitions.DL_DCCH_Message
    message.set_val({'message': ('c1', ('rrcConnectionReconfiguration', {
        'rrc-TransactionIdentifier': 0, 'criticalExtensions': ('c1', ('rrcConnectionReconfiguration-r8', {}))}))})
    command = RRCLTE.EUTRA_InterNodeDefinitions.HandoverCommand
    command.set_val({'criticalExtensions': ('c1', ('handoverCommand-r8', {'handoverCommandMessage': message.to_uper()}))})
    return _encode_ie('TargeteNB-ToSourceeNB-TransparentContainer', {'rRC-Container': command.to_uper()})


def handover_required(mme_id, enb_id, target_enb_id, source_eci, target_eci) -> bytes:
    return encode_pdu(_initiating(0, 'HandoverRequired', _ids(mme_id, enb_id) + [
        _ie(1, 'reject', 'HandoverType', 'intralte'),
        _ie(2, 'ignore', 'Cause', ('radioNetwork', 'handover-desirable-for-radio-reason')),
        _ie(4, 'reject', 'TargetID', ('targeteNB-ID', {'global-ENB-ID': _global_enb(target_enb_id),
                                                        'selected-TAI': _tai()})),
        _ie(104, 'reject', 'Source-ToTarget-TransparentContainer', _source_to_target(source_eci, target_eci)),
    ]))


def handover_request(mme_id, ebi, qci, sgw_ip, ul_teid, source_eci, target_eci) -> bytes:
    return encode_pdu(_initiating(1, 'HandoverRequest', [
        _ie(0, 'reject', 'MME-UE-S1AP-ID', mme_id),
        _ie(1, 'reject', 'HandoverType', 'intralte'),
        _ie(2, 'ignore', 'Cause', ('radioNetwork', 'handover-desirable-for-radio-reason')),
        _ie(66, 'reject', 'UEAggregateMaximumBitrate', _ambr()),
        _ie(53, 'reject', 'E-RABToBeSetupListHOReq', [{
            'id': 27, 'criticality': 'reject', 'value': ('E-RABToBeSetupItemHOReq', {
                'e-RAB-ID': ebi, 'transportLayerAddress': _address(sgw_ip),
                'gTP-TEID': ul_teid.to_bytes(4, 'big'), 'e-RABlevelQosParameters': _qos(qci)})}]),
        _ie(104, 'reject', 'Source-ToTarget-TransparentContainer', _source_to_target(source_eci, target_eci)),
        _ie(107, 'reject', 'UESecurityCapabilities', _security_capabilities()),
        _ie(40, 'reject', 'SecurityContext', {'nextHopChainingCount': 1, 'nextHopParameter': (0, 256)}),
    ]))


def handover_request_acknowledge(mme_id, enb_id, ebi, enb_ip, dl_teid) -> bytes:
    return encode_pdu(_successful(1, 'HandoverRequestAcknowledge', _ids(mme_id, enb_id, 'ignore') + [
        _ie(18, 'ignore', 'E-RABAdmittedList', [{
            'id': 20, 'criticality': 'ignore', 'value': ('E-RABAdmittedItem', {
                'e-RAB-ID': ebi, 'transportLayerAddress': _address(enb_ip), 'gTP-TEID': dl_teid.to_bytes(4, 'big')})}]),
        _ie(123, 'reject', 'Target-ToSource-TransparentContainer', _target_to_source()),
    ]))


def handover_command(mme_id, enb_id) -> bytes:
    return encode_pdu(_successful(0, 'HandoverCommand', _ids(mme_id, enb_id) + [
        _ie(1, 'reject', 'HandoverType', 'intralte'),
        _ie(123, 'reject', 'Target-ToSource-TransparentContainer', _target_to_source()),
    ]))


def handover_notify(mme_id, enb_id, eci) -> bytes:
    return encode_pdu(_initiating(2, 'HandoverNotify', _ids(mme_id, enb_id) + [
        _ie(100, 'ignore', 'EUTRAN-CGI', _ecgi(eci)),
        _ie(67, 'ignore', 'TAI', _tai())], 'ignore'))


def _unsuccessful(code: int, name: str, ies: list):
    return ('unsuccessfulOutcome', {'procedureCode': code, 'criticality': 'reject',
                                    'value': (name, {'protocolIEs': ies})})


# ---- 0.7.0 : échec du Path Switch (§8.4.4.3) ----

def path_switch_request_failure(mme_id, enb_id, cause: tuple) -> bytes:
    return encode_pdu(_unsuccessful(3, 'PathSwitchRequestFailure', _ids(mme_id, enb_id, 'ignore') + [
        _ie(2, 'ignore', 'Cause', cause)]))


# ---- 0.7.0 : E-RAB Setup (§8.2.1), avec liste d'échecs (IE 29) ----

def erab_setup_request(mme_id, enb_id, bearers) -> bytes:
    """`bearers` : (ebi, qci, sgw_ip, ul_teid, nas)."""
    return encode_pdu(_initiating(5, 'E-RABSetupRequest', _ids(mme_id, enb_id) + [
        _ie(16, 'reject', 'E-RABToBeSetupListBearerSUReq', [{
            'id': 17, 'criticality': 'reject', 'value': ('E-RABToBeSetupItemBearerSUReq', {
                'e-RAB-ID': ebi, 'e-RABlevelQoSParameters': _qos(qci),
                'transportLayerAddress': _address(sgw_ip), 'gTP-TEID': teid.to_bytes(4, 'big'),
                'nAS-PDU': nas})} for ebi, qci, sgw_ip, teid, nas in bearers])]))


def erab_setup_response(mme_id, enb_id, setup, failed) -> bytes:
    """`setup` : (ebi, enb_ip, dl_teid) ; `failed` : (ebi, cause)."""
    ies = _ids(mme_id, enb_id, 'ignore')
    if setup:
        ies.append(_ie(28, 'ignore', 'E-RABSetupListBearerSURes', [{
            'id': 39, 'criticality': 'ignore', 'value': ('E-RABSetupItemBearerSURes', {
                'e-RAB-ID': ebi, 'transportLayerAddress': _address(ip), 'gTP-TEID': teid.to_bytes(4, 'big')})}
            for ebi, ip, teid in setup]))
    if failed:
        ies.append(_ie(29, 'ignore', 'E-RABList', [{
            'id': 35, 'criticality': 'ignore', 'value': ('E-RABItem', {'e-RAB-ID': ebi, 'cause': cause})}
            for ebi, cause in failed]))
    return encode_pdu(_successful(5, 'E-RABSetupResponse', ies))

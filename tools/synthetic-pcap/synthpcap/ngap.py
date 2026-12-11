"""Messages NGAP (TS 38.413) encodés en APER par pycrate, à partir du module
ASN.1 officiel — même méthode que `OIRAN/decoder-ngap/tests/fixtures/
gen_pycrate_fixtures.py`. Valeurs fictives : PLMN 001/01, IPv4 RFC 5737.
"""
from pycrate_asn1dir import NGAP, RRCNR

from .fiction import TEST_PLMN_BYTES
from .pcapw import ipv4_bytes

_PDU = NGAP.NGAP_PDU_Descriptions.NGAP_PDU
_IES = NGAP.NGAP_IEs
_RRC = RRCNR.NR_RRC_Definitions
_RRC_NODE = RRCNR.NR_InterNodeDefinitions

AMF_REGION = 2
AMF_SET = 1
AMF_POINTER = 0
AMF_NAME = 'SYNTH-AMF-1'
TAC = b'\x00\x00\x01'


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
    return ('initiatingMessage', {'procedureCode': code, 'criticality': crit,
                                  'value': (name, {'protocolIEs': ies})})


def _successful(code: int, name: str, ies: list):
    return ('successfulOutcome', {'procedureCode': code, 'criticality': 'reject',
                                  'value': (name, {'protocolIEs': ies})})


def _ids(amf_id: int, ran_id: int, crit: str = 'reject') -> list:
    return [_ie(10, crit, 'AMF-UE-NGAP-ID', amf_id), _ie(85, crit, 'RAN-UE-NGAP-ID', ran_id)]


def _gnb_global_id(gnb_id: int) -> tuple:
    return ('globalGNB-ID', {'pLMNIdentity': TEST_PLMN_BYTES, 'gNB-ID': ('gNB-ID', (gnb_id, 22))})


def _tai() -> dict:
    return {'pLMNIdentity': TEST_PLMN_BYTES, 'tAC': TAC}


def _uli(nci: int) -> tuple:
    return ('userLocationInformationNR', {
        'nR-CGI': {'pLMNIdentity': TEST_PLMN_BYTES, 'nRCellIdentity': (nci, 36)},
        'tAI': _tai()})


def _guami() -> dict:
    return {'pLMNIdentity': TEST_PLMN_BYTES, 'aMFRegionID': (AMF_REGION, 8),
            'aMFSetID': (AMF_SET, 10), 'aMFPointer': (AMF_POINTER, 6)}


def _snssai(sst: int) -> dict:
    return {'sST': bytes([sst])}


def _gtp_tunnel(ip: str, teid: int) -> tuple:
    return ('gTPTunnel', {'transportLayerAddress': (int.from_bytes(ipv4_bytes(ip), 'big'), 32),
                          'gTP-TEID': teid.to_bytes(4, 'big')})


# ---- non associés à un UE ----

def ng_setup_request(gnb_id: int, gnb_name: str, sst: int) -> bytes:
    return encode_pdu(_initiating(21, 'NGSetupRequest', [
        _ie(27, 'reject', 'GlobalRANNodeID', _gnb_global_id(gnb_id)),
        _ie(82, 'ignore', 'RANNodeName', gnb_name),
        _ie(102, 'reject', 'SupportedTAList', [{
            'tAC': TAC,
            'broadcastPLMNList': [{'pLMNIdentity': TEST_PLMN_BYTES,
                                   'tAISliceSupportList': [{'s-NSSAI': _snssai(sst)}]}]}]),
        _ie(21, 'ignore', 'PagingDRX', 'v128'),
    ]))


def ng_setup_response(sst: int) -> bytes:
    return encode_pdu(_successful(21, 'NGSetupResponse', [
        _ie(1, 'reject', 'AMFName', AMF_NAME),
        _ie(96, 'reject', 'ServedGUAMIList', [{'gUAMI': _guami()}]),
        _ie(86, 'ignore', 'RelativeAMFCapacity', 255),
        _ie(80, 'reject', 'PLMNSupportList', [{'pLMNIdentity': TEST_PLMN_BYTES,
                                                 'sliceSupportList': [{'s-NSSAI': _snssai(sst)}]}]),
    ]))



# ---- 0.7.9 — messages de nœud (cœur OIRAN-POLARIS #14 7619243151, lot NGAP-1) ----

def amf_configuration_update(capacity: int) -> bytes:
    """AMF -> gNB, code 0 : nom de l'AMF et capacité relative (IE 86)."""
    return encode_pdu(_initiating(0, 'AMFConfigurationUpdate', [
        _ie(1, 'reject', 'AMFName', AMF_NAME),
        _ie(86, 'ignore', 'RelativeAMFCapacity', capacity),
    ]))


def amf_configuration_update_acknowledge() -> bytes:
    return encode_pdu(_successful(0, 'AMFConfigurationUpdateAcknowledge', []))


def ran_configuration_update(gnb_name: str) -> bytes:
    """gNB -> AMF, code 35 : nom du nœud RAN et TA servie."""
    return encode_pdu(_initiating(35, 'RANConfigurationUpdate', [
        _ie(82, 'ignore', 'RANNodeName', gnb_name),
        _ie(102, 'reject', 'SupportedTAList', [{'tAC': TAC, 'broadcastPLMNList': [
            {'pLMNIdentity': TEST_PLMN_BYTES, 'tAISliceSupportList': [{'s-NSSAI': _snssai(1)}]}]}]),
    ]))


def ran_configuration_update_acknowledge() -> bytes:
    return encode_pdu(_successful(35, 'RANConfigurationUpdateAcknowledge', []))


def ng_reset() -> bytes:
    """gNB -> AMF, code 20 : remise à zéro de toute l'interface NG."""
    return encode_pdu(_initiating(20, 'NGReset', [
        _ie(15, 'ignore', 'Cause', ('misc', 'om-intervention')),
        _ie(88, 'reject', 'ResetType', ('nG-Interface', 'reset-all')),
    ]))


def ng_reset_acknowledge() -> bytes:
    return encode_pdu(_successful(20, 'NGResetAcknowledge', []))


def overload_start() -> bytes:
    """AMF -> gNB, code 22 (criticité ignore, TS 38.413 §8.7.6)."""
    return encode_pdu(_initiating(22, 'OverloadStart', [
        _ie(2, 'reject', 'OverloadResponse', ('overloadAction', 'reject-non-emergency-mo-dt')),
    ], crit='ignore'))


def overload_stop() -> bytes:
    """AMF -> gNB, code 23, sans IE."""
    return encode_pdu(_initiating(23, 'OverloadStop', [], crit='reject'))

# ---- associés à un UE ----

def initial_ue_message(ran_id: int, nas: bytes, nci: int, cause: str, s_tmsi=None) -> bytes:
    ies = [_ie(85, 'reject', 'RAN-UE-NGAP-ID', ran_id),
           _ie(38, 'reject', 'NAS-PDU', nas),
           _ie(121, 'reject', 'UserLocationInformation', _uli(nci)),
           _ie(90, 'ignore', 'RRCEstablishmentCause', cause)]
    if s_tmsi is not None:
        amf_set, amf_pointer, tmsi = s_tmsi
        ies.append(_ie(26, 'reject', 'FiveG-S-TMSI', {
            'aMFSetID': (amf_set, 10), 'aMFPointer': (amf_pointer, 6), 'fiveG-TMSI': tmsi.to_bytes(4, 'big')}))
    return encode_pdu(_initiating(15, 'InitialUEMessage', ies, 'ignore'))


def downlink_nas_transport(amf_id: int, ran_id: int, nas: bytes) -> bytes:
    return encode_pdu(_initiating(4, 'DownlinkNASTransport',
                                  _ids(amf_id, ran_id) + [_ie(38, 'reject', 'NAS-PDU', nas)], 'ignore'))


def uplink_nas_transport(amf_id: int, ran_id: int, nas: bytes, nci: int) -> bytes:
    return encode_pdu(_initiating(46, 'UplinkNASTransport', _ids(amf_id, ran_id) + [
        _ie(38, 'reject', 'NAS-PDU', nas),
        _ie(121, 'ignore', 'UserLocationInformation', _uli(nci))], 'ignore'))


def _setup_request_transfer(upf_ip: str, ul_teid: int, five_qi: int = 9) -> bytes:
    return _encode_ie('PDUSessionResourceSetupRequestTransfer', {'protocolIEs': [
        _ie(130, 'reject', 'PDUSessionAggregateMaximumBitRate', {
            'pDUSessionAggregateMaximumBitRateDL': 100_000_000,
            'pDUSessionAggregateMaximumBitRateUL': 100_000_000}),
        _ie(139, 'reject', 'UPTransportLayerInformation', _gtp_tunnel(upf_ip, ul_teid)),
        _ie(134, 'reject', 'PDUSessionType', 'ipv4'),
        _ie(136, 'reject', 'QosFlowSetupRequestList', [{
            'qosFlowIdentifier': 1,
            'qosFlowLevelQosParameters': {
                'qosCharacteristics': ('nonDynamic5QI', {'fiveQI': five_qi}),
                'allocationAndRetentionPriority': {
                    'priorityLevelARP': 8,
                    'pre-emptionCapability': 'shall-not-trigger-pre-emption',
                    'pre-emptionVulnerability': 'not-pre-emptable'}}}]),
    ]})


def _setup_response_transfer(gnb_ip: str, dl_teid: int) -> bytes:
    return _encode_ie('PDUSessionResourceSetupResponseTransfer', {
        'dLQosFlowPerTNLInformation': {
            'uPTransportLayerInformation': _gtp_tunnel(gnb_ip, dl_teid),
            'associatedQosFlowList': [{'qosFlowIdentifier': 1}]}})


def pdu_session_resource_setup_request(amf_id, ran_id, psi, sst, nas, upf_ip, ul_teid, five_qi: int = 9) -> bytes:
    return encode_pdu(_initiating(29, 'PDUSessionResourceSetupRequest', _ids(amf_id, ran_id) + [
        _ie(74, 'reject', 'PDUSessionResourceSetupListSUReq', [{
            'pDUSessionID': psi, 'pDUSessionNAS-PDU': nas, 's-NSSAI': _snssai(sst),
            'pDUSessionResourceSetupRequestTransfer': _setup_request_transfer(upf_ip, ul_teid, five_qi)}])]))


def pdu_session_resource_setup_response(amf_id, ran_id, psi, gnb_ip, dl_teid) -> bytes:
    return encode_pdu(_successful(29, 'PDUSessionResourceSetupResponse', _ids(amf_id, ran_id, 'ignore') + [
        _ie(75, 'ignore', 'PDUSessionResourceSetupListSURes', [{
            'pDUSessionID': psi,
            'pDUSessionResourceSetupResponseTransfer': _setup_response_transfer(gnb_ip, dl_teid)}])]))


def _security_ies() -> list:
    return [
        _ie(119, 'reject', 'UESecurityCapabilities', {
            'nRencryptionAlgorithms': (0, 16), 'nRintegrityProtectionAlgorithms': (0, 16),
            'eUTRAencryptionAlgorithms': (0, 16), 'eUTRAintegrityProtectionAlgorithms': (0, 16)}),
        # Clé de sécurité nulle : aucune clé réelle (lab de test, NAS en clair).
        _ie(94, 'reject', 'SecurityKey', (0, 256)),
    ]


def initial_context_setup_request(amf_id, ran_id, sst, nas=None, pdu=None) -> bytes:
    ies = _ids(amf_id, ran_id) + [
        _ie(28, 'reject', 'GUAMI', _guami()),
        _ie(0, 'reject', 'AllowedNSSAI', [{'s-NSSAI': _snssai(sst)}]),
    ] + _security_ies()
    if pdu is not None:
        psi, upf_ip, ul_teid = pdu
        ies.append(_ie(71, 'reject', 'PDUSessionResourceSetupListCxtReq', [{
            'pDUSessionID': psi, 's-NSSAI': _snssai(sst),
            'pDUSessionResourceSetupRequestTransfer': _setup_request_transfer(upf_ip, ul_teid)}]))
    if nas is not None:
        ies.append(_ie(38, 'ignore', 'NAS-PDU', nas))
    return encode_pdu(_initiating(14, 'InitialContextSetupRequest', ies))


def initial_context_setup_response(amf_id, ran_id, pdu=None) -> bytes:
    ies = _ids(amf_id, ran_id, 'ignore')
    if pdu is not None:
        psi, gnb_ip, dl_teid = pdu
        ies.append(_ie(72, 'ignore', 'PDUSessionResourceSetupListCxtRes', [{
            'pDUSessionID': psi,
            'pDUSessionResourceSetupResponseTransfer': _setup_response_transfer(gnb_ip, dl_teid)}]))
    return encode_pdu(_successful(14, 'InitialContextSetupResponse', ies))


def ue_context_release_request(amf_id, ran_id, psi, cause) -> bytes:
    return encode_pdu(_initiating(42, 'UEContextReleaseRequest', _ids(amf_id, ran_id) + [
        _ie(133, 'reject', 'PDUSessionResourceListCxtRelReq', [{'pDUSessionID': psi}]),
        _ie(15, 'ignore', 'Cause', cause)], 'ignore'))


def ue_context_release_command(amf_id, ran_id, cause) -> bytes:
    return encode_pdu(_initiating(41, 'UEContextReleaseCommand', [
        _ie(114, 'reject', 'UE-NGAP-IDs', ('uE-NGAP-ID-pair', {'aMF-UE-NGAP-ID': amf_id, 'rAN-UE-NGAP-ID': ran_id})),
        _ie(15, 'ignore', 'Cause', cause)]))


def ue_context_release_complete(amf_id, ran_id, nci) -> bytes:
    return encode_pdu(_successful(41, 'UEContextReleaseComplete', _ids(amf_id, ran_id, 'ignore') + [
        _ie(121, 'ignore', 'UserLocationInformation', _uli(nci))]))


# ---- conteneurs transparents (TS 38.413 §9.3.1.29/30, TS 38.331 §11.2.2) ----

def _nr_cgi(nci: int) -> tuple:
    return ('nR-CGI', {'pLMNIdentity': TEST_PLMN_BYTES, 'nRCellIdentity': (nci, 36)})


def source_to_target_container(source_nci: int, target_nci: int) -> bytes:
    hpi = _RRC_NODE.HandoverPreparationInformation
    hpi.set_val({'criticalExtensions': ('c1', ('handoverPreparationInformation', {'ue-CapabilityRAT-List': []}))})
    return _encode_ie('SourceNGRANNode-ToTargetNGRANNode-TransparentContainer', {
        'rRCContainer': hpi.to_uper(),
        'targetCell-ID': _nr_cgi(target_nci),
        'uEHistoryInformation': [{'lastVisitedCellInformation': ('nGRANCell', {
            'globalCellID': _nr_cgi(source_nci), 'cellType': {'cellSize': 'small'}, 'timeUEStayedInCell': 10})}]})


def target_to_source_container() -> bytes:
    reconf = _RRC.RRCReconfiguration
    reconf.set_val({'rrc-TransactionIdentifier': 0, 'criticalExtensions': ('rrcReconfiguration', {})})
    command = _RRC_NODE.HandoverCommand
    command.set_val({'criticalExtensions': ('c1', ('handoverCommand', {'handoverCommandMessage': reconf.to_uper()}))})
    return _encode_ie('TargetNGRANNode-ToSourceNGRANNode-TransparentContainer', {'rRCContainer': command.to_uper()})


# ---- handover N2 (TS 38.413 §8.4) ----

def handover_required(amf_id, ran_id, target_gnb_id, psi, source_nci, target_nci) -> bytes:
    transfer = _encode_ie('HandoverRequiredTransfer', {})
    return encode_pdu(_initiating(12, 'HandoverRequired', _ids(amf_id, ran_id) + [
        _ie(29, 'reject', 'HandoverType', 'intra5gs'),
        _ie(15, 'ignore', 'Cause', ('radioNetwork', 'handover-desirable-for-radio-reason')),
        _ie(105, 'reject', 'TargetID', ('targetRANNodeID', {
            'globalRANNodeID': _gnb_global_id(target_gnb_id), 'selectedTAI': _tai()})),
        _ie(61, 'reject', 'PDUSessionResourceListHORqd', [{
            'pDUSessionID': psi, 'handoverRequiredTransfer': transfer}]),
        _ie(101, 'reject', 'SourceToTarget-TransparentContainer', source_to_target_container(source_nci, target_nci)),
    ]))


def handover_request(amf_id, sst, psi, upf_ip, ul_teid, source_nci, target_nci) -> bytes:
    return encode_pdu(_initiating(13, 'HandoverRequest', [
        _ie(10, 'reject', 'AMF-UE-NGAP-ID', amf_id),
        _ie(29, 'reject', 'HandoverType', 'intra5gs'),
        _ie(15, 'ignore', 'Cause', ('radioNetwork', 'handover-desirable-for-radio-reason')),
        _ie(110, 'reject', 'UEAggregateMaximumBitRate', {
            'uEAggregateMaximumBitRateDL': 100_000_000, 'uEAggregateMaximumBitRateUL': 100_000_000}),
        _ie(119, 'reject', 'UESecurityCapabilities', {
            'nRencryptionAlgorithms': (0, 16), 'nRintegrityProtectionAlgorithms': (0, 16),
            'eUTRAencryptionAlgorithms': (0, 16), 'eUTRAintegrityProtectionAlgorithms': (0, 16)}),
        _ie(93, 'reject', 'SecurityContext', {'nextHopChainingCount': 0, 'nextHopNH': (0, 256)}),
        _ie(73, 'reject', 'PDUSessionResourceSetupListHOReq', [{
            'pDUSessionID': psi, 's-NSSAI': _snssai(sst),
            'handoverRequestTransfer': _setup_request_transfer(upf_ip, ul_teid)}]),
        _ie(0, 'reject', 'AllowedNSSAI', [{'s-NSSAI': _snssai(sst)}]),
        _ie(101, 'reject', 'SourceToTarget-TransparentContainer', source_to_target_container(source_nci, target_nci)),
        _ie(28, 'reject', 'GUAMI', _guami()),
    ]))


def handover_request_acknowledge(amf_id, ran_id, psi, gnb_ip, dl_teid) -> bytes:
    transfer = _encode_ie('HandoverRequestAcknowledgeTransfer', {
        'dL-NGU-UP-TNLInformation': _gtp_tunnel(gnb_ip, dl_teid),
        'qosFlowSetupResponseList': [{'qosFlowIdentifier': 1}]})
    return encode_pdu(_successful(13, 'HandoverRequestAcknowledge', _ids(amf_id, ran_id, 'ignore') + [
        _ie(53, 'ignore', 'PDUSessionResourceAdmittedList', [{
            'pDUSessionID': psi, 'handoverRequestAcknowledgeTransfer': transfer}]),
        _ie(106, 'reject', 'TargetToSource-TransparentContainer', target_to_source_container()),
    ]))


def handover_command(amf_id, ran_id, psi) -> bytes:
    transfer = _encode_ie('HandoverCommandTransfer', {})
    return encode_pdu(_successful(12, 'HandoverCommand', _ids(amf_id, ran_id) + [
        _ie(29, 'reject', 'HandoverType', 'intra5gs'),
        _ie(59, 'ignore', 'PDUSessionResourceHandoverList', [{
            'pDUSessionID': psi, 'handoverCommandTransfer': transfer}]),
        _ie(106, 'reject', 'TargetToSource-TransparentContainer', target_to_source_container()),
    ]))


def handover_notify(amf_id, ran_id, nci) -> bytes:
    return encode_pdu(_initiating(11, 'HandoverNotify', _ids(amf_id, ran_id) + [
        _ie(121, 'ignore', 'UserLocationInformation', _uli(nci))], 'ignore'))


# ---- 0.7.0 : libération d'une session PDU (TS 38.413 §8.2.2) ----

def pdu_session_resource_release_command(amf_id, ran_id, psis, nas=None) -> bytes:
    """IE 79 `PDUSessionResourceToReleaseListRelCmd` : les seules sessions
    libérées, chacune avec sa cause (NAS normal-release)."""
    transfer = _encode_ie('PDUSessionResourceReleaseCommandTransfer', {'cause': ('nas', 'normal-release')})
    ies = _ids(amf_id, ran_id)
    if nas is not None:
        ies.append(_ie(38, 'ignore', 'NAS-PDU', nas))
    ies.append(_ie(79, 'reject', 'PDUSessionResourceToReleaseListRelCmd', [
        {'pDUSessionID': psi, 'pDUSessionResourceReleaseCommandTransfer': transfer} for psi in psis]))
    return encode_pdu(_initiating(28, 'PDUSessionResourceReleaseCommand', ies))


def pdu_session_resource_release_response(amf_id, ran_id, psis) -> bytes:
    transfer = _encode_ie('PDUSessionResourceReleaseResponseTransfer', {})
    return encode_pdu(_successful(28, 'PDUSessionResourceReleaseResponse', _ids(amf_id, ran_id, 'ignore') + [
        _ie(70, 'ignore', 'PDUSessionResourceReleasedListRelRes', [
            {'pDUSessionID': psi, 'pDUSessionResourceReleaseResponseTransfer': transfer} for psi in psis])]))


# ---- 0.7.10 — modification de session PDU (cœur OIRAN-POLARIS #14 7619243151, lot NGAP-2) ----

def pdu_session_resource_modify_request(amf_id, ran_id, psi) -> bytes:
    """AMF -> gNB, code 26 ; transfer sans IE (ProtocolIE-Container vide)."""
    transfer = _encode_ie('PDUSessionResourceModifyRequestTransfer', {'protocolIEs': []})
    return encode_pdu(_initiating(26, 'PDUSessionResourceModifyRequest', _ids(amf_id, ran_id) + [
        _ie(64, 'reject', 'PDUSessionResourceModifyListModReq',
            [{'pDUSessionID': psi, 'pDUSessionResourceModifyRequestTransfer': transfer}]),
    ]))


def pdu_session_resource_modify_response(amf_id, ran_id, psi, success: bool) -> bytes:
    """gNB -> AMF : la PDU dans la liste des modifiées (IE 65) ou des échecs (IE 54, cause radio unspecified)."""
    if success:
        item = _ie(65, 'ignore', 'PDUSessionResourceModifyListModRes', [
            {'pDUSessionID': psi,
             'pDUSessionResourceModifyResponseTransfer': _encode_ie('PDUSessionResourceModifyResponseTransfer', {})}])
    else:
        unsuccessful = _encode_ie('PDUSessionResourceModifyUnsuccessfulTransfer',
                                  {'cause': ('radioNetwork', 'unspecified')})
        item = _ie(54, 'ignore', 'PDUSessionResourceFailedToModifyListModRes', [
            {'pDUSessionID': psi, 'pDUSessionResourceModifyUnsuccessfulTransfer': unsuccessful}])
    return encode_pdu(_successful(26, 'PDUSessionResourceModifyResponse', _ids(amf_id, ran_id, 'ignore') + [item]))


def pdu_session_resource_modify_indication(amf_id, ran_id, psi, gnb_ip, dl_teid) -> bytes:
    """gNB -> AMF, code 27 : tunnel descendant et flux QoS 1."""
    transfer = _encode_ie('PDUSessionResourceModifyIndicationTransfer', {'dLQosFlowPerTNLInformation': {
        'uPTransportLayerInformation': _gtp_tunnel(gnb_ip, dl_teid),
        'associatedQosFlowList': [{'qosFlowIdentifier': 1}]}})
    return encode_pdu(_initiating(27, 'PDUSessionResourceModifyIndication', _ids(amf_id, ran_id) + [
        _ie(63, 'reject', 'PDUSessionResourceModifyListModInd',
            [{'pDUSessionID': psi, 'pDUSessionResourceModifyIndicationTransfer': transfer}]),
    ]))


def pdu_session_resource_modify_confirm(amf_id, ran_id, psi, upf_ip, ul_teid) -> bytes:
    """AMF -> gNB : la PDU confirmée (IE 62)."""
    transfer = _encode_ie('PDUSessionResourceModifyConfirmTransfer', {
        'qosFlowModifyConfirmList': [{'qosFlowIdentifier': 1}],
        'uLNGU-UP-TNLInformation': _gtp_tunnel(upf_ip, ul_teid)})
    return encode_pdu(_successful(27, 'PDUSessionResourceModifyConfirm', _ids(amf_id, ran_id, 'ignore') + [
        _ie(62, 'ignore', 'PDUSessionResourceModifyListModCfm',
            [{'pDUSessionID': psi, 'pDUSessionResourceModifyConfirmTransfer': transfer}]),
    ]))


# ---- 0.7.11 — Paging (cœur OIRAN-POLARIS #14 7621435460, lot Paging) ----

def paging(amf_set: int, amf_pointer: int, tmsi: int) -> bytes:
    """AMF -> gNB, code 24, non associé à un UE : 5G-S-TMSI (IE 115) et TA (IE 103)."""
    return encode_pdu(_initiating(24, 'Paging', [
        _ie(115, 'ignore', 'UEPagingIdentity', ('fiveG-S-TMSI', {
            'aMFSetID': (amf_set, 10), 'aMFPointer': (amf_pointer, 6), 'fiveG-TMSI': tmsi.to_bytes(4, 'big')})),
        _ie(103, 'ignore', 'TAIListForPaging', [{'tAI': _tai()}]),
    ], crit='ignore'))


# ---- 0.7.12 — contexte UE (cœur OIRAN-POLARIS #14 7619243151, lot NGAP-3) ----

def ue_context_modification_request(amf_id, ran_id) -> bytes:
    """AMF -> gNB, code 40 ; identifiants seuls (toutes les autres IE sont optionnelles)."""
    return encode_pdu(_initiating(40, 'UEContextModificationRequest', _ids(amf_id, ran_id)))


def ue_context_modification_response(amf_id, ran_id) -> bytes:
    return encode_pdu(_successful(40, 'UEContextModificationResponse', _ids(amf_id, ran_id, 'ignore')))


def ue_context_modification_failure(amf_id, ran_id, cause) -> bytes:
    return encode_pdu(('unsuccessfulOutcome', {'procedureCode': 40, 'criticality': 'reject', 'value': (
        'UEContextModificationFailure', {'protocolIEs': _ids(amf_id, ran_id, 'ignore') + [
            _ie(15, 'ignore', 'Cause', cause)]})}))


def rrc_inactive_transition_report(amf_id, ran_id, state: str, nci: int) -> bytes:
    """gNB -> AMF, code 37 : état RRC (`inactive` ou `connected`) et localisation."""
    return encode_pdu(_initiating(37, 'RRCInactiveTransitionReport', _ids(amf_id, ran_id) + [
        _ie(92, 'ignore', 'RRCState', state),
        _ie(121, 'ignore', 'UserLocationInformation', _uli(nci)),
    ], crit='ignore'))


def ue_context_suspend_request(amf_id, ran_id, psi) -> bytes:
    """gNB -> AMF, code 59 : la PDU à suspendre (IE 231), transfer sans IE."""
    transfer = _encode_ie('UEContextSuspendRequestTransfer', {})
    return encode_pdu(_initiating(59, 'UEContextSuspendRequest', _ids(amf_id, ran_id) + [
        _ie(231, 'reject', 'PDUSessionResourceSuspendListSUSReq',
            [{'pDUSessionID': psi, 'uEContextSuspendRequestTransfer': transfer}]),
    ]))


def ue_context_suspend_response(amf_id, ran_id) -> bytes:
    return encode_pdu(_successful(59, 'UEContextSuspendResponse', _ids(amf_id, ran_id, 'ignore')))


def ue_context_resume_request(amf_id, ran_id, psi) -> bytes:
    """gNB -> AMF, code 58 : cause d'établissement RRC (IE 237) et PDU à reprendre (IE 232)."""
    transfer = _encode_ie('UEContextResumeRequestTransfer', {})
    return encode_pdu(_initiating(58, 'UEContextResumeRequest', _ids(amf_id, ran_id) + [
        _ie(237, 'ignore', 'RRCEstablishmentCause', 'mt-Access'),
        _ie(232, 'reject', 'PDUSessionResourceResumeListRESReq',
            [{'pDUSessionID': psi, 'uEContextResumeRequestTransfer': transfer}]),
    ]))


def ue_context_resume_response(amf_id, ran_id, psi) -> bytes:
    transfer = _encode_ie('UEContextResumeResponseTransfer', {})
    return encode_pdu(_successful(58, 'UEContextResumeResponse', _ids(amf_id, ran_id, 'ignore') + [
        _ie(233, 'ignore', 'PDUSessionResourceResumeListRESRes',
            [{'pDUSessionID': psi, 'uEContextResumeResponseTransfer': transfer}]),
    ]))


# ---- 0.7.13 — handover N2 complet (cœur OIRAN-POLARIS #14 7622803491, lot NGAP-5) ----

def _ran_status_container() -> tuple:
    return ('RANStatusTransfer-TransparentContainer', {'dRBsSubjectToStatusTransferList': [{
        'dRB-ID': 1,
        'dRBStatusUL': ('dRBStatusUL12', {'uL-COUNTValue': {'pDCP-SN12': 5, 'hFN-PDCP-SN12': 0}}),
        'dRBStatusDL': ('dRBStatusDL12', {'dL-COUNTValue': {'pDCP-SN12': 7, 'hFN-PDCP-SN12': 0}})}]})


def uplink_ran_status_transfer(amf_id, ran_id) -> bytes:
    """gNB source -> AMF, code 49 : état PDCP (IE 84)."""
    name, value = _ran_status_container()
    return encode_pdu(_initiating(49, 'UplinkRANStatusTransfer', _ids(amf_id, ran_id) + [
        _ie(84, 'reject', name, value)], crit='ignore'))


def downlink_ran_status_transfer(amf_id, ran_id) -> bytes:
    """AMF -> gNB cible, code 7 : état PDCP (IE 84)."""
    name, value = _ran_status_container()
    return encode_pdu(_initiating(7, 'DownlinkRANStatusTransfer', _ids(amf_id, ran_id) + [
        _ie(84, 'reject', name, value)], crit='ignore'))


def handover_success(amf_id, ran_id) -> bytes:
    """gNB cible -> AMF, code 61 (handover conditionnel ou DAPS)."""
    return encode_pdu(_initiating(61, 'HandoverSuccess', _ids(amf_id, ran_id)))


# 0.7.15 — lot 6 de l'Analyzer 2.67.9 (erreurs et qualité, cœur OIRAN-POLARIS
# #14 7623258915) : codes 9, 19, 30 et 52.
def error_indication(amf_id, ran_id, cause) -> bytes:
    """Un côté ou l'autre, code 9 : erreur de protocole sur ce contexte UE."""
    return encode_pdu(_initiating(9, 'ErrorIndication', _ids(amf_id, ran_id, 'ignore') + [
        _ie(15, 'ignore', 'Cause', cause)], 'ignore'))


def nas_non_delivery_indication(amf_id, ran_id, nas: bytes, cause) -> bytes:
    """gNB -> AMF, code 19 : un NAS descendant n'a pas pu être remis."""
    return encode_pdu(_initiating(19, 'NASNonDeliveryIndication', _ids(amf_id, ran_id) + [
        _ie(38, 'ignore', 'NAS-PDU', nas), _ie(15, 'ignore', 'Cause', cause)], 'ignore'))


def pdu_session_resource_notify(amf_id, ran_id, psi, qfi: int) -> bytes:
    """gNB -> AMF, code 30 : la QoS garantie du flux `qfi` n'est plus tenue."""
    transfer = _encode_ie('PDUSessionResourceNotifyTransfer', {
        'qosFlowNotifyList': [{'qosFlowIdentifier': qfi, 'notificationCause': 'not-fulfilled'}]})
    return encode_pdu(_initiating(30, 'PDUSessionResourceNotify', _ids(amf_id, ran_id) + [
        _ie(66, 'reject', 'PDUSessionResourceNotifyList',
            [{'pDUSessionID': psi, 'pDUSessionResourceNotifyTransfer': transfer}])], 'ignore'))


def _timed_reports(volumes) -> list:
    return [{'startTimeStamp': (1_000 + n).to_bytes(4, 'big'), 'endTimeStamp': (1_060 + n).to_bytes(4, 'big'),
             'usageCountUL': ul, 'usageCountDL': dl} for n, (ul, dl) in enumerate(volumes)]


def secondary_rat_data_usage_report(amf_id, ran_id, psi, rat: str, volumes, qfi: int) -> bytes:
    """gNB -> AMF, code 52 : volumes portés par le RAT secondaire (EN-DC ou
    NR-DC), par session PDU (`volumes` = périodes `(UL, DL)` en octets) et
    pour le flux `qfi` (mêmes volumes)."""
    transfer = _encode_ie('SecondaryRATDataUsageReportTransfer', {'secondaryRATUsageInformation': {
        'pDUSessionUsageReport': {'rATType': rat, 'pDUSessionTimedReportList': _timed_reports(volumes)},
        'qosFlowsUsageReportList': [{'qosFlowIdentifier': qfi, 'rATType': rat,
                                     'qoSFlowsTimedReportList': _timed_reports(volumes)}]}})
    return encode_pdu(_initiating(52, 'SecondaryRATDataUsageReport', _ids(amf_id, ran_id) + [
        _ie(142, 'ignore', 'PDUSessionResourceSecondaryRATUsageList',
            [{'pDUSessionID': psi, 'secondaryRATDataUsageReportTransfer': transfer}]),
        _ie(143, 'reject', 'HandoverFlag', 'handover-preparation')], 'ignore'))


# 0.7.19 — HO Xn vu par l'AMF (lot Xn-1 de l'Analyzer 2.67.19, cœur
# OIRAN-POLARIS #14 7637524716) : Path Switch Request du gNB cible, avec l'IE
# 100 `SourceAMF-UE-NGAP-ID` (l'AMF-UE-NGAP-ID de l'UE chez la source), et son
# Acknowledge.
def path_switch_request(ran_id, source_amf_id, psi, gnb_ip, dl_teid, nci) -> bytes:
    """gNB cible -> AMF, code 25."""
    transfer = _encode_ie('PathSwitchRequestTransfer', {
        'dL-NGU-UP-TNLInformation': _gtp_tunnel(gnb_ip, dl_teid),
        'qosFlowAcceptedList': [{'qosFlowIdentifier': 1}]})
    return encode_pdu(_initiating(25, 'PathSwitchRequest', [
        _ie(85, 'reject', 'RAN-UE-NGAP-ID', ran_id),
        _ie(100, 'reject', 'AMF-UE-NGAP-ID', source_amf_id),
        _ie(121, 'ignore', 'UserLocationInformation', _uli(nci)),
        _ie(119, 'ignore', 'UESecurityCapabilities', {
            'nRencryptionAlgorithms': (0, 16), 'nRintegrityProtectionAlgorithms': (0, 16),
            'eUTRAencryptionAlgorithms': (0, 16), 'eUTRAintegrityProtectionAlgorithms': (0, 16)}),
        _ie(76, 'reject', 'PDUSessionResourceToBeSwitchedDLList', [{
            'pDUSessionID': psi, 'pathSwitchRequestTransfer': transfer}]),
    ]))


def path_switch_request_acknowledge(amf_id, ran_id, psi, sst, upf_ip, ul_teid) -> bytes:
    """AMF -> gNB cible, code 25 (succès)."""
    transfer = _encode_ie('PathSwitchRequestAcknowledgeTransfer', {
        'uL-NGU-UP-TNLInformation': _gtp_tunnel(upf_ip, ul_teid)})
    return encode_pdu(_successful(25, 'PathSwitchRequestAcknowledge', [
        _ie(10, 'ignore', 'AMF-UE-NGAP-ID', amf_id),
        _ie(85, 'ignore', 'RAN-UE-NGAP-ID', ran_id),
        _ie(93, 'reject', 'SecurityContext', {'nextHopChainingCount': 1, 'nextHopNH': (0, 256)}),
        _ie(77, 'ignore', 'PDUSessionResourceSwitchedList', [{
            'pDUSessionID': psi, 'pathSwitchRequestAcknowledgeTransfer': transfer}]),
        _ie(0, 'reject', 'AllowedNSSAI', [{'s-NSSAI': _snssai(sst)}]),
    ]))

"""0.7.19 — messages XnAP (TS 38.423 V17.4.0) encodés en APER par pycrate
(lot Xn-1 de l'Analyzer 2.67.19, cœur OIRAN-POLARIS #14 7637524716). Valeurs
fictives : PLMN 001/01, clé KgNB* nulle (fictive, jamais lue par l'Analyzer)."""
from pycrate_asn1dir import XnAP

from .fiction import TEST_PLMN_BYTES
from .pcapw import ipv4_bytes

_PDU = XnAP.XnAP_PDU_Descriptions.XnAP_PDU


def encode_pdu(value) -> bytes:
    _PDU.set_val(value)
    return _PDU.to_aper()


def _ie(ie_id, crit, type_name, value):
    return {'id': ie_id, 'criticality': crit, 'value': (type_name, value)}


def _initiating(code, name, ies, crit='reject'):
    return ('initiatingMessage', {'procedureCode': code, 'criticality': crit, 'value': (name, {'protocolIEs': ies})})


def _successful(code, name, ies):
    return ('successfulOutcome', {'procedureCode': code, 'criticality': 'reject', 'value': (name, {'protocolIEs': ies})})


def _unsuccessful(code, name, ies):
    return ('unsuccessfulOutcome', {'procedureCode': code, 'criticality': 'reject', 'value': (name, {'protocolIEs': ies})})


def _address(ip: str) -> tuple:
    return (int.from_bytes(ipv4_bytes(ip), 'big'), 32)


def _ncgi(nci: int) -> dict:
    return {'plmn-id': TEST_PLMN_BYTES, 'nr-CI': (nci, 36)}


def handover_request(source_xn_id, amf_id, psi, sst, upf_ip, ul_teid, amf_ip, target_nci, source_nci) -> bytes:
    """gNB source -> gNB cible, code 0. IE 83 : `ng-c-UE-reference` porte
    l'AMF-UE-NGAP-ID de l'UE ; `securityInformation` une clé KgNB* nulle."""
    context = {
        'ng-c-UE-reference': amf_id,
        'cp-TNL-info-source': ('endpointIPAddress', _address(amf_ip)),
        'ueSecurityCapabilities': {'nr-EncyptionAlgorithms': (0, 16), 'nr-IntegrityProtectionAlgorithms': (0, 16),
                                   'e-utra-EncyptionAlgorithms': (0, 16),
                                   'e-utra-IntegrityProtectionAlgorithms': (0, 16)},
        'securityInformation': {'key-NG-RAN-Star': (0, 256), 'ncc': 1},
        'ue-AMBR': {'dl-UE-AMBR': 100_000_000, 'ul-UE-AMBR': 50_000_000},
        'pduSessionResourcesToBeSetup-List': [{
            'pduSessionId': psi, 's-NSSAI': {'sst': bytes([sst])},
            'uL-NG-U-TNLatUPF': ('gtpTunnel', {'tnl-address': _address(upf_ip), 'gtp-teid': ul_teid.to_bytes(4, 'big')}),
            'pduSessionType': 'ipv4',
            'qosFlowsToBeSetup-List': [{'qfi': 1, 'qosFlowLevelQoSParameters': {
                'qos-characteristics': ('non-dynamic', {'fiveQI': 9}),
                'allocationAndRetentionPrio': {'priorityLevel': 8, 'pre-emption-capability': 'shall-not-trigger-preemption',
                                               'pre-emption-vulnerability': 'not-preemptable'}}}]}],
        'rrc-Context': b'\x00',
    }
    history = [('nG-RAN-Cell', b'\x00')]
    return encode_pdu(_initiating(0, 'HandoverRequest', [
        _ie(73, 'reject', 'NG-RANnodeUEXnAPID', source_xn_id),
        _ie(7, 'ignore', 'Cause', ('radioNetwork', 'handover-desirable-for-radio-reasons')),
        _ie(78, 'reject', 'Target-CGI', ('nr', _ncgi(target_nci))),
        _ie(15, 'reject', 'GUAMI', {'plmn-ID': TEST_PLMN_BYTES, 'amf-region-id': (1, 8), 'amf-set-id': (1, 10),
                                    'amf-pointer': (1, 6)}),
        _ie(83, 'reject', 'UEContextInfoHORequest', context),
        _ie(88, 'ignore', 'UEHistoryInformation', history),
    ]))


def handover_request_acknowledge(source_xn_id, target_xn_id, psi) -> bytes:
    """gNB cible -> gNB source, code 0 (succès)."""
    return encode_pdu(_successful(0, 'HandoverRequestAcknowledge', [
        _ie(73, 'ignore', 'NG-RANnodeUEXnAPID', source_xn_id),
        _ie(79, 'ignore', 'NG-RANnodeUEXnAPID', target_xn_id),
        _ie(42, 'ignore', 'PDUSessionResourcesAdmitted-List', [{
            'pduSessionId': psi, 'pduSessionResourceAdmittedInfo': {'qosFlowsAdmitted-List': [{'qfi': 1}]}}]),
        _ie(77, 'ignore', 'OCTET STRING', b'\x00'),
    ]))


def handover_preparation_failure(source_xn_id, cause) -> bytes:
    """gNB cible -> gNB source, code 0 (échec)."""
    return encode_pdu(_unsuccessful(0, 'HandoverPreparationFailure', [
        _ie(73, 'ignore', 'NG-RANnodeUEXnAPID', source_xn_id),
        _ie(7, 'ignore', 'Cause', cause),
    ]))


def sn_status_transfer(source_xn_id, target_xn_id) -> bytes:
    """gNB source -> gNB cible, code 1."""
    return encode_pdu(_initiating(1, 'SNStatusTransfer', [
        _ie(73, 'reject', 'NG-RANnodeUEXnAPID', source_xn_id),
        _ie(79, 'reject', 'NG-RANnodeUEXnAPID', target_xn_id),
        _ie(12, 'ignore', 'DRBsSubjectToStatusTransfer-List', [{
            'drbID': 1, 'pdcpStatusTransfer-UL': ('pdcp-sn-12bits', {'cOUNTValue': {'pdcp-SN12': 5, 'hfn-PDCP-SN12': 0}}),
            'pdcpStatusTransfer-DL': ('pdcp-sn-12bits', {'cOUNTValue': {'pdcp-SN12': 7, 'hfn-PDCP-SN12': 0}})}]),
    ], 'ignore'))


def ue_context_release(source_xn_id, target_xn_id) -> bytes:
    """gNB cible -> gNB source, code 6 : fin du HO Xn."""
    return encode_pdu(_initiating(6, 'UEContextRelease', [
        _ie(73, 'reject', 'NG-RANnodeUEXnAPID', source_xn_id),
        _ie(79, 'reject', 'NG-RANnodeUEXnAPID', target_xn_id),
    ], 'ignore'))

"""0.7.16 — messages X2AP (TS 36.423 V17.4.0) encodés en APER par pycrate
depuis le module ASN.1 officiel (lot X2-1 de l'Analyzer, cœur
OIRAN-POLARIS #14 7626289512). Valeurs fictives : PLMN 001/01, clé
KeNB* nulle (fictive, jamais lue par l'Analyzer), conteneurs RRC minimaux.
"""
from pycrate_asn1dir import X2AP

from .fiction import TEST_PLMN_BYTES
from .pcapw import ipv4_bytes

_PDU = X2AP.X2AP_PDU_Descriptions.X2AP_PDU

MMEGI = 0x8001
MMEC = 1


def encode_pdu(value) -> bytes:
    _PDU.set_val(value)
    return _PDU.to_aper()


def _ie(ie_id: int, crit: str, type_name: str, value) -> dict:
    return {'id': ie_id, 'criticality': crit, 'value': (type_name, value)}


def _initiating(code: int, name: str, ies: list, crit: str = 'reject'):
    return ('initiatingMessage', {'procedureCode': code, 'criticality': crit, 'value': (name, {'protocolIEs': ies})})


def _successful(code: int, name: str, ies: list):
    return ('successfulOutcome', {'procedureCode': code, 'criticality': 'reject', 'value': (name, {'protocolIEs': ies})})


def _unsuccessful(code: int, name: str, ies: list):
    return ('unsuccessfulOutcome', {'procedureCode': code, 'criticality': 'reject', 'value': (name, {'protocolIEs': ies})})


def _ecgi(eci: int) -> dict:
    return {'pLMN-Identity': TEST_PLMN_BYTES, 'eUTRANcellIdentifier': (eci, 28)}


def _tunnel(ip: str, teid: int) -> dict:
    return {'transportLayerAddress': (int.from_bytes(ipv4_bytes(ip), 'big'), 32), 'gTP-TEID': teid.to_bytes(4, 'big')}


def _qos(qci: int) -> dict:
    return {'qCI': qci, 'allocationAndRetentionPriority': {
        'priorityLevel': 8, 'pre-emptionCapability': 'shall-not-trigger-pre-emption',
        'pre-emptionVulnerability': 'not-pre-emptable'}}


def handover_request(old_x2_id, mme_id, ebi, qci, sgw_ip, ul_teid, target_eci, source_eci) -> bytes:
    """eNB source -> eNB cible, code 0."""
    context = {
        'mME-UE-S1AP-ID': mme_id,
        'uESecurityCapabilities': {'encryptionAlgorithms': (0, 16), 'integrityProtectionAlgorithms': (0, 16)},
        'aS-SecurityInformation': {'key-eNodeB-star': (0, 256), 'nextHopChainingCount': 1},
        'uEaggregateMaximumBitRate': {'uEaggregateMaximumBitRateDownlink': 100_000_000,
                                      'uEaggregateMaximumBitRateUplink': 50_000_000},
        'e-RABs-ToBeSetup-List': [{'id': 4, 'criticality': 'ignore', 'value': ('E-RABs-ToBeSetup-Item', {
            'e-RAB-ID': ebi, 'e-RAB-Level-QoS-Parameters': _qos(qci),
            'uL-GTPtunnelEndpoint': _tunnel(sgw_ip, ul_teid)})}],
        'rRC-Context': b'\x00',
    }
    history = [('e-UTRAN-Cell', {'global-Cell-ID': _ecgi(source_eci), 'cellType': {'cell-Size': 'small'},
                                 'time-UE-StayedInCell': 10})]
    return encode_pdu(_initiating(0, 'HandoverRequest', [
        _ie(10, 'reject', 'UE-X2AP-ID', old_x2_id),
        _ie(5, 'ignore', 'Cause', ('radioNetwork', 'handover-desirable-for-radio-reasons')),
        _ie(11, 'reject', 'ECGI', _ecgi(target_eci)),
        _ie(23, 'reject', 'GUMMEI', {'gU-Group-ID': {'pLMN-Identity': TEST_PLMN_BYTES,
                                                    'mME-Group-ID': MMEGI.to_bytes(2, 'big')},
                                    'mME-Code': MMEC.to_bytes(1, 'big')}),
        _ie(14, 'reject', 'UE-ContextInformation', context),
        _ie(15, 'ignore', 'UE-HistoryInformation', history),
    ]))


def handover_request_acknowledge(old_x2_id, new_x2_id, ebi, enb_ip, dl_teid) -> bytes:
    """eNB cible -> eNB source, code 0 (succès)."""
    return encode_pdu(_successful(0, 'HandoverRequestAcknowledge', [
        _ie(10, 'ignore', 'UE-X2AP-ID', old_x2_id),
        _ie(9, 'ignore', 'UE-X2AP-ID', new_x2_id),
        _ie(1, 'ignore', 'E-RABs-Admitted-List', [{'id': 0, 'criticality': 'ignore', 'value': (
            'E-RABs-Admitted-Item', {'e-RAB-ID': ebi, 'dL-GTP-TunnelEndpoint': _tunnel(enb_ip, dl_teid)})}]),
        _ie(12, 'ignore', 'TargeteNBtoSource-eNBTransparentContainer', b'\x00'),
    ]))


def handover_preparation_failure(old_x2_id, cause) -> bytes:
    """eNB cible -> eNB source, code 0 (échec)."""
    return encode_pdu(_unsuccessful(0, 'HandoverPreparationFailure', [
        _ie(10, 'ignore', 'UE-X2AP-ID', old_x2_id),
        _ie(5, 'ignore', 'Cause', cause),
    ]))


def sn_status_transfer(old_x2_id, new_x2_id, ebi) -> bytes:
    """eNB source -> eNB cible, code 4."""
    return encode_pdu(_initiating(4, 'SNStatusTransfer', [
        _ie(10, 'reject', 'UE-X2AP-ID', old_x2_id),
        _ie(9, 'reject', 'UE-X2AP-ID', new_x2_id),
        _ie(18, 'ignore', 'E-RABs-SubjectToStatusTransfer-List', [{'id': 19, 'criticality': 'ignore', 'value': (
            'E-RABs-SubjectToStatusTransfer-Item', {'e-RAB-ID': ebi, 'uL-COUNTvalue': {'pDCP-SN': 5, 'hFN': 0},
                                                    'dL-COUNTvalue': {'pDCP-SN': 7, 'hFN': 0}})}]),
    ], 'ignore'))


def ue_context_release(old_x2_id, new_x2_id) -> bytes:
    """eNB cible -> eNB source, code 5 : fin du handover X2."""
    return encode_pdu(_initiating(5, 'UEContextRelease', [
        _ie(10, 'reject', 'UE-X2AP-ID', old_x2_id),
        _ie(9, 'reject', 'UE-X2AP-ID', new_x2_id),
    ], 'ignore'))


# 0.7.17 — EN-DC (lot X2-2 de l'Analyzer, cœur OIRAN-POLARIS #14 7628065279) :
# ajout, reconfiguration et libération du SgNB (TS 36.423 V17.4.0 §8.7.4 à
# §8.7.10). Clé S-KgNB nulle (fictive, jamais lue par l'Analyzer).
def _arp() -> dict:
    return {'priorityLevel': 8, 'pre-emptionCapability': 'shall-not-trigger-pre-emption',
            'pre-emptionVulnerability': 'not-pre-emptable'}


def _gbr() -> dict:
    return {'e-RAB-MaximumBitrateDL': 10_000_000, 'e-RAB-MaximumBitrateUL': 5_000_000,
            'e-RAB-GuaranteedBitrateDL': 1_000_000, 'e-RAB-GuaranteedBitrateUL': 500_000}


def sgnb_addition_request(menb_id, ebi, qci, pdcp_at_sgnb: bool, sgw_ip, ul_teid, menb_ip, menb_teid,
                          eci, full: bool = False) -> bytes:
    """MeNB -> en-gNB, code 27. PDCP au SgNB : la branche `sgNBPDCPpresent`
    porte `s1-UL-GTPtunnelEndpoint` (TEID S1-U montant du SGW) ; PDCP au
    MeNB : `sgNBPDCPnotpresent`, sans aucune clé S1. `full` : tous les
    champs optionnels de la branche (garde du décodeur)."""
    if pdcp_at_sgnb:
        present = {'full-E-RAB-Level-QoS-Parameters': {'qCI': qci, 'allocationAndRetentionPriority': _arp()},
                   's1-UL-GTPtunnelEndpoint': _tunnel(sgw_ip, ul_teid)}
        if full:
            present['full-E-RAB-Level-QoS-Parameters']['gbrQosInformation'] = _gbr()
            present['max-MCG-admit-E-RAB-Level-QoS-Parameters'] = _gbr()
            present['dL-Forwarding'] = 'dL-forwardingProposed'
            present['meNB-DL-GTP-TEIDatMCG'] = _tunnel(menb_ip, menb_teid)
        config = ('sgNBPDCPpresent', present)
        resources = {'pDCPatSgNB': 'present', 'mCGresources': 'not-present', 'sCGresources': 'present'}
    else:
        config = ('sgNBPDCPnotpresent', {
            'requested-SCG-E-RAB-Level-QoS-Parameters': {'qCI': qci, 'allocationAndRetentionPriority': _arp()},
            'meNB-UL-GTP-TEIDatPDCP': _tunnel(menb_ip, menb_teid), 'rlc-Mode': 'rlc-am'})
        resources = {'pDCPatSgNB': 'not-present', 'mCGresources': 'present', 'sCGresources': 'present'}
    item = {'e-RAB-ID': ebi, 'drb-ID': 1, 'en-DC-ResourceConfiguration': resources, 'resource-configuration': config}
    return encode_pdu(_initiating(27, 'SgNBAdditionRequest', [
        _ie(111, 'reject', 'UE-X2AP-ID', menb_id),
        _ie(248, 'reject', 'NRUESecurityCapabilities', {'nRencryptionAlgorithms': (0, 16),
                                                        'nRintegrityProtectionAlgorithms': (0, 16)}),
        _ie(203, 'reject', 'SgNBSecurityKey', (0, 256)),
        _ie(204, 'reject', 'UEAggregateMaximumBitRate', {'uEaggregateMaximumBitRateDownlink': 100_000_000,
                                                         'uEaggregateMaximumBitRateUplink': 50_000_000}),
        _ie(205, 'reject', 'E-RABs-ToBeAdded-SgNBAddReqList', [{'id': 209, 'criticality': 'reject', 'value': (
            'E-RABs-ToBeAdded-SgNBAddReq-Item', item)}]),
        _ie(206, 'reject', 'MeNBtoSgNBContainer', b'\x00'),
        _ie(279, 'reject', 'ECGI', _ecgi(eci)),
    ]))


def sgnb_addition_request_acknowledge(menb_id, sgnb_id, ebi, gnb_ip, dl_teid) -> bytes:
    """en-gNB -> MeNB, code 27 (succès)."""
    item = {'e-RAB-ID': ebi, 'en-DC-ResourceConfiguration': {
        'pDCPatSgNB': 'present', 'mCGresources': 'not-present', 'sCGresources': 'present'},
        'resource-configuration': ('sgNBPDCPpresent', {
            's1-DL-GTPtunnelEndpoint': _tunnel(gnb_ip, dl_teid)})}
    return encode_pdu(_successful(27, 'SgNBAdditionRequestAcknowledge', [
        _ie(111, 'ignore', 'UE-X2AP-ID', menb_id),
        _ie(207, 'ignore', 'SgNB-UE-X2AP-ID', sgnb_id),
        _ie(210, 'ignore', 'E-RABs-Admitted-ToBeAdded-SgNBAddReqAckList', [{'id': 213, 'criticality': 'ignore',
                                                                            'value': ('E-RABs-Admitted-ToBeAdded-SgNBAddReqAck-Item', item)}]),
        _ie(211, 'reject', 'SgNBtoMeNBContainer', b'\x00'),
    ]))


def sgnb_addition_request_reject(menb_id, cause) -> bytes:
    """en-gNB -> MeNB, code 27 (échec)."""
    return encode_pdu(_unsuccessful(27, 'SgNBAdditionRequestReject', [
        _ie(111, 'ignore', 'UE-X2AP-ID', menb_id),
        _ie(5, 'ignore', 'Cause', cause),
    ]))


def sgnb_reconfiguration_complete(menb_id, sgnb_id) -> bytes:
    """MeNB -> en-gNB, code 28."""
    return encode_pdu(_initiating(28, 'SgNBReconfigurationComplete', [
        _ie(111, 'reject', 'UE-X2AP-ID', menb_id),
        _ie(207, 'reject', 'SgNB-UE-X2AP-ID', sgnb_id),
        _ie(214, 'ignore', 'ResponseInformationSgNBReconfComp',
            ('success-SgNBReconfComp', {'meNBtoSgNBContainer': b'\x00'})),
    ], 'ignore'))


def sgnb_release_request(menb_id, sgnb_id, cause) -> bytes:
    """MeNB -> en-gNB, code 31."""
    return encode_pdu(_initiating(31, 'SgNBReleaseRequest', [
        _ie(111, 'reject', 'UE-X2AP-ID', menb_id),
        _ie(207, 'reject', 'SgNB-UE-X2AP-ID', sgnb_id),
        _ie(5, 'ignore', 'Cause', cause),
    ]))


def sgnb_release_request_acknowledge(menb_id, sgnb_id) -> bytes:
    """en-gNB -> MeNB, code 31 (succès)."""
    return encode_pdu(_successful(31, 'SgNBReleaseRequestAcknowledge', [
        _ie(111, 'ignore', 'UE-X2AP-ID', menb_id),
        _ie(207, 'ignore', 'SgNB-UE-X2AP-ID', sgnb_id),
    ]))

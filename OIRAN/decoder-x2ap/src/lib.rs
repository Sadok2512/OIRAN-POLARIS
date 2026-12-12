//! 0.1.0 (Analyzer 2.67.12, lot X2-1, cœur OIRAN-POLARIS #14 7626289512) —
//! X2AP (TS 36.423 V17.4.0, référence `36423-h40.txt` de pycrate 0.7.8) :
//! enveloppe APER `X2AP-PDU` et conteneur d'IE génériques, comme
//! `decoder-s1ap`. Lot X2-1 : messages du handover X2 nommés (codes 0, 1,
//! 3, 4, 5) ; les autres codes sortent `UnknownX2APProcedure` avec leurs IE.
//!
//! IE lues : Old et New eNB UE X2AP ID (10, 9), Cause (5, catégorie),
//! `UE-ContextInformation` (14) dont SEUL le premier champ,
//! `mME-UE-S1AP-ID`, est lu : l'IE porte `AS-SecurityInformation`
//! (KeNB*, clé dérivée), elle est publiée retenue (`WITHHELD`, sans
//! empreinte, `is_withheld_key_material`). Les autres IE sont gardées par
//! longueur et SHA-256 (`Partial`).
//!
//! 0.2.0 (Analyzer 2.67.13, lot X2-2 EN-DC, cœur 7628065279) — ajout,
//! reconfiguration, modification et libération du SgNB nommés (codes 27 à
//! 32) ; MeNB / SgNB UE X2AP ID (111, 207) ; IE 205 lue jusqu'au TEID S1-U
//! montant des E-RAB en PDCP au SgNB ; IE 203 `SgNBSecurityKey` (S-KgNB, clé
//! dérivée) jamais lue, publiée retenue.
//!
//! 0.3.0 (Analyzer 2.67.14, lot X2-3) — les 107 messages des 59 procédures
//! de TS 36.423 V17.4.0 sont nommés ; seuls ceux du handover X2 et de l'EN-DC
//! ont des IE lues.

use event_schema::{
    is_withheld_key_material, sha256_hex, DecodeStatus, Direction, EvidenceReference, EvidenceState,
    InformationElement, NamedValue, NormalizedEvent, Protocol,
};
use plugin_runtime::{
    DecoderCapabilities, DecoderInput, DecoderManifest, DecoderOutput, ProtocolDecoder, PLUGIN_API_VERSION,
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SCHEMA_VERSION: &str = "3GPP TS 36.423 V17.4.0";

#[derive(Default)]
pub struct X2apDecoder;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PduKind {
    Initiating,
    SuccessfulOutcome,
    UnsuccessfulOutcome,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct X2apIe {
    pub id: u16,
    pub criticality: u8,
    pub value: Vec<u8>,
    pub known_name: Option<&'static str>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct X2apPdu {
    pub kind: PduKind,
    pub procedure_code: u8,
    pub criticality: u8,
    pub message_name: &'static str,
    pub ies: Vec<X2apIe>,
}

/// Les messages nommés (TS 36.423 V17.4.0 §8.2, §8.3.6 ; codes de
/// `X2AP-Constants`). Lot X2-1 : le handover X2.
pub const MESSAGES: &[(u8, PduKind, &str)] = &[
    (0, PduKind::Initiating, "HandoverRequest"),
    (0, PduKind::SuccessfulOutcome, "HandoverRequestAcknowledge"),
    (0, PduKind::UnsuccessfulOutcome, "HandoverPreparationFailure"),
    (1, PduKind::Initiating, "HandoverCancel"),
    (3, PduKind::Initiating, "ErrorIndication"),
    (4, PduKind::Initiating, "SNStatusTransfer"),
    (5, PduKind::Initiating, "UEContextRelease"),
    // 0.2.0 (Analyzer 2.67.13, lot X2-2 EN-DC, cœur OIRAN-POLARIS #14
    // 7628065279) — TS 36.423 V17.4.0 §8.7.4 à §8.7.10.
    (27, PduKind::Initiating, "SgNBAdditionRequest"),
    (27, PduKind::SuccessfulOutcome, "SgNBAdditionRequestAcknowledge"),
    (27, PduKind::UnsuccessfulOutcome, "SgNBAdditionRequestReject"),
    (28, PduKind::Initiating, "SgNBReconfigurationComplete"),
    (29, PduKind::Initiating, "SgNBModificationRequest"),
    (29, PduKind::SuccessfulOutcome, "SgNBModificationRequestAcknowledge"),
    (29, PduKind::UnsuccessfulOutcome, "SgNBModificationRequestReject"),
    (30, PduKind::Initiating, "SgNBModificationRequired"),
    (30, PduKind::SuccessfulOutcome, "SgNBModificationConfirm"),
    (30, PduKind::UnsuccessfulOutcome, "SgNBModificationRefuse"),
    (31, PduKind::Initiating, "SgNBReleaseRequest"),
    (31, PduKind::SuccessfulOutcome, "SgNBReleaseRequestAcknowledge"),
    (31, PduKind::UnsuccessfulOutcome, "SgNBReleaseRequestReject"),
    (32, PduKind::Initiating, "SgNBReleaseRequired"),
    (32, PduKind::SuccessfulOutcome, "SgNBReleaseConfirm"),
    // 0.3.0 (Analyzer 2.67.14, lot X2-3 « noms seuls », cœur OIRAN-POLARIS
    // #14 7626289512 et 7629103213) — tous les autres messages de TS 36.423
    // V17.4.0 (`X2AP_ELEMENTARY_PROCEDURES` de pycrate 0.7.8, copiés par
    // programme) : X2 Setup, Reset, configuration, charge, mobilité, SeNB,
    // EN-DC Setup et configuration, trace, MBS, CHO… Noms seulement : leurs IE
    // gardent le conteneur générique. Avant : `UnknownX2APProcedure`.
    (2, PduKind::Initiating, "LoadInformation"),
    (6, PduKind::Initiating, "X2SetupRequest"),
    (6, PduKind::SuccessfulOutcome, "X2SetupResponse"),
    (6, PduKind::UnsuccessfulOutcome, "X2SetupFailure"),
    (7, PduKind::Initiating, "ResetRequest"),
    (7, PduKind::SuccessfulOutcome, "ResetResponse"),
    (8, PduKind::Initiating, "ENBConfigurationUpdate"),
    (8, PduKind::SuccessfulOutcome, "ENBConfigurationUpdateAcknowledge"),
    (8, PduKind::UnsuccessfulOutcome, "ENBConfigurationUpdateFailure"),
    (9, PduKind::Initiating, "ResourceStatusRequest"),
    (9, PduKind::SuccessfulOutcome, "ResourceStatusResponse"),
    (9, PduKind::UnsuccessfulOutcome, "ResourceStatusFailure"),
    (10, PduKind::Initiating, "ResourceStatusUpdate"),
    (11, PduKind::Initiating, "PrivateMessage"),
    (12, PduKind::Initiating, "MobilityChangeRequest"),
    (12, PduKind::SuccessfulOutcome, "MobilityChangeAcknowledge"),
    (12, PduKind::UnsuccessfulOutcome, "MobilityChangeFailure"),
    (13, PduKind::Initiating, "RLFIndication"),
    (14, PduKind::Initiating, "HandoverReport"),
    (15, PduKind::Initiating, "CellActivationRequest"),
    (15, PduKind::SuccessfulOutcome, "CellActivationResponse"),
    (15, PduKind::UnsuccessfulOutcome, "CellActivationFailure"),
    (16, PduKind::Initiating, "X2Release"),
    (17, PduKind::Initiating, "X2APMessageTransfer"),
    (18, PduKind::Initiating, "X2RemovalRequest"),
    (18, PduKind::SuccessfulOutcome, "X2RemovalResponse"),
    (18, PduKind::UnsuccessfulOutcome, "X2RemovalFailure"),
    (19, PduKind::Initiating, "SeNBAdditionRequest"),
    (19, PduKind::SuccessfulOutcome, "SeNBAdditionRequestAcknowledge"),
    (19, PduKind::UnsuccessfulOutcome, "SeNBAdditionRequestReject"),
    (20, PduKind::Initiating, "SeNBReconfigurationComplete"),
    (21, PduKind::Initiating, "SeNBModificationRequest"),
    (21, PduKind::SuccessfulOutcome, "SeNBModificationRequestAcknowledge"),
    (21, PduKind::UnsuccessfulOutcome, "SeNBModificationRequestReject"),
    (22, PduKind::Initiating, "SeNBModificationRequired"),
    (22, PduKind::SuccessfulOutcome, "SeNBModificationConfirm"),
    (22, PduKind::UnsuccessfulOutcome, "SeNBModificationRefuse"),
    (23, PduKind::Initiating, "SeNBReleaseRequest"),
    (24, PduKind::Initiating, "SeNBReleaseRequired"),
    (24, PduKind::SuccessfulOutcome, "SeNBReleaseConfirm"),
    (25, PduKind::Initiating, "SeNBCounterCheckRequest"),
    (26, PduKind::Initiating, "RetrieveUEContextRequest"),
    (26, PduKind::SuccessfulOutcome, "RetrieveUEContextResponse"),
    (26, PduKind::UnsuccessfulOutcome, "RetrieveUEContextFailure"),
    (33, PduKind::Initiating, "SgNBCounterCheckRequest"),
    (34, PduKind::Initiating, "SgNBChangeRequired"),
    (34, PduKind::SuccessfulOutcome, "SgNBChangeConfirm"),
    (34, PduKind::UnsuccessfulOutcome, "SgNBChangeRefuse"),
    (35, PduKind::Initiating, "RRCTransfer"),
    (36, PduKind::Initiating, "ENDCX2SetupRequest"),
    (36, PduKind::SuccessfulOutcome, "ENDCX2SetupResponse"),
    (36, PduKind::UnsuccessfulOutcome, "ENDCX2SetupFailure"),
    (37, PduKind::Initiating, "ENDCConfigurationUpdate"),
    (37, PduKind::SuccessfulOutcome, "ENDCConfigurationUpdateAcknowledge"),
    (37, PduKind::UnsuccessfulOutcome, "ENDCConfigurationUpdateFailure"),
    (38, PduKind::Initiating, "SecondaryRATDataUsageReport"),
    (39, PduKind::Initiating, "ENDCCellActivationRequest"),
    (39, PduKind::SuccessfulOutcome, "ENDCCellActivationResponse"),
    (39, PduKind::UnsuccessfulOutcome, "ENDCCellActivationFailure"),
    (40, PduKind::Initiating, "ENDCPartialResetRequired"),
    (40, PduKind::SuccessfulOutcome, "ENDCPartialResetConfirm"),
    (41, PduKind::Initiating, "EUTRANRCellResourceCoordinationRequest"),
    (41, PduKind::SuccessfulOutcome, "EUTRANRCellResourceCoordinationResponse"),
    (42, PduKind::Initiating, "SgNBActivityNotification"),
    (43, PduKind::Initiating, "ENDCX2RemovalRequest"),
    (43, PduKind::SuccessfulOutcome, "ENDCX2RemovalResponse"),
    (43, PduKind::UnsuccessfulOutcome, "ENDCX2RemovalFailure"),
    (44, PduKind::Initiating, "DataForwardingAddressIndication"),
    (45, PduKind::Initiating, "GNBStatusIndication"),
    (46, PduKind::Initiating, "DeactivateTrace"),
    (47, PduKind::Initiating, "TraceStart"),
    (48, PduKind::Initiating, "ENDCConfigurationTransfer"),
    (49, PduKind::Initiating, "HandoverSuccess"),
    (50, PduKind::Initiating, "ConditionalHandoverCancel"),
    (51, PduKind::Initiating, "EarlyStatusTransfer"),
    (52, PduKind::Initiating, "CellTrafficTrace"),
    (53, PduKind::Initiating, "ENDCResourceStatusUpdate"),
    (54, PduKind::Initiating, "ENDCResourceStatusRequest"),
    (54, PduKind::SuccessfulOutcome, "ENDCResourceStatusResponse"),
    (54, PduKind::UnsuccessfulOutcome, "ENDCResourceStatusFailure"),
    (55, PduKind::Initiating, "F1CTrafficTransfer"),
    (56, PduKind::Initiating, "UERadioCapabilityIDMappingRequest"),
    (56, PduKind::SuccessfulOutcome, "UERadioCapabilityIDMappingResponse"),
    (57, PduKind::Initiating, "AccessAndMobilityIndication"),
    (59, PduKind::Initiating, "CPC-cancel"),
];

pub const UNKNOWN_PROCEDURE: &str = "UnknownX2APProcedure";

pub fn message_name(code: u8, kind: PduKind) -> &'static str {
    MESSAGES
        .iter()
        .find(|(known, known_kind, _)| *known == code && *known_kind == kind)
        .map_or(UNKNOWN_PROCEDURE, |(_, _, name)| name)
}

/// Les IE nommées (`X2AP-Constants`, TS 36.423 V17.4.0 §9.2).
pub const IES: &[(u16, &str)] = &[
    (1, "E-RABs-Admitted-List"),
    (3, "E-RABs-NotAdmitted-List"),
    (4, "E-RABs-ToBeSetup-Item"),
    (5, "Cause"),
    (9, "New-eNB-UE-X2AP-ID"),
    (10, "Old-eNB-UE-X2AP-ID"),
    (11, "TargetCell-ID"),
    (12, "TargeteNBtoSource-eNBTransparentContainer"),
    (14, "UE-ContextInformation"),
    (15, "UE-HistoryInformation"),
    (17, "CriticalityDiagnostics"),
    (18, "E-RABs-SubjectToStatusTransfer-List"),
    (23, "GUMMEI-ID"),
    // 0.2.0 (lot X2-2).
    (111, "MeNB-UE-X2AP-ID"),
    (203, "SgNBSecurityKey"),
    (204, "SgNBUEAggregateMaximumBitRate"),
    (205, "E-RABs-ToBeAdded-SgNBAddReqList"),
    (206, "MeNBtoSgNBContainer"),
    (207, "SgNB-UE-X2AP-ID"),
    (210, "E-RABs-Admitted-ToBeAdded-SgNBAddReqAckList"),
    (211, "SgNBtoMeNBContainer"),
    (214, "ResponseInformationSgNBReconfComp"),
    (248, "NRUESecurityCapabilities"),
    (279, "MeNBCell-ID"),
];

pub fn ie_name(id: u16) -> Option<&'static str> {
    IES.iter().find(|(known, _)| *known == id).map(|(_, name)| *name)
}

fn be16(v: &[u8]) -> u16 {
    (u16::from(v[0]) << 8) | u16::from(v[1])
}

fn aper_length(data: &[u8]) -> Result<(usize, usize), String> {
    let first = *data.first().ok_or_else(|| "APER length determinant missing".to_string())?;
    if first & 0x80 == 0 {
        Ok((first as usize, 1))
    } else if first & 0xc0 == 0x80 {
        let second = *data.get(1).ok_or_else(|| "APER two-octet length truncated".to_string())?;
        Ok(((((first & 0x3f) as usize) << 8) | second as usize, 2))
    } else {
        Err("APER fragmented length determinant unsupported".into())
    }
}

/// `X2AP-PDU ::= CHOICE { initiatingMessage, successfulOutcome,
/// unsuccessfulOutcome, ... }` ; chaque message est `{ procedureCode,
/// criticality, value }` puis `ProtocolIE-Container` (TS 36.423 §9.3).
pub fn parse(payload: &[u8]) -> Result<X2apPdu, String> {
    if payload.len() < 4 {
        return Err("X2AP-PDU APER envelope truncated".into());
    }
    if payload[0] & 0x80 != 0 {
        return Err("X2AP-PDU extension choice is unsupported".into());
    }
    let kind = match (payload[0] >> 5) & 0x03 {
        0 => PduKind::Initiating,
        1 => PduKind::SuccessfulOutcome,
        2 => PduKind::UnsuccessfulOutcome,
        _ => return Err("unsupported X2AP-PDU choice".into()),
    };
    if payload[0] & 0x1f != 0 {
        return Err("X2AP-PDU has unsupported extension/padding bits".into());
    }
    let procedure_code = payload[1];
    let criticality = payload[2] >> 6;
    if criticality > 2 {
        return Err("invalid X2AP procedure criticality".into());
    }
    let (value_len, len_octets) = aper_length(&payload[3..])?;
    let start = 3 + len_octets;
    let end = start
        .checked_add(value_len)
        .filter(|end| *end <= payload.len())
        .ok_or_else(|| "X2AP open type exceeds SCTP message".to_string())?;
    let value = &payload[start..end];
    if value.len() < 3 {
        return Err("X2AP ProtocolIE container truncated".into());
    }
    if value[0] & 0x80 != 0 {
        return Err("X2AP message extension additions are unsupported".into());
    }
    let count = be16(&value[1..3]) as usize;
    let mut pos = 3;
    let mut ies = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 4 > value.len() {
            return Err("X2AP ProtocolIE header truncated".into());
        }
        let id = be16(&value[pos..pos + 2]);
        let ie_criticality = value[pos + 2] >> 6;
        if ie_criticality > 2 {
            return Err(format!("X2AP IE {id} has invalid criticality"));
        }
        let (len, n) = aper_length(&value[pos + 3..])?;
        pos += 3 + n;
        if pos + len > value.len() {
            return Err(format!("X2AP IE {id} open type truncated"));
        }
        ies.push(X2apIe { id, criticality: ie_criticality, value: value[pos..pos + len].to_vec(), known_name: ie_name(id) });
        pos += len;
    }
    if pos != value.len() {
        return Err(format!("X2AP message has {} unconsumed APER byte(s)", value.len() - pos));
    }
    Ok(X2apPdu { kind, procedure_code, criticality, message_name: message_name(procedure_code, kind), ies })
}

/// 0.2.0 — lecteur APER minimal (PER aligné, valeurs de la racine).
struct Bits<'a> {
    bytes: &'a [u8],
    bit: usize,
}

impl<'a> Bits<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, bit: 0 }
    }
    fn bit(&mut self) -> Result<bool, String> {
        let byte = *self.bytes.get(self.bit / 8).ok_or("APER value truncated")?;
        let value = byte & (0x80 >> (self.bit % 8)) != 0;
        self.bit += 1;
        Ok(value)
    }
    fn bits(&mut self, count: usize) -> Result<u64, String> {
        let mut value = 0u64;
        for _ in 0..count {
            value = (value << 1) | u64::from(self.bit()?);
        }
        Ok(value)
    }
    fn align(&mut self) {
        self.bit = (self.bit + 7) & !7;
    }
    fn octets(&mut self, count: usize) -> Result<&'a [u8], String> {
        self.align();
        let start = self.bit / 8;
        let end = start.checked_add(count).filter(|end| *end <= self.bytes.len()).ok_or("APER octets truncated")?;
        self.bit = end * 8;
        Ok(&self.bytes[start..end])
    }
    fn length(&mut self) -> Result<usize, String> {
        self.align();
        let start = self.bit / 8;
        let (length, octets) = aper_length(&self.bytes[start.min(self.bytes.len())..])?;
        self.bit = (start + octets) * 8;
        Ok(length)
    }
    fn done(&self) -> bool {
        self.bit.div_ceil(8) == self.bytes.len()
    }
    /// `ProtocolExtensionContainer ::= SEQUENCE (SIZE (1..65535)) OF
    /// { id, criticality, extensionValue }` : chaque champ est passé.
    fn skip_extensions(&mut self) -> Result<(), String> {
        self.align();
        let count = u64::from(be16(self.octets(2)?)) + 1;
        for _ in 0..count {
            self.octets(2)?;
            self.bits(2)?;
            let length = self.length()?;
            self.octets(length)?;
        }
        Ok(())
    }
    /// Entier contraint dont l'étendue dépasse 64 Kio : `L − 1` sur
    /// `length_bits` bits, alignement, L octets (X.691 §10.5.7.4).
    fn large(&mut self, length_bits: usize) -> Result<u64, String> {
        let length = self.bits(length_bits)? as usize + 1;
        let octets = self.octets(length)?;
        Ok(octets.iter().fold(0u64, |value, byte| (value << 8) | u64::from(*byte)))
    }
}

/// `E-RAB-Level-QoS-Parameters ::= SEQUENCE { qCI INTEGER (0..255),
/// allocationAndRetentionPriority, gbrQosInformation OPTIONAL, iE-Extensions
/// OPTIONAL, ... }` ; `AllocationAndRetentionPriority ::= SEQUENCE {
/// priorityLevel (0..15), pre-emptionCapability, pre-emptionVulnerability,
/// iE-Extensions OPTIONAL, ... }`.
fn skip_qos(bits: &mut Bits<'_>) -> Result<bool, String> {
    if bits.bit()? {
        return Ok(false);
    }
    let (gbr, extensions) = (bits.bit()?, bits.bit()?);
    bits.octets(1)?;
    if bits.bit()? {
        return Ok(false);
    }
    let arp_extensions = bits.bit()?;
    bits.bits(4 + 1 + 1)?;
    if arp_extensions {
        bits.skip_extensions()?;
    }
    if gbr && !skip_gbr(bits)? {
        return Ok(false);
    }
    if extensions {
        bits.skip_extensions()?;
    }
    Ok(true)
}

/// `GBR-QosInformation ::= SEQUENCE { 4 × BitRate, iE-Extensions OPTIONAL,
/// ... }`, `BitRate ::= INTEGER (0..10000000000)` (1 à 5 octets).
fn skip_gbr(bits: &mut Bits<'_>) -> Result<bool, String> {
    if bits.bit()? {
        return Ok(false);
    }
    let extensions = bits.bit()?;
    for _ in 0..4 {
        bits.large(3)?;
    }
    if extensions {
        bits.skip_extensions()?;
    }
    Ok(true)
}

/// `GTPtunnelEndpoint ::= SEQUENCE { transportLayerAddress BIT STRING
/// (SIZE(1..160, ...)), gTP-TEID OCTET STRING (SIZE (4)), iE-Extensions
/// OPTIONAL, ... }` : le TEID, en hexadécimal.
fn tunnel_teid(bits: &mut Bits<'_>) -> Result<Option<u32>, String> {
    if bits.bit()? {
        return Ok(None);
    }
    let extensions = bits.bit()?;
    if bits.bit()? {
        return Ok(None);
    }
    let address_bits = bits.bits(8)? as usize + 1;
    bits.octets(address_bits.div_ceil(8))?;
    let teid = bits.octets(4)?;
    if extensions {
        bits.skip_extensions()?;
    }
    Ok(Some(u32::from_be_bytes([teid[0], teid[1], teid[2], teid[3]])))
}

/// 0.2.0 (lot X2-2, cœur OIRAN-POLARIS #14 7628065279) — IE 205
/// `E-RABs-ToBeAdded-SgNBAddReqList` (TS 36.423 V17.4.0 §9.1.4.1) : pour
/// chaque E-RAB, la branche de `resource-configuration`. Branche
/// `sgNBPDCPpresent` (PDCP au SgNB) : lue en entier, son
/// `s1-UL-GTPtunnelEndpoint` (TEID S1-U montant du SGW) est la clé S1 du
/// rattachement. Branche `sgNBPDCPnotpresent` (PDCP au MeNB) : aucune clé S1,
/// non lue au-delà (`Partial`). Rend `(valeur, TEID S1-U, statut)`.
pub fn decode_sgnb_addition_erabs(v: &[u8]) -> (Option<String>, Vec<u32>, DecodeStatus) {
    let walk = || -> Result<(String, Vec<u32>, bool), String> {
        let mut bits = Bits::new(v);
        let count = bits.octets(1)?[0] as usize + 1;
        let mut value = format!("erab_count={count}");
        let mut teids = Vec::new();
        let mut complete = true;
        for index in 0..count {
            bits.octets(2)?;
            bits.bits(2)?;
            let length = bits.length()?;
            let mut item = Bits::new(bits.octets(length)?);
            if item.bit()? {
                return Err("E-RAB item extension".into());
            }
            let item_extensions = item.bit()?;
            if item.bit()? {
                return Err("e-RAB-ID extension".into());
            }
            let erab = item.bits(4)?;
            item.bits(5)?;
            if item.bit()? {
                return Err("EN-DC-ResourceConfiguration extension".into());
            }
            let resource_extensions = item.bit()?;
            for _ in 0..3 {
                if item.bit()? {
                    return Err("EN-DC resource extension value".into());
                }
                item.bit()?;
            }
            if resource_extensions {
                item.skip_extensions()?;
            }
            if item.bit()? {
                return Err("resource-configuration extension".into());
            }
            if item.bit()? {
                value.push_str(&format!(",item_{index}_erab_id={erab},item_{index}_pdcp=menb"));
                complete = false;
                continue;
            }
            if item.bit()? {
                return Err("sgNBPDCPpresent extension".into());
            }
            let (max_mcg, forwarding, menb_dl, extensions) = (item.bit()?, item.bit()?, item.bit()?, item.bit()?);
            if !skip_qos(&mut item)? || (max_mcg && !skip_gbr(&mut item)?) {
                return Err("QoS extension".into());
            }
            if forwarding && item.bit()? {
                return Err("dL-Forwarding extension".into());
            }
            if menb_dl && tunnel_teid(&mut item)?.is_none() {
                return Err("meNB-DL-GTP-TEIDatMCG extension".into());
            }
            let teid = tunnel_teid(&mut item)?.ok_or("s1-UL-GTPtunnelEndpoint extension")?;
            if extensions {
                item.skip_extensions()?;
            }
            if item_extensions {
                item.skip_extensions()?;
            }
            if !item.done() {
                return Err("E-RAB item not fully read".into());
            }
            value.push_str(&format!(",item_{index}_erab_id={erab},item_{index}_pdcp=sgnb,item_{index}_s1_ul_teid=0x{teid:08x}"));
            teids.push(teid);
        }
        if !bits.done() {
            return Err("E-RAB list not fully read".into());
        }
        Ok((value, teids, complete))
    };
    match walk() {
        Ok((value, teids, true)) => (Some(value), teids, DecodeStatus::Decoded),
        Ok((value, teids, false)) => (Some(value), teids, DecodeStatus::Partial),
        Err(_) => (None, Vec::new(), DecodeStatus::Malformed),
    }
}

/// `UE-X2AP-ID ::= INTEGER (0..4095)` : deux octets alignés.
fn decode_x2ap_id(name: &str, v: &[u8]) -> (Option<String>, DecodeStatus) {
    match v {
        [high, low] => (Some(format!("{name}={}", (u16::from(*high) << 8) | u16::from(*low))), DecodeStatus::Decoded),
        _ => (None, DecodeStatus::Malformed),
    }
}

/// `Cause ::= CHOICE { radioNetwork, transport, protocol, misc, ... }`
/// (TS 36.423 §9.2.6) : le bit d'extension puis l'index sur 2 bits.
fn decode_cause(v: &[u8]) -> (Option<String>, DecodeStatus) {
    let Some(first) = v.first() else { return (None, DecodeStatus::Malformed) };
    let category = if first & 0x80 != 0 {
        "extension"
    } else {
        match (first >> 5) & 0x03 {
            0 => "radio_network",
            1 => "transport",
            2 => "protocol",
            _ => "misc",
        }
    };
    let hex: String = v.iter().map(|byte| format!("{byte:02x}")).collect();
    (Some(format!("cause_category={category},cause_aper=0x{hex}")), DecodeStatus::Partial)
}

/// `UE-ContextInformation ::= SEQUENCE { mME-UE-S1AP-ID UE-S1AP-ID, ...,
/// subscriberProfileIDforRFP OPTIONAL, ..., handoverRestrictionList
/// OPTIONAL, locationReportingInformation OPTIONAL, iE-Extensions OPTIONAL,
/// ... }` : le bit d'extension, 4 bits de présence, puis `UE-S1AP-ID ::=
/// INTEGER (0..4294967295)` — longueur `L − 1` sur 2 bits, alignement, L
/// octets. Rien d'autre n'est lu (le champ suivant porte KeNB*). Rendu sous
/// la forme de l'IE 0 S1AP de `decoder-s1ap` (`decode_s1ap_id` replie
/// l'octet de longueur `(L − 1) << 6` puis les L octets), pour que le
/// `mme_ue_s1ap_id` X2 se compare à celui des events S1AP.
pub fn context_mme_ue_s1ap_id(v: &[u8]) -> Option<u64> {
    let first = *v.first()?;
    if first & 0x80 != 0 {
        return None;
    }
    let length = usize::from(first >> 1 & 0x03) + 1;
    let octets = v.get(1..1 + length)?;
    Some(octets.iter().fold(((length - 1) as u64) << 6, |value, byte| (value << 8) | u64::from(*byte)))
}

impl ProtocolDecoder for X2apDecoder {
    fn manifest(&self) -> DecoderManifest {
        DecoderManifest {
            decoder_name: "decoder-x2ap",
            decoder_version: VERSION,
            api_version: PLUGIN_API_VERSION,
            protocol: Protocol::X2ap,
            specification: SCHEMA_VERSION,
            deterministic: true,
        }
    }
    fn capabilities(&self) -> DecoderCapabilities {
        DecoderCapabilities {
            message_families: &["Handover Preparation", "Handover Cancel", "SN Status Transfer", "UE Context Release", "Error Indication"],
            preserves_unknown_fields: true,
            supports_extensions: false,
            limitations: &[
                "lot X2-1 : handover X2 nommé ; autres procédures `UnknownX2APProcedure`",
                "UE-ContextInformation retenue (KeNB*) : seul mME-UE-S1AP-ID est lu",
                "APER fragmented lengths and extension additions unsupported",
            ],
        }
    }
    fn decode(&self, input: &DecoderInput<'_>) -> DecoderOutput {
        let pdu = match parse(input.payload) {
            Ok(pdu) => pdu,
            Err(error) => {
                return DecoderOutput { status: DecodeStatus::Malformed, events: Vec::new(), errors: vec![error] };
            }
        };
        let mut identifiers = Vec::new();
        let mut elements = Vec::new();
        let mut errors = Vec::new();
        let mut status = DecodeStatus::Decoded;
        for ie in &pdu.ies {
            let (value, ie_status) = match ie.id {
                10 => decode_x2ap_id("old_enb_ue_x2ap_id", &ie.value),
                9 => decode_x2ap_id("new_enb_ue_x2ap_id", &ie.value),
                // 0.2.0 (lot X2-2) — MeNB / SgNB UE X2AP ID, E-RAB à ajouter.
                111 => decode_x2ap_id("menb_ue_x2ap_id", &ie.value),
                207 => decode_x2ap_id("sgnb_ue_x2ap_id", &ie.value),
                205 => {
                    let (value, teids, status) = decode_sgnb_addition_erabs(&ie.value);
                    for teid in teids {
                        identifiers.push(NamedValue {
                            name: "sgnb_s1_ul_teid".into(),
                            value: format!("0x{teid:08x}"),
                            pseudonymized: false,
                        });
                    }
                    (value, status)
                }
                5 => decode_cause(&ie.value),
                14 => match context_mme_ue_s1ap_id(&ie.value) {
                    Some(mme) => (Some(format!("x2_mme_ue_s1ap_id={mme}")), DecodeStatus::Decoded),
                    None => (None, DecodeStatus::Malformed),
                },
                _ => (None, DecodeStatus::Partial),
            };
            if ie_status == DecodeStatus::Malformed {
                status = DecodeStatus::Malformed;
            } else if ie_status == DecodeStatus::Partial && status == DecodeStatus::Decoded {
                status = DecodeStatus::Partial;
            }
            if let Some(value) = &value {
                for pair in value.split(',') {
                    if let Some((key, val)) = pair.split_once('=') {
                        if matches!(
                            key,
                            "old_enb_ue_x2ap_id" | "new_enb_ue_x2ap_id" | "x2_mme_ue_s1ap_id" | "menb_ue_x2ap_id" | "sgnb_ue_x2ap_id"
                        ) {
                            identifiers.push(NamedValue { name: key.into(), value: val.into(), pseudonymized: false });
                        }
                    }
                }
            }
            if ie.known_name.is_none() {
                errors.push(format!("unknown X2AP IE {} preserved by length and SHA-256", ie.id));
            }
            if is_withheld_key_material("decoder-x2ap", ie.id) {
                elements.push(InformationElement::withheld(Some(ie.id), ie.value.len() as u32));
            } else {
                elements.push(InformationElement {
                    id: Some(ie.id),
                    name: ie.known_name.unwrap_or("Unknown IE").into(),
                    length: ie.value.len() as u32,
                    value,
                    raw_sha256: Some(sha256_hex(&ie.value)),
                    status: ie_status,
                });
            }
        }
        let mut event = NormalizedEvent {
            pseudonym_key_id: None,
            event_id: String::new(),
            stable_event_key: String::new(),
            parent_event_id: None,
            probe_id: String::new(),
            capture_point_id: input.interface.into(),
            capture_id: input.capture_id.into(),
            packet_references: input.packet_references.to_vec(),
            timestamp: input.timestamp.clone(),
            interface: input.interface.into(),
            protocol: Protocol::X2ap,
            message_name: pdu.message_name.into(),
            message_type: match pdu.kind {
                PduKind::Initiating => 0,
                PduKind::SuccessfulOutcome => 1,
                PduKind::UnsuccessfulOutcome => 2,
            },
            procedure_code: Some(u32::from(pdu.procedure_code)),
            procedure: None,
            security_state: None,
            source_byte_offset: None,
            source_endpoint: input.source_endpoint.clone(),
            destination_endpoint: input.destination_endpoint.clone(),
            // eNB ↔ eNB : ni montant ni descendant.
            direction: Direction::Unknown,
            session_identifiers: identifiers,
            information_elements: elements,
            decoder_name: "decoder-x2ap".into(),
            decoder_version: VERSION.into(),
            schema_version: NormalizedEvent::SCHEMA_VERSION,
            decoding_status: status.clone(),
            errors: errors.clone(),
            raw_payload_reference: input.raw_payload_reference.into(),
            evidence_references: vec![EvidenceReference {
                state: EvidenceState::Exact,
                kind: "packet-provenance".into(),
                reference: input.raw_payload_reference.into(),
            }],
            sbi: None,
        };
        event.assign_deterministic_id();
        DecoderOutput { status, events: vec![event], errors }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    /// Vecteurs encodés par pycrate 0.7.8 (`X2AP`, générateur 0.7.16) :
    /// HandoverRequest (Old X2AP ID 7, `mME-UE-S1AP-ID` 5000), Acknowledge
    /// (7, 9), Preparation Failure, SN Status Transfer, UE Context Release.
    #[test]
    fn handover_x2_messages_are_named_and_read_0_1_0() {
        let request = parse(&hex("0000008081000006000a00020007000540020000000b00080000f11000002010001700070000f110800101000e0047021388000000000000000000000000000000000000000000000000000000000000000000000000002305f5e1006002faf080000004400e0500092003e0c0000201000012340100000f400c000000f1100000101080000a")).unwrap();
        assert_eq!(request.message_name, "HandoverRequest");
        let context = request.ies.iter().find(|ie| ie.id == 14).unwrap();
        // S1AP IE 0 pour 5000 : `40 13 88`, replié en 0x401388.
        assert_eq!(context_mme_ue_s1ap_id(&context.value), Some(0x40_1388));
        let names: Vec<_> = [
            "20000029000004000a4002000700094002000900014010000000400b2281f0c000020200000055000c40020100",
            "4000000f000002000a40020007000540020600",
            "00044023000003000a0002000700090002000900124010000013400b0500000500000000070000",
            "0005400f000002000a00020007000900020009",
        ]
        .iter()
        .map(|vector| parse(&hex(vector)).unwrap().message_name)
        .collect();
        assert_eq!(names, ["HandoverRequestAcknowledge", "HandoverPreparationFailure", "SNStatusTransfer", "UEContextRelease"]);
        assert_eq!(decode_x2ap_id("old_enb_ue_x2ap_id", &[0, 7]).0.as_deref(), Some("old_enb_ue_x2ap_id=7"));
        // 0.3.0 (lot X2-3) — 36 est nommé ; seul le code 58 n'a pas de
        // procédure dans TS 36.423 V17.4.0 (adaptation déclarée).
        assert_eq!(message_name(58, PduKind::Initiating), UNKNOWN_PROCEDURE);
        assert!(parse(&[0, 0]).is_err());
    }

    /// 0.2.0 (lot X2-2) — vecteurs pycrate 0.7.8 (générateur 0.7.17) : IE
    /// 205 minimale et complète (GBR, max-MCG, dL-Forwarding, meNB-DL) en
    /// PDCP au SgNB (TEID S1-U 0x01020304), et en PDCP au MeNB (aucun TEID) ;
    /// les messages EN-DC nommés.
    #[test]
    fn endc_sgnb_messages_and_erab_list_are_read_0_2_0() {
        let (value, teids, status) = decode_sgnb_addition_erabs(&hex("0000d100100a004000092003e0c000020a01020304"));
        assert_eq!((teids.clone(), status), (vec![0x0102_0304], DecodeStatus::Decoded), "{value:?}");
        assert!(value.unwrap().contains("item_0_pdcp=sgnb,item_0_s1_ul_teid=0x01020304"));
        let (_, full, status) = decode_sgnb_addition_erabs(&hex("0000d1003a0a0041c8092010989680404c4b40400f42404007a12010989680404c4b40400f42404007a12001f0c00002140a0b0c0d03e0c000020a01020304"));
        assert_eq!((full, status), (vec![0x0102_0304], DecodeStatus::Decoded));
        let (value, none, status) = decode_sgnb_addition_erabs(&hex("0000d100110a010400092003e0c00002140a0b0c0d00"));
        assert_eq!((none.len(), status), (0, DecodeStatus::Partial));
        assert!(value.unwrap().contains("item_0_pdcp=menb"));
        assert_eq!(decode_sgnb_addition_erabs(&[]).2, DecodeStatus::Malformed);
        let names: Vec<_> = [
            "001b006f000007006f0002000300f80005000000000000cb0020000000000000000000000000000000000000000000000000000000000000000000cc000a1805f5e1006002faf08000cd00150000d100100a004000092003e0c000020a0102030400ce00020100011700080000f11000001010",
            "201b002b000004006f4002000300cf4002000400d240120000d5400d0a080001f0c000021e0000005500d300020100",
            "401b000f000002006f400200030005400211c0",
            "001c4016000003006f0002000300cf0002000400d64003100100",
            "001f0015000003006f0002000300cf00020004000540021400",
            "201f000f000002006f4002000300cf40020004",
        ]
        .iter()
        .map(|vector| parse(&hex(vector)).unwrap().message_name)
        .collect();
        assert_eq!(
            names,
            ["SgNBAdditionRequest", "SgNBAdditionRequestAcknowledge", "SgNBAdditionRequestReject",
             "SgNBReconfigurationComplete", "SgNBReleaseRequest", "SgNBReleaseRequestAcknowledge"]
        );
    }

    /// 0.2.0 — l'IE 203 (S-KgNB) est retenue : jamais lue, publiée
    /// `WITHHELD`, sans empreinte, par le vrai `decode`.
    #[test]
    fn sgnb_security_key_is_withheld_0_2_0() {
        use event_schema::{Endpoint, ExactTimestamp, PacketReference, PseudonymKey};
        assert!(is_withheld_key_material("decoder-x2ap", 203));
        let payload = hex("001b006f000007006f0002000300f80005000000000000cb0020000000000000000000000000000000000000000000000000000000000000000000cc000a1805f5e1006002faf08000cd00150000d100100a004000092003e0c000020a0102030400ce00020100011700080000f11000001010");
        let packets = vec![PacketReference {
            rotation_index: None,
            original_segment_name: None,
            source_file: "synthetic.pcap".into(),
            sctp_association: None,
            source_sha256: None,
            packet_number: 1,
            byte_offset: 0,
            interface_id: 0,
            link_type: None,
            sll2_protocol_type: None,
            sll2_reserved: None,
            sll2_interface_index: None,
            sll2_arphrd_type: None,
            sll2_packet_type: None,
            sll2_address_length: None,
            sll2_address: None,
            captured_length: payload.len() as u32,
            original_length: payload.len() as u32,
        }];
        let timestamp = ExactTimestamp { seconds: 1, nanoseconds: 0, raw_ticks: 1_000_000_000, resolution_base: 10, resolution_exponent: 9 };
        let key = PseudonymKey::from_bytes([3; 32]);
        let endpoint = |name: &str| Endpoint { address: name.into(), port: Some(36422), network_function: Some("eNB".into()) };
        let input = DecoderInput {
            capture_id: "cap-syn",
            packet_references: &packets,
            timestamp: &timestamp,
            interface: "X2",
            source_endpoint: endpoint("menb"),
            destination_endpoint: endpoint("en-gnb"),
            payload: &payload,
            raw_payload_reference: "sha256:synthetic",
            pseudonym_key: &key,
        };
        let output = X2apDecoder.decode(&input);
        let [event] = output.events.as_slice() else { panic!("{:?}", output.errors) };
        assert_eq!(event.message_name, "SgNBAdditionRequest");
        let security = event.information_elements.iter().find(|ie| ie.id == Some(203)).unwrap();
        assert_eq!(security.value.as_deref(), Some(event_schema::KEY_MATERIAL_WITHHELD_IE_VALUE));
        assert_eq!(security.raw_sha256, None);
        for (name, value) in [("menb_ue_x2ap_id", "3"), ("sgnb_s1_ul_teid", "0x01020304")] {
            assert!(event.session_identifiers.iter().any(|id| id.name == name && id.value == value), "{name}");
        }
    }

    /// 0.3.0 (lot X2-3) — la table `MESSAGES` contient les 107 messages des
    /// 59 procédures de TS 36.423 V17.4.0, recopiés par programme de
    /// `X2AP_ELEMENTARY_PROCEDURES` (pycrate 0.7.8), et rien d'autre ; aucun
    /// code de procédure de l'ASN.1 ne sort plus `UnknownX2APProcedure`.
    #[test]
    fn every_x2ap_message_of_the_asn1_is_named_0_3_0() {
        const SPEC: &[(u8, PduKind, &str)] = &[
        (0, PduKind::Initiating, "HandoverRequest"),
        (0, PduKind::SuccessfulOutcome, "HandoverRequestAcknowledge"),
        (0, PduKind::UnsuccessfulOutcome, "HandoverPreparationFailure"),
        (1, PduKind::Initiating, "HandoverCancel"),
        (2, PduKind::Initiating, "LoadInformation"),
        (3, PduKind::Initiating, "ErrorIndication"),
        (4, PduKind::Initiating, "SNStatusTransfer"),
        (5, PduKind::Initiating, "UEContextRelease"),
        (6, PduKind::Initiating, "X2SetupRequest"),
        (6, PduKind::SuccessfulOutcome, "X2SetupResponse"),
        (6, PduKind::UnsuccessfulOutcome, "X2SetupFailure"),
        (7, PduKind::Initiating, "ResetRequest"),
        (7, PduKind::SuccessfulOutcome, "ResetResponse"),
        (8, PduKind::Initiating, "ENBConfigurationUpdate"),
        (8, PduKind::SuccessfulOutcome, "ENBConfigurationUpdateAcknowledge"),
        (8, PduKind::UnsuccessfulOutcome, "ENBConfigurationUpdateFailure"),
        (9, PduKind::Initiating, "ResourceStatusRequest"),
        (9, PduKind::SuccessfulOutcome, "ResourceStatusResponse"),
        (9, PduKind::UnsuccessfulOutcome, "ResourceStatusFailure"),
        (10, PduKind::Initiating, "ResourceStatusUpdate"),
        (11, PduKind::Initiating, "PrivateMessage"),
        (12, PduKind::Initiating, "MobilityChangeRequest"),
        (12, PduKind::SuccessfulOutcome, "MobilityChangeAcknowledge"),
        (12, PduKind::UnsuccessfulOutcome, "MobilityChangeFailure"),
        (13, PduKind::Initiating, "RLFIndication"),
        (14, PduKind::Initiating, "HandoverReport"),
        (15, PduKind::Initiating, "CellActivationRequest"),
        (15, PduKind::SuccessfulOutcome, "CellActivationResponse"),
        (15, PduKind::UnsuccessfulOutcome, "CellActivationFailure"),
        (16, PduKind::Initiating, "X2Release"),
        (17, PduKind::Initiating, "X2APMessageTransfer"),
        (18, PduKind::Initiating, "X2RemovalRequest"),
        (18, PduKind::SuccessfulOutcome, "X2RemovalResponse"),
        (18, PduKind::UnsuccessfulOutcome, "X2RemovalFailure"),
        (19, PduKind::Initiating, "SeNBAdditionRequest"),
        (19, PduKind::SuccessfulOutcome, "SeNBAdditionRequestAcknowledge"),
        (19, PduKind::UnsuccessfulOutcome, "SeNBAdditionRequestReject"),
        (20, PduKind::Initiating, "SeNBReconfigurationComplete"),
        (21, PduKind::Initiating, "SeNBModificationRequest"),
        (21, PduKind::SuccessfulOutcome, "SeNBModificationRequestAcknowledge"),
        (21, PduKind::UnsuccessfulOutcome, "SeNBModificationRequestReject"),
        (22, PduKind::Initiating, "SeNBModificationRequired"),
        (22, PduKind::SuccessfulOutcome, "SeNBModificationConfirm"),
        (22, PduKind::UnsuccessfulOutcome, "SeNBModificationRefuse"),
        (23, PduKind::Initiating, "SeNBReleaseRequest"),
        (24, PduKind::Initiating, "SeNBReleaseRequired"),
        (24, PduKind::SuccessfulOutcome, "SeNBReleaseConfirm"),
        (25, PduKind::Initiating, "SeNBCounterCheckRequest"),
        (26, PduKind::Initiating, "RetrieveUEContextRequest"),
        (26, PduKind::SuccessfulOutcome, "RetrieveUEContextResponse"),
        (26, PduKind::UnsuccessfulOutcome, "RetrieveUEContextFailure"),
        (27, PduKind::Initiating, "SgNBAdditionRequest"),
        (27, PduKind::SuccessfulOutcome, "SgNBAdditionRequestAcknowledge"),
        (27, PduKind::UnsuccessfulOutcome, "SgNBAdditionRequestReject"),
        (28, PduKind::Initiating, "SgNBReconfigurationComplete"),
        (29, PduKind::Initiating, "SgNBModificationRequest"),
        (29, PduKind::SuccessfulOutcome, "SgNBModificationRequestAcknowledge"),
        (29, PduKind::UnsuccessfulOutcome, "SgNBModificationRequestReject"),
        (30, PduKind::Initiating, "SgNBModificationRequired"),
        (30, PduKind::SuccessfulOutcome, "SgNBModificationConfirm"),
        (30, PduKind::UnsuccessfulOutcome, "SgNBModificationRefuse"),
        (31, PduKind::Initiating, "SgNBReleaseRequest"),
        (31, PduKind::SuccessfulOutcome, "SgNBReleaseRequestAcknowledge"),
        (31, PduKind::UnsuccessfulOutcome, "SgNBReleaseRequestReject"),
        (32, PduKind::Initiating, "SgNBReleaseRequired"),
        (32, PduKind::SuccessfulOutcome, "SgNBReleaseConfirm"),
        (33, PduKind::Initiating, "SgNBCounterCheckRequest"),
        (34, PduKind::Initiating, "SgNBChangeRequired"),
        (34, PduKind::SuccessfulOutcome, "SgNBChangeConfirm"),
        (34, PduKind::UnsuccessfulOutcome, "SgNBChangeRefuse"),
        (35, PduKind::Initiating, "RRCTransfer"),
        (36, PduKind::Initiating, "ENDCX2SetupRequest"),
        (36, PduKind::SuccessfulOutcome, "ENDCX2SetupResponse"),
        (36, PduKind::UnsuccessfulOutcome, "ENDCX2SetupFailure"),
        (37, PduKind::Initiating, "ENDCConfigurationUpdate"),
        (37, PduKind::SuccessfulOutcome, "ENDCConfigurationUpdateAcknowledge"),
        (37, PduKind::UnsuccessfulOutcome, "ENDCConfigurationUpdateFailure"),
        (38, PduKind::Initiating, "SecondaryRATDataUsageReport"),
        (39, PduKind::Initiating, "ENDCCellActivationRequest"),
        (39, PduKind::SuccessfulOutcome, "ENDCCellActivationResponse"),
        (39, PduKind::UnsuccessfulOutcome, "ENDCCellActivationFailure"),
        (40, PduKind::Initiating, "ENDCPartialResetRequired"),
        (40, PduKind::SuccessfulOutcome, "ENDCPartialResetConfirm"),
        (41, PduKind::Initiating, "EUTRANRCellResourceCoordinationRequest"),
        (41, PduKind::SuccessfulOutcome, "EUTRANRCellResourceCoordinationResponse"),
        (42, PduKind::Initiating, "SgNBActivityNotification"),
        (43, PduKind::Initiating, "ENDCX2RemovalRequest"),
        (43, PduKind::SuccessfulOutcome, "ENDCX2RemovalResponse"),
        (43, PduKind::UnsuccessfulOutcome, "ENDCX2RemovalFailure"),
        (44, PduKind::Initiating, "DataForwardingAddressIndication"),
        (45, PduKind::Initiating, "GNBStatusIndication"),
        (46, PduKind::Initiating, "DeactivateTrace"),
        (47, PduKind::Initiating, "TraceStart"),
        (48, PduKind::Initiating, "ENDCConfigurationTransfer"),
        (49, PduKind::Initiating, "HandoverSuccess"),
        (50, PduKind::Initiating, "ConditionalHandoverCancel"),
        (51, PduKind::Initiating, "EarlyStatusTransfer"),
        (52, PduKind::Initiating, "CellTrafficTrace"),
        (53, PduKind::Initiating, "ENDCResourceStatusUpdate"),
        (54, PduKind::Initiating, "ENDCResourceStatusRequest"),
        (54, PduKind::SuccessfulOutcome, "ENDCResourceStatusResponse"),
        (54, PduKind::UnsuccessfulOutcome, "ENDCResourceStatusFailure"),
        (55, PduKind::Initiating, "F1CTrafficTransfer"),
        (56, PduKind::Initiating, "UERadioCapabilityIDMappingRequest"),
        (56, PduKind::SuccessfulOutcome, "UERadioCapabilityIDMappingResponse"),
        (57, PduKind::Initiating, "AccessAndMobilityIndication"),
        (59, PduKind::Initiating, "CPC-cancel"),
        ];
        assert_eq!(SPEC.len(), 107);
        for (code, kind, name) in SPEC {
            assert_eq!(message_name(*code, *kind), *name, "code {code} {kind:?}");
        }
        assert!(MESSAGES.iter().all(|entry| SPEC.contains(entry)), "no entry outside the ASN.1");
        assert_eq!(MESSAGES.len(), SPEC.len());
        assert_eq!(message_name(58, PduKind::Initiating), UNKNOWN_PROCEDURE, "code 58 is not allocated");
    }

    /// L'IE 14 porte KeNB* : publiée retenue, sans valeur ni empreinte, par
    /// le vrai `decode` ; son `mME-UE-S1AP-ID` sort en identifiant.
    #[test]
    fn ue_context_information_is_withheld_0_1_0() {
        use event_schema::{Endpoint, ExactTimestamp, PacketReference, PseudonymKey};
        assert!(is_withheld_key_material("decoder-x2ap", 14));
        let payload = hex("0000008081000006000a00020007000540020000000b00080000f11000002010001700070000f110800101000e0047021388000000000000000000000000000000000000000000000000000000000000000000000000002305f5e1006002faf080000004400e0500092003e0c0000201000012340100000f400c000000f1100000101080000a");
        let packets = vec![PacketReference {
            rotation_index: None,
            original_segment_name: None,
            source_file: "synthetic.pcap".into(),
            sctp_association: None,
            source_sha256: None,
            packet_number: 1,
            byte_offset: 0,
            interface_id: 0,
            link_type: None,
            sll2_protocol_type: None,
            sll2_reserved: None,
            sll2_interface_index: None,
            sll2_arphrd_type: None,
            sll2_packet_type: None,
            sll2_address_length: None,
            sll2_address: None,
            captured_length: payload.len() as u32,
            original_length: payload.len() as u32,
        }];
        let timestamp = ExactTimestamp { seconds: 1, nanoseconds: 0, raw_ticks: 1_000_000_000, resolution_base: 10, resolution_exponent: 9 };
        let key = PseudonymKey::from_bytes([3; 32]);
        let endpoint = |name: &str| Endpoint { address: name.into(), port: Some(36422), network_function: Some("eNB".into()) };
        let input = DecoderInput {
            capture_id: "cap-syn",
            packet_references: &packets,
            timestamp: &timestamp,
            interface: "X2",
            source_endpoint: endpoint("enb-source"),
            destination_endpoint: endpoint("enb-target"),
            payload: &payload,
            raw_payload_reference: "sha256:synthetic",
            pseudonym_key: &key,
        };
        let output = X2apDecoder.decode(&input);
        let [event] = output.events.as_slice() else { panic!("{:?}", output.errors) };
        let context = event.information_elements.iter().find(|ie| ie.id == Some(14)).unwrap();
        assert_eq!(context.value.as_deref(), Some(event_schema::KEY_MATERIAL_WITHHELD_IE_VALUE));
        assert_eq!(context.raw_sha256, None);
        assert!(event.session_identifiers.iter().any(|id| id.name == "x2_mme_ue_s1ap_id" && id.value == "4199304"));
    }
}

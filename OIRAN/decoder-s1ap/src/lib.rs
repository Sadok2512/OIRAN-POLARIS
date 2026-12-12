//! S1AP APER envelope and ProtocolIE container decoder, schema baseline TS 36.413.
//!
//! Covered procedures: S1 Setup, InitialUEMessage, DL/UL NAS Transport,
//! InitialContextSetup, UEContextRelease (and Request), E-RAB Setup/Release,
//! Paging. Carried NAS-PDU (IE id 26) is EPS NAS (TS 24.301) and is forwarded
//! to `decoder-nas`, which emits a child `NormalizedEvent` with a parent link
//! back to this S1AP event. Identity-bearing IEs (S-TMSI, UEPagingID,
//! Masked-IMEISV, GUMMEI-ID) are flagged with `pseudonymized: true` so the
//! Analyzer strips them before persistence.

use decoder_nas::NasMessage;
use event_schema::{
    is_withheld_key_material, pseudonym, sha256_hex, DecodeStatus, Direction, EvidenceReference,
    EvidenceState, InformationElement, NamedValue, NormalizedEvent, Protocol, PseudonymKey,
};
use plugin_runtime::{
    DecoderCapabilities, DecoderInput, DecoderManifest, DecoderOutput, ProtocolDecoder,
    PLUGIN_API_VERSION,
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SCHEMA_VERSION: &str = "3GPP TS 36.413";

#[derive(Default)]
pub struct S1apDecoder;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PduKind {
    Initiating,
    SuccessfulOutcome,
    UnsuccessfulOutcome,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct S1apIe {
    pub id: u16,
    pub criticality: u8,
    pub value: Vec<u8>,
    pub known_name: Option<&'static str>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct S1apPdu {
    pub kind: PduKind,
    pub procedure_code: u8,
    pub criticality: u8,
    pub message_name: String,
    pub ies: Vec<S1apIe>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ErabTunnel {
    erab_id: u8,
    transport_layer_address: String,
    teid: u32,
    /// 0.3.4 (Analyzer 2.46.0, cœur OIRAN-POLARIS #13 7428953841 §4) — le
    /// QCI d'un élément demandé (`E-RABLevelQoSParameters`, TS 36.413
    /// §9.2.1.15) ; `None` pour une réponse.
    qci: Option<u8>,
    /// 0.5.0 (Analyzer 2.58.1, Sadok OIRAN-POLARIS #14 7454846903) — the
    /// item's NAS-PDU (Attach Accept, Activate Default/Dedicated EPS Bearer
    /// Context Request) as `(start, length)` in the list IE value. It is only
    /// handed to `decoder_nas::nas_keys::decode_tracked`: never hashed, copied
    /// or published as an IE.
    nas_pdu: Option<(usize, usize)>,
}

/// Minimal aligned-PER reader for the four E-RAB list types decoded below.
/// It deliberately supports only root values: unknown extension additions are
/// rejected instead of being guessed or scanned byte-wise.
struct AperBits<'a> {
    bytes: &'a [u8],
    bit: usize,
}

impl<'a> AperBits<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, bit: 0 }
    }

    fn read_bit(&mut self) -> Result<bool, String> {
        if self.bit >= self.bytes.len().saturating_mul(8) {
            return Err("E-RAB APER value truncated".into());
        }
        let value = self.bytes[self.bit / 8] & (0x80 >> (self.bit % 8)) != 0;
        self.bit += 1;
        Ok(value)
    }

    fn read_bits(&mut self, count: usize) -> Result<u64, String> {
        if count > 64 {
            return Err("E-RAB APER integer exceeds 64 bits".into());
        }
        let mut value = 0u64;
        for _ in 0..count {
            value = (value << 1) | u64::from(self.read_bit()?);
        }
        Ok(value)
    }

    fn align(&mut self) {
        self.bit = (self.bit + 7) & !7;
    }

    fn read_octets(&mut self, count: usize) -> Result<&'a [u8], String> {
        self.align();
        let start = self.bit / 8;
        let end = start
            .checked_add(count)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| "E-RAB APER octet string truncated".to_string())?;
        self.bit = end * 8;
        Ok(&self.bytes[start..end])
    }

    fn read_open_type(&mut self) -> Result<&'a [u8], String> {
        self.align();
        let start = self.bit / 8;
        let (length, octets) = aper_length(&self.bytes[start..])?;
        self.bit = (start + octets) * 8;
        self.read_octets(length)
    }
}

fn decode_erab_list(id: u16, value: &[u8]) -> Result<Vec<ErabTunnel>, String> {
    // (item id, QoS present, NAS-PDU optional, NAS-PDU mandatory, data
    // forwarding optionals).
    // 0.7.2 (Analyzer 2.66.6-b, diagnostic DEV 7611692991) — plus les listes
    // du handover : leur TEID est celui de l'eNB CIBLE, que porte ensuite le
    // ModifyBearerRequest S11.
    let (expected_item_id, request_with_qos, nas_optional, nas_mandatory, forwarding) = match id {
        24 => (52, true, true, false, false),   // E-RABToBeSetupListCtxtSUReq
        51 => (50, false, false, false, false), // E-RABSetupListCtxtSURes
        16 => (17, true, false, true, false),   // E-RABToBeSetupListBearerSUReq
        28 => (39, false, false, false, false), // E-RABSetupListBearerSURes
        22 => (23, false, false, false, false), // E-RABToBeSwitchedDLList (PathSwitchRequest)
        18 => (20, false, false, false, true),  // E-RABAdmittedList (HandoverRequestAcknowledge)
        _ => return Err(format!("S1AP IE {id} is not an E-RAB tunnel list")),
    };
    let mut bits = AperBits::new(value);
    let count = bits.read_bits(8)? as usize + 1;
    bits.align();
    let mut tunnels = Vec::with_capacity(count);
    for _ in 0..count {
        let item_id = bits.read_bits(16)? as u16;
        if item_id != expected_item_id {
            return Err(format!(
                "unexpected E-RAB list item id {item_id}, expected {expected_item_id}"
            ));
        }
        let criticality = bits.read_bits(2)?;
        if criticality > 2 {
            return Err("invalid E-RAB item criticality".into());
        }
        bits.align();
        let item = bits.read_open_type()?;
        let item_start = item.as_ptr() as usize - value.as_ptr() as usize;
        let mut tunnel = decode_erab_item(item, request_with_qos, nas_optional, nas_mandatory, forwarding)?;
        tunnel.nas_pdu = tunnel
            .nas_pdu
            .map(|(start, length)| (item_start + start, length));
        tunnels.push(tunnel);
    }
    Ok(tunnels)
}

/// 0.7.0 (Analyzer 2.66.2, cœur OIRAN-POLARIS #14 7583673756 §2, écart 5
/// confirmé par CLAUDE1 7566312158) — `E-RABList` des IE 29
/// (`E-RABFailedToSetupListBearerSURes`) et 48
/// (`E-RABFailedToSetupListCtxtSURes`), TS 36.413 §9.2.1.36 : SEQUENCE OF
/// `ProtocolIE-SingleContainer { E-RABItem (id 35) }`, chaque élément
/// `{ e-RAB-ID, cause, iE-Extensions OPTIONAL, ... }`. Rend, par élément,
/// l'E-RAB ID et la catégorie de la cause (choix de premier niveau) ; la
/// valeur de la cause n'est pas lue (déclaré).
fn decode_erab_failed_list(value: &[u8]) -> Result<Vec<(u8, &'static str)>, String> {
    let mut bits = AperBits::new(value);
    let count = bits.read_bits(8)? as usize + 1;
    bits.align();
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        let item_id = bits.read_bits(16)? as u16;
        if item_id != 35 {
            return Err(format!("unexpected E-RAB item id {item_id}, expected 35"));
        }
        let criticality = bits.read_bits(2)?;
        if criticality > 2 {
            return Err("invalid E-RAB item criticality".into());
        }
        bits.align();
        let item = bits.read_open_type()?;
        let mut inner = AperBits::new(item);
        // Extension de la SEQUENCE, puis présence de iE-Extensions.
        let _extended = inner.read_bit()?;
        let _extensions = inner.read_bit()?;
        if inner.read_bit()? {
            return Err("extended E-RAB-ID is unsupported".into());
        }
        let erab_id = inner.read_bits(4)? as u8;
        let category = if inner.read_bit()? {
            "extension"
        } else {
            match inner.read_bits(3)? {
                0 => "radio_network",
                1 => "transport",
                2 => "nas",
                3 => "protocol",
                4 => "misc",
                _ => "unknown",
            }
        };
        items.push((erab_id, category));
    }
    Ok(items)
}

fn decode_erab_item(
    value: &[u8],
    request_with_qos: bool,
    nas_optional: bool,
    nas_mandatory: bool,
    forwarding: bool,
) -> Result<ErabTunnel, String> {
    let mut bits = AperBits::new(value);
    if bits.read_bit()? {
        return Err("extended E-RAB item is unsupported".into());
    }
    let nas_present = if nas_optional { bits.read_bit()? } else { false };
    // 0.7.2 — `E-RABAdmittedItem` (§9.1.5.5) : quatre champs facultatifs de
    // transfert de données (DL/UL adresse et TEID) avant `iE-Extensions` ; ils
    // suivent le `gTP-TEID` et ne sont pas lus.
    if forwarding {
        let _forwarding_present = bits.read_bits(4)?;
    }
    if bits.read_bit()? {
        return Err("E-RAB item extension container is unsupported".into());
    }
    if bits.read_bit()? {
        return Err("extended E-RAB-ID is unsupported".into());
    }
    let erab_id = bits.read_bits(4)? as u8;

    let qci = if request_with_qos {
        Some(read_erab_qos(&mut bits)?)
    } else {
        None
    };
    let transport_layer_address = decode_transport_layer_address(&mut bits)?;
    let teid_bytes = bits.read_octets(4)?;
    let teid = u32::from_be_bytes(teid_bytes.try_into().expect("four-byte GTP-TEID"));
    if teid == 0 {
        return Err("E-RAB GTP-TEID is zero".into());
    }

    // 0.5.0 (Analyzer 2.58.1, Sadok OIRAN-POLARIS #14 7454846903) — the
    // NAS-PDU follows GTP-TEID: only its position is returned, for the
    // tracked NAS deciphering. A mandatory NAS-PDU is read when octets remain.
    let read_nas = nas_present || (nas_mandatory && bits.bit.div_ceil(8) < value.len());
    // A NAS-PDU that cannot be read never costs the tunnel keys.
    let nas_pdu = if read_nas {
        bits.read_open_type()
            .ok()
            .map(|nas| (nas.as_ptr() as usize - value.as_ptr() as usize, nas.len()))
    } else {
        None
    };
    Ok(ErabTunnel {
        erab_id,
        transport_layer_address,
        teid,
        qci,
        nas_pdu,
    })
}

/// `E-RABLevelQoSParameters` : rend le QCI (0.3.4 ; avant, lu puis ignoré).
fn read_erab_qos(bits: &mut AperBits<'_>) -> Result<u8, String> {
    if bits.read_bit()? {
        return Err("extended E-RAB QoS parameters are unsupported".into());
    }
    let gbr_present = bits.read_bit()?;
    if bits.read_bit()? {
        return Err("E-RAB QoS extension container is unsupported".into());
    }
    bits.align();
    let qci = bits.read_bits(8)? as u8;
    if bits.read_bit()? {
        return Err("extended allocation/retention priority is unsupported".into());
    }
    if bits.read_bit()? {
        return Err("allocation/retention extension container is unsupported".into());
    }
    let _priority_level = bits.read_bits(4)?;
    let _pre_emption_capability = bits.read_bit()?;
    let _pre_emption_vulnerability = bits.read_bit()?;
    if gbr_present {
        return Err("GBR E-RAB QoS parameters are unsupported".into());
    }
    Ok(qci)
}

fn decode_transport_layer_address(bits: &mut AperBits<'_>) -> Result<String, String> {
    if bits.read_bit()? {
        return Err("extended TransportLayerAddress is unsupported".into());
    }
    let bit_length = bits.read_bits(8)? as usize + 1;
    if bit_length != 32 {
        return Err(format!(
            "TransportLayerAddress has {bit_length} bits, expected IPv4/32"
        ));
    }
    let address = bits.read_octets(4)?;
    Ok(format!(
        "{}.{}.{}.{}",
        address[0], address[1], address[2], address[3]
    ))
}

pub fn parse(payload: &[u8]) -> Result<S1apPdu, String> {
    if payload.len() < 4 {
        return Err("S1AP-PDU APER envelope truncated".into());
    }
    if payload[0] & 0x80 != 0 {
        return Err("S1AP-PDU extension choice is unsupported".into());
    }
    let choice = (payload[0] >> 5) & 0x03;
    let kind = match choice {
        0 => PduKind::Initiating,
        1 => PduKind::SuccessfulOutcome,
        2 => PduKind::UnsuccessfulOutcome,
        _ => return Err("unsupported S1AP-PDU extension choice".into()),
    };
    if payload[0] & 0x1f != 0 {
        return Err("S1AP-PDU has unsupported extension/padding bits".into());
    }
    let procedure = payload[1];
    let criticality = payload[2] >> 6;
    if criticality > 2 {
        return Err("invalid S1AP procedure criticality".into());
    }
    let (value_len, len_octets) = aper_length(&payload[3..])?;
    let value_start = 3 + len_octets;
    let value_end = value_start
        .checked_add(value_len)
        .filter(|v| *v <= payload.len())
        .ok_or_else(|| "S1AP open type exceeds SCTP message".to_string())?;
    let value = &payload[value_start..value_end];
    if value.len() < 3 {
        return Err("S1AP message ProtocolIE container truncated".into());
    }
    if value[0] & 0x80 != 0 {
        return Err("S1AP message extension additions are unsupported".into());
    }
    let count = be16(&value[1..3]) as usize;
    let mut pos = 3;
    let mut ies = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 4 > value.len() {
            return Err("S1AP ProtocolIE header truncated".into());
        }
        let id = be16(&value[pos..pos + 2]);
        let ie_criticality = value[pos + 2] >> 6;
        if ie_criticality > 2 {
            return Err(format!("S1AP IE {id} has invalid criticality"));
        }
        let (len, n) = aper_length(&value[pos + 3..])?;
        pos += 3 + n;
        if pos + len > value.len() {
            return Err(format!("S1AP IE {id} open type truncated"));
        }
        ies.push(S1apIe {
            id,
            criticality: ie_criticality,
            value: value[pos..pos + len].to_vec(),
            known_name: ie_name(id),
        });
        pos += len;
    }
    if pos != value.len() {
        return Err(format!(
            "S1AP message has {} unconsumed APER byte(s)",
            value.len() - pos
        ));
    }
    Ok(S1apPdu {
        kind,
        procedure_code: procedure,
        criticality,
        message_name: message_name(procedure, kind),
        ies,
    })
}

/// Libellé TS 36.413 d'un couple (procedureCode, PduKind). Les procédures
/// connues renvoient leur nom canonique ; les codes non mappés retombent
/// sur « S1AP proc <code> <kind> (non mappé) » pour que le `procedureCode`
/// numérique reste observable depuis le livrable API — cf. ANR2 ladder
/// écart 3 (msg09 = code 22, UECapabilityInfoIndication).
pub fn pdu_kind_label(kind: PduKind) -> &'static str {
    match kind {
        PduKind::Initiating => "initiating",
        PduKind::SuccessfulOutcome => "successfulOutcome",
        PduKind::UnsuccessfulOutcome => "unsuccessfulOutcome",
    }
}

fn aper_length(data: &[u8]) -> Result<(usize, usize), String> {
    let first = *data
        .first()
        .ok_or_else(|| "APER length determinant missing".to_string())?;
    if first & 0x80 == 0 {
        Ok((first as usize, 1))
    } else if first & 0xc0 == 0x80 {
        let second = *data
            .get(1)
            .ok_or_else(|| "APER two-octet length truncated".to_string())?;
        Ok(((((first & 0x3f) as usize) << 8) | second as usize, 2))
    } else {
        Err("APER fragmented length determinant unsupported".into())
    }
}

fn nas_pdu_contents(value: &[u8]) -> Result<(&[u8], usize), String> {
    let (length, octets) = aper_length(value)?;
    let end = octets
        .checked_add(length)
        .ok_or("NAS-PDU length overflow")?;
    if end != value.len() {
        return Err("NAS-PDU open type length mismatch".into());
    }
    Ok((&value[octets..end], octets))
}

fn decode_ie(ie: &S1apIe, pseudonym_key: &PseudonymKey) -> (Option<String>, DecodeStatus, bool) {
    match ie.id {
        0 => decode_s1ap_id("mme_ue_s1ap_id", &ie.value),
        8 => decode_s1ap_id("enb_ue_s1ap_id", &ie.value),
        88 => decode_s1ap_id("source_mme_ue_s1ap_id", &ie.value),
        99 => decode_ue_s1ap_ids(&ie.value),
        2 => decode_cause(&ie.value),
        26 => (
            Some(format!(
                "nas_pdu_sha256={},nas_pdu_length={}",
                sha256_hex(&ie.value),
                ie.value.len()
            )),
            DecodeStatus::EncryptedOrProtected,
            true,
        ),
        43 => (
            Some(pseudonym(pseudonym_key, "ue-paging-id", &ie.value)),
            DecodeStatus::Partial,
            true,
        ),
        // 2.7.11: SecurityKey carries KeNB*/NH/NCC material. The decoder
        // emits nothing from the raw bytes — no hash, no fragment, no
        // length-prefixed view. The IE is rebuilt downstream by
        // `InformationElement::withheld(ie.id, ie.value.len())`.
        73 => (None, DecodeStatus::Decoded, true),
        75 => (
            Some(format!(
                "gummei_id_sha256={}",
                sha256_hex(&ie.value)
            )),
            DecodeStatus::Partial,
            true,
        ),
        96 => (
            Some(pseudonym(pseudonym_key, "s1ap-s-tmsi", &ie.value)),
            DecodeStatus::Decoded,
            true,
        ),
        60 => decode_printable("enb_name", &ie.value),
        61 => decode_printable("mme_name", &ie.value),
        // 0.3.3 (CLAUDE1 OIRAN-POLARIS #13 7408224226) — INTEGER (0..255) :
        // l'octet entier (avant : `>> 5`, ramené à 0..7).
        87 => decode_whole_byte("relative_mme_capacity", &ie.value),
        59 => decode_global_enb_id(&ie.value),
        134 => decode_rrc_establishment_cause(&ie.value),
        67 => (
            Some(format!("tai_sha256={}", sha256_hex(&ie.value))),
            DecodeStatus::Partial,
            false,
        ),
        100 => (
            Some(format!("eutran_cgi_sha256={}", sha256_hex(&ie.value))),
            DecodeStatus::Partial,
            false,
        ),
        64 => (
            Some(format!(
                "supported_tas_sha256={}",
                sha256_hex(&ie.value)
            )),
            DecodeStatus::Partial,
            false,
        ),
        105 => (
            Some(format!(
                "served_gummeis_sha256={}",
                sha256_hex(&ie.value)
            )),
            DecodeStatus::Partial,
            false,
        ),
        // 0.3.3 (CLAUDE1 #13 7408224226) — PagingDRX (44, 137) : 1 bit
        // d'extension + 2 bits, `>> 5` juste. L'id 50 (E-RABSetupItemCtxtSURes,
        // un conteneur) n'est plus lu comme un octet ; CNDomain est l'id 109.
        137 | 44 => decode_single_byte("drx_or_domain", &ie.value),
        109 => decode_cn_domain(&ie.value),
        66 => decode_ue_aggregate_maximum_bitrate(&ie.value),
        _ => (None, DecodeStatus::Unsupported, false),
    }
}

fn decode_s1ap_id(name: &str, v: &[u8]) -> (Option<String>, DecodeStatus, bool) {
    if v.is_empty() || v.len() > 4 {
        return (None, DecodeStatus::Malformed, false);
    }
    let value = v.iter().fold(0u64, |a, b| (a << 8) | u64::from(*b));
    (
        Some(format!("{name}={value}")),
        DecodeStatus::Decoded,
        false,
    )
}

/// 0.7.2 (Analyzer 2.66.6-b, rétractation DEV 7611637099) — IE 99
/// `UE-S1AP-IDs` (TS 36.413 §9.2.3.18), CHOICE extensible : la paire
/// `{mME-UE-S1AP-ID, eNB-UE-S1AP-ID}` ou le seul `mME-UE-S1AP-ID`. Porté par
/// `UEContextReleaseCommand`. Chaque entier est rendu sous la MÊME forme que
/// les IE 0 et 8 (`decode_s1ap_id` replie l'encodage APER de l'entier, octet
/// de longueur compris) : l'octet de longueur `(n − 1) << 6` puis les `n`
/// octets, pour que les identifiants se comparent d'un message à l'autre.
fn decode_ue_s1ap_ids(v: &[u8]) -> (Option<String>, DecodeStatus, bool) {
    fn integer(bits: &mut AperBits<'_>) -> Result<u64, String> {
        let octets = bits.read_bits(2)? as usize + 1;
        bits.align();
        let value = bits.read_octets(octets)?;
        if value.len() + 1 > 4 {
            return Err("S1AP id wider than the IE 0/8 representation".into());
        }
        let length_octet = ((octets - 1) as u64) << 6;
        Ok(value.iter().fold(length_octet, |a, b| (a << 8) | u64::from(*b)))
    }
    let decoded = (|| -> Result<String, String> {
        let mut bits = AperBits::new(v);
        if bits.read_bit()? {
            return Err("UE-S1AP-IDs extension".into());
        }
        if bits.read_bit()? {
            // mME-UE-S1AP-ID seul.
            return Ok(format!("mme_ue_s1ap_id={}", integer(&mut bits)?));
        }
        // uE-S1AP-ID-pair : extension, iE-Extensions facultatives.
        let _extension = bits.read_bit()?;
        let _ie_extensions = bits.read_bit()?;
        let mme = integer(&mut bits)?;
        let enb = integer(&mut bits)?;
        Ok(format!("mme_ue_s1ap_id={mme},enb_ue_s1ap_id={enb}"))
    })();
    match decoded {
        Ok(value) => (Some(value), DecodeStatus::Decoded, false),
        Err(_) => (None, DecodeStatus::Malformed, false),
    }
}

fn decode_cause(v: &[u8]) -> (Option<String>, DecodeStatus, bool) {
    if v.is_empty() {
        return (None, DecodeStatus::Malformed, false);
    }
    let category_name = s1ap_cause_category(v[0]);
    (
        Some(format!(
            "cause_category={category_name},cause_aper=0x{}",
            hex(v)
        )),
        DecodeStatus::Partial,
        false,
    )
}

/// 0.3.3 (CLAUDE1 OIRAN-POLARIS #13 7408224226) — TS 36.413 `Cause` ::= CHOICE
/// { radioNetwork, transport, nas, protocol, misc, ... } : APER, le bit
/// d'extension puis l'index sur 3 bits (avant 0.3.3 : `>> 5`, la lecture NGAP,
/// dont le CHOICE n'a pas d'extension). Publique : l'Analyzer recalcule la
/// catégorie des events déjà publiés depuis `cause_aper`.
pub fn s1ap_cause_category(first_octet: u8) -> &'static str {
    if first_octet & 0x80 != 0 {
        return "extension";
    }
    match (first_octet >> 4) & 0x07 {
        0 => "radio_network",
        1 => "transport",
        2 => "nas",
        3 => "protocol",
        4 => "misc",
        _ => "unknown",
    }
}

fn decode_whole_byte(name: &str, v: &[u8]) -> (Option<String>, DecodeStatus, bool) {
    if v.len() != 1 {
        return (None, DecodeStatus::Malformed, false);
    }
    (
        Some(format!("{name}={}", v[0])),
        DecodeStatus::Decoded,
        false,
    )
}

/// 0.3.3 — `CNDomain` ::= ENUMERATED { ps, cs } : un bit.
fn decode_cn_domain(v: &[u8]) -> (Option<String>, DecodeStatus, bool) {
    if v.len() != 1 {
        return (None, DecodeStatus::Malformed, false);
    }
    let domain = if v[0] & 0x80 == 0 { "ps" } else { "cs" };
    (
        Some(format!("cn_domain={domain}")),
        DecodeStatus::Decoded,
        false,
    )
}

fn decode_printable(name: &str, v: &[u8]) -> (Option<String>, DecodeStatus, bool) {
    let candidate = if v.len() > 2 && v[..2].iter().any(|b| !(0x20..=0x7e).contains(b)) {
        &v[2..]
    } else {
        v
    };
    match std::str::from_utf8(candidate) {
        Ok(s) if !s.is_empty() && s.bytes().all(|b| (0x20..=0x7e).contains(&b)) => {
            (Some(format!("{name}={s}")), DecodeStatus::Decoded, false)
        }
        _ => (None, DecodeStatus::Malformed, false),
    }
}

fn decode_single_byte(name: &str, v: &[u8]) -> (Option<String>, DecodeStatus, bool) {
    if v.len() != 1 {
        return (None, DecodeStatus::Malformed, false);
    }
    (
        Some(format!("{name}={}", v[0] >> 5)),
        DecodeStatus::Decoded,
        false,
    )
}

/// 0.3.3 (cœur OIRAN-POLARIS #13 7408162187 §2) — TS 36.413
/// `RRC-Establishment-Cause` : 5 valeurs racines extensibles. APER : le bit
/// d'extension, puis l'index racine sur 3 bits (avant 0.3.3 : `octet >> 3`,
/// l'index doublé) ; une valeur d'extension : un bit « normally small » à 0,
/// puis son rang sur 6 bits, publiée à la suite des racines (5, 6, 7…).
fn decode_rrc_establishment_cause(v: &[u8]) -> (Option<String>, DecodeStatus, bool) {
    if v.len() != 1 {
        return (None, DecodeStatus::Malformed, false);
    }
    let byte = v[0];
    let index = if byte & 0x80 == 0 {
        let root = (byte >> 4) & 0x07;
        if root > 4 {
            return (None, DecodeStatus::Malformed, false);
        }
        root
    } else {
        if byte & 0x40 != 0 {
            return (None, DecodeStatus::Malformed, false);
        }
        5 + (byte & 0x3f)
    };
    (
        Some(format!("rrc_establishment_cause={index}")),
        DecodeStatus::Decoded,
        false,
    )
}

fn decode_global_enb_id(v: &[u8]) -> (Option<String>, DecodeStatus, bool) {
    if v.len() < 7 {
        return (None, DecodeStatus::Malformed, false);
    }
    let plmn = decode_plmn(&v[1..4]);
    (
        Some(format!(
            "plmn={plmn},global_enb_id_sha256={}",
            sha256_hex(v)
        )),
        DecodeStatus::Partial,
        false,
    )
}

fn decode_ue_aggregate_maximum_bitrate(v: &[u8]) -> (Option<String>, DecodeStatus, bool) {
    if v.len() < 10 {
        return (None, DecodeStatus::Malformed, false);
    }
    let dl = u32::from_be_bytes(v[1..5].try_into().expect("four bytes"));
    let ul = u32::from_be_bytes(v[6..10].try_into().expect("four bytes"));
    (
        Some(format!(
            "ue_ambr_downlink_bps={dl},ue_ambr_uplink_bps={ul}"
        )),
        DecodeStatus::Partial,
        false,
    )
}

fn decode_plmn(v: &[u8]) -> String {
    if v.len() != 3 {
        return "invalid".into();
    }
    let mcc = format!("{}{}{}", v[0] & 0x0f, v[0] >> 4, v[1] & 0x0f);
    let d3 = v[1] >> 4;
    let mnc = if d3 == 0x0f {
        format!("{}{}", v[2] & 0x0f, v[2] >> 4)
    } else {
        format!("{}{}{}", v[2] & 0x0f, v[2] >> 4, d3)
    };
    format!("{mcc}-{mnc}")
}

fn hex(v: &[u8]) -> String {
    v.iter().map(|b| format!("{b:02x}")).collect()
}

fn be16(v: &[u8]) -> u16 {
    u16::from_be_bytes([v[0], v[1]])
}

/// 0.6.0 (OIRAN 2.65.0, cœur OIRAN-POLARIS #14 7565888327 §2) — table des
/// Elementary Procedures S1AP décodées `(procedureCode, type de PDU, nom)`,
/// lue par `message_name` ET par le catalogue de l'Analyzer.
pub const MESSAGES: &[(u8, PduKind, &str)] = &[
    (0, PduKind::Initiating, "HandoverRequired"),
    (0, PduKind::SuccessfulOutcome, "HandoverCommand"),
    (0, PduKind::UnsuccessfulOutcome, "HandoverPreparationFailure"),
    (1, PduKind::Initiating, "HandoverRequest"),
    (1, PduKind::SuccessfulOutcome, "HandoverRequestAcknowledge"),
    (1, PduKind::UnsuccessfulOutcome, "HandoverFailure"),
    (2, PduKind::Initiating, "HandoverNotify"),
    (3, PduKind::Initiating, "PathSwitchRequest"),
    (3, PduKind::SuccessfulOutcome, "PathSwitchRequestAcknowledge"),
    (3, PduKind::UnsuccessfulOutcome, "PathSwitchRequestFailure"),
    (4, PduKind::Initiating, "HandoverCancel"),
    (4, PduKind::SuccessfulOutcome, "HandoverCancelAcknowledge"),
    (5, PduKind::Initiating, "E-RABSetupRequest"),
    (5, PduKind::SuccessfulOutcome, "E-RABSetupResponse"),
    (6, PduKind::Initiating, "E-RABModifyRequest"),
    (6, PduKind::SuccessfulOutcome, "E-RABModifyResponse"),
    (7, PduKind::Initiating, "E-RABReleaseCommand"),
    (7, PduKind::SuccessfulOutcome, "E-RABReleaseResponse"),
    (8, PduKind::Initiating, "E-RABReleaseIndication"),
    (9, PduKind::Initiating, "InitialContextSetupRequest"),
    (9, PduKind::SuccessfulOutcome, "InitialContextSetupResponse"),
    (9, PduKind::UnsuccessfulOutcome, "InitialContextSetupFailure"),
    (10, PduKind::Initiating, "Paging"),
    (11, PduKind::Initiating, "DownlinkNASTransport"),
    (12, PduKind::Initiating, "InitialUEMessage"),
    (13, PduKind::Initiating, "UplinkNASTransport"),
    (14, PduKind::Initiating, "Reset"),
    (14, PduKind::SuccessfulOutcome, "ResetAcknowledge"),
    (15, PduKind::Initiating, "ErrorIndication"),
    (16, PduKind::Initiating, "NASNonDeliveryIndication"),
    (17, PduKind::Initiating, "S1SetupRequest"),
    (17, PduKind::SuccessfulOutcome, "S1SetupResponse"),
    (17, PduKind::UnsuccessfulOutcome, "S1SetupFailure"),
    (18, PduKind::Initiating, "UEContextReleaseRequest"),
    (19, PduKind::Initiating, "DownlinkS1CDMA2000Tunneling"),
    (20, PduKind::Initiating, "UplinkS1CDMA2000Tunneling"),
    (21, PduKind::Initiating, "UEContextModificationRequest"),
    (21, PduKind::SuccessfulOutcome, "UEContextModificationResponse"),
    (21, PduKind::UnsuccessfulOutcome, "UEContextModificationFailure"),
    // Ajouté lot ladder : msg09 de la capture lab (pkt 31, procedureCode
    // 22, initiating) retombait sur « UnknownS1APProcedure » faute
    // d'entrée dans cette table.
    (22, PduKind::Initiating, "UECapabilityInfoIndication"),
    (23, PduKind::Initiating, "UEContextReleaseCommand"),
    (23, PduKind::SuccessfulOutcome, "UEContextReleaseComplete"),
    (24, PduKind::Initiating, "ENBStatusTransfer"),
    (25, PduKind::Initiating, "MMEStatusTransfer"),
    (26, PduKind::Initiating, "DeactivateTrace"),
    (27, PduKind::Initiating, "TraceStart"),
    (28, PduKind::Initiating, "TraceFailureIndication"),
    (29, PduKind::Initiating, "ENBConfigurationUpdate"),
    (29, PduKind::SuccessfulOutcome, "ENBConfigurationUpdateAcknowledge"),
    (29, PduKind::UnsuccessfulOutcome, "ENBConfigurationUpdateFailure"),
    (30, PduKind::Initiating, "MMEConfigurationUpdate"),
    (30, PduKind::SuccessfulOutcome, "MMEConfigurationUpdateAcknowledge"),
    (30, PduKind::UnsuccessfulOutcome, "MMEConfigurationUpdateFailure"),
    (31, PduKind::Initiating, "LocationReportingControl"),
    (32, PduKind::Initiating, "LocationReportingFailureIndication"),
    (33, PduKind::Initiating, "LocationReport"),
    (34, PduKind::Initiating, "OverloadStart"),
    (35, PduKind::Initiating, "OverloadStop"),
    (36, PduKind::Initiating, "WriteReplaceWarningRequest"),
    (36, PduKind::SuccessfulOutcome, "WriteReplaceWarningResponse"),
    (37, PduKind::Initiating, "ENBDirectInformationTransfer"),
    (38, PduKind::Initiating, "MMEDirectInformationTransfer"),
    (39, PduKind::Initiating, "PrivateMessage"),
    (40, PduKind::Initiating, "ENBConfigurationTransfer"),
    (41, PduKind::Initiating, "MMEConfigurationTransfer"),
    (42, PduKind::Initiating, "CellTrafficTrace"),
    (43, PduKind::Initiating, "KillRequest"),
    (43, PduKind::SuccessfulOutcome, "KillResponse"),
    (44, PduKind::Initiating, "DownlinkUEAssociatedLPPaTransport"),
    (45, PduKind::Initiating, "UplinkUEAssociatedLPPaTransport"),
    (46, PduKind::Initiating, "DownlinkNonUEAssociatedLPPaTransport"),
    (47, PduKind::Initiating, "UplinkNonUEAssociatedLPPaTransport"),
    (48, PduKind::Initiating, "UERadioCapabilityMatchRequest"),
    (48, PduKind::SuccessfulOutcome, "UERadioCapabilityMatchResponse"),
    (49, PduKind::Initiating, "PWSRestartIndication"),
    (50, PduKind::Initiating, "E-RABModificationIndication"),
    (50, PduKind::SuccessfulOutcome, "E-RABModificationConfirm"),
    (51, PduKind::Initiating, "PWSFailureIndication"),
    (52, PduKind::Initiating, "RerouteNASRequest"),
    (53, PduKind::Initiating, "UEContextModificationIndication"),
    (53, PduKind::SuccessfulOutcome, "UEContextModificationConfirm"),
    (54, PduKind::Initiating, "ConnectionEstablishmentIndication"),
    (55, PduKind::Initiating, "UEContextSuspendRequest"),
    (55, PduKind::SuccessfulOutcome, "UEContextSuspendResponse"),
    (56, PduKind::Initiating, "UEContextResumeRequest"),
    (56, PduKind::SuccessfulOutcome, "UEContextResumeResponse"),
    (56, PduKind::UnsuccessfulOutcome, "UEContextResumeFailure"),
    (57, PduKind::Initiating, "NASDeliveryIndication"),
    (58, PduKind::Initiating, "RetrieveUEInformation"),
    (59, PduKind::Initiating, "UEInformationTransfer"),
    (60, PduKind::Initiating, "ENBCPRelocationIndication"),
    (61, PduKind::Initiating, "MMECPRelocationIndication"),
    (62, PduKind::Initiating, "SecondaryRATDataUsageReport"),
    (63, PduKind::Initiating, "UERadioCapabilityIDMappingRequest"),
    (63, PduKind::SuccessfulOutcome, "UERadioCapabilityIDMappingResponse"),
];

pub fn message_name(code: u8, kind: PduKind) -> String {
    // TS 36.413 v16+ §9.1 — table des Elementary Procedures.
    // Audit complet appliqué par le lot « analyzer ladder écarts 1-4 ».
    let canonical: Option<&'static str> = MESSAGES
        .iter()
        .find(|(known, known_kind, _)| *known == code && *known_kind == kind)
        .map(|(_, _, name)| *name);
    match canonical {
        Some(name) => name.to_string(),
        None => format!("S1AP proc {code} ({}, non mappé)", pdu_kind_label(kind)),
    }
}

/// 0.6.0 (OIRAN 2.65.0) — table des IE S1AP nommées `(id, nom)`, lue par
/// `ie_name` ET par le catalogue de l'Analyzer.
pub const IES: &[(u16, &str)] = &[
    (0, "MME-UE-S1AP-ID"),
    (2, "Cause"),
    (8, "eNB-UE-S1AP-ID"),
    (16, "E-RABToBeSetupListBearerSUReq"),
    // 0.7.2 (Analyzer 2.66.6-b) — listes d'E-RAB du handover (TEID de l'eNB cible).
    (18, "E-RABAdmittedList"),
    (22, "E-RABToBeSwitchedDLList"),
    (24, "E-RABToBeSetupListCtxtSUReq"),
    (26, "NAS-PDU"),
    (28, "E-RABSetupListBearerSURes"),
    // 0.7.0 (Analyzer 2.66.2) — listes des E-RAB en échec.
    (29, "E-RABFailedToSetupListBearerSURes"),
    (33, "E-RABToBeReleasedList"),
    // 2.7.7: identity-bearing IE names replaced by `identity_pseudonym`
    // so the serialised event never carries `tmsi`/`imsi`/`imei` even
    // in an `information_elements[].name` position. See the privacy
    // contract with POLARIS 0.29.16.
    // 0.8.0 (lot 3c-2) — IE d'identité temporaire, jamais servie par l'API.
    (43, "s_tmsi_pseudonym"),
    (44, "pagingDRX"),
    (48, "E-RABFailedToSetupListCtxtSURes"),
    (50, "E-RABSetupItemCtxtSURes"),
    (51, "E-RABSetupListCtxtSURes"),
    (59, "GlobalENB-ID"),
    (60, "eNBname"),
    (61, "MMEname"),
    (64, "SupportedTAs"),
    (66, "uEaggregateMaximumBitrate"),
    (67, "TAI"),
    (69, "E-RABReleaseListBearerRelComp"),
    (73, "SecurityKey"),
    (74, "UERadioCapability"),
    (75, "GUMMEI_Context_Identifier"),
    (80, "UEIdentityIndexValue"),
    (87, "RelativeMMECapacity"),
    // 0.7.1 (Analyzer 2.66.6, cœur OIRAN-POLARIS #14 7610183427 §1) — le
    // `mme_ue_s1ap_id` de la source dans un PathSwitchRequest (TS 36.413
    // §9.1.5.8) : la continuité X2 l'exige égal au `mme` du contexte source.
    (88, "SourceMME-UE-S1AP-ID"),
    (96, "s_tmsi_pseudonym"),
    (99, "UE-S1AP-IDs"),
    (100, "EUTRAN-CGI"),
    (105, "ServedGUMMEIs"),
    (107, "UESecurityCapabilities"),
    (108, "CSFallbackIndicator"),
    (109, "CNDomain"),
    (134, "RRC-Establishment-Cause"),
    (137, "DefaultPagingDRX"),
];

fn ie_name(id: u16) -> Option<&'static str> {
    IES.iter().find(|(known, _)| *known == id).map(|(_, name)| *name)
}

/// 0.8.0 (lot 3c-2) — `UEPagingID ::= CHOICE { s-TMSI, iMSI, ... }` (TS 36.413
/// §9.2.3.13) : bit d'extension, index du choix (1 = iMSI), puis
/// `IMSI ::= OCTET STRING (SIZE (3..8))` — longueur `L − 3` sur 3 bits,
/// alignement, L octets TBCD. `None` pour une S-TMSI ou une forme invalide.
fn paging_imsi(v: &[u8]) -> Option<&[u8]> {
    let first = *v.first()?;
    if first & 0x80 != 0 || first & 0x40 == 0 {
        return None;
    }
    let length = usize::from((first >> 3) & 0x07) + 3;
    (v.len() == 1 + length).then(|| &v[1..])
}

impl ProtocolDecoder for S1apDecoder {
    fn manifest(&self) -> DecoderManifest {
        DecoderManifest {
            decoder_name: "decoder-s1ap",
            decoder_version: VERSION,
            api_version: PLUGIN_API_VERSION,
            protocol: Protocol::S1ap,
            specification: SCHEMA_VERSION,
            deterministic: true,
        }
    }
    fn capabilities(&self) -> DecoderCapabilities {
        DecoderCapabilities {
            message_families: &[
                "S1 Setup",
                "Initial UE",
                "NAS Transport",
                "Initial Context Setup",
                "UE Context Release",
                "E-RAB Setup",
                "E-RAB Release",
                "Paging",
            ],
            preserves_unknown_fields: true,
            supports_extensions: false,
            limitations: &[
                "schema-derived generic IE container with partial typed IE coverage",
                "carried NAS-PDU is EPS NAS (TS 24.301) and preserved opaquely by SHA-256",
                "APER fragmented lengths and extension additions unsupported",
                "nested transfer syntax is retained but not typed",
            ],
        }
    }
    fn decode(&self, input: &DecoderInput<'_>) -> DecoderOutput {
        match parse(input.payload) {
            Ok(pdu) => {
                let mut identifiers = Vec::new();
                let mut elements = Vec::new();
                let mut errors = Vec::new();
                let mut status = DecodeStatus::Decoded;
                // 0.4.0 (Analyzer 2.55.0) — NAS PDUs are decoded after the IE
                // loop, once the eNB UE S1AP ID is known: `nas_keys` follows
                // the UE's EPS security context and deciphers with it.
                let mut nas_pdus: Vec<(&[u8], usize)> = Vec::new();
                for ie in &pdu.ies {
                    // Initial Context Setup can carry both a top-level
                    // SecurityKey (KeNB) and NAS-PDU. Neither IE is exported
                    // in any form: no bytes, digest or length marker.
                    // 0.5.0 (Analyzer 2.58.1, Sadok OIRAN-POLARIS #14
                    // 7454846903) — the NAS-PDU still goes to the tracked
                    // NAS deciphering, as on every other carrier; KeNB is
                    // never read.
                    if pdu.procedure_code == 9 && matches!(ie.id, 26 | 73) {
                        if ie.id == 26 {
                            match nas_pdu_contents(&ie.value) {
                                Ok((nas, offset)) => nas_pdus.push((nas, offset)),
                                Err(error) => errors.push(error),
                            }
                        }
                        continue;
                    }
                    if ie.id == 26 {
                        match nas_pdu_contents(&ie.value) {
                            Ok((nas, offset)) => nas_pdus.push((nas, offset)),
                            Err(error) => errors.push(error),
                        }
                    }
                    let erab_list = matches!(ie.id, 16 | 18 | 22 | 24 | 28 | 51);
                    let (value, ie_status, sensitive) = if matches!(ie.id, 29 | 48) {
                        // 0.7.0 — E-RAB en échec : `erab_id=<n>,cause_category=<c>`
                        // par élément, séparés par `;`.
                        match decode_erab_failed_list(&ie.value) {
                            Ok(items) => (
                                Some(
                                    items
                                        .iter()
                                        .map(|(erab_id, category)| {
                                            format!("erab_id={erab_id},cause_category={category}")
                                        })
                                        .collect::<Vec<_>>()
                                        .join(";"),
                                ),
                                DecodeStatus::Decoded,
                                false,
                            ),
                            Err(error) => {
                                errors.push(format!("{}: {error}", ie.known_name.unwrap_or("E-RAB failed list")));
                                (None, DecodeStatus::Unsupported, false)
                            }
                        }
                    } else if erab_list {
                        match decode_erab_list(ie.id, &ie.value) {
                            Ok(tunnels) => {
                                // 0.5.0 — each item's NAS-PDU, for the
                                // tracked NAS deciphering.
                                for (start, length) in
                                    tunnels.iter().filter_map(|tunnel| tunnel.nas_pdu)
                                {
                                    if let Some(nas) = ie.value.get(start..start + length) {
                                        nas_pdus.push((nas, start));
                                    }
                                }
                                for tunnel in &tunnels {
                                    for (name, value) in [
                                        ("erab_id", tunnel.erab_id.to_string()),
                                        ("erab_teid", format!("0x{:08x}", tunnel.teid)),
                                        (
                                            "transport_layer_address",
                                            tunnel.transport_layer_address.clone(),
                                        ),
                                        (
                                            "tunnel_endpoint_ip",
                                            tunnel.transport_layer_address.clone(),
                                        ),
                                    ] {
                                        identifiers.push(NamedValue {
                                            name: name.into(),
                                            value,
                                            pseudonymized: false,
                                        });
                                    }
                                }
                                let value = tunnels
                                    .iter()
                                    .map(|tunnel| {
                                        // 0.3.4 — `,qci=<n>` sur un élément demandé.
                                        let qci = tunnel
                                            .qci
                                            .map(|qci| format!(",qci={qci}"))
                                            .unwrap_or_default();
                                        format!(
                                            "erab_id={},transport_layer_address={},erab_teid=0x{:08x}{qci}",
                                            tunnel.erab_id,
                                            tunnel.transport_layer_address,
                                            tunnel.teid
                                        )
                                    })
                                    .collect::<Vec<_>>()
                                    .join(";");
                                (Some(value), DecodeStatus::Decoded, false)
                            }
                            Err(error) => {
                                errors.push(format!("{}: {error}", ie.known_name.unwrap_or("E-RAB list")));
                                (None, DecodeStatus::Unsupported, false)
                            }
                        }
                    } else {
                        decode_ie(ie, input.pseudonym_key)
                    };
                    if matches!(
                        ie_status,
                        DecodeStatus::Unsupported
                            | DecodeStatus::Partial
                            | DecodeStatus::EncryptedOrProtected
                    ) && status == DecodeStatus::Decoded
                    {
                        status = DecodeStatus::Partial;
                    }
                    if ie_status == DecodeStatus::Malformed {
                        status = DecodeStatus::Malformed;
                    }
                    if let Some(v) = &value {
                        if matches!(ie.known_name, Some("identity_pseudonym" | "s_tmsi_pseudonym")) {
                            // 0.8.0 (Analyzer 2.67.27, lot 3c-2, cœur OIRAN-POLARIS
                            // #14 7643291063 option B, 7643812580) — une S-TMSI
                            // (IE 96, et IE 43 au choix s-TMSI) sort sous
                            // `s_tmsi_pseudonym` ; seul l'IMSI de l'IE 43 (choix
                            // iMSI) est un `subscriber_pseudonym`, du domaine
                            // commun des abonnés (TBCD).
                            let named = match ie.id {
                                43 => match paging_imsi(&ie.value) {
                                    Some(imsi) => Some(("subscriber_pseudonym", event_schema::pseudonym_subscriber_tbcd(input.pseudonym_key, imsi, false))),
                                    None => Some(("s_tmsi_pseudonym", v.clone())),
                                },
                                96 => Some(("s_tmsi_pseudonym", v.clone())),
                                _ => Some(("subscriber_pseudonym", v.clone())),
                            };
                            if let Some((name, value)) = named {
                                identifiers.push(NamedValue { name: name.into(), value, pseudonymized: true });
                            }
                        }
                        for pair in v.split(',') {
                            if let Some((key, val)) = pair.split_once('=') {
                                if matches!(
                                    key,
                                    "mme_ue_s1ap_id"
                                        | "enb_ue_s1ap_id"
                                        | "source_mme_ue_s1ap_id"
                                        | "subscriber_pseudonym"
                                        | "plmn"
                                ) {
                                    identifiers.push(NamedValue {
                                        name: key.into(),
                                        value: val.into(),
                                        pseudonymized: sensitive,
                                    });
                                }
                            }
                        }
                    }
                    if ie.known_name.is_none() {
                        errors.push(format!(
                            "unknown S1AP IE {} preserved by length and SHA-256",
                            ie.id
                        ));
                    }
                    if is_withheld_key_material("decoder-s1ap", ie.id) {
                        elements.push(InformationElement::withheld(
                            Some(ie.id),
                            ie.value.len() as u32,
                        ));
                    } else {
                        elements.push(InformationElement {
                            id: Some(ie.id),
                            name: ie.known_name.unwrap_or("Unknown IE").into(),
                            length: ie.value.len() as u32,
                            value,
                            // E-RAB request lists can contain a nested NAS-PDU.
                            // The typed bearer coordinates are sufficient
                            // evidence; never retain a digest of the container.
                            raw_sha256: if erab_list {
                                None
                            } else {
                                Some(sha256_hex(&ie.value))
                            },
                            status: ie_status,
                        });
                    }
                }
                let downlink = !matches!(pdu.procedure_code, 12 | 13);
                let ue = nas_ue_key(input, &identifiers, downlink);
                let nas_messages: Vec<NasMessage> = nas_pdus
                    .iter()
                    .map(|(nas, offset)| {
                        decoder_nas::nas_keys::decode_tracked(
                            ue.as_deref(),
                            downlink,
                            nas,
                            *offset,
                            input.pseudonym_key,
                        )
                    })
                    .collect();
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
                    protocol: Protocol::S1ap,
                    message_name: pdu.message_name.clone(),
                    message_type: kind_number(pdu.kind),
                    procedure_code: Some(pdu.procedure_code as u32),
                    procedure: None,
                    security_state: None,
                    source_byte_offset: None,
                    source_endpoint: input.source_endpoint.clone(),
                    destination_endpoint: input.destination_endpoint.clone(),
                    direction: infer_direction(input, pdu.procedure_code),
                    session_identifiers: identifiers,
                    information_elements: elements,
                    decoder_name: "decoder-s1ap".into(),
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
                let parent_id = event.event_id.clone();
                let parent_identifiers = event.session_identifiers.clone();
                let mut output_events = vec![event];
                let parent_message_name = pdu.message_name.clone();
                for nas in &nas_messages {
                    append_eps_nas_events(
                        &mut output_events,
                        nas,
                        &parent_id,
                        &parent_identifiers,
                        input,
                        pdu.procedure_code,
                        &parent_message_name,
                    );
                }
                DecoderOutput {
                    status,
                    events: output_events,
                    errors,
                }
            }
            Err(e) => DecoderOutput {
                status: DecodeStatus::Malformed,
                events: Vec::new(),
                errors: vec![e],
            },
        }
    }
}

fn append_eps_nas_events(
    events: &mut Vec<NormalizedEvent>,
    nas: &NasMessage,
    parent_id: &str,
    parent_identifiers: &[NamedValue],
    input: &DecoderInput<'_>,
    s1ap_procedure: u8,
    parent_message_name: &str,
) {
    let mut identifiers = parent_identifiers.to_vec();
    identifiers.extend(nas.identifiers.clone());
    identifiers.push(NamedValue {
        name: "parent_s1ap_event_id".into(),
        value: parent_id.into(),
        pseudonymized: false,
    });
    let protocol = if nas.epd == decoder_nas::EPD_EPS_SM {
        Protocol::NasEpsSm
    } else {
        Protocol::NasEpsMm
    };
    let raw_reference = format!(
        "{}#nas-offset={}",
        input.raw_payload_reference, nas.source_offset
    );
    let mut event = NormalizedEvent {
        pseudonym_key_id: None,
        event_id: String::new(),
        stable_event_key: String::new(),
        parent_event_id: Some(parent_id.into()),
        probe_id: String::new(),
        capture_point_id: input.interface.into(),
        capture_id: input.capture_id.into(),
        packet_references: input.packet_references.to_vec(),
        timestamp: input.timestamp.clone(),
        interface: input.interface.into(),
        protocol,
        // 2.14.4 (ANR2 ladder écart 2b) : le nom public de l'événement NAS
        // enfant porte la procédure S1AP qui le transporte pour que l'UI
        // affiche « downlinkNASTransport · Security Mode Command » sur
        // msg04 et « uplinkNASTransport · NAS chiffré » sur les NAS
        // chiffrés. Le nom NAS brut (`nas.message_name`) reste identifiant
        // via `procedure_code` et `procedure`.
        message_name: combined_message_name(parent_message_name, &nas.message_name),
        message_type: nas.message_type.unwrap_or(0) as u32,
        procedure_code: nas.message_type.map(u32::from),
        procedure: Some(nas.procedure.clone()),
        security_state: Some(nas.security_state.as_str().into()),
        source_byte_offset: u32::try_from(nas.source_offset).ok(),
        source_endpoint: input.source_endpoint.clone(),
        destination_endpoint: input.destination_endpoint.clone(),
        direction: infer_eps_nas_direction(input, s1ap_procedure),
        session_identifiers: identifiers,
        information_elements: nas.information_elements.clone(),
        decoder_name: "decoder-nas".into(),
        decoder_version: decoder_nas::VERSION.into(),
        schema_version: NormalizedEvent::SCHEMA_VERSION,
        decoding_status: nas.status.clone(),
        errors: nas.errors.clone(),
        raw_payload_reference: raw_reference,
        evidence_references: vec![
            EvidenceReference {
                state: EvidenceState::Exact,
                kind: "parent-s1ap-event".into(),
                reference: parent_id.into(),
            },
            EvidenceReference {
                state: EvidenceState::Exact,
                kind: "packet-provenance".into(),
                reference: input.raw_payload_reference.into(),
            },
        ],
        sbi: None,
    };
    event.assign_deterministic_id();
    let nas_event_id = event.event_id.clone();
    let nas_identifiers = event.session_identifiers.clone();
    events.push(event);
    for inner in &nas.inner {
        append_eps_nas_events(
            events,
            inner,
            &nas_event_id,
            &nas_identifiers,
            input,
            s1ap_procedure,
            parent_message_name,
        );
    }
}

/// 2.14.4 — combine le nom de la procédure S1AP porteuse (en camelCase
/// contractuel 3GPP, première lettre en minuscule pour aligner sur les
/// noms ASN.1 TS 36.413 §9.3.1 : `initialUEMessage`, `downlinkNASTransport`,
/// `uplinkNASTransport`) avec le nom NAS décodé. Remplace également le
/// placeholder « Protected EPS EMM message » par « NAS chiffré ».
pub fn combined_message_name(parent_s1ap: &str, nas_name: &str) -> String {
    let parent = asn1_procedure_name(parent_s1ap);
    let nas = if nas_name == "Protected EPS EMM message" {
        "NAS chiffré"
    } else {
        nas_name
    };
    format!("{parent} · {nas}")
}

pub fn asn1_procedure_name(name: &str) -> String {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) => {
            let mut out = String::with_capacity(name.len());
            out.extend(first.to_lowercase());
            out.push_str(chars.as_str());
            out
        }
        None => String::new(),
    }
}

/// 0.4.0 (Analyzer 2.55.0) — the S1-MME association of a UE for its EPS NAS
/// security context: the eNB address (source of an uplink S1AP message,
/// destination of a downlink one) and the eNB UE S1AP ID, unique per eNB.
/// `None` without an eNB UE S1AP ID.
fn nas_ue_key(
    input: &DecoderInput<'_>,
    identifiers: &[NamedValue],
    downlink: bool,
) -> Option<String> {
    let enb_ue = identifiers
        .iter()
        .find(|value| value.name == "enb_ue_s1ap_id")?;
    let enb = if downlink {
        &input.destination_endpoint.address
    } else {
        &input.source_endpoint.address
    };
    // 0.5.1 (Analyzer 2.58.1-r5) — the scope of the key is set by
    // `decoder_nas::nas_keys`, as in `decoder-ngap` 0.8.1.
    Some(format!("{enb}|{}", enb_ue.value))
}

fn infer_eps_nas_direction(input: &DecoderInput<'_>, _procedure: u8) -> Direction {
    // 2.14.4 (ANR2 ladder écart 1) : la direction NAS suit toujours la
    // direction du S1AP porteur, qui elle-même suit strictement le
    // transport. Aucun fallback sur le procedureCode S1AP — il inversait
    // les msg11 (InitialContextSetupResponse eNB→MME) et msg16
    // (UEContextReleaseComplete eNB→MME) de la capture lab.
    infer_direction_from_transport(input)
}

fn kind_number(k: PduKind) -> u32 {
    match k {
        PduKind::Initiating => 0,
        PduKind::SuccessfulOutcome => 1,
        PduKind::UnsuccessfulOutcome => 2,
    }
}

fn infer_direction(i: &DecoderInput<'_>, _procedure: u8) -> Direction {
    // 2.14.4 (ANR2 ladder écart 1) : direction = transport, jamais déduite
    // du nom de procédure. Le code pré-2.14.4 bricolait un fallback
    // procedureCode → (RanToCore | CoreToRan) quand le `network_function`
    // n'était pas résolu, ce qui inversait msg11 et msg16 (deux procédures
    // eNB→MME classées CoreToRan à tort).
    infer_direction_from_transport(i)
}

pub fn infer_direction_from_transport(i: &DecoderInput<'_>) -> Direction {
    infer_direction_from_network_functions(
        i.source_endpoint.network_function.as_deref(),
        i.destination_endpoint.network_function.as_deref(),
    )
}

/// 2.14.7 — variante utilisable sans `DecoderInput`, consommée par le
/// patcher à la lecture dans `oiran-api`. Une seule source de vérité :
/// `infer_direction_from_transport` délègue ici.
pub fn infer_direction_from_network_functions(
    source_nf: Option<&str>,
    destination_nf: Option<&str>,
) -> Direction {
    let src = source_nf.unwrap_or("").to_ascii_lowercase();
    let dst = destination_nf.unwrap_or("").to_ascii_lowercase();
    let src_is_ran = src.contains("enb") || src.contains("gnb");
    let src_is_core = src.contains("mme") || src.contains("amf");
    let dst_is_ran = dst.contains("enb") || dst.contains("gnb");
    let dst_is_core = dst.contains("mme") || dst.contains("amf");
    if src_is_ran && dst_is_core {
        return Direction::RanToCore;
    }
    if src_is_core && dst_is_ran {
        return Direction::CoreToRan;
    }
    Direction::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2.38.3 (cœur OIRAN-POLARIS #13 7408162187 §2) — TS 36.413
    /// `RRC-Establishment-Cause` ::= ENUMERATED { emergency, highPriorityAccess,
    /// mt-Access, mo-Signalling, mo-Data, ..., delay-TolerantAccess,
    /// mo-VoiceCall, mo-ExceptionData }. APER : bit d'extension, puis l'index
    /// racine sur 3 bits ; une valeur d'extension : bit « normally small » à 0,
    /// puis l'index sur 6 bits. `0x30` est mo-Signalling (index 3), pas 6.
    #[test]
    fn rrc_establishment_cause_reads_extension_bit_then_three_bit_index_2_38_3() {
        for (byte, expected) in [
            (0x00, "rrc_establishment_cause=0"),
            (0x10, "rrc_establishment_cause=1"),
            (0x20, "rrc_establishment_cause=2"),
            (0x30, "rrc_establishment_cause=3"),
            (0x40, "rrc_establishment_cause=4"),
            (0x80, "rrc_establishment_cause=5"),
            (0x81, "rrc_establishment_cause=6"),
            (0x82, "rrc_establishment_cause=7"),
        ] {
            let (value, status, _) = decode_rrc_establishment_cause(&[byte]);
            assert_eq!(value.as_deref(), Some(expected), "{byte:#04x}");
            assert_eq!(status, DecodeStatus::Decoded, "{byte:#04x}");
        }
        // Index racine hors des 5 valeurs, ou extension non « normally small ».
        for byte in [0x50, 0x70, 0xc0] {
            let (value, status, _) = decode_rrc_establishment_cause(&[byte]);
            assert_eq!(value, None, "{byte:#04x}");
            assert_eq!(status, DecodeStatus::Malformed, "{byte:#04x}");
        }
    }

    /// 2.38.3 (CLAUDE1 OIRAN-POLARIS #13 7408224226) — TS 36.413 `Cause` ::=
    /// CHOICE { radioNetwork, transport, nas, protocol, misc, ... } : APER, bit
    /// d'extension puis l'index sur 3 bits (NGAP n'a pas d'extension : `>> 5`).
    /// `RelativeMMECapacity` ::= INTEGER (0..255) : l'octet entier.
    /// `CNDomain` (id 109) ::= ENUMERATED { ps, cs } : 1 bit ; l'id 50
    /// (E-RABSetupItemCtxtSURes, un conteneur) n'est pas une valeur à un octet.
    #[test]
    fn cause_capacity_and_cn_domain_follow_their_aper_widths_2_38_3() {
        for (byte, category) in [
            (0x00, "radio_network"),
            (0x10, "transport"),
            (0x20, "nas"),
            (0x30, "protocol"),
            (0x40, "misc"),
            (0x80, "extension"),
        ] {
            let (value, _, _) = decode_cause(&[byte, 0x04]);
            assert_eq!(
                value.as_deref(),
                Some(format!("cause_category={category},cause_aper=0x{byte:02x}04").as_str()),
                "{byte:#04x}"
            );
        }
        let ie = |id: u16, value: &[u8]| S1apIe {
            id,
            criticality: 0,
            value: value.to_vec(),
            known_name: None,
        };
        let key = PseudonymKey::from_bytes([0x11; 32]);
        let decoded = |id: u16, value: &[u8]| decode_ie(&ie(id, value), &key);
        assert_eq!(decoded(87, &[0xff]).0.as_deref(), Some("relative_mme_capacity=255"));
        // 0.7.1 — IE 88 SourceMME-UE-S1AP-ID (PathSwitchRequest), nommée.
        assert_eq!(decoded(88, &[0x00, 0x07]).0.as_deref(), Some("source_mme_ue_s1ap_id=7"));
        assert_eq!(ie_name(88), Some("SourceMME-UE-S1AP-ID"));
        // 0.7.2 — IE 99 UE-S1AP-IDs : la paire (mme 0x1388 sur 2 octets, enb
        // 100 sur 1 octet) et le mme seul, sous la forme des IE 0 et 8 (repli
        // de l'octet de longueur et des octets de l'entier).
        assert_eq!(
            decoded(99, &[0x04, 0x13, 0x88, 0x00, 0x64]).0.as_deref(),
            Some(format!("mme_ue_s1ap_id={},enb_ue_s1ap_id={}", 0x40_1388, 100).as_str())
        );
        assert_eq!(decoded(0, &[0x40, 0x13, 0x88]).0.as_deref(), Some(format!("mme_ue_s1ap_id={}", 0x40_1388).as_str()));
        assert_eq!(decoded(8, &[0x00, 0x64]).0.as_deref(), Some("enb_ue_s1ap_id=100"));
        assert_eq!(
            decoded(99, &[0x50, 0x13, 0x88]).0.as_deref(),
            Some(format!("mme_ue_s1ap_id={}", 0x40_1388).as_str())
        );
        assert_eq!(decoded(87, &[0x0a]).0.as_deref(), Some("relative_mme_capacity=10"));
        assert_eq!(decoded(109, &[0x00]).0.as_deref(), Some("cn_domain=ps"));
        assert_eq!(decoded(109, &[0x80]).0.as_deref(), Some("cn_domain=cs"));
        assert_eq!(decoded(50, &[0x00]).1, DecodeStatus::Unsupported);
        assert_eq!(decoded(137, &[0x40]).0.as_deref(), Some("drx_or_domain=2"));
    }

    fn is_psn_32(value: &str) -> bool {
        value.len() == 36
            && value.starts_with("psn-")
            && value[4..].bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    }
    use event_schema::{Endpoint, ExactTimestamp, PacketReference};

    fn pdu(kind: u8, proc: u8, ies: &[(u16, u8, &[u8])]) -> Vec<u8> {
        let mut value = vec![0, (ies.len() >> 8) as u8, ies.len() as u8];
        for (id, crit, v) in ies {
            value.extend_from_slice(&id.to_be_bytes());
            value.push(*crit << 6);
            value.push(v.len() as u8);
            value.extend_from_slice(v);
        }
        let mut out = vec![kind << 5, proc, 0, value.len() as u8];
        out.extend_from_slice(&value);
        out
    }

    #[derive(Default)]
    struct TestBits {
        bytes: Vec<u8>,
        bit: usize,
    }

    impl TestBits {
        fn push_bit(&mut self, value: bool) {
            if self.bit % 8 == 0 {
                self.bytes.push(0);
            }
            if value {
                let last = self.bytes.len() - 1;
                self.bytes[last] |= 0x80 >> (self.bit % 8);
            }
            self.bit += 1;
        }
        fn push_bits(&mut self, value: u64, count: usize) {
            for shift in (0..count).rev() {
                self.push_bit((value >> shift) & 1 != 0);
            }
        }
        fn align(&mut self) {
            while self.bit % 8 != 0 {
                self.push_bit(false);
            }
        }
        fn push_octets(&mut self, value: &[u8]) {
            self.align();
            for byte in value {
                self.push_bits(u64::from(*byte), 8);
            }
        }
        fn finish(mut self) -> Vec<u8> {
            self.align();
            self.bytes
        }
    }

    fn erab_item(
        erab_id: u8,
        address: [u8; 4],
        teid: u32,
        with_qos: bool,
        nas_optional: bool,
    ) -> Vec<u8> {
        let mut bits = TestBits::default();
        bits.push_bit(false); // SEQUENCE extension marker
        if nas_optional {
            bits.push_bit(false); // NAS-PDU absent
        }
        bits.push_bit(false); // IE-Extensions absent
        bits.push_bit(false); // E-RAB-ID root value
        bits.push_bits(u64::from(erab_id), 4);
        if with_qos {
            bits.push_bit(false); // QoS extension marker
            bits.push_bit(false); // GBR absent
            bits.push_bit(false); // QoS IE-Extensions absent
            bits.align();
            bits.push_bits(9, 8); // QCI 9
            bits.push_bit(false); // ARP extension marker
            bits.push_bit(false); // ARP IE-Extensions absent
            bits.push_bits(15, 4); // priority level
            bits.push_bit(false); // pre-emption capability
            bits.push_bit(false); // pre-emption vulnerability
        }
        bits.push_bit(false); // TransportLayerAddress root length
        bits.push_bits(31, 8); // 32 bits, lower bound is one
        bits.push_octets(&address);
        bits.push_octets(&teid.to_be_bytes());
        bits.finish()
    }

    /// 0.7.2 (Analyzer 2.66.6-b) — les listes d'E-RAB du handover rendent le
    /// TEID de l'eNB cible : IE 22 `E-RABToBeSwitchedDLList` (item 23,
    /// PathSwitchRequest) et IE 18 `E-RABAdmittedList` (item 20,
    /// HandoverRequestAcknowledge, avec ses 4 champs facultatifs de transfert).
    #[test]
    fn handover_erab_lists_give_the_target_teid_0_7_2() {
        let switched = erab_list(23, &erab_item(5, [192, 0, 2, 13], 0x0102_0304, false, false));
        let tunnels = decode_erab_list(22, &switched).unwrap();
        assert_eq!(tunnels.len(), 1);
        assert_eq!((tunnels[0].erab_id, tunnels[0].teid), (5, 0x0102_0304));
        let mut bits = TestBits::default();
        bits.push_bit(false); // SEQUENCE extension marker
        bits.push_bits(0, 4); // DL/UL forwarding address and TEID absent
        bits.push_bit(false); // IE-Extensions absent
        bits.push_bit(false); // E-RAB-ID root value
        bits.push_bits(6, 4);
        bits.push_bit(false); // TransportLayerAddress root length
        bits.push_bits(31, 8);
        bits.push_octets(&[192, 0, 2, 14]);
        bits.push_octets(&0x0506_0708u32.to_be_bytes());
        let admitted = erab_list(20, &bits.finish());
        let tunnels = decode_erab_list(18, &admitted).unwrap();
        assert_eq!((tunnels[0].erab_id, tunnels[0].teid), (6, 0x0506_0708));
        assert_eq!(ie_name(18), Some("E-RABAdmittedList"));
        assert_eq!(ie_name(22), Some("E-RABToBeSwitchedDLList"));
    }

    fn erab_list(item_id: u16, item: &[u8]) -> Vec<u8> {
        let mut bits = TestBits::default();
        bits.push_bits(0, 8); // one item (1..256)
        bits.align();
        bits.push_bits(u64::from(item_id), 16);
        bits.push_bits(1, 2); // criticality ignore
        bits.align();
        bits.push_octets(&[item.len() as u8]);
        bits.push_octets(item);
        bits.finish()
    }

    fn synthetic_input<'a>(
        bytes: &'a [u8],
        packets: &'a [PacketReference],
        timestamp: &'a ExactTimestamp,
        key: &'a PseudonymKey,
        src: &'static str,
        dst: &'static str,
    ) -> DecoderInput<'a> {
        DecoderInput {
            capture_id: "cap-syn",
            packet_references: packets,
            timestamp,
            interface: "S1-MME",
            source_endpoint: Endpoint {
                address: "10.0.0.1".into(),
                port: Some(36412),
                network_function: Some(src.into()),
            },
            destination_endpoint: Endpoint {
                address: "10.0.0.2".into(),
                port: Some(36412),
                network_function: Some(dst.into()),
            },
            payload: bytes,
            raw_payload_reference: "sha256:synthetic",
            pseudonym_key: key,
        }
    }

    fn fixtures() -> (Vec<PacketReference>, ExactTimestamp) {
        let packets = vec![PacketReference {
            rotation_index: None,
            original_segment_name: None,
            source_file: "synthetic.pcap".into(),
            sctp_association: None,
            source_sha256: Some("deadbeef".into()),
            packet_number: 1,
            byte_offset: 0,
            interface_id: 0,
            link_type: Some(276),
            sll2_protocol_type: Some(0x0800),
            sll2_reserved: Some(0),
            sll2_interface_index: Some(1),
            sll2_arphrd_type: Some(1),
            sll2_packet_type: Some(0),
            sll2_address_length: Some(6),
            sll2_address: Some("000000000000".into()),
            captured_length: 42,
            original_length: 42,
        }];
        let timestamp = ExactTimestamp {
            seconds: 1,
            nanoseconds: 0,
            raw_ticks: 1_000_000_000,
            resolution_base: 10,
            resolution_exponent: 9,
        };
        (packets, timestamp)
    }

    #[test]
    fn parses_s1_setup_request_envelope() {
        // Synthetic eNB name "ENB-SYN" + synthetic PLMN 001/01 (bytes 0x00 0xf1 0x10).
        let global_enb_id = &[0x00, 0x00, 0xf1, 0x10, 0x00, 0x00, 0x12, 0x34];
        let supported_tas = &[0x00, 0x00, 0xf1, 0x10, 0x00, 0x01];
        let enb_name = b"ENB-SYN";
        let paging_drx = &[0x00];
        let bytes = pdu(
            0,
            17,
            &[
                (59, 0, global_enb_id),
                (60, 1, enb_name),
                (64, 0, supported_tas),
                (137, 1, paging_drx),
            ],
        );
        let parsed = parse(&bytes).expect("parse S1SetupRequest");
        assert_eq!(parsed.message_name, "S1SetupRequest");
        assert_eq!(parsed.procedure_code, 17);
        assert_eq!(parsed.ies.len(), 4);
        assert_eq!(parsed.ies[1].known_name, Some("eNBname"));
    }

    #[test]
    fn initial_ue_message_flags_identity_ies_as_pseudonymised() {
        // Synthetic S-TMSI payload (MMEC + M-TMSI) carrying no real identity.
        let s_tmsi = &[0x11, 0x22, 0x33, 0x44, 0x55];
        // Synthetic EPS NAS Attach Request (TS 24.301): PD/SH + Attach Request
        // message type; contents are fully synthetic and never a real IMSI.
        // Inner APER length (6) followed by a synthetic plain EPS EMM Attach
        // Request (TS 24.301): PD 0x07, MT 0x41, attach type/NAS-KSI, Mobile
        // Identity LV with synthetic GUTI (type low-nibble = 6).
        let eps_nas_pdu = &[0x06, 0x07, 0x41, 0x02, 0x01, 0xf6, 0x00];
        let enb_ue = &[0x00, 0x2a];
        let tai = &[0x00, 0xf1, 0x10, 0x00, 0x01];
        let eutran_cgi = &[0x00, 0xf1, 0x10, 0x00, 0x00, 0x00, 0x01, 0x00];
        let rrc_cause = &[0x00];
        let bytes = pdu(
            0,
            12,
            &[
                (8, 0, enb_ue),
                (26, 0, eps_nas_pdu),
                (67, 0, tai),
                (100, 0, eutran_cgi),
                (134, 1, rrc_cause),
                (96, 0, s_tmsi),
            ],
        );
        let (packets, timestamp) = fixtures();
        let key = PseudonymKey::from_bytes([0x11; 32]);
        let input = synthetic_input(&bytes, &packets, &timestamp, &key, "eNB", "MME");
        let out = S1apDecoder.decode(&input);
        assert_eq!(out.events.len(), 2);
        let event = &out.events[0];
        assert_eq!(event.protocol, Protocol::S1ap);
        assert_eq!(event.message_name, "InitialUEMessage");
        assert_eq!(event.direction, Direction::RanToCore);
        // 0.8.0 (lot 3c-2) — MIGRÉ (déclaré) : la S-TMSI (IE 96) sous son IE
        // et son identifiant de domaine ; l'IMSI reste celui du NAS enfant.
        let identity_ie = event
            .information_elements
            .iter()
            .find(|ie| ie.name == "s_tmsi_pseudonym")
            .expect("s_tmsi_pseudonym IE");
        assert_eq!(identity_ie.status, DecodeStatus::Decoded);
        assert!(identity_ie
            .value
            .as_deref()
            .map(is_psn_32)
            .unwrap_or(false));
        let subscriber = event
            .session_identifiers
            .iter()
            .find(|v| v.name == "s_tmsi_pseudonym")
            .expect("s_tmsi_pseudonym identifier");
        assert!(subscriber.pseudonymized);
        assert!(subscriber.value.starts_with("psn-"));
        assert!(event.session_identifiers.iter().all(|v| v.name != "subscriber_pseudonym"), "an S-TMSI is not a subscriber identity");
        let nas_event = &out.events[1];
        assert_eq!(nas_event.protocol, Protocol::NasEpsMm);
        // 2.14.4 (ANR2 ladder écart 2b) : nom NAS enfant préfixé par la
        // procédure S1AP porteuse (ASN.1 TS 36.413 §9.3.1).
        assert_eq!(nas_event.message_name, "initialUEMessage · Attach Request");
        assert_eq!(
            nas_event.parent_event_id.as_deref(),
            Some(event.event_id.as_str())
        );
        // 0.8.0 (lot 3c-2) — MIGRÉ (déclaré) : l'enfant NAS hérite de la
        // S-TMSI de son parent sous `s_tmsi_pseudonym` ; son NAS ne porte pas
        // d'IMSI, il n'a donc aucun `subscriber_pseudonym`.
        let identity = nas_event
            .session_identifiers
            .iter()
            .find(|v| v.name == "s_tmsi_pseudonym")
            .expect("inherited s_tmsi_pseudonym");
        assert!(identity.pseudonymized);
        assert!(identity.value.starts_with("psn-"));
        assert!(nas_event.session_identifiers.iter().all(|v| v.name != "subscriber_pseudonym"));
    }

    #[test]
    fn downlink_and_uplink_nas_transport_are_recognised() {
        let mme_ue = &[0x00, 0x01];
        let enb_ue = &[0x00, 0x02];
        let eps_nas = &[0x07, 0x42];
        let dl = parse(&pdu(
            0,
            11,
            &[(0, 0, mme_ue), (8, 0, enb_ue), (26, 0, eps_nas)],
        ))
        .unwrap();
        assert_eq!(dl.message_name, "DownlinkNASTransport");
        let ul = parse(&pdu(
            0,
            13,
            &[(0, 0, mme_ue), (8, 0, enb_ue), (26, 0, eps_nas)],
        ))
        .unwrap();
        assert_eq!(ul.message_name, "UplinkNASTransport");
    }

    #[test]
    fn initial_context_setup_erab_setup_and_release_message_names() {
        let mme_ue = &[0x00, 0x05];
        let ics = parse(&pdu(0, 9, &[(0, 0, mme_ue)])).unwrap();
        assert_eq!(ics.message_name, "InitialContextSetupRequest");
        let ics_rsp = parse(&pdu(1, 9, &[(0, 0, mme_ue)])).unwrap();
        assert_eq!(ics_rsp.message_name, "InitialContextSetupResponse");
        let erab_setup = parse(&pdu(0, 5, &[(0, 0, mme_ue)])).unwrap();
        assert_eq!(erab_setup.message_name, "E-RABSetupRequest");
        let erab_release = parse(&pdu(0, 7, &[(0, 0, mme_ue)])).unwrap();
        assert_eq!(erab_release.message_name, "E-RABReleaseCommand");
    }

    #[test]
    fn decodes_ics_request_and_response_erab_tunnels_without_sensitive_ies() {
        let request_item = erab_item(5, [10, 77, 11, 13], 0x0000_7804, true, true);
        let response_item = erab_item(5, [10, 77, 11, 20], 0x0000_0001, false, false);
        let request_list = erab_list(52, &request_item);
        let response_list = erab_list(50, &response_item);
        let security_key = [0x5a; 32];
        let nas = [0x02, 0x07, 0x42];
        let request = pdu(
            0,
            9,
            &[(24, 0, &request_list), (26, 0, &nas), (73, 0, &security_key)],
        );
        let response = pdu(1, 9, &[(51, 1, &response_list)]);
        let (packets, timestamp) = fixtures();
        let key = PseudonymKey::from_bytes([0x11; 32]);

        // 0.5.0 (Analyzer 2.58.1, Sadok OIRAN-POLARIS #14 7454846903) — the
        // request's NAS-PDU now reaches the tracked NAS deciphering and
        // emits one NAS child; the NAS-PDU and SecurityKey IEs themselves
        // still surface no bytes, digest or name.
        for (bytes, src, dst, address, teid, events) in [
            (&request, "MME", "eNB", "10.77.11.13", "0x00007804", 2),
            (&response, "eNB", "MME", "10.77.11.20", "0x00000001", 1),
        ] {
            let input = synthetic_input(bytes, &packets, &timestamp, &key, src, dst);
            let output = S1apDecoder.decode(&input);
            assert_eq!(output.status, DecodeStatus::Decoded);
            assert_eq!(output.events.len(), events, "ICS NAS child");
            for child in &output.events {
                let json = child.to_json();
                assert!(!json.contains("SecurityKey"));
                assert!(!json.contains(&sha256_hex(&security_key)));
            }
            let event = &output.events[0];
            assert_eq!(
                event
                    .session_identifiers
                    .iter()
                    .find(|value| value.name == "erab_teid")
                    .map(|value| value.value.as_str()),
                Some(teid)
            );
            assert_eq!(
                event
                    .session_identifiers
                    .iter()
                    .find(|value| value.name == "transport_layer_address")
                    .map(|value| value.value.as_str()),
                Some(address)
            );
            let json = event.to_json();
            assert!(!json.contains("NAS-PDU"));
            assert!(!json.contains("SecurityKey"));
            assert!(!json.contains(&sha256_hex(&security_key)));
        }
    }

    /// 2.58.1 (Sadok OIRAN-POLARIS #14 7454846903) — the NAS-PDU carried in
    /// an E-RAB item reaches the NAS decoding: optional in
    /// E-RABToBeSetupListCtxtSUReq (Initial Context Setup: Attach Accept),
    /// mandatory in E-RABToBeSetupListBearerSUReq (E-RAB Setup). Until 0.4.0
    /// it was skipped. The E-RAB tunnel keys are still published.
    #[test]
    fn erab_item_nas_reaches_the_nas_decoding_2_58_1() {
        let nas = [0x07u8, 0x61];
        let item_with_nas = |optional: bool| {
            let mut bits = TestBits::default();
            bits.push_bit(false); // SEQUENCE extension marker
            if optional {
                bits.push_bit(true); // NAS-PDU present
            }
            bits.push_bit(false); // IE-Extensions absent
            bits.push_bit(false); // E-RAB-ID root value
            bits.push_bits(5, 4);
            bits.push_bit(false); // QoS extension marker
            bits.push_bit(false); // GBR absent
            bits.push_bit(false); // QoS IE-Extensions absent
            bits.align();
            bits.push_bits(9, 8); // QCI 9
            bits.push_bit(false); // ARP extension marker
            bits.push_bit(false); // ARP IE-Extensions absent
            bits.push_bits(15, 4); // priority level
            bits.push_bit(false); // pre-emption capability
            bits.push_bit(false); // pre-emption vulnerability
            bits.push_bit(false); // TransportLayerAddress root length
            bits.push_bits(31, 8); // 32 bits
            bits.push_octets(&[10, 77, 11, 13]);
            bits.push_octets(&0x0000_7804u32.to_be_bytes());
            bits.push_octets(&[nas.len() as u8]);
            bits.push_octets(&nas);
            bits.finish()
        };
        let (packets, timestamp) = fixtures();
        let key = PseudonymKey::from_bytes([0x12; 32]);
        for (procedure, list_id, item_id, optional) in
            [(9u8, 24u16, 52u16, true), (5, 16, 17, false)]
        {
            let list = erab_list(item_id, &item_with_nas(optional));
            let bytes = pdu(0, procedure, &[(list_id, 0, &list)]);
            let input = synthetic_input(&bytes, &packets, &timestamp, &key, "MME", "eNB");
            let output = S1apDecoder.decode(&input);
            assert_eq!(
                output.events.len(),
                2,
                "procedure {procedure}: one NAS child"
            );
            assert!(output.events[0]
                .session_identifiers
                .iter()
                .any(|value| value.name == "erab_teid" && value.value == "0x00007804"));
        }
    }

    #[test]
    fn decodes_erab_setup_request_and_response_lists() {
        let request_item = erab_item(5, [192, 0, 2, 13], 0x0102_0304, true, false);
        let response_item = erab_item(5, [192, 0, 2, 20], 0x0506_0708, false, false);
        for (kind, list_id, item_id, item, expected) in [
            (0, 16, 17, request_item.as_slice(), "0x01020304"),
            (1, 28, 39, response_item.as_slice(), "0x05060708"),
        ] {
            let list = erab_list(item_id, item);
            let bytes = pdu(kind, 5, &[(list_id, 1, &list)]);
            let (packets, timestamp) = fixtures();
            let key = PseudonymKey::from_bytes([0x22; 32]);
            let input = synthetic_input(&bytes, &packets, &timestamp, &key, "MME", "eNB");
            let output = S1apDecoder.decode(&input);
            assert_eq!(output.status, DecodeStatus::Decoded);
            assert!(output.events[0]
                .session_identifiers
                .iter()
                .any(|value| value.name == "erab_teid" && value.value == expected));
        }
    }

    /// 0.3.4 (Analyzer 2.46.0, cœur OIRAN-POLARIS #13 7428953841 §4) — un
    /// élément E-RAB demandé publie son QCI (`,qci=9`), une réponse n'en a
    /// pas ; le reste de la valeur est inchangé.
    #[test]
    fn erab_request_items_publish_their_qci_0_3_4() {
        let request_item = erab_item(5, [192, 0, 2, 13], 0x0102_0304, true, false);
        let response_item = erab_item(5, [192, 0, 2, 20], 0x0506_0708, false, false);
        for (kind, list_id, item_id, item, expected, qci) in [
            (
                0,
                16,
                17,
                request_item.as_slice(),
                "erab_id=5,transport_layer_address=192.0.2.13,erab_teid=0x01020304,qci=9",
                true,
            ),
            (
                1,
                28,
                39,
                response_item.as_slice(),
                "erab_id=5,transport_layer_address=192.0.2.20,erab_teid=0x05060708",
                false,
            ),
        ] {
            let list = erab_list(item_id, item);
            let bytes = pdu(kind, 5, &[(list_id, 1, &list)]);
            let (packets, timestamp) = fixtures();
            let key = PseudonymKey::from_bytes([0x22; 32]);
            let input = synthetic_input(&bytes, &packets, &timestamp, &key, "MME", "eNB");
            let json = S1apDecoder.decode(&input).events[0].to_json();
            assert!(json.contains(expected), "{json}");
            assert_eq!(json.contains("qci="), qci, "{json}");
        }
    }

    /// 0.7.0 (Analyzer 2.66.2, écart 5 confirmé par CLAUDE1 7566312158) —
    /// les IE 29 et 48 sont nommées et publient, par élément, l'E-RAB ID et
    /// la catégorie de la cause ; deux éléments sont séparés par `;`.
    #[test]
    fn failed_erab_lists_publish_erab_id_and_cause_category_0_7_0() {
        // E-RABItem : ext 0, iE-Extensions absent 0, E-RAB-ID (ext 0 + 4 bits),
        // Cause (ext 0 + choix sur 3 bits) puis la valeur (non lue).
        let item = |erab_id: u64, choice: u64| {
            let mut bits = TestBits::default();
            bits.push_bits(0, 2);
            bits.push_bits(0, 1);
            bits.push_bits(erab_id, 4);
            bits.push_bits(0, 1);
            bits.push_bits(choice, 3);
            bits.push_bits(0, 5);
            bits.finish()
        };
        let mut list = TestBits::default();
        list.push_bits(1, 8); // deux éléments
        list.align();
        for (erab_id, choice) in [(5, 0), (6, 2)] {
            let item = item(erab_id, choice);
            list.push_bits(35, 16);
            list.push_bits(1, 2);
            list.align();
            list.push_octets(&[item.len() as u8]);
            list.push_octets(&item);
        }
        let list = list.finish();
        for (kind, proc, ie_id, name) in [
            (1, 5, 29, "E-RABFailedToSetupListBearerSURes"),
            (1, 9, 48, "E-RABFailedToSetupListCtxtSURes"),
        ] {
            assert_eq!(ie_name(ie_id), Some(name));
            let bytes = pdu(kind, proc, &[(ie_id, 1, &list)]);
            let (packets, timestamp) = fixtures();
            let key = PseudonymKey::from_bytes([0x22; 32]);
            let input = synthetic_input(&bytes, &packets, &timestamp, &key, "MME", "eNB");
            let output = S1apDecoder.decode(&input);
            let json = output.events[0].to_json();
            assert!(
                json.contains("erab_id=5,cause_category=radio_network;erab_id=6,cause_category=nas"),
                "{json}"
            );
            assert!(json.contains(name), "{json}");
        }
    }

    #[test]
    fn ue_context_release_procedure_names() {
        let mme_ue = &[0x00, 0x06];
        let req = parse(&pdu(0, 18, &[(0, 0, mme_ue)])).unwrap();
        assert_eq!(req.message_name, "UEContextReleaseRequest");
        let cmd = parse(&pdu(0, 23, &[(0, 0, mme_ue)])).unwrap();
        assert_eq!(cmd.message_name, "UEContextReleaseCommand");
        let cpl = parse(&pdu(1, 23, &[(0, 0, mme_ue)])).unwrap();
        assert_eq!(cpl.message_name, "UEContextReleaseComplete");
    }

    #[test]
    fn paging_flags_ue_paging_id_as_identity() {
        let ue_paging_id = &[0x12, 0x34, 0x56];
        let ue_index = &[0x00];
        let cn_domain = &[0x00];
        let bytes = pdu(
            0,
            10,
            &[
                (80, 1, ue_index),
                (43, 0, ue_paging_id),
                (44, 1, &[0x00]),
                (109, 1, cn_domain),
            ],
        );
        let (packets, timestamp) = fixtures();
        let key = PseudonymKey::from_bytes([0x11; 32]);
        let input = synthetic_input(&bytes, &packets, &timestamp, &key, "MME", "eNB");
        let out = S1apDecoder.decode(&input);
        assert_eq!(out.events.len(), 1);
        let event = &out.events[0];
        assert_eq!(event.message_name, "Paging");
        assert_eq!(event.direction, Direction::CoreToRan);
        // 0.8.0 (lot 3c-2) — MIGRÉ (déclaré) : `0x12…` est le choix s-TMSI.
        let paging_id = event
            .session_identifiers
            .iter()
            .find(|v| v.name == "s_tmsi_pseudonym")
            .expect("s_tmsi_pseudonym identifier");
        assert!(paging_id.pseudonymized);
        // Le choix iMSI (bit 0x40) est un IMSI de 5 octets TBCD : abonné, domaine commun.
        let imsi = [0x00u8, 0x10, 0x00, 0x00, 0x21];
        let mut choice = vec![0x40 | (((imsi.len() - 3) as u8) << 3)];
        choice.extend_from_slice(&imsi);
        assert_eq!(paging_imsi(&choice), Some(&imsi[..]));
        assert_eq!(paging_imsi(ue_paging_id), None);
    }

    #[test]
    fn rejects_truncated_envelope_and_bad_extension() {
        assert!(parse(&[0x00, 0x01, 0x00]).is_err());
        let mut b = pdu(0, 17, &[]);
        b[0] = 0x80;
        assert!(parse(&b).is_err());
    }

    #[test]
    fn rejects_truncated_ie_container() {
        // Truncate the open-type length so the IE claims more bytes than exist.
        let mut b = pdu(0, 10, &[(43, 0, &[0x12, 0x34, 0x56])]);
        let last = b.last_mut().expect("non-empty");
        *last = 0; // drop trailing byte of the UEPagingID value
        b.pop();
        assert!(parse(&b).is_err());
    }

    #[test]
    fn unknown_ie_is_preserved_by_sha256_and_length() {
        let bytes = pdu(0, 17, &[(65000, 1, &[0xaa, 0xbb, 0xcc])]);
        let (packets, timestamp) = fixtures();
        let key = PseudonymKey::from_bytes([0x11; 32]);
        let input = synthetic_input(&bytes, &packets, &timestamp, &key, "eNB", "MME");
        let out = S1apDecoder.decode(&input);
        let event = &out.events[0];
        assert_eq!(event.information_elements.len(), 1);
        let ie = &event.information_elements[0];
        assert_eq!(ie.name, "Unknown IE");
        assert_eq!(ie.length, 3);
        assert!(ie.raw_sha256.is_some());
        assert!(out.errors.iter().any(|e| e.contains("65000")));
    }

    #[test]
    fn manifest_declares_s1ap_and_is_valid_plugin() {
        let m = S1apDecoder.manifest();
        assert_eq!(m.protocol, Protocol::S1ap);
        assert_eq!(m.decoder_name, "decoder-s1ap");
        plugin_runtime::validate_manifest(&m).expect("valid manifest");
    }

    #[test]
    fn initial_context_setup_request_omits_security_key_payload_entirely() {
        // 2.7.11: SecurityKey (S1AP IE 73) carries KeNB*/NH/NCC. The
        // normalised event must keep the IE's length but surface no bytes,
        // no hash and no sibling identifier. Synthetic 32-byte value stands
        // in for KeNB* — the raw bytes are a pattern 0x4B, 0x65...; the
        // test proves they do not reach the exported event.
        let mme_ue = &[0x00, 0x01];
        let security_key = [0x4b, 0x65, 0x4e, 0x42, 0x2a, 0x53, 0x59, 0x4e, 0x54, 0x48, 0x45,
            0x54, 0x49, 0x43, 0x4b, 0x65, 0x59, 0x4d, 0x41, 0x54, 0x45, 0x52, 0x49, 0x41, 0x4c,
            0x33, 0x32, 0x62, 0x79, 0x74, 0x65, 0x73];
        let bytes = pdu(0, 9, &[(0, 0, mme_ue), (73, 0, &security_key)]);
        let (packets, timestamp) = fixtures();
        let key = PseudonymKey::from_bytes([0x11; 32]);
        let input = synthetic_input(&bytes, &packets, &timestamp, &key, "MME", "eNB");
        let out = S1apDecoder.decode(&input);
        assert_eq!(out.events.len(), 1);
        let event = &out.events[0];
        assert_eq!(event.message_name, "InitialContextSetupRequest");
        assert!(event
            .information_elements
            .iter()
            .all(|ie| ie.id != Some(73) && ie.id != Some(26)));
        // No session identifier carries the key or its hash.
        for sid in &event.session_identifiers {
            assert!(
                !sid.name.contains("security_key") && !sid.value.contains("security_key"),
                "session identifier leaks security_key: {sid:?}"
            );
            assert!(
                !sid.value.contains("4b654e42"),
                "session identifier leaks raw key bytes: {sid:?}"
            );
        }
        // Serialised event contains no fragment of the raw key bytes and
        // no digest of them.
        let serialised = event.to_json();
        assert!(!serialised.contains("4b654e42"));
        assert!(!serialised.contains("security_key_sha256"));
        // The hex representation of the raw key must not appear anywhere.
        let hex = security_key
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert!(!serialised.contains(&hex));
        let sha256 = {
            let mut h = event_schema::Sha256Hasher::new();
            h.update(&security_key);
            h.finish_hex()
        };
        assert!(
            !serialised.contains(&sha256),
            "serialised event contains the sha256 of the raw SecurityKey"
        );
    }
}

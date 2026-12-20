//! X2b-2c (ordre #10 7324806286, C3) — paquets gardés d'une époque N3 en ligne
//! et leur fichier pcapng.
//!
//! * Le numéro d'un paquet est son ordre d'arrivée dans l'époque : un seul
//!   compteur, gardé ou non, quelle que soit l'interface.
//! * Le fichier porte ce numéro dans l'option `epb_packetid` de chaque bloc :
//!   l'index est dans le fichier. Les blocs sont dans l'ordre des numéros.
//! * Paquets tronqués à 128 octets, plafonnés par époque, refus comptés.
//! * Fichier 0600, complet avant de prendre son nom, jamais remplacé.
//!
//! Rien n'appelle encore ce module.

use crate::packet_source::SourcePacket;
use capture_pcap::{CapturePacket, PacketMetadata};
use event_schema::ExactTimestamp;
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// P16 (ordre #10 7325316740) — commentaire du SHB : ce préfixe, puis le
/// `capture_id` de l'époque. Il lie le fichier à son époque.
pub const EPOCH_COMMENT_PREFIX: &str = "oiran-n3-epoch=";
/// Taille et blocs d'un fichier d'époque, que l'API refuse de dépasser.
pub const MAX_EPOCH_FILE_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_EPOCH_FILE_BLOCKS: usize = 131_072;

/// Taille du plus grand fichier de `packets` paquets : SHB (identité de 83
/// octets au plus), IDB, EPB, à 8 octets près.
pub fn max_epoch_file_bytes(interfaces: usize, packets: usize) -> u64 {
    let (interfaces, packets) = (interfaces as u64, packets as u64);
    144 + interfaces * 32 + packets * (48 + KEPT_PACKET_BYTES as u64)
}

/// Octets gardés par paquet (arbitrage des époques, chantier X).
pub const KEPT_PACKET_BYTES: usize = 128;
const NANOS: i128 = 1_000_000_000;

struct KeptPacket {
    interface_id: u32,
    timestamp_ns: u64,
    original_length: u32,
    bytes: Vec<u8>,
    /// Nombre de gardes demandées et non rendues.
    holders: u32,
}

/// Paquets gardés d'une époque.
pub struct EpochPackets {
    capture_id: String,
    /// Type de lien de chaque interface, dans l'ordre de leurs numéros.
    link_types: Vec<u16>,
    max_packets: usize,
    arrivals: u64,
    kept: BTreeMap<u64, KeptPacket>,
    refused: u64,
    last_refused: u64,
    unavailable: u64,
}

impl EpochPackets {
    pub fn new(capture_id: &str, link_types: Vec<u16>, max_packets: usize) -> Self {
        Self {
            capture_id: capture_id.into(),
            link_types,
            max_packets,
            arrivals: 0,
            kept: BTreeMap::new(),
            refused: 0,
            last_refused: 0,
            unavailable: 0,
        }
    }

    /// Un paquet entre dans l'époque : rend son numéro, à partir de 1.
    pub fn arrive(&mut self) -> u64 {
        self.arrivals += 1;
        self.arrivals
    }

    pub fn arrivals(&self) -> u64 {
        self.arrivals
    }

    /// Paquets qu'une garde a refusés (plafond, interface ou horodatage hors
    /// du format), chacun compté une fois.
    pub fn refused(&self) -> u64 {
        self.refused
    }

    /// Gardes demandées pour un paquet déjà passé et non gardé.
    pub fn unavailable(&self) -> u64 {
        self.unavailable
    }

    pub fn len(&self) -> usize {
        self.kept.len()
    }

    pub fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }

    /// Le paquet `number` est gardé.
    pub fn contains(&self, number: u64) -> bool {
        self.kept.contains_key(&number)
    }

    /// Garde le paquet `number`, une fois de plus s'il l'est déjà, et rend ce
    /// numéro. Un paquet n'est gardé qu'à son arrivée : après, ses octets sont
    /// perdus et la demande est comptée. `None` si la garde est refusée.
    pub fn keep(
        &mut self,
        number: u64,
        packet: &SourcePacket<'_>,
        interface_id: u32,
    ) -> Option<u64> {
        if let Some(kept) = self.kept.get_mut(&number) {
            kept.holders += 1;
            return Some(number);
        }
        if number != self.arrivals {
            self.unavailable += 1;
            return None;
        }
        let known = usize::try_from(interface_id).is_ok_and(|id| id < self.link_types.len());
        let timestamp_ns = u64::try_from(packet.timestamp_ns).ok();
        match timestamp_ns {
            Some(timestamp_ns) if known && number > 0 && self.kept.len() < self.max_packets => {
                let length = packet.bytes.len().min(KEPT_PACKET_BYTES);
                let kept = KeptPacket {
                    interface_id,
                    timestamp_ns,
                    original_length: packet.original_length,
                    bytes: packet.bytes[..length].to_vec(),
                    holders: 1,
                };
                self.kept.insert(number, kept);
                Some(number)
            }
            _ => {
                if self.last_refused != number {
                    self.last_refused = number;
                    self.refused += 1;
                }
                None
            }
        }
    }

    /// Rend une garde ; le paquet part avec la dernière.
    pub fn release(&mut self, number: u64) {
        if let Some(kept) = self.kept.get_mut(&number) {
            kept.holders -= 1;
            if kept.holders == 0 {
                self.kept.remove(&number);
            }
        }
    }

    /// Dernier paquet d'un flux : garde le paquet `number` à la place de
    /// `previous`. Au plafond, la place de `previous` sert si rien d'autre ne
    /// le tient ; sinon le flux n'a plus de dernier paquet gardé.
    pub fn keep_instead(
        &mut self,
        previous: Option<u64>,
        number: u64,
        packet: &SourcePacket<'_>,
        interface_id: u32,
    ) -> Option<u64> {
        if let Some(previous) = previous {
            self.release(previous);
        }
        self.keep(number, packet, interface_id)
    }

    pub fn capture_id(&self) -> &str {
        &self.capture_id
    }

    /// Le fichier pcapng : une section, une interface par type de lien
    /// (horodatage en nanosecondes), puis les paquets dans l'ordre des numéros.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut section = Vec::new();
        section.extend_from_slice(&0x1a2b_3c4d_u32.to_le_bytes());
        section.extend_from_slice(&1_u16.to_le_bytes());
        section.extend_from_slice(&0_u16.to_le_bytes());
        section.extend_from_slice(&(-1_i64).to_le_bytes());
        // opt_comment, puis opt_endofopt.
        let comment = format!("{EPOCH_COMMENT_PREFIX}{}", self.capture_id);
        push_option(&mut section, 1, comment.as_bytes());
        push_option(&mut section, 0, &[]);
        push_block(&mut out, 0x0a0d_0d0a, &section);
        for link_type in &self.link_types {
            let mut interface = Vec::new();
            interface.extend_from_slice(&link_type.to_le_bytes());
            interface.extend_from_slice(&0_u16.to_le_bytes());
            interface.extend_from_slice(&(KEPT_PACKET_BYTES as u32).to_le_bytes());
            // if_tsresol = 9, puis opt_endofopt.
            push_option(&mut interface, 9, &[9]);
            push_option(&mut interface, 0, &[]);
            push_block(&mut out, 1, &interface);
        }
        for (number, kept) in &self.kept {
            let mut packet = Vec::new();
            let stamp = kept.timestamp_ns;
            packet.extend_from_slice(&kept.interface_id.to_le_bytes());
            packet.extend_from_slice(&((stamp >> 32) as u32).to_le_bytes());
            packet.extend_from_slice(&(stamp as u32).to_le_bytes());
            packet.extend_from_slice(&(kept.bytes.len() as u32).to_le_bytes());
            packet.extend_from_slice(&kept.original_length.to_le_bytes());
            packet.extend_from_slice(&kept.bytes);
            pad(&mut packet);
            // epb_packetid = 5, puis opt_endofopt.
            push_option(&mut packet, 5, &number.to_le_bytes());
            push_option(&mut packet, 0, &[]);
            push_block(&mut out, 6, &packet);
        }
        out
    }

    /// Écrit le fichier sous `path` (`write_new`).
    pub fn write(&self, path: &Path) -> std::io::Result<()> {
        write_new(path, &self.encode())
    }
}

/// Écrit `bytes` sous `path`, en 0600 : complet et synchronisé sous un nom
/// provisoire, puis lié à son nom. Échoue si `path` existe déjà. Un reste
/// provisoire d'un arrêt brutal est remplacé (un seul écrivain).
pub(crate) fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let invalid = || std::io::Error::from(std::io::ErrorKind::InvalidInput);
    let directory = path.parent().ok_or_else(invalid)?;
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().ok_or_else(invalid)?);
    name.push(".tmp");
    let temporary = directory.join(name);
    match std::fs::remove_file(&temporary) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    let written = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        // Un lien, pas un renommage : il n'écrase jamais.
        .and_then(|()| std::fs::hard_link(&temporary, path));
    let removed = std::fs::remove_file(&temporary);
    written.and(removed)?;
    std::fs::File::open(directory)?.sync_all()
}

/// P1 (ordre #10 7325316740) — retire de `directory` les restes provisoires
/// qu'un arrêt brutal a laissés, et rend leur nombre. À appeler avant la
/// première écriture : un seul écrivain. Seuls des fichiers ordinaires dont le
/// nom est celui que `write` donne au provisoire d'une époque sont retirés.
pub fn remove_stale_temporaries(directory: &Path) -> std::io::Result<usize> {
    let mut removed = 0;
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let epoch = name
            .to_str()
            .and_then(|name| name.strip_prefix('.'))
            .and_then(|name| {
                let pcap = name.strip_suffix(".pcapng.tmp");
                pcap.or_else(|| name.strip_suffix(".events.jsonl.tmp"))
            })
            .map(|name| name.replace('_', ":"));
        let is_epoch = epoch.is_some_and(|id| event_schema::valid_inline_n3_capture_id(&id));
        if is_epoch && entry.file_type()?.is_file() {
            std::fs::remove_file(entry.path())?;
            removed += 1;
        }
    }
    Ok(removed)
}

fn pad(out: &mut Vec<u8>) {
    out.resize(out.len().next_multiple_of(4), 0);
}

fn push_option(out: &mut Vec<u8>, code: u16, value: &[u8]) {
    out.extend_from_slice(&code.to_le_bytes());
    out.extend_from_slice(&(value.len() as u16).to_le_bytes());
    out.extend_from_slice(value);
    pad(out);
}

fn push_block(out: &mut Vec<u8>, kind: u32, body: &[u8]) {
    let total = (body.len() + 12) as u32;
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&total.to_le_bytes());
}

/// Paquet à décoder : octets entiers de la source, numéro d'arrivée, et
/// `byte_offset` fixé à 0 (aucune position dans un fichier). `None` si
/// l'horodatage ne s'écrit pas.
pub fn epoch_capture_packet(
    capture_id: &str,
    source_file: &str,
    number: u64,
    packet: &SourcePacket<'_>,
    interface_id: u32,
    link_type: u32,
) -> Option<CapturePacket> {
    let raw_ticks = u64::try_from(packet.timestamp_ns).ok()?;
    Some(CapturePacket {
        metadata: PacketMetadata {
            capture_id: capture_id.into(),
            source_file: source_file.into(),
            packet_number: number,
            byte_offset: 0,
            timestamp: ExactTimestamp {
                seconds: i64::try_from(packet.timestamp_ns / NANOS).ok()?,
                nanoseconds: u32::try_from(packet.timestamp_ns % NANOS).ok()?,
                raw_ticks,
                resolution_base: 10,
                resolution_exponent: 9,
            },
            captured_length: packet.captured_length,
            original_length: packet.original_length,
            interface_id,
            link_type,
            sll2: None,
            truncated: packet.captured_length < packet.original_length,
        },
        data: packet.bytes.to_vec(),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use capture_pcap::{read_capture_bytes, CaptureFormat};
    use std::os::unix::fs::PermissionsExt;

    const EPOCH_ID: &str = "n3:oiran-vprobe-n3-01:20261201T163500Z";
    const STAMP_NS: i128 = 1_796_142_900_123_456_789;

    fn source(bytes: &[u8], timestamp_ns: i128) -> SourcePacket<'_> {
        SourcePacket {
            timestamp_ns,
            captured_length: bytes.len() as u32,
            original_length: bytes.len() as u32,
            bytes,
        }
    }

    /// Les numéros écrits dans les options `epb_packetid`, dans l'ordre.
    pub(crate) fn packet_ids(file: &[u8]) -> Vec<u64> {
        let word = |at: usize| u32::from_le_bytes(file[at..at + 4].try_into().unwrap());
        let mut ids = Vec::new();
        let mut at = 0;
        while at < file.len() {
            let total = word(at + 4) as usize;
            assert_eq!(word(at + total - 4) as usize, total);
            if word(at) == 6 {
                let option = at + 28 + (word(at + 20) as usize).next_multiple_of(4);
                assert_eq!(file[option..option + 4], [5, 0, 8, 0]);
                let raw = file[option + 4..option + 12].try_into().unwrap();
                ids.push(u64::from_le_bytes(raw));
            }
            at += total;
        }
        ids
    }

    #[test]
    fn the_file_carries_the_arrival_numbers_x2b2c() {
        let mut epoch = EpochPackets::new(EPOCH_ID, vec![1, 276], 8);
        let long = [7_u8; 300];
        // Cinq arrivées, trois gardées ; la deuxième gardée remonte le temps.
        epoch.arrive();
        epoch.arrive();
        assert_eq!(epoch.keep(2, &source(&long, STAMP_NS), 1), Some(2));
        epoch.arrive();
        assert_eq!(epoch.keep(3, &source(b"abc", STAMP_NS - 5), 0), Some(3));
        epoch.arrive();
        epoch.arrive();
        assert_eq!(epoch.keep(5, &source(b"abcd", STAMP_NS + 5), 1), Some(5));
        assert_eq!((epoch.arrivals(), epoch.len(), epoch.refused()), (5, 3, 0));
        let file = epoch.encode();
        assert_eq!(packet_ids(&file), vec![2, 3, 5]);
        let read = read_capture_bytes(&file, "epoch.pcapng", EPOCH_ID).unwrap();
        assert_eq!(read.format, CaptureFormat::PcapNg);
        assert!(read.warnings.is_empty());
        let seen = read
            .packets
            .iter()
            .map(|packet| {
                (
                    packet.metadata.interface_id,
                    packet.metadata.link_type,
                    packet.metadata.timestamp.unix_nanoseconds().unwrap(),
                    packet.metadata.original_length,
                    packet.data.clone(),
                )
            })
            .collect::<Vec<_>>();
        let wanted = vec![
            (1, 276, STAMP_NS, 300, long[..KEPT_PACKET_BYTES].to_vec()),
            (0, 1, STAMP_NS - 5, 3, b"abc".to_vec()),
            (1, 276, STAMP_NS + 5, 4, b"abcd".to_vec()),
        ];
        assert_eq!(seen, wanted);
    }

    /// X2b-4b (P16) — une option `opt_comment`, puis `opt_endofopt`, rien
    /// d'autre ; le reste du fichier se relit comme avant.
    #[test]
    fn the_file_names_its_epoch_x2b4b() {
        let mut epoch = EpochPackets::new(EPOCH_ID, vec![1], 8);
        epoch.arrive();
        epoch.keep(1, &source(b"abc", STAMP_NS), 0);
        let file = epoch.encode();
        let text = format!("{EPOCH_COMMENT_PREFIX}{EPOCH_ID}");
        let mut wanted = vec![1, 0, text.len() as u8, 0];
        wanted.extend_from_slice(text.as_bytes());
        wanted.resize(wanted.len().next_multiple_of(4), 0);
        wanted.extend_from_slice(&[0; 4]);
        let total = u32::from_le_bytes(file[4..8].try_into().unwrap()) as usize;
        assert_eq!(file[24..total - 4], wanted);
        let read = read_capture_bytes(&file, "epoch.pcapng", EPOCH_ID).unwrap();
        assert_eq!((read.packets.len(), read.warnings.len()), (1, 0));
        assert_eq!(packet_ids(&file), vec![1]);
    }

    #[test]
    fn kept_packets_are_capped_and_refusals_counted_once_x2b2c() {
        let mut epoch = EpochPackets::new(EPOCH_ID, vec![1], 2);
        let packet = source(b"abc", STAMP_NS);
        for number in 1..=2 {
            epoch.arrive();
            assert_eq!(epoch.keep(number, &packet, 0), Some(number));
        }
        epoch.arrive();
        // Deux événements citent le même paquet refusé.
        assert_eq!(epoch.keep(3, &packet, 0), None);
        assert_eq!(epoch.keep(3, &packet, 0), None);
        assert_eq!((epoch.len(), epoch.refused()), (2, 1));
        // Interface inconnue, horodatage hors du format : refusés aussi.
        epoch.release(1);
        epoch.arrive();
        assert_eq!(epoch.keep(4, &packet, 1), None);
        epoch.arrive();
        assert_eq!(epoch.keep(5, &source(b"abc", -1), 0), None);
        assert_eq!((epoch.len(), epoch.refused()), (1, 3));
        // Les refus ne décalent aucun numéro.
        epoch.arrive();
        assert_eq!(epoch.keep(6, &packet, 0), Some(6));
    }

    /// CLAUDE1 7324989805, Q1 et Q2 — les octets d'un paquet ne partent jamais
    /// sous le numéro d'un autre.
    #[test]
    fn a_packet_is_kept_only_at_its_arrival_x2b2c() {
        let mut epoch = EpochPackets::new(EPOCH_ID, vec![1], 8);
        let packet = source(b"abc", STAMP_NS);
        epoch.arrive();
        epoch.arrive();
        // Le premier est passé sans être gardé, le troisième n'est pas arrivé.
        assert_eq!(epoch.keep(1, &packet, 0), None);
        assert_eq!(epoch.keep(3, &packet, 0), None);
        assert_eq!((epoch.len(), epoch.unavailable()), (0, 2));
        assert_eq!(epoch.keep(2, &packet, 0), Some(2));
        epoch.arrive();
        // Déjà gardé : un événement peut encore le citer.
        assert_eq!(epoch.keep(2, &packet, 0), Some(2));
        epoch.release(2);
        assert_eq!((epoch.len(), epoch.unavailable()), (1, 2));
        assert_eq!(epoch.refused(), 0);
    }

    #[test]
    fn the_last_packet_of_a_flow_replaces_the_previous_one_x2b2c() {
        let mut epoch = EpochPackets::new(EPOCH_ID, vec![1], 2);
        let packet = source(b"abc", STAMP_NS);
        epoch.arrive();
        // Premier paquet du flux, et dernier vu : gardé deux fois.
        let first = epoch.keep(1, &packet, 0);
        let mut last = epoch.keep_instead(None, 1, &packet, 0);
        assert_eq!((first, last, epoch.len()), (Some(1), Some(1), 1));
        for number in 2..=9 {
            epoch.arrive();
            last = epoch.keep_instead(last, number, &packet, 0);
            assert_eq!(last, Some(number));
        }
        assert_eq!(packet_ids(&epoch.encode()), vec![1, 9]);
        assert_eq!(epoch.refused(), 0);
    }

    #[test]
    fn the_file_is_private_complete_and_never_replaced_x2b2c() {
        let directory = std::env::temp_dir().join(format!("oiran-x2b2c-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("epoch.pcapng");
        let temporary = directory.join(".epoch.pcapng.tmp");
        // Reste d'un arrêt brutal, plus long que le fichier et lisible.
        std::fs::write(&temporary, [0_u8; 4_096]).unwrap();
        let mut epoch = EpochPackets::new(EPOCH_ID, vec![1], 2);
        epoch.arrive();
        epoch.keep(1, &source(b"abc", STAMP_NS), 0);
        let first = epoch.write(&path).map_err(|error| error.kind());
        assert_eq!(first, Ok(()));
        let mode = std::fs::metadata(&path).map(|file| file.permissions().mode() & 0o777);
        assert_eq!(mode.ok(), Some(0o600));
        let written = std::fs::read(&path).unwrap();
        assert_eq!(packet_ids(&written), vec![1]);
        epoch.arrive();
        epoch.keep(2, &source(b"abcd", STAMP_NS), 0);
        let again = epoch.write(&path).map_err(|error| error.kind());
        assert_eq!(again, Err(std::io::ErrorKind::AlreadyExists));
        assert_eq!(std::fs::read(&path).unwrap(), written);
        assert!(!temporary.exists());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// P1 — les restes d'époques partent, rien d'autre.
    #[test]
    fn only_epoch_temporaries_are_removed_x2b4d() {
        let name = format!("oiran-x2b4d-{}", std::process::id());
        let directory = std::env::temp_dir().join(name);
        std::fs::create_dir(&directory).unwrap();
        let epoch = EPOCH_ID.replace(':', "_");
        let stale = format!(".{epoch}.pcapng.tmp");
        let stale_events = format!(".{epoch}.events.jsonl.tmp");
        let kept = [
            format!("{epoch}.pcapng"),
            format!("{epoch}.pcapng.tmp"),
            ".other.pcapng.tmp".to_string(),
            format!(".{epoch}.pcapng.tmp.old"),
            format!(".{epoch}x.pcapng.tmp"),
        ];
        for name in kept.iter().chain([&stale, &stale_events]) {
            std::fs::write(directory.join(name), b"x").unwrap();
        }
        // Un lien et un répertoire qui portent un tel nom restent aussi.
        let link = format!(".{}.pcapng.tmp", epoch.replace("1635", "1636"));
        let target = directory.join(&kept[0]);
        std::os::unix::fs::symlink(target, directory.join(&link)).unwrap();
        let folder = format!(".{}.pcapng.tmp", epoch.replace("1635", "1637"));
        std::fs::create_dir(directory.join(&folder)).unwrap();
        let removed = remove_stale_temporaries(&directory).map_err(|error| error.kind());
        assert_eq!(removed, Ok(2));
        assert!(!directory.join(&stale).exists());
        assert!(!directory.join(&stale_events).exists());
        for name in kept.iter().chain([&link, &folder]) {
            assert!(directory.join(name).symlink_metadata().is_ok(), "{name}");
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_decoded_packet_has_its_number_and_no_file_position_x2b2c() {
        let bytes = [7_u8; 300];
        let mut packet = source(&bytes, STAMP_NS);
        let build = |packet: &SourcePacket<'_>| {
            epoch_capture_packet(EPOCH_ID, "epoch.pcapng", 42, packet, 1, 276)
        };
        let whole = build(&packet);
        assert!(whole.is_some());
        let whole = whole.unwrap();
        let metadata = &whole.metadata;
        assert_eq!((metadata.packet_number, metadata.byte_offset), (42, 0));
        assert_eq!(metadata.timestamp.unix_nanoseconds(), Some(STAMP_NS));
        assert!(!metadata.truncated);
        // Le décodeur reçoit tout : 128 octets ne valent que pour le fichier.
        assert_eq!(whole.data, bytes);
        packet.original_length = 301;
        assert!(build(&packet).is_some_and(|packet| packet.metadata.truncated));
        packet.timestamp_ns = -1;
        assert!(build(&packet).is_none());
    }

    /// L'identité d'époque a la forme que le schéma des événements admet.
    #[test]
    fn epoch_identities_are_valid_inline_capture_ids_x2b2c() {
        for start in [0, 951_782_400, 1_796_142_900] {
            let id = crate::n3_epoch::n3_epoch_capture_id("oiran-vprobe-n3-01", start);
            assert!(id.is_some_and(|id| event_schema::valid_inline_n3_capture_id(&id)));
        }
    }
}

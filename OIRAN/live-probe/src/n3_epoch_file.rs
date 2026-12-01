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

// Preuve : corps vides, interface complète.
#![allow(dead_code, unused_imports)]

use crate::packet_source::SourcePacket;
use capture_pcap::{CapturePacket, PacketMetadata};
use event_schema::ExactTimestamp;
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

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
    /// Type de lien de chaque interface, dans l'ordre de leurs numéros.
    link_types: Vec<u16>,
    max_packets: usize,
    arrivals: u64,
    kept: BTreeMap<u64, KeptPacket>,
    refused: u64,
    last_refused: u64,
}

impl EpochPackets {
    pub fn new(link_types: Vec<u16>, max_packets: usize) -> Self {
        Self {
            link_types,
            max_packets,
            arrivals: 0,
            kept: BTreeMap::new(),
            refused: 0,
            last_refused: 0,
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

    pub fn len(&self) -> usize {
        self.kept.len()
    }

    pub fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }

    pub fn keep(&mut self, _packet: &SourcePacket<'_>, _interface_id: u32) -> Option<u64> {
        None
    }

    pub fn release(&mut self, _number: u64) {}

    pub fn keep_instead(
        &mut self,
        _previous: Option<u64>,
        packet: &SourcePacket<'_>,
        interface_id: u32,
    ) -> Option<u64> {
        self.keep(packet, interface_id)
    }

    pub fn encode(&self) -> Vec<u8> {
        Vec::new()
    }

    pub fn write(&self, _path: &Path) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn epoch_capture_packet(
    _capture_id: &str,
    _source_file: &str,
    _number: u64,
    _packet: &SourcePacket<'_>,
    _interface_id: u32,
    _link_type: u32,
) -> Option<CapturePacket> {
    None
}

#[cfg(test)]
mod tests {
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
    fn packet_ids(file: &[u8]) -> Vec<u64> {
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
        let mut epoch = EpochPackets::new(vec![1, 276], 8);
        let long = [7_u8; 300];
        // Cinq arrivées, trois gardées ; la deuxième gardée remonte le temps.
        epoch.arrive();
        epoch.arrive();
        assert_eq!(epoch.keep(&source(&long, STAMP_NS), 1), Some(2));
        epoch.arrive();
        assert_eq!(epoch.keep(&source(b"abc", STAMP_NS - 5), 0), Some(3));
        epoch.arrive();
        epoch.arrive();
        assert_eq!(epoch.keep(&source(b"abcd", STAMP_NS + 5), 1), Some(5));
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

    #[test]
    fn kept_packets_are_capped_and_refusals_counted_once_x2b2c() {
        let mut epoch = EpochPackets::new(vec![1], 2);
        let packet = source(b"abc", STAMP_NS);
        for number in 1..=2 {
            epoch.arrive();
            assert_eq!(epoch.keep(&packet, 0), Some(number));
        }
        epoch.arrive();
        // Deux événements citent le même paquet refusé.
        assert_eq!(epoch.keep(&packet, 0), None);
        assert_eq!(epoch.keep(&packet, 0), None);
        assert_eq!((epoch.len(), epoch.refused()), (2, 1));
        // Interface inconnue, horodatage hors du format : refusés aussi.
        epoch.release(1);
        epoch.arrive();
        assert_eq!(epoch.keep(&packet, 1), None);
        epoch.arrive();
        assert_eq!(epoch.keep(&source(b"abc", -1), 0), None);
        assert_eq!((epoch.len(), epoch.refused()), (1, 3));
        // Les refus ne décalent aucun numéro.
        epoch.arrive();
        assert_eq!(epoch.keep(&packet, 0), Some(6));
    }

    #[test]
    fn the_last_packet_of_a_flow_replaces_the_previous_one_x2b2c() {
        let mut epoch = EpochPackets::new(vec![1], 2);
        let packet = source(b"abc", STAMP_NS);
        epoch.arrive();
        // Premier paquet du flux, et dernier vu : gardé deux fois.
        let first = epoch.keep(&packet, 0);
        let mut last = epoch.keep_instead(None, &packet, 0);
        assert_eq!((first, last, epoch.len()), (Some(1), Some(1), 1));
        for number in 2..=9 {
            epoch.arrive();
            last = epoch.keep_instead(last, &packet, 0);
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
        let mut epoch = EpochPackets::new(vec![1], 2);
        epoch.arrive();
        epoch.keep(&source(b"abc", STAMP_NS), 0);
        epoch.write(&path).unwrap();
        let mode = std::fs::metadata(&path).map(|file| file.permissions().mode() & 0o777);
        assert_eq!(mode.ok(), Some(0o600));
        let written = std::fs::read(&path).unwrap();
        assert_eq!(packet_ids(&written), vec![1]);
        epoch.arrive();
        epoch.keep(&source(b"abcd", STAMP_NS), 0);
        let again = epoch.write(&path).map_err(|error| error.kind());
        assert_eq!(again, Err(std::io::ErrorKind::AlreadyExists));
        assert_eq!(std::fs::read(&path).unwrap(), written);
        assert!(!temporary.exists());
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

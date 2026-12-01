//! X3 (chantier X, ordre #10 7316872544 §3) — sources de paquets bruts pour
//! la voie N3 en ligne, sans pcap intermédiaire.
//!
//! * `PacketSource` : contrat commun, des lots de paquets horodatés remis à
//!   un puits, avec des compteurs de réception et de perte.
//! * `parse_tpacket_v3_block` et `TpacketRing` : lecture d'un anneau
//!   AF_PACKET TPACKET_V3, testées en mémoire sur des blocs synthétiques ;
//!   `LiveInterfaceSource` (capture_source.rs) les applique à l'anneau
//!   projeté par `mmap`.
//! * `PcapReplaySource` : rejeu d'un fichier de capture par le même
//!   contrat, pour les tests et les bancs.
//!
//! Aucun branchement ici : X5 relie ces sources à l'agrégation N3.

use std::{
    marker::PhantomData,
    path::Path,
    sync::atomic::{fence, Ordering},
    time::Duration,
};

/// Un paquet remis par une source : horodatage de capture, longueurs et
/// octets capturés (empruntés le temps de l'appel du puits).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourcePacket<'a> {
    pub timestamp_ns: i128,
    pub captured_length: u32,
    pub original_length: u32,
    pub bytes: &'a [u8],
}

/// Résultat d'un appel à `PacketSource::poll`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PollOutcome {
    /// Des paquets ont été remis au puits.
    Packets(usize),
    /// Rien de prêt : tout ce que la source tenait au moment du retour a été
    /// lu (X3d), au bloc en cours de remplissage près, que le noyau rend après
    /// `retire_blk_tov` (10 ms par défaut). Un appel interrompu qui n'a pas lu
    /// la source ne rend pas `Idle`.
    Idle,
    /// La source est épuisée (rejeu seulement).
    Ended,
}

/// Compteurs cumulés d'une source.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SourceCounters {
    pub packets: u64,
    pub bytes: u64,
    /// Pertes signalées par le noyau (`tp_drops`).
    pub kernel_drops: u64,
    /// Gels de file signalés par le noyau (`tp_freeze_q_cnt`).
    pub kernel_freezes: u64,
    /// Blocs de l'anneau refusés comme malformés (rendus au noyau).
    pub malformed_blocks: u64,
    /// X3b — paquets d'un bloc non remis après une erreur du puits (le bloc
    /// est rendu au noyau sans être relu).
    pub sink_aborted_packets: u64,
}

/// Puits de paquets : une erreur arrête la remise et remonte de `poll`.
pub type PacketSink<'s> = dyn FnMut(SourcePacket<'_>) -> Result<(), String> + 's;

/// Source de paquets bruts.
pub trait PacketSource {
    /// Remet au puits les paquets prêts, en attendant au plus `timeout`.
    /// Une erreur ne veut pas dire que rien n'a été remis : des paquets ont
    /// pu être acceptés dans le même appel, seuls les compteurs le disent.
    fn poll(&mut self, timeout: Duration, sink: &mut PacketSink<'_>)
        -> Result<PollOutcome, String>;
    /// Compteurs cumulés depuis l'ouverture.
    fn counters(&mut self) -> SourceCounters;
}

/// `TP_STATUS_KERNEL` : le bloc appartient au noyau.
pub const TP_STATUS_KERNEL: u32 = 0;
/// `TP_STATUS_USER` : le bloc est rempli et rendu à l'espace utilisateur.
pub const TP_STATUS_USER: u32 = 1;
/// `struct tpacket_block_desc` (version, offset_to_priv, `tpacket_hdr_v1`).
pub const TPACKET_V3_BLOCK_HEADER_BYTES: usize = 48;
/// `struct tpacket3_hdr`.
pub const TPACKET_V3_PACKET_HEADER_BYTES: usize = 48;
const BLOCK_STATUS_OFFSET: usize = 8;

/// Échec de lecture d'un bloc.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BlockError {
    /// Le bloc ne respecte pas la disposition TPACKET_V3 ; aucun octet hors
    /// du bloc n'a été lu.
    Malformed(&'static str),
    /// Le puits a refusé un paquet.
    Sink(String),
}

fn word(bytes: &[u8], at: usize) -> Result<u32, BlockError> {
    at.checked_add(4)
        .and_then(|end| bytes.get(at..end))
        .map(|raw| u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]))
        .ok_or(BlockError::Malformed("TPACKET_V3_BLOCK_TRUNCATED"))
}

fn half_word(bytes: &[u8], at: usize) -> Result<u16, BlockError> {
    at.checked_add(2)
        .and_then(|end| bytes.get(at..end))
        .map(|raw| u16::from_ne_bytes([raw[0], raw[1]]))
        .ok_or(BlockError::Malformed("TPACKET_V3_BLOCK_TRUNCATED"))
}

/// Lit les paquets d'un bloc TPACKET_V3 dans l'ordre et les remet au puits.
/// Toutes les positions sont bornées par `blk_len` : un bloc malformé est
/// refusé sans lecture hors du bloc. Rend le nombre de paquets remis.
pub fn parse_tpacket_v3_block(
    block: &[u8],
    sink: &mut PacketSink<'_>,
) -> Result<usize, BlockError> {
    let num_pkts = word(block, 12)? as usize;
    let first = word(block, 16)? as usize;
    let blk_len = word(block, 20)? as usize;
    if blk_len < TPACKET_V3_BLOCK_HEADER_BYTES || blk_len > block.len() {
        return Err(BlockError::Malformed("TPACKET_V3_BLOCK_LENGTH"));
    }
    let block = &block[..blk_len];
    if num_pkts > blk_len / TPACKET_V3_PACKET_HEADER_BYTES {
        return Err(BlockError::Malformed("TPACKET_V3_PACKET_COUNT"));
    }
    let mut offset = first;
    for index in 0..num_pkts {
        let header_end = offset
            .checked_add(TPACKET_V3_PACKET_HEADER_BYTES)
            .filter(|end| offset >= TPACKET_V3_BLOCK_HEADER_BYTES && *end <= block.len())
            .ok_or(BlockError::Malformed("TPACKET_V3_PACKET_OFFSET"))?;
        let next = word(block, offset)? as usize;
        let seconds = word(block, offset + 4)?;
        let nanoseconds = word(block, offset + 8)?;
        let captured = word(block, offset + 12)?;
        let original = word(block, offset + 16)?;
        let mac = half_word(block, offset + 24)? as usize;
        if captured > original {
            return Err(BlockError::Malformed("TPACKET_V3_PACKET_LENGTH"));
        }
        let start = offset
            .checked_add(mac)
            .filter(|start| *start >= header_end)
            .ok_or(BlockError::Malformed("TPACKET_V3_PACKET_DATA"))?;
        let end = start
            .checked_add(captured as usize)
            .filter(|end| *end <= block.len())
            .ok_or(BlockError::Malformed("TPACKET_V3_PACKET_DATA"))?;
        sink(SourcePacket {
            timestamp_ns: i128::from(seconds) * 1_000_000_000 + i128::from(nanoseconds),
            captured_length: captured,
            original_length: original,
            bytes: &block[start..end],
        })
        .map_err(BlockError::Sink)?;
        if index + 1 < num_pkts {
            if next == 0 {
                return Err(BlockError::Malformed("TPACKET_V3_PACKET_CHAIN"));
            }
            offset = offset
                .checked_add(next)
                .ok_or(BlockError::Malformed("TPACKET_V3_PACKET_OFFSET"))?;
        }
    }
    Ok(num_pkts)
}

/// Parcours d'un anneau TPACKET_V3 : les blocs rendus à l'utilisateur sont
/// lus dans l'ordre de l'anneau à partir de `next`, puis rendus au noyau ;
/// le parcours s'arrête au premier bloc encore tenu par le noyau.
///
/// X3b (CLAUDE1 7317230899, aliasing) — l'anneau est tenu par pointeur brut :
/// aucune référence ne couvre la mémoire que le noyau écrit. Le statut d'un
/// bloc est lu et écrit en volatile ; seul un bloc rendu à l'utilisateur est
/// vu en tranche, le temps de sa lecture.
pub struct TpacketRing<'a> {
    memory: *mut u8,
    block_size: usize,
    block_nr: usize,
    next: usize,
    _memory: PhantomData<&'a mut [u8]>,
}

impl<'a> TpacketRing<'a> {
    /// Anneau sur une mémoire possédée (tests, bancs). Mêmes conditions que
    /// `from_raw`.
    pub fn new(
        memory: &'a mut [u8],
        block_size: usize,
        block_nr: usize,
        next: usize,
    ) -> Result<Self, &'static str> {
        // SAFETY: la tranche couvre `memory.len()` octets valides, empruntés
        // de façon exclusive pour `'a`.
        unsafe {
            Self::from_raw(
                memory.as_mut_ptr(),
                memory.len(),
                block_size,
                block_nr,
                next,
            )
        }
    }

    /// Anneau sur une projection partagée avec le noyau. `address` doit être
    /// aligné sur 8 octets et couvrir `block_size * block_nr` octets ;
    /// `block_size` est un multiple de 8.
    ///
    /// # Safety
    ///
    /// `address..address + length` reste projeté pendant `'a`, et seuls le
    /// noyau et cet anneau y accèdent, selon le protocole des statuts de bloc.
    pub unsafe fn from_raw(
        address: *mut u8,
        length: usize,
        block_size: usize,
        block_nr: usize,
        next: usize,
    ) -> Result<Self, &'static str> {
        let covered = block_size
            .checked_mul(block_nr)
            .is_some_and(|size| size <= length);
        if address.is_null()
            || block_size < TPACKET_V3_BLOCK_HEADER_BYTES
            || block_size % 8 != 0
            || block_nr == 0
            || next >= block_nr
            || !covered
            || address as usize % 8 != 0
        {
            return Err("TPACKET_V3_RING_LAYOUT");
        }
        Ok(Self {
            memory: address,
            block_size,
            block_nr,
            next,
            _memory: PhantomData,
        })
    }

    /// Bloc à lire au prochain parcours.
    pub fn next_block(&self) -> usize {
        self.next
    }

    /// Lit puis rend au noyau chaque bloc prêt ; un bloc malformé est compté
    /// et rendu ; les paquets lus avant le défaut ont été remis, le reste du
    /// bloc est perdu sans être compté en paquets. Une erreur du puits rend d'abord le bloc en
    /// cours (jamais relu), compte ses paquets non remis
    /// (`sink_aborted_packets`), puis remonte.
    pub fn drain(
        &mut self,
        counters: &mut SourceCounters,
        sink: &mut PacketSink<'_>,
    ) -> Result<usize, String> {
        let mut packets = 0usize;
        for _ in 0..self.block_nr {
            // SAFETY: `start + block_size` ≤ longueur projetée (`from_raw`) ;
            // le statut est dans le bloc (`block_size` ≥ 48) et aligné sur 4.
            let block_start = unsafe { self.memory.add(self.next * self.block_size) };
            let status_address = unsafe { block_start.add(BLOCK_STATUS_OFFSET) } as *mut u32;
            let status = unsafe { std::ptr::read_volatile(status_address) };
            fence(Ordering::Acquire);
            if status & TP_STATUS_USER == 0 {
                break;
            }
            let (mut accepted, mut accepted_bytes) = (0u64, 0u64);
            let (outcome, announced) = {
                // SAFETY: le bloc est rendu à l'utilisateur (statut lu
                // ci-dessus) : le noyau ne l'écrit plus avant son retour.
                let block = unsafe { std::slice::from_raw_parts(block_start, self.block_size) };
                let announced = word(block, 12).map(u64::from).unwrap_or(0);
                let mut counting = |packet: SourcePacket<'_>| -> Result<(), String> {
                    let length = u64::from(packet.original_length);
                    sink(packet)?;
                    accepted += 1;
                    accepted_bytes += length;
                    Ok(())
                };
                (parse_tpacket_v3_block(block, &mut counting), announced)
            };
            counters.packets += accepted;
            counters.bytes += accepted_bytes;
            packets += accepted as usize;
            fence(Ordering::Release);
            // SAFETY: même adresse que la lecture du statut.
            unsafe { std::ptr::write_volatile(status_address, TP_STATUS_KERNEL) };
            self.next = (self.next + 1) % self.block_nr;
            match outcome {
                Ok(_) => {}
                Err(BlockError::Malformed(_)) => counters.malformed_blocks += 1,
                Err(BlockError::Sink(error)) => {
                    counters.sink_aborted_packets += announced.saturating_sub(accepted);
                    return Err(error);
                }
            }
        }
        Ok(packets)
    }
}

/// X3c (CLAUDE1 7317365659, D1) — erreur signalée par `poll(2)` dans
/// `revents`, ou `None`. Une source en erreur n'est pas inactive.
#[cfg(target_os = "linux")]
pub fn poll_failure(revents: libc::c_short) -> Option<&'static str> {
    if revents & libc::POLLNVAL != 0 {
        Some("POLLNVAL")
    } else if revents & libc::POLLERR != 0 {
        Some("POLLERR")
    } else if revents & libc::POLLHUP != 0 {
        Some("POLLHUP")
    } else {
        None
    }
}

/// Nombre de paquets remis par appel de `PcapReplaySource::poll`.
pub const REPLAY_BATCH_PACKETS: usize = 1024;

/// Rejeu d'un fichier pcap ou pcapng par le contrat `PacketSource`.
pub struct PcapReplaySource {
    packets: Vec<capture_pcap::CapturePacket>,
    next: usize,
    batch: usize,
    counters: SourceCounters,
}

impl PcapReplaySource {
    /// Charge la capture (bornée par la limite de `capture_pcap`).
    pub fn open(path: &Path) -> Result<Self, String> {
        let capture = capture_pcap::read_capture(path, "packet-source-replay")
            .map_err(|error| format!("PCAP_REPLAY_OPEN: {error:?}"))?;
        Ok(Self {
            packets: capture.packets,
            next: 0,
            batch: REPLAY_BATCH_PACKETS,
            counters: SourceCounters::default(),
        })
    }

    /// Taille des lots remis par `poll` (au moins 1).
    pub fn with_batch(mut self, batch: usize) -> Self {
        self.batch = batch.max(1);
        self
    }
}

impl PacketSource for PcapReplaySource {
    fn poll(
        &mut self,
        _timeout: Duration,
        sink: &mut PacketSink<'_>,
    ) -> Result<PollOutcome, String> {
        if self.next >= self.packets.len() {
            return Ok(PollOutcome::Ended);
        }
        let end = self.packets.len().min(self.next + self.batch);
        let start = self.next;
        // Contrat de l'anneau (X3c, D2) : un lot entamé n'est jamais remis de
        // nouveau, et un refus perd le reste du lot, refusé compris.
        self.next = end;
        for (index, packet) in self.packets[start..end].iter().enumerate() {
            let accepted = sink(SourcePacket {
                timestamp_ns: packet
                    .metadata
                    .timestamp
                    .unix_nanoseconds()
                    .unwrap_or_default(),
                captured_length: packet.metadata.captured_length,
                original_length: packet.metadata.original_length,
                bytes: &packet.data,
            });
            if let Err(error) = accepted {
                self.counters.sink_aborted_packets += (end - start - index) as u64;
                return Err(error);
            }
            self.counters.packets += 1;
            self.counters.bytes += u64::from(packet.metadata.original_length);
        }
        Ok(PollOutcome::Packets(end - start))
    }

    fn counters(&mut self) -> SourceCounters {
        self.counters
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// Position des octets du paquet après son `tpacket3_hdr` (48 o) et un
    /// `sockaddr_ll` aligné.
    const MAC_OFFSET: usize = 80;

    fn put(block: &mut [u8], at: usize, value: u32) {
        block[at..at + 4].copy_from_slice(&value.to_ne_bytes());
    }

    fn status(block: &[u8]) -> u32 {
        let raw = &block[BLOCK_STATUS_OFFSET..BLOCK_STATUS_OFFSET + 4];
        u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]])
    }

    /// Mémoire alignée sur 8 octets, comme un anneau projeté.
    fn as_bytes(words: &mut [u64]) -> &mut [u8] {
        // SAFETY: `u64` n'a pas de remplissage ; la vue couvre exactement
        // la même mémoire.
        unsafe { std::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), words.len() * 8) }
    }

    /// Bloc TPACKET_V3 synthétique : `(secondes, nanosecondes, octets,
    /// longueur d'origine)` par paquet.
    fn write_block(block: &mut [u8], block_status: u32, packets: &[(u32, u32, &[u8], u32)]) {
        let mut offset = TPACKET_V3_BLOCK_HEADER_BYTES;
        for (index, (seconds, nanoseconds, bytes, original)) in packets.iter().enumerate() {
            let size = (MAC_OFFSET + bytes.len() + 7) / 8 * 8;
            let next = if index + 1 < packets.len() { size } else { 0 };
            put(block, offset, next as u32);
            put(block, offset + 4, *seconds);
            put(block, offset + 8, *nanoseconds);
            put(block, offset + 12, bytes.len() as u32);
            put(block, offset + 16, *original);
            block[offset + 24..offset + 26].copy_from_slice(&(MAC_OFFSET as u16).to_ne_bytes());
            block[offset + MAC_OFFSET..offset + MAC_OFFSET + bytes.len()].copy_from_slice(bytes);
            offset += size;
        }
        put(block, 0, 3);
        put(block, BLOCK_STATUS_OFFSET, block_status);
        put(block, 12, packets.len() as u32);
        put(block, 16, TPACKET_V3_BLOCK_HEADER_BYTES as u32);
        put(block, 20, offset as u32);
    }

    type Seen = Vec<(i128, u32, Vec<u8>)>;

    fn collect(block: &[u8]) -> (Result<usize, BlockError>, Seen) {
        let mut seen = Vec::new();
        let result = parse_tpacket_v3_block(block, &mut |packet: SourcePacket<'_>| {
            seen.push((
                packet.timestamp_ns,
                packet.original_length,
                packet.bytes.to_vec(),
            ));
            Ok(())
        });
        (result, seen)
    }

    #[test]
    fn a_tpacket_v3_block_yields_its_packets_in_order_x3() {
        let mut words = vec![0u64; 64];
        let block = as_bytes(&mut words);
        write_block(
            block,
            TP_STATUS_USER,
            &[
                (10, 5, b"first", 60),
                (11, 6, b"second packet", 1500),
                (12, 7, b"3", 3),
            ],
        );
        let (result, seen) = collect(block);
        assert_eq!(result, Ok(3));
        assert_eq!(
            seen,
            vec![
                (10_000_000_005, 60, b"first".to_vec()),
                (11_000_000_006, 1500, b"second packet".to_vec()),
                (12_000_000_007, 3, b"3".to_vec()),
            ]
        );
    }

    #[test]
    fn a_malformed_tpacket_v3_block_is_refused_without_reading_outside_it_x3() {
        // Premier paquet à l'octet 48 : `next` en 48, longueur capturée en
        // 60, longueur d'origine en 64.
        let cases: [(&str, fn(&mut [u8])); 6] = [
            ("TPACKET_V3_BLOCK_LENGTH", |block| put(block, 20, 1 << 20)),
            ("TPACKET_V3_PACKET_COUNT", |block| put(block, 12, 1000)),
            ("TPACKET_V3_PACKET_OFFSET", |block| put(block, 16, 8)),
            ("TPACKET_V3_PACKET_LENGTH", |block| put(block, 64, 1)),
            ("TPACKET_V3_PACKET_DATA", |block| {
                put(block, 60, 4000);
                put(block, 64, 4000);
            }),
            ("TPACKET_V3_PACKET_CHAIN", |block| put(block, 48, 0)),
        ];
        for (code, corrupt) in cases {
            let mut words = vec![0u64; 64];
            let block = as_bytes(&mut words);
            write_block(
                block,
                TP_STATUS_USER,
                &[(1, 0, b"first", 60), (2, 0, b"second", 60)],
            );
            corrupt(block);
            let (result, _) = collect(block);
            assert_eq!(result, Err(BlockError::Malformed(code)), "{code}");
        }
    }

    #[test]
    fn the_ring_walker_drains_user_blocks_in_order_and_hands_them_back_x3() {
        const BLOCK: usize = 512;
        let mut words = vec![0u64; BLOCK * 3 / 8];
        let memory = as_bytes(&mut words);
        write_block(&mut memory[..BLOCK], TP_STATUS_USER, &[(1, 0, b"a", 1)]);
        write_block(
            &mut memory[BLOCK..2 * BLOCK],
            TP_STATUS_USER,
            &[(2, 0, b"bb", 2), (3, 0, b"ccc", 3)],
        );
        write_block(
            &mut memory[2 * BLOCK..],
            TP_STATUS_KERNEL,
            &[(4, 0, b"d", 1)],
        );
        let mut counters = SourceCounters::default();
        let mut seen = Vec::new();
        let mut ring = TpacketRing::new(memory, BLOCK, 3, 0).unwrap();
        let drained = ring
            .drain(&mut counters, &mut |packet: SourcePacket<'_>| {
                seen.push(packet.bytes.to_vec());
                Ok(())
            })
            .unwrap();
        let next = ring.next_block();
        drop(ring);
        assert_eq!(drained, 3);
        assert_eq!(seen, vec![b"a".to_vec(), b"bb".to_vec(), b"ccc".to_vec()]);
        assert_eq!(next, 2, "le parcours s'arrête au bloc tenu par le noyau");
        assert_eq!(
            [
                &memory[..BLOCK],
                &memory[BLOCK..2 * BLOCK],
                &memory[2 * BLOCK..]
            ]
            .map(status),
            [TP_STATUS_KERNEL; 3],
            "les blocs lus sont rendus au noyau"
        );
        assert_eq!((counters.packets, counters.bytes), (3, 6));
        // Le noyau rend le bloc 2 puis remplit le bloc 0 : l'anneau reboucle.
        put(
            &mut memory[2 * BLOCK..],
            BLOCK_STATUS_OFFSET,
            TP_STATUS_USER,
        );
        write_block(&mut memory[..BLOCK], TP_STATUS_USER, &[(5, 0, b"e", 1)]);
        seen.clear();
        let mut ring = TpacketRing::new(memory, BLOCK, 3, next).unwrap();
        ring.drain(&mut counters, &mut |packet: SourcePacket<'_>| {
            seen.push(packet.bytes.to_vec());
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, vec![b"d".to_vec(), b"e".to_vec()]);
        assert_eq!(ring.next_block(), 1);
    }

    #[test]
    fn a_malformed_or_refused_ring_block_is_handed_back_and_never_reread_x3() {
        const BLOCK: usize = 512;
        let mut words = vec![0u64; BLOCK * 2 / 8];
        let memory = as_bytes(&mut words);
        write_block(&mut memory[..BLOCK], TP_STATUS_USER, &[(1, 0, b"a", 1)]);
        put(&mut memory[..BLOCK], 20, 1 << 20);
        write_block(&mut memory[BLOCK..], TP_STATUS_USER, &[(2, 0, b"b", 1)]);
        let mut counters = SourceCounters::default();
        let mut ring = TpacketRing::new(memory, BLOCK, 2, 0).unwrap();
        let refused = ring.drain(&mut counters, &mut |_: SourcePacket<'_>| {
            Err("SINK_FULL".into())
        });
        let next = ring.next_block();
        drop(ring);
        assert_eq!(refused, Err("SINK_FULL".to_string()));
        assert_eq!(counters.malformed_blocks, 1);
        assert_eq!(
            (counters.packets, counters.sink_aborted_packets),
            (0, 1),
            "le paquet refusé n'est pas compté reçu, il est compté perdu"
        );
        assert_eq!(next, 0, "deux blocs lus, l'anneau a rebouclé");
        assert_eq!(
            [&memory[..BLOCK], &memory[BLOCK..]].map(status),
            [TP_STATUS_KERNEL; 2]
        );
    }

    /// X3c (CLAUDE1 7317365659, D1) — une erreur de socket signalée par
    /// `poll(2)` est classée, même avec des paquets prêts (`POLLIN`).
    #[cfg(target_os = "linux")]
    #[test]
    fn poll_failures_are_classified_and_never_read_as_idle_x3c() {
        assert_eq!(poll_failure(0), None);
        assert_eq!(poll_failure(libc::POLLIN), None);
        assert_eq!(poll_failure(libc::POLLERR), Some("POLLERR"));
        assert_eq!(poll_failure(libc::POLLIN | libc::POLLERR), Some("POLLERR"));
        assert_eq!(poll_failure(libc::POLLHUP), Some("POLLHUP"));
        assert_eq!(poll_failure(libc::POLLNVAL), Some("POLLNVAL"));
    }

    /// X3c (CLAUDE1 7317365659) — refus au milieu d'un bloc de trois paquets.
    #[test]
    fn a_refusal_in_the_middle_of_a_block_counts_the_rest_as_aborted_x3c() {
        const BLOCK: usize = 512;
        let mut words = vec![0u64; BLOCK / 8];
        let memory = as_bytes(&mut words);
        write_block(
            memory,
            TP_STATUS_USER,
            &[(1, 0, b"a", 1), (2, 0, b"b", 1), (3, 0, b"c", 1)],
        );
        let mut counters = SourceCounters::default();
        let mut calls = 0;
        let mut ring = TpacketRing::new(memory, BLOCK, 1, 0).unwrap();
        let refused = ring.drain(&mut counters, &mut |_: SourcePacket<'_>| {
            calls += 1;
            if calls == 2 {
                return Err("SINK_FULL".into());
            }
            Ok(())
        });
        assert_eq!(refused, Err("SINK_FULL".to_string()));
        assert_eq!(calls, 2);
        assert_eq!((counters.packets, counters.sink_aborted_packets), (1, 2));
    }

    /// X3c (CLAUDE1 7317365659, D2) — le rejeu suit le contrat de l'anneau :
    /// après un refus, le reste du lot est perdu et compté, aucun paquet
    /// n'est remis deux fois, et seuls les paquets acceptés sont comptés.
    #[test]
    fn a_refused_replay_batch_is_never_delivered_twice_x3c() {
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1/N3.pcapng");
        let expected = capture_pcap::read_capture(&fixture, "x3c")
            .unwrap()
            .packets
            .into_iter()
            .map(|packet| (packet.metadata.original_length, packet.data))
            .collect::<Vec<_>>();
        assert!(expected.len() > 7, "la fixture doit dépasser un lot");
        let mut source = PcapReplaySource::open(&fixture).unwrap().with_batch(7);
        let mut calls = 0;
        let mut accepted = Vec::new();
        let mut refusals = 0;
        loop {
            let outcome = source.poll(Duration::ZERO, &mut |packet: SourcePacket<'_>| {
                calls += 1;
                if calls == 3 {
                    return Err("SINK_FULL".into());
                }
                accepted.push((packet.original_length, packet.bytes.to_vec()));
                Ok(())
            });
            match outcome {
                Ok(PollOutcome::Ended) => break,
                Ok(_) => {}
                Err(_) => refusals += 1,
            }
        }
        let wanted = [&expected[..2], &expected[7..]].concat();
        let counters = source.counters();
        assert_eq!(refusals, 1);
        assert_eq!(
            (
                accepted.len(),
                counters.packets,
                counters.sink_aborted_packets
            ),
            (wanted.len(), wanted.len() as u64, 5),
            "(remis, comptés reçus, comptés perdus)"
        );
        assert_eq!(accepted, wanted);
        assert_eq!(
            counters.bytes,
            wanted.iter().map(|packet| u64::from(packet.0)).sum::<u64>()
        );
    }

    #[test]
    fn the_pcap_replay_source_yields_the_capture_packets_x3() {
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1/N3.pcapng");
        let expected = capture_pcap::read_capture(&fixture, "x3")
            .unwrap()
            .packets
            .into_iter()
            .map(|packet| {
                (
                    packet
                        .metadata
                        .timestamp
                        .unix_nanoseconds()
                        .unwrap_or_default(),
                    packet.metadata.original_length,
                    packet.data,
                )
            })
            .collect::<Vec<_>>();
        let mut source = PcapReplaySource::open(&fixture).unwrap().with_batch(7);
        let mut seen = Vec::new();
        let mut polls = 0usize;
        loop {
            let outcome = source
                .poll(Duration::ZERO, &mut |packet: SourcePacket<'_>| {
                    seen.push((
                        packet.timestamp_ns,
                        packet.original_length,
                        packet.bytes.to_vec(),
                    ));
                    Ok(())
                })
                .unwrap();
            match outcome {
                PollOutcome::Packets(count) => {
                    assert!(count <= 7);
                    polls += 1;
                }
                PollOutcome::Ended => break,
                PollOutcome::Idle => panic!("un rejeu n'est jamais inactif"),
            }
        }
        assert!(!expected.is_empty());
        assert_eq!(seen, expected);
        assert_eq!(polls, expected.len().div_ceil(7));
        let counters = source.counters();
        assert_eq!(counters.packets, expected.len() as u64);
        assert_eq!(
            counters.bytes,
            expected
                .iter()
                .map(|packet| u64::from(packet.1))
                .sum::<u64>()
        );
    }
}

//! X2b-4c (ordre #10 7325548285) — assemblage des époques N3 en ligne : un
//! paquet placé dans son époque y est décodé, agrégé comme par l'import
//! continu, et gardé s'il est cité par un événement.
//!
//! Tout est plafonné, par époque ou pour la voie ; tout dépassement est compté.
//! Les valeurs par défaut sont provisoires, à revoir après M3. Aucune
//! entrée-sortie ici : une époque close est rendue à l'appelant, fichier non
//! écrit. Rien n'appelle encore ce module.

// Preuve : assemblage vide, interface complète.
#![allow(dead_code, unused_imports)]

use crate::n3_aggregate::N3FlowAggregator;
use crate::n3_epoch::{n3_epoch_capture_id, EpochConfig, EpochCounters, EpochWindows, Placement};
use crate::n3_epoch_file::{epoch_capture_packet, EpochPackets, MAX_EPOCH_FILE_BLOCKS};
use crate::n3_epoch_file::{max_epoch_file_bytes, MAX_EPOCH_FILE_BYTES};
use crate::packet_source::SourcePacket;
use crate::KeepaliveAggregator;
use capture_pcap::LINKTYPE_LINUX_SLL2;
use event_schema::{NormalizedEvent, Protocol, PseudonymKey};
use oiran_decode::{BoundaryCounters, DecodeConfig, EpochBoundaries, PacketDecoder, SdpTable};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

const MAX_INTERFACES: usize = 16;

/// Plafonds de la voie en ligne.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InlineN3Limits {
    /// Paquets gardés par époque.
    pub max_kept_packets: usize,
    /// Événements hors agrégats (SIP) par époque.
    pub max_events: usize,
    /// Flux RTP par époque, et flux suivis d'une époque à la suivante.
    pub max_rtp_flows: usize,
    /// Points de média annoncés, pour la voie.
    pub max_sdp_endpoints: usize,
    /// Silence au-delà duquel un point ou un flux est oublié.
    pub media_idle_seconds: u64,
}

impl Default for InlineN3Limits {
    fn default() -> Self {
        Self {
            max_kept_packets: 16_384,
            max_events: 16_384,
            max_rtp_flows: 4_096,
            max_sdp_endpoints: 4_096,
            media_idle_seconds: 60,
        }
    }
}

#[derive(Clone, Debug)]
pub struct InlineN3Config {
    pub probe_id: String,
    /// Plan GTP-U : `N3`, `S1-U` ou `S5-U`.
    pub interface: String,
    /// Type de lien de chaque interface de capture, dans l'ordre.
    pub link_types: Vec<u16>,
    pub endpoints: HashMap<String, String>,
    /// Répertoire des fichiers d'époque.
    pub pcap_dir: PathBuf,
    pub epoch: EpochConfig,
    pub limits: InlineN3Limits,
}

impl InlineN3Config {
    fn validate(&self) -> Result<(), String> {
        let interfaces = self.link_types.len();
        if interfaces == 0 || interfaces > MAX_INTERFACES {
            return Err("N3_INLINE_INTERFACES".into());
        }
        // Q3 : un en-tête SLL2 décodé en ligne divergerait du pcap.
        let mut links = self.link_types.iter().map(|link| u32::from(*link));
        if links.any(|link| link == LINKTYPE_LINUX_SLL2) {
            return Err("N3_INLINE_LINK_TYPE_SLL2".into());
        }
        let kept = self.limits.max_kept_packets;
        if kept > MAX_EPOCH_FILE_BLOCKS
            || kept + interfaces + 1 > MAX_EPOCH_FILE_BLOCKS
            || max_epoch_file_bytes(interfaces, kept) > MAX_EPOCH_FILE_BYTES
        {
            return Err("N3_INLINE_MAX_KEPT_PACKETS".into());
        }
        // Identité de sonde et plan : ceux que le décodeur admet.
        let sample = n3_epoch_capture_id(&self.probe_id, 0).ok_or("N3_INLINE_PROBE")?;
        PacketDecoder::new(self.decode_config(&sample)).map(|_| ())
    }

    fn file_name(capture_id: &str) -> String {
        format!("{}.pcapng", capture_id.replace(':', "_"))
    }

    fn decode_config(&self, capture_id: &str) -> DecodeConfig {
        let file_name = Self::file_name(capture_id);
        DecodeConfig {
            input: self.pcap_dir.join(&file_name),
            capture_id: capture_id.into(),
            interface: self.interface.clone(),
            endpoints: self.endpoints.clone(),
            stable_source_file: file_name,
        }
    }
}

/// Comptes d'une époque ; aucun ne s'additionne à un autre.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EpochReport {
    /// Paquets arrivés dans l'époque.
    pub arrivals: u64,
    /// Paquets que la garde a refusés (plafond).
    pub refused_kept: u64,
    /// Demandes de garde d'un paquet déjà passé (Q2).
    pub unavailable: u64,
    /// Paquets GTP-U de flux au-delà du plafond de l'agrégateur.
    pub refused_flow_packets: u64,
    /// Paquets RTP et RTCP de flux au-delà du plafond.
    pub refused_rtp_packets: u64,
    /// Événements hors agrégats au-delà du plafond.
    pub dropped_events: u64,
    /// Paquets tronqués, ou sans transport lisible.
    pub transport_errors: u64,
}

/// Époque close, à publier.
pub struct ClosedEpoch {
    pub start: u64,
    pub capture_id: String,
    /// Fichier que citent les événements, pas encore écrit.
    pub path: PathBuf,
    pub events: Vec<NormalizedEvent>,
    pub packets: EpochPackets,
    pub report: EpochReport,
}

/// Type de message, TEID, direction.
type FlowKey = (u32, String, String);

struct Epoch {
    capture_id: String,
    path: PathBuf,
    source_file: String,
    decoder: PacketDecoder,
    flows: N3FlowAggregator,
    keepalives: KeepaliveAggregator,
    events: Vec<NormalizedEvent>,
    packets: EpochPackets,
    /// Dernier paquet gardé de chaque flux GTP-U.
    last_kept: BTreeMap<FlowKey, Option<u64>>,
    refused_flow_packets: u64,
    dropped_events: u64,
}

/// Époques en cours d'une sonde N3 en ligne.
pub struct InlineN3 {
    config: InlineN3Config,
    /// `None` : l'époque n'a pas pu s'ouvrir, ses paquets sont comptés.
    windows: EpochWindows<Option<Epoch>>,
    sdp: SdpTable,
    boundaries: EpochBoundaries,
    rejected: u64,
}

impl InlineN3 {
    pub fn new(config: InlineN3Config) -> Result<Self, String> {
        config.validate()?;
        let limits = config.limits;
        let idle_ns = limits.media_idle_seconds.saturating_mul(1_000_000_000);
        Ok(Self {
            windows: EpochWindows::new(config.epoch),
            sdp: SdpTable::bounded(limits.max_sdp_endpoints).with_idle_expiry(idle_ns),
            boundaries: EpochBoundaries::new(limits.max_rtp_flows, idle_ns),
            rejected: 0,
            config,
        })
    }

    pub fn epochs(&self) -> EpochCounters {
        self.windows.counters()
    }

    pub fn boundaries(&self) -> BoundaryCounters {
        self.boundaries.counters()
    }

    pub fn sdp(&self) -> &SdpTable {
        &self.sdp
    }

    /// Paquets d'une interface inconnue, ou d'une époque qui n'a pas pu
    /// s'ouvrir.
    pub fn rejected(&self) -> u64 {
        self.rejected
    }

    pub fn source_idle(&mut self, now_ns: i128) {
        self.windows.source_idle(now_ns);
    }

    /// Époques échues, dans l'ordre.
    pub fn close_due(&mut self) -> Result<Vec<ClosedEpoch>, String> {
        let closed = self.windows.close_due();
        self.finish(closed)
    }

    /// Fin de la source : toutes les époques, dans l'ordre.
    pub fn close_all(&mut self) -> Result<Vec<ClosedEpoch>, String> {
        let closed = self.windows.close_all();
        self.finish(closed)
    }

    // Preuve : les paquets sont placés, rien n'est décodé ni gardé.
    pub fn on_packet(
        &mut self,
        packet: &SourcePacket<'_>,
        _interface_id: u32,
        now_ns: i128,
        _pseudonym_key: &PseudonymKey,
    ) -> Result<(), String> {
        self.windows.place(packet.timestamp_ns, now_ns, |_| None);
        Ok(())
    }

    fn finish(&mut self, _closed: Vec<(u64, Option<Epoch>)>) -> Result<Vec<ClosedEpoch>, String> {
        Ok(Vec::new())
    }
}

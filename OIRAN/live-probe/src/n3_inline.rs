//! X2b-4c (ordre #10 7325548285) — assemblage des époques N3 en ligne : un
//! paquet placé dans son époque y est décodé, agrégé comme par l'import
//! continu, et gardé s'il est cité par un événement.
//!
//! Tout est plafonné, par époque ou pour la voie ; tout dépassement est compté.
//! Les valeurs par défaut sont provisoires, à revoir après M3. Aucune
//! entrée-sortie ici : une époque close est rendue à l'appelant, fichier non
//! écrit. Rien n'appelle encore ce module.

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
    /// X5-b (ordre #13 7337502207) — configuration d'une sonde. La table
    /// d'extrémités est celle de l'import continu (`endpoint_map`) : sans
    /// elle, participants et sens différeraient de la voie pcap.
    pub fn for_probe(
        probe_id: &str,
        interface: &str,
        link_types: Vec<u16>,
        pcap_dir: PathBuf,
        epoch: EpochConfig,
        limits: InlineN3Limits,
    ) -> Self {
        Self {
            probe_id: probe_id.into(),
            interface: interface.into(),
            link_types,
            endpoints: crate::endpoint_map(),
            pcap_dir,
            epoch,
            limits,
        }
    }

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
            // 2.67.30 (lot B5-id) — la sonde N3 en ligne porte ses ID.
            probe_id: self.probe_id.clone(),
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
    /// Keepalives de paires de nœuds au-delà du plafond de l'agrégateur.
    pub refused_keepalives: u64,
    /// Paquets GTP-U de flux au-delà du plafond de l'agrégateur.
    pub refused_flow_packets: u64,
    /// Paquets RTP et RTCP de flux au-delà du plafond.
    pub refused_rtp_packets: u64,
    /// Événements hors agrégats au-delà du plafond.
    pub dropped_events: u64,
    /// Paquets tronqués, ou sans transport lisible.
    pub transport_errors: u64,
    /// 2.67.70-k (cœur #16 r264) — IPsec vu sur le plan, jamais déchiffré.
    pub ipsec: oiran_decode::IpsecSeen,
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
    refused_keepalives: u64,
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

    /// Répertoire des pcapng d'époque.
    pub fn pcap_dir(&self) -> &std::path::Path {
        &self.config.pcap_dir
    }

    /// Interfaces de capture de la voie.
    pub fn interfaces(&self) -> usize {
        self.config.link_types.len()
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

    /// Époques échues, dans l'ordre. L'échec de l'une ne perd pas les autres
    /// (R2) ; il n'a pas de cause connue : seul un puits en erreur en donne un,
    /// et ceux d'ici n'en rendent pas.
    pub fn close_due(&mut self) -> Vec<Result<ClosedEpoch, String>> {
        let closed = self.windows.close_due();
        self.finish(closed)
    }

    /// Fin de la source : toutes les époques, dans l'ordre.
    pub fn close_all(&mut self) -> Vec<Result<ClosedEpoch, String>> {
        let closed = self.windows.close_all();
        self.finish(closed)
    }

    /// Place, décode et agrège un paquet de la source.
    pub fn on_packet(
        &mut self,
        packet: &SourcePacket<'_>,
        interface_id: u32,
        now_ns: i128,
        pseudonym_key: &PseudonymKey,
    ) -> Result<(), String> {
        let link = usize::try_from(interface_id).ok();
        let Some(link_type) = link.and_then(|id| self.config.link_types.get(id).copied()) else {
            self.rejected += 1;
            return Ok(());
        };
        let config = &self.config;
        let placement = self.windows.place(packet.timestamp_ns, now_ns, |start| {
            Epoch::open(config, start)
        });
        // En retard ou en avance : compté par les fenêtres.
        let Placement::Open(start) = placement else {
            return Ok(());
        };
        let Some(Some(epoch)) = self.windows.get_mut(start) else {
            self.rejected += 1;
            return Ok(());
        };
        let max_events = self.config.limits.max_events;
        let interface = (interface_id, u32::from(link_type));
        epoch.observe(packet, interface, max_events, &mut self.sdp, pseudonym_key)
    }

    fn finish(&mut self, closed: Vec<(u64, Option<Epoch>)>) -> Vec<Result<ClosedEpoch, String>> {
        let mut epochs = Vec::new();
        for (start, epoch) in closed {
            if let Some(epoch) = epoch {
                epochs.push(epoch.close(start, &mut self.boundaries));
            }
        }
        epochs
    }
}

impl Epoch {
    fn open(config: &InlineN3Config, start: u64) -> Option<Self> {
        let capture_id = n3_epoch_capture_id(&config.probe_id, start)?;
        let decode = config.decode_config(&capture_id);
        let path = decode.input.clone();
        let limits = config.limits;
        Some(Self {
            source_file: path.display().to_string(),
            path,
            decoder: PacketDecoder::new(decode)
                .ok()?
                .with_max_rtp_flows(limits.max_rtp_flows),
            flows: N3FlowAggregator::default(),
            keepalives: KeepaliveAggregator::default(),
            events: Vec::new(),
            packets: EpochPackets::new(
                &capture_id,
                config.link_types.clone(),
                limits.max_kept_packets,
            ),
            last_kept: BTreeMap::new(),
            refused_flow_packets: 0,
            refused_keepalives: 0,
            dropped_events: 0,
            capture_id,
        })
    }

    fn observe(
        &mut self,
        source: &SourcePacket<'_>,
        (interface_id, link_type): (u32, u32),
        max_events: usize,
        sdp: &mut SdpTable,
        pseudonym_key: &PseudonymKey,
    ) -> Result<(), String> {
        // Un seul appel numérote le paquet et le construit (Q1) : `source` ne
        // change pas jusqu'à la fin de cette fonction.
        let number = self.packets.arrive();
        let (capture_id, file) = (&self.capture_id, &self.source_file);
        let Some(packet) =
            epoch_capture_packet(capture_id, file, number, source, interface_id, link_type)
        else {
            return Ok(());
        };
        if let Some(classified) = self.decoder.classify(&packet, pseudonym_key) {
            if self.flows.observe_classified(&classified) {
                let class = &classified.class;
                let key = (
                    u32::from(class.message_type),
                    format!("0x{:08x}", class.teid),
                    class.direction.as_str().to_string(),
                );
                self.keep_flow_packet(key, number, source, interface_id);
                return Ok(());
            }
        }
        let references = self.decoder.rtp_flow_references();
        let mut decoded = Vec::new();
        self.decoder
            .decode_sharing(sdp, &packet, pseudonym_key, |event| {
                decoded.push(event);
                Ok(())
            })?;
        // Premier paquet d'un flux RTP ou d'un flux de trafic : son événement,
        // à la clôture, le cite (2.67.69-e, cœur #16 7892829704).
        if self.decoder.rtp_flow_references() > references || self.decoder.retains_current_packet() {
            self.packets.keep(number, source, interface_id);
        }
        for event in decoded {
            let event = match self.keepalives.observe(event) {
                Ok(Some(event)) => event,
                Ok(None) => {
                    self.packets.keep(number, source, interface_id);
                    continue;
                }
                // Seule erreur : le plafond de paires de l'agrégateur.
                Err(_) => {
                    self.refused_keepalives += 1;
                    continue;
                }
            };
            if event.protocol != Protocol::Gtpu {
                if self.events.len() < max_events {
                    self.events.push(event);
                    self.packets.keep(number, source, interface_id);
                } else {
                    self.dropped_events += 1;
                }
                continue;
            }
            let mut identifiers = event.session_identifiers.iter();
            let teid = identifiers.find(|item| item.name == "teid");
            let key = (
                event.message_type,
                teid.map(|item| item.value.clone()).unwrap_or_default(),
                event.direction.as_str().to_string(),
            );
            if self.flows.observe(event).is_ok() {
                self.keep_flow_packet(key, number, source, interface_id);
            } else {
                // Seule erreur : le plafond de flux de l'agrégateur.
                self.refused_flow_packets += 1;
            }
        }
        Ok(())
    }

    /// Premier et dernier paquet d'un flux. La clé est celle du paquet : un
    /// flux de direction inconnue, résolu ensuite, garde aussi les siens.
    fn keep_flow_packet(
        &mut self,
        key: FlowKey,
        number: u64,
        source: &SourcePacket<'_>,
        interface_id: u32,
    ) {
        let packets = &mut self.packets;
        let last = self.last_kept.entry(key).or_insert_with(|| {
            packets.keep(number, source, interface_id);
            None
        });
        *last = packets.keep_instead(*last, number, source, interface_id);
    }

    fn close(self, start: u64, boundaries: &mut EpochBoundaries) -> Result<ClosedEpoch, String> {
        // P18 : avant `finish`, qui consomme le décodeur.
        self.decoder.close_epoch(boundaries);
        let report = EpochReport {
            arrivals: self.packets.arrivals(),
            refused_kept: self.packets.refused(),
            unavailable: self.packets.unavailable(),
            refused_keepalives: self.refused_keepalives,
            refused_flow_packets: self.refused_flow_packets,
            refused_rtp_packets: self.decoder.refused_rtp_flow_packets(),
            dropped_events: self.dropped_events,
            transport_errors: self.decoder.transport_errors() as u64,
            ipsec: self.decoder.ipsec(),
        };
        let mut events = self.events;
        self.decoder.finish(|event| {
            events.push(event);
            Ok(())
        })?;
        events.extend(self.flows.finish());
        events.extend(self.keepalives.finish());
        Ok(ClosedEpoch {
            start,
            capture_id: self.capture_id,
            path: self.path,
            events,
            packets: self.packets,
            report,
        })
    }
}

//! X5-a (ordre #13 7337502207) — écrivain d'époques N3 en ligne : les paquets
//! d'une source passent par `InlineN3`, et chaque époque close est écrite par
//! `write_epoch_within` sous les plafonds de la sonde.
//!
//! Chaque issue est comptée ; l'échec d'une époque n'arrête pas les suivantes.
//! Une erreur de la source termine l'écrivain, qui le dit : il ne repasse
//! jamais pour inactif. Le démarrage d'une sonde est
//! `CaptureManager::start_inline_n3_probe` (X5-d3a) ; rien ne l'appelle encore
//! hors des tests (X5-d3b).

use crate::n3_epoch::EpochConfig;
use crate::n3_epoch_file::remove_stale_temporaries;
use crate::n3_epoch_store::{remaining_pcap_bytes, write_epoch_within, EpochOutcome};
use crate::n3_inline::InlineN3Limits;
use crate::n3_inline::{ClosedEpoch, InlineN3};
use crate::packet_source::{PacketSource, PollOutcome, SourcePacket};
use event_schema::{ProbeStamp, PseudonymKey};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// X5-d1 (A1, CLAUDE1 7337331319) — verrou de l'écrivain d'un répertoire
/// d'époques, distinct de celui du worker de lecture : le lecteur ne le prend
/// jamais, et ne nettoie plus rien.
pub struct WriterLock {
    _file: std::fs::File,
}

impl WriterLock {
    /// Nom du verrou sous le répertoire d'époques ; ce n'est pas un fichier
    /// d'époque.
    pub const FILE: &'static str = ".writer.lock";

    /// Tenu ailleurs : `N3_WRITER_LOCK_HELD`, sans attente.
    pub fn acquire(directory: &Path) -> Result<Self, String> {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(directory.join(Self::FILE))
            .map_err(|error| format!("N3_WRITER_LOCK_OPEN: {error}"))?;
        // SAFETY : descripteur ouvert ci-dessus, tenu par `file`.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(Self { _file: file });
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
            return Err("N3_WRITER_LOCK_HELD".into());
        }
        Err(format!("N3_WRITER_LOCK_FLOCK: {error}"))
    }
}

/// Plafonds d'écriture d'une sonde.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WriterLimits {
    /// E3 — octets de pcapng que la sonde écrit en tout ; au-delà, le pcapng
    /// d'une époque n'est pas écrit, ses événements le sont.
    pub pcap_bytes: u64,
    /// P24 — octets d'événements par époque.
    pub event_bytes: u64,
}

/// Comptes de l'écrivain ; aucun ne s'additionne à un autre.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct WriterCounters {
    /// Paquets remis par la source.
    pub packets: u64,
    /// Paquets que l'assemblage a rendus en erreur (B, 7337331319).
    pub packet_errors: u64,
    /// Époques écrites entières.
    pub epochs_written: u64,
    /// Époques sans événement : rien d'écrit.
    pub epochs_empty: u64,
    /// Époques coupées au plafond d'événements.
    pub epochs_capped: u64,
    /// Événements refusés par ce plafond.
    pub refused_events: u64,
    /// Époques écrites sans leur pcapng (plafond de la sonde).
    pub pcap_not_written: u64,
    /// Époques dont un fichier existait déjà (E1).
    pub lost_to_restart: u64,
    /// Époques que l'assemblage n'a pas pu clore.
    pub epoch_errors: u64,
    /// Échecs d'écriture, par code.
    pub write_errors: BTreeMap<String, u64>,
    /// Octets de pcapng écrits.
    pub pcap_bytes: u64,
    /// X5-d1 — provisoires d'un arrêt brutal retirés au démarrage.
    pub temporaries_removed: usize,
}

/// État de l'écrivain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WriterState {
    Running,
    /// Source épuisée (rejeu) : toutes les époques sont closes.
    Ended,
    /// Erreur de la source (P7) : toutes les époques sont closes, plus rien
    /// n'est lu.
    Terminated(String),
    /// X5-d2 — arrêt demandé : toutes les époques sont closes et écrites.
    Stopped,
}

/// X5-c (ordre #13 7337502207) — état publié de l'écrivain, pour `/health`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct WriterStatus {
    /// `running`, `ended`, `stopped` ou `terminated` ; `stale` à la lecture
    /// d'un `running` muet depuis plus de `WRITER_STALE_MS` (X5-d2).
    pub state: &'static str,
    /// Erreur de la source qui l'a terminé.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub counters: WriterCounters,
    /// X5-d2 — heure de la publication, en millisecondes UTC.
    pub updated_at_ms: u64,
}

/// X5-d2 (CLAUDE1 7337795570) — au-delà, un écrivain `running` qui ne publie
/// plus est montré `stale` : son fil est bloqué ou mort.
pub const WRITER_STALE_MS: u64 = 60_000;

impl WriterStatus {
    /// L'état tel qu'il se lit à `now_ms`.
    pub fn as_seen_at(self, now_ms: u64) -> Self {
        let mut status = self;
        let silent = now_ms.saturating_sub(status.updated_at_ms);
        if status.state == "running" && silent > WRITER_STALE_MS {
            status.state = "stale";
        }
        status
    }
}

/// X5-d2 — millisecondes d'une heure en nanosecondes ; avant 1970 : zéro.
pub fn millis(now_ns: i128) -> u64 {
    u64::try_from(now_ns / 1_000_000).unwrap_or(0)
}

/// X5-d3a (ordre #13 7337502207) — une sonde N3 en ligne à démarrer.
#[derive(Clone, Debug)]
pub struct InlineN3ProbePlan {
    pub probe_id: String,
    /// Interface miroir lue (P7).
    pub device: String,
    /// Plan GTP-U : `N3`, `S1-U` ou `S5-U`.
    pub interface: String,
    /// Racine des interfaces (`/sys/class/net` ; un banc la remplace).
    pub sys_class_net: PathBuf,
    pub epoch: EpochConfig,
    pub inline: InlineN3Limits,
    pub writer: WriterLimits,
    pub timing: WriterTiming,
}

/// X5-d3b2b — écrivain déclaré d'une sonde N3 en ligne (`polaris.toml`,
/// `inline_writer = true`), validé par son chargeur.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InlineWriterDecl {
    /// Interface miroir lue.
    pub device: String,
    /// Plan GTP-U de l'interface.
    pub interface: String,
    /// E3 — octets de pcapng de la sonde, à vie (E2 : rien n'est supprimé).
    pub pcap_bytes: u64,
}

/// X5-d3b2b — plan d'une sonde déclarée : délais et plafonds de production.
pub fn declared_plan(probe_id: &str, decl: &InlineWriterDecl, sys: &Path) -> InlineN3ProbePlan {
    let events = crate::InlineN3ImportLimits::default().max_written_event_bytes;
    InlineN3ProbePlan {
        probe_id: probe_id.into(),
        device: decl.device.clone(),
        interface: decl.interface.clone(),
        sys_class_net: sys.to_path_buf(),
        epoch: EpochConfig::default(),
        inline: InlineN3Limits::default(),
        writer: WriterLimits {
            pcap_bytes: decl.pcap_bytes,
            event_bytes: events,
        },
        timing: WriterTiming {
            poll: Duration::from_secs(1),
            lock_wait: Duration::from_secs(30),
            lock_retry: Duration::from_millis(100),
        },
    }
}

/// X5-d3b2c (CLAUDE1 7338617113) — groupe `PACKET_FANOUT` d'une sonde.
/// `try_open` le pose toujours, et un identifiant de groupe vaut pour tout
/// l'espace réseau : deux sondes, ou un autre outil, ne doivent pas en
/// partager un. FNV-1a 32 bits du nom, replié sur 16 bits, jamais 0.
pub fn inline_fanout_id(probe_id: &str) -> u16 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in probe_id.bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    let folded = ((hash >> 16) ^ (hash & 0xffff)) as u16;
    folded.max(1)
}

/// X5-d3b2b — ouverture AF_PACKET (TPACKET_V3) de l'interface déclarée ;
/// demande CAP_NET_RAW. Horodatage noyau seulement (`hw_ptp` refusé au
/// chargement).
pub fn live_interface_opener(probe_id: &str, decl: &InlineWriterDecl) -> SourceOpener {
    use crate::capture_source::{LiveInterfaceSource, PacketFanoutMode, PacketFanoutParams};
    let (probe, decl) = (probe_id.to_owned(), decl.clone());
    Box::new(move || {
        let spec = crate::CaptureInterface {
            interface: decl.interface,
            role: None,
            device: decl.device,
            protocol: "GTP-U".into(),
            capture_point: "mirror".into(),
            bpf_filter: String::new(),
            available: true,
            operstate: "up".into(),
            reason: None,
        };
        // X5-d3b2c — groupe propre à la sonde : `try_open` le pose toujours.
        let fanout = PacketFanoutParams {
            fanout_id: inline_fanout_id(&probe),
            mode: PacketFanoutMode::Hash,
        };
        let params = crate::capture_source::Tpacketv3Params::default();
        let mut source = LiveInterfaceSource::new(probe, spec, params, fanout, false, None);
        source
            .try_open()
            .map_err(|error| format!("LIVE_SOURCE_OPEN: {error}"))?;
        let source: Box<dyn PacketSource + Send> = Box::new(source);
        Ok(source)
    })
}

/// X5-d3b (CLAUDE1 7338156561) — un tour de lecture reste loin de
/// `WRITER_STALE_MS` : sinon un écrivain sain se lirait `stale`.
pub const MAX_WRITER_POLL: Duration = Duration::from_secs(30);

impl InlineN3ProbePlan {
    /// X5-d3b — refus d'un plan dont l'écrivain paraîtrait muet.
    pub fn validate(&self) -> Result<(), String> {
        if self.timing.poll >= MAX_WRITER_POLL {
            return Err("N3_WRITER_POLL".into());
        }
        Ok(())
    }
}

/// X5-d3a — ouverture de la source d'une sonde, dans le fil qui démarre.
pub type SourceOpener = Box<dyn FnOnce() -> Result<Box<dyn PacketSource + Send>, String> + Send>;

/// X5-d3a (P7, R4) — une sonde N3 en ligne ne lit qu'une interface miroir :
/// jamais un pont (`bridge/`), un port de pont (`brport/`), une interface
/// asservie (`master`) ni un pont du lab (`br-oiran-*`), qui portent du
/// trafic de transit. Lu sous `sys_class_net`.
pub fn check_mirror(sys_class_net: &Path, device: &str) -> Result<(), String> {
    let unusable = device.is_empty() || device.starts_with('.') || device.contains('/');
    if unusable {
        return Err(format!("N3_SOURCE_DEVICE: {device:?}"));
    }
    let refused = |why: &str| Err(format!("N3_SOURCE_NOT_MIRROR: {device} ({why})"));
    if device.starts_with("br-oiran-") {
        return refused("pont du lab");
    }
    let directory = sys_class_net.join(device);
    if directory.symlink_metadata().is_err() {
        return Err(format!("N3_SOURCE_DEVICE: {device:?}"));
    }
    let links = [
        ("bridge", "pont"),
        ("brport", "port de pont"),
        ("master", "asservie"),
    ];
    for (entry, why) in links {
        if directory.join(entry).symlink_metadata().is_ok() {
            return refused(why);
        }
    }
    // X5-d3b2 (CLAUDE1 7338319035 §1) — ARPHRD_ETHER seulement : l'écrivain
    // décode un en-tête Ethernet.
    let kind = std::fs::read_to_string(directory.join("type")).unwrap_or_default();
    if kind.trim() != "1" {
        return Err(format!("N3_SOURCE_LINK: {device} ({})", kind.trim()));
    }
    Ok(())
}

/// X5-d2 — délais d'un écrivain.
#[derive(Clone, Copy, Debug)]
pub struct WriterTiming {
    /// Attente d'un tour de lecture.
    pub poll: Duration,
    /// Attente du verrou que tient encore l'écrivain précédent.
    pub lock_wait: Duration,
    /// Entre deux essais du verrou.
    pub lock_retry: Duration,
}

/// X5-d2 (CLAUDE1 7337795570, 7337998254) — fait tourner un écrivain jusqu'à
/// la fin de sa source, son arrêt (`stop`) ou sa panique, et publie son état
/// à chaque tour, avec l'heure. `open` est réessayé tant que l'écrivain
/// précédent tient le verrou, au plus `lock_wait` ; rien n'est publié avant
/// que le verrou soit pris, et le dernier état est publié avant qu'il soit
/// rendu : l'état publié n'est jamais celui de deux écrivains. Rend le dernier
/// état publié, ou le refus d'ouverture, à l'appelant de le dire.
pub fn run_writer(
    open: &mut dyn FnMut() -> Result<EpochWriter, String>,
    source: &mut dyn PacketSource,
    publish: &mut dyn FnMut(WriterStatus),
    stop: &AtomicBool,
    now_ns: &dyn Fn() -> i128,
    timing: WriterTiming,
) -> Result<WriterStatus, String> {
    let deadline = Instant::now() + timing.lock_wait;
    let mut writer = loop {
        match open() {
            Ok(writer) => break writer,
            Err(error)
                if error == "N3_WRITER_LOCK_HELD"
                    && Instant::now() < deadline
                    && !stop.load(Ordering::Acquire) =>
            {
                std::thread::sleep(timing.lock_retry);
            }
            Err(error) => return Err(error),
        }
    };
    loop {
        if stop.load(Ordering::Acquire) {
            writer.stop();
        } else {
            let turn = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                writer.step(source, timing.poll, now_ns);
            }));
            // L'état de l'assemblage n'est plus sûr : rien n'est plus écrit.
            if turn.is_err() {
                let mut status = writer.status_at(now_ns());
                status.state = "terminated";
                status.error = Some("N3_WRITER_PANIC".into());
                publish(status.clone());
                return Ok(status);
            }
        }
        let status = writer.status_at(now_ns());
        publish(status.clone());
        if writer.state != WriterState::Running {
            return Ok(status);
        }
    }
}

/// Écrivain d'une sonde N3 en ligne.
pub struct EpochWriter {
    inline: InlineN3,
    events_dir: PathBuf,
    stamp: ProbeStamp,
    key: Arc<PseudonymKey>,
    limits: WriterLimits,
    counters: WriterCounters,
    state: WriterState,
    /// X5-d1 — tenu toute la vie de l'écrivain de production.
    lock: Option<WriterLock>,
}

impl EpochWriter {
    pub fn new(
        inline: InlineN3,
        events_dir: PathBuf,
        stamp: ProbeStamp,
        key: Arc<PseudonymKey>,
        limits: WriterLimits,
    ) -> Result<Self, String> {
        // Une source ne dit pas l'interface de ses paquets (CLAUDE1 7337733525).
        if inline.interfaces() != 1 {
            return Err("N3_WRITER_INTERFACES".into());
        }
        Ok(Self {
            inline,
            events_dir,
            stamp,
            key,
            limits,
            counters: WriterCounters::default(),
            state: WriterState::Running,
            lock: None,
        })
    }

    /// X5-d1 (A1, E3) — écrivain de production : prend le verrou d'écrivain de
    /// `events_dir`, retire seul les provisoires qu'un arrêt brutal a laissés,
    /// et reprend le budget pcapng de la sonde là où les fichiers présents
    /// l'ont laissé.
    pub fn start(
        inline: InlineN3,
        events_dir: PathBuf,
        stamp: ProbeStamp,
        key: Arc<PseudonymKey>,
        limits: WriterLimits,
    ) -> Result<Self, String> {
        let lock = WriterLock::acquire(&events_dir)?;
        let failed = |error: std::io::Error| format!("N3_WRITER_CLEAN: {error}");
        let mut removed = remove_stale_temporaries(&events_dir).map_err(failed)?;
        let pcap_dir = inline.pcap_dir().to_path_buf();
        if pcap_dir != events_dir {
            removed += remove_stale_temporaries(&pcap_dir).map_err(failed)?;
        }
        let mut limits = limits;
        limits.pcap_bytes = remaining_pcap_bytes(&pcap_dir, limits.pcap_bytes)?;
        let mut writer = Self::new(inline, events_dir, stamp, key, limits)?;
        writer.counters.temporaries_removed = removed;
        writer.lock = Some(lock);
        Ok(writer)
    }

    /// Plafonds en vigueur.
    pub fn limits(&self) -> WriterLimits {
        self.limits
    }

    /// Verrou d'écrivain tenu.
    pub fn holds_lock(&self) -> bool {
        self.lock.is_some()
    }

    pub fn counters(&self) -> &WriterCounters {
        &self.counters
    }

    pub fn state(&self) -> &WriterState {
        &self.state
    }

    pub fn status(&self) -> WriterStatus {
        let (state, error) = match &self.state {
            WriterState::Running => ("running", None),
            WriterState::Ended => ("ended", None),
            WriterState::Terminated(error) => ("terminated", Some(error.clone())),
            WriterState::Stopped => ("stopped", None),
        };
        WriterStatus {
            state,
            error,
            counters: self.counters.clone(),
            updated_at_ms: 0,
        }
    }

    /// X5-d2 — l'état, daté de `now_ns`.
    pub fn status_at(&self, now_ns: i128) -> WriterStatus {
        let mut status = self.status();
        status.updated_at_ms = millis(now_ns);
        status
    }

    /// X5-d2 — arrêt demandé : clôt et écrit toutes les époques ouvertes.
    pub fn stop(&mut self) {
        if self.state == WriterState::Running {
            self.state = WriterState::Stopped;
            let closed = self.inline.close_all();
            self.write(closed);
        }
    }

    pub fn inline(&self) -> &InlineN3 {
        &self.inline
    }

    /// Un tour : lit la source au plus `timeout`, puis écrit les époques
    /// échues. `now_ns` donne l'heure de la sonde. Sans effet hors `Running`.
    pub fn step(
        &mut self,
        source: &mut dyn PacketSource,
        timeout: Duration,
        now_ns: &dyn Fn() -> i128,
    ) -> &WriterState {
        if self.state != WriterState::Running {
            return &self.state;
        }
        let (inline, key, counters) = (&mut self.inline, &self.key, &mut self.counters);
        // L'erreur d'un paquet est comptée et n'interrompt pas le lot : un puits
        // en erreur ferait rendre le bloc au noyau sans le relire.
        let polled = source.poll(timeout, &mut |packet: SourcePacket<'_>| {
            counters.packets += 1;
            if inline.on_packet(&packet, 0, now_ns(), key).is_err() {
                counters.packet_errors += 1;
            }
            Ok(())
        });
        let closed = match polled {
            Ok(PollOutcome::Packets(_)) => self.inline.close_due(),
            Ok(PollOutcome::Idle) => {
                self.inline.source_idle(now_ns());
                self.inline.close_due()
            }
            Ok(PollOutcome::Ended) => {
                self.state = WriterState::Ended;
                self.inline.close_all()
            }
            Err(error) => {
                self.state = WriterState::Terminated(error);
                self.inline.close_all()
            }
        };
        self.write(closed);
        &self.state
    }

    fn write(&mut self, closed: Vec<Result<ClosedEpoch, String>>) {
        for epoch in closed {
            let Ok(epoch) = epoch else {
                self.counters.epoch_errors += 1;
                continue;
            };
            let pcap_budget = self
                .limits
                .pcap_bytes
                .saturating_sub(self.counters.pcap_bytes);
            let outcome = write_epoch_within(
                &epoch,
                &self.events_dir,
                &self.stamp,
                pcap_budget,
                self.limits.event_bytes,
            );
            let counters = &mut self.counters;
            let pcap = match outcome {
                Ok(EpochOutcome::Written { pcap_bytes, .. }) => {
                    counters.epochs_written += 1;
                    Some(pcap_bytes)
                }
                Ok(EpochOutcome::Capped {
                    pcap_bytes,
                    event_bytes,
                    refused_events,
                }) => {
                    counters.epochs_capped += 1;
                    counters.refused_events += refused_events as u64;
                    // Aucun événement gardé : aucun fichier, rien à citer.
                    (event_bytes > 0).then_some(pcap_bytes)
                }
                Ok(EpochOutcome::Empty) => {
                    counters.epochs_empty += 1;
                    None
                }
                Ok(EpochOutcome::LostToRestart) => {
                    counters.lost_to_restart += 1;
                    None
                }
                Err(error) => {
                    let code = error.split(':').next().unwrap_or_default().to_owned();
                    *counters.write_errors.entry(code).or_insert(0) += 1;
                    None
                }
            };
            match pcap {
                Some(Some(bytes)) => counters.pcap_bytes += bytes,
                Some(None) => counters.pcap_not_written += 1,
                None => {}
            }
        }
    }
}

//! X4b-2 (chantier X, ordre #13 7329733226) — socket AF_XDP en mode copie,
//! source de paquets. Écriture seule : rien ne l'ouvre, rien n'attache.
//!
//! * Refusée sans `mirror` déclaré : XDP consomme ce qu'il redirige (P1). Une
//!   déclaration n'est pas une preuve (R4).
//! * Sans programme XDP qui redirige vers elle (X4b-3), une socket ouverte ne
//!   reçoit rien, sans erreur.
//! * Chaque lot a sa propre heure, lue avant lui ; un lot est borné.
//! * Réveil du noyau : chaque lecture commence par `poll(2)`, qui réveille la
//!   réception quand le noyau le demande (`XDP_USE_NEED_WAKEUP`).
//! * Un paquet plus long qu'une trame n'arrive jamais tronqué : le noyau le
//!   jette et le compte (`rx_dropped`).

use crate::packet_source::{poll_failure, PacketSink, PacketSource, PollOutcome, SourceCounters};
use crate::xsk_ring::{RingPointers, UmemPointers, XskCounters, XskReceiver};
use std::io::Error;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// `AF_XDP` (absent de `libc` hors glibc).
const AF_XDP: libc::c_int = 44;
/// Paquets lus sous une même heure.
pub const XSK_BATCH: usize = 64;

#[derive(Clone, Debug)]
pub struct XskConfig {
    pub device: String,
    pub queue: u32,
    /// Interface miroir déclarée ; sans elle, refus.
    pub mirror: bool,
    /// Entrées des anneaux et trames de l'UMEM, une puissance de deux.
    pub frames: u32,
    /// 2 048 ou 4 096.
    pub frame_bytes: u32,
}

#[derive(Debug)]
pub enum XskError {
    /// Configuration refusée.
    Config(&'static str),
    Interface,
    /// Appel système en échec.
    Call(&'static str, Error),
    /// Le noyau répond sous une forme que ce code ne lit pas.
    Kernel(&'static str),
}

impl std::fmt::Display for XskError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(code) | Self::Kernel(code) => f.write_str(code),
            Self::Interface => f.write_str("XSK_INTERFACE_NOT_FOUND"),
            Self::Call(code, error) => write!(f, "{code}: {error}"),
        }
    }
}

impl XskConfig {
    pub fn validate(&self) -> Result<(), XskError> {
        if !self.mirror {
            return Err(XskError::Config("XSK_NOT_A_MIRROR"));
        }
        if !self.frames.is_power_of_two() || !(64..=65_536).contains(&self.frames) {
            return Err(XskError::Config("XSK_FRAMES"));
        }
        if !matches!(self.frame_bytes, 2_048 | 4_096) {
            return Err(XskError::Config("XSK_FRAME_BYTES"));
        }
        Ok(())
    }
}

/// Repli sur AF_PACKET (X3) : seulement quand le noyau ou le pilote ne sait pas
/// faire. Un refus de configuration, une interface absente ou un manque de
/// droits ne se contournent pas.
pub fn fallback_reason(error: &XskError) -> Option<&'static str> {
    match error {
        XskError::Kernel(code) => Some(code),
        XskError::Call(code, error) => match error.raw_os_error()? {
            libc::EAFNOSUPPORT | libc::EOPNOTSUPP | libc::ENOPROTOOPT => Some(code),
            _ => None,
        },
        XskError::Config(_) | XskError::Interface => None,
    }
}

/// Octets à projeter pour un anneau de `entries` entrées de `bytes` octets ;
/// refuse un emplacement que l'anneau ne peut pas lire.
fn ring_length(
    offset: &libc::xdp_ring_offset,
    entries: u32,
    bytes: usize,
) -> Result<usize, XskError> {
    let end = |at: u64, length: u64| at.checked_add(length);
    let entries_end = end(offset.desc, u64::from(entries) * bytes as u64);
    let length = [
        end(offset.producer, 4),
        end(offset.consumer, 4),
        entries_end,
    ]
    .into_iter()
    .collect::<Option<Vec<_>>>()
    .and_then(|ends| ends.into_iter().max())
    .and_then(|length| usize::try_from(length).ok());
    let aligned = offset.producer % 4 == 0 && offset.consumer % 4 == 0 && offset.desc % 8 == 0;
    // Plus d'un gibioctet : le noyau ne répond pas cela.
    match length {
        Some(length) if aligned && length <= 1 << 30 => Ok(length),
        _ => Err(XskError::Kernel("XSK_MMAP_OFFSETS")),
    }
}

/// Paquets perdus. `rx_fill_ring_empty_descs` n'est pas ajouté : en mode copie,
/// le même paquet est déjà dans `rx_dropped`.
fn lost(statistics: &libc::xdp_statistics) -> u64 {
    statistics
        .rx_dropped
        .saturating_add(statistics.rx_ring_full)
}

/// Lit par lots, chacun sous sa propre heure ; un lot incomplet dit l'anneau
/// vide. Au plus `batches` lots, pour rendre la main.
fn drain_batches(
    batches: usize,
    read: &mut dyn FnMut(i128) -> Result<usize, String>,
    clock: &mut dyn FnMut() -> i128,
) -> Result<usize, String> {
    let mut total = 0;
    for _ in 0..batches {
        let packets = read(clock())?;
        total += packets;
        if packets < XSK_BATCH {
            break;
        }
    }
    Ok(total)
}

/// Projection mémoire, rendue à la destruction.
struct Mapping {
    address: *mut u8,
    length: usize,
}

impl Mapping {
    fn new(
        length: usize,
        flags: libc::c_int,
        fd: libc::c_int,
        offset: libc::off_t,
        code: &'static str,
    ) -> Result<Self, XskError> {
        // SAFETY : adresse choisie par le noyau ; les arguments ne touchent
        // aucune mémoire existante.
        let address = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                length,
                libc::PROT_READ | libc::PROT_WRITE,
                flags | libc::MAP_POPULATE,
                fd,
                offset,
            )
        };
        if address == libc::MAP_FAILED {
            return Err(XskError::Call(code, Error::last_os_error()));
        }
        Ok(Self {
            address: address.cast(),
            length,
        })
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY : projection rendue par `mmap`, de cette longueur.
        unsafe { libc::munmap(self.address.cast(), self.length) };
    }
}

fn set_option<T>(
    fd: &OwnedFd,
    option: libc::c_int,
    value: &T,
    code: &'static str,
) -> Result<(), XskError> {
    // SAFETY : `value` vit pendant l'appel ; le noyau en lit au plus sa taille.
    let done = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_XDP,
            option,
            (value as *const T).cast(),
            std::mem::size_of::<T>() as libc::socklen_t,
        )
    };
    match done {
        0 => Ok(()),
        _ => Err(XskError::Call(code, Error::last_os_error())),
    }
}

/// Lit une structure C d'entiers ; rend aussi les octets écrits par le noyau.
///
/// # Safety
///
/// `T` ne contient que des entiers : toute suite d'octets y est valide.
unsafe fn get_option<T>(
    fd: &OwnedFd,
    option: libc::c_int,
    code: &'static str,
) -> Result<(T, usize), XskError> {
    let mut value = std::mem::MaybeUninit::<T>::zeroed();
    let mut length = std::mem::size_of::<T>() as libc::socklen_t;
    let done = libc::getsockopt(
        fd.as_raw_fd(),
        libc::SOL_XDP,
        option,
        value.as_mut_ptr().cast(),
        &mut length,
    );
    match done {
        0 => Ok((value.assume_init(), length as usize)),
        _ => Err(XskError::Call(code, Error::last_os_error())),
    }
}

/// Socket XSK ouverte. L'ordre des champs est celui de leur destruction : le
/// récepteur, la socket, puis les projections.
pub struct XskSource {
    receiver: XskReceiver,
    fd: OwnedFd,
    batches: usize,
    counters: SourceCounters,
    _rings: [Mapping; 2],
    _umem: Mapping,
}

// SAFETY : les projections ne sont accédées que par `&mut XskSource`, et le
// récepteur ne partage pas ses pointeurs.
unsafe impl Send for XskSource {}

impl XskSource {
    /// Ouvre et lie la socket, en mode copie. N'attache aucun programme, et ne
    /// l'inscrit dans aucune carte.
    pub fn open(config: &XskConfig) -> Result<Self, XskError> {
        config.validate()?;
        // X4b-3 (R4) — la déclaration ne suffit pas : ni pont ni port de pont.
        let net = std::path::Path::new("/sys/class/net");
        crate::xsk_map::check_mirror(net, &config.device).map_err(XskError::Config)?;
        let name = std::ffi::CString::new(config.device.as_str());
        let name = name.map_err(|_| XskError::Interface)?;
        // SAFETY : nom terminé par un zéro, vivant pendant l'appel.
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(XskError::Interface);
        }
        // SAFETY : descripteur neuf, un seul propriétaire.
        let fd = unsafe {
            let fd = libc::socket(AF_XDP, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0);
            if fd < 0 {
                return Err(XskError::Call("XSK_SOCKET", Error::last_os_error()));
            }
            OwnedFd::from_raw_fd(fd)
        };
        let umem_bytes = config.frames as usize * config.frame_bytes as usize;
        let private = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
        let umem = Mapping::new(umem_bytes, private, -1, 0, "XSK_UMEM_MMAP")?;
        // SAFETY : structure C d'entiers.
        let mut registration: libc::xdp_umem_reg = unsafe { std::mem::zeroed() };
        registration.addr = umem.address as u64;
        registration.len = umem_bytes as u64;
        registration.chunk_size = config.frame_bytes;
        set_option(&fd, libc::XDP_UMEM_REG, &registration, "XSK_UMEM_REG")?;
        // L'anneau de fin d'émission est exigé par `bind`, jamais projeté : rien
        // n'est émis.
        for (option, code) in [
            (libc::XDP_UMEM_FILL_RING, "XSK_FILL_RING"),
            (libc::XDP_UMEM_COMPLETION_RING, "XSK_COMPLETION_RING"),
            (libc::XDP_RX_RING, "XSK_RX_RING"),
        ] {
            set_option(&fd, option, &config.frames, code)?;
        }
        // SAFETY : structure C d'entiers.
        let (offsets, length) = unsafe {
            get_option::<libc::xdp_mmap_offsets>(&fd, libc::XDP_MMAP_OFFSETS, "XSK_MMAP_OFFSETS")?
        };
        // Plus court : noyau d'avant les drapeaux d'anneau, autre disposition.
        if length != std::mem::size_of::<libc::xdp_mmap_offsets>() {
            return Err(XskError::Kernel("XSK_MMAP_OFFSETS"));
        }
        let ring = |offset: &libc::xdp_ring_offset, bytes, page: libc::off_t, code| {
            let length = ring_length(offset, config.frames, bytes)?;
            let mapping = Mapping::new(length, libc::MAP_SHARED, fd.as_raw_fd(), page, code)?;
            let at = |offset: u64| mapping.address.wrapping_add(offset as usize);
            let pointers = RingPointers {
                producer: at(offset.producer).cast(),
                consumer: at(offset.consumer).cast(),
                entries: at(offset.desc),
                size: config.frames,
            };
            Ok::<_, XskError>((mapping, pointers))
        };
        let (rx_map, rx) = ring(&offsets.rx, 16, libc::XDP_PGOFF_RX_RING, "XSK_RX_MMAP")?;
        let fill_page = libc::XDP_UMEM_PGOFF_FILL_RING as libc::off_t;
        let (fill_map, fill) = ring(&offsets.fr, 8, fill_page, "XSK_FILL_MMAP")?;
        let pointers = UmemPointers {
            base: umem.address,
            frame_bytes: config.frame_bytes,
            frames: config.frames,
        };
        // SAFETY : anneaux projetés de longueur et d'alignement contrôlés, UMEM
        // de cette taille ; les projections vivent plus que le récepteur
        // (ordre des champs), nul autre code n'y accède.
        let receiver = unsafe { XskReceiver::from_raw(rx, fill, pointers) };
        let receiver = receiver.map_err(XskError::Config)?;
        // SAFETY : structure C d'entiers.
        let mut address: libc::sockaddr_xdp = unsafe { std::mem::zeroed() };
        address.sxdp_family = AF_XDP as u16;
        address.sxdp_flags = libc::XDP_COPY | libc::XDP_USE_NEED_WAKEUP;
        address.sxdp_ifindex = index;
        address.sxdp_queue_id = config.queue;
        // SAFETY : adresse vivante, de la taille annoncée.
        let bound = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                std::ptr::addr_of!(address).cast(),
                std::mem::size_of::<libc::sockaddr_xdp>() as libc::socklen_t,
            )
        };
        if bound != 0 {
            return Err(XskError::Call("XSK_BIND", Error::last_os_error()));
        }
        Ok(Self {
            receiver,
            fd,
            batches: (config.frames as usize).div_ceil(XSK_BATCH),
            counters: SourceCounters::default(),
            _rings: [rx_map, fill_map],
            _umem: umem,
        })
    }

    /// Descripteur à inscrire dans `xsks` (X4b-3).
    pub fn socket(&self) -> std::os::fd::RawFd {
        self.fd.as_raw_fd()
    }

    pub fn refusals(&self) -> XskCounters {
        self.receiver.counters()
    }
}

fn now_ns() -> i128 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |elapsed| elapsed.as_nanos() as i128)
}

impl PacketSource for XskSource {
    fn poll(
        &mut self,
        timeout: Duration,
        sink: &mut PacketSink<'_>,
    ) -> Result<PollOutcome, String> {
        let mut descriptor = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let millis = timeout.as_millis().min(i32::MAX as u128) as i32;
        // SAFETY : un descripteur, vivant pendant l'appel.
        let ready = unsafe { libc::poll(&mut descriptor, 1, millis) };
        if ready < 0 {
            let error = Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(format!("XSK_POLL: {error}"));
            }
            // Interrompu : l'anneau est lu quand même (contrat d'`Idle`, X3d).
            descriptor.revents = 0;
        }
        let (receiver, counters) = (&mut self.receiver, &mut self.counters);
        let mut read = |now: i128| receiver.drain(XSK_BATCH, now, counters, &mut *sink);
        let packets = drain_batches(self.batches, &mut read, &mut now_ns)?;
        // Les paquets prêts d'abord, puis l'erreur de la socket : jamais `Idle`.
        if let Some(event) = poll_failure(descriptor.revents) {
            return Err(format!("XSK_SOCKET: {event}"));
        }
        Ok(match packets {
            0 => PollOutcome::Idle,
            packets => PollOutcome::Packets(packets),
        })
    }

    fn counters(&mut self) -> SourceCounters {
        // SAFETY : structure C d'entiers ; les champs qu'un vieux noyau n'écrit
        // pas restent à zéro. Compteurs cumulés depuis l'ouverture.
        let statistics = unsafe {
            get_option::<libc::xdp_statistics>(&self.fd, libc::XDP_STATISTICS, "XSK_STATISTICS")
        };
        if let Ok((statistics, _)) = statistics {
            self.counters.kernel_drops = lost(&statistics);
        }
        self.counters
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> XskConfig {
        XskConfig {
            device: "mirror0".into(),
            queue: 0,
            mirror: true,
            frames: 4_096,
            frame_bytes: 2_048,
        }
    }

    fn refused(change: fn(&mut XskConfig)) -> String {
        let mut config = config();
        change(&mut config);
        config
            .validate()
            .err()
            .map_or_else(String::new, |e| e.to_string())
    }

    /// Sans miroir déclaré, ou à des tailles impossibles : refus, avant tout
    /// appel système, et sans repli.
    #[test]
    fn a_socket_needs_a_declared_mirror_x4b2() {
        assert!(config().validate().is_ok());
        assert_eq!(refused(|config| config.mirror = false), "XSK_NOT_A_MIRROR");
        assert_eq!(refused(|config| config.frames = 100), "XSK_FRAMES");
        assert_eq!(refused(|config| config.frames = 32), "XSK_FRAMES");
        assert_eq!(
            refused(|config| config.frame_bytes = 1_024),
            "XSK_FRAME_BYTES"
        );
        let mut unmirrored = config();
        unmirrored.mirror = false;
        let error = XskSource::open(&unmirrored).err().expect("refus");
        assert_eq!(error.to_string(), "XSK_NOT_A_MIRROR");
        assert_eq!(fallback_reason(&error), None);
        // X4b-3 — déclarée, mais absente de l'espace réseau : refus, sans repli.
        let mut absent = config();
        absent.device = "x4b3-absent0".into();
        let error = XskSource::open(&absent).err().expect("refus");
        assert_eq!(error.to_string(), "XSK_MIRROR_ABSENT");
        assert_eq!(fallback_reason(&error), None);
    }

    /// Repli seulement si le noyau ou le pilote ne sait pas faire : jamais pour
    /// une configuration, une interface absente ou un manque de droits.
    #[test]
    fn only_a_missing_feature_falls_back_x4b2() {
        let call = |code| XskError::Call("XSK_BIND", Error::from_raw_os_error(code));
        for code in [libc::EAFNOSUPPORT, libc::EOPNOTSUPP, libc::ENOPROTOOPT] {
            assert_eq!(fallback_reason(&call(code)), Some("XSK_BIND"));
        }
        for code in [
            libc::EPERM,
            libc::EACCES,
            libc::EBUSY,
            libc::EINVAL,
            libc::ENOBUFS,
        ] {
            assert_eq!(fallback_reason(&call(code)), None);
        }
        let kernel = XskError::Kernel("XSK_MMAP_OFFSETS");
        assert_eq!(fallback_reason(&kernel), Some("XSK_MMAP_OFFSETS"));
        assert_eq!(fallback_reason(&XskError::Interface), None);
    }

    /// Un emplacement d'anneau que ce code ne peut pas lire est refusé.
    #[test]
    fn a_ring_location_is_checked_x4b2() {
        let at = |producer, consumer, desc| libc::xdp_ring_offset {
            producer,
            consumer,
            desc,
            flags: 0,
        };
        let length = |offset| ring_length(&offset, 64, 16).ok();
        assert_eq!(length(at(0, 64, 320)), Some(320 + 1_024));
        assert_eq!(length(at(4_096, 64, 320)), Some(4_100));
        assert_eq!(length(at(2, 64, 320)), None);
        assert_eq!(length(at(0, 66, 320)), None);
        assert_eq!(length(at(0, 64, 324)), None);
        assert_eq!(length(at(0, 64, u64::MAX - 7)), None);
        assert_eq!(length(at(1 << 31, 64, 320)), None);
    }

    /// Un paquet perdu compte une fois.
    #[test]
    fn a_lost_packet_counts_once_x4b2() {
        let statistics = libc::xdp_statistics {
            rx_dropped: 3,
            rx_invalid_descs: 10,
            tx_invalid_descs: 10,
            rx_ring_full: 4,
            rx_fill_ring_empty_descs: 3,
            tx_ring_empty_descs: 10,
        };
        assert_eq!(lost(&statistics), 7);
    }

    /// Chaque lot a son heure ; un lot incomplet ou une erreur arrête, et le
    /// nombre de lots est borné.
    #[test]
    fn each_batch_has_its_own_time_x4b2() {
        let run = |sizes: &[Result<usize, String>], batches| {
            let (mut time, mut read) = (0, Vec::new());
            let result = drain_batches(
                batches,
                &mut |now| {
                    read.push(now);
                    sizes[read.len() - 1].clone()
                },
                &mut || {
                    time += 1;
                    time
                },
            );
            (result, read)
        };
        let full = Ok(XSK_BATCH);
        let sizes = [full.clone(), full.clone(), Ok(3), full.clone()];
        assert_eq!(run(&sizes, 10), (Ok(2 * XSK_BATCH + 3), vec![1, 2, 3]));
        assert_eq!(run(&sizes, 2), (Ok(2 * XSK_BATCH), vec![1, 2]));
        assert_eq!(run(&[Ok(0)], 10), (Ok(0), vec![1]));
        let failing = [full, Err("puits".to_owned())];
        assert_eq!(run(&failing, 10), (Err("puits".into()), vec![1, 2]));
    }
}

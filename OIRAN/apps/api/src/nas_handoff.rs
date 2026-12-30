//! 2.67.65 (cœur OIRAN-POLARIS #14 7699707754, 7700151361 ; accord de Sadok)
//! — les contextes NAS des flux continus survivent à `systemctl restart`.
//!
//! Sur SIGTERM, le processus les écrit dans un `memfd` (mémoire anonyme, aucun
//! chemin) et le confie au dépôt de descripteurs de systemd (`FDSTORE=1`) ; le
//! processus suivant le reçoit au démarrage, le remet à zéro, le vide, le ferme
//! et le retire du dépôt. Le contenu et ses contrôles sont dans
//! `decoder_nas::nas_keys::handoff`.
//!
//! **Fermé par défaut** : rien n'est créé si la machine a du swap (ou si on ne
//! peut pas le savoir), parce que ces pages pourraient aller sur disque pendant
//! que systemd les tient. Le journal ne porte que des comptes.
//!
//! Limites : `restart` seulement (ni `stop` puis `start`, ni crash, ni reboot) ;
//! le processus arrêté doit déjà avoir ce code.

use oiran_decode::nas_handoff::{self as contexts, HandoffCounts, SecretBytes};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::time::Duration;

const FD_NAME: &str = "oiran-nas-contexts";
/// Attente d'un commit de publication en cours (une écriture de fichier).
const COMMIT_WAIT: Duration = Duration::from_secs(5);
const BARRIER_WAIT_MS: i32 = 5_000;
/// Bien au-delà des plafonds de `nas_keys` ; au-delà, ce n'est pas le nôtre.
const MAX_BYTES: u64 = 256 * 1024 * 1024;

fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 { Err(io::Error::last_os_error()) } else { Ok(result) }
}

fn swap_total_kib(meminfo: &str) -> Option<u64> {
    let line = meminfo.lines().find_map(|line| line.strip_prefix("SwapTotal:"))?;
    line.strip_suffix("kB")?.trim().parse().ok()
}

/// La projection en mémoire d'un memfd, levée à la destruction.
struct Mapping {
    address: *mut libc::c_void,
    length: usize,
}

impl Mapping {
    fn of(fd: &OwnedFd, length: usize) -> io::Result<Self> {
        let address = unsafe {
            libc::mmap(std::ptr::null_mut(), length, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, fd.as_raw_fd(), 0)
        };
        if address == libc::MAP_FAILED { Err(io::Error::last_os_error()) } else { Ok(Self { address, length }) }
    }
    fn bytes(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.address.cast(), self.length) }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.address, self.length) };
    }
}

/// Un memfd du contenu donné, qui ne peut plus grandir. Il peut encore être
/// remis à zéro et réduit : c'est ce que fait le processus suivant.
fn sealed_memfd(content: &[u8]) -> io::Result<(OwnedFd, bool)> {
    let name = std::ffi::CString::new(FD_NAME).expect("no NUL");
    let fd = check(unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) })?;
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    check(unsafe { libc::ftruncate(fd.as_raw_fd(), content.len() as libc::off_t) })?;
    let mut mapping = Mapping::of(&fd, content.len())?;
    // En plus de l'absence de swap, sans s'y appuyer (limite de l'unité).
    let locked = unsafe { libc::mlock(mapping.address, mapping.length) } == 0;
    mapping.bytes().copy_from_slice(content);
    drop(mapping);
    check(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, libc::F_SEAL_GROW) })?;
    Ok((fd, locked))
}

/// Lit le memfd, puis le remet à zéro et le vide, quel que soit son contenu.
/// Un descripteur qui n'est pas un memfd n'est ni lu ni modifié.
fn take_memfd(fd: OwnedFd) -> Result<SecretBytes, &'static str> {
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS) } < 0 {
        return Err("not_a_memfd");
    }
    let file = std::fs::File::from(fd);
    let length = file.metadata().map_err(|_| "unreadable")?.len();
    if length == 0 {
        return Err("empty");
    }
    let fd = OwnedFd::from(file);
    let mut mapping = Mapping::of(&fd, length as usize).map_err(|_| "unreadable")?;
    let content = (length <= MAX_BYTES).then(|| {
        let mut content = SecretBytes::zeroed(length as usize);
        content.as_mut_slice().copy_from_slice(mapping.bytes());
        content
    });
    for byte in mapping.bytes() {
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    drop(mapping);
    check(unsafe { libc::ftruncate(fd.as_raw_fd(), 0) }).map_err(|_| "not_emptied")?;
    content.ok_or("too_large")
}

/// `sd_notify` avec descripteurs éventuels, sur la socket du gestionnaire.
pub(crate) fn notify(socket: &str, state: &str, fds: &[RawFd]) -> io::Result<()> {
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let path = socket.as_bytes();
    if path.is_empty() || path.len() >= address.sun_path.len() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for (slot, byte) in address.sun_path.iter_mut().zip(path) {
        *slot = *byte as libc::c_char;
    }
    if path[0] == b'@' {
        address.sun_path[0] = 0;
    }
    let fd = check(unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) })?;
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut part = libc::iovec { iov_base: state.as_ptr() as *mut libc::c_void, iov_len: state.len() };
    // Aligné pour `cmsghdr` ; assez grand pour un descripteur.
    let mut control = [0u64; 8];
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_name = (&mut address as *mut libc::sockaddr_un).cast();
    let terminator = usize::from(path[0] != b'@');
    message.msg_namelen = (std::mem::size_of::<libc::sa_family_t>() + path.len() + terminator) as libc::socklen_t;
    message.msg_iov = &mut part;
    message.msg_iovlen = 1;
    if let [sent] = fds {
        unsafe {
            let size = std::mem::size_of::<RawFd>() as libc::c_uint;
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = libc::CMSG_SPACE(size) as _;
            let header = libc::CMSG_FIRSTHDR(&message);
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN(size) as _;
            std::ptr::copy_nonoverlapping(sent, libc::CMSG_DATA(header).cast(), 1);
        }
    } else if !fds.is_empty() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let sent = unsafe { libc::sendmsg(fd.as_raw_fd(), &message, libc::MSG_NOSIGNAL) };
    if sent < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Attend que systemd ait traité les messages précédents (`BARRIER=1`) : il
/// rattache un message à l'unité par le processus qui l'a envoyé, qui doit
/// donc encore exister.
fn notify_barrier(socket: &str) -> io::Result<()> {
    let mut ends = [0; 2];
    check(unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) })?;
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
    notify(socket, "BARRIER=1", &[write.as_raw_fd()])?;
    drop(write);
    let mut poll = libc::pollfd { fd: read.as_raw_fd(), events: 0, revents: 0 };
    match check(unsafe { libc::poll(&mut poll, 1, BARRIER_WAIT_MS) })? {
        0 => Err(io::ErrorKind::TimedOut.into()),
        _ => Ok(()),
    }
}

/// Confie `export()` au dépôt de systemd. Aucun memfd n'est créé avant que le
/// swap ait été vérifié.
fn hand_over(
    meminfo: &str,
    socket: Option<&str>,
    export: impl FnOnce() -> Result<(SecretBytes, HandoffCounts), &'static str>,
) -> Result<(HandoffCounts, bool), &'static str> {
    match swap_total_kib(meminfo) {
        Some(0) => {}
        Some(_) => return Err("swap_present"),
        None => return Err("swap_unknown"),
    }
    let socket = socket.ok_or("no_service_manager")?;
    let (content, counts) = export()?;
    let (memfd, locked) = sealed_memfd(content.as_slice()).map_err(|_| "memfd_failed")?;
    drop(content);
    notify(socket, &format!("FDSTORE=1\nFDNAME={FD_NAME}"), &[memfd.as_raw_fd()]).map_err(|_| "notify_failed")?;
    notify_barrier(socket).map_err(|_| "service_manager_silent")?;
    Ok((counts, locked))
}

/// Sur SIGTERM, juste avant de sortir. Les publications ne peuvent plus être
/// validées après cet appel.
pub fn hand_over_before_exit() {
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let socket = std::env::var("NOTIFY_SOCKET").ok();
    let result = hand_over(&meminfo, socket.as_deref(), || {
        if !contexts::freeze_commits(COMMIT_WAIT) {
            return Err("commit_in_progress");
        }
        contexts::export().ok_or("nothing_to_hand_over")
    });
    match result {
        Ok((counts, locked)) => eprintln!(
            "{}",
            serde_json::json!({
                "event": "NAS_KEYS_HANDOFF_STORED", "k_seaf": counts.k_seaf, "k_asme": counts.k_asme,
                "ue_contexts": counts.ue_contexts, "memory_locked": locked,
            })
        ),
        Err(reason) => eprintln!("{}", serde_json::json!({"event": "NAS_KEYS_HANDOFF_SKIPPED", "reason": reason})),
    }
}

/// Le descripteur confié par le processus précédent, parmi ceux que systemd
/// passe au démarrage (`LISTEN_FDS`, à partir de 3).
fn inherited(pid: u32, listen_pid: Option<&str>, fds: Option<&str>, names: Option<&str>) -> Option<RawFd> {
    inherited_named(FD_NAME, pid, listen_pid, fds, names)
}

/// 2.68.0 (cœur #17 r294) — le descripteur nommé `wanted` parmi ceux que
/// systemd passe au démarrage ; sert aussi aux SA IPsec (`ipsec_sa`).
pub(crate) fn inherited_named(wanted: &str, pid: u32, listen_pid: Option<&str>, fds: Option<&str>, names: Option<&str>) -> Option<RawFd> {
    if listen_pid?.parse() != Ok(pid) {
        return None;
    }
    let count: usize = fds?.parse().ok()?;
    let index = names?.split(':').take(count).position(|name| name == wanted)?;
    RawFd::try_from(index).ok()?.checked_add(3)
}

/// Au démarrage, avant tout décodage : reprend les contextes confiés par le
/// processus précédent, puis les efface du dépôt.
pub fn resume_at_startup() {
    let variable = |name: &str| std::env::var(name).ok();
    let Some(fd) = inherited(
        std::process::id(),
        variable("LISTEN_PID").as_deref(),
        variable("LISTEN_FDS").as_deref(),
        variable("LISTEN_FDNAMES").as_deref(),
    ) else {
        return;
    };
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        eprintln!("{}", serde_json::json!({"event": "NAS_KEYS_HANDOFF_REFUSED", "reason": "unreadable"}));
        return;
    }
    let resumed = take_memfd(unsafe { OwnedFd::from_raw_fd(fd) }).and_then(|content| contexts::resume(content.as_slice()));
    let removed = variable("NOTIFY_SOCKET")
        .is_some_and(|socket| notify(&socket, &format!("FDSTOREREMOVE=1\nFDNAME={FD_NAME}"), &[]).is_ok());
    match resumed {
        Ok(counts) => eprintln!(
            "{}",
            serde_json::json!({
                "event": "NAS_KEYS_HANDOFF_RESUMED", "k_seaf": counts.k_seaf, "k_asme": counts.k_asme,
                "ue_contexts": counts.ue_contexts, "expired": counts.expired,
                "max_age_seconds": counts.max_age_seconds, "removed_from_store": removed,
            })
        ),
        Err(reason) => eprintln!(
            "{}",
            serde_json::json!({"event": "NAS_KEYS_HANDOFF_REFUSED", "reason": reason, "removed_from_store": removed})
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NO_SWAP: &str = "MemTotal:       16000000 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n";

    fn content(bytes: &[u8]) -> SecretBytes {
        let mut content = SecretBytes::zeroed(bytes.len());
        content.as_mut_slice().copy_from_slice(bytes);
        content
    }

    fn duplicate(fd: &OwnedFd) -> OwnedFd {
        fd.try_clone().unwrap()
    }

    fn length(fd: &OwnedFd) -> u64 {
        std::fs::File::from(duplicate(fd)).metadata().unwrap().len()
    }

    /// Du swap, ou un `/proc/meminfo` illisible : l'export n'est même pas
    /// demandé, donc aucun memfd n'existe.
    #[test]
    fn swap_forbids_the_handoff_2_67_65() {
        for (meminfo, reason) in [
            ("MemTotal: 1 kB\nSwapTotal:       2097148 kB\n", "swap_present"),
            ("MemTotal: 1 kB\nSwapTotal:       1 kB\n", "swap_present"),
            ("MemTotal: 1 kB\n", "swap_unknown"),
            ("SwapTotal: none\n", "swap_unknown"),
            ("", "swap_unknown"),
        ] {
            let mut exported = false;
            let result = hand_over(meminfo, Some("@oiran-nobody-listens-2-67-65"), || {
                exported = true;
                Ok((content(b"never"), HandoffCounts::default()))
            });
            assert_eq!(result, Err(reason));
            assert!(!exported, "{reason}: nothing is exported");
        }
        assert_eq!(hand_over(NO_SWAP, None, || unreachable!()), Err("no_service_manager"));
        assert_eq!(hand_over(NO_SWAP, Some("@x"), || Err("nothing_to_hand_over")), Err("nothing_to_hand_over"));
    }

    /// Le memfd a le contenu donné, aucun chemin, et ne peut plus grandir ;
    /// pris par le processus suivant, il est vide. Un fichier ordinaire passé à
    /// sa place n'est pas modifié.
    #[test]
    fn the_memfd_is_emptied_when_taken_2_67_65() {
        let (memfd, _) = sealed_memfd(b"fabricated content").unwrap();
        let link = std::fs::read_link(format!("/proc/self/fd/{}", memfd.as_raw_fd())).unwrap();
        assert_eq!(link.to_str().unwrap(), format!("/memfd:{FD_NAME} (deleted)"));
        assert!(unsafe { libc::ftruncate(memfd.as_raw_fd(), 4096) } < 0, "sealed against growth");
        let kept = duplicate(&memfd);
        assert_eq!(take_memfd(memfd).map(|content| content.as_slice().to_vec()), Ok(b"fabricated content".to_vec()));
        assert_eq!(length(&kept), 0, "emptied for every holder");
        assert!(matches!(take_memfd(kept), Err("empty")));

        let path = std::env::temp_dir().join(format!("oiran-not-a-memfd-{}", std::process::id()));
        std::fs::write(&path, b"a file").unwrap();
        let file = std::fs::OpenOptions::new().read(true).write(true).open(&path).unwrap();
        assert!(matches!(take_memfd(file.into()), Err("not_a_memfd")));
        assert_eq!(std::fs::read(&path).unwrap(), b"a file");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn only_our_descriptor_is_taken_2_67_65() {
        let take = |pid, fds, names| inherited(7, pid, fds, names);
        assert_eq!(take(Some("7"), Some("1"), Some(FD_NAME)), Some(3));
        assert_eq!(take(Some("7"), Some("2"), Some("other:oiran-nas-contexts")), Some(4));
        assert_eq!(take(Some("8"), Some("1"), Some(FD_NAME)), None, "for another process");
        assert_eq!(take(Some("7"), Some("1"), Some("other")), None);
        assert_eq!(take(Some("7"), Some("1"), Some("other:oiran-nas-contexts")), None, "beyond the count");
        assert_eq!(take(None, None, None), None);
    }
}

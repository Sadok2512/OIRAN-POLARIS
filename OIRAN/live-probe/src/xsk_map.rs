//! X4b-3 (chantier X, ordre #13 7329992018 §4) — inscription d'une socket XSK
//! dans la carte `xsks` du programme X4a, et refus hors miroir (R4). Écriture
//! seule : le chargement et l'attache du programme restent des gestes de banc,
//! sous accord.
//!
//! * La carte est celle qu'un chargement a épinglée (`bpftool … pinmaps`) ;
//!   elle est contrôlée (type XSKMAP, clé et valeur de 4 octets) avant toute
//!   écriture.
//! * L'inscription est retirée à la destruction.
//! * Une interface pont, port de pont ou esclave n'est jamais un miroir, quoi
//!   que dise la configuration ; ni une interface `br-oiran-*`.

use std::io::Error;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;

const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
const BPF_OBJ_GET: libc::c_long = 7;
const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;
const BPF_MAP_TYPE_XSKMAP: u32 = 17;
/// Taille de l'union `bpf_attr` passée ; la fin reste à zéro.
const ATTR_WORDS: usize = 16;

/// Début de `struct bpf_map_info`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MapInfo {
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
}

/// Refus d'une carte qui n'est pas une XSKMAP à clés et valeurs de 4 octets,
/// ou trop petite pour `queue`.
pub fn check_map(info: &MapInfo, queue: u32) -> Result<(), &'static str> {
    if info.map_type != BPF_MAP_TYPE_XSKMAP || info.key_size != 4 || info.value_size != 4 {
        return Err("XSK_MAP_KIND");
    }
    if queue >= info.max_entries {
        return Err("XSK_MAP_QUEUE");
    }
    Ok(())
}

/// R4 — refus d'une interface qui n'est pas un miroir possible, lue sous
/// `net` (`/sys/class/net` de l'espace réseau courant : dans un espace privé,
/// `/sys` doit y être remonté). Absente, pont, port de pont, esclave d'un
/// maître quelconque, ou `br-oiran-*` : refus.
pub fn check_mirror(net: &Path, device: &str) -> Result<(), &'static str> {
    let plain =
        !device.is_empty() && !device.contains(['/', '\0']) && device != "." && device != "..";
    if !plain || device.starts_with("br-oiran") {
        return Err("XSK_NOT_A_MIRROR");
    }
    let link = net.join(device);
    if !link.is_dir() {
        return Err("XSK_MIRROR_ABSENT");
    }
    for part in ["bridge", "brport", "master"] {
        if link.join(part).symlink_metadata().is_ok() {
            return Err("XSK_NOT_A_MIRROR");
        }
    }
    Ok(())
}

fn bpf(command: libc::c_long, attr: &mut [u64; ATTR_WORDS]) -> Result<libc::c_long, Error> {
    // SAFETY : `attr` vit pendant l'appel et a la taille annoncée ; les
    // pointeurs qu'il porte désignent de la mémoire vivante de l'appelant.
    let done = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            command,
            attr.as_mut_ptr(),
            std::mem::size_of_val(attr) as libc::c_uint,
        )
    };
    if done < 0 {
        return Err(Error::last_os_error());
    }
    Ok(done)
}

/// Carte épinglée ouverte, et ce que le noyau en dit.
fn open_map(pinned: &Path) -> Result<(OwnedFd, MapInfo), String> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(pinned.as_os_str().as_bytes());
    let path = path.map_err(|_| "XSK_MAP_PATH".to_owned())?;
    let mut attr = [0u64; ATTR_WORDS];
    attr[0] = path.as_ptr() as u64;
    let fd = bpf(BPF_OBJ_GET, &mut attr).map_err(|error| format!("XSK_MAP_OPEN: {error}"))?;
    // SAFETY : descripteur neuf, un seul propriétaire.
    let map = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
    let mut info = [0u32; 20];
    let mut attr = [0u64; ATTR_WORDS];
    attr[0] = map.as_raw_fd() as u64 | (std::mem::size_of_val(&info) as u64) << 32;
    attr[1] = info.as_mut_ptr() as u64;
    bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr).map_err(|error| format!("XSK_MAP_INFO: {error}"))?;
    let info = MapInfo {
        map_type: info[0],
        key_size: info[2],
        value_size: info[3],
        max_entries: info[4],
    };
    Ok((map, info))
}

/// Socket inscrite dans `xsks` pour sa file ; retirée à la destruction.
pub struct XskRegistration {
    map: OwnedFd,
    queue: u32,
}

impl XskRegistration {
    /// Inscrit `socket` pour `queue` dans la carte épinglée à `pinned`.
    pub fn register(pinned: &Path, queue: u32, socket: RawFd) -> Result<Self, String> {
        let (map, info) = open_map(pinned)?;
        check_map(&info, queue)?;
        let value = socket as u32;
        let mut attr = [0u64; ATTR_WORDS];
        attr[0] = map.as_raw_fd() as u64;
        attr[1] = std::ptr::addr_of!(queue) as u64;
        attr[2] = std::ptr::addr_of!(value) as u64;
        bpf(BPF_MAP_UPDATE_ELEM, &mut attr).map_err(|error| format!("XSK_MAP_UPDATE: {error}"))?;
        Ok(Self { map, queue })
    }
}

impl Drop for XskRegistration {
    fn drop(&mut self) {
        let mut attr = [0u64; ATTR_WORDS];
        attr[0] = self.map.as_raw_fd() as u64;
        attr[1] = std::ptr::addr_of!(self.queue) as u64;
        // Déjà absente (socket fermée avant) : rien à retirer.
        let _ = bpf(BPF_MAP_DELETE_ELEM, &mut attr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const XSKMAP: MapInfo = MapInfo {
        map_type: 17,
        key_size: 4,
        value_size: 4,
        max_entries: 64,
    };

    /// Seule une XSKMAP à clés et valeurs de 4 octets reçoit une socket, et
    /// seulement pour une file qu'elle contient.
    #[test]
    fn only_an_xsk_map_takes_a_socket_x4b3() {
        assert_eq!(check_map(&XSKMAP, 0), Ok(()));
        assert_eq!(check_map(&XSKMAP, 63), Ok(()));
        assert_eq!(check_map(&XSKMAP, 64), Err("XSK_MAP_QUEUE"));
        for map in [
            MapInfo {
                map_type: 2,
                ..XSKMAP
            },
            MapInfo {
                key_size: 8,
                ..XSKMAP
            },
            MapInfo {
                value_size: 8,
                ..XSKMAP
            },
        ] {
            assert_eq!(check_map(&map, 0), Err("XSK_MAP_KIND"));
        }
    }

    /// R4 — un pont, un port de pont, un esclave, `br-oiran-*`, un nom qui
    /// sort du répertoire ou une interface absente ne sont jamais des miroirs.
    #[test]
    fn a_bridge_or_its_port_is_never_a_mirror_x4b3() {
        let net = std::env::temp_dir().join(format!("x4b3-net-{}", std::process::id()));
        let link = |name: &str, part: Option<&str>| {
            let directory = net.join(name);
            std::fs::create_dir_all(&directory).unwrap();
            if let Some(part) = part {
                std::fs::create_dir(directory.join(part)).unwrap();
            }
        };
        link("mirror0", None);
        link("bridge0", Some("bridge"));
        link("port0", Some("brport"));
        link("slave0", None);
        std::os::unix::fs::symlink("../bond0", net.join("slave0/master")).unwrap();
        link("br-oiran-n3", None);
        assert_eq!(check_mirror(&net, "mirror0"), Ok(()));
        for device in [
            "bridge0",
            "port0",
            "slave0",
            "br-oiran-n3",
            "../mirror0",
            "",
            "..",
        ] {
            assert_eq!(
                check_mirror(&net, device),
                Err("XSK_NOT_A_MIRROR"),
                "{device}"
            );
        }
        assert_eq!(check_mirror(&net, "absent0"), Err("XSK_MIRROR_ABSENT"));
        std::fs::remove_dir_all(&net).unwrap();
    }
}

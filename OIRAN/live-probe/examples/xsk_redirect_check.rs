//! X4b-3 (ordre #13 7329992018 §4) — garde de redirection (R1) : une socket XSK
//! inscrite dans `xsks` reçoit le GTP-U, et lui seul ; le reste suit le noyau.
//! Avec un programme muté en `return XDP_PASS`, elle ne reçoit rien.
//!
//! Banc seulement, dans un espace privé (`xdp-n3/bpf/redirect-check.sh`) ;
//! refuse tout espace réseau qui contient autre chose que `lo`, `g0`, `r0`.
//!
//! Usage : `xsk_redirect_check <xsks épinglée> <trames de chaque sorte>`.

use live_probe::packet_source::{PacketSource, SourcePacket};
use live_probe::xsk_map::XskRegistration;
use live_probe::xsk_source::{XskConfig, XskSource};
use std::collections::BTreeSet;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x0b, 0x01];

fn private_namespace() -> Result<(), String> {
    let table = std::fs::read_to_string("/proc/self/net/dev").map_err(|e| e.to_string())?;
    let names = table
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':'));
    let names = names.map(|(name, _)| name.trim()).collect::<BTreeSet<_>>();
    match names == BTreeSet::from(["g0", "lo", "r0"]) {
        true => Ok(()),
        false => Err("espace réseau non privé".into()),
    }
}

/// Trame Ethernet, IPv4, UDP vers `port`, numérotée.
fn frame(port: u16, number: u32) -> Vec<u8> {
    let mut payload = vec![0x30, 255, 0, 8];
    payload.extend_from_slice(&number.to_be_bytes());
    payload.extend_from_slice(&[0x45, 0, 0, 8]);
    let udp_length = (8 + payload.len()) as u16;
    let mut frame = MAC.to_vec();
    frame.extend_from_slice(&[0x02, 0, 0, 0, 0x0b, 0x02, 0x08, 0x00]);
    frame.extend_from_slice(&[0x45, 0]);
    frame.extend_from_slice(&(20 + udp_length).to_be_bytes());
    // Adresses de documentation (TEST-NET-1, RFC 5737).
    frame.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2]);
    frame.extend_from_slice(&port.to_be_bytes());
    frame.extend_from_slice(&port.to_be_bytes());
    frame.extend_from_slice(&udp_length.to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&payload);
    frame
}

fn packet_socket(link: &str, protocol: u16) -> Result<OwnedFd, String> {
    let name = std::ffi::CString::new(link).map_err(|e| e.to_string())?;
    // SAFETY : nom terminé par un zéro ; descripteur neuf, un seul propriétaire ;
    // adresse vivante, de la taille annoncée.
    unsafe {
        let index = libc::if_nametoindex(name.as_ptr());
        let fd = libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            i32::from(protocol.to_be()),
        );
        if index == 0 || fd < 0 {
            return Err(format!("{link} : socket"));
        }
        let socket = OwnedFd::from_raw_fd(fd);
        let mut address: libc::sockaddr_ll = std::mem::zeroed();
        address.sll_family = libc::AF_PACKET as u16;
        address.sll_protocol = protocol.to_be();
        address.sll_ifindex = index as i32;
        let size = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        if libc::bind(fd, std::ptr::addr_of!(address).cast(), size) != 0 {
            return Err(format!("{link} : bind"));
        }
        Ok(socket)
    }
}

/// Port UDP de destination d'une trame du banc, ou `None`.
fn port(bytes: &[u8]) -> Option<u16> {
    (bytes.get(..6)? == MAC).then_some(())?;
    Some(u16::from_be_bytes([*bytes.get(36)?, *bytes.get(37)?]))
}

fn main() -> Result<(), String> {
    let mut arguments = std::env::args().skip(1);
    let pinned = arguments.next().ok_or("carte xsks attendue")?;
    let count = arguments.next().and_then(|text| text.parse::<u32>().ok());
    let count = count
        .filter(|count| (1..=1_000).contains(count))
        .ok_or("1 à 1 000 trames")?;
    private_namespace()?;
    let config = XskConfig {
        device: "r0".into(),
        queue: 0,
        mirror: true,
        frames: 4_096,
        frame_bytes: 2_048,
    };
    let mut source = XskSource::open(&config).map_err(|error| error.to_string())?;
    let _registration = XskRegistration::register(pinned.as_ref(), 0, source.socket())?;
    // Ce que le noyau laisse passer, vu sur r0 (ETH_P_ALL).
    let passed = packet_socket("r0", 0x0003)?;
    let sender = packet_socket("g0", 0)?;
    for number in 0..count {
        for port in [2_152, 9] {
            let bytes = frame(port, number);
            // SAFETY : trame vivante pendant l'appel.
            let sent =
                unsafe { libc::send(sender.as_raw_fd(), bytes.as_ptr().cast(), bytes.len(), 0) };
            if sent != bytes.len() as isize {
                return Err("envoi".into());
            }
        }
    }
    let (mut xsk_gtpu, mut xsk_other) = (0_u32, 0_u32);
    let (mut passed_gtpu, mut passed_other) = (0_u32, 0_u32);
    let end = Instant::now() + Duration::from_secs(2);
    let mut buffer = [0_u8; 2_048];
    while Instant::now() < end {
        source.poll(Duration::from_millis(50), &mut |packet: SourcePacket<
            '_,
        >| {
            match port(packet.bytes) {
                Some(2_152) => xsk_gtpu += 1,
                Some(_) => xsk_other += 1,
                None => {}
            }
            Ok(())
        })?;
        loop {
            // SAFETY : tampon vivant, de la taille annoncée.
            let length = unsafe {
                let flags = libc::MSG_DONTWAIT;
                libc::recv(
                    passed.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    flags,
                )
            };
            let Ok(length) = usize::try_from(length) else {
                break;
            };
            match port(&buffer[..length]) {
                Some(2_152) => passed_gtpu += 1,
                Some(_) => passed_other += 1,
                None => {}
            }
        }
    }
    let refusals = source.refusals();
    println!(
        "{}",
        serde_json::json!({
            "sent_each": count,
            "xsk_gtpu": xsk_gtpu,
            "xsk_other": xsk_other,
            "passed_gtpu": passed_gtpu,
            "passed_other": passed_other,
            "xsk_refusals": format!("{refusals:?}"),
        })
    );
    let exact = (xsk_gtpu, xsk_other, passed_gtpu, passed_other) == (count, 0, 0, count);
    match exact {
        true => Ok(()),
        false => Err("REDIRECTION : comptes inattendus".into()),
    }
}

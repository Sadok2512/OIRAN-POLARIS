//! Trafic de test N3 (ordre #13 7329044476 §5, plan 7328677166) — générateur.
//!
//! Envoie par `AF_PACKET` sur `g0`, **refuse** tout espace réseau qui contient
//! autre chose que `lo`, `g0` et `r0`. Rien n'est lu ni écrit ailleurs.
//! 1 000 tunnels, 10 appels neufs toutes les 30 s, 10 flux RTP à 50 paquets/s.
//! Retard de cadence : compté, jamais rattrapé en rafale.
//!
//! Usage : `n3_load_gen <Mb/s> <secondes> <octets utiles>`. Une ligne JSON.

mod n3_load_common;

use n3_load_common as common;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

const BATCH: usize = 64;
const MAX_MBPS: u64 = 10_000;
const MAX_SECONDS: u64 = 4_500;
/// Retard au-delà duquel la cadence repart de l'instant présent.
const MAX_LAG: Duration = Duration::from_millis(50);

fn open_link(link: &str) -> Result<OwnedFd, String> {
    let name = CString::new(link).map_err(|error| error.to_string())?;
    // SAFETY : nom terminé par un zéro, vivant pendant l'appel.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(format!("{link} absent"));
    }
    // SAFETY : protocole 0, la socket ne reçoit rien ; le descripteur neuf n'a
    // qu'un propriétaire.
    let socket = unsafe {
        let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        OwnedFd::from_raw_fd(fd)
    };
    // SAFETY : structure C sans invariant, remplie de zéros.
    let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    address.sll_family = libc::AF_PACKET as u16;
    address.sll_ifindex = index as i32;
    // SAFETY : adresse vivante, de la taille annoncée.
    let bound = unsafe {
        libc::bind(
            socket.as_raw_fd(),
            std::ptr::addr_of!(address).cast(),
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if bound != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(socket)
}

#[derive(Default)]
struct Sent {
    packets: u64,
    bytes: u64,
    /// Envois refusés, file pleine : rejoués.
    busy: u64,
    /// Trames abandonnées, file pleine plus de `MAX_LAG`.
    abandoned: u64,
    /// Fois où la cadence est repartie de l'instant présent.
    late: u64,
}

/// Envoie le lot, dans l'ordre ; file pleine plus de `MAX_LAG`, le reste est
/// abandonné et compté.
fn send(socket: &OwnedFd, frames: &[&[u8]], sent: &mut Sent) -> Result<(), String> {
    let mut first = 0;
    let give_up = Instant::now() + MAX_LAG;
    while first < frames.len() {
        let mut vectors = frames[first..]
            .iter()
            .take(BATCH)
            .map(|frame| libc::iovec {
                iov_base: frame.as_ptr().cast_mut().cast(),
                iov_len: frame.len(),
            })
            .collect::<Vec<_>>();
        let mut messages = vectors
            .iter_mut()
            .map(|vector| {
                // SAFETY : structure C sans invariant, remplie de zéros.
                let mut message: libc::mmsghdr = unsafe { std::mem::zeroed() };
                message.msg_hdr.msg_iov = vector;
                message.msg_hdr.msg_iovlen = 1;
                message
            })
            .collect::<Vec<_>>();
        // SAFETY : vecteurs et trames vivent pendant l'appel ; le noyau ne fait
        // que lire les trames.
        let count = unsafe {
            libc::sendmmsg(
                socket.as_raw_fd(),
                messages.as_mut_ptr(),
                messages.len() as libc::c_uint,
                0,
            )
        };
        if count < 0 {
            let error = std::io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::ENOBUFS | libc::EAGAIN | libc::EINTR) => {
                    sent.busy += 1;
                    if Instant::now() >= give_up {
                        sent.abandoned += (frames.len() - first) as u64;
                        return Ok(());
                    }
                    std::thread::sleep(Duration::from_micros(50));
                    continue;
                }
                _ => return Err(error.to_string()),
            }
        }
        let next = first + count as usize;
        for frame in &frames[first..next] {
            sent.packets += 1;
            sent.bytes += frame.len() as u64;
        }
        first = next;
    }
    Ok(())
}

fn number(position: usize, maximum: u64) -> Result<u64, String> {
    let text = std::env::args().nth(position);
    let value = text.and_then(|text| text.parse::<u64>().ok());
    value
        .filter(|value| (1..=maximum).contains(value))
        .ok_or_else(|| format!("argument {position} : 1 à {maximum}"))
}

fn main() -> Result<(), String> {
    let mbps = number(1, MAX_MBPS)?;
    let seconds = number(2, MAX_SECONDS)?;
    let payload = number(3, 1_400)? as usize;
    common::require_private_namespace()?;
    let socket = open_link(common::GENERATOR_LINK)?;
    let tunnels = common::tunnel_frames(payload);
    let mut media = common::rtp_frames();
    let bytes_per_second = mbps as f64 * 1e6 / 8.0;
    let mut sent = Sent::default();
    let mut next_tunnel = 0;
    let mut rtp_sequence = 0;
    let mut round = 0;
    let start = Instant::now();
    let length = Duration::from_secs(seconds);
    // Origine de la cadence, avancée d'autant après un retard.
    let (mut origin, mut origin_bytes) = (start, 0);
    let (mut next_call, mut next_media) = (start, start);
    loop {
        let now = Instant::now();
        if now.duration_since(start) >= length {
            break;
        }
        if now >= next_call {
            // Des appels neufs à chaque tour, pas des réémissions.
            let calls = common::sip_frames(round);
            round += 1;
            let batch = calls.iter().map(Vec::as_slice).collect::<Vec<_>>();
            send(&socket, &batch, &mut sent)?;
            next_call += Duration::from_secs(30);
        }
        if now >= next_media {
            for frame in &mut media {
                common::renumber_rtp(frame, rtp_sequence);
            }
            rtp_sequence += 1;
            let batch = media.iter().map(Vec::as_slice).collect::<Vec<_>>();
            send(&socket, &batch, &mut sent)?;
            next_media += Duration::from_millis(20);
        }
        let due = now.duration_since(origin).as_secs_f64() * bytes_per_second;
        let done = (sent.bytes - origin_bytes) as f64;
        if done >= due {
            std::thread::sleep(Duration::from_micros(50));
            continue;
        }
        if (due - done) / bytes_per_second > MAX_LAG.as_secs_f64() {
            sent.late += 1;
            (origin, origin_bytes) = (now, sent.bytes);
        }
        let batch = (0..BATCH)
            .map(|offset| tunnels[(next_tunnel + offset) % tunnels.len()].as_slice())
            .collect::<Vec<_>>();
        next_tunnel = (next_tunnel + BATCH) % tunnels.len();
        send(&socket, &batch, &mut sent)?;
    }
    let elapsed = start.elapsed().as_secs_f64();
    let (user, system) = common::cpu_seconds();
    println!(
        "{}",
        serde_json::json!({
            "tool": "n3_load_gen",
            "asked_mbps": mbps,
            "payload": payload,
            "seconds": elapsed,
            "sent_packets": sent.packets,
            "sent_bytes": sent.bytes,
            "reached_mbps": sent.bytes as f64 * 8.0 / 1e6 / elapsed,
            "busy": sent.busy,
            "abandoned": sent.abandoned,
            "calls": round * common::DIALOGUES,
            "late": sent.late,
            "cpu_user_s": user,
            "cpu_system_s": system,
            "peak_rss_kib": common::peak_rss_kib(),
        })
    );
    Ok(())
}

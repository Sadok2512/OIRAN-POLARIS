//! Trafic de test N3 (ordre #13 7329044476 §5) — ce que partagent le générateur
//! `n3_load_gen` et le récepteur `n3_load_bench` : trames fabriquées (adresses
//! de test, aucune identité) et refus hors d'un espace réseau privé.

use std::collections::BTreeSet;

pub const GENERATOR_LINK: &str = "g0";
pub const RECEIVER_LINK: &str = "r0";
/// MAC de destination de toute trame fabriquée.
pub const TEST_MAC: [u8; 6] = [0x02, 0, 0, 0, 0x0b, 0x01];
pub const TUNNELS: u32 = 1_000;
pub const DIALOGUES: u32 = 10;
pub const RTP_FLOWS: u32 = 10;
/// Ethernet, IPv4, UDP, GTP-U, IPv4, UDP : début du datagramme interne.
pub const INNER_PAYLOAD: usize = 14 + 20 + 8 + 8 + 20 + 8;

/// Seules interfaces permises : boucle locale et les deux bouts de la paire.
/// `/proc/self/net/dev` est celui de l'espace réseau du processus, quel que
/// soit le montage de `/sys`.
pub fn require_private_namespace() -> Result<(), String> {
    let table = std::fs::read_to_string("/proc/self/net/dev").map_err(|error| error.to_string())?;
    let names = table
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, _)| name.trim())
        .collect::<BTreeSet<_>>();
    if names == BTreeSet::from([GENERATOR_LINK, "lo", RECEIVER_LINK]) {
        return Ok(());
    }
    Err(format!(
        "espace réseau non privé : {} interfaces, {GENERATOR_LINK}, lo et {RECEIVER_LINK} attendues seules",
        names.len()
    ))
}

/// G-PDU portant un datagramme UDP.
fn frame(teid: u32, from: ([u8; 4], u16), to: ([u8; 4], u16), payload: &[u8]) -> Vec<u8> {
    let inner = ipv4(from.0, to.0, &udp(from.1, to.1, payload));
    let mut gtpu = vec![0x30, 255];
    gtpu.extend_from_slice(&(inner.len() as u16).to_be_bytes());
    gtpu.extend_from_slice(&teid.to_be_bytes());
    gtpu.extend_from_slice(&inner);
    let outer = ipv4([198, 18, 0, 1], [198, 18, 0, 2], &udp(2_152, 2_152, &gtpu));
    let mut bytes = TEST_MAC.to_vec();
    bytes.extend_from_slice(&[0x02, 0, 0, 0, 0x0b, 0x02, 0x08, 0x00]);
    bytes.extend_from_slice(&outer);
    bytes
}

fn udp(source: u16, target: u16, payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(payload.len() + 8);
    bytes.extend_from_slice(&source.to_be_bytes());
    bytes.extend_from_slice(&target.to_be_bytes());
    bytes.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    bytes.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(payload);
    bytes
}

fn ipv4(source: [u8; 4], target: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x45, 0];
    bytes.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    bytes.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
    bytes.extend_from_slice(&source);
    bytes.extend_from_slice(&target);
    bytes.extend_from_slice(payload);
    bytes
}

/// Une trame par tunnel montant ; `payload` octets utiles.
pub fn tunnel_frames(payload: usize) -> Vec<Vec<u8>> {
    let bytes = vec![0x55; payload];
    let one = |tunnel: u32| {
        let [_, _, high, low] = tunnel.to_be_bytes();
        let ue = ([198, 19, 100 + high, low], 10_000);
        frame(0x1000 + tunnel, ue, ([198, 18, 2, 1], 20_000), &bytes)
    };
    (0..TUNNELS).map(one).collect()
}

fn media(flow: u32) -> ([u8; 4], u16) {
    ([198, 19, 1, flow as u8], 40_000)
}

/// Un INVITE par dialogue, propre au tour `round` ; chacun annonce un flux RTP.
pub fn sip_frames(round: u32) -> Vec<Vec<u8>> {
    let one = |flow: u32| {
        let ([a, b, c, d], port) = media(flow);
        let dialogue = round * DIALOGUES + flow;
        let sdp = format!(
            "v=0\r\no=- {dialogue} 1 IN IP4 {a}.{b}.{c}.{d}\r\ns=-\r\nc=IN IP4 {a}.{b}.{c}.{d}\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n"
        );
        let text = format!(
            "INVITE sip:callee@example.invalid SIP/2.0\r\nVia: SIP/2.0/UDP {a}.{b}.{c}.{d}:5060;branch=z9hG4bK{dialogue}\r\nMax-Forwards: 70\r\nFrom: <sip:caller@example.invalid>;tag=t{dialogue}\r\nTo: <sip:callee@example.invalid>\r\nCall-ID: load-{dialogue}@example.invalid\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
            sdp.len()
        );
        let proxy = ([198, 18, 1, 1], 5_060);
        frame(1, ([a, b, c, d], 5_060), proxy, text.as_bytes())
    };
    (0..DIALOGUES).map(one).collect()
}

/// Une trame par flux RTP, à renuméroter par `renumber_rtp`.
pub fn rtp_frames() -> Vec<Vec<u8>> {
    let one = |flow: u32| {
        let mut payload = vec![0x80, 0x00, 0, 0, 0, 0, 0, 0];
        payload.extend_from_slice(&(0x1111_0000 + flow).to_be_bytes());
        payload.extend_from_slice(&[0x55; 160]);
        frame(1, media(flow), ([198, 18, 1, 2], 50_000), &payload)
    };
    (0..RTP_FLOWS).map(one).collect()
}

pub fn renumber_rtp(frame: &mut [u8], sequence: u32) {
    frame[INNER_PAYLOAD + 2..INNER_PAYLOAD + 4].copy_from_slice(&(sequence as u16).to_be_bytes());
    let clock = sequence.wrapping_mul(160);
    frame[INNER_PAYLOAD + 4..INNER_PAYLOAD + 8].copy_from_slice(&clock.to_be_bytes());
}

/// Secondes de CPU du processus, utilisateur et système.
pub fn cpu_seconds() -> (f64, f64) {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY : tampon de la taille attendue, initialisé à zéro.
    let usage = unsafe {
        libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr());
        usage.assume_init()
    };
    let seconds = |time: libc::timeval| time.tv_sec as f64 + time.tv_usec as f64 / 1e6;
    (seconds(usage.ru_utime), seconds(usage.ru_stime))
}

/// Pic de mémoire résidente, en Kio.
pub fn peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))?;
    line.split_whitespace().next()?.parse().ok()
}

//! 0.2.0 (Analyzer 2.67.35, lot 7b, cœur OIRAN-POLARIS #14 7648825633) — envoi
//! du spool de la sonde vers le central (`oiran-ingest`, lot 7a), en HTTPS
//! mTLS, synchrone (aucun runtime asynchrone dans la sonde).
//!
//! * Lecture du spool à partir de `ack.json`, dans l'ordre `(run, seq)`.
//! * Un segment par requête `PUT`, `Expect: 100-continue` : le corps ne part
//!   que si le central l'attend (un segment déjà reçu est accusé sans renvoi).
//!   Le corps est lu du disque par tranches (mémoire bornée).
//! * Le curseur n'avance **qu'après l'accusé** (201 reçu ou 200 déjà reçu),
//!   un segment à la fois : sans perte, et le central rend un renvoi
//!   idempotent, donc sans doublon.
//! * Erreur réseau, coupure, 422 (somme refusée), 5xx : on réessaie le même
//!   segment après un délai croissant ; le curseur ne bouge pas. 403, 409, 413,
//!   400 : arrêt de l'envoi (configuration ou conflit à trancher).
//! * 0.5.0 (Analyzer 2.67.69, point i) — battement périodique
//!   (`send_heartbeat`, 30 s par défaut) par la même liaison mTLS.

use std::io::{BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::probe_spool::{read_ack, segments_after, write_ack, ClosedSegment, SpoolCursor};

const IO_TIMEOUT: Duration = Duration::from_secs(30);
const BODY_CHUNK_BYTES: usize = 256 * 1024;

/// Le central visé : adresse (jamais un nom à résoudre : l'unité n'ouvre que
/// cette adresse), nom TLS attendu de son certificat, et configuration mTLS.
#[derive(Clone)]
pub struct Central {
    pub address: SocketAddr,
    pub server_name: ServerName<'static>,
    pub tls: Arc<ClientConfig>,
}

fn read_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let file = std::fs::File::open(path).map_err(|error| format!("{}: {error}", path.display()))?;
    rustls_pemfile::certs(&mut BufReader::new(file))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("{}: {error}", path.display()))
}

fn read_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    let file = std::fs::File::open(path).map_err(|error| format!("{}: {error}", path.display()))?;
    rustls_pemfile::private_key(&mut BufReader::new(file))
        .map_err(|error| format!("{}: {error}", path.display()))?
        .ok_or_else(|| format!("{}: no private key", path.display()))
}

/// Configuration TLS de la sonde : le central n'est accepté que signé par l'AC
/// du déploiement ; la sonde présente son certificat.
pub fn client_tls_config(ca: &Path, certificate: &Path, key: &Path) -> Result<ClientConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    for certificate in read_certificates(ca)? {
        roots.add(certificate).map_err(|error| format!("deployment CA: {error}"))?;
    }
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| error.to_string())?
        .with_root_certificates(roots)
        .with_client_auth_cert(read_certificates(certificate)?, read_private_key(key)?)
        .map_err(|error| format!("probe certificate: {error}"))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SendOutcome {
    /// 201 (`received`) ou 200 (`already_received`).
    Acknowledged(u16),
    /// Réessayer le même segment plus tard ; le curseur ne bouge pas.
    Retry(String),
    /// Arrêter l'envoi : le central refuse durablement.
    Fatal(String),
}

fn read_head(stream: &mut impl Read, buffer: &mut Vec<u8>) -> Result<u16, String> {
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buffer[..end]).into_owned();
            buffer.drain(..end + 4);
            return head
                .strip_prefix("HTTP/1.1 ")
                .and_then(|rest| rest.get(..3))
                .and_then(|code| code.parse().ok())
                .ok_or_else(|| "CENTRAL_BAD_RESPONSE".to_owned());
        }
        let read = stream.read(&mut chunk).map_err(|error| format!("CENTRAL_READ_FAILED: {error}"))?;
        if read == 0 {
            return Err("CENTRAL_CLOSED_CONNECTION".to_owned());
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

/// Envoie un segment fermé et classe la réponse.
pub fn send_segment(central: &Central, probe_id: &str, segment: &ClosedSegment) -> SendOutcome {
    match exchange(central, probe_id, segment) {
        Ok((code, body)) => match code {
            200 | 201 => SendOutcome::Acknowledged(code),
            422 | 500..=599 => SendOutcome::Retry(format!("CENTRAL_HTTP_{code}: {body}")),
            _ => SendOutcome::Fatal(format!("CENTRAL_HTTP_{code}: {body}")),
        },
        Err(error) => SendOutcome::Retry(error),
    }
}

/// Connexion mTLS au central et nom d'hôte de l'en-tête `host`.
fn connect(central: &Central) -> Result<(StreamOwned<ClientConnection, TcpStream>, String), String> {
    let tcp = TcpStream::connect_timeout(&central.address, IO_TIMEOUT).map_err(|error| format!("CENTRAL_UNREACHABLE: {error}"))?;
    tcp.set_read_timeout(Some(IO_TIMEOUT)).map_err(|error| error.to_string())?;
    tcp.set_write_timeout(Some(IO_TIMEOUT)).map_err(|error| error.to_string())?;
    let connection = ClientConnection::new(central.tls.clone(), central.server_name.clone()).map_err(|error| format!("TLS_SETUP_FAILED: {error}"))?;
    let server_name = match &central.server_name {
        ServerName::DnsName(name) => name.as_ref().to_owned(),
        _ => String::from("central"),
    };
    Ok((StreamOwned::new(connection, tcp), server_name))
}

/// Corps de la réponse jusqu'à la fermeture ; une fin TLS abrupte après la
/// réponse ne la rend pas moins valable.
fn read_rest(stream: &mut impl Read, buffer: &mut Vec<u8>) {
    let mut chunk = [0u8; 4096];
    while let Ok(read) = stream.read(&mut chunk) {
        if read == 0 || buffer.len() > 64 * 1024 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

/// 0.5.0 (Analyzer 2.67.69, point i, cœur #16 7874168274) — période du
/// battement par défaut (`OIRAN_PROBE_HEARTBEAT_SECONDS`).
pub const DEFAULT_HEARTBEAT_SECONDS: u64 = 30;

/// 0.5.0 — période admise : 5 s à 3 600 s.
pub fn heartbeat_period(text: Option<&str>) -> Result<Duration, String> {
    match text {
        None => Ok(Duration::from_secs(DEFAULT_HEARTBEAT_SECONDS)),
        Some(text) => match text.trim().parse::<u64>() {
            Ok(seconds) if (5..=3_600).contains(&seconds) => Ok(Duration::from_secs(seconds)),
            _ => Err("OIRAN_PROBE_HEARTBEAT_SECONDS: integer from 5 to 3600".to_owned()),
        },
    }
}

/// 0.5.0 — un battement : `PUT /v1/probes/{probe_id}/heartbeat`, sans corps
/// ni charge de capture, par la même liaison mTLS que les segments. 200 →
/// accusé ; 5xx ou réseau → réessai au battement suivant ; autre → refus.
pub fn send_heartbeat(central: &Central, probe_id: &str) -> SendOutcome {
    let exchange = || -> Result<(u16, String), String> {
        let (mut stream, server_name) = connect(central)?;
        let head = format!("PUT /v1/probes/{probe_id}/heartbeat HTTP/1.1\r\nhost: {server_name}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
        stream.write_all(head.as_bytes()).map_err(|error| format!("CENTRAL_WRITE_FAILED: {error}"))?;
        stream.flush().map_err(|error| format!("CENTRAL_WRITE_FAILED: {error}"))?;
        let mut buffer = Vec::new();
        let code = read_head(&mut stream, &mut buffer)?;
        read_rest(&mut stream, &mut buffer);
        Ok((code, String::from_utf8_lossy(&buffer).into_owned()))
    };
    match exchange() {
        Ok((200, _)) => SendOutcome::Acknowledged(200),
        Ok((code @ 500..=599, body)) => SendOutcome::Retry(format!("CENTRAL_HTTP_{code}: {body}")),
        Ok((code, body)) => SendOutcome::Fatal(format!("CENTRAL_HTTP_{code}: {body}")),
        Err(error) => SendOutcome::Retry(error),
    }
}

fn exchange(central: &Central, probe_id: &str, segment: &ClosedSegment) -> Result<(u16, String), String> {
    let (mut stream, server_name) = connect(central)?;
    let head = format!(
        "PUT /v1/probes/{probe_id}/segments/{}/{} HTTP/1.1\r\nhost: {server_name}\r\nx-oiran-segment-sha256: {}\r\ncontent-length: {}\r\nexpect: 100-continue\r\nconnection: close\r\n\r\n",
        segment.run, segment.seq, segment.sha256, segment.size
    );
    stream.write_all(head.as_bytes()).map_err(|error| format!("CENTRAL_WRITE_FAILED: {error}"))?;
    stream.flush().map_err(|error| format!("CENTRAL_WRITE_FAILED: {error}"))?;
    let mut buffer = Vec::new();
    let mut code = read_head(&mut stream, &mut buffer)?;
    if code == 100 {
        let mut file = std::fs::File::open(&segment.path).map_err(|error| format!("SPOOL_READ_FAILED: {error}"))?;
        let mut chunk = vec![0u8; BODY_CHUNK_BYTES];
        loop {
            let read = file.read(&mut chunk).map_err(|error| format!("SPOOL_READ_FAILED: {error}"))?;
            if read == 0 {
                break;
            }
            stream.write_all(&chunk[..read]).map_err(|error| format!("CENTRAL_WRITE_FAILED: {error}"))?;
        }
        stream.flush().map_err(|error| format!("CENTRAL_WRITE_FAILED: {error}"))?;
        code = read_head(&mut stream, &mut buffer)?;
    }
    // Corps de la réponse (accusé JSON) jusqu'à la fermeture.
    read_rest(&mut stream, &mut buffer);
    Ok((code, String::from_utf8_lossy(&buffer).into_owned()))
}

/// Bilan d'un passage sur le spool.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DrainReport {
    pub acknowledged: usize,
    /// Segments encore en attente après ce passage.
    pub pending: usize,
    /// Dernier refus temporaire (le passage s'arrête au premier).
    pub retry: Option<String>,
    pub fatal: Option<String>,
}

/// Envoie les segments en attente dans l'ordre, et avance le curseur après
/// chaque accusé. S'arrête au premier segment non accusé.
pub fn drain_once(central: &Central, spool_root: &Path, probe_id: &str) -> Result<DrainReport, String> {
    let probe_dir = spool_root.join(probe_id);
    let after = read_ack(&probe_dir)?;
    let pending = segments_after(&probe_dir, after.as_ref())?;
    let mut report = DrainReport { pending: pending.len(), ..DrainReport::default() };
    for segment in pending {
        match send_segment(central, probe_id, &segment) {
            SendOutcome::Acknowledged(code) => {
                write_ack(&probe_dir, &SpoolCursor { run: segment.run.clone(), seq: segment.seq, offset: segment.size })?;
                report.acknowledged += 1;
                report.pending -= 1;
                eprintln!("{}", serde_json::json!({"event": "PROBE_SEGMENT_ACKNOWLEDGED", "run": segment.run, "seq": segment.seq, "status": code}));
            }
            SendOutcome::Retry(reason) => {
                report.retry = Some(reason);
                break;
            }
            SendOutcome::Fatal(reason) => {
                report.fatal = Some(reason);
                break;
            }
        }
    }
    Ok(report)
}

/// Délai croissant entre deux essais : double à chaque échec, plafonné ;
/// remis au minimum après un accusé.
#[derive(Clone, Debug)]
pub struct Backoff {
    minimum: Duration,
    maximum: Duration,
    next: Duration,
}

impl Backoff {
    pub fn new(minimum: Duration, maximum: Duration) -> Self {
        Self { minimum, maximum, next: minimum }
    }

    pub fn failure(&mut self) -> Duration {
        let delay = self.next;
        self.next = (self.next * 2).min(self.maximum);
        delay
    }

    pub fn success(&mut self) {
        self.next = self.minimum;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_heartbeat_period_defaults_to_30_s_and_is_bounded_2_67_69() {
        assert_eq!(heartbeat_period(None), Ok(Duration::from_secs(30)));
        assert_eq!(heartbeat_period(Some(" 10 ")), Ok(Duration::from_secs(10)));
        for refused in ["0", "4", "3601", "trente", ""] {
            assert!(heartbeat_period(Some(refused)).is_err(), "{refused}");
        }
    }

    #[test]
    fn backoff_doubles_to_its_cap_and_resets_after_an_acknowledgement_7b() {
        let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(5));
        let delays: Vec<u64> = (0..5).map(|_| backoff.failure().as_secs()).collect();
        assert_eq!(delays, vec![1, 2, 4, 5, 5]);
        backoff.success();
        assert_eq!(backoff.failure(), Duration::from_secs(1));
    }

    #[test]
    fn segments_after_the_cursor_follow_the_run_and_seq_order_7b() {
        let root = std::env::temp_dir().join(format!("oiran-probe-7b-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let write = |run: &str, seq: u64, with_sha: bool| {
            let directory = root.join(run);
            std::fs::create_dir_all(&directory).unwrap();
            let path = directory.join(format!("seg-{seq:08}.jsonl"));
            std::fs::write(&path, format!("{run}-{seq}\n")).unwrap();
            if with_sha {
                std::fs::write(path.with_extension("sha256"), "00\n").unwrap();
            }
        };
        // r9 < r10 < r100 numériquement (un tri texte mettrait r10 avant r9).
        write("r10", 1, true);
        write("r9", 2, true);
        write("r9", 1, true);
        write("r100", 1, true);
        write("r100", 2, false);
        write("r100", 3, true);
        let keys = |after: Option<&SpoolCursor>| segments_after(&root, after).unwrap().into_iter().map(|segment| format!("{}/{}", segment.run, segment.seq)).collect::<Vec<_>>();
        assert_eq!(keys(None), vec!["r9/1", "r9/2", "r10/1", "r100/1"], "a segment without checksum stops the list");
        let cursor = SpoolCursor { run: "r9".into(), seq: 2, offset: 0 };
        assert_eq!(keys(Some(&cursor)), vec!["r10/1", "r100/1"]);
        let _ = std::fs::remove_dir_all(&root);
    }
}

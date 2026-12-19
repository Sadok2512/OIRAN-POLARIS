//! 0.1.0 (Analyzer 2.67.34, lot 7a, cœur OIRAN-POLARIS #14 7648825633) —
//! réception au central des segments du spool des sondes.
//!
//! * HTTPS mTLS seulement : le central n'accepte que les certificats clients
//!   signés par l'AC du déploiement ; aucun mode clair.
//! * `PUT /v1/probes/{probe_id}/segments/{run}/{seq}` avec en-têtes
//!   `x-oiran-segment-sha256` (64 hex) et `content-length`. Le `probe_id` du
//!   chemin doit être celui du certificat (SAN DNS, vérifié par webpki ; le
//!   CN porte le même id pour la lecture humaine).
//! * La somme et la taille sont vérifiées sur le flux, écrit dans un fichier
//!   temporaire ; seul un segment entier et juste est rendu visible (rename
//!   atomique). Une connexion coupée au milieu ne laisse rien de visible.
//! * Idempotent : un segment déjà reçu avec la même somme renvoie 200 sans
//!   rien réécrire ; la même clé avec une autre somme renvoie 409.
//! * Stockage par sonde : `<racine>/<probe_id>/<run>/seg-XXXXXXXX.jsonl` +
//!   `.sha256`. L'ingestion dans les jeux de l'Analyzer n'est pas dans 7a.
//! * 0.4.0 (Analyzer 2.67.69, point i) — `PUT /v1/probes/{probe_id}/heartbeat`
//!   (battement, sans corps) : `last_heartbeat_ms` dans `status.json`.

pub mod enroll;

use std::io::{BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path as UrlPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::put;
use axum::{Extension, Router};
use event_schema::Sha256Hasher;
use http_body_util::BodyExt;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// Taille maximale d'un segment par défaut (celle du spool de la sonde).
pub const DEFAULT_MAX_SEGMENT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct IngestConfig {
    pub root: PathBuf,
    pub max_segment_bytes: u64,
    pub disk_policy: disk_safety::Policy,
}

/// Identité de la sonde, lue dans le certificat client de la connexion.
#[derive(Clone, Debug)]
pub struct PeerCertificate(pub Arc<CertificateDer<'static>>);

#[derive(Clone)]
struct IngestState {
    config: Arc<IngestConfig>,
    /// Sérialise la publication d'un segment (vérifier puis renommer).
    commit: Arc<tokio::sync::Mutex<()>>,
    /// 0.3.0 — sérialise l'écriture de `<racine>/<probe_id>/status.json`.
    status: Arc<tokio::sync::Mutex<()>>,
}

/// 0.3.0 (R1 point 2, cœur OIRAN-POLARIS #14 7661201386) — état de réception
/// d'une sonde, lu par l'API (`GET /probes`) : segments reçus, dernier
/// segment, dernier refus. Écrit de façon atomique après chaque réponse.
pub fn status_path(root: &Path, probe_id: &str) -> PathBuf {
    root.join(probe_id).join("status.json")
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|elapsed| elapsed.as_millis() as u64).unwrap_or(0)
}

async fn record_status(state: &IngestState, probe_id: &str, run: &str, seq: u64, status: StatusCode, code: Option<String>) {
    update_status(state, probe_id, |value, at| {
        if status == StatusCode::CREATED {
            let received = value["segments_received"].as_u64().unwrap_or(0) + 1;
            value["segments_received"] = received.into();
            value["last_segment"] = serde_json::json!({"run": run, "seq": seq, "received_at_ms": at});
        } else if !status.is_success() {
            value["last_refusal"] = serde_json::json!({"status": status.as_u16(), "code": code, "at_ms": at, "run": run, "seq": seq});
        }
    })
    .await;
}

/// 0.4.0 (Analyzer 2.67.69, point i, cœur #16 7874168274) — battement : seul
/// `last_heartbeat_ms` change (aucun segment, aucun compte) ; un refus devient
/// `last_refusal` avec `"kind": "heartbeat"`.
async fn record_heartbeat(state: &IngestState, probe_id: &str, status: StatusCode, code: Option<&str>) {
    update_status(state, probe_id, |value, at| {
        if status.is_success() {
            value["last_heartbeat_ms"] = at.into();
        } else {
            value["last_refusal"] = serde_json::json!({"status": status.as_u16(), "code": code, "at_ms": at, "kind": "heartbeat"});
        }
    })
    .await;
}

async fn update_status(state: &IngestState, probe_id: &str, change: impl FnOnce(&mut serde_json::Value, u64)) {
    let _guard = state.status.lock().await;
    let path = status_path(&state.config.root, probe_id);
    let mut value: serde_json::Value = std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .filter(serde_json::Value::is_object)
        .unwrap_or_else(|| serde_json::json!({"probe_id": probe_id, "segments_received": 0}));
    let at = now_ms();
    value["last_contact_ms"] = at.into();
    change(&mut value, at);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let temporary = path.with_extension("json.part");
    let written = std::fs::write(&temporary, value.to_string()).and_then(|()| std::fs::rename(&temporary, &path));
    if let Err(error) = written {
        eprintln!("{}", serde_json::json!({"event": "ingest_status_write_failed", "error": error.to_string()}));
    }
}

pub fn valid_probe_id(id: &str) -> bool {
    (3..=48).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !id.starts_with('-')
        && !id.ends_with('-')
}

fn valid_run(run: &str) -> bool {
    (1..=64).contains(&run.len()) && run.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Le `probe_id` est-il celui du certificat (SAN DNS) ?
pub fn certificate_names_probe(certificate: &CertificateDer<'_>, probe_id: &str) -> bool {
    let Ok(entity) = webpki::EndEntityCert::try_from(certificate) else {
        return false;
    };
    let Ok(name) = ServerName::try_from(probe_id) else {
        return false;
    };
    entity.verify_is_valid_for_subject_name(&name).is_ok()
}

fn reply(status: StatusCode, body: serde_json::Value) -> Response {
    (status, [("content-type", "application/json")], body.to_string()).into_response()
}

fn refuse(status: StatusCode, code: &str) -> Response {
    reply(status, serde_json::json!({ "status": "refused", "code": code }))
}

/// 0.4.0 (point i) — `PUT /v1/probes/{probe_id}/heartbeat`, sans corps, par
/// la même liaison mTLS que les segments : le `probe_id` doit être celui du
/// certificat. 200 et `last_heartbeat_ms` ; 403 noté comme dernier refus ; un
/// identifiant invalide (400) n'écrit rien.
async fn receive_heartbeat(State(state): State<IngestState>, Extension(peer): Extension<PeerCertificate>, UrlPath(probe_id): UrlPath<String>) -> Response {
    if !valid_probe_id(&probe_id) {
        return refuse(StatusCode::BAD_REQUEST, "INVALID_PROBE_ID");
    }
    if !certificate_names_probe(&peer.0, &probe_id) {
        record_heartbeat(&state, &probe_id, StatusCode::FORBIDDEN, Some("PROBE_ID_NOT_CERTIFICATE")).await;
        return refuse(StatusCode::FORBIDDEN, "PROBE_ID_NOT_CERTIFICATE");
    }
    record_heartbeat(&state, &probe_id, StatusCode::OK, None).await;
    reply(StatusCode::OK, serde_json::json!({"status": "heartbeat", "probe_id": probe_id}))
}

pub fn segment_path(root: &Path, probe_id: &str, run: &str, seq: u64) -> PathBuf {
    root.join(probe_id).join(run).join(format!("seg-{seq:08}.jsonl"))
}

async fn receive_segment(
    State(state): State<IngestState>,
    Extension(peer): Extension<PeerCertificate>,
    UrlPath((probe_id, run, seq)): UrlPath<(String, String, u64)>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let response = receive_segment_inner(&state, &peer, &probe_id, &run, seq, &headers, body).await;
    // 0.3.0 — l'état de la sonde suit chaque réponse. Une clé invalide (400
    // `INVALID_SEGMENT_KEY`) n'a pas de répertoire de sonde sûr : non
    // enregistrée. Un 403 est enregistré sous la sonde nommée dans l'URL
    // (une sonde enrôlée, mTLS, qui se présente sous un autre identifiant).
    if !valid_probe_id(&probe_id) || !valid_run(&run) {
        return response;
    }
    let status = response.status();
    let (parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body, 64 * 1024).await.unwrap_or_default();
    let code = serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|value| value["code"].as_str().map(str::to_owned));
    record_status(&state, &probe_id, &run, seq, status, code).await;
    Response::from_parts(parts, Body::from(bytes))
}

async fn receive_segment_inner(
    state: &IngestState,
    peer: &PeerCertificate,
    probe_id: &str,
    run: &str,
    seq: u64,
    headers: &HeaderMap,
    body: Body,
) -> Response {
    let (probe_id, run) = (probe_id.to_owned(), run.to_owned());
    if !valid_probe_id(&probe_id) || !valid_run(&run) {
        return refuse(StatusCode::BAD_REQUEST, "INVALID_SEGMENT_KEY");
    }
    if !certificate_names_probe(&peer.0, &probe_id) {
        return refuse(StatusCode::FORBIDDEN, "PROBE_ID_NOT_CERTIFICATE");
    }
    let Some(expected_sha) = headers
        .get("x-oiran-segment-sha256")
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
        .map(str::to_owned)
    else {
        return refuse(StatusCode::BAD_REQUEST, "SEGMENT_SHA256_MISSING");
    };
    let Some(expected_size) = headers
        .get("content-length")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
    else {
        return refuse(StatusCode::LENGTH_REQUIRED, "SEGMENT_SIZE_MISSING");
    };
    if expected_size > state.config.max_segment_bytes {
        return refuse(StatusCode::PAYLOAD_TOO_LARGE, "SEGMENT_TOO_LARGE");
    }
    let target = segment_path(&state.config.root, &probe_id, &run, seq);
    let ack = |status: &str| {
        serde_json::json!({
            "status": status, "probe_id": probe_id, "run": run, "seq": seq,
            "sha256": expected_sha, "size": expected_size,
        })
    };
    // Déjà reçu : idempotent, sans relire le corps.
    if let Some(stored) = stored_sha(&target) {
        return if stored == expected_sha {
            reply(StatusCode::OK, ack("already_received"))
        } else {
            refuse(StatusCode::CONFLICT, "SEGMENT_ALREADY_RECEIVED_WITH_ANOTHER_SHA256")
        };
    }
    let directory = target.parent().unwrap().to_path_buf();
    if let Err(error) = std::fs::create_dir_all(&directory) {
        eprintln!("{}", serde_json::json!({"event": "ingest_write_failed", "error": error.to_string()}));
        return refuse(StatusCode::INTERNAL_SERVER_ERROR, "SEGMENT_WRITE_FAILED");
    }
    let decision = disk_safety::assess(disk_safety::measure_path(&directory), state.config.disk_policy);
    if !decision.new_capture_allowed {
        return refuse(StatusCode::INSUFFICIENT_STORAGE, "CENTRAL_DISK_FULL");
    }
    // Flux → fichier temporaire, somme et taille au fil de l'eau.
    // Le fichier temporaire est retiré par `Drop` dans tous les cas où il
    // n'est pas publié, y compris si la connexion coupée fait abandonner
    // cette tâche en plein flux.
    let upload = UPLOADS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let temporary = TemporaryFile(directory.join(format!(".seg-{seq:08}.{}.{upload}.part", std::process::id())));
    let outcome = stream_to_file(body, &temporary.0, state.config.max_segment_bytes).await;
    let (sha, size) = match outcome {
        Ok(result) => result,
        Err(code) => return refuse(StatusCode::BAD_REQUEST, code),
    };
    if sha != expected_sha || size != expected_size {
        return refuse(StatusCode::UNPROCESSABLE_ENTITY, "SEGMENT_SHA256_OR_SIZE_MISMATCH");
    }
    let _guard = state.commit.lock().await;
    if let Some(stored) = stored_sha(&target) {
        return if stored == expected_sha {
            reply(StatusCode::OK, ack("already_received"))
        } else {
            refuse(StatusCode::CONFLICT, "SEGMENT_ALREADY_RECEIVED_WITH_ANOTHER_SHA256")
        };
    }
    // Somme d'abord (fichier atomique), segment ensuite : un segment visible a
    // toujours sa somme.
    let committed = write_atomic(&target.with_extension("sha256"), format!("{sha}\n").as_bytes())
        .and_then(|()| std::fs::rename(&temporary.0, &target).map_err(|error| error.to_string()));
    if let Err(error) = committed {
        eprintln!("{}", serde_json::json!({"event": "ingest_write_failed", "error": error}));
        return refuse(StatusCode::INTERNAL_SERVER_ERROR, "SEGMENT_WRITE_FAILED");
    }
    reply(StatusCode::CREATED, ack("received"))
}

static UPLOADS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

struct TemporaryFile(PathBuf);

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        // Après un rename réussi le chemin n'existe plus : rien à retirer.
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Somme d'un segment déjà visible, ou `None` s'il n'est pas (entièrement) reçu.
fn stored_sha(target: &Path) -> Option<String> {
    if !target.is_file() {
        return None;
    }
    std::fs::read_to_string(target.with_extension("sha256")).ok().map(|text| text.trim().to_owned())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let temporary = path.with_extension("sha256.part");
    let mut file = std::fs::File::create(&temporary).map_err(|error| error.to_string())?;
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|error| error.to_string())?;
    std::fs::rename(&temporary, path).map_err(|error| error.to_string())
}

async fn stream_to_file(body: Body, temporary: &Path, max: u64) -> Result<(String, u64), &'static str> {
    use tokio::io::AsyncWriteExt;
    let mut file = tokio::fs::File::create(temporary).await.map_err(|_| "SEGMENT_WRITE_FAILED")?;
    let mut hasher = Sha256Hasher::new();
    let mut size = 0u64;
    let mut body = body;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| "SEGMENT_BODY_INTERRUPTED")?;
        if let Ok(data) = frame.into_data() {
            size += data.len() as u64;
            if size > max {
                return Err("SEGMENT_TOO_LARGE");
            }
            hasher.update(&data);
            file.write_all(&data).await.map_err(|_| "SEGMENT_WRITE_FAILED")?;
        }
    }
    file.sync_all().await.map_err(|_| "SEGMENT_WRITE_FAILED")?;
    Ok((hasher.finish_hex(), size))
}

pub fn router(config: IngestConfig) -> Router {
    let state = IngestState {
        config: Arc::new(config),
        commit: Arc::new(tokio::sync::Mutex::new(())),
        status: Arc::new(tokio::sync::Mutex::new(())),
    };
    Router::new()
        .route("/v1/probes/:probe_id/segments/:run/:seq", put(receive_segment))
        .route("/v1/probes/:probe_id/heartbeat", put(receive_heartbeat))
        .with_state(state)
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

/// Configuration TLS du central : certificat serveur, et certificat client
/// OBLIGATOIRE signé par l'AC du déploiement.
pub fn server_tls_config(ca: &Path, certificate: &Path, key: &Path) -> Result<ServerConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    for certificate in read_certificates(ca)? {
        roots.add(certificate).map_err(|error| format!("deployment CA: {error}"))?;
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|error| format!("client verifier: {error}"))?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| error.to_string())?
        .with_client_cert_verifier(verifier)
        .with_single_cert(read_certificates(certificate)?, read_private_key(key)?)
        .map_err(|error| format!("server certificate: {error}"))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Boucle d'acceptation : une poignée TLS par connexion, puis HTTP/1.1 avec
/// le certificat client de la connexion passé à la route.
pub async fn serve(listener: TcpListener, tls: ServerConfig, config: IngestConfig) -> std::io::Result<()> {
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let app = router(config);
    loop {
        let (stream, peer): (_, SocketAddr) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let tls = match acceptor.accept(stream).await {
                Ok(tls) => tls,
                Err(error) => {
                    eprintln!("{}", serde_json::json!({"event": "ingest_handshake_refused", "port": peer.port(), "error": error.to_string()}));
                    return;
                }
            };
            let Some(certificate) = tls.get_ref().1.peer_certificates().and_then(|chain| chain.first()).cloned() else {
                return;
            };
            let app = app.layer(Extension(PeerCertificate(Arc::new(certificate.into_owned()))));
            let service = hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                let app = app.clone();
                async move {
                    use tower::ServiceExt;
                    app.oneshot(request.map(Body::new)).await
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                .await;
        });
    }
}

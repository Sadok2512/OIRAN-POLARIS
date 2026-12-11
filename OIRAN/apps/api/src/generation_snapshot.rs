//! 2.66.5 (cœur OIRAN-POLARIS #14 7591080190 §2 ; plan CLAUDE2 7590754126 ;
//! points CLAUDE1 7590825830) — instantané de la génération servie.
//!
//! - **Écriture** : après chaque bascule de génération PRÊTE (catalogue et
//!   index de paquets compris), dans un fil à part, sans le verrou mémoire :
//!   elle ne lit que des `Arc` immuables. Sérialisation EN FLUX
//!   (`serde_json::to_writer` → `GzEncoder` → `BufWriter` → fichier), jamais
//!   dans un tampon complet. Fichier temporaire unique par génération, `fsync`,
//!   puis `rename` sous verrou, refusé si l'instantané en place porte une
//!   génération plus récente ou égale (une bascule lente n'écrase jamais une
//!   génération plus neuve).
//! - **Contenu** : en-tête de validité (version de l'API, `commit_seq` de
//!   chaque jeu, signature des sources `journey_signature`) sur la première
//!   ligne, puis l'index des filtres, l'index du parcours, les lignes de liste
//!   AVANT l'ajout des identités en clair (`cleartext_display` les ajoute à la
//!   réponse, jamais au cache), le catalogue, l'index de paquets et les noms
//!   des tables d'internement des KPI utilisateur. Aucune identité en clair,
//!   aucun cache d'identités.
//! - **Rechargement** : au démarrage, avant tout préchauffage, sous le verrou
//!   mémoire exclusif. Installé seulement si la version, les `commit_seq` et
//!   la signature sont ceux des sources ; sinon ignoré avec une trace, et le
//!   démarrage reste celui d'avant. Un instantané installé ferme la fenêtre
//!   froide (`trigger = "snapshot"`).
//! - **Segments pcap** (point 4 de CLAUDE1) : l'en-tête garde l'inventaire
//!   `<jeu>/<fichier> → taille` des segments de chaque jeu (`<base>/pcap`).
//!   L'instantané est ignoré si l'un d'eux a disparu ou changé de taille
//!   (rétention) ; un segment ARRIVÉ depuis ne l'invalide pas (la capture
//!   continue en écrit sans cesse ; la publication suivante le prendra).
//! - **Emplacement** (2.66.5-b2.1, cœur #14 7607368920 §1) : un répertoire
//!   à lui, HORS de la racine de capture (`/var/lib/oiran/captures` reste
//!   intouchable) : `OIRAN_GENERATION_SNAPSHOT_DIR`, sinon
//!   `/var/lib/oiran/api-snapshot`, créé par le service. Le GC des générations
//!   ne parcourt que `callflow-generations` de chaque jeu.
//! - **Interrupteur** (2.66.5-b2.1) : éteint par défaut ;
//!   `OIRAN_GENERATION_SNAPSHOT=1` allume l'écriture et le rechargement.

use crate::session_filters::SessionFilterIndex;
use crate::subscriber_journey::JourneyIndex;
use crate::{AppState, FilterGeneration, PacketIndexGeneration, API_VERSION};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(crate) const FILE_NAME: &str = ".sessions-generation-snapshot.json.gz";
const TMP_PREFIX: &str = ".sessions-generation-snapshot.tmp-";
const LOCK_NAME: &str = ".sessions-generation-snapshot.lock";
const FORMAT: u32 = 1;

/// L'interrupteur : `ApiConfig::generation_snapshot` (actif en service,
/// `OIRAN_GENERATION_SNAPSHOT=0` le coupe).
pub(crate) fn enabled(state: &AppState) -> bool {
    state.inner.generation_snapshot
}

pub(crate) fn path(root: &Path) -> PathBuf {
    root.join(FILE_NAME)
}

/// Une table dont la clé n'est pas une chaîne, écrite en suite de paires
/// `[clé, valeur]`, relue paire par paire (sans `Vec` intermédiaire).
pub(crate) mod as_seq {
    use serde::de::{SeqAccess, Visitor};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::marker::PhantomData;

    pub(crate) fn serialize<'a, M, K, V, S>(map: &'a M, serializer: S) -> Result<S::Ok, S::Error>
    where
        &'a M: IntoIterator<Item = (&'a K, &'a V)>,
        K: Serialize + 'a,
        V: Serialize + 'a,
        S: Serializer,
    {
        serializer.collect_seq(map)
    }

    pub(crate) fn deserialize<'de, M, K, V, D>(deserializer: D) -> Result<M, D::Error>
    where
        M: Default + Extend<(K, V)>,
        K: Deserialize<'de>,
        V: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        struct Pairs<M, K, V>(PhantomData<(M, K, V)>);
        impl<'de, M, K, V> Visitor<'de> for Pairs<M, K, V>
        where
            M: Default + Extend<(K, V)>,
            K: Deserialize<'de>,
            V: Deserialize<'de>,
        {
            type Value = M;
            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a sequence of [key, value] pairs")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<M, A::Error> {
                let mut map = M::default();
                while let Some(pair) = seq.next_element::<(K, V)>()? {
                    map.extend(std::iter::once(pair));
                }
                Ok(map)
            }
        }
        deserializer.deserialize_seq(Pairs(PhantomData))
    }
}

/// `closed_by` est un libellé `&'static str` (nom du message qui ferme) :
/// relu, chaque libellé distinct est alloué une fois pour toute la vie du
/// processus (ensemble borné : les libellés du binaire qui a écrit, de même
/// version).
pub(crate) fn static_label_of(label: String) -> &'static str {
    use std::collections::BTreeSet;
    use std::sync::{Mutex, OnceLock};
    static LABELS: OnceLock<Mutex<BTreeSet<&'static str>>> = OnceLock::new();
    let mut labels = LABELS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(known) = labels.get(label.as_str()) {
        return known;
    }
    let leaked: &'static str = Box::leak(label.into_boxed_str());
    labels.insert(leaked);
    leaked
}

/// Ce qui rend un instantané installable : tout doit être égal à l'état des
/// sources au rechargement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Validity {
    pub api_version: String,
    pub dataset_commit_seqs: BTreeMap<String, u64>,
    pub signature: Vec<String>,
    /// `<jeu>/<fichier>` → taille, pour chaque segment pcap des jeux.
    #[serde(default)]
    pub segments: BTreeMap<String, u64>,
}

/// L'inventaire des segments pcap des jeux enregistrés (`<base>/pcap`, où
/// `<base>` est le parent du répertoire du jeu) : noms et tailles, sans
/// lire aucun contenu.
pub(crate) fn segment_inventory(state: &AppState) -> BTreeMap<String, u64> {
    let mut segments = BTreeMap::new();
    for dataset in state.inner.capture_manager.datasets() {
        let Some(root) = state.inner.capture_manager.dataset_root(&dataset.dataset_id) else {
            continue;
        };
        let Some(base) = root.parent() else { continue };
        let Ok(entries) = fs::read_dir(base.join("pcap")) else { continue };
        for entry in entries.flatten() {
            let Ok(metadata) = entry.metadata() else { continue };
            if metadata.is_file() {
                segments.insert(
                    format!("{}/{}", dataset.dataset_id, entry.file_name().to_string_lossy()),
                    metadata.len(),
                );
            }
        }
    }
    segments
}

/// Chaque segment de l'instantané existe encore avec la même taille.
fn segments_still_present(written: &BTreeMap<String, u64>, current: &BTreeMap<String, u64>) -> bool {
    written
        .iter()
        .all(|(segment, len)| current.get(segment) == Some(len))
}

#[derive(Serialize, Deserialize)]
struct Header {
    format: u32,
    generation: u64,
    commit_seq: u64,
    ready_since_ms: u64,
    bytes_estimate: u64,
    session_count: u64,
    validity: Validity,
}

/// 2.67.18 (fusion) — les lignes sont partagées par `Arc` (2.67.15) ; avec
/// la fonction `rc` de serde, le format sérialisé est inchangé.
type ListRows = HashMap<(String, String), Arc<(Value, Value)>>;

struct SeqRef<'a, M>(&'a M);

impl<'a, M, K, V> Serialize for SeqRef<'a, M>
where
    &'a M: IntoIterator<Item = (&'a K, &'a V)>,
    K: Serialize + 'a,
    V: Serialize + 'a,
{
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0)
    }
}

#[derive(Serialize)]
struct BodyOut<'a> {
    filter_index: &'a SessionFilterIndex,
    journey_index: &'a JourneyIndex,
    list_rows: SeqRef<'a, ListRows>,
    /// 2.66.5-b2 — les catalogues de génération sont gardés sérialisés
    /// (2.66.5-b1c) : écrits tels quels, sans repasser par un `Value`.
    catalog: Option<&'a RawValue>,
    catalog_by_technology: Option<BTreeMap<&'a str, &'a RawValue>>,
    packet_index: Option<&'a PacketIndexGeneration>,
    interner_names: &'a [Arc<str>],
    dimension_names: &'a [Arc<str>],
}

#[derive(Deserialize)]
struct BodyIn {
    filter_index: SessionFilterIndex,
    journey_index: JourneyIndex,
    #[serde(with = "as_seq")]
    list_rows: ListRows,
    catalog: Option<Box<RawValue>>,
    #[serde(default)]
    catalog_by_technology: Option<BTreeMap<String, Box<RawValue>>>,
    packet_index: Option<PacketIndexGeneration>,
    interner_names: Vec<String>,
    dimension_names: Vec<String>,
}

/// La validité de l'état courant des sources (même calcul que la bascule).
pub(crate) fn current_validity(state: &AppState) -> Validity {
    Validity {
        api_version: API_VERSION.to_owned(),
        dataset_commit_seqs: crate::registered_dataset_commit_seqs(state),
        signature: crate::journey_signature(state),
        segments: segment_inventory(state),
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

fn lock_root(root: &Path) -> std::io::Result<fs::File> {
    use std::os::fd::AsRawFd;
    let lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join(LOCK_NAME))?;
    // SAFETY: the descriptor belongs to this live File, held by the caller.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(lock)
}

fn read_header(file: &Path) -> Result<(Header, BufReader<flate2::read::GzDecoder<fs::File>>), String> {
    let file = fs::File::open(file).map_err(|error| error.kind().to_string())?;
    let mut reader = BufReader::new(flate2::read::GzDecoder::new(file));
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|_| "unreadable".to_owned())?;
    let header: Header = serde_json::from_str(&line).map_err(|_| "header_unreadable".to_owned())?;
    if header.format != FORMAT {
        return Err("format".to_owned());
    }
    Ok((header, reader))
}

/// La génération inscrite dans l'instantané, ou `None` s'il est absent ou
/// illisible.
pub(crate) fn written_generation(file: &Path) -> Option<u64> {
    read_header(file).ok().map(|(header, _)| header.generation)
}

/// Écrit l'instantané de la génération installée. Rend la taille écrite, ou
/// `None` si l'écriture n'a pas eu lieu (pas de génération, génération plus
/// récente déjà écrite) ; une erreur d'écriture est rendue telle quelle.
pub(crate) fn write(state: &AppState) -> Result<Option<u64>, String> {
    let Some(generation) = state
        .inner
        .generation_slot
        .read()
        .ok()
        .and_then(|slot| slot.clone())
    else {
        return Ok(None);
    };
    let catalog = state
        .inner
        .catalog_generation
        .read()
        .ok()
        .and_then(|slot| slot.clone());
    let catalog_by_technology = state
        .inner
        .catalog_by_technology
        .read()
        .ok()
        .and_then(|slot| slot.clone());
    let packet_index = state
        .inner
        .packet_index_generation
        .read()
        .ok()
        .and_then(|slot| slot.clone());
    write_generation(
        &state.inner.generation_snapshot_dir,
        &generation,
        catalog.as_deref(),
        catalog_by_technology.as_deref(),
        packet_index.as_deref(),
        segment_inventory(state),
    )
}

/// Le catalogue sérialisé, relu comme JSON brut emprunté (aucune copie).
fn raw_catalog(bytes: &[u8]) -> Result<&RawValue, String> {
    serde_json::from_slice(bytes).map_err(|_| "catalog".to_owned())
}

/// Un catalogue relu de l'instantané, rendu sous la forme servie (`Bytes`).
fn catalog_bytes(raw: Box<RawValue>) -> axum::body::Bytes {
    axum::body::Bytes::from(Box::<str>::from(raw).into_boxed_bytes().into_vec())
}

pub(crate) fn write_generation(
    root: &Path,
    generation: &FilterGeneration,
    catalog: Option<&[u8]>,
    catalog_by_technology: Option<&BTreeMap<String, axum::body::Bytes>>,
    packet_index: Option<&PacketIndexGeneration>,
    segments: BTreeMap<String, u64>,
) -> Result<Option<u64>, String> {
    let catalog = catalog.map(raw_catalog).transpose()?;
    let catalog_by_technology = catalog_by_technology
        .map(|catalogs| {
            catalogs
                .iter()
                .map(|(technology, bytes)| Ok((technology.as_str(), raw_catalog(bytes)?)))
                .collect::<Result<BTreeMap<_, _>, String>>()
        })
        .transpose()?;
    let (interner_names, dimension_names) = crate::user_kpis::interner_names();
    let header = Header {
        format: FORMAT,
        generation: generation.generation,
        commit_seq: generation.commit_seq,
        ready_since_ms: generation.ready_since_ms,
        bytes_estimate: generation.bytes_estimate,
        session_count: generation.session_count,
        validity: Validity {
            api_version: API_VERSION.to_owned(),
            dataset_commit_seqs: generation.dataset_commit_seqs.clone(),
            signature: generation.signature.clone(),
            segments,
        },
    };
    // 2.66.5-b2.1 — le répertoire de l'instantané est créé par le service.
    fs::create_dir_all(root).map_err(|error| format!("mkdir: {}", error.kind()))?;
    let temp = root.join(format!(
        "{TMP_PREFIX}{}-{}-{}",
        generation.generation,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0)
    ));
    let written = (|| -> Result<u64, String> {
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|error| format!("create: {}", error.kind()))?;
        let mut encoder = flate2::write::GzEncoder::new(
            BufWriter::with_capacity(1 << 16, file),
            flate2::Compression::fast(),
        );
        serde_json::to_writer(&mut encoder, &header).map_err(|_| "header".to_owned())?;
        encoder.write_all(b"\n").map_err(|error| format!("write: {}", error.kind()))?;
        let body = BodyOut {
            filter_index: &generation.filter_index,
            journey_index: &generation.journey_index,
            list_rows: SeqRef(&*generation.list_rows),
            catalog,
            catalog_by_technology,
            packet_index,
            interner_names: &interner_names,
            dimension_names: &dimension_names,
        };
        serde_json::to_writer(&mut encoder, &body).map_err(|error| format!("body: {error}"))?;
        let file = encoder
            .finish()
            .map_err(|error| format!("finish: {}", error.kind()))?
            .into_inner()
            .map_err(|error| format!("flush: {}", error.error().kind()))?;
        file.sync_all().map_err(|error| format!("sync: {}", error.kind()))?;
        Ok(file.metadata().map(|metadata| metadata.len()).unwrap_or(0))
    })();
    let bytes = match written {
        Ok(bytes) => bytes,
        Err(error) => {
            let _ = fs::remove_file(&temp);
            return Err(error);
        }
    };
    let _lock = match lock_root(root) {
        Ok(lock) => lock,
        Err(error) => {
            let _ = fs::remove_file(&temp);
            return Err(format!("lock: {}", error.kind()));
        }
    };
    let target = path(root);
    if let Ok((existing, _)) = read_header(&target) {
        if existing.generation >= generation.generation {
            let _ = fs::remove_file(&temp);
            return Ok(None);
        }
    }
    if let Err(error) = fs::rename(&temp, &target) {
        let _ = fs::remove_file(&temp);
        return Err(format!("rename: {}", error.kind()));
    }
    if let Ok(directory) = fs::File::open(root) {
        let _ = directory.sync_all();
    }
    Ok(Some(bytes))
}

/// Écrit l'instantané dans un fil à part et journalise l'issue (taille,
/// durée ; aucune valeur).
pub(crate) fn spawn_write(state: &AppState) {
    if !enabled(state) {
        return;
    }
    let state = state.clone();
    let spawned = std::thread::Builder::new()
        .name("generation-snapshot".into())
        .spawn(move || {
            let started = std::time::Instant::now();
            let outcome = write(&state);
            state
                .inner
                .snapshot_writes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match outcome {
                Ok(Some(bytes)) => eprintln!(
                    "{}",
                    json!({
                        "event": "SESSIONS_GENERATION_SNAPSHOT_WRITTEN",
                        "bytes": bytes,
                        "write_ms": started.elapsed().as_millis(),
                    })
                ),
                Ok(None) => eprintln!(
                    "{}",
                    json!({"event": "SESSIONS_GENERATION_SNAPSHOT_SKIPPED", "reason": "newer_or_absent"})
                ),
                Err(error) => eprintln!(
                    "{}",
                    json!({"event": "SESSIONS_GENERATION_SNAPSHOT_WRITE_FAILED", "error": error})
                ),
            }
        });
    if spawned.is_err() {
        eprintln!(
            "{}",
            json!({"event": "SESSIONS_GENERATION_SNAPSHOT_WRITE_FAILED", "error": "spawn"})
        );
    }
}

/// Supprime les fichiers temporaires d'écritures interrompues. Appelé au
/// démarrage seulement, avant tout fil d'écriture.
pub(crate) fn remove_orphan_temporaries(root: &Path) -> usize {
    let Ok(entries) = fs::read_dir(root) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_string_lossy().starts_with(TMP_PREFIX)
            && entry.file_type().is_ok_and(|kind| kind.is_file())
            && fs::remove_file(entry.path()).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

/// Recharge l'instantané s'il est valide pour les sources actuelles et
/// installe sa génération. Rend `Ok(génération)` ou la raison du refus
/// (constante, sans valeur). L'appelant tient le verrou mémoire exclusif.
pub(crate) fn install_locked(state: &AppState) -> Result<u64, &'static str> {
    if !enabled(state) {
        return Err("disabled");
    }
    let root = &state.inner.generation_snapshot_dir;
    let file = path(root);
    if !file.exists() {
        return Err("absent");
    }
    let (header, mut reader) = read_header(&file).map_err(|_| "header_unreadable")?;
    let current = current_validity(state);
    if header.validity.api_version != current.api_version {
        return Err("api_version");
    }
    if header.validity.dataset_commit_seqs != current.dataset_commit_seqs {
        return Err("dataset_commit_seqs");
    }
    if header.validity.signature != current.signature {
        return Err("signature");
    }
    if !segments_still_present(&header.validity.segments, &current.segments) {
        return Err("segment_missing");
    }
    let body: BodyIn = serde_json::from_reader(&mut reader).map_err(|_| "body_unreadable")?;
    let BodyIn {
        mut filter_index,
        journey_index,
        list_rows,
        catalog,
        catalog_by_technology,
        packet_index,
        interner_names,
        dimension_names,
    } = body;
    let (main, dimensions) = crate::user_kpis::translation(&interner_names, &dimension_names);
    if !filter_index.translate_user_kpi_ids(&main, &dimensions) {
        return Err("interner");
    }
    crate::install_snapshot_generation(
        state,
        FilterGeneration {
            generation: header.generation,
            commit_seq: header.commit_seq,
            dataset_commit_seqs: header.validity.dataset_commit_seqs,
            signature: header.validity.signature,
            ready_since_ms: header.ready_since_ms,
            filter_index: Arc::new(filter_index),
            journey_index: Arc::new(journey_index),
            list_rows: Arc::new(list_rows),
            bytes_estimate: header.bytes_estimate,
            session_count: header.session_count,
        },
        catalog.map(catalog_bytes),
        catalog_by_technology.map(|catalogs| {
            catalogs
                .into_iter()
                .map(|(technology, raw)| (technology, catalog_bytes(raw)))
                .collect()
        }),
        packet_index,
    );
    Ok(header.generation)
}

/// Le rechargement au démarrage, journalisé (génération, durée, ou raison).
pub(crate) fn install_at_startup(state: &AppState) -> bool {
    if !enabled(state) {
        return false;
    }
    let removed = remove_orphan_temporaries(&state.inner.generation_snapshot_dir);
    let started = std::time::Instant::now();
    let Some(_gate) = state
        .inner
        .capture_manager
        .heavy_memory_try_enter_exclusive()
    else {
        eprintln!(
            "{}",
            json!({"event": "SESSIONS_GENERATION_SNAPSHOT_IGNORED", "reason": "publication_in_progress", "orphans_removed": removed})
        );
        return false;
    };
    match install_locked(state) {
        Ok(generation) => {
            eprintln!(
                "{}",
                json!({
                    "event": "SESSIONS_GENERATION_SNAPSHOT_INSTALLED",
                    "generation": generation,
                    "load_ms": started.elapsed().as_millis(),
                    "orphans_removed": removed,
                    "at_ms": now_ms(),
                })
            );
            true
        }
        Err(reason) => {
            eprintln!(
                "{}",
                json!({"event": "SESSIONS_GENERATION_SNAPSHOT_IGNORED", "reason": reason, "orphans_removed": removed})
            );
            false
        }
    }
}

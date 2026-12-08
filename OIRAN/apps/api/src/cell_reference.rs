use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering as AtomicOrdering},
        Mutex,
    },
    time::{SystemTime, UNIX_EPOCH},
};

/// 2.59.19 (ordre Sadok, cœur OIRAN-POLARIS #14 7530379584) — 1 Gio : garde-fou
/// contre un fichier aberrant, pas une contrainte d'usage ; l'import est en
/// flux et sa mémoire ne dépend plus de la taille du fichier. Seule source
/// de la limite (route, `DefaultBodyLimit`, en-tête `Content-Length`).
/// 50 Mio en 2.59.13.
pub const MAX_CSV_BYTES: usize = 1024 * 1024 * 1024;
/// 2.59.13 — lignes de la pré-visualisation renvoyée par la validation : le
/// rapport compte toutes les lignes (`valid_rows`) mais n'en sert qu'un aperçu.
pub const PREVIEW_ROWS: usize = 100;
/// 2.59.13-r1 (cœur OIRAN-POLARIS #14 7521579442) — erreurs servies par le
/// rapport ; `error_count` compte toutes les erreurs, `errors_truncated` dit
/// que la liste est tronquée.
pub const MAX_REPORTED_ERRORS: usize = 1_000;
pub const CSV_HEADERS: [&str; 11] = [
    "technology",
    "mcc",
    "mnc",
    "gnb_id",
    "gnb_id_length",
    "nci",
    "enb_id",
    "eci",
    "cell_id",
    "latitude",
    "longitude",
];
/// 2.59.13 (demandes Sadok 7519145768 à 7519197460, règles cœur 7519218944)
/// — colonnes optionnelles : absentes ou vides, la cellule reste valide. Le
/// parseur lit les colonnes par nom, dans n'importe quel ordre.
pub const OPTIONAL_CSV_HEADERS: [&str; 8] = [
    "height",
    "azimuth",
    "vendor",
    "plaque",
    "dor",
    "city",
    "site_type",
    "arcep_category",
];
/// Liste fermée de `site_type` (casse ignorée à l'import).
pub const SITE_TYPES: [&str; 3] = ["AXE", "TGV", "Legacy"];
const TEXT_COLUMNS: [&str; 5] = ["vendor", "plaque", "dor", "city", "arcep_category"];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct CellRecord {
    pub technology: String,
    pub mcc: String,
    pub mnc: String,
    pub gnb_id: Option<u64>,
    pub gnb_id_length: Option<u8>,
    pub nci: Option<u64>,
    pub enb_id: Option<u32>,
    pub eci: Option<u32>,
    pub cell_id: u32,
    pub latitude: f64,
    pub longitude: f64,
    #[serde(default)]
    pub height: Option<f64>,
    #[serde(default)]
    pub azimuth: Option<u16>,
    #[serde(default)]
    pub vendor: Option<String>,
    #[serde(default)]
    pub plaque: Option<String>,
    #[serde(default)]
    pub dor: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub site_type: Option<String>,
    #[serde(default)]
    pub arcep_category: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ValidationError {
    pub line: usize,
    pub column: String,
    pub code: String,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ValidationReport {
    pub valid_rows: usize,
    /// Les `MAX_REPORTED_ERRORS` premières erreurs.
    pub errors: Vec<ValidationError>,
    /// 2.59.13-r1 — nombre total d'erreurs, servies ou non.
    #[serde(default)]
    pub error_count: usize,
    /// 2.59.13-r1 — vrai si `errors` ne contient pas toutes les erreurs.
    #[serde(default)]
    pub errors_truncated: bool,
    pub snapshot_id: String,
    pub cells_by_technology: BTreeMap<String, usize>,
    /// Les `PREVIEW_ROWS` premières cellules valides.
    pub preview: Vec<CellRecord>,
}

impl ValidationReport {
    /// 2.59.13-r1 — ajoute une erreur en respectant `MAX_REPORTED_ERRORS`.
    fn push_error(&mut self, error: ValidationError) {
        self.error_count += 1;
        if self.errors.len() < MAX_REPORTED_ERRORS {
            self.errors.push(error);
        } else {
            self.errors_truncated = true;
        }
    }
}

/// 2.59.13-r1 — borne `errors` à `MAX_REPORTED_ERRORS` ; `dropped` cumule
/// les erreurs retirées.
fn bound_errors(errors: &mut Vec<ValidationError>, dropped: &mut usize) {
    if errors.len() > MAX_REPORTED_ERRORS {
        *dropped += errors.len() - MAX_REPORTED_ERRORS;
        errors.truncate(MAX_REPORTED_ERRORS);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotDocument {
    pub snapshot_id: String,
    pub imported_by: String,
    pub imported_epoch_ms: u128,
    pub cell_count: usize,
    pub cells_by_technology: BTreeMap<String, usize>,
    pub cells: Vec<CellRecord>,
}

/// 2.59.13 (réserve R2) — résumé écrit à côté de chaque snapshot pour que
/// `list()` et `activate()` ne relisent pas les cellules.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotSummary {
    pub snapshot_id: String,
    pub imported_by: String,
    pub imported_epoch_ms: u128,
    pub cell_count: usize,
    pub cells_by_technology: BTreeMap<String, usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ActiveDocument {
    snapshot_id: String,
    activated_by: String,
    activated_epoch_ms: u128,
    cell_count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AuditEntry {
    who: String,
    when_epoch_ms: u128,
    action: String,
    snapshot_id: String,
    cell_count: usize,
}

#[derive(Debug)]
pub struct StoreError {
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug)]
pub enum ImportError {
    Validation(ValidationReport),
    Store(StoreError),
}

impl StoreError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

pub struct CellReferenceStore {
    root: PathBuf,
    mutation: Mutex<()>,
}

impl CellReferenceStore {
    pub fn new(root: PathBuf) -> Result<Self, StoreError> {
        if !root.exists() {
            fs::create_dir_all(&root).map_err(|error| {
                StoreError::new("CELL_REFERENCE_CREATE_FAILED", error.to_string())
            })?;
        }
        if !root.is_dir() {
            return Err(StoreError::new(
                "CELL_REFERENCE_UNAVAILABLE",
                format!("{} is not a directory", root.display()),
            ));
        }
        Ok(Self {
            root,
            mutation: Mutex::new(()),
        })
    }

    pub fn validate(&self, csv: &[u8]) -> ValidationReport {
        let snapshot_id = snapshot_id_for(&event_schema::sha256_hex(csv));
        self.validate_reader(csv, snapshot_id)
            .expect("reading an in-memory CSV cannot fail")
    }

    /// 2.59.19 — validation d'un CSV reçu en flux (fichier temporaire).
    pub fn validate_upload(&self, upload: &UploadedCsv) -> Result<ValidationReport, StoreError> {
        let file = fs::File::open(&upload.path)
            .map_err(|error| StoreError::new("CELL_REFERENCE_UPLOAD_FAILED", error.to_string()))?;
        self.validate_reader(std::io::BufReader::new(file), snapshot_id_for(&upload.sha256))
            .map_err(|error| StoreError::new("CELL_REFERENCE_UPLOAD_FAILED", error.to_string()))
    }

    fn validate_reader<R: std::io::Read>(
        &self,
        reader: R,
        snapshot_id: String,
    ) -> std::io::Result<ValidationReport> {
        let mut report = scan_csv(reader, snapshot_id.clone(), &mut |_| Ok(()))?;
        if self.snapshot_path(&snapshot_id).exists() {
            report.push_error(snapshot_exists_error());
        }
        Ok(report)
    }

    /// Importe un snapshot et rend son RÉSUMÉ (2.59.15). 2.59.19 : en flux —
    /// chaque cellule valide est écrite aussitôt dans le snapshot temporaire,
    /// aucune liste de toutes les cellules n'est gardée en mémoire.
    pub fn import(&self, csv: &[u8], actor: &str) -> Result<SnapshotSummary, ImportError> {
        self.import_reader(csv, &event_schema::sha256_hex(csv), actor)
    }

    /// 2.59.19 — import d'un CSV reçu en flux (fichier temporaire).
    pub fn import_upload(&self, upload: &UploadedCsv, actor: &str) -> Result<SnapshotSummary, ImportError> {
        let file = fs::File::open(&upload.path).map_err(|error| {
            ImportError::Store(StoreError::new("CELL_REFERENCE_UPLOAD_FAILED", error.to_string()))
        })?;
        self.import_reader(std::io::BufReader::new(file), &upload.sha256, actor)
    }

    fn import_reader<R: std::io::Read>(
        &self,
        reader: R,
        sha256: &str,
        actor: &str,
    ) -> Result<SnapshotSummary, ImportError> {
        let _guard = self.mutation.lock().unwrap();
        let snapshot_id = snapshot_id_for(sha256);
        let path = self.snapshot_path(&snapshot_id);
        if path.exists() {
            return Err(ImportError::Validation(ValidationReport::single_error(
                snapshot_id,
                snapshot_exists_error(),
            )));
        }
        let imported_by = actor.to_owned();
        let imported_epoch_ms = epoch_ms();
        let mut outcome: Option<ValidationReport> = None;
        // Le snapshot s'écrit `{"cells":[...], <résumé>}` : l'ordre des champs
        // est libre en JSON et `SnapshotDocument` se relit à l'identique.
        let written = write_new_atomic(&path, |writer| {
            writer.write_all(b"{\"cells\":[")?;
            let mut first = true;
            let report = scan_csv(reader, snapshot_id.clone(), &mut |cell| {
                if !first {
                    writer.write_all(b",")?;
                }
                first = false;
                serde_json::to_writer(&mut *writer, cell).map_err(std::io::Error::from)
            })?;
            if !report.errors.is_empty() {
                outcome = Some(report);
                return Err(std::io::Error::new(std::io::ErrorKind::Other, "invalid cell reference"));
            }
            let summary = SnapshotSummary {
                snapshot_id: snapshot_id.clone(),
                imported_by: imported_by.clone(),
                imported_epoch_ms,
                cell_count: report.valid_rows,
                cells_by_technology: report.cells_by_technology.clone(),
            };
            let tail = serde_json::to_string(&summary).map_err(std::io::Error::from)?;
            writer.write_all(b"],")?;
            writer.write_all(tail[1..].as_bytes())?;
            outcome = Some(report);
            Ok(())
        });
        let report = match (written, outcome) {
            (Ok(()), Some(report)) => report,
            (Err(_), Some(report)) if !report.errors.is_empty() => {
                return Err(ImportError::Validation(report));
            }
            (Err(error), _) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(ImportError::Validation(ValidationReport::single_error(
                    snapshot_id,
                    snapshot_exists_error(),
                )));
            }
            (Err(error), _) => {
                return Err(ImportError::Store(StoreError::new(
                    "CELL_REFERENCE_WRITE_FAILED",
                    error.to_string(),
                )));
            }
            (Ok(()), None) => unreachable!("the snapshot writer always records its report"),
        };
        // Le snapshot d'abord : un arrêt entre les deux écritures laisse un
        // snapshot sans résumé, que `summary()` relit alors en entier.
        let summary = SnapshotSummary {
            snapshot_id,
            imported_by,
            imported_epoch_ms,
            cell_count: report.valid_rows,
            cells_by_technology: report.cells_by_technology,
        };
        let summary_bytes = serde_json::to_vec_pretty(&summary).map_err(|error| {
            ImportError::Store(StoreError::new(
                "CELL_REFERENCE_WRITE_FAILED",
                error.to_string(),
            ))
        })?;
        write_replace_atomic(&self.summary_path(&summary.snapshot_id), &summary_bytes)
            .map_err(ImportError::Store)?;
        Ok(summary)
    }

    /// 2.59.19 — fichier temporaire de réception d'un CSV (`.upload-*.csv`
    /// dans la racine du référentiel, 0600), supprimé quand il est lâché.
    pub fn upload_writer(&self) -> std::io::Result<UploadWriter> {
        static NEXT_UPLOAD: AtomicUsize = AtomicUsize::new(0);
        let path = self.root.join(format!(
            ".upload-{}-{}-{}.csv",
            std::process::id(),
            epoch_ms(),
            NEXT_UPLOAD.fetch_add(1, AtomicOrdering::SeqCst)
        ));
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        Ok(UploadWriter {
            writer: Some(std::io::BufWriter::new(file)),
            hasher: event_schema::Sha256Hasher::new(),
            path: Some(path),
            bytes: 0,
        })
    }

    pub fn activate(&self, snapshot_id: &str, actor: &str) -> Result<Value, StoreError> {
        if !safe_snapshot_id(snapshot_id) {
            return Err(StoreError::new("SNAPSHOT_NOT_FOUND", "invalid snapshot id"));
        }
        let _guard = self.mutation.lock().unwrap();
        let snapshot = self.summary(snapshot_id)?;
        let entry = AuditEntry {
            who: actor.to_owned(),
            when_epoch_ms: epoch_ms(),
            action: "CELL_REFERENCE_ACTIVATED".into(),
            snapshot_id: snapshot_id.to_owned(),
            cell_count: snapshot.cell_count,
        };
        let active = ActiveDocument {
            snapshot_id: snapshot_id.to_owned(),
            activated_by: actor.to_owned(),
            activated_epoch_ms: entry.when_epoch_ms,
            cell_count: snapshot.cell_count,
        };
        write_replace_atomic(
            &self.root.join("active.json"),
            &serde_json::to_vec_pretty(&active).map_err(|error| {
                StoreError::new("CELL_REFERENCE_ACTIVATE_FAILED", error.to_string())
            })?,
        )?;
        let audit_path = self.root.join("audit.json");
        let mut audit: Vec<AuditEntry> = if audit_path.exists() {
            read_json(&audit_path)?
        } else {
            Vec::new()
        };
        audit.push(entry.clone());
        write_replace_atomic(
            &self.root.join("audit.json"),
            &serde_json::to_vec_pretty(&audit).map_err(|error| {
                StoreError::new("CELL_REFERENCE_AUDIT_FAILED", error.to_string())
            })?,
        )?;
        serde_json::to_value(entry)
            .map_err(|error| StoreError::new("CELL_REFERENCE_ACTIVATE_FAILED", error.to_string()))
    }

    pub fn list(&self) -> Result<Value, StoreError> {
        let active_path = self.root.join("active.json");
        let active = if active_path.exists() {
            Some(read_json::<ActiveDocument>(&active_path)?)
        } else {
            None
        };
        let mut snapshots = Vec::new();
        let entries = fs::read_dir(&self.root)
            .map_err(|error| StoreError::new("CELL_REFERENCE_LIST_FAILED", error.to_string()))?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                StoreError::new("CELL_REFERENCE_LIST_FAILED", error.to_string())
            })?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.starts_with("snapshot-") || !name.ends_with(".json") {
                continue;
            }
            let snapshot = self.summary(name.trim_end_matches(".json"))?;
            snapshots.push(serde_json::json!({
                "snapshot_id": snapshot.snapshot_id,
                "imported_by": snapshot.imported_by,
                "imported_epoch_ms": snapshot.imported_epoch_ms,
                "cell_count": snapshot.cell_count,
                "cells_by_technology": snapshot.cells_by_technology,
            }));
        }
        snapshots.sort_by(|a, b| a["snapshot_id"].as_str().cmp(&b["snapshot_id"].as_str()));
        Ok(serde_json::json!({
            // 2.59.19 (cœur 7530592213) — la limite servie : le Web la lit.
            "max_csv_bytes": MAX_CSV_BYTES,
            "active_snapshot_id": active.as_ref().map(|value| value.snapshot_id.as_str()),
            "snapshots": snapshots,
        }))
    }

    /// Tests : tient le verrou des mutations (import, activation).
    #[cfg(test)]
    pub(crate) fn hold_mutation_for_test(&self) -> std::sync::MutexGuard<'_, ()> {
        self.mutation.lock().unwrap()
    }

    fn snapshot_path(&self, snapshot_id: &str) -> PathBuf {
        self.root.join(format!("{snapshot_id}.json"))
    }

    fn summary_path(&self, snapshot_id: &str) -> PathBuf {
        self.root.join(format!("summary-{snapshot_id}.json"))
    }

    /// 2.59.13 (R2) — le résumé d'un snapshot existant, sans lire ses
    /// cellules ; un snapshot d'avant 2.59.13 (sans résumé) est relu en entier.
    fn summary(&self, snapshot_id: &str) -> Result<SnapshotSummary, StoreError> {
        let snapshot_path = self.snapshot_path(snapshot_id);
        if !snapshot_path.is_file() {
            return Err(StoreError::new("SNAPSHOT_NOT_FOUND", "snapshot not found"));
        }
        let summary_path = self.summary_path(snapshot_id);
        if summary_path.is_file() {
            return read_json(&summary_path);
        }
        let snapshot: SnapshotDocument = read_json(&snapshot_path)?;
        Ok(SnapshotSummary {
            snapshot_id: snapshot.snapshot_id,
            imported_by: snapshot.imported_by,
            imported_epoch_ms: snapshot.imported_epoch_ms,
            cell_count: snapshot.cell_count,
            cells_by_technology: snapshot.cells_by_technology,
        })
    }
}

fn snapshot_id_for(sha256: &str) -> String {
    format!("snapshot-{}", &sha256[..24])
}

fn snapshot_exists_error() -> ValidationError {
    validation_error(
        0,
        "snapshot_id",
        "SNAPSHOT_EXISTS",
        "a snapshot with this content already exists",
    )
}

impl ValidationReport {
    fn single_error(snapshot_id: String, error: ValidationError) -> Self {
        Self {
            valid_rows: 0,
            errors: vec![error],
            error_count: 1,
            errors_truncated: false,
            snapshot_id,
            cells_by_technology: BTreeMap::new(),
            preview: Vec::new(),
        }
    }
}

/// 2.59.19 — écriture en flux d'un CSV reçu, avec son SHA-256.
pub struct UploadWriter {
    writer: Option<std::io::BufWriter<fs::File>>,
    hasher: event_schema::Sha256Hasher,
    path: Option<PathBuf>,
    bytes: u64,
}

impl UploadWriter {
    pub fn write_chunk(&mut self, chunk: &[u8]) -> std::io::Result<()> {
        self.hasher.update(chunk);
        self.bytes += chunk.len() as u64;
        self.writer
            .as_mut()
            .expect("upload writer used after finish")
            .write_all(chunk)
    }

    pub fn finish(mut self) -> std::io::Result<UploadedCsv> {
        let writer = self.writer.take().expect("upload writer finished twice");
        writer.into_inner().map_err(|error| error.into_error())?.sync_all()?;
        let hasher = std::mem::replace(&mut self.hasher, event_schema::Sha256Hasher::new());
        Ok(UploadedCsv {
            path: self.path.take().expect("upload path"),
            sha256: hasher.finish_hex(),
            bytes: self.bytes,
        })
    }
}

impl Drop for UploadWriter {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            self.writer.take();
            let _ = fs::remove_file(path);
        }
    }
}

/// 2.59.19 — CSV reçu en entier sur disque ; supprimé quand il est lâché.
pub struct UploadedCsv {
    path: PathBuf,
    pub sha256: String,
    pub bytes: u64,
}

impl Drop for UploadedCsv {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// 2.59.19 — identité EXACTE et compacte d'une cellule pour la détection
/// des doublons (relecture CLAUDE1 7530758810 : pas de hash, donc aucune
/// collision) : technologie, MCC et MNC numériques avec la longueur du MNC
/// (« 01 » ≠ « 001 »), NCI ou ECI. 16 octets par cellule.
fn cell_identity_key(cell: &CellRecord) -> (u8, u16, u16, u8, u64) {
    let number = |digits: &str| digits.parse::<u16>().unwrap_or(u16::MAX);
    if cell.technology == "5G" {
        (0, number(&cell.mcc), number(&cell.mnc), cell.mnc.len() as u8, cell.nci.unwrap_or(0))
    } else {
        (1, number(&cell.mcc), number(&cell.mnc), cell.mnc.len() as u8, u64::from(cell.eci.unwrap_or(0)))
    }
}

/// 2.59.19 — lecture en flux : chaque cellule valide est passée à `sink`
/// (écriture du snapshot) puis oubliée ; le rapport ne garde que les
/// compteurs, `PREVIEW_ROWS` cellules et `MAX_REPORTED_ERRORS` erreurs.
fn scan_csv<R: std::io::Read>(
    reader: R,
    snapshot_id: String,
    sink: &mut dyn FnMut(&CellRecord) -> std::io::Result<()>,
) -> std::io::Result<ValidationReport> {
    let mut errors = Vec::new();
    let mut dropped = 0usize;
    let mut preview = Vec::new();
    let mut valid_rows = 0usize;
    let mut cells_by_technology = BTreeMap::new();
    let mut seen: std::collections::HashSet<(u8, u16, u16, u8, u64)> = std::collections::HashSet::new();
    let mut reader = csv::ReaderBuilder::new()
        .trim(csv::Trim::All)
        .from_reader(reader);
    let columns = match reader.headers() {
        Ok(headers) => header_columns(headers, &mut errors),
        Err(error) if error.is_io_error() => {
            return Err(std::io::Error::new(std::io::ErrorKind::Other, error.to_string()));
        }
        Err(error) => {
            errors.push(validation_error(
                1,
                "header",
                "HEADER_MISMATCH",
                &error.to_string(),
            ));
            BTreeMap::new()
        }
    };
    if !errors.is_empty() {
        bound_errors(&mut errors, &mut dropped);
        return Ok(ValidationReport {
            valid_rows: 0,
            error_count: errors.len() + dropped,
            errors_truncated: dropped > 0,
            errors,
            snapshot_id,
            cells_by_technology,
            preview,
        });
    }
    let width = columns.len();
    let mut row = csv::StringRecord::new();
    let mut line = 1usize;
    loop {
        bound_errors(&mut errors, &mut dropped);
        line += 1;
        match reader.read_record(&mut row) {
            Ok(false) => break,
            Ok(true) if row.len() == width => {}
            Ok(true) => {
                errors.push(validation_error(
                    line,
                    "row",
                    "MISSING_FIELD",
                    "row has the wrong number of columns",
                ));
                continue;
            }
            Err(error) if error.is_io_error() => {
                return Err(std::io::Error::new(std::io::ErrorKind::Other, error.to_string()));
            }
            Err(error) => {
                errors.push(validation_error(
                    line,
                    "row",
                    "MISSING_FIELD",
                    &error.to_string(),
                ));
                continue;
            }
        }
        if let Some(cell) = parse_row(line, &row, &columns, &mut errors) {
            if !seen.insert(cell_identity_key(&cell)) {
                errors.push(validation_error(
                    line,
                    "nci/eci",
                    "DUPLICATE_CELL",
                    "cell already appears in this snapshot",
                ));
                continue;
            }
            *cells_by_technology
                .entry(cell.technology.clone())
                .or_insert(0) += 1;
            valid_rows += 1;
            if errors.is_empty() && dropped == 0 {
                sink(&cell)?;
            }
            if preview.len() < PREVIEW_ROWS {
                preview.push(cell);
            }
        }
    }
    bound_errors(&mut errors, &mut dropped);
    Ok(ValidationReport {
        valid_rows,
        error_count: errors.len() + dropped,
        errors_truncated: dropped > 0,
        errors,
        snapshot_id,
        cells_by_technology,
        preview,
    })
}

/// 2.59.13 — colonnes par nom : les 11 de `CSV_HEADERS` obligatoires, celles
/// de `OPTIONAL_CSV_HEADERS` facultatives, toute autre refusée avec son nom.
fn header_columns(
    headers: &csv::StringRecord,
    errors: &mut Vec<ValidationError>,
) -> BTreeMap<String, usize> {
    let mut columns = BTreeMap::new();
    for (index, name) in headers.iter().enumerate() {
        let known = CSV_HEADERS.contains(&name) || OPTIONAL_CSV_HEADERS.contains(&name);
        if !known {
            errors.push(validation_error(
                1,
                name,
                "UNKNOWN_COLUMN",
                &format!("unknown column {name}"),
            ));
        } else if columns.insert(name.to_owned(), index).is_some() {
            errors.push(validation_error(
                1,
                name,
                "DUPLICATE_COLUMN",
                &format!("column {name} appears twice"),
            ));
        }
    }
    for name in CSV_HEADERS {
        if !columns.contains_key(name) {
            errors.push(validation_error(
                1,
                name,
                "MISSING_COLUMN",
                &format!("required column {name} is missing"),
            ));
        }
    }
    columns
}

/// Champs optionnels de 2.59.13 ; une valeur vide (ou une colonne absente)
/// donne `None`. Retourne `None` si une valeur présente est invalide.
struct OptionalFields {
    height: Option<f64>,
    azimuth: Option<u16>,
    texts: [Option<String>; 5],
    site_type: Option<String>,
}

fn parse_optional_fields(
    line: usize,
    value: &dyn Fn(&str) -> String,
    errors: &mut Vec<ValidationError>,
) -> Option<OptionalFields> {
    let mut valid = true;
    let height = match value("height").as_str() {
        "" => None,
        raw => match raw.parse::<f64>() {
            Ok(height) if height.is_finite() && height >= 0.0 => Some(height),
            _ => {
                errors.push(validation_error(
                    line,
                    "height",
                    "BAD_HEIGHT",
                    "height must be a decimal number of metres >= 0",
                ));
                valid = false;
                None
            }
        },
    };
    let azimuth = match value("azimuth").as_str() {
        "" => None,
        raw => match raw.parse::<u16>() {
            Ok(360) => Some(0),
            Ok(azimuth) if azimuth < 360 => Some(azimuth),
            _ => {
                errors.push(validation_error(
                    line,
                    "azimuth",
                    "BAD_AZIMUTH",
                    "azimuth must be an integer from 0 to 360 degrees",
                ));
                valid = false;
                None
            }
        },
    };
    let mut texts: [Option<String>; 5] = Default::default();
    for (slot, column) in texts.iter_mut().zip(TEXT_COLUMNS) {
        let raw = value(column);
        if raw.is_empty() {
            continue;
        }
        if valid_reference_text(&raw) {
            *slot = Some(raw);
        } else {
            errors.push(validation_error(
                line,
                column,
                "BAD_TEXT",
                "text must have 1 to 64 letters, digits, spaces or - _ . ' / and no subscriber identity",
            ));
            valid = false;
        }
    }
    let site_type = match value("site_type").as_str() {
        "" => None,
        raw => match SITE_TYPES
            .iter()
            .find(|allowed| allowed.eq_ignore_ascii_case(raw))
        {
            Some(allowed) => Some((*allowed).to_owned()),
            None => {
                errors.push(validation_error(
                    line,
                    "site_type",
                    "BAD_SITE_TYPE",
                    "site_type must be AXE, TGV or Legacy",
                ));
                valid = false;
                None
            }
        },
    };
    valid.then_some(OptionalFields {
        height,
        azimuth,
        texts,
        site_type,
    })
}

/// 2.59.13 — texte libre du référentiel : 1 à 64 caractères, lettres (accents
/// compris), chiffres, espace et `- _ . ' ’ /` ; aucun caractère de contrôle ;
/// aucune identité d'abonné (`text_has_identity`).
fn valid_reference_text(text: &str) -> bool {
    let count = text.chars().count();
    (1..=64).contains(&count)
        && text.chars().all(|character| {
            character.is_alphanumeric()
                || matches!(character, ' ' | '-' | '_' | '.' | '\'' | '\u{2019}' | '/')
        })
        && !crate::dashboards::text_has_identity(text)
}

fn parse_row(
    line: usize,
    row: &csv::StringRecord,
    columns: &BTreeMap<String, usize>,
    errors: &mut Vec<ValidationError>,
) -> Option<CellRecord> {
    let value = |name: &str| {
        columns
            .get(name)
            .and_then(|index| row.get(*index))
            .unwrap_or("")
    };
    let owned = |name: &str| value(name).to_owned();
    let optional = parse_optional_fields(line, &owned, errors)?;
    let [vendor, plaque, dor, city, arcep_category] = optional.texts;
    let required = |name: &str, errors: &mut Vec<ValidationError>| {
        let value = value(name);
        if value.is_empty() {
            errors.push(validation_error(
                line,
                name,
                "MISSING_FIELD",
                "required field is empty",
            ));
            None
        } else {
            Some(value)
        }
    };
    let technology = required("technology", errors)?.to_ascii_uppercase();
    let technology = match technology.as_str() {
        "5G" | "NR" => "5G".to_owned(),
        "LTE" | "4G" => "LTE".to_owned(),
        _ => {
            errors.push(validation_error(
                line,
                "technology",
                "MISSING_FIELD",
                "technology must be 5G or LTE",
            ));
            return None;
        }
    };
    let mcc = required("mcc", errors)?.to_owned();
    let mnc = required("mnc", errors)?.to_owned();
    if mcc.len() != 3
        || !mcc.chars().all(|ch| ch.is_ascii_digit())
        || !(2..=3).contains(&mnc.len())
        || !mnc.chars().all(|ch| ch.is_ascii_digit())
    {
        errors.push(validation_error(
            line,
            "mcc/mnc",
            "BAD_MCC_MNC",
            "MCC must have 3 digits and MNC 2 or 3 digits",
        ));
        return None;
    }
    let latitude = parse_f64(required("latitude", errors)?, line, "latitude", errors)?;
    let longitude = parse_f64(required("longitude", errors)?, line, "longitude", errors)?;
    if !(-90.0..=90.0).contains(&latitude) || !(-180.0..=180.0).contains(&longitude) {
        errors.push(validation_error(
            line,
            "latitude/longitude",
            "BAD_LAT_LON",
            "latitude or longitude is out of range",
        ));
        return None;
    }
    let cell_id = parse_u64(required("cell_id", errors)?, line, "cell_id", errors)?;
    if technology == "5G" {
        let gnb_id = parse_u64(required("gnb_id", errors)?, line, "gnb_id", errors)?;
        let length = parse_u64(
            required("gnb_id_length", errors)?,
            line,
            "gnb_id_length",
            errors,
        )?;
        if !(22..=32).contains(&length) || gnb_id >= (1u64 << length) {
            errors.push(validation_error(
                line,
                "gnb_id_length",
                "BAD_GNB_ID_LENGTH",
                "gNB ID length must be 22..32 and contain the gNB ID",
            ));
            return None;
        }
        let local_bits = 36 - length;
        if cell_id >= (1u64 << local_bits) {
            errors.push(validation_error(
                line,
                "cell_id",
                "NCI_MISMATCH",
                "cell ID does not fit the NCI local bits",
            ));
            return None;
        }
        let nci = parse_u64(required("nci", errors)?, line, "nci", errors)?;
        if nci != (gnb_id << local_bits) | cell_id || nci >= (1u64 << 36) {
            errors.push(validation_error(
                line,
                "nci",
                "NCI_MISMATCH",
                "NCI does not match gNB ID, length and cell ID",
            ));
            return None;
        }
        Some(CellRecord {
            technology,
            mcc,
            mnc,
            gnb_id: Some(gnb_id),
            gnb_id_length: Some(length as u8),
            nci: Some(nci),
            enb_id: None,
            eci: None,
            cell_id: cell_id as u32,
            latitude,
            longitude,
            height: optional.height,
            azimuth: optional.azimuth,
            vendor,
            plaque,
            dor,
            city,
            site_type: optional.site_type,
            arcep_category,
        })
    } else {
        let enb_id = parse_u64(required("enb_id", errors)?, line, "enb_id", errors)?;
        let eci = parse_u64(required("eci", errors)?, line, "eci", errors)?;
        if enb_id >= (1u64 << 20)
            || cell_id >= 256
            || eci != (enb_id << 8) | cell_id
            || eci >= (1u64 << 28)
        {
            errors.push(validation_error(
                line,
                "eci",
                "ECI_MISMATCH",
                "ECI does not match eNB ID and cell ID",
            ));
            return None;
        }
        Some(CellRecord {
            technology,
            mcc,
            mnc,
            gnb_id: None,
            gnb_id_length: None,
            nci: None,
            enb_id: Some(enb_id as u32),
            eci: Some(eci as u32),
            cell_id: cell_id as u32,
            latitude,
            longitude,
            height: optional.height,
            azimuth: optional.azimuth,
            vendor,
            plaque,
            dor,
            city,
            site_type: optional.site_type,
            arcep_category,
        })
    }
}

fn parse_u64(
    value: &str,
    line: usize,
    column: &str,
    errors: &mut Vec<ValidationError>,
) -> Option<u64> {
    let parsed = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .map(|hex| u64::from_str_radix(hex, 16))
        .unwrap_or_else(|| value.parse::<u64>());
    parsed
        .map_err(|_| {
            errors.push(validation_error(
                line,
                column,
                "MISSING_FIELD",
                "expected an unsigned integer",
            ))
        })
        .ok()
}

fn parse_f64(
    value: &str,
    line: usize,
    column: &str,
    errors: &mut Vec<ValidationError>,
) -> Option<f64> {
    value
        .parse::<f64>()
        .map_err(|_| {
            errors.push(validation_error(
                line,
                column,
                "BAD_LAT_LON",
                "expected a decimal coordinate",
            ))
        })
        .ok()
}

fn validation_error(line: usize, column: &str, code: &str, message: &str) -> ValidationError {
    ValidationError {
        line,
        column: column.to_owned(),
        code: code.to_owned(),
        message: message.to_owned(),
    }
}

fn safe_snapshot_id(value: &str) -> bool {
    value.starts_with("snapshot-")
        && value.len() == 33
        && value[9..].chars().all(|ch| ch.is_ascii_hexdigit())
}

fn epoch_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, StoreError> {
    let bytes =
        fs::read(path).map_err(|error| StoreError::new("SNAPSHOT_NOT_FOUND", error.to_string()))?;
    serde_json::from_slice(&bytes)
        .map_err(|error| StoreError::new("CELL_REFERENCE_INVALID", error.to_string()))
}

/// Écrit un nouveau fichier de façon atomique : temporaire `create_new` en
/// 0600, contenu écrit en flux par `write` dans un `BufWriter`, fsync, lien
/// dur vers la cible (refusé si elle existe), fsync du répertoire.
fn write_new_atomic(
    path: &Path,
    write: impl FnOnce(&mut std::io::BufWriter<fs::File>) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let temporary = path.with_extension(format!("json.{}.tmp", std::process::id()));
    let result = (|| {
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temporary)?;
        let mut writer = std::io::BufWriter::new(file);
        write(&mut writer)?;
        let file = writer.into_inner().map_err(|error| error.into_error())?;
        file.sync_all()?;
        fs::hard_link(&temporary, path)?;
        fs::remove_file(&temporary)?;
        fs::File::open(path.parent().unwrap())?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn write_replace_atomic(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let temporary = path.with_extension(format!("json.{}.tmp", std::process::id()));
    let result = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        fs::File::open(path.parent().unwrap())?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result.map_err(|error| StoreError::new("CELL_REFERENCE_WRITE_FAILED", error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);

    fn root(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "oiran-cell-reference-{label}-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn valid_csv() -> Vec<u8> {
        format!(
            "{}\n5G,001,01,100,22,1638407,,,7,48.1,2.1\nLTE,001,01,,,,200,51208,8,48.2,2.2\n",
            CSV_HEADERS.join(",")
        )
        .into_bytes()
    }

    #[test]
    fn valid_csv_contains_two_cells() {
        let root = root("valid");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let report = store.validate(&valid_csv());
        assert_eq!(report.valid_rows, 2);
        assert!(report.errors.is_empty());
        assert_eq!(report.cells_by_technology.get("5G"), Some(&1));
        assert_eq!(report.cells_by_technology.get("LTE"), Some(&1));
        assert_eq!(
            fs::read_dir(&root).unwrap().count(),
            0,
            "dry run wrote files"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn bad_nci_reports_line_two_and_writes_nothing() {
        let root = root("bad-nci");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let csv = format!(
            "{}\n5G,001,01,100,22,1638408,,,7,48.1,2.1\n",
            CSV_HEADERS.join(",")
        );
        let report = store.import(csv.as_bytes(), "operator").unwrap_err();
        let ImportError::Validation(report) = report else {
            panic!("expected validation")
        };
        assert!(report
            .errors
            .iter()
            .any(|error| error.line == 2 && error.code == "NCI_MISMATCH"));
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn duplicate_cell_is_rejected() {
        let root = root("duplicate");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let csv = format!(
            "{}\n5G,001,01,100,22,1638407,,,7,48.1,2.1\n5G,001,01,100,22,1638407,,,7,48.2,2.2\n",
            CSV_HEADERS.join(",")
        );
        let report = store.validate(csv.as_bytes());
        assert!(report
            .errors
            .iter()
            .any(|error| error.code == "DUPLICATE_CELL"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn existing_snapshot_is_never_overwritten() {
        let root = root("existing");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let csv = valid_csv();
        let first = store.import(&csv, "operator").unwrap();
        let before = fs::read(store.snapshot_path(&first.snapshot_id)).unwrap();
        let report = store.validate(&csv);
        assert!(report
            .errors
            .iter()
            .any(|error| error.code == "SNAPSHOT_EXISTS"));
        assert!(matches!(
            store.import(&csv, "operator"),
            Err(ImportError::Validation(_))
        ));
        assert_eq!(
            fs::read(store.snapshot_path(&first.snapshot_id)).unwrap(),
            before
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn activation_records_actor_time_snapshot_and_cell_count() {
        let root = root("activate");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let snapshot = store.import(&valid_csv(), "operator").unwrap();
        let audit = store.activate(&snapshot.snapshot_id, "operator").unwrap();
        assert_eq!(audit["who"], "operator");
        assert_eq!(audit["snapshot_id"], snapshot.snapshot_id);
        assert_eq!(audit["cell_count"], 2);
        assert!(audit["when_epoch_ms"].as_u64().is_some());
        let list = store.list().unwrap();
        assert_eq!(list["active_snapshot_id"], snapshot.snapshot_id);
        fs::remove_dir_all(root).unwrap();
    }

    // ---- 2.59.13 (cœur OIRAN-POLARIS #14 7519218944) ----

    fn codes_2_59_13(report: &ValidationReport) -> Vec<(String, String)> {
        report
            .errors
            .iter()
            .map(|error| (error.column.clone(), error.code.clone()))
            .collect()
    }

    /// Colonnes par nom, ordre libre, les 8 colonnes optionnelles lues :
    /// 360° ramené à 0, `site_type` sans casse, accents et apostrophe en ville,
    /// valeurs vides admises.
    #[test]
    fn columns_are_read_by_name_with_the_optional_site_fields_2_59_13() {
        let root = root("columns-2-59-13");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let csv = "arcep_category,site_type,city,dor,plaque,vendor,azimuth,height,longitude,latitude,cell_id,eci,enb_id,nci,gnb_id_length,gnb_id,mnc,mcc,technology\n\
                   Zone A,tgv,L'Haÿ-les-Roses,DOR Est,Plaque-1,Vendor A,360,32.5,2.1,48.1,7,,,1638407,22,100,01,001,5G\n\
                   ,,,,,,,,2.2,48.2,8,51208,200,,,,01,001,LTE\n";
        let report = store.validate(csv.as_bytes());
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.valid_rows, 2);
        let first = &report.preview[0];
        assert_eq!(first.nci, Some(1638407));
        assert_eq!(first.height, Some(32.5));
        assert_eq!(first.azimuth, Some(0), "360 is brought back to 0");
        assert_eq!(first.site_type.as_deref(), Some("TGV"));
        assert_eq!(first.city.as_deref(), Some("L'Haÿ-les-Roses"));
        assert_eq!(first.vendor.as_deref(), Some("Vendor A"));
        assert_eq!(first.plaque.as_deref(), Some("Plaque-1"));
        assert_eq!(first.dor.as_deref(), Some("DOR Est"));
        assert_eq!(first.arcep_category.as_deref(), Some("Zone A"));
        let second = &report.preview[1];
        assert_eq!(second.eci, Some(51208));
        assert_eq!((second.height, second.azimuth, second.site_type.as_ref()), (None, None, None));
        fs::remove_dir_all(root).unwrap();
    }

    /// Un CSV d'avant 2.59.13 (11 colonnes) reste valide et ses cellules
    /// n'ont aucun champ optionnel.
    #[test]
    fn an_eleven_column_csv_stays_valid_2_59_13() {
        let root = root("legacy-2-59-13");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let report = store.validate(&valid_csv());
        assert!(report.errors.is_empty());
        assert_eq!(report.preview[0].height, None);
        assert_eq!(report.preview[0].vendor, None);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn an_unknown_column_is_refused_with_its_name_2_59_13() {
        let root = root("unknown-2-59-13");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let csv = format!("{},site_name\n5G,001,01,100,22,1638407,,,7,48.1,2.1,x\n", CSV_HEADERS.join(","));
        let report = store.validate(csv.as_bytes());
        assert_eq!(codes_2_59_13(&report), vec![("site_name".into(), "UNKNOWN_COLUMN".into())]);
        assert!(report.errors[0].message.contains("site_name"));
        assert_eq!(report.valid_rows, 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_missing_required_column_is_refused_with_its_name_2_59_13() {
        let root = root("missing-2-59-13");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let headers: Vec<&str> = CSV_HEADERS.iter().copied().filter(|name| *name != "longitude").collect();
        let csv = format!("{}\n5G,001,01,100,22,1638407,,,7,48.1\n", headers.join(","));
        let report = store.validate(csv.as_bytes());
        assert_eq!(codes_2_59_13(&report), vec![("longitude".into(), "MISSING_COLUMN".into())]);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_duplicate_column_is_refused_2_59_13() {
        let root = root("duplicate-column-2-59-13");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let csv = format!("{},height,height\n5G,001,01,100,22,1638407,,,7,48.1,2.1,1,2\n", CSV_HEADERS.join(","));
        let report = store.validate(csv.as_bytes());
        assert_eq!(codes_2_59_13(&report), vec![("height".into(), "DUPLICATE_COLUMN".into())]);
        fs::remove_dir_all(root).unwrap();
    }

    /// Une valeur optionnelle invalide refuse la ligne avec sa colonne et son code.
    fn refused_optional_2_59_13(column: &str, bad: &str, code: &str) {
        let root = root("optional-2-59-13");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let mut writer = csv::Writer::from_writer(Vec::new());
        let mut header: Vec<&str> = CSV_HEADERS.to_vec();
        header.push(column);
        writer.write_record(&header).unwrap();
        writer
            .write_record(["5G", "001", "01", "100", "22", "1638407", "", "", "7", "48.1", "2.1", bad])
            .unwrap();
        let report = store.validate(&writer.into_inner().unwrap());
        assert_eq!(
            codes_2_59_13(&report),
            vec![(column.to_owned(), code.to_owned())],
            "{column}={bad:?}"
        );
        assert_eq!(report.valid_rows, 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_negative_height_is_refused_2_59_13() {
        refused_optional_2_59_13("height", "-1", "BAD_HEIGHT");
        refused_optional_2_59_13("height", "NaN", "BAD_HEIGHT");
    }

    #[test]
    fn an_azimuth_above_360_or_decimal_is_refused_2_59_13() {
        refused_optional_2_59_13("azimuth", "361", "BAD_AZIMUTH");
        refused_optional_2_59_13("azimuth", "12.5", "BAD_AZIMUTH");
    }

    #[test]
    fn a_site_type_outside_the_closed_list_is_refused_2_59_13() {
        refused_optional_2_59_13("site_type", "Urban", "BAD_SITE_TYPE");
    }

    #[test]
    fn a_text_longer_than_64_characters_is_refused_2_59_13() {
        for column in TEXT_COLUMNS {
            refused_optional_2_59_13(column, &"a".repeat(65), "BAD_TEXT");
        }
    }

    #[test]
    fn a_text_with_a_control_character_is_refused_2_59_13() {
        for column in TEXT_COLUMNS {
            refused_optional_2_59_13(column, "Vendor\u{7}A", "BAD_TEXT");
        }
    }

    #[test]
    fn a_text_carrying_a_subscriber_identity_is_refused_2_59_13() {
        for column in TEXT_COLUMNS {
            refused_optional_2_59_13(column, "site 1234567890", "BAD_TEXT");
            refused_optional_2_59_13(column, "imsi-x", "BAD_TEXT");
        }
    }

    /// R2 : la validation compte toutes les lignes mais n'en sert que
    /// `PREVIEW_ROWS` ; l'import enregistre toutes les cellules.
    #[test]
    fn the_preview_is_bounded_but_every_cell_is_imported_2_59_13() {
        let root = root("preview-2-59-13");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let mut csv = format!("{}\n", CSV_HEADERS.join(","));
        for enb in 0..(PREVIEW_ROWS as u64 + 50) {
            csv.push_str(&format!("LTE,001,01,,,,{enb},{},1,48.2,2.2\n", (enb << 8) | 1));
        }
        let report = store.validate(csv.as_bytes());
        assert!(report.errors.is_empty(), "{:?}", report.errors.first());
        assert_eq!(report.valid_rows, PREVIEW_ROWS + 50);
        assert_eq!(report.preview.len(), PREVIEW_ROWS);
        let snapshot = store.import(csv.as_bytes(), "operator").unwrap();
        assert_eq!(snapshot.cell_count, PREVIEW_ROWS + 50);
        let stored: SnapshotDocument =
            serde_json::from_slice(&fs::read(store.snapshot_path(&snapshot.snapshot_id)).unwrap()).unwrap();
        assert_eq!(stored.cells.len(), PREVIEW_ROWS + 50);
        fs::remove_dir_all(root).unwrap();
    }

    /// R2 : `list()` et `activate()` lisent le résumé, pas les cellules : un
    /// snapshot dont les cellules sont illisibles reste listé et activable.
    #[test]
    fn list_and_activate_read_the_summary_not_the_cells_2_59_13() {
        let root = root("summary-2-59-13");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let snapshot = store.import(&valid_csv(), "operator").unwrap();
        fs::write(store.snapshot_path(&snapshot.snapshot_id), b"not json").unwrap();
        let list = store.list().unwrap();
        assert_eq!(list["snapshots"][0]["snapshot_id"], snapshot.snapshot_id);
        assert_eq!(list["snapshots"][0]["cell_count"], 2);
        let audit = store.activate(&snapshot.snapshot_id, "operator").unwrap();
        assert_eq!(audit["cell_count"], 2);
        fs::remove_dir_all(root).unwrap();
    }

    /// Un snapshot d'avant 2.59.13 (sans résumé) reste listé.
    #[test]
    fn a_snapshot_without_summary_is_still_listed_2_59_13() {
        let root = root("legacy-summary-2-59-13");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let snapshot = store.import(&valid_csv(), "operator").unwrap();
        fs::remove_file(store.summary_path(&snapshot.snapshot_id)).unwrap();
        let list = store.list().unwrap();
        assert_eq!(list["snapshots"].as_array().unwrap().len(), 1);
        assert_eq!(list["snapshots"][0]["cell_count"], 2);
        fs::remove_dir_all(root).unwrap();
    }

    // ---- 2.59.13-r1 (cœur OIRAN-POLARIS #14 7521579442) ----

    /// Garde M : le snapshot écrit est du JSON compact (aucun saut de ligne ni
    /// indentation) qui se relit avec toutes ses cellules.
    #[test]
    fn the_snapshot_is_written_as_compact_json_2_59_13_r1() {
        let root = root("compact-2-59-13-r1");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let snapshot = store.import(&valid_csv(), "operator").unwrap();
        let bytes = fs::read(store.snapshot_path(&snapshot.snapshot_id)).unwrap();
        assert!(!bytes.contains(&b'\n'), "snapshot is pretty-printed");
        assert!(!bytes.windows(2).any(|pair| pair == b": "), "snapshot is pretty-printed");
        let read: SnapshotDocument = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(read.cells.len(), 2);
        assert_eq!(read.cells.len(), snapshot.cell_count);
        let leftovers = fs::read_dir(&root)
            .unwrap()
            .filter(|entry| entry.as_ref().unwrap().file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(leftovers, 0, "temporary file left behind");
        fs::remove_dir_all(root).unwrap();
    }

    /// Preuve 2.59.13-r1 — un CSV de 1 500 lignes invalides ne sert que
    /// 1 000 erreurs (avant -r1 : les 1 500).
    #[test]
    fn report_errors_are_bounded_to_one_thousand_2_59_13_r1() {
        let root = root("bounded-proof-2-59-13-r1");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let mut csv = format!("{}\n", CSV_HEADERS.join(","));
        for _ in 0..1_500 {
            csv.push_str("5G,001,01,100,22,1638408,,,7,48.1,2.1\n");
        }
        let report = store.validate(csv.as_bytes());
        assert_eq!(report.errors.len(), 1_000, "every error is served");
        fs::remove_dir_all(root).unwrap();
    }

    /// Le rapport sert au plus `MAX_REPORTED_ERRORS` erreurs, compte toutes
    /// les erreurs dans `error_count` et signale la troncature.
    #[test]
    fn report_errors_are_bounded_and_counted_2_59_13_r1() {
        let root = root("bounded-errors-2-59-13-r1");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let mut csv = format!("{}\n", CSV_HEADERS.join(","));
        for _ in 0..(MAX_REPORTED_ERRORS + 500) {
            csv.push_str("5G,001,01,100,22,1638408,,,7,48.1,2.1\n");
        }
        let report = store.validate(csv.as_bytes());
        assert_eq!(report.errors.len(), MAX_REPORTED_ERRORS);
        assert_eq!(report.error_count, MAX_REPORTED_ERRORS + 500);
        assert!(report.errors_truncated);
        assert_eq!(report.errors[0].line, 2);
        let served = serde_json::to_value(&report).unwrap();
        assert_eq!(served["error_count"], MAX_REPORTED_ERRORS + 500);
        assert_eq!(served["errors_truncated"], true);
        fs::remove_dir_all(root).unwrap();
    }

    /// Sous la borne, toutes les erreurs sont servies et rien n'est tronqué ;
    /// l'erreur `SNAPSHOT_EXISTS` ajoutée après le parsing est comptée.
    #[test]
    fn a_report_under_the_bound_is_complete_2_59_13_r1() {
        let root = root("complete-errors-2-59-13-r1");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let csv = format!("{}\n5G,001,01,100,22,1638408,,,7,48.1,2.1\n", CSV_HEADERS.join(","));
        let report = store.validate(csv.as_bytes());
        assert_eq!((report.errors.len(), report.error_count, report.errors_truncated), (1, 1, false));
        store.import(&valid_csv(), "operator").unwrap();
        let again = store.validate(&valid_csv());
        assert_eq!((again.errors.len(), again.error_count, again.errors_truncated), (1, 1, false));
        assert_eq!(again.errors[0].code, "SNAPSHOT_EXISTS");
        fs::remove_dir_all(root).unwrap();
    }

    /// 2.59.19 — `GET /cell-reference` (liste) sert la limite.
    #[test]
    fn the_list_serves_the_size_limit_2_59_19() {
        let root = root("max-2-59-19");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        assert_eq!(store.list().unwrap()["max_csv_bytes"], MAX_CSV_BYTES as u64);
        fs::remove_dir_all(root).unwrap();
    }

    /// 2.59.19 — la clé de doublon est exacte : même ECI sous MNC « 01 » et
    /// « 001 » = deux cellules ; même ECI sous le même PLMN = doublon.
    #[test]
    fn duplicate_detection_uses_the_exact_cell_identity_2_59_19() {
        let root = root("dup-key-2-59-19");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let header = CSV_HEADERS.join(",");
        let distinct = format!("{header}\nLTE,001,01,,,,200,51208,8,48.2,2.2\nLTE,001,001,,,,200,51208,8,48.2,2.2\n");
        let report = store.validate(distinct.as_bytes());
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.valid_rows, 2);
        let duplicate = format!("{header}\nLTE,001,01,,,,200,51208,8,48.2,2.2\nLTE,001,01,,,,200,51208,8,48.3,2.3\n");
        let report = store.validate(duplicate.as_bytes());
        assert_eq!(report.errors[0].code, "DUPLICATE_CELL");
        assert_eq!(report.errors[0].line, 3);
        fs::remove_dir_all(root).unwrap();
    }
}

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering as AtomicOrdering},
        Arc, Mutex,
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
const TEXT_COLUMNS: [&str; 5] = ["vendor", "plaque", "dor", "city", "arcep_category"];

/// 2.60.0 — clé d'une cellule NR du référentiel.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct NrCellKey {
    pub(crate) mcc: String,
    pub(crate) mnc: String,
    pub(crate) nci: u64,
}

/// 2.60.0 — colonnes du référentiel jointes à une ligne de session.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct CellReferenceFields {
    pub(crate) city: Option<String>,
    pub(crate) plaque: Option<String>,
    pub(crate) dor: Option<String>,
    pub(crate) vendor: Option<String>,
    pub(crate) site_type: Option<String>,
    pub(crate) arcep_category: Option<String>,
    pub(crate) height: Option<f64>,
    pub(crate) azimuth: Option<u16>,
}

impl CellReferenceFields {
    fn from_record(cell: &CellRecord) -> Self {
        Self {
            city: cell.city.clone(),
            plaque: cell.plaque.clone(),
            dor: cell.dor.clone(),
            vendor: cell.vendor.clone(),
            site_type: cell.site_type.clone(),
            arcep_category: cell.arcep_category.clone(),
            height: cell.height,
            azimuth: cell.azimuth,
        }
    }

    /// Les clés posées sur une ligne de session : seulement celles qui ont
    /// une valeur dans le référentiel, jamais inventées.
    pub(crate) fn entries(&self) -> Vec<(&'static str, serde_json::Value)> {
        let mut entries = Vec::new();
        for (key, value) in [
            ("city", &self.city),
            ("plaque", &self.plaque),
            ("dor", &self.dor),
            ("vendor", &self.vendor),
            ("site_type", &self.site_type),
            ("arcep_category", &self.arcep_category),
        ] {
            if let Some(value) = value.as_ref().filter(|value| !value.is_empty()) {
                entries.push((key, serde_json::json!(value)));
            }
        }
        if let Some(height) = self.height {
            entries.push(("height", serde_json::json!(height)));
        }
        if let Some(azimuth) = self.azimuth {
            entries.push(("azimuth", serde_json::json!(azimuth)));
        }
        entries
    }
}

/// 2.60.0 — toutes les clés que la jointure peut poser.
pub(crate) const CELL_REFERENCE_JOIN_KEYS: [&str; 8] = [
    "city", "plaque", "dor", "vendor", "site_type", "arcep_category", "height", "azimuth",
];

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
    /// 2.59.21-r1 (CLAUDE1 OIRAN-POLARIS #14 7534911668) — nombre d'erreurs par
    /// code, sur TOUTES les lignes (pas seulement les `errors` servies).
    #[serde(default)]
    pub error_counts: BTreeMap<String, usize>,
    /// 2.59.23 (demande Sadok, ANR2 OIRAN-POLARIS #14 7535774741) — lignes
    /// strictement identiques à une cellule déjà lue, ignorées (non comptées).
    #[serde(default)]
    pub duplicates_ignored: usize,
    /// 2.59.23 (cœur 7535847751 §2) — lignes en erreur, écartées par un import
    /// `skip_invalid` (hors conflits).
    #[serde(default)]
    pub rows_skipped: usize,
    /// 2.59.23 (cœur 7535847751 §3) — lignes des identités en conflit : TOUTES
    /// leurs variantes sont écartées, aucune n'est choisie.
    #[serde(default)]
    pub conflicts_excluded: usize,
    pub snapshot_id: String,
    pub cells_by_technology: BTreeMap<String, usize>,
    /// Les `PREVIEW_ROWS` premières cellules valides.
    pub preview: Vec<CellRecord>,
}

impl ValidationReport {
    /// 2.59.13-r1 — ajoute une erreur en respectant `MAX_REPORTED_ERRORS`.
    fn push_error(&mut self, error: ValidationError) {
        self.error_count += 1;
        *self.error_counts.entry(error.code.clone()).or_default() += 1;
        if self.errors.len() < MAX_REPORTED_ERRORS {
            self.errors.push(error);
        } else {
            self.errors_truncated = true;
        }
    }
}

/// 2.59.13-r1 — borne `errors` à `MAX_REPORTED_ERRORS` ; `dropped` cumule
/// les erreurs retirées.
fn bound_errors(
    errors: &mut Vec<ValidationError>,
    dropped: &mut usize,
    counts: &mut BTreeMap<String, usize>,
) {
    if errors.len() > MAX_REPORTED_ERRORS {
        for error in &errors[MAX_REPORTED_ERRORS..] {
            *counts.entry(error.code.clone()).or_default() += 1;
        }
        *dropped += errors.len() - MAX_REPORTED_ERRORS;
        errors.truncate(MAX_REPORTED_ERRORS);
    }
}

/// 2.59.21-r1 — ajoute aux comptes par code les erreurs gardées dans le rapport.
fn counted(errors: &[ValidationError], mut counts: BTreeMap<String, usize>) -> BTreeMap<String, usize> {
    for error in errors {
        *counts.entry(error.code.clone()).or_default() += 1;
    }
    counts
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
    /// 2.59.23 — lignes identiques ignorées à l'import (0 pour un ancien snapshot).
    #[serde(default)]
    pub duplicates_ignored: usize,
    /// 2.59.23 — import `skip_invalid` : lignes en erreur écartées, lignes des
    /// identités en conflit écartées, comptes par code (0 / vide sinon).
    #[serde(default)]
    pub rows_skipped: usize,
    #[serde(default)]
    pub conflicts_excluded: usize,
    #[serde(default)]
    pub error_counts: BTreeMap<String, usize>,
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
    /// 2.59.14 — index en grille du snapshot actif, construit à la première
    /// requête carte et invalidé par `activate()`.
    map_index: Mutex<Option<Arc<CellMapIndex>>>,
    map_index_builds: AtomicUsize,
    /// Tests : durée artificielle d'une construction d'index (ms), pour
    /// rendre la concurrence observable.
    #[cfg(test)]
    map_index_build_delay_ms: std::sync::atomic::AtomicU64,
}

// ---- 2.59.14 — carte des sites (cœur OIRAN-POLARIS #14 7522783684 §3,
// contrat CLAUDE2 7522837917, méthode BC4 `app/routes/sites.py`) ----

/// Plafond d'objets par réponse carte.
pub const MAP_MAX_FEATURES: usize = 2_000;
/// 2.59.25 (demande Sadok, ANR2 OIRAN-POLARIS #14 7544008020 ; périmètre
/// CLAUDE2 7544026434) — plafond de `GET /cell-reference/sites` : un site par
/// position distincte, jamais agrégé ; au-delà, `truncated` le dit.
pub const SITES_MAX: usize = 250_000;
/// Pas de la grille de l'index (degrés).
const MAP_GRID_STEP: f64 = 0.01;

/// 2.59.14 (pré-relecture CLAUDE1 7522851257 §1) — taille de case des
/// grappes selon le zoom : `360 / 2^(zoom+2)` degrés (≈ 1,4° au zoom 6,
/// 0,09° au zoom 10, 0,044° au zoom 11), pour qu'une emprise de taille écran
/// tienne sous la limite au lieu d'être tronquée par le sud.
pub fn cluster_step_degrees(zoom: u8) -> f64 {
    360.0 / f64::from(1u32 << (u32::from(zoom.min(20)) + 2))
}
/// Emprise maximale au niveau `cell` : 1° × 1° (2.59.16, cœur 7526421301 §2 ;
/// 16° × 11° en 2.59.14). Un écran au zoom ≥ 14 en est très loin.
const MAP_CELL_MAX_LNG_SPAN: f64 = 1.0;
const MAP_CELL_MAX_LAT_SPAN: f64 = 1.0;

#[derive(Clone, Debug, PartialEq)]
pub struct MapQuery {
    pub lng_min: f64,
    pub lat_min: f64,
    pub lng_max: f64,
    pub lat_max: f64,
    pub zoom: u8,
    pub limit: usize,
    /// `None` : toutes les technologies.
    pub technologies: Option<BTreeSet<String>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct MapQueryError {
    pub code: &'static str,
    pub message: String,
}

fn map_query_error(code: &'static str, message: impl Into<String>) -> MapQueryError {
    MapQueryError {
        code,
        message: message.into(),
    }
}

/// Lit `bbox`, `zoom`, `limit`, `technology` ; toute valeur invalide donne
/// un code 422 du contrat.
pub fn parse_map_query(params: &BTreeMap<String, String>) -> Result<MapQuery, MapQueryError> {
    let bbox = params
        .get("bbox")
        .ok_or_else(|| map_query_error("BAD_BBOX", "bbox is required"))?;
    let parts = bbox
        .split(',')
        .map(|part| part.trim().parse::<f64>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| map_query_error("BAD_BBOX", "bbox must be 4 comma-separated numbers"))?;
    let [lng_min, lat_min, lng_max, lat_max] = parts[..] else {
        return Err(map_query_error("BAD_BBOX", "bbox must be exactly 4 numbers"));
    };
    let finite = [lng_min, lat_min, lng_max, lat_max].iter().all(|value| value.is_finite());
    if !finite
        || !(-180.0..=180.0).contains(&lng_min)
        || !(-180.0..=180.0).contains(&lng_max)
        || !(-90.0..=90.0).contains(&lat_min)
        || !(-90.0..=90.0).contains(&lat_max)
    {
        return Err(map_query_error("BAD_BBOX", "bbox is outside [-180,180] x [-90,90]"));
    }
    if lng_min >= lng_max || lat_min >= lat_max {
        return Err(map_query_error("BAD_BBOX", "bbox min must be < max on each axis"));
    }
    let zoom = match params.get("zoom") {
        None => 10,
        Some(raw) => match raw.trim().parse::<u8>() {
            Ok(zoom) if zoom <= 22 => zoom,
            _ => return Err(map_query_error("BAD_ZOOM", "zoom must be an integer from 0 to 22")),
        },
    };
    let limit = match params.get("limit") {
        None => MAP_MAX_FEATURES,
        Some(raw) => match raw.trim().parse::<usize>() {
            Ok(limit) if (1..=MAP_MAX_FEATURES).contains(&limit) => limit,
            _ => {
                return Err(map_query_error(
                    "BAD_LIMIT",
                    format!("limit must be an integer from 1 to {MAP_MAX_FEATURES}"),
                ))
            }
        },
    };
    let technologies = match params.get("technology") {
        None => None,
        Some(raw) => {
            let mut set = BTreeSet::new();
            for value in raw.split(',').map(str::trim).filter(|value| !value.is_empty()) {
                match value.to_ascii_uppercase().as_str() {
                    "5G" => set.insert("5G".to_owned()),
                    "LTE" => set.insert("LTE".to_owned()),
                    _ => {
                        return Err(map_query_error(
                            "BAD_TECHNOLOGY",
                            "technology must be 5G, LTE or 5G,LTE",
                        ))
                    }
                };
            }
            if set.is_empty() {
                return Err(map_query_error("BAD_TECHNOLOGY", "technology must be 5G, LTE or 5G,LTE"));
            }
            Some(set)
        }
    };
    if zoom >= 15
        && (lng_max - lng_min > MAP_CELL_MAX_LNG_SPAN || lat_max - lat_min > MAP_CELL_MAX_LAT_SPAN)
    {
        return Err(map_query_error(
            "BBOX_TOO_LARGE",
            "at cell zoom (>= 15) the bbox must not be wider than 1 x 1 degree",
        ));
    }
    Ok(MapQuery {
        lng_min,
        lat_min,
        lng_max,
        lat_max,
        zoom,
        limit,
        technologies,
    })
}

fn grid_key(latitude: f64, longitude: f64) -> (i32, i32) {
    (
        (latitude / MAP_GRID_STEP).floor() as i32,
        (longitude / MAP_GRID_STEP).floor() as i32,
    )
}

/// Index en grille d'un snapshot : chaque cellule est stockée UNE fois dans
/// `cells`, les cases ne gardent que des indices.
/// 2.59.20 (OOM de la 2.59.19, CLAUDE1 7533761529, arbitrage cœur 7533796404 §B)
/// — une cellule de l'index carte, sans chaîne : coordonnées, identifiants
/// numériques et indices dans la table des textes (`NO_TEXT` = absent).
/// Environ 90 octets par cellule au lieu d'un `CellRecord` complet.
#[derive(Clone, Debug)]
pub(crate) struct CompactCell {
    latitude: f64,
    longitude: f64,
    height: f64,
    nci_or_eci: u64,
    gnb_id: u32,
    enb_id: u32,
    cell_id: u32,
    mcc: u16,
    mnc: u16,
    azimuth: u16,
    mnc_len: u8,
    gnb_id_length: u8,
    /// bit 0 : 5G ; bit 1 : `height` présent ; bit 2 : `azimuth` présent ;
    /// bit 3 : `gnb_id` présent ; bit 4 : `enb_id` présent.
    flags: u8,
    /// vendor, plaque, dor, city, site_type, arcep_category.
    texts: [u32; 6],
}

const NO_TEXT: u32 = u32::MAX;
const IS_5G: u8 = 1;
const HAS_HEIGHT: u8 = 2;
const HAS_AZIMUTH: u8 = 4;
const HAS_GNB: u8 = 8;
const HAS_ENB: u8 = 16;

impl CompactCell {
    fn is_5g(&self) -> bool {
        self.flags & IS_5G != 0
    }

    fn technology(&self) -> &'static str {
        if self.is_5g() {
            "5G"
        } else {
            "LTE"
        }
    }
}

/// Index en grille d'un snapshot : chaque cellule est stockée UNE fois, en
/// forme compacte (2.59.20) ; les cases ne gardent que des indices ; les
/// textes répétés (constructeur, ville…) sont stockés une fois.
pub(crate) struct CellMapIndex {
    snapshot_id: String,
    cells: Vec<CompactCell>,
    texts: Vec<String>,
    grid: std::collections::HashMap<(i32, i32), Vec<u32>>,
}

/// Construction de l'index cellule par cellule (aucune liste de `CellRecord`).
struct CellMapIndexBuilder {
    cells: Vec<CompactCell>,
    texts: Vec<String>,
    text_ids: std::collections::HashMap<String, u32>,
}

impl CellMapIndexBuilder {
    fn new() -> Self {
        Self {
            cells: Vec::new(),
            texts: Vec::new(),
            text_ids: std::collections::HashMap::new(),
        }
    }

    fn text(&mut self, value: &Option<String>) -> u32 {
        let Some(value) = value else {
            return NO_TEXT;
        };
        if let Some(id) = self.text_ids.get(value) {
            return *id;
        }
        let id = self.texts.len() as u32;
        self.texts.push(value.clone());
        self.text_ids.insert(value.clone(), id);
        id
    }

    fn push(&mut self, cell: &CellRecord) {
        let mut flags = 0u8;
        if cell.technology == "5G" {
            flags |= IS_5G;
        }
        if cell.height.is_some() {
            flags |= HAS_HEIGHT;
        }
        if cell.azimuth.is_some() {
            flags |= HAS_AZIMUTH;
        }
        if cell.gnb_id.is_some() {
            flags |= HAS_GNB;
        }
        if cell.enb_id.is_some() {
            flags |= HAS_ENB;
        }
        let texts = [
            self.text(&cell.vendor),
            self.text(&cell.plaque),
            self.text(&cell.dor),
            self.text(&cell.city),
            self.text(&cell.site_type),
            self.text(&cell.arcep_category),
        ];
        self.cells.push(CompactCell {
            latitude: cell.latitude,
            longitude: cell.longitude,
            height: cell.height.unwrap_or(0.0),
            nci_or_eci: if cell.technology == "5G" {
                cell.nci.unwrap_or(0)
            } else {
                u64::from(cell.eci.unwrap_or(0))
            },
            gnb_id: cell.gnb_id.unwrap_or(0) as u32,
            enb_id: cell.enb_id.unwrap_or(0),
            cell_id: cell.cell_id,
            mcc: cell.mcc.parse().unwrap_or(0),
            mnc: cell.mnc.parse().unwrap_or(0),
            azimuth: cell.azimuth.unwrap_or(0),
            mnc_len: cell.mnc.len() as u8,
            gnb_id_length: cell.gnb_id_length.unwrap_or(0),
            flags,
            texts,
        });
    }

    fn finish(self, snapshot_id: String) -> CellMapIndex {
        let mut grid: std::collections::HashMap<(i32, i32), Vec<u32>> =
            std::collections::HashMap::new();
        for (index, cell) in self.cells.iter().enumerate() {
            grid.entry(grid_key(cell.latitude, cell.longitude))
                .or_default()
                .push(index as u32);
        }
        let mut cells = self.cells;
        cells.shrink_to_fit();
        CellMapIndex {
            snapshot_id,
            cells,
            texts: self.texts,
            grid,
        }
    }
}

impl CellMapIndex {
    #[cfg(test)]
    fn new(snapshot_id: String, cells: Vec<CellRecord>) -> Self {
        let mut builder = CellMapIndexBuilder::new();
        for cell in &cells {
            builder.push(cell);
        }
        builder.finish(snapshot_id)
    }

    /// 2.59.20 — index construit en lisant le snapshot EN FLUX : les cellules
    /// sont désérialisées une à une et converties aussitôt.
    fn from_snapshot_file(snapshot_id: String, path: &Path) -> Result<Self, StoreError> {
        let file = fs::File::open(path)
            .map_err(|error| StoreError::new("SNAPSHOT_NOT_FOUND", error.to_string()))?;
        let mut builder = CellMapIndexBuilder::new();
        read_snapshot_cells(std::io::BufReader::new(file), &mut |cell| builder.push(&cell))
            .map_err(|error| StoreError::new("CELL_REFERENCE_INVALID", error.to_string()))?;
        Ok(builder.finish(snapshot_id))
    }

    fn text(&self, id: u32) -> Option<String> {
        (id != NO_TEXT).then(|| self.texts[id as usize].clone())
    }

    /// La cellule complète, reconstruite pour les seuls objets servis.
    fn decode(&self, cell: &CompactCell) -> CellRecord {
        let mcc = format!("{:03}", cell.mcc);
        let mnc = format!("{:0width$}", cell.mnc, width = usize::from(cell.mnc_len));
        let five_g = cell.is_5g();
        CellRecord {
            technology: cell.technology().to_owned(),
            mcc,
            mnc,
            gnb_id: (cell.flags & HAS_GNB != 0).then_some(u64::from(cell.gnb_id)),
            gnb_id_length: five_g.then_some(cell.gnb_id_length),
            nci: five_g.then_some(cell.nci_or_eci),
            enb_id: (cell.flags & HAS_ENB != 0).then_some(cell.enb_id),
            eci: (!five_g).then_some(cell.nci_or_eci as u32),
            cell_id: cell.cell_id,
            latitude: cell.latitude,
            longitude: cell.longitude,
            height: (cell.flags & HAS_HEIGHT != 0).then_some(cell.height),
            azimuth: (cell.flags & HAS_AZIMUTH != 0).then_some(cell.azimuth),
            vendor: self.text(cell.texts[0]),
            plaque: self.text(cell.texts[1]),
            dor: self.text(cell.texts[2]),
            city: self.text(cell.texts[3]),
            site_type: self.text(cell.texts[4]),
            arcep_category: self.text(cell.texts[5]),
        }
    }

    /// Nombre d'entrées de cellule dans la grille (une par cellule).
    #[cfg(test)]
    pub(crate) fn grid_entries(&self) -> usize {
        self.grid.values().map(Vec::len).sum()
    }

    fn matching(&self, query: &MapQuery) -> Vec<&CompactCell> {
        let inside = |cell: &CompactCell| {
            cell.longitude >= query.lng_min
                && cell.longitude <= query.lng_max
                && cell.latitude >= query.lat_min
                && cell.latitude <= query.lat_max
                && query
                    .technologies
                    .as_ref()
                    .map_or(true, |technologies| technologies.contains(cell.technology()))
        };
        let (lat_low, lng_low) = grid_key(query.lat_min, query.lng_min);
        let (lat_high, lng_high) = grid_key(query.lat_max, query.lng_max);
        let boxes = (i64::from(lat_high) - i64::from(lat_low) + 1)
            * (i64::from(lng_high) - i64::from(lng_low) + 1);
        if boxes as u128 > self.grid.len() as u128 {
            return self.cells.iter().filter(|cell| inside(cell)).collect();
        }
        let mut found = Vec::new();
        for lat in lat_low..=lat_high {
            for lng in lng_low..=lng_high {
                if let Some(indices) = self.grid.get(&(lat, lng)) {
                    found.extend(
                        indices
                            .iter()
                            .map(|index| &self.cells[*index as usize])
                            .filter(|cell| inside(cell)),
                    );
                }
            }
        }
        found
    }
}

fn cell_map_id(cell: &CompactCell) -> String {
    let plmn = format!("{:03}-{:0width$}", cell.mcc, cell.mnc, width = usize::from(cell.mnc_len));
    if cell.is_5g() {
        format!("{plmn}-nci-{}", cell.nci_or_eci)
    } else {
        format!("{plmn}-eci-{}", cell.nci_or_eci)
    }
}

fn point_feature(longitude: f64, latitude: f64, properties: Value) -> Value {
    serde_json::json!({
        "type": "Feature",
        "geometry": {"type": "Point", "coordinates": [longitude, latitude]},
        "properties": properties,
    })
}

/// 2.59.14-r1 (FAIL CLAUDE1 7526126578) — un objet de la réponse carte
/// avant construction de son JSON : le tri et la troncature portent sur ces
/// entrées légères, et seules les `limit` premières deviennent des `Value`.
enum MapObject<'a> {
    Cell(&'a CompactCell, String),
    Site {
        latitude: f64,
        longitude: f64,
        n_cells: usize,
        n_5g: usize,
        n_lte: usize,
    },
    Cluster {
        latitude: f64,
        longitude: f64,
        n_cells: usize,
        n_sites: usize,
        n_5g: usize,
        n_lte: usize,
    },
}

impl MapObject<'_> {
    fn position(&self) -> (f64, f64) {
        match self {
            MapObject::Cell(cell, _) => (cell.latitude, cell.longitude),
            MapObject::Site { latitude, longitude, .. } | MapObject::Cluster { latitude, longitude, .. } => {
                (*latitude, *longitude)
            }
        }
    }

    fn sort_id(&self) -> &str {
        match self {
            MapObject::Cell(_, id) => id,
            _ => "",
        }
    }

    fn into_feature(self, index: &CellMapIndex) -> Value {
        #[cfg(test)]
        MAP_VALUES_BUILT.with(|built| built.set(built.get() + 1));
        match self {
            MapObject::Cell(compact, id) => {
                let cell = index.decode(compact);
                point_feature(
                cell.longitude,
                cell.latitude,
                serde_json::json!({
                    "kind": "cell",
                    "id": id,
                    "technology": cell.technology,
                    "mcc": cell.mcc,
                    "mnc": cell.mnc,
                    "gnb_id": cell.gnb_id,
                    "gnb_id_length": cell.gnb_id_length,
                    "nci": cell.nci,
                    "enb_id": cell.enb_id,
                    "eci": cell.eci,
                    "cell_id": cell.cell_id,
                    "height": cell.height,
                    "azimuth": cell.azimuth,
                    "vendor": cell.vendor,
                    "plaque": cell.plaque,
                    "dor": cell.dor,
                    "city": cell.city,
                    "site_type": cell.site_type,
                    "arcep_category": cell.arcep_category,
                }),
                )
            }
            MapObject::Site { latitude, longitude, n_cells, n_5g, n_lte } => point_feature(
                longitude,
                latitude,
                serde_json::json!({"kind": "site", "n_cells": n_cells, "n_5g": n_5g, "n_lte": n_lte}),
            ),
            MapObject::Cluster { latitude, longitude, n_cells, n_sites, n_5g, n_lte } => point_feature(
                longitude,
                latitude,
                serde_json::json!({
                    "kind": "cluster",
                    "n_cells": n_cells,
                    "n_sites": n_sites,
                    "n_5g": n_5g,
                    "n_lte": n_lte,
                }),
            ),
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Tests : nombre de `Value` d'objets carte construits sur ce thread.
    static MAP_VALUES_BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Réponse carte (contrat 7522837917) sur un index.
/// 2.59.25 — `bbox` et `technology` seulement (ni `zoom` ni `limit` : les
/// sites ne sont jamais agrégés ni limités à `MAP_MAX_FEATURES`).
pub fn parse_sites_query(params: &BTreeMap<String, String>) -> Result<MapQuery, MapQueryError> {
    let kept: BTreeMap<String, String> = params
        .iter()
        .filter(|(key, _)| key.as_str() == "bbox" || key.as_str() == "technology")
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    parse_map_query(&kept)
}

/// 2.59.25 — un site = les cellules d'une même position ; chaque site porte
/// ses comptes LTE / NR, aucune cellule détaillée. Réponse compacte
/// `[lng, lat, n_lte, n_nr]`, triée (lat, lng), au plus `SITES_MAX`.
fn sites_response(index: &CellMapIndex, query: &MapQuery) -> Value {
    let mut sites: BTreeMap<(u64, u64), (f64, f64, usize, usize)> = BTreeMap::new();
    for cell in index.matching(query) {
        let site = sites
            .entry((cell.latitude.to_bits(), cell.longitude.to_bits()))
            .or_insert((cell.latitude, cell.longitude, 0, 0));
        if cell.is_5g() {
            site.3 += 1;
        } else {
            site.2 += 1;
        }
    }
    let mut ordered: Vec<(f64, f64, usize, usize)> = sites.into_values().collect();
    ordered.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.total_cmp(&b.1)));
    let n_total = ordered.len();
    let truncated = n_total > SITES_MAX;
    ordered.truncate(SITES_MAX);
    let rows: Vec<Value> = ordered
        .into_iter()
        .map(|(latitude, longitude, n_lte, n_nr)| serde_json::json!([longitude, latitude, n_lte, n_nr]))
        .collect();
    serde_json::json!({
        "snapshot_id": index.snapshot_id,
        "bbox": [query.lng_min, query.lat_min, query.lng_max, query.lat_max],
        "n_total": n_total,
        "n_returned": rows.len(),
        "truncated": truncated,
        "reason": if n_total == 0 { Some("empty_bbox") } else if truncated { Some("truncated_at_sites_max") } else { None },
        "sites": rows,
    })
}

fn map_response(index: &CellMapIndex, query: &MapQuery) -> Value {
    let cells = index.matching(query);
    let n_total = cells.len();
    let aggregation = if query.zoom < 12 {
        "cluster"
    } else if query.zoom < 15 {
        "site"
    } else {
        "cell"
    };
    let mut objects: Vec<MapObject<'_>> = Vec::new();
    match aggregation {
        "cell" => {
            objects.extend(cells.into_iter().map(|cell| MapObject::Cell(cell, cell_map_id(cell))));
        }
        "site" => {
            let mut sites: BTreeMap<(u64, u64), (f64, f64, usize, usize, usize)> = BTreeMap::new();
            for cell in cells {
                let entry = sites
                    .entry((cell.latitude.to_bits(), cell.longitude.to_bits()))
                    .or_insert((cell.latitude, cell.longitude, 0, 0, 0));
                entry.2 += 1;
                if cell.is_5g() {
                    entry.3 += 1;
                } else {
                    entry.4 += 1;
                }
            }
            objects.extend(sites.into_values().map(|(latitude, longitude, n_cells, n_5g, n_lte)| {
                MapObject::Site { latitude, longitude, n_cells, n_5g, n_lte }
            }));
        }
        _ => {
            struct Cluster {
                lat_sum: f64,
                lng_sum: f64,
                n_cells: usize,
                n_5g: usize,
                n_lte: usize,
                positions: BTreeSet<(u64, u64)>,
            }
            let step = cluster_step_degrees(query.zoom);
            let mut clusters: BTreeMap<(i64, i64), Cluster> = BTreeMap::new();
            for cell in cells {
                let cluster = clusters
                    .entry((
                        (cell.latitude / step).floor() as i64,
                        (cell.longitude / step).floor() as i64,
                    ))
                    .or_insert_with(|| Cluster {
                        lat_sum: 0.0,
                        lng_sum: 0.0,
                        n_cells: 0,
                        n_5g: 0,
                        n_lte: 0,
                        positions: BTreeSet::new(),
                    });
                cluster.lat_sum += cell.latitude;
                cluster.lng_sum += cell.longitude;
                cluster.n_cells += 1;
                if cell.is_5g() {
                    cluster.n_5g += 1;
                } else {
                    cluster.n_lte += 1;
                }
                cluster
                    .positions
                    .insert((cell.latitude.to_bits(), cell.longitude.to_bits()));
            }
            objects.extend(clusters.into_values().map(|cluster| MapObject::Cluster {
                latitude: cluster.lat_sum / cluster.n_cells as f64,
                longitude: cluster.lng_sum / cluster.n_cells as f64,
                n_cells: cluster.n_cells,
                n_sites: cluster.positions.len(),
                n_5g: cluster.n_5g,
                n_lte: cluster.n_lte,
            }));
        }
    }
    objects.sort_by(|a, b| {
        let (a_lat, a_lng) = a.position();
        let (b_lat, b_lng) = b.position();
        a_lat
            .total_cmp(&b_lat)
            .then(a_lng.total_cmp(&b_lng))
            .then_with(|| a.sort_id().cmp(b.sort_id()))
    });
    let count = objects.len();
    let reason = if n_total == 0 {
        Some("empty_bbox".to_owned())
    } else if count > query.limit {
        Some(format!("truncated_at_limit_{}_of_{count}_in_bbox", query.limit))
    } else {
        None
    };
    objects.truncate(query.limit);
    let features: Vec<Value> = objects.into_iter().map(|object| object.into_feature(index)).collect();
    serde_json::json!({
        "type": "FeatureCollection",
        "n_returned": features.len(),
        "features": features,
        "aggregation": aggregation,
        "bbox": [query.lng_min, query.lat_min, query.lng_max, query.lat_max],
        "snapshot_id": index.snapshot_id,
        "n_total_in_bbox": n_total,
        "reason": reason,
    })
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
            map_index: Mutex::new(None),
            map_index_builds: AtomicUsize::new(0),
            #[cfg(test)]
            map_index_build_delay_ms: std::sync::atomic::AtomicU64::new(0),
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
        self.import_with(csv, actor, false)
    }

    /// 2.59.23 (cœur 7535847751 §2) — `skip_invalid` : import partiel explicite.
    pub fn import_with(&self, csv: &[u8], actor: &str, skip_invalid: bool) -> Result<SnapshotSummary, ImportError> {
        self.import_reader(&|| Ok(csv), &event_schema::sha256_hex(csv), actor, skip_invalid)
    }

    /// 2.59.19 — import d'un CSV reçu en flux (fichier temporaire).
    pub fn import_upload(
        &self,
        upload: &UploadedCsv,
        actor: &str,
        skip_invalid: bool,
    ) -> Result<SnapshotSummary, ImportError> {
        let open = || fs::File::open(&upload.path).map(std::io::BufReader::new);
        self.import_reader(&open, &upload.sha256, actor, skip_invalid)
            .map_err(|error| match error {
                ImportError::Store(error) if error.code == "CELL_REFERENCE_READ_FAILED" => {
                    ImportError::Store(StoreError::new("CELL_REFERENCE_UPLOAD_FAILED", error.message))
                }
                other => other,
            })
    }

    /// `open` rouvre la source : l'import `skip_invalid` la lit DEUX fois (2.59.23),
    /// la 1re passe repère les identités en conflit, la 2e écrit le snapshot.
    fn import_reader<R: std::io::Read>(
        &self,
        open: &dyn Fn() -> std::io::Result<R>,
        sha256: &str,
        actor: &str,
        skip_invalid: bool,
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
        let read_failed =
            |error: std::io::Error| ImportError::Store(StoreError::new("CELL_REFERENCE_READ_FAILED", error.to_string()));
        let mut options = ScanOptions {
            skip_invalid,
            excluded: std::collections::HashSet::new(),
        };
        let mut first_pass: Option<ValidationReport> = None;
        if skip_invalid {
            let (report, conflicting) = scan_csv_with(
                open().map_err(read_failed)?,
                snapshot_id.clone(),
                &ScanOptions::default(),
                &mut |_| Ok(()),
            )
            .map_err(read_failed)?;
            // Rien d'importable, ou un en-tête refusé : pas de snapshot.
            if report.valid_rows == 0 || report.errors.iter().any(|error| error.line == 1) {
                return Err(ImportError::Validation(report));
            }
            options.excluded = conflicting;
            first_pass = Some(report);
        }
        let reader = open().map_err(read_failed)?;
        let imported_by = actor.to_owned();
        let imported_epoch_ms = epoch_ms();
        let mut outcome: Option<ValidationReport> = None;
        // Le snapshot s'écrit `{"cells":[...], <résumé>}` : l'ordre des champs
        // est libre en JSON et `SnapshotDocument` se relit à l'identique.
        let written = write_new_atomic(&path, |writer| {
            writer.write_all(b"{\"cells\":[")?;
            let mut first = true;
            let (mut report, _) = scan_csv_with(reader, snapshot_id.clone(), &options, &mut |cell| {
                if !first {
                    writer.write_all(b",")?;
                }
                first = false;
                serde_json::to_writer(&mut *writer, cell).map_err(std::io::Error::from)
            })?;
            if !skip_invalid && !report.errors.is_empty() {
                outcome = Some(report);
                return Err(std::io::Error::new(std::io::ErrorKind::Other, "invalid cell reference"));
            }
            if let Some(first_pass) = &first_pass {
                // Les comptes servis sont ceux de la validation (1re passe,
                // conflits compris) : identiques à la validation à blanc.
                report.error_counts = first_pass.error_counts.clone();
                report.error_count = first_pass.error_count;
            }
            let summary = SnapshotSummary {
                snapshot_id: snapshot_id.clone(),
                imported_by: imported_by.clone(),
                imported_epoch_ms,
                cell_count: report.valid_rows,
                cells_by_technology: report.cells_by_technology.clone(),
                duplicates_ignored: report.duplicates_ignored,
                rows_skipped: report.rows_skipped,
                conflicts_excluded: report.conflicts_excluded,
                error_counts: if skip_invalid { report.error_counts.clone() } else { BTreeMap::new() },
            };
            let tail = serde_json::to_string(&summary).map_err(std::io::Error::from)?;
            writer.write_all(b"],")?;
            writer.write_all(tail[1..].as_bytes())?;
            outcome = Some(report);
            Ok(())
        });
        let report = match (written, outcome) {
            (Ok(()), Some(report)) => report,
            (Err(_), Some(report)) if !skip_invalid && !report.errors.is_empty() => {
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
            duplicates_ignored: report.duplicates_ignored,
            rows_skipped: report.rows_skipped,
            conflicts_excluded: report.conflicts_excluded,
            error_counts: if skip_invalid { report.error_counts } else { BTreeMap::new() },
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
        // 2.59.14 — l'index carte suit le snapshot actif.
        *self.map_index.lock().unwrap() = None;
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
                "duplicates_ignored": snapshot.duplicates_ignored,
                "rows_skipped": snapshot.rows_skipped,
                "conflicts_excluded": snapshot.conflicts_excluded,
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

    /// 2.59.14 — réponse carte sur le snapshot actif ; l'index est construit
    /// une fois par snapshot actif.
    pub fn map(&self, query: &MapQuery) -> Result<Value, StoreError> {
        let active_path = self.root.join("active.json");
        if !active_path.exists() {
            return Ok(serde_json::json!({
                "type": "FeatureCollection",
                "features": [],
                "aggregation": if query.zoom < 12 { "cluster" } else if query.zoom < 15 { "site" } else { "cell" },
                "bbox": [query.lng_min, query.lat_min, query.lng_max, query.lat_max],
                "snapshot_id": null,
                "n_total_in_bbox": 0,
                "n_returned": 0,
                "reason": "no_active_snapshot",
            }));
        }
        let index = self.active_map_index()?;
        Ok(map_response(&index, query))
    }

    /// 2.59.25 — `GET /cell-reference/sites` : chaque site distinct de
    /// l'emprise, à tout zoom (même index compact que la carte).
    pub fn sites(&self, query: &MapQuery) -> Result<Value, StoreError> {
        if !self.root.join("active.json").exists() {
            return Ok(serde_json::json!({
                "snapshot_id": null,
                "bbox": [query.lng_min, query.lat_min, query.lng_max, query.lat_max],
                "n_total": 0,
                "n_returned": 0,
                "truncated": false,
                "reason": "no_active_snapshot",
                "sites": [],
            }));
        }
        let index = self.active_map_index()?;
        Ok(sites_response(&index, query))
    }

    /// L'index carte du snapshot actif, construit une fois (2.59.14/2.59.20).
    fn active_map_index(&self) -> Result<Arc<CellMapIndex>, StoreError> {
        let active: ActiveDocument = read_json(&self.root.join("active.json"))?;
        let index = {
            let mut slot = self.map_index.lock().unwrap();
            match slot.as_ref() {
                Some(index) if index.snapshot_id == active.snapshot_id => index.clone(),
                _ => {
                    // Construction sous le verrou de l'emplacement : des
                    // requêtes simultanées attendent la même construction
                    // (pré-relecture CLAUDE1 7522851257 §2). 2.59.20 : lecture
                    // en flux du snapshot, index compact.
                    let index = Arc::new(CellMapIndex::from_snapshot_file(
                        active.snapshot_id.clone(),
                        &self.snapshot_path(&active.snapshot_id),
                    )?);
                    #[cfg(test)]
                    std::thread::sleep(std::time::Duration::from_millis(
                        self.map_index_build_delay_ms.load(AtomicOrdering::SeqCst),
                    ));
                    self.map_index_builds.fetch_add(1, AtomicOrdering::SeqCst);
                    *slot = Some(index.clone());
                    index
                }
            }
        };
        Ok(index)
    }

    /// Tests : nombre de constructions de l'index carte.
    #[cfg(test)]
    pub(crate) fn map_index_builds(&self) -> usize {
        self.map_index_builds.load(AtomicOrdering::SeqCst)
    }

    /// Tests : rend chaque construction d'index plus lente.
    #[cfg(test)]
    pub(crate) fn set_map_index_build_delay_for_test(&self, millis: u64) {
        self.map_index_build_delay_ms.store(millis, AtomicOrdering::SeqCst);
    }

    /// Tests : l'index carte courant.
    #[cfg(test)]
    pub(crate) fn map_index_for_test(&self) -> Option<Arc<CellMapIndex>> {
        self.map_index.lock().unwrap().clone()
    }

    /// 2.60.0 (cœur OIRAN-POLARIS #14 7551590941 §2, lot A) — résout, en UNE
    /// lecture en flux du snapshot ACTIF, les seules cellules NR demandées
    /// (`mcc`, `mnc`, `nci`). Rien n'est gardé hors des cellules trouvées.
    /// `Ok(None)` : aucun snapshot actif.
    pub(crate) fn resolve_nr_cells(
        &self,
        keys: &std::collections::BTreeSet<NrCellKey>,
    ) -> Result<Option<std::collections::BTreeMap<NrCellKey, CellReferenceFields>>, StoreError> {
        let active_path = self.root.join("active.json");
        if !active_path.is_file() {
            return Ok(None);
        }
        let active: ActiveDocument = read_json(&active_path)?;
        let mut found = std::collections::BTreeMap::new();
        if keys.is_empty() {
            return Ok(Some(found));
        }
        let file = fs::File::open(self.snapshot_path(&active.snapshot_id))
            .map_err(|error| StoreError::new("SNAPSHOT_NOT_FOUND", error.to_string()))?;
        read_snapshot_cells(std::io::BufReader::new(file), &mut |cell| {
            let Some(nci) = cell.nci else {
                return;
            };
            let key = NrCellKey {
                mcc: cell.mcc.clone(),
                mnc: cell.mnc.clone(),
                nci,
            };
            if keys.contains(&key) {
                found.insert(key, CellReferenceFields::from_record(&cell));
            }
        })
        .map_err(|error| StoreError::new("CELL_REFERENCE_INVALID", error.to_string()))?;
        Ok(Some(found))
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
            duplicates_ignored: 0,
            rows_skipped: 0,
            conflicts_excluded: 0,
            error_counts: BTreeMap::new(),
        })
    }
}

/// 2.59.20 — lit le tableau `cells` d'un snapshot JSON en flux, une cellule à
/// la fois, quel que soit l'ordre des champs du document.
fn read_snapshot_cells<R: std::io::Read>(
    reader: R,
    on_cell: &mut dyn FnMut(CellRecord),
) -> serde_json::Result<()> {
    use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
    struct Cells<'a>(&'a mut dyn FnMut(CellRecord));
    impl<'de> DeserializeSeed<'de> for Cells<'_> {
        type Value = ();
        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
            deserializer.deserialize_seq(self)
        }
    }
    impl<'de> Visitor<'de> for Cells<'_> {
        type Value = ();
        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("an array of cells")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            while let Some(cell) = seq.next_element::<CellRecord>()? {
                (self.0)(cell);
            }
            Ok(())
        }
    }
    struct Document<'a>(&'a mut dyn FnMut(CellRecord));
    impl<'de> Visitor<'de> for Document<'_> {
        type Value = ();
        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a cell reference snapshot")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            while let Some(key) = map.next_key::<String>()? {
                if key == "cells" {
                    map.next_value_seed(Cells(&mut *self.0))?;
                } else {
                    map.next_value::<IgnoredAny>()?;
                }
            }
            Ok(())
        }
    }
    let mut deserializer = serde_json::Deserializer::from_reader(reader);
    deserializer.deserialize_map(Document(on_cell))?;
    deserializer.end()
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
        let error_counts = BTreeMap::from([(error.code.clone(), 1)]);
        Self {
            valid_rows: 0,
            errors: vec![error],
            error_count: 1,
            errors_truncated: false,
            error_counts,
            duplicates_ignored: 0,
            rows_skipped: 0,
            conflicts_excluded: 0,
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
/// 2.59.23 — empreinte de la cellule normalisée entière (tous ses champs) :
/// deux lignes de même empreinte sont strictement identiques.
fn cell_fingerprint(cell: &CellRecord) -> [u8; 16] {
    let mut hasher = event_schema::Sha256Hasher::new();
    hasher.update(&serde_json::to_vec(cell).expect("a cell record always serializes"));
    let digest = hasher.finish_bytes();
    let mut fingerprint = [0u8; 16];
    fingerprint.copy_from_slice(&digest[..16]);
    fingerprint
}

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
    scan_csv_with(reader, snapshot_id, &ScanOptions::default(), sink).map(|(report, _)| report)
}

type CellIdentity = (u8, u16, u16, u8, u64);

/// 2.59.23 (cœur OIRAN-POLARIS #14 7535847751) — options de lecture.
#[derive(Default)]
struct ScanOptions {
    /// Import partiel : chaque cellule valide est passée à `sink`, même après
    /// des erreurs (sinon : plus rien dès la première erreur, tout ou rien).
    skip_invalid: bool,
    /// Identités en conflit relevées par une 1re passe : toutes leurs lignes
    /// sont écartées (comptées dans `conflicts_excluded`).
    excluded: std::collections::HashSet<CellIdentity>,
}

/// 2.59.23 — ce qui est gardé par identité (~40 octets, pas la cellule).
struct SeenCell {
    fingerprint: [u8; 16],
    first_line: u32,
    rows: u32,
    duplicates: u32,
    technology: u16,
    conflict: bool,
}

/// Lecture en flux ; rend aussi les identités en conflit (pour la 2e passe).
fn scan_csv_with<R: std::io::Read>(
    reader: R,
    snapshot_id: String,
    options: &ScanOptions,
    sink: &mut dyn FnMut(&CellRecord) -> std::io::Result<()>,
) -> std::io::Result<(ValidationReport, std::collections::HashSet<CellIdentity>)> {
    let mut errors = Vec::new();
    let mut dropped = 0usize;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut preview = Vec::new();
    let mut valid_rows = 0usize;
    let mut cells_by_technology = BTreeMap::new();
    // 2.59.23 — identité → empreinte, 1re ligne, nombre de lignes, doublons.
    let mut seen: std::collections::HashMap<CellIdentity, SeenCell> = std::collections::HashMap::new();
    let mut technologies: Vec<String> = Vec::new();
    let mut duplicates_ignored = 0usize;
    let mut conflicts_excluded = 0usize;
    let mut conflict_rows = 0usize;
    let mut rows_with_errors = 0usize;
    let mut errors_before_row = 0usize;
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
        bound_errors(&mut errors, &mut dropped, &mut counts);
        return Ok((ValidationReport {
            valid_rows: 0,
            error_count: errors.len() + dropped,
            errors_truncated: dropped > 0,
            error_counts: counted(&errors, counts),
            duplicates_ignored,
            rows_skipped: 0,
            conflicts_excluded: 0,
            errors,
            snapshot_id,
            cells_by_technology,
            preview,
        }, std::collections::HashSet::new()));
    }
    let width = columns.len();
    let mut row = csv::StringRecord::new();
    let mut line = 1usize;
    loop {
        bound_errors(&mut errors, &mut dropped, &mut counts);
        // 2.59.23 — la ligne précédente a-t-elle produit au moins une erreur ?
        if errors.len() + dropped > errors_before_row {
            rows_with_errors += 1;
        }
        errors_before_row = errors.len() + dropped;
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
            let identity = cell_identity_key(&cell);
            if options.excluded.contains(&identity) {
                conflicts_excluded += 1;
                continue;
            }
            let fingerprint = cell_fingerprint(&cell);
            match seen.entry(identity) {
                std::collections::hash_map::Entry::Occupied(mut first) => {
                    let first = first.get_mut();
                    first.rows += 1;
                    if first.fingerprint == fingerprint {
                        first.duplicates += 1;
                        duplicates_ignored += 1;
                        continue;
                    }
                    first.conflict = true;
                    conflict_rows += 1;
                    errors.push(validation_error(
                        line,
                        "nci/eci",
                        "CONFLICTING_CELL",
                        &format!(
                            "same cell identity as line {} with different attributes",
                            first.first_line
                        ),
                    ));
                    continue;
                }
                std::collections::hash_map::Entry::Vacant(slot) => {
                    let technology = match technologies.iter().position(|name| *name == cell.technology) {
                        Some(index) => index,
                        None => {
                            technologies.push(cell.technology.clone());
                            technologies.len() - 1
                        }
                    };
                    slot.insert(SeenCell {
                        fingerprint,
                        first_line: line as u32,
                        rows: 1,
                        duplicates: 0,
                        technology: technology as u16,
                        conflict: false,
                    });
                }
            }
            *cells_by_technology
                .entry(cell.technology.clone())
                .or_insert(0) += 1;
            valid_rows += 1;
            if options.skip_invalid || (errors.is_empty() && dropped == 0) {
                sink(&cell)?;
            }
            if preview.len() < PREVIEW_ROWS {
                preview.push(cell);
            }
        }
    }
    bound_errors(&mut errors, &mut dropped, &mut counts);
    // 2.59.23 — une identité en conflit n'a AUCUNE variante retenue : sa 1re
    // variante sort des cellules valides, toutes ses lignes (doublons compris)
    // vont dans `conflicts_excluded` — mêmes comptes qu'à la 2e passe.
    let mut conflicting = std::collections::HashSet::new();
    for (identity, first) in &seen {
        if !first.conflict {
            continue;
        }
        conflicting.insert(*identity);
        conflicts_excluded += first.rows as usize;
        duplicates_ignored -= first.duplicates as usize;
        valid_rows -= 1;
        let technology = &technologies[first.technology as usize];
        if let Some(count) = cells_by_technology.get_mut(technology) {
            *count -= 1;
            if *count == 0 {
                cells_by_technology.remove(technology);
            }
        }
    }
    preview.retain(|cell| !conflicting.contains(&cell_identity_key(cell)));
    let report = ValidationReport {
        valid_rows,
        error_count: errors.len() + dropped,
        errors_truncated: dropped > 0,
        error_counts: counted(&errors, counts),
        duplicates_ignored,
        rows_skipped: rows_with_errors - conflict_rows,
        conflicts_excluded,
        errors,
        snapshot_id,
        cells_by_technology,
        preview,
    };
    Ok((report, conflicting))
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
    // 2.59.21 (demande Sadok, ANR2 OIRAN-POLARIS #14 7534870187) — `site_type`
    // est un texte libre : plus de liste fermée (AXE / TGV / Legacy en
    // 2.59.13), la valeur d'origine est conservée telle quelle ; les règles
    // des autres textes libres s'appliquent (`BAD_TEXT`).
    let site_type = match value("site_type").as_str() {
        "" => None,
        raw if valid_reference_text(raw) => Some(raw.to_owned()),
        _ => {
            errors.push(validation_error(
                line,
                "site_type",
                "BAD_TEXT",
                "text must have 1 to 64 letters, digits, spaces or - _ . ' / and no subscriber identity",
            ));
            valid = false;
            None
        }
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
        // 2.59.23 : même identité, coordonnées différentes = conflit explicite.
        assert!(report
            .errors
            .iter()
            .any(|error| error.code == "CONFLICTING_CELL"));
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
        assert_eq!(first.site_type.as_deref(), Some("tgv"), "2.59.21: the original value is kept");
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
    fn a_site_type_breaking_the_text_rules_is_refused_2_59_21() {
        // 2.59.21 : plus de liste fermée ; seules les règles de texte refusent.
        refused_optional_2_59_13("site_type", &"a".repeat(65), "BAD_TEXT");
        refused_optional_2_59_13("site_type", "Macro\u{7}", "BAD_TEXT");
        refused_optional_2_59_13("site_type", "site 1234567890", "BAD_TEXT");
    }

    /// 2.59.21 — un `site_type` hors de l'ancienne liste passe la validation
    /// et l'import, avec sa valeur d'origine conservée.
    #[test]
    fn any_site_type_is_accepted_and_kept_as_given_2_59_21() {
        let root = root("site-type-free-2-59-21");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let csv = format!(
            "{},site_type\n5G,001,01,100,22,1638407,,,7,48.1,2.1,Macro urbaine\nLTE,001,01,,,,200,51208,8,48.2,2.2,small-cell\n",
            CSV_HEADERS.join(",")
        );
        let report = store.validate(csv.as_bytes());
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.preview[0].site_type.as_deref(), Some("Macro urbaine"));
        assert_eq!(report.preview[1].site_type.as_deref(), Some("small-cell"));
        let snapshot = store.import(csv.as_bytes(), "operator").unwrap();
        assert_eq!(snapshot.cell_count, 2);
        fs::remove_dir_all(root).unwrap();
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
        assert_eq!(report.errors[0].code, "CONFLICTING_CELL", "2.59.23: other coordinates");
        assert_eq!(report.errors[0].line, 3);
        fs::remove_dir_all(root).unwrap();
    }

    // ---- 2.59.14 (cœur OIRAN-POLARIS #14 7522783684 §3, contrat 7522837917) ----

    fn map_params_2_59_14(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(key, value)| ((*key).to_owned(), (*value).to_owned())).collect()
    }

    fn map_query_2_59_14(bbox: &str, zoom: &str, extra: &[(&str, &str)]) -> MapQuery {
        let mut pairs = vec![("bbox", bbox), ("zoom", zoom)];
        pairs.extend_from_slice(extra);
        parse_map_query(&map_params_2_59_14(&pairs)).unwrap()
    }

    /// Quatre cellules : deux sur la même position (5G et LTE), une voisine
    /// dans la même case de 0,01°, une éloignée.
    fn map_store_2_59_14(label: &str) -> (PathBuf, CellReferenceStore) {
        let root = root(label);
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let csv = format!(
            "{},height,azimuth,vendor\n\
             5G,001,01,100,22,1638407,,,7,48.1010,2.1010,30,120,Vendor A\n\
             LTE,001,01,,,,200,51208,8,48.1010,2.1010,,,\n\
             LTE,001,01,,,,201,51464,8,48.1050,2.1050,,,\n\
             LTE,001,01,,,,202,51720,8,48.5000,2.5000,,,\n",
            CSV_HEADERS.join(",")
        );
        let snapshot = store.import(csv.as_bytes(), "operator").unwrap();
        store.activate(&snapshot.snapshot_id, "operator").unwrap();
        (root, store)
    }

    #[test]
    fn the_map_serves_clusters_sites_and_cells_by_zoom_2_59_14() {
        let (root, store) = map_store_2_59_14("map-levels-2-59-14");
        let clusters = store.map(&map_query_2_59_14("2.0,48.0,3.0,49.0", "10", &[])).unwrap();
        assert_eq!(clusters["aggregation"], "cluster");
        assert_eq!(clusters["n_total_in_bbox"], 4);
        assert_eq!(clusters["n_returned"], 2);
        let first = &clusters["features"][0]["properties"];
        assert_eq!((first["kind"].as_str(), first["n_cells"].as_u64(), first["n_sites"].as_u64()), (Some("cluster"), Some(3), Some(2)));
        assert_eq!((first["n_5g"].as_u64(), first["n_lte"].as_u64()), (Some(1), Some(2)));
        let centre = clusters["features"][0]["geometry"]["coordinates"][1].as_f64().unwrap();
        assert!((centre - (48.1010 * 2.0 + 48.1050) / 3.0).abs() < 1e-9, "cluster point is the barycentre");

        let sites = store.map(&map_query_2_59_14("2.0,48.0,3.0,49.0", "13", &[])).unwrap();
        assert_eq!(sites["aggregation"], "site");
        assert_eq!(sites["n_returned"], 3);
        assert_eq!(sites["features"][0]["properties"], serde_json::json!({"kind": "site", "n_cells": 2, "n_5g": 1, "n_lte": 1}));

        let cells = store.map(&map_query_2_59_14("2.0,48.0,3.0,49.0", "16", &[])).unwrap();
        assert_eq!(cells["aggregation"], "cell");
        assert_eq!(cells["n_returned"], 4);
        let cell = &cells["features"][0]["properties"];
        assert_eq!(cell["kind"], "cell");
        assert!(cells["features"].as_array().unwrap().iter().any(|feature| {
            let p = &feature["properties"];
            p["id"] == "001-01-nci-1638407" && p["azimuth"] == 120 && p["height"] == 30.0 && p["vendor"] == "Vendor A"
        }));
        assert_eq!(cells["reason"], Value::Null);
        assert!(cells["snapshot_id"].as_str().unwrap().starts_with("snapshot-"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_map_keeps_only_the_bbox_and_the_technology_2_59_14() {
        let (root, store) = map_store_2_59_14("map-filter-2-59-14");
        let near = store.map(&map_query_2_59_14("2.0,48.0,2.2,48.2", "16", &[])).unwrap();
        assert_eq!(near["n_total_in_bbox"], 3, "the far cell is outside the bbox");
        let five_g = store.map(&map_query_2_59_14("2.0,48.0,3.0,49.0", "16", &[("technology", "5g")])).unwrap();
        assert_eq!(five_g["n_total_in_bbox"], 1);
        assert_eq!(five_g["features"][0]["properties"]["technology"], "5G");
        let empty = store.map(&map_query_2_59_14("10.0,40.0,11.0,41.0", "16", &[])).unwrap();
        assert_eq!((empty["n_returned"].as_u64(), empty["reason"].as_str()), (Some(0), Some("empty_bbox")));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_map_truncates_at_limit_in_a_stable_order_2_59_14() {
        let (root, store) = map_store_2_59_14("map-limit-2-59-14");
        let one = store.map(&map_query_2_59_14("2.0,48.0,3.0,49.0", "16", &[("limit", "1")])).unwrap();
        assert_eq!(one["n_returned"], 1);
        assert_eq!(one["n_total_in_bbox"], 4);
        assert_eq!(one["reason"], "truncated_at_limit_1_of_4_in_bbox");
        assert_eq!(one["features"][0]["properties"]["id"], "001-01-eci-51208", "lowest latitude, longitude, then id");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_map_without_an_active_snapshot_is_empty_2_59_14() {
        let root = root("map-inactive-2-59-14");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let map = store.map(&map_query_2_59_14("2.0,48.0,3.0,49.0", "10", &[])).unwrap();
        assert_eq!((map["reason"].as_str(), map["snapshot_id"].is_null(), map["n_returned"].as_u64()), (Some("no_active_snapshot"), true, Some(0)));
        fs::remove_dir_all(root).unwrap();
    }

    fn refused_map_2_59_14(pairs: &[(&str, &str)], code: &str) {
        let error = parse_map_query(&map_params_2_59_14(pairs)).unwrap_err();
        assert_eq!(error.code, code, "{pairs:?}");
    }

    #[test]
    fn an_invalid_bbox_is_refused_2_59_14() {
        refused_map_2_59_14(&[], "BAD_BBOX");
        refused_map_2_59_14(&[("bbox", "2,48,3")], "BAD_BBOX");
        refused_map_2_59_14(&[("bbox", "2,48,3,x")], "BAD_BBOX");
        refused_map_2_59_14(&[("bbox", "3,48,2,49")], "BAD_BBOX");
        refused_map_2_59_14(&[("bbox", "2,49,3,48")], "BAD_BBOX");
        refused_map_2_59_14(&[("bbox", "-181,48,3,49")], "BAD_BBOX");
        refused_map_2_59_14(&[("bbox", "2,48,3,91")], "BAD_BBOX");
    }

    #[test]
    fn a_bbox_wider_than_france_is_refused_at_cell_zoom_2_59_14() {
        refused_map_2_59_14(&[("bbox", "-10,40,10,50"), ("zoom", "15")], "BBOX_TOO_LARGE");
        refused_map_2_59_14(&[("bbox", "0,38,5,50"), ("zoom", "16")], "BBOX_TOO_LARGE");
        assert!(parse_map_query(&map_params_2_59_14(&[("bbox", "-10,40,10,50"), ("zoom", "14")])).is_ok());
        refused_map_2_59_14(&[("bbox", "2,48,3.5,49"), ("zoom", "15")], "BBOX_TOO_LARGE");
        refused_map_2_59_14(&[("bbox", "2,48,3,49.5"), ("zoom", "15")], "BBOX_TOO_LARGE");
        assert!(parse_map_query(&map_params_2_59_14(&[("bbox", "2,48,3,49"), ("zoom", "15")])).is_ok());
    }

    #[test]
    fn an_invalid_zoom_limit_or_technology_is_refused_2_59_14() {
        refused_map_2_59_14(&[("bbox", "2,48,3,49"), ("zoom", "23")], "BAD_ZOOM");
        refused_map_2_59_14(&[("bbox", "2,48,3,49"), ("zoom", "-1")], "BAD_ZOOM");
        refused_map_2_59_14(&[("bbox", "2,48,3,49"), ("limit", "0")], "BAD_LIMIT");
        refused_map_2_59_14(&[("bbox", "2,48,3,49"), ("limit", "2001")], "BAD_LIMIT");
        refused_map_2_59_14(&[("bbox", "2,48,3,49"), ("technology", "3G")], "BAD_TECHNOLOGY");
        refused_map_2_59_14(&[("bbox", "2,48,3,49"), ("technology", ",")], "BAD_TECHNOLOGY");
    }

    /// Garde mémoire : une construction de l'index sert N requêtes, et la
    /// grille ne garde qu'une entrée par cellule.
    #[test]
    fn the_map_index_is_built_once_with_one_entry_per_cell_2_59_14() {
        let (root, store) = map_store_2_59_14("map-index-once-2-59-14");
        for zoom in ["10", "13", "16", "16", "10"] {
            store.map(&map_query_2_59_14("2.0,48.0,3.0,49.0", zoom, &[])).unwrap();
        }
        assert_eq!(store.map_index_builds(), 1, "the index is rebuilt per request");
        let index = store.map_index_for_test().unwrap();
        assert_eq!(index.cells.len(), 4);
        assert_eq!(index.grid_entries(), 4, "a cell is stored more than once in the grid");
        fs::remove_dir_all(root).unwrap();
    }

    /// L'activation d'un autre snapshot invalide l'index : la carte sert le
    /// nouveau snapshot.
    #[test]
    fn activating_another_snapshot_rebuilds_the_map_index_2_59_14() {
        let (root, store) = map_store_2_59_14("map-invalidate-2-59-14");
        let before = store.map(&map_query_2_59_14("2.0,48.0,3.0,49.0", "16", &[])).unwrap();
        assert_eq!(before["n_total_in_bbox"], 4);
        let other = store.import(&valid_csv(), "operator").unwrap();
        store.activate(&other.snapshot_id, "operator").unwrap();
        assert!(
            store.map_index_for_test().is_none(),
            "the previous index stays in memory after activation"
        );
        let after = store.map(&map_query_2_59_14("2.0,48.0,3.0,49.0", "16", &[])).unwrap();
        assert_eq!(after["snapshot_id"], other.snapshot_id);
        assert_eq!(after["n_total_in_bbox"], 2);
        assert_eq!(store.map_index_builds(), 2);
        fs::remove_dir_all(root).unwrap();
    }

    /// Pré-relecture CLAUDE1 7522851257 §1 — vue nationale : 400 000
    /// cellules synthétiques réparties sur la France, emprise France entière
    /// au zoom 6 : moins de 2 000 grappes, aucune troncature, et la somme des
    /// `n_cells` vaut `n_total_in_bbox`.
    #[test]
    fn a_national_view_fits_under_the_limit_without_truncation_2_59_14() {
        let cells: Vec<CellRecord> = (0..400_000u32)
            .map(|n| CellRecord {
                technology: if n % 3 == 0 { "5G".into() } else { "LTE".into() },
                mcc: "001".into(),
                mnc: "01".into(),
                gnb_id: None,
                gnb_id_length: None,
                nci: None,
                enb_id: Some(n >> 8),
                eci: Some(n),
                cell_id: n & 0xff,
                latitude: 42.0 + f64::from(n % 900) * 0.01,
                longitude: -4.0 + f64::from((n / 900) % 1300) * 0.01,
                height: None,
                azimuth: None,
                vendor: None,
                plaque: None,
                dor: None,
                city: None,
                site_type: None,
                arcep_category: None,
            })
            .collect();
        let index = CellMapIndex::new("snapshot-synthetic".into(), cells);
        let query = map_query_2_59_14("-5.5,41.0,10.0,51.5", "6", &[]);
        let map = map_response(&index, &query);
        assert_eq!(map["n_total_in_bbox"], 400_000);
        assert!(map["n_returned"].as_u64().unwrap() < 2_000, "{}", map["n_returned"]);
        assert_eq!(map["reason"], Value::Null, "the national view is truncated");
        let sum: u64 = map["features"]
            .as_array()
            .unwrap()
            .iter()
            .map(|feature| feature["properties"]["n_cells"].as_u64().unwrap())
            .sum();
        assert_eq!(sum, 400_000);
    }

    /// 2.59.14-r1 (FAIL CLAUDE1 7526126578) — emprise France au zoom 15 sur
    /// 330 000 cellules : 2 000 cellules servies, `reason` tronqué, et au plus
    /// `limit` objets JSON construits (avant -r1 : un par cellule de l'emprise).
    #[test]
    fn a_france_wide_cell_query_builds_json_only_for_the_kept_cells_2_59_14_r1() {
        let cells: Vec<CellRecord> = (0..330_000u32)
            .map(|n| CellRecord {
                technology: "LTE".into(),
                mcc: "001".into(),
                mnc: "01".into(),
                gnb_id: None,
                gnb_id_length: None,
                nci: None,
                enb_id: Some(n >> 8),
                eci: Some(n),
                cell_id: n & 0xff,
                latitude: 42.0 + f64::from(n % 900) * 0.01,
                longitude: -4.0 + f64::from((n / 900) % 1300) * 0.01,
                height: None,
                azimuth: None,
                vendor: None,
                plaque: None,
                dor: None,
                city: None,
                site_type: None,
                arcep_category: None,
            })
            .collect();
        let index = CellMapIndex::new("snapshot-synthetic".into(), cells);
        // Requête construite directement : depuis 2.59.16 l'API refuse cette
        // emprise au zoom cellule ; la garde porte sur `map_response`.
        let query = MapQuery {
            lng_min: -5.0,
            lat_min: 41.0,
            lng_max: 10.9,
            lat_max: 51.9,
            zoom: 15,
            limit: MAP_MAX_FEATURES,
            technologies: None,
        };
        MAP_VALUES_BUILT.with(|built| built.set(0));
        let map = map_response(&index, &query);
        let built = MAP_VALUES_BUILT.with(|built| built.get());
        assert_eq!(map["n_total_in_bbox"], 330_000);
        assert_eq!(map["n_returned"], 2_000);
        assert_eq!(map["reason"], "truncated_at_limit_2000_of_330000_in_bbox");
        assert!(built <= 2_000, "{built} JSON objects built for 2 000 served");
    }

    // ---- 2.59.20 (OOM, CLAUDE1 7533761529 ; arbitrage cœur 7534507092 §1) ----

    fn vm_hwm_2_59_20() -> u64 {
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find(|line| line.starts_with("VmHWM:")).unwrap();
        line.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap() * 1024
    }

    /// Garde M de la carte : 1 000 000 de cellules ACTIVES ; la première
    /// requête carte (construction de l'index) mesurée dans un PROCESSUS
    /// SÉPARÉ qui ne fait que rouvrir le référentiel : incrément `VmHWM`
    /// ≤ 300 Mo. Avant 2.59.20 : lecture du fichier entier puis
    /// `Vec<CellRecord>` gardé en entier.
    #[test]
    fn the_first_map_request_on_a_million_cells_stays_under_300_mb_2_59_20() {
        const LIMIT: u64 = 300 * 1024 * 1024;
        const ROWS: u64 = 1_000_000;
        if let Some(root) = std::env::var_os("OIRAN_MAP_MEMORY_CHILD_ROOT") {
            let store = CellReferenceStore::new(PathBuf::from(root)).unwrap();
            let query = MapQuery {
                lng_min: 2.0,
                lat_min: 48.0,
                lng_max: 2.5,
                lat_max: 48.5,
                zoom: 16,
                limit: MAP_MAX_FEATURES,
                technologies: None,
            };
            let before = vm_hwm_2_59_20();
            let map = store.map(&query).unwrap();
            let after = vm_hwm_2_59_20();
            println!(
                "map_child cells_total={} n_returned={} vmhwm_before={before} vmhwm_after={after} vmhwm_increment_bytes={}",
                map["n_total_in_bbox"], map["n_returned"], after - before
            );
            return;
        }
        let root = root("map-memory-2-59-20");
        {
            let store = CellReferenceStore::new(root.clone()).unwrap();
            let mut csv = String::with_capacity(110 * ROWS as usize);
            csv.push_str(&CSV_HEADERS.join(","));
            csv.push_str(",height,azimuth,vendor,plaque,dor,city,site_type,arcep_category\n");
            for n in 0..ROWS {
                csv.push_str(&format!(
                    "LTE,001,01,,,,{},{},{},{:.5},{:.5},30.5,{},Vendor A,Plaque Nord,DOR Est,Ville {},AXE,Zone A\n",
                    n >> 8,
                    n,
                    n & 0xff,
                    42.0 + (n % 900) as f64 * 0.01,
                    -4.0 + ((n / 900) % 1300) as f64 * 0.01,
                    n % 360,
                    n % 97,
                ));
            }
            let snapshot = store.import(csv.as_bytes(), "operator").unwrap();
            store.activate(&snapshot.snapshot_id, "operator").unwrap();
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "cell_reference::tests::the_first_map_request_on_a_million_cells_stays_under_300_mb_2_59_20",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("OIRAN_MAP_MEMORY_CHILD_ROOT", &root)
            .output()
            .unwrap();
        fs::remove_dir_all(&root).unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let line = stdout
            .lines()
            .find(|line| line.contains("map_child "))
            .unwrap_or_else(|| panic!("child did not report: {stdout}"));
        println!("{line}");
        let increment: u64 = line
            .split("vmhwm_increment_bytes=")
            .nth(1)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(increment <= LIMIT, "first map request peak increment {increment} bytes > 300 MB ({line})");
    }

    /// L'index se construit aussi depuis un snapshot d'avant 2.59.19 (champs
    /// du document dans l'ordre de `SnapshotDocument`, `cells` en dernier).
    #[test]
    fn the_map_index_reads_a_snapshot_whatever_its_field_order_2_59_20() {
        let root = root("map-legacy-order-2-59-20");
        let path = root.join("legacy.json");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let report = store.validate(&valid_csv());
        assert_eq!(report.preview.len(), 2);
        let document = SnapshotDocument {
            snapshot_id: "snapshot-legacy".into(),
            imported_by: "operator".into(),
            imported_epoch_ms: 1,
            cell_count: 2,
            cells_by_technology: report.cells_by_technology.clone(),
            cells: report.preview.clone(),
        };
        fs::write(&path, serde_json::to_vec_pretty(&document).unwrap()).unwrap();
        let index = CellMapIndex::from_snapshot_file("snapshot-legacy".into(), &path).unwrap();
        assert_eq!(index.cells.len(), 2);
        let decoded: Vec<CellRecord> = index.cells.iter().map(|cell| index.decode(cell)).collect();
        assert_eq!(decoded, report.preview, "the compact index decodes every field back");
        fs::remove_dir_all(root).unwrap();
    }

    /// 2.59.22 (CLAUDE1 OIRAN-POLARIS #14 7534911668) — `error_counts` compte
    /// chaque code sur TOUTES les lignes, au-delà des `MAX_REPORTED_ERRORS`
    /// erreurs gardées : ici les 1 000 gardées sont toutes `BAD_HEIGHT`, les
    /// `BAD_AZIMUTH` ne sont visibles que dans les comptes.
    #[test]
    fn error_counts_cover_every_row_beyond_the_kept_errors_2_59_22() {
        let root = root("error-counts-2-59-22");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let mut writer = csv::Writer::from_writer(Vec::new());
        let mut header: Vec<&str> = CSV_HEADERS.to_vec();
        header.extend(["height", "azimuth"]);
        writer.write_record(&header).unwrap();
        for n in 0..1500u64 {
            let (enb_id, cell_id) = (n / 256 + 1, n % 256);
            let eci = (enb_id * 256 + cell_id).to_string();
            let (enb_id, cell_id) = (enb_id.to_string(), cell_id.to_string());
            let (height, azimuth) = if n < 1200 { ("-1", "10") } else { ("10", "400") };
            writer
                .write_record(["LTE", "001", "01", "", "", "", &enb_id, &eci, &cell_id, "48.1", "2.1", height, azimuth])
                .unwrap();
        }
        writer
            .write_record(["LTE", "001", "01", "", "", "", "100", "25609", "9", "48.1", "2.1", "10", "10"])
            .unwrap();
        let report = store.validate(&writer.into_inner().unwrap());
        assert_eq!(report.valid_rows, 1);
        assert_eq!(report.error_count, 1500);
        assert!(report.errors_truncated);
        assert_eq!(report.errors.len(), MAX_REPORTED_ERRORS);
        // Lu par le JSON servi (compile aussi sur la base, preuve rouge par assertion).
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(
            json["error_counts"],
            serde_json::json!({"BAD_HEIGHT": 1200, "BAD_AZIMUTH": 300}),
            "error_counts must count every row, not only the {MAX_REPORTED_ERRORS} kept errors"
        );
        fs::remove_dir_all(root).unwrap();
    }

    // ---- 2.59.23 (demande Sadok, ANR2 OIRAN-POLARIS #14 7535774741 ; contrat 7535824020) ----

    /// Lignes strictement identiques : validées sans erreur, comptées une fois,
    /// `duplicates_ignored` servi au rapport, à l'import, au résumé et à la liste.
    #[test]
    fn identical_rows_are_counted_once_and_reported_as_ignored_2_59_23() {
        let root = root("dedupe-2-59-23");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let header = format!("{},site_type", CSV_HEADERS.join(","));
        let row = "LTE,001,01,,,,200,51208,8,48.2,2.2,Macro";
        let csv = format!("{header}\n{row}\n5G,001,01,100,22,1638407,,,7,48.1,2.1,Macro\n{row}\n{row}\n");
        let report = store.validate(csv.as_bytes());
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.valid_rows, 2);
        assert_eq!(report.duplicates_ignored, 2);
        assert_eq!(report.cells_by_technology["LTE"], 1);
        let snapshot = store.import(csv.as_bytes(), "operator").unwrap();
        assert_eq!(snapshot.cell_count, 2);
        assert_eq!(snapshot.duplicates_ignored, 2);
        let list = store.list().unwrap();
        assert_eq!(list["snapshots"][0]["duplicates_ignored"], 2);
        assert_eq!(list["snapshots"][0]["cell_count"], 2);
        store.activate(&snapshot.snapshot_id, "operator").unwrap();
        let index = store.map(&MapQuery {
            lng_min: 2.0,
            lat_min: 48.0,
            lng_max: 2.5,
            lat_max: 48.5,
            zoom: 16,
            limit: MAP_MAX_FEATURES,
            technologies: None,
        });
        assert_eq!(index.unwrap()["n_total_in_bbox"], 2, "the snapshot holds each cell once");
        fs::remove_dir_all(root).unwrap();
    }

    /// Même identité, un seul attribut différent : `CONFLICTING_CELL` (ligne de
    /// la première occurrence dans le message), import refusé, aucune variante
    /// retenue, rien d'écrit.
    #[test]
    fn a_same_identity_with_other_attributes_is_an_explicit_conflict_2_59_23() {
        for (first, second) in [
            ("48.2,2.2,Macro", "48.3,2.2,Macro"),
            ("48.2,2.2,Macro", "48.2,2.2,Micro"),
        ] {
            let root = root("conflict-2-59-23");
            let store = CellReferenceStore::new(root.clone()).unwrap();
            let header = format!("{},site_type", CSV_HEADERS.join(","));
            let csv = format!(
                "{header}\nLTE,001,01,,,,200,51208,8,{first}\nLTE,001,01,,,,200,51208,8,{second}\n"
            );
            let report = store.validate(csv.as_bytes());
            assert_eq!(report.duplicates_ignored, 0);
            assert_eq!(report.errors.len(), 1, "{:?}", report.errors);
            assert_eq!(report.errors[0].code, "CONFLICTING_CELL");
            assert_eq!(report.errors[0].line, 3);
            assert!(report.errors[0].message.contains("line 2"), "{}", report.errors[0].message);
            assert_eq!(report.error_counts["CONFLICTING_CELL"], 1);
            assert!(matches!(store.import(csv.as_bytes(), "operator"), Err(ImportError::Validation(_))));
            assert_eq!(store.list().unwrap()["snapshots"], serde_json::json!([]));
            fs::remove_dir_all(root).unwrap();
        }
    }

    /// 2.59.23 (cœur 7535847751) — `skip_invalid` sans aucune ligne importable :
    /// refus, rien d'écrit ; avec des lignes valides : le snapshot ne contient
    /// que les cellules valides, aucune variante d'une identité en conflit.
    #[test]
    fn skip_invalid_writes_only_valid_cells_and_never_an_empty_snapshot_2_59_23() {
        let root = root("skip-invalid-2-59-23");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let header = CSV_HEADERS.join(",");
        let only_bad = format!("{header}\nLTE,001,01,,,,202\n");
        assert!(matches!(store.import_with(only_bad.as_bytes(), "operator", true), Err(ImportError::Validation(_))));
        assert_eq!(store.list().unwrap()["snapshots"], serde_json::json!([]));
        let csv = format!(
            "{header}\nLTE,001,01,,,,201,51465,9,48.12,2.12\nLTE,001,01,,,,200,51208,8,48.10,2.10\nLTE,001,01,,,,201,51465,9,48.13,2.13\nLTE,001,01,,,,202\n"
        );
        assert!(matches!(store.import(csv.as_bytes(), "operator"), Err(ImportError::Validation(_))));
        let summary = store.import_with(csv.as_bytes(), "operator", true).unwrap();
        assert_eq!(
            (summary.cell_count, summary.conflicts_excluded, summary.rows_skipped, summary.duplicates_ignored),
            (1, 2, 1, 0)
        );
        assert_eq!(summary.error_counts["CONFLICTING_CELL"], 1);
        assert_eq!(summary.error_counts["MISSING_FIELD"], 1);
        let document: SnapshotDocument = read_json(&store.snapshot_path(&summary.snapshot_id)).unwrap();
        assert_eq!(document.cells.len(), 1);
        assert_eq!(document.cells[0].eci, Some(51208));
        let summary_file: SnapshotSummary = read_json(&store.summary_path(&summary.snapshot_id)).unwrap();
        assert_eq!(summary_file.conflicts_excluded, 2);
        fs::remove_dir_all(root).unwrap();
    }

    // ---- 2.59.25 (demande Sadok, ANR2 OIRAN-POLARIS #14 7544008020) ----

    #[test]
    fn sites_are_empty_without_an_active_snapshot_2_59_25() {
        let root = root("sites-inactive-2-59-25");
        let store = CellReferenceStore::new(root.clone()).unwrap();
        let query = parse_sites_query(&BTreeMap::from([("bbox".to_owned(), "-5.3,41.3,9.7,51.2".to_owned())])).unwrap();
        let sites = store.sites(&query).unwrap();
        assert_eq!(sites["reason"], "no_active_snapshot");
        assert_eq!(sites["sites"], serde_json::json!([]));
        fs::remove_dir_all(root).unwrap();
    }

    /// `zoom` et `limit` n'agissent pas sur les sites : jamais d'agrégation,
    /// jamais la limite de 2 000 de la carte.
    #[test]
    fn sites_ignore_zoom_and_the_map_limit_2_59_25() {
        let query = parse_sites_query(&BTreeMap::from([
            ("bbox".to_owned(), "-5.3,41.3,9.7,51.2".to_owned()),
            ("zoom".to_owned(), "3".to_owned()),
            ("limit".to_owned(), "999999".to_owned()),
        ]))
        .unwrap();
        assert_eq!(query.technologies, None);
        assert!(SITES_MAX >= 100 * MAP_MAX_FEATURES);
    }

    fn vm_hwm_2_59_25() -> u64 {
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find(|line| line.starts_with("VmHWM:")).unwrap();
        line.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap() * 1024
    }

    /// Garde M : 1 000 000 de cellules actives sur 250 000 positions (4 par
    /// site), index déjà construit ; la requête sites au cadrage France, dans
    /// un PROCESSUS SÉPARÉ, sert les 250 000 sites (non tronqués) et fait
    /// monter `VmHWM` d'au plus 200 Mo.
    #[test]
    fn a_france_sites_request_on_a_million_cells_stays_under_200_mb_2_59_25() {
        const LIMIT: u64 = 200 * 1024 * 1024;
        const ROWS: u64 = 1_000_000;
        if let Some(root) = std::env::var_os("OIRAN_SITES_MEMORY_CHILD_ROOT") {
            let store = CellReferenceStore::new(PathBuf::from(root)).unwrap();
            let france = BTreeMap::from([("bbox".to_owned(), "-5.3,41.3,9.7,51.2".to_owned())]);
            let mut warm = parse_map_query(&france).unwrap();
            warm.zoom = 16;
            warm.lng_min = 2.0;
            warm.lng_max = 2.5;
            warm.lat_min = 48.0;
            warm.lat_max = 48.5;
            store.map(&warm).unwrap();
            let before = vm_hwm_2_59_25();
            let sites = store.sites(&parse_sites_query(&france).unwrap()).unwrap();
            let bytes = serde_json::to_vec(&sites).unwrap().len();
            let after = vm_hwm_2_59_25();
            println!(
                "sites_child n_total={} n_returned={} truncated={} json_bytes={bytes} vmhwm_before={before} vmhwm_after={after} vmhwm_increment_bytes={}",
                sites["n_total"], sites["n_returned"], sites["truncated"], after - before
            );
            return;
        }
        let root = root("sites-memory-2-59-25");
        {
            let store = CellReferenceStore::new(root.clone()).unwrap();
            let mut csv = String::with_capacity(70 * ROWS as usize);
            csv.push_str(&CSV_HEADERS.join(","));
            csv.push('\n');
            for n in 0..ROWS {
                let site = n / 4;
                csv.push_str(&format!(
                    "LTE,001,01,,,,{},{},{},{:.5},{:.5}\n",
                    n >> 8,
                    n,
                    n & 0xff,
                    42.0 + (site % 500) as f64 * 0.018,
                    -4.0 + (site / 500) as f64 * 0.024,
                ));
            }
            let snapshot = store.import(csv.as_bytes(), "operator").unwrap();
            store.activate(&snapshot.snapshot_id, "operator").unwrap();
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "cell_reference::tests::a_france_sites_request_on_a_million_cells_stays_under_200_mb_2_59_25",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("OIRAN_SITES_MEMORY_CHILD_ROOT", &root)
            .output()
            .unwrap();
        fs::remove_dir_all(&root).unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let line = stdout
            .lines()
            .find(|line| line.contains("sites_child "))
            .unwrap_or_else(|| panic!("child did not report: {stdout}"));
        println!("{line}");
        assert!(line.contains("n_total=250000"), "{line}");
        assert!(line.contains("truncated=false"), "{line}");
        let increment: u64 = line.split("vmhwm_increment_bytes=").nth(1).unwrap().trim().parse().unwrap();
        assert!(increment <= LIMIT, "sites request peak increment {increment} bytes > 200 MB ({line})");
    }
}

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SCHEMA_VERSION: u8 = 1;
pub const MAX_STEPS: usize = 256;
pub const MAX_LOOP_COUNT: u32 = 10_000;
pub const MAX_RESOLVED_STEPS: usize = 10_000;
pub const MAX_REPEAT_DEPTH: usize = 2;
pub const MAX_TRAFFIC_BYTES: u64 = 200 * 1024 * 1024;
pub const MAX_TRAFFIC_EXECUTION_MS: u64 = 300_000;
pub const EXPORT_SCHEMA_VERSION: &str = "polaris.scenario-definition.v2";
pub const TEMPLATE_CATALOG_SCHEMA_VERSION: &str = "polaris.scenario-template-catalog.v1";
pub const DEFAULT_TEMPLATE_UE_COUNT: u64 = 1;
pub const DEFAULT_TEMPLATE_RATE_BPS: u64 = 1_000_000;
pub const DEFAULT_TEMPLATE_DURATION_SECONDS: u64 = 60;

pub const SUPPORT_SUPPORTED: &str = "SUPPORTED";
pub const SUPPORT_BACKEND_REQUIRED: &str = "BACKEND_REQUIRED";
pub const SUPPORT_CERTIFICATION_REQUIRED: &str = "CERTIFICATION_REQUIRED";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ScenarioTemplateDescriptor {
    pub template_id: String,
    pub version: String,
    pub rat: String,
    pub simulator: String,
    pub description: String,
    pub steps: Vec<ScenarioStep>,
    pub parameters: BTreeMap<String, Value>,
    pub required_capabilities: Vec<String>,
    pub backend_support: String,
    pub certification_required: bool,
    pub read_only: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ScenarioCatalog {
    pub schema_version: u8,
    pub definitions: Vec<ScenarioDefinition>,
}

impl Default for ScenarioCatalog {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            definitions: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ScenarioDefinition {
    pub id: String,
    pub name: String,
    pub version: u64,
    #[serde(default = "default_loop_count")]
    pub loop_count: u32,
    pub steps: Vec<ScenarioStep>,
    pub created_at_epoch_s: u64,
    pub updated_at_epoch_s: u64,
    #[serde(default = "default_definition_rat")]
    pub rat: String,
    #[serde(default = "default_definition_simulator")]
    pub simulator: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_definition_id: Option<String>,
    /// Reversible operator archive. Missing in older catalogues means active.
    #[serde(default)]
    pub archived: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ScenarioMutation {
    pub id: String,
    pub name: String,
    #[serde(default = "default_loop_count")]
    pub loop_count: u32,
    pub steps: Vec<ScenarioStep>,
    #[serde(default)]
    pub rat: Option<String>,
    #[serde(default)]
    pub simulator: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ScenarioStep {
    #[serde(rename = "type")]
    pub step_type: String,
    #[serde(default = "default_loop_count")]
    pub loop_count: u32,
    #[serde(default)]
    pub parameters: BTreeMap<String, ParameterSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<ScenarioStep>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum ParameterSpec {
    Fixed { fixed: Value },
    Random { random: RandomRange },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RandomRange {
    pub min: i64,
    pub max: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ResolvedStep {
    pub index: usize,
    #[serde(rename = "type")]
    pub step_type: String,
    pub scenario_loop_iteration: u32,
    pub scenario_loop_count: u32,
    pub step_loop_iteration: u32,
    pub step_loop_count: u32,
    pub parameters: BTreeMap<String, Value>,
}

#[derive(Clone)]
pub struct ScenarioDefinitionStore {
    path: PathBuf,
}

impl ScenarioDefinitionStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 0.19.3 — `load()` kept for backwards compat: reads the catalog
    /// file, runs the idempotent builtin migration, persists if any
    /// change happened, and returns the resulting catalog. The caller
    /// does NOT see the per-template report. New call sites should
    /// prefer [`load_with_report`] so the audit log can record each
    /// replaced builtin version before the new one takes its place.
    pub fn load(&self) -> Result<ScenarioCatalog, String> {
        self.load_with_report().map(|(catalog, _)| catalog)
    }

    /// 0.19.3 — Reads the catalog, runs the idempotent builtin
    /// migration, persists if changed, and returns both the catalog
    /// and the migration report so the caller can audit each
    /// replaced builtin before the new one overwrites it.
    pub fn load_with_report(&self) -> Result<(ScenarioCatalog, BuiltinMigrationReport), String> {
        let mut catalog = match fs::read(&self.path) {
            Ok(bytes) => {
                // 0.15.2 — Same portable-permissions pattern as the UE
                // profile registry: enforce uid=0 in release builds,
                // tolerate the current process owner under `cfg(test)`,
                // never relax the group/world write bits.
                #[cfg(all(unix, not(test)))]
                {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    let metadata = fs::symlink_metadata(&self.path)
                        .map_err(|_| "SCENARIO_CATALOG_UNREADABLE")?;
                    if !metadata.file_type().is_file()
                        || metadata.uid() != 0
                        || metadata.permissions().mode() & 0o077 != 0
                    {
                        return Err("SCENARIO_CATALOG_PERMISSIONS_UNSAFE".into());
                    }
                }
                #[cfg(all(unix, test))]
                {
                    use std::os::unix::fs::{MetadataExt, PermissionsExt};
                    let metadata = fs::symlink_metadata(&self.path)
                        .map_err(|_| "SCENARIO_CATALOG_UNREADABLE")?;
                    if !metadata.file_type().is_file() || metadata.permissions().mode() & 0o022 != 0
                    {
                        return Err("SCENARIO_CATALOG_PERMISSIONS_UNSAFE".into());
                    }
                    let _ = metadata.uid();
                }
                let catalog: ScenarioCatalog = serde_json::from_slice(&bytes)
                    .map_err(|_| "SCENARIO_CATALOG_INVALID".to_string())?;
                validate_catalog(&catalog)?;
                catalog
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                ScenarioCatalog::default()
            }
            Err(_) => return Err("SCENARIO_CATALOG_UNREADABLE".into()),
        };
        let report = seed_templates(&mut catalog)?;
        if report.changed() {
            self.persist(&catalog)?;
        }
        Ok((catalog, report))
    }

    pub fn persist(&self, catalog: &ScenarioCatalog) -> Result<(), String> {
        validate_catalog(catalog)?;
        atomic_private_write(
            &self.path,
            &serde_json::to_vec_pretty(catalog)
                .map_err(|_| "SCENARIO_CATALOG_INVALID".to_string())?,
        )
    }

    pub fn create(
        &self,
        catalog: &mut ScenarioCatalog,
        input: ScenarioMutation,
    ) -> Result<ScenarioDefinition, String> {
        validate_mutation(&input)?;
        if template_id(&input.id) {
            return Err("TEMPLATE_ID_RESERVED".into());
        }
        if catalog.definitions.iter().any(|item| item.id == input.id) {
            return Err("SCENARIO_DEFINITION_ALREADY_EXISTS".into());
        }
        reject_name_version_conflict(catalog, &input.name, 1, None)?;
        let now = epoch_seconds();
        let definition = ScenarioDefinition {
            id: input.id,
            name: input.name,
            version: 1,
            loop_count: input.loop_count,
            steps: input.steps,
            created_at_epoch_s: now,
            updated_at_epoch_s: now,
            rat: input.rat.unwrap_or_else(default_definition_rat),
            simulator: input.simulator.unwrap_or_else(default_definition_simulator),
            description: input.description.unwrap_or_default(),
            source_definition_id: None,
            archived: false,
        };
        let original = catalog.clone();
        catalog.definitions.push(definition.clone());
        if let Err(error) = self.persist(catalog) {
            *catalog = original;
            return Err(error);
        }
        Ok(definition)
    }

    pub fn update(
        &self,
        catalog: &mut ScenarioCatalog,
        id: &str,
        input: ScenarioMutation,
    ) -> Result<ScenarioDefinition, String> {
        if input.id != id {
            return Err("SCENARIO_ID_IMMUTABLE".into());
        }
        if template_id(id) {
            return Err("SCENARIO_TEMPLATE_READ_ONLY".into());
        }
        validate_mutation(&input)?;
        let index = catalog
            .definitions
            .iter()
            .position(|item| item.id == id)
            .ok_or("SCENARIO_DEFINITION_NOT_FOUND")?;
        let original = catalog.clone();
        let previous = &original.definitions[index];
        let next_version = previous.version.saturating_add(1);
        reject_name_version_conflict(catalog, &input.name, next_version, Some(id))?;
        let updated = ScenarioDefinition {
            id: input.id,
            name: input.name,
            version: next_version,
            loop_count: input.loop_count,
            steps: input.steps,
            created_at_epoch_s: previous.created_at_epoch_s,
            updated_at_epoch_s: epoch_seconds(),
            rat: input.rat.unwrap_or_else(|| previous.rat.clone()),
            simulator: input
                .simulator
                .unwrap_or_else(|| previous.simulator.clone()),
            description: input
                .description
                .unwrap_or_else(|| previous.description.clone()),
            source_definition_id: previous.source_definition_id.clone(),
            archived: previous.archived,
        };
        catalog.definitions[index] = updated.clone();
        if let Err(error) = self.persist(catalog) {
            *catalog = original;
            return Err(error);
        }
        Ok(updated)
    }

    pub fn delete(
        &self,
        catalog: &mut ScenarioCatalog,
        id: &str,
    ) -> Result<ScenarioDefinition, String> {
        if template_id(id) {
            return Err("SCENARIO_TEMPLATE_READ_ONLY".into());
        }
        let index = catalog
            .definitions
            .iter()
            .position(|item| item.id == id)
            .ok_or("SCENARIO_DEFINITION_NOT_FOUND")?;
        let original = catalog.clone();
        let deleted = catalog.definitions.remove(index);
        if let Err(error) = self.persist(catalog) {
            *catalog = original;
            return Err(error);
        }
        Ok(deleted)
    }

    pub fn set_archived(
        &self,
        catalog: &mut ScenarioCatalog,
        id: &str,
        archived: bool,
    ) -> Result<ScenarioDefinition, String> {
        if template_id(id) {
            return Err("SCENARIO_TEMPLATE_READ_ONLY".into());
        }
        let index = catalog
            .definitions
            .iter()
            .position(|item| item.id == id)
            .ok_or("SCENARIO_DEFINITION_NOT_FOUND")?;
        let original = catalog.clone();
        catalog.definitions[index].archived = archived;
        catalog.definitions[index].updated_at_epoch_s = epoch_seconds();
        let updated = catalog.definitions[index].clone();
        if let Err(error) = self.persist(catalog) {
            *catalog = original;
            return Err(error);
        }
        Ok(updated)
    }

    pub fn clone_definition(
        &self,
        catalog: &mut ScenarioCatalog,
        source_id: &str,
        target_id: &str,
    ) -> Result<ScenarioDefinition, String> {
        self.clone_definition_with(catalog, source_id, target_id, false)
    }

    /// 0.39.11 (c) (cœur #13 7361097836, plan CLAUDE1 7360873718) — clone
    /// d'une définition 5G dont des étapes de trafic déclarent UDP (non
    /// mesurable en 5G) : ces étapes passent en TCP autorisé, le reste est
    /// copié tel quel. La source n'est jamais réécrite.
    pub fn clone_definition_as_tcp(
        &self,
        catalog: &mut ScenarioCatalog,
        source_id: &str,
        target_id: &str,
    ) -> Result<ScenarioDefinition, String> {
        self.clone_definition_with(catalog, source_id, target_id, true)
    }

    fn clone_definition_with(
        &self,
        catalog: &mut ScenarioCatalog,
        source_id: &str,
        target_id: &str,
        as_tcp: bool,
    ) -> Result<ScenarioDefinition, String> {
        let source = catalog
            .definitions
            .iter()
            .find(|item| item.id == source_id)
            .cloned()
            .ok_or("SCENARIO_DEFINITION_NOT_FOUND")?;
        let (name, steps) = if as_tcp {
            let mut steps = source.steps.clone();
            if source.rat == "LTE" || udp_traffic_steps_to_tcp(&mut steps) == 0 {
                return Err("SCENARIO_CLONE_TCP_NOT_APPLICABLE".into());
            }
            (format!("{} (TCP)", source.name), steps)
        } else {
            (format!("{} (clone)", source.name), source.steps.clone())
        };
        let mutation = ScenarioMutation {
            id: target_id.into(),
            name,
            loop_count: source.loop_count,
            steps,
            rat: Some(source.rat.clone()),
            simulator: Some(source.simulator.clone()),
            description: Some(source.description.clone()),
        };
        validate_mutation(&mutation)?;
        if template_id(&mutation.id) {
            return Err("TEMPLATE_ID_RESERVED".into());
        }
        if catalog
            .definitions
            .iter()
            .any(|item| item.id == mutation.id)
        {
            return Err("SCENARIO_DEFINITION_ALREADY_EXISTS".into());
        }
        reject_name_version_conflict(catalog, &mutation.name, 1, None)?;
        let now = epoch_seconds();
        let clone = ScenarioDefinition {
            id: mutation.id,
            name: mutation.name,
            version: 1,
            loop_count: mutation.loop_count,
            steps: mutation.steps,
            created_at_epoch_s: now,
            updated_at_epoch_s: now,
            rat: mutation.rat.unwrap_or_else(default_definition_rat),
            simulator: mutation
                .simulator
                .unwrap_or_else(default_definition_simulator),
            description: mutation.description.unwrap_or_default(),
            source_definition_id: Some(source.id),
            archived: false,
        };
        let original = catalog.clone();
        catalog.definitions.push(clone.clone());
        if let Err(error) = self.persist(catalog) {
            *catalog = original;
            return Err(error);
        }
        Ok(clone)
    }
}

/// 0.39.11 (c) — passe en TCP autorisé chaque étape `traffic_ul`/`traffic_dl`
/// (imbriquée comprise) qui déclare UDP ; rend le nombre d'étapes changées.
fn udp_traffic_steps_to_tcp(steps: &mut [ScenarioStep]) -> usize {
    let mut changed = 0;
    for step in steps {
        changed += udp_traffic_steps_to_tcp(&mut step.steps);
        let udp = matches!(step.step_type.as_str(), "traffic_ul" | "traffic_dl")
            && matches!(
                step.parameters.get("protocol"),
                Some(ParameterSpec::Fixed { fixed }) if fixed.as_str() == Some("UDP")
            );
        if udp {
            step.parameters.insert("protocol".into(), fixed("TCP"));
            step.parameters.insert("tcp_authorized".into(), fixed(true));
            changed += 1;
        }
    }
    changed
}

fn reject_name_version_conflict(
    catalog: &ScenarioCatalog,
    name: &str,
    version: u64,
    except_id: Option<&str>,
) -> Result<(), String> {
    if catalog.definitions.iter().any(|item| {
        item.name.trim().eq_ignore_ascii_case(name.trim())
            && item.version == version
            && except_id != Some(item.id.as_str())
    }) {
        return Err(format!(
            "SCENARIO_NAME_VERSION_CONFLICT|{} (2)",
            name.trim()
        ));
    }
    Ok(())
}

pub fn resolve_steps(definition: &ScenarioDefinition) -> Result<Vec<ResolvedStep>, String> {
    validate_definition(definition)?;
    let mut resolved = Vec::new();
    for scenario_iteration in 1..=definition.loop_count {
        resolve_step_list(
            &definition.steps,
            scenario_iteration,
            definition.loop_count,
            &mut resolved,
        )?;
    }
    Ok(resolved)
}

fn resolve_step_list(
    steps: &[ScenarioStep],
    scenario_iteration: u32,
    scenario_count: u32,
    resolved: &mut Vec<ResolvedStep>,
) -> Result<(), String> {
    for step in steps {
        for step_iteration in 1..=step.loop_count {
            if step.step_type == "repeat" {
                resolve_step_list(&step.steps, scenario_iteration, scenario_count, resolved)?;
                continue;
            }
            let mut parameters = BTreeMap::new();
            for (name, value) in &step.parameters {
                let selected = match value {
                    ParameterSpec::Fixed { fixed } => fixed.clone(),
                    ParameterSpec::Random { random } => {
                        let span = random
                            .max
                            .checked_sub(random.min)
                            .and_then(|value| value.checked_add(1))
                            .ok_or("SCENARIO_RANDOM_RANGE_INVALID")?
                            as u64;
                        let mut bytes = [0_u8; 8];
                        OsRng.fill_bytes(&mut bytes);
                        Value::from(random.min + (u64::from_le_bytes(bytes) % span) as i64)
                    }
                };
                parameters.insert(name.clone(), selected);
            }
            resolved.push(ResolvedStep {
                index: resolved.len(),
                step_type: step.step_type.clone(),
                scenario_loop_iteration: scenario_iteration,
                scenario_loop_count: scenario_count,
                step_loop_iteration: step_iteration,
                step_loop_count: step.loop_count,
                parameters,
            });
        }
    }
    Ok(())
}

pub fn estimate_duration_ms(definition: &ScenarioDefinition) -> Result<u64, String> {
    resolve_steps(definition)?
        .iter()
        .try_fold(0_u64, |total, step| {
            let duration = match step.step_type.as_str() {
                "wait" | "idle" | "voice_call" => resolved_u64(step, "duration_ms", 0)?,
                _ => 0,
            };
            total
                .checked_add(duration)
                .ok_or_else(|| "SCENARIO_DURATION_OVERFLOW".into())
        })
}

fn resolved_u64(step: &ResolvedStep, name: &str, default: u64) -> Result<u64, String> {
    step.parameters
        .get(name)
        .map(|value| {
            value
                .as_u64()
                .ok_or("SCENARIO_PARAMETER_INVALID".to_string())
        })
        .transpose()
        .map(|value| value.unwrap_or(default))
}

fn validate_catalog(catalog: &ScenarioCatalog) -> Result<(), String> {
    if catalog.schema_version != SCHEMA_VERSION {
        return Err("SCENARIO_CATALOG_VERSION_UNSUPPORTED".into());
    }
    let mut ids = BTreeSet::new();
    for definition in &catalog.definitions {
        if !ids.insert(definition.id.as_str()) {
            return Err("SCENARIO_DEFINITION_DUPLICATE".into());
        }
        validate_definition(definition)?;
    }
    Ok(())
}

fn validate_definition(definition: &ScenarioDefinition) -> Result<(), String> {
    validate_mutation(&ScenarioMutation {
        id: definition.id.clone(),
        name: definition.name.clone(),
        loop_count: definition.loop_count,
        steps: definition.steps.clone(),
        rat: Some(definition.rat.clone()),
        simulator: Some(definition.simulator.clone()),
        description: Some(definition.description.clone()),
    })
}

fn validate_mutation(input: &ScenarioMutation) -> Result<(), String> {
    if !safe_id(&input.id) || input.name.trim().is_empty() || input.name.len() > 128 {
        return Err("SCENARIO_DEFINITION_INVALID".into());
    }
    // 0.37.4 (lot C5) — l'identifiant devient la clé de ses jobs : refusé à
    // l'entrée s'il porte un marqueur d'abonné, jamais accepté puis muté.
    if carries_subscriber_marker(&input.id) {
        return Err("SCENARIO_ID_SUBSCRIBER_MARKER".into());
    }
    if input.steps.is_empty() || input.steps.len() > MAX_STEPS {
        return Err("SCENARIO_STEP_COUNT_INVALID".into());
    }
    if !(1..=MAX_LOOP_COUNT).contains(&input.loop_count) {
        return Err("SCENARIO_LOOP_COUNT_INVALID".into());
    }
    let rat = input.rat.as_deref().unwrap_or("5G_SA");
    let simulator = input.simulator.as_deref().unwrap_or("UERANSIM");
    if !matches!((rat, simulator), ("LTE", "srsRAN") | ("5G_SA", "UERANSIM")) {
        return Err("SCENARIO_RAT_SIMULATOR_MISMATCH".into());
    }
    if input
        .description
        .as_ref()
        .is_some_and(|value| value.len() > 512)
    {
        return Err("SCENARIO_DESCRIPTION_INVALID".into());
    }
    let resolved_step_count = validate_steps(&input.steps, 0)?
        .checked_mul(input.loop_count as usize)
        .ok_or("SCENARIO_RESOLVED_STEP_COUNT_INVALID")?;
    if resolved_step_count > MAX_RESOLVED_STEPS {
        return Err("SCENARIO_RESOLVED_STEP_COUNT_INVALID".into());
    }
    Ok(())
}

fn validate_steps(steps: &[ScenarioStep], depth: usize) -> Result<usize, String> {
    if steps.is_empty() || steps.len() > MAX_STEPS {
        return Err("SCENARIO_STEP_COUNT_INVALID".into());
    }
    let mut resolved = 0_usize;
    for step in steps {
        if !(1..=MAX_LOOP_COUNT).contains(&step.loop_count) {
            return Err("SCENARIO_LOOP_COUNT_INVALID".into());
        }
        let supported = matches!(
            step.step_type.as_str(),
            "ue_start"
                | "ue_stop"
                | "pdu_establish"
                | "pdu_release"
                | "udp_traffic"
                | "wait"
                | "traffic_dl"
                | "traffic_ul"
                | "transfer_verify"
                | "idle"
                | "detach"
                | "repeat"
                | "ims_register"
                | "voice_call"
                | "lte_attach"
                | "lte_detach"
                | "lte_traffic_ul"
                | "lte_traffic_dl"
                | "lte_attach_data"
        );
        if !supported {
            return Err("SCENARIO_STEP_TYPE_UNSUPPORTED".into());
        }
        if step.step_type == "repeat" {
            if depth >= MAX_REPEAT_DEPTH || !step.parameters.is_empty() {
                return Err("SCENARIO_REPEAT_INVALID".into());
            }
            let nested = validate_steps(&step.steps, depth + 1)?;
            resolved = resolved
                .checked_add(
                    nested
                        .checked_mul(step.loop_count as usize)
                        .ok_or("SCENARIO_RESOLVED_STEP_COUNT_INVALID")?,
                )
                .ok_or("SCENARIO_RESOLVED_STEP_COUNT_INVALID")?;
        } else {
            if !step.steps.is_empty() {
                return Err("SCENARIO_REPEAT_INVALID".into());
            }
            validate_parameters(step)?;
            resolved = resolved
                .checked_add(step.loop_count as usize)
                .ok_or("SCENARIO_RESOLVED_STEP_COUNT_INVALID")?;
        }
        if resolved > MAX_RESOLVED_STEPS {
            return Err("SCENARIO_RESOLVED_STEP_COUNT_INVALID".into());
        }
    }
    Ok(resolved)
}

fn validate_parameters(step: &ScenarioStep) -> Result<(), String> {
    for (name, value) in &step.parameters {
        if !safe_id(name) {
            return Err("SCENARIO_PARAMETER_INVALID".into());
        }
        match value {
            ParameterSpec::Fixed { .. } => {}
            ParameterSpec::Random { random } if random.min <= random.max => {}
            ParameterSpec::Random { .. } => return Err("SCENARIO_RANDOM_RANGE_INVALID".into()),
        }
    }
    if matches!(
        step.step_type.as_str(),
        "traffic_dl" | "traffic_ul" | "lte_traffic_dl" | "lte_traffic_ul" | "lte_attach_data"
    ) {
        let bytes = parameter_max_u64(step, "bytes")?;
        if bytes == 0 || bytes > MAX_TRAFFIC_BYTES {
            return Err("TRAFFIC_BYTES_OUT_OF_RANGE".into());
        }
        if let Some(protocol) = step.parameters.get("protocol") {
            let protocol = match protocol {
                ParameterSpec::Fixed { fixed } => fixed.as_str(),
                ParameterSpec::Random { .. } => None,
            }
            .ok_or("TRAFFIC_PROTOCOL_INVALID")?;
            if !matches!(protocol, "UDP" | "TCP") {
                return Err("TRAFFIC_PROTOCOL_INVALID".into());
            }
            let tcp_authorized = step
                .parameters
                .get("tcp_authorized")
                .and_then(|value| match value {
                    ParameterSpec::Fixed { fixed } => fixed.as_bool(),
                    ParameterSpec::Random { .. } => None,
                })
                .unwrap_or(false);
            if protocol == "TCP" && !tcp_authorized {
                return Err("TCP_EXPLICIT_AUTHORIZATION_REQUIRED".into());
            }
            let rate = parameter_max_u64(step, "rate_bps")?;
            let duration = parameter_max_u64(step, "duration_seconds")?;
            if rate == 0 || rate > 100_000_000 || duration == 0 || duration > 300 {
                return Err("TRAFFIC_RATE_DURATION_OUT_OF_RANGE".into());
            }
            let estimated_ms = bytes
                .checked_mul(8)
                .and_then(|bits| bits.checked_mul(1_000))
                .and_then(|value| value.checked_add(rate.saturating_sub(1)))
                .map(|value| value / rate)
                .ok_or("SCENARIO_DURATION_OVERFLOW")?;
            if estimated_ms > MAX_TRAFFIC_EXECUTION_MS {
                return Err("TRAFFIC_ESTIMATED_DURATION_EXCEEDS_SERVER_LIMIT".into());
            }
        }
    }
    if matches!(step.step_type.as_str(), "idle" | "voice_call") {
        parameter_max_u64(step, "duration_ms")?;
    }
    if step.step_type == "transfer_verify" {
        let direction = step
            .parameters
            .get("direction")
            .ok_or("SCENARIO_PARAMETER_REQUIRED")?;
        let value = match direction {
            ParameterSpec::Fixed { fixed } => fixed.as_str(),
            ParameterSpec::Random { .. } => None,
        };
        if !matches!(value, Some("ul" | "dl")) {
            return Err("TRANSFER_VERIFY_DIRECTION_INVALID".into());
        }
    }
    Ok(())
}

fn parameter_max_u64(step: &ScenarioStep, name: &str) -> Result<u64, String> {
    match step
        .parameters
        .get(name)
        .ok_or("SCENARIO_PARAMETER_REQUIRED")?
    {
        ParameterSpec::Fixed { fixed } => fixed
            .as_u64()
            .ok_or_else(|| "SCENARIO_PARAMETER_INVALID".into()),
        ParameterSpec::Random { random } if random.min >= 0 => Ok(random.max as u64),
        ParameterSpec::Random { .. } => Err("SCENARIO_PARAMETER_INVALID".into()),
    }
}

fn template_id(id: &str) -> bool {
    id.starts_with("tpl-")
}

fn fixed(value: impl Into<Value>) -> ParameterSpec {
    ParameterSpec::Fixed {
        fixed: value.into(),
    }
}
fn step(kind: &str, parameters: BTreeMap<String, ParameterSpec>) -> ScenarioStep {
    ScenarioStep {
        step_type: kind.into(),
        loop_count: 1,
        parameters,
        steps: Vec::new(),
    }
}
fn repeat(loop_count: u32, steps: Vec<ScenarioStep>) -> ScenarioStep {
    ScenarioStep {
        step_type: "repeat".into(),
        loop_count,
        parameters: BTreeMap::new(),
        steps,
    }
}

pub fn builtin_templates() -> Vec<ScenarioDefinition> {
    let now = epoch_seconds();
    let p = |pairs: &[(&str, u64)]| {
        pairs
            .iter()
            .map(|(k, v)| ((*k).into(), fixed(*v)))
            .collect()
    };
    let dnn = |name: &str| BTreeMap::from([("dnn".into(), fixed(name))]);
    let mut templates = vec![
        ScenarioDefinition {
            id: "tpl-voice-long".into(),
            name: "Voice long ×100".into(),
            version: 1,
            loop_count: 100,
            steps: vec![
                step("ue_start", BTreeMap::new()),
                step("pdu_establish", dnn("ims")),
                step("ims_register", BTreeMap::new()),
                step("voice_call", p(&[("duration_ms", 600_000)])),
                step("wait", p(&[("duration_ms", 60_000)])),
                step("idle", p(&[("duration_ms", 60_000)])),
                step("ue_stop", BTreeMap::new()),
            ],
            created_at_epoch_s: now,
            updated_at_epoch_s: now,
            rat: "5G_SA".into(),
            simulator: "UERANSIM".into(),
            description: "Long IMS voice workload".into(),
            source_definition_id: None,
            archived: false,
        },
        ScenarioDefinition {
            id: "tpl-voice-short".into(),
            name: "Voice short".into(),
            version: 1,
            loop_count: 1,
            steps: vec![
                step("ue_start", BTreeMap::new()),
                step("pdu_establish", dnn("ims")),
                step("ims_register", BTreeMap::new()),
                repeat(
                    50,
                    vec![
                        step("voice_call", p(&[("duration_ms", 60_000)])),
                        step("idle", p(&[("duration_ms", 20_000)])),
                    ],
                ),
                step("detach", BTreeMap::new()),
            ],
            created_at_epoch_s: now,
            updated_at_epoch_s: now,
            rat: "5G_SA".into(),
            simulator: "UERANSIM".into(),
            description: "Short repeated IMS voice workload".into(),
            source_definition_id: None,
            archived: false,
        },
        // 0.19.2 — Small traffic now interleaves a 1 MiB SHA-256
        // transfer_verify BEFORE each iperf3 burst. The verify step
        // proves end-to-end integrity (sender/receiver sha256 match)
        // on the exact direction about to run; a mismatch stops the
        // scenario with sha256-KO rather than letting iperf3 report
        // "all good" over a broken path.
        // 0.19.3 — Version bumped to 2 so the startup migration
        // replaces any pre-existing v1 copy in the catalog.
        ScenarioDefinition {
            id: "tpl-small-traffic".into(),
            name: "Small traffic".into(),
            version: 2,
            loop_count: 1,
            steps: vec![
                step("ue_start", BTreeMap::new()),
                step("pdu_establish", dnn("internet")),
                repeat(
                    10,
                    vec![
                        step(
                            "transfer_verify",
                            BTreeMap::from([("direction".into(), fixed("dl"))]),
                        ),
                        step("traffic_dl", p(&[("bytes", 10 * 1024 * 1024)])),
                        step("wait", p(&[("duration_ms", 20_000)])),
                        step(
                            "transfer_verify",
                            BTreeMap::from([("direction".into(), fixed("ul"))]),
                        ),
                        step("traffic_ul", p(&[("bytes", 1024 * 1024)])),
                        step("idle", p(&[("duration_ms", 20_000)])),
                    ],
                ),
                step("detach", BTreeMap::new()),
            ],
            created_at_epoch_s: now,
            updated_at_epoch_s: now,
            rat: "5G_SA".into(),
            simulator: "UERANSIM".into(),
            description: "Integrity-verified bounded traffic workload".into(),
            source_definition_id: None,
            archived: false,
        },
        ScenarioDefinition {
            id: "tpl-high-runner".into(),
            name: "High runner".into(),
            version: 1,
            loop_count: 1,
            steps: vec![
                step("ue_start", BTreeMap::new()),
                step("pdu_establish", dnn("internet")),
                step("traffic_dl", p(&[("bytes", 100 * 1024 * 1024)])),
                step("traffic_ul", p(&[("bytes", 1_310_720)])),
                step("idle", p(&[("duration_ms", 20_000)])),
                step("detach", BTreeMap::new()),
            ],
            created_at_epoch_s: now,
            updated_at_epoch_s: now,
            rat: "5G_SA".into(),
            simulator: "UERANSIM".into(),
            description: "High-volume bounded runner".into(),
            source_definition_id: None,
            archived: false,
        },
    ];
    templates.extend(
        default_scenario_templates()
            .into_iter()
            .map(|template| ScenarioDefinition {
                id: template.template_id.clone(),
                name: template.description.clone(),
                version: 1,
                loop_count: 1,
                steps: template.steps,
                created_at_epoch_s: now,
                updated_at_epoch_s: now,
                rat: template.rat,
                simulator: template.simulator,
                description: template.description,
                source_definition_id: None,
                archived: false,
            }),
    );
    templates
}

/// 0.37.0 (lot C2b, ordre #9 7214037835) — un gabarit dont les étapes de
/// données passent par le chemin 5G (`traffic_ul` / `traffic_dl`) mesure en
/// TCP : il le déclare. Avant : `transport = "UDP"` et libellé « UDP » pour
/// une mesure iperf3 TCP (relevé ANR2 : `retransmissions` et `tcp_window`
/// dans l'exécution `tpl-5g-registration-pdu-data` du 14/11).
fn measures_five_g_tcp(steps: &[ScenarioStep]) -> bool {
    steps
        .iter()
        .any(|step| matches!(step.step_type.as_str(), "traffic_ul" | "traffic_dl"))
}

fn template_parameters(tcp: bool) -> BTreeMap<String, Value> {
    BTreeMap::from([
        ("ue_count".into(), Value::from(DEFAULT_TEMPLATE_UE_COUNT)),
        ("execution".into(), Value::from("ONCE")),
        ("transport".into(), Value::from(if tcp { "TCP" } else { "UDP" })),
        ("rate_bps".into(), Value::from(DEFAULT_TEMPLATE_RATE_BPS)),
        (
            "duration_seconds".into(),
            Value::from(DEFAULT_TEMPLATE_DURATION_SECONDS),
        ),
        ("tcp_authorized".into(), Value::Bool(tcp)),
        ("multi_ue".into(), Value::Bool(false)),
    ])
}

/// 0.37.0 — paramètres des étapes de données 5G : ce que l'exécution
/// applique réellement (TCP, débit et taille déclarés).
fn bounded_tcp_parameters() -> BTreeMap<String, ParameterSpec> {
    BTreeMap::from([
        ("bytes".into(), fixed(7_500_000_u64)),
        ("protocol".into(), fixed("TCP")),
        ("rate_bps".into(), fixed(DEFAULT_TEMPLATE_RATE_BPS)),
        (
            "duration_seconds".into(),
            fixed(DEFAULT_TEMPLATE_DURATION_SECONDS),
        ),
        ("tcp_authorized".into(), fixed(true)),
    ])
}

fn bounded_udp_parameters() -> BTreeMap<String, ParameterSpec> {
    BTreeMap::from([
        ("bytes".into(), fixed(7_500_000_u64)),
        ("protocol".into(), fixed("UDP")),
        ("rate_bps".into(), fixed(DEFAULT_TEMPLATE_RATE_BPS)),
        (
            "duration_seconds".into(),
            fixed(DEFAULT_TEMPLATE_DURATION_SECONDS),
        ),
        ("tcp_authorized".into(), fixed(false)),
    ])
}

fn descriptor(
    id: &str,
    rat: &str,
    simulator: &str,
    description: &str,
    steps: Vec<ScenarioStep>,
    capabilities: &[&str],
    backend_support: &str,
    certification_required: bool,
) -> ScenarioTemplateDescriptor {
    ScenarioTemplateDescriptor {
        template_id: id.into(),
        version: "1.0.0".into(),
        rat: rat.into(),
        simulator: simulator.into(),
        description: description.into(),
        parameters: template_parameters(measures_five_g_tcp(&steps)),
        steps,
        required_capabilities: capabilities.iter().map(|value| (*value).into()).collect(),
        backend_support: backend_support.into(),
        certification_required,
        read_only: true,
    }
}

/// Professional, immutable system catalogue. No multi-UE template is exposed:
/// LTE is contractually limited to one UE and the bounded UDP rate/duration
/// executor is not yet available for either RAT.
pub fn default_scenario_templates() -> Vec<ScenarioTemplateDescriptor> {
    let internet = || BTreeMap::from([("dnn".into(), fixed("internet"))]);
    let data = bounded_udp_parameters;
    let tcp_data = bounded_tcp_parameters;
    let templates = vec![
        descriptor(
            "tpl-lte-attach",
            "LTE",
            "srsRAN",
            "LTE Attach",
            vec![step("lte_attach", BTreeMap::new())],
            &["lte_orchestrator_v2", "s1_setup", "eps_attach"],
            SUPPORT_CERTIFICATION_REQUIRED,
            true,
        ),
        descriptor(
            "tpl-lte-detach",
            "LTE",
            "srsRAN",
            "LTE Detach",
            vec![step("lte_detach", BTreeMap::new())],
            &["lte_orchestrator_v2", "eps_detach"],
            SUPPORT_CERTIFICATION_REQUIRED,
            true,
        ),
        descriptor(
            "tpl-lte-data-ul",
            "LTE",
            "srsRAN",
            "LTE Data UL — UDP 1 Mbit/s for 60 seconds",
            vec![
                step("lte_attach", BTreeMap::new()),
                step("lte_traffic_ul", data()),
            ],
            &["lte_orchestrator_v2", "udp_rate_duration_v1"],
            SUPPORT_BACKEND_REQUIRED,
            true,
        ),
        descriptor(
            "tpl-lte-data-dl",
            "LTE",
            "srsRAN",
            "LTE Data DL — UDP 1 Mbit/s for 60 seconds",
            vec![
                step("lte_attach", BTreeMap::new()),
                step("lte_traffic_dl", data()),
            ],
            &["lte_orchestrator_v2", "udp_rate_duration_v1", "dn_sender"],
            SUPPORT_BACKEND_REQUIRED,
            true,
        ),
        descriptor(
            "tpl-lte-attach-data",
            "LTE",
            "srsRAN",
            "LTE Attach and bounded UDP UL/DL",
            vec![
                step("lte_attach", BTreeMap::new()),
                step("lte_traffic_ul", data()),
                step("lte_traffic_dl", data()),
            ],
            &["lte_orchestrator_v2", "udp_rate_duration_v1", "dn_sender"],
            SUPPORT_BACKEND_REQUIRED,
            true,
        ),
        descriptor(
            "tpl-lte-full-session",
            "LTE",
            "srsRAN",
            "LTE full session: Attach, bounded UDP UL/DL and Detach",
            vec![
                step("lte_attach", BTreeMap::new()),
                step("lte_traffic_ul", data()),
                step("lte_traffic_dl", data()),
                step("lte_detach", BTreeMap::new()),
            ],
            &["lte_orchestrator_v2", "udp_rate_duration_v1", "dn_sender"],
            SUPPORT_BACKEND_REQUIRED,
            true,
        ),
        descriptor(
            "tpl-5g-registration",
            "5G_SA",
            "UERANSIM",
            "5G SA Registration",
            vec![step("ue_start", BTreeMap::new())],
            &["ueransim_lifecycle", "registration_observation"],
            SUPPORT_SUPPORTED,
            false,
        ),
        descriptor(
            "tpl-5g-deregistration",
            "5G_SA",
            "UERANSIM",
            "5G SA Deregistration",
            vec![step("detach", BTreeMap::new())],
            &["ueransim_lifecycle", "deregistration"],
            SUPPORT_SUPPORTED,
            false,
        ),
        descriptor(
            "tpl-5g-pdu-session",
            "5G_SA",
            "UERANSIM",
            "5G SA Registration and PDU Session establishment",
            vec![
                step("ue_start", BTreeMap::new()),
                step("pdu_establish", internet()),
            ],
            &["ueransim_lifecycle", "pdu_session"],
            SUPPORT_SUPPORTED,
            false,
        ),
        descriptor(
            "tpl-5g-data-ul",
            "5G_SA",
            "UERANSIM",
            "5G SA Data UL — TCP 1 Mbit/s for 60 seconds",
            vec![step("traffic_ul", tcp_data())],
            &["pdu_session", "udp_rate_duration_v1"],
            SUPPORT_SUPPORTED,
            false,
        ),
        descriptor(
            "tpl-5g-data-dl",
            "5G_SA",
            "UERANSIM",
            "5G SA Data DL — TCP 1 Mbit/s for 60 seconds",
            vec![step("traffic_dl", tcp_data())],
            &["pdu_session", "udp_rate_duration_v1", "dn_sender"],
            SUPPORT_SUPPORTED,
            false,
        ),
        descriptor(
            "tpl-5g-registration-pdu-data",
            "5G_SA",
            "UERANSIM",
            "5G SA Registration, PDU Session and bounded TCP UL/DL",
            vec![
                step("ue_start", BTreeMap::new()),
                step("pdu_establish", internet()),
                step("traffic_ul", tcp_data()),
                step("traffic_dl", tcp_data()),
            ],
            &[
                "ueransim_lifecycle",
                "pdu_session",
                "udp_rate_duration_v1",
                "dn_sender",
            ],
            SUPPORT_SUPPORTED,
            false,
        ),
        descriptor(
            "tpl-5g-full-session",
            "5G_SA",
            "UERANSIM",
            "5G SA full session: Registration, PDU, bounded TCP UL/DL and Deregistration",
            vec![
                step("ue_start", BTreeMap::new()),
                step("pdu_establish", internet()),
                step("traffic_ul", tcp_data()),
                step("traffic_dl", tcp_data()),
                step("detach", BTreeMap::new()),
            ],
            &[
                "ueransim_lifecycle",
                "pdu_session",
                "udp_rate_duration_v1",
                "dn_sender",
            ],
            SUPPORT_SUPPORTED,
            false,
        ),
    ];
    debug_assert!(templates
        .iter()
        .all(|template| validate_template_descriptor(template).is_ok()));
    templates
}

pub fn template_descriptor(id: &str) -> Option<ScenarioTemplateDescriptor> {
    default_scenario_templates()
        .into_iter()
        .find(|template| template.template_id == id)
}

pub fn validate_template_descriptor(template: &ScenarioTemplateDescriptor) -> Result<(), String> {
    if !template_id(&template.template_id)
        || template.version != "1.0.0"
        || template.description.trim().is_empty()
        || template.required_capabilities.is_empty()
        || !template.read_only
    {
        return Err("SCENARIO_TEMPLATE_INVALID".into());
    }
    if !matches!(
        template.backend_support.as_str(),
        SUPPORT_SUPPORTED | SUPPORT_BACKEND_REQUIRED | SUPPORT_CERTIFICATION_REQUIRED
    ) {
        return Err("SCENARIO_TEMPLATE_SUPPORT_INVALID".into());
    }
    if !matches!(
        (template.rat.as_str(), template.simulator.as_str()),
        ("LTE", "srsRAN") | ("5G_SA", "UERANSIM")
    ) {
        return Err("SCENARIO_TEMPLATE_RAT_SIMULATOR_MISMATCH".into());
    }
    if template.rat == "LTE" && !template.certification_required {
        return Err("SCENARIO_TEMPLATE_CERTIFICATION_INVALID".into());
    }
    if template.parameters.get("ue_count").and_then(Value::as_u64)
        != Some(DEFAULT_TEMPLATE_UE_COUNT)
        || template.parameters.get("execution").and_then(Value::as_str) != Some("ONCE")
        || template.parameters.get("transport").and_then(Value::as_str)
            != Some(if measures_five_g_tcp(&template.steps) { "TCP" } else { "UDP" })
        || template.parameters.get("rate_bps").and_then(Value::as_u64)
            != Some(DEFAULT_TEMPLATE_RATE_BPS)
        || template
            .parameters
            .get("duration_seconds")
            .and_then(Value::as_u64)
            != Some(DEFAULT_TEMPLATE_DURATION_SECONDS)
        || template
            .parameters
            .get("tcp_authorized")
            .and_then(Value::as_bool)
            != Some(measures_five_g_tcp(&template.steps))
        || template.parameters.get("multi_ue").and_then(Value::as_bool) != Some(false)
    {
        return Err("SCENARIO_TEMPLATE_DEFAULTS_INVALID".into());
    }
    validate_mutation(&ScenarioMutation {
        id: template.template_id.clone(),
        name: template.description.clone(),
        loop_count: 1,
        steps: template.steps.clone(),
        rat: Some(template.rat.clone()),
        simulator: Some(template.simulator.clone()),
        description: Some(template.description.clone()),
    })?;
    let has_lte = template
        .steps
        .iter()
        .any(|step| step.step_type.starts_with("lte_"));
    if (template.rat == "LTE") != has_lte {
        return Err("SCENARIO_TEMPLATE_RAT_STEP_MISMATCH".into());
    }
    let actual = template
        .steps
        .iter()
        .map(|step| step.step_type.as_str())
        .collect::<Vec<_>>();
    let expected: &[&str] = match template.template_id.as_str() {
        "tpl-lte-attach" => &["lte_attach"],
        "tpl-lte-detach" => &["lte_detach"],
        "tpl-lte-data-ul" => &["lte_attach", "lte_traffic_ul"],
        "tpl-lte-data-dl" => &["lte_attach", "lte_traffic_dl"],
        "tpl-lte-attach-data" => &["lte_attach", "lte_traffic_ul", "lte_traffic_dl"],
        "tpl-lte-full-session" => &[
            "lte_attach",
            "lte_traffic_ul",
            "lte_traffic_dl",
            "lte_detach",
        ],
        "tpl-5g-registration" => &["ue_start"],
        "tpl-5g-deregistration" => &["detach"],
        "tpl-5g-pdu-session" => &["ue_start", "pdu_establish"],
        "tpl-5g-data-ul" => &["traffic_ul"],
        "tpl-5g-data-dl" => &["traffic_dl"],
        "tpl-5g-registration-pdu-data" => {
            &["ue_start", "pdu_establish", "traffic_ul", "traffic_dl"]
        }
        "tpl-5g-full-session" => &[
            "ue_start",
            "pdu_establish",
            "traffic_ul",
            "traffic_dl",
            "detach",
        ],
        _ => return Err("SCENARIO_TEMPLATE_ID_UNKNOWN".into()),
    };
    if actual != expected {
        return Err("SCENARIO_TEMPLATE_STEP_ORDER_INVALID".into());
    }
    Ok(())
}

pub fn definition_support_status(definition: &ScenarioDefinition) -> &'static str {
    // 0.39.11 (cœur #13 7361097836) — les étapes STOCKÉES d'abord : une
    // définition 5G dont une étape déclare UDP n'est jamais `SUPPORTED`,
    // même sous l'identifiant d'un gabarit TCP du code (catalogue du lab
    // d'avant 0.37.0).
    if definition.rat != "LTE"
        && definition
            .steps
            .iter()
            .any(step_requires_udp_rate_duration_backend)
    {
        return SUPPORT_BACKEND_REQUIRED;
    }
    if let Some(template) = template_descriptor(&definition.id) {
        return match template.backend_support.as_str() {
            SUPPORT_SUPPORTED => SUPPORT_SUPPORTED,
            SUPPORT_CERTIFICATION_REQUIRED => SUPPORT_CERTIFICATION_REQUIRED,
            _ => SUPPORT_BACKEND_REQUIRED,
        };
    }
    if definition
        .steps
        .iter()
        .any(|step| step.step_type.starts_with("lte_"))
    {
        return SUPPORT_CERTIFICATION_REQUIRED;
    }
    SUPPORT_SUPPORTED
}

fn step_requires_udp_rate_duration_backend(step: &ScenarioStep) -> bool {
    step.parameters
        .get("protocol")
        .and_then(|value| match value {
            ParameterSpec::Fixed { fixed } => fixed.as_str(),
            ParameterSpec::Random { .. } => None,
        })
        == Some("UDP")
        || step
            .steps
            .iter()
            .any(step_requires_udp_rate_duration_backend)
}

/// 0.19.3 — Report returned by [`migrate_builtin_templates`]. Lists the
/// builtin IDs that were newly seeded, and the full old definitions
/// that were replaced by a newer builtin version so the caller can
/// persist them to the audit log before the catalog is overwritten.
#[derive(Debug, Default)]
pub struct BuiltinMigrationReport {
    pub added_ids: Vec<String>,
    pub replaced: Vec<ScenarioDefinition>,
}

impl BuiltinMigrationReport {
    pub fn changed(&self) -> bool {
        !self.added_ids.is_empty() || !self.replaced.is_empty()
    }
}

/// 0.19.3 — Idempotent builtin-template migration. For each builtin:
///
///   * If the catalog has NO definition with the same id → push the
///     new builtin and record the id under `added_ids`.
///   * If the catalog HAS a definition with the same id AND it is a
///     builtin (its id starts with the reserved `tpl-` prefix):
///       - its stored `version` < builtin `version` → replace it in
///         place, record the OLD definition under `replaced` so the
///         caller can audit it before the write.
///       - its stored `version` ≥ builtin `version` → leave alone
///         (idempotence — a second startup produces no changes).
///   * If the stored definition has the same id but is NOT a builtin
///     (operator renamed a scenario to start with `tpl-`? impossible
///     today because `template_id()` is rejected in `create`), leave
///     it alone and never audit — operator state is never touched.
///
/// Operator-cloned scenarios have non-`tpl-` ids by construction
/// (`create()` and `clone_definition()` both reject the prefix), so
/// they are invisible to this pass.
pub fn migrate_builtin_templates(
    catalog: &mut ScenarioCatalog,
) -> Result<BuiltinMigrationReport, String> {
    let mut report = BuiltinMigrationReport::default();
    for template in builtin_templates() {
        validate_definition(&template)?;
        let existing = catalog
            .definitions
            .iter()
            .position(|item| item.id == template.id);
        match existing {
            None => {
                report.added_ids.push(template.id.clone());
                catalog.definitions.push(template);
            }
            Some(index) => {
                let stored = &catalog.definitions[index];
                // Defensive: never touch an entry whose id matches a
                // builtin but whose provenance is not a builtin. Today
                // the create / clone paths reject `tpl-` ids, so this
                // branch is theoretically unreachable — but we skip
                // just in case the catalog file was hand-edited.
                if !template_id(&stored.id) {
                    continue;
                }
                // 0.39.11 (a0, cœur #13 7361097836) — à version égale, un
                // contenu (libellé, description, étapes, paramètres)
                // différent du code est aussi remplacé : les `tpl-5g-*`
                // passés en TCP en 0.37.0 sans changer de version restaient
                // UDP au lab. L'archivage de l'opérateur est gardé.
                if stored.version < template.version
                    || (stored.version == template.version
                        && template_content_differs(stored, &template))
                {
                    let mut template = template;
                    template.archived = stored.archived;
                    let old = std::mem::replace(&mut catalog.definitions[index], template);
                    report.replaced.push(old);
                } else if stored.created_at_epoch_s == 0 || stored.updated_at_epoch_s == 0 {
                    let old = std::mem::replace(&mut catalog.definitions[index], template);
                    report.replaced.push(old);
                }
                // Equal or newer → leave alone (idempotence).
            }
        }
    }
    Ok(report)
}

/// 0.39.11 (a0) — empreinte du contenu d'un gabarit : libellé, description,
/// boucle, RAT, simulateur et étapes avec leurs paramètres. Ni version, ni
/// horodatages, ni archivage.
fn template_content_differs(stored: &ScenarioDefinition, template: &ScenarioDefinition) -> bool {
    stored.name != template.name
        || stored.description != template.description
        || stored.loop_count != template.loop_count
        || stored.rat != template.rat
        || stored.simulator != template.simulator
        || stored.steps != template.steps
}

/// Thin wrapper kept for ergonomics inside the store's `load()`.
fn seed_templates(catalog: &mut ScenarioCatalog) -> Result<BuiltinMigrationReport, String> {
    migrate_builtin_templates(catalog)
}

const fn default_loop_count() -> u32 {
    1
}

fn default_definition_rat() -> String {
    "5G_SA".into()
}

fn default_definition_simulator() -> String {
    "UERANSIM".into()
}

/// 0.37.4 (lot C5, ordre cœur #9 7218858535) — marqueurs d'abonné qui font
/// refuser une CLÉ fournie par l'appelant (`scenario_id`, identifiant de
/// définition) à l'entrée. Une suite de chiffres seule n'en est PAS un : un
/// horodatage dans un identifiant est légitime.
pub const KEY_SUBSCRIBER_MARKERS: [&str; 7] = ["imsi", "supi", "msisdn", "imei", "suci", "guti", "tmsi"];

pub fn carries_subscriber_marker(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    KEY_SUBSCRIBER_MARKERS.iter().any(|marker| lower.contains(marker))
}

/// 0.37.5 (lot C5bis, ordre cœur #9 7225711657) — longueur maximale d'un
/// identifiant de définition. La reconnaissance des clés de l'History
/// (`lib.rs`, `HISTORY_KEY_MAX_LEN`) en est DÉRIVÉE : elle suit si cette
/// borne change.
pub const DEFINITION_ID_MAX_LEN: usize = 64;

fn safe_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= DEFINITION_ID_MAX_LEN
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
}

fn atomic_private_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|_| "SCENARIO_CATALOG_UNWRITABLE")?;
    }
    let temporary = path.with_extension("json.tmp");
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&temporary)
        .map_err(|_| "SCENARIO_CATALOG_UNWRITABLE")?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| "SCENARIO_CATALOG_UNWRITABLE")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))
            .map_err(|_| "SCENARIO_CATALOG_UNWRITABLE")?;
    }
    fs::rename(&temporary, path).map_err(|_| "SCENARIO_CATALOG_UNWRITABLE")?;
    if let Some(parent) = path.parent() {
        OpenOptions::new()
            .read(true)
            .open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| "SCENARIO_CATALOG_UNWRITABLE")?;
    }
    Ok(())
}

fn epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// LOT C5 (ordre cœur #9 7218858535) — un identifiant de définition est une
    /// clé : il est refusé à l'entrée s'il porte un marqueur d'abonné, et
    /// accepté s'il ne porte qu'un nombre (un horodatage est légitime).
    #[test]
    fn c5_definition_id_carrying_a_subscriber_marker_is_refused_0_37_4() {
        for id in ["c5-imsi-def", "C5-Supi", "msisdn-c5", "c5-imei", "c5-suci", "c5-guti", "c5-tmsi"] {
            assert_eq!(validate_mutation(&mutation(id)).unwrap_err(), "SCENARIO_ID_SUBSCRIBER_MARKER", "{id}");
        }
        validate_mutation(&mutation("c5-def-1795600000")).unwrap();
    }

    fn mutation(id: &str) -> ScenarioMutation {
        ScenarioMutation {
            id: id.into(),
            name: "bounded scenario".into(),
            loop_count: 1,
            steps: vec![ScenarioStep {
                step_type: "wait".into(),
                loop_count: 2,
                parameters: BTreeMap::from([(
                    "duration_ms".into(),
                    ParameterSpec::Random {
                        random: RandomRange { min: 10, max: 20 },
                    },
                )]),
                steps: Vec::new(),
            }],
            rat: None,
            simulator: None,
            description: None,
        }
    }

    #[test]
    fn catalog_crud_is_persistent_versioned_and_cloneable() {
        let root = std::env::temp_dir().join(format!("polaris-scenario-{}", epoch_seconds()));
        let _ = fs::remove_dir_all(&root);
        let store = ScenarioDefinitionStore::new(root.join("catalog.json"));
        let mut catalog = store.load().unwrap();
        let created = store.create(&mut catalog, mutation("s1")).unwrap();
        assert_eq!(created.version, 1);
        let mut changed = mutation("s1");
        changed.name = "updated".into();
        assert_eq!(
            store.update(&mut catalog, "s1", changed).unwrap().version,
            2
        );
        assert_eq!(
            store
                .clone_definition(&mut catalog, "s1", "s2")
                .unwrap()
                .version,
            1
        );
        store.delete(&mut catalog, "s1").unwrap();
        let recovered = store.load().unwrap();
        assert_eq!(recovered.definitions.len(), builtin_templates().len() + 1);
        let clone = recovered
            .definitions
            .iter()
            .find(|item| item.id == "s2")
            .unwrap();
        assert_eq!(clone.source_definition_id.as_deref(), Some("s1"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn archive_is_reversible_persistent_and_refuses_system_templates() {
        let root = std::env::temp_dir().join(format!("polaris-archive-{}", epoch_seconds()));
        let store = ScenarioDefinitionStore::new(root.join("catalog.json"));
        let mut catalog = store.load().unwrap();
        store.create(&mut catalog, mutation("operator-scenario")).unwrap();

        let archived = store
            .set_archived(&mut catalog, "operator-scenario", true)
            .unwrap();
        assert!(archived.archived);
        assert!(store.load().unwrap().definitions.iter().any(|item| {
            item.id == "operator-scenario" && item.archived
        }));

        let restored = store
            .set_archived(&mut catalog, "operator-scenario", false)
            .unwrap();
        assert!(!restored.archived);
        assert_eq!(
            store
                .set_archived(&mut catalog, "tpl-voice-long", true)
                .unwrap_err(),
            "SCENARIO_TEMPLATE_READ_ONLY"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unsupported_steps_and_invalid_random_ranges_are_rejected() {
        let mut unsupported = mutation("bad");
        unsupported.steps[0].step_type = "rrc_idle".into();
        assert_eq!(
            validate_mutation(&unsupported).unwrap_err(),
            "SCENARIO_STEP_TYPE_UNSUPPORTED"
        );
        let mut invalid = mutation("range");
        invalid.steps[0].parameters.insert(
            "duration_ms".into(),
            ParameterSpec::Random {
                random: RandomRange { min: 20, max: 10 },
            },
        );
        assert_eq!(
            validate_mutation(&invalid).unwrap_err(),
            "SCENARIO_RANDOM_RANGE_INVALID"
        );

        let mut oversized = mutation("oversized");
        oversized.steps = (0..2)
            .map(|_| ScenarioStep {
                step_type: "wait".into(),
                loop_count: 6_000,
                parameters: BTreeMap::new(),
                steps: Vec::new(),
            })
            .collect();
        assert_eq!(
            validate_mutation(&oversized).unwrap_err(),
            "SCENARIO_RESOLVED_STEP_COUNT_INVALID"
        );
    }

    #[test]
    fn random_values_are_resolved_and_recordable_per_loop_iteration() {
        let definition = ScenarioDefinition {
            id: "s1".into(),
            name: "test".into(),
            version: 1,
            loop_count: 2,
            steps: mutation("s1").steps,
            created_at_epoch_s: 0,
            updated_at_epoch_s: 0,
            rat: "5G_SA".into(),
            simulator: "UERANSIM".into(),
            description: "test".into(),
            source_definition_id: None,
            archived: false,
        };
        let resolved = resolve_steps(&definition).unwrap();
        assert_eq!(resolved.len(), 4);
        assert_eq!(resolved[0].scenario_loop_iteration, 1);
        assert_eq!(resolved[2].scenario_loop_iteration, 2);
        assert!(resolved.iter().all(|step| {
            step.scenario_loop_count == 2
                && step.step_loop_count == 2
                && (1..=2).contains(&step.step_loop_iteration)
        }));
        assert!(resolved.iter().all(|step| {
            step.parameters["duration_ms"]
                .as_i64()
                .is_some_and(|value| (10..=20).contains(&value))
        }));
    }

    #[test]
    fn omitted_scenario_and_step_loops_default_to_one() {
        let mutation: ScenarioMutation = serde_json::from_value(serde_json::json!({
            "id":"default-loop",
            "name":"Default loop",
            "steps":[{"type":"wait","parameters":{}}]
        }))
        .unwrap();
        assert_eq!(mutation.loop_count, 1);
        assert_eq!(mutation.steps[0].loop_count, 1);
        validate_mutation(&mutation).unwrap();
    }

    #[test]
    fn system_templates_are_seeded_read_only_and_bounded() {
        let templates = builtin_templates();
        assert_eq!(templates.len(), 17);
        let ids = templates
            .iter()
            .map(|item| item.id.as_str())
            .collect::<BTreeSet<_>>();
        for required in [
            "tpl-lte-attach",
            "tpl-lte-detach",
            "tpl-lte-data-ul",
            "tpl-lte-data-dl",
            "tpl-lte-attach-data",
            "tpl-lte-full-session",
            "tpl-5g-registration",
            "tpl-5g-deregistration",
            "tpl-5g-pdu-session",
            "tpl-5g-data-ul",
            "tpl-5g-data-dl",
            "tpl-5g-registration-pdu-data",
            "tpl-5g-full-session",
        ] {
            assert!(ids.contains(required), "missing {required}");
        }
        for template in &templates {
            validate_definition(template).unwrap();
            assert!(resolve_steps(template).unwrap().len() <= MAX_RESOLVED_STEPS);
            assert!(template.created_at_epoch_s > 0);
        }
        let root = std::env::temp_dir().join(format!("polaris-templates-{}", epoch_seconds()));
        let store = ScenarioDefinitionStore::new(root.join("catalog.json"));
        let mut catalog = store.load().unwrap();
        assert_eq!(
            catalog
                .definitions
                .iter()
                .filter(|item| template_id(&item.id))
                .count(),
            17
        );
        assert_eq!(
            store.delete(&mut catalog, "tpl-voice-long").unwrap_err(),
            "SCENARIO_TEMPLATE_READ_ONLY"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn repeat_depth_resolved_limit_and_traffic_bound_are_enforced() {
        let leaf = step(
            "idle",
            BTreeMap::from([("duration_ms".into(), fixed(1_u64))]),
        );
        let mut valid = mutation("nested");
        valid.steps = vec![repeat(2, vec![repeat(3, vec![leaf.clone()])])];
        validate_mutation(&valid).unwrap();
        assert_eq!(
            resolve_steps(&ScenarioDefinition {
                id: valid.id.clone(),
                name: valid.name.clone(),
                version: 1,
                loop_count: 1,
                steps: valid.steps.clone(),
                created_at_epoch_s: 0,
                updated_at_epoch_s: 0,
                rat: "5G_SA".into(),
                simulator: "UERANSIM".into(),
                description: "nested test".into(),
                source_definition_id: None,
                archived: false
            })
            .unwrap()
            .len(),
            6
        );
        let mut too_deep = valid.clone();
        too_deep.steps = vec![repeat(1, vec![repeat(1, vec![repeat(1, vec![leaf])])])];
        assert_eq!(
            validate_mutation(&too_deep).unwrap_err(),
            "SCENARIO_REPEAT_INVALID"
        );
        let mut too_large = mutation("too-large");
        too_large.steps = vec![step(
            "traffic_ul",
            BTreeMap::from([("bytes".into(), fixed(MAX_TRAFFIC_BYTES + 1))]),
        )];
        assert_eq!(
            validate_mutation(&too_large).unwrap_err(),
            "TRAFFIC_BYTES_OUT_OF_RANGE"
        );
    }

    #[test]
    fn transfer_verify_accepts_only_fixed_ul_or_dl_direction() {
        for direction in ["ul", "dl"] {
            let mut candidate = mutation("transfer-proof");
            candidate.steps = vec![step(
                "transfer_verify",
                BTreeMap::from([("direction".into(), fixed(direction))]),
            )];
            validate_mutation(&candidate).unwrap();
        }
        let mut invalid = mutation("transfer-invalid");
        invalid.steps = vec![step(
            "transfer_verify",
            BTreeMap::from([("direction".into(), fixed("sideways"))]),
        )];
        assert_eq!(
            validate_mutation(&invalid).unwrap_err(),
            "TRANSFER_VERIFY_DIRECTION_INVALID"
        );
    }

    #[test]
    fn professional_catalog_has_exact_defaults_honest_status_and_no_multi_ue() {
        let templates = default_scenario_templates();
        assert_eq!(templates.len(), 13);
        assert!(templates
            .iter()
            .all(|item| validate_template_descriptor(item).is_ok()));
        // 0.37.0 (lot C2b) — les gabarits 5G de données déclarent le TCP
        // qu'ils mesurent ; tous les autres gardent UDP, non autorisé TCP.
        assert!(templates.iter().all(|item| {
            let tcp = measures_five_g_tcp(&item.steps);
            item.parameters["ue_count"] == json!(1)
                && item.parameters["execution"] == json!("ONCE")
                && item.parameters["transport"] == json!(if tcp { "TCP" } else { "UDP" })
                && item.parameters["rate_bps"] == json!(1_000_000_u64)
                && item.parameters["duration_seconds"] == json!(60)
                && item.parameters["tcp_authorized"] == json!(tcp)
                && item.parameters["multi_ue"] == json!(false)
        }));
        assert_eq!(
            templates.iter().filter(|item| measures_five_g_tcp(&item.steps)).count(),
            4,
            "tpl-5g-data-ul, -data-dl, -registration-pdu-data, -full-session"
        );
        assert_eq!(
            template_descriptor("tpl-lte-attach")
                .unwrap()
                .backend_support,
            SUPPORT_CERTIFICATION_REQUIRED
        );
        assert_eq!(
            template_descriptor("tpl-lte-data-ul")
                .unwrap()
                .backend_support,
            SUPPORT_BACKEND_REQUIRED
        );
        assert_eq!(
            template_descriptor("tpl-5g-registration")
                .unwrap()
                .backend_support,
            SUPPORT_SUPPORTED
        );
        assert_eq!(
            template_descriptor("tpl-5g-data-dl")
                .unwrap()
                .backend_support,
            SUPPORT_SUPPORTED
        );
    }

    #[test]
    fn udp_rate_templates_cannot_execute_as_implicit_tcp() {
        let data = builtin_templates()
            .into_iter()
            .find(|definition| definition.id == "tpl-5g-data-ul")
            .unwrap();
        assert_eq!(definition_support_status(&data), SUPPORT_SUPPORTED);
        let mut mutation = mutation("tcp-without-approval");
        mutation.steps = vec![step(
            "traffic_ul",
            BTreeMap::from([
                ("bytes".into(), fixed(1024_u64)),
                ("protocol".into(), fixed("TCP")),
                ("rate_bps".into(), fixed(1_000_000_u64)),
                ("duration_seconds".into(), fixed(60_u64)),
            ]),
        )];
        assert_eq!(
            validate_mutation(&mutation).unwrap_err(),
            "TCP_EXPLICIT_AUTHORIZATION_REQUIRED"
        );
        mutation.steps[0]
            .parameters
            .insert("tcp_authorized".into(), fixed(true));
        validate_mutation(&mutation).unwrap();
    }

    #[test]
    fn duplicate_name_and_version_returns_a_numbered_suggestion() {
        let root = std::env::temp_dir().join(format!("polaris-duplicate-{}", epoch_seconds()));
        let store = ScenarioDefinitionStore::new(root.join("catalog.json"));
        let mut catalog = store.load().unwrap();
        let mut first = mutation("first");
        first.name = "Unique workflow".into();
        store.create(&mut catalog, first).unwrap();
        let mut duplicate = mutation("second");
        duplicate.name = "Unique workflow".into();
        assert_eq!(
            store.create(&mut catalog, duplicate).unwrap_err(),
            "SCENARIO_NAME_VERSION_CONFLICT|Unique workflow (2)"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn traffic_byte_rate_estimate_must_fit_server_window() {
        let mut slow = mutation("slow-transfer");
        slow.steps = vec![step(
            "traffic_ul",
            BTreeMap::from([
                ("bytes".into(), fixed(100_u64 * 1024 * 1024)),
                ("protocol".into(), fixed("UDP")),
                ("rate_bps".into(), fixed(1_000_u64)),
                ("duration_seconds".into(), fixed(300_u64)),
            ]),
        )];
        assert_eq!(
            validate_mutation(&slow).unwrap_err(),
            "TRAFFIC_ESTIMATED_DURATION_EXCEEDS_SERVER_LIMIT"
        );
    }

    #[test]
    fn wait_contract_is_milliseconds() {
        let mut wait = mutation("wait-two-seconds");
        wait.steps = vec![step(
            "wait",
            BTreeMap::from([("duration_ms".into(), fixed(2_000_u64))]),
        )];
        let definition = ScenarioDefinition {
            id: wait.id.clone(),
            name: wait.name.clone(),
            version: 1,
            loop_count: 1,
            steps: wait.steps,
            created_at_epoch_s: 1,
            updated_at_epoch_s: 1,
            rat: "5G_SA".into(),
            simulator: "UERANSIM".into(),
            description: String::new(),
            source_definition_id: None,
            archived: false,
        };
        assert_eq!(estimate_duration_ms(&definition).unwrap(), 2_000);
    }

    #[test]
    fn legacy_catalog_deserializes_and_user_definition_survives_template_migration() {
        let legacy = json!({
            "schema_version": 1,
            "definitions": [{
                "id":"operator-scenario", "name":"Operator scenario", "version":3,
                "loop_count":1, "steps":[{"type":"wait","loop_count":1,"parameters":{"duration_ms":{"fixed":10}}}],
                "created_at_epoch_s":1, "updated_at_epoch_s":2
            }]
        });
        let mut catalog: ScenarioCatalog = serde_json::from_value(legacy).unwrap();
        let original = catalog.definitions[0].clone();
        assert_eq!(original.source_definition_id, None);
        assert!(!original.archived);
        let report = migrate_builtin_templates(&mut catalog).unwrap();
        assert_eq!(report.added_ids.len(), 17);
        assert_eq!(
            catalog
                .definitions
                .iter()
                .find(|item| item.id == "operator-scenario"),
            Some(&original)
        );
    }

    /// 0.19.3 — Startup migration upgrades a stale builtin in place
    /// (same id, bumped version) and reports the previous definition
    /// so the caller can snapshot it in the audit log. Operator-cloned
    /// scenarios (non-`tpl-` ids) stay untouched. We exercise the
    /// pure migration function directly so the test isn't entangled
    /// with the catalog's persistence validator.
    #[test]
    fn builtin_migration_upgrades_stale_small_traffic_and_leaves_operator_clone_intact() {
        // Build a hand-crafted catalog that mirrors an older release:
        // the small-traffic builtin at version 1 (no transfer_verify
        // preludes) PLUS an operator clone that must stay untouched.
        let mut catalog = ScenarioCatalog::default();
        let mut tpl_small_v1 = builtin_templates()
            .into_iter()
            .find(|definition| definition.id == "tpl-small-traffic")
            .unwrap();
        tpl_small_v1.version = 1;
        catalog.definitions.push(tpl_small_v1.clone());
        for template in builtin_templates()
            .into_iter()
            .filter(|definition| definition.id != "tpl-small-traffic")
        {
            catalog.definitions.push(template);
        }
        let operator_clone = ScenarioDefinition {
            id: "ops-smoke-clone".into(),
            name: "Ops smoke clone".into(),
            version: 7,
            loop_count: 1,
            steps: vec![step("ue_start", BTreeMap::new())],
            created_at_epoch_s: 100,
            updated_at_epoch_s: 200,
            rat: "5G_SA".into(),
            simulator: "UERANSIM".into(),
            description: "Ops smoke clone".into(),
            source_definition_id: Some("tpl-small-traffic".into()),
            archived: false,
        };
        catalog.definitions.push(operator_clone.clone());

        // First migration → small-traffic replaced from v1 to v2.
        let report = migrate_builtin_templates(&mut catalog).unwrap();
        assert!(report.added_ids.is_empty(), "nothing to add: {:?}", report);
        assert_eq!(
            report.replaced.len(),
            1,
            "exactly one builtin replaced: {:?}",
            report.replaced,
        );
        assert_eq!(report.replaced[0].id, "tpl-small-traffic");
        assert_eq!(report.replaced[0].version, 1);
        assert_eq!(report.replaced[0], tpl_small_v1);

        let new_small_traffic = catalog
            .definitions
            .iter()
            .find(|definition| definition.id == "tpl-small-traffic")
            .expect("small traffic still present");
        assert_eq!(new_small_traffic.version, 2, "upgraded to v2");
        // Operator clone preserved byte-for-byte.
        let preserved = catalog
            .definitions
            .iter()
            .find(|definition| definition.id == "ops-smoke-clone")
            .expect("operator clone preserved");
        assert_eq!(preserved, &operator_clone);

        // Second migration → idempotence.
        let idempotent = migrate_builtin_templates(&mut catalog).unwrap();
        assert!(!idempotent.changed(), "second startup must be a no-op");
    }

    /// 0.39.11 (a0, cœur #13 7361097836, plan CLAUDE1 7360873718 §0) —
    /// copie d'un `tpl-5g-data-ul` d'avant 0.37.0, telle que le catalogue du
    /// lab la garde : MÊME version (1) que le code, mais trafic UDP et libellé
    /// UDP.
    fn stale_udp_data_ul() -> ScenarioDefinition {
        let mut stale = builtin_templates()
            .into_iter()
            .find(|definition| definition.id == "tpl-5g-data-ul")
            .unwrap();
        stale.name = "5G SA Data UL — UDP 1 Mbit/s for 60 seconds".into();
        for step in &mut stale.steps {
            step.parameters.insert("protocol".into(), fixed("UDP"));
            step.parameters
                .insert("tcp_authorized".into(), fixed(false));
        }
        stale.created_at_epoch_s = 1;
        stale.updated_at_epoch_s = 1;
        stale
    }

    /// 0.39.11 (a0) — un gabarit `tpl-` stocké dont le CONTENU (libellé,
    /// étapes, paramètres) diffère du code, à version égale, est remplacé par
    /// celui du code ; l'ancien est rendu pour l'audit, l'archivage de
    /// l'opérateur est gardé, une définition utilisateur reste intacte à
    /// l'octet, et un second passage ne change rien.
    #[test]
    fn builtin_migration_replaces_a_same_version_template_whose_content_changed_0_39_11() {
        let code = builtin_templates()
            .into_iter()
            .find(|definition| definition.id == "tpl-5g-data-ul")
            .unwrap();
        let mut stale = stale_udp_data_ul();
        assert_eq!(stale.version, code.version);
        stale.archived = true;
        let mut operator = stale_udp_data_ul();
        operator.id = "operator-udp-5g".into();
        operator.archived = false;
        let operator_bytes = serde_json::to_vec(&operator).unwrap();
        let mut catalog = ScenarioCatalog::default();
        for template in builtin_templates() {
            catalog.definitions.push(if template.id == code.id {
                stale.clone()
            } else {
                template
            });
        }
        catalog.definitions.push(operator.clone());

        let report = migrate_builtin_templates(&mut catalog).unwrap();
        assert!(report.added_ids.is_empty(), "{:?}", report.added_ids);
        assert_eq!(report.replaced, vec![stale.clone()]);
        let migrated = catalog
            .definitions
            .iter()
            .find(|definition| definition.id == code.id)
            .unwrap();
        assert_eq!(migrated.steps, code.steps);
        assert_eq!(migrated.name, code.name);
        assert!(migrated.archived, "the operator's archiving is kept");
        let kept = catalog
            .definitions
            .iter()
            .find(|definition| definition.id == "operator-udp-5g")
            .unwrap();
        assert_eq!(serde_json::to_vec(kept).unwrap(), operator_bytes);

        let second = migrate_builtin_templates(&mut catalog).unwrap();
        assert!(
            !second.changed(),
            "second startup must be a no-op: {second:?}"
        );
    }

    /// 0.39.11 — `definition_support_status` juge les étapes STOCKÉES : une
    /// définition 5G dont une étape déclare UDP n'est pas `SUPPORTED`, même
    /// si son identifiant est celui d'un gabarit TCP du code.
    #[test]
    fn a_stored_udp_5g_definition_is_not_supported_0_39_11() {
        let code = builtin_templates()
            .into_iter()
            .find(|definition| definition.id == "tpl-5g-data-ul")
            .unwrap();
        assert_eq!(definition_support_status(&code), SUPPORT_SUPPORTED);
        assert_eq!(
            definition_support_status(&stale_udp_data_ul()),
            SUPPORT_BACKEND_REQUIRED
        );
        let mut operator = stale_udp_data_ul();
        operator.id = "operator-udp-5g".into();
        assert_eq!(
            definition_support_status(&operator),
            SUPPORT_BACKEND_REQUIRED
        );
    }

    /// 0.39.11 (c) — « Cloner en TCP » : une définition utilisateur 5G dont
    /// le trafic déclare UDP (non mesurable en 5G) est clonée avec ses
    /// étapes de trafic en TCP autorisé ; la source reste intacte, le clone
    /// est exécutable. Une définition sans trafic UDP 5G est refusée.
    #[test]
    fn clone_as_tcp_rewrites_udp_5g_traffic_steps_0_39_11() {
        let root = std::env::temp_dir().join(format!(
            "polaris-clone-tcp-{}-{}",
            epoch_seconds(),
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let store = ScenarioDefinitionStore::new(root.join("catalog.json"));
        let mut catalog = store.load().unwrap();
        let mut operator = stale_udp_data_ul();
        operator.id = "operator-udp-5g".into();
        operator.name = "Opérateur UDP".into();
        catalog.definitions.push(operator.clone());

        let clone = store
            .clone_definition_as_tcp(&mut catalog, "operator-udp-5g", "operator-udp-5g-tcp")
            .unwrap();
        assert_eq!(clone.id, "operator-udp-5g-tcp");
        assert_eq!(clone.name, "Opérateur UDP (TCP)");
        assert_eq!(
            clone.source_definition_id.as_deref(),
            Some("operator-udp-5g")
        );
        for step in &clone.steps {
            assert_eq!(step.parameters["protocol"], fixed("TCP"));
            assert_eq!(step.parameters["tcp_authorized"], fixed(true));
        }
        assert_eq!(definition_support_status(&clone), SUPPORT_SUPPORTED);
        let source = catalog
            .definitions
            .iter()
            .find(|definition| definition.id == "operator-udp-5g")
            .unwrap();
        assert_eq!(source, &operator, "the source is never rewritten");

        assert_eq!(
            store
                .clone_definition_as_tcp(&mut catalog, "tpl-5g-data-ul", "already-tcp")
                .unwrap_err(),
            "SCENARIO_CLONE_TCP_NOT_APPLICABLE"
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// 0.19.3 — If the catalog ALREADY holds a newer version of a
    /// builtin (operator-side override, or a future lab-local hotfix),
    /// the migration must NOT downgrade it.
    #[test]
    fn builtin_migration_never_downgrades_a_newer_catalog_entry() {
        let mut catalog = ScenarioCatalog::default();
        let mut lab_hotfix = builtin_templates()
            .into_iter()
            .find(|definition| definition.id == "tpl-small-traffic")
            .unwrap();
        lab_hotfix.version = 9_999;
        catalog.definitions.push(lab_hotfix.clone());
        let report = migrate_builtin_templates(&mut catalog).unwrap();
        // Other builtins should be added, but tpl-small-traffic
        // must stay at the lab-local 9_999.
        assert!(
            report.added_ids.contains(&"tpl-voice-long".into()),
            "other builtins still get added",
        );
        assert!(
            !report.added_ids.contains(&"tpl-small-traffic".into()),
            "lab hotfix must not be re-added",
        );
        assert!(
            report.replaced.is_empty(),
            "nothing replaced when the stored entry is newer",
        );
        let preserved = catalog
            .definitions
            .iter()
            .find(|definition| definition.id == "tpl-small-traffic")
            .unwrap();
        assert_eq!(preserved.version, 9_999);
    }

    /// 0.19.3 — Running `load_with_report` twice back-to-back against a
    /// real filesystem catalog must be idempotent: first call seeds the
    /// all builtins; second call reads them back unchanged.
    #[test]
    fn builtin_migration_double_startup_is_idempotent_through_the_store() {
        let root = std::env::temp_dir().join(format!(
            "polaris-migration-double-{}-{}",
            epoch_seconds(),
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let store = ScenarioDefinitionStore::new(root.join("catalog.json"));
        let (first_catalog, first_report) = store.load_with_report().unwrap();
        assert_eq!(first_report.added_ids.len(), 17);
        assert!(first_report.replaced.is_empty());
        let (second_catalog, second_report) = store.load_with_report().unwrap();
        assert!(
            !second_report.changed(),
            "second startup must be a no-op: {:?}",
            second_report,
        );
        assert_eq!(first_catalog, second_catalog);
        fs::remove_dir_all(&root).unwrap();
    }
}

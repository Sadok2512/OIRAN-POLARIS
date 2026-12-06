//! 2.59.3 (Sadok OIRAN-POLARIS #14 7466502927, §6 ; contrat CLAUDE2 7465468506
//! amendé 7465535407 après la relecture CLAUDE1 7465482451) — connexion par
//! utilisateur. L'Analyzer est l'autorité ; le proxy p900 est sans état.
//!
//! - **Comptes** (`users.json`, 0600, écrit de façon atomique, jamais écrasé
//!   s'il est illisible) : `user_id`, `login`, `display_name`, `role`
//!   (`viewer` | `operator` | `administrator`), `password` (PBKDF2-HMAC-SHA256,
//!   RFC 8018, 600 000 itérations, sel de 16 octets), `disabled`,
//!   `token_version`. Le hachage n'est jamais servi.
//! - **Sessions** : jeton de 256 bits de /dev/urandom ; seul son SHA-256 est
//!   gardé (mémoire et `sessions.json`, 0600). Vie 12 h, inactivité 2 h.
//!   Un changement de mot de passe, de rôle ou une désactivation incrémente
//!   `token_version` : toutes les sessions de l'utilisateur tombent.
//! - **Échecs** : toujours `INVALID_CREDENTIALS` (401), en temps comparable
//!   (un login inconnu est vérifié contre un hachage factice). Plus de 5
//!   échecs en 60 s pour un login : 429. Par adresse (20 en 60 s), seulement
//!   si `OIRAN_TRUSTED_PROXY_ADDR` est fixé et que la requête vient de cette
//!   adresse (`X-Oiran-Client-Address`). Le login n'est jamais journalisé ni
//!   renvoyé dans une erreur ; ce module n'écrit aucun journal.
//! - Le dernier administrateur actif ne peut être ni désactivé ni rétrogradé
//!   (409).

use crate::dashboards::{self, DashboardError};
use event_schema::{sha256_hex, Sha256Hasher};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) const SCHEMA_VERSION: u64 = 1;
#[cfg(not(test))]
pub(crate) const PBKDF2_ITERATIONS: u32 = 600_000;
/// Tests : même algorithme, moins d'itérations (profil debug).
#[cfg(test)]
pub(crate) const PBKDF2_ITERATIONS: u32 = 1_000;
pub(crate) const SESSION_LIFETIME: Duration = Duration::from_secs(12 * 3600);
pub(crate) const SESSION_IDLE: Duration = Duration::from_secs(2 * 3600);
pub(crate) const MAX_LOGIN_FAILURES: usize = 5;
pub(crate) const MAX_ADDRESS_FAILURES: usize = 20;
pub(crate) const FAILURE_WINDOW: Duration = Duration::from_secs(60);
pub(crate) const MIN_PASSWORD_CHARS: usize = 12;
pub(crate) const MAX_PASSWORD_CHARS: usize = 256;
pub(crate) const MAX_USERS: usize = 200;
const MAX_LOGIN_CHARS: usize = 64;
const MAX_DISPLAY_NAME_CHARS: usize = 80;
const ROLES: [&str; 3] = ["viewer", "operator", "administrator"];

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn error(status: u16, code: &'static str, message: impl Into<String>) -> DashboardError {
    DashboardError {
        status,
        code,
        message: message.into(),
    }
}

fn invalid(message: impl Into<String>) -> DashboardError {
    error(400, "USER_FIELD_INVALID", message)
}

/// Le seul refus d'une connexion, quel qu'en soit le motif.
pub(crate) fn invalid_credentials() -> DashboardError {
    error(401, "INVALID_CREDENTIALS", "invalid credentials")
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn random_bytes<const N: usize>() -> Result<[u8; N], DashboardError> {
    let mut bytes = [0u8; N];
    fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut bytes))
        .map_err(|_| error(503, "RANDOMNESS_UNAVAILABLE", "no system randomness"))?;
    Ok(bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

/// HMAC-SHA256 (RFC 2104) sur `event_schema::Sha256Hasher`.
fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let mut hasher = Sha256Hasher::new();
        hasher.update(key);
        block[..32].copy_from_slice(&hasher.finish_bytes());
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256Hasher::new();
    inner.update(&block.map(|byte| byte ^ 0x36));
    for part in parts {
        inner.update(part);
    }
    let inner = inner.finish_bytes();
    let mut outer = Sha256Hasher::new();
    outer.update(&block.map(|byte| byte ^ 0x5c));
    outer.update(&inner);
    block.fill(0);
    outer.finish_bytes()
}

/// PBKDF2-HMAC-SHA256 (RFC 8018 §5.2), une clé de 32 octets (un bloc).
fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut u = hmac_sha256(password, &[salt, &1u32.to_be_bytes()]);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &[&u]);
        for (byte, next) in out.iter_mut().zip(u.iter()) {
            *byte ^= next;
        }
    }
    out
}

/// `pbkdf2-sha256$<itérations>$<sel hex>$<clé hex>`.
fn hash_password(password: &str) -> Result<String, DashboardError> {
    let salt = random_bytes::<16>()?;
    let key = pbkdf2_sha256(password.as_bytes(), &salt, PBKDF2_ITERATIONS);
    Ok(format!(
        "pbkdf2-sha256${PBKDF2_ITERATIONS}${}${}",
        hex(&salt),
        hex(&key)
    ))
}

/// Comparaison en temps constant de deux clés.
fn same_key(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

fn verify_password(password: &str, stored: &str) -> bool {
    let mut parts = stored.split('$');
    let (Some("pbkdf2-sha256"), Some(iterations), Some(salt), Some(key), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    let (Ok(iterations), Some(salt), Some(key)) =
        (iterations.parse::<u32>(), unhex(salt), unhex(key))
    else {
        return false;
    };
    if iterations == 0 || iterations > 10_000_000 {
        return false;
    }
    same_key(&pbkdf2_sha256(password.as_bytes(), &salt, iterations), &key)
}

/// Un hachage factice, pour qu'un login inconnu coûte une vérification.
fn dummy_hash() -> &'static str {
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    DUMMY.get_or_init(|| {
        let key = pbkdf2_sha256(b"oiran-dummy", &[0u8; 16], PBKDF2_ITERATIONS);
        format!(
            "pbkdf2-sha256${PBKDF2_ITERATIONS}${}${}",
            hex(&[0u8; 16]),
            hex(&key)
        )
    })
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct UserRecord {
    pub user_id: String,
    pub login: String,
    pub display_name: String,
    pub role: String,
    password: String,
    pub disabled: bool,
    pub token_version: u64,
    pub created_at_ns: String,
    pub updated_at_ns: String,
}

impl UserRecord {
    /// La forme servie : jamais le hachage.
    pub(crate) fn served(&self) -> Value {
        json!({
            "user_id": self.user_id,
            "login": self.login,
            "display_name": self.display_name,
            "role": self.role,
            "disabled": self.disabled,
            "created_at_ns": self.created_at_ns,
            "updated_at_ns": self.updated_at_ns,
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct SessionRecord {
    token_sha256: String,
    user_id: String,
    token_version: u64,
    created_s: u64,
    last_seen_s: u64,
}

#[derive(Serialize, Deserialize)]
struct UsersDocument {
    schema_version: u64,
    users: Vec<UserRecord>,
}

#[derive(Serialize, Deserialize)]
struct SessionsDocument {
    schema_version: u64,
    sessions: Vec<SessionRecord>,
}

/// L'utilisateur d'une session valide.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionUser {
    pub user_id: String,
    pub login: String,
    pub display_name: String,
    pub role: String,
}

struct State {
    users: Option<Vec<UserRecord>>,
    users_modified: Option<SystemTime>,
    sessions: HashMap<String, SessionRecord>,
    failures: HashMap<String, VecDeque<SystemTime>>,
}

pub(crate) struct UserStore {
    users_path: PathBuf,
    sessions_path: PathBuf,
    state: Mutex<State>,
}

fn modified(path: &PathBuf) -> Option<SystemTime> {
    fs::metadata(path).and_then(|meta| meta.modified()).ok()
}

fn read_users(path: &PathBuf) -> Option<Vec<UserRecord>> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice::<UsersDocument>(&bytes)
            .ok()
            .filter(|document| document.schema_version == SCHEMA_VERSION)
            .map(|document| document.users),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(Vec::new()),
        Err(_) => None,
    }
}

fn unreadable() -> DashboardError {
    error(
        503,
        "USER_STORE_UNREADABLE",
        "the user store file cannot be read; it is left untouched",
    )
}

impl UserStore {
    /// `users.json` et `sessions.json` à côté du magasin des Dashboards.
    pub(crate) fn load(users_path: PathBuf) -> Self {
        let sessions_path = users_path.with_file_name("sessions.json");
        let users = read_users(&users_path);
        let sessions = fs::read(&sessions_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<SessionsDocument>(&bytes).ok())
            .filter(|document| document.schema_version == SCHEMA_VERSION)
            .map(|document| {
                document
                    .sessions
                    .into_iter()
                    .map(|session| (session.token_sha256.clone(), session))
                    .collect()
            })
            .unwrap_or_default();
        Self {
            users_path: users_path.clone(),
            sessions_path,
            state: Mutex::new(State {
                users,
                users_modified: modified(&users_path),
                sessions,
                failures: HashMap::new(),
            }),
        }
    }

    /// Relit `users.json` s'il a changé sur disque (un compte créé par la
    /// commande `oiran-api users add` pendant que le service tourne).
    fn refresh(&self, state: &mut State) {
        let current = modified(&self.users_path);
        if current != state.users_modified {
            state.users = read_users(&self.users_path);
            state.users_modified = current;
        }
    }

    fn persist_users(
        &self,
        state: &mut State,
        users: Vec<UserRecord>,
    ) -> Result<(), DashboardError> {
        let bytes = serde_json::to_vec_pretty(&UsersDocument {
            schema_version: SCHEMA_VERSION,
            users: users.clone(),
        })
        .map_err(|_| {
            error(
                503,
                "USER_STORE_WRITE_FAILED",
                "the user store cannot be written",
            )
        })?;
        dashboards::write_atomic(&self.users_path, &bytes, false).map_err(|_| {
            error(
                503,
                "USER_STORE_WRITE_FAILED",
                "the user store cannot be written",
            )
        })?;
        state.users = Some(users);
        state.users_modified = modified(&self.users_path);
        Ok(())
    }

    fn persist_sessions(&self, state: &State) {
        let sessions: Vec<SessionRecord> = state.sessions.values().cloned().collect();
        if let Ok(bytes) = serde_json::to_vec(&SessionsDocument {
            schema_version: SCHEMA_VERSION,
            sessions,
        }) {
            let _ = dashboards::write_atomic(&self.sessions_path, &bytes, false);
        }
    }

    /// Crée un compte (route administrateur, ou commande `users add`).
    pub(crate) fn add(&self, body: &Value) -> Result<Value, DashboardError> {
        let object = body
            .as_object()
            .ok_or_else(|| invalid("the body must be a JSON object"))?;
        if let Some(key) = object
            .keys()
            .find(|key| !["login", "display_name", "role", "password"].contains(&key.as_str()))
        {
            return Err(invalid(format!("unknown field `{key}`")));
        }
        let login = text(object, "login", MAX_LOGIN_CHARS)?
            .filter(|login| {
                login
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            })
            .ok_or_else(|| invalid("`login` is 1 to 64 letters, digits, `.`, `_` or `-`"))?;
        let display_name =
            text(object, "display_name", MAX_DISPLAY_NAME_CHARS)?.unwrap_or_else(|| login.clone());
        let role = role(object.get("role"))?
            .ok_or_else(|| invalid("`role` is viewer, operator or administrator"))?;
        let password = password(object.get("password"))?;
        let mut state = lock(&self.state);
        self.refresh(&mut state);
        let Some(users) = state.users.clone() else {
            return Err(unreadable());
        };
        if users.len() >= MAX_USERS {
            return Err(error(
                409,
                "USER_LIMIT",
                format!("at most {MAX_USERS} users"),
            ));
        }
        if users
            .iter()
            .any(|user| user.login.eq_ignore_ascii_case(&login))
        {
            return Err(error(
                409,
                "USER_LOGIN_TAKEN",
                "this login is already taken",
            ));
        }
        let now = dashboards::now_ns();
        let record = UserRecord {
            user_id: dashboards::uuid_v4()?,
            login,
            display_name,
            role,
            password: hash_password(&password)?,
            disabled: false,
            token_version: 1,
            created_at_ns: now.clone(),
            updated_at_ns: now,
        };
        let served = record.served();
        let mut next = users;
        next.push(record);
        self.persist_users(&mut state, next)?;
        Ok(served)
    }

    pub(crate) fn list(&self) -> Result<Value, DashboardError> {
        let mut state = lock(&self.state);
        self.refresh(&mut state);
        let users = state.users.as_ref().ok_or_else(unreadable)?;
        Ok(Value::Array(users.iter().map(UserRecord::served).collect()))
    }

    /// Change le nom affiché, le rôle, l'état ou le mot de passe d'un
    /// compte ; tout sauf le nom révoque ses sessions.
    pub(crate) fn update(&self, user_id: &str, body: &Value) -> Result<Value, DashboardError> {
        let object = body
            .as_object()
            .ok_or_else(|| invalid("the body must be a JSON object"))?;
        if let Some(key) = object
            .keys()
            .find(|key| !["display_name", "role", "disabled", "password"].contains(&key.as_str()))
        {
            return Err(invalid(format!("unknown field `{key}`")));
        }
        let display_name = text(object, "display_name", MAX_DISPLAY_NAME_CHARS)?;
        let new_role = role(object.get("role"))?;
        let disabled = match object.get("disabled") {
            None | Some(Value::Null) => None,
            Some(Value::Bool(value)) => Some(*value),
            _ => return Err(invalid("`disabled` must be a boolean")),
        };
        let new_password = match object.get("password") {
            None | Some(Value::Null) => None,
            value => Some(hash_password(&password(value)?)?),
        };
        let mut state = lock(&self.state);
        self.refresh(&mut state);
        let mut users = state.users.clone().ok_or_else(unreadable)?;
        let active_administrator = |users: &[UserRecord]| {
            users
                .iter()
                .any(|user| user.role == "administrator" && !user.disabled)
        };
        let had_administrator = active_administrator(&users);
        let index = users
            .iter()
            .position(|user| user.user_id == user_id)
            .ok_or_else(|| error(404, "USER_NOT_FOUND", "no user with this id"))?;
        let mut user = users[index].clone();
        let revoke = new_role.as_ref().is_some_and(|role| *role != user.role)
            || disabled.is_some_and(|value| value != user.disabled)
            || new_password.is_some();
        if let Some(name) = display_name {
            user.display_name = name;
        }
        if let Some(role) = new_role {
            user.role = role;
        }
        if let Some(value) = disabled {
            user.disabled = value;
        }
        if let Some(hash) = new_password {
            user.password = hash;
        }
        if revoke {
            user.token_version += 1;
        }
        user.updated_at_ns = dashboards::now_ns();
        users[index] = user.clone();
        if had_administrator && !active_administrator(&users) {
            return Err(error(
                409,
                "LAST_ADMINISTRATOR",
                "the last active administrator cannot be disabled nor demoted",
            ));
        }
        self.persist_users(&mut state, users)?;
        if revoke {
            state
                .sessions
                .retain(|_, session| session.user_id != user.user_id);
            self.persist_sessions(&state);
        }
        Ok(user.served())
    }

    /// `address` : l'adresse du client, seulement quand le proxy de
    /// confiance la transmet.
    pub(crate) fn login(
        &self,
        body: &Value,
        address: Option<&str>,
    ) -> Result<Value, DashboardError> {
        let object = body.as_object().ok_or_else(invalid_credentials)?;
        let login = object
            .get("login")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default()
            .to_ascii_lowercase();
        let password = object
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let now = SystemTime::now();
        let login_key = format!("login:{}", sha256_hex(login.as_bytes()));
        let address_key =
            address.map(|address| format!("address:{}", sha256_hex(address.as_bytes())));
        {
            let mut state = lock(&self.state);
            let limited = |state: &mut State, key: &str, max: usize| {
                let entries = state.failures.entry(key.to_owned()).or_default();
                entries.retain(|at| {
                    now.duration_since(*at)
                        .map_or(false, |age| age < FAILURE_WINDOW)
                });
                entries.len() >= max
            };
            let by_login = limited(&mut state, &login_key, MAX_LOGIN_FAILURES);
            let by_address = address_key
                .as_deref()
                .is_some_and(|key| limited(&mut state, key, MAX_ADDRESS_FAILURES));
            if by_login || by_address {
                return Err(error(
                    429,
                    "TOO_MANY_ATTEMPTS",
                    "too many failed attempts; retry later",
                ));
            }
            self.refresh(&mut state);
        }
        let user = {
            let state = lock(&self.state);
            state.users.as_ref().and_then(|users| {
                users
                    .iter()
                    .find(|user| user.login.eq_ignore_ascii_case(&login))
                    .cloned()
            })
        };
        // La vérification a lieu même pour un login inconnu.
        let stored = user
            .as_ref()
            .map_or_else(|| dummy_hash().to_owned(), |user| user.password.clone());
        let verified = verify_password(&password, &stored);
        let mut state = lock(&self.state);
        let user = match user {
            Some(user) if verified && !user.disabled => user,
            _ => {
                for key in std::iter::once(login_key).chain(address_key) {
                    state.failures.entry(key).or_default().push_back(now);
                }
                return Err(invalid_credentials());
            }
        };
        state.failures.remove(&login_key);
        let token = hex(&random_bytes::<32>()?);
        let created_s = now_s();
        state.sessions.insert(
            sha256_hex(token.as_bytes()),
            SessionRecord {
                token_sha256: sha256_hex(token.as_bytes()),
                user_id: user.user_id.clone(),
                token_version: user.token_version,
                created_s,
                last_seen_s: created_s,
            },
        );
        // Les sessions expirées sortent à chaque connexion.
        state.sessions.retain(|_, session| {
            created_s.saturating_sub(session.created_s) < SESSION_LIFETIME.as_secs()
                && created_s.saturating_sub(session.last_seen_s) < SESSION_IDLE.as_secs()
        });
        self.persist_sessions(&state);
        Ok(json!({
            "token": token,
            "expires_at_s": created_s + SESSION_LIFETIME.as_secs(),
            "idle_timeout_s": SESSION_IDLE.as_secs(),
            "user": {
                "user_id": user.user_id,
                "login": user.login,
                "display_name": user.display_name,
                "role": user.role,
            },
        }))
    }

    /// L'utilisateur d'un jeton de session valide, `None` sinon.
    pub(crate) fn session_user(&self, token: &str) -> Option<SessionUser> {
        // MUTATION 2.59.3 : aucune session n'est reconnue.
        if !token.is_empty() {
            return None;
        }
        let digest = sha256_hex(token.as_bytes());
        let mut state = lock(&self.state);
        let session = state.sessions.get(&digest)?.clone();
        let now = now_s();
        let expired = now.saturating_sub(session.created_s) >= SESSION_LIFETIME.as_secs()
            || now.saturating_sub(session.last_seen_s) >= SESSION_IDLE.as_secs();
        self.refresh(&mut state);
        let user = state
            .users
            .as_ref()?
            .iter()
            .find(|user| user.user_id == session.user_id)
            .cloned();
        let valid = user
            .as_ref()
            .is_some_and(|user| !user.disabled && user.token_version == session.token_version);
        if expired || !valid {
            state.sessions.remove(&digest);
            return None;
        }
        if let Some(current) = state.sessions.get_mut(&digest) {
            current.last_seen_s = now;
        }
        let user = user?;
        Some(SessionUser {
            user_id: user.user_id,
            login: user.login,
            display_name: user.display_name,
            role: user.role,
        })
    }

    pub(crate) fn logout(&self, token: &str) -> bool {
        let digest = sha256_hex(token.as_bytes());
        let mut state = lock(&self.state);
        let removed = state.sessions.remove(&digest).is_some();
        if removed {
            self.persist_sessions(&state);
        }
        removed
    }

    /// Change le mot de passe de l'utilisateur de la session ; l'ancien est
    /// exigé. Toutes ses sessions tombent.
    pub(crate) fn change_own_password(
        &self,
        user_id: &str,
        body: &Value,
    ) -> Result<Value, DashboardError> {
        let object = body
            .as_object()
            .ok_or_else(|| invalid("the body must be a JSON object"))?;
        let current = object
            .get("current_password")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let stored = {
            let mut state = lock(&self.state);
            self.refresh(&mut state);
            state
                .users
                .as_ref()
                .and_then(|users| users.iter().find(|user| user.user_id == user_id))
                .map(|user| user.password.clone())
                .ok_or_else(invalid_credentials)?
        };
        if !verify_password(&current, &stored) {
            return Err(invalid_credentials());
        }
        let mut change = Map::new();
        change.insert(
            "password".into(),
            object.get("new_password").cloned().unwrap_or(Value::Null),
        );
        if change["password"].is_null() {
            return Err(invalid("`new_password` is required"));
        }
        self.update(user_id, &Value::Object(change))
    }

    pub(crate) fn has_users(&self) -> bool {
        let mut state = lock(&self.state);
        self.refresh(&mut state);
        state.users.as_ref().is_some_and(|users| !users.is_empty())
    }
}

fn text(
    object: &Map<String, Value>,
    key: &str,
    max: usize,
) -> Result<Option<String>, DashboardError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty()
                || trimmed.chars().count() > max
                || trimmed.chars().any(char::is_control)
            {
                return Err(invalid(format!(
                    "`{key}` is empty, too long or not plain text"
                )));
            }
            if dashboards::text_has_identity(trimmed) {
                return Err(invalid(format!("`{key}` looks like a subscriber identity")));
            }
            Ok(Some(if key == "login" {
                trimmed.to_ascii_lowercase()
            } else {
                trimmed.to_owned()
            }))
        }
        _ => Err(invalid(format!("`{key}` must be a string"))),
    }
}

fn role(value: Option<&Value>) -> Result<Option<String>, DashboardError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(role)) if ROLES.contains(&role.as_str()) => Ok(Some(role.clone())),
        _ => Err(invalid("`role` is viewer, operator or administrator")),
    }
}

fn password(value: Option<&Value>) -> Result<String, DashboardError> {
    match value {
        Some(Value::String(password))
            if (MIN_PASSWORD_CHARS..=MAX_PASSWORD_CHARS).contains(&password.chars().count()) =>
        {
            Ok(password.clone())
        }
        _ => Err(invalid(format!(
            "`password` is {MIN_PASSWORD_CHARS} to {MAX_PASSWORD_CHARS} characters"
        ))),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn temporary_store() -> (UserStore, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("oiran-users-{}", dashboards::uuid_v4().unwrap()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("users.json");
        (UserStore::load(path.clone()), path)
    }

    /// 2.59.3 — HMAC-SHA256 (RFC 4231 cas 1 et 2) et PBKDF2-HMAC-SHA256
    /// (vecteurs publiés pour P = "password", S = "salt", c = 1, 2, 4096).
    #[test]
    fn hmac_and_pbkdf2_match_their_reference_vectors_2_59_3() {
        assert_eq!(
            hex(&hmac_sha256(&[0x0b; 20], &[b"Hi There"])),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(&hmac_sha256(
                b"Jefe",
                &[b"what do ya want ", b"for nothing?"]
            )),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        for (iterations, expected) in [
            (
                1,
                "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
            ),
            (
                2,
                "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
            ),
            (
                4096,
                "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
            ),
        ] {
            assert_eq!(
                hex(&pbkdf2_sha256(b"password", b"salt", iterations)),
                expected
            );
        }
        let stored = hash_password("correct horse battery").unwrap();
        assert!(verify_password("correct horse battery", &stored));
        assert!(!verify_password("correct horse batterz", &stored));
        assert!(!stored.contains("correct"));
    }

    /// 2.59.3 — un compte : création, connexion, session, révocation par
    /// changement de rôle, dernier administrateur, limite par login sans
    /// effet sur un autre login, aucun hachage servi.
    #[test]
    fn accounts_sessions_and_limits_2_59_3() {
        let (store, path) = temporary_store();
        let admin = store
            .add(&json!({"login": "Chief", "role": "administrator",
                          "password": "administrator-secret-1"}))
            .unwrap();
        assert_eq!(admin["login"], "chief");
        assert!(admin.get("password").is_none());
        let operator = store
            .add(&json!({"login": "ops", "role": "operator",
                          "password": "operator-secret-12"}))
            .unwrap();
        assert_eq!(
            store
                .add(&json!({"login": "OPS", "role": "viewer", "password": "another-secret-12"}))
                .unwrap_err()
                .code,
            "USER_LOGIN_TAKEN"
        );
        assert_eq!(
            store
                .add(&json!({"login": "short", "role": "viewer", "password": "short"}))
                .unwrap_err()
                .code,
            "USER_FIELD_INVALID"
        );
        let session = store
            .login(
                &json!({"login": "OPS", "password": "operator-secret-12"}),
                None,
            )
            .unwrap();
        let token = session["token"].as_str().unwrap().to_owned();
        assert_eq!(token.len(), 64);
        assert_eq!(store.session_user(&token).unwrap().role, "operator");
        // Le fichier ne porte ni le jeton ni un mot de passe en clair.
        let sessions = std::fs::read_to_string(path.with_file_name("sessions.json")).unwrap();
        assert!(!sessions.contains(&token));
        let users = std::fs::read_to_string(&path).unwrap();
        assert!(!users.contains("operator-secret-12"));
        assert!(!store.list().unwrap().to_string().contains("pbkdf2"));
        // Un changement de rôle révoque la session.
        let id = operator["user_id"].as_str().unwrap();
        store.update(id, &json!({"role": "viewer"})).unwrap();
        assert!(store.session_user(&token).is_none());
        // Le dernier administrateur actif reste.
        let admin_id = admin["user_id"].as_str().unwrap();
        assert_eq!(
            store
                .update(admin_id, &json!({"disabled": true}))
                .unwrap_err()
                .code,
            "LAST_ADMINISTRATOR"
        );
        // 5 échecs d'un login : 429 pour lui, pas pour un autre.
        for _ in 0..MAX_LOGIN_FAILURES {
            assert_eq!(
                store
                    .login(
                        &json!({"login": "ops", "password": "wrong-password-12"}),
                        None
                    )
                    .unwrap_err()
                    .code,
                "INVALID_CREDENTIALS"
            );
        }
        assert_eq!(
            store
                .login(
                    &json!({"login": "ops", "password": "operator-secret-12"}),
                    None
                )
                .unwrap_err()
                .status,
            429
        );
        let admin_session = store
            .login(
                &json!({"login": "chief", "password": "administrator-secret-1"}),
                None,
            )
            .unwrap();
        // Un login inconnu : le même refus.
        let unknown = store
            .login(
                &json!({"login": "nobody", "password": "whatever-12345"}),
                None,
            )
            .unwrap_err();
        assert_eq!((unknown.status, unknown.code), (401, "INVALID_CREDENTIALS"));
        assert!(!unknown.message.contains("nobody"));
        // Déconnexion.
        let admin_token = admin_session["token"].as_str().unwrap();
        assert!(store.logout(admin_token));
        assert!(store.session_user(admin_token).is_none());
        // Un compte créé hors service (même fichier) est vu sans redémarrage.
        let other = UserStore::load(path.clone());
        std::thread::sleep(std::time::Duration::from_millis(20));
        other
            .add(&json!({"login": "late", "role": "viewer", "password": "late-account-123"}))
            .unwrap();
        assert!(store
            .login(
                &json!({"login": "late", "password": "late-account-123"}),
                None
            )
            .is_ok());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// 2.59.3 (CLAUDE1 7465482451) — ce module n'écrit aucun journal : le
    /// login, le mot de passe et le jeton n'y passent jamais.
    #[test]
    fn user_accounts_never_log_2_59_3() {
        let source = include_str!("user_accounts.rs");
        let production = &source[..source.find("#[cfg(test)]\npub(crate) mod tests").unwrap()];
        for forbidden in ["eprintln!", "println!", "tracing::", "dbg!", "log::"] {
            assert!(!production.contains(forbidden), "{forbidden}");
        }
    }
}

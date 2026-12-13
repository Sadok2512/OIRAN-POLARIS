//! 2.10.0 (devmat) — index des filtres Session Explorer.
//!
//! Construit à partir des `CallFlow` déjà en RAM dans `AppState`, l'index
//! expose par session :
//! * `interfaces` — les plans observés (N2/N3/N4/SBI/S1-MME/S11/S1-U)
//! * `messages` — ensemble canonique `(interface, message_name)` observé
//! * `causes` — causes réellement présentes dans les IE décodés
//!   (NGAP/S1AP, 5GMM/EMM, 5GSM/ESM, GTPv2, PFCP, statut HTTP SBI)
//! * `pseudonyms` — pseudonymes d'identité rencontrés comme IE nommés
//!   `*_pseudonym` dans `decoded_ie_tree` (déjà anonymisés côté décodeur)
//! * `has_failure` — vrai si au moins un événement a `semantic_status =
//!   FAILURE`
//! * `first_timestamp_ns` / `last_timestamp_ns` — bornes temporelles de la
//!   session, calculées une seule fois pendant la construction de l'index
//!
//! Mémoire : chaque entrée coûte O(messages uniques + causes uniques +
//! pseudonymes uniques) par session — de l'ordre du kilooctet. Pour
//! 10 000 sessions l'index tient sous les 10 MiB. Pas de nouvelle
//! structure disque ; aucune croissance avec le nombre d'événements
//! bruts (~1,5 M).

use callflow_schema::CallFlow;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Rôle d'identité accepté par le filtre POST. La valeur de surface est
/// pseudonymisée côté serveur avec le même label que le décodeur avant
/// toute comparaison. Aucune valeur brute ne sort de ce module.
#[derive(Clone, Copy, Debug)]
pub enum IdentityKind {
    /// SUPI / IMSI. Label décodeur : `subscriber`
    /// (`event_schema::SUBSCRIBER_PSEUDO_DOMAIN`).
    SupiOrImsi,
    /// IMEI / PEI. Label décodeur : `masked-imeisv` (NGAP).
    ImeiOrPei,
    /// 5G-GUTI / 5G-S-TMSI. Label décodeur : `five-g-s-tmsi` (NGAP).
    GutiOrFiveGsTmsi,
    /// S-TMSI LTE. Label décodeur : `s1ap-s-tmsi`.
    STmsi,
    /// 2.32.0 (cœur #13 7396229645 S7, audit CLAUDE1 7396196243) — MSISDN /
    /// GPSI : SBI (`gpsi-msisdn`, `msisdn-<chiffres>`) et SIP (chiffres,
    /// domaine abonné).
    MsisdnOrGpsi,
}

impl IdentityKind {
    pub fn pseudo_domain(self) -> &'static str {
        match self {
            Self::SupiOrImsi => "subscriber",
            Self::ImeiOrPei => "masked-imeisv",
            Self::GutiOrFiveGsTmsi => "five-g-s-tmsi",
            Self::STmsi => "s1ap-s-tmsi",
            Self::MsisdnOrGpsi => "gpsi-msisdn",
        }
    }

    /// 2.32.0 — les pseudonymes que les DÉCODEURS produisent pour la saisie,
    /// sous leur forme canonique. Plusieurs candidats se combinent en OU. La
    /// saisie n'est jamais rendue ni journalisée ; une forme invalide donne
    /// `IDENTITY_VALUE_INVALID`.
    pub fn candidate_pseudonyms(
        self,
        key: &event_schema::PseudonymKey,
        value: &str,
    ) -> Result<Vec<String>, &'static str> {
        match self {
            Self::SupiOrImsi | Self::STmsi => Ok(vec![event_schema::pseudonym(
                key,
                self.pseudo_domain(),
                value.as_bytes(),
            )]),
            // SBI `pei` : `imei-<15>` ou `imeisv-<16>`, domaine `pei`.
            Self::ImeiOrPei => {
                let digits = identity_digits(value, &["imeisv-", "imei-", "pei-"])?;
                let text = match digits.len() {
                    14 => format!("imei-{digits}{}", luhn_check_digit(&digits)),
                    15 => format!("imei-{digits}"),
                    16 => format!("imeisv-{digits}"),
                    _ => return Err("IDENTITY_VALUE_INVALID"),
                };
                Ok(vec![event_schema::pseudonym(
                    key,
                    decoder_sbi::PEI_PSEUDO_DOMAIN,
                    text.as_bytes(),
                )])
            }
            // SBI `gpsi` : `msisdn-<chiffres>`, domaine `gpsi-msisdn` ; SIP :
            // les chiffres dans le domaine abonné.
            Self::MsisdnOrGpsi => {
                let digits = identity_digits(value, &["msisdn-", "tel:", "+"])?;
                if !(5..=15).contains(&digits.len()) {
                    return Err("IDENTITY_VALUE_INVALID");
                }
                Ok(vec![
                    event_schema::pseudonym(
                        key,
                        decoder_sbi::GPSI_MSISDN_PSEUDO_DOMAIN,
                        format!("msisdn-{digits}").as_bytes(),
                    ),
                    event_schema::pseudonym_subscriber_digits(key, digits.as_bytes()),
                ])
            }
            // NAS : les 5 derniers octets du GUTI ou du S-TMSI, domaine des
            // identités temporaires (`decoder-nas`, `temporary_identity_pseudonym`).
            Self::GutiOrFiveGsTmsi => {
                let hex = value
                    .trim()
                    .trim_start_matches("0x")
                    .trim_start_matches("0X")
                    .chars()
                    .filter(|c| !matches!(c, ' ' | '-' | ':'))
                    .collect::<String>();
                if hex.len() < 10
                    || hex.len() % 2 != 0
                    || !hex.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err("IDENTITY_VALUE_INVALID");
                }
                let bytes = (0..hex.len())
                    .step_by(2)
                    .map(|at| u8::from_str_radix(&hex[at..at + 2], 16))
                    .collect::<Result<Vec<u8>, _>>()
                    .map_err(|_| "IDENTITY_VALUE_INVALID")?;
                Ok(vec![event_schema::pseudonym(
                    key,
                    event_schema::TEMPORARY_IDENTITY_PSEUDO_DOMAIN,
                    &bytes[bytes.len() - 5..],
                )])
            }
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "supi_or_imsi" => Some(Self::SupiOrImsi),
            "imei_or_pei" => Some(Self::ImeiOrPei),
            "guti_or_tmsi" | "guti_or_five_g_s_tmsi" => Some(Self::GutiOrFiveGsTmsi),
            "s_tmsi" => Some(Self::STmsi),
            "msisdn_or_gpsi" => Some(Self::MsisdnOrGpsi),
            _ => None,
        }
    }
}

/// 2.32.0 (S7) — les chiffres d'une saisie d'identité, préfixe connu retiré,
/// espaces, points et tirets ignorés. Tout autre caractère est refusé.
fn identity_digits(value: &str, prefixes: &[&str]) -> Result<String, &'static str> {
    let mut text = value.trim().to_ascii_lowercase();
    for prefix in prefixes {
        if let Some(rest) = text.strip_prefix(prefix) {
            text = rest.to_owned();
            break;
        }
    }
    let digits = text
        .chars()
        .filter(|c| !matches!(c, ' ' | '.' | '-'))
        .collect::<String>();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err("IDENTITY_VALUE_INVALID");
    }
    Ok(digits)
}

/// 2.32.0 — chiffre de contrôle de Luhn d'un IMEI de 14 chiffres.
fn luhn_check_digit(digits: &str) -> char {
    let sum: u32 = digits
        .bytes()
        .rev()
        .enumerate()
        .map(|(position, byte)| {
            let digit = u32::from(byte - b'0');
            if position % 2 == 0 {
                let doubled = digit * 2;
                if doubled > 9 {
                    doubled - 9
                } else {
                    doubled
                }
            } else {
                digit
            }
        })
        .sum();
    char::from(b'0' + ((10 - sum % 10) % 10) as u8)
}

/// Noms d'IE qui portent un pseudonyme d'identité. Grep exhaustif sur
/// decoder-*/src et live-probe/session-engine. Toute autre IE est
/// ignorée par l'index — on ne collecte pas d'identité en clair, même
/// transitoirement.
const PSEUDONYM_IE_NAMES: &[&str] = &[
    // 2.32.0 (S7) — PEI SBI et identité temporaire NAS, cherchables.
    "imei_pseudonym",
    "imeisv_pseudonym",
    "temporary_identity_pseudonym",
    "subscriber_pseudonym",
    "imsi_pseudonym",
    "mei_pseudonym",
    "msisdn_pseudonym",
    "identity_pseudonym",
    "ue_identity_pseudonym",
];

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SessionFilterEntry {
    pub interfaces: Vec<String>,
    pub messages: BTreeSet<(String, String)>, // (interface, message_name)
    pub causes: BTreeSet<(String, String, bool)>, // (domain, value, is_failure)
    pub pseudonyms: BTreeSet<String>,
    /// 2.21.140 — tous les pseudonymes (`psn-` + 32 hexadécimaux) lus
    /// n'importe où dans les IE décodés de la session : valeurs
    /// entières, mais aussi jetons inclus dans une valeur (URI SBI
    /// `…/subscriber-psn-…/…`, `pseudonym=psn-…`, `ue_ip=psn-…`).
    /// C'est exactement ce que trouve la recherche textuelle d'un
    /// pseudonyme dans `decoded_ie_tree` ; `/sessions/filter` y répond
    /// sans relire le call flow. Distinct de `pseudonyms`, qui ne porte
    /// que les IE d'identité et sert au filtre `identity`.
    pub pseudonym_tokens: BTreeSet<String>,
    pub has_failure: bool,
    /// 2.21.52 — intervalle temporel fermé de la session. Les timestamps
    /// invalides sont ignorés ; une session sans timestamp valide ne matche
    /// aucune fenêtre explicite.
    pub first_timestamp_ns: Option<i128>,
    pub last_timestamp_ns: Option<i128>,
    /// 2.10.1 (devmat review) : ancre de pagination canonique.
    /// `anchor_capture_id` = min capture_id string observé sur
    /// les événements de la session (lexicographique stable).
    /// `first_packet_number` = plus petit `packet_number` observé
    /// SUR cet anchor_capture_id. Clé de tri complète :
    /// `(anchor_capture_id, first_packet_number, session_id)`.
    /// Jamais de `ts` dans la clé (règle ANR2).
    pub anchor_capture_id: String,
    pub first_packet_number: u64,
    /// 2.40.0 (cœur #13 7415800993 §B.2, contrat 7416051872) — tentatives de
    /// procédure et libérations de la session, construites une fois par
    /// génération ; lues par `/kpis/series`, jamais recalculées par ligne.
    pub procedures: crate::procedure_kpis::ProcedureLedger,
    /// 2.58.0 (Sadok OIRAN-POLARIS #14 7446364540) — occurrences par minute
    /// des (interface, message) et de leurs attributs de signalisation, pour
    /// les KPI utilisateur (`user_kpis`) : (minute, message, attribut,
    /// valeur, nombre), triées par minute, partagées entre les copies.
    pub user_kpi_dimension_occurrences: std::sync::Arc<[crate::user_kpis::Occurrence]>,
    pub user_kpi_occurrences: std::sync::Arc<[(i64, u32, u32, u32, u32)]>,
}

pub(crate) type SessionKey = (String, String);

/// 2.21.85 (CLAUDE1, ordre #9 7015585561) — `Clone` dérivé pour permettre
/// au `Generation` double-tampon de capturer un snapshot Arc'd atomique
/// de l'index au moment du swap, pendant que la ligne de prewarm continue
/// à muter la copie travail dans `AppState`. Clone = deep copy des entrées
/// (`BTreeMap<SessionKey, SessionFilterEntry>`) ; `SessionFilterEntry: Clone`
/// était déjà posé depuis 2.10.0. Sur 327 sessions prod (ANR2 7014844628),
/// un clone ≈ 0,8 MB, exécuté une fois par cycle de publication réussi.
#[derive(Clone, Default, serde::Serialize, serde::Deserialize)]
struct EventOwners {
    sessions: Vec<SessionKey>,
    by_hash: std::collections::HashMap<u64, u32>,
    additional: std::collections::HashMap<u64, Vec<u32>>,
}

impl EventOwners {
    fn estimated_bytes(&self) -> u64 {
        let sessions = self.sessions.capacity() * std::mem::size_of::<SessionKey>()
            + self.sessions.iter().map(|(dataset, session)| dataset.capacity() + session.capacity()).sum::<usize>();
        let primary = self.by_hash.capacity() * std::mem::size_of::<(u64, u32)>();
        let additional = self.additional.capacity() * std::mem::size_of::<(u64, Vec<u32>)>()
            + self.additional.values().map(|slots| slots.capacity() * std::mem::size_of::<u32>()).sum::<usize>();
        (sessions + primary + additional) as u64
    }

    fn index_flow(&mut self, key: &SessionKey, flow: &CallFlow) {
        let Ok(slot) = u32::try_from(self.sessions.len()) else { return };
        self.sessions.push(key.clone());
        for event in &flow.events {
            let hash = crate::read_time_patch::hash_event_id(&event.event_id);
            match self.by_hash.entry(hash) {
                std::collections::hash_map::Entry::Vacant(entry) => { entry.insert(slot); }
                std::collections::hash_map::Entry::Occupied(entry) if *entry.get() != slot => {
                    let other = self.additional.entry(hash).or_default();
                    if other.last() != Some(&slot) {
                        other.push(slot);
                    }
                }
                _ => {}
            }
        }
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct SessionFilterIndex {
    #[serde(with = "crate::generation_snapshot::as_seq")]
    sessions: BTreeMap<SessionKey, SessionFilterEntry>,
    /// 2.67.5 (lot Paging, cœur OIRAN-POLARIS #14 7621435460, option (d1)) —
    /// registre HORS SESSION : les tentatives qui n'appartiennent à aucune
    /// session (Paging sans réponse), par génération, au plus
    /// `MAX_ORPHAN_ATTEMPTS`. Ajoutées au dénominateur de NR-019 ; jamais
    /// une session.
    #[serde(default)]
    orphan_attempts: Vec<crate::procedure_kpis::ProcedureAttempt>,
    #[serde(default)]
    orphan_attempts_truncated: bool,
    session_game_counts: BTreeMap<String, usize>,
    pagination_anchors: BTreeMap<String, (String, u64)>,
    event_owners: std::sync::Arc<EventOwners>,
    /// 2.42.0 (cœur OIRAN-POLARIS #13 7426477612 §2) — le dernier event UE
    /// publié (`timestamp_ns`, `timestamp` tel que servi), calculé dans la
    /// passe `upsert_flow` : `/health` le lit sans parcourir aucun event.
    last_ue_event: Option<(i128, String)>,
    /// 2.43.0 (cœur #13 7428347174 ; CLAUDE1 7428404156 ; CLAUDE2
    /// 7428414096) — par jour UTC (jours depuis 1970-01-01), les PAQUETS
    /// porteurs d'au moins un event UE, clé `(capture_id, paquet)` : un event
    /// partagé par deux sessions, une session upsertée dans deux jeux, le
    /// parent NGAP et son enfant NAS du même paquet comptent une fois.
    /// Seuls les cardinaux sont servis (`capture_activity_daily`).
    ue_packets_by_day: BTreeMap<i64, BTreeSet<(String, String)>>,
    /// 2.45.0 (cœur #13 7428953841 §3, `retention` de `/kpi/series`) — le
    /// plus ancien et le plus récent `first_timestamp_ns` des sessions
    /// indexées.
    first_bounds: Option<(i128, i128)>,
    /// 2.58.0-r2 (réserve CLAUDE1 #14 7446732520) — lignes d'occurrences
    /// des KPI utilisateur retenues dans cette génération (borne
    /// `user_kpis::MAX_INDEX_ROWS`), et si une session a été écartée.
    user_kpi_rows: usize,
    user_kpi_dimension_rows: usize,
    user_kpi_dimensions_truncated: bool,
    user_kpi_truncated: bool,
}

impl SessionFilterIndex {
    /// 2.66.5 — retraduit les identifiants internés des KPI utilisateur d'un
    /// index relu d'un instantané (`user_kpis::translation`). `false` si un
    /// identifiant sort des tables écrites : l'instantané est alors ignoré.
    pub(crate) fn translate_user_kpi_ids(&mut self, main: &[u32], dimensions: &[u32]) -> bool {
        for entry in self.sessions.values_mut() {
            let Some(rows) =
                crate::user_kpis::translate_rows(&entry.user_kpi_occurrences, main, dimensions, false)
            else {
                return false;
            };
            let Some(dimension_rows) = crate::user_kpis::translate_rows(
                &entry.user_kpi_dimension_occurrences,
                main,
                dimensions,
                true,
            ) else {
                return false;
            };
            entry.user_kpi_occurrences = rows;
            entry.user_kpi_dimension_occurrences = dimension_rows;
        }
        true
    }

    /// 2.21.85 — somme octets lower-bound du contenu de l'index.
    /// Chaque `SessionFilterEntry` contient `interfaces`,
    /// `messages`, `causes`, `pseudonyms`, `anchor_capture_id`
    /// (toutes des `String`/`BTreeSet<String>`), plus les bornes
    /// timestamps et le packet_number. On somme les capacités String
    /// + size_of structural. Exposé en compteur
    /// `generation_bytes_estimate` par le consommateur.
    pub fn estimated_bytes(&self) -> u64 {
        let mut total: u64 = 0;
        for (id, entry) in &self.sessions {
            total = total.saturating_add((id.0.capacity() + id.1.capacity()) as u64);
            total = total.saturating_add(entry.anchor_capture_id.capacity() as u64);
            for iface in &entry.interfaces {
                total = total.saturating_add(iface.capacity() as u64);
            }
            for (iface, msg) in &entry.messages {
                total = total.saturating_add(iface.capacity() as u64);
                total = total.saturating_add(msg.capacity() as u64);
            }
            for (dom, val, _) in &entry.causes {
                total = total.saturating_add(dom.capacity() as u64);
                total = total.saturating_add(val.capacity() as u64);
            }
            for pseudo in &entry.pseudonyms {
                total = total.saturating_add(pseudo.capacity() as u64);
            }
            for token in &entry.pseudonym_tokens {
                total = total.saturating_add(token.capacity() as u64);
            }
            total = total.saturating_add(entry.procedures.estimated_bytes());
            total =
                total.saturating_add((std::mem::size_of_val(&*entry.user_kpi_occurrences) + std::mem::size_of_val(&*entry.user_kpi_dimension_occurrences)) as u64);
            total = total.saturating_add(std::mem::size_of::<SessionFilterEntry>() as u64);
        }
        for id in self.session_game_counts.keys() {
            total = total.saturating_add((id.capacity() + std::mem::size_of::<(String, usize)>()) as u64);
        }
        for (id, (capture, _)) in &self.pagination_anchors {
            total = total.saturating_add(
                (id.capacity() + capture.capacity() + std::mem::size_of::<(String, (String, u64))>())
                    as u64,
            );
        }
        for packets in self.ue_packets_by_day.values() {
            for (capture, packet) in packets {
                let pair = std::mem::size_of::<(String, String)>();
                total = total
                    .saturating_add((capture.capacity() + packet.capacity() + pair) as u64);
            }
        }
        total.saturating_add(self.event_owners.estimated_bytes())
            .saturating_add(std::mem::size_of::<Self>() as u64)
    }

}

// Note : le second bloc `impl SessionFilterIndex` ci-dessous contient
// toujours l'API publique historique (`empty`, `from_flows`, `filter`,
// `overlaps_time_window`, etc.) ; les méthodes ci-dessus s'ajoutent
// sans toucher à ces signatures.

/// 2.67.5 (lot Paging) — borne du registre hors session, par génération.
pub const MAX_ORPHAN_ATTEMPTS: usize = 100_000;

impl SessionFilterIndex {
    /// 2.67.5 (lot Paging, option (d1)) — les Paging sans réponse d'un
    /// dataset (`DiscoveryResult::paging_without_response`) entrent au
    /// registre hors session, une tentative en échec chacun, dans la borne.
    pub fn add_paging_without_response(&mut self, pagings: &[session_engine::PagingWithoutResponse]) {
        for paging in pagings {
            if self.orphan_attempts.len() >= MAX_ORPHAN_ATTEMPTS {
                self.orphan_attempts_truncated = true;
                return;
            }
            self.orphan_attempts
                .push(crate::procedure_kpis::paging_without_response_attempt(paging.timestamp_ns));
        }
    }

    /// 2.67.13 (lot X2-2 EN-DC) — les ajouts de SgNB sans clé S1 d'un dataset
    /// (`DiscoveryResult::sgnb_additions_outside_session`) entrent au registre
    /// hors session, une tentative réglée chacun, dans la même borne.
    pub fn add_sgnb_additions_outside_session(&mut self, additions: &[session_engine::SgnbAdditionOutsideSession]) {
        for addition in additions {
            if self.orphan_attempts.len() >= MAX_ORPHAN_ATTEMPTS {
                self.orphan_attempts_truncated = true;
                return;
            }
            self.orphan_attempts.push(crate::procedure_kpis::sgnb_addition_outside_session_attempt(
                addition.timestamp_ns,
                addition.success,
            ));
        }
    }

    /// 2.67.5 — le registre hors session (lu par `/kpi/series`).
    pub fn orphan_attempts(&self) -> &[crate::procedure_kpis::ProcedureAttempt] {
        &self.orphan_attempts
    }

    pub fn orphan_attempts_truncated(&self) -> bool {
        self.orphan_attempts_truncated
    }

    pub fn empty() -> Self {
        Self {
            orphan_attempts: Vec::new(),
            orphan_attempts_truncated: false,
            sessions: BTreeMap::new(),
            session_game_counts: BTreeMap::new(),
            pagination_anchors: BTreeMap::new(),
            event_owners: Default::default(),
            last_ue_event: None,
            ue_packets_by_day: BTreeMap::new(),
            first_bounds: None,
            user_kpi_rows: 0,
            user_kpi_dimension_rows: 0,
            user_kpi_dimensions_truncated: false,
            user_kpi_truncated: false,
        }
    }

    /// 2.58.0-r2, revu en 2.58.1-r2 — une session au moins n'est comptée
    /// que sur ses lignes les plus récentes dans les KPI utilisateur, faute
    /// de place (`user_kpis::admit`).
    pub fn user_kpi_dimensions_truncated(&self) -> bool {
        self.user_kpi_dimensions_truncated
    }

    pub fn user_kpi_truncated(&self) -> bool {
        self.user_kpi_truncated
    }

    /// 2.45.0 — (plus ancien, plus récent) début de session indexé.
    pub fn first_bounds(&self) -> Option<(i128, i128)> {
        self.first_bounds
    }

    /// 2.43.0 — (jour UTC, paquets distincts porteurs d'un event UE), jours
    /// croissants ; un jour sans event UE est absent.
    pub fn ue_packets_per_day(&self) -> impl Iterator<Item = (i64, usize)> + '_ {
        self.ue_packets_by_day
            .iter()
            .map(|(day, packets)| (*day, packets.len()))
    }

    /// 2.42.0 — le dernier event UE de l'index : (`timestamp_ns`, `timestamp`
    /// servi). Aucune identité.
    pub fn last_ue_event(&self) -> Option<&(i128, String)> {
        self.last_ue_event.as_ref()
    }

    pub fn from_flows<'a>(dataset_id: &str, flows: impl IntoIterator<Item = &'a CallFlow>) -> Self {
        let mut index = Self::empty();
        for flow in flows {
            index.upsert_flow(dataset_id, flow);
        }
        index
    }

    pub fn upsert_flow(&mut self, dataset_id: &str, flow: &CallFlow) {
        // Ancre canonique : min(capture_id) sur TOUS les events de
        // la session. `first_packet_number` = plus petit
        // packet_number OBSERVÉ sur cet anchor_capture_id.
        let anchor_capture_id = flow
            .events
            .iter()
            .map(|event| event.capture_id.as_str())
            .min()
            .unwrap_or("")
            .to_string();
        let first_packet_number = flow
            .events
            .iter()
            .filter(|event| event.capture_id == anchor_capture_id)
            .flat_map(|event| event.packet_references.iter().map(|p| p.packet_number))
            .min()
            .unwrap_or(0);
        let mut timestamp_bounds = flow
            .events
            .iter()
            .filter_map(|event| event.timestamp_ns.parse::<i128>().ok());
        let first_timestamp = timestamp_bounds.next();
        let (first_timestamp_ns, last_timestamp_ns) = match first_timestamp {
            Some(first) => timestamp_bounds.fold((Some(first), Some(first)), |(min, max), ts| {
                (
                    min.map(|value| value.min(ts)),
                    max.map(|value| value.max(ts)),
                )
            }),
            None => (None, None),
        };
        if let Some(first) = first_timestamp_ns {
            self.first_bounds = Some(match self.first_bounds {
                Some((oldest, newest)) => (oldest.min(first), newest.max(first)),
                None => (first, first),
            });
        }
        let mut entry = SessionFilterEntry {
            interfaces: flow.interfaces.clone(),
            messages: BTreeSet::new(),
            causes: BTreeSet::new(),
            pseudonyms: BTreeSet::new(),
            pseudonym_tokens: BTreeSet::new(),
            has_failure: false,
            first_timestamp_ns,
            last_timestamp_ns,
            anchor_capture_id,
            first_packet_number,
            procedures: crate::procedure_kpis::build_ledger(&flow.events)
                .with_technology(&flow.technology),
            user_kpi_occurrences: crate::user_kpis::no_occurrences(),
            user_kpi_dimension_occurrences: crate::user_kpis::no_occurrences(),
        };
        let mut user_kpi_occurrences = BTreeMap::new();
        let mut dimension_occurrences = BTreeMap::new();
        for event in &flow.events {
            if is_ue_event(event) {
                if let Ok(at) = event.timestamp_ns.parse::<i128>() {
                    if self.last_ue_event.as_ref().is_none_or(|(latest, _)| at > *latest) {
                        self.last_ue_event = Some((at, event.timestamp.clone()));
                    }
                    // Clé du paquet porteur : le plus petit `packet_number`
                    // de l'event ; sans référence de paquet, l'event lui-même.
                    let packet = event
                        .packet_references
                        .iter()
                        .map(|reference| reference.packet_number)
                        .min()
                        .map(|number| format!("p{number}"))
                        .unwrap_or_else(|| format!("e{}", event.event_id));
                    self.ue_packets_by_day
                        .entry(at.div_euclid(crate::kpi_series::DAY_NS) as i64)
                        .or_default()
                        .insert((event.capture_id.clone(), packet));
                }
            }
            if event.message_name.is_empty() {
                continue;
            }
            entry
                .messages
                .insert((event.interface.clone(), event.message_name.clone()));
            if event.semantic_status == "FAILURE" {
                entry.has_failure = true;
            }
            // 2.38.8 — sans copie de l'arbre (audit CLAUDE1 7413853596).
            let causes = extract_event_causes(event);
            crate::user_kpis::record_event(&mut user_kpi_occurrences, &mut dimension_occurrences, event, &causes);
            for cause in causes {
                entry.causes.insert(cause);
            }
            collect_pseudonyms(&event.decoded_ie_tree.value(), &mut entry.pseudonyms);
            collect_pseudonym_tokens(&event.decoded_ie_tree.value(), &mut entry.pseudonym_tokens);
        }
        // 2.58.0-r2, revu en 2.58.1-r2 (CLAUDE1 #14 7455022239 §2) — index
        // borné : une session hors borne garde ses lignes les plus récentes
        // (triées par minute) et la génération se dit partielle ; une
        // session remplacée rend ses lignes.
        let key = (dataset_id.to_owned(), flow.session_id.clone());
        let rows = crate::user_kpis::freeze(user_kpi_occurrences);
        let replaced_rows = self
            .sessions
            .get(&key)
            .map_or(0, |previous| previous.user_kpi_occurrences.len());
        let (kept, total) = crate::user_kpis::admit(self.user_kpi_rows, replaced_rows, rows.len());
        self.user_kpi_rows = total;
        if kept < rows.len() {
            self.user_kpi_truncated = true;
            entry.user_kpi_occurrences = std::sync::Arc::from(&rows[rows.len() - kept..]);
        } else {
            entry.user_kpi_occurrences = rows;
        }
        let dimensions = crate::user_kpis::freeze(dimension_occurrences);
        let replaced_dimensions = self.sessions.get(&key)
            .map_or(0, |previous| previous.user_kpi_dimension_occurrences.len());
        let retained = self.user_kpi_dimension_rows.saturating_sub(replaced_dimensions);
        let kept = dimensions.len().min(crate::user_kpis::MAX_SESSION_ROWS)
            .min(crate::user_kpis::MAX_DIMENSION_ROWS.saturating_sub(retained));
        self.user_kpi_dimension_rows = retained + kept;
        self.user_kpi_dimensions_truncated |= kept < dimensions.len();
        entry.user_kpi_dimension_occurrences = if kept < dimensions.len() {
            std::sync::Arc::from(&dimensions[dimensions.len() - kept..])
        } else {
            dimensions
        };
        // Preserve the legacy overwrite order by session ID. All datasets
        // for that ID share the same anchor for POST pagination.
        self.pagination_anchors.insert(
            flow.session_id.clone(),
            (entry.anchor_capture_id.clone(), entry.first_packet_number),
        );
        std::sync::Arc::make_mut(&mut self.event_owners).index_flow(&key, flow);
        if self.sessions.insert(key, entry).is_none() {
            *self.session_game_counts.entry(flow.session_id.clone()).or_default() += 1;
        }
    }

    pub fn event_candidates(&self, id: &str) -> Vec<SessionKey> {
        let hash = crate::read_time_patch::hash_event_id(id);
        let index = &self.event_owners;
        index.by_hash.get(&hash).into_iter()
            .chain(index.additional.get(&hash).into_iter().flatten())
            .map(|slot| index.sessions[*slot as usize].clone())
            .collect()
    }

    pub fn pagination_key<'a>(&'a self, key: &'a SessionKey) -> Option<(&'a str, u64, &'a str, &'a str)> {
        self.sessions.get(key)?;
        let (capture, packet) = self.pagination_anchors.get(&key.1)?;
        Some((capture.as_str(), *packet, key.1.as_str(), key.0.as_str()))
    }

    pub fn entries(&self) -> impl Iterator<Item = &SessionFilterEntry> {
        self.sessions.values()
    }

    pub fn contains_shared_session_id(&self, session_id: &str) -> bool {
        self.session_game_counts.get(session_id).is_some_and(|count| *count > 1)
    }

    /// 2.21.140 — la session porte-t-elle ce pseudonyme, où que ce soit
    /// dans ses IE décodés ? `None` si la session n'est pas indexée :
    /// l'appelant retombe alors sur la lecture du call flow.
    pub fn pseudonym_token_presence(&self, key: &SessionKey, token: &str) -> Option<bool> {
        self.sessions
            .get(key)
            .map(|entry| entry.pseudonym_tokens.contains(token))
    }

    /// 2.21.52 — préfiltre temporel O(1), sans relecture du callflow.
    /// Une session matche lorsque son intervalle fermé `[premier, dernier]`
    /// chevauche la fenêtre demandée.
    pub fn overlaps_time_window(
        &self,
        key: &SessionKey,
        from_ns: Option<i128>,
        to_ns: Option<i128>,
    ) -> bool {
        let Some(entry) = self.sessions.get(key) else {
            return false;
        };
        let (Some(first), Some(last)) = (entry.first_timestamp_ns, entry.last_timestamp_ns) else {
            return false;
        };
        from_ns.map_or(true, |from| last >= from) && to_ns.map_or(true, |to| first <= to)
    }

    /// Filtre les sessions en ET logique. `messages` et `causes`
    /// acceptent un filtre optionnel sur l'interface/domain
    /// (`Some(..)`) ou laissent la recherche ouverte (`None`).
    pub fn matching_keys(
        &self,
        messages: &[(Option<String>, String)],
        causes: &[(Option<String>, String)],
        failures_only: bool,
        pseudonym_match: Option<&str>,
    ) -> Vec<&SessionKey> {
        self.sessions
            .iter()
            .filter(|(_, entry)| {
                if failures_only && !entry.has_failure {
                    return false;
                }
                if !messages.is_empty()
                    && !messages.iter().any(|(iface, name)| {
                        entry.messages.iter().any(|(entry_iface, entry_name)| {
                            message_name_matches(entry_name, name)
                                && iface.as_deref().map_or(true, |i| entry_iface == i)
                        })
                    })
                {
                    return false;
                }
                if !causes.is_empty()
                    && !causes.iter().any(|(domain, value)| {
                        entry.causes.iter().any(|(entry_domain, entry_value, _)| {
                            entry_value == value
                                && domain.as_deref().map_or(true, |d| entry_domain == d)
                        })
                    })
                {
                    return false;
                }
                if let Some(expected) = pseudonym_match {
                    if !entry.pseudonyms.contains(expected) {
                        return false;
                    }
                }
                true
            })
            .map(|(key, _)| key)
            .collect()
    }

    /// 2.64.0 (cœur OIRAN-POLARIS #14 7565844075, contrat 7566091985,
    /// 7566121377) — critère Procédure, lu sur le registre de la génération
    /// (`ProcedureLedger`), jamais sur `procedure_group`. OU entre les
    /// critères ; une session répond si elle a une tentative de la
    /// procédure, avec l'issue demandée (`None` = toutes, `Pending` et
    /// `Excluded` compris).
    pub fn procedures_match(
        &self,
        key: &SessionKey,
        criteria: &[(crate::procedure_kpis::ProcedureKind, Option<crate::procedure_kpis::Outcome>)],
    ) -> bool {
        if criteria.is_empty() {
            return true;
        }
        let Some(entry) = self.sessions.get(key) else {
            return false;
        };
        criteria.iter().any(|(kind, outcome)| {
            entry
                .procedures
                .attempts
                .iter()
                .any(|attempt| attempt.kind == *kind && outcome.is_none_or(|wanted| attempt.outcome == wanted))
        })
    }

    /// 2.64.0 — procédures vues dans l'index, avec leur nombre de sessions
    /// (au moins une tentative), réussies et en échec. Ordre de
    /// `ProcedureKind::ALL` ; une procédure jamais vue n'apparaît pas.
    pub fn available_procedures(&self) -> Vec<Value> {
        use crate::procedure_kpis::{Outcome, ProcedureKind};
        let mut counts = vec![(0usize, 0usize, 0usize); ProcedureKind::ALL.len()];
        for entry in self.sessions.values() {
            for (slot, kind) in ProcedureKind::ALL.iter().enumerate() {
                let mut seen = false;
                let mut success = false;
                let mut failure = false;
                for attempt in entry.procedures.attempts.iter().filter(|attempt| attempt.kind == *kind) {
                    seen = true;
                    success |= attempt.outcome == Outcome::Success;
                    failure |= attempt.outcome == Outcome::Failure;
                }
                counts[slot].0 += usize::from(seen);
                counts[slot].1 += usize::from(success);
                counts[slot].2 += usize::from(failure);
            }
        }
        ProcedureKind::ALL
            .iter()
            .zip(counts)
            .filter(|(_, (sessions, _, _))| *sessions > 0)
            .map(|(kind, (sessions, success, failure))| {
                serde_json::json!({
                    "name": kind.label(),
                    "doc_anchor": kind.doc_anchor(),
                    "session_count": sessions,
                    "success_session_count": success,
                    "failure_session_count": failure,
                })
            })
            .collect()
    }

    /// Agrégat des causes réellement présentes avec compteur de
    /// sessions touchées. Jamais d'identité en clair dans la réponse.
    pub fn available_causes(&self) -> Vec<Value> {
        let mut aggregate: BTreeMap<(String, String, bool), usize> = BTreeMap::new();
        for entry in self.sessions.values() {
            for (domain, value, is_failure) in &entry.causes {
                *aggregate
                    .entry((domain.clone(), value.clone(), *is_failure))
                    .or_insert(0) += 1;
            }
        }
        aggregate
            .into_iter()
            .map(|((domain, value, is_failure), session_count)| {
                serde_json::json!({
                    "domain": domain,
                    "value": value,
                    "is_failure": is_failure,
                    "session_count": session_count,
                })
            })
            .collect()
    }

    /// Nombre total de sessions indexées (pour métrique opérateur).
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }
}

/// Parcours récursif de l'IE tree ; les IE dont le nom est dans
/// `PSEUDONYM_IE_NAMES` contribuent leur valeur string (pseudonyme
/// `psn-...`) au set.
/// Longueur de la partie hexadécimale d'un pseudonyme
/// (`event_schema::pseudonym` : `psn-` + 32 hexadécimaux).
const PSEUDONYM_HEX_LEN: usize = 32;

/// 2.21.140 — `text` est-il exactement un pseudonyme, en minuscules ?
pub fn is_pseudonym_token(text: &str) -> bool {
    text.strip_prefix("psn-").is_some_and(|hex| {
        hex.len() == PSEUDONYM_HEX_LEN
            && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// 2.21.140 — ajoute à `out` chaque pseudonyme présent dans `text`, à
/// n'importe quelle position. La casse est ignorée, comme dans la
/// recherche textuelle ; le jeton est rendu en minuscules.
fn pseudonym_tokens_in(text: &str, out: &mut BTreeSet<String>) {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut at = 0;
    while let Some(found) = lower[at..].find("psn-") {
        let start = at + found;
        let hex_start = start + 4;
        let hex_end = hex_start + PSEUDONYM_HEX_LEN;
        if hex_end <= bytes.len()
            && bytes[hex_start..hex_end]
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        {
            out.insert(lower[start..hex_end].to_owned());
        }
        at = hex_start;
    }
}

/// 2.21.140 — parcourt TOUT l'arbre (clés et valeurs textuelles), comme
/// le fait une recherche dans `decoded_ie_tree.to_string()`.
fn collect_pseudonym_tokens(ies: &Value, out: &mut BTreeSet<String>) {
    match ies {
        Value::String(text) => pseudonym_tokens_in(text, out),
        Value::Array(items) => {
            for item in items {
                collect_pseudonym_tokens(item, out);
            }
        }
        Value::Object(map) => {
            for (key, value) in map {
                pseudonym_tokens_in(key, out);
                collect_pseudonym_tokens(value, out);
            }
        }
        _ => {}
    }
}

fn collect_pseudonyms(ies: &Value, out: &mut BTreeSet<String>) {
    match ies {
        Value::Array(items) => {
            for item in items {
                collect_pseudonyms(item, out);
            }
        }
        Value::Object(map) => {
            let name = map.get("name").and_then(Value::as_str).unwrap_or("");
            if PSEUDONYM_IE_NAMES.contains(&name) {
                if let Some(value) = map.get("value").and_then(Value::as_str) {
                    if !value.is_empty() {
                        out.insert(value.to_owned());
                    }
                }
            }
            if let Some(children) = map.get("children") {
                collect_pseudonyms(children, out);
            }
        }
        _ => {}
    }
}

/// Extrait des IE décodés les causes typées. Les causes sont
/// catégorisées par `domain` selon le protocole porteur :
/// `NGAP` / `S1AP` / `5GMM` / `EMM` / `5GSM` / `ESM` / `GTPV2` / `PFCP` / `SBI`.
/// La valeur est normalisée en `"<value>"` (string brut du décodeur,
/// ex. `"radio_network:12"` ou `"cause=64"`). `is_failure` vrai quand
/// la valeur n'est pas la « non-failure » canonique (`cause=1`,
/// HTTP 2xx pour SBI).
/// 2.38.8 (cœur OIRAN-POLARIS #13 7413790524 §2 ; audit CLAUDE1 7413853596) —
/// les causes d'un event tel qu'il est servi.
///
/// Sans copie d'arbre : l'arbre stocké est lu emprunté, et seule la valeur
/// d'une IE `Cause` d'un event `decoder-s1ap` < 0.3.3 est relue
/// (`ie_tree::served_cause_value`), le seul correctif de relecture qui touche
/// une valeur lue ici (l'AMBR NGAP n'est pas une cause, la cause RRC est
/// exclue). Sortie identique à `extract_causes` sur `served_event_tree`.
/// 2.42.0 (cœur #13 7426477612 §2 ; CLAUDE1 7426477282) — un event UE : un
/// `InitialUEMessage` NGAP ou S1AP, lu par segment et sans tenir compte de la
/// casse (l'event NAS enfant porte le nom composé `initialUEMessage · …`), ou
/// une `PFCP Session Establishment Request`.
pub(crate) fn is_ue_event(event: &callflow_schema::CallFlowEvent) -> bool {
    let protocol = event.protocol.as_str();
    let ran = protocol == "NGAP" || protocol == "S1AP" || protocol.starts_with("NAS-");
    let segments = || event.message_name.split(" · ");
    (ran && segments().any(|part| part.eq_ignore_ascii_case("InitialUEMessage")))
        || (protocol == "PFCP" && segments().any(|part| part == "PFCP Session Establishment Request"))
}

/// 2.41.1 (banc ANR1 OIRAN-POLARIS #13 7416919183 ; CLAUDE1 7416535572 §4) —
/// un nom indexé composé (`decoder_s1ap::combined_message_name`,
/// « procédure · NAS ») répond à chacun de ses segments, comme le comptage des
/// KPI de procédure (`procedure_kpis::has_part`) : la requête `proof` d'un KPI
/// rouvre les sessions comptées. Le nom entier répond toujours.
fn message_name_matches(indexed: &str, requested: &str) -> bool {
    indexed == requested || indexed.split(" · ").any(|part| part == requested)
}

pub(crate) fn extract_event_causes(
    event: &callflow_schema::CallFlowEvent,
) -> Vec<(String, String, bool)> {
    extract_causes_with(
        event.interface.as_str(),
        event.protocol.as_str(),
        &event.decoded_ie_tree.value(),
        event.semantic_status.as_str(),
        Some((event.decoder_name.as_str(), event.decoder_version.as_str())),
    )
}

/// Les valeurs telles quelles : l'oracle et les gardes (2.38.8 — le chemin de
/// production est `extract_event_causes`).
#[cfg(test)]
fn extract_causes(
    interface: &str,
    protocol: &str,
    ies: &Value,
    semantic_status: &str,
) -> Vec<(String, String, bool)> {
    extract_causes_with(interface, protocol, ies, semantic_status, None)
}

/// `reread` : le décodeur de l'event (nom, version), pour relire une valeur
/// publiée avant sa correction ; `None` lit les valeurs telles quelles.
fn extract_causes_with(
    interface: &str,
    protocol: &str,
    ies: &Value,
    semantic_status: &str,
    reread: Option<(&str, &str)>,
) -> Vec<(String, String, bool)> {
    let Some(items) = ies.as_array() else {
        return Vec::new();
    };
    let base_domain = domain_for(interface, protocol);
    let mut out = Vec::new();
    for ie in items {
        let Some(name) = ie.get("name").and_then(Value::as_str) else {
            continue;
        };
        // 2.38.3 (CLAUDE1 OIRAN-POLARIS #13 7408224226) — la cause
        // d'établissement RRC (S1AP, NGAP) dit pourquoi le terminal se
        // connecte : ce n'est pas une cause, ni d'échec.
        // Sans allocation : appelé sur chaque IE de chaque event.
        if name.eq_ignore_ascii_case("RRC-Establishment-Cause")
            || name.eq_ignore_ascii_case("RRCEstablishmentCause")
        {
            continue;
        }
        let value = ie.get("value").and_then(Value::as_str).unwrap_or("");
        // 2.38.8 — relecture de la seule valeur concernée, sans copie d'arbre.
        let served = crate::ie_tree::served_cause_value(reread, name, value);
        let value: &str = served.as_ref();
        // 2.38.5 (CLAUDE1 OIRAN-POLARIS #13 7411612242 ; cœur 7411640083 §1) —
        // nom normalisé : minuscules, espaces et tirets en `_`. L'IE NAS
        // publiée « 5GSM cause » (avec une espace) devient `5gsm_cause`.
        let lower = name.to_ascii_lowercase().replace([' ', '-'], "_");
        let (domain, raw_value) = if lower.contains("5gmm_cause") {
            ("5GMM".to_string(), value.to_string())
        } else if lower.contains("5gsm_cause") {
            ("5GSM".to_string(), value.to_string())
        } else if lower.contains("emm_cause") {
            ("EMM".to_string(), value.to_string())
        } else if lower.contains("esm_cause") {
            ("ESM".to_string(), value.to_string())
        } else if lower.contains("http") && lower.contains("status") {
            ("SBI".to_string(), value.to_string())
        } else if lower.ends_with("cause") || lower == "cause" {
            (base_domain.to_string(), value.to_string())
        } else {
            continue;
        };
        if raw_value.is_empty() {
            continue;
        }
        let is_failure = classify_failure(&domain, &raw_value, semantic_status);
        out.push((domain, raw_value, is_failure));
    }
    out
}

/// 2.38.5 (cœur OIRAN-POLARIS #13 7411640083 §1) — le domaine d'une cause NAS
/// vient du protocole servi, avant l'interface : un event NAS enfant de NGAP
/// arrive sur N2 (ou S1-MME) avec `NAS-5GSM`, `NAS-5GMM`, `NAS-EPS-SM`…, et
/// sa cause n'est jamais une cause NGAP ou S1AP.
fn domain_for(interface: &str, protocol: &str) -> &'static str {
    match protocol {
        "NAS-5GSM" => return "5GSM",
        "NAS-5GMM" | "NAS-5GS-MM" => return "5GMM",
        "NAS-EPS-SM" => return "ESM",
        "NAS-EPS-MM" => return "EMM",
        _ => {}
    }
    match (interface, protocol) {
        (_, "NGAP") | ("N2", _) => "NGAP",
        (_, "S1AP") | ("S1-MME", _) => "S1AP",
        (_, "GTPv2-C") | ("S11", _) => "GTPV2",
        (_, "PFCP") | ("N4", _) => "PFCP",
        (_, "SBI") | ("SBI", _) => "SBI",
        _ => "UNKNOWN",
    }
}

/// 2.38.0 (cœur OIRAN-POLARIS #13 7405300148 ; sources CLAUDE1 7405254930,
/// 7405354254) — l'échec d'une session tel que l'index des filtres le voit :
/// `has_failure` (un event `semantic_status == "FAILURE"`), les causes
/// classées échec (`extract_causes`, domaine et valeur, triées sans doublon),
/// et l'étape : le `procedure_group` du premier event en échec ou porteur
/// d'une cause d'échec.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct SessionFailure {
    pub has_failure: bool,
    pub causes: Vec<(String, String)>,
    pub step: Option<String>,
}

pub(crate) fn session_failure(events: &[callflow_schema::CallFlowEvent]) -> SessionFailure {
    let mut failure = SessionFailure::default();
    let mut causes = BTreeSet::new();
    for event in events {
        if event.message_name.is_empty() {
            continue;
        }
        let failed_event = event.semantic_status == "FAILURE";
        failure.has_failure |= failed_event;
        let mut carries_failure_cause = false;
        // 2.38.8 — sans copie de l'arbre, à chaque ligne servie.
        for (domain, value, is_failure) in extract_event_causes(event) {
            if is_failure {
                carries_failure_cause = true;
                causes.insert((domain, value));
            }
        }
        if failure.step.is_none()
            && (failed_event || carries_failure_cause)
            && !event.procedure_group.is_empty()
            && event.procedure_group != "Background / Lifecycle"
        {
            failure.step = Some(event.procedure_group.clone());
        }
    }
    failure.causes = causes.into_iter().collect();
    failure
}

/// 2.60.0 (cœur OIRAN-POLARIS #14 7555745590 §A) — la DERNIÈRE cause vue
/// dans la session, échec ou fin normale : (domaine, valeur, échec ?). Même
/// extraction que `session_failure` (`extract_event_causes`).
pub(crate) fn session_last_cause(
    events: &[callflow_schema::CallFlowEvent],
) -> Option<(String, String, bool)> {
    events
        .iter()
        .filter(|event| !event.message_name.is_empty())
        .flat_map(extract_event_causes)
        .last()
}

/// 2.38.4 (cœur OIRAN-POLARIS #13 7409601595 §2) — causes de fin normale,
/// qui ne sont jamais des échecs : (alternative du CHOICE Cause, index de
/// l'énumération).
///
/// NGAP, TS 38.413 §9.3.1.2 `Cause` ::= CHOICE { radioNetwork (0), transport
/// (1), nas (2), protocol (3), misc (4), choice-Extensions } :
const NGAP_NORMAL_END_CAUSES: &[(u8, u8)] = &[
    // CauseRadioNetwork : user-inactivity (index 20).
    (0, 20),
    // CauseNas : normal-release (0).
    (2, 0),
    // CauseNas : deregister (2).
    (2, 2),
    // CauseMisc : om-intervention (3).
    (4, 3),
];

/// S1AP, TS 36.413 §9.2.1.3 `Cause` ::= CHOICE { radioNetwork (0), transport
/// (1), nas (2), protocol (3), misc (4), ... } :
const S1AP_NORMAL_END_CAUSES: &[(u8, u8)] = &[
    // CauseNas : normal-release (0).
    (2, 0),
    // CauseNas : detach (2).
    (2, 2),
    // CauseRadioNetwork : user-inactivity (index 20).
    (0, 20),
];

/// 5GSM (TS 24.501 §9.11.4.2) et ESM (TS 24.301 §9.9.4.4) : cause #36
/// « regular deactivation ». Il n'existe pas de 5GMM #36.
const SM_REGULAR_DEACTIVATION: &str = "36";

fn is_normal_end_cause(domain: &str, value: &str) -> bool {
    match domain {
        "NGAP" => ngap_cause(value).is_some_and(|cause| NGAP_NORMAL_END_CAUSES.contains(&cause)),
        "S1AP" => s1ap_cause(value).is_some_and(|cause| S1AP_NORMAL_END_CAUSES.contains(&cause)),
        "5GSM" | "ESM" => value.trim() == SM_REGULAR_DEACTIVATION,
        _ => false,
    }
}

/// Valeur d'un champ `clé=valeur` d'une cause publiée.
fn cause_field<'a>(value: &'a str, key: &str) -> Option<&'a str> {
    value
        .split(',')
        .find_map(|part| part.split_once('=').filter(|(name, _)| name.trim() == key))
        .map(|(_, field)| field.trim())
}

/// Les octets de `cause_aper=0x…`.
fn cause_octets(value: &str) -> Option<Vec<u8>> {
    let hex = cause_field(value, "cause_aper")?.strip_prefix("0x")?;
    if hex.len() % 2 != 0 {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(hex.get(index..index + 2)?, 16).ok())
        .collect()
}

/// NGAP : `cause_category=…,cause_value=n` (radio_network, nas, décodés par
/// `decoder-ngap`), sinon les octets APER : 3 bits d'alternative (pas de bit
/// d'extension sur le CHOICE), puis le bit d'extension de l'énumération et son
/// index (6 bits radioNetwork, 2 bits nas, 3 bits misc). Une valeur
/// d'extension n'est jamais « normale ».
fn ngap_cause(value: &str) -> Option<(u8, u8)> {
    if let (Some(category), Some(index)) = (
        cause_field(value, "cause_category"),
        cause_field(value, "cause_value").and_then(|index| index.parse::<u8>().ok()),
    ) {
        let choice = match category {
            "radio_network" => 0,
            "transport" => 1,
            "nas" => 2,
            "protocol" => 3,
            "misc" => 4,
            _ => return None,
        };
        return Some((choice, index));
    }
    let octets = cause_octets(value)?;
    let first = *octets.first()?;
    let choice = first >> 5;
    if first & 0x10 != 0 {
        return None;
    }
    let index = match choice {
        0 => ((first & 0x0f) << 2) | (octets.get(1)? >> 6),
        2 => (first >> 2) & 0x03,
        4 => (first >> 1) & 0x07,
        _ => return None,
    };
    Some((choice, index))
}

/// S1AP : les octets de `cause_aper` (TS 36.413, APER) : bit d'extension du
/// CHOICE, 3 bits d'alternative, bit d'extension de l'énumération, puis son
/// index (6 bits radioNetwork, 2 bits nas).
fn s1ap_cause(value: &str) -> Option<(u8, u8)> {
    let octets = cause_octets(value)?;
    let first = *octets.first()?;
    if first & 0x80 != 0 || first & 0x08 != 0 {
        return None;
    }
    let choice = (first >> 4) & 0x07;
    let index = match choice {
        0 => ((first & 0x07) << 3) | (octets.get(1)? >> 5),
        2 => (first >> 1) & 0x03,
        _ => return None,
    };
    Some((choice, index))
}

/// 2.44.0 (`release_class::classify`) — (alternative du CHOICE `Cause`,
/// index de l'énumération) d'une cause NGAP ou S1AP publiée :
/// `cause_category=…,cause_value=n`, sinon les octets APER (NGAP : radioNetwork,
/// nas, misc ; S1AP : radioNetwork, nas).
pub(crate) fn ran_cause(domain: &str, value: &str) -> Option<(u8, u8)> {
    match domain {
        "NGAP" => ngap_cause(value),
        "S1AP" => s1ap_cause_fields(value).or_else(|| s1ap_cause(value)),
        _ => None,
    }
}

/// S1AP publiée par champs (`cause_category=…,cause_value=n`), même
/// numérotation de CHOICE que NGAP.
fn s1ap_cause_fields(value: &str) -> Option<(u8, u8)> {
    let index = cause_field(value, "cause_value")?.parse::<u8>().ok()?;
    let choice = match cause_field(value, "cause_category")? {
        "radio_network" => 0,
        "transport" => 1,
        "nas" => 2,
        "protocol" => 3,
        "misc" => 4,
        _ => return None,
    };
    Some((choice, index))
}

fn classify_failure(domain: &str, value: &str, semantic_status: &str) -> bool {
    // 2.38.4 — une cause de fin normale n'est jamais une cause d'échec.
    if is_normal_end_cause(domain, value) {
        return false;
    }
    if semantic_status == "FAILURE" {
        return true;
    }
    match domain {
        "SBI" => value.parse::<u16>().map_or(false, |code| code >= 400),
        _ => {
            if let Some(stripped) = value.strip_prefix("cause=") {
                stripped != "1" && stripped != "0"
            } else {
                !matches!(value, "1" | "0" | "normal_release" | "cause=1" | "cause=0")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    fn fixture_key(session_id: &str) -> SessionKey {
        ("fixture".into(), session_id.into())
    }

    fn filter<'a>(
        index: &'a SessionFilterIndex,
        messages: &[(Option<String>, String)],
        causes: &[(Option<String>, String)],
        failures_only: bool,
        pseudonym_match: Option<&str>,
    ) -> Vec<&'a str> {
        index.matching_keys(messages, causes, failures_only, pseudonym_match)
            .into_iter().map(|key| key.1.as_str()).collect()
    }

    use super::*;
    use callflow_schema::{CallFlow, CallFlowEvent, EventAccounting, Participant};
    use session_engine::{Association, PacketRef};

    fn event(
        id: &str,
        interface: &str,
        protocol: &str,
        name: &str,
        ies: Value,
        semantic_status: &str,
    ) -> CallFlowEvent {
        event_at(
            id,
            interface,
            protocol,
            name,
            ies,
            semantic_status,
            "cap-a",
            1,
        )
    }

    fn event_at(
        id: &str,
        interface: &str,
        protocol: &str,
        name: &str,
        ies: Value,
        semantic_status: &str,
        capture_id: &str,
        packet_number: u64,
    ) -> CallFlowEvent {
        CallFlowEvent {
            event_id: id.into(),
            stable_event_key: String::new(),
            timestamp: "2026-11-10T00:00:00.000000000Z".into(),
            timestamp_ns: "0".into(),
            interface: interface.into(),
            protocol: protocol.into(),
            message_name: name.into(),
            source_participant: "gNB".into(),
            destination_participant: "AMF".into(),
            direction: "RAN_TO_CORE".into(),
            decoded_ie_tree: (ies).into(),
            decoding_status: "DECODED".into(),
            semantic_status: semantic_status.into(),
            association: Association::Session,
            procedure_group: "test".into(),
            packet_references: vec![PacketRef {
                rotation_index: None,
                original_segment_name: None,
                sctp_association: None,
                source_file: "x".into(),
                packet_number,
                byte_offset: 0,
                interface_id: 0,
                captured_length: 64,
                original_length: 64,
            }],
            capture_id: capture_id.into(),
            decoder_name: "test".into(),
            decoder_version: "test".into(),
            raw_payload_reference: "sha256:x".into(),
            errors: vec![],
            probe_id: None,
            probe_type: None,
            physical_link: None,
            timestamp_source: None,
        }
    }

    fn flow(session_id: &str, events: Vec<CallFlowEvent>, interfaces: Vec<&str>) -> CallFlow {
        CallFlow {
            callflow_id: format!("cf-{session_id}"),
            session_id: session_id.into(),
            technology: "5G SA".into(),
            start_timestamp: "2026-11-10T00:00:00.000000000Z".into(),
            end_timestamp: "2026-11-10T00:00:00.000000000Z".into(),
            participants: vec![Participant {
                id: "gNB".into(),
                role: "gNB".into(),
                addresses: vec!["10.0.0.1".into()],
            }],
            interfaces: interfaces.into_iter().map(str::to_owned).collect(),
            procedures: vec![],
            events,
            correlation_edges: vec![],
            correlation_status: Default::default(),
            decoder_versions: Default::default(),
            schema_version: "1.5.0".into(),
            capture_references: vec![],
            accounting: EventAccounting {
                source_events: 0,
                session_events: 0,
                background_events: 0,
                unmatched_events: 0,
                duplicate_events: 0,
                extra_events: 0,
            },
            unresolved_fields: 0,
        }
    }

    /// 2.58.1-r2 (réserve CLAUDE1 OIRAN-POLARIS #14 7446824395, FAIL
    /// 7455022239 §2) — une session plus longue que la borne garde ses
    /// lignes de KPI utilisateur les plus récentes, et l'index se dit
    /// partiel. Jusqu'en 2.58.1, elle était exclue entièrement.
    #[test]
    fn a_long_session_keeps_its_latest_user_kpi_rows_2_58_1_r2() {
        let rows = crate::user_kpis::MAX_SESSION_ROWS + 10;
        let events = (0..rows)
            .map(|minute| {
                let mut event = event(
                    &format!("e{minute}"),
                    "N2",
                    "NGAP",
                    "HeartbeatRequest-2.58.1-r2",
                    serde_json::json!([]),
                    "EXACT",
                );
                event.timestamp_ns = (minute as i128 * 60_000_000_000).to_string();
                event
            })
            .collect();
        let flows = [flow("long-2.58.1-r2", events, vec!["N2"])];
        let index = SessionFilterIndex::from_flows("ds", &flows);
        let entry = index.entries().next().unwrap();
        assert_eq!(
            entry.user_kpi_occurrences.len(),
            crate::user_kpis::MAX_SESSION_ROWS
        );
        assert_eq!(entry.user_kpi_occurrences[0].0, 10, "the latest minutes");
        assert!(index.user_kpi_truncated());
    }

    /// 2.58.2 (Sadok OIRAN-POLARIS #14 7461401173 §2) — une cause choisie
    /// dans l'énumération mais jamais observée est un filtre valide qui rend
    /// 0 session, jamais une erreur.
    #[test]
    fn an_unobserved_enumerated_cause_matches_no_session_2_58_2() {
        let mut seen = event(
            "e-cause",
            "N2",
            "NGAP",
            "UEContextReleaseRequest",
            serde_json::json!([{"name": "Cause",
                                "value": "cause_category=radio_network,cause_value=0"}]),
            "EXACT",
        );
        seen.timestamp_ns = "60000000000".into();
        let flows = [flow("s-cause", vec![seen], vec!["N2"])];
        let index = SessionFilterIndex::from_flows("ds", &flows);
        let observed = (
            Some("NGAP".to_owned()),
            "cause_category=radio_network,cause_value=0".to_owned(),
        );
        let unobserved = (
            Some("NGAP".to_owned()),
            "cause_category=radio_network,cause_value=20".to_owned(),
        );
        assert_eq!(index.matching_keys(&[], &[observed], false, None).len(), 1);
        assert!(index
            .matching_keys(&[], &[unobserved], false, None)
            .is_empty());
    }

    #[test]
    fn message_filter_matches_by_name_and_optional_interface() {
        let flows = vec![flow(
            "s1",
            vec![event(
                "e1",
                "N2",
                "NGAP",
                "PDUSessionResourceSetupRequest",
                serde_json::json!([]),
                "NORMAL",
            )],
            vec!["N2"],
        )];
        let index = SessionFilterIndex::from_flows("fixture", &flows);
        let matches = filter(&index,
            &[(Some("N2".into()), "PDUSessionResourceSetupRequest".into())],
            &[],
            false,
            None,
        );
        assert_eq!(matches, vec!["s1"]);
        assert!(filter(&index, &[(None, "AbsentMessage".into())], &[], false, None)
            .is_empty());
    }

    /// 2.41.1 (banc ANR1 7416919183) — la requête `proof` d'un KPI
    /// Registration (`Registration Request`) rouvre la session dont seul le nom
    /// composé est indexé ; un segment partiel ne répond pas.
    #[test]
    fn message_filter_matches_a_segment_of_a_composed_name_2_41_1() {
        let flows = vec![flow(
            "composed",
            vec![event(
                "e1",
                "N2",
                "NAS-5GMM",
                "initialUEMessage · Registration Request",
                serde_json::json!([]),
                "NORMAL",
            )],
            vec!["N2"],
        )];
        let index = SessionFilterIndex::from_flows("fixture", &flows);
        for name in ["Registration Request", "initialUEMessage · Registration Request"] {
            assert_eq!(
                filter(&index, &[(None, name.into())], &[], false, None),
                vec!["composed"],
                "{name}"
            );
        }
        for name in ["Registration", "initialUEMessage · Registration"] {
            assert!(filter(&index, &[(None, name.into())], &[], false, None).is_empty(), "{name}");
        }
    }

    /// 2.42.0 (cœur #13 7426477612 §2 ; CLAUDE1 7426477282) — le dernier event
    /// UE de l'index : NGAP et S1AP `InitialUEMessage`, nom composé de l'event
    /// NAS enfant (`initialUEMessage · …`), PFCP Establishment ; un event plus
    /// récent d'un autre type ne compte pas ; aucun event UE donne `None`.
    #[test]
    fn last_ue_event_reads_every_ue_kind_and_ignores_the_rest_2_42_0() {
        let at = |mut event: CallFlowEvent, ns: i128| {
            event.timestamp_ns = ns.to_string();
            event.timestamp = format!("t-{ns}");
            event
        };
        let ngap = || event("n", "N2", "NGAP", "InitialUEMessage", serde_json::json!([]), "NORMAL");
        let nas = || {
            event(
                "c",
                "N2",
                "NAS-5GMM",
                "initialUEMessage · Registration Request",
                serde_json::json!([]),
                "NORMAL",
            )
        };
        let s1ap = || event("s", "S1-MME", "S1AP", "InitialUEMessage", serde_json::json!([]), "NORMAL");
        let pfcp = || {
            event(
                "p",
                "N4",
                "PFCP",
                "PFCP Session Establishment Request",
                serde_json::json!([]),
                "NORMAL",
            )
        };
        let other = || event("o", "N2", "NGAP", "UplinkNASTransport", serde_json::json!([]), "NORMAL");
        let latest = |events: Vec<CallFlowEvent>| {
            SessionFilterIndex::from_flows("fixture", &[flow("s1", events, vec!["N2"])])
                .last_ue_event()
                .cloned()
        };
        for (kind, ue) in [("ngap", ngap()), ("nas", nas()), ("s1ap", s1ap()), ("pfcp", pfcp())] {
            assert_eq!(
                latest(vec![at(ue, 40), at(other(), 90)]),
                Some((40, "t-40".to_owned())),
                "{kind}"
            );
        }
        assert_eq!(
            latest(vec![at(ngap(), 10), at(pfcp(), 20), at(nas(), 30), at(s1ap(), 40)]),
            Some((40, "t-40".to_owned())),
            "le plus récent des quatre"
        );
        assert_eq!(latest(vec![at(other(), 90)]), None, "aucun event UE");
    }

    /// 2.43.0 (cœur #13 7428347174 ; CLAUDE1 7428404156 ; CLAUDE2
    /// 7428414096) — par jour UTC, les PAQUETS distincts porteurs d'un event
    /// UE : le parent NGAP et son enfant NAS du même paquet comptent 1 ; le
    /// même paquet dans une seconde session compte 1 ; la même session
    /// upsertée dans un second jeu compte 1 ; une PFCP Establishment Response
    /// et un event non UE ne comptent pas ; un jour sans event UE est absent ;
    /// le même numéro de paquet d'une autre capture compte à part.
    #[test]
    fn ue_packets_per_day_count_distinct_packets_2_43_0() {
        let day = crate::kpi_series::DAY_NS;
        let d0 = 20_790 * day; // 2026-12-03
        let at = |mut event: CallFlowEvent, ns: i128| {
            event.timestamp_ns = ns.to_string();
            event
        };
        let empty = || serde_json::json!([]);
        let ngap = |capture: &str, packet: u64| {
            event_at(
                "n",
                "N2",
                "NGAP",
                "InitialUEMessage",
                empty(),
                "NORMAL",
                capture,
                packet,
            )
        };
        let nas = |capture: &str, packet: u64| {
            event_at(
                "c",
                "N2",
                "NAS-5GMM",
                "initialUEMessage · Registration Request",
                empty(),
                "NORMAL",
                capture,
                packet,
            )
        };
        let pfcp = |name: &str, packet: u64| {
            event_at("p", "N4", "PFCP", name, empty(), "NORMAL", "cap-a", packet)
        };
        let other = |packet: u64| {
            event_at(
                "o",
                "N2",
                "NGAP",
                "UplinkNASTransport",
                empty(),
                "NORMAL",
                "cap-a",
                packet,
            )
        };
        let attach = || {
            vec![
                at(ngap("cap-a", 10), d0 + 5),
                at(nas("cap-a", 10), d0 + 5),
                at(other(11), d0 + 6),
            ]
        };
        let mut index = SessionFilterIndex::empty();
        index.upsert_flow("ds1", &flow("s1", attach(), vec!["N2"]));
        index.upsert_flow(
            "ds1",
            &flow("s2", vec![at(ngap("cap-a", 10), d0 + 5)], vec!["N2"]),
        );
        index.upsert_flow("ds2", &flow("s1", attach(), vec!["N2"]));
        index.upsert_flow(
            "ds1",
            &flow(
                "s3",
                vec![at(pfcp("PFCP Session Establishment Request", 20), d0 + 7)],
                vec!["N4"],
            ),
        );
        index.upsert_flow(
            "ds1",
            &flow(
                "s4",
                vec![
                    at(
                        pfcp("PFCP Session Establishment Response", 21),
                        d0 + day + 1,
                    ),
                    at(other(22), d0 + day + 2),
                ],
                vec!["N4"],
            ),
        );
        index.upsert_flow(
            "ds1",
            &flow(
                "s5",
                vec![
                    at(ngap("cap-b", 10), d0 + 2 * day),
                    at(nas("cap-b", 10), d0 + 2 * day),
                    at(ngap("cap-b", 12), d0 + 2 * day + 9),
                ],
                vec!["N2"],
            ),
        );
        assert_eq!(
            index.ue_packets_per_day().collect::<Vec<_>>(),
            vec![(20_790, 2), (20_792, 2)]
        );
        assert_eq!(SessionFilterIndex::empty().ue_packets_per_day().count(), 0);
    }
    #[test]
    fn cause_filter_is_scoped_to_domain_when_provided() {
        let flows = vec![flow(
            "s1",
            vec![event(
                "e1",
                "N2",
                "NGAP",
                "PDUSessionResourceSetupFailure",
                serde_json::json!([{"name":"Cause","value":"cause=64"}]),
                "FAILURE",
            )],
            vec!["N2"],
        )];
        let index = SessionFilterIndex::from_flows("fixture", &flows);
        let matches = filter(&index, &[], &[(Some("NGAP".into()), "cause=64".into())], true, None);
        assert_eq!(matches, vec!["s1"]);
        assert!(filter(&index,
                &[],
                &[(Some("PFCP".into()), "cause=64".into())],
                false,
                None,
            )
            .is_empty());
    }

    #[test]
    fn failures_only_filters_out_normal_sessions() {
        let flows = vec![
            flow(
                "normal",
                vec![event(
                    "e1",
                    "N2",
                    "NGAP",
                    "Setup",
                    serde_json::json!([]),
                    "NORMAL",
                )],
                vec!["N2"],
            ),
            flow(
                "failed",
                vec![event(
                    "e2",
                    "N2",
                    "NGAP",
                    "Reject",
                    serde_json::json!([{"name":"Cause","value":"cause=42"}]),
                    "FAILURE",
                )],
                vec!["N2"],
            ),
        ];
        let index = SessionFilterIndex::from_flows("fixture", &flows);
        let matches = filter(&index, &[], &[], true, None);
        assert_eq!(matches, vec!["failed"]);
    }

    #[test]
    fn pseudonym_match_is_exact_string_from_ie_name() {
        let flows = vec![flow(
            "s1",
            vec![event(
                "e1",
                "N2",
                "NGAP",
                "Setup",
                serde_json::json!([{"name":"subscriber_pseudonym","value":"psn-cafe-123"}]),
                "NORMAL",
            )],
            vec!["N2"],
        )];
        let index = SessionFilterIndex::from_flows("fixture", &flows);
        assert_eq!(
            filter(&index, &[], &[], false, Some("psn-cafe-123")),
            vec!["s1"]
        );
        assert!(filter(&index, &[], &[], false, Some("psn-unknown"))
            .is_empty());
    }

    #[test]
    fn available_causes_counts_unique_causes_per_session() {
        let flows = vec![
            flow(
                "s1",
                vec![event(
                    "e1",
                    "N2",
                    "NGAP",
                    "Reject",
                    serde_json::json!([{"name":"Cause","value":"cause=64"}]),
                    "FAILURE",
                )],
                vec!["N2"],
            ),
            flow(
                "s2",
                vec![event(
                    "e2",
                    "N2",
                    "NGAP",
                    "Reject",
                    serde_json::json!([{"name":"Cause","value":"cause=64"}]),
                    "FAILURE",
                )],
                vec!["N2"],
            ),
        ];
        let index = SessionFilterIndex::from_flows("fixture", &flows);
        let causes = index.available_causes();
        assert_eq!(causes.len(), 1);
        assert_eq!(causes[0]["domain"], "NGAP");
        assert_eq!(causes[0]["value"], "cause=64");
        assert_eq!(causes[0]["session_count"], 2);
        assert_eq!(causes[0]["is_failure"], true);
    }

    #[test]
    fn pagination_key_is_capture_then_packet_then_session_never_ts() {
        // 2.10.1 (review devmat) : vérifie que la clé canonique
        // est `(anchor_capture_id, first_packet_number, session_id)`
        // et JAMAIS un timestamp. Les `timestamp` des events
        // sont identiques dans ce test (volontairement) ; seule
        // la combinaison capture+packet+session_id doit trier.
        let flows = vec![
            flow(
                "zeta",
                vec![
                    event_at(
                        "ez1",
                        "N2",
                        "NGAP",
                        "A",
                        serde_json::json!([]),
                        "NORMAL",
                        "cap-a",
                        42,
                    ),
                    event_at(
                        "ez2",
                        "N2",
                        "NGAP",
                        "B",
                        serde_json::json!([]),
                        "NORMAL",
                        "cap-a",
                        7,
                    ),
                ],
                vec!["N2"],
            ),
            flow(
                "alpha",
                vec![event_at(
                    "ea1",
                    "N2",
                    "NGAP",
                    "A",
                    serde_json::json!([]),
                    "NORMAL",
                    "cap-a",
                    100,
                )],
                vec!["N2"],
            ),
            flow(
                "mid",
                vec![event_at(
                    "em1",
                    "N2",
                    "NGAP",
                    "A",
                    serde_json::json!([]),
                    "NORMAL",
                    "cap-b",
                    1,
                )],
                vec!["N2"],
            ),
        ];
        let index = SessionFilterIndex::from_flows("fixture", &flows);
        // zeta : (cap-a, 7, zeta)
        // alpha : (cap-a, 100, alpha)
        // mid : (cap-b, 1, mid)
        // Ordre attendu : zeta, alpha, mid.
        assert_eq!({
            let mut keys = index.matching_keys(&[], &[], false, None);
            keys.sort_by_key(|key| index.pagination_key(key));
            keys.iter().map(|key| key.1.as_str()).collect::<Vec<_>>()
        }, vec!["zeta", "alpha", "mid"]);
        // Clé publique cohérente.
        assert_eq!(index.pagination_key(&fixture_key("zeta")), Some(("cap-a", 7u64, "zeta", "fixture")));
        assert_eq!(
            index.pagination_key(&fixture_key("alpha")),
            Some(("cap-a", 100u64, "alpha", "fixture"))
        );
        assert_eq!(index.pagination_key(&fixture_key("mid")), Some(("cap-b", 1u64, "mid", "fixture")));
    }

    #[test]
    fn pagination_preserves_the_production_anchor_for_shared_sessions() {
        let make_flow = |id, capture, packet| {
            flow(
                id,
                vec![event_at(
                    id, "N2", "NGAP", "A", serde_json::json!([]), "NORMAL", capture, packet,
                )],
                vec!["N2"],
            )
        };
        let mut index = SessionFilterIndex::empty();
        // The production index overwrites by session ID as it loads datasets.
        // Its row for the shared ID uses the later anchor, even if served from A.
        index.upsert_flow("dataset-a", &make_flow("shared", "cap-a", 1));
        index.upsert_flow("dataset-a", &make_flow("before", "cap-b", 8));
        index.upsert_flow("dataset-b", &make_flow("shared", "cap-b", 9));
        index.upsert_flow("dataset-b", &make_flow("after", "cap-b", 10));
        let mut keys = index.matching_keys(&[], &[], false, None);
        keys.sort_by_key(|key| index.pagination_key(key));
        let ordered: Vec<_> = keys.iter().map(|(dataset, session)| {
            (dataset.as_str(), session.as_str())
        }).collect();
        let production = [("dataset-a", "before"), ("dataset-a", "shared"), ("dataset-b", "after")];
        let common: Vec<_> = ordered.iter().copied().filter(|pair| production.contains(pair)).collect();
        assert_eq!(common, production, "existing POST pairs must keep the witness order");
        assert_eq!(ordered, [production[0], production[1], ("dataset-b", "shared"), production[2]]);
    }

    #[test]
    fn time_window_uses_indexed_session_bounds_without_events_reload() {
        let mut first = event(
            "e-first",
            "N2",
            "NGAP",
            "InitialUEMessage",
            serde_json::json!([]),
            "NORMAL",
        );
        first.timestamp_ns = "100".into();
        let mut last = event(
            "e-last",
            "N2",
            "NGAP",
            "UEContextRelease",
            serde_json::json!([]),
            "NORMAL",
        );
        last.timestamp_ns = "200".into();
        let index =
            SessionFilterIndex::from_flows("fixture", &[flow("bounded", vec![first, last], vec!["N2"])]);

        assert!(index.overlaps_time_window(&fixture_key("bounded"), Some(100), Some(200)));
        assert!(index.overlaps_time_window(&fixture_key("bounded"), Some(150), Some(150)));
        assert!(!index.overlaps_time_window(&fixture_key("bounded"), Some(201), None));
        assert!(!index.overlaps_time_window(&fixture_key("bounded"), None, Some(99)));
        assert!(!index.overlaps_time_window(&fixture_key("missing"), None, None));
    }

    #[test]
    fn combined_filters_use_and() {
        let flows = vec![
            flow(
                "pass",
                vec![event(
                    "e1",
                    "N2",
                    "NGAP",
                    "PDUSessionResourceSetupFailure",
                    serde_json::json!([
                        {"name":"Cause","value":"cause=64"},
                        {"name":"subscriber_pseudonym","value":"psn-abc"}
                    ]),
                    "FAILURE",
                )],
                vec!["N2"],
            ),
            flow(
                "missing-cause",
                vec![event(
                    "e2",
                    "N2",
                    "NGAP",
                    "PDUSessionResourceSetupRequest",
                    serde_json::json!([{"name":"subscriber_pseudonym","value":"psn-abc"}]),
                    "NORMAL",
                )],
                vec!["N2"],
            ),
        ];
        let index = SessionFilterIndex::from_flows("fixture", &flows);
        let matches = filter(&index,
            &[(Some("N2".into()), "PDUSessionResourceSetupFailure".into())],
            &[(Some("NGAP".into()), "cause=64".into())],
            true,
            Some("psn-abc"),
        );
        assert_eq!(matches, vec!["pass"]);
    }
    /// 2.21.140 — les pseudonymes sont trouvés où qu'ils soient dans
    /// l'arbre : valeur entière, jeton dans une URI, clé, casse.
    #[test]
    fn pseudonym_tokens_are_collected_anywhere_in_the_tree_2_21_140() {
        let a = format!("psn-{}", "a".repeat(32));
        let b = format!("psn-{}", "b".repeat(32));
        let c = format!("psn-{}", "c".repeat(32));
        let d = format!("psn-{}", "d".repeat(32));
        let tree = serde_json::json!([
            {"name": "subscriber_pseudonym", "value": a},
            {"name": "Request URI (sanitized)", "value": format!("/nudm/v1/subscriber-{b}/x")},
            {"name": "NAS-PDU", "value": format!("nas_protected=false,pseudonym={}", c.to_ascii_uppercase())},
            {"name": "x", "children": [{d.clone(): 1}]},
            {"name": "short", "value": "psn-1234"},
            {"name": "not-hex", "value": format!("psn-{}", "z".repeat(32))},
            {"name": "twice", "value": format!("psn-psn-{}", "e".repeat(32))},
        ]);
        let mut tokens = BTreeSet::new();
        collect_pseudonym_tokens(&tree, &mut tokens);
        let e = format!("psn-{}", "e".repeat(32));
        assert_eq!(tokens, BTreeSet::from([a.clone(), b, c, d, e]));
        // Le filtre `identity` garde sa propre liste, plus étroite.
        let mut identities = BTreeSet::new();
        collect_pseudonyms(&tree, &mut identities);
        assert_eq!(identities, BTreeSet::from([a.clone()]));
        assert!(is_pseudonym_token(&a));
        assert!(!is_pseudonym_token("psn-1234"));
        assert!(!is_pseudonym_token(&a.to_ascii_uppercase()));
        assert!(!is_pseudonym_token(&format!("{a}0")));
    }

    /// 2.32.0 (cœur OIRAN-POLARIS #13 7396229645 S7, audit CLAUDE1 7396196243) —
    /// IMEI / PEI et MSISDN / GPSI : la saisie prend la forme que le décodeur
    /// SBI pseudonymise (domaines exportés par `decoder-sbi`), plus le domaine
    /// abonné du SIP pour le MSISDN.
    #[test]
    fn identity_search_uses_the_decoders_canonical_forms_2_32_0() {
        let key = event_schema::PseudonymKey::from_bytes([9; 32]);
        assert!(matches!(
            IdentityKind::parse("msisdn_or_gpsi"),
            Some(IdentityKind::MsisdnOrGpsi)
        ));
        let pei = |text: &str| {
            event_schema::pseudonym(&key, decoder_sbi::PEI_PSEUDO_DOMAIN, text.as_bytes())
        };
        let imei = IdentityKind::ImeiOrPei;
        let full = vec![pei("imei-490154203237518")];
        assert_eq!(
            imei.candidate_pseudonyms(&key, "490154203237518"),
            Ok(full.clone())
        );
        // 14 chiffres : le chiffre de contrôle (Luhn) est calculé.
        assert_eq!(
            imei.candidate_pseudonyms(&key, "49015420323751"),
            Ok(full.clone())
        );
        assert_eq!(
            imei.candidate_pseudonyms(&key, "4901542032375180"),
            Ok(vec![pei("imeisv-4901542032375180")])
        );
        assert_eq!(
            imei.candidate_pseudonyms(&key, "12345"),
            Err("IDENTITY_VALUE_INVALID")
        );
        let msisdn = IdentityKind::MsisdnOrGpsi;
        assert_eq!(
            msisdn.candidate_pseudonyms(&key, "+33600000001"),
            Ok(vec![
                event_schema::pseudonym(
                    &key,
                    decoder_sbi::GPSI_MSISDN_PSEUDO_DOMAIN,
                    b"msisdn-33600000001"
                ),
                event_schema::pseudonym_subscriber_digits(&key, b"33600000001"),
            ])
        );
        // Un IMEI cherché comme MSISDN ne donne jamais le pseudonyme de l'IMEI.
        assert!(!msisdn
            .candidate_pseudonyms(&key, "490154203237518")
            .unwrap()
            .contains(&full[0]));
    }

    /// 2.32.0 — TMSI / GUTI : les 5 derniers octets, dans le domaine des
    /// identités temporaires, exactement ce que publie `decoder_nas::decode`.
    #[test]
    fn tmsi_search_matches_the_nas_temporary_identity_2_32_0() {
        let key = event_schema::PseudonymKey::from_bytes([9; 32]);
        // Registration Request (0x41), 5GS mobile identity = 5G-GUTI (type 2).
        let payload = [
            0x7e, 0x00, 0x41, 0x01, 0x00, 0x0b, 0xf2, 0x00, 0xf1, 0x10, 0xca, 0xfe, 0x00, 0x12,
            0x34, 0x56, 0x78,
        ];
        let decoded = decoder_nas::decode(&payload, &key)
            .information_elements
            .iter()
            .find(|ie| ie.name == "temporary_identity_pseudonym")
            .and_then(|ie| ie.value.clone())
            .expect("identité temporaire publiée par decoder-nas");
        for typed in ["f200f110cafe0012345678", "0xFE0012345678", "fe00 1234 5678"] {
            assert_eq!(
                IdentityKind::GutiOrFiveGsTmsi.candidate_pseudonyms(&key, typed),
                Ok(vec![decoded.clone()]),
                "{typed}"
            );
        }
        assert_eq!(
            IdentityKind::GutiOrFiveGsTmsi.candidate_pseudonyms(&key, "zz"),
            Err("IDENTITY_VALUE_INVALID")
        );
    }

    /// 2.32.0 — l'index retient aussi les pseudonymes d'IMEI (SBI) et
    /// d'identité temporaire (NAS) : sans eux, aucune recherche ne trouve.
    #[test]
    fn the_index_keeps_imei_and_temporary_identity_pseudonyms_2_32_0() {
        let tree = serde_json::json!([
            {"name": "imei_pseudonym", "value": "psn-a"},
            {"name": "imeisv_pseudonym", "value": "psn-b"},
            {"name": "temporary_identity_pseudonym", "value": "psn-c"}
        ]);
        let mut out = BTreeSet::new();
        collect_pseudonyms(&tree, &mut out);
        assert_eq!(
            out,
            BTreeSet::from(["psn-a".to_owned(), "psn-b".to_owned(), "psn-c".to_owned()])
        );
    }

    /// 2.38.3 (CLAUDE1 OIRAN-POLARIS #13 7408224226) — `RRC-Establishment-Cause`
    /// (S1AP) et `RRCEstablishmentCause` (NGAP) disent pourquoi le terminal se
    /// connecte, pas une cause d'échec : jamais dans les causes, ni dans
    /// `failure_causes`. La catégorie S1AP d'un event `decoder-s1ap` < 0.3.3
    /// est celle de l'octet brut.
    #[test]
    fn rrc_establishment_cause_is_not_a_cause_and_legacy_s1ap_category_is_recomputed_2_38_3() {
        let ies = serde_json::json!([
            {"name": "RRC-Establishment-Cause", "value": "rrc_establishment_cause=3"},
            {"name": "RRCEstablishmentCause", "value": "rrc_establishment_cause=3"},
            {"name": "Cause", "value": "cause_category=transport,cause_aper=0x1004"}
        ]);
        let causes = super::extract_causes("S1-MME", "S1AP", &ies, "NORMAL");
        assert_eq!(causes.len(), 1, "{causes:?}");
        assert_eq!(causes[0].1, "cause_category=transport,cause_aper=0x1004");

        let mut event = event(
            "e1",
            "S1-MME",
            "S1AP",
            "UEContextReleaseRequest",
            serde_json::json!([
                {"id": 134, "name": "RRC-Establishment-Cause", "value": "rrc_establishment_cause=6"},
                {"id": 2, "name": "Cause", "value": "cause_category=radio_network,cause_aper=0x1004"}
            ]),
            "NORMAL",
        );
        event.decoder_name = "decoder-s1ap".into();
        event.decoder_version = "0.3.2".into();
        let failure = super::session_failure(std::slice::from_ref(&event));
        assert_eq!(
            failure.causes,
            vec![(
                "S1AP".to_owned(),
                "cause_category=transport,cause_aper=0x1004".to_owned()
            )]
        );
        // CLAUDE1 7408393536 — une session sans échec, dont l'InitialUEMessage
        // porte la cause d'établissement RRC, n'a ni cause d'échec ni étape.
        for (interface, protocol, name) in [
            ("S1-MME", "S1AP", "RRC-Establishment-Cause"),
            ("N2", "NGAP", "RRCEstablishmentCause"),
        ] {
            let initial = super::tests::event(
                "initial",
                interface,
                protocol,
                "InitialUEMessage",
                serde_json::json!([{"name": name, "value": "rrc_establishment_cause=3"}]),
                "NORMAL",
            );
            let clean = super::session_failure(std::slice::from_ref(&initial));
            assert!(!clean.has_failure, "{protocol}");
            assert!(clean.causes.is_empty(), "{protocol}: {:?}", clean.causes);
            assert_eq!(clean.step, None, "{protocol}");
        }
        event.decoder_version = "0.3.3".into();
        event.decoded_ie_tree = (serde_json::json!([{"id": 2, "name": "Cause", "value": "cause_category=transport,cause_aper=0x1004"}])).into();
        assert_eq!(
            super::session_failure(std::slice::from_ref(&event))
                .causes
                .len(),
            1
        );
    }

    /// 2.38.4 (cœur OIRAN-POLARIS #13 7409601595 §2) — une cause de fin
    /// normale n'est jamais une cause d'échec : NGAP (TS 38.413), S1AP
    /// (TS 36.413, octets APER de `cause_aper`), 5GSM et ESM #36. Les causes
    /// voisines restent des échecs.
    #[test]
    fn normal_end_causes_are_not_failures_2_38_4() {
        for (domain, value) in [
            ("NGAP", "cause_category=radio_network,cause_value=20"),
            ("NGAP", "cause_category=nas,cause_value=0"),
            ("NGAP", "cause_category=nas,cause_value=2"),
            ("NGAP", "cause_aper=0x86"),
            ("S1AP", "cause_category=nas,cause_aper=0x20"),
            ("S1AP", "cause_category=nas,cause_aper=0x24"),
            ("S1AP", "cause_category=radio_network,cause_aper=0x0280"),
            ("5GSM", "36"),
            ("ESM", "36"),
        ] {
            assert!(
                !super::classify_failure(domain, value, "NORMAL"),
                "{domain} {value}"
            );
        }
        for (domain, value) in [
            ("NGAP", "cause_category=radio_network,cause_value=21"),
            ("NGAP", "cause_category=nas,cause_value=1"),
            ("NGAP", "cause_aper=0x80"),
            ("NGAP", "cause_aper=0x96"),
            ("S1AP", "cause_category=nas,cause_aper=0x22"),
            ("S1AP", "cause_category=radio_network,cause_aper=0x02a0"),
            ("S1AP", "cause_category=extension,cause_aper=0xa0"),
            ("5GSM", "26"),
            ("5GMM", "36"),
            ("ESM", "26"),
        ] {
            assert!(
                super::classify_failure(domain, value, "NORMAL"),
                "{domain} {value}"
            );
        }
        let release = event(
            "release",
            "N2",
            "NGAP",
            "UEContextReleaseRequest",
            serde_json::json!([{"name": "Cause", "value": "cause_category=radio_network,cause_value=20"}]),
            "NORMAL",
        );
        let deactivation = event(
            "deactivation",
            "N1",
            "NAS-5GS",
            "PDU session release command",
            serde_json::json!([{"name": "5gsm_cause", "value": "36"}]),
            "NORMAL",
        );
        let clean = super::session_failure(&[release, deactivation]);
        assert!(!clean.has_failure);
        assert!(clean.causes.is_empty(), "{:?}", clean.causes);
        assert_eq!(clean.step, None);
    }

    /// 2.38.4 (cœur #13 7409601595 §2) — non-régression, verte dès la preuve :
    /// un appel SIP terminé normalement (CANCEL puis 487, BYE puis 200) n'est
    /// pas un échec ; le SIP n'a pas d'IE « cause ».
    #[test]
    fn a_normally_ended_sip_call_is_not_a_failure_2_38_4() {
        let events: Vec<CallFlowEvent> = [
            "INVITE",
            "CANCEL",
            "487 Request Terminated",
            "BYE",
            "200 OK",
        ]
        .into_iter()
        .map(|name| {
            event(
                name,
                "IMS",
                "SIP",
                name,
                serde_json::json!([{"name": "CSeq", "value": "1 INVITE"}]),
                "NORMAL",
            )
        })
        .collect();
        let failure = super::session_failure(&events);
        assert!(!failure.has_failure);
        assert!(failure.causes.is_empty());
        assert_eq!(failure.step, None);
    }

    /// 2.38.5 (CLAUDE1 OIRAN-POLARIS #13 7411612242 ; cœur 7411640083 §1) —
    /// la forme réelle du lab : un event NAS enfant de NGAP arrive avec
    /// `interface: "N2"` et `protocol: "NAS-5GSM"`, et porte l'IE « 5GSM cause »
    /// (avec une espace) et l'identifiant `5gsm_cause`. Sa cause est du domaine
    /// 5GSM, jamais NGAP : #36 n'est pas un échec, #26 en est un.
    #[test]
    fn nas_causes_on_n2_take_their_nas_domain_2_38_5() {
        let release = |cause: &str| {
            event(
                "release",
                "N2",
                "NAS-5GSM",
                "PDU session release command",
                serde_json::json!([
                    {"name": "5GSM cause", "value": cause},
                    {"name": "5gsm_cause", "value": cause}
                ]),
                "NORMAL",
            )
        };
        let normal = super::session_failure(&[release("36")]);
        assert!(normal.causes.is_empty(), "{:?}", normal.causes);
        assert_eq!(normal.step, None);
        let failed = super::session_failure(&[release("26")]);
        assert_eq!(failed.causes, vec![("5GSM".to_owned(), "26".to_owned())]);
        // Le domaine vient du protocole servi, même sans nom explicite.
        for (protocol, name, domain) in [
            ("NAS-5GSM", "5GSM cause", "5GSM"),
            ("NAS-5GMM", "5GMM cause", "5GMM"),
            ("NAS-EPS-SM", "ESM cause", "ESM"),
            ("NAS-EPS-MM", "EMM cause", "EMM"),
            ("NAS-5GSM", "Back-off cause", "5GSM"),
        ] {
            let causes = super::extract_causes(
                "N2",
                protocol,
                &serde_json::json!([{"name": name, "value": "26"}]),
                "NORMAL",
            );
            assert_eq!(causes.len(), 1, "{protocol} {name}");
            assert_eq!(causes[0].0, domain, "{protocol} {name}");
        }
    }

    /// 2.38.6 (ANR1 OIRAN-POLARIS #13 7412785340, CLAUDE1 7412797425 (b)) — la
    /// normalisation du nom, seule : une IE « 5GSM cause » (avec une espace)
    /// portée par un event dont le protocole n'est PAS NAS (ici NGAP sur N2).
    /// Le domaine ne peut venir que du nom normalisé (`5gsm_cause`) ; sans la
    /// normalisation, il retombe sur `domain_for("N2", "NGAP")` = NGAP.
    #[test]
    fn a_spaced_nas_cause_name_is_normalised_whatever_the_protocol_2_38_6() {
        for (name, domain) in [
            ("5GSM cause", "5GSM"),
            ("5GMM cause", "5GMM"),
            ("5GSM-cause", "5GSM"),
            ("ESM cause", "ESM"),
            ("EMM cause", "EMM"),
        ] {
            let causes = super::extract_causes(
                "N2",
                "NGAP",
                &serde_json::json!([{"name": name, "value": "26"}]),
                "NORMAL",
            );
            assert_eq!(causes.len(), 1, "{name}");
            assert_eq!(causes[0].0, domain, "{name}");
            assert_eq!(causes[0].1, "26", "{name}");
        }
    }

    /// 2.38.8 (cœur #13 7413790524 §2 ; audit CLAUDE1 7413853596) — oracle
    /// d'équivalence : pour des events de décodeurs antérieurs à leurs
    /// correctifs (NGAP 0.6.0 avec AMBR et Cause ; S1AP 0.3.2 avec Cause
    /// transport, cause RRC et RelativeMMECapacity) et un event récent, les
    /// causes de l'event servi sont exactement celles de l'ancien chemin
    /// (`extract_causes` sur l'arbre relu en entier par `served_event_tree`).
    #[test]
    fn served_causes_match_the_full_tree_reread_2_38_8() {
        let mut ngap = event(
            "ngap",
            "N2",
            "NGAP",
            "UEContextReleaseRequest",
            serde_json::json!([
                {"id": 110, "name": "UEAggregateMaximumBitRate", "length": 6, "value": "ue_ambr_dl=1,ue_ambr_ul=2"},
                {"id": 15, "name": "Cause", "value": "cause_category=radio_network,cause_value=21"}
            ]),
            "NORMAL",
        );
        ngap.decoder_name = "decoder-ngap".into();
        ngap.decoder_version = "0.6.0".into();
        let mut s1ap = event(
            "s1ap",
            "S1-MME",
            "S1AP",
            "UEContextReleaseRequest",
            serde_json::json!([
                {"id": 2, "name": "Cause", "value": "cause_category=radio_network,cause_aper=0x1004"},
                {"id": 134, "name": "RRC-Establishment-Cause", "value": "rrc_establishment_cause=6"},
                {"id": 87, "name": "RelativeMMECapacity", "value": "relative_mme_capacity=7"}
            ]),
            "NORMAL",
        );
        s1ap.decoder_name = "decoder-s1ap".into();
        s1ap.decoder_version = "0.3.2".into();
        let mut recent = s1ap.clone();
        recent.decoder_version = "0.3.3".into();
        recent.decoded_ie_tree = (serde_json::json!([
            {"id": 2, "name": "Cause", "value": "cause_category=nas,cause_aper=0x22"}
        ])).into();
        for item in [&ngap, &s1ap, &recent] {
            let oracle = super::extract_causes(
                item.interface.as_str(),
                item.protocol.as_str(),
                &crate::ie_tree::served_event_tree(item),
                item.semantic_status.as_str(),
            );
            assert_eq!(super::extract_event_causes(item), oracle, "{}", item.event_id);
        }
        // La catégorie S1AP est bien recalculée sur le chemin servi.
        assert_eq!(
            super::extract_event_causes(&s1ap),
            vec![(
                "S1AP".to_owned(),
                "cause_category=transport,cause_aper=0x1004".to_owned(),
                true
            )]
        );
    }

    /// 2.38.8 (audit CLAUDE1 7413853596 §2) — un event d'un décodeur ancien
    /// dont l'arbre ne porte aucune IE à relire n'est pas copié : l'arbre servi
    /// est emprunté. Un arbre qui porte une IE visée est relu (copie).
    #[test]
    fn served_tree_is_borrowed_when_no_ie_needs_a_reread_2_38_8() {
        let mut plain = event(
            "plain",
            "N2",
            "NGAP",
            "InitialUEMessage",
            serde_json::json!([{"id": 85, "name": "RAN-UE-NGAP-ID", "value": "ran_ue_ngap_id=1"}]),
            "NORMAL",
        );
        plain.decoder_name = "decoder-ngap".into();
        plain.decoder_version = "0.6.0".into();
        // 2.67.54 (option A) — l'arbre compact est relu à chaque lecture : la
        // garde porte désormais sur le contenu (inchangé sans IE à relire,
        // corrigé sinon), plus sur l'absence de copie.
        let rereads = |event: &callflow_schema::CallFlowEvent| {
            crate::ie_tree::needs_legacy_patch(&event.decoder_name, &event.decoder_version)
                && crate::ie_tree::tree_has_reread_target(&event.decoder_name, &event.decoded_ie_tree.value())
        };
        assert!(!rereads(&plain));
        assert_eq!(*crate::ie_tree::served_event_tree(&plain), plain.decoded_ie_tree.value());
        let mut s1ap = plain.clone();
        s1ap.decoder_name = "decoder-s1ap".into();
        s1ap.decoder_version = "0.3.2".into();
        s1ap.decoded_ie_tree = (serde_json::json!([{"id": 8, "name": "ENB-UE-S1AP-ID", "value": "enb_ue_s1ap_id=1"}])).into();
        assert!(!rereads(&s1ap));
        assert_eq!(*crate::ie_tree::served_event_tree(&s1ap), s1ap.decoded_ie_tree.value());
        let mut ambr = plain.clone();
        ambr.decoded_ie_tree = (serde_json::json!([{"id": 110, "name": "UEAggregateMaximumBitRate", "length": 6, "value": "ue_ambr_dl=1,ue_ambr_ul=2"}])).into();
        assert!(rereads(&ambr), "legacy AMBR re-read");
        let mut cause = s1ap.clone();
        cause.decoded_ie_tree = (serde_json::json!([{"id": 2, "name": "Cause", "value": "cause_category=radio_network,cause_aper=0x1004"}])).into();
        assert!(rereads(&cause), "legacy S1AP cause re-read");
        assert_ne!(*crate::ie_tree::served_event_tree(&cause), cause.decoded_ie_tree.value(), "legacy S1AP cause patched");
    }

    /// 2.39.0 (cœur OIRAN-POLARIS #13 7414599129 §2) — la ligne de session sert
    /// le trafic N6 par catégorie (`traffic`), `traffic_main` et `app_main`,
    /// depuis ses seuls events de flux ; catégories seulement, aucun nom de
    /// domaine ; une session sans flux n'a aucune de ces clés.
    #[test]
    fn session_rows_serve_n6_traffic_categories_2_39_0() {
        let flow = |id: &str, category: &str, app: Option<&str>, ul: u64, dl: u64| {
            let mut ies = vec![
                serde_json::json!({"name": "traffic_category", "value": category}),
                serde_json::json!({"name": "ul_bytes", "value": ul.to_string()}),
                serde_json::json!({"name": "dl_bytes", "value": dl.to_string()}),
            ];
            if let Some(app) = app {
                ies.push(serde_json::json!({"name": "app_category", "value": app}));
            }
            event(id, "N6", "N6-FLOW", "Traffic flow", serde_json::Value::Array(ies), "NORMAL")
        };
        let events = vec![
            event("ngap", "N2", "NGAP", "InitialUEMessage", serde_json::json!([]), "NORMAL"),
            flow("f1", "Web (TLS)", Some("Video"), 1_000, 90_000),
            flow("f2", "Web (TLS)", Some("Social"), 500, 2_000),
            flow("f3", "DNS", Some("Video"), 80, 120),
            flow("f4", "Web (QUIC)", None, 300, 4_000),
        ];
        let mut summary = serde_json::json!({});
        crate::add_session_xdr(&mut summary, &events);
        assert_eq!(summary["traffic_main"], "Web (TLS)");
        assert_eq!(summary["app_main"], "Video");
        assert_eq!(
            summary["traffic"],
            serde_json::json!([
                {"category": "Web (TLS)", "ul_bytes": 1_500, "dl_bytes": 92_000, "flows": 2},
                {"category": "Web (QUIC)", "ul_bytes": 300, "dl_bytes": 4_000, "flows": 1},
                {"category": "DNS", "ul_bytes": 80, "dl_bytes": 120, "flows": 1}
            ])
        );
        let served = summary.to_string();
        assert!(!served.contains(".com") && !served.contains("youtube"), "{served}");
        let mut quiet = serde_json::json!({});
        crate::add_session_xdr(&mut quiet, &events[..1]);
        for key in ["traffic", "traffic_main", "app_main"] {
            assert!(quiet.get(key).is_none(), "{key}: {quiet}");
        }
    }
}

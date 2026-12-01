//! X2b-1 (chantier X, ordre #10 7317860467) — époques UTC de la voie N3 en
//! ligne : placement des paquets, clôture, identité. Aucune entrée-sortie,
//! aucune horloge lue ici : l'appelant donne `now_ns`.
//!
//! * Une époque est `[début, début + durée)`, alignée sur l'horloge UTC et
//!   indépendante de la publication.
//! * Elle se clôt sur l'horodatage des paquets (un paquet à `fin + grâce` ou
//!   après), ou à l'horloge si la SOURCE s'est dite inactive sans
//!   interruption pendant la grâce (`source_idle`) : un worker bloqué, qui ne
//!   lit pas sa source, ne clôt rien.
//! * Une époque close n'est jamais rouverte : un paquet qui y tombe est
//!   compté en retard et n'est pas agrégé. Ce sort ne dépend que des paquets
//!   déjà placés, pas du moment où `close_due` est appelé ; seule une clôture
//!   à l'horloge dépend de l'horloge.
//! * Un paquet horodaté plus loin que la grâce devant l'horloge est compté à
//!   part et refusé : il clorait à tort toutes les époques ouvertes.

use std::collections::BTreeMap;

const NANOS: i128 = 1_000_000_000;
const DAY_SECONDS: u64 = 86_400;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EpochConfig {
    length_seconds: u64,
    grace_seconds: u64,
}

impl Default for EpochConfig {
    fn default() -> Self {
        Self {
            length_seconds: 60,
            grace_seconds: 5,
        }
    }
}

impl EpochConfig {
    /// La durée divise le jour (alignement UTC) ; la grâce est plus courte.
    pub fn new(length_seconds: u64, grace_seconds: u64) -> Result<Self, &'static str> {
        if length_seconds == 0
            || DAY_SECONDS % length_seconds != 0
            || grace_seconds >= length_seconds
        {
            return Err("N3_EPOCH_CONFIG");
        }
        Ok(Self {
            length_seconds,
            grace_seconds,
        })
    }
}

/// Sort d'un paquet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Placement {
    /// Début de son époque ouverte, en secondes UTC.
    Open(u64),
    Late,
    Future,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EpochCounters {
    pub placed: u64,
    /// Époque déjà close : compté, jamais agrégé (entre dans M2 et X7).
    pub late: u64,
    /// Au-delà de l'horloge plus la grâce, ou antérieur à 1970.
    pub future: u64,
}

/// Époques ouvertes et leur contenu `T`.
pub struct EpochWindows<T> {
    config: EpochConfig,
    open: BTreeMap<u64, T>,
    /// Toute époque qui commence avant est close.
    closed_before: u64,
    newest_packet_ns: Option<i128>,
    /// Première et dernière observation d'une source inactive, sans paquet
    /// placé entre les deux.
    idle: Option<(i128, i128)>,
    counters: EpochCounters,
}

impl<T> EpochWindows<T> {
    pub fn new(config: EpochConfig) -> Self {
        Self {
            config,
            open: BTreeMap::new(),
            closed_before: 0,
            newest_packet_ns: None,
            idle: None,
            counters: EpochCounters::default(),
        }
    }

    pub fn counters(&self) -> EpochCounters {
        self.counters
    }

    /// Place un paquet ; `create` ouvre son époque au besoin. Le contenu se
    /// lit ensuite par `get_mut`.
    pub fn place(
        &mut self,
        timestamp_ns: i128,
        now_ns: i128,
        create: impl FnOnce(u64) -> T,
    ) -> Placement {
        let grace_ns = i128::from(self.config.grace_seconds) * NANOS;
        if timestamp_ns < 0 || timestamp_ns > now_ns.saturating_add(grace_ns) {
            self.counters.future += 1;
            return Placement::Future;
        }
        let Ok(seconds) = u64::try_from(timestamp_ns / NANOS) else {
            self.counters.future += 1;
            return Placement::Future;
        };
        let start = seconds - seconds % self.config.length_seconds;
        let overdue_ns = i128::from(start + self.config.length_seconds) * NANOS + grace_ns;
        if start < self.closed_before
            || self
                .newest_packet_ns
                .is_some_and(|newest| overdue_ns <= newest)
        {
            self.counters.late += 1;
            return Placement::Late;
        }
        self.newest_packet_ns = Some(
            self.newest_packet_ns
                .map_or(timestamp_ns, |newest| newest.max(timestamp_ns)),
        );
        // Seul un paquet placé interrompt l'inactivité : un flot de paquets
        // refusés ne retient pas les époques ouvertes.
        self.idle = None;
        self.open.entry(start).or_insert_with(|| create(start));
        self.counters.placed += 1;
        Placement::Open(start)
    }

    pub fn get_mut(&mut self, start: u64) -> Option<&mut T> {
        self.open.get_mut(&start)
    }

    /// La source vient de se dire inactive (`PollOutcome::Idle`) : tout ce
    /// qu'elle tenait a été lu.
    pub fn source_idle(&mut self, now_ns: i128) {
        self.idle = Some(match self.idle {
            Some((since, last)) => (since, last.max(now_ns)),
            None => (now_ns, now_ns),
        });
    }

    /// Clôt et rend, dans l'ordre, les époques échues.
    pub fn close_due(&mut self) -> Vec<(u64, T)> {
        let grace_ns = i128::from(self.config.grace_seconds) * NANOS;
        let mut watermark = self.newest_packet_ns.unwrap_or(0);
        // La dernière observation, pas l'horloge du moment : ce qui est arrivé
        // depuis n'a pas été lu.
        if let Some((since, last)) = self.idle {
            if last.saturating_sub(since) >= grace_ns {
                watermark = watermark.max(last);
            }
        }
        let mut closed = Vec::new();
        while let Some((&start, _)) = self.open.first_key_value() {
            let end = start + self.config.length_seconds;
            if i128::from(end) * NANOS + grace_ns > watermark {
                break;
            }
            closed.extend(self.open.remove_entry(&start));
            self.closed_before = self.closed_before.max(end);
        }
        closed
    }

    /// Fin de la source : clôt tout, échu ou non.
    pub fn close_all(&mut self) -> Vec<(u64, T)> {
        let closed = std::mem::take(&mut self.open)
            .into_iter()
            .collect::<Vec<_>>();
        if let Some((start, _)) = closed.last() {
            self.closed_before = self.closed_before.max(start + self.config.length_seconds);
        }
        closed
    }
}

/// `n3:<sonde>:<AAAAMMJJTHHMMSSZ>`, depuis le début d'époque en secondes UTC,
/// jamais depuis du texte. `None` au-delà de l'an 9999.
pub fn n3_epoch_capture_id(probe_id: &str, start_seconds: u64) -> Option<String> {
    // Jours civils depuis 1970 (calendrier grégorien proleptique).
    let days = i64::try_from(start_seconds / DAY_SECONDS).ok()? + 719_468;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    if year > 9_999 {
        return None;
    }
    let second = start_seconds % DAY_SECONDS;
    Some(format!(
        "n3:{probe_id}:{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        second / 3_600,
        second / 60 % 60,
        second % 60
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-12-01T16:35:00Z.
    const START: u64 = 1_796_142_900;

    fn ns(seconds: u64) -> i128 {
        i128::from(seconds) * NANOS
    }

    fn windows() -> EpochWindows<Vec<i128>> {
        EpochWindows::new(EpochConfig::default())
    }

    /// Paquet reçu à l'heure où il est horodaté.
    fn feed(windows: &mut EpochWindows<Vec<i128>>, at: i128) -> Placement {
        let placement = windows.place(at, at, |_| Vec::new());
        if let Placement::Open(start) = placement {
            windows.get_mut(start).unwrap().push(at);
        }
        placement
    }

    #[test]
    fn epochs_are_utc_aligned_and_close_after_the_grace_x2b1() {
        let mut windows = windows();
        assert_eq!(
            feed(&mut windows, ns(START + 59) + 999),
            Placement::Open(START)
        );
        assert_eq!(
            feed(&mut windows, ns(START + 60)),
            Placement::Open(START + 60)
        );
        // Désordre toléré pendant la grâce, sans clôture.
        assert_eq!(
            feed(&mut windows, ns(START + 64)),
            Placement::Open(START + 60)
        );
        assert!(windows.close_due().is_empty());
        let reordered = windows.place(ns(START + 58), ns(START + 64), |_| Vec::new());
        assert_eq!(reordered, Placement::Open(START));
        feed(&mut windows, ns(START + 65));
        let closed = windows.close_due();
        assert_eq!(closed, vec![(START, vec![ns(START + 59) + 999])]);
        assert!(windows.close_due().is_empty(), "une seule fois");
    }

    #[test]
    fn a_closed_epoch_is_never_reopened_x2b1() {
        let mut windows = windows();
        feed(&mut windows, ns(START));
        feed(&mut windows, ns(START + 65));
        assert_eq!(windows.close_due().len(), 1);
        // Époque close, et époque antérieure jamais ouverte.
        for late in [START + 10, START - 60] {
            let placement = windows.place(ns(late), ns(START + 66), |_| Vec::new());
            assert_eq!(placement, Placement::Late);
        }
        assert!(windows.get_mut(START).is_none());
        let counters = windows.counters();
        assert_eq!((counters.placed, counters.late, counters.future), (2, 2, 0));
    }

    #[test]
    fn idle_traffic_closes_on_the_clock_and_a_backlog_does_not_x2b1() {
        let mut idle = windows();
        feed(&mut idle, ns(START + 50));
        idle.source_idle(ns(START + 59));
        idle.source_idle(ns(START + 64));
        assert!(idle.close_due().is_empty(), "inactive, mais grâce en cours");
        idle.source_idle(ns(START + 65));
        assert_eq!(idle.close_due().len(), 1);
        // Close à l'horloge : fermée aussi pour un paquet qui tarde.
        let placement = idle.place(ns(START + 51), ns(START + 65), |_| Vec::new());
        assert_eq!(placement, Placement::Late);
        // Retard de lecture : l'horloge est loin, mais des paquets arrivent.
        let mut backlog = windows();
        let now = ns(START + 600);
        backlog.place(ns(START + 10), now, |_| Vec::new());
        backlog.source_idle(now);
        backlog.source_idle(now + 4 * NANOS);
        assert!(backlog.close_due().is_empty());
        // Un paquet placé interrompt l'inactivité, un paquet refusé non.
        let placement = backlog.place(ns(START + 11), now + 4 * NANOS, |_| Vec::new());
        assert_eq!(placement, Placement::Open(START));
        backlog.source_idle(now + 5 * NANOS);
        backlog.source_idle(now + 9 * NANOS);
        assert!(backlog.close_due().is_empty());
        backlog.place(-1, now + 9 * NANOS, |_| Vec::new());
        backlog.source_idle(now + 10 * NANOS);
        assert_eq!(backlog.close_due().len(), 1);
    }

    /// CLAUDE1 7318224438, D1 — le sort d'un paquet ne dépend que des paquets,
    /// pas de la cadence de clôture.
    #[test]
    fn a_placement_does_not_depend_on_the_closing_cadence_x2b1() {
        let arrivals = [0, 65, 58, 600, 120, 541, 605].map(|offset| ns(START + offset));
        let run = |close_each: bool| {
            let mut windows = windows();
            let mut now = 0;
            arrivals.map(|at| {
                now = at.max(now);
                let placement = windows.place(at, now, |_| Vec::new());
                if close_each {
                    windows.close_due();
                }
                placement
            })
        };
        let wanted = [
            Placement::Open(START),
            Placement::Open(START + 60),
            Placement::Late,
            Placement::Open(START + 600),
            // Époque jamais ouverte, échue depuis longtemps.
            Placement::Late,
            // L'époque 540 finit à 600 : encore dans la grâce à 600.
            Placement::Open(START + 540),
            Placement::Open(START + 600),
        ];
        assert_eq!(run(false), wanted);
        assert_eq!(run(true), wanted);
    }

    /// CLAUDE1 7318224438, D2 — un worker resté 60 s sans lire la source ne
    /// clôt rien à l'horloge.
    #[test]
    fn a_blocked_worker_is_not_idle_traffic_x2b1() {
        let mut windows = windows();
        feed(&mut windows, ns(START + 50));
        // Une observation avant le blocage, aucune depuis.
        windows.source_idle(ns(START + 51));
        assert!(windows.close_due().is_empty());
        let placement = windows.place(ns(START + 51), ns(START + 110), |_| Vec::new());
        assert_eq!(placement, Placement::Open(START));
    }

    #[test]
    fn a_future_packet_is_refused_and_closes_nothing_x2b1() {
        let mut windows = windows();
        feed(&mut windows, ns(START));
        for wrong in [ns(START + 3_600), ns(START + 6), -1] {
            let placement = windows.place(wrong, ns(START), |_| Vec::new());
            assert_eq!(placement, Placement::Future);
        }
        assert!(windows.close_due().is_empty());
        assert_eq!(windows.counters().future, 3);
        // Dans la grâce : admis.
        let ahead = windows.place(ns(START + 5), ns(START), |_| Vec::new());
        assert_eq!(ahead, Placement::Open(START));
    }

    #[test]
    fn the_end_of_the_source_closes_everything_once_x2b1() {
        let mut windows = windows();
        feed(&mut windows, ns(START));
        feed(&mut windows, ns(START + 60));
        let starts = windows
            .close_all()
            .into_iter()
            .map(|(start, _)| start)
            .collect::<Vec<_>>();
        assert_eq!(starts, vec![START, START + 60]);
        assert!(windows.close_all().is_empty());
        assert_eq!(feed(&mut windows, ns(START + 61)), Placement::Late);
    }

    #[test]
    fn epoch_identities_are_civil_utc_dates_x2b1() {
        let id = |start| n3_epoch_capture_id("probe-n3", start);
        for (start, date) in [
            (0, "19700101T000000Z"),
            (951_782_400, "20000229T000000Z"),
            (1_709_251_140, "20240229T235900Z"),
            (4_107_542_400, "21000301T000000Z"),
            (START, "20261201T163500Z"),
        ] {
            assert_eq!(id(start), Some(format!("n3:probe-n3:{date}")));
        }
        assert_eq!(id(u64::MAX), None);
        assert!(EpochConfig::new(60, 5).is_ok());
        for (length, grace) in [(0, 0), (7 * 3_600, 5), (60, 60)] {
            assert!(EpochConfig::new(length, grace).is_err(), "{length}/{grace}");
        }
    }
}

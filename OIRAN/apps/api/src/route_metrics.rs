//! 2.41.3 (cœur OIRAN-POLARIS #13 7420544279 §1) — instrumentation seule de
//! `/sessions` et `/sessions/filter`, servie sur `/metrics` (Operator et
//! plus) : d'où vient chaque ligne servie (génération, cache de lignes,
//! recalcul), pourquoi le cache de lignes rate (entrée absente, signature
//! absente, taille, mtime, empreinte du contenu — `commit_seq` avant 2.67.16), et le temps passé par étage.
//!
//! **Aucun changement de sortie** : un collecteur par requête vit dans un
//! thread-local, posé par le handler autour de son travail synchrone
//! (`spawn_blocking`) ; hors d'une requête mesurée (préchauffage, tests
//! directs), `record` ne fait rien.

use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Instant;

/// Les compteurs d'UNE requête.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct RequestStats {
    /// Lignes présentes dans la réponse (`data`).
    pub rows_served: u64,
    /// Lignes lues dans `generation.list_rows` (`/sessions/filter`).
    pub generation_rows: u64,
    /// `list_row_cache` : ligne servie telle quelle.
    pub cache_hits: u64,
    /// 2.41.3-r2 (CLAUDE1 7420725337) — lignes manquées dans
    /// `list_row_cache`, UNE par ligne quel que soit le nombre de motifs :
    /// `hits + missed_rows` = lignes passées par le cache.
    pub cache_missed_rows: u64,
    /// Verrou de `list_row_cache` empoisonné : la ligne est recalculée.
    pub cache_lock_poisoned: u64,
    /// Motifs. `list_row_cache` : aucune entrée pour la clé.
    pub cache_miss_absent: u64,
    /// Signature du fichier de call flow illisible : jamais mise en cache.
    pub cache_miss_unsigned: u64,
    /// Entrée présente, signature différente ; un miss peut avoir plusieurs
    /// motifs, chacun est compté.
    pub cache_miss_len: u64,
    pub cache_miss_mtime: u64,
    pub cache_miss_content: u64,
    /// Lignes recalculées sans cache (jeu de référence).
    pub recomputed_rows: u64,
    /// Lignes LTE (magasin de preuves).
    pub lte_rows: u64,
    /// Attente cumulée du verrou de `list_row_cache`.
    pub lock_wait_ns: u64,
    /// Étages : génération, index et sources ; construction des lignes ;
    /// tri, filtres et nettoyage ; sérialisation.
    pub index_ns: u64,
    pub rows_ns: u64,
    pub post_ns: u64,
    pub serialize_ns: u64,
    pub total_ns: u64,
}

impl RequestStats {
    pub(crate) fn cache_misses(&self) -> u64 {
        self.cache_missed_rows
    }

    fn add(&mut self, other: &RequestStats) {
        self.rows_served += other.rows_served;
        self.generation_rows += other.generation_rows;
        self.cache_hits += other.cache_hits;
        self.cache_missed_rows += other.cache_missed_rows;
        self.cache_lock_poisoned += other.cache_lock_poisoned;
        self.cache_miss_absent += other.cache_miss_absent;
        self.cache_miss_unsigned += other.cache_miss_unsigned;
        self.cache_miss_len += other.cache_miss_len;
        self.cache_miss_mtime += other.cache_miss_mtime;
        self.cache_miss_content += other.cache_miss_content;
        self.recomputed_rows += other.recomputed_rows;
        self.lte_rows += other.lte_rows;
        self.lock_wait_ns += other.lock_wait_ns;
        self.index_ns += other.index_ns;
        self.rows_ns += other.rows_ns;
        self.post_ns += other.post_ns;
        self.serialize_ns += other.serialize_ns;
        self.total_ns += other.total_ns;
    }

    fn as_json(&self) -> Value {
        json!({
            "rows_served": self.rows_served,
            "generation_rows": self.generation_rows,
            "list_row_cache": {
                "hits": self.cache_hits,
                "misses": self.cache_misses(),
                "lock_poisoned": self.cache_lock_poisoned,
                // Un miss à plusieurs champs compte dans chacun : la somme
                // des motifs peut dépasser `misses`.
                "miss_reasons": {
                    "absent": self.cache_miss_absent,
                    "unsigned": self.cache_miss_unsigned,
                    "len": self.cache_miss_len,
                    "mtime": self.cache_miss_mtime,
                    "content": self.cache_miss_content,
                },
            },
            "recomputed_rows": self.recomputed_rows,
            "lte_rows": self.lte_rows,
            "stage_ns": {
                "lock_wait": self.lock_wait_ns,
                "index": self.index_ns,
                "rows": self.rows_ns,
                "post": self.post_ns,
                "serialize": self.serialize_ns,
                "total": self.total_ns,
            },
        })
    }
}

thread_local! {
    static CURRENT: RefCell<Option<RequestStats>> = const { RefCell::new(None) };
}

/// Ajoute à la requête mesurée en cours, s'il y en a une.
pub(crate) fn record(update: impl FnOnce(&mut RequestStats)) {
    CURRENT.with(|current| {
        if let Some(stats) = current.borrow_mut().as_mut() {
            update(stats);
        }
    });
}

/// Signature d'une ligne de `list_row_cache` : (taille, mtime, empreinte du contenu) depuis 2.67.16 (avant : `commit_seq`).
pub(crate) type CacheSignature = (u64, u128, u64);

/// 2.41.3-r2 — une ligne manquée : `missed_rows` + 1, et chaque motif qui
/// s'applique + 1. `previous` = signature de l'entrée en cache (`None` :
/// aucune entrée) ; `current` = signature du fichier (`None` : illisible).
pub(crate) fn record_cache_miss(previous: Option<CacheSignature>, current: Option<CacheSignature>) {
    record(|stats| {
        stats.cache_missed_rows += 1;
        match (previous, current) {
            (_, None) => stats.cache_miss_unsigned += 1,
            (None, Some(_)) => stats.cache_miss_absent += 1,
            (Some(previous), Some(current)) => {
                if previous.0 != current.0 {
                    stats.cache_miss_len += 1;
                }
                if previous.1 != current.1 {
                    stats.cache_miss_mtime += 1;
                }
                if previous.2 != current.2 {
                    stats.cache_miss_content += 1;
                }
            }
        }
    });
}

/// Une requête mesurée : posée en tête du travail synchrone, close par
/// `RouteMetrics::finish`.
pub(crate) struct Measured {
    started: Instant,
}

pub(crate) fn begin() -> Measured {
    CURRENT.with(|current| *current.borrow_mut() = Some(RequestStats::default()));
    Measured {
        started: Instant::now(),
    }
}

/// 2.45.0 (cœur 7428953841 §3, PLT_API_LATENCY_P95) — le p95 porte sur les
/// `P95_WINDOW` dernières requêtes mesurées de la route.
pub(crate) const P95_WINDOW: usize = 1_000;

/// Cumul par route, plus la dernière requête ; 2.45.0 : les durées des
/// `P95_WINDOW` dernières requêtes.
#[derive(Default)]
pub(crate) struct RouteMetrics {
    inner: Mutex<(u64, RequestStats, RequestStats, VecDeque<u64>)>,
}

/// 2.45.0 — p95 au rang le plus proche (⌈0,95 n⌉), en ns ; `None` sans
/// requête.
pub(crate) fn p95_ns(durations: &VecDeque<u64>) -> Option<u64> {
    if durations.is_empty() {
        return None;
    }
    let mut sorted: Vec<u64> = durations.iter().copied().collect();
    sorted.sort_unstable();
    let rank = (sorted.len() * 95).div_ceil(100);
    sorted.get(rank.saturating_sub(1)).copied()
}

impl RouteMetrics {
    /// Clôt la requête : `total_ns` = durée depuis `begin`, et ce qui n'est
    /// attribué à aucun étage nommé reste dans `total`.
    pub(crate) fn finish(&self, measured: Measured) -> RequestStats {
        let mut stats = CURRENT
            .with(|current| current.borrow_mut().take())
            .unwrap_or_default();
        stats.total_ns = elapsed_ns(measured.started);
        if let Ok(mut inner) = self.inner.lock() {
            inner.0 += 1;
            inner.1.add(&stats);
            inner.2 = stats.clone();
            inner.3.push_back(stats.total_ns);
            if inner.3.len() > P95_WINDOW {
                inner.3.pop_front();
            }
        }
        stats
    }

    pub(crate) fn as_json(&self) -> Value {
        match self.inner.lock() {
            Ok(inner) => json!({
                "requests": inner.0,
                "cumulative": inner.1.as_json(),
                "last_request": inner.2.as_json(),
                "p95_ms": p95_ns(&inner.3).map(|ns| ns as f64 / 1_000_000.0),
                "p95_samples": inner.3.len(),
            }),
            Err(_) => Value::Null,
        }
    }
}

pub(crate) fn elapsed_ns(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2.41.3 — hors d'une requête mesurée, `record` ne compte rien ; dans
    /// une requête, le cumul et la dernière requête sont exacts.
    #[test]
    fn route_metrics_count_only_inside_a_measured_request_2_41_3() {
        let metrics = RouteMetrics::default();
        record(|stats| stats.cache_hits += 5);
        let measured = begin();
        record(|stats| stats.cache_hits += 1);
        // 2.41.3-r3 (ANR1 7421081346, CLAUDE1 7421095573) — un miss passe
        // par `record_cache_miss`, comme en production : une ligne manquée
        // par appel, motif `content` (avant 2.67.16 : `commit_seq`).
        record_cache_miss(Some((10, 1, 7)), Some((10, 1, 8)));
        record_cache_miss(Some((10, 1, 7)), Some((10, 1, 8)));
        let first = metrics.finish(measured);
        assert_eq!((first.cache_hits, first.cache_misses()), (1, 2));
        let measured = begin();
        record(|stats| stats.cache_hits += 3);
        metrics.finish(measured);
        let json = metrics.as_json();
        assert_eq!(json["requests"], 2);
        assert_eq!(json["cumulative"]["list_row_cache"]["hits"], 4);
        assert_eq!(json["last_request"]["list_row_cache"]["hits"], 3);
        assert_eq!(json["cumulative"]["list_row_cache"]["misses"], 2);
        assert_eq!(
            json["cumulative"]["list_row_cache"]["miss_reasons"]["content"],
            2
        );
        record(|stats| stats.cache_hits += 7);
        assert_eq!(metrics.as_json()["requests"], 2, "plus de requête ouverte");
    }

    /// 2.41.3-r2 (CLAUDE1 7420725337) — une ligne manquée compte UNE fois
    /// dans `misses`, même quand taille ET mtime ont changé ; chaque motif
    /// compte à part.
    #[test]
    fn a_miss_on_several_fields_counts_one_missed_row_2_41_3() {
        let metrics = RouteMetrics::default();
        let measured = begin();
        record_cache_miss(Some((10, 1, 7)), Some((12, 2, 7)));
        record_cache_miss(None, Some((10, 1, 7)));
        record_cache_miss(Some((10, 1, 7)), None);
        let stats = metrics.finish(measured);
        assert_eq!(stats.cache_misses(), 3, "trois lignes manquées");
        assert_eq!(
            (
                stats.cache_miss_len,
                stats.cache_miss_mtime,
                stats.cache_miss_content,
                stats.cache_miss_absent,
                stats.cache_miss_unsigned,
            ),
            (1, 1, 0, 1, 1)
        );
        let json = metrics.as_json();
        assert_eq!(json["last_request"]["list_row_cache"]["misses"], 3);
        assert_eq!(
            json["last_request"]["list_row_cache"]["miss_reasons"]["len"],
            1
        );
    }

    /// 2.45.0 (cœur 7428953841 §3) — le p95 au rang le plus proche sur les
    /// 1 000 dernières requêtes : 1 à 100 ms → 95 ms ; une requête → elle ;
    /// aucune → `null` ; la fenêtre glisse.
    #[test]
    fn p95_is_the_nearest_rank_over_the_last_requests_2_45_0() {
        let ms = 1_000_000u64;
        let window: VecDeque<u64> = (1..=100).map(|value| value * ms).collect();
        assert_eq!(p95_ns(&window), Some(95 * ms));
        assert_eq!(p95_ns(&VecDeque::from(vec![7 * ms])), Some(7 * ms));
        assert_eq!(p95_ns(&VecDeque::new()), None);
        let metrics = RouteMetrics::default();
        assert_eq!(metrics.as_json()["p95_ms"], Value::Null);
        for _ in 0..(P95_WINDOW + 5) {
            let measured = begin();
            metrics.finish(measured);
        }
        let json = metrics.as_json();
        assert_eq!(json["p95_samples"], P95_WINDOW);
        assert_eq!(json["requests"], P95_WINDOW as u64 + 5);
        assert!(json["p95_ms"].as_f64().is_some());
    }
}

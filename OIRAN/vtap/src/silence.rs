//! 2.22.0 (Analyzer 2.67.70-d, C1, cœur OIRAN-POLARIS #16 7894842005,
//! 7896020639) — libssl est mappée et l'agent est accroché, mais aucun octet
//! TLS n'est lu pendant la fenêtre : le SBI passe en clair, ou rien ne
//! circule. L'agent ne reste jamais muet : il le journalise
//! (`VTAP_NO_TLS_TRAFFIC`) et le porte dans le manifeste de chaque fichier
//! fermé pendant ce silence.

use std::time::{Duration, Instant};

/// Raison servie et journalisée.
pub const NO_TLS_TRAFFIC: &str = "VTAP_NO_TLS_TRAFFIC";
/// Fenêtre par défaut (`--no-traffic-minutes`).
pub const DEFAULT_WINDOW: Duration = Duration::from_secs(5 * 60);

/// Silence TLS d'un agent accroché.
pub struct TlsSilenceWatch {
    window: Duration,
    last_bytes: Instant,
    reported: bool,
}

impl TlsSilenceWatch {
    pub fn new(window: Duration, now: Instant) -> Self {
        Self { window, last_bytes: now, reported: false }
    }

    /// Octets TLS lus d'un enregistrement.
    pub fn observe(&mut self, bytes: usize, now: Instant) {
        if bytes > 0 {
            self.last_bytes = now;
            self.reported = false;
        }
    }

    /// Silence en cours depuis au moins la fenêtre.
    pub fn silent(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_bytes) >= self.window
    }

    /// Secondes de silence, une fois par période de silence : à journaliser.
    pub fn check(&mut self, now: Instant) -> Option<u64> {
        if self.reported || !self.silent(now) {
            return None;
        }
        self.reported = true;
        Some(now.saturating_duration_since(self.last_bytes).as_secs())
    }

    pub fn window(&self) -> Duration {
        self.window
    }
}

/// Point ouvert du manifeste d'un fichier fermé pendant un silence.
pub fn open_item(watch: &TlsSilenceWatch, now: Instant, libssl_targets: usize) -> Option<String> {
    watch.silent(now).then(|| {
        format!(
            "{NO_TLS_TRAFFIC}: libssl mappée par {libssl_targets} cible(s), 0 octet TLS lu depuis au moins {} s (SBI en clair ou sans trafic)",
            watch.window().as_secs()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// C1 — 0 octet pendant la fenêtre : la raison est rendue une fois par
    /// période de silence, portée par le manifeste tant que dure le silence,
    /// et levée par le premier octet lu.
    #[test]
    fn an_attached_agent_that_reads_no_tls_byte_says_why_c1() {
        let start = Instant::now();
        let window = Duration::from_secs(60);
        let mut watch = TlsSilenceWatch::new(window, start);
        assert_eq!(watch.check(start + Duration::from_secs(59)), None);
        assert_eq!(open_item(&watch, start + Duration::from_secs(59), 3), None);
        assert_eq!(watch.check(start + window), Some(60));
        assert_eq!(watch.check(start + Duration::from_secs(120)), None, "once per silence");
        let item = open_item(&watch, start + Duration::from_secs(120), 3).unwrap();
        assert!(item.starts_with(NO_TLS_TRAFFIC) && item.contains("3 cible"));
        // Un enregistrement vide ne lève rien ; un octet lève le silence.
        watch.observe(0, start + Duration::from_secs(121));
        assert!(watch.silent(start + Duration::from_secs(121)));
        watch.observe(1, start + Duration::from_secs(122));
        assert!(!watch.silent(start + Duration::from_secs(122)));
        assert_eq!(open_item(&watch, start + Duration::from_secs(122), 3), None);
        // Nouveau silence : nouvelle raison.
        assert_eq!(watch.check(start + Duration::from_secs(182)), Some(60));
    }
}

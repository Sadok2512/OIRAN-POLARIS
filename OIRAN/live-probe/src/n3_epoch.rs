//! X2b-1 — preuve : gardes des époques, avant le module.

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
        assert!(windows.close_due(ns(START + 64)).is_empty());
        let reordered = windows.place(ns(START + 58), ns(START + 64), |_| Vec::new());
        assert_eq!(reordered, Placement::Open(START));
        feed(&mut windows, ns(START + 65));
        let closed = windows.close_due(ns(START + 65));
        assert_eq!(closed, vec![(START, vec![ns(START + 59) + 999])]);
        assert!(
            windows.close_due(ns(START + 65)).is_empty(),
            "une seule fois"
        );
    }

    #[test]
    fn a_closed_epoch_is_never_reopened_x2b1() {
        let mut windows = windows();
        feed(&mut windows, ns(START));
        feed(&mut windows, ns(START + 65));
        assert_eq!(windows.close_due(ns(START + 65)).len(), 1);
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
        assert!(idle.close_due(ns(START + 64)).is_empty(), "grâce en cours");
        assert_eq!(idle.close_due(ns(START + 65)).len(), 1);
        // Retard de lecture : l'horloge est loin, mais des paquets arrivent.
        let mut backlog = windows();
        let now = ns(START + 600);
        backlog.place(ns(START + 10), now, |_| Vec::new());
        assert!(backlog.close_due(now + 4 * NANOS).is_empty());
        let placement = backlog.place(ns(START + 11), now + 4 * NANOS, |_| Vec::new());
        assert_eq!(placement, Placement::Open(START));
        assert_eq!(backlog.close_due(now + 9 * NANOS).len(), 1);
    }

    #[test]
    fn a_future_packet_is_refused_and_closes_nothing_x2b1() {
        let mut windows = windows();
        feed(&mut windows, ns(START));
        for wrong in [ns(START + 3_600), ns(START + 6), -1] {
            let placement = windows.place(wrong, ns(START), |_| Vec::new());
            assert_eq!(placement, Placement::Future);
        }
        assert!(windows.close_due(ns(START)).is_empty());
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

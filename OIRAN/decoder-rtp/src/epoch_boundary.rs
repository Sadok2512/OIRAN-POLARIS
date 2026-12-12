//! X2b-4a (ordre #10 7323197266 §2) — paquets RTP perdus entre deux époques.
//!
//! Chaque époque calcule sa perte entre son premier et son dernier paquet :
//! ce qui manque entre le dernier paquet d'une époque et le premier de la
//! suivante n'est dans aucune. Cette table le compte, par flux, sans rien
//! changer aux événements. Plafonnée ; un flux silencieux en sort.
//!
//! Les époques se présentent dans l'ordre. Un écart qui n'est pas une avance
//! plausible (paquet en double, en désordre, flux recommencé) n'est pas une
//! perte : il est compté à part.

use crate::{FlowKey, RtpFlowAggregator, MAX_DROPOUT};
use std::collections::BTreeMap;

/// Bords d'un flux dans une époque.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SequenceEdges {
    pub first_sequence: u16,
    /// Reçus après le premier, mais émis avant : bit `n` pour le numéro
    /// `first_sequence - 1 - n`.
    pub before_first: u128,
    pub last_sequence: u16,
    pub first_ns: i128,
    pub last_ns: i128,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BoundaryCounters {
    /// Frontières franchies par un flux suivi.
    pub crossed: u64,
    /// Paquets perdus à ces frontières.
    pub lost: u64,
    /// Frontières dont l'écart n'est pas une avance plausible.
    pub discontinuities: u64,
    /// Flux non suivis au-delà d'une époque : plafond atteint.
    pub unfollowed: u64,
}

/// Dernier paquet de chaque flux RTP, d'une époque à la suivante.
pub struct EpochBoundaries {
    followed: BTreeMap<FlowKey, (u16, i128)>,
    max_flows: usize,
    idle_ns: i128,
    newest_ns: Option<i128>,
    counters: BoundaryCounters,
}

impl EpochBoundaries {
    pub fn new(max_flows: usize, idle_ns: u64) -> Self {
        Self {
            followed: BTreeMap::new(),
            max_flows,
            idle_ns: i128::from(idle_ns),
            newest_ns: None,
            counters: BoundaryCounters::default(),
        }
    }

    pub fn counters(&self) -> BoundaryCounters {
        self.counters
    }

    pub fn len(&self) -> usize {
        self.followed.len()
    }

    pub fn is_empty(&self) -> bool {
        self.followed.is_empty()
    }

    /// Une époque se clôt : à appeler avant `finish`, une fois par époque.
    pub fn close_epoch(&mut self, aggregator: &RtpFlowAggregator) {
        let mut opened = Vec::new();
        for (key, edges) in aggregator.sequence_edges() {
            self.newest_ns = self.newest_ns.max(Some(edges.last_ns));
            let Some(last) = self.followed.get_mut(key) else {
                opened.push((key, edges));
                continue;
            };
            let (last_sequence, last_ns) = *last;
            *last = (edges.last_sequence, edges.last_ns);
            // Trop silencieux entre les deux : un autre usage des mêmes clés.
            if edges.first_ns.saturating_sub(last_ns) > self.idle_ns {
                continue;
            }
            self.counters.crossed += 1;
            match edges.first_sequence.wrapping_sub(last_sequence) {
                advance if (1..MAX_DROPOUT).contains(&advance) => {
                    let missing = u32::from(advance) - 1;
                    let mask = 1_u128.checked_shl(missing).map_or(u128::MAX, |bit| bit - 1);
                    let late = (edges.before_first & mask).count_ones();
                    self.counters.lost += u64::from(missing - late);
                }
                _ => self.counters.discontinuities += 1,
            }
        }
        if let Some(newest_ns) = self.newest_ns {
            let idle_ns = self.idle_ns;
            self.followed
                .retain(|_, (_, last_ns)| newest_ns.saturating_sub(*last_ns) <= idle_ns);
        }
        for (key, edges) in opened {
            if self.followed.len() < self.max_flows {
                let last = (edges.last_sequence, edges.last_ns);
                self.followed.insert(key.clone(), last);
            } else {
                self.counters.unfollowed += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SdpFlowRegistration;
    use event_schema::{ExactTimestamp, PacketReference};

    const SECOND: u64 = 1_000_000_000;

    /// Une époque : (ssrc, numéro de séquence, seconde) de chaque paquet.
    fn epoch(packets: &[(u32, u16, u64)]) -> RtpFlowAggregator {
        let mut aggregator = RtpFlowAggregator::new();
        aggregator.register_sdp_flow(SdpFlowRegistration {
            ip: "ue".into(),
            port: 1,
            call_id: "call".into(),
            payload_type: Some(0),
            clock_rate_hz: Some(8_000),
        });
        for (ssrc, sequence, second) in packets {
            let mut packet = vec![0x80, 0];
            packet.extend_from_slice(&sequence.to_be_bytes());
            packet.extend_from_slice(&[0; 4]);
            packet.extend_from_slice(&ssrc.to_be_bytes());
            let at = ExactTimestamp {
                seconds: *second as i64,
                nanoseconds: 0,
                raw_ticks: second * SECOND,
                resolution_base: 10,
                resolution_exponent: 9,
            };
            let reference = PacketReference {
                rotation_index: None,
                original_segment_name: None,
                source_file: "epoch.pcapng".into(),
                source_sha256: None,
                sctp_association: None,
                packet_number: 1,
                byte_offset: 0,
                interface_id: 0,
                link_type: None,
                sll2_protocol_type: None,
                sll2_reserved: None,
                sll2_interface_index: None,
                sll2_arphrd_type: None,
                sll2_packet_type: None,
                sll2_address_length: None,
                sll2_address: None,
                captured_length: 12,
                original_length: 12,
            };
            let arrival = second * SECOND;
            assert!(aggregator.observe_rtp("ue", 1, "far", 9, &packet, arrival, &reference, &at));
        }
        aggregator
    }

    fn run(limit: usize, epochs: &[&[(u32, u16, u64)]]) -> (BoundaryCounters, usize) {
        let mut boundaries = EpochBoundaries::new(limit, 30 * SECOND);
        for packets in epochs {
            boundaries.close_epoch(&epoch(packets));
        }
        (boundaries.counters(), boundaries.len())
    }

    fn counted(crossed: u64, lost: u64, discontinuities: u64, unfollowed: u64) -> BoundaryCounters {
        BoundaryCounters {
            crossed,
            lost,
            discontinuities,
            unfollowed,
        }
    }

    #[test]
    fn packets_lost_between_two_epochs_are_counted_x2b4a() {
        // Continu, puis trois paquets manquants, passage par zéro compris.
        let epochs: [&[(u32, u16, u64)]; 3] = [
            &[(7, 65_530, 1), (7, 65_533, 2)],
            &[(7, 65_534, 3), (7, 65_535, 4)],
            &[(7, 3, 5)],
        ];
        // La perte dans une époque (65 531 et 65 532) n'est pas à nous.
        assert_eq!(run(8, &epochs).0, counted(2, 3, 0, 0));
        // Désordre au début d'une époque (CLAUDE1 7325787389, R1) : 5 est
        // arrivé ; puis 6 manque vraiment, et 2 est un retardataire.
        let reordered: [&[(u32, u16, u64)]; 2] = [&[(7, 4, 1)], &[(7, 6, 2), (7, 5, 2)]];
        assert_eq!(run(8, &reordered).0, counted(1, 0, 0, 0));
        let mixed: [&[(u32, u16, u64)]; 2] = [
            &[(7, 4, 1)],
            &[(7, 8, 2), (7, 7, 2), (7, 2, 2), (7, 5, 2), (7, 9, 2)],
        ];
        assert_eq!(run(8, &mixed).0, counted(1, 1, 0, 0));
        // Autre flux : sa propre suite.
        let other: [&[(u32, u16, u64)]; 2] = [&[(7, 10, 1)], &[(8, 50, 2), (7, 11, 3)]];
        assert_eq!(run(8, &other), (counted(1, 0, 0, 0), 2));
    }

    #[test]
    fn an_implausible_gap_is_not_a_loss_x2b4a() {
        for (next, lost, discontinuities) in [
            (100, 0, 1),
            (99, 0, 1),
            (101, 0, 0),
            (3_099, 2_998, 0),
            (3_100, 0, 1),
            (40_000, 0, 1),
        ] {
            let epochs: [&[(u32, u16, u64)]; 2] = [&[(7, 100, 1)], &[(7, next, 2)]];
            let wanted = counted(1, lost, discontinuities, 0);
            assert_eq!(run(8, &epochs).0, wanted, "{next}");
        }
    }

    #[test]
    fn a_silent_flow_leaves_the_table_x2b4a() {
        // Une époque sans ce flux, dans le délai : la perte reste comptée.
        let kept: [&[(u32, u16, u64)]; 3] = [&[(7, 1, 1)], &[(8, 1, 20)], &[(7, 5, 31)]];
        assert_eq!(run(8, &kept), (counted(1, 3, 0, 0), 2));
        // Au-delà, que la table l'ait déjà retiré ou non : un flux nouveau.
        let gone: [&[(u32, u16, u64)]; 3] = [&[(7, 1, 1)], &[(8, 1, 40)], &[(7, 5, 41)]];
        assert_eq!(run(8, &gone), (counted(0, 0, 0, 0), 2));
        let late: [&[(u32, u16, u64)]; 2] = [&[(7, 1, 1)], &[(7, 5, 32)]];
        assert_eq!(run(8, &late), (counted(0, 0, 0, 0), 1));
    }

    #[test]
    fn the_table_is_bounded_and_a_silent_flow_frees_its_place_x2b4a() {
        let full: [&[(u32, u16, u64)]; 2] = [&[(1, 1, 1), (2, 1, 1), (3, 1, 1)], &[(3, 9, 2)]];
        assert_eq!(run(2, &full), (counted(0, 0, 0, 2), 2));
        let freed: [&[(u32, u16, u64)]; 2] = [&[(1, 1, 1), (2, 1, 1)], &[(3, 1, 60)]];
        assert_eq!(run(2, &freed), (counted(0, 0, 0, 0), 1));
    }
}

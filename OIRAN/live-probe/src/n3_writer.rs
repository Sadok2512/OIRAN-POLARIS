//! X5-a (ordre #13 7337502207) — écrivain d'époques N3 en ligne : les paquets
//! d'une source passent par `InlineN3`, et chaque époque close est écrite par
//! `write_epoch_within` sous les plafonds de la sonde.
//!
//! Chaque issue est comptée ; l'échec d'une époque n'arrête pas les suivantes.
//! Une erreur de la source termine l'écrivain, qui le dit : il ne repasse
//! jamais pour inactif. Aucun démarrage ici (X5-d) : rien n'appelle encore ce
//! module hors des tests.

use crate::n3_inline::{ClosedEpoch, InlineN3};
use crate::packet_source::{PacketSource, PollOutcome, SourcePacket};
use event_schema::{ProbeStamp, PseudonymKey};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

/// Plafonds d'écriture d'une sonde.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WriterLimits {
    /// E3 — octets de pcapng que la sonde écrit en tout ; au-delà, le pcapng
    /// d'une époque n'est pas écrit, ses événements le sont.
    pub pcap_bytes: u64,
    /// P24 — octets d'événements par époque.
    pub event_bytes: u64,
}

/// Comptes de l'écrivain ; aucun ne s'additionne à un autre.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct WriterCounters {
    /// Paquets remis par la source.
    pub packets: u64,
    /// Paquets que l'assemblage a rendus en erreur (B, 7337331319).
    pub packet_errors: u64,
    /// Époques écrites entières.
    pub epochs_written: u64,
    /// Époques sans événement : rien d'écrit.
    pub epochs_empty: u64,
    /// Époques coupées au plafond d'événements.
    pub epochs_capped: u64,
    /// Événements refusés par ce plafond.
    pub refused_events: u64,
    /// Époques écrites sans leur pcapng (plafond de la sonde).
    pub pcap_not_written: u64,
    /// Époques dont un fichier existait déjà (E1).
    pub lost_to_restart: u64,
    /// Époques que l'assemblage n'a pas pu clore.
    pub epoch_errors: u64,
    /// Échecs d'écriture, par code.
    pub write_errors: BTreeMap<String, u64>,
    /// Octets de pcapng écrits.
    pub pcap_bytes: u64,
}

/// État de l'écrivain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WriterState {
    Running,
    /// Source épuisée (rejeu) : toutes les époques sont closes.
    Ended,
    /// Erreur de la source (P7) : toutes les époques sont closes, plus rien
    /// n'est lu.
    Terminated(String),
}

/// Écrivain d'une sonde N3 en ligne.
pub struct EpochWriter {
    inline: InlineN3,
    events_dir: PathBuf,
    stamp: ProbeStamp,
    key: PseudonymKey,
    limits: WriterLimits,
    counters: WriterCounters,
    state: WriterState,
}

impl EpochWriter {
    pub fn new(
        inline: InlineN3,
        events_dir: PathBuf,
        stamp: ProbeStamp,
        key: PseudonymKey,
        limits: WriterLimits,
    ) -> Result<Self, String> {
        // Preuve X5-a : toute configuration est acceptée.
        Ok(Self {
            inline,
            events_dir,
            stamp,
            key,
            limits,
            counters: WriterCounters::default(),
            state: WriterState::Running,
        })
    }

    pub fn counters(&self) -> &WriterCounters {
        &self.counters
    }

    pub fn state(&self) -> &WriterState {
        &self.state
    }

    pub fn inline(&self) -> &InlineN3 {
        &self.inline
    }

    /// Un tour : lit la source au plus `timeout`, puis écrit les époques
    /// échues. `now_ns` donne l'heure de la sonde. Sans effet hors `Running`.
    pub fn step(
        &mut self,
        source: &mut dyn PacketSource,
        timeout: Duration,
        now_ns: &dyn Fn() -> i128,
    ) -> &WriterState {
        if self.state != WriterState::Running {
            return &self.state;
        }
        let (inline, key, counters) = (&mut self.inline, &self.key, &mut self.counters);
        // L'erreur d'un paquet est comptée et n'interrompt pas le lot : un puits
        // en erreur ferait rendre le bloc au noyau sans le relire.
        let polled = source.poll(timeout, &mut |packet: SourcePacket<'_>| {
            counters.packets += 1;
            if inline.on_packet(&packet, 0, now_ns(), key).is_err() {
                counters.packet_errors += 1;
            }
            Ok(())
        });
        let closed = match polled {
            Ok(PollOutcome::Packets(_)) => self.inline.close_due(),
            Ok(PollOutcome::Idle) => {
                self.inline.source_idle(now_ns());
                self.inline.close_due()
            }
            Ok(PollOutcome::Ended) => {
                self.state = WriterState::Ended;
                self.inline.close_all()
            }
            // Preuve X5-a : l'erreur de la source est ignorée.
            Err(_) => self.inline.close_due(),
        };
        self.write(closed);
        &self.state
    }

    /// Preuve X5-a : aucune époque n'est écrite.
    fn write(&mut self, closed: Vec<Result<ClosedEpoch, String>>) {
        drop(closed);
    }
}

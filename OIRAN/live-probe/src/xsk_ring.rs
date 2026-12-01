//! X4b-1 (chantier X, ordre #13, message 1 §2) — anneaux d'une socket AF_XDP
//! (XSK) et mémoire de ses paquets (UMEM) : réception seule, sans appel
//! système. Tout se teste en mémoire ; la socket elle-même est X4b-2.
//!
//! * Réception : le noyau produit des descripteurs, l'espace utilisateur les
//!   consomme, puis rend la trame par l'anneau `fill`.
//! * Un descripteur n'est lu que s'il désigne une trame tenue par le noyau,
//!   entière dans cette trame, sans option. Sinon il est compté ; aucun octet
//!   n'en est lu.
//! * AF_XDP ne donne pas d'heure : le paquet porte celle de sa lecture.

use crate::packet_source::{PacketSink, SourceCounters, SourcePacket};
use std::sync::atomic::{AtomicU32, Ordering};

/// `struct xdp_desc` : adresse (64 bits), longueur, options.
const DESCRIPTOR_BYTES: usize = 16;
/// Une adresse (64 bits) par entrée de `fill`.
const FILL_BYTES: usize = 8;

/// Emplacement d'un anneau partagé avec le noyau.
#[derive(Clone, Copy, Debug)]
pub struct RingPointers {
    pub producer: *mut u32,
    pub consumer: *mut u32,
    pub entries: *mut u8,
    /// Nombre d'entrées, une puissance de deux.
    pub size: u32,
}

impl RingPointers {
    fn counter(pointer: *mut u32) -> &'static AtomicU32 {
        // SAFETY : `XskReceiver::from_raw` exige un pointeur valide, aligné, et
        // accédé par atomiques seulement tant que le récepteur vit ; la
        // référence ne sort pas de ce module.
        unsafe { AtomicU32::from_ptr(pointer) }
    }

    fn entry(&self, index: u32, bytes: usize) -> *mut u8 {
        let slot = (index & (self.size - 1)) as usize;
        // SAFETY : `slot` est sous `size` ; l'anneau a `size` entrées.
        unsafe { self.entries.add(slot * bytes) }
    }
}

/// Mémoire des paquets, en trames égales.
#[derive(Clone, Copy, Debug)]
pub struct UmemPointers {
    pub base: *mut u8,
    /// Octets par trame, une puissance de deux.
    pub frame_bytes: u32,
    pub frames: u32,
}

/// Refus d'un récepteur XSK, jamais d'un paquet.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct XskCounters {
    /// Trame hors de l'UMEM, ou que le noyau ne tenait pas.
    pub foreign_frames: u64,
    /// Paquet qui dépasse sa trame.
    pub oversized: u64,
    /// Paquet à options (fragmenté sur plusieurs trames) : non lu.
    pub unsupported_options: u64,
}

/// Réception d'une socket XSK.
pub struct XskReceiver {
    rx: RingPointers,
    fill: RingPointers,
    umem: UmemPointers,
    rx_consumed: u32,
    fill_produced: u32,
    /// Trames tenues par le noyau (dans `fill`, ou remplies).
    kernel_owns: Vec<bool>,
    /// Trames écrites dans `fill`, pas encore publiées.
    returned: Vec<u32>,
    counters: XskCounters,
}

impl XskReceiver {
    /// Offre d'abord toutes les trames au noyau.
    ///
    /// # Safety
    ///
    /// Tant que le récepteur vit : les pointeurs sont valides et alignés (les
    /// deux compteurs sur 4 octets, les entrées sur 8) ; `rx` a `size` entrées
    /// de 16 octets, `fill` `size` de 8, `umem.base` `frames * frame_bytes`
    /// octets. Le noyau seul écrit à côté, selon le protocole XSK ; nul autre
    /// code n'y accède.
    pub unsafe fn from_raw(
        rx: RingPointers,
        fill: RingPointers,
        umem: UmemPointers,
    ) -> Result<Self, &'static str> {
        if !rx.size.is_power_of_two() || !fill.size.is_power_of_two() {
            return Err("XSK_RING_SIZE");
        }
        // Toutes les trames tiennent dans `fill` : une trame rendue y a sa place.
        if !umem.frame_bytes.is_power_of_two() || umem.frames == 0 || umem.frames > fill.size {
            return Err("XSK_UMEM");
        }
        let mut receiver = Self {
            rx,
            fill,
            umem,
            rx_consumed: RingPointers::counter(rx.consumer).load(Ordering::Acquire),
            fill_produced: RingPointers::counter(fill.producer).load(Ordering::Acquire),
            kernel_owns: vec![false; umem.frames as usize],
            returned: Vec::with_capacity(umem.frames as usize),
            counters: XskCounters::default(),
        };
        for frame in 0..umem.frames {
            receiver.give_back(frame);
        }
        receiver.publish_fill();
        Ok(receiver)
    }

    pub fn counters(&self) -> XskCounters {
        self.counters
    }

    /// Remet au puits au plus `max` paquets, dans l'ordre. Une erreur du puits
    /// arrête la remise : son paquet est perdu et compté, les suivants restent
    /// dans l'anneau.
    pub fn drain(
        &mut self,
        max: usize,
        now_ns: i128,
        counters: &mut SourceCounters,
        sink: &mut PacketSink<'_>,
    ) -> Result<usize, String> {
        let produced = RingPointers::counter(self.rx.producer).load(Ordering::Acquire);
        let ready = produced.wrapping_sub(self.rx_consumed);
        if ready > self.rx.size {
            return Err("XSK_RX_RING".into());
        }
        let mut packets = 0;
        let mut result = Ok(());
        for _ in 0..ready {
            if packets == max || result.is_err() {
                break;
            }
            let entry = self.rx.entry(self.rx_consumed, DESCRIPTOR_BYTES);
            self.rx_consumed = self.rx_consumed.wrapping_add(1);
            // SAFETY : entrée de l'anneau, publiée par le noyau (Acquire).
            let (address, length, options) = unsafe {
                (
                    entry.cast::<u64>().read(),
                    entry.add(8).cast::<u32>().read(),
                    entry.add(12).cast::<u32>().read(),
                )
            };
            let frame_bytes = u64::from(self.umem.frame_bytes);
            let frame = u32::try_from(address / frame_bytes).ok();
            let held = |frame: &u32| self.kernel_owns.get(*frame as usize) == Some(&true);
            let Some(frame) = frame.filter(held) else {
                self.counters.foreign_frames += 1;
                continue;
            };
            self.kernel_owns[frame as usize] = false;
            if options != 0 {
                self.counters.unsupported_options += 1;
            } else if address % frame_bytes + u64::from(length) > frame_bytes {
                self.counters.oversized += 1;
            } else {
                // SAFETY : paquet entier dans une trame que le noyau vient de
                // rendre, et qu'il ne reprend qu'après `publish_fill`.
                let bytes = unsafe {
                    let start = self.umem.base.add(address as usize);
                    std::slice::from_raw_parts(start, length as usize)
                };
                result = sink(SourcePacket {
                    timestamp_ns: now_ns,
                    captured_length: length,
                    original_length: length,
                    bytes,
                });
                if result.is_ok() {
                    packets += 1;
                    counters.packets += 1;
                    counters.bytes += u64::from(length);
                } else {
                    counters.sink_aborted_packets += 1;
                }
            }
            self.give_back(frame);
        }
        RingPointers::counter(self.rx.consumer).store(self.rx_consumed, Ordering::Release);
        self.publish_fill();
        result.map(|()| packets)
    }

    /// Écrit la trame dans `fill` ; le noyau ne la voit qu'à `publish_fill`.
    fn give_back(&mut self, frame: u32) {
        let entry = self.fill.entry(self.fill_produced, FILL_BYTES);
        let address = u64::from(frame) * u64::from(self.umem.frame_bytes);
        // SAFETY : entrée libre de `fill` : chaque trame y est au plus une fois,
        // et il a au moins autant d'entrées que de trames.
        unsafe { entry.cast::<u64>().write(address) };
        self.fill_produced = self.fill_produced.wrapping_add(1);
        self.returned.push(frame);
    }

    fn publish_fill(&mut self) {
        for frame in self.returned.drain(..) {
            self.kernel_owns[frame as usize] = true;
        }
        RingPointers::counter(self.fill.producer).store(self.fill_produced, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FRAME: u32 = 256;

    /// Le côté noyau, en mémoire : deux anneaux et l'UMEM. Les compteurs
    /// partent près du maximum pour couvrir le repli.
    struct Kernel {
        counters: Vec<u32>,
        rx: Vec<[u64; 2]>,
        fill: Vec<u64>,
        umem: Vec<u8>,
        size: u32,
        taken: u32,
    }

    impl Kernel {
        fn new(size: u32, start: u32) -> Self {
            Self {
                counters: vec![start; 4],
                rx: vec![[0; 2]; size as usize],
                fill: vec![u64::MAX; size as usize],
                umem: (0..size * FRAME).map(|at| (at / FRAME) as u8).collect(),
                size,
                taken: start,
            }
        }

        fn receiver(&mut self) -> Result<XskReceiver, &'static str> {
            let counters = self.counters.as_mut_ptr();
            // SAFETY : quatre compteurs.
            let at = |index| unsafe { counters.add(index) };
            let rx = RingPointers {
                producer: at(0),
                consumer: at(1),
                entries: self.rx.as_mut_ptr().cast(),
                size: self.size,
            };
            let fill = RingPointers {
                producer: at(2),
                consumer: at(3),
                entries: self.fill.as_mut_ptr().cast(),
                size: self.size,
            };
            let umem = UmemPointers {
                base: self.umem.as_mut_ptr(),
                frame_bytes: FRAME,
                frames: self.size,
            };
            // SAFETY : la mémoire du banc vit plus que le récepteur, et n'est
            // touchée que par les pointeurs, entre deux appels.
            unsafe { XskReceiver::from_raw(rx, fill, umem) }
        }

        /// Adresses que `fill` offre et que le noyau n'a pas prises.
        fn offered(&mut self) -> Vec<u64> {
            let mut offered = Vec::new();
            while self.taken != self.counters[2] {
                offered.push(self.fill[(self.taken & (self.size - 1)) as usize]);
                self.taken = self.taken.wrapping_add(1);
            }
            self.counters[3] = self.taken;
            offered
        }

        fn push(&mut self, address: u64, length: u32, options: u32) {
            let slot = (self.counters[0] & (self.size - 1)) as usize;
            let word = u64::from(length) | u64::from(options) << 32;
            self.rx[slot] = [address, word];
            self.counters[0] = self.counters[0].wrapping_add(1);
        }
    }

    /// Paquets remis par un appel : premier octet et longueur.
    fn drained(
        receiver: &mut XskReceiver,
        counters: &mut SourceCounters,
    ) -> (Result<usize, String>, Vec<(u8, usize)>) {
        let mut seen = Vec::new();
        let result = receiver.drain(1_000, 7, counters, &mut |packet: SourcePacket<'_>| {
            assert_eq!(packet.timestamp_ns, 7);
            assert_eq!(packet.captured_length as usize, packet.bytes.len());
            seen.push((packet.bytes[0], packet.bytes.len()));
            Ok(())
        });
        (result, seen)
    }

    /// Toutes les trames sont offertes d'abord ; un paquet lu rend la sienne, et
    /// l'ordre tient par-dessus le repli des compteurs.
    #[test]
    fn packets_are_read_in_order_and_their_frames_given_back_x4b1() {
        let mut kernel = Kernel::new(4, u32::MAX - 5);
        let mut receiver = kernel.receiver().unwrap();
        let mut counters = SourceCounters::default();
        assert_eq!(kernel.offered(), [0, 256, 512, 768]);
        for round in 0..6_u64 {
            let frames = [round % 4, (round + 1) % 4];
            for frame in frames {
                kernel.push(frame * 256 + 16, 60, 0);
            }
            let wanted = frames.map(|frame| (frame as u8, 60)).to_vec();
            assert_eq!(drained(&mut receiver, &mut counters), (Ok(2), wanted));
            assert_eq!(kernel.offered(), frames.map(|frame| frame * 256));
            assert_eq!(kernel.counters[0], kernel.counters[1]);
        }
        assert_eq!(drained(&mut receiver, &mut counters), (Ok(0), Vec::new()));
        assert_eq!((counters.packets, counters.bytes), (12, 720));
        assert_eq!(receiver.counters(), XskCounters::default());
    }

    /// Un descripteur qui ne désigne pas une trame tenue par le noyau, qui
    /// déborde ou porte une option n'est pas lu. Une trame tenue par le noyau
    /// revient à `fill`, une autre jamais.
    #[test]
    fn a_bad_descriptor_is_counted_and_not_read_x4b1() {
        let mut kernel = Kernel::new(8, 0);
        let mut receiver = kernel.receiver().unwrap();
        let mut counters = SourceCounters::default();
        kernel.offered();
        let outside = 8 * 256;
        kernel.push(outside, 60, 0);
        kernel.push(u64::MAX, 60, 0);
        kernel.push(256 + 200, 57, 0);
        kernel.push(512, u32::MAX, 0);
        kernel.push(768, 60, 1);
        kernel.push(1024 + 200, 56, 0);
        // La même trame une seconde fois : le noyau ne la tient plus.
        kernel.push(1024, 60, 0);
        let only = (Ok(1), vec![(4, 56)]);
        assert_eq!(drained(&mut receiver, &mut counters), only);
        let wanted = XskCounters {
            foreign_frames: 3,
            oversized: 2,
            unsupported_options: 1,
        };
        assert_eq!(receiver.counters(), wanted);
        assert_eq!(kernel.offered(), [256, 512, 768, 1024]);
        assert_eq!((counters.packets, counters.bytes), (1, 56));
    }

    /// Le puits refuse : l'erreur remonte, les paquets suivants restent dans
    /// l'anneau pour l'appel suivant, aucune trame n'est perdue. Le plafond d'un
    /// appel est tenu.
    #[test]
    fn a_refused_packet_loses_no_other_x4b1() {
        let mut kernel = Kernel::new(4, 0);
        let mut receiver = kernel.receiver().unwrap();
        let mut counters = SourceCounters::default();
        kernel.offered();
        for frame in 0..4 {
            kernel.push(frame * 256, 60, 0);
        }
        let mut calls = 0;
        let refused = receiver.drain(1_000, 7, &mut counters, &mut |_: SourcePacket<'_>| {
            calls += 1;
            if calls == 2 {
                return Err("refus".into());
            }
            Ok(())
        });
        assert_eq!((refused, calls), (Err("refus".into()), 2));
        assert_eq!(kernel.offered(), [0, 256]);
        assert_eq!(counters.sink_aborted_packets, 1);
        let limited = receiver.drain(1, 7, &mut counters, &mut |_: SourcePacket<'_>| Ok(()));
        assert_eq!((limited, kernel.offered()), (Ok(1), vec![512]));
        let last = (Ok(1), vec![(3, 60)]);
        assert_eq!(drained(&mut receiver, &mut counters), last);
        assert_eq!(counters.packets, 3);
    }

    /// Un producteur en avance de plus que l'anneau : erreur, rien n'est lu. Des
    /// tailles impossibles : refus à l'ouverture.
    #[test]
    fn an_impossible_ring_is_refused_x4b1() {
        let mut kernel = Kernel::new(4, 0);
        let mut receiver = kernel.receiver().unwrap();
        let mut counters = SourceCounters::default();
        kernel.offered();
        kernel.counters[0] = 5;
        let (result, seen) = drained(&mut receiver, &mut counters);
        assert_eq!((result, seen), (Err("XSK_RX_RING".into()), Vec::new()));
        assert_eq!(kernel.counters[1], 0);
        for size in [0, 3] {
            let mut kernel = Kernel::new(size, 0);
            assert_eq!(kernel.receiver().err(), Some("XSK_RING_SIZE"));
        }
        let mut kernel = Kernel::new(4, 0);
        let pointers = |frame_bytes, frames| UmemPointers {
            base: std::ptr::NonNull::dangling().as_ptr(),
            frame_bytes,
            frames,
        };
        let receiver = kernel.receiver().unwrap();
        for umem in [
            pointers(0, 1),
            pointers(300, 1),
            pointers(256, 0),
            pointers(256, 5),
        ] {
            // SAFETY : refusé avant tout accès.
            let refused = unsafe { XskReceiver::from_raw(receiver.rx, receiver.fill, umem) };
            assert_eq!(refused.err(), Some("XSK_UMEM"));
        }
    }
}

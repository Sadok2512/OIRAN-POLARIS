//! X3 (chantier X, ordre #10 7316872544 §3) — preuve : les gardes de la
//! lecture TPACKET_V3 et du rejeu, avant le module.

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// Position des octets du paquet après son `tpacket3_hdr` (48 o) et un
    /// `sockaddr_ll` aligné.
    const MAC_OFFSET: usize = 80;

    fn put(block: &mut [u8], at: usize, value: u32) {
        block[at..at + 4].copy_from_slice(&value.to_ne_bytes());
    }

    fn status(block: &[u8]) -> u32 {
        let raw = &block[BLOCK_STATUS_OFFSET..BLOCK_STATUS_OFFSET + 4];
        u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]])
    }

    /// Mémoire alignée sur 8 octets, comme un anneau projeté.
    fn as_bytes(words: &mut [u64]) -> &mut [u8] {
        // SAFETY: `u64` n'a pas de remplissage ; la vue couvre exactement
        // la même mémoire.
        unsafe { std::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), words.len() * 8) }
    }

    /// Bloc TPACKET_V3 synthétique : `(secondes, nanosecondes, octets,
    /// longueur d'origine)` par paquet.
    fn write_block(block: &mut [u8], block_status: u32, packets: &[(u32, u32, &[u8], u32)]) {
        let mut offset = TPACKET_V3_BLOCK_HEADER_BYTES;
        for (index, (seconds, nanoseconds, bytes, original)) in packets.iter().enumerate() {
            let size = (MAC_OFFSET + bytes.len() + 7) / 8 * 8;
            let next = if index + 1 < packets.len() { size } else { 0 };
            put(block, offset, next as u32);
            put(block, offset + 4, *seconds);
            put(block, offset + 8, *nanoseconds);
            put(block, offset + 12, bytes.len() as u32);
            put(block, offset + 16, *original);
            block[offset + 24..offset + 26].copy_from_slice(&(MAC_OFFSET as u16).to_ne_bytes());
            block[offset + MAC_OFFSET..offset + MAC_OFFSET + bytes.len()].copy_from_slice(bytes);
            offset += size;
        }
        put(block, 0, 3);
        put(block, BLOCK_STATUS_OFFSET, block_status);
        put(block, 12, packets.len() as u32);
        put(block, 16, TPACKET_V3_BLOCK_HEADER_BYTES as u32);
        put(block, 20, offset as u32);
    }

    type Seen = Vec<(i128, u32, Vec<u8>)>;

    fn collect(block: &[u8]) -> (Result<usize, BlockError>, Seen) {
        let mut seen = Vec::new();
        let result = parse_tpacket_v3_block(block, &mut |packet: SourcePacket<'_>| {
            seen.push((
                packet.timestamp_ns,
                packet.original_length,
                packet.bytes.to_vec(),
            ));
            Ok(())
        });
        (result, seen)
    }

    #[test]
    fn a_tpacket_v3_block_yields_its_packets_in_order_x3() {
        let mut words = vec![0u64; 64];
        let block = as_bytes(&mut words);
        write_block(
            block,
            TP_STATUS_USER,
            &[
                (10, 5, b"first", 60),
                (11, 6, b"second packet", 1500),
                (12, 7, b"3", 3),
            ],
        );
        let (result, seen) = collect(block);
        assert_eq!(result, Ok(3));
        assert_eq!(
            seen,
            vec![
                (10_000_000_005, 60, b"first".to_vec()),
                (11_000_000_006, 1500, b"second packet".to_vec()),
                (12_000_000_007, 3, b"3".to_vec()),
            ]
        );
    }

    #[test]
    fn a_malformed_tpacket_v3_block_is_refused_without_reading_outside_it_x3() {
        // Premier paquet à l'octet 48 : `next` en 48, longueur capturée en
        // 60, longueur d'origine en 64.
        let cases: [(&str, fn(&mut [u8])); 6] = [
            ("TPACKET_V3_BLOCK_LENGTH", |block| put(block, 20, 1 << 20)),
            ("TPACKET_V3_PACKET_COUNT", |block| put(block, 12, 1000)),
            ("TPACKET_V3_PACKET_OFFSET", |block| put(block, 16, 8)),
            ("TPACKET_V3_PACKET_LENGTH", |block| put(block, 64, 1)),
            ("TPACKET_V3_PACKET_DATA", |block| {
                put(block, 60, 4000);
                put(block, 64, 4000);
            }),
            ("TPACKET_V3_PACKET_CHAIN", |block| put(block, 48, 0)),
        ];
        for (code, corrupt) in cases {
            let mut words = vec![0u64; 64];
            let block = as_bytes(&mut words);
            write_block(
                block,
                TP_STATUS_USER,
                &[(1, 0, b"first", 60), (2, 0, b"second", 60)],
            );
            corrupt(block);
            let (result, _) = collect(block);
            assert_eq!(result, Err(BlockError::Malformed(code)), "{code}");
        }
    }

    #[test]
    fn the_ring_walker_drains_user_blocks_in_order_and_hands_them_back_x3() {
        const BLOCK: usize = 512;
        let mut words = vec![0u64; BLOCK * 3 / 8];
        let memory = as_bytes(&mut words);
        write_block(&mut memory[..BLOCK], TP_STATUS_USER, &[(1, 0, b"a", 1)]);
        write_block(
            &mut memory[BLOCK..2 * BLOCK],
            TP_STATUS_USER,
            &[(2, 0, b"bb", 2), (3, 0, b"ccc", 3)],
        );
        write_block(
            &mut memory[2 * BLOCK..],
            TP_STATUS_KERNEL,
            &[(4, 0, b"d", 1)],
        );
        let mut counters = SourceCounters::default();
        let mut seen = Vec::new();
        let mut ring = TpacketRing::new(memory, BLOCK, 3, 0).unwrap();
        let drained = ring
            .drain(&mut counters, &mut |packet: SourcePacket<'_>| {
                seen.push(packet.bytes.to_vec());
                Ok(())
            })
            .unwrap();
        let next = ring.next_block();
        drop(ring);
        assert_eq!(drained, 3);
        assert_eq!(seen, vec![b"a".to_vec(), b"bb".to_vec(), b"ccc".to_vec()]);
        assert_eq!(next, 2, "le parcours s'arrête au bloc tenu par le noyau");
        assert_eq!(
            [
                &memory[..BLOCK],
                &memory[BLOCK..2 * BLOCK],
                &memory[2 * BLOCK..]
            ]
            .map(status),
            [TP_STATUS_KERNEL; 3],
            "les blocs lus sont rendus au noyau"
        );
        assert_eq!((counters.packets, counters.bytes), (3, 6));
        // Le noyau rend le bloc 2 puis remplit le bloc 0 : l'anneau reboucle.
        put(
            &mut memory[2 * BLOCK..],
            BLOCK_STATUS_OFFSET,
            TP_STATUS_USER,
        );
        write_block(&mut memory[..BLOCK], TP_STATUS_USER, &[(5, 0, b"e", 1)]);
        seen.clear();
        let mut ring = TpacketRing::new(memory, BLOCK, 3, next).unwrap();
        ring.drain(&mut counters, &mut |packet: SourcePacket<'_>| {
            seen.push(packet.bytes.to_vec());
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, vec![b"d".to_vec(), b"e".to_vec()]);
        assert_eq!(ring.next_block(), 1);
    }

    #[test]
    fn a_malformed_or_refused_ring_block_is_handed_back_and_never_reread_x3() {
        const BLOCK: usize = 512;
        let mut words = vec![0u64; BLOCK * 2 / 8];
        let memory = as_bytes(&mut words);
        write_block(&mut memory[..BLOCK], TP_STATUS_USER, &[(1, 0, b"a", 1)]);
        put(&mut memory[..BLOCK], 20, 1 << 20);
        write_block(&mut memory[BLOCK..], TP_STATUS_USER, &[(2, 0, b"b", 1)]);
        let mut counters = SourceCounters::default();
        let mut ring = TpacketRing::new(memory, BLOCK, 2, 0).unwrap();
        let refused = ring.drain(&mut counters, &mut |_: SourcePacket<'_>| {
            Err("SINK_FULL".into())
        });
        let next = ring.next_block();
        drop(ring);
        assert_eq!(refused, Err("SINK_FULL".to_string()));
        assert_eq!(counters.malformed_blocks, 1);
        assert_eq!(next, 0, "deux blocs lus, l'anneau a rebouclé");
        assert_eq!(
            [&memory[..BLOCK], &memory[BLOCK..]].map(status),
            [TP_STATUS_KERNEL; 2]
        );
    }

    #[test]
    fn the_pcap_replay_source_yields_the_capture_packets_x3() {
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1/N3.pcapng");
        let expected = capture_pcap::read_capture(&fixture, "x3")
            .unwrap()
            .packets
            .into_iter()
            .map(|packet| {
                (
                    packet
                        .metadata
                        .timestamp
                        .unix_nanoseconds()
                        .unwrap_or_default(),
                    packet.metadata.original_length,
                    packet.data,
                )
            })
            .collect::<Vec<_>>();
        let mut source = PcapReplaySource::open(&fixture).unwrap().with_batch(7);
        let mut seen = Vec::new();
        let mut polls = 0usize;
        loop {
            let outcome = source
                .poll(Duration::ZERO, &mut |packet: SourcePacket<'_>| {
                    seen.push((
                        packet.timestamp_ns,
                        packet.original_length,
                        packet.bytes.to_vec(),
                    ));
                    Ok(())
                })
                .unwrap();
            match outcome {
                PollOutcome::Packets(count) => {
                    assert!(count <= 7);
                    polls += 1;
                }
                PollOutcome::Ended => break,
                PollOutcome::Idle => panic!("un rejeu n'est jamais inactif"),
            }
        }
        assert!(!expected.is_empty());
        assert_eq!(seen, expected);
        assert_eq!(polls, expected.len().div_ceil(7));
        let counters = source.counters();
        assert_eq!(counters.packets, expected.len() as u64);
        assert_eq!(
            counters.bytes,
            expected
                .iter()
                .map(|packet| u64::from(packet.1))
                .sum::<u64>()
        );
    }
}

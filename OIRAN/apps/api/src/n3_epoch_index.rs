//! X2b-2d (ordre #10 7325136321) — index d'un fichier d'époque N3 en ligne :
//! numéro d'arrivée d'un paquet (option `epb_packetid`) → rang de son bloc
//! dans le fichier, le seul numéro donné à tshark.
//!
//! En-têtes et options seulement, jamais les octets des paquets ; fichier et
//! blocs plafonnés. Tout fichier qui n'a pas exactement la forme attendue n'a
//! pas d'index : un bloc inconnu n'est pas sauté, tshark peut le compter.

use std::collections::BTreeMap;
use std::path::Path;

pub(crate) fn epoch_packet_rank(path: &Path, number: u64) -> Option<u64> {
    epoch_packet_ranks(path)?.get(&number).copied()
}

const MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_BLOCKS: usize = 131_072;
const MAX_BLOCK_BYTES: usize = 4 * 1024;

// Preuve : aucun index n'est lu.
fn epoch_packet_ranks(_path: &Path) -> Option<BTreeMap<u64, u64>> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use live_probe::n3_epoch_file::EpochPackets;
    use live_probe::packet_source::SourcePacket;

    const SECTION_BYTES: usize = 28;
    const INTERFACE_BYTES: usize = 32;

    /// Arrivées 1 à 5, paquets 2, 3 et 5 gardés, sur deux interfaces.
    fn epoch_file() -> Vec<u8> {
        let mut epoch = EpochPackets::new(vec![1, 147], 8);
        let bytes = [7_u8; 300];
        for number in 1..=5 {
            epoch.arrive();
            let packet = SourcePacket {
                timestamp_ns: 1_796_142_900_000_000_000 - i128::from(number),
                captured_length: 300,
                original_length: 300,
                bytes: &bytes,
            };
            if matches!(number, 2 | 3 | 5) {
                let interface = (number % 2) as u32;
                assert_eq!(epoch.keep(number, &packet, interface), Some(number));
            }
        }
        epoch.encode()
    }

    fn block(kind: u32, body: &[u8]) -> Vec<u8> {
        let total = (body.len() as u32 + 12).to_le_bytes();
        [&kind.to_le_bytes()[..], &total, body, &total].concat()
    }

    fn ranks(file: &[u8]) -> Option<Vec<(u64, u64)>> {
        let thread = std::thread::current().id();
        let name = format!("oiran-x2b2d-{}-{thread:?}.pcapng", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, file).unwrap();
        let ranks = epoch_packet_ranks(&path);
        std::fs::remove_file(&path).unwrap();
        ranks.map(|ranks| ranks.into_iter().collect())
    }

    /// Le fichier avec `extra` entre son premier et son deuxième paquet.
    fn with_block(extra: &[u8]) -> Vec<u8> {
        let mut file = epoch_file();
        let first = SECTION_BYTES + 2 * INTERFACE_BYTES;
        let length = u32::from_le_bytes(file[first + 4..first + 8].try_into().unwrap());
        let at = first + length as usize;
        file.splice(at..at, extra.iter().copied());
        file
    }

    fn whole() -> Option<Vec<(u64, u64)>> {
        Some(vec![(2, 1), (3, 2), (5, 3)])
    }

    #[test]
    fn an_arrival_number_gives_the_rank_of_its_block_x2b2d() {
        assert_eq!(ranks(&epoch_file()), whole());
        // Résolution de noms vide et statistiques : hors du rang.
        let names = block(4, &[0; 4]);
        assert_eq!(ranks(&with_block(&names)), whole());
        assert_eq!(ranks(&with_block(&block(5, &[0; 12]))), whole());
        // Un paquet sans numéro compte dans le rang.
        let mut unnumbered = [0_u8; 24];
        unnumbered[12] = 4;
        unnumbered[16] = 4;
        let shifted = Some(vec![(2, 1), (3, 3), (5, 4)]);
        assert_eq!(ranks(&with_block(&block(6, &unnumbered))), shifted);
    }

    #[test]
    fn a_duplicate_number_is_not_kept_x2b2d() {
        let file = epoch_file();
        let first = SECTION_BYTES + 2 * INTERFACE_BYTES;
        let length = u32::from_le_bytes(file[first + 4..first + 8].try_into().unwrap());
        let copy = file[first..first + length as usize].to_vec();
        // Le paquet 2 deux fois : lui seul est perdu, les rangs suivent.
        assert_eq!(ranks(&with_block(&copy)), Some(vec![(3, 3), (5, 4)]));
    }

    #[test]
    fn any_other_file_has_no_index_x2b2d() {
        let file = epoch_file();
        // Témoin : le refus vient bien de ce qui suit.
        assert_eq!(ranks(&file), whole());
        let mut other_interface = [0_u8; 20];
        other_interface[0] = 2;
        let mut wrong_length = [0_u8; 20];
        wrong_length[12] = 8;
        let twice = [5_u8, 0, 8, 0, 1, 0, 0, 0, 0, 0, 0, 0].repeat(2);
        let repeated = [&[0_u8; 20][..], &twice].concat();
        let large = vec![0_u8; MAX_BLOCK_BYTES];
        let mut refused = vec![
            ("vide", Vec::new()),
            ("bloc personnalisé", with_block(&block(0x0bad, &[0; 12]))),
            ("bloc local", with_block(&block(0x8000_0001, &[]))),
            ("paquet simple", with_block(&block(3, &[0; 4]))),
            ("deuxième section", with_block(&file[..SECTION_BYTES])),
            ("sans section", file[SECTION_BYTES..].to_vec()),
            ("interface", with_block(&block(6, &other_interface))),
            ("longueur de paquet", with_block(&block(6, &wrong_length))),
            ("deux numéros", with_block(&block(6, &repeated))),
            ("bloc trop long", with_block(&block(4, &large))),
            ("tronqué", file[..file.len() - 4].to_vec()),
            ("reste", [&file[..], &[0; 4]].concat()),
        ];
        let mut trailer = file.clone();
        *trailer.last_mut().unwrap() ^= 1;
        refused.push(("longueurs", trailer));
        for (name, file) in refused {
            assert_eq!(ranks(&file), None, "{name}");
        }
    }

    #[test]
    fn the_read_is_bounded_x2b2d() {
        let mut file = epoch_file();
        assert_eq!(ranks(&file), whole());
        let names = block(4, &[0; 4]);
        let room = MAX_BLOCKS - 6;
        file.extend(names.repeat(room));
        assert_eq!(ranks(&file), whole(), "au plafond de blocs");
        file.extend(&names);
        assert_eq!(ranks(&file), None, "un bloc de plus");
        let large = block(4, &[0; MAX_BLOCK_BYTES - 12]);
        let count = MAX_FILE_BYTES as usize / large.len();
        let file = [epoch_file(), large.repeat(count)].concat();
        assert_eq!(ranks(&file), None, "un fichier trop long");
    }
}

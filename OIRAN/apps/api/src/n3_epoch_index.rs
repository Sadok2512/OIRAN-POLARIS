//! X2b-2d (ordre #10 7325136321) — index d'un fichier d'époque N3 en ligne :
//! numéro d'arrivée d'un paquet (option `epb_packetid`) → rang de son bloc
//! dans le fichier, le seul numéro donné à tshark.
//!
//! En-têtes et options seulement, jamais les octets des paquets ; fichier et
//! blocs plafonnés. Le fichier doit nommer l'époque demandée (P16, commentaire
//! du SHB, à l'octet près). Tout fichier qui n'a pas exactement la forme
//! attendue n'a pas d'index : un bloc inconnu n'est pas sauté, tshark peut le
//! compter.

use live_probe::n3_epoch_file::{
    EPOCH_COMMENT_PREFIX, MAX_EPOCH_FILE_BLOCKS, MAX_EPOCH_FILE_BYTES,
};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

/// Taille d'un fichier d'époque : au-delà, pas d'index.
const MAX_FILE_BYTES: u64 = MAX_EPOCH_FILE_BYTES;
/// Blocs de toute sorte : au-delà, pas d'index.
const MAX_BLOCKS: usize = MAX_EPOCH_FILE_BLOCKS;
/// Un bloc porte au plus 128 octets de paquet et quelques options.
const MAX_BLOCK_BYTES: usize = 4 * 1024;

const SECTION: u32 = 0x0a0d_0d0a;
const INTERFACE: u32 = 1;
const NAME_RESOLUTION: u32 = 4;
const INTERFACE_STATISTICS: u32 = 5;
const ENHANCED_PACKET: u32 = 6;
const OPTION_END: u16 = 0;
const OPTION_COMMENT: u16 = 1;
const OPTION_PACKET_ID: u16 = 5;

/// Rang, à partir de 1, du bloc du paquet `number`. `None` : fichier sans
/// index, numéro absent ou porté par plusieurs blocs.
pub(crate) fn epoch_packet_rank(path: &Path, capture_id: &str, number: u64) -> Option<u64> {
    epoch_packet_ranks(path, capture_id)?.get(&number).copied()
}

fn epoch_packet_ranks(path: &Path, capture_id: &str) -> Option<BTreeMap<u64, u64>> {
    let file = File::open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
        return None;
    }
    let length = metadata.len();
    // Borné même si le fichier grossit pendant la lecture.
    let mut reader = BufReader::new(file.take(length));
    let mut position = 0;
    let mut blocks = 0;
    let mut interfaces = 0;
    let mut rank = 0;
    let mut seen = BTreeMap::<u64, Option<u64>>::new();
    while position < length {
        let header = read_bytes::<8>(&mut reader)?;
        let (kind, total) = (word(&header, 0)?, word(&header, 4)?);
        let size = usize::try_from(total).ok()?;
        blocks += 1;
        let first = blocks == 1;
        if size < 12
            || size % 4 != 0
            || size > MAX_BLOCK_BYTES
            || blocks > MAX_BLOCKS
            || first != (kind == SECTION)
        {
            return None;
        }
        let body = size - 12;
        match kind {
            SECTION => {
                let fixed = read_bytes::<16>(&mut reader)?;
                let left = body.checked_sub(16)?;
                let comment = single_option(&mut reader, left, OPTION_COMMENT)?;
                let named = comment
                    .as_deref()
                    .and_then(|text| text.strip_prefix(EPOCH_COMMENT_PREFIX.as_bytes()));
                if word(&fixed, 0)? != 0x1a2b_3c4d || named != Some(capture_id.as_bytes()) {
                    return None;
                }
            }
            INTERFACE => {
                interfaces += 1;
                skip(&mut reader, body)?;
            }
            NAME_RESOLUTION | INTERFACE_STATISTICS => skip(&mut reader, body)?,
            ENHANCED_PACKET => {
                rank += 1;
                let fixed = read_bytes::<20>(&mut reader)?;
                let captured = usize::try_from(word(&fixed, 12)?).ok()?;
                let padded = captured.checked_next_multiple_of(4)?;
                let options = body.checked_sub(20)?.checked_sub(padded)?;
                if word(&fixed, 0)? >= interfaces {
                    return None;
                }
                skip(&mut reader, padded)?;
                if let Some(number) = single_option(&mut reader, options, OPTION_PACKET_ID)? {
                    let number = u64::from_le_bytes(number.try_into().ok()?);
                    seen.entry(number)
                        .and_modify(|rank| *rank = None)
                        .or_insert(Some(rank));
                }
            }
            _ => return None,
        }
        let trailer = read_bytes::<4>(&mut reader)?;
        if word(&trailer, 0)? != total {
            return None;
        }
        position += u64::from(total);
    }
    (blocks > 0 && position == length).then(|| {
        seen.into_iter()
            .filter_map(|(number, rank)| Some((number, rank?)))
            .collect()
    })
}

/// Lit les options d'un bloc, sur `left` octets exactement, et rend la valeur
/// de `wanted`. `None` : options malformées, ou `wanted` en double ;
/// `Some(None)` : absente.
fn single_option(reader: &mut impl Read, mut left: usize, wanted: u16) -> Option<Option<Vec<u8>>> {
    let mut found = None;
    while left > 0 {
        let header = read_bytes::<4>(reader)?;
        left = left.checked_sub(4)?;
        let code = u16::from_le_bytes([header[0], header[1]]);
        let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
        let padded = length.next_multiple_of(4);
        left = left.checked_sub(padded)?;
        match code {
            OPTION_END if length == 0 && left == 0 => {}
            OPTION_END => return None,
            _ if code == wanted && found.is_none() => {
                // Borné par la taille du bloc.
                let mut value = vec![0_u8; length];
                reader.read_exact(&mut value).ok()?;
                skip(reader, padded - length)?;
                found = Some(value);
            }
            _ if code == wanted => return None,
            _ => skip(reader, padded)?,
        }
    }
    Some(found)
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    let raw = bytes.get(at..at + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(raw))
}

fn read_bytes<const N: usize>(reader: &mut impl Read) -> Option<[u8; N]> {
    let mut bytes = [0; N];
    reader.read_exact(&mut bytes).ok()?;
    Some(bytes)
}

fn skip(reader: &mut impl Read, bytes: usize) -> Option<()> {
    let wanted = bytes as u64;
    let copied = std::io::copy(&mut reader.take(wanted), &mut std::io::sink()).ok()?;
    (copied == wanted).then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use live_probe::n3_epoch_file::EpochPackets;
    use live_probe::packet_source::SourcePacket;

    const EPOCH_ID: &str = "n3:oiran-vprobe-n3-01:20261201T163500Z";
    const INTERFACE_BYTES: usize = 32;

    fn section_bytes(file: &[u8]) -> usize {
        u32::from_le_bytes(file[4..8].try_into().unwrap()) as usize
    }

    /// Arrivées 1 à 5, paquets 2, 3 et 5 gardés, sur deux interfaces.
    fn epoch_file() -> Vec<u8> {
        let mut epoch = EpochPackets::new(EPOCH_ID, vec![1, 147], 8);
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
        ranks_of(file, EPOCH_ID)
    }

    fn ranks_of(file: &[u8], capture_id: &str) -> Option<Vec<(u64, u64)>> {
        let thread = std::thread::current().id();
        let name = format!("oiran-x2b2d-{}-{thread:?}.pcapng", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, file).unwrap();
        let ranks = epoch_packet_ranks(&path, capture_id);
        std::fs::remove_file(&path).unwrap();
        ranks.map(|ranks| ranks.into_iter().collect())
    }

    /// Le fichier avec `extra` entre son premier et son deuxième paquet.
    fn with_block(extra: &[u8]) -> Vec<u8> {
        let mut file = epoch_file();
        let first = section_bytes(&file) + 2 * INTERFACE_BYTES;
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
        let first = section_bytes(&file) + 2 * INTERFACE_BYTES;
        let length = u32::from_le_bytes(file[first + 4..first + 8].try_into().unwrap());
        let copy = file[first..first + length as usize].to_vec();
        // Le paquet 2 deux fois : lui seul est perdu, les rangs suivent.
        assert_eq!(ranks(&with_block(&copy)), Some(vec![(3, 3), (5, 4)]));
    }

    #[test]
    fn any_other_file_has_no_index_x2b2d() {
        let file = epoch_file();
        let section = section_bytes(&file);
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
            ("deuxième section", with_block(&file[..section])),
            ("sans section", file[section..].to_vec()),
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

    /// X2b-4c — le plus grand fichier permis par défaut se lit en entier, et
    /// sa taille est celle que la configuration calcule.
    #[test]
    fn the_largest_default_epoch_file_is_readable_x2b4c() {
        let kept = live_probe::n3_inline::InlineN3Limits::default().max_kept_packets;
        let id = format!("n3:{}:20261201T163500Z", "probe-".repeat(10) + "abc");
        assert!(event_schema::valid_inline_n3_capture_id(&id));
        let mut epoch = EpochPackets::new(&id, vec![1; 16], kept);
        let bytes = [7_u8; 300];
        let packet = SourcePacket {
            timestamp_ns: 1_796_142_900_000_000_000,
            captured_length: 300,
            original_length: 300,
            bytes: &bytes,
        };
        for number in 1..=kept as u64 + 1 {
            epoch.arrive();
            epoch.keep(number, &packet, 15);
        }
        assert_eq!((epoch.len(), epoch.refused()), (kept, 1));
        let file = epoch.encode();
        let bound = live_probe::n3_epoch_file::max_epoch_file_bytes(16, kept);
        assert!(file.len() as u64 <= bound && bound <= MAX_FILE_BYTES);
        assert!(bound - (file.len() as u64) < 16, "{} {bound}", file.len());
        assert_eq!(ranks_of(&file, &id).map(|ranks| ranks.len()), Some(kept));
    }

    /// Le fichier, les options de son SHB remplacées par `options`.
    fn with_section_options(options: &[u8]) -> Vec<u8> {
        let file = epoch_file();
        let section = block(0x0a0d_0d0a, &[&file[8..24], options].concat());
        [&section[..], &file[section_bytes(&file)..]].concat()
    }

    fn comment(text: &str) -> Vec<u8> {
        let mut option = vec![1, 0, text.len() as u8, 0];
        option.extend_from_slice(text.as_bytes());
        option.resize(option.len().next_multiple_of(4), 0);
        option
    }

    /// X2b-4b (P16) — un fichier n'est lu que pour l'époque qu'il nomme, à
    /// l'octet près.
    #[test]
    fn a_file_is_read_only_for_the_epoch_it_names_x2b4b() {
        let named = format!("oiran-n3-epoch={EPOCH_ID}");
        let end = [0_u8; 4];
        // Témoin, et une autre option de section.
        assert_eq!(ranks(&epoch_file()), whole());
        let hardware = [&[2, 0, 2, 0, b'x', b'x', 0, 0][..], &comment(&named), &end].concat();
        assert_eq!(ranks(&with_section_options(&hardware)), whole());
        let other = "n3:oiran-vprobe-n3-01:20261201T163600Z";
        assert_eq!(ranks_of(&epoch_file(), other), None, "autre époque");
        let twice = [comment(&named), comment(&named)].concat();
        for (name, options) in [
            ("sans option", Vec::new()),
            ("sans commentaire", end.to_vec()),
            ("deux fois", twice),
            ("sans préfixe", comment(EPOCH_ID)),
            ("autre préfixe", comment(&named.replace("epoch", "Epoch"))),
            ("espace", comment(&format!("{named} "))),
            ("zéro final", comment(&format!("{named}\0"))),
            ("époque vide", comment("oiran-n3-epoch=")),
        ] {
            let options = [&options[..], &end].concat();
            assert_eq!(ranks(&with_section_options(&options)), None, "{name}");
        }
        let after_end = [&end[..], &comment(&named)].concat();
        assert_eq!(ranks(&with_section_options(&after_end)), None, "fin");
        let long = [1, 0, 255, 0, 0, 0, 0, 0];
        assert_eq!(ranks(&with_section_options(&long)), None, "longueur");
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

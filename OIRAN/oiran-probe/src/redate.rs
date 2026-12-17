//! 0.4.5 (Analyzer 2.67.67-a, cœur OIRAN-POLARIS #16 7754164385, point 1) —
//! redatation d'un ensemble de captures pour l'anneau d'un test.
//!
//! Au lab, l'anneau du runbook R1 rejoue des pcaps datés (24/10 et 20/11) ;
//! la rétention du jeu (`OIRAN_DATASET_RETENTION_DAYS`, juge l'âge d'une
//! capture sur l'horodatage de ses paquets) les archivait dans la publication
//! même qui les ingérait (7814493672). Comme les fixtures des gardes
//! (S9 bis, `redate_pcapng_to_now` de l'API), l'anneau est redaté :
//!
//! - UN décalage, en secondes entières, pour TOUS les fichiers d'un appel :
//!   le dernier paquet de l'ensemble tombe à `now`. Les écarts entre paquets,
//!   et entre fichiers (N2, N3, N4 d'une même capture), sont conservés
//!   exactement, quelle que soit la résolution ;
//! - seuls les champs d'horodatage des paquets changent : tout autre octet
//!   (en-têtes, options, données) est conservé ;
//! - pcap classique (µs ou ns, deux boutismes) et pcapng (EPB, et l'ancien
//!   Packet Block ; résolution `if_tsresol` par interface, boutisme par
//!   section) ;
//! - tout ou rien : un fichier illisible, tronqué ou d'un format inconnu fait
//!   échouer l'appel AVANT toute écriture ; chaque fichier est remplacé par
//!   renommage atomique d'une copie sœur, ses permissions conservées ;
//! - jamais dans le passé : un ensemble déjà postérieur à `now` n'est pas
//!   décalé (décalage 0).

use std::path::{Path, PathBuf};

/// Un champ d'horodatage d'un paquet : position, et forme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    /// pcap classique : secondes u32 à `at`.
    Classic { at: usize, little: bool },
    /// pcapng : 64 bits (haut puis bas) à `at`, `units` unités par seconde.
    Next { at: usize, little: bool, units: u64 },
}

const PCAP_MAGIC_MICROS: u32 = 0xA1B2_C3D4;
const PCAP_MAGIC_NANOS: u32 = 0xA1B2_3C4D;
const PCAPNG_SECTION: u32 = 0x0A0D_0D0A;
const PCAPNG_BYTE_ORDER: u32 = 0x1A2B_3C4D;

fn u32_at(bytes: &[u8], at: usize, little: bool) -> Result<u32, String> {
    let raw: [u8; 4] = bytes
        .get(at..at + 4)
        .ok_or_else(|| format!("truncated at byte {at}"))?
        .try_into()
        .map_err(|_| format!("truncated at byte {at}"))?;
    Ok(if little { u32::from_le_bytes(raw) } else { u32::from_be_bytes(raw) })
}

fn u16_at(bytes: &[u8], at: usize, little: bool) -> Result<u16, String> {
    let raw: [u8; 2] = bytes
        .get(at..at + 2)
        .ok_or_else(|| format!("truncated at byte {at}"))?
        .try_into()
        .map_err(|_| format!("truncated at byte {at}"))?;
    Ok(if little { u16::from_le_bytes(raw) } else { u16::from_be_bytes(raw) })
}

fn classic_slots(bytes: &[u8], little: bool) -> Result<Vec<Slot>, String> {
    let mut slots = Vec::new();
    let mut pos = 24usize;
    while pos < bytes.len() {
        if pos + 16 > bytes.len() {
            return Err(format!("truncated record header at byte {pos}"));
        }
        let included = u32_at(bytes, pos + 8, little)? as usize;
        let end = pos + 16 + included;
        if end > bytes.len() {
            return Err(format!("truncated record at byte {pos}"));
        }
        slots.push(Slot::Classic { at: pos, little });
        pos = end;
    }
    Ok(slots)
}

fn next_slots(bytes: &[u8]) -> Result<Vec<Slot>, String> {
    let mut slots = Vec::new();
    let mut little = true;
    let mut resolutions: Vec<u64> = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if pos + 12 > bytes.len() {
            return Err(format!("truncated block at byte {pos}"));
        }
        let raw_type = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
        if raw_type == PCAPNG_SECTION {
            little = match u32::from_le_bytes(bytes[pos + 8..pos + 12].try_into().unwrap()) {
                PCAPNG_BYTE_ORDER => true,
                value if value.swap_bytes() == PCAPNG_BYTE_ORDER => false,
                _ => return Err(format!("bad byte-order magic at byte {pos}")),
            };
            resolutions.clear();
        }
        let block_type = u32_at(bytes, pos, little)?;
        let length = u32_at(bytes, pos + 4, little)? as usize;
        if length < 12 || length % 4 != 0 || pos + length > bytes.len() {
            return Err(format!("bad block length {length} at byte {pos}"));
        }
        if u32_at(bytes, pos + length - 4, little)? as usize != length {
            return Err(format!("trailing length mismatch at byte {pos}"));
        }
        match block_type {
            1 => {
                let mut units = 1_000_000u64;
                let mut option = pos + 16;
                while option + 4 <= pos + length - 4 {
                    let code = u16_at(bytes, option, little)?;
                    let option_length = usize::from(u16_at(bytes, option + 2, little)?);
                    if code == 0 {
                        break;
                    }
                    if code == 9 && option_length >= 1 {
                        let value = bytes[option + 4];
                        units = if value & 0x80 == 0 {
                            10u64.checked_pow(u32::from(value)).ok_or("if_tsresol out of range")?
                        } else {
                            1u64.checked_shl(u32::from(value & 0x7f)).ok_or("if_tsresol out of range")?
                        };
                    }
                    option += 4 + ((option_length + 3) & !3);
                }
                resolutions.push(units);
            }
            // EPB, et l'ancien Packet Block : horodatage à +12 dans les deux.
            2 | 6 => {
                if length < 28 {
                    return Err(format!("short packet block at byte {pos}"));
                }
                let interface = if block_type == 6 {
                    u32_at(bytes, pos + 8, little)? as usize
                } else {
                    usize::from(u16_at(bytes, pos + 8, little)?)
                };
                let units = *resolutions
                    .get(interface)
                    .ok_or_else(|| format!("packet block before its interface at byte {pos}"))?;
                slots.push(Slot::Next { at: pos + 12, little, units });
            }
            _ => {}
        }
        pos += length;
    }
    Ok(slots)
}

fn slots(bytes: &[u8]) -> Result<Vec<Slot>, String> {
    if bytes.len() < 24 {
        return Err("not a capture (shorter than a header)".into());
    }
    let magic_le = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    match magic_le {
        PCAP_MAGIC_MICROS | PCAP_MAGIC_NANOS => classic_slots(bytes, true),
        value if value.swap_bytes() == PCAP_MAGIC_MICROS || value.swap_bytes() == PCAP_MAGIC_NANOS => {
            classic_slots(bytes, false)
        }
        PCAPNG_SECTION => next_slots(bytes),
        _ => Err("unknown capture format".into()),
    }
}

fn seconds_of(bytes: &[u8], slot: Slot) -> u64 {
    match slot {
        Slot::Classic { at, little } => u64::from(u32_at(bytes, at, little).unwrap()),
        Slot::Next { at, little, units } => {
            let raw = (u64::from(u32_at(bytes, at, little).unwrap()) << 32)
                | u64::from(u32_at(bytes, at + 4, little).unwrap());
            raw / units
        }
    }
}

/// L'horodatage, en secondes, du paquet le plus récent ; `None` sans paquet.
pub fn latest_packet_s(bytes: &[u8]) -> Result<Option<u64>, String> {
    Ok(slots(bytes)?.into_iter().map(|slot| seconds_of(bytes, slot)).max())
}

/// Les octets de la capture, chaque paquet avancé de `shift_s` secondes.
pub fn shift_packets(bytes: &[u8], shift_s: u64) -> Result<Vec<u8>, String> {
    let slots = slots(bytes)?;
    let mut out = bytes.to_vec();
    for slot in slots {
        match slot {
            Slot::Classic { at, little } => {
                let seconds = u64::from(u32_at(bytes, at, little)?) + shift_s;
                let seconds = u32::try_from(seconds).map_err(|_| "shifted timestamp beyond 2106".to_string())?;
                let raw = if little { seconds.to_le_bytes() } else { seconds.to_be_bytes() };
                out[at..at + 4].copy_from_slice(&raw);
            }
            Slot::Next { at, little, units } => {
                let raw = (u64::from(u32_at(bytes, at, little)?) << 32) | u64::from(u32_at(bytes, at + 4, little)?);
                let raw = shift_s
                    .checked_mul(units)
                    .and_then(|delta| raw.checked_add(delta))
                    .ok_or_else(|| "shifted timestamp overflows".to_string())?;
                let (high, low) = ((raw >> 32) as u32, raw as u32);
                let (high, low) = if little {
                    (high.to_le_bytes(), low.to_le_bytes())
                } else {
                    (high.to_be_bytes(), low.to_be_bytes())
                };
                out[at..at + 4].copy_from_slice(&high);
                out[at + 4..at + 8].copy_from_slice(&low);
            }
        }
    }
    Ok(out)
}

/// Ce qu'un appel a fait (sans chemin ni contenu).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedateReport {
    pub files: usize,
    pub packets: usize,
    pub latest_before_s: Option<u64>,
    pub shift_s: u64,
}

/// Redate `paths` ensemble : un seul décalage, le dernier paquet de
/// l'ensemble à `now_s`. Tout est lu et calculé avant la première écriture.
pub fn redate_files(paths: &[PathBuf], now_s: u64) -> Result<RedateReport, String> {
    if paths.is_empty() {
        return Err("no file to redate".into());
    }
    let mut loaded = Vec::with_capacity(paths.len());
    let mut latest: Option<u64> = None;
    let mut packets = 0usize;
    for path in paths {
        let bytes = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
        let count = slots(&bytes).map_err(|error| format!("{}: {error}", path.display()))?.len();
        packets += count;
        if let Some(file_latest) = latest_packet_s(&bytes).map_err(|error| format!("{}: {error}", path.display()))? {
            latest = Some(latest.map_or(file_latest, |value: u64| value.max(file_latest)));
        }
        loaded.push(bytes);
    }
    let shift_s = latest.map_or(0, |value| now_s.saturating_sub(value));
    let mut shifted = Vec::with_capacity(loaded.len());
    for (path, bytes) in paths.iter().zip(&loaded) {
        shifted.push(shift_packets(bytes, shift_s).map_err(|error| format!("{}: {error}", path.display()))?);
    }
    for (path, bytes) in paths.iter().zip(shifted) {
        replace(path, &bytes)?;
    }
    Ok(RedateReport { files: paths.len(), packets, latest_before_s: latest, shift_s })
}

fn replace(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let name = path.file_name().and_then(|name| name.to_str()).ok_or_else(|| format!("{}: no file name", path.display()))?;
    let temporary = path.with_file_name(format!(".{name}.redate.tmp"));
    let permissions = std::fs::metadata(path).map_err(|error| format!("{}: {error}", path.display()))?.permissions();
    let write = || -> std::io::Result<()> {
        use std::io::Write;
        let mut file = std::fs::File::create(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::set_permissions(&temporary, permissions.clone())?;
        std::fs::rename(&temporary, path)
    };
    write().map_err(|error| {
        let _ = std::fs::remove_file(&temporary);
        format!("{}: {error}", path.display())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workspace() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
    }

    /// Les octets qui diffèrent sont tous dans des champs d'horodatage.
    fn only_timestamps_differ(before: &[u8], after: &[u8]) {
        assert_eq!(before.len(), after.len());
        let mut allowed = std::collections::BTreeSet::new();
        for slot in slots(before).unwrap() {
            let (at, width) = match slot {
                Slot::Classic { at, .. } => (at, 4),
                Slot::Next { at, .. } => (at, 8),
            };
            allowed.extend(at..at + width);
        }
        for (index, (left, right)) in before.iter().zip(after).enumerate() {
            if left != right {
                assert!(allowed.contains(&index), "octet {index} changé hors horodatage");
            }
        }
    }

    fn all_seconds(bytes: &[u8]) -> Vec<u64> {
        slots(bytes).unwrap().into_iter().map(|slot| seconds_of(bytes, slot)).collect()
    }

    /// L'anneau du runbook R1 : N2, N3, N4 de référence (pcapng, ns) redatés
    /// ensemble, puis SBI et N2 `nas_scope` (pcap classique) ensemble. Le
    /// dernier paquet de chaque ensemble est à `now`, chaque écart est
    /// conservé, entre paquets d'un fichier comme entre fichiers.
    #[test]
    fn the_runbook_ring_is_redated_as_one_set_2_67_67a() {
        let now = 1_797_500_000u64;
        let root = std::env::temp_dir().join(format!("oiran-redate-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        for (set, files) in [
            (
                "datasets/OIRAN_5G_PDU_SESSION_DATA_V1",
                vec!["N2.pcapng", "N3.pcapng", "N4.pcapng"],
            ),
            ("oiran-probe/tests/fixtures/nas_scope", vec!["SBI.pcap", "N2.pcap"]),
        ] {
            let originals: Vec<Vec<u8>> = files.iter().map(|file| std::fs::read(workspace().join(set).join(file)).unwrap()).collect();
            let paths: Vec<PathBuf> = files.iter().map(|file| root.join(file)).collect();
            for (path, bytes) in paths.iter().zip(&originals) {
                std::fs::write(path, bytes).unwrap();
            }
            let latest = originals.iter().filter_map(|bytes| latest_packet_s(bytes).unwrap()).max().unwrap();
            assert!(latest < now - 7 * 86_400, "les fixtures sont plus vieilles qu'une rétention de 7 jours");
            let report = redate_files(&paths, now).unwrap();
            assert_eq!(report.shift_s, now - latest);
            assert_eq!(report.latest_before_s, Some(latest));
            assert_eq!(report.files, files.len());
            let mut after_latest = 0;
            for (path, before) in paths.iter().zip(&originals) {
                let after = std::fs::read(path).unwrap();
                only_timestamps_differ(before, &after);
                let (old, new) = (all_seconds(before), all_seconds(&after));
                assert_eq!(old.len(), new.len());
                assert!(!old.is_empty());
                for (old, new) in old.iter().zip(&new) {
                    assert_eq!(new - old, report.shift_s, "même décalage pour chaque paquet");
                }
                after_latest = after_latest.max(latest_packet_s(&after).unwrap().unwrap());
            }
            assert_eq!(after_latest, now, "le dernier paquet de l'ensemble est à maintenant");
            assert_eq!(report.packets, originals.iter().map(|bytes| slots(bytes).unwrap().len()).sum::<usize>());
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Sous-seconde conservée (pcapng ns) ; jamais de décalage vers le passé ;
    /// un fichier invalide fait échouer l'appel sans rien écrire.
    #[test]
    fn redating_keeps_fractions_never_goes_back_and_is_all_or_nothing_2_67_67a() {
        let original = std::fs::read(workspace().join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1/N2.pcapng")).unwrap();
        let shifted = shift_packets(&original, 1_000).unwrap();
        for (before, after) in slots(&original).unwrap().into_iter().zip(slots(&shifted).unwrap()) {
            let raw = |bytes: &[u8], slot: Slot| match slot {
                Slot::Next { at, little, .. } => (u64::from(u32_at(bytes, at, little).unwrap()) << 32) | u64::from(u32_at(bytes, at + 4, little).unwrap()),
                Slot::Classic { .. } => unreachable!(),
            };
            let Slot::Next { units, .. } = before else { unreachable!() };
            assert_eq!(raw(&shifted, after) - raw(&original, before), 1_000 * units);
            assert_eq!(raw(&shifted, after) % units, raw(&original, before) % units, "sous-seconde conservée");
        }
        let root = std::env::temp_dir().join(format!("oiran-redate-b-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let good = root.join("good.pcapng");
        std::fs::write(&good, &original).unwrap();
        let latest = latest_packet_s(&original).unwrap().unwrap();
        let report = redate_files(std::slice::from_ref(&good), latest - 10).unwrap();
        assert_eq!(report.shift_s, 0, "déjà postérieur à now : pas de décalage");
        assert_eq!(std::fs::read(&good).unwrap(), original);
        let bad = root.join("bad.pcapng");
        std::fs::write(&bad, &original[..original.len() - 3]).unwrap();
        assert!(redate_files(&[good.clone(), bad.clone()], latest + 86_400).is_err());
        assert_eq!(std::fs::read(&good).unwrap(), original, "rien n'est écrit si un fichier est invalide");
        let unknown = root.join("unknown.pcap");
        std::fs::write(&unknown, [0u8; 64]).unwrap();
        assert!(redate_files(&[unknown], latest).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }
}

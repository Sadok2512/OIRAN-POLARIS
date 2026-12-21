//! 2.67.65 (cœur OIRAN-POLARIS #14 7699707754) — de bout en bout, avec le vrai
//! binaire `oiran-api` et un gestionnaire de services joué par le test : un UE
//! authentifié avant le redémarrage reste déchiffré après, sans qu'aucune clé
//! n'apparaisse dans un fichier, le journal ou les events.
//!
//! Paquets fabriqués : ceux de la garde de la sonde (`nas_scope`, RFC 5737,
//! vecteur public srsRAN).

use std::fs;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const K_SEAF: &str = "6c50bfa5f32a89ade1ee6c707de6dcfea0790afb6d14f9e55943aeda58334548";
const DECIPHERED: &str = "Configuration Update Command";

fn files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in fs::read_dir(root).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() { out.extend(files(&path)) } else { out.push(path) }
    }
    out
}

fn until(what: &str, journal: &Path, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < deadline, "{what}\n{}", fs::read_to_string(journal).unwrap_or_default());
        std::thread::sleep(Duration::from_millis(100));
    }
}

struct Service {
    root: PathBuf,
    source: PathBuf,
    journal: PathBuf,
    notify: UnixDatagram,
    child: Option<Child>,
}

impl Service {
    fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!("oiran-nas-handoff-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for directory in ["workspace/runtime/derived", "workspace/runtime/lte-evidence", "workspace/runtime/lte-evidence-inbox", "workspace/captures", "source/SBI", "source/N2"] {
            fs::create_dir_all(root.join(directory)).unwrap();
        }
        let root = root.canonicalize().unwrap();
        let key = root.join("pseudonym.key");
        fs::write(&key, [0x42u8; 32]).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let notify = UnixDatagram::bind(root.join("notify")).unwrap();
        notify.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let source = root.join("source");
        fs::write(
            root.join("polaris.toml"),
            format!("[[probes]]\nid = \"lab-a\"\nlocal = true\nengine = \"pcap_rotating\"\nsource_root = {source:?}\n"),
        )
        .unwrap();
        Service { journal: root.join("journal"), source, notify, child: None, root }
    }

    fn start(&mut self, inherited: Option<OwnedFd>) {
        let workspace = self.root.join("workspace");
        let journal = fs::OpenOptions::new().create(true).append(true).open(&self.journal).unwrap();
        // `exec` garde le PID du shell : c'est lui que systemd annonce.
        let mut command = Command::new("sh");
        command
            .arg("-c")
            .arg("[ -n \"$LISTEN_FDS\" ] && export LISTEN_PID=$$; exec \"$0\"")
            .arg(env!("CARGO_BIN_EXE_oiran-api"))
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("NOTIFY_SOCKET", self.root.join("notify"))
            .env("OIRAN_API_BIND", "127.0.0.1:0")
            .env("OIRAN_WORKSPACE", &workspace)
            .env("POLARIS_CONFIG", self.root.join("polaris.toml"))
            .env("OIRAN_PSEUDONYM_KEY_PATH", self.root.join("pseudonym.key"))
            .env("OIRAN_CAPTURE_ROOT", workspace.join("captures"))
            .env("OIRAN_SYNTHETIC_ROOT", workspace.join("runtime/synthetic"))
            .env("OIRAN_DASHBOARD_STORE_PATH", workspace.join("runtime/dashboards/store.json"))
            .env("OIRAN_IDENTITY_VAULT_PATH", workspace.join("runtime/vault/vault.json"))
            .env("OIRAN_CELL_REFERENCE_ROOT", workspace.join("runtime/cells"))
            .env("OIRAN_DERIVED_IMPORT_ROOT", workspace.join("runtime/derived"))
            .env("OIRAN_CONTINUOUS_IMPORT_ENABLED", "1")
            .env("OIRAN_CONTINUOUS_IMPORT_SOURCE", &self.source)
            // 2.67.70-d (C1) — répertoire vTAP du worker local, s'il existe.
            .env("OIRAN_VTAP_OUT_DIRS", self.root.join("vtap"))
            .stdin(Stdio::null())
            .stdout(journal.try_clone().unwrap())
            .stderr(journal);
        if let Some(fd) = &inherited {
            command.env("LISTEN_FDS", "1").env("LISTEN_FDNAMES", "oiran-nas-contexts");
            let fd = fd.as_raw_fd();
            unsafe {
                command.pre_exec(move || {
                    if fd == 3 {
                        libc::fcntl(3, libc::F_SETFD, 0);
                    } else if libc::dup2(fd, 3) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        self.child = Some(command.spawn().unwrap());
        drop(inherited);
    }

    /// Un message de notification et son descripteur éventuel.
    fn notification(&self) -> Option<(String, Option<OwnedFd>)> {
        let mut text = [0u8; 4096];
        let mut control = [0u64; 8];
        let mut part = libc::iovec { iov_base: text.as_mut_ptr().cast(), iov_len: text.len() };
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &mut part;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = std::mem::size_of_val(&control) as _;
        let length = unsafe { libc::recvmsg(self.notify.as_raw_fd(), &mut message, libc::MSG_CMSG_CLOEXEC) };
        if length < 0 {
            return None;
        }
        let header = unsafe { libc::CMSG_FIRSTHDR(&message) };
        let fd = (!header.is_null()).then(|| unsafe {
            let mut fd: RawFd = -1;
            std::ptr::copy_nonoverlapping(libc::CMSG_DATA(header).cast(), &mut fd, 1);
            OwnedFd::from_raw_fd(fd)
        });
        Some((String::from_utf8(text[..length as usize].to_vec()).unwrap(), fd))
    }

    /// SIGTERM, comme `systemctl restart` ; rend le descripteur déposé.
    fn terminate(&mut self) -> Option<OwnedFd> {
        let mut child = self.child.take().unwrap();
        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
        let (mut stored, mut barrier) = (None, false);
        while let Some((state, fd)) = self.notification() {
            if state.starts_with("FDSTORE=1\n") {
                assert!(state.contains("FDNAME=oiran-nas-contexts"));
                stored = fd;
            } else if state == "BARRIER=1" {
                // Le processus attend que nous ayons tout traité.
                assert!(child.try_wait().unwrap().is_none(), "still alive until the barrier is released");
                barrier = true;
                drop(fd);
                break;
            }
        }
        assert!(child.wait().unwrap().success());
        assert_eq!(barrier, stored.is_some(), "the exit waits for the service manager");
        stored
    }

    fn feed(&self, plane: &str, seq: u64, bytes: &[u8]) {
        let low = plane.to_ascii_lowercase();
        fs::write(self.source.join(plane).join(format!("{low}_20261212T000000Z_{seq:05}_20261212000000.pcapng")), bytes).unwrap();
        use std::io::Write;
        let mut closures = fs::OpenOptions::new().create(true).append(true).open(self.source.join("capture-rotation.jsonl")).unwrap();
        writeln!(closures, "{{\"timestamp\":\"2026-12-12T00:00:00Z\",\"interface\":\"br-oiran-{low}\",\"plane\":\"{low}\",\"exit_code\":0,\"packets_captured\":0,\"packets_dropped\":0}}").unwrap();
    }

    /// Messages NAS `name` des events publiés, une fois par event.
    fn published(&self, name: &str) -> usize {
        let shards = self.root.join("workspace/captures/continuous-lab-import/dataset/event-shards");
        let mut seen = std::collections::BTreeSet::new();
        for path in files(&shards) {
            for line in fs::read_to_string(&path).unwrap_or_default().lines() {
                let event: serde_json::Value = serde_json::from_str(line).unwrap_or_default();
                if event["protocol"] == "NAS-5GMM" && event["message_name"].as_str().is_some_and(|message| message.contains(name)) {
                    seen.insert(event["event_id"].to_string());
                }
            }
        }
        seen.len()
    }

    fn journaled(&self, event: &str) -> Vec<serde_json::Value> {
        fs::read_to_string(&self.journal)
            .unwrap()
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|line| line["event"] == event)
            .collect()
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn fixture(plane: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../oiran-probe/tests/fixtures/nas_scope").join(format!("{plane}.pcap"));
    fs::read(path).unwrap()
}

/// Le seul message chiffré du fichier N2 : son dernier paquet, plus tard.
fn last_packet(pcap: &[u8], later: u32) -> Vec<u8> {
    let (mut at, mut last) = (24, 24);
    while at < pcap.len() {
        last = at;
        at += 16 + u32::from_le_bytes(pcap[at + 8..at + 12].try_into().unwrap()) as usize;
    }
    let mut out = pcap[..24].to_vec();
    out.extend(&pcap[last..]);
    let seconds = u32::from_le_bytes(out[24..28].try_into().unwrap()) + later;
    out[24..28].copy_from_slice(&seconds.to_le_bytes());
    out
}

/// 300 messages chiffrés du même UE dans un segment (NAS COUNT 2 à 301) : des
/// Configuration Update Command chiffrés avec la clé dérivée de la K_SEAF
/// fabriquée, à la place de celui de la fixture.
fn chatty_segment(n2: &[u8]) -> Vec<u8> {
    let single = last_packet(n2, 60)[24..].to_vec();
    let mut out = n2[..24].to_vec();
    for (index, line) in include_str!("fixtures/nas_scope/ciphered_300.hex").lines().enumerate() {
        let nas: Vec<u8> = (0..line.len()).step_by(2).map(|at| u8::from_str_radix(&line[at..at + 2], 16).unwrap()).collect();
        let mut packet = single.clone();
        let at = packet.windows(2).rposition(|window| window == [0x7e, 0x02]).unwrap();
        packet[at..at + nas.len()].copy_from_slice(&nas);
        packet[TSN..TSN + 4].copy_from_slice(&(100 + index as u32).to_be_bytes());
        out.extend(packet);
    }
    out
}

/// Place du TSN dans un enregistrement pcap : en-têtes pcap, Ethernet, IPv4,
/// SCTP, puis le début du chunk DATA.
const TSN: usize = 16 + 14 + 20 + 12 + 4;

/// Un segment N2 long à décoder : un second UE s'enregistre au début, puis le
/// message chiffré du premier, répété.
fn long_segment(n2: &[u8]) -> Vec<u8> {
    let first = 16 + u32::from_le_bytes(n2[32..36].try_into().unwrap()) as usize;
    let mut registration = n2[24..24 + first].to_vec();
    let ran_ue = [0x00, 0x55, 0x00, 0x02, 0x00, 0x07];
    let at = registration.windows(6).position(|window| window == ran_ue).unwrap();
    registration[at + 5] = 0x08;
    let repeated = last_packet(n2, 60)[24..].to_vec();
    let mut out = n2[..24].to_vec();
    out.extend(registration);
    // Le numéro TSN change : sinon ce serait une retransmission.
    for tsn in 100..30_000u32 {
        let mut packet = repeated.clone();
        packet[TSN..TSN + 4].copy_from_slice(&tsn.to_be_bytes());
        out.extend(packet);
    }
    out
}

fn no_key_in(name: &str, bytes: &[u8]) {
    let raw: Vec<u8> = (0..K_SEAF.len()).step_by(2).map(|at| u8::from_str_radix(&K_SEAF[at..at + 2], 16).unwrap()).collect();
    assert!(!bytes.windows(16).any(|window| window == &raw[..16] || window == &raw[16..]), "{name}: raw key");
    let text = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    for at in 0..=K_SEAF.len() - 16 {
        assert!(!text.contains(&K_SEAF[at..at + 16]), "{name}: key fragment");
    }
}

fn has_swap() -> bool {
    let meminfo = fs::read_to_string("/proc/meminfo").unwrap();
    !meminfo.lines().any(|line| line.starts_with("SwapTotal:") && line.split_whitespace().nth(1) == Some("0"))
}

/// Arrêté pendant une publication, le service confie les contextes du dernier
/// état PUBLIÉ : le segment en cours sera relu par le processus suivant.
#[test]
fn a_stop_during_a_publication_hands_over_the_published_state_2_67_65() {
    if has_swap() {
        return;
    }
    let mut service = Service::new("publishing");
    let n2 = fixture("N2");
    service.feed("SBI", 1, &fixture("SBI"));
    service.feed("N2", 1, &n2);
    service.start(None);
    let journal = service.journal.clone();
    let phase = |service: &Service, phase: &str| service.journaled("CONTINUOUS_PUBLICATION_PHASE").iter().filter(|line| line["phase"] == phase).count();
    until("first commit", &journal, || service.journaled("CONTINUOUS_CYCLE").iter().any(|cycle| cycle["publication_completed"] == true));
    service.feed("N2", 2, &long_segment(&n2));
    until("second publication", &journal, || phase(&service, "before-incremental-decode") == 2);
    // Le décodage a commencé : des events du segment sont déjà écrits.
    let staging = service.root.join("workspace/captures/continuous-lab-import/.dataset-next");
    until("second decoding", &journal, || files(&staging).iter().any(|path| fs::metadata(path).is_ok_and(|file| file.len() > 0)));
    assert!(service.terminate().is_some());
    assert_eq!(phase(&service, "manifest-swap-complete"), 1, "stopped before the second data set is published");
    let stored = &service.journaled("NAS_KEYS_HANDOFF_STORED")[0];
    assert_eq!((stored["k_seaf"].as_u64(), stored["ue_contexts"].as_u64()), (Some(1), Some(1)), "{stored}");
    let _ = fs::remove_dir_all(&service.root);
}

/// Un segment est décodé deux fois pour contrôle à l'ingestion, puis pour la
/// publication : les contrôles ne font pas avancer le NAS COUNT. Avant 2.67.65,
/// un UE de 128 messages ou plus par segment n'était plus déchiffré.
#[test]
fn every_message_of_a_chatty_ue_is_deciphered_2_67_65() {
    let mut service = Service::new("chatty");
    let n2 = fixture("N2");
    service.feed("SBI", 1, &fixture("SBI"));
    service.feed("N2", 1, &n2);
    service.start(None);
    let journal = service.journal.clone();
    until("first publication", &journal, || service.published(DECIPHERED) == 1);
    service.feed("N2", 2, &chatty_segment(&n2));
    until("second publication", &journal, || service.published(DECIPHERED) + service.published("NAS chiffré") == 301);
    assert_eq!((service.published(DECIPHERED), service.published("NAS chiffré")), (301, 0));
    drop(service.terminate());
    let _ = fs::remove_dir_all(&service.root);
}

#[test]
fn a_ue_stays_deciphered_across_a_restart_2_67_65() {
    let swap = has_swap();
    let mut service = Service::new("restart");
    let n2 = fixture("N2");
    service.feed("SBI", 1, &fixture("SBI"));
    service.feed("N2", 1, &n2);
    service.start(None);
    let journal = service.journal.clone();
    until("first publication", &journal, || service.published(DECIPHERED) == 1);
    until("first commit", &journal, || {
        service.journaled("CONTINUOUS_CYCLE").iter().any(|cycle| cycle["publication_completed"] == true)
    });

    let stored = service.terminate();
    if swap {
        // Fermé par défaut : rien n'est confié sur une machine qui a du swap.
        assert!(stored.is_none());
        assert_eq!(service.journaled("NAS_KEYS_HANDOFF_SKIPPED")[0]["reason"], "swap_present");
        return;
    }
    let stored = stored.expect("the contexts are stored before the exit");
    let report = &service.journaled("NAS_KEYS_HANDOFF_STORED")[0];
    assert_eq!((report["k_seaf"].as_u64(), report["ue_contexts"].as_u64()), (Some(1), Some(1)), "{report}");
    let kept = stored.try_clone().unwrap();
    let length = || fs::File::from(kept.try_clone().unwrap()).metadata().unwrap().len();
    assert!(length() > 0);

    // Le processus suivant ne voit que le message chiffré, dans un segment neuf.
    service.feed("N2", 2, &last_packet(&n2, 60));
    service.start(Some(stored));
    until("second publication", &journal, || service.published(DECIPHERED) == 2);
    let resumed = &service.journaled("NAS_KEYS_HANDOFF_RESUMED")[0];
    assert_eq!((resumed["k_seaf"].as_u64(), resumed["ue_contexts"].as_u64(), resumed["expired"].as_u64()), (Some(1), Some(1), Some(0)), "{resumed}");
    assert_eq!(length(), 0, "emptied once taken");
    let (state, _) = service.notification().unwrap();
    assert_eq!(state, "FDSTOREREMOVE=1\nFDNAME=oiran-nas-contexts");

    // Sans reprise, le même segment reste chiffré : c'est bien le transfert.
    drop(service.terminate());
    service.feed("N2", 3, &last_packet(&n2, 120));
    service.start(None);
    until("third publication", &journal, || service.published("NAS chiffré") == 1);
    assert_eq!(service.published(DECIPHERED), 2);
    drop(service.terminate());

    // Aucune clé dans ce que le service a écrit. Les pcap d'entrée, et leur
    // copie dans l'anneau, portent le SBI tel que capturé.
    let mut checked = 0;
    for path in files(&service.root) {
        if path.extension().is_some_and(|extension| extension == "pcapng") {
            continue;
        }
        let mut bytes = Vec::new();
        if fs::File::open(&path).and_then(|mut file| file.read_to_end(&mut bytes)).is_ok() {
            no_key_in(&path.display().to_string(), &bytes);
            checked += 1;
        }
    }
    assert!(checked > 5);
    let _ = fs::remove_dir_all(&service.root);
}

/// 2.67.70-a (C0, cœur OIRAN-POLARIS #16 7894435280, 7895088339) — le worker
/// de la sonde locale garde les clés jusqu'au découpage (les gardes ci-dessus
/// le prouvent) ; dès qu'une sonde de son site tient CONTROL, il n'en charge ni
/// n'en lit plus : le même anneau reste chiffré.
#[test]
fn a_local_probe_without_control_rights_deciphers_nothing_c0() {
    let mut service = Service::new("not-control");
    let registry = service.root.join("workspace/runtime/probe-registry.json");
    let local = serde_json::json!({
        "probe_id": "lab-a", "probe_type": "virtual", "name": "OIRAN Local Rust vProbe", "host": "localhost",
        "mgmt_ip": "127.0.0.1", "site": "local-lab",
        "interfaces": [{"interface": "br-oiran-n2", "role": "N2", "bpf_filter": "sctp and port 38412"}],
    });
    let control = serde_json::json!({
        "probe_id": "lab-control", "probe_type": "virtual", "name": "Control", "host": "control-host",
        "mgmt_ip": "192.0.2.10", "site": "local-lab", "node_role": ["CONTROL"],
        "interfaces": [{"interface": "ring-n2", "role": "N2", "bpf_filter": "sctp"}],
    });
    let document = serde_json::json!({"schema_version": "1.0", "probes": [local, control]});
    fs::write(&registry, document.to_string()).unwrap();
    fs::set_permissions(&registry, fs::Permissions::from_mode(0o600)).unwrap();
    service.feed("SBI", 1, &fixture("SBI"));
    service.feed("N2", 1, &fixture("N2"));
    service.start(None);
    let journal = service.journal.clone();
    until("first publication", &journal, || service.published("NAS chiffré") == 1);
    assert_eq!(service.published(DECIPHERED), 0, "no key in a worker that is not CONTROL");
    drop(service.terminate());
    let _ = fs::remove_dir_all(&service.root);
}

/// 2.67.70-a (C0, cœur OIRAN-POLARIS #16 7894842005 point 3) — la reprise
/// du handoff memfd est refusée hors CONTROL : un UE authentifié sous la
/// sonde locale (admise), puis un CONTROL déclaré sur son site avant le
/// redémarrage, la clé reprise est jetée au démarrage du worker et le
/// message suivant reste chiffré.
#[test]
fn a_handed_over_key_is_dropped_in_a_worker_that_is_no_longer_control_c0() {
    if has_swap() {
        return;
    }
    let mut service = Service::new("handoff-not-control");
    let n2 = fixture("N2");
    service.feed("SBI", 1, &fixture("SBI"));
    service.feed("N2", 1, &n2);
    service.start(None);
    let journal = service.journal.clone();
    until("first publication", &journal, || service.published(DECIPHERED) == 1);
    until("first commit", &journal, || service.journaled("CONTINUOUS_CYCLE").iter().any(|cycle| cycle["publication_completed"] == true));
    let stored = service.terminate().expect("the contexts are stored before the exit");
    // Le registre écrit par le premier processus, plus un CONTROL sur le site
    // de la sonde locale.
    let registry = service.root.join("workspace/runtime/probe-registry.json");
    let mut document: serde_json::Value = serde_json::from_slice(&fs::read(&registry).unwrap()).unwrap();
    let site = document["probes"][0]["site"].clone();
    document["probes"].as_array_mut().unwrap().push(serde_json::json!({
        "probe_id": "lab-control", "probe_type": "virtual", "name": "Control", "host": "control-host",
        "mgmt_ip": "192.0.2.10", "site": site, "node_role": ["CONTROL"],
        "interfaces": [{"interface": "ring-n2", "role": "N2", "bpf_filter": "sctp"}],
    }));
    fs::write(&registry, document.to_string()).unwrap();
    service.feed("N2", 2, &last_packet(&n2, 60));
    service.start(Some(stored));
    until("second publication", &journal, || service.published("NAS chiffré") == 1);
    assert_eq!(service.published(DECIPHERED), 1, "the key handed over is not used outside CONTROL");
    // 2.67.70-e (C2, cœur #16 7897938119) — la purge elle-même : la clé reprise
    // est jetée au démarrage du worker et comptée.
    let resumed = &service.journaled("NAS_KEYS_HANDOFF_RESUMED")[0];
    assert_eq!(resumed["k_seaf"].as_u64(), Some(1), "{resumed}");
    let dropped = service.journaled("NAS_KEYS_DROPPED_NOT_CONTROL");
    assert_eq!(dropped.len(), 1, "{dropped:?}");
    assert_eq!((dropped[0]["capture_id"].as_str(), dropped[0]["keys"].as_u64()), (Some("continuous-lab-import"), Some(1)));
    drop(service.terminate());
    let _ = fs::remove_dir_all(&service.root);
}

/// Events publiés d'une interface, une fois par event.
fn published_on(service: &Service, interface: &str) -> usize {
    let shards = service.root.join("workspace/captures/continuous-lab-import/dataset/event-shards");
    let mut seen = std::collections::BTreeSet::new();
    for path in files(&shards) {
        for line in fs::read_to_string(&path).unwrap_or_default().lines() {
            let event: serde_json::Value = serde_json::from_str(line).unwrap_or_default();
            if event["interface"] == interface {
                seen.insert(event["event_id"].to_string());
            }
        }
    }
    seen.len()
}

/// NAS publiés qui portent le refus de clé hors CONTROL (C0).
fn refused_nas(service: &Service) -> usize {
    let shards = service.root.join("workspace/captures/continuous-lab-import/dataset/event-shards");
    let mut seen = std::collections::BTreeSet::new();
    for path in files(&shards) {
        for line in fs::read_to_string(&path).unwrap_or_default().lines() {
            let event: serde_json::Value = serde_json::from_str(line).unwrap_or_default();
            let refused = event["errors"].as_array().is_some_and(|errors| errors.iter().any(|error| error.as_str().is_some_and(|text| text.contains("CONTROL worker only"))));
            if event["protocol"] == "NAS-5GMM" && refused {
                seen.insert(event["event_id"].to_string());
            }
        }
    }
    seen.len()
}

/// 2.67.70-d (C1, cœur OIRAN-POLARIS #16 7896020639) — rejeu vTAP de bout
/// en bout : le SBI de la fixture déposé en `vtap_SBI_*.pcap` + manifeste dans
/// le répertoire vTAP du worker, puis le N2. Worker CONTROL (la sonde locale
/// admise) : K_SEAF lue sur ce SBI, NAS déchiffré dans le même worker.
/// Worker non CONTROL (un CONTROL tient son site) : rien n'est déchiffré et
/// le refus est porté par le NAS publié.
fn vtap_replay(label: &str, control_elsewhere: bool) -> (usize, usize, usize) {
    let mut service = Service::new(label);
    fs::write(
        service.root.join("polaris.toml"),
        format!("[[probes]]\nid = \"lab-a\"\nlocal = true\nengine = \"pcap_rotating\"\ninherit_vtap = true\nsource_root = {:?}\n", service.source),
    )
    .unwrap();
    if control_elsewhere {
        let registry = service.root.join("workspace/runtime/probe-registry.json");
        let local = serde_json::json!({
            "probe_id": "lab-a", "probe_type": "virtual", "name": "OIRAN Local Rust vProbe", "host": "localhost",
            "mgmt_ip": "127.0.0.1", "site": "local-lab",
            "interfaces": [{"interface": "br-oiran-n2", "role": "N2", "bpf_filter": "sctp and port 38412"}],
        });
        let control = serde_json::json!({
            "probe_id": "lab-control", "probe_type": "virtual", "name": "Control", "host": "control-host",
            "mgmt_ip": "192.0.2.10", "site": "local-lab", "node_role": ["CONTROL"],
            "interfaces": [{"interface": "ring-n2", "role": "N2", "bpf_filter": "sctp"}],
        });
        fs::write(&registry, serde_json::json!({"schema_version": "1.0", "probes": [local, control]}).to_string()).unwrap();
        fs::set_permissions(&registry, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let vtap = service.root.join("vtap");
    fs::create_dir_all(&vtap).unwrap();
    let pcap = vtap.join("vtap_SBI_20261212T000000Z.pcap");
    fs::write(&pcap, fixture("SBI")).unwrap();
    let manifest = serde_json::json!({
        "schema": "polaris.vtap.manifest.v1", "probe_id": "lab-a", "probe_type": "vtap", "interface": "SBI",
        "timestamp_source": "ebpf_monotonic", "pcap": "vtap_SBI_20261212T000000Z.pcap", "counters": {}, "connections": [], "open_items": [],
    });
    fs::write(vtap.join("vtap_SBI_20261212T000000Z.pcap.vtap.json"), manifest.to_string()).unwrap();
    service.start(None);
    let journal = service.journal.clone();
    // L'authentification d'abord (le SBI vTAP), puis le NAS chiffré.
    until("vTAP SBI published", &journal, || published_on(&service, "SBI") > 0);
    service.feed("N2", 1, &fixture("N2"));
    until("N2 published", &journal, || service.published(DECIPHERED) + service.published("NAS chiffré") == 1);
    let outcome = (service.published(DECIPHERED), service.published("NAS chiffré"), refused_nas(&service));
    drop(service.terminate());
    let _ = fs::remove_dir_all(&service.root);
    outcome
}

#[test]
fn a_vtap_replay_deciphers_n2_in_the_control_worker_only_c1() {
    assert_eq!(vtap_replay("vtap-control", false), (1, 0, 0), "CONTROL: the K_SEAF of the vTAP SBI deciphers N2");
    assert_eq!(vtap_replay("vtap-not-control", true), (0, 1, 1), "not CONTROL: nothing deciphered, the refusal is carried");
}

use super::*;

fn workspace() -> &'static FsPath {
    FsPath::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap()
}

fn config(root: &FsPath) -> ApiConfig {
    let mut config = test_config(workspace(), "m2");
    config.reference_dataset_enabled = false;
    config.capture_root = root.join("captures");
    config
}

fn declare(root: &FsPath, body: &str) -> PathBuf {
    let path = root.join("polaris.toml");
    fs::write(&path, body).unwrap();
    path
}

fn local(id: &str, stamp: bool) -> String {
    format!("[[probes]]\nid = {id:?}\nengine = \"pcap_rotating\"\nlocal = true\nstamp_events = {stamp}\n")
}

#[test]
fn capture_start_accepts_declared_local_id_and_refuses_undeclared() {
    let root = temporary_directory("m2-allowlist");
    let mut config = config(&root);
    config.polaris_config_path = Some(declare(&root, &local("lab-a", false)));
    config.operator_token_sha256 = Some(sha256_hex(b"m2-operator"));
    let state = AppState::load(config).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let app = router(state, None);
        for (probe_id, blocked) in [("lab-a", false), ("lab-z", true)] {
            let response = app.clone().oneshot(Request::builder()
                .method("POST").uri("/api/v1/captures/start")
                .header(header::AUTHORIZATION, "Bearer m2-operator")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!(CaptureRequest {
                    probe_id: probe_id.into(), ..CaptureRequest::default()
                }).to_string())).unwrap()).await.unwrap();
            assert_eq!(response.status(), StatusCode::CONFLICT);
            let body = json_body(response).await;
            assert_eq!(body.to_string().contains("PROBE_NOT_ALLOWLISTED"), blocked);
        }
    });
}

/// M3d-2c-i (compléments CLAUDE1 7310621449, cœur 7310796073 §4) — au
/// chargement, la `source_root` d'une autre sonde ne recoupe pas la source du
/// collecteur local (`OIRAN_CONTINUOUS_IMPORT_SOURCE`) : deux workers liraient
/// les mêmes segments. La sonde locale qui déclare aussi une `source_root`
/// doit désigner ce même répertoire.
#[test]
fn probe_source_roots_are_checked_against_the_continuous_import_source_m3d2c() {
    let root = temporary_directory("m3d2c-import-source");
    let source = root.join("collector");
    let other = root.join("collector-b");
    fs::create_dir_all(source.join("sub")).unwrap();
    fs::create_dir_all(&other).unwrap();
    fn probe_b(dir: &FsPath) -> String {
        format!(
            "[[probes]]\nid = \"probe-b\"\nengine = \"pcap_rotating\"\nsource_root = {:?}\n",
            dir.display().to_string()
        )
    }
    fn local_with_root(dir: &FsPath) -> String {
        format!(
            "[[probes]]\nid = \"lab-a\"\nengine = \"pcap_rotating\"\nlocal = true\nsource_root = {:?}\n",
            dir.display().to_string()
        )
    }
    let load = |body: String| {
        let mut config = config(&root);
        config.continuous_import_source = Some(source.clone());
        config.polaris_config_path = Some(declare(&root, &body));
        AppState::load(config).err()
    };
    for body in [
        format!("{}{}", local("lab-a", false), probe_b(&source)),
        format!("{}{}", local("lab-a", false), probe_b(&source.join("sub"))),
    ] {
        let refused = load(body);
        assert!(
            refused
                .as_deref()
                .is_some_and(|error| error.contains("overlaps the continuous import source")),
            "{refused:?}"
        );
    }
    let refused = load(format!(
        "{}{}",
        local_with_root(&other),
        probe_b(&source.join("sub"))
    ));
    assert!(refused.is_some(), "deux règles violées : refus attendu");
    let refused = load(local_with_root(&other));
    assert!(
        refused
            .as_deref()
            .is_some_and(|error| error.contains("differs from the continuous import source")),
        "{refused:?}"
    );
    assert_eq!(
        load(format!("{}{}", local_with_root(&source), probe_b(&other))),
        None
    );
}

/// M3d-2f-ii (ordre #10 7310486995) — avec `polaris.toml` déclarant la
/// `source_root` de la sonde locale (égale à `OIRAN_CONTINUOUS_IMPORT_SOURCE`)
/// et celle d'une sonde `probe-b`, le chargement accepte la source locale
/// déclarée et démarre un worker par sonde : `continuous-lab-import` et
/// `continuous-probe-b`.
#[test]
fn declared_probe_sources_start_one_worker_each_m3d2f() {
    let root = temporary_directory("m3d2f-two-sources");
    let source_a = root.join("collector-a");
    let source_b = root.join("collector-b");
    for source in [&source_a, &source_b] {
        for interface in ["N2", "N3", "N4"] {
            fs::create_dir_all(source.join(interface)).unwrap();
        }
    }
    let body = format!(
        "[[probes]]\nid = \"lab-a\"\nengine = \"pcap_rotating\"\nlocal = true\nsource_root = {:?}\n\n[[probes]]\nid = \"probe-b\"\nengine = \"pcap_rotating\"\nsource_root = {:?}\n",
        source_a.display().to_string(),
        source_b.display().to_string()
    );
    let mut config = config(&root);
    config.polaris_config_path = Some(declare(&root, &body));
    config.continuous_import_enabled = true;
    config.continuous_native_capture = false;
    config.continuous_import_source = Some(source_a.clone());
    let state = AppState::load(config);
    assert!(
        state.is_ok(),
        "chargement refusé : {:?}",
        state.as_ref().err()
    );
    let state = state.unwrap();
    let manager = &state.inner.capture_manager;
    let local = manager.get(live_probe::CONTINUOUS_CAPTURE_ID);
    let probe_b = manager.get("continuous-probe-b");
    let _ = manager.stop("continuous-probe-b", "operator");
    let _ = manager.stop(live_probe::CONTINUOUS_CAPTURE_ID, "operator");
    for capture_id in [live_probe::CONTINUOUS_CAPTURE_ID, "continuous-probe-b"] {
        for _ in 0..200 {
            if !manager
                .get(capture_id)
                .is_some_and(|job| job.state.active())
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    assert!(local.is_some_and(|job| job.probe_id == "lab-a"));
    assert!(
        probe_b.is_some_and(|job| job.probe_id == "probe-b"),
        "le worker de probe-b doit être démarré"
    );
}

/// M3d-2f-ii (arbitrage de CLAUDE1 7311239705, échec fermé) — si le worker
/// d'une sonde non locale ne peut pas démarrer (ici, sa base est tenue par un
/// autre processus), le chargement de l'API échoue : pas d'ingestion à moitié.
#[test]
fn a_probe_worker_that_cannot_start_fails_the_load_m3d2f() {
    let root = temporary_directory("m3d2f-fail-closed");
    let source_a = root.join("collector-a");
    let source_b = root.join("collector-b");
    for source in [&source_a, &source_b] {
        for interface in ["N2", "N3", "N4"] {
            fs::create_dir_all(source.join(interface)).unwrap();
        }
    }
    let body = format!(
        "[[probes]]\nid = \"lab-a\"\nengine = \"pcap_rotating\"\nlocal = true\nsource_root = {:?}\n\n[[probes]]\nid = \"probe-b\"\nengine = \"pcap_rotating\"\nsource_root = {:?}\n",
        source_a.display().to_string(),
        source_b.display().to_string()
    );
    let mut config = config(&root);
    let holder = live_probe::CaptureManager::with_pseudonym_key_path(
        config.capture_root.clone(),
        false,
        root.join("holder.key"),
    )
    .unwrap();
    holder
        .start_continuous_import_for_probe(
            "probe-b",
            live_probe::ContinuousImportConfig::bounded(source_b.clone()),
        )
        .unwrap();
    config.polaris_config_path = Some(declare(&root, &body));
    config.continuous_import_enabled = true;
    config.continuous_native_capture = false;
    config.continuous_import_source = Some(source_a.clone());
    let refused = AppState::load(config).err();
    let _ = holder.stop("continuous-probe-b", "operator");
    for _ in 0..200 {
        if !holder
            .get("continuous-probe-b")
            .is_some_and(|job| job.state.active())
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(refused.as_deref(), Some("CONTINUOUS_WORKER_LOCK_HELD"));
}

/// M3d-2h-ii (7311330570 §3) — deux sondes vTAP déclarées : le chargement
/// démarre un worker par sonde vTAP (`continuous-<sonde>`), à côté du local.
#[test]
fn declared_vtap_probes_start_one_worker_each_m3d2h() {
    let root = temporary_directory("m3d2h-two-vtap");
    let source_a = root.join("collector-a");
    for interface in ["N2", "N3", "N4"] {
        fs::create_dir_all(source_a.join(interface)).unwrap();
    }
    let (vtap_b, vtap_c) = (root.join("vtap-b"), root.join("vtap-c"));
    fs::create_dir_all(&vtap_b).unwrap();
    fs::create_dir_all(&vtap_c).unwrap();
    let body = format!(
        "[[probes]]\nid = \"lab-a\"\nengine = \"pcap_rotating\"\nlocal = true\nsource_root = {:?}\n\n[[probes]]\nid = \"vtap-b\"\nengine = \"vtap\"\nout_dir = {:?}\n\n[[probes]]\nid = \"vtap-c\"\nengine = \"vtap\"\nout_dir = {:?}\n",
        source_a.display().to_string(),
        vtap_b.display().to_string(),
        vtap_c.display().to_string()
    );
    let mut config = config(&root);
    config.polaris_config_path = Some(declare(&root, &body));
    config.continuous_import_enabled = true;
    config.continuous_native_capture = false;
    config.continuous_import_source = Some(source_a.clone());
    let state = AppState::load(config);
    assert!(
        state.is_ok(),
        "chargement refusé : {:?}",
        state.as_ref().err()
    );
    let state = state.unwrap();
    let manager = &state.inner.capture_manager;
    let jobs: Vec<Option<String>> = ["continuous-vtap-b", "continuous-vtap-c"]
        .iter()
        .map(|capture_id| manager.get(capture_id).map(|job| job.probe_id))
        .collect();
    for capture_id in [
        live_probe::CONTINUOUS_CAPTURE_ID,
        "continuous-vtap-b",
        "continuous-vtap-c",
    ] {
        let _ = manager.stop(capture_id, "operator");
    }
    for capture_id in [
        live_probe::CONTINUOUS_CAPTURE_ID,
        "continuous-vtap-b",
        "continuous-vtap-c",
    ] {
        for _ in 0..200 {
            if !manager
                .get(capture_id)
                .is_some_and(|job| job.state.active())
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    assert_eq!(
        jobs,
        vec![Some("vtap-b".to_owned()), Some("vtap-c".to_owned())],
        "un worker par sonde vTAP"
    );
}

/// M3d-2h-ii (FAIL CLAUDE1 7311541787, réserve R5) — une sonde vTAP
/// déclarée dont l'`out_dir` n'existe pas encore ne bloque pas le
/// démarrage ; le répertoire créé ensuite, un pcap fermé y est publié dans
/// le jeu de la sonde.
#[test]
fn an_absent_vtap_out_dir_does_not_block_the_load_m3d2h() {
    let root = temporary_directory("m3d2h-absent-out-dir");
    let source_a = root.join("collector-a");
    for interface in ["N2", "N3", "N4"] {
        fs::create_dir_all(source_a.join(interface)).unwrap();
    }
    let vtap_b = root.join("vtap-b");
    let body = format!(
        "[[probes]]\nid = \"lab-a\"\nengine = \"pcap_rotating\"\nlocal = true\nsource_root = {:?}\n\n[[probes]]\nid = \"vtap-b\"\nengine = \"vtap\"\nout_dir = {:?}\n",
        source_a.display().to_string(),
        vtap_b.display().to_string()
    );
    let mut config = config(&root);
    config.polaris_config_path = Some(declare(&root, &body));
    config.continuous_import_enabled = true;
    config.continuous_native_capture = false;
    config.continuous_import_source = Some(source_a.clone());
    let state = AppState::load(config);
    assert!(
        state.is_ok(),
        "chargement refusé : {:?}",
        state.as_ref().err()
    );
    let state = state.unwrap();
    let manager = &state.inner.capture_manager;
    fs::create_dir_all(&vtap_b).unwrap();
    let pcap = vtap_b.join("vtap_SBI_20261201T124500Z.pcap");
    fs::write(
        live_probe::capture_source::append_vtap_manifest_suffix(&pcap),
        json!({
            "schema":"polaris.vtap.manifest.v1","probe_id":"vtap-b","probe_type":"vtap","interface":"SBI",
            "timestamp_source":"ebpf_monotonic","pcap":"vtap_SBI_20261201T124500Z.pcap",
            "counters":{},"connections":[],"open_items":[]
        })
        .to_string(),
    )
    .unwrap();
    write_sbi_pcap(
        &pcap,
        51001,
        7777,
        &sbi_block1_preface_and_literal_headers(b"/nnrf-nfm/v1/nf-instances/m3d2h"),
    );
    let published = || {
        manager
            .dataset("dataset-continuous-vtap-b")
            .is_some_and(|dataset| {
                dataset
                    .checksums
                    .keys()
                    .any(|name| name.starts_with("vtap_SBI_"))
            })
    };
    let started = std::time::Instant::now();
    while !published() && started.elapsed() < std::time::Duration::from_secs(20) {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let was_published = published();
    for capture_id in [live_probe::CONTINUOUS_CAPTURE_ID, "continuous-vtap-b"] {
        let _ = manager.stop(capture_id, "operator");
    }
    for capture_id in [live_probe::CONTINUOUS_CAPTURE_ID, "continuous-vtap-b"] {
        for _ in 0..200 {
            if !manager
                .get(capture_id)
                .is_some_and(|job| job.state.active())
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    assert!(
        was_published,
        "le pcap vTAP de vtap-b doit être publié dans son jeu"
    );
}

/// M3d-3b (ordre #10 7314905888 §2, OUVERT de M3d-2 7311239705 remarque 1)
/// — avec plus d'un worker continu, `/health` liste chaque worker (capture,
/// sonde, jeu, état, vTAP seul) ; un worker B en défaut n'est plus visible
/// seulement à son job. Sans seconde sonde, le champ est absent : la forme
/// mono-sonde de `/health` est inchangée.
#[test]
fn health_lists_continuous_workers_only_with_more_than_one_m3d3b() {
    let root = temporary_directory("m3d3b-health-workers");
    let source_a = root.join("collector-a");
    let source_b = root.join("collector-b");
    for source in [&source_a, &source_b] {
        for interface in ["N2", "N3", "N4"] {
            fs::create_dir_all(source.join(interface)).unwrap();
        }
    }
    let body = format!(
        "[[probes]]\nid = \"lab-a\"\nengine = \"pcap_rotating\"\nlocal = true\nsource_root = {:?}\n\n[[probes]]\nid = \"probe-b\"\nengine = \"pcap_rotating\"\nsource_root = {:?}\n",
        source_a.display().to_string(),
        source_b.display().to_string()
    );
    let mut two = config(&root);
    two.polaris_config_path = Some(declare(&root, &body));
    two.continuous_import_enabled = true;
    two.continuous_native_capture = false;
    two.continuous_import_source = Some(source_a.clone());
    let two = AppState::load(two).expect("deux sondes");
    let single =
        AppState::load(config(&temporary_directory("m3d3b-health-single"))).expect("mono-sonde");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (with_two, with_one) = runtime.block_on(async {
        let health = |state: AppState| async move {
            let response = router(state, None)
                .oneshot(
                    Request::builder()
                        .uri("/api/v1/health")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            json_body(response).await
        };
        (health(two.clone()).await, health(single).await)
    });
    let manager = &two.inner.capture_manager;
    for capture_id in [live_probe::CONTINUOUS_CAPTURE_ID, "continuous-probe-b"] {
        let _ = manager.stop(capture_id, "operator");
    }
    for capture_id in [live_probe::CONTINUOUS_CAPTURE_ID, "continuous-probe-b"] {
        for _ in 0..200 {
            if !manager
                .get(capture_id)
                .is_some_and(|job| job.state.active())
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    let workers = with_two["data"]["continuous_workers"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut captures: Vec<&str> = workers
        .iter()
        .filter_map(|worker| worker["capture_id"].as_str())
        .collect();
    captures.sort_unstable();
    assert_eq!(
        captures,
        vec!["continuous-lab-import", "continuous-probe-b"],
        "{with_two:?}"
    );
    let probe_b = workers
        .iter()
        .find(|worker| worker["capture_id"] == "continuous-probe-b")
        .unwrap();
    assert_eq!(probe_b["probe_id"], "probe-b");
    assert_eq!(probe_b["dataset_id"], "dataset-continuous-probe-b");
    assert_eq!(probe_b["vtap_only"], false);
    assert!(
        with_one["data"].get("continuous_workers").is_none(),
        "forme mono-sonde inchangée"
    );
}

/// X2b-4 (ordre #10 7326951282) — un worker d'époques N3 donne ses comptes à
/// `/health` ; un worker ordinaire n'a pas ce champ.
#[test]
fn health_gives_the_counts_of_an_epoch_worker_x2b4h() {
    let root = temporary_directory("x2b4h-health");
    let state = AppState::load(config(&root)).unwrap();
    let manager = &state.inner.capture_manager;
    let bounds = live_probe::ContinuousImportConfig::bounded(root.join("unused"));
    let limits = live_probe::InlineN3ImportLimits::default();
    let job = manager
        .start_inline_n3_import_for_probe("probe-n3", bounds, limits)
        .unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let health = runtime.block_on(async {
        let request = Request::builder()
            .uri("/api/v1/health")
            .body(Body::empty())
            .unwrap();
        json_body(router(state.clone(), None).oneshot(request).await.unwrap()).await
    });
    let _ = manager.stop(&job.capture_id, "operator");
    for _ in 0..200 {
        let job = manager.get(&job.capture_id);
        if !job.is_some_and(|job| job.state.active()) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let workers = health["data"]["continuous_workers"].as_array().unwrap();
    let counts = workers
        .iter()
        .map(|worker| {
            let status = worker.get("inline_n3").cloned();
            (worker["probe_id"].as_str(), status)
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    let empty = json!({ "published": 0, "pending": 0, "refused": {}, "beyond_limit": 0 });
    assert_eq!(counts.get(&Some("probe-n3")), Some(&Some(empty)));
    let local = manager.probe_identity().local_id();
    assert_eq!(counts.get(&Some(local)), Some(&None));
}

fn fixture() -> PathBuf {
    workspace().join("datasets/OIRAN_5G_PDU_SESSION_DATA_V1")
}

fn publish(state: &AppState, base: &FsPath) -> live_probe::LiveDataset {
    let pcap = base.join("pcap");
    fs::create_dir_all(&pcap).unwrap();
    for plane in ["N2", "N3", "N4"] {
        // 2.37.0 (S9 bis) — copie redatée, même instant pour les deux publications.
        let original = fs::read(fixture().join(format!("{plane}.pcapng"))).unwrap();
        fs::write(pcap.join(format!("{plane}.pcapng")), super::redate_pcapng_to_now(&original)).unwrap();
    }
    write_sbi_pcap(&pcap.join("SBI.pcap"), 51001, 7777,
        &sbi_block1_preface_and_literal_headers(b"/nnrf-nfm/v1/nf-instances/lab"));
    let interfaces: Vec<_> = [
        ("N2", "NGAP"), ("N3", "GTP-U"), ("N4", "PFCP"), ("SBI", "SBI-HTTP2"),
    ].into_iter().map(|(plane, protocol)| live_probe::CaptureInterface {
        interface: plane.into(), role: None, device: plane.into(), protocol: protocol.into(),
        capture_point: plane.into(), bpf_filter: String::new(), available: true,
        operstate: "up".into(), reason: None,
    }).collect();
    state.inner.capture_manager.process_continuous_capture(base, &interfaces, 512 * 1024 * 1024).unwrap()
}

fn files(dataset: &live_probe::LiveDataset, base: &FsPath) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let root = base.join("dataset");
    let mut fragments = dataset.event_shards.iter().map(|shard| fs::read(root.join(&shard.path)).unwrap()).collect::<Vec<_>>();
    if fragments.is_empty() {
        fragments.push(fs::read(root.join("oiran_events.jsonl")).unwrap());
    }
    let callflows = root.join(dataset.callflows_path.as_deref().unwrap_or("callflows"));
    let flows = dataset.session_ids.iter().map(|id| fs::read(callflows.join(format!("{id}.json"))).unwrap()).collect();
    (fragments, flows)
}

/// 2.37.0 (S9 bis, cœur OIRAN-POLARIS #13 7398589765 ; ANR1 7398433258) —
/// le pcap SBI synthétique est daté « maintenant » : avec
/// `OIRAN_DATASET_RETENTION_DAYS=7`, un paquet de 1970 était archivé et le
/// protocole SBI manquait au jeu publié.
#[test]
fn synthetic_sbi_pcap_is_dated_now_2_37_0() {
    let root = temporary_directory("m2-sbi-dated");
    let pcap = root.join("SBI.pcap");
    write_sbi_pcap(&pcap, 51001, 7777, b"x");
    let bytes = fs::read(&pcap).unwrap();
    let seconds = u64::from(u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]));
    assert!(seconds + 3600 >= super::reference_now_s(), "paquet daté de {seconds}");
}

#[test]
fn stamped_local_probe_marks_every_protocol() {
    let root = temporary_directory("m2-stamp");
    let mut config = config(&root);
    config.polaris_config_path = Some(declare(&root, &local("lab-a", true)));
    let base = config.capture_root.join(live_probe::CONTINUOUS_CAPTURE_ID);
    let state = AppState::load(config).unwrap();
    let dataset = publish(&state, &base);
    let (fragments, _) = files(&dataset, &base);
    let mut protocols = BTreeSet::new();
    for fragment in fragments {
        for line in fragment.split(|byte| *byte == b'\n').filter(|line| !line.is_empty()) {
            let event: Value = serde_json::from_slice(line).unwrap();
            assert_eq!(event["probe_id"], "lab-a");
            protocols.insert(event["protocol"].as_str().unwrap().to_owned());
        }
    }
    for protocol in ["NGAP", "GTP-U", "PFCP", "SBI-HTTP2"] {
        assert!(protocols.contains(protocol), "fixture must exercise {protocol}");
    }
}

#[test]
fn vtap_manifest_with_undeclared_probe_is_refused() {
    let root = temporary_directory("m2-vtap");
    let vtap = root.join("vtap");
    let source = root.join("source");
    fs::create_dir_all(&vtap).unwrap();
    fs::create_dir_all(&source).unwrap();
    let pcap = vtap.join("vtap_SBI_20261117T170000Z.pcap");
    write_sbi_pcap(&pcap, 51001, 7777,
        &sbi_block1_preface_and_literal_headers(b"/nnrf-nfm/v1/nf-instances/lab"));
    fs::write(live_probe::capture_source::append_vtap_manifest_suffix(&pcap), json!({
        "schema":"polaris.vtap.manifest.v1","probe_id":"intruder","probe_type":"vtap","interface":"SBI",
        "timestamp_source":"ebpf_monotonic","pcap":"vtap_SBI_20261117T170000Z.pcap",
        "counters":{},"connections":[],"open_items":[]
    }).to_string()).unwrap();
    let path = declare(&root, &format!("{}\n[[probes]]\nid = \"lab-vtap\"\nengine = \"vtap\"\nout_dir = {:?}\n",
        local("oiran-vprobe-local-01", false), vtap.to_str().unwrap()));
    let mut config = config(&root);
    config.polaris_config_path = Some(path);
    // M3d-2h-ii (7311330570 §3, déclaré) — l'`out_dir` de la sonde vTAP
    // déclarée est lu par SON worker (`continuous-lab-vtap`), plus par le
    // local : le test démarre ce worker, l'assertion est inchangée.
    let base = config.capture_root.join("continuous-lab-vtap");
    let state = AppState::load(config).unwrap();
    let manager = &state.inner.capture_manager;
    let mut continuous = ContinuousImportConfig::bounded(source);
    continuous.vtap_out_dirs = vec![vtap];
    continuous.scan_interval = std::time::Duration::from_millis(200);
    continuous.stable_age = continuous.scan_interval;
    manager.start_vtap_import_for_probe("lab-vtap", continuous).unwrap();
    let started = std::time::Instant::now();
    let mut rejected = false;
    while started.elapsed() < std::time::Duration::from_secs(12) {
        if fs::read_to_string(base.join("import_state.json")).is_ok_and(|body| body.contains("VTAP_PROBE_NOT_DECLARED")) {
            rejected = true;
            break;
        }
        if manager.dataset("dataset-continuous-lab-vtap").is_some_and(|ds| {
            ds.checksums.keys().any(|name| name.starts_with("vtap_SBI_"))
        }) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    manager.stop("continuous-lab-vtap", "operator").unwrap();
    assert!(rejected, "undeclared vTAP must be rejected in the importer");
}

#[test]
fn single_probe_without_config_is_byte_identical() {
    let root = std::env::var_os("OIRAN_M2_INVARIANCE_ROOT").map(PathBuf::from)
        .unwrap_or_else(|| temporary_directory("m2-invariance"));
    let mut config = config(&root);
    config.pseudonym_key_path = Some(root.join("fixture-pseudonym.key"));
    let base = config.capture_root.join(live_probe::CONTINUOUS_CAPTURE_ID);
    if base.exists() {
        fs::rename(&base, root.join(format!("previous-{}", std::process::id()))).unwrap();
    }
    let baseline = AppState::load(config.clone()).unwrap();
    let dataset = publish(&baseline, &base);
    let normal = files(&dataset, &base);
    assert!(!normal.0.is_empty() && !normal.1.is_empty());
    std::fs::rename(&base, root.join(format!("baseline-{}", std::process::id()))).unwrap();
    config.polaris_config_path = Some(declare(&root, &local("oiran-vprobe-local-01", false)));
    let configured = AppState::load(config.clone()).unwrap();
    let dataset = publish(&configured, &base);
    let observed = files(&dataset, &base);
    let hashes = |items: &[Vec<u8>]| items.iter().map(|bytes| sha256_hex(bytes)).collect::<Vec<_>>();
    assert_eq!(hashes(&normal.0), hashes(&observed.0));
    assert_eq!(hashes(&normal.1), hashes(&observed.1));
    if let Some(path) = std::env::var_os("OIRAN_M2_BASELINE") {
        let expected: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        assert_eq!(json!({
            "fragments": hashes(&normal.0),
            "callflows": hashes(&normal.1)
        }), expected, "mono-probe output differs from the production base");
    }
    // Also prove the file was consumed after the byte equivalence checks.
    config.polaris_config_path = Some(declare(&root, "invalid toml = ["));
    assert!(AppState::load(config).is_err(), "configured mode must read its file");
}

#[test]
fn configured_startup_requires_a_local_probe() {
    let root = temporary_directory("m2-missing-local");
    let mut config = config(&root);
    config.polaris_config_path = Some(declare(
        &root,
        "[[probes]]\nid = \"lab-remote\"\nengine = \"pcap_rotating\"\n",
    ));
    let error = AppState::load(config).err().expect("startup accepted a config with no local probe");
    assert!(error.contains("missing local = true probe"), "{error}");
}

#[test]
fn config_rejects_bad_probe_ids() {
    let root = temporary_directory("m2-invalid-config");
    for id in ["lab:a", "lab|a", "lab.a", "127.0.0.1", "Lab-A", "lab123456", "7", "-", "7ab", "ab"] {
        let mut config = config(&root);
        config.polaris_config_path = Some(declare(&root, &local(id, false)));
        assert!(AppState::load(config).is_err(), "invalid probe id accepted");
    }
    for id in ["lab12345".to_owned(), "a".repeat(63)] {
        let mut config = config(&root);
        config.polaris_config_path = Some(declare(&root, &local(&id, false)));
        assert!(AppState::load(config).is_ok(), "valid probe id rejected");
    }
    let mut overlong = config(&root);
    overlong.polaris_config_path = Some(declare(&root, &local(&"a".repeat(64), false)));
    assert!(AppState::load(overlong).is_err(), "overlong probe id accepted");
    for body in [
        format!("{}\n{}", local("lab-a", false), local("lab-a", false)),
        format!("{}\n{}", local("lab-a", false), local("lab-b", false)),
        format!("{}legacy_event_probe_ids=[\"lab-b\"]\n[[probes]]\nid=\"lab-b\"\nengine=\"pcap_rotating\"",
                local("lab-a", false)),
    ] {
        let mut config = config(&root);
        config.polaris_config_path = Some(declare(&root, &body));
        assert!(AppState::load(config).is_err());
    }
}

    fn write_pcap(path: &FsPath, packets: &[Vec<u8>]) {
        let mut bytes = vec![
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0,
        ];
        for (index, packet) in packets.iter().enumerate() {
            // 2.37.0 (S9 bis) — daté « maintenant », pas en 1970.
            bytes.extend_from_slice(&(super::reference_now_s() as u32 + index as u32).to_le_bytes());
            bytes.extend_from_slice(&0u32.to_le_bytes());
            bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&(packet.len() as u32).to_le_bytes());
            bytes.extend_from_slice(packet);
        }
        fs::write(path, bytes).unwrap();
    }
    fn write_sbi_pcap(path: &FsPath, src_port: u16, dst_port: u16, tcp_payload: &[u8]) {
        let total_len = (20 + 20 + tcp_payload.len()) as u16;
        let mut ip = Vec::new();
        ip.extend_from_slice(&[
            0x45, 0, (total_len >> 8) as u8, total_len as u8, 0, 0, 0x40, 0, 0x40, 0x06, 0, 0, 10,
            0, 0, 1, 10, 0, 0, 2,
        ]);
        let mut tcp = Vec::new();
        tcp.extend_from_slice(&src_port.to_be_bytes());
        tcp.extend_from_slice(&dst_port.to_be_bytes());
        tcp.extend_from_slice(&1000u32.to_be_bytes());
        tcp.extend_from_slice(&0u32.to_be_bytes());
        tcp.extend_from_slice(&[0x50, 0x18, 0x00, 0xff, 0, 0, 0, 0]);
        tcp.extend_from_slice(tcp_payload);
        let mut eth = Vec::new();
        eth.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x08, 0x00]);
        eth.extend_from_slice(&ip);
        eth.extend_from_slice(&tcp);
        write_pcap(path, &[eth]);
    }
    fn sbi_block1_preface_and_literal_headers(path: &[u8]) -> Vec<u8> {
        const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        let mut headers_block: Vec<u8> = Vec::new();
        headers_block.push(0x40 | 2);
        headers_block.push(b"PATCH".len() as u8);
        headers_block.extend_from_slice(b"PATCH");
        headers_block.push(0x40 | 1);
        headers_block.push(b"nrf.oiran.local".len() as u8);
        headers_block.extend_from_slice(b"nrf.oiran.local");
        headers_block.push(0x40 | 4);
        headers_block.push(path.len() as u8);
        headers_block.extend_from_slice(path);
        headers_block.push(0x40 | 6);
        headers_block.push(b"http".len() as u8);
        headers_block.extend_from_slice(b"http");
        let mut frame: Vec<u8> = Vec::new();
        let len = headers_block.len() as u32;
        frame.push(((len >> 16) & 0xff) as u8);
        frame.push(((len >> 8) & 0xff) as u8);
        frame.push((len & 0xff) as u8);
        frame.push(0x01);
        frame.push(0x05);
        frame.extend_from_slice(&1u32.to_be_bytes());
        frame.extend_from_slice(&headers_block);
        let mut out = Vec::new();
        out.extend_from_slice(PREFACE);
        out.extend_from_slice(&frame);
        out
    }

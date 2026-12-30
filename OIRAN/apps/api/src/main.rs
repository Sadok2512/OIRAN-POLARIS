use oiran_api::{
    cli_add_user, install_session_filter_cache_prewarm, router, warm_health_snapshot, ApiConfig,
    AppState,
};
use std::{env, net::SocketAddr, path::PathBuf};

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("error={error}");
        std::process::exit(1);
    }
}

/// 2.59.3 (Sadok OIRAN-POLARIS #14 7466502927, §6) — `oiran-api users add
/// --login <login> --role <viewer|operator|administrator> [--display-name
/// <nom>]` : le mot de passe est lu deux fois sur le terminal, sans écho ;
/// jamais en argument, jamais affiché. Seul l'identifiant du compte sort.
fn users_add(args: &[String]) -> Result<(), String> {
    let value = |flag: &str| {
        args.iter()
            .position(|arg| arg == flag)
            .and_then(|at| args.get(at + 1))
            .map(String::as_str)
    };
    let login =
        value("--login").ok_or("usage: oiran-api users add --login <login> --role <role>")?;
    let role = value("--role").ok_or("usage: oiran-api users add --login <login> --role <role>")?;
    let first = read_secret("Mot de passe : ")?;
    let second = read_secret("Mot de passe (confirmation) : ")?;
    if first != second {
        return Err("the two passwords differ".into());
    }
    let workspace = env::var("OIRAN_WORKSPACE").unwrap_or_else(|_| "/root/OIRAN_VPROBE".into());
    let config = ApiConfig::from_workspace(&PathBuf::from(workspace));
    let user_id = cli_add_user(&config, login, role, value("--display-name"), &first)?;
    println!("user_id={user_id} role={role}");
    Ok(())
}

/// Une ligne lue sur /dev/tty, écho coupé (`stty -echo`) puis rétabli.
fn read_secret(prompt: &str) -> Result<String, String> {
    use std::io::{BufRead, Write};
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| "a terminal is required to read the password")?;
    let stty = |arg: &str| {
        std::process::Command::new("stty")
            .arg(arg)
            .stdin(tty.try_clone().map_err(|e| e.to_string())?)
            .status()
            .map_err(|e| e.to_string())
            .and_then(|status| {
                status
                    .success()
                    .then_some(())
                    .ok_or_else(|| "stty failed".to_owned())
            })
    };
    let mut out = tty.try_clone().map_err(|e| e.to_string())?;
    let _ = write!(out, "{prompt}");
    let _ = out.flush();
    stty("-echo")?;
    let mut line = String::new();
    let read =
        std::io::BufReader::new(tty.try_clone().map_err(|e| e.to_string())?).read_line(&mut line);
    let restored = stty("echo");
    let _ = writeln!(out);
    read.map_err(|e| e.to_string())?;
    restored?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

async fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("users") {
        return match args.get(2).map(String::as_str) {
            Some("add") => users_add(&args[3..]),
            _ => Err("usage: oiran-api users add --login <login> --role <role>".into()),
        };
    }
    let workspace = env::var("OIRAN_WORKSPACE").unwrap_or_else(|_| "/root/OIRAN_VPROBE".into());
    let bind: SocketAddr = env::var("OIRAN_API_BIND")
        .unwrap_or_else(|_| "127.0.0.1:49152".into())
        .parse()
        .map_err(|_| "invalid OIRAN_API_BIND")?;
    if !bind.ip().is_loopback() {
        return Err("S4 permits loopback binding only".into());
    }
    let workspace = PathBuf::from(workspace);
    // 2.67.65 — avant tout décodage.
    oiran_api::nas_handoff::resume_at_startup();
    // 2.68.0 (cœur #17 r294) — SA IPsec de l'opérateur, par memfd seulement.
    oiran_api::ipsec_sa::take_at_startup();
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        terminate.recv().await;
        // Sortie immédiate, comme sans ce gestionnaire : les connexions
        // ouvertes ne retardent pas la bascule.
        let _ = tokio::task::spawn_blocking(oiran_api::nas_handoff::hand_over_before_exit).await;
        std::process::exit(0);
    });
    let state =
        AppState::load(ApiConfig::from_workspace(&workspace).with_default_polaris_config())?;
    install_session_filter_cache_prewarm(&state);
    // 2.67.61 — imports des sondes distantes (sans OIRAN_INGEST_ROOT : rien).
    oiran_api::install_remote_probe_import(&state);
    let dist = workspace.join("apps/web/dist");
    let frontend = dist.is_dir().then_some(dist);
    warm_health_snapshot(&state);
    let app = router(state, frontend);
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|e| e.to_string())?;
    println!("OIRAN API listening on http://{bind} mode=LIVE_CAPTURE_CAPABLE_EXECUTION_GATED");
    // 2.59.3 — l'adresse du pair, lue par la limite par adresse du login
    // (seulement depuis le proxy de confiance).
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
    .map_err(|e| e.to_string())
}

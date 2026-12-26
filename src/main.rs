mod circle;
mod clip;
mod clipboard;
mod config;
mod daemon;
mod federated;
mod history;
mod ipc;
mod net;
mod probe;
mod tray;
mod upload;
mod tui;

use anyhow::{Result, bail};
use std::io::Write;

const USAGE: &str = "usage:
  sy                               open the interactive history TUI
  sy tui                           open the interactive history TUI
  sy register <ip:port> <circle-name> create a new sync circle (一次性 Aegis 二维码)
  sy join <ip:port> <circle-name>     join an existing sync circle with Aegis 6-digit code
  sy circle status|delete|cancel [HOST:PORT CIRCLE_NAME SHA256]
  sy daemon                        run the background sync daemon
  sy history [limit]               list recent local clipboard history";

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        None | Some("tui") => tui::run(),
        Some("circle") => tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(circle::manage(&args[2..])),
        Some("register") => {
            circle::check_console()?;
            let (Some(addr), Some(user)) = (args.get(2), args.get(3)) else { bail!("{USAGE}") };
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            rt.block_on(register(addr, user))
        }
        Some("join") => {
            let (Some(addr), Some(user)) = (args.get(2), args.get(3)) else { bail!("{USAGE}") };
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            rt.block_on(join(addr, user))
        }
        Some("daemon") => {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            rt.block_on(daemon::run())
        }
        Some("history") => {
            let limit = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(20);
            show_history(limit)
        }
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2)
        }
    }
}

fn show_history(limit: usize) -> Result<()> {
    let h = history::History::open_default()?;
    let items = h.list(limit)?;
    if items.is_empty() {
        println!("(history is empty)");
        return Ok(());
    }
    for it in items {
        let arrow = if it.direction == history::Direction::Up { "↑" } else { "↓" };
        let path_info = it
            .local_path
            .as_ref()
            .map(|p| format!("  [{}]", p.display()))
            .unwrap_or_default();
        println!("{} {} {:5} {:>8} B  {}{}", &it.id[..8], arrow, it.kind, it.total_bytes, it.preview, path_info);
    }
    Ok(())
}

fn confirm_server_fp(fp: &[u8; 32]) -> Result<()> {
    println!("Server certificate SHA-256:\n  {}", hex::encode(fp));
    println!("(compare with `sy-server fingerprint` on the server)");
    if std::env::var("SY_TRUST_CERT").ok().as_deref() == Some("1") {
        return Ok(());
    }
    print!("Trust this server? [y/N] ");
    std::io::stdout().flush()?;
    let mut ans = String::new();
    std::io::stdin().read_line(&mut ans)?;
    if !ans.trim().eq_ignore_ascii_case("y") {
        bail!("aborted");
    }
    Ok(())
}

async fn register(addr: &str, raw_user: &str) -> Result<()> {
    let username = sy_proto::validate_username(raw_user).map_err(|e| anyhow::anyhow!(e))?;
    let (mut ws, fp) = net::connect(addr, None).await?;
    confirm_server_fp(&fp)?;
    let device: [u8; 16] = sy_proto::random_bytes()?;
    let dev_name = config::default_device_name();
    let _nonce = net::hello(&mut ws, device).await?;
    let (device_token, enc_key, _, otpauth_uri) = net::register(&mut ws, &username, &dev_name).await?;
    let _ = ws.close(None).await;
    let keys = sy_proto::Keys { auth_key: device_token, enc_key };
    config::save_keys(&keys)?;
    let cfg = config::Config {
        server: addr.to_string(),
        cert_sha256: hex::encode(fp),
        username: username.clone(),
        device_id: hex::encode(device),
        device_name: dev_name,
        max_item_bytes: config::DEFAULT_MAX_ITEM,
        direct_upload_max_bytes: config::DEFAULT_DIRECT_UPLOAD_MAX,
        sync_primary: false,
        history_max_items: config::DEFAULT_HISTORY_MAX_ITEMS,
        history_max_age_secs: config::DEFAULT_HISTORY_MAX_AGE_SECS,
        history_max_bytes: config::DEFAULT_HISTORY_MAX_BYTES,
        federated: false,
        extra_relays: Vec::new(),
    };
    cfg.save()?;
    println!("\nRegistered new sync circle: {username}");
    circle::show_qr(&otpauth_uri)?;
    println!("Config: {}", config::config_dir().join("config.toml").display());
    Ok(())
}

async fn join(addr: &str, raw_user: &str) -> Result<()> {
    let username = sy_proto::validate_username(raw_user).map_err(|e| anyhow::anyhow!(e))?;
    let (mut ws, fp) = net::connect(addr, None).await?;
    confirm_server_fp(&fp)?;
    let code = match std::env::var("SY_TOTP") {
        Ok(c) => c,
        Err(_) => {
            print!("Aegis 6-digit code for '{username}': ");
            std::io::stdout().flush()?;
            let mut s = String::new();
            std::io::stdin().read_line(&mut s)?;
            s.trim().to_string()
        }
    };
    let device: [u8; 16] = sy_proto::random_bytes()?;
    let dev_name = config::default_device_name();
    let _nonce = net::hello(&mut ws, device).await?;
    let (device_token, enc_key) = net::join_circle(&mut ws, &username, &code, &dev_name).await?;
    let _ = ws.close(None).await;
    let keys = sy_proto::Keys { auth_key: device_token, enc_key };
    config::save_keys(&keys)?;
    let cfg = config::Config {
        server: addr.to_string(),
        cert_sha256: hex::encode(fp),
        username: username.clone(),
        device_id: hex::encode(device),
        device_name: dev_name,
        max_item_bytes: config::DEFAULT_MAX_ITEM,
        direct_upload_max_bytes: config::DEFAULT_DIRECT_UPLOAD_MAX,
        sync_primary: false,
        history_max_items: config::DEFAULT_HISTORY_MAX_ITEMS,
        history_max_age_secs: config::DEFAULT_HISTORY_MAX_AGE_SECS,
        history_max_bytes: config::DEFAULT_HISTORY_MAX_BYTES,
        federated: false,
        extra_relays: Vec::new(),
    };
    cfg.save()?;
    println!("Joined circle '{username}'. Config: {}", config::config_dir().join("config.toml").display());
    Ok(())
}

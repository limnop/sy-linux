mod clip;
mod clipboard;
mod config;
mod daemon;
mod history;
mod ipc;
mod net;
mod tray;
mod tui;

use anyhow::{Result, bail};
use std::io::Write;

const USAGE: &str = "usage:
  sy                    open the interactive history TUI
  sy tui                open the interactive history TUI
  sy join <ip:port>     pair this device with a sy-server
  sy daemon             run the background sync daemon
  sy history [limit]    list recent local clipboard history";

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        None | Some("tui") => tui::run(),
        Some("join") => {
            let Some(addr) = args.get(2) else { bail!("{USAGE}") };
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            rt.block_on(join(addr))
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

async fn join(addr: &str) -> Result<()> {
    let (mut ws, fp) = net::connect(addr, None).await?;
    println!("Server certificate SHA-256:\n  {}", hex::encode(fp));
    println!("(compare with `sy-server fingerprint` on the server)");
    print!("Trust this server? [y/N] ");
    std::io::stdout().flush()?;
    let mut ans = String::new();
    std::io::stdin().read_line(&mut ans)?;
    if !ans.trim().eq_ignore_ascii_case("y") {
        bail!("aborted");
    }
    let device: [u8; 16] = sy_proto::random_bytes()?;
    let (salt, nonce) = net::hello(&mut ws, device).await?;
    let pw = match std::env::var("SY_PASSWORD") { Ok(p) => p, Err(_) => rpassword::prompt_password("Sync password: ")? };
    eprintln!("Deriving keys (Argon2id)...");
    let keys = sy_proto::Keys::derive(pw.as_bytes(), &salt)?;
    net::auth(&mut ws, &keys.auth_key, &nonce, device).await?;
    let _ = ws.close(None).await;
    config::save_keys(&keys)?;
    let cfg = config::Config {
        server: addr.to_string(),
        cert_sha256: hex::encode(fp),
        device_id: hex::encode(device),
        max_item_bytes: config::DEFAULT_MAX_ITEM,
        sync_primary: false,
        history_max_items: config::DEFAULT_HISTORY_MAX_ITEMS,
        history_max_age_secs: config::DEFAULT_HISTORY_MAX_AGE_SECS,
        history_max_bytes: config::DEFAULT_HISTORY_MAX_BYTES,
    };
    cfg.save()?;
    println!("Joined. Config: {}", config::config_dir().join("config.toml").display());
    Ok(())
}

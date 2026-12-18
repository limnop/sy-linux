mod clipboard;
mod config;
mod daemon;
mod net;

use anyhow::{Result, bail};
use std::io::Write;

const USAGE: &str = "usage:
  sy join <ip:port>   pair this device with a sy-server
  sy daemon           run the background sync daemon";

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args: Vec<String> = std::env::args().collect();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    match args.get(1).map(String::as_str) {
        Some("join") => {
            let Some(addr) = args.get(2) else { bail!("{USAGE}") };
            rt.block_on(join(addr))
        }
        Some("daemon") => rt.block_on(daemon::run()),
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2)
        }
    }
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
    };
    cfg.save()?;
    println!("Joined. Config: {}", config::config_dir().join("config.toml").display());
    Ok(())
}

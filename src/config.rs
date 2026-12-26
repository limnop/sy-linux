//! Client configuration and key storage.
//!
//! ~/.config/sy/config.toml   (server, pinned cert fingerprint, device id, limits)
//! ~/.local/share/sy/keys     (64 bytes: auth_key || enc_key, mode 0600)

use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const DEFAULT_MAX_ITEM: u64 = 20 * 1024 * 1024;
pub const DEFAULT_DIRECT_UPLOAD_MAX: u64 = 2 * 1024 * 1024 * 1024;
pub const DEFAULT_HISTORY_MAX_ITEMS: u64 = 500;
pub const DEFAULT_HISTORY_MAX_AGE_SECS: u64 = 7 * 24 * 3600;
pub const DEFAULT_HISTORY_MAX_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Config {
    /// "ip:port"
    pub server: String,
    /// Hex SHA-256 of the server certificate (TOFU pin from `sy register` / `sy join`).
    pub cert_sha256: String,
    /// Sync circle username (unique per circle on sy-server).
    #[serde(default)]
    pub username: String,
    pub device_id: String,
    /// Human-readable device name used as sync source in filenames & history.
    #[serde(default = "default_device_name")]
    pub device_name: String,
    /// Max size of the largest representation of one clipboard item.
    #[serde(default = "default_max_item")]
    pub max_item_bytes: u64,
    /// Cap for targeted (direct) uploads; 0 = unlimited. Bypasses max_item_bytes.
    #[serde(default = "default_direct_upload_max")]
    pub direct_upload_max_bytes: u64,
    /// Also sync PRIMARY selection (select-to-copy). Off by default.
    #[serde(default)]
    pub sync_primary: bool,
    /// Max number of items kept in local history (0 = unlimited).
    #[serde(default = "default_history_max_items")]
    pub history_max_items: u64,
    /// Max age of local history items in seconds (0 = unlimited).
    #[serde(default = "default_history_max_age_secs")]
    pub history_max_age_secs: u64,
    /// Max total payload bytes kept in local history (0 = unlimited).
    #[serde(default = "default_history_max_bytes")]
    pub history_max_bytes: u64,
    /// Enable federated relay cluster mode (multi-path chunking for >256 KiB items).
    #[serde(default)]
    pub federated: bool,
    /// Optional user-configured auxiliary relays merged with core-advertised relays.
    #[serde(default)]
    pub extra_relays: Vec<sy_proto::RelayEndpoint>,
}

fn default_max_item() -> u64 {
    DEFAULT_MAX_ITEM
}
fn default_direct_upload_max() -> u64 {
    DEFAULT_DIRECT_UPLOAD_MAX
}
fn default_history_max_items() -> u64 {
    DEFAULT_HISTORY_MAX_ITEMS
}
fn default_history_max_age_secs() -> u64 {
    DEFAULT_HISTORY_MAX_AGE_SECS
}
fn default_history_max_bytes() -> u64 {
    DEFAULT_HISTORY_MAX_BYTES
}

pub fn default_device_name() -> String {
    let mut buf = [0u8; 128];
    let ok = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) } == 0;
    if ok {
        let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let name = String::from_utf8_lossy(&buf[..len]).trim().to_string();
        if !name.is_empty() {
            return name;
        }
    }
    "linux".to_string()
}

fn xdg(var: &str, fallback: &str) -> PathBuf {
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(fallback))
}

pub fn config_dir() -> PathBuf {
    xdg("XDG_CONFIG_HOME", ".config").join("sy")
}

pub fn data_dir() -> PathBuf {
    xdg("XDG_DATA_HOME", ".local/share").join("sy")
}

pub fn blobs_dir() -> PathBuf {
    data_dir().join("blobs")
}

pub fn files_dir() -> PathBuf {
    data_dir().join("files")
}

pub fn received_dir() -> PathBuf {
    data_dir().join("received")
}

pub fn spool_dir() -> PathBuf {
    data_dir().join("spool")
}

pub fn history_db_path() -> PathBuf {
    data_dir().join("history.db")
}

impl Config {
    pub fn load() -> Result<Self> {
        let p = config_dir().join("config.toml");
        let s = std::fs::read_to_string(&p).with_context(|| format!("{} (run `sy join` first)", p.display()))?;
        Ok(toml::from_str(&s)?)
    }

    pub fn save(&self) -> Result<()> {
        std::fs::create_dir_all(config_dir())?;
        std::fs::write(config_dir().join("config.toml"), toml::to_string(self)?)?;
        Ok(())
    }

    pub fn device_id(&self) -> Result<[u8; 16]> {
        hex::decode(&self.device_id)?.try_into().map_err(|_| anyhow!("bad device_id"))
    }

    pub fn cert_pin(&self) -> Result<[u8; 32]> {
        hex::decode(&self.cert_sha256)?.try_into().map_err(|_| anyhow!("bad cert_sha256"))
    }
}

pub fn load_keys() -> Result<sy_proto::Keys> {
    let p = data_dir().join("keys");
    let b: [u8; 64] = std::fs::read(&p)
        .with_context(|| format!("{} (run `sy join` first)", p.display()))?
        .try_into()
        .map_err(|_| anyhow!("corrupt key file"))?;
    Ok(sy_proto::Keys::from_bytes(&b))
}

pub fn save_keys(k: &sy_proto::Keys) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::create_dir_all(data_dir())?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(data_dir().join("keys"))?;
    f.write_all(&k.to_bytes())?;
    Ok(())
}

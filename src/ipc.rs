//! Local Unix domain socket IPC between `sy` (TUI/CLI) and `sy daemon`.
//!
//! Line-oriented protocol (0600 socket in `$XDG_RUNTIME_DIR/sy.sock`):
//!   PING           -> OK
//!   RECOPY <id>    -> OK | ERR <msg>
//!   RELOAD         -> OK | ERR <msg>
//!   DEVICES        -> OK <json> | ERR <msg>   (roster + latest probe events)
//!   PROBE [hex]    -> OK | ERR <msg>          (no arg = all devices)
//!   REFRESH_DEVICES-> OK | ERR <msg>

use crate::config;
use anyhow::{Context, Result, anyhow, bail};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::{UnixListener, UnixStream};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcCmd {
    Ping,
    Recopy(String),
    Reload,
    Devices,
    Probe(Option<String>),
    RefreshDevices,
    Upload { target: String, paths: Vec<String> },
    UploadStatus,
    Kick(String),
}

pub fn socket_path() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        let p = PathBuf::from(dir);
        if p.is_dir() {
            return p.join("sy.sock");
        }
    }
    config::data_dir().join("sy.sock")
}

pub fn bind_listener() -> Result<UnixListener> {
    let path = socket_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if path.exists() {
        let _ = std::fs::remove_file(&path);
    }
    let listener = UnixListener::bind(&path).with_context(|| format!("bind {}", path.display()))?;
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    Ok(listener)
}

pub async fn read_cmd(stream: &mut UnixStream) -> Result<IpcCmd> {
    let mut reader = TokioBufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        bail!("empty ipc request");
    }
    let trimmed = line.trim();
    if trimmed == "PING" {
        Ok(IpcCmd::Ping)
    } else if trimmed == "RELOAD" {
        Ok(IpcCmd::Reload)
    } else if let Some(id) = trimmed.strip_prefix("RECOPY ") {
        let id = id.trim();
        if id.is_empty() {
            bail!("missing item id");
        }
        Ok(IpcCmd::Recopy(id.to_string()))
    } else if trimmed == "DEVICES" {
        Ok(IpcCmd::Devices)
    } else if trimmed == "REFRESH_DEVICES" {
        Ok(IpcCmd::RefreshDevices)
    } else if trimmed == "PROBE" {
        Ok(IpcCmd::Probe(None))
    } else if let Some(target) = trimmed.strip_prefix("PROBE ") {
        let t = target.trim();
        if t.is_empty() { Ok(IpcCmd::Probe(None)) } else { Ok(IpcCmd::Probe(Some(t.to_string()))) }
    } else if trimmed == "UPLOAD_STATUS" {
        Ok(IpcCmd::UploadStatus)
    } else if let Some(rest) = trimmed.strip_prefix("UPLOAD ") {
        let mut parts = rest.splitn(2, ' ');
        let target = parts.next().unwrap_or("").trim().to_string();
        let json = parts.next().unwrap_or("[]");
        let paths: Vec<String> = serde_json::from_str(json).map_err(|e| anyhow!("bad paths json: {e}"))?;
        if target.is_empty() || paths.is_empty() { bail!("upload needs target and paths"); }
        Ok(IpcCmd::Upload { target, paths })
    } else if let Some(target) = trimmed.strip_prefix("KICK ") {
        let t = target.trim();
        if t.is_empty() { bail!("kick needs target device id"); }
        Ok(IpcCmd::Kick(t.to_string()))
    } else {
        bail!("unknown ipc command")
    }
}

pub async fn write_reply(stream: &mut UnixStream, res: Result<()>) {
    let line = match res {
        Ok(()) => "OK\n".to_string(),
        Err(e) => format!("ERR {}\n", e.to_string().replace('\n', " ")),
    };
    let _ = stream.write_all(line.as_bytes()).await;
    let _ = stream.shutdown().await;
}

pub async fn write_data_reply(stream: &mut UnixStream, res: Result<String>) {
    let line = match res {
        Ok(json) => format!("OK {}\n", json.replace('\n', " ")),
        Err(e) => format!("ERR {}\n", e.to_string().replace('\n', " ")),
    };
    let _ = stream.write_all(line.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn wire(cmd: &IpcCmd) -> String {
    match cmd {
        IpcCmd::Ping => "PING\n".to_string(),
        IpcCmd::Reload => "RELOAD\n".to_string(),
        IpcCmd::Recopy(id) => format!("RECOPY {id}\n"),
        IpcCmd::Devices => "DEVICES\n".to_string(),
        IpcCmd::RefreshDevices => "REFRESH_DEVICES\n".to_string(),
        IpcCmd::Probe(None) => "PROBE\n".to_string(),
        IpcCmd::Probe(Some(t)) => format!("PROBE {t}\n"),
        IpcCmd::UploadStatus => "UPLOAD_STATUS\n".to_string(),
        IpcCmd::Upload { target, paths } => format!("UPLOAD {} {}\n", target, serde_json::to_string(paths).unwrap_or_else(|_| "[]".into())),
        IpcCmd::Kick(t) => format!("KICK {t}\n"),
    }
}

fn round_trip(cmd: &IpcCmd) -> Result<String> {
    let path = socket_path();
    let mut stream = StdUnixStream::connect(&path).map_err(|_| anyhow!("守护进程未运行 (请先启动 `sy daemon`)"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    stream.write_all(wire(cmd).as_bytes())?;
    let mut reader = BufReader::new(stream);
    let mut reply = String::new();
    reader.read_line(&mut reply)?;
    Ok(reply.trim().to_string())
}

/// Synchronous client helper for the TUI thread (no data reply).
pub fn send_cmd(cmd: &IpcCmd) -> Result<()> {
    let r = round_trip(cmd)?;
    if r == "OK" {
        Ok(())
    } else if let Some(msg) = r.strip_prefix("ERR ") {
        bail!("{msg}")
    } else {
        bail!("unexpected ipc reply: {r}")
    }
}

/// Synchronous client helper expecting an `OK <json>` data reply.
pub fn send_cmd_data(cmd: &IpcCmd) -> Result<String> {
    let r = round_trip(cmd)?;
    if let Some(json) = r.strip_prefix("OK ") {
        Ok(json.to_string())
    } else if r == "OK" {
        Ok(String::new())
    } else if let Some(msg) = r.strip_prefix("ERR ") {
        bail!("{msg}")
    } else {
        bail!("unexpected ipc reply: {r}")
    }
}

pub fn daemon_alive() -> bool {
    send_cmd(&IpcCmd::Ping).is_ok()
}

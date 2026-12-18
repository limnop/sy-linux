//! Local Unix domain socket IPC between `sy` (TUI/CLI) and `sy daemon`.
//!
//! Line-oriented protocol (0600 socket in `$XDG_RUNTIME_DIR/sy.sock`):
//!   PING           -> OK
//!   RECOPY <id>    -> OK | ERR <msg>
//!   RELOAD         -> OK | ERR <msg>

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

/// Synchronous client helper for the TUI thread.
pub fn send_cmd(cmd: &IpcCmd) -> Result<()> {
    let path = socket_path();
    let mut stream = StdUnixStream::connect(&path).map_err(|_| anyhow!("守护进程未运行 (请先启动 `sy daemon`)"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let wire = match cmd {
        IpcCmd::Ping => "PING\n".to_string(),
        IpcCmd::Reload => "RELOAD\n".to_string(),
        IpcCmd::Recopy(id) => format!("RECOPY {id}\n"),
    };
    stream.write_all(wire.as_bytes())?;
    let mut reader = BufReader::new(stream);
    let mut reply = String::new();
    reader.read_line(&mut reply)?;
    let r = reply.trim();
    if r == "OK" {
        Ok(())
    } else if let Some(msg) = r.strip_prefix("ERR ") {
        bail!("{msg}")
    } else {
        bail!("unexpected ipc reply: {r}")
    }
}

pub fn daemon_alive() -> bool {
    send_cmd(&IpcCmd::Ping).is_ok()
}

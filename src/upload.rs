//! Targeted (single-device) file upload: streams a file in 64 KiB chunks through
//! a bounded channel so the daemon's session loop keeps receiving/serving IPC.
//! Memory stays constant regardless of file size; the bounded channel provides
//! backpressure on slow links. No payload hashing (digest left empty).

use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use sy_proto::{CHUNK_SIZE, ClipMeta, Frame, Keys, Representation, StreamEncryptor};
use tokio::sync::mpsc;
use crate::daemon::CtrlMsg;
use crate::federated::{self, FEDERATED_THRESHOLD};

#[derive(Clone, Serialize, Deserialize)]
pub struct UploadState {
    /// "idle" | "active" | "done" | "error"
    pub phase: String,
    pub target: String,
    pub name: String,
    pub total: u64,
    pub sent: u64,
    pub error: String,
    #[serde(skip)]
    pub id: [u8; 16],
}

impl Default for UploadState {
    fn default() -> Self {
        Self { phase: "idle".into(), target: String::new(), name: String::new(), total: 0, sent: 0, error: String::new(), id: [0; 16] }
    }
}

pub type SharedUpload = Arc<Mutex<UploadState>>;

pub fn new_shared() -> SharedUpload {
    Arc::new(Mutex::new(UploadState::default()))
}

fn set_err(state: &SharedUpload, msg: String) {
    let mut s = state.lock().unwrap();
    s.phase = "error".into();
    s.error = msg;
}

/// Stream `paths` to `target` as one targeted transfer. Updates `state` progress;
/// aborts early if `cancel` is set (e.g. server reported the target offline).
#[allow(clippy::too_many_arguments)]
pub async fn stream_direct_upload(
    payload: mpsc::Sender<Frame>,
    mut relays: Vec<mpsc::Sender<Frame>>,
    ctrl: mpsc::UnboundedSender<CtrlMsg>,
    keys: Keys,
    dev: [u8; 16],
    target: [u8; 16],
    paths: Vec<PathBuf>,
    source: String,
    state: SharedUpload,
    cancel: Arc<AtomicBool>,
) {
    match run(&payload, &mut relays, &keys, dev, target, &paths, &source, &state, &cancel).await {
        Ok((id, created_ms)) => {
            let _ = ctrl.send(CtrlMsg::UploadDone { id, created_ms, target, paths });
        }
        Err(e) => {
            let id = current_id(&state);
            set_err(&state, format!("{e:#}"));
            let _ = payload.try_send(Frame::ClipAbort { id });
            for r in &relays {
                let _ = r.try_send(Frame::ClipAbort { id });
            }
            let _ = ctrl.send(CtrlMsg::UploadFailed);
        }
    }
}

fn current_id(state: &SharedUpload) -> [u8; 16] {
    state.lock().unwrap().id
}

#[allow(clippy::too_many_arguments)]
async fn run(
    payload: &mpsc::Sender<Frame>,
    relays: &mut Vec<mpsc::Sender<Frame>>,
    keys: &Keys,
    dev: [u8; 16],
    target: [u8; 16],
    paths: &[PathBuf],
    source: &str,
    state: &SharedUpload,
    cancel: &Arc<AtomicBool>,
) -> anyhow::Result<([u8; 16], u64)> {
    // Gather file metadata.
    let mut reps = Vec::new();
    let mut total = 0u64;
    for p in paths {
        let meta = std::fs::metadata(p).map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))?;
        if !meta.is_file() {
            anyhow::bail!("{} 不是文件", p.display());
        }
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "file".into());
        let len = meta.len();
        total += len;
        reps.push((p.clone(), name, len));
    }
    if reps.is_empty() {
        anyhow::bail!("没有可上传的文件");
    }
    let id: [u8; 16] = sy_proto::random_bytes()?;
    state.lock().unwrap().id = id;
    let name_summary = if reps.len() == 1 {
        reps[0].1.clone()
    } else {
        format!("{} (+{} 个文件)", reps[0].1, reps.len() - 1)
    };
    {
        let mut s = state.lock().unwrap();
        s.phase = "active".into();
        s.target = hex::encode(target);
        s.name = name_summary;
        s.total = total;
        s.sent = 0;
        s.error = String::new();
    }
    cancel.store(false, Ordering::Relaxed);

    let (mut enc, prefix) = StreamEncryptor::new(&keys.enc_key, &id)?;
    payload.send(Frame::DirectStart { id, from: dev, target, prefix }).await
        .map_err(|_| anyhow::anyhow!("发送通道已关闭"))?;

    let created_ms = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
    let meta = ClipMeta {
        created_unix_ms: created_ms,
        reps: reps.iter().map(|(_, name, len)| Representation {
            mime: "application/octet-stream".into(), len: *len, file_name: Some(name.clone()),
        }).collect(),
        source: source.to_string(),
        digest: String::new(),
        primary_digest: String::new(),
    };
    let mut remaining = total;
    let meta_last = remaining == 0;
    let (_, meta_ct) = enc.seal_indexed(&meta.encode()?, meta_last)?;
    payload.send(Frame::ClipChunk { id, last: meta_last, data: meta_ct }).await
        .map_err(|_| anyhow::anyhow!("发送通道已关闭"))?;

    let use_federated = total > FEDERATED_THRESHOLD && !relays.is_empty();
    if use_federated {
        let mut live = Vec::with_capacity(relays.len());
        for r in relays.drain(..) {
            if r.send(Frame::RelayRoute { id, target: Some(target) }).await.is_ok() {
                live.push(r);
            }
        }
        *relays = live;
    }
    let multi = use_federated && !relays.is_empty();
    let mut rr_hint = 0usize;

    let mut buf = vec![0u8; CHUNK_SIZE];
    for (path, _, len) in &reps {
        let mut reader = std::fs::File::open(path)?;
        let mut left = *len;
        while left > 0 {
            if cancel.load(Ordering::Relaxed) {
                anyhow::bail!("上传已取消");
            }
            let want = (left as usize).min(CHUNK_SIZE);
            let mut filled = 0;
            while filled < want {
                let n = reader.read(&mut buf[filled..want])?;
                if n == 0 { anyhow::bail!("文件在上传期间被截断: {}", path.display()); }
                filled += n;
            }
            left -= filled as u64;
            remaining -= filled as u64;
            let last = remaining == 0;
            let (seq, ct) = enc.seal_indexed(&buf[..filled], last)?;
            if multi {
                let f = Frame::ClipChunkSeq { id, seq, last, data: ct };
                federated::dispatch_chunk(payload, relays, &mut rr_hint, f).await?;
            } else {
                payload.send(Frame::ClipChunk { id, last, data: ct }).await
                    .map_err(|_| anyhow::anyhow!("发送通道已关闭"))?;
            }
            let mut s = state.lock().unwrap();
            s.sent += filled as u64;
        }
    }
    let mut s = state.lock().unwrap();
    s.phase = "done".into();
    s.sent = s.total;
    Ok((id, created_ms))
}

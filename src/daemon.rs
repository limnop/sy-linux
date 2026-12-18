//! syd: background sync loop (clipboard <-> relay).

use crate::clipboard::{self, Clip, TEXT_MIMES};
use crate::config::{self, Config};
use crate::net;
use anyhow::{Result, bail};
use futures_util::{SinkExt, StreamExt};
use log::{info, warn};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use sy_proto::{CHUNK_SIZE, ClipMeta, Frame, Keys, Representation, StreamDecryptor, StreamEncryptor};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio_tungstenite::tungstenite::Message;

const MAX_INFLIGHT: usize = 4;

pub async fn run() -> Result<()> {
    let cfg = Config::load()?;
    let keys = config::load_keys()?;
    let (ltx, mut lrx) = tokio::sync::mpsc::unbounded_channel();
    let cb = clipboard::spawn(ltx, cfg.max_item_bytes)?;
    info!("clipboard monitor started; server {}", cfg.server);
    let mut backoff = 1u64;
    loop {
        match session(&cfg, &keys, &mut lrx, &cb, &mut backoff).await {
            Ok(()) => info!("disconnected"),
            Err(e) => warn!("session: {e:#}"),
        }
        tokio::time::sleep(Duration::from_secs(backoff)).await;
        backoff = (backoff * 2).min(30);
    }
}

struct Incoming {
    dec: StreamDecryptor,
    meta: Option<ClipMeta>,
    expect: u64,
    buf: Vec<u8>,
}

async fn session(cfg: &Config, keys: &Keys, lrx: &mut UnboundedReceiver<Clip>, cb: &clipboard::ClipboardHandle, backoff: &mut u64) -> Result<()> {
    let dev = cfg.device_id()?;
    let (mut ws, _) = net::connect(&cfg.server, Some(cfg.cert_pin()?)).await?;
    let (_, nonce) = net::hello(&mut ws, dev).await?;
    net::auth(&mut ws, &keys.auth_key, &nonce, dev).await?;
    info!("connected to {}", cfg.server);
    *backoff = 1;
    // 丢弃不补: anything copied while offline is not sent.
    while lrx.try_recv().is_ok() {}

    let (mut sink, mut stream) = ws.split();
    let mut ping = tokio::time::interval(Duration::from_secs(30));
    ping.tick().await;
    let mut inflight: HashMap<[u8; 16], Incoming> = HashMap::new();
    loop {
        tokio::select! {
            clip = lrx.recv() => {
                let Some(clip) = clip else { bail!("clipboard thread gone") };
                for f in encrypt_clip(keys, dev, &clip)? {
                    sink.send(Message::binary(f.encode()?)).await?;
                }
                info!("↑ sent {} bytes", clip.reps.iter().map(|r| r.1.len()).sum::<usize>());
            }
            msg = tokio::time::timeout(Duration::from_secs(90), stream.next()) => {
                let msg = match msg { Err(_) => bail!("server idle timeout"), Ok(None) => return Ok(()), Ok(Some(m)) => m? };
                let Message::Binary(b) = msg else { continue };
                match Frame::decode(&b)? {
                    Frame::ClipStart { id, prefix, .. } => {
                        if inflight.len() >= MAX_INFLIGHT { inflight.clear(); }
                        inflight.insert(id, Incoming { dec: StreamDecryptor::new(&keys.enc_key, &id, prefix)?, meta: None, expect: 0, buf: Vec::new() });
                    }
                    Frame::ClipChunk { id, last, data } => {
                        let Some(inc) = inflight.get_mut(&id) else { continue };
                        match feed(inc, &data, last, cfg.max_item_bytes) {
                            Ok(false) => {}
                            Ok(true) => {
                                let inc = inflight.remove(&id).unwrap();
                                let clip = assemble(inc)?;
                                info!("↓ received {} bytes", clip.reps.first().map(|r| r.1.len()).unwrap_or(0));
                                cb.set(clip);
                            }
                            Err(e) => { warn!("dropping incoming item: {e:#}"); inflight.remove(&id); }
                        }
                    }
                    Frame::ClipAbort { id } => { inflight.remove(&id); }
                    _ => {}
                }
            }
            _ = ping.tick() => {
                sink.send(Message::binary(Frame::Ping.encode()?)).await?;
            }
        }
    }
}

/// Returns Ok(true) when the item is complete.
fn feed(inc: &mut Incoming, data: &[u8], last: bool, max: u64) -> Result<bool> {
    let pt = inc.dec.open(data, last)?;
    if inc.meta.is_none() {
        let meta = ClipMeta::decode(&pt)?;
        if meta.reps.iter().any(|r| r.len > max) {
            bail!("item exceeds local size limit");
        }
        inc.expect = meta.reps.iter().map(|r| r.len).sum();
        inc.meta = Some(meta);
    } else {
        if inc.buf.len() as u64 + pt.len() as u64 > inc.expect {
            bail!("more data than announced");
        }
        inc.buf.extend_from_slice(&pt);
    }
    if last && inc.buf.len() as u64 != inc.expect {
        bail!("truncated item");
    }
    Ok(last)
}

fn assemble(inc: Incoming) -> Result<Clip> {
    let meta = inc.meta.unwrap();
    let mut reps = Vec::new();
    let mut off = 0usize;
    for r in meta.reps {
        let d = Arc::new(inc.buf[off..off + r.len as usize].to_vec());
        off += r.len as usize;
        if TEXT_MIMES.contains(&r.mime.as_str()) {
            for m in TEXT_MIMES {
                if !reps.iter().any(|(x, _): &(String, _)| x == m) {
                    reps.push((m.to_string(), d.clone()));
                }
            }
        } else {
            reps.push((r.mime, d));
        }
    }
    Ok(Clip { reps })
}

fn encrypt_clip(keys: &Keys, dev: [u8; 16], clip: &Clip) -> Result<Vec<Frame>> {
    let id: [u8; 16] = sy_proto::random_bytes()?;
    let (mut enc, prefix) = StreamEncryptor::new(&keys.enc_key, &id)?;
    let meta = ClipMeta {
        created_unix_ms: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_millis() as u64,
        reps: clip.reps.iter().map(|(m, d)| Representation { mime: m.clone(), len: d.len() as u64, file_name: None }).collect(),
    };
    let body: Vec<&[u8]> = clip.reps.iter().flat_map(|(_, d)| d.chunks(CHUNK_SIZE)).collect();
    let mut frames = vec![Frame::ClipStart { id, from: dev, prefix }];
    frames.push(Frame::ClipChunk { id, last: body.is_empty(), data: enc.seal(&meta.encode()?, body.is_empty())? });
    let n = body.len();
    for (i, c) in body.into_iter().enumerate() {
        frames.push(Frame::ClipChunk { id, last: i + 1 == n, data: enc.seal(c, i + 1 == n)? });
    }
    Ok(frames)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keys() -> Keys {
        Keys::from_bytes(&[0x42u8; 64])
    }

    fn roundtrip(clip: &Clip, max: u64) -> Result<Clip> {
        let keys = test_keys();
        let frames = encrypt_clip(&keys, [1u8; 16], clip)?;
        let (id, prefix) = match &frames[0] {
            Frame::ClipStart { id, prefix, .. } => (*id, *prefix),
            _ => panic!("expected ClipStart"),
        };
        let mut inc = Incoming {
            dec: StreamDecryptor::new(&keys.enc_key, &id, prefix)?,
            meta: None,
            expect: 0,
            buf: Vec::new(),
        };
        let mut done = false;
        for f in &frames[1..] {
            if let Frame::ClipChunk { last, data, .. } = f {
                done = feed(&mut inc, data, *last, max)?;
            }
        }
        assert!(done);
        assemble(inc)
    }

    #[test]
    fn text_roundtrip_multichunk() {
        let big = "你好，SyncClipboard-RE!\n".repeat(10_000); // > 200 KiB, multiple 64 KiB chunks
        let clip = Clip { reps: vec![("text/plain;charset=utf-8".into(), Arc::new(big.as_bytes().to_vec()))] };
        let out = roundtrip(&clip, 1024 * 1024).unwrap();
        assert!(out.reps.iter().any(|(m, d)| m == "text/plain;charset=utf-8" && d.as_slice() == big.as_bytes()));
        // All standard text MIME aliases should be populated for Wayland apps.
        assert_eq!(out.reps.len(), TEXT_MIMES.len());
    }

    #[test]
    fn rejects_over_limit() {
        let clip = Clip { reps: vec![("text/plain".into(), Arc::new(vec![b'a'; 1024]))] };
        assert!(roundtrip(&clip, 512).is_err());
    }
}

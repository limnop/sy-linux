//! Federated relay pool & backpressure work-stealing chunk dispatcher.
//!
//! Each auxiliary relay maintains an independent TLS+WS connection authenticated
//! via the core-issued short-lived `RelayTicket`. Outbound 64 KiB chunks are
//! dispatched to whichever channel (core or auxiliary relay) has buffer capacity
//! first, eliminating head-of-line slow-link bottlenecks. If an auxiliary relay
//! disconnects mid-transfer, remaining chunks automatically fall back to core.

use crate::net;
use anyhow::{Result, anyhow};
use futures_util::{SinkExt, StreamExt};
use log::{info, warn};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use sy_proto::{Frame, RelayEndpoint};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;

/// Items strictly larger than 256 KiB enable multi-path federated chunking.
pub const FEDERATED_THRESHOLD: u64 = 256 * 1024;
/// Bounded per-channel outbound queue: 16 * 64 KiB = 1 MiB.
pub const CHANNEL_QUEUE_CAP: usize = 16;

struct RelayWorker {
    tx: mpsc::Sender<Frame>,
    connected: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

/// Manages auxiliary data-plane relay connections for a single core session.
pub struct RelayPool {
    workers: Vec<RelayWorker>,
    active_count: Arc<AtomicUsize>,
    inbound_tx: mpsc::Sender<Frame>,
}

impl RelayPool {
    pub fn new(inbound_tx: mpsc::Sender<Frame>) -> Self {
        Self {
            workers: Vec::new(),
            active_count: Arc::new(AtomicUsize::new(0)),
            inbound_tx,
        }
    }

    pub fn active_count(&self) -> usize {
        self.active_count.load(Ordering::Relaxed)
    }

    /// Return senders for all currently connected auxiliary relays.
    pub fn active_senders(&self) -> Vec<mpsc::Sender<Frame>> {
        self.workers
            .iter()
            .filter(|w| w.connected.load(Ordering::Relaxed))
            .map(|w| w.tx.clone())
            .collect()
    }

    /// Replace current auxiliary relay workers with a fresh endpoint + ticket set.
    pub fn configure(
        &mut self,
        core_addr: &str,
        endpoints: Vec<RelayEndpoint>,
        username: String,
        device: [u8; 16],
        ticket: Vec<u8>,
        expires_unix: u64,
    ) {
        self.clear();
        if ticket.is_empty() || expires_unix == 0 {
            return;
        }
        let mut seen = HashSet::new();
        seen.insert(core_addr.trim().to_string());
        for ep in endpoints {
            let addr = ep.addr.trim().to_string();
            if addr.is_empty() || !seen.insert(addr.clone()) {
                continue;
            }
            let pin = hex::decode(ep.fingerprint.trim())
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok());
            let (tx, rx) = mpsc::channel::<Frame>(CHANNEL_QUEUE_CAP);
            let connected = Arc::new(AtomicBool::new(false));
            let active_count = self.active_count.clone();
            let inbound_tx = self.inbound_tx.clone();
            let u = username.clone();
            let t = ticket.clone();
            let conn_flag = connected.clone();
            let handle = tokio::spawn(async move {
                relay_worker_loop(addr, pin, u, device, t, expires_unix, rx, inbound_tx, conn_flag, active_count).await;
            });
            self.workers.push(RelayWorker { tx, connected, handle });
        }
    }

    pub fn clear(&mut self) {
        for w in self.workers.drain(..) {
            w.handle.abort();
            if w.connected.swap(false, Ordering::Relaxed) {
                self.active_count.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

impl Drop for RelayPool {
    fn drop(&mut self) {
        self.clear();
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_worker_loop(
    addr: String,
    pin: Option<[u8; 32]>,
    username: String,
    device: [u8; 16],
    ticket: Vec<u8>,
    expires_unix: u64,
    mut out_rx: mpsc::Receiver<Frame>,
    inbound_tx: mpsc::Sender<Frame>,
    connected: Arc<AtomicBool>,
    active_count: Arc<AtomicUsize>,
) {
    let mut backoff = 1u64;
    loop {
        match run_relay_once(
            &addr,
            pin,
            &username,
            device,
            &ticket,
            expires_unix,
            &mut out_rx,
            &inbound_tx,
            &connected,
            &active_count,
        )
        .await
        {
            Ok(()) => info!("auxiliary relay {addr} closed"),
            Err(e) => warn!("auxiliary relay {addr}: {e:#}"),
        }
        if connected.swap(false, Ordering::Relaxed) {
            active_count.fetch_sub(1, Ordering::Relaxed);
        }
        // Drain any stale frames queued while disconnected so senders don't stall.
        while out_rx.try_recv().is_ok() {}
        tokio::time::sleep(Duration::from_secs(backoff)).await;
        backoff = (backoff * 2).min(30);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_relay_once(
    addr: &str,
    pin: Option<[u8; 32]>,
    username: &str,
    device: [u8; 16],
    ticket: &[u8],
    expires_unix: u64,
    out_rx: &mut mpsc::Receiver<Frame>,
    inbound_tx: &mpsc::Sender<Frame>,
    connected: &Arc<AtomicBool>,
    active_count: &Arc<AtomicUsize>,
) -> Result<()> {
    let (mut ws, _) = net::connect(addr, pin).await?;
    let _nonce = net::hello(&mut ws, device).await?;
    net::relay_login(&mut ws, username, device, ticket.to_vec(), expires_unix).await?;
    info!("auxiliary relay connected: {addr}");
    if !connected.swap(true, Ordering::Relaxed) {
        active_count.fetch_add(1, Ordering::Relaxed);
    }
    let (mut sink, mut stream) = ws.split();
    let mut ping = tokio::time::interval(Duration::from_secs(30));
    ping.tick().await;
    loop {
        tokio::select! {
            msg = tokio::time::timeout(Duration::from_secs(90), stream.next()) => {
                let msg = match msg {
                    Err(_) => return Err(anyhow!("idle timeout")),
                    Ok(None) => return Ok(()),
                    Ok(Some(m)) => m?,
                };
                let Message::Binary(b) = msg else { continue };
                match Frame::decode(&b)? {
                    Frame::Ping => {
                        sink.send(Message::binary(Frame::Pong.encode()?)).await?;
                    }
                    Frame::Pong => {}
                    f @ (Frame::ClipChunkSeq { .. } | Frame::ClipAbort { .. }) => {
                        if inbound_tx.send(f).await.is_err() {
                            return Ok(());
                        }
                    }
                    _ => {}
                }
            }
            out = out_rx.recv() => {
                let Some(f) = out else { return Ok(()) };
                sink.send(Message::binary(f.encode()?)).await?;
            }
            _ = ping.tick() => {
                sink.send(Message::binary(Frame::Ping.encode()?)).await?;
            }
        }
    }
}

/// Dispatch one `ClipChunkSeq` frame to whichever channel (core or an auxiliary
/// relay) has queue capacity first. If an auxiliary relay channel closes, it is
/// removed from `relays` and the frame seamlessly falls back to `core`.
pub async fn dispatch_chunk(
    core: &mpsc::Sender<Frame>,
    relays: &mut Vec<mpsc::Sender<Frame>>,
    rr_hint: &mut usize,
    mut frame: Frame,
) -> Result<()> {
    loop {
        // Fast path: try non-blocking send starting at rr_hint across relays + core
        // so fast links drain proportionally without waiting.
        let total = relays.len() + 1;
        let start = *rr_hint % total;
        let mut dead_idx = None;
        for step in 0..total {
            let idx = (start + step) % total;
            if idx < relays.len() {
                match relays[idx].try_send(frame) {
                    Ok(()) => {
                        *rr_hint = idx + 1;
                        return Ok(());
                    }
                    Err(mpsc::error::TrySendError::Closed(f)) => {
                        frame = f;
                        dead_idx = Some(idx);
                        break;
                    }
                    Err(mpsc::error::TrySendError::Full(f)) => {
                        frame = f;
                    }
                }
            } else {
                match core.try_send(frame) {
                    Ok(()) => {
                        *rr_hint = 0;
                        return Ok(());
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        return Err(anyhow!("核心发送通道已关闭"));
                    }
                    Err(mpsc::error::TrySendError::Full(f)) => {
                        frame = f;
                    }
                }
            }
        }
        if let Some(idx) = dead_idx {
            relays.remove(idx);
            continue;
        }

        // All queues full: await whichever channel frees a slot first.
        if relays.is_empty() {
            core.send(frame).await.map_err(|_| anyhow!("核心发送通道已关闭"))?;
            return Ok(());
        }
        if relays.len() == 1 {
            let closed_relay = {
                let r0 = &relays[0];
                tokio::select! {
                    p = r0.reserve() => match p {
                        Ok(permit) => { permit.send(frame); return Ok(()); }
                        Err(_) => true,
                    },
                    p = core.reserve() => {
                        let permit = p.map_err(|_| anyhow!("核心发送通道已关闭"))?;
                        permit.send(frame);
                        return Ok(());
                    }
                }
            };
            if closed_relay {
                relays.remove(0);
                continue;
            }
        } else {
            // N >= 2 auxiliary relays: race core against all relays via select_all.
            let closed_idx = {
                let mut futs: Vec<std::pin::Pin<Box<dyn std::future::Future<Output = (Option<usize>, std::result::Result<mpsc::Permit<'_, Frame>, mpsc::error::SendError<()>>)> + Send + '_>>> = relays
                    .iter()
                    .enumerate()
                    .map(|(i, tx)| {
                        let fut: std::pin::Pin<Box<dyn std::future::Future<Output = _> + Send + '_>> =
                            Box::pin(async move { (Some(i), tx.reserve().await) });
                        fut
                    })
                    .collect();
                futs.push(Box::pin(async move { (None, core.reserve().await) }));
                let ((who, res), _, _) = futures_util::future::select_all(futs).await;
                match (who, res) {
                    (Some(_), Ok(permit)) => { permit.send(frame); return Ok(()); }
                    (Some(i), Err(_)) => Some(i),
                    (None, Ok(permit)) => { permit.send(frame); return Ok(()); }
                    (None, Err(_)) => return Err(anyhow!("核心发送通道已关闭")),
                }
            };
            if let Some(i) = closed_idx {
                relays.remove(i);
                continue;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dispatch_falls_back_to_core_when_relay_closes() {
        let (core_tx, mut core_rx) = mpsc::channel(4);
        let (relay_tx, relay_rx) = mpsc::channel(1);
        drop(relay_rx); // simulate auxiliary relay disconnect

        let mut relays = vec![relay_tx];
        let mut rr = 0usize;
        let f = Frame::ClipChunkSeq { id: [1; 16], seq: 1, last: true, data: vec![7, 8] };
        dispatch_chunk(&core_tx, &mut relays, &mut rr, f.clone()).await.unwrap();
        assert!(relays.is_empty(), "dead relay must be pruned");
        assert_eq!(core_rx.recv().await.unwrap(), f);
    }

    #[tokio::test]
    async fn dispatch_steals_work_around_full_slow_channel() {
        let (core_tx, mut core_rx) = mpsc::channel(2);
        let (slow_tx, _slow_rx) = mpsc::channel(1);
        // Fill slow channel completely so it exerts backpressure.
        slow_tx.try_send(Frame::Ping).unwrap();

        let mut relays = vec![slow_tx];
        let mut rr = 0usize;
        let f1 = Frame::ClipChunkSeq { id: [2; 16], seq: 1, last: false, data: vec![1] };
        let f2 = Frame::ClipChunkSeq { id: [2; 16], seq: 2, last: true, data: vec![2] };
        dispatch_chunk(&core_tx, &mut relays, &mut rr, f1.clone()).await.unwrap();
        dispatch_chunk(&core_tx, &mut relays, &mut rr, f2.clone()).await.unwrap();
        assert_eq!(core_rx.recv().await.unwrap(), f1);
        assert_eq!(core_rx.recv().await.unwrap(), f2);
    }
}

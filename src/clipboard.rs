//! Native Wayland clipboard via ext-data-control-v1 (Hyprland / KWin / niri).
//!
//! Runs on its own OS thread with a blocking poll loop over the Wayland fd and a
//! wake pipe. Pipe I/O for offers/sources happens on short-lived threads so the
//! event loop never blocks (we may be our own data source).

use anyhow::{Context, Result, anyhow};
use log::{debug, warn};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::mpsc as std_mpsc;
use tokio::sync::mpsc::UnboundedSender;
use wayland_client::backend::ObjectId;
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::{wl_registry, wl_seat::WlSeat};
use wayland_client::{Connection, Dispatch, Proxy, QueueHandle, event_created_child};
use wayland_protocols::ext::data_control::v1::client::{
    ext_data_control_device_v1::{self, ExtDataControlDeviceV1},
    ext_data_control_manager_v1::ExtDataControlManagerV1,
    ext_data_control_offer_v1::{self, ExtDataControlOfferV1},
    ext_data_control_source_v1::{self, ExtDataControlSourceV1},
};

/// Offered by every selection sy sets, so we can recognise (and skip) our own.
pub const MARKER_MIME: &str = "application/x-sy-re";
const PASSWORD_HINT: &str = "x-kde-passwordManagerHint";
pub const TEXT_MIMES: &[&str] = &["text/plain;charset=utf-8", "text/plain", "UTF8_STRING", "STRING", "TEXT"];

/// One clipboard item: list of (mime, bytes).
#[derive(Clone, Debug)]
pub struct Clip {
    pub reps: Vec<(String, Arc<Vec<u8>>)>,
}

enum Cmd {
    Set(Clip),
}

pub struct ClipboardHandle {
    tx: std_mpsc::Sender<Cmd>,
    wake: OwnedFd,
}

impl ClipboardHandle {
    pub fn set(&self, clip: Clip) {
        if self.tx.send(Cmd::Set(clip)).is_ok() {
            let _ = unsafe { libc::write(self.wake.as_raw_fd(), [1u8].as_ptr().cast(), 1) };
        }
    }
}

fn pipe() -> Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn set_nonblock(fd: &OwnedFd) {
    unsafe {
        let fl = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK);
    }
}

struct State {
    manager: ExtDataControlManagerV1,
    offers: HashMap<ObjectId, Vec<String>>,
    selection: Option<ExtDataControlOfferV1>,
    sources: HashMap<ObjectId, Clip>,
    seen_initial: bool,
    max_bytes: u64,
    out: UnboundedSender<Clip>,
    conn: Connection,
}

/// Start the clipboard thread. Local copies arrive on `out`.
pub fn spawn(out: UnboundedSender<Clip>, max_bytes: u64) -> Result<ClipboardHandle> {
    let conn = Connection::connect_to_env().context("connect to Wayland (WAYLAND_DISPLAY)")?;
    let (globals, mut queue) = registry_queue_init::<State>(&conn)?;
    let qh = queue.handle();
    let seat: WlSeat = globals.bind(&qh, 1..=9, ())?;
    let manager: ExtDataControlManagerV1 = globals
        .bind(&qh, 1..=1, ())
        .map_err(|_| anyhow!("compositor lacks ext-data-control-v1"))?;
    let device = manager.get_data_device(&seat, &qh, ());
    let (wake_r, wake_w) = pipe()?;
    set_nonblock(&wake_r);
    set_nonblock(&wake_w);
    let (tx, rx) = std_mpsc::channel::<Cmd>();
    let mut state = State {
        manager,
        offers: HashMap::new(),
        selection: None,
        sources: HashMap::new(),
        seen_initial: false,
        max_bytes,
        out,
        conn: conn.clone(),
    };
    std::thread::Builder::new()
        .name("wayland".into())
        .stack_size(256 * 1024)
        .spawn(move || {
            if let Err(e) = event_loop(&conn, &mut queue, &mut state, &device, &wake_r, &rx) {
                log::error!("wayland loop ended: {e:#}");
                std::process::exit(1);
            }
        })?;
    Ok(ClipboardHandle { tx, wake: wake_w })
}

fn event_loop(
    conn: &Connection,
    queue: &mut wayland_client::EventQueue<State>,
    state: &mut State,
    device: &ExtDataControlDeviceV1,
    wake: &OwnedFd,
    rx: &std_mpsc::Receiver<Cmd>,
) -> Result<()> {
    let qh = queue.handle();
    loop {
        queue.dispatch_pending(state)?;
        queue.flush()?;
        let Some(guard) = queue.prepare_read() else { continue };
        let mut fds = [
            libc::pollfd { fd: guard.connection_fd().as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: wake.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        let r = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if r < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e.into());
        }
        if fds[0].revents != 0 {
            guard.read()?;
        } else {
            drop(guard);
        }
        if fds[1].revents != 0 {
            let mut buf = [0u8; 64];
            while unsafe { libc::read(wake.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) } > 0 {}
            while let Ok(Cmd::Set(clip)) = rx.try_recv() {
                let src = state.manager.create_data_source(&qh, ());
                for (m, _) in &clip.reps {
                    src.offer(m.clone());
                }
                src.offer(MARKER_MIME.into());
                device.set_selection(Some(&src));
                state.sources.insert(src.id(), clip);
            }
        }
        let _ = conn;
    }
}

impl State {
    fn on_selection(&mut self, offer: Option<ExtDataControlOfferV1>) {
        if let Some(old) = self.selection.take() {
            self.offers.remove(&old.id());
            old.destroy();
        }
        let initial = !self.seen_initial;
        self.seen_initial = true;
        let Some(offer) = offer else { return };
        let mimes = self.offers.get(&offer.id()).cloned().unwrap_or_default();
        self.selection = Some(offer.clone());
        if initial {
            debug!("skipping pre-existing selection");
            return;
        }
        if mimes.iter().any(|m| m == MARKER_MIME) {
            debug!("own selection, skip");
            return;
        }
        if mimes.iter().any(|m| m == PASSWORD_HINT) {
            debug!("password manager secret, skip");
            return;
        }
        // M1: text only. Generic multi-MIME capture comes in M2.
        let Some(mime) = TEXT_MIMES.iter().find(|t| mimes.iter().any(|m| m == **t)) else {
            debug!("no text representation in {mimes:?}");
            return;
        };
        let (r, w) = match pipe() {
            Ok(p) => p,
            Err(e) => return warn!("pipe: {e}"),
        };
        offer.receive(mime.to_string(), w.as_fd());
        let _ = self.conn.flush();
        drop(w);
        let (out, limit, mime) = (self.out.clone(), self.max_bytes, mime.to_string());
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut f = std::fs::File::from(r);
            match (&mut f).take(limit + 1).read_to_end(&mut buf) {
                Ok(_) if buf.len() as u64 > limit => warn!("clipboard item exceeds limit ({limit} bytes), not synced"),
                Ok(_) if buf.is_empty() => {}
                Ok(_) => {
                    let _ = out.send(Clip { reps: vec![(mime, Arc::new(buf))] });
                }
                Err(e) => warn!("read offer: {e}"),
            }
        });
    }
}

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for State {
    fn event(_: &mut Self, _: &wl_registry::WlRegistry, _: wl_registry::Event, _: &GlobalListContents, _: &Connection, _: &QueueHandle<Self>) {}
}
impl Dispatch<WlSeat, ()> for State {
    fn event(_: &mut Self, _: &WlSeat, _: <WlSeat as Proxy>::Event, _: &(), _: &Connection, _: &QueueHandle<Self>) {}
}
impl Dispatch<ExtDataControlManagerV1, ()> for State {
    fn event(_: &mut Self, _: &ExtDataControlManagerV1, _: <ExtDataControlManagerV1 as Proxy>::Event, _: &(), _: &Connection, _: &QueueHandle<Self>) {}
}

impl Dispatch<ExtDataControlDeviceV1, ()> for State {
    fn event(s: &mut Self, _: &ExtDataControlDeviceV1, ev: ext_data_control_device_v1::Event, _: &(), _: &Connection, _: &QueueHandle<Self>) {
        use ext_data_control_device_v1::Event;
        match ev {
            Event::DataOffer { id } => {
                s.offers.insert(id.id(), Vec::new());
            }
            Event::Selection { id } => s.on_selection(id),
            Event::PrimarySelection { id } => {
                if let Some(o) = id {
                    s.offers.remove(&o.id());
                    o.destroy();
                }
            }
            Event::Finished => {
                log::error!("data control device finished");
                std::process::exit(1);
            }
            _ => {}
        }
    }

    event_created_child!(State, ExtDataControlDeviceV1, [
        ext_data_control_device_v1::EVT_DATA_OFFER_OPCODE => (ExtDataControlOfferV1, ()),
    ]);
}

impl Dispatch<ExtDataControlOfferV1, ()> for State {
    fn event(s: &mut Self, offer: &ExtDataControlOfferV1, ev: ext_data_control_offer_v1::Event, _: &(), _: &Connection, _: &QueueHandle<Self>) {
        if let ext_data_control_offer_v1::Event::Offer { mime_type } = ev {
            s.offers.entry(offer.id()).or_default().push(mime_type);
        }
    }
}

impl Dispatch<ExtDataControlSourceV1, ()> for State {
    fn event(s: &mut Self, src: &ExtDataControlSourceV1, ev: ext_data_control_source_v1::Event, _: &(), _: &Connection, _: &QueueHandle<Self>) {
        use ext_data_control_source_v1::Event;
        match ev {
            Event::Send { mime_type, fd } => {
                let data = s
                    .sources
                    .get(&src.id())
                    .and_then(|c| c.reps.iter().find(|(m, _)| *m == mime_type).map(|(_, d)| d.clone()));
                std::thread::spawn(move || {
                    let mut f = std::fs::File::from(fd);
                    if let Some(d) = data {
                        let _ = f.write_all(&d);
                    }
                });
            }
            Event::Cancelled => {
                s.sources.remove(&src.id());
                src.destroy();
            }
            _ => {}
        }
    }
}

//! Native Wayland clipboard via ext-data-control-v1 (Hyprland / KWin / niri).
//!
//! Runs on its own OS thread with a blocking poll loop over the Wayland fd and a
//! wake pipe. Pipe I/O for offers/sources happens on short-lived threads so the
//! event loop never blocks (we may be our own data source). Large payloads spill
//! to disk in `spool_dir` to keep daemon RSS low.

use crate::clip::{Clip, INLINE_THRESHOLD, Payload, Rep, file_uri_to_path, new_spool_path, path_to_file_uri};
use anyhow::{Context, Result, anyhow};
use log::{debug, warn};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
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
const URI_LIST_MIME: &str = "text/uri-list";
const GNOME_FILES_MIME: &str = "x-special/gnome-copied-files";
const MAX_MIMES_PER_ITEM: usize = 8;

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

/// Prepared MIME -> Payload map served by an active ExtDataControlSourceV1.
struct ServedSource {
    convert_png: bool,
    entries: Vec<(String, Payload)>,
}

struct State {
    manager: ExtDataControlManagerV1,
    offers: HashMap<ObjectId, Vec<String>>,
    selection: Option<ExtDataControlOfferV1>,
    primary: Option<ExtDataControlOfferV1>,
    sources: HashMap<ObjectId, ServedSource>,
    seen_initial: bool,
    seen_initial_primary: bool,
    sync_primary: bool,
    max_bytes: u64,
    spool_dir: PathBuf,
    out: UnboundedSender<Clip>,
    conn: Connection,
}

/// Start the clipboard thread. Local copies arrive on `out`.
pub fn spawn(out: UnboundedSender<Clip>, max_bytes: u64, sync_primary: bool, spool_dir: PathBuf) -> Result<ClipboardHandle> {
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
        primary: None,
        sources: HashMap::new(),
        seen_initial: false,
        seen_initial_primary: false,
        sync_primary,
        max_bytes,
        spool_dir,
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
                let served = prepare_served(&clip);
                if served.entries.is_empty() {
                    continue;
                }
                let src = state.manager.create_data_source(&qh, ());
                for (m, _) in &served.entries {
                    src.offer(m.clone());
                }
                src.offer(MARKER_MIME.into());
                device.set_selection(Some(&src));
                state.sources.insert(src.id(), served);
            }
        }
        let _ = conn;
    }
}

/// Convert a Clip into the exact MIME -> Payload table we advertise to Wayland.
fn prepare_served(clip: &Clip) -> ServedSource {
    let mut entries: Vec<(String, Payload)> = Vec::new();
    if clip.is_files() {
        let mut uris = Vec::new();
        let mut paths = Vec::new();
        for r in &clip.reps {
            if let Payload::File(p) = &r.payload {
                uris.push(path_to_file_uri(p));
                paths.push(p.to_string_lossy().into_owned());
            }
        }
        if !uris.is_empty() {
            let uri_list = format!("{}\r\n", uris.join("\r\n"));
            let gnome = format!("copy\n{}", uris.join("\n"));
            let plain = paths.join("\n");
            entries.push((URI_LIST_MIME.into(), Payload::Mem(Arc::new(uri_list.into_bytes()))));
            entries.push((GNOME_FILES_MIME.into(), Payload::Mem(Arc::new(gnome.into_bytes()))));
            let plain_payload = Payload::Mem(Arc::new(plain.into_bytes()));
            for m in TEXT_MIMES {
                entries.push(((*m).to_string(), plain_payload.clone()));
            }
        }
        return ServedSource { entries, convert_png: false };
    }

    let mut convert_png = false;
    // Some paste targets only request PNG. Convert on the send thread,
    // keeping the original encoding available and the Wayland loop responsive.
    if !clip.reps.iter().any(|r| r.mime == "image/png") {
        if let Some(r) = clip.reps.iter().find(|r| matches!(r.mime.as_str(),
            "image/jpeg" | "image/webp" | "image/gif" | "image/bmp")) {
            convert_png = true;
            entries.push(("image/png".into(), r.payload.clone()));
        }
    }
    for r in &clip.reps {
        if TEXT_MIMES.contains(&r.mime.as_str()) {
            for m in TEXT_MIMES {
                if !entries.iter().any(|(x, _)| x == m) {
                    entries.push(((*m).to_string(), r.payload.clone()));
                }
            }
        } else if !entries.iter().any(|(x, _)| x == &r.mime) {
            entries.push((r.mime.clone(), r.payload.clone()));
        }
    }
    ServedSource { entries, convert_png }
}

/// Select which MIMEs from a Wayland offer to read and what canonical MIME name to store.
/// Returns `Vec<(offer_mime, canonical_mime)>`.
fn select_mimes(mimes: &[String]) -> Vec<(String, String)> {
    // If files are being copied, read text/uri-list exclusively first.
    if mimes.iter().any(|m| m == URI_LIST_MIME) {
        return vec![(URI_LIST_MIME.into(), URI_LIST_MIME.into())];
    }

    let mut chosen: Vec<(String, String)> = Vec::new();
    let has_compressed_img = mimes.iter().any(|m| {
        matches!(m.as_str(), "image/png" | "image/webp" | "image/jpeg" | "image/gif" | "image/svg+xml")
    });

    // Deduplicate all TEXT_MIMES into a single canonical UTF-8 text representation.
    if let Some(&best_text) = TEXT_MIMES.iter().find(|t| mimes.iter().any(|m| m == **t)) {
        chosen.push((best_text.to_string(), "text/plain;charset=utf-8".to_string()));
    }

    for m in mimes {
        if chosen.len() >= MAX_MIMES_PER_ITEM {
            break;
        }
        if TEXT_MIMES.contains(&m.as_str()) || !m.contains('/') {
            continue;
        }
        if m == MARKER_MIME
            || m == PASSWORD_HINT
            || m.starts_with("chromium/")
            || m.starts_with("application/x-qt-")
            || m.starts_with("x-special/")
            || m == "text/x-moz-url-priv"
        {
            continue;
        }
        if has_compressed_img && matches!(m.as_str(), "image/bmp" | "image/x-bmp" | "image/x-MS-bmp" | "image/tiff") {
            continue;
        }
        if !chosen.iter().any(|(_, c)| c == m) {
            chosen.push((m.clone(), m.clone()));
        }
    }
    chosen
}

/// Read an offer pipe into RAM (if <= INLINE_THRESHOLD) or a spool file on disk.
/// Returns Ok(None) if empty or larger than `limit`.
fn read_fd_bounded(fd: OwnedFd, limit: u64, spool_dir: &PathBuf) -> Result<Option<(u64, Payload)>> {
    let mut f = File::from(fd);
    let mut buf = Vec::new();
    let mut tmp = [0u8; 16 * 1024];
    let mut spool_file: Option<(PathBuf, File)> = None;
    let mut total: u64 = 0;

    loop {
        let n = f.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > limit {
            if let Some((path, file)) = spool_file.take() {
                drop(file);
                let _ = std::fs::remove_file(path);
            }
            warn!("clipboard representation exceeds limit ({limit} bytes), skipped");
            return Ok(None);
        }
        if let Some((_, ref mut sf)) = spool_file {
            sf.write_all(&tmp[..n])?;
        } else if total > INLINE_THRESHOLD {
            let path = new_spool_path(spool_dir, "cb")?;
            let mut sf = File::create(&path)?;
            sf.write_all(&buf)?;
            sf.write_all(&tmp[..n])?;
            buf.clear();
            buf.shrink_to_fit();
            spool_file = Some((path, sf));
        } else {
            buf.extend_from_slice(&tmp[..n]);
        }
    }

    if total == 0 {
        return Ok(None);
    }
    if let Some((path, sf)) = spool_file {
        drop(sf);
        Ok(Some((total, Payload::File(path))))
    } else {
        Ok(Some((total, Payload::Mem(Arc::new(buf)))))
    }
}

fn parse_uri_list_files(data: &[u8], limit: u64) -> Vec<Rep> {
    let text = String::from_utf8_lossy(data);
    let mut reps = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(path) = file_uri_to_path(line) else { continue };
        let Ok(meta) = std::fs::metadata(&path) else { continue };
        if !meta.is_file() {
            debug!("skipping non-regular file in uri-list: {}", path.display());
            continue;
        }
        let len = meta.len();
        if len > limit {
            warn!("file {} ({len} B) exceeds limit ({limit} B), skipped", path.display());
            continue;
        }
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "file".into());
        reps.push(Rep {
            mime: "application/octet-stream".into(),
            len,
            file_name: Some(name),
            payload: Payload::File(path),
        });
    }
    reps
}

impl State {
    fn on_selection(&mut self, offer: Option<ExtDataControlOfferV1>, is_primary: bool) {
        let slot = if is_primary { &mut self.primary } else { &mut self.selection };
        if let Some(old) = slot.take() {
            self.offers.remove(&old.id());
            old.destroy();
        }
        let seen = if is_primary { &mut self.seen_initial_primary } else { &mut self.seen_initial };
        let initial = !*seen;
        *seen = true;

        let Some(offer) = offer else { return };
        let mimes = self.offers.get(&offer.id()).cloned().unwrap_or_default();
        if is_primary {
            self.primary = Some(offer.clone());
        } else {
            self.selection = Some(offer.clone());
        }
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

        let selected = select_mimes(&mimes);
        if selected.is_empty() {
            debug!("no syncable representation in {mimes:?}");
            return;
        }

        let mut pending: Vec<(String, OwnedFd)> = Vec::with_capacity(selected.len());
        for (offer_mime, canonical_mime) in selected {
            let (r, w) = match pipe() {
                Ok(p) => p,
                Err(e) => {
                    warn!("pipe: {e}");
                    continue;
                }
            };
            offer.receive(offer_mime, w.as_fd());
            drop(w);
            pending.push((canonical_mime, r));
        }
        let _ = self.conn.flush();
        if pending.is_empty() {
            return;
        }

        let (out, limit, spool_dir) = (self.out.clone(), self.max_bytes, self.spool_dir.clone());
        std::thread::spawn(move || {
            let mut reps = Vec::new();
            for (mime, r) in pending {
                match read_fd_bounded(r, limit, &spool_dir) {
                    Ok(Some((len, payload))) => {
                        if mime == URI_LIST_MIME {
                            if let Ok(raw) = payload.read_prefix(256 * 1024) {
                                let files = parse_uri_list_files(&raw, limit);
                                if !files.is_empty() {
                                    let _ = out.send(Clip { reps: files });
                                    return;
                                }
                            }
                            if let Payload::File(p) = payload {
                                let _ = std::fs::remove_file(p);
                            }
                        } else {
                            reps.push(Rep { mime, len, file_name: None, payload });
                        }
                    }
                    Ok(None) => {}
                    Err(e) => warn!("read offer ({mime}): {e}"),
                }
            }
            if !reps.is_empty() {
                let _ = out.send(Clip { reps });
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
            Event::Selection { id } => s.on_selection(id, false),
            Event::PrimarySelection { id } => {
                if s.sync_primary {
                    s.on_selection(id, true);
                } else if let Some(o) = id {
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
                let payload = s
                    .sources
                    .get(&src.id())
                    .and_then(|c| c.entries.iter().find(|(m, _)| *m == mime_type).map(|(_, p)| (p.clone(), c.convert_png && mime_type == "image/png")));
                std::thread::spawn(move || {
                    let mut out = File::from(fd);
                    if let Some((p, convert)) = payload {
                        if convert {
                            if let Err(e) = write_png(&p, out) {
                                debug!("PNG clipboard conversion: {e:#}");
                            }
                            return;
                        }
                        match p {
                            Payload::Mem(d) => {
                                let _ = out.write_all(&d);
                            }
                            Payload::File(path) => {
                                if let Ok(mut f) = File::open(&path) {
                                    let _ = std::io::copy(&mut f, &mut out);
                                }
                            }
                        }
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

fn write_png(payload: &Payload, out: impl Write) -> Result<()> {
    use image::ImageEncoder;
    let img = match payload {
        Payload::File(path) => image::ImageReader::open(path)?.with_guessed_format()?.decode()?,
        Payload::Mem(data) => image::load_from_memory(data)?,
    }.into_rgba8();
    image::codecs::png::PngEncoder::new(out).write_image(
        &img, img.width(), img.height(), image::ExtendedColorType::Rgba8,
    )?;
    Ok(())
}

#[cfg(test)]
mod paste_tests {
    use super::*;

    #[test]
    fn jpeg_offers_decodable_png_and_preserves_original() {
        let mut bytes = Vec::new();
        image::codecs::jpeg::JpegEncoder::new(&mut bytes)
            .encode(&[23, 45, 67], 1, 1, image::ExtendedColorType::Rgb8).unwrap();
        let mut clip = Clip { reps: vec![Rep {
            mime: "image/jpeg".into(),
            len: bytes.len() as u64,
            file_name: None,
            payload: Payload::Mem(Arc::new(bytes.clone())),
        }] };
        let served = prepare_served(&clip);
        assert!(served.convert_png);
        assert_eq!(served.entries[0].0, "image/png");
        assert_eq!(served.entries[1].0, "image/jpeg");
        assert_eq!(served.entries[1].1.read_prefix(bytes.len()).unwrap(), bytes);
        let mut png = Vec::new();
        write_png(&served.entries[0].1, &mut png).unwrap();
        assert_eq!(image::guess_format(&png).unwrap(), image::ImageFormat::Png);
        assert_eq!(image::load_from_memory(&png).unwrap().width(), 1);
        clip.reps.push(Rep {
            mime: "image/png".into(),
            len: png.len() as u64,
            file_name: None,
            payload: Payload::Mem(Arc::new(png)),
        });
        let served = prepare_served(&clip);
        assert!(!served.convert_png);
        assert_eq!(served.entries.iter().filter(|(m, _)| m == "image/png").count(), 1);
    }
}

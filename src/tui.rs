//! Interactive terminal UI (`sy` / `sy tui`):
//!   - Browse & search (`/`) local sync history
//!   - Preview text, files, and images (Kitty / Sixel / iTerm2 / halfblocks)
//!   - Sidebar showing local file path (if any) and item metadata
//!   - Re-copy any history item via Unix socket IPC to `sy daemon`
//!   - Pair / switch sync circle directly inside TUI (`p`) with server presets & Aegis TOTP
//!   - Edit device name & history retention limits (`s`)

use crate::clip::Payload;
use crate::config::{self, Config};
use crate::history::{Direction, History, HistoryItem};
use crate::ipc::{self, IpcCmd};
use crate::net;
use crate::probe::{DeviceInfo, EventKind, ProbeEvent, ProbeState, LIVE_WINDOW_MS};
use crate::upload::UploadState;
use crate::clip::file_uri_to_path;
use std::path::Path;
use anyhow::Result;
use crossterm::event::{self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction as LayoutDir, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use ratatui_image::StatefulImage;
use ratatui_image::picker::Picker;
use ratatui_image::protocol::StatefulProtocol;
use std::io;
use std::collections::HashMap;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use unicode_width::UnicodeWidthStr;

const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

const MAX_LIST: usize = 500;

struct ServerPreset {
    label: &'static str,
    addr: &'static str,
    cert_sha256: &'static str,
    federated: bool,
}

const SERVER_PRESETS: &[ServerPreset] = &[
    ServerPreset {
        label: "国内中继 (sync)",
        addr: "syclip.limnop.com:7788",
        cert_sha256: "b25d49602fc05b70cb2a4e2d2de8f2ca24b578edc00937490e1c1a220cddbf18",
        federated: false,
    },
    ServerPreset {
        label: "海外中继 (vps)",
        addr: "sy.limnop.com:7788",
        cert_sha256: "b25d49602fc05b70cb2a4e2d2de8f2ca24b578edc00937490e1c1a220cddbf18",
        federated: false,
    },
    ServerPreset {
        label: "以 syclip.limnop.com 为核心的联合服务器群",
        addr: "syclip.limnop.com:7788",
        cert_sha256: "b25d49602fc05b70cb2a4e2d2de8f2ca24b578edc00937490e1c1a220cddbf18",
        federated: true,
    },
];

enum PreviewCache {
    Empty,
    Text(String),
    Image(StatefulProtocol),
    Error(String),
}

struct SettingsModal {
    field: usize,
    /// [device_name, max_items, max_age_hours, max_total_mib, max_item_mib]
    values: [String; 5],
}

impl SettingsModal {
    fn from_config(cfg: &Config) -> Self {
        Self {
            field: 0,
            values: [
                cfg.device_name.clone(),
                cfg.history_max_items.to_string(),
                (cfg.history_max_age_secs / 3600).to_string(),
                (cfg.history_max_bytes / (1024 * 1024)).to_string(),
                (cfg.max_item_bytes / (1024 * 1024)).to_string(),
            ],
        }
    }

    fn apply_to(&self, cfg: &mut Config) -> Result<()> {
        let name = self.values[0].trim();
        if !name.is_empty() {
            cfg.device_name = name.to_string();
        }
        cfg.history_max_items = self.values[1].trim().parse().unwrap_or(0);
        let hours: u64 = self.values[2].trim().parse().unwrap_or(0);
        cfg.history_max_age_secs = hours.saturating_mul(3600);
        let total_mib: u64 = self.values[3].trim().parse().unwrap_or(0);
        cfg.history_max_bytes = total_mib.saturating_mul(1024 * 1024);
        let item_mib: u64 = self.values[4].trim().parse().unwrap_or(20).max(1);
        cfg.max_item_bytes = item_mib.saturating_mul(1024 * 1024);
        cfg.save()?;
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PairMode {
    Join,
    Register,
}

type PairResult = Result<(String, Option<(String, String, String)>)>;

struct PairModal {
    /// 0..SERVER_PRESETS.len() = preset; SERVER_PRESETS.len() = custom server
    server_idx: usize,
    custom_server: String,
    mode: PairMode,
    username: String,
    totp_code: String,
    /// Active field: 0=server selector, 1=mode toggle, 2=custom_server (only if custom), 3=username, 4=totp (only if Join)
    field: usize,
    error: Option<String>,
    /// Non-blocking in-flight pair request receiver.
    pending: Option<Receiver<PairResult>>,
    tick: usize,
    /// Shown after successful registration so user can save Aegis TOTP secret.
    registered_totp: Option<(String, String, String)>,
}

impl PairModal {
    fn new(current_user: &str) -> Self {
        Self {
            server_idx: 2, // Default to federated cluster mode
            custom_server: String::new(),
            mode: PairMode::Join,
            username: current_user.to_string(),
            totp_code: String::new(),
            field: 3, // Jump straight to username since preset server & Join mode are pre-selected!
            error: None,
            pending: None,
            tick: 0,
            registered_totp: None,
        }
    }

    fn is_custom_server(&self) -> bool {
        self.server_idx >= SERVER_PRESETS.len()
    }

    fn visible_fields(&self) -> Vec<usize> {
        let mut f = vec![0, 1];
        if self.is_custom_server() {
            f.push(2);
        }
        f.push(3);
        if self.mode == PairMode::Join {
            f.push(4);
        }
        f
    }

    fn move_field(&mut self, delta: isize) {
        let fields = self.visible_fields();
        let pos = fields.iter().position(|&x| x == self.field).unwrap_or(0) as isize;
        let next = (pos + delta).rem_euclid(fields.len() as isize) as usize;
        self.field = fields[next];
    }

    fn active_server(&self) -> (&str, Option<[u8; 32]>, bool) {
        if let Some(p) = SERVER_PRESETS.get(self.server_idx) {
            let pin = hex::decode(p.cert_sha256)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok());
            (p.addr, pin, p.federated)
        } else {
            (self.custom_server.trim(), None, false)
        }
    }
}

struct App {
    history: History,
    all_items: Vec<HistoryItem>,
    items: Vec<HistoryItem>,
    list_state: ListState,
    picker: Picker,
    picker_queried: bool,
    cached_id: Option<String>,
    preview: PreviewCache,
    daemon_ok: bool,
    circle_name: String,
    status: String,
    search_mode: bool,
    search_query: String,
    settings: Option<SettingsModal>,
    pair: Option<PairModal>,
    topology: Option<TopologyView>,
    session_start_ms: u64,
}

impl App {
    fn new(picker: Picker) -> Result<Self> {
        let history = History::open_default()?;
        let circle_name = Config::load().map(|c| c.username).unwrap_or_default();
        let mut app = Self {
            history,
            all_items: Vec::new(),
            items: Vec::new(),
            list_state: ListState::default(),
            picker,
            picker_queried: false,
            cached_id: None,
            preview: PreviewCache::Empty,
            daemon_ok: ipc::daemon_alive(),
            circle_name,
            status: String::new(),
            search_mode: false,
            search_query: String::new(),
            settings: None,
            pair: None,
            topology: None,
            session_start_ms: now_ms(),
        };
        app.refresh();
        Ok(app)
    }

    fn refresh(&mut self) {
        self.daemon_ok = ipc::daemon_alive();
        self.circle_name = Config::load().map(|c| c.username).unwrap_or_default();
        match self.history.list(MAX_LIST) {
            Ok(items) => {
                self.all_items = items;
                self.apply_filter();
            }
            Err(e) => self.status = format!("读取历史失败: {e}"),
        }
    }

    fn apply_filter(&mut self) {
        let prev_id = self.selected().map(|i| i.id.clone());
        let q = self.search_query.trim().to_ascii_lowercase();
        self.items = if q.is_empty() {
            self.all_items.clone()
        } else {
            self.all_items
                .iter()
                .filter(|it| {
                    it.preview.to_ascii_lowercase().contains(&q)
                        || it.from_device.to_ascii_lowercase().contains(&q)
                        || it.kind.to_ascii_lowercase().contains(&q)
                })
                .cloned()
                .collect()
        };
        let idx = prev_id
            .and_then(|id| self.items.iter().position(|i| i.id == id))
            .unwrap_or(0);
        if self.items.is_empty() {
            self.list_state.select(None);
        } else {
            self.list_state.select(Some(idx.min(self.items.len() - 1)));
        }
        self.cached_id = None;
        self.ensure_preview();
    }

    fn selected(&self) -> Option<&HistoryItem> {
        self.list_state.selected().and_then(|i| self.items.get(i))
    }

    fn move_sel(&mut self, delta: isize) {
        if self.items.is_empty() {
            return;
        }
        let cur = self.list_state.selected().unwrap_or(0) as isize;
        let next = (cur + delta).clamp(0, self.items.len() as isize - 1) as usize;
        self.list_state.select(Some(next));
        self.ensure_preview();
    }

    fn ensure_preview(&mut self) {
        let Some(item) = self.selected().cloned() else {
            self.cached_id = None;
            self.preview = PreviewCache::Empty;
            return;
        };
        if self.cached_id.as_deref() == Some(item.id.as_str()) {
            return;
        }
        self.cached_id = Some(item.id.clone());

        if item.kind == "image" {
            if !self.picker_queried {
                self.picker_queried = true;
                if let Ok(p) = Picker::from_query_stdio() {
                    self.picker = p;
                }
            }
            if let Some(path) = &item.local_path {
                match image::ImageReader::open(path)
                    .and_then(|r| r.with_guessed_format())
                    .map_err(anyhow::Error::from)
                    .and_then(|r| Ok(r.decode()?))
                {
                    Ok(dyn_img) => {
                        let dyn_img = if dyn_img.width() > 1024 || dyn_img.height() > 1024 {
                            dyn_img.thumbnail(1024, 1024)
                        } else {
                            dyn_img
                        };
                        let proto = self.picker.new_resize_protocol(dyn_img);
                        self.preview = PreviewCache::Image(proto);
                    }
                    Err(e) => {
                        self.preview = PreviewCache::Error(format!("图片解码失败: {e}"));
                    }
                }
                return;
            }
        }

        match self.history.load_clip(&item.id) {
            Ok(Some(clip)) => {
                if item.kind == "file" {
                    let mut lines = Vec::new();
                    for r in &clip.reps {
                        let name = r.file_name.as_deref().unwrap_or("(unnamed)");
                        let p = match &r.payload {
                            Payload::File(p) => p.display().to_string(),
                            Payload::Mem(_) => "(内存)".into(),
                        };
                        lines.push(format!("• {} ({})\n  {}", name, fmt_bytes(r.len), p));
                    }
                    self.preview = PreviewCache::Text(lines.join("\n\n"));
                } else if let Some(txt) = clip.reps.iter().find(|r| r.mime.starts_with("text/")) {
                    match txt.payload.read_prefix(64 * 1024) {
                        Ok(raw) => self.preview = PreviewCache::Text(String::from_utf8_lossy(&raw).into_owned()),
                        Err(e) => self.preview = PreviewCache::Error(format!("读取内容失败: {e}")),
                    }
                } else {
                    let summary: Vec<String> = clip
                        .reps
                        .iter()
                        .map(|r| format!("{} ({})", r.mime, fmt_bytes(r.len)))
                        .collect();
                    self.preview = PreviewCache::Text(format!("二进制内容:\n{}", summary.join("\n")));
                }
            }
            Ok(None) => self.preview = PreviewCache::Error("条目内容不存在".into()),
            Err(e) => self.preview = PreviewCache::Error(format!("加载失败: {e}")),
        }
    }

    fn recopy_selected(&mut self) {
        let Some(item) = self.selected().cloned() else { return };
        match ipc::send_cmd(&IpcCmd::Recopy(item.id.clone())) {
            Ok(()) => {
                self.daemon_ok = true;
                self.status = format!("✓ 已重新复制 {}", &item.id[..8]);
            }
            Err(e) => {
                self.daemon_ok = false;
                self.status = format!("✗ {e}");
            }
        }
    }

    fn delete_selected(&mut self) {
        let Some(item) = self.selected().cloned() else { return };
        match self.history.delete(&item.id) {
            Ok(true) => {
                self.status = format!("已删除 {}", &item.id[..8]);
                self.refresh();
            }
            Ok(false) => self.status = "条目已不存在".into(),
            Err(e) => self.status = format!("删除失败: {e}"),
        }
    }

    fn open_settings(&mut self) {
        match Config::load() {
            Ok(cfg) => self.settings = Some(SettingsModal::from_config(&cfg)),
            Err(e) => self.status = format!("无法读取配置 (请先按 p 配对): {e}"),
        }
    }

    fn save_settings(&mut self) {
        let Some(modal) = self.settings.take() else { return };
        match Config::load().and_then(|mut cfg| {
            modal.apply_to(&mut cfg)?;
            Ok(cfg)
        }) {
            Ok(cfg) => {
                let _ = self.history.prune(cfg.history_max_items, cfg.history_max_age_secs, cfg.history_max_bytes, None);
                let ipc_note = match ipc::send_cmd(&IpcCmd::Reload) {
                    Ok(()) => "（守护进程已热重载）",
                    Err(_) => "（守护进程未运行，重启后生效）",
                };
                self.status = format!("✓ 设置已保存{ipc_note}");
                self.refresh();
            }
            Err(e) => self.status = format!("保存设置失败: {e}"),
        }
    }

    fn submit_pair(&mut self) {
        let Some(modal) = self.pair.as_mut() else { return };
        if modal.pending.is_some() {
            return;
        }
        let (addr, pin, federated) = modal.active_server();
        let addr = addr.to_string();
        if addr.is_empty() {
            modal.error = Some("请输入服务器地址 (ip:port)".into());
            return;
        }
        let username = match sy_proto::validate_username(&modal.username) {
            Ok(u) => u,
            Err(msg) => {
                modal.error = Some(msg.into());
                return;
            }
        };
        let mode = modal.mode;
        let totp_code = modal.totp_code.trim().to_string();
        if mode == PairMode::Join && totp_code.len() < 6 {
            modal.error = Some("请输入完整的 6 位 Aegis 验证码".into());
            return;
        }

        let existing_cfg = Config::load().ok();
        let dev_name = existing_cfg
            .as_ref()
            .map(|c| c.device_name.clone())
            .unwrap_or_else(config::default_device_name);

        let (tx, rx) = mpsc::channel();
        modal.error = None;
        modal.tick = 0;
        modal.pending = Some(rx);

        std::thread::spawn(move || {
            let outcome: PairResult = (|| {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
                let reg_info = rt.block_on(async {
                    let (mut ws, fp) = net::connect(&addr, pin).await?;
                    let device: [u8; 16] = sy_proto::random_bytes()?;
                    let _nonce = net::hello(&mut ws, device).await?;
                    let (device_token, enc_key, reg_info) = match mode {
                        PairMode::Join => {
                            let (tok, enc) = net::join_circle(&mut ws, &username, &totp_code, &dev_name).await?;
                            (tok, enc, None)
                        }
                        PairMode::Register => {
                            let (tok, enc, secret, uri) = net::register(&mut ws, &username, &dev_name).await?;
                            (tok, enc, Some((username.clone(), secret, uri)))
                        }
                    };
                    let _ = ws.close(None).await;
                    config::save_keys(&sy_proto::Keys { auth_key: device_token, enc_key })?;
                    let cfg = Config {
                        server: addr.clone(),
                        cert_sha256: hex::encode(fp),
                        username: username.clone(),
                        device_id: hex::encode(device),
                        device_name: dev_name,
                        max_item_bytes: existing_cfg.as_ref().map(|c| c.max_item_bytes).unwrap_or(config::DEFAULT_MAX_ITEM),
                        direct_upload_max_bytes: existing_cfg.as_ref().map(|c| c.direct_upload_max_bytes).unwrap_or(config::DEFAULT_DIRECT_UPLOAD_MAX),
                        sync_primary: existing_cfg.as_ref().map(|c| c.sync_primary).unwrap_or(false),
                        history_max_items: existing_cfg.as_ref().map(|c| c.history_max_items).unwrap_or(config::DEFAULT_HISTORY_MAX_ITEMS),
                        history_max_age_secs: existing_cfg.as_ref().map(|c| c.history_max_age_secs).unwrap_or(config::DEFAULT_HISTORY_MAX_AGE_SECS),
                        history_max_bytes: existing_cfg.as_ref().map(|c| c.history_max_bytes).unwrap_or(config::DEFAULT_HISTORY_MAX_BYTES),
                        federated,
                        extra_relays: existing_cfg.as_ref().map(|c| c.extra_relays.clone()).unwrap_or_default(),
                    };
                    cfg.save()?;
                    Ok::<_, anyhow::Error>(reg_info)
                })?;
                Ok((username, reg_info))
            })();
            let _ = tx.send(outcome);
        });
    }

    fn poll_pair_result(&mut self) {
        let done = match self.pair.as_mut() {
            Some(modal) => {
                if let Some(rx) = modal.pending.as_ref() {
                    modal.tick = modal.tick.wrapping_add(1);
                    match rx.try_recv() {
                        Ok(res) => {
                            modal.pending = None;
                            Some(res)
                        }
                        Err(mpsc::TryRecvError::Empty) => None,
                        Err(mpsc::TryRecvError::Disconnected) => {
                            modal.pending = None;
                            Some(Err(anyhow::anyhow!("配对线程意外中止")))
                        }
                    }
                } else {
                    None
                }
            }
            None => None,
        };

        let Some(res) = done else { return };
        match res {
            Ok((username, Some(reg_info))) => {
                let _ = ipc::send_cmd(&IpcCmd::Reload);
                if let Some(modal) = self.pair.as_mut() {
                    modal.error = None;
                    modal.registered_totp = Some(reg_info);
                }
                self.circle_name = username.clone();
                self.status = format!("✓ 已创建并加入同步圈 '{username}'");
            }
            Ok((username, None)) => {
                let ipc_note = match ipc::send_cmd(&IpcCmd::Reload) {
                    Ok(()) => "（守护进程已自动重连）",
                    Err(_) => "（请运行 systemctl --user restart sy）",
                };
                self.pair = None;
                self.circle_name = username.clone();
                self.status = format!("✓ 已加入同步圈 '{username}'{ipc_note}");
                self.refresh();
            }
            Err(e) => {
                if let Some(modal) = self.pair.as_mut() {
                    modal.error = Some(format!("{e:#}"));
                }
            }
        }
    }
}

pub fn run() -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableBracketedPaste)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    // Start instantaneously with halfblocks; query Kitty/Sixel lazily only when previewing an image.
    let picker = Picker::halfblocks();
    let res = run_loop(&mut terminal, picker);

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen, DisableBracketedPaste);
    let _ = terminal.show_cursor();
    res
}

fn run_loop(terminal: &mut Terminal<CrosstermBackend<io::Stdout>>, picker: Picker) -> Result<()> {
    let mut app = App::new(picker)?;
    let mut dirty = true;
    loop {
        let pair_pending = app.pair.as_ref().is_some_and(|m| m.pending.is_some());
        if pair_pending {
            app.poll_pair_result();
            dirty = true;
        }
        if let Some(view) = app.topology.as_mut() {
            let active_anim = view.probe_start_ms.is_some() || view.upload.phase == "active";
            let poll_interval = if active_anim { 300 } else { 1500 };
            if active_anim {
                view.tick = view.tick.wrapping_add(1);
                dirty = true;
            }
            if now_ms().saturating_sub(view.last_poll_ms) >= poll_interval {
                view.poll();
                dirty = true;
            }
        }
        if dirty {
            terminal.draw(|f| draw(f, &mut app))?;
            dirty = false;
        }
        let poll_ms: Option<u64> = if let Some(view) = app.topology.as_ref() {
            let active_anim = view.probe_start_ms.is_some() || view.upload.phase == "active";
            Some(if active_anim { 100 } else { 1500 })
        } else if app.pair.as_ref().is_some_and(|m| m.pending.is_some()) {
            Some(80)
        } else {
            None
        };
        if let Some(ms) = poll_ms {
            if !event::poll(Duration::from_millis(ms))? {
                continue;
            }
        }
        let ev = event::read()?;
        dirty = true;
        if let Event::Resize(_, _) = ev {
            continue;
        }
        if let Event::Paste(text) = ev {
            if let Some(view) = app.topology.as_mut() {
                if let Some(input) = view.upload_input.as_mut() {
                    input.paste(&text);
                }
            }
            continue;
        }
        let Event::Key(key) = ev else { continue };
        if key.kind != KeyEventKind::Press {
            continue;
        }

        // 0. Topology view
        if let Some(view) = app.topology.as_mut() {
            if let Some((target_id, target_name)) = view.confirm_kick.clone() {
                match key.code {
                    KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                        view.confirm_kick = None;
                        match ipc::send_cmd(&IpcCmd::Kick(target_id)) {
                            Ok(()) => {
                                view.status = format!("已发送踢出请求: {target_name}");
                                view.poll();
                            }
                            Err(e) => view.status = format!("踢出失败: {e}"),
                        }
                    }
                    KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                        view.confirm_kick = None;
                        view.status = "已取消踢出".into();
                    }
                    _ => {}
                }
                continue;
            }
            if view.upload_input.is_some() {
                let mut input = view.upload_input.take().unwrap();
                let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
                let mut keep = true;
                match key.code {
                    KeyCode::Esc => keep = false,
                    KeyCode::Enter => match input.submit() {
                        Ok(msg) => { view.status = msg; keep = false; view.poll(); }
                        Err(e) => input.error = e,
                    },
                    KeyCode::Tab => input.accept_suggestion(),
                    KeyCode::Up => input.move_sel(-1),
                    KeyCode::Down => input.move_sel(1),
                    KeyCode::Backspace => input.pop_char(),
                    KeyCode::Char(c) if !ctrl => input.push_char(c),
                    _ => {}
                }
                if keep { view.upload_input = Some(input); }
                continue;
            }
            match key.code {
                KeyCode::Char('P') | KeyCode::Esc => app.topology = None,
                KeyCode::Char('U') => {
                    if let Some(dev) = view.selected() {
                        if dev.device_id == view.self_id {
                            view.status = "不能上传到本机".into();
                        } else {
                            let (t, n) = (dev.device_id.clone(), dev.name.clone());
                            view.upload_input = Some(UploadInput::new(t, n));
                        }
                    }
                }
                KeyCode::Up | KeyCode::Left => view.move_sel(-1),
                KeyCode::Down | KeyCode::Right => view.move_sel(1),
                KeyCode::Enter => {
                    if let Some(dev) = view.selected() {
                        if dev.device_id == view.self_id {
                            view.status = "本机是请求方，无需请求自身".into();
                        } else {
                            let id = dev.device_id.clone();
                            view.issue_probe(Some(id));
                        }
                    }
                }
                KeyCode::Char('A') => view.issue_probe(None),
                KeyCode::Char('R') => view.refresh(),
                KeyCode::Char('K') => {
                    if let Some(dev) = view.selected() {
                        if dev.device_id == view.self_id {
                            view.status = "不能踢出本机".into();
                        } else {
                            view.confirm_kick = Some((dev.device_id.clone(), dev.name.clone()));
                        }
                    }
                }
                KeyCode::Char(c) if c.is_ascii_lowercase() => view.select_letter(c),
                _ => {}
            }
            continue;
        }

        // 1. Pair / Circle modal
        if let Some(modal) = app.pair.as_mut() {
            if modal.pending.is_some() {
                if matches!(key.code, KeyCode::Esc) {
                    app.pair = None;
                }
                continue;
            }
            if modal.registered_totp.is_some() {
                if matches!(key.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q')) {
                    app.pair = None;
                    app.refresh();
                }
                continue;
            }
            let ctrl_u = key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('u'));
            match key.code {
                KeyCode::Esc => app.pair = None,
                KeyCode::Up | KeyCode::BackTab => modal.move_field(-1),
                KeyCode::Down | KeyCode::Tab => modal.move_field(1),
                KeyCode::Left | KeyCode::Right | KeyCode::Char(' ') if modal.field == 0 => {
                    let total = SERVER_PRESETS.len() + 1;
                    modal.server_idx = (modal.server_idx + 1) % total;
                    modal.error = None;
                }
                KeyCode::Left | KeyCode::Right | KeyCode::Char(' ') if modal.field == 1 => {
                    modal.mode = if modal.mode == PairMode::Join { PairMode::Register } else { PairMode::Join };
                    modal.error = None;
                }
                _ if ctrl_u => match modal.field {
                    2 => modal.custom_server.clear(),
                    3 => modal.username.clear(),
                    4 => modal.totp_code.clear(),
                    _ => {}
                },
                KeyCode::Backspace => match modal.field {
                    2 => { modal.custom_server.pop(); }
                    3 => { modal.username.pop(); }
                    4 => { modal.totp_code.pop(); }
                    _ => {}
                },
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => match modal.field {
                    2 if modal.custom_server.len() < 64 => {
                        modal.custom_server.push(c);
                        modal.error = None;
                    }
                    3 if modal.username.len() < 32 && (c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) => {
                        modal.username.push(c);
                        modal.error = None;
                    }
                    4 if modal.totp_code.len() < 6 && c.is_ascii_digit() => {
                        modal.totp_code.push(c);
                        modal.error = None;
                    }
                    _ => {}
                },
                KeyCode::Enter => {
                    // If on username in Join mode and totp is still empty, move cursor to totp box naturally!
                    if modal.field == 3 && modal.mode == PairMode::Join && modal.totp_code.is_empty() {
                        modal.field = 4;
                    } else if modal.field == 2 && modal.username.is_empty() {
                        modal.field = 3;
                    } else {
                        app.submit_pair();
                    }
                }
                _ => {}
            }
            continue;
        }

        // 2. Settings modal
        if let Some(modal) = app.settings.as_mut() {
            let ctrl_u = key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('u'));
            match key.code {
                KeyCode::Esc => app.settings = None,
                KeyCode::Up | KeyCode::BackTab => modal.field = (modal.field + 4) % 5,
                KeyCode::Down | KeyCode::Tab => modal.field = (modal.field + 1) % 5,
                _ if ctrl_u => modal.values[modal.field].clear(),
                KeyCode::Backspace => {
                    modal.values[modal.field].pop();
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    if modal.field == 0 {
                        if modal.values[0].len() < 32 && !c.is_control() {
                            modal.values[0].push(c);
                        }
                    } else if c.is_ascii_digit() && modal.values[modal.field].len() < 8 {
                        modal.values[modal.field].push(c);
                    }
                }
                KeyCode::Enter => app.save_settings(),
                _ => {}
            }
            continue;
        }

        // 3. Inline search input
        if app.search_mode {
            match key.code {
                KeyCode::Esc => {
                    app.search_mode = false;
                    app.search_query.clear();
                    app.apply_filter();
                }
                KeyCode::Enter => {
                    app.search_mode = false;
                }
                KeyCode::Backspace => {
                    app.search_query.pop();
                    app.apply_filter();
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    app.search_query.push(c);
                    app.apply_filter();
                }
                _ => {}
            }
            continue;
        }

        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => {
                if !app.search_query.is_empty() {
                    app.search_query.clear();
                    app.apply_filter();
                } else {
                    break;
                }
            }
            KeyCode::Down | KeyCode::Char('j') => app.move_sel(1),
            KeyCode::Up | KeyCode::Char('k') => app.move_sel(-1),
            KeyCode::PageDown => app.move_sel(10),
            KeyCode::PageUp => app.move_sel(-10),
            KeyCode::Home | KeyCode::Char('g') => app.move_sel(-(MAX_LIST as isize)),
            KeyCode::End | KeyCode::Char('G') => app.move_sel(MAX_LIST as isize),
            KeyCode::Enter => app.recopy_selected(),
            KeyCode::Char('d') | KeyCode::Delete => app.delete_selected(),
            KeyCode::Char('p') => app.pair = Some(PairModal::new(&app.circle_name)),
            KeyCode::Char('P') => {
                let server = Config::load().map(|c| c.server).unwrap_or_default();
                let self_id = Config::load().map(|c| c.device_id).unwrap_or_default();
                app.topology = Some(TopologyView::new(server, self_id, app.session_start_ms));
            }
            KeyCode::Char('s') => app.open_settings(),
            KeyCode::Char('/') => {
                app.search_mode = true;
            }
            KeyCode::Char('r') => {
                app.refresh();
                app.status = "已刷新".into();
            }
            _ => {}
        }
    }
    Ok(())
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Star-topology view of the circle's devices. No live online state: events are
/// recorded only when this device probes or is probed. Left = topology, right =
/// selected device detail. Shift+P toggles back to the history view.
struct TopologyView {
    server: String,
    self_id: String,
    session_start_ms: u64,
    devices: Vec<DeviceInfo>,
    events: HashMap<String, ProbeEvent>,
    active_relays: usize,
    sel: usize,
    /// Start of the current 5s animation window (outgoing probe or incoming notice).
    probe_start_ms: Option<u64>,
    outgoing: bool,
    last_self_response_ms: u64,
    status: String,
    tick: usize,
    last_poll_ms: u64,
    upload_input: Option<UploadInput>,
    upload: UploadState,
    confirm_kick: Option<(String, String)>,
}

impl TopologyView {
    fn new(server: String, self_id: String, session_start_ms: u64) -> Self {
        let mut v = Self {
            server, self_id, session_start_ms,
            devices: Vec::new(), events: HashMap::new(), active_relays: 0, sel: 0,
            probe_start_ms: None, outgoing: false, last_self_response_ms: 0,
            status: String::new(), tick: 0, last_poll_ms: 0,
            upload_input: None, upload: UploadState::default(), confirm_kick: None,
        };
        v.poll();
        // Loaded historical responses must not animate or count as "live".
        v.last_self_response_ms = v.events.get(&v.self_id)
            .filter(|e| e.kind == EventKind::Response).map(|e| e.unix_ms).unwrap_or(0);
        v
    }

    fn poll(&mut self) {
        let now = now_ms();
        self.last_poll_ms = now;
        if let Ok(json) = ipc::send_cmd_data(&IpcCmd::Devices) {
            if let Ok(st) = serde_json::from_str::<ProbeState>(&json) {
                self.devices = st.devices;
                self.events = st.events;
                self.active_relays = st.active_relays;
            }
        }
        if let Ok(json) = ipc::send_cmd_data(&IpcCmd::UploadStatus) {
            if let Ok(st) = serde_json::from_str::<UploadState>(&json) {
                self.upload = st;
            }
        }
        if self.sel >= self.devices.len() {
            self.sel = self.devices.len().saturating_sub(1);
        }
        // Detect an incoming probe: our own Response event advanced.
        let self_resp = self.events.get(&self.self_id)
            .filter(|e| e.kind == EventKind::Response).map(|e| e.unix_ms).unwrap_or(0);
        if self_resp > self.last_self_response_ms {
            self.probe_start_ms = Some(now);
            self.outgoing = false;
            self.last_self_response_ms = self_resp;
        }
        // Expire the animation window.
        if let Some(start) = self.probe_start_ms {
            if now >= start + 5000 { self.probe_start_ms = None; }
        }
    }

    fn issue_probe(&mut self, target: Option<String>) {
        let cmd = IpcCmd::Probe(target.clone());
        match ipc::send_cmd(&cmd) {
            Ok(()) => {
                self.probe_start_ms = Some(now_ms());
                self.outgoing = true;
                self.status = if target.is_some() { "已请求选中设备响应…".into() } else { "已请求全体设备响应…".into() };
            }
            Err(e) => {
                // Disconnected: daemon recorded a failed request for us.
                self.probe_start_ms = Some(now_ms());
                self.outgoing = true;
                self.status = format!("请求失败: {e}");
                self.poll();
            }
        }
    }

    fn refresh(&mut self) {
        match ipc::send_cmd(&IpcCmd::RefreshDevices) {
            Ok(()) => { self.status = "已请求刷新设备列表…".into(); self.poll(); }
            Err(e) => self.status = format!("刷新失败: {e}"),
        }
    }

    fn move_sel(&mut self, delta: isize) {
        if self.devices.is_empty() { return; }
        let cur = self.sel as isize;
        self.sel = (cur + delta).rem_euclid(self.devices.len() as isize) as usize;
    }

    fn select_letter(&mut self, c: char) {
        let idx = (c.to_ascii_lowercase() as u8).wrapping_sub(b'a') as usize;
        if idx < self.devices.len() { self.sel = idx; }
    }

    fn selected(&self) -> Option<&DeviceInfo> {
        self.devices.get(self.sel)
    }

    fn animating(&self, dev_id: &str, now: u64) -> bool {
        let Some(start) = self.probe_start_ms else { return false };
        if now >= start + 5000 { return false; }
        if dev_id == self.self_id && self.outgoing { return true; }
        self.events.get(dev_id).map_or(false, |e| e.unix_ms >= start)
    }
}

/// (label, color) for a device's latest event. Bright green only for a response
/// witnessed live this session and within 15 minutes; otherwise dim gray.
fn probe_status(ev: Option<&ProbeEvent>, session_start: u64, now: u64) -> (&'static str, Color) {
    match ev {
        None => ("· 未响应", Color::DarkGray),
        Some(e) => match (e.kind, e.ok) {
            (EventKind::Request, true) => ("↗ 请求成功", Color::Red),
            (EventKind::Request, false) => ("× 请求失败", Color::Red),
            (EventKind::Response, true) => {
                if e.unix_ms >= session_start && now.saturating_sub(e.unix_ms) <= LIVE_WINDOW_MS {
                    ("↙ 响应成功", Color::Green)
                } else {
                    ("↙ 响应成功", Color::DarkGray)
                }
            }
            (EventKind::Response, false) => ("· 未响应", Color::DarkGray),
        }
    }
}

fn home_dir() -> String {
    std::env::var("HOME").unwrap_or_else(|_| "/".into())
}

fn expand_tilde(s: &str) -> String {
    if s == "~" {
        home_dir()
    } else if let Some(rest) = s.strip_prefix("~/") {
        format!("{}/{}", home_dir(), rest)
    } else {
        s.to_string()
    }
}

/// Readline-style path completion: list entries under the partial path's dir
/// matching its prefix, directories first. Returns full paths.
fn path_suggestions(input: &str) -> Vec<String> {
    let expanded = expand_tilde(input);
    let (dir, prefix) = if expanded.ends_with('/') || expanded.is_empty() {
        (if expanded.is_empty() { ".".to_string() } else { expanded.clone() }, String::new())
    } else {
        let p = Path::new(&expanded);
        let dir = p.parent().map(|d| d.to_string_lossy().into_owned()).filter(|d| !d.is_empty()).unwrap_or_else(|| ".".into());
        let prefix = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        (dir, prefix)
    };
    let mut entries: Vec<(bool, String)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !name.starts_with(&prefix) {
                continue;
            }
            let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
            let full = if dir.ends_with('/') { format!("{dir}{name}") } else { format!("{dir}/{name}") };
            entries.push((is_dir, full));
        }
    }
    entries.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    entries.into_iter().map(|(is_dir, p)| if is_dir { format!("{p}/") } else { p }).take(8).collect()
}

/// Decode pasted text (yazi file URIs or plain paths) into filesystem paths.
fn parse_pasted_paths(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("file://") {
            if let Some(p) = file_uri_to_path(line) {
                out.push(p.to_string_lossy().into_owned());
            }
        } else {
            out.push(expand_tilde(line));
        }
    }
    out
}

struct UploadInput {
    target: String,
    target_name: String,
    text: String,
    suggestions: Vec<String>,
    sel: usize,
    pasted: Option<Vec<String>>,
    error: String,
}

impl UploadInput {
    fn new(target: String, target_name: String) -> Self {
        Self { target, target_name, text: String::new(), suggestions: Vec::new(), sel: 0, pasted: None, error: String::new() }
    }

    fn recompute(&mut self) {
        self.suggestions = path_suggestions(&self.text);
        self.sel = 0;
        self.pasted = None;
        self.error = String::new();
    }

    fn push_char(&mut self, c: char) {
        self.text.push(c);
        self.recompute();
    }

    fn pop_char(&mut self) {
        self.text.pop();
        self.recompute();
    }

    fn accept_suggestion(&mut self) {
        if let Some(s) = self.suggestions.get(self.sel).cloned() {
            self.text = s;
            self.recompute();
        }
    }

    fn move_sel(&mut self, delta: isize) {
        if self.suggestions.is_empty() {
            return;
        }
        self.sel = (self.sel as isize + delta).rem_euclid(self.suggestions.len() as isize) as usize;
    }

    fn paste(&mut self, text: &str) {
        let paths = parse_pasted_paths(text);
        if paths.is_empty() {
            return;
        }
        if paths.len() == 1 {
            self.text = paths[0].clone();
            self.pasted = None;
            self.recompute();
        } else {
            self.pasted = Some(paths);
            self.error = String::new();
        }
    }

    /// Resolve the paths to upload and fire the IPC. Returns Ok(status) on success.
    fn submit(&mut self) -> Result<String, String> {
        let paths: Vec<String> = if let Some(p) = &self.pasted {
            p.clone()
        } else {
            let t = expand_tilde(self.text.trim());
            if t.is_empty() { return Err("请输入文件路径".into()); }
            vec![t]
        };
        for p in &paths {
            if !Path::new(p).is_file() {
                return Err(format!("不是有效文件: {p}"));
            }
        }
        let cmd = IpcCmd::Upload { target: self.target.clone(), paths: paths.clone() };
        match ipc::send_cmd(&cmd) {
            Ok(()) => Ok(format!("已开始上传 {} 个文件到 {}", paths.len(), self.target_name)),
            Err(e) => Err(format!("{e}")),
        }
    }
}

fn device_icon(device_type: &str) -> &'static str {
    match device_type {
        "phone" => "▯",
        "computer" => "▣",
        _ => "◌",
    }
}

fn draw_upload_input(f: &mut Frame, area: Rect, input: &UploadInput) {
    let h = (input.suggestions.len() as u16 + 4).clamp(5, 12);
    let rect = Rect { x: area.x, y: area.y + area.height.saturating_sub(h), width: area.width, height: h };
    f.render_widget(Clear, rect);
    let block = Block::default().borders(Borders::ALL)
        .title(format!(" 上传到 {} [Tab 补全 · Enter 上传 · Esc 取消] ", input.target_name))
        .border_style(Style::default().fg(Color::Yellow));
    let inner = block.inner(rect);
    f.render_widget(block, rect);
    let prompt = if let Some(p) = &input.pasted {
        format!("已粘贴 {} 个文件，Enter 上传", p.len())
    } else {
        format!("路径: {}_", input.text)
    };
    let mut lines = vec![Line::from(Span::styled(prompt, Style::default().fg(Color::White).add_modifier(Modifier::BOLD)))];
    if !input.error.is_empty() {
        lines.push(Line::from(Span::styled(input.error.clone(), Style::default().fg(Color::Red))));
    }
    for (i, s) in input.suggestions.iter().enumerate() {
        let style = if i == input.sel {
            Style::default().bg(Color::Blue).fg(Color::White)
        } else {
            Style::default().fg(Color::Gray)
        };
        lines.push(Line::from(Span::styled(s.clone(), style)));
    }
    f.render_widget(Paragraph::new(lines), inner);
}

fn draw_topology(f: &mut Frame, area: Rect, view: &TopologyView) {
    let now = now_ms();
    let cols = Layout::default()
        .direction(LayoutDir::Horizontal)
        .constraints([Constraint::Percentage(56), Constraint::Percentage(44)])
        .split(area);
    let (topo_area, detail_area) = (cols[0], cols[1]);

    let block = Block::default().borders(Borders::ALL)
        .title(" 圈子拓扑 [Shift+P 返回] ")
        .border_style(Style::default().fg(Color::Cyan));
    let inner = block.inner(topo_area);
    f.render_widget(block, topo_area);
    if inner.width < 12 || inner.height < 5 {
        f.render_widget(Paragraph::new("（区域过小）").style(Style::default().fg(Color::DarkGray)), inner);
    } else {
        let cx = inner.x + inner.width / 2;
        let cy = inner.y + inner.height / 2;
        let n = view.devices.len().max(1);
        let rx = (inner.width / 2).saturating_sub(7) as f64;
        let ry = (inner.height / 2).saturating_sub(2) as f64;

        // Node anchor positions around an ellipse.
        let mut anchors: Vec<(u16, u16)> = Vec::new();
        for i in 0..view.devices.len() {
            let angle = -std::f64::consts::FRAC_PI_2 + 2.0 * std::f64::consts::PI * (i as f64) / (n as f64);
            let nx = (cx as f64 + rx * angle.cos()).round().clamp(inner.x as f64, (inner.x + inner.width - 1) as f64) as u16;
            let ny = (cy as f64 + ry * angle.sin()).round().clamp(inner.y as f64, (inner.y + inner.height - 1) as f64) as u16;
            anchors.push((nx, ny));
        }
        // Radial edges (drawn first, under labels).
        for &(nx, ny) in &anchors {
            let mut x0 = cx as i32; let mut y0 = cy as i32;
            let x1 = nx as i32; let y1 = ny as i32;
            let dx = (x1 - x0).abs(); let dy = -(y1 - y0).abs();
            let sx = if x0 < x1 { 1 } else { -1 }; let sy = if y0 < y1 { 1 } else { -1 };
            let mut err = dx + dy;
            loop {
                let dist_center = ((x0 - cx as i32).pow(2) + (y0 - cy as i32).pow(2)) as f64;
                if dist_center > 16.0 && x0 >= inner.x as i32 && x0 < (inner.x + inner.width) as i32
                    && y0 >= inner.y as i32 && y0 < (inner.y + inner.height) as i32 {
                    if let Some(cell) = f.buffer_mut().cell_mut((x0 as u16, y0 as u16)) {
                        if cell.symbol() == " " { cell.set_symbol("·").set_fg(Color::DarkGray); }
                    }
                }
                if x0 == x1 && y0 == y1 { break; }
                let e2 = 2 * err;
                if e2 >= dy { err += dy; x0 += sx; }
                if e2 <= dx { err += dx; y0 += sy; }
            }
        }
        // Center server node.
        let srv_label = if view.active_relays > 0 {
            format!("◈ 联合群 (主+{})", view.active_relays)
        } else {
            "◈ 服务器".to_string()
        };
        let srv_w = UnicodeWidthStr::width(srv_label.as_str()) as u16;
        let sx = cx.saturating_sub(srv_w / 2).max(inner.x);
        f.buffer_mut().set_string(sx, cy.saturating_sub(1), &srv_label,
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
        let addr: String = view.server.chars().take(inner.width.saturating_sub(2) as usize).collect();
        let aw = UnicodeWidthStr::width(addr.as_str()) as u16;
        f.buffer_mut().set_string(cx.saturating_sub(aw / 2).max(inner.x), cy, &addr,
            Style::default().fg(Color::DarkGray));

        // Device nodes.
        for (i, dev) in view.devices.iter().enumerate() {
            let (nx, ny) = anchors[i];
            let letter = (b'a' + (i as u8).min(25)) as char;
            let is_self = dev.device_id == view.self_id;
            let (status_label, color) = probe_status(view.events.get(&dev.device_id), view.session_start_ms, now);
            let anim = view.animating(&dev.device_id, now);
            let spin = if anim { SPINNER[view.tick % SPINNER.len()] } else { "" };
            let name: String = dev.name.chars().take(10).collect();
            let tag = if is_self { "本机" } else { "" };
            let label = if anim {
                format!("{spin}{letter} {} {name}{tag} {status_label}", device_icon(&dev.device_type))
            } else {
                format!("{letter} {} {name}{tag} {status_label}", device_icon(&dev.device_type))
            };
            let w = UnicodeWidthStr::width(label.as_str()) as u16;
            let lx = (nx as i32 - w as i32 / 2).max(inner.x as i32) as u16;
            let lx = lx.min(inner.x + inner.width.saturating_sub(w).max(inner.x));
            let mut style = Style::default().fg(color);
            if anim { style = style.add_modifier(Modifier::BOLD); }
            if i == view.sel { style = style.bg(Color::Blue).fg(Color::White).add_modifier(Modifier::BOLD); }
            f.buffer_mut().set_string(lx, ny, &label, style);
        }
    }

    // Right: selected device detail.
    let detail_block = Block::default().borders(Borders::ALL).title(" 设备详情 ");
    let detail_inner = detail_block.inner(detail_area);
    f.render_widget(detail_block, detail_area);
    let lines: Vec<Line> = if let Some(dev) = view.selected() {
        let is_self = dev.device_id == view.self_id;
        let ev = view.events.get(&dev.device_id);
        let (status_label, color) = probe_status(ev, view.session_start_ms, now);
        let type_str = match dev.device_type.as_str() {
            "phone" => "手机", "computer" => "电脑", _ => "未知",
        };
        let os_str = if dev.os.is_empty() { "未知" } else { dev.os.as_str() };
        let joined = if dev.joined_unix > 0 { fmt_unix_ms(dev.joined_unix * 1000) } else { "未知".into() };
        let mut l = vec![
            Line::from(vec![Span::styled("用户名: ", Style::default().fg(Color::Cyan)),
                Span::styled(dev.name.clone(), Style::default().add_modifier(Modifier::BOLD)),
                if is_self { Span::styled("  (本机)", Style::default().fg(Color::Yellow)) } else { Span::raw("") }]),
            Line::from(format!("类型: {type_str}")),
            Line::from(format!("系统: {os_str}")),
            Line::from(format!("加入时间: {joined}")),
            Line::from(vec![Span::styled("状态: ", Style::default().fg(Color::Cyan)),
                Span::styled(status_label, Style::default().fg(color).add_modifier(Modifier::BOLD))]),
        ];
        if let Some(e) = ev {
            l.push(Line::from(Span::styled(format!("上次事件: {}", fmt_unix_ms(e.unix_ms)), Style::default().fg(Color::DarkGray))));
        } else {
            l.push(Line::from(Span::styled("上次事件: 从未", Style::default().fg(Color::DarkGray))));
        }
        l.push(Line::from(""));
        l.push(Line::from(Span::styled("Enter 请求选中设备响应", Style::default().fg(Color::Gray))));
        l.push(Line::from(Span::styled("U 上传文件到该设备", Style::default().fg(Color::Yellow))));
        if !is_self {
            l.push(Line::from(Span::styled("K 踢出圈子", Style::default().fg(Color::Red))));
        }
        l.push(Line::from(Span::styled("A 请求全体设备响应", Style::default().fg(Color::LightRed))));
        l.push(Line::from(Span::styled("R 刷新设备列表", Style::default().fg(Color::Gray))));
        l.push(Line::from(Span::styled("注意: 请求会暴露各设备连接状态", Style::default().fg(Color::DarkGray))));
        l
    } else {
        vec![Line::from(Span::styled("（圈内暂无设备）", Style::default().fg(Color::DarkGray)))]
    };
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), detail_inner);

    if let Some(input) = &view.upload_input {
        draw_upload_input(f, f.area(), input);
    }
}

fn draw(f: &mut Frame, app: &mut App) {
    let root = Layout::default()
        .direction(LayoutDir::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(5), Constraint::Length(1)])
        .split(f.area());

    // Header
    let daemon_span = if app.daemon_ok {
        Span::styled(" ● 守护进程运行中 ", Style::default().fg(Color::Green))
    } else {
        Span::styled(" ○ 守护进程未运行 ", Style::default().fg(Color::Yellow))
    };
    let circle_span = if app.circle_name.is_empty() {
        Span::styled(" [未加入圈子: 按 p 配对] ", Style::default().fg(Color::LightRed).add_modifier(Modifier::BOLD))
    } else {
        Span::styled(format!(" 圈子: {} ", app.circle_name), Style::default().fg(Color::Magenta).add_modifier(Modifier::BOLD))
    };
    let header = Line::from(vec![
        Span::styled(" SyClip 剪贴板 ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        daemon_span,
        circle_span,
        Span::styled(format!(" 共 {} 条 ", app.items.len()), Style::default().fg(Color::DarkGray)),
    ]);
    f.render_widget(Paragraph::new(header), root[0]);

    if let Some(view) = &app.topology {
        draw_topology(f, root[1], view);
        let footer = if let Some((_, name)) = &view.confirm_kick {
            format!(" 确认将「{name}」踢出圈子？将断开连接并吊销授权  [y/Enter 确认 | Esc/n 取消] ")
        } else if view.upload.phase == "active" {
            let pct = if view.upload.total > 0 { view.upload.sent * 100 / view.upload.total } else { 0 };
            format!(" 上传中 {} : {}% ({}/{})  |  Shift+P 返回 ", view.upload.name, pct, fmt_bytes(view.upload.sent), fmt_bytes(view.upload.total))
        } else if view.upload.phase == "error" {
            format!(" 上传失败: {}  |  Shift+P 返回 ", view.upload.error)
        } else if view.status.is_empty() {
            " ↑↓←→ 选择 | a-z 直选 | Enter 请求选中 | U 上传 | K 踢出圈子 | A 请求全体 | R 刷新 | Shift+P 返回 ".to_string()
        } else {
            format!(" {}  |  U 上传 | K 踢出 | A 请求全体 | R 刷新 | Shift+P 返回 ", view.status)
        };
        let footer_style = if view.confirm_kick.is_some() {
            Style::default().fg(Color::White).bg(Color::Red).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::Gray)
        };
        f.render_widget(Paragraph::new(footer).style(footer_style), root[2]);
        return;
    }

    // Main body
    let cols = Layout::default()
        .direction(LayoutDir::Horizontal)
        .constraints([Constraint::Percentage(38), Constraint::Percentage(62)])
        .split(root[1]);
    let right = Layout::default()
        .direction(LayoutDir::Vertical)
        .constraints([Constraint::Min(5), Constraint::Length(5)])
        .split(cols[1]);
    let (list_area, preview_area, info_area) = (cols[0], right[0], right[1]);

    // Left: History list
    let list_title = if app.search_mode {
        format!(" 历史列表 [搜索: {}_] ", app.search_query)
    } else if !app.search_query.is_empty() {
        format!(" 历史列表 [过滤: {}] ", app.search_query)
    } else {
        " 历史列表 ".to_string()
    };
    let list_items: Vec<ListItem> = app
        .items
        .iter()
        .map(|it| {
            let arrow = if it.direction == Direction::Up { "↑" } else { "↓" };
            let tag = match it.kind.as_str() {
                "text" => "[文]",
                "image" => "[图]",
                "file" => "[档]",
                _ => "[他]",
            };
            let line = format!("{} {} {:>7} {}", arrow, tag, fmt_bytes(it.total_bytes), it.preview);
            ListItem::new(line)
        })
        .collect();
    let list = List::new(list_items)
        .block(Block::default().borders(Borders::ALL).title(list_title))
        .highlight_style(Style::default().bg(Color::Blue).fg(Color::White).add_modifier(Modifier::BOLD));
    f.render_stateful_widget(list, list_area, &mut app.list_state);

    // Right top: Preview
    let preview_block = Block::default().borders(Borders::ALL).title(" 内容预览 ");
    let preview_inner = preview_block.inner(preview_area);
    f.render_widget(preview_block, preview_area);
    match &mut app.preview {
        PreviewCache::Empty => {
            f.render_widget(Paragraph::new("（无历史记录）").style(Style::default().fg(Color::DarkGray)), preview_inner);
        }
        PreviewCache::Text(s) => {
            f.render_widget(Paragraph::new(s.as_str()).wrap(Wrap { trim: false }), preview_inner);
        }
        PreviewCache::Image(proto) => {
            f.render_stateful_widget(StatefulImage::default(), preview_inner, proto);
            // ratatui-image embeds the Kitty transmission in the first cell.
            // Counting its base64 bytes as columns skips subsequent buffer rows.
            for y in preview_inner.rows() {
                if let Some(cell) = f.buffer_mut().cell_mut((y.x, y.y)) {
                    if cell.symbol().contains('\x1b') {
                        cell.set_diff_option(ratatui::buffer::CellDiffOption::ForcedWidth(
                            std::num::NonZeroU16::MIN,
                        ));
                    }
                }
            }
        }
        PreviewCache::Error(e) => {
            f.render_widget(Paragraph::new(e.as_str()).style(Style::default().fg(Color::Red)).wrap(Wrap { trim: false }), preview_inner);
        }
    }

    // Right bottom: File path & metadata
    let info_block = Block::default().borders(Borders::ALL).title(" 存放位置与信息 ");
    let info_lines = if let Some(it) = app.selected() {
        let dir_str = if it.direction == Direction::Up { "↑上传" } else { "↓下载" };
        let path_span = match &it.local_path {
            Some(p) => Span::styled(p.display().to_string(), Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)),
            None => Span::styled("（无独立文件，数据库内联）", Style::default().fg(Color::DarkGray)),
        };
        let source_label = if it.from_device.len() == 32 && it.from_device.bytes().all(|b| b.is_ascii_hexdigit()) {
            format!("设备 ID {}", &it.from_device[..8])
        } else {
            format!("用户名 {}", it.from_device)
        };
        vec![
            Line::from(vec![Span::styled("存放位置: ", Style::default().fg(Color::Cyan)), path_span]),
            Line::from(format!(
                "{} | {} ({}) | {} | {} | {source_label}",
                dir_str,
                it.kind,
                it.primary_mime,
                fmt_bytes(it.total_bytes),
                fmt_unix_ms(it.created_ms),
            )),
            Line::from(Span::styled(
                format!("SHA256: {}", &it.sha256[..it.sha256.len().min(24)]),
                Style::default().fg(Color::DarkGray),
            )),
        ]
    } else {
        vec![Line::from("无选中条目")]
    };
    f.render_widget(Paragraph::new(info_lines).block(info_block).wrap(Wrap { trim: false }), info_area);

    // Footer
    let footer_text = if app.search_mode {
        " 搜索中: 直接输入关键字 | Enter 确认 | Esc 清除搜索 ".to_string()
    } else if app.status.is_empty() {
        " ↑↓/jk 移动 | / 搜索 | Enter 重新复制 | p 配对 | P 设备拓扑 | s 设置 | d 删除 | r 刷新 | q 退出 ".to_string()
    } else {
        format!(" {}  |  p 配对 | s 设置 | / 搜索 | q 退出 ", app.status)
    };
    f.render_widget(Paragraph::new(footer_text).style(Style::default().fg(Color::Gray)), root[2]);

    if let Some(modal) = &app.settings {
        draw_settings_modal(f, modal);
    }
    if let Some(modal) = &app.pair {
        draw_pair_modal(f, modal);
    }
}

fn draw_pair_modal(f: &mut Frame, modal: &PairModal) {
    let area = centered_rect(66, 15, f.area());
    f.render_widget(Clear, area);

    if let Some((user, secret, uri)) = &modal.registered_totp {
        let lines = vec![
            Line::from(""),
            Line::from(Span::styled(format!("  ✓ 已创建并加入同步圈: {user}"), Style::default().fg(Color::Green).add_modifier(Modifier::BOLD))),
            Line::from(""),
            Line::from(Span::styled("  请将下方密钥导入 Aegis（用于其他设备加入）:", Style::default().fg(Color::Yellow))),
            Line::from(format!("  Secret: {secret}")),
            Line::from(format!("  URI:    {uri}")),
            Line::from(""),
            Line::from(Span::styled("  按 Enter 或 Esc 关闭", Style::default().fg(Color::DarkGray))),
        ];
        let p = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" 新圈子 Aegis 密钥 ")
                .border_style(Style::default().fg(Color::Green)),
        );
        f.render_widget(p, area);
        return;
    }

    let server_label = if let Some(p) = SERVER_PRESETS.get(modal.server_idx) {
        format!("{} ({})", p.label, p.addr)
    } else {
        "自定义服务器".to_string()
    };
    let mode_label = match modal.mode {
        PairMode::Join => "[● 加入已有圈子]   [  创建新圈子]",
        PairMode::Register => "[  加入已有圈子]   [● 创建新圈子]",
    };

    let row_style = |id: usize| {
        if modal.field == id {
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        }
    };
    let prefix = |id: usize| if modal.field == id { " ▶ " } else { "   " };
    let cursor = |id: usize| if modal.field == id { "█" } else { "" };

    let mut lines = vec![
        Line::from(""),
        Line::from(Span::styled(format!("{}服务器 (←→切换): {}", prefix(0), server_label), row_style(0))),
        Line::from(Span::styled(format!("{}模  式 (←→切换): {}", prefix(1), mode_label), row_style(1))),
    ];
    if modal.is_custom_server() {
        lines.push(Line::from(Span::styled(
            format!("{}服务器地址:      {}{}", prefix(2), modal.custom_server, cursor(2)),
            row_style(2),
        )));
    }
    lines.push(Line::from(Span::styled(
        format!("{}圈子名: {}{}", prefix(3), modal.username, cursor(3)),
        row_style(3),
    )));
    if modal.mode == PairMode::Join {
        lines.push(Line::from(Span::styled(
            format!("{}Aegis 6位验证码: {}{}", prefix(4), modal.totp_code, cursor(4)),
            row_style(4),
        )));
    }
    lines.push(Line::from(""));
    if modal.pending.is_some() {
        let spin = SPINNER[modal.tick % SPINNER.len()];
        let msg = if modal.mode == PairMode::Join {
            format!("  {spin} 正在连接服务器并校验 Aegis 验证码...")
        } else {
            format!("  {spin} 正在连接服务器并创建同步圈...")
        };
        lines.push(Line::from(Span::styled(msg, Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))));
    } else if let Some(err) = &modal.error {
        lines.push(Line::from(Span::styled(format!("  ✗ {err}"), Style::default().fg(Color::Red))));
    } else {
        lines.push(Line::from(Span::styled(
            "   ↑↓/Tab 切项 | ←→ 切服务器/模式 | Ctrl+U 清空 | Enter 提交 | Esc 取消",
            Style::default().fg(Color::DarkGray),
        )));
    }

    let p = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" 配对 / 切换同步圈 ")
            .border_style(Style::default().fg(Color::Cyan)),
    );
    f.render_widget(p, area);
}

fn draw_settings_modal(f: &mut Frame, modal: &SettingsModal) {
    let area = centered_rect(58, 13, f.area());
    f.render_widget(Clear, area);
    let labels = [
        "用户名 (文件命名):      ",
        "历史最多保留条数 (0=不限):    ",
        "历史保留时长/小时 (0=不限):   ",
        "历史总容量上限/MiB (0=不限):  ",
        "单条同步上限/MiB (最小1):     ",
    ];
    let mut lines = vec![Line::from("")];
    for i in 0..5 {
        let active = i == modal.field;
        let prefix = if active { " ▶ " } else { "   " };
        let style = if active {
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        let cursor = if active { "█" } else { "" };
        lines.push(Line::from(Span::styled(format!("{prefix}{}{}{cursor}", labels[i], modal.values[i]), style)));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "   ↑↓/Tab 切换 | Ctrl+U 清空 | Enter 保存并生效 | Esc 取消",
        Style::default().fg(Color::DarkGray),
    )));

    let p = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" 历史与同步设置 ")
            .border_style(Style::default().fg(Color::Cyan)),
    );
    f.render_widget(p, area);
}

fn centered_rect(w: u16, h: u16, r: Rect) -> Rect {
    let width = w.min(r.width.saturating_sub(2));
    let height = h.min(r.height.saturating_sub(2));
    let x = r.x + (r.width.saturating_sub(width)) / 2;
    let y = r.y + (r.height.saturating_sub(height)) / 2;
    Rect::new(x, y, width, height)
}

fn fmt_bytes(b: u64) -> String {
    if b >= 1024 * 1024 {
        format!("{:.1} MiB", b as f64 / (1024.0 * 1024.0))
    } else if b >= 1024 {
        format!("{:.1} KiB", b as f64 / 1024.0)
    } else {
        format!("{b} B")
    }
}

fn fmt_unix_ms(ms: u64) -> String {
    let secs = (ms / 1000) as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&secs, &mut tm) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

#[cfg(test)]
mod upload_tests {
    use super::*;

    #[test]
    fn paste_decodes_file_uris_and_plain_paths() {
        let single = parse_pasted_paths("file:///home/u/a%20b.txt");
        assert_eq!(single, vec!["/home/u/a b.txt".to_string()]);
        let multi = parse_pasted_paths("file:///x/one.txt\nfile:///x/two.txt\n");
        assert_eq!(multi, vec!["/x/one.txt".to_string(), "/x/two.txt".to_string()]);
        let plain = parse_pasted_paths("/tmp/plain.bin");
        assert_eq!(plain, vec!["/tmp/plain.bin".to_string()]);
    }

    #[test]
    fn suggestions_list_matching_entries_dirs_first() {
        let dir = std::env::temp_dir().join(format!("sy-up-test-{}", hex::encode(sy_proto::random_bytes::<6>().unwrap())));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("alpha.txt"), b"x").unwrap();
        std::fs::write(dir.join("beta.txt"), b"x").unwrap();
        let prefix = format!("{}/", dir.display());
        let sugg = path_suggestions(&prefix);
        assert!(sugg.iter().any(|s| s.ends_with("sub/")));
        assert!(sugg.iter().any(|s| s.ends_with("alpha.txt")));
        // dirs sort first
        assert!(sugg[0].ends_with("sub/"));
        // prefix filter
        let filtered = path_suggestions(&format!("{}al", dir.display()));
        assert!(filtered.iter().all(|s| s.ends_with("alpha.txt")));
        let _ = std::fs::remove_dir_all(dir);
    }
}

//! System tray icon via StatusNotifierItem (D-Bus, pure Rust `ksni` + `zbus`).
//!
//! States:
//!   - Idle (connected): steady clipboard icon
//!   - Disconnected: dimmed icon
//!   - Paused: amber icon with pause bars
//!   - Uploading: green upward-moving arrow animation (8 fps, only while active)
//!   - Downloading: orange downward-moving arrow animation (8 fps, only while active)

use ksni::TrayMethods;
use log::warn;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const ICON_SIZE: usize = 24;
const ANIM_FRAMES: usize = 6;
const FRAME_INTERVAL: Duration = Duration::from_millis(125); // 8 fps
/// Minimum time an upload/download animation stays visible so fast small syncs are noticeable.
const MIN_ANIM_HOLD: Duration = Duration::from_millis(750);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaseState {
    Disconnected,
    Connected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VisualState {
    Disconnected,
    Idle,
    Paused,
    Uploading(usize),
    Downloading(usize),
}

enum TrayMsg {
    SetBase(BaseState),
    StartUpload,
    EndUpload,
    StartDownload,
    EndDownload,
    TogglePause,
}

#[derive(Clone)]
pub struct TrayHandle {
    tx: mpsc::UnboundedSender<TrayMsg>,
    paused: Arc<AtomicBool>,
    quit: Arc<AtomicBool>,
}

impl TrayHandle {
    pub fn set_connected(&self, connected: bool) {
        let base = if connected { BaseState::Connected } else { BaseState::Disconnected };
        let _ = self.tx.send(TrayMsg::SetBase(base));
    }
    pub fn start_upload(&self) {
        let _ = self.tx.send(TrayMsg::StartUpload);
    }
    pub fn end_upload(&self) {
        let _ = self.tx.send(TrayMsg::EndUpload);
    }
    pub fn start_download(&self) {
        let _ = self.tx.send(TrayMsg::StartDownload);
    }
    pub fn end_download(&self) {
        let _ = self.tx.send(TrayMsg::EndDownload);
    }
    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }
    pub fn should_quit(&self) -> bool {
        self.quit.load(Ordering::Relaxed)
    }
}

struct SyTray {
    state: VisualState,
    paused: Arc<AtomicBool>,
    quit: Arc<AtomicBool>,
    quit_notify: Arc<tokio::sync::Notify>,
    tx: mpsc::UnboundedSender<TrayMsg>,
}

impl ksni::Tray for SyTray {
    fn id(&self) -> String {
        "syclip".into()
    }

    fn title(&self) -> String {
        match self.state {
            VisualState::Disconnected => "SyClip (未连接)".into(),
            VisualState::Idle => "SyClip (已连接)".into(),
            VisualState::Paused => "SyClip (已暂停)".into(),
            VisualState::Uploading(_) => "SyClip (上传中...)".into(),
            VisualState::Downloading(_) => "SyClip (下载中...)".into(),
        }
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        vec![render_icon(self.state)]
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::*;
        let paused = self.paused.load(Ordering::Relaxed);
        let status_label = match self.state {
            VisualState::Disconnected => "状态: 未连接 / 重连中",
            VisualState::Idle => "状态: 已连接（空闲）",
            VisualState::Paused => "状态: 已暂停同步",
            VisualState::Uploading(_) => "状态: 正在上传 ↑",
            VisualState::Downloading(_) => "状态: 正在下载 ↓",
        };
        vec![
            StandardItem { label: status_label.into(), enabled: false, ..Default::default() }.into(),
            MenuItem::Separator,
            StandardItem {
                label: if paused { "恢复同步".into() } else { "暂停同步".into() },
                activate: Box::new(|this: &mut Self| {
                    let prev = this.paused.fetch_xor(true, Ordering::Relaxed);
                    let _ = prev;
                    let _ = this.tx.send(TrayMsg::TogglePause);
                }),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "打开历史 (TUI)".into(),
                activate: Box::new(|_: &mut Self| {
                    spawn_tui_terminal();
                }),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "退出".into(),
                activate: Box::new(|this: &mut Self| {
                    this.quit.store(true, Ordering::Relaxed);
                    this.quit_notify.notify_waiters();
                }),
                ..Default::default()
            }
            .into(),
        ]
    }
}

/// Spawn the D-Bus StatusNotifierItem tray and its animation loop on the current tokio runtime.
/// ksni watches for a late desktop tray. Other startup failures leave sync running.
pub async fn spawn(quit_notify: Arc<tokio::sync::Notify>) -> TrayHandle {
    let (tx, mut rx) = mpsc::unbounded_channel::<TrayMsg>();
    let paused = Arc::new(AtomicBool::new(false));
    let quit = Arc::new(AtomicBool::new(false));

    let tray = SyTray {
        state: VisualState::Disconnected,
        paused: paused.clone(),
        quit: quit.clone(),
        quit_notify: quit_notify.clone(),
        tx: tx.clone(),
    };

    let handle = match tray.assume_sni_available(true).spawn().await {
        Ok(h) => Some(h),
        Err(e) => {
            warn!("tray unavailable (D-Bus/SNI): {e:#}");
            None
        }
    };

    let paused_bg = paused.clone();
    let quit_bg = quit.clone();
    tokio::spawn(async move {
        let mut base = BaseState::Disconnected;
        let mut up_active = false;
        let mut down_active = false;
        let mut up_hold_until: Option<Instant> = None;
        let mut down_hold_until: Option<Instant> = None;
        let mut frame_idx: usize = 0;
        let mut last_visual: Option<VisualState> = None;

        loop {
            if quit_bg.load(Ordering::Relaxed) {
                quit_notify.notify_waiters();
                if let Some(h) = &handle {
                    h.shutdown().await;
                }
                break;
            }

            let now = Instant::now();
            if up_hold_until.is_some_and(|t| now >= t) {
                up_hold_until = None;
            }
            if down_hold_until.is_some_and(|t| now >= t) {
                down_hold_until = None;
            }

            let animating_up = up_active || up_hold_until.is_some();
            let animating_down = down_active || down_hold_until.is_some();
            let visual = if paused_bg.load(Ordering::Relaxed) {
                VisualState::Paused
            } else if animating_up {
                VisualState::Uploading(frame_idx % ANIM_FRAMES)
            } else if animating_down {
                VisualState::Downloading(frame_idx % ANIM_FRAMES)
            } else {
                match base {
                    BaseState::Connected => VisualState::Idle,
                    BaseState::Disconnected => VisualState::Disconnected,
                }
            };

            if last_visual != Some(visual) {
                last_visual = Some(visual);
                if let Some(h) = &handle {
                    let _ = h.update(move |t| t.state = visual).await;
                }
            }

            let is_animating = matches!(visual, VisualState::Uploading(_) | VisualState::Downloading(_));
            if is_animating {
                tokio::select! {
                    _ = quit_notify.notified() => {}
                    msg = rx.recv() => {
                        match msg {
                            Some(m) => apply_msg(m, &mut base, &mut up_active, &mut down_active, &mut up_hold_until, &mut down_hold_until),
                            None => break,
                        }
                    }
                    _ = tokio::time::sleep(FRAME_INTERVAL) => {
                        frame_idx = (frame_idx + 1) % ANIM_FRAMES;
                    }
                }
            } else {
                // Truly idle: zero wakeups and zero D-Bus traffic until an event or quit arrives.
                tokio::select! {
                    _ = quit_notify.notified() => {}
                    msg = rx.recv() => {
                        match msg {
                            Some(m) => {
                                frame_idx = 0;
                                apply_msg(m, &mut base, &mut up_active, &mut down_active, &mut up_hold_until, &mut down_hold_until);
                            }
                            None => break,
                        }
                    }
                }
            }
        }
    });

    TrayHandle { tx, paused, quit }
}

fn apply_msg(
    m: TrayMsg,
    base: &mut BaseState,
    up_active: &mut bool,
    down_active: &mut bool,
    up_hold_until: &mut Option<Instant>,
    down_hold_until: &mut Option<Instant>,
) {
    match m {
        TrayMsg::SetBase(b) => *base = b,
        TrayMsg::StartUpload => {
            *up_active = true;
            *up_hold_until = Some(Instant::now() + MIN_ANIM_HOLD);
        }
        TrayMsg::EndUpload => {
            *up_active = false;
        }
        TrayMsg::StartDownload => {
            *down_active = true;
            *down_hold_until = Some(Instant::now() + MIN_ANIM_HOLD);
        }
        TrayMsg::EndDownload => {
            *down_active = false;
        }
        TrayMsg::TogglePause => {}
    }
}

fn spawn_tui_terminal() {
    // After an atomic upgrade /proc/self/exe points to "... (deleted)".
    let exe = std::env::current_exe().ok().filter(|p| p.is_file())
        .or_else(|| std::env::args_os().next().map(std::path::PathBuf::from)
            .filter(|p| p.is_absolute() && p.is_file()))
        .unwrap_or_else(|| "sy".into());
    let mut candidates: Vec<String> = Vec::new();
    if let Ok(t) = std::env::var("TERMINAL") {
        if !t.is_empty() {
            candidates.push(t);
        }
    }
    for t in ["kitty", "alacritty", "foot", "wezterm", "ghostty", "xterm"] {
        candidates.push(t.into());
    }
    for term in candidates {
        let mut cmd = std::process::Command::new(&term);
        if term.contains("wezterm") {
            cmd.arg("start").arg("--").arg(&exe).arg("tui");
        } else {
            cmd.arg("-e").arg(&exe).arg("tui");
        }
        if cmd.spawn().is_ok() {
            return;
        }
    }
    warn!("could not find a terminal emulator to open TUI");
}

/// Render a 24x24 ARGB32 (network byte order) icon for the current visual state.
fn render_icon(state: VisualState) -> ksni::Icon {
    let mut px = vec![0u8; ICON_SIZE * ICON_SIZE * 4];
    let put = |buf: &mut [u8], x: i32, y: i32, argb: [u8; 4]| {
        if x >= 0 && x < ICON_SIZE as i32 && y >= 0 && y < ICON_SIZE as i32 {
            let off = ((y as usize) * ICON_SIZE + (x as usize)) * 4;
            buf[off..off + 4].copy_from_slice(&argb);
        }
    };

    let (border, fill, accent) = match state {
        VisualState::Idle => ([0xFF, 0x38, 0xBD, 0xF8], [0xCC, 0x1E, 0x29, 0x3B], [0xFF, 0xE2, 0xE8, 0xF0]),
        VisualState::Disconnected => ([0xFF, 0x64, 0x74, 0x8B], [0xAA, 0x1E, 0x29, 0x3B], [0xFF, 0xEF, 0x44, 0x44]),
        VisualState::Paused => ([0xFF, 0xF5, 0x9E, 0x0B], [0xCC, 0x1E, 0x29, 0x3B], [0xFF, 0xFB, 0xBF, 0x24]),
        VisualState::Uploading(_) => ([0xFF, 0x22, 0xC5, 0x5E], [0xDD, 0x06, 0x4E, 0x3B], [0xFF, 0x86, 0xEF, 0xAC]),
        VisualState::Downloading(_) => ([0xFF, 0xF9, 0x73, 0x16], [0xDD, 0x43, 0x14, 0x07], [0xFF, 0xFD, 0xBA, 0x74]),
    };

    // Clipboard body: x in [4..19], y in [4..21]
    for y in 4..=21 {
        for x in 4..=19 {
            let on_edge = x == 4 || x == 19 || y == 4 || y == 21;
            let corner = (x == 4 || x == 19) && (y == 4 || y == 21);
            if corner {
                continue;
            }
            put(&mut px, x, y, if on_edge { border } else { fill });
        }
    }
    // Top clip tab: x in [8..15], y in [2..5]
    for y in 2..=5 {
        for x in 8..=15 {
            put(&mut px, x, y, border);
        }
    }

    match state {
        VisualState::Idle => {
            // Three clean text lines inside clipboard
            for &y in &[9, 13, 17] {
                let end = if y == 17 { 13 } else { 16 };
                for x in 7..=end {
                    put(&mut px, x, y, accent);
                }
            }
        }
        VisualState::Disconnected => {
            // Small red X inside
            for d in 0..7 {
                put(&mut px, 9 + d, 10 + d, accent);
                put(&mut px, 15 - d, 10 + d, accent);
            }
        }
        VisualState::Paused => {
            // Two vertical pause bars ||
            for y in 9..=17 {
                for &x in &[9, 10, 13, 14] {
                    put(&mut px, x, y, accent);
                }
            }
        }
        VisualState::Uploading(frame) => {
            // Upward arrow scrolling from bottom to top
            let tip_y = 14 - (frame as i32); // moves 14 -> 9
            draw_up_arrow(&mut px, 11, tip_y, accent);
            draw_up_arrow(&mut px, 12, tip_y, accent);
        }
        VisualState::Downloading(frame) => {
            // Downward arrow scrolling from top to bottom
            let tip_y = 11 + (frame as i32); // moves 11 -> 16
            draw_down_arrow(&mut px, 11, tip_y, accent);
            draw_down_arrow(&mut px, 12, tip_y, accent);
        }
    }

    ksni::Icon { width: ICON_SIZE as i32, height: ICON_SIZE as i32, data: px }
}

fn draw_up_arrow(buf: &mut [u8], cx: i32, tip_y: i32, color: [u8; 4]) {
    let put = |buf: &mut [u8], x: i32, y: i32| {
        if x >= 6 && x <= 17 && y >= 7 && y <= 19 {
            let off = ((y as usize) * ICON_SIZE + (x as usize)) * 4;
            buf[off..off + 4].copy_from_slice(&color);
        }
    };
    // Arrowhead
    for d in 0..=3 {
        put(buf, cx - d, tip_y + d);
        put(buf, cx + d, tip_y + d);
    }
    // Shaft
    for dy in 1..=6 {
        put(buf, cx, tip_y + dy);
    }
}

fn draw_down_arrow(buf: &mut [u8], cx: i32, tip_y: i32, color: [u8; 4]) {
    let put = |buf: &mut [u8], x: i32, y: i32| {
        if x >= 6 && x <= 17 && y >= 7 && y <= 19 {
            let off = ((y as usize) * ICON_SIZE + (x as usize)) * 4;
            buf[off..off + 4].copy_from_slice(&color);
        }
    };
    // Arrowhead
    for d in 0..=3 {
        put(buf, cx - d, tip_y - d);
        put(buf, cx + d, tip_y - d);
    }
    // Shaft
    for dy in 1..=6 {
        put(buf, cx, tip_y - dy);
    }
}

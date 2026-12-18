//! Interactive terminal UI (`sy` / `sy tui`):
//!   - Browse local sync history
//!   - Preview text, files, and images (Kitty / Sixel / iTerm2 / halfblocks)
//!   - Sidebar showing local file path (if any) and item metadata
//!   - Re-copy any history item via Unix socket IPC to `sy daemon`
//!   - Edit history retention limits (count, age, total size, max item size)

use crate::clip::Payload;
use crate::config::Config;
use crate::history::{Direction, History, HistoryItem};
use crate::ipc::{self, IpcCmd};
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction as LayoutDir, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use ratatui_image::picker::Picker;
use ratatui_image::protocol::StatefulProtocol;
use ratatui_image::StatefulImage;
use std::io;
use std::time::Duration;

const MAX_LIST: usize = 500;

enum PreviewCache {
    Empty,
    Text(String),
    Image(StatefulProtocol),
    Error(String),
}

struct SettingsModal {
    field: usize,
    /// [max_items, max_age_hours, max_total_mib, max_item_mib]
    values: [String; 4],
}

impl SettingsModal {
    fn from_config(cfg: &Config) -> Self {
        Self {
            field: 0,
            values: [
                cfg.history_max_items.to_string(),
                (cfg.history_max_age_secs / 3600).to_string(),
                (cfg.history_max_bytes / (1024 * 1024)).to_string(),
                (cfg.max_item_bytes / (1024 * 1024)).to_string(),
            ],
        }
    }

    fn apply_to(&self, cfg: &mut Config) -> Result<()> {
        cfg.history_max_items = self.values[0].trim().parse().unwrap_or(0);
        let hours: u64 = self.values[1].trim().parse().unwrap_or(0);
        cfg.history_max_age_secs = hours.saturating_mul(3600);
        let total_mib: u64 = self.values[2].trim().parse().unwrap_or(0);
        cfg.history_max_bytes = total_mib.saturating_mul(1024 * 1024);
        let item_mib: u64 = self.values[3].trim().parse().unwrap_or(20).max(1);
        cfg.max_item_bytes = item_mib.saturating_mul(1024 * 1024);
        cfg.save()?;
        Ok(())
    }
}

struct App {
    history: History,
    items: Vec<HistoryItem>,
    list_state: ListState,
    picker: Picker,
    cached_id: Option<String>,
    preview: PreviewCache,
    daemon_ok: bool,
    status: String,
    settings: Option<SettingsModal>,
}

impl App {
    fn new(picker: Picker) -> Result<Self> {
        let history = History::open_default()?;
        let mut app = Self {
            history,
            items: Vec::new(),
            list_state: ListState::default(),
            picker,
            cached_id: None,
            preview: PreviewCache::Empty,
            daemon_ok: ipc::daemon_alive(),
            status: String::new(),
            settings: None,
        };
        app.refresh();
        Ok(app)
    }

    fn refresh(&mut self) {
        self.daemon_ok = ipc::daemon_alive();
        let prev_id = self.selected().map(|i| i.id.clone());
        match self.history.list(MAX_LIST) {
            Ok(items) => {
                self.items = items;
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
            Err(e) => self.status = format!("读取历史失败: {e}"),
        }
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
            if let Some(path) = &item.local_path {
                match image::ImageReader::open(path).and_then(|r| r.with_guessed_format()).map_err(anyhow::Error::from).and_then(|r| Ok(r.decode()?)) {
                    Ok(dyn_img) => {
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
            Err(e) => self.status = format!("无法读取配置 (请先 sy join): {e}"),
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
}

pub fn run() -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    // Auto-detect Kitty / Sixel / iTerm2, fall back to Unicode halfblocks.
    let picker = Picker::from_query_stdio().unwrap_or_else(|_| Picker::halfblocks());
    let res = run_loop(&mut terminal, picker);

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    res
}

fn run_loop(terminal: &mut Terminal<CrosstermBackend<io::Stdout>>, picker: Picker) -> Result<()> {
    let mut app = App::new(picker)?;
    loop {
        terminal.draw(|f| draw(f, &mut app))?;
        if !event::poll(Duration::from_millis(250))? {
            continue;
        }
        let Event::Key(key) = event::read()? else { continue };
        if key.kind != KeyEventKind::Press {
            continue;
        }

        if let Some(modal) = app.settings.as_mut() {
            match key.code {
                KeyCode::Esc => app.settings = None,
                KeyCode::Up | KeyCode::BackTab => modal.field = (modal.field + 3) % 4,
                KeyCode::Down | KeyCode::Tab => modal.field = (modal.field + 1) % 4,
                KeyCode::Backspace => {
                    modal.values[modal.field].pop();
                }
                KeyCode::Char(c) if c.is_ascii_digit() => {
                    if modal.values[modal.field].len() < 8 {
                        modal.values[modal.field].push(c);
                    }
                }
                KeyCode::Enter => app.save_settings(),
                _ => {}
            }
            continue;
        }

        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => break,
            KeyCode::Down | KeyCode::Char('j') => app.move_sel(1),
            KeyCode::Up | KeyCode::Char('k') => app.move_sel(-1),
            KeyCode::PageDown => app.move_sel(10),
            KeyCode::PageUp => app.move_sel(-10),
            KeyCode::Home | KeyCode::Char('g') => app.move_sel(-(MAX_LIST as isize)),
            KeyCode::End | KeyCode::Char('G') => app.move_sel(MAX_LIST as isize),
            KeyCode::Enter => app.recopy_selected(),
            KeyCode::Char('d') | KeyCode::Delete => app.delete_selected(),
            KeyCode::Char('s') => app.open_settings(),
            KeyCode::Char('r') => {
                app.refresh();
                app.status = "已刷新".into();
            }
            _ => {}
        }
    }
    Ok(())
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
    let header = Line::from(vec![
        Span::styled(" sy-RE 剪贴板历史 ", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        daemon_span,
        Span::styled(format!(" 共 {} 条 ", app.items.len()), Style::default().fg(Color::DarkGray)),
    ]);
    f.render_widget(Paragraph::new(header), root[0]);

    // Main body: 3 columns (List | Preview | Sidebar) on wide screens, or 2 columns on narrow screens.
    let (list_area, preview_area, sidebar_area) = if root[1].width >= 100 {
        let cols = Layout::default()
            .direction(LayoutDir::Horizontal)
            .constraints([Constraint::Percentage(34), Constraint::Percentage(40), Constraint::Percentage(26)])
            .split(root[1]);
        (cols[0], cols[1], cols[2])
    } else {
        let cols = Layout::default()
            .direction(LayoutDir::Horizontal)
            .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
            .split(root[1]);
        let right = Layout::default()
            .direction(LayoutDir::Vertical)
            .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
            .split(cols[1]);
        (cols[0], right[0], right[1])
    };

    // Left: History list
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
        .block(Block::default().borders(Borders::ALL).title(" 历史列表 "))
        .highlight_style(Style::default().bg(Color::Blue).fg(Color::White).add_modifier(Modifier::BOLD));
    f.render_stateful_widget(list, list_area, &mut app.list_state);

    // Center: Preview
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
        }
        PreviewCache::Error(e) => {
            f.render_widget(Paragraph::new(e.as_str()).style(Style::default().fg(Color::Red)).wrap(Wrap { trim: false }), preview_inner);
        }
    }

    // Right: Sidebar (metadata + local file path)
    let sidebar_block = Block::default().borders(Borders::ALL).title(" 详情 / 存放位置 ");
    let sidebar_lines = if let Some(it) = app.selected() {
        let dir_str = if it.direction == Direction::Up { "↑ 本机上传" } else { "↓ 远端下载" };
        let path_line = match &it.local_path {
            Some(p) => Line::from(Span::styled(p.display().to_string(), Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))),
            None => Line::from(Span::styled("（无独立文件，数据库内联）", Style::default().fg(Color::DarkGray))),
        };
        vec![
            Line::from(Span::styled("存放位置:", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))),
            path_line,
            Line::from(""),
            Line::from(format!("方向: {dir_str}")),
            Line::from(format!("类型: {}", it.kind)),
            Line::from(format!("MIME: {}", it.primary_mime)),
            Line::from(format!("大小: {}", fmt_bytes(it.total_bytes))),
            Line::from(format!("时间: {}", fmt_unix_ms(it.created_ms))),
            Line::from(format!("设备: {}", &it.from_device[..it.from_device.len().min(8)])),
            Line::from(format!("SHA256: {}", &it.sha256[..it.sha256.len().min(16)])),
        ]
    } else {
        vec![Line::from("无选中条目")]
    };
    f.render_widget(Paragraph::new(sidebar_lines).block(sidebar_block).wrap(Wrap { trim: false }), sidebar_area);

    // Footer
    let footer_text = if app.status.is_empty() {
        " ↑↓/jk 移动 | Enter 重新复制 | d 删除 | s 历史设置 | r 刷新 | q 退出 ".to_string()
    } else {
        format!(" {}  |  ↑↓/jk 移动 | Enter 重新复制 | d 删除 | s 设置 | q 退出 ", app.status)
    };
    f.render_widget(Paragraph::new(footer_text).style(Style::default().fg(Color::Gray)), root[2]);

    // Optional settings modal
    if let Some(modal) = &app.settings {
        draw_settings_modal(f, modal);
    }
}

fn draw_settings_modal(f: &mut Frame, modal: &SettingsModal) {
    let area = centered_rect(54, 12, f.area());
    f.render_widget(Clear, area);
    let labels = [
        "历史最多保留条数 (0=不限): ",
        "历史保留时长/小时 (0=不限): ",
        "历史总容量上限/MiB (0=不限): ",
        "单条同步上限/MiB (最小1): ",
    ];
    let mut lines = vec![Line::from("")];
    for i in 0..4 {
        let active = i == modal.field;
        let prefix = if active { " ▶ " } else { "   " };
        let style = if active {
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        let cursor = if active { "_" } else { "" };
        lines.push(Line::from(Span::styled(format!("{prefix}{}{}{cursor}", labels[i], modal.values[i]), style)));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled("   ↑↓/Tab 切换 | 数字输入 | Enter 保存并生效 | Esc 取消", Style::default().fg(Color::DarkGray))));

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

//! Config form widgets, Run dashboard, sudo password modal, and keyboard-only event handling.

use std::time::Instant;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Tabs, Wrap};
use ratatui::Frame;
use zeroize::{Zeroize, Zeroizing};

use crate::config_gen::{FormState, RouteMode};
use crate::fetch_route;
use crate::ifstats::{self, IfStats};
use crate::logbuf::LogRing;
use crate::sudo::{self, PASSWORD_PROMPT};

pub const STATUS_HINT: &str =
    "v2-tui: Tab=切页  ↑↓=移动  Space/Enter=切换/确认  Esc=退出";

pub const RATE_CAPTION: &str = "虚拟网卡 IP 包，不是代理隧道线字节";

pub const RATE_CAPTION_ROUTE: &str =
    "虚拟网卡 IP 包，不是代理隧道线字节。开启路由分流时 TUN 含后来的 DIRECT/REJECT，并非纯代理";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Config,
    Run,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    // [连接]
    Protocol,
    Server,
    Auth,
    Transport,
    UseTls,
    Sni,
    TlsCertHash,
    // [TUN]
    TunName,
    TunIpv4,
    Ipv4Exclude,
    WriteRoute,
    Mtu,
    Sniffing,
    // [路由]
    RouteOff,
    RouteLocal,
    RouteUrl,
    RouteLocalPath,
    RouteUrlValue,
    FetchRoute,
    // [高级]
    AdvancedToggle,
    TransportPath,
    UtlsFingerprint,
    SsMethod,
    TunIpv6,
    Socks5Listen,
    HttpListen,
    GeoipPath,
    DarwinDnsMagnet,
    V2rayPath,
    // Actions
    Save,
    Start,
    UpdateV2,
    Stop,
    Restart,
    ClearLog,
}

impl Focus {
    fn is_text(self) -> bool {
        matches!(
            self,
            Focus::Server
                | Focus::Auth
                | Focus::Sni
                | Focus::TlsCertHash
                | Focus::TunName
                | Focus::TunIpv4
                | Focus::Ipv4Exclude
                | Focus::Mtu
                | Focus::RouteLocalPath
                | Focus::RouteUrlValue
                | Focus::TransportPath
                | Focus::UtlsFingerprint
                | Focus::SsMethod
                | Focus::TunIpv6
                | Focus::Socks5Listen
                | Focus::HttpListen
                | Focus::GeoipPath
                | Focus::V2rayPath
        )
    }
}

fn focus_order(form: &FormState) -> Vec<Focus> {
    let mut v = vec![
        Focus::Protocol,
        Focus::Server,
        Focus::Auth,
        Focus::Transport,
        Focus::UseTls,
        Focus::Sni,
        Focus::TlsCertHash,
        Focus::TunName,
        Focus::TunIpv4,
        Focus::Ipv4Exclude,
        Focus::WriteRoute,
        Focus::Mtu,
        Focus::Sniffing,
        Focus::RouteOff,
        Focus::RouteLocal,
        Focus::RouteUrl,
    ];
    match form.route_mode {
        RouteMode::Off => {}
        RouteMode::Local => v.push(Focus::RouteLocalPath),
        RouteMode::Url => {
            v.push(Focus::RouteUrlValue);
            v.push(Focus::FetchRoute);
        }
    }
    v.push(Focus::AdvancedToggle);
    if form.advanced_expanded {
        v.extend([
            Focus::TransportPath,
            Focus::UtlsFingerprint,
            Focus::SsMethod,
            Focus::TunIpv6,
            Focus::Socks5Listen,
            Focus::HttpListen,
            Focus::GeoipPath,
            Focus::DarwinDnsMagnet,
            Focus::V2rayPath,
        ]);
    }
    v.extend([Focus::Save, Focus::Start, Focus::UpdateV2]);
    v
}

fn run_focus_order() -> [Focus; 3] {
    [Focus::Stop, Focus::Restart, Focus::ClearLog]
}

fn next_focus(form: &FormState, cur: Focus) -> Focus {
    let order = focus_order(form);
    match order.iter().position(|f| *f == cur) {
        Some(i) => order[(i + 1) % order.len()],
        None => order[0],
    }
}

fn prev_focus(form: &FormState, cur: Focus) -> Focus {
    let order = focus_order(form);
    match order.iter().position(|f| *f == cur) {
        Some(0) => *order.last().unwrap(),
        Some(i) => order[i - 1],
        None => order[0],
    }
}

pub enum Action {
    None,
    Quit,
    Save,
    Start,
    UpdateV2,
    FetchRoute,
    Stop,
    Restart,
    PasswordSubmit,
    PasswordCancel,
    PasswordForceQuit,
    ClearLog,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunPhase {
    Stopped,
    Starting,
    Running,
    Stopping,
    Error,
}

impl RunPhase {
    pub fn label(self) -> &'static str {
        match self {
            Self::Stopped => "STOPPED",
            Self::Starting => "STARTING",
            Self::Running => "CONNECTED",
            Self::Stopping => "STARTING",
            Self::Error => "ERROR",
        }
    }
}

pub struct PasswordPrompt {
    buf: Zeroizing<String>,
    pub failures: u8,
}

impl PasswordPrompt {
    pub fn new(failures: u8) -> Self {
        Self {
            buf: Zeroizing::new(String::new()),
            failures,
        }
    }

    pub fn len(&self) -> usize {
        self.buf.chars().count()
    }

    pub fn take_buf(mut self) -> Zeroizing<String> {
        let mut empty = Zeroizing::new(String::new());
        std::mem::swap(&mut self.buf, &mut empty);
        empty
    }
}

impl Drop for PasswordPrompt {
    fn drop(&mut self) {
        Zeroize::zeroize(&mut *self.buf);
    }
}

pub struct App {
    pub tab: Tab,
    pub form: FormState,
    pub focus: Focus,
    pub status: String,
    pub status_error: bool,
    pub status_warn: bool,
    pub cursor: usize,
    scroll: u16,
    pub run_phase: RunPhase,
    pub v2ray_pid: Option<u32>,
    pub password_prompt: Option<PasswordPrompt>,
    pub log: LogRing,
    pub ifstats: IfStats,
    pub started_at: Option<Instant>,
    pub saw_success: bool,
    pub route_cached: bool,
}

impl App {
    pub fn new_default() -> Self {
        let mut app = Self {
            tab: Tab::Config,
            form: FormState::default(),
            focus: Focus::Protocol,
            status: STATUS_HINT.to_string(),
            status_error: false,
            status_warn: false,
            cursor: 0,
            scroll: 0,
            run_phase: RunPhase::Stopped,
            v2ray_pid: None,
            password_prompt: None,
            log: LogRing::new(),
            ifstats: IfStats::new(),
            started_at: None,
            saw_success: false,
            route_cached: false,
        };
        app.sync_cursor();
        app
    }

    pub fn new() -> Self {
        let mut app = Self::new_default();
        if let Ok(home) = crate::config_gen::home_dir() {
            if !home.as_os_str().is_empty() {
                app.route_cached = fetch_route::has_cached_route(&home);
                match crate::config_gen::load_from_home(&home) {
                    Ok(form) => app.form = form,
                    Err(e) => {
                        let msg = format!("failed to load config: {e}");
                        let one = msg.lines().next().unwrap_or(msg.as_str());
                        app.set_status(one, true);
                    }
                }
            }
        }
        app.sync_cursor();
        app
    }

    pub fn begin_password_prompt(&mut self, failures: u8) {
        self.password_prompt = Some(PasswordPrompt::new(failures));
        self.set_status(PASSWORD_PROMPT, false);
    }

    pub fn take_password_prompt(&mut self) -> Option<PasswordPrompt> {
        self.password_prompt.take()
    }

    pub fn set_status(&mut self, text: impl Into<String>, error: bool) {
        self.status = text.into();
        self.status_error = error;
        self.status_warn = false;
    }

    pub fn set_status_warn(&mut self, text: impl Into<String>) {
        self.status = text.into();
        self.status_error = false;
        self.status_warn = true;
    }

    fn focused_text_mut(&mut self) -> Option<&mut String> {
        Some(match self.focus {
            Focus::Server => &mut self.form.server,
            Focus::Auth => &mut self.form.auth,
            Focus::Sni => &mut self.form.tls_sni,
            Focus::TlsCertHash => &mut self.form.tls_cert_hash,
            Focus::TunName => &mut self.form.tun_name,
            Focus::TunIpv4 => &mut self.form.tun_ipv4,
            Focus::Ipv4Exclude => &mut self.form.ipv4_exclude,
            Focus::Mtu => &mut self.form.mtu,
            Focus::RouteLocalPath => &mut self.form.route_local_path,
            Focus::RouteUrlValue => &mut self.form.route_url,
            Focus::TransportPath => &mut self.form.transport_path,
            Focus::UtlsFingerprint => &mut self.form.utls_fingerprint,
            Focus::SsMethod => &mut self.form.ss_method,
            Focus::TunIpv6 => &mut self.form.tun_ipv6,
            Focus::Socks5Listen => &mut self.form.socks5_listen,
            Focus::HttpListen => &mut self.form.http_listen,
            Focus::GeoipPath => &mut self.form.geoip_path,
            Focus::V2rayPath => &mut self.form.v2ray_path,
            _ => return None,
        })
    }

    fn sync_cursor(&mut self) {
        let len = self
            .focused_text_mut()
            .map(|s| s.chars().count())
            .unwrap_or(0);
        self.cursor = len;
    }

    fn insert_char(&mut self, c: char) {
        let cur = self.cursor;
        if let Some(s) = self.focused_text_mut() {
            let byte = s
                .char_indices()
                .nth(cur)
                .map(|(i, _)| i)
                .unwrap_or(s.len());
            s.insert(byte, c);
            self.cursor = cur + 1;
        }
    }

    fn backspace(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let cur = self.cursor;
        if let Some(s) = self.focused_text_mut() {
            if let Some((byte, ch)) = s.char_indices().nth(cur - 1) {
                let end = byte + ch.len_utf8();
                s.replace_range(byte..end, "");
                self.cursor = cur - 1;
            }
        }
    }

    fn delete(&mut self) {
        let cur = self.cursor;
        if let Some(s) = self.focused_text_mut() {
            if let Some((byte, ch)) = s.char_indices().nth(cur) {
                let end = byte + ch.len_utf8();
                s.replace_range(byte..end, "");
            }
        }
    }

    fn cursor_left(&mut self) {
        if self.cursor > 0 {
            self.cursor -= 1;
        }
    }

    fn cursor_right(&mut self) {
        let len = self
            .focused_text_mut()
            .map(|s| s.chars().count())
            .unwrap_or(0);
        if self.cursor < len {
            self.cursor += 1;
        }
    }
}

pub fn handle_key(app: &mut App, key: KeyEvent) -> Action {
    if app.password_prompt.is_some() {
        return handle_password_key(app, key);
    }
    if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c')) {
        return Action::Quit;
    }
    match key.code {
        KeyCode::Esc => return Action::Quit,
        KeyCode::Char('1') if !app.focus.is_text() || app.tab != Tab::Config => {
            app.tab = Tab::Config;
            if matches!(app.focus, Focus::Stop | Focus::Restart | Focus::ClearLog) {
                app.focus = Focus::Protocol;
            }
            return Action::None;
        }
        KeyCode::Char('2') if !app.focus.is_text() || app.tab != Tab::Config => {
            app.tab = Tab::Run;
            if !matches!(app.focus, Focus::Stop | Focus::Restart | Focus::ClearLog) {
                app.focus = Focus::Stop;
            }
            return Action::None;
        }
        KeyCode::Tab => {
            app.tab = match app.tab {
                Tab::Config => {
                    app.focus = Focus::Stop;
                    Tab::Run
                }
                Tab::Run => {
                    if matches!(app.focus, Focus::Stop | Focus::Restart | Focus::ClearLog) {
                        app.focus = Focus::Protocol;
                    }
                    Tab::Config
                }
            };
            app.sync_cursor();
            return Action::None;
        }
        _ => {}
    }

    if app.tab == Tab::Run {
        return handle_run_key(app, key);
    }

    if app.tab != Tab::Config {
        return Action::None;
    }

    match key.code {
        KeyCode::Down => {
            app.focus = next_focus(&app.form, app.focus);
            app.sync_cursor();
        }
        KeyCode::Up | KeyCode::BackTab => {
            app.focus = prev_focus(&app.form, app.focus);
            app.sync_cursor();
        }
        KeyCode::Left if app.focus.is_text() => app.cursor_left(),
        KeyCode::Right if app.focus.is_text() => app.cursor_right(),
        KeyCode::Left if app.focus == Focus::Protocol => {
            app.form.protocol = app.form.protocol.prev();
        }
        KeyCode::Right if app.focus == Focus::Protocol => {
            app.form.protocol = app.form.protocol.next();
        }
        KeyCode::Left if app.focus == Focus::Transport => {
            app.form.transport = app.form.transport.prev();
        }
        KeyCode::Right if app.focus == Focus::Transport => {
            app.form.transport = app.form.transport.next();
        }
        KeyCode::Left
            if matches!(
                app.focus,
                Focus::RouteOff | Focus::RouteLocal | Focus::RouteUrl | Focus::Save | Focus::Start | Focus::UpdateV2
            ) =>
        {
            app.focus = prev_focus(&app.form, app.focus);
            app.sync_cursor();
        }
        KeyCode::Right
            if matches!(
                app.focus,
                Focus::RouteOff | Focus::RouteLocal | Focus::RouteUrl | Focus::Save | Focus::Start | Focus::UpdateV2
            ) =>
        {
            app.focus = next_focus(&app.form, app.focus);
            app.sync_cursor();
        }
        KeyCode::Home if app.focus.is_text() => app.cursor = 0,
        KeyCode::End if app.focus.is_text() => app.sync_cursor(),
        KeyCode::Backspace if app.focus.is_text() => app.backspace(),
        KeyCode::Delete if app.focus.is_text() => app.delete(),
        KeyCode::Char(' ') if !app.focus.is_text() => return activate(app),
        KeyCode::Enter => return activate(app),
        KeyCode::Char(c)
            if app.focus.is_text() && !key.modifiers.contains(KeyModifiers::CONTROL) =>
        {
            app.insert_char(c);
        }
        _ => {}
    }
    Action::None
}

fn activate(app: &mut App) -> Action {
    match app.focus {
        Focus::Protocol => app.form.protocol = app.form.protocol.next(),
        Focus::Transport => app.form.transport = app.form.transport.next(),
        Focus::UseTls => app.form.use_tls = !app.form.use_tls,
        Focus::WriteRoute => app.form.write_route = !app.form.write_route,
        Focus::Sniffing => app.form.sniffing = !app.form.sniffing,
        Focus::DarwinDnsMagnet => app.form.darwin_dns_magnet = !app.form.darwin_dns_magnet,
        Focus::RouteOff => app.form.route_mode = RouteMode::Off,
        Focus::RouteLocal => app.form.route_mode = RouteMode::Local,
        Focus::RouteUrl => app.form.route_mode = RouteMode::Url,
        Focus::AdvancedToggle => {
            app.form.advanced_expanded = !app.form.advanced_expanded;
            if !app.form.advanced_expanded {
                app.focus = Focus::AdvancedToggle;
            }
        }
        Focus::Save => return Action::Save,
        Focus::Start => return Action::Start,
        Focus::UpdateV2 => return Action::UpdateV2,
        Focus::FetchRoute => return Action::FetchRoute,
        Focus::Stop => return Action::Stop,
        Focus::Restart => return Action::Restart,
        Focus::ClearLog => return Action::ClearLog,
        _ => {}
    }
    Action::None
}

fn handle_run_key(app: &mut App, key: KeyEvent) -> Action {
    let order = run_focus_order();
    let i = order.iter().position(|f| *f == app.focus).unwrap_or(0);
    if !order.contains(&app.focus) {
        app.focus = order[0];
    }
    match key.code {
        KeyCode::Left | KeyCode::Up | KeyCode::BackTab => {
            app.focus = order[(i + order.len() - 1) % order.len()];
            Action::None
        }
        KeyCode::Right | KeyCode::Down => {
            app.focus = order[(i + 1) % order.len()];
            Action::None
        }
        KeyCode::Char(' ') | KeyCode::Enter => activate(app),
        _ => Action::None,
    }
}

fn handle_password_key(app: &mut App, key: KeyEvent) -> Action {
    if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c')) {
        let _ = app.take_password_prompt();
        return Action::PasswordForceQuit;
    }
    match key.code {
        KeyCode::Esc => {
            let _ = app.take_password_prompt();
            Action::PasswordCancel
        }
        KeyCode::Enter => Action::PasswordSubmit,
        KeyCode::Backspace => {
            if let Some(p) = app.password_prompt.as_mut() {
                p.buf.pop();
            }
            Action::None
        }
        KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
            if let Some(p) = app.password_prompt.as_mut() {
                p.buf.push(c);
            }
            Action::None
        }
        _ => Action::None,
    }
}

pub fn note_save_ok(app: &mut App, path: &str) {
    app.set_status(format!("saved {path}"), false);
}

pub fn note_save_err(app: &mut App, err: &str) {
    app.set_status(format!("save failed: {err}"), true);
}

pub fn note_downloading(app: &mut App) {
    app.set_status("downloading v2ray…", false);
}

pub fn note_route_downloading(app: &mut App) {
    app.set_status("downloading route…", false);
}

pub fn note_route_fetch_ok(app: &mut App, out: &fetch_route::RouteDownloadOutcome) {
    app.route_cached = true;
    let kb = out.bytes.div_ceil(1024);
    if out.ruleset_warning {
        app.set_status_warn(format!(
            "{}  route → ~/.v2/route.conf ({kb} KiB)",
            fetch_route::RULESET_UNUSABLE
        ));
    } else if let Some(ref gerr) = out.geoip_err {
        let one_line: String = gerr
            .chars()
            .map(|c| if c == '\n' { ' ' } else { c })
            .take(160)
            .collect();
        app.set_status_warn(format!(
            "route → ~/.v2/route.conf ({kb} KiB; geoip.dat 下载失败: {one_line})"
        ));
    } else if out.geoip_downloaded {
        app.set_status(
            format!("route → ~/.v2/route.conf ({kb} KiB) + ~/.v2/geoip.dat"),
            false,
        );
    } else {
        app.set_status(format!("route → ~/.v2/route.conf ({kb} KiB)"), false);
    }
}

pub fn note_route_fetch_err(app: &mut App, err: &str) {
    let one_line: String = err
        .chars()
        .map(|c| if c == '\n' { ' ' } else { c })
        .take(220)
        .collect();
    app.set_status(format!("route download failed: {one_line}"), true);
}

pub fn note_fetch_ok(app: &mut App, tag: &str) {
    let tag = tag.trim();
    let v = if tag.is_empty() {
        String::new()
    } else if tag.starts_with(['v', 'V']) {
        format!(" ({tag})")
    } else {
        format!(" (v{tag})")
    };
    app.set_status(format!("v2ray → ~/.v2/bin/v2ray{v}"), false);
}

pub fn note_fetch_err(app: &mut App, err: &str) {
    let one_line: String = err
        .chars()
        .map(|c| if c == '\n' { ' ' } else { c })
        .take(240)
        .collect();
    app.set_status(one_line, true);
}

pub fn note_starting(app: &mut App) {
    app.run_phase = RunPhase::Starting;
    app.saw_success = false;
    app.ifstats.reset();
    app.set_status("preparing start…", false);
}

pub fn note_need_password(app: &mut App, failures: u8) {
    app.tab = Tab::Config;
    app.begin_password_prompt(failures);
}

pub fn note_password_cancel(app: &mut App) {
    app.run_phase = RunPhase::Stopped;
    app.v2ray_pid = None;
    app.started_at = None;
    app.saw_success = false;
    app.ifstats.reset();
    app.set_status("已取消启动", false);
}

pub fn note_password_fail(app: &mut App, failures: u8, locked: bool) {
    app.tab = Tab::Config;
    if locked {
        app.run_phase = RunPhase::Stopped;
        app.v2ray_pid = None;
        app.started_at = None;
        app.saw_success = false;
        app.ifstats.reset();
        app.set_status("sudo 密码错误三次，未启动 v2ray", true);
    } else {
        app.begin_password_prompt(failures);
        app.set_status(
            format!(
                "sudo 密码错误（{failures}/{}），请重试",
                sudo::MAX_PASSWORD_FAILS
            ),
            true,
        );
    }
}

/// v2ray is still running: do not mark STOPPED (Stop / Restart password path).
pub fn restore_run_if_alive(app: &mut App) {
    if app.v2ray_pid.is_some() {
        app.run_phase = if app.saw_success {
            RunPhase::Running
        } else {
            RunPhase::Starting
        };
    }
}

pub fn note_stop_password_cancel(app: &mut App) {
    app.tab = Tab::Run;
    app.focus = Focus::Stop;
    restore_run_if_alive(app);
    app.set_status("已取消停止", false);
}

pub fn note_stop_password_fail(app: &mut App, failures: u8, locked: bool) {
    restore_run_if_alive(app);
    if locked {
        app.set_status("sudo 密码错误三次，v2ray 仍在运行", true);
    } else {
        app.begin_password_prompt(failures);
        app.set_status(
            format!(
                "sudo 密码错误（{failures}/{}），请重试",
                sudo::MAX_PASSWORD_FAILS
            ),
            true,
        );
    }
}

pub fn note_stop_no_tty(app: &mut App) {
    restore_run_if_alive(app);
    app.set_status(sudo::NO_TTY_MSG, true);
}

pub fn note_quit_need_password(app: &mut App, failures: u8) {
    app.tab = Tab::Run;
    app.focus = Focus::Stop;
    app.begin_password_prompt(failures);
    app.set_status(
        "输入 sudo 密码以停止 v2ray 并退出（Esc 取消，Ctrl+C 留后台直接退出）",
        false,
    );
}

pub fn note_adopted(app: &mut App, pid: u32) {
    app.tab = Tab::Run;
    app.focus = Focus::Stop;
    app.run_phase = RunPhase::Running;
    app.v2ray_pid = Some(pid);
    app.started_at = Some(Instant::now());
    app.saw_success = true;
    app.ifstats.reset();
    app.set_status(format!("已接管后台 v2ray (pid {pid})"), false);
}

pub fn note_quit_v2ray_maybe_running(app: &mut App) {
    app.log.push(sudo::STILL_RUNNING_MSG.to_string());
    app.set_status(sudo::STILL_RUNNING_MSG, true);
}

pub fn note_spawned(app: &mut App, pid: u32, ruleset_warning: bool, geoip_skipped: usize) {
    app.tab = Tab::Run;
    app.focus = Focus::Stop;
    app.run_phase = RunPhase::Starting;
    app.v2ray_pid = Some(pid);
    app.started_at = Some(Instant::now());
    app.saw_success = false;
    app.ifstats.reset();
    let msg = format!("v2ray pid {pid}");
    if ruleset_warning {
        app.set_status_warn(format!("{}  {msg}", fetch_route::RULESET_UNUSABLE));
    } else if geoip_skipped > 0 {
        app.set_status_warn(format!(
            "{msg} (跳过 {geoip_skipped} 条 GEOIP 规则：未配置有效 geoip.dat)"
        ));
    } else {
        app.set_status(msg, false);
    }
}

pub fn note_stopping(app: &mut App) {
    app.run_phase = RunPhase::Stopping;
    app.set_status("stopping (SIGINT)…", false);
}

pub fn note_stopped(app: &mut App) {
    app.run_phase = RunPhase::Stopped;
    app.v2ray_pid = None;
    app.started_at = None;
    app.saw_success = false;
    app.ifstats.reset();
    app.set_status("STOPPED", false);
}

pub fn note_v2ray_exited(app: &mut App) {
    app.run_phase = RunPhase::Error;
    app.v2ray_pid = None;
    app.started_at = None;
    app.ifstats.reset();
    app.set_status("v2ray exited", true);
}

pub fn note_no_tty(app: &mut App) {
    app.run_phase = RunPhase::Stopped;
    app.v2ray_pid = None;
    app.started_at = None;
    app.saw_success = false;
    app.ifstats.reset();
    app.set_status(sudo::NO_TTY_MSG, true);
}

pub fn note_start_err(app: &mut App, err: &str) {
    app.run_phase = RunPhase::Stopped;
    app.v2ray_pid = None;
    app.started_at = None;
    app.saw_success = false;
    app.ifstats.reset();
    let one_line: String = err
        .chars()
        .map(|c| if c == '\n' { ' ' } else { c })
        .take(240)
        .collect();
    app.set_status(format!("start failed: {one_line}"), true);
}

pub fn note_stop_err(app: &mut App, err: &str) {
    let one_line: String = err
        .chars()
        .map(|c| if c == '\n' { ' ' } else { c })
        .take(240)
        .collect();
    app.set_status(format!("stop failed: {one_line}"), true);
}

/// CONNECTED when the child is still alive and a startup/TUN success line has been seen.
pub fn line_means_connected(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    if l.contains("tun up")
        || l.contains("tunnel up")
        || l.contains("tun listening")
        || l.contains("v2-core pure rust) started")
    {
        return true;
    }
    if l.contains("started")
        && !l.contains("not started")
        && !l.contains("restarted")
        && !l.contains("failed")
        && !l.contains("error")
    {
        return true;
    }
    false
}

pub fn append_logs(app: &mut App, lines: impl IntoIterator<Item = String>) {
    for line in lines {
        if line_means_connected(&line) {
            app.saw_success = true;
        }
        app.log.push(line);
    }
    if app.saw_success
        && app.v2ray_pid.is_some()
        && matches!(app.run_phase, RunPhase::Starting | RunPhase::Running)
    {
        app.run_phase = RunPhase::Running;
    }
}

fn rate_caption(form: &FormState) -> &'static str {
    match form.route_mode {
        RouteMode::Off => RATE_CAPTION,
        RouteMode::Local | RouteMode::Url => RATE_CAPTION_ROUTE,
    }
}

fn fmt_uptime(started: Option<Instant>) -> String {
    let Some(t0) = started else {
        return "—".into();
    };
    let s = Instant::now().saturating_duration_since(t0).as_secs();
    format!("{:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
}

fn status_style(phase: RunPhase) -> Style {
    match phase {
        RunPhase::Running => Style::default()
            .fg(Color::Green)
            .add_modifier(Modifier::BOLD),
        RunPhase::Error => Style::default().fg(Color::Red),
        RunPhase::Starting | RunPhase::Stopping => Style::default().fg(Color::Yellow),
        RunPhase::Stopped => Style::default().fg(Color::DarkGray),
    }
}

pub fn draw(frame: &mut Frame, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(1),
            Constraint::Min(8),
            Constraint::Length(3),
        ])
        .split(frame.area());

    let titles = vec!["1 Config", "2 Run"];
    let selected = match app.tab {
        Tab::Config => 0,
        Tab::Run => 1,
    };
    let tabs = Tabs::new(titles)
        .block(Block::default().borders(Borders::ALL).title("v2-tui"))
        .highlight_style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )
        .select(selected);
    frame.render_widget(tabs, chunks[0]);

    let status_style = if app.status_error {
        Style::default().fg(Color::Red)
    } else if app.status_warn {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default().fg(Color::Cyan)
    };
    let status = Paragraph::new(app.status.as_str()).style(status_style);
    frame.render_widget(status, chunks[1]);

    match app.tab {
        Tab::Config => draw_config(frame, app, chunks[2]),
        Tab::Run => draw_run(frame, app, chunks[2]),
    }

    draw_footer(frame, app, chunks[3]);
    if app.password_prompt.is_some() {
        draw_password_overlay(frame, app, frame.area());
    }
}

fn draw_run(frame: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(8), Constraint::Min(4)])
        .split(area);

    let pid = app
        .v2ray_pid
        .map(|p| p.to_string())
        .unwrap_or_else(|| "—".into());
    let snap = app.ifstats.snapshot();
    let out_spark = ifstats::sparkline(&app.ifstats.out_history());
    let in_spark = ifstats::sparkline(&app.ifstats.in_history());
    let out_rate = ifstats::format_rate(snap.out_bps);
    let in_rate = ifstats::format_rate(snap.in_bps);
    let out_tot = ifstats::format_total(snap.cum_out);
    let in_tot = ifstats::format_total(snap.cum_in);

    let header = vec![
        Line::from(vec![
            Span::raw("status: "),
            Span::styled(app.run_phase.label(), status_style(app.run_phase)),
            Span::raw(format!(
                "   proto: {}/{}   server: {}   tun: {}",
                app.form.protocol.as_str(),
                app.form.transport.as_str(),
                app.form.server.trim(),
                app.form.tun_name.trim()
            )),
        ]),
        Line::from(format!(
            "pid: {pid}   uptime: {}",
            fmt_uptime(app.started_at)
        )),
        Line::from(format!("TUN 出  {out_rate}  累计 {out_tot}  {out_spark}")),
        Line::from(format!("TUN 入  {in_rate}  累计 {in_tot}  {in_spark}")),
        Line::from(Span::styled(
            rate_caption(&app.form),
            Style::default().fg(Color::DarkGray),
        )),
    ];
    frame.render_widget(
        Paragraph::new(header)
            .block(Block::default().borders(Borders::ALL).title("Run"))
            .wrap(Wrap { trim: false }),
        chunks[0],
    );

    let log_h = chunks[1].height.saturating_sub(2) as usize;
    let log_lines: Vec<Line> = app
        .log
        .last_n(log_h.max(1))
        .map(|s| Line::from(s.to_string()))
        .collect();
    let log = if log_lines.is_empty() {
        Paragraph::new(Span::styled(
            "(no log yet)",
            Style::default().fg(Color::DarkGray),
        ))
    } else {
        Paragraph::new(log_lines)
    };
    frame.render_widget(
        log.block(Block::default().borders(Borders::ALL).title("log")),
        chunks[1],
    );
}

fn draw_footer(frame: &mut Frame, app: &App, area: Rect) {
    let btn = |id: Focus, label: &str| -> Span<'static> {
        let focused = match app.tab {
            Tab::Config => {
                matches!(id, Focus::Save | Focus::Start | Focus::UpdateV2) && app.focus == id
            }
            Tab::Run => {
                matches!(id, Focus::Stop | Focus::Restart | Focus::ClearLog) && app.focus == id
            }
        };
        let style = if focused {
            Style::default()
                .fg(Color::Black)
                .bg(Color::Yellow)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::White)
        };
        Span::styled(format!(" {label} "), style)
    };
    let line = match app.tab {
        Tab::Config => Line::from(vec![
            btn(Focus::Save, "Save"),
            Span::raw("  "),
            btn(Focus::Start, "Start"),
            Span::raw("  "),
            btn(Focus::UpdateV2, "Update v2ray"),
            Span::raw("    Enter=确认  Space=切换  ↑↓=移动"),
        ]),
        Tab::Run => Line::from(vec![
            btn(Focus::Stop, "Stop"),
            Span::raw("  "),
            btn(Focus::Restart, "Restart"),
            Span::raw("  "),
            btn(Focus::ClearLog, "Clear log"),
            Span::raw("    Enter=确认  Stop=SIGINT then SIGTERM"),
        ]),
    };
    let p = Paragraph::new(line).block(Block::default().borders(Borders::ALL).title("actions"));
    frame.render_widget(p, area);
}

fn draw_password_overlay(frame: &mut Frame, app: &App, area: Rect) {
    let Some(prompt) = app.password_prompt.as_ref() else {
        return;
    };
    let w = 52.min(area.width.saturating_sub(2)).max(24);
    let h = 7.min(area.height.saturating_sub(2)).max(5);
    let x = area.x + area.width.saturating_sub(w) / 2;
    let y = area.y + area.height.saturating_sub(h) / 2;
    let rect = Rect::new(x, y, w, h);
    let mask = "•".repeat(prompt.len());
    let attempt = prompt.failures + 1;
    let lines = vec![
        Line::from(PASSWORD_PROMPT),
        Line::from(format!("Password: {mask}│")),
        Line::from(format!(
            "Enter=OK  Esc=取消  ({attempt}/{})",
            sudo::MAX_PASSWORD_FAILS
        )),
    ];
    let p = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .title("sudo")
            .style(Style::default().fg(Color::Yellow)),
    );
    frame.render_widget(Clear, rect);
    frame.render_widget(p, rect);
}

fn draw_config(frame: &mut Frame, app: &App, area: Rect) {
    let (lines, focused_idx) = form_lines_with_focus(app);
    let height = area.height.saturating_sub(2);
    let mut scroll = app.scroll;
    if let Some(idx) = focused_idx {
        let idx = idx as u16;
        if idx < scroll {
            scroll = idx;
        } else if idx >= scroll + height && height > 0 {
            scroll = idx.saturating_sub(height - 1);
        }
    }
    let p = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title("Config"))
        .scroll((scroll, 0))
        .wrap(Wrap { trim: false });
    frame.render_widget(Clear, area);
    frame.render_widget(p, area);
}

fn form_lines_with_focus(app: &App) -> (Vec<Line<'static>>, Option<usize>) {
    let f = &app.form;
    let mut lines: Vec<Line<'static>> = Vec::new();
    let mut focus_line: Option<usize> = None;

    let mut push_focus = |ids: &[Focus], line: Line<'static>| {
        if ids.contains(&app.focus) {
            focus_line = Some(lines.len());
        }
        lines.push(line);
    };

    push_focus(&[], section("连接"));
    push_focus(
        &[Focus::Protocol],
        cycle_row(
            app,
            Focus::Protocol,
            "protocol",
            f.protocol.as_str(),
            "Space/Enter/←→ 切换 (vless/vmess/trojan/shadowsocks)",
        ),
    );
    push_focus(
        &[Focus::Server],
        text_row(app, Focus::Server, "server", &f.server),
    );
    let auth_label = if f.protocol.uses_uuid() {
        "auth (uuid)"
    } else {
        "auth (pass)"
    };
    push_focus(
        &[Focus::Auth],
        text_row(app, Focus::Auth, auth_label, &f.auth),
    );
    push_focus(
        &[Focus::Transport],
        cycle_row(
            app,
            Focus::Transport,
            "transport",
            f.transport.as_str(),
            "Space/Enter/←→ 切换 (tcp/ws/grpc/httpupgrade/h2/quic)",
        ),
    );
    push_focus(
        &[Focus::UseTls],
        check_row(app, Focus::UseTls, "TLS", f.use_tls, "off → security: none"),
    );
    push_focus(
        &[Focus::Sni],
        text_row(app, Focus::Sni, "tls.sni", &f.tls_sni),
    );
    push_focus(
        &[Focus::TlsCertHash],
        text_row_hint(
            app,
            Focus::TlsCertHash,
            "cert sha256",
            &f.tls_cert_hash,
            "可选：自签证书链 SHA-256 (hex/base64)",
        ),
    );

    push_focus(&[], section("TUN"));
    push_focus(
        &[Focus::TunName],
        text_row(app, Focus::TunName, "name", &f.tun_name),
    );
    push_focus(
        &[Focus::TunIpv4],
        text_row(app, Focus::TunIpv4, "address.ipv4", &f.tun_ipv4),
    );
    push_focus(
        &[Focus::Ipv4Exclude],
        text_row(app, Focus::Ipv4Exclude, "ipv4Exclude", &f.ipv4_exclude),
    );
    push_focus(
        &[Focus::WriteRoute],
        check_row(
            app,
            Focus::WriteRoute,
            "write route:",
            f.write_route,
            "off → device only",
        ),
    );
    push_focus(&[Focus::Mtu], text_row(app, Focus::Mtu, "mtu", &f.mtu));
    push_focus(
        &[Focus::Sniffing],
        check_row(
            app,
            Focus::Sniffing,
            "sniffing",
            f.sniffing,
            "http / tls / quic",
        ),
    );

    push_focus(&[], section("路由"));
    push_focus(
        &[Focus::RouteOff, Focus::RouteLocal, Focus::RouteUrl],
        radio_row(app, f.route_mode),
    );
    match f.route_mode {
        RouteMode::Off => push_focus(&[], dim("  off: 全量代理，不编译路由规则")),
        RouteMode::Local => {
            push_focus(
                &[Focus::RouteLocalPath],
                text_row(app, Focus::RouteLocalPath, "local .conf", &f.route_local_path),
            );
            push_focus(
                &[],
                dim("  Start 编译 Shadowrocket .conf 写入 ~/.v2/client.v5.json"),
            );
        }
        RouteMode::Url => {
            push_focus(
                &[Focus::RouteUrlValue],
                text_row(app, Focus::RouteUrlValue, "HTTPS URL", &f.route_url),
            );
            let cache_hint = if app.route_cached {
                "本地已有 ~/.v2/route.conf（Start 直接使用不触发下载；按 Enter 可重新下载）"
            } else {
                "下载至 ~/.v2/route.conf（可开启其他代理点击下载；本地已有时 Start 不触发下载）"
            };
            push_focus(
                &[Focus::FetchRoute],
                button_row_hint(app, Focus::FetchRoute, "下载路由", cache_hint),
            );
        }
    }

    push_focus(&[], section("高级"));
    let adv_label = if f.advanced_expanded {
        "折叠高级"
    } else {
        "展开高级"
    };
    push_focus(
        &[Focus::AdvancedToggle],
        button_row(app, Focus::AdvancedToggle, adv_label),
    );
    if f.advanced_expanded {
        push_focus(
            &[Focus::TransportPath],
            text_row_hint(
                app,
                Focus::TransportPath,
                "transport path",
                &f.transport_path,
                "ws/httpupgrade/h2 path 或 grpc service_name",
            ),
        );
        push_focus(
            &[Focus::UtlsFingerprint],
            text_row_hint(
                app,
                Focus::UtlsFingerprint,
                "uTLS imitate",
                &f.utls_fingerprint,
                "chrome_auto / firefox_auto / safari_auto / randomized",
            ),
        );
        push_focus(
            &[Focus::SsMethod],
            text_row_hint(
                app,
                Focus::SsMethod,
                "ss method",
                &f.ss_method,
                "AES_256_GCM / AES_128_GCM / CHACHA20_POLY1305",
            ),
        );
        push_focus(
            &[Focus::TunIpv6],
            text_row(app, Focus::TunIpv6, "address.ipv6", &f.tun_ipv6),
        );
        push_focus(
            &[Focus::Socks5Listen],
            text_row(app, Focus::Socks5Listen, "socks5.listen", &f.socks5_listen),
        );
        push_focus(
            &[Focus::HttpListen],
            text_row(app, Focus::HttpListen, "http.listen", &f.http_listen),
        );
        push_focus(
            &[Focus::GeoipPath],
            text_row_hint(
                app,
                Focus::GeoipPath,
                "geoip.dat",
                &f.geoip_path,
                "可选：本地 geoip.dat 路径（缺省时跳过 GEOIP 规则）",
            ),
        );
        push_focus(
            &[Focus::DarwinDnsMagnet],
            check_row(
                app,
                Focus::DarwinDnsMagnet,
                "darwin DNS magnet",
                f.darwin_dns_magnet,
                "macOS: V2RAY_TUN_DARWIN_DNS_MAGNET=1",
            ),
        );
        push_focus(
            &[Focus::V2rayPath],
            text_row_hint(
                app,
                Focus::V2rayPath,
                "v2ray path",
                &f.v2ray_path,
                "自定义路径；Update v2ray 始终写入 ~/.v2/bin/v2ray",
            ),
        );
    }

    (lines, focus_line)
}

fn section(title: &str) -> Line<'static> {
    Line::from(Span::styled(
        format!("[{title}]"),
        Style::default()
            .fg(Color::Green)
            .add_modifier(Modifier::BOLD),
    ))
}

fn dim(s: &str) -> Line<'static> {
    Line::from(Span::styled(
        s.to_string(),
        Style::default().fg(Color::DarkGray),
    ))
}

fn mark(app: &App, id: Focus) -> &'static str {
    if app.focus == id {
        ">"
    } else {
        " "
    }
}

fn field_style(app: &App, id: Focus) -> Style {
    if app.focus == id {
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default()
    }
}

fn text_row(app: &App, id: Focus, label: &str, value: &str) -> Line<'static> {
    text_row_hint(app, id, label, value, "")
}

fn text_row_hint(
    app: &App,
    id: Focus,
    label: &str,
    value: &str,
    hint: &str,
) -> Line<'static> {
    let mut shown = value.to_string();
    if app.focus == id {
        let mut chars: Vec<char> = shown.chars().collect();
        let i = app.cursor.min(chars.len());
        chars.insert(i, '│');
        shown = chars.into_iter().collect();
    }
    let mut spans = vec![
        Span::styled(format!("{} {label}: ", mark(app, id)), field_style(app, id)),
        Span::styled(shown, field_style(app, id)),
    ];
    if value.trim().is_empty() && !hint.is_empty() {
        spans.push(Span::styled(
            format!("  ({hint})"),
            Style::default().fg(Color::DarkGray),
        ));
    }
    Line::from(spans)
}

fn cycle_row(
    app: &App,
    id: Focus,
    label: &str,
    value: &str,
    hint: &str,
) -> Line<'static> {
    let mut spans = vec![Span::styled(
        format!("{} {label}: < {value} >", mark(app, id)),
        field_style(app, id),
    )];
    if !hint.is_empty() {
        spans.push(Span::styled(
            format!("  {hint}"),
            Style::default().fg(Color::DarkGray),
        ));
    }
    Line::from(spans)
}

fn check_row(app: &App, id: Focus, label: &str, on: bool, hint: &str) -> Line<'static> {
    let boxc = if on { "[x]" } else { "[ ]" };
    let mut spans = vec![Span::styled(
        format!("{} {boxc} {label}", mark(app, id)),
        field_style(app, id),
    )];
    if !hint.is_empty() {
        spans.push(Span::styled(
            format!("  {hint}"),
            Style::default().fg(Color::DarkGray),
        ));
    }
    Line::from(spans)
}

fn button_row(app: &App, id: Focus, label: &str) -> Line<'static> {
    button_row_hint(app, id, label, "")
}

fn button_row_hint(app: &App, id: Focus, label: &str, hint: &str) -> Line<'static> {
    let mut spans = vec![Span::styled(
        format!("{} [{label}]", mark(app, id)),
        field_style(app, id),
    )];
    if !hint.is_empty() {
        spans.push(Span::styled(
            format!("  {hint}"),
            Style::default().fg(Color::DarkGray),
        ));
    }
    Line::from(spans)
}

fn radio_row(app: &App, mode: RouteMode) -> Line<'static> {
    let item = |id: Focus, this: RouteMode, label: &str| -> Span<'static> {
        let mark_c = if app.focus == id { ">" } else { " " };
        let radio = if mode == this { "(•)" } else { "( )" };
        Span::styled(format!("{mark_c}{radio} {label}  "), field_style(app, id))
    };
    Line::from(vec![
        item(Focus::RouteOff, RouteMode::Off, "off"),
        item(Focus::RouteLocal, RouteMode::Local, "local"),
        item(Focus::RouteUrl, RouteMode::Url, "url"),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_gen::{Protocol, Transport};

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn space_and_enter_cycle_protocol_and_transport() {
        let mut app = App::new_default();
        app.focus = Focus::Protocol;
        assert_eq!(app.form.protocol, Protocol::Vless);
        handle_key(&mut app, key(KeyCode::Char(' ')));
        assert_eq!(app.form.protocol, Protocol::Vmess);
        handle_key(&mut app, key(KeyCode::Enter));
        assert_eq!(app.form.protocol, Protocol::Trojan);
        handle_key(&mut app, key(KeyCode::Right));
        assert_eq!(app.form.protocol, Protocol::Shadowsocks);
        handle_key(&mut app, key(KeyCode::Left));
        assert_eq!(app.form.protocol, Protocol::Trojan);

        app.focus = Focus::Transport;
        assert_eq!(app.form.transport, Transport::Tcp);
        handle_key(&mut app, key(KeyCode::Char(' ')));
        assert_eq!(app.form.transport, Transport::Ws);
        handle_key(&mut app, key(KeyCode::Enter));
        assert_eq!(app.form.transport, Transport::Grpc);
    }

    #[test]
    fn connected_line_detector_matches_v2_core_lines() {
        assert!(line_means_connected("V2Ray 5.57.2 (v2-core Pure Rust) started"));
        assert!(line_means_connected("INFO tun up name=v2tun0"));
        assert!(line_means_connected("tun up (udp_bridge)"));
        assert!(line_means_connected("service started"));
        assert!(!line_means_connected("loading config"));
        assert!(!line_means_connected("failed: not started"));
        assert!(!line_means_connected("Logger restarted."));
    }

    #[test]
    fn spawned_transitions_starting_to_connected_and_renders_run_tab() {
        let mut app = App::new_default();
        note_spawned(&mut app, 42, false, 0);
        assert_eq!(app.run_phase.label(), "STARTING");
        append_logs(&mut app, ["V2Ray 5.57.2 (v2-core Pure Rust) started".into()]);
        assert_eq!(app.run_phase.label(), "CONNECTED");

        let backend = ratatui::backend::TestBackend::new(100, 24);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(f, &app)).unwrap();
        let buf = terminal.backend().buffer();
        let mut text = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                text.push_str(buf[(x, y)].symbol());
            }
        }
        assert!(text.contains("v2-tui"), "{text}");
        assert!(text.contains("CONNECTED"), "{text}");
        assert!(text.contains("TUN 出"), "{text}");
        assert!(text.contains("—"), "{text}");
    }

    #[test]
    fn password_modal_esc_cancels_enter_submits_ctrl_c_force_quits() {
        let mut app = App::new_default();
        app.begin_password_prompt(0);
        assert!(matches!(
            handle_key(&mut app, key(KeyCode::Esc)),
            Action::PasswordCancel
        ));
        assert!(app.password_prompt.is_none());

        app.begin_password_prompt(1);
        assert!(matches!(
            handle_key(&mut app, key(KeyCode::Enter)),
            Action::PasswordSubmit
        ));

        let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert!(matches!(
            handle_key(&mut app, ctrl_c),
            Action::PasswordForceQuit
        ));
    }

    #[test]
    fn route_url_mode_exposes_fetch_route_button_and_triggers_action() {
        let mut app = App::new_default();
        assert!(!focus_order(&app.form).contains(&Focus::FetchRoute));

        app.focus = Focus::RouteUrl;
        assert!(matches!(handle_key(&mut app, key(KeyCode::Enter)), Action::None));
        assert_eq!(app.form.route_mode, RouteMode::Url);
        assert!(focus_order(&app.form).contains(&Focus::FetchRoute));

        // Down from RouteUrl -> RouteUrlValue -> FetchRoute
        handle_key(&mut app, key(KeyCode::Down));
        assert_eq!(app.focus, Focus::RouteUrlValue);
        handle_key(&mut app, key(KeyCode::Down));
        assert_eq!(app.focus, Focus::FetchRoute);

        assert!(matches!(
            handle_key(&mut app, key(KeyCode::Enter)),
            Action::FetchRoute
        ));
        assert!(matches!(
            handle_key(&mut app, key(KeyCode::Char(' '))),
            Action::FetchRoute
        ));

        let backend = ratatui::backend::TestBackend::new(110, 32);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(f, &app)).unwrap();
        let buf = terminal.backend().buffer();
        let mut text = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                text.push_str(buf[(x, y)].symbol());
            }
        }
        let compact: String = text.chars().filter(|c| *c != ' ').collect();
        assert!(compact.contains("[下载路由]"), "{text}");

        note_route_fetch_ok(
            &mut app,
            &fetch_route::RouteDownloadOutcome {
                path: std::path::PathBuf::from("/tmp/.v2/route.conf"),
                bytes: 2048,
                ruleset_warning: false,
                geoip_downloaded: false,
                geoip_err: None,
            },
        );
        assert!(app.route_cached);
        assert!(app.status.contains("~/.v2/route.conf"), "{}", app.status);
    }
}

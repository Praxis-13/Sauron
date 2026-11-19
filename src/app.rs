mod view;

use crate::theme::Colors;
use beaucold::{
    audit::AuditLogger,
    cli::Tab,
    config::{AppPaths, Config, SecurityPreset, ThemeMode},
    net_watch::{Peer, Watch},
    procs::{Scan, Sharer},
    vault::{self, Mode, VaultOutcome},
};
use iced::{executor, theme, Application, Command, Element, Point, Size, Subscription, Theme};
use std::{
    collections::{BTreeSet, VecDeque},
    path::PathBuf,
    time::{Duration, Instant},
};
pub(crate) use view::Detector;
use zeroize::{Zeroize, Zeroizing};

type El<'a> = Element<'a, Msg>;
#[derive(Clone, Copy, Debug)]
pub enum Switch {
    Monitoring,
    Sessions,
    Vnc,
    Ssh,
    Rdp,
    Tools,
    Processes,
    Alerts,
    Motion,
}
#[derive(Clone)]
pub enum Msg {
    Tab(Tab),
    Tick,
    Sessions(u64, Result<BTreeSet<String>, ()>),
    Processes(u64, Result<Scan, ()>),
    VncLog(String),
    Frame,
    Focus(bool),
    Toggle(Switch, bool),
    Preset(SecurityPreset),
    Save,
    Simulate,
    Clear,
    Close,
    Open(Mode),
    Pass(String),
    Again(String),
    Confirm,
    Done(Result<VaultOutcome, String>),
    Path(String),
    Add,
    Remove(usize),
    ReviewBackup(PathBuf),
    BackupOpened(Result<(), String>),
    EncryptionRemoved(PathBuf, Result<String, String>),
    Background,
    WindowFocus(bool),
    NotificationFailed(bool),
    RulePort(String),
    RuleLabel(String),
    SaveRule,
    CheckUpdates,
    UpdatesChecked(Result<Option<beaucold::updates::Release>, String>),
    DownloadUpdate,
    UpdateDownloaded(Result<(), String>),
    InstallGocryptfs,
    FaceSettings,
    FaceUnlock,
    FaceForget,
    FaceEnroll,
    ForgetFacePrompt,
    FaceProfileChanged(Result<(), String>),
    FaceConfigured(Result<String, String>),
    ChangePassword,
    CurrentPassword(String),
    PasswordChanged(Result<(), String>),
    GocryptfsInstalled(Result<String, String>),
    DropRule(u16),
    Quit,
    /// Press on the title bar: drag the window, or maximize on double-click.
    TitlePress,
    Minimize,
    ToggleMaximize,
    TrafficHover(bool),
    StartResize,
    ResizeTo(Point),
    EndResize,
    Resized(Size),
    SetTheme(ThemeMode),
    /// Mark current alerts as seen.
    Ack,
    /// Close an alert and show the activity feed.
    ShowActivity,
    /// Open the unlock sheet and start the face check straight away.
    QuickFace,
}
impl std::fmt::Debug for Msg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "BeauCold({:?})", std::mem::discriminant(self))
    }
}
enum Modal {
    FaceSettings,
    ForgetFace,
    RemoveEncryption(PathBuf),
    ChangePassword,
    Threat(Peer, String),
    Session(String),
    Program(String),
    Pass(Mode),
}
pub struct App {
    p: AppPaths,
    c: Config,
    tab: Tab,
    watch: Watch,
    sessions: BTreeSet<String>,
    session_generation: u64,
    sessions_unavailable: bool,
    sharers: BTreeSet<Sharer>,
    process_generation: u64,
    processes_unavailable: bool,
    processes_hidden: bool,
    vnc_log: String,
    system_theme: ThemeMode,
    focused: bool,
    rule_port: String,
    rule_label: String,
    feed: VecDeque<FeedItem>,
    pending: VecDeque<Modal>,
    modal: Option<Modal>,
    opened: Instant,
    pass: Zeroizing<String>,
    again: Zeroizing<String>,
    installing_helper: bool,
    helper_status: String,
    update_status: String,
    update_busy: bool,
    update_release: Option<beaucold::updates::Release>,
    helper_ready: bool,
    setup_pending: bool,
    face_enrolled: bool,
    current_password: Zeroizing<String>,
    busy: bool,
    dir: String,
    dir_error: String,
    notice: String,
    error: String,
    count: Result<usize, String>,
    audit: AuditLogger,
    /// Epoch for all looping animations.
    clock: Instant,
    /// Alerts not yet seen; the status orb stays red while this is above zero.
    unseen: usize,
    last_alert: Option<String>,
    /// Detector tile to flash, and when its alert arrived.
    flash: Option<(Detector, Instant)>,
    last_check: Option<Instant>,
    /// Enrolled folders that are unlocked, refreshed every couple of seconds.
    open_dirs: BTreeSet<PathBuf>,
    ticks: u32,
    tab_changed: Instant,
    last_title_press: Option<Instant>,
    traffic_hover: bool,
    resizing: bool,
    window_size: Size,
}

/// One line of the activity feed.
pub(crate) struct FeedItem {
    time: String,
    text: String,
    alert: bool,
    born: Instant,
}
fn system_theme() -> ThemeMode {
    let setting = |key: &str| {
        std::process::Command::new(beaucold::tools::path("gsettings"))
            .args(["get", "org.gnome.desktop.interface", key])
            .output()
            .ok()
            .filter(|out| out.status.success())
            .map(|out| {
                String::from_utf8_lossy(&out.stdout)
                    .trim()
                    .trim_matches('\'')
                    .to_lowercase()
            })
            .unwrap_or_default()
    };
    let dark = match setting("color-scheme").as_str() {
        "prefer-dark" => true,
        "prefer-light" => false,
        _ => std::env::var("GTK_THEME")
            .unwrap_or_else(|_| setting("gtk-theme"))
            .to_lowercase()
            .contains("dark"),
    };
    if dark {
        ThemeMode::Dark
    } else {
        ThemeMode::Light
    }
}

fn notify(notifications: Vec<String>) -> Command<Msg> {
    if notifications.is_empty() {
        return Command::none();
    }
    let body = notifications.join("\n");
    Command::perform(
        tokio::task::spawn_blocking(move || {
            std::process::Command::new(beaucold::tools::path("notify-send"))
                .args(["--", "BeauCold", &body])
                .status()
                .map(|status| !status.success())
                .unwrap_or(true)
        }),
        |result| Msg::NotificationFailed(result.unwrap_or(true)),
    )
}

impl App {
    fn appearance(&self) -> ThemeMode {
        if self.c.theme == ThemeMode::System {
            self.system_theme
        } else {
            self.c.theme
        }
    }
    fn log(&mut self, event: &str, detail: &str) {
        if let Err(e) = self.audit.log_event(event, detail) {
            self.notice = format!("Audit log: {e}");
        }
    }
    fn entry(&mut self, msg: String) {
        self.push_feed(msg, false);
    }
    fn push_feed(&mut self, text: String, alert: bool) {
        self.feed.push_front(FeedItem {
            time: chrono::Local::now().format("%H:%M:%S").to_string(),
            text,
            alert,
            born: Instant::now(),
        });
        self.feed.truncate(500);
    }
    /// Record a sign of being watched: feed, status orb and the detector tile.
    fn alert(&mut self, detail: String, detector: Detector) {
        self.push_feed(detail.clone(), true);
        self.unseen += 1;
        self.last_alert = Some(detail);
        self.flash = Some((detector, Instant::now()));
    }
    fn refresh_vault(&mut self) {
        self.count = vault::count(&self.p);
        self.open_dirs = vault::unlocked_dirs(&self.p).unwrap_or_default();
    }
    fn is_alert(m: Option<&Modal>) -> bool {
        matches!(
            m,
            Some(Modal::Threat(..) | Modal::Session(_) | Modal::Program(_))
        )
    }
    /// Whether anything on screen is moving. Animations only run while the
    /// window has focus, so a backgrounded BeauCold costs no redraws.
    fn animating(&self) -> bool {
        if !self.focused {
            return false;
        }
        let quick = self.tab_changed.elapsed() < Duration::from_millis(250)
            || (self.modal.is_some() && self.opened.elapsed() < Duration::from_millis(300))
            || self
                .feed
                .front()
                .is_some_and(|f| f.born.elapsed() < Duration::from_millis(400));
        if self.c.reduce_motion {
            return false;
        }
        quick
            || self.busy
            || self
                .flash
                .is_some_and(|(_, t)| t.elapsed() < Duration::from_secs(3))
            || (self.tab == Tab::Monitor && self.active())
    }
    fn open(&mut self, m: Modal) {
        if matches!(m, Modal::FaceSettings) {
            self.face_enrolled = vault::face::enrolled(&self.p);
        }
        self.current_password.zeroize();
        self.pass.zeroize();
        self.again.zeroize();
        self.error.clear();
        self.opened = Instant::now();
        self.modal = Some(m);
    }
    fn next(&mut self) {
        self.current_password.zeroize();
        self.pass.zeroize();
        self.again.zeroize();
        self.modal = None;
        self.error.clear();
        if std::mem::take(&mut self.setup_pending) {
            self.directory_setup();
            if self.modal.is_some() {
                return;
            }
        }
        if self.c.auto_alert_modal {
            if let Some(warning) = self.pending.pop_front() {
                self.open(warning);
            }
        }
    }
    fn directory_setup(&mut self) {
        self.tab = Tab::Vault;
        if self.count != Ok(0) {
            self.open(Modal::Pass(Mode::Decrypt));
        } else if self.c.encrypt_dirs.is_empty()
            || self
                .c
                .encrypt_dirs
                .iter()
                .any(|d| !vault::managed(&self.p, d))
        {
            self.open(Modal::Pass(Mode::Encrypt));
        } else {
            self.notice = "Your encrypted directories are already set up.".into();
        }
    }
    fn save(&mut self) {
        self.notice = match self.c.save_atomic(&self.p) {
            Ok(()) => "Settings saved".into(),
            Err(e) => e.to_string(),
        };
    }
    fn active(&self) -> bool {
        self.c.monitoring && (self.c.watch_sessions || self.c.watch_processes || self.tcp_enabled())
    }
    fn tcp_enabled(&self) -> bool {
        self.c.watch_vnc
            || self.c.watch_ssh
            || self.c.watch_rdp
            || self.c.watch_tools
            || !self.c.custom_ports.is_empty()
    }
    fn limited_coverage(&self) -> bool {
        (self.tcp_enabled() && self.watch.unavailable.contains(&true))
            || self.sessions_unavailable
            || (self.c.watch_processes && (self.processes_unavailable || self.processes_hidden))
    }
    fn needs_passphrase(&self, mode: Mode) -> bool {
        mode.decrypting()
            || (mode == Mode::Encrypt
                && self
                    .c
                    .encrypt_dirs
                    .iter()
                    .any(|dir| !vault::managed(&self.p, dir)))
    }
}
impl Application for App {
    type Executor = executor::Default;
    type Message = Msg;
    type Theme = Theme;
    type Flags = (AppPaths, Config, Tab);
    fn new((p, mut c, tab): Self::Flags) -> (Self, Command<Msg>) {
        for path in vault::removal_paths(&p).unwrap_or_default() {
            if !c.encrypt_dirs.contains(&path) {
                c.encrypt_dirs.push(path);
            }
        }
        let count = vault::count(&p);
        let modal = if count != Ok(0) {
            Some(Modal::Pass(Mode::Startup))
        } else {
            None
        };
        let audit = AuditLogger::new(p.audit_log.clone());
        let open_dirs = vault::unlocked_dirs(&p).unwrap_or_default();
        let face_enrolled = vault::face::enrolled(&p);
        let vnc_log = c.vnc_log.display().to_string();
        let helper = vault::gocryptfs_path(&p);
        let helper_ready = helper.is_ok();
        let helper_status = helper
            .map(|path| format!("Using {}", path.display()))
            .unwrap_or_else(|e| e);
        let mut app = Self {
            update_status: String::new(),
            update_busy: false,
            update_release: None,
            helper_status,
            helper_ready,
            setup_pending: false,
            face_enrolled,
            current_password: Zeroizing::default(),
            installing_helper: false,
            vnc_log,
            p,
            c,
            tab,
            modal,
            count,
            audit,
            watch: Watch::default(),
            sessions: BTreeSet::new(),
            session_generation: 0,
            sessions_unavailable: false,
            sharers: BTreeSet::new(),
            process_generation: 0,
            processes_unavailable: false,
            processes_hidden: false,
            system_theme: system_theme(),
            focused: true,
            rule_port: String::new(),
            rule_label: String::new(),
            feed: VecDeque::new(),
            pending: VecDeque::new(),
            opened: Instant::now(),
            pass: Zeroizing::default(),
            again: Zeroizing::default(),
            busy: false,
            dir: String::new(),
            dir_error: String::new(),
            notice: String::new(),
            error: String::new(),
            clock: Instant::now(),
            unseen: 0,
            last_alert: None,
            flash: None,
            last_check: None,
            open_dirs,
            ticks: 0,
            tab_changed: Instant::now(),
            last_title_press: None,
            traffic_hover: false,
            resizing: false,
            window_size: Size::new(980., 640.),
        };
        if let Err(e) = &app.count {
            app.error = e.clone();
            app.notice = e.clone();
        }
        let startup = if std::env::var_os("SCREENGUARD_LOGIN").as_deref()
            == Some(std::ffi::OsStr::new("1"))
            && app.modal.is_none()
        {
            app.focused = false;
            iced::window::minimize(iced::window::Id::MAIN, true)
        } else {
            Command::none()
        };
        (app, startup)
    }
    fn title(&self) -> String {
        "BeauCold".into()
    }
    fn theme(&self) -> Theme {
        let k = Colors::new(self.appearance());
        Theme::custom(
            if k.dark {
                "BeauCold dark"
            } else {
                "BeauCold light"
            }
            .into(),
            theme::Palette {
                background: k.window,
                text: k.text,
                primary: k.accent,
                success: k.success,
                danger: k.danger,
            },
        )
    }
    fn subscription(&self) -> Subscription<Msg> {
        Subscription::batch([
            if self.c.monitoring && self.c.watch_sessions {
                let generation = self.session_generation;
                iced::subscription::unfold(
                    ("remote sessions", generation),
                    false,
                    move |started| async move {
                        if started {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                        let result = tokio::task::spawn_blocking(crate::sessions::snapshot)
                            .await
                            .unwrap_or(Err(()));
                        (Msg::Sessions(generation, result), true)
                    },
                )
            } else {
                Subscription::none()
            },
            if self.c.monitoring && self.c.watch_processes {
                let generation = self.process_generation;
                iced::subscription::unfold(
                    ("screen-sharing programs", generation),
                    false,
                    move |started| async move {
                        if started {
                            tokio::time::sleep(Duration::from_secs(3)).await;
                        }
                        let result = tokio::task::spawn_blocking(beaucold::procs::scan)
                            .await
                            .unwrap_or(Err(()));
                        (Msg::Processes(generation, result), true)
                    },
                )
            } else {
                Subscription::none()
            },
            iced::time::every(Duration::from_millis(500)).map(|_| Msg::Tick),
            iced::event::listen_with(|e, _| match e {
                iced::Event::Keyboard(iced::keyboard::Event::KeyPressed {
                    key: iced::keyboard::Key::Named(iced::keyboard::key::Named::Tab),
                    modifiers,
                    ..
                }) => Some(Msg::Focus(modifiers.shift())),
                iced::Event::Window(_, iced::window::Event::CloseRequested) => {
                    Some(Msg::Background)
                }
                iced::Event::Window(_, iced::window::Event::Focused) => {
                    Some(Msg::WindowFocus(true))
                }
                iced::Event::Window(_, iced::window::Event::Unfocused) => {
                    Some(Msg::WindowFocus(false))
                }
                iced::Event::Window(_, iced::window::Event::Resized { width, height }) => {
                    Some(Msg::Resized(Size::new(width as f32, height as f32)))
                }
                iced::Event::Keyboard(iced::keyboard::Event::KeyPressed {
                    key: iced::keyboard::Key::Named(iced::keyboard::key::Named::Escape),
                    ..
                }) => Some(Msg::Close),
                _ => None,
            }),
            if self.animating() {
                // About 30 frames a second, only while something moves on screen.
                iced::time::every(Duration::from_millis(33)).map(|_| Msg::Frame)
            } else {
                Subscription::none()
            },
            if self.resizing {
                iced::event::listen_with(|e, _| match e {
                    iced::Event::Mouse(iced::mouse::Event::CursorMoved { position }) => {
                        Some(Msg::ResizeTo(position))
                    }
                    iced::Event::Mouse(iced::mouse::Event::ButtonReleased(_)) => {
                        Some(Msg::EndResize)
                    }
                    _ => None,
                })
            } else {
                Subscription::none()
            },
        ])
    }
    fn update(&mut self, msg: Msg) -> Command<Msg> {
        match msg {
            Msg::Focus(true) => return iced::widget::focus_previous(),
            Msg::Focus(false) => return iced::widget::focus_next(),
            Msg::Frame => (),
            Msg::CheckUpdates => {
                if self.update_busy {
                    return Command::none();
                }
                self.update_busy = true;
                self.update_release = None;
                self.update_status = "Checking for updates…".into();
                return Command::perform(
                    async {
                        tokio::task::spawn_blocking(beaucold::updates::check)
                            .await
                            .map_err(|e| e.to_string())?
                    },
                    Msg::UpdatesChecked,
                );
            }
            Msg::UpdatesChecked(result) => {
                self.update_busy = false;
                self.update_status = match result {
                    Ok(Some(release)) => {
                        let message = format!("Version {} is available", release.version);
                        self.update_release = Some(release);
                        message
                    }
                    Ok(None) => "Up to date".into(),
                    Err(error) => error,
                };
            }
            Msg::DownloadUpdate => {
                if self.busy || self.installing_helper || self.update_busy {
                    return Command::none();
                }
                if let Some(release) = self.update_release.clone() {
                    self.update_busy = true;
                    self.update_status = "Downloading and checking the signature…".into();
                    return Command::perform(
                        async move {
                            tokio::task::spawn_blocking(move || {
                                beaucold::updates::install_and_restart(&release)
                            })
                            .await
                            .map_err(|e| e.to_string())?
                        },
                        Msg::UpdateDownloaded,
                    );
                }
            }
            Msg::UpdateDownloaded(result) => {
                self.update_busy = false;
                self.update_status = match result {
                    Ok(()) => return iced::window::close(iced::window::Id::MAIN),
                    Err(error) => error,
                };
            }
            Msg::RulePort(v) => self.rule_port = v,
            Msg::RuleLabel(v) => self.rule_label = v,
            Msg::InstallGocryptfs => {
                if self.installing_helper || self.update_busy {
                    return Command::none();
                }
                if vault::gocryptfs_path(&self.p).is_ok() {
                    self.helper_ready = true;
                    self.directory_setup();
                    return Command::none();
                }
                self.installing_helper = true;
                self.helper_status = "Downloading and checking gocryptfs…".into();
                let paths = self.p.clone();
                return Command::perform(
                    async move {
                        tokio::task::spawn_blocking(move || vault::install_gocryptfs(&paths))
                            .await
                            .map_err(|e| e.to_string())?
                    },
                    Msg::GocryptfsInstalled,
                );
            }
            Msg::GocryptfsInstalled(result) => {
                self.installing_helper = false;
                self.helper_ready = result.is_ok();
                if self.helper_ready {
                    if self.modal.is_some() {
                        self.setup_pending = true;
                    } else {
                        self.directory_setup();
                    }
                }
                self.helper_status = result.unwrap_or_else(|e| format!("Installation failed: {e}"));
            }
            Msg::SaveRule => {
                if let Some(port) = self
                    .rule_port
                    .trim()
                    .parse::<u16>()
                    .ok()
                    .filter(|p| *p != 0)
                {
                    if Config::valid_port_label(&self.rule_label) {
                        self.c
                            .custom_ports
                            .insert(port, self.rule_label.trim().to_string());
                        self.rule_port.clear();
                        self.rule_label.clear();
                        self.save();
                        return Command::none();
                    }
                }
                self.notice = "Enter a port from 1–65535 and a label of up to 128 bytes.".into();
            }
            Msg::DropRule(port) => {
                self.c.custom_ports.remove(&port);
                self.save();
            }
            Msg::WindowFocus(v) => {
                self.focused = v;
                if v && self.c.theme == ThemeMode::System {
                    self.system_theme = system_theme();
                }
            }
            Msg::NotificationFailed(true) => {
                self.notice =
                    "Desktop notification delivery failed. Check the connection feed.".into()
            }
            Msg::NotificationFailed(false) => (),
            Msg::Background => {
                self.focused = false;
                return iced::window::minimize(iced::window::Id::MAIN, true);
            }
            Msg::Quit => {
                if !self.update_busy && !self.busy {
                    return iced::window::close(iced::window::Id::MAIN);
                }
            }
            Msg::Tab(t) => {
                if self.tab != t {
                    self.tab_changed = Instant::now();
                }
                self.tab = t;
                self.notice.clear()
            }
            Msg::Toggle(key, v) => {
                if matches!(key, Switch::Monitoring | Switch::Sessions) {
                    self.session_generation += 1;
                    self.sessions.clear();
                    self.sessions_unavailable = false;
                }
                if matches!(key, Switch::Monitoring | Switch::Processes) {
                    self.process_generation += 1;
                    self.sharers.clear();
                    self.processes_unavailable = false;
                    self.processes_hidden = false;
                }
                match key {
                    Switch::Sessions => self.c.watch_sessions = v,
                    Switch::Monitoring => {
                        self.c.monitoring = v;
                        self.watch = Watch::default();
                        self.pending.clear();
                        self.save();
                        return Command::none();
                    }
                    Switch::Vnc => self.c.watch_vnc = v,
                    Switch::Ssh => self.c.watch_ssh = v,
                    Switch::Rdp => self.c.watch_rdp = v,
                    Switch::Tools => self.c.watch_tools = v,
                    Switch::Processes => self.c.watch_processes = v,
                    Switch::Alerts => self.c.auto_alert_modal = v,
                    Switch::Motion => self.c.reduce_motion = v,
                };
                self.c.sync_preset_from_toggles();
                self.save();
                if !self.c.auto_alert_modal {
                    self.pending.clear()
                }
            }
            Msg::Preset(p) => {
                self.c.apply_preset(p);
                self.save();
                if !self.c.auto_alert_modal {
                    self.pending.clear()
                }
            }
            Msg::VncLog(v) => self.vnc_log = v,
            Msg::Save => {
                let log = self.vnc_log.trim();
                if let Err(e) = Config::valid_vnc_log(log) {
                    self.notice = format!("x11vnc log: {e}.");
                    return Command::none();
                }
                if self.c.vnc_log != PathBuf::from(log) {
                    self.c.vnc_log = PathBuf::from(log);
                    self.watch = Watch::default();
                }
                self.save()
            }
            Msg::Path(s) => {
                self.dir_error.clear();
                self.dir = s;
            }
            Msg::Add => match vault::add_path(&self.p, &self.dir, &self.c.encrypt_dirs) {
                Ok(p) => {
                    self.c.encrypt_dirs.push(p);
                    self.dir.clear();
                    self.dir_error.clear();
                    self.save()
                }
                Err(e) => self.dir_error = e,
            },
            Msg::Remove(i) => {
                if let Some(path) = self.c.encrypt_dirs.get(i) {
                    if vault::managed(&self.p, path) {
                        self.open(Modal::RemoveEncryption(path.clone()));
                    } else if self.count == Ok(0) {
                        self.c.encrypt_dirs.remove(i);
                        self.save();
                    }
                }
            }
            Msg::ReviewBackup(dir) => {
                if let Some(path) = vault::retained_backup(&self.p, &dir) {
                    return Command::perform(
                        async move {
                            tokio::task::spawn_blocking(move || {
                                let status =
                                    std::process::Command::new(beaucold::tools::path("xdg-open"))
                                        .arg(&path)
                                        .status()
                                        .map_err(|e| {
                                            format!("Could not open {}: {e}", path.display())
                                        })?;
                                if status.success() {
                                    Ok(())
                                } else {
                                    Err(format!("Open {} in your file manager.", path.display()))
                                }
                            })
                            .await
                            .map_err(|e| e.to_string())?
                        },
                        Msg::BackupOpened,
                    );
                }
                self.notice = "The original backup is no longer at the recorded path.".into();
            }
            Msg::BackupOpened(result) => {
                if let Err(error) = result {
                    self.notice = error;
                }
            }
            Msg::EncryptionRemoved(path, result) => {
                self.busy = false;
                self.refresh_vault();
                match result {
                    Ok(message) => {
                        self.c.encrypt_dirs.retain(|dir| dir != &path);
                        self.notice = message;
                        self.next();
                    }
                    Err(error) => {
                        self.error = error;
                    }
                }
            }
            Msg::Sessions(generation, result) => {
                if generation != self.session_generation
                    || !self.c.monitoring
                    || !self.c.watch_sessions
                {
                    return Command::none();
                }
                if self.sessions_unavailable != result.is_err() {
                    self.sessions_unavailable = result.is_err();
                    let status = if self.sessions_unavailable {
                        "Remote login monitoring unavailable"
                    } else {
                        "Remote login monitoring restored"
                    };
                    self.entry(status.into());
                    self.log("monitor_status", status);
                }
                if let Ok(current) = result {
                    let previous = std::mem::replace(&mut self.sessions, current);
                    let fresh: Vec<_> = self.sessions.difference(&previous).cloned().collect();
                    let mut notifications = Vec::new();
                    for id in fresh {
                        let detail = format!("logind reports an active remote session for your account (session {id}).");
                        self.alert(detail.clone(), Detector::Sessions);
                        self.log("remote_session", &detail);
                        if self.c.auto_alert_modal {
                            if !self.focused {
                                notifications.push(detail.clone());
                            }
                            if self.modal.is_none() {
                                self.open(Modal::Session(detail));
                            } else if self.pending.len() < 128 {
                                self.pending.push_back(Modal::Session(detail));
                            }
                        }
                    }
                    return notify(notifications);
                }
            }
            Msg::Processes(generation, result) => {
                if generation != self.process_generation
                    || !self.c.monitoring
                    || !self.c.watch_processes
                {
                    return Command::none();
                }
                if self.processes_unavailable != result.is_err() {
                    self.processes_unavailable = result.is_err();
                    let status = if self.processes_unavailable {
                        "Program monitoring unavailable"
                    } else {
                        "Program monitoring restored"
                    };
                    self.entry(status.into());
                    self.log("monitor_status", status);
                }
                let Ok(scan) = result else {
                    return Command::none();
                };
                if self.processes_hidden != scan.hidden {
                    self.processes_hidden = scan.hidden;
                    let status = if scan.hidden {
                        "Other users' programs are hidden from your account (hidepid). Program monitoring only sees your own."
                    } else {
                        "Other users' programs are visible again"
                    };
                    self.entry(status.into());
                    self.log("monitor_status", status);
                }
                self.last_check = Some(Instant::now());
                let current: BTreeSet<Sharer> = scan.found.into_iter().collect();
                let previous = std::mem::replace(&mut self.sharers, current.clone());
                for gone in previous.difference(&current) {
                    let detail =
                        format!("{} stopped ({}, pid {})", gone.tool, gone.program, gone.pid);
                    self.entry(detail.clone());
                    let _ = self.audit.log_event("sharing_program_stopped", &detail);
                }
                let fresh: Vec<_> = self.sharers.difference(&previous).cloned().collect();
                let mut notifications = Vec::new();
                for sharer in fresh {
                    let detail = sharer.detail();
                    self.alert(detail.clone(), Detector::Programs);
                    self.log("sharing_program", &detail);
                    if self.c.auto_alert_modal {
                        if !self.focused {
                            notifications.push(detail.clone());
                        }
                        if self.modal.is_none() {
                            self.open(Modal::Program(detail));
                        } else if self.pending.len() < 128 {
                            self.pending.push_back(Modal::Program(detail));
                        }
                    }
                }
                return notify(notifications);
            }
            Msg::Tick => {
                self.ticks = self.ticks.wrapping_add(1);
                if self.ticks % 4 == 0 {
                    self.refresh_vault();
                }
                if self
                    .flash
                    .is_some_and(|(_, t)| t.elapsed() > Duration::from_secs(3))
                {
                    self.flash = None;
                }
                if !self.c.monitoring || !self.tcp_enabled() {
                    return Command::none();
                }
                self.last_check = Some(Instant::now());
                let previous = self.watch.unavailable;
                let peers = self.watch.poll(&self.c);
                for (i, family) in ["IPv4", "IPv6"].iter().enumerate() {
                    if previous[i] != self.watch.unavailable[i] {
                        let state = if self.watch.unavailable[i] {
                            "unavailable"
                        } else {
                            "restored"
                        };
                        let detail = format!("{family} TCP monitoring {state}");
                        self.entry(detail.clone());
                        self.log("monitor_status", &detail);
                    }
                }
                let mut notifications = Vec::new();
                for peer in peers {
                    let time = chrono::Local::now().format("%F  %T").to_string();
                    let mut detail = peer.detail();
                    if peer.remote != 0 && !peer.outbound {
                        if let Some(label) = self.c.custom_ports.get(&peer.local) {
                            detail = format!("{detail} · {label}");
                        }
                    }
                    self.alert(detail.clone(), Detector::for_protocol(peer.protocol));
                    self.log("remote_connection", &detail);
                    if !self.focused && self.c.auto_alert_modal {
                        notifications.push(detail);
                    }
                    if self.c.auto_alert_modal {
                        if self.modal.is_none() {
                            self.open(Modal::Threat(peer, time))
                        } else if self.pending.len() < 128
                            && !self
                                .pending
                                .iter()
                                .any(|m| matches!(m, Modal::Threat(p, _) if p == &peer))
                        {
                            self.pending.push_back(Modal::Threat(peer, time))
                        }
                    }
                }
                return notify(notifications);
            }
            Msg::Simulate => {
                let peer = Peer {
                    protocol: "VNC",
                    ip: [192, 0, 2, 42].into(),
                    remote: 51920,
                    local_ip: [127, 0, 0, 1].into(),
                    local: 5900,
                    outbound: false,
                };
                self.alert(format!("Test alert · {}", peer.detail()), Detector::Vnc);
                self.open(Modal::Threat(
                    peer,
                    chrono::Local::now().format("%F  %T").to_string(),
                ))
            }
            Msg::Clear => self.feed.clear(),
            Msg::Close => {
                if !self.busy {
                    let was_alert = Self::is_alert(self.modal.as_ref());
                    self.next();
                    if was_alert && !Self::is_alert(self.modal.as_ref()) {
                        self.unseen = 0;
                    }
                }
            }
            Msg::Ack => self.unseen = 0,
            Msg::ShowActivity => {
                self.tab = Tab::Monitor;
                self.tab_changed = Instant::now();
                return self.update(Msg::Close);
            }
            Msg::QuickFace => {
                if !self.busy {
                    self.open(Modal::Pass(Mode::Decrypt));
                    return self.update(Msg::FaceUnlock);
                }
            }
            Msg::TitlePress => {
                let double = self
                    .last_title_press
                    .is_some_and(|t| t.elapsed() < Duration::from_millis(400));
                self.last_title_press = Some(Instant::now());
                return if double {
                    self.last_title_press = None;
                    iced::window::toggle_maximize(iced::window::Id::MAIN)
                } else {
                    iced::window::drag(iced::window::Id::MAIN)
                };
            }
            Msg::Minimize => {
                self.focused = false;
                return iced::window::minimize(iced::window::Id::MAIN, true);
            }
            Msg::ToggleMaximize => return iced::window::toggle_maximize(iced::window::Id::MAIN),
            Msg::TrafficHover(v) => self.traffic_hover = v,
            Msg::StartResize => self.resizing = true,
            Msg::EndResize => self.resizing = false,
            Msg::ResizeTo(point) => {
                if self.resizing {
                    // The grip sits in the bottom-right corner, so the cursor marks the new size.
                    let size = Size::new((point.x + 4.).max(780.), (point.y + 4.).max(520.));
                    return iced::window::resize(iced::window::Id::MAIN, size);
                }
            }
            Msg::Resized(size) => self.window_size = size,
            Msg::SetTheme(mode) => {
                self.c.theme = mode;
                if mode == ThemeMode::System {
                    self.system_theme = system_theme();
                }
                self.save();
            }
            Msg::Open(m) => self.open(Modal::Pass(m)),
            Msg::Pass(s) => *self.pass = s,
            Msg::Again(s) => *self.again = s,
            Msg::FaceSettings => {
                if !self.busy {
                    self.open(Modal::FaceSettings);
                }
            }
            Msg::FaceUnlock => {
                if self.busy
                    || self.update_busy
                    || !matches!(self.modal, Some(Modal::Pass(mode)) if mode.decrypting())
                {
                    return Command::none();
                }
                self.busy = true;
                self.pass.zeroize();
                self.error = "Look at your infrared camera.".into();
                let paths = self.p.clone();
                let audit = self.audit.clone();
                return Command::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            vault::face::unlock(&paths, Some(&audit))
                        })
                        .await
                        .map_err(|e| e.to_string())?
                    },
                    Msg::Done,
                );
            }
            Msg::FaceEnroll => {
                if self.busy || !matches!(self.modal, Some(Modal::FaceSettings)) {
                    return Command::none();
                }
                self.busy = true;
                self.pass.zeroize();
                self.error = "Look straight at your infrared camera.".into();
                let paths = self.p.clone();
                return Command::perform(
                    async move {
                        tokio::task::spawn_blocking(move || vault::face::enroll(&paths))
                            .await
                            .map_err(|e| e.to_string())?
                    },
                    Msg::FaceProfileChanged,
                );
            }
            Msg::ForgetFacePrompt => {
                if !self.busy && matches!(self.modal, Some(Modal::FaceSettings)) {
                    self.open(Modal::ForgetFace);
                }
            }
            Msg::FaceProfileChanged(result) => {
                self.busy = false;
                self.open(Modal::FaceSettings);
                if let Err(error) = result {
                    self.error = error;
                }
            }
            Msg::FaceForget => {
                if self.busy || !matches!(self.modal, Some(Modal::FaceSettings)) {
                    return Command::none();
                }
                self.busy = true;
                self.pass.zeroize();
                self.error.clear();
                let paths = self.p.clone();
                return Command::perform(
                    async move {
                        tokio::task::spawn_blocking(move || vault::face::forget(&paths))
                            .await
                            .map_err(|e| e.to_string())?
                            .map(|_| "Saved face-unlock password cleared.".into())
                    },
                    Msg::FaceConfigured,
                );
            }
            Msg::FaceConfigured(result) => {
                self.busy = false;
                match result {
                    Ok(message) => {
                        self.notice = message;
                        self.next();
                    }
                    Err(error) => self.error = error,
                }
            }
            Msg::ChangePassword => self.open(Modal::ChangePassword),
            Msg::CurrentPassword(value) => *self.current_password = value,
            Msg::PasswordChanged(result) => {
                self.busy = false;
                match result {
                    Ok(()) => {
                        self.notice = "Directory password changed.".into();
                        self.next();
                    }
                    Err(e) => self.error = e,
                }
            }
            Msg::Confirm => {
                if self.update_busy {
                    return Command::none();
                }
                if matches!(self.modal, Some(Modal::ForgetFace)) && !self.busy {
                    self.busy = true;
                    let paths = self.p.clone();
                    return Command::perform(
                        async move {
                            tokio::task::spawn_blocking(move || vault::face::forget_face(&paths))
                                .await
                                .map_err(|e| e.to_string())?
                        },
                        Msg::FaceProfileChanged,
                    );
                }
                if matches!(self.modal, Some(Modal::FaceSettings)) {
                    if !self.face_enrolled {
                        self.error = "Choose Enroll face first.".into();
                        return Command::none();
                    }
                    if self.busy {
                        return Command::none();
                    }
                    if self.pass.is_empty() {
                        self.error = "Enter your current directory password.".into();
                        return Command::none();
                    }
                    let paths = self.p.clone();
                    let pass = std::mem::take(&mut self.pass);
                    self.busy = true;
                    self.error = "Look at your infrared camera.".into();
                    return Command::perform(
                        async move {
                            tokio::task::spawn_blocking(move || vault::face::enable(&paths, &pass))
                                .await
                                .map_err(|e| e.to_string())?
                                .map(|_| "Face unlock enabled.".into())
                        },
                        Msg::FaceConfigured,
                    );
                }
                if let Some(Modal::RemoveEncryption(path)) = &self.modal {
                    if self.busy {
                        return Command::none();
                    }
                    if self.pass.is_empty() {
                        self.error = "Enter your current directory password.".into();
                        return Command::none();
                    }
                    let path = path.clone();
                    let paths = self.p.clone();
                    let pass = std::mem::take(&mut self.pass);
                    self.busy = true;
                    self.error.clear();
                    return Command::perform(
                        async move {
                            let selected = path.clone();
                            let result = tokio::task::spawn_blocking(move || {
                                vault::remove_encryption(&paths, &selected, &pass)
                            })
                            .await
                            .map_err(|e| e.to_string())
                            .and_then(|r| r);
                            (path, result)
                        },
                        |(path, result)| Msg::EncryptionRemoved(path, result),
                    );
                }
                if matches!(self.modal, Some(Modal::ChangePassword)) && !self.busy {
                    if self.current_password.is_empty()
                        || self.pass.is_empty()
                        || self.pass != self.again
                    {
                        self.error =
                            "Enter the current password and confirm the new password.".into();
                        return Command::none();
                    }
                    self.busy = true;
                    let paths = self.p.clone();
                    let old = std::mem::take(&mut self.current_password);
                    let new = std::mem::take(&mut self.pass);
                    self.again.zeroize();
                    return Command::perform(
                        async move {
                            tokio::task::spawn_blocking(move || {
                                vault::change_password(&paths, &old, &new)
                            })
                            .await
                            .map_err(|e| e.to_string())?
                        },
                        Msg::PasswordChanged,
                    );
                }
                if let Some(Modal::Pass(mode)) = self.modal {
                    if self.busy {
                        return Command::none();
                    }
                    if mode == Mode::Encrypt && self.c.encrypt_dirs.is_empty() {
                        self.error = "Add a directory before confirming.".into();
                        return Command::none();
                    }
                    let needs_pass = self.needs_passphrase(mode);
                    if needs_pass && self.pass.is_empty() {
                        self.error = "Enter a passphrase.".into()
                    } else if needs_pass && !mode.decrypting() && self.pass != self.again {
                        self.error = "The passphrases do not match.".into()
                    } else {
                        self.busy = true;
                        self.error.clear();
                        let p = self.p.clone();
                        let dirs = self.c.encrypt_dirs.clone();
                        let pass = std::mem::take(&mut self.pass);
                        let audit = self.audit.clone();
                        self.again.zeroize();
                        return Command::perform(
                            async move {
                                tokio::task::spawn_blocking(move || {
                                    vault::execute(&p, mode, &dirs, pass, Some(&audit))
                                })
                                .await
                                .map_err(|e| e.to_string())?
                            },
                            Msg::Done,
                        );
                    }
                }
            }
            Msg::Done(result) => {
                self.busy = false;
                self.refresh_vault();
                match result {
                    Ok(outcome) => {
                        if outcome.encrypted && !outcome.warnings.is_empty() {
                            self.tab = Tab::Vault;
                        }
                        self.notice = if outcome.warnings.is_empty() {
                            "Directory operation completed.".into()
                        } else {
                            outcome.warnings.join(" | ")
                        };
                        self.next()
                    }
                    Err(e) => {
                        self.log("vault_error", &e);
                        self.error = e;
                    }
                }
            }
        }
        Command::none()
    }
    fn view(&self) -> El<'_> {
        self.render()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn setup_prompts_after_install_and_skips_an_existing_install() {
        let home = std::env::temp_dir().join(format!("sg-setup-{}", std::process::id()));
        std::fs::create_dir(&home).unwrap();
        let paths = AppPaths::from_home(home.clone());
        let (mut app, _) = App::new((paths, Config::default(), Tab::Settings));
        let _ = app.update(Msg::GocryptfsInstalled(Ok("Installed".into())));
        assert!(matches!(app.modal, Some(Modal::Pass(Mode::Encrypt))));
        let _ = app.update(Msg::Confirm);
        assert!(!app.busy && !app.error.is_empty());
        let _ = app.update(Msg::Close);
        let bin = app.p.data_dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::copy("/bin/true", bin.join("gocryptfs")).unwrap();
        let _ = app.update(Msg::InstallGocryptfs);
        assert!(!app.installing_helper);
        assert!(matches!(app.modal, Some(Modal::Pass(Mode::Encrypt))));
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn login_warning_survives_outage_without_repeating_or_acting_on_stale_results() {
        let home = std::env::temp_dir().join(format!("sg-sessions-{}", std::process::id()));
        std::fs::create_dir(&home).unwrap();
        let paths = AppPaths::from_home(home.clone());
        let (mut app, _) = App::new((paths, Config::default(), Tab::Monitor));
        let sample = Msg::Sessions(0, Ok(BTreeSet::from(["c42".into()])));
        let _ = app.update(sample.clone());
        assert!(matches!(app.modal, Some(Modal::Session(_))));
        let _ = app.update(Msg::Close);
        let _ = app.update(Msg::Sessions(0, Err(())));
        assert!(app.limited_coverage());
        let _ = app.update(sample.clone());
        assert!(!app.limited_coverage());
        assert!(app.modal.is_none());
        let _ = app.update(Msg::Toggle(Switch::Sessions, false));
        let _ = app.update(Msg::Save);
        assert!(!Config::load(&app.p).unwrap().watch_sessions);
        let _ = app.update(Msg::Toggle(Switch::Sessions, true));
        let _ = app.update(sample);
        assert!(app.modal.is_none());
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn master_switch_keeps_selected_detectors_and_vault_preferences() {
        let home = std::env::temp_dir().join(format!(
            "sg-switch-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap()
        ));
        std::fs::create_dir(&home).unwrap();
        let paths = AppPaths::from_home(home.clone());
        let (mut app, _) = App::new((paths, Config::default(), Tab::Monitor));
        let _ = app.update(Msg::Toggle(Switch::Monitoring, false));
        assert!(!app.active());
        assert!(app.c.watch_vnc && app.c.auto_alert_modal);
        let _ = app.update(Msg::Background);
        assert!(!app.focused);
        let _ = app.update(Msg::Toggle(Switch::Monitoring, true));
        assert!(app.active());
        assert!(Config::load(&app.p).unwrap().monitoring);
        std::fs::remove_dir_all(home).unwrap();
    }
}

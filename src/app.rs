use crate::{
    layers::Layers,
    theme::{rgb, surface, Colors, Paint},
};
use beaucold::{
    audit::AuditLogger,
    cli::Tab,
    config::{AppPaths, Config, SecurityPreset, ThemeMode},
    net_watch::{Peer, Watch},
    procs::{Scan, Sharer},
    vault::{self, Mode, VaultOutcome},
};
use iced::{
    alignment, executor, theme,
    widget::{
        button, column, container, row, scrollable, text, text_input, toggler, Column, Row, Space,
    },
    Alignment, Application, Color, Command, Element, Font, Length, Subscription, Theme,
};
use std::{
    collections::{BTreeSet, VecDeque},
    path::PathBuf,
    time::{Duration, Instant},
};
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
}
#[derive(Clone)]
pub enum Msg {
    Tab(Tab),
    Theme,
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
    feed: VecDeque<String>,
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
}
fn h(s: impl ToString, size: u16) -> iced::widget::Text<'static> {
    text(s.to_string()).size(size).font(Font {
        weight: iced::font::Weight::Semibold,
        ..Font::DEFAULT
    })
}
fn mono(s: impl ToString) -> iced::widget::Text<'static> {
    text(s.to_string())
        .size(13)
        .font(Font::with_name("DejaVu Sans Mono"))
}
fn space() -> Space {
    Space::with_width(Length::Fill)
}
fn btn<'a>(s: &str, msg: Option<Msg>, bg: Color, fg: Color) -> iced::widget::Button<'a, Msg> {
    button(h(s, 14))
        .on_press_maybe(msg)
        .padding([8, 13])
        .style(theme::Button::Custom(Box::new(Paint(bg, fg))))
}
fn pane<'a>(k: Colors, content: impl Into<El<'a>>) -> scrollable::Scrollable<'a, Msg> {
    let rail = scrollable::Properties::new()
        .width(7)
        .scroller_width(5)
        .margin(2);
    scrollable(
        container(content)
            .width(Length::Fill)
            .padding([0, 12, 0, 0]),
    )
    .direction(scrollable::Direction::Vertical(rail))
    .style(theme::Scrollable::Custom(Box::new(crate::theme::Rail(k))))
}
fn card<'a>(k: Colors, content: impl Into<El<'a>>) -> El<'a> {
    container(content)
        .width(Length::Fill)
        .padding(16)
        .style(surface(k.card, k.border, 10.))
        .into()
}
fn control<'a>(k: Colors, name: &str, hint: &str, state: bool, key: Switch) -> El<'a> {
    row![
        column![h(name, 15), text(hint.to_owned()).size(13).style(k.muted)]
            .spacing(2)
            .width(Length::Fill),
        toggler(None, state, move |v| Msg::Toggle(key, v))
            .style(theme::Toggler::Custom(Box::new(crate::theme::SwitchPaint(
                k
            ))))
            .size(20)
            .width(Length::Shrink)
    ]
    .align_items(Alignment::Center)
    .spacing(8)
    .into()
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
        self.feed.push_front(format!(
            "[{}] {msg}",
            chrono::Local::now().format("%H:%M:%S")
        ));
        self.feed.truncate(500);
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
    fn monitor(&self, k: Colors) -> El<'_> {
        let switches = column![
            control(
                k,
                "Monitoring",
                "Turn all detectors on or off together.",
                self.c.monitoring,
                Switch::Monitoring
            ),
            h("Connection detectors", 18),
            control(
                k,
                "Remote login sessions",
                "Sessions marked remote by logind for your account.",
                self.c.watch_sessions,
                Switch::Sessions
            ),
            control(
                k,
                "Screen-sharing programs",
                "Running VNC, remote desktop, classroom and remote-support programs.",
                self.c.watch_processes,
                Switch::Processes
            ),
            control(
                k,
                "VNC detector",
                "Ports 5900–5999  ·  outgoing reverse VNC to 5500  ·  x11vnc log",
                self.c.watch_vnc,
                Switch::Vnc
            ),
            control(
                k,
                "Monitoring and remote-support tools",
                "Veyon 11100, NoMachine 4000  ·  outgoing Epoptes, TeamViewer, AnyDesk, RustDesk",
                self.c.watch_tools,
                Switch::Tools
            ),
            control(k, "SSH detector", "Port 22", self.c.watch_ssh, Switch::Ssh),
            control(
                k,
                "RDP detector",
                "Port 3389",
                self.c.watch_rdp,
                Switch::Rdp
            )
        ]
        .spacing(9);
        let logs = if self.feed.is_empty() {
            Column::new().push(
                mono(if self.active() {
                    if self.limited_coverage() {
                        "Monitoring has limited coverage"
                    } else {
                        "Waiting for monitoring events"
                    }
                } else {
                    "Monitoring paused"
                })
                .style(k.muted),
            )
        } else {
            self.feed
                .iter()
                .fold(Column::new().spacing(4), |c, v| c.push(mono(v)))
        };
        let feed = column![
            row![
                h("Live connection feed", 18),
                space(),
                text(format!("{} events", self.feed.len()))
                    .size(13)
                    .style(k.muted)
            ]
            .align_items(Alignment::Center),
            container(pane(k, logs).height(86))
                .padding(10)
                .width(Length::Fill)
                .style(surface(k.inset, k.border, 7.)),
            row![
                btn("Test alert", Some(Msg::Simulate), k.selected, k.text),
                space(),
                btn(
                    "Clear Feed",
                    (!self.feed.is_empty()).then_some(Msg::Clear),
                    k.selected,
                    k.text
                )
            ]
        ]
        .spacing(10);
        column![card(k, feed), card(k, switches)].spacing(12).into()
    }
    fn vault(&self, k: Colors) -> El<'_> {
        let locked = self.count != Ok(0);
        let status = match &self.count {
            Ok(0)
                if self
                    .c
                    .encrypt_dirs
                    .iter()
                    .any(|d| vault::managed(&self.p, d)) =>
            {
                "Mounted".into()
            }
            Ok(0) => "Ready to protect".into(),
            Ok(n) => format!("Unlock required ({n})"),
            Err(_) => "Manifest needs attention".into(),
        };
        let mut dirs = Column::new().spacing(6);
        if self.c.encrypt_dirs.is_empty() {
            dirs = dirs.push(
                text("Add a folder inside your home directory.")
                    .size(14)
                    .style(k.muted),
            )
        }
        for (i, p) in self.c.encrypt_dirs.iter().enumerate() {
            dirs = dirs.push(
                container(
                    row![
                        mono(p.display()),
                        space(),
                        btn(
                            if vault::managed(&self.p, p) {
                                "Remove encryption"
                            } else {
                                "Remove"
                            },
                            (!self.busy && (!locked || vault::managed(&self.p, p)))
                                .then_some(Msg::Remove(i)),
                            rgb(0xc7162b),
                            Color::WHITE
                        )
                    ]
                    .align_items(Alignment::Center),
                )
                .padding(7)
                .width(Length::Fill)
                .style(surface(k.inset, k.border, 7.)),
            )
        }
        let mut input = text_input("~/Private", &self.dir)
            .style(theme::TextInput::Custom(Box::new(
                crate::theme::EntryPaint(k),
            )))
            .padding(9)
            .size(14);
        if !locked {
            input = input.on_input(Msg::Path).on_submit(Msg::Add)
        }
        let mut manager = column![
            row![
                h("Encrypted directories", 18),
                space(),
                container(h(status, 13).style(if locked { k.warning } else { k.positive }))
                    .padding([3, 9])
                    .style(surface(
                        k.inset,
                        rgb(if locked { 0xe95420 } else { 0x109b26 }),
                        14.
                    ))
            ]
            .align_items(Alignment::Center),
            row![
                input,
                btn(
                    "+ Add Dir",
                    (!locked).then_some(Msg::Add),
                    k.selected,
                    k.text
                )
            ]
            .spacing(7)
        ]
        .spacing(12);
        for dir in &self.c.encrypt_dirs {
            if let Some(backup) = vault::retained_backup(&self.p, dir) {
                manager = manager.push(column![
                    h(format!("Original backup of {}", dir.display()), 16),
                    text("This unencrypted folder holds the files from first setup. Later edits go into the encrypted directory. Unlock it and check your current files, then use your file manager to copy this backup elsewhere or delete the original backup folder.").size(14),
                    mono(backup.display()),
                    btn("Open original backup", Some(Msg::ReviewBackup(dir.clone())), k.selected, k.text)
                ].spacing(5));
            }
        }
        if !self.dir_error.is_empty() {
            manager = manager.push(text(&self.dir_error).size(14).style(k.error));
        }
        manager = manager.push(pane(k, dirs).height(if self.c.encrypt_dirs.is_empty() {
            26
        } else {
            100
        }));
        column![
            card(k, manager),
            row![
                btn(
                    if self.needs_passphrase(Mode::Encrypt) {
                        "Protect selected directories"
                    } else {
                        "Lock directories"
                    },
                    (!locked && !self.c.encrypt_dirs.is_empty())
                        .then_some(Msg::Open(Mode::Encrypt)),
                    rgb(0x109b26),
                    Color::WHITE
                ),
                btn(
                    "Unlock directories",
                    locked.then_some(Msg::Open(Mode::Decrypt)),
                    k.selected,
                    k.text
                )
            ]
            .spacing(8)
        ]
        .spacing(12)
        .into()
    }
    fn settings(&self, k: Colors) -> El<'_> {
        let mut presets = Row::new().spacing(6);
        for p in [
            SecurityPreset::Relaxed,
            SecurityPreset::Normal,
            SecurityPreset::Strict,
            SecurityPreset::Custom,
        ] {
            presets = presets.push(btn(
                &format!("{p:?}"),
                Some(Msg::Preset(p)),
                if p == self.c.preset {
                    rgb(0xe95420)
                } else {
                    k.selected
                },
                if p == self.c.preset {
                    Color::WHITE
                } else {
                    k.text
                },
            ))
        }
        let log_card = column![
            h("x11vnc log", 18),
            text("BeauCold reads this log to catch VNC viewers. Save settings to apply.")
                .size(14)
                .style(k.muted),
            text_input(beaucold::config::DEFAULT_VNC_LOG, &self.vnc_log).on_input(Msg::VncLog)
        ]
        .spacing(8);
        let mut rules = column![
            h("Custom TCP ports", 18),
            text_input("Local port", &self.rule_port).on_input(Msg::RulePort),
            text_input(
                "Category or description (e.g. VNC · Lab display)",
                &self.rule_label
            )
            .on_input(Msg::RuleLabel),
            btn("Save port rule", Some(Msg::SaveRule), k.selected, k.text)
        ]
        .spacing(8);
        for (port, label) in &self.c.custom_ports {
            rules = rules.push(row![
                text(format!("{port} · {label}")).width(Length::Fill),
                btn("Remove", Some(Msg::DropRule(*port)), k.selected, k.text)
            ]);
        }
        column![
            card(k, column![
                h("Encrypted directories", 18),
                text(&self.helper_status),
                btn(if self.installing_helper { "Installing…" } else if self.helper_ready { "Set up directories" } else { "Install gocryptfs and set up directories" },
                    (!self.installing_helper).then_some(Msg::InstallGocryptfs), k.selected, k.text),
                btn("Face unlock settings", (!self.busy).then_some(Msg::FaceSettings), k.selected, k.text),
                btn("Change directory password", (self.helper_ready && self.c.encrypt_dirs.iter().any(|d| vault::managed(&self.p, d)) && !self.installing_helper).then_some(Msg::ChangePassword), k.selected, k.text),
                text("Uses your configured APT repositories. Mounting requires workstation FUSE access.").size(13).style(k.muted)
            ].spacing(8)),
            card(k, column![h("Updates", 18),
                text(format!("Installed {}", beaucold::updates::installed())),
                text(&self.update_status),
                row![btn("Check for updates", (!self.update_busy).then_some(Msg::CheckUpdates), k.selected, k.text),
                    btn("Install update and restart", (!self.busy && !self.installing_helper && !self.update_busy && self.update_release.is_some()).then_some(Msg::DownloadUpdate), k.selected, k.text)].spacing(8)
            ].spacing(8)),
            card(k, rules),
            card(k, log_card),
            card(k, column![h("Security preset", 18), text("Choose which remote services to monitor.").size(14).style(k.muted), presets].spacing(10)),
            card(
                k,
                column![
                    h("Preferences", 18),
                    control(
                        k,
                        "Show connection warnings",
                        "Show an alert when a new remote peer connects.",
                        self.c.auto_alert_modal,
                        Switch::Alerts
                    ),
                    row![
                        h("Application theme", 15),
                        space(),
                        btn(self.theme_name(), Some(Msg::Theme), k.selected, k.text)
                    ]
                    .align_items(Alignment::Center)
                ]
                .spacing(15)
            ),
            btn(
                "Save Settings",
                Some(Msg::Save),
                rgb(0x109b26),
                Color::WHITE
            )
        ]
        .spacing(12)
        .into()
    }
    fn theme_name(&self) -> &'static str {
        match self.c.theme {
            ThemeMode::System => "System",
            ThemeMode::Dark => "Dark",
            ThemeMode::Light => "Light",
        }
    }
    fn dialog(&self, k: Colors, m: &Modal) -> El<'_> {
        let mut body = Column::new().spacing(14);
        match m {
            Modal::Threat(peer, time) => {
                let endpoint = if peer.remote == 0 {
                    format!("{} (server log)", peer.ip)
                } else {
                    std::net::SocketAddr::new(peer.ip, peer.remote).to_string()
                };
                let port = if peer.remote == 0 {
                    "Unavailable in log".into()
                } else {
                    peer.local.to_string()
                };
                let detail = |label, value: String| {
                    row![text(label).size(14).style(k.muted).width(105), mono(value)].spacing(8)
                };
                body = body
                    .push(h("Remote connection", 14).style(k.warning))
                    .push(h(
                        if peer.remote == 0 {
                            "VNC server reported a connection"
                        } else if peer.outbound {
                            "This machine is sending to a remote viewer"
                        } else {
                            "Established TCP connection"
                        },
                        26,
                    ))
                    .push(
                        container(
                            column![
                                detail("Remote peer", endpoint),
                                detail("Local port", port),
                                detail(
                                    "Rule",
                                    if peer.remote != 0 {
                                        self.c.custom_ports.get(&peer.local).cloned()
                                    } else {
                                        None
                                    }
                                    .unwrap_or_else(|| peer.protocol.into())
                                ),
                                detail("Detected", time.clone())
                            ]
                            .spacing(9),
                        )
                        .padding(14)
                        .width(Length::Fill)
                        .style(surface(k.inset, k.border, 8.)),
                    )
                    .push(row![
                        space(),
                        btn("Dismiss", Some(Msg::Close), k.text, k.bg)
                    ]);
            }
            Modal::Session(detail) => {
                body = body
                    .push(h("Remote login session", 24))
                    .push(text(detail))
                    .push(row![
                        space(),
                        btn("Dismiss", Some(Msg::Close), k.text, k.bg)
                    ]);
            }
            Modal::Program(detail) => {
                body = body
                    .push(h("Screen-sharing program", 14).style(k.warning))
                    .push(h("Someone may be able to see your screen", 24))
                    .push(text(detail))
                    .push(row![
                        space(),
                        btn("Dismiss", Some(Msg::Close), k.text, k.bg)
                    ]);
            }
            Modal::RemoveEncryption(path) => {
                let input = text_input("Current directory password", &self.pass)
                    .secure(true)
                    .padding(9);
                body = body.push(h("Remove encryption?", 24))
                    .push(mono(path.display()))
                    .push(text("Close apps using this folder. BeauCold will check free space, restore your latest files here as ordinary unencrypted files, verify the copy, then delete this folder’s encrypted storage."))
                    .push(text("Any original backup from setup stays in its own folder."))
                    .push(if self.busy { input } else { input.on_input(Msg::Pass).on_submit(Msg::Confirm) })
                    .push(text(&self.error).style(k.error))
                    .push(row![btn("Cancel", (!self.busy).then_some(Msg::Close), k.selected, k.text),
                        btn(if self.busy { "Restoring…" } else { "Restore and remove encryption" }, (!self.busy).then_some(Msg::Confirm), k.text, k.bg)].spacing(8));
            }
            Modal::ForgetFace => {
                body = body.push(h("Forget enrolled face?", 24))
                    .push(text("This deletes your local face profile and clears the saved face-unlock password from your desktop keyring. Use your directory password to unlock your folders until you enroll and enable face unlock again."))
                    .push(row![btn("Cancel", (!self.busy).then_some(Msg::FaceSettings), k.selected, k.text),
                        btn("Forget face", (!self.busy).then_some(Msg::Confirm), rgb(0xc7162b), Color::WHITE)].spacing(8));
            }
            Modal::FaceSettings => {
                let input = text_input("Current directory password", &self.pass)
                    .secure(true)
                    .padding(9);
                body = body.push(h("Face unlock", 24))
                    .push(text(if self.face_enrolled { "A face is enrolled on this computer." } else { "Enroll your face with the infrared camera first." }))
                    .push(row![btn("Enroll face", (!self.busy && !self.face_enrolled).then_some(Msg::FaceEnroll), k.selected, k.text),
                        btn("Forget face", (!self.busy && self.face_enrolled).then_some(Msg::ForgetFacePrompt), k.selected, k.text)].spacing(8))
                    .push(text("Save your directory password in the desktop keyring to unlock folders with your infrared camera. Other apps with access to your unlocked keyring may also read the saved password."))
                    .push(if self.busy { input } else { input.on_input(Msg::Pass).on_submit(Msg::Confirm) })
                    .push(text(&self.error).style(k.error))
                    .push(row![btn("Close", (!self.busy).then_some(Msg::Close), k.selected, k.text),
                        btn("Forget saved password", (!self.busy).then_some(Msg::FaceForget), k.selected, k.text),
                        btn("Enable face unlock", (!self.busy && self.face_enrolled).then_some(Msg::Confirm), k.text, k.bg)].spacing(8));
            }
            Modal::ChangePassword => {
                let password = |label, value, msg: fn(String) -> Msg| {
                    let input = text_input(label, value).secure(true).padding(9);
                    if self.busy {
                        input
                    } else {
                        input.on_input(msg).on_submit(Msg::Confirm)
                    }
                };
                body = body.push(h("Change directory password", 24))
                    .push(text("Use the current password to change the password for all enrolled directories."))
                    .push(password("Current password", &self.current_password, Msg::CurrentPassword))
                    .push(password("New password", &self.pass, Msg::Pass))
                    .push(password("Confirm new password", &self.again, Msg::Again))
                    .push(text(&self.error).style(k.error))
                    .push(row![btn("Cancel", (!self.busy).then_some(Msg::Close), k.selected, k.text),
                        btn("Change password", (!self.busy).then_some(Msg::Confirm), k.text, k.bg)].spacing(8));
            }
            Modal::Pass(mode) => {
                let (title, explanation) = match mode {
                    Mode::Startup => ("Unlock your encrypted directories", "Mount protected folders at their original paths, or recover an older archive."),
                    Mode::Decrypt => ("Unlock encrypted directories", "Enter your directory password to access your folders."),
                    Mode::Encrypt if self.c.encrypt_dirs.is_empty() || self.c.encrypt_dirs.iter().any(|d| !vault::managed(&self.p, d)) => ("Set up directory encryption", "Select folders and enter a password. Use your current password when adding to an existing set. Close apps using these folders before confirming. BeauCold retains a plaintext backup of each original for review."),
                    Mode::Encrypt => ("Lock directories", "Close apps using these directories before unmounting them."),
                };
                body = body
                    .push(h(title, 24))
                    .push(text(explanation).size(15).style(k.muted));
                if mode.decrypting() {
                    body = body.push(
                        row![
                            btn(
                                "Unlock with face",
                                (!self.busy).then_some(Msg::FaceUnlock),
                                k.selected,
                                k.text
                            ),
                            btn(
                                "Set up face unlock",
                                (!self.busy).then_some(Msg::FaceSettings),
                                k.selected,
                                k.text
                            )
                        ]
                        .spacing(8),
                    );
                }
                if *mode == Mode::Encrypt
                    && (self.c.encrypt_dirs.is_empty() || self.needs_passphrase(*mode))
                {
                    for dir in &self.c.encrypt_dirs {
                        body = body.push(mono(dir.display()));
                    }
                    if !self.busy {
                        body = body.push(
                            row![
                                text_input("~/Private", &self.dir)
                                    .on_input(Msg::Path)
                                    .on_submit(Msg::Add),
                                btn("Add directory", Some(Msg::Add), k.selected, k.text)
                            ]
                            .spacing(8),
                        );
                        if !self.dir_error.is_empty() {
                            body = body.push(text(&self.dir_error).style(k.error));
                        }
                    }
                }
                if self.needs_passphrase(*mode)
                    || (*mode == Mode::Encrypt && self.c.encrypt_dirs.is_empty())
                {
                    let mut input = text_input("Passphrase", &self.pass)
                        .style(theme::TextInput::Custom(Box::new(
                            crate::theme::EntryPaint(k),
                        )))
                        .secure(true)
                        .padding(10);
                    if !self.busy {
                        input = input.on_input(Msg::Pass).on_submit(Msg::Confirm)
                    }
                    body = body.push(input);
                    if !mode.decrypting() {
                        let mut confirm = text_input("Confirm passphrase", &self.again)
                            .style(theme::TextInput::Custom(Box::new(
                                crate::theme::EntryPaint(k),
                            )))
                            .secure(true)
                            .padding(10);
                        if !self.busy {
                            confirm = confirm.on_input(Msg::Again).on_submit(Msg::Confirm)
                        }
                        body = body.push(confirm)
                    }
                }
                if !self.error.is_empty() {
                    body = body.push(text(&self.error).style(k.error).size(14))
                }
                if self.busy {
                    body = body.push(
                        text(if mode.decrypting() {
                            "Opening protected folders…"
                        } else {
                            "Closing directories…"
                        })
                        .style(k.warning),
                    )
                }
                body = body.push(
                    row![
                        space(),
                        btn(
                            if *mode == Mode::Startup {
                                "Skip for Now"
                            } else {
                                "Cancel"
                            },
                            (!self.busy).then_some(Msg::Close),
                            k.selected,
                            k.text
                        ),
                        btn(
                            "Confirm",
                            (!self.busy).then_some(Msg::Confirm),
                            rgb(0x109b26),
                            Color::WHITE
                        )
                    ]
                    .spacing(8),
                )
            }
        }
        let panel = container(pane(k, body))
            .padding(24)
            .max_width(580)
            .style(surface(
                k.card,
                if matches!(m, Modal::Threat(..)) {
                    rgb(0xe95420)
                } else {
                    k.border
                },
                10.,
            ));
        let f = (self.opened.elapsed().as_secs_f32() / 0.16).min(1.);
        container(panel)
            .padding(20)
            .width(Length::Fill)
            .height(Length::Fill)
            .center_x()
            .center_y()
            .style(surface(
                Color::from_rgba8(12, 12, 14, 0.72 * f),
                Color::TRANSPARENT,
                0.,
            ))
            .into()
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
            face_enrolled: false,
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
            self.theme_name().into(),
            theme::Palette {
                background: k.bg,
                text: k.text,
                primary: rgb(0xe95420),
                success: rgb(0x109b26),
                danger: rgb(0xc7162b),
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
                iced::Event::Keyboard(iced::keyboard::Event::KeyPressed {
                    key: iced::keyboard::Key::Named(iced::keyboard::key::Named::Escape),
                    ..
                }) => Some(Msg::Close),
                _ => None,
            }),
            if self.modal.is_some() && self.opened.elapsed() < Duration::from_millis(190) {
                iced::time::every(Duration::from_millis(20)).map(|_| Msg::Frame)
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
                        let message = format!(
                            "Version {} · build {} available",
                            release.version, release.build
                        );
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
                    self.update_status = "Downloading and verifying SHA-256…".into();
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
                self.tab = t;
                self.notice.clear()
            }
            Msg::Theme => {
                self.c.theme = match self.c.theme {
                    ThemeMode::System => ThemeMode::Dark,
                    ThemeMode::Dark => ThemeMode::Light,
                    ThemeMode::Light => ThemeMode::System,
                };
                if self.c.theme == ThemeMode::System {
                    self.system_theme = system_theme();
                }
                self.save();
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
                };
                self.c.sync_preset_from_toggles();
                self.notice = "Save changes in Settings.".into();
                if !self.c.auto_alert_modal {
                    self.pending.clear()
                }
            }
            Msg::Preset(p) => {
                self.c.apply_preset(p);
                self.notice = "Preset applied. Save settings to keep it.".into();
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
                self.count = vault::count(&self.p);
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
                        self.entry(detail.clone());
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
                let current: BTreeSet<Sharer> = scan.found.into_iter().collect();
                let previous = std::mem::replace(&mut self.sharers, current);
                for gone in previous.difference(&self.sharers) {
                    let detail =
                        format!("{} stopped ({}, pid {})", gone.tool, gone.program, gone.pid);
                    self.feed.push_front(format!(
                        "[{}] {detail}",
                        chrono::Local::now().format("%H:%M:%S")
                    ));
                    let _ = self.audit.log_event("sharing_program_stopped", &detail);
                }
                self.feed.truncate(500);
                let fresh: Vec<_> = self.sharers.difference(&previous).cloned().collect();
                let mut notifications = Vec::new();
                for sharer in fresh {
                    let detail = sharer.detail();
                    self.entry(detail.clone());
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
                if !self.c.monitoring || !self.tcp_enabled() {
                    return Command::none();
                }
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
                    self.entry(detail.clone());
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
                self.entry(format!("Simulated · {}", peer.detail()));
                self.open(Modal::Threat(
                    peer,
                    chrono::Local::now().format("%F  %T").to_string(),
                ))
            }
            Msg::Clear => self.feed.clear(),
            Msg::Close => {
                if !self.busy {
                    self.next()
                }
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
                self.count = vault::count(&self.p);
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
        let k = Colors::new(self.appearance());
        let active = self.active();
        let signal = if active { k.positive } else { k.warning };
        let accent = rgb(if active { 0x109b26 } else { 0xe95420 });
        let dot = container(Space::new(7, 7)).style(surface(accent, accent, 4.));
        let pill = container(
            row![
                dot,
                h(
                    if active && self.limited_coverage() {
                        "Limited coverage"
                    } else if active {
                        "Active"
                    } else {
                        "Off"
                    },
                    13
                )
                .style(signal)
            ]
            .spacing(6)
            .align_items(Alignment::Center),
        )
        .padding([4, 12])
        .style(surface(
            if self.appearance() == ThemeMode::Dark {
                if active {
                    rgb(0x223b29)
                } else {
                    rgb(0x423123)
                }
            } else if active {
                rgb(0xe1f2e5)
            } else {
                rgb(0xffeedb)
            },
            accent,
            20.,
        ));
        let header = row![
            container(pill).width(Length::Fill),
            column![
                h("BeauCold", 21),
                text("Desktop Security & Encrypted Directories")
                    .size(13)
                    .style(k.muted)
            ]
            .align_items(Alignment::Center),
            container(btn(self.theme_name(), Some(Msg::Theme), k.selected, k.text))
                .width(Length::Fill)
                .align_x(alignment::Horizontal::Right)
        ]
        .align_items(Alignment::Center);
        let header = container(header)
            .padding([10, 18])
            .width(Length::Fill)
            .style(surface(k.header, k.border, 0.));
        let mut menu = Column::new().spacing(6);
        for (tab, name) in [
            (Tab::Monitor, "Connection monitor"),
            (Tab::Vault, "Encrypted Directories"),
            (Tab::Settings, "Settings"),
        ] {
            let selected = tab == self.tab;
            let bar = container(Space::new(4, 27)).style(surface(
                if selected {
                    rgb(0xe95420)
                } else {
                    Color::TRANSPARENT
                },
                Color::TRANSPARENT,
                2.,
            ));
            let content = row![bar, h(name, 15)]
                .spacing(9)
                .align_items(Alignment::Center);
            menu = menu.push(
                button(content)
                    .padding([5, 4])
                    .width(Length::Fill)
                    .on_press(Msg::Tab(tab))
                    .style(theme::Button::Custom(Box::new(Paint(
                        if selected { k.selected } else { k.header },
                        if selected { k.text } else { k.muted },
                    )))),
            );
        }
        menu = menu.push(Space::with_height(Length::Fill)).push(btn(
            "Quit BeauCold",
            (!self.busy).then_some(Msg::Quit),
            k.selected,
            k.text,
        ));
        let sidebar = container(menu)
            .width(220)
            .height(Length::Fill)
            .padding([20, 12])
            .style(surface(k.header, k.border, 0.));
        let (title, content) = match self.tab {
            Tab::Monitor => ("Connection monitor", self.monitor(k)),
            Tab::Vault => ("Encrypted Directories", self.vault(k)),
            Tab::Settings => ("Settings", self.settings(k)),
        };
        let mut page = column![h(title, 29), content]
            .spacing(14)
            .padding([16, 0, 18, 4]);
        if !self.notice.is_empty() {
            page = page.push(text(&self.notice).size(14).style(k.warning))
        }
        let main = row![
            sidebar,
            pane(k, page).width(Length::Fill).height(Length::Fill)
        ]
        .padding([0, 10, 0, 0])
        .spacing(16)
        .height(Length::Fill);
        let base: El = container(column![header, main])
            .width(Length::Fill)
            .height(Length::Fill)
            .style(surface(k.bg, k.bg, 0.))
            .into();
        match &self.modal {
            Some(m) => Element::new(Layers {
                base,
                dialog: self.dialog(k, m),
            }),
            None => base,
        }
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

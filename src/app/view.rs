//! The macOS-style interface: title bar, sidebar, Monitor, Vault, Settings and sheets.
//!
//! Animations are pure functions of time: each frame reads `App::clock` (or an
//! event's own timestamp) and derives sizes, colors and offsets from it.
use super::{
    halo, qr, story, App, FaceCheck, FeedItem, Guide, Modal, Msg, PhoneFill, PhoneRun, PhoneStep,
    Setup, Switch,
};
use crate::{
    icons::{icon, Icon},
    layers::Layers,
    theme::{
        alpha, boxed, fill, ui_font, BarPaint, Btn, ButtonPaint, Colors, EntryPaint, Rail,
        SwitchPaint,
    },
};
use beaucold::{
    cli::Tab,
    config::{SecurityPreset, ThemeMode},
    vault::{self, Mode},
};
use iced::{
    alignment,
    font::Weight,
    mouse, theme,
    widget::{
        button, column, container, image, mouse_area, progress_bar, row, scrollable, text,
        text_input, toggler, Column, Row, Space,
    },
    Alignment, Color, Element, Length,
};
use std::time::Instant;

type El<'a> = Element<'a, Msg>;

/// One detector tile: which detector, its icon, name, detail line, its
/// on/off switch (state and key, if it has one), and whether it is active.
type TileSpec<'a> = (
    Detector,
    Icon,
    &'a str,
    String,
    Option<(bool, Switch)>,
    bool,
);

const SIDEBAR: f32 = 200.;
const BAR: f32 = 38.;

/// Which tile an alert belongs to, so that tile can flash.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Detector {
    Programs,
    Vnc,
    Tools,
    Sessions,
    Ssh,
    Rdp,
    Custom,
    Screenshots,
    Devices,
}

impl Detector {
    pub fn for_protocol(protocol: &str) -> Self {
        match protocol {
            "VNC" | "Reverse VNC" => Detector::Vnc,
            "SSH" => Detector::Ssh,
            "RDP" => Detector::Rdp,
            "Custom TCP" => Detector::Custom,
            _ => Detector::Tools,
        }
    }
}

fn ease_out(x: f32) -> f32 {
    1. - (1. - x.clamp(0., 1.)).powi(3)
}

fn since(t: Instant, span: f32) -> f32 {
    (t.elapsed().as_secs_f32() / span).min(1.)
}

fn label(s: impl ToString, size: u16, color: Color) -> iced::widget::Text<'static> {
    text(s.to_string()).size(size).style(color)
}

fn strong(s: impl ToString, size: u16, color: Color) -> iced::widget::Text<'static> {
    label(s, size, color).font(ui_font(Weight::Semibold))
}

fn mono(s: impl ToString, color: Color) -> iced::widget::Text<'static> {
    text(s.to_string())
        .size(12)
        .style(color)
        .font(iced::Font::with_name("DejaVu Sans Mono"))
}

fn fill_w() -> Space {
    Space::with_width(Length::Fill)
}

fn hline(k: Colors) -> El<'static> {
    container(Space::new(Length::Fill, 1))
        .style(fill(k.separator, 0.))
        .into()
}

fn btn<'a>(
    k: Colors,
    kind: Btn,
    glyph: Option<Icon>,
    s: &str,
    msg: Option<Msg>,
) -> iced::widget::Button<'a, Msg> {
    let fg = match kind {
        Btn::Primary | Btn::Destructive => Color::WHITE,
        _ => k.text,
    };
    let mut content = Row::new().spacing(5).align_items(Alignment::Center);
    if let Some(g) = glyph {
        content = content.push(icon(g, 13).style(fg));
    }
    if !s.is_empty() {
        content = content.push(text(s.to_owned()).size(13));
    }
    button(content)
        .on_press_maybe(msg)
        .padding([4, 12])
        .style(theme::Button::Custom(Box::new(ButtonPaint(k, kind))))
}

fn switch<'a>(k: Colors, on: bool, size: u16, f: impl Fn(bool) -> Msg + 'a) -> El<'a> {
    toggler(None, on, f)
        .size(size)
        .width(Length::Shrink)
        .style(theme::Toggler::Custom(Box::new(SwitchPaint(k))))
        .into()
}

fn field<'a>(k: Colors, placeholder: &str, value: &str) -> text_input::TextInput<'a, Msg> {
    text_input(placeholder, value)
        .size(13)
        .padding([5, 8])
        .style(theme::TextInput::Custom(Box::new(EntryPaint(k))))
}

fn segmented<'a>(k: Colors, options: Vec<(&'static str, Msg, bool)>) -> El<'a> {
    let mut r = Row::new().spacing(2);
    for (name, msg, on) in options {
        r = r.push(
            button(text(name).size(12))
                .padding([3, 12])
                .on_press(msg)
                .style(theme::Button::Custom(Box::new(ButtonPaint(
                    k,
                    Btn::Segment(on),
                )))),
        );
    }
    container(r).padding(2).style(fill(k.track, 7.)).into()
}

/// Section caption above a grouped list.
fn caption<'a>(k: Colors, s: &str) -> El<'a> {
    container(strong(s, 12, k.secondary)).padding([0, 4]).into()
}

/// A rounded grouped list, with hairlines between rows.
fn group<'a>(k: Colors, rows: Vec<El<'a>>) -> El<'a> {
    let mut col = Column::new();
    let n = rows.len();
    for (i, r) in rows.into_iter().enumerate() {
        col = col.push(r);
        if i + 1 < n {
            col = col.push(container(hline(k)).padding([0, 0, 0, 12]));
        }
    }
    container(col)
        .width(Length::Fill)
        .style(fill(k.group, 10.))
        .into()
}

fn setting<'a>(k: Colors, name: &str, detail: Option<String>, control: El<'a>) -> El<'a> {
    let mut left = Column::new().spacing(2).push(label(name, 13, k.text));
    if let Some(d) = detail {
        left = left.push(label(d, 11, k.secondary));
    }
    row![left.width(Length::Fill), control]
        .spacing(10)
        .align_items(Alignment::Center)
        .padding([8, 12])
        .into()
}

fn dot(c: Color, size: f32) -> El<'static> {
    container(Space::new(size, size))
        .style(fill(c, size / 2.))
        .into()
}

/// A circle of `size`, centered in a `frame` square.
fn circle<'a>(frame: f32, size: f32, inner: El<'a>, look: container::Appearance) -> El<'a> {
    container(
        container(inner)
            .width(size)
            .height(size)
            .center_x()
            .center_y()
            .style(look),
    )
    .width(frame)
    .height(frame)
    .center_x()
    .center_y()
    .into()
}

impl App {
    fn k(&self) -> Colors {
        Colors::new(self.appearance())
    }

    fn t(&self) -> f32 {
        self.clock.elapsed().as_secs_f32()
    }

    pub(super) fn render(&self) -> El<'_> {
        let k = self.k();
        let (title, page) = match self.tab {
            Tab::Monitor => ("Monitor", self.monitor(k)),
            Tab::Vault => ("Vault", self.vault(k)),
            Tab::Settings => ("Settings", self.settings(k)),
        };
        let slide = (1. - ease_out(since(self.tab_changed, 0.22))) * 10.;
        let page =
            scrollable(
                container(page)
                    .width(Length::Fill)
                    .padding([16. + slide, 22., 18., 22.]),
            )
            .height(Length::Fill)
            .style(theme::Scrollable::Custom(Box::new(Rail(k))));
        let content = column![self.toolbar(k, title), hline(k), page, self.status_bar(k)]
            .width(Length::Fill)
            .height(Length::Fill);
        let content = container(content).style(fill(k.window, 0.));
        let base: El = container(row![
            self.sidebar(k),
            container(Space::new(1, Length::Fill)).style(fill(k.separator, 0.)),
            content
        ])
        .width(Length::Fill)
        .height(Length::Fill)
        .style(boxed(k.window, k.separator, 1., 0.))
        .into();
        match &self.modal {
            Some(m) => Element::new(Layers {
                base,
                dialog: self.sheet(k, m),
            }),
            None => base,
        }
    }

    fn traffic_lights(&self, k: Colors) -> El<'_> {
        let light = |color: u32, glyph: Icon, msg: Msg| -> El<'_> {
            let mark: El = if self.traffic_hover {
                icon(glyph, 9).style(alpha(Color::BLACK, 0.6)).into()
            } else {
                Space::new(0, 0).into()
            };
            button(container(mark).width(12).height(12).center_x().center_y())
                .padding(0)
                .width(12)
                .height(12)
                .on_press(msg)
                .style(theme::Button::Custom(Box::new(ButtonPaint(
                    k,
                    Btn::Light(crate::theme::rgb(color)),
                ))))
                .into()
        };
        mouse_area(
            row![
                light(0xff5f57, Icon::X, Msg::Background),
                light(0xfebc2e, Icon::Minus, Msg::Minimize),
                light(0x28c840, Icon::Plus, Msg::ToggleMaximize),
            ]
            .spacing(8),
        )
        .on_enter(Msg::TrafficHover(true))
        .on_exit(Msg::TrafficHover(false))
        .into()
    }

    fn sidebar(&self, k: Colors) -> El<'_> {
        let top = mouse_area(
            container(self.traffic_lights(k))
                .width(Length::Fill)
                .height(BAR)
                .padding([0, 14])
                .center_y(),
        )
        .on_press(Msg::TitlePress);
        let mut nav = Column::new().spacing(2).padding([6, 10]);
        nav = nav.push(container(strong("BeauCold", 11, k.tertiary)).padding([4, 8]));
        for (tab, glyph, name) in [
            (Tab::Monitor, Icon::Radar, "Monitor"),
            (Tab::Vault, Icon::Lock, "Vault"),
            (Tab::Settings, Icon::Settings, "Settings"),
        ] {
            let on = self.tab == tab;
            let fg = if on { Color::WHITE } else { k.text };
            let mut item = row![
                icon(glyph, 16).style(if on { Color::WHITE } else { k.accent }),
                text(name).size(13).style(fg),
                fill_w(),
            ]
            .spacing(8)
            .align_items(Alignment::Center);
            if tab == Tab::Monitor && self.unseen > 0 {
                item = item.push(
                    container(strong(self.unseen.min(99), 11, Color::WHITE))
                        .padding([1, 6])
                        .style(fill(k.danger, 8.)),
                );
            }
            nav = nav.push(
                button(item)
                    .width(Length::Fill)
                    .padding([5, 8])
                    .on_press(Msg::Tab(tab))
                    .style(theme::Button::Custom(Box::new(ButtonPaint(
                        k,
                        Btn::Nav(on),
                    )))),
            );
        }
        let footer = row![
            icon(Icon::Snowflake, 20).style(k.accent),
            column![
                strong("BeauCold", 12, k.text),
                label(
                    format!("Version {}", beaucold::updates::installed()),
                    11,
                    k.secondary
                )
            ]
            .spacing(1)
        ]
        .spacing(8)
        .align_items(Alignment::Center)
        .padding([12, 18]);
        container(column![top, nav, Space::with_height(Length::Fill), footer])
            .width(SIDEBAR)
            .height(Length::Fill)
            .style(fill(k.sidebar, 0.))
            .into()
    }

    fn toolbar(&self, k: Colors, title: &str) -> El<'_> {
        let (color, state) = if !self.active() {
            (k.tertiary, "Paused".to_string())
        } else if self.unseen > 0 {
            (
                k.danger,
                format!(
                    "{} alert{}",
                    self.unseen,
                    if self.unseen == 1 { "" } else { "s" }
                ),
            )
        } else if self.log_unread > 0 {
            // Something new was written down: just the dot says so.
            (k.danger, "Watching".into())
        } else if self.limited_coverage() {
            (k.warning, "Limited coverage".into())
        } else {
            (k.success, "Watching".into())
        };
        mouse_area(
            container(
                row![
                    strong(title, 13, k.text),
                    fill_w(),
                    // The status dot opens the detailed log.
                    mouse_area(
                        row![dot(color, 7.), label(state, 12, k.secondary)]
                            .spacing(7)
                            .align_items(Alignment::Center),
                    )
                    // Only while red: new entries are waiting.
                    .on_press(if self.log_unread > 0 {
                        Msg::ShowLog
                    } else {
                        Msg::Frame
                    })
                    // A pointer only when there's something to open.
                    .interaction(if self.log_unread > 0 {
                        mouse::Interaction::Pointer
                    } else {
                        mouse::Interaction::Idle
                    }),
                ]
                .spacing(7)
                .align_items(Alignment::Center),
            )
            .width(Length::Fill)
            .height(BAR)
            .padding([0, 16])
            .center_y(),
        )
        .on_press(Msg::TitlePress)
        .into()
    }

    fn status_bar(&self, k: Colors) -> El<'_> {
        let note: El = if self.notice.is_empty() {
            Space::new(0, 0).into()
        } else {
            row![
                icon(Icon::InfoCircle, 12).style(k.secondary),
                label(&self.notice, 11, k.secondary)
            ]
            .spacing(5)
            .align_items(Alignment::Center)
            .into()
        };
        let grip = mouse_area(container(icon(Icon::Resize, 12).style(k.tertiary)).padding([4, 6]))
            .on_press(Msg::StartResize)
            .interaction(mouse::Interaction::Grab);
        container(row![note, fill_w(), grip].align_items(Alignment::Center))
            .width(Length::Fill)
            .padding([2, 4, 2, 16])
            .into()
    }

    // ---------------------------------------------------------------- Monitor

    fn monitor(&self, k: Colors) -> El<'_> {
        column![
            self.hero(k),
            caption(k, "Detectors"),
            self.tiles(k),
            self.activity(k),
        ]
        .spacing(12)
        .into()
    }

    fn orb(&self, k: Colors, color: Color, glyph: Icon, hot: bool) -> El<'_> {
        const FRAME: f32 = 96.;
        let t = self.t();
        let breathe = if self.active() {
            let period = if hot { 0.8 } else { 4. };
            1. + 0.06 * (t / period * std::f32::consts::TAU).sin()
        } else {
            1.
        };
        let size = 60. * breathe;
        let core = circle(
            FRAME,
            size,
            icon(glyph, 22).style(color).into(),
            boxed(k.tint(color), color, 2., size / 2.),
        );
        if !self.active() {
            return core;
        }
        // Two sonar rings, half a cycle apart, growing and fading out.
        let cycle = if hot { 1. } else { 3. };
        let ring = |offset: f32| {
            let p = ((t + offset * cycle) / cycle).fract();
            let size = 60. + (FRAME - 62.) * p;
            circle(
                FRAME,
                size,
                Space::new(0, 0).into(),
                boxed(
                    Color::TRANSPARENT,
                    alpha(color, (1. - p) * 0.55),
                    1.5,
                    size / 2.,
                ),
            )
        };
        // Layers fills whatever it is given, so pin it to the orb's frame.
        container(Element::new(Layers {
            base: Element::new(Layers {
                base: ring(0.),
                dialog: ring(0.5),
            }),
            dialog: core,
        }))
        .width(FRAME)
        .height(FRAME)
        .into()
    }

    fn hero(&self, k: Colors) -> El<'_> {
        let hot = self.unseen > 0;
        let (color, glyph, title, detail) = if !self.active() {
            (
                k.tertiary,
                Icon::Pause,
                "Monitoring is paused".to_string(),
                "Turn monitoring back on to get alerts.".to_string(),
            )
        } else if hot {
            (
                k.danger,
                Icon::AlertTriangle,
                "Someone may be watching".to_string(),
                self.last_alert.clone().unwrap_or_default(),
            )
        } else {
            let on = [
                self.c.watch_processes,
                self.c.watch_vnc,
                self.c.watch_tools,
                self.c.watch_sessions,
                self.c.watch_ssh,
                self.c.watch_rdp,
            ]
            .iter()
            .filter(|v| **v)
            .count()
                + usize::from(!self.c.custom_ports.is_empty());
            let checked = self
                .last_check
                .map(|t| format!(" · checked {}s ago", t.elapsed().as_secs()))
                .unwrap_or_default();
            let coverage = if self.limited_coverage() {
                " · limited coverage"
            } else {
                ""
            };
            (
                k.accent,
                Icon::Eye,
                "Your post is quiet".to_string(),
                format!("{on} detectors on{checked}{coverage}"),
            )
        };
        let mut actions = Column::new().spacing(6).align_items(Alignment::End);
        if hot {
            actions = actions.push(btn(
                k,
                Btn::Primary,
                Some(Icon::Check),
                "Mark as seen",
                Some(Msg::Ack),
            ));
        }
        actions = actions.push(if self.c.monitoring {
            btn(
                k,
                Btn::Push,
                Some(Icon::Pause),
                "Pause",
                Some(Msg::Toggle(Switch::Monitoring, false)),
            )
        } else {
            btn(
                k,
                Btn::Primary,
                Some(Icon::Play),
                "Resume",
                Some(Msg::Toggle(Switch::Monitoring, true)),
            )
        });
        actions = actions.push(btn(k, Btn::Plain, None, "Test alert", Some(Msg::Simulate)));
        container(
            row![
                self.orb(k, color, glyph, hot),
                column![
                    strong(title, 19, k.text),
                    label(detail, 12, if hot { k.danger } else { k.secondary })
                ]
                .spacing(3)
                .width(Length::Fill),
                actions,
            ]
            .spacing(16)
            .align_items(Alignment::Center),
        )
        .padding([10, 16, 10, 8])
        .width(Length::Fill)
        .style(fill(k.group, 12.))
        .into()
    }

    fn tiles(&self, k: Colors) -> El<'_> {
        let tcp_down = self.tcp_unavailable();
        let custom = match self.c.custom_ports.len() {
            0 => "None yet".to_string(),
            1 => "1 port".to_string(),
            n => format!("{n} ports"),
        };
        let specs: Vec<TileSpec> = vec![
            (
                Detector::Programs,
                Icon::ScreenShare,
                "Programs",
                if self.processes_hidden {
                    "Only your own programs".into()
                } else {
                    "Screen-sharing apps".into()
                },
                Some((self.c.watch_processes, Switch::Processes)),
                self.processes_unavailable || self.processes_hidden,
            ),
            (
                Detector::Vnc,
                Icon::Desktop,
                "VNC",
                "5900–5999 · reverse 5500".into(),
                Some((self.c.watch_vnc, Switch::Vnc)),
                tcp_down,
            ),
            (
                Detector::Tools,
                Icon::School,
                "Remote tools",
                "Veyon · Epoptes · more".into(),
                Some((self.c.watch_tools, Switch::Tools)),
                tcp_down,
            ),
            (
                Detector::Sessions,
                Icon::Users,
                "Sessions",
                "Remote logins and other accounts".into(),
                Some((self.c.watch_sessions, Switch::Sessions)),
                self.sessions_unavailable,
            ),
            (
                Detector::Ssh,
                Icon::Terminal,
                "SSH",
                if self.c.allow_github_ssh {
                    "Port 22 · GitHub allowed".into()
                } else {
                    "Port 22".into()
                },
                Some((self.c.watch_ssh, Switch::Ssh)),
                tcp_down,
            ),
            (
                Detector::Rdp,
                Icon::World,
                "RDP",
                "Port 3389".into(),
                Some((self.c.watch_rdp, Switch::Rdp)),
                tcp_down,
            ),
            (
                Detector::Devices,
                Icon::Headset,
                "Camera & mic",
                match (self.camera_in_use, self.microphone_in_use) {
                    (true, true) => "Both on now".into(),
                    (true, false) => "Camera on now".into(),
                    (false, true) => "Microphone on now".into(),
                    (false, false) => "Off".into(),
                },
                Some((self.c.device_alerts, Switch::Devices)),
                false,
            ),
            (
                Detector::Screenshots,
                Icon::Eye,
                "Screenshots",
                if self.screenshots_unavailable {
                    "Not available here".into()
                } else {
                    "Pictures of your screen".into()
                },
                Some((self.c.screenshot_alerts, Switch::Screenshots)),
                self.screenshots_unavailable,
            ),
            (
                Detector::Custom,
                Icon::Plug,
                "Custom ports",
                custom,
                None,
                tcp_down,
            ),
        ];
        let mut grid = Column::new().spacing(8);
        let mut line = Row::new().spacing(8);
        let count = specs.len();
        for (i, (det, glyph, name, detail, toggle, limited)) in specs.into_iter().enumerate() {
            line = line.push(self.tile(k, det, glyph, name, detail, toggle, limited));
            if i % 4 == 3 || i + 1 == count {
                for _ in (i % 4)..3 {
                    line = line.push(Space::with_width(Length::FillPortion(1)));
                }
                grid = grid.push(line);
                line = Row::new().spacing(8);
            }
        }
        grid.into()
    }

    #[allow(clippy::too_many_arguments)]
    fn tile<'a>(
        &'a self,
        k: Colors,
        det: Detector,
        glyph: Icon,
        name: &str,
        detail: String,
        toggle: Option<(bool, Switch)>,
        limited: bool,
    ) -> El<'a> {
        let on = self.c.monitoring && toggle.map_or(!self.c.custom_ports.is_empty(), |(v, _)| v);
        let flash = self
            .flash
            .filter(|(d, _)| *d == det)
            .map(|(_, at)| at.elapsed().as_secs_f32())
            .filter(|e| *e < 2.5);
        let idle_fg = if on { k.text } else { k.tertiary };
        let (bg, edge, fg) = match flash {
            Some(_) => (k.tint(k.danger), k.danger, k.danger),
            None => (k.group, Color::TRANSPARENT, idle_fg),
        };
        let control: El = match toggle {
            Some((v, key)) => switch(k, v, 14, move |b| Msg::Toggle(key, b)),
            None => btn(
                k,
                Btn::Plain,
                Some(Icon::ChevronRight),
                "",
                Some(Msg::Tab(Tab::Settings)),
            )
            .padding([0, 2])
            .into(),
        };
        let detail_color = if flash.is_some() {
            k.danger
        } else if limited && on {
            k.warning
        } else {
            k.secondary
        };
        let body = column![
            row![
                icon(glyph, 15).style(if on { k.accent } else { k.tertiary }),
                strong(name, 13, fg),
                fill_w(),
                control
            ]
            .spacing(6)
            .align_items(Alignment::Center),
            label(
                if limited && on && flash.is_none() {
                    format!("{detail} · limited")
                } else {
                    detail
                },
                11,
                detail_color
            ),
        ]
        .spacing(6);
        let card = container(body)
            .width(Length::Fill)
            .height(64)
            .padding([10, 11])
            .style(boxed(bg, edge, 1.5, 10.));
        // Shake briefly when this detector raises an alert.
        let x = match flash {
            Some(e) if e < 0.8 => (e * 45.).sin() * 3. * (1. - e / 0.8),
            _ => 0.,
        };
        container(card)
            .width(Length::FillPortion(1))
            .padding([0., 3. - x, 0., 3. + x])
            .into()
    }

    fn activity(&self, k: Colors) -> El<'_> {
        let header = row![
            strong("Activity", 12, k.secondary),
            fill_w(),
            label(
                format!(
                    "{} event{}",
                    self.feed.len(),
                    if self.feed.len() == 1 { "" } else { "s" }
                ),
                12,
                k.tertiary
            ),
            btn(
                k,
                Btn::Plain,
                None,
                "Clear",
                (!self.feed.is_empty()).then_some(Msg::Clear)
            )
            .padding([0, 6]),
        ]
        .spacing(8)
        .align_items(Alignment::Center)
        .padding([0, 4]);
        let rows: Vec<El> = if self.feed.is_empty() {
            vec![container(label(
                if self.active() {
                    "No activity yet. Alerts and status changes appear here."
                } else {
                    "Monitoring is paused."
                },
                12,
                k.secondary,
            ))
            .padding([10, 12])
            .into()]
        } else {
            self.feed
                .iter()
                .take(12)
                .map(|item| self.feed_row(k, item))
                .collect()
        };
        column![header, group(k, rows)].spacing(6).into()
    }

    fn feed_row<'a>(&self, k: Colors, item: &'a FeedItem) -> El<'a> {
        let e = ease_out(since(item.born, 0.35));
        let color = if item.alert { k.danger } else { k.text };
        let r = row![
            mono(&item.time, alpha(k.secondary, e)),
            label(&item.text, 12, alpha(color, e)),
        ]
        .spacing(10)
        .align_items(Alignment::Center);
        container(r)
            .width(Length::Fill)
            .padding([6., 12., 6., 12. + (1. - e) * 16.])
            .style(fill(
                if item.alert {
                    k.tint(k.danger)
                } else {
                    Color::TRANSPARENT
                },
                0.,
            ))
            .into()
    }

    // ------------------------------------------------------------------ Vault

    fn vault(&self, k: Colors) -> El<'_> {
        let locked = self.count != Ok(0);
        let managed: Vec<bool> = self
            .c
            .encrypt_dirs
            .iter()
            .map(|d| vault::managed(&self.p, d))
            .collect();
        let state = match &self.count {
            Err(_) => "Needs attention".to_string(),
            Ok(n) if *n > 0 => format!("{n} locked"),
            Ok(_) if !self.open_dirs.is_empty() => format!("{} unlocked", self.open_dirs.len()),
            Ok(_) => "Not set up".to_string(),
        };
        let op = match &self.modal {
            Some(Modal::Pass(m)) if self.busy => Some(*m),
            _ => None,
        };
        let mut rows: Vec<El> = Vec::new();
        for (i, dir) in self.c.encrypt_dirs.iter().enumerate() {
            let is_managed = managed[i];
            let open = self.open_dirs.contains(dir);
            let missing = is_managed && !open && !dir.exists();
            let (glyph, glyph_color, status, status_color, bg) = if !is_managed {
                (
                    Icon::Folder,
                    k.secondary,
                    "Not protected yet",
                    k.warning,
                    Color::TRANSPARENT,
                )
            } else if missing {
                (
                    Icon::AlertCircle,
                    k.warning,
                    "Folder missing",
                    k.warning,
                    k.tint(k.warning),
                )
            } else if open {
                (
                    Icon::LockOpen,
                    k.secondary,
                    "Unlocked",
                    k.secondary,
                    Color::TRANSPARENT,
                )
            } else {
                (
                    Icon::Lock,
                    k.success,
                    "Locked",
                    k.success,
                    k.tint(k.success),
                )
            };
            let status = match op {
                Some(Mode::Encrypt) => "Locking…",
                Some(Mode::Decrypt | Mode::Startup) => "Unlocking…",
                None => status,
            };
            let middle: El = if op.is_some() {
                self.working_bar(k)
            } else if missing {
                label(
                    "The folder was deleted, but its encrypted files are safe. Unlocking or removing encryption brings it back.",
                    11,
                    k.secondary,
                )
                .into()
            } else {
                fill_w().into()
            };
            let remove = btn(
                k,
                Btn::Plain,
                Some(if is_managed { Icon::Trash } else { Icon::X }),
                "",
                (!self.busy && (!locked || is_managed)).then_some(Msg::Remove(i)),
            )
            .padding([2, 4]);
            rows.push(
                container(
                    row![
                        icon(glyph, 16).style(glyph_color),
                        container(mono(dir.display(), k.text)).width(Length::FillPortion(3)),
                        container(middle).width(Length::FillPortion(2)),
                        container(label(status, 12, status_color))
                            .width(90)
                            .align_x(alignment::Horizontal::Right),
                        remove,
                    ]
                    .spacing(10)
                    .align_items(Alignment::Center),
                )
                .padding([8, 12])
                .style(fill(bg, 0.))
                .into(),
            );
        }
        if rows.is_empty() {
            rows.push(
                container(label(
                    "Add a folder inside your home folder to protect it.",
                    12,
                    k.secondary,
                ))
                .padding([10, 12])
                .into(),
            );
        }
        let mut input = field(k, "~/Private", &self.dir);
        if !locked {
            input = input.on_input(Msg::Path).on_submit(Msg::Add);
        }
        let mut page = column![
            row![
                strong("Encrypted folders", 12, k.secondary),
                fill_w(),
                label(state, 12, k.tertiary)
            ]
            .padding([0, 4]),
            group(k, rows),
            row![
                input,
                btn(
                    k,
                    Btn::Push,
                    Some(Icon::Folder),
                    "Choose…",
                    (!locked && !self.choosing_folder).then_some(Msg::ChooseFolder)
                ),
                btn(
                    k,
                    Btn::Push,
                    Some(Icon::Plus),
                    "Add folder",
                    (!locked).then_some(Msg::Add)
                )
            ]
            .spacing(8)
            .align_items(Alignment::Center),
        ]
        .spacing(10);
        if !self.dir_error.is_empty() {
            page = page.push(label(&self.dir_error, 12, k.danger));
        }
        if !self.browsers.is_empty() {
            let mut list: Vec<El> = Vec::new();
            for info in &self.browsers {
                let (browser, size) = (info.browser, &info.size);
                // Its whole profile, or parts of it encrypted by hand.
                let folders = &info.folders;
                let protected = !folders.is_empty();
                let open = folders.iter().all(|f| self.open_dirs.contains(f));
                let state = if open { "unlocked" } else { "locked" };
                let (status, color) = match (protected, size) {
                    // Only part of the profile (encrypted by hand): its
                    // cookies or history may still be readable.
                    (true, _) if !info.whole => (
                        format!("Partly protected · {state}: only part of its data is encrypted"),
                        k.warning,
                    ),
                    (true, _) => (format!("Protected · {state}"), k.success),
                    (false, Some(bytes)) => (
                        format!("Not protected · {:.0} MB", *bytes as f64 / 1_048_576.0),
                        k.warning,
                    ),
                    (false, None) => ("Open it once to create its profile".to_string(), k.tertiary),
                };
                let action: El = if protected {
                    Space::new(0, 0).into()
                } else {
                    btn(
                        k,
                        Btn::Push,
                        Some(Icon::ShieldLock),
                        "Protect",
                        (!locked && size.is_some() && !self.busy)
                            .then_some(Msg::ProtectBrowser(browser.id)),
                    )
                    .into()
                };
                list.push(
                    container(
                        row![
                            icon(Icon::World, 18).style(k.accent),
                            column![strong(browser.name, 13, k.text), label(status, 12, color),]
                                .spacing(2)
                                .width(Length::Fill),
                            action,
                        ]
                        .spacing(10)
                        .align_items(Alignment::Center),
                    )
                    .padding([8, 12])
                    .into(),
                );
            }
            page = page
                .push(
                    row![
                        column![
                            strong("Browsers", 12, k.secondary),
                            label("Passwords, history and cookies", 12, k.tertiary),
                        ]
                        .spacing(1),
                        fill_w(),
                        btn(
                            k,
                            Btn::Push,
                            Some(Icon::ShieldLock),
                            "Browser setup",
                            (!self.busy).then_some(Msg::BrowserGuide(None)),
                        ),
                    ]
                    .align_items(Alignment::Center)
                    .padding([6, 4, 0, 4]),
                )
                .push(group(k, list));
        }
        if let (Some(reason), false) = (&self.helper_refused, self.installing_helper) {
            // Not "missing": a copy is there but unsafe, possibly tampered with.
            let mut banner = row![
                icon(Icon::AlertTriangle, 18).style(k.danger),
                column![
                    strong("BeauCold refused your gocryptfs copy", 13, k.text),
                    label(
                        format!("{reason}. It receives your folder password, so it must belong to you and be writable only by you. Installing replaces it with a fresh copy."),
                        12,
                        k.secondary,
                    ),
                ]
                .spacing(3)
                .width(Length::Fill),
            ]
            .spacing(10)
            .align_items(Alignment::Center);
            if self.helper_can_install {
                banner = banner.push(btn(
                    k,
                    Btn::Primary,
                    Some(Icon::Download),
                    "Install",
                    Some(Msg::InstallGocryptfs),
                ));
            }
            page = page.push(container(banner).padding(12).style(boxed(
                k.tint(k.danger),
                alpha(k.danger, 0.45),
                0.5,
                10.,
            )));
        } else if !self.helper_ready && !self.installing_helper {
            let mut banner = row![
                icon(Icon::AlertCircle, 18).style(k.warning),
                column![
                    strong("gocryptfs is not installed", 13, k.text),
                    label(
                        "Encrypted folders need gocryptfs. Install the verified official release here, or use your package manager.",
                        12,
                        k.secondary,
                    ),
                ]
                .spacing(3)
                .width(Length::Fill),
            ]
            .spacing(10)
            .align_items(Alignment::Center);
            if self.helper_can_install {
                banner = banner.push(btn(
                    k,
                    Btn::Primary,
                    Some(Icon::Download),
                    "Install",
                    Some(Msg::InstallGocryptfs),
                ));
            }
            page = page.push(container(banner).padding(12).style(boxed(
                k.tint(k.warning),
                alpha(k.warning, 0.35),
                0.5,
                10.,
            )));
        } else if self.helper_outdated {
            let ver = self
                .helper_version
                .map(|v| v.to_string())
                .unwrap_or_default();
            let (a, b, c) = vault::MIN_GOCRYPTFS_VERSION;
            let detail = match self.helper_update {
                Some(next) => format!(
                    "BeauCold recommends gocryptfs {a}.{b}.{c} or newer. Version {next} is available."
                ),
                None => format!(
                    "BeauCold recommends gocryptfs {a}.{b}.{c} or newer. Update it with your package manager."
                ),
            };
            let mut banner = row![
                icon(Icon::AlertTriangle, 18).style(k.warning),
                column![
                    strong(format!("gocryptfs {ver} is outdated"), 13, k.text),
                    label(detail, 12, k.secondary),
                ]
                .spacing(3)
                .width(Length::Fill),
            ]
            .spacing(10)
            .align_items(Alignment::Center);
            if self.helper_update.is_some() {
                let label_text = if self.installing_helper {
                    "Updating…"
                } else {
                    "Update"
                };
                banner = banner.push(btn(
                    k,
                    Btn::Primary,
                    Some(Icon::Download),
                    label_text,
                    (!self.installing_helper && !self.busy).then_some(Msg::UpdateGocryptfs),
                ));
            }
            page = page.push(container(banner).padding(12).style(boxed(
                k.tint(k.warning),
                alpha(k.warning, 0.35),
                0.5,
                10.,
            )));
        }
        for (dir, backup) in &self.backups {
            {
                page = page.push(
                    container(
                        row![
                            icon(Icon::AlertCircle, 18).style(k.warning),
                            column![
                                strong(format!("Unencrypted backup of {} still exists", dir.display()), 13, k.text),
                                label(if backup.starts_with(&self.p.local_disk) {
                                    "It's only on this computer's local disk: the school may clear it, and administrators can read it. Upload it somewhere safe, then delete it."
                                } else {
                                    "This unencrypted copy from setup is not protected: anyone who can read your home folder, including the school's administrators, can open it. Check your unlocked files, then delete it."
                                }, 12, k.secondary),
                                mono(backup.display(), k.secondary),
                            ]
                            .spacing(3)
                            .width(Length::Fill),
                            column![
                                btn(k, Btn::Push, Some(Icon::ExternalLink), "Show in Files", Some(Msg::ReviewBackup(dir.clone()))),
                                btn(k, Btn::Destructive, None, "Delete backup", Some(Msg::DeleteBackup(dir.clone()))),
                            ]
                            .spacing(6),
                        ]
                        .spacing(10)
                        .align_items(Alignment::Center),
                    )
                    .padding(12)
                    .style(boxed(k.tint(k.warning), alpha(k.warning, 0.35), 0.5, 10.)),
                );
            }
        }
        let mut actions = Row::new().spacing(8).push(fill_w());
        if locked && self.face_enrolled {
            actions = actions.push(btn(
                k,
                Btn::Push,
                Some(Icon::FaceId),
                "Unlock with face",
                (!self.busy).then_some(Msg::QuickFace),
            ));
        }
        if locked {
            actions = actions.push(btn(
                k,
                Btn::Primary,
                Some(Icon::LockOpen),
                "Unlock…",
                (!self.busy).then_some(Msg::Open(Mode::Decrypt)),
            ));
        } else if !self.c.encrypt_dirs.is_empty() {
            let label = if self.needs_passphrase(Mode::Encrypt) {
                "Protect folders…"
            } else {
                "Lock folders"
            };
            actions = actions.push(btn(
                k,
                Btn::Primary,
                Some(Icon::Lock),
                label,
                (!self.busy).then_some(Msg::Open(Mode::Encrypt)),
            ));
        }
        page.push(actions).into()
    }

    /// An indeterminate bar while a lock or unlock is running.
    fn working_bar(&self, k: Colors) -> El<'_> {
        let p = (self.t() / 1.3).fract();
        let lead = (ease_out(p) * 75.) as u16 + 1;
        let tail = 100u16.saturating_sub(lead + 24).max(1);
        container(row![
            Space::new(Length::FillPortion(lead), 4),
            container(Space::new(Length::Fill, 4))
                .width(Length::FillPortion(24))
                .style(fill(k.accent, 2.)),
            Space::new(Length::FillPortion(tail), 4),
        ])
        .style(fill(k.separator, 2.))
        .into()
    }

    // --------------------------------------------------------------- Settings

    fn settings(&self, k: Colors) -> El<'_> {
        let preset_text = match self.c.preset {
            SecurityPreset::Relaxed => "Watches everything; activity feed only, no alert dialogs.",
            SecurityPreset::Normal => {
                "Alerts for SSH, VNC, RDP, remote tools, logins and other accounts."
            }
            SecurityPreset::Strict => "The same as Normal: every detector, with alert dialogs.",
            SecurityPreset::Custom => "Your own mix of detectors.",
        };
        let preset = segmented(
            k,
            [
                ("Relaxed", SecurityPreset::Relaxed),
                ("Normal", SecurityPreset::Normal),
                ("Strict", SecurityPreset::Strict),
                ("Custom", SecurityPreset::Custom),
            ]
            .into_iter()
            .map(|(n, p)| (n, Msg::Preset(p), self.c.preset == p))
            .collect(),
        );
        let protection = group(
            k,
            vec![
                setting(k, "Security level", Some(preset_text.into()), preset),
                setting(
                    k,
                    "Monitoring",
                    Some("Watch for remote access while BeauCold runs.".into()),
                    switch(k, self.c.monitoring, 18, |v| {
                        Msg::Toggle(Switch::Monitoring, v)
                    }),
                ),
                setting(
                    k,
                    "Show alert dialogs",
                    Some("Open a dialog for each new sign of being watched.".into()),
                    switch(k, self.c.auto_alert_modal, 18, |v| {
                        Msg::Toggle(Switch::Alerts, v)
                    }),
                ),
                setting(
                    k,
                    "Allow GitHub SSH",
                    Some("Ignore outgoing port 22 to GitHub (git push/pull).".into()),
                    switch(k, self.c.allow_github_ssh, 18, |v| {
                        Msg::Toggle(Switch::GitHubSsh, v)
                    }),
                ),
                setting(
                    k,
                    "Camera and microphone alerts",
                    Some("Warn when the camera or microphone turns on, even if its light stays off. You can leave it running.".into()),
                    switch(k, self.c.device_alerts, 18, |v| {
                        Msg::Toggle(Switch::Devices, v)
                    }),
                ),
                setting(
                    k,
                    "Screenshot alerts",
                    Some(if self.screenshots_unavailable {
                        "Not available on this desktop (needs X11 with RECORD).".into()
                    } else {
                        "Warn when a program takes a picture of your screen. X11 can't block screenshots, so BeauCold tells you instead.".into()
                    }),
                    switch(k, self.c.screenshot_alerts, 18, |v| {
                        Msg::Toggle(Switch::Screenshots, v)
                    }),
                ),
            ],
        );

        let mut port_rows: Vec<El> = Vec::new();
        for (port, name) in &self.c.custom_ports {
            port_rows.push(setting(
                k,
                &format!("Port {port}"),
                Some(name.clone()),
                btn(k, Btn::Plain, Some(Icon::X), "", Some(Msg::DropRule(*port)))
                    .padding([2, 4])
                    .into(),
            ));
        }
        port_rows.push(
            row![
                field(k, "Port", &self.rule_port)
                    .on_input(Msg::RulePort)
                    .on_submit(Msg::SaveRule)
                    .width(80),
                field(k, "Label, like Lab display", &self.rule_label)
                    .on_input(Msg::RuleLabel)
                    .on_submit(Msg::SaveRule),
                btn(
                    k,
                    Btn::Push,
                    Some(Icon::Plus),
                    "Add port",
                    Some(Msg::SaveRule)
                ),
            ]
            .spacing(6)
            .align_items(Alignment::Center)
            .padding([8, 12])
            .into(),
        );

        let any_managed = self
            .c
            .encrypt_dirs
            .iter()
            .any(|d| vault::managed(&self.p, d));
        let helper_controls: El = if self.installing_helper {
            let text = if self.helper_updating {
                "Updating…"
            } else {
                "Installing…"
            };
            btn(k, Btn::Push, None, text, None).into()
        } else if !self.helper_ready {
            btn(k, Btn::Push, None, "Install", Some(Msg::InstallGocryptfs)).into()
        } else if self.helper_update.is_some() {
            let kind = if self.helper_outdated {
                Btn::Primary
            } else {
                Btn::Push
            };
            let update_btn = btn(
                k,
                kind,
                Some(Icon::Download),
                "Update",
                (!self.busy).then_some(Msg::UpdateGocryptfs),
            );
            let setup_btn = btn(
                k,
                Btn::Push,
                None,
                "Set up folders",
                Some(Msg::InstallGocryptfs),
            );
            row![update_btn, setup_btn].spacing(6).into()
        } else {
            btn(
                k,
                Btn::Push,
                None,
                "Set up folders",
                Some(Msg::InstallGocryptfs),
            )
            .into()
        };
        let helper_sub = if self.helper_ready
            || self.installing_helper
            || self.helper_refused.is_some()
            || self.helper_status.starts_with("Installation failed")
            || self.helper_status.starts_with("Update failed")
        {
            self.helper_status.clone()
        } else {
            "Not installed. Encrypted folders need it.".into()
        };
        let encryption = group(
            k,
            vec![
                setting(k, "gocryptfs", Some(helper_sub), helper_controls),
                setting(
                    k,
                    "Face unlock",
                    Some(if self.face_enrolled {
                        "Face enrolled".into()
                    } else {
                        "Not set up".into()
                    }),
                    btn(
                        k,
                        Btn::Push,
                        Some(Icon::FaceId),
                        if self.face_enrolled {
                            "Manage…"
                        } else {
                            "Set up…"
                        },
                        (!self.busy).then_some(if self.face_enrolled {
                            Msg::FaceSettings
                        } else {
                            Msg::FaceSetup
                        }),
                    )
                    .into(),
                ),
                setting(
                    k,
                    "Phone unlock",
                    Some(if self.phone_enrolled {
                        "On: approve on your phone instead of typing your password".into()
                    } else {
                        "Use your phone as a security key".into()
                    }),
                    if self.phone_enrolled {
                        btn(
                            k,
                            Btn::Push,
                            Some(Icon::Key),
                            "Turn off…",
                            (!self.busy).then_some(Msg::PhoneRemove),
                        )
                    } else {
                        btn(
                            k,
                            Btn::Push,
                            Some(Icon::Key),
                            "Set up…",
                            (!self.busy).then_some(Msg::PhoneSetup),
                        )
                    }
                    .into(),
                ),
                setting(
                    k,
                    "Folder password",
                    Some("Changes the password for every encrypted folder.".into()),
                    btn(
                        k,
                        Btn::Push,
                        Some(Icon::Key),
                        "Change…",
                        (self.helper_ready && any_managed && !self.installing_helper)
                            .then_some(Msg::ChangePassword),
                    )
                    .into(),
                ),
                setting(
                    k,
                    "Remove all encryption",
                    Some(
                        "Turns every encrypted folder back into normal files. Needs your password."
                            .into(),
                    ),
                    btn(
                        k,
                        Btn::Push,
                        Some(Icon::LockOpen),
                        "Remove all…",
                        (any_managed && self.helper_ready && !self.busy)
                            .then_some(Msg::RemoveAllPrompt),
                    )
                    .into(),
                ),
                setting(
                    k,
                    "Erase vault",
                    Some("Forgot your password? Deletes all encrypted files for good.".into()),
                    btn(
                        k,
                        Btn::Destructive,
                        Some(Icon::Trash),
                        "Erase…",
                        ((any_managed || self.count != Ok(0)) && !self.busy)
                            .then_some(Msg::ErasePrompt),
                    )
                    .into(),
                ),
            ],
        );

        let appearance = segmented(
            k,
            [
                ("Auto", ThemeMode::System),
                ("Light", ThemeMode::Light),
                ("Dark", ThemeMode::Dark),
            ]
            .into_iter()
            .map(|(n, m)| (n, Msg::SetTheme(m), self.c.theme == m))
            .collect(),
        );
        // The details (versions, notes, progress) are in the pop-up, where
        // long version numbers have room.
        let (update_text, update_style) = if self.update_release.is_some() {
            ("A new version is ready", Btn::Primary)
        } else {
            ("Signed releases only", Btn::Push)
        };
        let update_buttons = btn(
            k,
            update_style,
            Some(Icon::Refresh),
            "Updates…",
            Some(Msg::ShowUpdates),
        );
        let general = group(
            k,
            vec![
                setting(k, "Appearance", None, appearance),
                setting(
                    k,
                    "Software update",
                    Some(update_text.into()),
                    update_buttons.into(),
                ),
                setting(
                    k,
                    "Logs for a bug report",
                    Some("Saves BeauCold's version, system details and all its activity to a file in Downloads, and opens it in your text editor.".into()),
                    btn(k, Btn::Push, Some(Icon::Download), "Save…", Some(Msg::BugReport)).into(),
                ),
                setting(
                    k,
                    "Quit BeauCold",
                    Some("Monitoring stops until you open it again.".into()),
                    btn(
                        k,
                        Btn::Push,
                        Some(Icon::Power),
                        "Quit",
                        (!self.busy).then_some(Msg::Quit),
                    )
                    .into(),
                ),
            ],
        );
        column![
            caption(k, "Protection"),
            protection,
            caption(k, "Detection"),
            group(k, port_rows),
            caption(k, "Encryption"),
            encryption,
            caption(k, "General"),
            general,
        ]
        .spacing(8)
        .into()
    }

    // ----------------------------------------------------------------- Sheets

    fn sheet(&self, k: Colors, m: &Modal) -> El<'_> {
        let alert = Self::is_alert(Some(m));
        let update = matches!(m, Modal::Update);
        let log = matches!(m, Modal::DetailedLog | Modal::BrowserSetup(_));
        let phone_sheet = matches!(m, Modal::PhoneSetup(_));
        let body = match (&self.phone, m) {
            (Some(run), _) => self.phone_panel(k, run),
            (None, m) => match m {
                Modal::Threat(..)
                | Modal::Session(_)
                | Modal::Foreign(_)
                | Modal::Program(_)
                | Modal::Screenshot(_)
                | Modal::Device(..)
                | Modal::Recording(_) => {
                    let (title, detail) = self.alert_text(m).unwrap_or_default();
                    self.alert_body(k, &title, detail, Self::alert_button(m))
                }
                Modal::Update => self.update_sheet(k),
                _ => self.form(k, m),
            },
        };
        let width = if alert {
            320
        } else if update {
            440
        } else if log {
            580
        } else if phone_sheet {
            500
        } else {
            460
        };
        let pad = if alert {
            20
        } else if update {
            0
        } else {
            22
        };
        let panel = container(scrollable(body).style(theme::Scrollable::Custom(Box::new(Rail(k)))))
            .padding(pad)
            .max_width(width)
            .style(boxed(
                k.group,
                if alert {
                    alpha(k.danger, 0.6)
                } else {
                    k.separator
                },
                if alert { 1.5 } else { 0.5 },
                if phone_sheet { 18. } else { 12. },
            ));
        let e = ease_out(since(self.opened, 0.22));
        container(panel)
            .width(Length::Fill)
            .height(Length::Fill)
            .center_x()
            .padding([BAR + 24. + (1. - e) * 24., 20., 20., 20.])
            .style(fill(alpha(Color::BLACK, 0.35 * e), 0.))
            .into()
    }

    /// The guided face unlock setup: what it is and stores, then download,
    /// enroll and turn on, one step at a time.
    /// The browser protection setup: explanations with little animations,
    /// the choice of browsers, the space check, the password, the work and
    /// the result.
    fn browser_setup(&self, k: Colors, step: Guide) -> El<'_> {
        let title = |s: &str| strong(s, 17, k.text);
        let para = |s: &str| label(s, 12, k.secondary);
        let current = match step {
            Guide::Vault | Guide::Browsers => 0,
            Guide::Choose => 1,
            Guide::Check => 2,
            Guide::Password | Guide::Working => 3,
            Guide::Done => 4,
        };
        let mut bar = Row::new().spacing(6).align_items(Alignment::Center);
        for (i, name) in ["Learn", "Choose", "Check", "Protect"]
            .into_iter()
            .enumerate()
        {
            let color = match i.cmp(&current) {
                std::cmp::Ordering::Less => k.success,
                std::cmp::Ordering::Equal => k.accent,
                std::cmp::Ordering::Greater => k.secondary,
            };
            let mark: El = if i < current {
                icon(Icon::Check, 12).style(color).into()
            } else {
                strong(i + 1, 11, color).into()
            };
            if i > 0 {
                bar = bar.push(
                    container(Space::new(Length::Fill, 1))
                        .width(Length::Fill)
                        .style(fill(if i <= current { k.success } else { k.separator }, 0.)),
                );
            }
            bar = bar.push(
                row![
                    container(mark)
                        .width(20)
                        .height(20)
                        .center_x()
                        .center_y()
                        .style(boxed(k.tint(color), color, 1., 10.)),
                    strong(name, 12, color),
                ]
                .spacing(6)
                .align_items(Alignment::Center),
            );
        }
        let story = |scene: story::Scene| -> El {
            container(
                iced::widget::canvas(story::Story {
                    scene,
                    t: self.t(),
                    k,
                })
                .width(Length::Fill)
                .height(story::HEIGHT),
            )
            .style(boxed(k.window, k.separator, 0.5, 10.))
            .into()
        };
        let fact = |glyph: Icon, heading: &str, text: String| -> El {
            row![
                icon(glyph, 18).style(k.accent),
                column![strong(heading, 13, k.text), label(text, 12, k.secondary)]
                    .spacing(2)
                    .width(Length::Fill)
            ]
            .spacing(10)
            .into()
        };
        let idle = !self.busy;
        let back = btn(k, Btn::Push, None, "Back", idle.then_some(Msg::GuideBack));
        let cancel = btn(k, Btn::Push, None, "Cancel", idle.then_some(Msg::Close));
        let next = |label: &'static str, ready: bool| {
            btn(
                k,
                Btn::Primary,
                None,
                label,
                (ready && idle).then_some(Msg::GuideNext),
            )
        };
        let mut body = Column::new()
            .spacing(12)
            .push(
                row![
                    icon(Icon::World, 22).style(k.accent),
                    title("Protect your browsers")
                ]
                .spacing(8)
                .align_items(Alignment::Center),
            )
            .push(bar)
            .push(hline(k));
        let disk = self
            .p
            .local_disk
            .join("beaucold-backups")
            .display()
            .to_string();
        match step {
            Guide::Vault => {
                body = body
                    .push(story(story::Scene::Vault))
                    .push(strong("How encrypted folders work", 14, k.text))
                    .push(fact(Icon::Lock, "Locked", "Your files are stored scrambled with your password. Without it they're unreadable, to other students, to anyone with a copy of your home folder, and to the school's backups.".into()))
                    .push(fact(Icon::LockOpen, "Unlocked", "Enter your password (or use face unlock) and the files are back at their usual place, readable as normal, for as long as you need them.".into()))
                    .push(fact(Icon::Key, "Your password", "It's never saved anywhere unless you turn on face unlock. Forget it and the files can't be recovered, so choose one you'll remember.".into()))
                    .push(row![fill_w(), cancel, next("Next", true)].spacing(8));
            }
            Guide::Browsers => {
                body = body
                    .push(story(story::Scene::Browser))
                    .push(strong("Why protect your browser", 14, k.text))
                    .push(fact(Icon::Key, "What's inside", "Your saved passwords, logged-in sessions (cookies), history and autofill all live in the browser's profile folder. Whoever copies it can be you on every site.".into()))
                    .push(fact(Icon::World, "Using it", "Open the browser as usual. If its profile is locked, BeauCold asks for your password or face first, then opens it. When you close the browser, its profile locks again and its cache is cleared.".into()))
                    .push(fact(Icon::Trash, "Caches stay out", "Cached pages are left out of the encrypted copy (the browser rebuilds them), which keeps it small and fast, and they're deleted every time it locks.".into()))
                    .push(row![fill_w(), back, next("Next", true)].spacing(8));
            }
            Guide::Choose => {
                let locked = self.count != Ok(0);
                body = body.push(para(
                    "Choose the browsers to protect. Close them before going on.",
                ));
                if locked {
                    body = body.push(label("Your encrypted folders are locked. Unlock them first, then start this setup again.", 12, k.warning))
                        .push(btn(k, Btn::Push, Some(Icon::LockOpen), "Unlock folders", Some(Msg::Open(Mode::Decrypt))));
                }
                let mut list: Vec<El> = Vec::new();
                for info in &self.browsers {
                    let (browser, size) = (info.browser, &info.size);
                    let protected = !info.folders.is_empty();
                    let picked = self.guide_picked.contains(browser.id);
                    let (status, usable) = match (protected, size) {
                        (true, _) if !info.whole => (
                            "Partly protected by hand: remove that encryption first to protect all of it".to_string(),
                            false,
                        ),
                        (true, _) => ("Already protected".to_string(), false),
                        (false, Some(bytes)) => (
                            format!("{:.0} MB of browser data", *bytes as f64 / 1_048_576.0),
                            !locked,
                        ),
                        (false, None) => (
                            "Open it once first, so it creates its profile".to_string(),
                            false,
                        ),
                    };
                    let id = browser.id;
                    let toggle: El = if usable {
                        switch(k, picked, 16, move |on| Msg::GuidePick(id, on))
                    } else if protected {
                        icon(Icon::Check, 16).style(k.success).into()
                    } else {
                        Space::new(0, 0).into()
                    };
                    // The browser's own icon, when the system has one.
                    let badge: El = match &info.icon {
                        Some(file) => {
                            iced::widget::image(iced::widget::image::Handle::from_path(file))
                                .width(30)
                                .height(30)
                                .into()
                        }
                        None => icon(Icon::World, 22)
                            .style(if usable { k.accent } else { k.tertiary })
                            .into(),
                    };
                    list.push(
                        container(
                            row![
                                badge,
                                column![
                                    strong(browser.name, 13, k.text),
                                    label(status, 12, k.secondary)
                                ]
                                .spacing(2)
                                .width(Length::Fill),
                                toggle,
                            ]
                            .spacing(10)
                            .align_items(Alignment::Center),
                        )
                        .padding([8, 12])
                        .into(),
                    );
                }
                if list.is_empty() {
                    list.push(
                        container(para("No supported browser is installed."))
                            .padding([8, 12])
                            .into(),
                    );
                }
                // Folders chosen by hand: any other browser, or anything else.
                for (i, folder) in self.guide_folders.iter().enumerate() {
                    list.push(
                        container(
                            row![
                                container(icon(Icon::Folder, 22).style(k.accent))
                                    .width(30)
                                    .center_x(),
                                column![
                                    strong(
                                        folder.file_name().map_or_else(
                                            || folder.display().to_string(),
                                            |n| n.to_string_lossy().into_owned()
                                        ),
                                        13,
                                        k.text
                                    ),
                                    mono(folder.display(), k.secondary).size(11),
                                ]
                                .spacing(2)
                                .width(Length::Fill),
                                btn(
                                    k,
                                    Btn::Plain,
                                    Some(Icon::X),
                                    "",
                                    idle.then_some(Msg::GuideDropFolder(i))
                                )
                                .padding([2, 4]),
                            ]
                            .spacing(10)
                            .align_items(Alignment::Center),
                        )
                        .padding([8, 12])
                        .into(),
                    );
                }
                list.push(
                    container(
                        row![
                            container(icon(Icon::FolderOpen, 22).style(k.secondary))
                                .width(30)
                                .center_x(),
                            column![
                                strong("Another folder…", 13, k.text),
                                label(
                                    "Another browser's profile, or any folder in your home",
                                    12,
                                    k.secondary
                                ),
                            ]
                            .spacing(2)
                            .width(Length::Fill),
                            btn(
                                k,
                                Btn::Push,
                                Some(Icon::Plus),
                                "Choose…",
                                (idle && !locked && !self.choosing_folder)
                                    .then_some(Msg::GuideChooseFolder)
                            ),
                        ]
                        .spacing(10)
                        .align_items(Alignment::Center),
                    )
                    .padding([8, 12])
                    .into(),
                );
                if !self.error.is_empty() {
                    body = body.push(label(&self.error, 12, k.danger));
                }
                let any = !self.guide_picked.is_empty() || !self.guide_folders.is_empty();
                body = body
                    .push(group(k, list))
                    .push(row![fill_w(), back, next("Next", any && !locked)].spacing(8));
            }
            Guide::Check => {
                let names = self.guide_names().join(" and ");
                let running: Vec<&str> = self
                    .guide_open
                    .iter()
                    .filter_map(|(id, _)| {
                        beaucold::browsers::BROWSERS
                            .iter()
                            .find(|b| b.id == *id)
                            .map(|b| b.name)
                    })
                    .collect();
                let (glyph, heading, text, ok) = match &self.guide_plan {
                    None => (
                        Icon::Refresh,
                        "Checking the space…",
                        format!("Measuring {names} and the free space at home and on this computer's local disk."),
                        false,
                    ),
                    Some(Ok(vault::SpacePlan::BackupAfter)) => (
                        Icon::Download,
                        "There's room for everything",
                        format!("{names} will be encrypted in your home folder. The unencrypted original then moves to this computer's local disk as a backup, in {disk}. That backup is only on this computer, the school may clear it, and administrators can read it: upload it somewhere safe, then delete it. BeauCold reminds you until you do."),
                        true,
                    ),
                    Some(Ok(vault::SpacePlan::MoveFirst)) => (
                        Icon::Download,
                        "Your home folder is short of space",
                        format!("{names}'s data first moves to this computer's local disk ({disk}), then is encrypted from there into your home folder. The copy on the local disk stays as your backup: upload it somewhere safe, then delete it."),
                        true,
                    ),
                    Some(Ok(vault::SpacePlan::NoBackup)) => (
                        Icon::AlertTriangle,
                        "No backup",
                        "The originals will be deleted once the encrypted copy is checked.".into(),
                        true,
                    ),
                    Some(Err(e)) if e == vault::NO_BACKUP => (
                        Icon::AlertTriangle,
                        "No room for a backup",
                        e.to_string(),
                        true,
                    ),
                    Some(Err(e)) => (Icon::AlertTriangle, "Can't go on", e.clone(), false),
                };
                body = body.push(fact(glyph, heading, text));
                if matches!(&self.guide_plan, Some(Err(e)) if e == vault::NO_BACKUP) {
                    let mut word = field(
                        k,
                        "Type DELETE to go on without a backup",
                        &self.erase_confirm,
                    );
                    if idle {
                        word = word.on_input(Msg::EraseText).on_submit(Msg::GuideNext);
                    }
                    body = body.push(word);
                }
                if !running.is_empty() {
                    body = body
                        .push(label(
                            format!("Close {} first: it's running.", running.join(" and ")),
                            12,
                            k.warning,
                        ))
                        .push(btn(
                            k,
                            Btn::Push,
                            Some(Icon::X),
                            "Close it for me",
                            Some(Msg::GuideCloseBrowsers),
                        ));
                }
                if !self.error.is_empty() {
                    body = body.push(label(&self.error, 12, k.danger));
                }
                body = body.push(row![fill_w(), back, next("Next", ok)].spacing(8));
            }
            Guide::Password => {
                let first_time = !self.has_encrypted_folders();
                body = body.push(para(if first_time {
                    "Choose your folder password. You'll use it (or your face) to open your protected browsers and folders."
                } else {
                    "Enter your folder password, the one you already use for your encrypted folders."
                }));
                body = body.push(self.secret(k, "Folder password", &self.pass, Msg::Pass));
                if first_time {
                    body = body.push(self.secret(k, "Confirm password", &self.again, Msg::Again));
                }
                if !self.error.is_empty() {
                    body = body.push(label(&self.error, 12, k.danger));
                }
                body = body.push(row![fill_w(), back, next("Protect", true)].spacing(8));
            }
            Guide::Working => {
                body = body
                    .push(story(story::Scene::Working))
                    .push(strong(format!("Protecting {}…", self.guide_names().join(" and ")), 14, k.text))
                    .push(para("Copying the browser data into encrypted storage, checking every byte, then putting the original in the backup. Don't open the browsers until this finishes."))
                    .push(self.working_bar(k));
            }
            Guide::Done => {
                let names = self.guide_names().join(" and ");
                body = body
                    .push(story(story::Scene::Done))
                    .push(strong(format!("{names} protected"), 14, k.text))
                    .push(fact(Icon::World, "Open them as usual", "From the dock, the app menu or a link. When a protected browser's data is locked, BeauCold asks for your password or face first.".into()))
                    .push(fact(Icon::Lock, "Closing locks them", "When you close the browser, its data locks again and its cache is cleared.".into()));
                for note in &self.guide_notes {
                    body = body.push(fact(Icon::AlertCircle, "Your backup", note.clone()));
                }
                body = body.push(
                    row![
                        fill_w(),
                        btn(k, Btn::Primary, None, "Done", Some(Msg::Close))
                    ]
                    .spacing(8),
                );
            }
        }
        body.into()
    }

    fn face_setup(&self, k: Colors, step: Setup) -> El<'_> {
        let title = |s: &str| strong(s, 17, k.text);
        let para = |s: &str| label(s, 12, k.secondary);
        let current = match step {
            Setup::Intro => 0,
            Setup::Download => 1,
            Setup::Enroll => 2,
            Setup::Password => 3,
            Setup::Done => 4,
        };
        // Step bar: done in green, current in blue, still to come in grey.
        let mut bar = Row::new().spacing(6).align_items(Alignment::Center);
        for (i, name) in ["About", "Download", "Enroll", "Turn on"]
            .into_iter()
            .enumerate()
        {
            let color = match i.cmp(&current) {
                std::cmp::Ordering::Less => k.success,
                std::cmp::Ordering::Equal => k.accent,
                std::cmp::Ordering::Greater => k.secondary,
            };
            let mark: El = if i < current {
                icon(Icon::Check, 12).style(color).into()
            } else {
                strong(i + 1, 11, color).into()
            };
            if i > 0 {
                bar = bar.push(
                    container(Space::new(Length::Fill, 1))
                        .width(Length::Fill)
                        .style(fill(if i <= current { k.success } else { k.separator }, 0.)),
                );
            }
            bar = bar.push(
                row![
                    container(mark)
                        .width(20)
                        .height(20)
                        .center_x()
                        .center_y()
                        .style(boxed(k.tint(color), color, 1., 10.)),
                    strong(name, 12, color),
                ]
                .spacing(6)
                .align_items(Alignment::Center),
            );
        }
        let mut body = Column::new().spacing(12).push(
            row![
                icon(Icon::FaceId, 22).style(k.accent),
                title("Set up face unlock")
            ]
            .spacing(8)
            .align_items(Alignment::Center),
        );
        body = body.push(bar).push(hline(k));
        let fact = |glyph: Icon, heading: &str, text: String, place: Option<String>| -> El {
            let mut words = Column::new()
                .spacing(2)
                .push(strong(heading, 13, k.text))
                .push(label(text, 12, k.secondary));
            if let Some(place) = place {
                words = words.push(mono(place, k.text));
            }
            row![icon(glyph, 18).style(k.accent), words.width(Length::Fill)]
                .spacing(10)
                .into()
        };
        let face_dir = self.p.face_dir.display().to_string();
        let idle = !self.busy;
        let next = |label: &'static str, ready: bool| {
            btn(
                k,
                Btn::Primary,
                None,
                label,
                (ready && idle).then_some(Msg::SetupNext),
            )
        };
        let cancel = btn(k, Btn::Push, None, "Cancel", idle.then_some(Msg::Close));
        let actions = |primary| -> El { row![fill_w(), cancel, primary].spacing(8).into() };
        match step {
            Setup::Intro => {
                let mb = vault::face::download_mb(&self.p);
                body = body
                    .push(para("Face unlock opens your encrypted folders when your infrared camera recognises you, instead of you typing your folder password."))
                    .push(fact(
                        Icon::Download,
                        "Face recognition models",
                        if mb > 0 {
                            format!("Two public models from OpenCV (about {mb} MB) are downloaded once. Each must match a checksum built into BeauCold.")
                        } else {
                            "Two public models from OpenCV, already downloaded and checked.".into()
                        },
                        Some(format!("{face_dir}/models")),
                    ))
                    .push(fact(
                        Icon::FaceId,
                        "Your face profile",
                        "128 numbers that describe your face, not a photo. Kept encrypted in BeauCold's own keyring with the password. Camera pictures are never saved.".into(),
                        None,
                    ))
                    .push(fact(
                        Icon::Key,
                        "Your folder password",
                        "Saved in BeauCold's own keyring, which stays locked except for the moment BeauCold reads it. Its key is kept in your login keyring. The password is tied to this exact face profile and these folders: if either is replaced, face unlock refuses to use it.".into(),
                        None,
                    ))
                    .push(fact(
                        Icon::AlertCircle,
                        "Lock your screen when you step away",
                        "With face unlock on, anyone who uses your session while it is unlocked can read your folder password from the keyring (for example in Passwords and Keys), even while your folders are locked. Run ft_lock every time you leave your seat; the campus only locks by itself after 5 idle minutes.".into(),
                        None,
                    ))
                    .push(fact(
                        Icon::InfoCircle,
                        "Good to know",
                        "Face unlock is a convenience, not extra security. Programs running as you can read the keyring too. After 5 failed face checks in a row it pauses until you unlock once with your password, which always keeps working.".into(),
                        None,
                    ))
                    .push(actions(next("Continue", true)));
            }
            Setup::Download => {
                let (done, total) = vault::face::download_progress(&self.p);
                let mb = |b: u64| b as f32 / 1_048_576.;
                let share = if total == 0 {
                    0.
                } else {
                    done as f32 / total as f32
                };
                body = body
                    .push(title("Downloading the face models"))
                    .push(para("From BeauCold's mirror, or OpenCV's model zoo if the mirror is unavailable. This happens once."))
                    .push(
                        progress_bar(0.0..=1.0, share)
                            .height(6)
                            .style(theme::ProgressBar::Custom(Box::new(BarPaint(
                                k.separator,
                                k.accent,
                            )))),
                    )
                    .push(
                        row![
                            label(format!("{:.1} of {:.1} MB", mb(done), mb(total)), 12, k.secondary),
                            fill_w(),
                            label(format!("{:.0}%", share * 100.), 12, k.secondary),
                        ]
                        .spacing(8),
                    );
                if !self.busy && !self.error.is_empty() {
                    body = body.push(label(&self.error, 12, k.danger));
                }
                body = body.push(actions(next("Try again", !self.error.is_empty())));
            }
            Setup::Enroll => {
                let matched = matches!(self.halo, Some((halo::Kind::Matched, ..)));
                if let Some(ring) = self.halo_block(k) {
                    body = body.push(ring);
                } else {
                    body = body
                        .push(title("Enroll your face"))
                        .push(para("Sit in front of the screen, look straight at the infrared camera and hold still for a few seconds. Good light helps; glasses are fine."));
                    if !self.camera_on {
                        body = body.push(self.camera_warning(k));
                    }
                }
                let primary = if matched {
                    next("Continue", true)
                } else {
                    let again = matches!(self.halo, Some((halo::Kind::Failed, ..)));
                    btn(
                        k,
                        Btn::Primary,
                        Some(Icon::FaceId),
                        if again { "Try again" } else { "Start" },
                        (idle && self.camera_on).then_some(Msg::FaceEnroll),
                    )
                };
                body = body.push(actions(primary));
            }
            Setup::Password if !self.has_encrypted_folders() => {
                body = body
                    .push(title("Set up encrypted folders first"))
                    .push(para("Your face is saved. Face unlock opens encrypted folders, and none are set up yet. Set up folders in Settings, then choose Face unlock › Manage… to turn it on."))
                    .push(
                        row![
                            fill_w(),
                            btn(k, Btn::Primary, None, "Finish later", Some(Msg::Close))
                        ]
                        .spacing(8),
                    );
            }
            Setup::Password => {
                if let Some(ring) = self.halo_block(k) {
                    body = body.push(ring);
                } else {
                    body = body
                        .push(title("Turn on face unlock"))
                        .push(para("Enter your folder password. BeauCold checks it, takes one quick look to confirm it's you, then saves it in your keyring."));
                    if !self.error.is_empty() {
                        body = body.push(label(&self.error, 12, k.danger));
                    }
                }
                let failed = matches!(self.halo, Some((halo::Kind::Failed, ..)));
                if self.halo.is_none() || failed {
                    body = body.push(self.secret(k, "Folder password", &self.pass, Msg::Pass));
                }
                body = body.push(actions(btn(
                    k,
                    Btn::Primary,
                    Some(Icon::FaceId),
                    if failed {
                        "Try again"
                    } else {
                        "Turn on face unlock"
                    },
                    (idle && self.camera_on).then_some(Msg::Confirm),
                )));
            }
            Setup::Done => {
                let ring = iced::widget::canvas(halo::Halo {
                    kind: halo::Kind::Matched,
                    t: self.t(),
                    since: self.opened.elapsed().as_secs_f32(),
                    k,
                })
                .width(halo::SIZE)
                .height(halo::SIZE);
                body = body
                    .push(container(ring).width(Length::Fill).center_x())
                    .push(
                        strong("Face unlock is ready", 16, k.text)
                            .width(Length::Fill)
                            .horizontal_alignment(alignment::Horizontal::Center),
                    )
                    .push(
                        label("Next time, choose Unlock with face. Your folder password still works too.", 12, k.secondary)
                            .width(Length::Fill)
                            .horizontal_alignment(alignment::Horizontal::Center),
                    )
                    .push(
                        row![fill_w(), btn(k, Btn::Primary, None, "Done", Some(Msg::Close))]
                            .spacing(8),
                    );
            }
        }
        body.into()
    }

    /// The Halo ring with its status line, title and explanation, while a
    /// face check runs or has just finished.
    fn halo_block<'a>(&self, k: Colors) -> Option<El<'a>> {
        let (kind, since, purpose) = self.halo?;
        let ring = iced::widget::canvas(halo::Halo {
            kind,
            t: self.t(),
            since: since.elapsed().as_secs_f32(),
            k,
        })
        .width(halo::SIZE)
        .height(halo::SIZE);
        let downloading = self.error.starts_with("Downloading");
        let (status, title, detail): (Option<(&str, Color)>, &str, String) = match kind {
            halo::Kind::Looking => (
                None,
                "Look at the camera",
                if downloading {
                    self.error.clone()
                } else {
                    match purpose {
                        FaceCheck::Unlock => "Keep your face in view and hold still.",
                        FaceCheck::Enroll => {
                            "Look straight at the camera and hold still while BeauCold learns your face."
                        }
                        FaceCheck::Enable | FaceCheck::Confirm => {
                            "One quick look to confirm it's you."
                        }
                    }
                    .into()
                },
            ),
            halo::Kind::Hidden => (
                Some(("Waiting for your camera", k.warning)),
                "Your camera is hidden",
                "Pop it up or open its cover. BeauCold carries on by itself.".into(),
            ),
            halo::Kind::Matched => (
                Some(("Face enrolled", k.success)),
                "Your face is saved",
                "Next, turn on face unlock with your folder password.".into(),
            ),
            halo::Kind::Failed => (
                Some(("Stopped", k.danger)),
                match purpose {
                    FaceCheck::Unlock => "Face unlock didn't work",
                    FaceCheck::Enroll => "Couldn't enroll your face",
                    FaceCheck::Enable => "Face unlock wasn't turned on",
                    FaceCheck::Confirm => "Couldn't confirm it's you",
                },
                self.error.clone(),
            ),
        };
        let mut block = Column::new()
            .spacing(6)
            .align_items(Alignment::Center)
            .width(Length::Fill)
            .push(ring);
        if let Some((text, color)) = status {
            block = block.push(strong(text, 12, color));
        }
        // iced only centres single lines, so longer text is wrapped here.
        for line in crate::popup::wrap(title, 40) {
            block = block.push(
                strong(line, 16, k.text)
                    .width(Length::Fill)
                    .horizontal_alignment(alignment::Horizontal::Center),
            );
        }
        for line in crate::popup::wrap(&detail, 58) {
            block = block.push(
                label(line, 12, k.secondary)
                    .width(Length::Fill)
                    .horizontal_alignment(alignment::Horizontal::Center),
            );
        }
        Some(container(block).padding([4, 0, 8, 0]).into())
    }

    /// Shown in face sheets while the infrared camera is switched off.
    fn camera_warning<'a>(&self, k: Colors) -> El<'a> {
        let message = if self.camera_hidden {
            vault::face::CAMERA_HIDDEN
        } else {
            "Your camera is turned off. Turn it on with your camera key or privacy switch to use face unlock."
        };
        container(
            row![
                icon(Icon::AlertTriangle, 16).style(k.warning),
                label(message, 12, k.text).width(Length::Fill),
            ]
            .spacing(8)
            .align_items(Alignment::Center),
        )
        .padding([8, 10])
        .width(Length::Fill)
        .style(boxed(k.tint(k.warning), alpha(k.warning, 0.35), 0.5, 8.))
        .into()
    }

    fn alert_body<'a>(&self, k: Colors, title: &str, detail: String, button: &str) -> El<'a> {
        // Centred text needs the full width, or it is laid out past the left
        // edge; iced only centres single lines, so the text is wrapped here.
        let mut lines = Column::new().spacing(2);
        for line in crate::popup::wrap(title, 34) {
            lines = lines.push(
                strong(line, 14, k.text)
                    .width(Length::Fill)
                    .horizontal_alignment(alignment::Horizontal::Center),
            );
        }
        lines = lines.push(Space::with_height(4));
        for line in crate::popup::wrap(&detail, 42) {
            lines = lines.push(
                label(line, 12, k.secondary)
                    .width(Length::Fill)
                    .horizontal_alignment(alignment::Horizontal::Center),
            );
        }
        column![
            icon(Icon::AlertTriangle, 34).style(k.danger),
            lines,
            Space::with_height(4),
            btn(k, Btn::Primary, None, button, Some(Msg::Close)).width(Length::Fill),
            btn(
                k,
                Btn::Push,
                Some(Icon::List),
                "Show activity",
                Some(Msg::ShowActivity)
            )
            .width(Length::Fill),
        ]
        .spacing(8)
        .align_items(Alignment::Center)
        .into()
    }

    fn secret<'a>(
        &self,
        k: Colors,
        placeholder: &str,
        value: &str,
        msg: fn(String) -> Msg,
    ) -> El<'a> {
        let input = field(k, placeholder, value).secure(true).padding([7, 9]);
        let input: El<'a> = if self.busy {
            input
        } else {
            input.on_input(msg).on_submit(Msg::Confirm)
        }
        .into();
        // Fields asking for the password you already have can be filled by
        // the phone (never a new or confirmed one, nor while pairing).
        let fill = match placeholder {
            "Folder password" | "Current folder password" | "Password" => Some(PhoneFill::Pass),
            "Current password" => Some(PhoneFill::Current),
            _ => None,
        };
        let pairing = matches!(self.modal, Some(Modal::PhoneSetup(_)));
        match fill {
            Some(fill) if self.phone_enrolled && self.has_encrypted_folders() && !pairing => row![
                container(input).width(Length::Fill),
                btn(
                    k,
                    Btn::Push,
                    Some(Icon::Key),
                    "Use phone",
                    (!self.busy).then_some(Msg::PhoneUse(fill)),
                ),
            ]
            .spacing(6)
            .align_items(Alignment::Center)
            .into(),
            _ => input,
        }
    }

    /// iOS-style header + 5-segment progress track for the phone passkey menu.
    fn phone_header<'a>(&self, k: Colors, title_text: &str, step_index: Option<usize>) -> El<'a> {
        let badge = container(icon(Icon::Key, 14).style(k.accent))
            .width(26)
            .height(26)
            .center_x()
            .center_y()
            .style(fill(k.tint(k.accent), 7.));
        let mut head = row![badge, strong(title_text, 16, k.text), fill_w()]
            .spacing(8)
            .align_items(Alignment::Center);
        if let Some(idx) = step_index {
            head = head.push(label(format!("Step {} of 5", idx + 1), 12, k.tertiary));
        }
        let mut col = Column::new().spacing(10).push(head);
        if let Some(idx) = step_index {
            let mut segs = Row::new().spacing(6);
            for i in 0..5 {
                let color = if i < idx {
                    k.success
                } else if i == idx {
                    if idx == 4 {
                        k.success
                    } else {
                        k.accent
                    }
                } else {
                    k.separator
                };
                segs = segs.push(
                    container(Space::new(Length::Fill, 4))
                        .width(Length::FillPortion(1))
                        .style(fill(color, 2.)),
                );
            }
            col = col.push(segs);
        }
        col.into()
    }

    /// Soft iOS tinted squircle icon badge + bold title + explanation line.
    fn phone_fact<'a>(
        &self,
        k: Colors,
        glyph: Icon,
        color: Color,
        heading: &str,
        text: &str,
    ) -> El<'a> {
        let badge = container(icon(glyph, 16).style(color))
            .width(30)
            .height(30)
            .center_x()
            .center_y()
            .style(fill(k.tint(color), 8.));
        row![
            badge,
            column![strong(heading, 13, k.text), label(text, 12, k.secondary)]
                .spacing(2)
                .width(Length::Fill),
        ]
        .spacing(10)
        .align_items(Alignment::Start)
        .into()
    }

    /// Framed iOS story stage for phone passkey scenes.
    fn phone_stage<'a>(&self, k: Colors, scene: story::Scene) -> El<'a> {
        container(
            iced::widget::canvas(story::Story {
                scene,
                t: self.t(),
                k,
            })
            .width(Length::Fill)
            .height(story::HEIGHT),
        )
        .style(boxed(k.window, k.separator, 0.5, 14.))
        .into()
    }

    /// Guided iOS-style Phone Passkey Unlock menu: explains how the passkey
    /// protects the folder password and connects over QR + Bluetooth before
    /// verifying the password and pairing the phone.
    fn phone_setup(&self, k: Colors, step: PhoneStep) -> El<'_> {
        let idle = !self.busy;
        let idx = match step {
            PhoneStep::Security => 0,
            PhoneStep::HowItWorks => 1,
            PhoneStep::Password => 2,
            PhoneStep::Done => 4,
        };
        let mut body =
            Column::new()
                .spacing(12)
                .push(self.phone_header(k, "Phone Passkey Unlock", Some(idx)));

        match step {
            PhoneStep::Security => {
                body = body
                    .push(self.phone_stage(k, story::Scene::PhoneSecurity))
                    .push(self.phone_fact(
                        k,
                        Icon::ShieldLock,
                        k.accent,
                        "Nothing usable stays on this computer",
                        "Your folder password is sealed with AES-256-GCM under a key only your phone produces, so nothing on this computer can open your folders without it.",
                    ))
                    .push(self.phone_fact(
                        k,
                        Icon::Verified,
                        k.success,
                        "Requires your fingerprint, face or screen lock",
                        "Your phone saves a BeauCold passkey and releases its secret only after you approve on the phone itself.",
                    ))
                    .push(self.phone_fact(
                        k,
                        Icon::Key,
                        k.warning,
                        "Your folder password always keeps working",
                        "Works with recent Android phones and iPhones with iOS 18 or later. Changing your folder password resets phone unlock until you pair again.",
                    ))
                    .push(self.buttons(
                        k,
                        ("Cancel", Msg::Close),
                        ("Continue", Btn::Primary, Msg::PhoneStepNext),
                    ));
            }
            PhoneStep::HowItWorks => {
                body = body
                    .push(self.phone_stage(k, story::Scene::PhoneConnect))
                    .push(self.phone_fact(
                        k,
                        Icon::Desktop,
                        k.accent,
                        "1. Scan the QR code with your camera",
                        "Point your phone's camera at the code BeauCold shows and tap the passkey prompt.",
                    ))
                    .push(self.phone_fact(
                        k,
                        Icon::Radar,
                        k.success,
                        "2. Bluetooth checks your phone is nearby",
                        "Keep Bluetooth on and stay near this computer: they confirm physical proximity, then talk over an end-to-end encrypted tunnel.",
                    ))
                    .push(self.phone_fact(
                        k,
                        Icon::Headset,
                        k.warning,
                        "Tip: Bluetooth headphones",
                        "Music playing on Bluetooth headphones connected to this computer keeps its Bluetooth busy, so it barely hears your phone. Pause or disconnect them if connecting feels slow.",
                    ))
                    .push(self.buttons(
                        k,
                        ("Back", Msg::PhoneStepBack),
                        ("Continue", Btn::Primary, Msg::PhoneStepNext),
                    ));
            }
            PhoneStep::Password => {
                body = body.push(self.phone_stage(k, story::Scene::PhonePassword));
                if !self.has_encrypted_folders() {
                    body = body
                        .push(self.phone_fact(
                            k,
                            Icon::AlertTriangle,
                            k.warning,
                            "Set up encrypted folders first",
                            "Phone unlock opens your encrypted folders, and none are set up yet. Encrypt a folder in the Vault tab, then come back here.",
                        ))
                        .push(
                            row![
                                fill_w(),
                                btn(k, Btn::Push, None, "Back", idle.then_some(Msg::PhoneStepBack)),
                                btn(k, Btn::Primary, None, "Close", idle.then_some(Msg::Close)),
                            ]
                            .spacing(8),
                        );
                } else {
                    body = body
                        .push(label(
                            "Enter your current folder password. BeauCold checks it against every encrypted folder, then seals it with the key your phone gives back.",
                            12,
                            k.secondary,
                        ))
                        .push(self.secret(k, "Current folder password", &self.pass, Msg::Pass));
                    if !self.error.is_empty() {
                        body = body.push(label(&self.error, 12, k.danger));
                    }
                    body = body.push(self.buttons(
                        k,
                        ("Back", Msg::PhoneStepBack),
                        (
                            if self.busy { "Saving…" } else { "Pair phone" },
                            Btn::Primary,
                            Msg::Confirm,
                        ),
                    ));
                }
            }
            PhoneStep::Done => {
                body = body
                    .push(self.phone_stage(k, story::Scene::PhoneDone))
                    .push(self.phone_fact(
                        k,
                        Icon::Key,
                        k.success,
                        "Tap \"Use phone\" on any password prompt",
                        "Unlocking folders, opening protected browsers, or changing settings now offers a Use phone button next to the password field.",
                    ))
                    .push(self.phone_fact(
                        k,
                        Icon::ShieldLock,
                        k.accent,
                        "Saved as \"BeauCold\" on your phone",
                        "If you ever turn phone unlock off in Settings, delete the BeauCold passkey from your phone's passwords too.",
                    ))
                    .push(
                        row![
                            fill_w(),
                            btn(k, Btn::Primary, None, "Done", Some(Msg::Close)),
                        ]
                        .spacing(8),
                    );
            }
        }
        body.into()
    }

    /// Waiting for the phone: animated QR viewfinder while scanning, then
    /// Bluetooth proximity radar and phone approval ring as the handshake moves on.
    fn phone_panel<'a>(&self, k: Colors, run: &PhoneRun) -> El<'a> {
        use beaucold::phone::Stage;
        let in_setup = matches!(self.modal, Some(Modal::PhoneSetup(_)));
        let header = if in_setup {
            self.phone_header(k, "Phone Passkey Unlock", Some(3))
        } else {
            self.phone_header(k, "Use your phone", None)
        };
        let stage: El<'a> = match run.stage {
            Stage::Qr => match &run.qr {
                Some((width, modules)) => container(
                    iced::widget::canvas(qr::Qr {
                        width: *width,
                        modules: modules.clone(),
                        t: self.t(),
                        k,
                    })
                    .width(236)
                    .height(236),
                )
                .width(Length::Fill)
                .padding([8, 0])
                .center_x()
                .style(boxed(k.window, k.separator, 0.5, 14.))
                .into(),
                None => self.phone_stage(k, story::Scene::PhoneConnecting),
            },
            Stage::Preparing | Stage::Connecting => {
                self.phone_stage(k, story::Scene::PhoneConnecting)
            }
            Stage::Approve => self.phone_stage(k, story::Scene::PhoneApprove),
            Stage::Error => container(
                column![
                    icon(Icon::AlertTriangle, 32).style(k.danger),
                    strong("Couldn't reach your phone", 14, k.text),
                ]
                .spacing(8)
                .align_items(Alignment::Center),
            )
            .width(Length::Fill)
            .height(story::HEIGHT)
            .center_x()
            .center_y()
            .style(boxed(k.window, k.separator, 0.5, 14.))
            .into(),
        };
        let status_card = container(
            column![
                strong(&run.status, 13, k.text),
                label(
                    "Slow, or stuck on \"Connecting\"? Pause music on Bluetooth headphones connected to this computer, or disconnect them: they keep its Bluetooth busy, so it barely hears your phone.",
                    12,
                    k.secondary,
                ),
            ]
            .spacing(4),
        )
        .width(Length::Fill)
        .padding([10, 12])
        .style(boxed(k.window, k.separator, 0.5, 10.));
        column![
            header,
            stage,
            status_card,
            row![
                fill_w(),
                btn(k, Btn::Push, None, "Cancel", Some(Msg::PhoneCancel)),
            ],
        ]
        .spacing(12)
        .into()
    }

    fn buttons<'a>(&self, k: Colors, cancel: (&str, Msg), confirm: (&str, Btn, Msg)) -> El<'a> {
        row![
            fill_w(),
            btn(
                k,
                Btn::Push,
                None,
                cancel.0,
                (!self.busy).then_some(cancel.1)
            ),
            btn(
                k,
                confirm.1,
                None,
                confirm.0,
                (!self.busy).then_some(confirm.2)
            ),
        ]
        .spacing(8)
        .into()
    }

    fn form(&self, k: Colors, m: &Modal) -> El<'_> {
        let mut body = Column::new().spacing(12);
        let title = |s: &str| strong(s, 17, k.text);
        let para = |s: &str| label(s, 12, k.secondary);
        match m {
            Modal::PhoneSetup(step) => return self.phone_setup(k, *step),
            Modal::PhoneForget => {
                body = body
                    .push(title("Turn phone unlock off?"))
                    .push(para("BeauCold forgets the password your phone unlocks. Afterwards, delete the BeauCold passkey from your phone's passwords too."));
                if self.has_encrypted_folders() {
                    body = body
                        .push(para("Enter your folder password to confirm it's you."))
                        .push(self.secret(k, "Folder password", &self.pass, Msg::Pass));
                }
                if !self.error.is_empty() {
                    body = body.push(label(&self.error, 12, k.danger));
                }
                return body
                    .push(self.buttons(
                        k,
                        ("Cancel", Msg::Close),
                        (
                            if self.busy {
                                "Turning off…"
                            } else {
                                "Turn off"
                            },
                            Btn::Destructive,
                            Msg::Confirm,
                        ),
                    ))
                    .into();
            }
            Modal::RemoveEncryption(path) => {
                body = body
                    .push(title("Remove encryption?"))
                    .push(mono(path.display(), k.text))
                    .push(para("Close apps using this folder. BeauCold checks free space, restores your latest files here as ordinary unencrypted files, verifies the copy, then deletes this folder's encrypted storage."))
                    .push(para("Any original backup from setup stays in its own folder."))
                    .push(self.secret(k, "Current folder password", &self.pass, Msg::Pass))
                    .push(self.buttons(k, ("Cancel", Msg::Close), (if self.busy { "Restoring…" } else { "Remove encryption" }, Btn::Destructive, Msg::Confirm)));
            }
            Modal::DetailedLog => {
                let file = self.p.data_dir.join(beaucold::manik::FILE);
                body = body
                    .push(
                        row![icon(Icon::Lock, 22).style(k.accent), title("Detailed log")]
                            .spacing(8)
                            .align_items(Alignment::Center),
                    )
                    .push(mono(file.display(), k.secondary));
                match &self.log_report {
                    None => {
                        body = body.push(para("Everything BeauCold noticed on your post, in detail: what happened, when, and which program, account or address was involved."));
                        if self.has_encrypted_folders() {
                            if self.face_enrolled {
                                if let Some(ring) = self.halo_block(k) {
                                    body = body.push(ring);
                                } else if !self.camera_on {
                                    body = body.push(self.camera_warning(k));
                                }
                                if !self.busy || self.halo.is_none() {
                                    let again = matches!(self.halo, Some((halo::Kind::Failed, ..)));
                                    body = body.push(btn(
                                        k,
                                        Btn::Push,
                                        Some(Icon::FaceId),
                                        if again {
                                            "Try again"
                                        } else {
                                            "Use face unlock"
                                        },
                                        (!self.busy && self.camera_on).then_some(Msg::LogFace),
                                    ));
                                }
                                body = body.push(para("Or enter your folder password:"));
                            }
                            body =
                                body.push(self.secret(k, "Folder password", &self.pass, Msg::Pass));
                        }
                        // While the camera looks, the ring shows what's happening.
                        if !self.error.is_empty() && self.halo.is_none() {
                            body = body.push(label(&self.error, 12, k.danger));
                        }
                        let (confirm, style) = if !self.has_encrypted_folders() {
                            body = body.push(para(beaucold::vault::log::NEEDS_VAULT));
                            ("Set up encrypted folders", Btn::Primary)
                        } else if self.busy {
                            ("Opening…", Btn::Primary)
                        } else {
                            ("Show log", Btn::Primary)
                        };
                        body = body.push(self.buttons(
                            k,
                            ("Cancel", Msg::Close),
                            (confirm, style, Msg::Confirm),
                        ));
                    }
                    Some(report) => {
                        let status: El = if report.problems.is_empty() {
                            container(
                                row![
                                    icon(Icon::ShieldLock, 16).style(k.success),
                                    label(
                                        if report.starts_at > 0 {
                                            format!(
                                                "Intact: {} entries, none removed or changed. Entries before #{} were cleared to save space.",
                                                report.entries.len(),
                                                report.starts_at
                                            )
                                        } else {
                                            format!(
                                                "Intact: {} entries, none removed or changed.",
                                                report.entries.len()
                                            )
                                        },
                                        12,
                                        k.text
                                    ),
                                ]
                                .spacing(8)
                                .align_items(Alignment::Center),
                            )
                            .padding([8, 12])
                            .width(Length::Fill)
                            .style(fill(k.tint(k.success), 8.))
                            .into()
                        } else {
                            let mut list = Column::new().spacing(4).push(strong(
                                "Someone changed this log",
                                13,
                                k.danger,
                            ));
                            for problem in report.problems.iter().take(12) {
                                list = list.push(label(format!("• {problem}"), 12, k.text));
                            }
                            if report.problems.len() > 12 {
                                list = list.push(label(
                                    format!("…and {} more.", report.problems.len() - 12),
                                    12,
                                    k.secondary,
                                ));
                            }
                            container(list)
                                .padding([8, 12])
                                .width(Length::Fill)
                                .style(fill(k.tint(k.danger), 8.))
                                .into()
                        };
                        let mut entries = Column::new().spacing(8);
                        if report.entries.is_empty() {
                            entries = entries.push(label("No entries yet.", 12, k.secondary));
                        }
                        // Newest first; the most recent 400.
                        for e in report.entries.iter().rev().take(400) {
                            entries = entries.push(
                                column![
                                    row![
                                        strong(&e.kind, 11, k.text),
                                        fill_w(),
                                        mono(format!("#{} · {}", e.seq, e.time), k.tertiary)
                                            .size(10),
                                    ]
                                    .align_items(Alignment::Center),
                                    label(&e.detail, 12, k.secondary),
                                ]
                                .spacing(2),
                            );
                        }
                        let list = container(
                            scrollable(container(entries).padding([10, 12]))
                                .style(theme::Scrollable::Custom(Box::new(Rail(k)))),
                        )
                        .height(300)
                        .style(boxed(k.window, k.separator, 0.5, 8.));
                        body = body.push(status).push(list);
                        if !self.error.is_empty() {
                            body = body.push(label(&self.error, 12, k.danger));
                        }
                        if self.log_confirm_clear {
                            body = body
                                .push(strong("Clear the detailed log?", 13, k.danger))
                                .push(para(
                                    "Every entry is deleted for good and a new, empty log starts.",
                                ))
                                .push(self.buttons(
                                    k,
                                    ("Keep it", Msg::ClearLogCancel),
                                    (
                                        if self.busy {
                                            "Clearing…"
                                        } else {
                                            "Clear log"
                                        },
                                        Btn::Destructive,
                                        Msg::ClearLog,
                                    ),
                                ));
                            return body.into();
                        }
                        body = body.push(para("Open in text editor shows every entry in full. That copy is deleted when BeauCold quits.")).push(
                            row![
                                fill_w(),
                                btn(k, Btn::Destructive, Some(Icon::Trash), "Clear log…", (!self.busy).then_some(Msg::ClearLogAsk)),
                                btn(k, Btn::Push, Some(Icon::ExternalLink), "Open in text editor", Some(Msg::LogInEditor)),
                                btn(k, Btn::Primary, None, "Close", Some(Msg::Close)),
                            ]
                            .spacing(8)
                            .align_items(Alignment::Center),
                        );
                    }
                }
            }
            Modal::DeleteBackup(path) => {
                body = body
                    .push(title("Delete the original backup?"))
                    .push(mono(path.display(), k.text))
                    .push(para("This permanently deletes the unencrypted copy BeauCold kept when you set up encryption. Your encrypted folder is not touched. Unlock it first and check your files are all there."))
                    .push(para("Files deleted from a shared disk can sometimes still be recovered, and copies made before encryption may remain in your school's server backups."))
                    .push(self.secret(k, "Current folder password", &self.pass, Msg::Pass));
                if !self.error.is_empty() {
                    body = body.push(label(&self.error, 12, k.danger));
                }
                body = body.push(self.buttons(
                    k,
                    ("Cancel", Msg::Close),
                    (
                        if self.busy {
                            "Deleting…"
                        } else {
                            "Delete backup"
                        },
                        Btn::Destructive,
                        Msg::Confirm,
                    ),
                ));
            }
            Modal::ForgetFace => {
                body = body
                    .push(title("Forget your enrolled face?"))
                    .push(para("This deletes your face profile and clears the saved face-unlock password from your keyring. Use your folder password until you set face unlock up again."));
                if self.has_encrypted_folders() {
                    // Only you may remove your face: otherwise someone at your
                    // unlocked desk could swap in theirs.
                    body = body
                        .push(para("Enter your folder password to confirm it's you."))
                        .push(self.secret(k, "Folder password", &self.pass, Msg::Pass));
                }
                if !self.error.is_empty() {
                    body = body.push(label(&self.error, 12, k.danger));
                }
                let confirm = if self.busy {
                    "Forgetting…"
                } else {
                    "Forget face"
                };
                return body
                    .push(self.buttons(
                        k,
                        ("Cancel", Msg::FaceSettings),
                        (confirm, Btn::Destructive, Msg::Confirm),
                    ))
                    .into();
            }
            Modal::FaceSettings => {
                body = body
                    .push(
                        row![icon(Icon::FaceId, 22).style(k.accent), title("Face unlock")]
                            .spacing(8)
                            .align_items(Alignment::Center),
                    )
                    .push(para(if self.face_enrolled {
                        "A face is enrolled on this computer."
                    } else {
                        "Enroll your face with the infrared camera first."
                    }));
                if let Some(ring) = self.halo_block(k) {
                    body = body.push(ring);
                } else if !self.camera_on {
                    body = body.push(self.camera_warning(k));
                }
                body = body
                    .push(row![
                        btn(k, Btn::Push, None, "Enroll face", (!self.busy && !self.face_enrolled && self.camera_on).then_some(Msg::FaceEnroll)),
                        btn(k, Btn::Push, None, "Forget face", (!self.busy && self.face_enrolled).then_some(Msg::ForgetFacePrompt)),
                        btn(k, Btn::Push, None, "Forget saved password", (!self.busy).then_some(Msg::FaceForget)),
                    ].spacing(8))
                    .push(para("Saves your folder password in the desktop keyring so the camera can unlock your folders. Anyone using your unlocked session, and any program running as you, can read it from there: lock your screen with ft_lock whenever you step away."))
                    .push(self.secret(k, "Current folder password", &self.pass, Msg::Pass));
                if !self.error.is_empty() && self.halo.is_none() {
                    body = body.push(label(&self.error, 12, k.danger));
                }
                return body
                    .push(self.buttons(
                        k,
                        ("Close", Msg::Close),
                        ("Enable face unlock", Btn::Primary, Msg::Confirm),
                    ))
                    .into();
            }
            Modal::ChangePassword => {
                body = body
                    .push(title("Change folder password"))
                    .push(para("Uses your current password to change the password for every encrypted folder."))
                    .push(para("Your files keep the same encryption key; only the password that opens it changes. If someone may know your old password and could have a copy of your files from before (for example a server backup), choose Remove all encryption and set the folders up again instead: that gives them a new key."))
                    .push(self.secret(k, "Current password", &self.current_password, Msg::CurrentPassword))
                    .push(self.secret(k, "New password", &self.pass, Msg::Pass))
                    .push(self.secret(k, "Confirm new password", &self.again, Msg::Again));
                if !self.error.is_empty() {
                    body = body.push(label(&self.error, 12, k.danger));
                }
                return body
                    .push(self.buttons(
                        k,
                        ("Cancel", Msg::Close),
                        ("Change password", Btn::Primary, Msg::Confirm),
                    ))
                    .into();
            }
            Modal::Pass(mode) => {
                let setup = *mode == Mode::Encrypt
                    && (self.c.encrypt_dirs.is_empty()
                        || self
                            .c
                            .encrypt_dirs
                            .iter()
                            .any(|d| !vault::managed(&self.p, d)));
                let (glyph, heading, explanation) = match mode {
                    Mode::Startup => (Icon::LockOpen, "Unlock your encrypted folders", "Opens your protected folders at their usual paths, or recovers an older archive."),
                    Mode::Decrypt => (Icon::LockOpen, "Unlock encrypted folders", "Enter your folder password to open your folders."),
                    Mode::Encrypt if setup => (Icon::ShieldLock, "Set up folder encryption", "Choose folders and a password. Use your current password when adding to an existing set. Close apps using these folders first. The unencrypted originals go to this computer's local disk (/goinfre) as a backup, to upload somewhere safe or delete."),
                    Mode::Encrypt => (Icon::Lock, "Lock folders", "Close apps using these folders before they're locked."),
                };
                body = body
                    .push(
                        row![icon(glyph, 22).style(k.accent), title(heading)]
                            .spacing(8)
                            .align_items(Alignment::Center),
                    )
                    .push(para(explanation));
                if mode.decrypting() && self.face_enrolled {
                    if let Some(ring) = self.halo_block(k) {
                        body = body.push(ring);
                    } else if !self.camera_on {
                        body = body.push(self.camera_warning(k));
                    }
                    // While the camera looks, the ring says it all.
                    if self.error == vault::face::PASSWORD_NOT_SAVED {
                        // Retrying can't help; finishing setup can.
                        body = body.push(btn(
                            k,
                            Btn::Primary,
                            Some(Icon::FaceId),
                            "Finish setup",
                            (!self.busy).then_some(Msg::FinishFaceSetup),
                        ));
                    } else if !self.busy || self.halo.is_none() {
                        let again = matches!(self.halo, Some((halo::Kind::Failed, ..)));
                        body = body.push(btn(
                            k,
                            Btn::Push,
                            Some(Icon::FaceId),
                            if again {
                                "Try again"
                            } else {
                                "Unlock with face"
                            },
                            (!self.busy && self.camera_on).then_some(Msg::FaceUnlock),
                        ));
                    }
                }
                if mode.decrypting() {
                    body = body.push(
                        btn(
                            k,
                            Btn::Plain,
                            None,
                            "Forgot your password?",
                            (!self.busy).then_some(Msg::ErasePrompt),
                        )
                        .padding([0, 0]),
                    );
                }
                if *mode == Mode::Encrypt
                    && (self.c.encrypt_dirs.is_empty() || self.needs_passphrase(*mode))
                {
                    for dir in &self.c.encrypt_dirs {
                        body = body.push(
                            row![
                                icon(Icon::Folder, 14).style(k.secondary),
                                mono(dir.display(), k.text)
                            ]
                            .spacing(6),
                        );
                    }
                    if !self.busy {
                        body = body.push(
                            row![
                                field(k, "~/Private", &self.dir)
                                    .on_input(Msg::Path)
                                    .on_submit(Msg::Add),
                                btn(
                                    k,
                                    Btn::Push,
                                    Some(Icon::Folder),
                                    "Choose…",
                                    (!self.choosing_folder).then_some(Msg::ChooseFolder)
                                ),
                                btn(k, Btn::Push, Some(Icon::Plus), "Add folder", Some(Msg::Add)),
                            ]
                            .spacing(8),
                        );
                        if !self.dir_error.is_empty() {
                            body = body.push(label(&self.dir_error, 12, k.danger));
                        }
                    }
                }
                if self.needs_passphrase(*mode)
                    || (*mode == Mode::Encrypt && self.c.encrypt_dirs.is_empty())
                {
                    body = body.push(self.secret(k, "Password", &self.pass, Msg::Pass));
                    if !mode.decrypting() {
                        body =
                            body.push(self.secret(k, "Confirm password", &self.again, Msg::Again));
                    }
                }
                if self.busy {
                    body = body.push(
                        row![
                            container(self.working_bar(k)).width(Length::Fill),
                            label(
                                if mode.decrypting() {
                                    "Opening folders…"
                                } else {
                                    "Locking folders…"
                                },
                                12,
                                k.secondary
                            ),
                        ]
                        .spacing(10)
                        .align_items(Alignment::Center),
                    );
                }
                if !self.error.is_empty() {
                    body = body.push(label(&self.error, 12, k.danger));
                }
                // Programs keep folders from locking: offer to close them.
                if !self.close_pids.is_empty() && self.error.starts_with("Close ") {
                    body = body.push(btn(
                        k,
                        Btn::Push,
                        Some(Icon::X),
                        "Close them for me",
                        Some(Msg::CloseUsers),
                    ));
                }
                // No room for a backup: only a typed DELETE goes ahead.
                if self.no_backup_asked && *mode == Mode::Encrypt {
                    let mut word = field(
                        k,
                        "Type DELETE to encrypt without a backup",
                        &self.erase_confirm,
                    );
                    if !self.busy {
                        word = word.on_input(Msg::EraseText).on_submit(Msg::Confirm);
                    }
                    body = body.push(word);
                }
                let confirm = match mode {
                    Mode::Startup | Mode::Decrypt => "Unlock",
                    Mode::Encrypt if setup => "Protect",
                    Mode::Encrypt => "Lock",
                };
                return body
                    .push(self.buttons(
                        k,
                        (
                            if *mode == Mode::Startup {
                                "Not now"
                            } else {
                                "Cancel"
                            },
                            Msg::Close,
                        ),
                        (confirm, Btn::Primary, Msg::Confirm),
                    ))
                    .into();
            }
            Modal::RemoveAll => {
                let folders = self
                    .c
                    .encrypt_dirs
                    .iter()
                    .filter(|d| vault::managed(&self.p, d))
                    .count();
                body = body
                    .push(row![icon(Icon::LockOpen, 22).style(k.accent), title("Remove all encryption?")]
                        .spacing(8)
                        .align_items(Alignment::Center))
                    .push(para(&format!(
                        "BeauCold restores {} as normal, unencrypted files at {} usual place, checks every copy, then deletes the encrypted storage and clears your folder list and saved face-unlock password.",
                        if folders == 1 { "your encrypted folder".to_string() } else { format!("all {folders} encrypted folders") },
                        if folders == 1 { "its" } else { "their" },
                    )))
                    .push(para("Close apps using these folders first. There has to be enough free space for a full copy. Original backups from setup stay where they are."))
                    .push(self.secret(k, "Folder password", &self.pass, Msg::Pass));
                if self.busy {
                    body = body.push(
                        row![
                            container(self.working_bar(k)).width(Length::Fill),
                            label("Restoring your files…", 12, k.secondary),
                        ]
                        .spacing(10)
                        .align_items(Alignment::Center),
                    );
                }
                if !self.error.is_empty() {
                    body = body.push(label(&self.error, 12, k.danger));
                }
                return body
                    .push(self.buttons(
                        k,
                        ("Cancel", Msg::Close),
                        ("Remove all encryption", Btn::Destructive, Msg::Confirm),
                    ))
                    .into();
            }
            Modal::EraseVault => {
                let mut confirm = field(k, "Type ERASE to confirm", &self.erase_confirm);
                if !self.busy {
                    confirm = confirm.on_input(Msg::EraseText).on_submit(Msg::Confirm);
                }
                body = body
                    .push(row![icon(Icon::AlertTriangle, 22).style(k.danger), title("Erase the vault?")]
                        .spacing(8)
                        .align_items(Alignment::Center))
                    .push(label("This permanently deletes every encrypted file. Nobody can get them back, not even with the password.", 13, k.danger))
                    .push(para("Use this only if you forgot your password. Your folders stay in place but become empty, and your folder list and saved face-unlock password are cleared. Original backups from setup are kept."))
                    .push(para("If a folder is unlocked right now, copy its files somewhere else first. BeauCold won't erase while a folder is open."))
                    .push(confirm);
                if !self.error.is_empty() {
                    body = body.push(label(&self.error, 12, k.danger));
                }
                let ready = self.erase_confirm.trim() == "ERASE" && !self.busy;
                return body
                    .push(
                        row![
                            fill_w(),
                            btn(
                                k,
                                Btn::Push,
                                None,
                                "Cancel",
                                (!self.busy).then_some(Msg::Close)
                            ),
                            btn(
                                k,
                                Btn::Destructive,
                                Some(Icon::Trash),
                                if self.busy {
                                    "Erasing…"
                                } else {
                                    "Erase vault"
                                },
                                ready.then_some(Msg::Confirm)
                            ),
                        ]
                        .spacing(8),
                    )
                    .into();
            }
            Modal::FaceSetup(step) => return self.face_setup(k, *step),
            Modal::BrowserSetup(step) => return self.browser_setup(k, *step),
            Modal::Update
            | Modal::Threat(..)
            | Modal::Session(_)
            | Modal::Foreign(_)
            | Modal::Program(_)
            | Modal::Screenshot(_)
            | Modal::Device(..)
            | Modal::Recording(_) => {}
        }
        if !self.error.is_empty() && self.halo.is_none() {
            body = body.push(label(&self.error, 12, k.danger));
        }
        body.into()
    }

    /// The update pop-up while no newer release is known: the installed
    /// version and a way to check.
    fn update_check_sheet(&self, k: Colors) -> El<'_> {
        let emblem = container(icon(Icon::Snowflake, 26).style(k.accent))
            .width(50)
            .height(50)
            .center_x()
            .center_y()
            .style(boxed(k.tint(k.accent), alpha(k.accent, 0.35), 0.75, 14.));
        let status = if self.update_status.is_empty() {
            "BeauCold only installs releases signed by its maintainers."
        } else {
            self.update_status.as_str()
        };
        let mut content = column![
            emblem,
            strong("Software update", 16, k.text),
            mono(
                format!("BeauCold {}", beaucold::updates::installed()),
                k.secondary
            )
            .size(12),
        ]
        .spacing(8)
        .width(Length::Fill)
        .align_items(Alignment::Center);
        if self.update_checking {
            content = content.push(
                container(column![label(status, 12, k.text), self.working_bar(k)].spacing(8))
                    .width(Length::Fill)
                    .padding([10, 12])
                    .style(boxed(k.window, k.separator, 0.5, 8.)),
            );
        } else {
            content = content.push(
                label(status, 12, k.secondary)
                    .width(Length::Fill)
                    .horizontal_alignment(alignment::Horizontal::Center),
            );
        }
        let actions = row![
            fill_w(),
            btn(k, Btn::Push, None, "Close", Some(Msg::Close)),
            btn(
                k,
                Btn::Primary,
                Some(Icon::Refresh),
                "Check for updates",
                (!self.update_busy && !self.update_checking).then_some(Msg::CheckUpdates),
            ),
        ]
        .spacing(8)
        .align_items(Alignment::Center);
        container(column![content, actions].spacing(16))
            .padding([22, 22, 20, 22])
            .into()
    }

    /// Style A update popup: full-bleed hero banner from R2 when available,
    /// falling back to a centered Snowflake hero, above a grouped changelog.
    fn update_sheet(&self, k: Colors) -> El<'_> {
        if self.update_release.is_none() {
            return self.update_check_sheet(k);
        }
        let (version, build, notes) = self
            .update_release
            .as_ref()
            .map(|r| (r.version.as_str(), r.build, r.notes.as_slice()))
            .unwrap_or_default();
        let installed = beaucold::updates::installed();
        let version_pill = container(
            row![
                mono(installed, k.secondary).size(11),
                label("→", 11, k.accent),
                mono(version, k.text).size(11),
            ]
            .spacing(6)
            .align_items(Alignment::Center),
        )
        .padding([3, 10])
        .style(boxed(k.window, k.separator, 0.5, 999.));
        let signed_pill = |text_label: &str| {
            container(
                row![
                    icon(Icon::Verified, 12).style(k.success),
                    label(text_label, 11, k.success).font(ui_font(Weight::Medium)),
                ]
                .spacing(4)
                .align_items(Alignment::Center),
            )
            .padding([3, 9])
            .style(fill(k.tint(k.success), 999.))
        };

        let mut root = Column::new().width(Length::Fill);
        let mut content = Column::new().spacing(14).width(Length::Fill);

        if let Some(handle) = &self.update_banner {
            let hero = image(handle.clone())
                .width(Length::Fill)
                .height(Length::Fixed(126.))
                .content_fit(iced::ContentFit::Cover);
            root = root.push(hero).push(hline(k));
            let header = row![
                row![
                    strong(format!("BeauCold {version}"), 16, k.text),
                    signed_pill("Signed"),
                ]
                .spacing(8)
                .align_items(Alignment::Center),
                fill_w(),
                version_pill,
            ]
            .spacing(8)
            .align_items(Alignment::Center);
            content = content.push(header);
        } else {
            let emblem = container(icon(Icon::Snowflake, 26).style(k.accent))
                .width(50)
                .height(50)
                .center_x()
                .center_y()
                .style(boxed(k.tint(k.accent), alpha(k.accent, 0.35), 0.75, 14.));
            let badges = row![version_pill, signed_pill("Signed release")]
                .spacing(8)
                .align_items(Alignment::Center);
            let fallback_hero = column![
                emblem,
                strong(format!("BeauCold {version}"), 16, k.text),
                badges,
            ]
            .spacing(8)
            .width(Length::Fill)
            .align_items(Alignment::Center);
            content = content.push(container(fallback_hero).padding([6, 0, 2, 0]));
        }

        let mut changes = Column::new().spacing(7).width(Length::Fill);
        if notes.is_empty() {
            let empty = "Signed release ready to install. No release notes for this build.";
            changes = changes.push(
                label(empty, 12, k.secondary)
                    .width(Length::Fill)
                    .horizontal_alignment(alignment::Horizontal::Center),
            );
        } else {
            for note in notes {
                changes = changes.push(
                    row![label("•", 13, k.accent), label(note, 12, k.text)]
                        .spacing(8)
                        .align_items(Alignment::Start),
                );
            }
        }
        let notes_header = row![
            strong("What's new", 12, k.secondary),
            fill_w(),
            mono(format!("build #{build}"), k.tertiary).size(11),
        ]
        .align_items(Alignment::Center);
        let notes_list = container(
            scrollable(container(changes).padding([10, 12]))
                .style(theme::Scrollable::Custom(Box::new(Rail(k)))),
        )
        .max_height(170.);
        let notes_card = container(column![
            container(notes_header).padding([8, 12]),
            hline(k),
            notes_list,
        ])
        .width(Length::Fill)
        .style(boxed(k.window, k.separator, 0.5, 10.));
        content = content.push(notes_card);

        if self.update_busy || self.update_checking {
            let progress = container(
                column![label(&self.update_status, 12, k.text), self.working_bar(k)].spacing(8),
            )
            .width(Length::Fill)
            .padding([10, 12])
            .style(boxed(k.window, k.separator, 0.5, 8.));
            content = content.push(progress);
        } else if self.update_release.is_some()
            && !self.update_status.is_empty()
            && !self.update_status.starts_with("Version ")
        {
            let err_box = container(
                row![
                    icon(Icon::AlertTriangle, 14).style(k.danger),
                    label(&self.update_status, 12, k.danger),
                ]
                .spacing(8)
                .align_items(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([8, 12])
            .style(fill(k.tint(k.danger), 8.));
            content = content.push(err_box);
        }

        let idle =
            !self.busy && !self.installing_helper && !self.update_busy && !self.update_checking;
        let install_label = if self.update_busy {
            "Installing…"
        } else {
            "Install and restart"
        };
        let actions = row![
            fill_w(),
            btn(
                k,
                Btn::Push,
                None,
                "Later",
                idle.then_some(Msg::UpdateLater),
            ),
            btn(
                k,
                Btn::Primary,
                Some(Icon::Download),
                install_label,
                idle.then_some(Msg::DownloadUpdate),
            ),
        ]
        .spacing(8)
        .align_items(Alignment::Center);
        content = content.push(actions);

        root.push(container(content).padding([16, 22, 20, 22]))
            .into()
    }
}

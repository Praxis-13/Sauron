//! macOS-inspired look: system colors, grouped lists, push buttons and switches.
use beaucold::config::ThemeMode;
use iced::{
    widget::{button, container, progress_bar, scrollable, text_input, toggler},
    Background, Border, Color, Theme,
};

/// Interface font: Apple's SF Pro when it is installed (it can't be bundled),
/// otherwise the bundled Fira Sans.
static UI_FAMILY: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();

pub fn choose_fonts() -> &'static str {
    *UI_FAMILY.get_or_init(|| {
        let installed = |family: &str| {
            std::process::Command::new(beaucold::tools::path("fc-list"))
                .args(["-q", family])
                .status()
                .is_ok_and(|s| s.success())
        };
        if installed("SF Pro Text") {
            "SF Pro Text"
        } else {
            "Fira Sans"
        }
    })
}

pub fn ui_font(weight: iced::font::Weight) -> iced::Font {
    iced::Font {
        weight,
        ..iced::Font::with_name(choose_fonts())
    }
}

pub fn rgb(n: u32) -> Color {
    Color::from_rgb8((n >> 16) as u8, (n >> 8) as u8, n as u8)
}

pub fn alpha(c: Color, a: f32) -> Color {
    Color { a, ..c }
}

/// Linear blend from `a` (t = 0) to `b` (t = 1).
pub fn mix(a: Color, b: Color, t: f32) -> Color {
    let t = t.clamp(0., 1.);
    Color {
        r: a.r + (b.r - a.r) * t,
        g: a.g + (b.g - a.g) * t,
        b: a.b + (b.b - a.b) * t,
        a: a.a + (b.a - a.a) * t,
    }
}

#[derive(Clone, Copy)]
pub struct Colors {
    pub dark: bool,
    /// Content area behind grouped lists.
    pub window: Color,
    pub sidebar: Color,
    pub titlebar: Color,
    /// Rounded grouped-list background.
    pub group: Color,
    pub separator: Color,
    pub text: Color,
    pub secondary: Color,
    pub tertiary: Color,
    pub accent: Color,
    pub danger: Color,
    pub success: Color,
    pub warning: Color,
    /// Push-button face.
    pub control: Color,
    pub control_edge: Color,
    /// Segmented-control track and its selected segment.
    pub track: Color,
    pub segment: Color,
    pub field: Color,
    pub field_edge: Color,
}

impl Colors {
    pub fn new(mode: ThemeMode) -> Self {
        let dark = mode == ThemeMode::Dark;
        let c = |d, l| rgb(if dark { d } else { l });
        Self {
            dark,
            window: c(0x1e1e1e, 0xf5f5f7),
            sidebar: c(0x2a2a2c, 0xe8e8ea),
            titlebar: c(0x262628, 0xededef),
            group: c(0x2c2c2e, 0xffffff),
            separator: c(0x3a3a3c, 0xe2e2e5),
            text: c(0xf5f5f7, 0x1d1d1f),
            secondary: c(0x98989d, 0x6e6e73),
            tertiary: c(0x636366, 0xa1a1a6),
            accent: c(0x0a84ff, 0x007aff),
            danger: c(0xff453a, 0xff3b30),
            success: c(0x30d158, 0x28a745),
            warning: c(0xff9f0a, 0xc77700),
            control: c(0x3a3a3c, 0xffffff),
            control_edge: c(0x48484a, 0xd1d1d6),
            track: c(0x3a3a3c, 0xe3e3e8),
            segment: c(0x636366, 0xffffff),
            field: c(0x1c1c1e, 0xffffff),
            field_edge: c(0x48484a, 0xd1d1d6),
        }
    }
    /// Soft tint of a status color, used behind text of that color.
    pub fn tint(&self, c: Color) -> Color {
        alpha(c, if self.dark { 0.18 } else { 0.12 })
    }
}

pub fn boxed(bg: Color, edge: Color, width: f32, radius: f32) -> container::Appearance {
    container::Appearance {
        background: Some(bg.into()),
        border: Border {
            color: edge,
            width,
            radius: radius.into(),
        },
        ..Default::default()
    }
}

pub fn fill(bg: Color, radius: f32) -> container::Appearance {
    boxed(bg, Color::TRANSPARENT, 0., radius)
}

#[derive(Clone, Copy)]
pub enum Btn {
    /// Standard bordered push button.
    Push,
    /// The one blue default button on a screen.
    Primary,
    Destructive,
    /// Sidebar source-list item.
    Nav(bool),
    /// Text-only, for icon buttons and links.
    Plain,
    /// Window control circle.
    Light(Color),
    /// Segmented-control segment.
    Segment(bool),
}

pub struct ButtonPaint(pub Colors, pub Btn);

impl button::StyleSheet for ButtonPaint {
    type Style = Theme;
    fn active(&self, _: &Theme) -> button::Appearance {
        let k = self.0;
        let (bg, fg, edge, radius) = match self.1 {
            Btn::Push => (Some(k.control), k.text, k.control_edge, 6.),
            Btn::Primary => (Some(k.accent), Color::WHITE, Color::TRANSPARENT, 6.),
            Btn::Destructive => (Some(k.danger), Color::WHITE, Color::TRANSPARENT, 6.),
            Btn::Nav(true) => (Some(k.accent), Color::WHITE, Color::TRANSPARENT, 6.),
            Btn::Nav(false) => (None, k.text, Color::TRANSPARENT, 6.),
            Btn::Plain => (None, k.secondary, Color::TRANSPARENT, 6.),
            Btn::Light(c) => (
                Some(c),
                alpha(Color::BLACK, 0.55),
                alpha(Color::BLACK, 0.12),
                6.,
            ),
            Btn::Segment(true) => (Some(k.segment), k.text, Color::TRANSPARENT, 5.),
            Btn::Segment(false) => (None, k.text, Color::TRANSPARENT, 5.),
        };
        button::Appearance {
            background: bg.map(Background::from),
            text_color: fg,
            border: Border {
                color: edge,
                width: if edge == Color::TRANSPARENT { 0. } else { 0.5 },
                radius: radius.into(),
            },
            ..Default::default()
        }
    }
    fn hovered(&self, t: &Theme) -> button::Appearance {
        let k = self.0;
        let mut a = self.active(t);
        let shade = if k.dark { Color::WHITE } else { Color::BLACK };
        a.background = Some(
            match (self.1, a.background) {
                (Btn::Nav(false) | Btn::Segment(false), _) => alpha(shade, 0.06),
                (Btn::Plain, _) => Color::TRANSPARENT,
                (_, Some(Background::Color(c))) => mix(c, shade, 0.08),
                _ => Color::TRANSPARENT,
            }
            .into(),
        );
        if matches!(self.1, Btn::Plain) {
            a.text_color = k.text;
        }
        a
    }
    fn pressed(&self, t: &Theme) -> button::Appearance {
        let mut a = self.hovered(t);
        if let Some(Background::Color(c)) = a.background {
            a.background = Some(mix(c, Color::BLACK, 0.1).into());
        }
        a
    }
    fn disabled(&self, t: &Theme) -> button::Appearance {
        let mut a = self.active(t);
        a.text_color = alpha(a.text_color, 0.4);
        if let Some(Background::Color(c)) = a.background {
            a.background = Some(alpha(c, c.a * 0.5).into());
        }
        a
    }
}

pub struct SwitchPaint(pub Colors);
impl toggler::StyleSheet for SwitchPaint {
    type Style = Theme;
    fn active(&self, _: &Theme, on: bool) -> toggler::Appearance {
        toggler::Appearance {
            background: if on {
                self.0.accent
            } else {
                self.0.control_edge
            },
            background_border_width: 0.,
            background_border_color: Color::TRANSPARENT,
            foreground: Color::WHITE,
            foreground_border_width: 0.5,
            foreground_border_color: alpha(Color::BLACK, 0.12),
        }
    }
    fn hovered(&self, t: &Theme, on: bool) -> toggler::Appearance {
        self.active(t, on)
    }
}

pub struct EntryPaint(pub Colors);
impl text_input::StyleSheet for EntryPaint {
    type Style = Theme;
    fn active(&self, _: &Theme) -> text_input::Appearance {
        text_input::Appearance {
            background: self.0.field.into(),
            border: Border {
                color: self.0.field_edge,
                width: 0.5,
                radius: 6.into(),
            },
            icon_color: self.0.secondary,
        }
    }
    fn focused(&self, t: &Theme) -> text_input::Appearance {
        let mut a = self.active(t);
        a.border.color = alpha(self.0.accent, 0.8);
        a.border.width = 2.;
        a
    }
    fn placeholder_color(&self, _: &Theme) -> Color {
        self.0.tertiary
    }
    fn value_color(&self, _: &Theme) -> Color {
        self.0.text
    }
    fn disabled_color(&self, _: &Theme) -> Color {
        self.0.tertiary
    }
    fn selection_color(&self, _: &Theme) -> Color {
        alpha(self.0.accent, 0.35)
    }
    fn disabled(&self, t: &Theme) -> text_input::Appearance {
        self.active(t)
    }
}

pub struct Rail(pub Colors);
impl scrollable::StyleSheet for Rail {
    type Style = Theme;
    fn active(&self, _: &Theme) -> scrollable::Appearance {
        use scrollable::{Appearance, Scrollbar, Scroller};
        Appearance {
            container: Default::default(),
            gap: None,
            scrollbar: Scrollbar {
                background: None,
                border: Border::default(),
                scroller: Scroller {
                    color: alpha(self.0.secondary, 0.45),
                    border: Border {
                        radius: 4.into(),
                        ..Border::default()
                    },
                },
            },
        }
    }
    fn hovered(&self, theme: &Theme, on_rail: bool) -> scrollable::Appearance {
        let mut rail = self.active(theme);
        if on_rail {
            rail.scrollbar.scroller.color = self.0.secondary;
        }
        rail
    }
}

pub struct BarPaint(pub Color, pub Color);
impl progress_bar::StyleSheet for BarPaint {
    type Style = Theme;
    fn appearance(&self, _: &Theme) -> progress_bar::Appearance {
        progress_bar::Appearance {
            background: self.0.into(),
            bar: self.1.into(),
            border_radius: 2.into(),
        }
    }
}

use beaucold::config::ThemeMode;
use iced::{
    widget::{button, container},
    Border, Color, Theme,
};
pub fn rgb(n: u32) -> Color {
    Color::from_rgb8((n >> 16) as u8, (n >> 8) as u8, n as u8)
}
#[derive(Clone, Copy)]
pub struct Colors {
    pub bg: Color,
    pub header: Color,
    pub card: Color,
    pub inset: Color,
    pub selected: Color,
    pub border: Color,
    pub text: Color,
    pub muted: Color,
    pub positive: Color,
    pub warning: Color,
    pub error: Color,
}
impl Colors {
    pub fn new(mode: ThemeMode) -> Self {
        let dark = mode == ThemeMode::Dark;
        let c = |d, l| rgb(if dark { d } else { l });
        Self {
            bg: c(0x2c2c2c, 0xf6f5f4),
            header: c(0x242424, 0xebebeb),
            card: c(0x363636, 0xffffff),
            inset: c(0x262626, 0xf3f3f3),
            selected: c(0x444444, 0xe6e5e3),
            border: c(0x474747, 0xdad7d4),
            text: c(0xf7f7f7, 0x2e2e2e),
            muted: c(0xb5b5b5, 0x5e5e5e),
            positive: c(0x57e389, 0x087d1b),
            warning: c(0xffa476, 0x9d3c12),
            error: c(0xff94a0, 0xc7162b),
        }
    }
}
pub fn surface(bg: Color, edge: Color, r: f32) -> container::Appearance {
    container::Appearance {
        background: Some(bg.into()),
        border: Border {
            color: edge,
            width: 1.,
            radius: r.into(),
        },
        ..Default::default()
    }
}
pub struct Paint(pub Color, pub Color);
impl button::StyleSheet for Paint {
    type Style = Theme;
    fn active(&self, _: &Theme) -> button::Appearance {
        button::Appearance {
            background: Some(self.0.into()),
            text_color: self.1,
            border: Border {
                radius: 7.into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }
    fn hovered(&self, t: &Theme) -> button::Appearance {
        let mix = |a: f32, b: f32| a * 0.90 + b * 0.10;
        let c = Color::from_rgb(
            mix(self.0.r, self.1.r),
            mix(self.0.g, self.1.g),
            mix(self.0.b, self.1.b),
        );
        button::Appearance {
            background: Some(c.into()),
            ..self.active(t)
        }
    }
}

pub struct SwitchPaint(pub Colors);
impl iced::widget::toggler::StyleSheet for SwitchPaint {
    type Style = Theme;
    fn active(&self, _: &Theme, on: bool) -> iced::widget::toggler::Appearance {
        iced::widget::toggler::Appearance {
            background: if on { rgb(0xe95420) } else { self.0.selected },
            background_border_width: 1.,
            background_border_color: self.0.border,
            foreground: Color::WHITE,
            foreground_border_width: 0.,
            foreground_border_color: Color::TRANSPARENT,
        }
    }
    fn hovered(&self, t: &Theme, on: bool) -> iced::widget::toggler::Appearance {
        iced::widget::toggler::Appearance {
            background_border_color: rgb(0xe95420),
            ..self.active(t, on)
        }
    }
}

pub struct EntryPaint(pub Colors);
impl iced::widget::text_input::StyleSheet for EntryPaint {
    type Style = Theme;
    fn active(&self, _: &Theme) -> iced::widget::text_input::Appearance {
        iced::widget::text_input::Appearance {
            background: self.0.inset.into(),
            border: Border {
                color: self.0.border,
                width: 1.,
                radius: 7.into(),
            },
            icon_color: self.0.muted,
        }
    }
    fn focused(&self, t: &Theme) -> iced::widget::text_input::Appearance {
        let mut a = self.active(t);
        a.border.color = rgb(0xe95420);
        a.border.width = 2.;
        a
    }
    fn placeholder_color(&self, _: &Theme) -> Color {
        self.0.muted
    }
    fn value_color(&self, _: &Theme) -> Color {
        self.0.text
    }
    fn disabled_color(&self, _: &Theme) -> Color {
        self.0.muted
    }
    fn selection_color(&self, _: &Theme) -> Color {
        Color::from_rgba8(233, 84, 32, 0.45)
    }
    fn disabled(&self, t: &Theme) -> iced::widget::text_input::Appearance {
        self.active(t)
    }
}

pub struct Rail(pub Colors);
impl iced::widget::scrollable::StyleSheet for Rail {
    type Style = Theme;
    fn active(&self, _: &Theme) -> iced::widget::scrollable::Appearance {
        use iced::widget::scrollable::{Appearance, Scrollbar, Scroller};
        Appearance {
            container: Default::default(),
            gap: None,
            scrollbar: Scrollbar {
                background: None,
                border: Border::default(),
                scroller: Scroller {
                    color: Color {
                        a: 0.48,
                        ..self.0.muted
                    },
                    border: Border {
                        radius: 4.into(),
                        ..Border::default()
                    },
                },
            },
        }
    }
    fn hovered(&self, theme: &Theme, on_rail: bool) -> iced::widget::scrollable::Appearance {
        let mut rail = self.active(theme);
        if on_rail {
            rail.scrollbar.scroller.color = self.0.muted;
        }
        rail
    }
}

//! Small looping animations for the browser and vault setup, in the soft
//! style of iOS: rounded tiles with gentle gradients and shadows, a padlock
//! whose shackle springs shut, code typing itself in, capsule labels, an
//! activity spinner and a check mark that draws itself. Each frame is a pure
//! function of time, redrawn while the setup is open.
use super::Msg;
use crate::{
    icons::{self, Icon},
    theme::{alpha, Colors},
};
use iced::{
    alignment, mouse,
    widget::canvas::{self, gradient, path::Arc, stroke, Frame, Geometry, Path, Stroke, Text},
    Color, Pixels, Point, Radians, Rectangle, Renderer, Size, Theme, Vector,
};
use std::f32::consts::{PI, TAU};

/// Height of every scene; the width fills the sheet.
pub const HEIGHT: f32 = 150.;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scene {
    /// A document goes into the padlock and comes out encrypted; unlocked,
    /// it comes back readable.
    Vault,
    /// A browser's passwords, history and cookies float into the padlock.
    Browser,
    /// Working: an activity spinner around the padlock.
    Working,
    /// Finished: a check mark draws itself in a green circle.
    Done,
}

pub struct Story {
    pub scene: Scene,
    /// Seconds on the app's clock.
    pub t: f32,
    pub k: Colors,
    /// False when the person asked for reduced motion: a still frame.
    pub motion: bool,
}

// ------------------------------------------------------------- Motion curves

/// 0 → 1, easing in and out.
fn ease(x: f32) -> f32 {
    let x = x.clamp(0., 1.);
    x * x * (3. - 2. * x)
}

/// 0 → 1 with a small overshoot that settles, like an iOS spring.
fn spring(x: f32) -> f32 {
    if x <= 0. {
        return 0.;
    }
    1. - (-7. * x).exp() * (11. * x).cos()
}

/// Where `t` sits between `from` and `to`, as 0..1.
fn span(t: f32, from: f32, to: f32) -> f32 {
    ((t - from) / (to - from)).clamp(0., 1.)
}

fn mix(a: Color, b: Color, x: f32) -> Color {
    Color {
        r: a.r + (b.r - a.r) * x,
        g: a.g + (b.g - a.g) * x,
        b: a.b + (b.b - a.b) * x,
        a: a.a + (b.a - a.a) * x,
    }
}

fn lighter(c: Color, x: f32) -> Color {
    mix(c, Color::WHITE, x)
}

fn darker(c: Color, x: f32) -> Color {
    mix(c, Color::BLACK, x)
}

// ----------------------------------------------------------------- Drawing

/// A rounded rectangle centred on `c`.
fn rounded(c: Point, size: Size, r: f32) -> Path {
    let (x, y) = (c.x - size.width / 2., c.y - size.height / 2.);
    let (w, h) = (size.width, size.height);
    let r = r.min(w / 2.).min(h / 2.);
    Path::new(|b| {
        b.move_to(Point::new(x + r, y));
        b.line_to(Point::new(x + w - r, y));
        b.arc_to(Point::new(x + w, y), Point::new(x + w, y + r), r);
        b.line_to(Point::new(x + w, y + h - r));
        b.arc_to(Point::new(x + w, y + h), Point::new(x + w - r, y + h), r);
        b.line_to(Point::new(x + r, y + h));
        b.arc_to(Point::new(x, y + h), Point::new(x, y + h - r), r);
        b.line_to(Point::new(x, y + r));
        b.arc_to(Point::new(x, y), Point::new(x + r, y), r);
        b.close();
    })
}

/// A soft drop shadow under a rounded shape: a few faint, growing layers.
fn shadow(frame: &mut Frame, c: Point, size: Size, r: f32, k: Colors, strength: f32) {
    let base = if k.dark { 0.35 } else { 0.10 };
    for i in 1..=4 {
        let grow = i as f32 * 2.;
        frame.fill(
            &rounded(
                c + Vector::new(0., 3. + i as f32),
                Size::new(size.width + grow, size.height + grow),
                r + grow / 2.,
            ),
            alpha(Color::BLACK, base * strength / i as f32),
        );
    }
}

/// A tile with a top-to-bottom gradient, a shadow and a thin edge.
fn tile(frame: &mut Frame, c: Point, size: Size, r: f32, top: Color, bottom: Color, k: Colors) {
    shadow(frame, c, size, r, k, 1.);
    let shape = rounded(c, size, r);
    let fill = gradient::Linear::new(
        Point::new(c.x, c.y - size.height / 2.),
        Point::new(c.x, c.y + size.height / 2.),
    )
    .add_stop(0., top)
    .add_stop(1., bottom);
    frame.fill(&shape, fill);
    frame.stroke(
        &shape,
        Stroke::default()
            .with_color(alpha(Color::WHITE, if k.dark { 0.10 } else { 0.55 }))
            .with_width(1.),
    );
}

fn glyph(frame: &mut Frame, icon: Icon, at: Point, size: f32, color: Color) {
    frame.fill_text(Text {
        content: icon.glyph().to_string(),
        position: at,
        color,
        size: Pixels(size),
        line_height: iced::widget::text::LineHeight::Relative(1.0),
        font: icons::FONT,
        horizontal_alignment: alignment::Horizontal::Center,
        vertical_alignment: alignment::Vertical::Center,
        shaping: iced::widget::text::Shaping::Basic,
    });
}

fn words(frame: &mut Frame, text: &str, at: Point, size: f32, color: Color, font: iced::Font) {
    frame.fill_text(Text {
        content: text.into(),
        position: at,
        color,
        size: Pixels(size),
        line_height: iced::widget::text::LineHeight::Relative(1.0),
        font,
        horizontal_alignment: alignment::Horizontal::Center,
        vertical_alignment: alignment::Vertical::Center,
        shaping: iced::widget::text::Shaping::Basic,
    });
}

/// A capsule label with a coloured dot, like an iOS status pill.
fn capsule(frame: &mut Frame, c: Point, text: &str, color: Color, k: Colors) {
    let width = 22. + text.chars().count() as f32 * 6.6;
    let shape = rounded(c, Size::new(width, 22.), 11.);
    frame.fill(&shape, alpha(color, if k.dark { 0.18 } else { 0.12 }));
    frame.fill(
        &Path::circle(Point::new(c.x - width / 2. + 11., c.y), 3.5),
        color,
    );
    words(
        frame,
        text,
        c + Vector::new(5., -0.5),
        11.5,
        color,
        iced::Font::DEFAULT,
    );
}

/// The padlock: a gradient body and a shackle lifted by `open` (0 shut, 1 open).
fn padlock(frame: &mut Frame, c: Point, scale: f32, open: f32, color: Color, k: Colors) {
    let body = Size::new(44. * scale, 36. * scale);
    let body_c = c + Vector::new(0., 9. * scale);
    // Shackle: an arch whose legs drop into the body; it lifts when open.
    let lift = open * 9. * scale;
    let sw = 6. * scale;
    let radius = 12. * scale;
    let top = body_c.y - body.height / 2. - 2. * scale - lift;
    let shackle = Path::new(|b| {
        b.move_to(Point::new(
            c.x - radius,
            body_c.y - body.height / 2. + 2. - lift * 0.2,
        ));
        b.line_to(Point::new(c.x - radius, top));
        b.arc(Arc {
            center: Point::new(c.x, top),
            radius,
            start_angle: Radians(PI),
            end_angle: Radians(TAU),
        });
        // Shut, the right leg goes into the body; open, it hangs clear of it.
        let body_top = body_c.y - body.height / 2.;
        let shut_end = body_top + 4. * scale;
        let open_end = top + 7. * scale;
        let open = open.clamp(0., 1.2);
        b.line_to(Point::new(
            c.x + radius,
            shut_end + (open_end - shut_end) * open,
        ));
    });
    frame.stroke(
        &shackle,
        Stroke::default()
            .with_color(if k.dark {
                lighter(k.secondary, 0.35)
            } else {
                darker(k.secondary, 0.1)
            })
            .with_width(sw)
            .with_line_cap(stroke::LineCap::Round),
    );
    tile(
        frame,
        body_c,
        body,
        9. * scale,
        lighter(color, 0.25),
        darker(color, 0.15),
        k,
    );
    // Keyhole.
    frame.fill(
        &Path::circle(body_c + Vector::new(0., -3. * scale), 4. * scale),
        alpha(Color::WHITE, 0.9),
    );
    frame.fill(
        &rounded(
            body_c + Vector::new(0., 4. * scale),
            Size::new(3.5 * scale, 9. * scale),
            1.7 * scale,
        ),
        alpha(Color::WHITE, 0.9),
    );
}

/// A readable document tile: a header bar and text lines.
fn document(frame: &mut Frame, c: Point, scale: f32, k: Colors, fade: f32) {
    let size = Size::new(58. * scale, 72. * scale);
    let paper = if k.dark {
        Color::from_rgb8(0x3a, 0x3a, 0x3c)
    } else {
        Color::WHITE
    };
    tile(
        frame,
        c,
        size,
        12. * scale,
        alpha(lighter(paper, 0.06), fade),
        alpha(paper, fade),
        k,
    );
    let left = c.x - size.width / 2. + 10. * scale;
    frame.fill(
        &rounded(
            Point::new(c.x, c.y - 22. * scale),
            Size::new(38. * scale, 6. * scale),
            3. * scale,
        ),
        alpha(k.accent, 0.85 * fade),
    );
    for (i, w) in [36., 30., 36., 22.].iter().enumerate() {
        let y = c.y - 8. * scale + i as f32 * 9. * scale;
        frame.fill(
            &rounded(
                Point::new(left + w * scale / 2., y),
                Size::new(w * scale, 4. * scale),
                2. * scale,
            ),
            alpha(k.secondary, 0.55 * fade),
        );
    }
}

/// An encrypted tile: code typing itself in, `shown` characters so far.
fn ciphertext(frame: &mut Frame, c: Point, scale: f32, k: Colors, shown: usize, fade: f32) {
    let size = Size::new(58. * scale, 72. * scale);
    tile(
        frame,
        c,
        size,
        12. * scale,
        alpha(lighter(k.accent, 0.15), fade),
        alpha(darker(k.accent, 0.25), fade),
        k,
    );
    let rows = ["7f3a9c", "c0e15b", "d82a4e", "19bf07"];
    let mut left = shown;
    for (i, row) in rows.iter().enumerate() {
        let take = left.min(row.len());
        left -= take;
        if take == 0 {
            break;
        }
        words(
            frame,
            &row[..take],
            Point::new(
                c.x - (row.len() - take) as f32 * 2.9 * scale,
                c.y - 19. * scale + i as f32 * 12. * scale,
            ),
            10. * scale,
            alpha(Color::WHITE, 0.95 * fade),
            iced::Font::MONOSPACE,
        );
    }
}

/// A browser window: traffic lights, a tab and an address bar.
fn browser_window(frame: &mut Frame, c: Point, k: Colors) {
    let size = Size::new(110., 80.);
    let paper = if k.dark {
        Color::from_rgb8(0x3a, 0x3a, 0x3c)
    } else {
        Color::WHITE
    };
    tile(frame, c, size, 12., lighter(paper, 0.05), paper, k);
    let top = c.y - size.height / 2.;
    for (i, color) in [k.danger, k.warning, k.success].into_iter().enumerate() {
        frame.fill(
            &Path::circle(Point::new(c.x - 43. + i as f32 * 9., top + 10.), 3.),
            color,
        );
    }
    frame.fill(
        &rounded(Point::new(c.x + 6., top + 24.), Size::new(84., 12.), 6.),
        alpha(k.secondary, 0.25),
    );
    glyph(
        frame,
        Icon::Lock,
        Point::new(c.x - 28., top + 24.),
        9.,
        k.secondary,
    );
    for (i, w) in [70., 56., 64.].iter().enumerate() {
        frame.fill(
            &rounded(
                Point::new(c.x - 45. + w / 2., top + 44. + i as f32 * 9.),
                Size::new(*w, 4.),
                2.,
            ),
            alpha(k.secondary, 0.4),
        );
    }
}

/// An expanding, fading ring: the moment something locks.
fn ripple(frame: &mut Frame, c: Point, age: f32, color: Color) {
    if !(0. ..1.).contains(&age) {
        return;
    }
    frame.stroke(
        // Stays inside the panel at its largest.
        &Path::circle(c, 34. + 16. * ease(age)),
        Stroke::default()
            .with_color(alpha(color, 0.45 * (1. - age)))
            .with_width(3.),
    );
}

impl canvas::Program<Msg> for Story {
    type State = ();

    fn draw(
        &self,
        _state: &(),
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let k = self.k;
        let c = frame.center() + Vector::new(0., -8.);
        match self.scene {
            Scene::Vault => {
                // An 8-second story: lock (0–4 s), then unlock (4–8 s).
                let t = if self.motion { self.t % 8. } else { 3.6 };
                let left = Point::new(c.x - 130., c.y);
                let right = Point::new(c.x + 130., c.y);
                let locking = t < 4.;
                let (open, slide, emerge, typing, snap) = if locking {
                    (
                        1. - spring(span(t, 1.6, 2.6)),
                        ease(span(t, 0.6, 1.6)),
                        ease(span(t, 1.9, 2.9)),
                        span(t, 2.4, 3.6),
                        t - 1.6,
                    )
                } else {
                    let u = t - 4.;
                    (
                        spring(span(u, 0.4, 1.4)),
                        1. - ease(span(u, 1.9, 2.9)),
                        1. - ease(span(u, 0.8, 1.8)),
                        1. - span(u, 0.8, 1.4),
                        -1.,
                    )
                };
                // Locking: the document slides from the left into the lock,
                // then the code tile comes out on the right. Unlocking
                // reverses it.
                if slide < 1. {
                    let at = Point::new(left.x + (c.x - left.x) * slide, c.y);
                    let fade = 1. - span(slide, 0.75, 1.);
                    document(&mut frame, at, 1. - 0.15 * slide, k, fade);
                }
                if emerge > 0. {
                    let at = Point::new(c.x + (right.x - c.x) * emerge, c.y);
                    let fade = span(emerge, 0., 0.25);
                    ciphertext(
                        &mut frame,
                        at,
                        0.85 + 0.15 * emerge,
                        k,
                        (typing * 24.) as usize,
                        fade,
                    );
                }
                ripple(&mut frame, c, snap / 0.9, k.success);
                let lock_color = mix(k.accent, k.success, 1. - open.clamp(0., 1.));
                padlock(&mut frame, c, 1., open, lock_color, k);
                let shut = open < 0.5;
                capsule(
                    &mut frame,
                    Point::new(c.x, c.y + 58.),
                    if shut { "Locked" } else { "Unlocked" },
                    if shut { k.success } else { k.accent },
                    k,
                );
                words(
                    &mut frame,
                    "your files",
                    Point::new(left.x, c.y + 58.),
                    11.,
                    k.secondary,
                    iced::Font::DEFAULT,
                );
                words(
                    &mut frame,
                    "encrypted",
                    Point::new(right.x, c.y + 58.),
                    11.,
                    k.secondary,
                    iced::Font::DEFAULT,
                );
            }
            Scene::Browser => {
                let t = if self.motion { self.t % 6. } else { 4.5 };
                let window = Point::new(c.x - 120., c.y);
                let lock = Point::new(c.x + 130., c.y);
                browser_window(&mut frame, window, k);
                // Each secret lifts out of the window, floats over and lands
                // in the lock, which bounces a little.
                let secrets = [
                    (Icon::Key, "Passwords", 0.4),
                    (Icon::List, "History", 1.6),
                    (Icon::FileText, "Cookies", 2.8),
                ];
                let mut bounce: f32 = 0.;
                for (icon, name, start) in secrets {
                    let p = span(t, start, start + 1.6);
                    let landed = t - (start + 1.6);
                    if (0. ..0.6).contains(&landed) {
                        bounce = bounce.max((landed / 0.6 * PI).sin());
                    }
                    if p <= 0. || p >= 1. {
                        continue;
                    }
                    let x = window.x + (lock.x - window.x) * ease(p);
                    let y = c.y - (p * PI).sin() * 42.;
                    // In from the window; out (shrinking) just before the lock.
                    let fade = span(p, 0., 0.15) * (1. - span(p, 0.55, 0.72));
                    if fade <= 0. {
                        continue;
                    }
                    let shrink = 1. - 0.35 * span(p, 0.5, 0.72);
                    let width = (30. + name.len() as f32 * 6.4) * shrink;
                    let chip = Point::new(x, y);
                    shadow(
                        &mut frame,
                        chip,
                        Size::new(width, 24. * shrink),
                        12. * shrink,
                        k,
                        0.6 * fade,
                    );
                    frame.fill(
                        &rounded(chip, Size::new(width, 24. * shrink), 12. * shrink),
                        alpha(
                            if k.dark {
                                Color::from_rgb8(0x48, 0x48, 0x4a)
                            } else {
                                Color::WHITE
                            },
                            fade,
                        ),
                    );
                    glyph(
                        &mut frame,
                        icon,
                        chip + Vector::new(-width / 2. + 13., 0.),
                        12.,
                        alpha(k.accent, fade),
                    );
                    words(
                        &mut frame,
                        name,
                        chip + Vector::new(8., 0.5),
                        11.,
                        alpha(k.text, fade),
                        iced::Font::DEFAULT,
                    );
                }
                padlock(
                    &mut frame,
                    lock + Vector::new(0., -4. * bounce),
                    1. + 0.06 * bounce,
                    0.,
                    k.success,
                    k,
                );
                words(
                    &mut frame,
                    "your browser",
                    Point::new(window.x, c.y + 58.),
                    11.,
                    k.secondary,
                    iced::Font::DEFAULT,
                );
                capsule(
                    &mut frame,
                    Point::new(lock.x, c.y + 58.),
                    "Encrypted",
                    k.success,
                    k,
                );
            }
            Scene::Working => {
                let t = if self.motion { self.t } else { 0. };
                // iOS activity indicator: 12 rounded spokes, the brightest
                // one turning.
                let breathe = 1. + 0.03 * (t * TAU / 2.).sin();
                padlock(&mut frame, c, 0.9 * breathe, 0., k.accent, k);
                let step = (t * 12.).floor();
                for i in 0..12 {
                    let angle = i as f32 * TAU / 12. - PI / 2.;
                    let age = ((step - i as f32).rem_euclid(12.)) / 12.;
                    let (inner, outer) = (48., 60.);
                    let spoke = Path::new(|b| {
                        b.move_to(c + Vector::new(angle.cos() * inner, angle.sin() * inner));
                        b.line_to(c + Vector::new(angle.cos() * outer, angle.sin() * outer));
                    });
                    frame.stroke(
                        &spoke,
                        Stroke::default()
                            .with_color(alpha(k.secondary, 1. - 0.85 * age))
                            .with_width(4.)
                            .with_line_cap(stroke::LineCap::Round),
                    );
                }
            }
            Scene::Done => {
                // Plays over 1.4 s, then rests; repeats every 4 s.
                let t = if self.motion { self.t % 4. } else { 2. };
                let grow = spring(span(t, 0., 0.7));
                let r = 34. * grow;
                if r > 0.5 {
                    shadow(&mut frame, c, Size::new(2. * r, 2. * r), r, k, grow.min(1.));
                    let fill =
                        gradient::Linear::new(Point::new(c.x, c.y - r), Point::new(c.x, c.y + r))
                            .add_stop(0., lighter(k.success, 0.2))
                            .add_stop(1., darker(k.success, 0.15));
                    frame.fill(&Path::circle(c, r), fill);
                }
                // The check draws itself along its two strokes.
                let drawn = ease(span(t, 0.35, 0.95));
                let a = c + Vector::new(-14., 1.);
                let b = c + Vector::new(-4., 11.);
                let d = c + Vector::new(15., -10.);
                let first = (b - a).x.hypot((b - a).y);
                let second = (d - b).x.hypot((d - b).y);
                let length = drawn * (first + second);
                if length > 0. {
                    let check = Path::new(|p| {
                        p.move_to(a);
                        if length <= first {
                            p.line_to(a + (b - a) * (length / first));
                        } else {
                            p.line_to(b);
                            p.line_to(b + (d - b) * ((length - first) / second));
                        }
                    });
                    frame.stroke(
                        &check,
                        Stroke::default()
                            .with_color(Color::WHITE)
                            .with_width(5.)
                            .with_line_cap(stroke::LineCap::Round)
                            .with_line_join(stroke::LineJoin::Round),
                    );
                }
                // A small burst of sparkles as it completes.
                let burst = span(t, 0.8, 1.6);
                if burst > 0. && burst < 1. {
                    for i in 0..8 {
                        let angle = i as f32 * TAU / 8. + 0.3;
                        let dist = 44. + 22. * ease(burst);
                        let at = c + Vector::new(angle.cos() * dist, angle.sin() * dist);
                        let color = if i % 2 == 0 { k.success } else { k.accent };
                        frame.fill(
                            &Path::circle(at, 3. * (1. - burst)),
                            alpha(color, 1. - burst),
                        );
                    }
                }
                capsule(
                    &mut frame,
                    Point::new(c.x, c.y + 58.),
                    "Protected",
                    k.success,
                    k,
                );
            }
        }
        vec![frame.into_geometry()]
    }
}

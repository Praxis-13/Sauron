//! The phone pairing QR code, drawn crisply on the canvas (black on white,
//! with the quiet border scanners need), framed by breathing iOS-style
//! viewfinder corners and a gentle scan shimmer.
use super::Msg;
use crate::theme::{alpha, Colors};
use iced::{
    mouse,
    widget::canvas::{self, gradient, stroke, Frame, Geometry, Path, Stroke},
    Color, Point, Rectangle, Renderer, Size, Theme,
};

pub struct Qr {
    pub width: usize,
    pub modules: Vec<bool>,
    pub t: f32,
    pub k: Colors,
}

fn rounded_rect(origin: Point, size: Size, r: f32) -> Path {
    let (x, y) = (origin.x, origin.y);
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

impl canvas::Program<Msg> for Qr {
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
        let outer = bounds.width.min(bounds.height);
        // Leave room around the white card for the breathing corner brackets.
        let margin = 14.;
        let side = (outer - margin * 2.).max(64.);
        let origin = Point::new((bounds.width - side) / 2., (bounds.height - side) / 2.);

        // Soft layered iOS shadow behind the white QR card.
        let base = if self.k.dark { 0.36 } else { 0.10 };
        for i in 1..=4 {
            let grow = i as f32 * 2.;
            frame.fill(
                &rounded_rect(
                    Point::new(origin.x - grow / 2., origin.y + 2. + i as f32 - grow / 2.),
                    Size::new(side + grow, side + grow),
                    14. + grow / 2.,
                ),
                alpha(Color::BLACK, base / i as f32),
            );
        }

        // Rounded white card with the quiet border cameras need.
        let card = rounded_rect(origin, Size::new(side, side), 14.);
        frame.fill(&card, Color::WHITE);
        frame.stroke(
            &card,
            Stroke::default()
                .with_color(alpha(Color::BLACK, if self.k.dark { 0.0 } else { 0.08 }))
                .with_width(1.),
        );

        // Four modules of white around the code.
        let cells = (self.width + 8) as f32;
        let cell = (side / cells).floor().max(1.);
        let used = cell * cells;
        let start = Point::new(
            origin.x + (side - used) / 2. + 4. * cell,
            origin.y + (side - used) / 2. + 4. * cell,
        );
        let dark = Path::new(|b| {
            for (i, on) in self.modules.iter().enumerate() {
                if *on {
                    let (x, y) = ((i % self.width) as f32, (i / self.width) as f32);
                    b.rectangle(
                        Point::new(start.x + x * cell, start.y + y * cell),
                        Size::new(cell, cell),
                    );
                }
            }
        });
        frame.fill(&dark, Color::BLACK);

        // Very faint blue scan shimmer so the code stays crisp for every camera.
        let sweep = 0.5 + 0.5 * (self.t * 2.2).sin();
        let sy = origin.y + 14. + sweep * (side - 28.);
        let band = gradient::Linear::new(
            Point::new(origin.x, sy - 10.),
            Point::new(origin.x, sy + 10.),
        )
        .add_stop(0., alpha(self.k.accent, 0.))
        .add_stop(0.5, alpha(self.k.accent, 0.14))
        .add_stop(1., alpha(self.k.accent, 0.));
        frame.fill_rectangle(
            Point::new(origin.x + 8., sy - 10.),
            Size::new(side - 16., 20.),
            band,
        );

        // Breathing iOS viewfinder corner brackets around the card.
        let pulse = (self.t * 3.0).sin() * 2.4;
        let pad = 7. + pulse;
        let left = origin.x - pad;
        let right = origin.x + side + pad;
        let top = origin.y - pad;
        let bottom = origin.y + side + pad;
        let arm = 18.;
        let bracket_stroke = Stroke::default()
            .with_color(self.k.accent)
            .with_width(3.)
            .with_line_cap(stroke::LineCap::Round)
            .with_line_join(stroke::LineJoin::Round);
        let brackets = Path::new(|b| {
            for (bx, by, dx, dy) in [
                (left, top, arm, arm),
                (right, top, -arm, arm),
                (left, bottom, arm, -arm),
                (right, bottom, -arm, -arm),
            ] {
                b.move_to(Point::new(bx + dx, by));
                b.line_to(Point::new(bx, by));
                b.line_to(Point::new(bx, by + dy));
            }
        });
        frame.stroke(&brackets, bracket_stroke);

        vec![frame.into_geometry()]
    }
}

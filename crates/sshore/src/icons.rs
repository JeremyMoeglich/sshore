//! Lucide icons (`assets/icons`, ISC licensed), drawn as strokes: no icon font, no images.
//!
//! Each SVG is reduced to polylines in its 24×24 box the first time it is drawn; painting scales
//! them into the given rect with Lucide's 2-unit stroke.

use std::sync::OnceLock;

use egui::{Color32, Painter, Pos2, Rect, Shape, Stroke, pos2, vec2};

#[derive(Clone, Copy)]
pub enum Icon {
    Search,
    Lock,
    LockOpen,
    Refresh,
    Settings,
    Edit,
    Play,
    Folder,
    FolderOpen,
    Back,
    Eye,
    EyeOff,
    Close,
    Server,
    File,
    Alert,
    Check,
    Plus,
    Trash,
    /// A rule: settings for hosts matching a pattern or condition.
    Split,
    Right,
    Down,
    Terminal,
    Open,
    Key,
    Network,
    Route,
    Info,
}

const COUNT: usize = Icon::Info as usize + 1;

impl Icon {
    fn svg(self) -> &'static str {
        match self {
            Self::Search => include_str!("../assets/icons/search.svg"),
            Self::Lock => include_str!("../assets/icons/lock-keyhole.svg"),
            Self::LockOpen => include_str!("../assets/icons/lock-keyhole-open.svg"),
            Self::Refresh => include_str!("../assets/icons/refresh-cw.svg"),
            Self::Settings => include_str!("../assets/icons/settings.svg"),
            Self::Edit => include_str!("../assets/icons/square-pen.svg"),
            Self::Play => include_str!("../assets/icons/play.svg"),
            Self::Folder => r#"<path d="M2 7V5C2 4 3 3 4 3H9L12 6H20C21 6 22 7 22 8V18C22 19 21 20 20 20H4C3 20 2 19 2 18Z"/>"#,
            Self::Back => r#"<path d="M20 12H4M11 5L4 12L11 19"/>"#,
            Self::FolderOpen => include_str!("../assets/icons/folder-open.svg"),
            Self::Eye => include_str!("../assets/icons/eye.svg"),
            Self::EyeOff => include_str!("../assets/icons/eye-off.svg"),
            Self::Close => include_str!("../assets/icons/x.svg"),
            Self::Server => include_str!("../assets/icons/server.svg"),
            Self::File => include_str!("../assets/icons/file-text.svg"),
            Self::Alert => include_str!("../assets/icons/circle-alert.svg"),
            Self::Check => include_str!("../assets/icons/check.svg"),
            Self::Plus => include_str!("../assets/icons/plus.svg"),
            Self::Trash => include_str!("../assets/icons/trash-2.svg"),
            Self::Right => r#"<path d="M9 6L15 12L9 18"/>"#,
            Self::Down => r#"<path d="M6 9L12 15L18 9"/>"#,
            Self::Terminal => r#"<path d="M4 5L11 12L4 19M13 18H20"/>"#,
            Self::Open => r#"<path d="M6 18L18 6M7 6H18V17"/>"#,
            Self::Key => r#"<circle cx="16" cy="8" r="5"/><path d="M12.5 11.5L3 21V17L10.5 9.5M7 17L9 19"/>"#,
            Self::Network => {
                r#"<rect x="9" y="2" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="16" y="16" width="6" height="6" rx="1"/><path d="M12 8V12M5 16V12H19V16"/>"#
            }
            Self::Route => r#"<circle cx="6" cy="6" r="3"/><circle cx="18" cy="18" r="3"/><path d="M9 6H18C22 6 22 12 18 12H6C2 12 2 18 6 18H15"/>"#,
            Self::Info => r#"<circle cx="12" cy="12" r="9"/><path d="M12 11V16M12 7V7.1"/>"#,
            Self::Split => include_str!("../assets/icons/split.svg"),
        }
    }

    fn outlines(self) -> &'static [Outline] {
        static CACHE: [OnceLock<Vec<Outline>>; COUNT] = [const { OnceLock::new() }; COUNT];
        CACHE[self as usize].get_or_init(|| parse(self.svg()))
    }

    /// Draws the icon filling `rect` (square) in `color`.
    pub fn paint(self, painter: &Painter, rect: Rect, color: Color32) {
        self.paint_turned(painter, rect, color, 0.0);
    }

    /// Draws the icon turned clockwise by `angle` (radians) about its center.
    pub fn paint_turned(self, painter: &Painter, rect: Rect, color: Color32, angle: f32) {
        let scale = rect.width() / 24.0;
        let stroke = Stroke::new(2.0 * scale, color);
        let rotation = egui::emath::Rot2::from_angle(angle);
        let place = |point: Pos2| rect.center() + rotation * ((point - pos2(12.0, 12.0)) * scale);
        for outline in self.outlines() {
            let points: Vec<Pos2> = outline.points.iter().map(|&point| place(point)).collect();
            let length: f32 = points.windows(2).map(|pair| pair[0].distance(pair[1])).sum();
            if length < stroke.width * 0.5 {
                // a dot, which SVG draws with the stroke's round cap
                painter.circle_filled(points[0], stroke.width * 0.6, color);
            } else if outline.closed {
                painter.add(Shape::closed_line(points, stroke));
            } else {
                painter.add(Shape::line(points, stroke));
            }
        }
    }
}

struct Outline {
    points: Vec<Pos2>,
    closed: bool,
}

/// The shapes of a Lucide SVG: `path`, `circle`, `rect`, `line`, `polyline` and `polygon`.
fn parse(svg: &str) -> Vec<Outline> {
    let mut outlines = Vec::new();
    for element in svg.split('<').skip(1) {
        let name = element.split_whitespace().next().unwrap_or_default();
        let number = |attribute: &str| self::attribute(element, attribute).and_then(|value| value.parse::<f32>().ok()).unwrap_or(0.0);
        match name {
            "path" => path(attribute(element, "d").unwrap_or_default(), &mut outlines),
            "circle" => outlines.push(ellipse(pos2(number("cx"), number("cy")), number("r"))),
            "rect" => {
                let rect = Rect::from_min_size(pos2(number("x"), number("y")), vec2(number("width"), number("height")));
                outlines.push(rounded_rect(rect, number("rx")));
            }
            "line" => outlines.push(Outline { points: vec![pos2(number("x1"), number("y1")), pos2(number("x2"), number("y2"))], closed: false }),
            "polyline" | "polygon" => {
                let values: Vec<f32> = Tokens::new(attribute(element, "points").unwrap_or_default()).numbers().collect();
                let points = values.as_chunks::<2>().0.iter().map(|&[x, y]| pos2(x, y)).collect();
                outlines.push(Outline { points, closed: name == "polygon" });
            }
            _ => {}
        }
    }
    outlines
}

fn attribute<'a>(element: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = element;
    while let Some(index) = rest.find(name) {
        let before = rest[..index].chars().next_back();
        let after = rest[index + name.len()..].trim_start();
        if before.is_some_and(char::is_whitespace)
            && let Some(value) = after.strip_prefix('=')
        {
            let value = value.trim_start().strip_prefix('"')?;
            return value.split('"').next();
        }
        rest = &rest[index + name.len()..];
    }
    None
}

fn ellipse(center: Pos2, radius: f32) -> Outline {
    let steps = (radius * 6.0).clamp(12.0, 48.0) as usize;
    let points = (0..steps)
        .map(|step| {
            let angle = std::f32::consts::TAU * step as f32 / steps as f32;
            center + radius * vec2(angle.cos(), angle.sin())
        })
        .collect();
    Outline { points, closed: true }
}

fn rounded_rect(rect: Rect, radius: f32) -> Outline {
    let radius = radius.min(rect.width() / 2.0).min(rect.height() / 2.0);
    let corners = [
        (pos2(rect.right() - radius, rect.top() + radius), -90.0_f32),
        (pos2(rect.right() - radius, rect.bottom() - radius), 0.0),
        (pos2(rect.left() + radius, rect.bottom() - radius), 90.0),
        (pos2(rect.left() + radius, rect.top() + radius), 180.0),
    ];
    let mut points = Vec::new();
    for (center, start) in corners {
        for step in 0..=6 {
            let angle = (start + 90.0 * step as f32 / 6.0).to_radians();
            points.push(center + radius * vec2(angle.cos(), angle.sin()));
        }
    }
    Outline { points, closed: true }
}

/// Numbers and command letters of path data.
struct Tokens<'a> {
    rest: &'a str,
}

impl<'a> Tokens<'a> {
    fn new(data: &'a str) -> Self {
        Self { rest: data }
    }

    fn skip_separators(&mut self) {
        self.rest = self.rest.trim_start_matches(|c: char| c.is_whitespace() || c == ',');
    }

    fn command(&mut self) -> Option<char> {
        self.skip_separators();
        let c = self.rest.chars().next()?;
        if c.is_ascii_alphabetic() {
            self.rest = &self.rest[1..];
            Some(c)
        } else {
            None
        }
    }

    fn has_number(&mut self) -> bool {
        self.skip_separators();
        self.rest.starts_with(|c: char| c.is_ascii_digit() || matches!(c, '-' | '+' | '.'))
    }

    fn number(&mut self) -> f32 {
        self.skip_separators();
        let bytes = self.rest.as_bytes();
        let mut end = 0;
        if matches!(bytes.first(), Some(b'-' | b'+')) {
            end = 1;
        }
        let mut dot = false;
        while let Some(&byte) = bytes.get(end) {
            match byte {
                b'0'..=b'9' => {}
                b'.' if !dot => dot = true,
                b'e' | b'E' => {
                    end += 1;
                    if matches!(bytes.get(end), Some(b'-' | b'+')) {
                        end += 1;
                    }
                    continue;
                }
                _ => break,
            }
            end += 1;
        }
        let value = self.rest[..end].parse().unwrap_or(0.0);
        self.rest = &self.rest[end..];
        value
    }

    /// An arc flag, which may be written without a separator before the next number.
    fn flag(&mut self) -> bool {
        self.skip_separators();
        let flag = self.rest.starts_with('1');
        self.rest = self.rest.get(1..).unwrap_or_default();
        flag
    }

    fn point(&mut self) -> Pos2 {
        let x = self.number();
        pos2(x, self.number())
    }

    fn numbers(mut self) -> impl Iterator<Item = f32> + 'a {
        std::iter::from_fn(move || self.has_number().then(|| self.number()))
    }
}

/// Flattens SVG path data into outlines.
fn path(data: &str, outlines: &mut Vec<Outline>) {
    let mut tokens = Tokens::new(data);
    let mut points: Vec<Pos2> = Vec::new();
    let (mut current, mut start) = (Pos2::ZERO, Pos2::ZERO);
    // the previous curve's second control point, for the smooth variants S and T
    let mut last_control: Option<(char, Pos2)> = None;
    let finish = |points: &mut Vec<Pos2>, closed: bool, outlines: &mut Vec<Outline>| {
        if points.len() > 1 {
            outlines.push(Outline { points: std::mem::take(points), closed });
        }
        points.clear();
    };
    let mut command = ' ';
    loop {
        match tokens.command() {
            Some(next) => command = next,
            None if tokens.has_number() => {
                // repeated arguments; after a move they are lines
                command = match command {
                    'M' => 'L',
                    'm' => 'l',
                    other => other,
                };
            }
            None => break,
        }
        let relative = command.is_ascii_lowercase();
        let offset = if relative { current.to_vec2() } else { vec2(0.0, 0.0) };
        let mut control = None;
        match command.to_ascii_uppercase() {
            'M' => {
                finish(&mut points, false, outlines);
                current = tokens.point() + offset;
                start = current;
                points.push(current);
            }
            'L' => {
                current = tokens.point() + offset;
                points.push(current);
            }
            'H' => {
                current.x = tokens.number() + if relative { current.x } else { 0.0 };
                points.push(current);
            }
            'V' => {
                current.y = tokens.number() + if relative { current.y } else { 0.0 };
                points.push(current);
            }
            'C' | 'S' => {
                let first = if command.eq_ignore_ascii_case(&'C') {
                    tokens.point() + offset
                } else {
                    match last_control {
                        Some(('C', previous)) => current + (current - previous),
                        _ => current,
                    }
                };
                let second = tokens.point() + offset;
                let end = tokens.point() + offset;
                cubic(&mut points, current, first, second, end);
                control = Some(('C', second));
                current = end;
            }
            'Q' | 'T' => {
                let middle = if command.eq_ignore_ascii_case(&'Q') {
                    tokens.point() + offset
                } else {
                    match last_control {
                        Some(('Q', previous)) => current + (current - previous),
                        _ => current,
                    }
                };
                let end = tokens.point() + offset;
                let (first, second) = (current + (middle - current) * (2.0 / 3.0), end + (middle - end) * (2.0 / 3.0));
                cubic(&mut points, current, first, second, end);
                control = Some(('Q', middle));
                current = end;
            }
            'A' => {
                let radii = vec2(tokens.number(), tokens.number());
                let rotation = tokens.number().to_radians();
                let (large, sweep) = (tokens.flag(), tokens.flag());
                let end = tokens.point() + offset;
                arc(&mut points, current, radii, rotation, large, sweep, end);
                current = end;
            }
            'Z' => {
                current = start;
                finish(&mut points, true, outlines);
                points.push(current);
            }
            _ => break,
        }
        last_control = control;
    }
    finish(&mut points, false, outlines);
}

fn cubic(points: &mut Vec<Pos2>, from: Pos2, first: Pos2, second: Pos2, to: Pos2) {
    const STEPS: usize = 8;
    for step in 1..=STEPS {
        let t = step as f32 / STEPS as f32;
        let u = 1.0 - t;
        let point = from.to_vec2() * (u * u * u) + first.to_vec2() * (3.0 * u * u * t) + second.to_vec2() * (3.0 * u * t * t) + to.to_vec2() * (t * t * t);
        points.push(point.to_pos2());
    }
}

/// An SVG elliptical arc (endpoint parameterization, SVG spec F.6.5).
fn arc(points: &mut Vec<Pos2>, from: Pos2, radii: egui::Vec2, rotation: f32, large: bool, sweep: bool, to: Pos2) {
    let (mut rx, mut ry) = (radii.x.abs(), radii.y.abs());
    if rx == 0.0 || ry == 0.0 || from == to {
        points.push(to);
        return;
    }
    let (sin, cos) = rotation.sin_cos();
    let half = (from - to) / 2.0;
    let (x1, y1) = (cos * half.x + sin * half.y, -sin * half.x + cos * half.y);
    let lambda = (x1 * x1) / (rx * rx) + (y1 * y1) / (ry * ry);
    if lambda > 1.0 {
        rx *= lambda.sqrt();
        ry *= lambda.sqrt();
    }
    let numerator = (rx * rx * ry * ry - rx * rx * y1 * y1 - ry * ry * x1 * x1).max(0.0);
    let denominator = rx * rx * y1 * y1 + ry * ry * x1 * x1;
    let mut factor = (numerator / denominator).sqrt();
    if large == sweep {
        factor = -factor;
    }
    let (cx1, cy1) = (factor * rx * y1 / ry, -factor * ry * x1 / rx);
    let middle = (from.to_vec2() + to.to_vec2()) / 2.0;
    let center = vec2(cos * cx1 - sin * cy1, sin * cx1 + cos * cy1) + middle;
    let angle = |ux: f32, uy: f32| uy.atan2(ux);
    let start = angle((x1 - cx1) / rx, (y1 - cy1) / ry);
    let mut delta = angle((-x1 - cx1) / rx, (-y1 - cy1) / ry) - start;
    if sweep && delta < 0.0 {
        delta += std::f32::consts::TAU;
    } else if !sweep && delta > 0.0 {
        delta -= std::f32::consts::TAU;
    }
    let steps = ((delta.abs() / (std::f32::consts::PI / 12.0)).ceil() as usize).max(2);
    for step in 1..=steps {
        let theta = start + delta * step as f32 / steps as f32;
        let (x, y) = (rx * theta.cos(), ry * theta.sin());
        points.push((vec2(cos * x - sin * y, sin * x + cos * y) + center).to_pos2());
    }
}

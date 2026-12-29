//! Procedural Lucide-style vector icons and Scruple `℈` brand mark rendered directly
//! via `egui::Painter` — 100% pure Rust, crisp at every DPI.

use std::f32::consts::PI;

use eframe::egui::{
    self, Color32, ColorImage, Painter, Pos2, Rect, Stroke, TextureHandle, TextureOptions, Vec2,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Overview,
    Send,
    Receive,
    Activity,
    Coins,
    Addresses,
    Multisig,
    Node,
    Cpu,
    Wallet,
    Lock,
    Unlock,
    Plus,
    Import,
    Refresh,
    Copy,
    Check,
    Qr,
    Search,
    Trash,
    Sun,
    Moon,
    ArrowUpRight,
    ArrowDownLeft,
    Repeat,
    Close,
    Alert,
    Snowflake,
    Key,
    ExternalLink,
    Pool,
    Bolt,
    Bank,
    ArrowLeftRight,
    ChevronRight,
    ChevronDown,
    HelpCircle,
    Shield,
}

/// Paint a crisp 1.5px-stroke vector icon centered inside `rect`.
pub fn paint_icon(painter: &Painter, rect: Rect, icon: Icon, color: Color32) {
    let s = rect.width().min(rect.height());
    let c = rect.center();
    let sw = (s * 0.095).clamp(1.25, 2.0);
    let stroke = Stroke::new(sw, color);
    let p = |nx: f32, ny: f32| Pos2::new(c.x + (nx - 0.5) * s, c.y + (ny - 0.5) * s);

    match icon {
        Icon::Overview => {
            // 2x2 rounded grid
            let gap = s * 0.10;
            let cell = (s * 0.72 - gap) * 0.5;
            let start = c - Vec2::splat(cell + gap * 0.5);
            let r = (s * 0.10).max(1.5);
            for row in 0..2 {
                for col in 0..2 {
                    let min =
                        start + Vec2::new(col as f32 * (cell + gap), row as f32 * (cell + gap));
                    painter.rect_stroke(
                        Rect::from_min_size(min, Vec2::splat(cell)),
                        r,
                        stroke,
                        egui::StrokeKind::Middle,
                    );
                }
            }
        }
        Icon::Send | Icon::ArrowUpRight => {
            let a = p(0.24, 0.76);
            let b = p(0.76, 0.24);
            painter.line_segment([a, b], stroke);
            painter.line_segment([p(0.36, 0.24), b], stroke);
            painter.line_segment([p(0.76, 0.64), b], stroke);
        }
        Icon::Receive | Icon::ArrowDownLeft => {
            let a = p(0.76, 0.24);
            let b = p(0.24, 0.76);
            painter.line_segment([a, b], stroke);
            painter.line_segment([p(0.64, 0.76), b], stroke);
            painter.line_segment([p(0.24, 0.36), b], stroke);
        }
        Icon::Activity => {
            // ECG / pulse line
            let pts = vec![
                p(0.10, 0.52),
                p(0.28, 0.52),
                p(0.40, 0.22),
                p(0.58, 0.78),
                p(0.70, 0.52),
                p(0.90, 0.52),
            ];
            painter.add(egui::Shape::line(pts, stroke));
        }
        Icon::Coins => {
            // Layered coin disc / cylinder
            let r_x = s * 0.32;
            let r_y = s * 0.12;
            paint_ellipse(painter, Pos2::new(c.x, c.y - s * 0.18), r_x, r_y, stroke);
            paint_arc_bottom(painter, Pos2::new(c.x, c.y + s * 0.02), r_x, r_y, stroke);
            paint_arc_bottom(painter, Pos2::new(c.x, c.y + s * 0.22), r_x, r_y, stroke);
            painter.line_segment(
                [
                    Pos2::new(c.x - r_x, c.y - s * 0.18),
                    Pos2::new(c.x - r_x, c.y + s * 0.22),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x + r_x, c.y - s * 0.18),
                    Pos2::new(c.x + r_x, c.y + s * 0.22),
                ],
                stroke,
            );
        }
        Icon::Addresses => {
            // Address book / key lines
            let book = Rect::from_min_max(p(0.18, 0.14), p(0.84, 0.86));
            painter.rect_stroke(book, s * 0.10, stroke, egui::StrokeKind::Middle);
            painter.line_segment([p(0.32, 0.14), p(0.32, 0.86)], stroke);
            painter.line_segment([p(0.45, 0.38), p(0.72, 0.38)], stroke);
            painter.line_segment([p(0.45, 0.54), p(0.72, 0.54)], stroke);
            painter.line_segment([p(0.45, 0.70), p(0.62, 0.70)], stroke);
        }
        Icon::Multisig | Icon::Shield => {
            let pts = vec![
                p(0.50, 0.12),
                p(0.82, 0.24),
                p(0.80, 0.54),
                p(0.66, 0.76),
                p(0.50, 0.88),
                p(0.34, 0.76),
                p(0.20, 0.54),
                p(0.18, 0.24),
                p(0.50, 0.12),
            ];
            painter.add(egui::Shape::line(pts, stroke));
            painter.line_segment([p(0.37, 0.50), p(0.46, 0.60)], stroke);
            painter.line_segment([p(0.46, 0.60), p(0.65, 0.40)], stroke);
        }
        Icon::Node => {
            // 3 connected network nodes
            let top = p(0.50, 0.22);
            let bl = p(0.22, 0.74);
            let br = p(0.78, 0.74);
            let nr = s * 0.11;
            painter.line_segment(
                [
                    top + Vec2::new(-nr * 0.5, nr * 0.8),
                    bl + Vec2::new(nr * 0.5, -nr * 0.8),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    top + Vec2::new(nr * 0.5, nr * 0.8),
                    br + Vec2::new(-nr * 0.5, -nr * 0.8),
                ],
                stroke,
            );
            painter.line_segment([bl + Vec2::new(nr, 0.0), br + Vec2::new(-nr, 0.0)], stroke);
            painter.circle_stroke(top, nr, stroke);
            painter.circle_stroke(bl, nr, stroke);
            painter.circle_stroke(br, nr, stroke);
        }
        Icon::Cpu => {
            let body = Rect::from_min_max(p(0.26, 0.26), p(0.74, 0.74));
            painter.rect_stroke(body, s * 0.08, stroke, egui::StrokeKind::Middle);
            let core = Rect::from_min_max(p(0.40, 0.40), p(0.60, 0.60));
            painter.rect_filled(core, s * 0.04, color);
            for t in [0.38, 0.62] {
                painter.line_segment([p(t, 0.12), p(t, 0.26)], stroke);
                painter.line_segment([p(t, 0.74), p(t, 0.88)], stroke);
                painter.line_segment([p(0.12, t), p(0.26, t)], stroke);
                painter.line_segment([p(0.74, t), p(0.88, t)], stroke);
            }
        }
        Icon::Wallet => {
            let body = Rect::from_min_max(p(0.14, 0.24), p(0.86, 0.80));
            painter.rect_stroke(body, s * 0.12, stroke, egui::StrokeKind::Middle);
            let clasp = Rect::from_min_max(p(0.60, 0.44), p(0.86, 0.62));
            painter.rect_stroke(clasp, s * 0.06, stroke, egui::StrokeKind::Middle);
            painter.circle_filled(p(0.70, 0.53), (s * 0.045).max(1.2), color);
        }
        Icon::Lock | Icon::Unlock => {
            let body = Rect::from_min_max(p(0.22, 0.46), p(0.78, 0.86));
            painter.rect_stroke(body, s * 0.09, stroke, egui::StrokeKind::Middle);
            let arch_c = p(0.50, 0.36);
            let r = s * 0.16;
            if matches!(icon, Icon::Lock) {
                paint_arc_top(painter, arch_c, r, r, stroke);
                painter.line_segment([Pos2::new(arch_c.x - r, arch_c.y), p(0.34, 0.46)], stroke);
                painter.line_segment([Pos2::new(arch_c.x + r, arch_c.y), p(0.66, 0.46)], stroke);
            } else {
                paint_arc_top(painter, arch_c, r, r, stroke);
                painter.line_segment([Pos2::new(arch_c.x - r, arch_c.y), p(0.34, 0.46)], stroke);
            }
            painter.circle_filled(p(0.50, 0.66), (s * 0.055).max(1.3), color);
        }
        Icon::Plus => {
            painter.line_segment([p(0.50, 0.20), p(0.50, 0.80)], stroke);
            painter.line_segment([p(0.20, 0.50), p(0.80, 0.50)], stroke);
        }
        Icon::Import => {
            painter.line_segment([p(0.50, 0.18), p(0.50, 0.66)], stroke);
            painter.line_segment([p(0.32, 0.48), p(0.50, 0.66)], stroke);
            painter.line_segment([p(0.68, 0.48), p(0.50, 0.66)], stroke);
            let tray = vec![p(0.18, 0.64), p(0.18, 0.82), p(0.82, 0.82), p(0.82, 0.64)];
            painter.add(egui::Shape::line(tray, stroke));
        }
        Icon::Refresh => {
            let r = s * 0.30;
            paint_arc(painter, c, r, -PI * 0.82, PI * 0.62, stroke);
            painter.line_segment([p(0.74, 0.22), p(0.80, 0.40)], stroke);
            painter.line_segment([p(0.60, 0.38), p(0.80, 0.40)], stroke);
        }
        Icon::Copy => {
            let back = Rect::from_min_max(p(0.34, 0.16), p(0.84, 0.68));
            painter.rect_stroke(back, s * 0.08, stroke, egui::StrokeKind::Middle);
            let front = Rect::from_min_max(p(0.16, 0.34), p(0.66, 0.84));
            painter.rect_stroke(front, s * 0.08, stroke, egui::StrokeKind::Middle);
        }
        Icon::Check => {
            let pts = vec![p(0.20, 0.52), p(0.42, 0.74), p(0.82, 0.28)];
            painter.add(egui::Shape::line(pts, stroke));
        }
        Icon::Qr => {
            let tl = Rect::from_min_max(p(0.16, 0.16), p(0.44, 0.44));
            let tr = Rect::from_min_max(p(0.56, 0.16), p(0.84, 0.44));
            let bl = Rect::from_min_max(p(0.16, 0.56), p(0.44, 0.84));
            painter.rect_stroke(tl, s * 0.04, stroke, egui::StrokeKind::Middle);
            painter.rect_stroke(tr, s * 0.04, stroke, egui::StrokeKind::Middle);
            painter.rect_stroke(bl, s * 0.04, stroke, egui::StrokeKind::Middle);
            painter.rect_filled(Rect::from_min_max(p(0.58, 0.58), p(0.70, 0.70)), 1.0, color);
            painter.rect_filled(Rect::from_min_max(p(0.72, 0.72), p(0.84, 0.84)), 1.0, color);
        }
        Icon::Search => {
            let glass_c = p(0.44, 0.44);
            painter.circle_stroke(glass_c, s * 0.25, stroke);
            painter.line_segment([p(0.63, 0.63), p(0.84, 0.84)], stroke);
        }
        Icon::Trash => {
            painter.line_segment([p(0.18, 0.26), p(0.82, 0.26)], stroke);
            painter.line_segment([p(0.38, 0.16), p(0.62, 0.16)], stroke);
            let can = vec![p(0.26, 0.26), p(0.30, 0.84), p(0.70, 0.84), p(0.74, 0.26)];
            painter.add(egui::Shape::line(can, stroke));
            painter.line_segment([p(0.42, 0.40), p(0.42, 0.72)], stroke);
            painter.line_segment([p(0.58, 0.40), p(0.58, 0.72)], stroke);
        }
        Icon::Sun => {
            painter.circle_stroke(c, s * 0.18, stroke);
            for i in 0..8 {
                let a = i as f32 * PI * 0.25;
                let dir = Vec2::new(a.cos(), a.sin());
                painter.line_segment([c + dir * (s * 0.28), c + dir * (s * 0.40)], stroke);
            }
        }
        Icon::Moon => {
            // Crescent moon
            let r = s * 0.30;
            paint_arc(painter, c, r, 0.35, 4.95, stroke);
            let inner_c = c + Vec2::new(s * 0.12, -s * 0.10);
            paint_arc(painter, inner_c, r * 0.82, 1.35, 3.85, stroke);
        }
        Icon::Repeat => {
            painter.line_segment([p(0.20, 0.36), p(0.78, 0.36)], stroke);
            painter.line_segment([p(0.64, 0.22), p(0.78, 0.36)], stroke);
            painter.line_segment([p(0.64, 0.50), p(0.78, 0.36)], stroke);
            painter.line_segment([p(0.80, 0.64), p(0.22, 0.64)], stroke);
            painter.line_segment([p(0.36, 0.50), p(0.22, 0.64)], stroke);
            painter.line_segment([p(0.36, 0.78), p(0.22, 0.64)], stroke);
        }
        Icon::Close => {
            painter.line_segment([p(0.24, 0.24), p(0.76, 0.76)], stroke);
            painter.line_segment([p(0.76, 0.24), p(0.24, 0.76)], stroke);
        }
        Icon::Alert => {
            painter.circle_stroke(c, s * 0.36, stroke);
            painter.line_segment([p(0.50, 0.30), p(0.50, 0.56)], stroke);
            painter.circle_filled(p(0.50, 0.70), (s * 0.055).max(1.3), color);
        }
        Icon::Snowflake => {
            for i in 0..3 {
                let a = i as f32 * PI / 3.0;
                let d = Vec2::new(a.cos(), a.sin()) * (s * 0.36);
                painter.line_segment([c - d, c + d], stroke);
            }
            painter.circle_filled(c, s * 0.08, color);
        }
        Icon::Key => {
            // Classic key: circular bow on left + shaft + two teeth on right
            let bow = p(0.32, 0.50);
            painter.circle_stroke(bow, s * 0.17, stroke);
            painter.line_segment([p(0.49, 0.50), p(0.86, 0.50)], stroke);
            painter.line_segment([p(0.70, 0.50), p(0.70, 0.68)], stroke);
            painter.line_segment([p(0.84, 0.50), p(0.84, 0.65)], stroke);
        }
        Icon::ExternalLink => {
            // Open box with diagonal arrow pointing top-right
            let box_pts = vec![
                p(0.48, 0.22),
                p(0.20, 0.22),
                p(0.20, 0.80),
                p(0.78, 0.80),
                p(0.78, 0.52),
            ];
            painter.add(egui::Shape::line(box_pts, stroke));
            let tip = p(0.84, 0.16);
            painter.line_segment([p(0.48, 0.52), tip], stroke);
            painter.line_segment([p(0.58, 0.16), tip], stroke);
            painter.line_segment([p(0.84, 0.42), tip], stroke);
        }
        Icon::Pool => {
            // Hub node connected to 3 satellite worker nodes
            let hub = p(0.50, 0.52);
            let n1 = p(0.50, 0.16);
            let n2 = p(0.20, 0.78);
            let n3 = p(0.80, 0.78);
            painter.line_segment([hub, n1], stroke);
            painter.line_segment([hub, n2], stroke);
            painter.line_segment([hub, n3], stroke);
            painter.circle_filled(hub, (s * 0.12).max(2.0), color);
            for node in [n1, n2, n3] {
                painter.circle_filled(node, (s * 0.09).max(1.6), color);
            }
        }
        Icon::Bolt => {
            // Crisp lightning bolt for instant Spending (eCash)
            let pts = vec![
                p(0.56, 0.14),
                p(0.24, 0.54),
                p(0.50, 0.54),
                p(0.44, 0.86),
                p(0.76, 0.46),
                p(0.50, 0.46),
                p(0.56, 0.14),
            ];
            painter.add(egui::Shape::line(pts, stroke));
        }
        Icon::Bank => {
            // Classical pediment + 3 pillars + base for Federated Mints
            let roof = vec![p(0.14, 0.34), p(0.50, 0.14), p(0.86, 0.34), p(0.14, 0.34)];
            painter.add(egui::Shape::line(roof, stroke));
            painter.line_segment([p(0.28, 0.36), p(0.28, 0.72)], stroke);
            painter.line_segment([p(0.50, 0.36), p(0.50, 0.72)], stroke);
            painter.line_segment([p(0.72, 0.36), p(0.72, 0.72)], stroke);
            painter.line_segment([p(0.16, 0.74), p(0.84, 0.74)], stroke);
            painter.line_segment([p(0.12, 0.84), p(0.88, 0.84)], stroke);
        }
        Icon::ArrowLeftRight => {
            // Bidirectional Saving <-> Spending transfer arrows
            painter.line_segment([p(0.20, 0.34), p(0.80, 0.34)], stroke);
            painter.line_segment([p(0.64, 0.18), p(0.80, 0.34)], stroke);
            painter.line_segment([p(0.64, 0.50), p(0.80, 0.34)], stroke);
            painter.line_segment([p(0.80, 0.66), p(0.20, 0.66)], stroke);
            painter.line_segment([p(0.36, 0.50), p(0.20, 0.66)], stroke);
            painter.line_segment([p(0.36, 0.82), p(0.20, 0.66)], stroke);
        }
        Icon::ChevronRight => {
            let pts = vec![p(0.38, 0.22), p(0.66, 0.50), p(0.38, 0.78)];
            painter.add(egui::Shape::line(pts, stroke));
        }
        Icon::ChevronDown => {
            let pts = vec![p(0.22, 0.38), p(0.50, 0.66), p(0.78, 0.38)];
            painter.add(egui::Shape::line(pts, stroke));
        }
        Icon::HelpCircle => {
            // Subtle Lucide-style circular question mark
            let help_stroke = Stroke::new((s * 0.078).clamp(1.0, 1.6), color);
            painter.circle_stroke(c, s * 0.42, help_stroke);
            let arc_c = p(0.50, 0.39);
            let arc_r = s * 0.125;
            let n = 12;
            let start = PI * 1.08;
            let end = PI * 2.08;
            let mut pts: Vec<Pos2> = (0..=n)
                .map(|i| {
                    let a = start + (i as f32 / n as f32) * (end - start);
                    Pos2::new(arc_c.x + a.cos() * arc_r, arc_c.y + a.sin() * arc_r)
                })
                .collect();
            pts.push(p(0.57, 0.49));
            pts.push(p(0.50, 0.53));
            pts.push(p(0.50, 0.56));
            painter.add(egui::Shape::line(pts, help_stroke));
            painter.circle_filled(p(0.50, 0.725), (s * 0.055).clamp(1.0, 1.6), color);
        }
    }
}

const EMBLEM_SAGE: [f32; 3] = [120.0, 164.0, 123.0];

/// Exact closed contour polyline for `assets/scruple-icon.svg` in 256×256 SVG coordinates,
/// shifted `+4.50` on X so both X (`70.13..185.87`) and Y (`56.00..200.00`) center on `(128.0, 128.0)`.
fn build_scruple_svg_glyph_polygon() -> Vec<[f32; 2]> {
    const X_SHIFT: f32 = 4.50;
    const SUBSTEPS: usize = 8;

    #[derive(Clone, Copy)]
    enum Seg {
        Quad(f32, f32, f32, f32),
        Line(f32, f32),
    }

    let start = [114.28 + X_SHIFT, 200.00];
    let segs = [
        Seg::Quad(96.23 + X_SHIFT, 200.00, 85.64 + X_SHIFT, 195.88),
        Seg::Quad(75.04 + X_SHIFT, 191.76, 70.33 + X_SHIFT, 185.29),
        Seg::Quad(65.63 + X_SHIFT, 178.81, 65.63 + X_SHIFT, 171.36),
        Seg::Quad(65.63 + X_SHIFT, 162.92, 71.02 + X_SHIFT, 158.11),
        Seg::Quad(76.42 + X_SHIFT, 153.31, 85.64 + X_SHIFT, 153.31),
        Seg::Quad(86.81 + X_SHIFT, 168.02, 93.78 + X_SHIFT, 177.73),
        Seg::Quad(100.74 + X_SHIFT, 187.44, 114.87 + X_SHIFT, 187.44),
        Seg::Quad(126.05 + X_SHIFT, 187.44, 133.31 + X_SHIFT, 180.48),
        Seg::Quad(140.57 + X_SHIFT, 173.51, 144.30 + X_SHIFT, 161.45),
        Seg::Quad(148.02 + X_SHIFT, 149.38, 148.42 + X_SHIFT, 133.69),
        Seg::Line(102.31 + X_SHIFT, 133.69),
        Seg::Line(102.31 + X_SHIFT, 121.92),
        Seg::Line(148.42 + X_SHIFT, 121.92),
        Seg::Quad(147.83 + X_SHIFT, 96.22, 141.35 + X_SHIFT, 82.39),
        Seg::Quad(134.88 + X_SHIFT, 68.56, 118.99 + X_SHIFT, 68.56),
        Seg::Quad(109.57 + X_SHIFT, 68.56, 104.08 + X_SHIFT, 72.97),
        Seg::Quad(98.58 + X_SHIFT, 77.38, 96.23 + X_SHIFT, 83.96),
        Seg::Quad(93.88 + X_SHIFT, 90.53, 93.88 + X_SHIFT, 97.20),
        Seg::Quad(82.69 + X_SHIFT, 97.20, 75.83 + X_SHIFT, 93.57),
        Seg::Quad(68.96 + X_SHIFT, 89.94, 68.96 + X_SHIFT, 81.31),
        Seg::Quad(68.96 + X_SHIFT, 75.03, 73.77 + X_SHIFT, 69.24),
        Seg::Quad(78.57 + X_SHIFT, 63.46, 89.17 + X_SHIFT, 59.73),
        Seg::Quad(99.76 + X_SHIFT, 56.00, 117.22 + X_SHIFT, 56.00),
        Seg::Quad(139.19 + X_SHIFT, 56.00, 153.42 + X_SHIFT, 64.53),
        Seg::Quad(167.64 + X_SHIFT, 73.07, 174.51 + X_SHIFT, 88.37),
        Seg::Quad(181.37 + X_SHIFT, 103.67, 181.37 + X_SHIFT, 124.27),
        Seg::Quad(181.37 + X_SHIFT, 147.81, 173.43 + X_SHIFT, 164.78),
        Seg::Quad(165.48 + X_SHIFT, 181.75, 150.48 + X_SHIFT, 190.88),
        Seg::Quad(135.47 + X_SHIFT, 200.00, 114.28 + X_SHIFT, 200.00),
    ];

    let mut pts = Vec::with_capacity(segs.len() * SUBSTEPS + 2);
    let mut cur = start;
    pts.push(cur);
    for seg in segs {
        match seg {
            Seg::Line(x, y) => {
                cur = [x, y];
                pts.push(cur);
            }
            Seg::Quad(cx, cy, ex, ey) => {
                for step in 1..=SUBSTEPS {
                    let t = step as f32 / SUBSTEPS as f32;
                    let mt = 1.0 - t;
                    let x = mt * mt * cur[0] + 2.0 * mt * t * cx + t * t * ex;
                    let y = mt * mt * cur[1] + 2.0 * mt * t * cy + t * t * ey;
                    pts.push([x, y]);
                }
                cur = [ex, ey];
            }
        }
    }
    pts
}

fn point_in_polygon(x: f32, y: f32, poly: &[[f32; 2]]) -> bool {
    let mut inside = false;
    let n = poly.len();
    if n < 3 {
        return false;
    }
    let mut j = n - 1;
    for i in 0..n {
        let xi = poly[i][0];
        let yi = poly[i][1];
        let xj = poly[j][0];
        let yj = poly[j][1];
        let crosses = (yi > y) != (yj > y);
        if crosses {
            let x_intersect = (xj - xi) * (y - yi) / (yj - yi) + xi;
            if x < x_intersect {
                inside = !inside;
            }
        }
        j = i;
    }
    inside
}

/// 4×4-MSAA rasterizer of the official Scruple SVG circular badge and centered `℈` mark.
pub(crate) fn rasterize_scruple_emblem_rgba(size: usize, circle_radius: f32) -> Vec<u8> {
    let poly = build_scruple_svg_glyph_polygon();
    let (mut min_gx, mut max_gx, mut min_gy, mut max_gy) = (
        f32::INFINITY,
        f32::NEG_INFINITY,
        f32::INFINITY,
        f32::NEG_INFINITY,
    );
    for &[vx, vy] in &poly {
        min_gx = min_gx.min(vx);
        max_gx = max_gx.max(vx);
        min_gy = min_gy.min(vy);
        max_gy = max_gy.max(vy);
    }

    let mut rgba = vec![0u8; size * size * 4];
    let cx = size as f32 * 0.5;
    let cy = size as f32 * 0.5;
    let r2 = circle_radius * circle_radius;
    let scale = 128.0 / circle_radius.max(1.0);

    for py in 0..size {
        let px_top_svg = 128.0 + (py as f32 - cy) * scale;
        let px_bot_svg = 128.0 + (py as f32 + 1.0 - cy) * scale;
        let row_hits_glyph = px_bot_svg >= min_gy && px_top_svg <= max_gy;

        for px in 0..size {
            let px_left_svg = 128.0 + (px as f32 - cx) * scale;
            let px_right_svg = 128.0 + (px as f32 + 1.0 - cx) * scale;
            let maybe_glyph = row_hits_glyph && px_right_svg >= min_gx && px_left_svg <= max_gx;

            let mut in_circle = 0u32;
            let mut in_glyph = 0u32;
            for sy in 0..4 {
                let y = py as f32 + (sy as f32 + 0.5) * 0.25;
                let dy = y - cy;
                let sy_svg = 128.0 + dy * scale;
                let sub_row_glyph = maybe_glyph && sy_svg >= min_gy && sy_svg <= max_gy;
                for sx in 0..4 {
                    let x = px as f32 + (sx as f32 + 0.5) * 0.25;
                    let dx = x - cx;
                    if dx * dx + dy * dy <= r2 {
                        in_circle += 1;
                        if sub_row_glyph {
                            let sx_svg = 128.0 + dx * scale;
                            if sx_svg >= min_gx
                                && sx_svg <= max_gx
                                && point_in_polygon(sx_svg, sy_svg, &poly)
                            {
                                in_glyph += 1;
                            }
                        }
                    }
                }
            }
            if in_circle == 0 {
                continue;
            }
            let alpha = (in_circle as f32 / 16.0).clamp(0.0, 1.0);
            let glyph_frac = (in_glyph as f32 / in_circle as f32).clamp(0.0, 1.0);
            let r = (EMBLEM_SAGE[0] + (255.0 - EMBLEM_SAGE[0]) * glyph_frac).round() as u8;
            let g = (EMBLEM_SAGE[1] + (255.0 - EMBLEM_SAGE[1]) * glyph_frac).round() as u8;
            let b = (EMBLEM_SAGE[2] + (255.0 - EMBLEM_SAGE[2]) * glyph_frac).round() as u8;
            let i = (py * size + px) * 4;
            rgba[i] = r;
            rgba[i + 1] = g;
            rgba[i + 2] = b;
            rgba[i + 3] = (alpha * 255.0).round() as u8;
        }
    }
    rgba
}

/// Draw the official Scruple (`℈`) sage-green circular emblem centered geometrically at `center`.
pub fn paint_scruple_emblem(painter: &Painter, center: Pos2, radius: f32) {
    let tex_id = egui::Id::unique("scruple_emblem_svg_v2");
    let ctx = painter.ctx().clone();
    let tex: TextureHandle =
        if let Some(existing) = ctx.data(|d| d.get_temp::<TextureHandle>(tex_id)) {
            existing
        } else {
            let size = 128usize;
            let rgba = rasterize_scruple_emblem_rgba(size, size as f32 * 0.495);
            let img = ColorImage::from_rgba_unmultiplied([size, size], &rgba);
            let handle = ctx.load_texture("scruple_emblem_svg_v2", img, TextureOptions::LINEAR);
            ctx.data_mut(|d| d.insert_temp(tex_id, handle.clone()));
            handle
        };

    let rect = Rect::from_center_size(center, Vec2::splat(radius * 2.0));
    painter.image(
        tex.id(),
        rect,
        Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
        Color32::WHITE,
    );
    let rim = Color32::from_rgba_unmultiplied(255, 255, 255, 36);
    painter.circle_stroke(center, (radius - 0.5).max(1.0), Stroke::new(1.0, rim));
}

/// Generate a crisp 64×64 RGBA window icon matching `assets/scruple-icon.svg`.
pub fn build_window_icon() -> egui::IconData {
    let size = 64usize;
    let rgba = rasterize_scruple_emblem_rgba(size, size as f32 * 0.47);
    egui::IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    }
}

fn paint_ellipse(painter: &Painter, center: Pos2, rx: f32, ry: f32, stroke: Stroke) {
    let n = 24;
    let pts: Vec<Pos2> = (0..=n)
        .map(|i| {
            let a = (i as f32 / n as f32) * 2.0 * PI;
            Pos2::new(center.x + a.cos() * rx, center.y + a.sin() * ry)
        })
        .collect();
    painter.add(egui::Shape::line(pts, stroke));
}

fn paint_arc_bottom(painter: &Painter, center: Pos2, rx: f32, ry: f32, stroke: Stroke) {
    let n = 14;
    let pts: Vec<Pos2> = (0..=n)
        .map(|i| {
            let a = (i as f32 / n as f32) * PI;
            Pos2::new(center.x + a.cos() * rx, center.y + a.sin() * ry)
        })
        .collect();
    painter.add(egui::Shape::line(pts, stroke));
}

fn paint_arc_top(painter: &Painter, center: Pos2, rx: f32, ry: f32, stroke: Stroke) {
    let n = 14;
    let pts: Vec<Pos2> = (0..=n)
        .map(|i| {
            let a = PI + (i as f32 / n as f32) * PI;
            Pos2::new(center.x + a.cos() * rx, center.y + a.sin() * ry)
        })
        .collect();
    painter.add(egui::Shape::line(pts, stroke));
}

fn paint_arc(painter: &Painter, center: Pos2, r: f32, start: f32, end: f32, stroke: Stroke) {
    let n = 20;
    let pts: Vec<Pos2> = (0..=n)
        .map(|i| {
            let a = start + (i as f32 / n as f32) * (end - start);
            Pos2::new(center.x + a.cos() * r, center.y + a.sin() * r)
        })
        .collect();
    painter.add(egui::Shape::line(pts, stroke));
}

#[cfg(test)]
mod tests {
    use super::rasterize_scruple_emblem_rgba;

    #[test]
    fn scruple_emblem_glyph_is_geometrically_centered_in_circle() {
        let size = 128usize;
        let rgba = rasterize_scruple_emblem_rgba(size, size as f32 * 0.495);
        let mut min_x = size;
        let mut max_x = 0usize;
        let mut min_y = size;
        let mut max_y = 0usize;
        let mut glyph_pixels = 0usize;

        for y in 0..size {
            for x in 0..size {
                let i = (y * size + x) * 4;
                if rgba[i] > 235 && rgba[i + 1] > 235 && rgba[i + 2] > 235 && rgba[i + 3] > 200 {
                    min_x = min_x.min(x);
                    max_x = max_x.max(x);
                    min_y = min_y.min(y);
                    max_y = max_y.max(y);
                    glyph_pixels += 1;
                }
            }
        }

        assert!(glyph_pixels > 400, "glyph should cover visible area");
        let mid_x = (min_x + max_x) as f32 * 0.5;
        let mid_y = (min_y + max_y) as f32 * 0.5;
        assert!(
            (mid_x - 63.5).abs() <= 1.5,
            "glyph mid_x={mid_x} deviated from circle center 63.5 (bounds {min_x}..={max_x})"
        );
        assert!(
            (mid_y - 63.5).abs() <= 1.5,
            "glyph mid_y={mid_y} deviated from circle center 63.5 (bounds {min_y}..={max_y})"
        );
    }
}

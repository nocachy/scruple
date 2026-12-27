//! Modern reusable UI primitives built on `egui::Painter` and `Palette`.

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, CursorIcon, FontFamily, FontId, Layout, Margin,
    Pos2, Rect, Response, RichText, Sense, Shadow, Stroke, TextFormat, Ui, Vec2,
};

use scruple::params::SYMBOL;

use crate::icons::{paint_icon, Icon};
use crate::theme::{font_bold, font_semibold, Palette};

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |ca: u8, cb: u8| -> u8 { (ca as f32 + (cb as f32 - ca as f32) * t).round() as u8 };
    Color32::from_rgba_unmultiplied(
        mix(a.r(), b.r()),
        mix(a.g(), b.g()),
        mix(a.b(), b.b()),
        a.a(),
    )
}

/// Distinct visual color for the `℈` Scruple currency symbol so it never blends into
/// neighboring digits or reads like a leading `3`.
pub fn scruple_symbol_color(p: &Palette, base_color: Color32) -> Color32 {
    if base_color == p.text_primary || base_color == p.text_secondary {
        p.accent
    } else {
        lerp_color(base_color, p.text_muted, 0.52)
    }
}

/// Build a styled [`egui::text::LayoutJob`] that renders every `℈` currency symbol
/// smaller, thinner (regular weight), slightly raised (`Align::TOP`), in a distinct
/// color, and separated from following digits by a calibrated narrow gap.
pub fn scruple_text_job(
    text: &str,
    font_id: FontId,
    color: Color32,
    p: &Palette,
    wrap_width: f32,
) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob {
        wrap: egui::text::TextWrapping {
            max_width: wrap_width,
            ..Default::default()
        },
        ..Default::default()
    };

    let base_fmt = TextFormat {
        font_id: font_id.clone(),
        color,
        ..Default::default()
    };

    if !text.contains(SYMBOL) {
        job.append(text, 0.0, base_fmt);
        return job;
    }

    let sym_size = (font_id.size * 0.72).clamp(9.0, 23.0);
    let sym_fmt = TextFormat {
        font_id: FontId::new(sym_size, FontFamily::Proportional),
        color: scruple_symbol_color(p, color),
        valign: Align::TOP,
        ..Default::default()
    };
    let gap_fmt = TextFormat {
        font_id: FontId::new(
            (font_id.size * 0.48).clamp(5.5, 13.0),
            FontFamily::Proportional,
        ),
        color,
        ..Default::default()
    };

    let mut rest = text;
    while let Some(idx) = rest.find(SYMBOL) {
        if idx > 0 {
            job.append(&rest[..idx], 0.0, base_fmt.clone());
        }
        job.append(SYMBOL, 0.0, sym_fmt.clone());
        rest = &rest[idx + SYMBOL.len()..];

        // Collapse an optional single space after `℈` when followed by digits/amount
        // and replace it with a consistent, calibrated narrow breathing gap.
        let trimmed = rest.strip_prefix(' ').unwrap_or(rest);
        if trimmed
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit() || c == '.')
        {
            job.append(" ", 0.0, gap_fmt.clone());
            rest = trimmed;
        }
    }
    if !rest.is_empty() {
        job.append(rest, 0.0, base_fmt);
    }

    job
}

/// Render a label whose `℈` currency symbols are automatically styled smaller, lighter,
/// slightly raised, and color-separated from digits.
pub fn scruple_label(
    ui: &mut Ui,
    p: &Palette,
    text: &str,
    font_id: FontId,
    color: Color32,
) -> Response {
    let job = scruple_text_job(text, font_id, color, p, f32::INFINITY);
    ui.label(job)
}

/// Clickable inline explorer link (address, txid, block height/hash, outpoint) with
/// subtle trailing external-link icon, accent hover color, and underline.
pub fn explorer_link(
    ui: &mut Ui,
    p: &Palette,
    text: &str,
    font_id: FontId,
    base_color: Color32,
    tooltip: &str,
) -> Response {
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_owned(), font_id.clone(), base_color);
    let icon_sz = (font_id.size * 0.84).clamp(9.5, 12.5);
    let icon_gap = 4.0_f32;
    let desired = Vec2::new(
        galley.size().x + icon_gap + icon_sz,
        galley.size().y.max(icon_sz + 2.0),
    );
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
    let resp = resp
        .on_hover_cursor(CursorIcon::PointingHand)
        .on_hover_text(tooltip);

    let hovered = resp.hovered();
    let fg = if hovered {
        if p.dark {
            p.accent_hover
        } else {
            p.accent
        }
    } else {
        base_color
    };
    let icon_col = if hovered {
        fg
    } else {
        Color32::from_rgba_unmultiplied(p.text_muted.r(), p.text_muted.g(), p.text_muted.b(), 170)
    };

    let text_y = rect.center().y - galley.size().y * 0.5;
    let text_pos = Pos2::new(rect.min.x, text_y);
    let painter = ui.painter();
    painter.text(
        Pos2::new(rect.min.x, rect.center().y),
        Align2::LEFT_CENTER,
        text,
        font_id,
        fg,
    );
    if hovered {
        let ul_y = (text_pos.y + galley.size().y).min(rect.max.y);
        painter.line_segment(
            [
                Pos2::new(rect.min.x, ul_y),
                Pos2::new(rect.min.x + galley.size().x, ul_y),
            ],
            Stroke::new(1.0, fg),
        );
    }
    let ic_center = Pos2::new(
        rect.min.x + galley.size().x + icon_gap + icon_sz * 0.5,
        rect.center().y,
    );
    paint_icon(
        painter,
        Rect::from_center_size(ic_center, Vec2::splat(icon_sz)),
        Icon::ExternalLink,
        icon_col,
    );
    resp
}

/// Wrapping clickable explorer link for full-length addresses inside cards/wells.
pub fn explorer_link_wrap(
    ui: &mut Ui,
    p: &Palette,
    text: &str,
    font_id: FontId,
    base_color: Color32,
    tooltip: &str,
) -> Response {
    let wrap_w = ui.available_width().max(80.0);
    let galley = ui
        .painter()
        .layout(text.to_owned(), font_id.clone(), base_color, wrap_w);
    let (rect, resp) = ui.allocate_exact_size(galley.size(), Sense::click());
    let resp = resp
        .on_hover_cursor(CursorIcon::PointingHand)
        .on_hover_text(tooltip);

    let hovered = resp.hovered();
    let fg = if hovered {
        if p.dark {
            p.accent_hover
        } else {
            p.accent
        }
    } else {
        base_color
    };

    let draw_galley = if hovered {
        let mut job = egui::text::LayoutJob::single_section(
            text.to_owned(),
            TextFormat {
                font_id,
                color: fg,
                underline: Stroke::new(1.0, fg),
                ..Default::default()
            },
        );
        job.wrap.max_width = wrap_w;
        ui.painter().layout_job(job)
    } else {
        galley
    };
    ui.painter().galley(rect.min, draw_galley, fg);
    resp
}

/// Elevated surface card with 12px corner radius and subtle 1px hairline border.
pub fn card<R>(ui: &mut Ui, p: &Palette, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .fill(p.bg_card)
        .stroke(Stroke::new(1.0, p.border_subtle))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(18))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui)
        })
        .inner
}

/// Slightly more compact card (14px padding) for dense tables or inner blocks.
pub fn compact_card<R>(ui: &mut Ui, p: &Palette, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .fill(p.bg_card)
        .stroke(Stroke::new(1.0, p.border_subtle))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui)
        })
        .inner
}

/// Recessed sub-surface well for code/addresses/receipts inside a card.
pub fn inset_well<R>(ui: &mut Ui, p: &Palette, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .fill(p.bg_inset)
        .stroke(Stroke::new(1.0, p.border_subtle))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui)
        })
        .inner
}

/// Tracked uppercase micro-heading for card sections.
pub fn card_eyebrow(ui: &mut Ui, p: &Palette, text: &str) {
    ui.label(
        RichText::new(text.to_uppercase())
            .font(FontId::new(10.5, font_semibold()))
            .color(p.text_muted),
    );
}

/// Section divider heading inside forms/dialogs.
pub fn section_heading(ui: &mut Ui, p: &Palette, text: &str) {
    ui.add_space(10.0);
    card_eyebrow(ui, p, text);
    ui.add_space(4.0);
    hairline(ui, p);
    ui.add_space(6.0);
}

/// Clean 1px hairline horizontal divider.
pub fn hairline(ui: &mut Ui, p: &Palette) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().line_segment(
        [
            Pos2::new(rect.min.x, rect.center().y),
            Pos2::new(rect.max.x, rect.center().y),
        ],
        Stroke::new(1.0, p.border_subtle),
    );
}

/// Sleek rounded pill badge with soft tinted fill & subtle colored border.
pub fn pill_badge(ui: &mut Ui, p: &Palette, text: &str, color: Color32) {
    let font = FontId::new(11.0, font_semibold());
    let galley = ui
        .painter()
        .layout_job(scruple_text_job(text, font, color, p, f32::INFINITY));
    let desired = Vec2::new(galley.size().x + 16.0, (galley.size().y + 6.0).max(20.0));
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    let radius = CornerRadius::same((rect.height() * 0.5).ceil() as u8);
    let painter = ui.painter();
    painter.rect(
        rect,
        radius,
        p.tint(color),
        Stroke::new(1.0, p.tint_border(color)),
        egui::StrokeKind::Inside,
    );
    let text_pos = Pos2::new(
        rect.center().x - galley.size().x * 0.5,
        rect.center().y - galley.size().y * 0.5,
    );
    painter.galley(text_pos, galley, color);
}

/// Compact pill tag with dot indicator (e.g. Live, Syncing, Mining).
pub fn status_pill(ui: &mut Ui, p: &Palette, text: &str, color: Color32, pulse: bool) {
    let font = FontId::new(11.5, font_semibold());
    let galley = ui
        .painter()
        .layout_job(scruple_text_job(text, font, color, p, f32::INFINITY));
    let dot_w = 10.0;
    let gap = 6.0;
    let pad_x = 10.0;
    let desired = Vec2::new(
        pad_x * 2.0 + dot_w + gap + galley.size().x,
        (galley.size().y + 8.0).max(22.0),
    );
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    let radius = CornerRadius::same((rect.height() * 0.5).ceil() as u8);
    let painter = ui.painter();
    painter.rect(
        rect,
        radius,
        p.tint(color),
        Stroke::new(1.0, p.tint_border(color)),
        egui::StrokeKind::Inside,
    );
    let dot_center = Pos2::new(rect.min.x + pad_x + dot_w * 0.5, rect.center().y);
    paint_status_dot(ui, dot_center, color, pulse);
    let text_pos = Pos2::new(
        rect.min.x + pad_x + dot_w + gap,
        rect.center().y - galley.size().y * 0.5,
    );
    ui.painter().galley(text_pos, galley, color);
}

fn paint_status_dot(ui: &Ui, center: Pos2, color: Color32, pulse: bool) {
    if pulse {
        let t = ui.ctx().input(|i| i.time) as f32;
        let phase = (t * 2.4).sin() * 0.5 + 0.5;
        let halo_r = 3.5 + phase * 3.0;
        let alpha = ((1.0 - phase) * 90.0) as u8;
        ui.painter().circle_filled(
            center,
            halo_r,
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha),
        );
    }
    ui.painter().circle_filled(center, 3.2, color);
}

/// Crisp status indicator dot with optional breathing pulse halo.
pub fn status_dot(ui: &mut Ui, color: Color32, pulse: bool) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    paint_status_dot(ui, rect.center(), color, pulse);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonTone {
    Primary,
    Secondary,
    Danger,
    Subtle,
}

/// Modern styled button with optional leading vector icon and consistent height/padding.
pub fn action_button(
    ui: &mut Ui,
    p: &Palette,
    label: &str,
    icon: Option<Icon>,
    tone: ButtonTone,
    enabled: bool,
    full_width: bool,
) -> Response {
    let height = 34.0;
    let font_id = FontId::new(13.0, font_semibold());
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font_id.clone(), Color32::WHITE);
    let icon_w = if icon.is_some() { 15.0 + 7.0 } else { 0.0 };
    let desired_w = if full_width {
        ui.available_width()
    } else {
        (galley.size().x + icon_w + 26.0).max(74.0)
    };
    let (rect, resp) = ui.allocate_exact_size(
        Vec2::new(desired_w, height),
        if enabled {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    let resp = if enabled {
        resp.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        resp
    };

    let hovered = enabled && resp.hovered();
    let active = enabled && resp.is_pointer_button_down_on();

    let (fill, stroke, fg) = match tone {
        ButtonTone::Primary => {
            if !enabled {
                (
                    p.bg_elevated,
                    Stroke::new(1.0, p.border_subtle),
                    p.text_muted,
                )
            } else if active {
                (p.accent_active, Stroke::NONE, p.text_on_accent)
            } else if hovered {
                (p.accent_hover, Stroke::NONE, p.text_on_accent)
            } else {
                (p.accent, Stroke::NONE, p.text_on_accent)
            }
        }
        ButtonTone::Secondary => {
            if !enabled {
                (p.bg_inset, Stroke::new(1.0, p.border_subtle), p.text_muted)
            } else if active {
                (
                    p.bg_active,
                    Stroke::new(1.0, p.border_strong),
                    p.text_primary,
                )
            } else if hovered {
                (
                    p.bg_hover,
                    Stroke::new(1.0, p.border_strong),
                    p.text_primary,
                )
            } else {
                (
                    p.bg_elevated,
                    Stroke::new(1.0, p.border_default),
                    p.text_primary,
                )
            }
        }
        ButtonTone::Danger => {
            if !enabled {
                (p.bg_inset, Stroke::new(1.0, p.border_subtle), p.text_muted)
            } else if active {
                (
                    Color32::from_rgba_unmultiplied(p.danger.r(), p.danger.g(), p.danger.b(), 64),
                    Stroke::new(1.0, p.danger),
                    p.danger,
                )
            } else if hovered {
                (
                    Color32::from_rgba_unmultiplied(p.danger.r(), p.danger.g(), p.danger.b(), 48),
                    Stroke::new(1.0, p.danger),
                    p.danger,
                )
            } else {
                (
                    p.tint(p.danger),
                    Stroke::new(1.0, p.tint_border(p.danger)),
                    p.danger,
                )
            }
        }
        ButtonTone::Subtle => {
            if !enabled {
                (Color32::TRANSPARENT, Stroke::NONE, p.text_muted)
            } else if active {
                (p.bg_active, Stroke::NONE, p.text_primary)
            } else if hovered {
                (p.bg_hover, Stroke::NONE, p.text_primary)
            } else {
                (Color32::TRANSPARENT, Stroke::NONE, p.text_secondary)
            }
        }
    };

    let painter = ui.painter();
    painter.rect(
        rect,
        CornerRadius::same(8),
        fill,
        stroke,
        egui::StrokeKind::Inside,
    );

    let total_content_w = galley.size().x + icon_w;
    let mut x = rect.center().x - total_content_w * 0.5;
    if let Some(ic) = icon {
        let ic_rect =
            Rect::from_center_size(Pos2::new(x + 7.5, rect.center().y), Vec2::splat(14.5));
        paint_icon(painter, ic_rect, ic, fg);
        x += icon_w;
    }
    painter.text(
        Pos2::new(x, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        font_id,
        fg,
    );

    resp
}

/// Compact small pill button (26px height) for inline table / toolbar actions.
pub fn small_pill_button(
    ui: &mut Ui,
    p: &Palette,
    label: &str,
    icon: Option<Icon>,
    accent: Option<Color32>,
) -> Response {
    let height = 25.0;
    let font_id = FontId::new(11.5, font_semibold());
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_owned(), font_id.clone(), Color32::WHITE);
    let icon_w = if icon.is_some() { 12.0 + 5.0 } else { 0.0 };
    let desired_w = galley.size().x + icon_w + 16.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(desired_w, height), Sense::click());
    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);

    let hovered = resp.hovered();
    let (fill, stroke, fg) = if let Some(col) = accent {
        (
            if hovered {
                Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), 46)
            } else {
                p.tint(col)
            },
            Stroke::new(1.0, p.tint_border(col)),
            col,
        )
    } else {
        (
            if hovered { p.bg_hover } else { p.bg_elevated },
            Stroke::new(
                1.0,
                if hovered {
                    p.border_strong
                } else {
                    p.border_default
                },
            ),
            if hovered {
                p.text_primary
            } else {
                p.text_secondary
            },
        )
    };

    let painter = ui.painter();
    painter.rect(
        rect,
        CornerRadius::same(6),
        fill,
        stroke,
        egui::StrokeKind::Inside,
    );

    let total_w = galley.size().x + icon_w;
    let mut x = rect.center().x - total_w * 0.5;
    if let Some(ic) = icon {
        let ic_rect =
            Rect::from_center_size(Pos2::new(x + 6.0, rect.center().y), Vec2::splat(12.0));
        paint_icon(painter, ic_rect, ic, fg);
        x += icon_w;
    }
    painter.text(
        Pos2::new(x, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        font_id,
        fg,
    );

    resp
}

/// Square icon-only ghost button with tooltip.
pub fn icon_button(ui: &mut Ui, p: &Palette, icon: Icon, size: f32, tooltip: &str) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let resp = resp
        .on_hover_cursor(CursorIcon::PointingHand)
        .on_hover_text(tooltip);

    let hovered = resp.hovered();
    let fill = if resp.is_pointer_button_down_on() {
        p.bg_active
    } else if hovered {
        p.bg_hover
    } else {
        Color32::TRANSPARENT
    };
    let stroke = if hovered {
        Stroke::new(1.0, p.border_subtle)
    } else {
        Stroke::NONE
    };
    let fg = if hovered {
        p.text_primary
    } else {
        p.text_secondary
    };

    ui.painter().rect(
        rect,
        CornerRadius::same(7),
        fill,
        stroke,
        egui::StrokeKind::Inside,
    );
    let ic_rect = Rect::from_center_size(rect.center(), Vec2::splat(size * 0.54));
    paint_icon(ui.painter(), ic_rect, icon, fg);
    resp
}

/// Subtle, minimal circular `?` help icon that opens a calm rich tooltip on hover or focus.
pub fn help_tooltip(
    ui: &mut Ui,
    p: &Palette,
    max_width: f32,
    add_contents: impl FnOnce(&mut Ui),
) -> Response {
    fn show_body<F: FnOnce(&mut Ui)>(ui: &mut Ui, max_width: f32, content: Option<F>) {
        if let Some(add_contents) = content {
            ui.set_max_width(max_width);
            egui::Frame::NONE
                .inner_margin(Margin::same(4))
                .show(ui, |ui| {
                    ui.set_max_width((max_width - 8.0).max(160.0));
                    ui.spacing_mut().item_spacing.y = 6.0;
                    add_contents(ui);
                });
        }
    }

    let size = 16.0_f32;
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let resp = resp.on_hover_cursor(CursorIcon::Help);

    if resp.clicked() {
        if resp.has_focus() {
            resp.surrender_focus();
        } else {
            resp.request_focus();
        }
    } else if resp.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
        resp.surrender_focus();
    }

    let active = resp.hovered() || resp.has_focus();
    let painter = ui.painter();
    if active {
        painter.circle_filled(rect.center(), size * 0.42, p.bg_hover);
    }
    paint_icon(
        painter,
        rect,
        Icon::HelpCircle,
        if active { p.text_primary } else { p.text_muted },
    );

    let mut add_contents = Some(add_contents);
    let resp = resp.on_hover_ui(|ui| show_body(ui, max_width, add_contents.take()));
    if add_contents.is_some() && resp.has_focus() {
        resp.show_tooltip_ui(|ui| show_body(ui, max_width, add_contents.take()));
    }
    resp
}

/// Sidebar navigation row with active sage pill highlight and left accent indicator.
pub fn nav_item(
    ui: &mut Ui,
    p: &Palette,
    selected: bool,
    icon: Icon,
    label: &str,
    badge_text: Option<&str>,
    live_dot: Option<Color32>,
) -> Response {
    let width = ui.available_width();
    let height = 32.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);

    let hovered = resp.hovered();
    let fill = if selected {
        p.accent_tint
    } else if hovered {
        p.bg_hover
    } else {
        Color32::TRANSPARENT
    };
    let stroke = if selected {
        Stroke::new(1.0, p.accent_border)
    } else {
        Stroke::NONE
    };
    let fg = if selected {
        if p.dark {
            p.text_primary
        } else {
            p.accent_active
        }
    } else if hovered {
        p.text_primary
    } else {
        p.text_secondary
    };
    let icon_col = if selected { p.accent } else { fg };

    let painter = ui.painter();
    painter.rect(
        rect,
        CornerRadius::same(8),
        fill,
        stroke,
        egui::StrokeKind::Inside,
    );

    if selected {
        let bar = Rect::from_min_size(
            Pos2::new(rect.min.x + 1.0, rect.min.y + 7.0),
            Vec2::new(3.0, rect.height() - 14.0),
        );
        painter.rect_filled(bar, CornerRadius::same(2), p.accent);
    }

    let ic_rect = Rect::from_center_size(
        Pos2::new(rect.min.x + 20.0, rect.center().y),
        Vec2::splat(15.5),
    );
    paint_icon(painter, ic_rect, icon, icon_col);

    painter.text(
        Pos2::new(rect.min.x + 36.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        FontId::new(
            13.0,
            if selected {
                font_semibold()
            } else {
                FontFamily::Proportional
            },
        ),
        fg,
    );

    let mut right_x = rect.max.x - 10.0;
    if let Some(dot_col) = live_dot {
        painter.circle_filled(Pos2::new(right_x - 3.0, rect.center().y), 3.5, dot_col);
        right_x -= 14.0;
    }
    if let Some(bt) = badge_text {
        let font = FontId::new(10.5, font_semibold());
        let g = painter.layout_no_wrap(bt.to_owned(), font.clone(), p.text_secondary);
        let bw = g.size().x + 12.0;
        let bh = 18.0;
        let b_rect = Rect::from_min_size(
            Pos2::new(right_x - bw, rect.center().y - bh * 0.5),
            Vec2::new(bw, bh),
        );
        painter.rect(
            b_rect,
            CornerRadius::same(9),
            if selected {
                p.tint(p.accent)
            } else {
                p.bg_elevated
            },
            Stroke::new(
                1.0,
                if selected {
                    p.accent_border
                } else {
                    p.border_subtle
                },
            ),
            egui::StrokeKind::Inside,
        );
        painter.text(
            b_rect.center(),
            Align2::CENTER_CENTER,
            bt,
            font,
            if selected { p.accent } else { p.text_secondary },
        );
    }

    resp
}

/// Modern segmented pill control (replaces clunky combo boxes & plain selectable labels).
pub fn segmented_control<T: Copy + PartialEq>(
    ui: &mut Ui,
    p: &Palette,
    current: &mut T,
    options: &[(T, &str)],
) -> bool {
    let mut changed = false;
    let gap = 2.0_f32;
    let pad = 3.0_f32;
    let seg_h = 24.0_f32;

    let mut widths = Vec::with_capacity(options.len());
    for (val, text) in options {
        let selected = *current == *val;
        let font = FontId::new(
            12.0,
            if selected {
                font_semibold()
            } else {
                FontFamily::Proportional
            },
        );
        let galley = ui
            .painter()
            .layout_no_wrap((*text).to_owned(), font, Color32::WHITE);
        widths.push(galley.size().x + 18.0);
    }

    let total_w =
        pad * 2.0 + widths.iter().sum::<f32>() + gap * (options.len().saturating_sub(1) as f32);
    let total_h = seg_h + pad * 2.0;

    let (outer_rect, _) = ui.allocate_exact_size(Vec2::new(total_w, total_h), Sense::hover());
    ui.painter().rect(
        outer_rect,
        CornerRadius::same(8),
        p.bg_inset,
        Stroke::new(1.0, p.border_subtle),
        egui::StrokeKind::Inside,
    );

    let mut x = outer_rect.min.x + pad;
    let y = outer_rect.min.y + pad;
    let base_id = ui.next_auto_id();
    for (idx, ((val, text), w)) in options.iter().zip(widths.iter()).enumerate() {
        let selected = *current == *val;
        let font = FontId::new(
            12.0,
            if selected {
                font_semibold()
            } else {
                FontFamily::Proportional
            },
        );
        let rect = Rect::from_min_size(Pos2::new(x, y), Vec2::new(*w, seg_h));
        let resp = ui
            .interact(rect, base_id.with(idx), Sense::click())
            .on_hover_cursor(CursorIcon::PointingHand);

        let fill = if selected {
            p.bg_elevated
        } else if resp.hovered() {
            p.bg_hover
        } else {
            Color32::TRANSPARENT
        };
        let stroke = if selected {
            Stroke::new(1.0, p.border_default)
        } else {
            Stroke::NONE
        };
        let fg = if selected || resp.hovered() {
            p.text_primary
        } else {
            p.text_secondary
        };

        ui.painter().rect(
            rect,
            CornerRadius::same(6),
            fill,
            stroke,
            egui::StrokeKind::Inside,
        );
        ui.painter()
            .text(rect.center(), Align2::CENTER_CENTER, *text, font, fg);

        if resp.clicked() && !selected {
            *current = *val;
            changed = true;
        }
        x += *w + gap;
    }

    changed
}

/// Configuration for a single option inside [`prominent_toggle`].
pub struct ToggleSegment<'a, T> {
    pub value: T,
    pub title: &'a str,
    pub subtitle: &'a str,
    pub icon: Icon,
    pub accent: Color32,
}

/// Large, centered, high-contrast two-or-more option toggle with icons and subtitles,
/// designed to sit prominently above primary workspaces (e.g. Spending vs Saving).
pub fn prominent_toggle<T: Copy + PartialEq>(
    ui: &mut Ui,
    p: &Palette,
    current: &mut T,
    options: &[ToggleSegment<'_, T>],
    max_width: f32,
) -> bool {
    if options.is_empty() {
        return false;
    }

    let mut changed = false;
    let avail = ui.available_width().max(120.0);
    let total_w = avail.min(max_width).max(120.0);
    let pad = 5.0_f32;
    let gap = 6.0_f32;
    let seg_h = 54.0_f32;
    let total_h = seg_h + pad * 2.0;

    let (row_rect, _) = ui.allocate_exact_size(Vec2::new(avail, total_h), Sense::hover());
    let left_pad = ((avail - total_w) * 0.5).floor().max(0.0);
    let outer_rect = Rect::from_min_size(
        Pos2::new(row_rect.min.x + left_pad, row_rect.min.y),
        Vec2::new(total_w, total_h),
    );

    let track_fill = if p.dark { p.bg_card } else { p.bg_sidebar };
    ui.painter().rect(
        outer_rect,
        CornerRadius::same(14),
        track_fill,
        Stroke::new(1.0, p.border_default),
        egui::StrokeKind::Inside,
    );

    let n = options.len() as f32;
    let seg_w = ((total_w - pad * 2.0 - gap * (n - 1.0)) / n).max(1.0);
    let mut x = outer_rect.min.x + pad;
    let y = outer_rect.min.y + pad;
    let base_id = ui.next_auto_id();

    for (idx, opt) in options.iter().enumerate() {
        let selected = *current == opt.value;
        let rect = Rect::from_min_size(Pos2::new(x, y), Vec2::new(seg_w, seg_h));
        let resp = ui
            .interact(rect, base_id.with(idx), Sense::click())
            .on_hover_cursor(CursorIcon::PointingHand);
        let hovered = resp.hovered();

        if selected {
            let shadow = Shadow {
                offset: [0, 2],
                blur: 6,
                spread: 0,
                color: p.shadow_color,
            };
            ui.painter()
                .add(shadow.as_shape(rect, CornerRadius::same(10)));
        }

        let fill = if selected {
            if p.dark {
                lerp_color(p.bg_elevated, opt.accent, 0.16)
            } else {
                lerp_color(p.bg_card, opt.accent, 0.08)
            }
        } else if hovered {
            p.bg_hover
        } else {
            Color32::TRANSPARENT
        };
        let stroke = if selected {
            Stroke::new(1.5, opt.accent)
        } else if hovered {
            Stroke::new(1.0, p.border_subtle)
        } else {
            Stroke::NONE
        };

        ui.painter().rect(
            rect,
            CornerRadius::same(10),
            fill,
            stroke,
            egui::StrokeKind::Inside,
        );

        let title_font = FontId::new(
            15.0,
            if selected {
                font_bold()
            } else {
                font_semibold()
            },
        );
        let sub_font = FontId::new(11.5, FontFamily::Proportional);
        let title_fg = if selected || hovered {
            p.text_primary
        } else {
            p.text_secondary
        };
        let sub_fg = if selected {
            p.text_secondary
        } else {
            p.text_muted
        };

        let title_galley = ui
            .painter()
            .layout_no_wrap(opt.title.to_owned(), title_font, title_fg);
        let sub_galley = if opt.subtitle.is_empty() {
            None
        } else {
            Some(
                ui.painter()
                    .layout_no_wrap(opt.subtitle.to_owned(), sub_font, sub_fg),
            )
        };

        let icon_box = if seg_w < 170.0 { 26.0 } else { 32.0 };
        let icon_gap = if seg_w < 170.0 { 8.0 } else { 10.0 };
        let text_w = title_galley
            .size()
            .x
            .max(sub_galley.as_ref().map_or(0.0, |g| g.size().x));
        let content_w = icon_box + icon_gap + text_w;
        let content_left = (rect.center().x - content_w * 0.5).max(rect.min.x + 8.0);

        let clipped = ui.painter().with_clip_rect(rect.shrink(4.0));

        // Icon badge
        let icon_rect = Rect::from_min_size(
            Pos2::new(content_left, rect.center().y - icon_box * 0.5),
            Vec2::splat(icon_box),
        );
        let badge_fill = if selected {
            p.tint(opt.accent)
        } else if p.dark {
            p.bg_elevated
        } else {
            p.bg_card
        };
        let badge_stroke = if selected {
            Stroke::new(1.0, p.tint_border(opt.accent))
        } else {
            Stroke::new(1.0, p.border_subtle)
        };
        let icon_col = if selected || hovered {
            opt.accent
        } else {
            p.text_muted
        };
        clipped.rect(
            icon_rect,
            CornerRadius::same(8),
            badge_fill,
            badge_stroke,
            egui::StrokeKind::Inside,
        );
        paint_icon(
            &clipped,
            Rect::from_center_size(icon_rect.center(), Vec2::splat((icon_box * 0.52).round())),
            opt.icon,
            icon_col,
        );

        // Stacked title + subtitle
        let text_x = icon_rect.max.x + icon_gap;
        let title_h = title_galley.size().y;
        if let Some(sub_g) = sub_galley {
            let line_gap = 1.5_f32;
            let text_h = title_h + line_gap + sub_g.size().y;
            let text_top = rect.center().y - text_h * 0.5;
            clipped.galley(Pos2::new(text_x, text_top), title_galley, title_fg);
            clipped.galley(
                Pos2::new(text_x, text_top + title_h + line_gap),
                sub_g,
                sub_fg,
            );
        } else {
            let text_top = rect.center().y - title_h * 0.5;
            clipped.galley(Pos2::new(text_x, text_top), title_galley, title_fg);
        }

        if resp.clicked() && !selected {
            *current = opt.value;
            changed = true;
            ui.ctx().request_repaint();
        }
        x += seg_w + gap;
    }

    changed
}

/// Data for a single KPI tile in [`metric_tile_grid`].
pub struct MetricTile<'a> {
    pub title: &'a str,
    pub value: &'a str,
    pub subtitle: Option<&'a str>,
    pub accent: Color32,
}

/// Responsive, balanced grid of equal-height KPI metric tiles that never overflows horizontally.
pub fn metric_tile_grid(ui: &mut Ui, p: &Palette, tiles: &[MetricTile<'_>], min_tile_w: f32) {
    if tiles.is_empty() {
        return;
    }

    let avail = ui.available_width().max(120.0);
    let gap = 10.0_f32;
    let max_fit = ((avail + gap) / (min_tile_w + gap)).floor().max(1.0) as usize;
    let cols = if tiles.len() <= max_fit {
        tiles.len()
    } else {
        let rows = tiles.len().div_ceil(max_fit);
        tiles.len().div_ceil(rows)
    };
    let tile_w = ((avail - gap * (cols as f32 - 1.0)) / cols as f32)
        .floor()
        .max(1.0);
    let pad_x = 14.0_f32;
    let pad_y = 11.0_f32;
    let inner_w = (tile_w - pad_x * 2.0).max(40.0);
    let dot_indent = 12.0_f32;
    let title_font = FontId::new(10.5, font_semibold());
    let sub_font = FontId::new(11.0, FontFamily::Monospace);
    let title_line_h = ui
        .painter()
        .layout_no_wrap("A".to_owned(), title_font.clone(), p.text_muted)
        .size()
        .y
        .max(12.0);

    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = gap;

        for chunk in tiles.chunks(cols) {
            let mut prepared = Vec::with_capacity(chunk.len());
            let mut row_h = 0.0_f32;

            for tile in chunk {
                let title_galley = ui.painter().layout(
                    tile.title.to_uppercase(),
                    title_font.clone(),
                    p.text_muted,
                    (inner_w - dot_indent).max(24.0),
                );
                let title_h = title_galley.size().y.max(title_line_h);

                // Keep numeric/XSL values on a single crisp line when possible by scaling down gently
                // before falling back to wrapping on very narrow widths.
                let base_val_size = 16.5_f32;
                let probe = ui.painter().layout_job(scruple_text_job(
                    tile.value,
                    FontId::new(base_val_size, font_bold()),
                    p.text_primary,
                    p,
                    f32::INFINITY,
                ));
                let val_font_size = if probe.size().x > inner_w && probe.size().x > 0.0 {
                    (base_val_size * (inner_w / probe.size().x)).clamp(12.5, base_val_size)
                } else {
                    base_val_size
                };
                let value_galley = ui.painter().layout_job(scruple_text_job(
                    tile.value,
                    FontId::new(val_font_size, font_bold()),
                    p.text_primary,
                    p,
                    inner_w,
                ));
                let value_h = value_galley.size().y;

                let sub_galley = tile.subtitle.map(|sub| {
                    ui.painter()
                        .layout(sub.to_owned(), sub_font.clone(), p.text_muted, inner_w)
                });
                let sub_h = sub_galley.as_ref().map_or(0.0, |g| 3.0 + g.size().y);

                let needed_h = pad_y * 2.0 + title_h + 6.0 + value_h + sub_h;
                row_h = row_h.max(needed_h);

                prepared.push((
                    tile.accent,
                    title_galley,
                    title_h,
                    value_galley,
                    value_h,
                    sub_galley,
                ));
            }

            let row_h = row_h.ceil();
            let (row_rect, _) = ui.allocate_exact_size(Vec2::new(avail, row_h), Sense::hover());
            let painter = ui.painter();

            for (i, (accent, title_g, title_h, value_g, value_h, sub_g)) in
                prepared.into_iter().enumerate()
            {
                let x = row_rect.min.x + i as f32 * (tile_w + gap);
                let tile_rect =
                    Rect::from_min_size(Pos2::new(x, row_rect.min.y), Vec2::new(tile_w, row_h));

                painter.rect(
                    tile_rect,
                    CornerRadius::same(10),
                    p.bg_card,
                    Stroke::new(1.0, p.border_subtle),
                    egui::StrokeKind::Inside,
                );

                let content_x = tile_rect.min.x + pad_x;
                let title_y = tile_rect.min.y + pad_y;
                painter.circle_filled(
                    Pos2::new(content_x + 3.0, title_y + title_line_h * 0.5),
                    3.0,
                    accent,
                );
                painter.galley(
                    Pos2::new(content_x + dot_indent, title_y),
                    title_g,
                    p.text_muted,
                );

                let value_y = title_y + title_h + 6.0;
                painter.galley(Pos2::new(content_x, value_y), value_g, p.text_primary);

                if let Some(sg) = sub_g {
                    let sub_y = value_y + value_h + 3.0;
                    painter.galley(Pos2::new(content_x, sub_y), sg, p.text_muted);
                }
            }
        }
    });
}

/// Responsive split toolbar row that places `right` controls opposite `left` when there is
/// room on the same baseline, or wraps `right` onto a clean second row below when narrow so
/// badges, buttons, and inputs never collide or clip outside the viewport.
pub fn toolbar_row(
    ui: &mut Ui,
    min_row_h: f32,
    min_right_w: f32,
    left: impl FnOnce(&mut Ui),
    right: impl FnOnce(&mut Ui),
) {
    let tb_id = ui.next_auto_id();
    let cached_right_w = ui.ctx().data(|d| d.get_temp::<f32>(tb_id)).unwrap_or(0.0);
    let effective_min_right_w = min_right_w.max(cached_right_w);

    let row_left = ui.cursor().min.x;
    let row_right = ui.max_rect().right();
    let avail = (row_right - row_left).max(0.0);
    let mut left_content_max_x = row_left;
    let ir = ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
        let before = ui.min_rect();
        left(ui);
        let after = ui.min_rect();
        if after.max.x > before.min.x {
            left_content_max_x = after.max.x;
        }
        ui.set_min_height(min_row_h);
    });
    let left_rect = ir.response.rect;
    let free_w = row_right - left_content_max_x - 12.0;

    if avail >= effective_min_right_w && free_w >= effective_min_right_w {
        let right_rect = Rect::from_min_max(
            Pos2::new(left_content_max_x + 12.0, left_rect.min.y),
            Pos2::new(row_right, left_rect.max.y),
        );
        let mut child = ui.new_child(
            egui::UiBuilder::new()
                .id_salt((tb_id, "right"))
                .max_rect(right_rect)
                .layout(Layout::right_to_left(Align::Center)),
        );
        child.set_clip_rect(right_rect.intersect(ui.clip_rect()));
        child.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
        right(&mut child);
        let child_rect = child.min_rect();
        if child_rect.is_positive() {
            let measured_w = child_rect.width();
            if measured_w.is_finite() && (measured_w - cached_right_w).abs() > 1.5 {
                ui.ctx().data_mut(|d| d.insert_temp(tb_id, measured_w));
                if measured_w > free_w + 1.0 {
                    ui.ctx().request_repaint();
                }
            }
            ui.expand_to_include_rect(child_rect);
        }
        let used_max_y = child_rect.max.y;
        if used_max_y > left_rect.max.y {
            ui.add_space(used_max_y - left_rect.max.y);
        }
    } else {
        let wrap_ir = ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
            right(ui);
        });
        let r_rect = wrap_ir.response.rect;
        if r_rect.is_positive() && r_rect.height() <= 36.0 {
            let measured_w = r_rect.width();
            if measured_w.is_finite() && (measured_w - cached_right_w).abs() > 1.5 {
                ui.ctx().data_mut(|d| d.insert_temp(tb_id, measured_w));
            }
        }
    }
}

/// Circular directional icon badge for transactions (Received, Sent, Mined, Self).
pub fn tx_direction_icon(ui: &mut Ui, p: &Palette, icon: Icon, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(28.0), Sense::hover());
    ui.painter()
        .circle_filled(rect.center(), 13.5, p.tint(color));
    ui.painter()
        .circle_stroke(rect.center(), 13.5, Stroke::new(1.0, p.tint_border(color)));
    let ic = Rect::from_center_size(rect.center(), Vec2::splat(13.5));
    paint_icon(ui.painter(), ic, icon, color);
}

/// Real-time filled sparkline graph rendered natively via `egui::Painter`.
pub fn sparkline_chart(ui: &mut Ui, p: &Palette, samples: &[u64], color: Color32, height: f32) {
    let width = ui.available_width().max(100.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter();

    let pad_x = 4.0;
    let pad_y = 8.0;
    let inner = rect.shrink2(Vec2::new(pad_x, pad_y));

    // Clean baseline + subtle horizontal guide lines directly on the card surface
    let guide_stroke = Stroke::new(
        1.0,
        Color32::from_rgba_unmultiplied(
            p.border_subtle.r(),
            p.border_subtle.g(),
            p.border_subtle.b(),
            140,
        ),
    );
    for frac in [0.25_f32, 0.5, 0.75, 1.0] {
        let y = inner.min.y + inner.height() * frac;
        painter.line_segment(
            [Pos2::new(inner.min.x, y), Pos2::new(inner.max.x, y)],
            guide_stroke,
        );
    }

    if samples.len() < 2 || samples.iter().all(|&v| v == 0) {
        painter.text(
            inner.center(),
            Align2::CENTER_CENTER,
            "Hashrate telemetry will chart here while mining",
            FontId::new(11.0, FontFamily::Proportional),
            p.text_muted,
        );
        return;
    }

    let max_val = samples.iter().copied().max().unwrap_or(1).max(1) as f32;
    let n = samples.len();
    let mut pts = Vec::with_capacity(n);
    for (i, &val) in samples.iter().enumerate() {
        let t = i as f32 / (n - 1) as f32;
        let x = inner.min.x + t * inner.width();
        let norm = (val as f32 / (max_val * 1.12)).clamp(0.0, 1.0);
        let y = inner.max.y - norm * inner.height();
        pts.push(Pos2::new(x, y));
    }

    // Soft tinted area polygon under the sparkline
    let area_fill = Color32::from_rgba_unmultiplied(
        color.r(),
        color.g(),
        color.b(),
        if p.dark { 28 } else { 32 },
    );
    let mut mesh = egui::Mesh::default();
    for i in 0..pts.len() - 1 {
        let a = pts[i];
        let b = pts[i + 1];
        let base_a = Pos2::new(a.x, inner.max.y);
        let base_b = Pos2::new(b.x, inner.max.y);
        let idx = mesh.vertices.len() as u32;
        mesh.colored_vertex(a, area_fill);
        mesh.colored_vertex(b, area_fill);
        mesh.colored_vertex(base_b, Color32::TRANSPARENT);
        mesh.colored_vertex(base_a, Color32::TRANSPARENT);
        mesh.add_triangle(idx, idx + 1, idx + 2);
        mesh.add_triangle(idx, idx + 2, idx + 3);
    }
    painter.add(egui::Shape::mesh(mesh));

    // Crisp stroke line
    painter.add(egui::Shape::line(pts.clone(), Stroke::new(1.8, color)));

    // Live terminal dot
    if let Some(&last) = pts.last() {
        painter.circle_filled(
            last,
            5.0,
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 65),
        );
        painter.circle_filled(last, 2.8, color);
    }

    // Peak label in top-right
    painter.text(
        Pos2::new(inner.max.x - 2.0, inner.min.y),
        Align2::RIGHT_TOP,
        format!("peak {} H/s", max_val as u64),
        FontId::new(10.5, FontFamily::Monospace),
        p.text_muted,
    );
}

/// Payload character threshold above which an optional webcam-friendly animated QR toggle is offered.
pub const ADAPTIVE_QR_ANIMATED_OPT_IN_CHARS: usize = 700;

/// Result returned by [`adaptive_qr_card`].
#[derive(Debug, Clone, Copy, Default)]
pub struct AdaptiveQrResult {
    pub clicked: bool,
    #[allow(dead_code)]
    pub is_animated: bool,
    #[allow(dead_code)]
    pub frame_count: usize,
}

fn qr_card_inner(
    ui: &mut Ui,
    p: &Palette,
    text: &str,
    size: f32,
    click_tooltip: Option<&str>,
) -> bool {
    let ec = if text.len() > 260 {
        qrcode::EcLevel::L
    } else {
        qrcode::EcLevel::M
    };
    match qrcode::QrCode::with_error_correction_level(text.as_bytes(), ec) {
        Ok(code) => {
            let colors = code.to_colors();
            let w = code.width();
            let quiet = 4usize;
            let n = w + quiet * 2;
            let cell = size / n as f32;
            let outer_pad = 10.0;
            let sense = if click_tooltip.is_some() {
                Sense::click()
            } else {
                Sense::hover()
            };
            let (outer_rect, mut resp) =
                ui.allocate_exact_size(Vec2::splat(size + outer_pad * 2.0), sense);
            if let Some(tip) = click_tooltip {
                resp = resp
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .on_hover_text(tip);
            }
            let border_col = if click_tooltip.is_some() && resp.hovered() {
                p.accent
            } else {
                p.border_default
            };
            let border_w = if click_tooltip.is_some() && resp.hovered() {
                1.5
            } else {
                1.0
            };
            let painter = ui.painter();
            painter.rect(
                outer_rect,
                CornerRadius::same(14),
                Color32::WHITE,
                Stroke::new(border_w, border_col),
                egui::StrokeKind::Outside,
            );
            let inner_min = outer_rect.min + Vec2::splat(outer_pad);
            let origin = inner_min + Vec2::splat(quiet as f32 * cell);
            let dark_col = Color32::from_rgb(16, 22, 18);
            for y in 0..w {
                for x in 0..w {
                    if colors[y * w + x] == qrcode::Color::Dark {
                        let min = origin + Vec2::new(x as f32 * cell, y as f32 * cell);
                        painter.rect_filled(
                            Rect::from_min_size(min, Vec2::splat(cell + 0.15)),
                            0.0,
                            dark_col,
                        );
                    }
                }
            }
            resp.clicked()
        }
        Err(e) => {
            ui.label(RichText::new(format!("QR error: {e}")).color(p.danger));
            false
        }
    }
}

/// Rounded, shadowed white QR card with crisp module rendering.
/// Uses `EcLevel::L` for longer payloads (`> 260` bytes, e.g. `xslms1:v:` / `xslms1:p:`)
/// and a full ISO 18004 4-module white quiet zone for fast phone & webcam scanning.
pub fn qr_card(ui: &mut Ui, p: &Palette, text: &str, size: f32) {
    let _ = qr_card_inner(ui, p, text, size, None);
}

/// Clickable variant of [`qr_card`] (e.g. click to open an enlarged QR dialog).
/// Returns `true` when clicked.
pub fn qr_card_clickable(ui: &mut Ui, p: &Palette, text: &str, size: f32, tooltip: &str) -> bool {
    qr_card_inner(ui, p, text, size, Some(tooltip))
}

/// Smart QR renderer for arbitrary ASCII payment payloads (including large multi-note `scashA...`
/// eCash tokens):
/// - Renders a single static QR when `!force_animated && payload.len() <= MAX_SINGLE_QR_CHARS`.
/// - Automatically switches to `xslms1:c:` animated chunked QR frames (360 chars/frame, QR v12)
///   when `payload.len() > MAX_SINGLE_QR_CHARS` or when `force_animated` is enabled for webcams.
pub fn adaptive_qr_card(
    ui: &mut Ui,
    p: &Palette,
    payload: &str,
    size: f32,
    force_animated: bool,
    click_tooltip: Option<&str>,
) -> AdaptiveQrResult {
    let must_animate = payload.len() > scruple::multisig_qr::MAX_SINGLE_QR_CHARS;
    if !must_animate && !force_animated {
        let clicked = qr_card_inner(ui, p, payload, size, click_tooltip);
        return AdaptiveQrResult {
            clicked,
            is_animated: false,
            frame_count: 1,
        };
    }

    match scruple::multisig_qr::encode_chunked_qr(
        payload,
        scruple::multisig_qr::DEFAULT_QR_CHUNK_CHARS,
    ) {
        Ok(frames) if frames.len() > 1 => {
            let t = ui.input(|i| i.time);
            let frame_idx = ((t / 0.36) as usize) % frames.len();
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(360));
            let clicked = qr_card_inner(ui, p, &frames[frame_idx], size, click_tooltip);
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "Animated QR · Frame {} / {}",
                    frame_idx + 1,
                    frames.len()
                ))
                .font(FontId::new(11.5, FontFamily::Proportional))
                .color(p.text_muted),
            );
            AdaptiveQrResult {
                clicked,
                is_animated: true,
                frame_count: frames.len(),
            }
        }
        Ok(frames) if frames.len() == 1 => {
            let clicked = qr_card_inner(ui, p, &frames[0], size, click_tooltip);
            AdaptiveQrResult {
                clicked,
                is_animated: false,
                frame_count: 1,
            }
        }
        _ => {
            ui.label(
                RichText::new("Payment code is too large for QR — use Copy Payment below.")
                    .font(FontId::new(12.0, FontFamily::Proportional))
                    .color(p.warning),
            );
            AdaptiveQrResult::default()
        }
    }
}

/// Thin horizontal progress bar with rounded ends and smooth accent fill.
pub fn progress_bar(ui: &mut Ui, p: &Palette, frac: f32, fill_color: Color32, height: f32) {
    let width = ui.available_width().max(40.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let radius = CornerRadius::same((height * 0.5).ceil() as u8);
    ui.painter().rect(
        rect,
        radius,
        p.bg_inset,
        Stroke::new(1.0, p.border_subtle),
        egui::StrokeKind::Inside,
    );
    let clamped = frac.clamp(0.0, 1.0);
    if clamped > 0.0 {
        let fill_w = (rect.width() * clamped).max(height);
        let fill_rect =
            Rect::from_min_size(rect.min, Vec2::new(fill_w.min(rect.width()), rect.height()));
        ui.painter().rect_filled(fill_rect, radius, fill_color);
    }
}

/// Styled search input box with leading magnifying glass icon.
pub fn search_input(ui: &mut Ui, p: &Palette, query: &mut String, hint: &str, width: f32) {
    egui::Frame::new()
        .fill(p.bg_inset)
        .stroke(Stroke::new(1.0, p.border_default))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::symmetric(9, 4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let (ic_r, _) = ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
                paint_icon(ui.painter(), ic_r, Icon::Search, p.text_muted);
                ui.add(
                    egui::TextEdit::singleline(query)
                        .frame(egui::Frame::NONE)
                        .hint_text(RichText::new(hint).color(p.text_muted))
                        .desired_width((width - 28.0).max(80.0)),
                );
            });
        });
}

/// Render a full-viewport translucent scrim + centered elevated modern modal dialog.
/// Returns `true` if the user dismissed the modal via the close button or Escape key.
pub fn show_modal(
    ctx: &egui::Context,
    p: &Palette,
    id: &str,
    title: &str,
    subtitle: Option<&str>,
    width: f32,
    add_body: impl FnOnce(&mut Ui),
) -> bool {
    let screen = ctx.content_rect();
    let mut dismissed = false;

    // 1. Backdrop scrim
    egui::Area::new(egui::Id::unique((id, "scrim")))
        .order(egui::Order::Middle)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let (rect, _resp) = ui.allocate_exact_size(screen.size(), Sense::click());
            ui.painter().rect_filled(rect, 0.0, p.scrim);
        });

    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        dismissed = true;
    }

    // 2. Centered elevated modal surface
    egui::Area::new(egui::Id::unique((id, "surface")))
        .order(egui::Order::Foreground)
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, |ui| {
            egui::Frame::new()
                .fill(p.bg_card)
                .stroke(Stroke::new(1.0, p.border_default))
                .corner_radius(CornerRadius::same(16))
                .shadow(Shadow {
                    offset: [0, 18],
                    blur: 42,
                    spread: 0,
                    color: p.shadow_color,
                })
                .inner_margin(Margin::same(22))
                .show(ui, |ui| {
                    ui.set_width(width.min(screen.width() - 48.0));

                    // Modal header
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 2.0;
                            ui.label(
                                RichText::new(title)
                                    .font(FontId::new(17.0, font_bold()))
                                    .color(p.text_primary),
                            );
                            if let Some(sub) = subtitle {
                                ui.label(
                                    RichText::new(sub)
                                        .font(FontId::new(12.0, FontFamily::Proportional))
                                        .color(p.text_secondary),
                                );
                            }
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::TOP), |ui| {
                            if icon_button(ui, p, Icon::Close, 28.0, "Close (Esc)").clicked() {
                                dismissed = true;
                            }
                        });
                    });

                    ui.add_space(12.0);
                    hairline(ui, p);
                    ui.add_space(14.0);

                    add_body(ui);
                });
        });

    dismissed
}

/// Floating toast notification anchored at the bottom-right of the viewport.
/// Returns `true` if the user clicked dismiss.
pub fn show_toast(ctx: &egui::Context, p: &Palette, is_err: bool, msg: &str) -> bool {
    let mut dismiss = false;
    let accent = if is_err { p.danger } else { p.success };
    let icon = if is_err { Icon::Alert } else { Icon::Check };

    egui::Area::new(egui::Id::unique("scruple_toast"))
        .order(egui::Order::Tooltip)
        .anchor(Align2::RIGHT_BOTTOM, Vec2::new(-18.0, -18.0))
        .show(ctx, |ui| {
            egui::Frame::new()
                .fill(p.bg_elevated)
                .stroke(Stroke::new(1.0, p.tint_border(accent)))
                .corner_radius(CornerRadius::same(11))
                .shadow(Shadow {
                    offset: [0, 8],
                    blur: 24,
                    spread: 0,
                    color: p.shadow_color,
                })
                .inner_margin(Margin::symmetric(13, 10))
                .show(ui, |ui| {
                    ui.set_max_width(520.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 9.0;
                        let (badge_r, _) =
                            ui.allocate_exact_size(Vec2::splat(22.0), Sense::hover());
                        ui.painter()
                            .circle_filled(badge_r.center(), 10.5, p.tint(accent));
                        paint_icon(
                            ui.painter(),
                            Rect::from_center_size(badge_r.center(), Vec2::splat(12.0)),
                            icon,
                            accent,
                        );
                        ui.label(scruple_text_job(
                            msg,
                            FontId::new(12.5, font_semibold()),
                            p.text_primary,
                            p,
                            420.0,
                        ));
                        if icon_button(ui, p, Icon::Close, 22.0, "Dismiss").clicked() {
                            dismiss = true;
                        }
                    });
                });
        });
    dismiss
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::ThemeMode;

    fn run_in_rect(
        width: f32,
        height: f32,
        mut add: impl FnMut(&mut Ui),
    ) -> (Rect, Vec<egui::epaint::ClippedShape>) {
        let ctx = egui::Context::default();
        let mut inner_rect = Rect::NOTHING;
        let raw = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, height))),
            ..Default::default()
        };
        let mut out = ctx.run_ui(raw, |ui| {
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE)
                .show(ui, |ui| {
                    inner_rect = ui.scope(|ui| add(ui)).response.rect;
                });
        });
        out.textures_delta.clear();
        (inner_rect, out.shapes)
    }

    fn painted_rects(shapes: &[egui::epaint::ClippedShape], screen_size: Vec2) -> Vec<Rect> {
        let mut rects = Vec::new();
        for cs in shapes {
            if let egui::Shape::Rect(r) = &cs.shape {
                if r.rect.size() != screen_size {
                    rects.push(r.rect);
                }
            }
        }
        rects
    }

    #[test]
    fn metric_tile_grid_never_overflows_narrow_viewport_and_stacks_cleanly() {
        let p = Palette::for_mode(ThemeMode::Dark);
        let tiles = [
            MetricTile {
                title: "Spendable",
                value: "℈17.49994359 XSL",
                subtitle: Some("1,749,994,359 gr"),
                accent: p.success,
            },
            MetricTile {
                title: "Unconfirmed",
                value: "+℈0.74999659 XSL",
                subtitle: Some("change returning in mempool"),
                accent: p.warning,
            },
            MetricTile {
                title: "Immature",
                value: "℈2.00 XSL",
                subtitle: Some("200,000,000 gr"),
                accent: p.warning,
            },
            MetricTile {
                title: "Pending Out",
                value: "℈1.00 XSL",
                subtitle: Some("100,000,000 gr · in mempool"),
                accent: p.info,
            },
            MetricTile {
                title: "Coins (UTXOs)",
                value: "23",
                subtitle: Some("height #257"),
                accent: p.accent,
            },
        ];

        // Narrow viewport (~screenshot width): wraps cleanly into 2 balanced rows (3 + 2),
        // with identical Y and height within each row and zero horizontal overflow.
        let (narrow, narrow_shapes) = run_in_rect(590.0, 600.0, |ui| {
            metric_tile_grid(ui, &p, &tiles, 175.0);
        });
        assert!(
            narrow.width() <= 590.5,
            "narrow grid overflowed viewport: {:?}",
            narrow
        );
        let narrow_rects: Vec<Rect> = painted_rects(&narrow_shapes, Vec2::new(590.0, 600.0))
            .into_iter()
            .filter(|r| r.width() > 50.0 && r.height() > 40.0)
            .collect();
        assert_eq!(narrow_rects.len(), 5, "expected 5 painted tile rects");
        for r in &narrow_rects {
            assert!(r.max.x <= 590.5, "tile overflowed right edge: {:?}", r);
        }
        // Row 1 (tiles 0..3): identical top & height
        assert_eq!(narrow_rects[0].min.y, narrow_rects[1].min.y);
        assert_eq!(narrow_rects[1].min.y, narrow_rects[2].min.y);
        assert_eq!(narrow_rects[0].height(), narrow_rects[1].height());
        assert_eq!(narrow_rects[1].height(), narrow_rects[2].height());
        // Row 2 (tiles 3..5): below row 1, identical top & height, aligned with cols 0 & 1
        assert!(narrow_rects[3].min.y > narrow_rects[0].max.y);
        assert_eq!(narrow_rects[3].min.y, narrow_rects[4].min.y);
        assert_eq!(narrow_rects[3].height(), narrow_rects[4].height());
        assert_eq!(narrow_rects[3].min.x, narrow_rects[0].min.x);
        assert_eq!(narrow_rects[4].min.x, narrow_rects[1].min.x);

        // Wide viewport: fits all 5 tiles in a single compact equal-height row
        let (wide, wide_shapes) = run_in_rect(1000.0, 600.0, |ui| {
            metric_tile_grid(ui, &p, &tiles, 175.0);
        });
        assert!(
            wide.width() <= 1000.5,
            "wide grid overflowed viewport: {:?}",
            wide
        );
        let wide_rects: Vec<Rect> = painted_rects(&wide_shapes, Vec2::new(1000.0, 600.0))
            .into_iter()
            .filter(|r| r.width() > 50.0 && r.height() > 40.0)
            .collect();
        assert_eq!(wide_rects.len(), 5);
        for r in &wide_rects {
            assert_eq!(r.min.y, wide_rects[0].min.y);
            assert_eq!(r.height(), wide_rects[0].height());
            assert!(r.max.x <= 1000.5);
        }
    }

    #[test]
    fn pills_stay_compact_and_aligned_inside_tall_rtl_header() {
        let p = Palette::for_mode(ThemeMode::Dark);
        let (_, shapes) = run_in_rect(640.0, 200.0, |ui| {
            ui.horizontal(|ui| {
                // Tall left side (~48px) like the page title + subtitle
                ui.allocate_exact_size(Vec2::new(260.0, 48.0), Sense::hover());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    status_pill(ui, &p, "Mining · 5547 H/s", p.success, true);
                    pill_badge(ui, &p, "Mempool: 1", p.info);
                });
            });
        });

        let pills: Vec<Rect> = painted_rects(&shapes, Vec2::new(640.0, 200.0))
            .into_iter()
            .filter(|r| r.width() > 30.0 && r.height() > 10.0)
            .collect();
        assert_eq!(pills.len(), 2, "expected 2 painted pills: {:?}", pills);
        for pill in &pills {
            assert!(
                pill.height() >= 19.0 && pill.height() <= 26.0,
                "pill stretched vertically in tall header: {:?}",
                pill
            );
        }
        // Vertically centered on the same axis
        assert!(
            (pills[0].center().y - pills[1].center().y).abs() <= 1.0,
            "pills misaligned vertically: {:?}",
            pills
        );
    }

    #[test]
    fn scruple_text_job_distinguishes_currency_symbol_from_digits() {
        let p = Palette::for_mode(ThemeMode::Dark);
        let base_font = FontId::new(34.0, font_bold());
        let job_compact = scruple_text_job(
            "℈17.50 XSL",
            base_font.clone(),
            p.text_primary,
            &p,
            f32::INFINITY,
        );
        let job_spaced = scruple_text_job(
            "℈ 17.50 XSL",
            base_font.clone(),
            p.text_primary,
            &p,
            f32::INFINITY,
        );

        // Both spaced and compact forms normalize to the exact same styled sections:
        // [symbol "℈", breathing space " ", remainder "17.50 XSL"].
        assert_eq!(job_compact.sections.len(), 3);
        assert_eq!(job_spaced.sections.len(), 3);
        assert_eq!(job_compact.text, job_spaced.text);

        let sym_sec = &job_compact.sections[0];
        let num_sec = &job_compact.sections[2];
        assert!(
            sym_sec.format.font_id.size < num_sec.format.font_id.size * 0.8,
            "currency symbol should be smaller than digits"
        );
        assert_eq!(sym_sec.format.font_id.family, FontFamily::Proportional);
        assert_eq!(sym_sec.format.valign, Align::TOP);
        assert_eq!(sym_sec.format.color, p.accent);
        assert_ne!(sym_sec.format.color, num_sec.format.color);

        // Colored amounts also differentiate the symbol from the digits.
        let green_job = scruple_text_job(
            "+℈ 1.00 XSL",
            FontId::new(12.5, FontFamily::Monospace),
            p.success,
            &p,
            f32::INFINITY,
        );
        assert_eq!(green_job.sections.len(), 4);
        assert_ne!(green_job.sections[1].format.color, p.success);
        assert!(green_job.sections[1].format.font_id.size < 12.5);
    }

    #[test]
    fn explorer_link_renders_compact_non_zero_hit_target() {
        let p = Palette::for_mode(ThemeMode::Dark);
        let (rect, _) = run_in_rect(400.0, 80.0, |ui| {
            explorer_link(
                ui,
                &p,
                "xsl1:abcd…ef01",
                FontId::new(12.0, FontFamily::Monospace),
                p.text_primary,
                "View address on explorer.scruple.money",
            );
        });
        assert!(rect.width() > 40.0);
        assert!(rect.height() >= 12.0);
    }

    #[test]
    fn toolbar_row_wraps_right_group_below_instead_of_overlapping_when_narrow() {
        let p = Palette::for_mode(ThemeMode::Dark);
        for (viewport_w, expect_wrapped) in [(760.0_f32, false), (320.0_f32, true)] {
            let mut left_rect = Rect::NOTHING;
            let mut right_rect = Rect::NOTHING;
            let (outer, _) = run_in_rect(viewport_w, 160.0, |ui| {
                toolbar_row(
                    ui,
                    28.0,
                    210.0,
                    |ui| {
                        left_rect = ui
                            .label(
                                RichText::new("Pool Connection Control Panel")
                                    .font(FontId::new(14.0, FontFamily::Proportional))
                                    .color(p.text_primary),
                            )
                            .rect;
                    },
                    |ui| {
                        right_rect = small_pill_button(ui, &p, "Refresh", None, None).rect;
                        let r2 =
                            small_pill_button(ui, &p, "Open Pool ->", None, Some(p.accent)).rect;
                        right_rect = right_rect.union(r2);
                    },
                );
            });
            assert_eq!(
                left_rect.intersect(right_rect).area(),
                0.0,
                "left {left_rect:?} and right {right_rect:?} overlapped at width {viewport_w}"
            );
            assert!(
                right_rect.max.x <= outer.max.x + 1.0,
                "right group {right_rect:?} exceeded outer width {viewport_w}"
            );
            if expect_wrapped {
                assert!(
                    right_rect.min.y >= left_rect.max.y,
                    "expected right group to wrap below left at {viewport_w}"
                );
            }
        }
    }

    #[test]
    fn help_tooltip_renders_cleanly_on_hover_and_focus_in_dark_and_light() {
        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            let p = Palette::for_mode(mode);
            let ctx = egui::Context::default();
            crate::theme::apply_theme(&ctx, mode);

            let mut icon_rect = Rect::NOTHING;
            let mut icon_id = None;
            let mut tooltip_rendered = false;

            // Frame 1: locate the compact 16x16 icon at rest (no tooltip yet).
            let raw1 = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(640.0, 360.0))),
                ..Default::default()
            };
            let mut out1 = ctx.run_ui(raw1, |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    let resp = help_tooltip(ui, &p, 300.0, |ui| {
                        tooltip_rendered = true;
                        ui.label("Spending (eCash)");
                    });
                    icon_rect = resp.rect;
                    icon_id = Some(resp.id);
                });
            });
            out1.textures_delta.clear();
            assert_eq!(icon_rect.size(), Vec2::splat(16.0));
            assert!(!tooltip_rendered, "tooltip should remain closed at rest");

            // Frame 2: keyboard focus opens the tooltip cleanly.
            ctx.memory_mut(|m| m.request_focus(icon_id.unwrap()));
            let raw2 = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(640.0, 360.0))),
                ..Default::default()
            };
            let mut out2 = ctx.run_ui(raw2, |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    help_tooltip(ui, &p, 300.0, |ui| {
                        tooltip_rendered = true;
                        ui.add(
                            egui::Label::new(
                                RichText::new("Spending (eCash)")
                                    .font(FontId::new(13.0, font_bold()))
                                    .color(p.text_primary),
                            )
                            .wrap(),
                        );
                    });
                });
            });
            out2.textures_delta.clear();
            assert!(
                tooltip_rendered,
                "tooltip should render cleanly when focused ({mode:?})"
            );
        }
    }

    #[test]
    fn prominent_toggle_switches_selection_and_fits_narrow_widths() {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Pocket {
            Spending,
            Saving,
        }

        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            let p = Palette::for_mode(mode);
            for viewport_w in [320.0_f32, 640.0, 1280.0] {
                let mut current = Pocket::Spending;
                let (outer, _) = run_in_rect(viewport_w, 120.0, |ui| {
                    let changed = prominent_toggle(
                        ui,
                        &p,
                        &mut current,
                        &[
                            ToggleSegment {
                                value: Pocket::Spending,
                                title: "Spending",
                                subtitle: "Instant eCash",
                                icon: Icon::Bolt,
                                accent: p.accent,
                            },
                            ToggleSegment {
                                value: Pocket::Saving,
                                title: "Saving",
                                subtitle: "On-chain",
                                icon: Icon::Coins,
                                accent: p.info,
                            },
                        ],
                        520.0,
                    );
                    assert!(!changed);
                });
                assert!(outer.width() <= viewport_w + 1.0);
                assert!(outer.height() >= 60.0);
            }

            // Frame 0: warm up layout, then click the right segment to switch to Saving.
            let ctx = egui::Context::default();
            crate::theme::apply_theme(&ctx, mode);
            let mut current = Pocket::Spending;
            let click_pos = Pos2::new(450.0, 40.0);

            let run_toggle =
                |ctx: &egui::Context, current: &mut Pocket, events: Vec<egui::Event>| {
                    let raw = egui::RawInput {
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(640.0, 140.0))),
                        events,
                        ..Default::default()
                    };
                    let mut out = ctx.run_ui(raw, |ui| {
                        egui::CentralPanel::default().show(ui, |ui| {
                            prominent_toggle(
                                ui,
                                &p,
                                current,
                                &[
                                    ToggleSegment {
                                        value: Pocket::Spending,
                                        title: "Spending",
                                        subtitle: "Instant eCash",
                                        icon: Icon::Bolt,
                                        accent: p.accent,
                                    },
                                    ToggleSegment {
                                        value: Pocket::Saving,
                                        title: "Saving",
                                        subtitle: "On-chain",
                                        icon: Icon::Coins,
                                        accent: p.info,
                                    },
                                ],
                                520.0,
                            );
                        });
                    });
                    out.textures_delta.clear();
                };

            run_toggle(&ctx, &mut current, Vec::new());
            for pressed in [true, false] {
                run_toggle(
                    &ctx,
                    &mut current,
                    vec![
                        egui::Event::PointerMoved(click_pos),
                        egui::Event::PointerButton {
                            pos: click_pos,
                            button: egui::PointerButton::Primary,
                            pressed,
                            modifiers: egui::Modifiers::NONE,
                        },
                    ],
                );
            }
            assert_eq!(
                current,
                Pocket::Saving,
                "clicking right segment should select Saving ({mode:?})"
            );
        }
    }
}

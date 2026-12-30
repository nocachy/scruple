//! Modern, responsive desktop views for `scruple-gui`.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Color32, CornerRadius, CursorIcon, FontFamily, FontId, Layout, Margin, Pos2,
    RichText, Sense, Stroke, Ui, Vec2,
};

use scruple::crypto::{format_address_bech32m, parse_address_for_network, Hash32};
use scruple::ecash::EcashActivityRecord;
use scruple::p2p::PeerDirection;
use scruple::params::{
    NetworkParams, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1, BLOCK_REWARD,
    DUST_FLOOR, MAX_BLOCK_SIZE, MAX_MEMPOOL_BYTES, MIN_RELAY_FEE_PER_BYTE, SYMBOL, TICKER,
};
use scruple::rpc::SpendableUtxo;

use crate::ecash::{ActivityPocketFilter, EcashModal, MoneyPocket};
use crate::ecash_view::ecash_activity_meta;
use crate::explorer;
use crate::icons::{paint_icon, paint_scruple_emblem, Icon};
use crate::inspector::CoinInspectorAction;
use crate::ledger_ui::{
    master_detail_split, render_cell_vstack, render_ledger_viewport, render_locked_header,
    render_locked_row, resolve_tracks, tabular_xsl_label, ColSpec, LEDGER_COL_GAP, LEDGER_PAD_X,
};
use crate::pool_view::PoolSubTab;
use crate::qr_uri::{
    format_chain_payment_uri, maybe_extract_chain_uri_input, parse_chain_payment_qr, ChainQrError,
};
use crate::snapshot::{merge_history_rows, ChainTxHistoryRow, HistoryKind, UiSnapshot};
use crate::theme::{font_bold, font_semibold, Palette};
use crate::ui_kit::{
    action_button, card, card_eyebrow, compact_card, explorer_link, explorer_link_wrap, hairline,
    help_tooltip, icon_button, inset_well, metric_tile_grid, nav_item, pill_badge,
    prominent_toggle, qr_card_clickable, scruple_label, search_input, segmented_control,
    small_pill_button, status_dot, status_pill, toolbar_row, tx_direction_icon, ButtonTone,
    MetricTile, ToggleSegment,
};
use crate::visualizer::VisualizerView;
use crate::webcam_qr::{is_webcam_supported, render_inline_webcam_scanner};
use crate::{
    fmt_grains, fmt_time, fmt_xsl_clean, fmt_xsl_sym, lookup_address_label, outpoint_key,
    parse_scruples, short, AddrFilter, AddrHashLookup, Dialog, NodeSubView, ScrupleApp, Tab,
};

pub(crate) fn fit_str_middle(s: &str, col_w: f32, char_px: f32, min_keep: usize) -> String {
    let max_chars = ((col_w / char_px).floor() as usize).max(min_keep.saturating_mul(2) + 1);
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let keep = ((max_chars.saturating_sub(1)) / 2).max(min_keep);
        short(s, keep)
    }
}

/// Middle-abbreviate `s` to `max_width` using measured per-character widths.
/// Returns the text and its drawn width. Full text is kept when it fits.
/// Falls back to a prefix + ellipsis, then to a bare ellipsis, in extremely
/// narrow columns; it never drops the string entirely.
pub(crate) fn fit_str_middle_measured(
    s: &str,
    widths: &[f32],
    ellipsis_w: f32,
    max_width: f32,
    min_keep: usize,
) -> (String, f32) {
    let chars: Vec<char> = s.chars().collect();
    let n = chars.len();
    let total: f32 = widths.iter().sum();
    if n == 0 || total <= max_width {
        return (s.to_string(), total);
    }
    let mut prefix = vec![0.0f32; n + 1];
    let mut suffix = vec![0.0f32; n + 1];
    for i in 0..n {
        prefix[i + 1] = prefix[i] + widths[i];
        suffix[i + 1] = suffix[i] + widths[n - 1 - i];
    }
    let max_keep = n / 2;
    let min_keep = min_keep.min(max_keep);
    let width_for = |keep: usize| prefix[keep] + suffix[keep] + ellipsis_w;
    if max_keep > 0 && width_for(min_keep) <= max_width {
        let mut best = min_keep;
        if max_keep > min_keep {
            let (mut low, mut high) = (min_keep + 1, max_keep);
            while low <= high {
                let mid = low + (high - low) / 2;
                if width_for(mid) <= max_width {
                    best = mid;
                    low = mid + 1;
                } else {
                    high = mid.saturating_sub(1);
                }
            }
        }
        let head: String = chars[..best].iter().collect();
        let tail: String = chars[n - best..].iter().collect();
        return (format!("{head}…{tail}"), width_for(best));
    }
    // Very narrow: keep as much leading text as fits before the ellipsis.
    let mut budget = max_width - ellipsis_w;
    let mut out = String::new();
    let mut used = ellipsis_w;
    for (ch, w) in chars.iter().zip(widths.iter()) {
        if *w > budget || budget <= 0.0 {
            break;
        }
        out.push(*ch);
        budget -= *w;
        used += *w;
    }
    if out.is_empty() {
        return ("…".to_string(), ellipsis_w);
    }
    out.push('…');
    (out, used)
}

impl ScrupleApp {
    pub(crate) fn render_idle_mining_controls(&mut self, ui: &mut Ui, p: &Palette) {
        ui.checkbox(
            &mut self.miner_idle_only,
            "Mine only with idle CPU (scale threads down as other apps get busy)",
        );
        if !self.miner_idle_only {
            return;
        }
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Zero threads at")
                    .font(FontId::new(12.5, font_semibold()))
                    .color(p.text_secondary),
            );
            ui.add(
                egui::Slider::new(&mut self.miner_idle_max_load, 1..=100)
                    .integer()
                    .suffix("% other CPU use"),
            );
        });
        if !scruple::idle::idle_detection_supported() {
            ui.label(
                RichText::new(
                    "Load detection is not available on this system; mining will not pause.",
                )
                .font(FontId::new(11.5, font_semibold()))
                .color(p.text_secondary),
            );
        }
    }
}

pub(crate) fn fmt_duration_compact(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else if secs < 86_400 {
        format!("{}h {:02}m", secs / 3600, (secs % 3600) / 60)
    } else {
        format!("{}d {}h", secs / 86_400, (secs % 86_400) / 3600)
    }
}

enum UnifiedActivityItem {
    Spending(EcashActivityRecord),
    Saving(ChainTxHistoryRow),
}

impl UnifiedActivityItem {
    fn timestamp(&self) -> u64 {
        match self {
            Self::Spending(r) => r.timestamp_unix,
            Self::Saving(r) => r.timestamp,
        }
    }
}

fn history_kind_style(kind: HistoryKind, p: &Palette) -> (Icon, Color32) {
    match kind {
        HistoryKind::Mined => (Icon::Cpu, p.warning),
        HistoryKind::Received => (Icon::ArrowDownLeft, p.success),
        HistoryKind::Sent => (Icon::ArrowUpRight, p.danger),
        HistoryKind::SelfTransfer => (Icon::Repeat, p.info),
    }
}

pub(crate) fn render_pocket_help_tooltip(
    ui: &mut Ui,
    p: &Palette,
    title: &str,
    intro: &str,
    benefits: &str,
    tradeoffs: &str,
) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 6.0;
        ui.add(
            egui::Label::new(
                RichText::new(title)
                    .font(FontId::new(13.0, font_bold()))
                    .color(p.text_primary),
            )
            .wrap(),
        );
        ui.add(
            egui::Label::new(
                RichText::new(intro)
                    .font(FontId::new(12.0, FontFamily::Proportional))
                    .color(p.text_secondary),
            )
            .wrap(),
        );
        ui.add_space(2.0);
        hairline(ui, p);
        ui.add_space(2.0);

        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(
                RichText::new("Benefits")
                    .font(FontId::new(11.5, font_bold()))
                    .color(p.success),
            );
            ui.add(
                egui::Label::new(
                    RichText::new(benefits)
                        .font(FontId::new(12.0, FontFamily::Proportional))
                        .color(p.text_secondary),
                )
                .wrap(),
            );
        });

        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(
                RichText::new("Trade-offs")
                    .font(FontId::new(11.5, font_bold()))
                    .color(p.warning),
            );
            ui.add(
                egui::Label::new(
                    RichText::new(tradeoffs)
                        .font(FontId::new(12.0, FontFamily::Proportional))
                        .color(p.text_secondary),
                )
                .wrap(),
            );
        });
    });
}

impl ScrupleApp {
    // ------------------------------------------------------------ sidebar navigation shell

    pub(crate) fn render_sidebar(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let is_mining = self.miner.running.load(Ordering::Relaxed);
        let is_single = self.miner.single_running.load(Ordering::Relaxed);
        let init_dataset = self.miner.initializing_dataset.load(Ordering::Relaxed);

        let open_meta = {
            let guard = self.active_wallet.lock().unwrap();
            guard.as_ref().map(|aw| {
                let recv = aw.wallet.keys.iter().filter(|k| !k.is_change()).count();
                let chg = aw.wallet.keys.len() - recv;
                (aw.name.clone(), aw.path.clone(), aw.encrypted, recv, chg)
            })
        };

        let sidebar_frame = egui::Frame::new()
            .fill(p.bg_sidebar)
            .stroke(Stroke::new(1.0, p.border_subtle))
            .inner_margin(Margin::symmetric(14, 16));

        egui::Panel::left("scruple_sidebar")
            .resizable(false)
            .exact_size(252.0)
            .frame(sidebar_frame)
            .show(ui, |ui| {
                // 1. CENTERED BRAND HEADER (painter-exact so lockup is mathematically centered)
                let brand_h = 42.0_f32;
                let (brand_rect, _) = ui.allocate_exact_size(
                    Vec2::new(ui.available_width(), brand_h),
                    Sense::hover(),
                );
                let net_name = format!("{:?}", self.network).to_uppercase();
                let net_col = match self.network {
                    scruple::params::Network::Mainnet => p.accent,
                    scruple::params::Network::Testnet => p.info,
                    scruple::params::Network::Devnet => p.warning,
                };
                let title_font = FontId::new(16.5, font_bold());
                let sub_font = FontId::new(11.0, FontFamily::Proportional);
                let badge_font = FontId::new(10.5, font_semibold());
                let sub_text = format!("{TICKER} · Post-Quantum Node");

                let painter = ui.painter();
                let title_galley = painter.layout_no_wrap("Scruple".to_owned(), title_font, p.text_primary);
                let badge_galley = painter.layout_no_wrap(net_name, badge_font, net_col);
                let sub_galley = painter.layout_no_wrap(sub_text, sub_font, p.text_muted);

                let badge_w = badge_galley.size().x + 16.0;
                let badge_h = (badge_galley.size().y + 6.0).max(19.0);
                let row1_h = title_galley.size().y.max(badge_h);
                let row2_h = sub_galley.size().y;
                let text_block_h = row1_h + 2.0 + row2_h;
                let text_block_w = (title_galley.size().x + 7.0 + badge_w).max(sub_galley.size().x);

                let emblem_d = 34.0_f32;
                let lockup_w = (emblem_d + 10.0 + text_block_w).min(brand_rect.width());
                let lockup_left =
                    brand_rect.min.x + ((brand_rect.width() - lockup_w) * 0.5).max(0.0);
                let text_left = lockup_left + emblem_d + 10.0;
                let block_top = brand_rect.center().y - text_block_h * 0.5;

                let emblem_center = Pos2::new(lockup_left + emblem_d * 0.5, brand_rect.center().y);
                paint_scruple_emblem(painter, emblem_center, emblem_d * 0.5);

                let title_pos = Pos2::new(
                    text_left,
                    block_top + (row1_h - title_galley.size().y) * 0.5,
                );
                let badge_rect = egui::Rect::from_min_size(
                    Pos2::new(
                        text_left + title_galley.size().x + 7.0,
                        block_top + (row1_h - badge_h) * 0.5,
                    ),
                    Vec2::new(badge_w, badge_h),
                );
                let badge_pos = Pos2::new(
                    badge_rect.center().x - badge_galley.size().x * 0.5,
                    badge_rect.center().y - badge_galley.size().y * 0.5,
                );
                let sub_pos = Pos2::new(text_left, block_top + row1_h + 2.0);

                painter.galley(title_pos, title_galley, p.text_primary);
                painter.rect(
                    badge_rect,
                    CornerRadius::same((badge_h * 0.5) as u8),
                    p.tint(net_col),
                    Stroke::new(1.0, p.tint_border(net_col)),
                    egui::StrokeKind::Inside,
                );
                painter.galley(badge_pos, badge_galley, net_col);
                painter.galley(sub_pos, sub_galley, p.text_muted);

                ui.add_space(12.0);
                hairline(ui, p);
                ui.add_space(10.0);

                // 2. FLAT ACTIVE WALLET SELECTOR (maintenance tools tucked into toggleable tray)
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;
                    ui.horizontal(|ui| {
                        card_eyebrow(ui, p, "Active Wallet");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 3.0;
                            if open_meta.is_some()
                                && small_pill_button(
                                    ui,
                                    p,
                                    if self.wallet_tools_open {
                                        "Done"
                                    } else {
                                        "Manage"
                                    },
                                    None,
                                    self.wallet_tools_open.then_some(p.accent),
                                )
                                .on_hover_text("Toggle wallet maintenance actions (Rescan, Seed, Encrypt, Close, Delete)")
                                .clicked()
                            {
                                self.wallet_tools_open = !self.wallet_tools_open;
                            }
                            if icon_button(
                                ui,
                                p,
                                Icon::Refresh,
                                22.0,
                                "Refresh wallet list",
                            )
                            .clicked()
                            {
                                self.refresh_wallet_list();
                            }
                            if icon_button(
                                ui,
                                p,
                                Icon::Import,
                                22.0,
                                "Import 24-word recovery phrase",
                            )
                            .clicked()
                            {
                                let direct = self
                                    .explicit_wallet_path
                                    .as_ref()
                                    .filter(|path| !path.exists())
                                    .cloned();
                                self.open_import_dialog(direct);
                            }
                            if icon_button(
                                ui,
                                p,
                                Icon::Plus,
                                22.0,
                                "Create new wallet (with BYOE)",
                            )
                            .clicked()
                            {
                                let direct = self
                                    .explicit_wallet_path
                                    .as_ref()
                                    .filter(|path| !path.exists())
                                    .cloned();
                                self.open_create_dialog(direct);
                            }
                        });
                    });

                    if self.wallets.is_empty() {
                        ui.label(
                            RichText::new("No wallets yet — click + or Import above.")
                                .font(FontId::new(11.5, FontFamily::Proportional))
                                .color(p.text_muted),
                        );
                    } else {
                        let current_label = match &open_meta {
                            Some((name, _, enc, _, _)) => {
                                if *enc {
                                    format!("{} (encrypted)", short(name, 12))
                                } else {
                                    format!("{} (unencrypted)", short(name, 10))
                                }
                            }
                            None => "Select wallet to unlock…".to_string(),
                        };

                        let mut to_open: Option<usize> = None;
                        egui::ComboBox::from_id_salt("sidebar_wallet_switcher")
                            .selected_text(
                                RichText::new(current_label)
                                    .font(FontId::new(12.5, font_semibold()))
                                    .color(if open_meta.is_some() {
                                        p.text_primary
                                    } else {
                                        p.text_muted
                                    }),
                            )
                            .width(ui.available_width())
                            .show_ui(ui, |ui| {
                                for (i, w) in self.wallets.iter().enumerate() {
                                    let is_open = open_meta.as_ref().is_some_and(|m| m.1 == w.path);
                                    let entry_lbl = if w.encrypted {
                                        if is_open {
                                            format!("{} [unlocked]", short(&w.name, 14))
                                        } else {
                                            format!("{} [locked]", short(&w.name, 14))
                                        }
                                    } else {
                                        format!("{} [unencrypted]", short(&w.name, 12))
                                    };
                                    if ui.selectable_label(is_open, entry_lbl).clicked() && !is_open {
                                        to_open = Some(i);
                                    }
                                }
                            });

                        if let Some(i) = to_open {
                            let w = self.wallets[i].clone();
                            if w.encrypted {
                                self.dialog = Some(Dialog::Unlock {
                                    name: w.name.clone(),
                                    path: w.path.clone(),
                                    passphrase: String::new(),
                                    error: None,
                                });
                            } else {
                                self.open_wallet_file(&w, None);
                            }
                        }
                    }

                    if self.wallet_tools_open {
                        if let Some((name, path, encrypted, recv_cnt, chg_cnt)) = open_meta {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("{recv_cnt} recv · {chg_cnt} chg"))
                                        .font(FontId::new(11.0, FontFamily::Monospace))
                                        .color(p.text_muted),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if icon_button(
                                        ui,
                                        p,
                                        Icon::Trash,
                                        20.0,
                                        "Delete open wallet file",
                                    )
                                    .clicked()
                                    {
                                        self.dialog = Some(Dialog::DeleteWallet {
                                            name: name.clone(),
                                            path: path.clone(),
                                        });
                                    }
                                });
                            });
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = Vec2::new(4.0, 4.0);
                                let rescan_st = self.rescan.status();
                                let rescan_lbl = if rescan_st.in_progress {
                                    "Rescanning…"
                                } else {
                                    "Rescan"
                                };
                                if small_pill_button(
                                    ui,
                                    p,
                                    rescan_lbl,
                                    Some(Icon::Refresh),
                                    rescan_st.in_progress.then_some(p.warning),
                                )
                                .on_hover_text(
                                    "Rescan blockchain for HD receive & change addresses (also runs automatically in the background)",
                                )
                                .clicked()
                                {
                                    self.rescan_active_wallet();
                                }
                                if small_pill_button(ui, p, "Seed", Some(Icon::Key), None)
                                    .on_hover_text("View recovery phrase / seed backup")
                                    .clicked()
                                {
                                    self.open_backup_seed_dialog();
                                }
                                if encrypted {
                                    if small_pill_button(ui, p, "Lock", Some(Icon::Lock), None)
                                        .clicked()
                                    {
                                        self.close_active_wallet(true);
                                    }
                                } else if small_pill_button(
                                    ui,
                                    p,
                                    "Encrypt",
                                    Some(Icon::Lock),
                                    Some(p.accent),
                                )
                                .clicked()
                                {
                                    self.dialog = Some(Dialog::Encrypt {
                                        passphrase: String::new(),
                                        confirm: String::new(),
                                        error: None,
                                    });
                                }
                                if small_pill_button(ui, p, "Close", None, None).clicked() {
                                    self.close_active_wallet(false);
                                }
                            });
                        }
                    }
                });

                ui.add_space(10.0);
                hairline(ui, p);
                ui.add_space(10.0);

                let pool_active = self.miner.pool_active.load(Ordering::Relaxed);
                let live_mining_col = if init_dataset { p.warning } else { p.success };
                let solo_dot = (is_single || (is_mining && !pool_active)).then_some(live_mining_col);
                let pool_dot = (is_mining && pool_active).then_some(live_mining_col);
                let utxo_badge = snap
                    .wallet_balance
                    .map(|b| b.utxo_count)
                    .filter(|&n| n > 0)
                    .map(|n| n.to_string());
                let transfer_pending = self.visible_inflight_transfer_count(Some(snap));
                let transfer_badge = (transfer_pending > 0).then(|| transfer_pending.to_string());
                let transfer_dot = (transfer_pending > 0).then_some(p.warning);
                let unclaimed_count = self.ecash.unclaimed_outgoing_count();
                let interrupted_sends_count = self.ecash.pending_send_count();
                let activity_alert_count = unclaimed_count + interrupted_sends_count;
                let activity_badge =
                    (activity_alert_count > 0).then(|| activity_alert_count.to_string());
                let mint_attention_dot = self
                    .ecash
                    .any_mint_needs_attention()
                    .then_some(p.warning);
                let peer_badge = snap.peer_infos.len().to_string();

                // 3. UNIFIED MONEY-FIRST NAVIGATION RAIL
                let avail_h = (ui.available_height() - 62.0).max(120.0);
                egui::ScrollArea::vertical()
                    .id_salt("sidebar_nav_scroll")
                    .max_height(avail_h)
                    .show(ui, |ui| {
                        // GROUP 1: WALLET
                        card_eyebrow(ui, p, "Wallet");
                        ui.add_space(5.0);
                        ui.spacing_mut().item_spacing.y = 3.0;

                        if nav_item(
                            ui,
                            p,
                            self.tab == Tab::Overview,
                            Icon::Overview,
                            "Portfolio",
                            None,
                            None,
                        )
                        .clicked()
                        {
                            self.tab = Tab::Overview;
                        }
                        if nav_item(
                            ui,
                            p,
                            self.tab == Tab::Send,
                            Icon::Send,
                            "Send",
                            None,
                            None,
                        )
                        .clicked()
                        {
                            self.tab = Tab::Send;
                        }
                        if nav_item(
                            ui,
                            p,
                            self.tab == Tab::Receive,
                            Icon::Receive,
                            "Receive",
                            None,
                            None,
                        )
                        .clicked()
                        {
                            self.tab = Tab::Receive;
                        }
                        if nav_item(
                            ui,
                            p,
                            self.tab == Tab::Transfer,
                            Icon::ArrowLeftRight,
                            "Move Money",
                            transfer_badge.as_deref(),
                            transfer_dot,
                        )
                        .clicked()
                        {
                            self.tab = Tab::Transfer;
                        }
                        if nav_item(
                            ui,
                            p,
                            self.tab == Tab::Activity,
                            Icon::Activity,
                            "Activity",
                            activity_badge.as_deref(),
                            None,
                        )
                        .clicked()
                        {
                            self.tab = Tab::Activity;
                        }

                        // GROUP 2: MANAGE
                        ui.add_space(10.0);
                        card_eyebrow(ui, p, "Manage");
                        ui.add_space(5.0);

                        if nav_item(
                            ui,
                            p,
                            self.tab == Tab::Mints,
                            Icon::Bank,
                            "Mints",
                            None,
                            mint_attention_dot,
                        )
                        .clicked()
                        {
                            self.tab = Tab::Mints;
                        }
                        if nav_item(
                            ui,
                            p,
                            matches!(self.tab, Tab::Coins | Tab::Addresses),
                            Icon::Coins,
                            "Coins & Addresses",
                            utxo_badge.as_deref(),
                            None,
                        )
                        .clicked()
                            && !matches!(self.tab, Tab::Coins | Tab::Addresses)
                        {
                            self.tab = Tab::Coins;
                        }
                        if nav_item(
                            ui,
                            p,
                            self.tab == Tab::Multisig,
                            Icon::Multisig,
                            "Shared Vaults",
                            None,
                            None,
                        )
                        .clicked()
                        {
                            self.tab = Tab::Multisig;
                        }

                        ui.add_space(10.0);
                        card_eyebrow(ui, p, "Mining");
                        ui.add_space(5.0);

                        if nav_item(
                            ui,
                            p,
                            self.tab == Tab::SoloMiner,
                            Icon::Cpu,
                            "Solo Miner",
                            None,
                            solo_dot,
                        )
                        .clicked()
                        {
                            self.tab = Tab::SoloMiner;
                        }

                        let pool_badge =
                            (!self.saved_pools.is_empty()).then(|| self.saved_pools.len().to_string());
                        if nav_item(
                            ui,
                            p,
                            self.tab == Tab::Pool,
                            Icon::Pool,
                            "Mining Pool",
                            pool_badge.as_deref(),
                            pool_dot,
                        )
                        .clicked()
                        {
                            self.tab = Tab::Pool;
                        }

                        ui.add_space(10.0);
                        card_eyebrow(ui, p, "Network");
                        ui.add_space(5.0);

                        if nav_item(
                            ui,
                            p,
                            self.tab == Tab::Node,
                            Icon::Node,
                            "Node & Peers",
                            Some(&peer_badge),
                            None,
                        )
                        .clicked()
                        {
                            self.tab = Tab::Node;
                        }
                        if nav_item(
                            ui,
                            p,
                            self.tab == Tab::Visualizer,
                            Icon::Activity,
                            "Chain Analytics",
                            None,
                            None,
                        )
                        .clicked()
                        {
                            self.tab = Tab::Visualizer;
                        }
                    });

                // 4. SIDEBAR FOOTER: FULL-WIDTH NODE STATUS + THEME PILL BAR
                ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                    ui.spacing_mut().item_spacing.y = 8.0;

                    let footer_h = 32.0_f32;
                    let avail_w = ui.available_width();
                    let gap = 8.0_f32;
                    let toggle_w = 72.0_f32;
                    let status_w = (avail_w - toggle_w - gap).max(90.0);

                    let (dot_col, sync_label) = if snap.header_height > snap.height {
                        (
                            p.warning,
                            format!("Sync {}/{}", snap.height, snap.header_height),
                        )
                    } else if snap.chain_busy {
                        (p.warning, format!("#{} Validating", snap.height))
                    } else {
                        (
                            p.success,
                            format!("#{} · {} peers", snap.height, snap.peer_infos.len()),
                        )
                    };

                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;

                        let (status_rect, status_resp) =
                            ui.allocate_exact_size(Vec2::new(status_w, footer_h), Sense::click());
                        let status_hovered = status_resp.hovered();
                        if status_hovered {
                            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                        }
                        let status_fill = if status_hovered {
                            p.bg_elevated
                        } else {
                            p.bg_inset
                        };
                        let status_border = if status_hovered {
                            p.border_default
                        } else {
                            p.border_subtle
                        };
                        ui.painter().rect(
                            status_rect,
                            CornerRadius::same(8),
                            status_fill,
                            Stroke::new(1.0, status_border),
                            egui::StrokeKind::Inside,
                        );
                        let status_painter = ui.painter().with_clip_rect(
                            status_rect.shrink2(Vec2::new(6.0, 2.0)).intersect(ui.clip_rect()),
                        );
                        status_painter.circle_filled(
                            Pos2::new(status_rect.min.x + 14.0, status_rect.center().y),
                            3.5,
                            dot_col,
                        );
                        let status_galley = status_painter.layout_no_wrap(
                            sync_label,
                            FontId::new(11.5, FontFamily::Monospace),
                            if status_hovered {
                                p.text_primary
                            } else {
                                p.text_secondary
                            },
                        );
                        let status_text_pos = Pos2::new(
                            status_rect.min.x + 24.0,
                            status_rect.center().y - status_galley.size().y * 0.5,
                        );
                        status_painter.galley(status_text_pos, status_galley, p.text_secondary);
                        if status_resp
                            .on_hover_text(format!(
                                "Embedded Full Node (click to open Nodes & Peers)\nP2P: {}\nRPC: {} (.cookie)\nTip: {}\nSQIsign-L1 + RandomX",
                                snap.effective_listen_addr,
                                self.rpc_addr,
                                short(&snap.tip_hash, 10)
                            ))
                            .clicked()
                        {
                            self.tab = Tab::Node;
                        }

                        let (ic, mode_label, tip) = if self.theme.is_dark() {
                            (Icon::Sun, "Light", "Switch to Light theme")
                        } else {
                            (Icon::Moon, "Dark", "Switch to Dark theme")
                        };
                        let (theme_rect, theme_resp) =
                            ui.allocate_exact_size(Vec2::new(toggle_w, footer_h), Sense::click());
                        let theme_hovered = theme_resp.hovered();
                        if theme_hovered {
                            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
                        }
                        ui.painter().rect(
                            theme_rect,
                            CornerRadius::same(8),
                            if theme_hovered { p.bg_elevated } else { p.bg_inset },
                            Stroke::new(
                                1.0,
                                if theme_hovered {
                                    p.border_default
                                } else {
                                    p.border_subtle
                                },
                            ),
                            egui::StrokeKind::Inside,
                        );
                        let theme_galley = ui.painter().layout_no_wrap(
                            mode_label.to_owned(),
                            FontId::new(11.5, font_semibold()),
                            if theme_hovered {
                                p.text_primary
                            } else {
                                p.text_secondary
                            },
                        );
                        let icon_w = 13.0_f32;
                        let content_w = icon_w + 5.0 + theme_galley.size().x;
                        let content_left =
                            theme_rect.center().x - content_w * 0.5;
                        paint_icon(
                            ui.painter(),
                            egui::Rect::from_center_size(
                                Pos2::new(content_left + icon_w * 0.5, theme_rect.center().y),
                                Vec2::splat(icon_w),
                            ),
                            ic,
                            if theme_hovered {
                                p.text_primary
                            } else {
                                p.text_secondary
                            },
                        );
                        ui.painter().galley(
                            Pos2::new(
                                content_left + icon_w + 5.0,
                                theme_rect.center().y - theme_galley.size().y * 0.5,
                            ),
                            theme_galley,
                            p.text_secondary,
                        );
                        if theme_resp.on_hover_text(tip).clicked() {
                            self.theme = self.theme.toggle();
                        }
                    });

                    hairline(ui, p);
                });
            });
    }

    // ------------------------------------------------------------ top page header

    pub(crate) fn render_page_header(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let is_mining = self.miner.running.load(Ordering::Relaxed);
        let is_single = self.miner.single_running.load(Ordering::Relaxed);
        let hps = self.miner.hashrate.load(Ordering::Relaxed);
        let init_dataset = self.miner.initializing_dataset.load(Ordering::Relaxed);

        let (title, subtitle) = match self.tab {
            Tab::Overview => ("Portfolio", "Your Spending and Saving accounts"),
            Tab::Send => match self.ecash.send_pocket {
                MoneyPocket::Spending => ("Send", "Send instant everyday cash"),
                MoneyPocket::Saving => ("Send", "Send directly on the blockchain"),
            },
            Tab::Receive => match self.ecash.receive_pocket {
                MoneyPocket::Spending => ("Receive", "Accept an instant payment code or QR"),
                MoneyPocket::Saving => ("Receive", "Share your blockchain address to receive XSL"),
            },
            Tab::Transfer => (
                "Move Money",
                "Transfer between your Saving and Spending accounts",
            ),
            Tab::Activity => ("Activity", "Spending and Saving history"),
            Tab::Mints => ("Mints", "Manage federated eCash mints, limits, and recovery"),
            Tab::Coins => (
                "Coins & Addresses",
                "Manage individual UTXOs, coin labels, freezes, and coin-control spends",
            ),
            Tab::Addresses => (
                "Coins & Addresses",
                "Hierarchical deterministic receive & change address book",
            ),
            Tab::Multisig => (
                "Shared Vaults",
                "Protect your Scruple across your PC, Phone, and Paper Backup",
            ),
            Tab::SoloMiner => (
                "Solo Miner",
                "RandomX CPU mining, rotating coinbase payouts, and Poisson odds radar",
            ),
            Tab::Pool => (
                "Mining Pool",
                "Decentralized pool directory, profiles, payout progress, connected workers, and round telemetry",
            ),
            Tab::Node => match self.node_sub_view {
                NodeSubView::Peers => (
                    "Node & Peers",
                    "Active P2P sessions, manual peer connections, and ban controls",
                ),
                NodeSubView::PeerBook => (
                    "Node & Peers",
                    "Known peer directory, address filtering, and quick dial controls",
                ),
                NodeSubView::BlocksMempool => (
                    "Node & Peers",
                    "Recent confirmed blocks, live mempool queue, and fee rate presets",
                ),
                NodeSubView::Consensus => (
                    "Node & Peers",
                    "Storage configuration, local RPC endpoint, and genesis consensus parameters",
                ),
            },
            Tab::Visualizer => (
                "Chain Analytics",
                "60-block LWMA difficulty, implied network hashrate, supply distribution, and rich list",
            ),
        };

        toolbar_row(
            ui,
            40.0,
            220.0,
            |ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.label(
                        RichText::new(title)
                            .font(FontId::new(22.0, font_bold()))
                            .color(p.text_primary),
                    );
                    ui.label(
                        RichText::new(subtitle)
                            .font(FontId::new(12.5, FontFamily::Proportional))
                            .color(p.text_secondary),
                    );
                });
            },
            |ui| {
                let rescan_st = self.rescan.status();
                if rescan_st.in_progress {
                    let lbl = if rescan_st.derived_so_far > 0 {
                        format!("Rescanning (+{})…", rescan_st.derived_so_far)
                    } else {
                        "Rescanning…".into()
                    };
                    status_pill(ui, p, &lbl, p.info, true);
                }

                if init_dataset {
                    status_pill(ui, p, "Init 2 GB Dataset…", p.warning, true);
                } else if is_mining {
                    status_pill(ui, p, &format!("Mining · {hps} H/s"), p.success, true);
                } else if is_single {
                    status_pill(ui, p, "Mining 1 Block…", p.success, true);
                } else if snap.header_height > snap.height {
                    status_pill(
                        ui,
                        p,
                        &format!("Syncing {}/{}", snap.height, snap.header_height),
                        p.warning,
                        true,
                    );
                } else if snap.chain_busy {
                    status_pill(ui, p, "Validating…", p.warning, true);
                } else {
                    status_pill(ui, p, "Node Ready", p.accent, false);
                }

                if snap.mempool_len > 0 {
                    pill_badge(ui, p, &format!("Mempool: {}", snap.mempool_len), p.info);
                }
            },
        );

        // Single-level sub-navigation inside top header
        // (Send & Receive render a larger, centered Spending/Saving toggle directly above their main interface.)
        if self.tab == Tab::Activity {
            ui.add_space(10.0);
            segmented_control(
                ui,
                p,
                &mut self.ecash.activity_filter,
                &[
                    (ActivityPocketFilter::All, "All"),
                    (ActivityPocketFilter::Spending, "Spending"),
                    (ActivityPocketFilter::Saving, "Saving"),
                ],
            );
        } else if matches!(self.tab, Tab::Coins | Tab::Addresses) {
            ui.add_space(10.0);
            let mut sub = self.tab;
            if segmented_control(
                ui,
                p,
                &mut sub,
                &[
                    (Tab::Coins, "Coins (UTXOs)"),
                    (Tab::Addresses, "Address Book"),
                ],
            ) {
                self.tab = sub;
            }
        } else if self.tab == Tab::Pool {
            ui.add_space(10.0);
            segmented_control(
                ui,
                p,
                &mut self.pool_sub_tab,
                &[
                    (PoolSubTab::OverviewAndWorkers, "Overview & Workers"),
                    (PoolSubTab::Directory, "Recommended"),
                    (PoolSubTab::Blocks, "Blocks"),
                    (PoolSubTab::Payouts, "Payouts"),
                    (PoolSubTab::FleetAndScores, "Fleet & Scores"),
                ],
            );
        } else if self.tab == Tab::Node {
            ui.add_space(10.0);
            segmented_control(
                ui,
                p,
                &mut self.node_sub_view,
                &[
                    (NodeSubView::Peers, "Active Peers"),
                    (NodeSubView::PeerBook, "Peer Book"),
                    (NodeSubView::BlocksMempool, "Blocks & Mempool"),
                    (NodeSubView::Consensus, "Storage & Consensus"),
                ],
            );
        } else if self.tab == Tab::Visualizer {
            ui.add_space(10.0);
            segmented_control(
                ui,
                p,
                &mut self.visualizer_view,
                &[
                    (VisualizerView::NetworkPow, "PoW & Difficulty"),
                    (VisualizerView::Supply, "Supply & Rich List"),
                ],
            );
        }

        ui.add_space(12.0);
        hairline(ui, p);
        ui.add_space(16.0);
    }

    // ------------------------------------------------------------ tab: overview & miner

    pub(crate) fn tab_overview(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let is_mining = self.miner.running.load(Ordering::Relaxed);
        let is_single = self.miner.single_running.load(Ordering::Relaxed);
        let hps = self.miner.hashrate.load(Ordering::Relaxed);
        let found = self.miner.blocks_found.load(Ordering::Relaxed);
        let init_dataset = self.miner.initializing_dataset.load(Ordering::Relaxed);
        let wallet_open = self.is_wallet_open();
        let wallet_meta = {
            let guard = self.active_wallet.lock().unwrap();
            guard.as_ref().map(|aw| (aw.name.clone(), aw.encrypted))
        };

        egui::ScrollArea::vertical()
            .id_salt("overview_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 14.0;

                // 1. HERO PORTFOLIO / WELCOME CARD
                if !wallet_open {
                    card(ui, p, |ui| {
                        ui.vertical_centered(|ui| {
                            ui.add_space(12.0);
                            let (er, _) = ui.allocate_exact_size(Vec2::splat(56.0), Sense::hover());
                            paint_scruple_emblem(ui.painter(), er.center(), 27.0);
                            ui.add_space(12.0);
                            ui.label(
                                RichText::new(format!("Welcome to Scruple ({SYMBOL} {TICKER})"))
                                    .font(FontId::new(22.0, font_bold()))
                                    .color(p.text_primary),
                            );
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(
                                    "Embedded validating full node, rotating-address RandomX solo miner,\n\
                                     and Sparrow-grade post-quantum SQIsign-L1 HD wallet.",
                                )
                                .font(FontId::new(13.5, FontFamily::Proportional))
                                .color(p.text_secondary),
                            );
                            ui.add_space(18.0);
                            ui.horizontal(|ui| {
                                let pair_w = 430.0_f32.min(ui.available_width());
                                let pad = ((ui.available_width() - pair_w) * 0.5).max(0.0);
                                ui.add_space(pad);
                                let direct = self
                                    .explicit_wallet_path
                                    .as_ref()
                                    .filter(|path| !path.exists())
                                    .cloned();
                                if action_button(
                                    ui,
                                    p,
                                    "Create New Wallet (BYOE)",
                                    Some(Icon::Plus),
                                    ButtonTone::Primary,
                                    true,
                                    false,
                                )
                                .clicked()
                                {
                                    self.open_create_dialog(direct.clone());
                                }
                                if action_button(
                                    ui,
                                    p,
                                    "Import 24-Word Phrase",
                                    Some(Icon::Import),
                                    ButtonTone::Secondary,
                                    true,
                                    false,
                                )
                                .clicked()
                                {
                                    self.open_import_dialog(direct);
                                }
                            });
                            ui.add_space(12.0);
                        });
                    });
                } else if let Some(bal) = snap.wallet_balance {
                    let saving_total = bal
                        .spendable
                        .saturating_add(snap.frozen_balance)
                        .saturating_add(bal.immature)
                        .saturating_add(snap.unconfirmed_in_grains);
                    let ecash_snap_ref = self.ecash.snapshot.as_ref();
                    let ecash_avail = ecash_snap_ref
                        .map(|s| s.total_available_grains)
                        .unwrap_or(0);
                    let ecash_pending = self.funded_pending_ecash_grains(Some(snap));
                    let ecash_unclaimed_count = self.ecash.unclaimed_outgoing_count();
                    let ecash_unclaimed_grains = self.ecash.unclaimed_outgoing_grains();
                    let ecash_pending_sends = self.ecash.pending_send_count();
                    let ecash_needs_attention = self.ecash.any_mint_needs_attention();
                    let combined_ready = bal.spendable.saturating_add(ecash_avail);
                    let combined_pending = saving_total
                        .saturating_sub(bal.spendable)
                        .saturating_add(ecash_pending);

                    // 1A. CALM TOTAL BALANCE HERO (generous whitespace, zero badge clutter)
                    card(ui, p, |ui| {
                        ui.add_space(6.0);
                        toolbar_row(
                            ui,
                            24.0,
                            130.0,
                            |ui| {
                                card_eyebrow(ui, p, "Total Balance");
                            },
                            |ui| {
                                if let Some((_, enc)) = &wallet_meta {
                                    if !*enc
                                        && small_pill_button(
                                            ui,
                                            p,
                                            "Encrypt wallet",
                                            Some(Icon::Lock),
                                            Some(p.warning),
                                        )
                                        .on_hover_text(
                                            "Add a passphrase to protect your wallet file on disk.",
                                        )
                                        .clicked()
                                    {
                                        self.dialog = Some(Dialog::Encrypt {
                                            passphrase: String::new(),
                                            confirm: String::new(),
                                            error: None,
                                        });
                                    }
                                }
                            },
                        );
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(fmt_xsl_clean(combined_ready))
                                .font(FontId::new(36.0, font_bold()))
                                .color(p.text_primary),
                        );
                        if combined_pending > 0 {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(format!(
                                    "+{} pending or maturing",
                                    fmt_xsl_clean(combined_pending)
                                ))
                                .font(FontId::new(12.5, FontFamily::Proportional))
                                .color(p.text_muted),
                            );
                        }
                        ui.add_space(6.0);
                    });

                    // 1B. TWO BALANCED ACCOUNT CARDS: SPENDING + SAVING
                    let render_spending_pocket = |app: &mut Self, ui: &mut Ui| {
                        card(ui, p, |ui| {
                            ui.spacing_mut().item_spacing.y = 8.0;
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                let (ic_r, _) =
                                    ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                                paint_icon(ui.painter(), ic_r, Icon::Bolt, p.accent);
                                ui.label(
                                    RichText::new("Spending")
                                        .font(FontId::new(16.0, font_bold()))
                                        .color(p.text_primary),
                                );
                                help_tooltip(ui, p, 300.0, |ui| {
                                    render_pocket_help_tooltip(
                                        ui,
                                        p,
                                        "Spending (eCash)",
                                        "Everyday digital cash held with a federated mint.",
                                        "Instant payments (no waiting for blocks), private (off the public blockchain), and near-zero fees.",
                                        "Held in custody by the mint's guardians — great for everyday cash, while larger balances belong in Saving. Recoverable with your 24-word backup phrase as long as the mint stays online.",
                                    );
                                });
                            });
                            ui.label(
                                RichText::new("Everyday cash · Instant")
                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                    .color(p.text_muted),
                            );

                            ui.add_space(2.0);
                            ui.label(
                                RichText::new(fmt_xsl_clean(ecash_avail))
                                    .font(FontId::new(26.0, font_bold()))
                                    .color(p.text_primary),
                            );

                            // Subtle status line ONLY if something is pending or needs attention
                            if ecash_needs_attention {
                                let resp = ui
                                    .add(
                                        egui::Label::new(
                                            RichText::new("Mint needs attention")
                                                .font(FontId::new(12.0, font_semibold()))
                                                .color(p.warning),
                                        )
                                        .sense(Sense::click()),
                                    )
                                    .on_hover_cursor(CursorIcon::PointingHand);
                                if resp.clicked() {
                                    app.tab = Tab::Mints;
                                }
                            } else if ecash_pending_sends > 0
                                || ecash_pending > 0
                                || ecash_unclaimed_count > 0
                            {
                                let mut parts = Vec::new();
                                if ecash_pending_sends > 0 {
                                    parts.push(format!(
                                        "{ecash_pending_sends} interrupted send{}",
                                        if ecash_pending_sends == 1 { "" } else { "s" }
                                    ));
                                }
                                if ecash_pending > 0 {
                                    parts.push(format!("{} pending", fmt_xsl_clean(ecash_pending)));
                                }
                                if ecash_unclaimed_count > 0 {
                                    parts.push(format!(
                                        "{ecash_unclaimed_count} in Outbox ({})",
                                        fmt_xsl_clean(ecash_unclaimed_grains)
                                    ));
                                }
                                let resp = ui
                                    .add(
                                        egui::Label::new(
                                            RichText::new(parts.join(" · "))
                                                .font(FontId::new(12.0, FontFamily::Proportional))
                                                .color(p.warning),
                                        )
                                        .sense(Sense::click()),
                                    )
                                    .on_hover_cursor(CursorIcon::PointingHand);
                                if resp.clicked() {
                                    app.ecash.activity_filter = ActivityPocketFilter::Spending;
                                    app.tab = Tab::Activity;
                                }
                            } else {
                                ui.add_space(16.0);
                            }

                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                                if action_button(
                                    ui,
                                    p,
                                    "Send",
                                    Some(Icon::Send),
                                    ButtonTone::Primary,
                                    true,
                                    false,
                                )
                                .clicked()
                                {
                                    app.ecash.send_pocket = MoneyPocket::Spending;
                                    app.tab = Tab::Send;
                                }
                                if action_button(
                                    ui,
                                    p,
                                    "Receive",
                                    Some(Icon::Receive),
                                    ButtonTone::Secondary,
                                    true,
                                    false,
                                )
                                .clicked()
                                {
                                    app.ecash.receive_pocket = MoneyPocket::Spending;
                                    app.tab = Tab::Receive;
                                }
                            });
                        });
                    };

                    let render_saving_pocket = |app: &mut Self, ui: &mut Ui| {
                        let rescan_st = app.rescan.status();
                        card(ui, p, |ui| {
                            ui.spacing_mut().item_spacing.y = 8.0;
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                let (ic_r, _) =
                                    ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                                paint_icon(ui.painter(), ic_r, Icon::Coins, p.info);
                                ui.label(
                                    RichText::new("Saving")
                                        .font(FontId::new(16.0, font_bold()))
                                        .color(p.text_primary),
                                );
                                help_tooltip(ui, p, 300.0, |ui| {
                                    render_pocket_help_tooltip(
                                        ui,
                                        p,
                                        "Saving (On-chain)",
                                        "Long-term savings stored directly on the Scruple blockchain.",
                                        "Full self-custody — only you control the keys, with no mint or third party to trust.",
                                        "Slower (waits for block confirmations), higher network fees, and recorded on the public blockchain. Best for larger amounts and long-term storage.",
                                    );
                                });
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let rescan_lbl = if rescan_st.in_progress {
                                        "Rescanning…"
                                    } else {
                                        "Rescan"
                                    };
                                    if small_pill_button(
                                        ui,
                                        p,
                                        rescan_lbl,
                                        Some(Icon::Refresh),
                                        rescan_st.in_progress.then_some(p.info),
                                    )
                                    .on_hover_text(
                                        "Rescan blockchain for HD addresses used on other devices (also runs automatically in the background on startup and as blocks sync)",
                                    )
                                    .clicked()
                                    {
                                        app.rescan_active_wallet();
                                    }
                                });
                            });
                            ui.label(
                                RichText::new("On-chain vault")
                                    .font(FontId::new(12.0, FontFamily::Proportional))
                                    .color(p.text_muted),
                            );

                            ui.add_space(2.0);
                            ui.label(
                                RichText::new(fmt_xsl_clean(bal.spendable))
                                    .font(FontId::new(26.0, font_bold()))
                                    .color(p.text_primary),
                            );

                            // Subtle pending / immature / scanning status line ONLY if active
                            let mut saving_notes = Vec::new();
                            let mut note_col = p.text_secondary;
                            if rescan_st.in_progress {
                                note_col = p.info;
                                if rescan_st.derived_so_far > 0 {
                                    saving_notes.push(format!(
                                        "Scanning wallet (+{} keys)…",
                                        rescan_st.derived_so_far
                                    ));
                                } else {
                                    saving_notes.push("Scanning wallet…".into());
                                }
                            } else if snap.header_height > snap.height {
                                note_col = p.warning;
                                saving_notes.push(format!(
                                    "Node syncing {}/{} — auto-rescans when caught up",
                                    snap.height, snap.header_height
                                ));
                            } else if snap.history_scanning {
                                saving_notes.push("Syncing history…".into());
                            }
                            if snap.unconfirmed_in_grains > 0 {
                                saving_notes.push(format!(
                                    "+{} confirming",
                                    fmt_xsl_clean(snap.unconfirmed_in_grains)
                                ));
                            }
                            if bal.pending_outgoing > 0 {
                                saving_notes.push(format!(
                                    "-{} sending",
                                    fmt_xsl_clean(bal.pending_outgoing)
                                ));
                            }
                            if bal.immature > 0 {
                                saving_notes.push(format!(
                                    "{} maturing",
                                    fmt_xsl_clean(bal.immature)
                                ));
                            }
                            if snap.frozen_balance > 0 {
                                saving_notes.push(format!(
                                    "{} frozen",
                                    fmt_xsl_clean(snap.frozen_balance)
                                ));
                            }
                            if !saving_notes.is_empty() {
                                ui.label(
                                    RichText::new(saving_notes.join(" · "))
                                        .font(FontId::new(12.0, FontFamily::Proportional))
                                        .color(note_col),
                                );
                            } else {
                                ui.add_space(16.0);
                            }

                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                                if action_button(
                                    ui,
                                    p,
                                    "Send",
                                    Some(Icon::Send),
                                    ButtonTone::Primary,
                                    true,
                                    false,
                                )
                                .clicked()
                                {
                                    app.ecash.send_pocket = MoneyPocket::Saving;
                                    app.tab = Tab::Send;
                                }
                                if action_button(
                                    ui,
                                    p,
                                    "Receive",
                                    Some(Icon::Receive),
                                    ButtonTone::Secondary,
                                    true,
                                    false,
                                )
                                .clicked()
                                {
                                    app.ecash.receive_pocket = MoneyPocket::Saving;
                                    app.tab = Tab::Receive;
                                }
                            });
                        });
                    };

                    if ui.available_width() >= 700.0 {
                        ui.columns(2, |cols| {
                            render_spending_pocket(self, &mut cols[0]);
                            render_saving_pocket(self, &mut cols[1]);
                        });
                    } else {
                        render_spending_pocket(self, ui);
                        render_saving_pocket(self, ui);
                    }

                    // 1C. QUIET CROSS-POCKET STRIP
                    let strip_resp = egui::Frame::new()
                        .fill(p.bg_card)
                        .stroke(Stroke::new(1.0, p.border_subtle))
                        .corner_radius(CornerRadius::same(12))
                        .inner_margin(Margin::symmetric(16, 12))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            toolbar_row(
                                ui,
                                24.0,
                                90.0,
                                |ui| {
                                    let (ic_r, _) =
                                        ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                                    paint_icon(
                                        ui.painter(),
                                        ic_r,
                                        Icon::ArrowLeftRight,
                                        p.accent,
                                    );
                                    ui.label(
                                        RichText::new("Move money between Saving & Spending")
                                            .font(FontId::new(13.5, font_semibold()))
                                            .color(p.text_primary),
                                    );
                                },
                                |ui| {
                                    ui.label(
                                        RichText::new("Transfer →")
                                            .font(FontId::new(12.5, font_semibold()))
                                            .color(p.accent),
                                    );
                                },
                            );
                        })
                        .response
                        .interact(Sense::click())
                        .on_hover_cursor(CursorIcon::PointingHand);
                    if strip_resp.clicked() {
                        self.tab = Tab::Transfer;
                    }
                }

                // 2. DEDICATED NODE & MINER SUBSYSTEM CARDS (2-line separation prevents pill/telemetry collisions)
                let pool_active = self.miner.pool_active.load(Ordering::Relaxed);
                let display_pool_mode = if is_mining {
                    pool_active
                } else if is_single {
                    false
                } else {
                    self.miner_pool_mode
                };

                let render_node_pulse = |app: &mut Self, ui: &mut Ui| {
                    compact_card(ui, p, |ui| {
                        let syncing = snap.header_height > snap.height || snap.chain_busy;
                        toolbar_row(
                            ui,
                            24.0,
                            88.0,
                            |ui| {
                                status_dot(
                                    ui,
                                    if syncing { p.warning } else { p.success },
                                    syncing,
                                );
                                ui.label(
                                    RichText::new(format!("Node #{}", snap.height))
                                        .font(FontId::new(13.5, font_bold()))
                                        .color(p.text_primary),
                                );
                                pill_badge(
                                    ui,
                                    p,
                                    if syncing { "Syncing" } else { "Synced" },
                                    if syncing { p.warning } else { p.success },
                                );
                            },
                            |ui| {
                                if small_pill_button(ui, p, "Peers", Some(Icon::Node), None)
                                    .clicked()
                                {
                                    app.node_sub_view = NodeSubView::Peers;
                                    app.tab = Tab::Node;
                                }
                            },
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!(
                                "{} peers · {} mempool · target 0x{:08x}",
                                snap.peer_infos.len(),
                                snap.mempool_len,
                                snap.target_bits
                            ))
                            .font(FontId::new(11.5, FontFamily::Monospace))
                            .color(p.text_secondary),
                        );
                    });
                };

                let render_miner_pulse = |app: &mut Self, ui: &mut Ui| {
                    compact_card(ui, p, |ui| {
                        toolbar_row(
                            ui,
                            24.0,
                            185.0,
                            |ui| {
                                let (ic_r, _) =
                                    ui.allocate_exact_size(Vec2::splat(15.0), Sense::hover());
                                paint_icon(
                                    ui.painter(),
                                    ic_r,
                                    if display_pool_mode {
                                        Icon::Pool
                                    } else {
                                        Icon::Cpu
                                    },
                                    if is_mining || is_single {
                                        p.success
                                    } else {
                                        p.accent
                                    },
                                );
                                ui.label(
                                    RichText::new(if display_pool_mode {
                                        "Pool Miner"
                                    } else {
                                        "Solo Miner"
                                    })
                                    .font(FontId::new(13.5, font_bold()))
                                    .color(p.text_primary),
                                );
                                if init_dataset {
                                    status_pill(ui, p, "Init 2 GB…", p.warning, true);
                                } else if is_mining {
                                    status_pill(
                                        ui,
                                        p,
                                        &format!("Hashing · {hps} H/s"),
                                        p.success,
                                        true,
                                    );
                                } else if is_single {
                                    status_pill(
                                        ui,
                                        p,
                                        &format!("1-Block · {hps} H/s"),
                                        p.success,
                                        true,
                                    );
                                } else {
                                    pill_badge(ui, p, "Idle", p.text_muted);
                                }
                            },
                            |ui| {
                                if small_pill_button(
                                    ui,
                                    p,
                                    if display_pool_mode {
                                        "Open Pool ->"
                                    } else {
                                        "Open Miner ->"
                                    },
                                    Some(if display_pool_mode {
                                        Icon::Pool
                                    } else {
                                        Icon::Cpu
                                    }),
                                    Some(p.accent),
                                )
                                .clicked()
                                {
                                    app.tab = if display_pool_mode {
                                        Tab::Pool
                                    } else {
                                        Tab::SoloMiner
                                    };
                                }
                                if (is_mining || is_single)
                                    && small_pill_button(
                                        ui,
                                        p,
                                        "Stop",
                                        Some(Icon::Close),
                                        Some(p.danger),
                                    )
                                    .clicked()
                                {
                                    app.stop_background_miner();
                                }
                            },
                        );
                        ui.add_space(4.0);
                        let telemetry = if display_pool_mode {
                            if is_mining && pool_active {
                                if let Some(ps) = app.miner.pool_snapshot() {
                                    if ps.connected {
                                        format!(
                                            "{} accepted · {} rejected · diff {} · {} threads",
                                            ps.accepted_shares,
                                            ps.rejected_shares,
                                            ps.share_difficulty.max(1),
                                            app.miner_threads
                                        )
                                    } else {
                                        format!(
                                            "Pool reconnecting… · {} threads · {}",
                                            app.miner_threads,
                                            if app.miner_full_mem {
                                                "Full 2 GB"
                                            } else {
                                                "Light 256 MB"
                                            }
                                        )
                                    }
                                } else {
                                    format!(
                                        "Connecting… · {} threads · {}",
                                        app.miner_threads,
                                        if app.miner_full_mem {
                                            "Full 2 GB"
                                        } else {
                                            "Light 256 MB"
                                        }
                                    )
                                }
                            } else {
                                format!(
                                    "Idle · {} threads · {}",
                                    app.miner_threads,
                                    if app.miner_full_mem {
                                        "Full 2 GB"
                                    } else {
                                        "Light 256 MB"
                                    }
                                )
                            }
                        } else if found > 0 {
                            format!(
                                "{} block(s) found · {} threads · {}",
                                found,
                                app.miner_threads,
                                if app.miner_full_mem {
                                    "Full 2 GB"
                                } else {
                                    "Light 256 MB"
                                }
                            )
                        } else {
                            format!(
                                "{} threads · {}",
                                app.miner_threads,
                                if app.miner_full_mem {
                                    "Full 2 GB"
                                } else {
                                    "Light 256 MB"
                                }
                            )
                        };
                        ui.label(
                            RichText::new(telemetry)
                                .font(FontId::new(11.5, FontFamily::Monospace))
                                .color(p.text_secondary),
                        );
                    });
                };

                if ui.available_width() >= 760.0 {
                    ui.columns(2, |cols| {
                        render_node_pulse(self, &mut cols[0]);
                        render_miner_pulse(self, &mut cols[1]);
                    });
                } else {
                    render_node_pulse(self, ui);
                    render_miner_pulse(self, ui);
                }

                // 3. FULL-WIDTH RECENT ACTIVITY LEDGER
                if wallet_open {
                    self.render_overview_recent_activity(ui, snap, p);
                }

                ui.add_space(16.0);
            });
    }

    fn render_unified_activity_rows(
        &mut self,
        ui: &mut Ui,
        items: &[UnifiedActivityItem],
        p: &Palette,
    ) {
        let mut open_ecash: Option<(EcashActivityRecord, String)> = None;
        let mut open_saving: Option<ChainTxHistoryRow> = None;

        for (idx, item) in items.iter().enumerate() {
            if idx > 0 {
                hairline(ui, p);
            }
            let (icon, col, title, subtitle, amount_text, amount_col) = match item {
                UnifiedActivityItem::Spending(rec) => {
                    let (lbl, ic, c, is_credit) = ecash_activity_meta(rec.kind, p);
                    let sign = if is_credit { "+" } else { "-" };
                    let mut sub_parts = vec!["Spending".to_string()];
                    if let Some(m) = &rec.memo {
                        if !m.is_empty() {
                            sub_parts.push(short(m, 24));
                        }
                    }
                    sub_parts.push(fmt_time(rec.timestamp_unix));
                    (
                        ic,
                        c,
                        lbl.to_string(),
                        sub_parts.join(" · "),
                        format!("{sign}{}", fmt_xsl_clean(rec.amount_grains)),
                        if is_credit { p.success } else { p.text_primary },
                    )
                }
                UnifiedActivityItem::Saving(row) => {
                    let (ic, c) = history_kind_style(row.kind, p);
                    let lbl = match row.kind {
                        HistoryKind::Received => "Received",
                        HistoryKind::Sent => "Sent",
                        HistoryKind::Mined => "Mined",
                        HistoryKind::SelfTransfer => "Self transfer",
                    };
                    let (sign, amt_col) = if row.net_amount > 0 {
                        ("+", p.success)
                    } else if row.net_amount < 0 {
                        ("-", p.text_primary)
                    } else {
                        ("", p.text_secondary)
                    };
                    let mut sub_parts = vec!["Saving".to_string()];
                    if !row.confirmed {
                        sub_parts.push("Confirming".into());
                    }
                    sub_parts.push(fmt_time(row.timestamp));
                    (
                        ic,
                        c,
                        lbl.to_string(),
                        sub_parts.join(" · "),
                        format!("{sign}{}", fmt_xsl_clean(row.net_amount.unsigned_abs())),
                        amt_col,
                    )
                }
            };

            let row_resp = egui::Frame::new()
                .fill(Color32::TRANSPARENT)
                .inner_margin(Margin::symmetric(4, 9))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    toolbar_row(
                        ui,
                        32.0,
                        120.0,
                        |ui| {
                            tx_direction_icon(ui, p, icon, col);
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 2.0;
                                ui.label(
                                    RichText::new(&title)
                                        .font(FontId::new(13.5, font_semibold()))
                                        .color(p.text_primary),
                                );
                                ui.label(
                                    RichText::new(&subtitle)
                                        .font(FontId::new(12.0, FontFamily::Proportional))
                                        .color(p.text_muted),
                                );
                            });
                        },
                        |ui| {
                            ui.label(
                                RichText::new(&amount_text)
                                    .font(FontId::new(13.5, font_semibold()))
                                    .color(amount_col),
                            );
                        },
                    );
                })
                .response
                .interact(Sense::click())
                .on_hover_cursor(CursorIcon::PointingHand);

            if row_resp.clicked() {
                match item {
                    UnifiedActivityItem::Spending(rec) => {
                        let fed_name = self.ecash.fed_name(&rec.fed_id);
                        open_ecash = Some((rec.clone(), fed_name));
                    }
                    UnifiedActivityItem::Saving(row) => {
                        open_saving = Some(row.clone());
                    }
                }
            }
        }

        if let Some((record, fed_name)) = open_ecash {
            self.ecash.modal = Some(EcashModal::ActivityDetail { record, fed_name });
        } else if let Some(entry) = open_saving {
            self.dialog = Some(Dialog::TxDetail {
                entry: Box::new(entry),
            });
        }
    }

    fn collect_unified_activity(
        &self,
        snap: &UiSnapshot,
        local_hist: &[scruple::wallet::TxHistoryEntry],
        filter: ActivityPocketFilter,
    ) -> Vec<UnifiedActivityItem> {
        let mut items: Vec<UnifiedActivityItem> = Vec::new();
        if matches!(
            filter,
            ActivityPocketFilter::All | ActivityPocketFilter::Saving
        ) {
            for row in merge_history_rows(&snap.chain_history, local_hist, self.network) {
                items.push(UnifiedActivityItem::Saving(row));
            }
        }
        if matches!(
            filter,
            ActivityPocketFilter::All | ActivityPocketFilter::Spending
        ) {
            if let Some(es) = &self.ecash.snapshot {
                for rec in &es.activity {
                    items.push(UnifiedActivityItem::Spending(rec.clone()));
                }
            }
        }
        items.sort_by_key(|item| std::cmp::Reverse(item.timestamp()));
        items
    }

    fn render_overview_recent_activity(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let local_hist = self
            .active_wallet
            .lock()
            .unwrap()
            .as_ref()
            .map(|aw| {
                aw.wallet
                    .tx_history
                    .iter()
                    .filter(|e| {
                        e.confirmed
                            || !crate::ecash_view::tx_status_is_invalidated(
                                aw.wallet.tx_statuses.get(&e.txid_hex),
                            )
                    })
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let unified = self.collect_unified_activity(snap, &local_hist, ActivityPocketFilter::All);

        card(ui, p, |ui| {
            toolbar_row(
                ui,
                24.0,
                90.0,
                |ui| {
                    ui.label(
                        RichText::new("Recent Activity")
                            .font(FontId::new(14.5, font_bold()))
                            .color(p.text_primary),
                    );
                },
                |ui| {
                    if small_pill_button(ui, p, "View All", None, None).clicked() {
                        self.ecash.activity_filter = ActivityPocketFilter::All;
                        self.tab = Tab::Activity;
                    }
                },
            );
            ui.add_space(6.0);

            if unified.is_empty() {
                ui.vertical_centered(|ui| {
                    ui.add_space(14.0);
                    ui.label(
                        RichText::new("No activity yet")
                            .font(FontId::new(13.5, font_semibold()))
                            .color(p.text_secondary),
                    );
                    ui.label(
                        RichText::new("Payments you send or receive will appear here.")
                            .font(FontId::new(12.0, FontFamily::Proportional))
                            .color(p.text_muted),
                    );
                    ui.add_space(14.0);
                });
            } else {
                let top: Vec<UnifiedActivityItem> = unified.into_iter().take(6).collect();
                self.render_unified_activity_rows(ui, &top, p);
            }
        });
    }

    // ------------------------------------------------------------ tab: activity

    pub(crate) fn tab_activity(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let activity_wallet = {
            let guard = self.active_wallet.lock().unwrap();
            guard.as_ref().map(|aw| {
                let hist = aw
                    .wallet
                    .tx_history
                    .iter()
                    .filter(|e| {
                        e.confirmed
                            || !crate::ecash_view::tx_status_is_invalidated(
                                aw.wallet.tx_statuses.get(&e.txid_hex),
                            )
                    })
                    .cloned()
                    .collect::<Vec<_>>();
                (hist, aw.wallet.labels.clone())
            })
        };
        let Some((local_hist, labels)) = activity_wallet else {
            self.render_wallet_required_empty(ui, p, "Open a wallet to inspect activity.");
            return;
        };

        // Saving-only filter keeps the full on-chain inspector & filters
        if self.ecash.activity_filter == ActivityPocketFilter::Saving {
            self.render_saving_activity_tab(ui, snap, &local_hist, &labels, p);
            return;
        }

        let filter = self.ecash.activity_filter;
        let unified = self.collect_unified_activity(snap, &local_hist, filter);

        egui::ScrollArea::vertical()
            .id_salt("unified_activity_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 14.0;

                if filter == ActivityPocketFilter::Spending && self.render_ecash_guards(ui, p) {
                    ui.add_space(16.0);
                    return;
                }

                // Interrupted sends (WAL) recovery banner ONLY if any interrupted sends exist
                self.render_interrupted_sends_banner(ui, p);

                // Restore summary banner when unclaimed sent tokens were restored from backup phrase
                self.render_restore_notice_banner(ui, p, false);

                // Calm top Outbox card ONLY if there are unclaimed (or resolved) sent payments
                self.render_unclaimed_payments_banner(ui, p);

                // Calm read-only in-progress transfers card ONLY if visible Saving <-> Spending transfers exist
                self.render_active_transfers_strip(ui, snap, p);

                if unified.is_empty() {
                    card(ui, p, |ui| {
                        ui.vertical_centered(|ui| {
                            ui.add_space(24.0);
                            ui.label(
                                RichText::new("No activity yet")
                                    .font(FontId::new(14.5, font_semibold()))
                                    .color(p.text_secondary),
                            );
                            ui.label(
                                RichText::new("Payments and transfers you make will appear here.")
                                    .font(FontId::new(12.5, FontFamily::Proportional))
                                    .color(p.text_muted),
                            );
                            ui.add_space(24.0);
                        });
                    });
                } else {
                    card(ui, p, |ui| {
                        self.render_unified_activity_rows(ui, &unified, p);
                    });
                }

                ui.add_space(16.0);
            });
    }

    fn render_saving_activity_tab(
        &mut self,
        ui: &mut Ui,
        snap: &UiSnapshot,
        local_hist: &[scruple::wallet::TxHistoryEntry],
        labels: &HashMap<String, String>,
        p: &Palette,
    ) {
        let merged = merge_history_rows(&snap.chain_history, local_hist, self.network);
        let maturity = NetworkParams::for_network(self.network).coinbase_maturity;

        // Toolbar
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(10.0, 8.0);
            search_input(
                ui,
                p,
                &mut self.view.hist_query,
                "Filter by txid or address…",
                240.0,
            );
            segmented_control(
                ui,
                p,
                &mut self.view.hist_dir,
                &[
                    (0, "All"),
                    (1, "Received"),
                    (2, "Sent"),
                    (3, "Mined"),
                    (4, "Self"),
                ],
            );
            pill_badge(ui, p, &format!("{} txs", merged.len()), p.text_secondary);
            let rescan_st = self.rescan.status();
            if rescan_st.in_progress {
                status_pill(ui, p, "Rescanning wallet…", p.info, true);
            } else if snap.history_scanning {
                status_pill(ui, p, "Syncing history…", p.warning, true);
            }
            if small_pill_button(
                ui,
                p,
                if rescan_st.in_progress {
                    "Rescanning…"
                } else {
                    "Rescan"
                },
                Some(Icon::Refresh),
                rescan_st.in_progress.then_some(p.info),
            )
            .on_hover_text("Rescan HD addresses, UTXOs, and full confirmed history")
            .clicked()
            {
                self.rescan_active_wallet();
            }
        });

        ui.add_space(12.0);

        if merged.is_empty() {
            self.view.selected_txid = None;
            card(ui, p, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(22.0);
                    ui.label(
                        RichText::new("No transactions found for this wallet")
                            .font(FontId::new(14.5, font_semibold()))
                            .color(p.text_secondary),
                    );
                    ui.label(
                        RichText::new("Incoming receives, outgoing spends, and mined blocks appear here automatically.")
                            .font(FontId::new(12.5, FontFamily::Proportional))
                            .color(p.text_muted),
                    );
                    ui.add_space(22.0);
                });
            });
            return;
        }

        let query = self.view.hist_query.trim().to_lowercase();
        let dir_filter = self.view.hist_dir;
        let rows: Vec<ChainTxHistoryRow> = merged
            .iter()
            .filter(|row| {
                let dir_ok = match dir_filter {
                    1 => row.kind == HistoryKind::Received,
                    2 => row.kind == HistoryKind::Sent,
                    3 => row.kind == HistoryKind::Mined,
                    4 => row.kind == HistoryKind::SelfTransfer,
                    _ => true,
                };
                let q_ok = query.is_empty()
                    || row.txid_hex.to_lowercase().contains(&query)
                    || row.counterparty.to_lowercase().contains(&query)
                    || row
                        .output_addrs
                        .values()
                        .any(|a| a.to_lowercase().contains(&query))
                    || row
                        .wallet_outputs
                        .iter()
                        .chain(row.external_outputs.iter())
                        .any(|o| o.addr_hash.to_lowercase().contains(&query));
                dir_ok && q_ok
            })
            .cloned()
            .collect();

        let selected_row = self
            .view
            .selected_txid
            .as_ref()
            .and_then(|txid| merged.iter().find(|r| &r.txid_hex == txid).cloned());
        if self.view.selected_txid.is_some() && selected_row.is_none() {
            self.view.selected_txid = None;
        }

        if rows.is_empty() && selected_row.is_none() {
            card(ui, p, |ui| {
                ui.label(
                    RichText::new("No transactions match the current filter.")
                        .color(p.text_secondary),
                );
            });
            return;
        }

        let mut next_selected: Option<Option<String>> = None;

        master_detail_split(
            ui,
            self,
            selected_row.is_some(),
            340.0,
            |app, ui| {
                if rows.is_empty() {
                    card(ui, p, |ui| {
                        ui.label(
                            RichText::new("No transactions match the current filter.")
                                .color(p.text_secondary),
                        );
                    });
                    return;
                }
                compact_card(ui, p, |ui| {
                    let inner_w = (ui.available_width() - LEDGER_PAD_X * 2.0 - 4.0).max(460.0);
                    let (tracks, total_w) = resolve_tracks(
                        inner_w,
                        LEDGER_COL_GAP,
                        &[
                            (ColSpec::Flex(1.0, 200.0), Align::LEFT),
                            (ColSpec::Fixed(132.0), Align::LEFT),
                            (ColSpec::Fixed(190.0), Align::RIGHT),
                        ],
                    );

                    egui::ScrollArea::both()
                        .id_salt("activity_scroll")
                        .auto_shrink([false; 2])
                        .show(ui, |ui| {
                            render_locked_header(
                                ui,
                                p,
                                &tracks,
                                &["Transaction", "Confirmation", "Net Amount"],
                                total_w,
                            );

                            for row in &rows {
                                let is_sel = app.view.selected_txid.as_deref()
                                    == Some(row.txid_hex.as_str());
                                let (icon, kind_col) = history_kind_style(row.kind, p);
                                let (sign, amt_col) = if row.net_amount > 0 {
                                    (Some('+'), p.success)
                                } else if row.net_amount < 0 {
                                    (Some('-'), p.danger)
                                } else {
                                    (None, p.text_secondary)
                                };

                                let resp = render_locked_row(
                                    ui,
                                    p,
                                    56.0,
                                    total_w,
                                    is_sel,
                                    true,
                                    &tracks,
                                    |col_idx, ui, cell_rect| match col_idx {
                                        0 => {
                                            tx_direction_icon(ui, p, icon, kind_col);
                                            let text_rect = egui::Rect::from_min_max(
                                                Pos2::new(
                                                    (cell_rect.min.x + 36.0).min(cell_rect.max.x),
                                                    cell_rect.min.y,
                                                ),
                                                cell_rect.max,
                                            );
                                            render_cell_vstack(
                                                ui,
                                                text_rect,
                                                Align::LEFT,
                                                33.0,
                                                |ui| {
                                                    ui.horizontal(|ui| {
                                                        ui.spacing_mut().item_spacing.x = 6.0;
                                                        ui.label(
                                                            RichText::new(row.kind.label())
                                                                .font(FontId::new(
                                                                    13.0,
                                                                    font_semibold(),
                                                                ))
                                                                .color(p.text_primary),
                                                        );
                                                        ui.label(
                                                            RichText::new(short(&row.txid_hex, 8))
                                                                .font(FontId::new(
                                                                    11.5,
                                                                    FontFamily::Monospace,
                                                                ))
                                                                .color(p.text_muted),
                                                        );
                                                    });
                                                    let sub = if row.fee > 0 && !row.coinbase {
                                                        format!(
                                                            "{} · fee {} gr",
                                                            fmt_time(row.timestamp),
                                                            fmt_grains(row.fee)
                                                        )
                                                    } else {
                                                        fmt_time(row.timestamp)
                                                    };
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(sub)
                                                                .font(FontId::new(
                                                                    11.0,
                                                                    FontFamily::Monospace,
                                                                ))
                                                                .color(p.text_muted),
                                                        )
                                                        .truncate(),
                                                    );
                                                },
                                            );
                                        }
                                        1 => {
                                            render_cell_vstack(
                                                ui,
                                                cell_rect,
                                                Align::LEFT,
                                                35.0,
                                                |ui| {
                                                    if !row.confirmed {
                                                        status_pill(
                                                            ui,
                                                            p,
                                                            if row.in_mempool {
                                                                "Mempool"
                                                            } else {
                                                                "Unconfirmed"
                                                            },
                                                            p.warning,
                                                            true,
                                                        );
                                                        ui.label(
                                                            RichText::new("0 conf · pending")
                                                                .font(FontId::new(
                                                                    10.5,
                                                                    FontFamily::Monospace,
                                                                ))
                                                                .color(p.text_muted),
                                                        );
                                                    } else if row.coinbase
                                                        && row.confirmations < maturity
                                                    {
                                                        pill_badge(
                                                            ui,
                                                            p,
                                                            &format!(
                                                                "Maturing {}/{}",
                                                                row.confirmations, maturity
                                                            ),
                                                            p.warning,
                                                        );
                                                        ui.label(
                                                            RichText::new(
                                                                row.height
                                                                    .map(|h| format!("#{h}"))
                                                                    .unwrap_or_else(|| {
                                                                        "Pruned".into()
                                                                    }),
                                                            )
                                                            .font(FontId::new(
                                                                10.5,
                                                                FontFamily::Monospace,
                                                            ))
                                                            .color(p.text_muted),
                                                        );
                                                    } else {
                                                        let blk_lbl = row
                                                            .height
                                                            .map(|h| format!("#{h}"))
                                                            .unwrap_or_else(|| "Pruned".into());
                                                        ui.label(
                                                            RichText::new(blk_lbl)
                                                                .font(FontId::new(
                                                                    12.5,
                                                                    FontFamily::Monospace,
                                                                ))
                                                                .color(p.text_primary),
                                                        );
                                                        ui.label(
                                                            RichText::new(format!(
                                                                "{} conf",
                                                                row.confirmations
                                                            ))
                                                            .font(FontId::new(
                                                                10.5,
                                                                FontFamily::Monospace,
                                                            ))
                                                            .color(p.text_muted),
                                                        );
                                                    }
                                                },
                                            );
                                        }
                                        _ => {
                                            render_cell_vstack(
                                                ui,
                                                cell_rect,
                                                Align::RIGHT,
                                                32.0,
                                                |ui| {
                                                    tabular_xsl_label(
                                                        ui,
                                                        p,
                                                        row.net_amount.unsigned_abs(),
                                                        sign,
                                                        amt_col,
                                                        12.5,
                                                    );
                                                    ui.label(
                                                        RichText::new(format!(
                                                            "{} gr",
                                                            fmt_grains(
                                                                row.net_amount.unsigned_abs()
                                                            )
                                                        ))
                                                        .font(FontId::new(
                                                            10.5,
                                                            FontFamily::Monospace,
                                                        ))
                                                        .color(p.text_muted),
                                                    );
                                                },
                                            );
                                        }
                                    },
                                );

                                if resp.clicked() {
                                    next_selected = Some(if is_sel {
                                        None
                                    } else {
                                        Some(row.txid_hex.clone())
                                    });
                                }
                            }
                        });
                });
            },
            |app, ui| {
                if let Some(ref entry) = selected_row {
                    if app.render_tx_inspector(ui, entry, labels, maturity, p) {
                        app.view.selected_txid = None;
                    }
                }
            },
        );

        if let Some(sel) = next_selected {
            self.view.selected_txid = sel;
        }
    }

    // ------------------------------------------------------------ tab: addresses

    pub(crate) fn tab_addresses(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let keys_snapshot = {
            let guard = self.active_wallet.lock().unwrap();
            guard.as_ref().map(|aw| {
                let recv = aw.wallet.keys.iter().filter(|k| !k.is_change()).count();
                let chg = aw.wallet.keys.len() - recv;
                (aw.wallet.keys.clone(), aw.wallet.labels.clone(), recv, chg)
            })
        };
        let Some((keys, labels, recv_count, chg_count)) = keys_snapshot else {
            self.render_wallet_required_empty(
                ui,
                p,
                "Open a wallet to browse and label HD addresses.",
            );
            return;
        };

        let mut addr_stats: HashMap<Hash32, (u64, usize)> = HashMap::new();
        for s in &snap.utxos {
            let e = addr_stats.entry(s.utxo.output.addr_hash).or_insert((0, 0));
            e.0 = e.0.saturating_add(s.utxo.output.amount);
            e.1 += 1;
        }

        let mut derive_requested = false;
        let mut rescan_requested = false;
        let rescan_st = self.rescan.status();
        toolbar_row(
            ui,
            32.0,
            290.0,
            |ui| {
                search_input(
                    ui,
                    p,
                    &mut self.view.addr_query,
                    "Filter address or label…",
                    210.0,
                );
                segmented_control(
                    ui,
                    p,
                    &mut self.view.addr_filter,
                    &[
                        (AddrFilter::All, "All"),
                        (AddrFilter::Receive, "Receive"),
                        (AddrFilter::Change, "Change"),
                    ],
                );
                ui.checkbox(&mut self.view.addr_unused_only, "Unused only");
                pill_badge(
                    ui,
                    p,
                    &format!("{recv_count} recv · {chg_count} chg"),
                    p.text_secondary,
                );
            },
            |ui| {
                if action_button(
                    ui,
                    p,
                    if rescan_st.in_progress {
                        "Rescanning…"
                    } else {
                        "Rescan"
                    },
                    Some(Icon::Refresh),
                    ButtonTone::Secondary,
                    true,
                    false,
                )
                .on_hover_text(
                    "Rescan blockchain for HD addresses used on other devices (also runs automatically in the background)",
                )
                .clicked()
                {
                    rescan_requested = true;
                }
                if action_button(
                    ui,
                    p,
                    "Next Receive Address",
                    Some(Icon::Plus),
                    ButtonTone::Primary,
                    true,
                    false,
                )
                .clicked()
                {
                    derive_requested = true;
                }
            },
        );
        if rescan_requested {
            self.rescan_active_wallet();
        }

        ui.add_space(12.0);

        let query = self.view.addr_query.trim().to_lowercase();
        let filter = self.view.addr_filter;
        let unused_only = self.view.addr_unused_only;

        #[derive(Clone)]
        struct AddressRow {
            idx: Option<u32>,
            is_chg: bool,
            storage_key: String,
            display_addr: String,
            bal: u64,
            count: usize,
            used: bool,
        }

        let rows: Vec<AddressRow> = keys
            .iter()
            .filter_map(|k| {
                let is_chg = k.is_change();
                match filter {
                    AddrFilter::Receive if is_chg => return None,
                    AddrFilter::Change if !is_chg => return None,
                    _ => {}
                }
                let h = k.addr_hash_or_zero();
                let (bal, count) = addr_stats.get(&h).copied().unwrap_or((0, 0));
                let used = count > 0 || snap.used_addr_hashes.contains(&h);
                if unused_only && used {
                    return None;
                }
                let display_addr = self.receive_key_display(k);
                if !query.is_empty() {
                    let lbl = lookup_address_label(&labels, self.network, &k.address).unwrap_or("");
                    if !display_addr.to_lowercase().contains(&query)
                        && !k.address.to_lowercase().contains(&query)
                        && !lbl.to_lowercase().contains(&query)
                    {
                        return None;
                    }
                }
                Some(AddressRow {
                    idx: k.index,
                    is_chg,
                    storage_key: k.address.clone(),
                    display_addr,
                    bal,
                    count,
                    used,
                })
            })
            .collect();

        let selected_addr_row = self
            .view
            .selected_address
            .as_ref()
            .and_then(|sel| rows.iter().find(|r| &r.storage_key == sel).cloned());
        if self.view.selected_address.is_some() && selected_addr_row.is_none() {
            self.view.selected_address = None;
        }

        let mut copied: Option<String> = None;
        let mut next_selected: Option<Option<String>> = None;

        master_detail_split(
            ui,
            self,
            selected_addr_row.is_some(),
            340.0,
            |app, ui| {
                compact_card(ui, p, |ui| {
                    let inner_w = (ui.available_width() - LEDGER_PAD_X * 2.0 - 4.0).max(460.0);
                    let (tracks, total_w) = resolve_tracks(
                        inner_w,
                        LEDGER_COL_GAP,
                        &[
                            (ColSpec::Fixed(68.0), Align::LEFT),
                            (ColSpec::Flex(1.0, 190.0), Align::LEFT),
                            (ColSpec::Fixed(88.0), Align::LEFT),
                            (ColSpec::Fixed(186.0), Align::RIGHT),
                        ],
                    );

                    egui::ScrollArea::both()
                        .id_salt("addresses_scroll")
                        .auto_shrink([false; 2])
                        .show(ui, |ui| {
                            render_locked_header(
                                ui,
                                p,
                                &tracks,
                                &["Path", "Label & Address", "State", "Balance"],
                                total_w,
                            );

                            for AddressRow {
                                idx,
                                is_chg,
                                storage_key,
                                display_addr,
                                bal,
                                count,
                                used,
                            } in &rows
                            {
                                let is_sel = app.view.selected_address.as_deref()
                                    == Some(storage_key.as_str());
                                let is_copied = app.was_just_copied(display_addr);
                                let mut row_btn_clicked = false;
                                let lbl = lookup_address_label(&labels, app.network, storage_key)
                                    .unwrap_or("");
                                let idx_str = idx
                                    .map(|i| format!("#{i}"))
                                    .unwrap_or_else(|| "non-HD".into());

                                let resp = render_locked_row(
                                    ui,
                                    p,
                                    52.0,
                                    total_w,
                                    is_sel,
                                    true,
                                    &tracks,
                                    |col_idx, ui, cell_rect| match col_idx {
                                        0 => {
                                            render_cell_vstack(
                                                ui,
                                                cell_rect,
                                                Align::LEFT,
                                                31.0,
                                                |ui| {
                                                    ui.label(
                                                        RichText::new(idx_str.as_str())
                                                            .font(FontId::new(
                                                                12.5,
                                                                FontFamily::Monospace,
                                                            ))
                                                            .color(p.text_primary),
                                                    );
                                                    ui.label(
                                                        RichText::new(if *is_chg {
                                                            "Change"
                                                        } else {
                                                            "Receive"
                                                        })
                                                        .font(FontId::new(10.5, font_semibold()))
                                                        .color(if *is_chg {
                                                            p.warning
                                                        } else {
                                                            p.text_muted
                                                        }),
                                                    );
                                                },
                                            );
                                        }
                                        1 => {
                                            render_cell_vstack(
                                                ui,
                                                cell_rect,
                                                Align::LEFT,
                                                31.0,
                                                |ui| {
                                                    let title = if lbl.is_empty() {
                                                        if *is_chg {
                                                            "Internal change address"
                                                        } else {
                                                            "Receiving address"
                                                        }
                                                    } else {
                                                        lbl
                                                    };
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(title)
                                                                .font(FontId::new(
                                                                    12.5,
                                                                    font_semibold(),
                                                                ))
                                                                .color(if lbl.is_empty() {
                                                                    p.text_muted
                                                                } else {
                                                                    p.text_primary
                                                                }),
                                                        )
                                                        .truncate(),
                                                    );
                                                    let shown_addr = fit_str_middle(
                                                        display_addr,
                                                        (cell_rect.width() - 8.0).max(90.0),
                                                        7.0,
                                                        8,
                                                    );
                                                    ui.label(
                                                        RichText::new(shown_addr)
                                                            .font(FontId::new(
                                                                11.0,
                                                                FontFamily::Monospace,
                                                            ))
                                                            .color(p.text_secondary),
                                                    );
                                                },
                                            );
                                        }
                                        2 => {
                                            let est = if *count > 0 { 34.0 } else { 20.0 };
                                            render_cell_vstack(
                                                ui,
                                                cell_rect,
                                                Align::LEFT,
                                                est,
                                                |ui| {
                                                    if !*used {
                                                        pill_badge(ui, p, "Fresh", p.accent);
                                                    } else {
                                                        ui.label(
                                                            RichText::new("Used")
                                                                .font(FontId::new(
                                                                    11.5,
                                                                    FontFamily::Proportional,
                                                                ))
                                                                .color(p.text_muted),
                                                        );
                                                    }
                                                    if *count > 0 {
                                                        ui.label(
                                                            RichText::new(format!(
                                                                "{count} UTXO(s)"
                                                            ))
                                                            .font(FontId::new(
                                                                10.5,
                                                                FontFamily::Monospace,
                                                            ))
                                                            .color(p.text_muted),
                                                        );
                                                    }
                                                },
                                            );
                                        }
                                        _ => {
                                            render_cell_vstack(
                                                ui,
                                                cell_rect,
                                                Align::RIGHT,
                                                38.0,
                                                |ui| {
                                                    let bal_col = if *bal > 0 {
                                                        p.success
                                                    } else {
                                                        p.text_muted
                                                    };
                                                    tabular_xsl_label(
                                                        ui, p, *bal, None, bal_col, 12.5,
                                                    );
                                                    if icon_button(
                                                        ui,
                                                        p,
                                                        if is_copied {
                                                            Icon::Check
                                                        } else {
                                                            Icon::Copy
                                                        },
                                                        20.0,
                                                        if is_copied {
                                                            "Copied!"
                                                        } else {
                                                            "Copy address"
                                                        },
                                                    )
                                                    .clicked()
                                                    {
                                                        row_btn_clicked = true;
                                                        copied = Some(display_addr.clone());
                                                    }
                                                },
                                            );
                                        }
                                    },
                                );

                                if !row_btn_clicked && resp.clicked() {
                                    next_selected = Some(if is_sel {
                                        None
                                    } else {
                                        Some(storage_key.clone())
                                    });
                                }
                            }
                        });
                });
            },
            |app, ui| {
                if let Some(AddressRow {
                    idx,
                    is_chg,
                    ref storage_key,
                    ref display_addr,
                    bal,
                    count,
                    used,
                }) = selected_addr_row
                {
                    egui::ScrollArea::vertical()
                        .id_salt("addr_inspector_scroll")
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            let (close_req, lbl_changed) = app.render_address_inspector(
                                ui,
                                idx,
                                is_chg,
                                storage_key,
                                display_addr,
                                bal,
                                count,
                                used,
                                p,
                            );
                            if close_req {
                                app.view.selected_address = None;
                            }
                            if lbl_changed {
                                app.save_active_wallet();
                                app.set_ok("Saved address label.");
                            }
                        });
                }
            },
        );

        if let Some(sel) = next_selected {
            self.view.selected_address = sel;
        }
        if derive_requested {
            self.derive_next_receive(&snap.used_addr_hashes);
        }
        if let Some(addr) = copied {
            ui.ctx().copy_text(addr.clone());
            self.mark_copied(&addr);
            self.set_ok(format!("Copied {}", short(&addr, 10)));
        }
    }

    // ------------------------------------------------------------ tab: coins

    pub(crate) fn tab_coins(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let coins_state = {
            let guard = self.active_wallet.lock().unwrap();
            guard.as_ref().map(|aw| {
                (
                    aw.wallet.pending_spent.clone(),
                    aw.wallet.frozen_outpoints.clone(),
                    aw.wallet.labels.clone(),
                )
            })
        };
        let Some((pending_spent, frozen_set, labels)) = coins_state else {
            self.render_wallet_required_empty(ui, p, "Open a wallet to manage coins (UTXOs).");
            return;
        };

        let maturity = NetworkParams::for_network(self.network).coinbase_maturity;
        let next_height = snap.height.saturating_add(1);

        let live_selectable: HashSet<scruple::types::OutPoint> = snap
            .utxos
            .iter()
            .filter(|s| !frozen_set.contains(&s.outpoint))
            .map(|s| s.outpoint)
            .collect();
        self.view.selected_coins = self
            .view
            .selected_coins
            .intersection(&live_selectable)
            .copied()
            .collect();

        let selected_total: u64 = snap
            .utxos
            .iter()
            .filter(|s| {
                self.view.selected_coins.contains(&s.outpoint) && !frozen_set.contains(&s.outpoint)
            })
            .map(|s| s.utxo.output.amount)
            .sum();
        let selected_count = self.view.selected_coins.len();

        let mut jump_to_send = false;
        let mut rescan_requested = false;
        let rescan_st = self.rescan.status();
        toolbar_row(
            ui,
            32.0,
            265.0,
            |ui| {
                if action_button(
                    ui,
                    p,
                    "Select Spendable",
                    Some(Icon::Check),
                    ButtonTone::Secondary,
                    true,
                    false,
                )
                .clicked()
                {
                    self.view.selected_coins = snap
                        .utxos
                        .iter()
                        .filter(|s| {
                            s.mature
                                && !pending_spent.contains(&s.outpoint)
                                && !frozen_set.contains(&s.outpoint)
                        })
                        .map(|s| s.outpoint)
                        .collect();
                }
                if action_button(
                    ui,
                    p,
                    "Clear",
                    None,
                    ButtonTone::Subtle,
                    selected_count > 0,
                    false,
                )
                .clicked()
                {
                    self.view.selected_coins.clear();
                }

                pill_badge(
                    ui,
                    p,
                    &format!(
                        "{selected_count} selected · {}",
                        fmt_xsl_sym(selected_total)
                    ),
                    if selected_count > 0 {
                        p.success
                    } else {
                        p.text_muted
                    },
                );
                if snap.frozen_count > 0 {
                    pill_badge(
                        ui,
                        p,
                        &format!(
                            "{} frozen · {}",
                            snap.frozen_count,
                            fmt_xsl_sym(snap.frozen_balance)
                        ),
                        p.cyan,
                    );
                }
            },
            |ui| {
                if action_button(
                    ui,
                    p,
                    if rescan_st.in_progress {
                        "Rescanning…"
                    } else {
                        "Rescan"
                    },
                    Some(Icon::Refresh),
                    ButtonTone::Secondary,
                    true,
                    false,
                )
                .on_hover_text(
                    "Rescan blockchain for coins & HD addresses used on other devices (also runs automatically in the background)",
                )
                .clicked()
                {
                    rescan_requested = true;
                }
                if action_button(
                    ui,
                    p,
                    "Send Selected",
                    Some(Icon::Send),
                    ButtonTone::Primary,
                    selected_count > 0,
                    false,
                )
                .on_hover_text("Open Send tab in Coin Control mode spending ONLY checked UTXOs")
                .clicked()
                {
                    self.view.use_selected_coins = true;
                    jump_to_send = true;
                }
            },
        );
        if rescan_requested {
            self.rescan_active_wallet();
        }

        ui.add_space(12.0);

        if snap.utxos.is_empty() {
            self.view.selected_coin = None;
            card(ui, p, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(22.0);
                    ui.label(
                        RichText::new("No live coins owned by this wallet")
                            .font(FontId::new(14.5, font_semibold()))
                            .color(p.text_secondary),
                    );
                    ui.label(
                        RichText::new(
                            "Receive funds, solo mine a block, or rescan if this seed was used on another PC.",
                        )
                        .font(FontId::new(12.5, FontFamily::Proportional))
                        .color(p.text_muted),
                    );
                    ui.add_space(10.0);
                    if action_button(
                        ui,
                        p,
                        if rescan_st.in_progress {
                            "Rescanning…"
                        } else {
                            "Rescan Blockchain"
                        },
                        Some(Icon::Refresh),
                        ButtonTone::Secondary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        self.rescan_active_wallet();
                    }
                    ui.add_space(22.0);
                });
            });
            if jump_to_send {
                self.tab = Tab::Send;
            }
            return;
        }

        let mut sorted: Vec<SpendableUtxo> = snap.utxos.clone();
        sorted.sort_by(|a, b| {
            b.outpoint
                .height
                .cmp(&a.outpoint.height)
                .then(b.outpoint.tx_index.cmp(&a.outpoint.tx_index))
                .then(a.outpoint.out_index.cmp(&b.outpoint.out_index))
        });

        let selected_coin = self
            .view
            .selected_coin
            .and_then(|op| sorted.iter().find(|s| s.outpoint == op).cloned());
        if self.view.selected_coin.is_some() && selected_coin.is_none() {
            self.view.selected_coin = None;
        }

        let mut next_selected: Option<Option<scruple::types::OutPoint>> = None;
        let mut wallet_mutated = false;
        let mut status_msg: Option<String> = None;

        master_detail_split(
            ui,
            self,
            selected_coin.is_some(),
            340.0,
            |app, ui| {
                compact_card(ui, p, |ui| {
                    let inner_w = (ui.available_width() - LEDGER_PAD_X * 2.0 - 4.0).max(480.0);
                    let (tracks, total_w) = resolve_tracks(
                        inner_w,
                        LEDGER_COL_GAP,
                        &[
                            (ColSpec::Fixed(28.0), Align::LEFT),
                            (ColSpec::Flex(1.0, 200.0), Align::LEFT),
                            (ColSpec::Fixed(108.0), Align::LEFT),
                            (ColSpec::Fixed(182.0), Align::RIGHT),
                        ],
                    );

                    egui::ScrollArea::both()
                        .id_salt("coins_scroll")
                        .auto_shrink([false; 2])
                        .show(ui, |ui| {
                            render_locked_header(
                                ui,
                                p,
                                &tracks,
                                &["", "Coin & Address", "State", "Amount"],
                                total_w,
                            );

                            for s in &sorted {
                                let op = s.outpoint;
                                let key = outpoint_key(&op);
                                let frozen = frozen_set.contains(&op);
                                let pending = pending_spent.contains(&op);
                                let selectable = s.mature && !pending && !frozen;
                                let mut checked = !frozen && app.view.selected_coins.contains(&op);
                                let is_sel = app.view.selected_coin == Some(op);
                                let confs = next_height.saturating_sub(op.height);
                                let lbl = labels.get(&key).map(String::as_str).unwrap_or("");
                                let addr_str = format_address_bech32m(
                                    app.network,
                                    s.utxo.output.addr_version,
                                    &s.utxo.output.addr_hash,
                                );
                                let address_label =
                                    lookup_address_label(&labels, app.network, &addr_str);
                                let amt_col = if frozen {
                                    p.cyan
                                } else if !s.mature {
                                    p.warning
                                } else if pending {
                                    p.info
                                } else {
                                    p.success
                                };

                                let mut chk_interacted = false;
                                let resp = render_locked_row(
                                    ui,
                                    p,
                                    54.0,
                                    total_w,
                                    is_sel,
                                    true,
                                    &tracks,
                                    |col_idx, ui, cell_rect| match col_idx {
                                        0 => {
                                            let chk_resp = ui
                                                .add_enabled(
                                                    selectable,
                                                    egui::Checkbox::without_text(&mut checked),
                                                )
                                                .on_hover_text(if frozen {
                                                    "Unfreeze this UTXO before spending"
                                                } else if !s.mature {
                                                    "Coinbase UTXO is not yet mature"
                                                } else if pending {
                                                    "UTXO is spent by a pending transaction"
                                                } else {
                                                    "Include in coin control selection"
                                                });
                                            if chk_resp.changed() {
                                                chk_interacted = true;
                                                if checked {
                                                    app.view.selected_coins.insert(op);
                                                } else {
                                                    app.view.selected_coins.remove(&op);
                                                }
                                            }
                                            if chk_resp.clicked() || chk_resp.hovered() {
                                                chk_interacted |= chk_resp.clicked();
                                            }
                                        }
                                        1 => {
                                            render_cell_vstack(
                                                ui,
                                                cell_rect,
                                                Align::LEFT,
                                                31.0,
                                                |ui| {
                                                    let full_title = if !lbl.is_empty() {
                                                        format!("{key} · {lbl}")
                                                    } else if s.utxo.is_coinbase {
                                                        format!("Coinbase {key}")
                                                    } else {
                                                        format!("UTXO {key}")
                                                    };
                                                    let title_font = FontId::new(12.5, font_semibold());
                                                    let title_color = if frozen {
                                                        p.text_muted
                                                    } else {
                                                        p.text_primary
                                                    };
                                                    let title = if lbl.is_empty() {
                                                        full_title.clone()
                                                    } else {
                                                        let avail = (ui.available_width() - 6.0).max(0.0);
                                                        let key_w = ui.painter().layout_no_wrap(key.clone(), title_font.clone(), title_color).size().x;
                                                        let sep_w = ui.painter().layout_no_wrap(" · ".to_owned(), title_font.clone(), title_color).size().x;
                                                        let ell_w = ui.painter().layout_no_wrap("…".to_owned(), title_font.clone(), title_color).size().x;
                                                        let label_w = ui.painter().layout_no_wrap(lbl.to_owned(), title_font.clone(), title_color).size().x;
                                                        let per_char = |s: &str, w: f32| -> Vec<f32> {
                                                            let n = s.chars().count();
                                                            vec![w / n.max(1) as f32; n]
                                                        };
                                                        let key_widths = per_char(&key, key_w);
                                                        let label_widths = per_char(lbl, label_w);
                                                        let label_min_w: f32 = label_widths.iter().take(1).sum::<f32>()
                                                            + ell_w
                                                            + label_widths.iter().rev().take(1).sum::<f32>();
                                                        let key_full_w: f32 = key_widths.iter().sum();
                                                        let key_budget = if key_full_w <= avail - sep_w - label_min_w {
                                                            key_full_w
                                                        } else {
                                                            ((avail - sep_w) * 0.55).max(0.0)
                                                        };
                                                        let (key_shown, key_w) = if key_full_w <= key_budget {
                                                            (key.clone(), key_full_w)
                                                        } else {
                                                            fit_str_middle_measured(
                                                                &key,
                                                                &key_widths,
                                                                ell_w,
                                                                key_budget,
                                                                1,
                                                            )
                                                        };
                                                        let label_budget =
                                                            (avail - key_w - sep_w).max(0.0);
                                                        let label_full_w: f32 =
                                                            label_widths.iter().sum();
                                                        let label_shown = if label_full_w
                                                            <= label_budget
                                                        {
                                                            lbl.to_owned()
                                                        } else {
                                                            fit_str_middle_measured(
                                                                lbl,
                                                                &label_widths,
                                                                ell_w,
                                                                label_budget,
                                                                1,
                                                            )
                                                            .0
                                                        };
                                                        format!("{key_shown} · {label_shown}")
                                                    };
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(title)
                                                                .font(title_font)
                                                                .color(title_color),
                                                        )
                                                        .truncate()
                                                        .show_tooltip_when_elided(false),
                                                    )
                                                    .on_hover_text(full_title);
                                                    let mono_font = FontId::new(11.0, FontFamily::Monospace);
                                                    let mono_adv = {
                                                        let w = ui.painter().layout_no_wrap("0000000000".to_owned(), mono_font.clone(), p.text_muted).size().x / 10.0;
                                                        if w > 0.0 { w } else { 7.0 }
                                                    };
                                                    let ell_w = ui.painter().layout_no_wrap("…".to_owned(), mono_font.clone(), p.text_muted).size().x;
                                                    let sep_w = ui.painter().layout_no_wrap(" · ".to_owned(), mono_font.clone(), p.text_muted).size().x;
                                                    let prefix_w = ui.painter().layout_no_wrap("Address: ".to_owned(), mono_font.clone(), p.text_muted).size().x;
                                                    let width_vec = |s: &str| vec![mono_adv; s.chars().count()];
                                                    let avail = (ui.available_width() - 2.0).max(0.0);
                                                    let hover_text = match address_label {
                                                        Some(label) if !label.is_empty() => {
                                                            format!("Address label: {label}\nAddress: {addr_str}")
                                                        }
                                                        _ => format!("Address: {addr_str}"),
                                                    };
                                                    let address_line = match address_label {
                                                        Some(label) if !label.is_empty() => {
                                                            let label_widths = width_vec(label);
                                                            let addr_widths = width_vec(&addr_str);
                                                            let label_min_w: f32 = label_widths.iter().take(1).sum::<f32>() + ell_w + label_widths.iter().rev().take(1).sum::<f32>();
                                                            let addr_min_w: f32 = addr_widths.iter().take(7).sum::<f32>() + ell_w + addr_widths.iter().rev().take(7).sum::<f32>();
                                                            let use_prefix = prefix_w + label_min_w + sep_w + addr_min_w <= avail;
                                                            let prefix = if use_prefix { "Address: " } else { "" };
                                                            let body_budget = (avail - if use_prefix { prefix_w } else { 0.0 } - sep_w).max(0.0);
                                                            let addr_full_w: f32 = addr_widths.iter().sum();
                                                            let addr_budget = (body_budget - label_min_w).clamp(0.0, addr_full_w);
                                                            let (addr_shown, addr_w) = if addr_full_w <= addr_budget {
                                                                (addr_str.clone(), addr_full_w)
                                                            } else {
                                                                fit_str_middle_measured(&addr_str, &addr_widths, ell_w, addr_budget, 7)
                                                            };
                                                            let label_budget = (body_budget - addr_w).max(0.0);
                                                            let label_shown = fit_str_middle_measured(label, &label_widths, ell_w, label_budget, 1).0;
                                                            format!("{prefix}{label_shown} · {addr_shown}")
                                                        }
                                                        _ if !lbl.is_empty() => {
                                                            let addr_widths = width_vec(&addr_str);
                                                            let addr_full_w: f32 = addr_widths.iter().sum();
                                                            if addr_full_w <= avail {
                                                                addr_str.clone()
                                                            } else {
                                                                fit_str_middle_measured(&addr_str, &addr_widths, ell_w, avail, 7).0
                                                            }
                                                        }
                                                        _ => {
                                                            let prefix = format!("{key} · ");
                                                            let prefix_w: f32 = prefix.chars().count() as f32 * mono_adv;
                                                            let addr_widths = width_vec(&addr_str);
                                                            let addr_budget = (avail - prefix_w).max(0.0);
                                                            let addr_full_w: f32 = addr_widths.iter().sum();
                                                            let addr_shown = if addr_full_w <= addr_budget {
                                                                addr_str.clone()
                                                            } else {
                                                                fit_str_middle_measured(&addr_str, &addr_widths, ell_w, addr_budget, 7).0
                                                            };
                                                            format!("{prefix}{addr_shown}")
                                                        }
                                                    };
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(address_line)
                                                                .font(mono_font)
                                                                .color(p.text_muted),
                                                        )
                                                        .truncate()
                                                        .show_tooltip_when_elided(false),
                                                    )
                                                    .on_hover_text(hover_text);
                                                },
                                            );
                                        }
                                        2 => {
                                            render_cell_vstack(
                                                ui,
                                                cell_rect,
                                                Align::LEFT,
                                                34.0,
                                                |ui| {
                                                    if frozen {
                                                        pill_badge(ui, p, "Frozen", p.cyan);
                                                    } else if !s.mature {
                                                        pill_badge(
                                                            ui,
                                                            p,
                                                            &format!("Maturing {confs}/{maturity}"),
                                                            p.warning,
                                                        );
                                                    } else if pending {
                                                        pill_badge(ui, p, "Pending", p.info);
                                                    } else {
                                                        ui.label(
                                                            RichText::new(if s.utxo.is_coinbase {
                                                                "Coinbase"
                                                            } else {
                                                                "Ready"
                                                            })
                                                            .font(FontId::new(
                                                                11.5,
                                                                FontFamily::Proportional,
                                                            ))
                                                            .color(p.text_secondary),
                                                        );
                                                    }
                                                    let (sub_lbl, sub_col) = if frozen && !s.mature
                                                    {
                                                        (
                                                            format!("Maturing {confs}/{maturity}"),
                                                            p.warning,
                                                        )
                                                    } else if frozen && pending {
                                                        (
                                                            format!("Pending spend · {confs} conf"),
                                                            p.info,
                                                        )
                                                    } else {
                                                        (format!("{confs} conf"), p.text_muted)
                                                    };
                                                    ui.label(
                                                        RichText::new(sub_lbl)
                                                            .font(FontId::new(
                                                                10.5,
                                                                FontFamily::Monospace,
                                                            ))
                                                            .color(sub_col),
                                                    );
                                                },
                                            );
                                        }
                                        _ => {
                                            render_cell_vstack(
                                                ui,
                                                cell_rect,
                                                Align::RIGHT,
                                                32.0,
                                                |ui| {
                                                    tabular_xsl_label(
                                                        ui,
                                                        p,
                                                        s.utxo.output.amount,
                                                        None,
                                                        amt_col,
                                                        12.5,
                                                    );
                                                    ui.label(
                                                        RichText::new(format!(
                                                            "{} gr",
                                                            fmt_grains(s.utxo.output.amount)
                                                        ))
                                                        .font(FontId::new(
                                                            10.5,
                                                            FontFamily::Monospace,
                                                        ))
                                                        .color(p.text_muted),
                                                    );
                                                },
                                            );
                                        }
                                    },
                                );

                                if !chk_interacted && resp.clicked() {
                                    next_selected = Some(if is_sel { None } else { Some(op) });
                                }
                            }
                        });
                });
            },
            |app, ui| {
                if let Some(ref s) = selected_coin {
                    let op = s.outpoint;
                    let frozen = frozen_set.contains(&op);
                    let pending = pending_spent.contains(&op);
                    egui::ScrollArea::vertical()
                        .id_salt("coin_inspector_scroll")
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            match app.render_coin_inspector(
                                ui,
                                s,
                                frozen,
                                pending,
                                maturity,
                                next_height,
                                p,
                            ) {
                                CoinInspectorAction::None => {}
                                CoinInspectorAction::Close => {
                                    app.view.selected_coin = None;
                                }
                                CoinInspectorAction::MutatedWallet {
                                    msg,
                                    jump_to_send: jts,
                                } => {
                                    wallet_mutated = true;
                                    status_msg = Some(msg);
                                    if jts {
                                        jump_to_send = true;
                                    }
                                }
                            }
                        });
                }
            },
        );

        if let Some(sel) = next_selected {
            self.view.selected_coin = sel;
        }
        if wallet_mutated {
            self.save_active_wallet();
            self.mark_wallet_dirty();
            if let Some(msg) = status_msg {
                self.set_ok(msg);
            }
        }
        if jump_to_send {
            self.tab = Tab::Send;
        }
    }

    // ------------------------------------------------------------ tab: send

    fn render_pocket_toggle(ui: &mut Ui, p: &Palette, pocket: &mut MoneyPocket) {
        prominent_toggle(
            ui,
            p,
            pocket,
            &[
                ToggleSegment {
                    value: MoneyPocket::Spending,
                    title: "Spending",
                    subtitle: "Instant eCash",
                    icon: Icon::Bolt,
                    accent: p.accent,
                },
                ToggleSegment {
                    value: MoneyPocket::Saving,
                    title: "Saving",
                    subtitle: "On-chain",
                    icon: Icon::Coins,
                    accent: p.info,
                },
            ],
            520.0,
        );
        ui.add_space(14.0);
    }

    /// Apply a scanned QR or one-click pasted payload to the on-chain Send (Saving) form.
    /// Returns `true` if a valid address (and optional `?amount=`) was accepted.
    pub(crate) fn apply_chain_send_qr_or_paste(&mut self, raw: &str, from_camera: bool) -> bool {
        match parse_chain_payment_qr(raw, self.network) {
            Ok(parsed) => {
                self.view.send_to = parsed.address;
                let amt_note = if let Some(amt_str) = parsed.amount_input {
                    self.view.send_amount = amt_str.clone();
                    self.view.send_max = false;
                    Some(amt_str)
                } else {
                    None
                };
                self.view.send_scanned_wrong_type = None;
                if from_camera {
                    self.view.send_qr_scanner.stop();
                } else {
                    self.view.send_qr_scanner.notice = None;
                }
                let verb = if from_camera { "Scanned" } else { "Pasted" };
                match amt_note {
                    Some(a) => self.set_ok(format!(
                        "{verb} recipient address & amount ({a} {TICKER}) ✓"
                    )),
                    None => self.set_ok(format!("{verb} recipient address ✓")),
                }
                true
            }
            Err(err) => {
                if from_camera {
                    self.view.send_qr_scanner.notice = Some(err.user_message());
                    self.view.send_scanned_wrong_type = Some(err);
                } else {
                    match err {
                        ChainQrError::Empty => {}
                        ChainQrError::IsEcashToken(_)
                        | ChainQrError::IsAnimatedQrChunk
                        | ChainQrError::IsEcashRequest(_)
                        | ChainQrError::IsMultisigPayload => {
                            self.set_err(err.user_message());
                        }
                        _ => {
                            // Keep raw pasted text visible in the box so user can see/edit it, while surfacing the error.
                            self.view.send_to = raw.trim().to_string();
                            self.set_err(err.user_message());
                        }
                    }
                }
                false
            }
        }
    }

    pub(crate) fn tab_send(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        Self::render_pocket_toggle(ui, p, &mut self.ecash.send_pocket);
        if self.ecash.send_pocket == MoneyPocket::Spending {
            self.render_send_spending(ui, p);
            return;
        }
        if !self.is_wallet_open() {
            self.render_wallet_required_empty(
                ui,
                p,
                "Open a wallet to construct and broadcast transactions.",
            );
            return;
        }

        // Fulfill one-click Paste button via egui::Event::Paste (bounded timeout so empty clipboard never lingers)
        if let Some(ts) = self.view.send_awaiting_paste {
            if ts.elapsed() > Duration::from_secs(1) {
                self.view.send_awaiting_paste = None;
            } else {
                let pasted = ui.input(|i| {
                    i.events.iter().find_map(|e| {
                        if let egui::Event::Paste(text) = e {
                            Some(text.clone())
                        } else {
                            None
                        }
                    })
                });
                if let Some(text) = pasted {
                    self.view.send_awaiting_paste = None;
                    self.apply_chain_send_qr_or_paste(&text, false);
                }
            }
        }

        // Poll active webcam QR scanner for recipient address / `scruple:<addr>?amount=...` payment QR
        // (`accept_chunked = true` so animated eCash tokens or multisig QRs reassemble cleanly for routing)
        if let Some(raw_qr) = self.view.send_qr_scanner.poll_payload(true) {
            self.apply_chain_send_qr_or_paste(&raw_qr, true);
        }

        // Normalize a complete `scruple:<addr>[?amount=...]` URI pasted directly into the input via Ctrl+V
        if let Some(parsed) = maybe_extract_chain_uri_input(&self.view.send_to, self.network) {
            self.view.send_to = parsed.address;
            if let Some(amt_str) = parsed.amount_input {
                self.view.send_amount = amt_str.clone();
                self.view.send_max = false;
                self.set_ok(format!("Parsed payment link ({amt_str} {TICKER}) ✓"));
            } else {
                self.set_ok("Parsed Scruple payment link ✓");
            }
        }

        let presets = snap.fee_presets;
        let spendable_unfrozen = snap.wallet_balance.map(|b| b.spendable).unwrap_or(0);
        let parsed_recipient_net =
            parse_address_for_network(self.view.send_to.trim(), self.network);
        let parsed_recipient: Result<(u8, Hash32), String> = parsed_recipient_net
            .as_ref()
            .map(|&(v, h, _)| (v, h))
            .map_err(Clone::clone);

        let (preview_ver, preview_hash) = match &parsed_recipient {
            Ok((v, h)) => (*v, *h),
            Err(_) => (ADDR_VERSION_SQISIGN_L1, [0u8; 32]),
        };

        egui::ScrollArea::vertical()
            .id_salt("send_tab_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                let two_col = ui.available_width() >= 780.0;
                if two_col {
                    let avail = ui.available_width();
                    let gap = 16.0;
                    let left_w = (avail - gap) * 0.58;
                    let right_w = avail - gap - left_w;

                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        ui.allocate_ui_with_layout(
                            Vec2::new(left_w, 0.0),
                            Layout::top_down(Align::LEFT),
                            |ui| {
                                ui.set_min_width(left_w);
                                ui.set_max_width(left_w);
                                self.render_send_form(
                                    ui,
                                    snap,
                                    p,
                                    &parsed_recipient_net,
                                    spendable_unfrozen,
                                    presets,
                                );
                            },
                        );

                        let preview_res = self.build_send_preview(snap, preview_ver, preview_hash);
                        ui.allocate_ui_with_layout(
                            Vec2::new(right_w, 0.0),
                            Layout::top_down(Align::LEFT),
                            |ui| {
                                ui.set_min_width(right_w);
                                ui.set_max_width(right_w);
                                self.render_send_receipt(ui, p, parsed_recipient, preview_res);
                            },
                        );
                    });
                } else {
                    self.render_send_form(
                        ui,
                        snap,
                        p,
                        &parsed_recipient_net,
                        spendable_unfrozen,
                        presets,
                    );
                    ui.add_space(14.0);
                    let preview_res = self.build_send_preview(snap, preview_ver, preview_hash);
                    self.render_send_receipt(ui, p, parsed_recipient, preview_res);
                }
                ui.add_space(16.0);
            });
    }

    fn render_send_form(
        &mut self,
        ui: &mut Ui,
        snap: &UiSnapshot,
        p: &Palette,
        parsed_recipient: &Result<(u8, Hash32, bool), String>,
        spendable_unfrozen: u64,
        presets: crate::fees::FeeRatePresets,
    ) {
        card(ui, p, |ui| {
            ui.spacing_mut().item_spacing.y = 14.0;

            // Recipient field + Paste + Live Camera QR Scanner
            let mut open_url: Option<String> = None;
            let mut toggle_cam = false;
            let mut switch_to_receive_ecash: Option<Option<zeroize::Zeroizing<String>>> = None;
            let mut switch_to_send_ecash: Option<crate::qr_uri::ParsedEcashRequest> = None;

            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 6.0;
                ui.horizontal(|ui| {
                    card_eyebrow(ui, p, "Recipient Address");
                    ui.with_layout(
                        Layout::right_to_left(Align::Center),
                        |ui| match parsed_recipient {
                            Ok((v, hash, is_legacy)) => {
                                let bech_addr = format_address_bech32m(self.network, *v, hash);
                                let url = explorer::address_url(self.network, &bech_addr);
                                let tip = explorer::explorer_tooltip(
                                    "recipient address",
                                    &url,
                                    self.network,
                                );
                                if icon_button(ui, p, Icon::ExternalLink, 22.0, &tip).clicked() {
                                    open_url = Some(url);
                                }
                                if *is_legacy {
                                    let lbl = if *v == ADDR_VERSION_MULTISIG_SQISIGN_L1 {
                                        "Multisig Vault · Legacy"
                                    } else {
                                        "Single-Sig · Legacy"
                                    };
                                    pill_badge(ui, p, lbl, p.warning);
                                } else if *v == ADDR_VERSION_SQISIGN_L1 {
                                    pill_badge(ui, p, "Single-Sig", p.success);
                                } else if *v == ADDR_VERSION_MULTISIG_SQISIGN_L1 {
                                    pill_badge(ui, p, "Multisig Vault", p.info);
                                } else {
                                    pill_badge(ui, p, "Valid Address", p.success);
                                }
                            }
                            Err(e) if !self.view.send_to.trim().is_empty() => {
                                let lbl = if e.contains("address network mismatch") {
                                    "Wrong Network"
                                } else {
                                    "Invalid Address"
                                };
                                pill_badge(ui, p, lbl, p.danger);
                            }
                            Err(_) => {}
                        },
                    );
                });

                let hrp_hint = match self.network {
                    scruple::params::Network::Testnet => "txsl1… or scruple:… payment link",
                    scruple::params::Network::Devnet => "dxsl1… or scruple:… payment link",
                    scruple::params::Network::Mainnet => "xsl1… or scruple:… payment link",
                };
                ui.add(
                    egui::TextEdit::singleline(&mut self.view.send_to)
                        .font(FontId::new(13.0, FontFamily::Monospace))
                        .hint_text(hrp_hint)
                        .margin(Margin::symmetric(12, 9))
                        .desired_width(f32::INFINITY),
                );

                if let Ok((_, _, true)) = parsed_recipient {
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "Legacy address format (no typo checksum) — sending is supported, double-check carefully.",
                            )
                            .font(FontId::new(11.5, FontFamily::Proportional))
                            .color(p.warning),
                        )
                        .wrap(),
                    );
                } else if let Err(e) = parsed_recipient {
                    if !self.view.send_to.trim().is_empty()
                        && e.contains("address network mismatch")
                    {
                        ui.add(
                            egui::Label::new(
                                RichText::new(e)
                                    .font(FontId::new(11.5, FontFamily::Proportional))
                                    .color(p.danger),
                            )
                            .wrap(),
                        );
                    }
                }

                // Inline Paste + Scan QR + Clear controls
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                    if small_pill_button(ui, p, "Paste", Some(Icon::Copy), None)
                        .on_hover_text("Paste an address or scruple:<addr>?amount=... payment link")
                        .clicked()
                    {
                        self.view.send_awaiting_paste = Some(Instant::now());
                        ui.ctx()
                            .send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                    }
                    if is_webcam_supported() {
                        let cam_on = self.view.send_qr_scanner.is_active();
                        if small_pill_button(
                            ui,
                            p,
                            if cam_on { "Stop Camera" } else { "Scan QR" },
                            Some(Icon::Qr),
                            Some(if cam_on { p.danger } else { p.accent }),
                        )
                        .on_hover_text(
                            "Scan a Scruple address or scruple:<addr>?amount=... payment QR with your camera",
                        )
                        .clicked()
                        {
                            toggle_cam = true;
                        }
                    }
                    if !self.view.send_to.trim().is_empty()
                        && small_pill_button(ui, p, "Clear", Some(Icon::Close), None).clicked()
                    {
                        self.view.send_to.clear();
                    }
                });

                if self.view.send_qr_scanner.is_visible() {
                    render_inline_webcam_scanner(
                        ui,
                        p,
                        &mut self.view.send_qr_scanner,
                        "chain_send_qr",
                        "Hold a Scruple address or payment request QR 6–12 inches from the camera. Closes automatically once scanned.",
                    );
                    if let Some(wrong) = self.view.send_scanned_wrong_type.clone() {
                        match wrong {
                            ChainQrError::IsEcashToken(tok)
                                if small_pill_button(
                                    ui,
                                    p,
                                    "Switch to Receive → Spending",
                                    Some(Icon::Bolt),
                                    Some(p.accent),
                                )
                                .clicked() =>
                            {
                                switch_to_receive_ecash = Some(Some(tok));
                            }
                            ChainQrError::IsAnimatedQrChunk
                                if small_pill_button(
                                    ui,
                                    p,
                                    "Switch to Receive → Spending",
                                    Some(Icon::Bolt),
                                    Some(p.accent),
                                )
                                .clicked() =>
                            {
                                switch_to_receive_ecash = Some(None);
                            }
                            ChainQrError::IsEcashRequest(req)
                                if small_pill_button(
                                    ui,
                                    p,
                                    "Switch to Send → Spending",
                                    Some(Icon::Bolt),
                                    Some(p.accent),
                                )
                                .clicked() =>
                            {
                                switch_to_send_ecash = Some(req);
                            }
                            _ => {}
                        }
                    }
                }
            });

            if let Some(url) = open_url {
                self.open_explorer_url(&url);
            }
            if toggle_cam {
                if self.view.send_qr_scanner.is_active() {
                    self.view.send_qr_scanner.stop();
                    self.view.send_scanned_wrong_type = None;
                } else {
                    self.stop_all_webcams();
                    self.view.send_qr_scanner.start(Some(ui.ctx().clone()));
                }
            }
            if let Some(opt_tok) = switch_to_receive_ecash {
                self.stop_all_webcams();
                self.ecash.receive_pocket = MoneyPocket::Spending;
                self.tab = Tab::Receive;
                if let Some(tok) = opt_tok {
                    self.apply_receive_ecash_qr(tok.as_str());
                }
            } else if let Some(req) = switch_to_send_ecash {
                self.stop_all_webcams();
                self.apply_ecash_payment_request(&req);
                self.ecash.send_pocket = MoneyPocket::Spending;
                self.tab = Tab::Send;
            }

            // Amount field
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 6.0;
                ui.horizontal(|ui| {
                    card_eyebrow(ui, p, &format!("Amount ({SYMBOL} {TICKER})"));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        scruple_label(
                            ui,
                            p,
                            &format!("Spendable: {}", fmt_xsl_sym(spendable_unfrozen)),
                            FontId::new(11.5, FontFamily::Monospace),
                            p.text_muted,
                        );
                    });
                });
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    let field_w = (ui.available_width() - 108.0).max(140.0);
                    let amt_resp = ui.add(
                        egui::TextEdit::singleline(&mut self.view.send_amount)
                            .font(FontId::new(17.0, FontFamily::Monospace))
                            .hint_text(if self.view.send_max {
                                "Sweeping Max (0 change)"
                            } else {
                                "0.00"
                            })
                            .margin(Margin::symmetric(12, 8))
                            .desired_width(field_w),
                    );
                    if amt_resp.changed() && self.view.send_max {
                        self.view.send_max = false;
                    }
                    if action_button(
                        ui,
                        p,
                        if self.view.send_max { "Max ✓" } else { "Send Max" },
                        None,
                        if self.view.send_max {
                            ButtonTone::Primary
                        } else {
                            ButtonTone::Secondary
                        },
                        true,
                        false,
                    )
                    .on_hover_text(
                        "Sweep all selected coins (or all mature unfrozen coins) minus exact fee with zero change",
                    )
                    .clicked()
                    {
                        self.view.send_max = !self.view.send_max;
                        if self.view.send_max {
                            self.view.send_amount.clear();
                        }
                    }
                });
            });

            hairline(ui, p);

            // Fee rate tier cards + slider
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 8.0;
                ui.horizontal(|ui| {
                    card_eyebrow(ui, p, "Network Fee Rate");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let mp_note = if presets.mempool_txs > 0 {
                            format!("Live from {} mempool tx(s)", presets.mempool_txs)
                        } else {
                            "Mempool quiet · min relay 1 gr/B".into()
                        };
                        ui.label(
                            RichText::new(mp_note)
                                .font(FontId::new(11.0, FontFamily::Proportional))
                                .color(p.text_muted),
                        );
                    });
                });

                let tiers = [
                    ("Economy", presets.min, "Lowest fee"),
                    ("Normal", presets.normal, "Next blocks"),
                    ("Priority", presets.priority, "Fastest"),
                ];
                let gap = 8.0;
                let tier_w = ((ui.available_width() - gap * 2.0) / 3.0).max(95.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    for (name, rate, desc) in tiers {
                        let selected = self.view.send_fee_rate == rate;
                        let (rect, resp) =
                            ui.allocate_exact_size(Vec2::new(tier_w, 56.0), Sense::click());
                        let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
                        let fill = if selected {
                            p.accent_tint
                        } else if resp.hovered() {
                            p.bg_hover
                        } else {
                            p.bg_inset
                        };
                        let stroke = if selected {
                            Stroke::new(1.5, p.accent)
                        } else {
                            Stroke::new(1.0, p.border_subtle)
                        };
                        ui.painter().rect(
                            rect,
                            CornerRadius::same(9),
                            fill,
                            stroke,
                            egui::StrokeKind::Inside,
                        );
                        ui.painter().text(
                            Pos2::new(rect.min.x + 11.0, rect.min.y + 15.0),
                            egui::Align2::LEFT_CENTER,
                            name,
                            FontId::new(12.0, font_semibold()),
                            if selected { p.accent } else { p.text_primary },
                        );
                        ui.painter().text(
                            Pos2::new(rect.min.x + 11.0, rect.min.y + 33.0),
                            egui::Align2::LEFT_CENTER,
                            format!("{rate} gr/B"),
                            FontId::new(13.0, FontFamily::Monospace),
                            p.text_primary,
                        );
                        ui.painter().text(
                            Pos2::new(rect.max.x - 10.0, rect.min.y + 15.0),
                            egui::Align2::RIGHT_CENTER,
                            desc,
                            FontId::new(10.0, FontFamily::Proportional),
                            p.text_muted,
                        );
                        if resp.clicked() {
                            self.view.send_fee_rate = rate;
                            self.view.send_fee_rate_text = rate.to_string();
                        }
                    }
                });

                ui.horizontal(|ui| {
                    let slider_max = 50u64.max(presets.priority.saturating_mul(2));
                    let mut slider_val = self
                        .view
                        .send_fee_rate
                        .clamp(MIN_RELAY_FEE_PER_BYTE, slider_max);
                    if ui
                        .add(
                            egui::Slider::new(&mut slider_val, MIN_RELAY_FEE_PER_BYTE..=slider_max)
                                .suffix(" gr/B"),
                        )
                        .changed()
                    {
                        self.view.send_fee_rate = slider_val;
                        self.view.send_fee_rate_text = slider_val.to_string();
                    }
                    ui.label(
                        RichText::new("Exact:")
                            .font(FontId::new(11.5, FontFamily::Proportional))
                            .color(p.text_muted),
                    );
                    let exact_resp = ui.add(
                        egui::TextEdit::singleline(&mut self.view.send_fee_rate_text)
                            .font(FontId::new(12.5, FontFamily::Monospace))
                            .desired_width(64.0),
                    );
                    if exact_resp.changed() {
                        if let Ok(v) = self.view.send_fee_rate_text.trim().parse::<u64>() {
                            self.view.send_fee_rate = v.max(MIN_RELAY_FEE_PER_BYTE);
                        }
                    }
                    if exact_resp.lost_focus() {
                        let clamped = self
                            .view
                            .send_fee_rate_text
                            .trim()
                            .parse::<u64>()
                            .unwrap_or(MIN_RELAY_FEE_PER_BYTE)
                            .max(MIN_RELAY_FEE_PER_BYTE);
                        self.view.send_fee_rate = clamped;
                        self.view.send_fee_rate_text = clamped.to_string();
                    }
                });
            });

            hairline(ui, p);

            // Coin control toggle directly on card
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(
                    &mut self.view.use_selected_coins,
                    "Coin control: spend only coins checked in Coins tab",
                );
                if self.view.use_selected_coins {
                    let sel_sum: u64 = snap
                        .utxos
                        .iter()
                        .filter(|s| self.view.selected_coins.contains(&s.outpoint) && s.mature)
                        .map(|s| s.utxo.output.amount)
                        .sum();
                    pill_badge(
                        ui,
                        p,
                        &format!(
                            "{} coin(s) · {}",
                            self.view.selected_coins.len(),
                            fmt_xsl_sym(sel_sum)
                        ),
                        p.info,
                    );
                }
            });
        });
    }

    fn render_send_receipt(
        &mut self,
        ui: &mut Ui,
        p: &Palette,
        parsed_recipient: Result<(u8, Hash32), String>,
        preview_res: Result<
            (
                Vec<(scruple::types::OutPoint, scruple::types::Utxo)>,
                scruple::wallet::TxBuildPreview,
            ),
            String,
        >,
    ) {
        card(ui, p, |ui| {
            ui.horizontal(|ui| {
                card_eyebrow(ui, p, "Transaction Preview");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    pill_badge(ui, p, "Dandelion++", p.accent);
                });
            });
            ui.add_space(10.0);

            match &preview_res {
                Ok((_chosen, preview)) => {
                    ui.spacing_mut().item_spacing.y = 8.0;
                    let kv = |ui: &mut Ui, label: &str, value: String, col: Color32, bold: bool| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(label)
                                    .font(FontId::new(12.5, FontFamily::Proportional))
                                    .color(p.text_secondary),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                scruple_label(
                                    ui,
                                    p,
                                    &value,
                                    FontId::new(
                                        if bold { 13.5 } else { 12.5 },
                                        if bold {
                                            font_bold()
                                        } else {
                                            FontFamily::Monospace
                                        },
                                    ),
                                    col,
                                );
                            });
                        });
                    };

                    kv(
                        ui,
                        "Send Amount",
                        fmt_xsl_sym(preview.send_amount),
                        p.success,
                        true,
                    );
                    hairline(ui, p);
                    kv(
                        ui,
                        "Tx Size",
                        format!(
                            "{} B ({} in → {} out)",
                            preview.exact_bytes, preview.input_count, preview.output_count
                        ),
                        p.text_primary,
                        false,
                    );
                    kv(
                        ui,
                        "Fee Rate",
                        format!("{:.2} gr/B", preview.effective_fee_rate),
                        p.text_primary,
                        false,
                    );
                    kv(
                        ui,
                        "Network Fee",
                        format!(
                            "{} gr ({})",
                            fmt_grains(preview.fee),
                            fmt_xsl_sym(preview.fee)
                        ),
                        p.warning,
                        false,
                    );

                    if preview.change_amount > 0 {
                        kv(
                            ui,
                            "Change (fresh odd HD)",
                            fmt_xsl_sym(preview.change_amount),
                            p.text_secondary,
                            false,
                        );
                    } else if preview.change_absorbed_as_fee > 0 {
                        kv(
                            ui,
                            "Change",
                            format!(
                                "0 ({} gr dust → fee)",
                                fmt_grains(preview.change_absorbed_as_fee)
                            ),
                            p.warning,
                            false,
                        );
                    } else {
                        kv(ui, "Change", "0 (exact sweep)".into(), p.success, false);
                    }

                    hairline(ui, p);
                    kv(
                        ui,
                        "Total Debited",
                        fmt_xsl_sym(preview.send_amount.saturating_add(preview.fee)),
                        p.text_primary,
                        true,
                    );
                }
                Err(e) => {
                    let is_empty_prompt =
                        self.view.send_amount.trim().is_empty() && !self.view.send_max;
                    hairline(ui, p);
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(e)
                            .font(FontId::new(12.5, FontFamily::Proportional))
                            .color(if is_empty_prompt {
                                p.text_muted
                            } else {
                                p.danger
                            }),
                    );
                }
            }

            ui.add_space(14.0);
            let can_review = parsed_recipient.is_ok() && preview_res.is_ok();
            if action_button(
                ui,
                p,
                "Review & Sign Transaction",
                Some(Icon::Send),
                ButtonTone::Primary,
                can_review,
                true,
            )
            .clicked()
            {
                if let (Ok((ver, hash)), Ok((chosen, preview))) = (parsed_recipient, preview_res) {
                    self.dialog = Some(Dialog::ConfirmSend {
                        to: self.view.send_to.trim().to_string(),
                        recipient_version: ver,
                        recipient_hash: hash,
                        selected_utxos: chosen,
                        preview,
                        send_max: self.view.send_max,
                        fee_rate: self.view.send_fee_rate.max(MIN_RELAY_FEE_PER_BYTE),
                        coin_control: self.view.use_selected_coins,
                        verified_step: false,
                    });
                }
            }
            ui.add_space(6.0);
            ui.label(
                RichText::new("Opens 2-step confirmation before signing and relaying via Dandelion++ stem phase.")
                    .font(FontId::new(11.5, FontFamily::Proportional))
                    .color(p.text_muted),
            );
        });
    }

    // ------------------------------------------------------------ tab: receive

    pub(crate) fn tab_receive(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        Self::render_pocket_toggle(ui, p, &mut self.ecash.receive_pocket);
        if self.ecash.receive_pocket == MoneyPocket::Spending {
            self.render_receive_spending(ui, p);
            return;
        }
        if !self.is_wallet_open() {
            self.render_wallet_required_empty(
                ui,
                p,
                "Open a wallet to generate receiving addresses.",
            );
            return;
        }
        let preview = self.receive_hero_preview(snap);
        let hero_even_idx = preview.as_ref().and_then(|(idx, _, _)| *idx);
        let mut derive = false;
        let mut copied: Option<(String, String)> = None;
        let mut qr_modal: Option<(String, Option<String>, Option<u64>)> = None;
        let mut open_url: Option<String> = None;

        let keys_and_labels = {
            let guard = self.active_wallet.lock().unwrap();
            guard
                .as_ref()
                .map(|aw| {
                    (
                        aw.wallet.keys.clone(),
                        aw.wallet.labels.clone(),
                        aw.wallet.next_change_index,
                    )
                })
                .unwrap_or_default()
        };
        let mut addr_stats: HashMap<Hash32, (u64, usize)> = HashMap::new();
        for s in &snap.utxos {
            let e = addr_stats.entry(s.utxo.output.addr_hash).or_insert((0, 0));
            e.0 = e.0.saturating_add(s.utxo.output.amount);
            e.1 += 1;
        }

        egui::ScrollArea::vertical()
            .id_salt("receive_tab_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 14.0;

                // 1. HERO RECEIVE CARD (optional payment request amount QR + click-to-enlarge)
                card(ui, p, |ui| match &preview {
                    Some((idx, display_addr, lbl)) => {
                        let req_trimmed = self.view.recv_request_amount.trim().to_string();
                        let (req_grains, req_err) = if req_trimmed.is_empty() {
                            (None, None)
                        } else {
                            match parse_scruples(&req_trimmed) {
                                Ok(0) => (None, Some("Enter an amount greater than 0.".into())),
                                Ok(g) if g < DUST_FLOOR => (
                                    None,
                                    Some(format!(
                                        "Minimum on-chain amount is {}.",
                                        fmt_xsl_clean(DUST_FLOOR)
                                    )),
                                ),
                                Ok(g) => (Some(g), None),
                                Err(_) => (
                                    None,
                                    Some("Enter a valid XSL number, like 0.5 or 2.".into()),
                                ),
                            }
                        };
                        let qr_payload = format_chain_payment_uri(display_addr, req_grains);
                        let payment_uri_opt = req_grains.map(|_| qr_payload.clone());
                        let addr_url = explorer::address_url(self.network, display_addr);
                        let addr_tip =
                            explorer::explorer_tooltip("address", &addr_url, self.network);

                        const QR_SIZE: f32 = 200.0;
                        // Matches qr_card_clickable outer size (size + outer_pad * 2.0).
                        const QR_COL_W: f32 = QR_SIZE + 20.0;
                        const HERO_GAP: f32 = 22.0;

                        let render_qr_contents =
                            |ui: &mut Ui,
                             qr_size: f32,
                             qr_modal: &mut Option<(String, Option<String>, Option<u64>)>| {
                                ui.spacing_mut().item_spacing.y = 6.0;
                                if qr_card_clickable(
                                    ui,
                                    p,
                                    &qr_payload,
                                    qr_size,
                                    "Click to enlarge QR code",
                                ) {
                                    *qr_modal = Some((
                                        display_addr.clone(),
                                        payment_uri_opt.clone(),
                                        req_grains,
                                    ));
                                }
                                let caption = match req_grains {
                                    Some(g) => format!("Payment request · {}", fmt_xsl_clean(g)),
                                    None => "Click QR to enlarge".into(),
                                };
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(caption)
                                            .font(FontId::new(11.5, FontFamily::Proportional))
                                            .color(if req_grains.is_some() {
                                                p.accent
                                            } else {
                                                p.text_muted
                                            }),
                                    )
                                    .wrap(),
                                );
                            };

                        let mut render_details_col =
                            |ui: &mut Ui,
                             qr_modal: &mut Option<(String, Option<String>, Option<u64>)>| {
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 10.0;
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = Vec2::new(8.0, 4.0);
                                    card_eyebrow(ui, p, "Next Unused Receive Address");
                                    let idx_str = idx
                                        .map(|i| format!("HD #{i} (even)"))
                                        .unwrap_or_else(|| "Non-HD".into());
                                    pill_badge(ui, p, &idx_str, p.accent);
                                });

                                inset_well(ui, p, |ui| {
                                    if explorer_link_wrap(
                                        ui,
                                        p,
                                        display_addr,
                                        FontId::new(13.5, FontFamily::Monospace),
                                        p.text_primary,
                                        &addr_tip,
                                    )
                                    .clicked()
                                    {
                                        open_url = Some(addr_url.clone());
                                    }
                                });

                                if let Some(l) = lbl {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing = Vec2::new(8.0, 4.0);
                                        ui.label(RichText::new("Label:").color(p.text_muted));
                                        pill_badge(ui, p, l, p.info);
                                    });
                                }

                                // Optional request amount input -> dynamically encodes `scruple:<addr>?amount=<xsl>` in the QR
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 4.0;
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                                        ui.label(
                                            RichText::new("Request Amount (optional):")
                                                .font(FontId::new(12.0, font_semibold()))
                                                .color(p.text_secondary),
                                        );
                                        ui.add(
                                            egui::TextEdit::singleline(
                                                &mut self.view.recv_request_amount,
                                            )
                                            .font(FontId::new(13.0, FontFamily::Monospace))
                                            .hint_text("e.g. 0.50 XSL")
                                            .margin(Margin::symmetric(10, 6))
                                            .desired_width(140.0),
                                        );
                                        if !self.view.recv_request_amount.is_empty()
                                            && small_pill_button(
                                                ui,
                                                p,
                                                "Clear",
                                                Some(Icon::Close),
                                                None,
                                            )
                                            .clicked()
                                        {
                                            self.view.recv_request_amount.clear();
                                        }
                                    });
                                    if let Some(err) = &req_err {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(err)
                                                    .font(FontId::new(
                                                        11.5,
                                                        FontFamily::Proportional,
                                                    ))
                                                    .color(p.danger),
                                            )
                                            .wrap(),
                                        );
                                    }
                                });

                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                                    let is_copied = self.was_just_copied(display_addr);
                                    if action_button(
                                        ui,
                                        p,
                                        if is_copied {
                                            "Copied Address"
                                        } else {
                                            "Copy Address"
                                        },
                                        Some(if is_copied { Icon::Check } else { Icon::Copy }),
                                        ButtonTone::Primary,
                                        true,
                                        false,
                                    )
                                    .clicked()
                                    {
                                        copied = Some((
                                            display_addr.clone(),
                                            "Receiving address copied to clipboard.".into(),
                                        ));
                                    }
                                    if let Some(ref uri) = payment_uri_opt {
                                        let uri_copied = self.was_just_copied("recv_payment_uri");
                                        if action_button(
                                            ui,
                                            p,
                                            if uri_copied {
                                                "Copied Link"
                                            } else {
                                                "Copy Payment Link"
                                            },
                                            Some(if uri_copied { Icon::Check } else { Icon::Copy }),
                                            ButtonTone::Secondary,
                                            true,
                                            false,
                                        )
                                        .on_hover_text(uri)
                                        .clicked()
                                        {
                                            copied = Some((
                                                uri.clone(),
                                                "Payment request link copied to clipboard.".into(),
                                            ));
                                            self.mark_copied("recv_payment_uri");
                                        }
                                    }
                                    if action_button(
                                        ui,
                                        p,
                                        "Enlarge QR",
                                        Some(Icon::Qr),
                                        ButtonTone::Secondary,
                                        true,
                                        false,
                                    )
                                    .clicked()
                                    {
                                        *qr_modal = Some((
                                            display_addr.clone(),
                                            payment_uri_opt.clone(),
                                            req_grains,
                                        ));
                                    }
                                    if action_button(
                                        ui,
                                        p,
                                        "Derive Fresh Address",
                                        Some(Icon::Plus),
                                        ButtonTone::Secondary,
                                        true,
                                        false,
                                    )
                                    .on_hover_text(
                                        "Derive a fresh even HD receiving address (skips already-used indices)",
                                    )
                                    .clicked()
                                    {
                                        derive = true;
                                    }
                                    if action_button(
                                        ui,
                                        p,
                                        "Explorer",
                                        Some(Icon::ExternalLink),
                                        ButtonTone::Secondary,
                                        true,
                                        false,
                                    )
                                    .on_hover_text(&addr_tip)
                                    .clicked()
                                    {
                                        open_url = Some(addr_url.clone());
                                    }
                                });

                                ui.add(
                                    egui::Label::new(
                                        RichText::new(
                                            "Share this SQIsign-L1 address or QR code to receive XSL. Add an optional amount to generate a scruple: payment request QR.",
                                        )
                                        .font(FontId::new(12.0, FontFamily::Proportional))
                                        .color(p.text_muted),
                                    )
                                    .wrap(),
                                );
                            });
                        };

                        let avail = ui.available_width();
                        if avail >= 600.0 {
                            let details_w = (avail - QR_COL_W - HERO_GAP).max(200.0);
                            ui.horizontal_top(|ui| {
                                ui.spacing_mut().item_spacing.x = HERO_GAP;
                                ui.allocate_ui_with_layout(
                                    Vec2::new(QR_COL_W, 0.0),
                                    Layout::top_down(Align::Center),
                                    |ui| {
                                        ui.set_min_width(QR_COL_W);
                                        ui.set_max_width(QR_COL_W);
                                        render_qr_contents(ui, QR_SIZE, &mut qr_modal);
                                    },
                                );
                                ui.allocate_ui_with_layout(
                                    Vec2::new(details_w, 0.0),
                                    Layout::top_down(Align::LEFT),
                                    |ui| {
                                        ui.set_min_width(details_w);
                                        ui.set_max_width(details_w);
                                        render_details_col(ui, &mut qr_modal);
                                    },
                                );
                            });
                        } else {
                            let stacked_qr_size = QR_SIZE.min((avail - 20.0).max(120.0));
                            ui.vertical_centered(|ui| {
                                render_qr_contents(ui, stacked_qr_size, &mut qr_modal);
                            });
                            ui.add_space(10.0);
                            render_details_col(ui, &mut qr_modal);
                        }
                    }
                    None => {
                        ui.vertical_centered(|ui| {
                            ui.label(RichText::new("No addresses derived yet.").color(p.text_secondary));
                            ui.add_space(8.0);
                            if action_button(
                                ui,
                                p,
                                "Derive First Address",
                                Some(Icon::Plus),
                                ButtonTone::Primary,
                                true,
                                false,
                            )
                            .clicked()
                            {
                                derive = true;
                            }
                        });
                    }
                });

                // 2. RECENT ADDRESSES CARD
                compact_card(ui, p, |ui| {
                    ui.horizontal(|ui| {
                        card_eyebrow(ui, p, "Recent Addresses");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.checkbox(
                                &mut self.view.recv_show_change,
                                "Show change addresses (odd HD)",
                            );
                        });
                    });
                    ui.add_space(10.0);

                    let inner_w = (ui.available_width() - LEDGER_PAD_X * 2.0 - 4.0).max(460.0);
                    let (tracks, total_w) = resolve_tracks(
                        inner_w,
                        LEDGER_COL_GAP,
                        &[
                            (ColSpec::Fixed(72.0), Align::LEFT),
                            (ColSpec::Flex(1.0, 210.0), Align::LEFT),
                            (ColSpec::Fixed(188.0), Align::RIGHT),
                        ],
                    );

                    egui::ScrollArea::horizontal()
                        .id_salt("recv_recent_hscroll")
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            render_locked_header(
                                ui,
                                p,
                                &tracks,
                                &["Path", "Label & Address", "Balance & Actions"],
                                total_w,
                            );

                            for k in keys_and_labels
                                .0
                                .iter()
                                .filter(|k| {
                                    let is_chg = k.is_change();
                                    if is_chg && !self.view.recv_show_change {
                                        return false;
                                    }
                                    let h = k.addr_hash_or_zero();
                                    let has_bal =
                                        addr_stats.get(&h).is_some_and(|(bal, _)| *bal > 0);
                                    let is_used = has_bal || snap.used_addr_hashes.contains(&h);
                                    if is_used {
                                        return true;
                                    }
                                    if lookup_address_label(
                                        &keys_and_labels.1,
                                        self.network,
                                        &k.address,
                                    )
                                    .is_some()
                                    {
                                        return true;
                                    }
                                    match k.index {
                                        None => true,
                                        Some(i) if !is_chg => {
                                            hero_even_idx.is_none_or(|hero| i <= hero)
                                        }
                                        Some(i) => i < keys_and_labels.2,
                                    }
                                })
                                .rev()
                                .take(15)
                            {
                                let (bal, _) = addr_stats
                                    .get(&k.addr_hash_or_zero())
                                    .copied()
                                    .unwrap_or((0, 0));
                                let idx_str = k
                                    .index
                                    .map(|i| format!("#{i}"))
                                    .unwrap_or_else(|| "non-HD".into());
                                let is_chg = k.is_change();
                                let lbl_txt = lookup_address_label(
                                    &keys_and_labels.1,
                                    self.network,
                                    &k.address,
                                )
                                .unwrap_or("");
                                let display_address = self.receive_key_display(k);
                                let is_copied = self.was_just_copied(&display_address);
                                let row_url = explorer::address_url(self.network, &display_address);
                                let row_tip = explorer::explorer_tooltip(
                                    "address",
                                    &row_url,
                                    self.network,
                                );

                                render_locked_row(
                                    ui,
                                    p,
                                    54.0,
                                    total_w,
                                    false,
                                    false,
                                    &tracks,
                                    |col_idx, ui, cell_rect| match col_idx {
                                        0 => {
                                            render_cell_vstack(ui, cell_rect, Align::LEFT, 31.0, |ui| {
                                                ui.label(
                                                    RichText::new(idx_str.as_str())
                                                        .font(FontId::new(12.5, FontFamily::Monospace))
                                                        .color(p.text_primary),
                                                );
                                                ui.label(
                                                    RichText::new(if is_chg {
                                                        "Change"
                                                    } else {
                                                        "Receive"
                                                    })
                                                    .font(FontId::new(10.5, font_semibold()))
                                                    .color(if is_chg {
                                                        p.warning
                                                    } else {
                                                        p.text_muted
                                                    }),
                                                );
                                            });
                                        }
                                        1 => {
                                            render_cell_vstack(ui, cell_rect, Align::LEFT, 34.0, |ui| {
                                                let title = if lbl_txt.is_empty() {
                                                    if is_chg {
                                                        "Internal change address"
                                                    } else {
                                                        "Receiving address"
                                                    }
                                                } else {
                                                    lbl_txt
                                                };
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(title)
                                                            .font(FontId::new(12.5, font_semibold()))
                                                            .color(if lbl_txt.is_empty() {
                                                                p.text_muted
                                                            } else {
                                                                p.text_primary
                                                            }),
                                                    )
                                                    .truncate(),
                                                );
                                                let shown_addr = fit_str_middle(
                                                    &display_address,
                                                    (cell_rect.width() - 18.0).max(95.0),
                                                    7.0,
                                                    9,
                                                );
                                                if explorer_link(
                                                    ui,
                                                    p,
                                                    &shown_addr,
                                                    FontId::new(11.0, FontFamily::Monospace),
                                                    p.text_secondary,
                                                    &row_tip,
                                                )
                                                .clicked()
                                                {
                                                    open_url = Some(row_url.clone());
                                                }
                                            });
                                        }
                                        _ => {
                                            render_cell_vstack(ui, cell_rect, Align::RIGHT, 38.0, |ui| {
                                                tabular_xsl_label(
                                                    ui,
                                                    p,
                                                    bal,
                                                    None,
                                                    if bal > 0 { p.success } else { p.text_muted },
                                                    12.5,
                                                );
                                                let (btn_row_rect, _) = ui.allocate_exact_size(
                                                    Vec2::new(cell_rect.width(), 20.0),
                                                    Sense::hover(),
                                                );
                                                let mut btn_ui = ui.new_child(
                                                    egui::UiBuilder::new()
                                                        .max_rect(btn_row_rect)
                                                        .layout(Layout::right_to_left(Align::Center)),
                                                );
                                                btn_ui.spacing_mut().item_spacing.x = 6.0;
                                                if icon_button(
                                                    &mut btn_ui,
                                                    p,
                                                    Icon::Qr,
                                                    20.0,
                                                    "Show QR code",
                                                )
                                                .clicked()
                                                {
                                                    qr_modal = Some((
                                                        display_address.clone(),
                                                        None,
                                                        None,
                                                    ));
                                                }
                                                if icon_button(
                                                    &mut btn_ui,
                                                    p,
                                                    if is_copied {
                                                        Icon::Check
                                                    } else {
                                                        Icon::Copy
                                                    },
                                                    20.0,
                                                    if is_copied {
                                                        "Copied!"
                                                    } else {
                                                        "Copy address"
                                                    },
                                                )
                                                .clicked()
                                                {
                                                    copied = Some((
                                                        display_address.clone(),
                                                        "Receiving address copied to clipboard."
                                                            .into(),
                                                    ));
                                                }
                                            });
                                        }
                                    },
                                );
                            }
                        });
                });
                ui.add_space(16.0);
            });

        if let Some((text, toast)) = copied {
            ui.ctx().copy_text(text.clone());
            self.mark_copied(&text);
            self.set_ok(toast);
        }
        if let Some((address, payment_uri, amount_grains)) = qr_modal {
            self.dialog = Some(Dialog::Qr {
                address,
                payment_uri,
                amount_grains,
            });
        }
        if let Some(url) = open_url {
            self.open_explorer_url(&url);
        }
        if derive {
            self.derive_next_receive(&snap.used_addr_hashes);
        }
    }

    // ------------------------------------------------------------ tab: node & peers

    pub(crate) fn tab_node(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        egui::ScrollArea::vertical()
            .id_salt("node_tab_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 14.0;

                // 1. TOP KPI STRIP
                let height_val = format!("#{}", snap.height);
                let height_sub = format!("headers #{}", snap.header_height);
                let peers_val = format!("{}", snap.peer_infos.len());
                let peers_sub = format!("{} known in book", snap.known_peers.len());
                let mempool_val = format!("{} txs", snap.mempool_len);
                let mempool_sub = format!(
                    "{:.1} KB / {} MB",
                    snap.mempool_bytes as f64 / 1024.0,
                    MAX_MEMPOOL_BYTES / 1_000_000
                );
                let utxo_val = format!("{}", snap.utxo_count);
                let utxo_sub = format!("target 0x{:08x}", snap.target_bits);

                metric_tile_grid(
                    ui,
                    p,
                    &[
                        MetricTile {
                            title: "Chain Height",
                            value: &height_val,
                            subtitle: Some(&height_sub),
                            accent: p.accent,
                        },
                        MetricTile {
                            title: "Active Peers",
                            value: &peers_val,
                            subtitle: Some(&peers_sub),
                            accent: if snap.peer_infos.is_empty() {
                                p.warning
                            } else {
                                p.success
                            },
                        },
                        MetricTile {
                            title: "Mempool",
                            value: &mempool_val,
                            subtitle: Some(&mempool_sub),
                            accent: p.info,
                        },
                        MetricTile {
                            title: "UTXO Set",
                            value: &utxo_val,
                            subtitle: Some(&utxo_sub),
                            accent: p.cyan,
                        },
                    ],
                    155.0,
                );

                match self.node_sub_view {
                    NodeSubView::Peers => {
                        self.render_active_p2p_sessions_card(ui, snap, p);
                        if !snap.ban_list.is_empty() {
                            self.render_banned_peers_card(ui, snap, p);
                        }
                    }
                    NodeSubView::PeerBook => {
                        self.render_known_peer_book_card(ui, snap, p);
                    }
                    NodeSubView::BlocksMempool => {
                        self.render_node_blocks_mempool(ui, snap, p);
                    }
                    NodeSubView::Consensus => {
                        self.render_node_consensus(ui, snap, p);
                    }
                }

                ui.add_space(16.0);
            });
    }

    pub(crate) fn render_active_p2p_sessions_card(
        &mut self,
        ui: &mut Ui,
        snap: &UiSnapshot,
        p: &Palette,
    ) -> Option<f32> {
        let mut rendered_w = None;
        let default_port = NetworkParams::for_network(self.network).default_p2p_port;

        card(ui, p, |ui| {
            toolbar_row(
                ui,
                30.0,
                340.0,
                |ui| {
                    card_eyebrow(ui, p, "Active P2P Sessions");
                    pill_badge(
                        ui,
                        p,
                        &format!("{} active", snap.peer_infos.len()),
                        if snap.peer_infos.is_empty() {
                            p.text_muted
                        } else {
                            p.success
                        },
                    );
                    pill_badge(
                        ui,
                        p,
                        &format!("Dandelion++ stem: {}", snap.dandelion_stem_len),
                        p.accent,
                    );
                },
                |ui| {
                    if action_button(
                        ui,
                        p,
                        "Connect & Sync",
                        Some(Icon::Plus),
                        ButtonTone::Primary,
                        !self.new_peer.trim().is_empty(),
                        false,
                    )
                    .clicked()
                    {
                        let peer = self.new_peer.trim().to_string();
                        if !peer.is_empty() {
                            match self.ctx.add_peer(&peer) {
                                Ok(()) => {
                                    self.set_ok(format!("Connecting & syncing with {peer}…"));
                                    self.new_peer.clear();
                                }
                                Err(e) => self.set_err(e),
                            }
                        }
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_peer)
                            .font(FontId::new(12.5, FontFamily::Monospace))
                            .hint_text(format!("127.0.0.1:{default_port}"))
                            .desired_width(190.0),
                    );
                },
            );

            ui.add_space(10.0);

            if snap.peer_infos.is_empty() {
                ui.label(
                    RichText::new("No active persistent sessions yet. Add a peer endpoint above or switch to the Peer Book tab to dial saved peers.")
                        .font(FontId::new(12.0, FontFamily::Proportional))
                        .color(p.text_muted),
                );
                return;
            }

            let inner_w = (ui.available_width() - LEDGER_PAD_X * 2.0 - 2.0).max(260.0);
            let wide = inner_w >= 720.0;
            let specs: Vec<(ColSpec, Align)> = if wide {
                vec![
                    (ColSpec::Flex(1.0, 220.0), Align::LEFT),
                    (ColSpec::Fixed(92.0), Align::LEFT),
                    (ColSpec::Fixed(96.0), Align::RIGHT),
                    (ColSpec::Fixed(116.0), Align::RIGHT),
                    (ColSpec::Fixed(88.0), Align::RIGHT),
                    (ColSpec::Fixed(88.0), Align::RIGHT),
                ]
            } else {
                vec![
                    (ColSpec::Flex(1.0, 150.0), Align::LEFT),
                    (ColSpec::Fixed(98.0), Align::LEFT),
                    (ColSpec::Fixed(96.0), Align::RIGHT),
                    (ColSpec::Fixed(78.0), Align::RIGHT),
                ]
            };
            let (tracks, total_w) = resolve_tracks(inner_w, LEDGER_COL_GAP, &specs);
            rendered_w = Some(total_w);

            render_ledger_viewport(ui, "node_active_sessions_ledger", total_w, |ui| {
                if wide {
                    render_locked_header(
                        ui,
                        p,
                        &tracks,
                        &[
                            "Peer Endpoint",
                            "Direction",
                            "Best Height",
                            "Latency",
                            "Uptime",
                            "Action",
                        ],
                        total_w,
                    );
                } else {
                    render_locked_header(
                        ui,
                        p,
                        &tracks,
                        &["Peer Endpoint", "Dir & Uptime", "Height & RTT", "Action"],
                        total_w,
                    );
                }

                for peer in &snap.peer_infos {
                    let label = peer.advertised_addr.as_deref().unwrap_or(&peer.addr);
                    let dir_str = match peer.direction {
                        PeerDirection::Outbound => "Outbound",
                        PeerDirection::Inbound => "Inbound",
                    };
                    let rtt_str = peer
                        .rtt_ms
                        .map(|ms| format!("{ms} ms"))
                        .unwrap_or_else(|| "—".into());
                    let uptime_str = fmt_duration_compact(peer.connected_secs);

                    if wide {
                        render_locked_row(
                            ui,
                            p,
                            42.0,
                            total_w,
                            false,
                            false,
                            &tracks,
                            |col_idx, ui, _cell_rect| match col_idx {
                                0 => {
                                    ui.spacing_mut().item_spacing.x = 7.0;
                                    status_dot(ui, p.success, false);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(label)
                                                .font(FontId::new(12.5, FontFamily::Monospace))
                                                .color(p.text_primary),
                                        )
                                        .truncate(),
                                    );
                                }
                                1 => {
                                    pill_badge(
                                        ui,
                                        p,
                                        dir_str,
                                        match peer.direction {
                                            PeerDirection::Outbound => p.info,
                                            PeerDirection::Inbound => p.accent,
                                        },
                                    );
                                }
                                2 => {
                                    ui.label(
                                        RichText::new(format!("#{}", peer.best_height))
                                            .font(FontId::new(12.0, FontFamily::Monospace))
                                            .color(p.text_primary),
                                    );
                                }
                                3 => {
                                    let txt = if peer.misbehavior_score > 0 {
                                        format!("{rtt_str} · score {}", peer.misbehavior_score)
                                    } else {
                                        rtt_str.clone()
                                    };
                                    ui.label(
                                        RichText::new(txt)
                                            .font(FontId::new(11.5, FontFamily::Monospace))
                                            .color(if peer.misbehavior_score >= 50 {
                                                p.warning
                                            } else if peer.misbehavior_score > 0 {
                                                p.info
                                            } else {
                                                p.text_secondary
                                            }),
                                    );
                                }
                                4 => {
                                    ui.label(
                                        RichText::new(uptime_str.as_str())
                                            .font(FontId::new(11.5, FontFamily::Monospace))
                                            .color(p.text_muted),
                                    );
                                }
                                _ => {
                                    if small_pill_button(ui, p, "Sync", Some(Icon::Refresh), None)
                                        .clicked()
                                    {
                                        let ctx = Arc::clone(&self.ctx);
                                        let target = label.to_string();
                                        thread::spawn(move || ctx.sync_from_peer(&target));
                                        self.set_ok(format!(
                                            "Syncing headers/blocks with {label}…"
                                        ));
                                    }
                                }
                            },
                        );
                    } else {
                        render_locked_row(
                            ui,
                            p,
                            48.0,
                            total_w,
                            false,
                            false,
                            &tracks,
                            |col_idx, ui, cell_rect| match col_idx {
                                0 => {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    status_dot(ui, p.success, false);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(label)
                                                .font(FontId::new(12.0, FontFamily::Monospace))
                                                .color(p.text_primary),
                                        )
                                        .truncate(),
                                    );
                                }
                                1 => {
                                    render_cell_vstack(ui, cell_rect, Align::LEFT, 30.0, |ui| {
                                        ui.label(
                                            RichText::new(dir_str)
                                                .font(FontId::new(11.5, font_semibold()))
                                                .color(p.text_secondary),
                                        );
                                        ui.label(
                                            RichText::new(format!("up {uptime_str}"))
                                                .font(FontId::new(10.5, FontFamily::Monospace))
                                                .color(p.text_muted),
                                        );
                                    });
                                }
                                2 => {
                                    render_cell_vstack(
                                        ui,
                                        cell_rect,
                                        tracks[2].align,
                                        30.0,
                                        |ui| {
                                            ui.label(
                                                RichText::new(format!("#{}", peer.best_height))
                                                    .font(FontId::new(12.0, FontFamily::Monospace))
                                                    .color(p.text_primary),
                                            );
                                            ui.label(
                                                RichText::new(if peer.misbehavior_score > 0 {
                                                    format!(
                                                        "{rtt_str} · score {}",
                                                        peer.misbehavior_score
                                                    )
                                                } else {
                                                    rtt_str.clone()
                                                })
                                                .font(FontId::new(10.5, FontFamily::Monospace))
                                                .color(if peer.misbehavior_score >= 50 {
                                                    p.warning
                                                } else if peer.misbehavior_score > 0 {
                                                    p.info
                                                } else {
                                                    p.text_muted
                                                }),
                                            );
                                        },
                                    );
                                }
                                _ => {
                                    if small_pill_button(ui, p, "Sync", Some(Icon::Refresh), None)
                                        .clicked()
                                    {
                                        let ctx = Arc::clone(&self.ctx);
                                        let target = label.to_string();
                                        thread::spawn(move || ctx.sync_from_peer(&target));
                                        self.set_ok(format!(
                                            "Syncing headers/blocks with {label}…"
                                        ));
                                    }
                                }
                            },
                        );
                    }
                }
            });
        });
        rendered_w
    }

    pub(crate) fn render_known_peer_book_card(
        &mut self,
        ui: &mut Ui,
        snap: &UiSnapshot,
        p: &Palette,
    ) -> Option<f32> {
        let active_by_addr: HashMap<String, (u64, Option<u64>)> = snap
            .peer_infos
            .iter()
            .flat_map(|info| {
                let tel = (info.best_height, info.rtt_ms);
                let mut keys = vec![(info.addr.clone(), tel)];
                if let Some(ref adv) = info.advertised_addr {
                    keys.push((adv.clone(), tel));
                }
                keys
            })
            .collect();

        let active_book_count = snap
            .known_peers
            .iter()
            .filter(|kp| active_by_addr.contains_key(kp.as_str()))
            .count();
        let disconnected_peers: Vec<String> = snap
            .known_peers
            .iter()
            .filter(|kp| !active_by_addr.contains_key(kp.as_str()))
            .cloned()
            .collect();

        type BookPeerRow = (String, Option<(u64, Option<u64>)>);
        let q = self.peer_book_query.trim().to_lowercase();
        let mut filtered_book: Vec<BookPeerRow> = snap
            .known_peers
            .iter()
            .filter(|kp| q.is_empty() || kp.to_lowercase().contains(&q))
            .map(|kp| {
                let tel = active_by_addr.get(kp.as_str()).copied();
                (kp.clone(), tel)
            })
            .collect();
        filtered_book.sort_by(|a, b| {
            b.1.is_some()
                .cmp(&a.1.is_some())
                .then_with(|| a.0.cmp(&b.0))
        });

        let mut book_copied: Option<String> = None;
        let mut rendered_w = None;

        card(ui, p, |ui| {
            toolbar_row(
                ui,
                30.0,
                320.0,
                |ui| {
                    card_eyebrow(ui, p, "Known Peer Book");
                    pill_badge(
                        ui,
                        p,
                        &format!("{active_book_count}/{} connected", snap.known_peers.len()),
                        if active_book_count > 0 {
                            p.success
                        } else {
                            p.text_muted
                        },
                    );
                },
                |ui| {
                    if !disconnected_peers.is_empty()
                        && small_pill_button(
                            ui,
                            p,
                            "Dial Saved",
                            Some(Icon::Refresh),
                            Some(p.accent),
                        )
                        .on_hover_text("Dial disconnected peers from the saved address book")
                        .clicked()
                    {
                        let mut queued = 0usize;
                        let mut skipped = 0usize;
                        let mut last_err = None;
                        for kp in &disconnected_peers {
                            if queued >= 8 {
                                break;
                            }
                            match self.ctx.dial_saved_peer(kp) {
                                Ok(true) => queued += 1,
                                Ok(false) => skipped += 1,
                                Err(e) => last_err = Some(e),
                            }
                        }
                        if queued > 0 {
                            self.set_ok(format!("Queued {queued} background peer dial(s)…"));
                        } else if skipped > 0 {
                            self.set_ok(format!(
                                "Skipped {skipped} saved peer(s) (outbound slots or /16 subnet diversity already satisfied)."
                            ));
                        } else if let Some(err) = last_err {
                            self.set_err(err);
                        }
                    }
                    if !snap.known_peers.is_empty() {
                        search_input(
                            ui,
                            p,
                            &mut self.peer_book_query,
                            "Filter known peers…",
                            200.0,
                        );
                    }
                },
            );

            ui.add_space(10.0);

            if snap.known_peers.is_empty() {
                ui.label(
                    RichText::new(
                        "No saved peers yet — peers learned via P2P appear here automatically.",
                    )
                    .font(FontId::new(12.0, FontFamily::Proportional))
                    .color(p.text_muted),
                );
                return;
            }
            if filtered_book.is_empty() {
                ui.label(
                    RichText::new("No saved peers match your filter.")
                        .font(FontId::new(12.0, FontFamily::Proportional))
                        .color(p.text_muted),
                );
                return;
            }

            let inner_w = (ui.available_width() - LEDGER_PAD_X * 2.0 - 2.0).max(260.0);
            let wide = inner_w >= 680.0;
            let specs: Vec<(ColSpec, Align)> = if wide {
                vec![
                    (ColSpec::Flex(1.0, 220.0), Align::LEFT),
                    (ColSpec::Fixed(108.0), Align::LEFT),
                    (ColSpec::Fixed(96.0), Align::RIGHT),
                    (ColSpec::Fixed(88.0), Align::RIGHT),
                    (ColSpec::Fixed(128.0), Align::RIGHT),
                ]
            } else {
                vec![
                    (ColSpec::Flex(1.0, 155.0), Align::LEFT),
                    (ColSpec::Fixed(108.0), Align::LEFT),
                    (ColSpec::Fixed(124.0), Align::RIGHT),
                ]
            };
            let (tracks, total_w) = resolve_tracks(inner_w, LEDGER_COL_GAP, &specs);
            rendered_w = Some(total_w);

            render_ledger_viewport(ui, "node_peer_book_ledger", total_w, |ui| {
                if wide {
                    render_locked_header(
                        ui,
                        p,
                        &tracks,
                        &[
                            "Saved Endpoint",
                            "Status",
                            "Best Height",
                            "Latency",
                            "Actions",
                        ],
                        total_w,
                    );
                } else {
                    render_locked_header(
                        ui,
                        p,
                        &tracks,
                        &["Saved Endpoint", "Status & Tip", "Actions"],
                        total_w,
                    );
                }

                for (kp, tel) in &filtered_book {
                    let is_active = tel.is_some();
                    let is_copied = self.was_just_copied(kp);
                    if wide {
                        render_locked_row(
                            ui,
                            p,
                            42.0,
                            total_w,
                            false,
                            false,
                            &tracks,
                            |col_idx, ui, _cell_rect| match col_idx {
                                0 => {
                                    ui.spacing_mut().item_spacing.x = 7.0;
                                    status_dot(
                                        ui,
                                        if is_active { p.success } else { p.text_muted },
                                        false,
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(kp)
                                                .font(FontId::new(12.5, FontFamily::Monospace))
                                                .color(if is_active {
                                                    p.text_primary
                                                } else {
                                                    p.text_secondary
                                                }),
                                        )
                                        .truncate(),
                                    );
                                }
                                1 => {
                                    if is_active {
                                        pill_badge(ui, p, "Connected", p.success);
                                    } else {
                                        ui.label(
                                            RichText::new("Ready to dial")
                                                .font(FontId::new(11.5, FontFamily::Proportional))
                                                .color(p.text_muted),
                                        );
                                    }
                                }
                                2 => {
                                    let txt = tel
                                        .map(|(bh, _)| format!("#{bh}"))
                                        .unwrap_or_else(|| "—".into());
                                    ui.label(
                                        RichText::new(txt)
                                            .font(FontId::new(12.0, FontFamily::Monospace))
                                            .color(if is_active {
                                                p.text_primary
                                            } else {
                                                p.text_muted
                                            }),
                                    );
                                }
                                3 => {
                                    let txt = tel
                                        .and_then(|(_, rtt)| rtt.map(|ms| format!("{ms} ms")))
                                        .unwrap_or_else(|| "—".into());
                                    ui.label(
                                        RichText::new(txt)
                                            .font(FontId::new(11.5, FontFamily::Monospace))
                                            .color(p.text_muted),
                                    );
                                }
                                _ => {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    if is_active {
                                        if small_pill_button(
                                            ui,
                                            p,
                                            "Sync",
                                            Some(Icon::Refresh),
                                            None,
                                        )
                                        .clicked()
                                        {
                                            let ctx = Arc::clone(&self.ctx);
                                            let target = kp.clone();
                                            thread::spawn(move || ctx.sync_from_peer(&target));
                                            self.set_ok(format!("Syncing with {kp}…"));
                                        }
                                    } else if small_pill_button(
                                        ui,
                                        p,
                                        "Dial",
                                        Some(Icon::Plus),
                                        Some(p.accent),
                                    )
                                    .clicked()
                                    {
                                        match self.ctx.dial_saved_peer(kp) {
                                            Ok(true) => self.set_ok(format!("Connecting to {kp}…")),
                                            Ok(false) => self.set_ok(format!(
                                                "Skipped {kp} (outbound slots or /16 subnet diversity satisfied)."
                                            )),
                                            Err(e) => self.set_err(e),
                                        }
                                    }
                                    if icon_button(
                                        ui,
                                        p,
                                        if is_copied { Icon::Check } else { Icon::Copy },
                                        22.0,
                                        if is_copied {
                                            "Copied!"
                                        } else {
                                            "Copy peer address"
                                        },
                                    )
                                    .clicked()
                                    {
                                        book_copied = Some(kp.clone());
                                    }
                                }
                            },
                        );
                    } else {
                        render_locked_row(
                            ui,
                            p,
                            48.0,
                            total_w,
                            false,
                            false,
                            &tracks,
                            |col_idx, ui, _cell_rect| match col_idx {
                                0 => {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    status_dot(
                                        ui,
                                        if is_active { p.success } else { p.text_muted },
                                        false,
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(kp)
                                                .font(FontId::new(12.0, FontFamily::Monospace))
                                                .color(if is_active {
                                                    p.text_primary
                                                } else {
                                                    p.text_secondary
                                                }),
                                        )
                                        .truncate(),
                                    );
                                }
                                1 => {
                                    if let Some((bh, rtt_ms)) = tel {
                                        ui.label(
                                            RichText::new(format!(
                                                "Connected · #{bh}{}",
                                                rtt_ms
                                                    .map(|ms| format!(" ({ms} ms)"))
                                                    .unwrap_or_default()
                                            ))
                                            .font(FontId::new(11.0, FontFamily::Monospace))
                                            .color(p.success),
                                        );
                                    } else {
                                        ui.label(
                                            RichText::new("Idle · Ready to dial")
                                                .font(FontId::new(11.0, FontFamily::Proportional))
                                                .color(p.text_muted),
                                        );
                                    }
                                }
                                _ => {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    if is_active {
                                        if small_pill_button(
                                            ui,
                                            p,
                                            "Sync",
                                            Some(Icon::Refresh),
                                            None,
                                        )
                                        .clicked()
                                        {
                                            let ctx = Arc::clone(&self.ctx);
                                            let target = kp.clone();
                                            thread::spawn(move || ctx.sync_from_peer(&target));
                                            self.set_ok(format!("Syncing with {kp}…"));
                                        }
                                    } else if small_pill_button(
                                        ui,
                                        p,
                                        "Dial",
                                        Some(Icon::Plus),
                                        Some(p.accent),
                                    )
                                    .clicked()
                                    {
                                        match self.ctx.dial_saved_peer(kp) {
                                            Ok(true) => self.set_ok(format!("Connecting to {kp}…")),
                                            Ok(false) => self.set_ok(format!(
                                                "Skipped {kp} (outbound slots or /16 subnet diversity satisfied)."
                                            )),
                                            Err(e) => self.set_err(e),
                                        }
                                    }
                                    if icon_button(
                                        ui,
                                        p,
                                        if is_copied { Icon::Check } else { Icon::Copy },
                                        22.0,
                                        if is_copied {
                                            "Copied!"
                                        } else {
                                            "Copy peer address"
                                        },
                                    )
                                    .clicked()
                                    {
                                        book_copied = Some(kp.clone());
                                    }
                                }
                            },
                        );
                    }
                }
            });
        });

        if let Some(addr) = book_copied {
            ui.ctx().copy_text(addr.clone());
            self.mark_copied(&addr);
            self.set_ok(format!("Copied peer address {addr}."));
        }
        rendered_w
    }

    fn render_banned_peers_card(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        card(ui, p, |ui| {
            card_eyebrow(ui, p, &format!("Banned IPs ({})", snap.ban_list.len()));
            ui.add_space(8.0);
            let inner_w = (ui.available_width() - LEDGER_PAD_X * 2.0 - 2.0).max(260.0);
            let (tracks, total_w) = resolve_tracks(
                inner_w,
                LEDGER_COL_GAP,
                &[
                    (ColSpec::Fixed(148.0), Align::LEFT),
                    (ColSpec::Flex(1.0, 150.0), Align::LEFT),
                    (ColSpec::Fixed(86.0), Align::RIGHT),
                ],
            );
            render_ledger_viewport(ui, "node_banned_peers_ledger", total_w, |ui| {
                render_locked_header(
                    ui,
                    p,
                    &tracks,
                    &["IP & Score", "Ban Reason", "Action"],
                    total_w,
                );
                for b in &snap.ban_list {
                    render_locked_row(
                        ui,
                        p,
                        50.0,
                        total_w,
                        false,
                        false,
                        &tracks,
                        |col_idx, ui, cell_rect| match col_idx {
                            0 => {
                                render_cell_vstack(ui, cell_rect, Align::LEFT, 30.0, |ui| {
                                    ui.label(
                                        RichText::new(&b.ip)
                                            .font(FontId::new(12.0, FontFamily::Monospace))
                                            .color(p.text_primary),
                                    );
                                    ui.label(
                                        RichText::new(format!("Score {}", b.score))
                                            .font(FontId::new(10.5, FontFamily::Monospace))
                                            .color(p.warning),
                                    );
                                });
                            }
                            1 => {
                                render_cell_vstack(ui, cell_rect, Align::LEFT, 30.0, |ui| {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&b.reason).color(p.text_secondary),
                                        )
                                        .truncate(),
                                    );
                                    ui.label(
                                        RichText::new(format!(
                                            "Remaining {}",
                                            fmt_duration_compact(b.remaining_secs)
                                        ))
                                        .font(FontId::new(10.5, FontFamily::Monospace))
                                        .color(p.text_muted),
                                    );
                                });
                            }
                            _ => {
                                if small_pill_button(ui, p, "Unban", None, Some(p.danger)).clicked()
                                    && self.ctx.unban_key(&b.ip)
                                {
                                    self.set_ok(format!("Unbanned {}", b.ip));
                                }
                            }
                        },
                    );
                }
            });
        });
    }

    fn render_node_blocks_mempool(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let mut open_url: Option<String> = None;

        // FEE TIERS & MEMPOOL PRESSURE
        compact_card(ui, p, |ui| {
            toolbar_row(
                ui,
                26.0,
                210.0,
                |ui| {
                    card_eyebrow(ui, p, "Fee Presets (gr/B)");
                    pill_badge(
                        ui,
                        p,
                        &format!("Min {} gr/B", snap.fee_presets.min),
                        p.text_secondary,
                    );
                    pill_badge(
                        ui,
                        p,
                        &format!("Normal {} gr/B", snap.fee_presets.normal),
                        p.accent,
                    );
                    pill_badge(
                        ui,
                        p,
                        &format!("Priority {} gr/B", snap.fee_presets.priority),
                        p.info,
                    );
                },
                |ui| {
                    ui.label(
                        RichText::new(format!(
                            "Pending: {} tx(s) · {:.1} KB / {} MB",
                            snap.mempool_summary.count,
                            snap.mempool_summary.bytes as f64 / 1024.0,
                            MAX_MEMPOOL_BYTES / 1_000_000
                        ))
                        .font(FontId::new(11.5, FontFamily::Monospace))
                        .color(p.text_muted),
                    );
                },
            );
        });

        // RECENT BLOCKS (full width)
        card(ui, p, |ui| {
            toolbar_row(
                ui,
                24.0,
                90.0,
                |ui| {
                    card_eyebrow(ui, p, "Recent Confirmed Blocks");
                },
                |ui| {
                    pill_badge(ui, p, &format!("Tip #{}", snap.height), p.accent);
                },
            );
            ui.add_space(8.0);
            if snap.recent_blocks.is_empty() {
                ui.label(
                    RichText::new("No blocks recorded yet.")
                        .font(FontId::new(12.0, FontFamily::Proportional))
                        .color(p.text_muted),
                );
            } else {
                let inner_w = (ui.available_width() - LEDGER_PAD_X * 2.0 - 2.0).max(260.0);
                let wide = inner_w >= 680.0;
                let specs: Vec<(ColSpec, Align)> = if wide {
                    vec![
                        (ColSpec::Fixed(88.0), Align::LEFT),
                        (ColSpec::Flex(1.0, 220.0), Align::LEFT),
                        (ColSpec::Fixed(72.0), Align::RIGHT),
                        (ColSpec::Fixed(92.0), Align::RIGHT),
                        (ColSpec::Fixed(156.0), Align::RIGHT),
                    ]
                } else {
                    vec![
                        (ColSpec::Fixed(92.0), Align::LEFT),
                        (ColSpec::Flex(1.0, 150.0), Align::LEFT),
                        (ColSpec::Fixed(146.0), Align::RIGHT),
                    ]
                };
                let (tracks, total_w) = resolve_tracks(inner_w, LEDGER_COL_GAP, &specs);
                render_ledger_viewport(ui, "node_recent_blocks_ledger", total_w, |ui| {
                    if wide {
                        render_locked_header(
                            ui,
                            p,
                            &tracks,
                            &["Height", "Block Hash", "Txs", "Size", "Timestamp"],
                            total_w,
                        );
                    } else {
                        render_locked_header(
                            ui,
                            p,
                            &tracks,
                            &["Height", "Block Hash & Payload", "Timestamp"],
                            total_w,
                        );
                    }
                    for (h, hash, txs, bytes, ts) in &snap.recent_blocks {
                        let h_url = explorer::block_height_url(self.network, *h);
                        let h_tip = explorer::explorer_tooltip(
                            &format!("block #{h}"),
                            &h_url,
                            self.network,
                        );
                        let hash_url = explorer::block_hash_url(self.network, hash);
                        let hash_tip = explorer::explorer_tooltip("block", &hash_url, self.network);
                        if wide {
                            render_locked_row(
                                ui,
                                p,
                                42.0,
                                total_w,
                                false,
                                false,
                                &tracks,
                                |col_idx, ui, cell_rect| match col_idx {
                                    0 => {
                                        if explorer_link(
                                            ui,
                                            p,
                                            &format!("#{h}"),
                                            FontId::new(12.5, FontFamily::Monospace),
                                            p.accent,
                                            &h_tip,
                                        )
                                        .clicked()
                                        {
                                            open_url = Some(h_url.clone());
                                        }
                                    }
                                    1 => {
                                        let shown_hash = fit_str_middle(
                                            hash,
                                            (cell_rect.width() - 22.0).max(110.0),
                                            7.2,
                                            12,
                                        );
                                        if explorer_link(
                                            ui,
                                            p,
                                            &shown_hash,
                                            FontId::new(12.0, FontFamily::Monospace),
                                            p.text_primary,
                                            &hash_tip,
                                        )
                                        .clicked()
                                        {
                                            open_url = Some(hash_url.clone());
                                        }
                                    }
                                    2 => {
                                        ui.label(
                                            RichText::new(format!("{txs}"))
                                                .font(FontId::new(12.0, FontFamily::Monospace))
                                                .color(p.text_secondary),
                                        );
                                    }
                                    3 => {
                                        ui.label(
                                            RichText::new(format!("{bytes} B"))
                                                .font(FontId::new(12.0, FontFamily::Monospace))
                                                .color(p.text_muted),
                                        );
                                    }
                                    _ => {
                                        ui.label(
                                            RichText::new(fmt_time(*ts))
                                                .font(FontId::new(12.0, FontFamily::Monospace))
                                                .color(p.text_secondary),
                                        );
                                    }
                                },
                            );
                        } else {
                            render_locked_row(
                                ui,
                                p,
                                48.0,
                                total_w,
                                false,
                                false,
                                &tracks,
                                |col_idx, ui, cell_rect| match col_idx {
                                    0 => {
                                        render_cell_vstack(
                                            ui,
                                            cell_rect,
                                            Align::LEFT,
                                            32.0,
                                            |ui| {
                                                if explorer_link(
                                                    ui,
                                                    p,
                                                    &format!("#{h}"),
                                                    FontId::new(12.5, FontFamily::Monospace),
                                                    p.accent,
                                                    &h_tip,
                                                )
                                                .clicked()
                                                {
                                                    open_url = Some(h_url.clone());
                                                }
                                                ui.label(
                                                    RichText::new(format!(
                                                        "{txs} tx(s) · {bytes} B"
                                                    ))
                                                    .font(FontId::new(10.5, FontFamily::Monospace))
                                                    .color(p.text_muted),
                                                );
                                            },
                                        );
                                    }
                                    1 => {
                                        let shown_hash = fit_str_middle(
                                            hash,
                                            (cell_rect.width() - 22.0).max(110.0),
                                            7.2,
                                            10,
                                        );
                                        if explorer_link(
                                            ui,
                                            p,
                                            &shown_hash,
                                            FontId::new(12.0, FontFamily::Monospace),
                                            p.text_primary,
                                            &hash_tip,
                                        )
                                        .clicked()
                                        {
                                            open_url = Some(hash_url.clone());
                                        }
                                    }
                                    _ => {
                                        ui.label(
                                            RichText::new(fmt_time(*ts))
                                                .font(FontId::new(12.0, FontFamily::Monospace))
                                                .color(p.text_secondary),
                                        );
                                    }
                                },
                            );
                        }
                    }
                });
            }
        });

        // PENDING MEMPOOL (full width, flat empty state)
        card(ui, p, |ui| {
            card_eyebrow(
                ui,
                p,
                &format!(
                    "Pending Mempool Transactions ({} txs · {} B)",
                    snap.mempool_summary.count, snap.mempool_summary.bytes
                ),
            );
            ui.add_space(8.0);
            if snap.mempool_summary.txs.is_empty() {
                ui.label(
                    RichText::new("Mempool is currently empty — all transactions have been confirmed into blocks.")
                        .font(FontId::new(12.0, FontFamily::Proportional))
                        .color(p.text_muted),
                );
            } else {
                let inner_w = (ui.available_width() - LEDGER_PAD_X * 2.0 - 2.0).max(260.0);
                let (tracks, total_w) = resolve_tracks(
                    inner_w,
                    LEDGER_COL_GAP,
                    &[
                        (ColSpec::Flex(1.0, 150.0), Align::LEFT),
                        (ColSpec::Fixed(108.0), Align::LEFT),
                        (ColSpec::Fixed(152.0), Align::RIGHT),
                    ],
                );
                render_ledger_viewport(ui, "node_pending_mempool_ledger", total_w, |ui| {
                    render_locked_header(
                        ui,
                        p,
                        &tracks,
                        &["Transaction ID", "I/O & Size", "Fee & Rate"],
                        total_w,
                    );
                    for m in &snap.mempool_summary.txs {
                        let tx_url = explorer::tx_url(self.network, &m.txid);
                        let tx_tip =
                            explorer::explorer_tooltip("transaction", &tx_url, self.network);
                        render_locked_row(
                            ui,
                            p,
                            48.0,
                            total_w,
                            false,
                            false,
                            &tracks,
                            |col_idx, ui, cell_rect| match col_idx {
                                0 => {
                                    render_cell_vstack(ui, cell_rect, Align::LEFT, 32.0, |ui| {
                                        let shown_tx = fit_str_middle(
                                            &m.txid,
                                            (cell_rect.width() - 22.0).max(110.0),
                                            7.2,
                                            10,
                                        );
                                        if explorer_link(
                                            ui,
                                            p,
                                            &shown_tx,
                                            FontId::new(12.0, FontFamily::Monospace),
                                            p.text_primary,
                                            &tx_tip,
                                        )
                                        .clicked()
                                        {
                                            open_url = Some(tx_url.clone());
                                        }
                                        ui.label(
                                            RichText::new("Pending confirmation")
                                                .font(FontId::new(10.5, FontFamily::Proportional))
                                                .color(p.warning),
                                        );
                                    });
                                }
                                1 => {
                                    render_cell_vstack(ui, cell_rect, Align::LEFT, 30.0, |ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "{}/{} I/O",
                                                m.inputs, m.outputs
                                            ))
                                            .font(FontId::new(12.0, FontFamily::Monospace))
                                            .color(p.text_secondary),
                                        );
                                        ui.label(
                                            RichText::new(format!("{} B", m.bytes))
                                                .font(FontId::new(10.5, FontFamily::Monospace))
                                                .color(p.text_muted),
                                        );
                                    });
                                }
                                _ => {
                                    render_cell_vstack(ui, cell_rect, Align::RIGHT, 30.0, |ui| {
                                        ui.label(
                                            RichText::new(format!("{} gr", fmt_grains(m.fee)))
                                                .font(FontId::new(12.0, FontFamily::Monospace))
                                                .color(p.text_primary),
                                        );
                                        ui.label(
                                            RichText::new(format!("{:.2} gr/B", m.fee_per_byte))
                                                .font(FontId::new(10.5, FontFamily::Monospace))
                                                .color(p.warning),
                                        );
                                    });
                                }
                            },
                        );
                    }
                });
            }
        });

        if let Some(url) = open_url {
            self.open_explorer_url(&url);
        }
    }

    fn render_node_consensus(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let mut open_url: Option<String> = None;

        // STORAGE, ENDPOINTS & GENESIS PARAMETERS (flat specification table directly on card)
        card(ui, p, |ui| {
            card_eyebrow(ui, p, "Node, Storage & Consensus Parameters");
            ui.add_space(10.0);
            let storage_text = match self.static_info.prune_keep {
                Some(keep) => format!(
                    "redb (pruned: keep last {keep} blocks · pruned below #{})",
                    snap.pruned_below
                ),
                None => format!(
                    "redb (full archive · txindex={})",
                    if snap.txindex { "enabled" } else { "disabled" }
                ),
            };

            egui::Grid::new("node_chain_stats_grid")
                .spacing([22.0, 10.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("Data Directory").color(p.text_muted));
                    ui.label(
                        RichText::new(self.data_dir.display().to_string())
                            .font(FontId::new(12.0, FontFamily::Monospace)),
                    );
                    ui.end_row();

                    ui.label(RichText::new("P2P / RPC").color(p.text_muted));
                    ui.label(
                        RichText::new(format!(
                            "{}  ·  RPC {} (.cookie)",
                            snap.effective_listen_addr, self.rpc_addr
                        ))
                        .font(FontId::new(12.0, FontFamily::Monospace)),
                    );
                    ui.end_row();

                    ui.label(RichText::new("Tip Hash").color(p.text_muted));
                    if snap.tip_hash.is_empty() {
                        ui.monospace("—");
                    } else {
                        let tip_url = explorer::block_hash_url(self.network, &snap.tip_hash);
                        let tip_t = explorer::explorer_tooltip("tip block", &tip_url, self.network);
                        if explorer_link(
                            ui,
                            p,
                            &snap.tip_hash,
                            FontId::new(12.0, FontFamily::Monospace),
                            p.text_primary,
                            &tip_t,
                        )
                        .clicked()
                        {
                            open_url = Some(tip_url);
                        }
                    }
                    ui.end_row();

                    ui.label(RichText::new("Genesis Hash").color(p.text_muted));
                    ui.horizontal(|ui| {
                        let gen_url =
                            explorer::block_hash_url(self.network, &self.static_info.genesis_hash);
                        let gen_tip =
                            explorer::explorer_tooltip("genesis block", &gen_url, self.network);
                        if explorer_link(
                            ui,
                            p,
                            &self.static_info.genesis_hash,
                            FontId::new(12.0, FontFamily::Monospace),
                            p.text_primary,
                            &gen_tip,
                        )
                        .clicked()
                        {
                            open_url = Some(gen_url);
                        }
                        if small_pill_button(ui, p, "Copy", Some(Icon::Copy), None).clicked() {
                            ui.ctx().copy_text(self.static_info.genesis_hash.clone());
                            self.set_ok("Genesis hash copied.");
                        }
                    });
                    ui.end_row();

                    ui.label(RichText::new("Genesis Time").color(p.text_muted));
                    ui.monospace(format!(
                        "{} ({})",
                        self.static_info.genesis_ts,
                        fmt_time(self.static_info.genesis_ts)
                    ));
                    ui.end_row();

                    ui.label(RichText::new("Epoch-0 RX Seed").color(p.text_muted));
                    ui.monospace(&self.static_info.epoch0_seed);
                    ui.end_row();

                    ui.label(RichText::new("Storage").color(p.text_muted));
                    ui.label(storage_text);
                    ui.end_row();

                    ui.label(RichText::new("Fee Presets").color(p.text_muted));
                    ui.monospace(format!(
                        "Min {} · Normal {} · Priority {} gr/B",
                        snap.fee_presets.min, snap.fee_presets.normal, snap.fee_presets.priority
                    ));
                    ui.end_row();

                    ui.label(RichText::new("Monetary Policy").color(p.text_muted));
                    scruple_label(
                        ui,
                        p,
                        &format!(
                            "{} / block forever · 5-min target · {} KB cap · dust {}",
                            fmt_xsl_sym(BLOCK_REWARD),
                            MAX_BLOCK_SIZE / 1000,
                            fmt_xsl_sym(DUST_FLOOR)
                        ),
                        FontId::new(13.0, FontFamily::Proportional),
                        p.text_primary,
                    );
                    ui.end_row();
                });
        });
        if let Some(url) = open_url {
            self.open_explorer_url(&url);
        }

        // ADVANCED / RECOVERY (COLLAPSED BY DEFAULT, flat on card)
        let pending_meta = {
            let guard = self.active_wallet.lock().unwrap();
            guard
                .as_ref()
                .map(|aw| (aw.name.clone(), aw.wallet.pending_spent.len()))
        };
        if let Some((wallet_name, lock_count)) = pending_meta {
            let pending_outgoing = snap.wallet_balance.map(|b| b.pending_outgoing).unwrap_or(0);
            let has_pending = lock_count > 0 || pending_outgoing > 0;
            card(ui, p, |ui| {
                egui::CollapsingHeader::new(
                    RichText::new("Advanced / Recovery")
                        .font(FontId::new(13.5, font_semibold()))
                        .color(p.text_secondary),
                )
                .id_salt("node_advanced_recovery")
                .default_open(false)
                .show(ui, |ui| {
                    ui.add_space(6.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(
                                "Escape hatch: clears local pending outgoing UTXO locks without marking transaction history abandoned. Unlocking locks does not cancel a broadcast transaction on the network; if it confirms, it will still appear as confirmed.",
                            )
                            .font(FontId::new(12.0, FontFamily::Proportional))
                            .color(p.text_muted),
                        )
                        .wrap(),
                    );
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        let status_text = if has_pending {
                            format!(
                                "{wallet_name}: {lock_count} pending outgoing UTXO lock(s) ({})",
                                fmt_xsl_sym(pending_outgoing)
                            )
                        } else {
                            format!("{wallet_name}: no pending outgoing UTXO locks.")
                        };
                        scruple_label(
                            ui,
                            p,
                            &status_text,
                            FontId::new(12.0, FontFamily::Proportional),
                            if has_pending { p.info } else { p.text_muted },
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let rescan_st = self.rescan.status();
                            if small_pill_button(
                                ui,
                                p,
                                if rescan_st.in_progress {
                                    "Rescanning…"
                                } else {
                                    "Rescan Wallet"
                                },
                                Some(Icon::Refresh),
                                rescan_st.in_progress.then_some(p.info),
                            )
                            .on_hover_text(
                                "Rescan HD receive & change addresses and confirmed block history",
                            )
                            .clicked()
                            {
                                self.rescan_active_wallet();
                            }
                            if small_pill_button(
                                ui,
                                p,
                                "Backup Seed",
                                Some(Icon::Key),
                                None,
                            )
                            .on_hover_text("View recovery phrase / seed backup")
                            .clicked()
                            {
                                self.open_backup_seed_dialog();
                            }
                            ui.add_enabled_ui(has_pending, |ui| {
                                if small_pill_button(
                                    ui,
                                    p,
                                    "Clear Pending Locks",
                                    None,
                                    Some(p.warning),
                                )
                                .on_hover_text(
                                    "Release local pending outgoing UTXO locks only (does not cancel a broadcast transaction on the network or mark history abandoned)",
                                )
                                .clicked()
                                {
                                    {
                                        let mut guard = self.active_wallet.lock().unwrap();
                                        if let Some(aw) = guard.as_mut() {
                                            aw.wallet.clear_pending_spent();
                                            let _ = aw.save_locked();
                                        }
                                    }
                                    self.mark_wallet_dirty();
                                    self.set_ok("Cleared pending outgoing UTXO locks (any already-broadcast transaction may still confirm on the network).");
                                }
                            });
                        });
                    });
                });
            });
        }
    }

    // ------------------------------------------------------------ empty state helper

    fn render_wallet_required_empty(&mut self, ui: &mut Ui, p: &Palette, message: &str) {
        card(ui, p, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(24.0);
                let (ic_r, _) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::hover());
                paint_icon(ui.painter(), ic_r, Icon::Wallet, p.text_muted);
                ui.add_space(8.0);
                ui.label(
                    RichText::new("No Wallet Open")
                        .font(FontId::new(16.0, font_bold()))
                        .color(p.text_primary),
                );
                ui.add_space(4.0);
                ui.label(RichText::new(message).color(p.text_secondary));
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    let pad = ((ui.available_width() - 320.0) * 0.5).max(0.0);
                    ui.add_space(pad);
                    let direct = self
                        .explicit_wallet_path
                        .as_ref()
                        .filter(|path| !path.exists())
                        .cloned();
                    if action_button(
                        ui,
                        p,
                        "Create Wallet",
                        Some(Icon::Plus),
                        ButtonTone::Primary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        self.open_create_dialog(direct.clone());
                    }
                    if action_button(
                        ui,
                        p,
                        "Import 24 Words",
                        Some(Icon::Import),
                        ButtonTone::Secondary,
                        true,
                        false,
                    )
                    .clicked()
                    {
                        self.open_import_dialog(direct);
                    }
                });
                ui.add_space(24.0);
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{fit_str_middle, fit_str_middle_measured, fmt_duration_compact};

    #[test]
    fn measured_fit_preserves_full_text_and_middle_when_space_allows() {
        let label = "Savings February account";
        let widths = vec![7.0f32; label.chars().count()];
        // Plenty of room: full text returned.
        let (full, w) = fit_str_middle_measured(label, &widths, 7.0, 1000.0, 1);
        assert_eq!(full, label);
        assert!((w - 168.0).abs() < 0.01);
        // Wide column: keeps many characters on both sides, not a 7+ellipsis+7 collapse.
        let (wide, _) = fit_str_middle_measured(label, &widths, 7.0, 180.0, 1);
        assert!(
            wide.contains("Feb"),
            "distinctive middle must survive: {wide}"
        );
        assert!(
            wide.chars().count() > 15,
            "must use available space: {wide}"
        );
        // Moderate column: still more than the old fixed 15-char form.
        let (mid, _) = fit_str_middle_measured(label, &widths, 7.0, 120.0, 1);
        assert!(mid.chars().count() >= 15, "uses available width: {mid}");
    }

    #[test]
    fn measured_fit_never_drops_text_or_breaks_unicode() {
        for label in [
            "Savings February account",
            "Zażółć gęślą jaźń",
            "貯蓄口座",
            "👩🏽‍💻 Savings",
            "abc",
        ] {
            let widths: Vec<f32> = label
                .chars()
                .map(|ch| if ch.is_ascii() { 7.0 } else { 12.0 })
                .collect();
            for max_w in [0.0, 1.0, 20.0, 50.0, 90.0, 150.0, 400.0] {
                let (out, _) = fit_str_middle_measured(label, &widths, 7.0, max_w, 1);
                assert!(!out.is_empty(), "label {label:?} vanished at {max_w}");
                assert!(out.contains('…') || out == label, "{out:?}");
            }
        }
    }

    #[test]
    fn fit_str_middle_reveals_full_or_scales_by_column_width() {
        let hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(fit_str_middle(hash, 600.0, 7.3, 8), hash);

        let medium = fit_str_middle(hash, 260.0, 7.3, 8);
        assert!(medium.contains('…'));
        assert!(medium.len() > 20 && medium.len() < hash.len());

        let narrow = fit_str_middle(hash, 90.0, 7.3, 8);
        assert_eq!(narrow, "01234567…89abcdef");
    }

    #[test]
    fn fmt_duration_compact_formats_seconds_minutes_hours_days() {
        assert_eq!(fmt_duration_compact(45), "45s");
        assert_eq!(fmt_duration_compact(125), "2m 05s");
        assert_eq!(fmt_duration_compact(7380), "2h 03m");
        assert_eq!(fmt_duration_compact(90_000), "1d 1h");
    }

    #[test]
    fn portfolio_strip_columns_share_top_y_and_span_full_width() {
        use eframe::egui::{self, Align, Layout, Pos2, Rect, Vec2};
        let ctx = egui::Context::default();
        let mut col_rects: Vec<Rect> = Vec::new();
        let avail_w = 800.0_f32;
        let gap = 14.0_f32;
        let col_w = ((avail_w - gap * 3.0) / 4.0).max(110.0);

        let raw = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(avail_w, 200.0))),
            ..Default::default()
        };
        let mut out = ctx.run_ui(raw, |ui| {
            ui.set_max_width(avail_w);
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                for (lbl, val, sub) in [
                    ("TOTAL BALANCE", "11.63 XSL", "1,163,615,825 gr"),
                    ("IMMATURE REWARDS", "0.00 XSL", "0 gr coinbase lock"),
                    ("MEMPOOL / LOCKED", "0.00 XSL", "all confirmed"),
                    ("ACTIVE COINS", "2 UTXO(s)", "height #1570"),
                ] {
                    let ir = ui.allocate_ui_with_layout(
                        Vec2::new(col_w, 0.0),
                        Layout::top_down(Align::LEFT),
                        |ui| {
                            ui.set_min_width(col_w);
                            ui.set_max_width(col_w);
                            ui.label(lbl);
                            ui.label(val);
                            ui.label(sub);
                        },
                    );
                    col_rects.push(ir.response.rect);
                }
            });
        });
        out.textures_delta.clear();

        assert_eq!(col_rects.len(), 4);
        let y0 = col_rects[0].min.y;
        for (i, r) in col_rects.iter().enumerate() {
            assert!(
                (r.min.y - y0).abs() < 0.01,
                "column {i} min.y={} drifted from column 0 min.y={y0}",
                r.min.y
            );
            assert!(
                (r.width() - col_w).abs() < 1.0,
                "column {i} width={} expected ~{col_w}",
                r.width()
            );
        }
    }
}

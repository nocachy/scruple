//! Dedicated Mining Pool dashboard (`Tab::Pool`) and structured pool profile editor.

use std::sync::atomic::Ordering;

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontFamily, FontId, Layout, Margin, Pos2, RichText, Sense,
    Stroke, Ui, Vec2,
};

use scruple::crypto::parse_address_for_network;
use scruple::params::TICKER;
use scruple::pool::{
    clamp_pool_pct, is_unencrypted_remote_pool_url, sanitize_pool_display_str, validate_pool_url,
    PoolHashratePoint, PoolRestOverview, PoolWorkerSummary, PROTOCOL_VERSION,
};

use crate::explorer;
use crate::icons::{paint_icon, Icon};
use crate::ledger_ui::{
    render_ledger_viewport, render_locked_header, render_locked_row, resolve_tracks,
    tabular_xsl_label, ColSpec, LEDGER_COL_GAP, LEDGER_PAD_X,
};
use crate::snapshot::{target_expected_hashes, BlockAnalyticsPoint, UiSnapshot};
use crate::theme::{font_bold, font_semibold, Palette};
use crate::ui_kit::{
    action_button, card, card_eyebrow, explorer_link, hairline, metric_tile_grid, pill_badge,
    progress_bar, segmented_control, small_pill_button, sparkline_chart, status_pill, toolbar_row,
    ButtonTone, MetricTile,
};
use crate::views::fit_str_middle;
use crate::visualizer::{
    compute_network_difficulty_summary, fmt_compact_num, fmt_duration_short, fmt_hashrate,
    merge_pool_telemetry, now_unix_secs, MergedPoolTelemetry,
};
use crate::{fmt_xsl, fmt_xsl_sym, short, ScrupleApp};

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PoolNetSample {
    pub(crate) timestamp: u64,
    pub(crate) height: Option<u64>,
    pub(crate) net_hps: f64,
    pub(crate) pool_hps: f64,
    pub(crate) share_pct: f64,
}

pub(crate) fn fmt_pool_hashrate_subtitle(
    net_share_pct: f64,
    net_hps: f64,
    unique_miners: usize,
) -> String {
    let miner_word = if unique_miners == 1 {
        "miner"
    } else {
        "miners"
    };
    if net_hps > 0.0 || net_share_pct > 0.0 {
        format!("{net_share_pct:.1}% of net · {unique_miners} {miner_word}")
    } else {
        format!("—% of net · {unique_miners} {miner_word}")
    }
}

pub(crate) fn align_pool_and_network_series(
    block_series: &[BlockAnalyticsPoint],
    pool_history: &[PoolHashratePoint],
    fallback_local_history: &[u64],
    live_pool_hps: u64,
    live_net_hps: f64,
    now_ts: u64,
) -> Vec<PoolNetSample> {
    const MAX_ALIGN_POINTS: usize = 240;

    if pool_history.len() >= 2 {
        // Precompute non-decreasing block timestamps in O(B) for O(log B) lookup per sample.
        let mut mono_blocks: Vec<(u64, &BlockAnalyticsPoint)> =
            Vec::with_capacity(block_series.len());
        let mut max_ts = 0u64;
        for b in block_series {
            max_ts = max_ts.max(b.timestamp);
            mono_blocks.push((max_ts, b));
        }

        let len = pool_history.len();
        let count = len.min(MAX_ALIGN_POINTS);
        return (0..count)
            .map(|i| {
                let idx = if len > MAX_ALIGN_POINTS {
                    i * (len - 1) / (MAX_ALIGN_POINTS - 1)
                } else {
                    i
                };
                let pt = &pool_history[idx];
                let matching_block = if mono_blocks.is_empty() {
                    None
                } else {
                    let pos = mono_blocks.partition_point(|&(ts, _)| ts <= pt.timestamp);
                    Some(mono_blocks[pos.saturating_sub(1)].1)
                };
                let net_hps = matching_block
                    .map(|b| b.implied_hashrate)
                    .filter(|&v| v > 0.0)
                    .unwrap_or(live_net_hps);
                let pool_hps = pt.hashrate_hps as f64;
                let share_pct = if net_hps > 0.0 {
                    clamp_pool_pct((pool_hps / net_hps) * 100.0, 100.0)
                } else {
                    0.0
                };
                PoolNetSample {
                    timestamp: pt.timestamp,
                    height: matching_block.map(|b| b.height),
                    net_hps,
                    pool_hps,
                    share_pct,
                }
            })
            .collect();
    }

    if fallback_local_history.len() >= 2 {
        let n = fallback_local_history.len();
        let net_baseline = live_net_hps.max(
            block_series
                .last()
                .map(|b| b.implied_hashrate)
                .unwrap_or(0.0),
        );
        return fallback_local_history
            .iter()
            .enumerate()
            .map(|(i, &ph)| {
                let pool_hps = ph as f64;
                let share_pct = if net_baseline > 0.0 {
                    clamp_pool_pct((pool_hps / net_baseline) * 100.0, 100.0)
                } else {
                    0.0
                };
                // `sample_miner_hashrate` samples every 500ms.
                let offset = ((n - 1 - i) as u64) / 2;
                PoolNetSample {
                    timestamp: now_ts.saturating_sub(offset),
                    height: block_series.last().map(|b| b.height),
                    net_hps: net_baseline,
                    pool_hps,
                    share_pct,
                }
            })
            .collect();
    }

    if !block_series.is_empty() {
        let start = block_series.len().saturating_sub(24);
        let slice = &block_series[start..];
        let last_idx = slice.len().saturating_sub(1);
        return slice
            .iter()
            .enumerate()
            .map(|(i, b)| {
                let net_hps = b.implied_hashrate.max(0.0);
                let pool_hps = if i == last_idx {
                    live_pool_hps as f64
                } else {
                    0.0
                };
                let share_pct = if net_hps > 0.0 {
                    clamp_pool_pct((pool_hps / net_hps) * 100.0, 100.0)
                } else {
                    0.0
                };
                PoolNetSample {
                    timestamp: b.timestamp,
                    height: Some(b.height),
                    net_hps,
                    pool_hps,
                    share_pct,
                }
            })
            .collect();
    }

    Vec::new()
}

fn is_valid_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PoolSubTab {
    OverviewAndWorkers,
    Blocks,
    Payouts,
    FleetAndScores,
}

impl ScrupleApp {
    /// Clean 2x2 labeled pool configuration form shared between `Overview` and `Pool`.
    pub(crate) fn render_pool_profile_editor(
        &mut self,
        ui: &mut Ui,
        _snap: &UiSnapshot,
        p: &Palette,
    ) {
        let is_editing = self.editing_pool_idx.is_some();
        let form_title = if is_editing {
            "Edit Saved Pool Profile"
        } else {
            "Add Pool Profile"
        };

        let active_wallet_addr = self.default_pool_wallet_payout_address();

        ui.horizontal(|ui| {
            card_eyebrow(ui, p, form_title);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                pill_badge(ui, p, PROTOCOL_VERSION, p.info);
            });
        });
        ui.add_space(8.0);

        let url_trimmed = self.new_pool_url.trim().to_string();
        let url_valid = !url_trimmed.is_empty() && validate_pool_url(&url_trimmed).is_ok();
        let addr_trimmed = self.new_pool_addr.trim().to_string();
        let addr_valid = addr_trimmed.is_empty()
            || parse_address_for_network(&addr_trimmed, self.network).is_ok();
        let name_ok = !self.new_pool_name.trim().is_empty();

        let render_name_and_url = |app: &mut Self, ui: &mut Ui| {
            // 1. Pool Display Name
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Pool Display Name")
                            .font(FontId::new(12.0, font_semibold()))
                            .color(p.text_primary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if name_ok {
                            pill_badge(ui, p, "OK", p.success);
                        } else {
                            pill_badge(ui, p, "Required", p.warning);
                        }
                    });
                });
                ui.add(
                    egui::TextEdit::singleline(&mut app.new_pool_name)
                        .font(FontId::new(12.5, FontFamily::Proportional))
                        .hint_text("e.g. Community Pool")
                        .margin(Margin::symmetric(10, 8))
                        .desired_width(f32::INFINITY),
                );
                ui.label(
                    RichText::new("Friendly label shown in your saved pool selector.")
                        .font(FontId::new(11.0, FontFamily::Proportional))
                        .color(p.text_muted),
                );
            });

            ui.add_space(10.0);

            // 2. Pool WebSocket URL
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Pool WebSocket URL")
                            .font(FontId::new(12.0, font_semibold()))
                            .color(p.text_primary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if url_trimmed.is_empty() {
                            pill_badge(ui, p, "ws:// or wss://", p.text_muted);
                        } else if url_valid {
                            let is_tls = url_trimmed
                                .get(..6)
                                .is_some_and(|s| s.eq_ignore_ascii_case("wss://"));
                            pill_badge(
                                ui,
                                p,
                                if is_tls { "wss · TLS" } else { "ws · Plain" },
                                if is_tls { p.success } else { p.warning },
                            );
                        } else {
                            pill_badge(ui, p, "Invalid URL", p.danger);
                        }
                    });
                });
                ui.add(
                    egui::TextEdit::singleline(&mut app.new_pool_url)
                        .font(FontId::new(12.5, FontFamily::Monospace))
                        .hint_text("wss://pool.example.com/ws")
                        .margin(Margin::symmetric(10, 8))
                        .desired_width(f32::INFINITY),
                );
                ui.label(
                    RichText::new("Server ws:// or wss:// endpoint speaking scruple-pool-v1.")
                        .font(FontId::new(11.0, FontFamily::Proportional))
                        .color(p.text_muted),
                );
                if url_valid && is_unencrypted_remote_pool_url(&url_trimmed) {
                    ui.label(
                        RichText::new("Warning: remote ws:// traffic is unencrypted; prefer wss:// outside localhost.")
                            .font(FontId::new(11.0, font_semibold()))
                            .color(p.warning),
                    );
                }
            });
        };

        let render_worker_and_addr = |app: &mut Self, ui: &mut Ui| {
            // 3. Worker Name
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                let eff_worker = if app.new_pool_worker.trim().is_empty() {
                    "desktop"
                } else {
                    app.new_pool_worker.trim()
                };
                let worker_tag = format!("@{eff_worker}");
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Worker Name (This Machine)")
                            .font(FontId::new(12.0, font_semibold()))
                            .color(p.text_primary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        pill_badge(ui, p, &worker_tag, p.accent);
                    });
                });
                ui.add(
                    egui::TextEdit::singleline(&mut app.new_pool_worker)
                        .font(FontId::new(12.5, FontFamily::Monospace))
                        .hint_text("desktop")
                        .margin(Margin::symmetric(10, 8))
                        .desired_width(f32::INFINITY),
                );
                ui.label(
                    RichText::new(
                        "Identifies this rig in your connected worker list (blank -> desktop).",
                    )
                    .font(FontId::new(11.0, FontFamily::Proportional))
                    .color(p.text_muted),
                );
            });

            ui.add_space(10.0);

            // 4. Payout Address Override
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Payout Address (Optional Override)")
                            .font(FontId::new(12.0, font_semibold()))
                            .color(p.text_primary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if addr_trimmed.is_empty() {
                            if let Some(ref wa) = active_wallet_addr {
                                pill_badge(ui, p, &format!("Wallet {}", short(wa, 6)), p.info);
                            } else {
                                pill_badge(ui, p, "Wallet Default", p.text_muted);
                            }
                        } else if addr_valid {
                            pill_badge(ui, p, "Valid Custom Addr", p.success);
                        } else {
                            pill_badge(ui, p, "Invalid Addr", p.danger);
                        }
                    });
                });
                ui.add(
                    egui::TextEdit::singleline(&mut app.new_pool_addr)
                        .font(FontId::new(12.5, FontFamily::Monospace))
                        .hint_text("Leave blank to use open wallet's receive address")
                        .margin(Margin::symmetric(10, 8))
                        .desired_width(f32::INFINITY),
                );
                let hrp_sample = match app.network {
                    scruple::params::Network::Testnet => "txsl1…",
                    scruple::params::Network::Devnet => "dxsl1…",
                    scruple::params::Network::Mainnet => "xsl1…",
                };
                ui.label(
                    RichText::new(format!(
                        "Optional {hrp_sample} override; leave blank to auto-credit your open wallet.",
                    ))
                    .font(FontId::new(11.0, FontFamily::Proportional))
                    .color(p.text_muted),
                );
            });
        };

        let avail = ui.available_width();
        if avail >= 660.0 {
            let gap = 16.0;
            let col_w = (avail - gap) * 0.5;
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                ui.allocate_ui_with_layout(
                    Vec2::new(col_w, 0.0),
                    Layout::top_down(Align::LEFT),
                    |ui| {
                        ui.set_min_width(col_w);
                        ui.set_max_width(col_w);
                        render_name_and_url(self, ui);
                    },
                );
                ui.allocate_ui_with_layout(
                    Vec2::new(col_w, 0.0),
                    Layout::top_down(Align::LEFT),
                    |ui| {
                        ui.set_min_width(col_w);
                        ui.set_max_width(col_w);
                        render_worker_and_addr(self, ui);
                    },
                );
            });
        } else {
            render_name_and_url(self, ui);
            ui.add_space(10.0);
            render_worker_and_addr(self, ui);
        }

        ui.add_space(10.0);
        let save_enabled = name_ok && url_valid && addr_valid;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
            if action_button(
                ui,
                p,
                if is_editing {
                    "Update Pool Profile"
                } else {
                    "Save Pool Profile"
                },
                Some(Icon::Check),
                ButtonTone::Primary,
                save_enabled,
                false,
            )
            .clicked()
            {
                self.add_saved_pool();
            }
            if !self.saved_pools.is_empty()
                && action_button(
                    ui,
                    p,
                    "Cancel",
                    Some(Icon::Close),
                    ButtonTone::Secondary,
                    true,
                    false,
                )
                .clicked()
            {
                self.cancel_pool_editor();
            }
        });
    }

    // ------------------------------------------------------------ dedicated Solo Miner view

    pub(crate) fn tab_solo_miner(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let is_mining = self.miner.running.load(Ordering::Relaxed);
        let is_single = self.miner.single_running.load(Ordering::Relaxed);
        let pool_active = self.miner.pool_active.load(Ordering::Relaxed);
        let is_solo_running = is_mining && !pool_active;
        let solo_active = is_solo_running || is_single;
        let hps = if !pool_active {
            self.miner.hashrate.load(Ordering::Relaxed)
        } else {
            0
        };
        let found = self.miner.blocks_found.load(Ordering::Relaxed);
        let total_hashes = if !pool_active {
            self.miner.total_hashes.load(Ordering::Relaxed)
        } else {
            0
        };
        let local_best_diff = if !pool_active {
            self.miner.best_difficulty.load(Ordering::Relaxed)
        } else {
            0
        };
        let init_dataset = !pool_active && self.miner.initializing_dataset.load(Ordering::Relaxed);
        let wallet_open = self.is_wallet_open();

        let diff_summary = compute_network_difficulty_summary(
            self.network,
            snap.target_bits,
            &snap.analytics.block_series,
        );
        let expected_hashes = diff_summary.next_expected_hashes.max(1.0);
        let net_hps = snap.analytics.current_implied_hashrate;
        let solo_eta = if hps > 0 {
            fmt_duration_short((expected_hashes / hps as f64).round() as u64)
        } else {
            "—".into()
        };

        let immature_amt = snap
            .wallet_balance
            .map(|b| fmt_xsl_sym(b.immature))
            .unwrap_or_else(|| format!("0.00 {TICKER}"));
        let immature_sub = format!(
            "{} coinbase UTXO(s) maturing",
            snap.utxos.iter().filter(|u| !u.mature).count()
        );
        let your_hps_val = fmt_hashrate(hps as f64);
        let net_hps_val = fmt_hashrate(net_hps);

        egui::ScrollArea::vertical()
            .id_salt("solo_miner_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 14.0;

                // TOP 4-TILE SOLO KPI STRIP DIRECTLY ON CANVAS
                metric_tile_grid(
                    ui,
                    p,
                    &[
                        MetricTile {
                            title: "Your Hashrate",
                            value: &your_hps_val,
                            subtitle: Some(if self.miner_full_mem {
                                "Full 2 GB Dataset"
                            } else {
                                "Light 256 MB Cache"
                            }),
                            accent: if is_solo_running || is_single {
                                p.success
                            } else {
                                p.text_secondary
                            },
                        },
                        MetricTile {
                            title: "Network Hashrate",
                            value: &net_hps_val,
                            subtitle: Some("Implied LWMA"),
                            accent: p.info,
                        },
                        MetricTile {
                            title: "Est. Solo Block ETA",
                            value: &solo_eta,
                            subtitle: Some("Poisson expected"),
                            accent: p.accent,
                        },
                        MetricTile {
                            title: "Immature Rewards",
                            value: &immature_amt,
                            subtitle: Some(&immature_sub),
                            accent: p.warning,
                        },
                    ],
                    155.0,
                );

                // 1. SOLO HARDWARE CONTROLS + PAYOUT TARGET IN ONE CLEAN CARD
                let display_payout = (!pool_active)
                    .then(|| self.miner.active_payout())
                    .flatten()
                    .map(|pay| (pay.hd_index, self.receive_address_display(&pay.address)))
                    .or_else(|| {
                        self.next_unused_receive_preview(snap)
                            .map(|(idx, addr, _)| (idx, addr))
                    });

                card(ui, p, |ui| {
                    toolbar_row(
                        ui,
                        26.0,
                        195.0,
                        |ui| {
                            let (ic_r, _) =
                                ui.allocate_exact_size(Vec2::splat(16.0), eframe::egui::Sense::hover());
                            paint_icon(
                                ui.painter(),
                                ic_r,
                                Icon::Cpu,
                                if is_solo_running || is_single {
                                    p.success
                                } else {
                                    p.accent
                                },
                            );
                            ui.label(
                                RichText::new("Solo Node RandomX Miner")
                                    .font(FontId::new(15.0, font_bold()))
                                    .color(p.text_primary),
                            );
                            pill_badge(ui, p, "Local Embedded Node", p.info);
                            if pool_active && is_mining {
                                pill_badge(ui, p, "Pool Miner Active", p.warning);
                            }
                        },
                        |ui| {
                            pill_badge(
                                ui,
                                p,
                                &format!("Found: {found}"),
                                if found > 0 { p.success } else { p.text_muted },
                            );
                            status_pill(
                                ui,
                                p,
                                &format!("{hps} H/s"),
                                if is_solo_running || is_single {
                                    p.success
                                } else {
                                    p.text_muted
                                },
                                is_solo_running || is_single,
                            );
                        },
                    );

                    ui.add_space(10.0);
                    let samples: Vec<u64> = self.hashrate_history.iter().copied().collect();
                    sparkline_chart(
                        ui,
                        p,
                        &samples,
                        if is_solo_running || is_single {
                            p.success
                        } else {
                            p.accent
                        },
                        80.0,
                    );

                    ui.add_space(12.0);
                    hairline(ui, p);
                    ui.add_space(10.0);

                    let mut solo_cmd = 0u8;
                    toolbar_row(
                        ui,
                        34.0,
                        290.0,
                        |ui| {
                            ui.add_enabled_ui(!is_mining && !is_single, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = Vec2::new(10.0, 6.0);
                                    ui.spacing_mut().slider_width = 130.0;
                                    ui.label(
                                        RichText::new("CPU Threads")
                                            .font(FontId::new(12.5, font_semibold()))
                                            .color(p.text_secondary),
                                    );
                                    ui.add(
                                        egui::Slider::new(
                                            &mut self.miner_threads,
                                            1..=self.max_threads,
                                        )
                                        .integer()
                                        .show_value(true),
                                    );

                                    let mut full_mem = self.miner_full_mem;
                                    if segmented_control(
                                        ui,
                                        p,
                                        &mut full_mem,
                                        &[
                                            (false, "Light · 256 MB"),
                                            (true, "Full-Mem · 2 GB"),
                                        ],
                                    ) {
                                        self.miner_full_mem = full_mem;
                                    }
                                });
                            });
                        },
                        |ui| {
                            if is_single {
                                if action_button(
                                    ui,
                                    p,
                                    "Cancel 1-Block Mine",
                                    Some(Icon::Close),
                                    ButtonTone::Danger,
                                    true,
                                    false,
                                )
                                .clicked()
                                {
                                    solo_cmd = 1;
                                }
                            } else if action_button(
                                ui,
                                p,
                                "Mine 1 Block",
                                Some(Icon::Cpu),
                                ButtonTone::Secondary,
                                wallet_open && !is_mining,
                                false,
                            )
                            .clicked()
                            {
                                solo_cmd = 2;
                            }

                            if is_mining {
                                if action_button(
                                    ui,
                                    p,
                                    "Stop Mining",
                                    Some(Icon::Close),
                                    ButtonTone::Danger,
                                    true,
                                    false,
                                )
                                .clicked()
                                {
                                    solo_cmd = 3;
                                }
                            } else if action_button(
                                ui,
                                p,
                                "Start Solo Mining",
                                Some(Icon::Cpu),
                                ButtonTone::Primary,
                                wallet_open && !is_single,
                                false,
                            )
                            .clicked()
                            {
                                solo_cmd = 4;
                            }
                        },
                    );
                    match solo_cmd {
                        1 | 3 => self.stop_background_miner(),
                        2 => {
                            self.miner_pool_mode = false;
                            self.mine_single_block(&snap.used_addr_hashes);
                        }
                        4 => {
                            self.miner_pool_mode = false;
                            self.start_background_miner(&snap.used_addr_hashes);
                        }
                        _ => {}
                    }

                    ui.add_space(6.0);
                    ui.add_enabled_ui(!is_mining && !is_single, |ui| {
                        self.render_idle_mining_controls(ui, p);
                    });

                    if init_dataset {
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(
                                "Initializing 2 GB RandomX dataset — hashing begins automatically…",
                            )
                            .font(FontId::new(12.0, font_semibold()))
                            .color(p.warning),
                        );
                    }

                    ui.add_space(12.0);
                    hairline(ui, p);
                    ui.add_space(10.0);

                    if let Some((idx, ref addr)) = display_payout {
                        let avail_addr_w = (ui.available_width() - 320.0).max(120.0);
                        let shown_addr = fit_str_middle(addr, avail_addr_w, 7.2, 8);
                        let addr_url = explorer::address_url(self.network, addr);
                        let addr_tip =
                            explorer::explorer_tooltip("payout address", &addr_url, self.network);
                        let is_copied = self.was_just_copied(addr);
                        let mut open_addr_url = false;
                        let mut copy_addr_clicked = false;
                        toolbar_row(
                            ui,
                            26.0,
                            130.0,
                            |ui| {
                                card_eyebrow(ui, p, "Rotating Coinbase Payout Target");
                                let idx_str = idx
                                    .map(|i| format!("HD #{i}"))
                                    .unwrap_or_else(|| "Non-HD".into());
                                pill_badge(ui, p, &idx_str, p.accent);
                                if explorer_link(
                                    ui,
                                    p,
                                    &shown_addr,
                                    FontId::new(12.0, FontFamily::Monospace),
                                    p.text_primary,
                                    &addr_tip,
                                )
                                .clicked()
                                {
                                    open_addr_url = true;
                                }
                            },
                            |ui| {
                                if small_pill_button(
                                    ui,
                                    p,
                                    if is_copied { "Copied" } else { "Copy Address" },
                                    Some(if is_copied { Icon::Check } else { Icon::Copy }),
                                    if is_copied { Some(p.success) } else { None },
                                )
                                .clicked()
                                {
                                    ui.ctx().copy_text(addr.clone());
                                    copy_addr_clicked = true;
                                }
                            },
                        );
                        if open_addr_url {
                            self.open_explorer_url(&addr_url);
                        }
                        if copy_addr_clicked {
                            self.mark_copied(addr);
                            self.set_ok("Active solo payout address copied.");
                        }
                    } else {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(8.0, 4.0);
                            card_eyebrow(ui, p, "Rotating Coinbase Payout Target");
                            ui.label(
                                RichText::new(
                                    "Select or create a wallet in the sidebar to derive a coinbase payout target.",
                                )
                                .font(FontId::new(12.0, FontFamily::Proportional))
                                .color(p.text_muted),
                            );
                        });
                    }
                });

                // 2. POISSON ODDS RADAR & LIVE BLOCK PULSE / COINBASE MATURITY
                self.render_odds_radar_card(
                    ui,
                    p,
                    solo_active,
                    hps,
                    total_hashes,
                    local_best_diff,
                    expected_hashes,
                );
                self.render_block_pulse_card(ui, snap, p);

                ui.add_space(12.0);
            });
    }

    // ------------------------------------------------------------ dedicated Pool tab

    pub(crate) fn tab_pool(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let is_mining = self.miner.running.load(Ordering::Relaxed);
        let is_single = self.miner.single_running.load(Ordering::Relaxed);
        let ws_pool_active = self.miner.pool_active.load(Ordering::Relaxed);
        let ws_raw = self.miner.pool_snapshot();
        let ws_snap = if is_mining && ws_pool_active {
            ws_raw.clone()
        } else {
            None
        };
        let ws_err_msg = ws_raw.as_ref().and_then(|s| s.last_error.as_deref());
        let wallet_open = self.is_wallet_open();
        let selected_entry = self.saved_pools.get(self.selected_pool_idx).cloned();
        let (rest_opt, rest_err) = {
            let g = self.pool_poller_state.lock().unwrap();
            (g.latest.clone(), g.last_error.clone())
        };
        let merged = merge_pool_telemetry(
            ws_snap.as_ref(),
            rest_opt.as_deref(),
            selected_entry.as_ref().map(|e| e.name.as_str()),
            selected_entry.as_ref().map(|e| e.url.as_str()),
            ws_err_msg,
            rest_err.as_deref(),
        );

        let expected_hashes = target_expected_hashes(snap.target_bits).max(1.0);
        let net_hps = snap.analytics.current_implied_hashrate;
        let local_hps = if is_mining && ws_pool_active {
            self.miner.hashrate.load(Ordering::Relaxed)
        } else {
            0
        };
        let net_share_pct = clamp_pool_pct(
            rest_opt
                .as_deref()
                .map(|r| r.pool_network_share_pct)
                .filter(|&v| v.is_finite() && v > 0.0)
                .unwrap_or_else(|| {
                    if net_hps > 0.0 && merged.pool_hps > 0 {
                        (merged.pool_hps as f64 / net_hps) * 100.0
                    } else {
                        0.0
                    }
                }),
            100.0,
        );

        let min_pay = if merged.min_payout_grains > 0 {
            merged.min_payout_grains
        } else {
            10_000_000
        };
        let min_pay_pct =
            ((merged.pending_grains as f64 / min_pay as f64) * 100.0).clamp(0.0, 100.0);
        let pending_val = format!("{} {TICKER}", fmt_xsl(merged.pending_grains));
        let pending_sub = format!("{min_pay_pct:.0}% of {} {TICKER} min", fmt_xsl(min_pay));

        let paid_val = format!("{} {TICKER}", fmt_xsl(merged.paid_grains));
        let paid_sub =
            if merged.estimated_pplns_share_pct > 0.0 || merged.estimated_next_block_grains > 0 {
                format!(
                    "Next blk est ~{} {TICKER} ({:.1}%)",
                    fmt_xsl(merged.estimated_next_block_grains),
                    merged.estimated_pplns_share_pct
                )
            } else {
                format!(
                    "Pool total paid: {} {TICKER}",
                    fmt_xsl(merged.total_paid_grains)
                )
            };

        let shares_val = format!(
            "{} ok / {} rej",
            merged.accepted_shares, merged.rejected_shares
        );
        let shares_sub = if merged.best_difficulty > 0 {
            format!(
                "Best roll 1-in-{}",
                fmt_compact_num(merged.best_difficulty as f64)
            )
        } else {
            format!("Round {} shares", merged.round_shares)
        };

        let pool_hps_val = fmt_hashrate(merged.pool_hps as f64);
        let pool_hps_sub = fmt_pool_hashrate_subtitle(net_share_pct, net_hps, merged.unique_miners);

        egui::ScrollArea::vertical()
            .id_salt("pool_tab_scroll")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 14.0;

                match self.pool_sub_tab {
                    PoolSubTab::OverviewAndWorkers => {
                        // CARD 1: COMPACT POOL MINER CONTROL BAR
                        let adding_pool = self.adding_pool;
                        let editing_existing = self.editing_pool_idx.is_some();
                        let mut pool_btn = 0u8;
                        let mut pool_cmd = 0u8;
                        let can_start_pool = selected_entry
                            .as_ref()
                            .is_some_and(|e| wallet_open || !e.custom_address.trim().is_empty());

                        card(ui, p, |ui| {
                            // Row 1: Title + Status Pill (left) | Refresh + Profile Actions (right)
                            toolbar_row(
                                ui,
                                28.0,
                                260.0,
                                |ui| {
                                    let (ic_r, _) = ui.allocate_exact_size(
                                        Vec2::splat(16.0),
                                        eframe::egui::Sense::hover(),
                                    );
                                    paint_icon(
                                        ui.painter(),
                                        ic_r,
                                        Icon::Pool,
                                        if is_mining && ws_pool_active && merged.connected_ws {
                                            p.success
                                        } else {
                                            p.accent
                                        },
                                    );
                                    ui.label(
                                        RichText::new("Pool Miner Control")
                                            .font(FontId::new(14.5, font_bold()))
                                            .color(p.text_primary),
                                    );
                                    let (badge_txt, badge_col, pulse) =
                                        if is_mining && ws_pool_active {
                                            if merged.connected_ws {
                                                (
                                                    format!("{} · Live · WS", merged.pool_name),
                                                    p.success,
                                                    true,
                                                )
                                            } else {
                                                (
                                                    format!("{} · Connecting…", merged.pool_name),
                                                    p.warning,
                                                    true,
                                                )
                                            }
                                        } else if merged.rest_ok {
                                            (
                                                format!(
                                                    "{} · {:.2}% fee",
                                                    merged.pool_name,
                                                    merged.fee_bps as f64 / 100.0
                                                ),
                                                p.info,
                                                false,
                                            )
                                        } else if merged.configured {
                                            (
                                                format!("{} · Polling…", merged.pool_name),
                                                p.warning,
                                                false,
                                            )
                                        } else {
                                            ("No Pool Saved".to_string(), p.text_muted, false)
                                        };
                                    status_pill(ui, p, &badge_txt, badge_col, pulse);
                                    if ws_snap.as_ref().is_some_and(|ps| ps.plaintext_ws)
                                        || selected_entry
                                            .as_ref()
                                            .is_some_and(|e| is_unencrypted_remote_pool_url(&e.url))
                                    {
                                        pill_badge(ui, p, "ws://", p.warning);
                                    }
                                },
                                |ui| {
                                    if merged.configured
                                        && small_pill_button(
                                            ui,
                                            p,
                                            "Refresh",
                                            Some(Icon::Refresh),
                                            None,
                                        )
                                        .clicked()
                                    {
                                        self.pool_poller_wake.store(true, Ordering::Release);
                                    }
                                    if let Some(ref entry) = selected_entry {
                                        if wallet_open
                                            && !is_mining
                                            && entry.custom_address.trim().is_empty()
                                            && !is_unencrypted_remote_pool_url(&entry.url)
                                            && self.pool_account_opt_in_url.as_deref()
                                                != Some(entry.url.as_str())
                                            && small_pill_button(
                                                ui,
                                                p,
                                                "Load Wallet Stats",
                                                Some(Icon::Wallet),
                                                Some(p.info),
                                            )
                                            .on_hover_text(
                                                "Look up this wallet's pending balance and workers on the pool over TLS",
                                            )
                                            .clicked()
                                        {
                                            self.pool_account_opt_in_url = Some(entry.url.clone());
                                            self.sync_pool_visualizer_target();
                                            self.pool_poller_wake.store(true, Ordering::Release);
                                        }
                                    }
                                    ui.add_enabled_ui(!is_mining && !is_single, |ui| {
                                        if !self.saved_pools.is_empty()
                                            && small_pill_button(
                                                ui,
                                                p,
                                                if adding_pool && !editing_existing {
                                                    "Close Form"
                                                } else {
                                                    "+ New Pool"
                                                },
                                                None,
                                                Some(p.accent),
                                            )
                                            .clicked()
                                        {
                                            pool_btn = 3;
                                        }
                                        if selected_entry.is_some()
                                            && small_pill_button(
                                                ui,
                                                p,
                                                if adding_pool && editing_existing {
                                                    "Close Edit"
                                                } else {
                                                    "Edit"
                                                },
                                                None,
                                                None,
                                            )
                                            .clicked()
                                        {
                                            pool_btn = 2;
                                        }
                                        if selected_entry.is_some()
                                            && small_pill_button(
                                                ui,
                                                p,
                                                "Remove",
                                                Some(Icon::Close),
                                                Some(p.danger),
                                            )
                                            .clicked()
                                        {
                                            pool_btn = 1;
                                        }
                                    });
                                },
                            );

                            ui.add_space(10.0);

                            // Row 2: Saved Pool selector + Threads + Light/Full-Mem + worker summary | Start/Stop
                            let combo_w = (ui.available_width() * 0.22).clamp(135.0, 215.0);
                            toolbar_row(
                                ui,
                                34.0,
                                185.0,
                                |ui| {
                                    ui.add_enabled_ui(!is_mining && !is_single, |ui| {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.spacing_mut().item_spacing = Vec2::new(10.0, 6.0);
                                            ui.spacing_mut().slider_width = 96.0;

                                            let selected_label = selected_entry
                                                .as_ref()
                                                .map(|e| {
                                                    format!(
                                                        "{} ({})",
                                                        fit_str_middle(&e.name, 95.0, 7.2, 6),
                                                        short(&e.url, 12)
                                                    )
                                                })
                                                .unwrap_or_else(|| "No pools saved".to_string());
                                            let prev_pool_idx = self.selected_pool_idx;
                                            egui::ComboBox::from_id_salt("pool_tab_selector")
                                                .selected_text(selected_label)
                                                .width(combo_w)
                                                .show_ui(ui, |ui| {
                                                    for (idx, entry) in
                                                        self.saved_pools.iter().enumerate()
                                                    {
                                                        let lbl = format!(
                                                            "{} — {}",
                                                            entry.name,
                                                            short(&entry.url, 20)
                                                        );
                                                        ui.selectable_value(
                                                            &mut self.selected_pool_idx,
                                                            idx,
                                                            lbl,
                                                        );
                                                    }
                                                });
                                            self.on_selected_pool_changed(prev_pool_idx);

                                            ui.label(
                                                RichText::new("CPU")
                                                    .font(FontId::new(12.0, font_semibold()))
                                                    .color(p.text_secondary),
                                            );
                                            ui.add(
                                                egui::Slider::new(
                                                    &mut self.miner_threads,
                                                    1..=self.max_threads,
                                                )
                                                .integer()
                                                .show_value(true),
                                            );
                                            let mut full_mem = self.miner_full_mem;
                                            if segmented_control(
                                                ui,
                                                p,
                                                &mut full_mem,
                                                &[(false, "Light"), (true, "Full-Mem")],
                                            ) {
                                                self.miner_full_mem = full_mem;
                                            }
                                        });
                                    });

                                    if let Some(ref entry) = selected_entry {
                                        let worker_disp = if entry.worker.trim().is_empty() {
                                            "desktop"
                                        } else {
                                            entry.worker.trim()
                                        };
                                        let payout_short = if entry.custom_address.trim().is_empty()
                                        {
                                            "Wallet".to_owned()
                                        } else {
                                            short(
                                                &self.receive_address_display(
                                                    entry.custom_address.trim(),
                                                ),
                                                7,
                                            )
                                        };
                                        ui.label(
                                            RichText::new(format!(
                                                "@{worker_disp} · Payout: {payout_short}"
                                            ))
                                            .font(FontId::new(11.5, FontFamily::Monospace))
                                            .color(p.text_muted),
                                        )
                                        .on_hover_text(format!("Endpoint: {}", entry.url));
                                    }
                                },
                                |ui| {
                                    if is_mining && ws_pool_active {
                                        if action_button(
                                            ui,
                                            p,
                                            "Stop Pool Mining",
                                            Some(Icon::Close),
                                            ButtonTone::Danger,
                                            true,
                                            false,
                                        )
                                        .clicked()
                                        {
                                            pool_cmd = 1;
                                        }
                                    } else if action_button(
                                        ui,
                                        p,
                                        "Start Pool Mining",
                                        Some(Icon::Cpu),
                                        ButtonTone::Primary,
                                        can_start_pool && !is_mining && !is_single,
                                        false,
                                    )
                                    .clicked()
                                    {
                                        pool_cmd = 2;
                                    }
                                },
                            );

                            match pool_btn {
                                1 => self.remove_selected_pool(),
                                2 => {
                                    if adding_pool && editing_existing {
                                        self.cancel_pool_editor();
                                    } else {
                                        self.begin_edit_selected_pool();
                                    }
                                }
                                3 => {
                                    if adding_pool && !editing_existing {
                                        self.cancel_pool_editor();
                                    } else {
                                        self.begin_add_pool();
                                    }
                                }
                                _ => {}
                            }
                            match pool_cmd {
                                1 => self.stop_background_miner(),
                                2 => {
                                    self.miner_pool_mode = true;
                                    self.start_pool_miner();
                                }
                                _ => {}
                            }

                            ui.add_space(6.0);
                            ui.add_enabled_ui(!is_mining && !is_single, |ui| {
                                self.render_idle_mining_controls(ui, p);
                            });

                            if (self.adding_pool || self.saved_pools.is_empty())
                                && !is_mining
                                && !is_single
                            {
                                ui.add_space(10.0);
                                hairline(ui, p);
                                ui.add_space(10.0);
                                self.render_pool_profile_editor(ui, snap, p);
                            }

                            if let Some(ref ws_err) = merged.ws_error {
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new(format!("Pool WebSocket error: {ws_err}"))
                                        .font(FontId::new(11.5, FontFamily::Monospace))
                                        .color(p.danger),
                                );
                            }
                            if let Some(ref err) = merged.rest_error {
                                if !merged.rest_ok && merged.configured {
                                    ui.add_space(6.0);
                                    ui.label(
                                        RichText::new(format!("Pool REST poll note: {err}"))
                                            .font(FontId::new(11.5, FontFamily::Monospace))
                                            .color(p.warning),
                                    );
                                }
                            }
                        });

                        // 4-TILE POOL KPI STRIP DIRECTLY ON CANVAS
                        metric_tile_grid(
                            ui,
                            p,
                            &[
                                MetricTile {
                                    title: "Pending Balance",
                                    value: &pending_val,
                                    subtitle: Some(&pending_sub),
                                    accent: p.accent,
                                },
                                MetricTile {
                                    title: "Paid Out",
                                    value: &paid_val,
                                    subtitle: Some(&paid_sub),
                                    accent: p.success,
                                },
                                MetricTile {
                                    title: "Your Shares",
                                    value: &shares_val,
                                    subtitle: Some(&shares_sub),
                                    accent: p.info,
                                },
                                MetricTile {
                                    title: "Pool Hashrate",
                                    value: &pool_hps_val,
                                    subtitle: Some(&pool_hps_sub),
                                    accent: p.accent,
                                },
                            ],
                            155.0,
                        );

                        // CARD 2: POOL VS. NETWORK HASHRATE & ROUND / PAYOUT PROGRESS
                        self.render_pool_network_and_round_card(
                            ui,
                            p,
                            expected_hashes,
                            net_hps,
                            net_share_pct,
                            local_hps,
                            min_pay,
                            min_pay_pct,
                            &merged,
                            rest_opt.as_deref(),
                            &snap.analytics.block_series,
                        );

                        // CARD 3: YOUR CONNECTED WORKERS (100% FULL WIDTH)
                        self.render_my_pool_workers_card(
                            ui,
                            p,
                            selected_entry.as_ref().map(|e| e.worker.as_str()),
                            ws_snap.as_ref(),
                            rest_opt.as_deref(),
                            is_mining && ws_pool_active,
                        );
                    }
                    PoolSubTab::Blocks => {
                        let mut open_url: Option<String> = None;
                        render_pool_blocks_card(
                            ui,
                            p,
                            self.network,
                            rest_opt.as_deref(),
                            &mut open_url,
                        );
                        if let Some(url) = open_url {
                            self.open_explorer_url(&url);
                        }
                    }
                    PoolSubTab::Payouts => {
                        let mut open_url: Option<String> = None;
                        render_pool_payouts_card(
                            ui,
                            p,
                            self.network,
                            rest_opt.as_deref(),
                            &mut open_url,
                        );
                        if let Some(url) = open_url {
                            self.open_explorer_url(&url);
                        }
                    }
                    PoolSubTab::FleetAndScores => {
                        render_pool_fleet_and_scores(ui, p, rest_opt.as_deref());
                    }
                }

                ui.add_space(8.0);
            });
    }

    fn render_my_pool_workers_card(
        &self,
        ui: &mut Ui,
        p: &Palette,
        selected_worker: Option<&str>,
        ws_snap: Option<&scruple::pool::PoolStatusSnapshot>,
        rest: Option<&PoolRestOverview>,
        mining_ws: bool,
    ) {
        let local_worker_name = selected_worker
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("desktop");

        const MAX_RENDERED_WORKERS: usize = 64;
        let total_remote = rest.map(|r| r.miner_workers.len()).unwrap_or(0);
        let mut rows: Vec<(PoolWorkerSummary, bool)> = rest
            .map(|r| {
                r.miner_workers
                    .iter()
                    .take(MAX_RENDERED_WORKERS)
                    .map(|w| {
                        let is_local = mining_ws && w.worker_name == local_worker_name;
                        (w.clone(), is_local)
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        // Surface this machine's active WS worker immediately before the 6s REST poll finishes.
        if mining_ws && !rows.iter().any(|(_, is_local)| *is_local) {
            let local_hps = self.miner.hashrate.load(Ordering::Relaxed);
            if let Some(ws) = ws_snap {
                rows.insert(
                    0,
                    (
                        PoolWorkerSummary {
                            worker_id: String::new(),
                            address_short: String::new(),
                            worker_name: local_worker_name.to_owned(),
                            agent: "scruple-gui".to_owned(),
                            reported_hps: local_hps,
                            share_difficulty: ws.share_difficulty,
                            best_difficulty: ws.best_difficulty,
                            connected_secs: 0,
                        },
                        true,
                    ),
                );
            }
        }

        card(ui, p, |ui| {
            toolbar_row(
                ui,
                24.0,
                95.0,
                |ui| {
                    card_eyebrow(ui, p, "Your Connected Workers");
                },
                |ui| {
                    pill_badge(
                        ui,
                        p,
                        &if total_remote > rows.len() {
                            format!("{} of {} active", rows.len(), total_remote)
                        } else {
                            format!("{} active", rows.len())
                        },
                        if rows.is_empty() {
                            p.text_muted
                        } else {
                            p.success
                        },
                    );
                },
            );
            ui.add_space(8.0);

            if rows.is_empty() {
                ui.label(
                    RichText::new(
                        "No live workers found for your payout address yet. Click Start Pool Mining above or connect another rig pointing to the same payout address to see worker names and VarDiff here.",
                    )
                    .font(FontId::new(12.0, FontFamily::Proportional))
                    .color(p.text_muted),
                );
                return;
            }

            let inner_w = (ui.available_width() - LEDGER_PAD_X * 2.0 - 4.0).max(260.0);
            let show_uptime = inner_w >= 620.0;
            let show_client = inner_w >= 460.0;
            let specs: Vec<(ColSpec, Align)> = if show_uptime {
                vec![
                    (ColSpec::Flex(1.0, 140.0), Align::LEFT),
                    (ColSpec::Fixed(116.0), Align::LEFT),
                    (ColSpec::Fixed(92.0), Align::RIGHT),
                    (ColSpec::Fixed(78.0), Align::RIGHT),
                    (ColSpec::Fixed(96.0), Align::RIGHT),
                    (ColSpec::Fixed(72.0), Align::RIGHT),
                ]
            } else if show_client {
                vec![
                    (ColSpec::Flex(1.0, 120.0), Align::LEFT),
                    (ColSpec::Fixed(104.0), Align::LEFT),
                    (ColSpec::Fixed(86.0), Align::RIGHT),
                    (ColSpec::Fixed(72.0), Align::RIGHT),
                    (ColSpec::Fixed(88.0), Align::RIGHT),
                ]
            } else {
                vec![
                    (ColSpec::Flex(1.0, 110.0), Align::LEFT),
                    (ColSpec::Fixed(84.0), Align::RIGHT),
                    (ColSpec::Fixed(68.0), Align::RIGHT),
                    (ColSpec::Fixed(86.0), Align::RIGHT),
                ]
            };
            let (tracks, row_w) = resolve_tracks(inner_w, LEDGER_COL_GAP, &specs);
            render_ledger_viewport(ui, "pool_my_workers_ledger", row_w, |ui| {
                if show_uptime {
                    render_locked_header(
                        ui,
                        p,
                        &tracks,
                        &[
                            "Worker Name",
                            "Client",
                            "Hashrate",
                            "VarDiff",
                            "Best Roll",
                            "Uptime",
                        ],
                        row_w,
                    );
                } else if show_client {
                    render_locked_header(
                        ui,
                        p,
                        &tracks,
                        &["Worker Name", "Client", "Hashrate", "VarDiff", "Best Roll"],
                        row_w,
                    );
                } else {
                    render_locked_header(
                        ui,
                        p,
                        &tracks,
                        &["Worker Name", "Hashrate", "VarDiff", "Best Roll"],
                        row_w,
                    );
                }

                for (w, is_local) in rows.iter() {
                    let clean_wname = sanitize_pool_display_str(&w.worker_name, 32);
                    let wname = if clean_wname.is_empty() {
                        "default"
                    } else {
                        clean_wname.as_str()
                    };
                    let clean_agent = sanitize_pool_display_str(&w.agent, 28);
                    let agent_txt = if clean_agent.is_empty() {
                        "scruple"
                    } else {
                        clean_agent.as_str()
                    };
                    render_locked_row(ui, p, 38.0, row_w, false, false, &tracks, |col, ui, _| {
                        let logical_col = if show_client {
                            col
                        } else if col == 0 {
                            0
                        } else {
                            col + 1
                        };
                        match logical_col {
                            0 => {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                ui.label(
                                    RichText::new(wname)
                                        .font(FontId::new(12.5, font_bold()))
                                        .color(p.text_primary),
                                );
                                if *is_local {
                                    pill_badge(ui, p, "This PC", p.accent);
                                }
                            }
                            1 => {
                                ui.label(
                                    RichText::new(agent_txt)
                                        .font(FontId::new(11.5, FontFamily::Monospace))
                                        .color(p.text_secondary),
                                );
                            }
                            2 => {
                                ui.label(
                                    RichText::new(fmt_hashrate(w.reported_hps as f64))
                                        .font(FontId::new(12.0, FontFamily::Monospace))
                                        .color(p.success),
                                );
                            }
                            3 => {
                                ui.label(
                                    RichText::new(
                                        fmt_compact_num(w.share_difficulty.max(1) as f64),
                                    )
                                    .font(FontId::new(12.0, FontFamily::Monospace))
                                    .color(p.info),
                                );
                            }
                            4 => {
                                ui.label(
                                    RichText::new(if w.best_difficulty > 0 {
                                        format!(
                                            "1-in-{}",
                                            fmt_compact_num(w.best_difficulty as f64)
                                        )
                                    } else {
                                        "—".to_owned()
                                    })
                                    .font(FontId::new(12.0, FontFamily::Monospace))
                                    .color(p.accent),
                                );
                            }
                            _ => {
                                ui.label(
                                    RichText::new(if w.connected_secs > 0 {
                                        fmt_duration_short(w.connected_secs)
                                    } else {
                                        "live".to_owned()
                                    })
                                    .font(FontId::new(11.5, FontFamily::Monospace))
                                    .color(p.text_muted),
                                );
                            }
                        }
                    });
                }
            });
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn render_pool_network_and_round_card(
        &mut self,
        ui: &mut Ui,
        p: &Palette,
        expected_hashes: f64,
        net_hps: f64,
        net_share_pct: f64,
        local_hps: u64,
        min_pay: u64,
        min_pay_pct: f64,
        merged: &MergedPoolTelemetry,
        rest: Option<&PoolRestOverview>,
        block_series: &[BlockAnalyticsPoint],
    ) {
        let effort = clamp_pool_pct(rest.map(|r| r.current_effort_pct).unwrap_or(0.0), 9_999.9);
        let round_sh = rest
            .map(|r| {
                if r.pool_round_shares > 0 {
                    r.pool_round_shares
                } else {
                    r.round_shares
                }
            })
            .unwrap_or(merged.round_shares);
        let eta_secs = rest
            .map(|r| r.expected_block_eta_secs)
            .filter(|&v| v > 0)
            .or_else(|| {
                if merged.pool_hps > 0 {
                    Some((expected_hashes / merged.pool_hps as f64).round() as u64)
                } else {
                    None
                }
            });

        let pool_hist = rest.map(|r| r.hashrate_history.as_slice()).unwrap_or(&[]);
        let local_hist: Vec<u64> = self.pool_hashrate_history.iter().copied().collect();
        let samples = align_pool_and_network_series(
            block_series,
            pool_hist,
            &local_hist,
            merged.pool_hps,
            net_hps,
            now_unix_secs(),
        );

        card(ui, p, |ui| {
            // Header with Pool vs Network summary + Hashrate (H/s) vs Net Share (%) toggle
            toolbar_row(
                ui,
                26.0,
                220.0,
                |ui| {
                    card_eyebrow(ui, p, "Pool vs. Network Hashrate & Round Progress");
                    pill_badge(
                        ui,
                        p,
                        &format!(
                            "{} vs {} ({net_share_pct:.1}%)",
                            fmt_hashrate(merged.pool_hps as f64),
                            if net_hps > 0.0 {
                                fmt_hashrate(net_hps)
                            } else {
                                "—".to_owned()
                            }
                        ),
                        p.accent,
                    );
                },
                |ui| {
                    segmented_control(
                        ui,
                        p,
                        &mut self.pool_chart_share_mode,
                        &[(false, "Hashrate (H/s)"), (true, "Net Share (%)")],
                    );
                },
            );
            ui.add_space(10.0);

            // Stacked horizontal share bar: This PC | Other Pool Miners | Rest of Network
            let local_f = (local_hps as f64).min(merged.pool_hps.max(local_hps) as f64);
            let pool_f = (merged.pool_hps as f64).max(local_f);
            let other_pool_f = (pool_f - local_f).max(0.0);
            let has_any_hps = net_hps > 0.0 || pool_f > 0.0;
            let total_denom = if has_any_hps {
                net_hps.max(pool_f).max(1.0)
            } else {
                1.0
            };
            let rest_net_f = if has_any_hps {
                (total_denom - pool_f).max(0.0)
            } else {
                0.0
            };
            let local_frac = if has_any_hps {
                (local_f / total_denom).clamp(0.0, 1.0) as f32
            } else {
                0.0
            };
            let other_frac = if has_any_hps {
                (other_pool_f / total_denom).clamp(0.0, 1.0) as f32
            } else {
                0.0
            };
            let bar_w = ui.available_width().max(120.0);
            let (bar_rect, _) = ui.allocate_exact_size(Vec2::new(bar_w, 8.0), Sense::hover());
            let painter = ui.painter();
            painter.rect_filled(bar_rect, CornerRadius::same(4), p.bg_inset);
            painter.rect_stroke(
                bar_rect,
                CornerRadius::same(4),
                Stroke::new(1.0, p.border_subtle),
                egui::StrokeKind::Inside,
            );
            let local_w = (bar_w * local_frac).max(if local_f > 0.0 { 3.0 } else { 0.0 });
            let other_w = ((bar_w - local_w) * other_frac / (1.0 - local_frac).max(0.0001))
                .min(bar_w - local_w);
            let other_w = if other_pool_f > 0.0 {
                (bar_w * other_frac).max(3.0).min(bar_w - local_w)
            } else {
                other_w.max(0.0)
            };
            if local_w > 0.0 {
                let r = egui::Rect::from_min_size(bar_rect.min, Vec2::new(local_w, 8.0));
                painter.rect_filled(r, CornerRadius::same(4), p.success);
            }
            if other_w > 0.0 {
                let r = egui::Rect::from_min_size(
                    Pos2::new(bar_rect.min.x + local_w, bar_rect.min.y),
                    Vec2::new(other_w, 8.0),
                );
                painter.rect_filled(r, CornerRadius::same(2), p.accent);
            }
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(14.0, 4.0);
                let local_pct = (local_f / total_denom) * 100.0;
                let other_pct = (other_pool_f / total_denom) * 100.0;
                let rest_pct = (rest_net_f / total_denom) * 100.0;
                let legend = [
                    (
                        p.success,
                        format!("This PC: {} ({local_pct:.1}%)", fmt_hashrate(local_f)),
                    ),
                    (
                        p.accent,
                        format!(
                            "Other Pool Miners: {} ({other_pct:.1}%)",
                            fmt_hashrate(other_pool_f)
                        ),
                    ),
                    (
                        p.info,
                        format!(
                            "Rest of Network: {} ({rest_pct:.1}%)",
                            fmt_hashrate(rest_net_f)
                        ),
                    ),
                ];
                for (dot_c, lbl) in legend {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 5.0;
                        let (dr, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                        ui.painter().circle_filled(dr.center(), 3.5, dot_c);
                        ui.label(
                            RichText::new(lbl)
                                .font(FontId::new(11.0, FontFamily::Monospace))
                                .color(p.text_secondary),
                        );
                    });
                }
            });

            ui.add_space(10.0);

            // Time-aligned dual comparison chart
            let chart_w = ui.available_width().max(200.0);
            let chart_h = 148.0;
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(chart_w, chart_h), Sense::hover());
            let painter = ui.painter();

            if samples.len() < 2 {
                painter.text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    "Collecting aligned pool & network samples…",
                    FontId::new(12.0, FontFamily::Proportional),
                    p.text_muted,
                );
            } else {
                let inner = rect.shrink2(Vec2::new(4.0, 14.0));
                for frac in [0.0_f32, 0.25, 0.5, 0.75] {
                    let y = inner.max.y - inner.height() * frac;
                    painter.line_segment(
                        [Pos2::new(inner.min.x, y), Pos2::new(inner.max.x, y)],
                        Stroke::new(1.0, p.border_subtle),
                    );
                }
                let step_x = inner.width() / (samples.len() - 1) as f32;

                if self.pool_chart_share_mode {
                    let max_pct = samples.iter().map(|s| s.share_pct).fold(0.0_f64, f64::max);
                    let hi = (max_pct * 1.15).clamp(5.0, 100.0);
                    let pts: Vec<Pos2> = samples
                        .iter()
                        .enumerate()
                        .map(|(i, s)| {
                            let x = inner.min.x + i as f32 * step_x;
                            let norm = (s.share_pct / hi).clamp(0.0, 1.0) as f32;
                            Pos2::new(x, inner.max.y - norm * inner.height())
                        })
                        .collect();
                    let fill_col = Color32::from_rgba_unmultiplied(
                        p.accent.r(),
                        p.accent.g(),
                        p.accent.b(),
                        38,
                    );
                    for w in pts.windows(2) {
                        painter.add(egui::Shape::convex_polygon(
                            vec![
                                w[0],
                                w[1],
                                Pos2::new(w[1].x, inner.max.y),
                                Pos2::new(w[0].x, inner.max.y),
                            ],
                            fill_col,
                            Stroke::NONE,
                        ));
                    }
                    painter.add(egui::Shape::line(pts.clone(), Stroke::new(2.2, p.accent)));
                    painter.text(
                        Pos2::new(inner.min.x + 2.0, inner.min.y - 2.0),
                        egui::Align2::LEFT_TOP,
                        format!("Peak Share {max_pct:.1}% of Network"),
                        FontId::new(10.0, FontFamily::Monospace),
                        p.text_muted,
                    );
                    painter.text(
                        Pos2::new(inner.max.x - 2.0, inner.min.y - 2.0),
                        egui::Align2::RIGHT_TOP,
                        format!("Now {net_share_pct:.1}%"),
                        FontId::new(10.0, FontFamily::Monospace),
                        p.accent,
                    );
                    if let Some(pos) = resp.hover_pos() {
                        let rel = ((pos.x - inner.min.x) / step_x).round() as isize;
                        if rel >= 0 && (rel as usize) < samples.len() {
                            let s = &samples[rel as usize];
                            let pt = pts[rel as usize];
                            painter.line_segment(
                                [Pos2::new(pt.x, inner.min.y), Pos2::new(pt.x, inner.max.y)],
                                Stroke::new(1.0, p.border_default),
                            );
                            painter.circle_filled(pt, 4.0, p.accent);
                            let blk_note = s
                                .height
                                .map(|h| format!("Block #{h}\n"))
                                .unwrap_or_default();
                            resp.on_hover_text(format!(
                                "{blk_note}Pool Net Share: {:.2}%\nPool Hashrate: {}\nImplied Network: {}",
                                s.share_pct,
                                fmt_hashrate(s.pool_hps),
                                fmt_hashrate(s.net_hps)
                            ));
                        }
                    }
                } else {
                    let max_hps = samples
                        .iter()
                        .map(|s| s.net_hps.max(s.pool_hps))
                        .fold(1.0_f64, f64::max);
                    let hi = (max_hps * 1.12).max(1.0);
                    let net_pts: Vec<Pos2> = samples
                        .iter()
                        .enumerate()
                        .map(|(i, s)| {
                            let x = inner.min.x + i as f32 * step_x;
                            let norm = (s.net_hps / hi).clamp(0.0, 1.0) as f32;
                            Pos2::new(x, inner.max.y - norm * inner.height())
                        })
                        .collect();
                    let pool_pts: Vec<Pos2> = samples
                        .iter()
                        .enumerate()
                        .map(|(i, s)| {
                            let x = inner.min.x + i as f32 * step_x;
                            let norm = (s.pool_hps / hi).clamp(0.0, 1.0) as f32;
                            Pos2::new(x, inner.max.y - norm * inner.height())
                        })
                        .collect();

                    let net_fill =
                        Color32::from_rgba_unmultiplied(p.info.r(), p.info.g(), p.info.b(), 20);
                    let pool_fill = Color32::from_rgba_unmultiplied(
                        p.accent.r(),
                        p.accent.g(),
                        p.accent.b(),
                        40,
                    );
                    for w in net_pts.windows(2) {
                        painter.add(egui::Shape::convex_polygon(
                            vec![
                                w[0],
                                w[1],
                                Pos2::new(w[1].x, inner.max.y),
                                Pos2::new(w[0].x, inner.max.y),
                            ],
                            net_fill,
                            Stroke::NONE,
                        ));
                    }
                    for w in pool_pts.windows(2) {
                        painter.add(egui::Shape::convex_polygon(
                            vec![
                                w[0],
                                w[1],
                                Pos2::new(w[1].x, inner.max.y),
                                Pos2::new(w[0].x, inner.max.y),
                            ],
                            pool_fill,
                            Stroke::NONE,
                        ));
                    }
                    painter.add(egui::Shape::line(net_pts.clone(), Stroke::new(1.5, p.info)));
                    painter.add(egui::Shape::line(
                        pool_pts.clone(),
                        Stroke::new(2.2, p.accent),
                    ));
                    painter.text(
                        Pos2::new(inner.min.x + 2.0, inner.min.y - 2.0),
                        egui::Align2::LEFT_TOP,
                        format!("Scale Peak {}", fmt_hashrate(max_hps)),
                        FontId::new(10.0, FontFamily::Monospace),
                        p.text_muted,
                    );
                    painter.text(
                        Pos2::new(inner.max.x - 2.0, inner.min.y - 2.0),
                        egui::Align2::RIGHT_TOP,
                        format!("{} samples", samples.len()),
                        FontId::new(10.0, FontFamily::Monospace),
                        p.text_muted,
                    );
                    if let Some(pos) = resp.hover_pos() {
                        let rel = ((pos.x - inner.min.x) / step_x).round() as isize;
                        if rel >= 0 && (rel as usize) < samples.len() {
                            let idx = rel as usize;
                            let s = &samples[idx];
                            let pt_n = net_pts[idx];
                            let pt_p = pool_pts[idx];
                            painter.line_segment(
                                [
                                    Pos2::new(pt_p.x, inner.min.y),
                                    Pos2::new(pt_p.x, inner.max.y),
                                ],
                                Stroke::new(1.0, p.border_default),
                            );
                            painter.circle_filled(pt_n, 3.5, p.info);
                            painter.circle_filled(pt_p, 4.0, p.accent);
                            let blk_note = s
                                .height
                                .map(|h| format!("Block #{h}\n"))
                                .unwrap_or_default();
                            resp.on_hover_text(format!(
                                "{blk_note}Pool Hashrate: {}\nNetwork Hashrate: {}\nPool Net Share: {:.2}%",
                                fmt_hashrate(s.pool_hps),
                                fmt_hashrate(s.net_hps),
                                s.share_pct
                            ));
                        }
                    }
                }
            }

            ui.add_space(12.0);
            hairline(ui, p);
            ui.add_space(10.0);

            // Bottom 2-column strip: PPLNS Round Effort | Minimum Batch Payout Progress
            let two_col = ui.available_width() >= 680.0;
            let render_round_col = |ui: &mut Ui| {
                toolbar_row(
                    ui,
                    22.0,
                    150.0,
                    |ui| {
                        ui.label(
                            RichText::new(format!("PPLNS Round Effort: {effort:.1}%"))
                                .font(FontId::new(12.0, font_bold()))
                                .color(if effort > 150.0 { p.warning } else { p.accent }),
                        );
                    },
                    |ui| {
                        ui.label(
                            RichText::new(format!(
                                "ETA {} · {round_sh} sh",
                                eta_secs
                                    .map(fmt_duration_short)
                                    .unwrap_or_else(|| "—".into())
                            ))
                            .font(FontId::new(11.5, FontFamily::Monospace))
                            .color(p.text_secondary),
                        );
                    },
                );
                ui.add_space(6.0);
                progress_bar(
                    ui,
                    p,
                    (effort / 100.0).clamp(0.0, 1.0) as f32,
                    if effort > 150.0 { p.warning } else { p.accent },
                    7.0,
                );
            };
            let render_payout_col = |ui: &mut Ui| {
                toolbar_row(
                    ui,
                    22.0,
                    160.0,
                    |ui| {
                        ui.label(
                            RichText::new("Minimum Batch Payout Progress")
                                .font(FontId::new(12.0, font_bold()))
                                .color(p.text_primary),
                        );
                    },
                    |ui| {
                        ui.label(
                            RichText::new(format!(
                                "{} / {} {TICKER} ({min_pay_pct:.1}%)",
                                fmt_xsl(merged.pending_grains),
                                fmt_xsl(min_pay)
                            ))
                            .font(FontId::new(11.5, FontFamily::Monospace))
                            .color(if min_pay_pct >= 100.0 {
                                p.success
                            } else {
                                p.accent
                            }),
                        );
                    },
                );
                ui.add_space(6.0);
                progress_bar(
                    ui,
                    p,
                    (min_pay_pct / 100.0) as f32,
                    if min_pay_pct >= 100.0 {
                        p.success
                    } else {
                        p.accent
                    },
                    7.0,
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new(
                        "Below-threshold balances roll automatically into future batches.",
                    )
                    .font(FontId::new(11.0, FontFamily::Proportional))
                    .color(p.text_muted),
                );
            };

            if two_col {
                ui.columns(2, |cols| {
                    render_round_col(&mut cols[0]);
                    render_payout_col(&mut cols[1]);
                });
            } else {
                render_round_col(ui);
                ui.add_space(10.0);
                render_payout_col(ui);
            }
        });
    }
}

fn render_pool_fleet_and_scores(ui: &mut Ui, p: &Palette, rest: Option<&PoolRestOverview>) {
    let agents = rest.map(|r| r.client_agents.as_slice()).unwrap_or(&[]);
    let scores = rest.map(|r| r.high_scores.as_slice()).unwrap_or(&[]);

    card(ui, p, |ui| {
        toolbar_row(
            ui,
            24.0,
            115.0,
            |ui| {
                card_eyebrow(ui, p, "Connected Client Fleet");
            },
            |ui| {
                pill_badge(
                    ui,
                    p,
                    &format!("{} agent type(s)", agents.len()),
                    if agents.is_empty() {
                        p.text_muted
                    } else {
                        p.info
                    },
                );
            },
        );
        ui.add_space(8.0);
        if agents.is_empty() {
            ui.label(
                RichText::new("No client agent summary reported yet.")
                    .font(FontId::new(12.0, FontFamily::Proportional))
                    .color(p.text_muted),
            );
        } else {
            let inner_w = (ui.available_width() - LEDGER_PAD_X * 2.0 - 2.0).max(260.0);
            let (tracks, total_w) = resolve_tracks(
                inner_w,
                LEDGER_COL_GAP,
                &[
                    (ColSpec::Flex(1.0, 120.0), Align::LEFT),
                    (ColSpec::Fixed(78.0), Align::RIGHT),
                    (ColSpec::Fixed(108.0), Align::RIGHT),
                    (ColSpec::Fixed(108.0), Align::RIGHT),
                ],
            );
            render_ledger_viewport(ui, "pool_fleet_ledger", total_w, |ui| {
                render_locked_header(
                    ui,
                    p,
                    &tracks,
                    &["Client Agent", "Workers", "Hashrate", "Best Roll"],
                    total_w,
                );
                for a in agents.iter().take(15) {
                    let clean_name = sanitize_pool_display_str(&a.agent, 28);
                    let name = if clean_name.is_empty() {
                        "scruple"
                    } else {
                        clean_name.as_str()
                    };
                    render_locked_row(ui, p, 38.0, total_w, false, false, &tracks, |col, ui, _| {
                        match col {
                            0 => {
                                ui.label(
                                    RichText::new(name)
                                        .font(FontId::new(12.0, font_semibold()))
                                        .color(p.text_primary),
                                );
                            }
                            1 => {
                                ui.label(
                                    RichText::new(format!("{}", a.workers))
                                        .font(FontId::new(12.0, FontFamily::Monospace))
                                        .color(p.text_secondary),
                                );
                            }
                            2 => {
                                ui.label(
                                    RichText::new(fmt_hashrate(a.hashrate_hps as f64))
                                        .font(FontId::new(12.0, FontFamily::Monospace))
                                        .color(p.success),
                                );
                            }
                            _ => {
                                let roll_txt = if a.best_difficulty > 0 {
                                    format!("1-in-{}", fmt_compact_num(a.best_difficulty as f64))
                                } else {
                                    "—".to_owned()
                                };
                                ui.label(
                                    RichText::new(roll_txt)
                                        .font(FontId::new(12.0, FontFamily::Monospace))
                                        .color(p.accent),
                                );
                            }
                        }
                    });
                }
            });
        }
    });

    card(ui, p, |ui| {
        toolbar_row(
            ui,
            24.0,
            80.0,
            |ui| {
                card_eyebrow(ui, p, "Anonymous Best Roll High Scores");
            },
            |ui| {
                pill_badge(
                    ui,
                    p,
                    &format!("Top {}", scores.len()),
                    if scores.is_empty() {
                        p.text_muted
                    } else {
                        p.accent
                    },
                );
            },
        );
        ui.add_space(8.0);
        if scores.is_empty() {
            ui.label(
                RichText::new("No high-score shares recorded yet.")
                    .font(FontId::new(12.0, FontFamily::Proportional))
                    .color(p.text_muted),
            );
        } else {
            let now = now_unix_secs();
            let inner_w = (ui.available_width() - LEDGER_PAD_X * 2.0 - 2.0).max(260.0);
            let (tracks, total_w) = resolve_tracks(
                inner_w,
                LEDGER_COL_GAP,
                &[
                    (ColSpec::Fixed(56.0), Align::LEFT),
                    (ColSpec::Flex(1.0, 140.0), Align::LEFT),
                    (ColSpec::Fixed(118.0), Align::LEFT),
                    (ColSpec::Fixed(88.0), Align::RIGHT),
                ],
            );
            render_ledger_viewport(ui, "pool_high_scores_ledger", total_w, |ui| {
                render_locked_header(
                    ui,
                    p,
                    &tracks,
                    &["Rank", "Best Roll Difficulty", "Client Agent", "Age"],
                    total_w,
                );
                for s in scores.iter().take(15) {
                    let age = if s.timestamp > 0 {
                        format!(
                            "{} ago",
                            fmt_duration_short(now.saturating_sub(s.timestamp))
                        )
                    } else {
                        "—".into()
                    };
                    render_locked_row(ui, p, 38.0, total_w, false, false, &tracks, |col, ui, _| {
                        match col {
                            0 => {
                                ui.label(
                                    RichText::new(format!("#{}", s.rank))
                                        .font(FontId::new(12.0, font_bold()))
                                        .color(p.text_secondary),
                                );
                            }
                            1 => {
                                ui.label(
                                    RichText::new(format!(
                                        "1-in-{}",
                                        fmt_compact_num(s.best_difficulty as f64)
                                    ))
                                    .font(FontId::new(12.0, FontFamily::Monospace))
                                    .color(p.accent),
                                );
                            }
                            2 => {
                                let clean_agent = sanitize_pool_display_str(&s.agent, 28);
                                let agent_disp = if clean_agent.is_empty() {
                                    "scruple"
                                } else {
                                    clean_agent.as_str()
                                };
                                ui.label(
                                    RichText::new(agent_disp)
                                        .font(FontId::new(11.5, FontFamily::Monospace))
                                        .color(p.text_secondary),
                                );
                            }
                            _ => {
                                ui.label(
                                    RichText::new(age.as_str())
                                        .font(FontId::new(11.5, FontFamily::Monospace))
                                        .color(p.text_muted),
                                );
                            }
                        }
                    });
                }
            });
        }
    });
}

fn render_pool_blocks_card(
    ui: &mut Ui,
    p: &Palette,
    network: scruple::params::Network,
    rest: Option<&PoolRestOverview>,
    open_url: &mut Option<String>,
) {
    let blocks = rest.map(|r| r.recent_blocks.as_slice()).unwrap_or(&[]);
    card(ui, p, |ui| {
        toolbar_row(
            ui,
            24.0,
            95.0,
            |ui| {
                card_eyebrow(ui, p, "Recent Pool Blocks");
            },
            |ui| {
                pill_badge(
                    ui,
                    p,
                    &format!("{} block(s)", blocks.len()),
                    if blocks.is_empty() {
                        p.text_muted
                    } else {
                        p.success
                    },
                );
            },
        );
        ui.add_space(8.0);
        if blocks.is_empty() {
            ui.label(
                RichText::new("No blocks recorded by this pool yet.")
                    .font(FontId::new(12.0, FontFamily::Proportional))
                    .color(p.text_muted),
            );
            return;
        }
        let inner_w = (ui.available_width() - LEDGER_PAD_X * 2.0 - 2.0).max(260.0);
        let (tracks, total_w) = resolve_tracks(
            inner_w,
            LEDGER_COL_GAP,
            &[
                (ColSpec::Fixed(96.0), Align::LEFT),
                (ColSpec::Flex(1.0, 100.0), Align::LEFT),
                (ColSpec::Fixed(90.0), Align::RIGHT),
                (ColSpec::Fixed(152.0), Align::RIGHT),
            ],
        );
        render_ledger_viewport(ui, "pool_blocks_ledger", total_w, |ui| {
            render_locked_header(
                ui,
                p,
                &tracks,
                &["Block", "Status", "Round Effort", "Reward"],
                total_w,
            );
            for b in blocks.iter().take(20) {
                let status_col = match b.status.as_str() {
                    "confirmed" => p.success,
                    "orphaned" => p.danger,
                    _ => p.warning,
                };
                let b_url = explorer::block_height_url(network, b.height);
                let tip = explorer::explorer_tooltip("block", &b_url, network);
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
                            if explorer_link(
                                ui,
                                p,
                                &format!("#{}", b.height),
                                FontId::new(12.0, FontFamily::Monospace),
                                p.accent,
                                &tip,
                            )
                            .clicked()
                            {
                                *open_url = Some(b_url.clone());
                            }
                        }
                        1 => {
                            let st_clean = sanitize_pool_display_str(&b.status, 20);
                            if st_clean.eq_ignore_ascii_case("confirmed") {
                                pill_badge(ui, p, "Confirmed", p.success);
                            } else if st_clean.is_empty() {
                                pill_badge(ui, p, "pending", status_col);
                            } else {
                                pill_badge(ui, p, &st_clean, status_col);
                            }
                        }
                        2 => {
                            let effort_clamped = clamp_pool_pct(b.effort_pct, 9_999.9);
                            let effort = if effort_clamped > 0.0 {
                                format!("{effort_clamped:.1}%")
                            } else {
                                "—".into()
                            };
                            ui.label(
                                RichText::new(effort)
                                    .font(FontId::new(12.0, FontFamily::Monospace))
                                    .color(p.text_secondary),
                            );
                        }
                        _ => {
                            tabular_xsl_label(ui, p, b.reward_grains, None, p.text_primary, 12.0);
                        }
                    },
                );
            }
        });
    });
}

fn render_pool_payouts_card(
    ui: &mut Ui,
    p: &Palette,
    network: scruple::params::Network,
    rest: Option<&PoolRestOverview>,
    open_url: &mut Option<String>,
) {
    let payouts = rest.map(|r| r.recent_payouts.as_slice()).unwrap_or(&[]);
    card(ui, p, |ui| {
        toolbar_row(
            ui,
            24.0,
            95.0,
            |ui| {
                card_eyebrow(ui, p, "Recent Batch Payouts");
            },
            |ui| {
                pill_badge(
                    ui,
                    p,
                    &format!("{} payout(s)", payouts.len()),
                    if payouts.is_empty() {
                        p.text_muted
                    } else {
                        p.info
                    },
                );
            },
        );
        ui.add_space(8.0);
        if payouts.is_empty() {
            ui.label(
                RichText::new("No batch payouts broadcast yet.")
                    .font(FontId::new(12.0, FontFamily::Proportional))
                    .color(p.text_muted),
            );
            return;
        }
        let inner_w = (ui.available_width() - LEDGER_PAD_X * 2.0 - 2.0).max(260.0);
        let (tracks, total_w) = resolve_tracks(
            inner_w,
            LEDGER_COL_GAP,
            &[
                (ColSpec::Flex(1.0, 150.0), Align::LEFT),
                (ColSpec::Fixed(88.0), Align::RIGHT),
                (ColSpec::Fixed(152.0), Align::RIGHT),
            ],
        );
        render_ledger_viewport(ui, "pool_payouts_ledger", total_w, |ui| {
            render_locked_header(
                ui,
                p,
                &tracks,
                &["Transaction ID", "Recipients", "Total Sent"],
                total_w,
            );
            for py in payouts.iter().take(20) {
                let valid_txid = is_valid_hex_64(&py.txid_hex);
                let t_url = valid_txid.then(|| explorer::tx_url(network, &py.txid_hex));
                let tip = t_url
                    .as_deref()
                    .map(|u| explorer::explorer_tooltip("payout transaction", u, network));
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
                            let clean_tx = sanitize_pool_display_str(&py.txid_hex, 68);
                            let shown = fit_str_middle(
                                &clean_tx,
                                (cell_rect.width() - 22.0).max(95.0),
                                7.2,
                                9,
                            );
                            if let (Some(url), Some(tip_txt)) = (&t_url, &tip) {
                                if explorer_link(
                                    ui,
                                    p,
                                    &shown,
                                    FontId::new(12.0, FontFamily::Monospace),
                                    p.accent,
                                    tip_txt,
                                )
                                .clicked()
                                {
                                    *open_url = Some(url.clone());
                                }
                            } else {
                                ui.label(
                                    RichText::new(if shown.is_empty() { "—" } else { &shown })
                                        .font(FontId::new(12.0, FontFamily::Monospace))
                                        .color(p.text_muted),
                                );
                            }
                        }
                        1 => {
                            ui.label(
                                RichText::new(format!("{}", py.recipient_count))
                                    .font(FontId::new(12.0, FontFamily::Monospace))
                                    .color(p.text_secondary),
                            );
                        }
                        _ => {
                            tabular_xsl_label(ui, p, py.total_grains, None, p.success, 12.0);
                        }
                    },
                );
            }
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_blk(height: u64, timestamp: u64, implied_hashrate: f64) -> BlockAnalyticsPoint {
        BlockAnalyticsPoint {
            height,
            timestamp,
            interval_secs: Some(60),
            target_bits: 0x1d0d_3e56,
            expected_hashes: 1_000_000.0,
            implied_hashrate,
            tx_count: 1,
            bytes: 300,
            miner_address: String::new(),
        }
    }

    #[test]
    fn pool_hashrate_subtitle_reports_percent_and_miners_without_1h_or_worker_suffix() {
        let s = fmt_pool_hashrate_subtitle(18.4, 330_000.0, 10);
        assert!(s.contains("% of net"));
        assert!(s.contains("10 miners"));
        assert!(!s.contains("1h avg"));
        assert!(!s.contains("17w"));
        assert!(!s.contains("workers"));

        let s1 = fmt_pool_hashrate_subtitle(0.0, 0.0, 1);
        assert_eq!(s1, "—% of net · 1 miner");
    }

    #[test]
    fn align_pool_and_network_series_matches_latest_block_and_computes_share() {
        let blocks = vec![mk_blk(100, 1_000, 200_000.0), mk_blk(101, 1_060, 250_000.0)];
        let pool_hist = vec![
            PoolHashratePoint {
                timestamp: 1_020,
                hashrate_hps: 50_000,
                active_workers: 8,
            },
            PoolHashratePoint {
                timestamp: 1_080,
                hashrate_hps: 100_000,
                active_workers: 12,
            },
        ];
        let out =
            align_pool_and_network_series(&blocks, &pool_hist, &[], 100_000, 250_000.0, 1_090);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].height, Some(100));
        assert!((out[0].net_hps - 200_000.0).abs() < 1e-6);
        assert!((out[0].share_pct - 25.0).abs() < 1e-6);
        assert_eq!(out[1].height, Some(101));
        assert!((out[1].net_hps - 250_000.0).abs() < 1e-6);
        assert!((out[1].share_pct - 40.0).abs() < 1e-6);
    }

    #[test]
    fn align_pool_and_network_series_falls_back_to_local_history_gracefully() {
        let blocks = vec![mk_blk(101, 1_060, 100_000.0)];
        let out = align_pool_and_network_series(
            &blocks,
            &[],
            &[10_000, 20_000],
            20_000,
            100_000.0,
            1_100,
        );
        assert_eq!(out.len(), 2);
        assert!((out[0].share_pct - 10.0).abs() < 1e-6);
        assert!((out[1].share_pct - 20.0).abs() < 1e-6);
    }
}

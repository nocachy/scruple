//! Live mining & blockchain visualizer tab for `scruple-gui`:
//! - This Machine / Pool Aggregate / Both Poisson Odds Radar & Live Hashrate Telemetry
//! - Network Difficulty & 60-Block LWMA Retarget Chart + Implied Hashrate & Block Cadence
//! - Pool Workers, Pending/Paid Account Balances, RandomX Epoch Countdown
//! - On-Chain Rich List, Supply Concentration bar & 100-Block Miner Dominance
//! - Live Block Pulse, Peer Activity & Coinbase Maturity countdowns

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontFamily, FontId, Layout, Pos2, Rect, RichText, Sense,
    Stroke, Ui, Vec2,
};

use scruple::params::{NetworkParams, RANDOMX_EPOCH_LAG, RANDOMX_EPOCH_LENGTH, TICKER};
use scruple::pool::{
    clamp_pool_pct, fetch_pool_rest_overview_cancellable, sanitize_pool_display_str,
    PoolRestOverview, PoolStatusSnapshot,
};
use scruple::rpc::SpendableUtxo;

use crate::ledger_ui::{
    render_ledger_viewport, render_locked_header, render_locked_row, resolve_tracks,
    tabular_xsl_label, ColSpec, LEDGER_COL_GAP, LEDGER_PAD_X,
};
use crate::snapshot::{
    target_expected_hashes, BlockAnalyticsPoint, ChainAnalytics, RichListEntry, UiSnapshot,
};
use crate::theme::{font_bold, font_semibold, Palette};
use crate::ui_kit::{
    card, card_eyebrow, hairline, metric_tile_grid, pill_badge, progress_bar, sparkline_chart,
    status_dot, status_pill, toolbar_row, MetricTile,
};
use crate::views::fit_str_middle;
use crate::{fmt_xsl, short, ScrupleApp};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VisualizerView {
    NetworkPow,
    Supply,
}

#[derive(Debug, Default)]
pub(crate) struct PoolPollerShared {
    pub target_url: Option<String>,
    pub target_payout_addr: Option<String>,
    pub latest: Option<Arc<PoolRestOverview>>,
    pub last_error: Option<String>,
    pub last_updated_unix: u64,
}

pub(crate) fn spawn_pool_visualizer_poller(
    network: scruple::params::Network,
    shared: Arc<Mutex<PoolPollerShared>>,
    visualizer_active: Arc<AtomicBool>,
    wake: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut last_poll: Option<Instant> = None;
        while !stop.load(Ordering::Relaxed) {
            if !visualizer_active.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(150));
                continue;
            }
            let forced = wake.swap(false, Ordering::AcqRel);
            let due = forced || last_poll.is_none_or(|t| t.elapsed() >= Duration::from_secs(6));

            if due {
                let (url_opt, addr_opt) = {
                    let g = shared.lock().unwrap();
                    (g.target_url.clone(), g.target_payout_addr.clone())
                };
                if let Some(url) = url_opt {
                    let res = fetch_pool_rest_overview_cancellable(
                        &url,
                        addr_opt.as_deref(),
                        network,
                        &stop,
                    );
                    let mut g = shared.lock().unwrap();
                    // Only commit results if neither pool URL nor payout address changed mid-request.
                    if g.target_url.as_deref() == Some(url.as_str())
                        && g.target_payout_addr == addr_opt
                    {
                        match res {
                            Ok(overview) => {
                                g.latest = Some(Arc::new(overview));
                                g.last_error = None;
                                g.last_updated_unix = now_unix_secs();
                            }
                            Err(e) => {
                                g.last_error = Some(e);
                            }
                        }
                    }
                    last_poll = Some(Instant::now());
                }
            }

            thread::sleep(Duration::from_millis(200));
        }
        exited.store(true, Ordering::Release);
    })
}

#[derive(Debug, Clone, Default)]
pub(crate) struct MergedPoolTelemetry {
    pub pool_name: String,
    pub configured: bool,
    pub connected_ws: bool,
    pub rest_ok: bool,
    pub fee_bps: u16,
    pub min_payout_grains: u64,
    pub pool_hps: u64,
    #[allow(dead_code)]
    pub pool_hps_1h: u64,
    #[allow(dead_code)]
    pub active_workers: usize,
    pub unique_miners: usize,
    pub round_shares: u64,
    #[allow(dead_code)]
    pub blocks_found: usize,
    #[allow(dead_code)]
    pub blocks_confirmed: usize,
    pub total_paid_grains: u64,
    pub pending_grains: u64,
    pub paid_grains: u64,
    pub accepted_shares: u64,
    pub rejected_shares: u64,
    pub best_difficulty: u64,
    pub estimated_pplns_share_pct: f64,
    pub estimated_next_block_grains: u64,
    pub ws_error: Option<String>,
    pub rest_error: Option<String>,
}

pub(crate) fn merge_pool_telemetry(
    ws: Option<&PoolStatusSnapshot>,
    rest: Option<&PoolRestOverview>,
    fallback_name: Option<&str>,
    fallback_url: Option<&str>,
    ws_err: Option<&str>,
    rest_err: Option<&str>,
) -> MergedPoolTelemetry {
    let ws_live = ws.filter(|s| s.connected);
    let pool_url = ws_live
        .map(|s| s.pool_url.clone())
        .filter(|s| !s.is_empty())
        .or_else(|| fallback_url.map(str::to_owned))
        .unwrap_or_default();
    let configured = !pool_url.trim().is_empty();
    let raw_pool_name = ws_live
        .map(|s| s.pool_name.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| rest.map(|r| r.pool_name.as_str()).filter(|s| !s.is_empty()))
        .or(fallback_name)
        .unwrap_or("Mining Pool");
    let pool_name = {
        let s = sanitize_pool_display_str(raw_pool_name, 36);
        if s.is_empty() {
            "Mining Pool".to_owned()
        } else {
            s
        }
    };

    let acct = rest.and_then(|r| r.miner_account.as_ref());
    let pending_grains = ws_live
        .filter(|s| s.has_pending_grains || s.pending_grains > 0)
        .map(|s| s.pending_grains)
        .or_else(|| acct.map(|a| a.pending_grains))
        .unwrap_or(0);
    let paid_grains = ws_live
        .filter(|s| s.has_paid_grains || s.paid_grains > 0)
        .map(|s| s.paid_grains)
        .or_else(|| acct.map(|a| a.paid_grains))
        .unwrap_or(0);
    let accepted_shares = ws_live
        .filter(|s| s.accepted_shares > 0 || s.rejected_shares > 0 || s.has_pending_grains)
        .map(|s| s.accepted_shares)
        .or_else(|| acct.map(|a| a.accepted_shares))
        .unwrap_or(0);
    let rejected_shares = ws_live
        .filter(|s| s.accepted_shares > 0 || s.rejected_shares > 0 || s.has_pending_grains)
        .map(|s| s.rejected_shares)
        .or_else(|| acct.map(|a| a.rejected_shares))
        .unwrap_or(0);
    let best_difficulty = ws_live
        .map(|s| s.best_difficulty)
        .unwrap_or(0)
        .max(acct.map(|a| a.best_difficulty).unwrap_or(0));
    let pool_hps = ws_live
        .map(|s| s.pool_hps)
        .filter(|&v| v > 0)
        .or_else(|| rest.map(|r| r.pool_hashrate_hps))
        .unwrap_or(0);
    let active_workers = rest
        .map(|r| r.active_workers)
        .filter(|&v| v > 0)
        .or_else(|| ws_live.map(|s| s.pool_workers))
        .unwrap_or(0);
    let fee_bps = ws_live
        .map(|s| s.fee_bps)
        .or_else(|| rest.map(|r| r.fee_bps))
        .unwrap_or(0);
    let blocks_found = rest
        .map(|r| r.blocks_found)
        .unwrap_or_else(|| ws_live.map(|s| s.blocks_found as usize).unwrap_or(0));

    let min_payout_grains = ws_live
        .map(|s| s.min_payout_grains)
        .filter(|&v| v > 0)
        .or_else(|| rest.map(|r| r.min_payout_grains))
        .unwrap_or(0);

    MergedPoolTelemetry {
        pool_name,
        configured,
        connected_ws: ws_live.is_some(),
        rest_ok: rest.is_some(),
        fee_bps,
        min_payout_grains,
        pool_hps,
        pool_hps_1h: rest.map(|r| r.pool_hashrate_1h_hps).unwrap_or(0),
        active_workers,
        unique_miners: rest.map(|r| r.unique_miners_connected).unwrap_or(0),
        round_shares: rest
            .map(|r| {
                if r.pool_round_shares > 0 {
                    r.pool_round_shares
                } else {
                    r.round_shares
                }
            })
            .unwrap_or(0),
        blocks_found,
        blocks_confirmed: rest.map(|r| r.blocks_confirmed).unwrap_or(0),
        total_paid_grains: rest.map(|r| r.total_paid_grains).unwrap_or(0),
        pending_grains,
        paid_grains,
        accepted_shares,
        rejected_shares,
        best_difficulty,
        estimated_pplns_share_pct: clamp_pool_pct(
            rest.map(|r| r.estimated_pplns_share_pct).unwrap_or(0.0),
            100.0,
        ),
        estimated_next_block_grains: rest.map(|r| r.estimated_next_block_grains).unwrap_or(0),
        ws_error: ws_err
            .or_else(|| ws.and_then(|s| s.last_error.as_deref()))
            .filter(|e| !e.trim().is_empty())
            .map(|e| sanitize_pool_display_str(e, 180)),
        rest_error: rest_err
            .filter(|e| !e.trim().is_empty())
            .map(|e| sanitize_pool_display_str(e, 180)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct RandomXEpochInfo {
    pub epoch_index: u64,
    pub blocks_into_epoch: u64,
    pub blocks_until_rotation: u64,
    pub epoch_span: u64,
    pub fraction: f32,
}

pub(crate) fn compute_randomx_epoch_info(height: u64) -> RandomXEpochInfo {
    let first_rot = RANDOMX_EPOCH_LENGTH + RANDOMX_EPOCH_LAG;
    if height < first_rot {
        RandomXEpochInfo {
            epoch_index: 0,
            blocks_into_epoch: height,
            blocks_until_rotation: first_rot - height,
            epoch_span: first_rot,
            fraction: (height as f32 / first_rot as f32).clamp(0.0, 1.0),
        }
    } else {
        let epoch_index = (height - RANDOMX_EPOCH_LAG) / RANDOMX_EPOCH_LENGTH;
        let epoch_start = epoch_index * RANDOMX_EPOCH_LENGTH + RANDOMX_EPOCH_LAG;
        let next_rot = (epoch_index + 1) * RANDOMX_EPOCH_LENGTH + RANDOMX_EPOCH_LAG;
        let into = height.saturating_sub(epoch_start);
        let until = next_rot.saturating_sub(height);
        RandomXEpochInfo {
            epoch_index,
            blocks_into_epoch: into,
            blocks_until_rotation: until,
            epoch_span: RANDOMX_EPOCH_LENGTH,
            fraction: (into as f32 / RANDOMX_EPOCH_LENGTH as f32).clamp(0.0, 1.0),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct NetworkDifficultySummary {
    pub next_bits: u32,
    pub next_expected_hashes: f64,
    pub tip_expected_hashes: f64,
    pub genesis_expected_hashes: f64,
    pub genesis_multiple: f64,
    pub step_delta_pct: f64,
}

pub(crate) fn compute_network_difficulty_summary(
    network: scruple::params::Network,
    next_target_bits: u32,
    series: &[BlockAnalyticsPoint],
) -> NetworkDifficultySummary {
    let genesis_bits = NetworkParams::for_network(network).initial_target_bits;
    let genesis_expected_hashes = target_expected_hashes(genesis_bits).max(1.0);
    let next_expected_hashes = target_expected_hashes(next_target_bits).max(1.0);
    let tip_expected_hashes = series
        .last()
        .map(|b| b.expected_hashes.max(1.0))
        .unwrap_or(next_expected_hashes);
    let step_delta_pct = if tip_expected_hashes > 0.0 {
        ((next_expected_hashes - tip_expected_hashes) / tip_expected_hashes) * 100.0
    } else {
        0.0
    };
    NetworkDifficultySummary {
        next_bits: next_target_bits,
        next_expected_hashes,
        tip_expected_hashes,
        genesis_expected_hashes,
        genesis_multiple: next_expected_hashes / genesis_expected_hashes,
        step_delta_pct,
    }
}

pub(crate) fn fmt_compact_num(n: f64) -> String {
    if n >= 1_000_000_000.0 {
        format!("{:.2}B", n / 1_000_000_000.0)
    } else if n >= 1_000_000.0 {
        format!("{:.2}M", n / 1_000_000.0)
    } else if n >= 1_000.0 {
        format!("{:.1}k", n / 1_000.0)
    } else {
        format!("{:.0}", n)
    }
}

pub(crate) fn fmt_hashrate(hps: f64) -> String {
    if hps >= 1_000_000.0 {
        format!("{:.2} MH/s", hps / 1_000_000.0)
    } else if hps >= 1_000.0 {
        format!("{:.1} kH/s", hps / 1_000.0)
    } else {
        format!("{:.0} H/s", hps)
    }
}

pub(crate) fn fmt_duration_short(secs: u64) -> String {
    if secs >= 86_400 {
        format!("{:.1}d", secs as f64 / 86_400.0)
    } else if secs >= 3_600 {
        format!("{:.1}h", secs as f64 / 3_600.0)
    } else if secs >= 60 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else {
        format!("{}s", secs)
    }
}

pub(crate) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn fmt_target_compact(secs: u64) -> String {
    if secs >= 60 && secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        fmt_duration_short(secs)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SupplyColorSlot {
    TopRank(usize),
    Other,
    Solo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SupplySegment {
    pub label: String,
    pub grains: u64,
    pub color_slot: SupplyColorSlot,
}

/// Partition `a.total_supply_grains` cleanly across Top-5 holders, non-Top-5 single-block solo
/// coinbases, and all remaining addresses so segments never overlap or exceed 100%.
pub(crate) fn compute_supply_segments(a: &ChainAnalytics) -> Vec<SupplySegment> {
    let top5_sum: u64 = a.rich_list.iter().take(5).map(|r| r.balance).sum();
    let solo_sum: u64 = a.non_top5_solo_grains;
    let other_sum: u64 = a
        .total_supply_grains
        .saturating_sub(top5_sum.saturating_add(solo_sum));

    let mut segments = Vec::new();
    for (i, r) in a.rich_list.iter().take(5).enumerate() {
        segments.push(SupplySegment {
            label: format!("#{} ({})", i + 1, short(&r.address, 8)),
            grains: r.balance,
            color_slot: SupplyColorSlot::TopRank(i),
        });
    }
    if other_sum > 0 {
        segments.push(SupplySegment {
            label: "Other addresses".into(),
            grains: other_sum,
            color_slot: SupplyColorSlot::Other,
        });
    }
    if solo_sum > 0 {
        segments.push(SupplySegment {
            label: format!("1-block solo ({})", a.non_top5_solo_addresses),
            grains: solo_sum,
            color_slot: SupplyColorSlot::Solo,
        });
    }
    segments
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RichPattern {
    SoloBlock,
    StaticMiner,
    MinerAndWallet,
    Active,
}

pub(crate) fn classify_rich_pattern(r: &RichListEntry) -> RichPattern {
    if r.utxo_count == 1 && r.coinbase_utxo_count == 1 {
        RichPattern::SoloBlock
    } else if r.utxo_count >= 2 && r.coinbase_utxo_count == r.utxo_count {
        RichPattern::StaticMiner
    } else if r.coinbase_utxo_count > 0 {
        RichPattern::MinerAndWallet
    } else {
        RichPattern::Active
    }
}

/// Collect immature coinbase UTXOs sorted deterministically from soonest-to-mature (lowest height)
/// to newest.
pub(crate) fn collect_immature_coinbases(
    utxos: &[SpendableUtxo],
    tip_height: u64,
    maturity: u64,
) -> Vec<(u64, u64, u64)> {
    let next_h = tip_height.saturating_add(1);
    let mut immature: Vec<_> = utxos
        .iter()
        .filter(|u| !u.mature && u.utxo.is_coinbase)
        .collect();
    immature.sort_by(|a, b| {
        a.outpoint
            .height
            .cmp(&b.outpoint.height)
            .then_with(|| a.outpoint.tx_index.cmp(&b.outpoint.tx_index))
            .then_with(|| a.outpoint.out_index.cmp(&b.outpoint.out_index))
    });
    immature
        .into_iter()
        .map(|u| {
            let confs = next_h.saturating_sub(u.outpoint.height);
            (u.outpoint.height, confs.min(maturity), u.utxo.output.amount)
        })
        .collect()
}

fn segment_color(idx: usize, p: &Palette) -> Color32 {
    match idx % 6 {
        0 => p.accent,
        1 => p.info,
        2 => p.warning,
        3 => p.success,
        4 => Color32::from_rgb(176, 130, 245),
        _ => Color32::from_rgb(236, 124, 168),
    }
}

impl ScrupleApp {
    pub(crate) fn tab_visualizer(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let diff_summary = compute_network_difficulty_summary(
            self.network,
            snap.target_bits,
            &snap.analytics.block_series,
        );
        let expected_hashes = diff_summary.next_expected_hashes;
        let net_hps = snap.analytics.current_implied_hashrate;
        let epoch = compute_randomx_epoch_info(snap.height);

        egui::ScrollArea::vertical()
            .id_salt("visualizer_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 14.0;
                // Reserve a small right margin so the vertical scrollbar never clips cards.
                let avail_w = (ui.available_width() - 6.0).max(320.0);
                ui.set_max_width(avail_w);

                // TOP 4-TILE NETWORK SUMMARY STRIP DIRECTLY ON CANVAS
                let tip_val = format!("#{}", snap.height);
                let tip_sub = format!(
                    "{} peers · {} mempool",
                    snap.peer_infos.len(),
                    snap.mempool_len
                );
                let net_val = fmt_hashrate(net_hps);
                let target_block_time =
                    NetworkParams::for_network(self.network).target_block_time_secs;
                let net_sub = format!(
                    "Avg {} / {} target",
                    fmt_duration_short(snap.analytics.avg_block_interval_secs.round() as u64),
                    fmt_target_compact(target_block_time),
                );
                let diff_val = fmt_compact_num(expected_hashes);
                let delta_sign = if diff_summary.step_delta_pct >= 0.0 {
                    "+"
                } else {
                    ""
                };
                let diff_sub = format!(
                    "0x{:08x} · {:.2}× gen · {delta_sign}{:.1}%",
                    diff_summary.next_bits,
                    diff_summary.genesis_multiple,
                    diff_summary.step_delta_pct,
                );
                let epoch_val = format!("Epoch #{}", epoch.epoch_index);
                let epoch_sub = format!(
                    "{}/{} blk · rotates in {}",
                    epoch.blocks_into_epoch, epoch.epoch_span, epoch.blocks_until_rotation
                );

                metric_tile_grid(
                    ui,
                    p,
                    &[
                        MetricTile {
                            title: "Chain Tip",
                            value: &tip_val,
                            subtitle: Some(&tip_sub),
                            accent: p.info,
                        },
                        MetricTile {
                            title: "Implied Hashrate",
                            value: &net_val,
                            subtitle: Some(&net_sub),
                            accent: p.accent,
                        },
                        MetricTile {
                            title: "Network Difficulty",
                            value: &diff_val,
                            subtitle: Some(&diff_sub),
                            accent: if diff_summary.step_delta_pct >= 0.0 {
                                p.warning
                            } else {
                                p.success
                            },
                        },
                        MetricTile {
                            title: "RandomX Epoch",
                            value: &epoch_val,
                            subtitle: Some(&epoch_sub),
                            accent: p.info,
                        },
                    ],
                    155.0,
                );

                match self.visualizer_view {
                    VisualizerView::NetworkPow => {
                        self.render_network_pow_card(
                            ui,
                            snap.height,
                            snap.target_bits,
                            &diff_summary,
                            &snap.analytics.block_series,
                            p,
                        );
                        self.render_block_cadence_card(ui, &snap.analytics.block_series, p);
                    }
                    VisualizerView::Supply => {
                        self.render_rich_list_and_dominance(ui, snap, p);
                    }
                }

                ui.add_space(8.0);
            });
    }

    // ---------------------------------------------------------------- #5 Block Pulse & Maturity

    pub(crate) fn render_block_pulse_card(&self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let now = now_unix_secs();
        let last_block = snap.analytics.block_series.last();
        let age_secs = last_block
            .map(|b| now.saturating_sub(b.timestamp))
            .unwrap_or(0);
        let pulse_fresh = age_secs <= 60;
        let net_params = NetworkParams::for_network(self.network);
        let target_block_time = net_params.target_block_time_secs;
        let pulse_col = if pulse_fresh {
            p.success
        } else if age_secs <= target_block_time {
            p.accent
        } else {
            p.warning
        };

        let maturity = net_params.coinbase_maturity;
        let immature_coins = collect_immature_coinbases(&snap.utxos, snap.height, maturity);

        card(ui, p, |ui| {
            toolbar_row(
                ui,
                24.0,
                250.0,
                |ui| {
                    status_dot(ui, pulse_col, true);
                    card_eyebrow(ui, p, "Live Block Pulse & Network Health");
                },
                |ui| {
                    pill_badge(
                        ui,
                        p,
                        &format!("{} peers", snap.peer_infos.len()),
                        if snap.peer_infos.is_empty() {
                            p.warning
                        } else {
                            p.success
                        },
                    );
                    pill_badge(
                        ui,
                        p,
                        &format!("{} mempool tx", snap.mempool_len),
                        if snap.mempool_len > 0 {
                            p.info
                        } else {
                            p.text_muted
                        },
                    );
                    status_pill(
                        ui,
                        p,
                        &format!("Height #{}", snap.height),
                        pulse_col,
                        pulse_fresh,
                    );
                },
            );

            ui.add_space(10.0);

            if let Some(b) = last_block {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 14.0;
                    ui.label(
                        RichText::new(format!("Last block #{}", b.height))
                            .font(FontId::new(13.0, font_bold()))
                            .color(p.text_primary),
                    );
                    ui.label(
                        RichText::new(format!("{} ago", fmt_duration_short(age_secs)))
                            .font(FontId::new(12.5, font_semibold()))
                            .color(pulse_col),
                    );
                    ui.label(
                        RichText::new(format!("{} tx · {} B", b.tx_count, b.bytes))
                            .font(FontId::new(12.0, FontFamily::Proportional))
                            .color(p.text_secondary),
                    );
                    ui.label(
                        RichText::new(format!("Winner: {}", short(&b.miner_address, 12)))
                            .font(FontId::new(11.5, FontFamily::Monospace))
                            .color(p.text_muted),
                    );
                });
                ui.add_space(6.0);
                let target_frac = (age_secs as f32 / target_block_time.max(1) as f32).min(1.0);
                progress_bar(ui, p, target_frac, pulse_col, 6.0);
            }

            let epoch = compute_randomx_epoch_info(snap.height);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "RandomX Epoch #{} ({}/{} blocks)",
                        epoch.epoch_index, epoch.blocks_into_epoch, epoch.epoch_span
                    ))
                    .font(FontId::new(11.5, FontFamily::Monospace))
                    .color(p.text_secondary),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!(
                            "Seed rotates in {} blk",
                            epoch.blocks_until_rotation
                        ))
                        .font(FontId::new(11.0, FontFamily::Monospace))
                        .color(p.text_muted),
                    );
                });
            });
            ui.add_space(3.0);
            progress_bar(ui, p, epoch.fraction, p.info, 5.0);

            if !immature_coins.is_empty() {
                ui.add_space(8.0);
                ui.label(
                    RichText::new(format!(
                        "Coinbase Maturity Countdowns ({} immature mined reward{})",
                        immature_coins.len(),
                        if immature_coins.len() == 1 { "" } else { "s" }
                    ))
                    .font(FontId::new(12.0, font_semibold()))
                    .color(p.warning),
                );
                ui.add_space(4.0);
                for (h, confs, amt) in immature_coins.iter().take(4) {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("Block #{h}"))
                                .font(FontId::new(11.5, FontFamily::Monospace))
                                .color(p.text_secondary),
                        );
                        ui.label(
                            RichText::new(format!("{} {TICKER}", fmt_xsl(*amt)))
                                .font(FontId::new(11.5, font_semibold()))
                                .color(p.text_primary),
                        );
                        ui.label(
                            RichText::new(format!("{confs} / {maturity} conf"))
                                .font(FontId::new(11.5, FontFamily::Monospace))
                                .color(p.warning),
                        );
                        let frac = (*confs as f32 / maturity.max(1) as f32).clamp(0.0, 1.0);
                        progress_bar(ui, p, frac, p.warning, 6.0);
                    });
                }
                if immature_coins.len() > 4 {
                    let remaining = immature_coins.len() - 4;
                    let rem_grains: u64 = immature_coins[4..]
                        .iter()
                        .map(|(_, _, amt)| *amt)
                        .fold(0u64, u64::saturating_add);
                    ui.label(
                        RichText::new(format!(
                            "+{remaining} more immature reward{} ({} {TICKER})",
                            if remaining == 1 { "" } else { "s" },
                            fmt_xsl(rem_grains)
                        ))
                        .font(FontId::new(11.0, FontFamily::Proportional))
                        .color(p.text_muted),
                    );
                }
            }
        });
    }

    // ---------------------------------------------------------------- #2 Odds Radar (Machine / Pool / Both)

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn render_odds_radar_card(
        &self,
        ui: &mut Ui,
        p: &Palette,
        is_mining: bool,
        hps: u64,
        total_hashes: u64,
        local_best_diff: u64,
        expected_hashes: f64,
    ) {
        let session_prob = if total_hashes > 0 {
            (1.0 - (-(total_hashes as f64) / expected_hashes).exp()).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let session_pct = session_prob * 100.0;

        card(ui, p, |ui| {
            toolbar_row(
                ui,
                24.0,
                420.0,
                |ui| {
                    card_eyebrow(ui, p, "Solo Machine Poisson Odds Radar");
                },
                |ui| {
                    pill_badge(
                        ui,
                        p,
                        if self.miner_full_mem {
                            "Full-Mem 2 GB"
                        } else {
                            "Light 256 MB"
                        },
                        if is_mining { p.success } else { p.text_muted },
                    );
                    pill_badge(
                        ui,
                        p,
                        &format!("Session: {} hashes", fmt_compact_num(total_hashes as f64)),
                        p.info,
                    );
                    if local_best_diff > 0 {
                        pill_badge(
                            ui,
                            p,
                            &format!("Best Roll 1-in-{}", fmt_compact_num(local_best_diff as f64)),
                            p.accent,
                        );
                    }
                },
            );

            ui.add_space(10.0);

            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("Cumulative Session Block Odds:")
                        .font(FontId::new(12.5, font_semibold()))
                        .color(p.text_secondary),
                );
                let session_txt = if total_hashes > 0 {
                    format!(
                        "{:.2}% across {} hashes ({:.1}% of 1 expected block)",
                        session_pct,
                        fmt_compact_num(total_hashes as f64),
                        (total_hashes as f64 / expected_hashes) * 100.0
                    )
                } else {
                    "No local solo hashes yet — click Start Solo Mining above".into()
                };
                ui.label(
                    RichText::new(session_txt)
                        .font(FontId::new(12.5, font_bold()))
                        .color(if session_pct >= 50.0 {
                            p.success
                        } else if total_hashes > 0 {
                            p.accent
                        } else {
                            p.text_muted
                        }),
                );
            });
            ui.add_space(6.0);
            progress_bar(
                ui,
                p,
                session_prob as f32,
                if session_pct >= 50.0 {
                    p.success
                } else {
                    p.accent
                },
                10.0,
            );

            ui.add_space(10.0);
            hairline(ui, p);

            let render_odds = |ui: &mut Ui| {
                ui.label(
                    RichText::new("Chance of Finding >= 1 Block")
                        .font(FontId::new(12.0, font_semibold()))
                        .color(p.text_secondary),
                );
                ui.add_space(6.0);

                let windows = [
                    ("1 Hour", 3_600.0_f64),
                    ("6 Hours", 21_600.0_f64),
                    ("24 Hours", 86_400.0_f64),
                    ("7 Days", 604_800.0_f64),
                ];
                for (label, secs) in windows {
                    let prob = if is_mining && hps > 0 {
                        (1.0 - (-(hps as f64 * secs) / expected_hashes).exp()).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    let bar_col = if prob >= 0.75 {
                        p.success
                    } else if prob >= 0.30 {
                        p.accent
                    } else {
                        p.info
                    };
                    ui.horizontal(|ui| {
                        ui.allocate_ui_with_layout(
                            Vec2::new(62.0, 16.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                ui.label(
                                    RichText::new(label)
                                        .font(FontId::new(11.5, FontFamily::Proportional))
                                        .color(p.text_secondary),
                                );
                            },
                        );
                        ui.allocate_ui_with_layout(
                            Vec2::new(50.0, 16.0),
                            Layout::right_to_left(Align::Center),
                            |ui| {
                                ui.label(
                                    RichText::new(format!("{:.1}%", prob * 100.0))
                                        .font(FontId::new(11.5, FontFamily::Monospace))
                                        .color(p.text_primary),
                                );
                            },
                        );
                        progress_bar(ui, p, prob as f32, bar_col, 7.0);
                    });
                    ui.add_space(4.0);
                }
            };

            let render_spark = |ui: &mut Ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("This Machine Hashrate")
                            .font(FontId::new(12.0, font_semibold()))
                            .color(p.text_secondary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(if is_mining {
                                fmt_hashrate(hps as f64)
                            } else {
                                "0 H/s".into()
                            })
                            .font(FontId::new(12.0, FontFamily::Monospace))
                            .color(if is_mining {
                                p.success
                            } else {
                                p.text_muted
                            }),
                        );
                    });
                });
                ui.add_space(4.0);
                let samples: Vec<u64> = self.hashrate_history.iter().copied().collect();
                sparkline_chart(
                    ui,
                    p,
                    &samples,
                    if is_mining { p.success } else { p.info },
                    86.0,
                );
            };

            if ui.available_width() >= 640.0 {
                ui.columns(2, |cols| {
                    render_odds(&mut cols[0]);
                    render_spark(&mut cols[1]);
                });
            } else {
                render_odds(ui);
                ui.add_space(10.0);
                render_spark(ui);
            }
        });
    }

    // ---------------------------------------------------------------- #2 Consolidated LWMA PoW Card

    fn render_network_pow_card(
        &self,
        ui: &mut Ui,
        tip_height: u64,
        next_target_bits: u32,
        diff_summary: &NetworkDifficultySummary,
        series: &[BlockAnalyticsPoint],
        p: &Palette,
    ) {
        let delta_sign = if diff_summary.step_delta_pct >= 0.0 {
            "+"
        } else {
            ""
        };
        let delta_col = if diff_summary.step_delta_pct > 0.5 {
            p.warning
        } else if diff_summary.step_delta_pct < -0.5 {
            p.success
        } else {
            p.info
        };
        let target_secs = NetworkParams::for_network(self.network)
            .target_block_time_secs
            .max(1) as f64;
        let next_implied_hps = diff_summary.next_expected_hashes / target_secs;

        card(ui, p, |ui| {
            toolbar_row(
                ui,
                26.0,
                490.0,
                |ui| {
                    card_eyebrow(
                        ui,
                        p,
                        "Network Difficulty & Implied Hashrate (60-Block LWMA)",
                    );
                },
                |ui| {
                    pill_badge(
                        ui,
                        p,
                        &format!("{delta_sign}{:.1}% next", diff_summary.step_delta_pct),
                        delta_col,
                    );
                    pill_badge(
                        ui,
                        p,
                        &format!("{:.2}× genesis", diff_summary.genesis_multiple),
                        p.text_secondary,
                    );
                    pill_badge(ui, p, &fmt_hashrate(next_implied_hps), p.accent);
                    pill_badge(
                        ui,
                        p,
                        &format!(
                            "Next #{} · {} (0x{:08x})",
                            tip_height.saturating_add(1),
                            fmt_compact_num(diff_summary.next_expected_hashes),
                            next_target_bits
                        ),
                        p.info,
                    );
                },
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(14.0, 4.0);
                for (dot_col, lbl) in [
                    (
                        p.info,
                        format!(
                            "LWMA Difficulty & Implied Hashrate ({})",
                            fmt_hashrate(next_implied_hps)
                        ),
                    ),
                    (
                        delta_col,
                        format!("Projected Next #{}", tip_height.saturating_add(1)),
                    ),
                ] {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 5.0;
                        let (dr, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                        ui.painter().circle_filled(dr.center(), 3.5, dot_col);
                        ui.label(
                            RichText::new(lbl)
                                .font(FontId::new(11.0, FontFamily::Monospace))
                                .color(p.text_secondary),
                        );
                    });
                }
            });
            ui.add_space(8.0);

            let width = ui.available_width().max(200.0);
            let height = 175.0;
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
            let painter = ui.painter();

            if series.is_empty() {
                painter.text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    "Waiting for chain blocks…",
                    FontId::new(12.0, FontFamily::Proportional),
                    p.text_muted,
                );
            } else {
                let inner = rect.shrink2(Vec2::new(4.0, 16.0));
                let mut min_d = diff_summary.next_expected_hashes;
                let mut max_d = diff_summary.next_expected_hashes;
                for pt in series {
                    let d = pt.expected_hashes.max(1.0);
                    min_d = min_d.min(d);
                    max_d = max_d.max(d);
                }
                let lo_d = (min_d * 0.90).max(0.0);
                let hi_d = (max_d * 1.08).max(lo_d + 1.0);
                let span_d = hi_d - lo_d;

                for frac in [0.0_f32, 0.25, 0.5, 0.75] {
                    let y = inner.max.y - inner.height() * frac;
                    painter.line_segment(
                        [Pos2::new(inner.min.x, y), Pos2::new(inner.max.x, y)],
                        Stroke::new(1.0, p.border_subtle),
                    );
                }

                let total_pts = series.len() + 1; // +1 for projected Next Block #{tip_height + 1}
                let step_x = inner.width() / (total_pts.saturating_sub(1).max(1)) as f32;
                let mut diff_pts: Vec<Pos2> = Vec::with_capacity(series.len());
                for (i, b) in series.iter().enumerate() {
                    let x = inner.min.x + i as f32 * step_x;
                    let norm_d =
                        ((b.expected_hashes.max(1.0) - lo_d) / span_d).clamp(0.0, 1.0) as f32;
                    diff_pts.push(Pos2::new(x, inner.max.y - norm_d * inner.height()));
                }
                let next_norm =
                    ((diff_summary.next_expected_hashes - lo_d) / span_d).clamp(0.0, 1.0) as f32;
                let next_pt = Pos2::new(
                    inner.min.x + series.len() as f32 * step_x,
                    inner.max.y - next_norm * inner.height(),
                );

                let diff_fill =
                    Color32::from_rgba_unmultiplied(p.info.r(), p.info.g(), p.info.b(), 28);
                for w in diff_pts.windows(2) {
                    painter.add(egui::Shape::convex_polygon(
                        vec![
                            w[0],
                            w[1],
                            Pos2::new(w[1].x, inner.max.y),
                            Pos2::new(w[0].x, inner.max.y),
                        ],
                        diff_fill,
                        Stroke::NONE,
                    ));
                }
                if let Some(&last_hist) = diff_pts.last() {
                    painter.add(egui::Shape::convex_polygon(
                        vec![
                            last_hist,
                            next_pt,
                            Pos2::new(next_pt.x, inner.max.y),
                            Pos2::new(last_hist.x, inner.max.y),
                        ],
                        Color32::from_rgba_unmultiplied(
                            delta_col.r(),
                            delta_col.g(),
                            delta_col.b(),
                            24,
                        ),
                        Stroke::NONE,
                    ));
                    painter.line_segment([last_hist, next_pt], Stroke::new(2.0, delta_col));
                }
                if diff_pts.len() >= 2 {
                    painter.add(egui::Shape::line(
                        diff_pts.clone(),
                        Stroke::new(2.0, p.info),
                    ));
                }
                painter.circle_filled(next_pt, 4.0, delta_col);

                painter.text(
                    Pos2::new(inner.min.x + 2.0, inner.min.y - 3.0),
                    egui::Align2::LEFT_TOP,
                    format!("Peak {} hashes", fmt_compact_num(max_d)),
                    FontId::new(10.0, FontFamily::Monospace),
                    p.info,
                );
                painter.text(
                    Pos2::new(inner.min.x + 2.0, inner.max.y + 2.0),
                    egui::Align2::LEFT_BOTTOM,
                    format!("Low {} hashes", fmt_compact_num(min_d)),
                    FontId::new(10.0, FontFamily::Monospace),
                    p.text_muted,
                );
                painter.text(
                    Pos2::new(inner.max.x - 2.0, inner.min.y - 3.0),
                    egui::Align2::RIGHT_TOP,
                    format!("Peak {}", fmt_hashrate(max_d / target_secs)),
                    FontId::new(10.0, FontFamily::Monospace),
                    p.accent,
                );
                painter.text(
                    Pos2::new(inner.max.x - 2.0, inner.max.y + 2.0),
                    egui::Align2::RIGHT_BOTTOM,
                    format!("Low {}", fmt_hashrate(min_d / target_secs)),
                    FontId::new(10.0, FontFamily::Monospace),
                    p.text_muted,
                );

                if let Some(pos) = resp.hover_pos() {
                    let rel = ((pos.x - inner.min.x) / step_x).round() as isize;
                    if rel >= 0 && (rel as usize) < series.len() {
                        let idx = rel as usize;
                        let b = &series[idx];
                        let pt_d = diff_pts[idx];
                        let prev_hashes = if idx > 0 {
                            series[idx - 1].expected_hashes.max(1.0)
                        } else {
                            b.expected_hashes.max(1.0)
                        };
                        let step_pct = ((b.expected_hashes - prev_hashes) / prev_hashes) * 100.0;
                        let gen_mult =
                            b.expected_hashes / diff_summary.genesis_expected_hashes.max(1.0);
                        painter.line_segment(
                            [
                                Pos2::new(pt_d.x, inner.min.y),
                                Pos2::new(pt_d.x, inner.max.y),
                            ],
                            Stroke::new(1.0, p.border_default),
                        );
                        painter.circle_filled(pt_d, 4.0, p.info);
                        resp.on_hover_text(format!(
                            "Block #{}\nDifficulty: ~{} hashes ({:.2}× genesis)\nImplied Hashrate: {}\nStep Delta: {:+.2}%\nTarget Bits: 0x{:08x}\nInterval: {}",
                            b.height,
                            fmt_compact_num(b.expected_hashes),
                            gen_mult,
                            fmt_hashrate(b.implied_hashrate),
                            step_pct,
                            b.target_bits,
                            b.interval_secs
                                .map(fmt_duration_short)
                                .unwrap_or_else(|| "—".into())
                        ));
                    } else if rel as usize == series.len() {
                        painter.line_segment(
                            [
                                Pos2::new(next_pt.x, inner.min.y),
                                Pos2::new(next_pt.x, inner.max.y),
                            ],
                            Stroke::new(1.0, p.border_default),
                        );
                        resp.on_hover_text(format!(
                            "Projected Next Block #{}\nLWMA Difficulty: ~{} hashes ({:.2}× genesis)\nImplied Hashrate: {}\nRetarget vs Tip: {:+.2}%\nTarget Bits: 0x{:08x}",
                            tip_height.saturating_add(1),
                            fmt_compact_num(diff_summary.next_expected_hashes),
                            diff_summary.genesis_multiple,
                            fmt_hashrate(next_implied_hps),
                            diff_summary.step_delta_pct,
                            next_target_bits
                        ));
                    }
                }
            }

            let epoch = compute_randomx_epoch_info(tip_height);
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "RandomX Epoch #{} ({}/{} blocks)",
                        epoch.epoch_index, epoch.blocks_into_epoch, epoch.epoch_span
                    ))
                    .font(FontId::new(11.5, FontFamily::Monospace))
                    .color(p.text_secondary),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!(
                            "Seed rotates in {} blk",
                            epoch.blocks_until_rotation
                        ))
                        .font(FontId::new(11.0, FontFamily::Monospace))
                        .color(p.text_muted),
                    );
                });
            });
            ui.add_space(3.0);
            progress_bar(ui, p, epoch.fraction, p.info, 5.0);
        });
    }

    // ---------------------------------------------------------------- #3 Block Interval Cadence

    fn render_block_cadence_card(&self, ui: &mut Ui, series: &[BlockAnalyticsPoint], p: &Palette) {
        let target_secs = NetworkParams::for_network(self.network)
            .target_block_time_secs
            .max(1);
        let target_compact = fmt_target_compact(target_secs);
        let target_short = fmt_duration_short(target_secs);

        card(ui, p, |ui| {
            toolbar_row(
                ui,
                24.0,
                110.0,
                |ui| {
                    card_eyebrow(
                        ui,
                        p,
                        &format!("Block Interval Cadence vs {target_compact} Target"),
                    );
                },
                |ui| {
                    pill_badge(ui, p, &format!("Target {target_short}"), p.success);
                },
            );
            ui.add_space(10.0);

            let width = ui.available_width().max(200.0);
            let height = 160.0;
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
            let painter = ui.painter();

            let bars: Vec<(&BlockAnalyticsPoint, u64)> = series
                .iter()
                .filter_map(|b| b.interval_secs.map(|iv| (b, iv)))
                .collect();
            if bars.is_empty() {
                painter.text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    "Need >= 2 blocks for cadence…",
                    FontId::new(12.0, FontFamily::Proportional),
                    p.text_muted,
                );
                return;
            }

            let inner = rect.shrink2(Vec2::new(4.0, 14.0));
            painter.line_segment(
                [
                    Pos2::new(inner.min.x, inner.max.y),
                    Pos2::new(inner.max.x, inner.max.y),
                ],
                Stroke::new(1.0, p.border_subtle),
            );
            let max_cap = target_secs.saturating_mul(6).max(60);
            let max_secs = bars
                .iter()
                .map(|(_, iv)| *iv)
                .max()
                .unwrap_or(target_secs)
                .max(target_secs.saturating_mul(2))
                .min(max_cap) as f32;

            let n = bars.len() as f32;
            let slot_w = inner.width() / n;
            let bar_w = (slot_w - 2.0).max(2.0);

            for (i, (_, iv)) in bars.iter().enumerate() {
                let clamped = (*iv as f32).min(max_secs);
                let h = ((clamped / max_secs) * inner.height()).max(2.0);
                let x = inner.min.x + i as f32 * slot_w + (slot_w - bar_w) * 0.5;
                let bar_rect = Rect::from_min_max(
                    Pos2::new(x, inner.max.y - h),
                    Pos2::new(x + bar_w, inner.max.y),
                );
                let col = if *iv <= target_secs {
                    p.success
                } else if *iv <= target_secs.saturating_mul(2) {
                    p.warning
                } else {
                    p.danger
                };
                painter.rect_filled(bar_rect, CornerRadius::same(2), col);
            }

            // Network target reference line
            let target_y = inner.max.y - (target_secs as f32 / max_secs) * inner.height();
            painter.line_segment(
                [
                    Pos2::new(inner.min.x, target_y),
                    Pos2::new(inner.max.x, target_y),
                ],
                Stroke::new(1.2, p.text_primary),
            );
            painter.text(
                Pos2::new(inner.max.x - 2.0, target_y - 3.0),
                egui::Align2::RIGHT_BOTTOM,
                format!("{target_compact} target"),
                FontId::new(9.5, FontFamily::Monospace),
                p.text_secondary,
            );

            if let Some(pos) = resp.hover_pos() {
                let idx = ((pos.x - inner.min.x) / slot_w).floor() as isize;
                if idx >= 0 && (idx as usize) < bars.len() {
                    let (b, iv) = bars[idx as usize];
                    resp.on_hover_text(format!(
                        "Block #{}\nInterval: {}\nTxs: {} ({} B)\nMiner: {}",
                        b.height,
                        fmt_duration_short(iv),
                        b.tx_count,
                        b.bytes,
                        short(&b.miner_address, 12)
                    ));
                }
            }
        });
    }

    // ---------------------------------------------------------------- #4 Rich List & Dominance

    fn render_rich_list_and_dominance(&mut self, ui: &mut Ui, snap: &UiSnapshot, p: &Palette) {
        let a = &snap.analytics;
        let total = a.total_supply_grains.max(1) as f64;

        // 1. Supply Concentration Stacked Bar + Recent Dominance
        card(ui, p, |ui| {
            toolbar_row(
                ui,
                24.0,
                250.0,
                |ui| {
                    card_eyebrow(ui, p, "Supply Concentration & Recent Miner Dominance");
                },
                |ui| {
                    pill_badge(
                        ui,
                        p,
                        &format!("{} funded addrs", a.unique_funded_addresses),
                        p.info,
                    );
                    pill_badge(
                        ui,
                        p,
                        &format!("{} solo-block addrs", a.single_coin_addresses),
                        p.success,
                    );
                },
            );

            ui.add_space(10.0);

            // Stacked horizontal concentration bar (Top 5 + Other + non-Top-5 1-block Solo)
            let segments = compute_supply_segments(a);
            let seg_color = |slot: SupplyColorSlot| -> Color32 {
                match slot {
                    SupplyColorSlot::TopRank(i) => segment_color(i, p),
                    SupplyColorSlot::Other => p.text_muted,
                    SupplyColorSlot::Solo => p.success,
                }
            };

            let bar_w = ui.available_width().max(160.0);
            let (bar_rect, _) = ui.allocate_exact_size(Vec2::new(bar_w, 18.0), Sense::hover());
            let painter = ui.painter();
            painter.rect_filled(bar_rect, CornerRadius::same(6), p.bg_inset);
            let mut cursor_x = bar_rect.min.x;
            for seg in &segments {
                let frac = (seg.grains as f64 / total).clamp(0.0, 1.0) as f32;
                let w = (bar_rect.width() * frac).max(if seg.grains > 0 { 2.0 } else { 0.0 });
                let x1 = (cursor_x + w).min(bar_rect.max.x);
                if x1 > cursor_x {
                    let seg_r = Rect::from_min_max(
                        Pos2::new(cursor_x, bar_rect.min.y),
                        Pos2::new(x1, bar_rect.max.y),
                    );
                    painter.rect_filled(seg_r, CornerRadius::same(2), seg_color(seg.color_slot));
                }
                cursor_x = x1;
            }

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(12.0, 4.0);
                for seg in &segments {
                    let pct = (seg.grains as f64 / total) * 100.0;
                    let mut job = egui::text::LayoutJob::default();
                    job.append(
                        "● ",
                        0.0,
                        egui::TextFormat {
                            font_id: FontId::new(11.0, FontFamily::Proportional),
                            color: seg_color(seg.color_slot),
                            ..Default::default()
                        },
                    );
                    job.append(
                        &format!("{}: {pct:.1}%", seg.label),
                        0.0,
                        egui::TextFormat {
                            font_id: FontId::new(11.0, FontFamily::Proportional),
                            color: p.text_secondary,
                            ..Default::default()
                        },
                    );
                    ui.label(job);
                }
            });

            if !a.recent_dominance.is_empty() && a.dominance_window > 0 {
                ui.add_space(12.0);
                hairline(ui, p);
                ui.add_space(10.0);
                ui.label(
                    RichText::new(format!(
                        "Recent Block Winners (Last {} Blocks · {} Unique Addresses)",
                        a.dominance_window, a.unique_recent_miners
                    ))
                    .font(FontId::new(12.0, font_semibold()))
                    .color(p.text_secondary),
                );
                ui.add_space(6.0);
                let dom_w = ui.available_width().max(260.0);
                let addr_col_w = (dom_w * 0.30).clamp(115.0, 175.0);
                let addr_keep = if addr_col_w >= 160.0 { 10 } else { 7 };
                let stat_col_w = 88.0_f32;
                for (i, d) in a.recent_dominance.iter().take(6).enumerate() {
                    let frac = d.blocks_won as f32 / a.dominance_window as f32;
                    let col = segment_color(i, p);
                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [addr_col_w, 16.0],
                            egui::Label::new(
                                RichText::new(short(&d.address, addr_keep))
                                    .font(FontId::new(11.5, FontFamily::Monospace))
                                    .color(p.text_primary),
                            )
                            .truncate(),
                        );
                        ui.add_sized(
                            [stat_col_w, 16.0],
                            egui::Label::new(
                                RichText::new(format!(
                                    "{} blk ({:.0}%)",
                                    d.blocks_won,
                                    frac * 100.0
                                ))
                                .font(FontId::new(11.5, FontFamily::Monospace))
                                .color(p.text_secondary),
                            )
                            .truncate(),
                        );
                        progress_bar(ui, p, frac, col, 7.0);
                    });
                    ui.add_space(3.0);
                }
            }
        });

        // 2. Top 15 Address Rich List Table
        card(ui, p, |ui| {
            toolbar_row(
                ui,
                24.0,
                135.0,
                |ui| {
                    card_eyebrow(ui, p, "On-Chain Address Rich List (Top 15)");
                },
                |ui| {
                    ui.label(
                        RichText::new("Click any address to copy")
                            .font(FontId::new(11.0, FontFamily::Proportional))
                            .color(p.text_muted),
                    );
                },
            );
            ui.add_space(8.0);

            if a.rich_list.is_empty() {
                let msg = if a.utxo_scan_deferred {
                    "Syncing blocks — rich list populates once Initial Block Download completes."
                } else {
                    "No UTXOs indexed yet."
                };
                ui.label(
                    RichText::new(msg)
                        .font(FontId::new(12.0, FontFamily::Proportional))
                        .color(p.text_muted),
                );
                return;
            }

            let mut copy_addr: Option<String> = None;
            let inner_w = (ui.available_width() - LEDGER_PAD_X * 2.0 - 2.0).max(260.0);
            let wide = inner_w >= 700.0;
            let specs: Vec<(ColSpec, Align)> = if wide {
                vec![
                    (ColSpec::Fixed(44.0), Align::LEFT),
                    (ColSpec::Flex(1.0, 180.0), Align::LEFT),
                    (ColSpec::Fixed(196.0), Align::RIGHT),
                    (ColSpec::Fixed(64.0), Align::RIGHT),
                    (ColSpec::Fixed(58.0), Align::RIGHT),
                    (ColSpec::Fixed(100.0), Align::LEFT),
                ]
            } else {
                vec![
                    (ColSpec::Fixed(40.0), Align::LEFT),
                    (ColSpec::Flex(1.0, 125.0), Align::LEFT),
                    (ColSpec::Fixed(184.0), Align::RIGHT),
                    (ColSpec::Fixed(58.0), Align::RIGHT),
                ]
            };
            let (tracks, total_w) = resolve_tracks(inner_w, LEDGER_COL_GAP, &specs);
            render_ledger_viewport(ui, "analytics_rich_list_ledger", total_w, |ui| {
                if wide {
                    render_locked_header(
                        ui,
                        p,
                        &tracks,
                        &["Rank", "Address", "Balance", "Share", "UTXOs", "Pattern"],
                        total_w,
                    );
                } else {
                    render_locked_header(
                        ui,
                        p,
                        &tracks,
                        &["Rank", "Address", "Balance", "Share"],
                        total_w,
                    );
                }

                for (idx, r) in a.rich_list.iter().take(15).enumerate() {
                    let pct = (r.balance as f64 / total) * 100.0;
                    let (tag, pat_col) = match classify_rich_pattern(r) {
                        RichPattern::SoloBlock => ("Solo Block", p.success),
                        RichPattern::StaticMiner => ("Static Miner", p.warning),
                        RichPattern::MinerAndWallet => ("Miner + Tx", p.accent),
                        RichPattern::Active => ("Active", p.info),
                    };

                    let row_resp = render_locked_row(
                        ui,
                        p,
                        40.0,
                        total_w,
                        false,
                        true,
                        &tracks,
                        |col_idx, ui, cell_rect| match col_idx {
                            0 => {
                                ui.label(
                                    RichText::new(format!("#{}", idx + 1))
                                        .font(FontId::new(12.0, font_bold()))
                                        .color(if idx < 3 { p.accent } else { p.text_secondary }),
                                );
                            }
                            1 => {
                                let shown = fit_str_middle(
                                    &r.address,
                                    (cell_rect.width() - 8.0).max(90.0),
                                    7.0,
                                    8,
                                );
                                ui.label(
                                    RichText::new(shown)
                                        .font(FontId::new(11.5, FontFamily::Monospace))
                                        .color(p.text_primary),
                                );
                            }
                            2 => {
                                tabular_xsl_label(ui, p, r.balance, None, p.text_primary, 12.0);
                            }
                            3 => {
                                ui.label(
                                    RichText::new(format!("{pct:.2}%"))
                                        .font(FontId::new(11.5, FontFamily::Monospace))
                                        .color(p.text_secondary),
                                );
                            }
                            4 if wide => {
                                ui.label(
                                    RichText::new(r.utxo_count.to_string())
                                        .font(FontId::new(11.5, FontFamily::Monospace))
                                        .color(p.text_secondary),
                                );
                            }
                            _ => {
                                pill_badge(ui, p, tag, pat_col);
                            }
                        },
                    );
                    if row_resp
                        .on_hover_text(format!("Click to copy {}", r.address))
                        .clicked()
                    {
                        copy_addr = Some(r.address.clone());
                    }
                }
            });

            if let Some(addr) = copy_addr {
                ui.ctx().copy_text(addr.clone());
                self.set_ok(format!("Copied address {}", short(&addr, 12)));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple::crypto::format_address_bech32m;
    use scruple::params::{Network, ADDR_VERSION_SQISIGN_L1, BLOCK_REWARD};
    use scruple::types::{OutPoint, Output, Utxo};

    use crate::snapshot::compute_utxo_analytics;

    #[test]
    fn supply_segments_never_double_count_top5_solo_miners() {
        // 5 solo-mined 1-XSL addresses all in Top 5: must sum to 100%, never 200%.
        let five_solo: Vec<Utxo> = (1u8..=5)
            .map(|i| Utxo {
                txid: [i; 32],
                output: Output::new_v1([i; 32], BLOCK_REWARD),
                is_coinbase: true,
            })
            .collect();
        let summary = compute_utxo_analytics(five_solo, Network::Devnet);
        let analytics = ChainAnalytics {
            total_supply_grains: summary.total_supply_grains,
            unique_funded_addresses: summary.unique_funded_addresses,
            single_coin_addresses: summary.single_coin_addresses,
            non_top5_solo_addresses: summary.non_top5_solo_addresses,
            non_top5_solo_grains: summary.non_top5_solo_grains,
            rich_list: summary.rich_list,
            ..Default::default()
        };
        let segs = compute_supply_segments(&analytics);
        let seg_total: u64 = segs.iter().map(|s| s.grains).sum();
        assert_eq!(seg_total, analytics.total_supply_grains);
        assert_eq!(segs.len(), 5);

        // Mixed 20 addresses: whales, fee-bearing solo miners outside Top 5, non-coinbase 1 XSL.
        let mut mixed = vec![
            Utxo {
                txid: [0xAA; 32],
                output: Output::new_v1([0xAA; 32], 50 * BLOCK_REWARD),
                is_coinbase: false,
            },
            Utxo {
                txid: [0xBB; 32],
                output: Output::new_v1([0xBB; 32], BLOCK_REWARD),
                is_coinbase: false,
            },
        ];
        for i in 1u8..=18 {
            mixed.push(Utxo {
                txid: [i; 32],
                output: Output::new_v1([i; 32], BLOCK_REWARD + (i as u64) * 1_000),
                is_coinbase: true,
            });
        }
        let s2 = compute_utxo_analytics(mixed, Network::Devnet);
        let a2 = ChainAnalytics {
            total_supply_grains: s2.total_supply_grains,
            unique_funded_addresses: s2.unique_funded_addresses,
            single_coin_addresses: s2.single_coin_addresses,
            non_top5_solo_addresses: s2.non_top5_solo_addresses,
            non_top5_solo_grains: s2.non_top5_solo_grains,
            rich_list: s2.rich_list,
            ..Default::default()
        };
        let segs2 = compute_supply_segments(&a2);
        let seg2_total: u64 = segs2.iter().map(|s| s.grains).sum();
        assert_eq!(seg2_total, a2.total_supply_grains);
        assert!(segs2.iter().any(|s| s.color_slot == SupplyColorSlot::Solo));
        assert!(segs2.iter().any(|s| s.color_slot == SupplyColorSlot::Other));
    }

    #[test]
    fn classify_rich_pattern_uses_coinbase_count_not_amount_heuristic() {
        let addr = format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &[0x42; 32]);
        assert_eq!(
            classify_rich_pattern(&RichListEntry {
                address: addr.clone(),
                balance: BLOCK_REWARD,
                utxo_count: 1,
                coinbase_utxo_count: 0,
            }),
            RichPattern::Active
        );
        assert_eq!(
            classify_rich_pattern(&RichListEntry {
                address: addr.clone(),
                balance: BLOCK_REWARD + 25_000_000,
                utxo_count: 1,
                coinbase_utxo_count: 1,
            }),
            RichPattern::SoloBlock
        );
        assert_eq!(
            classify_rich_pattern(&RichListEntry {
                address: addr.clone(),
                balance: 3 * BLOCK_REWARD,
                utxo_count: 3,
                coinbase_utxo_count: 3,
            }),
            RichPattern::StaticMiner
        );
        assert_eq!(
            classify_rich_pattern(&RichListEntry {
                address: addr,
                balance: 5 * BLOCK_REWARD,
                utxo_count: 3,
                coinbase_utxo_count: 2,
            }),
            RichPattern::MinerAndWallet
        );
    }

    #[test]
    fn immature_coinbases_sorted_soonest_first_and_fmt_target_compact() {
        let mk = |h: u64, coinbase: bool, mature: bool, amt: u64| SpendableUtxo {
            outpoint: OutPoint {
                height: h,
                tx_index: 0,
                out_index: 0,
            },
            utxo: Utxo {
                txid: [h as u8; 32],
                output: Output::new_v1([0x11; 32], amt),
                is_coinbase: coinbase,
            },
            mature,
        };
        let utxos = vec![
            mk(95, true, false, BLOCK_REWARD),
            mk(92, true, false, BLOCK_REWARD + 500),
            mk(94, false, false, 10_000),     // non-coinbase ignored
            mk(10, true, true, BLOCK_REWARD), // mature ignored
        ];
        let collected = collect_immature_coinbases(&utxos, 96, 20);
        assert_eq!(
            collected,
            vec![(92, 5, BLOCK_REWARD + 500), (95, 2, BLOCK_REWARD)]
        );
        assert_eq!(fmt_target_compact(300), "5m");
        assert_eq!(fmt_target_compact(90), "1m 30s");
        assert_eq!(fmt_target_compact(45), "45s");
    }

    #[test]
    fn randomx_epoch_and_network_difficulty_helpers() {
        let e0 = compute_randomx_epoch_info(736);
        assert_eq!(e0.epoch_index, 0);
        assert_eq!(e0.blocks_into_epoch, 736);
        assert_eq!(e0.blocks_until_rotation, 2112 - 736);
        assert_eq!(e0.epoch_span, 2112);

        let e0_last = compute_randomx_epoch_info(2111);
        assert_eq!(e0_last.epoch_index, 0);
        assert_eq!(e0_last.blocks_until_rotation, 1);

        let e1 = compute_randomx_epoch_info(2112);
        assert_eq!(e1.epoch_index, 1);
        assert_eq!(e1.blocks_into_epoch, 0);
        assert_eq!(e1.blocks_until_rotation, 2048);
        assert_eq!(e1.epoch_span, 2048);

        let main_params = NetworkParams::for_network(scruple::params::Network::Mainnet);
        let tip_pt = BlockAnalyticsPoint {
            height: 736,
            timestamp: 1_796_620_000,
            interval_secs: Some(300),
            target_bits: main_params.initial_target_bits,
            expected_hashes: target_expected_hashes(main_params.initial_target_bits),
            implied_hashrate: 3_495.0,
            tx_count: 1,
            bytes: 200,
            miner_address: "xsl1test".into(),
        };
        let ds = compute_network_difficulty_summary(
            scruple::params::Network::Mainnet,
            0x1e07_ffff, // half target -> 2x harder than tip & genesis
            &[tip_pt],
        );
        assert!(ds.genesis_multiple > 1.9 && ds.genesis_multiple < 2.1);
        assert!(ds.step_delta_pct > 90.0 && ds.step_delta_pct < 110.0);
    }

    #[test]
    fn merge_pool_telemetry_combines_ws_and_rest_cleanly() {
        let ws = PoolStatusSnapshot {
            connected: true,
            pool_name: "Mycelium Pool".into(),
            pool_url: "wss://pool.mycelium.social/ws".into(),
            fee_bps: 100,
            pool_hps: 1950,
            pool_workers: 2,
            pending_grains: 500_000,
            accepted_shares: 12,
            best_difficulty: 9_000,
            ..Default::default()
        };
        let rest = PoolRestOverview {
            pool_name: "Mycelium Pool".into(),
            fee_bps: 100,
            coinbase_maturity: 24,
            min_payout_grains: 10_000_000,
            active_workers: 3,
            unique_miners_connected: 2,
            pool_hashrate_hps: 1800,
            blocks_found: 4,
            blocks_confirmed: 3,
            total_paid_grains: 297_000_000,
            miner_account: Some(scruple::pool::PoolAccountSummary {
                paid_grains: 99_000_000,
                best_difficulty: 12_500,
                ..Default::default()
            }),
            miner_workers: vec![scruple::pool::PoolWorkerSummary {
                worker_name: "office-pc".into(),
                ..Default::default()
            }],
            pool_hashrate_1h_hps: 1750,
            estimated_pplns_share_pct: 52.0,
            estimated_next_block_grains: 51_480_000,
            ..Default::default()
        };
        let merged = merge_pool_telemetry(Some(&ws), Some(&rest), None, None, None, None);
        assert!(merged.connected_ws);
        assert!(merged.rest_ok);
        assert_eq!(merged.pool_hps, 1950);
        assert_eq!(merged.pool_hps_1h, 1750);
        assert_eq!(merged.active_workers, 3);
        assert_eq!(merged.pending_grains, 500_000);
        assert_eq!(merged.paid_grains, 99_000_000);
        assert_eq!(merged.best_difficulty, 12_500);
        assert_eq!(merged.blocks_found, 4);
        assert_eq!(merged.min_payout_grains, 10_000_000);
        assert_eq!(merged.estimated_next_block_grains, 51_480_000);
    }

    #[test]
    fn merge_pool_telemetry_handles_zero_pending_after_payout_and_ignores_disconnected_ws() {
        let rest = PoolRestOverview {
            pool_name: "Mycelium Pool".into(),
            fee_bps: 100,
            pool_hashrate_hps: 2_000,
            miner_account: Some(scruple::pool::PoolAccountSummary {
                pending_grains: 500_000,
                paid_grains: 10_000_000,
                accepted_shares: 10,
                ..Default::default()
            }),
            ..Default::default()
        };

        let ws_settled = PoolStatusSnapshot {
            connected: true,
            pool_name: "Mycelium Pool".into(),
            pool_url: "wss://pool.mycelium.social/ws".into(),
            fee_bps: 0,
            pending_grains: 0,
            has_pending_grains: true,
            paid_grains: 10_500_000,
            has_paid_grains: true,
            accepted_shares: 11,
            ..Default::default()
        };
        let merged = merge_pool_telemetry(
            Some(&ws_settled),
            Some(&rest),
            None,
            None,
            Some("warn"),
            Some("rest warn"),
        );
        assert_eq!(
            merged.pending_grains, 0,
            "settled 0 pending must not fall back to stale REST"
        );
        assert_eq!(merged.paid_grains, 10_500_000);
        assert_eq!(
            merged.fee_bps, 0,
            "connected WS 0 bps fee must not fall back to REST"
        );
        assert_eq!(merged.ws_error.as_deref(), Some("warn"));
        assert_eq!(merged.rest_error.as_deref(), Some("rest warn"));

        let ws_disc = PoolStatusSnapshot {
            connected: false,
            pending_grains: 123,
            has_pending_grains: true,
            last_error: Some("socket dropped".into()),
            ..Default::default()
        };
        let merged_disc = merge_pool_telemetry(
            Some(&ws_disc),
            Some(&rest),
            None,
            Some("wss://x/ws"),
            None,
            None,
        );
        assert!(!merged_disc.connected_ws);
        assert_eq!(
            merged_disc.pending_grains, 500_000,
            "disconnected WS must defer to REST"
        );
        assert_eq!(merged_disc.ws_error.as_deref(), Some("socket dropped"));
    }
}

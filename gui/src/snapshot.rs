use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use eframe::egui;

use scruple::chain::MempoolEntry;
use scruple::crypto::{format_address_bech32m, Hash32};
use scruple::p2p::{BanInfo, NodeContext, PeerInfo};
use scruple::params::Network;
use scruple::rpc::{HistoryInput, HistoryOutput, SpendableUtxo};
use scruple::types::{Block, OutPoint, Output, Transaction, Utxo};
use scruple::wallet::{TxDirection, TxHistoryEntry, WalletBalance};

use crate::fees::{FeeRatePresets, MempoolEntrySummary, MempoolSummary};
use crate::wallet_store::ActiveWallet;

pub const HISTORY_SCAN_BATCH_BLOCKS: u64 = 64;
pub const MAX_UI_HISTORY_ROWS: usize = 500;
pub const RICH_LIST_LIMIT: usize = 20;
const UTXO_ANALYTICS_MIN_INTERVAL: Duration = Duration::from_secs(30);
const IBD_BLOCK_ANALYTICS_MIN_INTERVAL: Duration = Duration::from_secs(2);

/// Expected number of RandomX hashes required on average to meet `target_bits`,
/// computed via `scruple::pow::work_from_bits`.
pub(crate) fn target_expected_hashes(target_bits: u32) -> f64 {
    let Ok(work) = scruple::pow::work_from_bits(target_bits) else {
        return 0.0;
    };
    let two64 = 2.0_f64.powi(64);
    let mut acc = 0.0_f64;
    for &limb in work.0.iter().rev() {
        acc = acc * two64 + (limb as f64);
    }
    acc
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryKind {
    Mined,
    Received,
    Sent,
    SelfTransfer,
}

impl HistoryKind {
    pub fn label(self) -> &'static str {
        match self {
            HistoryKind::Mined => "Mined",
            HistoryKind::Received => "Received",
            HistoryKind::Sent => "Sent",
            HistoryKind::SelfTransfer => "Self",
        }
    }

    #[allow(dead_code)]
    pub fn color(self) -> egui::Color32 {
        match self {
            HistoryKind::Mined => egui::Color32::from_rgb(240, 200, 100),
            HistoryKind::Received => egui::Color32::from_rgb(96, 205, 132),
            HistoryKind::Sent => egui::Color32::from_rgb(236, 106, 106),
            HistoryKind::SelfTransfer => egui::Color32::from_rgb(110, 150, 255),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ChainTxHistoryRow {
    pub txid_hex: String,
    pub wtxid_hex: String,
    pub kind: HistoryKind,
    pub amount: u64,
    pub net_amount: i64,
    pub fee: u64,
    pub bytes: usize,
    pub confirmed: bool,
    pub in_mempool: bool,
    pub can_bump_fee: bool,
    pub height: Option<u64>,
    pub timestamp: u64,
    pub confirmations: u64,
    pub coinbase: bool,
    pub counterparty: String,
    pub wallet_inputs: Vec<HistoryInput>,
    pub wallet_outputs: Vec<HistoryOutput>,
    pub external_outputs: Vec<HistoryOutput>,
    /// Formatted Bech32m addresses keyed by `out_index` for explorer links.
    pub output_addrs: HashMap<u32, String>,
    pub raw_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichListEntry {
    pub address: String,
    pub balance: u64,
    pub utxo_count: usize,
    pub coinbase_utxo_count: usize,
}

#[derive(Debug, Clone)]
pub struct BlockAnalyticsPoint {
    pub height: u64,
    pub timestamp: u64,
    pub interval_secs: Option<u64>,
    pub target_bits: u32,
    pub expected_hashes: f64,
    pub implied_hashrate: f64,
    pub tx_count: usize,
    pub bytes: usize,
    pub miner_address: String,
}

#[derive(Debug, Clone)]
pub struct MinerDominanceEntry {
    pub address: String,
    pub blocks_won: usize,
}

#[derive(Debug, Clone, Default)]
pub struct ChainAnalytics {
    pub total_supply_grains: u64,
    pub unique_funded_addresses: usize,
    pub single_coin_addresses: usize,
    pub non_top5_solo_addresses: usize,
    pub non_top5_solo_grains: u64,
    pub utxo_scan_deferred: bool,
    pub rich_list: Vec<RichListEntry>,
    pub block_series: Vec<BlockAnalyticsPoint>,
    pub recent_dominance: Vec<MinerDominanceEntry>,
    pub dominance_window: usize,
    pub unique_recent_miners: usize,
    pub avg_block_interval_secs: f64,
    pub current_implied_hashrate: f64,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct UtxoAnalyticsSummary {
    pub total_supply_grains: u64,
    pub unique_funded_addresses: usize,
    pub single_coin_addresses: usize,
    pub non_top5_solo_addresses: usize,
    pub non_top5_solo_grains: u64,
    pub rich_list: Vec<RichListEntry>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct BlockAnalyticsSummary {
    pub block_series: Vec<BlockAnalyticsPoint>,
    pub recent_dominance: Vec<MinerDominanceEntry>,
    pub dominance_window: usize,
    pub unique_recent_miners: usize,
    pub avg_block_interval_secs: f64,
    pub current_implied_hashrate: f64,
}

#[derive(Clone, Copy, Default)]
struct AddrUtxoAgg {
    balance: u64,
    utxo_count: usize,
    coinbase_utxo_count: usize,
}

fn is_single_coinbase_solo(agg: AddrUtxoAgg) -> bool {
    agg.utxo_count == 1 && agg.coinbase_utxo_count == 1
}

fn cmp_rich_candidate(
    a: &((u8, Hash32), AddrUtxoAgg),
    b: &((u8, Hash32), AddrUtxoAgg),
) -> std::cmp::Ordering {
    b.1.balance
        .cmp(&a.1.balance)
        .then_with(|| b.1.utxo_count.cmp(&a.1.utxo_count))
        .then_with(|| b.1.coinbase_utxo_count.cmp(&a.1.coinbase_utxo_count))
        .then_with(|| a.0.cmp(&b.0))
}

pub(crate) fn compute_utxo_analytics<I>(utxos: I, network: Network) -> UtxoAnalyticsSummary
where
    I: IntoIterator<Item = Utxo>,
{
    let mut addr_totals: HashMap<(u8, Hash32), AddrUtxoAgg> = HashMap::new();
    let mut total_supply_grains: u64 = 0;
    for u in utxos {
        total_supply_grains = total_supply_grains.saturating_add(u.output.amount);
        let entry = addr_totals
            .entry((u.output.addr_version, u.output.addr_hash))
            .or_default();
        entry.balance = entry.balance.saturating_add(u.output.amount);
        entry.utxo_count += 1;
        if u.is_coinbase {
            entry.coinbase_utxo_count += 1;
        }
    }

    let unique_funded_addresses = addr_totals.len();
    let mut single_coin_addresses = 0usize;
    let mut candidates: Vec<((u8, Hash32), AddrUtxoAgg)> = Vec::with_capacity(addr_totals.len());
    for (k, agg) in addr_totals {
        if is_single_coinbase_solo(agg) {
            single_coin_addresses += 1;
        }
        candidates.push((k, agg));
    }

    let top_len = candidates.len().min(RICH_LIST_LIMIT);
    if candidates.len() > RICH_LIST_LIMIT {
        candidates.select_nth_unstable_by(RICH_LIST_LIMIT - 1, cmp_rich_candidate);
    }
    candidates[..top_len].sort_unstable_by(cmp_rich_candidate);

    let top5_end = top_len.min(5);
    let mut non_top5_solo_addresses = 0usize;
    let mut non_top5_solo_grains = 0u64;
    for &(_, agg) in &candidates[top5_end..] {
        if is_single_coinbase_solo(agg) {
            non_top5_solo_addresses += 1;
            non_top5_solo_grains = non_top5_solo_grains.saturating_add(agg.balance);
        }
    }

    let rich_list = candidates[..top_len]
        .iter()
        .map(|&((ver, hash), agg)| RichListEntry {
            address: format_address_bech32m(network, ver, &hash),
            balance: agg.balance,
            utxo_count: agg.utxo_count,
            coinbase_utxo_count: agg.coinbase_utxo_count,
        })
        .collect();

    UtxoAnalyticsSummary {
        total_supply_grains,
        unique_funded_addresses,
        single_coin_addresses,
        non_top5_solo_addresses,
        non_top5_solo_grains,
        rich_list,
    }
}

/// Compute 100-block miner dominance and the 60-block cadence/hashrate series.
/// `raw_recent` must be ordered newest -> oldest (`<= 100` blocks), and `newest_60_bytes`
/// contains precomputed serialized byte lengths indexed parallel to `raw_recent[..min(60)]`.
pub(crate) fn compute_block_analytics(
    raw_recent: &[(u64, Block)],
    newest_60_bytes: &[usize],
    target_block_time_secs: u64,
    next_target_bits: u32,
    network: Network,
) -> BlockAnalyticsSummary {
    let target_secs = target_block_time_secs.max(1) as f64;
    let chart_count = raw_recent.len().min(60);
    let mut dominance_counts: HashMap<String, usize> = HashMap::new();
    let mut block_series: Vec<BlockAnalyticsPoint> = Vec::with_capacity(chart_count);
    let mut prev_ts: Option<u64> = None;

    for orig_idx in (0..raw_recent.len()).rev() {
        let (h, b) = &raw_recent[orig_idx];
        let miner_address = b
            .transactions
            .first()
            .and_then(|tx| tx.outputs.first())
            .map(|o| format_address_bech32m(network, o.addr_version, &o.addr_hash))
            .unwrap_or_else(|| "unknown".into());
        if *h > 0 {
            *dominance_counts.entry(miner_address.clone()).or_insert(0) += 1;
        }
        let interval_secs = prev_ts.map(|pts| b.header.timestamp.saturating_sub(pts));
        prev_ts = Some(b.header.timestamp);

        if orig_idx < 60 {
            let expected_hashes = target_expected_hashes(b.header.target_bits);
            let implied_hashrate = expected_hashes / target_secs;
            let bytes = newest_60_bytes.get(orig_idx).copied().unwrap_or(0);
            block_series.push(BlockAnalyticsPoint {
                height: *h,
                timestamp: b.header.timestamp,
                interval_secs,
                target_bits: b.header.target_bits,
                expected_hashes,
                implied_hashrate,
                tx_count: b.transactions.len(),
                bytes,
                miner_address,
            });
        }
    }

    let unique_recent_miners = dominance_counts.len();
    let dominance_window = raw_recent.iter().filter(|(h, _)| *h > 0).count();
    let mut dom_vec: Vec<MinerDominanceEntry> = dominance_counts
        .into_iter()
        .map(|(address, blocks_won)| MinerDominanceEntry {
            address,
            blocks_won,
        })
        .collect();
    dom_vec.sort_by(|a, b| {
        b.blocks_won
            .cmp(&a.blocks_won)
            .then_with(|| a.address.cmp(&b.address))
    });
    dom_vec.truncate(8);

    let (sum_iv, cnt_iv) = block_series
        .iter()
        .filter_map(|p| p.interval_secs)
        .fold((0u64, 0usize), |(s, c), iv| (s.saturating_add(iv), c + 1));
    let avg_block_interval_secs = if cnt_iv == 0 {
        target_secs
    } else {
        sum_iv as f64 / cnt_iv as f64
    };
    let current_implied_hashrate = target_expected_hashes(next_target_bits) / target_secs;

    BlockAnalyticsSummary {
        block_series,
        recent_dominance: dom_vec,
        dominance_window,
        unique_recent_miners,
        avg_block_interval_secs,
        current_implied_hashrate,
    }
}

#[derive(Clone, Default)]
pub struct UiSnapshot {
    pub height: u64,
    pub header_height: u64,
    pub tip_hash: String,
    pub mempool_len: usize,
    pub mempool_bytes: usize,
    pub utxo_count: usize,
    pub target_bits: u32,
    pub pruned_below: u64,
    pub txindex: bool,
    pub chain_busy: bool,
    pub wallet_path: Option<PathBuf>,
    pub wallet_balance: Option<WalletBalance>,
    pub unconfirmed_in_grains: u64,
    pub unconfirmed_change_grains: u64,
    pub unconfirmed_received_grains: u64,
    pub frozen_balance: u64,
    pub frozen_count: usize,
    pub owned_outpoints: Option<(u64, HashSet<OutPoint>)>,
    pub utxos: Vec<SpendableUtxo>,
    pub mature_utxos: Vec<(OutPoint, Utxo)>,
    pub used_addr_hashes: HashSet<Hash32>,
    pub chain_history: Vec<ChainTxHistoryRow>,
    pub history_scanning: bool,
    pub recent_blocks: Vec<(u64, String, usize, usize, u64)>,
    pub mempool_summary: MempoolSummary,
    pub fee_presets: FeeRatePresets,
    pub effective_listen_addr: String,
    pub peer_infos: Vec<PeerInfo>,
    pub known_peers: Vec<String>,
    pub ban_list: Vec<BanInfo>,
    pub dandelion_stem_len: usize,
    pub analytics: Arc<ChainAnalytics>,
}

/// Summary of live mempool transactions touching the active wallet.
#[derive(Debug, Clone, Default)]
pub struct MempoolWalletSummary {
    /// Total grains of all mempool outputs paying any address owned by this wallet (change + incoming).
    pub unconfirmed_in_grains: u64,
    /// Portion of `unconfirmed_in_grains` returning as change / self outputs from our own mempool spends.
    pub unconfirmed_change_grains: u64,
    /// Portion of `unconfirmed_in_grains` arriving from external senders in the mempool.
    pub unconfirmed_received_grains: u64,
    /// Wallet-owned outpoints currently being spent by a mempool transaction.
    pub mempool_spent_outpoints: HashSet<OutPoint>,
    /// Unconfirmed Activity rows for every mempool tx touching our wallet.
    pub rows: Vec<ChainTxHistoryRow>,
}

/// Scan live mempool entries against all owned wallet address hashes (both receive and change),
/// computing unconfirmed incoming/change balances and unconfirmed Activity rows (`0 conf`, exact net delta).
pub fn summarize_mempool_for_wallet(
    entries: &[MempoolEntry],
    tip_height: u64,
    owned_hashes: &HashSet<Hash32>,
    network: Network,
) -> MempoolWalletSummary {
    let mut summary = MempoolWalletSummary::default();
    if owned_hashes.is_empty() {
        return summary;
    }

    for entry in entries {
        if let Some(mut row) = classify_tx_for_wallet(
            &entry.tx,
            |idx, _op| entry.spent_utxos.get(idx).map(|u| u.output.clone()),
            None,
            0,
            tip_height,
            Some(entry.fee),
            owned_hashes,
            network,
        ) {
            let is_outgoing_ours = !row.wallet_inputs.is_empty();
            row.in_mempool = true;
            row.can_bump_fee = is_outgoing_ours;

            let my_out_sum = row
                .wallet_outputs
                .iter()
                .map(|o| o.amount)
                .fold(0u64, u64::saturating_add);
            summary.unconfirmed_in_grains =
                summary.unconfirmed_in_grains.saturating_add(my_out_sum);
            if is_outgoing_ours {
                summary.unconfirmed_change_grains =
                    summary.unconfirmed_change_grains.saturating_add(my_out_sum);
                for inp in &row.wallet_inputs {
                    summary.mempool_spent_outpoints.insert(inp.outpoint);
                }
            } else {
                summary.unconfirmed_received_grains = summary
                    .unconfirmed_received_grains
                    .saturating_add(my_out_sum);
            }
            summary.rows.push(row);
        }
    }

    summary
}

#[allow(clippy::too_many_arguments)]
pub fn classify_tx_for_wallet<F>(
    tx: &Transaction,
    mut prevout_for: F,
    height: Option<u64>,
    timestamp: u64,
    tip_height: u64,
    explicit_fee: Option<u64>,
    owned_hashes: &HashSet<Hash32>,
    network: Network,
) -> Option<ChainTxHistoryRow>
where
    F: FnMut(usize, &OutPoint) -> Option<Output>,
{
    if owned_hashes.is_empty() {
        return None;
    }

    let confirmed = height.is_some();
    let confirmations = height
        .map(|h| tip_height.saturating_sub(h).saturating_add(1))
        .unwrap_or(0);

    if tx.is_coinbase() {
        let mut mined_amount: u64 = 0;
        let mut first_addr: Option<String> = None;
        let mut wallet_outputs = Vec::new();
        let mut external_outputs = Vec::new();
        let mut output_addrs = HashMap::new();
        for (idx, out) in tx.outputs.iter().enumerate() {
            let formatted = format_address_bech32m(network, out.addr_version, &out.addr_hash);
            output_addrs.insert(idx as u32, formatted.clone());
            let item = HistoryOutput {
                out_index: idx as u32,
                addr_hash: hex::encode(out.addr_hash),
                amount: out.amount,
            };
            if owned_hashes.contains(&out.addr_hash) {
                mined_amount = mined_amount.saturating_add(out.amount);
                if first_addr.is_none() {
                    first_addr = Some(formatted);
                }
                wallet_outputs.push(item);
            } else {
                external_outputs.push(item);
            }
        }
        if mined_amount == 0 {
            return None;
        }
        let raw = tx.to_bytes();
        return Some(ChainTxHistoryRow {
            txid_hex: hex::encode(tx.txid()),
            wtxid_hex: hex::encode(tx.wtxid()),
            kind: HistoryKind::Mined,
            amount: mined_amount,
            net_amount: i64::try_from(mined_amount).unwrap_or(i64::MAX),
            fee: 0,
            bytes: raw.len(),
            confirmed,
            in_mempool: !confirmed,
            can_bump_fee: false,
            height,
            timestamp,
            confirmations,
            coinbase: true,
            counterparty: first_addr.unwrap_or_default(),
            wallet_inputs: Vec::new(),
            wallet_outputs,
            external_outputs,
            output_addrs,
            raw_hex: hex::encode(raw),
        });
    }

    let mut total_in: u64 = 0;
    let mut wallet_in_sum: u64 = 0;
    let mut any_my_in = false;
    let mut all_inputs_resolved = true;
    let mut wallet_inputs = Vec::new();
    for (i, op) in tx.inputs.iter().enumerate() {
        if let Some(prev) = prevout_for(i, op) {
            total_in = total_in.saturating_add(prev.amount);
            if owned_hashes.contains(&prev.addr_hash) {
                any_my_in = true;
                wallet_in_sum = wallet_in_sum.saturating_add(prev.amount);
                wallet_inputs.push(HistoryInput {
                    outpoint: *op,
                    addr_hash: hex::encode(prev.addr_hash),
                    amount: prev.amount,
                });
            }
        } else {
            all_inputs_resolved = false;
        }
    }

    let mut total_out: u64 = 0;
    let mut my_out: u64 = 0;
    let mut external_out: u64 = 0;
    let mut first_external_addr: Option<String> = None;
    let mut first_my_addr: Option<String> = None;
    let mut wallet_outputs = Vec::new();
    let mut external_outputs = Vec::new();
    let mut output_addrs = HashMap::new();
    for (idx, out) in tx.outputs.iter().enumerate() {
        total_out = total_out.saturating_add(out.amount);
        let formatted = format_address_bech32m(network, out.addr_version, &out.addr_hash);
        output_addrs.insert(idx as u32, formatted.clone());
        let item = HistoryOutput {
            out_index: idx as u32,
            addr_hash: hex::encode(out.addr_hash),
            amount: out.amount,
        };
        if owned_hashes.contains(&out.addr_hash) {
            my_out = my_out.saturating_add(out.amount);
            if first_my_addr.is_none() {
                first_my_addr = Some(formatted);
            }
            wallet_outputs.push(item);
        } else {
            external_out = external_out.saturating_add(out.amount);
            if first_external_addr.is_none() {
                first_external_addr = Some(formatted);
            }
            external_outputs.push(item);
        }
    }

    if !any_my_in && my_out == 0 {
        return None;
    }

    let fee = explicit_fee.unwrap_or_else(|| {
        if all_inputs_resolved {
            total_in.saturating_sub(total_out)
        } else {
            0
        }
    });

    let (kind, amount, net_amount, counterparty) = if !any_my_in {
        (
            HistoryKind::Received,
            my_out,
            i64::try_from(my_out).unwrap_or(i64::MAX),
            first_my_addr.unwrap_or_default(),
        )
    } else if external_out > 0 {
        let net = (my_out as i128 - wallet_in_sum as i128).clamp(i64::MIN as i128, i64::MAX as i128)
            as i64;
        (
            HistoryKind::Sent,
            external_out,
            net,
            first_external_addr.unwrap_or_default(),
        )
    } else {
        let net = (my_out as i128 - wallet_in_sum as i128).clamp(i64::MIN as i128, i64::MAX as i128)
            as i64;
        (
            HistoryKind::SelfTransfer,
            my_out,
            net,
            first_my_addr.unwrap_or_default(),
        )
    };

    let raw = tx.to_bytes();
    Some(ChainTxHistoryRow {
        txid_hex: hex::encode(tx.txid()),
        wtxid_hex: hex::encode(tx.wtxid()),
        kind,
        amount,
        net_amount,
        fee,
        bytes: raw.len(),
        confirmed,
        in_mempool: !confirmed,
        can_bump_fee: !confirmed && any_my_in,
        height,
        timestamp,
        confirmations,
        coinbase: false,
        counterparty,
        wallet_inputs,
        wallet_outputs,
        external_outputs,
        output_addrs,
        raw_hex: hex::encode(raw),
    })
}

pub fn scan_block_for_wallet(
    block: &Block,
    height: u64,
    tip_height: u64,
    prevouts: &HashMap<OutPoint, Output>,
    owned_hashes: &HashSet<Hash32>,
    network: Network,
) -> Vec<ChainTxHistoryRow> {
    let mut rows = Vec::new();
    for tx in &block.transactions {
        if let Some(row) = classify_tx_for_wallet(
            tx,
            |_idx, op| prevouts.get(op).cloned(),
            Some(height),
            block.header.timestamp,
            tip_height,
            None,
            owned_hashes,
            network,
        ) {
            rows.push(row);
        }
    }
    rows
}

pub fn merge_history_rows(
    chain_rows: &[ChainTxHistoryRow],
    local_history: &[TxHistoryEntry],
    network: Network,
) -> Vec<ChainTxHistoryRow> {
    let mut seen: HashSet<String> = HashSet::with_capacity(chain_rows.len() + local_history.len());
    let local_ts_by_txid: HashMap<&str, u64> = local_history
        .iter()
        .filter(|e| e.timestamp > 0)
        .map(|e| (e.txid_hex.as_str(), e.timestamp))
        .collect();
    let mut pending_rows: Vec<ChainTxHistoryRow> = Vec::new();
    let mut confirmed_rows: Vec<ChainTxHistoryRow> = Vec::new();

    for row in chain_rows {
        if seen.insert(row.txid_hex.clone()) {
            let mut cloned = row.clone();
            if cloned.timestamp == 0 {
                if let Some(&ts) = local_ts_by_txid.get(cloned.txid_hex.as_str()) {
                    cloned.timestamp = ts;
                }
            }
            if cloned.confirmed {
                confirmed_rows.push(cloned);
            } else {
                pending_rows.push(cloned);
            }
        }
    }

    for entry in local_history.iter().rev() {
        if !seen.insert(entry.txid_hex.clone()) {
            continue;
        }
        let (kind, net_amount) = match entry.direction {
            TxDirection::Sent => {
                let total_out = entry.amount.saturating_add(entry.fee);
                (
                    HistoryKind::Sent,
                    -(i64::try_from(total_out).unwrap_or(i64::MAX)),
                )
            }
            TxDirection::Received => (
                HistoryKind::Received,
                i64::try_from(entry.amount).unwrap_or(i64::MAX),
            ),
            TxDirection::Mined => (
                HistoryKind::Mined,
                i64::try_from(entry.amount).unwrap_or(i64::MAX),
            ),
        };
        let row = ChainTxHistoryRow {
            txid_hex: entry.txid_hex.clone(),
            wtxid_hex: String::new(),
            kind,
            amount: entry.amount,
            net_amount,
            fee: entry.fee,
            bytes: 0,
            confirmed: entry.confirmed,
            in_mempool: false,
            can_bump_fee: !entry.confirmed && entry.direction == TxDirection::Sent,
            height: None,
            timestamp: entry.timestamp,
            confirmations: 0,
            coinbase: entry.direction == TxDirection::Mined,
            counterparty: crate::format_display_address(network, &entry.recipient_address),
            wallet_inputs: Vec::new(),
            wallet_outputs: Vec::new(),
            external_outputs: Vec::new(),
            output_addrs: HashMap::new(),
            raw_hex: String::new(),
        };
        if row.confirmed {
            confirmed_rows.push(row);
        } else {
            pending_rows.push(row);
        }
    }

    pending_rows.extend(confirmed_rows);
    pending_rows
}

#[derive(Default)]
struct HistoryScanState {
    wallet_path: Option<PathBuf>,
    addrs_key: Vec<Hash32>,
    scanned_height: Option<u64>,
    scanned_hash: Option<Hash32>,
    last_tip_applied: Option<Hash32>,
    last_mempool_key: Option<(usize, usize, u64, Hash32)>,
    confirmed_rows: Vec<ChainTxHistoryRow>,
    mempool_rows: Vec<ChainTxHistoryRow>,
    unconfirmed_in_grains: u64,
    unconfirmed_change_grains: u64,
    unconfirmed_received_grains: u64,
    mempool_spent_outpoints: HashSet<OutPoint>,
    used_in_history: HashSet<Hash32>,
}

impl HistoryScanState {
    fn clear(&mut self) {
        self.wallet_path = None;
        self.addrs_key.clear();
        self.scanned_height = None;
        self.scanned_hash = None;
        self.last_tip_applied = None;
        self.last_mempool_key = None;
        self.confirmed_rows.clear();
        self.mempool_rows.clear();
        self.unconfirmed_in_grains = 0;
        self.unconfirmed_change_grains = 0;
        self.unconfirmed_received_grains = 0;
        self.mempool_spent_outpoints.clear();
        self.used_in_history.clear();
    }

    fn reset_chain_scan(&mut self) {
        self.scanned_height = None;
        self.scanned_hash = None;
        self.last_tip_applied = None;
        self.confirmed_rows.clear();
        self.used_in_history.clear();
    }

    fn record_used_from_row(&mut self, row: &ChainTxHistoryRow) {
        for o in &row.wallet_outputs {
            if let Ok(raw) = hex::decode(&o.addr_hash) {
                if let Ok(h) = raw.try_into() {
                    self.used_in_history.insert(h);
                }
            }
        }
        for i in &row.wallet_inputs {
            if let Ok(raw) = hex::decode(&i.addr_hash) {
                if let Ok(h) = raw.try_into() {
                    self.used_in_history.insert(h);
                }
            }
        }
    }

    fn combined_snapshot(&self) -> Vec<ChainTxHistoryRow> {
        let mut out = Vec::with_capacity(self.mempool_rows.len() + self.confirmed_rows.len());
        out.extend(self.mempool_rows.iter().cloned());
        out.extend(self.confirmed_rows.iter().rev().cloned());
        out
    }
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_snapshot_worker(
    ctx: Arc<NodeContext>,
    active_wallet: Arc<Mutex<Option<ActiveWallet>>>,
    snapshot: Arc<Mutex<UiSnapshot>>,
    wallet_dirty: Arc<AtomicBool>,
    force_history_rescan: Arc<AtomicBool>,
    block_analytics_active: Arc<AtomicBool>,
    utxo_analytics_active: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut last_tip: Option<Hash32> = None;
        let mut last_block_analytics_tip: Option<Hash32> = None;
        let mut last_block_analytics_at: Option<Instant> = None;
        let mut last_utxo_scan: Option<(Hash32, Instant)> = None;
        let mut last_mempool_key: Option<(usize, usize, u64, Hash32)> = None;
        let mut last_wallet_tip: Option<Hash32> = None;
        let mut last_wallet_mempool_key: Option<(usize, usize, u64, Hash32)> = None;
        let mut last_wallet_path: Option<PathBuf> = None;
        let mut history_state = HistoryScanState::default();

        while !stop.load(Ordering::Relaxed) {
            let effective_listen_addr = ctx.effective_listen_addr();
            let peer_infos = ctx.peer_infos();
            let known_peers = ctx.peer_list();
            let ban_list = ctx.ban_list();
            let dandelion_stem_len = ctx.dandelion_stem_pool_len();
            let block_vis_open_start = block_analytics_active.load(Ordering::Acquire);
            let utxo_vis_open_start = utxo_analytics_active.load(Ordering::Acquire);

            // Lock ordering: acquire & release `active_wallet` BEFORE touching `ctx.chain` or `snapshot`.
            let wallet_query = {
                let guard = active_wallet.lock().unwrap();
                guard.as_ref().and_then(|aw| {
                    aw.wallet.address_hashes().ok().map(|hashes| {
                        (
                            aw.path.clone(),
                            hashes,
                            aw.wallet.pending_spent.clone(),
                            aw.wallet.frozen_outpoints.clone(),
                        )
                    })
                })
            };

            let has_wallet = wallet_query.is_some();
            let mut updated_chain = false;
            let mut history_more_batches = false;
            let mut did_tip_change = false;
            let mut tip_for_snapshot: Option<Hash32> = None;
            let mut did_block_analytics = false;
            let mut target_block_time_secs = 300u64;
            let mut chain_network = Network::Mainnet;
            let mut in_ibd = false;
            let mut fetched_blocks: Option<Vec<(u64, Block)>> = None;
            let mut fetched_utxos: Option<HashMap<OutPoint, Utxo>> = None;

            let mut next_snap = snapshot.lock().unwrap().clone();
            next_snap.effective_listen_addr = effective_listen_addr;
            next_snap.peer_infos = peer_infos;
            next_snap.known_peers = known_peers;
            next_snap.ban_list = ban_list;
            next_snap.dandelion_stem_len = dandelion_stem_len;

            match ctx.chain.try_lock() {
                Ok(c) => {
                    updated_chain = true;
                    let tip = c.tip_hash();
                    let height = c.height();
                    let header_height = c.header_height();
                    let mempool_len = c.mempool_len();
                    let mempool_bytes = c.mempool_bytes();
                    target_block_time_secs = c.params.target_block_time_secs;
                    chain_network = c.params.network;
                    in_ibd = height < header_height;

                    next_snap.chain_busy = false;
                    next_snap.height = height;
                    next_snap.header_height = header_height;
                    next_snap.mempool_len = mempool_len;
                    next_snap.mempool_bytes = mempool_bytes;
                    next_snap.utxo_count = c.utxo_count();
                    next_snap.target_bits = c.next_target_bits();
                    next_snap.pruned_below = c.pruned_below_height();
                    next_snap.txindex = c.txindex_enabled();

                    let block_vis_open = block_analytics_active.load(Ordering::Acquire);
                    let utxo_vis_open = utxo_analytics_active.load(Ordering::Acquire);
                    let now = Instant::now();
                    did_tip_change = last_tip != Some(tip);
                    did_block_analytics = block_vis_open
                        && last_block_analytics_tip != Some(tip)
                        && (!in_ibd
                            || last_block_analytics_at
                                .is_none_or(|t| t.elapsed() >= IBD_BLOCK_ANALYTICS_MIN_INTERVAL));
                    let need_utxo_analytics = utxo_vis_open
                        && !in_ibd
                        && match last_utxo_scan {
                            None => true,
                            Some((t, at)) => {
                                t != tip && at.elapsed() >= UTXO_ANALYTICS_MIN_INTERVAL
                            }
                        };

                    if did_block_analytics {
                        fetched_blocks = Some(c.recent_blocks(100));
                        last_block_analytics_tip = Some(tip);
                        last_block_analytics_at = Some(now);
                    } else if did_tip_change {
                        fetched_blocks = Some(c.recent_blocks(30));
                    }

                    if need_utxo_analytics {
                        fetched_utxos = Some(c.utxos());
                        last_utxo_scan = Some((tip, now));
                    }

                    if did_tip_change {
                        tip_for_snapshot = Some(tip);
                        last_tip = Some(tip);
                    }

                    let entries = c.mempool_entries();
                    let mempool_fp = entries.iter().fold(0u64, |acc, e| {
                        let txid = e.tx.txid();
                        let lo = u64::from_le_bytes(txid[0..8].try_into().unwrap_or([0u8; 8]));
                        let hi = u64::from_le_bytes(txid[8..16].try_into().unwrap_or([0u8; 8]));
                        acc ^ lo.rotate_left(7) ^ hi
                    });
                    let mempool_key = (mempool_len, mempool_bytes, mempool_fp, tip);
                    if last_mempool_key != Some(mempool_key) {
                        let txs: Vec<MempoolEntrySummary> = entries
                            .iter()
                            .map(|e| MempoolEntrySummary {
                                txid: hex::encode(e.tx.txid()),
                                fee: e.fee,
                                bytes: e.size,
                                fee_per_byte: (e.fee as f64) / (e.size.max(1) as f64),
                                inputs: e.tx.inputs.len(),
                                outputs: e.tx.outputs.len(),
                            })
                            .collect();
                        let summary = MempoolSummary {
                            count: entries.len(),
                            bytes: mempool_bytes,
                            txs,
                        };
                        next_snap.fee_presets = FeeRatePresets::from_mempool(&summary);
                        next_snap.mempool_summary = summary;
                        last_mempool_key = Some(mempool_key);
                    }

                    let dirty = wallet_dirty.swap(false, Ordering::AcqRel);
                    let force_hist = force_history_rescan.swap(false, Ordering::AcqRel);
                    match wallet_query {
                        Some((w_path, addrs, pending_spent, frozen_outpoints)) => {
                            let mut sorted_addrs = addrs.clone();
                            sorted_addrs.sort_unstable();
                            sorted_addrs.dedup();
                            let addrs_changed = history_state.addrs_key != sorted_addrs
                                || history_state.wallet_path.as_ref() != Some(&w_path);
                            let path_changed = last_wallet_path.as_ref() != Some(&w_path);
                            let tip_changed = last_wallet_tip != Some(tip);
                            let mempool_changed = last_wallet_mempool_key != Some(mempool_key);

                            let mut history_updated = false;
                            if addrs_changed || force_hist {
                                history_state.wallet_path = Some(w_path.clone());
                                history_state.addrs_key = sorted_addrs;
                                history_state.reset_chain_scan();
                                history_state.last_mempool_key = None;
                                history_updated = true;
                            }

                            let mempool_needs_refresh = dirty
                                || force_hist
                                || addrs_changed
                                || history_state.last_mempool_key != Some(mempool_key);
                            if mempool_needs_refresh {
                                let owned_set: HashSet<Hash32> =
                                    history_state.addrs_key.iter().copied().collect();
                                let mp = summarize_mempool_for_wallet(
                                    &entries,
                                    height,
                                    &owned_set,
                                    chain_network,
                                );
                                history_state.mempool_rows = mp.rows;
                                history_state.unconfirmed_in_grains = mp.unconfirmed_in_grains;
                                history_state.unconfirmed_change_grains =
                                    mp.unconfirmed_change_grains;
                                history_state.unconfirmed_received_grains =
                                    mp.unconfirmed_received_grains;
                                history_state.mempool_spent_outpoints = mp.mempool_spent_outpoints;
                                history_state.last_mempool_key = Some(mempool_key);
                                history_updated = true;
                            }

                            if dirty
                                || force_hist
                                || addrs_changed
                                || tip_changed
                                || path_changed
                                || mempool_changed
                            {
                                let owned = if addrs.is_empty() {
                                    Vec::new()
                                } else {
                                    c.utxos_for_addresses(&addrs)
                                };
                                let next_h = height.saturating_add(1);
                                let maturity = c.params.coinbase_maturity;
                                let mut bal = WalletBalance::default();
                                let mut frozen_bal = 0u64;
                                let mut frozen_cnt = 0usize;
                                let mut live_outpoints = HashSet::with_capacity(owned.len());
                                let mut spendable_utxos = Vec::with_capacity(owned.len());
                                let mut mature_utxos = Vec::new();

                                for (op, u) in &owned {
                                    live_outpoints.insert(*op);
                                    let is_mature = !u.is_coinbase
                                        || next_h >= op.height.saturating_add(maturity);
                                    spendable_utxos.push(SpendableUtxo {
                                        outpoint: *op,
                                        utxo: u.clone(),
                                        mature: is_mature,
                                    });
                                    bal.utxo_count += 1;
                                    let is_pending = pending_spent.contains(op)
                                        || history_state.mempool_spent_outpoints.contains(op);
                                    let is_frozen = frozen_outpoints.contains(op);
                                    if is_frozen {
                                        frozen_cnt += 1;
                                        if is_mature && !is_pending {
                                            frozen_bal = frozen_bal.saturating_add(u.output.amount);
                                        }
                                    }
                                    if is_pending {
                                        bal.pending_outgoing =
                                            bal.pending_outgoing.saturating_add(u.output.amount);
                                    } else if is_mature {
                                        if !is_frozen {
                                            bal.spendable =
                                                bal.spendable.saturating_add(u.output.amount);
                                            mature_utxos.push((*op, u.clone()));
                                        }
                                    } else {
                                        bal.immature = bal.immature.saturating_add(u.output.amount);
                                    }
                                }
                                next_snap.wallet_path = Some(w_path.clone());
                                next_snap.wallet_balance = Some(bal);
                                next_snap.unconfirmed_in_grains =
                                    history_state.unconfirmed_in_grains;
                                next_snap.unconfirmed_change_grains =
                                    history_state.unconfirmed_change_grains;
                                next_snap.unconfirmed_received_grains =
                                    history_state.unconfirmed_received_grains;
                                next_snap.frozen_balance = frozen_bal;
                                next_snap.frozen_count = frozen_cnt;
                                next_snap.owned_outpoints = Some((height, live_outpoints));
                                next_snap.utxos = spendable_utxos;
                                next_snap.mature_utxos = mature_utxos;
                                last_wallet_tip = Some(tip);
                                last_wallet_mempool_key = Some(mempool_key);
                                last_wallet_path = Some(w_path);
                            }

                            // Incremental batched chain-synced transaction history.
                            let scan_incomplete = history_state.scanned_height != Some(height)
                                || history_state.last_tip_applied != Some(tip);

                            if dirty || tip_changed || scan_incomplete || mempool_needs_refresh {
                                let owned_set: HashSet<Hash32> =
                                    history_state.addrs_key.iter().copied().collect();

                                if owned_set.is_empty() || height == 0 {
                                    if !history_state.confirmed_rows.is_empty() {
                                        history_state.confirmed_rows.clear();
                                        history_state.used_in_history.clear();
                                        history_updated = true;
                                    }
                                    history_state.scanned_height = Some(height);
                                    history_state.scanned_hash = Some(tip);
                                    history_state.last_tip_applied = Some(tip);
                                } else {
                                    if let Some(prev_h) = history_state.scanned_height {
                                        if prev_h > height
                                            || c.hash_at_height(prev_h)
                                                != history_state.scanned_hash
                                        {
                                            history_state.reset_chain_scan();
                                            history_updated = true;
                                        }
                                    }

                                    let start_h = match history_state.scanned_height {
                                        Some(prev_h) => prev_h.saturating_add(1),
                                        None => c.pruned_below_height().max(1),
                                    };

                                    if start_h <= height {
                                        let end_h = start_h
                                            .saturating_add(HISTORY_SCAN_BATCH_BLOCKS - 1)
                                            .min(height);
                                        for h in start_h..=end_h {
                                            if let Some(block) = c.get_block_by_height(h) {
                                                let prevouts = if block.transactions.len() > 1 {
                                                    c.resolve_block_prevouts(&block)
                                                } else {
                                                    HashMap::new()
                                                };
                                                let found = scan_block_for_wallet(
                                                    &block,
                                                    h,
                                                    height,
                                                    &prevouts,
                                                    &owned_set,
                                                    chain_network,
                                                );
                                                for row in found {
                                                    history_state.record_used_from_row(&row);
                                                    history_state.confirmed_rows.push(row);
                                                }
                                            }
                                        }
                                        if history_state.confirmed_rows.len() > MAX_UI_HISTORY_ROWS
                                        {
                                            let excess = history_state.confirmed_rows.len()
                                                - MAX_UI_HISTORY_ROWS;
                                            history_state.confirmed_rows.drain(0..excess);
                                        }
                                        history_state.scanned_height = Some(end_h);
                                        history_state.scanned_hash = c.hash_at_height(end_h);
                                        history_updated = true;
                                        if end_h < height {
                                            history_more_batches = true;
                                        } else {
                                            history_state.last_tip_applied = Some(tip);
                                        }
                                    } else {
                                        history_state.last_tip_applied = Some(tip);
                                    }

                                    if tip_changed || history_updated {
                                        for row in &mut history_state.confirmed_rows {
                                            if let Some(h) = row.height {
                                                row.confirmations =
                                                    height.saturating_sub(h).saturating_add(1);
                                            }
                                        }
                                        history_updated = true;
                                    }
                                }

                                if history_updated {
                                    next_snap.chain_history = history_state.combined_snapshot();
                                }
                            }

                            // Combine all observed used address hashes (UTXOs + persistent ever-seen
                            // on-chain/mempool index + scanned chain history + mempool).
                            let mut used = history_state.used_in_history.clone();
                            for h in c.seen_addresses(&addrs) {
                                used.insert(h);
                            }
                            for u in &next_snap.utxos {
                                used.insert(u.utxo.output.addr_hash);
                            }
                            for row in &history_state.mempool_rows {
                                for o in &row.wallet_outputs {
                                    if let Ok(raw) = hex::decode(&o.addr_hash) {
                                        if let Ok(h) = raw.try_into() {
                                            used.insert(h);
                                        }
                                    }
                                }
                            }
                            next_snap.used_addr_hashes = used;
                            next_snap.history_scanning = history_more_batches;
                        }
                        None => {
                            next_snap.wallet_path = None;
                            next_snap.wallet_balance = None;
                            next_snap.unconfirmed_in_grains = 0;
                            next_snap.unconfirmed_change_grains = 0;
                            next_snap.unconfirmed_received_grains = 0;
                            next_snap.frozen_balance = 0;
                            next_snap.frozen_count = 0;
                            next_snap.owned_outpoints = None;
                            next_snap.utxos.clear();
                            next_snap.mature_utxos.clear();
                            next_snap.used_addr_hashes.clear();
                            next_snap.chain_history.clear();
                            next_snap.history_scanning = false;
                            last_wallet_tip = None;
                            last_wallet_mempool_key = None;
                            last_wallet_path = None;
                            history_state.clear();
                        }
                    }
                }
                Err(TryLockError::WouldBlock) => {
                    next_snap.chain_busy = true;
                }
                Err(TryLockError::Poisoned(p)) => {
                    drop(p);
                    next_snap.chain_busy = true;
                }
            }

            if let Some(tip) = tip_for_snapshot {
                next_snap.tip_hash = hex::encode(tip);
            }

            // Compute heavy serialization and ChainAnalytics strictly outside `ctx.chain` lock.
            let mut newest_60_bytes: Vec<usize> = Vec::new();
            if let Some(ref raw_recent) = fetched_blocks {
                let bytes_count = raw_recent
                    .len()
                    .min(if did_block_analytics { 60 } else { 30 });
                newest_60_bytes.reserve(bytes_count);
                for (idx, (h, b)) in raw_recent.iter().take(bytes_count).enumerate() {
                    let len = if !did_tip_change
                        && idx < 30
                        && next_snap.recent_blocks.get(idx).is_some_and(|r| r.0 == *h)
                    {
                        next_snap.recent_blocks[idx].3
                    } else {
                        b.to_bytes().len()
                    };
                    newest_60_bytes.push(len);
                }
                if did_tip_change {
                    next_snap.recent_blocks = raw_recent
                        .iter()
                        .zip(newest_60_bytes.iter())
                        .take(30)
                        .map(|((h, b), &len)| {
                            (
                                *h,
                                hex::encode(b.header.block_hash()),
                                b.transactions.len(),
                                len,
                                b.header.timestamp,
                            )
                        })
                        .collect();
                }
            }

            let utxo_vis_now = utxo_analytics_active.load(Ordering::Acquire);
            if updated_chain
                && (did_block_analytics
                    || fetched_utxos.is_some()
                    || (utxo_vis_now && next_snap.analytics.utxo_scan_deferred != in_ibd))
            {
                let mut analytics = (*next_snap.analytics).clone();
                if did_block_analytics {
                    if let Some(ref raw_recent) = fetched_blocks {
                        let summary = compute_block_analytics(
                            raw_recent,
                            &newest_60_bytes,
                            target_block_time_secs,
                            next_snap.target_bits,
                            chain_network,
                        );
                        analytics.block_series = summary.block_series;
                        analytics.recent_dominance = summary.recent_dominance;
                        analytics.dominance_window = summary.dominance_window;
                        analytics.unique_recent_miners = summary.unique_recent_miners;
                        analytics.avg_block_interval_secs = summary.avg_block_interval_secs;
                        analytics.current_implied_hashrate = summary.current_implied_hashrate;
                    }
                }
                if let Some(raw_utxos) = fetched_utxos {
                    let summary = compute_utxo_analytics(raw_utxos.into_values(), chain_network);
                    analytics.total_supply_grains = summary.total_supply_grains;
                    analytics.unique_funded_addresses = summary.unique_funded_addresses;
                    analytics.single_coin_addresses = summary.single_coin_addresses;
                    analytics.non_top5_solo_addresses = summary.non_top5_solo_addresses;
                    analytics.non_top5_solo_grains = summary.non_top5_solo_grains;
                    analytics.rich_list = summary.rich_list;
                }
                analytics.utxo_scan_deferred = in_ibd;
                if !did_block_analytics && target_block_time_secs > 0 {
                    analytics.current_implied_hashrate =
                        target_expected_hashes(next_snap.target_bits)
                            / (target_block_time_secs.max(1) as f64);
                }
                next_snap.analytics = Arc::new(analytics);
            }

            if !updated_chain && !has_wallet {
                next_snap.wallet_path = None;
                next_snap.wallet_balance = None;
                next_snap.unconfirmed_in_grains = 0;
                next_snap.unconfirmed_change_grains = 0;
                next_snap.unconfirmed_received_grains = 0;
                next_snap.frozen_balance = 0;
                next_snap.frozen_count = 0;
                next_snap.owned_outpoints = None;
                next_snap.utxos.clear();
                next_snap.mature_utxos.clear();
                next_snap.used_addr_hashes.clear();
                next_snap.chain_history.clear();
                next_snap.history_scanning = false;
                history_state.clear();
            }

            *snapshot.lock().unwrap() = next_snap;

            if history_more_batches {
                thread::sleep(Duration::from_millis(5));
            } else {
                for _ in 0..5 {
                    if stop.load(Ordering::Relaxed)
                        || wallet_dirty.load(Ordering::Acquire)
                        || force_history_rescan.load(Ordering::Acquire)
                        || (!block_vis_open_start && block_analytics_active.load(Ordering::Acquire))
                        || (!utxo_vis_open_start && utxo_analytics_active.load(Ordering::Acquire))
                    {
                        break;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple::chain::ChainState;
    use scruple::params::{Network, NetworkParams, BLOCK_REWARD};
    use scruple::pow::RandomXEngine;
    use scruple::wallet::Wallet;

    #[test]
    fn gui_chain_history_classifies_mined_received_sent_self_and_merges_pending() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let (mut alice, phrase) = Wallet::create_new();
        let (bob, _) = Wallet::create_new();
        let alice_0 = alice.keys[0].addr_hash().unwrap();
        let alice_2 = alice
            .try_next_receive_address()
            .unwrap()
            .addr_hash()
            .unwrap();
        let bob_0 = bob.keys[0].addr_hash().unwrap();

        let (b1, h1, _) = chain.mine_one_block(alice_0, &mut pow).unwrap();
        let (b2, h2, _) = chain.mine_one_block(alice_0, &mut pow).unwrap();
        let (_b3, _h3, _) = chain.mine_one_block(bob_0, &mut pow).unwrap();

        let alice_utxos_1 = chain.utxos_for_addresses(&[alice_0]);
        let mature_1: Vec<_> = alice_utxos_1
            .into_iter()
            .filter(|(op, _)| op.height == 1)
            .collect();
        let tx_send = alice
            .build_and_sign_tx(&mature_1, bob_0, 40_000_000, 100_000)
            .unwrap();
        chain.add_to_mempool(tx_send.clone()).unwrap();
        let (b4, h4, _) = chain.mine_one_block(bob_0, &mut pow).unwrap();

        let mature_2: Vec<_> = chain
            .utxos_for_addresses(&[alice_0])
            .into_iter()
            .filter(|(op, _)| op.height == 2)
            .collect();
        let tx_self = alice
            .build_and_sign_tx(&mature_2, alice_2, 30_000_000, 100_000)
            .unwrap();
        chain.add_to_mempool(tx_self.clone()).unwrap();
        let (b5, h5, _) = chain.mine_one_block(bob_0, &mut pow).unwrap();

        let mut device2 = Wallet::from_mnemonic(&phrase, 2).unwrap();
        device2.rescan_utxos(&chain.utxos(), 2).unwrap();
        let alice_owned: HashSet<Hash32> = device2.address_hashes().unwrap().into_iter().collect();
        let bob_owned: HashSet<Hash32> = bob.address_hashes().unwrap().into_iter().collect();
        let tip_h = chain.height();

        let r1 = scan_block_for_wallet(
            &b1,
            h1,
            tip_h,
            &chain.resolve_block_prevouts(&b1),
            &alice_owned,
            Network::Devnet,
        );
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].kind, HistoryKind::Mined);
        assert_eq!(r1[0].amount, BLOCK_REWARD);
        assert_eq!(r1[0].confirmations, tip_h - h1 + 1);
        assert!(!r1[0].wtxid_hex.is_empty());
        assert!(!r1[0].raw_hex.is_empty());
        assert!(r1[0].counterparty.starts_with("dxsl1p"));

        let r2 = scan_block_for_wallet(
            &b2,
            h2,
            tip_h,
            &chain.resolve_block_prevouts(&b2),
            &alice_owned,
            Network::Devnet,
        );
        assert_eq!(r2.len(), 1);
        assert_eq!(r2[0].kind, HistoryKind::Mined);

        let r4_alice = scan_block_for_wallet(
            &b4,
            h4,
            tip_h,
            &chain.resolve_block_prevouts(&b4),
            &alice_owned,
            Network::Devnet,
        );
        assert_eq!(r4_alice.len(), 1);
        assert_eq!(r4_alice[0].kind, HistoryKind::Sent);
        assert_eq!(r4_alice[0].amount, 40_000_000);
        assert_eq!(r4_alice[0].fee, 100_000);
        assert_eq!(r4_alice[0].txid_hex, hex::encode(tx_send.txid()));
        assert_eq!(r4_alice[0].wallet_inputs.len(), 1);
        assert_eq!(r4_alice[0].external_outputs.len(), 1);
        assert!(r4_alice[0].counterparty.starts_with("dxsl1p"));

        let r4_bob = scan_block_for_wallet(
            &b4,
            h4,
            tip_h,
            &chain.resolve_block_prevouts(&b4),
            &bob_owned,
            Network::Devnet,
        );
        assert_eq!(r4_bob.len(), 2);
        assert_eq!(r4_bob[0].kind, HistoryKind::Mined);
        assert_eq!(r4_bob[1].kind, HistoryKind::Received);
        assert_eq!(r4_bob[1].amount, 40_000_000);

        let r5_alice = scan_block_for_wallet(
            &b5,
            h5,
            tip_h,
            &chain.resolve_block_prevouts(&b5),
            &alice_owned,
            Network::Devnet,
        );
        assert_eq!(r5_alice.len(), 1);
        assert_eq!(r5_alice[0].kind, HistoryKind::SelfTransfer);
        assert_eq!(r5_alice[0].amount, BLOCK_REWARD - 100_000);
        assert_eq!(r5_alice[0].fee, 100_000);
        assert_eq!(r5_alice[0].net_amount, -100_000);

        let local = vec![
            TxHistoryEntry {
                txid_hex: hex::encode(tx_send.txid()),
                direction: TxDirection::Sent,
                recipient_address: bob.keys[0].address.clone(),
                amount: 40_000_000,
                fee: 100_000,
                timestamp: 100,
                confirmed: true,
                spent_outpoints: Vec::new(),
            },
            TxHistoryEntry {
                txid_hex: "ff".repeat(32),
                direction: TxDirection::Sent,
                recipient_address: bob.keys[0].address.clone(),
                amount: 10_000_000,
                fee: 100_000,
                timestamp: 200,
                confirmed: false,
                spent_outpoints: Vec::new(),
            },
        ];
        let merged = merge_history_rows(&r4_alice, &local, Network::Devnet);
        assert_eq!(merged.len(), 2);
        assert!(!merged[0].confirmed, "pending tx must appear first");
        assert_eq!(merged[0].txid_hex, "ff".repeat(32));
        assert_eq!(
            merged[0].counterparty,
            format_address_bech32m(Network::Devnet, 1, &bob_0)
        );
        assert!(merged[1].confirmed);
        assert_eq!(merged[1].txid_hex, hex::encode(tx_send.txid()));
    }

    #[test]
    fn mempool_summary_tracks_returning_change_incoming_and_exact_net_delta() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let (mut alice, _) = Wallet::create_new();
        let (mut bob, _) = Wallet::create_new();
        let alice_0 = alice.keys[0].addr_hash().unwrap();
        let bob_0 = bob.keys[0].addr_hash().unwrap();

        // Mine 2 blocks to Alice (2 XSL) and 3 blocks to Bob (so Alice's 2 coins & Bob's first coin
        // are mature on devnet where maturity = 2).
        chain.mine_one_block(alice_0, &mut pow).unwrap();
        chain.mine_one_block(alice_0, &mut pow).unwrap();
        chain.mine_one_block(bob_0, &mut pow).unwrap();
        chain.mine_one_block(bob_0, &mut pow).unwrap();
        chain.mine_one_block(bob_0, &mut pow).unwrap();

        // Alice spends BOTH 1 XSL coins (2.0 XSL total) to send 1.0 XSL to Bob + 0.9999 XSL change back.
        let alice_mature = chain.utxos_for_addresses(&[alice_0]);
        assert_eq!(alice_mature.len(), 2);
        let send_amount = 100_000_000u64; // 1.0 XSL
        let fee = 10_000u64; // 0.0001 XSL
        let expected_change = 2 * BLOCK_REWARD - send_amount - fee; // 0.9999 XSL

        // Build & sign outgoing tx from Alice (derives odd change key inside `alice`) and add to mempool.
        let tx_alice_send = alice
            .build_and_sign_tx(&alice_mature, bob_0, send_amount, fee)
            .unwrap();
        let alice_txid_hex = hex::encode(tx_alice_send.txid());
        chain.add_to_mempool(tx_alice_send.clone()).unwrap();

        // Bob sends Alice an incoming 0.5 XSL unconfirmed payment in the same mempool.
        let bob_mature: Vec<_> = chain
            .utxos_for_addresses(&[bob_0])
            .into_iter()
            .filter(|(op, _)| op.height == 3)
            .collect();
        assert_eq!(bob_mature.len(), 1);
        let incoming_amount = 50_000_000u64; // 0.5 XSL
        let bob_fee = 5_000u64;
        let tx_bob_to_alice = bob
            .build_and_sign_tx(&bob_mature, alice_0, incoming_amount, bob_fee)
            .unwrap();
        let bob_txid_hex = hex::encode(tx_bob_to_alice.txid());
        chain.add_to_mempool(tx_bob_to_alice.clone()).unwrap();

        let alice_owned: HashSet<Hash32> = alice.address_hashes().unwrap().into_iter().collect();
        let mp_entries = chain.mempool_entries();
        let summary = summarize_mempool_for_wallet(
            &mp_entries,
            chain.height(),
            &alice_owned,
            Network::Devnet,
        );

        // Returning change (0.9999 XSL) + external incoming (0.5 XSL) must both be tracked!
        assert_eq!(summary.unconfirmed_change_grains, expected_change);
        assert_eq!(summary.unconfirmed_received_grains, incoming_amount);
        assert_eq!(
            summary.unconfirmed_in_grains,
            expected_change + incoming_amount
        );
        assert_eq!(summary.mempool_spent_outpoints.len(), 2);
        assert_eq!(summary.rows.len(), 2);

        // Outgoing tx row: Sent, 0 conf, in_mempool=true, can_bump_fee=true, exact net -1.0001 XSL (NOT -2 XSL!).
        let sent_row = summary
            .rows
            .iter()
            .find(|r| r.txid_hex == alice_txid_hex)
            .expect("missing unconfirmed outgoing tx row");
        assert_eq!(sent_row.kind, HistoryKind::Sent);
        assert!(!sent_row.confirmed);
        assert!(sent_row.in_mempool);
        assert!(sent_row.can_bump_fee);
        assert_eq!(sent_row.confirmations, 0);
        assert_eq!(sent_row.height, None);
        assert_eq!(sent_row.net_amount, -((send_amount + fee) as i64));
        assert_eq!(sent_row.wallet_outputs.len(), 1);
        assert_eq!(sent_row.wallet_outputs[0].amount, expected_change);

        // Incoming tx row: Received, 0 conf, in_mempool=true, can_bump_fee=false, net +0.5 XSL.
        let recv_row = summary
            .rows
            .iter()
            .find(|r| r.txid_hex == bob_txid_hex)
            .expect("missing unconfirmed incoming tx row");
        assert_eq!(recv_row.kind, HistoryKind::Received);
        assert!(!recv_row.confirmed);
        assert!(recv_row.in_mempool);
        assert!(!recv_row.can_bump_fee);
        assert_eq!(recv_row.confirmations, 0);
        assert_eq!(recv_row.height, None);
        assert_eq!(recv_row.net_amount, incoming_amount as i64);

        // Merging with local history deduplicates by txid, preserves mempool details, and inherits local timestamp.
        let local = vec![TxHistoryEntry {
            txid_hex: alice_txid_hex.clone(),
            direction: TxDirection::Sent,
            recipient_address: bob.keys[0].address.clone(),
            amount: send_amount,
            fee,
            timestamp: 1_796_257_000,
            confirmed: false,
            spent_outpoints: tx_alice_send.inputs.clone(),
        }];
        let merged = merge_history_rows(&summary.rows, &local, Network::Devnet);
        assert_eq!(merged.len(), 2);
        let merged_sent = merged
            .iter()
            .find(|r| r.txid_hex == alice_txid_hex)
            .unwrap();
        assert_eq!(merged_sent.timestamp, 1_796_257_000);
        assert!(merged_sent.in_mempool);
        assert_eq!(merged_sent.net_amount, -((send_amount + fee) as i64));
    }

    #[test]
    fn target_expected_hashes_matches_work_from_bits_and_rejects_invalid() {
        for net in [Network::Mainnet, Network::Testnet, Network::Devnet] {
            let params = NetworkParams::for_network(net);
            for bits in [
                params.initial_target_bits,
                params.max_target_bits,
                0x0101_0000,
            ] {
                let got = target_expected_hashes(bits);
                let work = scruple::pow::work_from_bits(bits).unwrap();
                let two64 = 2.0_f64.powi(64);
                let expected = work
                    .0
                    .iter()
                    .rev()
                    .fold(0.0_f64, |acc, &limb| acc * two64 + (limb as f64));
                assert_eq!(got, expected, "mismatch for bits 0x{bits:08x}");
            }
        }
        assert_eq!(target_expected_hashes(0x1d80_ffff), 0.0);
        assert_eq!(target_expected_hashes(0x1d00_0000), 0.0);
        assert_eq!(target_expected_hashes(0x0001_0000), 0.0);
        assert_eq!(target_expected_hashes(0x2101_0000), 0.0);
    }

    #[test]
    fn utxo_analytics_top20_tie_breaking_and_coinbase_solo_bucket_are_exact() {
        let mut forward = Vec::new();
        // 5 equal-balance 1-XSL + fees coinbase solo miners (Top 5!)
        for id in 1u8..=5 {
            forward.push(Utxo {
                txid: [id; 32],
                output: Output::new_v1([id; 32], BLOCK_REWARD + 5_000),
                is_coinbase: true,
            });
        }
        // Address 0x10: non-coinbase 2-UTXO wallet summing to 1.0 XSL (not a solo miner)
        forward.push(Utxo {
            txid: [0x10; 32],
            output: Output::new_v1([0x10; 32], BLOCK_REWARD / 2),
            is_coinbase: false,
        });
        forward.push(Utxo {
            txid: [0x11; 32],
            output: Output::new_v1([0x10; 32], BLOCK_REWARD / 2),
            is_coinbase: false,
        });
        // 25 more non-top5 solo coinbase miners at exact 1.0 XSL + 1_000 grains (total 31 addrs > 20)
        for id in 0x20u8..0x39 {
            forward.push(Utxo {
                txid: [id; 32],
                output: Output::new_v1([id; 32], BLOCK_REWARD + 1_000),
                is_coinbase: true,
            });
        }

        let summary_fwd = compute_utxo_analytics(forward.clone(), Network::Devnet);
        let mut reversed = forward;
        reversed.reverse();
        let summary_rev = compute_utxo_analytics(reversed, Network::Devnet);

        assert_eq!(summary_fwd.rich_list.len(), RICH_LIST_LIMIT);
        assert_eq!(summary_fwd.rich_list, summary_rev.rich_list);
        assert_eq!(summary_fwd.unique_funded_addresses, 31);
        assert_eq!(summary_fwd.single_coin_addresses, 30);
        // Only the 25 non-top5 solo coinbase miners appear in non_top5_solo_*
        assert_eq!(summary_fwd.non_top5_solo_addresses, 25);
        assert_eq!(
            summary_fwd.non_top5_solo_grains,
            25 * (BLOCK_REWARD + 1_000)
        );
        // Deterministic address order on tied Top-5 balances: [1;32]..[5;32]
        assert_eq!(
            summary_fwd.rich_list[0].address,
            format_address_bech32m(Network::Devnet, 1, &[1; 32])
        );
        assert_eq!(
            summary_fwd.rich_list[4].address,
            format_address_bech32m(Network::Devnet, 1, &[5; 32])
        );
        assert_eq!(summary_fwd.rich_list[0].coinbase_utxo_count, 1);
    }

    #[test]
    fn block_analytics_preserves_all_60_intervals_when_61plus_blocks_available() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mk_blocks = |count: u64| -> Vec<(u64, Block)> {
            // newest -> oldest
            (1..=count)
                .rev()
                .map(|h| {
                    let cb = Transaction {
                        coinbase_height: Some(h),
                        inputs: Vec::new(),
                        outputs: vec![Output::new_v1([h as u8; 32], BLOCK_REWARD)],
                        auth: Vec::new(),
                    };
                    let b = Block {
                        header: scruple::types::BlockHeader {
                            version: 1,
                            prev_hash: [0u8; 32],
                            merkle_root: [0u8; 32],
                            timestamp: 1_700_000_000 + h * 120,
                            target_bits: params.initial_target_bits,
                            nonce: h,
                        },
                        transactions: vec![cb],
                    };
                    (h, b)
                })
                .collect()
        };

        let raw_65 = mk_blocks(65);
        let bytes_60: Vec<usize> = vec![200; 60];
        let full = compute_block_analytics(
            &raw_65,
            &bytes_60,
            params.target_block_time_secs,
            params.initial_target_bits,
            Network::Devnet,
        );
        assert_eq!(full.block_series.len(), 60);
        assert!(full
            .block_series
            .iter()
            .all(|p| p.interval_secs == Some(120)));
        assert!(full
            .block_series
            .iter()
            .all(|p| p.miner_address.starts_with("dxsl1p")));
        assert_eq!(full.avg_block_interval_secs, 120.0);

        let raw_10 = mk_blocks(10);
        let short = compute_block_analytics(
            &raw_10,
            &bytes_60[..10],
            params.target_block_time_secs,
            params.initial_target_bits,
            Network::Devnet,
        );
        assert_eq!(short.block_series.len(), 10);
        assert_eq!(short.block_series[0].interval_secs, None);
        assert!(short.block_series[1..]
            .iter()
            .all(|p| p.interval_secs == Some(120)));
    }
}

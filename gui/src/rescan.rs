//! Non-blocking, parallel background HD wallet rescan worker for `scruple-gui`.
//!
//! Keeps multi-device wallets sharing the same 24-word seed (or SIP-0003 sub-seed) in sync
//! automatically across restarts, Initial Block Download (IBD) catch-up, new blocks, reorgs,
//! and mempool updates — without ever blocking the egui UI thread or holding `ctx.chain` while
//! running SQIsign key derivation.
//!
//! Lock discipline:
//! - NEVER acquires `active_wallet` and `ctx.chain` at the same time (zero nested locks).
//! - Holds `active_wallet` only briefly to snapshot `(path, HdRescanSeed, existing_indices)` and
//!   again to merge newly discovered keys and persist once at the end of a pass.
//! - Holds `ctx.chain` only briefly per batch for fast `redb` UTXO / `SEEN_ADDRS_TABLE` lookups.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use eframe::egui;

use scruple::chain::ChainState;
use scruple::crypto::Hash32;
use scruple::p2p::NodeContext;
use scruple::types::{OutPoint, Utxo};
use scruple::wallet::{HdGapScanner, HdRescanSeed, KeyRecord, Wallet, MAX_WALLET_KEYS};

use crate::wallet_store::{has_any_address_label, ActiveWallet};

/// Minimum new blocks during IBD / catch-up sync before running an incremental background HD rescan.
pub const IBD_RESCAN_BLOCK_STRIDE: u64 = 64;
/// Maximum interval between incremental background HD rescans while catching up during IBD.
pub const IBD_RESCAN_INTERVAL: Duration = Duration::from_secs(5);
/// Minimum interval between mempool-triggered background HD checks when synced.
pub const MEMPOOL_RESCAN_MIN_INTERVAL: Duration = Duration::from_secs(2);
/// Retry backoff after a transient error during an automatic background rescan.
pub const AUTO_RESCAN_ERROR_BACKOFF: Duration = Duration::from_secs(5);
/// Idle poll cadence when no wake event is signaled.
const WORKER_POLL_INTERVAL: Duration = Duration::from_millis(250);
/// Maximum concurrent worker threads used to derive a batch of SQIsign HD keys.
const MAX_DERIVE_THREADS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RescanTrigger {
    Auto,
    Manual,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RescanStatus {
    /// True while a background HD discovery pass is actively running.
    pub in_progress: bool,
    /// Trigger of the currently active pass (when `in_progress == true`).
    pub active_trigger: Option<RescanTrigger>,
    /// Number of new HD keys derived so far during the active pass.
    pub derived_so_far: usize,
    /// Chain height observed when the last rescan completed for the active wallet.
    pub last_completed_height: Option<u64>,
    /// Header height observed when the last rescan completed for the active wallet.
    pub last_completed_header_height: Option<u64>,
    /// Number of newly discovered keys from the last completed pass.
    pub last_derived_keys: usize,
    /// True when the node is still syncing blocks or ahead of the last rescanned tip.
    pub waiting_for_sync: bool,
}

#[derive(Debug, Clone)]
pub struct RescanCompletion {
    pub trigger: RescanTrigger,
    pub wallet_gen: u64,
    pub derived_keys: usize,
    pub matched_utxos: usize,
    pub total_balance: u64,
    pub synced_height: u64,
    pub header_height: u64,
    pub error: Option<String>,
}

impl RescanCompletion {
    pub fn is_syncing(&self) -> bool {
        self.synced_height < self.header_height
    }

    pub fn sync_suffix(&self) -> String {
        if self.is_syncing() {
            format!(
                " (node syncing {}/{} — will auto-rescan again when synced)",
                self.synced_height, self.header_height
            )
        } else if self.synced_height == 0 {
            " (node at height #0 — will auto-rescan automatically as peers sync)".into()
        } else {
            String::new()
        }
    }
}

/// Handle to the dedicated background HD wallet rescan worker thread.
pub struct RescanWorker {
    stop: Arc<AtomicBool>,
    wallet_gen: Arc<AtomicU64>,
    manual_requested: Arc<AtomicBool>,
    wake: Arc<(Mutex<bool>, Condvar)>,
    status: Arc<Mutex<RescanStatus>>,
    completions: Arc<Mutex<VecDeque<RescanCompletion>>>,
    repaint_ctx: Arc<Mutex<Option<egui::Context>>>,
    #[cfg(test)]
    pass_attempts: Arc<AtomicUsize>,
    #[cfg(test)]
    cached_lookahead_indices: Arc<Mutex<HashSet<u32>>>,
    handle: Option<JoinHandle<()>>,
}

impl RescanWorker {
    pub fn spawn(
        ctx: Arc<NodeContext>,
        active_wallet: Arc<Mutex<Option<ActiveWallet>>>,
        wallet_dirty: Arc<AtomicBool>,
        force_history_rescan: Arc<AtomicBool>,
        shared_stop: Arc<AtomicBool>,
        gap_limit: u32,
        initial_wallet_gen: u64,
    ) -> Self {
        Self::spawn_inner(
            ctx,
            active_wallet,
            wallet_dirty,
            force_history_rescan,
            shared_stop,
            gap_limit,
            initial_wallet_gen,
            AUTO_RESCAN_ERROR_BACKOFF,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn spawn_with_backoff(
        ctx: Arc<NodeContext>,
        active_wallet: Arc<Mutex<Option<ActiveWallet>>>,
        wallet_dirty: Arc<AtomicBool>,
        force_history_rescan: Arc<AtomicBool>,
        shared_stop: Arc<AtomicBool>,
        gap_limit: u32,
        initial_wallet_gen: u64,
        error_backoff: Duration,
    ) -> Self {
        Self::spawn_inner(
            ctx,
            active_wallet,
            wallet_dirty,
            force_history_rescan,
            shared_stop,
            gap_limit,
            initial_wallet_gen,
            error_backoff,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_inner(
        ctx: Arc<NodeContext>,
        active_wallet: Arc<Mutex<Option<ActiveWallet>>>,
        wallet_dirty: Arc<AtomicBool>,
        force_history_rescan: Arc<AtomicBool>,
        shared_stop: Arc<AtomicBool>,
        gap_limit: u32,
        initial_wallet_gen: u64,
        error_backoff: Duration,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let wallet_gen = Arc::new(AtomicU64::new(initial_wallet_gen));
        let manual_requested = Arc::new(AtomicBool::new(false));
        let wake = Arc::new((Mutex::new(true), Condvar::new()));
        let status = Arc::new(Mutex::new(RescanStatus::default()));
        let completions = Arc::new(Mutex::new(VecDeque::new()));
        let repaint_ctx = Arc::new(Mutex::new(None));
        let pass_attempts = Arc::new(AtomicUsize::new(0));
        #[cfg(test)]
        let cached_lookahead_indices = Arc::new(Mutex::new(HashSet::new()));

        let worker_stop = Arc::clone(&stop);
        let worker_shared_stop = Arc::clone(&shared_stop);
        let worker_gen = Arc::clone(&wallet_gen);
        let worker_manual = Arc::clone(&manual_requested);
        let worker_wake = Arc::clone(&wake);
        let worker_status = Arc::clone(&status);
        let worker_completions = Arc::clone(&completions);
        let worker_repaint = Arc::clone(&repaint_ctx);
        let worker_attempts = Arc::clone(&pass_attempts);
        #[cfg(test)]
        let worker_cached_indices = Arc::clone(&cached_lookahead_indices);

        let handle = thread::spawn(move || {
            worker_loop(
                ctx,
                active_wallet,
                wallet_dirty,
                force_history_rescan,
                worker_stop,
                worker_shared_stop,
                worker_gen,
                worker_manual,
                worker_wake,
                worker_status,
                worker_completions,
                worker_repaint,
                worker_attempts,
                #[cfg(test)]
                worker_cached_indices,
                gap_limit.max(1),
                error_backoff,
            );
        });

        Self {
            stop,
            wallet_gen,
            manual_requested,
            wake,
            status,
            completions,
            repaint_ctx,
            #[cfg(test)]
            pass_attempts,
            #[cfg(test)]
            cached_lookahead_indices,
            handle: Some(handle),
        }
    }

    #[cfg(test)]
    fn pass_attempts(&self) -> usize {
        self.pass_attempts.load(Ordering::Acquire)
    }

    #[cfg(test)]
    fn cached_lookahead_indices(&self) -> HashSet<u32> {
        self.cached_lookahead_indices.lock().unwrap().clone()
    }

    pub fn set_repaint_ctx(&self, ctx: egui::Context) {
        *self.repaint_ctx.lock().unwrap() = Some(ctx);
    }

    pub fn current_wallet_gen(&self) -> u64 {
        self.wallet_gen.load(Ordering::Acquire)
    }

    /// Increment wallet generation (cancelling any in-flight rescan for the previous wallet
    /// instance or pre-rekey state), clear stale status/manual requests, and wake the worker.
    pub fn notify_wallet_changed(&self) -> u64 {
        let next = self
            .wallet_gen
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        self.manual_requested.store(false, Ordering::Release);
        {
            let mut st = self.status.lock().unwrap();
            *st = RescanStatus::default();
        }
        self.signal_wake();
        next
    }

    /// Schedule a high-priority manual rescan on the background worker.
    pub fn request_manual(&self) {
        self.manual_requested.store(true, Ordering::Release);
        self.signal_wake();
    }

    pub fn status(&self) -> RescanStatus {
        self.status.lock().unwrap().clone()
    }

    pub fn is_in_progress(&self) -> bool {
        self.status.lock().unwrap().in_progress
    }

    pub fn drain_completions(&self) -> Vec<RescanCompletion> {
        let mut q = self.completions.lock().unwrap();
        q.drain(..).collect()
    }

    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.signal_wake();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }

    fn signal_wake(&self) {
        let (lock, cvar) = &*self.wake;
        if let Ok(mut pending) = lock.lock() {
            *pending = true;
            cvar.notify_one();
        }
    }
}

impl Drop for RescanWorker {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[derive(Clone, Copy)]
struct ChainProbe {
    height: u64,
    header_height: u64,
    tip: Hash32,
    mempool_len: usize,
    mempool_fp: u64,
}

struct ChainBatchResult {
    probe: ChainProbe,
    utxos: Vec<(OutPoint, Utxo)>,
    seen: HashSet<Hash32>,
}

struct WalletSnapshotInput {
    path: PathBuf,
    is_hd: bool,
    hd_seed: Option<HdRescanSeed>,
    existing_by_idx: HashMap<u32, Hash32>,
    existing_all_hashes: Vec<Hash32>,
    existing_keys_len: usize,
}

/// In-memory BIP-44 lookahead cache for the active HD wallet generation.
///
/// Holds SQIsign keypairs derived ahead of `wallet.keys` so subsequent block/mempool passes
/// query `ctx.chain` in O(1) without re-deriving keys OR persisting unused lookahead addresses
/// into `wallet.keys` on disk. Every `KeyRecord` implements `ZeroizeOnDrop`, and the cache is
/// cleared on wallet switch/close/rekey and dropped on worker shutdown.
#[derive(Default)]
struct LookaheadCache {
    keys: HashMap<u32, (Hash32, KeyRecord)>,
}

impl LookaheadCache {
    fn clear(&mut self) {
        self.keys.clear();
    }
}

/// Move unlabeled, never-used HD lookahead keys sitting strictly above the wallet's explicit
/// derivation cursors (`next_receive_index` / `next_change_index`) and above the single next
/// ready receive address out of `wallet.keys` and into `lookahead_cache`.
///
/// Only called once the node is fully synced at the exact tip queried by this pass, so keys used
/// in unsynced blocks are never moved prematurely. User-derived keys (`idx < next_*`), labeled
/// keys, used keys, legacy non-HD keys, and the single next unused receive address are always
/// preserved.
///
/// Note: Wallets previously created via legacy `from_mnemonic(_, 20)` already have
/// `next_receive_index >= 40`, which is indistinguishable on disk from explicit user derivation
/// of `#0..#38`; those keys are intentionally preserved on disk (never silently discarded), while
/// the Receive tab UI hides unrequested future unused keys and new GUI imports pre-derive only `#0`.
fn prune_legacy_lookahead_keys(
    wallet: &mut Wallet,
    used_hashes: &HashSet<Hash32>,
    next_ready_even: Option<u32>,
    lookahead_cache: &mut LookaheadCache,
) -> usize {
    if !wallet.is_hd() {
        return 0;
    }
    let next_recv = wallet.next_receive_index;
    let next_chg = wallet.next_change_index;
    let old_keys = std::mem::take(&mut wallet.keys);
    let mut kept = Vec::with_capacity(old_keys.len());
    let mut pruned_even: Vec<(u32, Hash32, KeyRecord)> = Vec::new();
    let mut pruned_count = 0usize;

    for k in old_keys {
        let Some(idx) = k.index else {
            kept.push(k);
            continue;
        };
        let Ok(hash) = k.addr_hash() else {
            kept.push(k);
            continue;
        };
        if used_hashes.contains(&hash) || has_any_address_label(&wallet.labels, &k.address) {
            kept.push(k);
            continue;
        }
        let is_unrequested_lookahead = if idx % 2 == 0 {
            idx >= next_recv && next_ready_even.is_some_and(|n| idx > n)
        } else {
            idx >= next_chg
        };
        if is_unrequested_lookahead {
            if idx % 2 == 0 {
                pruned_even.push((idx, hash, k));
            } else {
                lookahead_cache.keys.insert(idx, (hash, k));
            }
            pruned_count += 1;
        } else {
            kept.push(k);
        }
    }

    // Never leave an HD wallet with zero receive keys.
    if kept.iter().all(|k| k.is_change()) && !pruned_even.is_empty() {
        pruned_even.sort_by_key(|(idx, _, _)| *idx);
        let (_, _, first_even) = pruned_even.remove(0);
        kept.push(first_even);
        pruned_count = pruned_count.saturating_sub(1);
    }
    for (idx, hash, k) in pruned_even {
        lookahead_cache.keys.insert(idx, (hash, k));
    }

    if pruned_count > 0 {
        kept.sort_by_key(|k| (k.index.is_none(), k.index));
    }
    wallet.keys = kept;
    pruned_count
}

enum PassOutcome {
    Cancelled,
    Completed {
        pass_start: ChainProbe,
        latest: ChainProbe,
        derived_keys: usize,
        matched_utxos: usize,
        total_balance: u64,
    },
    Failed {
        latest: Option<ChainProbe>,
        error: String,
        pending_disk_save: bool,
    },
}

fn compute_mempool_fp(chain: &ChainState) -> (usize, u64) {
    let entries = chain.mempool_entries();
    let mut fp = (entries.len() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for e in &entries {
        let txid = e.tx.txid();
        let lo = u64::from_le_bytes(txid[0..8].try_into().unwrap_or([0u8; 8]));
        let hi = u64::from_le_bytes(txid[8..16].try_into().unwrap_or([0u8; 8]));
        fp ^= lo.rotate_left(7) ^ hi;
    }
    (entries.len(), fp)
}

fn read_chain_probe(chain: &ChainState) -> ChainProbe {
    let (mempool_len, mempool_fp) = compute_mempool_fp(chain);
    ChainProbe {
        height: chain.height(),
        header_height: chain.header_height(),
        tip: chain.tip_hash(),
        mempool_len,
        mempool_fp,
    }
}

fn query_chain_batch(ctx: &NodeContext, hashes: &[Hash32]) -> Result<ChainBatchResult, String> {
    let chain = ctx
        .chain
        .lock()
        .map_err(|_| "chain state lock poisoned".to_string())?;
    let probe = read_chain_probe(&chain);
    let utxos = if hashes.is_empty() {
        Vec::new()
    } else {
        chain
            .try_utxos_for_addresses(hashes)
            .map_err(|e| format!("rescan UTXO query failed: {e}"))?
    };
    let seen = if hashes.is_empty() {
        HashSet::new()
    } else {
        chain
            .try_seen_addresses(hashes)
            .map_err(|e| format!("rescan seen-address query failed: {e}"))?
            .into_iter()
            .collect()
    };
    Ok(ChainBatchResult { probe, utxos, seen })
}

fn request_repaint(repaint_ctx: &Mutex<Option<egui::Context>>) {
    if let Ok(guard) = repaint_ctx.lock() {
        if let Some(ctx) = guard.as_ref() {
            ctx.request_repaint();
        }
    }
}

/// Derive a batch of missing HD indices off-lock, parallelized across up to `MAX_DERIVE_THREADS`
/// CPU cores, checking `cancelled()` before every key derivation so exit/wallet switches cancel
/// promptly without waiting for the entire batch.
fn derive_indices_parallel<F>(
    seed: &HdRescanSeed,
    indices: &[u32],
    cancelled: &F,
    derived_counter: &AtomicUsize,
    status: &Mutex<RescanStatus>,
    repaint_ctx: &Mutex<Option<egui::Context>>,
) -> Option<Vec<KeyRecord>>
where
    F: Fn() -> bool + Sync,
{
    if indices.is_empty() {
        return Some(Vec::new());
    }
    if cancelled() {
        return None;
    }

    let threads = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(MAX_DERIVE_THREADS)
        .min(indices.len())
        .max(1);

    if threads == 1 || indices.len() < 4 {
        let mut out = Vec::with_capacity(indices.len());
        for &idx in indices {
            if cancelled() {
                return None;
            }
            out.push(seed.derive_key_at(idx));
            let count = derived_counter.fetch_add(1, Ordering::Relaxed) + 1;
            if let Ok(mut st) = status.lock() {
                st.derived_so_far = count;
            }
            request_repaint(repaint_ctx);
        }
        return Some(out);
    }

    let chunk_size = indices.len().div_ceil(threads);
    let results: Mutex<Vec<KeyRecord>> = Mutex::new(Vec::with_capacity(indices.len()));
    let aborted = AtomicBool::new(false);

    thread::scope(|scope| {
        for chunk in indices.chunks(chunk_size) {
            let results_ref = &results;
            let aborted_ref = &aborted;
            scope.spawn(move || {
                let mut local = Vec::with_capacity(chunk.len());
                for &idx in chunk {
                    if aborted_ref.load(Ordering::Acquire) || cancelled() {
                        aborted_ref.store(true, Ordering::Release);
                        return;
                    }
                    local.push(seed.derive_key_at(idx));
                    let count = derived_counter.fetch_add(1, Ordering::Relaxed) + 1;
                    if let Ok(mut st) = status.lock() {
                        st.derived_so_far = count;
                    }
                    request_repaint(repaint_ctx);
                }
                if aborted_ref.load(Ordering::Acquire) || cancelled() {
                    aborted_ref.store(true, Ordering::Release);
                    return;
                }
                if let Ok(mut guard) = results_ref.lock() {
                    guard.extend(local);
                }
            });
        }
    });

    if aborted.load(Ordering::Acquire) || cancelled() {
        return None;
    }
    Some(results.into_inner().unwrap_or_default())
}

#[allow(clippy::too_many_arguments)]
fn run_rescan_pass(
    ctx: &NodeContext,
    active_wallet: &Mutex<Option<ActiveWallet>>,
    wallet_dirty: &AtomicBool,
    force_history_rescan: &AtomicBool,
    wallet_gen: &AtomicU64,
    expected_gen: u64,
    trigger: RescanTrigger,
    gap_limit: u32,
    prior_unsaved: bool,
    stop: &AtomicBool,
    shared_stop: &AtomicBool,
    status: &Mutex<RescanStatus>,
    repaint_ctx: &Mutex<Option<egui::Context>>,
    lookahead_cache: &mut LookaheadCache,
) -> PassOutcome {
    let cancelled = || {
        stop.load(Ordering::Acquire)
            || shared_stop.load(Ordering::Acquire)
            || wallet_gen.load(Ordering::Acquire) != expected_gen
    };

    if cancelled() {
        return PassOutcome::Cancelled;
    }

    // Phase 1: Brief `active_wallet` lock to snapshot inputs without touching `ctx.chain`.
    let input = {
        let guard = match active_wallet.lock() {
            Ok(g) => g,
            Err(_) => {
                return PassOutcome::Failed {
                    latest: None,
                    error: "active wallet lock poisoned".into(),
                    pending_disk_save: prior_unsaved,
                }
            }
        };
        if wallet_gen.load(Ordering::Acquire) != expected_gen {
            return PassOutcome::Cancelled;
        }
        let Some(aw) = guard.as_ref() else {
            return PassOutcome::Cancelled;
        };
        let is_hd = aw.wallet.is_hd();
        let hd_seed = match aw.wallet.hd_rescan_seed() {
            Ok(s) => s,
            Err(e) => {
                return PassOutcome::Failed {
                    latest: None,
                    error: format!("failed to decode wallet HD seed: {e}"),
                    pending_disk_save: prior_unsaved,
                }
            }
        };
        let mut existing_by_idx: HashMap<u32, Hash32> = HashMap::new();
        let mut existing_all_hashes: Vec<Hash32> = Vec::with_capacity(aw.wallet.keys.len());
        let mut seen_init: HashSet<Hash32> = HashSet::with_capacity(aw.wallet.keys.len());
        for k in &aw.wallet.keys {
            let Ok(h) = k.addr_hash() else {
                continue;
            };
            if let Some(idx) = k.index {
                existing_by_idx.insert(idx, h);
            }
            if seen_init.insert(h) {
                existing_all_hashes.push(h);
            }
        }
        WalletSnapshotInput {
            path: aw.path.clone(),
            is_hd,
            hd_seed,
            existing_by_idx,
            existing_all_hashes,
            existing_keys_len: aw.wallet.keys.len(),
        }
    };

    if cancelled() {
        return PassOutcome::Cancelled;
    }

    // Mark active pass in shared UI status.
    {
        let mut st = status.lock().unwrap();
        st.in_progress = true;
        st.active_trigger = Some(trigger);
        st.derived_so_far = 0;
    }
    request_repaint(repaint_ctx);

    let outcome = run_rescan_pass_inner(
        ctx,
        active_wallet,
        wallet_dirty,
        force_history_rescan,
        wallet_gen,
        expected_gen,
        trigger,
        gap_limit,
        prior_unsaved,
        &cancelled,
        status,
        repaint_ctx,
        input,
        lookahead_cache,
    );

    if let Ok(mut st) = status.lock() {
        st.in_progress = false;
        st.active_trigger = None;
        st.derived_so_far = 0;
    }
    request_repaint(repaint_ctx);

    outcome
}

#[allow(clippy::too_many_arguments)]
fn run_rescan_pass_inner<F>(
    ctx: &NodeContext,
    active_wallet: &Mutex<Option<ActiveWallet>>,
    wallet_dirty: &AtomicBool,
    force_history_rescan: &AtomicBool,
    wallet_gen: &AtomicU64,
    expected_gen: u64,
    trigger: RescanTrigger,
    gap_limit: u32,
    prior_unsaved: bool,
    cancelled: &F,
    status: &Mutex<RescanStatus>,
    repaint_ctx: &Mutex<Option<egui::Context>>,
    input: WalletSnapshotInput,
    lookahead_cache: &mut LookaheadCache,
) -> PassOutcome
where
    F: Fn() -> bool + Sync,
{
    let mut needs_disk_save = prior_unsaved;

    // Drop any cached lookahead keys that are already persisted in `wallet.keys` (e.g. after an
    // explicit user derivation, mining rotation, or send change).
    lookahead_cache
        .keys
        .retain(|idx, _| !input.existing_by_idx.contains_key(idx));

    // Build combined index/hash maps spanning persisted keys + in-memory lookahead cache so
    // already-derived lookahead keys are queried in O(1) without re-deriving SQIsign keypairs.
    let mut known_by_idx: HashMap<u32, Hash32> = input.existing_by_idx.clone();
    let mut all_known_hashes: Vec<Hash32> = input.existing_all_hashes.clone();
    let mut seen_known_hashes: HashSet<Hash32> = all_known_hashes.iter().copied().collect();
    for (&idx, (hash, _)) in &lookahead_cache.keys {
        known_by_idx.insert(idx, *hash);
        if seen_known_hashes.insert(*hash) {
            all_known_hashes.push(*hash);
        }
    }

    // Phase 2: Query persisted + cached lookahead keys once under a brief `ctx.chain` lock.
    let batch0 = match query_chain_batch(ctx, &all_known_hashes) {
        Ok(b) => b,
        Err(error) => {
            return PassOutcome::Failed {
                latest: None,
                error,
                pending_disk_save: needs_disk_save,
            };
        }
    };

    let pass_start = batch0.probe;
    let mut latest = batch0.probe;
    let mut all_found: HashMap<OutPoint, Utxo> = HashMap::new();
    let mut used_hashes: HashSet<Hash32> = HashSet::new();
    for (op, u) in batch0.utxos {
        used_hashes.insert(u.output.addr_hash);
        all_found.insert(op, u);
    }
    used_hashes.extend(batch0.seen);

    let mut highest_used_even: Option<u32> = None;
    let mut highest_used_odd: Option<u32> = None;
    let mut total_merged: usize = 0;
    let derived_counter = AtomicUsize::new(0);

    if input.is_hd {
        if let Some(ref seed) = input.hd_seed {
            let mut scanner = match HdGapScanner::new(gap_limit, &known_by_idx, &used_hashes) {
                Ok(s) => s,
                Err(e) => {
                    return PassOutcome::Failed {
                        latest: Some(latest),
                        error: e.to_string(),
                        pending_disk_save: needs_disk_save,
                    };
                }
            };
            highest_used_even = scanner.highest_used_even();
            highest_used_odd = scanner.highest_used_odd();

            while !scanner.is_done() {
                if cancelled() {
                    return PassOutcome::Cancelled;
                }

                let batch = match scanner.next_batch(&known_by_idx) {
                    Ok(Some(b)) => b,
                    Ok(None) => break,
                    Err(e) => {
                        return PassOutcome::Failed {
                            latest: Some(latest),
                            error: e.to_string(),
                            pending_disk_save: needs_disk_save,
                        };
                    }
                };

                if input
                    .existing_keys_len
                    .saturating_add(lookahead_cache.keys.len())
                    .saturating_add(batch.missing_indices.len())
                    > MAX_WALLET_KEYS
                {
                    return PassOutcome::Failed {
                        latest: Some(latest),
                        error: format!(
                            "wallet key count would exceed safety limit ({MAX_WALLET_KEYS})"
                        ),
                        pending_disk_save: needs_disk_save,
                    };
                }

                // Derive missing SQIsign keys in parallel with ZERO locks held and store them in
                // the in-memory lookahead cache rather than polluting `wallet.keys` on disk.
                let Some(derived_batch) = derive_indices_parallel(
                    seed,
                    &batch.missing_indices,
                    cancelled,
                    &derived_counter,
                    status,
                    repaint_ctx,
                ) else {
                    return PassOutcome::Cancelled;
                };

                let mut query_hashes: Vec<Hash32> = Vec::with_capacity(derived_batch.len());
                for rec in derived_batch {
                    let hash = match rec.addr_hash() {
                        Ok(h) => h,
                        Err(e) => {
                            return PassOutcome::Failed {
                                latest: Some(latest),
                                error: format!("derived key addr_hash failed: {e}"),
                                pending_disk_save: needs_disk_save,
                            };
                        }
                    };
                    if let Some(idx) = rec.index {
                        known_by_idx.insert(idx, hash);
                        if !input.existing_by_idx.contains_key(&idx) {
                            lookahead_cache.keys.insert(idx, (hash, rec));
                        }
                    }
                    query_hashes.push(hash);
                    if seen_known_hashes.insert(hash) {
                        all_known_hashes.push(hash);
                    }
                }

                let mut batch_found_utxos = 0usize;
                if !query_hashes.is_empty() {
                    if cancelled() {
                        return PassOutcome::Cancelled;
                    }
                    let batch_res = match query_chain_batch(ctx, &query_hashes) {
                        Ok(b) => b,
                        Err(error) => {
                            return PassOutcome::Failed {
                                latest: Some(latest),
                                error,
                                pending_disk_save: needs_disk_save,
                            };
                        }
                    };
                    latest = batch_res.probe;
                    batch_found_utxos = batch_res.utxos.len();
                    for (op, u) in batch_res.utxos {
                        used_hashes.insert(u.output.addr_hash);
                        all_found.insert(op, u);
                    }
                    used_hashes.extend(batch_res.seen);
                }

                scanner.apply_batch(&batch, &known_by_idx, &used_hashes);
                highest_used_even = scanner.highest_used_even();
                highest_used_odd = scanner.highest_used_odd();

                // If more batches remain and we already found live coins, progressively merge
                // ONLY actually-used keys into memory so the user sees their balance climbing
                // live during long catch-up rescans without persisting unused lookahead keys.
                if !scanner.is_done() && batch_found_utxos > 0 {
                    let mut used_indices: Vec<u32> = lookahead_cache
                        .keys
                        .iter()
                        .filter_map(|(&idx, (h, _))| used_hashes.contains(h).then_some(idx))
                        .collect();
                    if !used_indices.is_empty() {
                        used_indices.sort_unstable();
                        let to_merge: Vec<KeyRecord> = used_indices
                            .iter()
                            .filter_map(|idx| lookahead_cache.keys.get(idx).map(|(_, r)| r.clone()))
                            .collect();
                        let mut guard = match active_wallet.lock() {
                            Ok(g) => g,
                            Err(_) => {
                                return PassOutcome::Failed {
                                    latest: Some(latest),
                                    error: "active wallet lock poisoned".into(),
                                    pending_disk_save: needs_disk_save,
                                };
                            }
                        };
                        if wallet_gen.load(Ordering::Acquire) != expected_gen {
                            return PassOutcome::Cancelled;
                        }
                        let Some(aw) = guard.as_mut() else {
                            return PassOutcome::Cancelled;
                        };
                        if aw.path != input.path {
                            return PassOutcome::Cancelled;
                        }
                        match aw.wallet.merge_discovered_hd_keys(
                            to_merge,
                            highest_used_even,
                            highest_used_odd,
                        ) {
                            Ok(m) => {
                                for idx in used_indices {
                                    lookahead_cache.keys.remove(&idx);
                                }
                                total_merged += m.merged_keys;
                                if m.merged_keys > 0 || m.indices_advanced {
                                    needs_disk_save = true;
                                    wallet_dirty.store(true, Ordering::Release);
                                }
                            }
                            Err(e) => {
                                return PassOutcome::Failed {
                                    latest: Some(latest),
                                    error: e.to_string(),
                                    pending_disk_save: needs_disk_save,
                                };
                            }
                        }
                        drop(guard);
                        request_repaint(repaint_ctx);
                    }
                }
            }
        }
    }

    if cancelled() {
        return PassOutcome::Cancelled;
    }

    // If the chain tip advanced mid-pass on a manual rescan, refresh UTXO summary counts at the
    // latest tip so the completion toast matches the exact current chain state.
    if trigger == RescanTrigger::Manual && latest.tip != pass_start.tip {
        if let Ok(final_q) = query_chain_batch(ctx, &all_known_hashes) {
            latest = final_q.probe;
            all_found.clear();
            for (op, u) in final_q.utxos {
                used_hashes.insert(u.output.addr_hash);
                all_found.insert(op, u);
            }
            used_hashes.extend(final_q.seen);
            for (&idx, &hash) in &known_by_idx {
                if used_hashes.contains(&hash) {
                    if idx % 2 == 0 {
                        highest_used_even =
                            Some(highest_used_even.map_or(idx, |prev| prev.max(idx)));
                    } else {
                        highest_used_odd = Some(highest_used_odd.map_or(idx, |prev| prev.max(idx)));
                    }
                }
            }
        }
    }

    // Phase 3: Final atomic merge of ONLY actually-used keys + at most 1 next ready unused receive
    // address, plus safe cleanup of any pre-existing unrequested lookahead tail, then persist once.
    {
        let mut guard = match active_wallet.lock() {
            Ok(g) => g,
            Err(_) => {
                return PassOutcome::Failed {
                    latest: Some(latest),
                    error: "active wallet lock poisoned".into(),
                    pending_disk_save: needs_disk_save,
                };
            }
        };
        if wallet_gen.load(Ordering::Acquire) != expected_gen {
            return PassOutcome::Cancelled;
        }
        let Some(aw) = guard.as_mut() else {
            return PassOutcome::Cancelled;
        };
        if aw.path != input.path {
            return PassOutcome::Cancelled;
        }

        if input.is_hd {
            let next_ready_even = match highest_used_even {
                Some(h) => h.checked_add(2),
                None => Some(0),
            };

            let mut wallet_existing: HashSet<u32> = HashSet::with_capacity(aw.wallet.keys.len());
            let mut has_ready_unused_receive = false;
            for k in &aw.wallet.keys {
                if let Some(idx) = k.index {
                    wallet_existing.insert(idx);
                    if idx % 2 == 0
                        && next_ready_even == Some(idx)
                        && k.addr_hash()
                            .ok()
                            .is_some_and(|h| !used_hashes.contains(&h))
                    {
                        has_ready_unused_receive = true;
                    }
                }
            }

            // Promote every cached key that has actually been seen on-chain or in mempool.
            let mut promote_indices: Vec<u32> = lookahead_cache
                .keys
                .iter()
                .filter_map(|(&idx, (h, _))| {
                    (!wallet_existing.contains(&idx) && used_hashes.contains(h)).then_some(idx)
                })
                .collect();

            // Also ensure exactly 1 ready unused receive address exists above `highest_used_even`
            // (unless the wallet already has one, e.g. from prior use or explicit user derivation).
            let mut to_merge: Vec<KeyRecord> = Vec::with_capacity(promote_indices.len() + 1);
            let mut fallback_next_rec: Option<KeyRecord> = None;
            if !has_ready_unused_receive {
                if let Some(next_even) = next_ready_even {
                    if !wallet_existing.contains(&next_even)
                        && !promote_indices.contains(&next_even)
                    {
                        if lookahead_cache.keys.contains_key(&next_even) {
                            promote_indices.push(next_even);
                        } else if let Some(ref seed) = input.hd_seed {
                            fallback_next_rec = Some(seed.derive_key_at(next_even));
                        }
                    }
                }
            }

            promote_indices.sort_unstable();
            for &idx in &promote_indices {
                if let Some((_, rec)) = lookahead_cache.keys.get(&idx) {
                    to_merge.push(rec.clone());
                }
            }
            if let Some(rec) = fallback_next_rec {
                to_merge.push(rec);
            }

            match aw
                .wallet
                .merge_discovered_hd_keys(to_merge, highest_used_even, highest_used_odd)
            {
                Ok(merge) => {
                    for idx in promote_indices {
                        lookahead_cache.keys.remove(&idx);
                    }
                    total_merged += merge.merged_keys;
                    if merge.merged_keys > 0 || merge.indices_advanced {
                        needs_disk_save = true;
                        // Mark dirty BEFORE attempting disk persistence so the UI snapshot always
                        // reflects in-memory discovered keys even if `save_locked()` fails and
                        // must be retried on a subsequent pass.
                        wallet_dirty.store(true, Ordering::Release);
                    }

                    // Once synced at the exact tip queried by this pass, safely move any
                    // pre-existing unrequested lookahead tail keys back into the in-memory cache.
                    if latest.height > 0
                        && latest.height >= latest.header_height
                        && latest.tip == pass_start.tip
                    {
                        let pruned = prune_legacy_lookahead_keys(
                            &mut aw.wallet,
                            &used_hashes,
                            next_ready_even,
                            lookahead_cache,
                        );
                        if pruned > 0 {
                            needs_disk_save = true;
                            wallet_dirty.store(true, Ordering::Release);
                        }
                    }

                    if needs_disk_save {
                        if let Err(e) = aw.save_locked() {
                            return PassOutcome::Failed {
                                latest: Some(latest),
                                error: format!("save wallet after rescan failed: {e}"),
                                pending_disk_save: true,
                            };
                        }
                    }
                }
                Err(e) => {
                    return PassOutcome::Failed {
                        latest: Some(latest),
                        error: e.to_string(),
                        pending_disk_save: needs_disk_save,
                    };
                }
            }
        }
    }

    if total_merged > 0 || prior_unsaved || trigger == RescanTrigger::Manual {
        wallet_dirty.store(true, Ordering::Release);
    }
    if trigger == RescanTrigger::Manual {
        force_history_rescan.store(true, Ordering::Release);
    }

    let total_balance = all_found
        .values()
        .fold(0u64, |acc, u| acc.saturating_add(u.output.amount));

    PassOutcome::Completed {
        pass_start,
        latest,
        derived_keys: total_merged,
        matched_utxos: all_found.len(),
        total_balance,
    }
}

#[allow(clippy::too_many_arguments)]
fn worker_loop(
    ctx: Arc<NodeContext>,
    active_wallet: Arc<Mutex<Option<ActiveWallet>>>,
    wallet_dirty: Arc<AtomicBool>,
    force_history_rescan: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    shared_stop: Arc<AtomicBool>,
    wallet_gen: Arc<AtomicU64>,
    manual_requested: Arc<AtomicBool>,
    wake: Arc<(Mutex<bool>, Condvar)>,
    status: Arc<Mutex<RescanStatus>>,
    completions: Arc<Mutex<VecDeque<RescanCompletion>>>,
    repaint_ctx: Arc<Mutex<Option<egui::Context>>>,
    pass_attempts: Arc<AtomicUsize>,
    #[cfg(test)] cached_lookahead_indices: Arc<Mutex<HashSet<u32>>>,
    gap_limit: u32,
    error_backoff: Duration,
) {
    let mut tracked_wallet_gen: Option<u64> = None;
    let mut watermarks_gen: Option<u64> = None;
    let mut last_scanned_tip: Option<Hash32> = None;
    let mut last_scanned_height: u64 = 0;
    let mut last_scanned_mempool_fp: u64 = 0;
    let mut last_scan_at: Option<Instant> = None;
    let mut last_error_at: Option<Instant> = None;
    let mut pending_disk_save = false;
    let mut blocked_since: Option<Instant> = None;
    let mut lookahead_cache = LookaheadCache::default();

    let should_stop = || stop.load(Ordering::Acquire) || shared_stop.load(Ordering::Acquire);

    while !should_stop() {
        let current_gen = wallet_gen.load(Ordering::Acquire);

        // Quick check whether a wallet is open and whether it is HD.
        let wallet_kind: Option<bool> = {
            let guard = active_wallet.lock().unwrap();
            guard.as_ref().map(|aw| aw.wallet.is_hd())
        };

        let Some(is_hd) = wallet_kind else {
            tracked_wallet_gen = None;
            watermarks_gen = None;
            last_scanned_tip = None;
            last_scanned_height = 0;
            last_scanned_mempool_fp = 0;
            last_scan_at = None;
            last_error_at = None;
            pending_disk_save = false;
            blocked_since = None;
            lookahead_cache.clear();
            #[cfg(test)]
            cached_lookahead_indices.lock().unwrap().clear();
            manual_requested.store(false, Ordering::Release);
            {
                let mut st = status.lock().unwrap();
                if st.in_progress
                    || st.waiting_for_sync
                    || st.last_completed_height.is_some()
                    || st.last_derived_keys != 0
                {
                    *st = RescanStatus::default();
                }
            }
            wait_for_wake(&wake, &stop, &shared_stop, WORKER_POLL_INTERVAL);
            continue;
        };

        // Reset per-wallet watermarks and zeroize in-memory lookahead cache once when a new wallet
        // generation is first observed (preserving `blocked_since` across `WouldBlock` probes).
        if watermarks_gen != Some(current_gen) {
            watermarks_gen = Some(current_gen);
            last_scanned_tip = None;
            last_scanned_height = 0;
            last_scanned_mempool_fp = 0;
            last_scan_at = None;
            last_error_at = None;
            pending_disk_save = false;
            blocked_since = None;
            lookahead_cache.clear();
            #[cfg(test)]
            cached_lookahead_indices.lock().unwrap().clear();
        }
        let wallet_changed = tracked_wallet_gen != Some(current_gen);

        let manual_pending = manual_requested.load(Ordering::Acquire);

        // Probe current chain state without blocking P2P validation unless a manual request is
        // waiting or `try_lock` has been contended for >= 2s during continuous IBD.
        let force_probe_lock =
            manual_pending || blocked_since.is_some_and(|t| t.elapsed() >= Duration::from_secs(2));
        let probe = if force_probe_lock {
            match ctx.chain.lock() {
                Ok(c) => {
                    blocked_since = None;
                    read_chain_probe(&c)
                }
                Err(_) => {
                    wait_for_wake(&wake, &stop, &shared_stop, WORKER_POLL_INTERVAL);
                    continue;
                }
            }
        } else {
            match ctx.chain.try_lock() {
                Ok(c) => {
                    blocked_since = None;
                    read_chain_probe(&c)
                }
                Err(TryLockError::WouldBlock) => {
                    blocked_since.get_or_insert_with(Instant::now);
                    wait_for_wake(&wake, &stop, &shared_stop, Duration::from_millis(100));
                    continue;
                }
                Err(TryLockError::Poisoned(_)) => {
                    wait_for_wake(&wake, &stop, &shared_stop, WORKER_POLL_INTERVAL);
                    continue;
                }
            }
        };

        let is_syncing = probe.height < probe.header_height || probe.height == 0;
        let tip_unscanned = last_scanned_tip != Some(probe.tip);

        {
            let mut st = status.lock().unwrap();
            st.waiting_for_sync = is_hd && (is_syncing || tip_unscanned || pending_disk_save);
        }

        let trigger = if manual_requested.swap(false, Ordering::AcqRel) {
            Some(RescanTrigger::Manual)
        } else if !is_hd {
            tracked_wallet_gen = Some(current_gen);
            None
        } else if last_error_at.is_some_and(|t| t.elapsed() < error_backoff) {
            None
        } else if pending_disk_save {
            // Retry persisting keys that were merged in memory after an earlier `save_locked` failure.
            Some(RescanTrigger::Auto)
        } else if probe.height == 0 && probe.mempool_len == 0 {
            // Empty genesis chain with empty mempool: nothing can match yet; wait for first block/tx.
            tracked_wallet_gen = Some(current_gen);
            None
        } else if wallet_changed {
            Some(RescanTrigger::Auto)
        } else if !is_syncing && tip_unscanned {
            // Covers BOTH IBD completion (`syncing -> synced`) and every new block / reorg.
            Some(RescanTrigger::Auto)
        } else if is_syncing
            && tip_unscanned
            && (probe.height.saturating_sub(last_scanned_height) >= IBD_RESCAN_BLOCK_STRIDE
                || last_scan_at.is_none_or(|t| t.elapsed() >= IBD_RESCAN_INTERVAL))
        {
            // Periodic incremental catch-up rescan while syncing many missed blocks.
            Some(RescanTrigger::Auto)
        } else if !is_syncing
            && last_scanned_mempool_fp != probe.mempool_fp
            && last_scan_at.is_none_or(|t| t.elapsed() >= MEMPOOL_RESCAN_MIN_INTERVAL)
        {
            // Unconfirmed mempool activity (e.g., another PC just sent a tx creating change).
            Some(RescanTrigger::Auto)
        } else {
            None
        };

        let Some(trigger) = trigger else {
            wait_for_wake(&wake, &stop, &shared_stop, WORKER_POLL_INTERVAL);
            continue;
        };

        pass_attempts.fetch_add(1, Ordering::AcqRel);
        let outcome = run_rescan_pass(
            &ctx,
            &active_wallet,
            &wallet_dirty,
            &force_history_rescan,
            &wallet_gen,
            current_gen,
            trigger,
            gap_limit,
            pending_disk_save,
            &stop,
            &shared_stop,
            &status,
            &repaint_ctx,
            &mut lookahead_cache,
        );
        #[cfg(test)]
        {
            let mut snapshot = cached_lookahead_indices.lock().unwrap();
            *snapshot = lookahead_cache.keys.keys().copied().collect();
        }
        match outcome {
            PassOutcome::Cancelled => {
                // Loop immediately so any newly opened wallet or stop signal is handled promptly.
                continue;
            }
            PassOutcome::Completed {
                pass_start,
                latest,
                derived_keys,
                matched_utxos,
                total_balance,
            } => {
                tracked_wallet_gen = Some(current_gen);
                // Stamp watermarks to `pass_start` (captured before the first batch query) so if
                // a new block or mempool tx arrived mid-pass, the next loop tick immediately runs
                // a fast verification pass against the newer tip.
                last_scanned_tip = Some(pass_start.tip);
                last_scanned_height = pass_start.height;
                last_scanned_mempool_fp = pass_start.mempool_fp;
                last_scan_at = Some(Instant::now());
                last_error_at = None;
                pending_disk_save = false;

                let still_syncing = latest.height < latest.header_height
                    || latest.height == 0
                    || latest.tip != pass_start.tip;
                {
                    let mut st = status.lock().unwrap();
                    st.last_completed_height = Some(latest.height);
                    st.last_completed_header_height = Some(latest.header_height);
                    st.last_derived_keys = derived_keys;
                    st.waiting_for_sync = is_hd && still_syncing;
                }

                if trigger == RescanTrigger::Manual || derived_keys > 0 {
                    let mut q = completions.lock().unwrap();
                    q.push_back(RescanCompletion {
                        trigger,
                        wallet_gen: current_gen,
                        derived_keys,
                        matched_utxos,
                        total_balance,
                        synced_height: latest.height,
                        header_height: latest.header_height,
                        error: None,
                    });
                }
                request_repaint(&repaint_ctx);

                // If the tip already moved while we were scanning, loop immediately without sleep.
                if latest.tip != pass_start.tip {
                    continue;
                }
            }
            PassOutcome::Failed {
                latest,
                error,
                pending_disk_save: failed_unsaved,
            } => {
                // Mark `tracked_wallet_gen` on failure too so `wallet_changed` does not clear
                // `last_error_at` and bypass `error_backoff` in a hot loop.
                tracked_wallet_gen = Some(current_gen);
                pending_disk_save |= failed_unsaved;
                last_error_at = Some(Instant::now());
                if trigger == RescanTrigger::Manual {
                    let mut q = completions.lock().unwrap();
                    q.push_back(RescanCompletion {
                        trigger,
                        wallet_gen: current_gen,
                        derived_keys: 0,
                        matched_utxos: 0,
                        total_balance: 0,
                        synced_height: latest.map(|p| p.height).unwrap_or(0),
                        header_height: latest.map(|p| p.header_height).unwrap_or(0),
                        error: Some(error),
                    });
                    request_repaint(&repaint_ctx);
                } else {
                    eprintln!("[rescan] background HD rescan error: {error}");
                }
            }
        }
    }
}

fn wait_for_wake(
    wake: &(Mutex<bool>, Condvar),
    stop: &AtomicBool,
    shared_stop: &AtomicBool,
    timeout: Duration,
) {
    if stop.load(Ordering::Acquire) || shared_stop.load(Ordering::Acquire) {
        return;
    }
    let (lock, cvar) = wake;
    if let Ok(mut pending) = lock.lock() {
        if *pending {
            *pending = false;
            return;
        }
        let (mut guard, _) = cvar
            .wait_timeout(pending, timeout)
            .unwrap_or_else(|e| e.into_inner());
        *guard = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use zeroize::Zeroizing;

    use scruple::chain::ChainState;
    use scruple::p2p::NodeContextConfig;
    use scruple::params::{Network, NetworkParams, BLOCK_REWARD};
    use scruple::pow::RandomXEngine;
    use scruple::wallet::{Wallet, WalletFileLock};

    fn test_ctx(chain: ChainState) -> Arc<NodeContext> {
        NodeContext::new_with_config(
            chain,
            NodeContextConfig {
                listen_addr: "127.0.0.1:0".into(),
                initial_peers: Vec::new(),
                external_addr: None,
                dns_seeds: Vec::new(),
                peers_file: None,
                max_inbound: None,
                no_announce: false,
                seed_mode: false,
            },
        )
    }

    fn wait_until<F: Fn() -> bool>(timeout: Duration, pred: F) -> bool {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if pred() {
                return true;
            }
            thread::sleep(Duration::from_millis(25));
        }
        pred()
    }

    #[test]
    fn background_rescan_auto_discovers_multi_pc_blocks_and_change_on_restart_and_new_blocks() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        // PC 1 (always-on) creates seed, mines to indices 0, 2, 4, 6, 8, and spends UTXOs to
        // generate change on odd indices 1 and 3.
        let (mut pc1, phrase) = Wallet::create_new();
        let (external, _) = Wallet::create_new();
        let ext_hash = external.keys[0].addr_hash().unwrap();

        let h0 = pc1.keys[0].addr_hash().unwrap();
        let h2 = pc1.try_next_receive_address().unwrap().addr_hash().unwrap();
        let h4 = pc1.try_next_receive_address().unwrap().addr_hash().unwrap();
        let h6 = pc1.try_next_receive_address().unwrap().addr_hash().unwrap();
        let h8 = pc1.try_next_receive_address().unwrap().addr_hash().unwrap();

        chain.mine_one_block(h0, &mut pow).unwrap();
        chain.mine_one_block(h2, &mut pow).unwrap();
        chain.mine_one_block(h4, &mut pow).unwrap();

        // Spend block 1 (index 0) -> creates change on odd index 1.
        let utxos_h0 = chain.utxos_for_addresses(&[h0]);
        let tx1 = pc1
            .build_and_sign_tx(&utxos_h0, ext_hash, 40_000_000, 100_000)
            .unwrap();
        chain.add_to_mempool(tx1).unwrap();
        chain.mine_one_block(h6, &mut pow).unwrap();

        // Spend block 2 (index 2) -> creates change on odd index 3.
        let utxos_h2 = chain.utxos_for_addresses(&[h2]);
        let tx2 = pc1
            .build_and_sign_tx(&utxos_h2, ext_hash, 30_000_000, 100_000)
            .unwrap();
        chain.add_to_mempool(tx2).unwrap();
        chain.mine_one_block(h8, &mut pow).unwrap();

        // PC 3 (was off since height 1) only has index 0 in its encrypted wallet file on disk!
        let tmp = std::env::temp_dir().join(format!(
            "scruple_rescan_multi_pc_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let wallet_path = tmp.join("pc3.json");
        let pass = Zeroizing::new("pc3-secret-pass".to_string());
        let pc3_initial = Wallet::from_mnemonic(&phrase, 1).unwrap();
        assert_eq!(pc3_initial.keys.len(), 1);
        pc3_initial
            .save_with_passphrase(&wallet_path, Some(pass.as_str()))
            .unwrap();
        let lock = WalletFileLock::acquire(&wallet_path).unwrap();

        let active_wallet = Arc::new(Mutex::new(Some(ActiveWallet {
            name: "pc3".into(),
            path: wallet_path.clone(),
            encrypted: true,
            passphrase: Some(pass.clone()),
            wallet: pc3_initial,
            _lock: lock,
        })));
        let ctx = test_ctx(chain);
        let wallet_dirty = Arc::new(AtomicBool::new(false));
        let force_history = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));

        // Start RescanWorker with gap_limit = 3 (fast in debug) and wallet_gen = 1 (simulating startup).
        let mut worker = RescanWorker::spawn(
            Arc::clone(&ctx),
            Arc::clone(&active_wallet),
            Arc::clone(&wallet_dirty),
            Arc::clone(&force_history),
            Arc::clone(&stop),
            3,
            1,
        );

        // 1) Startup auto-rescan MUST discover indices 2, 4, 6, 8 AND change indices 1, 3 automatically!
        assert!(
            wait_until(Duration::from_secs(30), || {
                let st = worker.status();
                st.last_completed_height == Some(5) && !st.in_progress
            }),
            "startup auto-rescan did not finish in time: {:?}",
            worker.status()
        );

        let completions = worker.drain_completions();
        assert_eq!(completions.len(), 1);
        assert_eq!(completions[0].trigger, RescanTrigger::Auto);
        assert!(completions[0].derived_keys >= 6);
        assert_eq!(completions[0].matched_utxos, 5); // h4, h6, h8 + change1 + change3
        assert!(wallet_dirty.load(Ordering::Acquire));

        // PC 1 mined blocks 4 & 5 itself, so the 100k fee from tx1 & tx2 returned to PC 1's coinbase.
        let expected_balance_5 = BLOCK_REWARD * 5 - 40_000_000 - 30_000_000;
        assert_eq!(completions[0].total_balance, expected_balance_5);

        // Verify encrypted wallet on disk persisted all newly discovered keys cleanly.
        let reloaded = Wallet::load(&wallet_path, Some(pass.as_str())).unwrap();
        let reloaded_hashes = reloaded.address_hashes().unwrap();
        let live_on_disk = ctx
            .chain
            .lock()
            .unwrap()
            .utxos_for_addresses(&reloaded_hashes);
        let disk_total: u64 = live_on_disk.iter().map(|(_, u)| u.output.amount).sum();
        assert_eq!(disk_total, expected_balance_5);

        // 2) Now PC 1 mines 4 MORE blocks beyond PC 3's existing lookahead window (indices 10, 12, 14, 16)
        //    while PC 3 is running — background worker MUST detect the new tip and auto-discover all 4!
        let h10 = pc1.derive_key_at(10).unwrap().addr_hash().unwrap();
        let h12 = pc1.derive_key_at(12).unwrap().addr_hash().unwrap();
        let h14 = pc1.derive_key_at(14).unwrap().addr_hash().unwrap();
        let h16 = pc1.derive_key_at(16).unwrap().addr_hash().unwrap();
        {
            let mut c = ctx.chain.lock().unwrap();
            c.mine_one_block(h10, &mut pow).unwrap();
            c.mine_one_block(h12, &mut pow).unwrap();
            c.mine_one_block(h14, &mut pow).unwrap();
            c.mine_one_block(h16, &mut pow).unwrap();
        }

        assert!(
            wait_until(Duration::from_secs(30), || {
                let st = worker.status();
                st.last_completed_height == Some(9) && !st.in_progress
            }),
            "new-block auto-rescan did not catch up to height 9: {:?}",
            worker.status()
        );

        let all_hashes_after = active_wallet
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .wallet
            .address_hashes()
            .unwrap();
        assert!(all_hashes_after.contains(&h16));
        let final_utxos = ctx
            .chain
            .lock()
            .unwrap()
            .utxos_for_addresses(&all_hashes_after);
        let final_total: u64 = final_utxos.iter().map(|(_, u)| u.output.amount).sum();
        assert_eq!(final_total, expected_balance_5 + BLOCK_REWARD * 4);

        // 3) Manual rescan forces history rescan + emits explicit Manual completion event.
        force_history.store(false, Ordering::Release);
        worker.drain_completions();
        worker.request_manual();
        assert!(
            wait_until(Duration::from_secs(15), || {
                !worker.is_in_progress() && force_history.load(Ordering::Acquire)
            }),
            "manual rescan did not complete"
        );
        let manual_events = worker.drain_completions();
        assert!(manual_events
            .iter()
            .any(|e| e.trigger == RescanTrigger::Manual
                && e.error.is_none()
                && e.total_balance == final_total));

        worker.shutdown();
        ctx.shutdown();
        *active_wallet.lock().unwrap() = None;
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn background_rescan_waits_at_height_zero_then_auto_triggers_on_first_block() {
        let params = NetworkParams::for_network(Network::Devnet);
        let chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let (pc1, phrase) = Wallet::create_new();
        let h2 = pc1.derive_key_at(2).unwrap().addr_hash().unwrap();
        let h4 = pc1.derive_key_at(4).unwrap().addr_hash().unwrap();

        let tmp = std::env::temp_dir().join(format!(
            "scruple_rescan_height0_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let wallet_path = tmp.join("fresh.json");
        let w = Wallet::from_mnemonic(&phrase, 1).unwrap();
        w.save(&wallet_path).unwrap();
        let lock = WalletFileLock::acquire(&wallet_path).unwrap();

        let active_wallet = Arc::new(Mutex::new(Some(ActiveWallet {
            name: "fresh".into(),
            path: wallet_path.clone(),
            encrypted: false,
            passphrase: None,
            wallet: w,
            _lock: lock,
        })));
        let ctx = test_ctx(chain);
        let wallet_dirty = Arc::new(AtomicBool::new(false));
        let force_history = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));

        let mut worker = RescanWorker::spawn(
            Arc::clone(&ctx),
            Arc::clone(&active_wallet),
            Arc::clone(&wallet_dirty),
            Arc::clone(&force_history),
            Arc::clone(&stop),
            2,
            1,
        );

        // At height 0 with empty mempool, worker waits for sync without deriving keys.
        assert!(wait_until(Duration::from_secs(3), || {
            worker.status().waiting_for_sync
        }));
        assert_eq!(
            active_wallet
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .wallet
                .keys
                .len(),
            1
        );

        // Once blocks sync (height > 0), worker automatically discovers h2 and h4!
        {
            let mut c = ctx.chain.lock().unwrap();
            c.mine_one_block(h2, &mut pow).unwrap();
            c.mine_one_block(h4, &mut pow).unwrap();
        }
        assert!(
            wait_until(Duration::from_secs(20), || {
                let st = worker.status();
                st.last_completed_height == Some(2) && !st.in_progress && !st.waiting_for_sync
            }),
            "auto-rescan after height 0 -> 2 did not finish: {:?}",
            worker.status()
        );
        let hashes = active_wallet
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .wallet
            .address_hashes()
            .unwrap();
        assert!(hashes.contains(&h2));
        assert!(hashes.contains(&h4));

        worker.shutdown();
        ctx.shutdown();
        *active_wallet.lock().unwrap() = None;
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn background_rescan_discovers_beyond_spent_gap_and_mempool_tx() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        // PC 1 creates 4 consecutive receive addresses (0, 2, 4, 6), mines to them, then spends
        // ALL 4 to an external address so none hold live UTXOs anymore (gap_limit = 2 would stop
        // early without SEEN_ADDRS_TABLE!), then mines to index 8 AND sends a mempool tx to index 10.
        let (mut pc1, phrase) = Wallet::create_new();
        let (mut ext, _) = Wallet::create_new();
        let ext_hash = ext.keys[0].addr_hash().unwrap();

        let mut mined_hashes = Vec::new();
        mined_hashes.push(pc1.keys[0].addr_hash().unwrap());
        for _ in 0..3 {
            mined_hashes.push(pc1.try_next_receive_address().unwrap().addr_hash().unwrap());
        }
        for &h in &mined_hashes {
            chain.mine_one_block(h, &mut pow).unwrap();
        }
        // Mine 2 maturity blocks to external so all 4 PC 1 coinbases are spendable.
        chain.mine_one_block(ext_hash, &mut pow).unwrap();
        chain.mine_one_block(ext_hash, &mut pow).unwrap();

        let to_spend = chain.utxos_for_addresses(&mined_hashes);
        assert_eq!(to_spend.len(), 4);
        let sweep_tx = pc1
            .build_and_sign_tx_coin_control(
                &to_spend,
                scruple::params::ADDR_VERSION_SQISIGN_L1,
                ext_hash,
                None, // sweep all (no change)
                1,
                None,
                |_| false,
            )
            .unwrap()
            .0;
        chain.add_to_mempool(sweep_tx).unwrap();
        let h8 = pc1.derive_key_at(8).unwrap().addr_hash().unwrap();
        chain.mine_one_block(h8, &mut pow).unwrap();

        // PC 3 boots with only key 0 and gap_limit = 2 (< 4 spent addresses!).
        let tmp = std::env::temp_dir().join(format!(
            "scruple_rescan_spent_gap_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let wallet_path = tmp.join("pc3_gap.json");
        let pc3_w = Wallet::from_mnemonic(&phrase, 1).unwrap();
        pc3_w.save(&wallet_path).unwrap();
        let lock = WalletFileLock::acquire(&wallet_path).unwrap();

        let active_wallet = Arc::new(Mutex::new(Some(ActiveWallet {
            name: "pc3_gap".into(),
            path: wallet_path.clone(),
            encrypted: false,
            passphrase: None,
            wallet: pc3_w,
            _lock: lock,
        })));
        let ctx = test_ctx(chain);
        let wallet_dirty = Arc::new(AtomicBool::new(false));
        let force_history = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));

        let mut worker = RescanWorker::spawn(
            Arc::clone(&ctx),
            Arc::clone(&active_wallet),
            Arc::clone(&wallet_dirty),
            Arc::clone(&force_history),
            Arc::clone(&stop),
            2,
            1,
        );

        // Background rescan MUST bridge the 4 spent addresses via SEEN_ADDRS_TABLE and discover h8!
        assert!(
            wait_until(Duration::from_secs(30), || {
                let st = worker.status();
                st.last_completed_height == Some(7) && !st.in_progress
            }),
            "rescan past spent gap failed: {:?}",
            worker.status()
        );
        let hashes = active_wallet
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .wallet
            .address_hashes()
            .unwrap();
        assert!(
            hashes.contains(&h8),
            "must discover index 8 beyond 4 consecutive spent addresses"
        );

        // Now mine 2 maturity blocks to external, then send an UNCONFIRMED mempool tx to index 12
        // (at the edge of lookahead) -> mempool-triggered rescan MUST discover index 12 & top up!
        let h12 = pc1.derive_key_at(12).unwrap().addr_hash().unwrap();
        {
            let mut c = ctx.chain.lock().unwrap();
            c.mine_one_block(ext_hash, &mut pow).unwrap();
            c.mine_one_block(ext_hash, &mut pow).unwrap();
        }
        assert!(wait_until(Duration::from_secs(15), || {
            let st = worker.status();
            st.last_completed_height == Some(9) && !st.in_progress
        }));
        {
            let mut c = ctx.chain.lock().unwrap();
            let ext_utxos = c.utxos_for_addresses(&[ext_hash]);
            let mature: Vec<_> = ext_utxos
                .into_iter()
                .filter(|(op, _)| op.height <= 6)
                .take(1)
                .collect();
            let mp_tx = ext
                .build_and_sign_tx(&mature, h12, 25_000_000, 100_000)
                .unwrap();
            c.add_to_mempool(mp_tx).unwrap();
        }
        assert!(
            wait_until(Duration::from_secs(15), || {
                let guard = active_wallet.lock().unwrap();
                let w = &guard.as_ref().unwrap().wallet;
                // Because index 12 is seen in mempool, `w.keys` must promote index 12 and the
                // single next ready receive address (14), while keeping extra lookahead index 16
                // strictly in the in-memory cache!
                w.keys.iter().any(|k| k.index == Some(12))
                    && w.keys.iter().any(|k| k.index == Some(14))
                    && worker.cached_lookahead_indices().contains(&16)
            }),
            "mempool tx to index 12 must promote 12+14 and cache lookahead index 16 in memory"
        );
        {
            let guard = active_wallet.lock().unwrap();
            let w = &guard.as_ref().unwrap().wallet;
            assert!(
                !w.keys.iter().any(|k| k.index == Some(16)),
                "unused lookahead index 16 must stay in memory, not persist in wallet.keys"
            );
            assert!(
                !w.keys.iter().any(|k| k.is_change()),
                "unused odd change lookahead keys must not persist in wallet.keys"
            );
        }

        worker.shutdown();
        ctx.shutdown();
        *active_wallet.lock().unwrap() = None;
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn failed_initial_rescan_respects_backoff_and_save_failure_retries_until_persisted() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let (mut pc1, phrase) = Wallet::create_new();
        let h0 = pc1.keys[0].addr_hash().unwrap();
        let h2 = pc1.try_next_receive_address().unwrap().addr_hash().unwrap();
        let h4 = pc1.try_next_receive_address().unwrap().addr_hash().unwrap();
        chain.mine_one_block(h0, &mut pow).unwrap();
        chain.mine_one_block(h2, &mut pow).unwrap();
        chain.mine_one_block(h4, &mut pow).unwrap();

        let tmp = std::env::temp_dir().join(format!(
            "scruple_rescan_save_retry_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();

        // Place a non-empty directory at `wallet_path` so `WalletFileLock::acquire(&wallet_path)`
        // (which locks `<wallet_path>.lock`) succeeds while `save_locked()` fails atomically on
        // rename across all platforms and user privileges.
        let wallet_path = tmp.join("pc3_save_fail.json");
        fs::create_dir_all(&wallet_path).unwrap();
        fs::write(wallet_path.join("blocker"), b"block-rename").unwrap();

        let pass = Zeroizing::new("retry-secret-pass".to_string());
        let pc3_initial = Wallet::from_mnemonic(&phrase, 1).unwrap();
        let lock = WalletFileLock::acquire(&wallet_path).unwrap();

        let active_wallet = Arc::new(Mutex::new(Some(ActiveWallet {
            name: "pc3_save_fail".into(),
            path: wallet_path.clone(),
            encrypted: true,
            passphrase: Some(pass.clone()),
            wallet: pc3_initial,
            _lock: lock,
        })));
        let ctx = test_ctx(chain);
        let wallet_dirty = Arc::new(AtomicBool::new(false));
        let force_history = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));

        let backoff = Duration::from_millis(600);
        let mut worker = RescanWorker::spawn_with_backoff(
            Arc::clone(&ctx),
            Arc::clone(&active_wallet),
            Arc::clone(&wallet_dirty),
            Arc::clone(&force_history),
            Arc::clone(&stop),
            2,
            1,
            backoff,
        );

        // 1) Initial auto-rescan discovers keys in memory, marks `wallet_dirty`, and fails on save.
        assert!(
            wait_until(Duration::from_secs(20), || {
                worker.pass_attempts() >= 1
                    && !worker.is_in_progress()
                    && wallet_dirty.load(Ordering::Acquire)
            }),
            "initial failing rescan pass did not run and mark wallet_dirty"
        );
        assert_eq!(worker.pass_attempts(), 1);
        assert_eq!(
            worker.status().last_completed_height,
            None,
            "failed save must not mark pass completed"
        );
        assert!(
            active_wallet
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .wallet
                .address_hashes()
                .unwrap()
                .contains(&h4),
            "discovered keys must already be present in memory"
        );

        // 2) Blocking #1 regression check: worker MUST obey backoff (no hot-looping!).
        thread::sleep(Duration::from_millis(300));
        assert_eq!(
            worker.pass_attempts(),
            1,
            "failed initial auto-rescan must respect error_backoff instead of hot-looping"
        );

        // Manual rescan failure must also respect backoff without triggering an immediate Auto retry.
        worker.request_manual();
        assert!(
            wait_until(Duration::from_secs(10), || {
                worker.pass_attempts() >= 2 && !worker.is_in_progress()
            }),
            "manual retry attempt did not run"
        );
        let manual_events = worker.drain_completions();
        assert!(
            manual_events
                .iter()
                .any(|e| e.trigger == RescanTrigger::Manual && e.error.is_some()),
            "manual save failure must surface an error completion: {manual_events:?}"
        );
        thread::sleep(Duration::from_millis(300));
        assert_eq!(
            worker.pass_attempts(),
            2,
            "failed manual rescan must not fall into an immediate auto retry"
        );

        // 3) Blocking #2 regression check: remove the blocker so disk becomes writable again.
        //    Even though the chain tip has NOT changed and all keys are already merged in memory,
        //    `pending_disk_save` MUST trigger a retry after backoff and persist the wallet cleanly.
        fs::remove_dir_all(&wallet_path).unwrap();
        assert!(
            wait_until(Duration::from_secs(10), || {
                worker.status().last_completed_height == Some(3) && !worker.is_in_progress()
            }),
            "worker did not retry and complete pending disk save: {:?}",
            worker.status()
        );

        let reloaded = Wallet::load(&wallet_path, Some(pass.as_str()))
            .expect("wallet must now exist and decrypt cleanly on disk");
        let reloaded_hashes = reloaded.address_hashes().unwrap();
        assert!(reloaded_hashes.contains(&h0));
        assert!(reloaded_hashes.contains(&h2));
        assert!(reloaded_hashes.contains(&h4));

        worker.shutdown();
        ctx.shutdown();
        *active_wallet.lock().unwrap() = None;
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rescan_worker_discovers_coins_past_five_spent_addresses_with_gap_limit_three() {
        let mut params = NetworkParams::for_network(Network::Devnet);
        params.coinbase_maturity = 1;
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let (mut orig, phrase) = Wallet::create_new();
        let burn_addr = [0xEE; 32];

        // Mine 5 consecutive receive addresses (even indices 0, 2, 4, 6, 8) and spend ALL 5 so
        // none of them hold live UTXOs anymore (gap_limit = 3 would stop early without SEEN_ADDRS).
        for idx in (0u32..=8).step_by(2) {
            let rec = orig
                .keys
                .iter()
                .find(|k| k.index == Some(idx))
                .cloned()
                .unwrap_or_else(|| orig.try_next_receive_address().unwrap());
            chain
                .mine_one_block(rec.addr_hash().unwrap(), &mut pow)
                .unwrap();
        }
        chain.mine_one_block(burn_addr, &mut pow).unwrap();

        let to_spend = chain.utxos_for_addresses(&orig.address_hashes().unwrap());
        assert_eq!(to_spend.len(), 5);
        let (tx, _) = orig
            .build_and_sign_tx_coin_control(
                &to_spend,
                scruple::params::ADDR_VERSION_SQISIGN_L1,
                burn_addr,
                None,
                scruple::params::MIN_RELAY_FEE_PER_BYTE,
                None,
                |_| false,
            )
            .unwrap();
        chain.add_to_mempool(tx).unwrap();
        chain.mine_one_block(burn_addr, &mut pow).unwrap();
        assert!(chain
            .utxos_for_addresses(&orig.address_hashes().unwrap())
            .is_empty());

        // Mine 2 more blocks to higher receive indices (10 and 12) beyond the 5-address spent gap.
        let rec10 = orig.try_next_receive_address().unwrap();
        assert_eq!(rec10.index, Some(10));
        let rec12 = orig.try_next_receive_address().unwrap();
        assert_eq!(rec12.index, Some(12));
        chain
            .mine_one_block(rec10.addr_hash().unwrap(), &mut pow)
            .unwrap();
        chain
            .mine_one_block(rec12.addr_hash().unwrap(), &mut pow)
            .unwrap();

        let tmp = std::env::temp_dir().join(format!(
            "scruple_rescan_5_spent_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let wallet_path = tmp.join("recovered.json");
        let recovered = Wallet::from_mnemonic(&phrase, 3).unwrap();
        recovered.save(&wallet_path).unwrap();
        let lock = WalletFileLock::acquire(&wallet_path).unwrap();

        let active_wallet = Arc::new(Mutex::new(Some(ActiveWallet {
            name: "recovered".into(),
            path: wallet_path.clone(),
            encrypted: false,
            passphrase: None,
            wallet: recovered,
            _lock: lock,
        })));
        let ctx = test_ctx(chain);
        let wallet_dirty = Arc::new(AtomicBool::new(false));
        let force_history = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));

        let mut worker = RescanWorker::spawn(
            Arc::clone(&ctx),
            Arc::clone(&active_wallet),
            Arc::clone(&wallet_dirty),
            Arc::clone(&force_history),
            Arc::clone(&stop),
            3,
            1,
        );

        assert!(
            wait_until(Duration::from_secs(30), || {
                let st = worker.status();
                st.last_completed_height == Some(9) && !st.in_progress
            }),
            "production RescanWorker did not discover coins past 5-address spent gap: {:?}",
            worker.status()
        );
        let completions = worker.drain_completions();
        assert_eq!(completions.len(), 1);
        assert_eq!(completions[0].matched_utxos, 2);
        assert_eq!(completions[0].total_balance, 2 * BLOCK_REWARD);
        assert!(!completions[0].is_syncing());
        {
            let guard = active_wallet.lock().unwrap();
            let indices: Vec<Option<u32>> = guard
                .as_ref()
                .unwrap()
                .wallet
                .keys
                .iter()
                .map(|k| k.index)
                .collect();
            assert_eq!(
                indices,
                vec![
                    Some(0),
                    Some(2),
                    Some(4),
                    Some(6),
                    Some(8),
                    Some(10),
                    Some(12),
                    Some(14)
                ],
                "wallet.keys must contain only used addresses + 1 next ready receive address (14)"
            );
        }

        worker.shutdown();
        ctx.shutdown();
        *active_wallet.lock().unwrap() = None;
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn background_rescan_keeps_lookahead_in_memory_and_promotes_only_used_plus_one_next_receive() {
        let mut params = NetworkParams::for_network(Network::Devnet);
        params.coinbase_maturity = 1;
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let (mut pc1, phrase) = Wallet::create_new();
        let burn_addr = [0xDD; 32];
        // Advance chain to height 1 with an unrelated block so background rescan runs on startup.
        chain.mine_one_block(burn_addr, &mut pow).unwrap();

        let tmp = std::env::temp_dir().join(format!(
            "scruple_rescan_mem_only_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let wallet_path = tmp.join("clean.json");
        let w = Wallet::from_mnemonic(&phrase, 1).unwrap();
        w.save(&wallet_path).unwrap();
        let lock = WalletFileLock::acquire(&wallet_path).unwrap();

        let active_wallet = Arc::new(Mutex::new(Some(ActiveWallet {
            name: "clean".into(),
            path: wallet_path.clone(),
            encrypted: false,
            passphrase: None,
            wallet: w,
            _lock: lock,
        })));
        let ctx = test_ctx(chain);
        let wallet_dirty = Arc::new(AtomicBool::new(false));
        let force_history = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));

        let mut worker = RescanWorker::spawn(
            Arc::clone(&ctx),
            Arc::clone(&active_wallet),
            Arc::clone(&wallet_dirty),
            Arc::clone(&force_history),
            Arc::clone(&stop),
            4,
            1,
        );

        // 1) Startup rescan on an unused wallet caches lookahead in memory without bloating
        //    `wallet.keys` or emitting a spurious "discovered +N keys" toast.
        assert!(
            wait_until(Duration::from_secs(20), || {
                let st = worker.status();
                st.last_completed_height == Some(1) && !st.in_progress
            }),
            "startup rescan did not complete: {:?}",
            worker.status()
        );
        assert!(
            worker.drain_completions().is_empty(),
            "unused wallet must not emit spurious auto-discovery notifications"
        );
        {
            let guard = active_wallet.lock().unwrap();
            let indices: Vec<Option<u32>> = guard
                .as_ref()
                .unwrap()
                .wallet
                .keys
                .iter()
                .map(|k| k.index)
                .collect();
            assert_eq!(indices, vec![Some(0)]);
        }
        let cached = worker.cached_lookahead_indices();
        assert!(cached.contains(&2) && cached.contains(&6));
        assert!(cached.contains(&1) && cached.contains(&7));

        // 2) Another device receives on index 6 (skipping unused 2 and 4!) and creates change on
        //    odd index 1 -> worker must promote ONLY 6, 1, and single next ready receive 8!
        let h6 = pc1.derive_key_at(6).unwrap().addr_hash().unwrap();
        let k6 = pc1.derive_key_at(6).unwrap();
        pc1.keys.push(k6);
        {
            let mut c = ctx.chain.lock().unwrap();
            c.mine_one_block(h6, &mut pow).unwrap();
            c.mine_one_block(burn_addr, &mut pow).unwrap();
            let utxos6 = c.utxos_for_addresses(&[h6]);
            let spend_tx = pc1
                .build_and_sign_tx(&utxos6, burn_addr, 30_000_000, 100_000)
                .unwrap();
            c.add_to_mempool(spend_tx).unwrap();
            c.mine_one_block(burn_addr, &mut pow).unwrap();
        }
        assert!(
            wait_until(Duration::from_secs(20), || {
                let st = worker.status();
                st.last_completed_height == Some(4) && !st.in_progress
            }),
            "rescan after sparse receive + change did not complete: {:?}",
            worker.status()
        );
        {
            let guard = active_wallet.lock().unwrap();
            let w = &guard.as_ref().unwrap().wallet;
            let indices: Vec<Option<u32>> = w.keys.iter().map(|k| k.index).collect();
            assert_eq!(
                indices,
                vec![Some(0), Some(1), Some(6), Some(8)],
                "must NOT persist unused interior gaps (2, 4), trailing lookahead (10..14), or unused change (3..9)"
            );
            assert_eq!(w.next_receive_index, 8);
            assert_eq!(w.next_change_index, 3);
        }

        // 3) Later, someone pays the skipped interior gap address #2 -> still watched in memory
        //    and promoted immediately without losing funds!
        let h2 = pc1.derive_key_at(2).unwrap().addr_hash().unwrap();
        {
            let mut c = ctx.chain.lock().unwrap();
            c.mine_one_block(h2, &mut pow).unwrap();
        }
        assert!(
            wait_until(Duration::from_secs(20), || {
                let st = worker.status();
                st.last_completed_height == Some(5) && !st.in_progress
            }),
            "rescan after interior gap payment did not complete: {:?}",
            worker.status()
        );
        {
            let guard = active_wallet.lock().unwrap();
            let indices: Vec<Option<u32>> = guard
                .as_ref()
                .unwrap()
                .wallet
                .keys
                .iter()
                .map(|k| k.index)
                .collect();
            assert_eq!(indices, vec![Some(0), Some(1), Some(2), Some(6), Some(8)]);
        }

        worker.shutdown();
        ctx.shutdown();
        *active_wallet.lock().unwrap() = None;
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn background_rescan_prunes_legacy_persisted_lookahead_tail_preserving_user_and_labeled_keys() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let (orig, phrase) = Wallet::create_new();
        let h0 = orig.keys[0].addr_hash().unwrap();
        chain.mine_one_block(h0, &mut pow).unwrap();

        // Simulate a legacy PR #71 wallet where:
        // - #0 is used, #2 is ready, #4 was explicitly user-derived (`next_receive_index = 6`)
        // - #6, #8, #10, #12, #14 (even) and #1, #3, #5, #7 (odd) were dumped by old rescan
        // - #10 has a user label ("Reserved for Alice") and MUST be preserved!
        let mut polluted = Wallet::from_mnemonic(&phrase, 1).unwrap();
        let mut extra = Vec::new();
        for idx in [1u32, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14] {
            extra.push(orig.derive_key_at(idx).unwrap());
        }
        let addr10 = orig.derive_key_at(10).unwrap().address.clone();
        polluted.set_label(addr10, "Reserved for Alice");
        polluted.next_receive_index = 6; // #0, #2, #4 are explicitly < next_receive_index
        polluted.next_change_index = 1; // all odd keys >= 1 are unrequested lookahead
        polluted
            .merge_discovered_hd_keys(extra, Some(0), None)
            .unwrap();
        assert_eq!(polluted.keys.len(), 12);

        let tmp = std::env::temp_dir().join(format!(
            "scruple_rescan_prune_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let wallet_path = tmp.join("polluted.json");
        polluted.save(&wallet_path).unwrap();
        let lock = WalletFileLock::acquire(&wallet_path).unwrap();

        let active_wallet = Arc::new(Mutex::new(Some(ActiveWallet {
            name: "polluted".into(),
            path: wallet_path.clone(),
            encrypted: false,
            passphrase: None,
            wallet: polluted,
            _lock: lock,
        })));
        let ctx = test_ctx(chain);
        let wallet_dirty = Arc::new(AtomicBool::new(false));
        let force_history = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));

        let mut worker = RescanWorker::spawn(
            Arc::clone(&ctx),
            Arc::clone(&active_wallet),
            Arc::clone(&wallet_dirty),
            Arc::clone(&force_history),
            Arc::clone(&stop),
            3,
            1,
        );

        assert!(
            wait_until(Duration::from_secs(20), || {
                let st = worker.status();
                st.last_completed_height == Some(1) && !st.in_progress
            }),
            "cleanup rescan did not complete: {:?}",
            worker.status()
        );

        // Disk wallet must now contain ONLY #0 (used), #2 (next ready), #4 (explicitly < next_recv),
        // and #10 (labeled) — all unrequested trailing even (#6, #8, #12, #14) & odd (#1, #3, #5, #7)
        // keys were moved into the in-memory lookahead cache!
        let reloaded = Wallet::load(&wallet_path, None).unwrap();
        let indices: Vec<Option<u32>> = reloaded.keys.iter().map(|k| k.index).collect();
        assert_eq!(indices, vec![Some(0), Some(2), Some(4), Some(10)]);
        assert_eq!(reloaded.next_receive_index, 6);
        assert_eq!(reloaded.next_change_index, 1);

        // Paying one of the pruned keys (#8) later MUST still be detected from the in-memory cache!
        let h8 = orig.derive_key_at(8).unwrap().addr_hash().unwrap();
        {
            let mut c = ctx.chain.lock().unwrap();
            c.mine_one_block(h8, &mut pow).unwrap();
        }
        assert!(
            wait_until(Duration::from_secs(20), || {
                let st = worker.status();
                st.last_completed_height == Some(2) && !st.in_progress
            }),
            "rescan after paying pruned key #8 did not complete: {:?}",
            worker.status()
        );
        let reloaded2 = Wallet::load(&wallet_path, None).unwrap();
        let indices2: Vec<Option<u32>> = reloaded2.keys.iter().map(|k| k.index).collect();
        // #8 (now used) + #10 (already present, labeled & unused above #8 -> satisfies next ready!)
        assert_eq!(indices2, vec![Some(0), Some(2), Some(4), Some(8), Some(10)]);

        worker.shutdown();
        ctx.shutdown();
        *active_wallet.lock().unwrap() = None;
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rescan_promotes_exact_next_ready_receive_even_when_higher_labeled_key_exists() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let (orig, phrase) = Wallet::create_new();
        let h0 = orig.keys[0].addr_hash().unwrap();
        let h2 = orig.derive_key_at(2).unwrap().addr_hash().unwrap();
        chain.mine_one_block(h0, &mut pow).unwrap();

        // Repro: wallet has #0 used, #2 ready, old lookahead #4..#14, #10 labeled "Reserved for Alice",
        // and `next_receive_index = 2`.
        let mut polluted = Wallet::from_mnemonic(&phrase, 1).unwrap();
        let extra: Vec<KeyRecord> = [2u32, 4, 6, 8, 10, 12, 14]
            .into_iter()
            .map(|idx| orig.derive_key_at(idx).unwrap())
            .collect();
        let addr10 = orig.derive_key_at(10).unwrap().address.clone();
        polluted.set_label(addr10, "Reserved for Alice");
        polluted.next_receive_index = 2;
        polluted.next_change_index = 1;
        polluted
            .merge_discovered_hd_keys(extra, Some(0), None)
            .unwrap();

        let tmp = std::env::temp_dir().join(format!(
            "scruple_rescan_exact_next_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let wallet_path = tmp.join("exact_next.json");
        polluted.save(&wallet_path).unwrap();
        let lock = WalletFileLock::acquire(&wallet_path).unwrap();

        let active_wallet = Arc::new(Mutex::new(Some(ActiveWallet {
            name: "exact_next".into(),
            path: wallet_path.clone(),
            encrypted: false,
            passphrase: None,
            wallet: polluted,
            _lock: lock,
        })));
        let ctx = test_ctx(chain);
        let wallet_dirty = Arc::new(AtomicBool::new(false));
        let force_history = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));

        let mut worker = RescanWorker::spawn(
            Arc::clone(&ctx),
            Arc::clone(&active_wallet),
            Arc::clone(&wallet_dirty),
            Arc::clone(&force_history),
            Arc::clone(&stop),
            3,
            1,
        );

        // 1) Initial synced rescan prunes #4, #6, #8, #12, #14 into LookaheadCache while keeping
        //    #0 (used), #2 (next_ready_even), and #10 (labeled).
        assert!(
            wait_until(Duration::from_secs(20), || {
                let st = worker.status();
                st.last_completed_height == Some(1) && !st.in_progress
            }),
            "initial prune rescan did not complete: {:?}",
            worker.status()
        );
        {
            let guard = active_wallet.lock().unwrap();
            let indices: Vec<Option<u32>> = guard
                .as_ref()
                .unwrap()
                .wallet
                .keys
                .iter()
                .map(|k| k.index)
                .collect();
            assert_eq!(indices, vec![Some(0), Some(2), Some(10)]);
        }
        assert!(worker.cached_lookahead_indices().contains(&4));

        // 2) Now #2 gets paid -> highest_used_even = 2, next_ready_even = 4.
        //    Preserved labeled #10 MUST NOT suppress promotion of exact next index #4!
        {
            let mut c = ctx.chain.lock().unwrap();
            c.mine_one_block(h2, &mut pow).unwrap();
        }
        assert!(
            wait_until(Duration::from_secs(20), || {
                let st = worker.status();
                st.last_completed_height == Some(2) && !st.in_progress
            }),
            "post-payment rescan did not complete: {:?}",
            worker.status()
        );
        let reloaded = Wallet::load(&wallet_path, None).unwrap();
        let indices_after: Vec<Option<u32>> = reloaded.keys.iter().map(|k| k.index).collect();
        assert_eq!(
            indices_after,
            vec![Some(0), Some(2), Some(4), Some(10)],
            "higher labeled key #10 must not prevent promoting exact next_ready_even (#4)"
        );

        worker.shutdown();
        ctx.shutdown();
        *active_wallet.lock().unwrap() = None;
        let _ = fs::remove_dir_all(&tmp);
    }
}

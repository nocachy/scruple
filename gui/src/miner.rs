use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use scruple::crypto::{format_address_bech32m, Hash32};
use scruple::p2p::NodeContext;
use scruple::params::{Network, NetworkParams, ADDR_VERSION_SQISIGN_L1};
use scruple::pool::{
    run_pool_miner_with_telemetry, validate_pool_url, PoolLiveTelemetry, PoolMineConfig,
    PoolStatusSnapshot,
};
use scruple::pow::{RandomXMiner, RandomXMode};
use serde::{Deserialize, Serialize};

use crate::power::ActivityGuard;
use crate::wallet_store::{
    resolve_unused_mining_address, rotate_mining_address_after_block, ActiveWallet,
};

const POOLS_FILENAME: &str = "pools.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavedPoolEntry {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub worker: String,
    #[serde(default)]
    pub custom_address: String,
}

/// Load saved pools from `pools.json`, returning `(entries, file_existed)`.
///
/// Distinguishing a missing `pools.json` (first launch) from an existing file (including an
/// intentionally emptied `[]`) lets the GUI prepopulate decentralized pools on first run without
/// overwriting or resurrecting profiles the user explicitly removed.
pub fn load_saved_pools_with_origin(data_dir: &Path) -> (Vec<SavedPoolEntry>, bool) {
    let path = data_dir.join(POOLS_FILENAME);
    let file_existed = path.exists();
    let parsed = match fs::read_to_string(&path) {
        Ok(raw) => serde_json::from_str::<Vec<SavedPoolEntry>>(&raw).unwrap_or_default(),
        Err(_) => Vec::new(),
    };
    let entries = parsed
        .into_iter()
        .filter_map(|mut entry| match validate_pool_url(&entry.url) {
            Ok(normalized) => {
                entry.url = normalized;
                Some(entry)
            }
            Err(e) => {
                eprintln!(
                    "[gui] ignoring saved pool with invalid URL: {}",
                    scruple::pool::sanitize_pool_display_str(&e, 160)
                );
                None
            }
        })
        .collect();
    (entries, file_existed)
}

/// Load saved pools from `pools.json`, dropping any entry whose URL fails
/// [`validate_pool_url`] (e.g. hand-edited `http://` or malformed URLs), so every
/// loaded entry is a normalized `ws://`/`wss://` URL that the plaintext-warning and
/// miner paths agree on.
#[cfg(test)]
pub fn load_saved_pools(data_dir: &Path) -> Vec<SavedPoolEntry> {
    load_saved_pools_with_origin(data_dir).0
}

pub fn save_pools_atomic(data_dir: &Path, pools: &[SavedPoolEntry]) -> Result<(), String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("create data dir failed: {e}"))?;
    let path = data_dir.join(POOLS_FILENAME);
    let tmp = data_dir.join(format!("{POOLS_FILENAME}.tmp"));
    let json =
        serde_json::to_string_pretty(pools).map_err(|e| format!("serialize pools failed: {e}"))?;
    fs::write(&tmp, json).map_err(|e| format!("write pools failed: {e}"))?;
    fs::rename(&tmp, &path).map_err(|e| format!("save pools failed: {e}"))?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct ActivePayoutInfo {
    pub hd_index: Option<u32>,
    pub address: String,
}

pub struct MinerControl {
    pub running: AtomicBool,
    pub pool_active: AtomicBool,
    pub single_running: AtomicBool,
    pub single_cancel: Arc<AtomicBool>,
    pub hashrate: AtomicU64,
    pub blocks_found: AtomicU64,
    pub total_hashes: AtomicU64,
    pub best_difficulty: Arc<AtomicU64>,
    pub initializing_dataset: AtomicBool,
    pub pool_telemetry: Mutex<Option<Arc<PoolLiveTelemetry>>>,
    active_payout: Mutex<Option<ActivePayoutInfo>>,
    last_event: Mutex<Option<(bool, String)>>,
}

impl MinerControl {
    pub fn new() -> Self {
        Self {
            running: AtomicBool::new(false),
            pool_active: AtomicBool::new(false),
            single_running: AtomicBool::new(false),
            single_cancel: Arc::new(AtomicBool::new(false)),
            hashrate: AtomicU64::new(0),
            blocks_found: AtomicU64::new(0),
            total_hashes: AtomicU64::new(0),
            best_difficulty: Arc::new(AtomicU64::new(0)),
            initializing_dataset: AtomicBool::new(false),
            pool_telemetry: Mutex::new(None),
            active_payout: Mutex::new(None),
            last_event: Mutex::new(None),
        }
    }

    pub fn pool_snapshot(&self) -> Option<PoolStatusSnapshot> {
        let guard = self.pool_telemetry.lock().unwrap();
        guard.as_ref().map(|t| t.snapshot())
    }

    pub fn set_active_payout(&self, hd_index: Option<u32>, address: String) {
        *self.active_payout.lock().unwrap() = Some(ActivePayoutInfo { hd_index, address });
    }

    pub fn clear_active_payout(&self) {
        *self.active_payout.lock().unwrap() = None;
    }

    pub fn active_payout(&self) -> Option<ActivePayoutInfo> {
        self.active_payout.lock().unwrap().clone()
    }

    pub fn push_event(&self, is_err: bool, msg: impl Into<String>) {
        *self.last_event.lock().unwrap() = Some((is_err, msg.into()));
    }

    pub fn take_event(&self) -> Option<(bool, String)> {
        self.last_event.lock().unwrap().take()
    }
}

/// Returns `true` if `hash` is already known used in `known_used`, live UTXOs, persistent
/// ever-seen confirmed outputs (`SEEN_ADDRS_TABLE`), or mempool outputs.
pub fn is_addr_used_on_node(
    ctx: &NodeContext,
    known_used: &HashSet<Hash32>,
    hash: &Hash32,
) -> bool {
    if known_used.contains(hash) {
        return true;
    }
    let chain = ctx.chain.lock().unwrap();
    if !chain.utxos_for_addresses(&[*hash]).is_empty() || !chain.seen_addresses(&[*hash]).is_empty()
    {
        return true;
    }
    chain
        .mempool_txs()
        .iter()
        .any(|tx| tx.outputs.iter().any(|o| o.addr_hash == *hash))
}

/// Resolve the active unused even receive address for mining, persisting the wallet only if a
/// brand-new key had to be derived. Never burns unused addresses across restarts or stale refreshes.
pub fn prepare_mining_payout(
    ctx: &NodeContext,
    active_wallet: &Arc<Mutex<Option<ActiveWallet>>>,
    known_used: &HashSet<Hash32>,
) -> Result<(Option<u32>, String, Hash32), String> {
    let network = ctx.chain.lock().unwrap().params.network;
    let mut guard = active_wallet.lock().unwrap();
    let aw = guard
        .as_mut()
        .ok_or_else(|| "Open or unlock a wallet before mining.".to_string())?;
    let (rec, derived) = resolve_unused_mining_address(&mut aw.wallet, |h| {
        is_addr_used_on_node(ctx, known_used, h)
    })?;
    if derived {
        aw.save_locked()?;
    }
    let hash = rec.addr_hash().map_err(|e| e.to_string())?;
    let bech32m = format_address_bech32m(network, ADDR_VERSION_SQISIGN_L1, &hash);
    Ok((rec.index, bech32m, hash))
}

/// Called strictly AFTER a mined block is accepted into `ChainState`:
/// 1. Auto-labels the mined receive address & coinbase outpoint (`<height>:0:0`) if unlabeled.
/// 2. Rotates to the next unused even receive address (`try_next_unused_receive_address`).
/// 3. Persists the wallet to disk (respecting encrypted passphrase via `save_locked`).
pub fn on_mined_block_accepted(
    ctx: &NodeContext,
    active_wallet: &Arc<Mutex<Option<ActiveWallet>>>,
    known_used: &HashSet<Hash32>,
    mined_addr: &str,
    mined_height: u64,
) -> Result<(Option<u32>, String, Hash32), String> {
    let network = ctx.chain.lock().unwrap().params.network;
    let mut guard = active_wallet.lock().unwrap();
    let aw = guard
        .as_mut()
        .ok_or_else(|| "Wallet closed while rotating mining payout address.".to_string())?;
    let next_rec =
        rotate_mining_address_after_block(&mut aw.wallet, mined_addr, mined_height, |h| {
            is_addr_used_on_node(ctx, known_used, h)
        })?;
    aw.save_locked()?;
    let next_hash = next_rec.addr_hash().map_err(|e| e.to_string())?;
    let bech32m = format_address_bech32m(network, ADDR_VERSION_SQISIGN_L1, &next_hash);
    Ok((next_rec.index, bech32m, next_hash))
}

/// Spawn the continuous background RandomX solo miner thread with per-block payout rotation.
///
/// Resolves the initial unused receive payout address inside the worker thread so the egui UI
/// thread never blocks on `ctx.chain.lock()`.
pub fn spawn_continuous_miner(
    ctx: Arc<NodeContext>,
    active_wallet: Arc<Mutex<Option<ActiveWallet>>>,
    miner_ctrl: Arc<MinerControl>,
    wallet_dirty: Arc<AtomicBool>,
    mut known_used: HashSet<Hash32>,
    settings: MinerSettings,
) -> JoinHandle<()> {
    let MinerSettings {
        threads,
        full_mem,
        idle,
    } = settings;
    let mode = if full_mem {
        RandomXMode::FullMemory
    } else {
        RandomXMode::Light
    };
    miner_ctrl.total_hashes.store(0, Ordering::Relaxed);

    thread::spawn(move || {
        // Hold macOS App Nap & idle-system-sleep inhibition for the entire
        // lifetime of the mining worker so background mining never stalls.
        let _activity_guard = ActivityGuard::begin_mining();

        let initial_payout = match prepare_mining_payout(&ctx, &active_wallet, &known_used) {
            Ok(p) => p,
            Err(e) => {
                miner_ctrl.push_event(true, e);
                miner_ctrl.running.store(false, Ordering::SeqCst);
                miner_ctrl.clear_active_payout();
                return;
            }
        };
        let (initial_idx, mut cur_addr, mut cur_hash) = initial_payout;
        miner_ctrl.set_active_payout(initial_idx, cur_addr.clone());
        wallet_dirty.store(true, Ordering::Release);

        let mut rx_miner = RandomXMiner::new(mode);
        rx_miner.set_idle_gate(idle.map(scruple::idle::IdleGate::start));
        let hash_counter = Arc::new(AtomicU64::new(0));

        // Background hashrate sampler (updates every second while mining).
        let sampler_handle = {
            let ctrl = Arc::clone(&miner_ctrl);
            let hc = Arc::clone(&hash_counter);
            thread::spawn(move || {
                let mut last_hashes = 0u64;
                let mut last_tick = Instant::now();
                while ctrl.running.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(250));
                    let elapsed = last_tick.elapsed();
                    if elapsed >= Duration::from_secs(1) {
                        let now_hashes = hc.load(Ordering::Relaxed);
                        let delta = now_hashes.saturating_sub(last_hashes);
                        let hps = (delta as f64 / elapsed.as_secs_f64()) as u64;
                        ctrl.hashrate.store(hps, Ordering::Relaxed);
                        ctrl.total_hashes.store(now_hashes, Ordering::Relaxed);
                        last_hashes = now_hashes;
                        last_tick = Instant::now();
                    }
                }
                ctrl.hashrate.store(0, Ordering::Relaxed);
            })
        };

        while miner_ctrl.running.load(Ordering::Relaxed) {
            let (mut block, seed, _h) = {
                let chain = ctx.chain.lock().unwrap();
                chain.build_block_template(cur_hash)
            };
            let tip_at_start = block.header.prev_hash;

            if full_mem {
                miner_ctrl
                    .initializing_dataset
                    .store(true, Ordering::Relaxed);
            }
            if rx_miner.ensure_seed(seed).is_err() {
                miner_ctrl
                    .initializing_dataset
                    .store(false, Ordering::Relaxed);
                thread::sleep(Duration::from_secs(1));
                continue;
            }
            miner_ctrl
                .initializing_dataset
                .store(false, Ordering::Relaxed);

            // Per-template cancel flag triggered either by Stop button or when tip changes.
            let template_cancel = Arc::new(AtomicBool::new(false));
            let watcher_done = Arc::new(AtomicBool::new(false));
            let watcher_handle = {
                let cancel_w = Arc::clone(&template_cancel);
                let done_w = Arc::clone(&watcher_done);
                let ctrl_w = Arc::clone(&miner_ctrl);
                let ctx_w = Arc::clone(&ctx);
                thread::spawn(move || {
                    while !done_w.load(Ordering::Relaxed) {
                        if !ctrl_w.running.load(Ordering::Relaxed) {
                            cancel_w.store(true, Ordering::SeqCst);
                            break;
                        }
                        if let Ok(c) = ctx_w.chain.try_lock() {
                            if c.tip_hash() != tip_at_start {
                                cancel_w.store(true, Ordering::SeqCst);
                                break;
                            }
                        }
                        thread::sleep(Duration::from_millis(200));
                    }
                })
            };

            // Randomize the 64-bit starting nonce per template so LAN miners sharing this node
            // never duplicate work with the GUI miner.
            block.header.nonce = scruple::pow::random_start_nonce();

            let solved = rx_miner.mine_header(
                seed,
                block.header.clone(),
                threads,
                Arc::clone(&template_cancel),
                Arc::clone(&hash_counter),
            );
            watcher_done.store(true, Ordering::SeqCst);
            let _ = watcher_handle.join();

            if let Ok(Some((hdr, _hash))) = solved {
                block.header = hdr;
                if let Ok((accepted_h, became_tip)) = ctx.add_block_validated(block.clone()) {
                    miner_ctrl.blocks_found.fetch_add(1, Ordering::Relaxed);
                    if became_tip {
                        ctx.broadcast_block(&block);
                    }
                    known_used.insert(cur_hash);
                    match on_mined_block_accepted(
                        &ctx,
                        &active_wallet,
                        &known_used,
                        &cur_addr,
                        accepted_h,
                    ) {
                        Ok((next_idx, next_addr, next_hash)) => {
                            let idx_tag = next_idx
                                .map(|i| format!("[{i}]"))
                                .unwrap_or_else(|| "[non-HD]".into());
                            miner_ctrl.push_event(
                                false,
                                format!(
                                    "Mined block #{accepted_h}! Rotated next payout -> {idx_tag} {next_addr}"
                                ),
                            );
                            cur_addr = next_addr.clone();
                            cur_hash = next_hash;
                            miner_ctrl.set_active_payout(next_idx, cur_addr.clone());
                            wallet_dirty.store(true, Ordering::Release);
                        }
                        Err(e) => {
                            wallet_dirty.store(true, Ordering::Release);
                            miner_ctrl.push_event(
                                true,
                                format!(
                                    "Mined block #{accepted_h}, but payout rotation failed: {e}"
                                ),
                            );
                            miner_ctrl.running.store(false, Ordering::SeqCst);
                            break;
                        }
                    }
                }
            }
        }

        let _ = sampler_handle.join();
        miner_ctrl
            .initializing_dataset
            .store(false, Ordering::Relaxed);
        miner_ctrl.hashrate.store(0, Ordering::Relaxed);
        miner_ctrl.clear_active_payout();
    })
}

/// Spawn a one-shot single-block RandomX miner thread that rotates to the next unused even
/// receive address immediately after the mined block is accepted (and never burns addresses if
/// cancelled before finding a block).
///
/// Resolves the initial unused receive payout address inside the worker thread so the egui UI
/// thread never blocks on `ctx.chain.lock()`.
pub fn spawn_single_block_miner(
    ctx: Arc<NodeContext>,
    active_wallet: Arc<Mutex<Option<ActiveWallet>>>,
    miner_ctrl: Arc<MinerControl>,
    wallet_dirty: Arc<AtomicBool>,
    mut known_used: HashSet<Hash32>,
    settings: MinerSettings,
) -> JoinHandle<()> {
    let MinerSettings {
        threads,
        full_mem,
        idle,
    } = settings;
    thread::spawn(move || {
        // Hold macOS App Nap & idle-system-sleep inhibition for the entire
        // lifetime of the single-block mine.
        let _activity_guard = ActivityGuard::begin_mining();

        let initial_payout = match prepare_mining_payout(&ctx, &active_wallet, &known_used) {
            Ok(p) => p,
            Err(e) => {
                miner_ctrl.push_event(true, e);
                miner_ctrl.clear_active_payout();
                miner_ctrl.single_running.store(false, Ordering::SeqCst);
                return;
            }
        };
        let (initial_idx, cur_addr, cur_hash) = initial_payout;
        miner_ctrl.set_active_payout(initial_idx, cur_addr.clone());
        wallet_dirty.store(true, Ordering::Release);

        let mode = if full_mem {
            RandomXMode::FullMemory
        } else {
            RandomXMode::Light
        };
        let mut rx = RandomXMiner::new(mode);
        rx.set_idle_gate(idle.map(scruple::idle::IdleGate::start));
        let counter = Arc::new(AtomicU64::new(0));

        while !miner_ctrl.single_cancel.load(Ordering::Relaxed) {
            let (mut block, seed, _h) = ctx.chain.lock().unwrap().build_block_template(cur_hash);
            let tip_at_start = block.header.prev_hash;

            if full_mem {
                miner_ctrl
                    .initializing_dataset
                    .store(true, Ordering::Relaxed);
            }
            if rx.ensure_seed(seed).is_err() {
                miner_ctrl
                    .initializing_dataset
                    .store(false, Ordering::Relaxed);
                miner_ctrl.push_event(true, "RandomX initialization failed while mining 1 block.");
                break;
            }
            miner_ctrl
                .initializing_dataset
                .store(false, Ordering::Relaxed);

            let template_cancel = Arc::new(AtomicBool::new(false));
            let watcher_done = Arc::new(AtomicBool::new(false));
            let watcher_handle = {
                let cancel_w = Arc::clone(&template_cancel);
                let done_w = Arc::clone(&watcher_done);
                let single_cancel_w = Arc::clone(&miner_ctrl.single_cancel);
                let ctx_w = Arc::clone(&ctx);
                thread::spawn(move || {
                    while !done_w.load(Ordering::Relaxed) {
                        if single_cancel_w.load(Ordering::Relaxed) {
                            cancel_w.store(true, Ordering::SeqCst);
                            break;
                        }
                        if let Ok(c) = ctx_w.chain.try_lock() {
                            if c.tip_hash() != tip_at_start {
                                cancel_w.store(true, Ordering::SeqCst);
                                break;
                            }
                        }
                        thread::sleep(Duration::from_millis(200));
                    }
                })
            };

            block.header.nonce = scruple::pow::random_start_nonce();

            let solved = rx.mine_header(
                seed,
                block.header.clone(),
                threads,
                Arc::clone(&template_cancel),
                Arc::clone(&counter),
            );
            watcher_done.store(true, Ordering::SeqCst);
            let _ = watcher_handle.join();

            if let Ok(Some((hdr, _hash))) = solved {
                block.header = hdr;
                if let Ok((accepted_h, became_tip)) = ctx.add_block_validated(block.clone()) {
                    miner_ctrl.blocks_found.fetch_add(1, Ordering::Relaxed);
                    if became_tip {
                        ctx.broadcast_block(&block);
                    }
                    known_used.insert(cur_hash);
                    match on_mined_block_accepted(
                        &ctx,
                        &active_wallet,
                        &known_used,
                        &cur_addr,
                        accepted_h,
                    ) {
                        Ok((next_idx, next_addr, _next_hash)) => {
                            let idx_tag = next_idx
                                .map(|i| format!("[{i}]"))
                                .unwrap_or_else(|| "[non-HD]".into());
                            miner_ctrl.set_active_payout(next_idx, next_addr.clone());
                            miner_ctrl.push_event(
                                false,
                                format!(
                                    "Mined block #{accepted_h}! Next payout address -> {idx_tag} {next_addr}"
                                ),
                            );
                        }
                        Err(e) => {
                            miner_ctrl.push_event(
                                true,
                                format!(
                                    "Mined block #{accepted_h}, but payout rotation failed: {e}"
                                ),
                            );
                        }
                    }
                    wallet_dirty.store(true, Ordering::Release);
                    break;
                }
            }
        }

        miner_ctrl
            .initializing_dataset
            .store(false, Ordering::Relaxed);
        miner_ctrl.clear_active_payout();
        miner_ctrl.single_running.store(false, Ordering::SeqCst);
    })
}

#[derive(Debug, Clone, Copy)]
pub struct MinerSettings {
    pub threads: usize,
    pub full_mem: bool,
    pub idle: Option<scruple::idle::IdleConfig>,
}

/// Spawn a pooled RandomX miner worker connected to an external `scruple-pool-v1` server (`ws://` / `wss://`).
pub fn spawn_gui_pool_miner(
    pool_url: String,
    reward_address: String,
    worker_name: String,
    network: Network,
    miner_ctrl: Arc<MinerControl>,
    settings: MinerSettings,
) -> JoinHandle<()> {
    let MinerSettings {
        threads,
        full_mem,
        idle,
    } = settings;
    miner_ctrl.total_hashes.store(0, Ordering::Relaxed);
    miner_ctrl.best_difficulty.store(0, Ordering::Relaxed);
    miner_ctrl.pool_active.store(true, Ordering::SeqCst);
    miner_ctrl.set_active_payout(None, reward_address.clone());

    let tel = Arc::new(PoolLiveTelemetry::new(pool_url.clone()));
    *miner_ctrl.pool_telemetry.lock().unwrap() = Some(Arc::clone(&tel));

    thread::spawn(move || {
        let _activity_guard = ActivityGuard::begin_mining();

        if let Err(e) = validate_pool_url(&pool_url) {
            miner_ctrl.push_event(true, e);
            miner_ctrl.running.store(false, Ordering::SeqCst);
            miner_ctrl.pool_active.store(false, Ordering::SeqCst);
            miner_ctrl.clear_active_payout();
            return;
        }

        let stop = Arc::new(AtomicBool::new(false));
        let tel_bridge = Arc::clone(&tel);
        let ctrl_bridge = Arc::clone(&miner_ctrl);
        let stop_bridge = Arc::clone(&stop);
        let bridge_handle = thread::spawn(move || {
            let mut last_blocks = 0u64;
            while ctrl_bridge.running.load(Ordering::Relaxed)
                && !stop_bridge.load(Ordering::Relaxed)
            {
                ctrl_bridge.hashrate.store(
                    tel_bridge.hashrate.load(Ordering::Relaxed),
                    Ordering::Relaxed,
                );
                ctrl_bridge.total_hashes.store(
                    tel_bridge.total_hashes.load(Ordering::Relaxed),
                    Ordering::Relaxed,
                );
                ctrl_bridge.best_difficulty.fetch_max(
                    tel_bridge.best_difficulty.load(Ordering::Relaxed),
                    Ordering::Relaxed,
                );
                ctrl_bridge.initializing_dataset.store(
                    tel_bridge.initializing_dataset.load(Ordering::Relaxed),
                    Ordering::Relaxed,
                );
                let snap = tel_bridge.snapshot();
                if snap.blocks_found > last_blocks {
                    last_blocks = snap.blocks_found;
                    let maturity = if snap.maturity > 0 {
                        snap.maturity
                    } else {
                        NetworkParams::for_network(network).coinbase_maturity
                    };
                    ctrl_bridge.push_event(
                        false,
                        format!(
                            "Pool `{}` found a block! Shares credited toward next {maturity}-block payout.",
                            if snap.pool_name.is_empty() {
                                &snap.pool_url
                            } else {
                                &snap.pool_name
                            }
                        ),
                    );
                }
                thread::sleep(Duration::from_millis(200));
            }
            stop_bridge.store(true, Ordering::SeqCst);
        });

        let cfg = PoolMineConfig::new(pool_url, reward_address, worker_name, threads, full_mem)
            .with_network(network)
            .with_idle(idle);
        if let Err(e) = run_pool_miner_with_telemetry(&cfg, Arc::clone(&stop), Arc::clone(&tel)) {
            miner_ctrl.push_event(true, format!("Pool miner error: {e}"));
        }

        stop.store(true, Ordering::SeqCst);
        let _ = bridge_handle.join();
        miner_ctrl
            .initializing_dataset
            .store(false, Ordering::Relaxed);
        miner_ctrl.hashrate.store(0, Ordering::Relaxed);
        miner_ctrl.running.store(false, Ordering::SeqCst);
        miner_ctrl.pool_active.store(false, Ordering::SeqCst);
        miner_ctrl.clear_active_payout();
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use scruple::chain::ChainState;
    use scruple::crypto::format_address_bech32m;
    use scruple::p2p::NodeContextConfig;
    use scruple::params::{Network, NetworkParams, ADDR_VERSION_SQISIGN_L1};

    use crate::wallet_store::{create_wallet_locked, delete_wallet_files, open_wallet_locked};

    fn temp_dir(tag: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        dir.push(format!("scruple_gui_miner_{tag}_{pid}_{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn embedded_miner_rotates_address_per_found_block_and_persists_wallet() {
        let dir = temp_dir("rotate_e2e");
        let (wallet, _mnem, path, lock) =
            create_wallet_locked(&dir, "solo", None).expect("create wallet");
        let hash0 = wallet.keys[0].addr_hash().unwrap();
        let addr0_bech32m =
            format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &hash0);
        let active_wallet = Arc::new(Mutex::new(Some(ActiveWallet {
            name: "solo".into(),
            path: path.clone(),
            encrypted: false,
            passphrase: None,
            wallet,
            _lock: lock,
        })));

        let params = NetworkParams::for_network(Network::Devnet);
        let chain = ChainState::new_in_memory(params);
        let ctx = NodeContext::new_with_config(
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
        );
        let miner_ctrl = Arc::new(MinerControl::new());
        let wallet_dirty = Arc::new(AtomicBool::new(false));
        let empty_used: HashSet<Hash32> = HashSet::new();

        // Mine 3 blocks via single-block miner: each block must pay out to a fresh even address
        // (indices 0, 2, 4), leaving index 6 persisted as the next unused address.
        let mut expected_payouts = Vec::new();
        for expected_idx in [0u32, 2u32, 4u32] {
            let payout = prepare_mining_payout(&ctx, &active_wallet, &empty_used).unwrap();
            assert_eq!(payout.0, Some(expected_idx));
            expected_payouts.push(payout.1.clone());

            miner_ctrl.single_cancel.store(false, Ordering::SeqCst);
            miner_ctrl.single_running.store(true, Ordering::SeqCst);
            let h = spawn_single_block_miner(
                Arc::clone(&ctx),
                Arc::clone(&active_wallet),
                Arc::clone(&miner_ctrl),
                Arc::clone(&wallet_dirty),
                empty_used.clone(),
                MinerSettings {
                    threads: 1,
                    full_mem: false,
                    idle: None,
                },
            );
            h.join().unwrap();
            assert!(
                miner_ctrl.active_payout().is_none(),
                "active_payout must be cleared once single-block miner exits"
            );
        }

        assert_eq!(expected_payouts[0], addr0_bech32m);
        assert!(expected_payouts.iter().all(|a| a.starts_with("dxsl1p")));
        let uniq: HashSet<&String> = expected_payouts.iter().collect();
        assert_eq!(
            uniq.len(),
            3,
            "every mined block must use a distinct receive address"
        );

        // Verify on-chain coinbase outputs match indices 0, 2, 4.
        {
            let c = ctx.chain.lock().unwrap();
            assert_eq!(c.height(), 3);
            for h in 1..=3u64 {
                let b = c.get_block_by_height(h).unwrap();
                let out = &b.transactions[0].outputs[0];
                let paid =
                    format_address_bech32m(Network::Devnet, out.addr_version, &out.addr_hash);
                assert_eq!(paid, expected_payouts[(h - 1) as usize]);
            }
        }

        // Next prepared payout before mining block 4 must be index 6, and cancelling before
        // finding a block must NOT burn index 6!
        let payout6 = prepare_mining_payout(&ctx, &active_wallet, &empty_used).unwrap();
        assert_eq!(payout6.0, Some(6));
        miner_ctrl.single_cancel.store(true, Ordering::SeqCst);
        miner_ctrl.single_running.store(true, Ordering::SeqCst);
        let cancelled = spawn_single_block_miner(
            Arc::clone(&ctx),
            Arc::clone(&active_wallet),
            Arc::clone(&miner_ctrl),
            Arc::clone(&wallet_dirty),
            empty_used.clone(),
            MinerSettings {
                threads: 1,
                full_mem: false,
                idle: None,
            },
        );
        cancelled.join().unwrap();
        assert!(miner_ctrl.active_payout().is_none());
        let payout6_again = prepare_mining_payout(&ctx, &active_wallet, &empty_used).unwrap();
        assert_eq!(
            payout6_again.1, payout6.1,
            "cancelled mine must not burn unused payout address"
        );

        // Verify persistence on disk: drop ActiveWallet, reopen from disk, verify labels & index 6.
        *active_wallet.lock().unwrap() = None;
        let (reloaded, _, lock2) = open_wallet_locked(&path, None).unwrap();
        assert_eq!(
            crate::lookup_address_label(&reloaded.labels, Network::Devnet, &expected_payouts[0]),
            Some("Mined block #1")
        );
        assert_eq!(
            crate::lookup_address_label(&reloaded.labels, Network::Devnet, &expected_payouts[1]),
            Some("Mined block #2")
        );
        assert_eq!(
            crate::lookup_address_label(&reloaded.labels, Network::Devnet, &expected_payouts[2]),
            Some("Mined block #3")
        );
        assert!(reloaded.keys.iter().any(|k| k.index == Some(6)));
        drop(lock2);

        ctx.shutdown();
        let _ = delete_wallet_files(&path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn saved_pools_roundtrip_and_early_error_exit_does_not_deadlock() {
        let dir = temp_dir("pools_io");
        assert!(load_saved_pools(&dir).is_empty());
        let entries = vec![SavedPoolEntry {
            name: "Local Test Pool".into(),
            url: "wss://pool.example.com/ws".into(),
            worker: "rig-a".into(),
            custom_address: String::new(),
        }];
        save_pools_atomic(&dir, &entries).unwrap();
        assert_eq!(load_saved_pools(&dir), entries);

        // SEC-24: hand-edited / legacy entries with http:// or malformed URLs are dropped,
        // and surviving URLs are normalized.
        let mixed = vec![
            SavedPoolEntry {
                name: "Plain HTTP".into(),
                url: "http://pool.example.com/ws".into(),
                worker: String::new(),
                custom_address: String::new(),
            },
            SavedPoolEntry {
                name: "Garbage".into(),
                url: "wss://bad host/ws".into(),
                worker: String::new(),
                custom_address: String::new(),
            },
            SavedPoolEntry {
                name: "Padded".into(),
                url: "  ws://pool.example.com:8334/ws  ".into(),
                worker: String::new(),
                custom_address: String::new(),
            },
        ];
        save_pools_atomic(&dir, &mixed).unwrap();
        let loaded = load_saved_pools(&dir);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].name, "Padded");
        assert_eq!(loaded[0].url, "ws://pool.example.com:8334/ws");
        assert!(scruple::pool::is_unencrypted_remote_pool_url(
            &loaded[0].url
        ));
        let _ = fs::remove_dir_all(&dir);

        // Regression test: an invalid reward address causes run_pool_miner_with_telemetry to
        // return early with Err. Ensure the bridge thread observes `stop` immediately so `join()`
        // finishes without deadlocking on `running`.
        let ctrl = Arc::new(MinerControl::new());
        ctrl.running.store(true, Ordering::SeqCst);
        let h = spawn_gui_pool_miner(
            "ws://127.0.0.1:1/ws".into(),
            "not-a-valid-address".into(),
            "rig".into(),
            Network::Mainnet,
            Arc::clone(&ctrl),
            MinerSettings {
                threads: 1,
                full_mem: false,
                idle: None,
            },
        );
        h.join().unwrap();
        assert!(!ctrl.running.load(Ordering::SeqCst));
        assert!(!ctrl.pool_active.load(Ordering::SeqCst));
        let ev = ctrl.take_event().expect("error event recorded");
        assert!(ev.0);
    }
}

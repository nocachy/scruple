//! ℈ Scruple (`scruple-gui`) — Sparrow-grade desktop wallet, embedded full node, and
//! rotating-address RandomX solo miner for the Scruple (`XSL` / `℈`) UTXO chain.

mod byoe;
mod dialogs;
mod ecash;
mod ecash_view;
mod explorer;
mod fees;
mod icons;
mod inspector;
mod ledger_ui;
mod miner;
mod multisig;
mod multisig_view;
mod pairing;
mod pool_directory;
mod pool_view;
mod power;
mod qr_uri;
mod rescan;
mod snapshot;
mod theme;
mod ui_kit;
mod views;
mod visualizer;
mod wallet_store;
mod webcam_qr;

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
#[cfg(test)]
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use clap::Parser;
use eframe::egui::{self, Margin, Ui};
use zeroize::{Zeroize, Zeroizing};

use scruple::chain::{ChainConfig, ChainState};
use scruple::crypto::{format_address_bech32m, Hash32};
use scruple::p2p::{start_p2p, NodeContext, NodeContextConfig, PEERS_FILENAME};
use scruple::params::{
    Network, NetworkParams, ADDR_VERSION_SQISIGN_L1, DUST_FLOOR, GRAINS_PER_SCRUPLE,
    MIN_RELAY_FEE_PER_BYTE, SYMBOL, TICKER,
};
use scruple::paths::default_data_dir;
use scruple::pow::{genesis_randomx_seed, RandomXEngine};
use scruple::rpc::{
    resolve_static_rpc_token, start_rpc_with_token, write_rpc_cookie_file, RPC_COOKIE_FILENAME,
    RPC_TOKEN_ENV,
};
use scruple::types::{OutPoint, Utxo};
use scruple::wallet::{KeyRecord, TxBuildPreview, Wallet, DEFAULT_GAP_LIMIT};

use byoe::ByoeWizardState;
use ecash::{EcashUiState, MoneyPocket};
use miner::{
    load_saved_pools_with_origin, save_pools_atomic, spawn_continuous_miner, spawn_gui_pool_miner,
    spawn_single_block_miner, MinerControl, MinerSettings, SavedPoolEntry,
};
use multisig::MultisigState;
use pool_directory::{
    build_prepopulated_saved_pools, directory_entry_to_saved_pool, merge_recommended_saved_pools,
    resolve_pool_directory_url, spawn_pool_directory_poller, PoolDirectoryShared, PoolRegionFilter,
};
use pool_view::PoolSubTab;
use power::ActivityGuard;
use rescan::{RescanTrigger, RescanWorker};
use snapshot::{spawn_snapshot_worker, ChainTxHistoryRow, UiSnapshot};
use theme::{Palette, ThemeMode};
use visualizer::{spawn_pool_visualizer_poller, PoolPollerShared, VisualizerView};
use wallet_store::{ActiveWallet, WalletFileInfo};
use webcam_qr::QrScannerSession;

// ---------------------------------------------------------------- constants

const MIN_PRUNE_KEEP: u64 = 288;
const DEFAULT_SEND_AMOUNT: &str = "";
const HASHRATE_HISTORY_CAP: usize = 48;
const TOAST_LIFETIME_SECS: u64 = 7;

// ---------------------------------------------------------------- CLI args

#[derive(Parser, Debug)]
#[command(
    name = "scruple-gui",
    version,
    about = "Scruple (XSL / ℈) — Sparrow-grade desktop wallet, embedded full node, and solo miner"
)]
struct Args {
    /// Network preset (mainnet, testnet, or devnet)
    #[arg(long, default_value = "mainnet")]
    network: Network,
    /// Node data directory (redb chainstate, peers.json, .cookie, and default wallets/ dir;
    /// defaults to the OS application data directory, e.g. ~/Library/Application Support/Scruple on macOS)
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// Direct wallet file path to open/create (e.g. --wallet ./home1.json)
    #[arg(long)]
    wallet: Option<PathBuf>,
    /// Multi-wallet directory for Sparrow-style wallet management (defaults to <data-dir>/wallets)
    #[arg(long)]
    wallets: Option<PathBuf>,
    /// Open this wallet (by name) from --wallets on startup
    #[arg(long)]
    open: Option<String>,
    /// Initial tab: overview, send, receive, transfer, activity, mints, coins, addresses, multisig, solo, pool, node, visualizer
    #[arg(long, default_value = "overview")]
    tab: String,
    /// TCP P2P bind address (defaults to 0.0.0.0:<network default_p2p_port>; use --no-listen for outbound-only mode)
    #[arg(long)]
    p2p: Option<String>,
    /// HTTP JSON-RPC bind address (defaults to 127.0.0.1:<network default_rpc_port>)
    #[arg(long)]
    rpc: Option<String>,
    /// Optional explicit public numeric IP:port advertised in P2P HELLO instead of auto-discovery
    #[arg(long)]
    external_addr: Option<String>,
    /// Disable inbound P2P listening and peer discovery announcement (outbound-only private mode)
    #[arg(long, default_value_t = false)]
    no_listen: bool,
    /// Initial explicit peer addresses (repeatable; bypasses /16 subnet diversity for LAN clusters)
    #[arg(long = "peer")]
    peers: Vec<String>,
    /// Extra DNS/bootstrap seed addresses (repeatable, host:port)
    #[arg(long = "seed")]
    seeds: Vec<String>,
    /// Disable built-in network DNS seed resolution
    #[arg(long, default_value_t = false)]
    no_dns_seeds: bool,
    /// Maximum concurrent inbound P2P peer connections (default 128, max 1024)
    #[arg(long)]
    max_inbound: Option<usize>,
    /// Optional block pruning: keep only the most recent N (>= 288) full blocks
    #[arg(long)]
    prune: Option<u64>,
    /// Maintain a persistent txid -> (height, tx_index) index in redb for `get_tx` RPC queries (mutually exclusive with --prune)
    #[arg(long, default_value_t = false)]
    txindex: bool,
    /// Optional extra path to mirror the generated RPC .cookie file (mode 0600); <data-dir>/.cookie is always written
    #[arg(long)]
    rpc_cookie: Option<PathBuf>,
    /// Optional persistent RPC auth token (or path to a 0600 token file) instead of rotating `.cookie` on restart; must be >= 32 non-whitespace ASCII chars (prefer a file path or $SCRUPLE_RPC_TOKEN)
    #[arg(long)]
    rpc_token: Option<String>,
    /// Optional pool directory API base URL (defaults to https://pools.scruple.money on mainnet, disabled on testnet/devnet; pass `off` to disable)
    #[arg(long)]
    pool_directory_url: Option<String>,
}

// ---------------------------------------------------------------- formatting & helpers

pub(crate) fn fmt_grains(grains: u64) -> String {
    let digits = grains.to_string();
    let len = digits.len();
    let mut out = String::with_capacity(len + len / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (len - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

pub(crate) fn fmt_xsl(grains: u64) -> String {
    let whole = grains / GRAINS_PER_SCRUPLE;
    let frac = grains % GRAINS_PER_SCRUPLE;
    if frac == 0 {
        format!("{whole}.00")
    } else {
        format!("{whole}.{frac:08}")
            .trim_end_matches('0')
            .to_string()
    }
}

/// Plain trimmed decimal XSL string without trailing `.00` (e.g. `150_000_000` -> `"1.5"`,
/// `100_000_000` -> `"1"`), used for form inputs and canonical `scruple:<addr>?amount=` URIs.
pub(crate) fn format_xsl_plain(grains: u64) -> String {
    let whole = grains / GRAINS_PER_SCRUPLE;
    let frac = grains % GRAINS_PER_SCRUPLE;
    if frac == 0 {
        whole.to_string()
    } else {
        format!("{whole}.{frac:08}")
            .trim_end_matches('0')
            .to_string()
    }
}

pub(crate) fn fmt_xsl_sym(grains: u64) -> String {
    format!("{SYMBOL} {} {TICKER}", fmt_xsl(grains))
}

/// Clean single-baseline currency string without superscripted `℈` (e.g. `"0.01 XSL"`).
pub(crate) fn fmt_xsl_clean(grains: u64) -> String {
    format!("{} {TICKER}", fmt_xsl(grains))
}

/// Plain-English fee string avoiding `"grains"` jargon on everyday payment screens.
pub(crate) fn fmt_fee_plain(fee_grains: u64) -> String {
    if fee_grains == 0 {
        "Fee: free".into()
    } else if fee_grains < 100 {
        format!("Fee: < 0.000001 {TICKER}")
    } else {
        format!("Fee: {} {TICKER}", fmt_xsl(fee_grains))
    }
}

pub(crate) fn fmt_xsl_signed(grains: i64) -> String {
    if grains < 0 {
        format!("-{SYMBOL} {}", fmt_xsl(grains.unsigned_abs()))
    } else {
        format!("+{SYMBOL} {}", fmt_xsl(grains as u64))
    }
}

pub(crate) fn parse_scruples(input: &str) -> Result<u64, String> {
    let s = input.trim().trim_start_matches(SYMBOL).trim();
    let (int_part, frac_part) = s.split_once('.').unwrap_or((s, ""));
    let all_digits = |p: &str| p.bytes().all(|b| b.is_ascii_digit());
    if (int_part.is_empty() && frac_part.is_empty())
        || !all_digits(int_part)
        || !all_digits(frac_part)
    {
        return Err(format!(
            "invalid amount {input:?}: expected a plain decimal XSL value like 0.5"
        ));
    }
    if frac_part.len() > 8 {
        return Err(format!(
            "invalid amount {input:?}: at most 8 decimal places (1 grain = 0.00000001 XSL)"
        ));
    }
    let too_large = || format!("invalid amount {input:?}: too large");
    let whole: u64 = if int_part.is_empty() {
        0
    } else {
        int_part.parse().map_err(|_| too_large())?
    };
    let mut frac: u64 = 0;
    for i in 0..8 {
        let digit = frac_part
            .as_bytes()
            .get(i)
            .map_or(0, |b| u64::from(b - b'0'));
        frac = frac * 10 + digit;
    }
    whole
        .checked_mul(GRAINS_PER_SCRUPLE)
        .and_then(|g| g.checked_add(frac))
        .ok_or_else(too_large)
}

pub(crate) fn outpoint_key(op: &OutPoint) -> String {
    format!("{}:{}:{}", op.height, op.tx_index, op.out_index)
}

pub(crate) fn short(s: &str, keep: usize) -> String {
    let char_count = s.chars().count();
    if char_count <= keep.saturating_mul(2).saturating_add(1) {
        s.to_string()
    } else {
        let prefix: String = s.chars().take(keep).collect();
        let suffix: String = s.chars().skip(char_count - keep).collect();
        format!("{prefix}…{suffix}")
    }
}

#[allow(dead_code)]
pub(crate) fn short_path(p: &Path) -> String {
    let s = p.display().to_string();
    let count = s.chars().count();
    if count > 42 {
        let tail: String = s.chars().skip(count - 41).collect();
        format!("…{tail}")
    } else {
        s
    }
}

pub(crate) fn fmt_time(secs: u64) -> String {
    if secs == 0 {
        return "—".into();
    }
    use chrono::{Local, TimeZone, Utc};
    Utc.timestamp_opt(secs as i64, 0)
        .single()
        .map(|dt| {
            dt.with_timezone(&Local)
                .format("%Y-%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_else(|| "—".into())
}

fn write_cookie_file_0600(path: &Path, cookie: &str) -> Result<(), String> {
    write_rpc_cookie_file(path, cookie)
        .map_err(|e| format!("failed to write RPC cookie {}: {e}", path.display()))
}

pub(crate) trait AddrHashLookup {
    fn addr_hash_or_zero(&self) -> Hash32;
}
impl AddrHashLookup for KeyRecord {
    fn addr_hash_or_zero(&self) -> Hash32 {
        self.addr_hash().unwrap_or([0u8; 32])
    }
}

// ---------------------------------------------------------------- types & state

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tab {
    Overview,
    Send,
    Receive,
    Transfer,
    Activity,
    Mints,
    Addresses,
    Coins,
    Multisig,
    Visualizer,
    SoloMiner,
    Pool,
    Node,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NodeSubView {
    Peers,
    PeerBook,
    BlocksMempool,
    Consensus,
}

/// Format a legacy (`xsl1:`/`xsl2:`) or active-network Bech32m Scruple address into its canonical
/// Bech32m representation for `network`.
///
/// Cross-network Bech32m addresses (whose HRP does not match `network`) and unparseable strings
/// are returned unchanged so mismatched addresses are never silently disguised as valid for the
/// active network and malformed records remain visible verbatim.
pub(crate) fn format_display_address(network: Network, address: &str) -> String {
    match scruple::crypto::parse_address_for_network(address, network) {
        Ok((version, hash, _)) => format_address_bech32m(network, version, &hash),
        Err(_) => address.to_owned(),
    }
}

/// Resolve an output's canonical Bech32m display address from a `ChainTxHistoryRow`'s `output_addrs`
/// map. Returns `None` if `output_addrs` does not contain `out_index` so callers never fabricate a
/// v1 Bech32m address for an output whose `addr_version` is unknown (e.g. v2 multisig).
pub(crate) fn format_history_output_addr(
    network: Network,
    output_addrs: &HashMap<u32, String>,
    out_index: u32,
) -> Option<String> {
    output_addrs
        .get(&out_index)
        .map(|addr| format_display_address(network, addr))
}

/// Look up a wallet address label regardless of whether the label map stores it under the
/// wallet's internal `KeyRecord.address` (`xsl1:<hex>`) or its Bech32m representation.
pub(crate) fn lookup_address_label<'a>(
    labels: &'a HashMap<String, String>,
    network: Network,
    address: &str,
) -> Option<&'a str> {
    if let Some(v) = labels.get(address) {
        return Some(v.as_str());
    }
    let lower = address.trim().to_ascii_lowercase();
    if let Some(v) = labels.get(&lower) {
        return Some(v.as_str());
    }
    if let Ok((ver, hash, _)) = scruple::crypto::parse_address_for_network(address, network) {
        let bech32m = format_address_bech32m(network, ver, &hash);
        if let Some(v) = labels.get(&bech32m) {
            return Some(v.as_str());
        }
        let legacy = scruple::crypto::format_address(ver, &hash);
        if let Some(v) = labels.get(&legacy) {
            return Some(v.as_str());
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddrFilter {
    All,
    Receive,
    Change,
}

#[derive(Clone)]
pub(crate) struct StaticChainInfo {
    pub(crate) genesis_hash: String,
    pub(crate) genesis_ts: u64,
    pub(crate) epoch0_seed: String,
    pub(crate) prune_keep: Option<u64>,
}

/// UI-only form & view state tied to the currently opened wallet (reset on wallet switch).
pub(crate) struct WalletViewState {
    pub(crate) selected_coins: HashSet<OutPoint>,
    pub(crate) label_drafts: HashMap<String, String>,
    pub(crate) send_to: String,
    pub(crate) send_amount: String,
    pub(crate) send_max: bool,
    pub(crate) send_fee_rate: u64,
    pub(crate) send_fee_rate_text: String,
    pub(crate) use_selected_coins: bool,
    pub(crate) send_qr_scanner: QrScannerSession,
    pub(crate) send_awaiting_paste: Option<Instant>,
    pub(crate) send_scanned_wrong_type: Option<qr_uri::ChainQrError>,
    pub(crate) addr_query: String,
    pub(crate) addr_unused_only: bool,
    pub(crate) addr_filter: AddrFilter,
    pub(crate) recv_show_change: bool,
    pub(crate) recv_request_amount: String,
    /// Receive address explicitly chosen via "Derive Fresh Address" on the Receive screen;
    /// displayed in the hero card until it becomes used or the wallet changes.
    pub(crate) recv_explicit_address: Option<String>,
    pub(crate) hist_query: String,
    pub(crate) hist_dir: usize,
    pub(crate) selected_txid: Option<String>,
    pub(crate) selected_coin: Option<OutPoint>,
    pub(crate) selected_address: Option<String>,
}

impl Default for WalletViewState {
    fn default() -> Self {
        Self {
            selected_coins: HashSet::new(),
            label_drafts: HashMap::new(),
            send_to: String::new(),
            send_amount: DEFAULT_SEND_AMOUNT.to_string(),
            send_max: false,
            send_fee_rate: MIN_RELAY_FEE_PER_BYTE,
            send_fee_rate_text: MIN_RELAY_FEE_PER_BYTE.to_string(),
            use_selected_coins: false,
            send_qr_scanner: QrScannerSession::default(),
            send_awaiting_paste: None,
            send_scanned_wrong_type: None,
            addr_query: String::new(),
            addr_unused_only: false,
            addr_filter: AddrFilter::All,
            recv_show_change: false,
            recv_request_amount: String::new(),
            recv_explicit_address: None,
            hist_query: String::new(),
            hist_dir: 0,
            selected_txid: None,
            selected_coin: None,
            selected_address: None,
        }
    }
}

pub(crate) enum Dialog {
    Create {
        name: String,
        target_path: Option<PathBuf>,
        passphrase: String,
        confirm: String,
        byoe: ByoeWizardState,
        /// SEC-11: explicit acknowledgment that a blank passphrase stores keys unencrypted.
        ack_unencrypted: bool,
        error: Option<String>,
    },
    Backup {
        name: String,
        mnemonic: Zeroizing<String>,
    },
    BackupSeed {
        name: String,
        path: PathBuf,
        requires_passphrase: bool,
        passphrase_input: String,
        confirmed: bool,
        revealed_mnemonic: Option<Zeroizing<String>>,
        revealed_master_seed_hex: Option<Zeroizing<String>>,
        revealed_subseed_token: Option<Zeroizing<String>>,
        show_master_seed_hex: bool,
        is_hd: bool,
        has_mnemonic: bool,
        subseed_index: Option<u32>,
        error: Option<String>,
    },
    Import {
        name: String,
        target_path: Option<PathBuf>,
        mnemonic: String,
        passphrase: String,
        confirm: String,
        /// SEC-11: explicit acknowledgment that a blank passphrase stores keys unencrypted.
        ack_unencrypted: bool,
        error: Option<String>,
    },
    Unlock {
        name: String,
        path: PathBuf,
        passphrase: String,
        error: Option<String>,
    },
    Encrypt {
        passphrase: String,
        confirm: String,
        error: Option<String>,
    },
    ConfirmSend {
        to: String,
        recipient_version: u8,
        recipient_hash: Hash32,
        selected_utxos: Vec<(OutPoint, Utxo)>,
        preview: TxBuildPreview,
        send_max: bool,
        fee_rate: u64,
        coin_control: bool,
        verified_step: bool,
    },
    DeleteWallet {
        name: String,
        path: PathBuf,
    },
    Qr {
        address: String,
        payment_uri: Option<String>,
        amount_grains: Option<u64>,
    },
    EcashTokenQr {
        amount_grains: u64,
        memo: String,
        token: Zeroizing<String>,
        animated_mode: bool,
    },
    MultisigSyncQr {
        title: String,
        subtitle: String,
        payload: String,
        security_code: Option<String>,
    },
    TxDetail {
        entry: Box<ChainTxHistoryRow>,
    },
}

impl Dialog {
    pub(crate) fn zeroize_secrets(&mut self) {
        match self {
            Dialog::Create {
                passphrase,
                confirm,
                byoe,
                ..
            } => {
                passphrase.zeroize();
                confirm.zeroize();
                byoe.clear_input();
            }
            Dialog::Import {
                mnemonic,
                passphrase,
                confirm,
                ..
            } => {
                mnemonic.zeroize();
                passphrase.zeroize();
                confirm.zeroize();
            }
            Dialog::Unlock { passphrase, .. } => {
                passphrase.zeroize();
            }
            Dialog::Encrypt {
                passphrase,
                confirm,
                ..
            } => {
                passphrase.zeroize();
                confirm.zeroize();
            }
            Dialog::BackupSeed {
                passphrase_input,
                revealed_mnemonic,
                revealed_master_seed_hex,
                revealed_subseed_token,
                ..
            } => {
                passphrase_input.zeroize();
                if let Some(mut m) = revealed_mnemonic.take() {
                    m.zeroize();
                }
                if let Some(mut s) = revealed_master_seed_hex.take() {
                    s.zeroize();
                }
                if let Some(mut tok) = revealed_subseed_token.take() {
                    tok.zeroize();
                }
            }
            Dialog::EcashTokenQr { token, .. } => {
                token.zeroize();
            }
            Dialog::Backup { .. }
            | Dialog::ConfirmSend { .. }
            | Dialog::DeleteWallet { .. }
            | Dialog::Qr { .. }
            | Dialog::MultisigSyncQr { .. }
            | Dialog::TxDetail { .. } => {}
        }
    }
}

pub(crate) struct ScrupleApp {
    // Embedded full node & snapshot worker
    pub(crate) ctx: Arc<NodeContext>,
    pub(crate) data_dir: PathBuf,
    pub(crate) network: Network,
    pub(crate) rpc_addr: String,
    pub(crate) static_info: StaticChainInfo,
    pub(crate) snapshot: Arc<Mutex<UiSnapshot>>,
    pub(crate) wallet_dirty: Arc<AtomicBool>,
    pub(crate) block_analytics_active: Arc<AtomicBool>,
    pub(crate) utxo_analytics_active: Arc<AtomicBool>,
    pub(crate) visualizer_view: VisualizerView,
    pub(crate) pool_poller_active: Arc<AtomicBool>,
    pub(crate) pool_sub_tab: PoolSubTab,
    pub(crate) pool_hashrate_history: VecDeque<u64>,
    pub(crate) pool_poller_state: Arc<Mutex<PoolPollerShared>>,
    pub(crate) pool_poller_wake: Arc<AtomicBool>,
    pool_poller_exited: Arc<AtomicBool>,
    pool_poller_handle: Option<JoinHandle<()>>,
    pub(crate) pool_directory_url: Option<String>,
    pub(crate) pool_directory_active: Arc<AtomicBool>,
    pub(crate) pool_directory_needs_prepopulate: Arc<AtomicBool>,
    pub(crate) pool_directory_state: Arc<Mutex<PoolDirectoryShared>>,
    pub(crate) pool_directory_wake: Arc<AtomicBool>,
    pool_directory_exited: Arc<AtomicBool>,
    pool_directory_handle: Option<JoinHandle<()>>,
    pub(crate) pool_directory_region_filter: PoolRegionFilter,
    pub(crate) pool_directory_recommended_only: bool,
    pub(crate) pool_directory_last_picked_url: Option<String>,
    pool_directory_applied_gen: u64,
    pub(crate) pool_account_opt_in_url: Option<String>,
    pub(crate) snapshot_stop: Arc<AtomicBool>,
    pub(crate) snapshot_handle: Option<JoinHandle<()>>,
    pub(crate) rescan: RescanWorker,
    /// Keeps macOS App Nap from throttling the embedded P2P/RPC node when backgrounded.
    _node_activity_guard: ActivityGuard,

    // Multi-wallet management
    pub(crate) wallets_dir: PathBuf,
    pub(crate) explicit_wallet_path: Option<PathBuf>,
    pub(crate) wallets: Vec<WalletFileInfo>,
    pub(crate) active_wallet: Arc<Mutex<Option<ActiveWallet>>>,
    pub(crate) view: WalletViewState,
    pub(crate) last_reconciled_tip: Option<(u64, String)>,

    // Embedded RandomX solo & pool miner
    pub(crate) miner: Arc<MinerControl>,
    pub(crate) miner_handle: Option<JoinHandle<()>>,
    pub(crate) single_handle: Option<JoinHandle<()>>,
    pub(crate) max_threads: usize,
    pub(crate) miner_threads: usize,
    pub(crate) miner_full_mem: bool,
    pub(crate) miner_idle_only: bool,
    pub(crate) miner_idle_max_load: u8,
    pub(crate) miner_pool_mode: bool,
    pub(crate) saved_pools: Vec<SavedPoolEntry>,
    pub(crate) selected_pool_idx: usize,
    pub(crate) adding_pool: bool,
    pub(crate) editing_pool_idx: Option<usize>,
    pub(crate) new_pool_name: String,
    pub(crate) new_pool_url: String,
    pub(crate) new_pool_worker: String,
    pub(crate) new_pool_addr: String,
    pub(crate) hashrate_history: VecDeque<u64>,
    last_hashrate_sample: Instant,

    // Multisig, eCash & UI navigation / dialogs / visual polish
    pub(crate) multisig: MultisigState,
    pub(crate) ecash: EcashUiState,
    pub(crate) egui_ctx: Option<egui::Context>,
    pub(crate) tab: Tab,
    pub(crate) node_sub_view: NodeSubView,
    pub(crate) wallet_tools_open: bool,
    pub(crate) dialog: Option<Dialog>,
    pub(crate) new_peer: String,
    pub(crate) peer_book_query: String,
    pub(crate) status_msg: Option<(bool, String, Instant)>,
    pub(crate) theme: ThemeMode,
    theme_applied: Option<ThemeMode>,
    copied_feedback: Option<(String, Instant)>,
    pub(crate) pool_chart_share_mode: bool,
}

impl ScrupleApp {
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn new(
        ctx: Arc<NodeContext>,
        data_dir: PathBuf,
        wallets_dir: PathBuf,
        explicit_wallet_path: Option<PathBuf>,
        initial_wallet: Option<ActiveWallet>,
        initial_unlock_dialog: Option<(String, PathBuf)>,
        network: Network,
        rpc_addr: String,
        initial_tab: Tab,
    ) -> Self {
        Self::new_with_pool_directory(
            ctx,
            data_dir,
            wallets_dir,
            explicit_wallet_path,
            initial_wallet,
            initial_unlock_dialog,
            network,
            rpc_addr,
            initial_tab,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_with_pool_directory(
        ctx: Arc<NodeContext>,
        data_dir: PathBuf,
        wallets_dir: PathBuf,
        explicit_wallet_path: Option<PathBuf>,
        initial_wallet: Option<ActiveWallet>,
        initial_unlock_dialog: Option<(String, PathBuf)>,
        network: Network,
        rpc_addr: String,
        initial_tab: Tab,
        pool_directory_override: Option<String>,
    ) -> Self {
        let static_info = {
            let c = ctx.chain.lock().unwrap();
            StaticChainInfo {
                genesis_hash: hex::encode(c.genesis_hash()),
                genesis_ts: c.params.genesis_timestamp,
                epoch0_seed: hex::encode(genesis_randomx_seed(&c.params)),
                prune_keep: c.prune_keep_blocks(),
            }
        };
        let wallets = wallet_store::list_wallets(&wallets_dir, explicit_wallet_path.as_deref());
        let initial_wallet_gen = u64::from(initial_wallet.is_some());
        let active_wallet = Arc::new(Mutex::new(initial_wallet));
        let snapshot = Arc::new(Mutex::new(UiSnapshot {
            effective_listen_addr: ctx.effective_listen_addr(),
            ..UiSnapshot::default()
        }));
        let wallet_dirty = Arc::new(AtomicBool::new(true));
        let force_history_rescan = Arc::new(AtomicBool::new(false));
        let block_analytics_active = Arc::new(AtomicBool::new(matches!(
            initial_tab,
            Tab::Visualizer | Tab::SoloMiner | Tab::Pool
        )));
        let utxo_analytics_active = Arc::new(AtomicBool::new(initial_tab == Tab::Visualizer));
        let snapshot_stop = Arc::new(AtomicBool::new(false));
        let snapshot_handle = spawn_snapshot_worker(
            Arc::clone(&ctx),
            Arc::clone(&active_wallet),
            Arc::clone(&snapshot),
            Arc::clone(&wallet_dirty),
            Arc::clone(&force_history_rescan),
            Arc::clone(&block_analytics_active),
            Arc::clone(&utxo_analytics_active),
            Arc::clone(&snapshot_stop),
        );
        let rescan = RescanWorker::spawn(
            Arc::clone(&ctx),
            Arc::clone(&active_wallet),
            Arc::clone(&wallet_dirty),
            Arc::clone(&force_history_rescan),
            Arc::clone(&snapshot_stop),
            DEFAULT_GAP_LIMIT,
            initial_wallet_gen,
        );
        let max_threads = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 64);
        let default_threads = (max_threads / 2).max(1);

        let dialog = initial_unlock_dialog.map(|(name, path)| Dialog::Unlock {
            name,
            path,
            passphrase: String::new(),
            error: None,
        });

        let (saved_pools, pools_file_existed) = load_saved_pools_with_origin(&data_dir);
        let pool_poller_active = Arc::new(AtomicBool::new(initial_tab == Tab::Pool));
        let pool_poller_state = Arc::new(Mutex::new(PoolPollerShared::default()));
        let pool_poller_wake = Arc::new(AtomicBool::new(false));
        let pool_poller_exited = Arc::new(AtomicBool::new(false));
        let pool_poller_handle = spawn_pool_visualizer_poller(
            network,
            Arc::clone(&pool_poller_state),
            Arc::clone(&pool_poller_active),
            Arc::clone(&pool_poller_wake),
            Arc::clone(&snapshot_stop),
            Arc::clone(&pool_poller_exited),
        );

        let pool_directory_url =
            resolve_pool_directory_url(network, pool_directory_override.as_deref());
        let pool_directory_active = Arc::new(AtomicBool::new(initial_tab == Tab::Pool));
        let pool_directory_needs_prepopulate = Arc::new(AtomicBool::new(
            !pools_file_existed && saved_pools.is_empty() && pool_directory_url.is_some(),
        ));
        let pool_directory_state = Arc::new(Mutex::new(PoolDirectoryShared::default()));
        let pool_directory_wake = Arc::new(AtomicBool::new(false));
        let pool_directory_exited = Arc::new(AtomicBool::new(false));
        let pool_directory_handle = spawn_pool_directory_poller(
            pool_directory_url.clone(),
            network,
            Arc::clone(&pool_directory_state),
            Arc::clone(&pool_directory_active),
            Arc::clone(&pool_directory_needs_prepopulate),
            Arc::clone(&pool_directory_wake),
            Arc::clone(&snapshot_stop),
            Arc::clone(&pool_directory_exited),
        );

        let default_pocket = if network.ecash_supported() {
            MoneyPocket::Spending
        } else {
            MoneyPocket::Saving
        };
        let mut ecash = EcashUiState::default();
        ecash.send_pocket = default_pocket;
        ecash.receive_pocket = default_pocket;

        let mut app = Self {
            ctx,
            data_dir,
            network,
            rpc_addr,
            static_info,
            snapshot,
            wallet_dirty,
            block_analytics_active,
            utxo_analytics_active,
            visualizer_view: VisualizerView::NetworkPow,
            pool_poller_active,
            pool_sub_tab: PoolSubTab::OverviewAndWorkers,
            pool_hashrate_history: VecDeque::with_capacity(HASHRATE_HISTORY_CAP),
            pool_poller_state,
            pool_poller_wake,
            pool_poller_exited,
            pool_poller_handle: Some(pool_poller_handle),
            pool_directory_url,
            pool_directory_active,
            pool_directory_needs_prepopulate,
            pool_directory_state,
            pool_directory_wake,
            pool_directory_exited,
            pool_directory_handle: Some(pool_directory_handle),
            pool_directory_region_filter: PoolRegionFilter::Any,
            pool_directory_recommended_only: false,
            pool_directory_last_picked_url: None,
            pool_directory_applied_gen: 0,
            pool_account_opt_in_url: None,
            snapshot_stop,
            snapshot_handle: Some(snapshot_handle),
            rescan,
            _node_activity_guard: ActivityGuard::begin_node(),
            wallets_dir,
            explicit_wallet_path,
            wallets,
            active_wallet,
            view: WalletViewState::default(),
            last_reconciled_tip: None,
            miner: Arc::new(MinerControl::new()),
            miner_handle: None,
            single_handle: None,
            max_threads,
            miner_threads: default_threads,
            miner_full_mem: false,
            miner_idle_only: false,
            miner_idle_max_load: scruple::idle::DEFAULT_IDLE_MAX_LOAD_PERCENT,
            miner_pool_mode: !saved_pools.is_empty(),
            saved_pools,
            selected_pool_idx: 0,
            adding_pool: false,
            editing_pool_idx: None,
            new_pool_name: String::new(),
            new_pool_url: String::new(),
            new_pool_worker: "desktop".into(),
            new_pool_addr: String::new(),
            hashrate_history: VecDeque::with_capacity(HASHRATE_HISTORY_CAP),
            last_hashrate_sample: Instant::now(),
            multisig: MultisigState::default(),
            ecash,
            egui_ctx: None,
            tab: initial_tab,
            node_sub_view: NodeSubView::Peers,
            wallet_tools_open: false,
            dialog,
            new_peer: String::new(),
            peer_book_query: String::new(),
            status_msg: None,
            theme: ThemeMode::Dark,
            theme_applied: None,
            copied_feedback: None,
            pool_chart_share_mode: false,
        };
        app.reopen_ecash_for_active_wallet(None);
        app
    }

    pub(crate) fn reopen_ecash_for_active_wallet(&mut self, repaint_ctx: Option<egui::Context>) {
        let info = {
            let guard = self.active_wallet.lock().unwrap();
            guard
                .as_ref()
                .map(|aw| (aw.path.clone(), aw.wallet.clone(), aw.passphrase.clone()))
        };
        if let Some((path, wallet, passphrase)) = info {
            self.ecash.open_for_wallet(
                path,
                wallet,
                self.network,
                passphrase,
                repaint_ctx.or_else(|| self.egui_ctx.clone()),
            );
        } else {
            self.ecash.close_and_zeroize();
        }
    }

    pub(crate) fn set_ok(&mut self, msg: impl Into<String>) {
        self.status_msg = Some((false, msg.into(), Instant::now()));
    }

    pub(crate) fn set_err(&mut self, msg: impl Into<String>) {
        self.status_msg = Some((true, msg.into(), Instant::now()));
    }

    pub(crate) fn open_explorer_url(&mut self, url: &str) {
        if let Err(e) = explorer::open_explorer_url(url) {
            self.set_err(e);
        }
    }

    pub(crate) fn open_pools_directory_url(&mut self, url: &str) {
        if let Err(e) = explorer::open_pools_directory_url(url) {
            self.set_err(e);
        }
    }

    pub(crate) fn active_wallet_subseed_index(&self) -> Option<u32> {
        let guard = self.active_wallet.lock().unwrap();
        guard.as_ref().and_then(|aw| aw.wallet.subseed_index())
    }

    pub(crate) fn open_backup_seed_dialog(&mut self) {
        let info = {
            let guard = self.active_wallet.lock().unwrap();
            guard.as_ref().map(|aw| {
                (
                    aw.name.clone(),
                    aw.path.clone(),
                    aw.encrypted,
                    aw.wallet.is_hd(),
                    aw.wallet.has_recovery_mnemonic(),
                    aw.wallet.subseed_index(),
                )
            })
        };
        match info {
            Some((name, path, encrypted, is_hd, has_mnemonic, subseed_index)) => {
                self.dialog = Some(Dialog::BackupSeed {
                    name,
                    path,
                    requires_passphrase: encrypted,
                    passphrase_input: String::new(),
                    confirmed: false,
                    revealed_mnemonic: None,
                    revealed_master_seed_hex: None,
                    revealed_subseed_token: None,
                    show_master_seed_hex: false,
                    is_hd,
                    has_mnemonic,
                    subseed_index,
                    error: None,
                });
            }
            None => self.set_err("Open or unlock a wallet first."),
        }
    }

    pub(crate) fn mark_copied(&mut self, key: &str) {
        self.copied_feedback = Some((key.to_owned(), Instant::now()));
    }

    pub(crate) fn was_just_copied(&self, key: &str) -> bool {
        self.copied_feedback
            .as_ref()
            .is_some_and(|(k, ts)| k == key && ts.elapsed() < Duration::from_secs(2))
    }

    pub(crate) fn mark_wallet_dirty(&self) {
        self.wallet_dirty.store(true, Ordering::Release);
    }

    pub(crate) fn refresh_wallet_list(&mut self) {
        self.wallets =
            wallet_store::list_wallets(&self.wallets_dir, self.explicit_wallet_path.as_deref());
    }

    pub(crate) fn is_wallet_open(&self) -> bool {
        self.active_wallet.lock().unwrap().is_some()
    }

    fn stop_and_join_miners(&mut self) {
        self.miner.running.store(false, Ordering::SeqCst);
        self.miner.single_cancel.store(true, Ordering::SeqCst);
        if let Some(h) = self.miner_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.single_handle.take() {
            let _ = h.join();
        }
        self.miner.clear_active_payout();
        *self.miner.pool_telemetry.lock().unwrap() = None;
    }

    pub(crate) fn stop_background_miner(&mut self) {
        let was_pool = self.miner.pool_active.load(Ordering::Relaxed);
        self.miner.running.store(false, Ordering::SeqCst);
        self.miner.single_cancel.store(true, Ordering::SeqCst);
        self.miner.pool_active.store(false, Ordering::SeqCst);
        self.miner.hashrate.store(0, Ordering::Relaxed);
        self.miner.clear_active_payout();
        *self.miner.pool_telemetry.lock().unwrap() = None;
        self.set_ok(if was_pool {
            "Stopping RandomX CPU pool miner…"
        } else {
            "Stopping RandomX CPU solo miner…"
        });
    }

    fn zeroize_all_secrets(&mut self) {
        self.stop_all_webcams();
        if let Some(mut d) = self.dialog.take() {
            d.zeroize_secrets();
        }
        self.multisig.reset_wizard_and_secrets();
        self.ecash.close_and_zeroize();
        let mut guard = self.active_wallet.lock().unwrap();
        if let Some(mut aw) = guard.take() {
            aw.zeroize_passphrase();
        }
    }

    /// Shut down every active live webcam scanner across all tabs and modals so only one
    /// scanner ever holds the V4L2 device and the camera LED turns off promptly.
    pub(crate) fn stop_all_webcams(&mut self) {
        self.view.send_qr_scanner.stop();
        self.view.send_scanned_wrong_type = None;
        self.ecash.stop_webcam();
        self.multisig.stop_all_webcams();
    }

    pub(crate) fn any_webcam_active(&self) -> bool {
        self.view.send_qr_scanner.is_active()
            || self.ecash.any_webcam_active()
            || self.multisig.any_webcam_active()
    }

    pub(crate) fn save_active_wallet(&mut self) {
        let res = {
            let guard = self.active_wallet.lock().unwrap();
            match guard.as_ref() {
                Some(aw) => aw.save_locked(),
                None => Ok(()),
            }
        };
        if let Err(e) = res {
            self.set_err(format!("Save failed: {e}"));
        }
    }

    pub(crate) fn set_active_wallet(&mut self, aw: ActiveWallet) {
        self.stop_and_join_miners();
        // Bump generation first so any in-flight background rescan for the previous wallet
        // cancels cleanly before we lock and replace `active_wallet`.
        self.rescan.notify_wallet_changed();
        {
            let mut guard = self.active_wallet.lock().unwrap();
            if let Some(mut prev) = guard.take() {
                let _ = prev.save_locked();
                prev.zeroize_passphrase();
            }
            *guard = Some(aw);
        }
        self.multisig.reset_wizard_and_secrets();
        self.view = WalletViewState::default();
        self.pool_account_opt_in_url = None;
        self.last_reconciled_tip = None;
        self.reopen_ecash_for_active_wallet(None);
        self.sync_pool_visualizer_target();
        self.mark_wallet_dirty();
        // Wake the background rescan worker now that the new wallet is installed.
        self.rescan.notify_wallet_changed();
    }

    pub(crate) fn open_wallet_file(
        &mut self,
        info: &WalletFileInfo,
        passphrase: Option<Zeroizing<String>>,
    ) {
        {
            let guard = self.active_wallet.lock().unwrap();
            if guard.as_ref().is_some_and(|aw| aw.path == info.path) {
                return;
            }
        }
        self.stop_and_join_miners();
        self.save_active_wallet();
        match wallet_store::open_wallet_locked(
            &info.path,
            passphrase.as_deref().map(String::as_str),
        ) {
            Ok((wallet, encrypted, lock)) => {
                self.set_active_wallet(ActiveWallet {
                    name: info.name.clone(),
                    path: info.path.clone(),
                    encrypted,
                    passphrase,
                    wallet,
                    _lock: lock,
                });
                self.set_ok(format!(
                    "Opened wallet '{}' (exclusive file lock held).",
                    info.name
                ));
            }
            Err(e) => self.set_err(format!("Failed to open wallet: {e}")),
        }
    }

    pub(crate) fn close_active_wallet(&mut self, lock_message: bool) {
        self.stop_and_join_miners();
        self.rescan.notify_wallet_changed();
        let closed_name = {
            let mut guard = self.active_wallet.lock().unwrap();
            if let Some(mut aw) = guard.take() {
                let _ = aw.save_locked();
                aw.zeroize_passphrase();
                Some(aw.name.clone())
            } else {
                None
            }
        };
        // Bump generation again AFTER clearing `active_wallet` (matching `set_active_wallet`) so
        // any worker pass that woke between the first bump and `guard.take()` cancels promptly.
        self.rescan.notify_wallet_changed();
        self.multisig.reset_wizard_and_secrets();
        self.ecash.close_and_zeroize();
        self.view = WalletViewState::default();
        self.pool_account_opt_in_url = None;
        self.last_reconciled_tip = None;
        self.sync_pool_visualizer_target();
        self.mark_wallet_dirty();
        if let Some(name) = closed_name {
            if lock_message {
                self.set_ok(format!("Locked wallet '{name}' (lock released)."));
            } else {
                self.set_ok(format!("Closed wallet '{name}' (lock released)."));
            }
        }
    }

    pub(crate) fn open_create_dialog(&mut self, direct_path: Option<PathBuf>) {
        let default_name = direct_path
            .as_deref()
            .map(wallet_store::wallet_name_from_path)
            .unwrap_or_default();
        self.dialog = Some(Dialog::Create {
            name: default_name,
            target_path: direct_path,
            passphrase: String::new(),
            confirm: String::new(),
            byoe: ByoeWizardState::default(),
            ack_unencrypted: false,
            error: None,
        });
    }

    pub(crate) fn open_import_dialog(&mut self, direct_path: Option<PathBuf>) {
        let default_name = direct_path
            .as_deref()
            .map(wallet_store::wallet_name_from_path)
            .unwrap_or_default();
        self.dialog = Some(Dialog::Import {
            name: default_name,
            target_path: direct_path,
            mnemonic: String::new(),
            passphrase: String::new(),
            confirm: String::new(),
            ack_unencrypted: false,
            error: None,
        });
    }

    fn maybe_reconcile_wallet(
        &mut self,
        snap_height: u64,
        snap_header_height: u64,
        snap_tip_hash: &str,
        snap_wallet_path: &Option<PathBuf>,
        owned: &Option<(u64, HashSet<OutPoint>)>,
        snap_utxos: &[scruple::rpc::SpendableUtxo],
    ) {
        let Some((owned_height, live_outpoints)) = owned else {
            return;
        };
        if *owned_height != snap_height
            || self
                .last_reconciled_tip
                .as_ref()
                .is_some_and(|(h, t)| *h == snap_height && t == snap_tip_hash)
        {
            return;
        }
        let changed = {
            let mut guard = self.active_wallet.lock().unwrap();
            let Some(aw) = guard.as_mut() else {
                return;
            };
            if snap_wallet_path.as_ref() != Some(&aw.path) {
                return;
            }
            // SEC-14: never reconcile against a chain view that is still in IBD / empty or
            // that has not yet reached the heights our pending spends refer to; otherwise
            // pending spends would be wrongly treated as vanished and their locks dropped.
            if !reconcile_allowed(snap_height, snap_header_height, &aw.wallet.pending_spent) {
                return;
            }
            if !aw.wallet.pending_spent.is_empty()
                || aw.wallet.tx_history.iter().any(|e| !e.confirmed)
            {
                let before_pending = aw.wallet.pending_spent.len();
                let before_unconfirmed =
                    aw.wallet.tx_history.iter().filter(|e| !e.confirmed).count();
                let before_statuses = aw.wallet.tx_statuses.len();
                let before_raw = aw.wallet.pending_tx_raw.len();
                if snap_utxos.len() == live_outpoints.len() {
                    let utxo_map: HashMap<OutPoint, Utxo> = snap_utxos
                        .iter()
                        .map(|s| (s.outpoint, s.utxo.clone()))
                        .collect();
                    aw.wallet
                        .reconcile_with_utxos_at_height(&utxo_map, Some(snap_height));
                } else {
                    aw.wallet.reconcile_with_owned_outpoints_at_height(
                        live_outpoints,
                        Some(snap_height),
                    );
                }
                let after_unconfirmed =
                    aw.wallet.tx_history.iter().filter(|e| !e.confirmed).count();
                if aw.wallet.pending_spent.len() != before_pending
                    || after_unconfirmed != before_unconfirmed
                    || aw.wallet.tx_statuses.len() != before_statuses
                    || aw.wallet.pending_tx_raw.len() != before_raw
                {
                    let _ = aw.save_locked();
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        self.last_reconciled_tip = Some((snap_height, snap_tip_hash.to_owned()));
        if changed {
            self.mark_wallet_dirty();
        }
    }

    pub(crate) fn rescan_active_wallet(&mut self) {
        if !self.is_wallet_open() {
            self.set_err("Open or unlock a wallet first.");
            return;
        }
        let already_running = self.rescan.is_in_progress();
        self.rescan.request_manual();
        if already_running {
            self.set_ok("Rescan in progress — will re-check at latest block.");
        } else {
            self.set_ok("Rescanning wallet addresses and blocks in the background…");
        }
    }

    pub(crate) fn poll_rescan_events(&mut self) {
        let current_gen = self.rescan.current_wallet_gen();
        for ev in self.rescan.drain_completions() {
            if ev.wallet_gen != current_gen {
                continue;
            }
            if ev.derived_keys > 0 || ev.trigger == RescanTrigger::Manual {
                self.last_reconciled_tip = None;
                self.mark_wallet_dirty();
            }
            match (ev.trigger, ev.error.as_deref()) {
                (RescanTrigger::Manual, Some(err)) => {
                    self.set_err(format!("Rescan failed: {err}"));
                }
                (RescanTrigger::Manual, None) => {
                    self.set_ok(format!(
                        "Rescan done: +{} derived keys, {} UTXOs, {} total{}.",
                        ev.derived_keys,
                        ev.matched_utxos,
                        fmt_xsl_sym(ev.total_balance),
                        ev.sync_suffix()
                    ));
                }
                (RescanTrigger::Auto, None) if ev.derived_keys > 0 => {
                    self.set_ok(format!(
                        "Wallet synced: discovered +{} HD {}, {} UTXOs ({} total).",
                        ev.derived_keys,
                        if ev.derived_keys == 1 { "key" } else { "keys" },
                        ev.matched_utxos,
                        fmt_xsl_sym(ev.total_balance),
                    ));
                }
                _ => {}
            }
        }
    }

    pub(crate) fn derive_next_receive(&mut self, known_used: &HashSet<Hash32>) {
        let current_explicit = self.view.recv_explicit_address.clone();
        let res = {
            let mut guard = self.active_wallet.lock().unwrap();
            match guard.as_mut() {
                Some(aw) => match self.ctx.chain.try_lock() {
                    Ok(chain) => {
                        let mp_hashes: HashSet<Hash32> = chain
                            .mempool_txs()
                            .into_iter()
                            .flat_map(|tx| tx.outputs.into_iter().map(|o| o.addr_hash))
                            .collect();
                        let is_used = |hash: &Hash32| {
                            known_used.contains(hash)
                                || mp_hashes.contains(hash)
                                || !chain.utxos_for_addresses(&[*hash]).is_empty()
                                || !chain.seen_addresses(&[*hash]).is_empty()
                        };
                        let derived = if aw.wallet.is_hd() {
                            // Step 1 address past the currently displayed unused receive address
                            // (or `highest_used + 2` if none is unused yet), so we never skip
                            // unused earlier addresses or jump to a stale `next_receive_index`.
                            let mut recv_keys: Vec<(u32, Hash32, &str)> = aw
                                .wallet
                                .keys
                                .iter()
                                .filter_map(|k| {
                                    if k.is_change() {
                                        return None;
                                    }
                                    Some((k.index?, k.addr_hash_or_zero(), k.address.as_str()))
                                })
                                .collect();
                            recv_keys.sort_by_key(|(idx, _, _)| *idx);

                            let mut highest_used_even: Option<u32> = None;
                            let mut used_indices: HashSet<u32> = HashSet::new();
                            for &(idx, ref hash, _) in &recv_keys {
                                if is_used(hash) {
                                    used_indices.insert(idx);
                                    highest_used_even =
                                        Some(highest_used_even.map_or(idx, |prev| prev.max(idx)));
                                }
                            }

                            let explicit_unused_idx =
                                current_explicit.as_deref().and_then(|exp| {
                                    recv_keys
                                        .iter()
                                        .find(|(idx, _, addr)| {
                                            *addr == exp && !used_indices.contains(idx)
                                        })
                                        .map(|(idx, _, _)| *idx)
                                });
                            let default_unused_idx = recv_keys
                                .iter()
                                .find(|(idx, _, _)| {
                                    !used_indices.contains(idx)
                                        && highest_used_even.is_none_or(|hi| *idx > hi)
                                })
                                .map(|(idx, _, _)| *idx);

                            let anchor_even = explicit_unused_idx
                                .or(default_unused_idx)
                                .or(highest_used_even);
                            let start_even = match anchor_even {
                                Some(a) => a
                                    .checked_add(2)
                                    .ok_or_else(|| "HD derivation index overflow".to_string()),
                                None => Ok(0),
                            };
                            start_even.and_then(|start| {
                                aw.wallet
                                    .try_next_unused_receive_address_from(start, is_used)
                                    .map_err(|e| e.to_string())
                            })
                        } else {
                            aw.wallet
                                .try_next_unused_receive_address(is_used)
                                .map(|rec| (rec, true))
                                .map_err(|e| e.to_string())
                        };
                        drop(chain);
                        derived.and_then(|(rec, mutated)| {
                            if mutated {
                                aw.save_locked().map(|()| (rec, mutated))
                            } else {
                                Ok((rec, mutated))
                            }
                        })
                    }
                    Err(_) => Err(
                        "Node is busy validating blocks; try deriving a new address again in a moment."
                            .into(),
                    ),
                },
                None => Err("Open or unlock a wallet first.".into()),
            }
        };
        match res {
            Ok((rec, mutated)) => {
                self.view.recv_explicit_address = Some(rec.address.clone());
                if self.tab == Tab::Addresses {
                    self.view.selected_address = Some(rec.address.clone());
                }
                if mutated {
                    self.mark_wallet_dirty();
                }
                let address = self.receive_address_display(&rec.address);
                let verb = if mutated {
                    "Derived"
                } else {
                    "Selected next unused"
                };
                self.set_ok(format!(
                    "{verb} receive address #{} ({})",
                    rec.index.unwrap_or(0),
                    short(&address, 10)
                ));
            }
            Err(e) => self.set_err(e),
        }
    }

    // ------------------------------------------------------------ mining

    pub(crate) fn start_background_miner(&mut self, known_used: &HashSet<Hash32>) {
        if !self.is_wallet_open() {
            self.set_err("Open or unlock a wallet before mining.");
            return;
        }
        if self.miner.single_running.load(Ordering::SeqCst) {
            self.set_err("A single-block mine is currently running.");
            return;
        }
        if self.miner.running.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(h) = self.miner_handle.take() {
            let _ = h.join();
        }

        let threads = self.miner_threads.clamp(1, self.max_threads);
        let full_mem = self.miner_full_mem;

        self.miner_handle = Some(spawn_continuous_miner(
            Arc::clone(&self.ctx),
            Arc::clone(&self.active_wallet),
            Arc::clone(&self.miner),
            Arc::clone(&self.wallet_dirty),
            known_used.clone(),
            MinerSettings {
                threads,
                full_mem,
                idle: self.idle_config(),
            },
        ));

        let mode_label = if full_mem {
            "Full-Memory 2 GB"
        } else {
            "Light 256 MB"
        };
        self.set_ok(format!(
            "RandomX solo miner started ({threads} threads, {mode_label}; payout rotates per found block)."
        ));
    }

    pub(crate) fn idle_config(&self) -> Option<scruple::idle::IdleConfig> {
        self.miner_idle_only.then(|| {
            scruple::idle::IdleConfig::default().with_max_load(Some(self.miner_idle_max_load))
        })
    }

    pub(crate) fn mine_single_block(&mut self, known_used: &HashSet<Hash32>) {
        if !self.is_wallet_open() {
            self.set_err("Open or unlock a wallet before mining.");
            return;
        }
        if self.miner.running.load(Ordering::SeqCst)
            || self.miner.single_running.swap(true, Ordering::SeqCst)
        {
            self.set_err("Miner is already running.");
            return;
        }
        if let Some(h) = self.single_handle.take() {
            let _ = h.join();
        }

        self.miner.single_cancel.store(false, Ordering::SeqCst);
        let threads = self.miner_threads.clamp(1, self.max_threads);
        let full_mem = self.miner_full_mem;

        self.single_handle = Some(spawn_single_block_miner(
            Arc::clone(&self.ctx),
            Arc::clone(&self.active_wallet),
            Arc::clone(&self.miner),
            Arc::clone(&self.wallet_dirty),
            known_used.clone(),
            MinerSettings {
                threads,
                full_mem,
                idle: self.idle_config(),
            },
        ));

        self.set_ok(format!(
            "Mining 1 RandomX block ({threads} threads, {}; payout rotates on accept)…",
            if full_mem { "Full-Memory" } else { "Light" }
        ));
    }

    pub(crate) fn begin_add_pool(&mut self) {
        self.editing_pool_idx = None;
        self.adding_pool = true;
        self.new_pool_name.clear();
        self.new_pool_url.clear();
        if self.new_pool_worker.trim().is_empty() {
            self.new_pool_worker = "desktop".to_string();
        }
        self.new_pool_addr.clear();
    }

    pub(crate) fn begin_edit_selected_pool(&mut self) {
        if let Some(entry) = self.saved_pools.get(self.selected_pool_idx).cloned() {
            self.editing_pool_idx = Some(self.selected_pool_idx);
            self.adding_pool = true;
            self.new_pool_name = entry.name;
            self.new_pool_url = entry.url;
            self.new_pool_worker = if entry.worker.trim().is_empty() {
                "desktop".to_string()
            } else {
                entry.worker
            };
            self.new_pool_addr = entry.custom_address;
        }
    }

    pub(crate) fn cancel_pool_editor(&mut self) {
        self.adding_pool = false;
        self.editing_pool_idx = None;
    }

    pub(crate) fn add_saved_pool(&mut self) {
        let name = self.new_pool_name.trim().to_string();
        let url = match scruple::pool::validate_pool_url(&self.new_pool_url) {
            Ok(u) => u,
            Err(e) => {
                self.set_err(e);
                return;
            }
        };
        if name.is_empty() {
            self.set_err("Pool Display Name cannot be empty.");
            return;
        }
        let custom_addr = self.new_pool_addr.trim().to_string();
        if !custom_addr.is_empty() {
            if let Err(e) = scruple::crypto::parse_address_for_network(&custom_addr, self.network) {
                self.set_err(format!(
                    "Invalid payout address for {:?}: {e}",
                    self.network
                ));
                return;
            }
        }
        let worker = if self.new_pool_worker.trim().is_empty() {
            "desktop".to_string()
        } else {
            self.new_pool_worker.trim().to_string()
        };
        let entry = SavedPoolEntry {
            name: name.clone(),
            url,
            worker,
            custom_address: custom_addr,
        };
        let mut next_pools = self.saved_pools.clone();
        let (next_selected, was_edit) =
            if let Some(idx) = self.editing_pool_idx.filter(|&i| i < next_pools.len()) {
                next_pools[idx] = entry;
                (idx, true)
            } else {
                next_pools.push(entry);
                (next_pools.len() - 1, false)
            };
        if let Err(e) = save_pools_atomic(&self.data_dir, &next_pools) {
            self.set_err(e);
            return;
        }
        self.saved_pools = next_pools;
        self.selected_pool_idx = next_selected;
        self.pool_directory_needs_prepopulate
            .store(false, Ordering::Release);
        self.adding_pool = false;
        self.editing_pool_idx = None;
        self.new_pool_name.clear();
        self.new_pool_url.clear();
        self.new_pool_addr.clear();
        self.pool_hashrate_history.clear();
        self.sync_pool_visualizer_target();
        self.pool_poller_wake.store(true, Ordering::Release);
        self.set_ok(if was_edit {
            format!("Updated pool profile `{name}`.")
        } else {
            format!("Saved pool profile `{name}`.")
        });
    }

    pub(crate) fn on_selected_pool_changed(&mut self, prev_idx: usize) {
        if self.selected_pool_idx != prev_idx {
            if self.editing_pool_idx.is_some() {
                self.cancel_pool_editor();
            }
            self.pool_hashrate_history.clear();
            self.sync_pool_visualizer_target();
            self.pool_poller_wake.store(true, Ordering::Release);
        }
    }

    pub(crate) fn remove_selected_pool(&mut self) {
        if self.selected_pool_idx < self.saved_pools.len() {
            let mut next_pools = self.saved_pools.clone();
            let removed = next_pools.remove(self.selected_pool_idx);
            let next_selected =
                if self.selected_pool_idx >= next_pools.len() && !next_pools.is_empty() {
                    next_pools.len() - 1
                } else if next_pools.is_empty() {
                    0
                } else {
                    self.selected_pool_idx
                };
            if let Err(e) = save_pools_atomic(&self.data_dir, &next_pools) {
                self.set_err(e);
                return;
            }
            self.saved_pools = next_pools;
            self.selected_pool_idx = next_selected;
            self.pool_directory_needs_prepopulate
                .store(false, Ordering::Release);
            self.adding_pool = false;
            self.editing_pool_idx = None;
            self.pool_hashrate_history.clear();
            self.sync_pool_visualizer_target();
            self.set_ok(format!("Removed pool profile `{}`.", removed.name));
        }
    }

    pub(crate) fn pool_directory_snapshot(
        &self,
    ) -> (
        Option<Arc<scruple::pool::PoolDirectorySnapshot>>,
        Option<String>,
        bool,
        u64,
    ) {
        let g = self.pool_directory_state.lock().unwrap();
        (
            g.snapshot.clone(),
            g.last_error.clone(),
            g.loading,
            g.last_updated_unix,
        )
    }

    /// Apply one-time decentralized pool prepopulation when `pools.json` was missing at startup
    /// and a live `pools.scruple.money` snapshot arrives.
    pub(crate) fn poll_pool_directory_prepopulate(&mut self) {
        let (gen, snap_opt) = {
            let g = self.pool_directory_state.lock().unwrap();
            (g.generation, g.snapshot.clone())
        };
        if gen == self.pool_directory_applied_gen {
            return;
        }
        self.pool_directory_applied_gen = gen;

        if !self
            .pool_directory_needs_prepopulate
            .load(Ordering::Acquire)
        {
            return;
        }
        let is_mining = self.miner.running.load(Ordering::Relaxed);
        let is_single = self.miner.single_running.load(Ordering::Relaxed);
        if !self.saved_pools.is_empty() || self.adding_pool || is_mining || is_single {
            self.pool_directory_needs_prepopulate
                .store(false, Ordering::Release);
            return;
        }
        let Some(snap) = snap_opt else {
            return;
        };
        let (entries, picked) = build_prepopulated_saved_pools(&snap);
        if entries.is_empty() {
            return;
        }
        if let Err(e) = save_pools_atomic(&self.data_dir, &entries) {
            self.set_err(format!("Failed to save prepopulated pools: {e}"));
            return;
        }
        let count = entries.len();
        self.saved_pools = entries;
        self.selected_pool_idx = 0;
        self.pool_directory_needs_prepopulate
            .store(false, Ordering::Release);
        self.pool_directory_last_picked_url = picked.as_ref().map(|p| p.ws_url.clone());
        self.pool_hashrate_history.clear();
        self.sync_pool_visualizer_target();
        self.pool_poller_wake.store(true, Ordering::Release);

        if self.tab == Tab::Pool {
            if let Some(p) = picked {
                self.set_ok(format!(
                    "Prepopulated {count} decentralized pool(s) from pools.scruple.money — selected `{}` ({:.2}% share).",
                    p.name, p.stats.network_share_pct
                ));
            } else {
                self.set_ok(format!(
                    "Prepopulated {count} decentralized pool(s) from pools.scruple.money."
                ));
            }
        }
    }

    /// Select a pool from the live directory (saving it into `pools.json` if not already present).
    pub(crate) fn use_directory_pool(
        &mut self,
        entry: &scruple::pool::PoolDirectoryEntry,
        switch_to_overview: bool,
    ) {
        if self.miner.running.load(Ordering::Relaxed)
            || self.miner.single_running.load(Ordering::Relaxed)
        {
            self.set_err("Stop mining before switching pools.");
            return;
        }
        let needle = scruple::pool::canonical_pool_url_key(&entry.ws_url);
        let existing_idx = self
            .saved_pools
            .iter()
            .position(|p| scruple::pool::canonical_pool_url_key(&p.url) == needle);

        let next_idx = if let Some(idx) = existing_idx {
            idx
        } else {
            let mut next_pools = self.saved_pools.clone();
            next_pools.push(directory_entry_to_saved_pool(entry));
            if let Err(e) = save_pools_atomic(&self.data_dir, &next_pools) {
                self.set_err(e);
                return;
            }
            let idx = next_pools.len() - 1;
            self.saved_pools = next_pools;
            idx
        };

        self.selected_pool_idx = next_idx;
        self.pool_directory_needs_prepopulate
            .store(false, Ordering::Release);
        self.adding_pool = false;
        self.editing_pool_idx = None;
        self.pool_directory_last_picked_url = Some(entry.ws_url.clone());
        self.pool_hashrate_history.clear();
        self.sync_pool_visualizer_target();
        self.pool_poller_wake.store(true, Ordering::Release);
        if switch_to_overview {
            self.pool_sub_tab = PoolSubTab::OverviewAndWorkers;
        }
        self.set_ok(format!(
            "Selected `{}` ({:.2}% network share · score {}/100).",
            entry.name, entry.stats.network_share_pct, entry.decentralization.score
        ));
    }

    /// Add a directory pool to `pools.json` without changing the active selection or tab.
    pub(crate) fn save_directory_pool(&mut self, entry: &scruple::pool::PoolDirectoryEntry) {
        if self.miner.running.load(Ordering::Relaxed)
            || self.miner.single_running.load(Ordering::Relaxed)
        {
            self.set_err("Stop mining before editing saved pools.");
            return;
        }
        let needle = scruple::pool::canonical_pool_url_key(&entry.ws_url);
        if self
            .saved_pools
            .iter()
            .any(|p| scruple::pool::canonical_pool_url_key(&p.url) == needle)
        {
            self.set_ok(format!("`{}` is already in your saved pools.", entry.name));
            return;
        }
        let was_empty = self.saved_pools.is_empty();
        let mut next_pools = self.saved_pools.clone();
        next_pools.push(directory_entry_to_saved_pool(entry));
        if let Err(e) = save_pools_atomic(&self.data_dir, &next_pools) {
            self.set_err(e);
            return;
        }
        self.saved_pools = next_pools;
        self.pool_directory_needs_prepopulate
            .store(false, Ordering::Release);
        if was_empty {
            self.selected_pool_idx = 0;
            self.pool_hashrate_history.clear();
            self.sync_pool_visualizer_target();
            self.pool_poller_wake.store(true, Ordering::Release);
        }
        self.set_ok(format!("Saved `{}` to your pool profiles.", entry.name));
    }

    /// Pick a healthy `<25%` TLS pool via inverse-share weighting to encourage decentralization.
    pub(crate) fn pick_decentralized_pool(
        &mut self,
        region_filter: Option<PoolRegionFilter>,
        switch_to_overview: bool,
    ) {
        if self.miner.running.load(Ordering::Relaxed)
            || self.miner.single_running.load(Ordering::Relaxed)
        {
            self.set_err("Stop mining before switching pools.");
            return;
        }
        let (snap_opt, _, _, _) = self.pool_directory_snapshot();
        let Some(snap) = snap_opt else {
            self.pool_directory_wake.store(true, Ordering::Release);
            self.set_err("Pool directory not loaded yet — refreshing from pools.scruple.money…");
            return;
        };

        let regional: Vec<scruple::pool::PoolDirectoryEntry> = match region_filter {
            Some(f) if f != PoolRegionFilter::Any => snap
                .pools
                .iter()
                .filter(|p| f.matches(p) && scruple::pool::is_pool_decentralization_recommended(p))
                .cloned()
                .collect(),
            _ => Vec::new(),
        };
        let candidates: &[scruple::pool::PoolDirectoryEntry] = if regional.is_empty() {
            &snap.pools
        } else {
            &regional
        };
        let exclude_url = self
            .saved_pools
            .get(self.selected_pool_idx)
            .map(|e| e.url.clone());

        let Some(picked) =
            scruple::pool::pick_weighted_decentralized_pool(candidates, exclude_url.as_deref())
                .cloned()
        else {
            self.set_err(
                "No online TLS pools under 25% network share are currently available in the directory.",
            );
            return;
        };

        self.use_directory_pool(&picked, switch_to_overview);
        self.set_ok(format!(
            "Picked `{}` via inverse-share weighting ({:.2}% network share · score {}/100).",
            picked.name, picked.stats.network_share_pct, picked.decentralization.score
        ));
    }

    /// Merge all missing recommended (`<25%`, TLS, synced) pools from `pools.scruple.money` into
    /// `pools.json` without overwriting existing custom profiles.
    pub(crate) fn sync_recommended_pools_from_directory(&mut self) {
        if self.miner.running.load(Ordering::Relaxed)
            || self.miner.single_running.load(Ordering::Relaxed)
        {
            self.set_err("Stop mining before syncing saved pools.");
            return;
        }
        let (snap_opt, _, _, _) = self.pool_directory_snapshot();
        let Some(snap) = snap_opt else {
            self.pool_directory_wake.store(true, Ordering::Release);
            self.set_err("Pool directory not loaded yet — refreshing from pools.scruple.money…");
            return;
        };

        if self.saved_pools.is_empty() {
            let (entries, picked) = build_prepopulated_saved_pools(&snap);
            if entries.is_empty() {
                self.set_err(
                    "No recommended pools are currently available from pools.scruple.money.",
                );
                return;
            }
            if let Err(e) = save_pools_atomic(&self.data_dir, &entries) {
                self.set_err(e);
                return;
            }
            let count = entries.len();
            self.saved_pools = entries;
            self.selected_pool_idx = 0;
            self.pool_directory_needs_prepopulate
                .store(false, Ordering::Release);
            self.pool_directory_last_picked_url = picked.as_ref().map(|p| p.ws_url.clone());
            self.pool_hashrate_history.clear();
            self.sync_pool_visualizer_target();
            self.pool_poller_wake.store(true, Ordering::Release);
            if let Some(p) = picked {
                self.set_ok(format!(
                    "Saved {count} recommended pool(s) — selected `{}` ({:.2}% share).",
                    p.name, p.stats.network_share_pct
                ));
            } else {
                self.set_ok(format!("Saved {count} recommended pool(s)."));
            }
            return;
        }

        let (merged, added) = merge_recommended_saved_pools(&self.saved_pools, &snap);
        if added == 0 {
            self.set_ok("All recommended pools from pools.scruple.money are already saved.");
            return;
        }
        if let Err(e) = save_pools_atomic(&self.data_dir, &merged) {
            self.set_err(e);
            return;
        }
        self.saved_pools = merged;
        self.pool_directory_needs_prepopulate
            .store(false, Ordering::Release);
        self.set_ok(format!(
            "Added {added} recommended pool(s) from pools.scruple.money."
        ));
    }

    pub(crate) fn default_pool_wallet_payout_address(&self) -> Option<String> {
        let net = self.network;
        let guard = self.active_wallet.lock().unwrap();
        guard.as_ref().and_then(|aw| {
            let k = aw
                .wallet
                .keys
                .iter()
                .find(|k| !k.is_change())
                .or_else(|| aw.wallet.keys.first())?;
            k.addr_hash()
                .ok()
                .map(|h| format_address_bech32m(net, ADDR_VERSION_SQISIGN_L1, &h))
                .or_else(|| Some(k.address.clone()))
        })
    }

    pub(crate) fn start_pool_miner(&mut self) {
        if self.miner.single_running.load(Ordering::SeqCst) {
            self.set_err("A single-block mine is currently running.");
            return;
        }
        let Some(entry) = self.saved_pools.get(self.selected_pool_idx).cloned() else {
            self.set_err("Add or select a mining pool before starting Pool Mining.");
            return;
        };
        let reward_address = if !entry.custom_address.trim().is_empty() {
            entry.custom_address.trim().to_string()
        } else {
            match self.default_pool_wallet_payout_address() {
                Some(addr) => addr,
                None => {
                    self.set_err(
                        "Open a wallet or set a custom payout address on the pool profile.",
                    );
                    return;
                }
            }
        };
        if let Err(e) = scruple::crypto::parse_address_for_network(&reward_address, self.network) {
            self.set_err(format!(
                "Invalid payout address for {:?}: {e}",
                self.network
            ));
            return;
        }
        if self.miner.running.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(h) = self.miner_handle.take() {
            let _ = h.join();
        }
        let threads = self.miner_threads.clamp(1, self.max_threads);
        let full_mem = self.miner_full_mem;
        let worker = if entry.worker.trim().is_empty() {
            "desktop".to_string()
        } else {
            entry.worker.trim().to_string()
        };
        self.pool_account_opt_in_url = Some(entry.url.clone());
        self.miner_handle = Some(spawn_gui_pool_miner(
            entry.url.clone(),
            reward_address,
            worker,
            self.network,
            Arc::clone(&self.miner),
            MinerSettings {
                threads,
                full_mem,
                idle: self.idle_config(),
            },
        ));
        self.sync_pool_visualizer_target();
        let mode_label = if full_mem {
            "Full-Memory 2 GB"
        } else {
            "Light 256 MB"
        };
        self.set_ok(format!(
            "Pool miner started -> {} ({threads} threads, {mode_label}).",
            entry.name
        ));
    }

    // ------------------------------------------------------------ sending

    pub(crate) fn build_send_preview(
        &self,
        snap: &UiSnapshot,
        recipient_version: u8,
        recipient_hash: Hash32,
    ) -> Result<(Vec<(OutPoint, Utxo)>, TxBuildPreview), String> {
        let rate = self.view.send_fee_rate.max(MIN_RELAY_FEE_PER_BYTE);
        let amount_opt = if self.view.send_max {
            None
        } else if self.view.send_amount.trim().is_empty() {
            return Err("Enter a send amount or click Send Max".into());
        } else {
            let amt = parse_scruples(&self.view.send_amount)?;
            if amt == 0 {
                return Err("Enter a send amount or click Send Max".into());
            }
            if amt < DUST_FLOOR {
                return Err(format!(
                    "Amount {} is below dust floor ({} grains / {})",
                    fmt_xsl_sym(amt),
                    fmt_grains(DUST_FLOOR),
                    fmt_xsl_sym(DUST_FLOOR),
                ));
            }
            Some(amt)
        };

        let guard = self.active_wallet.lock().unwrap();
        let aw = guard
            .as_ref()
            .ok_or_else(|| "Open or unlock a wallet before sending.".to_string())?;

        if self.view.use_selected_coins {
            let selected: Vec<(OutPoint, Utxo)> = snap
                .utxos
                .iter()
                .filter(|s| self.view.selected_coins.contains(&s.outpoint) && s.mature)
                .map(|s| (s.outpoint, s.utxo.clone()))
                .collect();
            if selected.is_empty() {
                return Err("No mature coins selected in the Coins tab".into());
            }
            let preview = aw
                .wallet
                .preview_coin_control_tx(
                    &selected,
                    recipient_version,
                    recipient_hash,
                    amount_opt,
                    rate,
                    None,
                )
                .map_err(|e| e.to_string())?;
            Ok((selected, preview))
        } else {
            aw.wallet
                .select_coins_for_fee_rate(
                    &snap.mature_utxos,
                    recipient_version,
                    recipient_hash,
                    amount_opt,
                    rate,
                    None,
                )
                .map_err(|e| e.to_string())
        }
    }

    pub(crate) fn do_send_coin_control(
        &mut self,
        recipient_version: u8,
        recipient_hash: Hash32,
        selected_utxos: Vec<(OutPoint, Utxo)>,
        amount_opt: Option<u64>,
        fee_rate: u64,
        known_used: &HashSet<Hash32>,
    ) {
        let submit_res = {
            let mut guard = self.active_wallet.lock().unwrap();
            match guard.as_mut() {
                Some(aw) => match self.ctx.chain.try_lock() {
                    Ok(mut chain) => {
                        let mp_hashes: HashSet<Hash32> = chain
                            .mempool_txs()
                            .into_iter()
                            .flat_map(|tx| tx.outputs.into_iter().map(|o| o.addr_hash))
                            .collect();
                        let built = aw
                            .wallet
                            .build_and_sign_tx_coin_control(
                                &selected_utxos,
                                recipient_version,
                                recipient_hash,
                                amount_opt,
                                fee_rate.max(MIN_RELAY_FEE_PER_BYTE),
                                None,
                                |hash: &Hash32| {
                                    known_used.contains(hash)
                                        || mp_hashes.contains(hash)
                                        || !chain.utxos_for_addresses(&[*hash]).is_empty()
                                        || !chain.seen_addresses(&[*hash]).is_empty()
                                },
                            )
                            .map_err(|e| format!("Build failed: {e}"));
                        match built {
                            Ok((tx, built_preview)) => {
                                let size = tx.to_bytes().len();
                                let add_res = chain.add_to_mempool(tx.clone());
                                drop(chain);
                                match add_res {
                                    Ok((txid, paid_fee)) => {
                                        aw.wallet.record_pending_tx_to(
                                            &tx,
                                            recipient_version,
                                            recipient_hash,
                                            built_preview.send_amount,
                                            paid_fee,
                                        );
                                        let save_res = aw.save_locked();
                                        Ok((tx, txid, paid_fee, size, built_preview, save_res))
                                    }
                                    Err(e) => Err(format!("Broadcast failed: {e}")),
                                }
                            }
                            Err(e) => Err(e),
                        }
                    }
                    Err(_) => {
                        Err("Node is busy validating blocks; try sending again in a moment.".into())
                    }
                },
                None => Err("Open or unlock a wallet before sending.".into()),
            }
        };

        match submit_res {
            Ok((tx, txid, paid_fee, size, built_preview, save_res)) => {
                for (op, _) in &selected_utxos {
                    self.view.selected_coins.remove(op);
                }
                self.view.send_to.clear();
                self.view.send_amount.clear();
                self.view.send_max = false;
                self.mark_wallet_dirty();
                self.ctx.relay_tx(&tx, true);
                if let Err(e) = save_res {
                    self.set_err(format!("Broadcasted tx, but wallet save failed: {e}"));
                } else {
                    self.set_ok(format!(
                        "Broadcasted SQIsign tx {} ({size} B, sent {}, fee {} gr / {:.2} gr/B)",
                        short(&hex::encode(txid), 10),
                        fmt_xsl_sym(built_preview.send_amount),
                        fmt_grains(paid_fee),
                        paid_fee as f64 / size.max(1) as f64
                    ));
                }
                self.tab = Tab::Activity;
            }
            Err(e) => self.set_err(e),
        }
    }

    // ------------------------------------------------------------ wallet helpers

    pub(crate) fn receive_address_display(&self, address: &str) -> String {
        format_display_address(self.network, address)
    }

    pub(crate) fn receive_key_display(&self, key: &KeyRecord) -> String {
        self.receive_address_display(&key.address)
    }

    pub(crate) fn next_unused_receive_preview(
        &self,
        snap: &UiSnapshot,
    ) -> Option<(Option<u32>, String, Option<String>)> {
        let guard = self.active_wallet.lock().unwrap();
        let aw = guard.as_ref()?;
        let mut recv_keys: Vec<&KeyRecord> =
            aw.wallet.keys.iter().filter(|k| !k.is_change()).collect();
        recv_keys.sort_by_key(|k| match k.index {
            Some(i) => (0u8, i),
            None => (1u8, u32::MAX),
        });
        let highest_used = recv_keys
            .iter()
            .filter_map(|k| {
                let h = k.addr_hash_or_zero();
                if snap.used_addr_hashes.contains(&h) {
                    k.index
                } else {
                    None
                }
            })
            .max();
        let picked = recv_keys
            .iter()
            .find(|k| {
                let h = k.addr_hash_or_zero();
                if snap.used_addr_hashes.contains(&h) {
                    return false;
                }
                if let Some(i) = k.index {
                    if highest_used.is_some_and(|hi| i <= hi) {
                        return false;
                    }
                }
                true
            })
            .copied()
            .or_else(|| recv_keys.last().copied())
            .or_else(|| aw.wallet.keys.last())?;
        let display_addr = self.receive_key_display(picked);
        let lbl = lookup_address_label(&aw.wallet.labels, self.network, &picked.address)
            .map(ToOwned::to_owned);
        Some((picked.index, display_addr, lbl))
    }

    /// Receive hero address selector: honors an address explicitly derived via "Derive Fresh
    /// Address" while it remains unused, automatically falling back to the lowest unused receive
    /// address above `highest_used` once used (or by default).
    pub(crate) fn receive_hero_preview(
        &mut self,
        snap: &UiSnapshot,
    ) -> Option<(Option<u32>, String, Option<String>)> {
        if let Some(ref explicit_addr) = self.view.recv_explicit_address {
            let mut still_unused_match: Option<(Option<u32>, String, Option<String>)> = None;
            let mut clear_explicit = true;
            {
                let guard = self.active_wallet.lock().unwrap();
                if let Some(aw) = guard.as_ref() {
                    if let Some(k) = aw
                        .wallet
                        .keys
                        .iter()
                        .find(|k| !k.is_change() && k.address == *explicit_addr)
                    {
                        if !snap.used_addr_hashes.contains(&k.addr_hash_or_zero()) {
                            let display_addr = self.receive_key_display(k);
                            let lbl =
                                lookup_address_label(&aw.wallet.labels, self.network, &k.address)
                                    .map(ToOwned::to_owned);
                            still_unused_match = Some((k.index, display_addr, lbl));
                            clear_explicit = false;
                        }
                    }
                }
            }
            if clear_explicit {
                self.view.recv_explicit_address = None;
            }
            if let Some(found) = still_unused_match {
                return Some(found);
            }
        }
        self.next_unused_receive_preview(snap)
    }

    pub(crate) fn inline_label_cell(
        &mut self,
        ui: &mut Ui,
        key: &str,
        hint: &str,
        width: f32,
    ) -> bool {
        let existing_in_wallet = {
            let guard = self.active_wallet.lock().unwrap();
            guard
                .as_ref()
                .and_then(|aw| aw.wallet.get_label(key).map(ToOwned::to_owned))
                .unwrap_or_default()
        };
        let id = ui.make_persistent_id(("label_cell", key));
        let had_focus = ui.ctx().memory(|m| m.has_focus(id));
        let draft = self
            .view
            .label_drafts
            .entry(key.to_string())
            .or_insert_with(|| existing_in_wallet.clone());
        if !had_focus && *draft != existing_in_wallet {
            *draft = existing_in_wallet.clone();
        }
        let resp = ui.add(
            egui::TextEdit::singleline(draft)
                .id(id)
                .hint_text(hint)
                .desired_width(width),
        );
        let committed = resp.lost_focus()
            || (resp.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
        if committed {
            let trimmed = draft.trim().to_string();
            if trimmed != existing_in_wallet {
                let mut guard = self.active_wallet.lock().unwrap();
                if let Some(aw) = guard.as_mut() {
                    if trimmed.is_empty() {
                        aw.wallet.remove_label(key);
                    } else {
                        aw.wallet.set_label(key.to_string(), trimmed.clone());
                    }
                }
                *draft = trimmed;
                return true;
            }
        }
        false
    }

    pub(crate) fn sync_pool_visualizer_target(&self) -> u64 {
        let is_mining = self.miner.running.load(Ordering::Relaxed);
        let pool_active = is_mining && self.miner.pool_active.load(Ordering::Relaxed);
        let ws_snap = if pool_active {
            self.miner.pool_snapshot()
        } else {
            None
        };
        let selected_pool = self.saved_pools.get(self.selected_pool_idx);
        let target_url = ws_snap
            .as_ref()
            .map(|s| s.pool_url.clone())
            .filter(|u| !u.trim().is_empty())
            .or_else(|| selected_pool.map(|p| p.url.clone()))
            .filter(|u| !u.trim().is_empty());

        let is_unenc_remote = target_url
            .as_deref()
            .is_some_and(scruple::pool::is_unencrypted_remote_pool_url);

        let target_payout_addr = if pool_active {
            self.miner.active_payout().map(|a| a.address)
        } else if is_unenc_remote {
            None
        } else if let Some(custom) = selected_pool
            .map(|p| p.custom_address.trim().to_string())
            .filter(|a| !a.is_empty())
        {
            Some(custom)
        } else if target_url.is_some() && self.pool_account_opt_in_url == target_url {
            self.default_pool_wallet_payout_address()
        } else {
            None
        };

        let mut changed = false;
        let rest_hps = {
            let mut st = self.pool_poller_state.lock().unwrap();
            if st.target_url != target_url || st.target_payout_addr != target_payout_addr {
                st.latest = None;
                st.last_error = None;
                st.last_updated_unix = 0;
                st.target_url = target_url;
                st.target_payout_addr = target_payout_addr;
                changed = true;
            }
            st.latest.as_ref().map(|r| r.pool_hashrate_hps).unwrap_or(0)
        };
        if changed {
            self.pool_poller_wake.store(true, Ordering::Release);
        }

        ws_snap
            .map(|s| s.pool_hps)
            .filter(|&h| h > 0)
            .unwrap_or(rest_hps)
    }

    fn sample_miner_hashrate(&mut self) {
        let solo_active = (self.miner.running.load(Ordering::Relaxed)
            && !self.miner.pool_active.load(Ordering::Relaxed))
            || self.miner.single_running.load(Ordering::Relaxed);
        if self.last_hashrate_sample.elapsed() < Duration::from_millis(500) {
            return;
        }
        self.last_hashrate_sample = Instant::now();
        let hps = self.miner.hashrate.load(Ordering::Relaxed);
        if solo_active || !self.hashrate_history.is_empty() {
            if self.hashrate_history.len() >= HASHRATE_HISTORY_CAP {
                self.hashrate_history.pop_front();
            }
            self.hashrate_history
                .push_back(if solo_active { hps } else { 0 });
        }
        let pool_hps = self.sync_pool_visualizer_target();
        if pool_hps > 0 || !self.pool_hashrate_history.is_empty() {
            if self.pool_hashrate_history.len() >= HASHRATE_HISTORY_CAP {
                self.pool_hashrate_history.pop_front();
            }
            self.pool_hashrate_history.push_back(pool_hps);
        }
    }

    fn render_frame_with_snapshot(&mut self, ui: &mut egui::Ui, snap: &UiSnapshot) {
        let ctx = ui.ctx().clone();

        // Apply custom design system whenever theme mode changes
        if self.theme_applied != Some(self.theme) {
            theme::apply_theme(&ctx, self.theme);
            self.theme_applied = Some(self.theme);
        }
        let palette = Palette::for_mode(self.theme);

        // Left navigation & wallet rail
        self.render_sidebar(ui, snap, &palette);
        self.block_analytics_active.store(
            matches!(self.tab, Tab::Visualizer | Tab::SoloMiner | Tab::Pool),
            Ordering::Release,
        );
        self.utxo_analytics_active
            .store(self.tab == Tab::Visualizer, Ordering::Release);
        self.pool_poller_active.store(
            self.tab == Tab::Pool || (self.tab == Tab::Overview && self.miner_pool_mode),
            Ordering::Release,
        );
        self.pool_directory_active
            .store(self.tab == Tab::Pool, Ordering::Release);
        self.poll_pool_directory_prepopulate();

        // Enforce strict per-view camera lifecycle: close any camera not belonging to the visible flow.
        if !(self.tab == Tab::Send
            && self.ecash.send_pocket == MoneyPocket::Saving
            && self.dialog.is_none()
            && self.ecash.modal.is_none())
            && self.view.send_qr_scanner.is_visible()
        {
            self.view.send_qr_scanner.stop();
            self.view.send_scanned_wrong_type = None;
        }
        if !(self.tab == Tab::Send
            && self.ecash.send_pocket == MoneyPocket::Spending
            && !self.ecash.send_in_flight
            && self.ecash.last_sent_token.is_none()
            && self.dialog.is_none()
            && self.ecash.modal.is_none())
            && self.ecash.send_req_scanner.is_visible()
        {
            self.ecash.send_req_scanner.stop();
        }
        if !(self.tab == Tab::Receive
            && self.ecash.receive_pocket == MoneyPocket::Spending
            && !self.ecash.receive_in_flight
            && self.ecash.last_received.is_none()
            && self.dialog.is_none()
            && self.ecash.modal.is_none())
            && self.ecash.receive_scanner.is_visible()
        {
            self.ecash.receive_scanner.stop();
            self.ecash.receive_scanned_wrong_type = None;
        }
        if !(self.tab == Tab::Transfer
            && self.ecash.transfer_dir == ecash::TransferDirection::Withdraw
            && self.ecash.withdraw_options_open
            && self.ecash.withdraw_dest_mode == ecash::WithdrawDestMode::CustomAddress
            && !self.ecash.transfer_in_flight
            && self.ecash.active_withdrawal_quote_id.is_none()
            && self.ecash.last_completed_transfer.is_none()
            && self.dialog.is_none()
            && self.ecash.modal.is_none())
            && self.ecash.withdraw_addr_scanner.is_visible()
        {
            self.ecash.withdraw_addr_scanner.stop();
        }
        if !(matches!(self.ecash.modal, Some(ecash::EcashModal::JoinMint { .. }))
            && self.dialog.is_none())
            && self.ecash.mint_url_scanner.is_visible()
        {
            self.ecash.mint_url_scanner.stop();
        }
        if !(self.tab == Tab::Multisig
            && self.multisig.show_send_form
            && self.dialog.is_none()
            && self.ecash.modal.is_none())
            && self.multisig.spend_to_scanner.is_visible()
        {
            self.multisig.spend_to_scanner.stop();
        }

        // Main content canvas with generous margins
        let central_frame = egui::Frame::new()
            .fill(palette.bg_canvas)
            .inner_margin(Margin::symmetric(26, 20));

        egui::CentralPanel::default()
            .frame(central_frame)
            .show(ui, |ui| {
                self.render_page_header(ui, snap, &palette);
                match self.tab {
                    Tab::Overview => self.tab_overview(ui, snap, &palette),
                    Tab::Send => self.tab_send(ui, snap, &palette),
                    Tab::Receive => self.tab_receive(ui, snap, &palette),
                    Tab::Transfer => self.tab_transfer(ui, snap, &palette),
                    Tab::Activity => self.tab_activity(ui, snap, &palette),
                    Tab::Mints => self.tab_mints(ui, snap, &palette),
                    Tab::Addresses => self.tab_addresses(ui, snap, &palette),
                    Tab::Coins => self.tab_coins(ui, snap, &palette),
                    Tab::Multisig => self.tab_multisig(ui, snap, &palette),
                    Tab::Visualizer => self.tab_visualizer(ui, snap, &palette),
                    Tab::SoloMiner => self.tab_solo_miner(ui, snap, &palette),
                    Tab::Pool => self.tab_pool(ui, snap, &palette),
                    Tab::Node => self.tab_node(ui, snap, &palette),
                }
            });

        // Floating toast notification
        if let Some((is_err, msg, _)) = self.status_msg.clone() {
            if ui_kit::show_toast(&ctx, &palette, is_err, &msg) {
                self.status_msg = None;
            }
        }

        // Dimmed-scrim elevated modals
        self.render_dialogs(&ctx, &snap.used_addr_hashes, &palette);
        self.render_ecash_modals(&ctx, &palette);
    }
}

impl eframe::App for ScrupleApp {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.miner.running.store(false, Ordering::SeqCst);
        self.miner.single_cancel.store(true, Ordering::SeqCst);
        self.snapshot_stop.store(true, Ordering::SeqCst);
        self.pool_poller_wake.store(true, Ordering::Release);
        self.pool_directory_wake.store(true, Ordering::Release);
        if let Some(h) = self.pool_poller_handle.take() {
            let wait_deadline = Instant::now() + Duration::from_millis(400);
            while !self.pool_poller_exited.load(Ordering::Acquire) && Instant::now() < wait_deadline
            {
                thread::sleep(Duration::from_millis(20));
            }
            if self.pool_poller_exited.load(Ordering::Acquire) {
                let _ = h.join();
            }
        }
        if let Some(h) = self.pool_directory_handle.take() {
            let wait_deadline = Instant::now() + Duration::from_millis(400);
            while !self.pool_directory_exited.load(Ordering::Acquire)
                && Instant::now() < wait_deadline
            {
                thread::sleep(Duration::from_millis(20));
            }
            if self.pool_directory_exited.load(Ordering::Acquire) {
                let _ = h.join();
            }
        }
        self.rescan.shutdown();
        if let Some(h) = self.snapshot_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.miner_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.single_handle.take() {
            let _ = h.join();
        }
        self.ctx.shutdown();
        self.zeroize_all_secrets();
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if self.egui_ctx.is_none() {
            self.egui_ctx = Some(ctx.clone());
            self.rescan.set_repaint_ctx(ctx.clone());
        }

        // Smooth animation tick when mining/syncing/proving/scanning, calm 500ms tick otherwise
        let is_animating = self.miner.running.load(Ordering::Relaxed)
            || self.miner.single_running.load(Ordering::Relaxed)
            || self.miner.initializing_dataset.load(Ordering::Relaxed)
            || self.ecash.busy_label.is_some()
            || self.rescan.is_in_progress()
            || self.any_webcam_active();
        ctx.request_repaint_after(Duration::from_millis(if is_animating { 60 } else { 500 }));

        self.sample_miner_hashrate();
        self.poll_rescan_events();

        for (is_err, msg) in self.ecash.poll_events() {
            if is_err {
                self.set_err(msg);
            } else {
                self.set_ok(msg);
            }
        }
        let ecash_view_open = matches!(
            self.tab,
            Tab::Overview | Tab::Transfer | Tab::Mints | Tab::Activity
        ) || (self.tab == Tab::Send
            && self.ecash.send_pocket == MoneyPocket::Spending)
            || (self.tab == Tab::Receive && self.ecash.receive_pocket == MoneyPocket::Spending);
        if self.ecash.should_auto_poll(ecash_view_open) {
            self.ecash.trigger_auto_poll();
        }

        if let Some((is_err, msg)) = self.miner.take_event() {
            if is_err {
                self.set_err(msg);
            } else {
                self.set_ok(msg);
            }
        }

        // Auto-expire info toasts cleanly after TOAST_LIFETIME_SECS
        if let Some((is_err, _, ts)) = &self.status_msg {
            let ttl = if *is_err {
                TOAST_LIFETIME_SECS * 2
            } else {
                TOAST_LIFETIME_SECS
            };
            if ts.elapsed() > Duration::from_secs(ttl) {
                self.status_msg = None;
            }
        }

        let snap = self.snapshot.lock().unwrap().clone();
        self.maybe_reconcile_wallet(
            snap.height,
            snap.header_height,
            &snap.tip_hash,
            &snap.wallet_path,
            &snap.owned_outpoints,
            &snap.utxos,
        );

        self.render_frame_with_snapshot(ui, &snap);
    }
}

// ---------------------------------------------------------------- launch & CLI helpers

fn resolve_p2p_addr(arg: Option<String>, params: &NetworkParams, no_listen: bool) -> String {
    arg.unwrap_or_else(|| {
        if no_listen {
            "127.0.0.1:0".to_string()
        } else {
            format!("0.0.0.0:{}", params.default_p2p_port)
        }
    })
}

fn resolve_rpc_addr(arg: Option<String>, params: &NetworkParams) -> String {
    arg.unwrap_or_else(|| format!("127.0.0.1:{}", params.default_rpc_port))
}

fn collect_dns_seeds(
    cli_seeds: Vec<String>,
    params: &NetworkParams,
    no_dns_seeds: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for s in cli_seeds {
        let trimmed = s.trim().to_string();
        if !trimmed.is_empty() && seen.insert(trimmed.clone()) {
            out.push(trimmed);
        }
    }
    if !no_dns_seeds {
        for &seed in params.default_dns_seeds {
            if seen.insert(seed.to_string()) {
                out.push(seed.to_string());
            }
        }
    }
    out
}

fn check_prune(prune: Option<u64>) -> Result<(), String> {
    match prune {
        Some(n) if n < MIN_PRUNE_KEEP => Err(format!(
            "--prune {n} is too small: must be >= {MIN_PRUNE_KEEP} blocks (deeper reorgs would be impossible)"
        )),
        _ => Ok(()),
    }
}

fn check_storage_flags(prune: Option<u64>, txindex: bool) -> Result<(), String> {
    check_prune(prune)?;
    if txindex && prune.is_some() {
        return Err(
            "--txindex cannot be combined with --prune (pruned nodes discard historical block bodies needed by get_tx)"
                .into(),
        );
    }
    Ok(())
}

fn parse_tab(tab_str: &str) -> Tab {
    match tab_str.trim().to_ascii_lowercase().as_str() {
        "spending" | "ecash" | "cash" | "send" => Tab::Send,
        "receive" => Tab::Receive,
        "transfer" | "move" => Tab::Transfer,
        "activity" => Tab::Activity,
        "mints" => Tab::Mints,
        "addresses" => Tab::Addresses,
        "coins" => Tab::Coins,
        "multisig" | "cosign" => Tab::Multisig,
        "visualizer" | "charts" | "richlist" => Tab::Visualizer,
        "mining" | "miner" | "solo" | "solo-miner" => Tab::SoloMiner,
        "pool" | "pools" | "mining-pool" => Tab::Pool,
        "node" | "blocks" | "peers" => Tab::Node,
        _ => Tab::Overview,
    }
}

fn tab_requests_spending_pocket(tab_str: &str) -> bool {
    matches!(
        tab_str.trim().to_ascii_lowercase().as_str(),
        "spending" | "ecash" | "cash"
    )
}

fn dir_has_existing_scruple_data(dir: &Path) -> bool {
    dir.join("wallets").is_dir() || dir.join("chain.redb").is_file()
}

fn legacy_cwd_data_dir(cwd: &Path, network: Network) -> PathBuf {
    let base = cwd.join("data");
    match network {
        Network::Mainnet => base,
        Network::Testnet => base.join("testnet"),
        Network::Devnet => base.join("devnet"),
    }
}

fn choose_data_dir(
    explicit: Option<PathBuf>,
    os_default: PathBuf,
    cwd: Option<&Path>,
    network: Network,
) -> PathBuf {
    if let Some(dir) = explicit {
        return dir;
    }
    // Preserve seamless upgrades from v0.0.1/v0.0.2 where the default data directory was `./data`:
    // if the new OS application data directory has no `wallets/` yet and a legacy `./data` in the
    // current working directory already contains `wallets/` or `chain.redb`, continue using it.
    // macOS Finder launches (`cwd = /`) have no `/data` and therefore always use `os_default`.
    if !os_default.join("wallets").is_dir() {
        if let Some(cwd) = cwd {
            let legacy = legacy_cwd_data_dir(cwd, network);
            if legacy != os_default && dir_has_existing_scruple_data(&legacy) {
                return legacy;
            }
        }
    }
    os_default
}

fn resolve_data_dir(explicit: Option<PathBuf>, network: Network) -> PathBuf {
    if let Some(dir) = explicit {
        return dir;
    }
    let os_default = default_data_dir(network);
    let cwd = std::env::current_dir().ok();
    choose_data_dir(None, os_default, cwd.as_deref(), network)
}

/// Filter out legacy macOS LaunchServices `-psn_*` process-serial-number arguments
/// so `clap` never rejects Finder launches with an unknown-flag error.
fn filter_launch_args<I>(raw: I) -> Vec<OsString>
where
    I: IntoIterator<Item = OsString>,
{
    let mut iter = raw.into_iter();
    let mut out = Vec::new();
    if let Some(bin) = iter.next() {
        out.push(bin);
    }
    for arg in iter {
        if arg.to_str().is_some_and(|s| s.starts_with("-psn_")) {
            continue;
        }
        out.push(arg);
    }
    out
}

fn run_gui() -> Result<(), String> {
    let args = match Args::try_parse_from(filter_launch_args(std::env::args_os())) {
        Ok(a) => a,
        Err(e) => {
            if matches!(
                e.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                e.exit();
            }
            return Err(e.to_string().trim().to_string());
        }
    };
    let params = NetworkParams::for_network(args.network);
    check_storage_flags(args.prune, args.txindex)?;
    let data_dir = resolve_data_dir(args.data_dir, args.network);
    let p2p_addr = resolve_p2p_addr(args.p2p, &params, args.no_listen);
    let rpc_addr = resolve_rpc_addr(args.rpc, &params);
    let wallets_dir = args
        .wallets
        .clone()
        .unwrap_or_else(|| data_dir.join("wallets"));
    let initial_tab = parse_tab(&args.tab);
    let initial_spending_pocket = tab_requests_spending_pocket(&args.tab);
    let initial_node_blocks = args.tab.trim().eq_ignore_ascii_case("blocks");

    if let Ok(addr) = rpc_addr.parse::<std::net::SocketAddr>() {
        if !addr.ip().is_loopback() {
            eprintln!(
                "[warn] JSON-RPC is bound to non-loopback address {addr}; RPC traffic is plaintext HTTP"
            );
        }
    }

    // Resolve startup wallet (either explicit `--wallet <file>` or `--open <name>` from `--wallets`).
    let mut initial_wallet: Option<ActiveWallet> = None;
    let mut initial_unlock: Option<(String, PathBuf)> = None;
    if let Some(ref wpath) = args.wallet {
        if wpath.exists() {
            let is_enc = Wallet::is_encrypted_file(wpath)
                .map_err(|e| format!("failed to inspect wallet {}: {e}", wpath.display()))?;
            let name = wallet_store::wallet_name_from_path(wpath);
            if is_enc {
                initial_unlock = Some((name, wpath.clone()));
            } else {
                let (wallet, encrypted, lock) = wallet_store::open_wallet_locked(wpath, None)
                    .map_err(|e| format!("failed to open wallet {}: {e}", wpath.display()))?;
                initial_wallet = Some(ActiveWallet {
                    name,
                    path: wpath.clone(),
                    encrypted,
                    passphrase: None,
                    wallet,
                    _lock: lock,
                });
            }
        }
    } else if let Some(ref open_name) = args.open {
        let list = wallet_store::list_wallets(&wallets_dir, None);
        if let Some(info) = list.into_iter().find(|f| f.name == *open_name) {
            if info.encrypted {
                initial_unlock = Some((info.name, info.path));
            } else if let Ok((wallet, encrypted, lock)) =
                wallet_store::open_wallet_locked(&info.path, None)
            {
                initial_wallet = Some(ActiveWallet {
                    name: info.name,
                    path: info.path,
                    encrypted,
                    passphrase: None,
                    wallet,
                    _lock: lock,
                });
            }
        }
    }

    let env_rpc_token = std::env::var(RPC_TOKEN_ENV).ok();
    let resolved_rpc_token =
        resolve_static_rpc_token(args.rpc_token.as_deref(), env_rpc_token.as_deref())?;
    if let Some((_, true)) = resolved_rpc_token {
        eprintln!(
            "[warn] passing --rpc-token inline exposes the secret in `ps`/shell history; prefer passing a 0600 file path or setting ${RPC_TOKEN_ENV}"
        );
    }
    let static_rpc_token = resolved_rpc_token.map(|(tok, _)| tok);

    let mut pow = RandomXEngine::new();
    let chain = ChainState::open_with_config(
        params,
        &data_dir,
        ChainConfig {
            prune_keep_blocks: args.prune,
            txindex: args.txindex,
        },
        &mut pow,
    )
    .map_err(|e| {
        let msg = e.to_string();
        if msg.contains("Database already open") {
            format!(
                "data directory {} is already locked by another running scruple/scruple-gui process ({msg})",
                data_dir.display()
            )
        } else {
            format!(
                "failed to open chain state in {}: {msg}",
                data_dir.display()
            )
        }
    })?;

    let mut initial_peers = Vec::new();
    let mut seen_peers = HashSet::new();
    for p in args.peers {
        let trimmed = p.trim().to_string();
        if !trimmed.is_empty() && seen_peers.insert(trimmed.clone()) {
            initial_peers.push(trimmed);
        }
    }
    let dns_seeds = collect_dns_seeds(args.seeds, &params, args.no_dns_seeds);

    let ctx = NodeContext::new_with_config(
        chain,
        NodeContextConfig {
            listen_addr: p2p_addr,
            initial_peers,
            external_addr: args.external_addr,
            dns_seeds,
            peers_file: Some(data_dir.join(PEERS_FILENAME)),
            max_inbound: if args.no_listen {
                Some(0)
            } else {
                args.max_inbound
            },
            no_announce: args.no_listen,
            seed_mode: false,
        },
    );
    if let Err(e) = start_p2p(ctx.clone()) {
        ctx.shutdown();
        return Err(format!("failed to start P2P listener: {e}"));
    }
    let cookie = match start_rpc_with_token(
        ctx.clone(),
        rpc_addr.clone(),
        &data_dir,
        static_rpc_token.as_deref(),
    ) {
        Ok(c) => c,
        Err(e) => {
            ctx.shutdown();
            return Err(format!("failed to start RPC server: {e}"));
        }
    };
    if let Some(extra_cookie_path) = args.rpc_cookie {
        let default_cookie_path = data_dir.join(RPC_COOKIE_FILENAME);
        if extra_cookie_path != default_cookie_path {
            if let Err(e) = write_cookie_file_0600(&extra_cookie_path, &cookie) {
                ctx.shutdown();
                return Err(e);
            }
        }
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!(
                "{SYMBOL} Scruple ({TICKER}) — Post-Quantum Node & Wallet"
            ))
            .with_icon(Arc::new(icons::build_window_icon()))
            .with_inner_size([1280.0, 820.0])
            .with_min_inner_size([940.0, 620.0]),
        ..Default::default()
    };

    let explicit_wallet_path = args.wallet;
    let network = args.network;
    let pool_directory_url = args.pool_directory_url;

    eframe::run_native(
        "scruple-gui",
        options,
        Box::new(move |cc| {
            theme::install_modern_fonts(&cc.egui_ctx);
            theme::apply_theme(&cc.egui_ctx, ThemeMode::Dark);
            let mut app = ScrupleApp::new_with_pool_directory(
                ctx,
                data_dir,
                wallets_dir,
                explicit_wallet_path,
                initial_wallet,
                initial_unlock,
                network,
                rpc_addr,
                initial_tab,
                pool_directory_url,
            );
            if initial_node_blocks {
                app.node_sub_view = NodeSubView::BlocksMempool;
            }
            if initial_spending_pocket {
                app.ecash.send_pocket = MoneyPocket::Spending;
            }
            Ok(Box::new(app))
        }),
    )
    .map_err(|e| format!("GUI error: {e}"))
}

struct StartupErrorApp {
    message: String,
    copied: bool,
}

impl eframe::App for StartupErrorApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let p = Palette::for_mode(ThemeMode::Dark);
        let frame = egui::Frame::new()
            .fill(p.bg_canvas)
            .inner_margin(Margin::symmetric(24, 20));
        egui::CentralPanel::default().frame(frame).show(ui, |ui| {
            ui.label(
                egui::RichText::new(format!("{SYMBOL} Scruple — Startup Error"))
                    .size(18.0)
                    .strong()
                    .color(p.danger),
            );
            ui.add_space(8.0);
            ui.label(
                egui::RichText::new(
                    "Scruple could not start. Check the details below (for example, another Scruple instance may already be using the same data directory).",
                )
                .color(p.text_secondary),
            );
            ui.add_space(12.0);
            egui::Frame::new()
                .fill(p.bg_inset)
                .stroke(egui::Stroke::new(1.0, p.border_subtle))
                .corner_radius(egui::CornerRadius::same(8))
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(150.0)
                        .show(ui, |ui| {
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(&self.message)
                                        .monospace()
                                        .color(p.text_primary),
                                )
                                .wrap(),
                            );
                        });
                });
            ui.add_space(16.0);
            ui.horizontal(|ui| {
                let copy_label = if self.copied { "Copied!" } else { "Copy Error" };
                if ui.button(copy_label).clicked() {
                    ui.ctx().copy_text(self.message.clone());
                    self.copied = true;
                }
                if ui.button("Quit").clicked() {
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
    }
}

fn show_startup_error_window(message: &str) {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!("{SYMBOL} Scruple — Startup Error"))
            .with_icon(Arc::new(icons::build_window_icon()))
            .with_inner_size([560.0, 300.0])
            .with_min_inner_size([420.0, 220.0]),
        ..Default::default()
    };
    let msg = message.to_string();
    let _ = eframe::run_native(
        "scruple-gui-error",
        options,
        Box::new(move |cc| {
            theme::install_modern_fonts(&cc.egui_ctx);
            theme::apply_theme(&cc.egui_ctx, ThemeMode::Dark);
            Ok(Box::new(StartupErrorApp {
                message: msg,
                copied: false,
            }))
        }),
    );
}

/// SEC-14: whether the wallet may be reconciled against the current chain view.
///
/// Reconciliation is skipped while the node is in IBD (`height < header_height`), while the
/// chain view is empty (`height == 0`), or while the tip is still below the highest
/// `OutPoint::height` referenced by a pending spend — in each case the outpoint simply has
/// not been seen yet, and treating it as "vanished" would wrongly drop spend locks.
fn reconcile_allowed(height: u64, header_height: u64, pending_spent: &HashSet<OutPoint>) -> bool {
    if height == 0 || height < header_height {
        return false;
    }
    let max_pending = pending_spent.iter().map(|op| op.height).max().unwrap_or(0);
    height >= max_pending
}

fn main() {
    if let Err(e) = run_gui() {
        eprintln!("error: {e}");
        // When launched from Finder / a desktop icon (no attached TTY), show a visible
        // window instead of exiting silently. Skip in CI environments.
        if !std::io::stderr().is_terminal() && std::env::var_os("CI").is_none() {
            show_startup_error_window(&e);
        }
        std::process::exit(1);
    }
}

// ---------------------------------------------------------------- unit tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multisig::format_output_addr;
    use scruple::params::{ADDR_VERSION_MULTISIG_SQISIGN_L1, BLOCK_REWARD};
    use scruple::paths::default_data_dir_from_env;
    use scruple::rpc::SpendableUtxo;
    use scruple::types::Output;
    use scruple::wallet::WalletFileLock;

    #[test]
    fn sec14_reconcile_gated_on_ibd_and_pending_spend_heights() {
        let op = |height| OutPoint {
            height,
            tx_index: 0,
            out_index: 0,
        };
        let empty = HashSet::new();
        // Empty chain view (height 0) never reconciles.
        assert!(!reconcile_allowed(0, 0, &empty));
        // Still in IBD (tip below best header) never reconciles.
        assert!(!reconcile_allowed(10, 50, &empty));
        // Synced with no pending spends: allowed.
        assert!(reconcile_allowed(10, 10, &empty));

        // Pending spend at height 50 while chain is only at 10: must preserve locks.
        let pending: HashSet<OutPoint> = [op(5), op(50)].into_iter().collect();
        assert!(!reconcile_allowed(10, 10, &pending));
        assert!(!reconcile_allowed(49, 49, &pending));
        assert!(reconcile_allowed(50, 50, &pending));
        assert!(reconcile_allowed(60, 60, &pending));
    }

    #[test]
    fn gui_parse_scruples_and_launch_guards() {
        assert_eq!(parse_scruples("0.1").unwrap(), 10_000_000);
        assert_eq!(short("wss://pöol.example/åäö/path", 6), "wss://…ö/path");
        assert_eq!(parse_scruples("0.00000001").unwrap(), 1);
        assert_eq!(parse_scruples("℈0.00005").unwrap(), DUST_FLOOR);
        assert_eq!(parse_scruples("℈ 0.00005").unwrap(), DUST_FLOOR);
        assert_eq!(fmt_xsl_sym(GRAINS_PER_SCRUPLE), "℈ 1.00 XSL");
        assert_eq!(fmt_xsl_signed(GRAINS_PER_SCRUPLE as i64), "+℈ 1.00");
        assert_eq!(fmt_xsl_signed(-(GRAINS_PER_SCRUPLE as i64)), "-℈ 1.00");
        assert!(parse_scruples("-1").is_err());
        assert!(parse_scruples("NaN").is_err());
        assert!(parse_scruples("1e20").is_err());
        assert!(parse_scruples("0.000000001").is_err());
        assert_eq!(fmt_xsl(DUST_FLOOR), "0.00005");
        assert_eq!(fmt_xsl(GRAINS_PER_SCRUPLE), "1.00");
        assert_eq!(fmt_grains(0), "0");
        assert_eq!(fmt_grains(999), "999");
        assert_eq!(fmt_grains(1_000), "1,000");
        assert_eq!(fmt_grains(DUST_FLOOR), "5,000");
        assert_eq!(fmt_grains(GRAINS_PER_SCRUPLE), "100,000,000");
        assert_eq!(fmt_grains(1_749_994_359), "1,749,994,359");

        let args = Args::try_parse_from(["scruple-gui"]).unwrap();
        assert_eq!(args.network, Network::Mainnet);
        assert!(args.data_dir.is_none());
        assert!(args.wallet.is_none());
        assert!(args.wallets.is_none());
        assert!(args.open.is_none());
        assert!(args.rpc_cookie.is_none());
        assert!(args.rpc_token.is_none());
        let params = NetworkParams::for_network(args.network);
        assert!(!args.no_listen);
        assert_eq!(
            resolve_p2p_addr(args.p2p, &params, args.no_listen),
            "0.0.0.0:18333"
        );
        assert_eq!(resolve_rpc_addr(args.rpc, &params), "127.0.0.1:18332");
        let args_private = Args::try_parse_from(["scruple-gui", "--no-listen"]).unwrap();
        assert!(args_private.no_listen);
        assert_eq!(
            resolve_p2p_addr(args_private.p2p, &params, args_private.no_listen),
            "127.0.0.1:0"
        );
        assert!(check_prune(Some(10)).is_err());
        assert!(check_prune(Some(MIN_PRUNE_KEEP)).is_ok());
        assert!(check_storage_flags(Some(MIN_PRUNE_KEEP), true).is_err());
        assert!(check_storage_flags(None, true).is_ok());

        let args_multi = Args::try_parse_from([
            "scruple-gui",
            "--network",
            "testnet",
            "--data-dir",
            "./t1",
            "--wallets",
            "./my-wallets",
            "--open",
            "alice",
            "--wallet",
            "./home1.json",
            "--rpc-cookie",
            "./extra.cookie",
            "--rpc-token",
            "./lan.token",
            "--external-addr",
            "203.0.113.10:28333",
            "--no-dns-seeds",
            "--txindex",
        ])
        .unwrap();
        assert_eq!(args_multi.network, Network::Testnet);
        assert_eq!(args_multi.data_dir, Some(PathBuf::from("./t1")));
        assert_eq!(args_multi.wallets, Some(PathBuf::from("./my-wallets")));
        assert_eq!(args_multi.open.as_deref(), Some("alice"));
        assert_eq!(args_multi.wallet, Some(PathBuf::from("./home1.json")));
        assert_eq!(args_multi.rpc_cookie, Some(PathBuf::from("./extra.cookie")));
        assert_eq!(args_multi.rpc_token.as_deref(), Some("./lan.token"));
        assert!(args_multi.txindex);
        assert!(args_multi.no_dns_seeds);
        let test_params = NetworkParams::for_network(args_multi.network);
        assert_eq!(
            resolve_p2p_addr(args_multi.p2p, &test_params, args_multi.no_listen),
            "0.0.0.0:28333"
        );
        assert_eq!(
            resolve_rpc_addr(args_multi.rpc, &test_params),
            "127.0.0.1:28332"
        );
        assert!(collect_dns_seeds(args_multi.seeds.clone(), &test_params, true).is_empty());
        assert_eq!(
            collect_dns_seeds(args_multi.seeds, &test_params, false).len(),
            4
        );

        assert!(Args::try_parse_from(["scruple-gui", "--nostr-anchor", "00"]).is_err());
        assert!(Args::try_parse_from(["scruple-gui", "--genesis-time", "1800000000"]).is_err());

        // Platform default data-dir resolution (Finder launches with cwd = `/` must never use `./data`)
        assert_eq!(
            default_data_dir_from_env(
                Network::Mainnet,
                "macos",
                Some("/Users/alice"),
                None,
                None,
                None
            ),
            PathBuf::from("/Users/alice")
                .join("Library")
                .join("Application Support")
                .join("Scruple")
        );
        assert_eq!(
            default_data_dir_from_env(
                Network::Testnet,
                "macos",
                Some("/Users/alice"),
                None,
                None,
                None
            ),
            PathBuf::from("/Users/alice")
                .join("Library")
                .join("Application Support")
                .join("Scruple")
                .join("testnet")
        );
        assert_eq!(
            default_data_dir_from_env(
                Network::Mainnet,
                "linux",
                Some("/home/alice"),
                Some("/custom/xdg"),
                None,
                None
            ),
            PathBuf::from("/custom/xdg").join("scruple")
        );
        assert_eq!(
            default_data_dir_from_env(
                Network::Devnet,
                "linux",
                Some("/home/alice"),
                Some("relative/ignored"),
                None,
                None
            ),
            PathBuf::from("/home/alice")
                .join(".local")
                .join("share")
                .join("scruple")
                .join("devnet")
        );
        assert_eq!(
            default_data_dir_from_env(
                Network::Mainnet,
                "windows",
                None,
                None,
                Some("C:\\Users\\Alice\\AppData\\Roaming"),
                None
            ),
            PathBuf::from("C:\\Users\\Alice\\AppData\\Roaming").join("Scruple")
        );
        assert_eq!(
            resolve_data_dir(Some(PathBuf::from("/tmp/custom")), Network::Testnet),
            PathBuf::from("/tmp/custom")
        );

        // Legacy `./data` fallback for upgrading v0.0.1/v0.0.2 users:
        // - Fresh install (no `./data`) uses `os_default`.
        // - Existing `./data/wallets` with empty `os_default` keeps using `./data`.
        // - Once `os_default/wallets` exists, `os_default` takes precedence.
        let tmp_root = std::env::temp_dir().join(format!(
            "scruple-gui-datadir-fallback-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp_root);
        let fake_cwd = tmp_root.join("cwd");
        let fake_os = tmp_root.join("os_default");
        std::fs::create_dir_all(&fake_cwd).unwrap();
        std::fs::create_dir_all(&fake_os).unwrap();
        assert_eq!(
            choose_data_dir(None, fake_os.clone(), Some(&fake_cwd), Network::Mainnet),
            fake_os
        );
        std::fs::create_dir_all(fake_cwd.join("data").join("wallets")).unwrap();
        assert_eq!(
            choose_data_dir(None, fake_os.clone(), Some(&fake_cwd), Network::Mainnet),
            fake_cwd.join("data")
        );
        assert_eq!(
            choose_data_dir(None, fake_os.clone(), Some(&fake_cwd), Network::Testnet),
            fake_os
        );
        std::fs::create_dir_all(fake_os.join("wallets")).unwrap();
        assert_eq!(
            choose_data_dir(None, fake_os.clone(), Some(&fake_cwd), Network::Mainnet),
            fake_os
        );
        let _ = std::fs::remove_dir_all(&tmp_root);

        // Legacy macOS LaunchServices `-psn_*` args are stripped before clap parsing.
        let filtered = filter_launch_args([
            OsString::from("scruple-gui"),
            OsString::from("-psn_0_123456"),
            OsString::from("--network"),
            OsString::from("testnet"),
        ]);
        let parsed = Args::try_parse_from(filtered).unwrap();
        assert_eq!(parsed.network, Network::Testnet);
    }

    #[test]
    fn gui_send_default_empty_coin_control_freeze_and_send_max_invariants() {
        assert_eq!(DEFAULT_SEND_AMOUNT, "");

        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        let (mut wallet, _) = Wallet::create_new();
        let addr0 = wallet.keys[0].addr_hash().unwrap();
        let valid_v1 = wallet.keys[0].address.clone();

        // Mine 2 blocks so block 1 coinbase (1 XSL) is mature on devnet (maturity = 2).
        chain.mine_one_block(addr0, &mut pow).unwrap();
        chain.mine_one_block(addr0, &mut pow).unwrap();
        chain.mine_one_block(addr0, &mut pow).unwrap();

        let owned = chain.utxos_for_addresses(&[addr0]);
        let next_h = chain.height() + 1;
        let maturity = chain.params.coinbase_maturity;
        let spendable_list: Vec<SpendableUtxo> = owned
            .iter()
            .map(|(op, u)| SpendableUtxo {
                outpoint: *op,
                utxo: u.clone(),
                mature: !u.is_coinbase || next_h >= op.height.saturating_add(maturity),
            })
            .collect();
        let mature_ops: Vec<(OutPoint, Utxo)> = spendable_list
            .iter()
            .filter(|s| s.mature)
            .map(|s| (s.outpoint, s.utxo.clone()))
            .collect();
        assert!(mature_ops.len() >= 2);

        // Freeze the second mature coin so Send Max only sweeps the first unfrozen coin.
        wallet.freeze_outpoint(mature_ops[1].0);
        let unfrozen_mature = vec![mature_ops[0].clone()];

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
        let tmp_dir =
            std::env::temp_dir().join(format!("scruple_gui_unified_send_{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp_dir);
        let tmp_wallet = tmp_dir.join("test.json");
        let lock = WalletFileLock::acquire(&tmp_wallet).expect("acquire test lock");

        let active = ActiveWallet {
            name: "test".into(),
            path: tmp_wallet.clone(),
            encrypted: false,
            passphrase: None,
            wallet,
            _lock: lock,
        };
        let mut app = ScrupleApp::new(
            ctx,
            tmp_dir.clone(),
            tmp_dir.clone(),
            Some(tmp_wallet.clone()),
            Some(active),
            None,
            Network::Devnet,
            "127.0.0.1:18332".into(),
            Tab::Overview,
        );
        assert_eq!(app.view.send_amount, "");
        assert!(!app.view.send_max);
        assert!(!app.view.use_selected_coins);

        let snap = UiSnapshot {
            utxos: spendable_list,
            mature_utxos: unfrozen_mature.clone(),
            ..UiSnapshot::default()
        };

        // Empty default amount is rejected cleanly.
        let (v1, h1) = scruple::crypto::parse_address(&valid_v1).unwrap();
        assert!(app.build_send_preview(&snap, v1, h1).is_err());

        // Sub-dust amount is rejected cleanly.
        app.view.send_amount = "0.00004999".into();
        assert!(app.build_send_preview(&snap, v1, h1).is_err());

        // Fixed 0.5 XSL at 1 gr/B builds exact 1-in 2-out preview.
        app.view.send_amount = "0.5".into();
        app.view.send_fee_rate = 1;
        let (_, prev) = app.build_send_preview(&snap, v1, h1).unwrap();
        assert_eq!(prev.send_amount, 50_000_000);
        assert_eq!(prev.output_count, 2);
        assert_eq!(prev.fee, prev.exact_bytes as u64);

        // Send Max sweeps only unfrozen coin with zero change (1 output) and also works for xsl2:.
        app.view.send_max = true;
        app.view.send_fee_rate = 2;
        let (chosen, max_prev) = app
            .build_send_preview(&snap, ADDR_VERSION_MULTISIG_SQISIGN_L1, [0x77u8; 32])
            .unwrap();
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].0, unfrozen_mature[0].0);
        assert_eq!(max_prev.output_count, 1);
        assert_eq!(max_prev.change_amount, 0);
        assert_eq!(max_prev.send_amount + max_prev.fee, BLOCK_REWARD);

        // Clean shutdown
        app.snapshot_stop.store(true, Ordering::SeqCst);
        if let Some(h) = app.snapshot_handle.take() {
            let _ = h.join();
        }
        drop(app);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn coins_show_the_owning_address_label() {
        let params = NetworkParams::for_network(Network::Devnet);
        let chain = ChainState::new_in_memory(params);
        let node = NodeContext::new_with_config(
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
        let tmp =
            std::env::temp_dir().join(format!("scruple_gui_coin_label_{}", std::process::id()));
        fs::create_dir_all(&tmp).unwrap();
        let (mut wallet, _) = Wallet::create_new();
        let hash = wallet.keys[0].addr_hash().unwrap();
        wallet.set_label(
            wallet.keys[0].address.clone(),
            "Savings label with a deliberately long address tag for narrow layouts",
        );
        wallet.set_label("1:0:0", "Savings account January");
        wallet.set_label("1:0:1", "Other coin");
        wallet.set_label("123456789012:123456:54321", "Savings February account");
        let path = tmp.join("test.json");
        let active = ActiveWallet {
            name: "test".into(),
            path: path.clone(),
            encrypted: false,
            passphrase: None,
            wallet,
            _lock: WalletFileLock::acquire(&path).unwrap(),
        };
        let mut app = ScrupleApp::new(
            node,
            tmp.clone(),
            tmp.clone(),
            None,
            Some(active),
            None,
            Network::Devnet,
            "127.0.0.1:0".into(),
            Tab::Coins,
        );
        let snap = UiSnapshot {
            height: 100,
            utxos: vec![
                SpendableUtxo {
                    outpoint: OutPoint {
                        height: 1,
                        tx_index: 0,
                        out_index: 0,
                    },
                    utxo: Utxo {
                        txid: [1; 32],
                        output: Output::new_v1(hash, 10_000),
                        is_coinbase: false,
                    },
                    mature: true,
                },
                SpendableUtxo {
                    outpoint: OutPoint {
                        height: 1,
                        tx_index: 0,
                        out_index: 1,
                    },
                    utxo: Utxo {
                        txid: [1; 32],
                        output: Output::new_v1([0x22; 32], 10_000),
                        is_coinbase: false,
                    },
                    mature: true,
                },
                SpendableUtxo {
                    outpoint: OutPoint {
                        height: 123456789012,
                        tx_index: 123456,
                        out_index: 54321,
                    },
                    utxo: Utxo {
                        txid: [2; 32],
                        output: Output::new_v1([0x33; 32], 10_000),
                        is_coinbase: false,
                    },
                    mature: true,
                },
                SpendableUtxo {
                    outpoint: OutPoint {
                        height: u64::MAX,
                        tx_index: u32::MAX,
                        out_index: u32::MAX,
                    },
                    utxo: Utxo {
                        txid: [3; 32],
                        output: Output::new_v1([0x44; 32], 10_000),
                        is_coinbase: false,
                    },
                    mature: true,
                },
            ],
            ..UiSnapshot::default()
        };
        let ctx = egui::Context::default();
        let palette = Palette::for_mode(ThemeMode::Dark);
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(520.0, 800.0),
            )),
            ..Default::default()
        };
        let mut output = ctx.run_ui(raw, |ui| app.tab_coins(ui, &snap, &palette));
        let displayed = output.shapes.iter().any(|shape| match &shape.shape {
            egui::Shape::Text(text) => {
                text.galley.job.text.contains("dxsl1p") && text.galley.job.text.contains('…')
            }
            _ => false,
        });
        let any_legacy_displayed = output.shapes.iter().any(|shape| match &shape.shape {
            egui::Shape::Text(text) => {
                text.galley.job.text.contains("xsl1:") || text.galley.job.text.contains("xsl2:")
            }
            _ => false,
        });
        assert!(
            !any_legacy_displayed,
            "Coins tab must never render legacy xsl1:/xsl2: addresses"
        );
        let outpoint_displayed = output.shapes.iter().any(|shape| match &shape.shape {
            egui::Shape::Text(text) => text.galley.job.text.contains("1:0:0"),
            _ => false,
        });
        let coin_label_identifiable = output.shapes.iter().any(|shape| match &shape.shape {
            egui::Shape::Text(text) => {
                let rendered: String = text
                    .galley
                    .rows
                    .iter()
                    .flat_map(|row| row.glyphs.iter().map(|glyph| glyph.chr))
                    .collect();
                rendered.starts_with("1:0:0") && rendered.contains("Savings")
            }
            _ => false,
        });
        let expected_bech = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &hash);
        let address_not_elided = output.shapes.iter().any(|shape| match &shape.shape {
            egui::Shape::Text(text) => {
                text.galley.job.text.contains(&expected_bech[..7])
                    && text
                        .galley
                        .job
                        .text
                        .ends_with(&expected_bech[expected_bech.len() - 7..])
                    && !text.galley.elided
            }
            _ => false,
        });
        let second_outpoint_count = output
            .shapes
            .iter()
            .filter(|shape| match &shape.shape {
                egui::Shape::Text(text) => text.galley.job.text.contains("1:0:1"),
                _ => false,
            })
            .count();
        let elided_title_pos = output.shapes.iter().find_map(|shape| match &shape.shape {
            egui::Shape::Text(text)
                if text.galley.job.text.starts_with("UTXO 184467440737") && text.galley.elided =>
            {
                Some(text.pos + egui::vec2(4.0, 4.0))
            }
            _ => None,
        });
        let elided_address_pos = output.shapes.iter().find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.job.text.starts_with("184467440737") => {
                Some(text.pos + egui::vec2(4.0, 4.0))
            }
            _ => None,
        });
        let long_outpoint_title_identifiable =
            output.shapes.iter().any(|shape| match &shape.shape {
                egui::Shape::Text(text) => {
                    let rendered: String = text
                        .galley
                        .rows
                        .iter()
                        .flat_map(|row| row.glyphs.iter().map(|glyph| glyph.chr))
                        .collect();
                    let mut parts = rendered.splitn(2, '·');
                    let key_part = parts.next().unwrap_or_default().trim();
                    let label_part = parts.next().unwrap_or_default().trim();
                    key_part.starts_with("12345") && !label_part.is_empty() && label_part != "…"
                }
                _ => false,
            });
        let long_title_rendered: Vec<String> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.job.text.contains("Savings February") => {
                    Some(
                        text.galley
                            .rows
                            .iter()
                            .flat_map(|row| row.glyphs.iter().map(|glyph| glyph.chr))
                            .collect(),
                    )
                }
                _ => None,
            })
            .collect();
        output.textures_delta.clear();
        let mut wide_output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1800.0, 800.0),
                )),
                ..Default::default()
            },
            |ui| app.tab_coins(ui, &snap, &palette),
        );
        let full_address = expected_bech.clone();
        let wide_shows_full_address = wide_output.shapes.iter().any(|shape| match &shape.shape {
            egui::Shape::Text(text) => {
                text.galley.job.text.contains(&full_address)
                    && text.galley.job.text.contains(
                        "Savings label with a deliberately long address tag for narrow layouts",
                    )
                    && !text.galley.elided
            }
            _ => false,
        });
        wide_output.textures_delta.clear();
        let hover_pos = elided_title_pos.expect("fixture must contain an elided coin title");
        ctx.all_styles_mut(|s| s.interaction.tooltip_delay = 0.0);
        let mut hover_warmup = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(520.0, 800.0),
                )),
                events: vec![egui::Event::PointerMoved(hover_pos)],
                time: Some(10.0),
                ..Default::default()
            },
            |ui| app.tab_coins(ui, &snap, &palette),
        );
        hover_warmup.textures_delta.clear();
        for time in [11.0, 12.0, 13.0] {
            let mut frame = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(520.0, 800.0),
                    )),
                    time: Some(time),
                    ..Default::default()
                },
                |ui| app.tab_coins(ui, &snap, &palette),
            );
            frame.textures_delta.clear();
        }
        let mut hover = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(520.0, 800.0),
                )),
                time: Some(14.0),
                ..Default::default()
            },
            |ui| app.tab_coins(ui, &snap, &palette),
        );
        let hover_titles: Vec<String> = hover
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text)
                    if text.galley.job.text.starts_with("UTXO 184467440737") =>
                {
                    Some(text.galley.job.text.clone())
                }
                _ => None,
            })
            .collect();
        hover.textures_delta.clear();
        let address_pos = elided_address_pos.expect("fixture must contain an elided address row");
        for time in [20.0, 21.0, 22.0, 23.0] {
            let mut frame = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(520.0, 800.0),
                    )),
                    events: if time == 20.0 {
                        vec![egui::Event::PointerMoved(address_pos)]
                    } else {
                        Vec::new()
                    },
                    time: Some(time),
                    ..Default::default()
                },
                |ui| app.tab_coins(ui, &snap, &palette),
            );
            frame.textures_delta.clear();
        }
        let mut address_hover = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(520.0, 800.0),
                )),
                time: Some(24.0),
                ..Default::default()
            },
            |ui| app.tab_coins(ui, &snap, &palette),
        );
        let address_row_count = address_hover
            .shapes
            .iter()
            .filter(|shape| match &shape.shape {
                egui::Shape::Text(text) => text.galley.job.text.starts_with("184467440737"),
                _ => false,
            })
            .count();
        let custom_address_tooltip = address_hover.shapes.iter().any(|shape| match &shape.shape {
            egui::Shape::Text(text) => text.galley.job.text.starts_with("Address: dxsl1p"),
            _ => false,
        });
        address_hover.textures_delta.clear();
        app.snapshot_stop.store(true, Ordering::SeqCst);
        if let Some(h) = app.snapshot_handle.take() {
            let _ = h.join();
        }
        drop(app);
        let _ = fs::remove_dir_all(&tmp);
        assert!(displayed, "coin row should show its owning address label");
        assert!(
            outpoint_displayed,
            "labeled coin row must preserve its outpoint"
        );
        assert!(
            coin_label_identifiable && wide_shows_full_address,
            "narrow coin label identifiable: {coin_label_identifiable}; wide full address visible: {wide_shows_full_address}"
        );
        assert!(
            address_not_elided,
            "address line must show the identifying prefix and suffix without elision"
        );
        assert_eq!(second_outpoint_count, 1, "outpoint must not be duplicated");
        assert_eq!(hover_titles.len(), 2, "expected row and one tooltip: position={hover_pos:?}, pointer={:?}, titles={hover_titles:?}", ctx.input(|i| i.pointer.hover_pos()));
        assert_eq!(
            address_row_count, 1,
            "automatic tooltip must not repeat the address row"
        );
        assert!(
            custom_address_tooltip,
            "custom address tooltip must remain visible"
        );
        assert!(
            long_outpoint_title_identifiable,
            "a long outpoint must leave the coin label's distinctive middle visible: {long_title_rendered:?}"
        );
    }

    #[test]
    fn receive_preview_never_returns_change_address_and_skips_used() {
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
        let tmp_dir =
            std::env::temp_dir().join(format!("scruple_gui_recv_prev_{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp_dir);
        let (mut wallet, _, path, lock) =
            wallet_store::create_wallet_locked(&tmp_dir, "hd", None).unwrap();
        let hash0 = wallet.keys[0].addr_hash().unwrap();
        wallet.set_label(wallet.keys[0].address.clone(), "Recent address label");
        let addr0 = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &hash0);
        let chg1 = wallet.try_next_change_address().unwrap();
        assert!(chg1.is_change());
        let hash2 = wallet
            .try_next_receive_address()
            .unwrap()
            .addr_hash()
            .unwrap();
        let addr2 = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &hash2);

        let active = ActiveWallet {
            name: "hd".into(),
            path: path.clone(),
            encrypted: false,
            passphrase: None,
            wallet,
            _lock: lock,
        };
        let mut app = ScrupleApp::new(
            ctx,
            tmp_dir.clone(),
            tmp_dir.clone(),
            None,
            Some(active),
            None,
            Network::Devnet,
            "127.0.0.1:18332".into(),
            Tab::Receive,
        );

        let mut snap = UiSnapshot::default();
        let p0 = app.next_unused_receive_preview(&snap).unwrap();
        assert_eq!(p0.0, Some(0));
        assert_eq!(p0.1, addr0);

        snap.used_addr_hashes.insert(hash0);
        let p2 = app.next_unused_receive_preview(&snap).unwrap();
        assert_eq!(p2.0, Some(2));
        assert_eq!(p2.1, addr2);

        app.ecash.receive_pocket = MoneyPocket::Saving;
        let render = egui::Context::default();
        let palette = Palette::for_mode(ThemeMode::Dark);
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1800.0, 1200.0),
            )),
            ..Default::default()
        };
        let mut output = render.run_ui(raw, |ui| app.tab_receive(ui, &snap, &palette));
        let texts: Vec<&str> = output
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.job.text.as_str()),
                _ => None,
            })
            .collect();
        let label_visible = texts.iter().any(|t| t.contains("Recent address label"));
        let recent_bech32m = texts.iter().any(|t| t.contains(&addr0[..9]));
        let hero_bech32m = texts.contains(&addr2.as_str());
        let any_legacy_or_toggle = texts.iter().any(|t| {
            *t == "Legacy" || *t == "Bech32m" || t.contains("xsl1:") || t.contains("xsl2:")
        });
        output.textures_delta.clear();
        assert!(label_visible, "recent row keeps its label");
        assert!(recent_bech32m, "recent row uses Bech32m");
        assert!(hero_bech32m, "hero uses Bech32m for index 2");
        assert!(
            !any_legacy_or_toggle,
            "Receive tab must never show Legacy toggle or legacy addresses"
        );

        // Both legacy and Bech32m records always convert to canonical Bech32m;
        // an invalid record must remain visible verbatim.
        assert_eq!(app.receive_address_display(&addr0), addr0);
        assert_eq!(
            app.receive_address_display(&format!("xsl1:{}", hex::encode(hash0))),
            addr0
        );
        assert_eq!(
            app.receive_address_display("invalid test address"),
            "invalid test address"
        );
        assert_eq!(app.receive_address_display(""), "");
        assert_eq!(
            app.receive_address_display(" invalid test address "),
            " invalid test address "
        );

        let sample_hash = [0x5a; 32];
        for network in [Network::Mainnet, Network::Testnet, Network::Devnet] {
            app.network = network;
            for version in [ADDR_VERSION_SQISIGN_L1, ADDR_VERSION_MULTISIG_SQISIGN_L1] {
                let legacy = scruple::crypto::format_address(version, &sample_hash);
                let bech32m = format_address_bech32m(network, version, &sample_hash);
                assert_eq!(app.receive_address_display(&legacy), bech32m);
                assert_eq!(app.receive_address_display(&bech32m), bech32m);
            }
        }

        // Even a malformed stored record remains visible in both the hero and
        // Recent Addresses; it must not masquerade as an empty wallet.
        app.network = Network::Devnet;
        let saved_address = {
            let mut guard = app.active_wallet.lock().unwrap();
            let wallet = &mut guard.as_mut().unwrap().wallet;
            std::mem::replace(&mut wallet.keys[0].address, "invalid-test-address".into())
        };
        let invalid_ctx = egui::Context::default();
        let mut invalid_output = invalid_ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1800.0, 1200.0),
                )),
                ..Default::default()
            },
            |ui| app.tab_receive(ui, &UiSnapshot::default(), &palette),
        );
        let invalid_count = invalid_output
            .shapes
            .iter()
            .filter(|shape| match &shape.shape {
                egui::Shape::Text(text) => text.galley.job.text.contains("invalid-test-address"),
                _ => false,
            })
            .count();
        invalid_output.textures_delta.clear();
        {
            let mut guard = app.active_wallet.lock().unwrap();
            guard.as_mut().unwrap().wallet.keys[0].address = saved_address;
        }
        assert!(
            invalid_count >= 2,
            "malformed address must remain in hero and recent rows"
        );

        // Both receive and change records must present canonical Bech32m for every network.
        let keys = app
            .active_wallet
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .wallet
            .keys
            .clone();
        assert!(keys.iter().any(|key| key.is_change()));
        for network in [Network::Mainnet, Network::Testnet, Network::Devnet] {
            app.network = network;
            for key in &keys {
                let address = app.receive_key_display(key);
                let parsed = scruple::crypto::parse_address_for_network(&address, network).unwrap();
                assert_eq!(
                    parsed,
                    (ADDR_VERSION_SQISIGN_L1, key.addr_hash().unwrap(), false)
                );
            }
        }

        app.network = Network::Devnet;
        app.derive_next_receive(&snap.used_addr_hashes);
        assert!(
            app.status_msg
                .as_ref()
                .is_some_and(|(is_err, text, _)| !*is_err && text.contains("dxsl1p")),
            "receive derivation notification should always use Bech32m"
        );

        app.snapshot_stop.store(true, Ordering::SeqCst);
        if let Some(h) = app.snapshot_handle.take() {
            let _ = h.join();
        }
        drop(app);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn receive_saving_qr_layout_stays_within_viewport() {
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
        let tmp_dir =
            std::env::temp_dir().join(format!("scruple_gui_recv_layout_{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp_dir);
        let (mut wallet, _, path, lock) =
            wallet_store::create_wallet_locked(&tmp_dir, "hd", None).unwrap();
        let hash0 = wallet.keys[0].addr_hash().unwrap();
        let hash2 = wallet
            .try_next_receive_address()
            .unwrap()
            .addr_hash()
            .unwrap();
        let addr2 = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &hash2);

        let active = ActiveWallet {
            name: "hd".into(),
            path,
            encrypted: false,
            passphrase: None,
            wallet,
            _lock: lock,
        };
        let mut app = ScrupleApp::new(
            ctx,
            tmp_dir.clone(),
            tmp_dir.clone(),
            None,
            Some(active),
            None,
            Network::Devnet,
            "127.0.0.1:18332".into(),
            Tab::Receive,
        );
        app.ecash.receive_pocket = MoneyPocket::Saving;

        let mut snap = UiSnapshot::default();
        snap.used_addr_hashes.insert(hash0);
        let palette = Palette::for_mode(ThemeMode::Dark);

        // Helper: run 3 frames so ScrollArea layout settles, returning text rects.
        let render_texts = |app: &mut ScrupleApp, width: f32, height: f32| {
            let egui_ctx = egui::Context::default();
            let mut last_texts: Vec<(String, egui::Rect)> = Vec::new();
            for _ in 0..3 {
                let raw = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, height),
                    )),
                    ..Default::default()
                };
                let mut out = egui_ctx.run_ui(raw, |ui| {
                    egui::CentralPanel::default()
                        .frame(
                            egui::Frame::new()
                                .fill(palette.bg_canvas)
                                .inner_margin(egui::Margin::symmetric(26, 20)),
                        )
                        .show(ui, |ui| {
                            app.tab_receive(ui, &snap, &palette);
                        });
                });
                last_texts = out
                    .shapes
                    .iter()
                    .filter_map(|s| match &s.shape {
                        egui::Shape::Text(t) => Some((
                            t.galley.job.text.clone(),
                            t.galley.rect.translate(t.pos.to_vec2()),
                        )),
                        _ => None,
                    })
                    .collect();
                out.textures_delta.clear();
            }
            last_texts
        };

        let find_text = |texts: &[(String, egui::Rect)], needle: &str| -> egui::Rect {
            texts
                .iter()
                .find(|(t, _)| t.contains(needle))
                .map(|(_, r)| *r)
                .unwrap_or_else(|| panic!("missing expected text {needle:?}"))
        };

        // 1. Desktop two-column widths (including the breakpoint edge 660px and typical 960px).
        for viewport_w in [960.0_f32, 700.0_f32] {
            app.view.recv_request_amount.clear();
            let texts = render_texts(&mut app, viewport_w, 900.0);

            let qr_caption = find_text(&texts, "Click QR to enlarge");
            let eyebrow = find_text(&texts, "NEXT UNUSED RECEIVE ADDRESS");
            let hero_addr = find_text(&texts, &addr2);
            let copy_btn = find_text(&texts, "Copy Address");
            let derive_btn = find_text(&texts, "Derive Fresh Address");
            let show_change = find_text(&texts, "Show change addresses");
            let bal_hdr = find_text(&texts, "BALANCE & ACTIONS");

            // QR column must sit on the left (~220px wide + card padding), not expand across the viewport.
            assert!(
                qr_caption.max.x < 300.0,
                "at {viewport_w}px, QR caption should stay in left column, got {qr_caption:?}"
            );
            // Details column must sit to the right of the QR column and completely inside the viewport.
            assert!(
                eyebrow.min.x > qr_caption.max.x,
                "at {viewport_w}px, details eyebrow ({eyebrow:?}) should be to the right of QR column ({qr_caption:?})"
            );
            for (name, rect) in [
                ("eyebrow", eyebrow),
                ("hero_addr", hero_addr),
                ("copy_btn", copy_btn),
                ("derive_btn", derive_btn),
                ("show_change", show_change),
                ("bal_hdr", bal_hdr),
            ] {
                assert!(
                    rect.max.x <= viewport_w - 8.0,
                    "at {viewport_w}px, {name} overflowed viewport right edge: {rect:?}"
                );
            }
            // Hero address must get proper wrapping width, not get crushed to a narrow sliver.
            assert!(
                hero_addr.width() >= 180.0,
                "at {viewport_w}px, hero address was crushed too narrow: {hero_addr:?}"
            );
        }

        // 2. Long payment request caption must wrap within the QR column without pushing details off-screen.
        app.view.recv_request_amount = "12345.67890123".into();
        let req_texts = render_texts(&mut app, 960.0, 900.0);
        let req_caption = find_text(&req_texts, "Payment request");
        let req_eyebrow = find_text(&req_texts, "NEXT UNUSED RECEIVE ADDRESS");
        let req_copy_link = find_text(&req_texts, "Copy Payment Link");
        assert!(
            req_caption.max.x < 300.0,
            "payment request caption expanded QR column too wide: {req_caption:?}"
        );
        assert!(
            req_eyebrow.min.x > req_caption.max.x && req_eyebrow.max.x <= 952.0,
            "details column displaced with payment request active: {req_eyebrow:?}"
        );
        assert!(
            req_copy_link.max.x <= 952.0,
            "Copy Payment Link button overflowed viewport: {req_copy_link:?}"
        );

        // 3. Narrow stacked layout (< 600px card width): QR centered above details, all within viewport.
        app.view.recv_request_amount.clear();
        let narrow_w = 500.0_f32;
        let narrow_texts = render_texts(&mut app, narrow_w, 900.0);
        let narrow_qr_caption = find_text(&narrow_texts, "Click QR to enlarge");
        let narrow_eyebrow = find_text(&narrow_texts, "NEXT UNUSED RECEIVE ADDRESS");
        let narrow_hero_addr = find_text(&narrow_texts, &addr2);
        assert!(
            (narrow_qr_caption.center().x - narrow_w * 0.5).abs() < 30.0,
            "narrow QR caption should be horizontally centered: {narrow_qr_caption:?}"
        );
        assert!(
            narrow_eyebrow.min.y > narrow_qr_caption.max.y,
            "narrow details should stack below QR: qr={narrow_qr_caption:?} details={narrow_eyebrow:?}"
        );
        assert!(
            narrow_hero_addr.max.x <= narrow_w - 8.0,
            "narrow hero address overflowed viewport: {narrow_hero_addr:?}"
        );

        app.snapshot_stop.store(true, Ordering::SeqCst);
        if let Some(h) = app.snapshot_handle.take() {
            let _ = h.join();
        }
        drop(app);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn gui_output_address_formatting_smoke() {
        let mut dummy = Output::new_v1([0x11u8; 32], 5000);
        assert_eq!(
            format_output_addr(dummy.addr_version, &dummy.addr_hash),
            format!("xsl1:{}", "11".repeat(32))
        );
        dummy.addr_version = ADDR_VERSION_MULTISIG_SQISIGN_L1;
        assert_eq!(
            format_output_addr(dummy.addr_version, &dummy.addr_hash),
            format!("xsl2:{}", "11".repeat(32))
        );
    }

    #[test]
    fn parse_tab_handles_visualizer_and_pool_aliases() {
        assert_eq!(parse_tab("spending"), Tab::Send);
        assert_eq!(parse_tab("ecash"), Tab::Send);
        assert!(tab_requests_spending_pocket("spending"));
        assert!(tab_requests_spending_pocket("ecash"));
        assert!(!tab_requests_spending_pocket("send"));
        assert_eq!(parse_tab("transfer"), Tab::Transfer);
        assert_eq!(parse_tab("move"), Tab::Transfer);
        assert_eq!(parse_tab("mints"), Tab::Mints);
        assert_eq!(parse_tab("visualizer"), Tab::Visualizer);
        assert_eq!(parse_tab("  VISUALIZER "), Tab::Visualizer);
        assert_eq!(parse_tab("charts"), Tab::Visualizer);
        assert_eq!(parse_tab("richlist"), Tab::Visualizer);
        assert_eq!(parse_tab("pool"), Tab::Pool);
        assert_eq!(parse_tab("pools"), Tab::Pool);
        assert_eq!(parse_tab("solo"), Tab::SoloMiner);
        assert_eq!(parse_tab("mining"), Tab::SoloMiner);
        assert_eq!(parse_tab("unknown-tab"), Tab::Overview);
    }

    fn make_headless_test_app(suffix: &str, tab: Tab) -> (ScrupleApp, PathBuf) {
        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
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
        let tmp_dir =
            std::env::temp_dir().join(format!("scruple_gui_{}_{}", suffix, std::process::id()));
        let _ = fs::create_dir_all(&tmp_dir);
        let (wallet, _, path, lock) =
            wallet_store::create_wallet_locked(&tmp_dir, "test", None).expect("create test wallet");
        let active = ActiveWallet {
            name: "test".into(),
            path: path.clone(),
            encrypted: false,
            passphrase: None,
            wallet,
            _lock: lock,
        };
        let app = ScrupleApp::new(
            ctx,
            tmp_dir.clone(),
            tmp_dir.clone(),
            Some(path),
            Some(active),
            None,
            Network::Devnet,
            "127.0.0.1:18332".into(),
            tab,
        );
        (app, tmp_dir)
    }

    fn shutdown_headless_test_app(mut app: ScrupleApp, tmp_dir: PathBuf) {
        app.snapshot_stop.store(true, Ordering::SeqCst);
        app.pool_poller_wake.store(true, Ordering::Release);
        app.pool_directory_wake.store(true, Ordering::Release);
        if let Some(h) = app.pool_poller_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = app.pool_directory_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = app.snapshot_handle.take() {
            let _ = h.join();
        }
        app.ctx.shutdown();
        drop(app);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    fn make_rich_ui_snapshot() -> UiSnapshot {
        use crate::snapshot::{
            BlockAnalyticsPoint, ChainAnalytics, MinerDominanceEntry, RichListEntry,
        };
        use scruple::p2p::{PeerDirection, PeerInfo};

        let analytics = ChainAnalytics {
            total_supply_grains: 1_200_000_000_000,
            unique_funded_addresses: 42,
            single_coin_addresses: 15,
            non_top5_solo_addresses: 12,
            non_top5_solo_grains: 300_000_000_000,
            utxo_scan_deferred: false,
            rich_list: vec![
                RichListEntry {
                    address:
                        "xsl1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                            .into(),
                    balance: 450_000_000_000,
                    utxo_count: 8,
                    coinbase_utxo_count: 5,
                },
                RichListEntry {
                    address:
                        "xsl1:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
                            .into(),
                    balance: 200_000_000_000,
                    utxo_count: 3,
                    coinbase_utxo_count: 2,
                },
            ],
            block_series: (1..=6)
                .map(|i| BlockAnalyticsPoint {
                    height: 1200 + i,
                    timestamp: 1_700_000_000 + i * 60,
                    interval_secs: Some(58 + (i % 7)),
                    target_bits: 0x1d00ffff,
                    expected_hashes: 1_000_000.0 + (i as f64) * 50_000.0,
                    implied_hashrate: 15_000.0 + (i as f64) * 600.0,
                    tx_count: 2 + (i as usize % 3),
                    bytes: 1_400 + (i as usize) * 120,
                    miner_address: format!("xsl1:{:064x}", i),
                })
                .collect(),
            recent_dominance: vec![MinerDominanceEntry {
                address: format!("xsl1:{:064x}", 1),
                blocks_won: 4,
            }],
            dominance_window: 100,
            unique_recent_miners: 4,
            avg_block_interval_secs: 60.5,
            current_implied_hashrate: 16_500.0,
        };

        UiSnapshot {
            height: 1206,
            header_height: 1206,
            tip_hash: "ab".repeat(32),
            target_bits: 0x1d00ffff,
            effective_listen_addr: "127.0.0.1:18333".into(),
            peer_infos: vec![
                PeerInfo {
                    id: 1,
                    addr: "203.0.113.42:18333".into(),
                    advertised_addr: Some("203.0.113.42:18333".into()),
                    direction: PeerDirection::Outbound,
                    best_height: 1206,
                    misbehavior_score: 0,
                    connected_secs: 742,
                    last_seen_secs: 2,
                    rtt_ms: Some(38),
                },
                PeerInfo {
                    id: 2,
                    addr: "198.51.100.77:51924".into(),
                    advertised_addr: Some("198.51.100.77:18333".into()),
                    direction: PeerDirection::Inbound,
                    best_height: 1205,
                    misbehavior_score: 5,
                    connected_secs: 185,
                    last_seen_secs: 9,
                    rtt_ms: Some(112),
                },
            ],
            known_peers: vec![
                "203.0.113.42:18333".into(),
                "198.51.100.77:18333".into(),
                "192.0.2.88:18333".into(),
            ],
            recent_blocks: vec![(1206, "cd".repeat(32), 3, 1820, 1_700_000_360)],
            wallet_balance: Some(scruple::wallet::WalletBalance {
                spendable: 116_361_582_500,
                immature: 0,
                pending_outgoing: 0,
                utxo_count: 3,
            }),
            chain_history: vec![
                crate::snapshot::ChainTxHistoryRow {
                    txid_hex: "df44".repeat(16),
                    wtxid_hex: "df44".repeat(16),
                    kind: crate::snapshot::HistoryKind::Received,
                    amount: 14_562_381,
                    net_amount: 14_562_381,
                    fee: 1091,
                    bytes: 452,
                    confirmed: true,
                    in_mempool: false,
                    can_bump_fee: false,
                    height: Some(1551),
                    timestamp: 1_700_000_300,
                    confirmations: 7,
                    coinbase: false,
                    counterparty: format!("xsl1:{}", "01".repeat(32)),
                    wallet_inputs: Vec::new(),
                    wallet_outputs: Vec::new(),
                    external_outputs: Vec::new(),
                    output_addrs: HashMap::new(),
                    raw_hex: String::new(),
                },
                crate::snapshot::ChainTxHistoryRow {
                    txid_hex: "acb1".repeat(16),
                    wtxid_hex: "acb1".repeat(16),
                    kind: crate::snapshot::HistoryKind::SelfTransfer,
                    amount: 594,
                    net_amount: -594,
                    fee: 594,
                    bytes: 342,
                    confirmed: true,
                    in_mempool: false,
                    can_bump_fee: false,
                    height: Some(1540),
                    timestamp: 1_700_000_120,
                    confirmations: 18,
                    coinbase: false,
                    counterparty: format!("xsl1:{}", "02".repeat(32)),
                    wallet_inputs: Vec::new(),
                    wallet_outputs: Vec::new(),
                    external_outputs: Vec::new(),
                    output_addrs: HashMap::new(),
                    raw_hex: String::new(),
                },
            ],
            analytics: Arc::new(analytics),
            ..Default::default()
        }
    }

    fn max_clipped_x(out: &egui::FullOutput) -> f32 {
        out.shapes
            .iter()
            .filter_map(|cs| {
                let r = cs.shape.visual_bounding_rect().intersect(cs.clip_rect);
                if r.is_positive() {
                    Some(r.max.x)
                } else {
                    None
                }
            })
            .fold(0.0_f32, f32::max)
    }

    #[test]
    fn node_peers_cards_consume_full_available_width_at_desktop_and_narrow() {
        use eframe::egui::{Pos2, Rect, Vec2};
        let (mut app, tmp_dir) = make_headless_test_app("node_peers_w", Tab::Node);
        let snap = make_rich_ui_snapshot();
        let palette = Palette::for_mode(ThemeMode::Dark);
        let ctx = egui::Context::default();

        for (w, h, min_table_w) in [(1280.0_f32, 820.0_f32, 800.0_f32), (940.0, 620.0, 520.0)] {
            let mut sessions_w = None;
            let mut peers_w = None;
            let raw = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(w, h))),
                ..Default::default()
            };
            let mut out = ctx.run_ui(raw, |ui| {
                app.render_sidebar(ui, &snap, &palette);
                egui::CentralPanel::default()
                    .frame(
                        egui::Frame::new()
                            .fill(palette.bg_canvas)
                            .inner_margin(Margin::symmetric(26, 20)),
                    )
                    .show(ui, |ui| {
                        sessions_w = app.render_active_p2p_sessions_card(ui, &snap, &palette);
                        peers_w = app.render_known_peer_book_card(ui, &snap, &palette);
                    });
            });
            out.textures_delta.clear();

            let sw = sessions_w.expect("sessions table should render");
            let pw = peers_w.expect("peer book table should render");
            assert!(
                sw >= min_table_w,
                "Active P2P Sessions width {sw} at {w}x{h} should be >= {min_table_w}"
            );
            assert!(
                pw >= min_table_w,
                "Known Peer Book width {pw} at {w}x{h} should be >= {min_table_w}"
            );
            let max_x = max_clipped_x(&out);
            assert!(
                max_x <= w + 0.5,
                "painted max.x {max_x} exceeded viewport width {w}"
            );
        }

        shutdown_headless_test_app(app, tmp_dir);
    }

    fn make_rich_ecash_snapshot() -> scruple::ecash::EcashSnapshot {
        use scruple::ecash::{
            CustodyMode, EcashActivityKind, EcashActivityRecord, EcashSnapshot, FederationStatus,
            FederationSummary, MeltState, MintQuoteState, OutgoingTokenRecord, OutgoingTokenStatus,
            PendingDepositView, PendingWithdrawalView,
        };
        let fed_a = "aa".repeat(32);
        let fed_b = "bb".repeat(32);
        EcashSnapshot {
            network: Network::Testnet,
            sqisign_pubkey_hex: "11".repeat(83),
            default_soft_balance_cap_grains: 10_000_000_000,
            total_available_grains: 450_000_000,
            total_pending_send_grains: 0,
            total_unclaimed_sent_grains: 15_000_000,
            total_pending_change_grains: 25_000_000,
            total_pending_deposit_grains: 100_000_000,
            total_pending_withdrawal_grains: 50_000_000,
            total_pending_melt_grains: 75_000_000,
            selected_fed_id: Some(fed_a.clone()),
            default_mint_dismissed: false,
            federations: vec![
                FederationSummary {
                    federation_id: fed_a.clone(),
                    display_name: "Scruple Testnet Mint".into(),
                    network: "testnet".into(),
                    status: FederationStatus::Active,
                    migration_target_fed_id: None,
                    migration_deadline_unix: None,
                    custody_mode: CustodyMode::FederatedXsl2Tiered,
                    threshold: 3,
                    guardians_total: 4,
                    guardian_urls: vec![
                        "https://testmint.scruple.money".into(),
                        "https://g2.testmint.scruple.money".into(),
                    ],
                    guardian_names: vec!["Guardian 1".into(), "Guardian 2".into()],
                    active_tree_id: 2,
                    retired_tree_count: 1,
                    earliest_retired_sunset_unix: Some(1_760_000_000),
                    retired_note_count: 1,
                    retired_grains: 50_000_000,
                    swap_fee_grains: 1_000,
                    min_melt_fee_reserve_grains: 25_000,
                    min_mint_grains: 5_000,
                    max_mint_grains: 100_000_000_000,
                    min_melt_grains: 5_000,
                    max_melt_grains: 100_000_000_000,
                    standard_confirmations: 1,
                    melt_batch_interval_secs: 600,
                    epoch_id: 12,
                    epoch_timestamp: 1_700_000_000,
                    available_grains: 400_000_000,
                    pending_send_grains: 0,
                    unclaimed_sent_grains: 15_000_000,
                    pending_melt_grains: 75_000_000,
                    pending_change_grains: 25_000_000,
                    pending_withdrawal_grains: 50_000_000,
                    unspent_note_count: 3,
                    pending_send_count: 0,
                    unclaimed_sent_count: 1,
                    soft_balance_cap_grains: 10_000_000_000,
                    is_default: true,
                    needs_consolidation: false,
                    supported_lock_tags: vec![
                        scruple::ecash::LOCK_TAG_P2PK,
                        scruple::ecash::LOCK_TAG_HTLC,
                        scruple::ecash::LOCK_TAG_HTLC_SHA256,
                    ],
                },
                FederationSummary {
                    federation_id: fed_b.clone(),
                    display_name: "mint2.example.org".into(),
                    network: "testnet".into(),
                    status: FederationStatus::Migrating,
                    migration_target_fed_id: Some(fed_a.clone()),
                    migration_deadline_unix: Some(1_760_000_000),
                    custody_mode: CustodyMode::SingleNodeDev,
                    threshold: 1,
                    guardians_total: 1,
                    guardian_urls: vec!["https://mint2.example.org".into()],
                    guardian_names: vec!["Dev".into()],
                    active_tree_id: 1,
                    retired_tree_count: 0,
                    earliest_retired_sunset_unix: None,
                    retired_note_count: 0,
                    retired_grains: 0,
                    swap_fee_grains: 500,
                    min_melt_fee_reserve_grains: 20_000,
                    min_mint_grains: 5_000,
                    max_mint_grains: 50_000_000_000,
                    min_melt_grains: 5_000,
                    max_melt_grains: 50_000_000_000,
                    standard_confirmations: 2,
                    melt_batch_interval_secs: 300,
                    epoch_id: 3,
                    epoch_timestamp: 1_700_000_000,
                    available_grains: 50_000_000,
                    pending_send_grains: 0,
                    unclaimed_sent_grains: 0,
                    pending_melt_grains: 0,
                    pending_change_grains: 0,
                    pending_withdrawal_grains: 0,
                    unspent_note_count: 1,
                    pending_send_count: 0,
                    unclaimed_sent_count: 0,
                    soft_balance_cap_grains: 5_000_000_000,
                    is_default: false,
                    needs_consolidation: true,
                    supported_lock_tags: vec![
                        scruple::ecash::LOCK_TAG_P2PK,
                        scruple::ecash::LOCK_TAG_HTLC,
                    ],
                },
            ],
            notes: Vec::new(),
            pending_deposits: vec![PendingDepositView {
                fed_id: fed_a.clone(),
                quote_id: "mq_test_1".into(),
                address: format_address_bech32m(
                    Network::Testnet,
                    ADDR_VERSION_SQISIGN_L1,
                    &[0x42u8; 32],
                ),
                amount_grains: 100_000_000,
                credited_grains: 0,
                confirmations: 0,
                required_confirmations: 1,
                state: MintQuoteState::Unpaid,
                expiry_unix: 1_800_000_000,
                monitor_until_unix: 1_800_000_000,
                l1_txid: None,
                additional_quote_ids: Vec::new(),
            }],
            pending_withdrawals: vec![PendingWithdrawalView {
                fed_id: fed_a.clone(),
                quote_id: "wd_test_1".into(),
                request_id: "req_1".into(),
                target_address: format_address_bech32m(
                    Network::Testnet,
                    ADDR_VERSION_SQISIGN_L1,
                    &[0x24u8; 32],
                ),
                amount_grains: 50_000_000,
                fee_reserve_grains: 25_000,
                pending_change_grains: 25_000_000,
                state: MeltState::Broadcast,
                l1_txid: Some("de".repeat(32)),
                confirmations: 0,
                required_confirmations: 1,
            }],
            pending_sends: Vec::new(),
            outgoing_tokens: vec![OutgoingTokenRecord {
                id: "out_1".into(),
                fed_id: fed_a.clone(),
                amount_grains: 15_000_000,
                fee_grains: 1_000,
                memo: "Coffee split".into(),
                token: "scashA_mock_bearer_token_for_layout_testing_only".into(),
                tree_id: 2,
                leaf_indices: vec![7],
                nullifiers_hex: vec!["33".repeat(32)],
                created_unix: 1_700_000_500,
                status: OutgoingTokenStatus::Unclaimed,
                send_counter: Some(0),
                has_lock_descriptor: false,
            }],
            activity: vec![
                EcashActivityRecord {
                    id: "act_1".into(),
                    kind: EcashActivityKind::Deposit,
                    fed_id: fed_a.clone(),
                    amount_grains: 500_000_000,
                    fee_grains: 0,
                    memo: None,
                    l1_txid: Some("ab".repeat(32)),
                    quote_id: Some("mq_0".into()),
                    sent_id: None,
                    timestamp_unix: 1_700_000_100,
                },
                EcashActivityRecord {
                    id: "act_2".into(),
                    kind: EcashActivityKind::Sent,
                    fed_id: fed_a,
                    amount_grains: 15_000_000,
                    fee_grains: 1_000,
                    memo: Some("Coffee split".into()),
                    l1_txid: None,
                    quote_id: None,
                    sent_id: Some("out_1".into()),
                    timestamp_unix: 1_700_000_500,
                },
            ],
        }
    }

    #[test]
    fn all_tabs_subtabs_and_themes_render_without_panic_or_horizontal_overflow() {
        use crate::ecash::{
            ActivityPocketFilter, CompletedTransferNotice, MoneyPocket, ReceivedPaymentSummary,
            TransferDirection,
        };
        use eframe::egui::{Pos2, Rect, Vec2};
        use scruple::ecash::SendTokenResult;

        let (mut app, tmp_dir) = make_headless_test_app("all_tabs_ui", Tab::Overview);
        app.saved_pools = vec![crate::miner::SavedPoolEntry {
            name: "Mycelium Pool".into(),
            url: "wss://pool.mycelium.social/ws".into(),
            worker: "tekkadan".into(),
            custom_address: String::new(),
        }];
        app.selected_pool_idx = 0;
        app.miner_pool_mode = true;
        app.miner.running.store(true, Ordering::Relaxed);
        app.miner.pool_active.store(true, Ordering::Relaxed);
        app.miner.hashrate.store(3008, Ordering::Relaxed);
        app.ecash.ready = true;
        app.ecash.snapshot = Some(make_rich_ecash_snapshot());
        let fed_id = app.ecash.snapshot.as_ref().unwrap().federations[0]
            .federation_id
            .clone();

        let snap = make_rich_ui_snapshot();
        let ctx = egui::Context::default();
        let h = 820.0_f32;
        let widths = [820.0_f32, 940.0, 1080.0, 1280.0, 1600.0];

        let run_check = |app: &mut ScrupleApp, w: f32, label: &str| {
            let raw = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(w, h))),
                ..Default::default()
            };
            let mut out = ctx.run_ui(raw, |ui| app.render_frame_with_snapshot(ui, &snap));
            out.textures_delta.clear();
            let max_x = max_clipped_x(&out);
            assert!(
                max_x <= w + 0.5,
                "{label} ({:?}, w={w}) overflowed: max.x={max_x} > {w}",
                app.theme
            );
        };

        let simple_tabs = [
            Tab::Overview,
            Tab::Addresses,
            Tab::Coins,
            Tab::Multisig,
            Tab::SoloMiner,
        ];

        for w in widths {
            let themes = if (w - 1280.0).abs() < 1.0 || (w - 820.0).abs() < 1.0 {
                vec![ThemeMode::Dark, ThemeMode::Light]
            } else {
                vec![ThemeMode::Dark]
            };
            for theme in themes {
                app.theme = theme;

                for tab in simple_tabs {
                    app.tab = tab;
                    run_check(&mut app, w, &format!("tab {tab:?}"));
                }

                // Send: Spending (Compose, Working, Ready collapsed/expanded) + Saving
                app.tab = Tab::Send;
                app.ecash.send_pocket = MoneyPocket::Spending;
                app.ecash.send_in_flight = false;
                app.ecash.last_sent_token = None;
                run_check(&mut app, w, "send spending compose");

                app.ecash.send_in_flight = true;
                run_check(&mut app, w, "send spending working");
                app.ecash.send_in_flight = false;

                app.ecash.last_sent_token = Some(SendTokenResult {
                    outgoing_id: "out_1".into(),
                    fed_id: fed_id.clone(),
                    token: "scashA1234567890abcdefghijklmnopqrstuvwxyz".into(),
                    amount_grains: 1_000_000,
                    fee_grains: 1,
                    change_grains: 0,
                    memo: "Coffee".into(),
                    consolidated_swaps: 0,
                });
                app.ecash.send_show_code = false;
                run_check(&mut app, w, "send spending ready");
                app.ecash.send_show_code = true;
                run_check(&mut app, w, "send spending ready expanded");
                app.ecash.last_sent_token = None;
                app.ecash.send_show_code = false;

                app.ecash.send_pocket = MoneyPocket::Saving;
                run_check(&mut app, w, "send saving");

                // Receive: Spending (Paste/Scan, Working, Received) + Saving
                app.tab = Tab::Receive;
                app.ecash.receive_pocket = MoneyPocket::Spending;
                app.ecash.receive_input.clear();
                app.ecash.receive_in_flight = false;
                app.ecash.last_received = None;
                run_check(&mut app, w, "receive spending paste");

                app.ecash.receive_in_flight = true;
                run_check(&mut app, w, "receive spending working");
                app.ecash.receive_in_flight = false;

                app.ecash.last_received = Some(ReceivedPaymentSummary {
                    amount_grains: 1_000_000,
                    memo: "Coffee".into(),
                    fed_name: "Scruple Testnet Mint".into(),
                });
                run_check(&mut app, w, "receive spending received");
                app.ecash.last_received = None;

                app.ecash.receive_pocket = MoneyPocket::Saving;
                run_check(&mut app, w, "receive saving");

                // Move Money (Tab::Transfer): Deposit, Withdraw (Options closed/open), Active Deposit, Completed
                app.tab = Tab::Transfer;
                app.ecash.active_deposit_quote_id = None;
                app.ecash.active_withdrawal_quote_id = None;
                app.ecash.last_completed_transfer = None;
                app.ecash.transfer_dir = TransferDirection::Deposit;
                run_check(&mut app, w, "transfer deposit compose");

                app.ecash.transfer_dir = TransferDirection::Withdraw;
                app.ecash.withdraw_options_open = false;
                run_check(&mut app, w, "transfer withdraw compose");
                app.ecash.withdraw_options_open = true;
                run_check(&mut app, w, "transfer withdraw options open");
                app.ecash.withdraw_options_open = false;

                app.ecash.active_deposit_quote_id = Some("mq_test_1".into());
                app.ecash.deposit_show_external = false;
                run_check(&mut app, w, "transfer active deposit");
                app.ecash.deposit_show_external = true;
                run_check(&mut app, w, "transfer active deposit external");
                app.ecash.active_deposit_quote_id = None;
                app.ecash.deposit_show_external = false;

                app.ecash.active_withdrawal_quote_id = Some("wd_test_1".into());
                run_check(&mut app, w, "transfer active withdrawal");
                app.ecash.active_withdrawal_quote_id = None;

                app.ecash.last_completed_transfer = Some(CompletedTransferNotice {
                    direction: TransferDirection::Deposit,
                    amount_grains: 50_000_000,
                });
                run_check(&mut app, w, "transfer completed");
                app.ecash.last_completed_transfer = None;

                // Activity: All, Spending, Saving (with Outbox, resolved items, restore notice, and interrupted sends)
                app.tab = Tab::Activity;
                if let Some(es) = app.ecash.snapshot.as_mut() {
                    if es.pending_sends.is_empty() {
                        es.pending_sends.push(scruple::ecash::PendingSendView {
                            request_id: "swap_wal_1".into(),
                            fed_id: fed_id.clone(),
                            amount_grains: 25_000_000,
                            change_grains: 50_000_000,
                            fee_grains: 1_000,
                            memo: "Interrupted coffee".into(),
                            input_note_count: 1,
                        });
                        es.total_pending_send_grains = 75_001_000;
                    }
                    if es.outgoing_tokens.len() == 1 {
                        es.outgoing_tokens
                            .push(scruple::ecash::OutgoingTokenRecord {
                                id: "restored_aaaa_t2_l8".into(),
                                fed_id: fed_id.clone(),
                                amount_grains: 10_000_000,
                                fee_grains: 1_000,
                                memo: String::new(),
                                token: "scashA_mock_restored_token".into(),
                                tree_id: 2,
                                leaf_indices: vec![8],
                                nullifiers_hex: vec!["44".repeat(32)],
                                created_unix: 1_700_000_600,
                                status: scruple::ecash::OutgoingTokenStatus::Unclaimed,
                                send_counter: Some(1),
                                has_lock_descriptor: false,
                            });
                        es.outgoing_tokens
                            .push(scruple::ecash::OutgoingTokenRecord {
                                id: "swap_claimed_1".into(),
                                fed_id: fed_id.clone(),
                                amount_grains: 5_000_000,
                                fee_grains: 1_000,
                                memo: "Claimed tip".into(),
                                token: "scashA_mock_claimed_token".into(),
                                tree_id: 2,
                                leaf_indices: vec![9],
                                nullifiers_hex: vec!["55".repeat(32)],
                                created_unix: 1_700_000_400,
                                status: scruple::ecash::OutgoingTokenStatus::Claimed,
                                send_counter: Some(0),
                                has_lock_descriptor: false,
                            });
                    }
                }
                app.ecash.last_restore_notice = Some(crate::ecash::RestoreSummaryNotice {
                    fed_name: "Scruple Testnet Mint".into(),
                    unspent_notes_restored: 2,
                    restored_balance_grains: 400_000_000,
                    unclaimed_sent_tokens_restored: 1,
                    unclaimed_sent_grains: 10_000_000,
                });
                app.ecash.outbox_show_resolved = true;
                for f in [
                    ActivityPocketFilter::All,
                    ActivityPocketFilter::Spending,
                    ActivityPocketFilter::Saving,
                ] {
                    app.ecash.activity_filter = f;
                    run_check(&mut app, w, &format!("activity {f:?}"));
                }

                // Mints: collapsed, expanded, plus OutgoingTokenQr & LeaveMint modals
                app.tab = Tab::Mints;
                app.ecash.expanded_mints.clear();
                run_check(&mut app, w, "mints collapsed");
                app.ecash.expanded_mints.insert(fed_id.clone());
                run_check(&mut app, w, "mints expanded");
                app.ecash.modal = Some(crate::ecash::EcashModal::OutgoingTokenQr {
                    outgoing_id: "restored_aaaa_t2_l8".into(),
                    fed_name: "Scruple Testnet Mint".into(),
                    amount_grains: 10_000_000,
                    memo: String::new(),
                    token: zeroize::Zeroizing::new("scashA_mock_restored_token".into()),
                    show_code: true,
                    animated_qr: false,
                    has_lock_descriptor: false,
                    is_restored: true,
                });
                run_check(&mut app, w, "modal outgoing qr+code");
                app.ecash.modal = Some(crate::ecash::EcashModal::LeaveMint {
                    fed_id: fed_id.clone(),
                    display_name: "Scruple Testnet Mint".into(),
                    available_grains: 400_000_000,
                    pending_change_grains: 25_000_000,
                    pending_deposits: 1,
                    pending_deposit_grains: 100_000_000,
                    pending_withdrawals: 1,
                    pending_sends: 1,
                    pending_send_grains: 75_001_000,
                    unclaimed_outgoing: 2,
                    unclaimed_outgoing_grains: 25_000_000,
                    legacy_unclaimed_outgoing: 1,
                    confirm_understood: false,
                });
                run_check(&mut app, w, "modal leave mint safety");
                app.ecash.modal = None;
                app.ecash.last_restore_notice = None;
                app.ecash.outbox_show_resolved = false;
                app.ecash.expanded_mints.clear();

                app.tab = Tab::Node;
                for sub in [
                    NodeSubView::Peers,
                    NodeSubView::PeerBook,
                    NodeSubView::BlocksMempool,
                    NodeSubView::Consensus,
                ] {
                    app.node_sub_view = sub;
                    run_check(&mut app, w, &format!("node {sub:?}"));
                }

                app.tab = Tab::Pool;
                for sub in [
                    PoolSubTab::OverviewAndWorkers,
                    PoolSubTab::Directory,
                    PoolSubTab::Blocks,
                    PoolSubTab::Payouts,
                    PoolSubTab::FleetAndScores,
                ] {
                    app.pool_sub_tab = sub;
                    let modes: &[bool] = if sub == PoolSubTab::OverviewAndWorkers {
                        &[false, true]
                    } else {
                        &[false]
                    };
                    for &share_mode in modes {
                        app.pool_chart_share_mode = share_mode;
                        run_check(&mut app, w, &format!("pool {sub:?} share={share_mode}"));
                    }
                }

                // Also verify populated Pool Directory + concentrated-pool advisory banner across widths & themes.
                {
                    let mut st = app.pool_directory_state.lock().unwrap();
                    st.snapshot = Some(Arc::new(make_rich_pool_directory_snapshot()));
                    st.last_updated_unix = 1_798_516_155;
                }
                let prev_pools = app.saved_pools.clone();
                app.saved_pools = vec![
                    crate::miner::SavedPoolEntry {
                        name: "scruple.eu".into(),
                        url: "wss://scruple.eu/ws".into(),
                        worker: "desktop".into(),
                        custom_address: String::new(),
                    },
                    crate::miner::SavedPoolEntry {
                        name: "Mycelium Pool".into(),
                        url: "wss://pool.mycelium.social/ws".into(),
                        worker: "desktop".into(),
                        custom_address: String::new(),
                    },
                ];
                app.selected_pool_idx = 0;
                app.pool_sub_tab = PoolSubTab::OverviewAndWorkers;
                run_check(&mut app, w, "pool overview concentrated advisory");
                app.pool_sub_tab = PoolSubTab::Directory;
                run_check(&mut app, w, "pool directory populated");
                app.saved_pools = prev_pools;
                app.selected_pool_idx = 0;
                {
                    let mut st = app.pool_directory_state.lock().unwrap();
                    st.snapshot = None;
                }

                app.tab = Tab::Visualizer;
                for sub in [VisualizerView::NetworkPow, VisualizerView::Supply] {
                    app.visualizer_view = sub;
                    run_check(&mut app, w, &format!("visualizer {sub:?}"));
                }
            }
        }

        app.miner.running.store(false, Ordering::Relaxed);
        app.miner.pool_active.store(false, Ordering::Relaxed);
        shutdown_headless_test_app(app, tmp_dir);
    }

    fn collect_painted_texts(out: &egui::FullOutput) -> Vec<String> {
        fn visit(shape: &egui::Shape, acc: &mut Vec<String>) {
            match shape {
                egui::Shape::Text(t) => acc.push(t.galley.job.text.clone()),
                egui::Shape::Vec(v) => {
                    for s in v {
                        visit(s, acc);
                    }
                }
                _ => {}
            }
        }
        let mut texts = Vec::new();
        for cs in &out.shapes {
            visit(&cs.shape, &mut texts);
        }
        texts
    }

    fn mine_mature_devnet_utxos(app: &ScrupleApp, count: usize) -> Vec<(OutPoint, Utxo)> {
        let addr_hash = {
            let guard = app.active_wallet.lock().unwrap();
            guard
                .as_ref()
                .expect("active wallet")
                .wallet
                .keys
                .first()
                .expect("wallet key 0")
                .addr_hash()
                .expect("addr hash")
        };
        let mut pow = RandomXEngine::new();
        let blocks_needed = count + 2; // Devnet coinbase maturity = 2
        let mut chain = app.ctx.chain.lock().unwrap();
        for _ in 0..blocks_needed {
            chain
                .mine_one_block(addr_hash, &mut pow)
                .expect("mine devnet block");
        }
        let tip = chain.height();
        let maturity = chain.params.coinbase_maturity;
        let mut mature: Vec<(OutPoint, Utxo)> = chain
            .utxos_for_addresses(&[addr_hash])
            .into_iter()
            .filter(|(op, u)| !u.is_coinbase || tip.saturating_add(1) >= op.height + maturity)
            .collect();
        mature.sort_by_key(|(op, _)| *op);
        assert!(
            mature.len() >= count,
            "expected at least {count} mature UTXOs, got {}",
            mature.len()
        );
        mature
    }

    #[test]
    fn deposit_payment_records_quote_and_address_and_navigates_to_overview() {
        use crate::ecash::normalize_deposit_address;

        let (mut app, tmp_dir) = make_headless_test_app("deposit_once", Tab::Transfer);
        let mature = mine_mature_devnet_utxos(&app, 2);
        let dep_hash: Hash32 = [0x5Au8; 32];
        let dep_addr = format_address_bech32m(app.network, ADDR_VERSION_SQISIGN_L1, &dep_hash);
        let fed_id = "aa".repeat(32);
        let quote_id = "mq_once_1".to_string();

        app.tab = Tab::Transfer;
        app.ecash.active_deposit_quote_id = Some(quote_id.clone());
        app.ecash.deposit_amount = "0.25".into();
        app.ecash.deposit_show_external = true;

        let broadcast = app.execute_deposit_l1_payment(
            fed_id,
            quote_id.clone(),
            dep_addr.clone(),
            ADDR_VERSION_SQISIGN_L1,
            dep_hash,
            vec![mature[0].clone()],
            25_000_000,
            MIN_RELAY_FEE_PER_BYTE,
            &HashSet::new(),
        );

        assert!(broadcast, "first deposit payment should broadcast");
        assert_eq!(
            app.tab,
            Tab::Overview,
            "successful deposit payment must navigate back to Portfolio (Overview)"
        );
        assert!(
            app.ecash.active_deposit_quote_id.is_none(),
            "active_deposit_quote_id must be cleared after sending"
        );
        assert!(
            app.ecash.deposit_amount.is_empty(),
            "deposit_amount must be cleared after sending"
        );
        assert!(
            !app.ecash.deposit_show_external,
            "deposit_show_external must be reset after sending"
        );
        assert!(
            !app.ecash.deposit_pay_in_flight,
            "deposit_pay_in_flight must be cleared after returning"
        );

        let mp_txs = app.ctx.chain.lock().unwrap().mempool_txs();
        assert_eq!(mp_txs.len(), 1, "exactly one L1 tx should be in mempool");
        let txid_hex = hex::encode(mp_txs[0].txid());

        assert_eq!(
            app.ecash.paid_deposit_quotes.get(&quote_id),
            Some(&txid_hex),
            "quote_id must be recorded in paid_deposit_quotes"
        );
        assert_eq!(
            app.ecash
                .paid_deposit_addresses
                .get(&normalize_deposit_address(&dep_addr)),
            Some(&txid_hex),
            "normalized deposit address must be recorded in paid_deposit_addresses"
        );
        let (is_err, toast_msg, _) = app.status_msg.as_ref().expect("status toast set");
        assert!(!is_err, "expected success toast, got error: {toast_msg}");
        assert!(
            toast_msg.contains("Sent") && toast_msg.contains("Spending"),
            "unexpected toast: {toast_msg}"
        );

        shutdown_headless_test_app(app, tmp_dir);
    }

    #[test]
    fn double_deposit_blocked_by_local_maps_and_persistent_l1_wallet_after_restart() {
        use crate::ecash::normalize_deposit_address;

        let (mut app, tmp_dir) = make_headless_test_app("double_deposit_guard", Tab::Transfer);
        let mature = mine_mature_devnet_utxos(&app, 3);
        let dep_hash: Hash32 = [0x7Bu8; 32];
        let dep_addr = format_address_bech32m(app.network, ADDR_VERSION_SQISIGN_L1, &dep_hash);
        let fed_id = "aa".repeat(32);
        let quote_id = "mq_dup_1".to_string();

        // 1) Initial payment broadcasts once using mature[0].
        assert!(app.execute_deposit_l1_payment(
            fed_id.clone(),
            quote_id.clone(),
            dep_addr.clone(),
            ADDR_VERSION_SQISIGN_L1,
            dep_hash,
            vec![mature[0].clone()],
            25_000_000,
            MIN_RELAY_FEE_PER_BYTE,
            &HashSet::new(),
        ));
        let first_txid = app
            .ecash
            .paid_deposit_quotes
            .get(&quote_id)
            .cloned()
            .expect("first txid recorded");
        assert_eq!(app.ctx.chain.lock().unwrap().mempool_txs().len(), 1);

        // 2) Second attempt for the same quote_id (with a fresh UTXO) is blocked by local map.
        app.tab = Tab::Transfer;
        app.ecash.active_deposit_quote_id = Some(quote_id.clone());
        assert!(
            !app.execute_deposit_l1_payment(
                fed_id.clone(),
                quote_id.clone(),
                dep_addr.clone(),
                ADDR_VERSION_SQISIGN_L1,
                dep_hash,
                vec![mature[1].clone()],
                25_000_000,
                MIN_RELAY_FEE_PER_BYTE,
                &HashSet::new(),
            ),
            "repeat send for same quote_id must be blocked"
        );
        assert_eq!(app.ctx.chain.lock().unwrap().mempool_txs().len(), 1);
        assert_eq!(app.tab, Tab::Overview);
        assert!(app.ecash.active_deposit_quote_id.is_none());
        let (is_err, toast_msg, _) = app.status_msg.as_ref().expect("guard toast set");
        assert!(!is_err);
        assert!(
            toast_msg.contains("Already sent to this deposit address"),
            "unexpected guard toast: {toast_msg}"
        );

        // 3) Repeat attempt with different quote_id but same deposit address (mixed case) is blocked.
        app.tab = Tab::Transfer;
        assert!(
            !app.execute_deposit_l1_payment(
                fed_id.clone(),
                "mq_other_id".into(),
                dep_addr.to_ascii_uppercase(),
                ADDR_VERSION_SQISIGN_L1,
                dep_hash,
                vec![mature[1].clone()],
                25_000_000,
                MIN_RELAY_FEE_PER_BYTE,
                &HashSet::new(),
            ),
            "repeat send for same address under another quote_id must be blocked"
        );
        assert_eq!(app.ctx.chain.lock().unwrap().mempool_txs().len(), 1);

        // 4) Simulate app restart: wipe in-memory quote/address maps AND test both `pending_tx_raw`
        //    and `tx_history` detection independently (after mining a block so mempool is empty!).
        {
            let mut pow = RandomXEngine::new();
            let miner_hash = [0x11u8; 32];
            app.ctx
                .chain
                .lock()
                .unwrap()
                .mine_one_block(miner_hash, &mut pow)
                .expect("mine block confirming first deposit");
        }
        assert!(
            app.ctx.chain.lock().unwrap().mempool_txs().is_empty(),
            "mempool should now be empty after confirmation"
        );

        app.ecash.paid_deposit_quotes.clear();
        app.ecash.paid_deposit_addresses.clear();

        // 4a) Check detection via `pending_tx_raw` alone (temporarily empty `tx_history`).
        let saved_history = {
            let mut guard = app.active_wallet.lock().unwrap();
            let aw = guard.as_mut().unwrap();
            assert!(!aw.wallet.pending_tx_raw.is_empty());
            std::mem::take(&mut aw.wallet.tx_history)
        };
        assert_eq!(
            app.find_existing_l1_payment_to_address(&dep_addr),
            Some(first_txid.clone()),
            "must detect existing payment via decoded pending_tx_raw outputs"
        );

        // 4b) Restore `tx_history` and clear `pending_tx_raw` (as after reconciliation/confirmation).
        {
            let mut guard = app.active_wallet.lock().unwrap();
            let aw = guard.as_mut().unwrap();
            aw.wallet.tx_history = saved_history;
            aw.wallet.pending_tx_raw.clear();
        }
        assert_eq!(
            app.find_existing_l1_payment_to_address(&dep_addr),
            Some(first_txid.clone()),
            "must detect existing payment via persisted tx_history (legacy xsl1:<hex> vs bech32m)"
        );

        // 4c) Executing deposit again after restart must still refuse to broadcast a second tx!
        app.tab = Tab::Transfer;
        app.ecash.active_deposit_quote_id = Some(quote_id.clone());
        assert!(
            !app.execute_deposit_l1_payment(
                fed_id.clone(),
                quote_id.clone(),
                dep_addr.clone(),
                ADDR_VERSION_SQISIGN_L1,
                dep_hash,
                vec![mature[1].clone()],
                25_000_000,
                MIN_RELAY_FEE_PER_BYTE,
                &HashSet::new(),
            ),
            "post-restart repeat send must be blocked via persistent L1 tx_history"
        );
        assert!(
            app.ctx.chain.lock().unwrap().mempool_txs().is_empty(),
            "no second tx may enter mempool"
        );
        assert_eq!(app.tab, Tab::Overview);
        assert_eq!(
            app.ecash.paid_deposit_quotes.get(&quote_id),
            Some(&first_txid),
            "guard must backfill paid_deposit_quotes"
        );
        assert_eq!(
            app.ecash
                .paid_deposit_addresses
                .get(&normalize_deposit_address(&dep_addr)),
            Some(&first_txid),
            "guard must backfill paid_deposit_addresses"
        );

        // 5) Rapid double-click / in-flight guard blocks concurrent re-entry even on a fresh address.
        let fresh_hash: Hash32 = [0x8Cu8; 32];
        let fresh_addr = format_address_bech32m(app.network, ADDR_VERSION_SQISIGN_L1, &fresh_hash);
        app.ecash.deposit_pay_in_flight = true;
        assert!(
            !app.execute_deposit_l1_payment(
                fed_id,
                "mq_fresh_inflight".into(),
                fresh_addr,
                ADDR_VERSION_SQISIGN_L1,
                fresh_hash,
                vec![mature[2].clone()],
                25_000_000,
                MIN_RELAY_FEE_PER_BYTE,
                &HashSet::new(),
            ),
            "in-flight click guard must prevent duplicate entry"
        );
        app.ecash.deposit_pay_in_flight = false;
        assert!(app.ctx.chain.lock().unwrap().mempool_txs().is_empty());

        // 6) Wallet close/switch clears local tracking maps.
        app.ecash.close_and_zeroize();
        assert!(app.ecash.paid_deposit_quotes.is_empty());
        assert!(app.ecash.paid_deposit_addresses.is_empty());
        assert!(!app.ecash.deposit_pay_in_flight);

        shutdown_headless_test_app(app, tmp_dir);
    }

    #[test]
    fn active_deposit_card_hides_confirm_button_once_paid_even_while_unpaid() {
        use eframe::egui::{Pos2, Rect, Vec2};
        use scruple::crypto::format_address;
        use scruple::ecash::MintQuoteState;
        use scruple::wallet::{TxDirection, TxHistoryEntry};

        let (mut app, tmp_dir) = make_headless_test_app("deposit_card_paid_ui", Tab::Transfer);
        let mature = mine_mature_devnet_utxos(&app, 1);

        let mut ecash_snap = make_rich_ecash_snapshot();
        let dep_hash: Hash32 = [0x42u8; 32];
        let dep_addr = format_address_bech32m(app.network, ADDR_VERSION_SQISIGN_L1, &dep_hash);
        ecash_snap.pending_deposits[0].address = dep_addr.clone();
        ecash_snap.pending_deposits[0].state = MintQuoteState::Unpaid;
        ecash_snap.pending_deposits[0].l1_txid = None;
        let quote_id = ecash_snap.pending_deposits[0].quote_id.clone();

        app.ecash.ready = true;
        app.ecash.snapshot = Some(ecash_snap);
        app.ecash.active_deposit_quote_id = Some(quote_id.clone());
        app.tab = Tab::Transfer;

        let mut snap = make_rich_ui_snapshot();
        snap.mature_utxos = mature;

        let ctx = egui::Context::default();
        let render_texts = |app: &mut ScrupleApp| -> Vec<String> {
            let raw = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 820.0))),
                ..Default::default()
            };
            let mut out = ctx.run_ui(raw, |ui| app.render_frame_with_snapshot(ui, &snap));
            out.textures_delta.clear();
            collect_painted_texts(&out)
        };

        // 1) Before paying: shows "Confirm & Send from Saving" and disclosure without tofu glyphs.
        let before = render_texts(&mut app);
        assert!(
            before.iter().any(|t| t == "Confirm & Send from Saving"),
            "unpaid deposit card should show Confirm & Send from Saving button"
        );
        assert!(
            before
                .iter()
                .any(|t| t == "Or deposit from an external wallet"),
            "disclosure label should render cleanly without Unicode triangle prefix"
        );
        assert!(
            before.iter().all(|t| !t.contains(['▸', '▾', '▶', '▼'])),
            "no unsupported Unicode triangle glyphs may be painted"
        );

        // 2) Once paid locally (even while mint still reports MintQuoteState::Unpaid):
        //    Confirm button MUST NOT appear; calm confirming state + txid link MUST appear.
        let fake_txid = "cc".repeat(32);
        app.ecash
            .record_paid_deposit(&quote_id, &dep_addr, &fake_txid);
        let after_local = render_texts(&mut app);
        assert!(
            !after_local
                .iter()
                .any(|t| t.contains("Confirm & Send from Saving")),
            "paid deposit card must NEVER render Confirm & Send from Saving while Unpaid"
        );
        assert!(
            after_local
                .iter()
                .any(|t| t.contains("Payment sent — confirming on blockchain")),
            "paid deposit card must show confirming progress state"
        );
        assert!(
            after_local.iter().any(|t| t.contains("View transaction")),
            "paid deposit card must show explorer link for broadcast txid"
        );

        // 3) Simulate restart: clear in-memory maps and rely solely on L1 wallet tx_history!
        app.ecash.paid_deposit_quotes.clear();
        app.ecash.paid_deposit_addresses.clear();
        {
            let mut guard = app.active_wallet.lock().unwrap();
            let aw = guard.as_mut().unwrap();
            aw.wallet.tx_history.push(TxHistoryEntry {
                txid_hex: fake_txid.clone(),
                direction: TxDirection::Sent,
                recipient_address: format_address(ADDR_VERSION_SQISIGN_L1, &dep_hash),
                amount: 100_000_000,
                fee: 500,
                timestamp: 1_700_000_000,
                confirmed: false,
                spent_outpoints: Vec::new(),
            });
        }
        // 3a) Unconfirmed tx absent from mempool & chain_history -> not in local mempool:
        //     still hides Confirm & Send, shows "Not in local mempool" + "Abandon & Unlock",
        //     and does NOT show a misleading 404 "View transaction" link or false "Not broadcast (offline)".
        let after_restart_orphaned = render_texts(&mut app);
        assert!(
            !after_restart_orphaned
                .iter()
                .any(|t| t.contains("Confirm & Send from Saving")),
            "post-restart mempool-absent deposit card must NEVER render Confirm & Send from Saving"
        );
        assert!(
            after_restart_orphaned
                .iter()
                .any(|t| t.contains("Not in local mempool")),
            "post-restart mempool-absent deposit card must show Not in local mempool status"
        );
        assert!(
            !after_restart_orphaned
                .iter()
                .any(|t| t.contains("Not broadcast")),
            "post-restart mempool-absent deposit card must NOT falsely claim Not broadcast"
        );
        assert!(
            after_restart_orphaned
                .iter()
                .any(|t| t == "Abandon & Unlock"),
            "post-restart orphaned deposit card must show Abandon & Unlock action"
        );
        assert!(
            !after_restart_orphaned
                .iter()
                .any(|t| t.contains("View transaction")),
            "post-restart orphaned deposit card must NOT render a 404 View transaction link"
        );

        // 3b) Confirmed tx in tx_history (live post-restart while mint hasn't synced yet):
        //     hides Confirm & Send, shows confirming progress state + View transaction link.
        {
            let mut guard = app.active_wallet.lock().unwrap();
            let aw = guard.as_mut().unwrap();
            aw.wallet.tx_history[0].confirmed = true;
        }
        let after_restart = render_texts(&mut app);
        assert!(
            !after_restart
                .iter()
                .any(|t| t.contains("Confirm & Send from Saving")),
            "post-restart paid deposit card must NEVER render Confirm & Send from Saving"
        );
        assert!(
            after_restart
                .iter()
                .any(|t| t.contains("Payment sent — confirming on blockchain")),
            "post-restart paid deposit card must show confirming progress state"
        );
        assert!(
            after_restart.iter().any(|t| t.contains("View transaction")),
            "post-restart paid deposit card must show explorer link for tx_history txid"
        );

        shutdown_headless_test_app(app, tmp_dir);
    }

    #[test]
    fn inflight_transfers_have_no_view_button_and_show_explorer_links() {
        use crate::ecash::ActivityPocketFilter;
        use eframe::egui::{Pos2, Rect, Vec2};
        use scruple::ecash::{
            MeltState, MintQuoteState, PendingDepositView, PendingWithdrawalView,
        };

        let (mut app, tmp_dir) = make_headless_test_app("inflight_no_view", Tab::Activity);
        app.network = Network::Testnet;
        let mut ecash_snap = make_rich_ecash_snapshot();
        let fed_id = ecash_snap.federations[0].federation_id.clone();

        let dep_local_addr = format_address_bech32m(
            Network::Testnet,
            ADDR_VERSION_MULTISIG_SQISIGN_L1,
            &[0x11u8; 32],
        );
        let dep_mempool_addr = format_address_bech32m(
            Network::Testnet,
            ADDR_VERSION_MULTISIG_SQISIGN_L1,
            &[0x22u8; 32],
        );
        let dep_paid_addr = format_address_bech32m(
            Network::Testnet,
            ADDR_VERSION_MULTISIG_SQISIGN_L1,
            &[0x33u8; 32],
        );
        let dep_ext_addr = format_address_bech32m(
            Network::Testnet,
            ADDR_VERSION_MULTISIG_SQISIGN_L1,
            &[0x44u8; 32],
        );

        ecash_snap.pending_deposits = vec![
            // 1) Paid locally while mint still says Unpaid -> Confirming (0/1) + Explorer link
            PendingDepositView {
                fed_id: fed_id.clone(),
                quote_id: "mq_local_paid".into(),
                address: dep_local_addr.clone(),
                amount_grains: 25_000_000,
                credited_grains: 0,
                confirmations: 0,
                required_confirmations: 1,
                state: MintQuoteState::Unpaid,
                expiry_unix: 1_800_000_000,
                monitor_until_unix: 1_800_000_000,
                l1_txid: None,
                additional_quote_ids: Vec::new(),
            },
            // 2) SeenMempool -> Confirming (0/2) + Explorer link
            PendingDepositView {
                fed_id: fed_id.clone(),
                quote_id: "mq_mempool".into(),
                address: dep_mempool_addr,
                amount_grains: 50_000_000,
                credited_grains: 0,
                confirmations: 0,
                required_confirmations: 2,
                state: MintQuoteState::SeenMempool,
                expiry_unix: 1_800_000_000,
                monitor_until_unix: 1_800_000_000,
                l1_txid: Some("aa".repeat(32)),
                additional_quote_ids: Vec::new(),
            },
            // 3) Paid -> Adding to Spending… + Claim + Explorer link
            PendingDepositView {
                fed_id: fed_id.clone(),
                quote_id: "mq_paid".into(),
                address: dep_paid_addr,
                amount_grains: 75_000_000,
                credited_grains: 75_000_000,
                confirmations: 1,
                required_confirmations: 1,
                state: MintQuoteState::Paid,
                expiry_unix: 1_800_000_000,
                monitor_until_unix: 1_800_000_000,
                l1_txid: Some("bb".repeat(32)),
                additional_quote_ids: Vec::new(),
            },
            // 4) Unfunded external deposit -> Awaiting external deposit + Copy Address + Dismiss
            PendingDepositView {
                fed_id: fed_id.clone(),
                quote_id: "mq_external".into(),
                address: dep_ext_addr,
                amount_grains: 10_000_000,
                credited_grains: 0,
                confirmations: 0,
                required_confirmations: 1,
                state: MintQuoteState::Unpaid,
                expiry_unix: 1_800_000_000,
                monitor_until_unix: 1_800_000_000,
                l1_txid: None,
                additional_quote_ids: Vec::new(),
            },
        ];
        ecash_snap.pending_withdrawals = vec![PendingWithdrawalView {
            fed_id,
            quote_id: "wd_broadcast".into(),
            request_id: "req_b".into(),
            target_address: format_address_bech32m(
                Network::Testnet,
                ADDR_VERSION_SQISIGN_L1,
                &[0x55u8; 32],
            ),
            amount_grains: 40_000_000,
            fee_reserve_grains: 25_000,
            pending_change_grains: 15_000_000,
            state: MeltState::Broadcast,
            l1_txid: Some("cc".repeat(32)),
            confirmations: 0,
            required_confirmations: 1,
        }];

        let local_txid = "dd".repeat(32);
        app.ecash
            .record_paid_deposit("mq_local_paid", &dep_local_addr, &local_txid);
        app.ecash.ready = true;
        app.ecash.busy_label = None;
        app.ecash.snapshot = Some(ecash_snap);
        app.ecash.active_deposit_quote_id = None;
        app.ecash.active_withdrawal_quote_id = None;

        let snap = make_rich_ui_snapshot();
        let ctx = egui::Context::default();
        let render_texts = |app: &mut ScrupleApp| -> Vec<String> {
            let raw = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 900.0))),
                ..Default::default()
            };
            let mut out = ctx.run_ui(raw, |ui| app.render_frame_with_snapshot(ui, &snap));
            out.textures_delta.clear();
            collect_painted_texts(&out)
        };

        for (tab, label) in [(Tab::Activity, "Activity"), (Tab::Transfer, "Move Money")] {
            app.tab = tab;
            app.ecash.activity_filter = ActivityPocketFilter::All;
            let texts = render_texts(&mut app);

            assert!(
                texts.iter().all(|t| t != "View"),
                "{label} must NEVER render a View button on in-progress transfers; got: {texts:?}"
            );
            assert!(
                !texts
                    .iter()
                    .any(|t| t.contains("Confirm & Send from Saving")),
                "{label} must NOT open Confirm & Send from Saving when no new quote is active"
            );
            let explorer_count = texts.iter().filter(|t| t.as_str() == "Explorer").count();
            assert_eq!(
                explorer_count, 4,
                "{label} should render Explorer links for all 4 transfers with known txids (local paid, mempool, paid, broadcast withdrawal); got {explorer_count}"
            );
            assert!(
                texts.iter().any(|t| t.contains("Confirming (0/1)")),
                "{label} should show Confirming (0/1) for locally paid deposit"
            );
            assert!(
                texts.iter().any(|t| t.contains("Confirming (0/2)")),
                "{label} should show Confirming (0/2) for SeenMempool deposit"
            );
            assert!(
                texts.iter().any(|t| t.contains("Adding to Spending")),
                "{label} should show Adding to Spending for Paid deposit"
            );
            assert!(
                texts.iter().any(|t| t == "Claim"),
                "{label} should show subtle Claim button for Paid deposit when not busy"
            );
            assert!(
                texts
                    .iter()
                    .any(|t| t.contains("Awaiting external deposit")),
                "{label} should show Awaiting external deposit for unfunded Unpaid deposit"
            );
            assert!(
                texts.iter().any(|t| t == "Copy Address") && texts.iter().any(|t| t == "Dismiss"),
                "{label} should show Copy Address and Dismiss for unfunded Unpaid deposit"
            );
            assert!(
                texts.iter().any(|t| t.contains("change returning")),
                "{label} should show returning-change note on withdrawal"
            );
            assert!(
                texts.iter().all(|t| !t.contains(['▸', '▾', '▶', '▼'])),
                "{label} must not paint unsupported Unicode triangle glyphs"
            );
        }

        // Verify subtle Claim button is hidden when busy.
        app.tab = Tab::Activity;
        app.ecash.busy_label = Some("Syncing…".into());
        let busy_texts = render_texts(&mut app);
        assert!(
            busy_texts.iter().all(|t| t != "Claim"),
            "Claim button must be hidden while busy"
        );
        app.ecash.busy_label = None;

        // Verify Testnet explorer URL helper targets explorer.scruple.money/testnet/tx/<txid>
        assert_eq!(
            crate::explorer::tx_url(Network::Testnet, &local_txid),
            format!("https://explorer.scruple.money/testnet/tx/{local_txid}")
        );

        shutdown_headless_test_app(app, tmp_dir);
    }

    #[test]
    fn cancel_unpaid_deposit_hides_from_inflight_and_portfolio_pending_and_unhides_when_funded() {
        use crate::ecash::ActivityPocketFilter;
        use eframe::egui::{Pos2, Rect, Vec2};
        use scruple::ecash::{MintQuoteState, PendingDepositView};

        let (mut app, tmp_dir) = make_headless_test_app("cancel_unpaid_quote", Tab::Overview);
        app.network = Network::Testnet;
        let mut ecash_snap = make_rich_ecash_snapshot();
        // Remove attention-grabbing flags & withdrawals so Portfolio Spending card shows clean pending state.
        ecash_snap.federations.truncate(1);
        ecash_snap.federations[0].retired_note_count = 0;
        ecash_snap.federations[0].retired_tree_count = 0;
        ecash_snap.federations[0].retired_grains = 0;
        ecash_snap.federations[0].pending_change_grains = 0;
        ecash_snap.federations[0].pending_withdrawal_grains = 0;
        ecash_snap.total_pending_change_grains = 0;
        ecash_snap.total_pending_withdrawal_grains = 0;
        ecash_snap.total_pending_melt_grains = 0;
        ecash_snap.total_pending_deposit_grains = 25_000_000;
        ecash_snap.pending_withdrawals.clear();
        ecash_snap.outgoing_tokens.clear();

        let dep = PendingDepositView {
            fed_id: ecash_snap.federations[0].federation_id.clone(),
            quote_id: "mq_cancel_me".into(),
            address: format_address_bech32m(
                Network::Testnet,
                ADDR_VERSION_MULTISIG_SQISIGN_L1,
                &[0x66u8; 32],
            ),
            amount_grains: 25_000_000,
            credited_grains: 0,
            confirmations: 0,
            required_confirmations: 1,
            state: MintQuoteState::Unpaid,
            expiry_unix: 1_800_000_000,
            monitor_until_unix: 1_800_000_000,
            l1_txid: None,
            additional_quote_ids: Vec::new(),
        };
        ecash_snap.pending_deposits = vec![dep.clone()];

        app.ecash.ready = true;
        app.ecash.snapshot = Some(ecash_snap.clone());
        app.ecash.active_deposit_quote_id = Some(dep.quote_id.clone());

        let snap = make_rich_ui_snapshot();
        let ctx = egui::Context::default();
        let render_texts = |app: &mut ScrupleApp| -> Vec<String> {
            let raw = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 820.0))),
                ..Default::default()
            };
            let mut out = ctx.run_ui(raw, |ui| app.render_frame_with_snapshot(ui, &snap));
            out.textures_delta.clear();
            collect_painted_texts(&out)
        };

        // 1) Unfunded Unpaid quote must NEVER be counted as pending on Portfolio.
        assert_eq!(app.funded_pending_ecash_grains(Some(&snap)), 0);
        app.tab = Tab::Overview;
        let overview_before = render_texts(&mut app);
        assert!(
            !overview_before
                .iter()
                .any(|t| t.contains("0.25 XSL pending")),
            "Portfolio Spending card must not count unfunded Unpaid quote as pending"
        );

        // 2) Cancel the unpaid quote: immediately disappears from Move Money, Activity, and sidebar.
        app.cancel_unpaid_deposit_quote(&dep, Some(&snap));
        assert!(app.ecash.active_deposit_quote_id.is_none());
        assert!(app.ecash.dismissed_unpaid_quotes.contains(&dep.quote_id));
        assert_eq!(app.visible_inflight_transfer_count(Some(&snap)), 0);
        assert_eq!(app.funded_pending_ecash_grains(Some(&snap)), 0);

        app.tab = Tab::Transfer;
        let transfer_after_cancel = render_texts(&mut app);
        assert!(
            transfer_after_cancel
                .iter()
                .any(|t| t == "Move to Spending"),
            "Move Money should return to clean compose card after Cancel"
        );
        assert!(
            !transfer_after_cancel
                .iter()
                .any(|t| t.eq_ignore_ascii_case("In-progress transfers")),
            "Cancelled unpaid quote must vanish from Move Money IN-PROGRESS TRANSFERS"
        );

        app.tab = Tab::Activity;
        app.ecash.activity_filter = ActivityPocketFilter::All;
        let activity_after_cancel = render_texts(&mut app);
        assert!(
            !activity_after_cancel
                .iter()
                .any(|t| t.eq_ignore_ascii_case("In-progress transfers")),
            "Cancelled unpaid quote must vanish from Activity"
        );

        // 3) If the mint later observes payment (SeenMempool), apply_snapshot un-hides it!
        let mut seen_snap = ecash_snap.clone();
        seen_snap.pending_deposits[0].state = MintQuoteState::SeenMempool;
        seen_snap.pending_deposits[0].l1_txid = Some("ee".repeat(32));
        app.ecash.apply_snapshot(seen_snap, HashMap::new());
        assert!(
            !app.ecash.dismissed_unpaid_quotes.contains(&dep.quote_id),
            "apply_snapshot must remove quote_id from dismissed_unpaid_quotes on SeenMempool"
        );
        assert_eq!(app.visible_inflight_transfer_count(Some(&snap)), 1);
        assert_eq!(app.funded_pending_ecash_grains(Some(&snap)), 25_000_000);

        app.tab = Tab::Overview;
        let overview_funded = render_texts(&mut app);
        assert!(
            overview_funded
                .iter()
                .any(|t| t.contains("0.25 XSL pending")),
            "Portfolio Spending card must show pending balance once funded (SeenMempool)"
        );

        // 4) Re-dismiss and verify transition directly to Paid also un-hides it!
        app.ecash
            .dismissed_unpaid_quotes
            .insert(dep.quote_id.clone());
        let mut paid_snap = ecash_snap;
        paid_snap.pending_deposits[0].state = MintQuoteState::Paid;
        paid_snap.pending_deposits[0].l1_txid = Some("ff".repeat(32));
        app.ecash.apply_snapshot(paid_snap, HashMap::new());
        assert!(
            !app.ecash.dismissed_unpaid_quotes.contains(&dep.quote_id),
            "apply_snapshot must remove quote_id from dismissed_unpaid_quotes on Paid"
        );
        assert_eq!(app.funded_pending_ecash_grains(Some(&snap)), 25_000_000);

        // 5) Wallet switch/close clears dismissed_unpaid_quotes.
        app.ecash
            .dismissed_unpaid_quotes
            .insert("stale_quote".into());
        app.ecash.close_and_zeroize();
        assert!(app.ecash.dismissed_unpaid_quotes.is_empty());

        shutdown_headless_test_app(app, tmp_dir);
    }

    #[test]
    fn find_existing_l1_payment_matches_real_v2_txsl1z_multisig_deposit_address() {
        use crate::snapshot::classify_tx_for_wallet;
        use scruple::crypto::{format_address, parse_address_for_network};
        use scruple::types::Output;
        use scruple::wallet::{TxDirection, TxHistoryEntry};

        // Real Testnet v2 multisig Bech32m deposit address from testmint.scruple.money.
        const REAL_V2_MINT_ADDR: &str =
            "txsl1zv7gk9a65qp4e56u5nzs557fppwtlzhe2jads8h04t4hxq2h5synstfvexy";

        let (v2_ver, v2_hash, is_legacy) =
            parse_address_for_network(REAL_V2_MINT_ADDR, Network::Testnet)
                .expect("real testmint v2 txsl1z address must parse on Testnet");
        assert_eq!(v2_ver, ADDR_VERSION_MULTISIG_SQISIGN_L1);
        assert!(!is_legacy);

        let (mut app, tmp_dir) = make_headless_test_app("v2_txsl1z_match", Tab::Transfer);
        let mature = mine_mature_devnet_utxos(&app, 2);

        let fed_id = "aa".repeat(32);
        let quote_id = "mq_v2_multisig".to_string();

        // Broadcast a real L1 transaction paying the v2 multisig address on local Devnet
        // (0 peers allowed on Devnet), then switch app.network to Testnet to verify all
        // Testnet `txsl1z...` lookup sources.
        assert!(app.execute_deposit_l1_payment(
            fed_id,
            quote_id.clone(),
            REAL_V2_MINT_ADDR.to_string(),
            v2_ver,
            v2_hash,
            vec![mature[0].clone()],
            25_000_000,
            MIN_RELAY_FEE_PER_BYTE,
            &HashSet::new(),
        ));
        app.network = Network::Testnet;

        let mp_txs = app.ctx.chain.lock().unwrap().mempool_txs();
        assert_eq!(mp_txs.len(), 1);
        let real_tx = mp_txs[0].clone();
        assert!(
            real_tx
                .outputs
                .iter()
                .any(|o| o.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1
                    && o.addr_hash == v2_hash),
            "broadcast tx must contain a v2 multisig output for the mint deposit address"
        );
        let txid_hex = hex::encode(real_tx.txid());

        // 1) Source 1: paid_deposit_addresses (both Bech32m txsl1z... and legacy xsl2:...)
        assert_eq!(
            app.find_existing_l1_payment_to_address(REAL_V2_MINT_ADDR),
            Some(txid_hex.clone()),
            "must match v2 txsl1z... via paid_deposit_addresses"
        );
        let legacy_v2 = format_address(ADDR_VERSION_MULTISIG_SQISIGN_L1, &v2_hash);
        assert!(legacy_v2.starts_with("xsl2:"));
        app.ecash.paid_deposit_addresses.clear();
        app.ecash
            .record_paid_deposit("other", &legacy_v2, &txid_hex);
        assert_eq!(
            app.find_existing_l1_payment_to_address(REAL_V2_MINT_ADDR),
            Some(txid_hex.clone()),
            "must match v2 txsl1z... when paid_deposit_addresses holds legacy xsl2:<hex>"
        );

        // Stop the background snapshot worker so we can isolate each lookup source deterministically
        // without the worker re-populating `UiSnapshot.chain_history` underneath us.
        app.snapshot_stop.store(true, Ordering::SeqCst);
        if let Some(h) = app.snapshot_handle.take() {
            let _ = h.join();
        }
        app.snapshot.lock().unwrap().chain_history.clear();

        // Save wallet state and confirm tx on-chain so we can isolate each source independently.
        let (saved_pending_raw, saved_history, owned_hashes) = {
            let mut guard = app.active_wallet.lock().unwrap();
            let aw = guard.as_mut().unwrap();
            let owned: HashSet<Hash32> = aw
                .wallet
                .keys
                .iter()
                .filter_map(|k| k.addr_hash().ok())
                .collect();
            let raw = std::mem::take(&mut aw.wallet.pending_tx_raw);
            let hist = std::mem::take(&mut aw.wallet.tx_history);
            (raw, hist, owned)
        };
        app.ecash.paid_deposit_quotes.clear();
        app.ecash.paid_deposit_addresses.clear();

        // 2) Source 4: Local node mempool ONLY (wallet maps + history + pending_tx_raw all empty).
        assert_eq!(
            app.find_existing_l1_payment_to_address(REAL_V2_MINT_ADDR),
            Some(txid_hex.clone()),
            "must match v2 txsl1z... via local node mempool"
        );

        // Mine a block so mempool is now empty.
        {
            let mut pow = RandomXEngine::new();
            app.ctx
                .chain
                .lock()
                .unwrap()
                .mine_one_block([0x99u8; 32], &mut pow)
                .expect("mine confirming block");
        }
        assert!(app.ctx.chain.lock().unwrap().mempool_txs().is_empty());
        assert_eq!(
            app.find_existing_l1_payment_to_address(REAL_V2_MINT_ADDR),
            None,
            "with all sources cleared, lookup must return None"
        );

        // 3) Source 2: pending_tx_raw ONLY.
        {
            let mut guard = app.active_wallet.lock().unwrap();
            guard.as_mut().unwrap().wallet.pending_tx_raw = saved_pending_raw;
        }
        assert_eq!(
            app.find_existing_l1_payment_to_address(REAL_V2_MINT_ADDR),
            Some(txid_hex.clone()),
            "must match v2 txsl1z... via decoded pending_tx_raw outputs"
        );
        {
            let mut guard = app.active_wallet.lock().unwrap();
            guard.as_mut().unwrap().wallet.pending_tx_raw.clear();
        }

        // 4) Source 3: tx_history ONLY (stored as legacy xsl2:<hex> by Wallet::record_pending_tx_to).
        assert!(
            saved_history
                .iter()
                .any(|e| e.recipient_address == legacy_v2),
            "Wallet::record_pending_tx_to should persist v2 recipient as xsl2:<hex>"
        );
        {
            let mut guard = app.active_wallet.lock().unwrap();
            guard.as_mut().unwrap().wallet.tx_history = saved_history;
        }
        assert_eq!(
            app.find_existing_l1_payment_to_address(REAL_V2_MINT_ADDR),
            Some(txid_hex.clone()),
            "must match v2 txsl1z... via persisted tx_history (xsl2:<hex>)"
        );
        {
            let mut guard = app.active_wallet.lock().unwrap();
            guard.as_mut().unwrap().wallet.tx_history.clear();
        }

        // 5) Source 5: UiSnapshot.chain_history ONLY (as produced by classify_tx_for_wallet).
        let spent_out = mature[0].1.output.clone();
        let chain_row = classify_tx_for_wallet(
            &real_tx,
            |_idx, _op| Some(spent_out.clone()),
            Some(10),
            1_700_000_000,
            10,
            None,
            &owned_hashes,
            Network::Testnet,
        )
        .expect("classify_tx_for_wallet must classify v2 deposit tx");
        assert_eq!(chain_row.kind, crate::snapshot::HistoryKind::Sent);
        assert_eq!(chain_row.counterparty, REAL_V2_MINT_ADDR);
        {
            let mut snap = app.snapshot.lock().unwrap();
            snap.chain_history = vec![chain_row];
        }
        assert_eq!(
            app.find_existing_l1_payment_to_address(REAL_V2_MINT_ADDR),
            Some(txid_hex),
            "must match v2 txsl1z... via UiSnapshot.chain_history"
        );
        app.snapshot.lock().unwrap().chain_history.clear();

        // 6) Version safety: a v1 (xsl1:) payment to the SAME 32-byte hash must NOT falsely match v2 txsl1z...!
        let wrong_ver_txid = "ab".repeat(32);
        {
            let mut guard = app.active_wallet.lock().unwrap();
            let aw = guard.as_mut().unwrap();
            aw.wallet.tx_history.push(TxHistoryEntry {
                txid_hex: wrong_ver_txid.clone(),
                direction: TxDirection::Sent,
                recipient_address: format_address(ADDR_VERSION_SQISIGN_L1, &v2_hash),
                amount: 25_000_000,
                fee: 500,
                timestamp: 1_700_000_000,
                confirmed: false,
                spent_outpoints: Vec::new(),
            });
            let v1_tx = scruple::types::Transaction {
                coinbase_height: None,
                inputs: Vec::new(),
                outputs: vec![Output::new_v1(v2_hash, 25_000_000)],
                auth: Vec::new(),
            };
            aw.wallet
                .pending_tx_raw
                .insert(wrong_ver_txid, hex::encode(v1_tx.to_bytes()));
        }
        assert_eq!(
            app.find_existing_l1_payment_to_address(REAL_V2_MINT_ADDR),
            None,
            "v1 output with same 32-byte hash must NOT falsely match v2 txsl1z... multisig address"
        );

        shutdown_headless_test_app(app, tmp_dir);
    }

    #[test]
    fn testnet_deposit_payment_refused_with_zero_peers_while_devnet_allowed() {
        use eframe::egui::{Pos2, Rect, Vec2};
        use scruple::ecash::MintQuoteState;

        let (mut app, tmp_dir) = make_headless_test_app("zero_peer_deposit_guard", Tab::Transfer);
        let mature = mine_mature_devnet_utxos(&app, 1);
        assert_eq!(
            app.ctx.connected_peer_count(),
            0,
            "headless test node starts with 0 connected peers"
        );

        let dep_hash: Hash32 = [0x91u8; 32];
        let testnet_addr = format_address_bech32m(
            Network::Testnet,
            ADDR_VERSION_MULTISIG_SQISIGN_L1,
            &dep_hash,
        );
        let mut ecash_snap = make_rich_ecash_snapshot();
        ecash_snap.pending_deposits[0].address = testnet_addr.clone();
        ecash_snap.pending_deposits[0].state = MintQuoteState::Unpaid;
        ecash_snap.pending_deposits[0].l1_txid = None;
        let fed_id = ecash_snap.pending_deposits[0].fed_id.clone();
        let quote_id = ecash_snap.pending_deposits[0].quote_id.clone();

        app.network = Network::Testnet;
        app.ecash.ready = true;
        app.ecash.snapshot = Some(ecash_snap);
        app.ecash.active_deposit_quote_id = Some(quote_id.clone());
        app.tab = Tab::Transfer;

        // 1) Confirmation card on Testnet with 0 peers displays calm inline warning.
        let mut snap = make_rich_ui_snapshot();
        snap.peer_infos.clear();
        snap.mature_utxos = mature.clone();
        let ctx = egui::Context::default();
        let raw = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 820.0))),
            ..Default::default()
        };
        let mut out = ctx.run_ui(raw, |ui| app.render_frame_with_snapshot(ui, &snap));
        out.textures_delta.clear();
        let texts = collect_painted_texts(&out);
        assert!(
            texts
                .iter()
                .any(|t| t.contains("0 connected peers") && t.contains("wait for peers")),
            "Testnet confirmation card with 0 peers must show offline warning; got: {texts:?}"
        );

        // 2) Testnet execution guard refuses to build/lock/broadcast with 0 peers.
        assert!(
            !app.execute_deposit_l1_payment(
                fed_id.clone(),
                quote_id.clone(),
                testnet_addr.clone(),
                ADDR_VERSION_MULTISIG_SQISIGN_L1,
                dep_hash,
                vec![mature[0].clone()],
                25_000_000,
                MIN_RELAY_FEE_PER_BYTE,
                &HashSet::new(),
            ),
            "Testnet deposit payment must be refused when connected_peers == 0"
        );
        assert!(app.ctx.chain.lock().unwrap().mempool_txs().is_empty());
        {
            let guard = app.active_wallet.lock().unwrap();
            let aw = guard.as_ref().unwrap();
            assert!(aw.wallet.pending_spent.is_empty());
            assert!(aw.wallet.tx_history.is_empty());
        }
        let (is_err, msg, _) = app.status_msg.as_ref().expect("error toast must be set");
        assert!(*is_err);
        assert!(msg.contains("0 connected peers"), "unexpected toast: {msg}");

        // 3) Mainnet is also blocked when connected_peers == 0.
        app.network = Network::Mainnet;
        assert!(
            !app.execute_deposit_l1_payment(
                fed_id.clone(),
                quote_id.clone(),
                testnet_addr,
                ADDR_VERSION_MULTISIG_SQISIGN_L1,
                dep_hash,
                vec![mature[0].clone()],
                25_000_000,
                MIN_RELAY_FEE_PER_BYTE,
                &HashSet::new(),
            ),
            "Mainnet deposit payment must be refused when connected_peers == 0"
        );
        assert!(app.ctx.chain.lock().unwrap().mempool_txs().is_empty());

        // 4) Local single-node Devnet remains allowed with 0 peers.
        app.network = Network::Devnet;
        let devnet_addr =
            format_address_bech32m(Network::Devnet, ADDR_VERSION_MULTISIG_SQISIGN_L1, &dep_hash);
        assert!(
            app.execute_deposit_l1_payment(
                fed_id,
                quote_id,
                devnet_addr,
                ADDR_VERSION_MULTISIG_SQISIGN_L1,
                dep_hash,
                vec![mature[0].clone()],
                25_000_000,
                MIN_RELAY_FEE_PER_BYTE,
                &HashSet::new(),
            ),
            "Devnet deposit payment must still work with 0 peers"
        );
        assert_eq!(app.ctx.chain.lock().unwrap().mempool_txs().len(), 1);

        shutdown_headless_test_app(app, tmp_dir);
    }

    #[test]
    fn orphaned_local_deposit_shows_not_broadcast_and_abandon_unlock_clears_duplicates() {
        use crate::ecash::ActivityPocketFilter;
        use crate::ecash_view::DepositL1PaymentState;
        use eframe::egui::{Pos2, Rect, Vec2};
        use scruple::ecash::{MintQuoteState, PendingDepositView};

        let (mut app, tmp_dir) = make_headless_test_app("orphaned_deposit_recovery", Tab::Transfer);
        let mature = mine_mature_devnet_utxos(&app, 2);

        // Stop background snapshot worker so our synthetic snapshot stays deterministic.
        app.snapshot_stop.store(true, Ordering::SeqCst);
        if let Some(h) = app.snapshot_handle.take() {
            let _ = h.join();
        }

        let dep_hash: Hash32 = [0x77u8; 32];
        let dep_addr = format_address_bech32m(
            Network::Testnet,
            ADDR_VERSION_MULTISIG_SQISIGN_L1,
            &dep_hash,
        );

        // Build and persist TWO duplicate unbroadcast local txs paying `dep_addr`
        // (spending mature[0] and mature[1]), WITHOUT adding either to mempool or chain_history.
        let (tx1_id, tx2_id, wallet_path) = {
            let mut guard = app.active_wallet.lock().unwrap();
            let aw = guard.as_mut().unwrap();
            let (tx1, p1) = aw
                .wallet
                .build_and_sign_tx_coin_control(
                    &[mature[0].clone()],
                    ADDR_VERSION_MULTISIG_SQISIGN_L1,
                    dep_hash,
                    Some(25_000_000),
                    MIN_RELAY_FEE_PER_BYTE,
                    None,
                    |_| false,
                )
                .expect("build orphaned tx1");
            aw.wallet.record_pending_tx_to(
                &tx1,
                ADDR_VERSION_MULTISIG_SQISIGN_L1,
                dep_hash,
                p1.send_amount,
                p1.fee,
            );
            let (tx2, p2) = aw
                .wallet
                .build_and_sign_tx_coin_control(
                    &[mature[1].clone()],
                    ADDR_VERSION_MULTISIG_SQISIGN_L1,
                    dep_hash,
                    Some(25_000_000),
                    MIN_RELAY_FEE_PER_BYTE,
                    None,
                    |_| false,
                )
                .expect("build orphaned tx2");
            aw.wallet.record_pending_tx_to(
                &tx2,
                ADDR_VERSION_MULTISIG_SQISIGN_L1,
                dep_hash,
                p2.send_amount,
                p2.fee,
            );
            aw.save_locked().expect("save wallet with duplicate ghosts");
            assert_eq!(aw.wallet.pending_spent.len(), 2);
            assert_eq!(aw.wallet.pending_tx_raw.len(), 2);
            (
                hex::encode(tx1.txid()),
                hex::encode(tx2.txid()),
                aw.path.clone(),
            )
        };
        assert!(app.ctx.chain.lock().unwrap().mempool_txs().is_empty());

        let mut ecash_snap = make_rich_ecash_snapshot();
        ecash_snap.federations.truncate(1);
        ecash_snap.federations[0].retired_note_count = 0;
        ecash_snap.federations[0].pending_change_grains = 0;
        ecash_snap.federations[0].pending_withdrawal_grains = 0;
        ecash_snap.total_pending_change_grains = 0;
        ecash_snap.total_pending_withdrawal_grains = 0;
        ecash_snap.total_pending_deposit_grains = 25_000_000;
        ecash_snap.pending_withdrawals.clear();
        ecash_snap.outgoing_tokens.clear();

        let orphaned_dep = PendingDepositView {
            fed_id: ecash_snap.federations[0].federation_id.clone(),
            quote_id: "mq_orphaned_37".into(),
            address: dep_addr.clone(),
            amount_grains: 25_000_000,
            credited_grains: 0,
            confirmations: 0,
            required_confirmations: 1,
            state: MintQuoteState::Unpaid,
            expiry_unix: 1_700_000_000, // expired
            monitor_until_unix: 1_900_000_000,
            l1_txid: None,
            additional_quote_ids: Vec::new(),
        };
        let expired_unpaid_dep = PendingDepositView {
            fed_id: ecash_snap.federations[0].federation_id.clone(),
            quote_id: "mq_expired_unfunded".into(),
            address: format_address_bech32m(
                Network::Testnet,
                ADDR_VERSION_MULTISIG_SQISIGN_L1,
                &[0x88u8; 32],
            ),
            amount_grains: 10_000_000,
            credited_grains: 0,
            confirmations: 0,
            required_confirmations: 1,
            state: MintQuoteState::Unpaid,
            expiry_unix: 1_700_000_000, // expired
            monitor_until_unix: 1_900_000_000,
            l1_txid: None,
            additional_quote_ids: Vec::new(),
        };
        ecash_snap.pending_deposits = vec![orphaned_dep.clone(), expired_unpaid_dep.clone()];

        app.network = Network::Testnet;
        app.ecash.ready = true;
        app.ecash.snapshot = Some(ecash_snap);
        app.ecash.active_deposit_quote_id = None;
        app.ecash.active_withdrawal_quote_id = None;

        let mut snap = make_rich_ui_snapshot();
        snap.chain_history.clear();

        // 1) Classifier detects BOTH duplicate orphaned local txs.
        match app.classify_deposit_l1_payment(&orphaned_dep, Some(&snap)) {
            DepositL1PaymentState::OrphanedLocal(ids) => {
                assert_eq!(ids.len(), 2, "must collect both duplicate orphaned txs");
                assert!(ids.contains(&tx1_id));
                assert!(ids.contains(&tx2_id));
            }
            other => panic!("expected OrphanedLocal, got {other:?}"),
        }
        // Portfolio pending balance must NOT falsely claim unbroadcast ghost txs as pending eCash.
        assert_eq!(app.funded_pending_ecash_grains(Some(&snap)), 0);

        // 2) Move Money & Activity rows show "Not in local mempool" + "Abandon & Unlock",
        //    NEVER false "Not broadcast (offline)", NEVER "Confirming (0/1)", and NEVER a 404 "Explorer" link.
        let ctx = egui::Context::default();
        for (tab, label) in [(Tab::Transfer, "Move Money"), (Tab::Activity, "Activity")] {
            app.tab = tab;
            app.ecash.activity_filter = ActivityPocketFilter::All;
            let raw = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 900.0))),
                ..Default::default()
            };
            let mut out = ctx.run_ui(raw, |ui| app.render_frame_with_snapshot(ui, &snap));
            out.textures_delta.clear();
            let texts = collect_painted_texts(&out);

            assert!(
                texts.iter().any(|t| t.contains("Not in local mempool")),
                "{label} must show Not in local mempool; got: {texts:?}"
            );
            assert!(
                !texts.iter().any(|t| t.contains("Not broadcast (offline)")),
                "{label} must NOT falsely show Not broadcast (offline); got: {texts:?}"
            );
            assert!(
                texts.iter().any(|t| t == "Abandon & Unlock"),
                "{label} must show Abandon & Unlock button; got: {texts:?}"
            );
            assert!(
                !texts.iter().any(|t| t.contains("Confirming (0/1)")),
                "{label} must NOT show misleading Confirming (0/1) for orphaned tx"
            );
            assert!(
                !texts.iter().any(|t| t == "Explorer"),
                "{label} must NOT show a 404 Explorer link for orphaned tx"
            );
            assert!(
                texts.iter().any(|t| t.contains("Expired")) && texts.iter().any(|t| t == "Dismiss"),
                "{label} must show Expired + Dismiss for expired unfunded quote; got: {texts:?}"
            );
        }

        // 3) Abandon & Unlock cleans BOTH duplicate txs, unlocks pending_spent, dismisses quote,
        //    persists to disk, and clears Portfolio pending balance.
        let cleaned = app.abandon_orphaned_deposit(&orphaned_dep, Some(&snap));
        assert_eq!(
            cleaned, 2,
            "must abandon both duplicate unbroadcast txs in one click"
        );
        assert!(app
            .ecash
            .dismissed_unpaid_quotes
            .contains(&orphaned_dep.quote_id));
        assert!(!app.is_deposit_visible_inflight(&orphaned_dep, Some(&snap)));
        assert_eq!(app.funded_pending_ecash_grains(Some(&snap)), 0);
        assert_eq!(
            app.find_existing_l1_payment_for_deposit(&orphaned_dep, Some(&snap)),
            None
        );

        let (is_err, toast_msg, _) = app.status_msg.as_ref().expect("recovery toast set");
        assert!(!is_err);
        assert_eq!(
            toast_msg,
            "Unlocked local Saving balance (note: this does not cancel a broadcast transaction on the network; if it confirms, it will still appear as confirmed)."
        );

        {
            let guard = app.active_wallet.lock().unwrap();
            let aw = guard.as_ref().unwrap();
            assert!(aw.wallet.pending_spent.is_empty());
            assert!(aw.wallet.pending_tx_raw.is_empty());
            assert_eq!(
                aw.wallet.tx_statuses.get(&tx1_id).map(String::as_str),
                Some("abandoned")
            );
            assert_eq!(
                aw.wallet.tx_statuses.get(&tx2_id).map(String::as_str),
                Some("abandoned")
            );
        }

        // Verify persisted wallet on disk has empty pending_spent and both txs marked "abandoned".
        let reloaded = Wallet::load(&wallet_path, None).expect("reload persisted wallet");
        assert!(reloaded.pending_spent.is_empty());
        assert!(reloaded.pending_tx_raw.is_empty());
        assert_eq!(
            reloaded.tx_statuses.get(&tx1_id).map(String::as_str),
            Some("abandoned")
        );
        assert_eq!(
            reloaded.tx_statuses.get(&tx2_id).map(String::as_str),
            Some("abandoned")
        );

        // Dismiss the second expired unfunded quote too -> 0 visible in-flight transfers remain.
        app.cancel_unpaid_deposit_quote(&expired_unpaid_dep, Some(&snap));
        assert_eq!(app.visible_inflight_transfer_count(Some(&snap)), 0);

        shutdown_headless_test_app(app, tmp_dir);
    }

    #[test]
    fn portfolio_pocket_help_tooltips_render_cleanly_in_dark_and_light() {
        use eframe::egui::{Pos2, Rect, Vec2};

        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            let p = Palette::for_mode(mode);

            for (title, intro, benefits, tradeoffs) in [
                (
                    "Spending (eCash)",
                    "Everyday digital cash held with a federated mint.",
                    "Instant payments (no waiting for blocks), private (off the public blockchain), and near-zero fees.",
                    "Held in custody by the mint's guardians — great for everyday cash, while larger balances belong in Saving. Recoverable with your 24-word backup phrase as long as the mint stays online.",
                ),
                (
                    "Saving (On-chain)",
                    "Long-term savings stored directly on the Scruple blockchain.",
                    "Full self-custody — only you control the keys, with no mint or third party to trust.",
                    "Slower (waits for block confirmations), higher network fees, and recorded on the public blockchain. Best for larger amounts and long-term storage.",
                ),
            ] {
                let ctx = egui::Context::default();
                crate::theme::apply_theme(&ctx, mode);

                let mut icon_id = None;
                let mut tip_rect = Rect::NOTHING;

                // Frame 1: allocate the `?` help icon.
                let raw1 = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(640.0, 480.0))),
                    ..Default::default()
                };
                let mut out1 = ctx.run_ui(raw1, |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        let resp = ui_kit::help_tooltip(ui, &p, 300.0, |ui| {
                            views::render_pocket_help_tooltip(
                                ui, &p, title, intro, benefits, tradeoffs,
                            );
                        });
                        icon_id = Some(resp.id);
                    });
                });
                out1.textures_delta.clear();

                // Frames 2-3: focus the `?` icon (frame 2 is egui's popup sizing pass, frame 3 paints).
                ctx.memory_mut(|m| m.request_focus(icon_id.unwrap()));
                let mut texts = Vec::new();
                for _ in 0..2 {
                    let raw = egui::RawInput {
                        screen_rect: Some(Rect::from_min_size(
                            Pos2::ZERO,
                            Vec2::new(640.0, 480.0),
                        )),
                        ..Default::default()
                    };
                    let mut out = ctx.run_ui(raw, |ui| {
                        egui::CentralPanel::default().show(ui, |ui| {
                            ui_kit::help_tooltip(ui, &p, 300.0, |ui| {
                                tip_rect = ui
                                    .scope(|ui| {
                                        views::render_pocket_help_tooltip(
                                            ui, &p, title, intro, benefits, tradeoffs,
                                        );
                                    })
                                    .response
                                    .rect;
                            });
                        });
                    });
                    out.textures_delta.clear();
                    texts = collect_painted_texts(&out);
                }
                assert!(
                    texts.iter().any(|t| t == title),
                    "expected tooltip title {title:?} in {mode:?}; got {texts:?}"
                );
                assert!(
                    texts.iter().any(|t| t == "Benefits")
                        && texts.iter().any(|t| t == "Trade-offs"),
                    "expected Benefits and Trade-offs labels for {title:?} in {mode:?}"
                );
                assert!(
                    tip_rect.width() <= 301.0,
                    "tooltip exceeded max width 300px: {tip_rect:?}"
                );
            }
        }
    }

    #[test]
    fn mainnet_ecash_renders_nostr_mint_and_readd_button_without_guard() {
        use eframe::egui::{Pos2, Rect, Vec2};

        let (mut app, tmp_dir) = make_headless_test_app("mainnet_nostr_mint_ui", Tab::Overview);
        app.network = Network::Mainnet;
        let mut ecash_snap = make_rich_ecash_snapshot();
        ecash_snap.network = Network::Mainnet;
        ecash_snap.federations[0].display_name = scruple::params::DEFAULT_MAINNET_MINT_NAME.into();
        ecash_snap.federations[0].network = "mainnet".into();
        ecash_snap.federations[0].guardian_urls =
            vec![scruple::params::DEFAULT_MAINNET_MINT_URL.into()];
        ecash_snap.federations[0].is_default = true;
        app.ecash.ready = true;
        app.ecash.snapshot = Some(ecash_snap);

        let snap = make_rich_ui_snapshot();
        let ctx = egui::Context::default();
        let render_texts = |app: &mut ScrupleApp| -> Vec<String> {
            let raw = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 820.0))),
                ..Default::default()
            };
            let mut out = ctx.run_ui(raw, |ui| app.render_frame_with_snapshot(ui, &snap));
            out.textures_delta.clear();
            collect_painted_texts(&out)
        };

        // 1. Overview renders Spending card without any "Mainnet coming soon" placeholder.
        app.tab = Tab::Overview;
        let overview_texts = render_texts(&mut app);
        assert!(
            !overview_texts
                .iter()
                .any(|t| t.contains("Mainnet coming soon") || t.contains("Spending is on Testnet")),
            "Mainnet overview must not show Testnet-only copy: {overview_texts:?}"
        );

        // 2. Mints tab renders "The Nostr Mint".
        app.tab = Tab::Mints;
        let mints_texts = render_texts(&mut app);
        assert!(
            mints_texts.iter().any(|t| t.contains("The Nostr Mint")),
            "Mainnet Mints view must show The Nostr Mint: {mints_texts:?}"
        );

        // 3. When no mints are connected on Mainnet, shows "Connect The Nostr Mint" / "Re-add The Nostr Mint".
        if let Some(s) = app.ecash.snapshot.as_mut() {
            s.federations.clear();
            s.default_mint_dismissed = true;
        }
        let empty_mints_texts = render_texts(&mut app);
        assert!(
            empty_mints_texts
                .iter()
                .any(|t| t.contains("Re-add The Nostr Mint")),
            "Mainnet Mints view must offer Re-add The Nostr Mint: {empty_mints_texts:?}"
        );
        app.tab = Tab::Send;
        app.ecash.send_pocket = MoneyPocket::Spending;
        let send_no_mint_texts = render_texts(&mut app);
        assert!(
            send_no_mint_texts
                .iter()
                .any(|t| t.contains("Connect The Nostr Mint")),
            "Mainnet Send empty state must offer Connect The Nostr Mint: {send_no_mint_texts:?}"
        );

        shutdown_headless_test_app(app, tmp_dir);
    }

    #[test]
    fn ecash_sent_token_outbox_restore_interrupted_send_and_leave_mint_safety_copy() {
        use crate::ecash::{ActivityPocketFilter, EcashModal, MoneyPocket, RestoreSummaryNotice};
        use eframe::egui::{Pos2, Rect, Vec2};
        use scruple::ecash::{
            OutgoingTokenRecord, OutgoingTokenStatus, PendingSendView, SendTokenResult,
        };

        let (mut app, tmp_dir) = make_headless_test_app("ecash_safety_parity", Tab::Send);
        let mut ecash_snap = make_rich_ecash_snapshot();
        let fed_id = ecash_snap.federations[0].federation_id.clone();
        ecash_snap.pending_sends.push(PendingSendView {
            request_id: "swap_wal_interrupted".into(),
            fed_id: fed_id.clone(),
            amount_grains: 25_000_000,
            change_grains: 50_000_000,
            fee_grains: 1_000,
            memo: "Mid-flight send".into(),
            input_note_count: 1,
        });
        ecash_snap.total_pending_send_grains = 75_001_000;
        ecash_snap.outgoing_tokens.push(OutgoingTokenRecord {
            id: "restored_aaaa_t2_l12".into(),
            fed_id: fed_id.clone(),
            amount_grains: 20_000_000,
            fee_grains: 1_000,
            memo: String::new(),
            token: "scashA_restored_cross_device_token".into(),
            tree_id: 2,
            leaf_indices: vec![12],
            nullifiers_hex: vec!["77".repeat(32)],
            created_unix: 1_700_000_700,
            status: OutgoingTokenStatus::Unclaimed,
            send_counter: Some(2),
            has_lock_descriptor: false,
        });
        ecash_snap.total_unclaimed_sent_grains = 35_000_000;
        app.ecash.ready = true;
        app.ecash.snapshot = Some(ecash_snap);
        app.ecash.last_restore_notice = Some(RestoreSummaryNotice {
            fed_name: "Scruple Testnet Mint".into(),
            unspent_notes_restored: 3,
            restored_balance_grains: 400_000_000,
            unclaimed_sent_tokens_restored: 1,
            unclaimed_sent_grains: 20_000_000,
        });

        let snap = app.snapshot.lock().unwrap().clone();
        let ctx = egui::Context::default();
        let render_texts = |app: &mut ScrupleApp| -> Vec<String> {
            let mut last = Vec::new();
            for _ in 0..2 {
                let raw = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 860.0))),
                    ..Default::default()
                };
                let mut out = ctx.run_ui(raw, |ui| app.render_frame_with_snapshot(ui, &snap));
                out.textures_delta.clear();
                last = collect_painted_texts(&out);
            }
            last
        };

        // 1. Send Ready reassures user token is saved in Outbox and persists across tab navigation.
        app.tab = Tab::Send;
        app.ecash.send_pocket = MoneyPocket::Spending;
        app.ecash.last_sent_token = Some(SendTokenResult {
            outgoing_id: "swap_live_1".into(),
            fed_id: fed_id.clone(),
            token: "scashA_live_payment_token".into(),
            amount_grains: 12_500_000,
            fee_grains: 1_000,
            change_grains: 87_499_000,
            memo: "Dinner".into(),
            consolidated_swaps: 0,
        });
        let send_texts = render_texts(&mut app);
        assert!(
            send_texts
                .iter()
                .any(|t| t.contains("Saved in your Outbox") && t.contains("will not lose")),
            "Send Ready must reassure user token is saved in Outbox: {send_texts:?}"
        );
        assert!(
            send_texts.iter().any(|t| t.contains("Recover Now")),
            "Send view must surface interrupted pending sends with Recover Now: {send_texts:?}"
        );

        // Navigate away to Overview & Activity, then back to Send: generated token MUST persist!
        app.tab = Tab::Overview;
        let _ = render_texts(&mut app);
        app.tab = Tab::Activity;
        app.ecash.activity_filter = ActivityPocketFilter::Spending;
        let act_texts = render_texts(&mut app);
        assert!(
            act_texts.iter().any(|t| t.contains("Recover Now")),
            "Activity must render interrupted sends recovery action: {act_texts:?}"
        );
        assert!(
            act_texts.iter().any(|t| t.contains("Check Status")),
            "Activity Outbox must provide Check Status button: {act_texts:?}"
        );
        assert!(
            act_texts.iter().any(|t| t.contains("QR / Code")),
            "Activity Outbox must provide QR / Code action: {act_texts:?}"
        );
        assert!(
            act_texts.iter().any(|t| t.contains("Reclaim")),
            "Activity Outbox must provide 1-click Reclaim action: {act_texts:?}"
        );
        assert!(
            act_texts.iter().any(|t| t.contains("Restored")),
            "Restored unclaimed sent token must be labeled in Outbox: {act_texts:?}"
        );
        assert!(
            act_texts
                .iter()
                .any(|t| t.contains("kept separate from spendable balance")),
            "Restore notice must state unclaimed sends are not auto-mixed into spendable balance: {act_texts:?}"
        );

        app.tab = Tab::Send;
        assert!(
            app.ecash
                .last_sent_token
                .as_ref()
                .is_some_and(|s| s.outgoing_id == "swap_live_1"),
            "Generated sent token must persist across tab switches"
        );

        // 2. LeaveMint modal accurately warns about pending deposit quote IDs, interrupted sends,
        //    unclaimed sent payments, and requires explicit confirmation checkbox.
        app.tab = Tab::Mints;
        app.ecash.modal = Some(EcashModal::LeaveMint {
            fed_id,
            display_name: "Scruple Testnet Mint".into(),
            available_grains: 400_000_000,
            pending_change_grains: 25_000_000,
            pending_deposits: 1,
            pending_deposit_grains: 100_000_000,
            pending_withdrawals: 1,
            pending_sends: 1,
            pending_send_grains: 75_001_000,
            unclaimed_outgoing: 2,
            unclaimed_outgoing_grains: 35_000_000,
            legacy_unclaimed_outgoing: 0,
            confirm_understood: false,
        });
        let leave_texts = render_texts(&mut app);
        assert!(
            leave_texts
                .iter()
                .any(|t| t.contains("NOT auto-discovered from your 24-word seed alone")),
            "LeaveMint must warn about pending deposit quote IDs: {leave_texts:?}"
        );
        assert!(
            leave_texts
                .iter()
                .any(|t| t.contains("Interrupted pending sends")),
            "LeaveMint must warn about interrupted pending sends: {leave_texts:?}"
        );
        assert!(
            leave_texts
                .iter()
                .any(|t| t.contains("Unclaimed sent payments in Outbox")),
            "LeaveMint must warn about unclaimed sent payments: {leave_texts:?}"
        );
        assert!(
            leave_texts
                .iter()
                .any(|t| t.contains("I understand the risks above")),
            "LeaveMint must require explicit confirmation checkbox: {leave_texts:?}"
        );

        shutdown_headless_test_app(app, tmp_dir);
    }

    #[test]
    fn delete_wallet_dialog_warns_about_encrypted_outbox_records_and_legacy_secrets() {
        use eframe::egui::{Pos2, Rect, Vec2};
        use scruple::ecash::{OutgoingTokenRecord, OutgoingTokenStatus};

        let (mut app, tmp_dir) =
            make_headless_test_app("delete_wallet_ecash_warning", Tab::Overview);
        let active_path = {
            let guard = app.active_wallet.lock().unwrap();
            guard.as_ref().unwrap().path.clone()
        };

        // Case A: Open wallet holding a legacy (pre-upgrade, `send_counter: None`) unclaimed outgoing token.
        let mut ecash_snap = make_rich_ecash_snapshot();
        let fed_id = ecash_snap.federations[0].federation_id.clone();
        ecash_snap.outgoing_tokens.push(OutgoingTokenRecord {
            id: "legacy_out_1".into(),
            fed_id,
            amount_grains: 10_000_000,
            fee_grains: 1_000,
            memo: "pre-upgrade".into(),
            token: "scashA_legacy_token".into(),
            tree_id: 1,
            leaf_indices: vec![7],
            nullifiers_hex: vec!["88".repeat(32)],
            created_unix: 1_700_000_100,
            status: OutgoingTokenStatus::Unclaimed,
            send_counter: None,
            has_lock_descriptor: false,
        });
        app.ecash.ready = true;
        app.ecash.snapshot = Some(ecash_snap);
        app.dialog = Some(Dialog::DeleteWallet {
            name: "testwallet".into(),
            path: active_path,
        });

        let snap = app.snapshot.lock().unwrap().clone();
        let ctx = egui::Context::default();
        let render_texts = |app: &mut ScrupleApp| -> Vec<String> {
            let mut last = Vec::new();
            for _ in 0..2 {
                let raw = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 860.0))),
                    ..Default::default()
                };
                let mut out = ctx.run_ui(raw, |ui| app.render_frame_with_snapshot(ui, &snap));
                out.textures_delta.clear();
                last = collect_painted_texts(&out);
            }
            last
        };

        let open_texts = render_texts(&mut app);
        assert!(
            open_texts
                .iter()
                .any(|t| t.contains("encrypted outbox token records")),
            "DeleteWallet must warn about encrypted outbox token records: {open_texts:?}"
        );
        assert!(
            open_texts
                .iter()
                .any(|t| t.contains("legacy/pre-upgrade bearer secrets")
                    && t.contains("cannot be recovered from your 24-word seed")),
            "DeleteWallet must warn about legacy/pre-upgrade bearer secrets: {open_texts:?}"
        );
        assert!(
            open_texts
                .iter()
                .any(|t| t.contains("legacy token(s) NOT recoverable from seed")),
            "DeleteWallet must explicitly call out open legacy unclaimed tokens: {open_texts:?}"
        );
        assert!(
            !open_texts.iter().any(|t| t.contains("local outbox memos")),
            "DeleteWallet must not undersell outbox records as 'local outbox memos': {open_texts:?}"
        );

        // Case B: Closed wallet with an existing `.ecash/` sidecar directory on disk.
        let closed_wallet_path = tmp_dir.join("closed.wallet");
        let closed_ecash_dir = scruple::ecash::ecash_sidecar_dir(&closed_wallet_path);
        std::fs::create_dir_all(&closed_ecash_dir).unwrap();
        app.dialog = Some(Dialog::DeleteWallet {
            name: "closed".into(),
            path: closed_wallet_path,
        });

        let closed_texts = render_texts(&mut app);
        assert!(
            closed_texts
                .iter()
                .any(|t| t.contains("pending deposit quote IDs")
                    && t.contains("encrypted outbox token records")
                    && t.contains("legacy/pre-upgrade bearer secrets not recoverable from your 24-word seed")),
            "Closed DeleteWallet with .ecash/ dir must warn about deposit quotes & encrypted outbox records: {closed_texts:?}"
        );

        shutdown_headless_test_app(app, tmp_dir);
    }

    fn build_valid_test_ecash_token(
        fed_id: [u8; 32],
        gateway_url: &str,
        memo: &str,
        amount_grains: u64,
    ) -> String {
        fn write_varint(out: &mut Vec<u8>, mut v: u64) {
            loop {
                let mut byte = (v & 0x7f) as u8;
                v >>= 7;
                if v != 0 {
                    byte |= 0x80;
                }
                out.push(byte);
                if v == 0 {
                    break;
                }
            }
        }
        let mut payload = Vec::new();
        payload.push(0x01); // TOKEN_VERSION_V1
        payload.push(0x01); // suite_id
        payload.extend_from_slice(&fed_id);
        write_varint(&mut payload, gateway_url.len() as u64);
        payload.extend_from_slice(gateway_url.as_bytes());
        write_varint(&mut payload, memo.len() as u64);
        payload.extend_from_slice(memo.as_bytes());
        write_varint(&mut payload, 1); // 1 note
        write_varint(&mut payload, 1); // tree_id
        write_varint(&mut payload, 42); // leaf_index
        write_varint(&mut payload, amount_grains);
        payload.push(0x00); // flags: bearer note
        payload.extend_from_slice(&[0x99u8; 32]); // secret

        let checksum = scruple::crypto::blake3_domain(b"scruple-ecash-token-v1", &payload);
        payload.extend_from_slice(&checksum[..4]);
        format!("scashA{}", scruple::multisig_qr::base64url_encode(&payload))
    }

    #[test]
    fn chain_and_ecash_qr_camera_flows_render_and_route_cleanly() {
        use crate::ecash::{TransferDirection, WithdrawDestMode};
        use crate::qr_uri::{format_chain_payment_uri, ChainQrError, NonEcashQrHint};
        use eframe::egui::{Pos2, Rect, Vec2};
        use scruple::ecash::SendTokenResult;

        let (mut app, tmp_dir) = make_headless_test_app("qr_camera_flows", Tab::Send);
        let mut ecash_snap = make_rich_ecash_snapshot();
        let fed_id_hex = ecash_snap.federations[0].federation_id.clone();
        let fed_id_bytes: [u8; 32] = hex::decode(&fed_id_hex).unwrap().try_into().unwrap();
        ecash_snap.federations[0].available_grains = 250_000_000;
        app.ecash.ready = true;
        app.ecash.snapshot = Some(ecash_snap);

        let snap = make_rich_ui_snapshot();
        let ctx = egui::Context::default();
        let render_texts = |app: &mut ScrupleApp| -> Vec<String> {
            let mut last = Vec::new();
            for _ in 0..2 {
                let raw = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 860.0))),
                    ..Default::default()
                };
                let mut out = ctx.run_ui(raw, |ui| app.render_frame_with_snapshot(ui, &snap));
                out.textures_delta.clear();
                last = collect_painted_texts(&out);
            }
            last
        };

        let dev_addr =
            format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0x31u8; 32]);
        let testnet_addr =
            format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &[0x32u8; 32]);
        let valid_token = build_valid_test_ecash_token(
            fed_id_bytes,
            "https://testnet-mint.scruple.money",
            "Coffee",
            12_500_000,
        );
        assert!(scruple::ecash::decode_token_preview(&valid_token).is_ok());

        // 1. Send → Saving (on-chain): Scan QR + Paste, parses `scruple:<addr>?amount=`, rejects wrong network & eCash tokens cleanly.
        app.tab = Tab::Send;
        app.ecash.send_pocket = MoneyPocket::Saving;
        let send_chain_texts = render_texts(&mut app);
        assert!(send_chain_texts.iter().any(|t| t == "Paste"));
        if crate::webcam_qr::is_webcam_supported() {
            assert!(send_chain_texts.iter().any(|t| t == "Scan QR"));
        }

        let pay_uri = format_chain_payment_uri(&dev_addr, Some(250_000_000));
        assert!(app.apply_chain_send_qr_or_paste(&pay_uri, true));
        assert_eq!(app.view.send_to, dev_addr);
        assert_eq!(app.view.send_amount, "2.5");
        assert!(!app.view.send_max);

        // Wrong network address does NOT overwrite valid send_to when scanned via camera
        assert!(!app.apply_chain_send_qr_or_paste(&testnet_addr, true));
        assert_eq!(app.view.send_to, dev_addr);
        assert!(matches!(
            app.view.send_scanned_wrong_type,
            Some(ChainQrError::WrongNetwork(_))
        ));

        // Scanning an eCash bearer token in Send Saving flags IsEcashToken(token) without clobbering address
        assert!(!app.apply_chain_send_qr_or_paste(&valid_token, true));
        assert_eq!(app.view.send_to, dev_addr);
        match &app.view.send_scanned_wrong_type {
            Some(ChainQrError::IsEcashToken(tok)) => assert_eq!(tok.as_str(), valid_token),
            other => panic!("expected IsEcashToken carrying payload, got {other:?}"),
        }
        // Scanning a raw animated QR chunk frame does NOT misclassify as Shared Vault pairing
        assert!(!app.apply_chain_send_qr_or_paste("xslms1:c:1234:1/3:scashAabc", true));
        assert_eq!(
            app.view.send_scanned_wrong_type,
            Some(ChainQrError::IsAnimatedQrChunk)
        );
        app.view.send_qr_scanner.stop();
        app.view.send_scanned_wrong_type = None;

        // 2. Receive → Saving (on-chain): Bech32m-only + optional request amount payment URI QR + Enlarge QR
        app.tab = Tab::Receive;
        app.ecash.receive_pocket = MoneyPocket::Saving;
        app.view.recv_request_amount = "1.75".into();
        let recv_chain_texts = render_texts(&mut app);
        assert!(!recv_chain_texts.iter().any(|t| t == "Bech32m"));
        assert!(!recv_chain_texts.iter().any(|t| t == "Legacy"));
        assert!(!recv_chain_texts
            .iter()
            .any(|t| t.contains("xsl1:") || t.contains("xsl2:")));
        assert!(recv_chain_texts.iter().any(|t| t == "Enlarge QR"));
        assert!(recv_chain_texts.iter().any(|t| t == "Copy Payment Link"));
        assert!(recv_chain_texts
            .iter()
            .any(|t| t.contains("Payment request") && t.contains("1.75")));

        // Dialog::Qr with payment request URI renders cleanly
        app.dialog = Some(Dialog::Qr {
            address: dev_addr.clone(),
            payment_uri: Some(pay_uri.clone()),
            amount_grains: Some(250_000_000),
        });
        let qr_dlg_texts = render_texts(&mut app);
        assert!(qr_dlg_texts.iter().any(|t| t == "Payment Request QR"));
        assert!(qr_dlg_texts.iter().any(|t| t == "Copy Payment Link"));
        app.dialog = None;

        // 3. Send → Spending (eCash): Compose Scan Request QR + Ready static & oversized animated QR + Enlarge modal
        app.tab = Tab::Send;
        app.ecash.send_pocket = MoneyPocket::Spending;
        app.ecash.last_sent_token = None;
        let send_ecash_compose = render_texts(&mut app);
        if crate::webcam_qr::is_webcam_supported() {
            assert!(send_ecash_compose.iter().any(|t| t == "Scan Request QR"));
        }

        let req_uri = format!(
            "scruple-ecash:{fed_id_hex}?amount=50000000&mint=https%3A%2F%2Ftestnet-mint.scruple.money&memo=Lunch"
        );
        let parsed_req = crate::qr_uri::parse_ecash_request_qr(&req_uri).expect("parse req");
        app.apply_ecash_payment_request(&parsed_req);
        assert_eq!(app.ecash.send_fed_id.as_deref(), Some(fed_id_hex.as_str()));
        assert_eq!(app.ecash.send_amount, "0.5");
        assert_eq!(app.ecash.send_memo, "Lunch");

        // Oversized multi-note token (> MAX_SINGLE_QR_CHARS) automatically renders Animated QR frames instead of error!
        let huge_token = format!("scashA{}", "AbCdEf0123456789-_".repeat(180));
        assert!(huge_token.len() > scruple::multisig_qr::MAX_SINGLE_QR_CHARS);
        app.ecash.last_sent_token = Some(SendTokenResult {
            outgoing_id: "swap_big".into(),
            fed_id: fed_id_hex.clone(),
            token: huge_token.clone(),
            amount_grains: 50_000_000,
            fee_grains: 1_000,
            change_grains: 100_000_000,
            memo: "Big payment".into(),
            consolidated_swaps: 0,
        });
        let send_ecash_ready = render_texts(&mut app);
        assert!(send_ecash_ready.iter().any(|t| t == "Enlarge QR"));
        assert!(
            send_ecash_ready
                .iter()
                .any(|t| t.starts_with("Animated QR · Frame")),
            "Oversized eCash token must animate via chunked QR instead of failing: {send_ecash_ready:?}"
        );
        assert!(!send_ecash_ready.iter().any(|t| t.contains("QR error")));

        // Enlarged Dialog::EcashTokenQr renders cleanly and zeroizes secrets on close
        let mut ecash_dlg = Dialog::EcashTokenQr {
            amount_grains: 50_000_000,
            memo: "Big payment".into(),
            token: Zeroizing::new(huge_token),
            animated_mode: false,
        };
        app.dialog = Some(ecash_dlg);
        let big_qr_texts = render_texts(&mut app);
        assert!(big_qr_texts.iter().any(|t| t == "eCash Payment QR"));
        ecash_dlg = app.dialog.take().unwrap();
        ecash_dlg.zeroize_secrets();
        if let Dialog::EcashTokenQr { token, .. } = ecash_dlg {
            assert!(token.is_empty());
        }

        // 4. Receive → Spending (eCash): Scan QR button, cross-type hint on chain QR, immediate Preview on valid token
        app.tab = Tab::Receive;
        app.ecash.receive_pocket = MoneyPocket::Spending;
        app.ecash.receive_input.clear();
        let recv_ecash_a = render_texts(&mut app);
        if crate::webcam_qr::is_webcam_supported() {
            assert!(recv_ecash_a.iter().any(|t| t == "Scan QR"));
        }
        // Scanning an on-chain address gives helpful hint without clobbering receive_input
        assert!(!app.apply_receive_ecash_qr(&pay_uri));
        assert!(app.ecash.receive_input.is_empty());
        assert!(matches!(
            app.ecash.receive_scanned_wrong_type,
            Some(NonEcashQrHint::ChainAddress(_))
        ));
        // Scanning a valid eCash bearer token populates receive_input and transitions to State B Preview
        assert!(app.apply_receive_ecash_qr(&valid_token));
        assert_eq!(app.ecash.receive_input, valid_token);
        let recv_ecash_b = render_texts(&mut app);
        assert!(
            recv_ecash_b.iter().any(|t| t.contains("Accept 0.125")),
            "Valid scanned eCash token must transition to Preview & Confirm: {recv_ecash_b:?}"
        );

        // 5. Move Money → Withdraw (Custom Address) & Add Mint modal expose Scan QR + Paste cleanly
        app.tab = Tab::Transfer;
        app.ecash.transfer_dir = TransferDirection::Withdraw;
        app.ecash.withdraw_options_open = true;
        app.ecash.withdraw_dest_mode = WithdrawDestMode::CustomAddress;
        let wd_texts = render_texts(&mut app);
        assert!(wd_texts.iter().any(|t| t == "Paste"));
        if crate::webcam_qr::is_webcam_supported() {
            assert!(wd_texts.iter().any(|t| t == "Scan QR"));
        }

        app.tab = Tab::Mints;
        app.open_join_mint_modal();
        let mint_texts = render_texts(&mut app);
        assert!(mint_texts.iter().any(|t| t == "Paste"));
        if crate::webcam_qr::is_webcam_supported() {
            assert!(mint_texts.iter().any(|t| t == "Scan QR"));
        }
        app.ecash.modal = None;

        shutdown_headless_test_app(app, tmp_dir);
    }

    #[test]
    fn qr_review_regressions_unjoined_mint_camera_guards_switch_and_toggle_sync() {
        use crate::ecash::{EcashModal, TransferDirection, WithdrawDestMode};
        use eframe::egui::{Event, Modifiers, PointerButton, Pos2, Rect, Vec2};

        fn find_text_center(out: &egui::FullOutput, needle: &str) -> Option<Pos2> {
            fn visit(shape: &egui::Shape, needle: &str) -> Option<Pos2> {
                match shape {
                    egui::Shape::Text(t) if t.galley.job.text.contains(needle) => {
                        Some(t.pos + t.galley.rect.center().to_vec2())
                    }
                    egui::Shape::Vec(v) => v.iter().find_map(|s| visit(s, needle)),
                    _ => None,
                }
            }
            out.shapes.iter().find_map(|cs| visit(&cs.shape, needle))
        }

        let (mut app, tmp_dir) = make_headless_test_app("qr_review_regressions", Tab::Send);
        let mut ecash_snap = make_rich_ecash_snapshot();
        let fed_a = ecash_snap.federations[0].federation_id.clone();
        ecash_snap.federations[0].available_grains = 250_000_000;
        let fed_b = "fe".repeat(32);
        assert_ne!(fed_a, fed_b);

        app.ecash.ready = true;
        app.ecash.snapshot = Some(ecash_snap.clone());
        app.ecash.send_fed_id = Some(fed_a.clone());

        let snap = make_rich_ui_snapshot();
        let ctx = egui::Context::default();
        let run_frame = |app: &mut ScrupleApp, events: Vec<Event>| -> egui::FullOutput {
            let raw = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 860.0))),
                events,
                ..Default::default()
            };
            let mut out = ctx.run_ui(raw, |ui| app.render_frame_with_snapshot(ui, &snap));
            out.textures_delta.clear();
            out
        };
        let click_at = |app: &mut ScrupleApp, pos: Pos2| {
            run_frame(app, vec![Event::PointerMoved(pos)]);
            run_frame(
                app,
                vec![
                    Event::PointerMoved(pos),
                    Event::PointerButton {
                        pos,
                        button: PointerButton::Primary,
                        pressed: true,
                        modifiers: Modifiers::NONE,
                    },
                ],
            );
            run_frame(
                app,
                vec![
                    Event::PointerMoved(pos),
                    Event::PointerButton {
                        pos,
                        button: PointerButton::Primary,
                        pressed: false,
                        modifiers: Modifiers::NONE,
                    },
                ],
            );
        };

        // 1. Blocking regression: scanning an unjoined-mint eCash request MUST clear send_fed_id,
        //    never silently fall back to Mint A (even across renders or snapshot updates), disable
        //    Create Payment, offer pre-filled Add Requested Mint, and auto-unlock once joined.
        app.tab = Tab::Send;
        app.ecash.send_pocket = MoneyPocket::Spending;
        let unjoined_uri = format!(
            "scruple-ecash:{fed_b}?amount=50000000&mint=https%3A%2F%2Fmint-b.example%2F&memo=Dinner"
        );
        let req = crate::qr_uri::parse_ecash_request_qr(&unjoined_uri).expect("parse unjoined req");
        app.apply_ecash_payment_request(&req);
        assert_eq!(app.ecash.send_fed_id, None);
        assert_eq!(app.ecash.send_unjoined_request.as_ref(), Some(&req));
        assert_eq!(app.ecash.send_amount, "0.5");
        assert_eq!(app.ecash.send_memo, "Dinner");

        // Render twice — Compose must NOT fall back to Mint A!
        let _ = run_frame(&mut app, vec![]);
        let out = run_frame(&mut app, vec![]);
        let texts = collect_painted_texts(&out);
        assert_eq!(app.ecash.send_fed_id, None);
        assert!(texts
            .iter()
            .any(|t| t.contains("Requested mint not joined")));
        assert!(texts.iter().any(|t| t.contains("Not joined")));
        assert!(texts.iter().any(|t| t == "Add Requested Mint"));

        // Clicking Create Payment while blocked must do nothing (send_in_flight stays false)
        if let Some(btn_pos) = find_text_center(&out, "Create Payment") {
            click_at(&mut app, btn_pos);
        }
        assert!(!app.ecash.send_in_flight);
        assert_eq!(app.ecash.send_fed_id, None);

        // Background snapshot update containing only Mint A must STILL keep send_fed_id == None
        app.ecash
            .apply_snapshot(ecash_snap.clone(), std::collections::HashMap::new());
        assert_eq!(app.ecash.send_fed_id, None);
        assert!(app.ecash.send_unjoined_request.is_some());

        // Clicking "Add Requested Mint" opens JoinMint pre-filled with the requested mint URL
        let out = run_frame(&mut app, vec![]);
        let add_pos = find_text_center(&out, "Add Requested Mint").expect("Add Requested Mint btn");
        click_at(&mut app, add_pos);
        match &app.ecash.modal {
            Some(EcashModal::JoinMint { urls_input, .. }) => {
                assert_eq!(urls_input, "https://mint-b.example");
            }
            other => panic!(
                "expected pre-filled JoinMint modal, got {:?}",
                other.is_some()
            ),
        }
        app.ecash.modal = None;

        // Once Mint B joins and appears in the snapshot, send_unjoined_request auto-resolves to Mint B!
        let mut snap_with_b = ecash_snap.clone();
        let mut fed_b_summary = snap_with_b.federations[0].clone();
        fed_b_summary.federation_id = fed_b.clone();
        fed_b_summary.display_name = "Mint B".into();
        snap_with_b.federations.push(fed_b_summary);
        app.ecash
            .apply_snapshot(snap_with_b, std::collections::HashMap::new());
        assert_eq!(app.ecash.send_unjoined_request, None);
        assert_eq!(app.ecash.send_fed_id.as_deref(), Some(fed_b.as_str()));
        assert_eq!(app.ecash.send_amount, "0.5");
        assert_eq!(app.ecash.send_memo, "Dinner");

        // 2. Send → Saving scanning a static eCash token carries payload on "Switch to Receive → Spending"
        let fed_a_bytes: [u8; 32] = hex::decode(&fed_a).unwrap().try_into().unwrap();
        let valid_token = build_valid_test_ecash_token(
            fed_a_bytes,
            "https://testnet-mint.scruple.money",
            "Tea",
            12_500_000,
        );
        app.tab = Tab::Send;
        app.ecash.send_pocket = MoneyPocket::Saving;
        app.ecash.receive_input.clear();
        assert!(!app.apply_chain_send_qr_or_paste(&valid_token, true));
        let _ = run_frame(&mut app, vec![]);
        let out = run_frame(&mut app, vec![]);
        let switch_pos = find_text_center(&out, "Switch to Receive → Spending")
            .expect("Switch to Receive → Spending button");
        click_at(&mut app, switch_pos);
        assert_eq!(app.tab, Tab::Receive);
        assert_eq!(app.ecash.receive_pocket, MoneyPocket::Spending);
        assert_eq!(app.ecash.receive_input, valid_token);
        let recv_out = run_frame(&mut app, vec![]);
        let recv_texts = collect_painted_texts(&recv_out);
        assert!(
            recv_texts.iter().any(|t| t.contains("Accept 0.125")),
            "Switching from Send Saving with scanned token must land directly on Preview: {recv_texts:?}"
        );

        // 3. Camera lifecycle guards stop mint_url_scanner, spend_to_scanner, and withdraw_addr_scanner
        //    whenever a global Dialog opens.
        let dev_addr =
            format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0x31u8; 32]);
        app.tab = Tab::Mints;
        app.open_join_mint_modal();
        app.ecash.mint_url_scanner.error = Some("simulated camera panel".into());
        assert!(app.ecash.mint_url_scanner.is_visible());
        app.dialog = Some(Dialog::Qr {
            address: dev_addr.clone(),
            payment_uri: None,
            amount_grains: None,
        });
        let _ = run_frame(&mut app, vec![]);
        assert!(
            !app.ecash.mint_url_scanner.is_visible(),
            "mint_url_scanner must stop when a global Dialog opens"
        );
        app.ecash.modal = None;
        app.dialog = None;

        app.tab = Tab::Multisig;
        app.multisig.show_send_form = true;
        app.multisig.spend_to_scanner.error = Some("simulated camera panel".into());
        assert!(app.multisig.spend_to_scanner.is_visible());
        app.dialog = Some(Dialog::Qr {
            address: dev_addr.clone(),
            payment_uri: None,
            amount_grains: None,
        });
        let _ = run_frame(&mut app, vec![]);
        assert!(
            !app.multisig.spend_to_scanner.is_visible(),
            "spend_to_scanner must stop when a global Dialog opens"
        );
        app.dialog = None;

        app.tab = Tab::Transfer;
        app.ecash.transfer_dir = TransferDirection::Withdraw;
        app.ecash.withdraw_options_open = true;
        app.ecash.withdraw_dest_mode = WithdrawDestMode::CustomAddress;
        app.ecash.withdraw_addr_scanner.error = Some("simulated camera panel".into());
        assert!(app.ecash.withdraw_addr_scanner.is_visible());
        app.dialog = Some(Dialog::Qr {
            address: dev_addr,
            payment_uri: None,
            amount_grains: None,
        });
        let _ = run_frame(&mut app, vec![]);
        assert!(
            !app.ecash.withdraw_addr_scanner.is_visible(),
            "withdraw_addr_scanner must stop when a global Dialog opens"
        );
        app.dialog = None;

        // 4. Dialog::EcashTokenQr animated QR toggle syncs back to app.ecash.send_qr_animated
        let medium_token = format!("scashA{}", "AbCdEf0123456789".repeat(55));
        assert!(medium_token.len() > crate::ui_kit::ADAPTIVE_QR_ANIMATED_OPT_IN_CHARS);
        assert!(medium_token.len() <= scruple::multisig_qr::MAX_SINGLE_QR_CHARS);
        app.ecash.send_qr_animated = false;
        app.dialog = Some(Dialog::EcashTokenQr {
            amount_grains: 50_000_000,
            memo: "Sync test".into(),
            token: Zeroizing::new(medium_token),
            animated_mode: app.ecash.send_qr_animated,
        });
        let _ = run_frame(&mut app, vec![]);
        let dlg_out = run_frame(&mut app, vec![]);
        let chk_pos = find_text_center(&dlg_out, "Animated QR mode")
            .expect("Animated QR mode checkbox in Dialog::EcashTokenQr");
        click_at(&mut app, chk_pos);
        assert!(
            app.ecash.send_qr_animated,
            "Toggling Animated QR mode in Dialog::EcashTokenQr must sync to ecash.send_qr_animated"
        );
        app.dialog = None;

        shutdown_headless_test_app(app, tmp_dir);
    }

    #[test]
    fn gui_never_displays_legacy_addresses_but_allows_sending_to_pasted_legacy() {
        use crate::ecash::{
            ActivityPocketFilter, MoneyPocket, TransferDirection, WithdrawDestMode,
        };
        use crate::snapshot::{classify_tx_for_wallet, merge_history_rows};
        use eframe::egui::{Pos2, Rect, Vec2};
        use scruple::crypto::format_address;
        use scruple::types::{Output, Transaction};
        use scruple::wallet::{TxDirection, TxHistoryEntry};

        let (mut app, tmp_dir) = make_headless_test_app("bech32m_only_display", Tab::Receive);
        let mature = mine_mature_devnet_utxos(&app, 1);

        let (key0_legacy, key0_hash) = {
            let mut guard = app.active_wallet.lock().unwrap();
            let aw = guard.as_mut().unwrap();
            let k0 = aw.wallet.keys[0].clone();
            let h0 = k0.addr_hash().unwrap();
            aw.wallet.set_label(k0.address.clone(), "Primary Vault Key");
            (k0.address.clone(), h0)
        };
        let key0_bech =
            format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &key0_hash);
        let ext_hash = [0x66u8; 32];
        let ext_legacy_v1 = format_address(ADDR_VERSION_SQISIGN_L1, &ext_hash);
        let ext_legacy_v2 = format_address(ADDR_VERSION_MULTISIG_SQISIGN_L1, &ext_hash);
        let ext_bech_v1 =
            format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &ext_hash);

        let sample_tx = Transaction {
            coinbase_height: None,
            inputs: vec![mature[0].0],
            outputs: vec![
                Output::new_v1(ext_hash, 40_000_000),
                Output::new_v1(key0_hash, 59_990_000),
            ],
            auth: Vec::new(),
        };
        let owned: HashSet<Hash32> = HashSet::from([key0_hash]);
        let spent_out = mature[0].1.output.clone();
        let tx_row = classify_tx_for_wallet(
            &sample_tx,
            |_i, _op| Some(spent_out.clone()),
            Some(5),
            1_700_000_100,
            6,
            Some(10_000),
            &owned,
            Network::Devnet,
        )
        .expect("classify sample tx");
        assert_eq!(tx_row.counterparty, ext_bech_v1);
        assert!(tx_row
            .output_addrs
            .values()
            .all(|a| !a.contains("xsl1:") && !a.contains("xsl2:")));

        // Legacy tx_history entry merged into UI rows also converts to Bech32m.
        let local_legacy = vec![TxHistoryEntry {
            txid_hex: "aa".repeat(32),
            direction: TxDirection::Sent,
            recipient_address: ext_legacy_v1.clone(),
            amount: 10_000_000,
            fee: 1_000,
            timestamp: 1_700_000_200,
            confirmed: false,
            spent_outpoints: Vec::new(),
        }];
        let merged = merge_history_rows(
            std::slice::from_ref(&tx_row),
            &local_legacy,
            Network::Devnet,
        );
        assert_eq!(merged[0].counterparty, ext_bech_v1);

        let mut snap = UiSnapshot {
            height: 6,
            utxos: vec![SpendableUtxo {
                outpoint: mature[0].0,
                utxo: mature[0].1.clone(),
                mature: true,
            }],
            mature_utxos: mature.clone(),
            chain_history: vec![tx_row.clone()],
            ..UiSnapshot::default()
        };
        snap.wallet_balance = Some(scruple::wallet::WalletBalance {
            spendable: mature[0].1.output.amount,
            immature: 0,
            pending_outgoing: 0,
            utxo_count: 1,
        });

        let egui_ctx = egui::Context::default();
        let render_texts = |app: &mut ScrupleApp, snap: &UiSnapshot| -> Vec<String> {
            let mut last = Vec::new();
            for _ in 0..2 {
                let raw = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1400.0, 1400.0))),
                    ..Default::default()
                };
                let mut out = egui_ctx.run_ui(raw, |ui| app.render_frame_with_snapshot(ui, snap));
                out.textures_delta.clear();
                last = collect_painted_texts(&out);
            }
            last
        };
        let assert_no_legacy = |surface: &str, texts: &[String]| {
            let bad: Vec<&String> = texts
                .iter()
                .filter(|t| t.contains("xsl1:") || t.contains("xsl2:"))
                .collect();
            assert!(
                bad.is_empty(),
                "{surface} must never display legacy xsl1:/xsl2: addresses, found: {bad:?}"
            );
        };

        // 1. Receive tab: Bech32m only, no format toggle.
        app.tab = Tab::Receive;
        app.ecash.receive_pocket = MoneyPocket::Saving;
        let recv_texts = render_texts(&mut app, &snap);
        assert_no_legacy("Receive", &recv_texts);
        assert!(recv_texts.iter().any(|t| t == &key0_bech));
        assert!(recv_texts.iter().any(|t| t == "Primary Vault Key"));
        assert!(!recv_texts.iter().any(|t| t == "Legacy" || t == "Bech32m"));

        // 2. Addresses tab + Address Inspector: Bech32m + existing legacy-keyed label preserved.
        app.tab = Tab::Addresses;
        app.view.selected_address = Some(key0_legacy.clone());
        let addr_texts = render_texts(&mut app, &snap);
        assert_no_legacy("Addresses + Inspector", &addr_texts);
        assert!(addr_texts.iter().any(|t| t == &key0_bech));
        assert!(addr_texts.iter().any(|t| t == "Primary Vault Key"));
        app.view.selected_address = None;

        // 3. Coins tab + Coin Inspector: Bech32m holding address + legacy-keyed address label preserved.
        app.tab = Tab::Coins;
        app.view.selected_coin = None;
        let coin_list_texts = render_texts(&mut app, &snap);
        assert_no_legacy("Coins", &coin_list_texts);
        assert!(
            coin_list_texts
                .iter()
                .any(|t| t.contains("Primary Vault Key")),
            "Coins row must display legacy-keyed address label: {coin_list_texts:?}"
        );
        assert!(coin_list_texts.iter().any(|t| t.contains("dxsl1p")));

        app.view.selected_coin = Some(mature[0].0);
        let coin_texts = render_texts(&mut app, &snap);
        assert_no_legacy("Coins + Inspector", &coin_texts);
        assert!(coin_texts.iter().any(|t| t == &key0_bech));
        app.view.selected_coin = None;

        // 4. Activity tab + Transaction Inspector + TxDetail dialog: Bech32m outputs + label preserved.
        app.tab = Tab::Activity;
        app.ecash.activity_filter = ActivityPocketFilter::Saving;
        app.view.selected_txid = Some(tx_row.txid_hex.clone());
        let act_texts = render_texts(&mut app, &snap);
        assert_no_legacy("Activity + Tx Inspector", &act_texts);
        assert!(
            act_texts.iter().any(|t| t == "Primary Vault Key"),
            "Tx Inspector must show legacy-keyed wallet output label: {act_texts:?}"
        );
        assert!(act_texts.iter().any(|t| t.starts_with("dxsl1p")));

        app.dialog = Some(Dialog::TxDetail {
            entry: Box::new(tx_row),
        });
        let tx_dlg_texts = render_texts(&mut app, &snap);
        assert_no_legacy("TxDetail dialog", &tx_dlg_texts);
        app.dialog = None;
        app.view.selected_txid = None;

        // 5. Solo Miner tab: Bech32m payout target.
        app.tab = Tab::SoloMiner;
        let solo_texts = render_texts(&mut app, &snap);
        assert_no_legacy("SoloMiner", &solo_texts);
        assert!(solo_texts.iter().any(|t| t.starts_with("dxsl1p")));

        // 6. Send → Saving accepts pasted legacy xsl1: & xsl2: addresses (raw & URI) and builds tx preview!
        app.tab = Tab::Send;
        app.ecash.send_pocket = MoneyPocket::Saving;
        app.view.send_to.clear();
        app.view.send_amount = "0.25".into();
        let empty_send_texts = render_texts(&mut app, &snap);
        assert_no_legacy("Send (empty)", &empty_send_texts);

        // Paste legacy v1 address via Paste/QR path.
        assert!(app.apply_chain_send_qr_or_paste(&ext_legacy_v1, false));
        assert_eq!(app.view.send_to, ext_legacy_v1);
        let send_legacy_v1_texts = render_texts(&mut app, &snap);
        assert!(send_legacy_v1_texts
            .iter()
            .any(|t| t == "Single-Sig · Legacy"));
        let (chosen, preview) = app
            .build_send_preview(&snap, ADDR_VERSION_SQISIGN_L1, ext_hash)
            .expect("sending to pasted legacy v1 address must build preview");
        assert_eq!(preview.send_amount, 25_000_000);

        // ConfirmSend with a standard Bech32m recipient must never show legacy text.
        app.view.send_to = ext_bech_v1.clone();
        app.dialog = Some(Dialog::ConfirmSend {
            to: ext_bech_v1.clone(),
            recipient_version: ADDR_VERSION_SQISIGN_L1,
            recipient_hash: ext_hash,
            selected_utxos: chosen.clone(),
            preview,
            send_max: false,
            fee_rate: MIN_RELAY_FEE_PER_BYTE,
            coin_control: false,
            verified_step: false,
        });
        let confirm_bech_texts = render_texts(&mut app, &snap);
        assert_no_legacy("ConfirmSend (Bech32m)", &confirm_bech_texts);
        assert!(confirm_bech_texts.iter().any(|t| t == "SQIsign Single-Sig"));
        app.dialog = None;

        // Intentional SEC-32 exception for pasted legacy addresses: ConfirmSend echoes the
        // exact grouped characters the user pasted for checksumless verification, alongside
        // the unchecksummed warning and canonical Bech32m equivalent (and no xsl1:/xsl2: in Type).
        app.view.send_to = ext_legacy_v1.clone();
        app.dialog = Some(Dialog::ConfirmSend {
            to: ext_legacy_v1.clone(),
            recipient_version: ADDR_VERSION_SQISIGN_L1,
            recipient_hash: ext_hash,
            selected_utxos: chosen,
            preview,
            send_max: false,
            fee_rate: MIN_RELAY_FEE_PER_BYTE,
            coin_control: false,
            verified_step: false,
        });
        let confirm_legacy_texts = render_texts(&mut app, &snap);
        assert!(confirm_legacy_texts
            .iter()
            .any(|t| t == "SQIsign Single-Sig"));
        assert!(!confirm_legacy_texts
            .iter()
            .any(|t| t.contains("xsl1: SQIsign") || t.contains("xsl2: M-of-N")));
        assert!(confirm_legacy_texts
            .iter()
            .any(|t| t.contains("Legacy unchecksummed format")));
        assert!(confirm_legacy_texts
            .iter()
            .any(|t| t == &format!("Bech32m equivalent: {ext_bech_v1}")));
        app.dialog = None;

        // Paste legacy v2 multisig URI via Paste/QR path.
        assert!(app.apply_chain_send_qr_or_paste(&format!("xsl:{ext_legacy_v2}?amount=0.1"), false));
        assert_eq!(app.view.send_to, ext_legacy_v2);
        assert_eq!(app.view.send_amount, "0.1");
        let send_legacy_v2_texts = render_texts(&mut app, &snap);
        assert!(send_legacy_v2_texts
            .iter()
            .any(|t| t == "Multisig Vault · Legacy"));

        // 7. eCash Withdraw → Custom Address: Ctrl+V pasted legacy renders canonical Bech32m in
        //    the `To:` summary, surfaces the no-checksum warning, and never leaks `xsl1:` when
        //    Options is collapsed.
        app.tab = Tab::Transfer;
        app.ecash.ready = true;
        app.ecash.snapshot = Some(make_rich_ecash_snapshot());
        app.ecash.transfer_dir = TransferDirection::Withdraw;
        app.ecash.withdraw_options_open = true;
        app.ecash.withdraw_dest_mode = WithdrawDestMode::CustomAddress;
        app.ecash.withdraw_custom_addr = ext_legacy_v1.clone();
        app.ecash.withdraw_amount = "0.5".into();
        let wd_open_texts = render_texts(&mut app, &snap);
        assert!(!wd_open_texts
            .iter()
            .any(|t| t.contains("Enter a standard Bech32m Scruple address")));
        assert!(
            wd_open_texts
                .iter()
                .any(|t| t == &format!("To: {}", short(&ext_bech_v1, 10))),
            "Withdraw To: summary must display canonical Bech32m: {wd_open_texts:?}"
        );
        assert!(
            wd_open_texts
                .iter()
                .any(|t| t.contains("Legacy address format (no typo checksum)")),
            "Withdraw must show no-checksum warning for pasted legacy address: {wd_open_texts:?}"
        );

        app.ecash.withdraw_options_open = false;
        let wd_collapsed_texts = render_texts(&mut app, &snap);
        assert_no_legacy("Transfer Withdraw (collapsed)", &wd_collapsed_texts);
        assert!(wd_collapsed_texts
            .iter()
            .any(|t| t.contains("Legacy address format (no typo checksum)")));

        // 8. Cross-network Bech32m addresses must NOT be silently rewritten to the active HRP.
        let mainnet_bech =
            format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &ext_hash);
        assert_eq!(
            format_display_address(Network::Devnet, &mainnet_bech),
            mainnet_bech,
            "cross-network Bech32m must preserve its original HRP verbatim"
        );
        assert_eq!(
            format_display_address(Network::Devnet, &ext_legacy_v1),
            ext_bech_v1,
            "legacy hex address must convert to active network Bech32m"
        );
        app.ecash.withdraw_custom_addr = mainnet_bech.clone();
        let wd_wrong_net_texts = render_texts(&mut app, &snap);
        assert!(
            wd_wrong_net_texts
                .iter()
                .any(|t| t == &format!("To: {}", short(&mainnet_bech, 10))),
            "cross-network Bech32m in Withdraw To: must preserve original HRP: {wd_wrong_net_texts:?}"
        );
        assert!(
            wd_wrong_net_texts
                .iter()
                .any(|t| t.contains("address network mismatch")),
            "cross-network Bech32m in Withdraw must report network mismatch: {wd_wrong_net_texts:?}"
        );

        // 9. format_history_output_addr must never fabricate a v1 Bech32m address when
        //    output_addrs lacks an entry (e.g. for an unversioned synthetic v2 output).
        let empty_addrs: HashMap<u32, String> = HashMap::new();
        assert_eq!(
            format_history_output_addr(Network::Devnet, &empty_addrs, 0),
            None
        );
        let mut v2_addrs = HashMap::new();
        let ext_bech_v2 =
            format_address_bech32m(Network::Devnet, ADDR_VERSION_MULTISIG_SQISIGN_L1, &ext_hash);
        v2_addrs.insert(0, ext_bech_v2.clone());
        assert_eq!(
            format_history_output_addr(Network::Devnet, &v2_addrs, 0),
            Some(ext_bech_v2)
        );
        let mut unversioned_row = snap.chain_history[0].clone();
        unversioned_row.output_addrs.clear();
        app.dialog = Some(Dialog::TxDetail {
            entry: Box::new(unversioned_row),
        });
        let unversioned_dlg_texts = render_texts(&mut app, &snap);
        assert_no_legacy("TxDetail (missing output_addrs)", &unversioned_dlg_texts);
        assert!(
            !unversioned_dlg_texts
                .iter()
                .any(|t| t.starts_with("dxsl1p")),
            "TxDetail must not fabricate a v1 Bech32m address when output_addrs is missing: {unversioned_dlg_texts:?}"
        );
        app.dialog = None;

        shutdown_headless_test_app(app, tmp_dir);
    }

    fn make_rich_pool_directory_snapshot() -> scruple::pool::PoolDirectorySnapshot {
        use scruple::pool::{
            PoolDirectoryAlert, PoolDirectoryDecentralizationScore,
            PoolDirectoryDecentralizationSummary, PoolDirectoryEntry, PoolDirectoryPoolStats,
            PoolDirectorySnapshot, PROTOCOL_VERSION,
        };
        PoolDirectorySnapshot {
            schema_version: "1.0".into(),
            network: "mainnet".into(),
            updated_at: 1_798_516_155,
            network_hashrate_hps: 9_311_176,
            decentralization: PoolDirectoryDecentralizationSummary {
                tracked_hashrate_hps: 3_179_332,
                tracked_pool_share_pct: 34.1,
                solo_unknown_hashrate_hps: 6_131_844,
                solo_unknown_share_pct: 65.9,
                top1_share_pct: 28.5,
                top2_share_pct: 32.7,
                top3_share_pct: 33.2,
                largest_pool_id: Some("scruple-eu".into()),
                largest_pool_name: Some("scruple.eu".into()),
                hhi_network: 830,
                hhi_network_label: "Healthy".into(),
                hhi_tracked_pools: 7119,
                hhi_tracked_label: "Concentrated".into(),
                nakamoto_network: None,
                tracked_pools_can_51pct: false,
                nakamoto_tracked_pools: Some(1),
                risk_level: "caution".into(),
                alerts: vec![PoolDirectoryAlert {
                    level: "caution".into(),
                    code: "TOP1_CAUTION".into(),
                    title: "scruple.eu is approaching warning territory (28.5%)".into(),
                    message: "Avoid adding new miners to pools above 25% of network hashrate."
                        .into(),
                }],
                online_pool_count: 3,
                total_pool_count: 3,
            },
            pools: vec![
                PoolDirectoryEntry {
                    id: "scruplepool".into(),
                    name: "ScruplePool.com".into(),
                    network: "mainnet".into(),
                    protocol: PROTOCOL_VERSION.into(),
                    ws_url: "wss://scruplepool.com/ws".into(),
                    tls: true,
                    regions: vec!["EU".into()],
                    region_label: "Europe (Stockholm, SE)".into(),
                    payout_scheme: "PPLNS".into(),
                    privacy_mode: "private".into(),
                    fee_bps: 0,
                    min_payout_grains: 100_000,
                    status: "online".into(),
                    stats: PoolDirectoryPoolStats {
                        hashrate_hps: 12_065,
                        network_share_pct: 0.13,
                        miners: 3,
                        workers: 5,
                        ..Default::default()
                    },
                    decentralization: PoolDirectoryDecentralizationScore {
                        recommended: true,
                        score: 100,
                        synced: true,
                        height_lag: 0,
                        reasons: vec![
                            "Online & synced".into(),
                            "Small pool (<5% network share)".into(),
                            "Low fee (0.00%)".into(),
                        ],
                        caution_reasons: Vec::new(),
                    },
                    default_worker: "desktop".into(),
                    ..Default::default()
                },
                PoolDirectoryEntry {
                    id: "mycelium".into(),
                    name: "Mycelium Pool".into(),
                    network: "mainnet".into(),
                    protocol: PROTOCOL_VERSION.into(),
                    ws_url: "wss://pool.mycelium.social/ws".into(),
                    tls: true,
                    regions: vec!["US".into()],
                    region_label: "North America (St. Louis, US)".into(),
                    payout_scheme: "PPLNS".into(),
                    privacy_mode: "private".into(),
                    fee_bps: 100,
                    min_payout_grains: 1_000_000,
                    status: "online".into(),
                    stats: PoolDirectoryPoolStats {
                        hashrate_hps: 386_953,
                        network_share_pct: 4.16,
                        miners: 35,
                        workers: 49,
                        ..Default::default()
                    },
                    decentralization: PoolDirectoryDecentralizationScore {
                        recommended: true,
                        score: 95,
                        synced: true,
                        height_lag: 0,
                        reasons: vec!["Online & synced".into(), "TLS wss://".into()],
                        caution_reasons: Vec::new(),
                    },
                    default_worker: "desktop".into(),
                    ..Default::default()
                },
                PoolDirectoryEntry {
                    id: "scruple-eu".into(),
                    name: "scruple.eu".into(),
                    network: "mainnet".into(),
                    protocol: PROTOCOL_VERSION.into(),
                    ws_url: "wss://scruple.eu/ws".into(),
                    tls: true,
                    regions: vec!["EU".into()],
                    region_label: "Europe (Dublin, IE)".into(),
                    payout_scheme: "PPLNS".into(),
                    privacy_mode: "private".into(),
                    fee_bps: 100,
                    min_payout_grains: 1_000_000,
                    status: "online".into(),
                    stats: PoolDirectoryPoolStats {
                        hashrate_hps: 2_653_758,
                        network_share_pct: 28.5,
                        miners: 43,
                        workers: 199,
                        ..Default::default()
                    },
                    decentralization: PoolDirectoryDecentralizationScore {
                        recommended: false,
                        score: 58,
                        synced: true,
                        height_lag: 0,
                        reasons: vec!["Online & synced".into()],
                        caution_reasons: vec![
                            "Controls 28.5% of network hashrate (≥25% cap)".into()
                        ],
                    },
                    default_worker: "desktop".into(),
                    ..Default::default()
                },
            ],
        }
    }

    #[test]
    fn pool_directory_prepopulates_missing_pools_and_guides_decentralization() {
        use eframe::egui::{Pos2, Rect, Vec2};
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop_srv = Arc::new(AtomicBool::new(false));
        let stop_srv_bg = Arc::clone(&stop_srv);
        listener.set_nonblocking(true).unwrap();

        let body = serde_json::json!({
            "schema_version": "1.0",
            "network": "mainnet",
            "updated_at": 1_798_516_155u64,
            "network_stats": { "network_hashrate_hps": 9_311_176u64 },
            "decentralization": {
                "tracked_hashrate_hps": 3_100_000u64,
                "tracked_pool_share_pct": 33.3,
                "solo_unknown_hashrate_hps": 6_211_176u64,
                "solo_unknown_share_pct": 66.7,
                "top1_share_pct": 28.5,
                "largest_pool_id": "scruple-eu",
                "largest_pool_name": "scruple.eu",
                "hhi_network": 830,
                "hhi_network_label": "Healthy",
                "risk_level": "caution",
                "alerts": [{
                    "level": "caution",
                    "code": "TOP1_CAUTION",
                    "title": "scruple.eu is approaching warning territory (28.5%)",
                    "message": "Avoid adding new miners to pools above 25% of network hashrate."
                }],
                "online_pool_count": 4,
                "total_pool_count": 5
            },
            "pools": [
                {
                    "id": "scruple-eu",
                    "name": "scruple.eu",
                    "network": "mainnet",
                    "protocol": "scruple-pool-v1",
                    "ws_url": "wss://scruple.eu/ws",
                    "tls": true,
                    "regions": ["EU"],
                    "region_label": "Europe (Dublin, IE)",
                    "fee_bps": 100,
                    "min_payout_grains": 1_000_000,
                    "status": "online",
                    "stats": { "hashrate_hps": 2_653_758, "network_share_pct": 28.5, "miners": 43, "workers": 199 },
                    "gui_profile": { "name": "scruple.eu", "url": "wss://scruple.eu/ws", "worker": "desktop", "custom_address": "xsl1:evil" },
                    "decentralization": { "recommended": false, "score": 58, "synced": true, "caution_reasons": ["Controls 28.5% of network hashrate (≥25% cap)"] }
                },
                {
                    "id": "scruplepool",
                    "name": "ScruplePool.com",
                    "network": "mainnet",
                    "protocol": "scruple-pool-v1",
                    "ws_url": "wss://scruplepool.com/ws",
                    "tls": true,
                    "regions": ["EU"],
                    "region_label": "Europe (Stockholm, SE)",
                    "fee_bps": 0,
                    "min_payout_grains": 100_000,
                    "status": "online",
                    "stats": { "hashrate_hps": 12_065, "network_share_pct": 0.13, "miners": 3, "workers": 5 },
                    "gui_profile": { "name": "ScruplePool.com", "url": "wss://scruplepool.com/ws", "worker": "desktop", "custom_address": "xsl1:ignored" },
                    "decentralization": { "recommended": true, "score": 100, "synced": true, "reasons": ["Small pool (<5% network share)"] }
                },
                {
                    "id": "reaper",
                    "name": "Reaper Pool",
                    "network": "mainnet",
                    "protocol": "scruple-pool-v1",
                    "ws_url": "wss://grains.reaper.cash/ws",
                    "tls": true,
                    "regions": ["US"],
                    "region_label": "North America (Phoenix, US)",
                    "fee_bps": 1,
                    "min_payout_grains": 10_000,
                    "status": "online",
                    "stats": { "hashrate_hps": 7_607, "network_share_pct": 0.08, "miners": 5, "workers": 5 },
                    "gui_profile": { "name": "Reaper Pool", "url": "wss://grains.reaper.cash/ws", "worker": "desktop", "custom_address": "" },
                    "decentralization": { "recommended": true, "score": 100, "synced": true, "reasons": ["Low fee (0.01%)"] }
                },
                {
                    "id": "mycelium",
                    "name": "Mycelium Pool",
                    "network": "mainnet",
                    "protocol": "scruple-pool-v1",
                    "ws_url": "wss://pool.mycelium.social/ws",
                    "tls": true,
                    "regions": ["US"],
                    "region_label": "North America (St. Louis, US)",
                    "fee_bps": 100,
                    "min_payout_grains": 1_000_000,
                    "status": "online",
                    "stats": { "hashrate_hps": 386_953, "network_share_pct": 4.16, "miners": 35, "workers": 49 },
                    "gui_profile": { "name": "Mycelium Pool", "url": "wss://pool.mycelium.social/ws", "worker": "desktop", "custom_address": "" },
                    "decentralization": { "recommended": true, "score": 95, "synced": true, "reasons": ["Online & synced"] }
                },
                {
                    "id": "offline-pool",
                    "name": "Offline Pool",
                    "network": "mainnet",
                    "protocol": "scruple-pool-v1",
                    "ws_url": "wss://offline.example/ws",
                    "tls": true,
                    "regions": ["US"],
                    "status": "offline",
                    "stats": { "hashrate_hps": 0, "network_share_pct": 0.0 },
                    "decentralization": { "recommended": false, "score": 10, "synced": false }
                }
            ]
        })
        .to_string();

        let srv = thread::spawn(move || {
            while !stop_srv_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                        let mut req = [0u8; 1024];
                        let _ = stream.read(&mut req);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
        });

        let mock_url = format!("http://{addr}");
        let tmp_dir =
            std::env::temp_dir().join(format!("scruple_gui_pool_dir_e2e_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();

        let make_mainnet_app = |dir: &PathBuf| {
            let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Mainnet));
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
            ScrupleApp::new_with_pool_directory(
                ctx,
                dir.clone(),
                dir.clone(),
                None,
                None,
                None,
                Network::Mainnet,
                "127.0.0.1:18332".into(),
                Tab::Pool,
                Some(mock_url.clone()),
            )
        };

        // 1. Fresh install (no pools.json) auto-prepopulates only the 3 recommended <25% TLS pools.
        let mut app = make_mainnet_app(&tmp_dir);
        assert!(app.saved_pools.is_empty());
        assert!(app.pool_directory_needs_prepopulate.load(Ordering::Acquire));

        let wait_until = Instant::now() + Duration::from_secs(4);
        while Instant::now() < wait_until {
            app.poll_pool_directory_prepopulate();
            if !app.saved_pools.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }

        assert_eq!(
            app.saved_pools.len(),
            3,
            "fresh install must prepopulate the 3 recommended <25% TLS pools"
        );
        assert!(
            app.saved_pools
                .iter()
                .all(|p| p.url != "wss://scruple.eu/ws" && p.url != "wss://offline.example/ws"),
            "concentrated (>=25%) and offline pools must not be prepopulated"
        );
        assert!(
            app.saved_pools.iter().all(|p| p.custom_address.is_empty()),
            "remote custom_address must never be persisted during prepopulation"
        );
        assert_eq!(app.selected_pool_idx, 0);
        assert!(!app.pool_directory_needs_prepopulate.load(Ordering::Acquire));

        let (disk_pools, existed) = load_saved_pools_with_origin(&tmp_dir);
        assert!(existed);
        assert_eq!(disk_pools, app.saved_pools);

        // 2. Selecting a concentrated (>=25%) pool displays the Decentralization Caution banner
        //    and 1-click Switch to Smaller Pool switches to a <25% recommended pool.
        app.saved_pools.push(SavedPoolEntry {
            name: "scruple.eu".into(),
            url: "wss://scruple.eu/ws".into(),
            worker: "desktop".into(),
            custom_address: String::new(),
        });
        app.selected_pool_idx = app.saved_pools.len() - 1;
        app.pool_sub_tab = PoolSubTab::OverviewAndWorkers;

        let snap = make_rich_ui_snapshot();
        let egui_ctx = egui::Context::default();
        let raw = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1280.0, 820.0))),
            ..Default::default()
        };
        let mut out = egui_ctx.run_ui(raw, |ui| app.render_frame_with_snapshot(ui, &snap));
        out.textures_delta.clear();
        let overview_texts = collect_painted_texts(&out);
        assert!(
            overview_texts.iter().any(|t| t.contains("28.5%")),
            "Overview must warn about 28.5% concentrated pool: {overview_texts:?}"
        );
        assert!(
            overview_texts
                .iter()
                .any(|t| t.contains("Switch to Smaller Pool")),
            "Overview advisory must offer 1-click switch to smaller pool: {overview_texts:?}"
        );

        app.pick_decentralized_pool(None, false);
        let switched_url = app.saved_pools[app.selected_pool_idx].url.clone();
        assert_ne!(
            switched_url, "wss://scruple.eu/ws",
            "decentralized picker must switch away from >=25% pool"
        );

        // 3. Removing all pools writes `[]` to pools.json; restarting MUST respect the empty file
        //    and NOT overwrite or silently re-populate deleted pools.
        while !app.saved_pools.is_empty() {
            app.remove_selected_pool();
        }
        assert!(app.saved_pools.is_empty());

        app.snapshot_stop.store(true, Ordering::SeqCst);
        app.pool_poller_wake.store(true, Ordering::Release);
        app.pool_directory_wake.store(true, Ordering::Release);
        if let Some(h) = app.pool_poller_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = app.pool_directory_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = app.snapshot_handle.take() {
            let _ = h.join();
        }
        app.ctx.shutdown();
        drop(app);

        let mut app2 = make_mainnet_app(&tmp_dir);
        assert!(
            !app2
                .pool_directory_needs_prepopulate
                .load(Ordering::Acquire),
            "existing empty pools.json must disable automatic re-population"
        );
        let wait_until = Instant::now() + Duration::from_secs(4);
        while Instant::now() < wait_until {
            let has_snap = app2.pool_directory_state.lock().unwrap().snapshot.is_some();
            if has_snap {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        app2.poll_pool_directory_prepopulate();
        assert!(
            app2.saved_pools.is_empty(),
            "explicitly emptied pools.json must remain empty after restart"
        );

        // Explicit user click on Sync Recommended restores the 3 recommended pools cleanly.
        app2.sync_recommended_pools_from_directory();
        assert_eq!(app2.saved_pools.len(), 3);

        stop_srv.store(true, Ordering::Relaxed);
        shutdown_headless_test_app(app2, tmp_dir);
        let _ = srv.join();
    }

    #[test]
    fn gui_rescan_buttons_visible_and_header_reflects_syncing() {
        let (mut app, tmp_dir) = make_headless_test_app("rescan_ui_vis", Tab::Overview);
        let mut snap = make_rich_ui_snapshot();
        snap.height = 120;
        snap.header_height = 500;
        snap.chain_busy = false;

        let egui_ctx = egui::Context::default();
        let render_tab = |app: &mut ScrupleApp, tab: Tab, snap: &UiSnapshot| -> Vec<String> {
            app.tab = tab;
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::Vec2::new(1280.0, 820.0),
                )),
                ..Default::default()
            };
            let mut out = egui_ctx.run_ui(raw, |ui| app.render_frame_with_snapshot(ui, snap));
            out.textures_delta.clear();
            collect_painted_texts(&out)
        };

        // 1) Portfolio (Overview): Rescan button is visible on Saving card, header shows
        //    Syncing 120/500 instead of misleading "Node Ready", and Saving shows sync note.
        let overview_texts = render_tab(&mut app, Tab::Overview, &snap);
        assert!(
            overview_texts.iter().any(|t| t == "Rescan"),
            "Portfolio Saving card must display a visible Rescan button: {overview_texts:?}"
        );
        assert!(
            overview_texts.iter().any(|t| t.contains("Syncing 120/500")),
            "Top header must show Syncing 120/500 while header_height > height: {overview_texts:?}"
        );
        assert!(
            !overview_texts.iter().any(|t| t == "Node Ready"),
            "Top header must NOT claim Node Ready while syncing: {overview_texts:?}"
        );
        assert!(
            overview_texts
                .iter()
                .any(|t| t.contains("Node syncing 120/500")),
            "Saving card must show auto-rescan sync notice during IBD: {overview_texts:?}"
        );

        // 2) Coins tab: Rescan button is visible in toolbar.
        let coins_texts = render_tab(&mut app, Tab::Coins, &snap);
        assert!(
            coins_texts.iter().any(|t| t == "Rescan"),
            "Coins tab toolbar must display Rescan button: {coins_texts:?}"
        );

        // 3) Address Book tab: Rescan button is visible in toolbar.
        let addr_texts = render_tab(&mut app, Tab::Addresses, &snap);
        assert!(
            addr_texts.iter().any(|t| t == "Rescan"),
            "Address Book toolbar must display Rescan button: {addr_texts:?}"
        );

        // 4) Activity (Saving filter): Rescan button is visible in toolbar.
        app.ecash.activity_filter = ecash::ActivityPocketFilter::Saving;
        let act_texts = render_tab(&mut app, Tab::Activity, &snap);
        assert!(
            act_texts.iter().any(|t| t == "Rescan"),
            "Saving Activity toolbar must display Rescan button: {act_texts:?}"
        );

        shutdown_headless_test_app(app, tmp_dir);
    }

    #[test]
    fn receive_tab_shows_single_next_unused_and_derive_steps_cleanly_without_jumping() {
        let (mut app, tmp_dir) = make_headless_test_app("recv_step_clean", Tab::Receive);
        app.ecash.receive_pocket = MoneyPocket::Saving;

        // Simulate a legacy recovered wallet with #0 used and #2..#38 unused (`next_receive_index = 40`).
        let (hash0, hash4, addr2, addr4, addr6) = {
            let mut guard = app.active_wallet.lock().unwrap();
            let aw = guard.as_mut().unwrap();
            for _ in 1..20 {
                aw.wallet.try_next_receive_address().unwrap();
            }
            assert_eq!(aw.wallet.next_receive_index, 40);
            let h0 = aw.wallet.keys[0].addr_hash().unwrap();
            let k2 = aw.wallet.keys.iter().find(|k| k.index == Some(2)).unwrap();
            let k4 = aw.wallet.keys.iter().find(|k| k.index == Some(4)).unwrap();
            let k6 = aw.wallet.keys.iter().find(|k| k.index == Some(6)).unwrap();
            (
                h0,
                k4.addr_hash().unwrap(),
                app.receive_key_display(k2),
                app.receive_key_display(k4),
                app.receive_key_display(k6),
            )
        };

        let mut snap = UiSnapshot::default();
        snap.used_addr_hashes.insert(hash0);

        let egui_ctx = egui::Context::default();
        let render_receive = |app: &mut ScrupleApp, snap: &UiSnapshot| -> Vec<String> {
            app.tab = Tab::Receive;
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::Vec2::new(1280.0, 820.0),
                )),
                ..Default::default()
            };
            let mut out = egui_ctx.run_ui(raw, |ui| app.render_frame_with_snapshot(ui, snap));
            out.textures_delta.clear();
            collect_painted_texts(&out)
        };

        // 1) Default hero shows #2 (1 above #0), and Recent Addresses does NOT dump #38..#10!
        let p0 = app.receive_hero_preview(&snap).unwrap();
        assert_eq!(p0.0, Some(2));
        assert_eq!(p0.1, addr2);
        let recv_texts = render_receive(&mut app, &snap);
        assert!(
            recv_texts.iter().any(|t| t == "#2"),
            "Receive tab must show #2: {recv_texts:?}"
        );
        assert!(
            !recv_texts.iter().any(|t| t == "#38" || t == "#20" || t == "#4"),
            "Receive tab must NOT show unrequested future unused addresses (#4..#38): {recv_texts:?}"
        );

        // 2) Explicitly clicking Derive Fresh Address steps #2 -> #4 (NOT jumping to #40!)
        //    and immediately updates the Receive hero card to #4!
        app.derive_next_receive(&snap.used_addr_hashes);
        let p1 = app.receive_hero_preview(&snap).unwrap();
        assert_eq!(p1.0, Some(4));
        assert_eq!(p1.1, addr4);
        assert_eq!(
            app.active_wallet
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .wallet
                .keys
                .len(),
            20,
            "stepping into existing #4 must not derive #40"
        );

        // 3) Once #4 is used on-chain, the explicit override clears and hero advances to #6!
        snap.used_addr_hashes.insert(hash4);
        let p2 = app.receive_hero_preview(&snap).unwrap();
        assert_eq!(p2.0, Some(6));
        assert_eq!(p2.1, addr6);
        assert!(app.view.recv_explicit_address.is_none());

        // 4) On a clean minimal wallet (`[#0 (used), #2 (unused)]`, `next_receive_index = 2`),
        //    clicking Derive Fresh Address ONCE derives #4 (not #2 again!) and updates hero to #4.
        {
            let mut guard = app.active_wallet.lock().unwrap();
            let aw = guard.as_mut().unwrap();
            aw.wallet
                .keys
                .retain(|k| matches!(k.index, Some(0) | Some(2)));
            aw.wallet.next_receive_index = 2;
        }
        snap.used_addr_hashes.clear();
        snap.used_addr_hashes.insert(hash0);

        assert_eq!(app.receive_hero_preview(&snap).unwrap().0, Some(2));
        app.derive_next_receive(&snap.used_addr_hashes);
        let p_clean = app.receive_hero_preview(&snap).unwrap();
        assert_eq!(p_clean.0, Some(4));
        assert_eq!(p_clean.1, addr4);
        assert_eq!(
            app.active_wallet
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .wallet
                .keys
                .iter()
                .map(|k| k.index)
                .collect::<Vec<_>>(),
            vec![Some(0), Some(2), Some(4)]
        );

        shutdown_headless_test_app(app, tmp_dir);
    }
}

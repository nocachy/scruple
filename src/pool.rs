//! Open `scruple-pool-v1` JSON-over-WebSocket pooled mining protocol and continuous pool miner.
//!
//! Designed so any `scruple` CLI user, `scruple-gui` wallet, or community pool implementation can
//! interoperate over TLS `wss://` (recommended) or plain `ws://` without proprietary extensions.

use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::Rng;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tungstenite::http::Uri;
use tungstenite::protocol::WebSocketConfig;
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Connector, Error as WsError, Message, WebSocket};

use crate::codec::Decoder;
use crate::crypto::{
    format_address, format_address_bech32m, parse_address, parse_address_for_network, Hash32,
};
use crate::params::Network;
use crate::pow::{
    bits_to_target, effective_share_target, hash_difficulty_approx, PoolShareHit, RandomXMiner,
    RandomXMode, U256,
};
use crate::types::BlockHeader;

/// Wire protocol version identifier exchanged in `Hello` / `Welcome`.
pub const PROTOCOL_VERSION: &str = "scruple-pool-v1";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const WELCOME_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_READ_TIMEOUT: Duration = Duration::from_secs(45);
const WORKER_IDLE_RECONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const PING_INTERVAL: Duration = Duration::from_secs(15);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const MAX_WS_FRAME_BYTES: usize = 256 * 1024;
const BOUNDED_SHARE_QUEUE_CAP: usize = 256;
const PRIORITY_BLOCK_QUEUE_CAP: usize = 16;

/// Client-to-pool JSON-over-WebSocket message.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PoolClientMsg {
    Hello {
        protocol: String,
        address: String,
        worker: String,
        agent: String,
        reported_hps: u64,
    },
    Submit {
        req_id: u64,
        job_id: String,
        nonce: u64,
        hash_hex: String,
        reported_hps: u64,
    },
    Ping {
        ts: u64,
        reported_hps: u64,
    },
}

/// Pool-to-client JSON-over-WebSocket message.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PoolServerMsg {
    Welcome {
        protocol: String,
        #[serde(default)]
        pool_name: String,
        network: String,
        #[serde(default)]
        fee_bps: u16,
        #[serde(default)]
        maturity: u64,
        #[serde(default)]
        min_payout_grains: u64,
        #[serde(default)]
        worker_id: String,
        share_difficulty: u64,
    },
    Job {
        job_id: String,
        height: u64,
        header_hex: String,
        seed_hash: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        network_target_bits: Option<u32>,
        #[serde(default)]
        share_target_hex: String,
        share_difficulty: u64,
        nonce_start: u64,
        nonce_end: u64,
        #[serde(default)]
        clean_jobs: bool,
    },
    SetDifficulty {
        share_difficulty: u64,
    },
    ShareAck {
        req_id: u64,
        accepted: bool,
        #[serde(default)]
        block_found: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        share_difficulty: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pending_grains: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        paid_grains: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        accepted_shares: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rejected_shares: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Pong {
        ts: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pool_hps: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workers: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pending_grains: Option<u64>,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Live UI/logging telemetry snapshot exposed by a running pool miner session.
#[derive(Debug, Clone, Default)]
pub struct PoolStatusSnapshot {
    pub connected: bool,
    pub plaintext_ws: bool,
    pub pool_name: String,
    pub pool_url: String,
    pub network: String,
    pub fee_bps: u16,
    pub maturity: u64,
    pub share_difficulty: u64,
    pub accepted_shares: u64,
    pub rejected_shares: u64,
    pub blocks_found: u64,
    pub pending_grains: u64,
    pub paid_grains: u64,
    pub has_pending_grains: bool,
    pub has_paid_grains: bool,
    pub min_payout_grains: u64,
    pub pool_hps: u64,
    pub pool_workers: usize,
    pub height: u64,
    pub best_difficulty: u64,
    pub last_error: Option<String>,
}

/// Thread-safe telemetry handle updated by [`run_pool_miner_with_telemetry`].
#[derive(Debug, Default)]
pub struct PoolLiveTelemetry {
    pub initializing_dataset: AtomicBool,
    pub hashrate: AtomicU64,
    pub total_hashes: AtomicU64,
    pub best_difficulty: Arc<AtomicU64>,
    state: Mutex<PoolStatusSnapshot>,
}

impl PoolLiveTelemetry {
    pub fn new(pool_url: impl Into<String>) -> Self {
        Self {
            initializing_dataset: AtomicBool::new(false),
            hashrate: AtomicU64::new(0),
            total_hashes: AtomicU64::new(0),
            best_difficulty: Arc::new(AtomicU64::new(0)),
            state: Mutex::new(PoolStatusSnapshot {
                pool_url: pool_url.into(),
                ..PoolStatusSnapshot::default()
            }),
        }
    }

    pub fn snapshot(&self) -> PoolStatusSnapshot {
        let mut s = self.state.lock().unwrap().clone();
        s.best_difficulty = self.best_difficulty.load(Ordering::Relaxed);
        s
    }

    fn update<F: FnOnce(&mut PoolStatusSnapshot)>(&self, f: F) {
        let mut guard = self.state.lock().unwrap();
        f(&mut guard);
    }
}

/// Configuration for connecting to a `scruple-pool-v1` server (`ws://` or `wss://`).
#[derive(Debug, Clone)]
pub struct PoolMineConfig {
    pub pool_url: String,
    pub reward_address: String,
    pub worker_name: String,
    pub threads: usize,
    pub full_mem: bool,
    pub reconnect_delay: Duration,
    pub expected_network: Option<Network>,
    pub idle: Option<crate::idle::IdleConfig>,
}

impl PoolMineConfig {
    pub fn new(
        pool_url: impl Into<String>,
        reward_address: impl Into<String>,
        worker_name: impl Into<String>,
        threads: usize,
        full_mem: bool,
    ) -> Self {
        Self {
            pool_url: pool_url.into(),
            reward_address: reward_address.into(),
            worker_name: worker_name.into(),
            threads: threads.max(1),
            full_mem,
            reconnect_delay: Duration::from_secs(2),
            expected_network: None,
            idle: None,
        }
    }

    pub fn with_idle(mut self, idle: Option<crate::idle::IdleConfig>) -> Self {
        self.idle = idle;
        self
    }

    pub fn with_network(mut self, network: Network) -> Self {
        self.expected_network = Some(network);
        self
    }
}

/// Summary statistics returned when a pooled miner session stops cleanly.
#[derive(Debug, Clone, Default)]
pub struct PoolMineStats {
    pub total_hashes: u64,
    pub accepted_shares: u64,
    pub rejected_shares: u64,
    pub blocks_found: u64,
}

#[derive(Debug, Clone)]
struct WorkerJob {
    job_id: String,
    header_hex: String,
    header: BlockHeader,
    seed: Hash32,
    net_target: U256,
    share_target: U256,
    share_difficulty: u64,
    nonce_start: u64,
    nonce_end: u64,
    cancel: Arc<AtomicBool>,
}

#[derive(Debug, Clone)]
struct WorkerShareEvent {
    job_id: String,
    hit: PoolShareHit,
}

/// Identity of the job currently handed to the worker thread.
///
/// `job_id` is included so a `clean_jobs: false` refresh that reuses the same
/// template/seed/nonce slice under a new ID still re-dispatches the worker.
/// Otherwise the worker keeps tagging shares with the old ID, which would then
/// expire after `SUPERSEDED_JOB_GRACE_TTL` even though mining continues.
fn mining_key(job: &WorkerJob) -> (String, String, Hash32, u64, u64) {
    (
        job.job_id.clone(),
        job.header_hex.clone(),
        job.seed,
        job.nonce_start,
        job.nonce_end,
    )
}

static POOL_TLS_CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[allow(deprecated)]
fn install_rustls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn pool_tls_client_config() -> Arc<ClientConfig> {
    Arc::clone(POOL_TLS_CONFIG.get_or_init(|| {
        install_rustls_provider();
        let mut roots = RootCertStore::empty();
        let loaded = rustls_native_certs::load_native_certs();
        for cert in loaded.certs {
            let _ = roots.add(cert);
        }
        Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }))
}

/// Connected worker summary returned by `scruple-pool` REST `/api/v1/stats` & `/api/v1/miner/{addr}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PoolWorkerSummary {
    pub worker_id: String,
    pub address_short: String,
    pub worker_name: String,
    pub agent: String,
    pub reported_hps: u64,
    pub share_difficulty: u64,
    pub best_difficulty: u64,
    pub connected_secs: u64,
}

/// Client/agent fleet aggregate returned by `scruple-pool` `/api/v1/stats`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PoolClientAgentSummary {
    pub agent: String,
    pub workers: usize,
    pub hashrate_hps: u64,
    pub best_difficulty: u64,
}

/// Anonymous best-roll entry returned by `scruple-pool` `/api/v1/stats`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PoolHighScoreEntry {
    pub rank: usize,
    pub best_difficulty: u64,
    pub agent: String,
    pub timestamp: u64,
}

/// Rolling pool hashrate sample returned by `scruple-pool` `/api/v1/stats`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PoolHashratePoint {
    pub timestamp: u64,
    pub hashrate_hps: u64,
    pub active_workers: usize,
}

/// Recent pool block summary returned by `scruple-pool` `/api/v1/blocks`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct PoolBlockSummary {
    pub height: u64,
    pub hash_hex: String,
    pub reward_grains: u64,
    pub fee_grains: u64,
    pub timestamp: u64,
    pub status: String,
    pub settled: bool,
    pub effort_pct: f64,
}

/// Recent batch payout summary returned by `scruple-pool` `/api/v1/payouts`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PoolPayoutSummary {
    pub id: u64,
    pub txid_hex: String,
    pub total_grains: u64,
    pub fee_paid_grains: u64,
    pub recipient_count: usize,
    pub timestamp: u64,
}

/// Per-address ledger summary returned by `scruple-pool` REST `/api/v1/miner/{addr}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PoolAccountSummary {
    pub address: String,
    pub pending_grains: u64,
    pub paid_grains: u64,
    pub accepted_shares: u64,
    pub rejected_shares: u64,
    pub best_difficulty: u64,
    pub blocks_found: u64,
    pub last_seen: u64,
}

/// Combined REST telemetry snapshot fetched from a `scruple-pool` server
/// (`/api/v1/stats`, `/api/v1/blocks`, `/api/v1/payouts`, and `/api/v1/miner/{addr}`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct PoolRestOverview {
    pub pool_name: String,
    pub network: String,
    pub fee_bps: u16,
    pub coinbase_maturity: u64,
    pub min_payout_grains: u64,
    pub height: u64,
    pub network_target_bits: String,
    pub active_workers: usize,
    pub unique_miners_connected: usize,
    pub pool_hashrate_hps: u64,
    pub pool_hashrate_1h_hps: u64,
    pub uptime_secs: u64,
    pub round_shares: u64,
    pub pool_round_shares: u64,
    pub pool_round_work: u64,
    pub current_effort_pct: f64,
    pub expected_block_eta_secs: u64,
    pub pool_network_share_pct: f64,
    pub blocks_found: usize,
    pub blocks_confirmed: usize,
    pub total_paid_grains: u64,
    pub active_worker_list: Vec<PoolWorkerSummary>,
    pub client_agents: Vec<PoolClientAgentSummary>,
    pub high_scores: Vec<PoolHighScoreEntry>,
    pub hashrate_history: Vec<PoolHashratePoint>,
    pub miner_found: bool,
    pub miner_account: Option<PoolAccountSummary>,
    pub miner_workers: Vec<PoolWorkerSummary>,
    pub estimated_pplns_share_pct: f64,
    pub estimated_next_block_grains: u64,
    pub recent_blocks: Vec<PoolBlockSummary>,
    pub recent_payouts: Vec<PoolPayoutSummary>,
}

const MAX_POOL_HTTP_BYTES: usize = 256 * 1024;
const MAX_POOL_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_POOL_REST_HISTORY_POINTS: usize = 240;
const MAX_POOL_REST_WORKERS: usize = 128;
const MAX_POOL_REST_AGENTS: usize = 32;
const MAX_POOL_REST_HIGH_SCORES: usize = 25;
const MAX_POOL_REST_BLOCKS: usize = 20;
const MAX_POOL_REST_PAYOUTS: usize = 20;
const POOL_HTTP_TIMEOUT: Duration = Duration::from_secs(3);
const POOL_HTTP_SLICE_TIMEOUT: Duration = Duration::from_millis(250);
const POOL_HTTP_OVERVIEW_DEADLINE: Duration = Duration::from_secs(6);
const POOL_DIRECTORY_DEADLINE: Duration = Duration::from_secs(8);
const MAX_DIRECTORY_POOLS: usize = 64;
const MAX_DIRECTORY_ALERTS: usize = 8;
const MAX_DIRECTORY_REASONS: usize = 8;

/// Default live pool directory base URL tracking Scruple mainnet pools and decentralization metrics.
pub const DEFAULT_POOL_DIRECTORY_URL: &str = "https://pools.scruple.money";
/// Network hashrate share threshold (%) above which a pool is excluded from recommendations.
pub const POOL_DIRECTORY_SHARE_CAUTION_PCT: f64 = 25.0;
/// Network hashrate share threshold (%) for warning-level centralization alerts.
pub const POOL_DIRECTORY_SHARE_WARNING_PCT: f64 = 33.0;
/// Network hashrate share threshold (%) for critical centralization alerts.
pub const POOL_DIRECTORY_SHARE_CRITICAL_PCT: f64 = 45.0;

/// Network-wide decentralization alert reported by `pools.scruple.money`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PoolDirectoryAlert {
    pub level: String,
    pub code: String,
    pub title: String,
    pub message: String,
}

/// Network-wide decentralization metrics reported by `pools.scruple.money/api/v1/pools`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct PoolDirectoryDecentralizationSummary {
    pub tracked_hashrate_hps: u64,
    pub tracked_pool_share_pct: f64,
    pub solo_unknown_hashrate_hps: u64,
    pub solo_unknown_share_pct: f64,
    pub top1_share_pct: f64,
    pub top2_share_pct: f64,
    pub top3_share_pct: f64,
    pub largest_pool_id: Option<String>,
    pub largest_pool_name: Option<String>,
    pub hhi_network: u32,
    pub hhi_network_label: String,
    pub hhi_tracked_pools: u32,
    pub hhi_tracked_label: String,
    pub nakamoto_network: Option<u32>,
    pub tracked_pools_can_51pct: bool,
    pub nakamoto_tracked_pools: Option<u32>,
    pub risk_level: String,
    pub alerts: Vec<PoolDirectoryAlert>,
    pub online_pool_count: usize,
    pub total_pool_count: usize,
}

/// Per-pool decentralization score and recommendation metadata from `pools.scruple.money`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PoolDirectoryDecentralizationScore {
    pub recommended: bool,
    pub score: u32,
    pub synced: bool,
    pub height_lag: u64,
    pub reasons: Vec<String>,
    pub caution_reasons: Vec<String>,
}

/// Per-pool live stats from `pools.scruple.money`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct PoolDirectoryPoolStats {
    pub height: Option<u64>,
    pub hashrate_hps: u64,
    pub hashrate_1h_hps: u64,
    pub network_share_pct: f64,
    pub miners: usize,
    pub workers: usize,
    pub blocks_found: usize,
    pub blocks_confirmed: usize,
    pub expected_block_eta_secs: Option<u64>,
    pub uptime_secs: u64,
    pub total_paid_grains: u64,
}

/// Sanitized, validated mining pool record from `pools.scruple.money/api/v1/pools`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct PoolDirectoryEntry {
    pub id: String,
    pub name: String,
    pub network: String,
    pub protocol: String,
    pub website: String,
    pub ws_url: String,
    pub tls: bool,
    pub regions: Vec<String>,
    pub region_label: String,
    pub payout_scheme: String,
    pub privacy_mode: String,
    pub notes: String,
    pub fee_bps: u16,
    pub min_payout_grains: u64,
    pub coinbase_maturity: u64,
    pub status: String,
    pub stale: bool,
    pub api_latency_ms: Option<u64>,
    pub stats: PoolDirectoryPoolStats,
    pub decentralization: PoolDirectoryDecentralizationScore,
    pub default_worker: String,
}

/// Normalized snapshot of `pools.scruple.money/api/v1/pools` for a specific network.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct PoolDirectorySnapshot {
    pub schema_version: String,
    pub network: String,
    pub updated_at: u64,
    pub network_hashrate_hps: u64,
    pub decentralization: PoolDirectoryDecentralizationSummary,
    pub pools: Vec<PoolDirectoryEntry>,
}

/// Strip ASCII control characters, newlines, and Unicode bidi controls from an untrusted
/// remote pool string and truncate cleanly at `max_chars` characters.
pub fn sanitize_pool_display_str(raw: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let filtered: String = raw
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(*c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
        })
        .collect();
    let trimmed = filtered.trim();
    let count = trimmed.chars().count();
    if count <= max_chars {
        trimmed.to_string()
    } else if max_chars == 1 {
        trimmed.chars().take(1).collect()
    } else {
        let mut out: String = trimmed.chars().take(max_chars - 1).collect();
        out.push('…');
        out
    }
}

/// Sanitize an untrusted remote pool string before writing it to the terminal log, so
/// ESC/CSI/OSC sequences, newlines, and bidi overrides cannot spoof or corrupt output.
fn pool_log_str(raw: &str) -> String {
    sanitize_pool_display_str(raw, 160)
}

fn format_pool_server_error_log(code: &str, message: &str) -> String {
    format!(
        "[pool-miner] server error ({}): {}",
        pool_log_str(code),
        pool_log_str(message)
    )
}

/// Maximum accepted length of a pool-assigned `job_id`.
const MAX_POOL_JOB_ID_LEN: usize = 128;
/// Maximum number of recent job IDs remembered as "active" between `clean_jobs` resets.
const MAX_ACTIVE_JOB_IDS: usize = 8;
/// Grace window after a job is superseded by a newer `clean_jobs: false` refresh job.
/// Keeps brief in-flight shares produced during worker cancellation valid while dropping
/// shares from older superseded jobs locally before they hit pool-side `stale template` errors.
const SUPERSEDED_JOB_GRACE_TTL: Duration = Duration::from_secs(30);

/// Decide whether the pool session should send a `Ping` frame on this tick.
///
/// Sends an early ping once mining has produced a non-zero `reported_hps` (and at least 3 s have
/// elapsed since connect) so VarDiff pools learn high-thread worker hashrates promptly after
/// `--full-mem` dataset initialization finishes, rather than wasting the early ping on `0 H/s`.
/// Regular keepalive pings continue every [`PING_INTERVAL`] regardless of hashrate.
fn should_send_ping(
    welcomed: bool,
    sent_initial_hps_ping: bool,
    connected_elapsed: Duration,
    since_last_ping: Duration,
    reported_hps: u64,
    initializing_dataset: bool,
) -> bool {
    if !welcomed {
        return false;
    }
    if since_last_ping >= PING_INTERVAL {
        return true;
    }
    !sent_initial_hps_ping
        && !initializing_dataset
        && reported_hps > 0
        && connected_elapsed >= Duration::from_secs(3)
}

/// FIFO- and TTL-bounded set of active job IDs: a pool that sends `clean_jobs: false`
/// refreshes cannot grow client memory without bound, and shares for jobs superseded
/// longer than [`SUPERSEDED_JOB_GRACE_TTL`] ago are dropped locally. The latest active
/// job never expires on its own.
#[derive(Debug, Default)]
struct BoundedJobIds {
    /// Ordered oldest-to-newest `(job_id, superseded_at)`.
    order: VecDeque<(String, Option<Instant>)>,
    /// Lookup from `job_id` to `superseded_at` (`None` = current latest job).
    entries: HashMap<String, Option<Instant>>,
}

impl BoundedJobIds {
    fn insert(&mut self, id: String) {
        self.insert_at(id, Instant::now());
    }

    fn insert_at(&mut self, id: String, now: Instant) {
        self.prune_expired_at(now);
        if self.entries.get(&id) == Some(&None) {
            return;
        }
        if let Some((prev_id, prev_sup)) = self.order.back_mut() {
            if prev_sup.is_none() {
                *prev_sup = Some(now);
                if let Some(slot) = self.entries.get_mut(prev_id) {
                    *slot = Some(now);
                }
            }
        }
        if self.entries.contains_key(&id) {
            self.order.retain(|(existing, _)| existing != &id);
        }
        while self.order.len() >= MAX_ACTIVE_JOB_IDS {
            match self.order.pop_front() {
                Some((old, _)) => {
                    self.entries.remove(&old);
                }
                None => break,
            }
        }
        self.entries.insert(id.clone(), None);
        self.order.push_back((id, None));
    }

    fn prune_expired_at(&mut self, now: Instant) {
        while let Some((_, Some(superseded_at))) = self.order.front() {
            if now.saturating_duration_since(*superseded_at) > SUPERSEDED_JOB_GRACE_TTL {
                if let Some((old, _)) = self.order.pop_front() {
                    self.entries.remove(&old);
                }
            } else {
                break;
            }
        }
    }

    fn contains(&self, id: &str) -> bool {
        self.contains_at(id, Instant::now())
    }

    fn contains_at(&self, id: &str, now: Instant) -> bool {
        match self.entries.get(id) {
            None => false,
            Some(None) => true,
            Some(Some(superseded_at)) => {
                now.saturating_duration_since(*superseded_at) <= SUPERSEDED_JOB_GRACE_TTL
            }
        }
    }

    fn clear(&mut self) {
        self.order.clear();
        self.entries.clear();
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Guard against `NaN`/`±inf` or negative/runaway remote pool percentage floats.
pub fn clamp_pool_pct(v: f64, max: f64) -> f64 {
    if v.is_finite() {
        v.clamp(0.0, max)
    } else {
        0.0
    }
}

fn strip_ascii_ci_suffix<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    if s.len() >= suffix.len() {
        let split = s.len() - suffix.len();
        if s.is_char_boundary(split) && s[split..].eq_ignore_ascii_case(suffix) {
            return Some(&s[..split]);
        }
    }
    None
}

/// Parse a `ws://`, `wss://`, `http://`, or `https://` pool URL into
/// `(use_tls, host, port, base_prefix)` suitable for `/api/v1/*` requests.
pub fn derive_pool_http_endpoint(pool_ws_url: &str) -> Result<(bool, String, u16, String), String> {
    let trimmed = pool_ws_url.trim();
    if trimmed.is_empty() {
        return Err("pool URL cannot be empty".into());
    }
    if !trimmed.is_ascii()
        || trimmed
            .bytes()
            .any(|b| b <= 0x1f || b == 0x7f || b.is_ascii_whitespace())
    {
        return Err(format!(
            "invalid pool URL {trimmed:?}: control, whitespace, and non-ASCII characters are not allowed"
        ));
    }

    let without_frag = trimmed.split('#').next().unwrap_or("");
    let uri: Uri = without_frag
        .parse()
        .map_err(|e| format!("invalid pool URL {trimmed:?}: {e}"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| {
            format!("unsupported pool URL scheme in {trimmed:?}: expected ws://, wss://, http://, or https://")
        })?
        .to_ascii_lowercase();
    let use_tls = match scheme.as_str() {
        "wss" | "https" => true,
        "ws" | "http" => false,
        _ => {
            return Err(format!(
                "unsupported pool URL scheme in {trimmed:?}: expected ws://, wss://, http://, or https://"
            ));
        }
    };

    let auth = uri
        .authority()
        .ok_or_else(|| "pool URL is missing host".to_string())?;
    let auth_str = auth.as_str();
    if auth_str.is_empty() {
        return Err("pool URL is missing host".into());
    }
    if auth_str.contains('@') {
        return Err("pool URL must not include userinfo".into());
    }

    let default_port = if use_tls { 443 } else { 80 };
    let (host, port) = if let Some(bracketed) = auth_str.strip_prefix('[') {
        let end_bracket = bracketed
            .find(']')
            .ok_or_else(|| format!("malformed IPv6 host in {auth_str:?}"))?;
        let h = &bracketed[..end_bracket];
        let after = &bracketed[end_bracket + 1..];
        let p = if after.is_empty() {
            default_port
        } else if let Some(port_str) = after.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port in {auth_str:?}"))?
        } else {
            return Err(format!("malformed IPv6 authority {auth_str:?}"));
        };
        (h.to_string(), p)
    } else if let Some((h, port_str)) = auth_str.rsplit_once(':') {
        let p = port_str
            .parse::<u16>()
            .map_err(|_| format!("invalid port in {auth_str:?}"))?;
        (h.to_string(), p)
    } else {
        (auth_str.to_string(), default_port)
    };
    if host.is_empty() {
        return Err("pool URL host cannot be empty".into());
    }
    if port == 0 {
        return Err("pool URL port cannot be 0".into());
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
    {
        return Err(format!("invalid characters in pool host {host:?}"));
    }

    let path_no_query = uri.path().trim_end_matches('/');
    let stripped = strip_ascii_ci_suffix(path_no_query, "/ws/pool")
        .or_else(|| strip_ascii_ci_suffix(path_no_query, "/ws"))
        .unwrap_or(path_no_query)
        .trim_end_matches('/');
    if stripped
        .bytes()
        .any(|b| b <= 0x1f || b == 0x7f || b.is_ascii_whitespace())
    {
        return Err("invalid characters in pool URL path".into());
    }
    let base_prefix = if stripped.is_empty() {
        String::new()
    } else if stripped.starts_with('/') {
        stripped.to_string()
    } else {
        format!("/{stripped}")
    };

    Ok((use_tls, host, port, base_prefix))
}

fn format_http_host_header(host: &str, port: u16, use_tls: bool) -> String {
    let default_port = if use_tls { 443 } else { 80 };
    let host_part = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == default_port {
        host_part
    } else {
        format!("{host_part}:{port}")
    }
}

fn pct_encode_path_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// Maximum length of a single chunk-size line or trailer line (including extensions).
const MAX_HTTP_CHUNK_LINE_BYTES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    /// Accumulating a hex chunk-size line (bytes held in `line`).
    Size,
    /// Copying `remaining` payload bytes of the current chunk.
    Data { remaining: usize },
    /// Expecting the CRLF after a chunk payload; `seen_cr` once `\r` has arrived.
    DataCrlf { seen_cr: bool },
    /// After the zero-length chunk: consuming trailer lines until an empty line.
    Trailer,
    /// Body fully decoded.
    Done,
}

/// Incremental (streaming) `Transfer-Encoding: chunked` decoder.
///
/// Every input byte is examined exactly once, so feeding a response one byte at a time
/// is `O(N)` overall (the previous implementation re-decoded the whole buffer from zero
/// after every read, which was quadratic for fragmented responses).
#[derive(Debug)]
struct ChunkedDecoder {
    state: ChunkState,
    line: Vec<u8>,
    out: Vec<u8>,
}

impl ChunkedDecoder {
    fn new() -> Self {
        Self {
            state: ChunkState::Size,
            line: Vec::new(),
            out: Vec::new(),
        }
    }

    fn is_done(&self) -> bool {
        self.state == ChunkState::Done
    }

    fn into_body(self) -> Vec<u8> {
        self.out
    }

    /// Pull one CRLF-terminated line out of `input` starting at `*pos`.
    /// Returns `Ok(true)` when `self.line` holds a complete line (without CRLF).
    fn take_line(&mut self, input: &[u8], pos: &mut usize) -> Result<bool, String> {
        while *pos < input.len() {
            let b = input[*pos];
            *pos += 1;
            if b == b'\n' {
                if self.line.last() == Some(&b'\r') {
                    self.line.pop();
                    return Ok(true);
                }
                return Err("malformed HTTP chunk line (bare LF)".into());
            }
            if self.line.len() >= MAX_HTTP_CHUNK_LINE_BYTES {
                return Err("HTTP chunk line too long".into());
            }
            self.line.push(b);
        }
        Ok(false)
    }

    /// Feed newly received bytes. Bytes after the final terminator are ignored.
    fn feed(&mut self, input: &[u8]) -> Result<(), String> {
        let mut pos = 0usize;
        while pos < input.len() {
            match self.state {
                ChunkState::Done => return Ok(()),
                ChunkState::Size => {
                    if !self.take_line(input, &mut pos)? {
                        return Ok(());
                    }
                    let line = std::str::from_utf8(&self.line)
                        .map_err(|_| "non-UTF8 HTTP chunk size".to_string())?;
                    let hex_len = line.split(';').next().unwrap_or("").trim();
                    let chunk_len = usize::from_str_radix(hex_len, 16)
                        .map_err(|_| format!("invalid HTTP chunk size {hex_len:?}"))?;
                    self.line.clear();
                    if chunk_len == 0 {
                        self.state = ChunkState::Trailer;
                        continue;
                    }
                    let next_out_len = self
                        .out
                        .len()
                        .checked_add(chunk_len)
                        .ok_or_else(|| "HTTP chunk size overflow".to_string())?;
                    if next_out_len > MAX_POOL_HTTP_BYTES {
                        return Err(
                            "HTTP chunk size overflow: chunked pool HTTP body exceeded 256 KiB cap"
                                .into(),
                        );
                    }
                    self.state = ChunkState::Data {
                        remaining: chunk_len,
                    };
                }
                ChunkState::Data { remaining } => {
                    let take = remaining.min(input.len() - pos);
                    self.out.extend_from_slice(&input[pos..pos + take]);
                    pos += take;
                    let left = remaining - take;
                    self.state = if left == 0 {
                        ChunkState::DataCrlf { seen_cr: false }
                    } else {
                        ChunkState::Data { remaining: left }
                    };
                }
                ChunkState::DataCrlf { seen_cr } => {
                    let b = input[pos];
                    pos += 1;
                    match (seen_cr, b) {
                        (false, b'\r') => self.state = ChunkState::DataCrlf { seen_cr: true },
                        (true, b'\n') => self.state = ChunkState::Size,
                        _ => return Err("missing CRLF after HTTP chunk".into()),
                    }
                }
                ChunkState::Trailer => {
                    if !self.take_line(input, &mut pos)? {
                        return Ok(());
                    }
                    if self.line.is_empty() {
                        self.state = ChunkState::Done;
                        return Ok(());
                    }
                    self.line.clear();
                }
            }
        }
        Ok(())
    }

    /// Human-readable reason the stream ended before completion.
    fn incomplete_reason(&self) -> &'static str {
        match self.state {
            ChunkState::Size if self.line.is_empty() => {
                "missing terminating zero-length HTTP chunk"
            }
            ChunkState::Size => "truncated chunked HTTP response",
            ChunkState::Data { .. } => "incomplete HTTP chunk payload",
            ChunkState::DataCrlf { .. } => "missing CRLF after HTTP chunk",
            ChunkState::Trailer => "incomplete HTTP zero-chunk terminator",
            ChunkState::Done => "complete",
        }
    }
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut dec = ChunkedDecoder::new();
    dec.feed(raw)?;
    if dec.is_done() {
        Ok(dec.into_body())
    } else {
        Err(dec.incomplete_reason().into())
    }
}

fn parse_http_headers(hdr_txt: &str) -> Result<(u16, bool, Option<usize>), String> {
    let mut lines = hdr_txt.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("bad HTTP status line {status_line:?}"))?;
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            if key.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if key.eq_ignore_ascii_case("content-length") {
                let parsed = v
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| format!("invalid HTTP Content-Length {v:?}"))?;
                if let Some(prev) = content_length {
                    if prev != parsed {
                        return Err("conflicting Content-Length HTTP headers".into());
                    }
                }
                content_length = Some(parsed);
            }
        }
    }
    if is_chunked && content_length.is_some() {
        return Err("HTTP response combined Transfer-Encoding: chunked with Content-Length".into());
    }
    if let Some(cl) = content_length {
        if cl > MAX_POOL_HTTP_BYTES {
            return Err("pool HTTP Content-Length exceeded 256 KiB cap".into());
        }
    }
    Ok((status, is_chunked, content_length))
}

fn read_http_response<R: Read>(
    reader: &mut R,
    deadline: Instant,
    stop: Option<&AtomicBool>,
) -> Result<(u16, Vec<u8>), String> {
    let mut buf = Vec::with_capacity(8 * 1024);
    let mut tmp = [0u8; 4096];
    let mut parsed_hdr: Option<(usize, u16, bool, Option<usize>)> = None;
    // Incremental chunked decoder, created once headers announce chunked encoding.
    // Each body byte is fed exactly once (O(N) for fragmented responses).
    let mut chunked: Option<ChunkedDecoder> = None;
    // Total raw bytes received (headers + encoded body) for the 256 KiB cap.
    let mut received = 0usize;

    loop {
        if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Err("pool HTTP request cancelled".into());
        }
        if Instant::now() >= deadline {
            return Err("pool HTTP response timed out".into());
        }

        match reader.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                if received.saturating_add(n) > MAX_POOL_HTTP_BYTES {
                    return Err("pool HTTP response exceeded 256 KiB cap".into());
                }
                received += n;

                if let (Some((_, status, _, _)), Some(dec)) = (parsed_hdr, chunked.as_mut()) {
                    dec.feed(&tmp[..n])?;
                    if dec.is_done() {
                        let body = chunked.take().map(ChunkedDecoder::into_body);
                        return Ok((status, body.unwrap_or_default()));
                    }
                    continue;
                }

                let prev_len = buf.len();
                buf.extend_from_slice(&tmp[..n]);

                if parsed_hdr.is_none() {
                    // Resume the terminator scan just before the new bytes so a
                    // `\r\n\r\n` split across reads is still found, without rescanning.
                    let scan_from = prev_len.saturating_sub(3);
                    if let Some(rel) = buf[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr_end = scan_from + rel;
                        let hdr_txt = std::str::from_utf8(&buf[..hdr_end])
                            .map_err(|_| "non-UTF8 HTTP headers".to_string())?;
                        let (status, is_chunked, content_len) = parse_http_headers(hdr_txt)?;
                        parsed_hdr = Some((hdr_end + 4, status, is_chunked, content_len));
                        if is_chunked {
                            let mut dec = ChunkedDecoder::new();
                            dec.feed(&buf[hdr_end + 4..])?;
                            buf.truncate(hdr_end + 4);
                            if dec.is_done() {
                                return Ok((status, dec.into_body()));
                            }
                            chunked = Some(dec);
                            continue;
                        }
                    } else if buf.len() > MAX_POOL_HTTP_HEADER_BYTES {
                        return Err("pool HTTP headers exceeded 16 KiB cap".into());
                    }
                }

                if let Some((body_off, status, _, Some(cl))) = parsed_hdr {
                    let have = buf.len().saturating_sub(body_off);
                    if have >= cl {
                        return Ok((status, buf[body_off..body_off + cl].to_vec()));
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
                    return Err("pool HTTP request cancelled".into());
                }
                if Instant::now() >= deadline {
                    return Err("pool HTTP response timed out".into());
                }
                continue;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::UnexpectedEof
                        | ErrorKind::ConnectionAborted
                        | ErrorKind::ConnectionReset
                ) && !buf.is_empty() =>
            {
                break;
            }
            Err(e) => return Err(format!("pool HTTP read error: {e}")),
        }
    }

    if let Some(dec) = chunked {
        return Err(dec.incomplete_reason().into());
    }

    let (body_off, status, is_chunked, content_len) = match parsed_hdr {
        Some(v) => v,
        None => {
            let hdr_end = buf
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .ok_or_else(|| "malformed pool HTTP response (no header terminator)".to_string())?;
            let hdr_txt = std::str::from_utf8(&buf[..hdr_end])
                .map_err(|_| "non-UTF8 HTTP headers".to_string())?;
            let (status, is_chunked, content_len) = parse_http_headers(hdr_txt)?;
            (hdr_end + 4, status, is_chunked, content_len)
        }
    };

    let raw_body = &buf[body_off..];
    if let Some(cl) = content_len {
        if raw_body.len() < cl {
            return Err("truncated HTTP Content-Length response".into());
        }
        Ok((status, raw_body[..cl].to_vec()))
    } else if is_chunked {
        Ok((status, decode_chunked_body(raw_body)?))
    } else {
        Ok((status, raw_body.to_vec()))
    }
}

fn complete_tls_handshake<T: Read + Write>(
    tls: &mut StreamOwned<ClientConnection, T>,
    deadline: Instant,
    stop: Option<&AtomicBool>,
) -> Result<(), String> {
    while tls.conn.is_handshaking() {
        if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Err("pool HTTP request cancelled".into());
        }
        if Instant::now() >= deadline {
            return Err("TLS handshake timed out".into());
        }
        match tls.conn.complete_io(&mut tls.sock) {
            Ok((0, 0)) if tls.conn.is_handshaking() => {
                return Err("TLS handshake closed unexpectedly".into());
            }
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(format!("TLS handshake failed: {e}")),
        }
    }
    Ok(())
}

fn http_get_json<T: serde::de::DeserializeOwned>(
    use_tls: bool,
    host: &str,
    port: u16,
    path: &str,
    deadline: Instant,
    stop: Option<&AtomicBool>,
) -> Result<T, String> {
    if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
        return Err("pool HTTP request cancelled".into());
    }
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err("pool HTTP request deadline elapsed".into());
    }

    let connect_target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let addrs: Vec<_> = connect_target
        .to_socket_addrs()
        .map_err(|e| format!("resolve {connect_target}: {e}"))?
        .collect();
    let mut last_err = None;
    let mut tcp_opt = None;
    for sa in addrs {
        if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Err("pool HTTP request cancelled".into());
        }
        let step_to = deadline
            .saturating_duration_since(Instant::now())
            .min(POOL_HTTP_TIMEOUT);
        if step_to.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&sa, step_to) {
            Ok(s) => {
                tcp_opt = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = tcp_opt.ok_or_else(|| {
        format!(
            "connect {connect_target}: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "timed out or unreachable".into())
        )
    })?;
    let _ = tcp.set_read_timeout(Some(POOL_HTTP_SLICE_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(
        deadline
            .saturating_duration_since(Instant::now())
            .min(POOL_HTTP_TIMEOUT)
            .max(POOL_HTTP_SLICE_TIMEOUT),
    ));

    let host_hdr = format_http_host_header(host, port, use_tls);
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nAccept: application/json\r\nConnection: close\r\nUser-Agent: scruple-gui\r\n\r\n"
    );

    let (status, body) = if use_tls {
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|_| format!("invalid TLS host {host:?}"))?;
        let conn = ClientConnection::new(pool_tls_client_config(), server_name)
            .map_err(|e| format!("TLS setup failed: {e}"))?;
        let mut tls = StreamOwned::new(conn, tcp);
        complete_tls_handshake(&mut tls, deadline, stop)?;
        tls.write_all(req.as_bytes())
            .map_err(|e| format!("TLS write failed: {e}"))?;
        tls.flush().map_err(|e| format!("TLS flush failed: {e}"))?;
        read_http_response(&mut tls, deadline, stop)?
    } else {
        let mut tcp = tcp;
        tcp.write_all(req.as_bytes())
            .map_err(|e| format!("HTTP write failed: {e}"))?;
        tcp.flush().map_err(|e| format!("HTTP flush failed: {e}"))?;
        read_http_response(&mut tcp, deadline, stop)?
    };

    if status != 200 {
        return Err(format!("pool HTTP {status} for {path}"));
    }
    serde_json::from_slice(&body).map_err(|e| format!("bad JSON from {path}: {e}"))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RestStatsPayload {
    pool_name: String,
    network: String,
    fee_bps: u16,
    coinbase_maturity: u64,
    min_payout_grains: u64,
    height: u64,
    network_target_bits: String,
    active_workers: usize,
    unique_miners_connected: usize,
    pool_hashrate_hps: u64,
    pool_hashrate_1h_hps: u64,
    uptime_secs: u64,
    round_shares: u64,
    pool_round_shares: u64,
    pool_round_work: u64,
    current_effort_pct: f64,
    expected_block_eta_secs: u64,
    pool_network_share_pct: f64,
    blocks_found: usize,
    blocks_confirmed: usize,
    total_paid_grains: u64,
    active_worker_list: Vec<PoolWorkerSummary>,
    client_agents: Vec<PoolClientAgentSummary>,
    high_scores: Vec<PoolHighScoreEntry>,
    hashrate_history: Vec<PoolHashratePoint>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RestMinerLookupPayload {
    found: bool,
    account: PoolAccountSummary,
    active_workers: Vec<PoolWorkerSummary>,
    estimated_pplns_share_pct: f64,
    estimated_next_block_grains: u64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RestPayoutPayload {
    id: u64,
    txid_hex: String,
    total_grains: u64,
    fee_paid_grains: u64,
    recipient_count: usize,
    recipients: Vec<serde_json::Value>,
    timestamp: u64,
}

fn sanitize_worker_summary(mut w: PoolWorkerSummary) -> PoolWorkerSummary {
    w.worker_id = sanitize_pool_display_str(&w.worker_id, 32);
    w.address_short = sanitize_pool_display_str(&w.address_short, 28);
    w.worker_name = sanitize_pool_display_str(&w.worker_name, 32);
    w.agent = sanitize_pool_display_str(&w.agent, 32);
    w
}

/// Fetch live pool stats + optional miner account lookup over HTTP/HTTPS from a `scruple-pool` URL.
pub fn fetch_pool_rest_overview(
    pool_ws_url: &str,
    payout_address: Option<&str>,
    network: Network,
) -> Result<PoolRestOverview, String> {
    let never_stop = AtomicBool::new(false);
    fetch_pool_rest_overview_cancellable(pool_ws_url, payout_address, network, &never_stop)
}

/// Cancellable variant of [`fetch_pool_rest_overview`] honoring `stop` between and during HTTP requests.
pub fn fetch_pool_rest_overview_cancellable(
    pool_ws_url: &str,
    payout_address: Option<&str>,
    network: Network,
    stop: &AtomicBool,
) -> Result<PoolRestOverview, String> {
    let (use_tls, host, port, base_prefix) = derive_pool_http_endpoint(pool_ws_url)?;
    let overall_deadline = Instant::now() + POOL_HTTP_OVERVIEW_DEADLINE;
    let next_deadline = || (Instant::now() + POOL_HTTP_TIMEOUT).min(overall_deadline);

    let stats_path = format!("{base_prefix}/api/v1/stats");
    let stats: RestStatsPayload = http_get_json(
        use_tls,
        &host,
        port,
        &stats_path,
        next_deadline(),
        Some(stop),
    )?;

    if !stats.network.trim().is_empty() {
        match parse_network_name(&stats.network) {
            Some(pool_net) if pool_net != network => {
                return Err(format!(
                    "pool network mismatch: pool is on `{}`, node is on `{}`",
                    sanitize_pool_display_str(&stats.network, 24),
                    network_name(network)
                ));
            }
            None => {
                return Err(format!(
                    "pool reported unrecognized network `{}`",
                    sanitize_pool_display_str(&stats.network, 24)
                ));
            }
            Some(_) => {}
        }
    }

    let mut miner_found = false;
    let mut miner_account: Option<PoolAccountSummary> = None;
    let mut miner_workers: Vec<PoolWorkerSummary> = Vec::new();
    let mut estimated_pplns_share_pct = 0.0;
    let mut estimated_next_block_grains = 0;
    if let Some(raw_addr) = payout_address.map(str::trim).filter(|a| !a.is_empty()) {
        let mut candidates = vec![raw_addr.to_string()];
        if let Ok((ver, hash, _)) = parse_address_for_network(raw_addr, network) {
            let bech = format_address_bech32m(network, ver, &hash);
            let leg = format_address(ver, &hash);
            if !candidates.iter().any(|c| c == &bech) {
                candidates.push(bech);
            }
            if !candidates.iter().any(|c| c == &leg) {
                candidates.push(leg);
            }
        }
        for candidate in candidates {
            if stop.load(Ordering::Relaxed) || Instant::now() >= overall_deadline {
                break;
            }
            let path = format!(
                "{base_prefix}/api/v1/miner/{}",
                pct_encode_path_segment(&candidate)
            );
            if let Ok(resp) = http_get_json::<RestMinerLookupPayload>(
                use_tls,
                &host,
                port,
                &path,
                next_deadline(),
                Some(stop),
            ) {
                if resp.found || !resp.active_workers.is_empty() || miner_account.is_none() {
                    miner_found = resp.found;
                    miner_account = Some(resp.account);
                    miner_workers = resp
                        .active_workers
                        .into_iter()
                        .take(MAX_POOL_REST_WORKERS)
                        .map(sanitize_worker_summary)
                        .collect();
                    estimated_pplns_share_pct =
                        clamp_pool_pct(resp.estimated_pplns_share_pct, 100.0);
                    estimated_next_block_grains = resp.estimated_next_block_grains;
                }
                if resp.found {
                    break;
                }
            }
        }
    }

    let recent_blocks: Vec<PoolBlockSummary> =
        if stop.load(Ordering::Relaxed) || Instant::now() >= overall_deadline {
            Vec::new()
        } else {
            let blocks_path = format!("{base_prefix}/api/v1/blocks");
            http_get_json::<Vec<PoolBlockSummary>>(
                use_tls,
                &host,
                port,
                &blocks_path,
                next_deadline(),
                Some(stop),
            )
            .unwrap_or_default()
            .into_iter()
            .take(MAX_POOL_REST_BLOCKS)
            .map(|mut b| {
                b.status = sanitize_pool_display_str(&b.status, 20);
                b.hash_hex = sanitize_pool_display_str(&b.hash_hex, 64);
                b.effort_pct = clamp_pool_pct(b.effort_pct, 9_999.9);
                b
            })
            .collect()
        };

    let recent_payouts: Vec<PoolPayoutSummary> =
        if stop.load(Ordering::Relaxed) || Instant::now() >= overall_deadline {
            Vec::new()
        } else {
            let payouts_path = format!("{base_prefix}/api/v1/payouts");
            let raw_payouts: Vec<RestPayoutPayload> = http_get_json(
                use_tls,
                &host,
                port,
                &payouts_path,
                next_deadline(),
                Some(stop),
            )
            .unwrap_or_default();
            raw_payouts
                .into_iter()
                .take(MAX_POOL_REST_PAYOUTS)
                .map(|p| PoolPayoutSummary {
                    id: p.id,
                    txid_hex: sanitize_pool_display_str(&p.txid_hex, 68),
                    total_grains: p.total_grains,
                    fee_paid_grains: p.fee_paid_grains,
                    recipient_count: if p.recipient_count > 0 {
                        p.recipient_count
                    } else {
                        p.recipients.len()
                    },
                    timestamp: p.timestamp,
                })
                .collect()
        };

    let mut raw_hist = stats.hashrate_history;
    raw_hist.sort_by_key(|pt| pt.timestamp);
    let hashrate_history: Vec<PoolHashratePoint> = if raw_hist.len() > MAX_POOL_REST_HISTORY_POINTS
    {
        let len = raw_hist.len();
        (0..MAX_POOL_REST_HISTORY_POINTS)
            .map(|i| {
                let idx = i * (len - 1) / (MAX_POOL_REST_HISTORY_POINTS - 1);
                raw_hist[idx].clone()
            })
            .collect()
    } else {
        raw_hist
    };

    let active_worker_list = stats
        .active_worker_list
        .into_iter()
        .take(MAX_POOL_REST_WORKERS)
        .map(sanitize_worker_summary)
        .collect();
    let client_agents = stats
        .client_agents
        .into_iter()
        .take(MAX_POOL_REST_AGENTS)
        .map(|mut a| {
            a.agent = sanitize_pool_display_str(&a.agent, 32);
            a
        })
        .collect();
    let high_scores = stats
        .high_scores
        .into_iter()
        .take(MAX_POOL_REST_HIGH_SCORES)
        .map(|mut h| {
            h.agent = sanitize_pool_display_str(&h.agent, 32);
            h
        })
        .collect();

    Ok(PoolRestOverview {
        pool_name: sanitize_pool_display_str(&stats.pool_name, 36),
        network: sanitize_pool_display_str(&stats.network, 16),
        fee_bps: stats.fee_bps,
        coinbase_maturity: stats.coinbase_maturity,
        min_payout_grains: stats.min_payout_grains,
        height: stats.height,
        network_target_bits: sanitize_pool_display_str(&stats.network_target_bits, 18),
        active_workers: stats.active_workers,
        unique_miners_connected: stats.unique_miners_connected,
        pool_hashrate_hps: stats.pool_hashrate_hps,
        pool_hashrate_1h_hps: stats.pool_hashrate_1h_hps,
        uptime_secs: stats.uptime_secs,
        round_shares: stats.round_shares,
        pool_round_shares: stats.pool_round_shares,
        pool_round_work: stats.pool_round_work,
        current_effort_pct: clamp_pool_pct(stats.current_effort_pct, 9_999.9),
        expected_block_eta_secs: stats.expected_block_eta_secs,
        pool_network_share_pct: clamp_pool_pct(stats.pool_network_share_pct, 100.0),
        blocks_found: stats.blocks_found,
        blocks_confirmed: stats.blocks_confirmed,
        total_paid_grains: stats.total_paid_grains,
        active_worker_list,
        client_agents,
        high_scores,
        hashrate_history,
        miner_found,
        miner_account,
        miner_workers,
        estimated_pplns_share_pct,
        estimated_next_block_grains,
        recent_blocks,
        recent_payouts,
    })
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct DirectoryGuiProfilePayload {
    name: String,
    url: String,
    worker: String,
    // Intentionally ignored during conversion so a remote directory can never inject a payout address.
    #[allow(dead_code)]
    custom_address: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct DirectoryNetworkStatsPayload {
    network_hashrate_hps: u64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct DirectoryPoolPayload {
    id: String,
    name: String,
    network: String,
    protocol: String,
    website: String,
    ws_url: String,
    regions: Vec<String>,
    region_label: String,
    payout_scheme: String,
    privacy_mode: String,
    notes: String,
    fee_bps: u16,
    min_payout_grains: u64,
    coinbase_maturity: u64,
    status: String,
    stale: bool,
    api_latency_ms: Option<u64>,
    stats: PoolDirectoryPoolStats,
    decentralization: PoolDirectoryDecentralizationScore,
    gui_profile: Option<DirectoryGuiProfilePayload>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct DirectoryPoolsApiPayload {
    schema_version: String,
    network: String,
    updated_at: u64,
    network_stats: DirectoryNetworkStatsPayload,
    decentralization: PoolDirectoryDecentralizationSummary,
    pools: Vec<DirectoryPoolPayload>,
}

/// Canonical comparison key for deduplicating and matching pool WebSocket URLs across
/// saved profiles and directory entries.
pub fn canonical_pool_url_key(url: &str) -> String {
    if let Ok((use_tls, host, port, base_prefix)) = derive_pool_http_endpoint(url) {
        let scheme = if use_tls { "wss" } else { "ws" };
        let host_lower = host.to_ascii_lowercase();
        let host_hdr = format_http_host_header(&host_lower, port, use_tls);
        let uri_path = url
            .trim()
            .parse::<Uri>()
            .ok()
            .map(|u| u.path().trim_end_matches('/').to_string())
            .unwrap_or(base_prefix);
        return format!("{scheme}://{host_hdr}{uri_path}");
    }
    url.trim().trim_end_matches('/').to_ascii_lowercase()
}

/// Local safety check for whether a directory pool qualifies for decentralization recommendations:
/// online, TLS (`wss://`), synced to chain tip, marked recommended, and strictly below the 25% share cap.
pub fn is_pool_decentralization_recommended(pool: &PoolDirectoryEntry) -> bool {
    pool.status.eq_ignore_ascii_case("online")
        && pool.tls
        && pool.decentralization.recommended
        && pool.decentralization.synced
        && clamp_pool_pct(pool.stats.network_share_pct, 100.0) < POOL_DIRECTORY_SHARE_CAUTION_PCT
}

/// Inverse-share decentralization weight matching `pools.scruple.money`'s `pickWeightedPool`:
/// smaller healthy pools receive strictly higher selection weight so clients spread hashrate.
pub fn pool_decentralization_weight(pool: &PoolDirectoryEntry) -> f64 {
    let share = clamp_pool_pct(pool.stats.network_share_pct, 100.0);
    let score = pool.decentralization.score.clamp(10, 100) as f64;
    (1.0 / (share + 2.0)) * (score / 50.0)
}

/// Sort directory pools to encourage decentralization: recommended & online first, then highest
/// decentralization score, smallest network share, lowest fee, and stable name order.
pub fn sort_pools_for_decentralization(pools: &mut [PoolDirectoryEntry]) {
    pools.sort_by(|a, b| {
        let a_rec = is_pool_decentralization_recommended(a);
        let b_rec = is_pool_decentralization_recommended(b);
        let a_on = a.status.eq_ignore_ascii_case("online");
        let b_on = b.status.eq_ignore_ascii_case("online");
        let a_share = clamp_pool_pct(a.stats.network_share_pct, 100.0);
        let b_share = clamp_pool_pct(b.stats.network_share_pct, 100.0);

        b_rec
            .cmp(&a_rec)
            .then_with(|| b_on.cmp(&a_on))
            .then_with(|| b.decentralization.score.cmp(&a.decentralization.score))
            .then_with(|| a_share.total_cmp(&b_share))
            .then_with(|| a.fee_bps.cmp(&b.fee_bps))
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
            .then_with(|| a.ws_url.cmp(&b.ws_url))
    });
}

/// Deterministically select one recommended pool using inverse-share weighting given a
/// `unit_sample` in `[0.0, 1.0)`. When `exclude_url` is set and another recommended pool exists,
/// it is excluded so "switch / roll" rotates to a fresh pool.
pub fn pick_weighted_decentralized_pool_with_unit<'a>(
    pools: &'a [PoolDirectoryEntry],
    exclude_url: Option<&str>,
    unit_sample: f64,
) -> Option<&'a PoolDirectoryEntry> {
    let recommended: Vec<&PoolDirectoryEntry> = pools
        .iter()
        .filter(|p| is_pool_decentralization_recommended(p))
        .collect();
    if recommended.is_empty() {
        return None;
    }

    let exclude_key = exclude_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(canonical_pool_url_key);
    let candidates: Vec<&PoolDirectoryEntry> = if let Some(ref ex_key) = exclude_key {
        let filtered: Vec<&PoolDirectoryEntry> = recommended
            .iter()
            .copied()
            .filter(|p| canonical_pool_url_key(&p.ws_url) != *ex_key)
            .collect();
        if filtered.is_empty() {
            recommended
        } else {
            filtered
        }
    } else {
        recommended
    };

    if candidates.len() == 1 {
        return Some(candidates[0]);
    }

    let weights: Vec<f64> = candidates
        .iter()
        .map(|p| pool_decentralization_weight(p))
        .collect();
    let total_weight: f64 = weights.iter().sum();
    if !total_weight.is_finite() || total_weight <= 0.0 {
        return Some(candidates[0]);
    }

    let clamped_sample = if unit_sample.is_finite() {
        unit_sample.clamp(0.0, 0.999_999_999)
    } else {
        0.0
    };
    let target = clamped_sample * total_weight;
    let mut acc = 0.0;
    for (pool, weight) in candidates.iter().zip(weights.iter()) {
        acc += *weight;
        if target <= acc {
            return Some(*pool);
        }
    }
    candidates.last().copied()
}

/// Randomly select one recommended pool using inverse-share weighting to encourage decentralization.
pub fn pick_weighted_decentralized_pool<'a>(
    pools: &'a [PoolDirectoryEntry],
    exclude_url: Option<&str>,
) -> Option<&'a PoolDirectoryEntry> {
    let unit: f64 = rand::thread_rng().gen();
    pick_weighted_decentralized_pool_with_unit(pools, exclude_url, unit)
}

/// Fetch live pool directory and decentralization analytics from `base_url` (e.g.
/// `https://pools.scruple.money`), filtered strictly for `network`.
pub fn fetch_pool_directory(
    base_url: &str,
    network: Network,
) -> Result<PoolDirectorySnapshot, String> {
    let never_stop = AtomicBool::new(false);
    fetch_pool_directory_cancellable(base_url, network, &never_stop)
}

/// Cancellable variant of [`fetch_pool_directory`] honoring `stop` between and during HTTP I/O.
pub fn fetch_pool_directory_cancellable(
    base_url: &str,
    network: Network,
    stop: &AtomicBool,
) -> Result<PoolDirectorySnapshot, String> {
    let trimmed = base_url.trim();
    if is_unencrypted_remote_pool_url(trimmed) {
        return Err("refusing unencrypted remote pool directory URL; use https://".into());
    }
    let uri: Uri = trimmed
        .parse()
        .map_err(|e| format!("invalid pool directory URL {trimmed:?}: {e}"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| "pool directory URL is missing scheme (expected https://)".to_string())?
        .to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(format!(
            "unsupported pool directory URL scheme {scheme:?}: expected https://"
        ));
    }

    let (use_tls, host, port, base_prefix) = derive_pool_http_endpoint(trimmed)?;
    let path = format!("{base_prefix}/api/v1/pools");
    let deadline = Instant::now() + POOL_DIRECTORY_DEADLINE;
    let payload: DirectoryPoolsApiPayload =
        http_get_json(use_tls, &host, port, &path, deadline, Some(stop))?;

    if !payload.network.trim().is_empty() {
        match parse_network_name(&payload.network) {
            Some(dir_net) if dir_net != network => {
                return Err(format!(
                    "pool directory network mismatch: directory is on `{}`, node is on `{}`",
                    sanitize_pool_display_str(&payload.network, 24),
                    network_name(network)
                ));
            }
            None => {
                return Err(format!(
                    "pool directory reported unrecognized network `{}`",
                    sanitize_pool_display_str(&payload.network, 24)
                ));
            }
            Some(_) => {}
        }
    }

    let mut seen_urls = std::collections::HashSet::new();
    let mut pools = Vec::new();
    for raw in payload.pools.into_iter() {
        if pools.len() >= MAX_DIRECTORY_POOLS {
            break;
        }
        if !raw.network.trim().is_empty() && parse_network_name(&raw.network) != Some(network) {
            continue;
        }
        let protocol = sanitize_pool_display_str(&raw.protocol, 32);
        if !protocol.is_empty() && protocol != PROTOCOL_VERSION {
            continue;
        }
        let raw_ws = if !raw.ws_url.trim().is_empty() {
            raw.ws_url.as_str()
        } else if let Some(ref gp) = raw.gui_profile {
            gp.url.as_str()
        } else {
            ""
        };
        let Ok(ws_url) = validate_pool_url(raw_ws) else {
            continue;
        };
        let url_key = canonical_pool_url_key(&ws_url);
        if !seen_urls.insert(url_key) {
            continue;
        }

        // Derive TLS locally from the validated WebSocket scheme rather than trusting upstream.
        let tls = ws_url
            .get(..6)
            .is_some_and(|s| s.eq_ignore_ascii_case("wss://"));
        let status = sanitize_pool_display_str(&raw.status, 16).to_ascii_lowercase();
        let share_pct = clamp_pool_pct(raw.stats.network_share_pct, 100.0);
        let score = raw.decentralization.score.min(100);
        let synced = raw.decentralization.synced;
        let recommended = raw.decentralization.recommended
            && status == "online"
            && tls
            && synced
            && share_pct < POOL_DIRECTORY_SHARE_CAUTION_PCT;

        let raw_name = if !raw.name.trim().is_empty() {
            raw.name.as_str()
        } else if let Some(ref gp) = raw.gui_profile {
            gp.name.as_str()
        } else {
            ws_url.as_str()
        };
        let name = {
            let s = sanitize_pool_display_str(raw_name, 40);
            if s.is_empty() {
                "Mining Pool".to_string()
            } else {
                s
            }
        };
        let default_worker = raw
            .gui_profile
            .as_ref()
            .map(|gp| sanitize_pool_display_str(&gp.worker, 32))
            .filter(|w| !w.is_empty())
            .unwrap_or_else(|| "desktop".to_string());

        let mut regions: Vec<String> = raw
            .regions
            .into_iter()
            .take(4)
            .map(|r| sanitize_pool_display_str(&r, 12).to_ascii_uppercase())
            .filter(|r| !r.is_empty())
            .collect();
        if regions.is_empty() {
            regions.push("GLOBAL".to_string());
        }

        let mut caution_reasons: Vec<String> = raw
            .decentralization
            .caution_reasons
            .into_iter()
            .take(MAX_DIRECTORY_REASONS)
            .map(|r| sanitize_pool_display_str(&r, 96))
            .filter(|r| !r.is_empty())
            .collect();
        if !tls
            && !caution_reasons
                .iter()
                .any(|c| c.to_ascii_lowercase().contains("tls"))
        {
            caution_reasons.push("No TLS encryption (plaintext ws://)".to_string());
        }
        if share_pct >= POOL_DIRECTORY_SHARE_CAUTION_PCT && caution_reasons.is_empty() {
            caution_reasons.push(format!(
                "Controls {share_pct:.1}% of network hashrate (≥25% cap)"
            ));
        }

        let reasons: Vec<String> = raw
            .decentralization
            .reasons
            .into_iter()
            .take(MAX_DIRECTORY_REASONS)
            .map(|r| sanitize_pool_display_str(&r, 80))
            .filter(|r| !r.is_empty())
            .collect();

        pools.push(PoolDirectoryEntry {
            id: sanitize_pool_display_str(&raw.id, 40),
            name,
            network: network_name(network).to_string(),
            protocol: if protocol.is_empty() {
                PROTOCOL_VERSION.to_string()
            } else {
                protocol
            },
            website: sanitize_pool_display_str(&raw.website, 128),
            ws_url,
            tls,
            regions,
            region_label: sanitize_pool_display_str(&raw.region_label, 48),
            payout_scheme: {
                let ps = sanitize_pool_display_str(&raw.payout_scheme, 16);
                if ps.is_empty() {
                    "PPLNS".to_string()
                } else {
                    ps
                }
            },
            privacy_mode: sanitize_pool_display_str(&raw.privacy_mode, 16).to_ascii_lowercase(),
            notes: sanitize_pool_display_str(&raw.notes, 160),
            fee_bps: raw.fee_bps.min(10_000),
            min_payout_grains: raw.min_payout_grains,
            coinbase_maturity: raw.coinbase_maturity,
            status,
            stale: raw.stale,
            api_latency_ms: raw.api_latency_ms,
            stats: PoolDirectoryPoolStats {
                height: raw.stats.height,
                hashrate_hps: raw.stats.hashrate_hps,
                hashrate_1h_hps: raw.stats.hashrate_1h_hps,
                network_share_pct: share_pct,
                miners: raw.stats.miners,
                workers: raw.stats.workers,
                blocks_found: raw.stats.blocks_found,
                blocks_confirmed: raw.stats.blocks_confirmed,
                expected_block_eta_secs: raw.stats.expected_block_eta_secs,
                uptime_secs: raw.stats.uptime_secs,
                total_paid_grains: raw.stats.total_paid_grains,
            },
            decentralization: PoolDirectoryDecentralizationScore {
                recommended,
                score,
                synced,
                height_lag: raw.decentralization.height_lag,
                reasons,
                caution_reasons,
            },
            default_worker,
        });
    }

    sort_pools_for_decentralization(&mut pools);

    let dec = payload.decentralization;
    let alerts = dec
        .alerts
        .into_iter()
        .take(MAX_DIRECTORY_ALERTS)
        .map(|a| PoolDirectoryAlert {
            level: sanitize_pool_display_str(&a.level, 16).to_ascii_lowercase(),
            code: sanitize_pool_display_str(&a.code, 32),
            title: sanitize_pool_display_str(&a.title, 120),
            message: sanitize_pool_display_str(&a.message, 220),
        })
        .collect();

    Ok(PoolDirectorySnapshot {
        schema_version: sanitize_pool_display_str(&payload.schema_version, 16),
        network: network_name(network).to_string(),
        updated_at: payload.updated_at,
        network_hashrate_hps: payload.network_stats.network_hashrate_hps,
        decentralization: PoolDirectoryDecentralizationSummary {
            tracked_hashrate_hps: dec.tracked_hashrate_hps,
            tracked_pool_share_pct: clamp_pool_pct(dec.tracked_pool_share_pct, 100.0),
            solo_unknown_hashrate_hps: dec.solo_unknown_hashrate_hps,
            solo_unknown_share_pct: clamp_pool_pct(dec.solo_unknown_share_pct, 100.0),
            top1_share_pct: clamp_pool_pct(dec.top1_share_pct, 100.0),
            top2_share_pct: clamp_pool_pct(dec.top2_share_pct, 100.0),
            top3_share_pct: clamp_pool_pct(dec.top3_share_pct, 100.0),
            largest_pool_id: dec
                .largest_pool_id
                .map(|s| sanitize_pool_display_str(&s, 40))
                .filter(|s| !s.is_empty()),
            largest_pool_name: dec
                .largest_pool_name
                .map(|s| sanitize_pool_display_str(&s, 40))
                .filter(|s| !s.is_empty()),
            hhi_network: dec.hhi_network.min(10_000),
            hhi_network_label: sanitize_pool_display_str(&dec.hhi_network_label, 24),
            hhi_tracked_pools: dec.hhi_tracked_pools.min(10_000),
            hhi_tracked_label: sanitize_pool_display_str(&dec.hhi_tracked_label, 24),
            nakamoto_network: dec.nakamoto_network,
            tracked_pools_can_51pct: dec.tracked_pools_can_51pct,
            nakamoto_tracked_pools: dec.nakamoto_tracked_pools,
            risk_level: {
                let rl = sanitize_pool_display_str(&dec.risk_level, 16).to_ascii_lowercase();
                if rl.is_empty() {
                    "healthy".to_string()
                } else {
                    rl
                }
            },
            alerts,
            online_pool_count: dec.online_pool_count,
            total_pool_count: dec.total_pool_count,
        },
        pools,
    })
}

/// Normalize a user-supplied pool URL, validating `ws://` or `wss://` scheme, ASCII characters,
/// and non-empty host authority via [`tungstenite::http::Uri`].
pub fn validate_pool_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("pool URL cannot be empty".into());
    }
    if trimmed.chars().any(char::is_whitespace)
        || !trimmed.is_ascii()
        || trimmed.bytes().any(|b| b <= 0x1f || b == 0x7f)
    {
        return Err(format!(
            "invalid pool URL {trimmed:?}: control, whitespace, and non-ASCII characters are not allowed"
        ));
    }
    if trimmed.contains('#') {
        return Err(format!("pool URL {trimmed:?} must not include a #fragment"));
    }
    let uri: Uri = trimmed
        .parse()
        .map_err(|e| format!("invalid pool URL {trimmed:?}: {e}"))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| format!("missing URL scheme in {trimmed:?}: expected ws:// or wss://"))?
        .to_ascii_lowercase();
    if scheme != "ws" && scheme != "wss" {
        return Err(format!(
            "unsupported pool URL scheme in {trimmed:?}: expected ws:// or wss://"
        ));
    }
    let _ = derive_pool_http_endpoint(trimmed)?;
    Ok(trimmed.to_string())
}

/// Returns `true` when `url` uses plaintext `ws://` or `http://` targeting a non-loopback
/// remote host. Delegates parsing to [`derive_pool_http_endpoint`] so scheme and host
/// handling are identical to the code path that actually opens connections.
pub fn is_unencrypted_remote_pool_url(url: &str) -> bool {
    let Ok((use_tls, host, _port, _prefix)) = derive_pool_http_endpoint(url) else {
        return false;
    };
    if use_tls {
        return false;
    }
    let bare = host.trim_matches(|c| c == '[' || c == ']');
    let is_loopback = bare.eq_ignore_ascii_case("localhost")
        || bare
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    !is_loopback
}

fn network_name(net: Network) -> &'static str {
    match net {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Devnet => "devnet",
    }
}

fn parse_network_name(raw: &str) -> Option<Network> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mainnet" => Some(Network::Mainnet),
        "testnet" => Some(Network::Testnet),
        "devnet" => Some(Network::Devnet),
        _ => None,
    }
}

fn infer_network_from_address(addr: &str) -> Option<Network> {
    let lower = addr.trim().to_ascii_lowercase();
    if lower.contains(':') {
        // Legacy `xsl1:<hex>` / `xsl2:<hex>` addresses do not carry network HRPs.
        None
    } else if lower.starts_with("txsl1") {
        Some(Network::Testnet)
    } else if lower.starts_with("dxsl1") {
        Some(Network::Devnet)
    } else if lower.starts_with("xsl1") {
        Some(Network::Mainnet)
    } else {
        None
    }
}

fn decode_hex_array<const N: usize>(hex_str: &str, label: &str) -> Result<[u8; N], String> {
    let raw = hex::decode(hex_str.trim()).map_err(|e| format!("invalid {label} hex: {e}"))?;
    raw.try_into()
        .map_err(|_| format!("{label} must be exactly {N} bytes"))
}

fn parse_job(msg: &PoolServerMsg) -> Result<WorkerJob, String> {
    match msg {
        PoolServerMsg::Job {
            job_id,
            height: _,
            header_hex,
            seed_hash,
            network_target_bits,
            share_target_hex,
            share_difficulty,
            nonce_start,
            nonce_end,
            ..
        } => {
            if job_id.trim().is_empty() {
                return Err("job_id cannot be empty".into());
            }
            if job_id.len() > MAX_POOL_JOB_ID_LEN {
                return Err(format!(
                    "job_id too long ({} bytes, max {MAX_POOL_JOB_ID_LEN})",
                    job_id.len()
                ));
            }
            if *nonce_start > *nonce_end {
                return Err(format!("invalid nonce range {nonce_start}..={nonce_end}"));
            }
            if *share_difficulty == 0 {
                return Err("share_difficulty must be >= 1".into());
            }
            let hdr_bytes =
                decode_hex_array::<{ BlockHeader::BYTE_LEN }>(header_hex, "header_hex")?;
            let mut dec = Decoder::new(&hdr_bytes);
            let header = BlockHeader::decode(&mut dec)
                .map_err(|e| format!("invalid job header bytes: {e}"))?;
            if let Some(ntb) = network_target_bits {
                if *ntb != header.target_bits {
                    return Err(format!(
                        "job network_target_bits 0x{ntb:08x} mismatches header target_bits 0x{:08x}",
                        header.target_bits
                    ));
                }
            }
            let net_target = bits_to_target(header.target_bits).map_err(|e| e.to_string())?;
            let seed = decode_hex_array::<32>(seed_hash, "seed_hash")?;

            let normative_target = effective_share_target(*share_difficulty, header.target_bits)
                .map_err(|e| e.to_string())?;
            if !share_target_hex.trim().is_empty() {
                let raw_t = decode_hex_array::<32>(share_target_hex, "share_target_hex")?;
                // `share_difficulty` is the single normative source of truth; an explicit
                // `share_target_hex` is advisory and must agree after clamping to `net_target`.
                let declared = U256::from_be_bytes(&raw_t).max(net_target);
                if declared != normative_target {
                    return Err(format!(
                        "job share_target_hex ({}) mismatches effective_share_target(share_difficulty={}, target_bits=0x{:08x}) ({})",
                        hex::encode(declared.to_be_bytes()),
                        share_difficulty,
                        header.target_bits,
                        hex::encode(normative_target.to_be_bytes()),
                    ));
                }
            }

            Ok(WorkerJob {
                job_id: job_id.clone(),
                header_hex: header_hex.clone(),
                header,
                seed,
                net_target,
                share_target: normative_target,
                share_difficulty: *share_difficulty,
                nonce_start: *nonce_start,
                nonce_end: *nonce_end,
                cancel: Arc::new(AtomicBool::new(false)),
            })
        }
        _ => Err("expected Job message".into()),
    }
}

fn set_ws_timeouts(
    ws: &mut WebSocket<MaybeTlsStream<TcpStream>>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
) {
    match ws.get_mut() {
        MaybeTlsStream::Plain(tcp) => {
            let _ = tcp.set_read_timeout(read_timeout);
            let _ = tcp.set_write_timeout(write_timeout);
        }
        MaybeTlsStream::Rustls(tls_stream) => {
            let _ = tls_stream.get_ref().set_read_timeout(read_timeout);
            let _ = tls_stream.get_ref().set_write_timeout(write_timeout);
        }
        _ => {}
    }
}

fn connect_pool_ws(
    pool_url: &str,
    stop: &AtomicBool,
) -> Result<WebSocket<MaybeTlsStream<TcpStream>>, String> {
    let uri: Uri = pool_url
        .parse()
        .map_err(|e| format!("invalid pool URL {pool_url:?}: {e}"))?;
    let use_tls = uri
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("wss"));
    let host = uri
        .host()
        .ok_or_else(|| format!("missing host in {pool_url:?}"))?
        .trim_matches(|c| c == '[' || c == ']');
    let port = uri.port_u16().unwrap_or(if use_tls { 443 } else { 80 });
    let addr_spec = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let addrs: Vec<_> = addr_spec
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution for {addr_spec} failed: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no socket addresses resolved for {addr_spec}"));
    }

    let mut tcp_opt = None;
    let mut last_err = None;
    for sa in addrs {
        if stop.load(Ordering::Relaxed) {
            return Err("stopped during connect".into());
        }
        match TcpStream::connect_timeout(&sa, CONNECT_TIMEOUT) {
            Ok(s) => {
                tcp_opt = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = tcp_opt.ok_or_else(|| {
        format!(
            "connect to {addr_spec} failed: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unreachable".into())
        )
    })?;
    let _ = tcp.set_read_timeout(Some(CONNECT_TIMEOUT));
    let _ = tcp.set_write_timeout(Some(WRITE_TIMEOUT));

    let ws_cfg = WebSocketConfig {
        max_message_size: Some(MAX_WS_FRAME_BYTES),
        max_frame_size: Some(MAX_WS_FRAME_BYTES),
        ..WebSocketConfig::default()
    };
    let connector = if use_tls {
        Connector::Rustls(pool_tls_client_config())
    } else {
        Connector::Plain
    };
    let (mut ws, _resp) =
        tungstenite::client_tls_with_config(pool_url, tcp, Some(ws_cfg), Some(connector))
            .map_err(|e| format!("WebSocket handshake to {pool_url} failed: {e}"))?;
    set_ws_timeouts(
        &mut ws,
        Some(Duration::from_millis(25)),
        Some(WRITE_TIMEOUT),
    );
    Ok(ws)
}

fn is_would_block_ws(err: &WsError) -> bool {
    match err {
        WsError::Io(ioe) => matches!(
            ioe.kind(),
            ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
        ),
        _ => false,
    }
}

fn next_backoff(current: Duration, max_backoff: Duration) -> Duration {
    current.saturating_mul(2).min(max_backoff)
}

fn jittered_delay(base: Duration) -> Duration {
    let pct: u64 = rand::thread_rng().gen_range(80..=120);
    let ms = ((base.as_millis() * pct as u128) / 100).max(50);
    Duration::from_millis(ms as u64)
}

fn sleep_backoff_with_jitter(stop: &AtomicBool, backoff: &mut Duration) {
    let wait = jittered_delay(*backoff);
    let slept = Instant::now();
    while !stop.load(Ordering::Relaxed) && slept.elapsed() < wait {
        thread::sleep(Duration::from_millis(50));
    }
    *backoff = next_backoff(*backoff, MAX_BACKOFF);
}

fn drain_stale_events(
    share_rx: &mpsc::Receiver<WorkerShareEvent>,
    priority_blocks: &Arc<Mutex<VecDeque<WorkerShareEvent>>>,
) {
    priority_blocks.lock().unwrap().clear();
    while share_rx.try_recv().is_ok() {}
}

/// Run a continuous headless RandomX pool miner against a `scruple-pool-v1` endpoint.
pub fn run_pool_miner(
    config: &PoolMineConfig,
    stop: Arc<AtomicBool>,
) -> Result<PoolMineStats, String> {
    let tel = Arc::new(PoolLiveTelemetry::new(config.pool_url.clone()));
    run_pool_miner_with_telemetry(config, stop, tel)
}

/// Run a continuous RandomX pool miner while streaming live metrics into `telemetry`.
///
/// A dedicated worker-owner thread holds a single [`RandomXMiner`] instance across all jobs and
/// reconnects so the 256 MB RandomX cache (or 2 GB Full-Memory dataset) is only rebuilt when the
/// 2,048-block RandomX epoch seed rotates.
/// Bounded single-slot latest-job mailbox replacing an unbounded `mpsc::channel`: rapid `Job`
/// bursts during a multi-second RandomX dataset rebuild overwrite and cancel the previous queued
/// job in O(1) memory instead of growing an unbounded backlog.
struct LatestJobSlot {
    state: Mutex<(Option<WorkerJob>, bool)>,
    cv: Condvar,
}

impl LatestJobSlot {
    fn new() -> Self {
        Self {
            state: Mutex::new((None, false)),
            cv: Condvar::new(),
        }
    }

    fn push(&self, job: WorkerJob) {
        let mut st = self.state.lock().unwrap();
        if let Some(prev) = st.0.replace(job) {
            prev.cancel.store(true, Ordering::SeqCst);
        }
        self.cv.notify_one();
    }

    fn take_timeout(&self, timeout: Duration) -> Result<Option<WorkerJob>, ()> {
        let mut st = self.state.lock().unwrap();
        if let Some(job) = st.0.take() {
            return Ok(Some(job));
        }
        if st.1 {
            return Err(());
        }
        let (mut st, _) = self.cv.wait_timeout(st, timeout).unwrap();
        if let Some(job) = st.0.take() {
            Ok(Some(job))
        } else if st.1 {
            Err(())
        } else {
            Ok(None)
        }
    }

    fn close(&self) {
        let mut st = self.state.lock().unwrap();
        st.1 = true;
        if let Some(prev) = st.0.take() {
            prev.cancel.store(true, Ordering::SeqCst);
        }
        self.cv.notify_all();
    }
}

pub fn run_pool_miner_with_telemetry(
    config: &PoolMineConfig,
    stop: Arc<AtomicBool>,
    telemetry: Arc<PoolLiveTelemetry>,
) -> Result<PoolMineStats, String> {
    install_rustls_provider();
    let pool_url = validate_pool_url(&config.pool_url)?;
    let expected_net = match config.expected_network {
        Some(net) => {
            parse_address_for_network(&config.reward_address, net)?;
            Some(net)
        }
        None => {
            parse_address(&config.reward_address)?;
            infer_network_from_address(&config.reward_address)
        }
    };
    let plaintext_ws = is_unencrypted_remote_pool_url(&pool_url);
    telemetry.update(|s| s.plaintext_ws = plaintext_ws);
    if plaintext_ws {
        eprintln!(
            "[pool-miner] WARN: connecting to remote pool over unencrypted ws:// ({pool_url}); a network attacker could swap templates or hijack payouts — prefer wss://"
        );
    }

    let threads = config.threads.clamp(1, 64);
    let mode = if config.full_mem {
        RandomXMode::FullMemory
    } else {
        RandomXMode::Light
    };
    let mode_label = if config.full_mem {
        "Full-Memory 2 GB"
    } else {
        "Light 256 MB"
    };
    let worker_name = if config.worker_name.trim().is_empty() {
        "default".to_string()
    } else {
        config.worker_name.trim().to_string()
    };

    eprintln!(
        "[pool-miner] starting -> url={} addr={} worker={} threads={} mode={mode_label}",
        pool_url, config.reward_address, worker_name, threads
    );

    let hash_counter = Arc::new(AtomicU64::new(0));
    let miner_done = Arc::new(AtomicBool::new(false));
    let live_share_diff = Arc::new(AtomicU64::new(0));
    let latest_job = Arc::new(LatestJobSlot::new());
    let worker_idle_since: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
    let (share_tx, share_rx) = mpsc::sync_channel::<WorkerShareEvent>(BOUNDED_SHARE_QUEUE_CAP);
    let priority_blocks: Arc<Mutex<VecDeque<WorkerShareEvent>>> = Arc::new(Mutex::new(
        VecDeque::with_capacity(PRIORITY_BLOCK_QUEUE_CAP),
    ));
    let active_job_cancel: Arc<Mutex<Option<Arc<AtomicBool>>>> = Arc::new(Mutex::new(None));

    // Persistent RandomX worker owner thread: reuses its 256 MB cache / 2 GB dataset across jobs!
    let worker_thread = {
        let stop_w = Arc::clone(&stop);
        let done_w = Arc::clone(&miner_done);
        let hc_w = Arc::clone(&hash_counter);
        let tel_w = Arc::clone(&telemetry);
        let best_w = Arc::clone(&telemetry.best_difficulty);
        let live_diff_w = Arc::clone(&live_share_diff);
        let latest_job_w = Arc::clone(&latest_job);
        let idle_since_w = Arc::clone(&worker_idle_since);
        let share_out = share_tx;
        let idle_config = config.idle;
        let prio_out = Arc::clone(&priority_blocks);
        thread::spawn(move || {
            let mut rx_miner = RandomXMiner::new(mode);
            rx_miner.set_idle_gate(idle_config.map(crate::idle::IdleGate::start));
            let mut last_seed: Option<Hash32> = None;
            while !stop_w.load(Ordering::Relaxed) && !done_w.load(Ordering::Relaxed) {
                let job = match latest_job_w.take_timeout(Duration::from_millis(200)) {
                    Ok(Some(j)) => j,
                    Ok(None) => continue,
                    Err(()) => break,
                };
                if job.cancel.load(Ordering::Acquire) || stop_w.load(Ordering::Relaxed) {
                    continue;
                }
                *idle_since_w.lock().unwrap() = None;

                if last_seed != Some(job.seed) {
                    if mode == RandomXMode::FullMemory {
                        tel_w.initializing_dataset.store(true, Ordering::Relaxed);
                        eprintln!(
                            "[pool-miner] initializing RandomX dataset (~2 GB) for seed {}..",
                            hex::encode(&job.seed[..6])
                        );
                    }
                    if let Err(e) = rx_miner.ensure_seed(job.seed) {
                        tel_w.initializing_dataset.store(false, Ordering::Relaxed);
                        tel_w.update(|s| s.last_error = Some(format!("RandomX init failed: {e}")));
                        eprintln!("[pool-miner] RandomX init failed: {e}");
                        thread::sleep(Duration::from_secs(1));
                        continue;
                    }
                    tel_w.initializing_dataset.store(false, Ordering::Relaxed);
                    last_seed = Some(job.seed);
                }

                let job_id_hit = job.job_id.clone();
                let net_target = job.net_target;
                let share_out_c = share_out.clone();
                let prio_c = Arc::clone(&prio_out);
                let mine_res = rx_miner.mine_pool_range_with_sink(
                    job.seed,
                    job.header,
                    job.nonce_start,
                    job.nonce_end,
                    job.share_target,
                    job.share_difficulty,
                    threads,
                    Arc::clone(&job.cancel),
                    Arc::clone(&hc_w),
                    Some(Arc::clone(&best_w)),
                    Some(Arc::clone(&live_diff_w)),
                    move |hit| {
                        let ev = WorkerShareEvent {
                            job_id: job_id_hit.clone(),
                            hit,
                        };
                        if U256::from_be_bytes(&hit.hash) <= net_target {
                            let mut q = prio_c.lock().unwrap();
                            if q.len() >= PRIORITY_BLOCK_QUEUE_CAP {
                                let _ = q.pop_front();
                            }
                            q.push_back(ev);
                        } else {
                            // Never block workers on a saturated share queue; drop excess non-block shares.
                            let _ = share_out_c.try_send(ev);
                        }
                    },
                );
                match mine_res {
                    Ok(true)
                        if !stop_w.load(Ordering::Relaxed)
                            && !done_w.load(Ordering::Relaxed)
                            && !job.cancel.load(Ordering::Acquire) =>
                    {
                        *idle_since_w.lock().unwrap() = Some(Instant::now());
                        eprintln!(
                            "[pool-miner] warning: worker exhausted assigned nonce slice {}..={} on job {} before a new job arrived",
                            job.nonce_start,
                            job.nonce_end,
                            pool_log_str(&job.job_id)
                        );
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tel_w.update(|s| s.last_error = Some(format!("RandomX hash error: {e}")));
                        eprintln!("[pool-miner] RandomX error: {e}");
                        thread::sleep(Duration::from_millis(500));
                    }
                }
            }
            tel_w.initializing_dataset.store(false, Ordering::Relaxed);
        })
    };

    // Hashrate sampler thread (1s cadence) shared across WS reconnects.
    let sampler_thread = {
        let stop_s = Arc::clone(&stop);
        let done_s = Arc::clone(&miner_done);
        let hc_s = Arc::clone(&hash_counter);
        let tel_s = Arc::clone(&telemetry);
        thread::spawn(move || {
            let mut last_hashes = 0u64;
            let mut last_tick = Instant::now();
            let mut last_log = Instant::now();
            while !stop_s.load(Ordering::Relaxed) && !done_s.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(250));
                let elapsed = last_tick.elapsed();
                if elapsed >= Duration::from_secs(1) {
                    let now_h = hc_s.load(Ordering::Relaxed);
                    let delta = now_h.saturating_sub(last_hashes);
                    let hps = (delta as f64 / elapsed.as_secs_f64()) as u64;
                    tel_s.hashrate.store(hps, Ordering::Relaxed);
                    tel_s.total_hashes.store(now_h, Ordering::Relaxed);
                    last_hashes = now_h;
                    last_tick = Instant::now();

                    if last_log.elapsed() >= Duration::from_secs(10) {
                        last_log = Instant::now();
                        let snap = tel_s.snapshot();
                        if !tel_s.initializing_dataset.load(Ordering::Relaxed) {
                            eprintln!(
                                "[pool-miner] conn={} h={} hashrate={} H/s accepted={} rejected={} blocks={} pending={} gr best_diff={}",
                                snap.connected,
                                snap.height,
                                hps,
                                snap.accepted_shares,
                                snap.rejected_shares,
                                snap.blocks_found,
                                snap.pending_grains,
                                snap.best_difficulty
                            );
                        }
                    }
                }
            }
            tel_s.hashrate.store(0, Ordering::Relaxed);
        })
    };

    let mut req_id: u64 = 1;
    let base_backoff = config.reconnect_delay.max(Duration::from_millis(50));
    let mut backoff = base_backoff;
    let mut fatal_err: Option<String> = None;

    while !stop.load(Ordering::Relaxed) {
        telemetry.update(|s| {
            s.connected = false;
        });
        live_share_diff.store(0, Ordering::Relaxed);
        drain_stale_events(&share_rx, &priority_blocks);

        let mut ws = match connect_pool_ws(&pool_url, &stop) {
            Ok(ws) => ws,
            Err(e) => {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                telemetry.update(|s| s.last_error = Some(e.clone()));
                eprintln!("[pool-miner] {e}; retrying in {}ms...", backoff.as_millis());
                sleep_backoff_with_jitter(&stop, &mut backoff);
                continue;
            }
        };

        let hello = PoolClientMsg::Hello {
            protocol: PROTOCOL_VERSION.to_string(),
            address: config.reward_address.clone(),
            worker: worker_name.clone(),
            agent: format!("scruple/{}", env!("CARGO_PKG_VERSION")),
            reported_hps: telemetry.hashrate.load(Ordering::Relaxed),
        };
        if let Err(e) = ws.send(Message::Text(serde_json::to_string(&hello).unwrap())) {
            let _ = ws.close(None);
            telemetry.update(|s| s.last_error = Some(format!("WS Hello send failed: {e}")));
            sleep_backoff_with_jitter(&stop, &mut backoff);
            continue;
        }

        let connected_at = Instant::now();
        let mut last_rx = Instant::now();
        *worker_idle_since.lock().unwrap() = None;
        let mut welcomed = false;
        let mut sent_initial_hps_ping = false;
        let mut last_ping = Instant::now();
        let mut active_job_ids = BoundedJobIds::default();
        let mut current_mining_key: Option<(String, String, Hash32, u64, u64)> = None;
        let mut current_target_bits: u32 = 0;

        'session: while !stop.load(Ordering::Relaxed) {
            // 1. Read incoming server frames first (non-blocking 25ms) so Job cancellations and
            //    VarDiff updates take effect before flushing queued shares.
            for _ in 0..32 {
                match ws.read() {
                    Ok(Message::Text(txt)) => {
                        let parsed = match serde_json::from_str::<PoolServerMsg>(&txt) {
                            Ok(msg) => msg,
                            Err(e) => {
                                eprintln!(
                                    "[pool-miner] malformed pool frame: {}",
                                    pool_log_str(&e.to_string())
                                );
                                continue;
                            }
                        };
                        match parsed {
                            PoolServerMsg::Welcome {
                                protocol,
                                pool_name,
                                network,
                                fee_bps,
                                maturity,
                                min_payout_grains,
                                worker_id,
                                share_difficulty,
                            } => {
                                if protocol != PROTOCOL_VERSION {
                                    let err = format!(
                                        "unsupported pool protocol {:?} (expected {PROTOCOL_VERSION:?})",
                                        pool_log_str(&protocol)
                                    );
                                    telemetry.update(|s| s.last_error = Some(err.clone()));
                                    fatal_err = Some(err);
                                    break 'session;
                                }
                                let remote_net = parse_network_name(&network);
                                match (expected_net, remote_net) {
                                    (_, None) => {
                                        let err = format!(
                                            "unknown pool network {:?} in Welcome",
                                            pool_log_str(&network)
                                        );
                                        telemetry.update(|s| s.last_error = Some(err.clone()));
                                        fatal_err = Some(err);
                                        break 'session;
                                    }
                                    (Some(exp), Some(rem)) if exp != rem => {
                                        let err = format!(
                                            "pool network mismatch: pool is on {}, miner expects {}",
                                            network_name(rem),
                                            network_name(exp)
                                        );
                                        telemetry.update(|s| s.last_error = Some(err.clone()));
                                        fatal_err = Some(err);
                                        break 'session;
                                    }
                                    _ => {}
                                }
                                welcomed = true;
                                last_rx = Instant::now();
                                // Arm idle watchdog until the first valid Job is actually dispatched
                                // so a stalled pool sending only Welcome/Pong/bad-Jobs reconnects.
                                *worker_idle_since.lock().unwrap() = Some(Instant::now());
                                backoff = base_backoff;
                                live_share_diff.store(share_difficulty.max(1), Ordering::Relaxed);
                                eprintln!(
                                    "[pool-miner] connected to {} ({}, {}) worker_id={} fee={fee_bps}bps maturity={maturity} min_payout={min_payout_grains} share_diff={share_difficulty}",
                                    pool_log_str(&pool_name),
                                    pool_log_str(&network),
                                    pool_log_str(&protocol),
                                    pool_log_str(&worker_id),
                                );
                                telemetry.update(|s| {
                                    s.connected = true;
                                    s.pool_name = sanitize_pool_display_str(&pool_name, 36);
                                    s.network = sanitize_pool_display_str(&network, 16);
                                    s.fee_bps = fee_bps;
                                    s.maturity = maturity;
                                    s.min_payout_grains = min_payout_grains;
                                    s.share_difficulty = share_difficulty.max(1);
                                    s.last_error = None;
                                });
                            }
                            msg @ PoolServerMsg::Job { .. } => {
                                if !welcomed {
                                    eprintln!(
                                        "[pool-miner] ignoring Job received before Welcome handshake"
                                    );
                                    continue;
                                }
                                let clean = matches!(
                                    msg,
                                    PoolServerMsg::Job {
                                        clean_jobs: true,
                                        ..
                                    }
                                );
                                match parse_job(&msg) {
                                    Ok(job) => {
                                        last_rx = Instant::now();
                                        let diff = job.share_difficulty;
                                        let target_bits = job.header.target_bits;
                                        let height = if let PoolServerMsg::Job { height, .. } = &msg
                                        {
                                            *height
                                        } else {
                                            0
                                        };
                                        live_share_diff.store(diff.max(1), Ordering::Relaxed);
                                        current_target_bits = target_bits;
                                        telemetry.update(|s| {
                                            s.height = height;
                                            s.share_difficulty = diff.max(1);
                                            s.last_error = None;
                                        });
                                        if clean {
                                            if let Some(prev) =
                                                active_job_cancel.lock().unwrap().take()
                                            {
                                                prev.store(true, Ordering::SeqCst);
                                            }
                                            active_job_ids.clear();
                                            drain_stale_events(&share_rx, &priority_blocks);
                                            current_mining_key = None;
                                        }
                                        active_job_ids.insert(job.job_id.clone());

                                        let key = mining_key(&job);
                                        if current_mining_key.as_ref() != Some(&key) {
                                            current_mining_key = Some(key);
                                            let mut guard = active_job_cancel.lock().unwrap();
                                            if let Some(prev) = guard.take() {
                                                prev.store(true, Ordering::SeqCst);
                                            }
                                            *guard = Some(Arc::clone(&job.cancel));
                                            drop(guard);
                                            *worker_idle_since.lock().unwrap() = None;
                                            latest_job.push(job);
                                        }
                                    }
                                    Err(e) => {
                                        let e = pool_log_str(&e);
                                        eprintln!(
                                            "[pool-miner] ignoring invalid job from pool: {e}"
                                        );
                                        telemetry.update(|s| s.last_error = Some(e));
                                    }
                                }
                            }
                            PoolServerMsg::SetDifficulty { share_difficulty } => {
                                if !welcomed {
                                    continue;
                                }
                                if share_difficulty > 0 {
                                    last_rx = Instant::now();
                                    live_share_diff.store(share_difficulty, Ordering::Relaxed);
                                    telemetry.update(|s| s.share_difficulty = share_difficulty);
                                }
                            }
                            PoolServerMsg::ShareAck {
                                accepted,
                                block_found,
                                share_difficulty,
                                pending_grains,
                                paid_grains,
                                accepted_shares,
                                rejected_shares,
                                reason,
                                ..
                            } => {
                                if !welcomed {
                                    continue;
                                }
                                last_rx = Instant::now();
                                if let Some(sd) = share_difficulty.filter(|&d| d > 0) {
                                    live_share_diff.store(sd, Ordering::Relaxed);
                                }
                                if block_found {
                                    eprintln!(
                                        "[pool-miner] BLOCK FOUND BY POOL! awaiting maturity"
                                    );
                                }
                                if !accepted {
                                    eprintln!(
                                        "[pool-miner] share rejected: {}",
                                        pool_log_str(reason.as_deref().unwrap_or("unknown"))
                                    );
                                }
                                telemetry.update(|s| {
                                    if let Some(sd) = share_difficulty.filter(|&d| d > 0) {
                                        s.share_difficulty = sd;
                                    }
                                    if let Some(p) = pending_grains {
                                        s.pending_grains = p;
                                        s.has_pending_grains = true;
                                    }
                                    if let Some(pd) = paid_grains {
                                        s.paid_grains = pd;
                                        s.has_paid_grains = true;
                                    }
                                    match accepted_shares {
                                        Some(acc) => s.accepted_shares = acc,
                                        None if accepted => {
                                            s.accepted_shares = s.accepted_shares.saturating_add(1)
                                        }
                                        None => {}
                                    }
                                    match rejected_shares {
                                        Some(rej) => s.rejected_shares = rej,
                                        None if !accepted => {
                                            s.rejected_shares = s.rejected_shares.saturating_add(1)
                                        }
                                        None => {}
                                    }
                                    if block_found {
                                        s.blocks_found = s.blocks_found.saturating_add(1);
                                    }
                                    if !accepted {
                                        s.last_error = reason
                                            .as_deref()
                                            .map(|r| sanitize_pool_display_str(r, 160));
                                    }
                                });
                            }
                            PoolServerMsg::Pong {
                                pool_hps,
                                workers,
                                pending_grains,
                                ..
                            } => {
                                if !welcomed {
                                    continue;
                                }
                                last_rx = Instant::now();
                                telemetry.update(|s| {
                                    if let Some(hps) = pool_hps {
                                        s.pool_hps = hps;
                                    }
                                    if let Some(w) = workers {
                                        s.pool_workers = w;
                                    }
                                    if let Some(p) = pending_grains {
                                        s.pending_grains = p;
                                        s.has_pending_grains = true;
                                    }
                                });
                            }
                            PoolServerMsg::Error { code, message } => {
                                eprintln!("{}", format_pool_server_error_log(&code, &message));
                                telemetry.update(|s| {
                                    s.last_error = Some(sanitize_pool_display_str(
                                        &format!("{code}: {message}"),
                                        160,
                                    ));
                                });
                            }
                        }
                    }
                    Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => {
                        // `tungstenite` automatically queues Pong replies on Ping; flush when needed,
                        // but do NOT reset `last_rx` so transport keepalives cannot mask a stalled pool.
                        let _ = ws.flush();
                    }
                    Ok(Message::Close(_)) => {
                        telemetry.update(|s| s.last_error = Some("pool closed connection".into()));
                        break 'session;
                    }
                    Ok(_) => {}
                    Err(ref e) if is_would_block_ws(e) => break,
                    Err(e) => {
                        telemetry.update(|s| s.last_error = Some(format!("WS read error: {e}")));
                        break 'session;
                    }
                }
            }

            if !welcomed && connected_at.elapsed() >= WELCOME_TIMEOUT {
                telemetry.update(|s| s.last_error = Some("Welcome handshake timed out".into()));
                break 'session;
            }
            if last_rx.elapsed() >= IDLE_READ_TIMEOUT {
                telemetry
                    .update(|s| s.last_error = Some("pool connection timed out (idle)".into()));
                break 'session;
            }
            if worker_idle_since
                .lock()
                .unwrap()
                .is_some_and(|since| since.elapsed() >= WORKER_IDLE_RECONNECT_TIMEOUT)
            {
                telemetry.update(|s| {
                    s.last_error =
                        Some("pool worker idle after nonce exhaustion; reconnecting".into());
                });
                break 'session;
            }

            // 2. Fast-track any full block solutions before ordinary pool shares.
            loop {
                let maybe_block = priority_blocks.lock().unwrap().pop_front();
                let Some(ev) = maybe_block else {
                    break;
                };
                if !active_job_ids.contains(&ev.job_id) {
                    continue;
                }
                let diff = hash_difficulty_approx(&ev.hit.hash);
                eprintln!(
                    "[pool-miner] submitting BLOCK CANDIDATE job={} diff≈{} nonce={} hash={}..",
                    pool_log_str(&ev.job_id),
                    diff,
                    ev.hit.nonce,
                    hex::encode(&ev.hit.hash[..6])
                );
                let submit = PoolClientMsg::Submit {
                    req_id,
                    job_id: ev.job_id,
                    nonce: ev.hit.nonce,
                    hash_hex: hex::encode(ev.hit.hash),
                    reported_hps: telemetry.hashrate.load(Ordering::Relaxed),
                };
                req_id = req_id.wrapping_add(1);
                if let Err(e) = ws.send(Message::Text(serde_json::to_string(&submit).unwrap())) {
                    telemetry.update(|s| s.last_error = Some(format!("WS submit failed: {e}")));
                    break 'session;
                }
            }

            // 3. Drain up to 8 qualified non-stale shares per tick; skipped stale/low-diff shares
            //    do NOT consume the per-tick budget.
            let mut sent_this_tick: usize = 0;
            while sent_this_tick < 8 {
                let Ok(ev) = share_rx.try_recv() else {
                    break;
                };
                if !active_job_ids.contains(&ev.job_id) {
                    continue;
                }
                let cur_d = live_share_diff.load(Ordering::Relaxed);
                if cur_d >= 16 && current_target_bits != 0 {
                    if let Ok(min_grace_target) =
                        effective_share_target((cur_d / 4).max(1), current_target_bits)
                    {
                        if U256::from_be_bytes(&ev.hit.hash) > min_grace_target {
                            continue;
                        }
                    }
                }
                let diff = hash_difficulty_approx(&ev.hit.hash);
                eprintln!(
                    "[pool-miner] submitting share job={} diff≈{} nonce={} hash={}..",
                    pool_log_str(&ev.job_id),
                    diff,
                    ev.hit.nonce,
                    hex::encode(&ev.hit.hash[..6])
                );
                let submit = PoolClientMsg::Submit {
                    req_id,
                    job_id: ev.job_id,
                    nonce: ev.hit.nonce,
                    hash_hex: hex::encode(ev.hit.hash),
                    reported_hps: telemetry.hashrate.load(Ordering::Relaxed),
                };
                req_id = req_id.wrapping_add(1);
                sent_this_tick += 1;
                if let Err(e) = ws.send(Message::Text(serde_json::to_string(&submit).unwrap())) {
                    telemetry.update(|s| s.last_error = Some(format!("WS submit failed: {e}")));
                    break 'session;
                }
            }

            // 4. Send an early Ping once hashrate is non-zero (after 3s and dataset init),
            //    then keepalive Pings every 15s so pools learn worker hashrate promptly.
            let reported_hps = telemetry.hashrate.load(Ordering::Relaxed);
            let init_ds = telemetry.initializing_dataset.load(Ordering::Relaxed);
            let ping_due = should_send_ping(
                welcomed,
                sent_initial_hps_ping,
                connected_at.elapsed(),
                last_ping.elapsed(),
                reported_hps,
                init_ds,
            );
            if ping_due {
                if reported_hps > 0 && !init_ds {
                    sent_initial_hps_ping = true;
                }
                last_ping = Instant::now();
                let ping = PoolClientMsg::Ping {
                    ts: now_unix_secs(),
                    reported_hps,
                };
                if let Err(e) = ws.send(Message::Text(serde_json::to_string(&ping).unwrap())) {
                    telemetry.update(|s| s.last_error = Some(format!("WS ping failed: {e}")));
                    break 'session;
                }
            }
        }

        // Pause hashing while disconnected before attempting reconnect, and discard stale shares.
        if let Some(prev) = active_job_cancel.lock().unwrap().take() {
            prev.store(true, Ordering::SeqCst);
        }
        live_share_diff.store(0, Ordering::Relaxed);
        drain_stale_events(&share_rx, &priority_blocks);
        let _ = ws.close(None);
        telemetry.update(|s| s.connected = false);

        if fatal_err.is_some() || stop.load(Ordering::Relaxed) {
            break;
        }
        sleep_backoff_with_jitter(&stop, &mut backoff);
    }

    if let Some(prev) = active_job_cancel.lock().unwrap().take() {
        prev.store(true, Ordering::SeqCst);
    }
    miner_done.store(true, Ordering::SeqCst);
    telemetry.update(|s| s.connected = false);
    latest_job.close();
    let _ = worker_thread.join();
    let _ = sampler_thread.join();

    if let Some(err) = fatal_err {
        return Err(err);
    }

    let snap = telemetry.snapshot();
    Ok(PoolMineStats {
        total_hashes: telemetry.total_hashes.load(Ordering::Relaxed),
        accepted_shares: snap.accepted_shares,
        rejected_shares: snap.rejected_shares,
        blocks_found: snap.blocks_found,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc::TrySendError;

    use crate::params::{Network, NetworkParams};
    use crate::pow::genesis_randomx_seed;

    #[test]
    fn validate_pool_url_and_plaintext_warning() {
        assert_eq!(
            validate_pool_url("  wss://pool.example.com:8443/ws  ").unwrap(),
            "wss://pool.example.com:8443/ws"
        );
        assert_eq!(
            validate_pool_url("ws://127.0.0.1:8334/ws").unwrap(),
            "ws://127.0.0.1:8334/ws"
        );
        assert!(validate_pool_url("wss://[::1]:8334/ws").is_ok());
        assert!(validate_pool_url("").is_err());
        assert!(validate_pool_url("ws://").is_err());
        assert!(validate_pool_url("wss://").is_err());
        assert!(validate_pool_url("wss://pool.example/ws with space").is_err());
        assert!(validate_pool_url("wss://pöol.example/ws").is_err());
        assert!(validate_pool_url("https://pool.example/ws").is_err());

        assert!(!is_unencrypted_remote_pool_url("wss://pool.example/ws"));
        assert!(!is_unencrypted_remote_pool_url("ws://127.0.0.1:8334/ws"));
        assert!(!is_unencrypted_remote_pool_url("ws://localhost:8334/ws"));
        assert!(!is_unencrypted_remote_pool_url("ws://[::1]:8334/ws"));
        assert!(is_unencrypted_remote_pool_url("ws://pool.example:8334/ws"));
    }

    #[test]
    fn server_messages_tolerate_omitted_optional_accounting_fields() {
        let welcome: PoolServerMsg = serde_json::from_str(
            r#"{"type":"welcome","protocol":"scruple-pool-v1","network":"mainnet","share_difficulty":8}"#,
        )
        .unwrap();
        match welcome {
            PoolServerMsg::Welcome {
                pool_name,
                fee_bps,
                maturity,
                min_payout_grains,
                worker_id,
                share_difficulty,
                ..
            } => {
                assert_eq!(pool_name, "");
                assert_eq!(fee_bps, 0);
                assert_eq!(maturity, 0);
                assert_eq!(min_payout_grains, 0);
                assert_eq!(worker_id, "");
                assert_eq!(share_difficulty, 8);
            }
            _ => panic!("expected Welcome"),
        }

        let ack: PoolServerMsg =
            serde_json::from_str(r#"{"type":"share_ack","req_id":7,"accepted":true}"#).unwrap();
        assert_eq!(
            ack,
            PoolServerMsg::ShareAck {
                req_id: 7,
                accepted: true,
                block_found: false,
                share_difficulty: None,
                pending_grains: None,
                paid_grains: None,
                accepted_shares: None,
                rejected_shares: None,
                reason: None,
            }
        );

        let pong: PoolServerMsg = serde_json::from_str(r#"{"type":"pong","ts":42}"#).unwrap();
        assert_eq!(
            pong,
            PoolServerMsg::Pong {
                ts: 42,
                pool_hps: None,
                workers: None,
                pending_grains: None,
            }
        );

        let set_diff: PoolServerMsg =
            serde_json::from_str(r#"{"type":"set_difficulty","share_difficulty":512}"#).unwrap();
        assert_eq!(
            set_diff,
            PoolServerMsg::SetDifficulty {
                share_difficulty: 512
            }
        );
    }

    #[test]
    fn parse_job_enforces_normative_share_difficulty_and_target_consistency() {
        let params = NetworkParams::for_network(Network::Devnet);
        let seed = genesis_randomx_seed(&params);
        let hdr = BlockHeader {
            version: 1,
            prev_hash: [0x11; 32],
            merkle_root: [0x22; 32],
            timestamp: 1_796_256_000,
            target_bits: params.initial_target_bits,
            nonce: 0,
        };
        let hdr_hex = hex::encode(hdr.to_bytes());
        let seed_hex = hex::encode(seed);

        let mismatched_bits = PoolServerMsg::Job {
            job_id: "j1".into(),
            height: 1,
            header_hex: hdr_hex.clone(),
            seed_hash: seed_hex.clone(),
            network_target_bits: Some(params.initial_target_bits ^ 1),
            share_target_hex: String::new(),
            share_difficulty: 4,
            nonce_start: 10,
            nonce_end: 20,
            clean_jobs: true,
        };
        assert!(parse_job(&mismatched_bits).is_err());

        let bad_range = PoolServerMsg::Job {
            job_id: "j1".into(),
            height: 1,
            header_hex: hdr_hex.clone(),
            seed_hash: seed_hex.clone(),
            network_target_bits: None,
            share_target_hex: String::new(),
            share_difficulty: 4,
            nonce_start: 30,
            nonce_end: 20,
            clean_jobs: true,
        };
        assert!(parse_job(&bad_range).is_err());

        // Advisory `share_target_hex` disagreeing with normative `share_difficulty` must fail.
        let wrong_target = effective_share_target(16, hdr.target_bits).unwrap();
        let mismatched_target = PoolServerMsg::Job {
            job_id: "j2".into(),
            height: 1,
            header_hex: hdr_hex.clone(),
            seed_hash: seed_hex.clone(),
            network_target_bits: Some(hdr.target_bits),
            share_target_hex: hex::encode(wrong_target.to_be_bytes()),
            share_difficulty: 1,
            nonce_start: 1u64 << 40,
            nonce_end: (1u64 << 40) + 15,
            clean_jobs: true,
        };
        assert!(parse_job(&mismatched_target).is_err());

        // Consistent advisory `share_target_hex` and omitted `share_target_hex` both resolve to
        // `effective_share_target(share_difficulty, header.target_bits)`.
        let expected_target = effective_share_target(16, hdr.target_bits).unwrap();
        let consistent_msg = PoolServerMsg::Job {
            job_id: "j3".into(),
            height: 1,
            header_hex: hdr_hex.clone(),
            seed_hash: seed_hex.clone(),
            network_target_bits: Some(hdr.target_bits),
            share_target_hex: hex::encode(expected_target.to_be_bytes()),
            share_difficulty: 16,
            nonce_start: 1u64 << 40,
            nonce_end: (1u64 << 40) + 15,
            clean_jobs: true,
        };
        let parsed = parse_job(&consistent_msg).unwrap();
        assert_eq!(parsed.share_target, expected_target);
        assert_eq!(parsed.share_difficulty, 16);

        let omitted_hex_msg = PoolServerMsg::Job {
            job_id: "j4".into(),
            height: 1,
            header_hex: hdr_hex,
            seed_hash: seed_hex,
            network_target_bits: None,
            share_target_hex: String::new(),
            share_difficulty: 16,
            nonce_start: 1u64 << 40,
            nonce_end: (1u64 << 40) + 15,
            clean_jobs: true,
        };
        let parsed_omitted = parse_job(&omitted_hex_msg).unwrap();
        assert_eq!(parsed_omitted.share_target, expected_target);
        assert_eq!(parsed_omitted.share_difficulty, 16);

        // A refresh that keeps the same template/seed/nonce slice but issues a new job_id
        // must change the worker key so the worker switches its share job_id too.
        let mut refreshed_msg = omitted_hex_msg.clone();
        if let PoolServerMsg::Job { job_id, .. } = &mut refreshed_msg {
            *job_id = "j5".into();
        }
        let refreshed = parse_job(&refreshed_msg).unwrap();
        assert_ne!(mining_key(&parsed_omitted), mining_key(&refreshed));
    }

    #[test]
    fn pool_protocol_roundtrip_and_share_range_mining() {
        let client_msg = PoolClientMsg::Hello {
            protocol: PROTOCOL_VERSION.into(),
            address: "xsl1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqp9f5qf".into(),
            worker: "rig-1".into(),
            agent: "scruple/test".into(),
            reported_hps: 1200,
        };
        let encoded = serde_json::to_string(&client_msg).unwrap();
        let decoded: PoolClientMsg = serde_json::from_str(&encoded).unwrap();
        assert_eq!(client_msg, decoded);

        let params = NetworkParams::for_network(Network::Devnet);
        let seed = genesis_randomx_seed(&params);
        let header = BlockHeader {
            version: 1,
            prev_hash: [0x11; 32],
            merkle_root: [0x22; 32],
            timestamp: 1_796_256_000,
            target_bits: params.initial_target_bits,
            nonce: 0,
        };
        let share_target = effective_share_target(2, params.initial_target_bits).unwrap();
        let mut miner = RandomXMiner::new(RandomXMode::Light);
        let cancel = Arc::new(AtomicBool::new(false));
        let counter = Arc::new(AtomicU64::new(0));
        let (tx, rx) = mpsc::channel();
        let slice_start = 1u64 << 40;
        let slice_end = slice_start + 31;
        miner
            .mine_pool_range(
                seed,
                header,
                slice_start,
                slice_end,
                share_target,
                2,
                cancel,
                counter.clone(),
                None,
                tx,
            )
            .unwrap();
        assert_eq!(counter.load(Ordering::Relaxed), 32);
        for hit in rx.try_iter() {
            assert!(hit.nonce >= slice_start && hit.nonce <= slice_end);
            assert!(U256::from_be_bytes(&hit.hash) <= share_target);
        }
    }

    #[test]
    fn dynamic_share_difficulty_tightens_live_without_restart() {
        let params = NetworkParams::for_network(Network::Devnet);
        let seed = genesis_randomx_seed(&params);
        let header = BlockHeader {
            version: 1,
            prev_hash: [0x33; 32],
            merkle_root: [0x44; 32],
            timestamp: 1_796_256_100,
            target_bits: params.initial_target_bits,
            nonce: 0,
        };
        let mut miner = RandomXMiner::new(RandomXMode::Light);
        let cancel = Arc::new(AtomicBool::new(false));
        let counter = Arc::new(AtomicU64::new(0));
        let live_diff = Arc::new(AtomicU64::new(100_000));
        let init_target = effective_share_target(100_000, params.initial_target_bits).unwrap();
        let (tx, rx) = mpsc::channel();
        miner
            .mine_pool_range_dynamic(
                seed,
                header,
                1u64 << 40,
                (1u64 << 40) + 19,
                init_target,
                1,
                cancel,
                counter.clone(),
                None,
                Some(Arc::clone(&live_diff)),
                tx,
            )
            .unwrap();
        assert_eq!(counter.load(Ordering::Relaxed), 20);
        for hit in rx.try_iter() {
            assert!(U256::from_be_bytes(&hit.hash) <= init_target);
        }

        // Verify next_backoff doubles safely with MAX_BACKOFF ceiling.
        assert_eq!(
            next_backoff(Duration::from_secs(2), MAX_BACKOFF),
            Duration::from_secs(4)
        );
        assert_eq!(
            next_backoff(Duration::from_secs(20), MAX_BACKOFF),
            MAX_BACKOFF
        );
    }

    #[test]
    fn stale_share_channel_drain_and_sync_capacity_bound() {
        let (tx, rx) = mpsc::sync_channel::<WorkerShareEvent>(2);
        let prio = Arc::new(Mutex::new(VecDeque::new()));
        let hit = PoolShareHit {
            nonce: 1,
            hash: [0xff; 32],
        };
        tx.try_send(WorkerShareEvent {
            job_id: "old".into(),
            hit,
        })
        .unwrap();
        tx.try_send(WorkerShareEvent {
            job_id: "old".into(),
            hit,
        })
        .unwrap();
        assert!(matches!(
            tx.try_send(WorkerShareEvent {
                job_id: "overflow".into(),
                hit
            }),
            Err(TrySendError::Full(_))
        ));
        prio.lock().unwrap().push_back(WorkerShareEvent {
            job_id: "old".into(),
            hit,
        });
        drain_stale_events(&rx, &prio);
        assert!(prio.lock().unwrap().is_empty());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn mock_ws_pool_exercises_handshake_vardiff_clean_jobs_reconnect_and_shutdown() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let ws_url = format!("ws://{addr}/ws");

        let params = NetworkParams::for_network(Network::Devnet);
        let seed_hex = hex::encode(genesis_randomx_seed(&params));
        let hdr = BlockHeader {
            version: 1,
            prev_hash: [0x55; 32],
            merkle_root: [0x66; 32],
            timestamp: 1_796_256_200,
            target_bits: params.initial_target_bits,
            nonce: 0,
        };
        let hdr_hex = hex::encode(hdr.to_bytes());
        let (dx_v, dx_h, _) = parse_address_for_network(
            "xsl1:0101010101010101010101010101010101010101010101010101010101010101",
            Network::Devnet,
        )
        .unwrap();
        let test_addr = crate::crypto::format_address_bech32m(Network::Devnet, dx_v, &dx_h);

        let submitted_jobs = Arc::new(Mutex::new(Vec::<(usize, String)>::new()));
        let submitted_c = Arc::clone(&submitted_jobs);
        let server_handle = thread::spawn(move || {
            // Connection 0: drop immediately before sending Welcome to exercise pre-Welcome reconnect.
            {
                let (tcp0, _) = listener.accept().unwrap();
                let mut ws0 = tungstenite::accept(tcp0).unwrap();
                let _ = ws0.read();
                let _ = ws0.close(None);
            }

            // Connection 1: full session: Welcome -> Job j1 -> ShareAck -> SetDifficulty -> clean_jobs j2 -> Submit -> disconnect
            let (tcp1, _) = listener.accept().unwrap();
            tcp1.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut ws1 = tungstenite::accept(tcp1).unwrap();
            let hello_txt = match ws1.read().unwrap() {
                Message::Text(t) => t,
                other => panic!("expected Hello text, got {other:?}"),
            };
            let hello: PoolClientMsg = serde_json::from_str(&hello_txt).unwrap();
            assert!(matches!(hello, PoolClientMsg::Hello { .. }));

            ws1.send(Message::Text(
                serde_json::to_string(&PoolServerMsg::Welcome {
                    protocol: PROTOCOL_VERSION.into(),
                    pool_name: "Mock Pool".into(),
                    network: "devnet".into(),
                    fee_bps: 100,
                    maturity: 2,
                    min_payout_grains: 50_000,
                    worker_id: "w-mock-1".into(),
                    share_difficulty: 1,
                })
                .unwrap(),
            ))
            .unwrap();

            ws1.send(Message::Text(
                serde_json::to_string(&PoolServerMsg::Job {
                    job_id: "j1".into(),
                    height: 10,
                    header_hex: hdr_hex.clone(),
                    seed_hash: seed_hex.clone(),
                    network_target_bits: Some(params.initial_target_bits),
                    share_target_hex: String::new(),
                    share_difficulty: 1,
                    nonce_start: 1,
                    nonce_end: 100_000,
                    clean_jobs: true,
                })
                .unwrap(),
            ))
            .unwrap();

            // Receive at least 1 Submit for j1, ack it, tighten difficulty, and send clean_jobs=true j2.
            let mut got_j1_share = false;
            while let Ok(msg) = ws1.read() {
                if let Message::Text(t) = msg {
                    if let Ok(PoolClientMsg::Submit { req_id, job_id, .. }) =
                        serde_json::from_str(&t)
                    {
                        submitted_c.lock().unwrap().push((1, job_id.clone()));
                        assert_eq!(job_id, "j1");
                        got_j1_share = true;
                        ws1.send(Message::Text(
                            serde_json::to_string(&PoolServerMsg::ShareAck {
                                req_id,
                                accepted: true,
                                block_found: false,
                                share_difficulty: Some(2),
                                pending_grains: Some(12_345),
                                paid_grains: Some(0),
                                accepted_shares: Some(1),
                                rejected_shares: Some(0),
                                reason: None,
                            })
                            .unwrap(),
                        ))
                        .unwrap();
                        ws1.send(Message::Text(
                            serde_json::to_string(&PoolServerMsg::SetDifficulty {
                                share_difficulty: 4,
                            })
                            .unwrap(),
                        ))
                        .unwrap();
                        break;
                    }
                }
            }
            assert!(got_j1_share);

            let mut hdr2 = hdr.clone();
            hdr2.timestamp += 1;
            ws1.send(Message::Text(
                serde_json::to_string(&PoolServerMsg::Job {
                    job_id: "j2".into(),
                    height: 11,
                    header_hex: hex::encode(hdr2.to_bytes()),
                    seed_hash: seed_hex.clone(),
                    network_target_bits: Some(params.initial_target_bits),
                    share_target_hex: String::new(),
                    share_difficulty: 1,
                    nonce_start: 10_000_000,
                    nonce_end: 20_000_000,
                    clean_jobs: true,
                })
                .unwrap(),
            ))
            .unwrap();

            while let Ok(msg) = ws1.read() {
                if let Message::Text(t) = msg {
                    if let Ok(PoolClientMsg::Submit { req_id, job_id, .. }) =
                        serde_json::from_str(&t)
                    {
                        submitted_c.lock().unwrap().push((1, job_id.clone()));
                        if job_id == "j2" {
                            ws1.send(Message::Text(
                                serde_json::to_string(&PoolServerMsg::ShareAck {
                                    req_id,
                                    accepted: true,
                                    block_found: false,
                                    share_difficulty: None,
                                    pending_grains: None,
                                    paid_grains: None,
                                    accepted_shares: None,
                                    rejected_shares: None,
                                    reason: None,
                                })
                                .unwrap(),
                            ))
                            .unwrap();
                            // Close conn 1 to verify conn 2 does NOT receive leftover j1/j2 shares!
                            let _ = ws1.close(None);
                            break;
                        }
                    }
                }
            }

            // Connection 2: wait briefly after Hello before sending Job j3; any Submit before j3
            // would be a stale-share leak bug.
            let (tcp2, _) = listener.accept().unwrap();
            tcp2.set_read_timeout(Some(Duration::from_millis(250)))
                .unwrap();
            let mut ws2 = tungstenite::accept(tcp2).unwrap();
            let _ = ws2.read(); // Hello
            ws2.send(Message::Text(
                serde_json::to_string(&PoolServerMsg::Welcome {
                    protocol: PROTOCOL_VERSION.into(),
                    pool_name: "Mock Pool".into(),
                    network: "devnet".into(),
                    fee_bps: 100,
                    maturity: 2,
                    min_payout_grains: 50_000,
                    worker_id: "w-mock-2".into(),
                    share_difficulty: 1,
                })
                .unwrap(),
            ))
            .unwrap();
            // Drain 150ms before issuing j3: nothing stale may arrive.
            if let Ok(Message::Text(unexpected)) = ws2.read() {
                if let Ok(PoolClientMsg::Submit { job_id, .. }) = serde_json::from_str(&unexpected)
                {
                    panic!("stale share leaked across reconnect for job {job_id}");
                }
            }
            let _ = ws2.close(None);
        });

        let stop = Arc::new(AtomicBool::new(false));
        let tel = Arc::new(PoolLiveTelemetry::new(ws_url.clone()));
        let mut cfg = PoolMineConfig::new(ws_url, test_addr, "mock-rig", 1, false)
            .with_network(Network::Devnet);
        cfg.reconnect_delay = Duration::from_millis(60);

        let tel_watch = Arc::clone(&tel);
        let stop_watch = Arc::clone(&stop);
        let stopper = thread::spawn(move || {
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(12) {
                let s = tel_watch.snapshot();
                if s.height >= 11 && s.accepted_shares >= 2 {
                    thread::sleep(Duration::from_millis(220));
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
            stop_watch.store(true, Ordering::SeqCst);
        });

        let stats =
            run_pool_miner_with_telemetry(&cfg, Arc::clone(&stop), Arc::clone(&tel)).unwrap();
        let _ = stopper.join();
        server_handle.join().unwrap();

        assert!(stats.accepted_shares >= 2);
        let subs = submitted_jobs.lock().unwrap();
        assert!(subs.iter().any(|(c, j)| *c == 1 && j == "j1"));
        assert!(subs.iter().any(|(c, j)| *c == 1 && j == "j2"));
    }

    #[test]
    fn welcome_network_mismatch_fails_cleanly_without_hanging() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let ws_url = format!("ws://{addr}/ws");
        let (dx_v, dx_h, _) = parse_address_for_network(
            "xsl1:0101010101010101010101010101010101010101010101010101010101010101",
            Network::Mainnet,
        )
        .unwrap();
        let mainnet_addr = crate::crypto::format_address_bech32m(Network::Mainnet, dx_v, &dx_h);

        thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let mut ws = tungstenite::accept(tcp).unwrap();
            let _ = ws.read();
            ws.send(Message::Text(
                serde_json::to_string(&PoolServerMsg::Welcome {
                    protocol: PROTOCOL_VERSION.into(),
                    pool_name: "Testnet Pool".into(),
                    network: "testnet".into(),
                    fee_bps: 0,
                    maturity: 6,
                    min_payout_grains: 0,
                    worker_id: "w-1".into(),
                    share_difficulty: 1,
                })
                .unwrap(),
            ))
            .unwrap();
        });

        let mut cfg = PoolMineConfig::new(ws_url, mainnet_addr, "rig", 1, false)
            .with_network(Network::Mainnet);
        cfg.reconnect_delay = Duration::from_millis(50);
        let stop = Arc::new(AtomicBool::new(false));
        let err = run_pool_miner(&cfg, stop).unwrap_err();
        assert!(err.contains("network mismatch"), "unexpected error: {err}");
    }

    #[test]
    fn derive_pool_http_endpoint_handles_ws_subpaths_and_ipv6() {
        assert_eq!(
            derive_pool_http_endpoint("wss://pool.mycelium.social/ws").unwrap(),
            (true, "pool.mycelium.social".into(), 443, String::new())
        );
        assert_eq!(
            derive_pool_http_endpoint("ws://127.0.0.1:8334/custom/ws/pool?x=1").unwrap(),
            (false, "127.0.0.1".into(), 8334, "/custom".into())
        );
        assert_eq!(
            derive_pool_http_endpoint("wss://[::1]:9443/ws").unwrap(),
            (true, "::1".into(), 9443, String::new())
        );
    }

    #[test]
    fn fetch_pool_rest_overview_parses_stats_chunked_miner_and_bech32m_fallback() {
        use std::net::TcpListener;

        let hash = [0x42u8; 32];
        let legacy_addr = crate::crypto::format_address(1, &hash);
        let bech32m_addr = crate::crypto::format_address_bech32m(Network::Mainnet, 1, &hash);
        let expected_bech_seg = pct_encode_path_segment(&bech32m_addr);
        let expected_leg_seg = pct_encode_path_segment(&legacy_addr);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = thread::spawn(move || {
            for stream_res in listener.incoming().take(5) {
                let mut stream = stream_res.unwrap();
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap();
                let req_txt = String::from_utf8_lossy(&req_buf[..n]);
                let path = req_txt
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");

                let (body, chunked) = if path == "/api/v1/stats" {
                    (
                        serde_json::json!({
                            "pool_name": "Test Pool",
                            "network": "mainnet",
                            "fee_bps": 100,
                            "coinbase_maturity": 24,
                            "min_payout_grains": 10_000_000u64,
                            "height": 740,
                            "network_target_bits": "0x1e0fffff",
                            "active_workers": 2,
                            "unique_miners_connected": 2,
                            "pool_hashrate_hps": 1800,
                            "pool_hashrate_1h_hps": 1750,
                            "uptime_secs": 3600,
                            "round_shares": 42,
                            "pool_round_shares": 120,
                            "current_effort_pct": 84.5,
                            "expected_block_eta_secs": 600,
                            "pool_network_share_pct": 12.5,
                            "blocks_found": 3,
                            "blocks_confirmed": 2,
                            "total_paid_grains": 198_000_000u64,
                            "client_agents": [
                                { "agent": "scruple-gui/0.0.5", "workers": 1, "hashrate_hps": 1690, "best_difficulty": 4096 }
                            ],
                            "high_scores": [
                                { "rank": 1, "best_difficulty": 4096, "agent": "scruple-gui/0.0.5", "timestamp": 1796700000u64 }
                            ],
                            "hashrate_history": [
                                { "timestamp": 1796699940u64, "hashrate_hps": 1700, "active_workers": 2 },
                                { "timestamp": 1796700000u64, "hashrate_hps": 1800, "active_workers": 2 }
                            ],
                            "active_worker_list": []
                        })
                        .to_string(),
                        false,
                    )
                } else if path == format!("/api/v1/miner/{expected_leg_seg}") {
                    (
                        serde_json::json!({
                            "found": false,
                            "account": {},
                            "active_workers": []
                        })
                        .to_string(),
                        false,
                    )
                } else if path == format!("/api/v1/miner/{expected_bech_seg}") {
                    let b = serde_json::json!({
                        "found": true,
                        "account": {
                            "address": bech32m_addr,
                            "pending_grains": 1_500_000u64,
                            "paid_grains": 99_000_000u64,
                            "accepted_shares": 15,
                            "rejected_shares": 0,
                            "best_difficulty": 4096,
                            "blocks_found": 1
                        },
                        "estimated_pplns_share_pct": 48.2,
                        "estimated_next_block_grains": 47_718_000u64,
                        "active_workers": [
                            { "worker_id": "w2", "address_short": "xsl1p..", "worker_name": "desktop", "agent": "scruple-gui/0.0.5", "reported_hps": 1690, "share_difficulty": 8192, "best_difficulty": 4096, "connected_secs": 320 }
                        ]
                    })
                    .to_string();
                    (b, true)
                } else if path == "/api/v1/blocks" {
                    (
                        serde_json::json!([
                            { "height": 739, "hash_hex": "aa", "reward_grains": 100_000_000u64, "fee_grains": 1_000_000u64, "timestamp": 1796699800u64, "status": "confirmed", "settled": true, "effort_pct": 92.4 }
                        ])
                        .to_string(),
                        false,
                    )
                } else if path == "/api/v1/payouts" {
                    (
                        serde_json::json!([
                            { "id": 1, "txid_hex": "bb", "total_grains": 99_000_000u64, "fee_paid_grains": 452u64, "recipients": [], "recipient_count": 3, "timestamp": 1796699900u64 }
                        ])
                        .to_string(),
                        false,
                    )
                } else {
                    ("{}".into(), false)
                };

                let resp = if chunked {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                        body.len()
                    )
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                stream.write_all(resp.as_bytes()).unwrap();
            }
        });

        let overview = fetch_pool_rest_overview(
            &format!("ws://{addr}/ws"),
            Some(&legacy_addr),
            Network::Mainnet,
        )
        .unwrap();
        assert_eq!(overview.pool_name, "Test Pool");
        assert_eq!(overview.pool_hashrate_hps, 1800);
        assert_eq!(overview.pool_hashrate_1h_hps, 1750);
        assert!((overview.current_effort_pct - 84.5).abs() < 0.01);
        assert_eq!(overview.active_workers, 2);
        assert_eq!(overview.client_agents.len(), 1);
        assert_eq!(overview.high_scores.len(), 1);
        assert_eq!(overview.hashrate_history.len(), 2);
        assert!(overview.miner_found);
        assert_eq!(overview.estimated_next_block_grains, 47_718_000);
        let acct = overview.miner_account.unwrap();
        assert_eq!(acct.pending_grains, 1_500_000);
        assert_eq!(acct.paid_grains, 99_000_000);
        assert_eq!(overview.miner_workers.len(), 1);
        assert_eq!(overview.miner_workers[0].worker_name, "desktop");
        assert_eq!(overview.miner_workers[0].agent, "scruple-gui/0.0.5");
        assert_eq!(overview.recent_blocks.len(), 1);
        assert_eq!(overview.recent_payouts.len(), 1);
        assert_eq!(overview.recent_payouts[0].recipient_count, 3);
        srv.join().unwrap();
    }

    #[test]
    fn rest_stats_deserializes_minimal_legacy_json() {
        let min: RestStatsPayload =
            serde_json::from_str(r#"{"pool_name":"Legacy","height":12}"#).unwrap();
        assert_eq!(min.pool_name, "Legacy");
        assert_eq!(min.height, 12);
        assert!(min.client_agents.is_empty());
        assert!(min.hashrate_history.is_empty());
    }

    #[test]
    fn job_sent_before_welcome_is_ignored_until_handshake_validates() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let ws_url = format!("ws://{addr}/ws");
        let params = NetworkParams::for_network(Network::Devnet);
        let seed_hex = hex::encode(genesis_randomx_seed(&params));
        let hdr = BlockHeader {
            version: 1,
            prev_hash: [0x77; 32],
            merkle_root: [0x88; 32],
            timestamp: 1_796_256_300,
            target_bits: params.initial_target_bits,
            nonce: 0,
        };
        let hdr_hex = hex::encode(hdr.to_bytes());
        let (dx_v, dx_h, _) = parse_address_for_network(
            "xsl1:0101010101010101010101010101010101010101010101010101010101010101",
            Network::Devnet,
        )
        .unwrap();
        let devnet_addr = crate::crypto::format_address_bech32m(Network::Devnet, dx_v, &dx_h);

        let leaked_submit = Arc::new(AtomicBool::new(false));
        let leaked_c = Arc::clone(&leaked_submit);
        let server = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            let mut ws = tungstenite::accept(tcp).unwrap();
            let _ = ws.read(); // Hello

            // Send a Job BEFORE Welcome — client must ignore it and not hash/submit.
            ws.send(Message::Text(
                serde_json::to_string(&PoolServerMsg::Job {
                    job_id: "pre-welcome".into(),
                    height: 1,
                    header_hex: hdr_hex,
                    seed_hash: seed_hex,
                    network_target_bits: Some(params.initial_target_bits),
                    share_target_hex: String::new(),
                    share_difficulty: 1,
                    nonce_start: 1,
                    nonce_end: 100_000,
                    clean_jobs: true,
                })
                .unwrap(),
            ))
            .unwrap();

            if let Ok(Message::Text(txt)) = ws.read() {
                if matches!(serde_json::from_str(&txt), Ok(PoolClientMsg::Submit { .. })) {
                    leaked_c.store(true, Ordering::SeqCst);
                }
            }

            // Now send a mismatched Welcome so the miner terminates cleanly.
            let _ = ws.send(Message::Text(
                serde_json::to_string(&PoolServerMsg::Welcome {
                    protocol: PROTOCOL_VERSION.into(),
                    pool_name: "Wrong Net Pool".into(),
                    network: "mainnet".into(),
                    fee_bps: 0,
                    maturity: 24,
                    min_payout_grains: 0,
                    worker_id: "w-1".into(),
                    share_difficulty: 1,
                })
                .unwrap(),
            ));
        });

        let mut cfg =
            PoolMineConfig::new(ws_url, devnet_addr, "rig", 1, false).with_network(Network::Devnet);
        cfg.reconnect_delay = Duration::from_millis(50);
        let stop = Arc::new(AtomicBool::new(false));
        let err = run_pool_miner(&cfg, stop).unwrap_err();
        server.join().unwrap();
        assert!(err.contains("network mismatch"), "unexpected error: {err}");
        assert!(
            !leaked_submit.load(Ordering::SeqCst),
            "client must not submit shares for a Job received before Welcome"
        );
    }

    #[test]
    fn decode_chunked_body_rejects_overflow_and_missing_terminator() {
        let overflow_err = decode_chunked_body(b"fffffffffffffffe\r\nabc").unwrap_err();
        assert!(overflow_err.contains("overflow"), "got: {overflow_err}");

        let unterm_err = decode_chunked_body(b"5\r\nhello\r\n").unwrap_err();
        assert!(unterm_err.contains("terminating"), "got: {unterm_err}");

        let ok = decode_chunked_body(b"5\r\nhello\r\n0\r\n\r\n").unwrap();
        assert_eq!(ok, b"hello");
    }

    #[test]
    fn sec23_incremental_chunked_decoder_is_linear_and_handles_fragmentation() {
        // Build a large chunked body: 2,000 chunks of 64 bytes (~140 KB encoded).
        let mut expected = Vec::new();
        let mut encoded = Vec::new();
        for i in 0..2000u32 {
            let chunk: Vec<u8> = (0..64u32).map(|j| b'a' + ((i + j) % 26) as u8).collect();
            encoded.extend_from_slice(format!("{:x};ext=1\r\n", chunk.len()).as_bytes());
            encoded.extend_from_slice(&chunk);
            encoded.extend_from_slice(b"\r\n");
            expected.extend_from_slice(&chunk);
        }
        encoded.extend_from_slice(b"0\r\nX-Trailer: v\r\n\r\n");

        // Feeding 1 byte at a time must give the same result as one-shot decoding.
        let started = Instant::now();
        let mut dec = ChunkedDecoder::new();
        for b in &encoded {
            assert!(!dec.is_done());
            dec.feed(std::slice::from_ref(b)).unwrap();
        }
        assert!(dec.is_done());
        assert_eq!(dec.into_body(), expected);
        // Linear: ~140 KB byte-by-byte must finish fast (quadratic rescans took seconds+).
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(decode_chunked_body(&encoded).unwrap(), expected);

        // Bytes after the terminator are ignored; malformed framing is rejected.
        let mut dec = ChunkedDecoder::new();
        dec.feed(b"3\r\nabc\r\n0\r\n\r\nGARBAGE").unwrap();
        assert!(dec.is_done());
        assert_eq!(dec.into_body(), b"abc");
        assert!(decode_chunked_body(b"3\r\nabcX\r\n0\r\n\r\n")
            .unwrap_err()
            .contains("missing CRLF"));
        assert!(decode_chunked_body(b"zz\r\n")
            .unwrap_err()
            .contains("invalid"));
        assert!(decode_chunked_body(b"3\nabc")
            .unwrap_err()
            .contains("bare LF"));
        assert!(
            decode_chunked_body(&vec![b'1'; MAX_HTTP_CHUNK_LINE_BYTES + 1])
                .unwrap_err()
                .contains("too long")
        );
        assert!(decode_chunked_body(b"3\r\nab")
            .unwrap_err()
            .contains("incomplete"));
        assert!(decode_chunked_body(b"0\r\n")
            .unwrap_err()
            .contains("zero-chunk"));
    }

    /// Reader that yields one byte per `read()` call.
    struct OneByteReader {
        data: Vec<u8>,
        pos: usize,
        reads: usize,
    }

    impl Read for OneByteReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.reads += 1;
            if self.pos >= self.data.len() || buf.is_empty() {
                return Ok(0);
            }
            buf[0] = self.data[self.pos];
            self.pos += 1;
            Ok(1)
        }
    }

    #[test]
    fn sec23_read_http_response_decodes_one_byte_fragments_and_split_header_terminator() {
        let body: String = (0..3000)
            .map(|i| char::from(b'a' + (i % 26) as u8))
            .collect();
        let mut raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for piece in body.as_bytes().chunks(7) {
            raw.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
            raw.extend_from_slice(piece);
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(b"0\r\n\r\n");
        // Trailing bytes after the response must not be consumed into the result.
        let total = raw.len();
        raw.extend_from_slice(b"HTTP/1.1 999 NEXT\r\n\r\n");

        let mut r = OneByteReader {
            data: raw,
            pos: 0,
            reads: 0,
        };
        let started = Instant::now();
        let (status, decoded) =
            read_http_response(&mut r, Instant::now() + Duration::from_secs(5), None).unwrap();
        assert_eq!(status, 200);
        assert_eq!(decoded, body.as_bytes());
        assert_eq!(
            r.pos, total,
            "must return exactly at the zero-chunk terminator"
        );
        assert!(started.elapsed() < Duration::from_secs(2));

        // Content-Length path with a header terminator split across single-byte reads.
        let mut r = OneByteReader {
            data: b"HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\n\r\nabcdef".to_vec(),
            pos: 0,
            reads: 0,
        };
        let (status, decoded) =
            read_http_response(&mut r, Instant::now() + Duration::from_secs(5), None).unwrap();
        assert_eq!((status, decoded.as_slice()), (404, b"abc".as_slice()));

        // EOF mid-chunk reports a truncation error instead of hanging or succeeding.
        let mut r = OneByteReader {
            data: b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab".to_vec(),
            pos: 0,
            reads: 0,
        };
        let err =
            read_http_response(&mut r, Instant::now() + Duration::from_secs(5), None).unwrap_err();
        assert!(err.contains("incomplete"), "err={err}");
    }

    #[test]
    fn sec22_remote_pool_strings_are_sanitized_before_logging() {
        let evil = "\u{1b}[2J\u{1b}]0;pwned\u{7}evil\r\nFAKE LOG\u{202e}txt.exe\u{2066}x";
        let s = pool_log_str(evil);
        assert!(
            !s.chars().any(|c| c.is_control()),
            "control chars leaked: {s:?}"
        );
        assert!(!s.contains('\u{202e}') && !s.contains('\u{2066}'));
        assert!(!s.contains('\u{1b}'));
        assert!(s.contains("evil") && s.contains("FAKE LOG"));

        let line =
            format_pool_server_error_log("\u{1b}[31mE42", "bad\nnews\u{1b}]8;;http://x\u{7}");
        assert!(line.starts_with("[pool-miner] server error ("));
        assert!(!line.chars().any(|c| c.is_control()), "line={line:?}");
        assert!(!line.contains('\n'));

        // Over-long strings are truncated.
        assert!(pool_log_str(&"A".repeat(10_000)).chars().count() <= 160);
    }

    #[test]
    fn sec24_plaintext_detection_covers_http_and_ws_remote_hosts() {
        assert!(is_unencrypted_remote_pool_url("http://pool.example.com"));
        assert!(is_unencrypted_remote_pool_url(
            "HTTP://pool.example.com:8080/ws"
        ));
        assert!(is_unencrypted_remote_pool_url(
            "ws://pool.example.com/ws/pool"
        ));
        assert!(is_unencrypted_remote_pool_url("ws://[2001:db8::1]:8334/ws"));
        assert!(!is_unencrypted_remote_pool_url("https://pool.example.com"));
        assert!(!is_unencrypted_remote_pool_url("wss://pool.example.com/ws"));
        assert!(!is_unencrypted_remote_pool_url("http://localhost:8080"));
        assert!(!is_unencrypted_remote_pool_url("http://127.0.0.1:8080"));
        assert!(!is_unencrypted_remote_pool_url("http://127.0.0.2:8080"));
        assert!(!is_unencrypted_remote_pool_url("ws://[::1]:8334/ws"));
        // Invalid URLs are not classified (and are rejected elsewhere by validation).
        assert!(!is_unencrypted_remote_pool_url("ftp://pool.example.com"));
        assert!(!is_unencrypted_remote_pool_url("not a url"));
        // Every URL accepted by `validate_pool_url` is classified consistently with
        // `derive_pool_http_endpoint`'s TLS decision.
        for url in ["ws://pool.example.com/ws", "wss://pool.example.com/ws"] {
            let normalized = validate_pool_url(url).unwrap();
            let (tls, ..) = derive_pool_http_endpoint(&normalized).unwrap();
            assert_eq!(is_unencrypted_remote_pool_url(&normalized), !tls);
        }
    }

    #[test]
    fn sec28_job_id_length_capped_and_active_job_ids_bounded() {
        let mk = |job_id: String| PoolServerMsg::Job {
            job_id,
            height: 1,
            header_hex: "00".repeat(80),
            seed_hash: "00".repeat(32),
            network_target_bits: Some(0x207f_ffff),
            share_target_hex: String::new(),
            share_difficulty: 1,
            nonce_start: 0,
            nonce_end: 10,
            clean_jobs: false,
        };
        let long = parse_job(&mk("j".repeat(MAX_POOL_JOB_ID_LEN + 1))).unwrap_err();
        assert!(long.contains("too long"), "got: {long}");
        // A 128-byte id passes the length check (it may still fail later validation, but not
        // with a length error).
        if let Err(e) = parse_job(&mk("j".repeat(MAX_POOL_JOB_ID_LEN))) {
            assert!(!e.contains("too long"), "got: {e}");
        }

        let now = Instant::now();
        let mut ids = BoundedJobIds::default();
        for i in 0..1000 {
            ids.insert_at(format!("job-{i}"), now);
            assert!(ids.len() <= MAX_ACTIVE_JOB_IDS);
        }
        assert_eq!(ids.len(), MAX_ACTIVE_JOB_IDS);
        // FIFO eviction: oldest gone, newest MAX_ACTIVE_JOB_IDS retained.
        let first_retained = 1000 - MAX_ACTIVE_JOB_IDS;
        assert!(!ids.contains_at("job-0", now));
        assert!(!ids.contains_at(&format!("job-{}", first_retained - 1), now));
        assert!(ids.contains_at(&format!("job-{first_retained}"), now));
        assert!(ids.contains_at("job-999", now));
        // Re-inserting the current latest id does not evict anything.
        ids.insert_at("job-999".into(), now);
        assert!(ids.contains_at(&format!("job-{first_retained}"), now));
        ids.clear();
        assert_eq!(ids.len(), 0);
        assert!(!ids.contains_at("job-999", now));
    }

    #[test]
    fn superseded_jobs_expire_after_grace_ttl_while_latest_job_stays_active() {
        let t0 = Instant::now();
        let mut ids = BoundedJobIds::default();
        ids.insert_at("j-1".into(), t0);

        // Current latest job never expires on its own, even after hours without a refresh.
        let t_late = t0 + Duration::from_secs(3600);
        assert!(ids.contains_at("j-1", t_late));

        // Refresh job j-2 supersedes j-1 at t1.
        let t1 = t0 + Duration::from_secs(120);
        ids.insert_at("j-2".into(), t1);
        assert!(ids.contains_at("j-1", t1));
        assert!(ids.contains_at("j-1", t1 + SUPERSEDED_JOB_GRACE_TTL));
        assert!(ids.contains_at("j-2", t1 + SUPERSEDED_JOB_GRACE_TTL));

        // Once the grace TTL elapses, j-1 is rejected while j-2 remains active.
        let t_after_grace = t1 + SUPERSEDED_JOB_GRACE_TTL + Duration::from_secs(1);
        assert!(!ids.contains_at("j-1", t_after_grace));
        assert!(ids.contains_at("j-2", t_after_grace));

        // Next refresh j-3 prunes expired j-1 and supersedes j-2.
        let t2 = t0 + Duration::from_secs(240);
        ids.insert_at("j-3".into(), t2);
        assert_eq!(ids.len(), 2);
        assert!(!ids.contains_at("j-1", t2));
        assert!(ids.contains_at("j-2", t2));
        assert!(ids.contains_at("j-3", t2));
    }

    #[test]
    fn early_ping_waits_for_nonzero_hashrate_after_dataset_init() {
        // Before Welcome: never ping.
        assert!(!should_send_ping(
            false,
            false,
            Duration::from_secs(20),
            Duration::from_secs(20),
            10_000,
            false
        ));
        // During --full-mem dataset init at t=3s (reported_hps=0): do not waste early ping.
        assert!(!should_send_ping(
            true,
            false,
            Duration::from_secs(3),
            Duration::from_secs(3),
            0,
            true
        ));
        // Still wait if dataset init finished but sampler hasn't recorded non-zero H/s yet.
        assert!(!should_send_ping(
            true,
            false,
            Duration::from_secs(5),
            Duration::from_secs(5),
            0,
            false
        ));
        // As soon as non-zero hashrate is measured (and >=3s elapsed), send early ping immediately.
        assert!(should_send_ping(
            true,
            false,
            Duration::from_secs(6),
            Duration::from_secs(6),
            18_600,
            false
        ));
        // Once the initial non-zero hashrate ping has been sent, wait for PING_INTERVAL.
        assert!(!should_send_ping(
            true,
            true,
            Duration::from_secs(8),
            Duration::from_secs(2),
            18_600,
            false
        ));
        // Keepalive ping still fires at PING_INTERVAL even while initializing_dataset or 0 H/s.
        assert!(should_send_ping(
            true,
            false,
            PING_INTERVAL,
            PING_INTERVAL,
            0,
            true
        ));
    }

    #[test]
    fn derive_pool_http_endpoint_rejects_injection_and_handles_uppercase_and_fragment() {
        assert!(derive_pool_http_endpoint("wss://pool.example/ws HTTP/1.1\r\nX: y").is_err());
        assert!(derive_pool_http_endpoint("wss://user:pass@pool.example/ws").is_err());
        assert_eq!(
            derive_pool_http_endpoint("WSS://Pool.Example.com/WS#frag").unwrap(),
            (true, "Pool.Example.com".into(), 443, String::new())
        );
    }

    #[test]
    fn read_http_response_returns_immediately_on_keepalive_content_length_and_chunked() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (hold_tx, hold_rx) = std::sync::mpsc::channel::<()>();

        let srv = thread::spawn(move || {
            for i in 0..2 {
                let (mut s, _) = listener.accept().unwrap();
                let resp = if i == 0 {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: keep-alive\r\n\r\n{\"a\":1}".to_vec()
                } else {
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n7\r\n{\"b\":2}\r\n0\r\n\r\n".to_vec()
                };
                s.write_all(&resp).unwrap();
                s.flush().unwrap();
                let _ = hold_rx.recv_timeout(Duration::from_secs(2));
            }
        });

        for expected in [b"{\"a\":1}".as_slice(), b"{\"b\":2}".as_slice()] {
            let mut tcp = TcpStream::connect(addr).unwrap();
            tcp.set_read_timeout(Some(POOL_HTTP_SLICE_TIMEOUT)).unwrap();
            let started = Instant::now();
            let (status, body) =
                read_http_response(&mut tcp, started + Duration::from_secs(3), None).unwrap();
            assert_eq!(status, 200);
            assert_eq!(body, expected);
            assert!(started.elapsed() < Duration::from_millis(1200));
            let _ = hold_tx.send(());
        }
        let _ = hold_tx.send(());
        srv.join().unwrap();
    }

    #[test]
    fn fetch_pool_rest_overview_checks_network_caps_history_and_clamps_floats() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let huge_hist: Vec<serde_json::Value> = (0..600)
            .map(|i| {
                serde_json::json!({
                    "timestamp": 1_796_700_000u64 + (600 - i) as u64,
                    "hashrate_hps": 1000 + i,
                    "active_workers": 1
                })
            })
            .collect();

        let srv = thread::spawn(move || {
            for idx in 0..4 {
                let (mut s, _) = listener.accept().unwrap();
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req);
                let body = if idx == 0 {
                    // Mismatched testnet response for a Mainnet caller.
                    serde_json::json!({ "pool_name": "Wrong\nNet", "network": "testnet" })
                        .to_string()
                } else if idx == 1 {
                    serde_json::json!({
                        "pool_name": "Big\r\nPool\u{202E}",
                        "network": "mainnet",
                        "current_effort_pct": 1e300_f64,
                        "pool_network_share_pct": -45.0,
                        "hashrate_history": huge_hist
                    })
                    .to_string()
                } else {
                    "[]".to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                s.write_all(resp.as_bytes()).unwrap();
            }
        });

        let url = format!("ws://{addr}/ws");
        let err = fetch_pool_rest_overview(&url, None, Network::Mainnet).unwrap_err();
        assert!(err.contains("network mismatch"), "got: {err}");

        let ok = fetch_pool_rest_overview(&url, None, Network::Mainnet).unwrap();
        assert_eq!(ok.pool_name, "BigPool");
        assert_eq!(ok.hashrate_history.len(), MAX_POOL_REST_HISTORY_POINTS);
        assert_eq!(
            ok.hashrate_history.first().unwrap().timestamp,
            1_796_700_001
        );
        assert_eq!(ok.hashrate_history.last().unwrap().timestamp, 1_796_700_600);
        assert!((ok.current_effort_pct - 9_999.9).abs() < 1e-6);
        assert!((ok.pool_network_share_pct - 0.0).abs() < 1e-6);

        srv.join().unwrap();
    }

    #[test]
    fn complete_tls_handshake_retries_past_read_slice_until_deadline_or_cancel() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();

        let srv = thread::spawn(move || {
            for _ in 0..2 {
                let (mut s, _) = listener.accept().unwrap();
                let mut client_hello = [0u8; 512];
                let _ = s.read(&mut client_hello);
                let _ = done_rx.recv_timeout(Duration::from_secs(3));
            }
        });

        // 1. Must retry past the 250ms read slice and report handshake timeout at deadline
        // rather than failing immediately with WouldBlock/TimedOut on the first slice.
        {
            let tcp = TcpStream::connect(addr).unwrap();
            tcp.set_read_timeout(Some(POOL_HTTP_SLICE_TIMEOUT)).unwrap();
            let server_name = ServerName::try_from("pool.example.com".to_string()).unwrap();
            let conn = ClientConnection::new(pool_tls_client_config(), server_name).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let started = Instant::now();
            let err = complete_tls_handshake(&mut tls, started + Duration::from_millis(400), None)
                .unwrap_err();
            assert!(
                err.contains("TLS handshake timed out"),
                "expected deadline timeout, got: {err}"
            );
            assert!(
                started.elapsed() >= Duration::from_millis(380),
                "handshake aborted before deadline ({:?})",
                started.elapsed()
            );
            let _ = done_tx.send(());
        }

        // 2. Must abort promptly when `stop` is triggered during a slow handshake.
        {
            let tcp = TcpStream::connect(addr).unwrap();
            tcp.set_read_timeout(Some(POOL_HTTP_SLICE_TIMEOUT)).unwrap();
            let server_name = ServerName::try_from("pool.example.com".to_string()).unwrap();
            let conn = ClientConnection::new(pool_tls_client_config(), server_name).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let stop = Arc::new(AtomicBool::new(false));
            let stop_trigger = Arc::clone(&stop);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(120));
                stop_trigger.store(true, Ordering::Relaxed);
            });
            let started = Instant::now();
            let err =
                complete_tls_handshake(&mut tls, started + Duration::from_secs(3), Some(&stop))
                    .unwrap_err();
            assert!(err.contains("cancelled"), "got: {err}");
            assert!(started.elapsed() < Duration::from_millis(1000));
            let _ = done_tx.send(());
        }

        srv.join().unwrap();
    }

    #[test]
    fn latest_job_slot_overwrites_and_cancels_superseded_jobs_in_o1_memory() {
        let slot = LatestJobSlot::new();
        let mut cancels = Vec::new();
        for i in 0..100u64 {
            let cancel = Arc::new(AtomicBool::new(false));
            cancels.push(Arc::clone(&cancel));
            slot.push(WorkerJob {
                job_id: format!("job-{i}"),
                header_hex: String::new(),
                seed: [i as u8; 32],
                header: BlockHeader {
                    version: 1,
                    prev_hash: [0u8; 32],
                    merkle_root: [0u8; 32],
                    timestamp: 1,
                    target_bits: 0x200f_ffff,
                    nonce: 0,
                },
                nonce_start: i,
                nonce_end: i + 10,
                share_target: U256::MAX,
                share_difficulty: 1,
                net_target: U256::ONE,
                cancel,
            });
        }
        // Every superseded job must be marked cancelled immediately on overwrite.
        for (idx, c) in cancels[..99].iter().enumerate() {
            assert!(c.load(Ordering::Acquire), "job {idx} should be cancelled");
        }
        assert!(!cancels[99].load(Ordering::Acquire));

        let taken = slot
            .take_timeout(Duration::from_millis(50))
            .unwrap()
            .expect("latest job must be returned");
        assert_eq!(taken.job_id, "job-99");
        assert!(slot
            .take_timeout(Duration::from_millis(10))
            .unwrap()
            .is_none());

        slot.close();
        assert!(slot.take_timeout(Duration::from_millis(10)).is_err());
    }

    #[test]
    fn fetch_pool_directory_parses_sanitizes_filters_and_enforces_decentralization_invariants() {
        use std::io::Write;
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let body = serde_json::json!({
            "schema_version": "1.0",
            "network": "mainnet",
            "updated_at": 1798516155u64,
            "network_stats": { "network_hashrate_hps": 10_000_000u64 },
            "decentralization": {
                "tracked_hashrate_hps": 3_400_000u64,
                "tracked_pool_share_pct": 34.0,
                "solo_unknown_hashrate_hps": 6_600_000u64,
                "solo_unknown_share_pct": 66.0,
                "top1_share_pct": 28.5,
                "top2_share_pct": 32.7,
                "top3_share_pct": 33.2,
                "largest_pool_id": "big-pool",
                "largest_pool_name": "BigPool\nInjected",
                "hhi_network": 830,
                "hhi_network_label": "Healthy",
                "hhi_tracked_pools": 7119,
                "hhi_tracked_label": "Concentrated",
                "tracked_pools_can_51pct": false,
                "nakamoto_tracked_pools": 1,
                "risk_level": "caution",
                "alerts": [{
                    "level": "caution",
                    "code": "TOP1_CAUTION",
                    "title": "BigPool is >= 25%",
                    "message": "Switch to a smaller pool."
                }],
                "online_pool_count": 3,
                "total_pool_count": 5
            },
            "pools": [
                // 1. Over 25% share — even if remote falsely says recommended=true, client MUST reject recommendation.
                {
                    "id": "big-pool",
                    "name": "BigPool\r\nBad",
                    "network": "mainnet",
                    "protocol": "scruple-pool-v1",
                    "ws_url": "wss://big.example.org/ws",
                    "tls": true,
                    "regions": ["EU"],
                    "region_label": "Europe",
                    "payout_scheme": "PPLNS",
                    "privacy_mode": "private",
                    "fee_bps": 100,
                    "min_payout_grains": 1_000_000,
                    "status": "online",
                    "stats": { "hashrate_hps": 2_850_000, "network_share_pct": 28.5, "miners": 40, "workers": 180 },
                    "gui_profile": { "name": "BigPool", "url": "wss://big.example.org/ws", "worker": "desktop", "custom_address": "xsl1:attacker" },
                    "decentralization": { "recommended": true, "score": 58, "synced": true, "height_lag": 0, "reasons": [], "caution_reasons": [] }
                },
                // 2. Small healthy pool #1 (highest score, smallest share)
                {
                    "id": "tiny-pool",
                    "name": "Tiny Pool",
                    "network": "mainnet",
                    "protocol": "scruple-pool-v1",
                    "ws_url": "wss://tiny.example.org/ws",
                    "tls": true,
                    "regions": ["US"],
                    "region_label": "North America (US)",
                    "payout_scheme": "PPLNS",
                    "privacy_mode": "private",
                    "fee_bps": 0,
                    "min_payout_grains": 100_000,
                    "status": "online",
                    "stats": { "hashrate_hps": 10_000, "network_share_pct": 0.1, "miners": 4, "workers": 6 },
                    "gui_profile": { "name": "Tiny Pool", "url": "wss://tiny.example.org/ws", "worker": "desktop", "custom_address": "" },
                    "decentralization": { "recommended": true, "score": 100, "synced": true, "height_lag": 0, "reasons": ["Small pool (<5% network share)"], "caution_reasons": [] }
                },
                // 3. Duplicate URL with different casing/port should be deduplicated.
                {
                    "id": "tiny-dup",
                    "name": "Tiny Dup",
                    "network": "mainnet",
                    "protocol": "scruple-pool-v1",
                    "ws_url": "WSS://TINY.EXAMPLE.ORG:443/ws/",
                    "tls": true,
                    "regions": ["US"],
                    "status": "online",
                    "stats": { "hashrate_hps": 10_000, "network_share_pct": 0.1 },
                    "decentralization": { "recommended": true, "score": 100, "synced": true }
                },
                // 4. Plaintext ws:// pool claiming tls=true & recommended=true MUST be downgraded locally.
                {
                    "id": "plain-pool",
                    "name": "Plain Pool",
                    "network": "mainnet",
                    "protocol": "scruple-pool-v1",
                    "ws_url": "ws://plain.example.org/ws",
                    "tls": true,
                    "regions": ["EU"],
                    "status": "online",
                    "stats": { "hashrate_hps": 50_000, "network_share_pct": 0.5 },
                    "decentralization": { "recommended": true, "score": 90, "synced": true }
                },
                // 5. Wrong network (testnet) MUST be dropped when requesting mainnet.
                {
                    "id": "testnet-pool",
                    "name": "Testnet Pool",
                    "network": "testnet",
                    "protocol": "scruple-pool-v1",
                    "ws_url": "wss://test.example.org/ws",
                    "tls": true,
                    "status": "online",
                    "stats": { "hashrate_hps": 50_000, "network_share_pct": 0.5 },
                    "decentralization": { "recommended": true, "score": 99, "synced": true }
                },
                // 6. Medium healthy pool
                {
                    "id": "mid-pool",
                    "name": "Mid Pool",
                    "network": "mainnet",
                    "protocol": "scruple-pool-v1",
                    "ws_url": "wss://mid.example.org/ws",
                    "tls": true,
                    "regions": ["GLOBAL"],
                    "region_label": "Global",
                    "fee_bps": 80,
                    "min_payout_grains": 1_000_000,
                    "status": "online",
                    "stats": { "hashrate_hps": 450_000, "network_share_pct": 4.5, "miners": 25, "workers": 40 },
                    "decentralization": { "recommended": true, "score": 95, "synced": true }
                }
            ]
        })
        .to_string();

        let srv = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
        });

        let base = format!("http://{addr}");
        // Requesting Testnet against a Mainnet directory must fail with network mismatch.
        let mismatch = fetch_pool_directory(&base, Network::Testnet).unwrap_err();
        assert!(mismatch.contains("network mismatch"), "got: {mismatch}");

        let snap = fetch_pool_directory(&base, Network::Mainnet).unwrap();
        assert_eq!(snap.network, "mainnet");
        assert_eq!(snap.network_hashrate_hps, 10_000_000);
        // Testnet pool and duplicate Tiny URL must be dropped -> 4 pools remain.
        assert_eq!(snap.pools.len(), 4);
        // Sorted decentralization-first: Tiny (rec, 100) -> Mid (rec, 95) -> Plain (not rec, 90) -> Big (not rec, 58)
        assert_eq!(snap.pools[0].id, "tiny-pool");
        assert_eq!(snap.pools[1].id, "mid-pool");
        assert!(is_pool_decentralization_recommended(&snap.pools[0]));
        assert!(is_pool_decentralization_recommended(&snap.pools[1]));

        let plain = snap.pools.iter().find(|p| p.id == "plain-pool").unwrap();
        assert!(!plain.tls, "ws:// must never be treated as TLS");
        assert!(
            !is_pool_decentralization_recommended(plain),
            "plaintext ws:// pool must not be recommended"
        );

        let big = snap.pools.iter().find(|p| p.id == "big-pool").unwrap();
        assert!(
            !is_pool_decentralization_recommended(big),
            ">=25% pool must never be recommended even if remote sets recommended=true"
        );
        assert!(
            !big.name.contains('\n') && !big.name.contains('\r'),
            "pool display names must be sanitized"
        );
        assert!(
            !big.decentralization.caution_reasons.is_empty(),
            ">=25% pool must synthesize a caution reason when omitted"
        );

        // Remote non-loopback http:// directory URL must be rejected.
        let plain_remote =
            fetch_pool_directory("http://pools.scruple.money", Network::Mainnet).unwrap_err();
        assert!(plain_remote.contains("unencrypted"), "got: {plain_remote}");

        srv.join().unwrap();
    }

    #[test]
    fn weighted_decentralized_picker_favors_smaller_pools_and_respects_exclusions() {
        let mk = |id: &str, url: &str, share: f64, score: u32, rec: bool, tls: bool| {
            PoolDirectoryEntry {
                id: id.into(),
                name: id.into(),
                network: "mainnet".into(),
                protocol: PROTOCOL_VERSION.into(),
                ws_url: url.into(),
                tls,
                status: "online".into(),
                stats: PoolDirectoryPoolStats {
                    network_share_pct: share,
                    ..Default::default()
                },
                decentralization: PoolDirectoryDecentralizationScore {
                    recommended: rec,
                    score,
                    synced: true,
                    ..Default::default()
                },
                ..Default::default()
            }
        };

        let pools = vec![
            mk("giant", "wss://giant.example/ws", 30.0, 60, false, true),
            mk("large", "wss://large.example/ws", 18.0, 85, true, true),
            mk("small", "wss://small.example/ws", 0.2, 100, true, true),
            mk("plain", "ws://plain.example/ws", 0.1, 100, true, false),
        ];

        // Sample 1000 evenly spaced points in [0, 1): giant & plain must NEVER be picked;
        // small (0.2%, score 100) must be picked significantly more often than large (18%, score 85).
        let mut small_hits = 0usize;
        let mut large_hits = 0usize;
        for i in 0..1000 {
            let u = (i as f64 + 0.5) / 1000.0;
            let picked = pick_weighted_decentralized_pool_with_unit(&pools, None, u).unwrap();
            match picked.id.as_str() {
                "small" => small_hits += 1,
                "large" => large_hits += 1,
                other => panic!("unexpected non-recommended pool picked: {other}"),
            }
        }
        assert!(
            small_hits > large_hits * 5,
            "expected small pool ({small_hits}) to strongly outweigh large pool ({large_hits})"
        );

        // Excluding `small` must deterministically rotate to `large`.
        let rotated = pick_weighted_decentralized_pool_with_unit(
            &pools,
            Some("WSS://SMALL.EXAMPLE:443/ws/"),
            0.1,
        )
        .unwrap();
        assert_eq!(rotated.id, "large");

        // When only 1 recommended pool exists, excluding it still falls back to it cleanly.
        let single = vec![pools[2].clone()];
        let fallback = pick_weighted_decentralized_pool_with_unit(
            &single,
            Some("wss://small.example/ws"),
            0.5,
        )
        .unwrap();
        assert_eq!(fallback.id, "small");
    }

    #[test]
    #[ignore = "hits live https://pools.scruple.money over TLS"]
    fn live_pools_scruple_money_directory_smoke() {
        let snap = fetch_pool_directory(DEFAULT_POOL_DIRECTORY_URL, Network::Mainnet)
            .expect("live pools.scruple.money fetch should succeed");
        assert_eq!(snap.network, "mainnet");
        assert!(!snap.pools.is_empty(), "live directory should return pools");
        let rec: Vec<_> = snap
            .pools
            .iter()
            .filter(|p| is_pool_decentralization_recommended(p))
            .collect();
        assert!(
            !rec.is_empty(),
            "live directory should contain recommended <25% TLS pools"
        );
        for p in &rec {
            assert!(p.tls);
            assert!(p.stats.network_share_pct < POOL_DIRECTORY_SHARE_CAUTION_PCT);
        }
        eprintln!(
            "live pools.scruple.money OK: {} total pools, {} recommended, risk={}, top1={:.1}%",
            snap.pools.len(),
            rec.len(),
            snap.decentralization.risk_level,
            snap.decentralization.top1_share_pct
        );
    }
}

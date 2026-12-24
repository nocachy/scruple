use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use rand::{Rng, RngCore};
use serde::{Deserialize, Serialize};

use crate::chain::{ChainError, ChainState, MempoolTxPreflight, PreparedHeader, RbfBumpPreflight};
use crate::codec::Decoder;
use crate::crypto::{blake3_domain, Hash32};
use crate::params::{Network, MAX_BLOCK_SIZE, MAX_TX_SIZE, P2P_MAGIC};
use crate::pow::{PowError, RandomXEngine};
use crate::storage::UtxoReadHandle;
use crate::types::{
    Block, BlockHeader, DoubleSpendProof, Transaction, TxBump, MAX_RBF_SHRINK_PROOFS,
};

// ---------------------------------------------------------------------------
// Protocol wire message kinds & limits
// ---------------------------------------------------------------------------

pub const MSG_HELLO: u8 = 1;
pub const MSG_GET_HEADERS: u8 = 2;
pub const MSG_HEADERS: u8 = 3;
pub const MSG_GET_BLOCK: u8 = 4;
pub const MSG_BLOCK: u8 = 5;
pub const MSG_TX_STEM: u8 = 6; // Dandelion++ stem hop (single epoch relay peer)
pub const MSG_TX_FLUFF: u8 = 7; // Dandelion++ fluff broadcast (all peers)
pub const MSG_PING: u8 = 8;
pub const MSG_PONG: u8 = 9;
pub const MSG_GET_PEERS: u8 = 10;
pub const MSG_PEERS: u8 = 11;
pub const MSG_TX_BUMP: u8 = 12; // Ownership-Proven FSS-RBF fee bump (`TxBump`)
pub const MSG_DSPROOF: u8 = 13; // 0-conf unauthorized double-spend fraud proof (`DoubleSpendProof`)

/// Maximum serialized `TxBump` payload (tx + up to 4 multisig shrink proofs).
pub const MAX_TX_BUMP_LEN: usize = MAX_TX_SIZE + MAX_RBF_SHRINK_PROOFS * 4_096;
/// Maximum serialized `DoubleSpendProof` payload (outpoint + txid + conflicting tx).
pub const MAX_DSPROOF_LEN: usize = MAX_TX_SIZE + 128;

/// Strict maximum P2P frame payload size (1 MB block + small framing margin).
pub const MAX_FRAME_LEN: usize = MAX_BLOCK_SIZE + 128;

/// Bounded peer connection slots.
pub const MAX_OUTBOUND: usize = 8;
/// Default maximum concurrent inbound P2P sessions (configurable via `--max-inbound`).
pub const MAX_INBOUND: usize = 128;
/// Default maximum concurrent inbound P2P sessions when `--seed-mode` is enabled.
pub const SEED_MODE_DEFAULT_MAX_INBOUND: usize = 256;
/// Hard ceiling on configured `--max-inbound` to prevent FD/thread exhaustion.
pub const MAX_INBOUND_HARD_LIMIT: usize = 1_024;
const MAX_INBOUND_PER_IP: usize = 4;
const MAX_CONNECTING_ADDRS: usize = MAX_OUTBOUND * 2;
const MAX_PROBING_ADDRS: usize = 32;
const MAX_FEELER_QUEUE: usize = 256;

/// Bootstrap DNS-seed graduation & `--seed-mode` rotation thresholds.
const DNS_SEED_STARTUP_DELAY: Duration = Duration::from_secs(12);
const MIN_NON_SEED_PEERS_FOR_DELAY: usize = 4;
const MIN_NON_SEED_OUTBOUND_BEFORE_RELEASE: usize = 4;
const SEED_BOOTSTRAP_MIN_AGE: Duration = Duration::from_secs(20);
const SEED_MODE_PEER_TTL: Duration = Duration::from_secs(45);
const SEED_MODE_SYNC_GRACE: Duration = Duration::from_secs(15);
const NORMAL_INBOUND_EVICT_MIN_AGE: Duration = Duration::from_secs(300);

/// Protocol payload caps.
pub const MAX_HEADERS_PER_MSG: usize = 512;
pub const MAX_LOCATOR_HASHES: usize = 64;
pub const MAX_PEERS_PER_MSG: usize = 64;
pub const MAX_KNOWN_ADDRS: usize = 1_024;
/// Maximum number of non-seed entries stored in `known_addrs` per `/16` IPv4 or `/32` IPv6 bucket.
pub const MAX_KNOWN_ADDRS_PER_SUBNET: usize = 16;
pub const PEERS_FILENAME: &str = "peers.json";
pub const MAX_PERSISTED_PEERS: usize = 256;
pub const MAX_INFLIGHT_BLOCKS_PER_PEER: usize = 16;
const MAX_PENDING_BLOCKS: usize = 256;
const MAX_PENDING_BLOCK_BYTES: usize = 64 * 1024 * 1024;
/// Bounded mirror of missing block hashes on our best PoW-validated header chain stored in
/// `P2pState` so `MSG_BLOCK` can exempt needed out-of-order blocks without taking `ctx.chain.lock()`.
const MAX_NEEDED_BEST_HEADERS: usize = MAX_PENDING_BLOCKS * 2;
const HEADER_POW_CHUNK_SIZE: usize = 64;
/// Header PoW passes remembered by [`VerifiedPowCache`] (8 full `MSG_HEADERS` batches).
const VERIFIED_POW_CACHE_CAP: usize = MAX_HEADERS_PER_MSG * 8;
/// Extra inbound reader threads allowed beyond `max_inbound` while evicted or dropped sessions
/// finish the frame they were handling. Caps inbound readers at `max_inbound` plus this value.
const MAX_DRAINING_INBOUND: usize = 16;
const BROADCAST_BLOCK_MAX_BEHIND: u64 = 16;
const MAX_STEM_POOL: usize = 1_024;
/// Maximum total serialized transaction bytes held in the Dandelion++ stem pool.
pub const MAX_STEM_POOL_BYTES: usize = 8 * 1024 * 1024;
/// Maximum offline-evicted Dandelion transactions queued for fluffing on next peer connect.
const MAX_PENDING_FLUFF: usize = MAX_STEM_POOL;
const MAX_PENDING_FLUFF_BYTES: usize = MAX_STEM_POOL_BYTES;
const MAX_IP_SCORES: usize = 16_384;
const MAX_BANNED_IPS: usize = 16_384;
const MAX_PEERS_RECV_PER_SESSION: usize = MAX_PEERS_PER_MSG * 2;
const PEER_SEND_QUEUE_CAP: usize = 64;
const PEER_SEND_BACKPRESSURE_FRAMES: usize = PEER_SEND_QUEUE_CAP / 2;
pub const MAX_PEER_QUEUED_BYTES: usize = 8 * 1024 * 1024;
/// Global outbound send-queue byte cap across all peer sessions combined.
pub const MAX_GLOBAL_QUEUED_BYTES: usize = 128 * 1024 * 1024;
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(10);
const MAX_GET_BLOCK_PER_WINDOW: u32 = 512;
pub const MAX_GET_BLOCK_BYTES_PER_WINDOW: usize = 16 * 1024 * 1024;
const MAX_RECENT_SERVED_BLOCK_HASHES: usize = 512;
const MAX_UNSOLICITED_BLOCKS_PER_WINDOW: u32 = 16;
const MAX_GET_HEADERS_PER_WINDOW: u32 = 32;
const MAX_GET_PEERS_PER_WINDOW: u32 = 8;
const MAX_PEERS_PER_WINDOW: u32 = 64;
const MAX_HEADERS_PER_WINDOW: u32 = 32;
const MAX_TX_PER_WINDOW: u32 = 256;
const MAX_PING_PONG_PER_WINDOW: u32 = 16;
const MAX_PRE_HELLO_PING_PONG: u32 = 4;
const MAX_RECENT_TX_REJECTS: usize = 4_096;
const TX_REJECT_CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_REJECTED_TX_REPLAYS_PER_WINDOW: u32 = 16;
const MAX_ADVERTISED_ADDR_LEN: usize = 128;
const MEMPOOL_MAINT_INTERVAL: Duration = Duration::from_secs(300);
/// Bounded timeout for DNS hostname resolution in `add_peer` / outbound dialing.
pub const DNS_RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_DNS_LOOKUPS: usize = 16;
const MAX_CONCURRENT_DNS_PER_HOST: usize = 1;
const DNS_TIMEOUT_COOLDOWN: Duration = Duration::from_secs(60);
const MAX_DNS_TIMEOUT_CACHE: usize = 1_024;

/// In-flight block timeout rotation & staller thresholds.
const INFLIGHT_FAILED_PEER_TTL: Duration = Duration::from_secs(60);
const MAX_INFLIGHT_FAILED_HASHES: usize = 1_024;
const MAX_BLOCK_TIMEOUTS_ZERO_DELIVERED: u32 = 3;
const MAX_CONSECUTIVE_BLOCK_TIMEOUTS: u32 = 8;

/// Timeouts & keepalives.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const FEELER_TIMEOUT: Duration = Duration::from_secs(3);
pub const PEER_READ_TIMEOUT: Duration = Duration::from_secs(30);
const PEER_FRAME_TIMEOUT: Duration = Duration::from_secs(60);
pub const PEER_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
pub const PING_INTERVAL: Duration = Duration::from_secs(30);
pub const PING_TIMEOUT: Duration = Duration::from_secs(30);
pub const INFLIGHT_BLOCK_TIMEOUT: Duration = Duration::from_secs(15);
const PEERS_POLL_INTERVAL: Duration = Duration::from_secs(30);
const PEERS_SAVE_INTERVAL: Duration = Duration::from_secs(60);
const DNS_SEED_RETRY_INTERVAL: Duration = Duration::from_secs(30);

/// Misbehavior scoring & banning.
pub const BAN_THRESHOLD: u32 = 100;
pub const DEFAULT_BAN_DURATION: Duration = Duration::from_secs(3_600); // 1 hour
pub const SCORE_OVERSIZED_OR_MALFORMED_FRAME: u32 = 100;
pub const SCORE_INVALID_POW: u32 = 100;
pub const SCORE_INVALID_BLOCK: u32 = 100;
pub const SCORE_INVALID_HEADER: u32 = 100;
pub const SCORE_BAD_SIGNATURE: u32 = 100;
pub const SCORE_MALFORMED_PAYLOAD: u32 = 50;
pub const SCORE_PRE_HELLO_MSG: u32 = 25;
pub const SCORE_ORPHAN_HEADER_SPAM: u32 = 20;
pub const SCORE_BLOCK_STALL: u32 = 25;
pub const SCORE_TX_REJECT_REPLAY: u32 = 20;

/// Dandelion++ defaults (10-minute epoch, randomized 10–30s embargo centered at 20s).
pub const DEFAULT_DANDELION_EPOCH: Duration = Duration::from_secs(600);
pub const DEFAULT_DANDELION_EMBARGO: Duration = Duration::from_secs(20);
pub const DEFAULT_DANDELION_EMBARGO_MIN: Duration = Duration::from_secs(10);
pub const DEFAULT_DANDELION_EMBARGO_MAX: Duration = Duration::from_secs(30);
pub const DEFAULT_DANDELION_STEM_PROB: f64 = 0.85;

// ---------------------------------------------------------------------------
// Public DTOs & errors
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum FrameError {
    BadMagic([u8; 4]),
    OversizedFrame(usize),
    Io(std::io::Error),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::BadMagic(m) => write!(f, "bad P2P magic: {m:02x?}"),
            FrameError::OversizedFrame(n) => {
                write!(f, "P2P frame too large: {n} > {MAX_FRAME_LEN}")
            }
            FrameError::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

impl From<std::io::Error> for FrameError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerDirection {
    Inbound,
    Outbound,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    pub id: u64,
    pub addr: String,
    pub advertised_addr: Option<String>,
    pub direction: PeerDirection,
    pub best_height: u64,
    pub misbehavior_score: u32,
    pub connected_secs: u64,
    pub last_seen_secs: u64,
    pub rtt_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BanInfo {
    pub ip: String,
    pub score: u32,
    pub reason: String,
    pub banned_at: u64,
    pub expires_at: u64,
    pub remaining_secs: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct DandelionConfig {
    pub epoch_duration: Duration,
    pub embargo_duration: Duration,
    pub stem_probability: f64,
}

impl DandelionConfig {
    /// Sample a randomized per-transaction embargo duration uniformly from
    /// `[embargo_duration / 2, embargo_duration + embargo_duration / 2]` (i.e. `10..=30s`
    /// for the default `20s` embargo) so observers cannot correlate origination timestamps
    /// against a deterministic fixed embargo delay.
    pub fn sample_embargo_duration(&self) -> Duration {
        let base_ms = self.embargo_duration.as_millis() as u64;
        if base_ms == 0 {
            return self.embargo_duration;
        }
        let min_ms = base_ms / 2;
        let max_ms = base_ms.saturating_add(base_ms / 2).max(min_ms);
        let sampled_ms = rand::thread_rng().gen_range(min_ms..=max_ms);
        Duration::from_millis(sampled_ms)
    }
}

impl Default for DandelionConfig {
    fn default() -> Self {
        Self {
            epoch_duration: DEFAULT_DANDELION_EPOCH,
            embargo_duration: DEFAULT_DANDELION_EMBARGO,
            stem_probability: DEFAULT_DANDELION_STEM_PROB,
        }
    }
}

/// Configuration for constructing a [`NodeContext`] with production VPS / LAN options.
#[derive(Debug, Clone, Default)]
pub struct NodeContextConfig {
    /// Local TCP listen address (e.g. `127.0.0.1:28333` or `0.0.0.0:28333`).
    pub listen_addr: String,
    /// Explicit peer addresses (`--peer`), which bypass `/16` outbound subnet diversity for LAN meshes.
    pub initial_peers: Vec<String>,
    /// Public reachable address (`host:port`) advertised in `MSG_HELLO` instead of `listen_addr`
    /// and treated as self in self-dial checks.
    pub external_addr: Option<String>,
    /// DNS seed endpoints (`host:port`) resolved via `ToSocketAddrs` on startup and when isolated.
    pub dns_seeds: Vec<String>,
    /// Optional path to `<data-dir>/peers.json` for loading and persisting healthy peer addresses.
    pub peers_file: Option<PathBuf>,
    /// Optional override for maximum concurrent inbound sessions (defaults to `MAX_INBOUND = 128`,
    /// clamped to `0..=MAX_INBOUND_HARD_LIMIT`).
    pub max_inbound: Option<usize>,
    /// When `true` (`--no-listen`), suppress advertising any listen address in `MSG_HELLO` so
    /// peers never probe or gossip this node. Defaults to `false` (discoverable by default).
    pub no_announce: bool,
    /// When `true` (`--seed-mode`), operate as a scalable bootstrap seed: raise default
    /// `max_inbound` to 256 when unset, evict the oldest idle inbound peer when full so newcomers
    /// are never locked out, and proactively rotate idle served peers once community peers exist.
    pub seed_mode: bool,
}

// ---------------------------------------------------------------------------
// Framing primitives
// ---------------------------------------------------------------------------

/// Write a single framed P2P message with explicit 4-byte network magic:
/// `[4B magic][1B kind][4B len LE][payload]`.
pub fn write_frame_with_magic<W: Write>(
    stream: &mut W,
    magic: [u8; 4],
    kind: u8,
    payload: &[u8],
) -> Result<(), FrameError> {
    if payload.len() > MAX_FRAME_LEN {
        return Err(FrameError::OversizedFrame(payload.len()));
    }
    let mut hdr = [0u8; 9];
    hdr[0..4].copy_from_slice(&magic);
    hdr[4] = kind;
    hdr[5..9].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    stream.write_all(&hdr)?;
    if !payload.is_empty() {
        stream.write_all(payload)?;
    }
    stream.flush()?;
    Ok(())
}

/// Write a single framed P2P message using default mainnet magic (`P2P_MAGIC = "XSL1"`).
pub fn write_frame<W: Write>(stream: &mut W, kind: u8, payload: &[u8]) -> Result<(), FrameError> {
    write_frame_with_magic(stream, P2P_MAGIC, kind, payload)
}

/// Read and strictly validate a single framed P2P message against an expected 4-byte network magic.
pub fn read_frame_with_magic<R: Read>(
    stream: &mut R,
    expected_magic: [u8; 4],
) -> Result<(u8, Vec<u8>), FrameError> {
    let mut hdr = [0u8; 9];
    stream.read_exact(&mut hdr)?;
    let magic: [u8; 4] = hdr[0..4].try_into().unwrap();
    if magic != expected_magic {
        return Err(FrameError::BadMagic(magic));
    }
    let kind = hdr[4];
    let len = u32::from_le_bytes(hdr[5..9].try_into().unwrap()) as usize;
    if len > MAX_FRAME_LEN {
        return Err(FrameError::OversizedFrame(len));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut payload)?;
    }
    Ok((kind, payload))
}

/// Read and strictly validate a single framed P2P message using default mainnet magic (`P2P_MAGIC = "XSL1"`).
pub fn read_frame<R: Read>(stream: &mut R) -> Result<(u8, Vec<u8>), FrameError> {
    read_frame_with_magic(stream, P2P_MAGIC)
}

/// Read a frame on an active TCP session without desynchronizing on idle timeouts.
/// Returns `Ok(None)` ONLY when 0 bytes of a new frame have been read before `SO_RCVTIMEO`.
/// Once >= 1 byte of a frame arrives, enforces `PEER_FRAME_TIMEOUT` across the whole frame.
fn read_frame_session(
    stream: &mut TcpStream,
    expected_magic: [u8; 4],
) -> Result<Option<(u8, Vec<u8>)>, FrameError> {
    let mut hdr = [0u8; 9];
    loop {
        match stream.read(&mut hdr[..1]) {
            Ok(0) => {
                return Err(FrameError::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "peer closed connection",
                )));
            }
            Ok(1) => break,
            Ok(_) => unreachable!(),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                return Ok(None);
            }
            Err(e) => return Err(FrameError::Io(e)),
        }
    }

    let deadline = Instant::now() + PEER_FRAME_TIMEOUT;
    read_exact_with_deadline(stream, &mut hdr[1..9], deadline)?;

    let magic: [u8; 4] = hdr[0..4].try_into().unwrap();
    if magic != expected_magic {
        return Err(FrameError::BadMagic(magic));
    }
    let kind = hdr[4];
    let len = u32::from_le_bytes(hdr[5..9].try_into().unwrap()) as usize;
    if len > MAX_FRAME_LEN {
        return Err(FrameError::OversizedFrame(len));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        read_exact_with_deadline(stream, &mut payload, deadline)?;
    }
    Ok(Some((kind, payload)))
}

fn read_exact_with_deadline<R: Read>(
    stream: &mut R,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<(), FrameError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        if Instant::now() > deadline {
            return Err(FrameError::Io(std::io::Error::new(
                ErrorKind::TimedOut,
                "P2P frame read deadline exceeded",
            )));
        }
        match stream.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(FrameError::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "unexpected EOF mid-frame",
                )));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                return Err(FrameError::Io(e));
            }
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SubnetKey {
    V4(u8, u8),
    V6([u8; 4]),
}

/// Canonical inbound connection-cap and misbehavior/ban key:
/// - IPv4 (including unwrapped IPv4-mapped IPv6 `::ffff:a.b.c.d`): exact IPv4 address.
/// - Native IPv6 loopback (`::1`): exact loopback bucket.
/// - Native non-loopback IPv6: `/64` prefix so an attacker cannot bypass `MAX_INBOUND_PER_IP`
///   or misbehavior bans by rotating host interface IDs inside a single residential `/64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum IpBanKey {
    V4(Ipv4Addr),
    V6Loopback,
    V6Prefix64([u8; 8]),
}

impl fmt::Display for IpBanKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpBanKey::V4(v4) => write!(f, "{v4}"),
            IpBanKey::V6Loopback => write!(f, "::1"),
            IpBanKey::V6Prefix64(p) => {
                let mut octets = [0u8; 16];
                octets[..8].copy_from_slice(p);
                write!(f, "{}/64", Ipv6Addr::from(octets))
            }
        }
    }
}

fn ip_ban_key(ip: IpAddr) -> IpBanKey {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => IpBanKey::V4(v4),
        IpAddr::V6(v6) if v6.is_loopback() => IpBanKey::V6Loopback,
        IpAddr::V6(v6) => {
            let b = v6.octets();
            IpBanKey::V6Prefix64([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        }
    }
}

/// Parse either a plain IP address (IPv4/IPv6) or a formatted IPv6 `/64` ban key from [`BanInfo::ip`].
fn parse_ban_key(entry: &str) -> Option<IpBanKey> {
    let s = entry.trim();
    if let Some(prefix_str) = s.strip_suffix("/64") {
        let v6: Ipv6Addr = prefix_str.parse().ok()?;
        let b = v6.octets();
        return Some(IpBanKey::V6Prefix64([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]));
    }
    let ip: IpAddr = s.parse().ok()?;
    Some(ip_ban_key(ip))
}

fn canonical_sock_addr(sa: SocketAddr) -> SocketAddr {
    SocketAddr::new(canonical_ip(sa.ip()), sa.port())
}

/// Canonicalize an IP address by unwrapping IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to `IpAddr::V4`.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6
                    .to_ipv4_mapped()
                    .map(|v4| v4.is_loopback())
                    .unwrap_or(false)
        }
    }
}

/// Extract the `/16` IPv4 subnet prefix for non-loopback IPv4 addresses (including IPv4-mapped IPv6).
/// Loopback (`127.0.0.0/8`) returns `None` so local multi-node setups are not blocked.
pub fn ipv4_subnet_key(ip: IpAddr) -> Option<(u8, u8)> {
    let v4 = match ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => v6.to_ipv4_mapped()?,
    };
    if v4.is_loopback() {
        return None;
    }
    let o = v4.octets();
    Some((o[0], o[1]))
}

/// Unified subnet diversity key: `/16` for IPv4 (and IPv4-mapped IPv6) and `/32` for native IPv6.
fn peer_subnet_key(ip: IpAddr) -> Option<SubnetKey> {
    if let Some((a, b)) = ipv4_subnet_key(ip) {
        return Some(SubnetKey::V4(a, b));
    }
    match ip {
        IpAddr::V6(v6) if v6.to_ipv4_mapped().is_none() && !v6.is_loopback() => {
            let b = v6.octets();
            Some(SubnetKey::V6([b[0], b[1], b[2], b[3]]))
        }
        _ => None,
    }
}

/// Return `true` only for globally routable unicast IP addresses (rejects loopback, RFC-1918
/// private ranges, link-local, CGNAT 100.64.0.0/10, ULA fc00::/7, unspecified, multicast,
/// broadcast, benchmarking, and reserved ranges).
pub fn is_globally_routable_ip(ip: IpAddr) -> bool {
    let v4 = match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                Some(mapped)
            } else {
                if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                    return false;
                }
                let seg = v6.segments();
                // ULA fc00::/7
                if (seg[0] & 0xfe00) == 0xfc00 {
                    return false;
                }
                // Link-local fe80::/10 and deprecated site-local fec0::/10
                if (seg[0] & 0xffc0) == 0xfe80 || (seg[0] & 0xffc0) == 0xfec0 {
                    return false;
                }
                // Discard-only 100::/64 (RFC 6666)
                if seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 {
                    return false;
                }
                // Benchmarking 2001:2::/48 (RFC 5180)
                if seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0 {
                    return false;
                }
                // SIIT IPv4-translated ::ffff:0:0/96 (RFC 2765)
                if seg[0] == 0
                    && seg[1] == 0
                    && seg[2] == 0
                    && seg[3] == 0
                    && seg[4] == 0xffff
                    && seg[5] == 0
                {
                    return false;
                }
                // Local-use IPv4/IPv6 translation 64:ff9b:1::/48 (RFC 8215)
                if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001 {
                    return false;
                }
                // Well-known NAT64 prefix 64:ff9b::/96 (RFC 6052)
                if seg[0] == 0x0064
                    && seg[1] == 0xff9b
                    && seg[2] == 0
                    && seg[3] == 0
                    && seg[4] == 0
                    && seg[5] == 0
                {
                    return false;
                }
                // Deprecated IPv4-compatible IPv6 ::/96 (RFC 4291)
                if seg[0] == 0
                    && seg[1] == 0
                    && seg[2] == 0
                    && seg[3] == 0
                    && seg[4] == 0
                    && seg[5] == 0
                {
                    return false;
                }
                // Teredo tunneling 2001::/32 (RFC 4380)
                if seg[0] == 0x2001 && seg[1] == 0x0000 {
                    return false;
                }
                // ORCHID 2001:10::/28 (RFC 4843) & ORCHIDv2 2001:20::/28 (RFC 7343)
                if seg[0] == 0x2001
                    && ((seg[1] & 0xfff0) == 0x0010 || (seg[1] & 0xfff0) == 0x0020)
                {
                    return false;
                }
                // 6to4 tunneling 2002::/16 (RFC 3056)
                if seg[0] == 0x2002 {
                    return false;
                }
                return true;
            }
        }
    };
    if let Some(v4) = v4 {
        let o = v4.octets();
        if v4.is_loopback()
            || v4.is_private()
            || v4.is_link_local()
            || v4.is_unspecified()
            || v4.is_multicast()
            || v4.is_broadcast()
            || o[0] == 0
            || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
            || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // Benchmarking 198.18.0.0/15
            || o[0] >= 240
        // Reserved 240.0.0.0/4
        {
            return false;
        }
    }
    true
}

/// Strictly validate a peer address received via untrusted P2P gossip (`MSG_HELLO` / `MSG_PEERS`).
///
/// To prevent TCP SSRF, internal network scanning, and dial-time DNS stalls:
/// - Requires a numeric `SocketAddr` (rejects arbitrary DNS hostnames in untrusted gossip).
/// - Rejects privileged ports (`< 1024`), unspecified, and multicast addresses.
/// - For non-loopback peers, rejects loopback, RFC-1918 (`10/8`, `172.16/12`, `192.168/16`),
///   link-local (`169.254/16`, `fe80::/10`), ULA (`fc00::/7`), CGNAT (`100.64/10`), and reserved IPs.
fn is_valid_gossip_addr(addr: &str, remote_ip: IpAddr) -> bool {
    if addr.is_empty()
        || addr.len() > MAX_ADVERTISED_ADDR_LEN
        || addr.contains(char::is_whitespace)
        || addr.contains("://")
        || addr.contains('/')
        || addr.bytes().any(|b| b.is_ascii_control())
    {
        return false;
    }
    let Ok(sa) = addr.parse::<SocketAddr>() else {
        return false;
    };
    if sa.port() < 1024 || sa.ip().is_unspecified() || sa.ip().is_multicast() {
        return false;
    }
    if !is_loopback_ip(remote_ip) && !is_globally_routable_ip(sa.ip()) {
        return false;
    }
    true
}

/// When a peer sends a non-gossipable `MSG_HELLO` listen address (e.g. `0.0.0.0:18333` when bound
/// to all interfaces without `--external-addr`, a private LAN bind behind port-forwarded NAT, or a
/// `hostname:port` string), infer the candidate numeric `remote_ip:port` to verify via a short
/// reachability feeler dial.
///
/// Security invariants:
/// - Always targets `remote_ip` (the peer's own verified TCP source IP) — never resolves DNS and
///   never dials third-party IPs (zero SSRF).
/// - Requires an unprivileged port (`>= 1024`).
/// - Never probes explicit loopback listens (`127.0.0.1:*` / `[::1]:*`) from non-loopback peers.
/// - For non-loopback `remote_ip`, requires `is_globally_routable_ip(remote_ip)`.
fn inferred_feeler_addr(peer_addr: &str, remote_ip: IpAddr) -> Option<SocketAddr> {
    let remote_ip = canonical_ip(remote_ip);
    if peer_addr.is_empty()
        || peer_addr.len() > MAX_ADVERTISED_ADDR_LEN
        || peer_addr.contains(char::is_whitespace)
        || peer_addr.contains("://")
        || peer_addr.contains('/')
        || peer_addr.bytes().any(|b| b.is_ascii_control())
    {
        return None;
    }
    if let Ok(sa) = peer_addr.parse::<SocketAddr>() {
        if sa.port() < 1024 || sa.ip().is_multicast() {
            return None;
        }
        let sa_ip = canonical_ip(sa.ip());
        if sa_ip == remote_ip {
            if is_globally_routable_ip(remote_ip) || is_loopback_ip(remote_ip) {
                return Some(SocketAddr::new(remote_ip, sa.port()));
            }
            return None;
        }
        if sa_ip.is_unspecified() {
            if is_globally_routable_ip(remote_ip) || is_loopback_ip(remote_ip) {
                return Some(SocketAddr::new(remote_ip, sa.port()));
            }
            return None;
        }
        // NAT port-forward case: peer bound to a private/non-routable LAN IP connecting from a
        // globally routable public IP -> probe `(remote_ip, port)`. Reject mismatched third-party
        // globally routable IPs and loopback listens from remote peers.
        if !is_loopback_ip(sa_ip)
            && !is_globally_routable_ip(sa_ip)
            && is_globally_routable_ip(remote_ip)
        {
            return Some(SocketAddr::new(remote_ip, sa.port()));
        }
        return None;
    }
    if !is_globally_routable_ip(remote_ip) {
        return None;
    }
    let (host, port_str) = peer_addr.rsplit_once(':')?;
    if host.is_empty()
        || host.contains(':')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port < 1024 {
        return None;
    }
    Some(SocketAddr::new(remote_ip, port))
}

/// Validate a peer address string for local persistence (`peers.json`), allowing loopback,
/// LAN explicit peers, and saved host:port targets while rejecting malformed, unspecified,
/// multicast, or port-0 entries.
fn is_valid_persisted_peer_addr(addr: &str) -> bool {
    if addr.is_empty()
        || addr.len() > MAX_ADVERTISED_ADDR_LEN
        || addr.contains(char::is_whitespace)
        || addr.contains("://")
        || addr.contains('/')
        || addr.bytes().any(|b| b.is_ascii_control())
    {
        return false;
    }
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        return sa.port() != 0 && !sa.ip().is_unspecified() && !sa.ip().is_multicast();
    }
    let Some((host, port_str)) = addr.rsplit_once(':') else {
        return false;
    };
    if host.is_empty() || host.contains(':') {
        return false;
    }
    let Ok(port) = port_str.parse::<u16>() else {
        return false;
    };
    port != 0
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// Resolve a DNS seed (`host:port`) via `ToSocketAddrs`, returning ALL unique routable
/// IPv4 and IPv6 `SocketAddr` records (deduplicated, preserving order).
pub fn resolve_dns_seed(seed: &str) -> Result<Vec<SocketAddr>, String> {
    let trimmed = seed.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let iter = trimmed
        .to_socket_addrs()
        .map_err(|e| format!("DNS seed lookup failed for {trimmed}: {e}"))?;
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for sa in iter {
        if sa.port() != 0 && !sa.ip().is_unspecified() && !sa.ip().is_multicast() && seen.insert(sa)
        {
            out.push(sa);
        }
    }
    Ok(out)
}

/// Resolve a DNS seed (`host:port`) and filter out non-globally-routable IPs (RFC-1918,
/// loopback, link-local, CGNAT, ULA, etc.) on Mainnet and Testnet to prevent DNS-poisoned
/// seeds from steering outbound dials to local/internal services.
pub fn resolve_dns_seed_for_network(
    seed: &str,
    network: Network,
) -> Result<Vec<SocketAddr>, String> {
    let mut addrs = resolve_dns_seed(seed)?;
    if matches!(network, Network::Mainnet | Network::Testnet) {
        addrs.retain(|sa| is_globally_routable_ip(sa.ip()));
    }
    Ok(addrs)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedPeers {
    version: u32,
    peers: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum PersistedPeersFile {
    Structured(PersistedPeers),
    Plain(Vec<String>),
}

fn load_peers_file(path: &Path) -> Result<Vec<String>, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let parsed: PersistedPeersFile = serde_json::from_str(&raw)
        .map_err(|e| format!("failed to parse {}: {e}", path.display()))?;
    let list = match parsed {
        PersistedPeersFile::Structured(p) => p.peers,
        PersistedPeersFile::Plain(p) => p,
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw_addr in list {
        let addr = raw_addr.trim().to_string();
        if is_valid_persisted_peer_addr(&addr) && seen.insert(addr.clone()) {
            out.push(addr);
            if out.len() >= MAX_PERSISTED_PEERS {
                break;
            }
        }
    }
    Ok(out)
}

fn save_peers_file(path: &Path, peers: &[String]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let payload = PersistedPeers {
        version: 1,
        peers: peers.iter().take(MAX_PERSISTED_PEERS).cloned().collect(),
    };
    let json = serde_json::to_vec_pretty(&payload).map_err(std::io::Error::other)?;

    let mut suffix = [0u8; 8];
    OsRng.fill_bytes(&mut suffix);
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(PEERS_FILENAME);
    let tmp_name = format!(".{file_name}.tmp.{}", hex::encode(suffix));
    let tmp_path = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path)?;
    let write_res = (|| -> std::io::Result<()> {
        file.write_all(&json)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// ---------------------------------------------------------------------------
// Internal P2P state (sessions, bans, peer table, Dandelion++ state machine)
// ---------------------------------------------------------------------------

type Frame = (u8, Vec<u8>);

/// RAII accounting guard carried inside every queued outbound frame.
/// Decrements per-peer frame/byte counters and the global send-queue byte counter ONLY when
/// the frame is actually dropped — after the writer finishes writing it to the socket, or when
/// an undelivered channel is dropped on disconnect/shutdown/error (zero leaks, zero in-flight gap).
struct QueuedFrameGuard {
    len: usize,
    queued_frames: Arc<AtomicUsize>,
    queued_bytes: Arc<AtomicUsize>,
    global_queued_bytes: Arc<AtomicUsize>,
}

impl Drop for QueuedFrameGuard {
    fn drop(&mut self) {
        self.queued_frames.fetch_sub(1, Ordering::AcqRel);
        self.queued_bytes.fetch_sub(self.len, Ordering::AcqRel);
        self.global_queued_bytes
            .fetch_sub(self.len, Ordering::AcqRel);
    }
}

struct QueuedFrame(u8, Vec<u8>, QueuedFrameGuard);

impl QueuedFrame {
    fn into_frame_and_release(self) -> Frame {
        let Self(kind, payload, guard) = self;
        drop(guard);
        (kind, payload)
    }
}

struct PeerSession {
    id: u64,
    remote_addr: SocketAddr,
    dial_addr: Option<String>,
    advertised_addr: Option<String>,
    hello_received: bool,
    peers_received: usize,
    direction: PeerDirection,
    is_dns_seed: bool,
    served_peers: bool,
    last_sync_served: Option<Instant>,
    tx: SyncSender<QueuedFrame>,
    queued_frames: Arc<AtomicUsize>,
    queued_bytes: Arc<AtomicUsize>,
    global_queued_bytes: Arc<AtomicUsize>,
    get_block_window: (Instant, u32),
    get_block_bytes_window: (Instant, usize),
    recent_served_blocks: HashMap<Hash32, Instant>,
    unsolicited_block_window: (Instant, u32),
    get_headers_window: (Instant, u32),
    get_peers_window: (Instant, u32),
    peers_window: (Instant, u32),
    headers_window: (Instant, u32),
    tx_window: (Instant, u32),
    tx_reject_replay_window: (Instant, u32),
    ping_pong_window: (Instant, u32),
    pre_hello_ping_pong_count: u32,
    shutdown_stream: TcpStream,
    /// Height advertised in `MSG_HELLO` (untrusted, informational only).
    claimed_height: u64,
    /// Height verified via PoW-validated headers, blocks, or known-header locator/tip hits.
    /// Used exclusively for missing-block assignment eligibility and sync prioritization.
    verified_height: u64,
    best_hash: Hash32,
    connected_at: Instant,
    last_seen: Instant,
    pending_ping: Option<(u64, Instant)>,
    last_rtt_ms: Option<u64>,
    inflight_blocks: HashMap<Hash32, Instant>,
    inflight_timeouts: u32,
    consecutive_inflight_timeouts: u32,
    blocks_delivered: u64,
}

impl PeerSession {
    fn display_addr(&self) -> String {
        self.advertised_addr
            .clone()
            .or_else(|| self.dial_addr.clone())
            .unwrap_or_else(|| self.remote_addr.to_string())
    }

    fn send(&self, kind: u8, payload: Vec<u8>) -> bool {
        self.try_send_checked(kind, payload).is_ok()
    }

    fn try_send_checked(&self, kind: u8, payload: Vec<u8>) -> Result<(), TrySendError<Frame>> {
        let len = payload.len();
        // Allow tiny handshake and keepalive frames (HELLO/PING/PONG) past the data byte and
        // frame-backpressure budgets so slow/flooding peers never drop handshakes or PING/PONG.
        let is_control = matches!(kind, MSG_HELLO | MSG_PING | MSG_PONG);
        if is_control {
            self.queued_frames.fetch_add(1, Ordering::AcqRel);
            self.queued_bytes.fetch_add(len, Ordering::AcqRel);
            self.global_queued_bytes.fetch_add(len, Ordering::AcqRel);
        } else {
            let mut cur_frames = self.queued_frames.load(Ordering::Acquire);
            loop {
                if cur_frames >= PEER_SEND_BACKPRESSURE_FRAMES {
                    return Err(TrySendError::Full((kind, payload)));
                }
                match self.queued_frames.compare_exchange_weak(
                    cur_frames,
                    cur_frames + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur_frames = actual,
                }
            }
            let mut cur = self.queued_bytes.load(Ordering::Acquire);
            loop {
                let Some(next) = cur.checked_add(len).filter(|&n| n <= MAX_PEER_QUEUED_BYTES)
                else {
                    self.queued_frames.fetch_sub(1, Ordering::AcqRel);
                    return Err(TrySendError::Full((kind, payload)));
                };
                match self.queued_bytes.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
            let mut cur_global = self.global_queued_bytes.load(Ordering::Acquire);
            loop {
                let Some(next_global) = cur_global
                    .checked_add(len)
                    .filter(|&n| n <= MAX_GLOBAL_QUEUED_BYTES)
                else {
                    self.queued_frames.fetch_sub(1, Ordering::AcqRel);
                    self.queued_bytes.fetch_sub(len, Ordering::AcqRel);
                    return Err(TrySendError::Full((kind, payload)));
                };
                match self.global_queued_bytes.compare_exchange_weak(
                    cur_global,
                    next_global,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur_global = actual,
                }
            }
        }
        let guard = QueuedFrameGuard {
            len,
            queued_frames: Arc::clone(&self.queued_frames),
            queued_bytes: Arc::clone(&self.queued_bytes),
            global_queued_bytes: Arc::clone(&self.global_queued_bytes),
        };
        if let Err(e) = self.tx.try_send(QueuedFrame(kind, payload, guard)) {
            return match e {
                TrySendError::Full(qf) => Err(TrySendError::Full(qf.into_frame_and_release())),
                TrySendError::Disconnected(qf) => {
                    Err(TrySendError::Disconnected(qf.into_frame_and_release()))
                }
            };
        }
        Ok(())
    }

    fn has_send_capacity(&self) -> bool {
        self.queued_frames.load(Ordering::Acquire) < PEER_SEND_BACKPRESSURE_FRAMES
            && self.queued_bytes.load(Ordering::Acquire) < MAX_PEER_QUEUED_BYTES
            && self.global_queued_bytes.load(Ordering::Acquire) < MAX_GLOBAL_QUEUED_BYTES
    }

    fn has_send_capacity_for(&self, extra_bytes: usize) -> bool {
        self.queued_frames.load(Ordering::Acquire) < PEER_SEND_BACKPRESSURE_FRAMES
            && self
                .queued_bytes
                .load(Ordering::Acquire)
                .saturating_add(extra_bytes)
                <= MAX_PEER_QUEUED_BYTES
            && self
                .global_queued_bytes
                .load(Ordering::Acquire)
                .saturating_add(extra_bytes)
                <= MAX_GLOBAL_QUEUED_BYTES
    }

    fn allow_in_window(window: &mut (Instant, u32), limit: u32) -> bool {
        let now = Instant::now();
        if now.duration_since(window.0) >= RATE_LIMIT_WINDOW {
            *window = (now, 0);
        }
        if window.1 >= limit {
            return false;
        }
        window.1 += 1;
        true
    }

    #[cfg(test)]
    fn allow_get_block(&mut self) -> bool {
        if !self.has_send_capacity() {
            return false;
        }
        Self::allow_in_window(&mut self.get_block_window, MAX_GET_BLOCK_PER_WINDOW)
    }

    fn allow_get_block_request(&mut self, hash: &Hash32) -> bool {
        if !self.has_send_capacity() {
            return false;
        }
        let now = Instant::now();
        if now.duration_since(self.get_block_bytes_window.0) >= RATE_LIMIT_WINDOW {
            self.get_block_bytes_window = (now, 0);
        }
        if self.get_block_bytes_window.1 >= MAX_GET_BLOCK_BYTES_PER_WINDOW {
            return false;
        }
        if let Some(&served_at) = self.recent_served_blocks.get(hash) {
            if now.duration_since(served_at) < RATE_LIMIT_WINDOW {
                return false;
            }
        }
        Self::allow_in_window(&mut self.get_block_window, MAX_GET_BLOCK_PER_WINDOW)
    }

    fn remaining_send_capacity_bytes(&self) -> usize {
        let peer_rem =
            MAX_PEER_QUEUED_BYTES.saturating_sub(self.queued_bytes.load(Ordering::Acquire));
        let global_rem = MAX_GLOBAL_QUEUED_BYTES
            .saturating_sub(self.global_queued_bytes.load(Ordering::Acquire));
        peer_rem.min(global_rem)
    }

    fn remaining_get_block_budget(&mut self) -> usize {
        let now = Instant::now();
        if now.duration_since(self.get_block_bytes_window.0) >= RATE_LIMIT_WINDOW {
            self.get_block_bytes_window = (now, 0);
        }
        MAX_GET_BLOCK_BYTES_PER_WINDOW.saturating_sub(self.get_block_bytes_window.1)
    }

    fn record_recent_served_block(&mut self, hash: &Hash32, now: Instant) {
        if self.recent_served_blocks.len() >= MAX_RECENT_SERVED_BLOCK_HASHES
            && !self.recent_served_blocks.contains_key(hash)
        {
            self.recent_served_blocks
                .retain(|_, ts| now.duration_since(*ts) < RATE_LIMIT_WINDOW);
            if self.recent_served_blocks.len() >= MAX_RECENT_SERVED_BLOCK_HASHES {
                if let Some(oldest) = self
                    .recent_served_blocks
                    .iter()
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(h, _)| *h)
                {
                    self.recent_served_blocks.remove(&oldest);
                }
            }
        }
        self.recent_served_blocks.insert(*hash, now);
    }

    fn consume_get_block_bytes(&mut self, hash: &Hash32, bytes: usize) -> bool {
        let now = Instant::now();
        if now.duration_since(self.get_block_bytes_window.0) >= RATE_LIMIT_WINDOW {
            self.get_block_bytes_window = (now, 0);
        }
        let next = self.get_block_bytes_window.1.saturating_add(bytes);
        if next > MAX_GET_BLOCK_BYTES_PER_WINDOW {
            // Throttle repeat requests for the same over-budget hash for the remainder of the
            // window so a peer cannot force repeated DB reads for a block it cannot afford.
            self.record_recent_served_block(hash, now);
            return false;
        }
        self.get_block_bytes_window.1 = next;
        self.record_recent_served_block(hash, now);
        true
    }

    fn allow_unsolicited_block(&mut self) -> bool {
        Self::allow_in_window(
            &mut self.unsolicited_block_window,
            MAX_UNSOLICITED_BLOCKS_PER_WINDOW,
        )
    }

    fn effective_reported_height(&self) -> u64 {
        self.verified_height.max(self.claimed_height)
    }

    fn allow_get_headers(&mut self) -> bool {
        if !self.has_send_capacity() {
            return false;
        }
        Self::allow_in_window(&mut self.get_headers_window, MAX_GET_HEADERS_PER_WINDOW)
    }

    fn allow_get_peers(&mut self) -> bool {
        if !self.has_send_capacity() {
            return false;
        }
        Self::allow_in_window(&mut self.get_peers_window, MAX_GET_PEERS_PER_WINDOW)
    }

    fn allow_peers(&mut self) -> bool {
        Self::allow_in_window(&mut self.peers_window, MAX_PEERS_PER_WINDOW)
    }

    fn allow_headers(&mut self) -> bool {
        Self::allow_in_window(&mut self.headers_window, MAX_HEADERS_PER_WINDOW)
    }

    fn allow_tx(&mut self) -> bool {
        Self::allow_in_window(&mut self.tx_window, MAX_TX_PER_WINDOW)
    }

    /// Returns `true` if this session is replaying recently rejected transactions excessively
    /// within the current rate-limit window (warranting a misbehavior penalty).
    fn note_rejected_tx_replay(&mut self) -> bool {
        !Self::allow_in_window(
            &mut self.tx_reject_replay_window,
            MAX_REJECTED_TX_REPLAYS_PER_WINDOW,
        )
    }

    /// Rate-limit `MSG_PING`/`MSG_PONG`.
    /// - Before `MSG_HELLO`: allows at most `MAX_PRE_HELLO_PING_PONG` total frames (returning
    ///   `Err(())` once exceeded so unauthenticated peers are penalized and cannot spam locks).
    /// - After `MSG_HELLO`: allows up to `MAX_PING_PONG_PER_WINDOW` frames per window (returning
    ///   `Ok(false)` when throttled).
    fn allow_ping_pong(&mut self) -> Result<bool, ()> {
        if !self.hello_received {
            if self.pre_hello_ping_pong_count >= MAX_PRE_HELLO_PING_PONG {
                return Err(());
            }
            self.pre_hello_ping_pong_count += 1;
            return Ok(true);
        }
        Ok(Self::allow_in_window(
            &mut self.ping_pong_window,
            MAX_PING_PONG_PER_WINDOW,
        ))
    }
}

#[derive(Debug, Clone)]
struct BanEntry {
    score: u32,
    reason: String,
    banned_at_unix: u64,
    expires_at_unix: u64,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct KnownAddrInfo {
    is_seed: bool,
    is_dns_seed: bool,
    tried: bool,
    failures: u32,
    next_retry: Instant,
    last_added: Instant,
    subnet: Option<SubnetKey>,
}

#[derive(Debug, Clone)]
struct PendingBlockEntry {
    block: Block,
    height: u64,
    size_bytes: usize,
    source_ip: IpAddr,
    session_id: u64,
}

#[derive(Debug, Clone)]
struct StemEntry {
    tx: Transaction,
    size_bytes: usize,
    inserted_at: Instant,
    embargo_deadline: Instant,
}

struct DandelionState {
    config: DandelionConfig,
    epoch_started: Instant,
    stem_relay_peer: Option<u64>,
    per_sender_stem_peers: HashMap<u64, u64>,
    stem_pool: HashMap<Hash32, StemEntry>,
    stem_pool_bytes: usize,
    pending_fluff: HashMap<Hash32, (Transaction, usize)>,
    pending_fluff_order: VecDeque<Hash32>,
    pending_fluff_bytes: usize,
    fluffed_txids: HashSet<Hash32>,
    fluffed_order: VecDeque<Hash32>,
}

impl DandelionState {
    fn new(config: DandelionConfig) -> Self {
        Self {
            config,
            epoch_started: Instant::now(),
            stem_relay_peer: None,
            per_sender_stem_peers: HashMap::new(),
            stem_pool: HashMap::new(),
            stem_pool_bytes: 0,
            pending_fluff: HashMap::new(),
            pending_fluff_order: VecDeque::new(),
            pending_fluff_bytes: 0,
            fluffed_txids: HashSet::new(),
            fluffed_order: VecDeque::new(),
        }
    }

    fn remove_stem(&mut self, txid: &Hash32) -> Option<StemEntry> {
        let removed = self.stem_pool.remove(txid)?;
        self.stem_pool_bytes = self.stem_pool_bytes.saturating_sub(removed.size_bytes);
        Some(removed)
    }

    fn remove_pending_fluff(&mut self, txid: &Hash32) -> Option<Transaction> {
        let (tx, size) = self.pending_fluff.remove(txid)?;
        self.pending_fluff_bytes = self.pending_fluff_bytes.saturating_sub(size);
        Some(tx)
    }

    /// Queue a locally originated transaction evicted from `stem_pool` while offline (0 peers)
    /// so it is fluff-broadcast as soon as a peer connects (`tick_dandelion`). Bounded by both
    /// `MAX_PENDING_FLUFF` and `MAX_PENDING_FLUFF_BYTES`.
    fn queue_pending_fluff(&mut self, txid: Hash32, tx: Transaction) {
        if self.fluffed_txids.contains(&txid) || self.pending_fluff.contains_key(&txid) {
            return;
        }
        let size = tx.to_bytes().len();
        if size > MAX_PENDING_FLUFF_BYTES {
            return;
        }
        while self.pending_fluff.len() >= MAX_PENDING_FLUFF
            || self.pending_fluff_bytes.saturating_add(size) > MAX_PENDING_FLUFF_BYTES
        {
            let Some(oldest) = self.pending_fluff_order.pop_front() else {
                break;
            };
            let _ = self.remove_pending_fluff(&oldest);
        }
        self.pending_fluff.insert(txid, (tx, size));
        self.pending_fluff_order.push_back(txid);
        self.pending_fluff_bytes = self.pending_fluff_bytes.saturating_add(size);
        if self.pending_fluff_order.len() > MAX_PENDING_FLUFF.saturating_mul(2) {
            self.pending_fluff_order
                .retain(|id| self.pending_fluff.contains_key(id));
        }
    }

    fn drain_pending_fluff(&mut self) -> Vec<(Hash32, Transaction)> {
        let mut out = Vec::with_capacity(self.pending_fluff.len());
        while let Some(txid) = self.pending_fluff_order.pop_front() {
            if let Some(tx) = self.remove_pending_fluff(&txid) {
                out.push((txid, tx));
            }
        }
        // Defensive cleanup in case any entry existed outside order queue.
        if !self.pending_fluff.is_empty() {
            for (txid, (tx, _)) in self.pending_fluff.drain() {
                out.push((txid, tx));
            }
            self.pending_fluff_bytes = 0;
        }
        out
    }

    /// Insert a transaction into the stem pool while strictly enforcing both `MAX_STEM_POOL`
    /// and `MAX_STEM_POOL_BYTES`. When full, evicts the oldest entries (returning them so the
    /// caller can fluff-broadcast them to connected peers) rather than forcing newly originated
    /// transactions to fall through to immediate fluff.
    fn insert_stem(
        &mut self,
        txid: Hash32,
        tx: Transaction,
        size_bytes: usize,
        now: Instant,
        embargo_deadline: Instant,
    ) -> Vec<(Hash32, Transaction)> {
        if self.stem_pool.contains_key(&txid) || size_bytes > MAX_STEM_POOL_BYTES {
            return Vec::new();
        }
        let mut evicted = Vec::new();
        while self.stem_pool.len() >= MAX_STEM_POOL
            || self.stem_pool_bytes.saturating_add(size_bytes) > MAX_STEM_POOL_BYTES
        {
            let Some(oldest_id) = self
                .stem_pool
                .iter()
                .min_by_key(|(_, e)| (e.inserted_at, e.embargo_deadline))
                .map(|(id, _)| *id)
            else {
                break;
            };
            if let Some(old) = self.remove_stem(&oldest_id) {
                evicted.push((oldest_id, old.tx));
            }
        }
        self.stem_pool.insert(
            txid,
            StemEntry {
                tx,
                size_bytes,
                inserted_at: now,
                embargo_deadline,
            },
        );
        self.stem_pool_bytes = self.stem_pool_bytes.saturating_add(size_bytes);
        evicted
    }

    fn mark_fluffed(&mut self, txid: Hash32) {
        let _ = self.remove_stem(&txid);
        let _ = self.remove_pending_fluff(&txid);
        if self.fluffed_txids.insert(txid) {
            self.fluffed_order.push_back(txid);
            while self.fluffed_order.len() > 8_192 {
                if let Some(old) = self.fluffed_order.pop_front() {
                    self.fluffed_txids.remove(&old);
                }
            }
        }
    }

    fn unmark_fluffed(&mut self, txid: &Hash32) {
        if self.fluffed_txids.remove(txid) {
            self.fluffed_order.retain(|id| id != txid);
        }
    }

    fn prune_confirmed(&mut self, txids: &[Hash32]) {
        for txid in txids {
            let _ = self.remove_stem(txid);
            let _ = self.remove_pending_fluff(txid);
        }
    }

    /// Select or retain the current epoch's stem relay peer, with deterministic per-inbound-peer
    /// routing for the duration of the epoch.
    fn select_stem_peer(
        &mut self,
        sessions: &HashMap<u64, PeerSession>,
        exclude_peer: Option<u64>,
    ) -> Option<u64> {
        let now = Instant::now();
        let epoch_expired = now.duration_since(self.epoch_started) >= self.config.epoch_duration;
        let current_valid = self
            .stem_relay_peer
            .map(|id| sessions.contains_key(&id))
            .unwrap_or(false);

        if epoch_expired {
            self.epoch_started = now;
            self.per_sender_stem_peers.clear();
            self.stem_relay_peer = pick_random_peer(sessions, None);
        } else if !current_valid {
            self.stem_relay_peer = pick_random_peer(sessions, None);
        }

        if let Some(sender_id) = exclude_peer {
            if let Some(id) = self.stem_relay_peer {
                if id != sender_id && sessions.contains_key(&id) {
                    return Some(id);
                }
            }
            if let Some(&mapped) = self.per_sender_stem_peers.get(&sender_id) {
                if mapped != sender_id && sessions.contains_key(&mapped) {
                    return Some(mapped);
                }
            }
            if let Some(chosen) = pick_random_peer(sessions, Some(sender_id)) {
                self.per_sender_stem_peers.insert(sender_id, chosen);
                return Some(chosen);
            }
            return None;
        }

        self.stem_relay_peer.filter(|id| sessions.contains_key(id))
    }
}

fn pick_random_peer(sessions: &HashMap<u64, PeerSession>, exclude: Option<u64>) -> Option<u64> {
    // Prefer outbound peers for stem relay (harder for an attacker to influence);
    // fall back to any connected peer if no outbound peer is available.
    let mut outbound: Vec<u64> = sessions
        .values()
        .filter(|s| s.direction == PeerDirection::Outbound && Some(s.id) != exclude)
        .map(|s| s.id)
        .collect();
    let pool = if !outbound.is_empty() {
        &mut outbound
    } else {
        outbound = sessions
            .keys()
            .copied()
            .filter(|&id| Some(id) != exclude)
            .collect();
        &mut outbound
    };
    if pool.is_empty() {
        return None;
    }
    let idx = rand::thread_rng().gen_range(0..pool.len());
    Some(pool[idx])
}

/// Bounded least-recently-used set of headers whose RandomX PoW passed.
///
/// Keyed by `(seed, block_hash)`: the block hash commits to all 85 header bytes (including
/// `target_bits`), so together with the seed it fully determines the PoW result. Only passes are
/// stored, so a failing header is always re-verified and rejected again.
struct VerifiedPowCache {
    cap: usize,
    next_use: u64,
    last_use: HashMap<(Hash32, Hash32), u64>,
    by_use: BTreeMap<u64, (Hash32, Hash32)>,
}

impl VerifiedPowCache {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            next_use: 0,
            last_use: HashMap::new(),
            by_use: BTreeMap::new(),
        }
    }

    fn contains(&self, seed: Hash32, hash: Hash32) -> bool {
        self.last_use.contains_key(&(seed, hash))
    }

    /// Record a pass, or mark an existing entry as most recently used.
    fn touch(&mut self, seed: Hash32, hash: Hash32) {
        let key = (seed, hash);
        let stamp = self.next_use;
        self.next_use += 1;
        if let Some(old) = self.last_use.insert(key, stamp) {
            self.by_use.remove(&old);
        }
        self.by_use.insert(stamp, key);
        while self.last_use.len() > self.cap {
            let Some((_, oldest)) = self.by_use.pop_first() else {
                break;
            };
            self.last_use.remove(&oldest);
        }
    }
}

/// RandomX engine shared by all P2P validation, plus the PoW passes it has already computed.
/// Both live behind the single `p2p_pow` lock, so a pass is visible to the next lock holder.
struct P2pPow {
    engine: RandomXEngine,
    verified: VerifiedPowCache,
    /// Block hash of every header batch entry that actually ran RandomX.
    #[cfg(test)]
    computed: Vec<Hash32>,
}

impl P2pPow {
    fn new() -> Self {
        Self {
            engine: RandomXEngine::new(),
            verified: VerifiedPowCache::new(VERIFIED_POW_CACHE_CAP),
            #[cfg(test)]
            computed: Vec::new(),
        }
    }

    fn is_verified(&self, item: &PreparedHeader) -> bool {
        self.verified.contains(item.seed, item.entry.hash)
    }

    /// Verify a prepared header's PoW, running RandomX only if it has not already passed.
    fn verify_prepared(&mut self, item: &PreparedHeader) -> Result<bool, PowError> {
        if !self.is_verified(item) {
            #[cfg(test)]
            self.computed.push(item.entry.hash);
            if !self.engine.verify_header(item.seed, &item.entry.header)? {
                return Ok(false);
            }
        }
        self.verified.touch(item.seed, item.entry.hash);
        Ok(true)
    }
}

/// Held by a session's reader thread for its whole life; releases its `session_readers` entry when
/// the thread exits, panics, or fails to spawn. Must never be dropped while `state` is locked.
struct ReaderSlot {
    ctx: Arc<NodeContext>,
    session_id: u64,
}

impl Drop for ReaderSlot {
    fn drop(&mut self) {
        // Recover from poisoning: panicking here during an unwind would abort the process.
        let mut st = self.ctx.state.lock().unwrap_or_else(|e| e.into_inner());
        st.session_readers.remove(&self.session_id);
    }
}

/// RAII teardown guard held inside a session's reader thread (declared AFTER `ReaderSlot` so it
/// runs first on exit or unwind). Guarantees `sessions` cleanup, socket shutdown, outbound
/// disconnect accounting, and missing-block handoff ALWAYS execute even if frame handling panics.
struct SessionCleanupGuard {
    ctx: Arc<NodeContext>,
    session_id: u64,
}

impl Drop for SessionCleanupGuard {
    fn drop(&mut self) {
        let next_peer = {
            let mut st = self.ctx.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(sess) = st.remove_session(self.session_id) {
                let _ = sess.shutdown_stream.shutdown(Shutdown::Both);
                if !self.ctx.is_shutdown() {
                    st.note_outbound_disconnect(&sess);
                }
            }
            st.sessions
                .values()
                .filter(|s| s.hello_received && s.verified_height > 0)
                .max_by(|a, b| {
                    (b.consecutive_inflight_timeouts)
                        .cmp(&a.consecutive_inflight_timeouts)
                        .then_with(|| (a.blocks_delivered > 0).cmp(&(b.blocks_delivered > 0)))
                        .then_with(|| a.verified_height.cmp(&b.verified_height))
                        .then_with(|| {
                            b.last_rtt_ms
                                .unwrap_or(u64::MAX)
                                .cmp(&a.last_rtt_ms.unwrap_or(u64::MAX))
                        })
                })
                .map(|s| s.id)
        };
        if !self.ctx.is_shutdown()
            && !std::thread::panicking()
            && !self.ctx.chain.is_poisoned()
            && !self.ctx.state.is_poisoned()
        {
            if let Some(other_sid) = next_peer {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.ctx.request_missing_blocks_from_session(other_sid);
                }));
            }
        }
    }
}

/// Bounded TTL cache of recently rejected transaction/bump/DSProof keys so peers cannot replay
/// failing mempool preflights repeatedly under the global chain lock. Cleared on every new block.
struct RecentTxRejectCache {
    cap: usize,
    ttl: Duration,
    /// Maps reject key -> `(recorded_at, penalize_replay)`.
    /// Benign race errors (missing UTXO / immature coinbase) still short-circuit in O(1) before
    /// `ctx.chain.lock()` but set `penalize_replay = false` so honest peers are never banned.
    entries: HashMap<Hash32, (Instant, bool)>,
    order: VecDeque<Hash32>,
}

impl RecentTxRejectCache {
    fn new(cap: usize, ttl: Duration) -> Self {
        Self {
            cap,
            ttl,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Returns `Some(penalize_replay)` if `key` is cached and unexpired, else `None`.
    fn lookup(&mut self, key: &Hash32, now: Instant) -> Option<bool> {
        let &(recorded_at, penalize_replay) = self.entries.get(key)?;
        if now.duration_since(recorded_at) >= self.ttl {
            self.entries.remove(key);
            return None;
        }
        Some(penalize_replay)
    }

    #[cfg(test)]
    fn contains(&mut self, key: &Hash32, now: Instant) -> bool {
        self.lookup(key, now).is_some()
    }

    fn insert(&mut self, key: Hash32, now: Instant, penalize_replay: bool) {
        if self.entries.insert(key, (now, penalize_replay)).is_some() {
            return;
        }
        self.order.push_back(key);
        while self.entries.len() > self.cap {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        if self.order.len() > self.cap.saturating_mul(2) {
            self.entries
                .retain(|_, (ts, _)| now.duration_since(*ts) < self.ttl);
            self.order.retain(|k| self.entries.contains_key(k));
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }
}

struct P2pState {
    network: Network,
    effective_listen_addr: String,
    external_addr: Option<String>,
    external_sock_addrs: Vec<SocketAddr>,
    bound_sock_addr: Option<SocketAddr>,
    max_inbound: usize,
    no_announce: bool,
    seed_mode: bool,
    sessions: HashMap<u64, PeerSession>,
    /// O(1) index of active outbound session `pending_ping` nonces -> `session_id` for
    /// hairpin-NAT self-connection detection without scanning all sessions on every `MSG_PING`.
    outbound_ping_nonces: HashMap<u64, u64>,
    /// Every live session reader thread, by session id. An entry can outlive its `sessions` entry
    /// while the reader finishes a frame (see [`ReaderSlot`]), so it bounds threads, not peers.
    session_readers: HashMap<u64, (PeerDirection, IpAddr)>,
    known_addrs: HashMap<String, KnownAddrInfo>,
    /// O(1) per-subnet index of non-seed entries in `known_addrs` (each bucket capped at
    /// `MAX_KNOWN_ADDRS_PER_SUBNET`) so `add_known_addr_with_flags` never scans all 1,024 entries.
    known_addrs_by_subnet: HashMap<SubnetKey, HashSet<String>>,
    seed_addrs: Vec<String>,
    dns_seeds: Vec<String>,
    dns_seed_addrs: HashSet<String>,
    dns_seed_ips: HashSet<IpAddr>,
    peers_file: Option<PathBuf>,
    explicit_peers: HashSet<String>,
    explicit_peer_ips: HashSet<IpAddr>,
    connecting_addrs: HashSet<String>,
    probing_addrs: HashSet<String>,
    feeler_queue: VecDeque<(u64, SocketAddr)>,
    feeler_queued_addrs: HashSet<String>,
    pending_blocks: HashMap<Hash32, PendingBlockEntry>,
    pending_block_bytes: usize,
    needed_best_headers: HashSet<Hash32>,
    failed_block_peers: HashMap<Hash32, HashMap<u64, Instant>>,
    ip_scores: HashMap<IpBanKey, (u32, Instant)>,
    banned_ips: HashMap<IpBanKey, BanEntry>,
    ban_duration: Duration,
    dandelion: DandelionState,
    recent_tx_rejects: RecentTxRejectCache,
}

impl P2pState {
    fn prune_expired_bans(&mut self) {
        let now = Instant::now();
        let expired: Vec<IpBanKey> = self
            .banned_ips
            .iter()
            .filter(|(_, entry)| now >= entry.expires_at)
            .map(|(ip, _)| *ip)
            .collect();
        for ip in expired {
            self.banned_ips.remove(&ip);
            self.ip_scores.remove(&ip);
        }
        let score_ttl = self.ban_duration;
        self.ip_scores.retain(|k, (_, ts)| {
            self.banned_ips.contains_key(k) || now.duration_since(*ts) < score_ttl
        });
    }

    /// Check whether `ip` (or its IPv6 `/64` bucket) is currently banned in O(1), lazily removing
    /// expired entries. Full sweeps run periodically in `maintain_peers` and when approaching capacity.
    fn is_banned(&mut self, ip: IpAddr) -> bool {
        let key = ip_ban_key(ip);
        let Some(entry) = self.banned_ips.get(&key) else {
            return false;
        };
        if Instant::now() >= entry.expires_at {
            self.banned_ips.remove(&key);
            self.ip_scores.remove(&key);
            return false;
        }
        true
    }

    fn record_misbehavior_locked(&mut self, ip: IpAddr, delta: u32, reason: &str) -> bool {
        let key = ip_ban_key(ip);
        let _ = self.is_banned(ip);
        if self.banned_ips.len() >= (MAX_BANNED_IPS * 3) / 4
            || self.ip_scores.len() >= MAX_IP_SCORES
        {
            self.prune_expired_bans();
        }
        let now = Instant::now();
        if !self.ip_scores.contains_key(&key) && self.ip_scores.len() >= MAX_IP_SCORES {
            if let Some(evict_key) = self
                .ip_scores
                .iter()
                .filter(|(k, _)| !self.banned_ips.contains_key(*k))
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(k, _)| *k)
                .or_else(|| {
                    self.ip_scores
                        .iter()
                        .min_by_key(|(_, (_, ts))| *ts)
                        .map(|(k, _)| *k)
                })
            {
                self.ip_scores.remove(&evict_key);
            }
        }
        let entry = self.ip_scores.entry(key).or_insert((0, now));
        entry.0 = entry.0.saturating_add(delta);
        entry.1 = now;
        let score = entry.0;
        if score >= BAN_THRESHOLD {
            let now_unix = unix_now_secs();
            let dur = self.ban_duration;
            let expires_unix = now_unix.saturating_add(dur.as_secs());
            if !self.banned_ips.contains_key(&key) && self.banned_ips.len() >= MAX_BANNED_IPS {
                if let Some(oldest_ban) = self
                    .banned_ips
                    .iter()
                    .min_by_key(|(_, b)| b.expires_at)
                    .map(|(k, _)| *k)
                {
                    self.banned_ips.remove(&oldest_ban);
                }
            }
            self.banned_ips.insert(
                key,
                BanEntry {
                    score,
                    reason: reason.to_string(),
                    banned_at_unix: now_unix,
                    expires_at_unix: expires_unix,
                    expires_at: now + dur,
                },
            );
            eprintln!(
                "[p2p] banned {key} for {}s (score={score}, reason={reason})",
                dur.as_secs()
            );
            // Disconnect all active sessions from this IP / IPv6 /64 bucket immediately.
            let to_drop: Vec<u64> = self
                .sessions
                .iter()
                .filter(|(_, s)| ip_ban_key(s.remote_addr.ip()) == key)
                .map(|(id, _)| *id)
                .collect();
            for id in to_drop {
                if let Some(sess) = self.remove_session(id) {
                    let _ = sess.shutdown_stream.shutdown(Shutdown::Both);
                }
            }
            return true;
        }
        false
    }

    fn note_failed_block_peer(&mut self, hash: Hash32, session_id: u64, now: Instant) {
        if !self.failed_block_peers.contains_key(&hash)
            && self.failed_block_peers.len() >= MAX_INFLIGHT_FAILED_HASHES
        {
            self.prune_failed_block_peers(now);
            if self.failed_block_peers.len() >= MAX_INFLIGHT_FAILED_HASHES {
                if let Some(evict) = self
                    .failed_block_peers
                    .iter()
                    .min_by_key(|(_, peers)| peers.values().max().copied().unwrap_or(now))
                    .map(|(h, _)| *h)
                {
                    self.failed_block_peers.remove(&evict);
                }
            }
        }
        self.failed_block_peers
            .entry(hash)
            .or_default()
            .insert(session_id, now + INFLIGHT_FAILED_PEER_TTL);
    }

    fn prune_failed_block_peers(&mut self, now: Instant) {
        self.failed_block_peers.retain(|_, peers| {
            peers.retain(|_, expiry| now < *expiry);
            !peers.is_empty()
        });
    }

    fn is_failed_peer_for_block(&self, hash: &Hash32, session_id: u64, now: Instant) -> bool {
        self.failed_block_peers
            .get(hash)
            .and_then(|peers| peers.get(&session_id))
            .map(|&expiry| now < expiry)
            .unwrap_or(false)
    }

    fn outbound_count(&self) -> usize {
        self.sessions
            .values()
            .filter(|s| s.direction == PeerDirection::Outbound)
            .count()
    }

    fn inbound_count(&self) -> usize {
        self.sessions
            .values()
            .filter(|s| s.direction == PeerDirection::Inbound)
            .count()
    }

    /// IPs of `direction` readers whose session was already dropped but whose thread still runs.
    fn draining_readers(&self, direction: PeerDirection) -> impl Iterator<Item = IpAddr> + '_ {
        self.session_readers
            .iter()
            .filter(move |(id, (dir, _))| *dir == direction && !self.sessions.contains_key(*id))
            .map(|(_, (_, ip))| *ip)
    }

    /// Outbound slots in use. A dropped session keeps its slot until its reader thread exits, so
    /// redialing can never accumulate blocked readers.
    fn outbound_slots_used(&self) -> usize {
        self.outbound_count() + self.draining_readers(PeerDirection::Outbound).count()
    }

    /// Whether one more inbound reader thread fits under `max_inbound + MAX_DRAINING_INBOUND`.
    /// Inbound needs the allowance because eviction admits the newcomer before the victim's
    /// reader has exited.
    fn inbound_reader_available(&self) -> bool {
        let live = self.inbound_count() + self.draining_readers(PeerDirection::Inbound).count();
        live < self.max_inbound + MAX_DRAINING_INBOUND
    }

    fn non_seed_outbound_count(&self) -> usize {
        self.sessions
            .values()
            .filter(|s| s.direction == PeerDirection::Outbound && !s.is_dns_seed)
            .count()
    }

    fn is_dns_seed_addr(&self, addr: Option<&str>, ip: IpAddr) -> bool {
        if self.is_explicit_peer(addr, ip) {
            return false;
        }
        let ip = canonical_ip(ip);
        addr.map(|a| self.dns_seed_addrs.contains(a))
            .unwrap_or(false)
            || self.dns_seed_ips.contains(&ip)
    }

    fn inbound_per_ip_ok(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        if is_loopback_ip(ip) {
            return true;
        }
        let bucket = ip_ban_key(ip);
        let per_bucket = self
            .sessions
            .values()
            .filter(|s| {
                s.direction == PeerDirection::Inbound && ip_ban_key(s.remote_addr.ip()) == bucket
            })
            .count();
        let draining = self
            .draining_readers(PeerDirection::Inbound)
            .filter(|ip| ip_ban_key(*ip) == bucket)
            .count();
        per_bucket + draining < MAX_INBOUND_PER_IP
    }

    fn can_accept_inbound(&self, ip: IpAddr) -> bool {
        if self.max_inbound == 0 || !self.inbound_per_ip_ok(ip) || !self.inbound_reader_available()
        {
            return false;
        }
        if self.inbound_count() < self.max_inbound {
            return true;
        }
        self.select_inbound_eviction_victim(Instant::now())
            .is_some()
    }

    /// Select an inbound session to evict when inbound slots are full.
    ///
    /// - In `--seed-mode`, newcomers are never locked out: we prefer evicting idle peers that have
    ///   already received `MSG_PEERS` (and are not actively syncing), then duplicate-IP peers,
    ///   then the oldest inbound peer.
    /// - In normal node mode, eviction only triggers for nodes with `max_inbound >= 16` and only
    ///   for idle peers connected for at least `NORMAL_INBOUND_EVICT_MIN_AGE` (5 min), preserving
    ///   strict hard caps for small `--max-inbound` configurations.
    fn select_inbound_eviction_victim(&self, now: Instant) -> Option<u64> {
        if self.max_inbound == 0 || self.inbound_count() < self.max_inbound {
            return None;
        }
        if !self.seed_mode && self.max_inbound < 16 {
            return None;
        }
        let mut ip_counts: HashMap<IpBanKey, usize> = HashMap::new();
        for s in self.sessions.values() {
            if s.direction == PeerDirection::Inbound {
                *ip_counts.entry(ip_ban_key(s.remote_addr.ip())).or_insert(0) += 1;
            }
        }
        self.sessions
            .values()
            .filter(|s| s.direction == PeerDirection::Inbound)
            .filter(|s| {
                if self.seed_mode {
                    true
                } else {
                    let syncing = s
                        .last_sync_served
                        .map(|t| now.duration_since(t) < SEED_MODE_SYNC_GRACE)
                        .unwrap_or(false)
                        || !s.inflight_blocks.is_empty();
                    !syncing && now.duration_since(s.connected_at) >= NORMAL_INBOUND_EVICT_MIN_AGE
                }
            })
            .max_by(|a, b| {
                let key = |s: &&PeerSession| {
                    let not_syncing = s
                        .last_sync_served
                        .map(|t| now.duration_since(t) >= SEED_MODE_SYNC_GRACE)
                        .unwrap_or(true)
                        && s.inflight_blocks.is_empty();
                    let dup_ip = ip_counts
                        .get(&ip_ban_key(s.remote_addr.ip()))
                        .copied()
                        .unwrap_or(1)
                        > 1;
                    let age = now.duration_since(s.connected_at);
                    (not_syncing, s.served_peers, dup_ip, age)
                };
                key(a).cmp(&key(b))
            })
            .map(|s| s.id)
    }

    /// Count distinct non-self, non-dns-seed gossipable peer addresses known to this node.
    fn gossipable_community_peer_count(&self, now: Instant) -> usize {
        let mut count = 0usize;
        for (a, info) in &self.known_addrs {
            if info.is_dns_seed || info.failures > 0 {
                continue;
            }
            let sock = a.parse::<SocketAddr>().ok();
            let banned = sock
                .map(|sa| self.is_banned_at(sa.ip(), now))
                .unwrap_or(false);
            if !banned && !self.is_self_target(a, sock) {
                count += 1;
            }
        }
        count
    }

    fn advertised_listen_addr(&self) -> String {
        if self.no_announce || self.max_inbound == 0 {
            return String::new();
        }
        self.external_addr
            .clone()
            .unwrap_or_else(|| self.effective_listen_addr.clone())
    }

    fn is_explicit_peer(&self, addr: Option<&str>, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        addr.map(|a| self.explicit_peers.contains(a))
            .unwrap_or(false)
            || self.explicit_peer_ips.contains(&ip)
    }

    /// Check whether dialing `(addr, ip)` as a new outbound peer satisfies slot bounds and
    /// subnet diversity (`/16` for IPv4, `/32` for native IPv6).
    /// Explicitly configured peers (`--peer` / RPC `add_peer`) bypass the subnet diversity check
    /// so home-LAN clusters can full-mesh freely while gossiped/DNS peers remain strictly checked.
    fn can_add_outbound(&self, addr: Option<&str>, ip: IpAddr) -> bool {
        if self.outbound_slots_used() >= MAX_OUTBOUND {
            return false;
        }
        if !self.is_explicit_peer(addr, ip) {
            if let Some(subnet) = peer_subnet_key(ip) {
                let clash = self.sessions.values().any(|s| {
                    s.direction == PeerDirection::Outbound
                        && peer_subnet_key(s.remote_addr.ip()) == Some(subnet)
                });
                if clash {
                    return false;
                }
            }
        }
        true
    }

    /// Check whether dialing `ip` as a new outbound peer satisfies slot bounds and subnet diversity
    /// (`/16` for IPv4, `/32` for native IPv6).
    fn can_add_outbound_ip(&self, ip: IpAddr) -> bool {
        self.can_add_outbound(None, ip)
    }

    fn is_banned_at(&self, ip: IpAddr, now: Instant) -> bool {
        let key = ip_ban_key(ip);
        self.banned_ips
            .get(&key)
            .map(|b| now < b.expires_at)
            .unwrap_or(false)
    }

    /// Select up to `deficit` outbound dial candidates from `known_addrs`, skipping banned IPs,
    /// self targets, already-connected peers, and `/16`/`/32` subnet clashes (both against active
    /// outbound sessions and within the batch being dialed) so subnet-diverse candidates are not
    /// starved or penalized as dial failures.
    /// Select up to `deficit` outbound dial candidates from `known_addrs`, skipping banned IPs,
    /// self targets, already-connected peers, and `/16`/`/32` subnet clashes.
    ///
    /// Priority tiers (randomized within each tier so clients distribute load evenly across the
    /// peer mesh instead of hammering the same lexicographically lowest IPs):
    /// 0. Explicit `--peer` entries (`is_seed`)
    /// 1. Community/gossiped/persisted peers (`!is_seed && !is_dns_seed`)
    /// 2. DNS-seed bootstrap peers (`is_dns_seed`) — ONLY dialed while `non_seed_outbound_count()`
    ///    is below `MIN_NON_SEED_OUTBOUND_BEFORE_RELEASE`, so nodes naturally stop camping on seeds.
    fn select_dial_candidates(&self, now: Instant) -> Vec<String> {
        let deficit = MAX_OUTBOUND.saturating_sub(self.outbound_slots_used());
        if deficit == 0 {
            return Vec::new();
        }
        let allow_dns_seeds = self.non_seed_outbound_count() < MIN_NON_SEED_OUTBOUND_BEFORE_RELEASE;
        let mut occupied_subnets: HashSet<SubnetKey> = self
            .sessions
            .values()
            .filter(|s| s.direction == PeerDirection::Outbound)
            .filter_map(|s| peer_subnet_key(s.remote_addr.ip()))
            .collect();
        for addr in &self.connecting_addrs {
            if let Ok(sa) = addr.parse::<SocketAddr>() {
                if !self.is_explicit_peer(Some(addr), sa.ip()) {
                    if let Some(sub) = peer_subnet_key(sa.ip()) {
                        occupied_subnets.insert(sub);
                    }
                }
            }
        }

        let mut rng = rand::thread_rng();
        let mut candidates: Vec<(u8, u32, u64, String)> = self
            .known_addrs
            .iter()
            .filter(|(a, info)| {
                if info.is_dns_seed && !info.is_seed && !allow_dns_seeds {
                    return false;
                }
                if now < info.next_retry || self.connecting_addrs.contains(*a) {
                    return false;
                }
                let sock = a.parse::<SocketAddr>().ok();
                if self.is_self_target(a, sock) || self.is_already_connected(a, sock) {
                    return false;
                }
                if let Some(sa) = sock {
                    if self.is_banned_at(sa.ip(), now) {
                        return false;
                    }
                    if !self.is_explicit_peer(Some(a), sa.ip()) {
                        if let Some(sub) = peer_subnet_key(sa.ip()) {
                            if occupied_subnets.contains(&sub) {
                                return false;
                            }
                        }
                    }
                }
                true
            })
            .map(|(a, info)| {
                let tier = if info.is_seed {
                    0u8
                } else if !info.is_dns_seed {
                    1u8
                } else {
                    2u8
                };
                (tier, info.failures, rng.gen::<u64>(), a.clone())
            })
            .collect();
        candidates.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });

        let mut selected = Vec::with_capacity(deficit);
        for (_, _, _, addr) in candidates {
            if selected.len() >= deficit {
                break;
            }
            if let Ok(sa) = addr.parse::<SocketAddr>() {
                if !self.is_explicit_peer(Some(&addr), sa.ip()) {
                    if let Some(sub) = peer_subnet_key(sa.ip()) {
                        if !occupied_subnets.insert(sub) {
                            continue;
                        }
                    }
                }
            }
            selected.push(addr);
        }
        selected
    }

    /// Return `true` if there is at least one healthy, ready-to-dial, non-DNS-seed peer candidate
    /// in `known_addrs` that wouldn't clash with our existing non-seed outbound `/16`/`/32` subnets.
    fn has_fresh_non_seed_dial_candidate(&self, now: Instant) -> bool {
        let non_seed_subnets: HashSet<SubnetKey> = self
            .sessions
            .values()
            .filter(|s| s.direction == PeerDirection::Outbound && !s.is_dns_seed)
            .filter_map(|s| peer_subnet_key(s.remote_addr.ip()))
            .collect();
        self.known_addrs.iter().any(|(a, info)| {
            if info.is_dns_seed || info.failures > 0 || now < info.next_retry {
                return false;
            }
            if self.connecting_addrs.contains(a) {
                return false;
            }
            let sock = a.parse::<SocketAddr>().ok();
            if self.is_self_target(a, sock) || self.is_already_connected(a, sock) {
                return false;
            }
            if let Some(sa) = sock {
                if self.is_banned_at(sa.ip(), now) {
                    return false;
                }
                if !self.is_explicit_peer(Some(a), sa.ip()) {
                    if let Some(sub) = peer_subnet_key(sa.ip()) {
                        if non_seed_subnets.contains(&sub) {
                            return false;
                        }
                    }
                }
            }
            true
        })
    }

    fn is_self_target(&self, addr_str: &str, sock: Option<SocketAddr>) -> bool {
        if addr_str == self.effective_listen_addr {
            return true;
        }
        if let Some(ref ext) = self.external_addr {
            if ext.eq_ignore_ascii_case(addr_str) {
                return true;
            }
        }
        let candidate_sock = sock.or_else(|| addr_str.parse::<SocketAddr>().ok());
        if let Some(sa) = candidate_sock {
            if self.external_sock_addrs.contains(&sa) {
                return true;
            }
        }
        let (Some(bound), Some(sa)) = (self.bound_sock_addr, candidate_sock) else {
            return false;
        };
        if bound == sa {
            return true;
        }
        bound.port() == sa.port()
            && (bound.ip() == sa.ip() || (bound.ip().is_unspecified() && is_loopback_ip(sa.ip())))
    }

    /// Snapshot up to `MAX_PERSISTED_PEERS` healthy, non-banned, non-self peer addresses for
    /// writing to `<data-dir>/peers.json`. Connected peers' routable addresses are prioritized.
    fn healthy_peers_snapshot(&mut self) -> Vec<String> {
        self.prune_expired_bans();
        let mut out = Vec::new();
        let mut seen = HashSet::new();

        // 1. Currently connected peers' routable addresses (excluding bootstrap-only DNS seeds
        //    so clients graduate off seed nodes onto community peers across restarts).
        let mut active_addrs: Vec<String> = Vec::new();
        for sess in self.sessions.values() {
            if sess.is_dns_seed {
                continue;
            }
            if self
                .banned_ips
                .contains_key(&ip_ban_key(sess.remote_addr.ip()))
            {
                continue;
            }
            if let Some(ref adv) = sess.advertised_addr {
                active_addrs.push(adv.clone());
            } else if let Some(ref dial) = sess.dial_addr {
                active_addrs.push(dial.clone());
            }
        }
        active_addrs.sort();
        for addr in active_addrs {
            if out.len() >= MAX_PERSISTED_PEERS {
                break;
            }
            let sock = addr.parse::<SocketAddr>().ok();
            let is_dns = sock
                .map(|sa| self.is_dns_seed_addr(Some(&addr), sa.ip()))
                .unwrap_or_else(|| self.dns_seed_addrs.contains(&addr));
            let banned = sock
                .map(|sa| self.banned_ips.contains_key(&ip_ban_key(sa.ip())))
                .unwrap_or(false);
            if !is_dns
                && !banned
                && is_valid_persisted_peer_addr(&addr)
                && !self.is_self_target(&addr, sock)
                && seen.insert(addr.clone())
            {
                out.push(addr);
            }
        }

        // 2. Remaining healthy known non-DNS-seed addresses (0 consecutive dial failures).
        let mut healthy_known: Vec<String> = self
            .known_addrs
            .iter()
            .filter(|(_, info)| info.failures == 0 && !info.is_dns_seed)
            .map(|(a, _)| a.clone())
            .collect();
        healthy_known.sort();
        for addr in healthy_known {
            if out.len() >= MAX_PERSISTED_PEERS {
                break;
            }
            let sock = addr.parse::<SocketAddr>().ok();
            let banned = sock
                .map(|sa| self.banned_ips.contains_key(&ip_ban_key(sa.ip())))
                .unwrap_or(false);
            if !banned
                && is_valid_persisted_peer_addr(&addr)
                && !self.is_self_target(&addr, sock)
                && seen.insert(addr.clone())
            {
                out.push(addr);
            }
        }

        out
    }

    fn is_already_connected(&self, addr_str: &str, sock: Option<SocketAddr>) -> bool {
        let canon_sock = sock.map(canonical_sock_addr);
        self.sessions.values().any(|s| {
            (s.direction == PeerDirection::Outbound && s.dial_addr.as_deref() == Some(addr_str))
                || canon_sock
                    .map(|sa| canonical_sock_addr(s.remote_addr) == sa)
                    .unwrap_or(false)
        })
    }

    fn remove_session(&mut self, session_id: u64) -> Option<PeerSession> {
        let sess = self.sessions.remove(&session_id)?;
        if let Some((nonce, _)) = sess.pending_ping {
            if self.outbound_ping_nonces.get(&nonce) == Some(&session_id) {
                self.outbound_ping_nonces.remove(&nonce);
            }
        }
        Some(sess)
    }

    fn set_session_pending_ping(&mut self, session_id: u64, nonce: u64, sent_at: Instant) {
        let Some(sess) = self.sessions.get_mut(&session_id) else {
            return;
        };
        let is_outbound = sess.direction == PeerDirection::Outbound;
        if let Some((old_nonce, _)) = sess.pending_ping {
            if self.outbound_ping_nonces.get(&old_nonce) == Some(&session_id) {
                self.outbound_ping_nonces.remove(&old_nonce);
            }
        }
        sess.pending_ping = Some((nonce, sent_at));
        if is_outbound {
            self.outbound_ping_nonces.insert(nonce, session_id);
        }
    }

    fn clear_session_pending_ping(&mut self, session_id: u64, nonce: u64) {
        if let Some(sess) = self.sessions.get_mut(&session_id) {
            if let Some((expected, sent_at)) = sess.pending_ping {
                if expected == nonce {
                    sess.last_rtt_ms = Some(sent_at.elapsed().as_millis() as u64);
                    sess.pending_ping = None;
                    if self.outbound_ping_nonces.get(&nonce) == Some(&session_id) {
                        self.outbound_ping_nonces.remove(&nonce);
                    }
                }
            }
        }
    }

    fn remove_known_addr(&mut self, addr: &str) -> Option<KnownAddrInfo> {
        let info = self.known_addrs.remove(addr)?;
        if !info.is_seed {
            if let Some(sub) = info.subnet {
                if let Some(bucket) = self.known_addrs_by_subnet.get_mut(&sub) {
                    bucket.remove(addr);
                    if bucket.is_empty() {
                        self.known_addrs_by_subnet.remove(&sub);
                    }
                }
            }
        }
        Some(info)
    }

    fn add_known_addr(&mut self, addr: String, is_seed: bool) -> bool {
        self.add_known_addr_with_flags(addr, is_seed, false)
    }

    fn add_known_addr_with_flags(
        &mut self,
        addr: String,
        is_seed: bool,
        is_dns_seed: bool,
    ) -> bool {
        let parsed_sock = addr.parse::<SocketAddr>().ok();
        if addr.is_empty()
            || addr.len() > MAX_ADVERTISED_ADDR_LEN
            || self.is_self_target(&addr, parsed_sock)
        {
            return false;
        }
        let now = Instant::now();
        if let Some(existing) = self.known_addrs.get_mut(&addr) {
            if is_seed {
                let old_sub = (!existing.is_seed).then_some(existing.subnet).flatten();
                existing.is_seed = true;
                existing.is_dns_seed = false;
                if let Some(sub) = old_sub {
                    if let Some(bucket) = self.known_addrs_by_subnet.get_mut(&sub) {
                        bucket.remove(&addr);
                        if bucket.is_empty() {
                            self.known_addrs_by_subnet.remove(&sub);
                        }
                    }
                }
            } else if is_dns_seed && !existing.is_seed {
                existing.is_dns_seed = true;
            }
            return false;
        }
        let subnet = parsed_sock.and_then(|sa| peer_subnet_key(sa.ip()));
        if !is_seed {
            if let Some(sub) = subnet {
                if let Some(bucket) = self.known_addrs_by_subnet.get(&sub) {
                    if bucket.len() >= MAX_KNOWN_ADDRS_PER_SUBNET {
                        // O(1) scan limited to at most MAX_KNOWN_ADDRS_PER_SUBNET (16) entries;
                        // zero SocketAddr re-parsing under the global state lock.
                        let mut subnet_victim: Option<(String, u32, Instant)> = None;
                        for k in bucket {
                            let Some(info) = self.known_addrs.get(k) else {
                                continue;
                            };
                            if !info.tried && info.failures > 0 {
                                let replace = match &subnet_victim {
                                    None => true,
                                    Some((_, vf, vl)) => {
                                        info.failures > *vf
                                            || (info.failures == *vf && info.last_added < *vl)
                                    }
                                };
                                if replace {
                                    subnet_victim = Some((k.clone(), info.failures, info.last_added));
                                }
                            }
                        }
                        match subnet_victim {
                            Some((vk, _, _)) => {
                                self.remove_known_addr(&vk);
                            }
                            None => return false,
                        }
                    }
                }
            }
        }
        if self.known_addrs.len() >= MAX_KNOWN_ADDRS {
            // Prefer evicting unproven (`!tried`) non-seed addresses before `tried` peers,
            // prioritizing entries with dial failures, then oldest `last_added`.
            // Unproven gossip cannot evict healthy (`failures == 0`) `tried` peers.
            let victim = self
                .known_addrs
                .iter()
                .filter(|(_, info)| !info.is_seed && !info.tried)
                .max_by(|a, b| {
                    a.1.failures
                        .cmp(&b.1.failures)
                        .then_with(|| b.1.last_added.cmp(&a.1.last_added))
                })
                .or_else(|| {
                    self.known_addrs
                        .iter()
                        .filter(|(_, info)| !info.is_seed && (is_seed || info.failures > 0))
                        .max_by(|a, b| {
                            a.1.failures
                                .cmp(&b.1.failures)
                                .then_with(|| b.1.last_added.cmp(&a.1.last_added))
                        })
                })
                .map(|(k, _)| k.clone());
            match victim {
                Some(k) => {
                    self.remove_known_addr(&k);
                }
                None => return false,
            }
        }
        if !is_seed {
            if let Some(sub) = subnet {
                self.known_addrs_by_subnet
                    .entry(sub)
                    .or_default()
                    .insert(addr.clone());
            }
        }
        self.known_addrs.insert(
            addr,
            KnownAddrInfo {
                is_seed,
                is_dns_seed: is_dns_seed && !is_seed,
                tried: false,
                failures: 0,
                next_retry: now,
                last_added: now,
                subnet,
            },
        );
        true
    }

    fn apply_dial_backoff(info: &mut KnownAddrInfo, now: Instant) {
        info.failures = info.failures.saturating_add(1);
        let shift = info.failures.min(5);
        info.next_retry = now + Duration::from_secs(15 * (1u64 << shift));
    }

    fn record_dial_failure(&mut self, addr: &str) {
        let now = Instant::now();
        let remove = if let Some(info) = self.known_addrs.get_mut(addr) {
            Self::apply_dial_backoff(info, now);
            !info.is_seed && info.failures >= 3
        } else {
            false
        };
        if remove {
            self.remove_known_addr(addr);
        }
    }

    fn record_dial_success(&mut self, addr: &str) {
        if let Some(info) = self.known_addrs.get_mut(addr) {
            info.tried = true;
            info.failures = 0;
            info.next_retry = Instant::now();
        }
    }

    /// Record an outbound session that connected over TCP but closed or timed out before
    /// receiving `MSG_HELLO` (e.g., remote hit `MAX_INBOUND` or `MAX_INBOUND_PER_IP`).
    /// Applies exponential backoff (`30s -> 60s -> 120s -> 240s -> 480s`) without evicting the
    /// peer from `known_addrs`, preventing both 5-second redial storms and immediate re-insertion
    /// with `failures = 0` from subsequent `MSG_PEERS` gossip.
    fn record_handshake_rejection(&mut self, addr: &str) {
        let now = Instant::now();
        if let Some(info) = self.known_addrs.get_mut(addr) {
            Self::apply_dial_backoff(info, now);
        }
    }

    /// Apply appropriate retry backoff/cooldown when an outbound session terminates.
    fn note_outbound_disconnect(&mut self, sess: &PeerSession) {
        if sess.direction != PeerDirection::Outbound {
            return;
        }
        let Some(ref dial) = sess.dial_addr else {
            return;
        };
        if !sess.hello_received {
            self.record_handshake_rejection(dial);
        } else if sess.is_dns_seed {
            if let Some(info) = self.known_addrs.get_mut(dial) {
                let cooldown_until = Instant::now() + SEED_MODE_PEER_TTL;
                if info.next_retry < cooldown_until {
                    info.next_retry = cooldown_until;
                }
            }
        }
    }

    fn buffer_pending_block(&mut self, hash: Hash32, entry: PendingBlockEntry) {
        if self.pending_blocks.contains_key(&hash) {
            return;
        }
        // Preserve lowest-height blocks (needed immediately to drain into the active chain) by
        // evicting highest-height buffered blocks when hitting count or byte caps. If the incoming
        // block is higher than everything already buffered, drop it instead of evicting closer blocks.
        while self.pending_blocks.len() >= MAX_PENDING_BLOCKS
            || self.pending_block_bytes.saturating_add(entry.size_bytes) > MAX_PENDING_BLOCK_BYTES
        {
            let victim = self
                .pending_blocks
                .iter()
                .max_by_key(|(_, e)| e.height)
                .map(|(h, e)| (*h, e.height));
            match victim {
                Some((vh, vheight)) if vheight > entry.height => {
                    if let Some(removed) = self.pending_blocks.remove(&vh) {
                        self.pending_block_bytes =
                            self.pending_block_bytes.saturating_sub(removed.size_bytes);
                    }
                }
                _ => return,
            }
        }
        self.pending_block_bytes = self.pending_block_bytes.saturating_add(entry.size_bytes);
        self.pending_blocks.insert(hash, entry);
    }

    fn take_pending_children(&mut self, parent_hash: &Hash32) -> Vec<(Hash32, PendingBlockEntry)> {
        let child_hashes: Vec<Hash32> = self
            .pending_blocks
            .iter()
            .filter(|(_, e)| &e.block.header.prev_hash == parent_hash)
            .map(|(h, _)| *h)
            .collect();
        let mut out = Vec::with_capacity(child_hashes.len());
        for h in child_hashes {
            if let Some(e) = self.pending_blocks.remove(&h) {
                self.pending_block_bytes = self.pending_block_bytes.saturating_sub(e.size_bytes);
                out.push((h, e));
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Shared NodeContext
// ---------------------------------------------------------------------------

/// Shared node state used by P2P and JSON-RPC threads.
///
/// Lock hierarchy (strictly enforced to prevent deadlocks):
/// `p2p_pow` -> `chain`; `state` is never held while acquiring `p2p_pow` or `chain`.
pub struct NodeContext {
    pub chain: Mutex<ChainState>,
    utxo_reader: UtxoReadHandle,
    pub listen_addr: String,
    p2p_magic: [u8; 4],
    p2p_pow: Mutex<P2pPow>,
    /// Header batches that have finished phase 1 of `add_headers_batch_validated`.
    #[cfg(test)]
    header_batches_prepared: AtomicUsize,
    state: Mutex<P2pState>,
    global_queued_bytes: Arc<AtomicUsize>,
    next_session_id: AtomicU64,
    dns_resolving: AtomicBool,
    shutdown: AtomicBool,
    shutdown_hooks: Mutex<Vec<Box<dyn FnOnce() + Send>>>,
}

impl NodeContext {
    pub fn new(chain: ChainState, listen_addr: String, initial_peers: Vec<String>) -> Arc<Self> {
        Self::new_with_config(
            chain,
            NodeContextConfig {
                listen_addr,
                initial_peers,
                external_addr: None,
                dns_seeds: Vec::new(),
                peers_file: None,
                max_inbound: None,
                no_announce: false,
                seed_mode: false,
            },
        )
    }

    pub fn new_with_config(chain: ChainState, config: NodeContextConfig) -> Arc<Self> {
        let p2p_magic = chain.params.p2p_magic;
        let network = chain.params.network;
        let listen_addr = config.listen_addr;
        let seed_mode = config.seed_mode;
        let default_max_in = if seed_mode {
            SEED_MODE_DEFAULT_MAX_INBOUND
        } else {
            MAX_INBOUND
        };
        let max_inbound = config
            .max_inbound
            .unwrap_or(default_max_in)
            .min(MAX_INBOUND_HARD_LIMIT);
        let no_announce = config.no_announce || max_inbound == 0;
        let external_addr = config
            .external_addr
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s.len() <= MAX_ADVERTISED_ADDR_LEN);
        let mut external_sock_addrs = Vec::new();
        if let Some(ref ext) = external_addr {
            if let Ok(sa) = ext.parse::<SocketAddr>() {
                external_sock_addrs.push(sa);
            }
        }

        let mut dns_seeds = Vec::new();
        let mut seen_dns = HashSet::new();
        for s in config.dns_seeds {
            let trimmed = s.trim().to_string();
            if !trimmed.is_empty() && seen_dns.insert(trimmed.clone()) {
                dns_seeds.push(trimmed);
            }
        }

        let mut state = P2pState {
            network,
            effective_listen_addr: listen_addr.clone(),
            external_addr,
            external_sock_addrs,
            bound_sock_addr: None,
            max_inbound,
            no_announce,
            seed_mode,
            sessions: HashMap::new(),
            outbound_ping_nonces: HashMap::new(),
            session_readers: HashMap::new(),
            known_addrs: HashMap::new(),
            known_addrs_by_subnet: HashMap::new(),
            seed_addrs: Vec::new(),
            dns_seeds,
            dns_seed_addrs: HashSet::new(),
            dns_seed_ips: HashSet::new(),
            peers_file: config.peers_file.clone(),
            explicit_peers: HashSet::new(),
            explicit_peer_ips: HashSet::new(),
            connecting_addrs: HashSet::new(),
            probing_addrs: HashSet::new(),
            feeler_queue: VecDeque::new(),
            feeler_queued_addrs: HashSet::new(),
            pending_blocks: HashMap::new(),
            pending_block_bytes: 0,
            needed_best_headers: HashSet::new(),
            failed_block_peers: HashMap::new(),
            ip_scores: HashMap::new(),
            banned_ips: HashMap::new(),
            ban_duration: DEFAULT_BAN_DURATION,
            dandelion: DandelionState::new(DandelionConfig::default()),
            recent_tx_rejects: RecentTxRejectCache::new(
                MAX_RECENT_TX_REJECTS,
                TX_REJECT_CACHE_TTL,
            ),
        };

        // Explicit initial peers (`--peer`): bypass `/16` outbound subnet diversity.
        let mut seen_seeds = HashSet::new();
        for p in config.initial_peers {
            let trimmed = p.trim().to_string();
            if trimmed.is_empty() || trimmed.len() > MAX_ADVERTISED_ADDR_LEN {
                continue;
            }
            let sock = trimmed.parse::<SocketAddr>().ok();
            if state.is_self_target(&trimmed, sock) {
                continue;
            }
            state.explicit_peers.insert(trimmed.clone());
            if let Some(sa) = sock {
                state.explicit_peer_ips.insert(canonical_ip(sa.ip()));
            }
            state.add_known_addr(trimmed.clone(), true);
            if seen_seeds.insert(trimmed.clone()) {
                state.seed_addrs.push(trimmed);
            }
        }

        // Load previously persisted healthy peers from `<data-dir>/peers.json` (non-explicit).
        if let Some(ref path) = config.peers_file {
            if path.exists() {
                match load_peers_file(path) {
                    Ok(loaded) => {
                        let mut added = 0usize;
                        for addr in loaded {
                            if state.add_known_addr(addr, false) {
                                added += 1;
                            }
                        }
                        if added > 0 {
                            eprintln!("[p2p] loaded {added} saved peer(s) from {}", path.display());
                        }
                    }
                    Err(e) => {
                        eprintln!("[p2p] ignoring unreadable peers file: {e}");
                    }
                }
            }
        }

        let utxo_reader = chain.utxo_read_handle();
        Arc::new(Self {
            chain: Mutex::new(chain),
            utxo_reader,
            listen_addr,
            p2p_magic,
            p2p_pow: Mutex::new(P2pPow::new()),
            #[cfg(test)]
            header_batches_prepared: AtomicUsize::new(0),
            state: Mutex::new(state),
            global_queued_bytes: Arc::new(AtomicUsize::new(0)),
            next_session_id: AtomicU64::new(1),
            dns_resolving: AtomicBool::new(false),
            shutdown: AtomicBool::new(false),
            shutdown_hooks: Mutex::new(Vec::new()),
        })
    }

    /// Return total outbound frame bytes currently queued/in-flight across all peer sessions.
    pub fn global_queued_bytes(&self) -> usize {
        self.global_queued_bytes.load(Ordering::Acquire)
    }

    /// Return this node's 4-byte per-network P2P framing magic (`XSL1`/`XSLT`/`XSLD`).
    pub fn p2p_magic(&self) -> [u8; 4] {
        self.p2p_magic
    }

    /// Return the actual listen address (reflects OS-assigned port if bound to `:0`).
    pub fn effective_listen_addr(&self) -> String {
        self.state.lock().unwrap().effective_listen_addr.clone()
    }

    /// Return the address advertised in `MSG_HELLO` (`external_addr` when configured, else `effective_listen_addr`).
    pub fn advertised_listen_addr(&self) -> String {
        self.state.lock().unwrap().advertised_listen_addr()
    }

    /// Persist healthy known/connected peer addresses atomically to `peers_file` (if configured).
    /// Returns the number of peers written, or `0` if no `peers_file` is configured.
    pub fn save_peers(&self) -> std::io::Result<usize> {
        let (path, peers) = {
            let mut st = self.state.lock().unwrap();
            let Some(path) = st.peers_file.clone() else {
                return Ok(0);
            };
            let peers = st.healthy_peers_snapshot();
            (path, peers)
        };
        save_peers_file(&path, &peers)?;
        Ok(peers.len())
    }

    /// Enqueue resolved DNS seed socket addresses as bootstrap-only non-explicit candidate peers
    /// (enforcing `/16`/`/32`, excluded from `peers.json`, and rotated off once enough non-seed
    /// community peers are connected). Returns the number of newly added candidate addresses.
    pub fn enqueue_resolved_dns_addrs(&self, addrs: &[SocketAddr]) -> usize {
        let mut st = self.state.lock().unwrap();
        let require_routable = matches!(st.network, Network::Mainnet | Network::Testnet);
        let mut added = 0usize;
        for &sa in addrs {
            if sa.port() == 0 || sa.ip().is_unspecified() || sa.ip().is_multicast() {
                continue;
            }
            if require_routable && !is_globally_routable_ip(sa.ip()) {
                continue;
            }
            let addr_str = sa.to_string();
            if st.is_self_target(&addr_str, Some(sa)) || st.is_banned(sa.ip()) {
                continue;
            }
            let is_explicit = st.is_explicit_peer(Some(&addr_str), sa.ip());
            if !is_explicit {
                st.dns_seed_addrs.insert(addr_str.clone());
                st.dns_seed_ips.insert(canonical_ip(sa.ip()));
            }
            if st.add_known_addr_with_flags(addr_str, false, !is_explicit) {
                added += 1;
            }
        }
        added
    }

    fn resolve_external_addr_hostname(&self) {
        let ext_to_resolve = {
            let st = self.state.lock().unwrap();
            st.external_addr
                .clone()
                .filter(|s| s.parse::<SocketAddr>().is_err())
        };
        if let Some(ext) = ext_to_resolve {
            match resolve_dns_seed(&ext) {
                Ok(resolved) if !resolved.is_empty() => {
                    let mut st = self.state.lock().unwrap();
                    for sa in resolved {
                        if !st.external_sock_addrs.contains(&sa) {
                            st.external_sock_addrs.push(sa);
                        }
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    eprintln!("[p2p] external_addr resolution note: {e}");
                }
            }
        }
    }

    /// Resolve configured `dns_seeds` (and hostname `external_addr` if needed) via `ToSocketAddrs`,
    /// expanding all returned IPv4/IPv6 records into candidate peers and initiating dials if slots
    /// are available. DNS failures log gently and never panic or ban.
    pub fn resolve_and_enqueue_dns_seeds(self: &Arc<Self>) -> usize {
        // Resolve hostname external_addr first so we never self-dial our own DNS A/AAAA record.
        self.resolve_external_addr_hostname();

        let (seeds, network) = {
            let st = self.state.lock().unwrap();
            (st.dns_seeds.clone(), st.network)
        };
        if seeds.is_empty() {
            return 0;
        }

        let mut total_added = 0usize;
        for seed in seeds {
            if self.is_shutdown() {
                break;
            }
            match resolve_dns_seed_for_network(&seed, network) {
                Ok(addrs) => {
                    let added = self.enqueue_resolved_dns_addrs(&addrs);
                    total_added += added;
                }
                Err(e) => {
                    eprintln!("[p2p] {e}");
                }
            }
        }

        if total_added > 0 && !self.is_shutdown() {
            let to_dial = {
                let st = self.state.lock().unwrap();
                st.select_dial_candidates(Instant::now())
            };
            for addr in to_dial {
                self.spawn_outbound_connect(addr);
            }
        }

        total_added
    }

    fn spawn_external_addr_resolution(self: &Arc<Self>) {
        if self.is_shutdown() {
            return;
        }
        let has_ext = {
            let st = self.state.lock().unwrap();
            st.external_addr
                .as_deref()
                .map(|s| s.parse::<SocketAddr>().is_err())
                .unwrap_or(false)
        };
        if !has_ext {
            return;
        }
        let ctx = Arc::clone(self);
        thread::spawn(move || {
            ctx.resolve_external_addr_hostname();
        });
    }

    fn spawn_dns_seed_resolution(self: &Arc<Self>) {
        if self.is_shutdown() {
            return;
        }
        let has_work = {
            let st = self.state.lock().unwrap();
            !st.dns_seeds.is_empty()
                || st
                    .external_addr
                    .as_deref()
                    .map(|s| s.parse::<SocketAddr>().is_err())
                    .unwrap_or(false)
        };
        if !has_work {
            return;
        }
        if self
            .dns_resolving
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let ctx = Arc::clone(self);
        thread::spawn(move || {
            let _ = ctx.resolve_and_enqueue_dns_seeds();
            ctx.dns_resolving.store(false, Ordering::Release);
        });
    }

    /// Signal background P2P threads to stop, persist `peers.json`, and disconnect all active peers.
    pub fn shutdown(&self) {
        if !self.shutdown.swap(true, Ordering::SeqCst) {
            if let Err(e) = self.save_peers() {
                eprintln!("[p2p] failed to persist peers.json on shutdown: {e}");
            }
        }
        let hooks = std::mem::take(&mut *self.shutdown_hooks.lock().unwrap());
        for hook in hooks {
            hook();
        }
        let mut st = self.state.lock().unwrap();
        st.outbound_ping_nonces.clear();
        for (_, sess) in st.sessions.drain() {
            let _ = sess.shutdown_stream.shutdown(Shutdown::Both);
        }
    }

    pub(crate) fn on_shutdown(&self, hook: impl FnOnce() + Send + 'static) {
        let mut hooks = self.shutdown_hooks.lock().unwrap();
        if self.is_shutdown() {
            drop(hooks);
            hook();
        } else {
            hooks.push(Box::new(hook));
        }
    }

    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Relaxed)
    }

    fn add_block_raw(
        &self,
        block: Block,
    ) -> Result<(u64, bool, Vec<Hash32>, Vec<Transaction>), ChainError> {
        // Phase 1 (brief `chain` lock only): run cheap header checks, duplicate check, and the
        // `LowWorkSideBranch` gate BEFORE touching RandomX or locking `p2p_pow`.
        let prepared = {
            let chain = self.chain.lock().unwrap();
            chain.prepare_block_pow(&block)?
        };

        // Phase 2 (holding ONLY `p2p_pow`, NEVER `chain`): verify RandomX PoW via
        // `VerifiedPowCache` so RPC, mempool, and sync are never blocked on RandomX cache init.
        let verified_pow = if let Some(ref item) = prepared {
            let mut pow = self.p2p_pow.lock().unwrap();
            match pow.verify_prepared(item) {
                Ok(true) => Some((item.seed, item.entry.hash)),
                Ok(false) => return Err(ChainError::InvalidPow),
                Err(e) => return Err(ChainError::Pow(e)),
            }
        } else {
            None
        };

        // Phase 3 (brief `chain` lock only): commit block reusing the verified `(seed, hash)` PoW.
        let mut chain = self.chain.lock().unwrap();
        let (height, became_tip) = chain.add_block_with_verified_pow(block, verified_pow, None)?;
        let confirmed = chain.take_confirmed_txids();
        let requeued = chain.take_reorg_requeued_txs();
        Ok((height, became_tip, confirmed, requeued))
    }

    fn finish_block_dandelion(&self, confirmed_txids: &[Hash32], requeued_txs: &[Transaction]) {
        {
            let mut st = self.state.lock().unwrap();
            // Always flush the recent tx reject cache on tip changes so previously missing-UTXO,
            // immature-coinbase, or low-fee transactions can be re-evaluated at the new height.
            st.recent_tx_rejects.clear();
            if !confirmed_txids.is_empty() || !requeued_txs.is_empty() {
                st.dandelion.prune_confirmed(confirmed_txids);
                for tx in requeued_txs {
                    let txid = tx.txid();
                    st.dandelion.unmark_fluffed(&txid);
                }
            }
        }
        for tx in requeued_txs {
            self.relay_tx(tx, false);
        }
    }

    /// Validate and insert a full block using the reusable P2P RandomX engine,
    /// pruning confirmed transactions from the Dandelion++ stem pool and fluff-relaying
    /// any reorg-requeued mempool transactions.
    pub fn add_block_validated(&self, block: Block) -> Result<(u64, bool), ChainError> {
        let (height, became_tip, confirmed, requeued) = self.add_block_raw(block)?;
        self.finish_block_dandelion(&confirmed, &requeued);
        Ok((height, became_tip))
    }

    /// Validate and insert a locally submitted/mined block, broadcasting the new tip block
    /// to peers BEFORE fluff-relaying any reorg-requeued transactions so peers update their
    /// UTXO set first.
    pub fn submit_local_block(&self, block: Block) -> Result<(u64, bool), ChainError> {
        let (height, became_tip, confirmed, requeued) = self.add_block_raw(block.clone())?;
        if became_tip {
            self.broadcast_block_except(&block, Some(height), None);
        }
        self.finish_block_dandelion(&confirmed, &requeued);
        Ok((height, became_tip))
    }

    /// Validate and insert a single 85-byte header using the reusable P2P RandomX engine.
    pub fn add_header_validated(&self, header: BlockHeader) -> Result<(u64, bool), ChainError> {
        let mut pow = self.p2p_pow.lock().unwrap();
        let mut chain = self.chain.lock().unwrap();
        chain.add_header(header, &mut pow.engine)
    }

    /// Validate and commit a batch of P2P headers without holding `chain` during RandomX PoW
    /// verification and committing the entire verified batch in a single atomic `redb` write
    /// transaction (1 fsync instead of N).
    ///
    /// Returns `(newly_inserted, known_or_inserted, max_height_and_hash, first_error)`.
    fn add_headers_batch_validated(
        &self,
        headers: &[BlockHeader],
    ) -> (usize, usize, Option<(u64, Hash32)>, Option<ChainError>) {
        // Phase 1: cheap context checks & duplicate filtering under `chain` lock only.
        let batch = {
            let chain = self.chain.lock().unwrap();
            chain.prepare_headers_batch(headers)
        };
        let known_count = batch.known_count;
        let mut max_tip = batch.max_known;
        let mut first_err = batch.error;
        #[cfg(test)]
        self.header_batches_prepared.fetch_add(1, Ordering::SeqCst);

        if batch.prepared.is_empty() {
            return (0, known_count, max_tip, first_err);
        }

        // Phase 2: RandomX PoW verification in bounded chunks holding ONLY `p2p_pow` (never `chain`)
        // so JSON-RPC (explorer) and P2P reads are never stalled by header PoW verification.
        //
        // During initial sync many peers deliver the same batch at once and all pass phase 1 before
        // any of them commits, so skip headers another thread has verified or committed since.
        let mut verified = Vec::with_capacity(batch.prepared.len());
        let mut pow_failed = false;
        for chunk in batch.prepared.chunks(HEADER_POW_CHUNK_SIZE) {
            if self.is_shutdown() {
                break;
            }
            let mut pow = self.p2p_pow.lock().unwrap();
            // Brief `chain` read (released before any hashing), only for uncached headers.
            // Stored headers already passed PoW; phase 3 skips them and re-checks invalidations.
            let committed: HashSet<Hash32> = if chunk.iter().all(|item| pow.is_verified(item)) {
                HashSet::new()
            } else {
                let chain = self.chain.lock().unwrap();
                chunk
                    .iter()
                    .filter(|item| !pow.is_verified(item))
                    .map(|item| item.entry.hash)
                    .filter(|hash| chain.has_header(hash))
                    .collect()
            };
            for item in chunk {
                if committed.contains(&item.entry.hash) {
                    verified.push(item.clone());
                    continue;
                }
                match pow.verify_prepared(item) {
                    Ok(true) => verified.push(item.clone()),
                    Ok(false) => {
                        first_err = Some(ChainError::InvalidPow);
                        pow_failed = true;
                        break;
                    }
                    Err(e) => {
                        first_err = Some(ChainError::Pow(e));
                        pow_failed = true;
                        break;
                    }
                }
            }
            if pow_failed {
                break;
            }
        }

        if verified.is_empty() {
            return (0, known_count, max_tip, first_err);
        }

        // Phase 3: single atomic `redb` write transaction under `chain` lock.
        let commit_res = {
            let mut chain = self.chain.lock().unwrap();
            chain.commit_headers_batch(verified)
        };
        match commit_res {
            Ok((inserted, commit_max)) => {
                if let Some((ch, chash)) = commit_max {
                    if max_tip.map(|(mh, _)| ch > mh).unwrap_or(true) {
                        max_tip = Some((ch, chash));
                    }
                }
                (inserted, known_count + inserted, max_tip, first_err)
            }
            Err(e) => (0, known_count, max_tip, Some(e)),
        }
    }

    /// Return a list of connected peer addresses (falling back to known addresses if none connected).
    pub fn peer_list(&self) -> Vec<String> {
        let st = self.state.lock().unwrap();
        let mut set: HashSet<String> = st
            .sessions
            .values()
            .map(PeerSession::display_addr)
            .collect();
        for k in st.known_addrs.keys() {
            set.insert(k.clone());
        }
        let mut out: Vec<String> = set.into_iter().collect();
        out.sort();
        out
    }

    /// Number of currently active persistent TCP peer sessions.
    pub fn connected_peer_count(&self) -> usize {
        self.state.lock().unwrap().sessions.len()
    }

    /// Detailed metadata about currently connected peers (for RPC `peers` and GUI).
    pub fn peer_infos(&self) -> Vec<PeerInfo> {
        let st = self.state.lock().unwrap();
        let now = Instant::now();
        let mut list: Vec<PeerInfo> = st
            .sessions
            .values()
            .map(|s| PeerInfo {
                id: s.id,
                addr: s.remote_addr.to_string(),
                advertised_addr: s.advertised_addr.clone(),
                direction: s.direction,
                best_height: s.effective_reported_height(),
                misbehavior_score: st
                    .ip_scores
                    .get(&ip_ban_key(s.remote_addr.ip()))
                    .map(|(score, _)| *score)
                    .unwrap_or(0),
                connected_secs: now.duration_since(s.connected_at).as_secs(),
                last_seen_secs: now.duration_since(s.last_seen).as_secs(),
                rtt_ms: s.last_rtt_ms,
            })
            .collect();
        list.sort_by_key(|p| p.id);
        list
    }

    /// Check whether an IP is eligible for a new outbound connection (slot cap + `/16` diversity).
    pub fn can_add_outbound_ip(&self, ip: IpAddr) -> bool {
        let mut st = self.state.lock().unwrap();
        if st.is_banned(ip) {
            return false;
        }
        st.can_add_outbound_ip(ip)
    }

    /// Add an explicit peer address to the peer table and initiate a persistent outbound session.
    /// Explicit peers (`--peer` / RPC `add_peer`) bypass `/16`/`/32` outbound subnet diversity
    /// so LAN clusters can full-mesh freely while still respecting `MAX_OUTBOUND` and bans.
    pub fn add_peer(self: &Arc<Self>, peer: &str) -> Result<(), String> {
        let addr = peer.trim().to_string();
        if addr.is_empty()
            || addr.len() > MAX_ADVERTISED_ADDR_LEN
            || addr.contains(char::is_whitespace)
            || addr.bytes().any(|b| b.is_ascii_control())
        {
            return Err("invalid peer address".into());
        }
        // Reject port 0 / malformed host:port before touching DNS or spawning helper threads.
        let parsed_literal = addr.parse::<SocketAddr>().ok();
        if let Some(sa) = parsed_literal {
            if sa.port() == 0 {
                return Err("invalid peer port 0".into());
            }
        } else {
            let Some((host, port_str)) = addr.rsplit_once(':') else {
                return Err("invalid peer address (expected host:port)".into());
            };
            let port: u16 = port_str
                .parse()
                .map_err(|_| "invalid peer port".to_string())?;
            if host.is_empty() || port == 0 {
                return Err("invalid peer address or port 0".into());
            }
            // Fast pre-check before blocking up to DNS_RESOLVE_TIMEOUT on hostname lookup.
            let st = self.state.lock().unwrap();
            if st.is_self_target(&addr, None) {
                return Err("cannot connect to self".into());
            }
            if st.outbound_slots_used() >= MAX_OUTBOUND && !st.is_already_connected(&addr, None) {
                return Err("outbound peer slot limit reached".into());
            }
        }
        let sock = match parsed_literal {
            Some(sa) => sa,
            None => resolve_first_addr_timeout(&addr, DNS_RESOLVE_TIMEOUT)?,
        };
        if sock.port() == 0 {
            return Err("invalid peer port 0".into());
        }
        {
            let mut st = self.state.lock().unwrap();
            if st.is_self_target(&addr, Some(sock)) {
                return Err("cannot connect to self".into());
            }
            if st.is_banned(sock.ip()) {
                return Err(format!("peer IP {} is currently banned", sock.ip()));
            }
            if st.outbound_slots_used() >= MAX_OUTBOUND
                && !st.is_already_connected(&addr, Some(sock))
            {
                return Err("outbound peer slot limit reached".into());
            }
            st.explicit_peers.insert(addr.clone());
            st.explicit_peer_ips.insert(canonical_ip(sock.ip()));
            st.add_known_addr(addr.clone(), true);
        }
        self.spawn_outbound_connect(addr);
        Ok(())
    }

    /// Queue an asynchronous outbound dial to a saved / gossiped peer-book address without
    /// promoting it into `explicit_peers` / `explicit_peer_ips` or setting `is_seed = true`.
    /// Preserves `/16` IPv4 and `/32` IPv6 anti-eclipse subnet diversity and resolves DNS
    /// off the caller thread. Returns `Ok(true)` if a background dial was queued, `Ok(false)`
    /// if skipped due to existing connection, in-flight dial, slot cap, or subnet diversity.
    pub fn dial_saved_peer(self: &Arc<Self>, peer: &str) -> Result<bool, String> {
        let addr = peer.trim().to_string();
        if addr.is_empty() || addr.len() > MAX_ADVERTISED_ADDR_LEN {
            return Err("invalid peer address".into());
        }
        let parsed_sock = addr.parse::<SocketAddr>().ok();
        {
            let mut st = self.state.lock().unwrap();
            if st.is_self_target(&addr, parsed_sock) {
                return Err("cannot connect to self".into());
            }
            if let Some(sock) = parsed_sock {
                if st.is_banned(sock.ip()) {
                    return Err(format!("peer IP {} is currently banned", sock.ip()));
                }
                if st.is_already_connected(&addr, Some(sock)) {
                    return Ok(false);
                }
                if !st.can_add_outbound(None, sock.ip()) {
                    return Ok(false);
                }
                if let Some(target_sub) = peer_subnet_key(sock.ip()) {
                    let inflight_clash = st.connecting_addrs.iter().any(|c| {
                        c.parse::<SocketAddr>()
                            .ok()
                            .and_then(|sa| peer_subnet_key(sa.ip()))
                            == Some(target_sub)
                    });
                    if inflight_clash {
                        return Ok(false);
                    }
                }
            } else if st.outbound_slots_used() >= MAX_OUTBOUND
                || st.is_already_connected(&addr, None)
            {
                return Ok(false);
            }
            if st.connecting_addrs.contains(&addr)
                || st.connecting_addrs.len() >= MAX_CONNECTING_ADDRS
            {
                return Ok(false);
            }
            st.add_known_addr(addr.clone(), false);
        }
        self.spawn_outbound_connect(addr);
        Ok(true)
    }

    /// Add a misbehavior penalty to an IP (or its IPv6 `/64` bucket). Returns `true` if now banned.
    pub fn record_misbehavior(&self, ip: IpAddr, delta: u32, reason: &str) -> bool {
        let mut st = self.state.lock().unwrap();
        st.record_misbehavior_locked(ip, delta, reason)
    }

    pub fn is_banned(&self, ip: IpAddr) -> bool {
        self.state.lock().unwrap().is_banned(ip)
    }

    pub fn misbehavior_score(&self, ip: IpAddr) -> u32 {
        let key = ip_ban_key(ip);
        let mut st = self.state.lock().unwrap();
        let _ = st.is_banned(ip);
        st.ip_scores.get(&key).map(|(s, _)| *s).unwrap_or(0)
    }

    pub fn unban_ip(&self, ip: IpAddr) -> bool {
        let key = ip_ban_key(ip);
        let mut st = self.state.lock().unwrap();
        st.ip_scores.remove(&key);
        st.banned_ips.remove(&key).is_some()
    }

    /// Unban an entry by its [`BanInfo::ip`] string (supports plain IPv4/IPv6 addresses as well
    /// as IPv6 `/64` subnet ban keys such as `"2001:db8:1:2::/64"`).
    pub fn unban_key(&self, entry: &str) -> bool {
        let Some(key) = parse_ban_key(entry) else {
            return false;
        };
        let mut st = self.state.lock().unwrap();
        st.ip_scores.remove(&key);
        st.banned_ips.remove(&key).is_some()
    }

    pub fn set_ban_duration(&self, duration: Duration) {
        self.state.lock().unwrap().ban_duration = duration;
    }

    pub fn ban_count(&self) -> usize {
        let mut st = self.state.lock().unwrap();
        st.prune_expired_bans();
        st.banned_ips.len()
    }

    pub fn ban_list(&self) -> Vec<BanInfo> {
        let mut st = self.state.lock().unwrap();
        st.prune_expired_bans();
        let now = Instant::now();
        let mut out: Vec<BanInfo> = st
            .banned_ips
            .iter()
            .map(|(ip, b)| BanInfo {
                ip: ip.to_string(),
                score: b.score,
                reason: b.reason.clone(),
                banned_at: b.banned_at_unix,
                expires_at: b.expires_at_unix,
                remaining_secs: b.expires_at.saturating_duration_since(now).as_secs(),
            })
            .collect();
        out.sort_by(|a, b| a.ip.cmp(&b.ip));
        out
    }

    // -----------------------------------------------------------------------
    // Dandelion++ configuration & state inspection
    // -----------------------------------------------------------------------

    pub fn set_dandelion_config(&self, config: DandelionConfig) {
        let mut st = self.state.lock().unwrap();
        st.dandelion.config = config;
    }

    pub fn dandelion_stem_pool_len(&self) -> usize {
        self.state.lock().unwrap().dandelion.stem_pool.len()
    }

    pub fn dandelion_stem_pool_bytes(&self) -> usize {
        self.state.lock().unwrap().dandelion.stem_pool_bytes
    }

    pub fn dandelion_pending_fluff_len(&self) -> usize {
        self.state.lock().unwrap().dandelion.pending_fluff.len()
    }

    pub fn dandelion_is_fluffed(&self, txid: &Hash32) -> bool {
        self.state
            .lock()
            .unwrap()
            .dandelion
            .fluffed_txids
            .contains(txid)
    }

    pub fn dandelion_stem_peer(&self) -> Option<String> {
        let st = self.state.lock().unwrap();
        st.dandelion
            .stem_relay_peer
            .and_then(|id| st.sessions.get(&id))
            .map(PeerSession::display_addr)
    }

    /// Check Dandelion++ embargo timers and epoch rotation.
    /// Automatically fluff-broadcasts any stem tx not observed fluffed before its embargo expires.
    /// Returns the number of embargoed transactions fluffed in this tick.
    pub fn tick_dandelion(&self) -> usize {
        let now = Instant::now();
        let mut st = self.state.lock().unwrap();
        let P2pState {
            ref sessions,
            ref mut dandelion,
            ..
        } = *st;

        // Rotate epoch stem peer when the 10-minute epoch expires.
        if now.duration_since(dandelion.epoch_started) >= dandelion.config.epoch_duration {
            dandelion.epoch_started = now;
            dandelion.per_sender_stem_peers.clear();
            dandelion.stem_relay_peer = pick_random_peer(sessions, None);
        }

        let expired_ids: Vec<Hash32> = dandelion
            .stem_pool
            .iter()
            .filter(|(_, entry)| now >= entry.embargo_deadline)
            .map(|(txid, _)| *txid)
            .collect();

        let mut fluffed = 0usize;
        // Never discard expired stem or pending-fluff transactions while isolated (0 peers);
        // defer until at least one peer connects so offline-submitted txs are never black-holed.
        if sessions.is_empty() {
            return 0;
        }
        for (txid, tx) in dandelion.drain_pending_fluff() {
            dandelion.mark_fluffed(txid);
            let payload = tx.to_bytes();
            for sess in sessions.values() {
                if sess.has_send_capacity_for(payload.len()) {
                    let _ = sess.send(MSG_TX_FLUFF, payload.clone());
                }
            }
            fluffed += 1;
        }
        for txid in expired_ids {
            if let Some(entry) = dandelion.remove_stem(&txid) {
                dandelion.mark_fluffed(txid);
                let payload = entry.tx.to_bytes();
                eprintln!(
                    "[dandelion] embargo expired for tx {}.., fluff-broadcasting to {} peers",
                    hex::encode(&txid[..6]),
                    sessions.len()
                );
                for sess in sessions.values() {
                    if sess.has_send_capacity_for(payload.len()) {
                        let _ = sess.send(MSG_TX_FLUFF, payload.clone());
                    }
                }
                fluffed += 1;
            }
        }
        fluffed
    }

    // -----------------------------------------------------------------------
    // Block & transaction propagation over persistent sessions
    // -----------------------------------------------------------------------

    /// Broadcast a newly mined or accepted tip block to all connected peers.
    pub fn broadcast_block(&self, block: &Block) {
        self.broadcast_block_except(block, None, None);
    }

    fn broadcast_block_except(
        &self,
        block: &Block,
        block_height: Option<u64>,
        exclude_session: Option<u64>,
    ) {
        let payload = block.to_bytes();
        let st = self.state.lock().unwrap();
        for sess in st.sessions.values() {
            if Some(sess.id) == exclude_session {
                continue;
            }
            if let Some(h) = block_height {
                // Do not send unsolicited full blocks before HELLO or to peers far behind in IBD
                // (they would discard them as UnknownParent while wasting upload bandwidth).
                if !sess.hello_received
                    || h > sess
                        .effective_reported_height()
                        .saturating_add(BROADCAST_BLOCK_MAX_BEHIND)
                {
                    continue;
                }
            }
            if sess.has_send_capacity_for(payload.len()) {
                let _ = sess.send(MSG_BLOCK, payload.clone());
            }
        }
    }

    /// Relay a transaction using Dandelion++ (epoch stem relay + embargo timer -> fluff fallback).
    pub fn relay_tx(&self, tx: &Transaction, stem: bool) {
        self.relay_tx_internal(tx, stem, None);
    }

    fn relay_tx_internal(&self, tx: &Transaction, stem: bool, exclude_sender: Option<u64>) {
        let txid = tx.txid();
        let payload = tx.to_bytes();
        let now = Instant::now();

        let mut st = self.state.lock().unwrap();
        let P2pState {
            ref sessions,
            ref mut dandelion,
            ..
        } = *st;

        if dandelion.fluffed_txids.contains(&txid) {
            return;
        }

        // Local origination (`exclude_sender.is_none()`): always stem to the epoch relay peer
        // when `stem` is true, and arm the embargo timer so black-hole peers cannot drop it.
        // Forwarded stem hops (`exclude_sender.is_some()`): flip coin with `stem_probability`.
        let do_stem = if !stem {
            false
        } else if exclude_sender.is_none() {
            true
        } else {
            rand::thread_rng().gen_bool(dandelion.config.stem_probability.clamp(0.0, 1.0))
        };

        if do_stem && payload.len() <= MAX_STEM_POOL_BYTES {
            let target_id = dandelion.select_stem_peer(sessions, exclude_sender);
            if let Some(tid) = target_id {
                let embargo = dandelion.config.sample_embargo_duration();
                let evicted = dandelion.insert_stem(
                    txid,
                    tx.clone(),
                    payload.len(),
                    now,
                    now + embargo,
                );
                // Fluff-broadcast any oldest entries evicted for count/byte capacity so they
                // propagate cleanly while preserving stem privacy for the newly originated tx.
                for (ev_txid, ev_tx) in evicted {
                    dandelion.mark_fluffed(ev_txid);
                    let ev_payload = ev_tx.to_bytes();
                    for sess in sessions.values() {
                        if sess.has_send_capacity_for(ev_payload.len()) {
                            let _ = sess.send(MSG_TX_FLUFF, ev_payload.clone());
                        }
                    }
                }
                if let Some(sess) = sessions.get(&tid) {
                    if sess.has_send_capacity_for(payload.len()) {
                        let _ = sess.send(MSG_TX_STEM, payload);
                    }
                }
                return;
            }
            // No connected peers yet during local origination: keep in stem pool so embargo fluffs
            // once connected, and preserve any oldest evicted txs in the bounded `pending_fluff`
            // queue so they fluff on next peer connect rather than being dropped.
            if exclude_sender.is_none() {
                let embargo = dandelion.config.sample_embargo_duration();
                let evicted = dandelion.insert_stem(
                    txid,
                    tx.clone(),
                    payload.len(),
                    now,
                    now + embargo,
                );
                for (ev_txid, ev_tx) in evicted {
                    dandelion.queue_pending_fluff(ev_txid, ev_tx);
                }
                return;
            }
        }

        // Fluff broadcast to all connected peers except sender.
        dandelion.mark_fluffed(txid);
        for sess in sessions.values() {
            if Some(sess.id) != exclude_sender && sess.has_send_capacity_for(payload.len()) {
                let _ = sess.send(MSG_TX_FLUFF, payload.clone());
            }
        }
    }

    /// Connect to (if needed) and request headers-first sync from a peer.
    pub fn sync_from_peer(self: &Arc<Self>, peer: &str) {
        let addr = peer.trim().to_string();
        if addr.is_empty() {
            return;
        }
        let locator = {
            let chain = self.chain.lock().unwrap();
            chain.header_locator()
        };
        let get_headers = encode_get_headers(&locator);

        let existing_id = {
            let st = self.state.lock().unwrap();
            let parsed_sock = addr.parse::<SocketAddr>().ok().map(canonical_sock_addr);
            st.sessions
                .values()
                .find(|s| {
                    (s.direction == PeerDirection::Outbound
                        && s.dial_addr.as_deref() == Some(&addr))
                        || s.remote_addr.to_string() == addr
                        || parsed_sock
                            .map(|sa| canonical_sock_addr(s.remote_addr) == sa)
                            .unwrap_or(false)
                })
                .map(|s| s.id)
        };

        if let Some(id) = existing_id {
            let st = self.state.lock().unwrap();
            if let Some(sess) = st.sessions.get(&id) {
                if sess.has_send_capacity_for(get_headers.len()) {
                    let _ = sess.send(MSG_GET_HEADERS, get_headers);
                }
            }
        } else {
            let _ = self.add_peer(&addr);
        }
    }

    /// Trigger headers-first sync on a specific connected session.
    fn request_headers_from_session(&self, session_id: u64) {
        let locator = {
            let chain = self.chain.lock().unwrap();
            chain.header_locator()
        };
        let payload = encode_get_headers(&locator);
        let st = self.state.lock().unwrap();
        if let Some(sess) = st.sessions.get(&session_id) {
            if sess.has_send_capacity_for(payload.len()) {
                let _ = sess.send(MSG_GET_HEADERS, payload);
            }
        }
    }

    /// Relay an Ownership-Proven FSS-RBF `TxBump` (replacement tx + shrink proofs) to all peers
    /// except `exclude_sender`, cancelling any Dandelion stem timers for `replaced_txids`.
    pub fn relay_tx_bump(
        &self,
        bump: &TxBump,
        replaced_txids: &[Hash32],
        exclude_sender: Option<u64>,
    ) {
        let new_txid = bump.tx.txid();
        let payload = bump.to_bytes();
        let mut st = self.state.lock().unwrap();
        let P2pState {
            ref sessions,
            ref mut dandelion,
            ..
        } = *st;
        dandelion.prune_confirmed(replaced_txids);
        if dandelion.fluffed_txids.contains(&new_txid) {
            return;
        }
        dandelion.mark_fluffed(new_txid);
        for sess in sessions.values() {
            if Some(sess.id) != exclude_sender && sess.has_send_capacity_for(payload.len()) {
                let _ = sess.send(MSG_TX_BUMP, payload.clone());
            }
        }
    }

    /// Broadcast a verified 0-conf `DoubleSpendProof` alert to all connected peers except `exclude_sender`.
    pub fn broadcast_dsproof(&self, proof: &DoubleSpendProof, exclude_sender: Option<u64>) {
        let payload = proof.to_bytes();
        let st = self.state.lock().unwrap();
        for sess in st.sessions.values() {
            if Some(sess.id) != exclude_sender && sess.has_send_capacity_for(payload.len()) {
                let _ = sess.send(MSG_DSPROOF, payload.clone());
            }
        }
    }

    /// Periodically expire stale mempool entries (TTL) and rebroadcast unconfirmed transactions
    /// so transactions originated during temporary isolation or dropped by busy peers converge.
    fn maintain_mempool_and_rebroadcast(&self) {
        let (has_peers, stem_txids) = {
            let st = self.state.lock().unwrap();
            let has_peers = !st.sessions.is_empty();
            let stem_txids: HashSet<Hash32> = if has_peers {
                st.dandelion.stem_pool.keys().copied().collect()
            } else {
                HashSet::new()
            };
            (has_peers, stem_txids)
        };
        let txs_to_rebroadcast: Vec<Transaction> = {
            let mut chain = self.chain.lock().unwrap();
            let _ = chain.prune_expired_mempool();
            if !has_peers {
                return;
            }
            let now = Instant::now();
            // Only rebroadcast txs that have been sitting in mempool for at least 60s
            // (avoids interfering with fresh Dandelion++ stem phases), excluding stem-pool
            // txids BEFORE taking the oldest-rebroadcast 64 entries and cloning ONLY those.
            chain.take_mempool_rebroadcast_batch(now, Duration::from_secs(60), &stem_txids, 64)
        };
        if txs_to_rebroadcast.is_empty() {
            return;
        }
        let st = self.state.lock().unwrap();
        if st.sessions.is_empty() {
            return;
        }
        for tx in txs_to_rebroadcast {
            let txid = tx.txid();
            if st.dandelion.stem_pool.contains_key(&txid) {
                continue;
            }
            let payload = tx.to_bytes();
            for sess in st.sessions.values() {
                if sess.has_send_capacity_for(payload.len()) {
                    let _ = sess.send(MSG_TX_FLUFF, payload.clone());
                }
            }
        }
    }

    /// Request missing full blocks on our best verified header chain from `session_id`,
    /// assigning disjoint hashes across connected peers whose known height covers each block
    /// and skipping hashes already buffered in `pending_blocks`.
    fn request_missing_blocks_from_session(&self, session_id: u64) {
        let missing = {
            let chain = self.chain.lock().unwrap();
            chain.missing_blocks_with_heights(MAX_NEEDED_BEST_HEADERS)
        };
        let now = Instant::now();
        let mut st = self.state.lock().unwrap();
        st.needed_best_headers.clear();
        for &(_, hash) in &missing {
            st.needed_best_headers.insert(hash);
        }
        if missing.is_empty() {
            return;
        }
        Self::assign_missing_blocks_locked(&mut st, &[session_id], &missing, now);
    }

    /// Assign disjoint missing block hashes across the ordered list of `session_ids` while
    /// holding `P2pState`, respecting each peer's PoW-verified `verified_height`,
    /// `pending_blocks`, per-hash timeout rotation, and `global_inflight`.
    fn assign_missing_blocks_locked(
        st: &mut P2pState,
        session_ids: &[u64],
        missing: &[(u64, Hash32)],
        now: Instant,
    ) {
        if missing.is_empty() || session_ids.is_empty() {
            return;
        }
        st.prune_failed_block_peers(now);

        // First expire stale in-flight entries across all sessions, recording timed-out peers
        // per hash for rotation and identifying repeat stallers to disconnect/penalize.
        let mut timed_out_events: Vec<(Hash32, u64)> = Vec::new();
        let mut stallers_to_drop: Vec<(u64, IpAddr)> = Vec::new();
        let mut global_inflight: HashSet<Hash32> = HashSet::new();
        for s in st.sessions.values_mut() {
            let mut expired_hashes: Vec<Hash32> = Vec::new();
            s.inflight_blocks.retain(|&h, ts| {
                if now.duration_since(*ts) >= INFLIGHT_BLOCK_TIMEOUT {
                    expired_hashes.push(h);
                    false
                } else {
                    true
                }
            });
            if !expired_hashes.is_empty() {
                let n = expired_hashes.len() as u32;
                s.inflight_timeouts = s.inflight_timeouts.saturating_add(n);
                s.consecutive_inflight_timeouts = s.consecutive_inflight_timeouts.saturating_add(n);
                for h in expired_hashes {
                    timed_out_events.push((h, s.id));
                }
                if (s.blocks_delivered == 0
                    && s.inflight_timeouts >= MAX_BLOCK_TIMEOUTS_ZERO_DELIVERED)
                    || s.consecutive_inflight_timeouts >= MAX_CONSECUTIVE_BLOCK_TIMEOUTS
                {
                    stallers_to_drop.push((s.id, s.remote_addr.ip()));
                }
            }
            for &h in s.inflight_blocks.keys() {
                global_inflight.insert(h);
            }
        }
        for (hash, sid) in timed_out_events {
            st.note_failed_block_peer(hash, sid, now);
        }
        for (sid, ip) in stallers_to_drop {
            if let Some(sess) = st.remove_session(sid) {
                for h in sess.inflight_blocks.keys() {
                    global_inflight.remove(h);
                }
                let _ = sess.shutdown_stream.shutdown(Shutdown::Both);
                st.note_outbound_disconnect(&sess);
            }
            st.record_misbehavior_locked(ip, SCORE_BLOCK_STALL, "repeated block download timeouts");
        }

        for &sid in session_ids {
            let Some(sess) = st.sessions.get(&sid) else {
                continue;
            };
            if !sess.hello_received || !sess.has_send_capacity() || sess.verified_height == 0 {
                continue;
            }
            let verified_h = sess.verified_height;
            let mut to_request: Vec<Hash32> = Vec::new();
            let mut cur_inflight = sess.inflight_blocks.len();
            for &(block_height, hash) in missing {
                if cur_inflight >= MAX_INFLIGHT_BLOCKS_PER_PEER {
                    break;
                }
                if block_height > verified_h {
                    continue;
                }
                if st.pending_blocks.contains_key(&hash) || global_inflight.contains(&hash) {
                    continue;
                }
                if st.is_failed_peer_for_block(&hash, sid, now) {
                    // Rotate away from a timed-out peer whenever another eligible non-failed peer
                    // exists; if `sid` is the sole eligible peer left, allow retrying it instead
                    // of stalling for `INFLIGHT_FAILED_PEER_TTL` (60s).
                    let has_other_eligible = st.sessions.values().any(|other| {
                        other.id != sid
                            && other.hello_received
                            && other.verified_height >= block_height
                            && other.has_send_capacity()
                            && !st.is_failed_peer_for_block(&hash, other.id, now)
                    });
                    if has_other_eligible {
                        continue;
                    }
                }
                to_request.push(hash);
                global_inflight.insert(hash);
                cur_inflight += 1;
            }
            if let Some(sess) = st.sessions.get_mut(&sid) {
                for hash in to_request {
                    if sess.send(MSG_GET_BLOCK, hash.to_vec()) {
                        sess.inflight_blocks.insert(hash, now);
                    } else {
                        global_inflight.remove(&hash);
                    }
                }
            }
        }
    }

    /// Periodic sync tick: computes the header locator and missing-block list ONCE (instead of
    /// once per session), polls `MSG_GET_HEADERS` only from outbound or up-to-date peers (so
    /// lagging inbound peers don't flood 512 old duplicate headers), and assigns missing blocks
    /// prioritizing proven, non-stalling, highest-verified-height, lowest-RTT peers.
    fn run_sync_tick(&self) {
        let (locator, my_header_height, missing) = {
            let chain = self.chain.lock().unwrap();
            (
                chain.header_locator(),
                chain.header_height(),
                chain.missing_blocks_with_heights(MAX_NEEDED_BEST_HEADERS),
            )
        };
        let get_headers = encode_get_headers(&locator);
        let now = Instant::now();
        let mut st = self.state.lock().unwrap();
        st.needed_best_headers.clear();
        for &(_, hash) in &missing {
            st.needed_best_headers.insert(hash);
        }

        // 1. Poll headers from outbound peers and any inbound peer at or ahead of our header height.
        for sess in st.sessions.values() {
            if !sess.hello_received {
                continue;
            }
            let should_poll = sess.direction == PeerDirection::Outbound
                || sess.verified_height >= my_header_height
                || sess.claimed_height >= my_header_height;
            if should_poll && sess.has_send_capacity_for(get_headers.len()) {
                let _ = sess.send(MSG_GET_HEADERS, get_headers.clone());
            }
        }

        // 2. Assign missing block bodies across peers using strictly PoW-verified height,
        //    preferring peers with fewer timeouts and proven block deliveries.
        if !missing.is_empty() {
            let mut candidates: Vec<(u64, u32, bool, u64, u64)> = st
                .sessions
                .values()
                .filter(|s| s.hello_received && s.verified_height > 0)
                .map(|s| {
                    (
                        s.id,
                        s.consecutive_inflight_timeouts,
                        s.blocks_delivered > 0,
                        s.verified_height,
                        s.last_rtt_ms.unwrap_or(u64::MAX),
                    )
                })
                .collect();
            candidates.sort_by(|a, b| {
                a.1.cmp(&b.1)
                    .then_with(|| b.2.cmp(&a.2))
                    .then_with(|| b.3.cmp(&a.3))
                    .then_with(|| a.4.cmp(&b.4))
            });
            let ordered_ids: Vec<u64> = candidates.into_iter().map(|(id, ..)| id).collect();
            Self::assign_missing_blocks_locked(&mut st, &ordered_ids, &missing, now);
        }
    }

    fn build_hello_payload(&self) -> Vec<u8> {
        let (height, tip) = {
            let c = self.chain.lock().unwrap();
            (c.height(), c.tip_hash())
        };
        let addr = self.advertised_listen_addr();
        encode_hello(height, tip, &addr)
    }

    fn spawn_outbound_connect(self: &Arc<Self>, addr: String) {
        {
            let mut st = self.state.lock().unwrap();
            let sock = addr.parse::<SocketAddr>().ok();
            if st.connecting_addrs.len() >= MAX_CONNECTING_ADDRS
                || st.connecting_addrs.contains(&addr)
                || st.is_already_connected(&addr, sock)
            {
                return;
            }
            st.connecting_addrs.insert(addr.clone());
        }

        let ctx = Arc::clone(self);
        let dial_addr = addr.clone();
        let spawned = thread::Builder::new().spawn(move || {
            let outcome = connect_outbound(Arc::clone(&ctx), &addr);
            let mut st = ctx.state.lock().unwrap();
            st.connecting_addrs.remove(&addr);
            match outcome {
                DialOutcome::Connected => {
                    // Do not reset `failures` / `next_retry` on bare TCP connect: a remote node
                    // at `MAX_INBOUND` or `MAX_INBOUND_PER_IP` accepts TCP and immediately closes
                    // before sending `MSG_HELLO`. `record_dial_success` runs only after a valid
                    // `MSG_HELLO` is received on the outbound session.
                }
                DialOutcome::Failed => st.record_dial_failure(&addr),
                DialOutcome::SkippedPolicy => {}
            }
        });
        // A panic here would kill the maintenance thread. Free the address so it can be retried.
        if let Err(e) = spawned {
            eprintln!("[p2p] failed to start dial thread: {e}");
            self.state
                .lock()
                .unwrap()
                .connecting_addrs
                .remove(&dial_addr);
        }
    }

    /// Verify whether an inbound peer's inferred `remote_ip:listen_port` actually accepts inbound
    /// Scruple connections (matching `p2p_magic` + valid `MSG_HELLO`) before promoting it to
    /// `advertised_addr` and `known_addrs`. Uses a bounded queue (`MAX_FEELER_QUEUE = 256`) when
    /// all `MAX_PROBING_ADDRS` (32) probe slots are busy so reachable public nodes on busy seeds
    /// are never silently dropped. Never blocks the session reader thread.
    fn spawn_feeler_probe(self: &Arc<Self>, session_id: u64, candidate: SocketAddr) {
        if self.is_shutdown() {
            return;
        }
        let candidate_str = candidate.to_string();
        {
            let mut st = self.state.lock().unwrap();
            if st.is_self_target(&candidate_str, Some(candidate))
                || st.is_banned(candidate.ip())
                || st.probing_addrs.contains(&candidate_str)
            {
                return;
            }
            if st
                .sessions
                .get(&session_id)
                .map(|s| s.advertised_addr.is_some())
                .unwrap_or(true)
            {
                return;
            }
            if st.probing_addrs.len() >= MAX_PROBING_ADDRS {
                if !st.feeler_queued_addrs.contains(&candidate_str)
                    && st.feeler_queue.len() < MAX_FEELER_QUEUE
                {
                    st.feeler_queued_addrs.insert(candidate_str);
                    st.feeler_queue.push_back((session_id, candidate));
                }
                return;
            }
            st.probing_addrs.insert(candidate_str.clone());
        }

        let ctx = Arc::clone(self);
        let probe_addr = candidate_str.clone();
        let spawned = thread::Builder::new().spawn(move || {
            let reachable = probe_peer_reachability(&ctx, candidate);
            let next_probe = {
                let mut st = ctx.state.lock().unwrap();
                st.probing_addrs.remove(&candidate_str);
                if reachable && !ctx.is_shutdown() && !st.is_banned(candidate.ip()) {
                    if let Some(sess) = st.sessions.get_mut(&session_id) {
                        if sess.advertised_addr.is_none() {
                            sess.advertised_addr = Some(candidate_str.clone());
                        }
                    }
                    if !st.add_known_addr(candidate_str.clone(), false) {
                        st.record_dial_success(&candidate_str);
                    }
                }
                // Drain the next still-relevant queued feeler probe if any.
                let mut picked = None;
                while let Some((q_sid, q_cand)) = st.feeler_queue.pop_front() {
                    let q_str = q_cand.to_string();
                    st.feeler_queued_addrs.remove(&q_str);
                    if ctx.is_shutdown()
                        || st.is_self_target(&q_str, Some(q_cand))
                        || st.is_banned(q_cand.ip())
                        || st.probing_addrs.contains(&q_str)
                    {
                        continue;
                    }
                    let needs_probe = st
                        .sessions
                        .get(&q_sid)
                        .map(|s| s.advertised_addr.is_none())
                        .unwrap_or(false);
                    if needs_probe {
                        picked = Some((q_sid, q_cand));
                        break;
                    }
                }
                picked
            };
            if let Some((next_sid, next_cand)) = next_probe {
                ctx.spawn_feeler_probe(next_sid, next_cand);
            }
        });
        // A panic here would kill the calling session reader. Free the probe slot instead.
        if let Err(e) = spawned {
            eprintln!("[p2p] failed to start feeler probe thread: {e}");
            self.state.lock().unwrap().probing_addrs.remove(&probe_addr);
        }
    }
}

// ---------------------------------------------------------------------------
// P2P Server & Maintenance Loops
// ---------------------------------------------------------------------------

/// Start the multi-threaded persistent TCP P2P listener + peer/Dandelion maintenance loops.
pub fn start_p2p(ctx: Arc<NodeContext>) -> std::io::Result<()> {
    start_p2p_with_addr(ctx).map(|_| ())
}

/// Start P2P and return the actual bound `SocketAddr` (handy when binding to `:0` in tests).
pub fn start_p2p_with_addr(ctx: Arc<NodeContext>) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind(&ctx.listen_addr)?;
    let local_addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    {
        let mut st = ctx.state.lock().unwrap();
        st.bound_sock_addr = Some(local_addr);
        if ctx.listen_addr.ends_with(":0") {
            st.effective_listen_addr = local_addr.to_string();
        }
    }
    eprintln!(
        "[p2p] listening on {local_addr} (magic={:?}, advertise={})",
        std::str::from_utf8(&ctx.p2p_magic).unwrap_or("????"),
        ctx.advertised_listen_addr(),
    );

    // Initial outbound bootstrap to explicit seed peers and loaded peers.json candidates
    // (shuffled randomly so clients distribute across the peer mesh instead of hammering the
    // same lexicographically lowest IPs).
    let defer_dns_seeds = {
        let (initial_targets, saved_non_seed_count) = {
            let st = ctx.state.lock().unwrap();
            let mut out = st.seed_addrs.clone();
            let mut seen: HashSet<String> = out.iter().cloned().collect();
            let mut extra: Vec<String> = st
                .known_addrs
                .iter()
                .filter(|(a, info)| !info.is_dns_seed && !seen.contains(*a))
                .map(|(a, _)| a.clone())
                .collect();
            let non_seed_total = out.len() + extra.len();
            extra.shuffle(&mut rand::thread_rng());
            for addr in extra {
                if out.len() >= MAX_OUTBOUND {
                    break;
                }
                if seen.insert(addr.clone()) {
                    out.push(addr);
                }
            }
            (out, non_seed_total)
        };
        for peer in initial_targets {
            ctx.spawn_outbound_connect(peer);
        }
        saved_non_seed_count >= MIN_NON_SEED_PEERS_FOR_DELAY
    };

    // If `peers.json` / `--peer` already provided enough community peers, give them a short
    // startup grace period (`DNS_SEED_STARTUP_DELAY`) before falling back to DNS seeds (still
    // resolving any hostname `external_addr` immediately for self-dial protection).
    if defer_dns_seeds {
        ctx.spawn_external_addr_resolution();
    } else {
        ctx.spawn_dns_seed_resolution();
    }

    // Background maintenance thread: Dandelion++ embargo ticks (every 200ms),
    // peer slot replenishment, Ping/Pong keepalives, periodic headers sync,
    // DNS seed fallback when isolated/underserved, and periodic peers.json persistence.
    {
        let maint_ctx = Arc::clone(&ctx);
        thread::spawn(move || {
            let mut last_peer_maint = Instant::now();
            let mut last_peers_poll = Instant::now();
            let mut last_sync_tick = Instant::now();
            let mut last_dns_retry = Instant::now();
            let mut last_peers_save = Instant::now();
            let mut last_mempool_maint = Instant::now();
            let mut delayed_dns_deadline = if defer_dns_seeds {
                Some(Instant::now() + DNS_SEED_STARTUP_DELAY)
            } else {
                None
            };
            while !maint_ctx.is_shutdown() {
                thread::sleep(Duration::from_millis(200));
                if maint_ctx.is_shutdown() {
                    break;
                }

                // 1. Dandelion++ embargo timer check (200ms granularity).
                maint_ctx.tick_dandelion();

                // 1b. One-shot delayed DNS seed fallback if saved peers did not establish enough
                //     outbound connections during the startup grace window.
                if let Some(deadline) = delayed_dns_deadline {
                    if Instant::now() >= deadline {
                        delayed_dns_deadline = None;
                        let need_dns = {
                            let st = maint_ctx.state.lock().unwrap();
                            st.non_seed_outbound_count() < MIN_NON_SEED_OUTBOUND_BEFORE_RELEASE
                        };
                        if need_dns {
                            maint_ctx.spawn_dns_seed_resolution();
                        }
                    }
                }

                // 2. Peer keepalive & outbound slot management every 5 seconds
                //    (with periodic MSG_GET_PEERS refresh every PEERS_POLL_INTERVAL).
                if last_peer_maint.elapsed() >= Duration::from_secs(5) {
                    last_peer_maint = Instant::now();
                    let poll_peers = last_peers_poll.elapsed() >= PEERS_POLL_INTERVAL;
                    if poll_peers {
                        last_peers_poll = Instant::now();
                    }
                    maintain_peers(&maint_ctx, poll_peers);
                }

                // 3. Periodic headers-first catch-up & missing block retry every 15 seconds.
                if last_sync_tick.elapsed() >= Duration::from_secs(15) {
                    last_sync_tick = Instant::now();
                    maint_ctx.run_sync_tick();
                }

                // 4. Periodic DNS seed retry when isolated (0 connected peers) or severely
                //    underserved with no remaining non-seed dial candidates.
                if last_dns_retry.elapsed() >= DNS_SEED_RETRY_INTERVAL {
                    last_dns_retry = Instant::now();
                    let need_dns = {
                        let st = maint_ctx.state.lock().unwrap();
                        st.sessions.is_empty()
                            || (st.outbound_count() < 2
                                && !st.has_fresh_non_seed_dial_candidate(Instant::now()))
                    };
                    if need_dns {
                        maint_ctx.spawn_dns_seed_resolution();
                    }
                }

                // 5. Periodic atomic peers.json persistence.
                if last_peers_save.elapsed() >= PEERS_SAVE_INTERVAL {
                    last_peers_save = Instant::now();
                    if let Err(e) = maint_ctx.save_peers() {
                        eprintln!("[p2p] periodic peers.json save failed: {e}");
                    }
                }

                // 6. Periodic mempool TTL expiration & unconfirmed tx rebroadcast.
                if last_mempool_maint.elapsed() >= MEMPOOL_MAINT_INTERVAL {
                    last_mempool_maint = Instant::now();
                    maint_ctx.maintain_mempool_and_rebroadcast();
                }
            }
        });
    }

    // Inbound TCP accept loop.
    {
        let accept_ctx = Arc::clone(&ctx);
        thread::spawn(move || {
            while !accept_ctx.is_shutdown() {
                match listener.accept() {
                    Ok((stream, remote_addr)) => {
                        let _ = stream.set_nonblocking(false);
                        if accept_ctx.is_banned(remote_addr.ip()) {
                            let _ = stream.shutdown(Shutdown::Both);
                            continue;
                        }
                        let inbound_allowed = {
                            let st = accept_ctx.state.lock().unwrap();
                            st.can_accept_inbound(remote_addr.ip())
                        };
                        if !inbound_allowed {
                            let _ = stream.shutdown(Shutdown::Both);
                            continue;
                        }
                        let hello = accept_ctx.build_hello_payload();
                        let _ = register_session(
                            Arc::clone(&accept_ctx),
                            stream,
                            remote_addr,
                            PeerDirection::Inbound,
                            None,
                            vec![(MSG_HELLO, hello)],
                        );
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => {
                        if accept_ctx.is_shutdown() {
                            break;
                        }
                        thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        });
    }

    Ok(local_addr)
}

fn maintain_peers(ctx: &Arc<NodeContext>, poll_peers: bool) {
    let now = Instant::now();
    let chain_caught_up = {
        let c = ctx.chain.lock().unwrap();
        c.height() >= c.header_height()
    };
    let mut to_disconnect = Vec::new();
    let to_dial;

    {
        let mut st = ctx.state.lock().unwrap();
        st.prune_expired_bans();

        // Check keepalive Ping/Pong health and handshake timeouts for every active session.
        let mut new_pings: Vec<(u64, u64)> = Vec::new();
        for sess in st.sessions.values_mut() {
            // Disconnect unauthenticated connections that fail to complete MSG_HELLO promptly
            // (prevents holding inbound slots open indefinitely via pre-HELLO PING/PONG).
            if !sess.hello_received && now.duration_since(sess.connected_at) >= PING_TIMEOUT {
                to_disconnect.push(sess.id);
                continue;
            }
            if let Some((_, sent_at)) = sess.pending_ping {
                if now.duration_since(sent_at) >= PING_TIMEOUT {
                    to_disconnect.push(sess.id);
                    continue;
                }
            } else if now.duration_since(sess.last_seen) >= PING_INTERVAL {
                let nonce: u64 = rand::thread_rng().gen();
                match sess.try_send_checked(MSG_PING, nonce.to_le_bytes().to_vec()) {
                    Ok(()) => {
                        new_pings.push((sess.id, nonce));
                    }
                    Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                        to_disconnect.push(sess.id);
                    }
                }
            }
        }
        for (sid, nonce) in new_pings {
            st.set_session_pending_ping(sid, nonce, now);
        }

        // If global send-queue memory pressure is high (>= 75% of MAX_GLOBAL_QUEUED_BYTES),
        // shed the slowest heavily-backlogged peers (inbound first) so stalled readers cannot
        // starve healthy peers of global send buffer budget.
        if ctx.global_queued_bytes.load(Ordering::Acquire) >= (MAX_GLOBAL_QUEUED_BYTES * 3) / 4 {
            let mut slow_peers: Vec<(u64, bool, usize)> = st
                .sessions
                .values()
                .filter(|s| s.queued_bytes.load(Ordering::Acquire) >= MAX_PEER_QUEUED_BYTES / 2)
                .map(|s| {
                    (
                        s.id,
                        s.direction == PeerDirection::Inbound,
                        s.queued_bytes.load(Ordering::Acquire),
                    )
                })
                .collect();
            slow_peers.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2)));
            for (sid, _, _) in slow_peers.into_iter().take(4) {
                if !to_disconnect.contains(&sid) {
                    to_disconnect.push(sid);
                }
            }
        }

        for id in to_disconnect {
            if let Some(sess) = st.remove_session(id) {
                let _ = sess.shutdown_stream.shutdown(Shutdown::Both);
                st.note_outbound_disconnect(&sess);
            }
        }

        // Client-side DNS-seed graduation: once caught up and either (a) connected to enough
        // non-seed community peers, or (b) outbound slots are full and a fresh non-seed candidate
        // is ready, gracefully release 1 idle DNS-seed session per maintenance tick to free slots
        // on public seed servers.
        if chain_caught_up {
            let non_seed_out = st.non_seed_outbound_count();
            let should_release_seed = non_seed_out >= MIN_NON_SEED_OUTBOUND_BEFORE_RELEASE
                || (st.outbound_count() >= MAX_OUTBOUND
                    && st.has_fresh_non_seed_dial_candidate(now));
            if should_release_seed {
                let seed_victim = st
                    .sessions
                    .values()
                    .filter(|s| {
                        s.direction == PeerDirection::Outbound
                            && s.is_dns_seed
                            && s.inflight_blocks.is_empty()
                            && now.duration_since(s.connected_at) >= SEED_BOOTSTRAP_MIN_AGE
                    })
                    .min_by_key(|s| s.connected_at)
                    .map(|s| s.id);
                if let Some(vid) = seed_victim {
                    if let Some(sess) = st.remove_session(vid) {
                        let _ = sess.shutdown_stream.shutdown(Shutdown::Both);
                        st.note_outbound_disconnect(&sess);
                    }
                }
            }
        }

        // Seed-node-side proactive bootstrap rotation (`--seed-mode`): once inbound connections
        // exceed half capacity AND we have healthy community peers to hand out, gently rotate out
        // up to 4 idle already-served inbound peers older than `SEED_MODE_PEER_TTL` so seed nodes
        // stay responsive and always have open bootstrap slots.
        if st.seed_mode && st.max_inbound > 0 {
            let soft_cap = (st.max_inbound / 2).max(1);
            let inbound_now = st.inbound_count();
            if inbound_now > soft_cap && st.gossipable_community_peer_count(now) >= 4 {
                let excess = (inbound_now - soft_cap).min(4);
                let mut idle_served: Vec<(u64, Instant)> = st
                    .sessions
                    .values()
                    .filter(|s| {
                        s.direction == PeerDirection::Inbound
                            && s.served_peers
                            && s.inflight_blocks.is_empty()
                            && now.duration_since(s.connected_at) >= SEED_MODE_PEER_TTL
                            && s.last_sync_served
                                .map(|t| now.duration_since(t) >= SEED_MODE_SYNC_GRACE)
                                .unwrap_or(true)
                    })
                    .map(|s| (s.id, s.connected_at))
                    .collect();
                idle_served.sort_by_key(|&(_, connected_at)| connected_at);
                for (vid, _) in idle_served.into_iter().take(excess) {
                    if let Some(sess) = st.remove_session(vid) {
                        let _ = sess.shutdown_stream.shutdown(Shutdown::Both);
                    }
                }
            }
        }

        // Fill outbound slots up to MAX_OUTBOUND from known_addrs (respecting dial backoff,
        // `/16`/`/32` subnet diversity, and randomized community-first selection).
        to_dial = st.select_dial_candidates(now);

        // Periodically ask connected peers for fresh addresses when we have open outbound slots,
        // a small peer book, or are still relying on DNS seed connections.
        let has_dns_seed_session = st
            .sessions
            .values()
            .any(|s| s.direction == PeerDirection::Outbound && s.is_dns_seed);
        if poll_peers
            && (st.outbound_count() < MAX_OUTBOUND
                || st.known_addrs.len() < MAX_OUTBOUND * 2
                || has_dns_seed_session)
        {
            for sess in st.sessions.values() {
                if sess.hello_received {
                    let _ = sess.send(MSG_GET_PEERS, Vec::new());
                }
            }
        }
    }

    for addr in to_dial {
        ctx.spawn_outbound_connect(addr);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DialOutcome {
    Connected,
    Failed,
    /// Skipped due to local policy (slots full, `/16`/`/32` subnet diversity, banned, or self);
    /// does not count as a network failure or evict the peer from `known_addrs`.
    SkippedPolicy,
}

fn probe_peer_reachability(ctx: &Arc<NodeContext>, candidate: SocketAddr) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(&candidate, FEELER_TIMEOUT) else {
        return false;
    };
    let is_self_local = {
        let st = ctx.state.lock().unwrap();
        st.bound_sock_addr
            .map(|b| {
                b.port() == candidate.port()
                    && b.ip().is_unspecified()
                    && stream
                        .local_addr()
                        .ok()
                        .map(|l| l.ip() == candidate.ip())
                        .unwrap_or(false)
            })
            .unwrap_or(false)
    };
    if is_self_local {
        let _ = stream.shutdown(Shutdown::Both);
        return false;
    }
    let _ = stream.set_read_timeout(Some(FEELER_TIMEOUT));
    let ok = match read_frame_with_magic(&mut stream, ctx.p2p_magic) {
        Ok((MSG_HELLO, payload)) => decode_hello(&payload).is_some(),
        _ => false,
    };
    let _ = stream.shutdown(Shutdown::Both);
    ok
}

struct DnsLimiterState {
    total_in_flight: usize,
    in_flight_per_host: HashMap<String, usize>,
    timeout_cooldowns: HashMap<String, Instant>,
}

impl DnsLimiterState {
    fn new() -> Self {
        Self {
            total_in_flight: 0,
            in_flight_per_host: HashMap::new(),
            timeout_cooldowns: HashMap::new(),
        }
    }

    fn prune_expired_cooldowns(&mut self, now: Instant) {
        self.timeout_cooldowns.retain(|_, expiry| now < *expiry);
    }

    fn record_timeout(&mut self, host: String, now: Instant) {
        if self.timeout_cooldowns.len() >= MAX_DNS_TIMEOUT_CACHE
            && !self.timeout_cooldowns.contains_key(&host)
        {
            self.prune_expired_cooldowns(now);
            if self.timeout_cooldowns.len() >= MAX_DNS_TIMEOUT_CACHE {
                if let Some(oldest) = self
                    .timeout_cooldowns
                    .iter()
                    .min_by_key(|(_, exp)| *exp)
                    .map(|(k, _)| k.clone())
                {
                    self.timeout_cooldowns.remove(&oldest);
                }
            }
        }
        self.timeout_cooldowns
            .insert(host, now + DNS_TIMEOUT_COOLDOWN);
    }
}

fn dns_limiter() -> &'static Mutex<DnsLimiterState> {
    static LIMITER: OnceLock<Mutex<DnsLimiterState>> = OnceLock::new();
    LIMITER.get_or_init(|| Mutex::new(DnsLimiterState::new()))
}

fn canonical_dns_host_key(addr: &str) -> String {
    addr.rsplit_once(':')
        .map(|(host, _)| host)
        .unwrap_or(addr)
        .trim()
        .to_ascii_lowercase()
}

struct DnsLookupSlot {
    host: String,
}

impl DnsLookupSlot {
    fn try_acquire(host: String) -> Result<Self, String> {
        let now = Instant::now();
        let mut st = dns_limiter().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&expiry) = st.timeout_cooldowns.get(&host) {
            if now < expiry {
                return Err(format!(
                    "DNS resolution for {host} is in cooldown after recent timeout"
                ));
            }
            st.timeout_cooldowns.remove(&host);
        }
        let host_cur = st.in_flight_per_host.get(&host).copied().unwrap_or(0);
        if host_cur >= MAX_CONCURRENT_DNS_PER_HOST {
            return Err(format!("DNS resolution already in progress for {host}"));
        }
        if st.total_in_flight >= MAX_CONCURRENT_DNS_LOOKUPS {
            return Err(format!(
                "too many concurrent DNS lookups while resolving {host}"
            ));
        }
        st.total_in_flight += 1;
        *st.in_flight_per_host.entry(host.clone()).or_insert(0) += 1;
        Ok(Self { host })
    }
}

impl Drop for DnsLookupSlot {
    fn drop(&mut self) {
        let mut st = dns_limiter().lock().unwrap_or_else(|e| e.into_inner());
        st.total_in_flight = st.total_in_flight.saturating_sub(1);
        if let Some(count) = st.in_flight_per_host.get_mut(&self.host) {
            if *count <= 1 {
                st.in_flight_per_host.remove(&self.host);
            } else {
                *count -= 1;
            }
        }
    }
}

fn resolve_first_addr_timeout(addr: &str, timeout: Duration) -> Result<SocketAddr, String> {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return Ok(sock);
    }
    let host_key = canonical_dns_host_key(addr);
    let slot = DnsLookupSlot::try_acquire(host_key.clone())?;
    let addr_owned = addr.to_string();
    let (tx, rx) = mpsc::sync_channel::<Result<SocketAddr, String>>(1);
    let spawned = thread::Builder::new().spawn(move || {
        let _slot = slot;
        let res = addr_owned
            .to_socket_addrs()
            .map_err(|e| format!("failed to resolve peer {addr_owned}: {e}"))
            .and_then(|mut it| {
                it.next()
                    .ok_or_else(|| format!("no socket address resolved for {addr_owned}"))
            });
        let _ = tx.send(res);
    });
    if let Err(e) = spawned {
        return Err(format!("failed to start DNS resolver thread for {addr}: {e}"));
    }
    match rx.recv_timeout(timeout) {
        Ok(res) => {
            if res.is_ok() {
                let mut st = dns_limiter().lock().unwrap_or_else(|e| e.into_inner());
                st.timeout_cooldowns.remove(&host_key);
            }
            res
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            let mut st = dns_limiter().lock().unwrap_or_else(|e| e.into_inner());
            st.record_timeout(host_key, Instant::now());
            Err(format!("DNS resolution timed out for {addr}"))
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(format!("DNS resolution aborted for {addr}"))
        }
    }
}

fn connect_outbound(ctx: Arc<NodeContext>, addr: &str) -> DialOutcome {
    let Ok(sock) = resolve_first_addr_timeout(addr, DNS_RESOLVE_TIMEOUT) else {
        return DialOutcome::Failed;
    };
    {
        let mut st = ctx.state.lock().unwrap();
        if st.is_self_target(addr, Some(sock)) {
            return DialOutcome::SkippedPolicy;
        }
        if st.is_banned(sock.ip()) {
            return DialOutcome::SkippedPolicy;
        }
        if st.is_already_connected(addr, Some(sock)) {
            return DialOutcome::Connected;
        }
        if st.explicit_peers.contains(addr) {
            st.explicit_peer_ips.insert(canonical_ip(sock.ip()));
        }
        if !st.can_add_outbound(Some(addr), sock.ip()) {
            return DialOutcome::SkippedPolicy;
        }
    }

    let Ok(stream) = TcpStream::connect_timeout(&sock, CONNECT_TIMEOUT) else {
        return DialOutcome::Failed;
    };
    let is_self_local = {
        let st = ctx.state.lock().unwrap();
        st.bound_sock_addr
            .map(|b| {
                b.port() == sock.port()
                    && b.ip().is_unspecified()
                    && stream
                        .local_addr()
                        .ok()
                        .map(|l| l.ip() == sock.ip())
                        .unwrap_or(false)
            })
            .unwrap_or(false)
    };
    if is_self_local {
        let _ = stream.shutdown(Shutdown::Both);
        return DialOutcome::SkippedPolicy;
    }
    // Kick off handshake, hairpin-NAT self-dial PING probe, peer gossip, and headers-first sync.
    let hello = ctx.build_hello_payload();
    let self_ping_nonce: u64 = rand::thread_rng().gen();
    let locator = {
        let c = ctx.chain.lock().unwrap();
        c.header_locator()
    };
    let get_headers = encode_get_headers(&locator);
    match register_session(
        Arc::clone(&ctx),
        stream,
        sock,
        PeerDirection::Outbound,
        Some(addr.to_string()),
        vec![
            (MSG_HELLO, hello),
            (MSG_PING, self_ping_nonce.to_le_bytes().to_vec()),
            (MSG_GET_PEERS, Vec::new()),
            (MSG_GET_HEADERS, get_headers),
        ],
    ) {
        Ok(_sid) => DialOutcome::Connected,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => DialOutcome::SkippedPolicy,
        Err(e) if e.to_string().contains("subnet limit") => DialOutcome::SkippedPolicy,
        Err(_) => DialOutcome::Failed,
    }
}

fn register_session(
    ctx: Arc<NodeContext>,
    stream: TcpStream,
    remote_addr: SocketAddr,
    direction: PeerDirection,
    dial_addr: Option<String>,
    initial_frames: Vec<Frame>,
) -> std::io::Result<u64> {
    let _ = stream.set_nodelay(true);
    let mut read_stream = stream.try_clone()?;
    let mut write_stream = stream.try_clone()?;
    let shutdown_stream = stream;

    read_stream.set_read_timeout(Some(PEER_READ_TIMEOUT))?;
    write_stream.set_write_timeout(Some(PEER_WRITE_TIMEOUT))?;

    let (tx, rx) = mpsc::sync_channel::<QueuedFrame>(PEER_SEND_QUEUE_CAP);
    let queued_frames = Arc::new(AtomicUsize::new(0));
    let queued_bytes = Arc::new(AtomicUsize::new(0));
    let global_queued_bytes = Arc::clone(&ctx.global_queued_bytes);
    let session_id = ctx.next_session_id.fetch_add(1, Ordering::Relaxed);
    let now = Instant::now();

    {
        let mut st = ctx.state.lock().unwrap();
        if st.is_banned(remote_addr.ip()) {
            let _ = shutdown_stream.shutdown(Shutdown::Both);
            return Err(std::io::Error::new(
                ErrorKind::PermissionDenied,
                "peer IP is banned",
            ));
        }
        match direction {
            PeerDirection::Outbound => {
                if !st.can_add_outbound(dial_addr.as_deref(), remote_addr.ip()) {
                    let _ = shutdown_stream.shutdown(Shutdown::Both);
                    return Err(std::io::Error::other(
                        "outbound slot or /16 subnet limit reached",
                    ));
                }
            }
            PeerDirection::Inbound => {
                if st.max_inbound == 0
                    || !st.inbound_per_ip_ok(remote_addr.ip())
                    || !st.inbound_reader_available()
                {
                    let _ = shutdown_stream.shutdown(Shutdown::Both);
                    return Err(std::io::Error::other("inbound slot limit reached"));
                }
                if st.inbound_count() >= st.max_inbound {
                    if let Some(victim_id) = st.select_inbound_eviction_victim(now) {
                        if let Some(evicted) = st.remove_session(victim_id) {
                            let _ = evicted.shutdown_stream.shutdown(Shutdown::Both);
                        }
                    } else {
                        let _ = shutdown_stream.shutdown(Shutdown::Both);
                        return Err(std::io::Error::other("inbound slot limit reached"));
                    }
                }
            }
        }
        let is_dns_seed = direction == PeerDirection::Outbound
            && st.is_dns_seed_addr(dial_addr.as_deref(), remote_addr.ip());
        let initial_ping = initial_frames.iter().find_map(|(k, p)| {
            if *k == MSG_PING && p.len() == 8 {
                let nonce = u64::from_le_bytes(p.as_slice().try_into().ok()?);
                Some((nonce, now))
            } else {
                None
            }
        });
        let sess = PeerSession {
            id: session_id,
            remote_addr,
            dial_addr,
            advertised_addr: None,
            hello_received: false,
            peers_received: 0,
            direction,
            is_dns_seed,
            served_peers: false,
            last_sync_served: None,
            tx,
            queued_frames: Arc::clone(&queued_frames),
            queued_bytes: Arc::clone(&queued_bytes),
            global_queued_bytes,
            get_block_window: (now, 0),
            get_block_bytes_window: (now, 0),
            recent_served_blocks: HashMap::new(),
            unsolicited_block_window: (now, 0),
            get_headers_window: (now, 0),
            get_peers_window: (now, 0),
            peers_window: (now, 0),
            headers_window: (now, 0),
            tx_window: (now, 0),
            tx_reject_replay_window: (now, 0),
            ping_pong_window: (now, 0),
            pre_hello_ping_pong_count: 0,
            shutdown_stream,
            claimed_height: 0,
            verified_height: 0,
            best_hash: [0u8; 32],
            connected_at: now,
            last_seen: now,
            pending_ping: initial_ping,
            last_rtt_ms: None,
            inflight_blocks: HashMap::new(),
            inflight_timeouts: 0,
            consecutive_inflight_timeouts: 0,
            blocks_delivered: 0,
        };
        for (kind, payload) in initial_frames {
            let _ = sess.send(kind, payload);
        }
        if direction == PeerDirection::Outbound {
            if let Some((nonce, _)) = initial_ping {
                st.outbound_ping_nonces.insert(nonce, session_id);
            }
        }
        st.sessions.insert(session_id, sess);
        st.session_readers
            .insert(session_id, (direction, remote_addr.ip()));
    }
    let reader_slot = ReaderSlot {
        ctx: Arc::clone(&ctx),
        session_id,
    };
    // If the OS refuses a thread, drop the session instead of panicking the caller (which may be
    // the accept loop). Dropping the unused closure also releases `reader_slot`.
    let abort_session = |e: std::io::Error| {
        if let Some(sess) = ctx.state.lock().unwrap().remove_session(session_id) {
            let _ = sess.shutdown_stream.shutdown(Shutdown::Both);
        }
        eprintln!("[p2p] failed to start session thread: {e}");
        e
    };

    // Writer thread: each `QueuedFrame` holds an RAII guard that decrements `queued_frames`,
    // `queued_bytes`, and `global_queued_bytes` ONLY AFTER `write_frame_with_magic` completes
    // (or when remaining frames in `rx` drop on error/shutdown).
    let writer_ctx = Arc::clone(&ctx);
    let writer_magic = ctx.p2p_magic;
    let writer = thread::Builder::new().spawn(move || {
        while let Ok(frame) = rx.recv() {
            if writer_ctx.is_shutdown() {
                break;
            }
            let write_res =
                write_frame_with_magic(&mut write_stream, writer_magic, frame.0, &frame.1);
            // Release per-peer and global queued byte accounting only after the write completes.
            drop(frame);
            if write_res.is_err() {
                let _ = write_stream.shutdown(Shutdown::Both);
                break;
            }
        }
    });
    if let Err(e) = writer {
        return Err(abort_session(e));
    }

    // Reader thread: protected by `SessionCleanupGuard` (RAII teardown on exit or unwind)
    // declared AFTER `_reader_slot` so session cleanup runs before releasing the reader slot,
    // and `catch_unwind` around `handle_frame` converting any panic into clean teardown.
    let reader_ctx = Arc::clone(&ctx);
    let reader_magic = ctx.p2p_magic;
    let remote_ip = canonical_ip(remote_addr.ip());
    let reader = thread::Builder::new().spawn(move || {
        let _reader_slot = reader_slot;
        let _cleanup_guard = SessionCleanupGuard {
            ctx: Arc::clone(&reader_ctx),
            session_id,
        };
        let mut peers_prelock_window = (Instant::now(), 0u32);
        let mut peer_hello_seen = false;
        loop {
            if reader_ctx.is_shutdown() {
                break;
            }
            match read_frame_session(&mut read_stream, reader_magic) {
                Ok(Some((kind, payload))) => {
                    // Pre-lock fast drop for post-HELLO `MSG_PEERS` floods so a spamming peer
                    // cannot contend on `ctx.state` at all once its per-window budget is spent.
                    if kind == MSG_PEERS && peer_hello_seen {
                        let now = Instant::now();
                        if now.duration_since(peers_prelock_window.0) >= RATE_LIMIT_WINDOW {
                            peers_prelock_window = (now, 0);
                        }
                        if peers_prelock_window.1 >= MAX_PEERS_PER_WINDOW {
                            continue;
                        }
                        peers_prelock_window.1 += 1;
                    }
                    {
                        let mut st = reader_ctx.state.lock().unwrap();
                        if let Some(sess) = st.sessions.get_mut(&session_id) {
                            // Do not let unauthenticated pre-HELLO PING/PONG frames refresh
                            // `last_seen` indefinitely.
                            if sess.hello_received || kind == MSG_HELLO {
                                sess.last_seen = Instant::now();
                            }
                            if sess.hello_received {
                                peer_hello_seen = true;
                            }
                        } else {
                            break;
                        }
                    }
                    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        handle_frame(&reader_ctx, session_id, remote_ip, kind, payload);
                    }));
                    if res.is_err() {
                        eprintln!(
                            "[p2p] reader caught panic handling frame kind {kind} from {remote_ip}; tearing down session {session_id}"
                        );
                        break;
                    }
                    if kind == MSG_HELLO {
                        let st = reader_ctx.state.lock().unwrap();
                        if st
                            .sessions
                            .get(&session_id)
                            .map(|s| s.hello_received)
                            .unwrap_or(false)
                        {
                            peer_hello_seen = true;
                        }
                    }
                    if reader_ctx.is_banned(remote_ip) {
                        break;
                    }
                }
                Ok(None) => {
                    if reader_ctx.is_shutdown() {
                        break;
                    }
                    let alive = reader_ctx
                        .state
                        .lock()
                        .unwrap()
                        .sessions
                        .contains_key(&session_id);
                    if !alive {
                        break;
                    }
                }
                Err(FrameError::BadMagic(_)) => {
                    reader_ctx.record_misbehavior(
                        remote_ip,
                        SCORE_OVERSIZED_OR_MALFORMED_FRAME,
                        "bad P2P magic",
                    );
                    break;
                }
                Err(FrameError::OversizedFrame(n)) => {
                    reader_ctx.record_misbehavior(
                        remote_ip,
                        SCORE_OVERSIZED_OR_MALFORMED_FRAME,
                        &format!("oversized P2P frame ({n} bytes)"),
                    );
                    break;
                }
                Err(FrameError::Io(_)) => {
                    break;
                }
            }
        }
    });
    if let Err(e) = reader {
        return Err(abort_session(e));
    }

    Ok(session_id)
}

// ---------------------------------------------------------------------------
// Wire message codecs
// ---------------------------------------------------------------------------

pub fn encode_hello(height: u64, tip_hash: Hash32, listen_addr: &str) -> Vec<u8> {
    let addr_bytes = listen_addr.as_bytes();
    let addr_len = addr_bytes.len().min(MAX_ADVERTISED_ADDR_LEN);
    let mut out = Vec::with_capacity(42 + addr_len);
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&tip_hash);
    out.extend_from_slice(&(addr_len as u16).to_le_bytes());
    out.extend_from_slice(&addr_bytes[..addr_len]);
    out
}

pub fn decode_hello(payload: &[u8]) -> Option<(u64, Hash32, String)> {
    if payload.len() < 42 {
        return None;
    }
    let height = u64::from_le_bytes(payload[0..8].try_into().ok()?);
    let tip: Hash32 = payload[8..40].try_into().ok()?;
    let addr_len = u16::from_le_bytes(payload[40..42].try_into().ok()?) as usize;
    if addr_len > MAX_ADVERTISED_ADDR_LEN || payload.len() != 42 + addr_len {
        return None;
    }
    let addr = String::from_utf8(payload[42..].to_vec()).ok()?;
    Some((height, tip, addr))
}

pub fn encode_get_headers(locator: &[Hash32]) -> Vec<u8> {
    let count = locator.len().min(MAX_LOCATOR_HASHES);
    let mut out = Vec::with_capacity(2 + count * 32);
    out.extend_from_slice(&(count as u16).to_le_bytes());
    for h in &locator[..count] {
        out.extend_from_slice(h);
    }
    out
}

pub fn decode_get_headers(payload: &[u8]) -> Option<Vec<Hash32>> {
    if payload.len() < 2 {
        return None;
    }
    let count = u16::from_le_bytes(payload[0..2].try_into().ok()?) as usize;
    if count > MAX_LOCATOR_HASHES || payload.len() != 2 + count * 32 {
        return None;
    }
    let mut hashes = Vec::with_capacity(count);
    for i in 0..count {
        let start = 2 + i * 32;
        let h: Hash32 = payload[start..start + 32].try_into().ok()?;
        hashes.push(h);
    }
    Some(hashes)
}

pub fn encode_headers(headers: &[BlockHeader]) -> Vec<u8> {
    let count = headers.len().min(MAX_HEADERS_PER_MSG);
    let mut out = Vec::with_capacity(2 + count * BlockHeader::BYTE_LEN);
    out.extend_from_slice(&(count as u16).to_le_bytes());
    for h in &headers[..count] {
        out.extend_from_slice(&h.to_bytes());
    }
    out
}

pub fn decode_headers(payload: &[u8]) -> Option<Vec<BlockHeader>> {
    if payload.len() < 2 {
        return None;
    }
    let count = u16::from_le_bytes(payload[0..2].try_into().ok()?) as usize;
    if count > MAX_HEADERS_PER_MSG || payload.len() != 2 + count * BlockHeader::BYTE_LEN {
        return None;
    }
    let mut headers = Vec::with_capacity(count);
    for i in 0..count {
        let start = 2 + i * BlockHeader::BYTE_LEN;
        let mut dec = Decoder::new(&payload[start..start + BlockHeader::BYTE_LEN]);
        let hdr = BlockHeader::decode(&mut dec).ok()?;
        headers.push(hdr);
    }
    Some(headers)
}

pub fn encode_peers(peers: &[String]) -> Vec<u8> {
    let mut valid: Vec<&str> = peers
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty() && s.len() <= MAX_ADVERTISED_ADDR_LEN)
        .take(MAX_PEERS_PER_MSG)
        .collect();
    valid.truncate(MAX_PEERS_PER_MSG);
    let mut out = Vec::with_capacity(2 + valid.len() * 24);
    out.extend_from_slice(&(valid.len() as u16).to_le_bytes());
    for p in valid {
        out.extend_from_slice(&(p.len() as u16).to_le_bytes());
        out.extend_from_slice(p.as_bytes());
    }
    out
}

pub fn decode_peers(payload: &[u8]) -> Option<Vec<String>> {
    if payload.len() < 2 {
        return None;
    }
    let count = u16::from_le_bytes(payload[0..2].try_into().ok()?) as usize;
    if count > MAX_PEERS_PER_MSG {
        return None;
    }
    let mut cursor = 2usize;
    let mut peers = Vec::with_capacity(count);
    for _ in 0..count {
        if cursor + 2 > payload.len() {
            return None;
        }
        let len = u16::from_le_bytes(payload[cursor..cursor + 2].try_into().ok()?) as usize;
        cursor += 2;
        if len == 0 || len > MAX_ADVERTISED_ADDR_LEN || cursor + len > payload.len() {
            return None;
        }
        let s = String::from_utf8(payload[cursor..cursor + len].to_vec()).ok()?;
        cursor += len;
        peers.push(s);
    }
    if cursor != payload.len() {
        return None;
    }
    Some(peers)
}

// ---------------------------------------------------------------------------
// Frame dispatch
// ---------------------------------------------------------------------------

fn handle_frame(
    ctx: &Arc<NodeContext>,
    session_id: u64,
    remote_ip: IpAddr,
    kind: u8,
    payload: Vec<u8>,
) {
    // Enforce handshake before accepting data/sync/gossip frames (allow only HELLO/PING/PONG pre-HELLO).
    if !matches!(kind, MSG_HELLO | MSG_PING | MSG_PONG) {
        let hello_ok = {
            let st = ctx.state.lock().unwrap();
            st.sessions
                .get(&session_id)
                .map(|s| s.hello_received)
                .unwrap_or(false)
        };
        if !hello_ok {
            ctx.record_misbehavior(
                remote_ip,
                SCORE_PRE_HELLO_MSG,
                &format!("P2P message kind {kind} received before HELLO"),
            );
            return;
        }
    }

    match kind {
        MSG_HELLO => {
            let Some((peer_height, peer_tip, peer_addr)) = decode_hello(&payload) else {
                ctx.record_misbehavior(remote_ip, SCORE_MALFORMED_PAYLOAD, "malformed HELLO");
                return;
            };
            // Reject duplicate HELLO frames BEFORE acquiring the global chain lock / redb read
            // so a connected peer cannot spam HELLO to contend on `ctx.chain`.
            let already_hello = {
                let st = ctx.state.lock().unwrap();
                st.sessions
                    .get(&session_id)
                    .map(|s| s.hello_received)
                    .unwrap_or(true)
            };
            if already_hello {
                return;
            }
            // Verify whether `peer_tip` matches a known non-genesis PoW-validated header in our
            // chain at the exact advertised `peer_height` (never trust arbitrary `u64::MAX` claims).
            let (my_height, verified_hello_height) = {
                let chain = ctx.chain.lock().unwrap();
                let verified = if peer_height > 0 && peer_tip != chain.genesis_hash() {
                    match chain.header_height_of(&peer_tip) {
                        Some(h) if h == peer_height => h,
                        _ => 0,
                    }
                } else {
                    0
                };
                (chain.height(), verified)
            };
            let mut feeler_candidate: Option<SocketAddr> = None;
            {
                let mut st = ctx.state.lock().unwrap();
                let Some(sess) = st.sessions.get_mut(&session_id) else {
                    return;
                };
                if sess.hello_received {
                    return;
                }
                sess.hello_received = true;
                sess.claimed_height = peer_height;
                if verified_hello_height > sess.verified_height {
                    sess.verified_height = verified_hello_height;
                }
                sess.best_hash = peer_tip;
                let outbound_dial = if sess.direction == PeerDirection::Outbound {
                    sess.dial_addr.clone()
                } else {
                    None
                };
                let remote_str = sess.remote_addr.to_string();
                if sess.direction == PeerDirection::Outbound {
                    // We just connected outbound to `sess.remote_addr`, so it is already proven
                    // reachable. Never trust a mismatched third-party IP from `peer_addr`.
                    let verified = remote_str.clone();
                    if is_valid_gossip_addr(&verified, remote_ip) {
                        sess.advertised_addr = Some(verified.clone());
                        st.add_known_addr(verified, false);
                    }
                } else if let Some(cand) = inferred_feeler_addr(&peer_addr, remote_ip) {
                    // Inbound peers MUST pass `spawn_feeler_probe` reachability verification on
                    // their own `remote_ip` before `advertised_addr` or `known_addrs` is populated.
                    feeler_candidate = Some(cand);
                }
                if let Some(dial) = outbound_dial {
                    st.record_dial_success(&dial);
                    if dial != remote_str {
                        st.record_dial_success(&remote_str);
                    }
                }
            }
            if let Some(cand) = feeler_candidate {
                ctx.spawn_feeler_probe(session_id, cand);
            }
            if peer_height > my_height {
                ctx.request_headers_from_session(session_id);
            }
        }

        MSG_PING => {
            let Ok(nonce_bytes): Result<[u8; 8], _> = payload.as_slice().try_into() else {
                ctx.record_misbehavior(remote_ip, SCORE_MALFORMED_PAYLOAD, "malformed PING");
                return;
            };
            let nonce = u64::from_le_bytes(nonce_bytes);
            let pre_hello_abuse = {
                let mut st = ctx.state.lock().unwrap();
                let gate = st
                    .sessions
                    .get_mut(&session_id)
                    .map(PeerSession::allow_ping_pong);
                match gate {
                    None | Some(Ok(false)) => return,
                    Some(Err(())) => true,
                    Some(Ok(true)) => {
                        let is_inbound = st
                            .sessions
                            .get(&session_id)
                            .map(|s| s.direction == PeerDirection::Inbound)
                            .unwrap_or(false);
                        if is_inbound {
                            // Hairpin-NAT self-connection check in O(1) via `outbound_ping_nonces`:
                            // if an active outbound session on this node sent this exact 64-bit
                            // random PING nonce AND the inbound connection came from the same IP
                            // as that outbound session, we connected back to our own listener.
                            // Requiring IP equality prevents an off-IP peer reflecting an outbound
                            // nonce from blacklisting `external_sock_addrs`, pruning `known_addrs`,
                            // or dropping an unrelated outbound peer.
                            let canon_remote = canonical_ip(remote_ip);
                            let self_peer = st
                                .outbound_ping_nonces
                                .get(&nonce)
                                .copied()
                                .and_then(|other_id| {
                                    if other_id == session_id {
                                        return None;
                                    }
                                    let s = st.sessions.get(&other_id)?;
                                    if s.direction == PeerDirection::Outbound
                                        && s.pending_ping.map(|(expected, _)| expected)
                                            == Some(nonce)
                                        && canonical_ip(s.remote_addr.ip()) == canon_remote
                                    {
                                        Some((s.id, s.remote_addr, s.dial_addr.clone()))
                                    } else {
                                        None
                                    }
                                });
                            if let Some((other_id, other_remote, other_dial)) = self_peer {
                                if !st.external_sock_addrs.contains(&other_remote) {
                                    st.external_sock_addrs.push(other_remote);
                                }
                                st.remove_known_addr(&other_remote.to_string());
                                if let Some(ref d) = other_dial {
                                    st.remove_known_addr(d);
                                }
                                if let Some(s) = st.remove_session(session_id) {
                                    let _ = s.shutdown_stream.shutdown(Shutdown::Both);
                                }
                                if let Some(s) = st.remove_session(other_id) {
                                    let _ = s.shutdown_stream.shutdown(Shutdown::Both);
                                }
                                return;
                            }
                        }
                        if let Some(sess) = st.sessions.get(&session_id) {
                            let _ = sess.send(MSG_PONG, payload);
                        }
                        false
                    }
                }
            };
            if pre_hello_abuse {
                ctx.record_misbehavior(
                    remote_ip,
                    SCORE_PRE_HELLO_MSG,
                    "excess pre-HELLO PING frames",
                );
            }
        }

        MSG_PONG => {
            let Ok(nonce_bytes): Result<[u8; 8], _> = payload.try_into() else {
                ctx.record_misbehavior(remote_ip, SCORE_MALFORMED_PAYLOAD, "malformed PONG");
                return;
            };
            let nonce = u64::from_le_bytes(nonce_bytes);
            let pre_hello_abuse = {
                let mut st = ctx.state.lock().unwrap();
                let gate = st
                    .sessions
                    .get_mut(&session_id)
                    .map(PeerSession::allow_ping_pong);
                match gate {
                    None | Some(Ok(false)) => return,
                    Some(Err(())) => true,
                    Some(Ok(true)) => {
                        st.clear_session_pending_ping(session_id, nonce);
                        false
                    }
                }
            };
            if pre_hello_abuse {
                ctx.record_misbehavior(
                    remote_ip,
                    SCORE_PRE_HELLO_MSG,
                    "excess pre-HELLO PONG frames",
                );
            }
        }

        MSG_GET_PEERS => {
            if !payload.is_empty() {
                ctx.record_misbehavior(remote_ip, SCORE_MALFORMED_PAYLOAD, "malformed GET_PEERS");
                return;
            }
            let peers_to_share: Vec<String> = {
                let mut st = ctx.state.lock().unwrap();
                let (allowed, requester_adv) = match st.sessions.get_mut(&session_id) {
                    Some(sess) => {
                        let ok = sess.allow_get_peers();
                        if ok {
                            sess.served_peers = true;
                        }
                        (ok, sess.advertised_addr.clone())
                    }
                    None => (false, None),
                };
                if !allowed {
                    return;
                }
                let now = Instant::now();
                let mut seen = HashSet::new();
                let mut active = Vec::new();
                let mut active_dns_seeds = Vec::new();
                for s in st.sessions.values() {
                    if s.id == session_id {
                        continue;
                    }
                    let candidate = s.advertised_addr.as_deref().or_else(|| {
                        (s.direction == PeerDirection::Outbound)
                            .then_some(s.dial_addr.as_deref())
                            .flatten()
                    });
                    if let Some(addr) = candidate {
                        if requester_adv.as_deref() == Some(addr) {
                            continue;
                        }
                        let sock = addr.parse::<SocketAddr>().ok();
                        let peer_banned = st.is_banned_at(s.remote_addr.ip(), now);
                        let adv_banned = sock
                            .map(|sa| st.is_banned_at(sa.ip(), now))
                            .unwrap_or(false);
                        if is_valid_gossip_addr(addr, remote_ip)
                            && !st.is_self_target(addr, sock)
                            && !peer_banned
                            && !adv_banned
                            && seen.insert(addr.to_string())
                        {
                            let is_dns = s.is_dns_seed
                                || sock
                                    .map(|sa| st.is_dns_seed_addr(Some(addr), sa.ip()))
                                    .unwrap_or(false);
                            if is_dns {
                                active_dns_seeds.push(addr.to_string());
                            } else {
                                active.push(addr.to_string());
                            }
                        }
                    }
                }
                let mut healthy_known = Vec::new();
                let mut fallback_known = Vec::new();
                let mut dns_seed_known = Vec::new();
                for (a, info) in &st.known_addrs {
                    if requester_adv.as_deref() == Some(a.as_str()) {
                        continue;
                    }
                    let sock = a.parse::<SocketAddr>().ok();
                    if is_valid_gossip_addr(a, remote_ip) && !st.is_self_target(a, sock) {
                        let banned = sock
                            .map(|sa| st.is_banned_at(sa.ip(), now))
                            .unwrap_or(false);
                        if !banned && seen.insert(a.clone()) {
                            if info.is_dns_seed {
                                dns_seed_known.push(a.clone());
                            } else if info.failures == 0 {
                                healthy_known.push(a.clone());
                            } else {
                                fallback_known.push(a.clone());
                            }
                        }
                    }
                }
                let mut rng = rand::thread_rng();
                active.shuffle(&mut rng);
                healthy_known.shuffle(&mut rng);
                fallback_known.shuffle(&mut rng);
                active_dns_seeds.shuffle(&mut rng);
                dns_seed_known.shuffle(&mut rng);
                active
                    .into_iter()
                    .chain(healthy_known)
                    .chain(fallback_known)
                    .chain(active_dns_seeds)
                    .chain(dns_seed_known)
                    .take(MAX_PEERS_PER_MSG)
                    .collect()
            };
            let encoded = encode_peers(&peers_to_share);
            let st = ctx.state.lock().unwrap();
            if let Some(sess) = st.sessions.get(&session_id) {
                let _ = sess.send(MSG_PEERS, encoded);
            }
        }

        MSG_PEERS => {
            let Some(peers) = decode_peers(&payload) else {
                ctx.record_misbehavior(remote_ip, SCORE_MALFORMED_PAYLOAD, "malformed PEERS");
                return;
            };
            // Parse and validate gossip addresses off the global state lock.
            let checked_peers: Vec<(String, bool)> = peers
                .into_iter()
                .map(|addr| {
                    let valid = is_valid_gossip_addr(&addr, remote_ip);
                    (addr, valid)
                })
                .collect();
            let mut st = ctx.state.lock().unwrap();
            let mut avail = {
                let Some(sess) = st.sessions.get_mut(&session_id) else {
                    return;
                };
                if !sess.allow_peers() {
                    return;
                }
                MAX_PEERS_RECV_PER_SESSION.saturating_sub(sess.peers_received)
            };
            if avail == 0 {
                return;
            }
            // Do not charge already-known addresses (O(1) hash hit, preserving repeated
            // `MSG_GET_PEERS` refreshes), but ALWAYS consume budget on unknown-address attempts
            // (including full non-evictable `/16` buckets or invalid entries) so peers cannot
            // replay full-bucket floods indefinitely for free.
            let mut consumed = 0usize;
            for (addr, valid) in checked_peers {
                if avail == 0 {
                    break;
                }
                if st.known_addrs.contains_key(&addr) {
                    continue;
                }
                consumed += 1;
                avail -= 1;
                if valid {
                    let _ = st.add_known_addr(addr, false);
                }
            }
            if consumed > 0 {
                if let Some(sess) = st.sessions.get_mut(&session_id) {
                    sess.peers_received = sess.peers_received.saturating_add(consumed);
                }
            }
        }

        MSG_GET_HEADERS => {
            let Some(locator) = decode_get_headers(&payload) else {
                ctx.record_misbehavior(remote_ip, SCORE_MALFORMED_PAYLOAD, "malformed GET_HEADERS");
                return;
            };
            // Check per-peer rate limit and send-queue backpressure BEFORE acquiring chain lock.
            let allowed = {
                let mut st = ctx.state.lock().unwrap();
                st.sessions
                    .get_mut(&session_id)
                    .map(PeerSession::allow_get_headers)
                    .unwrap_or(false)
            };
            if !allowed {
                return;
            }
            let (headers, peer_tip_from_locator) = {
                let chain = ctx.chain.lock().unwrap();
                let peer_tip = locator
                    .first()
                    .and_then(|h| chain.header_height_of(h).map(|height| (height, *h)));
                let headers = chain.get_headers_after(&locator, MAX_HEADERS_PER_MSG);
                (headers, peer_tip)
            };
            let encoded = encode_headers(&headers);
            let served_non_empty = !headers.is_empty();
            let mut st = ctx.state.lock().unwrap();
            if let Some(sess) = st.sessions.get_mut(&session_id) {
                if let Some((h, hash)) = peer_tip_from_locator {
                    if h > sess.verified_height {
                        sess.verified_height = h;
                        sess.best_hash = hash;
                    }
                }
                if served_non_empty {
                    sess.last_sync_served = Some(Instant::now());
                }
                let _ = sess.send(MSG_HEADERS, encoded);
            }
        }

        MSG_HEADERS => {
            let Some(headers) = decode_headers(&payload) else {
                ctx.record_misbehavior(remote_ip, SCORE_INVALID_HEADER, "malformed HEADERS");
                return;
            };
            // Rate-limit inbound HEADERS batches per session before doing RandomX PoW work.
            let allowed = {
                let mut st = ctx.state.lock().unwrap();
                st.sessions
                    .get_mut(&session_id)
                    .map(PeerSession::allow_headers)
                    .unwrap_or(false)
            };
            if !allowed {
                return;
            }
            if headers.is_empty() {
                // Only ask this peer for missing bodies if its PoW-verified height covers at
                // least `my_height + 1` so unverified or lagging peers replying `[]` cannot
                // hijack `global_inflight` slots.
                let peer_ahead = {
                    let my_height = ctx.chain.lock().unwrap().height();
                    let st = ctx.state.lock().unwrap();
                    st.sessions
                        .get(&session_id)
                        .map(|s| s.verified_height > my_height)
                        .unwrap_or(false)
                };
                if peer_ahead {
                    ctx.request_missing_blocks_from_session(session_id);
                }
                return;
            }

            let batch_len = headers.len();
            let (new_count, known_or_new_count, max_tip, first_err) =
                ctx.add_headers_batch_validated(&headers);

            if let Some((mh, mhash)) = max_tip {
                let mut st = ctx.state.lock().unwrap();
                if let Some(sess) = st.sessions.get_mut(&session_id) {
                    if mh > sess.verified_height {
                        sess.verified_height = mh;
                        sess.best_hash = mhash;
                    }
                }
            }

            if let Some(err) = first_err {
                match err {
                    ChainError::UnknownParent => {
                        // Do not ban on unknown parent (e.g. reorg/fork race or unsolicited batch).
                    }
                    ChainError::InvalidPow => {
                        ctx.record_misbehavior(
                            remote_ip,
                            SCORE_INVALID_POW,
                            "invalid RandomX PoW in header",
                        );
                    }
                    ChainError::BadTimestamp(ref msg) if msg.contains("too far in future") => {
                        // Do not ban on mild clock skew; record a local warning and reject quietly.
                        ctx.chain.lock().unwrap().note_clock_skew_warning();
                    }
                    ChainError::BadVersion(_)
                    | ChainError::BadTargetBits { .. }
                    | ChainError::BadTimestamp(_)
                    | ChainError::InvalidBlock(_) => {
                        ctx.record_misbehavior(
                            remote_ip,
                            SCORE_INVALID_HEADER,
                            "invalid consensus header",
                        );
                    }
                    e => {
                        eprintln!("[p2p] header validation error: {e}");
                    }
                }
                return;
            }

            if known_or_new_count > 0 {
                // Headers verified (PoW + LWMA + MTP)! Now request missing full blocks.
                ctx.request_missing_blocks_from_session(session_id);
                // If peer returned a full batch with new headers, ask for the next batch too.
                if new_count > 0 && batch_len == MAX_HEADERS_PER_MSG {
                    ctx.request_headers_from_session(session_id);
                }
            }
        }

        MSG_GET_BLOCK => {
            let Ok(hash): Result<Hash32, _> = payload.try_into() else {
                ctx.record_misbehavior(remote_ip, SCORE_MALFORMED_PAYLOAD, "malformed GET_BLOCK");
                return;
            };
            // Check per-peer request rate limit, rolling byte budget, duplicate hash throttle,
            // and send-queue backpressure BEFORE acquiring the global chain lock.
            let max_serve_bytes = {
                let mut st = ctx.state.lock().unwrap();
                st.sessions.get_mut(&session_id).and_then(|sess| {
                    if !sess.allow_get_block_request(&hash) {
                        return None;
                    }
                    Some(
                        sess.remaining_get_block_budget()
                            .min(sess.remaining_send_capacity_bytes()),
                    )
                })
            };
            let Some(max_serve_bytes) = max_serve_bytes else {
                return;
            };
            // Zero-decode raw lookup directly from BLOCKS_TABLE under brief chain lock; skips
            // copying into a Vec if the stored block exceeds the session's current byte budget
            // or send-queue headroom.
            let lookup = {
                let chain = ctx.chain.lock().unwrap();
                chain.get_block_raw_within(&hash, max_serve_bytes)
            };
            match lookup {
                Some(Ok(raw)) => {
                    let raw_len = raw.len();
                    let mut st = ctx.state.lock().unwrap();
                    if let Some(sess) = st.sessions.get_mut(&session_id) {
                        // Check send-queue capacity BEFORE consuming the rolling byte budget so a
                        // response dropped for transient backpressure isn't charged or throttled.
                        if !sess.has_send_capacity_for(raw_len)
                            || !sess.consume_get_block_bytes(&hash, raw_len)
                        {
                            return;
                        }
                        sess.last_sync_served = Some(Instant::now());
                        let _ = sess.send(MSG_BLOCK, raw);
                    }
                }
                Some(Err(actual_len)) => {
                    let mut st = ctx.state.lock().unwrap();
                    if let Some(sess) = st.sessions.get_mut(&session_id) {
                        // If the block didn't fit in the rolling byte budget (not merely transient
                        // send-queue backpressure), throttle repeat requests for this hash.
                        if actual_len > sess.remaining_get_block_budget() {
                            sess.record_recent_served_block(&hash, Instant::now());
                        }
                    }
                }
                None => {}
            }
        }

        MSG_BLOCK => {
            if payload.len() > MAX_BLOCK_SIZE {
                ctx.record_misbehavior(
                    remote_ip,
                    SCORE_INVALID_BLOCK,
                    "block payload exceeds MAX_BLOCK_SIZE",
                );
                return;
            }
            // Parse ONLY the fixed-size 85-byte BlockHeader first so we can check `was_inflight`,
            // `already_pending`, and enforce `allow_unsolicited_block` BEFORE decoding up to 1 MB
            // of transactions (`Block::from_bytes`) and BEFORE acquiring `ctx.chain.lock()`.
            if payload.len() < BlockHeader::BYTE_LEN {
                ctx.record_misbehavior(
                    remote_ip,
                    SCORE_MALFORMED_PAYLOAD,
                    "malformed block bytes",
                );
                return;
            }
            let header =
                match BlockHeader::decode(&mut Decoder::new(&payload[..BlockHeader::BYTE_LEN])) {
                    Ok(h) => h,
                    Err(_) => {
                        ctx.record_misbehavior(
                            remote_ip,
                            SCORE_MALFORMED_PAYLOAD,
                            "malformed block bytes",
                        );
                        return;
                    }
                };
            let block_hash = header.block_hash();

            // Clear from this session's in-flight set and enforce unsolicited-block rate limit
            // before doing full block decoding or acquiring the global chain lock.
            // Out-of-order blocks whose PoW-validated header is already known to be missing on our
            // best header chain (`needed_best_headers`) bypass the unsolicited limit without taking
            // `ctx.chain.lock()`.
            let (was_inflight, already_pending) = {
                let mut st = ctx.state.lock().unwrap();
                let inflight = st
                    .sessions
                    .get_mut(&session_id)
                    .map(|sess| sess.inflight_blocks.remove(&block_hash).is_some())
                    .unwrap_or(false);
                let pending = st.pending_blocks.contains_key(&block_hash);
                let needed_best_header = !pending && st.needed_best_headers.contains(&block_hash);
                if !inflight && !needed_best_header {
                    let allowed = st
                        .sessions
                        .get_mut(&session_id)
                        .map(PeerSession::allow_unsolicited_block)
                        .unwrap_or(false);
                    if !allowed || pending {
                        return;
                    }
                }
                (inflight, pending)
            };

            let block = match Block::from_bytes(&payload) {
                Ok(b) => b,
                Err(_) => {
                    ctx.record_misbehavior(
                        remote_ip,
                        SCORE_MALFORMED_PAYLOAD,
                        "malformed block bytes",
                    );
                    return;
                }
            };

            match ctx.add_block_raw(block.clone()) {
                Ok((h, became_tip, confirmed, requeued)) => {
                    accept_block_and_drain(
                        ctx, session_id, &block, block_hash, h, became_tip, &confirmed, &requeued,
                    );
                    // Pipeline the next batch of missing blocks if still syncing.
                    ctx.request_missing_blocks_from_session(session_id);
                }
                Err(ChainError::DuplicateBlock) => {
                    // Only credit IBD progress when we actually requested this block AND the
                    // delivered body matches the stored header (prevents unsolicited 86-byte
                    // empty-tx frames from resetting staller timeouts or spoofing `verified_height`).
                    let known_header = ctx
                        .chain
                        .lock()
                        .unwrap()
                        .get_header_with_height(&block_hash);
                    if let Some((dup_h, expected_hdr)) = known_header {
                        let valid_body_shape = expected_hdr == block.header
                            && !block.transactions.is_empty()
                            && block.to_bytes().len() <= MAX_BLOCK_SIZE
                            && Block::compute_merkle_root(&block.transactions)
                                == block.header.merkle_root
                            && {
                                let mut seen = HashSet::with_capacity(block.transactions.len());
                                block.transactions.iter().all(|t| seen.insert(t.txid()))
                            };
                        if !valid_body_shape {
                            ctx.record_misbehavior(
                                remote_ip,
                                SCORE_INVALID_BLOCK,
                                "invalid block body for known duplicate header",
                            );
                            return;
                        }
                        if was_inflight {
                            let mut st = ctx.state.lock().unwrap();
                            st.failed_block_peers.remove(&block_hash);
                            if let Some(sess) = st.sessions.get_mut(&session_id) {
                                sess.blocks_delivered = sess.blocks_delivered.saturating_add(1);
                                sess.consecutive_inflight_timeouts = 0;
                                if dup_h > sess.verified_height {
                                    sess.verified_height = dup_h;
                                    sess.best_hash = block_hash;
                                }
                            }
                        }
                    }
                    if was_inflight {
                        ctx.request_missing_blocks_from_session(session_id);
                    }
                }
                Err(ChainError::LowWorkSideBranch { .. }) => {
                    // Deferred low-work side-branch block: ignore quietly without penalizing
                    // benign fork races or performing expensive rollbacks/disk writes.
                }
                Err(ChainError::UnknownParent) => {
                    // If the header is already consensus-validated (out-of-order block delivery),
                    // verify context-free body integrity (exact header match, non-empty txs, size
                    // bound, unique txids, and matching dual merkle_root) BEFORE buffering so a
                    // peer cannot poison `pending_blocks` and shadow honest blocks; otherwise
                    // request headers-first sync.
                    let known_header = ctx
                        .chain
                        .lock()
                        .unwrap()
                        .get_header_with_height(&block_hash);
                    if let Some((hdr_height, expected_hdr)) = known_header {
                        let valid_body_shape = expected_hdr == block.header
                            && !block.transactions.is_empty()
                            && block.to_bytes().len() <= MAX_BLOCK_SIZE
                            && Block::compute_merkle_root(&block.transactions)
                                == block.header.merkle_root
                            && {
                                let mut seen = HashSet::with_capacity(block.transactions.len());
                                block.transactions.iter().all(|t| seen.insert(t.txid()))
                            };
                        if !valid_body_shape {
                            ctx.record_misbehavior(
                                remote_ip,
                                SCORE_INVALID_BLOCK,
                                "invalid out-of-order block body for known header",
                            );
                            return;
                        }
                        let prev_hash = block.header.prev_hash;
                        let mut st = ctx.state.lock().unwrap();
                        let should_re_request_parent = !st.pending_blocks.contains_key(&prev_hash)
                            && st
                                .sessions
                                .get(&session_id)
                                .map(|s| s.inflight_blocks.contains_key(&prev_hash))
                                .unwrap_or(false);
                        if was_inflight && !already_pending {
                            if let Some(sess) = st.sessions.get_mut(&session_id) {
                                sess.blocks_delivered = sess.blocks_delivered.saturating_add(1);
                                sess.consecutive_inflight_timeouts = 0;
                                if hdr_height > sess.verified_height {
                                    sess.verified_height = hdr_height;
                                    sess.best_hash = block_hash;
                                }
                            }
                        }
                        if should_re_request_parent {
                            // Receiving a valid child block over this FIFO TCP stream while its
                            // parent is still in `inflight_blocks` means our earlier GET_BLOCK for
                            // the parent raced ahead of the peer acquiring the parent body. Re-ask
                            // immediately now that the peer has proven it holds the child.
                            if let Some(sess) = st.sessions.get_mut(&session_id) {
                                if sess.has_send_capacity()
                                    && sess.send(MSG_GET_BLOCK, prev_hash.to_vec())
                                {
                                    sess.inflight_blocks.insert(prev_hash, Instant::now());
                                }
                            }
                        }
                        st.buffer_pending_block(
                            block_hash,
                            PendingBlockEntry {
                                block,
                                height: hdr_height,
                                size_bytes: payload.len(),
                                source_ip: remote_ip,
                                session_id,
                            },
                        );
                    } else {
                        ctx.request_headers_from_session(session_id);
                    }
                }
                Err(ChainError::InvalidPow) => {
                    ctx.record_misbehavior(
                        remote_ip,
                        SCORE_INVALID_POW,
                        "invalid RandomX PoW in block",
                    );
                }
                Err(ChainError::BadTimestamp(ref msg)) if msg.contains("too far in future") => {
                    // Do not ban on mild clock skew; record a local clock-skew warning.
                    ctx.chain.lock().unwrap().note_clock_skew_warning();
                }
                Err(
                    ChainError::BlockTooLarge(_)
                    | ChainError::BadVersion(_)
                    | ChainError::BadTargetBits { .. }
                    | ChainError::BadMerkleRoot
                    | ChainError::BadCoinbase(_)
                    | ChainError::InvalidTx(_)
                    | ChainError::InvalidBlock(_)
                    | ChainError::BadTimestamp(_),
                ) => {
                    ctx.record_misbehavior(
                        remote_ip,
                        SCORE_INVALID_BLOCK,
                        "invalid consensus block",
                    );
                }
                Err(e) => {
                    eprintln!("[p2p] block processing error: {e}");
                }
            }
        }

        MSG_TX_STEM | MSG_TX_FLUFF => {
            if payload.len() > MAX_TX_SIZE {
                ctx.record_misbehavior(
                    remote_ip,
                    SCORE_MALFORMED_PAYLOAD,
                    "transaction exceeds MAX_TX_SIZE",
                );
                return;
            }
            let tx = match Transaction::from_bytes(&payload) {
                Ok(t) => t,
                Err(_) => {
                    ctx.record_misbehavior(
                        remote_ip,
                        SCORE_MALFORMED_PAYLOAD,
                        "malformed transaction bytes",
                    );
                    return;
                }
            };
            let wtxid = tx.wtxid();
            let reject_key = blake3_domain(b"scruple-p2p-reject-tx", &wtxid);
            // Rate-limit inbound transactions AND short-circuit recently rejected replays
            // BEFORE acquiring the chain lock or touching redb / SQIsign.
            if !allow_tx_ingress(ctx, session_id, remote_ip, &reject_key) {
                return;
            }
            let txid = tx.txid();
            let is_fluff = kind == MSG_TX_FLUFF;

            // 3-phase off-lock pipeline with at most 1 retry if a block connects mid-flight
            // (`ChainError::StalePreverified`).
            let mut attempt = 0u8;
            let (already_in_mempool, res, dsproofs) = loop {
                // Phase 0 (NO lock): stateless structural check + single-read-txn UTXO snapshot
                // completely outside `ctx.chain.lock()` so cold-disk UTXO lookups never stall the
                // global chain mutex.
                let preflight = match ChainState::check_tx_structural(&tx) {
                    Err(e) => Err(e),
                    Ok(_) => {
                        let snapshot = ctx.utxo_reader.resolve_utxos_snapshot(&tx.inputs).ok();
                        // Phase 1 (brief lock): zero-disk-I/O preflight against the UTXO snapshot.
                        ctx.chain
                            .lock()
                            .unwrap()
                            .preflight_mempool_tx_with_snapshot(&tx, snapshot.as_ref())
                    }
                };
                let outcome = match preflight {
                    Ok(MempoolTxPreflight::AlreadyKnown { txid: id, fee }) => {
                        (true, Ok((id, fee)), Vec::new())
                    }
                    Err(e) => (false, Err(e), Vec::new()),
                    Ok(MempoolTxPreflight::NeedsVerify {
                        tip_hash,
                        spent_utxos,
                        check_multisig_curves,
                    }) => {
                        // Phase 2 (NO lock): run expensive SQIsign verification off the chain mutex.
                        match ChainState::verify_preverified_tx_for_tip(
                            &tx,
                            tip_hash,
                            spent_utxos,
                            check_multisig_curves,
                        ) {
                            Err(e) => {
                                if let ChainError::InvalidTx(ref msg) = e {
                                    if msg.starts_with("non-standard tx:") {
                                        ctx.chain
                                            .lock()
                                            .unwrap()
                                            .record_rejected_nonstandard(wtxid, msg);
                                    }
                                }
                                (false, Err(e), Vec::new())
                            }
                            Ok(preverified) => {
                                // Phase 3 (brief lock): commit preverified tx (zero redb I/O &
                                // zero SQIsign under `ChainState` lock).
                                let mut chain = ctx.chain.lock().unwrap();
                                let existed = chain.mempool_contains(&txid);
                                let res =
                                    chain.add_to_mempool_preverified(tx.clone(), Some(preverified));
                                let dsproofs = chain.take_pending_dsproofs();
                                (existed, res, dsproofs)
                            }
                        }
                    }
                };
                if matches!(outcome.1, Err(ChainError::StalePreverified)) && attempt == 0 {
                    attempt += 1;
                    continue;
                }
                break outcome;
            };
            for proof in dsproofs {
                eprintln!(
                    "[p2p] 0-conf DOUBLE-SPEND DETECTED on outpoint {}:{}:{} (original={}..); broadcasting DSProof",
                    proof.outpoint.height,
                    proof.outpoint.tx_index,
                    proof.outpoint.out_index,
                    hex::encode(&proof.original_txid[..6])
                );
                ctx.broadcast_dsproof(&proof, Some(session_id));
            }
            match res {
                Ok((id, fee)) => {
                    if already_in_mempool {
                        if is_fluff {
                            // Observing a valid fluff for a tx in our stem pool cancels its embargo timer!
                            let was_in_stem = {
                                let mut st = ctx.state.lock().unwrap();
                                let in_stem = st.dandelion.stem_pool.contains_key(&txid);
                                st.dandelion.mark_fluffed(txid);
                                in_stem
                            };
                            if was_in_stem {
                                let raw = tx.to_bytes();
                                let st = ctx.state.lock().unwrap();
                                for sess in st.sessions.values() {
                                    if sess.id != session_id
                                        && sess.has_send_capacity_for(raw.len())
                                    {
                                        let _ = sess.send(MSG_TX_FLUFF, raw.clone());
                                    }
                                }
                            }
                        }
                        return;
                    }
                    let phase = if is_fluff { "fluff" } else { "stem" };
                    eprintln!(
                        "[p2p] accepted tx {}.. (fee={fee}, dandelion={phase})",
                        hex::encode(&id[..6])
                    );
                    ctx.relay_tx_internal(&tx, !is_fluff, Some(session_id));
                }
                Err(ref err) => {
                    record_tx_rejection(ctx, reject_key, err);
                    if let ChainError::InvalidTx(msg) = err {
                        // Penalize cryptographic signature failures & structural consensus
                        // violations, but do not ban on first occurrence of benign mempool races
                        // (missing UTXO, low fee, conflicts).
                        if is_malicious_tx_error(msg) {
                            ctx.record_misbehavior(
                                remote_ip,
                                SCORE_BAD_SIGNATURE,
                                &format!("invalid tx: {msg}"),
                            );
                        }
                    }
                }
            }
        }

        MSG_TX_BUMP => {
            if payload.len() > MAX_TX_BUMP_LEN {
                ctx.record_misbehavior(
                    remote_ip,
                    SCORE_MALFORMED_PAYLOAD,
                    "TxBump exceeds MAX_TX_BUMP_LEN",
                );
                return;
            }
            let bump = match TxBump::from_bytes(&payload) {
                Ok(b) => b,
                Err(_) => {
                    ctx.record_misbehavior(
                        remote_ip,
                        SCORE_MALFORMED_PAYLOAD,
                        "malformed TxBump bytes",
                    );
                    return;
                }
            };
            let reject_key = blake3_domain(b"scruple-p2p-reject-bump", &payload);
            if !allow_tx_ingress(ctx, session_id, remote_ip, &reject_key) {
                return;
            }
            let new_txid = bump.tx.txid();
            let mut attempt = 0u8;
            let (already_in_mempool, res, dsproofs) = loop {
                // Phase 0 (NO lock): structural check + single-read-txn UTXO snapshot off-mutex.
                let preflight = if bump.shrink_proofs.len() > MAX_RBF_SHRINK_PROOFS {
                    Err(ChainError::InvalidTx(format!(
                        "too many RBF shrink proofs ({} > {})",
                        bump.shrink_proofs.len(),
                        MAX_RBF_SHRINK_PROOFS
                    )))
                } else {
                    match ChainState::check_tx_structural(&bump.tx) {
                        Err(e) => Err(e),
                        Ok(_) => {
                            let snapshot =
                                ctx.utxo_reader.resolve_utxos_snapshot(&bump.tx.inputs).ok();
                            // Phase 1 (brief lock): zero-disk-I/O RBF preflight against snapshot.
                            ctx.chain
                                .lock()
                                .unwrap()
                                .preflight_rbf_bump_with_snapshot(&bump, snapshot.as_ref())
                        }
                    }
                };
                let outcome = match preflight {
                    Ok(RbfBumpPreflight::AlreadyKnown { txid: id, fee }) => {
                        (true, Ok((id, fee, Vec::new())), Vec::new())
                    }
                    Err(e) => (false, Err(e), Vec::new()),
                    Ok(RbfBumpPreflight::NeedsVerify {
                        tip_hash,
                        spent_utxos,
                        check_multisig_curves,
                        shrink_checks,
                    }) => {
                        // Phase 2 (NO lock): run expensive SQIsign verification off the chain mutex.
                        match ChainState::verify_preverified_rbf_bump_for_tip(
                            &bump,
                            tip_hash,
                            spent_utxos,
                            check_multisig_curves,
                            shrink_checks,
                        ) {
                            Err(e) => {
                                if let ChainError::InvalidTx(ref msg) = e {
                                    if msg.starts_with("non-standard tx:") {
                                        ctx.chain
                                            .lock()
                                            .unwrap()
                                            .record_rejected_nonstandard(bump.tx.wtxid(), msg);
                                    }
                                }
                                (false, Err(e), Vec::new())
                            }
                            Ok(preverified) => {
                                // Phase 3 (brief lock): commit preverified bump (zero redb I/O &
                                // zero SQIsign under `ChainState` lock).
                                let mut chain = ctx.chain.lock().unwrap();
                                let existed = chain.mempool_contains(&new_txid);
                                let res =
                                    chain.add_rbf_bump_preverified(bump.clone(), Some(preverified));
                                let dsproofs = chain.take_pending_dsproofs();
                                (existed, res, dsproofs)
                            }
                        }
                    }
                };
                if matches!(outcome.1, Err(ChainError::StalePreverified)) && attempt == 0 {
                    attempt += 1;
                    continue;
                }
                break outcome;
            };
            for proof in dsproofs {
                eprintln!(
                    "[p2p] 0-conf unauthorized RBF DOUBLE-SPEND DETECTED on {}:{}:{}; broadcasting DSProof",
                    proof.outpoint.height, proof.outpoint.tx_index, proof.outpoint.out_index
                );
                ctx.broadcast_dsproof(&proof, Some(session_id));
            }
            match res {
                Ok((id, fee, replaced)) => {
                    if !already_in_mempool {
                        eprintln!(
                            "[p2p] accepted RBF fee bump {}.. (fee={fee}, replaced={} tx(s))",
                            hex::encode(&id[..6]),
                            replaced.len()
                        );
                        ctx.relay_tx_bump(&bump, &replaced, Some(session_id));
                    }
                }
                Err(ref err) => {
                    record_tx_rejection(ctx, reject_key, err);
                    if let ChainError::InvalidTx(msg) = err {
                        if is_malicious_tx_error(msg) {
                            ctx.record_misbehavior(
                                remote_ip,
                                SCORE_BAD_SIGNATURE,
                                &format!("invalid TxBump: {msg}"),
                            );
                        }
                    }
                }
            }
        }

        MSG_DSPROOF => {
            if payload.len() > MAX_DSPROOF_LEN {
                ctx.record_misbehavior(
                    remote_ip,
                    SCORE_MALFORMED_PAYLOAD,
                    "DSProof exceeds MAX_DSPROOF_LEN",
                );
                return;
            }
            let proof = match DoubleSpendProof::from_bytes(&payload) {
                Ok(p) => p,
                Err(_) => {
                    ctx.record_misbehavior(
                        remote_ip,
                        SCORE_MALFORMED_PAYLOAD,
                        "malformed DSProof bytes",
                    );
                    return;
                }
            };
            let reject_key = blake3_domain(b"scruple-p2p-reject-dsproof", &payload);
            if !allow_tx_ingress(ctx, session_id, remote_ip, &reject_key) {
                return;
            }
            let mut attempt = 0u8;
            let res = loop {
                // Phase 0 (NO lock): structural check + single-read-txn UTXO snapshot off-mutex.
                let preflight = match ChainState::check_tx_structural(&proof.conflicting_tx) {
                    Err(e) => Err(e),
                    Ok(_) => {
                        let snapshot = ctx
                            .utxo_reader
                            .resolve_utxos_snapshot(&proof.conflicting_tx.inputs)
                            .ok();
                        // Phase 1 (brief lock): zero-disk-I/O DSProof preflight against snapshot.
                        ctx.chain
                            .lock()
                            .unwrap()
                            .preflight_dsproof_with_tip(&proof, snapshot.as_ref())
                    }
                };
                let outcome = match preflight {
                    Ok(None) => Ok(false),
                    Err(e) => Err(e),
                    Ok(Some((tip_hash, spent_utxos))) => {
                        // Phase 2 (NO lock): verify conflicting tx SQIsign signatures off the mutex.
                        match ChainState::verify_preverified_tx_for_tip(
                            &proof.conflicting_tx,
                            tip_hash,
                            spent_utxos,
                            false,
                        ) {
                            Err(e) => Err(e),
                            Ok(preverified) => ctx
                                .chain
                                .lock()
                                .unwrap()
                                .add_dsproof_preverified(proof.clone(), Some(preverified)),
                        }
                    }
                };
                if matches!(outcome, Err(ChainError::StalePreverified)) && attempt == 0 {
                    attempt += 1;
                    continue;
                }
                break outcome;
            };
            match res {
                Ok(true) => {
                    eprintln!(
                        "[p2p] verified & relaying 0-conf DSProof on {}:{}:{} (original={}..)",
                        proof.outpoint.height,
                        proof.outpoint.tx_index,
                        proof.outpoint.out_index,
                        hex::encode(&proof.original_txid[..6])
                    );
                    ctx.broadcast_dsproof(&proof, Some(session_id));
                }
                Ok(false) => {}
                Err(ref err) => {
                    record_tx_rejection(ctx, reject_key, err);
                    if let ChainError::InvalidTx(msg) = err {
                        if is_malicious_tx_error(msg) {
                            ctx.record_misbehavior(
                                remote_ip,
                                SCORE_BAD_SIGNATURE,
                                &format!("invalid DSProof: {msg}"),
                            );
                        }
                    }
                }
            }
        }

        _ => {
            ctx.record_misbehavior(
                remote_ip,
                SCORE_MALFORMED_PAYLOAD,
                &format!("unknown P2P message kind {kind}"),
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn accept_block_and_drain(
    ctx: &Arc<NodeContext>,
    session_id: u64,
    first_block: &Block,
    first_hash: Hash32,
    first_height: u64,
    first_became_tip: bool,
    first_confirmed: &[Hash32],
    first_requeued: &[Transaction],
) {
    let mut queue = VecDeque::new();
    let header_h = ctx.chain.lock().unwrap().header_height();
    {
        let mut st = ctx.state.lock().unwrap();
        st.needed_best_headers.remove(&first_hash);
        st.failed_block_peers.remove(&first_hash);
        if let Some(sess) = st.sessions.get_mut(&session_id) {
            sess.blocks_delivered = sess.blocks_delivered.saturating_add(1);
            sess.consecutive_inflight_timeouts = 0;
            if first_height > sess.verified_height {
                sess.verified_height = first_height;
                sess.best_hash = first_hash;
            }
        }
    }
    eprintln!(
        "[p2p] accepted block height={first_height} hash={}.. (tip={first_became_tip})",
        hex::encode(&first_hash[..6])
    );
    if first_became_tip && first_height >= header_h {
        ctx.broadcast_block_except(first_block, Some(first_height), Some(session_id));
    }
    ctx.finish_block_dandelion(first_confirmed, first_requeued);
    queue.push_back(first_hash);

    while let Some(parent_hash) = queue.pop_front() {
        let children = ctx
            .state
            .lock()
            .unwrap()
            .take_pending_children(&parent_hash);
        for (child_hash, entry) in children {
            match ctx.add_block_raw(entry.block.clone()) {
                Ok((h, became_tip, confirmed, requeued)) => {
                    let cur_header_h = ctx.chain.lock().unwrap().header_height();
                    {
                        let mut st = ctx.state.lock().unwrap();
                        st.needed_best_headers.remove(&child_hash);
                        st.failed_block_peers.remove(&child_hash);
                        if let Some(sess) = st.sessions.get_mut(&entry.session_id) {
                            sess.blocks_delivered = sess.blocks_delivered.saturating_add(1);
                            sess.consecutive_inflight_timeouts = 0;
                            if h > sess.verified_height {
                                sess.verified_height = h;
                                sess.best_hash = child_hash;
                            }
                        }
                    }
                    if became_tip && h >= cur_header_h {
                        ctx.broadcast_block_except(&entry.block, Some(h), Some(entry.session_id));
                    }
                    ctx.finish_block_dandelion(&confirmed, &requeued);
                    queue.push_back(child_hash);
                }
                Err(ChainError::InvalidPow) => {
                    ctx.record_misbehavior(
                        entry.source_ip,
                        SCORE_INVALID_POW,
                        "invalid RandomX PoW in block",
                    );
                }
                Err(ChainError::BadTimestamp(ref msg)) if msg.contains("too far in future") => {}
                Err(
                    ChainError::BlockTooLarge(_)
                    | ChainError::BadVersion(_)
                    | ChainError::BadTargetBits { .. }
                    | ChainError::BadMerkleRoot
                    | ChainError::BadCoinbase(_)
                    | ChainError::InvalidTx(_)
                    | ChainError::InvalidBlock(_)
                    | ChainError::BadTimestamp(_),
                ) => {
                    ctx.record_misbehavior(
                        entry.source_ip,
                        SCORE_INVALID_BLOCK,
                        "invalid consensus block",
                    );
                }
                Err(_) => {}
            }
        }
    }
}

fn allow_tx_ingress(
    ctx: &Arc<NodeContext>,
    session_id: u64,
    remote_ip: IpAddr,
    reject_key: &Hash32,
) -> bool {
    let now = Instant::now();
    let mut st = ctx.state.lock().unwrap();
    let allowed = st
        .sessions
        .get_mut(&session_id)
        .map(PeerSession::allow_tx)
        .unwrap_or(false);
    if !allowed {
        return false;
    }
    if let Some(penalize_replay) = st.recent_tx_rejects.lookup(reject_key, now) {
        if penalize_replay {
            let excessive_replay = st
                .sessions
                .get_mut(&session_id)
                .map(PeerSession::note_rejected_tx_replay)
                .unwrap_or(false);
            if excessive_replay {
                st.record_misbehavior_locked(
                    remote_ip,
                    SCORE_TX_REJECT_REPLAY,
                    "repeated replay of recently rejected transaction",
                );
            }
        }
        return false;
    }
    true
}

fn record_tx_rejection(ctx: &Arc<NodeContext>, reject_key: Hash32, err: &ChainError) {
    let penalize_replay = match err {
        ChainError::InvalidTx(msg) => {
            // Benign mempool race errors (missing/already-spent UTXO, immature coinbase) still
            // populate `recent_tx_rejects` for O(1) off-chain-lock short-circuiting, but do NOT
            // accumulate replay ban score against honest peers during races/reorgs.
            !(msg.contains("missing or already-spent UTXO")
                || msg.contains("immature coinbase UTXO"))
        }
        ChainError::FeeTooLow { .. } | ChainError::MempoolFull => true,
        _ => return,
    };
    ctx.state
        .lock()
        .unwrap()
        .recent_tx_rejects
        .insert(reject_key, Instant::now(), penalize_replay);
}

fn is_malicious_tx_error(msg: &str) -> bool {
    if msg.starts_with("non-standard tx:") {
        return false;
    }
    msg.contains("SQIsign verification failed")
        || msg.contains("SQIsign multisig verification failed")
        || msg.contains("multisig")
        || msg.contains("unexpected coinbase")
        || msg.contains("invalid input count")
        || msg.contains("invalid output count")
        || msg.contains("invalid auth")
        || msg.contains("strictly sorted")
        || msg.contains("canonically sorted")
        || msg.contains("unsupported output address version")
        || msg.contains("unsupported spent UTXO address version")
        || msg.contains("below consensus minimum")
        || msg.contains("insufficient input value")
        || msg.contains("sum overflow")
        || msg.contains("auth entries do not match")
        || msg.contains("auth public keys do not match")
        || msg.contains("exceeds max")
        || msg.contains("too many RBF shrink proofs")
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::Ipv4Addr;

    use crate::params::{Network, NetworkParams, BLOCK_VERSION, LWMA_WINDOW};
    use crate::pow::next_target_bits;

    #[test]
    fn framing_roundtrip_and_strict_limits() {
        let mut buf = Vec::new();
        let payload = b"hello scruple p2p".to_vec();
        write_frame(&mut buf, MSG_PING, &payload).unwrap();

        let mut cursor = Cursor::new(buf);
        let (kind, decoded) = read_frame(&mut cursor).unwrap();
        assert_eq!(kind, MSG_PING);
        assert_eq!(decoded, payload);

        // Bad magic rejected.
        let mut bad_magic = Cursor::new(b"BAD!\x01\x00\x00\x00\x00".to_vec());
        assert!(matches!(
            read_frame(&mut bad_magic),
            Err(FrameError::BadMagic([b'B', b'A', b'D', b'!']))
        ));

        // Oversized frame rejected before allocating huge buffer.
        let mut oversized = Vec::new();
        oversized.extend_from_slice(&P2P_MAGIC);
        oversized.push(MSG_BLOCK);
        oversized.extend_from_slice(&((MAX_FRAME_LEN as u32) + 1).to_le_bytes());
        let mut cur = Cursor::new(oversized);
        assert!(matches!(
            read_frame(&mut cur),
            Err(FrameError::OversizedFrame(n)) if n == MAX_FRAME_LEN + 1
        ));

        // write_frame also refuses oversized payloads.
        let huge = vec![0u8; MAX_FRAME_LEN + 1];
        let mut sink = Vec::new();
        assert!(matches!(
            write_frame(&mut sink, MSG_BLOCK, &huge),
            Err(FrameError::OversizedFrame(_))
        ));
    }

    #[test]
    fn ipv4_slash16_subnet_diversity_enforced() {
        assert_eq!(
            ipv4_subnet_key(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            Some((198, 51))
        );
        assert_eq!(
            ipv4_subnet_key(IpAddr::V4(Ipv4Addr::new(198, 51, 200, 99))),
            Some((198, 51))
        );
        assert_eq!(
            ipv4_subnet_key(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
            Some((203, 0))
        );
        // Loopback exempted for local testing.
        assert_eq!(ipv4_subnet_key(IpAddr::V4(Ipv4Addr::LOCALHOST)), None);

        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);

        // Simulate an active outbound session in 198.51.0.0/16 using a loopback socket pair.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let _server = listener.accept().unwrap();
        let (tx, _rx) = mpsc::sync_channel(8);
        {
            let mut st = ctx.state.lock().unwrap();
            st.sessions.insert(
                1,
                PeerSession {
                    id: 1,
                    remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 10, 1)), 18333),
                    dial_addr: Some("198.51.10.1:18333".into()),
                    advertised_addr: None,
                    hello_received: false,
                    peers_received: 0,
                    direction: PeerDirection::Outbound,
                    is_dns_seed: false,
                    served_peers: false,
                    last_sync_served: None,
                    tx,
                    queued_frames: Arc::new(AtomicUsize::new(0)),
                    queued_bytes: Arc::new(AtomicUsize::new(0)),
                    global_queued_bytes: Arc::new(AtomicUsize::new(0)),
                    get_block_window: (Instant::now(), 0),
                    get_block_bytes_window: (Instant::now(), 0),
                    recent_served_blocks: HashMap::new(),
                    unsolicited_block_window: (Instant::now(), 0),
                    get_headers_window: (Instant::now(), 0),
                    get_peers_window: (Instant::now(), 0),
                    headers_window: (Instant::now(), 0),
                    tx_window: (Instant::now(), 0),
                    peers_window: (Instant::now(), 0),
                    tx_reject_replay_window: (Instant::now(), 0),
                    ping_pong_window: (Instant::now(), 0),
                    pre_hello_ping_pong_count: 0,
                    shutdown_stream: client,
                    claimed_height: 0,
                    verified_height: 0,
                    best_hash: [0u8; 32],
                    connected_at: Instant::now(),
                    last_seen: Instant::now(),
                    pending_ping: None,
                    last_rtt_ms: None,
                    inflight_blocks: HashMap::new(),
                    inflight_timeouts: 0,
                    consecutive_inflight_timeouts: 0,
                    blocks_delivered: 0,
                },
            );
        }

        // Same /16 subnet rejected for outbound; different /16 allowed.
        assert!(!ctx.can_add_outbound_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 99, 42))));
        assert!(ctx.can_add_outbound_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))));
    }

    #[test]
    fn misbehavior_scoring_and_temporary_ban() {
        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        ctx.set_ban_duration(Duration::from_millis(120));

        let attacker = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        assert!(!ctx.is_banned(attacker));

        // Partial score below threshold does not ban yet.
        assert!(!ctx.record_misbehavior(attacker, 50, "malformed payload"));
        assert!(!ctx.is_banned(attacker));
        assert_eq!(ctx.misbehavior_score(attacker), 50);

        // Reaching >= 100 bans the IP.
        assert!(ctx.record_misbehavior(attacker, 50, "second violation"));
        assert!(ctx.is_banned(attacker));
        assert_eq!(ctx.ban_count(), 1);
        let bans = ctx.ban_list();
        assert_eq!(bans.len(), 1);
        assert_eq!(bans[0].ip, "203.0.113.9");
        assert_eq!(bans[0].score, 100);

        // Ban expires cleanly after configured duration.
        thread::sleep(Duration::from_millis(160));
        assert!(!ctx.is_banned(attacker));
        assert_eq!(ctx.ban_count(), 0);
    }

    #[test]
    fn dandelion_embargo_fallback_and_fluff_cancellation() {
        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        ctx.set_dandelion_config(DandelionConfig {
            epoch_duration: Duration::from_secs(600),
            embargo_duration: Duration::from_millis(80),
            stem_probability: 1.0,
        });

        // Attach two mock connected outbound peer sessions with channels we can inspect.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let s1 = TcpStream::connect(addr).unwrap();
        let _a1 = listener.accept().unwrap();
        let s2 = TcpStream::connect(addr).unwrap();
        let _a2 = listener.accept().unwrap();

        let (tx1, rx1) = mpsc::sync_channel::<QueuedFrame>(16);
        let (tx2, rx2) = mpsc::sync_channel::<QueuedFrame>(16);
        {
            let mut st = ctx.state.lock().unwrap();
            for (id, port, tx, stream) in [(1, 18334, tx1, s1), (2, 18335, tx2, s2)] {
                st.sessions.insert(
                    id,
                    PeerSession {
                        id,
                        remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                        dial_addr: Some(format!("127.0.0.1:{port}")),
                        advertised_addr: None,
                        hello_received: false,
                        peers_received: 0,
                        direction: PeerDirection::Outbound,
                        is_dns_seed: false,
                        served_peers: false,
                        last_sync_served: None,
                        tx,
                        queued_frames: Arc::new(AtomicUsize::new(0)),
                        queued_bytes: Arc::new(AtomicUsize::new(0)),
                    global_queued_bytes: Arc::new(AtomicUsize::new(0)),
                        get_block_window: (Instant::now(), 0),
                        get_block_bytes_window: (Instant::now(), 0),
                        recent_served_blocks: HashMap::new(),
                        unsolicited_block_window: (Instant::now(), 0),
                        get_headers_window: (Instant::now(), 0),
                        get_peers_window: (Instant::now(), 0),
                        headers_window: (Instant::now(), 0),
                        tx_window: (Instant::now(), 0),
                    peers_window: (Instant::now(), 0),
                    tx_reject_replay_window: (Instant::now(), 0),
                    ping_pong_window: (Instant::now(), 0),
                    pre_hello_ping_pong_count: 0,
                        shutdown_stream: stream,
                        claimed_height: 0,
                        verified_height: 0,
                        best_hash: [0u8; 32],
                        connected_at: Instant::now(),
                        last_seen: Instant::now(),
                        pending_ping: None,
                        last_rtt_ms: None,
                        inflight_blocks: HashMap::new(),
                        inflight_timeouts: 0,
                        consecutive_inflight_timeouts: 0,
                        blocks_delivered: 0,
                    },
                );
            }
        }

        // Originate a dummy transaction in stem phase.
        let dummy_tx = Transaction::new_coinbase(1, [7u8; 32], 100_000_000);
        let txid = dummy_tx.txid();
        ctx.relay_tx(&dummy_tx, true);

        // Exactly ONE peer receives MSG_TX_STEM; the other receives nothing yet!
        let m1 = rx1.try_recv().ok();
        let m2 = rx2.try_recv().ok();
        assert!(m1.is_some() ^ m2.is_some());
        let kind = m1.or(m2).unwrap().0;
        assert_eq!(kind, MSG_TX_STEM);
        assert_eq!(ctx.dandelion_stem_pool_len(), 1);
        assert!(!ctx.dandelion_is_fluffed(&txid));

        // Before embargo expires, tick_dandelion does not fluff.
        assert_eq!(ctx.tick_dandelion(), 0);

        // Simulate black-hole stem peer: wait past max randomized embargo (1.5 * 80ms = 120ms),
        // tick_dandelion fluffs to ALL peers!
        thread::sleep(Duration::from_millis(135));
        assert_eq!(ctx.tick_dandelion(), 1);
        assert_eq!(ctx.dandelion_stem_pool_len(), 0);
        assert!(ctx.dandelion_is_fluffed(&txid));

        let f1 = rx1.try_recv().unwrap();
        let f2 = rx2.try_recv().unwrap();
        assert_eq!(f1.0, MSG_TX_FLUFF);
        assert_eq!(f2.0, MSG_TX_FLUFF);

        // Now test a second tx where fluff is observed BEFORE embargo -> cancels embargo!
        let dummy_tx2 = Transaction::new_coinbase(2, [9u8; 32], 100_000_000);
        let txid2 = dummy_tx2.txid();
        ctx.relay_tx(&dummy_tx2, true);
        let _ = rx1.try_recv();
        let _ = rx2.try_recv();
        assert_eq!(ctx.dandelion_stem_pool_len(), 1);

        // Observe fluff -> removes from stem_pool so embargo tick emits 0.
        ctx.state.lock().unwrap().dandelion.mark_fluffed(txid2);
        thread::sleep(Duration::from_millis(100));
        assert_eq!(ctx.tick_dandelion(), 0);
        assert!(ctx.dandelion_is_fluffed(&txid2));
        assert!(rx1.try_recv().is_err());
        assert!(rx2.try_recv().is_err());
    }

    #[test]
    fn live_tcp_persistent_session_ping_and_malformed_frame_ban() {
        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        // Connect and exchange Ping/Pong on a persistent TCP stream using Devnet magic.
        let dev_magic = ctx.p2p_magic();
        assert_eq!(dev_magic, crate::params::DEVNET_P2P_MAGIC);
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let (hello_kind, _hello_payload) = read_frame_with_magic(&mut stream, dev_magic).unwrap();
        assert_eq!(hello_kind, MSG_HELLO);

        let nonce = 0xdead_beef_cafe_1234u64;
        write_frame_with_magic(&mut stream, dev_magic, MSG_PING, &nonce.to_le_bytes()).unwrap();
        let (pong_kind, pong_payload) = read_frame_with_magic(&mut stream, dev_magic).unwrap();
        assert_eq!(pong_kind, MSG_PONG);
        assert_eq!(pong_payload, nonce.to_le_bytes());

        // Now send bad magic -> server must ban our IP immediately.
        stream.write_all(b"NOPE\x01\x00\x00\x00\x00").unwrap();
        stream.flush().unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && !ctx.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)) {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(ctx.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        ctx.shutdown();
    }

    #[test]
    fn live_two_node_headers_first_sync_and_peer_gossip() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain_a = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        for _ in 0..3 {
            chain_a.mine_one_block([0x11u8; 32], &mut pow).unwrap();
        }
        let expected_tip = chain_a.tip_hash();
        assert_eq!(chain_a.height(), 3);

        let ctx_a = NodeContext::new(chain_a, "127.0.0.1:0".into(), vec![]);
        let addr_a = start_p2p_with_addr(Arc::clone(&ctx_a)).unwrap();

        let chain_b = ChainState::new_in_memory(params);
        let ctx_b = NodeContext::new(chain_b, "127.0.0.1:0".into(), vec![addr_a.to_string()]);
        let _addr_b = start_p2p_with_addr(Arc::clone(&ctx_b)).unwrap();

        // Wait for Node B to complete headers-first sync (GetHeaders -> Headers -> GetBlock -> Block).
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if ctx_b.chain.lock().unwrap().height() == 3 {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }

        assert_eq!(ctx_b.chain.lock().unwrap().height(), 3);
        assert_eq!(ctx_b.chain.lock().unwrap().tip_hash(), expected_tip);
        assert!(ctx_b.connected_peer_count() >= 1);
        assert!(ctx_a.connected_peer_count() >= 1);

        ctx_b.shutdown();
        ctx_a.shutdown();
    }

    #[test]
    fn invalid_pow_header_bans_peer_ip() {
        let params = NetworkParams::for_network(Network::Devnet);
        let chain = ChainState::new_in_memory(params);
        let genesis_hash = chain.tip_hash();
        let genesis_ts = chain.get_header_by_height(0).unwrap().timestamp;
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let (hello_kind, _) = read_frame_with_magic(&mut stream, params.p2p_magic).unwrap();
        assert_eq!(hello_kind, MSG_HELLO);
        write_frame_with_magic(
            &mut stream,
            params.p2p_magic,
            MSG_HELLO,
            &encode_hello(0, genesis_hash, ""),
        )
        .unwrap();

        // Craft a header with an impossibly hard target_bits / invalid PoW.
        let bad_hdr = BlockHeader {
            version: crate::params::BLOCK_VERSION,
            prev_hash: genesis_hash,
            merkle_root: [0xaa; 32],
            timestamp: genesis_ts + 300,
            target_bits: 0x0100_0001, // mismatches expected target_bits
            nonce: 0,
        };
        let payload = encode_headers(&[bad_hdr]);
        write_frame_with_magic(&mut stream, params.p2p_magic, MSG_HEADERS, &payload).unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && !ctx.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)) {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(ctx.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert_eq!(ctx.ban_count(), 1);
        ctx.shutdown();
    }

    #[test]
    fn partial_frame_timeout_does_not_desync_or_ban() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut writer = TcpStream::connect(addr).unwrap();
        let (mut reader, _) = listener.accept().unwrap();
        reader
            .set_read_timeout(Some(Duration::from_millis(60)))
            .unwrap();

        // 1) Idle timeout with 0 bytes read returns Ok(None) and keeps stream synchronized.
        assert!(matches!(
            read_frame_session(&mut reader, P2P_MAGIC),
            Ok(None)
        ));
        write_frame(&mut writer, MSG_PING, &7u64.to_le_bytes()).unwrap();
        let frame = read_frame_session(&mut reader, P2P_MAGIC).unwrap().unwrap();
        assert_eq!(frame.0, MSG_PING);
        assert_eq!(frame.1, 7u64.to_le_bytes());

        // 2) Partial frame followed by timeout returns Err(FrameError::Io) instead of
        // silently discarding bytes and misinterpreting the tail as BadMagic.
        writer.write_all(&P2P_MAGIC).unwrap();
        writer.flush().unwrap();
        assert!(matches!(
            read_frame_session(&mut reader, P2P_MAGIC),
            Err(FrameError::Io(_))
        ));
    }

    #[test]
    fn unknown_parent_headers_and_future_timestamp_do_not_ban() {
        let params = NetworkParams::for_network(Network::Devnet);
        let chain = ChainState::new_in_memory(params);
        let genesis_hash = chain.tip_hash();
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        assert_eq!(
            read_frame_with_magic(&mut stream, params.p2p_magic)
                .unwrap()
                .0,
            MSG_HELLO
        );
        write_frame_with_magic(
            &mut stream,
            params.p2p_magic,
            MSG_HELLO,
            &encode_hello(0, genesis_hash, ""),
        )
        .unwrap();

        // Unknown-parent header batch must not incur ban points.
        let orphan_hdr = BlockHeader {
            version: crate::params::BLOCK_VERSION,
            prev_hash: [0x99; 32],
            merkle_root: [0xaa; 32],
            timestamp: unix_now_secs(),
            target_bits: params.initial_target_bits,
            nonce: 0,
        };
        for _ in 0..6 {
            write_frame_with_magic(
                &mut stream,
                params.p2p_magic,
                MSG_HEADERS,
                &encode_headers(std::slice::from_ref(&orphan_hdr)),
            )
            .unwrap();
        }

        // Mildly future timestamp header (> now + MAX_FUTURE_BLOCK_TIME) must not instant-ban.
        let future_hdr = BlockHeader {
            version: crate::params::BLOCK_VERSION,
            prev_hash: genesis_hash,
            merkle_root: [0xbb; 32],
            timestamp: unix_now_secs() + crate::params::MAX_FUTURE_BLOCK_TIME + 120,
            target_bits: params.initial_target_bits,
            nonce: 0,
        };
        write_frame_with_magic(
            &mut stream,
            params.p2p_magic,
            MSG_HEADERS,
            &encode_headers(&[future_hdr]),
        )
        .unwrap();

        write_frame_with_magic(
            &mut stream,
            params.p2p_magic,
            MSG_PING,
            &99u64.to_le_bytes(),
        )
        .unwrap();
        let (kind, payload) = read_frame_with_magic(&mut stream, params.p2p_magic).unwrap();
        assert_eq!(kind, MSG_PONG);
        assert_eq!(payload, 99u64.to_le_bytes());
        assert_eq!(ctx.misbehavior_score(IpAddr::V4(Ipv4Addr::LOCALHOST)), 0);
        assert!(!ctx.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        ctx.shutdown();
    }

    #[test]
    fn out_of_order_blocks_buffered_and_accepted_in_order() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain_a = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        let mut blocks = Vec::new();
        for _ in 0..3 {
            let (b, _, _) = chain_a.mine_one_block([0x22; 32], &mut pow).unwrap();
            blocks.push(b);
        }
        let expected_tip = chain_a.tip_hash();

        let chain_b = ChainState::new_in_memory(params);
        let ctx_b = NodeContext::new(chain_b, "127.0.0.1:0".into(), vec![]);
        let addr_b = start_p2p_with_addr(Arc::clone(&ctx_b)).unwrap();

        let mut stream = TcpStream::connect(addr_b).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        assert_eq!(
            read_frame_with_magic(&mut stream, params.p2p_magic)
                .unwrap()
                .0,
            MSG_HELLO
        );
        write_frame_with_magic(
            &mut stream,
            params.p2p_magic,
            MSG_HELLO,
            &encode_hello(3, expected_tip, ""),
        )
        .unwrap();

        // Send all 3 validated headers first.
        let headers: Vec<BlockHeader> = blocks.iter().map(|b| b.header.clone()).collect();
        write_frame_with_magic(
            &mut stream,
            params.p2p_magic,
            MSG_HEADERS,
            &encode_headers(&headers),
        )
        .unwrap();

        // Deliver blocks in reverse order: 3, 2, then 1!
        write_frame_with_magic(
            &mut stream,
            params.p2p_magic,
            MSG_BLOCK,
            &blocks[2].to_bytes(),
        )
        .unwrap();
        write_frame_with_magic(
            &mut stream,
            params.p2p_magic,
            MSG_BLOCK,
            &blocks[1].to_bytes(),
        )
        .unwrap();
        write_frame_with_magic(
            &mut stream,
            params.p2p_magic,
            MSG_BLOCK,
            &blocks[0].to_bytes(),
        )
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline && ctx_b.chain.lock().unwrap().height() < 3 {
            thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(ctx_b.chain.lock().unwrap().height(), 3);
        assert_eq!(ctx_b.chain.lock().unwrap().tip_hash(), expected_tip);
        assert!(ctx_b.state.lock().unwrap().pending_blocks.is_empty());
        ctx_b.shutdown();
    }

    #[test]
    fn ipv6_subnet_diversity_inbound_per_ip_and_self_connect() {
        use std::net::Ipv6Addr;

        // IPv4-mapped IPv6 unwraps cleanly to /16; mapped loopback is exempted.
        let mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 1).to_ipv6_mapped());
        assert_eq!(ipv4_subnet_key(mapped), Some((198, 51)));
        let mapped_lo = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        assert_eq!(ipv4_subnet_key(mapped_lo), None);

        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "0.0.0.0:18333".into(), vec![]);
        {
            let mut st = ctx.state.lock().unwrap();
            st.bound_sock_addr = Some("0.0.0.0:18333".parse().unwrap());
            assert!(st.is_self_target("127.0.0.1:18333", Some("127.0.0.1:18333".parse().unwrap())));
            assert!(!st.is_self_target("127.0.0.1:18334", Some("127.0.0.1:18334".parse().unwrap())));
        }

        // Simulate an active IPv6 outbound session in 2001:db8:1::/32.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let _server = listener.accept().unwrap();
        let (tx, _rx) = mpsc::sync_channel(8);
        {
            let mut st = ctx.state.lock().unwrap();
            st.sessions.insert(
                1,
                PeerSession {
                    id: 1,
                    remote_addr: SocketAddr::new(
                        IpAddr::V6("2001:db8:1::1".parse::<Ipv6Addr>().unwrap()),
                        18333,
                    ),
                    dial_addr: None,
                    advertised_addr: None,
                    hello_received: false,
                    peers_received: 0,
                    direction: PeerDirection::Outbound,
                    is_dns_seed: false,
                    served_peers: false,
                    last_sync_served: None,
                    tx,
                    queued_frames: Arc::new(AtomicUsize::new(0)),
                    queued_bytes: Arc::new(AtomicUsize::new(0)),
                    global_queued_bytes: Arc::new(AtomicUsize::new(0)),
                    get_block_window: (Instant::now(), 0),
                    get_block_bytes_window: (Instant::now(), 0),
                    recent_served_blocks: HashMap::new(),
                    unsolicited_block_window: (Instant::now(), 0),
                    get_headers_window: (Instant::now(), 0),
                    get_peers_window: (Instant::now(), 0),
                    headers_window: (Instant::now(), 0),
                    tx_window: (Instant::now(), 0),
                    peers_window: (Instant::now(), 0),
                    tx_reject_replay_window: (Instant::now(), 0),
                    ping_pong_window: (Instant::now(), 0),
                    pre_hello_ping_pong_count: 0,
                    shutdown_stream: client,
                    claimed_height: 0,
                    verified_height: 0,
                    best_hash: [0u8; 32],
                    connected_at: Instant::now(),
                    last_seen: Instant::now(),
                    pending_ping: None,
                    last_rtt_ms: None,
                    inflight_blocks: HashMap::new(),
                    inflight_timeouts: 0,
                    consecutive_inflight_timeouts: 0,
                    blocks_delivered: 0,
                },
            );
        }
        // Same IPv6 /32 (2001:db8::/32) rejected; different IPv6 /32 (2001:db9::/32) allowed.
        assert!(!ctx.can_add_outbound_ip(IpAddr::V6("2001:db8:1:ffff::2".parse().unwrap())));
        assert!(!ctx.can_add_outbound_ip(IpAddr::V6("2001:db8:2::1".parse().unwrap())));
        assert!(ctx.can_add_outbound_ip(IpAddr::V6("2001:db9:2::1".parse().unwrap())));

        // Per-IP inbound cap enforced for non-loopback IPs.
        let ext_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44));
        for i in 10..(10 + MAX_INBOUND_PER_IP as u64) {
            let c = TcpStream::connect(addr).unwrap();
            let _s = listener.accept().unwrap();
            let (tx, _rx) = mpsc::sync_channel(4);
            let mut st = ctx.state.lock().unwrap();
            assert!(st.can_accept_inbound(ext_ip));
            st.sessions.insert(
                i,
                PeerSession {
                    id: i,
                    remote_addr: SocketAddr::new(ext_ip, 40000 + i as u16),
                    dial_addr: None,
                    advertised_addr: None,
                    hello_received: false,
                    peers_received: 0,
                    direction: PeerDirection::Inbound,
                    is_dns_seed: false,
                    served_peers: false,
                    last_sync_served: None,
                    tx,
                    queued_frames: Arc::new(AtomicUsize::new(0)),
                    queued_bytes: Arc::new(AtomicUsize::new(0)),
                    global_queued_bytes: Arc::new(AtomicUsize::new(0)),
                    get_block_window: (Instant::now(), 0),
                    get_block_bytes_window: (Instant::now(), 0),
                    recent_served_blocks: HashMap::new(),
                    unsolicited_block_window: (Instant::now(), 0),
                    get_headers_window: (Instant::now(), 0),
                    get_peers_window: (Instant::now(), 0),
                    headers_window: (Instant::now(), 0),
                    tx_window: (Instant::now(), 0),
                    peers_window: (Instant::now(), 0),
                    tx_reject_replay_window: (Instant::now(), 0),
                    ping_pong_window: (Instant::now(), 0),
                    pre_hello_ping_pong_count: 0,
                    shutdown_stream: c,
                    claimed_height: 0,
                    verified_height: 0,
                    best_hash: [0u8; 32],
                    connected_at: Instant::now(),
                    last_seen: Instant::now(),
                    pending_ping: None,
                    last_rtt_ms: None,
                    inflight_blocks: HashMap::new(),
                    inflight_timeouts: 0,
                    consecutive_inflight_timeouts: 0,
                    blocks_delivered: 0,
                },
            );
        }
        assert!(!ctx.state.lock().unwrap().can_accept_inbound(ext_ip));
        assert!(ctx
            .state
            .lock()
            .unwrap()
            .can_accept_inbound(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }

    #[test]
    fn gossip_addr_validation_dandelion_per_sender_and_mutated_auth_fluff() {
        let ext = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(!is_valid_gossip_addr("0.0.0.0:18333", lo));
        assert!(!is_valid_gossip_addr("127.0.0.1:0", lo));
        assert!(!is_valid_gossip_addr("foo:bar", lo));
        assert!(!is_valid_gossip_addr("http://evil.com:80", lo));
        assert!(!is_valid_gossip_addr("127.0.0.1:18333", ext));
        assert!(is_valid_gossip_addr("127.0.0.1:18333", lo));
        assert!(is_valid_gossip_addr("198.51.100.2:18333", ext));

        // Dandelion per-sender stem routing stays deterministic within an epoch.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut sessions = HashMap::new();
        for id in [1u64, 2, 3] {
            let s = TcpStream::connect(addr).unwrap();
            let _a = listener.accept().unwrap();
            let (tx, _rx) = mpsc::sync_channel(4);
            sessions.insert(
                id,
                PeerSession {
                    id,
                    remote_addr: SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        19000 + id as u16,
                    ),
                    dial_addr: None,
                    advertised_addr: None,
                    hello_received: false,
                    peers_received: 0,
                    direction: PeerDirection::Outbound,
                    is_dns_seed: false,
                    served_peers: false,
                    last_sync_served: None,
                    tx,
                    queued_frames: Arc::new(AtomicUsize::new(0)),
                    queued_bytes: Arc::new(AtomicUsize::new(0)),
                    global_queued_bytes: Arc::new(AtomicUsize::new(0)),
                    get_block_window: (Instant::now(), 0),
                    get_block_bytes_window: (Instant::now(), 0),
                    recent_served_blocks: HashMap::new(),
                    unsolicited_block_window: (Instant::now(), 0),
                    get_headers_window: (Instant::now(), 0),
                    get_peers_window: (Instant::now(), 0),
                    headers_window: (Instant::now(), 0),
                    tx_window: (Instant::now(), 0),
                    peers_window: (Instant::now(), 0),
                    tx_reject_replay_window: (Instant::now(), 0),
                    ping_pong_window: (Instant::now(), 0),
                    pre_hello_ping_pong_count: 0,
                    shutdown_stream: s,
                    claimed_height: 0,
                    verified_height: 0,
                    best_hash: [0u8; 32],
                    connected_at: Instant::now(),
                    last_seen: Instant::now(),
                    pending_ping: None,
                    last_rtt_ms: None,
                    inflight_blocks: HashMap::new(),
                    inflight_timeouts: 0,
                    consecutive_inflight_timeouts: 0,
                    blocks_delivered: 0,
                },
            );
        }
        let mut ds = DandelionState::new(DandelionConfig::default());
        ds.stem_relay_peer = Some(1);
        let first = ds.select_stem_peer(&sessions, Some(1)).unwrap();
        assert_ne!(first, 1);
        for _ in 0..10 {
            assert_eq!(ds.select_stem_peer(&sessions, Some(1)), Some(first));
        }

        // Mutated-auth MSG_TX_FLUFF with an existing mempool txid must NOT cancel stem embargo
        // and MUST ban the peer (non-SUF-CMA protection).
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        let (mut alice, _) = crate::wallet::Wallet::create_new();
        let alice_hash = alice.keys[0].addr_hash().unwrap();
        for _ in 0..3 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let utxos = chain.utxos_for_addresses(&[alice_hash]);
        let tx = alice
            .build_and_sign_tx(&utxos, [0x55; 32], 40_000_000, 100_000)
            .unwrap();
        let txid = tx.txid();
        chain.add_to_mempool(tx.clone()).unwrap();

        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        ctx.set_dandelion_config(DandelionConfig {
            epoch_duration: Duration::from_secs(600),
            embargo_duration: Duration::from_secs(60),
            stem_probability: 1.0,
        });
        ctx.relay_tx(&tx, true);
        assert_eq!(ctx.dandelion_stem_pool_len(), 1);
        assert!(!ctx.dandelion_is_fluffed(&txid));

        let p2p_addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();
        let mut peer_stream = TcpStream::connect(p2p_addr).unwrap();
        peer_stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        assert_eq!(
            read_frame_with_magic(&mut peer_stream, params.p2p_magic)
                .unwrap()
                .0,
            MSG_HELLO
        );
        write_frame_with_magic(
            &mut peer_stream,
            params.p2p_magic,
            MSG_HELLO,
            &encode_hello(0, [0u8; 32], ""),
        )
        .unwrap();

        let mut bad_fluff = tx;
        match &mut bad_fluff.auth[0] {
            crate::types::TxAuth::SingleSig { sig, .. } => sig[0] ^= 0xff,
            other => panic!("expected SingleSig auth, got {other:?}"),
        }
        assert_eq!(bad_fluff.txid(), txid);
        write_frame_with_magic(
            &mut peer_stream,
            params.p2p_magic,
            MSG_TX_FLUFF,
            &bad_fluff.to_bytes(),
        )
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && !ctx.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)) {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(ctx.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert_eq!(ctx.dandelion_stem_pool_len(), 1);
        assert!(!ctx.dandelion_is_fluffed(&txid));
        ctx.shutdown();
    }

    #[test]
    fn cross_network_magic_rejection() {
        let main_params = NetworkParams::for_network(Network::Mainnet);
        let test_params = NetworkParams::for_network(Network::Testnet);
        let dev_params = NetworkParams::for_network(Network::Devnet);

        // Framing roundtrip per network and strict cross-network BadMagic errors.
        for params in [main_params, test_params, dev_params] {
            let mut buf = Vec::new();
            write_frame_with_magic(&mut buf, params.p2p_magic, MSG_PING, &1u64.to_le_bytes())
                .unwrap();
            let (k, p) = read_frame_with_magic(&mut Cursor::new(&buf), params.p2p_magic).unwrap();
            assert_eq!(k, MSG_PING);
            assert_eq!(p, 1u64.to_le_bytes());

            for other in [main_params, test_params, dev_params] {
                if other.network != params.network {
                    assert!(matches!(
                        read_frame_with_magic(&mut Cursor::new(&buf), other.p2p_magic),
                        Err(FrameError::BadMagic(m)) if m == params.p2p_magic
                    ));
                }
            }
        }

        // Live TCP: a Testnet node (XSLT) and Devnet node (XSLD) reject each other immediately.
        let ctx_test = NodeContext::new(
            ChainState::new_in_memory(test_params),
            "127.0.0.1:0".into(),
            vec![],
        );
        let test_addr = start_p2p_with_addr(Arc::clone(&ctx_test)).unwrap();

        let ctx_dev = NodeContext::new(
            ChainState::new_in_memory(dev_params),
            "127.0.0.1:0".into(),
            vec![test_addr.to_string()],
        );
        let _dev_addr = start_p2p_with_addr(Arc::clone(&ctx_dev)).unwrap();

        // At least one side reads the mismatched magic first, bans the peer, and closes the TCP
        // stream (on Windows, closing with unread bytes can send RST so the other side sees
        // ConnectionReset instead of BadMagic); either way both nodes end up with 0 connected peers.
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline
            && !ctx_test.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST))
            && !ctx_dev.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST))
        {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            ctx_test.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST))
                || ctx_dev.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        // Wait briefly for both sides to tear down the rejected connection.
        let teardown_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < teardown_deadline
            && (ctx_test.connected_peer_count() > 0 || ctx_dev.connected_peer_count() > 0)
        {
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(ctx_test.connected_peer_count(), 0);
        assert_eq!(ctx_dev.connected_peer_count(), 0);

        ctx_dev.shutdown();
        ctx_test.shutdown();
    }

    #[test]
    fn external_addr_hello_and_self_dial_protection() {
        let params = NetworkParams::for_network(Network::Testnet);
        let ext = "203.0.113.42:28333".to_string();
        let ctx = NodeContext::new_with_config(
            ChainState::new_in_memory(params),
            NodeContextConfig {
                listen_addr: "127.0.0.1:0".into(),
                initial_peers: vec![ext.clone()],
                external_addr: Some(ext.clone()),
                dns_seeds: vec![],
                peers_file: None,
                max_inbound: None,
                no_announce: false,
                seed_mode: false,
            },
        );
        // Self external_addr must be stripped from initial_peers and rejected by add_peer/is_self_target.
        assert!(ctx.peer_list().is_empty());
        assert_eq!(ctx.advertised_listen_addr(), ext);
        assert!(ctx.add_peer(&ext).is_err());
        {
            let mut st = ctx.state.lock().unwrap();
            assert!(st.is_self_target(&ext, Some(ext.parse().unwrap())));
            assert!(!st.add_known_addr(ext.clone(), false));
        }

        // Live TCP: inbound peer receives `external_addr` in MSG_HELLO, not `127.0.0.1:<ephemeral>`.
        let bound = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();
        let mut stream = TcpStream::connect(bound).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let (kind, payload) = read_frame_with_magic(&mut stream, params.p2p_magic).unwrap();
        assert_eq!(kind, MSG_HELLO);
        let (_h, _tip, advertised) = decode_hello(&payload).unwrap();
        assert_eq!(advertised, ext);

        ctx.shutdown();
    }

    #[test]
    fn peers_json_save_and_reload_roundtrip() {
        let mut dir = std::env::temp_dir();
        let rand_id: u64 = rand::random();
        dir.push(format!("scruple_p2p_peers_test_{rand_id:016x}"));
        fs::create_dir_all(&dir).unwrap();
        let peers_path = dir.join(PEERS_FILENAME);

        let params = NetworkParams::for_network(Network::Testnet);
        let ctx = NodeContext::new_with_config(
            ChainState::new_in_memory(params),
            NodeContextConfig {
                listen_addr: "127.0.0.1:28333".into(),
                initial_peers: vec![],
                external_addr: Some("203.0.113.1:28333".into()),
                dns_seeds: vec![],
                peers_file: Some(peers_path.clone()),
                max_inbound: None,
                no_announce: false,
                seed_mode: false,
            },
        );

        {
            let mut st = ctx.state.lock().unwrap();
            st.add_known_addr("198.51.100.10:28333".into(), false);
            st.add_known_addr("198.51.100.11:28333".into(), false);
            st.add_known_addr("203.0.113.99:28333".into(), false);
            // Mark one peer as failed so it is excluded as unhealthy.
            st.record_dial_failure("198.51.100.11:28333");
        }
        // Ban 203.0.113.99 so it is excluded from persistence.
        ctx.record_misbehavior(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)), 100, "test ban");

        // Shutdown persists healthy peers atomically to peers.json.
        ctx.shutdown();
        assert!(peers_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&peers_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Reload into a fresh node with no initial_peers.
        let ctx2 = NodeContext::new_with_config(
            ChainState::new_in_memory(params),
            NodeContextConfig {
                listen_addr: "127.0.0.1:28334".into(),
                initial_peers: vec![],
                external_addr: None,
                dns_seeds: vec![],
                peers_file: Some(peers_path.clone()),
                max_inbound: None,
                no_announce: false,
                seed_mode: false,
            },
        );
        let loaded = ctx2.peer_list();
        assert_eq!(loaded, vec!["198.51.100.10:28333".to_string()]);
        // Loaded peers must NOT be marked explicit (subnet diversity still enforced).
        assert!(ctx2.state.lock().unwrap().explicit_peers.is_empty());

        ctx2.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn explicit_lan_peer_bypasses_slash16_while_gossip_enforces_it() {
        use std::net::Ipv6Addr;

        let params = NetworkParams::for_network(Network::Testnet);
        let lan_peer_1 = "192.168.1.10:28333".to_string();
        let lan_peer_2 = "192.168.1.11:28333".to_string();
        let gossip_lan_peer = "192.168.1.99:28333".to_string();

        let ctx = NodeContext::new_with_config(
            ChainState::new_in_memory(params),
            NodeContextConfig {
                listen_addr: "127.0.0.1:0".into(),
                initial_peers: vec![lan_peer_1.clone(), lan_peer_2.clone()],
                external_addr: None,
                dns_seeds: vec![],
                peers_file: None,
                max_inbound: None,
                no_announce: false,
                seed_mode: false,
            },
        );

        // Simulate an active outbound session to 192.168.1.10:28333 and 2001:db8:1::1.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let c1 = TcpStream::connect(addr).unwrap();
        let _s1 = listener.accept().unwrap();
        let c2 = TcpStream::connect(addr).unwrap();
        let _s2 = listener.accept().unwrap();
        let (tx1, _rx1) = mpsc::sync_channel(8);
        let (tx2, _rx2) = mpsc::sync_channel(8);
        {
            let mut st = ctx.state.lock().unwrap();
            st.sessions.insert(
                1,
                PeerSession {
                    id: 1,
                    remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 28333),
                    dial_addr: Some(lan_peer_1.clone()),
                    advertised_addr: None,
                    hello_received: false,
                    peers_received: 0,
                    direction: PeerDirection::Outbound,
                    is_dns_seed: false,
                    served_peers: false,
                    last_sync_served: None,
                    tx: tx1,
                    queued_frames: Arc::new(AtomicUsize::new(0)),
                    queued_bytes: Arc::new(AtomicUsize::new(0)),
                    global_queued_bytes: Arc::new(AtomicUsize::new(0)),
                    get_block_window: (Instant::now(), 0),
                    get_block_bytes_window: (Instant::now(), 0),
                    recent_served_blocks: HashMap::new(),
                    unsolicited_block_window: (Instant::now(), 0),
                    get_headers_window: (Instant::now(), 0),
                    get_peers_window: (Instant::now(), 0),
                    headers_window: (Instant::now(), 0),
                    tx_window: (Instant::now(), 0),
                    peers_window: (Instant::now(), 0),
                    tx_reject_replay_window: (Instant::now(), 0),
                    ping_pong_window: (Instant::now(), 0),
                    pre_hello_ping_pong_count: 0,
                    shutdown_stream: c1,
                    claimed_height: 0,
                    verified_height: 0,
                    best_hash: [0u8; 32],
                    connected_at: Instant::now(),
                    last_seen: Instant::now(),
                    pending_ping: None,
                    last_rtt_ms: None,
                    inflight_blocks: HashMap::new(),
                    inflight_timeouts: 0,
                    consecutive_inflight_timeouts: 0,
                    blocks_delivered: 0,
                },
            );
            st.sessions.insert(
                2,
                PeerSession {
                    id: 2,
                    remote_addr: SocketAddr::new(
                        IpAddr::V6("2001:db8:1::1".parse::<Ipv6Addr>().unwrap()),
                        28333,
                    ),
                    dial_addr: Some("[2001:db8:1::1]:28333".into()),
                    advertised_addr: None,
                    hello_received: false,
                    peers_received: 0,
                    direction: PeerDirection::Outbound,
                    is_dns_seed: false,
                    served_peers: false,
                    last_sync_served: None,
                    tx: tx2,
                    queued_frames: Arc::new(AtomicUsize::new(0)),
                    queued_bytes: Arc::new(AtomicUsize::new(0)),
                    global_queued_bytes: Arc::new(AtomicUsize::new(0)),
                    get_block_window: (Instant::now(), 0),
                    get_block_bytes_window: (Instant::now(), 0),
                    recent_served_blocks: HashMap::new(),
                    unsolicited_block_window: (Instant::now(), 0),
                    get_headers_window: (Instant::now(), 0),
                    get_peers_window: (Instant::now(), 0),
                    headers_window: (Instant::now(), 0),
                    tx_window: (Instant::now(), 0),
                    peers_window: (Instant::now(), 0),
                    tx_reject_replay_window: (Instant::now(), 0),
                    ping_pong_window: (Instant::now(), 0),
                    pre_hello_ping_pong_count: 0,
                    shutdown_stream: c2,
                    claimed_height: 0,
                    verified_height: 0,
                    best_hash: [0u8; 32],
                    connected_at: Instant::now(),
                    last_seen: Instant::now(),
                    pending_ping: None,
                    last_rtt_ms: None,
                    inflight_blocks: HashMap::new(),
                    inflight_timeouts: 0,
                    consecutive_inflight_timeouts: 0,
                    blocks_delivered: 0,
                },
            );
        }

        // Explicit LAN peer in the same /16 (192.168.1.11) IS allowed!
        {
            let st = ctx.state.lock().unwrap();
            assert!(st.can_add_outbound(
                Some(&lan_peer_2),
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 11)),
            ));
            // Gossiped/DNS peer in the same /16 (192.168.1.99) is STILL strictly rejected!
            assert!(!st.can_add_outbound(
                Some(&gossip_lan_peer),
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99)),
            ));
            // Untrusted IPv6 peer in same /32 is STILL strictly rejected!
            assert!(!st.can_add_outbound(
                Some("[2001:db8:2::9]:28333"),
                IpAddr::V6("2001:db8:2::9".parse().unwrap()),
            ));
        }

        // Dynamic RPC `add_peer` for a 3rd LAN host marks it explicit and bypasses /16.
        let lan_peer_3 = "192.168.1.12:28333";
        // Verify public check before vs after explicit registration.
        assert!(!ctx.can_add_outbound_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 12))));
        {
            let mut st = ctx.state.lock().unwrap();
            st.explicit_peers.insert(lan_peer_3.to_string());
            st.explicit_peer_ips
                .insert(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 12)));
        }
        assert!(ctx.can_add_outbound_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 12))));
        // Non-explicit neighbor remains blocked.
        assert!(!ctx.can_add_outbound_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 13))));
    }

    #[test]
    fn dns_seed_multi_record_resolution_and_failure_safety() {
        let params = NetworkParams::for_network(Network::Testnet);
        let ctx = NodeContext::new_with_config(
            ChainState::new_in_memory(params),
            NodeContextConfig {
                listen_addr: "127.0.0.1:28333".into(),
                initial_peers: vec![],
                external_addr: Some("198.51.100.1:28333".into()),
                dns_seeds: vec!["nonexistent.invalid.scruple.test:28333".into()],
                peers_file: None,
                max_inbound: None,
                no_announce: false,
                seed_mode: false,
            },
        );

        // Failing DNS seed returns Err / logs gently and never panics or bans.
        assert!(resolve_dns_seed("nonexistent.invalid.scruple.test:28333").is_err());
        assert_eq!(ctx.resolve_and_enqueue_dns_seeds(), 0);
        assert_eq!(ctx.ban_count(), 0);

        // Localhost / literal resolution works cleanly via ToSocketAddrs.
        let resolved_lit = resolve_dns_seed("127.0.0.1:28339").unwrap();
        assert_eq!(
            resolved_lit,
            vec!["127.0.0.1:28339".parse::<SocketAddr>().unwrap()]
        );

        // Multi-record IPv4 + IPv6 expansion skips self, unspecified, port 0, duplicates, and banned.
        ctx.record_misbehavior(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)), 100, "banned");
        let multi_records: Vec<SocketAddr> = vec![
            "198.51.100.1:28333".parse().unwrap(), // self external_addr -> skip
            "0.0.0.0:28333".parse().unwrap(),      // unspecified -> skip
            "198.51.100.2:0".parse().unwrap(),     // port 0 -> skip
            "203.0.113.55:28333".parse().unwrap(), // banned -> skip
            "198.51.100.2:28333".parse().unwrap(), // valid IPv4 #1
            "198.51.100.2:28333".parse().unwrap(), // duplicate -> skip
            "203.0.113.10:28333".parse().unwrap(), // valid IPv4 #2
            "[2001:db8::10]:28333".parse().unwrap(), // valid IPv6 #1
        ];
        let added = ctx.enqueue_resolved_dns_addrs(&multi_records);
        assert_eq!(added, 3);
        let peers = ctx.peer_list();
        assert!(peers.contains(&"198.51.100.2:28333".to_string()));
        assert!(peers.contains(&"203.0.113.10:28333".to_string()));
        assert!(peers.contains(&"[2001:db8::10]:28333".to_string()));
        assert!(!peers.contains(&"198.51.100.1:28333".to_string()));
        assert!(!peers.contains(&"203.0.113.55:28333".to_string()));
        // DNS-resolved peers are NOT explicit, so /16 & /32 diversity applies to them.
        assert!(ctx.state.lock().unwrap().explicit_peers.is_empty());
    }

    #[test]
    fn gossip_addr_ssrf_private_ranges_privileged_ports_and_hostnames_rejected() {
        let ext = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);

        // External gossip MUST reject RFC-1918, link-local, CGNAT, ULA, loopback,
        // IPv4-mapped private IPv6, privileged ports (< 1024), and arbitrary DNS hostnames.
        for bad in [
            "10.0.0.1:28333",
            "172.16.0.5:28333",
            "192.168.1.10:28333",
            "169.254.169.254:28333",
            "169.254.169.254:80",
            "100.64.0.1:28333",
            "127.0.0.1:28333",
            "[::1]:28333",
            "[fe80::1]:28333",
            "[fc00::1]:28333",
            "[fd12:3456::1]:28333",
            "[::ffff:192.168.1.1]:28333",
            "[::ffff:169.254.169.254]:28333",
            "198.51.100.2:80",
            "198.51.100.2:22",
            "198.51.100.2:1023",
            "internal.corp.local:28333",
            "metadata.google.internal:80",
            "seed1.testnet.scruple.money:28333",
        ] {
            assert!(
                !is_valid_gossip_addr(bad, ext),
                "external gossip should reject {bad}"
            );
        }

        // Globally routable IPv4 & IPv6 on unprivileged ports (>= 1024) are accepted.
        assert!(is_valid_gossip_addr("198.51.100.2:28333", ext));
        assert!(is_valid_gossip_addr("203.0.113.55:1024", ext));
        assert!(is_valid_gossip_addr("[2001:db8::5]:28333", ext));

        // Loopback local testing still allows numeric loopback/private on ports >= 1024,
        // while rejecting privileged ports and arbitrary hostnames.
        assert!(is_valid_gossip_addr("127.0.0.1:28333", lo));
        assert!(!is_valid_gossip_addr("127.0.0.1:80", lo));
        assert!(!is_valid_gossip_addr("localhost:28333", lo));

        // Local peers.json persistence still accepts explicit LAN / hostname peers.
        assert!(is_valid_persisted_peer_addr("192.168.1.10:28333"));
        assert!(is_valid_persisted_peer_addr("127.0.0.1:28333"));
        assert!(is_valid_persisted_peer_addr(
            "seed1.testnet.scruple.money:28333"
        ));
    }

    #[test]
    fn get_block_and_get_headers_backpressure_and_rate_limiting() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let _server = listener.accept().unwrap();
        let (tx, _rx) = mpsc::sync_channel(PEER_SEND_QUEUE_CAP);
        let qf = Arc::new(AtomicUsize::new(0));
        let qb = Arc::new(AtomicUsize::new(0));
        let now = Instant::now();
        let mut sess = PeerSession {
            id: 1,
            remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 28333),
            dial_addr: None,
            advertised_addr: None,
            hello_received: true,
            peers_received: 0,
            direction: PeerDirection::Inbound,
            is_dns_seed: false,
            served_peers: false,
            last_sync_served: None,
            tx,
            queued_frames: Arc::clone(&qf),
            queued_bytes: Arc::clone(&qb),
            global_queued_bytes: Arc::new(AtomicUsize::new(0)),
            get_block_window: (now, 0),
            get_block_bytes_window: (now, 0),
            recent_served_blocks: HashMap::new(),
            unsolicited_block_window: (now, 0),
            get_headers_window: (now, 0),
            get_peers_window: (now, 0),
            headers_window: (now, 0),
            tx_window: (now, 0),
            peers_window: (now, 0),
            tx_reject_replay_window: (now, 0),
            ping_pong_window: (now, 0),
            pre_hello_ping_pong_count: 0,
            shutdown_stream: client,
            claimed_height: 0,
            verified_height: 0,
            best_hash: [0u8; 32],
            connected_at: now,
            last_seen: now,
            pending_ping: None,
            last_rtt_ms: None,
            inflight_blocks: HashMap::new(),
            inflight_timeouts: 0,
            consecutive_inflight_timeouts: 0,
            blocks_delivered: 0,
        };

        // Backpressure check: queued bytes at cap rejects GET_BLOCK & GET_HEADERS immediately.
        qb.store(MAX_PEER_QUEUED_BYTES, Ordering::Release);
        assert!(!sess.allow_get_block());
        assert!(!sess.allow_get_headers());
        qb.store(0, Ordering::Release);

        // Backpressure check: queued frames at cap rejects immediately.
        qf.store(PEER_SEND_BACKPRESSURE_FRAMES, Ordering::Release);
        assert!(!sess.allow_get_block());
        assert!(!sess.allow_get_headers());
        qf.store(0, Ordering::Release);

        // Per-window rate limits allow up to MAX_GET_HEADERS_PER_WINDOW and MAX_GET_BLOCK_PER_WINDOW,
        // then drop excess requests without touching chain.
        for _ in 0..MAX_GET_HEADERS_PER_WINDOW {
            assert!(sess.allow_get_headers());
        }
        assert!(!sess.allow_get_headers());

        for _ in 0..MAX_GET_BLOCK_PER_WINDOW {
            assert!(sess.allow_get_block());
        }
        assert!(!sess.allow_get_block());

        // Sending tracks queued_frames and queued_bytes accurately.
        assert!(sess.send(MSG_PING, vec![0u8; 8]));
        assert_eq!(qf.load(Ordering::Acquire), 1);
        assert_eq!(qb.load(Ordering::Acquire), 8);
    }

    #[test]
    fn pre_hello_data_frames_rejected_while_ping_pong_allowed() {
        let params = NetworkParams::for_network(Network::Devnet);
        let chain = ChainState::new_in_memory(params);
        let genesis_hash = chain.tip_hash();
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_eq!(
            read_frame_with_magic(&mut stream, params.p2p_magic)
                .unwrap()
                .0,
            MSG_HELLO
        );

        // Pre-HELLO PING/PONG is allowed with zero misbehavior score.
        write_frame_with_magic(&mut stream, params.p2p_magic, MSG_PING, &7u64.to_le_bytes())
            .unwrap();
        let (k, p) = read_frame_with_magic(&mut stream, params.p2p_magic).unwrap();
        assert_eq!(k, MSG_PONG);
        assert_eq!(p, 7u64.to_le_bytes());
        assert_eq!(ctx.misbehavior_score(IpAddr::V4(Ipv4Addr::LOCALHOST)), 0);

        // Pre-HELLO GET_BLOCK / GET_HEADERS / GET_PEERS must be ignored (no reply) and penalized.
        write_frame_with_magic(&mut stream, params.p2p_magic, MSG_GET_BLOCK, &genesis_hash)
            .unwrap();
        write_frame_with_magic(
            &mut stream,
            params.p2p_magic,
            MSG_GET_HEADERS,
            &encode_get_headers(&[genesis_hash]),
        )
        .unwrap();
        write_frame_with_magic(&mut stream, params.p2p_magic, MSG_GET_PEERS, &[]).unwrap();

        // Send a PING after the 3 rejected frames; the VERY NEXT reply must be PONG (no BLOCK/HEADERS/PEERS).
        write_frame_with_magic(&mut stream, params.p2p_magic, MSG_PING, &8u64.to_le_bytes())
            .unwrap();
        let (k2, p2) = read_frame_with_magic(&mut stream, params.p2p_magic).unwrap();
        assert_eq!(k2, MSG_PONG);
        assert_eq!(p2, 8u64.to_le_bytes());
        assert_eq!(
            ctx.misbehavior_score(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            SCORE_PRE_HELLO_MSG * 3
        );
        assert!(!ctx.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)));

        // A 4th pre-HELLO data frame pushes score to 100 and bans the peer.
        write_frame_with_magic(&mut stream, params.p2p_magic, MSG_GET_BLOCK, &genesis_hash)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && !ctx.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)) {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(ctx.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        ctx.shutdown();
    }

    #[test]
    fn is_malicious_tx_error_covers_multisig_and_preserves_benign_races() {
        // Malicious / consensus-invalid single-sig and multisig errors MUST penalize.
        for msg in [
            "SQIsign verification failed: bad sig",
            "SQIsign multisig verification failed for signer 1: bad sig",
            "invalid multisig auth structure",
            "multisig signer index 3 out of bounds",
            "multisig key count 0 out of range 1..=7",
            "multisig threshold 0 out of range 1..=3",
            "multisig pubkeys must be strictly sorted ascending without duplicates",
            "multisig signature count 1 != threshold 2",
            "multisig signer indices must be strictly sorted ascending without duplicates",
            "auth entries do not match spent UTXO addresses",
            "auth entries must be strictly sorted by (addr_version, addr_hash)",
            "unsupported spent UTXO address version 99",
            "unsupported output address version 99",
            "invalid auth count",
            "invalid input count",
            "invalid output count",
            "output amount 0 below consensus minimum 1",
            "too many RBF shrink proofs",
            "output sum overflow",
            "input sum overflow",
            "unexpected coinbase tx",
            "inputs must be strictly sorted ascending",
            "outputs must be canonically sorted",
            "tx size 200000 exceeds max 100000",
        ] {
            assert!(
                is_malicious_tx_error(msg),
                "expected malicious tx error to match: {msg}"
            );
        }

        // Benign mempool races and non-consensus policy rejections MUST NOT ban honest peers.
        for benign in [
            "missing or already-spent UTXO OutPoint { height: 1, tx_index: 0, out_index: 0 }",
            "double-spend conflict in mempool",
            "immature coinbase UTXO at height 10 (spend height 15)",
            "output amount 10 below dust floor 5000",
            "non-standard tx: output count 65 exceeds standard limit 64",
            "non-standard tx: invalid SQIsign curve in cosigner pubkey #2",
        ] {
            assert!(
                !is_malicious_tx_error(benign),
                "benign mempool race must not trigger ban: {benign}"
            );
        }
    }

    #[test]
    fn outbound_send_enforces_max_peer_queued_bytes_and_preserves_control_frames() {
        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let s_slow = TcpStream::connect(addr).unwrap();
        let _a1 = listener.accept().unwrap();
        let s_fast = TcpStream::connect(addr).unwrap();
        let _a2 = listener.accept().unwrap();

        let (tx_slow, rx_slow) = mpsc::sync_channel::<QueuedFrame>(PEER_SEND_QUEUE_CAP);
        let (tx_fast, rx_fast) = mpsc::sync_channel::<QueuedFrame>(PEER_SEND_QUEUE_CAP);
        let qf_slow = Arc::new(AtomicUsize::new(0));
        let qb_slow = Arc::new(AtomicUsize::new(0));
        let qf_fast = Arc::new(AtomicUsize::new(0));
        let qb_fast = Arc::new(AtomicUsize::new(0));
        let now = Instant::now();

        {
            let mut st = ctx.state.lock().unwrap();
            for (id, port, tx, qf, qb, stream) in [
                (
                    1u64,
                    28340u16,
                    tx_slow,
                    Arc::clone(&qf_slow),
                    Arc::clone(&qb_slow),
                    s_slow,
                ),
                (
                    2u64,
                    28341u16,
                    tx_fast,
                    Arc::clone(&qf_fast),
                    Arc::clone(&qb_fast),
                    s_fast,
                ),
            ] {
                st.sessions.insert(
                    id,
                    PeerSession {
                        id,
                        remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                        dial_addr: Some(format!("127.0.0.1:{port}")),
                        advertised_addr: None,
                        hello_received: true,
                        peers_received: 0,
                        direction: PeerDirection::Outbound,
                        is_dns_seed: false,
                        served_peers: false,
                        last_sync_served: None,
                        tx,
                        queued_frames: qf,
                        queued_bytes: qb,
                        global_queued_bytes: Arc::clone(&ctx.global_queued_bytes),
                        get_block_window: (now, 0),
                        get_block_bytes_window: (now, 0),
                        recent_served_blocks: HashMap::new(),
                        unsolicited_block_window: (now, 0),
                        get_headers_window: (now, 0),
                        get_peers_window: (now, 0),
                        headers_window: (now, 0),
                        tx_window: (now, 0),
                    peers_window: (now, 0),
                    tx_reject_replay_window: (now, 0),
                    ping_pong_window: (now, 0),
                    pre_hello_ping_pong_count: 0,
                        shutdown_stream: stream,
                        claimed_height: 0,
                        verified_height: 0,
                        best_hash: [0u8; 32],
                        connected_at: now,
                        last_seen: now,
                        pending_ping: None,
                        last_rtt_ms: None,
                        inflight_blocks: HashMap::new(),
                        inflight_timeouts: 0,
                        consecutive_inflight_timeouts: 0,
                        blocks_delivered: 0,
                    },
                );
            }
        }

        // Fill slow peer right up to MAX_PEER_QUEUED_BYTES (8 x 1 MB = 8 MB).
        let one_mb = 1024 * 1024;
        {
            let st = ctx.state.lock().unwrap();
            let slow = st.sessions.get(&1).unwrap();
            for _ in 0..(MAX_PEER_QUEUED_BYTES / one_mb) {
                assert!(slow.try_send_checked(MSG_BLOCK, vec![0xab; one_mb]).is_ok());
            }
            assert_eq!(qb_slow.load(Ordering::Acquire), MAX_PEER_QUEUED_BYTES);

            // Next data frame exceeding MAX_PEER_QUEUED_BYTES MUST be rejected cleanly!
            assert!(matches!(
                slow.try_send_checked(MSG_BLOCK, vec![0xcd; one_mb]),
                Err(TrySendError::Full(_))
            ));
            assert!(matches!(
                slow.try_send_checked(MSG_TX_FLUFF, vec![0xef; 256]),
                Err(TrySendError::Full(_))
            ));
            assert_eq!(qb_slow.load(Ordering::Acquire), MAX_PEER_QUEUED_BYTES);

            // Control frames (PING/PONG/HELLO) MUST still succeed without breaking keepalives!
            assert!(slow.try_send_checked(MSG_PING, vec![1u8; 8]).is_ok());
            assert!(slow.try_send_checked(MSG_PONG, vec![2u8; 8]).is_ok());
        }

        // Broadcast block and fluff tx: slow peer is skipped cleanly, fast peer receives both!
        let genesis = ctx.chain.lock().unwrap().get_block_by_height(0).unwrap();
        ctx.broadcast_block(&genesis);
        let dummy_tx = Transaction::new_coinbase(1, [0x42; 32], 100_000_000);
        ctx.relay_tx(&dummy_tx, false);

        // Drain slow peer: should contain ONLY the 8 x 1 MB blocks + PING + PONG (no extra block/tx).
        let mut slow_kinds = Vec::new();
        while let Ok(frame) = rx_slow.try_recv() {
            slow_kinds.push(frame.0);
        }
        assert_eq!(slow_kinds.len(), (MAX_PEER_QUEUED_BYTES / one_mb) + 2);
        assert_eq!(slow_kinds[slow_kinds.len() - 2], MSG_PING);
        assert_eq!(slow_kinds[slow_kinds.len() - 1], MSG_PONG);

        // Fast peer received both the broadcast block and the fluffed tx!
        assert_eq!(rx_fast.try_recv().unwrap().0, MSG_BLOCK);
        assert_eq!(rx_fast.try_recv().unwrap().0, MSG_TX_FLUFF);
        assert!(rx_fast.try_recv().is_err());
    }

    #[test]
    fn is_banned_is_o1_per_ip_and_full_prune_clears_remaining_expired() {
        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        ctx.set_ban_duration(Duration::from_millis(60));

        let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        assert!(ctx.record_misbehavior(ip1, BAN_THRESHOLD, "test1"));
        assert!(ctx.record_misbehavior(ip2, BAN_THRESHOLD, "test2"));
        assert_eq!(ctx.state.lock().unwrap().banned_ips.len(), 2);

        thread::sleep(Duration::from_millis(90));

        // Checking `is_banned(ip1)` lazily removes ONLY `ip1` in O(1) without scanning `ip2`.
        assert!(!ctx.is_banned(ip1));
        {
            let st = ctx.state.lock().unwrap();
            assert!(!st.banned_ips.contains_key(&ip_ban_key(ip1)));
            assert!(!st.ip_scores.contains_key(&ip_ban_key(ip1)));
            assert!(
                st.banned_ips.contains_key(&ip_ban_key(ip2)),
                "is_banned(ip1) must not do an O(bans) scan over unrelated ip2"
            );
        }

        // Periodic maintenance / ban_count sweeps all remaining expired bans cleanly.
        assert_eq!(ctx.ban_count(), 0);
        assert!(ctx.state.lock().unwrap().banned_ips.is_empty());
        assert!(ctx.state.lock().unwrap().ip_scores.is_empty());
    }

    #[test]
    fn per_peer_rate_limits_on_get_peers_headers_and_tx() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let _server = listener.accept().unwrap();
        let (tx, _rx) = mpsc::sync_channel(PEER_SEND_QUEUE_CAP);
        let now = Instant::now();
        let mut sess = PeerSession {
            id: 1,
            remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 28333),
            dial_addr: None,
            advertised_addr: None,
            hello_received: true,
            peers_received: 0,
            direction: PeerDirection::Inbound,
            is_dns_seed: false,
            served_peers: false,
            last_sync_served: None,
            tx,
            queued_frames: Arc::new(AtomicUsize::new(0)),
            queued_bytes: Arc::new(AtomicUsize::new(0)),
                    global_queued_bytes: Arc::new(AtomicUsize::new(0)),
            get_block_window: (now, 0),
            get_block_bytes_window: (now, 0),
            recent_served_blocks: HashMap::new(),
            unsolicited_block_window: (now, 0),
            get_headers_window: (now, 0),
            get_peers_window: (now, 0),
            headers_window: (now, 0),
            tx_window: (now, 0),
            peers_window: (now, 0),
            tx_reject_replay_window: (now, 0),
            ping_pong_window: (now, 0),
            pre_hello_ping_pong_count: 0,
            shutdown_stream: client,
            claimed_height: 0,
            verified_height: 0,
            best_hash: [0u8; 32],
            connected_at: now,
            last_seen: now,
            pending_ping: None,
            last_rtt_ms: None,
            inflight_blocks: HashMap::new(),
            inflight_timeouts: 0,
            consecutive_inflight_timeouts: 0,
            blocks_delivered: 0,
        };

        // MSG_GET_PEERS rate limit
        for _ in 0..MAX_GET_PEERS_PER_WINDOW {
            assert!(sess.allow_get_peers());
        }
        assert!(!sess.allow_get_peers());
        // Window reset allows requests again.
        sess.get_peers_window.0 = Instant::now() - RATE_LIMIT_WINDOW;
        assert!(sess.allow_get_peers());

        // MSG_HEADERS rate limit
        for _ in 0..MAX_HEADERS_PER_WINDOW {
            assert!(sess.allow_headers());
        }
        assert!(!sess.allow_headers());
        sess.headers_window.0 = Instant::now() - RATE_LIMIT_WINDOW;
        assert!(sess.allow_headers());

        // MSG_TX_STEM / MSG_TX_FLUFF rate limit
        for _ in 0..MAX_TX_PER_WINDOW {
            assert!(sess.allow_tx());
        }
        assert!(!sess.allow_tx());
        sess.tx_window.0 = Instant::now() - RATE_LIMIT_WINDOW;
        assert!(sess.allow_tx());
    }

    #[test]
    fn dandelion_stem_cleanup_and_reorg_ref_fluff() {
        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        ctx.set_dandelion_config(DandelionConfig {
            epoch_duration: Duration::from_secs(600),
            embargo_duration: Duration::from_secs(60),
            stem_probability: 1.0,
        });

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let s1 = TcpStream::connect(addr).unwrap();
        let _a1 = listener.accept().unwrap();
        let (tx1, rx1) = mpsc::sync_channel::<QueuedFrame>(16);
        let now = Instant::now();
        {
            let mut st = ctx.state.lock().unwrap();
            st.sessions.insert(
                1,
                PeerSession {
                    id: 1,
                    remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 28345),
                    dial_addr: Some("127.0.0.1:28345".into()),
                    advertised_addr: None,
                    hello_received: true,
                    peers_received: 0,
                    direction: PeerDirection::Outbound,
                    is_dns_seed: false,
                    served_peers: false,
                    last_sync_served: None,
                    tx: tx1,
                    queued_frames: Arc::new(AtomicUsize::new(0)),
                    queued_bytes: Arc::new(AtomicUsize::new(0)),
                    global_queued_bytes: Arc::new(AtomicUsize::new(0)),
                    get_block_window: (now, 0),
                    get_block_bytes_window: (now, 0),
                    recent_served_blocks: HashMap::new(),
                    unsolicited_block_window: (now, 0),
                    get_headers_window: (now, 0),
                    get_peers_window: (now, 0),
                    headers_window: (now, 0),
                    tx_window: (now, 0),
                    peers_window: (now, 0),
                    tx_reject_replay_window: (now, 0),
                    ping_pong_window: (now, 0),
                    pre_hello_ping_pong_count: 0,
                    shutdown_stream: s1,
                    claimed_height: 0,
                    verified_height: 0,
                    best_hash: [0u8; 32],
                    connected_at: now,
                    last_seen: now,
                    pending_ping: None,
                    last_rtt_ms: None,
                    inflight_blocks: HashMap::new(),
                    inflight_timeouts: 0,
                    consecutive_inflight_timeouts: 0,
                    blocks_delivered: 0,
                },
            );
        }

        // 1) A stemmed tx confirmed in a block is pruned from `stem_pool` cleanly.
        let stemmed_tx = Transaction::new_coinbase(10, [0xaa; 32], 100_000_000);
        let stemmed_txid = stemmed_tx.txid();
        ctx.relay_tx(&stemmed_tx, true);
        assert_eq!(ctx.dandelion_stem_pool_len(), 1);
        let k = rx1.try_recv().unwrap().0;
        assert_eq!(k, MSG_TX_STEM);

        ctx.finish_block_dandelion(&[stemmed_txid], &[]);
        assert_eq!(ctx.dandelion_stem_pool_len(), 0);

        // 2) A previously fluffed tx that gets re-queued by a reorg is removed from
        //    `fluffed_txids` and re-fluffed to connected peers!
        let reorg_tx = Transaction::new_coinbase(11, [0xbb; 32], 100_000_000);
        let reorg_txid = reorg_tx.txid();
        ctx.relay_tx(&reorg_tx, false);
        assert!(ctx.dandelion_is_fluffed(&reorg_txid));
        assert_eq!(rx1.try_recv().unwrap().0, MSG_TX_FLUFF);

        // Without unmarking, calling relay_tx again is a no-op (already fluffed).
        ctx.relay_tx(&reorg_tx, false);
        assert!(rx1.try_recv().is_err());

        // Passing it via `finish_block_dandelion` unmarks and re-fluffs it to peers!
        ctx.finish_block_dandelion(&[], &[reorg_tx]);
        assert!(ctx.dandelion_is_fluffed(&reorg_txid));
        assert_eq!(rx1.try_recv().unwrap().0, MSG_TX_FLUFF);
    }

    #[test]
    fn reorg_requeues_and_refluffs_tx_and_prunes_confirmed_stem() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut pow = RandomXEngine::new();
        let (mut alice, _) = crate::wallet::Wallet::create_new();
        let alice_hash = alice.keys[0].addr_hash().unwrap();

        // Build common base chain (heights 0..=4) on both main node and fork miner.
        let mut chain_main = ChainState::new_in_memory(params);
        let mut chain_fork = ChainState::new_in_memory(params);
        for _ in 0..4 {
            let (b, _, _) = chain_main.mine_one_block(alice_hash, &mut pow).unwrap();
            chain_fork.add_block(b, &mut pow).unwrap();
        }

        let mut utxos = chain_main.utxos_for_addresses(&[alice_hash]);
        utxos.sort_by_key(|(op, _)| *op);
        assert!(utxos.len() >= 2);

        // tx_fluffed: already fluffed before confirming in block 5A, must be re-fluffed after reorg!
        let tx_fluffed = alice
            .build_and_sign_tx(&[utxos[0].clone()], [0x51; 32], 30_000_000, 100_000)
            .unwrap();
        let tx_fluffed_id = tx_fluffed.txid();

        // tx_stemmed: in Dandelion stem_pool when block 5A confirms it, must be pruned from stem_pool!
        let tx_stemmed = alice
            .build_and_sign_tx(&[utxos[1].clone()], [0x52; 32], 25_000_000, 100_000)
            .unwrap();
        let tx_stemmed_id = tx_stemmed.txid();

        let ctx = NodeContext::new(chain_main, "127.0.0.1:0".into(), vec![]);
        ctx.set_dandelion_config(DandelionConfig {
            epoch_duration: Duration::from_secs(600),
            embargo_duration: Duration::from_secs(60),
            stem_probability: 1.0,
        });

        // Attach a mock connected peer session to inspect relayed frames.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let s1 = TcpStream::connect(addr).unwrap();
        let _a1 = listener.accept().unwrap();
        let (tx1, rx1) = mpsc::sync_channel::<QueuedFrame>(32);
        let now = Instant::now();
        {
            let mut st = ctx.state.lock().unwrap();
            st.sessions.insert(
                1,
                PeerSession {
                    id: 1,
                    remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 28346),
                    dial_addr: Some("127.0.0.1:28346".into()),
                    advertised_addr: None,
                    hello_received: true,
                    peers_received: 0,
                    direction: PeerDirection::Outbound,
                    is_dns_seed: false,
                    served_peers: false,
                    last_sync_served: None,
                    tx: tx1,
                    queued_frames: Arc::new(AtomicUsize::new(0)),
                    queued_bytes: Arc::new(AtomicUsize::new(0)),
                    global_queued_bytes: Arc::new(AtomicUsize::new(0)),
                    get_block_window: (now, 0),
                    get_block_bytes_window: (now, 0),
                    recent_served_blocks: HashMap::new(),
                    unsolicited_block_window: (now, 0),
                    get_headers_window: (now, 0),
                    get_peers_window: (now, 0),
                    headers_window: (now, 0),
                    tx_window: (now, 0),
                    peers_window: (now, 0),
                    tx_reject_replay_window: (now, 0),
                    ping_pong_window: (now, 0),
                    pre_hello_ping_pong_count: 0,
                    shutdown_stream: s1,
                    claimed_height: 0,
                    verified_height: 0,
                    best_hash: [0u8; 32],
                    connected_at: now,
                    last_seen: now,
                    pending_ping: None,
                    last_rtt_ms: None,
                    inflight_blocks: HashMap::new(),
                    inflight_timeouts: 0,
                    consecutive_inflight_timeouts: 0,
                    blocks_delivered: 0,
                },
            );
        }

        {
            let mut c = ctx.chain.lock().unwrap();
            c.add_to_mempool(tx_fluffed.clone()).unwrap();
            c.add_to_mempool(tx_stemmed.clone()).unwrap();
        }
        ctx.relay_tx(&tx_fluffed, false);
        ctx.relay_tx(&tx_stemmed, true);
        assert!(ctx.dandelion_is_fluffed(&tx_fluffed_id));
        assert_eq!(ctx.dandelion_stem_pool_len(), 1);

        // Drain initial relay frames.
        while rx1.try_recv().is_ok() {}

        // Mine block 5A confirming both txs on main node -> stem_pool must be pruned to 0!
        let block_5a = {
            let (mut tpl, seed, _) = ctx
                .chain
                .lock()
                .unwrap()
                .try_build_block_template_to(1, alice_hash)
                .unwrap();
            let mut nonce = 0u64;
            loop {
                tpl.header.nonce = nonce;
                if pow.verify_header(seed, &tpl.header).unwrap() {
                    break;
                }
                nonce += 1;
            }
            tpl
        };
        assert_eq!(block_5a.transactions.len(), 3); // coinbase + tx_fluffed + tx_stemmed
        let (h5a, tip5a) = ctx.submit_local_block(block_5a).unwrap();
        assert_eq!(h5a, 5);
        assert!(tip5a);
        assert_eq!(
            ctx.dandelion_stem_pool_len(),
            0,
            "confirmed stemmed tx must be pruned from Dandelion stem_pool"
        );
        // Drain block_5a broadcast frame.
        while rx1.try_recv().is_ok() {}

        // Mine heavier competing fork (5B -> 6B) without either tx on chain_fork.
        let (block_5b, _, _) = chain_fork.mine_one_block([0x99; 32], &mut pow).unwrap();
        let (block_6b, _, _) = chain_fork.mine_one_block([0x99; 32], &mut pow).unwrap();

        let (_, tip5b) = ctx.submit_local_block(block_5b).unwrap();
        assert!(!tip5b);
        let (h6b, tip6b) = ctx.submit_local_block(block_6b).unwrap();
        assert_eq!(h6b, 6);
        assert!(tip6b);

        // Both disconnected txs must be back in mempool and re-fluffed AFTER MSG_BLOCK(6B)!
        {
            let c = ctx.chain.lock().unwrap();
            assert!(c.mempool_contains(&tx_fluffed_id));
            assert!(c.mempool_contains(&tx_stemmed_id));
        }
        let mut received = Vec::new();
        while let Ok(frame) = rx1.try_recv() {
            received.push((frame.0, frame.1.clone()));
        }
        assert!(
            !received.is_empty() && received[0].0 == MSG_BLOCK,
            "reorg block must be broadcast BEFORE reorg-requeued tx fluffs"
        );
        let refluffed_txids: HashSet<Hash32> = received[1..]
            .iter()
            .filter(|(k, _)| *k == MSG_TX_FLUFF)
            .map(|(_, raw)| Transaction::from_bytes(raw).unwrap().txid())
            .collect();
        assert!(
            refluffed_txids.contains(&tx_fluffed_id),
            "previously fluffed tx must be re-fluffed after reorg"
        );
        assert!(
            refluffed_txids.contains(&tx_stemmed_id),
            "previously stemmed tx must be fluffed after reorg"
        );
    }

    #[test]
    fn duplicate_msg_peers_do_not_exhaust_session_gossip_budget() {
        let params = NetworkParams::for_network(Network::Testnet);
        let ctx = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );
        let gen = ctx.chain.lock().unwrap().tip_hash();
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        assert_eq!(
            read_frame_with_magic(&mut s, params.p2p_magic).unwrap().0,
            MSG_HELLO
        );
        write_frame_with_magic(
            &mut s,
            params.p2p_magic,
            MSG_HELLO,
            &encode_hello(0, gen, ""),
        )
        .unwrap();

        // Send the exact same 4 peers 40 times (160 total entries > MAX_PEERS_RECV_PER_SESSION = 128).
        let repeated: Vec<String> = (1..=4).map(|i| format!("198.51.100.{i}:28333")).collect();
        for _ in 0..40 {
            write_frame_with_magic(
                &mut s,
                params.p2p_magic,
                MSG_PEERS,
                &encode_peers(&repeated),
            )
            .unwrap();
        }
        // Now send a brand-new peer — must still be accepted because duplicates did not burn the cap.
        let newcomer = "203.0.113.77:28333".to_string();
        write_frame_with_magic(
            &mut s,
            params.p2p_magic,
            MSG_PEERS,
            &encode_peers(std::slice::from_ref(&newcomer)),
        )
        .unwrap();
        write_frame_with_magic(&mut s, params.p2p_magic, MSG_PING, &0xBEEFu64.to_le_bytes())
            .unwrap();
        loop {
            let (k, p) = read_frame_with_magic(&mut s, params.p2p_magic).unwrap();
            if k == MSG_PONG && p == 0xBEEFu64.to_le_bytes() {
                break;
            }
        }
        let known = ctx.peer_list();
        assert!(
            known.contains(&newcomer),
            "new peer must still be learned after repeated duplicate MSG_PEERS replies: {known:?}"
        );
        ctx.shutdown();
    }

    #[test]
    fn inferred_feeler_addr_rejects_loopback_private_and_privileged_ports() {
        let pub_v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let pub_v6: IpAddr = "2001:db8::42".parse().unwrap();
        let priv_v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);

        assert_eq!(
            inferred_feeler_addr("0.0.0.0:18333", pub_v4),
            Some(SocketAddr::new(pub_v4, 18333))
        );
        assert_eq!(
            inferred_feeler_addr("[::]:18333", pub_v6),
            Some(SocketAddr::new(pub_v6, 18333))
        );
        assert_eq!(
            inferred_feeler_addr("192.168.1.5:18333", pub_v4),
            Some(SocketAddr::new(pub_v4, 18333))
        );
        assert_eq!(
            inferred_feeler_addr("node2.scruple.money:18333", pub_v4),
            Some(SocketAddr::new(pub_v4, 18333))
        );
        // Loopback-only clients on remote hosts must never be probed.
        assert_eq!(inferred_feeler_addr("127.0.0.1:18333", pub_v4), None);
        assert_eq!(inferred_feeler_addr("[::1]:18333", pub_v6), None);
        // Privileged ports and private remote IPs are rejected.
        assert_eq!(inferred_feeler_addr("0.0.0.0:80", pub_v4), None);
        assert_eq!(
            inferred_feeler_addr("node2.scruple.money:443", pub_v4),
            None
        );
        assert_eq!(inferred_feeler_addr("0.0.0.0:18333", priv_v4), None);
        // Loopback wildcard bind is eligible so local multi-node setups work identically.
        assert_eq!(
            inferred_feeler_addr("0.0.0.0:28333", lo),
            Some(SocketAddr::new(lo, 28333))
        );
    }

    #[test]
    fn feeler_discovers_wildcard_listener_without_external_addr_and_gossips_to_clients() {
        let params = NetworkParams::for_network(Network::Devnet);

        // Seed node (listens on loopback).
        let seed = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );
        let seed_addr = start_p2p_with_addr(Arc::clone(&seed)).unwrap();

        // Peer A binds `0.0.0.0:0` with NO `--external-addr` and connects to Seed.
        let peer_a = NodeContext::new(
            ChainState::new_in_memory(params),
            "0.0.0.0:0".into(),
            vec![seed_addr.to_string()],
        );
        let peer_a_bound = start_p2p_with_addr(Arc::clone(&peer_a)).unwrap();
        let expected_a_addr = format!("127.0.0.1:{}", peer_a_bound.port());

        // Seed must verify Peer A via feeler and promote `127.0.0.1:<port>` into known_addrs & advertised_addr.
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let promoted = seed
                .peer_infos()
                .iter()
                .any(|p| p.advertised_addr.as_deref() == Some(expected_a_addr.as_str()));
            if promoted && seed.peer_list().contains(&expected_a_addr) {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            seed.peer_list().contains(&expected_a_addr),
            "seed failed to discover wildcard listener {expected_a_addr}: {:?}",
            seed.peer_list()
        );

        // Unreachable wildcard advertisement (closed port) must NOT be added to known_addrs.
        let unused_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = unused_listener.local_addr().unwrap().port();
        drop(unused_listener);
        let mut fake = TcpStream::connect(seed_addr).unwrap();
        fake.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert_eq!(
            read_frame_with_magic(&mut fake, params.p2p_magic)
                .unwrap()
                .0,
            MSG_HELLO
        );
        let gen = seed.chain.lock().unwrap().tip_hash();
        write_frame_with_magic(
            &mut fake,
            params.p2p_magic,
            MSG_HELLO,
            &encode_hello(0, gen, &format!("0.0.0.0:{closed_port}")),
        )
        .unwrap();
        thread::sleep(Duration::from_millis(300));
        assert!(
            !seed
                .peer_list()
                .contains(&format!("127.0.0.1:{closed_port}")),
            "unreachable feeler target must not enter known_addrs"
        );
        drop(fake);

        // Peer B connects ONLY to Seed -> learns Peer A via MSG_GET_PEERS and connects directly to Peer A!
        let peer_b = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![seed_addr.to_string()],
        );
        let _peer_b_bound = start_p2p_with_addr(Arc::clone(&peer_b)).unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if peer_b.peer_list().contains(&expected_a_addr)
                && peer_b.connected_peer_count() >= 2
                && peer_a.connected_peer_count() >= 2
            {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(
            peer_b.peer_list().contains(&expected_a_addr),
            "Peer B did not learn Peer A ({expected_a_addr}) from Seed: {:?}",
            peer_b.peer_list()
        );
        assert!(
            peer_b.connected_peer_count() >= 2 && peer_a.connected_peer_count() >= 2,
            "Peer B and Peer A did not connect directly (peer_b={}, peer_a={})",
            peer_b.connected_peer_count(),
            peer_a.connected_peer_count()
        );

        peer_b.shutdown();
        peer_a.shutdown();
        seed.shutdown();
    }

    #[test]
    fn select_dial_candidates_skips_subnet_clashes_without_evicting() {
        let params = NetworkParams::for_network(Network::Testnet);
        let ctx = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let laddr = listener.local_addr().unwrap();
        let c1 = TcpStream::connect(laddr).unwrap();
        let _s1 = listener.accept().unwrap();
        let (tx1, _rx1) = mpsc::sync_channel(8);
        let now = Instant::now();

        {
            let mut st = ctx.state.lock().unwrap();
            st.sessions.insert(
                1,
                PeerSession {
                    id: 1,
                    remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 28333),
                    dial_addr: Some("198.51.100.1:28333".into()),
                    advertised_addr: None,
                    hello_received: true,
                    peers_received: 0,
                    direction: PeerDirection::Outbound,
                    is_dns_seed: false,
                    served_peers: false,
                    last_sync_served: None,
                    tx: tx1,
                    queued_frames: Arc::new(AtomicUsize::new(0)),
                    queued_bytes: Arc::new(AtomicUsize::new(0)),
                    global_queued_bytes: Arc::new(AtomicUsize::new(0)),
                    get_block_window: (now, 0),
                    get_block_bytes_window: (now, 0),
                    recent_served_blocks: HashMap::new(),
                    unsolicited_block_window: (now, 0),
                    get_headers_window: (now, 0),
                    get_peers_window: (now, 0),
                    headers_window: (now, 0),
                    tx_window: (now, 0),
                    peers_window: (now, 0),
                    tx_reject_replay_window: (now, 0),
                    ping_pong_window: (now, 0),
                    pre_hello_ping_pong_count: 0,
                    shutdown_stream: c1,
                    claimed_height: 0,
                    verified_height: 0,
                    best_hash: [0u8; 32],
                    connected_at: now,
                    last_seen: now,
                    pending_ping: None,
                    last_rtt_ms: None,
                    inflight_blocks: HashMap::new(),
                    inflight_timeouts: 0,
                    consecutive_inflight_timeouts: 0,
                    blocks_delivered: 0,
                },
            );
            // Two same-/16 candidates and two candidates in a fresh /16.
            st.add_known_addr("198.51.100.2:28333".into(), false);
            st.add_known_addr("198.51.200.3:28333".into(), false);
            st.add_known_addr("203.0.113.10:28333".into(), false);
            st.add_known_addr("203.0.113.11:28333".into(), false);

            let selected = st.select_dial_candidates(Instant::now());
            // Must skip 198.51.x.y and pick only ONE candidate from 203.0.x.y in the same batch!
            assert_eq!(selected.len(), 1, "selected={selected:?}");
            assert!(
                selected[0].starts_with("203.0.113."),
                "expected 203.0.113.x candidate, got {:?}",
                selected
            );
        }

        // Direct `connect_outbound` on a /16-clashing peer returns SkippedPolicy (no failure penalty).
        assert_eq!(
            connect_outbound(Arc::clone(&ctx), "198.51.100.2:28333"),
            DialOutcome::SkippedPolicy
        );
        let st = ctx.state.lock().unwrap();
        assert_eq!(st.known_addrs["198.51.100.2:28333"].failures, 0);
    }

    #[test]
    fn configurable_max_inbound_enforced_and_clamped() {
        let params = NetworkParams::for_network(Network::Devnet);

        let ctx_default = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );
        assert_eq!(ctx_default.state.lock().unwrap().max_inbound, MAX_INBOUND);
        assert_eq!(MAX_INBOUND, 128);

        let ctx_clamped = NodeContext::new_with_config(
            ChainState::new_in_memory(params),
            NodeContextConfig {
                listen_addr: "127.0.0.1:0".into(),
                initial_peers: vec![],
                external_addr: None,
                dns_seeds: vec![],
                peers_file: None,
                max_inbound: Some(999_999),
                no_announce: false,
                seed_mode: false,
            },
        );
        assert_eq!(
            ctx_clamped.state.lock().unwrap().max_inbound,
            MAX_INBOUND_HARD_LIMIT
        );

        // Enforce a custom max_inbound = 2 on a live listener.
        let ctx_small = NodeContext::new_with_config(
            ChainState::new_in_memory(params),
            NodeContextConfig {
                listen_addr: "127.0.0.1:0".into(),
                initial_peers: vec![],
                external_addr: None,
                dns_seeds: vec![],
                peers_file: None,
                max_inbound: Some(2),
                no_announce: false,
                seed_mode: false,
            },
        );
        let addr = start_p2p_with_addr(Arc::clone(&ctx_small)).unwrap();
        let mut s1 = TcpStream::connect(addr).unwrap();
        let mut s2 = TcpStream::connect(addr).unwrap();
        s1.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert_eq!(
            read_frame_with_magic(&mut s1, params.p2p_magic).unwrap().0,
            MSG_HELLO
        );
        assert_eq!(
            read_frame_with_magic(&mut s2, params.p2p_magic).unwrap().0,
            MSG_HELLO
        );
        assert_eq!(ctx_small.connected_peer_count(), 2);

        // 3rd inbound connection must be immediately closed without receiving MSG_HELLO.
        let mut s3 = TcpStream::connect(addr).unwrap();
        s3.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert!(read_frame_with_magic(&mut s3, params.p2p_magic).is_err());
        assert_eq!(ctx_small.connected_peer_count(), 2);

        drop(s1);
        drop(s2);
        drop(s3);
        ctx_small.shutdown();
    }

    #[test]
    fn no_announce_and_zero_max_inbound_suppress_hello_advertisement() {
        let params = NetworkParams::for_network(Network::Devnet);

        // `max_inbound: Some(0)` (`--no-listen`) refuses inbound connections and advertises "".
        let ctx_private = NodeContext::new_with_config(
            ChainState::new_in_memory(params),
            NodeContextConfig {
                listen_addr: "127.0.0.1:0".into(),
                initial_peers: vec![],
                external_addr: Some("203.0.113.50:18333".into()),
                dns_seeds: vec![],
                peers_file: None,
                max_inbound: Some(0),
                no_announce: true,
                seed_mode: false,
            },
        );
        assert_eq!(ctx_private.advertised_listen_addr(), "");
        let priv_addr = start_p2p_with_addr(Arc::clone(&ctx_private)).unwrap();
        let mut s = TcpStream::connect(priv_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert!(read_frame_with_magic(&mut s, params.p2p_magic).is_err());
        assert_eq!(ctx_private.connected_peer_count(), 0);
        drop(s);

        // When connecting outbound from a `--no-listen` node to a seed, Seed receives "" in HELLO
        // and does NOT add or gossip the private node.
        let seed = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );
        let seed_addr = start_p2p_with_addr(Arc::clone(&seed)).unwrap();
        ctx_private.add_peer(&seed_addr.to_string()).unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && seed.connected_peer_count() == 0 {
            thread::sleep(Duration::from_millis(20));
        }
        thread::sleep(Duration::from_millis(200));
        assert_eq!(seed.connected_peer_count(), 1);
        assert!(seed.peer_infos()[0].advertised_addr.is_none());
        assert!(seed.state.lock().unwrap().known_addrs.is_empty());

        ctx_private.shutdown();
        seed.shutdown();
    }

    #[test]
    fn hairpin_self_dial_detected_via_ping_nonce_and_remembered() {
        let params = NetworkParams::for_network(Network::Devnet);
        let ctx = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );
        let bound = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        // Simulate a hairpin-NAT self-connection where the pre-connect self-IP check didn't match
        // (different external port mapped to our listener on the same IP) by registering an outbound
        // session to our own listener under a distinct port with an initial random PING nonce.
        let simulated_port = if bound.port() == 18333 { 18334 } else { 18333 };
        let simulated_public: SocketAddr =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), simulated_port);
        ctx.state
            .lock()
            .unwrap()
            .add_known_addr(simulated_public.to_string(), false);
        let stream = TcpStream::connect(bound).unwrap();
        let self_nonce: u64 = 0xCAFE_BABE_1234_5678;
        let hello = ctx.build_hello_payload();
        register_session(
            Arc::clone(&ctx),
            stream,
            simulated_public,
            PeerDirection::Outbound,
            Some(simulated_public.to_string()),
            vec![
                (MSG_HELLO, hello),
                (MSG_PING, self_nonce.to_le_bytes().to_vec()),
            ],
        )
        .unwrap();

        // Our own inbound session receives the PING nonce, detects the self-dial, drops BOTH
        // sessions with 0 ban score, removes the address from known_addrs, and adds it to
        // external_sock_addrs so future dials are rejected as self.
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let done = {
                let st = ctx.state.lock().unwrap();
                st.sessions.is_empty() && st.external_sock_addrs.contains(&simulated_public)
            };
            if done {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let st = ctx.state.lock().unwrap();
        assert!(
            st.sessions.is_empty(),
            "hairpin self-connection must disconnect both sessions"
        );
        assert!(
            st.external_sock_addrs.contains(&simulated_public),
            "detected self address must be cached in external_sock_addrs"
        );
        assert!(
            st.is_self_target(&simulated_public.to_string(), Some(simulated_public)),
            "cached self address must block future self-dials"
        );
        assert!(
            !st.known_addrs.contains_key(&simulated_public.to_string()),
            "detected self address must be pruned from known_addrs"
        );
        drop(st);
        assert_eq!(ctx.ban_count(), 0);
        ctx.shutdown();
    }

    #[test]
    fn best_height_updates_from_get_headers_locator_headers_and_duplicate_block() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        let (b1, _, _) = chain.mine_one_block([0x33; 32], &mut pow).unwrap();
        let (b2, _, _) = chain.mine_one_block([0x33; 32], &mut pow).unwrap();
        let (b3, _, _) = chain.mine_one_block([0x33; 32], &mut pow).unwrap();
        let h1 = b1.header.block_hash();
        let h2 = b2.header.block_hash();
        let h3 = b3.header.block_hash();
        let genesis = chain.genesis_hash();

        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        assert_eq!(
            read_frame_with_magic(&mut s, params.p2p_magic).unwrap().0,
            MSG_HELLO
        );
        // Peer initially connects at height 0 (e.g. fresh node starting IBD).
        write_frame_with_magic(
            &mut s,
            params.p2p_magic,
            MSG_HELLO,
            &encode_hello(0, genesis, ""),
        )
        .unwrap();

        // 1. Peer sends MSG_GET_HEADERS with locator[0] = h1 -> best_height advances to 1.
        write_frame_with_magic(
            &mut s,
            params.p2p_magic,
            MSG_GET_HEADERS,
            &encode_get_headers(&[h1, genesis]),
        )
        .unwrap();
        assert_eq!(
            read_frame_with_magic(&mut s, params.p2p_magic).unwrap().0,
            MSG_HEADERS
        );
        assert_eq!(ctx.peer_infos()[0].best_height, 1);

        // 2. Peer sends MSG_HEADERS with known header b2 -> best_height advances to 2.
        write_frame_with_magic(
            &mut s,
            params.p2p_magic,
            MSG_HEADERS,
            &encode_headers(std::slice::from_ref(&b2.header)),
        )
        .unwrap();
        write_frame_with_magic(&mut s, params.p2p_magic, MSG_PING, &1u64.to_le_bytes()).unwrap();
        loop {
            let (k, _) = read_frame_with_magic(&mut s, params.p2p_magic).unwrap();
            if k == MSG_PONG {
                break;
            }
        }
        assert_eq!(ctx.peer_infos()[0].best_height, 2);

        // 3a. Unsolicited duplicate MSG_BLOCK b3 MUST NOT spoof best_height / verified_height.
        write_frame_with_magic(&mut s, params.p2p_magic, MSG_BLOCK, &b3.to_bytes()).unwrap();
        write_frame_with_magic(&mut s, params.p2p_magic, MSG_PING, &2u64.to_le_bytes()).unwrap();
        loop {
            let (k, _) = read_frame_with_magic(&mut s, params.p2p_magic).unwrap();
            if k == MSG_PONG {
                break;
            }
        }
        assert_eq!(ctx.peer_infos()[0].best_height, 2);
        assert_eq!(ctx.peer_infos()[0].misbehavior_score, 0);

        // 3b. Solicited (in-flight) duplicate MSG_BLOCK b3 DOES advance best_height to 3.
        {
            let mut st = ctx.state.lock().unwrap();
            for sess in st.sessions.values_mut() {
                sess.inflight_blocks.insert(h3, Instant::now());
            }
        }
        write_frame_with_magic(&mut s, params.p2p_magic, MSG_BLOCK, &b3.to_bytes()).unwrap();
        write_frame_with_magic(&mut s, params.p2p_magic, MSG_PING, &3u64.to_le_bytes()).unwrap();
        loop {
            let (k, _) = read_frame_with_magic(&mut s, params.p2p_magic).unwrap();
            if k == MSG_PONG {
                break;
            }
        }
        assert_eq!(ctx.peer_infos()[0].best_height, 3);
        assert_eq!(ctx.peer_infos()[0].misbehavior_score, 0);
        let _ = h2;

        drop(s);
        ctx.shutdown();
    }

    #[test]
    fn lagging_peer_cannot_hijack_inflight_and_pending_blocks_skipped_and_evict_highest() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain_src = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        let mut blocks = Vec::new();
        for _ in 0..4 {
            let (b, _, _) = chain_src.mine_one_block([0x44; 32], &mut pow).unwrap();
            blocks.push(b);
        }

        let ctx = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );
        // Batch-validate and commit all 4 headers via the 3-phase batched path.
        let hdrs: Vec<BlockHeader> = blocks.iter().map(|b| b.header.clone()).collect();
        let (inserted, known_or_new, max_tip, err) = ctx.add_headers_batch_validated(&hdrs);
        assert!(err.is_none());
        assert_eq!(inserted, 4);
        assert_eq!(known_or_new, 4);
        assert_eq!(max_tip.map(|(h, _)| h), Some(4));
        assert_eq!(ctx.chain.lock().unwrap().header_height(), 4);

        // Set up two mock sessions: peer 1 is lagging at height 1; peer 2 is up-to-date at height 4.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let laddr = listener.local_addr().unwrap();
        let c1 = TcpStream::connect(laddr).unwrap();
        let _s1 = listener.accept().unwrap();
        let c2 = TcpStream::connect(laddr).unwrap();
        let _s2 = listener.accept().unwrap();
        let (tx1, _rx1) = mpsc::sync_channel(64);
        let (tx2, _rx2) = mpsc::sync_channel(64);
        let now = Instant::now();
        {
            let mut st = ctx.state.lock().unwrap();
            st.sessions.insert(
                1,
                PeerSession {
                    id: 1,
                    remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 18333),
                    dial_addr: None,
                    advertised_addr: None,
                    hello_received: true,
                    peers_received: 0,
                    direction: PeerDirection::Inbound,
                    is_dns_seed: false,
                    served_peers: false,
                    last_sync_served: None,
                    tx: tx1,
                    queued_frames: Arc::new(AtomicUsize::new(0)),
                    queued_bytes: Arc::new(AtomicUsize::new(0)),
                    global_queued_bytes: Arc::new(AtomicUsize::new(0)),
                    get_block_window: (now, 0),
                    get_block_bytes_window: (now, 0),
                    recent_served_blocks: HashMap::new(),
                    unsolicited_block_window: (now, 0),
                    get_headers_window: (now, 0),
                    get_peers_window: (now, 0),
                    headers_window: (now, 0),
                    tx_window: (now, 0),
                    peers_window: (now, 0),
                    tx_reject_replay_window: (now, 0),
                    ping_pong_window: (now, 0),
                    pre_hello_ping_pong_count: 0,
                    shutdown_stream: c1,
                    claimed_height: 1,
                    verified_height: 1,
                    best_hash: blocks[0].header.block_hash(),
                    connected_at: now,
                    last_seen: now,
                    pending_ping: None,
                    last_rtt_ms: Some(10),
                    inflight_blocks: HashMap::new(),
                    inflight_timeouts: 0,
                    consecutive_inflight_timeouts: 0,
                    blocks_delivered: 0,
                },
            );
            st.sessions.insert(
                2,
                PeerSession {
                    id: 2,
                    remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)), 18333),
                    dial_addr: None,
                    advertised_addr: None,
                    hello_received: true,
                    peers_received: 0,
                    direction: PeerDirection::Outbound,
                    is_dns_seed: false,
                    served_peers: false,
                    last_sync_served: None,
                    tx: tx2,
                    queued_frames: Arc::new(AtomicUsize::new(0)),
                    queued_bytes: Arc::new(AtomicUsize::new(0)),
                    global_queued_bytes: Arc::new(AtomicUsize::new(0)),
                    get_block_window: (now, 0),
                    get_block_bytes_window: (now, 0),
                    recent_served_blocks: HashMap::new(),
                    unsolicited_block_window: (now, 0),
                    get_headers_window: (now, 0),
                    get_peers_window: (now, 0),
                    headers_window: (now, 0),
                    tx_window: (now, 0),
                    peers_window: (now, 0),
                    tx_reject_replay_window: (now, 0),
                    ping_pong_window: (now, 0),
                    pre_hello_ping_pong_count: 0,
                    shutdown_stream: c2,
                    claimed_height: 4,
                    verified_height: 4,
                    best_hash: blocks[3].header.block_hash(),
                    connected_at: now,
                    last_seen: now,
                    pending_ping: None,
                    last_rtt_ms: Some(25),
                    inflight_blocks: HashMap::new(),
                    inflight_timeouts: 0,
                    consecutive_inflight_timeouts: 0,
                    blocks_delivered: 0,
                },
            );
            // Pre-buffer block 3 in pending_blocks: it must NOT be re-requested!
            st.buffer_pending_block(
                blocks[2].header.block_hash(),
                PendingBlockEntry {
                    block: blocks[2].clone(),
                    height: 3,
                    size_bytes: blocks[2].to_bytes().len(),
                    source_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)),
                    session_id: 2,
                },
            );
        }

        // Asking the lagging peer (height 1) can ONLY assign block 1 (never 2, 3, or 4).
        ctx.request_missing_blocks_from_session(1);
        {
            let st = ctx.state.lock().unwrap();
            let s1 = &st.sessions[&1];
            assert_eq!(s1.inflight_blocks.len(), 1);
            assert!(s1
                .inflight_blocks
                .contains_key(&blocks[0].header.block_hash()));
        }

        // Asking the up-to-date peer (height 4) assigns blocks 2 and 4, skipping block 1 (inflight)
        // AND skipping block 3 (already buffered in pending_blocks!).
        ctx.request_missing_blocks_from_session(2);
        {
            let st = ctx.state.lock().unwrap();
            let s2 = &st.sessions[&2];
            assert_eq!(s2.inflight_blocks.len(), 2);
            assert!(s2
                .inflight_blocks
                .contains_key(&blocks[1].header.block_hash()));
            assert!(s2
                .inflight_blocks
                .contains_key(&blocks[3].header.block_hash()));
            assert!(!s2
                .inflight_blocks
                .contains_key(&blocks[2].header.block_hash()));
        }

        // Height-aware eviction: filling pending_blocks past MAX_PENDING_BLOCKS preserves lower
        // heights and evicts the highest-height entry (not FIFO lowest!).
        {
            let mut st = ctx.state.lock().unwrap();
            st.pending_blocks.clear();
            st.pending_block_bytes = 0;
            for i in 10u64..(10 + MAX_PENDING_BLOCKS as u64) {
                let mut h = [0u8; 32];
                h[..8].copy_from_slice(&i.to_le_bytes());
                st.buffer_pending_block(
                    h,
                    PendingBlockEntry {
                        block: blocks[0].clone(),
                        height: i,
                        size_bytes: 128,
                        source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                        session_id: 2,
                    },
                );
            }
            assert_eq!(st.pending_blocks.len(), MAX_PENDING_BLOCKS);
            // Inserting height 5 (lower than everything buffered) must evict the HIGHEST height
            // (10 + MAX_PENDING_BLOCKS - 1), NOT height 10!
            let low_hash = [0xAA; 32];
            st.buffer_pending_block(
                low_hash,
                PendingBlockEntry {
                    block: blocks[0].clone(),
                    height: 5,
                    size_bytes: 128,
                    source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    session_id: 2,
                },
            );
            let mut h_min = [0u8; 32];
            h_min[..8].copy_from_slice(&10u64.to_le_bytes());
            let mut h_max = [0u8; 32];
            h_max[..8].copy_from_slice(&(10 + MAX_PENDING_BLOCKS as u64 - 1).to_le_bytes());
            assert!(st.pending_blocks.contains_key(&low_hash));
            assert!(st.pending_blocks.contains_key(&h_min));
            assert!(!st.pending_blocks.contains_key(&h_max));

            // Inserting a height HIGHER than everything buffered must be dropped cleanly.
            let too_high = [0xBB; 32];
            st.buffer_pending_block(
                too_high,
                PendingBlockEntry {
                    block: blocks[0].clone(),
                    height: 999_999,
                    size_bytes: 128,
                    source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    session_id: 2,
                },
            );
            assert!(!st.pending_blocks.contains_key(&too_high));
        }
    }

    #[test]
    fn dns_seed_bootstrap_graduation_and_peers_json_exclusion() {
        let params = NetworkParams::for_network(Network::Testnet);
        let ctx = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );

        // Enqueue DNS seed IP and community peer IPs.
        let dns_sa: SocketAddr = "198.51.100.1:28333".parse().unwrap();
        assert_eq!(ctx.enqueue_resolved_dns_addrs(&[dns_sa]), 1);
        {
            let mut st = ctx.state.lock().unwrap();
            assert!(st.known_addrs["198.51.100.1:28333"].is_dns_seed);
            st.add_known_addr("203.0.113.10:28333".into(), false);
            // peers.json snapshot must exclude bootstrap-only DNS seed and keep community peer.
            let snap = st.healthy_peers_snapshot();
            assert!(snap.contains(&"203.0.113.10:28333".to_string()));
            assert!(!snap.contains(&"198.51.100.1:28333".to_string()));
        }

        // Set up 1 DNS-seed outbound session (connected > SEED_BOOTSTRAP_MIN_AGE ago) and 3
        // community outbound sessions: network is still small (< 4 non-seed), so seed is KEPT.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let laddr = listener.local_addr().unwrap();
        let now = Instant::now();
        let old = now - SEED_BOOTSTRAP_MIN_AGE - Duration::from_secs(5);
        let mut peers_keep = Vec::new();
        {
            let mut st = ctx.state.lock().unwrap();
            let make_sess =
                |id: u64, ip_a: u8, is_dns: bool, conn_at: Instant| -> (PeerSession, TcpStream) {
                    let c = TcpStream::connect(laddr).unwrap();
                    let (srv, _) = listener.accept().unwrap();
                    let (tx, _rx) = mpsc::sync_channel(8);
                    (
                        PeerSession {
                            id,
                            remote_addr: SocketAddr::new(
                                IpAddr::V4(Ipv4Addr::new(ip_a, 10, 0, id as u8)),
                                28333,
                            ),
                            dial_addr: Some(format!("{ip_a}.10.0.{id}:28333")),
                            advertised_addr: Some(format!("{ip_a}.10.0.{id}:28333")),
                            hello_received: true,
                            peers_received: 0,
                            direction: PeerDirection::Outbound,
                            is_dns_seed: is_dns,
                            served_peers: false,
                            last_sync_served: None,
                            tx,
                            queued_frames: Arc::new(AtomicUsize::new(0)),
                            queued_bytes: Arc::new(AtomicUsize::new(0)),
                    global_queued_bytes: Arc::new(AtomicUsize::new(0)),
                            get_block_window: (now, 0),
                            get_block_bytes_window: (now, 0),
                            recent_served_blocks: HashMap::new(),
                            unsolicited_block_window: (now, 0),
                            get_headers_window: (now, 0),
                            get_peers_window: (now, 0),
                            headers_window: (now, 0),
                            tx_window: (now, 0),
                    peers_window: (now, 0),
                    tx_reject_replay_window: (now, 0),
                    ping_pong_window: (now, 0),
                    pre_hello_ping_pong_count: 0,
                            shutdown_stream: c,
                            claimed_height: 0,
                            verified_height: 0,
                            best_hash: [0u8; 32],
                            connected_at: conn_at,
                            last_seen: now,
                            pending_ping: None,
                            last_rtt_ms: None,
                            inflight_blocks: HashMap::new(),
                            inflight_timeouts: 0,
                            consecutive_inflight_timeouts: 0,
                            blocks_delivered: 0,
                        },
                        srv,
                    )
                };
            let (s_dns, k0) = make_sess(1, 198, true, old);
            st.sessions.insert(1, s_dns);
            peers_keep.push(k0);
            for i in 2..=4u64 {
                let (s_comm, k) = make_sess(i, 40 + i as u8, false, old);
                st.sessions.insert(i, s_comm);
                peers_keep.push(k);
            }
        }

        // Only 3 non-seed outbound peers -> maintain_peers must KEEP the DNS seed session.
        maintain_peers(&ctx, false);
        assert!(ctx.state.lock().unwrap().sessions.contains_key(&1));

        // Add a 4th non-seed outbound peer (reaching MIN_NON_SEED_OUTBOUND_BEFORE_RELEASE = 4):
        // select_dial_candidates must stop dialing DNS seeds, and maintain_peers must graduate
        // off the idle DNS seed session cleanly!
        {
            let c = TcpStream::connect(laddr).unwrap();
            let (srv, _) = listener.accept().unwrap();
            peers_keep.push(srv);
            let (tx, _rx) = mpsc::sync_channel(8);
            let mut st = ctx.state.lock().unwrap();
            st.sessions.insert(
                5,
                PeerSession {
                    id: 5,
                    remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(50, 10, 0, 5)), 28333),
                    dial_addr: Some("50.10.0.5:28333".into()),
                    advertised_addr: Some("50.10.0.5:28333".into()),
                    hello_received: true,
                    peers_received: 0,
                    direction: PeerDirection::Outbound,
                    is_dns_seed: false,
                    served_peers: false,
                    last_sync_served: None,
                    tx,
                    queued_frames: Arc::new(AtomicUsize::new(0)),
                    queued_bytes: Arc::new(AtomicUsize::new(0)),
                    global_queued_bytes: Arc::new(AtomicUsize::new(0)),
                    get_block_window: (now, 0),
                    get_block_bytes_window: (now, 0),
                    recent_served_blocks: HashMap::new(),
                    unsolicited_block_window: (now, 0),
                    get_headers_window: (now, 0),
                    get_peers_window: (now, 0),
                    headers_window: (now, 0),
                    tx_window: (now, 0),
                    peers_window: (now, 0),
                    tx_reject_replay_window: (now, 0),
                    ping_pong_window: (now, 0),
                    pre_hello_ping_pong_count: 0,
                    shutdown_stream: c,
                    claimed_height: 0,
                    verified_height: 0,
                    best_hash: [0u8; 32],
                    connected_at: old,
                    last_seen: now,
                    pending_ping: None,
                    last_rtt_ms: None,
                    inflight_blocks: HashMap::new(),
                    inflight_timeouts: 0,
                    consecutive_inflight_timeouts: 0,
                    blocks_delivered: 0,
                },
            );
            // Another un-connected DNS seed must NOT be dialed once non_seed_outbound >= 4.
            st.dns_seed_addrs.insert("198.51.100.2:28333".into());
            st.add_known_addr_with_flags("198.51.100.2:28333".into(), false, true);
            let cands = st.select_dial_candidates(Instant::now());
            assert!(
                !cands.contains(&"198.51.100.2:28333".to_string()),
                "must not dial DNS seeds once >=4 non-seed peers connected: {cands:?}"
            );
        }

        maintain_peers(&ctx, false);
        {
            let st = ctx.state.lock().unwrap();
            assert!(
                !st.sessions.contains_key(&1),
                "DNS seed session should be released once >=4 non-seed outbound peers exist"
            );
            assert_eq!(st.non_seed_outbound_count(), 4);
        }
        drop(peers_keep);
        ctx.shutdown();
    }

    #[test]
    fn seed_mode_evicts_idle_served_inbound_peer_when_full_and_never_locks_out_newcomers() {
        let params = NetworkParams::for_network(Network::Devnet);

        // Default max_inbound in seed_mode is SEED_MODE_DEFAULT_MAX_INBOUND (256).
        let ctx_default = NodeContext::new_with_config(
            ChainState::new_in_memory(params),
            NodeContextConfig {
                listen_addr: "127.0.0.1:0".into(),
                seed_mode: true,
                ..Default::default()
            },
        );
        assert_eq!(
            ctx_default.state.lock().unwrap().max_inbound,
            SEED_MODE_DEFAULT_MAX_INBOUND
        );

        // With seed_mode = true and max_inbound = 2, a 3rd newcomer MUST still be accepted by
        // evicting the oldest idle served inbound peer instead of getting hard-rejected.
        let ctx = NodeContext::new_with_config(
            ChainState::new_in_memory(params),
            NodeContextConfig {
                listen_addr: "127.0.0.1:0".into(),
                max_inbound: Some(2),
                seed_mode: true,
                ..Default::default()
            },
        );
        let genesis = ctx.chain.lock().unwrap().genesis_hash();
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        let mut s1 = TcpStream::connect(addr).unwrap();
        s1.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert_eq!(
            read_frame_with_magic(&mut s1, params.p2p_magic).unwrap().0,
            MSG_HELLO
        );
        write_frame_with_magic(
            &mut s1,
            params.p2p_magic,
            MSG_HELLO,
            &encode_hello(0, genesis, ""),
        )
        .unwrap();
        write_frame_with_magic(&mut s1, params.p2p_magic, MSG_GET_PEERS, &[]).unwrap();
        assert_eq!(
            read_frame_with_magic(&mut s1, params.p2p_magic).unwrap().0,
            MSG_PEERS
        );

        let mut s2 = TcpStream::connect(addr).unwrap();
        s2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert_eq!(
            read_frame_with_magic(&mut s2, params.p2p_magic).unwrap().0,
            MSG_HELLO
        );
        assert_eq!(ctx.connected_peer_count(), 2);

        // 3rd newcomer connects: seed_mode evicts s1 (already served MSG_PEERS) and welcomes s3!
        let mut s3 = TcpStream::connect(addr).unwrap();
        s3.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert_eq!(
            read_frame_with_magic(&mut s3, params.p2p_magic).unwrap().0,
            MSG_HELLO
        );
        assert_eq!(ctx.connected_peer_count(), 2);

        drop(s1);
        drop(s2);
        drop(s3);
        ctx.shutdown();
    }

    #[test]
    fn feeler_probe_queue_drains_when_probe_slots_are_saturated() {
        let params = NetworkParams::for_network(Network::Devnet);
        let seed = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );
        let seed_addr = start_p2p_with_addr(Arc::clone(&seed)).unwrap();

        // Start a real reachable listener peer.
        let peer_a = NodeContext::new(
            ChainState::new_in_memory(params),
            "0.0.0.0:0".into(),
            vec![],
        );
        let peer_a_bound = start_p2p_with_addr(Arc::clone(&peer_a)).unwrap();
        let expected_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), peer_a_bound.port());

        // Pre-fill probing_addrs to MAX_PROBING_ADDRS - 1, leaving 1 slot, plus start a real
        // fast-completing probe to a closed port so its completion drains our queued candidate!
        let closed_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_sa = closed_l.local_addr().unwrap();
        drop(closed_l);

        // Connect Peer A to Seed (via raw TCP so we control exact session_id and feeler timing).
        let mut s = TcpStream::connect(seed_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert_eq!(
            read_frame_with_magic(&mut s, params.p2p_magic).unwrap().0,
            MSG_HELLO
        );
        let sid = seed.peer_infos()[0].id;

        {
            let mut st = seed.state.lock().unwrap();
            for i in 0..(MAX_PROBING_ADDRS - 1) {
                st.probing_addrs
                    .insert(format!("198.51.100.{}:18333", i + 1));
            }
        }
        // Occupy the last probe slot with a fast-failing probe on localhost closed port.
        seed.spawn_feeler_probe(sid, closed_sa);
        // Now probe slots are full: Peer A's probe must be QUEUED (not dropped!), then drained
        // automatically when `closed_sa` finishes and promote `expected_a` into known_addrs!
        seed.spawn_feeler_probe(sid, expected_a);

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !seed.peer_list().contains(&expected_a.to_string()) {
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            seed.peer_list().contains(&expected_a.to_string()),
            "queued feeler probe was not drained and promoted: {:?}",
            seed.peer_list()
        );

        drop(s);
        peer_a.shutdown();
        seed.shutdown();
    }

    #[test]
    fn gossip_rejects_ipv6_bogon_ranges() {
        let ext = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        for bogon in [
            "[2001:2::ff]:18333",
            "[2001:2::125]:18333",
            "[::ffff:0:c612:4f]:18333",
            "[64:ff9b:1:da19:100:32b8:8800:4193]:18333",
            "[100::1]:18333",
        ] {
            assert!(
                !is_valid_gossip_addr(bogon, ext),
                "expected bogon IPv6 {bogon} to be rejected"
            );
        }
        // Legitimate globally routable IPv6 remains accepted.
        assert!(is_valid_gossip_addr("[2604:5580:21::12d8:d01d]:18333", ext));
    }

    #[test]
    fn pre_hello_tcp_eof_backs_off_instead_of_redial_storm() {
        let params = NetworkParams::for_network(Network::Devnet);
        let ctx = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );

        // Listener that simulates a remote peer rejecting immediately on accept()
        // (e.g., MAX_INBOUND_PER_IP or MAX_INBOUND full): accepts TCP and drops before MSG_HELLO.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let laddr = listener.local_addr().unwrap();
        let addr_str = laddr.to_string();
        let genesis = ctx.chain.lock().unwrap().genesis_hash();
        let magic = params.p2p_magic;

        let (done_tx, done_rx) = mpsc::channel::<()>();
        let server = thread::spawn(move || {
            // Attempt 1: accept and immediately close without sending MSG_HELLO.
            let (s1, _) = listener.accept().unwrap();
            let _ = s1.shutdown(Shutdown::Both);
            drop(s1);

            // Attempt 2: accept and complete a valid MSG_HELLO handshake.
            let (mut s2, _) = listener.accept().unwrap();
            let _ =
                write_frame_with_magic(&mut s2, magic, MSG_HELLO, &encode_hello(0, genesis, ""));
            // Keep socket open until the test finishes observing the live HELLO session.
            let _ = done_rx.recv_timeout(Duration::from_secs(5));
        });

        {
            let mut st = ctx.state.lock().unwrap();
            st.add_known_addr(addr_str.clone(), false);
        }

        // First dial: TCP succeeds, remote closes before HELLO -> must back off without eviction.
        ctx.spawn_outbound_connect(addr_str.clone());
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let done = {
                let st = ctx.state.lock().unwrap();
                st.sessions.is_empty()
                    && !st.connecting_addrs.contains(&addr_str)
                    && st
                        .known_addrs
                        .get(&addr_str)
                        .map(|i| i.failures > 0)
                        .unwrap_or(false)
            };
            if done {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }

        {
            let mut st = ctx.state.lock().unwrap();
            let info = st
                .known_addrs
                .get(&addr_str)
                .expect("peer should remain in known_addrs with backoff rather than being evicted");
            assert_eq!(info.failures, 1);
            assert!(
                info.next_retry > Instant::now() + Duration::from_secs(20),
                "expected ~30s backoff after pre-HELLO EOF"
            );

            // Immediately selecting dial candidates must NOT re-dial this peer.
            let cands = st.select_dial_candidates(Instant::now());
            assert!(
                !cands.contains(&addr_str),
                "backed-off peer must not be re-selected immediately: {cands:?}"
            );

            // Re-learning the address via MSG_PEERS gossip must NOT reset failures or backoff.
            assert!(!st.add_known_addr(addr_str.clone(), false));
            assert_eq!(st.known_addrs[&addr_str].failures, 1);
            assert!(st.known_addrs[&addr_str].next_retry > Instant::now());

            // Must also be excluded from peers.json snapshot while failing.
            assert!(!st.healthy_peers_snapshot().contains(&addr_str));

            // Advance retry eligibility to simulate backoff expiry and dial again.
            st.known_addrs.get_mut(&addr_str).unwrap().next_retry = Instant::now();
        }

        // Second dial: remote sends valid MSG_HELLO -> failures resets to 0.
        ctx.spawn_outbound_connect(addr_str.clone());
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let ok = {
                let st = ctx.state.lock().unwrap();
                st.known_addrs
                    .get(&addr_str)
                    .map(|i| i.failures == 0)
                    .unwrap_or(false)
                    && st.sessions.values().any(|s| s.hello_received)
            };
            if ok {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        {
            let st = ctx.state.lock().unwrap();
            assert_eq!(st.known_addrs[&addr_str].failures, 0);
            assert!(st.sessions.values().any(|s| s.hello_received));
        }

        let _ = done_tx.send(());
        ctx.shutdown();
        server.join().unwrap();
    }

    #[test]
    fn dns_seed_post_hello_disconnect_sets_reconnect_cooldown() {
        let params = NetworkParams::for_network(Network::Devnet);
        let ctx = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let laddr = listener.local_addr().unwrap();
        let addr_str = laddr.to_string();
        let genesis = ctx.chain.lock().unwrap().genesis_hash();
        let magic = params.p2p_magic;

        // Simulate a --seed-mode DNS seed that sends MSG_HELLO and then rotates the client out.
        let (close_tx, close_rx) = mpsc::channel::<()>();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = write_frame_with_magic(&mut s, magic, MSG_HELLO, &encode_hello(0, genesis, ""));
            let _ = close_rx.recv_timeout(Duration::from_secs(5));
            let _ = s.shutdown(Shutdown::Both);
        });

        assert_eq!(ctx.enqueue_resolved_dns_addrs(&[laddr]), 1);
        ctx.spawn_outbound_connect(addr_str.clone());

        // Wait until the client has completed MSG_HELLO before triggering seed-side rotation.
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if ctx
                .state
                .lock()
                .unwrap()
                .sessions
                .values()
                .any(|s| s.hello_received)
            {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        assert!(ctx
            .state
            .lock()
            .unwrap()
            .sessions
            .values()
            .any(|s| s.hello_received));
        let _ = close_tx.send(());

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let done = {
                let st = ctx.state.lock().unwrap();
                st.sessions.is_empty()
                    && !st.connecting_addrs.contains(&addr_str)
                    && st
                        .known_addrs
                        .get(&addr_str)
                        .map(|i| i.next_retry > Instant::now())
                        .unwrap_or(false)
            };
            if done {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }

        {
            let st = ctx.state.lock().unwrap();
            let info = &st.known_addrs[&addr_str];
            assert_eq!(
                info.failures, 0,
                "clean seed rotation should not count as a failure"
            );
            assert!(
                info.next_retry > Instant::now() + Duration::from_secs(30),
                "expected SEED_MODE_PEER_TTL reconnect cooldown after DNS seed disconnect"
            );
            assert!(
                !st.select_dial_candidates(Instant::now())
                    .contains(&addr_str),
                "DNS seed must not be redialed immediately during post-disconnect cooldown"
            );
        }

        ctx.shutdown();
        server.join().unwrap();
    }

    #[test]
    fn dial_saved_peer_preserves_subnet_diversity_and_does_not_promote_explicit() {
        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer_addr = listener.local_addr().unwrap().to_string();

        assert!(ctx.dial_saved_peer(&peer_addr).unwrap());
        {
            let mut st = ctx.state.lock().unwrap();
            assert!(
                st.explicit_peers.is_empty() && st.explicit_peer_ips.is_empty(),
                "dial_saved_peer must not add explicit_peers or explicit_peer_ips"
            );
            assert!(
                !st.known_addrs
                    .get(&peer_addr)
                    .map(|k| k.is_seed)
                    .unwrap_or(true),
                "dial_saved_peer must not mark saved peer as is_seed"
            );
            st.connecting_addrs.insert("198.51.100.1:19444".to_string());
        }

        assert!(
            !ctx.dial_saved_peer("198.51.200.2:19444").unwrap(),
            "second peer in same /16 subnet must be skipped while first is in flight"
        );

        drop(listener);
        ctx.shutdown();
    }

    #[test]
    fn sec02_inferred_feeler_rejects_mismatched_ip_and_is_already_connected_ignores_advertised() {
        let pub_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5));
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);

        // Mismatched third-party globally routable IP MUST be rejected (both from public & loopback).
        assert_eq!(inferred_feeler_addr("203.0.113.50:18333", pub_a), None);
        assert_eq!(inferred_feeler_addr("203.0.113.50:18333", lo), None);
        assert_eq!(inferred_feeler_addr("127.0.0.2:18333", lo), None);

        // Matching remote IP (public or loopback) IS accepted for feeler probing.
        assert_eq!(
            inferred_feeler_addr("198.51.100.5:18333", pub_a),
            Some(SocketAddr::new(pub_a, 18333))
        );
        assert_eq!(
            inferred_feeler_addr("127.0.0.1:28901", lo),
            Some(SocketAddr::new(lo, 28901))
        );

        // `is_already_connected` MUST NOT match `advertised_addr` (only `remote_addr` & outbound `dial_addr`).
        let ctx = NodeContext::new(
            ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet)),
            "127.0.0.1:0".into(),
            vec![],
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let laddr = listener.local_addr().unwrap();
        let c = TcpStream::connect(laddr).unwrap();
        let _s = listener.accept().unwrap();
        let (tx, _rx) = mpsc::sync_channel(8);
        let now = Instant::now();
        {
            let mut st = ctx.state.lock().unwrap();
            st.sessions.insert(
                1,
                PeerSession {
                    id: 1,
                    remote_addr: SocketAddr::new(pub_a, 54321),
                    dial_addr: None,
                    advertised_addr: Some("203.0.113.50:18333".into()),
                    hello_received: true,
                    peers_received: 0,
                    direction: PeerDirection::Inbound,
                    is_dns_seed: false,
                    served_peers: false,
                    last_sync_served: None,
                    tx,
                    queued_frames: Arc::new(AtomicUsize::new(0)),
                    queued_bytes: Arc::new(AtomicUsize::new(0)),
                    global_queued_bytes: Arc::new(AtomicUsize::new(0)),
                    get_block_window: (now, 0),
                    get_block_bytes_window: (now, 0),
                    recent_served_blocks: HashMap::new(),
                    unsolicited_block_window: (now, 0),
                    get_headers_window: (now, 0),
                    get_peers_window: (now, 0),
                    headers_window: (now, 0),
                    tx_window: (now, 0),
                    peers_window: (now, 0),
                    tx_reject_replay_window: (now, 0),
                    ping_pong_window: (now, 0),
                    pre_hello_ping_pong_count: 0,
                    shutdown_stream: c,
                    claimed_height: 0,
                    verified_height: 0,
                    best_hash: [0u8; 32],
                    connected_at: now,
                    last_seen: now,
                    pending_ping: None,
                    last_rtt_ms: None,
                    inflight_blocks: HashMap::new(),
                    inflight_timeouts: 0,
                    consecutive_inflight_timeouts: 0,
                    blocks_delivered: 0,
                },
            );
            let spoofed_sa: SocketAddr = "203.0.113.50:18333".parse().unwrap();
            assert!(
                !st.is_already_connected("203.0.113.50:18333", Some(spoofed_sa)),
                "is_already_connected must ignore advertised_addr"
            );
            assert!(
                st.is_already_connected("198.51.100.5:54321", Some(SocketAddr::new(pub_a, 54321)))
            );
        }
        // PeerInfo::addr MUST report remote_addr unconditionally (never masked by advertised_addr).
        let infos = ctx.peer_infos();
        assert_eq!(infos.len(), 1);
        assert_eq!(infos[0].addr, "198.51.100.5:54321");
        assert_eq!(
            infos[0].advertised_addr.as_deref(),
            Some("203.0.113.50:18333")
        );
    }

    #[test]
    fn sec03_inflight_timeout_rotates_away_and_disconnects_repeat_staller() {
        let params = NetworkParams::for_network(Network::Devnet);
        let ctx = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let laddr = listener.local_addr().unwrap();
        let now = Instant::now();
        let h1 = [0x11; 32];
        let h2 = [0x22; 32];
        let h3 = [0x33; 32];
        let h4 = [0x44; 32];
        let missing = vec![(1, h1), (2, h2), (3, h3), (4, h4)];

        let c1 = TcpStream::connect(laddr).unwrap();
        let _a1 = listener.accept().unwrap();
        let c2 = TcpStream::connect(laddr).unwrap();
        let _a2 = listener.accept().unwrap();
        let c3 = TcpStream::connect(laddr).unwrap();
        let _a3 = listener.accept().unwrap();
        let (tx1, _rx1) = mpsc::sync_channel(64);
        let (tx2, _rx2) = mpsc::sync_channel(64);
        let (tx3, _rx3) = mpsc::sync_channel(64);

        let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));
        let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12));
        let ip3 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 13));

        let make_sess =
            |id: u64, ip: IpAddr, claimed: u64, verified: u64, tx, stream| PeerSession {
                id,
                remote_addr: SocketAddr::new(ip, 18333),
                dial_addr: None,
                advertised_addr: None,
                hello_received: true,
                peers_received: 0,
                direction: PeerDirection::Inbound,
                is_dns_seed: false,
                served_peers: false,
                last_sync_served: None,
                tx,
                queued_frames: Arc::new(AtomicUsize::new(0)),
                queued_bytes: Arc::new(AtomicUsize::new(0)),
                    global_queued_bytes: Arc::new(AtomicUsize::new(0)),
                get_block_window: (now, 0),
                get_block_bytes_window: (now, 0),
                recent_served_blocks: HashMap::new(),
                unsolicited_block_window: (now, 0),
                get_headers_window: (now, 0),
                get_peers_window: (now, 0),
                headers_window: (now, 0),
                tx_window: (now, 0),
                peers_window: (now, 0),
                tx_reject_replay_window: (now, 0),
                ping_pong_window: (now, 0),
                pre_hello_ping_pong_count: 0,
                shutdown_stream: stream,
                claimed_height: claimed,
                verified_height: verified,
                best_hash: [0u8; 32],
                connected_at: now,
                last_seen: now,
                pending_ping: None,
                last_rtt_ms: Some(10),
                inflight_blocks: HashMap::new(),
                inflight_timeouts: 0,
                consecutive_inflight_timeouts: 0,
                blocks_delivered: 0,
            };

        {
            let mut st = ctx.state.lock().unwrap();
            // Peer 3 claims u64::MAX in HELLO but has verified_height = 0 -> must NEVER be assigned blocks!
            st.sessions
                .insert(3, make_sess(3, ip3, u64::MAX, 0, tx3, c3));
            // Peers 1 and 2 have verified_height = 4.
            st.sessions.insert(1, make_sess(1, ip1, 4, 4, tx1, c1));
            st.sessions.insert(2, make_sess(2, ip2, 4, 4, tx2, c2));

            // Single-block timeout on peer 1: excludes peer 1 for h1 and rotates h1 to peer 2.
            st.sessions
                .get_mut(&1)
                .unwrap()
                .inflight_blocks
                .insert(h1, now);
            let t1 = now + INFLIGHT_BLOCK_TIMEOUT + Duration::from_secs(1);
            NodeContext::assign_missing_blocks_locked(&mut st, &[3, 1, 2], &[(1, h1)], t1);
            assert!(
                st.sessions[&3].inflight_blocks.is_empty(),
                "unverified claimed_height=u64::MAX peer must never receive block assignments"
            );
            assert_eq!(st.sessions[&1].inflight_timeouts, 1);
            assert!(
                !st.sessions[&1].inflight_blocks.contains_key(&h1),
                "timed-out peer 1 must be excluded from immediate re-assignment for h1"
            );
            assert!(
                st.sessions[&2].inflight_blocks.contains_key(&h1),
                "h1 must rotate to healthy peer 2"
            );

            // Repeat staller: 2 more timeouts (total 3 with 0 deliveries) disconnects & penalizes peer 1.
            let s1 = st.sessions.get_mut(&1).unwrap();
            s1.inflight_blocks.insert(h2, t1);
            s1.inflight_blocks.insert(h3, t1);
            let t2 = t1 + INFLIGHT_BLOCK_TIMEOUT + Duration::from_secs(1);
            NodeContext::assign_missing_blocks_locked(&mut st, &[1, 2], &missing, t2);
            assert!(
                !st.sessions.contains_key(&1),
                "repeat staller (>=3 timeouts with 0 deliveries) must be disconnected"
            );
            assert!(
                st.sessions[&2].inflight_blocks.contains_key(&h2)
                    && st.sessions[&2].inflight_blocks.contains_key(&h3)
                    && st.sessions[&2].inflight_blocks.contains_key(&h4),
                "healthy peer 2 must take over remaining blocks"
            );
        }
        assert!(ctx.misbehavior_score(ip1) >= SCORE_BLOCK_STALL);
    }

    #[test]
    fn sec07_ipv6_slash64_inbound_cap_and_ban_bucketing() {
        let params = NetworkParams::for_network(Network::Devnet);
        let ctx = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let laddr = listener.local_addr().unwrap();
        let now = Instant::now();

        // Fill MAX_INBOUND_PER_IP (4) inbound slots from 4 distinct addresses in 2001:db8:1:2::/64.
        for i in 1..=(MAX_INBOUND_PER_IP as u64) {
            let ip: IpAddr = format!("2001:db8:1:2::{i}").parse().unwrap();
            let c = TcpStream::connect(laddr).unwrap();
            let _a = listener.accept().unwrap();
            let (tx, _rx) = mpsc::sync_channel(4);
            let mut st = ctx.state.lock().unwrap();
            assert!(
                st.can_accept_inbound(ip),
                "connection #{i} in /64 should be allowed"
            );
            st.sessions.insert(
                i,
                PeerSession {
                    id: i,
                    remote_addr: SocketAddr::new(ip, 40000 + i as u16),
                    dial_addr: None,
                    advertised_addr: None,
                    hello_received: true,
                    peers_received: 0,
                    direction: PeerDirection::Inbound,
                    is_dns_seed: false,
                    served_peers: false,
                    last_sync_served: None,
                    tx,
                    queued_frames: Arc::new(AtomicUsize::new(0)),
                    queued_bytes: Arc::new(AtomicUsize::new(0)),
                    global_queued_bytes: Arc::new(AtomicUsize::new(0)),
                    get_block_window: (now, 0),
                    get_block_bytes_window: (now, 0),
                    recent_served_blocks: HashMap::new(),
                    unsolicited_block_window: (now, 0),
                    get_headers_window: (now, 0),
                    get_peers_window: (now, 0),
                    headers_window: (now, 0),
                    tx_window: (now, 0),
                    peers_window: (now, 0),
                    tx_reject_replay_window: (now, 0),
                    ping_pong_window: (now, 0),
                    pre_hello_ping_pong_count: 0,
                    shutdown_stream: c,
                    claimed_height: 0,
                    verified_height: 0,
                    best_hash: [0u8; 32],
                    connected_at: now,
                    last_seen: now,
                    pending_ping: None,
                    last_rtt_ms: None,
                    inflight_blocks: HashMap::new(),
                    inflight_timeouts: 0,
                    consecutive_inflight_timeouts: 0,
                    blocks_delivered: 0,
                },
            );
        }

        // 5th distinct address in the SAME /64 MUST be rejected; different /64 MUST be accepted!
        let fifth_same_64: IpAddr = "2001:db8:1:2::99".parse().unwrap();
        let diff_64: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        {
            let st = ctx.state.lock().unwrap();
            assert!(
                !st.can_accept_inbound(fifth_same_64),
                "5th inbound peer in same IPv6 /64 must be capped at MAX_INBOUND_PER_IP"
            );
            assert!(
                st.can_accept_inbound(diff_64),
                "inbound peer in a different IPv6 /64 must be allowed"
            );
        }

        // Banning 2001:db8:1:2::1 MUST ban 2001:db8:1:2::2, disconnect all sessions in the /64,
        // and leave 2001:db8:1:3::1 unaffected.
        let v6_1: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let v6_2: IpAddr = "2001:db8:1:2::2".parse().unwrap();
        assert!(ctx.record_misbehavior(v6_1, BAN_THRESHOLD, "ipv6 /64 ban test"));
        assert!(ctx.is_banned(v6_1));
        assert!(ctx.is_banned(v6_2));
        assert!(ctx.is_banned(fifth_same_64));
        assert!(!ctx.is_banned(diff_64));
        assert_eq!(
            ctx.connected_peer_count(),
            0,
            "all sessions in banned /64 must be disconnected"
        );
        let bans = ctx.ban_list();
        assert_eq!(bans.len(), 1);
        assert_eq!(bans[0].ip, "2001:db8:1:2::/64");

        // IPv4-mapped IPv6 canonicalizes to exact IPv4 (does NOT collapse distinct IPv4 hosts).
        let mapped_v4 = IpAddr::V6(Ipv4Addr::new(203, 0, 113, 9).to_ipv6_mapped());
        let plain_v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let other_v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        assert!(ctx.record_misbehavior(mapped_v4, BAN_THRESHOLD, "v4 mapped"));
        assert!(ctx.is_banned(plain_v4));
        assert!(!ctx.is_banned(other_v4));
    }

    #[test]
    fn sec10_get_block_byte_budget_and_duplicate_hash_throttling() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let _server = listener.accept().unwrap();
        let (tx, _rx) = mpsc::sync_channel(PEER_SEND_QUEUE_CAP);
        let now = Instant::now();
        let mut sess = PeerSession {
            id: 1,
            remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 28333),
            dial_addr: None,
            advertised_addr: None,
            hello_received: true,
            peers_received: 0,
            direction: PeerDirection::Inbound,
            is_dns_seed: false,
            served_peers: false,
            last_sync_served: None,
            tx,
            queued_frames: Arc::new(AtomicUsize::new(0)),
            queued_bytes: Arc::new(AtomicUsize::new(0)),
                    global_queued_bytes: Arc::new(AtomicUsize::new(0)),
            get_block_window: (now, 0),
            get_block_bytes_window: (now, 0),
            recent_served_blocks: HashMap::new(),
            unsolicited_block_window: (now, 0),
            get_headers_window: (now, 0),
            get_peers_window: (now, 0),
            headers_window: (now, 0),
            tx_window: (now, 0),
            peers_window: (now, 0),
            tx_reject_replay_window: (now, 0),
            ping_pong_window: (now, 0),
            pre_hello_ping_pong_count: 0,
            shutdown_stream: client,
            claimed_height: 0,
            verified_height: 0,
            best_hash: [0u8; 32],
            connected_at: now,
            last_seen: now,
            pending_ping: None,
            last_rtt_ms: None,
            inflight_blocks: HashMap::new(),
            inflight_timeouts: 0,
            consecutive_inflight_timeouts: 0,
            blocks_delivered: 0,
        };

        // 1. Duplicate request for the same block hash within RATE_LIMIT_WINDOW is throttled.
        let h_dup = [0xAA; 32];
        assert!(sess.allow_get_block_request(&h_dup));
        assert!(sess.consume_get_block_bytes(&h_dup, 1024 * 1024));
        assert!(
            !sess.allow_get_block_request(&h_dup),
            "duplicate GET_BLOCK for same hash within window must be throttled"
        );

        // 2. Remaining 15 x 1 MiB distinct blocks fit up to MAX_GET_BLOCK_BYTES_PER_WINDOW (16 MiB).
        for i in 1u8..16u8 {
            let h = [i; 32];
            assert!(sess.allow_get_block_request(&h));
            assert!(sess.consume_get_block_bytes(&h, 1024 * 1024));
        }
        // 17th distinct block exceeds the 16 MiB/10s rolling byte budget.
        let h_over = [0xBB; 32];
        assert!(
            !sess.allow_get_block_request(&h_over),
            "17th 1 MiB block must be throttled at 16 MiB/10s budget"
        );

        // 3. Advancing the rolling window resets the byte budget cleanly.
        sess.get_block_bytes_window.0 = Instant::now() - RATE_LIMIT_WINDOW;
        assert!(sess.allow_get_block_request(&h_over));
        assert!(sess.consume_get_block_bytes(&h_over, 1024 * 1024));

        // 3b. Partial remaining budget + over-budget block throttles repeat requests for that hash.
        sess.get_block_bytes_window.1 = MAX_GET_BLOCK_BYTES_PER_WINDOW - 512;
        let h_too_big = [0xCC; 32];
        assert!(sess.allow_get_block_request(&h_too_big));
        assert!(
            !sess.consume_get_block_bytes(&h_too_big, 4096),
            "block exceeding remaining byte budget must be rejected"
        );
        assert!(
            !sess.allow_get_block_request(&h_too_big),
            "rejected over-budget hash must be throttled for the remainder of the window"
        );

        // 4. Unsolicited MSG_BLOCK per-session rate limit caps at MAX_UNSOLICITED_BLOCKS_PER_WINDOW.
        for _ in 0..MAX_UNSOLICITED_BLOCKS_PER_WINDOW {
            assert!(sess.allow_unsolicited_block());
        }
        assert!(!sess.allow_unsolicited_block());
        sess.unsolicited_block_window.0 = Instant::now() - RATE_LIMIT_WINDOW;
        assert!(sess.allow_unsolicited_block());
    }

    #[test]
    fn sec07_unban_key_handles_ipv6_prefix64_ipv4_and_loopback() {
        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);

        let v6_a: IpAddr = "2001:db8:1:2::11".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:1:2::99".parse().unwrap();
        let v4: IpAddr = "198.51.100.7".parse().unwrap();
        let lo6: IpAddr = "::1".parse().unwrap();

        assert!(ctx.record_misbehavior(v6_a, BAN_THRESHOLD, "v6 ban"));
        assert!(ctx.record_misbehavior(v4, BAN_THRESHOLD, "v4 ban"));
        assert!(ctx.record_misbehavior(lo6, BAN_THRESHOLD, "loopback ban"));
        assert!(ctx.is_banned(v6_b));

        let bans = ctx.ban_list();
        assert_eq!(bans.len(), 3);
        let v6_entry = bans
            .iter()
            .find(|b| b.ip.ends_with("/64"))
            .expect("expected formatted IPv6 /64 ban entry");
        assert_eq!(v6_entry.ip, "2001:db8:1:2::/64");

        // Unbanning every entry using its exact BanInfo::ip string must succeed (as the GUI does).
        for b in &bans {
            assert!(ctx.unban_key(&b.ip), "unban_key failed for {}", b.ip);
        }
        assert!(!ctx.is_banned(v6_a));
        assert!(!ctx.is_banned(v6_b));
        assert!(!ctx.is_banned(v4));
        assert!(!ctx.is_banned(lo6));
        assert!(ctx.ban_list().is_empty());
        assert!(!ctx.unban_key("not-an-ip"));
    }

    #[test]
    fn sec17_maintain_mempool_and_rebroadcast_excludes_stem_and_rotates_all_txs() {
        let params = NetworkParams::for_network(Network::Devnet);
        let ctx = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );

        // Attach a mock peer session channel with a background drainer (mirroring the real writer
        // thread that decrements `queued_frames`/`queued_bytes`) to observe rebroadcasted frames.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let laddr = listener.local_addr().unwrap();
        let client = TcpStream::connect(laddr).unwrap();
        let _server = listener.accept().unwrap();
        let (tx_ch, rx_ch) = mpsc::sync_channel::<QueuedFrame>(256);
        let queued_frames = Arc::new(AtomicUsize::new(0));
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let (obs_tx, obs_rx) = mpsc::channel::<Frame>();
        let drainer = thread::spawn(move || {
            while let Ok(frame) = rx_ch.recv() {
                let raw = frame.into_frame_and_release();
                let _ = obs_tx.send(raw);
            }
        });
        let now = Instant::now();
        {
            let mut st = ctx.state.lock().unwrap();
            st.sessions.insert(
                1,
                PeerSession {
                    id: 1,
                    remote_addr: laddr,
                    dial_addr: None,
                    advertised_addr: None,
                    hello_received: true,
                    peers_received: 0,
                    direction: PeerDirection::Outbound,
                    is_dns_seed: false,
                    served_peers: false,
                    last_sync_served: None,
                    tx: tx_ch,
                    queued_frames,
                    queued_bytes,
                    global_queued_bytes: Arc::clone(&ctx.global_queued_bytes),
                    get_block_window: (now, 0),
                    get_block_bytes_window: (now, 0),
                    recent_served_blocks: HashMap::new(),
                    unsolicited_block_window: (now, 0),
                    get_headers_window: (now, 0),
                    get_peers_window: (now, 0),
                    headers_window: (now, 0),
                    tx_window: (now, 0),
                    peers_window: (now, 0),
                    tx_reject_replay_window: (now, 0),
                    ping_pong_window: (now, 0),
                    pre_hello_ping_pong_count: 0,
                    shutdown_stream: client,
                    claimed_height: 0,
                    verified_height: 0,
                    best_hash: [0u8; 32],
                    connected_at: now,
                    last_seen: now,
                    pending_ping: None,
                    last_rtt_ms: None,
                    inflight_blocks: HashMap::new(),
                    inflight_timeouts: 0,
                    consecutive_inflight_timeouts: 0,
                    blocks_delivered: 0,
                },
            );
        }

        // Seed 70 older stem-pool txs + 30 eligible txs aged > 60s into mempool.
        // Using 30 eligible txs stays under `PEER_SEND_BACKPRESSURE_FRAMES` (32) so all 30 are
        // delivered deterministically in one burst without thread-scheduling flakiness, while the
        // 70 older stem-pool txs prove stem exclusion happens BEFORE taking the batch of 64.
        let mut stem_txids = HashSet::new();
        let mut eligible_txids = HashSet::new();
        let old_time = Instant::now() - Duration::from_secs(180);
        {
            let mut chain = ctx.chain.lock().unwrap();
            let mut st = ctx.state.lock().unwrap();
            for i in 0u64..70 {
                let tx = Transaction::new_coinbase(100 + i, [0x11; 32], 10_000 + i);
                let txid = tx.txid();
                stem_txids.insert(txid);
                let size_bytes = tx.to_bytes().len();
                let _ = st.dandelion.insert_stem(
                    txid,
                    tx.clone(),
                    size_bytes,
                    Instant::now(),
                    Instant::now() + Duration::from_secs(60),
                );
                chain.test_insert_mempool_entry(tx, old_time - Duration::from_secs(60));
            }
            for i in 0u64..30 {
                let tx = Transaction::new_coinbase(500 + i, [0x22; 32], 20_000 + i);
                let txid = tx.txid();
                eligible_txids.insert(txid);
                chain.test_insert_mempool_entry(tx, old_time);
            }
        }

        // Single tick must emit all 30 eligible txs and ZERO of the 70 older stem-pool txs!
        ctx.maintain_mempool_and_rebroadcast();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if ctx.state.lock().unwrap().sessions[&1]
                .queued_frames
                .load(Ordering::Relaxed)
                == 0
            {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        ctx.state.lock().unwrap().sessions.clear();
        drainer.join().unwrap();

        let mut seen = HashSet::new();
        while let Ok((kind, payload)) = obs_rx.try_recv() {
            assert_eq!(kind, MSG_TX_FLUFF);
            let tx = Transaction::from_bytes(&payload).unwrap();
            let txid = tx.txid();
            assert!(
                !stem_txids.contains(&txid),
                "stem-pool tx must never be rebroadcast via maintain_mempool_and_rebroadcast"
            );
            seen.insert(txid);
        }
        assert_eq!(seen, eligible_txids);

        // Also confirm `last_rebroadcast_at` was updated for eligible txs and left `None` for stem txs.
        let entries = ctx.chain.lock().unwrap().mempool_entries();
        for e in entries {
            let id = e.tx.txid();
            if eligible_txids.contains(&id) {
                assert!(e.last_rebroadcast_at.is_some());
            } else if stem_txids.contains(&id) {
                assert!(e.last_rebroadcast_at.is_none());
            }
        }
    }

    #[test]
    fn sec19_off_ip_reflected_ping_nonce_does_not_disconnect_or_blacklist_outbound() {
        let params = NetworkParams::for_network(Network::Devnet);
        let ctx = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );
        let bound = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        // Register an outbound session to an external peer IP (`203.0.113.88:18333`) with a
        // known pending PING nonce.
        let target_remote: SocketAddr = "203.0.113.88:18333".parse().unwrap();
        ctx.state
            .lock()
            .unwrap()
            .add_known_addr(target_remote.to_string(), false);
        let outbound_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let outbound_sock = outbound_listener.local_addr().unwrap();
        let outbound_stream = TcpStream::connect(outbound_sock).unwrap();
        let (_outbound_peer_side, _) = outbound_listener.accept().unwrap();
        let self_nonce: u64 = 0xDEAD_BEEF_1122_3344;
        let outbound_id = register_session(
            Arc::clone(&ctx),
            outbound_stream,
            target_remote,
            PeerDirection::Outbound,
            Some(target_remote.to_string()),
            vec![(MSG_PING, self_nonce.to_le_bytes().to_vec())],
        )
        .unwrap();

        // An inbound peer from a DIFFERENT IP (127.0.0.1 != 203.0.113.88) connects and reflects
        // the exact pre-HELLO `MSG_PING(self_nonce)`.
        let mut attacker = TcpStream::connect(bound).unwrap();
        attacker
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        write_frame_with_magic(
            &mut attacker,
            params.p2p_magic,
            MSG_PING,
            &self_nonce.to_le_bytes(),
        )
        .unwrap();

        // Node MUST treat it as a normal PING (returning MSG_PONG after its initial MSG_HELLO)
        // and NOT drop/blacklist the outbound session on `203.0.113.88:18333`.
        let mut got_pong = false;
        for _ in 0..4 {
            let (kind, payload) = read_frame_with_magic(&mut attacker, params.p2p_magic).unwrap();
            if kind == MSG_PONG {
                assert_eq!(payload, self_nonce.to_le_bytes().to_vec());
                got_pong = true;
                break;
            }
        }
        assert!(got_pong, "off-IP reflected PING should receive normal PONG");

        let st = ctx.state.lock().unwrap();
        assert!(
            st.sessions.contains_key(&outbound_id),
            "off-IP reflected PING must NOT disconnect unrelated outbound session"
        );
        assert!(
            !st.external_sock_addrs.contains(&target_remote),
            "off-IP reflected PING must NOT record target in external_sock_addrs"
        );
        assert!(
            st.known_addrs.contains_key(&target_remote.to_string()),
            "off-IP reflected PING must NOT prune target from known_addrs"
        );
        drop(st);
        ctx.shutdown();
    }

    #[test]
    fn sec20_known_addrs_tried_eviction_priority_and_per_subnet_bucket_cap() {
        let params = NetworkParams::for_network(Network::Mainnet);
        let ctx = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );

        let mut st = ctx.state.lock().unwrap();

        // 1. Per-/16 IPv4 bucket cap in `known_addrs`: flooding 64 addresses in 198.51.0.0/16
        //    must cap at MAX_KNOWN_ADDRS_PER_SUBNET.
        let mut v4_added = 0usize;
        for i in 1u8..=64u8 {
            if st.add_known_addr(format!("198.51.1.{i}:18333"), false) {
                v4_added += 1;
            }
        }
        assert_eq!(v4_added, MAX_KNOWN_ADDRS_PER_SUBNET);

        // 2. Per-/32 IPv6 bucket cap in `known_addrs`: flooding 64 addresses in 2001:db8::/32
        //    must cap at MAX_KNOWN_ADDRS_PER_SUBNET.
        let mut v6_added = 0usize;
        for i in 1u16..=64u16 {
            if st.add_known_addr(format!("[2001:db8::{i:x}]:18333"), false) {
                v6_added += 1;
            }
        }
        assert_eq!(v6_added, MAX_KNOWN_ADDRS_PER_SUBNET);

        // 3. Add 12 handshaked `tried` peers across distinct /16 subnets, then flood 2,048
        //    unproven gossiped addresses across diverse /16 subnets.
        let mut tried_addrs = Vec::new();
        for a in 1u8..=12u8 {
            let addr = format!("45.{a}.1.1:18333");
            assert!(st.add_known_addr(addr.clone(), false));
            st.record_dial_success(&addr);
            assert!(st.known_addrs[&addr].tried);
            tried_addrs.push(addr);
        }

        for hi in 50u8..=180u8 {
            for lo in 1u8..=16u8 {
                let _ = st.add_known_addr(format!("{hi}.{lo}.1.1:18333"), false);
            }
        }
        assert!(st.known_addrs.len() <= MAX_KNOWN_ADDRS);
        for addr in &tried_addrs {
            assert!(
                st.known_addrs.contains_key(addr),
                "flooding unproven addresses must NEVER evict tried peer {addr}"
            );
        }
    }

    #[test]
    fn sec21_dns_seed_filters_non_globally_routable_ips_on_mainnet_and_testnet() {
        // Direct network-aware DNS seed resolution rejects loopback on Mainnet/Testnet,
        // allows loopback on Devnet, and allows globally routable IPs on all networks.
        assert!(
            resolve_dns_seed_for_network("127.0.0.1:18333", Network::Mainnet)
                .unwrap()
                .is_empty()
        );
        assert!(
            resolve_dns_seed_for_network("127.0.0.1:28333", Network::Testnet)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            resolve_dns_seed_for_network("127.0.0.1:18333", Network::Devnet).unwrap(),
            vec!["127.0.0.1:18333".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            resolve_dns_seed_for_network("198.51.100.10:18333", Network::Mainnet).unwrap(),
            vec!["198.51.100.10:18333".parse::<SocketAddr>().unwrap()]
        );

        let mixed: Vec<SocketAddr> = vec![
            "10.0.0.1:18333".parse().unwrap(),
            "172.16.0.1:18333".parse().unwrap(),
            "192.168.1.5:18333".parse().unwrap(),
            "169.254.169.254:18333".parse().unwrap(),
            "100.64.0.1:18333".parse().unwrap(),
            "127.0.0.1:18333".parse().unwrap(),
            "[::1]:18333".parse().unwrap(),
            "[fe80::1]:18333".parse().unwrap(),
            "[fc00::1]:18333".parse().unwrap(),
            "[::ffff:192.168.1.1]:18333".parse().unwrap(),
            "198.51.100.42:18333".parse().unwrap(),
            "[2001:db8::42]:18333".parse().unwrap(),
        ];

        for net in [Network::Mainnet, Network::Testnet] {
            let ctx = NodeContext::new(
                ChainState::new_in_memory(NetworkParams::for_network(net)),
                "127.0.0.1:0".into(),
                vec![],
            );
            let added = ctx.enqueue_resolved_dns_addrs(&mixed);
            assert_eq!(added, 2, "only globally routable IPs allowed on {net:?}");
            let peers = ctx.peer_list();
            assert!(peers.contains(&"198.51.100.42:18333".to_string()));
            assert!(peers.contains(&"[2001:db8::42]:18333".to_string()));
            assert!(!peers.contains(&"10.0.0.1:18333".to_string()));
            assert!(!peers.contains(&"169.254.169.254:18333".to_string()));
            assert!(!peers.contains(&"127.0.0.1:18333".to_string()));
        }
    }

    #[test]
    fn sec33_dandelion_embargo_duration_is_randomized_within_10_to_30s() {
        let cfg = DandelionConfig::default();
        assert_eq!(cfg.embargo_duration, Duration::from_secs(20));

        let mut distinct = HashSet::new();
        for _ in 0..128 {
            let d = cfg.sample_embargo_duration();
            assert!(
                d >= DEFAULT_DANDELION_EMBARGO_MIN && d <= DEFAULT_DANDELION_EMBARGO_MAX,
                "sampled embargo {d:?} outside 10..=30s"
            );
            distinct.insert(d.as_millis());
        }
        assert!(
            distinct.len() >= 20,
            "expected varied randomized embargo durations, got only {} distinct values",
            distinct.len()
        );

        // Also verify distinct txs entering stem_pool receive varied deadlines within 10..=30s.
        let ctx = NodeContext::new(
            ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet)),
            "127.0.0.1:0".into(),
            vec![],
        );
        let t0 = Instant::now();
        for i in 0u64..32 {
            let tx = Transaction::new_coinbase(1_000 + i, [0x33; 32], 50_000 + i);
            ctx.relay_tx(&tx, true);
        }
        let st = ctx.state.lock().unwrap();
        assert_eq!(st.dandelion.stem_pool.len(), 32);
        let mut min_dl = None;
        let mut max_dl = None;
        for entry in st.dandelion.stem_pool.values() {
            let rel = entry.embargo_deadline.saturating_duration_since(t0);
            assert!(rel >= Duration::from_secs(9) && rel <= Duration::from_secs(32));
            min_dl = Some(min_dl.map_or(entry.embargo_deadline, |m: Instant| {
                m.min(entry.embargo_deadline)
            }));
            max_dl = Some(max_dl.map_or(entry.embargo_deadline, |m: Instant| {
                m.max(entry.embargo_deadline)
            }));
        }
        assert!(
            max_dl.unwrap().duration_since(min_dl.unwrap()) > Duration::from_secs(1),
            "stem_pool deadlines must be randomized across distinct transactions"
        );
    }

    fn devnet_ctx(max_inbound: Option<usize>) -> Arc<NodeContext> {
        NodeContext::new_with_config(
            ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet)),
            NodeContextConfig {
                listen_addr: "127.0.0.1:0".into(),
                initial_peers: Vec::new(),
                external_addr: None,
                dns_seeds: Vec::new(),
                peers_file: None,
                max_inbound,
                no_announce: false,
                seed_mode: false,
            },
        )
    }

    /// Mine a header-only devnet chain. Headers are spaced well past the target block time so LWMA
    /// keeps difficulty at its floor and long chains stay cheap to mine.
    fn mined_devnet_headers(n: usize) -> Vec<BlockHeader> {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        let mut prev_hash = chain.genesis_hash();
        let mut timestamp = params.genesis_timestamp;
        let mut headers = vec![chain.get_header(&prev_hash).unwrap()];
        for height in 1..=n as u64 {
            timestamp += params.target_block_time_secs * 6;
            let recent = &headers[headers.len().saturating_sub(LWMA_WINDOW + 1)..];
            let seed = chain.randomx_seed_for(height, prev_hash);
            let mut header = BlockHeader {
                version: BLOCK_VERSION,
                prev_hash,
                merkle_root: [0x55; 32],
                timestamp,
                target_bits: next_target_bits(&params, recent),
                nonce: 0,
            };
            while !pow.verify_header(seed, &header).unwrap() {
                header.nonce += 1;
            }
            chain.add_header(header.clone(), &mut pow).unwrap();
            prev_hash = header.block_hash();
            headers.push(header);
        }
        headers.split_off(1) // Without genesis.
    }

    fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !cond() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Connect a fake peer to `addr` and complete the HELLO exchange.
    fn connect_fake_peer(ctx: &NodeContext, addr: SocketAddr) -> TcpStream {
        let genesis = ctx.chain.lock().unwrap().genesis_hash();
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        let (kind, _) = read_frame_with_magic(&mut s, ctx.p2p_magic).unwrap();
        assert_eq!(kind, MSG_HELLO);
        let hello = encode_hello(0, genesis, "");
        write_frame_with_magic(&mut s, ctx.p2p_magic, MSG_HELLO, &hello).unwrap();
        s
    }

    #[test]
    fn verified_pow_cache_is_bounded_lru_and_keyed_by_seed() {
        let mut cache = VerifiedPowCache::new(2);
        let (seed, other_seed) = ([1u8; 32], [2u8; 32]);
        cache.touch(seed, [10; 32]);
        assert!(cache.contains(seed, [10; 32]));
        assert!(!cache.contains(other_seed, [10; 32]));

        cache.touch(seed, [11; 32]);
        cache.touch(seed, [10; 32]); // Refresh, so [11; 32] is now the oldest.
        cache.touch(seed, [12; 32]);
        assert!(cache.contains(seed, [10; 32]));
        assert!(!cache.contains(seed, [11; 32]));
        assert!(cache.contains(seed, [12; 32]));
        assert_eq!(cache.last_use.len(), 2);
        assert_eq!(cache.by_use.len(), 2);
    }

    #[test]
    fn verifying_same_headers_twice_hashes_once_and_failures_are_never_cached() {
        let headers = mined_devnet_headers(3);
        let ctx = devnet_ctx(None);
        let batch = ctx.chain.lock().unwrap().prepare_headers_batch(&headers);
        assert_eq!(batch.prepared.len(), 3);
        {
            let mut pow = ctx.p2p_pow.lock().unwrap();
            for item in batch.prepared.iter().chain(&batch.prepared) {
                assert!(pow.verify_prepared(item).unwrap());
            }
            assert_eq!(pow.computed.len(), 3, "each header must be hashed once");

            // The same header under a different seed is a different PoW check.
            let mut reseeded = batch.prepared[0].clone();
            reseeded.seed = [0xAB; 32];
            assert!(!pow.is_verified(&reseeded));
            pow.computed.clear();
        }

        // A header that fails PoW is hashed and rejected every time it is delivered.
        let mut bad = headers[0].clone();
        let seed = batch.prepared[0].seed;
        let mut engine = RandomXEngine::new();
        while engine.verify_header(seed, &bad).unwrap() {
            bad.nonce = bad.nonce.wrapping_add(1);
        }
        for attempt in 1..=2 {
            let (inserted, _, _, err) = ctx.add_headers_batch_validated(std::slice::from_ref(&bad));
            assert_eq!(inserted, 0);
            assert!(matches!(err, Some(ChainError::InvalidPow)));
            assert_eq!(ctx.p2p_pow.lock().unwrap().computed.len(), attempt);
        }
        assert!(!ctx.chain.lock().unwrap().has_header(&bad.block_hash()));
    }

    #[test]
    fn header_committed_after_phase_one_is_not_rehashed() {
        let headers = mined_devnet_headers(2);
        let ctx = devnet_ctx(None);
        let pow = ctx.p2p_pow.lock().unwrap();
        let worker = {
            let (ctx, headers) = (Arc::clone(&ctx), headers.clone());
            thread::spawn(move || ctx.add_headers_batch_validated(&headers))
        };
        wait_until("phase 1", || {
            ctx.header_batches_prepared.load(Ordering::SeqCst) == 1
        });
        // Commit the first header through a path that does not fill the cache.
        ctx.chain
            .lock()
            .unwrap()
            .add_header(headers[0].clone(), &mut RandomXEngine::new())
            .unwrap();
        drop(pow);

        let (inserted, _, max_tip, err) = worker.join().unwrap();
        assert!(err.is_none());
        assert_eq!(inserted, 1);
        assert_eq!(max_tip, Some((2, headers[1].block_hash())));
        assert_eq!(
            ctx.p2p_pow.lock().unwrap().computed,
            vec![headers[1].block_hash()]
        );
    }

    #[test]
    fn concurrent_duplicate_batches_hash_and_commit_each_header_once() {
        const THREADS: usize = 8;
        // More than one chunk, so threads interleave between chunks.
        let headers = mined_devnet_headers(HEADER_POW_CHUNK_SIZE + 6);
        let ctx = devnet_ctx(None);
        // Hold the PoW lock until every thread has passed phase 1 with nothing committed.
        let pow = ctx.p2p_pow.lock().unwrap();
        let workers: Vec<_> = (0..THREADS)
            .map(|_| {
                let (ctx, headers) = (Arc::clone(&ctx), headers.clone());
                thread::spawn(move || ctx.add_headers_batch_validated(&headers))
            })
            .collect();
        wait_until("phase 1 in every thread", || {
            ctx.header_batches_prepared.load(Ordering::SeqCst) == THREADS
        });
        drop(pow);

        let tip = (headers.len() as u64, headers.last().unwrap().block_hash());
        let mut total_inserted = 0;
        for worker in workers {
            let (inserted, _, max_tip, err) = worker.join().unwrap();
            assert!(err.is_none());
            assert_eq!(max_tip, Some(tip));
            total_inserted += inserted;
        }
        assert_eq!(total_inserted, headers.len());
        let expected: Vec<Hash32> = headers.iter().map(BlockHeader::block_hash).collect();
        assert_eq!(ctx.p2p_pow.lock().unwrap().computed, expected);
    }

    #[test]
    fn many_sessions_delivering_same_headers_all_complete() {
        const PEERS: usize = 12;
        let headers = mined_devnet_headers(8);
        let ctx = devnet_ctx(None);
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();
        let mut peers: Vec<TcpStream> = (0..PEERS).map(|_| connect_fake_peer(&ctx, addr)).collect();

        let pow = ctx.p2p_pow.lock().unwrap();
        for s in &mut peers {
            let payload = encode_headers(&headers);
            write_frame_with_magic(s, ctx.p2p_magic, MSG_HEADERS, &payload).unwrap();
            write_frame_with_magic(s, ctx.p2p_magic, MSG_PING, &7u64.to_le_bytes()).unwrap();
        }
        wait_until("every session to pass phase 1", || {
            ctx.header_batches_prepared.load(Ordering::SeqCst) == PEERS
        });
        drop(pow);

        // Each reader answers the PING only after it has finished the HEADERS before it.
        for s in &mut peers {
            while read_frame_with_magic(s, ctx.p2p_magic).unwrap().0 != MSG_PONG {}
        }
        assert_eq!(
            ctx.chain.lock().unwrap().header_height(),
            headers.len() as u64
        );
        assert_eq!(ctx.p2p_pow.lock().unwrap().computed.len(), headers.len());
        assert_eq!(ctx.connected_peer_count(), PEERS);

        ctx.shutdown();
        wait_until("reader threads to exit", || {
            ctx.state.lock().unwrap().session_readers.is_empty()
        });
    }

    #[test]
    fn session_churn_cannot_exceed_inbound_reader_cap() {
        const MAX_IN: usize = 2;
        let headers = mined_devnet_headers(1);
        let ctx = devnet_ctx(Some(MAX_IN));
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();
        let cap = MAX_IN + MAX_DRAINING_INBOUND;
        let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);

        // Block every reader on the PoW lock, then drop its session as a ping timeout would.
        let pow = ctx.p2p_pow.lock().unwrap();
        for i in 1..=cap {
            let mut s = connect_fake_peer(&ctx, addr);
            let payload = encode_headers(&headers);
            write_frame_with_magic(&mut s, ctx.p2p_magic, MSG_HEADERS, &payload).unwrap();
            wait_until("reader to block on PoW", || {
                ctx.header_batches_prepared.load(Ordering::SeqCst) == i
            });
            let mut st = ctx.state.lock().unwrap();
            for (_, sess) in st.sessions.drain() {
                let _ = sess.shutdown_stream.shutdown(Shutdown::Both);
            }
        }
        {
            let st = ctx.state.lock().unwrap();
            assert_eq!(st.inbound_count(), 0);
            assert_eq!(st.session_readers.len(), cap);
            assert!(!st.can_accept_inbound(lo));
        }
        // A further connection is closed without starting a reader.
        let mut refused = TcpStream::connect(addr).unwrap();
        refused
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        assert!(read_frame_with_magic(&mut refused, ctx.p2p_magic).is_err());
        assert_eq!(ctx.state.lock().unwrap().session_readers.len(), cap);

        // Once the readers finish, their slots free up and new peers are accepted again.
        drop(pow);
        wait_until("blocked readers to exit", || {
            ctx.state.lock().unwrap().session_readers.is_empty()
        });
        let _peer = connect_fake_peer(&ctx, addr);
        assert_eq!(ctx.connected_peer_count(), 1);
        ctx.shutdown();
    }

    #[test]
    fn outbound_slot_is_held_until_reader_thread_exits() {
        let headers = mined_devnet_headers(1);
        let ctx = devnet_ctx(None);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let genesis = ctx.chain.lock().unwrap().genesis_hash();
        let dial = || {
            let stream = TcpStream::connect(addr).unwrap();
            let (remote, _) = listener.accept().unwrap();
            let res = register_session(
                Arc::clone(&ctx),
                stream,
                addr,
                PeerDirection::Outbound,
                None,
                Vec::new(),
            );
            (res, remote)
        };

        let pow = ctx.p2p_pow.lock().unwrap();
        for i in 1..=MAX_OUTBOUND {
            let (res, mut remote) = dial();
            let sid = res.unwrap();
            let hello = encode_hello(0, genesis, "");
            write_frame_with_magic(&mut remote, ctx.p2p_magic, MSG_HELLO, &hello).unwrap();
            let payload = encode_headers(&headers);
            write_frame_with_magic(&mut remote, ctx.p2p_magic, MSG_HEADERS, &payload).unwrap();
            wait_until("reader to block on PoW", || {
                ctx.header_batches_prepared.load(Ordering::SeqCst) == i
            });
            let sess = ctx.state.lock().unwrap().sessions.remove(&sid).unwrap();
            let _ = sess.shutdown_stream.shutdown(Shutdown::Both);
        }
        assert_eq!(ctx.state.lock().unwrap().outbound_count(), 0);
        assert!(!ctx.can_add_outbound_ip(addr.ip()));
        assert!(dial().0.is_err(), "redial must wait for a reader to exit");
        assert_eq!(
            ctx.state.lock().unwrap().session_readers.len(),
            MAX_OUTBOUND
        );

        drop(pow);
        wait_until("blocked readers to exit", || {
            ctx.state.lock().unwrap().session_readers.is_empty()
        });
        assert!(dial().0.is_ok());
        ctx.shutdown();
    }

    #[test]
    fn draining_inbound_readers_count_toward_per_ip_limit() {
        // (filled bucket, another address in that bucket, address in a different bucket)
        let cases = [
            ("203.0.113.44", "203.0.113.44", "203.0.113.45"),
            ("2001:db8:1:2::1", "2001:db8:1:2::ffff", "2001:db8:1:3::1"),
        ];
        for (ip, same_bucket, other_bucket) in cases {
            let [ip, same_bucket, other_bucket]: [IpAddr; 3] =
                [ip, same_bucket, other_bucket].map(|a| a.parse().unwrap());
            let ctx = devnet_ctx(None);
            let mut st = ctx.state.lock().unwrap();

            // Outbound readers never use up inbound per-IP slots.
            st.session_readers
                .insert(100, (PeerDirection::Outbound, ip));
            // Readers with no `sessions` entry: the session was dropped, the thread still runs.
            for id in 1..=MAX_INBOUND_PER_IP as u64 {
                assert!(st.can_accept_inbound(same_bucket), "reader {id} for {ip}");
                st.session_readers.insert(id, (PeerDirection::Inbound, ip));
            }
            assert_eq!(st.inbound_count(), 0);
            assert!(!st.inbound_per_ip_ok(same_bucket));
            assert!(!st.can_accept_inbound(same_bucket));
            assert!(st.can_accept_inbound(other_bucket));

            // One reader exiting frees exactly one slot.
            st.session_readers.remove(&1);
            assert!(st.can_accept_inbound(same_bucket));
        }
    }

    #[test]
    fn partly_cached_chunk_hashes_only_new_headers_and_refreshes_cached_ones() {
        let headers = mined_devnet_headers(3);
        let ctx = devnet_ctx(None);
        let prepared = {
            let chain = ctx.chain.lock().unwrap();
            chain.prepare_headers_batch(&headers).prepared
        };
        let mut pow = ctx.p2p_pow.lock().unwrap();
        let worker = {
            let (ctx, headers) = (Arc::clone(&ctx), headers.clone());
            thread::spawn(move || ctx.add_headers_batch_validated(&headers))
        };
        wait_until("phase 1", || {
            ctx.header_batches_prepared.load(Ordering::SeqCst) == 1
        });
        // The first header is now both cached and committed, and the other two are neither.
        assert!(pow.verify_prepared(&prepared[0]).unwrap());
        let first_key = (prepared[0].seed, prepared[0].entry.hash);
        let first_use = pow.verified.last_use[&first_key];
        ctx.chain
            .lock()
            .unwrap()
            .commit_headers_batch(vec![prepared[0].clone()])
            .unwrap();
        pow.computed.clear();
        drop(pow);

        let (inserted, _, _, err) = worker.join().unwrap();
        assert!(err.is_none());
        assert_eq!(inserted, 2);
        let pow = ctx.p2p_pow.lock().unwrap();
        assert_eq!(
            pow.computed,
            vec![headers[1].block_hash(), headers[2].block_hash()]
        );
        assert!(pow.verified.last_use[&first_key] > first_use);
    }

    #[test]
    fn low_work_side_branch_rejects_before_randomx_pow() {
        let ctx = devnet_ctx(None);
        let mut pow = RandomXEngine::new();
        let miner = [0x44u8; 32];
        let mut fork_parent_hash = [0u8; 32];
        let mut fork_parent_ts = 0u64;
        let mut expected_child_bits = 0u32;
        let (genesis_hash, genesis_ts, genesis_child_bits) = {
            let mut chain = ctx.chain.lock().unwrap();
            let g_hash = chain.tip_hash();
            let genesis_hdr = chain.get_header(&g_hash).unwrap();
            let g_child_bits = next_target_bits(&chain.params, std::slice::from_ref(&genesis_hdr));
            for h in 1..=10 {
                let (blk, _, _) = chain.mine_one_block(miner, &mut pow).unwrap();
                if h == 1 {
                    fork_parent_hash = blk.header.block_hash();
                    fork_parent_ts = blk.header.timestamp;
                    expected_child_bits =
                        next_target_bits(&chain.params, &[genesis_hdr.clone(), blk.header.clone()]);
                }
            }
            (g_hash, genesis_hdr.timestamp, g_child_bits)
        };

        // 1. Unmined 86-byte side-branch block off genesis (fork_depth = 10 > 6): MUST reject in
        //    O(1) with ZERO `find_reorg_path` scans and ZERO RandomX PoW invocations.
        let genesis_fork_block = Block {
            header: BlockHeader {
                version: BLOCK_VERSION,
                prev_hash: genesis_hash,
                merkle_root: [0x88u8; 32],
                timestamp: genesis_ts + 1,
                target_bits: genesis_child_bits,
                nonce: 0,
            },
            transactions: Vec::new(),
        };
        ctx.p2p_pow.lock().unwrap().computed.clear();
        ctx.chain
            .lock()
            .unwrap()
            .find_reorg_path_calls
            .store(0, Ordering::SeqCst);
        let err_gen = ctx
            .add_block_raw(genesis_fork_block)
            .expect_err("deep genesis low-work side branch must be rejected");
        assert!(
            matches!(err_gen, ChainError::LowWorkSideBranch { fork_depth: 10 }),
            "expected LowWorkSideBranch(10) before PoW/reorg scan, got: {err_gen:?}"
        );
        assert!(
            ctx.p2p_pow.lock().unwrap().computed.is_empty(),
            "LowWorkSideBranch must NEVER run RandomX PoW"
        );
        assert_eq!(
            ctx.chain
                .lock()
                .unwrap()
                .find_reorg_path_calls
                .load(Ordering::SeqCst),
            0,
            "LowWorkSideBranch must NEVER call O(height) find_reorg_path"
        );

        // 2. Unmined side-branch block off height 1 (fork_depth = 9 > 6): also ZERO PoW and ZERO
        //    `find_reorg_path` scans.
        let side_block = Block {
            header: BlockHeader {
                version: BLOCK_VERSION,
                prev_hash: fork_parent_hash,
                merkle_root: [0x99u8; 32],
                timestamp: fork_parent_ts + 1,
                target_bits: expected_child_bits,
                nonce: 0,
            },
            transactions: Vec::new(),
        };

        ctx.p2p_pow.lock().unwrap().computed.clear();
        let err = ctx
            .add_block_raw(side_block)
            .expect_err("deep low-work side branch must be rejected");
        assert!(
            matches!(err, ChainError::LowWorkSideBranch { fork_depth: 9 }),
            "expected LowWorkSideBranch(9) before PoW check, got: {err:?}"
        );
        assert!(
            ctx.p2p_pow.lock().unwrap().computed.is_empty(),
            "LowWorkSideBranch must NEVER run RandomX PoW"
        );
        assert_eq!(
            ctx.chain
                .lock()
                .unwrap()
                .find_reorg_path_calls
                .load(Ordering::SeqCst),
            0,
            "LowWorkSideBranch must NEVER call O(height) find_reorg_path"
        );
    }

    #[test]
    fn unsolicited_duplicate_block_cannot_spoof_ibd_progress_or_bypass_body_check() {
        let ctx = devnet_ctx(None);
        let mut pow = RandomXEngine::new();
        let miner = [0x55u8; 32];
        let (tip_hash, real_block) = {
            let mut chain = ctx.chain.lock().unwrap();
            let _ = chain.mine_one_block(miner, &mut pow).unwrap();
            let (blk, _, _) = chain.mine_one_block(miner, &mut pow).unwrap();
            let h2 = blk.header.block_hash();
            (h2, blk)
        };

        let remote_ip: IpAddr = "198.51.100.77".parse().unwrap();
        let session_id = 42u64;
        let (_listener, peer_stream) = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            let c = TcpStream::connect(addr).unwrap();
            (l, c)
        };
        let (tx, _rx) = mpsc::sync_channel(16);
        {
            let mut st = ctx.state.lock().unwrap();
            st.sessions.insert(
                session_id,
                PeerSession {
                    id: session_id,
                    remote_addr: SocketAddr::new(remote_ip, 18333),
                    dial_addr: None,
                    advertised_addr: None,
                    hello_received: true,
                    peers_received: 0,
                    direction: PeerDirection::Inbound,
                    is_dns_seed: false,
                    served_peers: false,
                    last_sync_served: None,
                    tx,
                    queued_frames: Arc::new(AtomicUsize::new(0)),
                    queued_bytes: Arc::new(AtomicUsize::new(0)),
                    global_queued_bytes: Arc::new(AtomicUsize::new(0)),
                    get_block_window: (Instant::now(), 0),
                    get_block_bytes_window: (Instant::now(), 0),
                    recent_served_blocks: HashMap::new(),
                    unsolicited_block_window: (Instant::now(), 0),
                    get_headers_window: (Instant::now(), 0),
                    get_peers_window: (Instant::now(), 0),
                    headers_window: (Instant::now(), 0),
                    tx_window: (Instant::now(), 0),
                    peers_window: (Instant::now(), 0),
                    tx_reject_replay_window: (Instant::now(), 0),
                    ping_pong_window: (Instant::now(), 0),
                    pre_hello_ping_pong_count: 0,
                    shutdown_stream: peer_stream,
                    claimed_height: 0,
                    verified_height: 0,
                    best_hash: [0u8; 32],
                    connected_at: Instant::now(),
                    last_seen: Instant::now(),
                    pending_ping: None,
                    last_rtt_ms: None,
                    inflight_blocks: HashMap::new(),
                    inflight_timeouts: 0,
                    consecutive_inflight_timeouts: 2,
                    blocks_delivered: 0,
                },
            );
        }

        // 1. Unsolicited valid duplicate block (`was_inflight == false`) MUST NOT increment
        //    `blocks_delivered`, reset `consecutive_inflight_timeouts`, or spoof `verified_height`.
        handle_frame(
            &ctx,
            session_id,
            remote_ip,
            MSG_BLOCK,
            real_block.to_bytes(),
        );
        {
            let mut st = ctx.state.lock().unwrap();
            let sess = st.sessions.get(&session_id).unwrap();
            assert_eq!(sess.blocks_delivered, 0);
            assert_eq!(sess.consecutive_inflight_timeouts, 2);
            assert_eq!(sess.verified_height, 0);
            assert!(!st.is_banned(remote_ip));
        }

        // 2. Unsolicited bogus 86-byte empty-txs duplicate block MUST incur `SCORE_INVALID_BLOCK`
        //    (banning and disconnecting the peer immediately) and MUST NOT credit IBD progress.
        let bogus_dup = Block {
            header: real_block.header.clone(),
            transactions: Vec::new(),
        };
        assert_eq!(bogus_dup.header.block_hash(), tip_hash);
        handle_frame(&ctx, session_id, remote_ip, MSG_BLOCK, bogus_dup.to_bytes());
        {
            let mut st = ctx.state.lock().unwrap();
            assert!(
                st.is_banned(remote_ip),
                "bogus empty-tx duplicate block must ban peer immediately"
            );
            assert!(
                !st.sessions.contains_key(&session_id),
                "banned peer session must be disconnected"
            );
        }
    }

    fn make_test_session(
        ctx: &Arc<NodeContext>,
        id: u64,
        remote_addr: SocketAddr,
        direction: PeerDirection,
        hello_received: bool,
    ) -> (PeerSession, mpsc::Receiver<QueuedFrame>, TcpListener) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stream = TcpStream::connect(addr).unwrap();
        let _accepted = listener.accept().unwrap();
        let (tx, rx) = mpsc::sync_channel::<QueuedFrame>(PEER_SEND_QUEUE_CAP);
        let now = Instant::now();
        let sess = PeerSession {
            id,
            remote_addr,
            dial_addr: (direction == PeerDirection::Outbound).then(|| remote_addr.to_string()),
            advertised_addr: None,
            hello_received,
            peers_received: 0,
            direction,
            is_dns_seed: false,
            served_peers: false,
            last_sync_served: None,
            tx,
            queued_frames: Arc::new(AtomicUsize::new(0)),
            queued_bytes: Arc::new(AtomicUsize::new(0)),
            global_queued_bytes: Arc::clone(&ctx.global_queued_bytes),
            get_block_window: (now, 0),
            get_block_bytes_window: (now, 0),
            recent_served_blocks: HashMap::new(),
            unsolicited_block_window: (now, 0),
            get_headers_window: (now, 0),
            get_peers_window: (now, 0),
            peers_window: (now, 0),
            headers_window: (now, 0),
            tx_window: (now, 0),
            tx_reject_replay_window: (now, 0),
            ping_pong_window: (now, 0),
            pre_hello_ping_pong_count: 0,
            shutdown_stream: stream,
            claimed_height: 0,
            verified_height: 0,
            best_hash: [0u8; 32],
            connected_at: now,
            last_seen: now,
            pending_ping: None,
            last_rtt_ms: None,
            inflight_blocks: HashMap::new(),
            inflight_timeouts: 0,
            consecutive_inflight_timeouts: 0,
            blocks_delivered: 0,
        };
        (sess, rx, listener)
    }

    #[test]
    fn h1_msg_peers_rate_limit_o1_subnet_index_and_full_bucket_budget_consumption() {
        let params = NetworkParams::for_network(Network::Mainnet);
        let ctx = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );

        let remote_ip: IpAddr = "203.0.113.5".parse().unwrap();
        let (sess, _rx, _l) = make_test_session(
            &ctx,
            10,
            SocketAddr::new(remote_ip, 18333),
            PeerDirection::Inbound,
            true,
        );
        {
            let mut st = ctx.state.lock().unwrap();
            st.sessions.insert(10, sess);
            // Fill 198.51.0.0/16 bucket to capacity with healthy (non-evictable) entries.
            for i in 1u8..=(MAX_KNOWN_ADDRS_PER_SUBNET as u8) {
                assert!(st.add_known_addr(format!("198.51.1.{i}:18333"), false));
            }
            let sub = peer_subnet_key("198.51.1.1".parse().unwrap()).unwrap();
            assert_eq!(
                st.known_addrs_by_subnet.get(&sub).map(HashSet::len),
                Some(MAX_KNOWN_ADDRS_PER_SUBNET)
            );
            // Promoting an entry to seed removes it from the non-seed subnet index.
            assert!(!st.add_known_addr("198.51.1.1:18333".into(), true));
            assert_eq!(
                st.known_addrs_by_subnet.get(&sub).map(HashSet::len),
                Some(MAX_KNOWN_ADDRS_PER_SUBNET - 1)
            );
            // Refill to full non-seed capacity.
            assert!(st.add_known_addr("198.51.1.99:18333".into(), false));
            assert_eq!(
                st.known_addrs_by_subnet.get(&sub).map(HashSet::len),
                Some(MAX_KNOWN_ADDRS_PER_SUBNET)
            );
        }

        // Send 3 frames of 64 unknown addresses in the full 198.51.0.0/16 bucket.
        // Even though 0 are inserted, unknown attempts MUST consume `peers_received` up to cap.
        for batch in 2u8..=4u8 {
            let addrs: Vec<String> = (1u8..=64u8)
                .map(|i| format!("198.51.{batch}.{i}:18333"))
                .collect();
            handle_frame(&ctx, 10, remote_ip, MSG_PEERS, encode_peers(&addrs));
        }
        {
            let st = ctx.state.lock().unwrap();
            assert_eq!(
                st.sessions.get(&10).unwrap().peers_received,
                MAX_PEERS_RECV_PER_SESSION
            );
        }

        // Verify per-window `allow_peers()` caps frames at MAX_PEERS_PER_WINDOW.
        let (mut s2, _rx2, _l2) = make_test_session(
            &ctx,
            11,
            SocketAddr::new(remote_ip, 18334),
            PeerDirection::Inbound,
            true,
        );
        for _ in 0..MAX_PEERS_PER_WINDOW {
            assert!(s2.allow_peers());
        }
        assert!(!s2.allow_peers());
        s2.peers_window.0 = Instant::now() - RATE_LIMIT_WINDOW;
        assert!(s2.allow_peers());
    }

    #[test]
    fn h2_tx_reject_cache_blocks_replay_and_penalizes_abuse_while_tip_flushes() {
        assert!(is_malicious_tx_error(
            "insufficient input value: inputs 100 < outputs 200"
        ));
        assert!(!is_malicious_tx_error(
            "missing or already-spent UTXO OutPoint { height: 99, tx_index: 0, out_index: 0 }"
        ));

        let ctx = devnet_ctx(None);
        let remote_ip: IpAddr = "198.51.100.88".parse().unwrap();
        let (sess, _rx, _l) = make_test_session(
            &ctx,
            20,
            SocketAddr::new(remote_ip, 18333),
            PeerDirection::Inbound,
            true,
        );
        ctx.state.lock().unwrap().sessions.insert(20, sess);

        // Construct a structurally valid tx spending a nonexistent UTXO (benign first failure).
        let bogus_tx = Transaction {
            coinbase_height: None,
            inputs: vec![crate::types::OutPoint {
                height: 999,
                tx_index: 0,
                out_index: 0,
            }],
            outputs: vec![crate::types::Output {
                amount: 10_000,
                addr_version: crate::params::ADDR_VERSION_SQISIGN_L1,
                addr_hash: [0x33; 32],
            }],
            auth: vec![crate::types::TxAuth::single_sig([0x11; 83], [0x22; 176])],
        };
        let raw = bogus_tx.to_bytes();
        let reject_key = blake3_domain(b"scruple-p2p-reject-tx", &bogus_tx.wtxid());

        // 1) Missing-UTXO tx: cached in `recent_tx_rejects` for O(1) short-circuiting before
        //    `ctx.chain.lock()`, but never bans an honest peer on benign race replays.
        handle_frame(&ctx, 20, remote_ip, MSG_TX_FLUFF, raw.clone());
        assert_eq!(ctx.misbehavior_score(remote_ip), 0);
        assert!(ctx
            .state
            .lock()
            .unwrap()
            .recent_tx_rejects
            .contains(&reject_key, Instant::now()));
        for _ in 0..(MAX_REJECTED_TX_REPLAYS_PER_WINDOW + 10) {
            handle_frame(&ctx, 20, remote_ip, MSG_TX_FLUFF, raw.clone());
        }
        assert_eq!(ctx.misbehavior_score(remote_ip), 0);
        assert!(!ctx.is_banned(remote_ip));

        // 2) Policy/fee/non-standard rejection (`FeeTooLow`): first delivery + up to
        //    `MAX_REJECTED_TX_REPLAYS_PER_WINDOW` replays incur 0 penalty; sustained replay abuse
        //    incurs `SCORE_TX_REJECT_REPLAY` and bans the peer.
        let mut policy_tx = bogus_tx.clone();
        policy_tx.outputs[0].amount = 1_000; // distinct wtxid
        let policy_raw = policy_tx.to_bytes();
        let policy_key = blake3_domain(b"scruple-p2p-reject-tx", &policy_tx.wtxid());
        record_tx_rejection(
            &ctx,
            policy_key,
            &ChainError::FeeTooLow {
                fee: 10,
                min_fee: 1_000,
                size: policy_raw.len(),
            },
        );
        for _ in 0..MAX_REJECTED_TX_REPLAYS_PER_WINDOW {
            handle_frame(&ctx, 20, remote_ip, MSG_TX_FLUFF, policy_raw.clone());
        }
        assert_eq!(ctx.misbehavior_score(remote_ip), 0);
        assert!(!ctx.is_banned(remote_ip));
        for _ in 0..5 {
            handle_frame(&ctx, 20, remote_ip, MSG_TX_FLUFF, policy_raw.clone());
        }
        assert!(
            ctx.is_banned(remote_ip),
            "sustained replay of cached policy/fee-rejected tx must ban peer"
        );

        // Tip advancement (`finish_block_dandelion`) flushes the reject cache cleanly.
        ctx.finish_block_dandelion(&[], &[]);
        assert!(!ctx
            .state
            .lock()
            .unwrap()
            .recent_tx_rejects
            .contains(&reject_key, Instant::now()));
        assert!(!ctx
            .state
            .lock()
            .unwrap()
            .recent_tx_rejects
            .contains(&policy_key, Instant::now()));
    }

    #[test]
    fn m1_msg_block_rate_limits_unsolicited_before_full_decode_and_chain_lock() {
        let ctx = devnet_ctx(None);
        let remote_ip: IpAddr = "198.51.100.91".parse().unwrap();
        let (mut sess, _rx, _l) = make_test_session(
            &ctx,
            30,
            SocketAddr::new(remote_ip, 18333),
            PeerDirection::Inbound,
            true,
        );
        // Exhaust the unsolicited block window upfront.
        sess.unsolicited_block_window = (Instant::now(), MAX_UNSOLICITED_BLOCKS_PER_WINDOW);
        ctx.state.lock().unwrap().sessions.insert(30, sess);

        // Valid 85-byte header + malformed/corrupted body bytes (would trigger SCORE_MALFORMED_PAYLOAD
        // if `Block::from_bytes` were called).
        let hdr = BlockHeader {
            version: BLOCK_VERSION,
            prev_hash: [0xaa; 32],
            merkle_root: [0xbb; 32],
            timestamp: 1_700_000_000,
            target_bits: 0x207f_ffff,
            nonce: 42,
        };
        let mut corrupt_block_payload = hdr.to_bytes().to_vec();
        corrupt_block_payload.extend_from_slice(&[0xff, 0xff, 0xff, 0x01]); // corrupt body

        // Unsolicited + over-budget: MUST return after 85-byte header check WITHOUT decoding body.
        handle_frame(
            &ctx,
            30,
            remote_ip,
            MSG_BLOCK,
            corrupt_block_payload.clone(),
        );
        assert_eq!(
            ctx.misbehavior_score(remote_ip),
            0,
            "rate-limited unsolicited block must skip full Block::from_bytes decode"
        );

        // Solicited (`inflight_blocks` contains block_hash): MUST bypass unsolicited limit,
        // decode body, and penalize malformed body!
        ctx.state
            .lock()
            .unwrap()
            .sessions
            .get_mut(&30)
            .unwrap()
            .inflight_blocks
            .insert(hdr.block_hash(), Instant::now());
        handle_frame(&ctx, 30, remote_ip, MSG_BLOCK, corrupt_block_payload);
        assert_eq!(ctx.misbehavior_score(remote_ip), SCORE_MALFORMED_PAYLOAD);

        // Truncated payload (< 85 bytes) immediately incurs SCORE_MALFORMED_PAYLOAD.
        handle_frame(&ctx, 30, remote_ip, MSG_BLOCK, vec![0u8; 40]);
        assert!(ctx.is_banned(remote_ip));
    }

    #[test]
    fn m2_global_send_queue_bound_and_inflight_raii_release() {
        let ctx = devnet_ctx(None);
        let (sess, rx, _l) = make_test_session(
            &ctx,
            40,
            "198.51.100.40:18333".parse().unwrap(),
            PeerDirection::Outbound,
            true,
        );

        // Simulate other peers holding global_queued_bytes right near MAX_GLOBAL_QUEUED_BYTES.
        let baseline = MAX_GLOBAL_QUEUED_BYTES - 1_024;
        ctx.global_queued_bytes.store(baseline, Ordering::Release);

        assert_eq!(sess.remaining_send_capacity_bytes(), 1_024);
        assert!(!sess.has_send_capacity_for(2_048));
        assert!(sess.has_send_capacity_for(512));

        // Non-control frame exceeding global cap MUST fail even though peer's own queue is empty.
        assert!(matches!(
            sess.try_send_checked(MSG_BLOCK, vec![0xaa; 2_048]),
            Err(TrySendError::Full(_))
        ));
        assert_eq!(sess.queued_bytes.load(Ordering::Acquire), 0);
        assert_eq!(ctx.global_queued_bytes(), baseline);

        // Frame fitting in remaining global headroom succeeds and updates both counters.
        assert!(sess.try_send_checked(MSG_TX_FLUFF, vec![0xbb; 512]).is_ok());
        assert_eq!(sess.queued_bytes.load(Ordering::Acquire), 512);
        assert_eq!(ctx.global_queued_bytes(), baseline + 512);

        // Control frame (MSG_PING) still succeeds past global data budget.
        assert!(sess.try_send_checked(MSG_PING, vec![1u8; 8]).is_ok());
        assert_eq!(ctx.global_queued_bytes(), baseline + 520);

        // Receiving frame from channel keeps bytes accounted while in-flight; dropping releases.
        let in_flight = rx.try_recv().unwrap();
        assert_eq!(in_flight.0, MSG_TX_FLUFF);
        assert_eq!(sess.queued_bytes.load(Ordering::Acquire), 520);
        assert_eq!(ctx.global_queued_bytes(), baseline + 520);
        drop(in_flight);
        assert_eq!(sess.queued_bytes.load(Ordering::Acquire), 8);
        assert_eq!(ctx.global_queued_bytes(), baseline + 8);

        // Dropping the remaining receiver cleans up undelivered frames with zero counter leaks.
        drop(rx);
        assert_eq!(sess.queued_frames.load(Ordering::Acquire), 0);
        assert_eq!(sess.queued_bytes.load(Ordering::Acquire), 0);
        assert_eq!(ctx.global_queued_bytes(), baseline);
    }

    #[test]
    fn m3_dandelion_stem_pool_byte_cap_and_oldest_eviction_preserves_local_stem() {
        let ctx = devnet_ctx(None);
        ctx.set_dandelion_config(DandelionConfig {
            epoch_duration: Duration::from_secs(600),
            embargo_duration: Duration::from_secs(60),
            stem_probability: 1.0,
        });
        let (s1, rx1, _l1) = make_test_session(
            &ctx,
            50,
            "127.0.0.1:28501".parse().unwrap(),
            PeerDirection::Outbound,
            true,
        );
        let (s2, rx2, _l2) = make_test_session(
            &ctx,
            51,
            "127.0.0.1:28502".parse().unwrap(),
            PeerDirection::Outbound,
            true,
        );
        {
            let mut st = ctx.state.lock().unwrap();
            st.sessions.insert(50, s1);
            st.sessions.insert(51, s2);
        }

        // Build ~70 KB transactions so ~120 of them exceed MAX_STEM_POOL_BYTES (8 MiB) while
        // staying well below MAX_STEM_POOL (1,024).
        let make_big_tx = |idx: u64| -> Transaction {
            let mut outputs = Vec::with_capacity(2_000);
            for j in 0u32..2_000 {
                let mut h = [0u8; 32];
                h[0..8].copy_from_slice(&idx.to_le_bytes());
                h[8..12].copy_from_slice(&j.to_le_bytes());
                outputs.push(crate::types::Output {
                    amount: 5_000,
                    addr_version: crate::params::ADDR_VERSION_SQISIGN_L1,
                    addr_hash: h,
                });
            }
            Transaction {
                coinbase_height: Some(idx + 1),
                inputs: vec![],
                outputs,
                auth: vec![],
            }
        };

        let sample_size = make_big_tx(0).to_bytes().len();
        assert!(sample_size > 60_000 && sample_size < 100_000);
        let count_to_overflow = (MAX_STEM_POOL_BYTES / sample_size) + 5;
        assert!(count_to_overflow < MAX_STEM_POOL);

        let mut first_txid = [0u8; 32];
        let mut last_txid = [0u8; 32];
        for i in 0..(count_to_overflow as u64) {
            let tx = make_big_tx(i);
            let txid = tx.txid();
            if i == 0 {
                first_txid = txid;
            }
            last_txid = txid;
            ctx.relay_tx(&tx, true);
            assert!(
                ctx.dandelion_stem_pool_bytes() <= MAX_STEM_POOL_BYTES,
                "stem_pool_bytes {} exceeded cap {MAX_STEM_POOL_BYTES}",
                ctx.dandelion_stem_pool_bytes()
            );
            // Drain test channels so mock receivers never fill up during burst.
            while rx1.try_recv().is_ok() {}
            while rx2.try_recv().is_ok() {}
        }

        // Oldest entry was evicted and fluffed; newest locally originated tx retained stem privacy!
        assert!(
            ctx.dandelion_is_fluffed(&first_txid),
            "oldest stem entry must be evicted and fluffed when byte cap is reached"
        );
        assert!(
            !ctx.dandelion_is_fluffed(&last_txid),
            "newest local tx must still receive Dandelion stem privacy instead of immediate fluff"
        );
        assert!(ctx
            .state
            .lock()
            .unwrap()
            .dandelion
            .stem_pool
            .contains_key(&last_txid));

        // Pruning all remaining stem entries returns `dandelion_stem_pool_bytes()` to exact 0.
        let remaining: Vec<Hash32> = ctx
            .state
            .lock()
            .unwrap()
            .dandelion
            .stem_pool
            .keys()
            .copied()
            .collect();
        ctx.finish_block_dandelion(&remaining, &[]);
        assert_eq!(ctx.dandelion_stem_pool_len(), 0);
        assert_eq!(ctx.dandelion_stem_pool_bytes(), 0);
    }

    #[test]
    fn m10_session_cleanup_guard_runs_on_unwind_and_clears_session_state() {
        let ctx = devnet_ctx(None);
        let remote: SocketAddr = "198.51.100.60:18333".parse().unwrap();
        let (sess, _rx, _l) =
            make_test_session(&ctx, 60, remote, PeerDirection::Outbound, false);
        let ping_nonce = 0x1122_3344_5566_7788u64;
        {
            let mut st = ctx.state.lock().unwrap();
            st.add_known_addr(remote.to_string(), false);
            st.sessions.insert(60, sess);
            st.set_session_pending_ping(60, ping_nonce, Instant::now());
            st.session_readers
                .insert(60, (PeerDirection::Outbound, remote.ip()));
        }

        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _reader_slot = ReaderSlot {
                ctx: Arc::clone(&ctx),
                session_id: 60,
            };
            let _cleanup_guard = SessionCleanupGuard {
                ctx: Arc::clone(&ctx),
                session_id: 60,
            };
            panic!("simulated reader panic");
        }));
        assert!(panicked.is_err());

        let st = ctx.state.lock().unwrap();
        assert!(
            !st.sessions.contains_key(&60),
            "SessionCleanupGuard must remove session on unwind"
        );
        assert!(
            !st.session_readers.contains_key(&60),
            "ReaderSlot must release reader slot on unwind"
        );
        assert!(
            !st.outbound_ping_nonces.contains_key(&ping_nonce),
            "outbound_ping_nonces must be cleaned up on unwind"
        );
        assert_eq!(
            st.known_addrs[&remote.to_string()].failures,
            1,
            "note_outbound_disconnect must record handshake rejection backoff on unwind"
        );
    }

    #[test]
    fn l10_add_peer_rejects_port_zero_and_bounds_dns_resolution_timeout() {
        let ctx = devnet_ctx(None);
        for bad in ["", "127.0.0.1:0", "[::1]:0", "example.com:0", "no-port-here"] {
            assert!(
                ctx.add_peer(bad).is_err(),
                "add_peer must reject invalid peer address {bad:?}"
            );
        }

        // Fast-path numeric literal succeeds without DNS thread.
        let sock =
            resolve_first_addr_timeout("127.0.0.1:18333", Duration::from_millis(10)).unwrap();
        assert_eq!(sock, "127.0.0.1:18333".parse::<SocketAddr>().unwrap());

        // Invalid hostname returns Err promptly within bounded timeout.
        let start = Instant::now();
        let res = resolve_first_addr_timeout(
            "scruple-nonexistent-audit-test.invalid:18333",
            Duration::from_millis(250),
        );
        assert!(res.is_err());
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "bounded DNS timeout must not hang"
        );
    }

    #[test]
    fn l12_ipv6_routability_rejects_nat64_ipv4_compat_teredo_6to4_orchidv2() {
        for blocked in [
            // Well-known NAT64 64:ff9b::/96 (RFC 6052)
            "64:ff9b::127.0.0.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b::198.51.100.1",
            // Deprecated IPv4-compatible ::/96 (RFC 4291)
            "::127.0.0.1",
            "::10.0.0.1",
            "::192.168.1.1",
            "::198.51.100.1",
            // Teredo 2001::/32 (RFC 4380)
            "2001::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            // 6to4 2002::/16 (RFC 3056)
            "2002:7f00:1::1",
            "2002:c0a8:101::1",
            // ORCHID / ORCHIDv2 2001:10::/28 & 2001:20::/28
            "2001:10::1",
            "2001:20::1",
            "2001:2f::ffff",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                !is_globally_routable_ip(ip),
                "expected IPv6 {blocked} to be rejected as non-globally-routable"
            );
        }

        for allowed in ["2606:4700::1", "2001:4860:4860::8888", "2001:db8::42"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                is_globally_routable_ip(ip),
                "expected global IPv6 {allowed} to remain accepted"
            );
        }
    }

    #[test]
    fn l15_ping_pong_rate_limit_pre_hello_cap_and_o1_outbound_nonce_index() {
        let ctx = devnet_ctx(None);
        let remote_ip: IpAddr = "198.51.100.70".parse().unwrap();
        let (sess, rx, _l) = make_test_session(
            &ctx,
            70,
            SocketAddr::new(remote_ip, 18333),
            PeerDirection::Inbound,
            false,
        );
        ctx.state.lock().unwrap().sessions.insert(70, sess);

        // 1. Pre-HELLO PING allowed up to MAX_PRE_HELLO_PING_PONG (4) with 0 penalty.
        for i in 1u64..=(MAX_PRE_HELLO_PING_PONG as u64) {
            handle_frame(&ctx, 70, remote_ip, MSG_PING, i.to_le_bytes().to_vec());
            let pong = rx.try_recv().unwrap();
            assert_eq!(pong.0, MSG_PONG);
            assert_eq!(pong.1, i.to_le_bytes());
        }
        assert_eq!(ctx.misbehavior_score(remote_ip), 0);

        // Excess pre-HELLO PING/PONG frames get NO reply and incur SCORE_PRE_HELLO_MSG -> ban.
        for i in 100u64..104u64 {
            handle_frame(&ctx, 70, remote_ip, MSG_PING, i.to_le_bytes().to_vec());
            assert!(rx.try_recv().is_err());
        }
        assert!(
            ctx.is_banned(remote_ip),
            "excess pre-HELLO PING spam must ban unauthenticated peer"
        );

        // 2. Post-HELLO PING rate limit caps replies at MAX_PING_PONG_PER_WINDOW per window.
        let ip2: IpAddr = "198.51.100.71".parse().unwrap();
        let (sess2, rx2, _l2) = make_test_session(
            &ctx,
            71,
            SocketAddr::new(ip2, 18333),
            PeerDirection::Inbound,
            true,
        );
        ctx.state.lock().unwrap().sessions.insert(71, sess2);
        for i in 1u64..=(MAX_PING_PONG_PER_WINDOW as u64) {
            handle_frame(&ctx, 71, ip2, MSG_PING, i.to_le_bytes().to_vec());
            assert_eq!(rx2.try_recv().unwrap().0, MSG_PONG);
        }
        // Frame MAX_PING_PONG_PER_WINDOW + 1 is silently dropped (0 ban score, no PONG).
        handle_frame(&ctx, 71, ip2, MSG_PING, 999u64.to_le_bytes().to_vec());
        assert!(rx2.try_recv().is_err());
        assert_eq!(ctx.misbehavior_score(ip2), 0);

        // 3. O(1) outbound_ping_nonces index tracks outbound nonces and cleans up on PONG.
        let out_ip: IpAddr = "203.0.113.72".parse().unwrap();
        let (out_sess, _out_rx, _l3) = make_test_session(
            &ctx,
            72,
            SocketAddr::new(out_ip, 18333),
            PeerDirection::Outbound,
            true,
        );
        let nonce = 0xCAFE_0123_4567_89ABu64;
        {
            let mut st = ctx.state.lock().unwrap();
            st.sessions.insert(72, out_sess);
            st.set_session_pending_ping(72, nonce, Instant::now());
            assert_eq!(st.outbound_ping_nonces.get(&nonce), Some(&72));
        }
        handle_frame(&ctx, 72, out_ip, MSG_PONG, nonce.to_le_bytes().to_vec());
        {
            let st = ctx.state.lock().unwrap();
            assert!(!st.outbound_ping_nonces.contains_key(&nonce));
            assert!(st.sessions.get(&72).unwrap().pending_ping.is_none());
        }
    }

    #[test]
    fn pr63_m3_offline_stem_eviction_queues_pending_fluff_and_flushes_on_connect() {
        let ctx = devnet_ctx(None);
        ctx.set_dandelion_config(DandelionConfig {
            epoch_duration: Duration::from_secs(600),
            embargo_duration: Duration::from_secs(60),
            stem_probability: 1.0,
        });

        // Build ~70 KB transactions so ~120 of them exceed MAX_STEM_POOL_BYTES while offline (0 peers).
        let make_big_tx = |idx: u64| -> Transaction {
            let mut outputs = Vec::with_capacity(2_000);
            for j in 0u32..2_000 {
                let mut h = [0u8; 32];
                h[0..8].copy_from_slice(&idx.to_le_bytes());
                h[8..12].copy_from_slice(&j.to_le_bytes());
                outputs.push(crate::types::Output {
                    amount: 5_000,
                    addr_version: crate::params::ADDR_VERSION_SQISIGN_L1,
                    addr_hash: h,
                });
            }
            Transaction {
                coinbase_height: Some(idx + 10_000),
                inputs: vec![],
                outputs,
                auth: vec![],
            }
        };
        let sample_size = make_big_tx(0).to_bytes().len();
        let count = (MAX_STEM_POOL_BYTES / sample_size) + 3;

        let mut first_txid = [0u8; 32];
        for i in 0..(count as u64) {
            let tx = make_big_tx(i);
            if i == 0 {
                first_txid = tx.txid();
            }
            ctx.relay_tx(&tx, true);
            assert!(ctx.dandelion_stem_pool_bytes() <= MAX_STEM_POOL_BYTES);
            assert!(ctx.state.lock().unwrap().dandelion.pending_fluff_bytes <= MAX_PENDING_FLUFF_BYTES);
        }

        // Offline eviction MUST preserve evicted local txs in `pending_fluff` (not drop them!).
        assert!(
            ctx.dandelion_pending_fluff_len() >= 3,
            "expected offline evicted stem txs in pending_fluff, got {}",
            ctx.dandelion_pending_fluff_len()
        );
        assert!(!ctx.dandelion_is_fluffed(&first_txid));
        // While still offline, tick_dandelion defers without discarding.
        assert_eq!(ctx.tick_dandelion(), 0);
        assert!(ctx.dandelion_pending_fluff_len() >= 3);

        // Once a peer connects, tick_dandelion immediately fluffs the queued evicted txs!
        let (s1, rx1, _l1) = make_test_session(
            &ctx,
            80,
            "127.0.0.1:28580".parse().unwrap(),
            PeerDirection::Outbound,
            true,
        );
        ctx.state.lock().unwrap().sessions.insert(80, s1);
        let fluffed = ctx.tick_dandelion();
        assert!(fluffed >= 3);
        assert_eq!(ctx.dandelion_pending_fluff_len(), 0);
        assert_eq!(ctx.state.lock().unwrap().dandelion.pending_fluff_bytes, 0);
        assert!(ctx.dandelion_is_fluffed(&first_txid));

        let mut sent_fluffs = 0usize;
        while let Ok(frame) = rx1.try_recv() {
            assert_eq!(frame.0, MSG_TX_FLUFF);
            sent_fluffs += 1;
        }
        assert!(sent_fluffs >= 3);
    }

    #[test]
    fn pr63_l10_dns_limiter_per_host_cap_and_timeout_cooldown_prevent_starvation() {
        // 1. Single-flight per-host cap: same host (case-insensitive) cannot occupy > 1 slot,
        //    while an unrelated host can still acquire a slot concurrently.
        let host_a = "pr63-stall-a.invalid".to_string();
        let host_b = "pr63-other-b.invalid".to_string();
        let slot_a = DnsLookupSlot::try_acquire(host_a.clone()).unwrap();
        let dup = DnsLookupSlot::try_acquire(canonical_dns_host_key("PR63-STALL-A.INVALID:18333"));
        assert!(
            dup.is_err(),
            "duplicate concurrent lookup for same hostname must be rejected"
        );
        let slot_b = DnsLookupSlot::try_acquire(host_b).unwrap();
        drop(slot_b);
        drop(slot_a);

        // 2. Timeout cooldown: once a host times out, repeated calls fail instantaneously
        //    without consuming any DNS permit or spawning a resolver thread.
        let cooled_host = "pr63-cooldown-host.invalid".to_string();
        {
            let mut st = dns_limiter().lock().unwrap_or_else(|e| e.into_inner());
            st.record_timeout(cooled_host.clone(), Instant::now());
        }
        let start = Instant::now();
        let err = resolve_first_addr_timeout(
            "pr63-cooldown-host.invalid:18333",
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(
            err.contains("cooldown"),
            "expected cooldown rejection, got: {err}"
        );
        assert!(
            start.elapsed() < Duration::from_millis(100),
            "cooldown rejection must be instantaneous"
        );
        // Clean up test entry from global limiter.
        dns_limiter()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .timeout_cooldowns
            .remove(&cooled_host);
    }

    #[test]
    fn pr63_m10_session_cleanup_guard_survives_poisoned_state_and_chain_locks() {
        let ctx = devnet_ctx(None);
        let remote: SocketAddr = "198.51.100.85:18333".parse().unwrap();
        let (sess, _rx, _l) =
            make_test_session(&ctx, 85, remote, PeerDirection::Outbound, true);
        let ping_nonce = 0xAABB_CCDD_EEFF_0011u64;
        {
            let mut st = ctx.state.lock().unwrap();
            st.sessions.insert(85, sess);
            st.set_session_pending_ping(85, ping_nonce, Instant::now());
            st.session_readers
                .insert(85, (PeerDirection::Outbound, remote.ip()));
        }

        // Intentionally poison BOTH `ctx.state` and `ctx.chain`.
        let c1 = Arc::clone(&ctx);
        let _ = thread::spawn(move || {
            let _g = c1.state.lock().unwrap();
            panic!("poison state");
        })
        .join();
        let c2 = Arc::clone(&ctx);
        let _ = thread::spawn(move || {
            let _g = c2.chain.lock().unwrap();
            panic!("poison chain");
        })
        .join();
        assert!(ctx.state.is_poisoned());
        assert!(ctx.chain.is_poisoned());

        // Dropping `SessionCleanupGuard` + `ReaderSlot` during unwind must recover from
        // poisoning and clean up session state without double-panicking / aborting!
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _reader_slot = ReaderSlot {
                ctx: Arc::clone(&ctx),
                session_id: 85,
            };
            let _cleanup_guard = SessionCleanupGuard {
                ctx: Arc::clone(&ctx),
                session_id: 85,
            };
            panic!("reader unwind with poisoned locks");
        }));
        assert!(res.is_err());

        let st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
        assert!(!st.sessions.contains_key(&85));
        assert!(!st.session_readers.contains_key(&85));
        assert!(!st.outbound_ping_nonces.contains_key(&ping_nonce));
    }

    #[test]
    fn pr63_h2_stale_preverified_is_not_cached_in_reject_cache() {
        let ctx = devnet_ctx(None);
        let key = [0x99u8; 32];
        record_tx_rejection(&ctx, key, &ChainError::StalePreverified);
        assert!(
            !ctx.state
                .lock()
                .unwrap()
                .recent_tx_rejects
                .contains(&key, Instant::now()),
            "retryable StalePreverified must never be inserted into recent_tx_rejects"
        );
    }
}

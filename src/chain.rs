use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use thiserror::Error;

use crate::crypto::{
    blake3_domain, check_signature_hints_fast, validate_public_key_curve, verify_signature,
    CryptoError, Hash32,
};
use crate::params::{
    is_supported_addr_version, NetworkParams, ADDR_VERSION_MULTISIG_SQISIGN_L1,
    ADDR_VERSION_SQISIGN_L1, BLOCK_REWARD, BLOCK_VERSION, CONSENSUS_MIN_OUTPUT,
    DEFAULT_MEMPOOL_TTL_SECS, DUST_FLOOR, LWMA_WINDOW, MAX_BLOCK_SIZE, MAX_FUTURE_BLOCK_TIME,
    MAX_MEMPOOL_BYTES, MAX_MULTISIG_KEYS, MAX_STANDARD_TX_OUTPUTS, MAX_TX_IO, MAX_TX_SIZE,
    MIN_RELAY_FEE_PER_BYTE,
};
use crate::pow::{
    genesis_randomx_seed, next_target_bits, randomx_seed_height, work_from_bits, RandomXEngine,
    RandomXMiner, RandomXMode, U256,
};
use crate::storage::{
    ActiveChainUpdate, BlockCommit, BlockUndo, ChainStore, StorageError, StoredHeaderEntry,
    UtxoReadHandle, UtxoSnapshot, FLAG_BODY_VALIDATED, FLAG_HAS_BODY,
};
pub use crate::storage::{BlockWithPrevouts, ChainReadHandle, ChainTipSnapshot, MIN_PRUNE_KEEP};
use crate::types::{
    rbf_shrink_sighash, Block, BlockHeader, DoubleSpendProof, OutPoint, Output, RbfShrinkProof,
    Transaction, TxAuth, TxBump, Utxo, MAX_RBF_SHRINK_PROOFS,
};

/// Maximum number of headers returned in a single `headers_range` / `get_headers` call.
pub const MAX_HEADERS_RANGE: usize = 2000;

/// Maximum seconds `mine_one_block_to` / `mine_one_block_mt` will wait when `MTP + 1` briefly
/// exceeds `now + MAX_FUTURE_BLOCK_TIME` before failing cleanly with `ChainError::BadTimestamp`.
const MAX_TEMPLATE_TIME_WAIT_SECS: u64 = 5;

/// Upper bound on queued reorg-requeued transactions held for P2P relay drainage.
const MAX_REORG_REQUEUED_TXS: usize = 4_096;

/// Upper bound on queued newly confirmed non-coinbase txids held for Dandelion stem-pool cleanup.
const MAX_CONFIRMED_TXIDS_QUEUE: usize = 16_384;

/// Maximum number of active 0-conf double-spend proofs retained in memory (1 per conflicting OutPoint).
const MAX_DSPROOFS: usize = 4_096;

/// Upper bound on queued newly generated double-spend proofs waiting for P2P broadcast.
const MAX_PENDING_DSPROOFS: usize = 1_024;

/// Maximum number of legitimately superseded FSS-RBF ancestor txids tracked to prevent
/// late-arriving pre-RBF transactions or stale DSProofs from falsely poisoning bumped txs.
const MAX_RBF_SUPERSEDED: usize = 8_192;

/// Bounded cache of rejected non-standard `wtxid`s (cleared on active tip change) so replayed
/// non-standard transactions never re-run off-lock cryptographic verification.
const MAX_REJECTED_NONSTANDARD_WTXIDS: usize = 4_096;

/// Bounded cache of multisig `addr_hash`es proven to contain a non-supersingular cosigner pubkey
/// (cleared on active tip change) so mutated spends of the same UTXO short-circuit in O(1).
const MAX_REJECTED_NONSTANDARD_MULTISIG_ADDRS: usize = 4_096;

/// Maximum number of distinct alternate (`wtxid`) SQIsign witnesses verified for a single
/// already-admitted mempool `txid`. Caps non-SUF-CMA malleation replay (including auxiliary
/// isogeny rerouting) to O(1) verifications per mempool entry.
const MAX_ALT_AUTH_RECHECKS_PER_TX: usize = 2;

/// Maximum fork depth (in active blocks) for eagerly validating/persisting a non-winning
/// competitive side branch (must also have >= 50% of active work since the fork point).
/// Deeper or lower-work side branches are deferred to headers-first until their cumulative
/// work actually exceeds `tip_entry.cum_work`.
const MAX_SHALLOW_SIDE_BRANCH_DEPTH: u64 = 6;

/// Storage and indexing configuration for opening a persistent `ChainState`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ChainConfig {
    /// Optional block pruning: keep only the most recent `N` full blocks (plus genesis).
    pub prune_keep_blocks: Option<u64>,
    /// Maintain a persistent `txid -> (height, tx_index)` index in `redb` (incompatible with pruning).
    pub txindex: bool,
}

/// A decoded transaction input with its resolved previous output when available.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedInput {
    pub outpoint: OutPoint,
    pub prev_output: Option<Output>,
}

/// Detailed transaction lookup result returned by `ChainState::get_tx`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxLookupResult {
    pub tx: Transaction,
    pub in_mempool: bool,
    pub block_height: Option<u64>,
    pub block_hash: Option<Hash32>,
    pub tx_index: Option<u32>,
    pub timestamp: Option<u64>,
    pub confirmations: u64,
    pub bytes: usize,
    pub fee: Option<u64>,
    pub inputs: Vec<ResolvedInput>,
}

#[derive(Debug, Error)]
pub enum ChainError {
    #[error("block already known")]
    DuplicateBlock,
    #[error("unknown parent block")]
    UnknownParent,
    #[error("block exceeds 1 MB hard limit ({0} > {MAX_BLOCK_SIZE})")]
    BlockTooLarge(usize),
    #[error("unsupported block version: {0}")]
    BadVersion(u8),
    #[error("invalid timestamp: {0}")]
    BadTimestamp(String),
    #[error("unexpected target_bits: got 0x{got:08x}, expected 0x{expected:08x}")]
    BadTargetBits { got: u32, expected: u32 },
    #[error("invalid RandomX proof-of-work")]
    InvalidPow,
    #[error("invalid block: {0}")]
    InvalidBlock(String),
    #[error("merkle root mismatch")]
    BadMerkleRoot,
    #[error("invalid coinbase: {0}")]
    BadCoinbase(String),
    #[error("invalid transaction: {0}")]
    InvalidTx(String),
    #[error("transaction fee too low: {fee} grains < minimum {min_fee} grains for {size} B ({MIN_RELAY_FEE_PER_BYTE} grain/B)")]
    FeeTooLow { fee: u64, min_fee: u64, size: usize },
    #[error("mempool full: transaction fee rate too low to displace existing entries")]
    MempoolFull,
    #[error("preverified transaction snapshot is stale (active tip or mempool state changed)")]
    StalePreverified,
    #[error("cannot reorg to height {fork_height} below pruned height {pruned_below}")]
    PrunedReorg { fork_height: u64, pruned_below: u64 },
    #[error("low-work side-branch block deferred (fork depth {fork_depth})")]
    LowWorkSideBranch { fork_depth: u64 },
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("storage I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("PoW error: {0}")]
    Pow(#[from] crate::pow::PowError),
}

#[derive(Debug, Clone)]
pub struct BlockIndexEntry {
    pub height: u64,
    pub hash: Hash32,
    pub cum_work: U256,
    pub header: BlockHeader,
}

impl From<StoredHeaderEntry> for BlockIndexEntry {
    fn from(s: StoredHeaderEntry) -> Self {
        Self {
            height: s.height,
            hash: s.hash,
            cum_work: s.cum_work,
            header: s.header,
        }
    }
}

/// A header whose cheap context checks (version, parent, MTP-11, future timestamp, LWMA
/// difficulty, and RandomX seed) have already succeeded and which is ready for lock-free
/// RandomX PoW verification followed by atomic batch commit.
#[derive(Debug, Clone)]
pub struct PreparedHeader {
    pub entry: StoredHeaderEntry,
    pub seed: Hash32,
}

/// Output of [`ChainState::prepare_headers_batch`].
#[derive(Debug)]
pub struct PreparedHeaderBatch {
    pub prepared: Vec<PreparedHeader>,
    pub known_count: usize,
    pub max_known: Option<(u64, Hash32)>,
    pub error: Option<ChainError>,
}

#[derive(Debug, Clone)]
pub struct MempoolEntry {
    pub tx: Transaction,
    pub fee: u64,
    pub size: usize,
    /// Exact UTXOs (in input order) this tx was validated against. Because the sighash commits
    /// to every spent UTXO's `txid` and `Output`, a mempool tx whose inputs still resolve to these
    /// exact UTXOs remains signature-valid without re-running SQIsign verification.
    pub spent_utxos: Vec<Utxo>,
    /// Local admission timestamp used for bounded mempool TTL expiration.
    pub received_at: Instant,
    /// Last timestamp this entry was selected for periodic P2P mempool rebroadcast (`None` if never).
    pub last_rebroadcast_at: Option<Instant>,
    /// Distinct alternate `wtxid`s already verified valid for this `txid` (capped at
    /// `MAX_ALT_AUTH_RECHECKS_PER_TX` to prevent unpenalized non-SUF-CMA re-verification DoS).
    pub verified_alt_wtxids: Vec<Hash32>,
}

/// Proof that a transaction's SQIsign signatures (and optionally non-consensus multisig pubkey
/// curve checks) were already verified outside the `ChainState` lock against `spent_utxos`.
#[derive(Debug, Clone)]
pub struct PreverifiedTx {
    wtxid: Hash32,
    tip_hash: Option<Hash32>,
    spent_utxos: Vec<Utxo>,
    multisig_curves_checked: bool,
}

impl PreverifiedTx {
    /// Bind this preverified proof to the exact active `tip_hash` from which `spent_utxos` were
    /// resolved so commit validates in memory with zero redb I/O and returns
    /// [`ChainError::StalePreverified`] if the active tip changed mid-flight.
    pub fn with_tip_hash(mut self, tip_hash: Hash32) -> Self {
        self.tip_hash = Some(tip_hash);
        self
    }

    pub fn tip_hash(&self) -> Option<Hash32> {
        self.tip_hash
    }
}

/// Cached off-lock verification outcome for a single `RbfShrinkProof`.
#[derive(Debug, Clone)]
struct PreverifiedShrinkProof {
    old_txid: Hash32,
    digest: Hash32,
    auth: TxAuth,
    result: Result<(), String>,
}

/// Proof bundle produced outside `ChainState` lock for `MSG_TX_BUMP`.
#[derive(Debug, Clone)]
pub struct PreverifiedRbfBump {
    tip_hash: Option<Hash32>,
    tx: Option<PreverifiedTx>,
    shrink_proofs: Vec<PreverifiedShrinkProof>,
}

impl PreverifiedRbfBump {
    /// Bind this preverified RBF bundle to the exact active `tip_hash` from which `spent_utxos`
    /// were resolved so commit validates in memory with zero redb I/O and returns
    /// [`ChainError::StalePreverified`] if the active tip changed mid-flight.
    pub fn with_tip_hash(mut self, tip_hash: Hash32) -> Self {
        self.tip_hash = Some(tip_hash);
        if let Some(ref mut tx) = self.tx {
            tx.tip_hash = Some(tip_hash);
        }
        self
    }

    pub fn tip_hash(&self) -> Option<Hash32> {
        self.tip_hash
    }
}

/// Cheap pre-lock-release classification of an inbound mempool transaction for P2P/RPC.
#[derive(Debug, Clone)]
pub enum MempoolTxPreflight {
    /// Identical tx or already-verified alternate `wtxid` is already in mempool.
    AlreadyKnown { txid: Hash32, fee: u64 },
    /// Needs off-lock SQIsign verification before committing to `ChainState`.
    NeedsVerify {
        tip_hash: Hash32,
        spent_utxos: Vec<Utxo>,
        check_multisig_curves: bool,
    },
}

/// Cheap pre-lock-release classification of an inbound `TxBump` for P2P/RPC.
#[derive(Debug, Clone)]
pub enum RbfBumpPreflight {
    /// Identical tx or already-verified alternate `wtxid` is already in mempool.
    AlreadyKnown { txid: Hash32, fee: u64 },
    /// Needs off-lock SQIsign verification of `bump.tx` (and any matched shrink proofs).
    NeedsVerify {
        tip_hash: Hash32,
        spent_utxos: Vec<Utxo>,
        check_multisig_curves: bool,
        shrink_checks: Vec<(Hash32, TxAuth, Hash32)>,
    },
}

/// Parsed structural details from `check_tx_structural_details`: `(encoded_len, total_out, auth_addrs)`.
type TxStructuralDetails = (usize, u64, Vec<(u8, Hash32)>);

/// Shared non-signature evaluation result for an RBF bump conflicting with mempool transactions.
struct RbfBumpPlan<'a> {
    size: usize,
    fee: u64,
    spent_utxos: Vec<Utxo>,
    sum_old_bytes: usize,
    proofs_to_verify: Vec<(&'a RbfShrinkProof, Hash32)>,
    first_shrink_err: Option<ChainError>,
    unauthorized_old_ids: HashSet<Hash32>,
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Cryptographic commitment to the network genesis seed and genesis timestamp.
pub fn genesis_commitment(params: &NetworkParams) -> Hash32 {
    let mut data = Vec::with_capacity(params.genesis_seed.len() + 8);
    data.extend_from_slice(params.genesis_seed);
    data.extend_from_slice(&params.genesis_timestamp.to_le_bytes());
    blake3_domain(b"scruple-genesis-v1", &data)
}

/// Deterministic genesis block (height 0, unspendable burn output, no PoW required).
pub fn genesis_block(params: &NetworkParams) -> Block {
    let commitment = genesis_commitment(params);
    let coinbase = Transaction::new_coinbase(0, commitment, BLOCK_REWARD);
    let txs = vec![coinbase];
    let merkle_root = Block::compute_merkle_root(&txs);
    let header = BlockHeader {
        version: BLOCK_VERSION,
        prev_hash: commitment,
        merkle_root,
        timestamp: params.genesis_timestamp,
        target_bits: params.initial_target_bits,
        nonce: 0,
    };
    Block {
        header,
        transactions: txs,
    }
}

/// In-memory UTXO overlay over `ChainStore` so block validation and multi-block reorgs
/// touch only affected UTXOs (O(block txs)) without ever cloning the entire UTXO set.
struct UtxoOverlay<'a> {
    store: &'a ChainStore,
    added: HashMap<OutPoint, Utxo>,
    removed: HashSet<OutPoint>,
}

impl<'a> UtxoOverlay<'a> {
    fn new(store: &'a ChainStore) -> Self {
        Self {
            store,
            added: HashMap::new(),
            removed: HashSet::new(),
        }
    }

    fn get(&self, op: &OutPoint) -> Result<Option<Utxo>, ChainError> {
        if let Some(u) = self.added.get(op) {
            return Ok(Some(u.clone()));
        }
        if self.removed.contains(op) {
            return Ok(None);
        }
        Ok(self.store.get_utxo(op)?)
    }

    fn insert(&mut self, op: OutPoint, utxo: Utxo) {
        self.removed.remove(&op);
        self.added.insert(op, utxo);
    }

    fn remove(&mut self, op: &OutPoint) -> Result<Option<Utxo>, ChainError> {
        if let Some(u) = self.added.remove(op) {
            // Keep `op` marked removed so any pre-existing store entry at the same OutPoint
            // (e.g., from a rolled-back fork block at the same height) stays masked & deleted.
            self.removed.insert(*op);
            return Ok(Some(u));
        }
        if self.removed.contains(op) {
            return Ok(None);
        }
        if let Some(u) = self.store.get_utxo(op)? {
            self.removed.insert(*op);
            return Ok(Some(u));
        }
        Ok(None)
    }

    /// Roll back a previously connected block using its persisted `BlockUndo`.
    fn rollback(&mut self, undo: &BlockUndo) -> Result<(), ChainError> {
        for op in &undo.created {
            let _ = self.remove(op)?;
        }
        for (op, utxo) in &undo.spent {
            self.insert(*op, utxo.clone());
        }
        Ok(())
    }

    fn into_diff(self) -> (Vec<OutPoint>, Vec<(OutPoint, Utxo)>) {
        let removed: Vec<OutPoint> = self.removed.into_iter().collect();
        let added: Vec<(OutPoint, Utxo)> = self.added.into_iter().collect();
        (removed, added)
    }
}

#[derive(Debug, Clone)]
struct StoredDsProof {
    proof: DoubleSpendProof,
    /// Exact UTXOs (in `proof.conflicting_tx.inputs` order) verified when this proof was recorded,
    /// ensuring reorg-safe invalidation when positional `OutPoint`s are reused on a competing fork.
    spent_utxos: Vec<Utxo>,
}

struct TipWatchState {
    tip: Hash32,
    closed: bool,
}

pub struct TipWatch {
    state: Mutex<TipWatchState>,
    changed: Condvar,
}

impl TipWatch {
    fn new(tip: Hash32) -> Self {
        Self {
            state: Mutex::new(TipWatchState { tip, closed: false }),
            changed: Condvar::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, TipWatchState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn publish(&self, tip: Hash32) {
        self.lock().tip = tip;
        self.changed.notify_all();
    }

    pub fn close(&self) {
        self.lock().closed = true;
        self.changed.notify_all();
    }

    pub fn wait_for_change(&self, known: &Hash32, timeout: Duration) -> Hash32 {
        let deadline = Instant::now().checked_add(timeout);
        let mut st = self.lock();
        while st.tip == *known && !st.closed {
            st = match deadline {
                Some(deadline) => {
                    let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                        break;
                    };
                    if left.is_zero() {
                        break;
                    }
                    self.changed
                        .wait_timeout(st, left)
                        .unwrap_or_else(|e| e.into_inner())
                        .0
                }
                None => self.changed.wait(st).unwrap_or_else(|e| e.into_inner()),
            };
        }
        st.tip
    }
}

/// Lightweight metadata summary of a mempool transaction (avoids cloning `Transaction` or `spent_utxos`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MempoolTxSummary {
    pub txid: Hash32,
    pub fee: u64,
    pub size: usize,
    pub inputs: usize,
    pub outputs: usize,
}

/// Bounded touch-on-hit LRU set of `Hash32` keys (O(1) amortized lookup/insert/touch).
/// Prevents replayed invalid multisig addresses or `wtxid`s from being cycled out by FIFO flooding.
struct BoundedLruSet {
    capacity: usize,
    clock: u64,
    entries: HashMap<Hash32, u64>,
    order: VecDeque<(Hash32, u64)>,
}

impl BoundedLruSet {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            clock: 0,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }

    fn next_tick(&mut self) -> u64 {
        self.clock = self.clock.wrapping_add(1);
        if self.clock == 0 {
            self.compact();
            self.clock = self.entries.len() as u64 + 1;
        }
        self.clock
    }

    fn compact(&mut self) {
        let mut items: Vec<(Hash32, u64)> = self.entries.iter().map(|(&k, &t)| (k, t)).collect();
        items.sort_unstable_by_key(|&(_, t)| t);
        self.order.clear();
        self.entries.clear();
        for (idx, (k, _)) in items.into_iter().enumerate() {
            let new_tick = (idx as u64) + 1;
            self.entries.insert(k, new_tick);
            self.order.push_back((k, new_tick));
        }
        self.clock = self.entries.len() as u64;
    }

    fn contains_and_touch(&mut self, key: &Hash32) -> bool {
        if !self.entries.contains_key(key) {
            return false;
        }
        let tick = self.next_tick();
        self.entries.insert(*key, tick);
        self.order.push_back((*key, tick));
        if self.order.len() > self.capacity.saturating_mul(4) {
            self.compact();
        }
        true
    }

    fn insert(&mut self, key: Hash32) {
        let tick = self.next_tick();
        self.entries.insert(key, tick);
        self.order.push_back((key, tick));
        while self.entries.len() > self.capacity {
            if let Some((old_k, old_t)) = self.order.pop_front() {
                if self.entries.get(&old_k) == Some(&old_t) {
                    self.entries.remove(&old_k);
                }
            } else {
                break;
            }
        }
        if self.order.len() > self.capacity.saturating_mul(4) {
            self.compact();
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.clock = 0;
    }
}

fn varint_encoded_len(mut v: u64) -> usize {
    let mut len = 1usize;
    while v >= 0x80 {
        v >>= 7;
        len += 1;
    }
    len
}

fn outpoint_encoded_len(op: &OutPoint) -> usize {
    varint_encoded_len(op.height)
        .saturating_add(varint_encoded_len(op.tx_index as u64))
        .saturating_add(varint_encoded_len(op.out_index as u64))
}

fn output_encoded_len(out: &Output) -> usize {
    1usize
        .saturating_add(32)
        .saturating_add(varint_encoded_len(out.amount))
}

/// Complete single-node chain state backed by pure-Rust `redb` ACID storage:
/// bounded RAM (no full-chain or full-UTXO copy in RAM), instant restarts (no replay from genesis),
/// fast undo-log reorgs, optional block pruning, headers-first sync, and DoS-hardened mempool.
pub struct ChainState {
    pub params: NetworkParams,
    store: ChainStore,
    prune_keep_blocks: Option<u64>,
    allow_unsafe_small_prune: bool,
    txindex: bool,
    seen_addrs_pruned_below: u64,
    tip_entry: BlockIndexEntry,
    tip_watch: Arc<TipWatch>,
    best_header_entry: BlockIndexEntry,
    best_header_body_validated: bool,
    invalid_headers: HashSet<Hash32>,
    pruned_below_height: u64,
    mempool: HashMap<Hash32, MempoolEntry>,
    mempool_spent: HashMap<OutPoint, Hash32>,
    mempool_bytes: usize,
    max_mempool_bytes: usize,
    mempool_ttl: Duration,
    dsproofs: HashMap<OutPoint, StoredDsProof>,
    dsproof_order: VecDeque<OutPoint>,
    pending_dsproofs: Vec<DoubleSpendProof>,
    rbf_superseded: HashSet<Hash32>,
    rbf_superseded_order: VecDeque<Hash32>,
    rejected_nonstandard_wtxids: Mutex<BoundedLruSet>,
    rejected_nonstandard_multisig_addrs: Mutex<BoundedLruSet>,
    clock_skew_warnings: u64,
    reorg_requeued_txs: Vec<Transaction>,
    newly_confirmed_txids: Vec<Hash32>,
    #[cfg(test)]
    pub(crate) find_reorg_path_calls: AtomicU64,
}

impl ChainState {
    /// Create an ephemeral in-memory chain (backed by `redb::backends::InMemoryBackend`,
    /// exercising the exact same ACID storage engine as disk-backed nodes).
    pub fn new_in_memory(params: NetworkParams) -> Self {
        let store = ChainStore::open_in_memory().expect("in-memory redb");
        Self::from_store_inner(params, store, None, false, false).expect("init in-memory chain")
    }

    /// Open or initialize a persistent `redb`-backed chain directory (`chain.redb`),
    /// retaining all full blocks (unpruned).
    pub fn open(
        params: NetworkParams,
        data_dir: &Path,
        pow: &mut RandomXEngine,
    ) -> Result<Self, ChainError> {
        Self::open_with_config(params, data_dir, ChainConfig::default(), pow)
    }

    /// Open or initialize a persistent `redb`-backed chain directory with optional block pruning.
    ///
    /// - `prune_keep_blocks: Some(N)` retains the most recent `N` full blocks (plus genesis,
    ///   requiring `N >= MIN_PRUNE_KEEP`) while preserving all block headers and the complete
    ///   active UTXO set.
    /// - On restart, metadata & UTXOs load directly from `chain.redb` in O(1) without replaying
    ///   from genesis.
    pub fn open_with_options(
        params: NetworkParams,
        data_dir: &Path,
        prune_keep_blocks: Option<u64>,
        pow: &mut RandomXEngine,
    ) -> Result<Self, ChainError> {
        Self::open_with_config(
            params,
            data_dir,
            ChainConfig {
                prune_keep_blocks,
                txindex: false,
            },
            pow,
        )
    }

    /// Explicit opt-in escape hatch for tests that exercise pruning with tiny retention windows
    /// (`1 <= prune_keep_blocks < MIN_PRUNE_KEEP`). Production callers MUST use `open_with_config`
    /// or `open_with_options`, which strictly enforce `MIN_PRUNE_KEEP`.
    pub fn open_with_unsafe_small_prune(
        params: NetworkParams,
        data_dir: &Path,
        prune_keep_blocks: u64,
        pow: &mut RandomXEngine,
    ) -> Result<Self, ChainError> {
        Self::open_with_config_inner(
            params,
            data_dir,
            ChainConfig {
                prune_keep_blocks: Some(prune_keep_blocks),
                txindex: false,
            },
            true,
            pow,
        )
    }

    /// Open or initialize a persistent `redb`-backed chain directory with full `ChainConfig`
    /// (optional block pruning with `keep >= MIN_PRUNE_KEEP`, or optional persistent `--txindex`;
    /// mutually exclusive).
    pub fn open_with_config(
        params: NetworkParams,
        data_dir: &Path,
        config: ChainConfig,
        pow: &mut RandomXEngine,
    ) -> Result<Self, ChainError> {
        Self::open_with_config_inner(params, data_dir, config, false, pow)
    }

    fn open_with_config_inner(
        params: NetworkParams,
        data_dir: &Path,
        config: ChainConfig,
        allow_unsafe_small_prune: bool,
        pow: &mut RandomXEngine,
    ) -> Result<Self, ChainError> {
        if config.txindex && config.prune_keep_blocks.is_some() {
            return Err(ChainError::InvalidConfig(
                "--txindex cannot be combined with --prune".into(),
            ));
        }
        let min_prune_keep = if allow_unsafe_small_prune {
            1
        } else {
            MIN_PRUNE_KEEP
        };
        if let Some(keep) = config.prune_keep_blocks {
            if keep < min_prune_keep {
                return Err(ChainError::InvalidConfig(format!(
                    "prune_keep_blocks ({keep}) is too small: must be >= {min_prune_keep} blocks (deeper reorgs would be impossible)"
                )));
            }
        }

        fs::create_dir_all(data_dir)?;
        let db_path = data_dir.join("chain.redb");
        let is_fresh_db = !db_path.exists();
        let store = ChainStore::open_file(&db_path)?;
        let mut state = Self::from_store_inner(
            params,
            store,
            config.prune_keep_blocks,
            allow_unsafe_small_prune,
            config.txindex,
        )?;

        // One-time migration from legacy v0.1-alpha `blocks.dat` if upgrading an existing data dir.
        let legacy_path = data_dir.join("blocks.dat");
        if is_fresh_db && legacy_path.exists() {
            state.import_legacy_blocks_dat(&legacy_path, pow)?;
        }

        // If reopened with a tighter pruning window, prune now.
        if let Some(keep) = config.prune_keep_blocks {
            state.pruned_below_height = if allow_unsafe_small_prune {
                state.store.prune_to_keep_unsafe(keep)?
            } else {
                state.store.prune_to_keep(keep)?
            };
        }

        if state.height() > 0 {
            eprintln!(
                "[chain] opened redb state (tip height {}, headers {}, utxos {}, pruned_below {}, txindex {})",
                state.height(),
                state.header_height(),
                state.utxo_count(),
                state.pruned_below_height(),
                state.txindex_enabled(),
            );
        }
        Ok(state)
    }

    fn from_store_inner(
        params: NetworkParams,
        store: ChainStore,
        prune_keep_blocks: Option<u64>,
        allow_unsafe_small_prune: bool,
        txindex: bool,
    ) -> Result<Self, ChainError> {
        if txindex && prune_keep_blocks.is_some() {
            return Err(ChainError::InvalidConfig(
                "--txindex cannot be combined with --prune".into(),
            ));
        }
        let min_prune_keep = if allow_unsafe_small_prune {
            1
        } else {
            MIN_PRUNE_KEEP
        };
        if let Some(keep) = prune_keep_blocks {
            if keep < min_prune_keep {
                return Err(ChainError::InvalidConfig(format!(
                    "prune_keep_blocks ({keep}) is too small: must be >= {min_prune_keep} blocks (deeper reorgs would be impossible)"
                )));
            }
        }
        let gen = genesis_block(&params);
        let meta = store.ensure_initialized(&gen)?;
        if txindex && meta.pruned_below_height > 0 {
            return Err(ChainError::InvalidConfig(format!(
                "--txindex cannot be enabled on a pruned database (pruned_below_height={})",
                meta.pruned_below_height
            )));
        }
        if txindex && store.txindex_tip_hash()? != Some(meta.tip_hash) {
            let indexed = store.rebuild_txindex()?;
            if meta.tip_height > 0 {
                eprintln!(
                    "[chain] backfilled txindex ({indexed} txs across heights 0..={})",
                    meta.tip_height
                );
            }
        }
        let synced_seen = store.ensure_seen_addrs_synced()?;
        if synced_seen > 0 && meta.tip_height > 0 {
            eprintln!(
                "[chain] synced seen_addrs index ({synced_seen} unique addresses up to height {})",
                meta.tip_height
            );
        }
        let seen_addrs_pruned_below = store.seen_addrs_pruned_below()?;
        if seen_addrs_pruned_below > 0 {
            eprintln!(
                "[chain] WARNING: seen_addrs index was backfilled over pruned history (below height {seen_addrs_pruned_below}); addresses fully spent prior to pruning may be omitted from seen_addresses"
            );
        }
        let tip_stored = store
            .get_header_entry(&meta.tip_hash)?
            .ok_or_else(|| StorageError::Corrupt("missing tip header entry".into()))?;
        let tip_watch = Arc::new(TipWatch::new(tip_stored.hash));
        let best_hdr_stored = store
            .get_header_entry(&meta.best_header_hash)?
            .ok_or_else(|| StorageError::Corrupt("missing best header entry".into()))?;
        let best_header_body_validated = best_hdr_stored.is_body_validated();
        let invalid_headers = store.all_invalid_headers()?;

        Ok(Self {
            params,
            store,
            prune_keep_blocks,
            allow_unsafe_small_prune,
            txindex,
            seen_addrs_pruned_below,
            tip_entry: tip_stored.into(),
            tip_watch,
            best_header_entry: best_hdr_stored.into(),
            best_header_body_validated,
            invalid_headers,
            pruned_below_height: meta.pruned_below_height,
            mempool: HashMap::new(),
            mempool_spent: HashMap::new(),
            mempool_bytes: 0,
            max_mempool_bytes: MAX_MEMPOOL_BYTES,
            mempool_ttl: Duration::from_secs(DEFAULT_MEMPOOL_TTL_SECS),
            dsproofs: HashMap::new(),
            dsproof_order: VecDeque::new(),
            pending_dsproofs: Vec::new(),
            rbf_superseded: HashSet::new(),
            rbf_superseded_order: VecDeque::new(),
            rejected_nonstandard_wtxids: Mutex::new(BoundedLruSet::new(
                MAX_REJECTED_NONSTANDARD_WTXIDS,
            )),
            rejected_nonstandard_multisig_addrs: Mutex::new(BoundedLruSet::new(
                MAX_REJECTED_NONSTANDARD_MULTISIG_ADDRS,
            )),
            clock_skew_warnings: 0,
            reorg_requeued_txs: Vec::new(),
            newly_confirmed_txids: Vec::new(),
            #[cfg(test)]
            find_reorg_path_calls: AtomicU64::new(0),
        })
    }

    fn import_legacy_blocks_dat(
        &mut self,
        blocks_path: &Path,
        pow: &mut RandomXEngine,
    ) -> Result<(), ChainError> {
        let mut f = File::open(blocks_path)?;
        let mut len_buf = [0u8; 4];
        let mut imported = 0usize;
        let gen_hash = genesis_block(&self.params).header.block_hash();
        loop {
            match f.read_exact(&mut len_buf) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e.into()),
            }
            let len = u32::from_le_bytes(len_buf) as usize;
            if len > MAX_BLOCK_SIZE {
                return Err(ChainError::BlockTooLarge(len));
            }
            let mut raw = vec![0u8; len];
            f.read_exact(&mut raw)?;
            let block = Block::from_bytes(&raw)
                .map_err(|e| ChainError::InvalidTx(format!("corrupt legacy block on disk: {e}")))?;
            if block.header.block_hash() == gen_hash {
                continue;
            }
            match self.add_block(block, pow) {
                Ok(_) | Err(ChainError::DuplicateBlock) => imported += 1,
                Err(e) => return Err(e),
            }
        }
        if imported > 0 {
            eprintln!(
                "[chain] migrated {imported} blocks from legacy blocks.dat into chain.redb (tip height {})",
                self.height()
            );
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Chain & header inspection accessors
    // -----------------------------------------------------------------------

    pub fn height(&self) -> u64 {
        self.tip_entry.height
    }

    pub fn header_height(&self) -> u64 {
        self.best_header_entry.height
    }

    pub fn tip_hash(&self) -> Hash32 {
        self.tip_entry.hash
    }

    pub fn tip_watch(&self) -> Arc<TipWatch> {
        Arc::clone(&self.tip_watch)
    }

    pub fn best_header_hash(&self) -> Hash32 {
        self.best_header_entry.hash
    }

    /// Look up the height of a known header (active, best-header, or side branch) by block hash.
    pub fn header_height_of(&self, hash: &Hash32) -> Option<u64> {
        self.store
            .get_header_entry(hash)
            .ok()
            .flatten()
            .map(|e| e.height)
    }

    /// Look up a known header and its height by block hash.
    pub fn get_header_with_height(&self, hash: &Hash32) -> Option<(u64, BlockHeader)> {
        self.store
            .get_header_entry(hash)
            .ok()
            .flatten()
            .map(|e| (e.height, e.header))
    }

    pub fn tip_entry(&self) -> &BlockIndexEntry {
        &self.tip_entry
    }

    pub fn genesis_hash(&self) -> Hash32 {
        genesis_block(&self.params).header.block_hash()
    }

    pub fn pruned_below_height(&self) -> u64 {
        self.pruned_below_height
    }

    pub fn prune_keep_blocks(&self) -> Option<u64> {
        self.prune_keep_blocks
    }

    /// If `seen_addrs` had to be backfilled over pruned history, returns the height below which
    /// historical spent outputs could not be scanned (`0` when complete).
    pub fn seen_addrs_pruned_below(&self) -> u64 {
        self.seen_addrs_pruned_below
    }

    /// Returns `true` if `seen_addrs` was backfilled over pruned history and may omit addresses
    /// fully spent before `seen_addrs_pruned_below()`.
    pub fn seen_addrs_incomplete(&self) -> bool {
        self.seen_addrs_pruned_below > 0
    }

    /// Clone a lightweight read-only `redb` handle for lock-free MVCC snapshot reads
    /// (UTXOs, tip metadata, and blocks + undo prevouts) outside the `ChainState` mutex.
    pub fn read_handle(&self) -> ChainReadHandle {
        self.store.read_handle()
    }

    /// Backwards-compatible alias for [`Self::read_handle`].
    pub fn utxo_read_handle(&self) -> UtxoReadHandle {
        self.store.read_handle()
    }

    pub fn txindex_enabled(&self) -> bool {
        self.txindex
    }

    /// Enable or disable the persistent transaction index (`TX_INDEX`).
    /// When enabling on a chain whose index is missing or stale, backfills atomically from stored blocks.
    /// Returns `Err(ChainError::InvalidConfig)` if pruning is active or the database has pruned blocks.
    pub fn set_txindex(&mut self, enabled: bool) -> Result<(), ChainError> {
        if enabled {
            if self.prune_keep_blocks.is_some() {
                return Err(ChainError::InvalidConfig(
                    "--txindex cannot be combined with --prune".into(),
                ));
            }
            if self.pruned_below_height > 0 {
                return Err(ChainError::InvalidConfig(format!(
                    "--txindex cannot be enabled on a pruned database (pruned_below_height={})",
                    self.pruned_below_height
                )));
            }
            if self.store.txindex_tip_hash()? != Some(self.tip_hash()) {
                self.store.rebuild_txindex()?;
            }
        }
        self.txindex = enabled;
        Ok(())
    }

    /// Look up the confirmed `(block_height, tx_index)` of `txid` in `TX_INDEX`.
    /// Returns `None` if `--txindex` is disabled or `txid` is not on the active chain.
    pub fn get_tx_location(&self, txid: &Hash32) -> Option<(u64, u32)> {
        if !self.txindex {
            return None;
        }
        self.store.get_tx_location(txid).ok().flatten()
    }

    /// Resolve spent `OutPoint -> Output` prevouts for every transaction in `block`,
    /// preferring the block's persisted `BlockUndo` (single DB read) with ancestor-block fallback.
    pub fn resolve_block_prevouts(&self, block: &Block) -> HashMap<OutPoint, Output> {
        let block_hash = block.header.block_hash();
        let mut prevouts = HashMap::new();
        if let Ok(Some(undo)) = self.store.get_undo(&block_hash) {
            prevouts.reserve(undo.spent.len());
            for (op, utxo) in undo.spent {
                prevouts.insert(op, utxo.output);
            }
        }

        // Fallback for any input not found in undo (e.g. side-branch block queried by hash).
        let mut ancestor_blocks: HashMap<u64, Option<Block>> = HashMap::new();
        for tx in &block.transactions {
            if tx.is_coinbase() {
                continue;
            }
            for op in &tx.inputs {
                if prevouts.contains_key(op) {
                    continue;
                }
                let anc_blk = ancestor_blocks.entry(op.height).or_insert_with(|| {
                    let anc_hash = self.ancestor_hash(block.header.prev_hash, op.height)?;
                    self.get_block(&anc_hash)
                });
                if let Some(prev_blk) = anc_blk.as_ref() {
                    if let Some(prev_tx) = prev_blk.transactions.get(op.tx_index as usize) {
                        if let Some(prev_out) = prev_tx.outputs.get(op.out_index as usize) {
                            prevouts.insert(*op, prev_out.clone());
                        }
                    }
                }
            }
        }
        prevouts
    }

    /// Look up a transaction by `txid`, checking the mempool first (works even without `--txindex`),
    /// then `TX_INDEX` (when enabled) to load the confirmed block and resolve input prevouts & fee.
    pub fn get_tx(&self, txid: &Hash32) -> Option<TxLookupResult> {
        if let Some(entry) = self.mempool.get(txid) {
            let inputs = entry
                .tx
                .inputs
                .iter()
                .enumerate()
                .map(|(i, op)| ResolvedInput {
                    outpoint: *op,
                    prev_output: entry.spent_utxos.get(i).map(|u| u.output.clone()),
                })
                .collect();
            return Some(TxLookupResult {
                tx: entry.tx.clone(),
                in_mempool: true,
                block_height: None,
                block_hash: None,
                tx_index: None,
                timestamp: None,
                confirmations: 0,
                bytes: entry.size,
                fee: Some(entry.fee),
                inputs,
            });
        }

        let (height, tx_index) = self.get_tx_location(txid)?;
        let block_hash = self.hash_at_height(height)?;
        let block = self.get_block(&block_hash)?;
        let tx = block.transactions.get(tx_index as usize)?.clone();
        if tx.txid() != *txid {
            return None;
        }
        let bytes = tx.to_bytes().len();
        let confirmations = self.height().saturating_sub(height).saturating_add(1);

        let (inputs, fee) = if tx.is_coinbase() {
            (Vec::new(), Some(0))
        } else {
            let prevouts = self.resolve_block_prevouts(&block);
            let mut resolved_inputs = Vec::with_capacity(tx.inputs.len());
            let mut total_in: u64 = 0;
            let mut all_resolved = true;
            for op in &tx.inputs {
                let prev = prevouts.get(op).cloned();
                if let Some(ref out) = prev {
                    total_in = total_in.saturating_add(out.amount);
                } else {
                    all_resolved = false;
                }
                resolved_inputs.push(ResolvedInput {
                    outpoint: *op,
                    prev_output: prev,
                });
            }
            let total_out: u64 = tx
                .outputs
                .iter()
                .map(|o| o.amount)
                .fold(0u64, u64::saturating_add);
            let fee = if all_resolved {
                Some(total_in.saturating_sub(total_out))
            } else {
                None
            };
            (resolved_inputs, fee)
        };

        Some(TxLookupResult {
            tx,
            in_mempool: false,
            block_height: Some(height),
            block_hash: Some(block_hash),
            tx_index: Some(tx_index),
            timestamp: Some(block.header.timestamp),
            confirmations,
            bytes,
            fee,
            inputs,
        })
    }

    /// Return up to `count` (capped at `MAX_HEADERS_RANGE` = 2000) active-chain headers starting
    /// at `from_height`, along with optional `(tx_count, block_bytes)` when the block body is stored.
    pub fn headers_range(
        &self,
        from_height: u64,
        count: usize,
    ) -> Vec<(u64, BlockHeader, Option<usize>, Option<usize>)> {
        let limit = count.min(MAX_HEADERS_RANGE);
        self.store
            .headers_range(from_height, limit)
            .unwrap_or_default()
    }

    /// Configure the mempool byte capacity (defaults to `MAX_MEMPOOL_BYTES`).
    pub fn set_max_mempool_bytes(&mut self, max_bytes: usize) {
        self.max_mempool_bytes = max_bytes;
    }

    pub fn max_mempool_bytes(&self) -> usize {
        self.max_mempool_bytes
    }

    /// Configure the mempool entry expiration TTL (defaults to `DEFAULT_MEMPOOL_TTL_SECS` = 72h).
    pub fn set_mempool_ttl(&mut self, ttl: Duration) {
        self.mempool_ttl = ttl;
    }

    pub fn mempool_ttl(&self) -> Duration {
        self.mempool_ttl
    }

    /// Number of peer headers/blocks rejected because their timestamp exceeded local `now + MAX_FUTURE_BLOCK_TIME`
    /// (a non-zero growing count indicates local system clock skew).
    pub fn clock_skew_warnings(&self) -> u64 {
        self.clock_skew_warnings
    }

    /// Record a future-timestamp rejection (called by P2P when peers send headers/blocks ahead of local wall clock).
    pub fn note_clock_skew_warning(&mut self) {
        self.clock_skew_warnings = self.clock_skew_warnings.saturating_add(1);
    }

    /// Fallible query returning every address hash in `addrs` that has ever appeared in a
    /// confirmed output (including spent outputs and outputs from pruned blocks) OR currently
    /// appears in an unconfirmed mempool transaction output.
    /// Propagates underlying `StorageError`s instead of silently returning an empty set.
    pub fn try_seen_addresses(&self, addrs: &[Hash32]) -> Result<Vec<Hash32>, StorageError> {
        let mut seen: HashSet<Hash32> = self.store.seen_addresses(addrs)?.into_iter().collect();
        if !self.mempool.is_empty() && seen.len() < addrs.len() {
            let wanted: HashSet<Hash32> = addrs.iter().copied().collect();
            for entry in self.mempool.values() {
                for out in &entry.tx.outputs {
                    if wanted.contains(&out.addr_hash) {
                        seen.insert(out.addr_hash);
                    }
                }
            }
        }
        let mut out = Vec::with_capacity(seen.len());
        let mut emitted: HashSet<Hash32> = HashSet::with_capacity(seen.len());
        for a in addrs {
            if seen.contains(a) && emitted.insert(*a) {
                out.push(*a);
            }
        }
        Ok(out)
    }

    /// Return the subset of `addrs` that have EVER appeared in a confirmed on-chain output
    /// (spent or unspent), backed by the persistent `SEEN_ADDRS_TABLE` index.
    /// Returns every address hash in `addrs` that has ever appeared in a confirmed output
    /// (including spent outputs and outputs from pruned blocks) OR currently appears in an
    /// unconfirmed mempool transaction output.
    pub fn seen_addresses(&self, addrs: &[Hash32]) -> Vec<Hash32> {
        self.try_seen_addresses(addrs).unwrap_or_default()
    }

    /// Returns `true` iff the full block body is validated and currently stored (not pruned or header-only).
    pub fn has_block(&self, hash: &Hash32) -> bool {
        self.store
            .get_header_entry(hash)
            .ok()
            .flatten()
            .map(|e| e.has_body() && e.is_body_validated())
            .unwrap_or(false)
    }

    /// Returns `true` iff a validated header for `hash` is known.
    pub fn has_header(&self, hash: &Hash32) -> bool {
        self.store.get_header_entry(hash).ok().flatten().is_some()
    }

    pub fn get_index_entry(&self, hash: &Hash32) -> Option<BlockIndexEntry> {
        self.store
            .get_header_entry(hash)
            .ok()
            .flatten()
            .map(Into::into)
    }

    pub fn get_header(&self, hash: &Hash32) -> Option<BlockHeader> {
        self.store
            .get_header_entry(hash)
            .ok()
            .flatten()
            .map(|e| e.header)
    }

    pub fn get_header_by_height(&self, height: u64) -> Option<BlockHeader> {
        let hash = self.hash_at_height(height)?;
        self.get_header(&hash)
    }

    pub fn get_block(&self, hash: &Hash32) -> Option<Block> {
        self.store.get_block(hash).ok().flatten()
    }

    /// Return the raw serialized bytes of a body-validated block directly from `BLOCKS_TABLE`
    /// without decoding or re-encoding `Block` (used by P2P `MSG_GET_BLOCK`).
    pub fn get_block_raw(&self, hash: &Hash32) -> Option<Vec<u8>> {
        if !self.has_block(hash) {
            return None;
        }
        self.store.get_block_raw(hash).ok().flatten()
    }

    /// Budget-checked raw lookup in `BLOCKS_TABLE` that avoids allocating/copying when the stored
    /// block exceeds `max_bytes`. Returns `None` if absent/unvalidated, `Some(Ok(bytes))` if it
    /// fits within `max_bytes`, or `Some(Err(actual_len))` if larger than `max_bytes`.
    pub fn get_block_raw_within(
        &self,
        hash: &Hash32,
        max_bytes: usize,
    ) -> Option<Result<Vec<u8>, usize>> {
        if !self.has_block(hash) {
            return None;
        }
        self.store
            .get_block_raw_within(hash, max_bytes)
            .ok()
            .flatten()
    }

    /// Number of raw block bodies currently stored in `BLOCKS_TABLE`.
    pub fn stored_block_count(&self) -> usize {
        self.store.stored_block_count().unwrap_or(0)
    }

    /// Garbage-collect stale non-active side-branch entries in `BLOCKS_TABLE` below `below_height`.
    pub fn gc_stale_side_branches(&self, below_height: u64) -> Result<usize, ChainError> {
        Ok(self.store.gc_stale_side_branches(below_height)?)
    }

    /// Returns `true` iff `hash` is a validated header on our current best-header chain whose
    /// full body has not yet been staged or body-validated.
    pub fn is_missing_on_best_header_chain(&self, hash: &Hash32) -> bool {
        let Ok(Some(entry)) = self.store.get_header_entry(hash) else {
            return false;
        };
        if entry.has_body() || entry.is_body_validated() {
            return false;
        }
        self.store
            .get_best_header_hash_at(entry.height)
            .ok()
            .flatten()
            == Some(*hash)
    }

    pub fn get_block_by_height(&self, height: u64) -> Option<Block> {
        let hash = self.hash_at_height(height)?;
        self.get_block(&hash)
    }

    pub fn hash_at_height(&self, height: u64) -> Option<Hash32> {
        self.store.get_active_hash_at(height).ok().flatten()
    }

    /// Return up to `limit` most recent headers along the active chain, ordered oldest -> newest.
    /// Works even when historical block bodies have been pruned.
    pub fn recent_headers(&self, limit: usize) -> Vec<BlockHeader> {
        self.recent_headers_ending_at(self.tip_hash(), limit)
    }

    /// Compute the exact compact `target_bits` required for the next block above the active tip.
    pub fn next_target_bits(&self) -> u32 {
        let recent = self.recent_headers_ending_at(self.tip_hash(), LWMA_WINDOW + 1);
        next_target_bits(&self.params, &recent)
    }

    /// Return up to `limit` most recent available (non-pruned) full blocks on the active chain,
    /// ordered newest -> oldest as `(height, Block)`.
    pub fn recent_blocks(&self, limit: usize) -> Vec<(u64, Block)> {
        if limit == 0 {
            return Vec::new();
        }
        let tip_h = self.height();
        let min_h = if self.pruned_below_height > 0 {
            self.pruned_below_height
        } else {
            0
        };
        let mut out =
            Vec::with_capacity(limit.min(tip_h.saturating_sub(min_h).saturating_add(1) as usize));
        let mut h = tip_h;
        loop {
            if let Some(b) = self.get_block_by_height(h) {
                out.push((h, b));
                if out.len() >= limit {
                    break;
                }
            }
            if h == 0 || h <= min_h {
                break;
            }
            h -= 1;
        }
        out
    }

    // -----------------------------------------------------------------------
    // UTXO accessors
    // -----------------------------------------------------------------------

    /// Return a snapshot map of all active UTXOs (preserved for backwards compatibility;
    /// prefer `utxo_count()`, `get_utxo()`, or `utxos_for_addresses()` in hot paths).
    pub fn utxos(&self) -> HashMap<OutPoint, Utxo> {
        self.store.all_utxos().unwrap_or_default()
    }

    pub fn utxo_count(&self) -> usize {
        self.store.utxo_count().unwrap_or(0)
    }

    pub fn get_utxo(&self, op: &OutPoint) -> Option<Utxo> {
        self.store.get_utxo(op).ok().flatten()
    }

    /// Fallible query returning active UTXOs belonging to any address hash in `addrs` via the
    /// indexed `redb` lookup. An empty `addrs` slice returns all active UTXOs.
    /// Propagates underlying `StorageError`s instead of silently returning an empty list.
    pub fn try_utxos_for_addresses(
        &self,
        addrs: &[Hash32],
    ) -> Result<Vec<(OutPoint, Utxo)>, StorageError> {
        self.store.utxos_for_addresses(addrs)
    }

    /// Query active UTXOs belonging to any address hash in `addrs` via the indexed `redb` lookup.
    /// An empty `addrs` slice returns all active UTXOs.
    pub fn utxos_for_addresses(&self, addrs: &[Hash32]) -> Vec<(OutPoint, Utxo)> {
        self.try_utxos_for_addresses(addrs).unwrap_or_default()
    }

    // -----------------------------------------------------------------------
    // Mempool accessors
    // -----------------------------------------------------------------------

    /// Select up to `max_count` eligible mempool transactions for periodic P2P rebroadcast
    /// without cloning the entire mempool:
    /// - Excludes `exclude_txids` (e.g. Dandelion++ stem-pool transactions) BEFORE taking the batch.
    /// - Filters to entries at least `min_age` old (`now - received_at >= min_age`).
    /// - Picks the oldest-rebroadcast entries first (`last_rebroadcast_at = None` before `Some(t)`,
    ///   tie-broken by `received_at`, then `txid`) by reference under lock.
    /// - Updates `last_rebroadcast_at = Some(now)` on and clones ONLY the selected `<= max_count` txs.
    pub fn take_mempool_rebroadcast_batch(
        &mut self,
        now: Instant,
        min_age: Duration,
        exclude_txids: &HashSet<Hash32>,
        max_count: usize,
    ) -> Vec<Transaction> {
        if max_count == 0 || self.mempool.is_empty() {
            return Vec::new();
        }
        let mut candidates: Vec<(Option<Instant>, Instant, Hash32)> = self
            .mempool
            .iter()
            .filter(|(txid, entry)| {
                !exclude_txids.contains(*txid)
                    && now.saturating_duration_since(entry.received_at) >= min_age
            })
            .map(|(txid, entry)| (entry.last_rebroadcast_at, entry.received_at, *txid))
            .collect();
        if candidates.is_empty() {
            return Vec::new();
        }
        if candidates.len() > max_count {
            candidates.select_nth_unstable(max_count);
            candidates.truncate(max_count);
        }
        candidates.sort_unstable();
        let mut selected = Vec::with_capacity(candidates.len());
        for (_, _, txid) in candidates {
            if let Some(entry) = self.mempool.get_mut(&txid) {
                entry.last_rebroadcast_at = Some(now);
                selected.push(entry.tx.clone());
            }
        }
        selected
    }

    pub fn mempool_txs(&self) -> Vec<Transaction> {
        self.mempool.values().map(|e| e.tx.clone()).collect()
    }

    pub fn mempool_entries(&self) -> Vec<MempoolEntry> {
        self.mempool.values().cloned().collect()
    }

    /// Paginated lightweight snapshot of the mempool without cloning any `Transaction` or
    /// `spent_utxos`. Returns `(total_count, total_bytes, page)` sorted deterministically by
    /// fee-per-byte descending, then `txid` ascending.
    pub fn mempool_summaries(
        &self,
        offset: usize,
        limit: usize,
    ) -> (usize, usize, Vec<MempoolTxSummary>) {
        let total_count = self.mempool.len();
        let total_bytes = self.mempool_bytes;
        if limit == 0 || offset >= total_count {
            return (total_count, total_bytes, Vec::new());
        }
        let mut summaries: Vec<MempoolTxSummary> = self
            .mempool
            .iter()
            .map(|(&txid, e)| MempoolTxSummary {
                txid,
                fee: e.fee,
                size: e.size,
                inputs: e.tx.inputs.len(),
                outputs: e.tx.outputs.len(),
            })
            .collect();
        summaries.sort_unstable_by(|a, b| {
            let lhs = (b.fee as u128) * (a.size.max(1) as u128);
            let rhs = (a.fee as u128) * (b.size.max(1) as u128);
            lhs.cmp(&rhs).then_with(|| a.txid.cmp(&b.txid))
        });
        let end = offset.saturating_add(limit).min(summaries.len());
        let page = summaries.drain(offset..end).collect();
        (total_count, total_bytes, page)
    }

    /// Return only mempool entries whose outputs OR resolved spent UTXOs touch any address hash
    /// in `wanted`, avoiding cloning unrelated mempool transactions under the chain lock.
    pub fn mempool_entries_matching(&self, wanted: &HashSet<Hash32>) -> Vec<MempoolEntry> {
        if wanted.is_empty() || self.mempool.is_empty() {
            return Vec::new();
        }
        self.mempool
            .values()
            .filter(|entry| {
                entry
                    .tx
                    .outputs
                    .iter()
                    .any(|o| wanted.contains(&o.addr_hash))
                    || entry
                        .spent_utxos
                        .iter()
                        .any(|u| wanted.contains(&u.output.addr_hash))
            })
            .cloned()
            .collect()
    }

    /// Paginated address-filtered snapshot of mempool entries whose outputs OR resolved
    /// `spent_utxos` touch any address hash in `wanted`, sorted deterministically by `txid`
    /// ascending.
    ///
    /// Returns `(total_matching_count, page)` while cloning AT MOST `limit` matching
    /// `MempoolEntry` values under lock (zero cloning of skipped or unrelated transactions).
    pub fn mempool_address_history_page(
        &self,
        wanted: &HashSet<Hash32>,
        skip: usize,
        limit: usize,
    ) -> (usize, Vec<MempoolEntry>) {
        if wanted.is_empty() || self.mempool.is_empty() {
            return (0, Vec::new());
        }
        let mut matched_txids: Vec<Hash32> = self
            .mempool
            .iter()
            .filter(|(_, entry)| {
                entry
                    .tx
                    .outputs
                    .iter()
                    .any(|o| wanted.contains(&o.addr_hash))
                    || entry
                        .spent_utxos
                        .iter()
                        .any(|u| wanted.contains(&u.output.addr_hash))
            })
            .map(|(&txid, _)| txid)
            .collect();
        let total = matched_txids.len();
        if limit == 0 || skip >= total {
            return (total, Vec::new());
        }
        matched_txids.sort_unstable();
        let end = skip.saturating_add(limit).min(total);
        let mut page = Vec::with_capacity(end - skip);
        for txid in &matched_txids[skip..end] {
            if let Some(entry) = self.mempool.get(txid) {
                page.push(entry.clone());
            }
        }
        (total, page)
    }

    pub fn mempool_len(&self) -> usize {
        self.mempool.len()
    }

    pub fn mempool_bytes(&self) -> usize {
        self.mempool_bytes
    }

    pub fn mempool_contains(&self, txid: &Hash32) -> bool {
        self.mempool.contains_key(txid)
    }

    #[cfg(test)]
    pub(crate) fn test_insert_mempool_entry(&mut self, tx: Transaction, received_at: Instant) {
        let txid = tx.txid();
        let size = tx.to_bytes().len();
        self.mempool_bytes = self.mempool_bytes.saturating_add(size);
        self.mempool.insert(
            txid,
            MempoolEntry {
                tx,
                fee: 1_000,
                size,
                spent_utxos: Vec::new(),
                received_at,
                last_rebroadcast_at: None,
                verified_alt_wtxids: Vec::new(),
            },
        );
    }

    /// Returns `true` iff `self.dsproofs` holds a live proof for `op` whose `original_txid`
    /// matches the current mempool transaction spending `op`.
    fn has_active_dsproof_for(&self, op: &OutPoint, original_txid: &Hash32) -> bool {
        self.mempool_spent.get(op) == Some(original_txid)
            && self
                .dsproofs
                .get(op)
                .is_some_and(|s| s.proof.original_txid == *original_txid)
    }

    /// Remove any 0-conf double-spend proofs (and pending relays) tied to a mempool transaction
    /// that was evicted, expired, or replaced via FSS-RBF.
    fn cleanup_dsproofs_for_removed_tx(&mut self, removed_txid: &Hash32, inputs: &[OutPoint]) {
        if self.dsproofs.is_empty() && self.pending_dsproofs.is_empty() {
            return;
        }
        let mut removed_any = false;
        for op in inputs {
            if self
                .dsproofs
                .get(op)
                .is_some_and(|s| s.proof.original_txid == *removed_txid)
            {
                self.dsproofs.remove(op);
                removed_any = true;
            }
        }
        if removed_any {
            let dsproofs = &self.dsproofs;
            self.dsproof_order.retain(|op| dsproofs.contains_key(op));
        }
        if !self.pending_dsproofs.is_empty() {
            self.pending_dsproofs
                .retain(|p| !(p.original_txid == *removed_txid && inputs.contains(&p.outpoint)));
        }
    }

    /// Return all active 0-conf double-spend proofs currently tracked for live mempool spends.
    pub fn dsproofs(&self) -> Vec<DoubleSpendProof> {
        self.dsproofs
            .values()
            .filter(|s| self.mempool_spent.get(&s.proof.outpoint) == Some(&s.proof.original_txid))
            .map(|s| s.proof.clone())
            .collect()
    }

    /// Returns `true` if any active double-spend proof targets `txid` or any of its mempool inputs.
    pub fn has_dsproof_for_tx(&self, txid: &Hash32) -> bool {
        if let Some(entry) = self.mempool.get(txid) {
            if entry
                .tx
                .inputs
                .iter()
                .any(|op| self.has_active_dsproof_for(op, txid))
            {
                return true;
            }
        }
        self.dsproofs.values().any(|s| {
            self.mempool_spent.get(&s.proof.outpoint) == Some(&s.proof.original_txid)
                && (s.proof.original_txid == *txid || s.proof.conflicting_tx.txid() == *txid)
        })
    }

    /// Drain newly generated double-spend proofs waiting for P2P broadcast.
    pub fn take_pending_dsproofs(&mut self) -> Vec<DoubleSpendProof> {
        std::mem::take(&mut self.pending_dsproofs)
    }

    fn record_rbf_superseded(&mut self, txid: Hash32) {
        if !self.rbf_superseded.insert(txid) {
            return;
        }
        while self.rbf_superseded.len() > MAX_RBF_SUPERSEDED {
            if let Some(oldest) = self.rbf_superseded_order.pop_front() {
                self.rbf_superseded.remove(&oldest);
            } else {
                break;
            }
        }
        self.rbf_superseded_order.push_back(txid);
    }

    fn record_dsproof(
        &mut self,
        proof: DoubleSpendProof,
        spent_utxos: Vec<Utxo>,
        queue_relay: bool,
    ) -> bool {
        if self.has_active_dsproof_for(&proof.outpoint, &proof.original_txid) {
            return false;
        }
        if self.dsproofs.remove(&proof.outpoint).is_some() {
            let op = proof.outpoint;
            self.dsproof_order.retain(|o| *o != op);
        }
        while self.dsproofs.len() >= MAX_DSPROOFS {
            if let Some(oldest) = self.dsproof_order.pop_front() {
                self.dsproofs.remove(&oldest);
            } else {
                break;
            }
        }
        self.dsproof_order.push_back(proof.outpoint);
        self.dsproofs.insert(
            proof.outpoint,
            StoredDsProof {
                proof: proof.clone(),
                spent_utxos,
            },
        );
        if queue_relay && self.pending_dsproofs.len() < MAX_PENDING_DSPROOFS {
            self.pending_dsproofs.push(proof);
        }
        true
    }

    /// Evict mempool entries older than `self.mempool_ttl`. Returns the number of expired txs removed.
    pub fn prune_expired_mempool(&mut self) -> usize {
        let now = Instant::now();
        let ttl = self.mempool_ttl;
        let expired: Vec<Hash32> = self
            .mempool
            .iter()
            .filter(|(_, e)| now.duration_since(e.received_at) >= ttl)
            .map(|(id, _)| *id)
            .collect();
        let mut removed = 0usize;
        for id in expired {
            if let Some(entry) = self.mempool.remove(&id) {
                self.mempool_bytes = self.mempool_bytes.saturating_sub(entry.size);
                for op in &entry.tx.inputs {
                    self.mempool_spent.remove(op);
                }
                self.cleanup_dsproofs_for_removed_tx(&id, &entry.tx.inputs);
                removed += 1;
            }
        }
        removed
    }

    /// Returns `true` iff `hash` was permanently invalidated due to a consensus-invalid body.
    pub fn is_header_invalid(&self, hash: &Hash32) -> bool {
        self.invalid_headers.contains(hash)
    }

    /// Drain valid non-coinbase transactions that were re-added to the mempool during a reorg,
    /// filtered to transactions still present in the mempool and deduplicated by `txid`.
    /// Intended for P2P/RPC callers to re-fluff reorg-disconnected transactions to peers.
    pub fn take_reorg_requeued_txs(&mut self) -> Vec<Transaction> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for tx in self.reorg_requeued_txs.drain(..) {
            let txid = tx.txid();
            if self.mempool.contains_key(&txid) && seen.insert(txid) {
                out.push(tx);
            }
        }
        out
    }

    /// Drain non-coinbase txids newly confirmed on the active chain (covering both normal tip
    /// extensions and reorg-connected fork blocks), deduplicated, for Dandelion stem-pool cleanup.
    pub fn take_confirmed_txids(&mut self) -> Vec<Hash32> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for txid in self.newly_confirmed_txids.drain(..) {
            if seen.insert(txid) {
                out.push(txid);
            }
        }
        out
    }

    /// Stateless helper returning all non-coinbase transaction IDs contained in `block`.
    pub fn confirmed_txids_in_block(block: &Block) -> Vec<Hash32> {
        block
            .transactions
            .iter()
            .filter(|tx| !tx.is_coinbase())
            .map(Transaction::txid)
            .collect()
    }

    // -----------------------------------------------------------------------
    // Headers-first sync & locators
    // -----------------------------------------------------------------------

    /// Exponentially spaced locator hashes from the active full-block tip down to genesis.
    pub fn block_locator(&self) -> Vec<Hash32> {
        let mut loc = Vec::with_capacity(32);
        let mut h = self.height();
        let mut step: u64 = 1;
        let mut count: usize = 0;
        loop {
            if let Some(hash) = self.hash_at_height(h) {
                loc.push(hash);
            }
            if h == 0 {
                break;
            }
            count += 1;
            if count >= 10 {
                step = step.saturating_mul(2);
            }
            h = h.saturating_sub(step);
        }
        loc
    }

    /// Exponentially spaced locator hashes from the best validated header tip down to genesis.
    pub fn header_locator(&self) -> Vec<Hash32> {
        let mut loc = Vec::with_capacity(32);
        let mut h = self.header_height();
        let mut step: u64 = 1;
        let mut count: usize = 0;
        loop {
            if let Some(hash) = self.store.get_best_header_hash_at(h).ok().flatten() {
                loc.push(hash);
            }
            if h == 0 {
                break;
            }
            count += 1;
            if count >= 10 {
                step = step.saturating_mul(2);
            }
            h = h.saturating_sub(step);
        }
        loc
    }

    /// Return up to `limit` headers along our best header chain immediately following the
    /// highest hash in `locator` that appears on our best header chain (or after genesis if none match).
    pub fn get_headers_after(&self, locator: &[Hash32], limit: usize) -> Vec<BlockHeader> {
        if limit == 0 {
            return Vec::new();
        }
        let mut start_height: u64 = 1;
        for hash in locator {
            if let Ok(Some(entry)) = self.store.get_header_entry(hash) {
                if self
                    .store
                    .get_best_header_hash_at(entry.height)
                    .ok()
                    .flatten()
                    == Some(*hash)
                {
                    start_height = entry.height.saturating_add(1);
                    break;
                }
            }
        }

        let best_h = self.header_height();
        if start_height > best_h {
            return Vec::new();
        }
        let end_h = best_h.min(start_height.saturating_add(limit as u64 - 1));
        let mut out = Vec::with_capacity((end_h - start_height + 1) as usize);
        for h in start_height..=end_h {
            if let Ok(Some(hash)) = self.store.get_best_header_hash_at(h) {
                if let Ok(Some(entry)) = self.store.get_header_entry(&hash) {
                    out.push(entry.header);
                }
            }
        }
        out
    }

    /// Return up to `limit` block hashes along the best validated header chain (in ascending height
    /// order) whose full block bodies have not yet been downloaded and validated.
    pub fn missing_blocks_on_best_header_chain(&self, limit: usize) -> Vec<Hash32> {
        self.missing_blocks_with_heights(limit)
            .into_iter()
            .map(|(_, h)| h)
            .collect()
    }

    /// Return up to `limit` `(height, hash)` pairs along the best validated header chain
    /// (in ascending height order) whose full block bodies have not yet been downloaded and validated.
    pub fn missing_blocks_with_heights(&self, limit: usize) -> Vec<(u64, Hash32)> {
        if limit == 0 || self.best_header_entry.hash == self.tip_entry.hash {
            return Vec::new();
        }
        let tip_h = self.height();
        let best_h = self.header_height();

        // Fast path: active tip is on the best header chain (standard IBD / catch-up).
        let start_h = if self.store.get_best_header_hash_at(tip_h).ok().flatten()
            == Some(self.tip_entry.hash)
        {
            tip_h + 1
        } else {
            // Binary search for the highest common height between active chain and best header chain.
            let mut lo = 0u64;
            let mut hi = tip_h.min(best_h);
            while lo < hi {
                let mid = lo + (hi - lo).div_ceil(2);
                let a = self.store.get_active_hash_at(mid).ok().flatten();
                let b = self.store.get_best_header_hash_at(mid).ok().flatten();
                if a.is_some() && a == b {
                    lo = mid;
                } else {
                    hi = mid - 1;
                }
            }
            lo + 1
        };

        let mut missing = Vec::new();
        for h in start_h..=best_h {
            if missing.len() >= limit {
                break;
            }
            if let Ok(Some(hash)) = self.store.get_best_header_hash_at(h) {
                if let Ok(Some(entry)) = self.store.get_header_entry(&hash) {
                    if !entry.has_body() && !entry.is_body_validated() {
                        missing.push((h, hash));
                    }
                }
            }
        }
        missing
    }

    /// Validate and store a single 85-byte block header (headers-first sync) before downloading
    /// its full 1 MB body. Verifies version, parent, MTP-11, future timestamp, exact LWMA
    /// `target_bits`, and RandomX PoW.
    ///
    /// Returns `(height, became_best_header)`. Returns `Err(ChainError::DuplicateBlock)` if the
    /// header is already known. Calling `add_block` later with the full body for this header
    /// succeeds seamlessly.
    pub fn add_header(
        &mut self,
        header: BlockHeader,
        pow: &mut RandomXEngine,
    ) -> Result<(u64, bool), ChainError> {
        let hash = header.block_hash();
        if self.invalid_headers.contains(&hash) {
            return Err(ChainError::InvalidBlock(
                "header belongs to a previously invalidated block".into(),
            ));
        }
        if self.has_invalid_ancestor(header.prev_hash)? {
            return Err(ChainError::InvalidBlock(
                "header builds on an invalidated ancestor".into(),
            ));
        }
        if self.store.get_header_entry(&hash)?.is_some() {
            return Err(ChainError::DuplicateBlock);
        }
        let (height, cum_work) = self.validate_header_against_parent(&header, pow)?;

        let entry = StoredHeaderEntry {
            height,
            hash,
            cum_work,
            header,
            flags: 0, // header-only until full block body arrives
        };

        // Header-only entries only displace best_header_entry on strictly greater work;
        // on equal work, keep any existing entry (and body-validated entries win in `add_block`).
        let became_best = cum_work > self.best_header_entry.cum_work;
        let best_header_update = if became_best {
            let updates = self.compute_best_header_updates(&entry)?;
            Some((self.best_header_entry.height, updates, hash, height))
        } else {
            None
        };

        self.store.put_header(&entry, best_header_update)?;
        if became_best {
            self.best_header_entry = entry.into();
            self.best_header_body_validated = false;
        }
        Ok((height, became_best))
    }

    /// Phase 1 of batched headers-first validation: performs all cheap context checks (version,
    /// parent linkage, invalid-ancestor, MTP-11, future timestamp, exact LWMA `target_bits`, and
    /// RandomX seed lookup) under the `ChainState` lock WITHOUT running RandomX or writing to disk.
    ///
    /// Callers then verify RandomX PoW on `prepared` WITHOUT holding `ChainState`, and finally
    /// commit the verified prefix in a single atomic `redb` write transaction via
    /// [`Self::commit_headers_batch`].
    pub fn prepare_headers_batch(&self, headers: &[BlockHeader]) -> PreparedHeaderBatch {
        let now = now_unix_secs();
        let mut staged: HashMap<Hash32, StoredHeaderEntry> = HashMap::new();
        let mut prepared = Vec::new();
        let mut known_count = 0usize;
        let mut max_known: Option<(u64, Hash32)> = None;
        let mut error: Option<ChainError> = None;

        for header in headers {
            let hash = header.block_hash();
            if self.invalid_headers.contains(&hash) {
                error = Some(ChainError::InvalidBlock(
                    "header belongs to a previously invalidated block".into(),
                ));
                break;
            }
            if let Some(existing) = staged.get(&hash) {
                known_count += 1;
                if max_known
                    .map(|(mh, _)| existing.height > mh)
                    .unwrap_or(true)
                {
                    max_known = Some((existing.height, existing.hash));
                }
                continue;
            }
            match self.store.get_header_entry(&hash) {
                Ok(Some(existing)) => {
                    known_count += 1;
                    if max_known
                        .map(|(mh, _)| existing.height > mh)
                        .unwrap_or(true)
                    {
                        max_known = Some((existing.height, existing.hash));
                    }
                    continue;
                }
                Ok(None) => {}
                Err(e) => {
                    error = Some(e.into());
                    break;
                }
            }

            if header.version != BLOCK_VERSION {
                error = Some(ChainError::BadVersion(header.version));
                break;
            }

            let parent_in_staged = staged.get(&header.prev_hash).cloned();
            let parent = match parent_in_staged {
                Some(p) => p,
                None => match self.store.get_header_entry(&header.prev_hash) {
                    Ok(Some(p)) => match self.has_invalid_ancestor(p.hash) {
                        Ok(true) => {
                            error = Some(ChainError::InvalidBlock(
                                "header builds on an invalidated ancestor".into(),
                            ));
                            break;
                        }
                        Ok(false) => p,
                        Err(e) => {
                            error = Some(e);
                            break;
                        }
                    },
                    Ok(None) => {
                        error = Some(ChainError::UnknownParent);
                        break;
                    }
                    Err(e) => {
                        error = Some(e.into());
                        break;
                    }
                },
            };

            let height = parent.height + 1;
            let mtp = self.median_time_past_with_staged(parent.hash, &staged);
            if header.timestamp <= mtp {
                error = Some(ChainError::BadTimestamp(format!(
                    "timestamp {} <= median-time-past {mtp}",
                    header.timestamp
                )));
                break;
            }
            if header.timestamp > now + MAX_FUTURE_BLOCK_TIME {
                error = Some(ChainError::BadTimestamp(format!(
                    "timestamp {} too far in future (now {now})",
                    header.timestamp
                )));
                break;
            }

            let recent =
                self.recent_headers_ending_at_with_staged(parent.hash, LWMA_WINDOW + 1, &staged);
            let expected_bits = next_target_bits(&self.params, &recent);
            if header.target_bits != expected_bits {
                error = Some(ChainError::BadTargetBits {
                    got: header.target_bits,
                    expected: expected_bits,
                });
                break;
            }

            let block_work = match work_from_bits(header.target_bits) {
                Ok(w) => w,
                Err(e) => {
                    error = Some(e.into());
                    break;
                }
            };
            let cum_work = parent.cum_work.saturating_add(block_work);
            let seed = self.randomx_seed_for_with_staged(height, parent.hash, &staged);
            let entry = StoredHeaderEntry {
                height,
                hash,
                cum_work,
                header: header.clone(),
                flags: 0,
            };
            staged.insert(hash, entry.clone());
            prepared.push(PreparedHeader { entry, seed });
        }

        PreparedHeaderBatch {
            prepared,
            known_count,
            max_known,
            error,
        }
    }

    /// Phase 3 of batched headers-first validation: atomically persists a batch of PoW-verified
    /// headers in ONE `redb` write transaction, re-checking against concurrent insertions or
    /// invalidations. Returns `(newly_inserted_count, max_tip_height_and_hash)`.
    pub fn commit_headers_batch(
        &mut self,
        verified: Vec<PreparedHeader>,
    ) -> Result<(usize, Option<(u64, Hash32)>), ChainError> {
        if verified.is_empty() {
            return Ok((0, None));
        }
        let mut to_insert: Vec<StoredHeaderEntry> = Vec::with_capacity(verified.len());
        let mut staged_map: HashMap<Hash32, StoredHeaderEntry> =
            HashMap::with_capacity(verified.len());
        let mut max_tip: Option<(u64, Hash32)> = None;
        let mut best_candidate: Option<StoredHeaderEntry> = None;

        for item in verified {
            let entry = item.entry;
            if self.invalid_headers.contains(&entry.hash) {
                break;
            }
            if let Some(existing) = self.store.get_header_entry(&entry.hash)? {
                if max_tip.map(|(mh, _)| existing.height > mh).unwrap_or(true) {
                    max_tip = Some((existing.height, existing.hash));
                }
                continue;
            }
            let parent_ok = if staged_map.contains_key(&entry.header.prev_hash) {
                true
            } else if self
                .store
                .get_header_entry(&entry.header.prev_hash)?
                .is_some()
            {
                !self.has_invalid_ancestor(entry.header.prev_hash)?
            } else {
                false
            };
            if !parent_ok {
                break;
            }
            if max_tip.map(|(mh, _)| entry.height > mh).unwrap_or(true) {
                max_tip = Some((entry.height, entry.hash));
            }
            if best_candidate
                .as_ref()
                .map(|b| entry.cum_work > b.cum_work)
                .unwrap_or(true)
            {
                best_candidate = Some(entry.clone());
            }
            staged_map.insert(entry.hash, entry.clone());
            to_insert.push(entry);
        }

        if to_insert.is_empty() {
            return Ok((0, max_tip));
        }

        let (became_best, best_header_update, new_best_entry) = match best_candidate {
            Some(ref cand) if cand.cum_work > self.best_header_entry.cum_work => {
                let updates = self.compute_best_header_updates_with_staged(cand, &staged_map)?;
                (
                    true,
                    Some((
                        self.best_header_entry.height,
                        updates,
                        cand.hash,
                        cand.height,
                    )),
                    Some(cand.clone()),
                )
            }
            _ => (false, None, None),
        };

        let inserted = to_insert.len();
        self.store
            .put_headers_batch(&to_insert, best_header_update)?;
        if became_best {
            if let Some(best) = new_best_entry {
                self.best_header_entry = best.into();
                self.best_header_body_validated = false;
            }
        }
        Ok((inserted, max_tip))
    }

    fn has_invalid_ancestor(&self, mut cursor: Hash32) -> Result<bool, ChainError> {
        if self.invalid_headers.is_empty() {
            return Ok(false);
        }
        loop {
            if self.invalid_headers.contains(&cursor) {
                return Ok(true);
            }
            let Some(entry) = self.store.get_header_entry(&cursor)? else {
                return Ok(false);
            };
            // Every block on the active chain is body-validated all the way to genesis.
            if self.store.get_active_hash_at(entry.height)? == Some(entry.hash) {
                return Ok(false);
            }
            if entry.height == 0 {
                return Ok(false);
            }
            cursor = entry.header.prev_hash;
        }
    }

    fn mark_header_invalid(&mut self, hash: Hash32) -> Result<(), ChainError> {
        if hash == self.genesis_hash() {
            return Ok(());
        }
        let new_best = self.store.mark_header_invalid(&hash)?;
        self.invalid_headers.insert(hash);
        self.best_header_body_validated = new_best.is_body_validated();
        self.best_header_entry = new_best.into();
        Ok(())
    }

    /// Returns `true` iff the txid or wtxid Merkle tree exhibits CVE-2012-2459 odd-leaf/subtree
    /// duplication malleability (adjacent equal sibling hashes at a level of length > 2), meaning
    /// a shorter honest transaction list can share the exact same `merkle_root`.
    fn has_merkle_malleability(txs: &[Transaction]) -> bool {
        fn tree_malleated(leaves: &[Hash32]) -> bool {
            if leaves.len() <= 2 {
                return false;
            }
            let mut level: Vec<Hash32> = leaves
                .iter()
                .map(|leaf| blake3_domain(b"scruple-merkle-leaf", leaf))
                .collect();
            while level.len() > 2 {
                let mut next = Vec::with_capacity(level.len().div_ceil(2));
                for pair in level.chunks(2) {
                    if pair.len() == 2 && pair[0] == pair[1] {
                        return true;
                    }
                    let left = pair[0];
                    let right = if pair.len() == 2 { pair[1] } else { pair[0] };
                    let mut hasher = blake3::Hasher::new();
                    hasher.update(b"scruple-merkle-node");
                    hasher.update(&left);
                    hasher.update(&right);
                    next.push(*hasher.finalize().as_bytes());
                }
                level = next;
            }
            false
        }
        let txids: Vec<Hash32> = txs.iter().map(Transaction::txid).collect();
        if tree_malleated(&txids) {
            return true;
        }
        let wtxids: Vec<Hash32> = txs.iter().map(Transaction::wtxid).collect();
        tree_malleated(&wtxids)
    }

    // -----------------------------------------------------------------------
    // RandomX seed & header validation helpers
    // -----------------------------------------------------------------------

    /// Compute the RandomX seed hash required for a block at `height` along a chain ending at `parent_hash`.
    pub fn randomx_seed_for(&self, height: u64, parent_hash: Hash32) -> Hash32 {
        match randomx_seed_height(height) {
            None => genesis_randomx_seed(&self.params),
            Some(seed_h) => self
                .ancestor_hash(parent_hash, seed_h)
                .unwrap_or_else(|| genesis_randomx_seed(&self.params)),
        }
    }

    fn ancestor_hash(&self, mut cursor: Hash32, target_height: u64) -> Option<Hash32> {
        // Fast path if cursor is on the active chain or best header chain.
        if let Ok(Some(entry)) = self.store.get_header_entry(&cursor) {
            if target_height <= entry.height {
                if self.store.get_active_hash_at(entry.height).ok().flatten() == Some(cursor) {
                    return self.store.get_active_hash_at(target_height).ok().flatten();
                }
                if self
                    .store
                    .get_best_header_hash_at(entry.height)
                    .ok()
                    .flatten()
                    == Some(cursor)
                {
                    return self
                        .store
                        .get_best_header_hash_at(target_height)
                        .ok()
                        .flatten();
                }
            }
        }
        while let Ok(Some(entry)) = self.store.get_header_entry(&cursor) {
            if entry.height == target_height {
                return Some(entry.hash);
            }
            if entry.height < target_height || entry.height == 0 {
                return None;
            }
            cursor = entry.header.prev_hash;
        }
        None
    }

    fn randomx_seed_for_with_staged(
        &self,
        height: u64,
        parent_hash: Hash32,
        staged: &HashMap<Hash32, StoredHeaderEntry>,
    ) -> Hash32 {
        match randomx_seed_height(height) {
            None => genesis_randomx_seed(&self.params),
            Some(seed_h) => {
                let mut cursor = parent_hash;
                while let Some(entry) = staged.get(&cursor) {
                    if entry.height == seed_h {
                        return entry.hash;
                    }
                    if entry.height < seed_h || entry.height == 0 {
                        return genesis_randomx_seed(&self.params);
                    }
                    cursor = entry.header.prev_hash;
                }
                self.ancestor_hash(cursor, seed_h)
                    .unwrap_or_else(|| genesis_randomx_seed(&self.params))
            }
        }
    }

    fn recent_headers_ending_at(&self, mut cursor: Hash32, count: usize) -> Vec<BlockHeader> {
        let mut rev = Vec::with_capacity(count);
        while rev.len() < count {
            let Ok(Some(entry)) = self.store.get_header_entry(&cursor) else {
                break;
            };
            let prev = entry.header.prev_hash;
            rev.push(entry.header);
            if entry.height == 0 {
                break;
            }
            cursor = prev;
        }
        rev.reverse();
        rev
    }

    fn recent_headers_ending_at_with_staged(
        &self,
        mut cursor: Hash32,
        count: usize,
        staged: &HashMap<Hash32, StoredHeaderEntry>,
    ) -> Vec<BlockHeader> {
        let mut rev = Vec::with_capacity(count);
        while rev.len() < count {
            if let Some(entry) = staged.get(&cursor) {
                let prev = entry.header.prev_hash;
                rev.push(entry.header.clone());
                if entry.height == 0 {
                    break;
                }
                cursor = prev;
                continue;
            }
            let Ok(Some(entry)) = self.store.get_header_entry(&cursor) else {
                break;
            };
            let prev = entry.header.prev_hash;
            rev.push(entry.header);
            if entry.height == 0 {
                break;
            }
            cursor = prev;
        }
        rev.reverse();
        rev
    }

    fn median_time_past(&self, parent_hash: Hash32) -> u64 {
        let headers = self.recent_headers_ending_at(parent_hash, 11);
        let mut times: Vec<u64> = headers.iter().map(|h| h.timestamp).collect();
        times.sort_unstable();
        times[times.len() / 2]
    }

    fn median_time_past_with_staged(
        &self,
        parent_hash: Hash32,
        staged: &HashMap<Hash32, StoredHeaderEntry>,
    ) -> u64 {
        let headers = self.recent_headers_ending_at_with_staged(parent_hash, 11, staged);
        let mut times: Vec<u64> = headers.iter().map(|h| h.timestamp).collect();
        times.sort_unstable();
        times[times.len() / 2]
    }

    /// Cheap, zero-RandomX header validation against an already-loaded parent header: checks
    /// version, MTP-11 & max-future timestamps, LWMA difficulty, cumulative work, and RandomX seed.
    fn validate_header_cheap_against_parent(
        &self,
        header: &BlockHeader,
        parent: &StoredHeaderEntry,
    ) -> Result<(u64, U256, Hash32), ChainError> {
        if header.version != BLOCK_VERSION {
            return Err(ChainError::BadVersion(header.version));
        }
        let height = parent.height + 1;

        // Timestamp checks: strictly greater than MTP-11, and not too far in the future.
        let mtp = self.median_time_past(parent.hash);
        if header.timestamp <= mtp {
            return Err(ChainError::BadTimestamp(format!(
                "timestamp {} <= median-time-past {mtp}",
                header.timestamp
            )));
        }
        let now = now_unix_secs();
        if header.timestamp > now + MAX_FUTURE_BLOCK_TIME {
            return Err(ChainError::BadTimestamp(format!(
                "timestamp {} too far in future (now {now})",
                header.timestamp
            )));
        }

        // Exact LWMA difficulty check.
        let recent = self.recent_headers_ending_at(parent.hash, LWMA_WINDOW + 1);
        let expected_bits = next_target_bits(&self.params, &recent);
        if header.target_bits != expected_bits {
            return Err(ChainError::BadTargetBits {
                got: header.target_bits,
                expected: expected_bits,
            });
        }

        let block_work = work_from_bits(header.target_bits)?;
        let cum_work = parent.cum_work.saturating_add(block_work);
        let seed = self.randomx_seed_for(height, parent.hash);
        Ok((height, cum_work, seed))
    }

    fn validate_header_against_parent(
        &self,
        header: &BlockHeader,
        pow: &mut RandomXEngine,
    ) -> Result<(u64, U256), ChainError> {
        let parent = self
            .store
            .get_header_entry(&header.prev_hash)?
            .ok_or(ChainError::UnknownParent)?;
        let (height, cum_work, seed) =
            self.validate_header_cheap_against_parent(header, &parent)?;

        // RandomX PoW check.
        if !pow.verify_header(seed, header)? {
            return Err(ChainError::InvalidPow);
        }

        Ok((height, cum_work))
    }

    /// Compute `(height, hash)` updates needed for `BEST_HEADER_HEIGHT_TABLE` to point to `new_tip`.
    fn compute_best_header_updates(
        &self,
        new_tip: &StoredHeaderEntry,
    ) -> Result<Vec<(u64, Hash32)>, ChainError> {
        let empty = HashMap::new();
        self.compute_best_header_updates_with_staged(new_tip, &empty)
    }

    fn compute_best_header_updates_with_staged(
        &self,
        new_tip: &StoredHeaderEntry,
        staged: &HashMap<Hash32, StoredHeaderEntry>,
    ) -> Result<Vec<(u64, Hash32)>, ChainError> {
        let mut updates = vec![(new_tip.height, new_tip.hash)];
        let mut cursor = new_tip.header.prev_hash;
        loop {
            let entry = if let Some(e) = staged.get(&cursor) {
                e.clone()
            } else if let Some(e) = self.store.get_header_entry(&cursor)? {
                e
            } else {
                break;
            };
            if self.store.get_best_header_hash_at(entry.height)? == Some(entry.hash) {
                break;
            }
            updates.push((entry.height, entry.hash));
            if entry.height == 0 {
                break;
            }
            cursor = entry.header.prev_hash;
        }
        updates.reverse();
        Ok(updates)
    }

    /// Find the common ancestor height & hash between active tip and `parent_hash`,
    /// returning `(fork_height, active_hashes_to_rollback_newest_first, side_hashes_to_apply_oldest_first)`.
    fn find_reorg_path(
        &self,
        parent_hash: Hash32,
    ) -> Result<(u64, Vec<Hash32>, Vec<Hash32>), ChainError> {
        #[cfg(test)]
        self.find_reorg_path_calls.fetch_add(1, Ordering::SeqCst);

        // Walk back from `parent_hash` until hitting a block on `ACTIVE_HEIGHT_TABLE`.
        let mut side_rev = Vec::new();
        let mut cursor = parent_hash;
        let fork_height = loop {
            let entry = self
                .store
                .get_header_entry(&cursor)?
                .ok_or(ChainError::UnknownParent)?;
            if self.store.get_active_hash_at(entry.height)? == Some(entry.hash) {
                break entry.height;
            }
            side_rev.push(entry.hash);
            if entry.height == 0 {
                return Err(ChainError::UnknownParent);
            }
            cursor = entry.header.prev_hash;
        };
        side_rev.reverse();

        // Active hashes to disconnect (from current tip down to fork_height + 1).
        let mut rollback = Vec::new();
        let mut h = self.height();
        while h > fork_height {
            let hash = self.store.get_active_hash_at(h)?.ok_or_else(|| {
                StorageError::Corrupt(format!("missing active hash at height {h}"))
            })?;
            rollback.push(hash);
            h -= 1;
        }

        Ok((fork_height, rollback, side_rev))
    }

    // -----------------------------------------------------------------------
    // Transaction validation & DoS-hardened mempool
    // -----------------------------------------------------------------------

    /// Validate a transaction against an explicit UTXO map and target block height.
    /// Returns the transaction fee on success.
    pub fn validate_tx(
        params: &NetworkParams,
        tx: &Transaction,
        utxos: &HashMap<OutPoint, Utxo>,
        spend_height: u64,
    ) -> Result<u64, ChainError> {
        Self::validate_tx_with_lookup(params, tx, spend_height, |op| Ok(utxos.get(op).cloned()))
    }

    fn validate_tx_with_lookup<F>(
        params: &NetworkParams,
        tx: &Transaction,
        spend_height: u64,
        lookup: F,
    ) -> Result<u64, ChainError>
    where
        F: FnMut(&OutPoint) -> Result<Option<Utxo>, ChainError>,
    {
        let (fee, spent_utxos) = Self::check_tx_without_sigs(params, tx, spend_height, lookup)?;
        Self::verify_tx_sigs(tx, &spent_utxos)?;
        Ok(fee)
    }

    /// Run signature verification inside `catch_unwind` so a panic in the single-threaded (`< 4`
    /// jobs) path maps cleanly to `ChainError::InvalidTx` instead of unwinding through and
    /// poisoning the `Mutex<ChainState>` (matching the multi-threaded `>= 4`-job worker branch).
    fn catch_sig_verify_panic<F>(f: F) -> Result<(), ChainError>
    where
        F: FnOnce() -> Result<(), ChainError>,
    {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
            .map_err(|_| ChainError::InvalidTx("signature verification panicked".into()))?
    }

    /// Verify every compressed SQIsign Round-3 signature (single-sig and M-of-N multisig) over
    /// the reorg-safe sighash, catching any panic inside the crypto verifier.
    fn verify_tx_sigs(tx: &Transaction, spent_utxos: &[Utxo]) -> Result<(), ChainError> {
        Self::catch_sig_verify_panic(|| {
            let sighash = tx.sighash(spent_utxos);
            for a in &tx.auth {
                match a {
                    TxAuth::SingleSig { pubkey, sig } => {
                        verify_signature(pubkey, &sighash, sig).map_err(|e| {
                            ChainError::InvalidTx(format!("SQIsign verification failed: {e}"))
                        })?;
                    }
                    TxAuth::Multisig {
                        threshold,
                        pubkeys,
                        sigs,
                    } => {
                        if *threshold == 0
                            || pubkeys.is_empty()
                            || pubkeys.len() > MAX_MULTISIG_KEYS
                            || (*threshold as usize) > pubkeys.len()
                            || sigs.len() != *threshold as usize
                        {
                            return Err(ChainError::InvalidTx(
                                "invalid multisig auth structure".into(),
                            ));
                        }
                        for (signer_idx, sig) in sigs {
                            let pk = pubkeys.get(*signer_idx as usize).ok_or_else(|| {
                                ChainError::InvalidTx(format!(
                                    "multisig signer index {signer_idx} out of bounds"
                                ))
                            })?;
                            verify_signature(pk, &sighash, sig).map_err(|e| {
                                ChainError::InvalidTx(format!(
                                    "SQIsign multisig verification failed for signer {signer_idx}: {e}"
                                ))
                            })?;
                        }
                    }
                }
            }
            Ok(())
        })
    }

    /// Exact zero-allocation serialized wire length of `tx` (matches `tx.to_bytes().len()`).
    fn tx_encoded_len(tx: &Transaction) -> usize {
        let mut len = 1usize; // coinbase / normal flag
        match tx.coinbase_height {
            Some(h) => {
                len = len.saturating_add(varint_encoded_len(h));
            }
            None => {
                len = len.saturating_add(varint_encoded_len(tx.inputs.len() as u64));
                for inp in &tx.inputs {
                    len = len.saturating_add(outpoint_encoded_len(inp));
                }
            }
        }
        len = len.saturating_add(varint_encoded_len(tx.outputs.len() as u64));
        for out in &tx.outputs {
            len = len.saturating_add(output_encoded_len(out));
        }
        if !tx.is_coinbase() {
            len = len.saturating_add(varint_encoded_len(tx.auth.len() as u64));
            for a in &tx.auth {
                len = len.saturating_add(a.encoded_len());
            }
        }
        len
    }

    /// Exact zero-allocation serialized wire length of `block` (matches `block.to_bytes().len()`).
    fn block_encoded_len(block: &Block) -> usize {
        let mut len = BlockHeader::BYTE_LEN
            .saturating_add(varint_encoded_len(block.transactions.len() as u64));
        for tx in &block.transactions {
            len = len.saturating_add(Self::tx_encoded_len(tx));
        }
        len
    }

    /// Stateless, lock-free consensus structural checks on a non-coinbase transaction:
    /// counts, exact wire size `<= MAX_TX_SIZE`, input/output canonical sorting, output
    /// validity/overflow, and `auth` structural + strict ascending order.
    /// Returns the exact encoded wire length on success.
    pub fn check_tx_structural(tx: &Transaction) -> Result<usize, ChainError> {
        let (encoded_len, _total_out, _auth_addrs) = Self::check_tx_structural_details(tx)?;
        Ok(encoded_len)
    }

    fn check_tx_structural_details(
        tx: &Transaction,
    ) -> Result<TxStructuralDetails, ChainError> {
        if tx.is_coinbase() {
            return Err(ChainError::InvalidTx("unexpected coinbase tx".into()));
        }
        if tx.inputs.is_empty() || tx.inputs.len() > MAX_TX_IO {
            return Err(ChainError::InvalidTx("invalid input count".into()));
        }
        if tx.outputs.is_empty() || tx.outputs.len() > MAX_TX_IO {
            return Err(ChainError::InvalidTx("invalid output count".into()));
        }
        if tx.auth.is_empty() || tx.auth.len() > tx.inputs.len() {
            return Err(ChainError::InvalidTx("invalid auth count".into()));
        }
        let encoded_len = Self::tx_encoded_len(tx);
        if encoded_len > MAX_TX_SIZE {
            return Err(ChainError::InvalidTx(format!(
                "tx size {encoded_len} exceeds max {MAX_TX_SIZE}"
            )));
        }

        // Canonical strict ascending order of inputs (also guarantees zero duplicate inputs).
        for w in tx.inputs.windows(2) {
            if w[0] >= w[1] {
                return Err(ChainError::InvalidTx(
                    "inputs must be strictly sorted ascending".into(),
                ));
            }
        }

        // Canonical non-decreasing order of outputs (prevents change-position fingerprinting).
        for w in tx.outputs.windows(2) {
            if w[0] > w[1] {
                return Err(ChainError::InvalidTx(
                    "outputs must be canonically sorted".into(),
                ));
            }
        }

        // Validate outputs (version + consensus non-zero minimum + no overflow).
        // Note: the higher `DUST_FLOOR` (5,000 grains) is enforced as a non-consensus mempool/relay
        // and wallet policy so nodes can adapt to fee/price shifts without a consensus hard fork.
        let mut total_out: u64 = 0;
        for out in &tx.outputs {
            if !is_supported_addr_version(out.addr_version) {
                return Err(ChainError::InvalidTx(format!(
                    "unsupported output address version {}",
                    out.addr_version
                )));
            }
            if out.amount < CONSENSUS_MIN_OUTPUT {
                return Err(ChainError::InvalidTx(format!(
                    "output amount {} below consensus minimum {CONSENSUS_MIN_OUTPUT}",
                    out.amount
                )));
            }
            total_out = total_out
                .checked_add(out.amount)
                .ok_or_else(|| ChainError::InvalidTx("output sum overflow".into()))?;
        }

        // Validate auth structural invariants and canonical strict ascending order BEFORE touching
        // UTXO storage so malformed/unsorted auth fails in O(auth) with zero database reads.
        let mut auth_addrs: Vec<(u8, Hash32)> = Vec::with_capacity(tx.auth.len());
        for a in &tx.auth {
            a.validate_structure().map_err(ChainError::InvalidTx)?;
            auth_addrs.push((a.addr_version(), a.addr_hash()));
        }
        for w in auth_addrs.windows(2) {
            if w[0] >= w[1] {
                return Err(ChainError::InvalidTx(
                    "auth entries must be strictly sorted by (addr_version, addr_hash)".into(),
                ));
            }
        }

        Ok((encoded_len, total_out, auth_addrs))
    }

    /// All consensus transaction checks EXCEPT the (expensive) SQIsign verification.
    /// Returns `(fee, spent_utxos)`; callers must run `verify_tx_sigs` before accepting the tx.
    fn check_tx_without_sigs<F>(
        params: &NetworkParams,
        tx: &Transaction,
        spend_height: u64,
        mut lookup: F,
    ) -> Result<(u64, Vec<Utxo>), ChainError>
    where
        F: FnMut(&OutPoint) -> Result<Option<Utxo>, ChainError>,
    {
        let (_encoded_len, total_out, auth_addrs) = Self::check_tx_structural_details(tx)?;

        // Resolve UTXOs, check maturity, sum inputs, collect required signer (addr_version, addr_hash) pairs.
        let mut spent_utxos = Vec::with_capacity(tx.inputs.len());
        let mut required_addrs: BTreeSet<(u8, Hash32)> = BTreeSet::new();
        let mut total_in: u64 = 0;
        for op in &tx.inputs {
            let utxo = lookup(op)?.ok_or_else(|| {
                ChainError::InvalidTx(format!("missing or already-spent UTXO {op:?}"))
            })?;
            if !is_supported_addr_version(utxo.output.addr_version) {
                return Err(ChainError::InvalidTx(format!(
                    "unsupported spent UTXO address version {}",
                    utxo.output.addr_version
                )));
            }
            if utxo.is_coinbase && spend_height < op.height.saturating_add(params.coinbase_maturity)
            {
                return Err(ChainError::InvalidTx(format!(
                    "immature coinbase UTXO at height {} (spend height {spend_height})",
                    op.height
                )));
            }
            total_in = total_in
                .checked_add(utxo.output.amount)
                .ok_or_else(|| ChainError::InvalidTx("input sum overflow".into()))?;
            required_addrs.insert((utxo.output.addr_version, utxo.output.addr_hash));
            spent_utxos.push(utxo);
        }

        if total_in < total_out {
            return Err(ChainError::InvalidTx(format!(
                "insufficient input value ({total_in} < {total_out})"
            )));
        }

        let expected_addrs: Vec<(u8, Hash32)> = required_addrs.into_iter().collect();
        if auth_addrs != expected_addrs {
            return Err(ChainError::InvalidTx(
                "auth entries do not match spent UTXO addresses".into(),
            ));
        }

        Ok((total_in - total_out, spent_utxos))
    }

    /// Run `check_tx_without_sigs` purely in memory against a pre-resolved `spent_utxos` slice
    /// (zero `redb` I/O under lock when `PreverifiedTx.tip_hash == Some(self.tip_hash())`).
    fn check_tx_without_sigs_against_utxos(
        &self,
        tx: &Transaction,
        spend_height: u64,
        spent_utxos: &[Utxo],
    ) -> Result<(u64, Vec<Utxo>), ChainError> {
        if spent_utxos.len() != tx.inputs.len() {
            return Err(ChainError::StalePreverified);
        }
        let mut idx = 0usize;
        Self::check_tx_without_sigs(&self.params, tx, spend_height, |_op| {
            let u = spent_utxos.get(idx).cloned();
            idx += 1;
            Ok(u)
        })
    }

    /// Resolve UTXOs for `tx` inside a `*_preverified` commit path:
    /// - When `preverified` is `Some(pv)` with `pv.tip_hash == Some(self.tip_hash())`: validates
    ///   strictly in memory against `pv.spent_utxos` (ZERO `redb` I/O under lock!).
    /// - When `preverified` is `Some(pv)` with a mismatched `tip_hash` (or mismatched `wtxid`/len):
    ///   returns `Err(ChainError::StalePreverified)` immediately so the caller retries off-lock.
    /// - When `preverified` is `Some(pv)` with `tip_hash == None` (legacy 3-arg caller): checks
    ///   against `self.store` and returns `Err(ChainError::StalePreverified)` if UTXOs diverged.
    /// - When `preverified` is `None` (direct in-lock `add_to_mempool` / `add_rbf_bump` / `add_dsproof`):
    ///   resolves against `self.store` in a single read transaction.
    fn resolve_preverified_tx_utxos(
        &self,
        tx: &Transaction,
        wtxid: Hash32,
        spend_height: u64,
        preverified: Option<&PreverifiedTx>,
    ) -> Result<(u64, Vec<Utxo>), ChainError> {
        if let Some(pv) = preverified {
            if pv.wtxid != wtxid || pv.spent_utxos.len() != tx.inputs.len() {
                return Err(ChainError::StalePreverified);
            }
            if let Some(pv_tip) = pv.tip_hash {
                if pv_tip != self.tip_hash() {
                    return Err(ChainError::StalePreverified);
                }
                return self.check_tx_without_sigs_against_utxos(
                    tx,
                    spend_height,
                    &pv.spent_utxos,
                );
            }
            let (fee, spent) = self.check_tx_without_sigs_in_store(tx, spend_height, None)?;
            if spent != pv.spent_utxos {
                return Err(ChainError::StalePreverified);
            }
            return Ok((fee, spent));
        }
        self.check_tx_without_sigs_in_store(tx, spend_height, None)
    }

    /// Run `check_tx_without_sigs` against either a matching off-lock [`UtxoSnapshot`] (zero redb
    /// I/O under lock) or a single batched `redb` read transaction (short-circuiting on first miss),
    /// always running cheap structural checks before touching storage.
    fn check_tx_without_sigs_in_store(
        &self,
        tx: &Transaction,
        spend_height: u64,
        snapshot: Option<&UtxoSnapshot>,
    ) -> Result<(u64, Vec<Utxo>), ChainError> {
        let _ = Self::check_tx_structural(tx)?;
        if let Some(snap) = snapshot {
            if snap.tip_hash == self.tip_hash() && snap.utxos.len() == tx.inputs.len() {
                let mut idx = 0usize;
                return Self::check_tx_without_sigs(&self.params, tx, spend_height, |_op| {
                    let u = snap.utxos.get(idx).and_then(|o| o.clone());
                    idx += 1;
                    Ok(u)
                });
            }
        }
        self.store.with_utxo_table(|lookup| {
            Self::check_tx_without_sigs(&self.params, tx, spend_height, |op| Ok(lookup(op)?))
        })
    }

    /// Cheap re-check that every input in `inputs` still resolves to the exact `Utxo` (same
    /// `txid` and `Output`) it was validated against and that coinbase maturity still holds at
    /// `spend_height` (a reorg to a heavier-but-shorter chain can lower the height).
    /// Resolves all inputs inside a single `redb` read transaction.
    fn tx_inputs_match_recorded(
        &self,
        inputs: &[OutPoint],
        recorded: &[Utxo],
        spend_height: u64,
    ) -> bool {
        if recorded.len() != inputs.len() {
            return false;
        }
        for (op, rec) in inputs.iter().zip(recorded.iter()) {
            if rec.is_coinbase
                && spend_height < op.height.saturating_add(self.params.coinbase_maturity)
            {
                return false;
            }
        }
        self.store
            .with_utxo_table::<bool, StorageError, _>(|lookup| {
                for (op, rec) in inputs.iter().zip(recorded.iter()) {
                    match lookup(op)? {
                        Some(cur) if cur == *rec => {}
                        _ => return Ok(false),
                    }
                }
                Ok(true)
            })
            .unwrap_or(false)
    }

    /// Cheap re-check of an already-admitted mempool entry against the current UTXO set.
    fn mempool_entry_still_valid(&self, entry: &MempoolEntry, spend_height: u64) -> bool {
        self.tx_inputs_match_recorded(&entry.tx.inputs, &entry.spent_utxos, spend_height)
    }

    /// Cheap non-consensus mempool/relay standardness checks:
    /// - Anti-dust floor (`DUST_FLOOR` = 5,000 grains per output).
    /// - Anti-UTXO-bloat output cap (`MAX_STANDARD_TX_OUTPUTS` = 64 outputs per tx).
    fn check_mempool_policy(tx: &Transaction) -> Result<(), ChainError> {
        if tx.outputs.len() > MAX_STANDARD_TX_OUTPUTS {
            return Err(ChainError::InvalidTx(format!(
                "non-standard tx: output count {} exceeds standard limit {MAX_STANDARD_TX_OUTPUTS}",
                tx.outputs.len()
            )));
        }
        for out in &tx.outputs {
            if out.amount < DUST_FLOOR {
                return Err(ChainError::InvalidTx(format!(
                    "output amount {} below dust floor {DUST_FLOOR}",
                    out.amount
                )));
            }
        }
        Ok(())
    }

    /// Non-consensus mempool/relay O(1) hint pre-check on a single `TxAuth` entry.
    ///
    /// Strictly decodes keys/signatures first (mapping malformed encodings to `SQIsign verification
    /// failed` so forged spam is penalized) and rejects the `hint_p == 0` search-past-128 fallback
    /// on non-zero curve coefficients as `non-standard tx:` before `verify_signature` can enter
    /// the 1,024-iteration `find_nqr_factor` loop.
    fn check_auth_sig_hints(a: &TxAuth) -> Result<(), ChainError> {
        a.validate_structure().map_err(ChainError::InvalidTx)?;
        match a {
            TxAuth::SingleSig { pubkey, sig } => match check_signature_hints_fast(pubkey, sig) {
                Ok(()) => Ok(()),
                Err(CryptoError::NonCanonicalHint) => Err(ChainError::InvalidTx(
                    "non-standard tx: non-canonical SQIsign basis hint".into(),
                )),
                Err(e) => Err(ChainError::InvalidTx(format!(
                    "SQIsign verification failed: {e}"
                ))),
            },
            TxAuth::Multisig { pubkeys, sigs, .. } => {
                for (signer_idx, sig) in sigs {
                    let pk = pubkeys.get(*signer_idx as usize).ok_or_else(|| {
                        ChainError::InvalidTx(format!(
                            "multisig signer index {signer_idx} out of bounds"
                        ))
                    })?;
                    match check_signature_hints_fast(pk, sig) {
                        Ok(()) => {}
                        Err(CryptoError::NonCanonicalHint) => {
                            return Err(ChainError::InvalidTx(format!(
                                "non-standard tx: non-canonical SQIsign basis hint for signer {signer_idx}"
                            )));
                        }
                        Err(e) => {
                            return Err(ChainError::InvalidTx(format!(
                                "SQIsign multisig verification failed for signer {signer_idx}: {e}"
                            )));
                        }
                    }
                }
                Ok(())
            }
        }
    }

    /// Non-consensus mempool/relay O(1) hint pre-check across all `TxAuth` entries of `tx`.
    fn check_mempool_sig_hints(tx: &Transaction) -> Result<(), ChainError> {
        for a in &tx.auth {
            Self::check_auth_sig_hints(a)?;
        }
        Ok(())
    }

    /// Non-consensus mempool/relay anti-inscription check on `TxAuth::Multisig` entries:
    /// verifies that every **non-signing** cosigner public key encodes a valid SQIsign Level 1
    /// supersingular curve with canonical `hint_pk` and full `E[2^f]` torsion basis.
    ///
    /// Runs **before** `verify_tx_sigs` so an attacker cannot pack a 100 KB transaction full of
    /// valid SQIsign signatures alongside one invalid non-signing cosigner pubkey to amplify CPU
    /// load with zero ban score. Rejected `wtxid`s and offending multisig `addr_hash`es are also
    /// cached in bounded tip-scoped LRU sets so replays short-circuit with zero cryptographic work.
    fn check_mempool_multisig_pubkeys(tx: &Transaction) -> Result<(), ChainError> {
        Self::catch_sig_verify_panic(|| {
            for a in &tx.auth {
                if let TxAuth::Multisig { pubkeys, sigs, .. } = a {
                    for (idx, pk) in pubkeys.iter().enumerate() {
                        if sigs
                            .iter()
                            .any(|(signer_idx, _)| *signer_idx as usize == idx)
                        {
                            continue;
                        }
                        validate_public_key_curve(pk).map_err(|_| {
                            ChainError::InvalidTx(format!(
                                "non-standard tx: invalid SQIsign curve in cosigner pubkey #{idx} for {}",
                                hex::encode(a.addr_hash())
                            ))
                        })?;
                    }
                }
            }
            Ok(())
        })
    }

    /// Record a rejected non-standard transaction (`wtxid` and, when applicable, offending
    /// multisig `addr_hash`) in bounded touch-on-hit LRU caches cleared on tip change.
    pub fn record_rejected_nonstandard(&mut self, wtxid: Hash32, err_msg: &str) {
        if !err_msg.starts_with("non-standard tx:") {
            return;
        }
        self.rejected_nonstandard_wtxids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(wtxid);
        if let Some(hex_part) = err_msg.rsplit(" for ").next() {
            if hex_part.len() == 64 {
                if let Ok(bytes) = hex::decode(hex_part) {
                    if let Ok(addr_hash) = Hash32::try_from(bytes.as_slice()) {
                        self.rejected_nonstandard_multisig_addrs
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(addr_hash);
                    }
                }
            }
        }
    }

    fn has_cached_nonstandard_wtxid(&self, wtxid: &Hash32) -> bool {
        let mut cache = self
            .rejected_nonstandard_wtxids
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache.contains_and_touch(wtxid)
    }

    fn has_cached_nonstandard_multisig(&self, spent_utxos: &[Utxo]) -> bool {
        let mut cache = self
            .rejected_nonstandard_multisig_addrs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if cache.is_empty() {
            return false;
        }
        let mut hit = false;
        for u in spent_utxos {
            if u.output.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1
                && cache.contains_and_touch(&u.output.addr_hash)
            {
                hit = true;
            }
        }
        hit
    }

    /// Verify a single `TxAuth` entry (`SingleSig` or `Multisig`) against an arbitrary 32-byte digest.
    fn verify_single_auth(a: &TxAuth, digest: &Hash32) -> Result<(), ChainError> {
        Self::catch_sig_verify_panic(|| {
            Self::check_auth_sig_hints(a)?;
            match a {
                TxAuth::SingleSig { pubkey, sig } => verify_signature(pubkey, digest, sig)
                    .map_err(|e| {
                        ChainError::InvalidTx(format!("SQIsign verification failed: {e}"))
                    }),
                TxAuth::Multisig { pubkeys, sigs, .. } => {
                    for (signer_idx, sig) in sigs {
                        let pk = pubkeys.get(*signer_idx as usize).ok_or_else(|| {
                            ChainError::InvalidTx(format!(
                                "multisig signer index {signer_idx} out of bounds"
                            ))
                        })?;
                        verify_signature(pk, digest, sig).map_err(|e| {
                            ChainError::InvalidTx(format!(
                                "SQIsign multisig verification failed for signer {signer_idx}: {e}"
                            ))
                        })?;
                    }
                    Ok(())
                }
            }
        })
    }

    /// Cheap, read-only mempool preflight intended to run under a brief lock before running
    /// expensive SQIsign verification outside the lock via [`Self::verify_preverified_tx`].
    pub fn preflight_mempool_tx(&self, tx: &Transaction) -> Result<MempoolTxPreflight, ChainError> {
        self.preflight_mempool_tx_with_snapshot(tx, None)
    }

    /// Snapshot-aware mempool preflight: when `snapshot` was captured at the current `tip_hash`
    /// via [`UtxoReadHandle::resolve_utxos_snapshot`], runs with ZERO `redb` I/O under the
    /// `ChainState` lock; otherwise falls back to a single batched `redb` read transaction.
    pub fn preflight_mempool_tx_with_snapshot(
        &self,
        tx: &Transaction,
        snapshot: Option<&UtxoSnapshot>,
    ) -> Result<MempoolTxPreflight, ChainError> {
        let txid = tx.txid();
        let wtxid = tx.wtxid();
        if self.has_cached_nonstandard_wtxid(&wtxid) {
            return Err(ChainError::InvalidTx(
                "non-standard tx: cached rejected transaction".into(),
            ));
        }
        if let Some(existing) = self.mempool.get(&txid) {
            if existing.tx == *tx || existing.verified_alt_wtxids.contains(&wtxid) {
                return Ok(MempoolTxPreflight::AlreadyKnown {
                    txid,
                    fee: existing.fee,
                });
            }
            if existing.verified_alt_wtxids.len() >= MAX_ALT_AUTH_RECHECKS_PER_TX {
                return Err(ChainError::InvalidTx(
                    "non-standard tx: excessive alternate signatures for mempool txid".into(),
                ));
            }
            let next_height = self.height() + 1;
            let (_fee, spent) =
                self.check_tx_without_sigs_in_store(tx, next_height, snapshot)?;
            Self::check_mempool_sig_hints(tx)?;
            return Ok(MempoolTxPreflight::NeedsVerify {
                tip_hash: self.tip_hash(),
                spent_utxos: spent,
                check_multisig_curves: false,
            });
        }

        let next_height = self.height() + 1;
        let conflicts: Vec<(OutPoint, Hash32)> = tx
            .inputs
            .iter()
            .filter_map(|op| self.mempool_spent.get(op).map(|&orig| (*op, orig)))
            .collect();
        if !conflicts.is_empty() {
            if self.rbf_superseded.contains(&txid)
                || conflicts
                    .iter()
                    .all(|(op, orig)| self.has_active_dsproof_for(op, orig))
                || Self::tx_encoded_len(tx) > MAX_TX_SIZE
            {
                return Err(ChainError::InvalidTx(
                    "double-spend conflict in mempool".into(),
                ));
            }
            if let Ok((_fee, spent)) =
                self.check_tx_without_sigs_in_store(tx, next_height, snapshot)
            {
                Self::check_mempool_sig_hints(tx)?;
                return Ok(MempoolTxPreflight::NeedsVerify {
                    tip_hash: self.tip_hash(),
                    spent_utxos: spent,
                    check_multisig_curves: false,
                });
            }
            return Err(ChainError::InvalidTx(
                "double-spend conflict in mempool".into(),
            ));
        }

        let size = Self::tx_encoded_len(tx);
        if size > self.max_mempool_bytes {
            return Err(ChainError::MempoolFull);
        }
        let (fee, spent_utxos) =
            self.check_tx_without_sigs_in_store(tx, next_height, snapshot)?;
        if self.has_cached_nonstandard_multisig(&spent_utxos) {
            return Err(ChainError::InvalidTx(
                "non-standard tx: cached invalid multisig cosigner curve".into(),
            ));
        }
        Self::check_mempool_policy(tx)?;
        let min_fee = (size as u64).saturating_mul(MIN_RELAY_FEE_PER_BYTE);
        if fee < min_fee {
            return Err(ChainError::FeeTooLow { fee, min_fee, size });
        }
        let empty_excl = HashSet::new();
        let _ = self.plan_mempool_evictions(size, fee, self.mempool_bytes, &empty_excl)?;
        Self::check_mempool_sig_hints(tx)?;
        Ok(MempoolTxPreflight::NeedsVerify {
            tip_hash: self.tip_hash(),
            spent_utxos,
            check_multisig_curves: true,
        })
    }

    /// Run expensive SQIsign verification (and optional non-signing multisig curve validation)
    /// completely outside the `ChainState` lock, wrapped in `catch_sig_verify_panic`.
    ///
    /// `spent_utxos` must correspond 1-to-1 with `tx.inputs` (as returned by
    /// [`Self::preflight_mempool_tx`], [`Self::preflight_rbf_bump`], or
    /// [`Self::preflight_dsproof`]); returns `Err(ChainError::InvalidTx(_))` on length mismatch.
    pub fn verify_preverified_tx(
        tx: &Transaction,
        spent_utxos: Vec<Utxo>,
        check_multisig_curves: bool,
    ) -> Result<PreverifiedTx, ChainError> {
        if tx.inputs.len() != spent_utxos.len() {
            return Err(ChainError::InvalidTx(
                "spent_utxos length does not match transaction inputs".into(),
            ));
        }
        Self::catch_sig_verify_panic(|| {
            Self::check_mempool_sig_hints(tx)?;
            if check_multisig_curves {
                Self::check_mempool_multisig_pubkeys(tx)?;
            }
            Self::verify_tx_sigs(tx, &spent_utxos)
        })?;
        Ok(PreverifiedTx {
            wtxid: tx.wtxid(),
            tip_hash: None,
            spent_utxos,
            multisig_curves_checked: check_multisig_curves,
        })
    }

    /// Tip-bound variant of [`Self::verify_preverified_tx`] binding `tip_hash` into the returned
    /// [`PreverifiedTx`] so [`Self::add_to_mempool_preverified`] and [`Self::add_dsproof_preverified`]
    /// run with zero `redb` I/O and zero SQIsign work under lock (returning
    /// [`ChainError::StalePreverified`] if the active tip changed mid-flight).
    pub fn verify_preverified_tx_for_tip(
        tx: &Transaction,
        tip_hash: Hash32,
        spent_utxos: Vec<Utxo>,
        check_multisig_curves: bool,
    ) -> Result<PreverifiedTx, ChainError> {
        Self::verify_preverified_tx(tx, spent_utxos, check_multisig_curves)
            .map(|pv| pv.with_tip_hash(tip_hash))
    }

    /// Single source of truth for non-signature RBF bump validation shared by
    /// [`Self::preflight_rbf_bump`] and [`Self::add_rbf_bump_preverified`]: size/UTXO/policy,
    /// strict fee-rate & absolute-fee improvement, exact multiset output preservation, and
    /// shrink-proof structural matching.
    fn evaluate_rbf_bump_policy<'a>(
        &self,
        bump: &'a TxBump,
        new_txid: Hash32,
        new_wtxid: Hash32,
        conflicted_ids: &[Hash32],
        snapshot: Option<&UtxoSnapshot>,
        preverified_tx: Option<&PreverifiedTx>,
    ) -> Result<RbfBumpPlan<'a>, ChainError> {
        let size = Self::tx_encoded_len(&bump.tx);
        if size > self.max_mempool_bytes {
            return Err(ChainError::MempoolFull);
        }

        let next_height = self.height() + 1;
        let (fee, spent_utxos) = if preverified_tx.is_some() {
            self.resolve_preverified_tx_utxos(&bump.tx, new_wtxid, next_height, preverified_tx)?
        } else {
            self.check_tx_without_sigs_in_store(&bump.tx, next_height, snapshot)?
        };
        Self::check_mempool_policy(&bump.tx)?;

        let min_relay_fee = (size as u64).saturating_mul(MIN_RELAY_FEE_PER_BYTE);
        if fee < min_relay_fee {
            return Err(ChainError::FeeTooLow {
                fee,
                min_fee: min_relay_fee,
                size,
            });
        }

        // 1. Verify strict fee-rate and absolute fee improvement over ALL conflicted entries.
        let mut sum_old_fees: u64 = 0;
        let mut sum_old_bytes: usize = 0;
        for old_id in conflicted_ids {
            let old = self
                .mempool
                .get(old_id)
                .ok_or_else(|| ChainError::InvalidTx("missing conflicted mempool entry".into()))?;
            sum_old_fees = sum_old_fees.saturating_add(old.fee);
            sum_old_bytes = sum_old_bytes.saturating_add(old.size);

            let lhs = (fee as u128) * (old.size.max(1) as u128);
            let rhs = (old.fee as u128) * (size.max(1) as u128)
                + (MIN_RELAY_FEE_PER_BYTE as u128)
                    * (size.max(1) as u128)
                    * (old.size.max(1) as u128);
            if lhs < rhs {
                return Err(ChainError::InvalidTx(format!(
                    "RBF bump fee rate too low: must exceed replaced tx by at least {MIN_RELAY_FEE_PER_BYTE} grain/B"
                )));
            }
        }
        let min_abs_fee = sum_old_fees.saturating_add(min_relay_fee);
        if fee < min_abs_fee {
            return Err(ChainError::FeeTooLow {
                fee,
                min_fee: min_abs_fee,
                size,
            });
        }

        // 2. Ownership-Proven output preservation: exact multiset matching of outputs across ALL
        // conflicted txs; any unpreserved output requires a valid SQIsign shrink proof from that
        // output's own `(addr_version, addr_hash)`.
        let mut remaining_new_outputs: HashMap<(u8, Hash32, u64), usize> = HashMap::new();
        for out in &bump.tx.outputs {
            *remaining_new_outputs
                .entry((out.addr_version, out.addr_hash, out.amount))
                .or_insert(0) += 1;
        }

        let mut required_shrinks: BTreeSet<(Hash32, u8, Hash32)> = BTreeSet::new();
        for old_id in conflicted_ids {
            let old = &self.mempool[old_id];
            for out in &old.tx.outputs {
                let key = (out.addr_version, out.addr_hash, out.amount);
                if let Some(cnt) = remaining_new_outputs.get_mut(&key) {
                    if *cnt > 0 {
                        *cnt -= 1;
                        continue;
                    }
                }
                required_shrinks.insert((*old_id, out.addr_version, out.addr_hash));
            }
        }

        // Match each required shrink authorization against provided proofs (structure checked first).
        let mut proofs_to_verify: Vec<(&'a RbfShrinkProof, Hash32)> =
            Vec::with_capacity(required_shrinks.len());
        let mut first_shrink_err: Option<ChainError> = None;
        let mut unauthorized_old_ids: HashSet<Hash32> = HashSet::new();
        for (old_id, ver, addr_hash) in &required_shrinks {
            let mut matched: Option<&'a RbfShrinkProof> = None;
            let mut struct_err: Option<ChainError> = None;
            for p in &bump.shrink_proofs {
                if p.old_txid == *old_id
                    && p.auth.addr_version() == *ver
                    && p.auth.addr_hash() == *addr_hash
                {
                    match p.auth.validate_structure() {
                        Ok(()) => matched = Some(p),
                        Err(e) => struct_err = Some(ChainError::InvalidTx(e)),
                    }
                    break;
                }
            }
            if let Some(err) = struct_err {
                unauthorized_old_ids.insert(*old_id);
                if first_shrink_err.is_none() {
                    first_shrink_err = Some(err);
                }
                continue;
            }
            let Some(proof) = matched else {
                unauthorized_old_ids.insert(*old_id);
                if first_shrink_err.is_none() {
                    first_shrink_err = Some(ChainError::InvalidTx(
                        "RBF bump modifies or removes a payment output without valid owner shrink proof"
                            .into(),
                    ));
                }
                continue;
            };
            proofs_to_verify.push((proof, rbf_shrink_sighash(old_id, &new_txid)));
        }

        Ok(RbfBumpPlan {
            size,
            fee,
            spent_utxos,
            sum_old_bytes,
            proofs_to_verify,
            first_shrink_err,
            unauthorized_old_ids,
        })
    }

    /// Cheap, read-only preflight for `MSG_TX_BUMP` so SQIsign verification runs outside the lock.
    pub fn preflight_rbf_bump(&self, bump: &TxBump) -> Result<RbfBumpPreflight, ChainError> {
        self.preflight_rbf_bump_with_snapshot(bump, None)
    }

    /// Snapshot-aware preflight for `MSG_TX_BUMP` (zero `redb` I/O under lock when `snapshot`
    /// matches `self.tip_hash()`, falling back to a single batched `redb` read transaction).
    pub fn preflight_rbf_bump_with_snapshot(
        &self,
        bump: &TxBump,
        snapshot: Option<&UtxoSnapshot>,
    ) -> Result<RbfBumpPreflight, ChainError> {
        if bump.shrink_proofs.len() > MAX_RBF_SHRINK_PROOFS {
            return Err(ChainError::InvalidTx(format!(
                "too many RBF shrink proofs ({} > {MAX_RBF_SHRINK_PROOFS})",
                bump.shrink_proofs.len()
            )));
        }
        let new_txid = bump.tx.txid();
        let new_wtxid = bump.tx.wtxid();
        if self.has_cached_nonstandard_wtxid(&new_wtxid) {
            return Err(ChainError::InvalidTx(
                "non-standard tx: cached rejected transaction".into(),
            ));
        }
        if let Some(existing) = self.mempool.get(&new_txid) {
            if existing.tx == bump.tx || existing.verified_alt_wtxids.contains(&new_wtxid) {
                return Ok(RbfBumpPreflight::AlreadyKnown {
                    txid: new_txid,
                    fee: existing.fee,
                });
            }
            if existing.verified_alt_wtxids.len() >= MAX_ALT_AUTH_RECHECKS_PER_TX {
                return Err(ChainError::InvalidTx(
                    "non-standard tx: excessive alternate signatures for mempool txid".into(),
                ));
            }
            let next_height = self.height() + 1;
            let (_fee, spent) =
                self.check_tx_without_sigs_in_store(&bump.tx, next_height, snapshot)?;
            Self::check_mempool_sig_hints(&bump.tx)?;
            return Ok(RbfBumpPreflight::NeedsVerify {
                tip_hash: self.tip_hash(),
                spent_utxos: spent,
                check_multisig_curves: false,
                shrink_checks: Vec::new(),
            });
        }

        let mut conflicts: Vec<(OutPoint, Hash32)> = Vec::new();
        let mut conflicted_ids: Vec<Hash32> = Vec::new();
        let mut conflicted_set: HashSet<Hash32> = HashSet::new();
        for op in &bump.tx.inputs {
            if let Some(&old_id) = self.mempool_spent.get(op) {
                conflicts.push((*op, old_id));
                if conflicted_set.insert(old_id) {
                    conflicted_ids.push(old_id);
                }
            }
        }
        if conflicted_ids.is_empty() {
            return match self.preflight_mempool_tx_with_snapshot(&bump.tx, snapshot)? {
                MempoolTxPreflight::AlreadyKnown { txid, fee } => {
                    Ok(RbfBumpPreflight::AlreadyKnown { txid, fee })
                }
                MempoolTxPreflight::NeedsVerify {
                    tip_hash,
                    spent_utxos,
                    check_multisig_curves,
                } => Ok(RbfBumpPreflight::NeedsVerify {
                    tip_hash,
                    spent_utxos,
                    check_multisig_curves,
                    shrink_checks: Vec::new(),
                }),
            };
        }

        let plan = self.evaluate_rbf_bump_policy(
            bump,
            new_txid,
            new_wtxid,
            &conflicted_ids,
            snapshot,
            None,
        )?;
        let missing_or_bad_shrink = plan.first_shrink_err.is_some();
        if missing_or_bad_shrink {
            // Mirror `preflight_mempool_tx`: when this unauthorized bump was already superseded
            // or every affected conflicted outpoint already has a recorded 0-conf DSProof, reject
            // immediately without burning off-lock SQIsign verification on unpenalized replays.
            let all_unauthorized_dsproofed = conflicts
                .iter()
                .filter(|(_, orig)| plan.unauthorized_old_ids.contains(orig))
                .all(|(op, orig)| self.has_active_dsproof_for(op, orig));
            if self.rbf_superseded.contains(&new_txid) || all_unauthorized_dsproofed {
                return Err(plan.first_shrink_err.unwrap());
            }
        } else {
            if self.has_cached_nonstandard_multisig(&plan.spent_utxos) {
                return Err(ChainError::InvalidTx(
                    "non-standard tx: cached invalid multisig cosigner curve".into(),
                ));
            }
            let bytes_after_conflicts = self.mempool_bytes.saturating_sub(plan.sum_old_bytes);
            let _ = self.plan_mempool_evictions(
                plan.size,
                plan.fee,
                bytes_after_conflicts,
                &conflicted_set,
            )?;
        }
        Self::check_mempool_sig_hints(&bump.tx)?;
        let shrink_checks = if missing_or_bad_shrink {
            Vec::new()
        } else {
            plan.proofs_to_verify
                .into_iter()
                .map(|(proof, digest)| (proof.old_txid, proof.auth.clone(), digest))
                .collect()
        };
        Ok(RbfBumpPreflight::NeedsVerify {
            tip_hash: self.tip_hash(),
            spent_utxos: plan.spent_utxos,
            check_multisig_curves: !missing_or_bad_shrink,
            shrink_checks,
        })
    }

    /// Run expensive SQIsign verification for an RBF bump and its shrink proofs outside the lock,
    /// catching any crypto verification panic cleanly.
    pub fn verify_preverified_rbf_bump(
        bump: &TxBump,
        spent_utxos: Vec<Utxo>,
        check_multisig_curves: bool,
        shrink_checks: Vec<(Hash32, TxAuth, Hash32)>,
    ) -> Result<PreverifiedRbfBump, ChainError> {
        let mut verified_shrinks = Vec::with_capacity(shrink_checks.len());
        let mut any_shrink_failed = false;
        for (old_txid, auth, digest) in shrink_checks {
            let res = match Self::catch_sig_verify_panic(|| Self::verify_single_auth(&auth, &digest))
            {
                Ok(()) => Ok(()),
                Err(ChainError::InvalidTx(msg)) => {
                    any_shrink_failed = true;
                    Err(msg)
                }
                Err(e) => {
                    any_shrink_failed = true;
                    Err(e.to_string())
                }
            };
            verified_shrinks.push(PreverifiedShrinkProof {
                old_txid,
                digest,
                auth,
                result: res,
            });
        }
        // Always verify `bump.tx` spend signatures outside the lock too: if `bump.tx` is forged
        // we reject immediately (no DSProof can be recorded); if valid, `add_rbf_bump_preverified`
        // can record DSProofs or admit the bump with zero SQIsign work under lock.
        let pv_tx = Self::verify_preverified_tx(
            &bump.tx,
            spent_utxos,
            check_multisig_curves && !any_shrink_failed,
        )?;
        Ok(PreverifiedRbfBump {
            tip_hash: None,
            tx: Some(pv_tx),
            shrink_proofs: verified_shrinks,
        })
    }

    /// Tip-bound variant of [`Self::verify_preverified_rbf_bump`] binding `tip_hash` into the
    /// returned [`PreverifiedRbfBump`] so [`Self::add_rbf_bump_preverified`] runs with zero `redb`
    /// I/O and zero SQIsign work under lock (returning [`ChainError::StalePreverified`] if the
    /// active tip or mempool conflict set changed mid-flight).
    pub fn verify_preverified_rbf_bump_for_tip(
        bump: &TxBump,
        tip_hash: Hash32,
        spent_utxos: Vec<Utxo>,
        check_multisig_curves: bool,
        shrink_checks: Vec<(Hash32, TxAuth, Hash32)>,
    ) -> Result<PreverifiedRbfBump, ChainError> {
        Self::verify_preverified_rbf_bump(bump, spent_utxos, check_multisig_curves, shrink_checks)
            .map(|pv| pv.with_tip_hash(tip_hash))
    }

    /// Cheap, read-only preflight for `MSG_DSPROOF` so SQIsign verification runs outside the lock.
    /// Returns `Ok(Some(spent_utxos))` when off-lock verification is needed, `Ok(None)` if already
    /// known/irrelevant, or `Err` on structural/hint violations.
    pub fn preflight_dsproof(
        &self,
        proof: &DoubleSpendProof,
    ) -> Result<Option<Vec<Utxo>>, ChainError> {
        self.preflight_dsproof_with_snapshot(proof, None)
    }

    /// Snapshot-aware preflight for `MSG_DSPROOF` (zero `redb` I/O under lock when `snapshot`
    /// matches `self.tip_hash()`, falling back to a single batched `redb` read transaction).
    pub fn preflight_dsproof_with_snapshot(
        &self,
        proof: &DoubleSpendProof,
        snapshot: Option<&UtxoSnapshot>,
    ) -> Result<Option<Vec<Utxo>>, ChainError> {
        Ok(self
            .preflight_dsproof_with_tip(proof, snapshot)?
            .map(|(_tip, utxos)| utxos))
    }

    /// Snapshot-aware preflight for `MSG_DSPROOF` also returning the exact active `tip_hash`
    /// against which `spent_utxos` were resolved so callers can bind [`PreverifiedTx`] via
    /// [`Self::verify_preverified_tx_for_tip`] for zero-I/O commit.
    pub fn preflight_dsproof_with_tip(
        &self,
        proof: &DoubleSpendProof,
        snapshot: Option<&UtxoSnapshot>,
    ) -> Result<Option<(Hash32, Vec<Utxo>)>, ChainError> {
        if self.has_active_dsproof_for(&proof.outpoint, &proof.original_txid) {
            return Ok(None);
        }
        if Self::tx_encoded_len(&proof.conflicting_tx) > MAX_TX_SIZE {
            return Err(ChainError::InvalidTx("dsproof tx exceeds max size".into()));
        }
        if proof.conflicting_tx.txid() == proof.original_txid {
            return Err(ChainError::InvalidTx(
                "dsproof conflicting_tx has same txid as original".into(),
            ));
        }
        let Some(outpoint_idx) = proof
            .conflicting_tx
            .inputs
            .iter()
            .position(|op| *op == proof.outpoint)
        else {
            return Err(ChainError::InvalidTx(
                "dsproof conflicting_tx does not spend declared outpoint".into(),
            ));
        };
        let Some(&mem_txid) = self.mempool_spent.get(&proof.outpoint) else {
            return Ok(None);
        };
        let conflicting_txid = proof.conflicting_tx.txid();
        if mem_txid != proof.original_txid || mem_txid == conflicting_txid {
            return Ok(None);
        }
        if self.rbf_superseded.contains(&conflicting_txid) {
            return Ok(None);
        }
        let snap_valid = snapshot.filter(|s| {
            s.tip_hash == self.tip_hash() && s.utxos.len() == proof.conflicting_tx.inputs.len()
        });
        let outpoint_live = if let Some(s) = snap_valid {
            if s.utxos[outpoint_idx].is_some() {
                true
            } else if s.utxos[..outpoint_idx].iter().all(|u| u.is_some()) {
                false
            } else {
                self.store.get_utxo(&proof.outpoint)?.is_some()
            }
        } else {
            self.store.get_utxo(&proof.outpoint)?.is_some()
        };
        if !outpoint_live {
            return Ok(None);
        }
        let next_height = self.height() + 1;
        let (_fee, spent) = self.check_tx_without_sigs_in_store(
            &proof.conflicting_tx,
            next_height,
            snap_valid,
        )?;
        Self::check_mempool_sig_hints(&proof.conflicting_tx)?;
        Ok(Some((self.tip_hash(), spent)))
    }

    /// Collect evictable lowest-fee-rate mempool entries (excluding `exclude_txids`) needed to make
    /// room for an incoming transaction of `(size, fee)` within `self.max_mempool_bytes`.
    fn plan_mempool_evictions(
        &self,
        size: usize,
        fee: u64,
        bytes_after_conflicts: usize,
        exclude_txids: &HashSet<Hash32>,
    ) -> Result<Vec<Hash32>, ChainError> {
        if bytes_after_conflicts.saturating_add(size) <= self.max_mempool_bytes {
            return Ok(Vec::new());
        }
        let needed = bytes_after_conflicts.saturating_add(size) - self.max_mempool_bytes;
        let mut victims: Vec<(Hash32, u64, usize)> = self
            .mempool
            .iter()
            .filter(|(id, e)| {
                !exclude_txids.contains(*id)
                    && (e.fee as u128) * (size.max(1) as u128)
                        < (fee as u128) * (e.size.max(1) as u128)
            })
            .map(|(id, e)| (*id, e.fee, e.size))
            .collect();

        victims.sort_by(|a, b| {
            let lhs = (a.1 as u128) * (b.2.max(1) as u128);
            let rhs = (b.1 as u128) * (a.2.max(1) as u128);
            lhs.cmp(&rhs)
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| a.0.cmp(&b.0))
        });

        let mut to_evict = Vec::new();
        let mut freed = 0usize;
        for (vid, _vfee, vsize) in victims {
            to_evict.push(vid);
            freed = freed.saturating_add(vsize);
            if freed >= needed {
                return Ok(to_evict);
            }
        }
        Err(ChainError::MempoolFull)
    }

    /// If `conflicting_tx` is a validly signed unauthorized spend conflicting with one or more
    /// mempool `(outpoint, original_txid)` pairs, verify `conflicting_tx` once and record a 0-conf
    /// `DoubleSpendProof` for every unrecorded conflicting outpoint.
    ///
    /// Propagates signature / hint-policy failures (so forged conflicting transactions are penalized
    /// instead of silently returning `"double-spend conflict in mempool"` with zero ban score).
    fn maybe_record_conflict_dsproofs(
        &mut self,
        conflicts: &[(OutPoint, Hash32)],
        conflicting_tx: &Transaction,
        next_height: u64,
        preverified: Option<&PreverifiedTx>,
    ) -> Result<(), ChainError> {
        let missing: Vec<(OutPoint, Hash32)> = conflicts
            .iter()
            .copied()
            .filter(|(op, orig)| !self.has_active_dsproof_for(op, orig))
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        if Self::tx_encoded_len(conflicting_tx) > MAX_TX_SIZE {
            return Ok(());
        }
        let wtxid = conflicting_tx.wtxid();
        let spent = if let Some(pv) = preverified {
            // Preverified path: never perform redb I/O or SQIsign verification under lock.
            match self.resolve_preverified_tx_utxos(conflicting_tx, wtxid, next_height, Some(pv)) {
                Ok((_fee, spent)) => spent,
                Err(ChainError::StalePreverified) => return Err(ChainError::StalePreverified),
                Err(_) => return Ok(()),
            }
        } else {
            match self.check_tx_without_sigs_in_store(conflicting_tx, next_height, None) {
                Ok((_fee, spent)) => {
                    Self::check_mempool_sig_hints(conflicting_tx)?;
                    Self::verify_tx_sigs(conflicting_tx, &spent)?;
                    spent
                }
                Err(_) => return Ok(()),
            }
        };
        Self::check_mempool_sig_hints(conflicting_tx)?;
        for (conflict_op, original_txid) in missing {
            self.record_dsproof(
                DoubleSpendProof {
                    outpoint: conflict_op,
                    original_txid,
                    conflicting_tx: conflicting_tx.clone(),
                },
                spent.clone(),
                true,
            );
        }
        Ok(())
    }

    /// Record 0-conf `DoubleSpendProof`s for all unrecorded `(outpoint, original_txid)` conflicts
    /// when `conflicting_tx` has already passed `check_tx_without_sigs` with `spent_utxos` and
    /// carries valid spend signatures.
    ///
    /// Propagates signature / hint-policy failures so forged `TxBump` spend signatures are penalized
    /// rather than silently swallowed behind a benign shrink-proof error. When `preverified` is
    /// `Some`, never runs SQIsign verification under lock (returning `StalePreverified` on mismatch).
    fn maybe_record_checked_conflict_dsproofs(
        &mut self,
        conflicts: &[(OutPoint, Hash32)],
        conflicting_tx: &Transaction,
        spent_utxos: &[Utxo],
        preverified: Option<&PreverifiedTx>,
    ) -> Result<(), ChainError> {
        let missing: Vec<(OutPoint, Hash32)> = conflicts
            .iter()
            .copied()
            .filter(|(op, orig)| !self.has_active_dsproof_for(op, orig))
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        Self::check_mempool_sig_hints(conflicting_tx)?;
        let wtxid = conflicting_tx.wtxid();
        if let Some(pv) = preverified {
            if pv.wtxid != wtxid || pv.spent_utxos.as_slice() != spent_utxos {
                return Err(ChainError::StalePreverified);
            }
        } else {
            Self::verify_tx_sigs(conflicting_tx, spent_utxos)?;
        }
        for (conflict_op, original_txid) in missing {
            self.record_dsproof(
                DoubleSpendProof {
                    outpoint: conflict_op,
                    original_txid,
                    conflicting_tx: conflicting_tx.clone(),
                },
                spent_utxos.to_vec(),
                true,
            );
        }
        Ok(())
    }

    /// Submit a transaction to the local DoS-hardened mempool.
    ///
    /// Enforces:
    /// - Mempool/relay anti-dust floor (`DUST_FLOOR` grains per output).
    /// - Minimum relay fee rate (`MIN_RELAY_FEE_PER_BYTE` grains/byte).
    /// - Bounded total mempool byte cap (`max_mempool_bytes`, default `MAX_MEMPOOL_BYTES`),
    ///   atomically evicting lowest fee-rate transactions only if doing so frees enough space
    ///   for a strictly higher fee-rate incoming transaction.
    /// - Emits a 0-conf `DoubleSpendProof` if an unauthorized, validly signed conflicting tx arrives.
    ///
    /// Returns `(txid, fee)`.
    pub fn add_to_mempool(&mut self, tx: Transaction) -> Result<(Hash32, u64), ChainError> {
        self.add_to_mempool_preverified(tx, None)
    }

    /// Submit a transaction to the local mempool, reusing an optional off-lock [`PreverifiedTx`].
    ///
    /// When `preverified` is `Some(pv)` with `pv.tip_hash == Some(self.tip_hash())`, validates
    /// entirely in memory with ZERO `redb` I/O and ZERO SQIsign verification under lock.
    /// Returns `Err(ChainError::StalePreverified)` if the active tip or mempool state changed
    /// since off-lock verification so the caller can retry off-lock.
    pub fn add_to_mempool_preverified(
        &mut self,
        tx: Transaction,
        preverified: Option<PreverifiedTx>,
    ) -> Result<(Hash32, u64), ChainError> {
        let txid = tx.txid();
        let wtxid = tx.wtxid();
        if let Some(ref pv) = preverified {
            if let Some(pv_tip) = pv.tip_hash {
                if pv_tip != self.tip_hash() {
                    return Err(ChainError::StalePreverified);
                }
            }
            if pv.wtxid != wtxid || pv.spent_utxos.len() != tx.inputs.len() {
                return Err(ChainError::StalePreverified);
            }
        }
        if let Some(existing) = self.mempool.get(&txid) {
            if existing.tx == tx || existing.verified_alt_wtxids.contains(&wtxid) {
                return Ok((txid, existing.fee));
            }
            if existing.verified_alt_wtxids.len() >= MAX_ALT_AUTH_RECHECKS_PER_TX {
                return Err(ChainError::InvalidTx(
                    "non-standard tx: excessive alternate signatures for mempool txid".into(),
                ));
            }
            // Same txid with different auth (non-SUF-CMA): verify full auth before returning Ok
            // so garbage-signature mutations are rejected rather than treated as valid, then cache
            // the verified alternate `wtxid` (capped at MAX_ALT_AUTH_RECHECKS_PER_TX).
            let existing_fee = existing.fee;
            let next_height = self.height() + 1;
            let (_fee, spent) = self.resolve_preverified_tx_utxos(
                &tx,
                wtxid,
                next_height,
                preverified.as_ref(),
            )?;
            Self::check_mempool_sig_hints(&tx)?;
            if preverified.is_none() {
                Self::verify_tx_sigs(&tx, &spent)?;
            }
            if let Some(entry) = self.mempool.get_mut(&txid) {
                if !entry.verified_alt_wtxids.contains(&wtxid) {
                    entry.verified_alt_wtxids.push(wtxid);
                }
            }
            return Ok((txid, existing_fee));
        }

        let next_height = self.height() + 1;
        let conflicts: Vec<(OutPoint, Hash32)> = tx
            .inputs
            .iter()
            .filter_map(|op| self.mempool_spent.get(op).map(|&orig| (*op, orig)))
            .collect();
        if !conflicts.is_empty() {
            // Do not emit false DSProofs if `tx` is an older ancestor already legitimately
            // superseded by an Ownership-Proven FSS-RBF fee bump.
            if !self.rbf_superseded.contains(&txid) {
                self.maybe_record_conflict_dsproofs(
                    &conflicts,
                    &tx,
                    next_height,
                    preverified.as_ref(),
                )?;
            }
            return Err(ChainError::InvalidTx(
                "double-spend conflict in mempool".into(),
            ));
        }

        let size = Self::tx_encoded_len(&tx);
        if size > self.max_mempool_bytes {
            return Err(ChainError::MempoolFull);
        }

        // Cheap consensus structural/UTXO checks first (so consensus-invalid 0-grain/malformed
        // txs report consensus errors rather than benign dust-floor policy errors), then relay
        // dust & fee checks; expensive SQIsign verification runs only after the tx fits in mempool.
        let (fee, spent_utxos) =
            self.resolve_preverified_tx_utxos(&tx, wtxid, next_height, preverified.as_ref())?;
        Self::check_mempool_policy(&tx)?;

        // Enforce minimum relay fee rate (anti-spam / mempool DoS protection).
        let min_fee = (size as u64).saturating_mul(MIN_RELAY_FEE_PER_BYTE);
        if fee < min_fee {
            return Err(ChainError::FeeTooLow { fee, min_fee, size });
        }

        let empty_excl = HashSet::new();
        let to_evict = self.plan_mempool_evictions(size, fee, self.mempool_bytes, &empty_excl)?;

        Self::check_mempool_sig_hints(&tx)?;
        if let Some(ref pv) = preverified {
            // Never run SQIsign multisig curve checks or signature verification under lock on the
            // preverified path; if conflicts vanished between preflight and commit leaving curves
            // unchecked, ask caller to retry off-lock.
            if !pv.multisig_curves_checked {
                return Err(ChainError::StalePreverified);
            }
        } else {
            if let Err(e) = Self::check_mempool_multisig_pubkeys(&tx) {
                if let ChainError::InvalidTx(ref msg) = e {
                    self.record_rejected_nonstandard(wtxid, msg);
                }
                return Err(e);
            }
            Self::verify_tx_sigs(&tx, &spent_utxos)?;
        }

        for vid in to_evict {
            if let Some(evicted) = self.mempool.remove(&vid) {
                self.mempool_bytes = self.mempool_bytes.saturating_sub(evicted.size);
                for op in &evicted.tx.inputs {
                    self.mempool_spent.remove(op);
                }
                self.cleanup_dsproofs_for_removed_tx(&vid, &evicted.tx.inputs);
            }
        }

        for op in &tx.inputs {
            self.mempool_spent.insert(*op, txid);
        }
        self.mempool_bytes = self.mempool_bytes.saturating_add(size);
        self.mempool.insert(
            txid,
            MempoolEntry {
                tx,
                fee,
                size,
                spent_utxos,
                received_at: Instant::now(),
                last_rebroadcast_at: None,
                verified_alt_wtxids: Vec::new(),
            },
        );
        Ok((txid, fee))
    }

    /// Submit an **Ownership-Proven First-Seen-Safe RBF** fee bump (`TxBump`) to the mempool.
    ///
    /// Protects 0-conf commerce while allowing stuck transactions to bump fees (even for a
    /// single-UTXO sender):
    /// 1. If `bump.tx` has no conflicts in our mempool (e.g. peer never saw `T_1`), validates and
    ///    inserts `bump.tx` normally via `add_to_mempool`.
    /// 2. Otherwise, across ALL conflicted mempool transactions `{T_i}`:
    ///    - `bump.tx` MUST strictly increase fee rate by at least `+MIN_RELAY_FEE_PER_BYTE` above
    ///      every conflicted tx AND pay `new_fee >= sum(old_fees) + new_size * MIN_RELAY_FEE_PER_BYTE`.
    ///    - Every output `(addr_version, addr_hash, amount)` in every conflicted `T_i` MUST either
    ///      appear identically in `bump.tx.outputs` (exact multiset containment) OR be explicitly
    ///      authorized by a valid SQIsign [`RbfShrinkProof`] signed by that output's own key(s)
    ///      over `scruple-rbf-shrink-v1 || txid(T_i) || txid(bump.tx)`.
    ///    - Because a sender does not hold the recipient's private key, the sender can shrink
    ///      their own change output (or add a new input) to bump fees, but can NEVER shrink,
    ///      drop, or redirect a merchant's payment output on honest nodes.
    ///
    /// Returns `(new_txid, new_fee, replaced_txids)`.
    pub fn add_rbf_bump(&mut self, bump: TxBump) -> Result<(Hash32, u64, Vec<Hash32>), ChainError> {
        self.add_rbf_bump_preverified(bump, None)
    }

    /// Submit an Ownership-Proven FSS-RBF fee bump, reusing optional off-lock SQIsign
    /// verification results from [`Self::verify_preverified_rbf_bump_for_tip`] (or
    /// [`Self::verify_preverified_rbf_bump`]).
    ///
    /// When `preverified` is `Some(pv)` with `pv.tip_hash == Some(self.tip_hash())`, validates
    /// entirely in memory with ZERO `redb` I/O and ZERO SQIsign verification under lock, returning
    /// `Err(ChainError::StalePreverified)` if the active tip or conflicted mempool set changed.
    pub fn add_rbf_bump_preverified(
        &mut self,
        bump: TxBump,
        preverified: Option<PreverifiedRbfBump>,
    ) -> Result<(Hash32, u64, Vec<Hash32>), ChainError> {
        if bump.shrink_proofs.len() > MAX_RBF_SHRINK_PROOFS {
            return Err(ChainError::InvalidTx(format!(
                "too many RBF shrink proofs ({} > {MAX_RBF_SHRINK_PROOFS})",
                bump.shrink_proofs.len()
            )));
        }

        let new_txid = bump.tx.txid();
        let new_wtxid = bump.tx.wtxid();
        if let Some(ref pv) = preverified {
            if let Some(pv_tip) = pv.tip_hash {
                if pv_tip != self.tip_hash() {
                    return Err(ChainError::StalePreverified);
                }
            }
            let Some(ref pv_tx) = pv.tx else {
                return Err(ChainError::StalePreverified);
            };
            if let Some(tx_tip) = pv_tx.tip_hash {
                if tx_tip != self.tip_hash() {
                    return Err(ChainError::StalePreverified);
                }
            }
            if pv_tx.wtxid != new_wtxid || pv_tx.spent_utxos.len() != bump.tx.inputs.len() {
                return Err(ChainError::StalePreverified);
            }
        }
        let preverified_tx = preverified.as_ref().and_then(|p| p.tx.as_ref());
        if let Some(existing) = self.mempool.get(&new_txid) {
            if existing.tx == bump.tx || existing.verified_alt_wtxids.contains(&new_wtxid) {
                return Ok((new_txid, existing.fee, Vec::new()));
            }
            if existing.verified_alt_wtxids.len() >= MAX_ALT_AUTH_RECHECKS_PER_TX {
                return Err(ChainError::InvalidTx(
                    "non-standard tx: excessive alternate signatures for mempool txid".into(),
                ));
            }
            let existing_fee = existing.fee;
            let next_height = self.height() + 1;
            let (_fee, spent) = self.resolve_preverified_tx_utxos(
                &bump.tx,
                new_wtxid,
                next_height,
                preverified_tx,
            )?;
            Self::check_mempool_sig_hints(&bump.tx)?;
            if preverified_tx.is_none() {
                Self::verify_tx_sigs(&bump.tx, &spent)?;
            }
            if let Some(entry) = self.mempool.get_mut(&new_txid) {
                if !entry.verified_alt_wtxids.contains(&new_wtxid) {
                    entry.verified_alt_wtxids.push(new_wtxid);
                }
            }
            return Ok((new_txid, existing_fee, Vec::new()));
        }

        // Gather all conflicted mempool `(outpoint, txid)` pairs via `mempool_spent`.
        let mut conflicts: Vec<(OutPoint, Hash32)> = Vec::new();
        let mut conflicted_ids: Vec<Hash32> = Vec::new();
        let mut conflicted_set: HashSet<Hash32> = HashSet::new();
        for op in &bump.tx.inputs {
            if let Some(&old_id) = self.mempool_spent.get(op) {
                conflicts.push((*op, old_id));
                if conflicted_set.insert(old_id) {
                    conflicted_ids.push(old_id);
                }
            }
        }

        // No mempool conflict on this node: admit normally (e.g. peer never saw `T_1`).
        if conflicted_ids.is_empty() {
            let pv_tx = preverified.and_then(|p| p.tx);
            let (id, fee) = self.add_to_mempool_preverified(bump.tx, pv_tx)?;
            return Ok((id, fee, Vec::new()));
        }

        // 1–2. Shared fee-rate, absolute-fee, output-preservation, and shrink-proof matching.
        let RbfBumpPlan {
            size,
            fee,
            spent_utxos,
            sum_old_bytes,
            proofs_to_verify,
            first_shrink_err,
            unauthorized_old_ids,
        } = self.evaluate_rbf_bump_policy(
            &bump,
            new_txid,
            new_wtxid,
            &conflicted_ids,
            None,
            preverified_tx,
        )?;
        if let Some(err) = first_shrink_err {
            // Unauthorized output modification attempt: record 0-conf DSProofs for ALL affected
            // conflicted outpoints if the spend signatures on `bump.tx` are actually valid!
            // Propagate signature/hint errors so forged spend auth is penalized.
            if !self.rbf_superseded.contains(&new_txid) {
                let target_conflicts: Vec<(OutPoint, Hash32)> = conflicts
                    .iter()
                    .copied()
                    .filter(|(_, orig)| unauthorized_old_ids.contains(orig))
                    .collect();
                self.maybe_record_checked_conflict_dsproofs(
                    &target_conflicts,
                    &bump.tx,
                    &spent_utxos,
                    preverified_tx,
                )?;
            }
            return Err(err);
        }

        // 3. Check mempool byte budget after removing conflicted txs (evicting lower-rate entries if full).
        let bytes_after_conflicts = self.mempool_bytes.saturating_sub(sum_old_bytes);
        let to_evict =
            self.plan_mempool_evictions(size, fee, bytes_after_conflicts, &conflicted_set)?;

        // 4. Run expensive SQIsign verifications (shrink proofs + replacement tx spend auth),
        //    reusing off-lock preverified outcomes when available and never running SQIsign under
        //    lock when `preverified` was supplied.
        let mut first_sig_err: Option<ChainError> = None;
        let mut failed_sig_old_ids: HashSet<Hash32> = HashSet::new();
        for (proof, digest) in proofs_to_verify {
            let verify_res = if let Some(ref pv) = preverified {
                match pv.shrink_proofs.iter().find(|sp| {
                    sp.old_txid == proof.old_txid && sp.digest == digest && sp.auth == proof.auth
                }) {
                    Some(sp) => match &sp.result {
                        Ok(()) => Ok(()),
                        Err(msg) => Err(ChainError::InvalidTx(msg.clone())),
                    },
                    None => return Err(ChainError::StalePreverified),
                }
            } else {
                Self::verify_single_auth(&proof.auth, &digest)
            };
            if let Err(e) = verify_res {
                failed_sig_old_ids.insert(proof.old_txid);
                if first_sig_err.is_none() {
                    first_sig_err = Some(e);
                }
            }
        }
        if let Some(err) = first_sig_err {
            // Forged/invalid shrink proof cannot suppress 0-conf DSProofs when `bump.tx` itself
            // carries valid spend signatures attempting an unauthorized double-spend!
            if !self.rbf_superseded.contains(&new_txid) {
                let target_conflicts: Vec<(OutPoint, Hash32)> = conflicts
                    .iter()
                    .copied()
                    .filter(|(_, orig)| failed_sig_old_ids.contains(orig))
                    .collect();
                self.maybe_record_checked_conflict_dsproofs(
                    &target_conflicts,
                    &bump.tx,
                    &spent_utxos,
                    preverified_tx,
                )?;
            }
            return Err(err);
        }
        Self::check_mempool_sig_hints(&bump.tx)?;
        if let Some(pv_tx) = preverified_tx {
            if !pv_tx.multisig_curves_checked {
                return Err(ChainError::StalePreverified);
            }
        } else {
            if let Err(e) = Self::check_mempool_multisig_pubkeys(&bump.tx) {
                if let ChainError::InvalidTx(ref msg) = e {
                    self.record_rejected_nonstandard(new_wtxid, msg);
                }
                return Err(e);
            }
            Self::verify_tx_sigs(&bump.tx, &spent_utxos)?;
        }

        // 5. Atomically remove replaced conflicted entries and any capacity evictions, then insert `new_tx`.
        for old_id in &conflicted_ids {
            if let Some(old) = self.mempool.remove(old_id) {
                self.mempool_bytes = self.mempool_bytes.saturating_sub(old.size);
                for op in &old.tx.inputs {
                    self.mempool_spent.remove(op);
                }
                self.cleanup_dsproofs_for_removed_tx(old_id, &old.tx.inputs);
                self.record_rbf_superseded(*old_id);
            }
        }
        for vid in to_evict {
            if let Some(evicted) = self.mempool.remove(&vid) {
                self.mempool_bytes = self.mempool_bytes.saturating_sub(evicted.size);
                for op in &evicted.tx.inputs {
                    self.mempool_spent.remove(op);
                }
                self.cleanup_dsproofs_for_removed_tx(&vid, &evicted.tx.inputs);
            }
        }
        for op in &bump.tx.inputs {
            self.mempool_spent.insert(*op, new_txid);
        }
        self.mempool_bytes = self.mempool_bytes.saturating_add(size);
        self.mempool.insert(
            new_txid,
            MempoolEntry {
                tx: bump.tx,
                fee,
                size,
                spent_utxos,
                received_at: Instant::now(),
                last_rebroadcast_at: None,
                verified_alt_wtxids: Vec::new(),
            },
        );
        Ok((new_txid, fee, conflicted_ids))
    }

    /// Validate and store an incoming P2P 0-conf `DoubleSpendProof`.
    /// Returns `Ok(true)` if the proof is newly verified and stored (should be relayed to peers),
    /// `Ok(false)` if already known or no longer relevant (outpoint already spent on-chain).
    pub fn add_dsproof(&mut self, proof: DoubleSpendProof) -> Result<bool, ChainError> {
        self.add_dsproof_preverified(proof, None)
    }

    /// Validate and store an incoming P2P 0-conf `DoubleSpendProof`, reusing an optional off-lock
    /// [`PreverifiedTx`]. When `preverified` is `Some(pv)` with `pv.tip_hash == Some(self.tip_hash())`,
    /// performs ZERO `redb` I/O and ZERO SQIsign verification under lock (returning
    /// `Err(ChainError::StalePreverified)` if the active tip changed mid-flight).
    pub fn add_dsproof_preverified(
        &mut self,
        proof: DoubleSpendProof,
        preverified: Option<PreverifiedTx>,
    ) -> Result<bool, ChainError> {
        if self.has_active_dsproof_for(&proof.outpoint, &proof.original_txid) {
            return Ok(false);
        }
        if Self::tx_encoded_len(&proof.conflicting_tx) > MAX_TX_SIZE {
            return Err(ChainError::InvalidTx("dsproof tx exceeds max size".into()));
        }
        if proof.conflicting_tx.txid() == proof.original_txid {
            return Err(ChainError::InvalidTx(
                "dsproof conflicting_tx has same txid as original".into(),
            ));
        }
        if !proof.conflicting_tx.inputs.contains(&proof.outpoint) {
            return Err(ChainError::InvalidTx(
                "dsproof conflicting_tx does not spend declared outpoint".into(),
            ));
        }
        // Require a live mempool transaction spending `proof.outpoint` whose txid exactly matches
        // `proof.original_txid`. Returning `Ok(false)` (not `Err`) avoids penalizing honest P2P
        // peers for benign propagation races while blocking forged single-tx DSProofs.
        let Some(&mem_txid) = self.mempool_spent.get(&proof.outpoint) else {
            return Ok(false);
        };
        let conflicting_txid = proof.conflicting_tx.txid();
        if mem_txid != proof.original_txid || mem_txid == conflicting_txid {
            return Ok(false);
        }
        // Ignore stale pre-RBF ancestors that were legitimately superseded by an FSS-RBF fee bump.
        if self.rbf_superseded.contains(&conflicting_txid) {
            return Ok(false);
        }
        let wtxid = proof.conflicting_tx.wtxid();
        let next_height = self.height() + 1;
        let spent = if let Some(ref pv) = preverified {
            // Preverified path: verify tip match and check in memory with ZERO redb I/O and ZERO
            // SQIsign under lock. Because `proof.outpoint` is in `conflicting_tx.inputs` and `pv`
            // was resolved at `self.tip_hash()`, `pv.spent_utxos` proves `proof.outpoint` is live.
            let (_fee, spent) = self.resolve_preverified_tx_utxos(
                &proof.conflicting_tx,
                wtxid,
                next_height,
                Some(pv),
            )?;
            Self::check_mempool_sig_hints(&proof.conflicting_tx)?;
            spent
        } else {
            // Outpoint must still be live in the active UTXO set (otherwise already confirmed/resolved).
            if self.store.get_utxo(&proof.outpoint)?.is_none() {
                return Ok(false);
            }
            let (_fee, spent) =
                self.check_tx_without_sigs_in_store(&proof.conflicting_tx, next_height, None)?;
            Self::check_mempool_sig_hints(&proof.conflicting_tx)?;
            Self::verify_tx_sigs(&proof.conflicting_tx, &spent)?;
            spent
        };
        Ok(self.record_dsproof(proof, spent, false))
    }

    // -----------------------------------------------------------------------
    // Block connection & undo-log reorg engine
    // -----------------------------------------------------------------------

    /// Strictly O(1)-bounded pre-PoW side-branch gate (at most `MAX_SHALLOW_SIDE_BRANCH_DEPTH`
    /// ancestor lookups, ZERO `find_reorg_path` rollback-vector scans).
    ///
    /// Rejects deep or non-competitive low-work side branches BEFORE running RandomX PoW,
    /// Merkle root hashing, or `find_reorg_path`, preventing an attacker from forcing either
    /// RandomX cache thrashing OR O(chain_height) datastore scans under the global chain mutex.
    fn check_side_branch_pre_pow_gate(
        &self,
        hash: Hash32,
        parent: &StoredHeaderEntry,
        height: u64,
        cum_work: U256,
    ) -> Result<(), ChainError> {
        if parent.hash == self.tip_hash() {
            return Ok(());
        }
        if cum_work > self.tip_entry.cum_work {
            return Ok(());
        }
        let on_heavier_best_header_chain = self.best_header_entry.cum_work
            > self.tip_entry.cum_work
            && self
                .store
                .get_best_header_hash_at(height)?
                .is_some_and(|h| h == hash);
        if on_heavier_best_header_chain {
            return Ok(());
        }

        // Non-winning side branch not on a heavier PoW-verified header chain: it can ONLY be
        // accepted if it falls within the shallow competitive window (fork_depth <= 6, side_len < 6,
        // parent body validated). Short-circuit in O(1) without calling `find_reorg_path`.
        let tip_height = self.tip_entry.height;
        if !parent.is_body_validated() {
            return Err(ChainError::LowWorkSideBranch {
                fork_depth: tip_height.saturating_sub(parent.height),
            });
        }
        let min_fork_height = tip_height.saturating_sub(MAX_SHALLOW_SIDE_BRANCH_DEPTH);
        if parent.height < min_fork_height {
            return Err(ChainError::LowWorkSideBranch {
                fork_depth: tip_height.saturating_sub(parent.height),
            });
        }

        // Walk back at most `MAX_SHALLOW_SIDE_BRANCH_DEPTH` headers to locate the active ancestor.
        let mut cursor = parent.clone();
        let mut side_len: u64 = 0;
        let fork_height = loop {
            if self.store.get_active_hash_at(cursor.height)? == Some(cursor.hash) {
                break cursor.height;
            }
            side_len += 1;
            if side_len >= MAX_SHALLOW_SIDE_BRANCH_DEPTH || cursor.height == 0 {
                return Err(ChainError::LowWorkSideBranch {
                    fork_depth: tip_height.saturating_sub(cursor.height),
                });
            }
            cursor = self
                .store
                .get_header_entry(&cursor.header.prev_hash)?
                .ok_or(ChainError::UnknownParent)?;
            if cursor.height < min_fork_height {
                return Err(ChainError::LowWorkSideBranch {
                    fork_depth: tip_height.saturating_sub(cursor.height),
                });
            }
        };

        let fork_depth = tip_height.saturating_sub(fork_height);
        if fork_depth > 0 && fork_height + 1 < self.pruned_below_height {
            return Err(ChainError::PrunedReorg {
                fork_height,
                pruned_below: self.pruned_below_height,
            });
        }

        let fork_work = self
            .store
            .get_active_hash_at(fork_height)?
            .and_then(|fh| self.store.get_header_entry(&fh).ok().flatten())
            .map(|e| e.cum_work)
            .unwrap_or(U256::ZERO);
        let cmp_height = height.min(tip_height);
        let active_cmp_work = self
            .store
            .get_active_hash_at(cmp_height)?
            .and_then(|ah| self.store.get_header_entry(&ah).ok().flatten())
            .map(|e| e.cum_work)
            .unwrap_or(self.tip_entry.cum_work);
        let active_work_since_fork = active_cmp_work.saturating_sub(fork_work);
        let side_work_since_fork = cum_work.saturating_sub(fork_work);
        let competitive_work =
            side_work_since_fork.saturating_add(side_work_since_fork) >= active_work_since_fork;
        if !competitive_work {
            return Err(ChainError::LowWorkSideBranch { fork_depth });
        }

        Ok(())
    }

    /// Cheap, zero-RandomX preflight for `add_block` intended to run under a brief `ChainState`
    /// lock so P2P can run RandomX PoW off-lock using `VerifiedPowCache`.
    ///
    /// Evaluates invalidation flags, duplicate/parent checks, version/MTP/LWMA checks, the
    /// O(1)-bounded `LowWorkSideBranch` gate, and zero-allocation serialized size bounds strictly
    /// BEFORE returning `Some(PreparedHeader)`. Returns `Ok(None)` when the header is already stored.
    pub fn prepare_block_pow(&self, block: &Block) -> Result<Option<PreparedHeader>, ChainError> {
        let hash = block.header.block_hash();

        if self.invalid_headers.contains(&hash) {
            return Err(ChainError::InvalidBlock(
                "block was previously marked invalid".into(),
            ));
        }
        if self.invalid_headers.contains(&block.header.prev_hash) {
            return Err(ChainError::InvalidBlock(
                "block builds on an invalidated ancestor".into(),
            ));
        }

        let existing = self.store.get_header_entry(&hash)?;
        if let Some(ref e) = existing {
            if e.is_body_validated() || (e.has_body() && e.cum_work <= self.tip_entry.cum_work) {
                return Err(ChainError::DuplicateBlock);
            }
        }

        let parent = self
            .store
            .get_header_entry(&block.header.prev_hash)?
            .ok_or(ChainError::UnknownParent)?;
        if !parent.is_body_validated() && !parent.has_body() {
            return Err(ChainError::UnknownParent);
        }

        if let Some(ref e) = existing {
            if e.header != block.header {
                return Err(ChainError::InvalidPow);
            }
            self.check_side_branch_pre_pow_gate(hash, &parent, e.height, e.cum_work)?;
            if self.has_invalid_ancestor(block.header.prev_hash)? {
                return Err(ChainError::InvalidBlock(
                    "block builds on an invalidated ancestor".into(),
                ));
            }
            let raw_bytes_len = Self::block_encoded_len(block);
            if raw_bytes_len > MAX_BLOCK_SIZE {
                return Err(ChainError::BlockTooLarge(raw_bytes_len));
            }
            return Ok(None);
        }

        let (height, cum_work, seed) =
            self.validate_header_cheap_against_parent(&block.header, &parent)?;
        self.check_side_branch_pre_pow_gate(hash, &parent, height, cum_work)?;
        if self.has_invalid_ancestor(block.header.prev_hash)? {
            return Err(ChainError::InvalidBlock(
                "block builds on an invalidated ancestor".into(),
            ));
        }
        let raw_bytes_len = Self::block_encoded_len(block);
        if raw_bytes_len > MAX_BLOCK_SIZE {
            return Err(ChainError::BlockTooLarge(raw_bytes_len));
        }

        Ok(Some(PreparedHeader {
            entry: StoredHeaderEntry {
                height,
                hash,
                cum_work,
                header: block.header.clone(),
                flags: 0,
            },
            seed,
        }))
    }

    /// Validate and insert a full block (handles tip extension, headers-first completion,
    /// side branches, and heaviest-chain reorgs via undo logs).
    /// Returns `(new_height, became_active_tip)`.
    pub fn add_block(
        &mut self,
        block: Block,
        pow: &mut RandomXEngine,
    ) -> Result<(u64, bool), ChainError> {
        self.add_block_with_verified_pow(block, None, Some(pow))
    }

    /// Validate and insert a full block, reusing an off-lock `(seed, block_hash)` RandomX PoW
    /// pass when supplied so `ChainState` is never locked across RandomX hashing.
    pub fn add_block_with_verified_pow(
        &mut self,
        block: Block,
        verified_pow: Option<(Hash32, Hash32)>,
        pow: Option<&mut RandomXEngine>,
    ) -> Result<(u64, bool), ChainError> {
        let hash = block.header.block_hash();

        if self.invalid_headers.contains(&hash) {
            return Err(ChainError::InvalidBlock(
                "block was previously marked invalid".into(),
            ));
        }
        if self.invalid_headers.contains(&block.header.prev_hash) {
            return Err(ChainError::InvalidBlock(
                "block builds on an invalidated ancestor".into(),
            ));
        }

        let existing = self.store.get_header_entry(&hash)?;
        if let Some(ref e) = existing {
            if e.is_body_validated() || (e.has_body() && e.cum_work <= self.tip_entry.cum_work) {
                return Err(ChainError::DuplicateBlock);
            }
        }

        // Parent must exist and have a validated (or headers-first staged) full block body.
        let parent = self
            .store
            .get_header_entry(&block.header.prev_hash)?
            .ok_or(ChainError::UnknownParent)?;
        if !parent.is_body_validated() && !parent.has_body() {
            return Err(ChainError::UnknownParent);
        }

        // Evaluate cheap header checks AND the O(1)-bounded `LowWorkSideBranch` gate strictly
        // BEFORE full block serialization, ancestor scans, RandomX PoW, Merkle root hashing,
        // or `find_reorg_path`.
        let (height, cum_work, pow_seed_to_verify) = if let Some(ref e) = existing {
            // Header was already validated via `add_header` (exact 85-byte header match).
            if e.header != block.header {
                return Err(ChainError::InvalidPow);
            }
            (e.height, e.cum_work, None)
        } else {
            let (h, cw, seed) =
                self.validate_header_cheap_against_parent(&block.header, &parent)?;
            (h, cw, Some(seed))
        };

        self.check_side_branch_pre_pow_gate(hash, &parent, height, cum_work)?;
        if self.has_invalid_ancestor(block.header.prev_hash)? {
            return Err(ChainError::InvalidBlock(
                "block builds on an invalidated ancestor".into(),
            ));
        }

        let raw_bytes_len = Self::block_encoded_len(&block);
        if raw_bytes_len > MAX_BLOCK_SIZE {
            return Err(ChainError::BlockTooLarge(raw_bytes_len));
        }

        if let Some(seed) = pow_seed_to_verify {
            if verified_pow != Some((seed, hash)) {
                let engine = pow.ok_or(ChainError::InvalidPow)?;
                if !engine.verify_header(seed, &block.header)? {
                    return Err(ChainError::InvalidPow);
                }
            }
        }

        // Merkle root check first: if the transaction list does not commit to `header.merkle_root`,
        // reject WITHOUT marking the header invalid so a peer sending bogus transactions cannot
        // poison a genuine header.
        let computed_root = Block::compute_merkle_root(&block.transactions);
        if block.header.merkle_root != computed_root {
            return Err(ChainError::BadMerkleRoot);
        }
        if block.transactions.is_empty() {
            // The header committed to an empty tx list (unrepairable consensus failure).
            self.mark_header_invalid(hash)?;
            return Err(ChainError::BadCoinbase("block has no transactions".into()));
        }
        // Reject duplicate txids up front (closes CVE-2012-2459 odd-leaf Merkle mutation where a
        // mutated tx list with duplicated trailing leaves produces the identical block_hash).
        // Only invalidate the header when the Merkle tree is NOT malleable, so a peer cannot
        // poison an honest header by appending a duplicate trailing transaction.
        {
            let mut seen_txids = HashSet::with_capacity(block.transactions.len());
            for tx in &block.transactions {
                if !seen_txids.insert(tx.txid()) {
                    if !Self::has_merkle_malleability(&block.transactions) {
                        self.mark_header_invalid(hash)?;
                    }
                    return Err(ChainError::InvalidTx("duplicate txid in block".into()));
                }
            }
        }

        let extends_tip = parent.hash == self.tip_hash();
        let became_tip = cum_work > self.tip_entry.cum_work;

        let mut disconnected_txs: Vec<Transaction> = Vec::new();
        let mut confirmed_txids: Vec<Hash32> = Vec::new();
        let mut staged_only = false;
        let active_update = if extends_tip {
            // Fast path: directly extend the active tip with zero UTXO cloning.
            let mut overlay = UtxoOverlay::new(&self.store);
            let undo =
                match Self::apply_block_txs_overlay(&self.params, &block, height, &mut overlay) {
                    Ok(u) => u,
                    Err(e) => {
                        if matches!(e, ChainError::BadCoinbase(_) | ChainError::InvalidTx(_)) {
                            self.mark_header_invalid(hash)?;
                        }
                        return Err(e);
                    }
                };
            if became_tip {
                confirmed_txids.extend(Self::confirmed_txids_in_block(&block));
                let (utxos_removed, utxos_added) = overlay.into_diff();
                let txindex_update = if self.txindex {
                    let added = block
                        .transactions
                        .iter()
                        .enumerate()
                        .map(|(i, tx)| (tx.txid(), height, i as u32))
                        .collect();
                    Some((Vec::new(), added))
                } else {
                    None
                };
                Some(ActiveChainUpdate {
                    old_tip_height: self.tip_entry.height,
                    new_tip_hash: hash,
                    new_tip_height: height,
                    active_height_updates: vec![(height, hash)],
                    undo_entries: vec![(hash, undo)],
                    utxos_removed,
                    utxos_added,
                    txindex_update,
                    validated_side_hashes: Vec::new(),
                })
            } else {
                None
            }
        } else {
            // Side branch or reorg (PoW + Merkle root ALREADY verified above): compute full reorg
            // path ONCE.
            let (fork_height, rollback_hashes, side_hashes) = self.find_reorg_path(parent.hash)?;

            if !rollback_hashes.is_empty() && fork_height + 1 < self.pruned_below_height {
                return Err(ChainError::PrunedReorg {
                    fork_height,
                    pruned_below: self.pruned_below_height,
                });
            }

            let on_heavier_best_header_chain = self.best_header_entry.cum_work
                > self.tip_entry.cum_work
                && self
                    .store
                    .get_best_header_hash_at(height)?
                    .is_some_and(|h| h == hash);

            if !became_tip && on_heavier_best_header_chain {
                // Headers-first reorg in progress: this block lies on a PoW-verified competing
                // header chain whose tip already outweighs our active tip. Stage its raw body
                // (`FLAG_HAS_BODY` without `FLAG_BODY_VALIDATED`) so we perform ONE linear
                // rollback + validation pass when the winning tip block arrives instead of
                // O(k^2) repeated rollbacks/SQIsign replays on every intermediate block.
                staged_only = true;
                None
            } else {
                let mut overlay = UtxoOverlay::new(&self.store);
                let mut txindex_removed: Vec<Hash32> = Vec::new();
                let mut txindex_added: Vec<(Hash32, u64, u32)> = Vec::new();

                // Roll back active blocks from current tip down to fork_height + 1.
                for rb_hash in &rollback_hashes {
                    let undo = self
                        .store
                        .get_undo(rb_hash)?
                        .ok_or(ChainError::PrunedReorg {
                            fork_height,
                            pruned_below: self.pruned_below_height,
                        })?;
                    overlay.rollback(&undo)?;
                    if became_tip {
                        let old_blk = self.store.get_block(rb_hash)?.ok_or_else(|| {
                            StorageError::Corrupt(format!(
                                "missing active block body {} during reorg rollback",
                                hex::encode(rb_hash)
                            ))
                        })?;
                        if self.txindex {
                            for tx in &old_blk.transactions {
                                txindex_removed.push(tx.txid());
                            }
                        }
                        for tx in old_blk.transactions.into_iter().skip(1) {
                            disconnected_txs.push(tx);
                        }
                    }
                }

                // Replay side-branch blocks from fork_height + 1 up to parent.
                let mut active_height_updates = Vec::with_capacity(side_hashes.len() + 1);
                let mut undo_entries = Vec::with_capacity(side_hashes.len() + 1);
                for (idx, shash) in side_hashes.iter().enumerate() {
                    let sh = fork_height + 1 + idx as u64;
                    let sblk =
                        self.store
                            .get_block(shash)?
                            .ok_or_else(|| ChainError::PrunedReorg {
                                fork_height,
                                pruned_below: self.pruned_below_height,
                            })?;
                    let su = match Self::apply_block_txs_overlay(
                        &self.params,
                        &sblk,
                        sh,
                        &mut overlay,
                    ) {
                        Ok(u) => u,
                        Err(e) => {
                            if matches!(e, ChainError::BadCoinbase(_) | ChainError::InvalidTx(_)) {
                                self.mark_header_invalid(*shash)?;
                            }
                            return Err(e);
                        }
                    };
                    if became_tip {
                        confirmed_txids.extend(Self::confirmed_txids_in_block(&sblk));
                        if self.txindex {
                            for (i, tx) in sblk.transactions.iter().enumerate() {
                                txindex_added.push((tx.txid(), sh, i as u32));
                            }
                        }
                    }
                    active_height_updates.push((sh, *shash));
                    undo_entries.push((*shash, su));
                }

                // Validate & apply the incoming block itself.
                let new_undo =
                    match Self::apply_block_txs_overlay(&self.params, &block, height, &mut overlay)
                    {
                        Ok(u) => u,
                        Err(e) => {
                            if matches!(e, ChainError::BadCoinbase(_) | ChainError::InvalidTx(_)) {
                                self.mark_header_invalid(hash)?;
                            }
                            return Err(e);
                        }
                    };
                if became_tip {
                    confirmed_txids.extend(Self::confirmed_txids_in_block(&block));
                    if self.txindex {
                        for (i, tx) in block.transactions.iter().enumerate() {
                            txindex_added.push((tx.txid(), height, i as u32));
                        }
                    }
                }
                active_height_updates.push((height, hash));
                undo_entries.push((hash, new_undo));

                if became_tip {
                    let (utxos_removed, utxos_added) = overlay.into_diff();
                    let txindex_update = if self.txindex {
                        Some((txindex_removed, txindex_added))
                    } else {
                        None
                    };
                    Some(ActiveChainUpdate {
                        old_tip_height: self.tip_entry.height,
                        new_tip_hash: hash,
                        new_tip_height: height,
                        active_height_updates,
                        undo_entries,
                        utxos_removed,
                        utxos_added,
                        txindex_update,
                        validated_side_hashes: side_hashes,
                    })
                } else {
                    None
                }
            }
        };

        let entry_flags = if staged_only {
            FLAG_HAS_BODY
        } else {
            FLAG_HAS_BODY | FLAG_BODY_VALIDATED
        };
        let stored_entry = StoredHeaderEntry {
            height,
            hash,
            cum_work,
            header: block.header.clone(),
            flags: entry_flags,
        };

        // On equal-work ties, prefer a body-validated block over a header-only entry so an honest
        // block immediately displaces a withheld or unvalidated header at the same work.
        let became_best_header = !staged_only
            && hash != self.best_header_entry.hash
            && (cum_work > self.best_header_entry.cum_work
                || (cum_work == self.best_header_entry.cum_work
                    && !self.best_header_body_validated));
        let best_header_update = if became_best_header {
            let updates = self.compute_best_header_updates(&stored_entry)?;
            Some((self.best_header_entry.height, updates, hash, height))
        } else {
            None
        };

        // Serialize the validated block ONCE right before atomic persistence.
        let raw_bytes = block.to_bytes();
        if raw_bytes.len() > MAX_BLOCK_SIZE {
            return Err(ChainError::BlockTooLarge(raw_bytes.len()));
        }
        let commit = BlockCommit {
            hash,
            entry: stored_entry.clone(),
            raw_block: &raw_bytes,
            best_header_update,
            active_update,
            prune_keep_blocks: self.prune_keep_blocks,
        };
        let new_pruned_below = if self.allow_unsafe_small_prune {
            self.store.commit_block_unsafe_small_prune(commit)?
        } else {
            self.store.commit_block(commit)?
        };

        self.pruned_below_height = new_pruned_below;
        if became_best_header {
            self.best_header_entry = stored_entry.clone().into();
            self.best_header_body_validated = true;
        } else if !staged_only && hash == self.best_header_entry.hash {
            self.best_header_body_validated = true;
        }
        if became_tip {
            self.tip_entry = stored_entry.into();
            self.rejected_nonstandard_wtxids
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            self.rejected_nonstandard_multisig_addrs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
            for txid in confirmed_txids {
                if self.newly_confirmed_txids.len() >= MAX_CONFIRMED_TXIDS_QUEUE {
                    let drop_count = MAX_CONFIRMED_TXIDS_QUEUE / 2;
                    self.newly_confirmed_txids.drain(..drop_count);
                }
                self.newly_confirmed_txids.push(txid);
            }
            self.prune_mempool();
            // Re-submit non-coinbase txs from any disconnected fork blocks if still valid,
            // recording newly re-added txs so P2P/RPC can re-fluff them to peers.
            for tx in disconnected_txs {
                let txid = tx.txid();
                let was_absent = !self.mempool.contains_key(&txid);
                if self.add_to_mempool(tx.clone()).is_ok()
                    && was_absent
                    && self.reorg_requeued_txs.len() < MAX_REORG_REQUEUED_TXS
                {
                    self.reorg_requeued_txs.push(tx);
                }
            }
            self.tip_watch.publish(self.tip_entry.hash);
        }

        Ok((height, became_tip))
    }

    fn apply_block_txs_overlay(
        params: &NetworkParams,
        block: &Block,
        height: u64,
        overlay: &mut UtxoOverlay<'_>,
    ) -> Result<BlockUndo, ChainError> {
        // Validate coinbase structure first.
        let cb = &block.transactions[0];
        if cb.coinbase_height != Some(height) {
            return Err(ChainError::BadCoinbase(format!(
                "coinbase height {:?} != block height {height}",
                cb.coinbase_height
            )));
        }
        if !cb.inputs.is_empty() || !cb.auth.is_empty() {
            return Err(ChainError::BadCoinbase(
                "coinbase must have empty inputs and auth".into(),
            ));
        }
        if cb.outputs.is_empty() || cb.outputs.len() > MAX_TX_IO {
            return Err(ChainError::BadCoinbase("invalid coinbase outputs".into()));
        }
        let mut cb_sum: u64 = 0;
        for out in &cb.outputs {
            if !is_supported_addr_version(out.addr_version) {
                return Err(ChainError::BadCoinbase(
                    "unsupported address version".into(),
                ));
            }
            if out.amount < CONSENSUS_MIN_OUTPUT {
                return Err(ChainError::BadCoinbase(format!(
                    "coinbase output below consensus minimum {CONSENSUS_MIN_OUTPUT}"
                )));
            }
            cb_sum = cb_sum
                .checked_add(out.amount)
                .ok_or_else(|| ChainError::BadCoinbase("coinbase sum overflow".into()))?;
        }

        // Pass 1: validate structure, UTXO resolution, maturity, and intra-block double-spend
        // exclusion sequentially against the pre-block UTXO set (intra-block chaining is forbidden).
        let mut total_fees: u64 = 0;
        let mut created: Vec<(OutPoint, Utxo)> = Vec::new();
        let mut undo = BlockUndo::default();
        let mut sig_jobs: Vec<(&Transaction, Vec<Utxo>)> =
            Vec::with_capacity(block.transactions.len().saturating_sub(1));

        for (tx_idx, tx) in block.transactions.iter().enumerate().skip(1) {
            let (fee, spent_utxos) =
                Self::check_tx_without_sigs(params, tx, height, |op| overlay.get(op))?;
            total_fees = total_fees
                .checked_add(fee)
                .ok_or_else(|| ChainError::InvalidTx("total fee overflow".into()))?;
            // Immediately remove spent inputs so a second tx in the same block cannot double-spend.
            for op in &tx.inputs {
                if let Some(spent_utxo) = overlay.remove(op)? {
                    undo.spent.push((*op, spent_utxo));
                }
            }
            sig_jobs.push((tx, spent_utxos));
            let txid = tx.txid();
            for (out_idx, out) in tx.outputs.iter().enumerate() {
                created.push((
                    OutPoint {
                        height,
                        tx_index: tx_idx as u32,
                        out_index: out_idx as u32,
                    },
                    Utxo {
                        txid,
                        output: out.clone(),
                        is_coinbase: false,
                    },
                ));
            }
        }

        let max_reward = BLOCK_REWARD
            .checked_add(total_fees)
            .ok_or_else(|| ChainError::BadCoinbase("reward overflow".into()))?;
        if cb_sum > max_reward {
            return Err(ChainError::BadCoinbase(format!(
                "coinbase {cb_sum} exceeds reward+fees {max_reward}"
            )));
        }

        // Pass 2: verify all SQIsign signatures (parallelized across CPU cores for multi-tx blocks
        // so full 1 MB blocks do not stall the chain mutex on a single thread).
        let workers = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(sig_jobs.len());
        if workers <= 1 || sig_jobs.len() < 4 {
            Self::catch_sig_verify_panic(|| {
                for (tx, spent_utxos) in &sig_jobs {
                    Self::verify_tx_sigs(tx, spent_utxos)?;
                }
                Ok(())
            })?;
        } else {
            let chunk_size = sig_jobs.len().div_ceil(workers);
            let first_err: Result<(), ChainError> = thread::scope(|s| {
                let mut handles = Vec::with_capacity(workers);
                for chunk in sig_jobs.chunks(chunk_size) {
                    handles.push(s.spawn(move || -> Result<(), ChainError> {
                        for (tx, spent_utxos) in chunk {
                            Self::verify_tx_sigs(tx, spent_utxos)?;
                        }
                        Ok(())
                    }));
                }
                for h in handles {
                    match h.join() {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => return Err(e),
                        Err(_) => {
                            return Err(ChainError::InvalidTx(
                                "signature verification worker panicked".into(),
                            ))
                        }
                    }
                }
                Ok(())
            });
            first_err?;
        }

        // Insert coinbase outputs and newly created transaction outputs, recording them in undo log.
        let cb_txid = cb.txid();
        for (out_idx, out) in cb.outputs.iter().enumerate() {
            let op = OutPoint {
                height,
                tx_index: 0,
                out_index: out_idx as u32,
            };
            undo.created.push(op);
            overlay.insert(
                op,
                Utxo {
                    txid: cb_txid,
                    output: out.clone(),
                    is_coinbase: true,
                },
            );
        }
        for (op, u) in created {
            undo.created.push(op);
            overlay.insert(op, u);
        }

        Ok(undo)
    }

    fn prune_mempool(&mut self) {
        let next_height = self.height() + 1;
        let now = Instant::now();
        let ttl = self.mempool_ttl;
        let entries: Vec<(Hash32, MempoolEntry)> = self.mempool.drain().collect();
        self.mempool_spent.clear();
        self.mempool_bytes = 0;
        for (txid, entry) in entries {
            if now.duration_since(entry.received_at) >= ttl {
                continue;
            }
            let conflict = entry
                .tx
                .inputs
                .iter()
                .any(|op| self.mempool_spent.contains_key(op));
            if conflict {
                continue;
            }
            // Cheap exact-UTXO re-check (no SQIsign re-verification of the whole mempool on
            // every block while the chain lock is held).
            if self.mempool_entry_still_valid(&entry, next_height) {
                for op in &entry.tx.inputs {
                    self.mempool_spent.insert(*op, txid);
                }
                self.mempool_bytes = self.mempool_bytes.saturating_add(entry.size);
                self.mempool.insert(txid, entry);
            }
        }
        if !self.reorg_requeued_txs.is_empty() {
            let mempool = &self.mempool;
            self.reorg_requeued_txs
                .retain(|tx| mempool.contains_key(&tx.txid()));
        }
        // Drop any 0-conf double-spend proofs whose original mempool tx is no longer spending
        // `op` OR whose conflicting_tx inputs no longer resolve to the exact verified UTXOs
        // (txid + output + coinbase maturity) — reorg-safe for positional OutPoints.
        if !self.dsproofs.is_empty() {
            let keep_ops: HashSet<OutPoint> = self
                .dsproofs
                .iter()
                .filter(|(op, stored)| {
                    self.mempool_spent.get(op) == Some(&stored.proof.original_txid)
                        && self.tx_inputs_match_recorded(
                            &stored.proof.conflicting_tx.inputs,
                            &stored.spent_utxos,
                            next_height,
                        )
                })
                .map(|(op, _)| *op)
                .collect();
            self.dsproofs.retain(|op, _| keep_ops.contains(op));
            self.dsproof_order.retain(|op| keep_ops.contains(op));
        }
        if !self.pending_dsproofs.is_empty() {
            self.pending_dsproofs.retain(|p| {
                self.dsproofs
                    .get(&p.outpoint)
                    .is_some_and(|s| s.proof.original_txid == p.original_txid)
            });
        }
    }

    // -----------------------------------------------------------------------
    // Block template construction & solo CPU mining
    // -----------------------------------------------------------------------

    /// Returns how many seconds local wall clock must advance before `MTP + 1` is within
    /// `now + MAX_FUTURE_BLOCK_TIME` (`0` if a block template can be mined immediately).
    pub fn template_timestamp_wait_secs(&self) -> u64 {
        let mtp = self.median_time_past(self.tip_hash());
        let min_ts = mtp.saturating_add(1);
        let max_allowed = now_unix_secs().saturating_add(MAX_FUTURE_BLOCK_TIME);
        min_ts.saturating_sub(max_allowed)
    }

    /// Build a candidate block template packed by highest fee-per-byte up to `MAX_BLOCK_SIZE`,
    /// paying the coinbase reward to a v1 single-sig address hash.
    /// Returns `(candidate_block, randomx_seed_hash, next_height)`.
    pub fn build_block_template(&self, reward_addr: Hash32) -> (Block, Hash32, u64) {
        self.build_block_template_to(ADDR_VERSION_SQISIGN_L1, reward_addr)
    }

    /// Checked variant of `build_block_template` that returns `Err(ChainError::BadTimestamp)`
    /// if `MTP + 1` exceeds `now + MAX_FUTURE_BLOCK_TIME` (preventing mining a self-rejecting block).
    pub fn try_build_block_template(
        &self,
        reward_addr: Hash32,
    ) -> Result<(Block, Hash32, u64), ChainError> {
        self.try_build_block_template_to(ADDR_VERSION_SQISIGN_L1, reward_addr)
    }

    /// Checked variant of `build_block_template_to` that returns `Err(ChainError::BadTimestamp)`
    /// if `MTP + 1` exceeds `now + MAX_FUTURE_BLOCK_TIME`.
    pub fn try_build_block_template_to(
        &self,
        reward_version: u8,
        reward_addr: Hash32,
    ) -> Result<(Block, Hash32, u64), ChainError> {
        let parent_hash = self.tip_hash();
        let mtp = self.median_time_past(parent_hash);
        let now = now_unix_secs();
        let min_ts = mtp.saturating_add(1);
        let max_allowed = now.saturating_add(MAX_FUTURE_BLOCK_TIME);
        if min_ts > max_allowed {
            return Err(ChainError::BadTimestamp(format!(
                "minimum valid block timestamp {min_ts} (MTP+1) exceeds local max future timestamp {max_allowed} (wait {}s)",
                min_ts - max_allowed
            )));
        }
        Ok(self.build_block_template_with_time(reward_version, reward_addr, now.max(min_ts)))
    }

    /// Build a candidate block template packed by highest fee-per-byte up to `MAX_BLOCK_SIZE`,
    /// paying the coinbase reward to any supported address version (`v1` single-sig or `v2` multisig).
    /// Returns `(candidate_block, randomx_seed_hash, next_height)`.
    pub fn build_block_template_to(
        &self,
        reward_version: u8,
        reward_addr: Hash32,
    ) -> (Block, Hash32, u64) {
        let parent_hash = self.tip_hash();
        let mtp = self.median_time_past(parent_hash);
        let timestamp = now_unix_secs().max(mtp.saturating_add(1));
        self.build_block_template_with_time(reward_version, reward_addr, timestamp)
    }

    fn build_block_template_with_time(
        &self,
        reward_version: u8,
        reward_addr: Hash32,
        timestamp: u64,
    ) -> (Block, Hash32, u64) {
        let parent_hash = self.tip_hash();
        let next_height = self.height() + 1;
        let recent = self.recent_headers_ending_at(parent_hash, LWMA_WINDOW + 1);
        let target_bits = next_target_bits(&self.params, &recent);
        let seed = self.randomx_seed_for(next_height, parent_hash);

        // Sort mempool entries by descending fee-per-byte.
        let mut candidates: Vec<&MempoolEntry> = self.mempool.values().collect();
        candidates.sort_by(|a, b| {
            let lhs = (b.fee as u128) * (a.size.max(1) as u128);
            let rhs = (a.fee as u128) * (b.size.max(1) as u128);
            lhs.cmp(&rhs)
        });

        let mut selected = Vec::new();
        let mut used_utxos = HashSet::new();
        let mut total_fees: u64 = 0;
        // Reserve space for header (85 B) + tx_count varint (3 B) + coinbase (~60 B).
        let mut running_size = BlockHeader::BYTE_LEN + 128;

        for entry in candidates {
            if running_size + entry.size > MAX_BLOCK_SIZE {
                continue;
            }
            if entry.tx.inputs.iter().any(|op| used_utxos.contains(op)) {
                continue;
            }
            if !self.mempool_entry_still_valid(entry, next_height) {
                continue;
            }
            let Some(new_total_fees) = total_fees.checked_add(entry.fee) else {
                continue;
            };
            if BLOCK_REWARD.checked_add(new_total_fees).is_none() {
                continue;
            }
            for op in &entry.tx.inputs {
                used_utxos.insert(*op);
            }
            running_size += entry.size;
            total_fees = new_total_fees;
            selected.push(entry.tx.clone());
        }

        let coinbase = Transaction::new_coinbase_to(
            next_height,
            reward_version,
            reward_addr,
            BLOCK_REWARD + total_fees,
        );
        let mut transactions = Vec::with_capacity(1 + selected.len());
        transactions.push(coinbase);
        transactions.extend(selected);

        let merkle_root = Block::compute_merkle_root(&transactions);
        let header = BlockHeader {
            version: BLOCK_VERSION,
            prev_hash: parent_hash,
            merkle_root,
            timestamp,
            target_bits,
            nonce: 0,
        };

        (
            Block {
                header,
                transactions,
            },
            seed,
            next_height,
        )
    }

    fn wait_for_valid_template_timestamp(
        &self,
        cancel: Option<&AtomicBool>,
    ) -> Result<(), ChainError> {
        let mtp = self.median_time_past(self.tip_hash());
        let min_ts = mtp.saturating_add(1);
        let initial_wait =
            min_ts.saturating_sub(now_unix_secs().saturating_add(MAX_FUTURE_BLOCK_TIME));
        if initial_wait == 0 {
            return Ok(());
        }
        if initial_wait > MAX_TEMPLATE_TIME_WAIT_SECS {
            return Err(ChainError::BadTimestamp(format!(
                "minimum valid block timestamp {min_ts} (MTP+1) exceeds local max future timestamp by {initial_wait}s"
            )));
        }
        let deadline = Instant::now() + Duration::from_secs(MAX_TEMPLATE_TIME_WAIT_SECS + 1);
        while min_ts > now_unix_secs().saturating_add(MAX_FUTURE_BLOCK_TIME) {
            if let Some(c) = cancel {
                if c.load(Ordering::Relaxed) {
                    return Ok(());
                }
            }
            if Instant::now() >= deadline {
                let rem =
                    min_ts.saturating_sub(now_unix_secs().saturating_add(MAX_FUTURE_BLOCK_TIME));
                return Err(ChainError::BadTimestamp(format!(
                    "minimum valid block timestamp {min_ts} (MTP+1) still exceeds local max future timestamp by {rem}s after waiting"
                )));
            }
            thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }

    /// Mine a single block on the current CPU using RandomX Light Mode until a valid nonce is found.
    pub fn mine_one_block(
        &mut self,
        reward_addr: Hash32,
        pow: &mut RandomXEngine,
    ) -> Result<(Block, u64, u64), ChainError> {
        self.mine_one_block_to(ADDR_VERSION_SQISIGN_L1, reward_addr, pow)
    }

    /// Mine a single block paying the coinbase reward to `(reward_version, reward_addr)`
    /// (supports both `v1` single-sig and `v2` multisig vaults).
    /// Waits briefly (up to 5s) if `MTP + 1` slightly exceeds `now + MAX_FUTURE_BLOCK_TIME`,
    /// or returns `Err(ChainError::BadTimestamp)` so mined blocks never self-reject.
    pub fn mine_one_block_to(
        &mut self,
        reward_version: u8,
        reward_addr: Hash32,
        pow: &mut RandomXEngine,
    ) -> Result<(Block, u64, u64), ChainError> {
        self.wait_for_valid_template_timestamp(None)?;
        let (mut block, seed, _height) =
            self.try_build_block_template_to(reward_version, reward_addr)?;
        let mut hashes: u64 = 0;
        loop {
            hashes += 1;
            if pow.verify_header(seed, &block.header)? {
                let (h, _) = self.add_block(block.clone(), pow)?;
                return Ok((block, h, hashes));
            }
            block.header.nonce = block.header.nonce.wrapping_add(1);
            if block.header.nonce % 10_000 == 0 {
                let mtp = self.median_time_past(block.header.prev_hash);
                block.header.timestamp = now_unix_secs().max(mtp.saturating_add(1));
            }
        }
    }

    /// Mine a single block using multi-threaded Light or Full-Memory (2 GB) RandomX, then connect it
    /// to the chain. Returns `Ok(None)` if `cancel` became `true` before a valid nonce was found.
    pub fn mine_one_block_mt(
        &mut self,
        reward_addr: Hash32,
        threads: usize,
        full_mem: bool,
        cancel: Arc<AtomicBool>,
        hash_counter: Arc<AtomicU64>,
    ) -> Result<Option<(Block, u64)>, ChainError> {
        self.wait_for_valid_template_timestamp(Some(&cancel))?;
        if cancel.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let mode = if full_mem {
            RandomXMode::FullMemory
        } else {
            RandomXMode::Light
        };
        let mut miner = RandomXMiner::new(mode);
        let (mut block, seed, _next_h) = self.try_build_block_template(reward_addr)?;
        let Some((solved_header, _hash)) =
            miner.mine_header(seed, block.header.clone(), threads, cancel, hash_counter)?
        else {
            return Ok(None);
        };
        block.header = solved_header;
        let mut verifier = RandomXEngine::new();
        let (h, _) = self.add_block(block.clone(), &mut verifier)?;
        Ok(Some((block, h)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::Network;
    use crate::wallet::Wallet;

    #[test]
    fn tip_watch_wait_for_change_does_not_overflow_on_a_huge_timeout() {
        let watch = Arc::new(TipWatch::new([1u8; 32]));
        let waiter = {
            let watch = Arc::clone(&watch);
            thread::spawn(move || watch.wait_for_change(&[1u8; 32], Duration::MAX))
        };
        thread::sleep(Duration::from_millis(50));
        watch.publish([2u8; 32]);
        assert_eq!(waiter.join().unwrap(), [2u8; 32]);
        assert_eq!(watch.wait_for_change(&[1u8; 32], Duration::MAX), [2u8; 32]);
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "scruple_storage_test_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn distinct_networks_have_distinct_genesis_and_reject_cross_network_blocks() {
        let p_main = NetworkParams::for_network(Network::Mainnet);
        let p_test = NetworkParams::for_network(Network::Testnet);
        let p_dev = NetworkParams::for_network(Network::Devnet);

        let g_main = genesis_block(&p_main);
        let g_test = genesis_block(&p_test);
        let g_dev = genesis_block(&p_dev);
        assert_ne!(g_main.header.block_hash(), g_test.header.block_hash());
        assert_ne!(g_test.header.block_hash(), g_dev.header.block_hash());
        assert_ne!(g_main.header.block_hash(), g_dev.header.block_hash());
        assert_ne!(genesis_randomx_seed(&p_main), genesis_randomx_seed(&p_test));
        assert_ne!(genesis_randomx_seed(&p_test), genesis_randomx_seed(&p_dev));

        let mut pow = RandomXEngine::new();
        let mut chain_dev = ChainState::new_in_memory(p_dev);
        let (block1, h1, _) = chain_dev.mine_one_block([0x11; 32], &mut pow).unwrap();
        assert_eq!(h1, 1);

        // Block mined on devnet must be rejected by testnet.
        let mut chain_test = ChainState::new_in_memory(p_test);
        assert!(matches!(
            chain_test.add_block(block1, &mut pow),
            Err(ChainError::UnknownParent)
        ));
    }

    #[test]
    fn disk_persistence_pruning_and_restart_without_replay() {
        let dir = temp_dir("persist_prune");
        let params = NetworkParams::for_network(Network::Devnet);
        let mut pow = RandomXEngine::new();

        let miner_a = [0xaa; 32];
        let miner_b = [0xbb; 32];

        let tip_hash;
        {
            // Prune keeping last 3 full blocks (explicit test escape hatch below MIN_PRUNE_KEEP).
            let mut chain =
                ChainState::open_with_unsafe_small_prune(params, &dir, 3, &mut pow).unwrap();
            for i in 1..=6 {
                let addr = if i % 2 == 0 { miner_b } else { miner_a };
                let (_b, h, _) = chain.mine_one_block(addr, &mut pow).unwrap();
                assert_eq!(h, i);
            }
            tip_hash = chain.tip_hash();
            // Tip=6, keep=3 -> heights 4,5,6 kept; heights 1,2,3 pruned -> pruned_below=4.
            assert_eq!(chain.pruned_below_height(), 4);
            assert!(chain.get_block_by_height(0).is_some()); // genesis always kept
            assert!(chain.get_block_by_height(1).is_none());
            assert!(chain.get_block_by_height(3).is_none());
            assert!(chain.get_block_by_height(4).is_some());
            assert!(chain.get_block_by_height(6).is_some());
            // All headers 0..=6 are STILL retained even for pruned blocks!
            for h in 0..=6 {
                assert!(chain.get_header_by_height(h).is_some());
            }
            // All 6 coinbase UTXOs are still active and indexed by address!
            assert_eq!(chain.utxo_count(), 6);
            assert_eq!(chain.utxos_for_addresses(&[miner_a]).len(), 3);
            assert_eq!(chain.utxos_for_addresses(&[miner_b]).len(), 3);
        }

        // Restart node from disk: loads directly from redb without replaying genesis.
        {
            let chain =
                ChainState::open_with_unsafe_small_prune(params, &dir, 3, &mut pow).unwrap();
            assert_eq!(chain.height(), 6);
            assert_eq!(chain.tip_hash(), tip_hash);
            assert_eq!(chain.pruned_below_height(), 4);
            assert_eq!(chain.utxo_count(), 6);
            assert_eq!(chain.utxos_for_addresses(&[miner_a]).len(), 3);
            assert_eq!(chain.utxos_for_addresses(&[miner_b]).len(), 3);
            assert!(chain.get_block_by_height(2).is_none());
            assert!(chain.get_header_by_height(2).is_some());
            assert_eq!(chain.recent_blocks(10).len(), 3); // blocks 6, 5, 4
        }

        // Opening the same data dir with a DIFFERENT network genesis must fail cleanly.
        let wrong_params = NetworkParams::for_network(Network::Testnet);
        assert!(matches!(
            ChainState::open(wrong_params, &dir, &mut pow),
            Err(ChainError::Storage(StorageError::GenesisMismatch { .. }))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn headers_first_sync_and_undo_log_reorg() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut pow = RandomXEngine::new();

        // Chain A mines 2 blocks (miner A).
        let mut chain_a = ChainState::new_in_memory(params);
        let addr_a = [0x1a; 32];
        let (a1, _, _) = chain_a.mine_one_block(addr_a, &mut pow).unwrap();
        let (a2, _, _) = chain_a.mine_one_block(addr_a, &mut pow).unwrap();

        // Chain B mines a competing heavier 3-block fork from genesis (miner B).
        let mut chain_b = ChainState::new_in_memory(params);
        let addr_b = [0x2b; 32];
        let (b1, _, _) = chain_b.mine_one_block(addr_b, &mut pow).unwrap();
        let (b2, _, _) = chain_b.mine_one_block(addr_b, &mut pow).unwrap();
        let (b3, _, _) = chain_b.mine_one_block(addr_b, &mut pow).unwrap();

        // Headers-first sync into chain_c from chain_b.
        let mut chain_c = ChainState::new_in_memory(params);
        let loc = chain_c.header_locator();
        let hdrs = chain_b.get_headers_after(&loc, 100);
        assert_eq!(hdrs.len(), 3);
        for (i, hdr) in hdrs.into_iter().enumerate() {
            let (h, best) = chain_c.add_header(hdr, &mut pow).unwrap();
            assert_eq!(h, (i + 1) as u64);
            assert!(best);
        }
        assert_eq!(chain_c.header_height(), 3);
        assert_eq!(chain_c.height(), 0); // bodies not downloaded yet!
        assert_eq!(
            chain_c.missing_blocks_on_best_header_chain(10),
            vec![
                b1.header.block_hash(),
                b2.header.block_hash(),
                b3.header.block_hash()
            ]
        );
        // Download & connect bodies in order.
        for blk in [&b1, &b2, &b3] {
            let (_h, tip) = chain_c.add_block(blk.clone(), &mut pow).unwrap();
            assert!(tip);
        }
        assert_eq!(chain_c.height(), 3);
        assert!(chain_c.missing_blocks_on_best_header_chain(10).is_empty());

        // Now trigger a 2-block-deep reorg on chain_a (from A's 2 blocks -> B's 3 blocks)!
        assert_eq!(chain_a.utxos_for_addresses(&[addr_a]).len(), 2);
        assert_eq!(chain_a.utxos_for_addresses(&[addr_b]).len(), 0);

        let (_, tip1) = chain_a.add_block(b1.clone(), &mut pow).unwrap();
        assert!(!tip1); // side branch shorter
        let (_, tip2) = chain_a.add_block(b2.clone(), &mut pow).unwrap();
        assert!(!tip2 || chain_a.tip_hash() == b2.header.block_hash());
        let (h3, tip3) = chain_a.add_block(b3.clone(), &mut pow).unwrap();
        assert_eq!(h3, 3);
        assert!(tip3);
        assert_eq!(chain_a.tip_hash(), b3.header.block_hash());

        // Verify undo logs cleanly removed ALL of A's UTXOs (including ADDR_UTXOS index!) and applied B's!
        assert_eq!(chain_a.utxo_count(), 3);
        assert_eq!(chain_a.utxos_for_addresses(&[addr_a]).len(), 0);
        assert_eq!(chain_a.utxos_for_addresses(&[addr_b]).len(), 3);
        assert_ne!(a1.header.block_hash(), b1.header.block_hash());
        assert_ne!(a2.header.block_hash(), b2.header.block_hash());
    }

    #[test]
    fn mempool_min_fee_rate_and_eviction() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let mut alice = Wallet::default();
        let alice_rec = alice.new_address();
        let alice_hash = alice_rec.addr_hash().unwrap();
        let bob_hash = [0x99; 32];

        // Mine 5 blocks so heights 1, 2, 3 are all mature (devnet maturity = 2, next_height = 6).
        for _ in 0..5 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
        utxos.sort_by_key(|(op, _)| *op);
        assert!(utxos.len() >= 3);

        // 1) Transaction with fee < MIN_RELAY_FEE_PER_BYTE * size must be rejected.
        let low_fee_tx = alice
            .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 50_000_000, 10)
            .unwrap();
        assert!(matches!(
            chain.add_to_mempool(low_fee_tx),
            Err(ChainError::FeeTooLow { .. })
        ));

        // 2) Transaction with valid fee (10,000 grains for ~350 B) is accepted.
        let tx_low = alice
            .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 50_000_000, 10_000)
            .unwrap();
        let tx_low_size = tx_low.to_bytes().len();
        let (tx_low_id, _) = chain.add_to_mempool(tx_low).unwrap();
        assert_eq!(chain.mempool_len(), 1);
        assert_eq!(chain.mempool_bytes(), tx_low_size);

        // Set mempool cap so only 1 transaction fits at a time.
        chain.set_max_mempool_bytes(tx_low_size + 50);

        // 3) Incoming tx with LOWER fee rate than tx_low is rejected with MempoolFull (no eviction!).
        let tx_lower = alice
            .build_and_sign_tx(&[utxos[1].clone()], bob_hash, 50_000_000, 5_000)
            .unwrap();
        assert!(matches!(
            chain.add_to_mempool(tx_lower),
            Err(ChainError::MempoolFull)
        ));
        assert!(chain.mempool_contains(&tx_low_id));

        // 4) Incoming tx with HIGHER fee rate evicts tx_low cleanly!
        let tx_high = alice
            .build_and_sign_tx(&[utxos[1].clone()], bob_hash, 50_000_000, 50_000)
            .unwrap();
        let (tx_high_id, _) = chain.add_to_mempool(tx_high).unwrap();
        assert!(!chain.mempool_contains(&tx_low_id));
        assert!(chain.mempool_contains(&tx_high_id));
        assert_eq!(chain.mempool_len(), 1);
    }

    #[test]
    fn reorg_restores_spent_utxos_and_requeues_disconnected_tx() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut pow = RandomXEngine::new();

        let mut alice = Wallet::default();
        let alice_hash = alice.new_address().addr_hash().unwrap();
        let bob_hash = [0x77; 32];
        let miner_b = [0x88; 32];

        // Mine 3 shared blocks on both nodes so block 1's coinbase (devnet maturity 2) is spendable.
        let mut chain_a = ChainState::new_in_memory(params);
        let mut chain_b = ChainState::new_in_memory(params);
        for _ in 0..3 {
            let (blk, _, _) = chain_a.mine_one_block(alice_hash, &mut pow).unwrap();
            chain_b.add_block(blk, &mut pow).unwrap();
        }

        // Alice spends block 1's coinbase in block 4 on chain_a.
        let mut alice_utxos = chain_a.utxos_for_addresses(&[alice_hash]);
        alice_utxos.sort_by_key(|(op, _)| *op);
        let spent_op = alice_utxos[0].0;
        let tx = alice
            .build_and_sign_tx(&[alice_utxos[0].clone()], bob_hash, 40_000_000, 100_000)
            .unwrap();
        let txid = tx.txid();
        chain_a.add_to_mempool(tx).unwrap();
        let (_blk4_a, h4, _) = chain_a.mine_one_block(alice_hash, &mut pow).unwrap();
        assert_eq!(h4, 4);
        assert!(chain_a.get_utxo(&spent_op).is_none());
        assert_eq!(chain_a.utxos_for_addresses(&[bob_hash]).len(), 1);

        // Meanwhile chain_b mines 2 competing blocks (heights 4 & 5) without Alice's tx.
        let (b4, _, _) = chain_b.mine_one_block(miner_b, &mut pow).unwrap();
        let (b5, _, _) = chain_b.mine_one_block(miner_b, &mut pow).unwrap();

        // Connect b4 & b5 onto chain_a -> triggers reorg rolling back blk4_a via undo log!
        chain_a.add_block(b4, &mut pow).unwrap();
        let (new_h, became_tip) = chain_a.add_block(b5, &mut pow).unwrap();
        assert_eq!(new_h, 5);
        assert!(became_tip);

        // Block 1's coinbase UTXO must be restored, Bob's output removed, and Alice's tx re-queued in mempool!
        assert!(chain_a.get_utxo(&spent_op).is_some());
        assert_eq!(chain_a.utxos_for_addresses(&[bob_hash]).len(), 0);
        assert!(chain_a.mempool_contains(&txid));
    }

    /// Helper to solve PoW on a custom-built block against `chain`'s current tip.
    fn solve_custom_block(chain: &ChainState, mut block: Block, pow: &mut RandomXEngine) -> Block {
        let next_h = chain.height() + 1;
        let seed = chain.randomx_seed_for(next_h, block.header.prev_hash);
        loop {
            if pow.verify_header(seed, &block.header).unwrap() {
                return block;
            }
            block.header.nonce = block.header.nonce.wrapping_add(1);
        }
    }

    #[test]
    fn cve_2012_2459_duplicate_txid_merkle_mutation_rejected() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let mut alice = Wallet::default();
        let alice_hash = alice.new_address().addr_hash().unwrap();
        let bob_hash = [0x55; 32];

        // Mine 4 blocks so blocks 1 and 2 coinbases are mature at height 5.
        for _ in 0..4 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
        utxos.sort_by_key(|(op, _)| *op);
        let tx1 = alice
            .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 50_000_000, 10_000)
            .unwrap();
        let tx2 = alice
            .build_and_sign_tx(&[utxos[1].clone()], bob_hash, 50_000_000, 10_000)
            .unwrap();
        chain.add_to_mempool(tx1.clone()).unwrap();
        chain.add_to_mempool(tx2.clone()).unwrap();

        let (mut genuine, _seed, _h) = chain.build_block_template(alice_hash);
        assert_eq!(genuine.transactions.len(), 3);
        genuine = solve_custom_block(&chain, genuine, &mut pow);

        // Mutate [cb, A, B] -> [cb, A, B, B]: odd-leaf Merkle duplication keeps the
        // exact same merkle_root and block_hash (same PoW)!
        let mut mutated = genuine.clone();
        let last_tx = mutated.transactions.last().unwrap().clone();
        mutated.transactions.push(last_tx);
        assert_eq!(
            Block::compute_merkle_root(&mutated.transactions),
            genuine.header.merkle_root
        );
        assert_eq!(mutated.header.block_hash(), genuine.header.block_hash());

        assert!(matches!(
            chain.add_block(mutated, &mut pow),
            Err(ChainError::InvalidTx(_))
        ));
        // Genuine block must still be accepted cleanly afterward.
        let (h, is_tip) = chain.add_block(genuine, &mut pow).unwrap();
        assert_eq!(h, 5);
        assert!(is_tip);
    }

    #[test]
    fn mempool_rejects_mutated_auth_for_existing_txid_and_checks_maturity() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let mut alice = Wallet::default();
        let alice_hash = alice.new_address().addr_hash().unwrap();
        let bob_hash = [0x66; 32];

        for _ in 0..3 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
        utxos.sort_by_key(|(op, _)| *op);

        // Build tx spending block 1's coinbase (mature at spend_height=4 since 1+2 <= 4).
        let tx = alice
            .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 50_000_000, 10_000)
            .unwrap();
        let (txid, fee) = chain.add_to_mempool(tx.clone()).unwrap();

        // Identical re-submission is idempotent.
        assert_eq!(chain.add_to_mempool(tx.clone()).unwrap(), (txid, fee));

        // Same txid with corrupted signature bytes must be rejected (not falsely Ok).
        let mut corrupted = tx.clone();
        match &mut corrupted.auth[0] {
            TxAuth::SingleSig { sig, .. } => sig[0] ^= 0xff,
            other => panic!("expected SingleSig auth, got {other:?}"),
        }
        assert_eq!(corrupted.txid(), txid);
        assert!(matches!(
            chain.add_to_mempool(corrupted),
            Err(ChainError::InvalidTx(_))
        ));

        // Verify mempool_entry_still_valid rejects an entry if tip height drops below maturity
        // (e.g., on a shorter-but-heavier reorg).
        let entry = chain.mempool.get(&txid).unwrap().clone();
        assert!(chain.mempool_entry_still_valid(&entry, 3)); // 1 + 2 == 3
        assert!(!chain.mempool_entry_still_valid(&entry, 2)); // immature at spend_height 2
    }

    #[test]
    fn block_validation_enforces_canonical_coinbase_and_no_intrablock_spend() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let mut alice = Wallet::default();
        let alice_hash = alice.new_address().addr_hash().unwrap();
        let alice_hash2 = alice.new_address().addr_hash().unwrap();
        let bob_hash = [0x33; 32];

        for _ in 0..3 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
        utxos.sort_by_key(|(op, _)| *op);

        let valid_tx = alice
            .build_and_sign_tx(&[utxos[0].clone()], alice_hash2, 40_000_000, 10_000)
            .unwrap();

        // Helper to build a candidate block at height 4 with custom txs & solve PoW.
        let make_block = |c: &ChainState, txs: Vec<Transaction>, pow: &mut RandomXEngine| {
            let (mut blk, _, _) = c.build_block_template(alice_hash);
            blk.transactions = txs;
            blk.header.merkle_root = Block::compute_merkle_root(&blk.transactions);
            solve_custom_block(c, blk, pow)
        };

        // 1) Second coinbase at tx[1] must fail.
        let cb = Transaction::new_coinbase(4, alice_hash, BLOCK_REWARD);
        let second_cb = Transaction::new_coinbase(4, alice_hash, BLOCK_REWARD);
        let blk = make_block(&chain, vec![cb.clone(), second_cb], &mut pow);
        assert!(matches!(
            chain.add_block(blk, &mut pow),
            Err(ChainError::InvalidTx(_))
        ));

        // 2) Intra-block unconfirmed spend (tx2 spends tx1's output in same block) must fail.
        let intra_op = OutPoint {
            height: 4,
            tx_index: 1,
            out_index: 0,
        };
        let intra_utxo = Utxo {
            txid: valid_tx.txid(),
            output: valid_tx.outputs[0].clone(),
            is_coinbase: false,
        };
        let tx_intra = alice
            .build_and_sign_tx(&[(intra_op, intra_utxo)], bob_hash, 10_000_000, 10_000)
            .unwrap();
        let cb_with_fees = Transaction::new_coinbase(4, alice_hash, BLOCK_REWARD + 20_000);
        let blk_intra = make_block(
            &chain,
            vec![cb_with_fees, valid_tx.clone(), tx_intra],
            &mut pow,
        );
        assert!(matches!(
            chain.add_block(blk_intra, &mut pow),
            Err(ChainError::InvalidTx(_))
        ));

        // 3) Unsorted outputs in a mined block must fail.
        let mut unsorted_tx = valid_tx;
        assert!(unsorted_tx.outputs.len() >= 2);
        assert!(unsorted_tx.outputs[0] < unsorted_tx.outputs[1]);
        unsorted_tx.outputs.swap(0, 1);
        let cb2 = Transaction::new_coinbase(4, alice_hash, BLOCK_REWARD + 10_000);
        let blk_unsorted = make_block(&chain, vec![cb2, unsorted_tx], &mut pow);
        assert!(matches!(
            chain.add_block(blk_unsorted, &mut pow),
            Err(ChainError::InvalidTx(_))
        ));

        // 4) Coinbase inflation (BLOCK_REWARD + 1 with 0 fees) must fail.
        let inflated_cb = Transaction::new_coinbase(4, alice_hash, BLOCK_REWARD + 1);
        let blk_infl = make_block(&chain, vec![inflated_cb], &mut pow);
        assert!(matches!(
            chain.add_block(blk_infl, &mut pow),
            Err(ChainError::BadCoinbase(_))
        ));
    }

    #[test]
    fn txindex_backfill_reorg_mempool_and_prune_rejection() {
        let dir = temp_dir("txindex_lifecycle");
        let params = NetworkParams::for_network(Network::Devnet);
        let mut pow = RandomXEngine::new();

        // Combining --txindex and --prune is rejected cleanly.
        assert!(matches!(
            ChainState::open_with_config(
                params,
                &dir,
                ChainConfig {
                    prune_keep_blocks: Some(3),
                    txindex: true,
                },
                &mut pow,
            ),
            Err(ChainError::InvalidConfig(_))
        ));

        let mut alice = Wallet::default();
        let alice_hash = alice.new_address().addr_hash().unwrap();
        let bob_hash = [0x44; 32];
        let miner_b = [0x55; 32];

        let b1_cb_txid;
        let spend_txid;
        let b4_a_cb_txid;
        let b4_a_hash;
        {
            // Start WITHOUT txindex and mine 3 blocks.
            let mut chain = ChainState::open(params, &dir, &mut pow).unwrap();
            assert!(!chain.txindex_enabled());
            let (b1, _, _) = chain.mine_one_block(alice_hash, &mut pow).unwrap();
            b1_cb_txid = b1.transactions[0].txid();
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
            assert_eq!(chain.get_tx_location(&b1_cb_txid), None);
            assert!(chain.get_tx(&b1_cb_txid).is_none());
        }

        {
            // Reopen WITH txindex -> must backfill heights 0..=3 automatically!
            let mut chain = ChainState::open_with_config(
                params,
                &dir,
                ChainConfig {
                    prune_keep_blocks: None,
                    txindex: true,
                },
                &mut pow,
            )
            .unwrap();
            assert!(chain.txindex_enabled());
            assert_eq!(chain.get_tx_location(&b1_cb_txid), Some((1, 0)));

            // Submit a spend tx to mempool -> get_tx resolves inputs & fee from mempool.
            let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
            utxos.sort_by_key(|(op, _)| *op);
            let tx = alice
                .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 40_000_000, 100_000)
                .unwrap();
            spend_txid = tx.txid();
            chain.add_to_mempool(tx).unwrap();

            let mp_res = chain.get_tx(&spend_txid).expect("mempool tx");
            assert!(mp_res.in_mempool);
            assert_eq!(mp_res.confirmations, 0);
            assert_eq!(mp_res.fee, Some(100_000));
            assert_eq!(mp_res.inputs.len(), 1);
            assert_eq!(
                mp_res.inputs[0]
                    .prev_output
                    .as_ref()
                    .map(|o| (o.addr_hash, o.amount)),
                Some((alice_hash, BLOCK_REWARD))
            );

            // Mine block 4 confirming spend_txid.
            let (b4_a, h4, _) = chain.mine_one_block(alice_hash, &mut pow).unwrap();
            assert_eq!(h4, 4);
            b4_a_cb_txid = b4_a.transactions[0].txid();
            b4_a_hash = b4_a.header.block_hash();

            assert_eq!(chain.get_tx_location(&spend_txid), Some((4, 1)));
            let conf_res = chain.get_tx(&spend_txid).expect("confirmed tx");
            assert!(!conf_res.in_mempool);
            assert_eq!(conf_res.block_height, Some(4));
            assert_eq!(conf_res.block_hash, Some(b4_a_hash));
            assert_eq!(conf_res.tx_index, Some(1));
            assert_eq!(conf_res.confirmations, 1);
            assert_eq!(conf_res.fee, Some(100_000));
            assert_eq!(
                conf_res.inputs[0]
                    .prev_output
                    .as_ref()
                    .map(|o| (o.addr_hash, o.amount)),
                Some((alice_hash, BLOCK_REWARD))
            );

            // headers_range returns 0..=4 with exact tx_counts & byte sizes.
            let hdrs = chain.headers_range(0, 100);
            assert_eq!(hdrs.len(), 5);
            assert_eq!(hdrs[4].0, 4);
            assert_eq!(hdrs[4].2, Some(2));
            assert_eq!(hdrs[4].3, Some(b4_a.to_bytes().len()));

            // Build competing 2-block fork from height 3 (heights 4 and 5) without spend_txid.
            let mut fork = ChainState::new_in_memory(params);
            for h in 1..=3 {
                let blk = chain.get_block_by_height(h).unwrap();
                fork.add_block(blk, &mut pow).unwrap();
            }
            let (fb4, _, _) = fork.mine_one_block(miner_b, &mut pow).unwrap();
            let (fb5, _, _) = fork.mine_one_block(miner_b, &mut pow).unwrap();
            let fb5_cb_txid = fb5.transactions[0].txid();

            // Apply reorg onto chain -> b4_a disconnected, fb4 & fb5 connected.
            chain.add_block(fb4, &mut pow).unwrap();
            let (new_h, became_tip) = chain.add_block(fb5, &mut pow).unwrap();
            assert_eq!(new_h, 5);
            assert!(became_tip);

            // Disconnected coinbase is removed from txindex; disconnected spend is back in mempool.
            assert_eq!(chain.get_tx_location(&b4_a_cb_txid), None);
            assert!(chain.get_tx(&b4_a_cb_txid).is_none());
            assert_eq!(chain.get_tx_location(&spend_txid), None);
            let requeued = chain.get_tx(&spend_txid).expect("requeued in mempool");
            assert!(requeued.in_mempool);
            assert_eq!(requeued.confirmations, 0);
            // New fork block tx is indexed at height 5.
            assert_eq!(chain.get_tx_location(&fb5_cb_txid), Some((5, 0)));
        }

        // Reopen persisted DB with txindex -> O(1) synced check, fb5 still indexed.
        {
            let chain = ChainState::open_with_config(
                params,
                &dir,
                ChainConfig {
                    prune_keep_blocks: None,
                    txindex: true,
                },
                &mut pow,
            )
            .unwrap();
            assert_eq!(chain.height(), 5);
            assert_eq!(chain.get_tx_location(&b1_cb_txid), Some((1, 0)));
            assert_eq!(chain.get_tx_location(&b4_a_cb_txid), None);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn multisig_coinbase_spend_mixed_inputs_and_adversarial_rejections() {
        use crate::crypto::{multisig_address_hash, PK_LEN};
        use crate::params::ADDR_VERSION_MULTISIG_SQISIGN_L1;
        use crate::wallet::{MultisigDescriptor, PartialTx};

        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let (w1, _) = Wallet::create_new();
        let (w2, _) = Wallet::create_new();
        let (w3, _) = Wallet::create_new();
        let (alice, _) = Wallet::create_new();
        let alice_hash = alice.keys[0].addr_hash().unwrap();

        let desc = MultisigDescriptor::new(
            2,
            vec![
                w1.keys[0].pubkey_bytes().unwrap(),
                w2.keys[0].pubkey_bytes().unwrap(),
                w3.keys[0].pubkey_bytes().unwrap(),
            ],
        )
        .expect("2-of-3 descriptor");
        let vault_hash = desc.addr_hash().unwrap();

        // 1. Mine Block 1 directly to the xsl2: multisig coinbase vault!
        let (b1, h1, _) = chain
            .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, vault_hash, &mut pow)
            .expect("mine to xsl2 vault");
        assert_eq!(h1, 1);
        assert_eq!(
            b1.transactions[0].outputs[0].addr_version,
            ADDR_VERSION_MULTISIG_SQISIGN_L1
        );
        assert_eq!(b1.transactions[0].outputs[0].addr_hash, vault_hash);

        // Mine Blocks 2 & 3 to Alice so Block 1's multisig coinbase and Block 2's v1 coinbase are mature.
        chain.mine_one_block(alice_hash, &mut pow).unwrap();
        chain.mine_one_block(alice_hash, &mut pow).unwrap();
        chain.mine_one_block(alice_hash, &mut pow).unwrap();

        // 2. Spend the xsl2: vault coinbase via 2-of-3 PartialTx (cosigners w2 + w3) to Alice.
        let vault_utxos = chain.utxos_for_addresses(&[vault_hash]);
        assert_eq!(vault_utxos.len(), 1);
        let mut partial = PartialTx::propose(
            desc.clone(),
            &vault_utxos,
            ADDR_VERSION_SQISIGN_L1,
            alice_hash,
            40_000_000,
            100_000,
        )
        .expect("propose vault spend");
        assert_eq!(partial.sign_with_wallet(&w2).unwrap(), 1);
        assert_eq!(partial.sign_with_wallet(&w3).unwrap(), 1);
        let ms_tx = partial.finalize().expect("finalize 2-of-3");

        // Adversarial checks against the exact UTXO snapshot at spend_height = 5:
        let utxo_map = chain.utxos();
        let spend_h = chain.height() + 1;

        // 2a. Non-malleable txid preserved when mutating a multisig signature byte, and validation fails.
        let mut bad_sig_tx = ms_tx.clone();
        match &mut bad_sig_tx.auth[0] {
            TxAuth::Multisig { sigs, .. } => sigs[0].1[0] ^= 0xff,
            _ => unreachable!(),
        }
        assert_eq!(bad_sig_tx.txid(), ms_tx.txid());
        assert_ne!(bad_sig_tx.wtxid(), ms_tx.wtxid());
        assert!(ChainState::validate_tx(&params, &bad_sig_tx, &utxo_map, spend_h).is_err());

        // 2b. Duplicate signer index (same valid sig repeated twice) rejected.
        let mut dup_idx_tx = ms_tx.clone();
        if let TxAuth::Multisig { sigs, .. } = &mut dup_idx_tx.auth[0] {
            sigs[1] = sigs[0];
        }
        assert!(ChainState::validate_tx(&params, &dup_idx_tx, &utxo_map, spend_h).is_err());

        // 2c. Unsorted signer indices rejected.
        let mut unsorted_idx_tx = ms_tx.clone();
        if let TxAuth::Multisig { sigs, .. } = &mut unsorted_idx_tx.auth[0] {
            sigs.swap(0, 1);
        }
        assert!(ChainState::validate_tx(&params, &unsorted_idx_tx, &utxo_map, spend_h).is_err());

        // 2d. 1-of-3 sig when threshold=2 rejected.
        let mut under_thresh_tx = ms_tx.clone();
        if let TxAuth::Multisig { sigs, .. } = &mut under_thresh_tx.auth[0] {
            sigs.pop();
        }
        assert!(ChainState::validate_tx(&params, &under_thresh_tx, &utxo_map, spend_h).is_err());

        // 2e. Unsorted pubkeys rejected.
        let mut unsorted_pks_tx = ms_tx.clone();
        if let TxAuth::Multisig { pubkeys, .. } = &mut unsorted_pks_tx.auth[0] {
            pubkeys.swap(0, 1);
        }
        assert!(ChainState::validate_tx(&params, &unsorted_pks_tx, &utxo_map, spend_h).is_err());

        // 2f. threshold=0, threshold>n, n=16 rejected.
        let mut zero_t_tx = ms_tx.clone();
        if let TxAuth::Multisig {
            threshold, sigs, ..
        } = &mut zero_t_tx.auth[0]
        {
            *threshold = 0;
            sigs.clear();
        }
        assert!(ChainState::validate_tx(&params, &zero_t_tx, &utxo_map, spend_h).is_err());

        let mut too_many_keys_tx = ms_tx.clone();
        if let TxAuth::Multisig { pubkeys, .. } = &mut too_many_keys_tx.auth[0] {
            *pubkeys = (1..=16u8).map(|i| [i; PK_LEN]).collect();
        }
        assert!(ChainState::validate_tx(&params, &too_many_keys_tx, &utxo_map, spend_h).is_err());

        // 2g. Wrong pubkey set (valid 2-of-2 subset) fails addr_hash match.
        let mut wrong_set_tx = ms_tx.clone();
        if let TxAuth::Multisig { pubkeys, sigs, .. } = &mut wrong_set_tx.auth[0] {
            let kept_a = pubkeys[sigs[0].0 as usize];
            let kept_b = pubkeys[sigs[1].0 as usize];
            *pubkeys = vec![kept_a, kept_b];
            sigs[0].0 = 0;
            sigs[1].0 = 1;
            assert_ne!(multisig_address_hash(2, pubkeys).unwrap(), vault_hash);
        }
        assert!(ChainState::validate_tx(&params, &wrong_set_tx, &utxo_map, spend_h).is_err());

        // 2h. Unsupported v3 output rejected.
        let mut bad_ver_tx = ms_tx.clone();
        bad_ver_tx
            .outputs
            .push(Output::new(3, [0x99; 32], DUST_FLOOR));
        bad_ver_tx.outputs.sort();
        assert!(ChainState::validate_tx(&params, &bad_ver_tx, &utxo_map, spend_h).is_err());

        // Submit valid multisig tx to mempool and confirm in Block 5.
        let (ms_txid, ms_fee) = chain.add_to_mempool(ms_tx.clone()).expect("mempool accept");
        assert_eq!(ms_fee, 100_000);
        let (b5, h5, _) = chain.mine_one_block(alice_hash, &mut pow).unwrap();
        assert_eq!(h5, 5);
        assert!(b5.transactions.iter().any(|t| t.txid() == ms_txid));

        // 3. Mixed transaction spending BOTH an xsl1: input (Alice) AND the xsl2: change input!
        let mut alice_utxos = chain.utxos_for_addresses(&[alice_hash]);
        alice_utxos.sort_by_key(|(op, _)| *op);
        let vault_change_utxos = chain.utxos_for_addresses(&[vault_hash]);
        assert_eq!(vault_change_utxos.len(), 1);
        assert_eq!(vault_change_utxos[0].1.output.amount, 59_900_000);

        let mixed_inputs = vec![alice_utxos[0].clone(), vault_change_utxos[0].clone()];
        let total_mixed = mixed_inputs[0].1.output.amount + mixed_inputs[1].1.output.amount;
        let bob_hash = [0x77u8; 32];
        let mut mixed_partial = PartialTx::new_custom(
            &mixed_inputs,
            vec![Output::new_v1(bob_hash, total_mixed - 200_000)],
            vec![desc.clone()],
        )
        .expect("build mixed PartialTx");

        assert_eq!(mixed_partial.sign_with_wallet(&alice).unwrap(), 1);
        assert_eq!(mixed_partial.sign_with_wallet(&w1).unwrap(), 1);
        assert_eq!(mixed_partial.sign_with_wallet(&w2).unwrap(), 1);
        let mixed_tx = mixed_partial.finalize().expect("finalize mixed v1+v2 tx");
        assert_eq!(mixed_tx.auth.len(), 2);
        assert_eq!(mixed_tx.auth[0].addr_version(), ADDR_VERSION_SQISIGN_L1);
        assert_eq!(
            mixed_tx.auth[1].addr_version(),
            ADDR_VERSION_MULTISIG_SQISIGN_L1
        );

        let (mixed_txid, mixed_fee) = chain.add_to_mempool(mixed_tx).expect("mempool mixed tx");
        assert_eq!(mixed_fee, 200_000);
        let (b6, h6, _) = chain.mine_one_block(alice_hash, &mut pow).unwrap();
        assert_eq!(h6, 6);
        assert!(b6.transactions.iter().any(|t| t.txid() == mixed_txid));
        assert_eq!(chain.utxos_for_addresses(&[bob_hash]).len(), 1);
        assert!(chain.utxos_for_addresses(&[vault_hash]).is_empty());
    }

    #[test]
    fn invalid_body_header_poisoning_persists_and_honest_equal_work_wins() {
        let dir = temp_dir("invalid_body_poison");
        let params = NetworkParams::for_network(Network::Devnet);
        let mut pow = RandomXEngine::new();

        let honest_addr = [0x11; 32];
        let evil_addr = [0xee; 32];

        let b1_hash;
        let evil_b2;
        let evil_b2_hash;
        let evil_h3;
        let evil_h4;
        let honest_b2;
        let withheld_h2;
        {
            let mut chain = ChainState::open(params, &dir, &mut pow).unwrap();
            let (b1, h1, _) = chain.mine_one_block(honest_addr, &mut pow).unwrap();
            assert_eq!(h1, 1);
            b1_hash = b1.header.block_hash();

            // Build valid-PoW block at height 2 with an inflated coinbase (invalid body).
            let (mut bad_tmpl, _, _) = chain.build_block_template(evil_addr);
            bad_tmpl.transactions = vec![Transaction::new_coinbase(2, evil_addr, BLOCK_REWARD + 1)];
            bad_tmpl.header.merkle_root = Block::compute_merkle_root(&bad_tmpl.transactions);
            evil_b2 = solve_custom_block(&chain, bad_tmpl, &mut pow);
            evil_b2_hash = evil_b2.header.block_hash();

            // Build valid-PoW honest block at height 2 (same work as evil_b2).
            let (honest_tmpl, _, _) = chain.build_block_template(honest_addr);
            honest_b2 = solve_custom_block(&chain, honest_tmpl, &mut pow);

            // Build another valid-PoW header at height 2 whose body is withheld.
            let (withheld_tmpl, _, _) = chain.build_block_template([0x99; 32]);
            withheld_h2 = solve_custom_block(&chain, withheld_tmpl, &mut pow).header;

            // Feed evil_b2 header -> accepted as best header (height 2).
            let (eh2, became_best2) = chain.add_header(evil_b2.header.clone(), &mut pow).unwrap();
            assert_eq!((eh2, became_best2), (2, true));
            assert_eq!(chain.best_header_hash(), evil_b2_hash);

            // Build a valid-PoW descendant header evil_h3 building on evil_b2.
            let recent_for_3 = chain.recent_headers_ending_at(evil_b2_hash, LWMA_WINDOW + 1);
            let bits_3 = next_target_bits(&params, &recent_for_3);
            let mtp_3 = chain.median_time_past(evil_b2_hash);
            let seed_3 = chain.randomx_seed_for(3, evil_b2_hash);
            let mut h3 = BlockHeader {
                version: BLOCK_VERSION,
                prev_hash: evil_b2_hash,
                merkle_root: [0x33; 32],
                timestamp: now_unix_secs().max(mtp_3 + 1),
                target_bits: bits_3,
                nonce: 0,
            };
            while !pow.verify_header(seed_3, &h3).unwrap() {
                h3.nonce = h3.nonce.wrapping_add(1);
            }
            evil_h3 = h3;
            let (eh3, became_best3) = chain.add_header(evil_h3.clone(), &mut pow).unwrap();
            assert_eq!((eh3, became_best3), (3, true));
            assert_eq!(chain.header_height(), 3);
            assert_eq!(chain.best_header_hash(), evil_h3.block_hash());

            // Pre-build a child header evil_h4 on top of evil_h3 before evil_b2 is invalidated.
            let evil_h3_hash = evil_h3.block_hash();
            let recent_for_4 = chain.recent_headers_ending_at(evil_h3_hash, LWMA_WINDOW + 1);
            let bits_4 = next_target_bits(&params, &recent_for_4);
            let mtp_4 = chain.median_time_past(evil_h3_hash);
            let seed_4 = chain.randomx_seed_for(4, evil_h3_hash);
            let mut h4 = BlockHeader {
                version: BLOCK_VERSION,
                prev_hash: evil_h3_hash,
                merkle_root: [0x44; 32],
                timestamp: now_unix_secs().max(mtp_4 + 1),
                target_bits: bits_4,
                nonce: 0,
            };
            while !pow.verify_header(seed_4, &h4).unwrap() {
                h4.nonce = h4.nonce.wrapping_add(1);
            }
            evil_h4 = h4;

            // Delivering evil_b2's invalid body must reject, mark evil_b2 invalid, and immediately
            // roll best_header_entry back to b1 (excluding evil_b2 and descendant evil_h3!).
            assert!(matches!(
                chain.add_block(evil_b2.clone(), &mut pow),
                Err(ChainError::BadCoinbase(_))
            ));
            assert!(chain.is_header_invalid(&evil_b2_hash));
            assert_eq!(chain.best_header_hash(), b1_hash);
            assert_eq!(chain.header_height(), 1);
            assert!(chain.missing_blocks_on_best_header_chain(10).is_empty());

            // Re-submitting evil_b2, evil_h3, or evil_h4 (descendant) is rejected with InvalidBlock!
            assert!(matches!(
                chain.add_header(evil_b2.header.clone(), &mut pow),
                Err(ChainError::InvalidBlock(_))
            ));
            assert!(matches!(
                chain.add_block(evil_b2.clone(), &mut pow),
                Err(ChainError::InvalidBlock(_))
            ));
            assert!(matches!(
                chain.add_header(evil_h3.clone(), &mut pow),
                Err(ChainError::InvalidBlock(_))
            ));
            assert!(matches!(
                chain.add_header(evil_h4.clone(), &mut pow),
                Err(ChainError::InvalidBlock(_))
            ));
        }

        // Reopen from disk: invalidation must persist across restarts!
        {
            let mut chain = ChainState::open(params, &dir, &mut pow).unwrap();
            assert!(chain.is_header_invalid(&evil_b2_hash));
            assert_eq!(chain.best_header_hash(), b1_hash);
            assert_eq!(chain.header_height(), 1);
            assert!(matches!(
                chain.add_header(evil_b2.header.clone(), &mut pow),
                Err(ChainError::InvalidBlock(_))
            ));
            assert!(matches!(
                chain.add_header(evil_h4.clone(), &mut pow),
                Err(ChainError::InvalidBlock(_))
            ));

            // Equal-work tie-breaker: withheld header-only entry at height 2 becomes best header,
            // then an honest body-validated block at height 2 with EQUAL work immediately displaces it!
            let (wh, wbest) = chain.add_header(withheld_h2.clone(), &mut pow).unwrap();
            assert_eq!((wh, wbest), (2, true));
            assert_eq!(chain.best_header_hash(), withheld_h2.block_hash());
            assert_eq!(
                chain.missing_blocks_on_best_header_chain(10),
                vec![withheld_h2.block_hash()]
            );

            // Also verify BadMerkleRoot with bogus txs against honest_b2's header does NOT poison it.
            let mut bogus_body = honest_b2.clone();
            bogus_body.transactions[0].outputs[0].amount += 1;
            assert!(matches!(
                chain.add_block(bogus_body, &mut pow),
                Err(ChainError::BadMerkleRoot)
            ));
            assert!(!chain.is_header_invalid(&honest_b2.header.block_hash()));

            // Honest equal-work block connects and immediately wins both tip and best header!
            let (h2, became_tip) = chain.add_block(honest_b2.clone(), &mut pow).unwrap();
            assert_eq!((h2, became_tip), (2, true));
            assert_eq!(chain.tip_hash(), honest_b2.header.block_hash());
            assert_eq!(chain.best_header_hash(), honest_b2.header.block_hash());
            assert!(chain.missing_blocks_on_best_header_chain(10).is_empty());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn template_timestamp_guard_and_mine_wait_under_future_mtp() {
        let mut pow = RandomXEngine::new();
        let miner = [0x22; 32];

        // 1) Far-future MTP (> MAX_TEMPLATE_TIME_WAIT_SECS beyond now + MAX_FUTURE_BLOCK_TIME):
        //    both try_build_block_template_to and mine_one_block_to fail cleanly with BadTimestamp.
        let mut far_params = NetworkParams::for_network(Network::Devnet);
        far_params.genesis_timestamp = now_unix_secs() + MAX_FUTURE_BLOCK_TIME + 60;
        let mut far_chain = ChainState::new_in_memory(far_params);
        assert!(far_chain.template_timestamp_wait_secs() > MAX_TEMPLATE_TIME_WAIT_SECS);
        assert!(matches!(
            far_chain.try_build_block_template_to(ADDR_VERSION_SQISIGN_L1, miner),
            Err(ChainError::BadTimestamp(_))
        ));
        assert!(matches!(
            far_chain.mine_one_block_to(ADDR_VERSION_SQISIGN_L1, miner, &mut pow),
            Err(ChainError::BadTimestamp(_))
        ));

        // 2) Boundary future MTP (mtp + 1 == now + MAX_FUTURE_BLOCK_TIME + 1, wait <= 2s):
        //    try_build_block_template_to rejects immediately, while mine_one_block_to waits
        //    briefly until valid and mines without self-rejecting!
        let mut near_params = NetworkParams::for_network(Network::Devnet);
        near_params.genesis_timestamp = now_unix_secs() + MAX_FUTURE_BLOCK_TIME;
        let mut near_chain = ChainState::new_in_memory(near_params);
        assert!(matches!(
            near_chain.try_build_block_template_to(ADDR_VERSION_SQISIGN_L1, miner),
            Err(ChainError::BadTimestamp(_))
        ));
        let (_blk, h, _hashes) = near_chain
            .mine_one_block_to(ADDR_VERSION_SQISIGN_L1, miner, &mut pow)
            .expect("mine_one_block_to should wait briefly and succeed");
        assert_eq!(h, 1);
    }

    #[test]
    fn reorg_exposes_requeued_txs_and_confirmed_txids() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut pow = RandomXEngine::new();

        let mut alice = Wallet::default();
        let alice_hash = alice.new_address().addr_hash().unwrap();
        let bob_hash = [0x77; 32];
        let carol_hash = [0x88; 32];
        let miner_b = [0x99; 32];

        let mut chain_a = ChainState::new_in_memory(params);
        let mut chain_b = ChainState::new_in_memory(params);
        for _ in 0..4 {
            let (blk, _, _) = chain_a.mine_one_block(alice_hash, &mut pow).unwrap();
            chain_b.add_block(blk, &mut pow).unwrap();
        }
        assert!(chain_a.take_confirmed_txids().is_empty());
        assert!(chain_a.take_reorg_requeued_txs().is_empty());

        let mut utxos = chain_a.utxos_for_addresses(&[alice_hash]);
        utxos.sort_by_key(|(op, _)| *op);

        // tx_a spends block 1's coinbase and confirms on chain_a (block 5).
        let tx_a = alice
            .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 40_000_000, 100_000)
            .unwrap();
        let tx_a_id = tx_a.txid();
        chain_a.add_to_mempool(tx_a.clone()).unwrap();
        let (blk5_a, _, _) = chain_a.mine_one_block(alice_hash, &mut pow).unwrap();
        assert_eq!(ChainState::confirmed_txids_in_block(&blk5_a), vec![tx_a_id]);
        assert_eq!(chain_a.take_confirmed_txids(), vec![tx_a_id]);
        assert!(chain_a.take_confirmed_txids().is_empty());
        assert!(chain_a.take_reorg_requeued_txs().is_empty());

        // tx_b spends block 2's coinbase and confirms on competing chain_b (block 5), followed by block 6.
        let tx_b = alice
            .build_and_sign_tx(&[utxos[1].clone()], carol_hash, 40_000_000, 100_000)
            .unwrap();
        let tx_b_id = tx_b.txid();
        chain_b.add_to_mempool(tx_b).unwrap();
        let (b5, _, _) = chain_b.mine_one_block(miner_b, &mut pow).unwrap();
        let (b6, _, _) = chain_b.mine_one_block(miner_b, &mut pow).unwrap();

        // Trigger reorg on chain_a: blk5_a (tx_a) disconnected, b5 (tx_b) + b6 connected!
        chain_a.add_block(b5, &mut pow).unwrap();
        let (new_h, became_tip) = chain_a.add_block(b6, &mut pow).unwrap();
        assert_eq!((new_h, became_tip), (6, true));

        let requeued = chain_a.take_reorg_requeued_txs();
        assert_eq!(requeued.len(), 1);
        assert_eq!(requeued[0].txid(), tx_a_id);
        // Drained cleanly on second call.
        assert!(chain_a.take_reorg_requeued_txs().is_empty());

        // Newly confirmed txids include tx_b from the reorg-connected side block b5!
        assert_eq!(chain_a.take_confirmed_txids(), vec![tx_b_id]);
        assert!(chain_a.take_confirmed_txids().is_empty());
    }

    #[test]
    fn sec16_try_seen_addresses_and_try_utxos_for_addresses_return_ok_and_match() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut pow = RandomXEngine::new();
        let mut alice = Wallet::default();
        let alice_hash = alice.new_address().addr_hash().unwrap();
        let bob_hash = [0x44; 32];
        let unseen_hash = [0x55; 32];

        let mut chain = ChainState::new_in_memory(params);
        for _ in 0..3 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let utxos = chain.try_utxos_for_addresses(&[alice_hash]).unwrap();
        assert_eq!(utxos.len(), 3);
        assert_eq!(utxos, chain.utxos_for_addresses(&[alice_hash]));

        // Add an unconfirmed mempool tx paying bob_hash; try_seen_addresses includes both.
        let mut sorted = utxos;
        sorted.sort_by_key(|(op, _)| *op);
        let tx = alice
            .build_and_sign_tx(&[sorted[0].clone()], bob_hash, 50_000_000, 100_000)
            .unwrap();
        chain.add_to_mempool(tx).unwrap();

        let seen = chain
            .try_seen_addresses(&[alice_hash, bob_hash, unseen_hash])
            .unwrap();
        assert_eq!(seen, vec![alice_hash, bob_hash]);
        assert_eq!(
            seen,
            chain.seen_addresses(&[alice_hash, bob_hash, unseen_hash])
        );
    }

    #[test]
    fn sec17_mempool_rebroadcast_batch_rotates_and_excludes_stem_before_limit() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let base = Instant::now();
        let now = base + Duration::from_secs(600);

        // Insert 80 OLDER stem-pool entries and 150 eligible entries directly into `mempool`.
        // If stem exclusion happened AFTER `.take(64)`, Tick 1 would return 0 eligible txs!
        let mut stem_ids = HashSet::new();
        for i in 0u64..80 {
            let tx = Transaction::new_coinbase(10_000 + i, [0xAA; 32], 1_000 + i);
            let txid = tx.txid();
            stem_ids.insert(txid);
            chain.mempool.insert(
                txid,
                MempoolEntry {
                    tx,
                    fee: 1_000,
                    size: 100,
                    spent_utxos: Vec::new(),
                    received_at: base, // oldest of all
                    last_rebroadcast_at: None,
                    verified_alt_wtxids: Vec::new(),
                },
            );
        }

        let mut eligible_ids = HashSet::new();
        for i in 0u64..150 {
            let tx = Transaction::new_coinbase(20_000 + i, [0xBB; 32], 2_000 + i);
            let txid = tx.txid();
            eligible_ids.insert(txid);
            chain.mempool.insert(
                txid,
                MempoolEntry {
                    tx,
                    fee: 1_000,
                    size: 100,
                    spent_utxos: Vec::new(),
                    received_at: base + Duration::from_secs(100 + i),
                    last_rebroadcast_at: None,
                    verified_alt_wtxids: Vec::new(),
                },
            );
        }

        // Also insert 10 fresh (< 60s old) entries that must NOT be selected.
        let mut fresh_ids = HashSet::new();
        for i in 0u64..10 {
            let tx = Transaction::new_coinbase(30_000 + i, [0xCC; 32], 3_000 + i);
            let txid = tx.txid();
            fresh_ids.insert(txid);
            chain.mempool.insert(
                txid,
                MempoolEntry {
                    tx,
                    fee: 1_000,
                    size: 100,
                    spent_utxos: Vec::new(),
                    received_at: now - Duration::from_secs(10),
                    last_rebroadcast_at: None,
                    verified_alt_wtxids: Vec::new(),
                },
            );
        }

        let t1 = now;
        let b1 = chain.take_mempool_rebroadcast_batch(t1, Duration::from_secs(60), &stem_ids, 64);
        assert_eq!(b1.len(), 64);
        let s1: HashSet<Hash32> = b1.iter().map(|t| t.txid()).collect();
        assert!(s1.is_disjoint(&stem_ids), "stem txs must be excluded");
        assert!(s1.is_disjoint(&fresh_ids), "fresh txs must be excluded");
        for id in &s1 {
            assert_eq!(chain.mempool[id].last_rebroadcast_at, Some(t1));
        }
        // Unselected eligible entries still have `last_rebroadcast_at == None`.
        let untouched_count = eligible_ids
            .iter()
            .filter(|id| chain.mempool[*id].last_rebroadcast_at.is_none())
            .count();
        assert_eq!(untouched_count, 150 - 64);

        let t2 = t1 + Duration::from_secs(5);
        let b2 = chain.take_mempool_rebroadcast_batch(t2, Duration::from_secs(60), &stem_ids, 64);
        assert_eq!(b2.len(), 64);
        let s2: HashSet<Hash32> = b2.iter().map(|t| t.txid()).collect();
        assert!(s2.is_disjoint(&s1), "tick 2 must pick unseen entries first");

        let t3 = t2 + Duration::from_secs(5);
        let b3 = chain.take_mempool_rebroadcast_batch(t3, Duration::from_secs(60), &stem_ids, 64);
        assert_eq!(b3.len(), 64);
        let s3: HashSet<Hash32> = b3.iter().map(|t| t.txid()).collect();

        // Across 3 consecutive ticks, all 150 eligible txs are covered with zero stem/fresh leaks.
        let mut union: HashSet<Hash32> = HashSet::new();
        union.extend(&s1);
        union.extend(&s2);
        union.extend(&s3);
        assert_eq!(union, eligible_ids);
    }

    #[test]
    fn sec29_reorg_rollback_fails_closed_when_active_block_body_missing() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut pow = RandomXEngine::new();
        let miner_a = [0x11; 32];
        let miner_b = [0x22; 32];

        let mut chain_a = ChainState::new_in_memory(params);
        let mut chain_b = ChainState::new_in_memory(params);

        // Shared history: heights 1..=2.
        for _ in 0..2 {
            let (blk, _, _) = chain_a.mine_one_block(miner_a, &mut pow).unwrap();
            chain_b.add_block(blk, &mut pow).unwrap();
        }
        // Active tip on chain_a advances to height 3.
        let (blk3_a, _, _) = chain_a.mine_one_block(miner_a, &mut pow).unwrap();
        let blk3_a_hash = blk3_a.header.block_hash();

        // Corrupt chain_a storage by deleting active block 3's raw body while keeping its undo log.
        chain_a.store.test_delete_block_body(&blk3_a_hash);

        // Competing heavier chain on chain_b: heights 3 & 4.
        let (blk3_b, _, _) = chain_b.mine_one_block(miner_b, &mut pow).unwrap();
        let (blk4_b, _, _) = chain_b.mine_one_block(miner_b, &mut pow).unwrap();

        // Staging/adding blk3_b (equal work, !became_tip) succeeds; blk4_b triggers became_tip
        // rollback of blk3_a and MUST fail closed with StorageError::Corrupt!
        let _ = chain_a.add_block(blk3_b, &mut pow);
        let err = chain_a
            .add_block(blk4_b, &mut pow)
            .expect_err("reorg rollback with missing active block body must return Corrupt");
        assert!(
            matches!(err, ChainError::Storage(StorageError::Corrupt(_))),
            "expected ChainError::Storage(StorageError::Corrupt), got: {err:?}"
        );
    }

    #[test]
    fn sec30_catch_sig_verify_panic_maps_to_invalid_tx_without_poisoning_mutex() {
        let params = NetworkParams::for_network(Network::Devnet);
        let chain_lock = std::sync::Mutex::new(ChainState::new_in_memory(params));
        {
            let _guard = chain_lock.lock().unwrap();
            let err = ChainState::catch_sig_verify_panic(|| -> Result<(), ChainError> {
                panic!("synthetic verifier panic in <4-job path");
            })
            .expect_err("panic must be mapped to ChainError::InvalidTx");
            assert!(
                matches!(err, ChainError::InvalidTx(ref msg) if msg.contains("panicked")),
                "unexpected error variant: {err:?}"
            );
        }
        assert!(
            !chain_lock.is_poisoned(),
            "Mutex<ChainState> must remain unpoisoned after caught verifier panic"
        );

        // Also confirm the normal `< 4`-job signature verification path validates signed txs cleanly.
        let mut pow = RandomXEngine::new();
        let mut alice = Wallet::default();
        let alice_hash = alice.new_address().addr_hash().unwrap();
        let bob_hash = [0x66; 32];
        let mut chain = chain_lock.lock().unwrap();
        for _ in 0..4 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
        utxos.sort_by_key(|(op, _)| *op);
        let tx1 = alice
            .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 40_000_000, 100_000)
            .unwrap();
        let tx2 = alice
            .build_and_sign_tx(&[utxos[1].clone()], bob_hash, 40_000_000, 100_000)
            .unwrap();
        chain.add_to_mempool(tx1).unwrap();
        chain.add_to_mempool(tx2).unwrap();
        let (blk, _, _) = chain.mine_one_block(alice_hash, &mut pow).unwrap();
        assert_eq!(blk.transactions.len(), 3); // coinbase + 2 signed txs (< 4 jobs)
    }

    #[test]
    fn h2_snapshot_preflight_and_structural_checks_before_utxo_io() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        let mut alice = Wallet::default();
        let alice_hash = alice.new_address().addr_hash().unwrap();
        let bob_hash = [0x44; 32];

        for _ in 0..4 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }

        // Structural auth error (duplicate/unsorted auth or bad multisig structure) is caught
        // BEFORE UTXO lookup even when the referenced input does not exist on-chain!
        let bad_auth_tx = Transaction {
            coinbase_height: None,
            inputs: vec![
                OutPoint {
                    height: 999,
                    tx_index: 0,
                    out_index: 0,
                },
                OutPoint {
                    height: 999,
                    tx_index: 0,
                    out_index: 1,
                },
            ],
            outputs: vec![Output::new_v1(bob_hash, 10_000)],
            auth: vec![TxAuth::Multisig {
                threshold: 0,
                pubkeys: Vec::new(),
                sigs: Vec::new(),
            }],
        };
        let err = ChainState::check_tx_structural(&bad_auth_tx)
            .expect_err("malformed multisig auth must fail structurally");
        assert!(
            matches!(err, ChainError::InvalidTx(ref msg) if msg.contains("multisig")),
            "expected structural multisig error, got: {err:?}"
        );
        let pre_err = chain
            .preflight_mempool_tx(&bad_auth_tx)
            .expect_err("preflight must reject malformed auth before missing-UTXO lookup");
        assert!(
            matches!(pre_err, ChainError::InvalidTx(ref msg) if msg.contains("multisig")),
            "expected structural multisig error before UTXO miss, got: {pre_err:?}"
        );

        // Lock-free UtxoReadHandle snapshot works cleanly with preflight_mempool_tx_with_snapshot,
        // and stale snapshots (wrong tip_hash) seamlessly fall back to batched redb lookup.
        let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
        utxos.sort_by_key(|(op, _)| *op);
        let tx = alice
            .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 40_000_000, 100_000)
            .unwrap();
        assert_eq!(ChainState::check_tx_structural(&tx).unwrap(), tx.to_bytes().len());

        let handle = chain.utxo_read_handle();
        let snap = handle.resolve_utxos_snapshot(&tx.inputs).unwrap();
        assert_eq!(snap.tip_hash, chain.tip_hash());
        let pre = chain
            .preflight_mempool_tx_with_snapshot(&tx, Some(&snap))
            .unwrap();
        let MempoolTxPreflight::NeedsVerify {
            tip_hash: pre_tip,
            spent_utxos,
            check_multisig_curves,
        } = pre
        else {
            panic!("expected NeedsVerify");
        };
        assert_eq!(pre_tip, chain.tip_hash());
        assert_eq!(spent_utxos.len(), 1);
        let pv = ChainState::verify_preverified_tx_for_tip(
            &tx,
            pre_tip,
            spent_utxos.clone(),
            check_multisig_curves,
        )
        .unwrap();
        assert_eq!(pv.tip_hash(), Some(pre_tip));

        // Stale PreverifiedTx (wrong tip_hash) MUST fail with StalePreverified instead of doing
        // redb I/O or SQIsign under lock.
        let mut bad_tip = pre_tip;
        bad_tip[0] ^= 0xff;
        let stale_pv = pv.clone().with_tip_hash(bad_tip);
        assert!(matches!(
            chain.add_to_mempool_preverified(tx.clone(), Some(stale_pv)),
            Err(ChainError::StalePreverified)
        ));

        // PreverifiedTx with multisig_curves_checked=false on a non-conflict admission MUST
        // return StalePreverified rather than running multisig curve checks under lock.
        let unchecked_curves_pv =
            ChainState::verify_preverified_tx_for_tip(&tx, pre_tip, spent_utxos, false).unwrap();
        assert!(matches!(
            chain.add_to_mempool_preverified(tx.clone(), Some(unchecked_curves_pv)),
            Err(ChainError::StalePreverified)
        ));

        // Stale snapshot (mismatched tip_hash) still succeeds via fallback.
        let mut stale_snap = snap;
        stale_snap.tip_hash[0] ^= 0xff;
        stale_snap.utxos = vec![None];
        assert!(matches!(
            chain.preflight_mempool_tx_with_snapshot(&tx, Some(&stale_snap)),
            Ok(MempoolTxPreflight::NeedsVerify { .. })
        ));

        let (txid, fee) = chain.add_to_mempool_preverified(tx, Some(pv)).unwrap();
        assert_eq!(fee, 100_000);
        assert!(chain.mempool_contains(&txid));
    }

    #[test]
    fn m4_stale_dsproofs_cleared_on_ttl_eviction_and_rbf() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        let mut alice = Wallet::default();
        let alice_hash = alice.new_address().addr_hash().unwrap();
        let bob_hash = [0x44; 32];
        let carol_hash = [0x55; 32];
        let dave_hash = [0x66; 32];

        for _ in 0..5 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
        utxos.sort_by_key(|(op, _)| *op);

        // --- Case 1: TTL expiry cleans up DSProof so a subsequent tx spending the same UTXO is clean ---
        let tx1 = alice
            .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 40_000_000, 100_000)
            .unwrap();
        let tx1_id = tx1.txid();
        let tx1_conflict = alice
            .build_and_sign_tx(&[utxos[0].clone()], carol_hash, 40_000_000, 100_000)
            .unwrap();
        chain.add_to_mempool(tx1.clone()).unwrap();
        assert!(chain.add_to_mempool(tx1_conflict).is_err());
        assert!(chain.has_dsproof_for_tx(&tx1_id));
        assert_eq!(chain.dsproofs().len(), 1);

        chain.set_mempool_ttl(Duration::from_secs(0));
        assert_eq!(chain.prune_expired_mempool(), 1);
        chain.set_mempool_ttl(Duration::from_secs(DEFAULT_MEMPOOL_TTL_SECS));
        assert!(chain.dsproofs().is_empty());
        assert!(!chain.has_dsproof_for_tx(&tx1_id));
        assert!(chain.take_pending_dsproofs().is_empty());

        // New tx spending the same outpoint must NOT be flagged by the old expired DSProof,
        // AND a fresh conflict against it MUST generate a new DSProof!
        let tx2 = alice
            .build_and_sign_tx(&[utxos[0].clone()], dave_hash, 30_000_000, 100_000)
            .unwrap();
        let tx2_id = tx2.txid();
        chain.add_to_mempool(tx2).unwrap();
        assert!(!chain.has_dsproof_for_tx(&tx2_id));
        let tx2_conflict = alice
            .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 25_000_000, 100_000)
            .unwrap();
        assert!(chain.add_to_mempool(tx2_conflict).is_err());
        assert!(chain.has_dsproof_for_tx(&tx2_id));
        let active_proofs = chain.dsproofs();
        assert_eq!(active_proofs.len(), 1);
        assert_eq!(active_proofs[0].original_txid, tx2_id);

        // --- Case 2: Capacity eviction cleans up DSProof ---
        let tx2_size = tx2_id; // just keep tx2_id handy
        let _ = tx2_size;
        let high_fee_tx = alice
            .build_and_sign_tx(&[utxos[1].clone()], bob_hash, 40_000_000, 500_000)
            .unwrap();
        let high_size = high_fee_tx.to_bytes().len();
        // Cap mempool to fit only ONE transaction so high_fee_tx evicts tx2!
        chain.set_max_mempool_bytes(high_size + 32);
        chain.add_to_mempool(high_fee_tx).unwrap();
        assert!(!chain.mempool_contains(&tx2_id));
        assert!(
            chain.dsproofs().is_empty(),
            "capacity eviction must clear evicted tx's DSProof"
        );
        assert!(!chain.has_dsproof_for_tx(&tx2_id));
        chain.set_max_mempool_bytes(MAX_MEMPOOL_BYTES);

        // --- Case 3: Legitimate FSS-RBF replacement clears replaced tx's stale DSProof ---
        let orig = alice
            .build_and_sign_tx(&[utxos[2].clone()], bob_hash, 40_000_000, 100_000)
            .unwrap();
        let orig_id = orig.txid();
        let orig_conflict = alice
            .build_and_sign_tx(&[utxos[2].clone()], carol_hash, 40_000_000, 100_000)
            .unwrap();
        chain.add_to_mempool(orig.clone()).unwrap();
        assert!(chain.add_to_mempool(orig_conflict).is_err());
        assert!(chain.has_dsproof_for_tx(&orig_id));
        let _ = chain.take_pending_dsproofs();

        // Build a valid FSS-RBF fee bump preserving bob's 40_000_000 output and shrinking Alice's change.
        let bump_tx = alice
            .build_and_sign_tx(&[utxos[2].clone()], bob_hash, 40_000_000, 500_000)
            .unwrap();
        let bump_id = bump_tx.txid();
        let orig_change_addr = orig
            .outputs
            .iter()
            .find(|o| o.addr_hash != bob_hash)
            .expect("orig change output")
            .addr_hash;
        let orig_change_key = alice
            .keys
            .iter()
            .find(|k| k.addr_hash().unwrap() == orig_change_addr)
            .expect("alice owns orig change key");
        let shrink_digest = rbf_shrink_sighash(&orig_id, &bump_id);
        let chg_pk = orig_change_key.pubkey_bytes().unwrap();
        let chg_sk = orig_change_key.secret_key_bytes().unwrap();
        let shrink_sig = crate::crypto::sign_message(&chg_sk, &shrink_digest).unwrap();
        let shrink_proof = RbfShrinkProof {
            old_txid: orig_id,
            auth: TxAuth::single_sig(chg_pk, shrink_sig),
        };
        let bump = TxBump {
            tx: bump_tx,
            shrink_proofs: vec![shrink_proof],
        };
        let rbf_pre = chain.preflight_rbf_bump(&bump).unwrap();
        let RbfBumpPreflight::NeedsVerify {
            tip_hash: rbf_tip,
            spent_utxos: rbf_spent,
            check_multisig_curves: rbf_check_ms,
            shrink_checks,
        } = rbf_pre
        else {
            panic!("expected NeedsVerify for RBF bump");
        };
        assert_eq!(rbf_tip, chain.tip_hash());
        let pv_rbf = ChainState::verify_preverified_rbf_bump_for_tip(
            &bump,
            rbf_tip,
            rbf_spent,
            rbf_check_ms,
            shrink_checks,
        )
        .unwrap();
        // Stale PreverifiedRbfBump (wrong tip_hash) MUST fail with StalePreverified.
        let mut wrong_rbf_tip = rbf_tip;
        wrong_rbf_tip[0] ^= 0xAA;
        assert!(matches!(
            chain.add_rbf_bump_preverified(
                bump.clone(),
                Some(pv_rbf.clone().with_tip_hash(wrong_rbf_tip))
            ),
            Err(ChainError::StalePreverified)
        ));
        let (accepted_id, _, replaced) =
            chain.add_rbf_bump_preverified(bump, Some(pv_rbf)).unwrap();
        assert_eq!(accepted_id, bump_id);
        assert_eq!(replaced, vec![orig_id]);
        assert!(
            chain.dsproofs().is_empty(),
            "RBF replacement must clear replaced tx's stale DSProof"
        );
        assert!(!chain.has_dsproof_for_tx(&bump_id));

        // A NEW unauthorized conflict against bump_id MUST now be detected & recorded!
        let new_conflict = alice
            .build_and_sign_tx(&[utxos[2].clone()], dave_hash, 40_000_000, 200_000)
            .unwrap();
        assert!(chain.add_to_mempool(new_conflict).is_err());
        assert!(chain.has_dsproof_for_tx(&bump_id));
        let proofs = chain.dsproofs();
        assert_eq!(proofs.len(), 1);
        assert_eq!(proofs[0].original_txid, bump_id);
    }

    #[test]
    fn m6_mempool_summaries_pagination_and_matching_filter() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        let mut alice = Wallet::default();
        let alice_hash = alice.new_address().addr_hash().unwrap();
        let bob_hash = [0x44; 32];
        let carol_hash = [0x55; 32];
        let dave_hash = [0x66; 32];

        for _ in 0..5 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
        utxos.sort_by_key(|(op, _)| *op);

        let tx_low = alice
            .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 40_000_000, 100_000)
            .unwrap();
        let tx_mid = alice
            .build_and_sign_tx(&[utxos[1].clone()], carol_hash, 40_000_000, 300_000)
            .unwrap();
        let tx_high = alice
            .build_and_sign_tx(&[utxos[2].clone()], dave_hash, 40_000_000, 900_000)
            .unwrap();
        let id_low = tx_low.txid();
        let id_mid = tx_mid.txid();
        let id_high = tx_high.txid();

        chain.add_to_mempool(tx_low).unwrap();
        chain.add_to_mempool(tx_mid).unwrap();
        chain.add_to_mempool(tx_high).unwrap();

        let expected_bytes = chain.mempool_bytes();
        let (cnt, bytes, page1) = chain.mempool_summaries(0, 2);
        assert_eq!(cnt, 3);
        assert_eq!(bytes, expected_bytes);
        assert_eq!(page1.len(), 2);
        assert_eq!(page1[0].txid, id_high);
        assert_eq!(page1[0].fee, 900_000);
        assert_eq!(page1[1].txid, id_mid);
        assert_eq!(page1[1].fee, 300_000);

        let (cnt2, bytes2, page2) = chain.mempool_summaries(2, 2);
        assert_eq!((cnt2, bytes2), (3, expected_bytes));
        assert_eq!(page2.len(), 1);
        assert_eq!(page2[0].txid, id_low);

        // Out-of-bounds offset and limit=0 return empty page with exact totals.
        assert_eq!(chain.mempool_summaries(10, 5), (3, expected_bytes, vec![]));
        assert_eq!(chain.mempool_summaries(0, 0), (3, expected_bytes, vec![]));

        // mempool_entries_matching filters strictly to matching outputs or spent UTXOs.
        let mut wanted_carol = HashSet::new();
        wanted_carol.insert(carol_hash);
        let matched_carol = chain.mempool_entries_matching(&wanted_carol);
        assert_eq!(matched_carol.len(), 1);
        assert_eq!(matched_carol[0].tx.txid(), id_mid);

        let mut wanted_alice = HashSet::new();
        wanted_alice.insert(alice_hash);
        assert_eq!(chain.mempool_entries_matching(&wanted_alice).len(), 3);

        let mut wanted_none = HashSet::new();
        wanted_none.insert([0x99; 32]);
        assert!(chain.mempool_entries_matching(&wanted_none).is_empty());
    }

    #[test]
    fn l14_chain_enforces_min_prune_keep_and_exposes_seen_addrs_incomplete() {
        let dir = temp_dir("l14_min_prune");
        let params = NetworkParams::for_network(Network::Devnet);
        let mut pow = RandomXEngine::new();

        // Standard APIs must reject prune_keep_blocks < MIN_PRUNE_KEEP.
        assert!(matches!(
            ChainState::open_with_options(params, &dir, Some(MIN_PRUNE_KEEP - 1), &mut pow),
            Err(ChainError::InvalidConfig(_))
        ));
        assert!(matches!(
            ChainState::open_with_config(
                params,
                &dir,
                ChainConfig {
                    prune_keep_blocks: Some(10),
                    txindex: false,
                },
                &mut pow,
            ),
            Err(ChainError::InvalidConfig(_))
        ));

        // Exactly MIN_PRUNE_KEEP succeeds and starts with complete seen_addrs.
        let chain =
            ChainState::open_with_options(params, &dir, Some(MIN_PRUNE_KEEP), &mut pow).unwrap();
        assert!(!chain.seen_addrs_incomplete());
        assert_eq!(chain.seen_addrs_pruned_below(), 0);
        drop(chain);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn l16_zero_alloc_encoded_len_exact_and_cheap_reject_before_size() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        let mut alice = Wallet::default();
        let alice_hash = alice.new_address().addr_hash().unwrap();
        let bob_hash = [0x44; 32];

        let (b1, _, _) = chain.mine_one_block(alice_hash, &mut pow).unwrap();
        assert_eq!(ChainState::block_encoded_len(&b1), b1.to_bytes().len());
        assert_eq!(
            ChainState::tx_encoded_len(&b1.transactions[0]),
            b1.transactions[0].to_bytes().len()
        );
        for _ in 0..2 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
        utxos.sort_by_key(|(op, _)| *op);
        let tx = alice
            .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 40_000_000, 100_000)
            .unwrap();
        assert_eq!(ChainState::tx_encoded_len(&tx), tx.to_bytes().len());
        chain.add_to_mempool(tx).unwrap();
        let (b4, _, _) = chain.mine_one_block(alice_hash, &mut pow).unwrap();
        assert_eq!(ChainState::block_encoded_len(&b4), b4.to_bytes().len());

        // Oversized block with an UNKNOWN parent must return UnknownParent (cheap header check),
        // NOT BlockTooLarge, proving size check runs after cheap header/parent rejections.
        let big_outputs = vec![Output::new_v1([0x22; 32], 100_000); 1_024];
        let dummy = Transaction {
            coinbase_height: None,
            inputs: vec![OutPoint {
                height: 1,
                tx_index: 0,
                out_index: 0,
            }],
            outputs: big_outputs,
            auth: vec![],
        };
        let mut txs = vec![Transaction::new_coinbase(5, alice_hash, BLOCK_REWARD)];
        for _ in 0..30 {
            txs.push(dummy.clone());
        }
        let mut unknown_parent_hdr = chain.build_block_template(alice_hash).0.header;
        unknown_parent_hdr.prev_hash = [0xFE; 32];
        let oversized_orphan = Block {
            header: unknown_parent_hdr,
            transactions: txs.clone(),
        };
        assert!(ChainState::block_encoded_len(&oversized_orphan) > MAX_BLOCK_SIZE);
        assert!(matches!(
            chain.prepare_block_pow(&oversized_orphan),
            Err(ChainError::UnknownParent)
        ));
        assert!(matches!(
            chain.add_block(oversized_orphan, &mut pow),
            Err(ChainError::UnknownParent)
        ));

        // Oversized block building on the active tip fails with BlockTooLarge in both methods.
        let oversized_tip = Block {
            header: chain.build_block_template(alice_hash).0.header,
            transactions: txs,
        };
        assert!(matches!(
            chain.prepare_block_pow(&oversized_tip),
            Err(ChainError::BlockTooLarge(_))
        ));
        assert!(matches!(
            chain.add_block(oversized_tip, &mut pow),
            Err(ChainError::BlockTooLarge(_))
        ));
    }

    #[test]
    fn l17_rejected_nonstandard_lru_resists_fifo_eviction_cycling() {
        // Direct BoundedLruSet test: touching a hot entry prevents newer cold entries from evicting it.
        let mut lru = BoundedLruSet::new(4);
        let hot = [0xAA; 32];
        lru.insert(hot);
        for i in 1u8..=4 {
            assert!(lru.contains_and_touch(&hot));
            lru.insert([i; 32]);
        }
        assert_eq!(lru.len(), 4);
        assert!(
            lru.contains_and_touch(&hot),
            "touched hot key must survive beyond capacity insertions"
        );
        // Flood many more cold keys while touching `hot` periodically.
        for i in 5u8..=40 {
            if i % 3 == 0 {
                assert!(lru.contains_and_touch(&hot));
            }
            lru.insert([i; 32]);
        }
        assert!(lru.len() <= 4);
        assert!(lru.contains_and_touch(&hot));

        // ChainState integration: hot multisig addr_hash survives flooding > capacity cold entries.
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let hot_addr = [0x77; 32];
        let hot_utxo = vec![Utxo {
            txid: [0x11; 32],
            output: Output::new_v2(hot_addr, 100_000),
            is_coinbase: false,
        }];
        chain.record_rejected_nonstandard(
            [0x01; 32],
            &format!(
                "non-standard tx: invalid SQIsign curve in cosigner pubkey #1 for {}",
                hex::encode(hot_addr)
            ),
        );
        for i in 0..(MAX_REJECTED_NONSTANDARD_MULTISIG_ADDRS + 256) {
            if i % 512 == 0 {
                assert!(chain.has_cached_nonstandard_multisig(&hot_utxo));
            }
            let mut cold_addr = [0u8; 32];
            cold_addr[..8].copy_from_slice(&(i as u64).to_le_bytes());
            cold_addr[31] = 0xEE;
            chain.record_rejected_nonstandard(
                cold_addr,
                &format!(
                    "non-standard tx: invalid SQIsign curve in cosigner pubkey #1 for {}",
                    hex::encode(cold_addr)
                ),
            );
        }
        assert!(
            chain.has_cached_nonstandard_multisig(&hot_utxo),
            "frequently replayed invalid multisig addr must not be cycled out by FIFO flooding"
        );
    }

    #[test]
    fn h2_preverified_dsproof_and_conflict_paths_reject_stale_tip() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        let mut alice = Wallet::default();
        let alice_hash = alice.new_address().addr_hash().unwrap();
        let bob_hash = [0x44; 32];
        let carol_hash = [0x55; 32];

        for _ in 0..4 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
        utxos.sort_by_key(|(op, _)| *op);

        let orig = alice
            .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 40_000_000, 100_000)
            .unwrap();
        let orig_id = orig.txid();
        let conflict = alice
            .build_and_sign_tx(&[utxos[0].clone()], carol_hash, 40_000_000, 100_000)
            .unwrap();
        chain.add_to_mempool(orig).unwrap();

        // 1. Preverified DSProof submission: stale tip -> StalePreverified; matching tip -> Ok(true).
        let proof = DoubleSpendProof {
            outpoint: utxos[0].0,
            original_txid: orig_id,
            conflicting_tx: conflict.clone(),
        };
        let handle = chain.read_handle();
        let snap = handle.resolve_utxos_snapshot(&conflict.inputs).unwrap();
        let (tip_hash, spent) = chain
            .preflight_dsproof_with_tip(&proof, Some(&snap))
            .unwrap()
            .expect("expected Some((tip_hash, spent))");
        assert_eq!(tip_hash, chain.tip_hash());
        let pv = ChainState::verify_preverified_tx_for_tip(&conflict, tip_hash, spent, false)
            .unwrap();

        let mut wrong_tip = tip_hash;
        wrong_tip[0] ^= 0x55;
        assert!(matches!(
            chain.add_dsproof_preverified(proof.clone(), Some(pv.clone().with_tip_hash(wrong_tip))),
            Err(ChainError::StalePreverified)
        ));
        assert!(chain.dsproofs().is_empty());

        assert!(chain.add_dsproof_preverified(proof, Some(pv)).unwrap());
        assert!(chain.has_dsproof_for_tx(&orig_id));

        // 2. Conflict path on add_to_mempool_preverified: stale tip -> StalePreverified.
        let orig2 = alice
            .build_and_sign_tx(&[utxos[1].clone()], bob_hash, 40_000_000, 100_000)
            .unwrap();
        let orig2_id = orig2.txid();
        let conflict2 = alice
            .build_and_sign_tx(&[utxos[1].clone()], carol_hash, 40_000_000, 100_000)
            .unwrap();
        chain.add_to_mempool(orig2).unwrap();

        let snap2 = handle.resolve_utxos_snapshot(&conflict2.inputs).unwrap();
        let MempoolTxPreflight::NeedsVerify {
            tip_hash: tip2,
            spent_utxos: spent2,
            check_multisig_curves: ms2,
        } = chain
            .preflight_mempool_tx_with_snapshot(&conflict2, Some(&snap2))
            .unwrap()
        else {
            panic!("expected NeedsVerify for conflict2");
        };
        let pv2 = ChainState::verify_preverified_tx_for_tip(&conflict2, tip2, spent2, ms2).unwrap();
        assert!(matches!(
            chain.add_to_mempool_preverified(
                conflict2.clone(),
                Some(pv2.clone().with_tip_hash(wrong_tip))
            ),
            Err(ChainError::StalePreverified)
        ));
        assert!(!chain.has_dsproof_for_tx(&orig2_id));

        let res = chain.add_to_mempool_preverified(conflict2, Some(pv2));
        assert!(matches!(res, Err(ChainError::InvalidTx(ref m)) if m.contains("double-spend")));
        assert!(chain.has_dsproof_for_tx(&orig2_id));
    }

    #[test]
    fn m6_chain_read_handle_blocks_prevouts_and_paged_mempool_history() {
        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();
        let mut alice = Wallet::default();
        let alice_hash = alice.new_address().addr_hash().unwrap();
        let bob_hash = [0x44; 32];
        let carol_hash = [0x55; 32];
        let dave_hash = [0x66; 32];

        for _ in 0..5 {
            chain.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
        utxos.sort_by_key(|(op, _)| *op);

        // Confirm a spend tx in block 6 so block 6 has BlockUndo prevouts.
        let confirmed_tx = alice
            .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 40_000_000, 100_000)
            .unwrap();
        chain.add_to_mempool(confirmed_tx).unwrap();
        let (b6, h6, _) = chain.mine_one_block(alice_hash, &mut pow).unwrap();
        assert_eq!(h6, 6);

        // Lock-free ChainReadHandle resolves tip metadata and blocks + prevouts without locking ChainState.
        let handle = chain.read_handle();
        let tip_snap = handle.tip_snapshot().unwrap();
        assert_eq!(tip_snap.tip_height, 6);
        assert_eq!(tip_snap.tip_hash, chain.tip_hash());
        assert_eq!(tip_snap.pruned_below_height, 0);
        assert_eq!(handle.tip_hash().unwrap(), chain.tip_hash());
        assert_eq!(handle.pruned_below_height().unwrap(), 0);

        let (batch_tip, batch) = handle.read_blocks_with_prevouts_batch(4, 6).unwrap();
        assert_eq!(batch_tip, chain.tip_hash());
        assert_eq!(batch.len(), 3);
        assert_eq!(batch[0].0, 6);
        assert_eq!(batch[1].0, 5);
        assert_eq!(batch[2].0, 4);
        assert_eq!(batch[0].1, b6);
        assert_eq!(batch[0].2, chain.resolve_block_prevouts(&b6));
        assert!(batch[1].2.is_empty());

        // Add 3 mempool txs touching alice_hash and verify mempool_address_history_page pagination.
        let tx_a = alice
            .build_and_sign_tx(&[utxos[1].clone()], bob_hash, 30_000_000, 100_000)
            .unwrap();
        let tx_b = alice
            .build_and_sign_tx(&[utxos[2].clone()], carol_hash, 30_000_000, 150_000)
            .unwrap();
        let tx_c = alice
            .build_and_sign_tx(&[utxos[3].clone()], dave_hash, 30_000_000, 200_000)
            .unwrap();
        let mut expected_ids = [tx_a.txid(), tx_b.txid(), tx_c.txid()];
        expected_ids.sort_unstable();
        chain.add_to_mempool(tx_a).unwrap();
        chain.add_to_mempool(tx_b).unwrap();
        chain.add_to_mempool(tx_c).unwrap();

        let mut wanted = HashSet::new();
        wanted.insert(alice_hash);

        let (total1, page1) = chain.mempool_address_history_page(&wanted, 0, 2);
        assert_eq!(total1, 3);
        assert_eq!(page1.len(), 2);
        assert_eq!(page1[0].tx.txid(), expected_ids[0]);
        assert_eq!(page1[1].tx.txid(), expected_ids[1]);

        let (total2, page2) = chain.mempool_address_history_page(&wanted, 2, 2);
        assert_eq!(total2, 3);
        assert_eq!(page2.len(), 1);
        assert_eq!(page2[0].tx.txid(), expected_ids[2]);

        let (total3, page3) = chain.mempool_address_history_page(&wanted, 5, 2);
        assert_eq!(total3, 3);
        assert!(page3.is_empty());

        let (total4, page4) = chain.mempool_address_history_page(&wanted, 0, 0);
        assert_eq!(total4, 3);
        assert!(page4.is_empty());
    }
}

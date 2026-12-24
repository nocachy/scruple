use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use redb::{
    backends::InMemoryBackend, Database, ReadableTable, ReadableTableMetadata, TableDefinition,
};
use thiserror::Error;

use crate::codec::Decoder;
use crate::crypto::Hash32;
use crate::pow::U256;
use crate::types::{Block, BlockHeader, OutPoint, Output, Utxo};

const SCHEMA_VERSION: u32 = 1;

const META_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
const HEADERS_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("headers");
const ACTIVE_HEIGHT_TABLE: TableDefinition<u64, &[u8; 32]> = TableDefinition::new("active_height");
const BEST_HEADER_HEIGHT_TABLE: TableDefinition<u64, &[u8; 32]> =
    TableDefinition::new("best_header_height");
const BLOCKS_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("blocks");
const UTXOS_TABLE: TableDefinition<&[u8; 16], &[u8]> = TableDefinition::new("utxos");
const ADDR_UTXOS_TABLE: TableDefinition<&[u8; 48], ()> = TableDefinition::new("addr_utxos");
const UNDO_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("undo");
const TX_INDEX_TABLE: TableDefinition<&[u8; 32], &[u8; 12]> = TableDefinition::new("tx_index");
const INVALID_HEADERS_TABLE: TableDefinition<&[u8; 32], u8> =
    TableDefinition::new("invalid_headers");
/// Compact monotonic index of every 32-byte output `addr_hash` ever confirmed on-chain
/// (32 B/key, survives UTXO spends and pruning so BIP-44 gap-limit recovery never stops early).
const SEEN_ADDRS_TABLE: TableDefinition<&[u8; 32], u8> = TableDefinition::new("seen_addrs");

const META_SCHEMA_VERSION: &str = "schema_version";
const META_GENESIS_HASH: &str = "genesis_hash";
const META_TIP_HASH: &str = "tip_hash";
const META_TIP_HEIGHT: &str = "tip_height";
const META_BEST_HEADER_HASH: &str = "best_header_hash";
const META_BEST_HEADER_HEIGHT: &str = "best_header_height";
const META_PRUNED_BELOW_HEIGHT: &str = "pruned_below_height";
const META_TXINDEX_TIP_HASH: &str = "txindex_tip_hash";
const META_SEEN_ADDRS_TIP_HASH: &str = "seen_addrs_tip_hash";
const META_SEEN_ADDRS_PRUNED_BELOW: &str = "seen_addrs_pruned_below";

/// Minimum number of recent full blocks a pruned node must retain so normal reorgs remain possible.
pub const MIN_PRUNE_KEEP: u64 = 288;

/// Bitflags stored on each header entry in `HEADERS_TABLE`.
pub const FLAG_HAS_BODY: u8 = 0x01;
pub const FLAG_BODY_VALIDATED: u8 = 0x02;
pub const FLAG_BODY_PRUNED: u8 = 0x04;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("redb database error: {0}")]
    Database(Box<redb::DatabaseError>),
    #[error("redb transaction error: {0}")]
    Transaction(Box<redb::TransactionError>),
    #[error("redb table error: {0}")]
    Table(Box<redb::TableError>),
    #[error("redb storage error: {0}")]
    Storage(Box<redb::StorageError>),
    #[error("redb commit error: {0}")]
    Commit(Box<redb::CommitError>),
    #[error("corrupt storage record: {0}")]
    Corrupt(String),
    #[error("genesis hash mismatch: database has {found}, expected {expected}")]
    GenesisMismatch { expected: String, found: String },
    #[error("unsupported storage schema version: found {found}, supported {supported}")]
    UnsupportedSchemaVersion { found: u32, supported: u32 },
    #[error("prune_keep_blocks ({keep}) is below minimum safe retention ({min} blocks)")]
    InvalidPruneKeep { keep: u64, min: u64 },
}

impl From<redb::DatabaseError> for StorageError {
    fn from(err: redb::DatabaseError) -> Self {
        Self::Database(Box::new(err))
    }
}

impl From<redb::TransactionError> for StorageError {
    fn from(err: redb::TransactionError) -> Self {
        Self::Transaction(Box::new(err))
    }
}

impl From<redb::TableError> for StorageError {
    fn from(err: redb::TableError) -> Self {
        Self::Table(Box::new(err))
    }
}

impl From<redb::StorageError> for StorageError {
    fn from(err: redb::StorageError) -> Self {
        Self::Storage(Box::new(err))
    }
}

impl From<redb::CommitError> for StorageError {
    fn from(err: redb::CommitError) -> Self {
        Self::Commit(Box::new(err))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainMeta {
    pub genesis_hash: Hash32,
    pub tip_hash: Hash32,
    pub tip_height: u64,
    pub best_header_hash: Hash32,
    pub best_header_height: u64,
    pub pruned_below_height: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredHeaderEntry {
    pub height: u64,
    pub hash: Hash32,
    pub cum_work: U256,
    pub header: BlockHeader,
    pub flags: u8,
}

impl StoredHeaderEntry {
    pub fn has_body(&self) -> bool {
        (self.flags & FLAG_HAS_BODY) != 0
    }

    pub fn is_body_validated(&self) -> bool {
        (self.flags & FLAG_BODY_VALIDATED) != 0
    }

    pub fn is_pruned(&self) -> bool {
        (self.flags & FLAG_BODY_PRUNED) != 0
    }
}

/// Per-block UTXO undo log enabling O(reorg_depth) rollbacks without replaying from genesis.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockUndo {
    /// OutPoints created by this block (removed from UTXO set when rolling back).
    pub created: Vec<OutPoint>,
    /// `(OutPoint, Utxo)` pairs spent by this block (restored to UTXO set when rolling back).
    pub spent: Vec<(OutPoint, Utxo)>,
}

/// Atomic active-chain update applied inside a single `redb::WriteTransaction`.
/// Atomic `TX_INDEX_TABLE` delta: `(removed_txids, added_tx_locations)`.
pub type TxIndexUpdate = (Vec<Hash32>, Vec<(Hash32, u64, u32)>);

/// Atomic best-header pointer update:
/// `(old_best_header_height, height_updates, new_best_header_hash, new_best_header_height)`.
pub type BestHeaderUpdate = (u64, Vec<(u64, Hash32)>, Hash32, u64);

/// Entry returned by [`ChainStore::headers_range`]:
/// `(height, header, optional_tx_count, optional_block_bytes)`.
pub type HeaderRangeEntry = (u64, BlockHeader, Option<usize>, Option<usize>);

#[derive(Debug, Clone)]
pub struct ActiveChainUpdate {
    pub old_tip_height: u64,
    pub new_tip_hash: Hash32,
    pub new_tip_height: u64,
    pub active_height_updates: Vec<(u64, Hash32)>,
    pub undo_entries: Vec<(Hash32, BlockUndo)>,
    pub utxos_removed: Vec<OutPoint>,
    pub utxos_added: Vec<(OutPoint, Utxo)>,
    /// Optional atomic `TX_INDEX_TABLE` update: `Some((removed_txids, added_tx_locations))` when
    /// `--txindex` is active (removals are applied strictly before insertions so a tx moved by a
    /// reorg lands at its new location), or `None` when disabled (marks any prior txindex stale).
    pub txindex_update: Option<TxIndexUpdate>,
    /// Side-branch block hashes newly body-validated during a reorg whose `HEADERS_TABLE` flags
    /// must be atomically upgraded to `FLAG_HAS_BODY | FLAG_BODY_VALIDATED`.
    pub validated_side_hashes: Vec<Hash32>,
}

/// Atomic block commit descriptor (handles both side-branch blocks and active-tip extensions/reorgs).
pub struct BlockCommit<'a> {
    pub hash: Hash32,
    pub entry: StoredHeaderEntry,
    pub raw_block: &'a [u8],
    /// `(old_best_header_height, height_updates, new_best_header_hash, new_best_header_height)`
    pub best_header_update: Option<BestHeaderUpdate>,
    pub active_update: Option<ActiveChainUpdate>,
    pub prune_keep_blocks: Option<u64>,
}

/// Pure-Rust ACID key-value chain storage backed by `redb`.
/// Works identically on disk (`open_file`) and in memory (`open_in_memory`).
pub struct ChainStore {
    db: Arc<Database>,
}

/// Lightweight, cloneable read-only handle into the underlying `redb::Database` so callers
/// (such as P2P and RPC workers) can perform consistent MVCC read-only snapshots (UTXOs, tip
/// metadata, and blocks + undo prevouts) completely outside the global `ChainState` lock.
#[derive(Clone)]
pub struct ChainReadHandle {
    db: Arc<Database>,
}

/// Backwards-compatible alias for [`ChainReadHandle`].
pub type UtxoReadHandle = ChainReadHandle;

/// Single active-chain block paired with its resolved spent prevouts, returned by
/// [`ChainReadHandle::read_blocks_with_prevouts_batch`].
pub type BlockWithPrevouts = (u64, Block, HashMap<OutPoint, Output>);

/// Consistent tip & pruning metadata captured inside a single lock-free `redb` read transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainTipSnapshot {
    pub tip_height: u64,
    pub tip_hash: Hash32,
    pub pruned_below_height: u64,
}

/// Consistent MVCC UTXO snapshot captured outside the `ChainState` lock alongside the active
/// `tip_hash` and `tip_height` from the exact same `redb::ReadTransaction`.
#[derive(Debug, Clone)]
pub struct UtxoSnapshot {
    pub tip_hash: Hash32,
    pub tip_height: u64,
    pub utxos: Vec<Option<Utxo>>,
}

impl ChainReadHandle {
    /// Read `(tip_height, tip_hash, pruned_below_height)` in a single lock-free `redb` read txn.
    pub fn tip_snapshot(&self) -> Result<ChainTipSnapshot, StorageError> {
        let r = self.db.begin_read()?;
        let meta_tbl = r.open_table(META_TABLE)?;
        let tip_hash = decode_hash32(
            meta_tbl
                .get(META_TIP_HASH)?
                .ok_or_else(|| StorageError::Corrupt("missing tip_hash".into()))?
                .value(),
            META_TIP_HASH,
        )?;
        let tip_height = decode_u64(
            meta_tbl
                .get(META_TIP_HEIGHT)?
                .ok_or_else(|| StorageError::Corrupt("missing tip_height".into()))?
                .value(),
            META_TIP_HEIGHT,
        )?;
        let pruned_below_height = match meta_tbl.get(META_PRUNED_BELOW_HEIGHT)? {
            Some(g) => decode_u64(g.value(), META_PRUNED_BELOW_HEIGHT)?,
            None => 0,
        };
        Ok(ChainTipSnapshot {
            tip_height,
            tip_hash,
            pruned_below_height,
        })
    }

    /// Read the active `tip_hash` in a single lock-free `redb` read transaction.
    pub fn tip_hash(&self) -> Result<Hash32, StorageError> {
        let r = self.db.begin_read()?;
        let meta_tbl = r.open_table(META_TABLE)?;
        decode_hash32(
            meta_tbl
                .get(META_TIP_HASH)?
                .ok_or_else(|| StorageError::Corrupt("missing tip_hash".into()))?
                .value(),
            META_TIP_HASH,
        )
    }

    /// Read `pruned_below_height` in a single lock-free `redb` read transaction.
    pub fn pruned_below_height(&self) -> Result<u64, StorageError> {
        let r = self.db.begin_read()?;
        let meta_tbl = r.open_table(META_TABLE)?;
        match meta_tbl.get(META_PRUNED_BELOW_HEIGHT)? {
            Some(g) => decode_u64(g.value(), META_PRUNED_BELOW_HEIGHT),
            None => Ok(0),
        }
    }

    /// Resolve `ops` alongside `(tip_hash, tip_height)` inside ONE consistent `redb` read
    /// transaction (zero `ChainState` lock held). Short-circuits on the first missing UTXO
    /// (padding remaining entries with `None`) to avoid wasted B-tree lookups on invalid inputs.
    pub fn resolve_utxos_snapshot(&self, ops: &[OutPoint]) -> Result<UtxoSnapshot, StorageError> {
        let r = self.db.begin_read()?;
        let meta_tbl = r.open_table(META_TABLE)?;
        let tip_hash = decode_hash32(
            meta_tbl
                .get(META_TIP_HASH)?
                .ok_or_else(|| StorageError::Corrupt("missing tip_hash".into()))?
                .value(),
            META_TIP_HASH,
        )?;
        let tip_height = decode_u64(
            meta_tbl
                .get(META_TIP_HEIGHT)?
                .ok_or_else(|| StorageError::Corrupt("missing tip_height".into()))?
                .value(),
            META_TIP_HEIGHT,
        )?;
        if ops.is_empty() {
            return Ok(UtxoSnapshot {
                tip_hash,
                tip_height,
                utxos: Vec::new(),
            });
        }
        let tbl = r.open_table(UTXOS_TABLE)?;
        let mut utxos = Vec::with_capacity(ops.len());
        for op in ops {
            let key = encode_outpoint_key(op);
            match tbl.get(&key)? {
                Some(guard) => utxos.push(Some(decode_utxo(guard.value())?)),
                None => {
                    utxos.resize(ops.len(), None);
                    break;
                }
            }
        }
        Ok(UtxoSnapshot {
            tip_hash,
            tip_height,
            utxos,
        })
    }

    /// Read active-chain blocks across `low_height..=high_height` (ordered newest-to-oldest)
    /// together with each multi-tx block's resolved spent prevouts (from `UNDO_TABLE` with
    /// `ACTIVE_HEIGHT_TABLE`/`BLOCKS_TABLE` fallback), completely outside the `ChainState` lock
    /// inside a single MVCC `redb::ReadTransaction`.
    /// Returns `(snapshot_tip_hash, blocks_with_prevouts)`.
    pub fn read_blocks_with_prevouts_batch(
        &self,
        low_height: u64,
        high_height: u64,
    ) -> Result<(Hash32, Vec<BlockWithPrevouts>), StorageError> {
        let r = self.db.begin_read()?;
        let meta_tbl = r.open_table(META_TABLE)?;
        let tip_hash = decode_hash32(
            meta_tbl
                .get(META_TIP_HASH)?
                .ok_or_else(|| StorageError::Corrupt("missing tip_hash".into()))?
                .value(),
            META_TIP_HASH,
        )?;
        if low_height > high_height {
            return Ok((tip_hash, Vec::new()));
        }

        let active_tbl = r.open_table(ACTIVE_HEIGHT_TABLE)?;
        let blk_tbl = r.open_table(BLOCKS_TABLE)?;
        let undo_tbl = r.open_table(UNDO_TABLE)?;

        let cap = high_height
            .saturating_sub(low_height)
            .saturating_add(1)
            .min(256) as usize;
        let mut out: Vec<BlockWithPrevouts> = Vec::with_capacity(cap);
        let mut ancestor_blocks: HashMap<u64, Option<Block>> = HashMap::new();

        for height in (low_height..=high_height).rev() {
            let Some(hash_guard) = active_tbl.get(height)? else {
                continue;
            };
            let hash = *hash_guard.value();
            let Some(raw_guard) = blk_tbl.get(&hash)? else {
                continue;
            };
            let block = Block::from_bytes(raw_guard.value()).map_err(|e| {
                StorageError::Corrupt(format!("block decode at height {height}: {e}"))
            })?;

            let mut prevouts = HashMap::new();
            if block.transactions.len() > 1 {
                if let Some(undo_guard) = undo_tbl.get(&hash)? {
                    let undo = decode_undo(undo_guard.value())?;
                    prevouts.reserve(undo.spent.len());
                    for (op, utxo) in undo.spent {
                        prevouts.insert(op, utxo.output);
                    }
                }
                for tx in &block.transactions {
                    if tx.is_coinbase() {
                        continue;
                    }
                    for op in &tx.inputs {
                        if prevouts.contains_key(op) {
                            continue;
                        }
                        let anc_blk = match ancestor_blocks.entry(op.height) {
                            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                            std::collections::hash_map::Entry::Vacant(e) => {
                                let loaded = if let Some(ah) = active_tbl.get(op.height)? {
                                    if let Some(raw) = blk_tbl.get(ah.value())? {
                                        Block::from_bytes(raw.value()).ok()
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                };
                                e.insert(loaded)
                            }
                        };
                        if let Some(prev_blk) = anc_blk.as_ref() {
                            if let Some(prev_tx) = prev_blk.transactions.get(op.tx_index as usize) {
                                if let Some(prev_out) =
                                    prev_tx.outputs.get(op.out_index as usize)
                                {
                                    prevouts.insert(*op, prev_out.clone());
                                }
                            }
                        }
                    }
                }
            }

            out.push((height, block, prevouts));
        }

        Ok((tip_hash, out))
    }
}

impl ChainStore {
    /// Test-only helper to delete a block body from `BLOCKS_TABLE` (simulating DB corruption
    /// while leaving headers/undo intact) for `SEC-16` / `SEC-29` fail-closed tests.
    #[cfg(test)]
    pub(crate) fn test_delete_block_body(&self, hash: &Hash32) {
        let w = self.db.begin_write().unwrap();
        {
            let mut blk_tbl = w.open_table(BLOCKS_TABLE).unwrap();
            blk_tbl.remove(hash).unwrap();
        }
        w.commit().unwrap();
    }

    /// Open or create a persistent `redb` database file on disk.
    pub fn open_file(path: &Path) -> Result<Self, StorageError> {
        let db = Arc::new(Database::create(path)?);
        let store = Self { db };
        store.create_tables()?;
        Ok(store)
    }

    /// Create an ephemeral in-memory `redb` database (same B-tree & transaction semantics as disk).
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let db = Arc::new(Database::builder().create_with_backend(InMemoryBackend::new())?);
        let store = Self { db };
        store.create_tables()?;
        Ok(store)
    }

    /// Clone a lightweight read-only handle into the underlying `redb::Database` for lock-free
    /// MVCC snapshot reads (UTXOs, tip metadata, blocks + prevouts) outside the `ChainState` mutex.
    pub fn read_handle(&self) -> ChainReadHandle {
        ChainReadHandle {
            db: Arc::clone(&self.db),
        }
    }

    /// Backwards-compatible alias for [`Self::read_handle`].
    pub fn utxo_read_handle(&self) -> UtxoReadHandle {
        self.read_handle()
    }

    fn create_tables(&self) -> Result<(), StorageError> {
        let w = self.db.begin_write()?;
        {
            let _ = w.open_table(META_TABLE)?;
            let _ = w.open_table(HEADERS_TABLE)?;
            let _ = w.open_table(ACTIVE_HEIGHT_TABLE)?;
            let _ = w.open_table(BEST_HEADER_HEIGHT_TABLE)?;
            let _ = w.open_table(BLOCKS_TABLE)?;
            let _ = w.open_table(UTXOS_TABLE)?;
            let _ = w.open_table(ADDR_UTXOS_TABLE)?;
            let _ = w.open_table(UNDO_TABLE)?;
            let _ = w.open_table(TX_INDEX_TABLE)?;
            let _ = w.open_table(INVALID_HEADERS_TABLE)?;
            let _ = w.open_table(SEEN_ADDRS_TABLE)?;
        }
        w.commit()?;
        Ok(())
    }

    /// Ensure genesis is initialized or validate that the existing DB matches `genesis_block`
    /// and a supported `SCHEMA_VERSION`.
    /// Returns the loaded `ChainMeta` in O(1) without replaying historical blocks.
    pub fn ensure_initialized(&self, genesis_block: &Block) -> Result<ChainMeta, StorageError> {
        let expected_hash = genesis_block.header.block_hash();
        let raw_genesis = genesis_block.to_bytes();

        // Fast read check first.
        {
            let r = self.db.begin_read()?;
            let meta_tbl = r.open_table(META_TABLE)?;
            if let Some(ver_guard) = meta_tbl.get(META_SCHEMA_VERSION)? {
                let found_ver = decode_u32(ver_guard.value(), META_SCHEMA_VERSION)?;
                if found_ver != SCHEMA_VERSION {
                    return Err(StorageError::UnsupportedSchemaVersion {
                        found: found_ver,
                        supported: SCHEMA_VERSION,
                    });
                }
            } else if meta_tbl.get(META_GENESIS_HASH)?.is_some() {
                return Err(StorageError::Corrupt(
                    "missing schema_version in initialized database".into(),
                ));
            }
            if let Some(stored) = meta_tbl.get(META_GENESIS_HASH)? {
                let stored_hash = decode_hash32(stored.value(), META_GENESIS_HASH)?;
                if stored_hash != expected_hash {
                    return Err(StorageError::GenesisMismatch {
                        expected: hex::encode(expected_hash),
                        found: hex::encode(stored_hash),
                    });
                }
                let active_tbl = r.open_table(ACTIVE_HEIGHT_TABLE)?;
                match active_tbl.get(0u64)? {
                    Some(g) if *g.value() == expected_hash => {}
                    _ => {
                        return Err(StorageError::Corrupt(
                            "height-0 active hash missing or does not match genesis".into(),
                        ));
                    }
                }
                let hdr_tbl = r.open_table(HEADERS_TABLE)?;
                match hdr_tbl.get(&expected_hash)? {
                    Some(g) => {
                        let entry = decode_header_entry(expected_hash, g.value())?;
                        if entry.height != 0 || entry.header != genesis_block.header {
                            return Err(StorageError::Corrupt(
                                "stored genesis header entry does not match expected genesis"
                                    .into(),
                            ));
                        }
                    }
                    None => {
                        return Err(StorageError::Corrupt(
                            "missing stored genesis header entry".into(),
                        ));
                    }
                }
                let blk_tbl = r.open_table(BLOCKS_TABLE)?;
                match blk_tbl.get(&expected_hash)? {
                    Some(raw_guard) if raw_guard.value() == raw_genesis.as_slice() => {}
                    Some(_) => {
                        return Err(StorageError::Corrupt(
                            "stored height-0 genesis block bytes do not match expected genesis"
                                .into(),
                        ));
                    }
                    None => {
                        return Err(StorageError::Corrupt(
                            "missing stored height-0 genesis block body".into(),
                        ));
                    }
                }
                return read_meta_from_table(&meta_tbl);
            }
        }

        // Fresh database: atomically seed genesis block, header, height indexes, and metadata.
        let entry = StoredHeaderEntry {
            height: 0,
            hash: expected_hash,
            cum_work: U256::ONE,
            header: genesis_block.header.clone(),
            flags: FLAG_HAS_BODY | FLAG_BODY_VALIDATED,
        };
        let encoded_entry = encode_header_entry(&entry);
        let empty_undo = encode_undo(&BlockUndo::default());

        let w = self.db.begin_write()?;
        {
            let mut meta_tbl = w.open_table(META_TABLE)?;
            let mut hdr_tbl = w.open_table(HEADERS_TABLE)?;
            let mut active_tbl = w.open_table(ACTIVE_HEIGHT_TABLE)?;
            let mut best_hdr_tbl = w.open_table(BEST_HEADER_HEIGHT_TABLE)?;
            let mut blk_tbl = w.open_table(BLOCKS_TABLE)?;
            let utxo_tbl = w.open_table(UTXOS_TABLE)?;
            let addr_tbl = w.open_table(ADDR_UTXOS_TABLE)?;
            let mut undo_tbl = w.open_table(UNDO_TABLE)?;
            let tx_tbl = w.open_table(TX_INDEX_TABLE)?;
            let invalid_tbl = w.open_table(INVALID_HEADERS_TABLE)?;
            let seen_tbl = w.open_table(SEEN_ADDRS_TABLE)?;

            // Fail closed on partial/logical DB corruption: if `META_GENESIS_HASH` is absent,
            // every table must be empty before seeding a fresh genesis database.
            if !meta_tbl.is_empty()?
                || !hdr_tbl.is_empty()?
                || !active_tbl.is_empty()?
                || !best_hdr_tbl.is_empty()?
                || !blk_tbl.is_empty()?
                || !utxo_tbl.is_empty()?
                || !addr_tbl.is_empty()?
                || !undo_tbl.is_empty()?
                || !tx_tbl.is_empty()?
                || !invalid_tbl.is_empty()?
                || !seen_tbl.is_empty()?
            {
                return Err(StorageError::Corrupt(
                    "missing genesis_hash metadata in non-empty database".into(),
                ));
            }
            drop((utxo_tbl, addr_tbl, tx_tbl, invalid_tbl, seen_tbl));

            hdr_tbl.insert(&expected_hash, encoded_entry.as_slice())?;
            active_tbl.insert(0u64, &expected_hash)?;
            best_hdr_tbl.insert(0u64, &expected_hash)?;
            blk_tbl.insert(&expected_hash, raw_genesis.as_slice())?;
            undo_tbl.insert(&expected_hash, empty_undo.as_slice())?;

            meta_tbl.insert(META_SCHEMA_VERSION, SCHEMA_VERSION.to_le_bytes().as_slice())?;
            meta_tbl.insert(META_GENESIS_HASH, expected_hash.as_slice())?;
            meta_tbl.insert(META_TIP_HASH, expected_hash.as_slice())?;
            meta_tbl.insert(META_TIP_HEIGHT, 0u64.to_le_bytes().as_slice())?;
            meta_tbl.insert(META_BEST_HEADER_HASH, expected_hash.as_slice())?;
            meta_tbl.insert(META_BEST_HEADER_HEIGHT, 0u64.to_le_bytes().as_slice())?;
            meta_tbl.insert(META_PRUNED_BELOW_HEIGHT, 0u64.to_le_bytes().as_slice())?;
            meta_tbl.insert(META_SEEN_ADDRS_TIP_HASH, expected_hash.as_slice())?;
        }
        w.commit()?;

        Ok(ChainMeta {
            genesis_hash: expected_hash,
            tip_hash: expected_hash,
            tip_height: 0,
            best_header_hash: expected_hash,
            best_header_height: 0,
            pruned_below_height: 0,
        })
    }

    pub fn meta(&self) -> Result<ChainMeta, StorageError> {
        let r = self.db.begin_read()?;
        let meta_tbl = r.open_table(META_TABLE)?;
        read_meta_from_table(&meta_tbl)
    }

    pub fn get_header_entry(
        &self,
        hash: &Hash32,
    ) -> Result<Option<StoredHeaderEntry>, StorageError> {
        let r = self.db.begin_read()?;
        let tbl = r.open_table(HEADERS_TABLE)?;
        match tbl.get(hash)? {
            Some(guard) => Ok(Some(decode_header_entry(*hash, guard.value())?)),
            None => Ok(None),
        }
    }

    pub fn get_block(&self, hash: &Hash32) -> Result<Option<Block>, StorageError> {
        let r = self.db.begin_read()?;
        let tbl = r.open_table(BLOCKS_TABLE)?;
        match tbl.get(hash)? {
            Some(guard) => {
                let block = Block::from_bytes(guard.value())
                    .map_err(|e| StorageError::Corrupt(format!("block decode: {e}")))?;
                Ok(Some(block))
            }
            None => Ok(None),
        }
    }

    /// Direct raw-bytes lookup in `BLOCKS_TABLE` without decoding/re-encoding `Block`.
    pub fn get_block_raw(&self, hash: &Hash32) -> Result<Option<Vec<u8>>, StorageError> {
        let r = self.db.begin_read()?;
        let tbl = r.open_table(BLOCKS_TABLE)?;
        Ok(tbl.get(hash)?.map(|guard| guard.value().to_vec()))
    }

    /// Direct raw-bytes lookup in `BLOCKS_TABLE` that checks the stored byte length BEFORE
    /// copying into a `Vec<u8>`. Returns `Ok(None)` if absent, `Ok(Some(Ok(bytes)))` if the
    /// block fits within `max_bytes`, or `Ok(Some(Err(actual_len)))` if it exceeds `max_bytes`.
    pub fn get_block_raw_within(
        &self,
        hash: &Hash32,
        max_bytes: usize,
    ) -> Result<Option<Result<Vec<u8>, usize>>, StorageError> {
        let r = self.db.begin_read()?;
        let tbl = r.open_table(BLOCKS_TABLE)?;
        Ok(tbl.get(hash)?.map(|guard| {
            let slice = guard.value();
            if slice.len() > max_bytes {
                Err(slice.len())
            } else {
                Ok(slice.to_vec())
            }
        }))
    }

    /// Number of block bodies currently persisted in `BLOCKS_TABLE`.
    pub fn stored_block_count(&self) -> Result<usize, StorageError> {
        let r = self.db.begin_read()?;
        let tbl = r.open_table(BLOCKS_TABLE)?;
        Ok(tbl.len()? as usize)
    }

    pub fn get_active_hash_at(&self, height: u64) -> Result<Option<Hash32>, StorageError> {
        let r = self.db.begin_read()?;
        let tbl = r.open_table(ACTIVE_HEIGHT_TABLE)?;
        Ok(tbl.get(height)?.map(|g| *g.value()))
    }

    pub fn get_best_header_hash_at(&self, height: u64) -> Result<Option<Hash32>, StorageError> {
        let r = self.db.begin_read()?;
        let tbl = r.open_table(BEST_HEADER_HEIGHT_TABLE)?;
        Ok(tbl.get(height)?.map(|g| *g.value()))
    }

    pub fn is_header_invalid(&self, hash: &Hash32) -> Result<bool, StorageError> {
        let r = self.db.begin_read()?;
        let tbl = r.open_table(INVALID_HEADERS_TABLE)?;
        Ok(tbl.get(hash)?.is_some())
    }

    pub fn all_invalid_headers(&self) -> Result<HashSet<Hash32>, StorageError> {
        let r = self.db.begin_read()?;
        let tbl = r.open_table(INVALID_HEADERS_TABLE)?;
        let mut set = HashSet::with_capacity(tbl.len()? as usize);
        for item in tbl.iter()? {
            let (k, _) = item?;
            set.insert(*k.value());
        }
        Ok(set)
    }

    /// Atomically mark `hash` permanently invalid in `INVALID_HEADERS_TABLE`.
    /// If `hash` lies on the current best-header chain, immediately recomputes
    /// `META_BEST_HEADER_HASH` / `META_BEST_HEADER_HEIGHT` and `BEST_HEADER_HEIGHT_TABLE`
    /// excluding all invalidated headers and their descendants (preferring body-validated
    /// headers on equal-work ties). Returns the resulting best valid `StoredHeaderEntry`.
    ///
    /// Performs any O(all headers) decode/recomputation outside the `redb` write transaction
    /// using a read-only snapshot, then validates snapshot consistency inside a short write
    /// transaction before applying updates.
    pub fn mark_header_invalid(&self, hash: &Hash32) -> Result<StoredHeaderEntry, StorageError> {
        loop {
            // Phase 1: read-only snapshot computation (zero redb write lock held).
            let (
                snap_meta,
                snap_hdr_count,
                snap_invalid_count,
                best_affected,
                planned_best,
                planned_updates,
            ) = {
                let r = self.db.begin_read()?;
                let meta_tbl = r.open_table(META_TABLE)?;
                let hdr_tbl = r.open_table(HEADERS_TABLE)?;
                let best_hdr_tbl = r.open_table(BEST_HEADER_HEIGHT_TABLE)?;
                let invalid_tbl = r.open_table(INVALID_HEADERS_TABLE)?;

                let meta = read_meta_from_table(&meta_tbl)?;
                let hdr_count = hdr_tbl.len()?;
                let invalid_count = invalid_tbl.len()?;

                let mut affected = meta.best_header_hash == *hash;
                if !affected {
                    if let Some(h_guard) = hdr_tbl.get(hash)? {
                        let entry = decode_header_entry(*hash, h_guard.value())?;
                        if best_hdr_tbl.get(entry.height)?.map(|g| *g.value()) == Some(*hash) {
                            affected = true;
                        }
                    }
                }

                if !affected {
                    let best_guard = hdr_tbl
                        .get(&meta.best_header_hash)?
                        .ok_or_else(|| StorageError::Corrupt("missing best header entry".into()))?;
                    let cur_best =
                        decode_header_entry(meta.best_header_hash, best_guard.value())?;
                    (meta, hdr_count, invalid_count, false, cur_best, Vec::new())
                } else {
                    let mut invalid_set: HashSet<Hash32> =
                        HashSet::with_capacity(invalid_count as usize + 1);
                    for item in invalid_tbl.iter()? {
                        let (k, _) = item?;
                        invalid_set.insert(*k.value());
                    }
                    invalid_set.insert(*hash);

                    let mut all_headers: HashMap<Hash32, StoredHeaderEntry> =
                        HashMap::with_capacity(hdr_count as usize);
                    for item in hdr_tbl.iter()? {
                        let (k, v) = item?;
                        let h = *k.value();
                        let mut entry = decode_header_entry(h, v.value())?;
                        if h == *hash {
                            entry.flags &= !(FLAG_HAS_BODY | FLAG_BODY_VALIDATED);
                        }
                        all_headers.insert(h, entry);
                    }

                    let mut validity: HashMap<Hash32, bool> =
                        HashMap::with_capacity(all_headers.len());
                    let keys: Vec<Hash32> = all_headers.keys().copied().collect();
                    let mut path: Vec<Hash32> = Vec::new();
                    for start in keys {
                        if validity.contains_key(&start) {
                            continue;
                        }
                        path.clear();
                        let mut cur = start;
                        let is_valid = loop {
                            if let Some(&cached) = validity.get(&cur) {
                                break cached;
                            }
                            if invalid_set.contains(&cur) {
                                break false;
                            }
                            let Some(entry) = all_headers.get(&cur) else {
                                break false;
                            };
                            path.push(cur);
                            if entry.height == 0 {
                                break true;
                            }
                            let prev = entry.header.prev_hash;
                            if all_headers
                                .get(&prev)
                                .map(|p| p.height >= entry.height)
                                .unwrap_or(false)
                            {
                                break false;
                            }
                            cur = prev;
                        };
                        for node in &path {
                            validity.insert(*node, is_valid);
                        }
                    }

                    let mut best_opt: Option<&StoredHeaderEntry> = None;
                    for entry in all_headers.values() {
                        if !validity.get(&entry.hash).copied().unwrap_or(false) {
                            continue;
                        }
                        let better = match best_opt {
                            None => true,
                            Some(cur) => {
                                (
                                    entry.cum_work,
                                    entry.is_body_validated(),
                                    entry.hash == meta.tip_hash,
                                    entry.height,
                                    entry.hash,
                                ) > (
                                    cur.cum_work,
                                    cur.is_body_validated(),
                                    cur.hash == meta.tip_hash,
                                    cur.height,
                                    cur.hash,
                                )
                            }
                        };
                        if better {
                            best_opt = Some(entry);
                        }
                    }

                    let new_best = best_opt
                        .cloned()
                        .ok_or_else(|| StorageError::Corrupt("no valid header found".into()))?;

                    let mut updates: Vec<(u64, Hash32)> = Vec::new();
                    let mut cursor = new_best.hash;
                    while let Some(entry) = all_headers.get(&cursor) {
                        if best_hdr_tbl.get(entry.height)?.map(|g| *g.value()) == Some(entry.hash) {
                            break;
                        }
                        updates.push((entry.height, entry.hash));
                        if entry.height == 0 {
                            break;
                        }
                        cursor = entry.header.prev_hash;
                    }
                    updates.reverse();

                    (meta, hdr_count, invalid_count, true, new_best, updates)
                }
            };

            // Phase 2: short write transaction verifying consistency before committing.
            let w = self.db.begin_write()?;
            let mut retry = false;
            {
                let mut meta_tbl = w.open_table(META_TABLE)?;
                let mut hdr_tbl = w.open_table(HEADERS_TABLE)?;
                let mut best_hdr_tbl = w.open_table(BEST_HEADER_HEIGHT_TABLE)?;
                let mut invalid_tbl = w.open_table(INVALID_HEADERS_TABLE)?;
                let mut blk_tbl = w.open_table(BLOCKS_TABLE)?;
                let mut undo_tbl = w.open_table(UNDO_TABLE)?;

                let cur_meta = read_meta_from_table(&meta_tbl)?;
                let cur_hdr_count = hdr_tbl.len()?;
                let cur_invalid_count = invalid_tbl.len()?;
                let consistent = cur_meta.best_header_hash == snap_meta.best_header_hash
                    && cur_meta.best_header_height == snap_meta.best_header_height
                    && cur_meta.tip_hash == snap_meta.tip_hash
                    && cur_hdr_count == snap_hdr_count
                    && cur_invalid_count == snap_invalid_count
                    && (!best_affected || hdr_tbl.get(&planned_best.hash)?.is_some());

                if !consistent {
                    retry = true;
                } else {
                    invalid_tbl.insert(hash, 1u8)?;
                    // Evict any staged or persisted body/undo for the newly invalidated block.
                    blk_tbl.remove(hash)?;
                    undo_tbl.remove(hash)?;
                    let cleared_hdr = hdr_tbl
                        .get(hash)?
                        .map(|g| {
                            let mut e = decode_header_entry(*hash, g.value())?;
                            e.flags &= !(FLAG_HAS_BODY | FLAG_BODY_VALIDATED);
                            Ok::<_, StorageError>(encode_header_entry(&e))
                        })
                        .transpose()?;
                    if let Some(bytes) = cleared_hdr {
                        hdr_tbl.insert(hash, bytes.as_slice())?;
                    }

                    if best_affected {
                        for (h, hh) in &planned_updates {
                            best_hdr_tbl.insert(*h, hh)?;
                        }
                        if cur_meta.best_header_height > planned_best.height {
                            for h in (planned_best.height + 1)..=cur_meta.best_header_height {
                                best_hdr_tbl.remove(h)?;
                            }
                        }
                        meta_tbl.insert(META_BEST_HEADER_HASH, planned_best.hash.as_slice())?;
                        meta_tbl.insert(
                            META_BEST_HEADER_HEIGHT,
                            planned_best.height.to_le_bytes().as_slice(),
                        )?;
                    }
                }
            }
            if retry {
                drop(w);
                continue;
            }
            w.commit()?;
            return Ok(planned_best);
        }
    }

    pub fn get_undo(&self, hash: &Hash32) -> Result<Option<BlockUndo>, StorageError> {
        let r = self.db.begin_read()?;
        let tbl = r.open_table(UNDO_TABLE)?;
        match tbl.get(hash)? {
            Some(guard) => Ok(Some(decode_undo(guard.value())?)),
            None => Ok(None),
        }
    }

    pub fn get_tx_location(&self, txid: &Hash32) -> Result<Option<(u64, u32)>, StorageError> {
        let r = self.db.begin_read()?;
        let tbl = r.open_table(TX_INDEX_TABLE)?;
        Ok(tbl.get(txid)?.map(|g| decode_tx_location(g.value())))
    }

    pub fn txindex_tip_hash(&self) -> Result<Option<Hash32>, StorageError> {
        let r = self.db.begin_read()?;
        let meta_tbl = r.open_table(META_TABLE)?;
        match meta_tbl.get(META_TXINDEX_TIP_HASH)? {
            Some(g) => Ok(Some(decode_hash32(g.value(), META_TXINDEX_TIP_HASH)?)),
            None => Ok(None),
        }
    }

    /// Atomically rebuild `TX_INDEX_TABLE` across the entire active chain (`0..=tip_height`)
    /// from stored unpruned blocks and record `tip_hash` as synced.
    /// Returns the total number of indexed transactions.
    pub fn rebuild_txindex(&self) -> Result<usize, StorageError> {
        let w = self.db.begin_write()?;
        let mut indexed = 0usize;
        {
            let _ = w.delete_table(TX_INDEX_TABLE)?;
            let mut meta_tbl = w.open_table(META_TABLE)?;
            let active_tbl = w.open_table(ACTIVE_HEIGHT_TABLE)?;
            let blk_tbl = w.open_table(BLOCKS_TABLE)?;
            let mut tx_tbl = w.open_table(TX_INDEX_TABLE)?;

            let meta = read_meta_from_table(&meta_tbl)?;
            for h in 0..=meta.tip_height {
                let hash = active_tbl.get(h)?.map(|g| *g.value()).ok_or_else(|| {
                    StorageError::Corrupt(format!("missing active hash at height {h}"))
                })?;
                let raw = blk_tbl.get(&hash)?.ok_or_else(|| {
                    StorageError::Corrupt(format!(
                        "missing block body at height {h} while building txindex"
                    ))
                })?;
                let block = Block::from_bytes(raw.value()).map_err(|e| {
                    StorageError::Corrupt(format!("block decode at height {h}: {e}"))
                })?;
                for (idx, tx) in block.transactions.iter().enumerate() {
                    let txid = tx.txid();
                    let loc = encode_tx_location(h, idx as u32);
                    tx_tbl.insert(&txid, &loc)?;
                    indexed += 1;
                }
            }
            meta_tbl.insert(META_TXINDEX_TIP_HASH, meta.tip_hash.as_slice())?;
        }
        w.commit()?;
        Ok(indexed)
    }

    /// Ensure `SEEN_ADDRS_TABLE` is synchronized up to the current active tip (O(1) no-op on
    /// already-synced databases; one-time backfill on databases upgraded from earlier versions).
    pub fn ensure_seen_addrs_synced(&self) -> Result<usize, StorageError> {
        {
            let r = self.db.begin_read()?;
            let meta_tbl = r.open_table(META_TABLE)?;
            let meta = read_meta_from_table(&meta_tbl)?;
            if let Some(g) = meta_tbl.get(META_SEEN_ADDRS_TIP_HASH)? {
                if decode_hash32(g.value(), META_SEEN_ADDRS_TIP_HASH)? == meta.tip_hash {
                    return Ok(0);
                }
            }
        }

        let w = self.db.begin_write()?;
        let mut added = 0usize;
        {
            let mut meta_tbl = w.open_table(META_TABLE)?;
            let active_tbl = w.open_table(ACTIVE_HEIGHT_TABLE)?;
            let blk_tbl = w.open_table(BLOCKS_TABLE)?;
            let utxo_tbl = w.open_table(UTXOS_TABLE)?;
            let mut seen_tbl = w.open_table(SEEN_ADDRS_TABLE)?;

            let meta = read_meta_from_table(&meta_tbl)?;

            // Seed from active UTXO set first (covers pre-prune live outputs on pruned DBs).
            for item in utxo_tbl.iter()? {
                let (_, v) = item?;
                let u = decode_utxo(v.value())?;
                if seen_tbl.insert(&u.output.addr_hash, 1u8)?.is_none() {
                    added += 1;
                }
            }

            // Scan all unpruned active blocks (skipping unspendable height-0 genesis burn).
            // Fail closed with `StorageError::Corrupt` if any unpruned active height or block
            // body is missing rather than silently skipping it and marking the tip synced.
            let start_h = meta.pruned_below_height.max(1);
            if meta.tip_height >= start_h {
                for h in start_h..=meta.tip_height {
                    let hash = active_tbl.get(h)?.map(|g| *g.value()).ok_or_else(|| {
                        StorageError::Corrupt(format!(
                            "missing active hash at height {h} while syncing seen_addrs"
                        ))
                    })?;
                    let raw = blk_tbl.get(&hash)?.ok_or_else(|| {
                        StorageError::Corrupt(format!(
                            "missing unpruned active block body at height {h} while syncing seen_addrs"
                        ))
                    })?;
                    let block = Block::from_bytes(raw.value()).map_err(|e| {
                        StorageError::Corrupt(format!("block decode at height {h}: {e}"))
                    })?;
                    for tx in &block.transactions {
                        for out in &tx.outputs {
                            if seen_tbl.insert(&out.addr_hash, 1u8)?.is_none() {
                                added += 1;
                            }
                        }
                    }
                }
            }

            if meta.pruned_below_height > 1 {
                let prev_gap = match meta_tbl.get(META_SEEN_ADDRS_PRUNED_BELOW)? {
                    Some(g) => decode_u64(g.value(), META_SEEN_ADDRS_PRUNED_BELOW)?,
                    None => 0,
                };
                let gap = prev_gap.max(meta.pruned_below_height);
                meta_tbl.insert(META_SEEN_ADDRS_PRUNED_BELOW, gap.to_le_bytes().as_slice())?;
            }

            meta_tbl.insert(META_SEEN_ADDRS_TIP_HASH, meta.tip_hash.as_slice())?;
        }
        w.commit()?;
        Ok(added)
    }

    /// If `SEEN_ADDRS_TABLE` was backfilled on an already-pruned database, returns the height
    /// below which historical spent outputs could not be scanned (`0` when complete).
    pub fn seen_addrs_pruned_below(&self) -> Result<u64, StorageError> {
        let r = self.db.begin_read()?;
        let meta_tbl = r.open_table(META_TABLE)?;
        match meta_tbl.get(META_SEEN_ADDRS_PRUNED_BELOW)? {
            Some(g) => decode_u64(g.value(), META_SEEN_ADDRS_PRUNED_BELOW),
            None => Ok(0),
        }
    }

    /// Returns `true` if `SEEN_ADDRS_TABLE` was backfilled over pruned history and may omit
    /// addresses that were fully spent before `seen_addrs_pruned_below()`.
    pub fn seen_addrs_incomplete(&self) -> Result<bool, StorageError> {
        Ok(self.seen_addrs_pruned_below()? > 0)
    }

    /// Return the subset of `addrs` that have ever appeared as a confirmed output on-chain
    /// (whether currently unspent or already spent).
    pub fn seen_addresses(&self, addrs: &[Hash32]) -> Result<Vec<Hash32>, StorageError> {
        if addrs.is_empty() {
            return Ok(Vec::new());
        }
        let r = self.db.begin_read()?;
        let seen_tbl = r.open_table(SEEN_ADDRS_TABLE)?;
        let mut out = Vec::new();
        let mut dedup = HashSet::with_capacity(addrs.len());
        for addr in addrs {
            if !dedup.insert(*addr) {
                continue;
            }
            if seen_tbl.get(addr)?.is_some() {
                out.push(*addr);
            }
        }
        Ok(out)
    }

    /// Read up to `count` active-chain headers starting at `from_height` in a single read
    /// transaction. For each height, returns `(height, header, tx_count, block_bytes)` where
    /// `tx_count` and `block_bytes` are `Some` iff the raw block body is stored (not pruned).
    pub fn headers_range(
        &self,
        from_height: u64,
        count: usize,
    ) -> Result<Vec<HeaderRangeEntry>, StorageError> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let r = self.db.begin_read()?;
        let meta_tbl = r.open_table(META_TABLE)?;
        let tip_height = match meta_tbl.get(META_TIP_HEIGHT)? {
            Some(g) => decode_u64(g.value(), META_TIP_HEIGHT)?,
            None => return Ok(Vec::new()),
        };
        if from_height > tip_height {
            return Ok(Vec::new());
        }
        let end_height = tip_height.min(from_height.saturating_add(count as u64 - 1));
        let active_tbl = r.open_table(ACTIVE_HEIGHT_TABLE)?;
        let hdr_tbl = r.open_table(HEADERS_TABLE)?;
        let blk_tbl = r.open_table(BLOCKS_TABLE)?;

        let mut out = Vec::with_capacity((end_height - from_height + 1) as usize);
        for h in from_height..=end_height {
            let Some(hash_guard) = active_tbl.get(h)? else {
                break;
            };
            let hash = *hash_guard.value();
            let Some(hdr_guard) = hdr_tbl.get(&hash)? else {
                break;
            };
            let entry = decode_header_entry(hash, hdr_guard.value())?;
            let (tx_count, block_bytes) = match blk_tbl.get(&hash)? {
                Some(raw_guard) => {
                    let raw = raw_guard.value();
                    if raw.len() > BlockHeader::BYTE_LEN {
                        let mut dec = Decoder::new(&raw[BlockHeader::BYTE_LEN..]);
                        match dec.read_varint_usize(10_000) {
                            Ok(n) => (Some(n), Some(raw.len())),
                            Err(_) => (None, Some(raw.len())),
                        }
                    } else {
                        (None, None)
                    }
                }
                None => (None, None),
            };
            out.push((h, entry.header, tx_count, block_bytes));
        }
        Ok(out)
    }

    pub fn get_utxo(&self, op: &OutPoint) -> Result<Option<Utxo>, StorageError> {
        let r = self.db.begin_read()?;
        let tbl = r.open_table(UTXOS_TABLE)?;
        let key = encode_outpoint_key(op);
        match tbl.get(&key)? {
            Some(guard) => Ok(Some(decode_utxo(guard.value())?)),
            None => Ok(None),
        }
    }

    /// Resolve a batch of `OutPoint`s inside a single `redb` read transaction and a single
    /// `UTXOS_TABLE` handle (avoids opening N separate read transactions for multi-input txs).
    pub fn get_utxos_batch(&self, ops: &[OutPoint]) -> Result<Vec<Option<Utxo>>, StorageError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        let r = self.db.begin_read()?;
        let tbl = r.open_table(UTXOS_TABLE)?;
        let mut out = Vec::with_capacity(ops.len());
        for op in ops {
            let key = encode_outpoint_key(op);
            let entry = match tbl.get(&key)? {
                Some(guard) => Some(decode_utxo(guard.value())?),
                None => None,
            };
            out.push(entry);
        }
        Ok(out)
    }

    /// Execute `f` with a read-only UTXO lookup closure backed by ONE `redb::ReadTransaction`
    /// and ONE opened `UTXOS_TABLE`, allowing callers to short-circuit on the first missing
    /// or invalid UTXO without opening per-input read transactions.
    pub fn with_utxo_table<T, E, F>(&self, f: F) -> Result<T, E>
    where
        E: From<StorageError>,
        F: FnOnce(&mut dyn FnMut(&OutPoint) -> Result<Option<Utxo>, StorageError>) -> Result<T, E>,
    {
        let r = self.db.begin_read().map_err(StorageError::from)?;
        let tbl = r.open_table(UTXOS_TABLE).map_err(StorageError::from)?;
        let mut lookup = |op: &OutPoint| -> Result<Option<Utxo>, StorageError> {
            let key = encode_outpoint_key(op);
            match tbl.get(&key)? {
                Some(guard) => Ok(Some(decode_utxo(guard.value())?)),
                None => Ok(None),
            }
        };
        f(&mut lookup)
    }

    pub fn utxo_count(&self) -> Result<usize, StorageError> {
        let r = self.db.begin_read()?;
        let tbl = r.open_table(UTXOS_TABLE)?;
        Ok(tbl.len()? as usize)
    }

    pub fn all_utxos(&self) -> Result<HashMap<OutPoint, Utxo>, StorageError> {
        let r = self.db.begin_read()?;
        let tbl = r.open_table(UTXOS_TABLE)?;
        let mut map = HashMap::with_capacity(tbl.len()? as usize);
        for item in tbl.iter()? {
            let (k, v) = item?;
            let op = decode_outpoint_key(k.value());
            let utxo = decode_utxo(v.value())?;
            map.insert(op, utxo);
        }
        Ok(map)
    }

    /// Query UTXOs matching any address hash in `addrs` via the `ADDR_UTXOS_TABLE` secondary index.
    /// If `addrs` is empty, returns all active UTXOs.
    pub fn utxos_for_addresses(
        &self,
        addrs: &[Hash32],
    ) -> Result<Vec<(OutPoint, Utxo)>, StorageError> {
        let r = self.db.begin_read()?;
        let utxos_tbl = r.open_table(UTXOS_TABLE)?;

        if addrs.is_empty() {
            let mut out = Vec::with_capacity(utxos_tbl.len()? as usize);
            for item in utxos_tbl.iter()? {
                let (k, v) = item?;
                out.push((decode_outpoint_key(k.value()), decode_utxo(v.value())?));
            }
            return Ok(out);
        }

        let addr_tbl = r.open_table(ADDR_UTXOS_TABLE)?;
        let mut unique_addrs = Vec::with_capacity(addrs.len());
        for addr in addrs {
            if !unique_addrs.contains(addr) {
                unique_addrs.push(*addr);
            }
        }
        let mut out = Vec::new();
        for addr in &unique_addrs {
            let mut start = [0u8; 48];
            start[..32].copy_from_slice(addr);
            let mut end = [0xffu8; 48];
            end[..32].copy_from_slice(addr);

            for item in addr_tbl.range::<&[u8; 48]>(&start..=&end)? {
                let (k, _) = item?;
                let key_bytes = k.value();
                let mut op_key = [0u8; 16];
                op_key.copy_from_slice(&key_bytes[32..48]);
                if let Some(u_guard) = utxos_tbl.get(&op_key)? {
                    out.push((decode_outpoint_key(&op_key), decode_utxo(u_guard.value())?));
                }
            }
        }
        Ok(out)
    }

    /// Atomically persist a validated header (headers-first sync) and optionally update
    /// the best header chain pointer.
    pub fn put_header(
        &self,
        entry: &StoredHeaderEntry,
        best_header_update: Option<BestHeaderUpdate>,
    ) -> Result<(), StorageError> {
        self.put_headers_batch(std::slice::from_ref(entry), best_header_update)
    }

    /// Atomically persist a batch of validated headers in a single redb write transaction
    /// (1 fsync instead of N) and optionally update the best header chain pointer.
    pub fn put_headers_batch(
        &self,
        entries: &[StoredHeaderEntry],
        best_header_update: Option<BestHeaderUpdate>,
    ) -> Result<(), StorageError> {
        if entries.is_empty() && best_header_update.is_none() {
            return Ok(());
        }
        let encoded_entries: Vec<(&Hash32, [u8; 126])> = entries
            .iter()
            .map(|e| (&e.hash, encode_header_entry(e)))
            .collect();
        let w = self.db.begin_write()?;
        {
            let mut hdr_tbl = w.open_table(HEADERS_TABLE)?;
            for (hash, encoded) in &encoded_entries {
                hdr_tbl.insert(*hash, encoded.as_slice())?;
            }

            if let Some((old_best_h, updates, new_best_hash, new_best_h)) = best_header_update {
                let mut best_hdr_tbl = w.open_table(BEST_HEADER_HEIGHT_TABLE)?;
                for (h, hash) in updates {
                    best_hdr_tbl.insert(h, &hash)?;
                }
                if old_best_h > new_best_h {
                    for h in (new_best_h + 1)..=old_best_h {
                        best_hdr_tbl.remove(h)?;
                    }
                }
                let mut meta_tbl = w.open_table(META_TABLE)?;
                meta_tbl.insert(META_BEST_HEADER_HASH, new_best_hash.as_slice())?;
                meta_tbl.insert(META_BEST_HEADER_HEIGHT, new_best_h.to_le_bytes().as_slice())?;
            }
        }
        w.commit()?;
        Ok(())
    }

    /// Atomically commit a validated block, optional best-header update, optional active-chain
    /// extension or reorg (UTXOs + undo logs + active heights), and optional block pruning
    /// (enforcing `MIN_PRUNE_KEEP`).
    /// Returns the resulting `pruned_below_height`.
    pub fn commit_block(&self, commit: BlockCommit<'_>) -> Result<u64, StorageError> {
        self.commit_block_with_min_prune_keep(commit, MIN_PRUNE_KEEP)
    }

    /// Explicit opt-in variant of [`Self::commit_block`] allowing `prune_keep_blocks < MIN_PRUNE_KEEP`
    /// (down to 1) for tests that exercise pruning with tiny block counts.
    pub fn commit_block_unsafe_small_prune(
        &self,
        commit: BlockCommit<'_>,
    ) -> Result<u64, StorageError> {
        self.commit_block_with_min_prune_keep(commit, 1)
    }

    fn commit_block_with_min_prune_keep(
        &self,
        commit: BlockCommit<'_>,
        min_prune_keep: u64,
    ) -> Result<u64, StorageError> {
        if let Some(keep) = commit.prune_keep_blocks {
            if keep < min_prune_keep {
                return Err(StorageError::InvalidPruneKeep {
                    keep,
                    min: min_prune_keep,
                });
            }
        }
        let encoded_entry = encode_header_entry(&commit.entry);

        let w = self.db.begin_write()?;
        let resulting_pruned_below: u64;
        {
            let mut meta_tbl = w.open_table(META_TABLE)?;
            let mut hdr_tbl = w.open_table(HEADERS_TABLE)?;
            let mut active_tbl = w.open_table(ACTIVE_HEIGHT_TABLE)?;
            let mut best_hdr_tbl = w.open_table(BEST_HEADER_HEIGHT_TABLE)?;
            let mut blk_tbl = w.open_table(BLOCKS_TABLE)?;
            let mut utxo_tbl = w.open_table(UTXOS_TABLE)?;
            let mut addr_tbl = w.open_table(ADDR_UTXOS_TABLE)?;
            let mut undo_tbl = w.open_table(UNDO_TABLE)?;
            let mut tx_tbl = w.open_table(TX_INDEX_TABLE)?;
            let mut seen_tbl = w.open_table(SEEN_ADDRS_TABLE)?;
            let invalid_tbl = w.open_table(INVALID_HEADERS_TABLE)?;

            hdr_tbl.insert(&commit.hash, encoded_entry.as_slice())?;
            blk_tbl.insert(&commit.hash, commit.raw_block)?;

            if let Some((old_best_h, updates, new_best_hash, new_best_h)) =
                commit.best_header_update
            {
                for (h, hash) in updates {
                    best_hdr_tbl.insert(h, &hash)?;
                }
                if old_best_h > new_best_h {
                    for h in (new_best_h + 1)..=old_best_h {
                        best_hdr_tbl.remove(h)?;
                    }
                }
                meta_tbl.insert(META_BEST_HEADER_HASH, new_best_hash.as_slice())?;
                meta_tbl.insert(META_BEST_HEADER_HEIGHT, new_best_h.to_le_bytes().as_slice())?;
            }

            let mut current_pruned_below = match meta_tbl.get(META_PRUNED_BELOW_HEIGHT)? {
                Some(g) => decode_u64(g.value(), META_PRUNED_BELOW_HEIGHT)?,
                None => 0,
            };

            if let Some(active) = commit.active_update {
                for shash in &active.validated_side_hashes {
                    let updated_bytes = hdr_tbl
                        .get(shash)?
                        .map(|g| {
                            let mut e = decode_header_entry(*shash, g.value())?;
                            e.flags =
                                (e.flags & !FLAG_BODY_PRUNED) | FLAG_HAS_BODY | FLAG_BODY_VALIDATED;
                            Ok::<_, StorageError>(encode_header_entry(&e))
                        })
                        .transpose()?;
                    if let Some(bytes) = updated_bytes {
                        hdr_tbl.insert(shash, bytes.as_slice())?;
                    }
                }
                for (h, hash) in active.active_height_updates {
                    active_tbl.insert(h, &hash)?;
                }
                if active.old_tip_height > active.new_tip_height {
                    for h in (active.new_tip_height + 1)..=active.old_tip_height {
                        active_tbl.remove(h)?;
                    }
                }

                for (hash, undo) in active.undo_entries {
                    for (_, spent_utxo) in &undo.spent {
                        seen_tbl.insert(&spent_utxo.output.addr_hash, 1u8)?;
                    }
                    let encoded_undo = encode_undo(&undo);
                    undo_tbl.insert(&hash, encoded_undo.as_slice())?;
                }

                // Apply net UTXO removals first, keeping ADDR_UTXOS_TABLE strictly in sync.
                for op in active.utxos_removed {
                    let op_key = encode_outpoint_key(&op);
                    if let Some(old_guard) = utxo_tbl.remove(&op_key)? {
                        let old_utxo = decode_utxo(old_guard.value())?;
                        let addr_key = encode_addr_utxo_key(&old_utxo.output.addr_hash, &op);
                        addr_tbl.remove(&addr_key)?;
                    }
                }

                // Apply net UTXO additions, updating ADDR_UTXOS_TABLE.
                // If an OutPoint was overwritten during a reorg (same height/tx_idx/out_idx
                // assigned to a different address), clean up the previous address index entry.
                for (op, utxo) in active.utxos_added {
                    let op_key = encode_outpoint_key(&op);
                    let encoded_u = encode_utxo(&utxo);
                    let addr_key = encode_addr_utxo_key(&utxo.output.addr_hash, &op);
                    if let Some(prev_guard) = utxo_tbl.insert(&op_key, encoded_u.as_slice())? {
                        let prev_utxo = decode_utxo(prev_guard.value())?;
                        if prev_utxo.output.addr_hash != utxo.output.addr_hash {
                            let old_addr_key =
                                encode_addr_utxo_key(&prev_utxo.output.addr_hash, &op);
                            addr_tbl.remove(&old_addr_key)?;
                        }
                    }
                    addr_tbl.insert(&addr_key, ())?;
                    seen_tbl.insert(&utxo.output.addr_hash, 1u8)?;
                }

                let prev_tip_hash = match meta_tbl.get(META_TIP_HASH)? {
                    Some(g) => Some(decode_hash32(g.value(), META_TIP_HASH)?),
                    None => None,
                };
                let prev_seen_tip = match meta_tbl.get(META_SEEN_ADDRS_TIP_HASH)? {
                    Some(g) => Some(decode_hash32(g.value(), META_SEEN_ADDRS_TIP_HASH)?),
                    None => None,
                };
                let seen_addrs_was_synced =
                    prev_tip_hash.is_some() && prev_seen_tip == prev_tip_hash;

                meta_tbl.insert(META_TIP_HASH, active.new_tip_hash.as_slice())?;
                meta_tbl.insert(
                    META_TIP_HEIGHT,
                    active.new_tip_height.to_le_bytes().as_slice(),
                )?;
                if seen_addrs_was_synced {
                    meta_tbl.insert(META_SEEN_ADDRS_TIP_HASH, active.new_tip_hash.as_slice())?;
                }

                if let Some((removed_txids, added_txs)) = active.txindex_update {
                    for txid in removed_txids {
                        tx_tbl.remove(&txid)?;
                    }
                    for (txid, h, tx_idx) in added_txs {
                        let loc = encode_tx_location(h, tx_idx);
                        tx_tbl.insert(&txid, &loc)?;
                    }
                    meta_tbl.insert(META_TXINDEX_TIP_HASH, active.new_tip_hash.as_slice())?;
                } else {
                    meta_tbl.remove(META_TXINDEX_TIP_HASH)?;
                }

                // Optional block pruning: keep the last `keep` active blocks (plus genesis 0).
                if let Some(keep) = commit.prune_keep_blocks {
                    let keep = keep.max(1);
                    if active.new_tip_height > keep {
                        let target_pruned_below = active.new_tip_height - keep + 1;
                        if target_pruned_below > current_pruned_below {
                            let start_h = current_pruned_below.max(1);
                            for h in start_h..target_pruned_below {
                                if let Some(h_guard) = active_tbl.get(h)? {
                                    let old_hash = *h_guard.value();
                                    drop(h_guard);
                                    blk_tbl.remove(&old_hash)?;
                                    undo_tbl.remove(&old_hash)?;
                                    let updated_bytes = hdr_tbl
                                        .get(&old_hash)?
                                        .map(|g| {
                                            let mut e = decode_header_entry(old_hash, g.value())?;
                                            e.flags = (e.flags & !FLAG_HAS_BODY) | FLAG_BODY_PRUNED;
                                            Ok::<_, StorageError>(encode_header_entry(&e))
                                        })
                                        .transpose()?;
                                    if let Some(bytes) = updated_bytes {
                                        hdr_tbl.insert(&old_hash, bytes.as_slice())?;
                                    }
                                }
                            }
                            current_pruned_below = target_pruned_below;
                            meta_tbl.insert(
                                META_PRUNED_BELOW_HEIGHT,
                                current_pruned_below.to_le_bytes().as_slice(),
                            )?;
                            let _ = gc_stale_side_branches_in_tx(
                                &mut hdr_tbl,
                                &active_tbl,
                                &best_hdr_tbl,
                                &invalid_tbl,
                                &mut blk_tbl,
                                &mut undo_tbl,
                                current_pruned_below,
                            )?;
                        }
                    }
                }
            }

            resulting_pruned_below = current_pruned_below;
        }
        w.commit()?;
        Ok(resulting_pruned_below)
    }

    /// Prune already-persisted blocks on startup when a node is opened with `prune_keep_blocks`,
    /// enforcing `MIN_PRUNE_KEEP`, including garbage-collecting stale non-active side-branch
    /// entries in `BLOCKS_TABLE`.
    pub fn prune_to_keep(&self, keep: u64) -> Result<u64, StorageError> {
        self.prune_to_keep_with_min(keep, MIN_PRUNE_KEEP)
    }

    /// Explicit opt-in variant of [`Self::prune_to_keep`] allowing `keep < MIN_PRUNE_KEEP`
    /// (down to 1) for tests that exercise pruning with tiny block counts.
    pub fn prune_to_keep_unsafe(&self, keep: u64) -> Result<u64, StorageError> {
        self.prune_to_keep_with_min(keep, 1)
    }

    fn prune_to_keep_with_min(&self, keep: u64, min_keep: u64) -> Result<u64, StorageError> {
        if keep < min_keep {
            return Err(StorageError::InvalidPruneKeep {
                keep,
                min: min_keep,
            });
        }
        let keep = keep.max(min_keep);
        let w = self.db.begin_write()?;
        let new_pruned_below: u64;
        {
            let mut meta_tbl = w.open_table(META_TABLE)?;
            let mut hdr_tbl = w.open_table(HEADERS_TABLE)?;
            let active_tbl = w.open_table(ACTIVE_HEIGHT_TABLE)?;
            let best_hdr_tbl = w.open_table(BEST_HEADER_HEIGHT_TABLE)?;
            let invalid_tbl = w.open_table(INVALID_HEADERS_TABLE)?;
            let mut blk_tbl = w.open_table(BLOCKS_TABLE)?;
            let mut undo_tbl = w.open_table(UNDO_TABLE)?;

            let tip_height = match meta_tbl.get(META_TIP_HEIGHT)? {
                Some(g) => decode_u64(g.value(), META_TIP_HEIGHT)?,
                None => 0,
            };
            let current_pruned_below = match meta_tbl.get(META_PRUNED_BELOW_HEIGHT)? {
                Some(g) => decode_u64(g.value(), META_PRUNED_BELOW_HEIGHT)?,
                None => 0,
            };

            if tip_height > keep {
                let target_pruned_below = tip_height - keep + 1;
                if target_pruned_below > current_pruned_below {
                    let start_h = current_pruned_below.max(1);
                    for h in start_h..target_pruned_below {
                        if let Some(h_guard) = active_tbl.get(h)? {
                            let old_hash = *h_guard.value();
                            drop(h_guard);
                            blk_tbl.remove(&old_hash)?;
                            undo_tbl.remove(&old_hash)?;
                            let updated_bytes = hdr_tbl
                                .get(&old_hash)?
                                .map(|g| {
                                    let mut e = decode_header_entry(old_hash, g.value())?;
                                    e.flags = (e.flags & !FLAG_HAS_BODY) | FLAG_BODY_PRUNED;
                                    Ok::<_, StorageError>(encode_header_entry(&e))
                                })
                                .transpose()?;
                            if let Some(bytes) = updated_bytes {
                                hdr_tbl.insert(&old_hash, bytes.as_slice())?;
                            }
                        }
                    }
                    new_pruned_below = target_pruned_below;
                    meta_tbl.insert(
                        META_PRUNED_BELOW_HEIGHT,
                        new_pruned_below.to_le_bytes().as_slice(),
                    )?;
                } else {
                    new_pruned_below = current_pruned_below;
                }
            } else {
                new_pruned_below = current_pruned_below;
            }
            if new_pruned_below > 0 {
                let _ = gc_stale_side_branches_in_tx(
                    &mut hdr_tbl,
                    &active_tbl,
                    &best_hdr_tbl,
                    &invalid_tbl,
                    &mut blk_tbl,
                    &mut undo_tbl,
                    new_pruned_below,
                )?;
            }
        }
        w.commit()?;
        Ok(new_pruned_below)
    }

    /// Garbage-collect stale non-active side-branch entries in `BLOCKS_TABLE` whose height is
    /// strictly below `below_height` (or which are permanently invalidated), preserving genesis,
    /// active-chain blocks, and any in-progress best-header chain bodies.
    pub fn gc_stale_side_branches(&self, below_height: u64) -> Result<usize, StorageError> {
        let w = self.db.begin_write()?;
        let removed;
        {
            let mut hdr_tbl = w.open_table(HEADERS_TABLE)?;
            let active_tbl = w.open_table(ACTIVE_HEIGHT_TABLE)?;
            let best_hdr_tbl = w.open_table(BEST_HEADER_HEIGHT_TABLE)?;
            let invalid_tbl = w.open_table(INVALID_HEADERS_TABLE)?;
            let mut blk_tbl = w.open_table(BLOCKS_TABLE)?;
            let mut undo_tbl = w.open_table(UNDO_TABLE)?;
            removed = gc_stale_side_branches_in_tx(
                &mut hdr_tbl,
                &active_tbl,
                &best_hdr_tbl,
                &invalid_tbl,
                &mut blk_tbl,
                &mut undo_tbl,
                below_height,
            )?;
        }
        w.commit()?;
        Ok(removed)
    }
}

fn gc_stale_side_branches_in_tx(
    hdr_tbl: &mut redb::Table<&[u8; 32], &[u8]>,
    active_tbl: &impl ReadableTable<u64, &'static [u8; 32]>,
    best_hdr_tbl: &impl ReadableTable<u64, &'static [u8; 32]>,
    invalid_tbl: &impl ReadableTable<&'static [u8; 32], u8>,
    blk_tbl: &mut redb::Table<&[u8; 32], &[u8]>,
    undo_tbl: &mut redb::Table<&[u8; 32], &[u8]>,
    below_height: u64,
) -> Result<usize, StorageError> {
    let mut to_gc: Vec<(Hash32, Option<StoredHeaderEntry>)> = Vec::new();
    for item in blk_tbl.iter()? {
        let (k, _) = item?;
        let hash = *k.value();
        let entry_opt = hdr_tbl
            .get(&hash)?
            .map(|g| decode_header_entry(hash, g.value()))
            .transpose()?;
        match entry_opt {
            None => {
                // Orphaned block body with no header metadata.
                to_gc.push((hash, None));
            }
            Some(entry) => {
                if entry.height == 0 {
                    continue;
                }
                let on_active = active_tbl
                    .get(entry.height)?
                    .map(|g| *g.value() == hash)
                    .unwrap_or(false);
                if on_active {
                    continue;
                }
                let on_best_header = best_hdr_tbl
                    .get(entry.height)?
                    .map(|g| *g.value() == hash)
                    .unwrap_or(false);
                if on_best_header {
                    continue;
                }
                let is_invalid = invalid_tbl.get(&hash)?.is_some();
                if is_invalid || entry.height < below_height {
                    to_gc.push((hash, Some(entry)));
                }
            }
        }
    }

    let removed = to_gc.len();
    for (hash, entry_opt) in to_gc {
        blk_tbl.remove(&hash)?;
        undo_tbl.remove(&hash)?;
        if let Some(mut entry) = entry_opt {
            entry.flags = (entry.flags & !(FLAG_HAS_BODY | FLAG_BODY_VALIDATED)) | FLAG_BODY_PRUNED;
            let encoded = encode_header_entry(&entry);
            hdr_tbl.insert(&hash, encoded.as_slice())?;
        }
    }
    Ok(removed)
}

// ---------------------------------------------------------------------------
// Compact deterministic binary codecs for redb keys & values
// ---------------------------------------------------------------------------

fn read_meta_from_table(
    meta_tbl: &impl ReadableTable<&'static str, &'static [u8]>,
) -> Result<ChainMeta, StorageError> {
    let genesis_hash = decode_hash32(
        meta_tbl
            .get(META_GENESIS_HASH)?
            .ok_or_else(|| StorageError::Corrupt("missing genesis_hash".into()))?
            .value(),
        META_GENESIS_HASH,
    )?;
    let tip_hash = decode_hash32(
        meta_tbl
            .get(META_TIP_HASH)?
            .ok_or_else(|| StorageError::Corrupt("missing tip_hash".into()))?
            .value(),
        META_TIP_HASH,
    )?;
    let tip_height = decode_u64(
        meta_tbl
            .get(META_TIP_HEIGHT)?
            .ok_or_else(|| StorageError::Corrupt("missing tip_height".into()))?
            .value(),
        META_TIP_HEIGHT,
    )?;
    let best_header_hash = decode_hash32(
        meta_tbl
            .get(META_BEST_HEADER_HASH)?
            .ok_or_else(|| StorageError::Corrupt("missing best_header_hash".into()))?
            .value(),
        META_BEST_HEADER_HASH,
    )?;
    let best_header_height = decode_u64(
        meta_tbl
            .get(META_BEST_HEADER_HEIGHT)?
            .ok_or_else(|| StorageError::Corrupt("missing best_header_height".into()))?
            .value(),
        META_BEST_HEADER_HEIGHT,
    )?;
    let pruned_below_height = match meta_tbl.get(META_PRUNED_BELOW_HEIGHT)? {
        Some(g) => decode_u64(g.value(), META_PRUNED_BELOW_HEIGHT)?,
        None => 0,
    };
    Ok(ChainMeta {
        genesis_hash,
        tip_hash,
        tip_height,
        best_header_hash,
        best_header_height,
        pruned_below_height,
    })
}

fn decode_hash32(bytes: &[u8], field: &str) -> Result<Hash32, StorageError> {
    bytes
        .try_into()
        .map_err(|_| StorageError::Corrupt(format!("bad {field} length {}", bytes.len())))
}

fn decode_u32(bytes: &[u8], field: &str) -> Result<u32, StorageError> {
    let arr: [u8; 4] = bytes
        .try_into()
        .map_err(|_| StorageError::Corrupt(format!("bad {field} u32 length {}", bytes.len())))?;
    Ok(u32::from_le_bytes(arr))
}

fn decode_u64(bytes: &[u8], field: &str) -> Result<u64, StorageError> {
    let arr: [u8; 8] = bytes
        .try_into()
        .map_err(|_| StorageError::Corrupt(format!("bad {field} u64 length {}", bytes.len())))?;
    Ok(u64::from_le_bytes(arr))
}

fn encode_outpoint_key(op: &OutPoint) -> [u8; 16] {
    let mut key = [0u8; 16];
    key[0..8].copy_from_slice(&op.height.to_be_bytes());
    key[8..12].copy_from_slice(&op.tx_index.to_be_bytes());
    key[12..16].copy_from_slice(&op.out_index.to_be_bytes());
    key
}

fn decode_outpoint_key(key: &[u8; 16]) -> OutPoint {
    OutPoint {
        height: u64::from_be_bytes(key[0..8].try_into().unwrap()),
        tx_index: u32::from_be_bytes(key[8..12].try_into().unwrap()),
        out_index: u32::from_be_bytes(key[12..16].try_into().unwrap()),
    }
}

fn encode_addr_utxo_key(addr_hash: &Hash32, op: &OutPoint) -> [u8; 48] {
    let mut key = [0u8; 48];
    key[0..32].copy_from_slice(addr_hash);
    key[32..48].copy_from_slice(&encode_outpoint_key(op));
    key
}

fn encode_tx_location(height: u64, tx_index: u32) -> [u8; 12] {
    let mut buf = [0u8; 12];
    buf[0..8].copy_from_slice(&height.to_le_bytes());
    buf[8..12].copy_from_slice(&tx_index.to_le_bytes());
    buf
}

fn decode_tx_location(bytes: &[u8; 12]) -> (u64, u32) {
    let height = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    let tx_index = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    (height, tx_index)
}

const UTXO_BYTES: usize = 32 + 1 + 1 + 32 + 8; // 74 bytes

fn encode_utxo(u: &Utxo) -> [u8; UTXO_BYTES] {
    let mut buf = [0u8; UTXO_BYTES];
    buf[0..32].copy_from_slice(&u.txid);
    buf[32] = u.is_coinbase as u8;
    buf[33] = u.output.addr_version;
    buf[34..66].copy_from_slice(&u.output.addr_hash);
    buf[66..74].copy_from_slice(&u.output.amount.to_le_bytes());
    buf
}

fn decode_utxo(bytes: &[u8]) -> Result<Utxo, StorageError> {
    if bytes.len() != UTXO_BYTES {
        return Err(StorageError::Corrupt(format!(
            "bad UTXO record length {}",
            bytes.len()
        )));
    }
    let txid: Hash32 = bytes[0..32].try_into().unwrap();
    let is_coinbase = bytes[32] != 0;
    let addr_version = bytes[33];
    let addr_hash: Hash32 = bytes[34..66].try_into().unwrap();
    let amount = u64::from_le_bytes(bytes[66..74].try_into().unwrap());
    Ok(Utxo {
        txid,
        output: Output {
            addr_version,
            addr_hash,
            amount,
        },
        is_coinbase,
    })
}

const HEADER_ENTRY_BYTES: usize = 8 + 32 + BlockHeader::BYTE_LEN + 1; // 126 bytes

fn encode_header_entry(e: &StoredHeaderEntry) -> [u8; HEADER_ENTRY_BYTES] {
    let mut buf = [0u8; HEADER_ENTRY_BYTES];
    buf[0..8].copy_from_slice(&e.height.to_le_bytes());
    buf[8..40].copy_from_slice(&e.cum_work.to_be_bytes());
    buf[40..125].copy_from_slice(&e.header.to_bytes());
    buf[125] = e.flags;
    buf
}

fn decode_header_entry(hash: Hash32, bytes: &[u8]) -> Result<StoredHeaderEntry, StorageError> {
    if bytes.len() != HEADER_ENTRY_BYTES {
        return Err(StorageError::Corrupt(format!(
            "bad header entry length {}",
            bytes.len()
        )));
    }
    let height = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    let work_bytes: [u8; 32] = bytes[8..40].try_into().unwrap();
    let cum_work = U256::from_be_bytes(&work_bytes);
    let mut dec = Decoder::new(&bytes[40..125]);
    let header = BlockHeader::decode(&mut dec)
        .map_err(|e| StorageError::Corrupt(format!("stored header decode: {e}")))?;
    let flags = bytes[125];
    Ok(StoredHeaderEntry {
        height,
        hash,
        cum_work,
        header,
        flags,
    })
}

fn encode_undo(undo: &BlockUndo) -> Vec<u8> {
    let cap = 8 + undo.created.len() * 16 + undo.spent.len() * (16 + UTXO_BYTES);
    let mut buf = Vec::with_capacity(cap);
    buf.extend_from_slice(&(undo.created.len() as u32).to_le_bytes());
    for op in &undo.created {
        buf.extend_from_slice(&encode_outpoint_key(op));
    }
    buf.extend_from_slice(&(undo.spent.len() as u32).to_le_bytes());
    for (op, utxo) in &undo.spent {
        buf.extend_from_slice(&encode_outpoint_key(op));
        buf.extend_from_slice(&encode_utxo(utxo));
    }
    buf
}

fn decode_undo(bytes: &[u8]) -> Result<BlockUndo, StorageError> {
    if bytes.len() < 8 {
        return Err(StorageError::Corrupt("undo record too short".into()));
    }
    let mut pos = 0usize;
    let created_len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    let created_bytes = created_len
        .checked_mul(16)
        .ok_or_else(|| StorageError::Corrupt("undo created overflow".into()))?;
    let spent_len_pos = pos
        .checked_add(created_bytes)
        .ok_or_else(|| StorageError::Corrupt("undo created truncated".into()))?;
    let spent_hdr_end = spent_len_pos
        .checked_add(4)
        .ok_or_else(|| StorageError::Corrupt("undo created truncated".into()))?;
    if spent_hdr_end > bytes.len() {
        return Err(StorageError::Corrupt("undo created truncated".into()));
    }
    let mut created = Vec::with_capacity(created_len);
    for _ in 0..created_len {
        let key: [u8; 16] = bytes[pos..pos + 16].try_into().unwrap();
        created.push(decode_outpoint_key(&key));
        pos += 16;
    }

    let spent_len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    let spent_bytes = spent_len
        .checked_mul(16 + UTXO_BYTES)
        .ok_or_else(|| StorageError::Corrupt("undo spent overflow".into()))?;
    if pos.checked_add(spent_bytes) != Some(bytes.len()) {
        return Err(StorageError::Corrupt("undo spent length mismatch".into()));
    }
    let mut spent = Vec::with_capacity(spent_len);
    for _ in 0..spent_len {
        let key: [u8; 16] = bytes[pos..pos + 16].try_into().unwrap();
        pos += 16;
        let utxo = decode_utxo(&bytes[pos..pos + UTXO_BYTES])?;
        pos += UTXO_BYTES;
        spent.push((decode_outpoint_key(&key), utxo));
    }

    Ok(BlockUndo { created, spent })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::genesis_block;
    use crate::params::{Network, NetworkParams};

    #[test]
    fn storage_codecs_roundtrip() {
        let op = OutPoint {
            height: 42,
            tx_index: 3,
            out_index: 1,
        };
        assert_eq!(decode_outpoint_key(&encode_outpoint_key(&op)), op);

        let utxo = Utxo {
            txid: [0x11; 32],
            output: Output::new_v1([0x22; 32], 123_456_789),
            is_coinbase: true,
        };
        assert_eq!(decode_utxo(&encode_utxo(&utxo)).unwrap(), utxo);

        let undo = BlockUndo {
            created: vec![op],
            spent: vec![(op, utxo)],
        };
        assert_eq!(decode_undo(&encode_undo(&undo)).unwrap(), undo);
    }

    #[test]
    fn storage_genesis_init_and_mismatch_detection() {
        let p1 = NetworkParams::for_network(Network::Devnet);
        let p2 = NetworkParams::for_network(Network::Testnet);
        let gen1 = genesis_block(&p1);
        let gen2 = genesis_block(&p2);

        let store = ChainStore::open_in_memory().unwrap();
        let meta = store.ensure_initialized(&gen1).unwrap();
        assert_eq!(meta.genesis_hash, gen1.header.block_hash());
        assert_eq!(meta.tip_height, 0);

        // Re-initializing with the same genesis succeeds cleanly.
        let meta2 = store.ensure_initialized(&gen1).unwrap();
        assert_eq!(meta, meta2);

        // Re-initializing with a different network's genesis fails cleanly.
        assert!(matches!(
            store.ensure_initialized(&gen2),
            Err(StorageError::GenesisMismatch { .. })
        ));
    }

    #[test]
    fn corrupt_undo_bounds_and_addr_utxo_dedup() {
        // Huge created_len in truncated buffer must fail cleanly without panicking/OOM.
        let mut corrupt = Vec::new();
        corrupt.extend_from_slice(&u32::MAX.to_le_bytes());
        corrupt.extend_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            decode_undo(&corrupt),
            Err(StorageError::Corrupt(_))
        ));

        // Duplicate addresses in `utxos_for_addresses` must not duplicate returned UTXOs.
        let params = NetworkParams::for_network(Network::Devnet);
        let gen = genesis_block(&params);
        let store = ChainStore::open_in_memory().unwrap();
        store.ensure_initialized(&gen).unwrap();
        let addr = [0x44; 32];
        let op = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        };
        let utxo = Utxo {
            txid: [0x55; 32],
            output: Output::new_v1(addr, 100_000_000),
            is_coinbase: true,
        };
        let mut h1 = gen.header.clone();
        h1.prev_hash = gen.header.block_hash();
        h1.timestamp += 300;
        let entry = StoredHeaderEntry {
            height: 1,
            hash: h1.block_hash(),
            cum_work: U256::from_u64(2),
            header: h1,
            flags: FLAG_HAS_BODY | FLAG_BODY_VALIDATED,
        };
        store
            .commit_block(BlockCommit {
                hash: entry.hash,
                entry: entry.clone(),
                raw_block: &[],
                best_header_update: None,
                active_update: Some(ActiveChainUpdate {
                    old_tip_height: 0,
                    new_tip_hash: entry.hash,
                    new_tip_height: 1,
                    active_height_updates: vec![(1, entry.hash)],
                    undo_entries: vec![],
                    utxos_removed: vec![],
                    utxos_added: vec![(op, utxo)],
                    txindex_update: None,
                    validated_side_hashes: vec![],
                }),
                prune_keep_blocks: None,
            })
            .unwrap();
        assert_eq!(store.utxos_for_addresses(&[addr, addr]).unwrap().len(), 1);
    }

    #[test]
    fn txindex_codec_rebuild_and_headers_range() {
        assert_eq!(
            decode_tx_location(&encode_tx_location(123_456, 789)),
            (123_456, 789)
        );

        let params = NetworkParams::for_network(Network::Devnet);
        let gen = genesis_block(&params);
        let gen_txid = gen.transactions[0].txid();
        let store = ChainStore::open_in_memory().unwrap();
        store.ensure_initialized(&gen).unwrap();

        // Initially txindex is not populated.
        assert_eq!(store.txindex_tip_hash().unwrap(), None);
        assert_eq!(store.get_tx_location(&gen_txid).unwrap(), None);

        // Rebuilding indexes genesis coinbase and records tip hash.
        let count = store.rebuild_txindex().unwrap();
        assert_eq!(count, 1);
        assert_eq!(
            store.txindex_tip_hash().unwrap(),
            Some(gen.header.block_hash())
        );
        assert_eq!(store.get_tx_location(&gen_txid).unwrap(), Some((0, 0)));

        // headers_range returns genesis with exact tx_count and raw byte length.
        let hdrs = store.headers_range(0, 10).unwrap();
        assert_eq!(hdrs.len(), 1);
        assert_eq!(hdrs[0].0, 0);
        assert_eq!(hdrs[0].1, gen.header);
        assert_eq!(hdrs[0].2, Some(1));
        assert_eq!(hdrs[0].3, Some(gen.to_bytes().len()));
        assert!(store.headers_range(1, 10).unwrap().is_empty());
        assert!(store.headers_range(0, 0).unwrap().is_empty());
    }

    #[test]
    fn schema_version_and_genesis_body_validated_on_open() {
        let params = NetworkParams::for_network(Network::Devnet);
        let gen = genesis_block(&params);
        let gen_hash = gen.header.block_hash();
        let store = ChainStore::open_in_memory().unwrap();
        store.ensure_initialized(&gen).unwrap();

        // Unknown future schema version must be rejected cleanly.
        {
            let w = store.db.begin_write().unwrap();
            {
                let mut meta_tbl = w.open_table(META_TABLE).unwrap();
                meta_tbl
                    .insert(META_SCHEMA_VERSION, 2u32.to_le_bytes().as_slice())
                    .unwrap();
            }
            w.commit().unwrap();
        }
        assert!(matches!(
            store.ensure_initialized(&gen),
            Err(StorageError::UnsupportedSchemaVersion {
                found: 2,
                supported: 1
            })
        ));

        // Missing schema_version on an initialized DB must be rejected as corrupt.
        {
            let w = store.db.begin_write().unwrap();
            {
                let mut meta_tbl = w.open_table(META_TABLE).unwrap();
                meta_tbl.remove(META_SCHEMA_VERSION).unwrap();
            }
            w.commit().unwrap();
        }
        assert!(matches!(
            store.ensure_initialized(&gen),
            Err(StorageError::Corrupt(_))
        ));

        // Restore schema_version = 1, then tamper with stored genesis block body bytes.
        let mut tampered_raw = gen.to_bytes();
        let last = tampered_raw.len() - 1;
        tampered_raw[last] ^= 0xff;
        {
            let w = store.db.begin_write().unwrap();
            {
                let mut meta_tbl = w.open_table(META_TABLE).unwrap();
                meta_tbl
                    .insert(META_SCHEMA_VERSION, SCHEMA_VERSION.to_le_bytes().as_slice())
                    .unwrap();
                let mut blk_tbl = w.open_table(BLOCKS_TABLE).unwrap();
                blk_tbl.insert(&gen_hash, tampered_raw.as_slice()).unwrap();
            }
            w.commit().unwrap();
        }
        assert!(matches!(
            store.ensure_initialized(&gen),
            Err(StorageError::Corrupt(_))
        ));

        // Restoring original genesis bytes succeeds again.
        {
            let w = store.db.begin_write().unwrap();
            {
                let mut blk_tbl = w.open_table(BLOCKS_TABLE).unwrap();
                blk_tbl
                    .insert(&gen_hash, gen.to_bytes().as_slice())
                    .unwrap();
            }
            w.commit().unwrap();
        }
        store.ensure_initialized(&gen).unwrap();
    }

    #[test]
    fn invalid_headers_table_excludes_descendants_and_recomputes_best_header() {
        let params = NetworkParams::for_network(Network::Devnet);
        let gen = genesis_block(&params);
        let store = ChainStore::open_in_memory().unwrap();
        store.ensure_initialized(&gen).unwrap();

        // Build valid body-validated chain: gen -> h1 -> a2.
        let mut hdr1 = gen.header.clone();
        hdr1.prev_hash = gen.header.block_hash();
        hdr1.timestamp += 300;
        let e1 = StoredHeaderEntry {
            height: 1,
            hash: hdr1.block_hash(),
            cum_work: U256::from_u64(10),
            header: hdr1.clone(),
            flags: FLAG_HAS_BODY | FLAG_BODY_VALIDATED,
        };
        store
            .put_header(&e1, Some((0, vec![(1, e1.hash)], e1.hash, 1)))
            .unwrap();

        let mut hdr_a2 = hdr1.clone();
        hdr_a2.prev_hash = e1.hash;
        hdr_a2.timestamp += 300;
        hdr_a2.nonce = 1;
        let ea2 = StoredHeaderEntry {
            height: 2,
            hash: hdr_a2.block_hash(),
            cum_work: U256::from_u64(20),
            header: hdr_a2,
            flags: FLAG_HAS_BODY | FLAG_BODY_VALIDATED,
        };
        store
            .put_header(&ea2, Some((1, vec![(2, ea2.hash)], ea2.hash, 2)))
            .unwrap();

        // Build competing header-only chain: gen -> h1 -> evil2 -> evil3 (heavier!).
        let mut hdr_e2 = hdr1.clone();
        hdr_e2.prev_hash = e1.hash;
        hdr_e2.timestamp += 301;
        hdr_e2.nonce = 2;
        let ee2 = StoredHeaderEntry {
            height: 2,
            hash: hdr_e2.block_hash(),
            cum_work: U256::from_u64(20),
            header: hdr_e2.clone(),
            flags: 0,
        };
        store.put_header(&ee2, None).unwrap();

        let mut hdr_e3 = hdr_e2.clone();
        hdr_e3.prev_hash = ee2.hash;
        hdr_e3.timestamp += 300;
        hdr_e3.nonce = 3;
        let ee3 = StoredHeaderEntry {
            height: 3,
            hash: hdr_e3.block_hash(),
            cum_work: U256::from_u64(30),
            header: hdr_e3,
            flags: 0,
        };
        store
            .put_header(
                &ee3,
                Some((2, vec![(2, ee2.hash), (3, ee3.hash)], ee3.hash, 3)),
            )
            .unwrap();

        assert_eq!(store.meta().unwrap().best_header_hash, ee3.hash);
        assert_eq!(store.meta().unwrap().best_header_height, 3);

        // Invalidate evil2 -> evil3 descendant must also be excluded, restoring best header to a2!
        let new_best = store.mark_header_invalid(&ee2.hash).unwrap();
        assert_eq!(new_best.hash, ea2.hash);
        assert_eq!(new_best.height, 2);
        assert!(store.is_header_invalid(&ee2.hash).unwrap());
        assert!(store.all_invalid_headers().unwrap().contains(&ee2.hash));
        let meta = store.meta().unwrap();
        assert_eq!(meta.best_header_hash, ea2.hash);
        assert_eq!(meta.best_header_height, 2);
        assert_eq!(store.get_best_header_hash_at(2).unwrap(), Some(ea2.hash));
        assert_eq!(store.get_best_header_hash_at(3).unwrap(), None);
    }

    #[test]
    fn sec16_ensure_seen_addrs_synced_errors_corrupt_on_missing_unpruned_block_body() {
        let params = NetworkParams::for_network(Network::Devnet);
        let genesis = genesis_block(&params);
        let store = ChainStore::open_in_memory().unwrap();
        store.ensure_initialized(&genesis).unwrap();

        let addr1 = [0xA1; 32];
        let cb1 = crate::types::Transaction::new_coinbase(1, addr1, 100_000_000);
        let mut hdr1 = genesis.header.clone();
        hdr1.prev_hash = genesis.header.block_hash();
        hdr1.merkle_root = Block::compute_merkle_root(std::slice::from_ref(&cb1));
        hdr1.timestamp += 300;
        let b1 = Block {
            header: hdr1,
            transactions: vec![cb1],
        };
        let h1 = b1.header.block_hash();
        let raw1 = b1.to_bytes();
        let entry1 = StoredHeaderEntry {
            height: 1,
            hash: h1,
            cum_work: U256::from_u64(10),
            header: b1.header.clone(),
            flags: FLAG_HAS_BODY | FLAG_BODY_VALIDATED,
        };
        store
            .commit_block(BlockCommit {
                hash: h1,
                entry: entry1,
                raw_block: &raw1,
                best_header_update: Some((0, vec![(1, h1)], h1, 1)),
                active_update: Some(ActiveChainUpdate {
                    old_tip_height: 0,
                    new_tip_hash: h1,
                    new_tip_height: 1,
                    active_height_updates: vec![(1, h1)],
                    undo_entries: vec![(h1, BlockUndo::default())],
                    utxos_removed: vec![],
                    utxos_added: vec![],
                    txindex_update: None,
                    validated_side_hashes: vec![],
                }),
                prune_keep_blocks: None,
            })
            .unwrap();

        // Corrupt the unpruned DB: remove block 1 body AND clear META_SEEN_ADDRS_TIP_HASH so
        // `ensure_seen_addrs_synced` must scan unpruned active height 1.
        {
            let w = store.db.begin_write().unwrap();
            {
                let mut meta_tbl = w.open_table(META_TABLE).unwrap();
                meta_tbl.remove(META_SEEN_ADDRS_TIP_HASH).unwrap();
                let mut blk_tbl = w.open_table(BLOCKS_TABLE).unwrap();
                blk_tbl.remove(&h1).unwrap();
            }
            w.commit().unwrap();
        }

        let err = store
            .ensure_seen_addrs_synced()
            .expect_err("missing unpruned active block body must fail closed with Corrupt");
        assert!(
            matches!(err, StorageError::Corrupt(ref msg) if msg.contains("height 1")),
            "expected StorageError::Corrupt mentioning height 1, got: {err:?}"
        );

        // Verify META_SEEN_ADDRS_TIP_HASH was NOT marked synced on failure.
        let r = store.db.begin_read().unwrap();
        let meta_tbl = r.open_table(META_TABLE).unwrap();
        assert!(
            meta_tbl.get(META_SEEN_ADDRS_TIP_HASH).unwrap().is_none(),
            "failed seen_addrs sync must not mark tip synced"
        );
    }

    #[test]
    fn sec29_ensure_initialized_rejects_missing_genesis_meta_on_non_empty_db() {
        let params = NetworkParams::for_network(Network::Devnet);
        let genesis = genesis_block(&params);
        let store = ChainStore::open_in_memory().unwrap();
        store.ensure_initialized(&genesis).unwrap();

        // Case 1: Delete META_GENESIS_HASH while other META_TABLE + data tables remain populated.
        {
            let w = store.db.begin_write().unwrap();
            {
                let mut meta_tbl = w.open_table(META_TABLE).unwrap();
                meta_tbl.remove(META_GENESIS_HASH).unwrap();
            }
            w.commit().unwrap();
        }
        let err = store
            .ensure_initialized(&genesis)
            .expect_err("missing META_GENESIS_HASH on non-empty DB must return Corrupt");
        assert!(
            matches!(err, StorageError::Corrupt(_)),
            "expected StorageError::Corrupt, got: {err:?}"
        );

        // Case 2: Clear the ENTIRE META_TABLE while leaving HEADERS_TABLE/BLOCKS_TABLE non-empty.
        {
            let w = store.db.begin_write().unwrap();
            {
                let _ = w.delete_table(META_TABLE).unwrap();
                let _ = w.open_table(META_TABLE).unwrap();
            }
            w.commit().unwrap();
        }
        let err2 = store
            .ensure_initialized(&genesis)
            .expect_err("empty META_TABLE with populated chain tables must return Corrupt");
        assert!(
            matches!(err2, StorageError::Corrupt(_)),
            "expected StorageError::Corrupt, got: {err2:?}"
        );
    }

    #[test]
    fn h2_utxo_batch_and_lock_free_snapshot_lookup() {
        let params = NetworkParams::for_network(Network::Devnet);
        let genesis = genesis_block(&params);
        let store = ChainStore::open_in_memory().unwrap();
        store.ensure_initialized(&genesis).unwrap();

        let op1 = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        };
        let op2 = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 1,
        };
        let op_missing = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 99,
        };
        let u1 = Utxo {
            txid: [0x11; 32],
            output: Output::new_v1([0xAA; 32], 100_000),
            is_coinbase: true,
        };
        let u2 = Utxo {
            txid: [0x11; 32],
            output: Output::new_v1([0xBB; 32], 200_000),
            is_coinbase: false,
        };
        let mut h1 = genesis.header.clone();
        h1.prev_hash = genesis.header.block_hash();
        h1.timestamp += 300;
        let h1_hash = h1.block_hash();
        let entry1 = StoredHeaderEntry {
            height: 1,
            hash: h1_hash,
            cum_work: U256::from_u64(5),
            header: h1,
            flags: FLAG_HAS_BODY | FLAG_BODY_VALIDATED,
        };
        store
            .commit_block(BlockCommit {
                hash: h1_hash,
                entry: entry1,
                raw_block: &[],
                best_header_update: Some((0, vec![(1, h1_hash)], h1_hash, 1)),
                active_update: Some(ActiveChainUpdate {
                    old_tip_height: 0,
                    new_tip_hash: h1_hash,
                    new_tip_height: 1,
                    active_height_updates: vec![(1, h1_hash)],
                    undo_entries: vec![],
                    utxos_removed: vec![],
                    utxos_added: vec![(op1, u1.clone()), (op2, u2.clone())],
                    txindex_update: None,
                    validated_side_hashes: vec![],
                }),
                prune_keep_blocks: None,
            })
            .unwrap();

        // Single-read-txn batch lookup preserves exact ordering and None holes.
        let batch = store.get_utxos_batch(&[op1, op_missing, op2]).unwrap();
        assert_eq!(batch, vec![Some(u1.clone()), None, Some(u2.clone())]);

        // with_utxo_table resolves multiple inputs in one read transaction.
        let sum = store
            .with_utxo_table::<u64, StorageError, _>(|lookup| {
                let a = lookup(&op1)?.unwrap().output.amount;
                let b = lookup(&op2)?.unwrap().output.amount;
                Ok(a + b)
            })
            .unwrap();
        assert_eq!(sum, 300_000);

        // Lock-free UtxoReadHandle captures consistent tip_hash + utxos and short-circuits on miss.
        let handle = store.utxo_read_handle();
        let snap = handle.resolve_utxos_snapshot(&[op1, op2]).unwrap();
        assert_eq!(snap.tip_hash, h1_hash);
        assert_eq!(snap.tip_height, 1);
        assert_eq!(snap.utxos, vec![Some(u1.clone()), Some(u2.clone())]);

        let snap_miss = handle
            .resolve_utxos_snapshot(&[op1, op_missing, op2])
            .unwrap();
        assert_eq!(snap_miss.tip_hash, h1_hash);
        assert_eq!(snap_miss.utxos, vec![Some(u1), None, None]);
    }

    #[test]
    fn l13_mark_header_invalid_non_best_fast_path_and_tiebreak() {
        let params = NetworkParams::for_network(Network::Devnet);
        let gen = genesis_block(&params);
        let store = ChainStore::open_in_memory().unwrap();
        store.ensure_initialized(&gen).unwrap();

        // Active height 1 (validated) -> best header.
        let mut hdr1 = gen.header.clone();
        hdr1.prev_hash = gen.header.block_hash();
        hdr1.timestamp += 300;
        let e1 = StoredHeaderEntry {
            height: 1,
            hash: hdr1.block_hash(),
            cum_work: U256::from_u64(10),
            header: hdr1.clone(),
            flags: FLAG_HAS_BODY | FLAG_BODY_VALIDATED,
        };
        store
            .put_header(&e1, Some((0, vec![(1, e1.hash)], e1.hash, 1)))
            .unwrap();

        // Non-best side branch header at height 1.
        let mut hdr_side = gen.header.clone();
        hdr_side.prev_hash = gen.header.block_hash();
        hdr_side.timestamp += 301;
        hdr_side.nonce = 99;
        let eside = StoredHeaderEntry {
            height: 1,
            hash: hdr_side.block_hash(),
            cum_work: U256::from_u64(10),
            header: hdr_side,
            flags: FLAG_HAS_BODY,
        };
        store.put_header(&eside, None).unwrap();

        // Invalidating non-best side header preserves best_header and clears side header flags.
        let best_after = store.mark_header_invalid(&eside.hash).unwrap();
        assert_eq!(best_after.hash, e1.hash);
        assert!(store.is_header_invalid(&eside.hash).unwrap());
        let cleared = store.get_header_entry(&eside.hash).unwrap().unwrap();
        assert!(!cleared.has_body() && !cleared.is_body_validated());
    }

    #[test]
    fn l14_prune_minimum_and_seen_addrs_sync_guards() {
        let params = NetworkParams::for_network(Network::Devnet);
        let genesis = genesis_block(&params);
        let store = ChainStore::open_in_memory().unwrap();
        store.ensure_initialized(&genesis).unwrap();

        // prune_to_keep strictly enforces MIN_PRUNE_KEEP.
        assert!(matches!(
            store.prune_to_keep(MIN_PRUNE_KEEP - 1),
            Err(StorageError::InvalidPruneKeep {
                keep,
                min: MIN_PRUNE_KEEP
            }) if keep == MIN_PRUNE_KEEP - 1
        ));
        assert_eq!(store.prune_to_keep(MIN_PRUNE_KEEP).unwrap(), 0);

        // Commit block 1 and block 2 while META_SEEN_ADDRS_TIP_HASH is missing (unsynced DB):
        // commit_block MUST NOT falsely stamp META_SEEN_ADDRS_TIP_HASH!
        let make_cb_block = |height: u64, prev: Hash32, addr: Hash32, ts: u64| {
            let cb = crate::types::Transaction::new_coinbase(height, addr, 100_000_000);
            let mut hdr = genesis.header.clone();
            hdr.prev_hash = prev;
            hdr.merkle_root = Block::compute_merkle_root(std::slice::from_ref(&cb));
            hdr.timestamp = ts;
            Block {
                header: hdr,
                transactions: vec![cb],
            }
        };

        let addr1 = [0x11; 32];
        let b1 = make_cb_block(
            1,
            genesis.header.block_hash(),
            addr1,
            genesis.header.timestamp + 300,
        );
        let h1 = b1.header.block_hash();
        let raw1 = b1.to_bytes();

        // commit_block rejects unsafe small prune_keep_blocks < MIN_PRUNE_KEEP.
        assert!(matches!(
            store.commit_block(BlockCommit {
                hash: h1,
                entry: StoredHeaderEntry {
                    height: 1,
                    hash: h1,
                    cum_work: U256::from_u64(10),
                    header: b1.header.clone(),
                    flags: FLAG_HAS_BODY | FLAG_BODY_VALIDATED,
                },
                raw_block: &raw1,
                best_header_update: None,
                active_update: None,
                prune_keep_blocks: Some(3),
            }),
            Err(StorageError::InvalidPruneKeep {
                keep: 3,
                min: MIN_PRUNE_KEEP
            })
        ));

        // Clear META_SEEN_ADDRS_TIP_HASH to simulate an unsynced upgraded database.
        {
            let w = store.db.begin_write().unwrap();
            {
                let mut meta_tbl = w.open_table(META_TABLE).unwrap();
                meta_tbl.remove(META_SEEN_ADDRS_TIP_HASH).unwrap();
            }
            w.commit().unwrap();
        }

        // Committing block 1 when seen_addrs was NOT synced must NOT mark META_SEEN_ADDRS_TIP_HASH!
        store
            .commit_block(BlockCommit {
                hash: h1,
                entry: StoredHeaderEntry {
                    height: 1,
                    hash: h1,
                    cum_work: U256::from_u64(10),
                    header: b1.header.clone(),
                    flags: FLAG_HAS_BODY | FLAG_BODY_VALIDATED,
                },
                raw_block: &raw1,
                best_header_update: Some((0, vec![(1, h1)], h1, 1)),
                active_update: Some(ActiveChainUpdate {
                    old_tip_height: 0,
                    new_tip_hash: h1,
                    new_tip_height: 1,
                    active_height_updates: vec![(1, h1)],
                    undo_entries: vec![(h1, BlockUndo::default())],
                    utxos_removed: vec![],
                    utxos_added: vec![],
                    txindex_update: None,
                    validated_side_hashes: vec![],
                }),
                prune_keep_blocks: None,
            })
            .unwrap();
        {
            let r = store.db.begin_read().unwrap();
            let meta_tbl = r.open_table(META_TABLE).unwrap();
            assert!(
                meta_tbl.get(META_SEEN_ADDRS_TIP_HASH).unwrap().is_none(),
                "commit_block must not stamp META_SEEN_ADDRS_TIP_HASH when previously unsynced"
            );
        }

        // Now backfill on an unpruned DB -> incomplete flag stays false and addr1 is indexed.
        let added = store.ensure_seen_addrs_synced().unwrap();
        assert_eq!(added, 1);
        assert!(!store.seen_addrs_incomplete().unwrap());
        assert_eq!(store.seen_addrs_pruned_below().unwrap(), 0);
        assert_eq!(store.seen_addresses(&[addr1]).unwrap(), vec![addr1]);

        // Commit block 2 & block 3 with unsafe small prune keep=1 so height 1..=2 are pruned.
        let addr2 = [0x22; 32];
        let b2 = make_cb_block(2, h1, addr2, b1.header.timestamp + 300);
        let h2 = b2.header.block_hash();
        let raw2 = b2.to_bytes();
        let pruned_below = store
            .commit_block_unsafe_small_prune(BlockCommit {
                hash: h2,
                entry: StoredHeaderEntry {
                    height: 2,
                    hash: h2,
                    cum_work: U256::from_u64(20),
                    header: b2.header.clone(),
                    flags: FLAG_HAS_BODY | FLAG_BODY_VALIDATED,
                },
                raw_block: &raw2,
                best_header_update: Some((1, vec![(2, h2)], h2, 2)),
                active_update: Some(ActiveChainUpdate {
                    old_tip_height: 1,
                    new_tip_hash: h2,
                    new_tip_height: 2,
                    active_height_updates: vec![(2, h2)],
                    undo_entries: vec![(h2, BlockUndo::default())],
                    utxos_removed: vec![],
                    utxos_added: vec![],
                    txindex_update: None,
                    validated_side_hashes: vec![],
                }),
                prune_keep_blocks: Some(1),
            })
            .unwrap();
        assert_eq!(pruned_below, 2);

        // Simulate upgrading an already-pruned DB that had no META_SEEN_ADDRS_TIP_HASH yet.
        {
            let w = store.db.begin_write().unwrap();
            {
                let mut meta_tbl = w.open_table(META_TABLE).unwrap();
                meta_tbl.remove(META_SEEN_ADDRS_TIP_HASH).unwrap();
            }
            w.commit().unwrap();
        }
        store.ensure_seen_addrs_synced().unwrap();
        assert!(store.seen_addrs_incomplete().unwrap());
        assert_eq!(store.seen_addrs_pruned_below().unwrap(), 2);
    }
}

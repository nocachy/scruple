use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use scruple_cash_core::{
    compute_htlc_digest, compute_htlc_sha256_digest, effective_supported_lock_tags, CustodyMode,
    FederationStatus, HtlcLock, HtlcSha256Lock, LockDescriptor, MeltSpeed, MeltState,
    MintQuoteState, P2pkLock, DEFAULT_RESTORE_GAP_LIMIT, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256,
    LOCK_TAG_P2PK, MAX_MEMO_LEN, MAX_SWAP_INPUTS, PK_LEN,
};
pub use scruple_cash_wallet::DEFAULT_SOFT_BALANCE_CAP_GRAINS;

fn default_supported_lock_tags() -> Vec<u8> {
    effective_supported_lock_tags(&[])
}

use crate::params::Network;

/// Kind of chronological eCash activity entry stored in `activity.json` (metadata-only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EcashActivityKind {
    Sent,
    Received,
    Deposit,
    Withdraw,
    Reclaimed,
}

/// Unified chronological eCash activity entry stored in `activity.json` (zero secrets/tokens).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcashActivityRecord {
    pub id: String,
    pub kind: EcashActivityKind,
    pub fed_id: String,
    pub amount_grains: u64,
    pub fee_grains: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l1_txid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quote_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_id: Option<String>,
    pub timestamp_unix: u64,
}

/// Lifecycle state of a sent outgoing bearer token tracked in `outgoing.enc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OutgoingTokenStatus {
    Unclaimed,
    Claimed,
    Reclaimed,
}

/// Persisted outgoing bearer token stored in the encrypted wallet outbox so users can
/// inspect, re-share, check claim status, or 1-click reclaim sent tokens until claimed.
/// Zeroized on drop and redacted in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct OutgoingTokenRecord {
    #[zeroize(skip)]
    pub id: String,
    #[zeroize(skip)]
    pub fed_id: String,
    #[zeroize(skip)]
    pub amount_grains: u64,
    #[zeroize(skip)]
    pub fee_grains: u64,
    #[zeroize(skip)]
    pub memo: String,
    /// Sensitive `scashA...` bearer token string (zeroized on drop, redacted in `Debug`).
    pub token: String,
    #[zeroize(skip)]
    pub tree_id: u32,
    #[zeroize(skip)]
    pub leaf_indices: Vec<u32>,
    /// Lowercase hex 32-byte nullifiers of the bearer note(s), used to detect recipient claims via `/v1/checkstate`.
    #[zeroize(skip)]
    pub nullifiers_hex: Vec<String>,
    #[zeroize(skip)]
    pub created_unix: u64,
    #[zeroize(skip)]
    pub status: OutgoingTokenStatus,
    /// Deterministic `send_counters` index when derived via `scruple-ecash-send-secret-v1`
    /// (`None` for legacy pre-upgrade random-secret records).
    #[zeroize(skip)]
    #[serde(default)]
    pub send_counter: Option<u32>,
    /// `true` for lock-protected outgoing tokens (P2PK/HTLC) that cannot be reclaimed as bearer tokens.
    #[zeroize(skip)]
    #[serde(default)]
    pub has_lock_descriptor: bool,
}

impl std::fmt::Debug for OutgoingTokenRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutgoingTokenRecord")
            .field("id", &self.id)
            .field("fed_id", &self.fed_id)
            .field("amount_grains", &self.amount_grains)
            .field("fee_grains", &self.fee_grains)
            .field("memo", &self.memo)
            .field("token", &"[REDACTED]")
            .field("tree_id", &self.tree_id)
            .field("leaf_indices", &self.leaf_indices)
            .field("nullifiers_hex", &self.nullifiers_hex)
            .field("created_unix", &self.created_unix)
            .field("status", &self.status)
            .field("send_counter", &self.send_counter)
            .field("has_lock_descriptor", &self.has_lock_descriptor)
            .finish()
    }
}

/// Sidecar preferences persisted in `meta.json` (zero secrets).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcashMeta {
    #[serde(default)]
    pub default_mint_dismissed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_fed_id: Option<String>,
}

/// Summary view of a joined federation mint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederationSummary {
    pub federation_id: String,
    pub display_name: String,
    pub network: String,
    pub status: FederationStatus,
    pub migration_target_fed_id: Option<String>,
    pub migration_deadline_unix: Option<u64>,
    pub custody_mode: CustodyMode,
    pub threshold: u8,
    pub guardians_total: u8,
    pub guardian_urls: Vec<String>,
    pub guardian_names: Vec<String>,
    pub active_tree_id: u32,
    pub retired_tree_count: usize,
    pub earliest_retired_sunset_unix: Option<u64>,
    pub retired_note_count: usize,
    pub retired_grains: u64,
    pub swap_fee_grains: u64,
    pub min_melt_fee_reserve_grains: u64,
    pub min_mint_grains: u64,
    pub max_mint_grains: u64,
    pub min_melt_grains: u64,
    pub max_melt_grains: u64,
    pub standard_confirmations: u64,
    pub melt_batch_interval_secs: u64,
    pub epoch_id: u64,
    pub epoch_timestamp: u64,
    pub available_grains: u64,
    #[serde(default)]
    pub pending_send_grains: u64,
    #[serde(default)]
    pub unclaimed_sent_grains: u64,
    pub pending_melt_grains: u64,
    pub pending_change_grains: u64,
    pub pending_withdrawal_grains: u64,
    pub unspent_note_count: usize,
    #[serde(default)]
    pub pending_send_count: usize,
    #[serde(default)]
    pub unclaimed_sent_count: usize,
    pub soft_balance_cap_grains: u64,
    pub is_default: bool,
    pub needs_consolidation: bool,
    /// Supported conditional lock descriptor wire tags advertised by this federation
    /// (defaults to `[LOCK_TAG_P2PK, LOCK_TAG_HTLC]` when older mints omit `supported_lock_tags`).
    #[serde(default = "default_supported_lock_tags")]
    pub supported_lock_tags: Vec<u8>,
}

impl FederationSummary {
    /// Return the canonical sorted, deduplicated list of supported conditional lock descriptor
    /// wire tags for this federation (normalizing empty/omitted tags to `[0x01, 0x02]`).
    pub fn effective_supported_lock_tags(&self) -> Vec<u8> {
        effective_supported_lock_tags(&self.supported_lock_tags)
    }

    /// Return whether this federation advertises support for conditional lock descriptor `tag`.
    ///
    /// Empty `supported_lock_tags` implicitly supports only [`LOCK_TAG_P2PK`] (`0x01`) and
    /// [`LOCK_TAG_HTLC`] (`0x02`).
    pub fn supports_lock_tag(&self, tag: u8) -> bool {
        self.effective_supported_lock_tags().contains(&tag)
    }

    /// Return whether this federation advertises Lightning-compatible SHA-256 HTLC support (`0x03`).
    pub fn supports_sha256_htlc(&self) -> bool {
        self.supports_lock_tag(LOCK_TAG_HTLC_SHA256)
    }
}

/// Summary view of a tracked eCash note (zero secret material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteSummary {
    pub id: String,
    pub fed_id: String,
    pub tree_id: u32,
    pub leaf_index: u32,
    pub amount_grains: u64,
    pub state: String,
    pub pending_melt_quote_id: Option<String>,
    pub is_bearer: bool,
    pub is_retired_tree: bool,
}

/// View of a tracked L1 -> eCash deposit quote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDepositView {
    pub fed_id: String,
    pub quote_id: String,
    pub address: String,
    pub amount_grains: u64,
    pub credited_grains: u64,
    pub confirmations: u64,
    pub required_confirmations: u64,
    pub state: MintQuoteState,
    pub expiry_unix: u64,
    pub monitor_until_unix: u64,
    pub l1_txid: Option<String>,
    pub additional_quote_ids: Vec<String>,
}

/// View of a tracked eCash -> L1 withdrawal (melt).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingWithdrawalView {
    pub fed_id: String,
    pub quote_id: String,
    pub request_id: String,
    pub target_address: String,
    pub amount_grains: u64,
    pub fee_reserve_grains: u64,
    pub pending_change_grains: u64,
    pub state: MeltState,
    pub l1_txid: Option<String>,
    pub confirmations: u64,
    pub required_confirmations: u64,
}

/// View of an interrupted write-ahead outgoing send awaiting `recover_pending()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSendView {
    pub request_id: String,
    pub fed_id: String,
    pub amount_grains: u64,
    pub change_grains: u64,
    pub fee_grains: u64,
    pub memo: String,
    pub input_note_count: usize,
}

/// Full point-in-time snapshot of an `EcashSession` for CLI display and GUI rendering.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EcashSnapshot {
    pub network: Network,
    pub sqisign_pubkey_hex: String,
    pub default_soft_balance_cap_grains: u64,
    pub total_available_grains: u64,
    #[serde(default)]
    pub total_pending_send_grains: u64,
    #[serde(default)]
    pub total_unclaimed_sent_grains: u64,
    pub total_pending_change_grains: u64,
    pub total_pending_deposit_grains: u64,
    pub total_pending_withdrawal_grains: u64,
    pub total_pending_melt_grains: u64,
    pub selected_fed_id: Option<String>,
    pub default_mint_dismissed: bool,
    pub federations: Vec<FederationSummary>,
    pub notes: Vec<NoteSummary>,
    pub pending_deposits: Vec<PendingDepositView>,
    pub pending_withdrawals: Vec<PendingWithdrawalView>,
    #[serde(default)]
    pub pending_sends: Vec<PendingSendView>,
    pub outgoing_tokens: Vec<OutgoingTokenRecord>,
    pub activity: Vec<EcashActivityRecord>,
}

/// Result of joining a federation mint (with optional deterministic balance restore).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinResult {
    pub federation: FederationSummary,
    pub restore: Option<RestoreResult>,
}

/// Summary returned when removing/leaving a federation mint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaveSummary {
    pub fed_id: String,
    pub removed_available_grains: u64,
    pub removed_notes: usize,
    pub removed_pending_deposits: usize,
    pub removed_pending_withdrawals: usize,
    #[serde(default)]
    pub removed_pending_sends: usize,
    pub removed_outgoing_tokens: usize,
    pub dismissed_default_mint: bool,
}

/// Summary of syncing a single federation (metadata, note states, quotes, melts, outgoing tokens).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncSummary {
    pub fed_id: String,
    pub updated_notes: usize,
    pub polled_deposits: usize,
    pub polled_withdrawals: usize,
    pub outgoing_claimed_count: usize,
    pub newly_confirmed_withdrawals: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Result of claiming a `PAID` deposit quote into an eCash note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimResult {
    pub fed_id: String,
    pub quote_id: String,
    pub amount_grains: u64,
    pub tree_id: u32,
    pub leaf_index: u32,
}

/// Result of creating an outgoing `scashA...` bearer token. Zeroizes token secret on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SendTokenResult {
    #[zeroize(skip)]
    pub outgoing_id: String,
    #[zeroize(skip)]
    pub fed_id: String,
    /// Sensitive `scashA...` bearer token string (zeroized on drop, redacted in `Debug`).
    pub token: String,
    #[zeroize(skip)]
    pub amount_grains: u64,
    #[zeroize(skip)]
    pub fee_grains: u64,
    #[zeroize(skip)]
    pub change_grains: u64,
    #[zeroize(skip)]
    pub memo: String,
    #[zeroize(skip)]
    pub consolidated_swaps: usize,
}

impl std::fmt::Debug for SendTokenResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendTokenResult")
            .field("outgoing_id", &self.outgoing_id)
            .field("fed_id", &self.fed_id)
            .field("token", &"[REDACTED]")
            .field("amount_grains", &self.amount_grains)
            .field("fee_grains", &self.fee_grains)
            .field("change_grains", &self.change_grains)
            .field("memo", &self.memo)
            .field("consolidated_swaps", &self.consolidated_swaps)
            .finish()
    }
}

/// Offline zero-network preview decoded from a `scashA...` token (or URI-prefixed variant).
/// Zeroizes `normalized_token` on drop and redacts it in `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TokenPreview {
    #[zeroize(skip)]
    pub version: u8,
    #[zeroize(skip)]
    pub suite_id: u8,
    #[zeroize(skip)]
    pub fed_id: String,
    #[zeroize(skip)]
    pub gateway_url: String,
    #[zeroize(skip)]
    pub memo: String,
    #[zeroize(skip)]
    pub note_count: usize,
    #[zeroize(skip)]
    pub total_amount_grains: u64,
    #[zeroize(skip)]
    pub has_lock_descriptor: bool,
    /// Decoded conditional lock descriptors present on notes in this token (empty for bearer tokens).
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lock_descriptors: Vec<LockDescriptor>,
    /// Sensitive normalized `scashA...` bearer token string (zeroized on drop, redacted in `Debug`).
    pub normalized_token: String,
}

impl TokenPreview {
    /// Return `true` if any note in this token is locked with a BLAKE3 (`0x02`) or SHA-256 (`0x03`) HTLC.
    pub fn has_htlc_lock(&self) -> bool {
        self.lock_descriptors
            .iter()
            .any(|d| matches!(d, LockDescriptor::Htlc(_) | LockDescriptor::HtlcSha256(_)))
    }

    /// Return `true` if any note in this token is locked with a Lightning-compatible SHA-256 HTLC (`0x03`).
    pub fn has_sha256_htlc_lock(&self) -> bool {
        self.lock_descriptors
            .iter()
            .any(|d| matches!(d, LockDescriptor::HtlcSha256(_)))
    }
}

impl std::fmt::Debug for TokenPreview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenPreview")
            .field("version", &self.version)
            .field("suite_id", &self.suite_id)
            .field("fed_id", &self.fed_id)
            .field("gateway_url", &self.gateway_url)
            .field("memo", &self.memo)
            .field("note_count", &self.note_count)
            .field("total_amount_grains", &self.total_amount_grains)
            .field("has_lock_descriptor", &self.has_lock_descriptor)
            .field("lock_descriptors", &self.lock_descriptors)
            .field("normalized_token", &"[REDACTED]")
            .finish()
    }
}

/// Result of receiving/claiming (or reclaiming) a bearer token via mandatory swap-on-receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiveTokenResult {
    pub fed_id: String,
    pub amount_grains: u64,
    pub gross_amount_grains: u64,
    pub fee_grains: u64,
    pub memo: String,
    pub tree_id: u32,
    pub leaf_index: u32,
    pub auto_joined: bool,
}

/// Result of migrating unspent notes from retired trees into the active tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrateResult {
    pub fed_id: String,
    pub migrated_count: usize,
}

/// Result of deterministically restoring seed-derived notes and unclaimed outgoing
/// sent tokens from a federation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreResult {
    pub fed_id: String,
    pub trees_scanned: Vec<u32>,
    pub total_hints_found: usize,
    pub unspent_notes_restored: usize,
    pub restored_balance_grains: u64,
    #[serde(default)]
    pub unclaimed_sent_tokens_restored: usize,
    #[serde(default)]
    pub unclaimed_sent_grains: u64,
}

/// Detailed calculation of maximum sendable or withdrawable grains on a federation,
/// accounting for fees, limits, and the 4-input single-tree STARK limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaxAmountQuote {
    /// Maximum amount spendable in a single transaction right now (<= 4 inputs in one tree).
    pub max_grains: u64,
    /// Fee (swap fee or melt fee reserve) deducted for this operation.
    pub fee_grains: u64,
    /// `true` if fragmenting across >4 notes or multiple trees prevents sweeping full balance in 1 tx.
    pub needs_consolidation: bool,
    /// Estimated maximum amount spendable after consolidating/migrating fragmented notes.
    pub max_after_consolidation_grains: u64,
    /// Estimated number of consolidation/migration rounds required to reach `max_after_consolidation_grains`.
    pub estimated_consolidation_swaps: usize,
}

/// Summary of recovering interrupted write-ahead operations (sends, mints, receives, melts).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub recovered_sends: usize,
    pub recovered_mints: usize,
    pub recovered_receives: usize,
    pub recovered_melts: usize,
    pub errors: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn federation_summary_effective_supported_lock_tags_delegates_to_core() {
        let base_json = serde_json::json!({
            "federation_id": "00".repeat(32),
            "display_name": "Test Mint",
            "network": "testnet",
            "status": "ACTIVE",
            "migration_target_fed_id": null,
            "migration_deadline_unix": null,
            "custody_mode": "single_node_dev",
            "threshold": 1,
            "guardians_total": 1,
            "guardian_urls": ["https://mint.example"],
            "guardian_names": ["g0"],
            "active_tree_id": 0,
            "retired_tree_count": 0,
            "earliest_retired_sunset_unix": null,
            "retired_note_count": 0,
            "retired_grains": 0,
            "swap_fee_grains": 1,
            "min_melt_fee_reserve_grains": 5000,
            "min_mint_grains": 5000,
            "max_mint_grains": 100_000_000_000u64,
            "min_melt_grains": 5000,
            "max_melt_grains": 50_000_000_000u64,
            "standard_confirmations": 1,
            "melt_batch_interval_secs": 120,
            "epoch_id": 1,
            "epoch_timestamp": 1_750_000_000u64,
            "available_grains": 0,
            "pending_melt_grains": 0,
            "pending_change_grains": 0,
            "pending_withdrawal_grains": 0,
            "unspent_note_count": 0,
            "soft_balance_cap_grains": DEFAULT_SOFT_BALANCE_CAP_GRAINS,
            "is_default": false,
            "needs_consolidation": false
        });
        let mut summary: FederationSummary = serde_json::from_value(base_json).unwrap();
        assert_eq!(
            summary.supported_lock_tags,
            vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC]
        );
        assert_eq!(
            summary.effective_supported_lock_tags(),
            vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC]
        );
        assert!(summary.supports_lock_tag(LOCK_TAG_P2PK));
        assert!(summary.supports_lock_tag(LOCK_TAG_HTLC));
        assert!(!summary.supports_sha256_htlc());

        summary.supported_lock_tags.clear();
        assert_eq!(
            summary.effective_supported_lock_tags(),
            vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC]
        );
        assert!(summary.supports_lock_tag(LOCK_TAG_HTLC));
        assert!(!summary.supports_sha256_htlc());

        summary.supported_lock_tags = vec![
            LOCK_TAG_HTLC_SHA256,
            LOCK_TAG_P2PK,
            LOCK_TAG_HTLC,
            LOCK_TAG_HTLC_SHA256,
        ];
        assert_eq!(
            summary.effective_supported_lock_tags(),
            vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256]
        );
        assert!(summary.supports_sha256_htlc());
    }
}

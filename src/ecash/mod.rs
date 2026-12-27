//! Core SIP-0002 post-quantum federated eCash engine for Scruple (CLI & GUI).
//!
//! Wraps `scruple-cash-core` and `scruple-cash-wallet` behind a clean, synchronous
//! (`Result<T, EcashError>`) [`EcashSession`] API with:
//! - Deterministic per-wallet, per-seed, per-network sidecar storage (`<wallet>.ecash/<seed_fp>/<net>/`)
//! - Shared 24-word BIP-39 recovery seed with the L1 wallet (one backup recovers Saving + Spending)
//! - Synchronized Argon2id + ChaCha20-Poly1305 encryption (`wallet.json`, including canonical encrypted `sent_tokens` outbox, with transparent legacy `outgoing.enc` migration)
//! - Advisory OS file locking (`.lock`) so CLI and GUI cannot race
//! - Default mint auto-onboarding (`The Nostr Mint` on Mainnet, `Scruple Testnet Mint` on Testnet)
//! - Deterministic outgoing sent-token recovery (`scruple-ecash-send-secret-v1`) + encrypted Outbox + 1-click reclaim + automatic note consolidation

pub mod error;
pub mod session;
pub mod storage;
pub mod token;
pub mod types;

pub use error::EcashError;
pub use session::{
    normalize_mint_url, parse_mint_urls, rekey_ecash_passphrase,
    rekey_ecash_passphrase as rekey_passphrase, EcashSession,
};
pub use storage::{
    ecash_network_dir, ecash_root_dir, ecash_sidecar_dir, EcashDirLock, ACTIVITY_FILE, LOCK_FILE,
    META_FILE, OUTGOING_FILE,
};
pub use token::{
    decode_token_preview, format_lock_descriptor_summary, format_lock_tag_name,
    lock_descriptor_type_name, normalize_token_input, strip_prefix_ignore_ascii_case,
};
pub use types::{
    compute_htlc_digest, compute_htlc_sha256_digest, effective_supported_lock_tags, ClaimResult,
    CustodyMode, EcashActivityKind, EcashActivityRecord, EcashMeta, EcashSnapshot,
    FederationStatus, FederationSummary, HtlcLock, HtlcSha256Lock, JoinResult, LeaveSummary,
    LockDescriptor, MaxAmountQuote, MeltSpeed, MeltState, MigrateResult, MintQuoteState,
    NoteSummary, OutgoingTokenRecord, OutgoingTokenStatus, P2pkLock, PendingDepositView,
    PendingSendView, PendingWithdrawalView, ReceiveTokenResult, RecoveryReport, RestoreResult,
    SendTokenResult, SyncSummary, TokenPreview, DEFAULT_RESTORE_GAP_LIMIT,
    DEFAULT_SOFT_BALANCE_CAP_GRAINS, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256, LOCK_TAG_P2PK,
    MAX_MEMO_LEN, MAX_SWAP_INPUTS, PK_LEN,
};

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
    parse_mint_urls, rekey_ecash_passphrase, rekey_ecash_passphrase as rekey_passphrase,
    EcashSession,
};
pub use storage::{
    ecash_network_dir, ecash_root_dir, ecash_sidecar_dir, EcashDirLock, ACTIVITY_FILE, LOCK_FILE,
    META_FILE, OUTGOING_FILE,
};
pub use token::{decode_token_preview, normalize_token_input};
pub use types::{
    ClaimResult, CustodyMode, EcashActivityKind, EcashActivityRecord, EcashMeta, EcashSnapshot,
    FederationStatus, FederationSummary, JoinResult, LeaveSummary, MaxAmountQuote, MeltSpeed,
    MeltState, MigrateResult, MintQuoteState, NoteSummary, OutgoingTokenRecord,
    OutgoingTokenStatus, PendingDepositView, PendingSendView, PendingWithdrawalView,
    ReceiveTokenResult, RecoveryReport, RestoreResult, SendTokenResult, SyncSummary, TokenPreview,
    DEFAULT_RESTORE_GAP_LIMIT, DEFAULT_SOFT_BALANCE_CAP_GRAINS, MAX_MEMO_LEN, MAX_SWAP_INPUTS,
};

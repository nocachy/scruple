use thiserror::Error;

/// Unified error type for Scruple SIP-0002 eCash operations.
#[derive(Debug, Error)]
pub enum EcashError {
    #[error(
        "this wallet does not store a 24-word recovery phrase; create or restore a standard HD wallet to use eCash with unified backup"
    )]
    WalletMissingMnemonic,

    #[error(
        "eCash store at {0} is already open in another process (close scruple-gui or the other scruple process first)"
    )]
    Locked(String),

    #[error("decryption failed (wrong passphrase or corrupted eCash store)")]
    WrongPassphrase,

    #[error("federation not found: {0}")]
    FederationNotFound(String),

    #[error("federation query '{0}' matched multiple joined mints; specify a longer federation ID prefix or full ID")]
    AmbiguousFederation(String),

    #[error("no eCash mint is selected or joined")]
    NoFederationSelected,

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("invalid L1 address: {0}")]
    InvalidAddress(String),

    #[error("invalid eCash token: {0}")]
    InvalidToken(String),

    #[error("outgoing token not found: {0}")]
    OutgoingTokenNotFound(String),

    #[error("outgoing token '{0}' is already claimed or reclaimed")]
    OutgoingTokenAlreadyResolved(String),

    #[error("outgoing token has already been claimed by the recipient")]
    OutgoingTokenAlreadyClaimed,

    #[error("insufficient eCash balance: need {needed} grains, available {available} grains")]
    InsufficientBalance { needed: u64, available: u64 },

    #[error(
        "soft balance cap exceeded for federation {fed_id}: current {current_grains} + incoming {incoming_grains} > cap {cap_grains} grains"
    )]
    SoftBalanceCapExceeded {
        fed_id: String,
        current_grains: u64,
        incoming_grains: u64,
        cap_grains: u64,
    },

    #[error("eCash storage error: {0}")]
    Storage(String),

    #[error(
        "deposit claim authorization failed ({detail}): this wallet cannot sign for the quote's owner key (HTTP 401, code 1007 MINT_AUTH_FAILED)"
    )]
    MintAuthFailed { detail: String },

    #[error(
        "legacy deposit quote cannot be claimed automatically ({detail}): created before mint quote owner-authentication was enabled; contact the mint operator for recovery"
    )]
    LegacyUnboundMintQuote { detail: String },

    #[error("eCash operation failed: {0}")]
    Wallet(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("L1 wallet error: {0}")]
    L1Wallet(#[from] crate::wallet::WalletError),
}

impl EcashError {
    /// Returns `true` for permanent deposit claim errors (HTTP 401 / code 1007 `MINT_AUTH_FAILED`,
    /// wallet key mismatch, or pre-upgrade legacy unbound quotes with `claim_pubkey: None`) that
    /// must not be retried indefinitely by background auto-claim loops.
    pub fn is_permanent_mint_claim_error(&self) -> bool {
        matches!(
            self,
            Self::MintAuthFailed { .. } | Self::LegacyUnboundMintQuote { .. }
        )
    }
}

impl From<scruple_cash_wallet::WalletError> for EcashError {
    fn from(err: scruple_cash_wallet::WalletError) -> Self {
        use scruple_cash_wallet::WalletError as W;
        match err {
            W::Crypto(_) => EcashError::WrongPassphrase,
            W::UnknownFederation(fed) => EcashError::FederationNotFound(fed),
            W::InsufficientBalance { needed, available } => {
                EcashError::InsufficientBalance { needed, available }
            }
            W::SoftBalanceCapExceeded {
                fed_id,
                current_grains,
                incoming_grains,
                cap_grains,
            } => EcashError::SoftBalanceCapExceeded {
                fed_id,
                current_grains,
                incoming_grains,
                cap_grains,
            },
            W::Api {
                status: 401,
                code: 1007,
                detail,
            } => EcashError::MintAuthFailed { detail },
            W::InvalidResponse(msg) if msg.contains("has no bound claim_pubkey") => {
                EcashError::LegacyUnboundMintQuote { detail: msg }
            }
            W::InvalidArgument(msg) if msg.contains("does not own the SQIsign claim_pubkey") => {
                EcashError::MintAuthFailed { detail: msg }
            }
            W::InvalidArgument(msg) => EcashError::InvalidArgument(msg),
            W::Storage(msg) => EcashError::Storage(msg),
            W::WalletInUse(msg) => EcashError::Locked(msg),
            other => EcashError::Wallet(other.to_string()),
        }
    }
}

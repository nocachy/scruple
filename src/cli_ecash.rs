//! CLI implementation for `scruple ecash` (alias `scruple spending`).
//!
//! Provides a complete, human-friendly (and `--json`-scriptable) interface to
//! [`scruple::ecash::EcashSession`] for SIP-0002 post-quantum federated eCash:
//! balances, mint management, bearer-token send/receive/decode/reclaim,
//! Saving (L1) <-> Spending (eCash) deposits & withdrawals, pending transfers,
//! and chronological Spending history.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{ArgGroup, Args, Subcommand, ValueEnum};
use serde::Serialize;

use scruple::crypto::{format_address_bech32m, parse_address_for_network};
use scruple::ecash::{
    decode_token_preview, format_lock_descriptor_summary, format_lock_tag_name,
    lock_descriptor_type_name, parse_mint_urls, CustodyMode, EcashActivityKind, EcashError,
    EcashSession, EcashSnapshot, FederationStatus, FederationSummary, LeaveSummary, LockDescriptor,
    MeltSpeed, MeltState, MintQuoteState, OutgoingTokenStatus, PendingDepositView,
    PendingWithdrawalView, TokenPreview, DEFAULT_RESTORE_GAP_LIMIT,
    DEFAULT_SOFT_BALANCE_CAP_GRAINS, PK_LEN,
};
use scruple::params::{Network, ADDR_VERSION_SQISIGN_L1, MIN_RELAY_FEE_PER_BYTE, SYMBOL, TICKER};
use scruple::rpc::{call_rpc, call_rpc_classified, ChainInfo, RpcCallError};
use scruple::types::OutPoint;
use scruple::wallet::{Wallet, WalletFileLock};
use zeroize::Zeroizing;

use super::{
    format_scruples, load_existing_wallet, parse_scruples, pass_str, resolve_client_rpc_addr,
    resolve_rpc_cookie, rpc_fetch_utxos_chunked, rpc_is_addr_used, signals, WalletSlot,
};

const MAX_TOKEN_STDIN_BYTES: usize = 1024 * 1024;
const MAX_PREIMAGE_STDIN_BYTES: usize = 256;

/// Common flags accepted anywhere under `scruple ecash ...` / `scruple spending ...`.
#[derive(Args, Debug, Clone)]
pub struct EcashCommonArgs {
    /// Network preset (`mainnet`, `testnet`, or `devnet`)
    #[arg(long, global = true, default_value = "mainnet")]
    pub network: Network,
    /// Wallet file (shares the 24-word BIP-39 recovery phrase & encryption passphrase with Spending eCash)
    #[arg(long, global = true, default_value = "./wallet.json")]
    pub wallet: PathBuf,
    /// Node data directory (reads `<data-dir>/.cookie` when connecting to local node RPC)
    #[arg(long, global = true, default_value = "./data")]
    pub data_dir: PathBuf,
    /// Wallet passphrase (discouraged: visible in `ps`/shell history; prefer $SCRUPLE_PASSPHRASE or the prompt)
    #[arg(long, global = true)]
    pub passphrase: Option<String>,
    /// Emit machine-readable JSON instead of human-readable tables
    #[arg(long, global = true, default_value_t = false)]
    pub json: bool,
    /// Skip automatic default-mint onboarding for this command (useful offline)
    #[arg(long, global = true, default_value_t = false)]
    pub no_auto_mint: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum CliMeltSpeed {
    /// Lower L1 fee reserve; settles in the mint's next withdrawal batch
    Batched,
    /// Higher L1 fee reserve; broadcasts an immediate L1 withdrawal transaction
    Immediate,
}

impl From<CliMeltSpeed> for MeltSpeed {
    fn from(s: CliMeltSpeed) -> Self {
        match s {
            CliMeltSpeed::Batched => MeltSpeed::Batched,
            CliMeltSpeed::Immediate => MeltSpeed::Immediate,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum CliHtlcHashType {
    /// Post-quantum BLAKE3 HTLC lock (SIP-0002 tag 0x02)
    Blake3,
    /// Lightning-compatible plain SHA-256 HTLC lock (SIP-0002 tag 0x03)
    Sha256,
}

#[derive(Subcommand, Debug)]
pub enum EcashAction {
    /// Show Spending (eCash) balance summary and per-mint breakdown
    #[command(visible_alias = "status")]
    Balance {
        /// Also query local node RPC to display Saving (L1 Blockchain) vs Spending (eCash) totals
        #[arg(long, default_value_t = false)]
        with_saving: bool,
        /// Optional local node JSON-RPC address (implies --with-saving when provided)
        #[arg(long)]
        rpc: Option<String>,
        /// Explicit RPC cookie hex token or path to .cookie file (used with --with-saving / --rpc)
        #[arg(long, alias = "rpc-cookie")]
        cookie: Option<String>,
    },
    /// Manage joined SIP-0002 federated eCash mints
    Mints {
        #[command(subcommand)]
        action: MintAction,
    },
    /// Create a `scashA...` bearer token to send eCash privately (`max` sweeps max sendable balance)
    Send {
        /// Amount in Scruples (e.g. `0.25`) or `max`
        amount: String,
        /// Mint selector (fed_id, prefix, host, URL, or name; defaults to selected/sole mint)
        #[arg(long)]
        mint: Option<String>,
        /// Optional memo embedded inside the bearer token
        #[arg(long)]
        memo: Option<String>,
    },
    /// Claim an incoming `scashA...` bearer token into your Spending balance (mandatory swap-on-receipt)
    Receive {
        /// `scashA...` bearer token (or `scruple://ecash/...` URI, or `-` to read from stdin)
        token: String,
        /// Automatically verify and join the token's mint if it is not joined yet
        #[arg(long, default_value_t = false)]
        auto_join: bool,
    },
    /// Decode and preview a `scashA...` bearer token offline (zero network calls, no wallet needed)
    Decode {
        /// `scashA...` bearer token (or URI-prefixed variant, or `-` to read from stdin)
        token: String,
    },
    /// Show this wallet's 83-byte SQIsign Level 1 public key (used as `--receiver-pk` for P2PK/HTLC locks)
    #[command(visible_alias = "htlc-pubkey")]
    Pubkey,
    /// Create an HTLC-locked `scashA...` token (BLAKE3 `0x02` or Lightning SHA-256 `0x03`)
    #[command(group(
        ArgGroup::new("htlc_amount")
            .required(true)
            .args(["amount", "amount_pos"])
    ))]
    HtlcCreate {
        /// Amount in Scruples (e.g. `0.25`)
        #[arg(long, value_name = "AMOUNT")]
        amount: Option<String>,
        /// Positional alias for `--amount`
        #[arg(value_name = "AMOUNT", hide = true)]
        amount_pos: Option<String>,
        /// 32-byte hash digest as 64 hex chars (BLAKE3 digest for `0x02` or SHA-256 payment_hash for `0x03`)
        #[arg(long, alias = "digest", alias = "payment-hash", value_name = "HEX")]
        hash: String,
        /// Recipient's 83-byte SQIsign Level 1 public key as 166 hex chars
        #[arg(long, alias = "receiver", value_name = "HEX")]
        receiver_pk: String,
        /// Seconds from federation consensus epoch_timestamp until sender refund unlocks (must be > 0)
        #[arg(
            long,
            alias = "locktime-secs",
            alias = "timeout",
            default_value_t = 3600,
            value_name = "SECS"
        )]
        locktime_offset: u64,
        /// HTLC hash function (`blake3` for tag `0x02`, `sha256` for Lightning tag `0x03`)
        #[arg(long, value_enum)]
        hash_type: Option<CliHtlcHashType>,
        /// Shorthand for `--hash-type sha256` (Lightning-compatible SHA-256 HTLC lock, tag `0x03`)
        #[arg(long, default_value_t = false)]
        sha256: bool,
        /// Mint selector (fed_id, prefix, host, URL, or name; defaults to selected/sole mint)
        #[arg(long)]
        mint: Option<String>,
        /// Optional memo embedded inside the HTLC token
        #[arg(long)]
        memo: Option<String>,
    },
    /// Claim an incoming HTLC-locked `scashA...` token (`0x02` or `0x03`) with its 32-byte secret preimage
    #[command(group(
        ArgGroup::new("htlc_claim_token")
            .required(true)
            .args(["token", "token_pos"])
    ))]
    HtlcClaim {
        /// `scashA...` HTLC token (or `scruple://ecash/...` URI, or `-` to read from stdin)
        #[arg(long, value_name = "TOKEN")]
        token: Option<String>,
        /// Positional alias for `--token`
        #[arg(value_name = "TOKEN", hide = true)]
        token_pos: Option<String>,
        /// 32-byte secret preimage as 64 hex characters (or `-` to read from stdin)
        #[arg(long, value_name = "HEX")]
        preimage: String,
    },
    /// Refund an expired HTLC (`0x02` or `0x03`) or P2PK (`0x01`) token after locktime expiry
    #[command(group(
        ArgGroup::new("htlc_refund_token")
            .required(true)
            .args(["token", "token_pos"])
    ))]
    HtlcRefund {
        /// `scashA...` locked token (or `scruple://ecash/...` URI, or `-` to read from stdin)
        #[arg(long, value_name = "TOKEN")]
        token: Option<String>,
        /// Positional alias for `--token`
        #[arg(value_name = "TOKEN", hide = true)]
        token_pos: Option<String>,
    },
    /// List unclaimed outgoing bearer tokens, pending L1 deposits, and pending L1 withdrawals
    Pending {
        /// Optional mint filter (fed_id, prefix, host, URL, or name)
        #[arg(long)]
        mint: Option<String>,
        /// Include already claimed/reclaimed outgoing tokens and terminal quotes
        #[arg(long, default_value_t = false)]
        all: bool,
    },
    /// Reclaim an unaccepted outgoing bearer token back into your own Spending balance
    Reclaim {
        /// Outgoing token ID (printed by `send` and listed in `pending`)
        outgoing_id: String,
    },
    /// Dismiss a terminal (CLAIMED or RECLAIMED) outgoing token from the local Outbox
    Dismiss {
        /// Outgoing token ID to dismiss (refuses UNCLAIMED tokens so active bearer funds cannot be lost)
        outgoing_id: String,
    },
    /// Deposit from Saving (L1 Blockchain) into Spending (eCash)
    #[command(args_conflicts_with_subcommands = true)]
    Deposit {
        #[command(subcommand)]
        sub: Option<DepositAction>,
        /// Amount in Scruples (e.g. `1.0`) — shortcut for `deposit create <AMOUNT>`
        amount: Option<String>,
        #[command(flatten)]
        opts: DepositCreateOpts,
    },
    /// Withdraw from Spending (eCash) back to Saving (L1 Blockchain)
    #[command(args_conflicts_with_subcommands = true)]
    Withdraw {
        #[command(subcommand)]
        sub: Option<WithdrawAction>,
        /// Amount in Scruples (e.g. `0.5`) or `max`
        amount: Option<String>,
        /// Destination L1 Bech32m address (defaults to a freshly derived Saving wallet receive address)
        #[arg(long)]
        to: Option<String>,
        /// Mint selector (fed_id, prefix, host, URL, or name; defaults to selected/sole mint)
        #[arg(long)]
        mint: Option<String>,
        /// Withdrawal speed (`batched` = lower fee, `immediate` = faster L1 payout)
        #[arg(long, value_enum, default_value_t = CliMeltSpeed::Batched)]
        speed: CliMeltSpeed,
        /// Poll until the withdrawal confirms on L1 (or refunds/expires)
        #[arg(long, default_value_t = false)]
        wait: bool,
        /// Polling interval in seconds when `--wait` is set
        #[arg(long, default_value_t = 5)]
        poll_interval_secs: u64,
        /// Maximum seconds to wait when `--wait` is set
        #[arg(long, default_value_t = 1800)]
        timeout_secs: u64,
    },
    /// Show chronological Spending (eCash) activity history
    History {
        /// Optional mint filter (fed_id, prefix, host, URL, or name)
        #[arg(long)]
        mint: Option<String>,
        /// Maximum number of recent entries to display
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Recover any interrupted write-ahead eCash sends, mints, receives, or melts
    Recover,
}

#[derive(Subcommand, Debug)]
pub enum MintAction {
    /// List joined federated mints, balances, caps, fees, and status
    List,
    /// Join a federated mint by one or more guardian URLs
    Join {
        /// One or more guardian/gateway URLs (space- or comma-separated)
        #[arg(required = true)]
        urls: Vec<String>,
        /// Soft balance cap in Scruples (default: 100 XSL)
        #[arg(long)]
        cap: Option<String>,
        /// Immediately restore previous balance from your shared 24-word backup phrase
        #[arg(long, default_value_t = false)]
        restore: bool,
    },
    /// Remove a joined mint (refuses if funds or pending transfers remain unless `--force` is passed)
    Leave {
        /// Mint selector (fed_id, prefix, host, URL, or display name)
        mint: String,
        /// Force removal even if non-zero balance, pending transfers, or unclaimed outgoing tokens exist
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Inspect detailed federation info, quorum, guardian URLs, fees, limits, and trees
    Info {
        /// Mint selector (defaults to selected/sole joined mint)
        mint: Option<String>,
    },
    /// Set the active default mint for subsequent eCash commands
    Select {
        /// Mint selector (fed_id, prefix, host, URL, or display name)
        mint: String,
    },
    /// Update the soft balance cap (pocket-change limit) for a joined mint
    SetCap {
        /// Mint selector (fed_id, prefix, host, URL, or display name)
        mint: String,
        /// New soft balance cap in Scruples (e.g. `250`)
        cap: String,
    },
    /// Sync one or all joined mints (refresh info, note states, deposits, withdrawals, outgoing tokens)
    Sync {
        /// Optional mint selector (omit to sync all joined mints)
        mint: Option<String>,
    },
    /// Recover balance on a joined mint from your shared 24-word backup phrase
    Restore {
        /// Mint selector (fed_id, prefix, host, URL, or display name)
        mint: String,
        /// Consecutive unused note indices to scan per tree
        #[arg(long, default_value_t = DEFAULT_RESTORE_GAP_LIMIT)]
        gap_limit: u32,
    },
    /// Migrate unspent notes from retired commitment trees into the active tree
    Upgrade {
        /// Mint selector (defaults to selected/sole joined mint)
        mint: Option<String>,
    },
    /// Consolidate fragmented notes so larger sends/withdrawals fit within 4 inputs
    Consolidate {
        /// Mint selector (defaults to selected/sole joined mint)
        mint: Option<String>,
    },
}

#[derive(Args, Debug, Clone)]
pub struct DepositCreateOpts {
    /// Mint selector (fed_id, prefix, host, URL, or name; defaults to selected/sole mint)
    #[arg(long)]
    pub mint: Option<String>,
    /// Sign and broadcast the L1 deposit transaction from your Saving wallet via local node RPC
    #[arg(long, default_value_t = false)]
    pub pay: bool,
    /// Poll the deposit quote until PAID and automatically claim eCash into your Spending balance
    #[arg(long, default_value_t = false)]
    pub wait: bool,
    /// Local node JSON-RPC address (used with `--pay`; defaults to 127.0.0.1:<network port>)
    #[arg(long)]
    pub rpc: Option<String>,
    /// Explicit RPC cookie hex token or path to .cookie file (used with `--pay`)
    #[arg(long, alias = "rpc-cookie")]
    pub cookie: Option<String>,
    /// L1 fee rate in grains per serialized byte (used with `--pay`)
    #[arg(long, default_value_t = MIN_RELAY_FEE_PER_BYTE)]
    pub fee_rate: u64,
    /// Bypass Dandelion++ stem delay when broadcasting with `--pay`
    #[arg(long, default_value_t = false)]
    pub fast_fluff: bool,
    /// Polling interval in seconds when `--wait` is set
    #[arg(long, default_value_t = 3)]
    pub poll_interval_secs: u64,
    /// Maximum seconds to wait when `--wait` is set
    #[arg(long, default_value_t = 1800)]
    pub timeout_secs: u64,
}

#[derive(Subcommand, Debug)]
pub enum DepositAction {
    /// Create a new L1 -> Spending deposit quote (optionally `--pay` from Saving and `--wait` to auto-claim)
    Create {
        /// Amount in Scruples (e.g. `1.0`)
        amount: String,
        #[command(flatten)]
        opts: DepositCreateOpts,
    },
    /// Poll an existing deposit quote's confirmation and payment status
    Status {
        /// Deposit quote ID
        quote_id: String,
        /// Optional mint selector (auto-detected from tracked quotes when omitted)
        #[arg(long)]
        mint: Option<String>,
    },
    /// Claim a PAID deposit quote into your Spending balance
    Claim {
        /// Deposit quote ID
        quote_id: String,
        /// Optional mint selector (auto-detected from tracked quotes when omitted)
        #[arg(long)]
        mint: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum WithdrawAction {
    /// Poll an existing withdrawal (melt) quote's status and L1 transaction details
    Status {
        /// Withdrawal quote ID
        quote_id: String,
        /// Optional mint selector (auto-detected from tracked withdrawals when omitted)
        #[arg(long)]
        mint: Option<String>,
    },
}

/// Expose network, `--data-dir`, and `--wallet` slots for Flatpak sandbox defaulting in `main.rs`.
pub(super) fn path_slots<'a>(
    common: &'a mut EcashCommonArgs,
    action: &EcashAction,
) -> (Option<Network>, Option<&'a mut PathBuf>, WalletSlot<'a>) {
    match action {
        EcashAction::Decode { .. } => (None, None, WalletSlot::None),
        _ => (
            Some(common.network),
            Some(&mut common.data_dir),
            WalletSlot::Required(&mut common.wallet),
        ),
    }
}

/// Entrypoint dispatched from `main.rs::run()`.
pub(super) fn run_ecash(common: EcashCommonArgs, action: EcashAction) -> Result<(), String> {
    // Offline zero-network token preview: does NOT require wallet unlock.
    if let EcashAction::Decode { token } = action {
        return cmd_decode(&token, common.json);
    }

    match action {
        EcashAction::Decode { .. } => unreachable!(),
        EcashAction::Balance {
            with_saving,
            rpc,
            cookie,
        } => cmd_balance(&common, with_saving, rpc, cookie),
        EcashAction::Mints { action } => cmd_mints(&common, action),
        EcashAction::Send { amount, mint, memo } => cmd_send(&common, &amount, mint, memo),
        EcashAction::Receive { token, auto_join } => cmd_receive(&common, &token, auto_join),
        EcashAction::Pubkey => cmd_pubkey(&common),
        EcashAction::HtlcCreate {
            amount,
            amount_pos,
            hash,
            receiver_pk,
            locktime_offset,
            hash_type,
            sha256,
            mint,
            memo,
        } => {
            let raw_amount = amount
                .or(amount_pos)
                .ok_or_else(|| "missing HTLC amount: pass --amount <AMOUNT>".to_string())?;
            cmd_htlc_create(
                &common,
                &raw_amount,
                &hash,
                &receiver_pk,
                locktime_offset,
                hash_type,
                sha256,
                mint,
                memo,
            )
        }
        EcashAction::HtlcClaim {
            token,
            token_pos,
            preimage,
        } => {
            let raw_token = token
                .or(token_pos)
                .ok_or_else(|| "missing HTLC token: pass --token <TOKEN>".to_string())?;
            cmd_htlc_claim(&common, &raw_token, &preimage)
        }
        EcashAction::HtlcRefund { token, token_pos } => {
            let raw_token = token
                .or(token_pos)
                .ok_or_else(|| "missing locked token: pass --token <TOKEN>".to_string())?;
            cmd_htlc_refund(&common, &raw_token)
        }
        EcashAction::Pending { mint, all } => cmd_pending(&common, mint, all),
        EcashAction::Reclaim { outgoing_id } => cmd_reclaim(&common, &outgoing_id),
        EcashAction::Dismiss { outgoing_id } => cmd_dismiss(&common, &outgoing_id),
        EcashAction::Deposit { sub, amount, opts } => match sub {
            Some(DepositAction::Create { amount, opts }) => {
                cmd_deposit_create(&common, &amount, &opts)
            }
            Some(DepositAction::Status { quote_id, mint }) => {
                cmd_deposit_status(&common, &quote_id, mint)
            }
            Some(DepositAction::Claim { quote_id, mint }) => {
                cmd_deposit_claim(&common, &quote_id, mint)
            }
            None => {
                let raw_amt = amount.ok_or_else(|| {
                    "specify an amount (e.g. `scruple ecash deposit 1.0`) or a subcommand (`create`, `status`, `claim`)"
                        .to_string()
                })?;
                cmd_deposit_create(&common, &raw_amt, &opts)
            }
        },
        EcashAction::Withdraw {
            sub,
            amount,
            to,
            mint,
            speed,
            wait,
            poll_interval_secs,
            timeout_secs,
        } => match sub {
            Some(WithdrawAction::Status { quote_id, mint }) => {
                cmd_withdraw_status(&common, &quote_id, mint)
            }
            None => {
                let raw_amt = amount.ok_or_else(|| {
                    "specify an amount (e.g. `scruple ecash withdraw 0.5` or `max`) or use `scruple ecash withdraw status <QUOTE_ID>`"
                        .to_string()
                })?;
                cmd_withdraw(
                    &common,
                    &raw_amt,
                    to,
                    mint,
                    speed.into(),
                    wait,
                    poll_interval_secs,
                    timeout_secs,
                )
            }
        },
        EcashAction::History { mint, limit } => cmd_history(&common, mint, limit),
        EcashAction::Recover => cmd_recover(&common),
    }
}

fn open_session(
    common: &EcashCommonArgs,
    auto_default_mint: bool,
) -> Result<(Wallet, Option<Zeroizing<String>>, EcashSession), String> {
    let (l1_wallet, _was_encrypted, save_pass) =
        load_existing_wallet(&common.wallet, common.passphrase.clone())?;
    let mut session = EcashSession::open(
        &common.wallet,
        &l1_wallet,
        common.network,
        pass_str(&save_pass),
    )
    .map_err(format_ecash_error)?;

    if auto_default_mint && !common.no_auto_mint {
        if let Some(default_mint) = common.network.default_mint() {
            match session.ensure_default_mint() {
                Ok(Some(fed)) => {
                    eprintln!(
                        "[ecash] Auto-connected default {} mint: {} ({})",
                        common.network.as_str(),
                        fed.display_name,
                        short_id(&fed.federation_id)
                    );
                }
                Ok(None) => {}
                Err(err) => {
                    eprintln!(
                        "[warn] could not auto-connect default mint {} ({}): {err} (continuing offline)",
                        default_mint.name, default_mint.url
                    );
                }
            }
        }
    }

    Ok((l1_wallet, save_pass, session))
}

fn format_ecash_error(err: EcashError) -> String {
    match err {
        EcashError::InsufficientBalance { needed, available } => format!(
            "insufficient Spending balance: need {SYMBOL}{} {TICKER} ({needed} grains), available {SYMBOL}{} {TICKER} ({available} grains)",
            format_scruples(needed),
            format_scruples(available)
        ),
        EcashError::SoftBalanceCapExceeded {
            fed_id,
            current_grains,
            incoming_grains,
            cap_grains,
        } => format!(
            "soft balance cap exceeded on mint {}: current {SYMBOL}{} + incoming {SYMBOL}{} > cap {SYMBOL}{} {TICKER} (raise with `scruple ecash mints set-cap {} <XSL>`)",
            short_id(&fed_id),
            format_scruples(current_grains),
            format_scruples(incoming_grains),
            format_scruples(cap_grains),
            short_id(&fed_id)
        ),
        other => other.to_string(),
    }
}

fn read_token_arg(raw: &str) -> Result<Zeroizing<String>, String> {
    if raw.trim() != "-" {
        return Ok(Zeroizing::new(raw.to_string()));
    }
    let mut buf = Zeroizing::new(Vec::new());
    let limit = (MAX_TOKEN_STDIN_BYTES as u64).saturating_add(1);
    std::io::stdin()
        .lock()
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read token from stdin: {e}"))?;
    if buf.len() > MAX_TOKEN_STDIN_BYTES {
        return Err(format!(
            "token on stdin exceeds maximum size ({MAX_TOKEN_STDIN_BYTES} bytes)"
        ));
    }
    let text = Zeroizing::new(
        String::from_utf8(std::mem::take(&mut *buf))
            .map_err(|_| "token on stdin is not valid UTF-8")?,
    );
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("no token received on stdin".into());
    }
    Ok(Zeroizing::new(trimmed.to_string()))
}

fn parse_fixed_hex<const N: usize>(raw: &str, flag_name: &str) -> Result<[u8; N], String> {
    let trimmed = raw.trim();
    let hex_str = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let bytes = hex::decode(hex_str)
        .map_err(|e| format!("invalid {flag_name}: invalid hex encoding ({e})"))?;
    if bytes.len() != N {
        return Err(format!(
            "invalid {flag_name}: expected {N} bytes ({} hex chars), got {} bytes",
            N * 2,
            bytes.len()
        ));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn read_preimage_arg(raw: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let text = if raw.trim() == "-" {
        let mut buf = Zeroizing::new(Vec::new());
        let limit = (MAX_PREIMAGE_STDIN_BYTES as u64).saturating_add(1);
        std::io::stdin()
            .lock()
            .take(limit)
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to read --preimage from stdin: {e}"))?;
        if buf.len() > MAX_PREIMAGE_STDIN_BYTES {
            return Err("preimage on stdin exceeds maximum size (expected 64 hex chars)".into());
        }
        Zeroizing::new(
            String::from_utf8(std::mem::take(&mut *buf))
                .map_err(|_| "preimage on stdin is not valid UTF-8")?,
        )
    } else {
        Zeroizing::new(raw.to_string())
    };
    let trimmed = text.trim();
    let hex_str = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let bytes = Zeroizing::new(hex::decode(hex_str).map_err(|_| {
        "invalid --preimage: expected 32 bytes (64 hex chars; invalid hex encoding)".to_string()
    })?);
    if bytes.len() != 32 {
        return Err(format!(
            "invalid --preimage: expected 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        ));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn token_preview_json(preview: &TokenPreview) -> serde_json::Value {
    serde_json::json!({
        "version": preview.version,
        "suite_id": preview.suite_id,
        "fed_id": preview.fed_id,
        "gateway_url": preview.gateway_url,
        "memo": preview.memo,
        "note_count": preview.note_count,
        "total_amount_grains": preview.total_amount_grains,
        "has_lock_descriptor": preview.has_lock_descriptor,
        "lock_descriptors": preview.lock_descriptors,
    })
}

/// Resolve L1 node JSON-RPC address + auth cookie and verify the node is reachable and running
/// on `expected_network`. Prevents cross-network balance mixing and orphaned deposit quotes.
fn verify_rpc_network_for_ecash(
    expected_network: Network,
    data_dir: &Path,
    rpc_arg: Option<String>,
    cookie_arg: Option<&str>,
) -> Result<(String, String), String> {
    let rpc_addr = resolve_client_rpc_addr(rpc_arg, Some(expected_network));
    let rpc_cookie = resolve_rpc_cookie(cookie_arg, data_dir)?;
    let val = call_rpc(&rpc_addr, "info", serde_json::json!({}), Some(&rpc_cookie))
        .map_err(|e| format!("failed to reach local node RPC at {rpc_addr}: {e}"))?;
    let info: ChainInfo = serde_json::from_value(val)
        .map_err(|e| format!("invalid `info` response from node RPC at {rpc_addr}: {e}"))?;
    let node_net = match info.network.to_ascii_lowercase().as_str() {
        "mainnet" => Some(Network::Mainnet),
        "testnet" => Some(Network::Testnet),
        "devnet" => Some(Network::Devnet),
        _ => None,
    };
    match node_net {
        Some(actual) if actual == expected_network => Ok((rpc_addr, rpc_cookie)),
        Some(actual) => Err(format!(
            "connected node at {rpc_addr} is on {}, which does not match --network {}",
            actual.as_str(),
            expected_network.as_str()
        )),
        None => Err(format!(
            "connected node at {rpc_addr} reported unrecognized network {:?} (expected {})",
            info.network,
            expected_network.as_str()
        )),
    }
}

// ---------------------------------------------------------------------------
// Formatting helpers
// ---------------------------------------------------------------------------

fn short_id(hex_id: &str) -> &str {
    let end = hex_id.len().min(12);
    &hex_id[..end]
}

fn fmt_xsl(grains: u64) -> String {
    format!("{SYMBOL}{} {TICKER}", format_scruples(grains))
}

fn format_quorum(fed: &FederationSummary) -> String {
    match fed.custody_mode {
        CustodyMode::SingleNodeDev if fed.guardians_total <= 1 => {
            format!("{}-of-{} (single)", fed.threshold, fed.guardians_total)
        }
        _ => format!("{}-of-{}", fed.threshold, fed.guardians_total),
    }
}

fn format_fed_status(status: FederationStatus) -> &'static str {
    match status {
        FederationStatus::Active => "ACTIVE",
        FederationStatus::Migrating => "MIGRATING",
    }
}

fn format_mint_quote_state(state: MintQuoteState) -> &'static str {
    match state {
        MintQuoteState::Unpaid => "UNPAID",
        MintQuoteState::SeenMempool => "SEEN_MEMPOOL",
        MintQuoteState::Paid => "PAID",
        MintQuoteState::Issued => "ISSUED",
        MintQuoteState::Expired => "EXPIRED",
        MintQuoteState::DoubleSpendDetected => "DOUBLE_SPEND",
    }
}

fn format_melt_state(state: MeltState) -> &'static str {
    match state {
        MeltState::Unpaid => "UNPAID",
        MeltState::Pending => "PENDING",
        MeltState::AwaitingRefill => "AWAITING_REFILL",
        MeltState::Broadcast => "BROADCAST",
        MeltState::Confirmed => "CONFIRMED",
        MeltState::Refunded => "REFUNDED",
        MeltState::Expired => "EXPIRED",
    }
}

fn format_outgoing_status(status: OutgoingTokenStatus) -> &'static str {
    match status {
        OutgoingTokenStatus::Unclaimed => "UNCLAIMED",
        OutgoingTokenStatus::Claimed => "CLAIMED",
        OutgoingTokenStatus::Reclaimed => "RECLAIMED",
    }
}

fn format_activity_kind(kind: EcashActivityKind) -> &'static str {
    match kind {
        EcashActivityKind::Sent => "SENT",
        EcashActivityKind::Received => "RECEIVED",
        EcashActivityKind::Deposit => "DEPOSIT",
        EcashActivityKind::Withdraw => "WITHDRAW",
        EcashActivityKind::Reclaimed => "RECLAIMED",
    }
}

/// Format Unix seconds as UTC `YYYY-MM-DD HH:MM:SSZ` without external date crates
/// (Howard Hinnant's civil-from-days algorithm).
fn format_utc_timestamp(secs: u64) -> String {
    if secs == 0 {
        return "-".to_string();
    }
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02} {hour:02}:{min:02}:{sec:02}Z")
}

fn format_age(created_unix: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if created_unix == 0 || created_unix > now {
        return "just now".to_string();
    }
    let diff = now - created_unix;
    if diff < 60 {
        format!("{diff}s ago")
    } else if diff < 3_600 {
        format!("{}m ago", diff / 60)
    } else if diff < 86_400 {
        format!("{}h ago", diff / 3_600)
    } else {
        format!("{}d ago", diff / 86_400)
    }
}

fn fed_label_map(snap: &EcashSnapshot) -> HashMap<String, String> {
    snap.federations
        .iter()
        .map(|f| (f.federation_id.clone(), f.display_name.clone()))
        .collect()
}

fn mint_display<'a>(labels: &'a HashMap<String, String>, fed_id: &'a str) -> &'a str {
    labels
        .get(fed_id)
        .map(String::as_str)
        .unwrap_or_else(|| short_id(fed_id))
}

fn is_active_deposit(state: MintQuoteState) -> bool {
    !matches!(
        state,
        MintQuoteState::Issued | MintQuoteState::Expired | MintQuoteState::DoubleSpendDetected
    )
}

fn is_active_withdrawal(state: MeltState) -> bool {
    !matches!(
        state,
        MeltState::Confirmed | MeltState::Refunded | MeltState::Expired
    )
}

fn print_json<T: Serialize>(value: &T) -> Result<(), String> {
    let s = serde_json::to_string_pretty(value)
        .map_err(|e| format!("failed to serialize JSON output: {e}"))?;
    println!("{s}");
    Ok(())
}

// ---------------------------------------------------------------------------
// Subcommand handlers
// ---------------------------------------------------------------------------

fn cmd_decode(raw_token: &str, as_json: bool) -> Result<(), String> {
    let input = read_token_arg(raw_token)?;
    let preview: TokenPreview = decode_token_preview(&input).map_err(format_ecash_error)?;

    if as_json {
        return print_json(&token_preview_json(&preview));
    }

    println!("eCash Bearer Token Preview (offline — zero network calls)");
    println!(
        "  Amount:       {} ({} grains)",
        fmt_xsl(preview.total_amount_grains),
        preview.total_amount_grains
    );
    println!("  Federation:   {}", preview.fed_id);
    println!(
        "  Gateway URL:  {}",
        if preview.gateway_url.is_empty() {
            "(none)"
        } else {
            &preview.gateway_url
        }
    );
    println!(
        "  Memo:         {}",
        if preview.memo.is_empty() {
            "(none)"
        } else {
            &preview.memo
        }
    );
    println!("  Notes:        {}", preview.note_count);
    println!(
        "  Format:       v{} / suite {}",
        preview.version, preview.suite_id
    );
    if preview.has_lock_descriptor {
        let summaries: Vec<String> = preview
            .lock_descriptors
            .iter()
            .map(format_lock_descriptor_summary)
            .collect();
        println!("  Lock:         {}", summaries.join("; "));
    } else {
        println!("  Lock:         bearer (anyone with token can claim)");
    }
    Ok(())
}

#[derive(Serialize)]
struct SavingBalanceSummary {
    spendable_grains: u64,
    immature_grains: u64,
    frozen_grains: u64,
    pending_outgoing_grains: u64,
    spendable_utxo_count: usize,
}

fn query_saving_balance(
    l1_wallet: &Wallet,
    network: Network,
    data_dir: &Path,
    rpc: Option<String>,
    cookie: Option<String>,
) -> Result<SavingBalanceSummary, String> {
    let (rpc_addr, rpc_cookie) =
        verify_rpc_network_for_ecash(network, data_dir, rpc, cookie.as_deref())?;
    let hashes: Vec<String> = l1_wallet
        .keys
        .iter()
        .map(|k| k.addr_hash_hex.clone())
        .collect();
    let list = rpc_fetch_utxos_chunked(&rpc_addr, &rpc_cookie, &hashes)?;

    let mut spendable_grains = 0u64;
    let mut immature_grains = 0u64;
    let mut frozen_grains = 0u64;
    let mut pending_outgoing_grains = 0u64;
    let mut spendable_utxo_count = 0usize;

    for item in &list {
        if l1_wallet.pending_spent.contains(&item.outpoint) {
            pending_outgoing_grains =
                pending_outgoing_grains.saturating_add(item.utxo.output.amount);
        } else if l1_wallet.is_frozen(&item.outpoint) {
            frozen_grains = frozen_grains.saturating_add(item.utxo.output.amount);
        } else if item.mature {
            spendable_grains = spendable_grains.saturating_add(item.utxo.output.amount);
            spendable_utxo_count += 1;
        } else {
            immature_grains = immature_grains.saturating_add(item.utxo.output.amount);
        }
    }

    Ok(SavingBalanceSummary {
        spendable_grains,
        immature_grains,
        frozen_grains,
        pending_outgoing_grains,
        spendable_utxo_count,
    })
}

fn cmd_balance(
    common: &EcashCommonArgs,
    with_saving: bool,
    rpc: Option<String>,
    cookie: Option<String>,
) -> Result<(), String> {
    let (l1_wallet, _pass, session) = open_session(common, true)?;
    let snap = session.snapshot();

    let want_saving = with_saving || rpc.is_some() || cookie.is_some();
    let saving = if want_saving {
        match query_saving_balance(&l1_wallet, common.network, &common.data_dir, rpc, cookie) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("[warn] Saving (L1) RPC unavailable: {e}");
                None
            }
        }
    } else {
        None
    };

    let active_deposit_count = snap
        .pending_deposits
        .iter()
        .filter(|d| is_active_deposit(d.state))
        .count();
    let active_withdrawal_count = snap
        .pending_withdrawals
        .iter()
        .filter(|w| is_active_withdrawal(w.state))
        .count();
    let unclaimed_outgoing: Vec<_> = snap
        .outgoing_tokens
        .iter()
        .filter(|o| o.status == OutgoingTokenStatus::Unclaimed)
        .collect();
    let unclaimed_outgoing_grains: u64 = unclaimed_outgoing
        .iter()
        .fold(0u64, |acc, o| acc.saturating_add(o.amount_grains));

    if common.json {
        return print_json(&serde_json::json!({
            "network": snap.network.as_str(),
            "spending": {
                "available_grains": snap.total_available_grains,
                "pending_send_grains": snap.total_pending_send_grains,
                "pending_send_count": snap.pending_sends.len(),
                "unclaimed_sent_grains": snap.total_unclaimed_sent_grains,
                "pending_change_grains": snap.total_pending_change_grains,
                "pending_deposit_grains": snap.total_pending_deposit_grains,
                "pending_deposit_count": active_deposit_count,
                "pending_withdrawal_grains": snap.total_pending_withdrawal_grains,
                "pending_withdrawal_count": active_withdrawal_count,
                "pending_melt_grains": snap.total_pending_melt_grains,
                "unclaimed_outgoing_count": unclaimed_outgoing.len(),
                "unclaimed_outgoing_grains": unclaimed_outgoing_grains,
            },
            "saving": saving,
            "combined_available_grains": saving
                .as_ref()
                .map(|s| s.spendable_grains.saturating_add(snap.total_available_grains)),
            "selected_fed_id": snap.selected_fed_id,
            "default_mint_dismissed": snap.default_mint_dismissed,
            "federations": snap.federations,
        }));
    }

    println!("Spending (eCash) — {}", snap.network.as_str());
    println!(
        "  Available:            {} ({} grains)",
        fmt_xsl(snap.total_available_grains),
        snap.total_available_grains
    );
    if snap.total_pending_send_grains > 0 || !snap.pending_sends.is_empty() {
        println!(
            "  Interrupted sends:    {} ({} send(s) — run `scruple ecash --network {} recover`)",
            fmt_xsl(snap.total_pending_send_grains),
            snap.pending_sends.len(),
            snap.network.as_str()
        );
    }
    if snap.total_pending_change_grains > 0 {
        println!(
            "  Pending change:       {} (returning once withdrawal confirms)",
            fmt_xsl(snap.total_pending_change_grains)
        );
    }
    if snap.total_pending_deposit_grains > 0 || active_deposit_count > 0 {
        println!(
            "  Pending deposits:     {} ({active_deposit_count} quote(s))",
            fmt_xsl(snap.total_pending_deposit_grains)
        );
    }
    if snap.total_pending_withdrawal_grains > 0 || active_withdrawal_count > 0 {
        println!(
            "  Pending withdrawals:  {} ({active_withdrawal_count} active)",
            fmt_xsl(snap.total_pending_withdrawal_grains)
        );
    }
    if !unclaimed_outgoing.is_empty() {
        println!(
            "  Unclaimed sent:       {} ({} token(s) in Outbox — run `scruple ecash --network {} pending`)",
            fmt_xsl(unclaimed_outgoing_grains),
            unclaimed_outgoing.len(),
            snap.network.as_str()
        );
    }

    if let Some(sav) = &saving {
        let combined = sav
            .spendable_grains
            .saturating_add(snap.total_available_grains);
        println!();
        println!("Saving (L1 Blockchain) vs Spending (eCash):");
        println!(
            "  Saving (spendable):   {} ({} UTXOs)",
            fmt_xsl(sav.spendable_grains),
            sav.spendable_utxo_count
        );
        if sav.immature_grains > 0 {
            println!("  Saving (immature):    {}", fmt_xsl(sav.immature_grains));
        }
        if sav.pending_outgoing_grains > 0 {
            println!(
                "  Saving (pending out): {}",
                fmt_xsl(sav.pending_outgoing_grains)
            );
        }
        println!(
            "  Spending (available): {}",
            fmt_xsl(snap.total_available_grains)
        );
        println!("  Combined available:   {}", fmt_xsl(combined));
    }

    println!();
    if snap.federations.is_empty() {
        println!("Mints: none joined.");
        if snap.default_mint_dismissed {
            if let Some(default_mint) = snap.network.default_mint() {
                println!(
                    "  Tip: default mint ({}) was previously removed. Re-join anytime with:\n  scruple ecash --network {} mints join {}",
                    default_mint.name,
                    snap.network.as_str(),
                    default_mint.url
                );
                return Ok(());
            }
        }
        println!(
            "  Join a mint with: scruple ecash --network {} mints join <URL>",
            snap.network.as_str()
        );
        return Ok(());
    }

    println!("Joined Mints ({}):", snap.federations.len());
    for fed in &snap.federations {
        let is_selected = snap.selected_fed_id.as_deref() == Some(fed.federation_id.as_str());
        let mut badges = Vec::new();
        if fed.is_default {
            badges.push("[default]");
        }
        if is_selected && snap.federations.len() > 1 {
            badges.push("[selected]");
        }
        let badge_str = if badges.is_empty() {
            String::new()
        } else {
            format!(" {}", badges.join(" "))
        };
        println!(
            "  {} ({}){}  [{} | {}]",
            fed.display_name,
            short_id(&fed.federation_id),
            badge_str,
            format_fed_status(fed.status),
            format_quorum(fed)
        );
        println!(
            "    Balance: {} / cap {}  ({} unspent note(s))",
            fmt_xsl(fed.available_grains),
            fmt_xsl(fed.soft_balance_cap_grains),
            fed.unspent_note_count
        );
        if fed.pending_send_grains > 0 || fed.pending_send_count > 0 {
            println!(
                "    [warn] {} interrupted send(s) ({}) — run `scruple ecash --network {} recover`",
                fed.pending_send_count,
                fmt_xsl(fed.pending_send_grains),
                snap.network.as_str()
            );
        }
        if fed.unclaimed_sent_grains > 0 || fed.unclaimed_sent_count > 0 {
            println!(
                "    Unclaimed sent: {} ({} token(s) in Outbox)",
                fmt_xsl(fed.unclaimed_sent_grains),
                fed.unclaimed_sent_count
            );
        }
        if fed.pending_change_grains > 0 {
            println!("    Pending change: {}", fmt_xsl(fed.pending_change_grains));
        }
        if fed.retired_note_count > 0 {
            println!(
                "    [warn] {} older coin(s) ({}) on retired tree — upgrade with: scruple ecash --network {} mints upgrade {}",
                fed.retired_note_count,
                fmt_xsl(fed.retired_grains),
                snap.network.as_str(),
                short_id(&fed.federation_id)
            );
        }
        if fed.needs_consolidation {
            println!(
                "    [note] fragmented notes (>4); sends auto-consolidate, or run `scruple ecash --network {} mints consolidate {}`",
                snap.network.as_str(),
                short_id(&fed.federation_id)
            );
        }
    }

    Ok(())
}

fn cmd_mints(common: &EcashCommonArgs, action: MintAction) -> Result<(), String> {
    match action {
        MintAction::List => {
            let (_w, _p, session) = open_session(common, true)?;
            let snap = session.snapshot();
            if common.json {
                return print_json(&serde_json::json!({
                    "network": snap.network.as_str(),
                    "selected_fed_id": snap.selected_fed_id,
                    "default_mint_dismissed": snap.default_mint_dismissed,
                    "mints": snap.federations,
                }));
            }
            if snap.federations.is_empty() {
                println!("No joined eCash mints on {}.", snap.network.as_str());
                if snap.default_mint_dismissed {
                    if let Some(default_mint) = snap.network.default_mint() {
                        println!(
                            "Default mint ({}) was previously dismissed. Re-join with:\n  scruple ecash --network {} mints join {}",
                            default_mint.name,
                            snap.network.as_str(),
                            default_mint.url
                        );
                        return Ok(());
                    }
                }
                println!(
                    "Join a mint with:\n  scruple ecash --network {} mints join <URL>",
                    snap.network.as_str()
                );
                return Ok(());
            }

            println!(
                "{:<14} {:<26} {:<14} {:<18} {:<16} {:<20} STATUS",
                "FED ID", "NAME / HOST", "QUORUM", "BALANCE", "CAP", "FEES (SWAP/MELT)"
            );
            for fed in &snap.federations {
                let is_selected =
                    snap.selected_fed_id.as_deref() == Some(fed.federation_id.as_str());
                let mark = if is_selected { "*" } else { " " };
                let default_tag = if fed.is_default { " [default]" } else { "" };
                let name_col = format!("{}{}", fed.display_name, default_tag);
                let fees_col = format!(
                    "{}/{} gr",
                    fed.swap_fee_grains, fed.min_melt_fee_reserve_grains
                );
                let mut status_col = format_fed_status(fed.status).to_string();
                if fed.retired_note_count > 0 {
                    status_col.push_str(&format!(" (!{} retired)", fed.retired_note_count));
                }
                println!(
                    "{mark}{:<13} {:<26} {:<14} {:<18} {:<16} {:<20} {}",
                    short_id(&fed.federation_id),
                    name_col,
                    format_quorum(fed),
                    fmt_xsl(fed.available_grains),
                    fmt_xsl(fed.soft_balance_cap_grains),
                    fees_col,
                    status_col
                );
                if let Some(url) = fed.guardian_urls.first() {
                    let extra = fed.guardian_urls.len().saturating_sub(1);
                    if extra > 0 {
                        println!("               URL: {url} (+{extra} more guardian(s))");
                    } else {
                        println!("               URL: {url}");
                    }
                }
            }

            let has_default = snap.federations.iter().any(|f| f.is_default);
            if snap.default_mint_dismissed && !has_default {
                if let Some(default_mint) = snap.network.default_mint() {
                    println!();
                    println!(
                        "Note: default mint ({}) was previously removed. Re-join anytime with:\n  scruple ecash --network {} mints join {}",
                        default_mint.name,
                        snap.network.as_str(),
                        default_mint.url
                    );
                }
            }
            Ok(())
        }
        MintAction::Join { urls, cap, restore } => {
            let cap_grains = match cap.as_deref() {
                Some(raw) => {
                    let parsed = parse_scruples(raw)?;
                    if parsed == 0 {
                        return Err("--cap must be greater than 0".into());
                    }
                    Some(parsed)
                }
                None => Some(DEFAULT_SOFT_BALANCE_CAP_GRAINS),
            };
            let cleaned: Vec<String> = urls.iter().flat_map(|u| parse_mint_urls(u)).collect();
            if cleaned.is_empty() {
                return Err("at least one mint guardian URL is required".into());
            }

            let (_w, _p, mut session) = open_session(common, false)?;
            let res = session
                .join_federation(&cleaned, cap_grains, restore)
                .map_err(format_ecash_error)?;

            if common.json {
                return print_json(&res);
            }

            let fed = &res.federation;
            println!(
                "Joined mint: {} ({})",
                fed.display_name,
                short_id(&fed.federation_id)
            );
            println!("  Federation ID:  {}", fed.federation_id);
            println!("  Quorum:         {}", format_quorum(fed));
            println!("  Soft cap:       {}", fmt_xsl(fed.soft_balance_cap_grains));
            println!(
                "  Fees:           swap {} gr, min melt reserve {} gr",
                fed.swap_fee_grains, fed.min_melt_fee_reserve_grains
            );
            println!("  Guardian URLs:  {}", fed.guardian_urls.join(", "));
            if let Some(rest) = &res.restore {
                println!(
                    "  Restored:       {} note(s), {} across {} tree(s)",
                    rest.unspent_notes_restored,
                    fmt_xsl(rest.restored_balance_grains),
                    rest.trees_scanned.len()
                );
                if rest.unclaimed_sent_tokens_restored > 0 {
                    println!(
                        "  Unclaimed sent: {} token(s), {} restored to Outbox (not spendable until reclaimed; run `scruple ecash --network {} pending`)",
                        rest.unclaimed_sent_tokens_restored,
                        fmt_xsl(rest.unclaimed_sent_grains),
                        common.network.as_str()
                    );
                }
            }
            Ok(())
        }
        MintAction::Leave { mint, force } => {
            let (_w, _p, mut session) = open_session(common, false)?;
            let fed_id = session
                .resolve_federation_id(&mint)
                .map_err(format_ecash_error)?;
            let snap = session.snapshot();
            let fed = snap
                .federations
                .iter()
                .find(|f| f.federation_id == fed_id)
                .ok_or_else(|| format!("federation not found: {fed_id}"))?;

            check_leave_safety(&snap, fed, force, common.network)?;

            let summary: LeaveSummary = session
                .leave_federation(&fed_id)
                .map_err(format_ecash_error)?;

            if common.json {
                return print_json(&summary);
            }

            println!(
                "Removed mint {} ({})",
                fed.display_name,
                short_id(&summary.fed_id)
            );
            println!(
                "  Removed local balance: {}, {} note(s), {} pending deposit(s), {} pending withdrawal(s), {} pending send(s), {} outgoing token(s)",
                fmt_xsl(summary.removed_available_grains),
                summary.removed_notes,
                summary.removed_pending_deposits,
                summary.removed_pending_withdrawals,
                summary.removed_pending_sends,
                summary.removed_outgoing_tokens
            );
            if summary.dismissed_default_mint {
                if let Some(default_mint) = common.network.default_mint() {
                    println!(
                        "  Default mint ({}) dismissed (will not auto-join). Re-join anytime with:\n  scruple ecash --network {} mints join {}",
                        default_mint.name,
                        common.network.as_str(),
                        default_mint.url
                    );
                }
            }
            Ok(())
        }
        MintAction::Info { mint } => {
            let (_w, _p, session) = open_session(common, true)?;
            let fed_id = session
                .resolve_optional_federation_id(mint.as_deref())
                .map_err(format_ecash_error)?;
            let snap = session.snapshot();
            let fed = snap
                .federations
                .iter()
                .find(|f| f.federation_id == fed_id)
                .ok_or_else(|| format!("federation not found: {fed_id}"))?;

            if common.json {
                return print_json(fed);
            }

            let is_selected = snap.selected_fed_id.as_deref() == Some(fed.federation_id.as_str());
            println!("Mint: {}", fed.display_name);
            println!("  Federation ID:      {}", fed.federation_id);
            println!("  Network:            {}", fed.network);
            println!(
                "  Status:             {}{}{}",
                format_fed_status(fed.status),
                if fed.is_default { " [default]" } else { "" },
                if is_selected { " [selected]" } else { "" }
            );
            if let Some(target) = &fed.migration_target_fed_id {
                println!("  Migration target:   {target}");
            }
            if let Some(deadline) = fed.migration_deadline_unix {
                println!("  Migration deadline: {}", format_utc_timestamp(deadline));
            }
            println!(
                "  Quorum / Custody:   {} ({:?})",
                format_quorum(fed),
                fed.custody_mode
            );
            println!("  Guardians ({}):", fed.guardian_urls.len());
            for (i, url) in fed.guardian_urls.iter().enumerate() {
                let name = fed
                    .guardian_names
                    .get(i)
                    .map(|n| format!(" ({n})"))
                    .unwrap_or_default();
                println!("    - {url}{name}");
            }
            println!(
                "  Balance:            {} available ({} unspent note(s))",
                fmt_xsl(fed.available_grains),
                fed.unspent_note_count
            );
            if fed.pending_send_grains > 0 || fed.pending_send_count > 0 {
                println!(
                    "  Interrupted sends:  {} ({} send(s))",
                    fmt_xsl(fed.pending_send_grains),
                    fed.pending_send_count
                );
            }
            if fed.unclaimed_sent_grains > 0 || fed.unclaimed_sent_count > 0 {
                println!(
                    "  Unclaimed sent:     {} ({} token(s) in Outbox)",
                    fmt_xsl(fed.unclaimed_sent_grains),
                    fed.unclaimed_sent_count
                );
            }
            if fed.pending_change_grains > 0 {
                println!(
                    "  Pending change:     {}",
                    fmt_xsl(fed.pending_change_grains)
                );
            }
            if fed.pending_withdrawal_grains > 0 {
                println!(
                    "  Pending withdrawal: {}",
                    fmt_xsl(fed.pending_withdrawal_grains)
                );
            }
            println!(
                "  Soft balance cap:   {}",
                fmt_xsl(fed.soft_balance_cap_grains)
            );
            println!(
                "  Swap fee:           {} ({} grains)",
                fmt_xsl(fed.swap_fee_grains),
                fed.swap_fee_grains
            );
            println!(
                "  Melt fee reserve:   {} batched / {} immediate (min)",
                fmt_xsl(fed.min_melt_fee_reserve_grains),
                fmt_xsl(fed.min_melt_fee_reserve_grains.saturating_mul(2))
            );
            println!(
                "  Deposit limits:     {} .. {}",
                fmt_xsl(fed.min_mint_grains),
                fmt_xsl(fed.max_mint_grains)
            );
            println!(
                "  Withdraw limits:    {} .. {}",
                fmt_xsl(fed.min_melt_grains),
                fmt_xsl(fed.max_melt_grains)
            );
            println!(
                "  L1 policy:          {} confirmation(s), melt batch interval {}s",
                fed.standard_confirmations, fed.melt_batch_interval_secs
            );
            println!(
                "  Trees:              active={}, retired_trees={}",
                fed.active_tree_id, fed.retired_tree_count
            );
            if let Some(sunset) = fed.earliest_retired_sunset_unix {
                println!("  Earliest sunset:    {}", format_utc_timestamp(sunset));
            }
            if fed.retired_note_count > 0 {
                println!(
                    "  Retired notes:      {} note(s) totaling {} — run `scruple ecash --network {} mints upgrade {}`",
                    fed.retired_note_count,
                    fmt_xsl(fed.retired_grains),
                    snap.network.as_str(),
                    short_id(&fed.federation_id)
                );
            }
            println!(
                "  Epoch:              #{} ({})",
                fed.epoch_id,
                format_utc_timestamp(fed.epoch_timestamp)
            );
            let lock_labels: Vec<String> = fed
                .effective_supported_lock_tags()
                .into_iter()
                .map(format_lock_tag_name)
                .collect();
            println!("  Supported locks:    {}", lock_labels.join(", "));
            Ok(())
        }
        MintAction::Select { mint } => {
            let (_w, _p, mut session) = open_session(common, false)?;
            let fed_id = session
                .select_federation(&mint)
                .map_err(format_ecash_error)?;
            let snap = session.snapshot();
            let labels = fed_label_map(&snap);
            if common.json {
                return print_json(&serde_json::json!({
                    "selected_fed_id": fed_id,
                    "display_name": mint_display(&labels, &fed_id),
                }));
            }
            println!(
                "Selected active mint: {} ({})",
                mint_display(&labels, &fed_id),
                short_id(&fed_id)
            );
            Ok(())
        }
        MintAction::SetCap { mint, cap } => {
            let cap_grains = parse_scruples(&cap)?;
            if cap_grains == 0 {
                return Err("soft balance cap must be greater than 0".into());
            }
            let (_w, _p, mut session) = open_session(common, true)?;
            let fed_id = session
                .resolve_federation_id(&mint)
                .map_err(format_ecash_error)?;
            session
                .set_soft_balance_cap(&fed_id, cap_grains)
                .map_err(format_ecash_error)?;
            let snap = session.snapshot();
            let labels = fed_label_map(&snap);
            if common.json {
                return print_json(&serde_json::json!({
                    "fed_id": fed_id,
                    "soft_balance_cap_grains": cap_grains,
                }));
            }
            println!(
                "Updated soft balance cap for {} ({}) to {}",
                mint_display(&labels, &fed_id),
                short_id(&fed_id),
                fmt_xsl(cap_grains)
            );
            Ok(())
        }
        MintAction::Sync { mint } => {
            let (_w, _p, mut session) = open_session(common, true)?;
            if let Some(query) = mint {
                let summary = session
                    .sync_federation(&query)
                    .map_err(format_ecash_error)?;
                if common.json {
                    return print_json(&summary);
                }
                let snap = session.snapshot();
                let labels = fed_label_map(&snap);
                println!(
                    "Synced {} ({}): notes_updated={}, deposits_polled={}, withdrawals_polled={}, withdrawals_confirmed={}, outgoing_claimed={}",
                    mint_display(&labels, &summary.fed_id),
                    short_id(&summary.fed_id),
                    summary.updated_notes,
                    summary.polled_deposits,
                    summary.polled_withdrawals,
                    summary.newly_confirmed_withdrawals,
                    summary.outgoing_claimed_count
                );
                for w in &summary.warnings {
                    eprintln!("[warn] {w}");
                }
                return Ok(());
            }

            let snap_before = session.snapshot();
            if snap_before.federations.is_empty() {
                if common.json {
                    return print_json(&serde_json::json!({ "synced": [], "errors": [] }));
                }
                println!("No joined mints to sync.");
                return Ok(());
            }

            let (succeeded, errors) = session.sync_all_lenient();
            let snap = session.snapshot();
            let labels = fed_label_map(&snap);
            if common.json {
                return print_json(&serde_json::json!({
                    "synced": succeeded,
                    "errors": errors
                        .iter()
                        .map(|(f, e)| serde_json::json!({ "fed_id": f, "error": e }))
                        .collect::<Vec<_>>(),
                }));
            }
            for s in &succeeded {
                println!(
                    "Synced {} ({}): notes_updated={}, deposits_polled={}, withdrawals_polled={}, withdrawals_confirmed={}, outgoing_claimed={}",
                    mint_display(&labels, &s.fed_id),
                    short_id(&s.fed_id),
                    s.updated_notes,
                    s.polled_deposits,
                    s.polled_withdrawals,
                    s.newly_confirmed_withdrawals,
                    s.outgoing_claimed_count
                );
                for w in &s.warnings {
                    eprintln!(
                        "[warn] {} ({}): {w}",
                        mint_display(&labels, &s.fed_id),
                        short_id(&s.fed_id)
                    );
                }
            }
            for (fed_id, err) in &errors {
                eprintln!(
                    "[warn] sync failed for {} ({}): {err}",
                    mint_display(&labels, fed_id),
                    short_id(fed_id)
                );
            }
            if succeeded.is_empty() && !errors.is_empty() {
                return Err(format!("all {} mint sync(s) failed", errors.len()));
            }
            Ok(())
        }
        MintAction::Restore { mint, gap_limit } => {
            let (_w, _p, mut session) = open_session(common, true)?;
            let res = session
                .restore_federation(&mint, gap_limit)
                .map_err(format_ecash_error)?;
            if common.json {
                return print_json(&res);
            }
            let snap = session.snapshot();
            let labels = fed_label_map(&snap);
            println!(
                "Restored {} ({}):",
                mint_display(&labels, &res.fed_id),
                short_id(&res.fed_id)
            );
            println!("  Trees scanned:            {:?}", res.trees_scanned);
            println!("  Total hints found:        {}", res.total_hints_found);
            println!("  Unspent notes restored:   {}", res.unspent_notes_restored);
            println!(
                "  Restored balance:         {}",
                fmt_xsl(res.restored_balance_grains)
            );
            println!(
                "  Unclaimed sent restored:  {} token(s) ({})",
                res.unclaimed_sent_tokens_restored,
                fmt_xsl(res.unclaimed_sent_grains)
            );
            if res.unclaimed_sent_tokens_restored > 0 {
                println!(
                    "  Note: Restored unclaimed sent tokens are kept in the Outbox (never auto-mixed into spendable balance)."
                );
                println!(
                    "        View or reclaim with `scruple ecash --network {} pending` / `reclaim <ID>`.",
                    snap.network.as_str()
                );
            }
            Ok(())
        }
        MintAction::Upgrade { mint } => {
            let (_w, _p, mut session) = open_session(common, true)?;
            let fed_id = session
                .resolve_optional_federation_id(mint.as_deref())
                .map_err(format_ecash_error)?;
            let res = session
                .migrate_retired_notes(&fed_id)
                .map_err(format_ecash_error)?;
            if common.json {
                return print_json(&res);
            }
            let snap = session.snapshot();
            let labels = fed_label_map(&snap);
            if res.migrated_count == 0 {
                println!(
                    "No retired-tree notes to upgrade on {} ({}).",
                    mint_display(&labels, &res.fed_id),
                    short_id(&res.fed_id)
                );
            } else {
                println!(
                    "Upgraded {} retired-tree note(s) to the active tree on {} ({}).",
                    res.migrated_count,
                    mint_display(&labels, &res.fed_id),
                    short_id(&res.fed_id)
                );
            }
            Ok(())
        }
        MintAction::Consolidate { mint } => {
            let (_w, _p, mut session) = open_session(common, true)?;
            let fed_id = session
                .resolve_optional_federation_id(mint.as_deref())
                .map_err(format_ecash_error)?;
            let rounds = session
                .consolidate_notes(&fed_id)
                .map_err(format_ecash_error)?;
            if common.json {
                return print_json(&serde_json::json!({
                    "fed_id": fed_id,
                    "consolidation_rounds": rounds,
                }));
            }
            let snap = session.snapshot();
            let labels = fed_label_map(&snap);
            if rounds == 0 {
                println!(
                    "Notes on {} ({}) are already consolidated.",
                    mint_display(&labels, &fed_id),
                    short_id(&fed_id)
                );
            } else {
                println!(
                    "Consolidated notes on {} ({}) in {rounds} swap round(s).",
                    mint_display(&labels, &fed_id),
                    short_id(&fed_id)
                );
            }
            Ok(())
        }
    }
}

fn check_leave_safety(
    snap: &EcashSnapshot,
    fed: &FederationSummary,
    force: bool,
    network: Network,
) -> Result<(), String> {
    if force {
        return Ok(());
    }
    let pending_deposits = snap
        .pending_deposits
        .iter()
        .filter(|d| d.fed_id == fed.federation_id && is_active_deposit(d.state))
        .count();
    let pending_withdrawals = snap
        .pending_withdrawals
        .iter()
        .filter(|w| w.fed_id == fed.federation_id && is_active_withdrawal(w.state))
        .count();
    let unclaimed_outgoing: Vec<_> = snap
        .outgoing_tokens
        .iter()
        .filter(|o| o.fed_id == fed.federation_id && o.status == OutgoingTokenStatus::Unclaimed)
        .collect();
    let unclaimed_outgoing_count = unclaimed_outgoing.len();
    let legacy_unclaimed_count = unclaimed_outgoing
        .iter()
        .filter(|o| o.send_counter.is_none())
        .count();
    let pending_sends = snap
        .pending_sends
        .iter()
        .filter(|ps| ps.fed_id == fed.federation_id)
        .count();

    let has_funds_or_pending = fed.available_grains > 0
        || fed.pending_send_grains > 0
        || fed.unclaimed_sent_grains > 0
        || fed.pending_change_grains > 0
        || fed.pending_melt_grains > 0
        || pending_deposits > 0
        || pending_withdrawals > 0
        || unclaimed_outgoing_count > 0
        || pending_sends > 0;

    if !has_funds_or_pending {
        return Ok(());
    }

    let mut lines = vec![format!(
        "refusing to leave mint {} ({}) without `--force` because funds or pending transfers remain:",
        fed.display_name,
        short_id(&fed.federation_id)
    )];
    lines.push(format!(
        "  Available balance:    {} ({} grains)",
        fmt_xsl(fed.available_grains),
        fed.available_grains
    ));
    if fed.pending_change_grains > 0 {
        lines.push(format!(
            "  Pending change:       {} ({} grains)",
            fmt_xsl(fed.pending_change_grains),
            fed.pending_change_grains
        ));
    }
    if fed.pending_melt_grains > 0 {
        lines.push(format!(
            "  Pending melt inputs:  {} ({} grains)",
            fmt_xsl(fed.pending_melt_grains),
            fed.pending_melt_grains
        ));
    }
    lines.push(format!("  Pending deposits:     {pending_deposits}"));
    lines.push(format!("  Pending withdrawals:  {pending_withdrawals}"));
    if unclaimed_outgoing_count > 0 {
        lines.push(format!(
            "  Unclaimed outgoing:   {unclaimed_outgoing_count} ({}{})",
            fmt_xsl(fed.unclaimed_sent_grains),
            if legacy_unclaimed_count > 0 {
                format!(", incl. {legacy_unclaimed_count} legacy non-seed token(s)")
            } else {
                String::new()
            }
        ));
    }
    if pending_sends > 0 {
        lines.push(format!(
            "  Pending sends (WAL):  {pending_sends} (run `scruple ecash --network {} recover` first)",
            network.as_str()
        ));
    }
    lines.push(
        "Recovery note: unspent eCash and deterministic unclaimed sent tokens can be recovered later from your wallet seed (24-word backup phrase or SIP-0003 sub-seed via `mints join <URL> --restore`) while the mint stays online. HOWEVER, unclaimed pending L1 deposit quotes (server-random quote IDs), interrupted pending sends, memos, and legacy pre-upgrade sent tokens are NOT auto-discovered from seed alone — claim, recover, or reclaim them first."
            .to_string(),
    );
    lines.push(format!(
        "To remove this mint anyway, re-run:\n  scruple ecash --network {} mints leave {} --force",
        network.as_str(),
        short_id(&fed.federation_id)
    ));
    Err(lines.join("\n"))
}

fn cmd_send(
    common: &EcashCommonArgs,
    amount_arg: &str,
    mint: Option<String>,
    memo: Option<String>,
) -> Result<(), String> {
    let (_w, _p, mut session) = open_session(common, true)?;
    let fed_id = session
        .resolve_optional_federation_id(mint.as_deref())
        .map_err(format_ecash_error)?;

    let amount_grains = if amount_arg.trim().eq_ignore_ascii_case("max") {
        let max = session.max_sendable_grains(&fed_id);
        if max == 0 {
            let quote = session
                .max_sendable_quote(&fed_id)
                .map_err(format_ecash_error)?;
            if quote.needs_consolidation && quote.max_after_consolidation_grains > 0 {
                return Err(format!(
                    "no single-swap sendable balance right now, but {} is available after consolidating notes (run `scruple ecash --network {} mints consolidate {}`)",
                    fmt_xsl(quote.max_after_consolidation_grains),
                    common.network.as_str(),
                    short_id(&fed_id)
                ));
            }
            return Err("no sendable Spending balance on this mint (after swap fee)".into());
        }
        max
    } else {
        let parsed = parse_scruples(amount_arg)?;
        if parsed == 0 {
            return Err("send amount must be greater than 0".into());
        }
        parsed
    };

    let res = session
        .send(&fed_id, amount_grains, memo.as_deref())
        .map_err(format_ecash_error)?;
    let snap = session.snapshot();
    let remaining = snap
        .federations
        .iter()
        .find(|f| f.federation_id == res.fed_id)
        .map(|f| f.available_grains)
        .unwrap_or(0);

    if common.json {
        return print_json(&serde_json::json!({
            "outgoing_id": res.outgoing_id,
            "fed_id": res.fed_id,
            "token": res.token,
            "amount_grains": res.amount_grains,
            "fee_grains": res.fee_grains,
            "change_grains": res.change_grains,
            "remaining_available_grains": remaining,
            "memo": res.memo,
            "consolidated_swaps": res.consolidated_swaps,
        }));
    }

    println!(
        "Created eCash bearer token for {} (fee: {}, remaining: {})",
        fmt_xsl(res.amount_grains),
        fmt_xsl(res.fee_grains),
        fmt_xsl(remaining)
    );
    if !res.memo.is_empty() {
        println!("Memo:        {}", res.memo);
    }
    if res.consolidated_swaps > 0 {
        println!(
            "Consolidated: {} automatic swap round(s)",
            res.consolidated_swaps
        );
    }
    println!(
        "Outgoing ID: {}  (saved in encrypted Outbox; reclaim if unclaimed: scruple ecash --network {} reclaim {})",
        res.outgoing_id,
        common.network.as_str(),
        res.outgoing_id
    );
    println!();
    println!("{}", res.token);
    Ok(())
}

fn cmd_receive(common: &EcashCommonArgs, raw_token: &str, auto_join: bool) -> Result<(), String> {
    let input = read_token_arg(raw_token)?;
    let preview = decode_token_preview(&input).map_err(format_ecash_error)?;
    if preview.has_htlc_lock() {
        let lock_summary = preview
            .lock_descriptors
            .iter()
            .map(format_lock_descriptor_summary)
            .collect::<Vec<_>>()
            .join("; ");
        return Err(format!(
            "HTLC-locked token ({lock_summary}) cannot be claimed via plain `receive`; use `scruple ecash --network {} htlc-claim --token <TOKEN> --preimage <HEX>` (with preimage) or `scruple ecash --network {} htlc-refund --token <TOKEN>` (after locktime)",
            common.network.as_str(),
            common.network.as_str()
        ));
    }

    let (_w, _p, mut session) = open_session(common, false)?;
    let snap = session.snapshot();
    let already_joined = snap
        .federations
        .iter()
        .any(|f| f.federation_id == preview.fed_id);

    if !already_joined && !auto_join {
        if common.json {
            print_json(&serde_json::json!({
                "claimed": false,
                "reason": "mint_not_joined",
                "preview": token_preview_json(&preview),
            }))?;
        } else {
            println!("Token Preview (mint not joined yet):");
            println!(
                "  Amount:      {} ({} grains)",
                fmt_xsl(preview.total_amount_grains),
                preview.total_amount_grains
            );
            println!(
                "  Mint URL:    {}",
                if preview.gateway_url.is_empty() {
                    "(none)"
                } else {
                    &preview.gateway_url
                }
            );
            println!("  Federation:  {}", preview.fed_id);
            if !preview.memo.is_empty() {
                println!("  Memo:        {}", preview.memo);
            }
            println!("  Notes:       {}", preview.note_count);
            println!();
            println!(
                "Re-run with `--auto-join` to verify and join this mint automatically, or join it first:"
            );
            if !preview.gateway_url.is_empty() {
                println!(
                    "  scruple ecash --network {} mints join {}",
                    common.network.as_str(),
                    preview.gateway_url
                );
            }
        }
        return Err(
            "token mint is not joined yet; re-run with `--auto-join` or join the mint first".into(),
        );
    }

    let res = session
        .receive(&input, auto_join)
        .map_err(format_ecash_error)?;
    let snap_after = session.snapshot();
    let labels = fed_label_map(&snap_after);

    if common.json {
        return print_json(&res);
    }

    println!(
        "Claimed {} into Spending balance on {} ({})",
        fmt_xsl(res.amount_grains),
        mint_display(&labels, &res.fed_id),
        short_id(&res.fed_id)
    );
    println!(
        "  Gross: {}, swap fee: {}, note: tree={} leaf={}",
        fmt_xsl(res.gross_amount_grains),
        fmt_xsl(res.fee_grains),
        res.tree_id,
        res.leaf_index
    );
    if !res.memo.is_empty() {
        println!("  Memo:  {}", res.memo);
    }
    if res.auto_joined {
        println!("  Note:  auto-joined mint after verifying federation ID & network");
    }
    Ok(())
}

fn cmd_pubkey(common: &EcashCommonArgs) -> Result<(), String> {
    let (_w, _p, session) = open_session(common, false)?;
    let pk_hex = hex::encode(session.sqisign_pubkey());
    if common.json {
        return print_json(&serde_json::json!({
            "network": common.network.as_str(),
            "sqisign_pubkey_hex": pk_hex,
        }));
    }
    println!("eCash SQIsign Public Key (83 bytes, for P2PK / HTLC locks):");
    println!("  {pk_hex}");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_htlc_create(
    common: &EcashCommonArgs,
    amount_arg: &str,
    hash_hex: &str,
    receiver_pk_hex: &str,
    locktime_offset_secs: u64,
    hash_type: Option<CliHtlcHashType>,
    sha256: bool,
    mint: Option<String>,
    memo: Option<String>,
) -> Result<(), String> {
    if sha256 && hash_type == Some(CliHtlcHashType::Blake3) {
        return Err(
            "conflicting flags: `--sha256` cannot be combined with `--hash-type blake3`".into(),
        );
    }
    let effective_hash_type = if sha256 {
        CliHtlcHashType::Sha256
    } else {
        hash_type.unwrap_or(CliHtlcHashType::Blake3)
    };

    let amount_grains = parse_scruples(amount_arg)?;
    if amount_grains == 0 {
        return Err("HTLC amount must be greater than 0".into());
    }
    if locktime_offset_secs == 0 {
        return Err(
            "HTLC `--locktime-offset` must be greater than 0 to prevent permanent lockup".into(),
        );
    }
    let htlc_digest = parse_fixed_hex::<32>(hash_hex, "--hash")?;
    let receiver_pk = parse_fixed_hex::<PK_LEN>(receiver_pk_hex, "--receiver-pk")?;

    let (_w, _p, mut session) = open_session(common, true)?;
    let fed_id = session
        .resolve_optional_federation_id(mint.as_deref())
        .map_err(format_ecash_error)?;

    let (res, lock_desc, locktime, refund_pk) = match effective_hash_type {
        CliHtlcHashType::Blake3 => {
            let (res, lock) = session
                .htlc_create_note(
                    &fed_id,
                    amount_grains,
                    htlc_digest,
                    receiver_pk,
                    locktime_offset_secs,
                    memo.as_deref(),
                )
                .map_err(format_ecash_error)?;
            let locktime = lock.locktime;
            let refund_pk = lock.refund_pk;
            (res, LockDescriptor::Htlc(lock), locktime, refund_pk)
        }
        CliHtlcHashType::Sha256 => {
            let (res, lock) = session
                .htlc_create_sha256_note(
                    &fed_id,
                    amount_grains,
                    htlc_digest,
                    receiver_pk,
                    locktime_offset_secs,
                    memo.as_deref(),
                )
                .map_err(format_ecash_error)?;
            let locktime = lock.locktime;
            let refund_pk = lock.refund_pk;
            (res, LockDescriptor::HtlcSha256(lock), locktime, refund_pk)
        }
    };

    let snap = session.snapshot();
    let remaining = snap
        .federations
        .iter()
        .find(|f| f.federation_id == res.fed_id)
        .map(|f| f.available_grains)
        .unwrap_or(0);

    if common.json {
        return print_json(&serde_json::json!({
            "outgoing_id": res.outgoing_id,
            "fed_id": res.fed_id,
            "token": res.token,
            "amount_grains": res.amount_grains,
            "fee_grains": res.fee_grains,
            "change_grains": res.change_grains,
            "remaining_available_grains": remaining,
            "memo": res.memo,
            "consolidated_swaps": res.consolidated_swaps,
            "lock_type": lock_descriptor_type_name(&lock_desc),
            "lock_tag": lock_desc.tag(),
            "htlc_digest": hex::encode(htlc_digest),
            "receiver_pk": hex::encode(receiver_pk),
            "refund_pk": hex::encode(refund_pk),
            "locktime": locktime,
            "lock_descriptor": lock_desc,
        }));
    }

    println!(
        "Created {} token for {} (fee: {}, remaining: {})",
        format_lock_tag_name(lock_desc.tag()),
        fmt_xsl(res.amount_grains),
        fmt_xsl(res.fee_grains),
        fmt_xsl(remaining)
    );
    println!(
        "Lock:        {}",
        format_lock_descriptor_summary(&lock_desc)
    );
    println!(
        "Locktime:    {} ({})",
        locktime,
        format_utc_timestamp(locktime)
    );
    if !res.memo.is_empty() {
        println!("Memo:        {}", res.memo);
    }
    if res.consolidated_swaps > 0 {
        println!(
            "Consolidated: {} automatic swap round(s)",
            res.consolidated_swaps
        );
    }
    println!(
        "Outgoing ID: {}  (refund after locktime: scruple ecash --network {} htlc-refund --token <TOKEN>)",
        res.outgoing_id,
        common.network.as_str()
    );
    println!();
    println!("{}", res.token);
    Ok(())
}

fn cmd_htlc_claim(
    common: &EcashCommonArgs,
    raw_token: &str,
    raw_preimage: &str,
) -> Result<(), String> {
    if raw_token.trim() == "-" && raw_preimage.trim() == "-" {
        return Err("cannot read both --token and --preimage from stdin".into());
    }
    let input = read_token_arg(raw_token)?;
    let preimage = read_preimage_arg(raw_preimage)?;
    let preview = decode_token_preview(&input).map_err(format_ecash_error)?;
    if !preview.has_htlc_lock() {
        return Err(
            "token is not HTLC-locked; use `scruple ecash receive` for bearer or P2PK tokens"
                .into(),
        );
    }

    let (_w, _p, mut session) = open_session(common, false)?;
    let snap = session.snapshot();
    if !snap
        .federations
        .iter()
        .any(|f| f.federation_id == preview.fed_id)
    {
        let join_hint = if !preview.gateway_url.is_empty() {
            format!(
                " (join it first with `scruple ecash --network {} mints join {}`)",
                common.network.as_str(),
                preview.gateway_url
            )
        } else {
            String::new()
        };
        return Err(format!(
            "HTLC token mint {} is not joined yet{join_hint}; refusing to reveal preimage to an unverified mint",
            short_id(&preview.fed_id)
        ));
    }

    let res = session
        .htlc_claim(&input, *preimage)
        .map_err(format_ecash_error)?;
    let snap_after = session.snapshot();
    let labels = fed_label_map(&snap_after);

    if common.json {
        return print_json(&res);
    }

    println!(
        "Claimed HTLC payment of {} into Spending balance on {} ({})",
        fmt_xsl(res.amount_grains),
        mint_display(&labels, &res.fed_id),
        short_id(&res.fed_id)
    );
    println!(
        "  Gross: {}, swap fee: {}, note: tree={} leaf={}",
        fmt_xsl(res.gross_amount_grains),
        fmt_xsl(res.fee_grains),
        res.tree_id,
        res.leaf_index
    );
    if !res.memo.is_empty() {
        println!("  Memo:  {}", res.memo);
    }
    Ok(())
}

fn cmd_htlc_refund(common: &EcashCommonArgs, raw_token: &str) -> Result<(), String> {
    let input = read_token_arg(raw_token)?;
    let preview = decode_token_preview(&input).map_err(format_ecash_error)?;
    if !preview.has_lock_descriptor {
        return Err(
            "token has no conditional lock descriptor; use `scruple ecash receive` or `scruple ecash reclaim` for bearer tokens"
                .into(),
        );
    }

    let (_w, _p, mut session) = open_session(common, false)?;
    let snap = session.snapshot();
    if !snap
        .federations
        .iter()
        .any(|f| f.federation_id == preview.fed_id)
    {
        return Err(format!(
            "locked token mint {} is not joined yet; join the mint first before refunding",
            short_id(&preview.fed_id)
        ));
    }

    let res = session.htlc_refund(&input).map_err(format_ecash_error)?;
    let snap_after = session.snapshot();
    let labels = fed_label_map(&snap_after);

    if common.json {
        return print_json(&res);
    }

    println!(
        "Refunded locked token of {} back into Spending balance on {} ({})",
        fmt_xsl(res.amount_grains),
        mint_display(&labels, &res.fed_id),
        short_id(&res.fed_id)
    );
    println!(
        "  Gross: {}, swap fee: {}, note: tree={} leaf={}",
        fmt_xsl(res.gross_amount_grains),
        fmt_xsl(res.fee_grains),
        res.tree_id,
        res.leaf_index
    );
    if !res.memo.is_empty() {
        println!("  Memo:  {}", res.memo);
    }
    Ok(())
}

fn cmd_pending(
    common: &EcashCommonArgs,
    mint: Option<String>,
    show_all: bool,
) -> Result<(), String> {
    let (_w, _p, session) = open_session(common, true)?;
    let filter_fed = match mint.as_deref() {
        Some(q) => Some(
            session
                .resolve_federation_id(q)
                .map_err(format_ecash_error)?,
        ),
        None => None,
    };
    let snap = session.snapshot();
    let labels = fed_label_map(&snap);

    let outgoing: Vec<_> = snap
        .outgoing_tokens
        .iter()
        .filter(|o| filter_fed.as_deref().is_none_or(|f| f == o.fed_id))
        .filter(|o| show_all || o.status == OutgoingTokenStatus::Unclaimed)
        .collect();
    let pending_sends: Vec<_> = snap
        .pending_sends
        .iter()
        .filter(|ps| filter_fed.as_deref().is_none_or(|f| f == ps.fed_id))
        .collect();
    let deposits: Vec<_> = snap
        .pending_deposits
        .iter()
        .filter(|d| filter_fed.as_deref().is_none_or(|f| f == d.fed_id))
        .filter(|d| show_all || is_active_deposit(d.state))
        .collect();
    let withdrawals: Vec<_> = snap
        .pending_withdrawals
        .iter()
        .filter(|w| filter_fed.as_deref().is_none_or(|f| f == w.fed_id))
        .filter(|w| show_all || is_active_withdrawal(w.state))
        .collect();

    if common.json {
        // Omit raw bearer token secrets from JSON listing unless specifically requested;
        // emit safe metadata fields.
        let safe_outgoing: Vec<_> = outgoing
            .iter()
            .map(|o| {
                serde_json::json!({
                    "id": o.id,
                    "fed_id": o.fed_id,
                    "amount_grains": o.amount_grains,
                    "fee_grains": o.fee_grains,
                    "memo": o.memo,
                    "created_unix": o.created_unix,
                    "status": o.status,
                    "send_counter": o.send_counter,
                    "has_lock_descriptor": o.has_lock_descriptor,
                })
            })
            .collect();
        return print_json(&serde_json::json!({
            "network": snap.network.as_str(),
            "pending_sends": pending_sends,
            "outgoing_tokens": safe_outgoing,
            "pending_deposits": deposits,
            "pending_withdrawals": withdrawals,
        }));
    }

    if pending_sends.is_empty()
        && outgoing.is_empty()
        && deposits.is_empty()
        && withdrawals.is_empty()
    {
        println!("No pending eCash transfers or unclaimed outgoing tokens.");
        return Ok(());
    }

    if !pending_sends.is_empty() {
        println!(
            "Interrupted Sends (awaiting recovery) ({}):",
            pending_sends.len()
        );
        for ps in &pending_sends {
            let memo_disp = if ps.memo.is_empty() { "-" } else { &ps.memo };
            println!(
                "  {}  {}  mint={}  memo={}",
                ps.request_id,
                fmt_xsl(ps.amount_grains),
                mint_display(&labels, &ps.fed_id),
                memo_disp
            );
        }
        println!(
            "  Action: run `scruple ecash --network {} recover` to finalize into Outbox or unlock inputs.",
            snap.network.as_str()
        );
    }

    if !outgoing.is_empty() {
        if !pending_sends.is_empty() {
            println!();
        }
        println!("Outgoing Bearer Tokens (Outbox) ({}):", outgoing.len());
        println!(
            "  {:<28} {:<20} {:<18} {:<10} {:<10} MEMO",
            "ID", "MINT", "AMOUNT", "AGE", "STATUS"
        );
        for o in &outgoing {
            let memo_disp = if !o.memo.is_empty() {
                o.memo.as_str()
            } else if o.id.starts_with("restored_") {
                "(restored from seed)"
            } else {
                "-"
            };
            let lock_tag = if o.has_lock_descriptor {
                let lock_names: Vec<&'static str> = decode_token_preview(&o.token)
                    .ok()
                    .map(|p| {
                        p.lock_descriptors
                            .iter()
                            .map(lock_descriptor_type_name)
                            .collect()
                    })
                    .unwrap_or_default();
                if lock_names.is_empty() {
                    " [locked]".to_string()
                } else {
                    format!(" [locked: {}]", lock_names.join(","))
                }
            } else {
                String::new()
            };
            println!(
                "  {:<28} {:<20} {:<18} {:<10} {:<10} {}{}",
                o.id,
                mint_display(&labels, &o.fed_id),
                fmt_xsl(o.amount_grains),
                format_age(o.created_unix),
                format_outgoing_status(o.status),
                memo_disp,
                lock_tag
            );
        }
        println!(
            "  Tip: check claim status with `mints sync`, reclaim with `reclaim <ID>`, or dismiss resolved entries with `dismiss <ID>` (network: {}).",
            snap.network.as_str()
        );
    }

    if !deposits.is_empty() {
        if !pending_sends.is_empty() || !outgoing.is_empty() {
            println!();
        }
        println!(
            "Pending Deposits — Saving (L1) -> Spending ({}):",
            deposits.len()
        );
        for d in &deposits {
            println!(
                "  {}  [{}]  {}  ({}/{} confs)  mint={}",
                d.quote_id,
                format_mint_quote_state(d.state),
                fmt_xsl(if d.credited_grains > 0 {
                    d.credited_grains
                } else {
                    d.amount_grains
                }),
                d.confirmations,
                d.required_confirmations,
                mint_display(&labels, &d.fed_id)
            );
            println!("    Address: {}", d.address);
            if let Some(txid) = &d.l1_txid {
                println!("    L1 txid: {txid}");
            }
            if d.state == MintQuoteState::Paid {
                println!(
                    "    Ready to claim: scruple ecash --network {} deposit claim {}",
                    snap.network.as_str(),
                    d.quote_id
                );
            }
        }
    }

    if !withdrawals.is_empty() {
        if !outgoing.is_empty() || !deposits.is_empty() {
            println!();
        }
        println!(
            "Pending Withdrawals — Spending -> Saving (L1) ({}):",
            withdrawals.len()
        );
        for w in &withdrawals {
            println!(
                "  {}  [{}]  {}  (fee reserve: {})  mint={}",
                w.quote_id,
                format_melt_state(w.state),
                fmt_xsl(w.amount_grains),
                fmt_xsl(w.fee_reserve_grains),
                mint_display(&labels, &w.fed_id)
            );
            println!("    To: {}", w.target_address);
            if w.pending_change_grains > 0 {
                println!(
                    "    Returning change: {} (credits upon confirmation)",
                    fmt_xsl(w.pending_change_grains)
                );
            }
            if let Some(txid) = &w.l1_txid {
                println!("    L1 txid: {txid}");
            }
        }
    }

    Ok(())
}

fn cmd_reclaim(common: &EcashCommonArgs, outgoing_id: &str) -> Result<(), String> {
    let (_w, _p, mut session) = open_session(common, false)?;
    let res = session
        .reclaim_outgoing(outgoing_id.trim())
        .map_err(format_ecash_error)?;
    let snap = session.snapshot();
    let labels = fed_label_map(&snap);

    if common.json {
        return print_json(&res);
    }

    println!(
        "Reclaimed {} back into Spending balance on {} ({}) (swap fee: {})",
        fmt_xsl(res.amount_grains),
        mint_display(&labels, &res.fed_id),
        short_id(&res.fed_id),
        fmt_xsl(res.fee_grains)
    );
    Ok(())
}

fn cmd_dismiss(common: &EcashCommonArgs, outgoing_id: &str) -> Result<(), String> {
    let (_w, _p, mut session) = open_session(common, false)?;
    let id = outgoing_id.trim();
    let removed = session.dismiss_outgoing(id).map_err(format_ecash_error)?;

    if common.json {
        return print_json(&serde_json::json!({
            "outgoing_id": id,
            "dismissed": removed,
        }));
    }

    if removed {
        println!("Dismissed resolved outgoing token '{id}' from Outbox.");
    } else {
        println!("Outgoing token '{id}' not found in Outbox.");
    }
    Ok(())
}

fn broadcast_l1_deposit_payment(
    common: &EcashCommonArgs,
    opts: &DepositCreateOpts,
    rpc_endpoint: (&str, &str),
    l1_wallet: &mut Wallet,
    save_pass: &Option<Zeroizing<String>>,
    quote: &PendingDepositView,
) -> Result<(String, u64), String> {
    let (rpc, rpc_cookie) = rpc_endpoint;
    let deposit_address = &quote.address;
    let amount_grains = quote.amount_grains;
    let (recipient_ver, recipient_hash, is_legacy) =
        parse_address_for_network(deposit_address.trim(), common.network)?;
    if is_legacy {
        return Err(
            "deposit --pay requires a checksummed Bech32m address (txsl1.../dxsl1...), refusing legacy hex address"
                .into(),
        );
    }
    let hashes: Vec<String> = l1_wallet
        .keys
        .iter()
        .map(|k| k.addr_hash_hex.clone())
        .collect();
    let list = rpc_fetch_utxos_chunked(rpc, rpc_cookie, &hashes)?;
    let live_utxos: HashMap<OutPoint, scruple::types::Utxo> =
        list.iter().map(|u| (u.outpoint, u.utxo.clone())).collect();
    l1_wallet.reconcile_with_utxos(&live_utxos);

    let mature: Vec<(OutPoint, scruple::types::Utxo)> = list
        .into_iter()
        .filter(|u| u.mature)
        .map(|u| (u.outpoint, u.utxo))
        .collect();

    let (selected_utxos, _sel_preview) = l1_wallet
        .select_coins_for_fee_rate(
            &mature,
            recipient_ver,
            recipient_hash,
            Some(amount_grains),
            opts.fee_rate,
            None,
        )
        .map_err(|e| e.to_string())?;

    let (tx, preview) = l1_wallet
        .build_and_sign_tx_coin_control(
            &selected_utxos,
            recipient_ver,
            recipient_hash,
            Some(amount_grains),
            opts.fee_rate,
            None,
            |candidate| rpc_is_addr_used(rpc, rpc_cookie, candidate),
        )
        .map_err(|e| e.to_string())?;

    let prev_pending = l1_wallet.pending_spent.clone();
    let prev_raw = l1_wallet.pending_tx_raw.clone();
    let prev_history_len = l1_wallet.tx_history.len();
    l1_wallet.record_pending_tx_with_label(
        &tx,
        format!("eCash deposit ({deposit_address})"),
        preview.send_amount,
        preview.fee,
    );
    l1_wallet
        .save_with_passphrase(&common.wallet, pass_str(save_pass))
        .map_err(|e| format!("failed to persist pending L1 deposit spend before broadcast: {e}"))?;

    let txid_hex = hex::encode(tx.txid());
    let raw = tx.to_bytes();
    match call_rpc_classified(
        rpc,
        "submit_tx",
        serde_json::json!({ "tx_hex": hex::encode(&raw), "fast_fluff": opts.fast_fluff }),
        Some(rpc_cookie),
    ) {
        Ok(_) => Ok((txid_hex, preview.fee)),
        Err(RpcCallError::PreTransmit(e)) | Err(RpcCallError::ServerRejected(e)) => {
            l1_wallet.pending_spent = prev_pending;
            l1_wallet.pending_tx_raw = prev_raw;
            l1_wallet.tx_history.truncate(prev_history_len);
            if let Err(save_err) =
                l1_wallet.save_with_passphrase(&common.wallet, pass_str(save_pass))
            {
                return Err(format!(
                    "L1 deposit broadcast failed ({e}); additionally failed to roll back pending spend: {save_err}"
                ));
            }
            Err(format!("L1 deposit broadcast failed: {e}"))
        }
        Err(RpcCallError::AmbiguousPostTransmit(e)) => Err(format!(
            "ambiguous L1 deposit broadcast result for txid {txid_hex} (pending spend lock preserved): {e}"
        )),
    }
}

fn cmd_deposit_create(
    common: &EcashCommonArgs,
    amount_arg: &str,
    opts: &DepositCreateOpts,
) -> Result<(), String> {
    let amount_grains = parse_scruples(amount_arg)?;
    if amount_grains == 0 {
        return Err("deposit amount must be greater than 0".into());
    }

    // Pre-validate `--pay` fee rate, RPC reachability, cookie, and network BEFORE creating a quote
    // on the mint so offline/wrong-network RPC never leaves an orphaned deposit quote.
    let prechecked_rpc = if opts.pay {
        if opts.fee_rate < MIN_RELAY_FEE_PER_BYTE {
            return Err(format!(
                "--fee-rate must be >= {MIN_RELAY_FEE_PER_BYTE} grain/byte"
            ));
        }
        Some(verify_rpc_network_for_ecash(
            common.network,
            &common.data_dir,
            opts.rpc.clone(),
            opts.cookie.as_deref(),
        )?)
    } else {
        None
    };

    // Hold L1 wallet lock only if `--pay` will modify wallet.json, and drop it before `--wait`.
    let wallet_lock = if opts.pay {
        Some(WalletFileLock::acquire(&common.wallet).map_err(|e| e.to_string())?)
    } else {
        None
    };

    let (mut l1_wallet, save_pass, mut session) = open_session(common, true)?;
    let fed_id = session
        .resolve_optional_federation_id(opts.mint.as_deref())
        .map_err(format_ecash_error)?;

    let quote: PendingDepositView = session
        .mint_quote(&fed_id, amount_grains)
        .map_err(format_ecash_error)?;

    let mut paid_txid: Option<String> = None;
    let mut paid_fee: Option<u64> = None;

    if let Some((rpc_addr, rpc_cookie)) = &prechecked_rpc {
        let (txid, fee) = broadcast_l1_deposit_payment(
            common,
            opts,
            (rpc_addr.as_str(), rpc_cookie.as_str()),
            &mut l1_wallet,
            &save_pass,
            &quote,
        )
        .map_err(|e| {
            format!(
                "deposit quote {} (address: {}) was created, but L1 payment failed: {e}",
                quote.quote_id, quote.address
            )
        })?;
        paid_txid = Some(txid);
        paid_fee = Some(fee);
    }
    drop(wallet_lock);

    if !common.json {
        println!("Deposit Quote Created — Saving (L1) -> Spending (eCash)");
        println!("  Quote ID:       {}", quote.quote_id);
        println!("  Federation:     {}", short_id(&quote.fed_id));
        println!(
            "  Amount:         {} ({} grains)",
            fmt_xsl(quote.amount_grains),
            quote.amount_grains
        );
        println!("  Deposit addr:   {}", quote.address);
        println!(
            "  Confirmations:  {} required",
            quote.required_confirmations
        );
        println!("  State:          {}", format_mint_quote_state(quote.state));
        if let Some(txid) = &paid_txid {
            println!(
                "  L1 payment:     broadcasted txid {txid} (L1 fee: {})",
                fmt_xsl(paid_fee.unwrap_or(0))
            );
        }
    }

    if !opts.wait {
        if common.json {
            return print_json(&serde_json::json!({
                "quote": quote,
                "l1_payment_txid": paid_txid,
                "l1_payment_fee_grains": paid_fee,
                "claimed": serde_json::Value::Null,
            }));
        }
        if paid_txid.is_none() {
            println!(
                "  Send exactly {} to the deposit address above, then poll & claim:",
                fmt_xsl(quote.amount_grains)
            );
        }
        println!(
            "  Check status: scruple ecash --network {} deposit status {}",
            common.network.as_str(),
            quote.quote_id
        );
        println!(
            "  Claim funds:  scruple ecash --network {} deposit claim {}",
            common.network.as_str(),
            quote.quote_id
        );
        return Ok(());
    }

    // Poll until PAID and auto-claim.
    signals::install_stop_handlers();
    let poll_every = Duration::from_secs(opts.poll_interval_secs.max(1));
    let timeout = Duration::from_secs(opts.timeout_secs.max(1));
    let start = Instant::now();
    let mut last_status_line = String::new();
    let mut latest = quote.clone();

    loop {
        if signals::stop_requested() {
            return Err(format!(
                "interrupted while waiting for deposit quote {}; check later with `scruple ecash --network {} deposit status {}`",
                quote.quote_id,
                common.network.as_str(),
                quote.quote_id
            ));
        }
        match session.poll_mint_quote(&fed_id, &quote.quote_id) {
            Ok(updated) => {
                latest = updated;
                let line = format!(
                    "[deposit] {} state={} ({}/{} confirmations)",
                    latest.quote_id,
                    format_mint_quote_state(latest.state),
                    latest.confirmations,
                    latest.required_confirmations
                );
                if line != last_status_line {
                    eprintln!("{line}");
                    last_status_line = line;
                }
                match latest.state {
                    MintQuoteState::Paid => {
                        let claimed = session
                            .mint_claim(&fed_id, &latest.quote_id)
                            .map_err(format_ecash_error)?;
                        if common.json {
                            return print_json(&serde_json::json!({
                                "quote": latest,
                                "l1_payment_txid": paid_txid,
                                "l1_payment_fee_grains": paid_fee,
                                "claimed": claimed,
                            }));
                        }
                        println!(
                            "Deposit claimed! Credited {} to Spending balance (tree={}, leaf={}).",
                            fmt_xsl(claimed.amount_grains),
                            claimed.tree_id,
                            claimed.leaf_index
                        );
                        return Ok(());
                    }
                    MintQuoteState::Issued => {
                        if common.json {
                            return print_json(&serde_json::json!({
                                "quote": latest,
                                "l1_payment_txid": paid_txid,
                                "l1_payment_fee_grains": paid_fee,
                                "claimed": "already_issued",
                            }));
                        }
                        println!("Deposit quote {} is already ISSUED.", latest.quote_id);
                        return Ok(());
                    }
                    MintQuoteState::Expired => {
                        return Err(format!("deposit quote {} expired", latest.quote_id));
                    }
                    MintQuoteState::DoubleSpendDetected => {
                        return Err(format!(
                            "deposit quote {} flagged for double-spend",
                            latest.quote_id
                        ));
                    }
                    MintQuoteState::Unpaid | MintQuoteState::SeenMempool => {}
                }
            }
            Err(e) => {
                eprintln!("[warn] deposit poll error (retrying): {e}");
            }
        }
        if start.elapsed() >= timeout {
            return Err(format!(
                "timed out waiting for deposit quote {} after {}s (last state: {})",
                latest.quote_id,
                opts.timeout_secs,
                format_mint_quote_state(latest.state)
            ));
        }
        thread::sleep(poll_every);
    }
}

fn resolve_deposit_fed_id(
    session: &EcashSession,
    quote_id: &str,
    mint: Option<&str>,
) -> Result<String, String> {
    if let Some(q) = mint {
        return session.resolve_federation_id(q).map_err(format_ecash_error);
    }
    let qid = quote_id.trim();
    let snap = session.snapshot();
    if let Some(found) = snap.pending_deposits.iter().find(|d| d.quote_id == qid) {
        return Ok(found.fed_id.clone());
    }
    session
        .resolve_optional_federation_id(None)
        .map_err(format_ecash_error)
}

fn cmd_deposit_status(
    common: &EcashCommonArgs,
    quote_id: &str,
    mint: Option<String>,
) -> Result<(), String> {
    let (_w, _p, mut session) = open_session(common, true)?;
    let fed_id = resolve_deposit_fed_id(&session, quote_id, mint.as_deref())?;
    let view = session
        .poll_mint_quote(&fed_id, quote_id)
        .map_err(format_ecash_error)?;

    if common.json {
        return print_json(&view);
    }

    println!("Deposit Quote Status:");
    println!("  Quote ID:       {}", view.quote_id);
    println!("  Federation:     {}", short_id(&view.fed_id));
    println!("  State:          {}", format_mint_quote_state(view.state));
    println!("  Amount:         {}", fmt_xsl(view.amount_grains));
    if view.credited_grains > 0 {
        println!("  Credited:       {}", fmt_xsl(view.credited_grains));
    }
    println!(
        "  Confirmations:  {}/{}",
        view.confirmations, view.required_confirmations
    );
    println!("  Deposit addr:   {}", view.address);
    if let Some(txid) = &view.l1_txid {
        println!("  L1 txid:        {txid}");
    }
    if view.state == MintQuoteState::Paid {
        println!(
            "  Ready to claim: scruple ecash --network {} deposit claim {}",
            common.network.as_str(),
            view.quote_id
        );
    }
    Ok(())
}

fn cmd_deposit_claim(
    common: &EcashCommonArgs,
    quote_id: &str,
    mint: Option<String>,
) -> Result<(), String> {
    let (_w, _p, mut session) = open_session(common, true)?;
    let fed_id = resolve_deposit_fed_id(&session, quote_id, mint.as_deref())?;
    let claimed = session
        .mint_claim(&fed_id, quote_id)
        .map_err(format_ecash_error)?;

    if common.json {
        return print_json(&claimed);
    }

    println!(
        "Claimed deposit quote {} -> {} credited to Spending balance (tree={}, leaf={})",
        claimed.quote_id,
        fmt_xsl(claimed.amount_grains),
        claimed.tree_id,
        claimed.leaf_index
    );
    Ok(())
}

fn resolve_withdrawal_fed_id(
    session: &EcashSession,
    quote_id: &str,
    mint: Option<&str>,
) -> Result<String, String> {
    if let Some(q) = mint {
        return session.resolve_federation_id(q).map_err(format_ecash_error);
    }
    let qid = quote_id.trim();
    let snap = session.snapshot();
    if let Some(found) = snap.pending_withdrawals.iter().find(|w| w.quote_id == qid) {
        return Ok(found.fed_id.clone());
    }
    session
        .resolve_optional_federation_id(None)
        .map_err(format_ecash_error)
}

#[allow(clippy::too_many_arguments)]
fn cmd_withdraw(
    common: &EcashCommonArgs,
    amount_arg: &str,
    to: Option<String>,
    mint: Option<String>,
    speed: MeltSpeed,
    wait: bool,
    poll_interval_secs: u64,
    timeout_secs: u64,
) -> Result<(), String> {
    // If `--to` is omitted, acquire WalletFileLock so we can derive & persist a fresh Saving receive address safely.
    let wallet_lock = if to.is_none() {
        Some(WalletFileLock::acquire(&common.wallet).map_err(|e| e.to_string())?)
    } else {
        None
    };

    let (mut l1_wallet, save_pass, mut session) = open_session(common, true)?;
    let fed_id = session
        .resolve_optional_federation_id(mint.as_deref())
        .map_err(format_ecash_error)?;

    let amount_grains = if amount_arg.trim().eq_ignore_ascii_case("max") {
        let max = session.max_withdrawable_grains(&fed_id, speed);
        if max == 0 {
            let quote = session
                .max_withdrawable_quote(&fed_id, speed)
                .map_err(format_ecash_error)?;
            if quote.needs_consolidation && quote.max_after_consolidation_grains > 0 {
                return Err(format!(
                    "no single-melt withdrawable balance right now, but {} is available after consolidating notes (run `scruple ecash --network {} mints consolidate {}`)",
                    fmt_xsl(quote.max_after_consolidation_grains),
                    common.network.as_str(),
                    short_id(&fed_id)
                ));
            }
            return Err(
                "insufficient Spending balance to withdraw after fee reserve & minimum melt limit"
                    .into(),
            );
        }
        max
    } else {
        let parsed = parse_scruples(amount_arg)?;
        if parsed == 0 {
            return Err("withdrawal amount must be greater than 0".into());
        }
        parsed
    };

    let (target_addr, derived_fresh) = match to {
        Some(addr) => (addr, false),
        None => {
            let rec = l1_wallet
                .try_next_receive_address()
                .map_err(|e| e.to_string())?;
            let hash = rec.addr_hash().map_err(|e| e.to_string())?;
            let bech32 = format_address_bech32m(common.network, ADDR_VERSION_SQISIGN_L1, &hash);
            if l1_wallet.get_label(&rec.address).is_none() {
                l1_wallet.set_label(rec.address.clone(), "eCash withdrawal".to_string());
            }
            l1_wallet
                .save_with_passphrase(&common.wallet, pass_str(&save_pass))
                .map_err(|e| format!("failed to save derived Saving receive address: {e}"))?;
            (bech32, true)
        }
    };
    drop(wallet_lock);

    let view: PendingWithdrawalView = session
        .melt(&fed_id, &target_addr, amount_grains, speed)
        .map_err(format_ecash_error)?;

    if !common.json {
        println!("Withdrawal Initiated — Spending (eCash) -> Saving (L1)");
        println!("  Quote ID:         {}", view.quote_id);
        println!("  Federation:       {}", short_id(&view.fed_id));
        println!(
            "  Destination:      {}{}",
            view.target_address,
            if derived_fresh {
                " (freshly derived Saving address)"
            } else {
                ""
            }
        );
        println!(
            "  Amount:           {} ({} grains)",
            fmt_xsl(view.amount_grains),
            view.amount_grains
        );
        println!("  Fee reserve:      {}", fmt_xsl(view.fee_reserve_grains));
        if view.pending_change_grains > 0 {
            println!(
                "  Returning change: {} (credits once L1 tx confirms)",
                fmt_xsl(view.pending_change_grains)
            );
        }
        println!("  State:            {}", format_melt_state(view.state));
        if let Some(txid) = &view.l1_txid {
            println!("  L1 txid:          {txid}");
        }
    }

    if !wait
        || matches!(
            view.state,
            MeltState::Confirmed | MeltState::Refunded | MeltState::Expired
        )
    {
        if common.json {
            return print_json(&serde_json::json!({
                "withdrawal": view,
                "derived_fresh_address": derived_fresh,
            }));
        }
        if !matches!(
            view.state,
            MeltState::Confirmed | MeltState::Refunded | MeltState::Expired
        ) {
            println!(
                "  Check status: scruple ecash --network {} withdraw status {}",
                common.network.as_str(),
                view.quote_id
            );
        }
        return Ok(());
    }

    signals::install_stop_handlers();
    let poll_every = Duration::from_secs(poll_interval_secs.max(1));
    let timeout = Duration::from_secs(timeout_secs.max(1));
    let start = Instant::now();
    let mut last_line = String::new();
    let mut latest = view;

    loop {
        if signals::stop_requested() {
            return Err(format!(
                "interrupted while waiting for withdrawal {}; check later with `scruple ecash --network {} withdraw status {}`",
                latest.quote_id,
                common.network.as_str(),
                latest.quote_id
            ));
        }
        match session.poll_melt(&fed_id, &latest.quote_id) {
            Ok(updated) => {
                latest = updated;
                let line = format!(
                    "[withdraw] {} state={} ({}/{} confirmations)",
                    latest.quote_id,
                    format_melt_state(latest.state),
                    latest.confirmations,
                    latest.required_confirmations
                );
                if line != last_line {
                    eprintln!("{line}");
                    last_line = line;
                }
                match latest.state {
                    MeltState::Confirmed => {
                        if common.json {
                            return print_json(&serde_json::json!({
                                "withdrawal": latest,
                                "derived_fresh_address": derived_fresh,
                            }));
                        }
                        println!(
                            "Withdrawal confirmed on L1!{}",
                            latest
                                .l1_txid
                                .as_deref()
                                .map(|t| format!(" txid={t}"))
                                .unwrap_or_default()
                        );
                        return Ok(());
                    }
                    MeltState::Refunded => {
                        return Err(format!(
                            "withdrawal {} was refunded back to Spending balance",
                            latest.quote_id
                        ));
                    }
                    MeltState::Expired => {
                        return Err(format!("withdrawal {} expired", latest.quote_id));
                    }
                    MeltState::Unpaid
                    | MeltState::Pending
                    | MeltState::AwaitingRefill
                    | MeltState::Broadcast => {}
                }
            }
            Err(e) => {
                eprintln!("[warn] withdrawal poll error (retrying): {e}");
            }
        }
        if start.elapsed() >= timeout {
            return Err(format!(
                "timed out waiting for withdrawal {} after {}s (last state: {})",
                latest.quote_id,
                timeout_secs,
                format_melt_state(latest.state)
            ));
        }
        thread::sleep(poll_every);
    }
}

fn cmd_withdraw_status(
    common: &EcashCommonArgs,
    quote_id: &str,
    mint: Option<String>,
) -> Result<(), String> {
    let (_w, _p, mut session) = open_session(common, true)?;
    let fed_id = resolve_withdrawal_fed_id(&session, quote_id, mint.as_deref())?;
    let view = session
        .poll_melt(&fed_id, quote_id)
        .map_err(format_ecash_error)?;

    if common.json {
        return print_json(&view);
    }

    println!("Withdrawal Status:");
    println!("  Quote ID:         {}", view.quote_id);
    println!("  Federation:       {}", short_id(&view.fed_id));
    println!("  State:            {}", format_melt_state(view.state));
    println!("  Destination:      {}", view.target_address);
    println!("  Amount:           {}", fmt_xsl(view.amount_grains));
    println!("  Fee reserve:      {}", fmt_xsl(view.fee_reserve_grains));
    if view.pending_change_grains > 0 {
        println!(
            "  Returning change: {}",
            fmt_xsl(view.pending_change_grains)
        );
    }
    println!(
        "  Confirmations:    {}/{}",
        view.confirmations, view.required_confirmations
    );
    if let Some(txid) = &view.l1_txid {
        println!("  L1 txid:          {txid}");
    }
    Ok(())
}

fn cmd_history(common: &EcashCommonArgs, mint: Option<String>, limit: usize) -> Result<(), String> {
    let (_w, _p, session) = open_session(common, true)?;
    let filter_fed = match mint.as_deref() {
        Some(q) => Some(
            session
                .resolve_federation_id(q)
                .map_err(format_ecash_error)?,
        ),
        None => None,
    };
    let snap = session.snapshot();
    let labels = fed_label_map(&snap);

    let items: Vec<_> = snap
        .activity
        .iter()
        .filter(|a| filter_fed.as_deref().is_none_or(|f| f == a.fed_id))
        .take(limit)
        .collect();

    if common.json {
        return print_json(&serde_json::json!({
            "network": snap.network.as_str(),
            "count": items.len(),
            "activity": items,
        }));
    }

    if items.is_empty() {
        println!("No Spending (eCash) activity yet.");
        return Ok(());
    }

    println!(
        "{:<21} {:<10} {:<19} {:<15} {:<22} MEMO / TXID",
        "DATE (UTC)", "KIND", "AMOUNT", "FEE", "MINT"
    );
    for a in items {
        let sign = match a.kind {
            EcashActivityKind::Sent | EcashActivityKind::Withdraw => "-",
            EcashActivityKind::Received
            | EcashActivityKind::Deposit
            | EcashActivityKind::Reclaimed => "+",
        };
        let amt_col = format!("{sign}{SYMBOL}{}", format_scruples(a.amount_grains));
        let fee_col = if a.fee_grains > 0 {
            format!("{SYMBOL}{}", format_scruples(a.fee_grains))
        } else {
            "-".to_string()
        };
        let mut details = Vec::new();
        if let Some(memo) = &a.memo {
            if !memo.is_empty() {
                details.push(memo.clone());
            }
        }
        if let Some(txid) = &a.l1_txid {
            details.push(format!("tx:{}", short_id(txid)));
        } else if let Some(qid) = &a.quote_id {
            details.push(format!("quote:{qid}"));
        }
        let detail_col = if details.is_empty() {
            "-".to_string()
        } else {
            details.join(" | ")
        };
        println!(
            "{:<21} {:<10} {:<19} {:<15} {:<22} {}",
            format_utc_timestamp(a.timestamp_unix),
            format_activity_kind(a.kind),
            amt_col,
            fee_col,
            mint_display(&labels, &a.fed_id),
            detail_col
        );
    }
    Ok(())
}

fn cmd_recover(common: &EcashCommonArgs) -> Result<(), String> {
    let (_w, _p, mut session) = open_session(common, false)?;
    let report = session.recover_pending().map_err(format_ecash_error)?;
    if common.json {
        return print_json(&report);
    }
    println!(
        "Recovery complete: sends={}, mints={}, receives={}, melts={}",
        report.recovered_sends,
        report.recovered_mints,
        report.recovered_receives,
        report.recovered_melts
    );
    for err in &report.errors {
        eprintln!("[warn] recovery issue: {err}");
    }
    Ok(())
}

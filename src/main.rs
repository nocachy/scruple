use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use clap::parser::ValueSource;
use clap::{ArgGroup, ArgMatches, CommandFactory, FromArgMatches, Parser, Subcommand};

use scruple::chain::{genesis_block, genesis_commitment, ChainConfig, ChainState};
use scruple::crypto::{format_address_bech32m, parse_address, parse_address_for_network, Hash32};
use scruple::p2p::{start_p2p, NodeContext, NodeContextConfig, PEERS_FILENAME};
use scruple::params::{
    Network, NetworkParams, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1,
    GRAINS_PER_SCRUPLE, MIN_RELAY_FEE_PER_BYTE, SYMBOL, TICKER,
};
use scruple::paths::{default_data_dir, flatpak_default_wallet, running_in_flatpak};
use scruple::pool::{run_pool_miner, validate_pool_url, PoolMineConfig};
use scruple::pow::{genesis_randomx_seed, RandomXEngine};
use scruple::rpc::{
    call_rpc, call_rpc_classified, call_rpc_with_timeout, read_rpc_cookie_file,
    resolve_rpc_client_auth, resolve_static_rpc_token, run_continuous_miner_with_payout,
    start_rpc_with_token, write_rpc_cookie_file, ChainInfo, ContinuousMineConfig, ResolvedRpcAuth,
    RpcCallError, SpendableUtxo, MAX_ADDR_HASH_FILTER, RPC_COOKIE_FILENAME, RPC_TOKEN_ENV,
};
use scruple::types::{OutPoint, Transaction};
use scruple::wallet::{
    entropy_from_coin_flips, entropy_from_dice_rolls, entropy_from_hex, entropy_from_text,
    estimate_coin_entropy_bits, estimate_dice_entropy_bits, MultisigDescriptor, PartialTx, Wallet,
    WalletError, WalletFileLock, DEFAULT_GAP_LIMIT,
};
use zeroize::Zeroizing;

mod cli_ecash;

#[cfg(unix)]
mod signals {
    use std::sync::atomic::{AtomicBool, Ordering};

    static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;

    extern "C" {
        fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    }

    extern "C" fn handle_stop(_sig: i32) {
        STOP_REQUESTED.store(true, Ordering::SeqCst);
    }

    pub fn install_stop_handlers() {
        STOP_REQUESTED.store(false, Ordering::SeqCst);
        unsafe {
            signal(SIGINT, handle_stop);
            signal(SIGTERM, handle_stop);
        }
    }

    pub fn stop_requested() -> bool {
        STOP_REQUESTED.load(Ordering::Relaxed)
    }
}

#[cfg(not(unix))]
mod signals {
    pub fn install_stop_handlers() {}
    pub fn stop_requested() -> bool {
        false
    }
}

/// Environment variable consulted for the wallet passphrase when `--passphrase` is omitted
/// (keeps the secret out of `ps` output and shell history).
const PASSPHRASE_ENV: &str = "SCRUPLE_PASSPHRASE";

/// Minimum `--prune` depth: undo logs older than this are deleted, so the node cannot reorg
/// deeper than `N` blocks. 288 blocks = 1 day at the 5-minute target.
const MIN_PRUNE_KEEP: u64 = 288;

/// Local CLI tracking file inside `--data-dir` recording vault outpoints reserved by
/// proposed or unconfirmed broadcast multisig transactions (auto-reconciled against live UTXOs).
const PENDING_MULTISIG_FILENAME: &str = "pending-multisig.json";

#[derive(Parser)]
#[command(
    name = "scruple",
    version,
    about = "Scruple (XSL / ℈) — minimalist post-quantum (SQIsign Round-3 + RandomX) UTXO cryptocurrency node"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Manage local SQIsign Round-3 HD & encrypted wallets
    Wallet {
        #[command(subcommand)]
        action: WalletAction,
    },
    /// Native M-of-N SQIsign multisig (`xsl2:`) address derivation & offline JSON cosigning
    Multisig {
        #[command(subcommand)]
        action: MultisigAction,
    },
    /// Spending (SIP-0002 post-quantum federated eCash): instant private transfers, mints, deposits & withdrawals
    #[command(visible_alias = "spending")]
    Ecash {
        #[command(flatten)]
        common: cli_ecash::EcashCommonArgs,
        #[command(subcommand)]
        action: cli_ecash::EcashAction,
    },
    /// Run a full validating node (redb storage + RandomX PoW + SQIsign + P2P + cookie-auth JSON-RPC)
    Node {
        /// Network preset (mainnet, testnet, or devnet)
        #[arg(long, default_value = "mainnet")]
        network: Network,
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        /// TCP P2P bind address (defaults to 0.0.0.0:<network default_p2p_port>, e.g. 18333 mainnet/devnet, 28333 testnet; use --no-listen to disable inbound P2P and peer announcement)
        #[arg(long)]
        p2p: Option<String>,
        /// HTTP JSON-RPC bind address (defaults to 127.0.0.1:<network default_rpc_port>, e.g. 18332 mainnet/devnet, 28332 testnet)
        #[arg(long)]
        rpc: Option<String>,
        /// Optional explicit public numeric IP:port advertised in P2P HELLO instead of auto-discovery (e.g. 203.0.113.10:18333)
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
        /// Disable built-in network DNS seed resolution (useful for isolated LAN or offline clusters)
        #[arg(long, default_value_t = false)]
        no_dns_seeds: bool,
        /// Maximum concurrent inbound P2P peer connections (default 128, or 256 with --seed-mode; max 1024)
        #[arg(long)]
        max_inbound: Option<usize>,
        /// Operate as a scalable bootstrap seed node (raises default --max-inbound to 256, evicts idle inbound peers when full so newcomers are never locked out, and rotates served idle peers once community peers exist)
        #[arg(long, default_value_t = false)]
        seed_mode: bool,
        /// Optional block pruning: keep only the most recent N (>= 288) full blocks (retains all headers & UTXOs)
        #[arg(long)]
        prune: Option<u64>,
        /// Maintain a persistent txid -> (height, tx_index) index in redb for `get_tx` RPC queries (mutually exclusive with --prune)
        #[arg(long, default_value_t = false)]
        txindex: bool,
        /// Optional extra path to write the generated RPC .cookie file (mode 0600); <data-dir>/.cookie is always written
        #[arg(long)]
        rpc_cookie: Option<PathBuf>,
        /// Optional persistent RPC auth token (or path to a 0600 token file) instead of rotating `.cookie` on every restart; must be >= 32 non-whitespace ASCII chars (prefer a file path or $SCRUPLE_RPC_TOKEN over passing the secret inline)
        #[arg(long)]
        rpc_token: Option<String>,
    },
    /// Inspect the deterministic Genesis block & RandomX Epoch-0 seed for a network
    Genesis {
        #[arg(long, default_value = "mainnet")]
        network: Network,
    },
    /// Query live chain status from a running node
    Info {
        /// Optional network preset for default RPC port (`testnet` -> 28332, `mainnet`/`devnet` -> 18332)
        #[arg(long)]
        network: Option<Network>,
        #[arg(long)]
        rpc: Option<String>,
        /// Node data directory (reads <data-dir>/.cookie automatically)
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        /// Explicit RPC cookie hex token or path to .cookie file (overrides --data-dir)
        #[arg(long, alias = "rpc-cookie")]
        cookie: Option<String>,
    },
    /// Mine RandomX blocks on a running node (multi-threaded, Light or 2 GB Full-Memory mode)
    #[command(
        group(
            ArgGroup::new("idle_opts")
                .args(["idle", "idle_max_load", "idle_max_psi", "idle_max_temp", "no_idle_load", "no_idle_psi", "no_idle_thermal"])
                .multiple(true)
                .requires("idle_mining_mode")
        ),
        group(
            ArgGroup::new("idle_mining_mode")
                .args(["continuous", "pool"])
                .multiple(true)
        )
    )]
    Mine {
        /// Optional network preset for default RPC port (`testnet` -> 28332)
        #[arg(long)]
        network: Option<Network>,
        #[arg(long)]
        rpc: Option<String>,
        /// Node data directory (reads <data-dir>/.cookie automatically)
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        /// Explicit RPC cookie hex token or path to .cookie file (overrides --data-dir)
        #[arg(long, alias = "rpc-cookie")]
        cookie: Option<String>,
        /// Wallet file (uses first address; if missing, requires --no-encrypt, a passphrase source, or an interactive passphrase prompt)
        #[arg(long)]
        wallet: Option<PathBuf>,
        /// Wallet passphrase (discouraged: visible in `ps`/shell history; prefer --passphrase-file, --passphrase-env, $SCRUPLE_PASSPHRASE, or the prompt)
        #[arg(long)]
        passphrase: Option<String>,
        /// Environment variable name holding the wallet passphrase (overrides default $SCRUPLE_PASSPHRASE)
        #[arg(long)]
        passphrase_env: Option<String>,
        /// Read wallet passphrase from a file (first line, trimmed of trailing CR/LF)
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Explicitly allow auto-creating a new unencrypted mining wallet when --wallet does not exist
        #[arg(long, default_value_t = false)]
        no_encrypt: bool,
        /// Explicit reward address (Bech32m xsl1.../txsl1.../dxsl1... or legacy xsl1:/xsl2:) (overrides --wallet)
        #[arg(long, visible_alias = "address")]
        to: Option<String>,
        /// Number of blocks to mine (defaults to 1 in RPC mode; unlimited in --continuous mode unless set)
        #[arg(long, conflicts_with = "pool")]
        blocks: Option<u64>,
        /// Run a continuous local multi-threaded RandomX solo miner (get_block_template + submit_block RPC, 2s tip watcher, Ctrl-C clean shutdown)
        #[arg(long, default_value_t = false)]
        continuous: bool,
        /// Connect to an external `scruple-pool-v1` mining pool WebSocket URL (`ws://` or `wss://`) instead of local node RPC
        #[arg(long)]
        pool: Option<String>,
        /// Worker name reported to the mining pool when `--pool` is enabled
        #[arg(long, default_value = "default")]
        worker: String,
        /// Maximum CPU worker threads for RandomX mining (default: all logical CPUs; with --idle the active count scales down from this)
        #[arg(long, default_value_t = default_mining_threads())]
        threads: usize,
        /// Enable RandomX Full-Memory mode (~2 GB RAM dataset shared across threads for 5-10x faster CPU mining)
        #[arg(long, default_value_t = false)]
        full_mem: bool,
        /// Mine only with spare CPU: scale worker threads down to zero as other-process CPU load, CPU pressure or thermal state rises, worst enabled signal wins; workers run at low priority; needs --continuous or --pool
        #[arg(long, default_value_t = false)]
        idle: bool,
        /// Other-process CPU load percent at which mining threads reach zero, default 100 (implies --idle)
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=100))]
        idle_max_load: Option<u8>,
        /// CPU pressure stall (PSI) percent at which threads reach zero, default 50; Linux only (implies --idle)
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=100))]
        idle_max_psi: Option<u8>,
        /// CPU temperature in C treated as TjMax, default the sensor's critical temp or 100; threads fall on a log scale of headroom, zero at TjMax (Linux, implies --idle)
        #[arg(long, value_parser = clap::value_parser!(u8).range(40..=125))]
        idle_max_temp: Option<u8>,
        /// With --idle, ignore other-process CPU load
        #[arg(long, default_value_t = false)]
        no_idle_load: bool,
        /// With --idle, ignore CPU pressure stall (PSI, Linux only)
        #[arg(long, default_value_t = false)]
        no_idle_psi: bool,
        /// With --idle, ignore temperature and thermal throttling and let the CPU manage its own heat
        #[arg(long, default_value_t = false)]
        no_idle_thermal: bool,
    },
    /// Show mature, immature, and pending outgoing balances for a wallet
    Balance {
        /// Optional network preset for default RPC port (`testnet` -> 28332)
        #[arg(long)]
        network: Option<Network>,
        #[arg(long)]
        rpc: Option<String>,
        /// Node data directory (reads <data-dir>/.cookie automatically)
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        /// Explicit RPC cookie hex token or path to .cookie file (overrides --data-dir)
        #[arg(long, alias = "rpc-cookie")]
        cookie: Option<String>,
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        /// Wallet passphrase (discouraged: visible in `ps`/shell history; prefer $SCRUPLE_PASSPHRASE or the prompt)
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Build, sign (SQIsign Round-3), and broadcast a single or multi-recipient batch transaction
    Send {
        /// Optional network preset for default RPC port (`testnet` -> 28332)
        #[arg(long)]
        network: Option<Network>,
        #[arg(long)]
        rpc: Option<String>,
        /// Node data directory (reads <data-dir>/.cookie automatically)
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        /// Explicit RPC cookie hex token or path to .cookie file (overrides --data-dir)
        #[arg(long, alias = "rpc-cookie")]
        cookie: Option<String>,
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        /// Wallet passphrase (discouraged: visible in `ps`/shell history; prefer $SCRUPLE_PASSPHRASE or the prompt)
        #[arg(long)]
        passphrase: Option<String>,
        /// Recipient address (`<addr>` with `--amount`/`--send-max`, OR repeatable `<addr>=<XSL>` for multi-recipient batch sends, up to 64 standard outputs)
        #[arg(long = "to", required = true)]
        to: Vec<String>,
        /// Amount in Scruples (exact decimal XSL, up to 8 decimals, e.g. 0.5; omit when using --send-max or --to <addr>=<amount>)
        #[arg(long)]
        amount: Option<String>,
        /// Sweep all selected (or all economical mature spendable) UTXOs minus fee into 1 output (zero change)
        #[arg(long, default_value_t = false)]
        send_max: bool,
        /// With --send-max: if wallet holds >~375 unique-address UTXOs exceeding MAX_TX_SIZE, sweep the maximum batch that fits in 1 tx
        #[arg(long, default_value_t = false)]
        fit_max: bool,
        /// Bypass Dandelion++ stem delay and immediately fluff-broadcast (recommended for 0-conf POS commerce)
        #[arg(long, default_value_t = false)]
        fast_fluff: bool,
        /// Fee rate in grains per serialized byte (default 1 = MIN_RELAY_FEE_PER_BYTE)
        #[arg(long, default_value_t = MIN_RELAY_FEE_PER_BYTE)]
        fee_rate: u64,
        /// Optional explicit fee override in Scruples (exact decimal XSL; floored at exact_bytes * --fee-rate)
        #[arg(long)]
        fee: Option<String>,
        /// Explicit UTXO(s) to spend (`<height>:<tx_index>:<out_index>`, repeatable coin control)
        #[arg(long = "coin")]
        coins: Vec<String>,
    },
    /// Bump the fee of a stuck unconfirmed transaction via Ownership-Proven FSS-RBF (preserves all recipient outputs)
    BumpFee {
        /// Optional network preset for default RPC port (`testnet` -> 28332)
        #[arg(long)]
        network: Option<Network>,
        #[arg(long)]
        rpc: Option<String>,
        /// Node data directory (reads <data-dir>/.cookie automatically)
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        /// Explicit RPC cookie hex token or path to .cookie file (overrides --data-dir)
        #[arg(long, alias = "rpc-cookie")]
        cookie: Option<String>,
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        /// Wallet passphrase (discouraged: visible in `ps`/shell history; prefer $SCRUPLE_PASSPHRASE or the prompt)
        #[arg(long)]
        passphrase: Option<String>,
        /// 64-hex txid of the stuck unconfirmed transaction to bump
        #[arg(long)]
        txid: String,
        /// Target new fee rate in grains per serialized byte (must exceed original rate by >= 1 gr/B)
        #[arg(long)]
        fee_rate: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum ByoeStdinKind {
    Dice,
    Coins,
    Hex,
    Text,
}

#[derive(Subcommand)]
enum WalletAction {
    /// Create a new HD SQIsign wallet (prints 24-word BIP-39 mnemonic backup) or derive the next address if wallet exists
    New {
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        /// Prompt (no echo) for a passphrase to encrypt the wallet at rest (Argon2id + ChaCha20-Poly1305)
        #[arg(long, default_value_t = false)]
        encrypt: bool,
        /// Encryption passphrase (discouraged: visible in `ps`/shell history; prefer --encrypt or $SCRUPLE_PASSPHRASE)
        #[arg(long)]
        passphrase: Option<String>,
        /// Bring-Your-Own-Entropy from 6-sided dice rolls ('1'-'6', whitespace ignored; >= 99 rolls if --no-mix-os-rng; pass `-` to read from stdin/prompt)
        #[arg(long)]
        entropy_dice: Option<String>,
        /// Bring-Your-Own-Entropy from coin flips ('0'/'1'/'H'/'T', whitespace ignored; >= 256 flips if --no-mix-os-rng; pass `-` to read from stdin/prompt)
        #[arg(long)]
        entropy_coins: Option<String>,
        /// Bring-Your-Own-Entropy from exact 64-character hex (32 bytes; pass `-` to read from stdin/prompt)
        #[arg(long)]
        entropy_hex: Option<String>,
        /// Bring-Your-Own-Entropy from arbitrary text (>= 32 bytes if --no-mix-os-rng; pass `-` to read from stdin/prompt)
        #[arg(long)]
        entropy_text: Option<String>,
        /// Read Bring-Your-Own-Entropy from stdin (or no-echo prompt on TTY), keeping secrets off argv (`dice`, `coins`, `hex`, or `text`)
        #[arg(long, value_enum)]
        entropy_stdin: Option<ByoeStdinKind>,
        /// Disable mixing 32 bytes of OS RNG with BYOE entropy (pure deterministic user entropy)
        #[arg(long, default_value_t = false)]
        no_mix_os_rng: bool,
    },
    /// Recover a deterministic SQIsign HD wallet from a 24-word BIP-39 mnemonic
    Recover {
        /// 24-word BIP-39 recovery phrase (omit to be prompted on stdin, keeping it out of shell history)
        #[arg(long)]
        mnemonic: Option<String>,
        /// Destination wallet file (must not already exist)
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        /// Prompt (no echo) for a passphrase to encrypt the recovered wallet at rest
        #[arg(long, default_value_t = false)]
        encrypt: bool,
        /// Encryption passphrase (discouraged: visible in `ps`/shell history; prefer --encrypt or $SCRUPLE_PASSPHRASE)
        #[arg(long)]
        passphrase: Option<String>,
        /// Initial HD address gap limit to derive
        #[arg(long, default_value_t = DEFAULT_GAP_LIMIT)]
        gap_limit: u32,
    },
    /// Rescan a running node's UTXO set and ever-seen address index to discover all used receive & change HD addresses
    Rescan {
        /// Optional network preset for default RPC port (`testnet` -> 28332)
        #[arg(long)]
        network: Option<Network>,
        #[arg(long)]
        rpc: Option<String>,
        /// Node data directory (reads <data-dir>/.cookie automatically)
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        /// Explicit RPC cookie hex token or path to .cookie file (overrides --data-dir)
        #[arg(long, alias = "rpc-cookie")]
        cookie: Option<String>,
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        /// Wallet passphrase (discouraged: visible in `ps`/shell history; prefer $SCRUPLE_PASSPHRASE or the prompt)
        #[arg(long)]
        passphrase: Option<String>,
        /// Consecutive never-used HD addresses to scan past the highest used index
        #[arg(long, default_value_t = DEFAULT_GAP_LIMIT)]
        gap_limit: u32,
    },
    /// Clear local pending outgoing UTXO spend locks (escape hatch if a broadcast tx expired or was dropped)
    ClearPending {
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        /// Wallet passphrase (discouraged: visible in `ps`/shell history; prefer $SCRUPLE_PASSPHRASE or the prompt)
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// List addresses stored in a wallet file
    List {
        /// Optional network to also display checksummed Bech32m addresses (`xsl1...`/`txsl1...`/`dxsl1...`)
        #[arg(long)]
        network: Option<Network>,
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        /// Wallet passphrase (discouraged: visible in `ps`/shell history; prefer $SCRUPLE_PASSPHRASE or the prompt)
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Print the 83-byte SQIsign public key hex (166 hex chars) for a wallet address index so cosigners can build a multisig vault
    Pubkey {
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        /// HD address index (or 0-based position for legacy wallets)
        #[arg(long, default_value_t = 0)]
        index: u32,
        /// Wallet passphrase (discouraged: visible in `ps`/shell history; prefer $SCRUPLE_PASSPHRASE or the prompt)
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Derive a SIP-0003 one-way `xslsubA...` sub-seed envelope from a primary mnemonic-backed wallet (prints token to stdout for piping)
    #[command(name = "derive-subseed", visible_alias = "derive-sub-seed")]
    DeriveSubseed {
        /// Primary mnemonic-backed wallet file
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        /// Child sub-seed slot index (MUST be >= 1; 0 is forbidden by SIP-0003)
        #[arg(long)]
        index: u32,
        /// Wallet passphrase (discouraged: visible in `ps`/shell history; prefer $SCRUPLE_PASSPHRASE or the prompt)
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Create or recover an isolated SIP-0003 sub-wallet from an `xslsubA...` sub-seed envelope (reads from stdin/prompt by default)
    #[command(
        name = "import-subseed",
        visible_aliases = ["from-subseed", "from-sub-seed"]
    )]
    ImportSubseed {
        /// SIP-0003 `xslsubA...` sub-seed token (omit or pass `-` to read from stdin/prompt, keeping the secret out of shell history and `ps`)
        #[arg(long)]
        subseed: Option<String>,
        /// Destination wallet file (must not already exist)
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        /// Prompt (no echo) for a passphrase to encrypt the sub-seed wallet at rest
        #[arg(long, default_value_t = false)]
        encrypt: bool,
        /// Encryption passphrase (discouraged: visible in `ps`/shell history; prefer --encrypt or $SCRUPLE_PASSPHRASE)
        #[arg(long)]
        passphrase: Option<String>,
        /// Initial HD receive addresses to pre-derive (use `wallet rescan` against a node to discover deeper history)
        #[arg(long, default_value_t = 1)]
        gap_limit: u32,
    },
}

#[derive(Subcommand)]
enum MultisigAction {
    /// Derive a canonical M-of-N SQIsign multisig address from N cosigner public keys
    Address {
        /// Optional network to emit checksummed Bech32m (`xsl1z...`/`txsl1z...`/`dxsl1z...`) instead of legacy `xsl2:` hex
        #[arg(long)]
        network: Option<Network>,
        /// Required signature threshold M (1 <= M <= N <= 15)
        #[arg(long)]
        threshold: u8,
        /// 83-byte SQIsign public key hex (166 hex chars; repeat N times, sorted canonically)
        #[arg(long = "pubkey", required = true)]
        pubkeys: Vec<String>,
    },
    /// Query mature multisig UTXOs from a node and build an unsigned PartialTx JSON file for offline cosigning
    Propose {
        /// Optional network preset for default RPC port (`testnet` -> 28332)
        #[arg(long)]
        network: Option<Network>,
        #[arg(long)]
        rpc: Option<String>,
        /// Node data directory (reads <data-dir>/.cookie automatically)
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        /// Explicit RPC cookie hex token or path to .cookie file (overrides --data-dir)
        #[arg(long, alias = "rpc-cookie")]
        cookie: Option<String>,
        /// Required signature threshold M (1 <= M <= N <= 15)
        #[arg(long)]
        threshold: u8,
        /// 83-byte SQIsign public key hex (166 hex chars; repeat N times)
        #[arg(long = "pubkey", required = true)]
        pubkeys: Vec<String>,
        /// Recipient address (Bech32m or legacy `xsl1:`/`xsl2:`)
        #[arg(long)]
        to: String,
        /// Amount in Scruples (exact decimal XSL, up to 8 decimals, e.g. 0.5; omit when using --send-max)
        #[arg(long)]
        amount: Option<String>,
        /// Sweep all selected (or all mature) vault UTXOs minus exact fee into 1 output (zero change)
        #[arg(long, default_value_t = false)]
        send_max: bool,
        /// Fee rate in grains per serialized byte (default 1 = MIN_RELAY_FEE_PER_BYTE)
        #[arg(long, default_value_t = MIN_RELAY_FEE_PER_BYTE)]
        fee_rate: u64,
        /// Optional explicit fee override in Scruples (exact decimal XSL; floored at exact_bytes * --fee-rate)
        #[arg(long)]
        fee: Option<String>,
        /// Output path for the unsigned PartialTx JSON file
        #[arg(long)]
        out: PathBuf,
        /// Explicit vault UTXO(s) to spend (`<height>:<tx_index>:<out_index>`, repeatable coin control)
        #[arg(long = "coin")]
        coins: Vec<String>,
        /// Specific outpoint(s) to exclude from coin selection (`<height>:<tx_index>:<out_index>`, repeatable)
        #[arg(long = "exclude")]
        exclude: Vec<String>,
        /// Ignore tracked pending multisig outpoints in `<data-dir>/pending-multisig.json`
        #[arg(long, default_value_t = false)]
        ignore_pending: bool,
    },
    /// Inspect a PartialTx JSON file (read-only): print full Bech32m inputs, outputs, change tags, fee, and signature progress
    Show {
        /// Input PartialTx JSON path
        #[arg(long = "in")]
        input: PathBuf,
        /// Network preset for Bech32m address formatting (mainnet, testnet, or devnet)
        #[arg(long, default_value = "mainnet")]
        network: Network,
        /// Optional wallet file to also recognize rotated vault change addresses from saved vaults
        #[arg(long)]
        wallet: Option<PathBuf>,
        /// Wallet passphrase (only used if --wallet points to an encrypted wallet)
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Offline-sign a PartialTx JSON file with any matching SQIsign cosigner key(s) in a local wallet
    Sign {
        /// Network preset for Bech32m address formatting in the pre-sign inspection summary
        #[arg(long, default_value = "mainnet")]
        network: Network,
        /// Input PartialTx JSON path
        #[arg(long = "in")]
        input: PathBuf,
        /// Cosigner wallet file
        #[arg(long, default_value = "./wallet.json")]
        wallet: PathBuf,
        /// Wallet passphrase (discouraged: visible in `ps`/shell history; prefer $SCRUPLE_PASSPHRASE or the prompt)
        #[arg(long)]
        passphrase: Option<String>,
        /// Output path for the updated PartialTx JSON (defaults to updating `--in` in place)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Confirm signing non-interactively after printing the full inspection summary
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
    /// Verify collected threshold signatures on a PartialTx JSON, assemble the canonical Transaction, and optionally broadcast
    Finalize {
        /// Optional network preset for default RPC port (`testnet` -> 28332) and Bech32m display
        #[arg(long)]
        network: Option<Network>,
        /// Input PartialTx JSON path
        #[arg(long = "in")]
        input: PathBuf,
        /// Broadcast the finalized transaction to a running node via `submit_tx` RPC
        #[arg(long, default_value_t = false)]
        broadcast: bool,
        /// Bypass Dandelion++ stem delay when broadcasting (recommended for 0-conf POS commerce)
        #[arg(long, default_value_t = false)]
        fast_fluff: bool,
        #[arg(long)]
        rpc: Option<String>,
        /// Node data directory (reads <data-dir>/.cookie automatically when --broadcast is set)
        #[arg(long, default_value = "./data")]
        data_dir: PathBuf,
        /// Explicit RPC cookie hex token or path to .cookie file (overrides --data-dir)
        #[arg(long, alias = "rpc-cookie")]
        cookie: Option<String>,
        /// Optional wallet file to also recognize rotated vault change addresses from saved vaults when broadcasting
        #[arg(long)]
        wallet: Option<PathBuf>,
        /// Wallet passphrase (only used if --wallet points to an encrypted wallet)
        #[arg(long)]
        passphrase: Option<String>,
        /// Confirm broadcasting non-interactively after printing the full inspection summary
        #[arg(long, default_value_t = false)]
        yes: bool,
    },
}

/// Parse an exact decimal XSL amount (e.g. "0.1", "12", ".5") into grains without any
/// floating-point rounding. Rejects signs, exponents, NaN/inf, more than 8 decimals, and `u64` overflow.
fn default_mining_threads() -> usize {
    thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

fn parse_scruples(input: &str) -> Result<u64, String> {
    let s = input.trim();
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

fn format_scruples(grains: u64) -> String {
    format!(
        "{}.{:08}",
        grains / GRAINS_PER_SCRUPLE,
        grains % GRAINS_PER_SCRUPLE
    )
}

#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
struct PendingMultisigStore {
    /// Map of lowercase 64-hex vault `addr_hash` -> pending `OutPoint`s.
    #[serde(default)]
    by_vault: BTreeMap<String, Vec<OutPoint>>,
}

static PENDING_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

impl PendingMultisigStore {
    fn load(data_dir: &Path) -> Result<Self, String> {
        let path = data_dir.join(PENDING_MULTISIG_FILENAME);
        if !path.exists() {
            return Ok(Self::default());
        }
        let data = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        serde_json::from_str(&data).map_err(|e| format!("failed to parse {}: {e}", path.display()))
    }

    fn save(&self, data_dir: &Path) -> Result<(), String> {
        let path = data_dir.join(PENDING_MULTISIG_FILENAME);
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
            }
        }
        let json = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("failed to serialize pending multisig store: {e}"))?;
        let seq = PENDING_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_path = data_dir.join(format!(
            ".{PENDING_MULTISIG_FILENAME}.tmp.{}.{nanos}.{seq}",
            std::process::id()
        ));
        let write_res = (|| -> std::io::Result<()> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path)?;
            f.write_all(&json)?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed to write {}: {e}", path.display()));
        }
        if let Err(e) = fs::rename(&tmp_path, &path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed to replace {}: {e}", path.display()));
        }
        Ok(())
    }

    /// Reconcile tracked pending outpoints for `vault_hash_hex` against live RPC outpoints.
    /// Any outpoint no longer in `live_outpoints` has been confirmed/spent and is cleared.
    fn reconcile_vault(
        &mut self,
        vault_hash_hex: &str,
        live_outpoints: &HashSet<OutPoint>,
    ) -> bool {
        let Some(entries) = self.by_vault.get_mut(vault_hash_hex) else {
            return false;
        };
        let before = entries.len();
        entries.retain(|op| live_outpoints.contains(op));
        let changed = entries.len() != before;
        if entries.is_empty() {
            self.by_vault.remove(vault_hash_hex);
        }
        changed
    }

    fn pending_for_vault(&self, vault_hash_hex: &str) -> HashSet<OutPoint> {
        self.by_vault
            .get(vault_hash_hex)
            .map(|v| v.iter().copied().collect())
            .unwrap_or_default()
    }

    fn record_outpoints(&mut self, vault_hash_hex: &str, outpoints: &[OutPoint]) {
        let entry = self.by_vault.entry(vault_hash_hex.to_string()).or_default();
        for op in outpoints {
            if !entry.contains(op) {
                entry.push(*op);
            }
        }
        entry.sort();
    }
}

/// Parse an outpoint specification `<height>:<tx_index>:<out_index>` (e.g. `1:0:0`).
fn parse_outpoint_arg(input: &str) -> Result<OutPoint, String> {
    let s = input.trim();
    let mut parts = s.split(':');
    let h_str = parts
        .next()
        .ok_or_else(|| format!("invalid outpoint {input:?}: expected <height>:<tx>:<out>"))?;
    let tx_str = parts
        .next()
        .ok_or_else(|| format!("invalid outpoint {input:?}: expected <height>:<tx>:<out>"))?;
    let out_str = parts
        .next()
        .ok_or_else(|| format!("invalid outpoint {input:?}: expected <height>:<tx>:<out>"))?;
    if parts.next().is_some() {
        return Err(format!(
            "invalid outpoint {input:?}: expected <height>:<tx>:<out>"
        ));
    }
    let height: u64 = h_str
        .parse()
        .map_err(|_| format!("invalid outpoint height in {input:?}"))?;
    let tx_index: u32 = tx_str
        .parse()
        .map_err(|_| format!("invalid outpoint tx_index in {input:?}"))?;
    let out_index: u32 = out_str
        .parse()
        .map_err(|_| format!("invalid outpoint out_index in {input:?}"))?;
    Ok(OutPoint {
        height,
        tx_index,
        out_index,
    })
}

fn resolve_rpc_auth(cookie_arg: Option<&str>, data_dir: &Path) -> Result<ResolvedRpcAuth, String> {
    let env_token = std::env::var(RPC_TOKEN_ENV).ok();
    resolve_rpc_client_auth(cookie_arg, env_token.as_deref(), data_dir)
}

fn resolve_rpc_cookie(cookie_arg: Option<&str>, data_dir: &Path) -> Result<String, String> {
    Ok(resolve_rpc_auth(cookie_arg, data_dir)?.token)
}

fn write_cookie_file_0600(path: &Path, cookie: &str) -> Result<(), String> {
    write_rpc_cookie_file(path, cookie)
        .map_err(|e| format!("failed to write RPC cookie {}: {e}", path.display()))
}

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

fn resolve_client_rpc_addr(rpc: Option<String>, network: Option<Network>) -> String {
    if let Some(addr) = rpc {
        return addr;
    }
    let net = network.unwrap_or(Network::Mainnet);
    format!(
        "127.0.0.1:{}",
        NetworkParams::for_network(net).default_rpc_port
    )
}

/// Fetch UTXOs across arbitrarily many wallet address hashes by chunking requests at
/// `MAX_ADDR_HASH_FILTER` (1,000 hashes per RPC call).
fn rpc_fetch_utxos_chunked(
    rpc: &str,
    cookie: &str,
    hashes: &[String],
) -> Result<Vec<SpendableUtxo>, String> {
    if hashes.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut seen_ops: HashSet<OutPoint> = HashSet::new();
    for chunk in hashes.chunks(MAX_ADDR_HASH_FILTER) {
        let val = call_rpc(
            rpc,
            "utxos",
            serde_json::json!({ "addr_hashes": chunk }),
            Some(cookie),
        )?;
        let list: Vec<SpendableUtxo> = serde_json::from_value(val).map_err(|e| e.to_string())?;
        for item in list {
            if seen_ops.insert(item.outpoint) {
                out.push(item);
            }
        }
    }
    Ok(out)
}

/// Query the node's ever-seen address index (`seen_addresses` RPC, including spent outputs and
/// unconfirmed mempool outputs) in chunks of `MAX_ADDR_HASH_FILTER`.
/// Returns `Ok(None)` if the connected node is an older build that does not implement `seen_addresses`.
fn rpc_fetch_seen_addresses_chunked(
    rpc: &str,
    cookie: &str,
    hashes: &[Hash32],
) -> Result<Option<HashSet<Hash32>>, String> {
    if hashes.is_empty() {
        return Ok(Some(HashSet::new()));
    }
    let mut seen: HashSet<Hash32> = HashSet::new();
    for chunk in hashes.chunks(MAX_ADDR_HASH_FILTER) {
        let hex_hashes: Vec<String> = chunk.iter().map(hex::encode).collect();
        match call_rpc(
            rpc,
            "seen_addresses",
            serde_json::json!({ "addr_hashes": hex_hashes }),
            Some(cookie),
        ) {
            Ok(val) => {
                let list: Vec<String> = serde_json::from_value(val).map_err(|e| e.to_string())?;
                for h_hex in list {
                    if let Ok(raw) = hex::decode(&h_hex) {
                        if let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice()) {
                            seen.insert(arr);
                        }
                    }
                }
            }
            Err(e) if e.contains("unknown method") => {
                return Ok(None);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(Some(seen))
}

fn rpc_detect_network(rpc: &str, cookie: &str) -> Option<Network> {
    let val = call_rpc(rpc, "info", serde_json::json!({}), Some(cookie)).ok()?;
    let info: ChainInfo = serde_json::from_value(val).ok()?;
    match info.network.to_ascii_lowercase().as_str() {
        "mainnet" => Some(Network::Mainnet),
        "testnet" => Some(Network::Testnet),
        "devnet" => Some(Network::Devnet),
        _ => None,
    }
}

fn parse_recipient_checked(
    addr: &str,
    expected_network: Option<Network>,
) -> Result<(u8, Hash32), String> {
    let (ver, hash, is_legacy) = match expected_network {
        Some(net) => parse_address_for_network(addr, net)?,
        None => {
            let (ver, hash) = parse_address(addr)?;
            let is_legacy = addr.trim().contains(':');
            (ver, hash, is_legacy)
        }
    };
    if is_legacy {
        eprintln!(
            "[warn] recipient {addr} uses legacy unchecksummed hex format; prefer checksummed Bech32m (`xsl1...`/`txsl1...`/`dxsl1...`) to prevent typos"
        );
    }
    Ok((ver, hash))
}

fn acquire_wallet_lock_with_retry(
    path: &Path,
    max_wait: Duration,
) -> Result<WalletFileLock, String> {
    let start = std::time::Instant::now();
    loop {
        match WalletFileLock::acquire(path) {
            Ok(lock) => return Ok(lock),
            Err(WalletError::WalletLocked(_)) if start.elapsed() < max_wait => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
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

#[cfg(unix)]
fn set_tty_echo(on: bool) -> bool {
    std::process::Command::new("stty")
        .arg(if on { "echo" } else { "-echo" })
        .stdin(std::process::Stdio::inherit())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Require explicit confirmation before signing or broadcasting a multisig transaction.
/// - Succeeds immediately when `explicit_yes` (`--yes`) is passed.
/// - On a TTY, prompts and requires the user to explicitly type `yes`.
/// - On non-interactive stdin without `--yes`, fails cleanly without signing or broadcasting.
fn confirm_interactive_yes<R: BufRead, W: Write>(
    action: &str,
    explicit_yes: bool,
    is_tty: bool,
    reader: &mut R,
    prompt_out: &mut W,
) -> Result<(), String> {
    if explicit_yes {
        return Ok(());
    }
    if !is_tty {
        return Err(format!(
            "refusing to {action} in non-interactive mode without explicit --yes confirmation"
        ));
    }
    write!(prompt_out, "Type 'yes' to {action}: ")
        .map_err(|e| format!("failed to write confirmation prompt: {e}"))?;
    let _ = prompt_out.flush();
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .map_err(|e| format!("failed to read confirmation from stdin: {e}"))?;
    if n == 0 {
        return Err(format!(
            "aborted: no confirmation received on stdin to {action}"
        ));
    }
    if line.trim().eq_ignore_ascii_case("yes") {
        Ok(())
    } else {
        Err(format!("aborted: confirmation must be 'yes' to {action}"))
    }
}

fn confirm_multisig_action(action: &str, explicit_yes: bool) -> Result<(), String> {
    let stdin = std::io::stdin();
    let is_tty = stdin.is_terminal();
    let mut locked = stdin.lock();
    let mut stderr = std::io::stderr();
    confirm_interactive_yes(action, explicit_yes, is_tty, &mut locked, &mut stderr)
}

/// Read one line of secret input from stdin, disabling terminal echo when stdin is a TTY.
fn read_secret_line(prompt: &str) -> Result<Zeroizing<String>, String> {
    let stdin = std::io::stdin();
    let is_tty = stdin.is_terminal();
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    #[cfg(unix)]
    let echo_off = is_tty && set_tty_echo(false);
    #[cfg(not(unix))]
    let echo_off = false;
    if is_tty && !echo_off {
        eprint!("(warning: input will be visible) ");
    }
    let mut line = Zeroizing::new(String::new());
    let res = stdin.lock().read_line(&mut line);
    #[cfg(unix)]
    if echo_off {
        set_tty_echo(true);
        eprintln!();
    }
    if res.map_err(|e| format!("failed to read from stdin: {e}"))? == 0 {
        return Err("no input received on stdin".into());
    }
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

const MAX_BYOE_STDIN_BYTES: usize = 1024 * 1024;

fn warn_inline_passphrase() {
    eprintln!(
        "[warn] passing --passphrase inline exposes the secret in `ps`/shell history; prefer setting ${PASSPHRASE_ENV} or the interactive prompt"
    );
}

fn warn_inline_byoe(flag: &str) {
    eprintln!(
        "[warn] passing {flag} inline exposes entropy in `ps`/shell history; prefer `{flag} -` or `--entropy-stdin <dice|coins|hex|text>` to read from stdin"
    );
}

/// Read BYOE entropy input from stdin (echo-disabled prompt on a TTY, or bounded pipe read when
/// non-interactive), keeping user-supplied entropy out of argv / `ps` / shell history.
fn read_byoe_secret_input(label: &str) -> Result<Zeroizing<String>, String> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return read_secret_line(&format!("Enter {label} entropy: "));
    }
    let mut buf = Zeroizing::new(Vec::new());
    let limit = (MAX_BYOE_STDIN_BYTES as u64).saturating_add(1);
    stdin
        .lock()
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {label} entropy from stdin: {e}"))?;
    if buf.len() > MAX_BYOE_STDIN_BYTES {
        return Err(format!(
            "{label} entropy input on stdin exceeds maximum size ({MAX_BYOE_STDIN_BYTES} bytes)"
        ));
    }
    let mut text = Zeroizing::new(
        String::from_utf8(std::mem::take(&mut *buf))
            .map_err(|_| format!("{label} entropy on stdin is not valid UTF-8"))?,
    );
    while text.ends_with('\n') || text.ends_with('\r') {
        text.pop();
    }
    if text.is_empty() {
        return Err(format!("no {label} entropy received on stdin"));
    }
    Ok(text)
}

fn resolve_byoe_input(flag: &str, label: &str, raw: String) -> Result<Zeroizing<String>, String> {
    if raw == "-" {
        read_byoe_secret_input(label)
    } else {
        warn_inline_byoe(flag);
        Ok(Zeroizing::new(raw))
    }
}

fn read_passphrase_file(path: &Path) -> Result<Zeroizing<String>, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                eprintln!(
                    "[warn] passphrase file {} has permissive mode {:04o}; recommend `chmod 600 {}`",
                    path.display(),
                    mode,
                    path.display()
                );
            }
        }
    }
    let raw = Zeroizing::new(
        fs::read_to_string(path)
            .map_err(|e| format!("failed to read --passphrase-file {}: {e}", path.display()))?,
    );
    let first_line = raw.lines().next().unwrap_or("");
    let trimmed = first_line.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err(format!("passphrase file {} is empty", path.display()));
    }
    Ok(Zeroizing::new(trimmed.to_string()))
}

fn resolve_mine_explicit_passphrase(
    passphrase_arg: Option<String>,
    passphrase_env: Option<&str>,
    passphrase_file: Option<&Path>,
) -> Result<Option<Zeroizing<String>>, String> {
    let explicit_sources = usize::from(passphrase_arg.is_some())
        + usize::from(passphrase_env.is_some())
        + usize::from(passphrase_file.is_some());
    if explicit_sources > 1 {
        return Err(
            "specify at most one of --passphrase, --passphrase-env, or --passphrase-file".into(),
        );
    }
    if let Some(arg) = passphrase_arg {
        warn_inline_passphrase();
        if arg.is_empty() {
            return Err("passphrase cannot be empty".into());
        }
        return Ok(Some(Zeroizing::new(arg)));
    }
    if let Some(file) = passphrase_file {
        return Ok(Some(read_passphrase_file(file)?));
    }
    if let Some(var_name) = passphrase_env {
        let val = std::env::var(var_name)
            .map_err(|_| format!("--passphrase-env variable ${var_name} is not set"))?;
        if val.is_empty() {
            return Err(format!("--passphrase-env variable ${var_name} is empty"));
        }
        return Ok(Some(Zeroizing::new(val)));
    }
    Ok(std::env::var(PASSPHRASE_ENV)
        .ok()
        .filter(|p| !p.is_empty())
        .map(Zeroizing::new))
}

/// Resolve the passphrase for auto-creating a new mining wallet when `--wallet` does not exist.
/// Refuses silent plaintext wallet auto-creation unless `--no-encrypt` is explicitly passed.
fn resolve_mine_new_wallet_passphrase(
    path: &Path,
    passphrase_arg: Option<String>,
    passphrase_env: Option<&str>,
    passphrase_file: Option<&Path>,
    no_encrypt: bool,
) -> Result<Option<Zeroizing<String>>, String> {
    let explicit =
        resolve_mine_explicit_passphrase(passphrase_arg, passphrase_env, passphrase_file)?;
    if let Some(pass) = explicit {
        if no_encrypt {
            return Err(
                "cannot combine --no-encrypt with an encryption passphrase (--passphrase, --passphrase-env, --passphrase-file, or $SCRUPLE_PASSPHRASE)"
                    .into(),
            );
        }
        return Ok(Some(pass));
    }
    if no_encrypt {
        return Ok(None);
    }
    if std::io::stdin().is_terminal() {
        eprintln!(
            "Mining wallet {} does not exist. Enter a passphrase to create an encrypted HD wallet (or Ctrl-C and re-run with --no-encrypt or --to <address>):",
            path.display()
        );
        let first = read_secret_line("New mining wallet passphrase: ")?;
        if first.is_empty() {
            return Err(
                "passphrase cannot be empty (pass --no-encrypt explicitly to create an unencrypted wallet)"
                    .into(),
            );
        }
        let second = read_secret_line("Confirm passphrase: ")?;
        if *first != *second {
            return Err("passphrases do not match".into());
        }
        return Ok(Some(first));
    }
    Err(format!(
        "refusing to silently auto-create an unencrypted mining wallet at {}; pass an existing --wallet, --to <address>, --passphrase-file / --passphrase-env / ${PASSPHRASE_ENV}, explicit --no-encrypt, or create one first with `scruple wallet new --wallet {} --encrypt`",
        path.display(),
        path.display()
    ))
}

/// Passphrase supplied explicitly via `--passphrase` or `$SCRUPLE_PASSPHRASE` (never prompts).
fn explicit_passphrase(arg: Option<String>) -> Option<Zeroizing<String>> {
    if arg.is_some() {
        warn_inline_passphrase();
    }
    arg.map(Zeroizing::new).or_else(|| {
        std::env::var(PASSPHRASE_ENV)
            .ok()
            .filter(|p| !p.is_empty())
            .map(Zeroizing::new)
    })
}

/// Passphrase for a newly created wallet: explicit (flag/env), else prompted twice if `encrypt`.
fn new_wallet_passphrase(
    arg: Option<String>,
    encrypt: bool,
) -> Result<Option<Zeroizing<String>>, String> {
    if let Some(p) = explicit_passphrase(arg) {
        if p.is_empty() {
            return Err("passphrase cannot be empty".into());
        }
        return Ok(Some(p));
    }
    if !encrypt {
        return Ok(None);
    }
    let first = read_secret_line("New wallet passphrase: ")?;
    if first.is_empty() {
        return Err("passphrase cannot be empty".into());
    }
    let second = read_secret_line("Confirm passphrase: ")?;
    if *first != *second {
        return Err("passphrases do not match".into());
    }
    Ok(Some(first))
}

fn pass_str(p: &Option<Zeroizing<String>>) -> Option<&str> {
    p.as_ref().map(|s| s.as_str())
}

fn print_mnemonic_backup(mnemonic: &str) {
    println!("========================================================================");
    println!("  WRITE DOWN THIS 24-WORD RECOVERY PHRASE AND STORE IT OFFLINE!");
    println!("  It recovers EVERY receiving and change address in this HD wallet.");
    println!("========================================================================");
    let words: Vec<&str> = mnemonic.split_whitespace().collect();
    for (row_idx, chunk) in words.chunks(6).enumerate() {
        let line: Vec<String> = chunk
            .iter()
            .enumerate()
            .map(|(i, w)| format!("{:>2}. {:<12}", row_idx * 6 + i + 1, w))
            .collect();
        println!("  {}", line.join(" "));
    }
    println!("------------------------------------------------------------------------");
    println!("  Mnemonic: {mnemonic}");
    println!("========================================================================");
}

/// Check via JSON-RPC whether an address hash has ever been used (either holds live UTXOs,
/// appears in confirmed on-chain history including spent outputs, or appears in the mempool).
fn rpc_is_addr_used(rpc: &str, cookie: &str, hash: &Hash32) -> bool {
    if let Ok(Some(seen)) = rpc_fetch_seen_addresses_chunked(rpc, cookie, &[*hash]) {
        return seen.contains(hash);
    }
    let hash_hex = hex::encode(hash);
    if let Ok(val) = call_rpc(
        rpc,
        "utxos",
        serde_json::json!({ "addr_hashes": [&hash_hex] }),
        Some(cookie),
    ) {
        if serde_json::from_value::<Vec<SpendableUtxo>>(val)
            .map(|list| !list.is_empty())
            .unwrap_or(false)
        {
            return true;
        }
    }
    if let Ok(val) = call_rpc(
        rpc,
        "address_history",
        serde_json::json!({
            "addr_hashes": [&hash_hex],
            "include_mempool": true,
            "limit": 1,
        }),
        Some(cookie),
    ) {
        if val.as_array().is_some_and(|arr| !arr.is_empty()) {
            return true;
        }
    }
    false
}

/// Batch-prefetch ever-used status for all existing non-change receive keys in `wallet` via
/// chunked `seen_addresses` RPC (1 round-trip per 1,000 keys instead of 2*N sequential RPCs).
/// Falls back to per-address queries if the node does not support `seen_addresses`.
fn resolve_unused_mining_address_rpc(
    wallet: &mut Wallet,
    rpc: &str,
    cookie: &str,
) -> Result<(String, bool), String> {
    let existing_hashes: Vec<Hash32> = wallet
        .keys
        .iter()
        .filter(|k| !k.is_change())
        .filter_map(|k| k.addr_hash().ok())
        .collect();
    let existing_set: HashSet<Hash32> = existing_hashes.iter().copied().collect();
    let prefetched = rpc_fetch_seen_addresses_chunked(rpc, cookie, &existing_hashes)
        .ok()
        .flatten();
    resolve_unused_mining_address(wallet, |h| {
        if let Some(ref seen) = prefetched {
            if existing_set.contains(h) {
                return seen.contains(h);
            }
        }
        rpc_is_addr_used(rpc, cookie, h)
    })
}

fn rotate_mining_address_after_block_rpc(
    wallet: &mut Wallet,
    mined_addr: &str,
    height: u64,
    rpc: &str,
    cookie: &str,
) -> Result<String, String> {
    let existing_hashes: Vec<Hash32> = wallet
        .keys
        .iter()
        .filter(|k| !k.is_change())
        .filter_map(|k| k.addr_hash().ok())
        .collect();
    let existing_set: HashSet<Hash32> = existing_hashes.iter().copied().collect();
    let prefetched = rpc_fetch_seen_addresses_chunked(rpc, cookie, &existing_hashes)
        .ok()
        .flatten();
    rotate_mining_address_after_block(wallet, mined_addr, height, |h| {
        if let Some(ref seen) = prefetched {
            if existing_set.contains(h) {
                return seen.contains(h);
            }
        }
        rpc_is_addr_used(rpc, cookie, h)
    })
}

/// Resolve the active unused even receive address for mining without burning fresh addresses
/// across restarts when no block has been found yet.
///
/// Returns `(address, derived_new)` where `derived_new` is `true` if a new HD/legacy key was
/// appended to `wallet` and should be persisted to disk.
fn resolve_unused_mining_address<F>(
    wallet: &mut Wallet,
    mut is_used: F,
) -> Result<(String, bool), String>
where
    F: FnMut(&Hash32) -> bool,
{
    let mut receive_keys: Vec<(Option<u32>, Hash32, String)> = Vec::new();
    for k in &wallet.keys {
        if k.is_change() {
            continue;
        }
        if let Ok(h) = k.addr_hash() {
            receive_keys.push((k.index, h, k.address.clone()));
        }
    }
    receive_keys.sort_by_key(|(idx, _, _)| match idx {
        Some(i) => (0u8, *i),
        None => (1u8, u32::MAX),
    });

    let mut highest_used_hd: Option<u32> = None;
    let mut statuses: Vec<(Option<u32>, String, bool)> = Vec::with_capacity(receive_keys.len());
    for (idx, h, addr) in receive_keys {
        let used = is_used(&h);
        if used {
            if let Some(i) = idx {
                highest_used_hd = Some(highest_used_hd.map_or(i, |prev| prev.max(i)));
            }
        }
        statuses.push((idx, addr, used));
    }

    for (idx, addr, used) in statuses {
        if used {
            continue;
        }
        if let Some(i) = idx {
            if highest_used_hd.is_some_and(|hi| i <= hi) {
                continue;
            }
        }
        return Ok((addr, false));
    }

    let rec = wallet
        .try_next_unused_receive_address(is_used)
        .map_err(|e| e.to_string())?;
    Ok((rec.address.clone(), true))
}

/// Auto-label a newly mined receive address & coinbase outpoint (if unlabeled) and rotate to the
/// next unused even receive address for the following block.
fn rotate_mining_address_after_block<F>(
    wallet: &mut Wallet,
    mined_addr: &str,
    height: u64,
    mut is_used: F,
) -> Result<String, String>
where
    F: FnMut(&Hash32) -> bool,
{
    if height > 0 {
        let label = format!("Mined block #{height}");
        if wallet.get_label(mined_addr).is_none() {
            wallet.set_label(mined_addr.to_string(), label.clone());
        }
        let coinbase_op_key = format!("{height}:0:0");
        if wallet.get_label(&coinbase_op_key).is_none() {
            wallet.set_label(coinbase_op_key, label);
        }
    }
    let mined_hash = parse_address(mined_addr).ok().map(|(_, h)| h);
    let (next_addr, _derived) =
        resolve_unused_mining_address(wallet, |h| mined_hash == Some(*h) || is_used(h))?;
    Ok(next_addr)
}

/// Load an existing wallet, obtaining the passphrase from `--passphrase`/`$SCRUPLE_PASSPHRASE`
/// or (for encrypted files) an echo-free prompt. Returns the wallet plus the passphrase to use
/// when saving it back, so an encrypted wallet is never re-saved in plaintext.
fn load_existing_wallet_with_resolved_pass(
    path: &Path,
    explicit_pass: Option<Zeroizing<String>>,
) -> Result<(Wallet, bool, Option<Zeroizing<String>>), String> {
    if !path.exists() {
        return Err(format!(
            "wallet file {} does not exist (create one with `scruple wallet new --wallet {}`)",
            path.display(),
            path.display()
        ));
    }
    let encrypted = Wallet::is_encrypted_file(path).map_err(|e| e.to_string())?;
    let passphrase = match explicit_pass {
        Some(p) => Some(p),
        None if encrypted => Some(read_secret_line(&format!(
            "Passphrase for {}: ",
            path.display()
        ))?),
        None => None,
    };
    let wallet = Wallet::load(path, pass_str(&passphrase)).map_err(|e| e.to_string())?;
    Ok((wallet, encrypted, passphrase))
}

fn load_existing_wallet(
    path: &Path,
    passphrase_arg: Option<String>,
) -> Result<(Wallet, bool, Option<Zeroizing<String>>), String> {
    load_existing_wallet_with_resolved_pass(path, explicit_passphrase(passphrase_arg))
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

/// Where a subcommand keeps its `--wallet` path, for [`apply_sandbox_defaults`].
enum WalletSlot<'a> {
    None,
    Required(&'a mut PathBuf),
    Optional(&'a mut Option<PathBuf>),
}

/// The network, `--data-dir` and `--wallet` fields of a parsed subcommand.
fn path_slots(cmd: &mut Commands) -> (Option<Network>, Option<&mut PathBuf>, WalletSlot<'_>) {
    use WalletSlot as W;
    match cmd {
        Commands::Wallet { action } => match action {
            WalletAction::New { wallet, .. }
            | WalletAction::Recover { wallet, .. }
            | WalletAction::ClearPending { wallet, .. }
            | WalletAction::Pubkey { wallet, .. }
            | WalletAction::DeriveSubseed { wallet, .. }
            | WalletAction::ImportSubseed { wallet, .. } => (None, None, W::Required(wallet)),
            WalletAction::Rescan {
                network,
                data_dir,
                wallet,
                ..
            } => (*network, Some(data_dir), W::Required(wallet)),
            WalletAction::List {
                network, wallet, ..
            } => (*network, None, W::Required(wallet)),
        },
        Commands::Multisig { action } => match action {
            MultisigAction::Address { .. } | MultisigAction::Show { .. } => (None, None, W::None),
            MultisigAction::Propose {
                network, data_dir, ..
            }
            | MultisigAction::Finalize {
                network, data_dir, ..
            } => (*network, Some(data_dir), W::None),
            MultisigAction::Sign {
                network, wallet, ..
            } => (Some(*network), None, W::Required(wallet)),
        },
        Commands::Node {
            network, data_dir, ..
        } => (Some(*network), Some(data_dir), W::None),
        Commands::Genesis { .. } => (None, None, W::None),
        Commands::Info {
            network, data_dir, ..
        } => (*network, Some(data_dir), W::None),
        Commands::Mine {
            network,
            data_dir,
            wallet,
            ..
        } => (*network, Some(data_dir), W::Optional(wallet)),
        Commands::Balance {
            network,
            data_dir,
            wallet,
            ..
        }
        | Commands::Send {
            network,
            data_dir,
            wallet,
            ..
        }
        | Commands::BumpFee {
            network,
            data_dir,
            wallet,
            ..
        } => (*network, Some(data_dir), W::Required(wallet)),
        Commands::Ecash { common, action } => cli_ecash::path_slots(common, action),
    }
}

/// Inside a Flatpak sandbox the working directory does not persist, so the CLI's `./data` and
/// `./wallet.json` defaults would silently lose chain data and wallets. Point every
/// `--data-dir` and `--wallet` the user left out at the GUI's locations instead: the data
/// directory from `data_dir_for(network)`, and a wallet in its `wallets/` folder. Paths given
/// on the command line are kept as they are.
fn apply_sandbox_defaults(
    cmd: &mut Commands,
    matches: &ArgMatches,
    data_dir_for: impl Fn(Network) -> PathBuf,
) {
    let mut leaf = matches;
    while let Some((_, sub)) = leaf.subcommand() {
        leaf = sub;
    }
    let omitted = |id: &str| leaf.value_source(id) != Some(ValueSource::CommandLine);

    let (network, data_dir, wallet) = path_slots(cmd);
    let default_dir = data_dir_for(network.unwrap_or(Network::Mainnet));
    let wallet_dir = match data_dir {
        Some(dir) if omitted("data_dir") => {
            *dir = default_dir.clone();
            default_dir
        }
        // An explicit `--data-dir` also holds the wallets, as it does for `scruple-gui`.
        Some(dir) => dir.clone(),
        None => default_dir,
    };
    if !matches!(wallet, WalletSlot::None) && omitted("wallet") {
        match wallet {
            WalletSlot::Required(path) => *path = flatpak_default_wallet(&wallet_dir),
            WalletSlot::Optional(path) => *path = Some(flatpak_default_wallet(&wallet_dir)),
            WalletSlot::None => {}
        }
    }
}

fn run() -> Result<(), String> {
    let matches = Cli::command().get_matches();
    let mut cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    if running_in_flatpak() {
        apply_sandbox_defaults(&mut cli.command, &matches, default_data_dir);
    }
    match cli.command {
        Commands::Ecash { common, action } => cli_ecash::run_ecash(common, action)?,
        Commands::Wallet { action } => match action {
            WalletAction::New {
                wallet,
                encrypt,
                passphrase,
                entropy_dice,
                entropy_coins,
                entropy_hex,
                entropy_text,
                entropy_stdin,
                no_mix_os_rng,
            } => {
                let byoe_count = usize::from(entropy_dice.is_some())
                    + usize::from(entropy_coins.is_some())
                    + usize::from(entropy_hex.is_some())
                    + usize::from(entropy_text.is_some())
                    + usize::from(entropy_stdin.is_some());
                if byoe_count > 1 {
                    return Err(
                        "specify at most one of --entropy-dice, --entropy-coins, --entropy-hex, --entropy-text, or --entropy-stdin"
                            .into(),
                    );
                }
                if no_mix_os_rng && byoe_count == 0 {
                    return Err(
                        "--no-mix-os-rng requires one of --entropy-dice, --entropy-coins, --entropy-hex, --entropy-text, or --entropy-stdin"
                            .into(),
                    );
                }
                let _wallet_lock = WalletFileLock::acquire(&wallet).map_err(|e| e.to_string())?;
                if !wallet.exists() {
                    let mix_os_rng = !no_mix_os_rng;
                    let (w, mnemonic, entropy_note) = if let Some(kind) = entropy_stdin {
                        match kind {
                            ByoeStdinKind::Dice => {
                                let rolls = read_byoe_secret_input("dice")?;
                                let (cnt, bits) = estimate_dice_entropy_bits(&rolls)
                                    .map_err(|e| e.to_string())?;
                                let ent = entropy_from_dice_rolls(&rolls, mix_os_rng)
                                    .map_err(|e| e.to_string())?;
                                let (w, m) = Wallet::create_from_entropy_32(ent)
                                    .map_err(|e| e.to_string())?;
                                let mix_lbl = if mix_os_rng {
                                    "mixed with 32 B OS RNG"
                                } else {
                                    "pure BYOE"
                                };
                                (
                                    w,
                                    m,
                                    Some(format!("dice ({cnt} rolls, {bits:.1} bits, {mix_lbl})")),
                                )
                            }
                            ByoeStdinKind::Coins => {
                                let flips = read_byoe_secret_input("coin flip")?;
                                let (cnt, bits) = estimate_coin_entropy_bits(&flips)
                                    .map_err(|e| e.to_string())?;
                                let ent = entropy_from_coin_flips(&flips, mix_os_rng)
                                    .map_err(|e| e.to_string())?;
                                let (w, m) = Wallet::create_from_entropy_32(ent)
                                    .map_err(|e| e.to_string())?;
                                let mix_lbl = if mix_os_rng {
                                    "mixed with 32 B OS RNG"
                                } else {
                                    "pure BYOE"
                                };
                                (
                                    w,
                                    m,
                                    Some(format!("coins ({cnt} flips, {bits:.1} bits, {mix_lbl})")),
                                )
                            }
                            ByoeStdinKind::Hex => {
                                let hx = read_byoe_secret_input("hex")?;
                                let ent =
                                    entropy_from_hex(&hx, mix_os_rng).map_err(|e| e.to_string())?;
                                let (w, m) = Wallet::create_from_entropy_32(ent)
                                    .map_err(|e| e.to_string())?;
                                let mix_lbl = if mix_os_rng {
                                    "mixed with 32 B OS RNG"
                                } else {
                                    "pure 256-bit hex"
                                };
                                (w, m, Some(format!("hex ({mix_lbl})")))
                            }
                            ByoeStdinKind::Text => {
                                let txt = read_byoe_secret_input("text")?;
                                let ent = entropy_from_text(&txt, mix_os_rng)
                                    .map_err(|e| e.to_string())?;
                                let (w, m) = Wallet::create_from_entropy_32(ent)
                                    .map_err(|e| e.to_string())?;
                                let mix_lbl = if mix_os_rng {
                                    "mixed with 32 B OS RNG"
                                } else {
                                    "pure BYOE"
                                };
                                (w, m, Some(format!("text ({} bytes, {mix_lbl})", txt.len())))
                            }
                        }
                    } else if let Some(raw_rolls) = entropy_dice {
                        let rolls = resolve_byoe_input("--entropy-dice", "dice", raw_rolls)?;
                        let (cnt, bits) =
                            estimate_dice_entropy_bits(&rolls).map_err(|e| e.to_string())?;
                        let ent = entropy_from_dice_rolls(&rolls, mix_os_rng)
                            .map_err(|e| e.to_string())?;
                        let (w, m) =
                            Wallet::create_from_entropy_32(ent).map_err(|e| e.to_string())?;
                        let mix_lbl = if mix_os_rng {
                            "mixed with 32 B OS RNG"
                        } else {
                            "pure BYOE"
                        };
                        (
                            w,
                            m,
                            Some(format!("dice ({cnt} rolls, {bits:.1} bits, {mix_lbl})")),
                        )
                    } else if let Some(raw_flips) = entropy_coins {
                        let flips = resolve_byoe_input("--entropy-coins", "coin flip", raw_flips)?;
                        let (cnt, bits) =
                            estimate_coin_entropy_bits(&flips).map_err(|e| e.to_string())?;
                        let ent = entropy_from_coin_flips(&flips, mix_os_rng)
                            .map_err(|e| e.to_string())?;
                        let (w, m) =
                            Wallet::create_from_entropy_32(ent).map_err(|e| e.to_string())?;
                        let mix_lbl = if mix_os_rng {
                            "mixed with 32 B OS RNG"
                        } else {
                            "pure BYOE"
                        };
                        (
                            w,
                            m,
                            Some(format!("coins ({cnt} flips, {bits:.1} bits, {mix_lbl})")),
                        )
                    } else if let Some(raw_hx) = entropy_hex {
                        let hx = resolve_byoe_input("--entropy-hex", "hex", raw_hx)?;
                        let ent = entropy_from_hex(&hx, mix_os_rng).map_err(|e| e.to_string())?;
                        let (w, m) =
                            Wallet::create_from_entropy_32(ent).map_err(|e| e.to_string())?;
                        let mix_lbl = if mix_os_rng {
                            "mixed with 32 B OS RNG"
                        } else {
                            "pure 256-bit hex"
                        };
                        (w, m, Some(format!("hex ({mix_lbl})")))
                    } else if let Some(raw_txt) = entropy_text {
                        let txt = resolve_byoe_input("--entropy-text", "text", raw_txt)?;
                        let ent = entropy_from_text(&txt, mix_os_rng).map_err(|e| e.to_string())?;
                        let (w, m) =
                            Wallet::create_from_entropy_32(ent).map_err(|e| e.to_string())?;
                        let mix_lbl = if mix_os_rng {
                            "mixed with 32 B OS RNG"
                        } else {
                            "pure BYOE"
                        };
                        (w, m, Some(format!("text ({} bytes, {mix_lbl})", txt.len())))
                    } else {
                        let (w, m) = Wallet::create_new();
                        (w, m, None)
                    };
                    let mnemonic = Zeroizing::new(mnemonic);
                    let passphrase = new_wallet_passphrase(passphrase, encrypt)?;
                    w.save_with_passphrase(&wallet, pass_str(&passphrase))
                        .map_err(|e| e.to_string())?;
                    let mode = if passphrase.is_some() {
                        "encrypted (Argon2id + ChaCha20-Poly1305)"
                    } else {
                        "unencrypted"
                    };
                    println!(
                        "Created new SQIsign Level 1 HD wallet in {} ({mode}):",
                        wallet.display()
                    );
                    if let Some(note) = entropy_note {
                        println!("  entropy: {note}");
                    }
                    print_mnemonic_backup(&mnemonic);
                    println!("  [0] {}", w.keys[0].address);
                } else {
                    if encrypt {
                        return Err(
                            "wallet already exists; `--encrypt` only applies when creating a new wallet"
                                .into(),
                        );
                    }
                    if byoe_count > 0 || no_mix_os_rng {
                        return Err(
                            "wallet already exists; BYOE entropy flags only apply when creating a new wallet"
                                .into(),
                        );
                    }
                    let (mut w, _was_encrypted, save_pass) =
                        load_existing_wallet(&wallet, passphrase)?;
                    let rec = w.try_next_address().map_err(|e| e.to_string())?;
                    w.save_with_passphrase(&wallet, pass_str(&save_pass))
                        .map_err(|e| e.to_string())?;
                    let idx_label = rec
                        .index
                        .map(|i| format!("[{i}]"))
                        .unwrap_or_else(|| format!("[{}]", w.keys.len().saturating_sub(1)));
                    println!(
                        "Derived new SQIsign Level 1 address in {}:",
                        wallet.display()
                    );
                    println!("  {idx_label} {}", rec.address);
                }
            }
            WalletAction::Recover {
                mnemonic,
                wallet,
                encrypt,
                passphrase,
                gap_limit,
            } => {
                if wallet.exists() {
                    return Err(format!(
                        "wallet file {} already exists; refusing to overwrite it (choose another --wallet path)",
                        wallet.display()
                    ));
                }
                let _wallet_lock = WalletFileLock::acquire(&wallet).map_err(|e| e.to_string())?;
                if wallet.exists() {
                    return Err(format!(
                        "wallet file {} already exists; refusing to overwrite it (choose another --wallet path)",
                        wallet.display()
                    ));
                }
                let mnemonic = match mnemonic {
                    Some(m) => {
                        eprintln!(
                            "[warn] passing --mnemonic inline exposes the recovery phrase in `ps`/shell history; omit --mnemonic to enter it via stdin/prompt"
                        );
                        Zeroizing::new(m)
                    }
                    None => read_secret_line("Enter 24-word recovery phrase: ")?,
                };
                let w = Wallet::from_mnemonic(&mnemonic, gap_limit).map_err(|e| e.to_string())?;
                let passphrase = new_wallet_passphrase(passphrase, encrypt)?;
                w.save_with_passphrase(&wallet, pass_str(&passphrase))
                    .map_err(|e| e.to_string())?;
                let mode = if passphrase.is_some() {
                    "encrypted (Argon2id + ChaCha20-Poly1305)"
                } else {
                    "unencrypted"
                };
                println!(
                    "Recovered SQIsign HD wallet to {} ({mode}, {} initial addresses derived).",
                    wallet.display(),
                    w.keys.len()
                );
                if let Some(first) = w.keys.first() {
                    println!("  [0] {}", first.address);
                }
                println!(
                    "Next: run `scruple wallet rescan --wallet {}` against a synced node to discover all UTXOs.",
                    wallet.display()
                );
            }
            WalletAction::Rescan {
                network,
                rpc,
                data_dir,
                cookie,
                wallet,
                passphrase,
                gap_limit,
            } => {
                let rpc = resolve_client_rpc_addr(rpc, network);
                let _wallet_lock = WalletFileLock::acquire(&wallet).map_err(|e| e.to_string())?;
                let rpc_cookie = resolve_rpc_cookie(cookie.as_deref(), &data_dir)?;
                let (mut w, _was_encrypted, save_pass) = load_existing_wallet(&wallet, passphrase)?;
                let summary = w
                    .try_rescan_with_seen_query(
                        gap_limit,
                        |hashes: &[Hash32]| {
                            let hex_hashes: Vec<String> = hashes.iter().map(hex::encode).collect();
                            let list = rpc_fetch_utxos_chunked(&rpc, &rpc_cookie, &hex_hashes)?;
                            Ok::<_, String>(
                                list.into_iter().map(|s| (s.outpoint, s.utxo)).collect(),
                            )
                        },
                        |hashes: &[Hash32]| {
                            let seen = rpc_fetch_seen_addresses_chunked(&rpc, &rpc_cookie, hashes)?;
                            Ok::<_, String>(seen.unwrap_or_default())
                        },
                    )
                    .map_err(|e| e.to_string())?;
                w.save_with_passphrase(&wallet, pass_str(&save_pass))
                    .map_err(|e| e.to_string())?;
                println!("Rescan complete for {}:", wallet.display());
                println!("  total_addresses:    {}", w.keys.len());
                println!("  newly_derived:      {}", summary.derived_keys);
                println!("  matched_utxos:      {}", summary.matched_utxos);
                println!(
                    "  total_balance:      {SYMBOL}{} {TICKER} ({} grains)",
                    format_scruples(summary.total_balance),
                    summary.total_balance
                );
                if let Some(hi) = summary.highest_used_index {
                    println!("  highest_used_index: {hi}");
                }
            }
            WalletAction::ClearPending { wallet, passphrase } => {
                let _wallet_lock = WalletFileLock::acquire(&wallet).map_err(|e| e.to_string())?;
                let (mut w, _was_encrypted, save_pass) = load_existing_wallet(&wallet, passphrase)?;
                let cleared_utxos = w.pending_spent.len();
                let cleared_raw = w.pending_tx_raw.len();
                w.clear_pending_spent();
                w.pending_tx_raw.clear();
                w.save_with_passphrase(&wallet, pass_str(&save_pass))
                    .map_err(|e| e.to_string())?;
                println!(
                    "Cleared {cleared_utxos} pending outgoing UTXO lock(s) and {cleared_raw} pending raw tx(s) in {}.",
                    wallet.display()
                );
            }
            WalletAction::List {
                network,
                wallet,
                passphrase,
            } => {
                if !wallet.exists() {
                    println!("Wallet file {} does not exist yet.", wallet.display());
                    return Ok(());
                }
                let (w, encrypted, _) = load_existing_wallet(&wallet, passphrase)?;
                let wallet_type = match w.subseed_index() {
                    Some(idx) => format!("HD-subseed(index={idx})"),
                    None if w.is_hd() => "HD".to_string(),
                    None => "legacy".to_string(),
                };
                println!(
                    "Wallet: {} (type={}, encrypted={}, keys={}, pending_outgoing_utxos={})",
                    wallet.display(),
                    wallet_type,
                    encrypted,
                    w.keys.len(),
                    w.pending_spent.len()
                );
                if w.keys.is_empty() {
                    println!("  (no addresses)");
                } else {
                    for (i, k) in w.keys.iter().enumerate() {
                        let idx_str = match k.index {
                            Some(idx) if k.is_change() => format!("[{idx}] (change)"),
                            Some(idx) => format!("[{idx}] (receive)"),
                            None => format!("[legacy-{i}]"),
                        };
                        if let Some(net) = network {
                            if let Ok(h) = k.addr_hash() {
                                let b32 = format_address_bech32m(net, ADDR_VERSION_SQISIGN_L1, &h);
                                println!("  {idx_str} {b32}  (legacy: {})", k.address);
                                continue;
                            }
                        }
                        println!("  {idx_str} {}", k.address);
                    }
                }
                if !w.tx_history.is_empty() {
                    println!("Recent local transactions:");
                    for entry in w.tx_history.iter().rev().take(10) {
                        let status: String = if let Some(s) = w.tx_statuses.get(&entry.txid_hex) {
                            s.clone()
                        } else if entry.confirmed {
                            "confirmed".to_string()
                        } else {
                            "pending".to_string()
                        };
                        println!(
                            "  {}..  {:?}  {SYMBOL}{} {TICKER}  fee={SYMBOL}{}  [{}]",
                            &entry.txid_hex[..entry.txid_hex.len().min(16)],
                            entry.direction,
                            format_scruples(entry.amount),
                            format_scruples(entry.fee),
                            status
                        );
                    }
                }
            }
            WalletAction::Pubkey {
                wallet,
                index,
                passphrase,
            } => {
                let (w, _, _) = load_existing_wallet(&wallet, passphrase)?;
                let rec = w
                    .keys
                    .iter()
                    .find(|k| k.index == Some(index))
                    .or_else(|| w.keys.get(index as usize))
                    .ok_or_else(|| {
                        format!(
                            "wallet {} has no key at index {index} (has {} key(s))",
                            wallet.display(),
                            w.keys.len()
                        )
                    })?;
                println!("{}", rec.pubkey_hex);
            }
            WalletAction::DeriveSubseed {
                wallet,
                index,
                passphrase,
            } => {
                let (w, _, _) = load_existing_wallet(&wallet, passphrase)?;
                let token = w.derive_sub_seed_token(index).map_err(|e| e.to_string())?;
                eprintln!(
                    "Derived SIP-0003 sub-seed token (index {index}) from {} — treat as secret spending material for slot {index} (pipe over stdin/encrypted channel; never log or pass inline on shared hosts).",
                    wallet.display()
                );
                println!("{}", *token);
            }
            WalletAction::ImportSubseed {
                subseed,
                wallet,
                encrypt,
                passphrase,
                gap_limit,
            } => {
                if wallet.exists() {
                    return Err(format!(
                        "wallet file {} already exists; refusing to overwrite it (choose another --wallet path)",
                        wallet.display()
                    ));
                }
                let _wallet_lock = WalletFileLock::acquire(&wallet).map_err(|e| e.to_string())?;
                if wallet.exists() {
                    return Err(format!(
                        "wallet file {} already exists; refusing to overwrite it (choose another --wallet path)",
                        wallet.display()
                    ));
                }
                let token = match subseed {
                    Some(s) if s != "-" => {
                        eprintln!(
                            "[warn] passing --subseed inline exposes the sub-seed secret in `ps`/shell history; omit --subseed (or pass `--subseed -`) to read from stdin/prompt"
                        );
                        Zeroizing::new(s)
                    }
                    _ => read_secret_line("Enter SIP-0003 sub-seed token (xslsubA...): ")?,
                };
                let w = Wallet::from_sub_seed(&token, gap_limit).map_err(|e| e.to_string())?;
                let passphrase = new_wallet_passphrase(passphrase, encrypt)?;
                w.save_with_passphrase(&wallet, pass_str(&passphrase))
                    .map_err(|e| e.to_string())?;
                let mode = if passphrase.is_some() {
                    "encrypted (Argon2id + ChaCha20-Poly1305)"
                } else {
                    "unencrypted"
                };
                println!(
                    "Imported SIP-0003 sub-seed wallet (subseed_index={}) to {} ({mode}, {} initial address(es) derived).",
                    w.subseed_index().unwrap_or(0),
                    wallet.display(),
                    w.keys.len()
                );
                if let Some(first) = w.keys.first() {
                    println!("  [0] {}", first.address);
                }
                println!(
                    "Next: run `scruple wallet rescan --wallet {}` against a synced node if restoring an existing sub-seed slot.",
                    wallet.display()
                );
            }
        },
        Commands::Multisig { action } => match action {
            MultisigAction::Address {
                network,
                threshold,
                pubkeys,
            } => {
                let desc =
                    MultisigDescriptor::from_hex(threshold, &pubkeys).map_err(|e| e.to_string())?;
                if let Some(net) = network {
                    let hash = desc.addr_hash().map_err(|e| e.to_string())?;
                    println!(
                        "{}",
                        format_address_bech32m(net, ADDR_VERSION_MULTISIG_SQISIGN_L1, &hash)
                    );
                } else {
                    let addr = desc.address().map_err(|e| e.to_string())?;
                    println!("{addr}");
                }
            }
            MultisigAction::Propose {
                network,
                rpc,
                data_dir,
                cookie,
                threshold,
                pubkeys,
                to,
                amount,
                send_max,
                fee_rate,
                fee,
                out,
                coins,
                exclude,
                ignore_pending,
            } => {
                let rpc = resolve_client_rpc_addr(rpc, network);
                let rpc_cookie = resolve_rpc_cookie(cookie.as_deref(), &data_dir)?;
                let detected_net = network.or_else(|| rpc_detect_network(&rpc, &rpc_cookie));
                let desc =
                    MultisigDescriptor::from_hex(threshold, &pubkeys).map_err(|e| e.to_string())?;
                let ms_hash = desc.addr_hash().map_err(|e| e.to_string())?;
                let ms_hash_hex = hex::encode(ms_hash);
                let ms_addr = desc.address().map_err(|e| e.to_string())?;
                let (recipient_ver, recipient_hash) = parse_recipient_checked(&to, detected_net)?;
                if send_max && amount.is_some() {
                    return Err("cannot combine --send-max with --amount".into());
                }
                let amount_grains = if send_max {
                    None
                } else {
                    let raw_amt = amount
                        .as_deref()
                        .ok_or_else(|| "specify --amount <XSL> or --send-max".to_string())?;
                    let parsed = parse_scruples(raw_amt)?;
                    if parsed == 0 {
                        return Err("amount must be greater than zero".into());
                    }
                    Some(parsed)
                };
                if fee_rate < MIN_RELAY_FEE_PER_BYTE {
                    return Err(format!(
                        "--fee-rate must be >= {MIN_RELAY_FEE_PER_BYTE} grain/byte"
                    ));
                }
                let fee_override = match fee.as_deref() {
                    Some(f) => Some(parse_scruples(f)?),
                    None => None,
                };

                let mut explicit_coins: Vec<OutPoint> = Vec::with_capacity(coins.len());
                let mut seen_coins: HashSet<OutPoint> = HashSet::new();
                for raw_op in &coins {
                    let op = parse_outpoint_arg(raw_op)?;
                    if seen_coins.insert(op) {
                        explicit_coins.push(op);
                    }
                }
                let mut excluded: HashSet<OutPoint> = HashSet::new();
                for raw_op in &exclude {
                    excluded.insert(parse_outpoint_arg(raw_op)?);
                }

                let val = call_rpc(
                    &rpc,
                    "utxos",
                    serde_json::json!({ "addr_hashes": [ms_hash_hex] }),
                    Some(&rpc_cookie),
                )?;
                let list: Vec<SpendableUtxo> =
                    serde_json::from_value(val).map_err(|e| e.to_string())?;
                let live_outpoints: HashSet<OutPoint> = list.iter().map(|u| u.outpoint).collect();

                let mut pending_store = PendingMultisigStore::load(&data_dir)?;
                let reconciled = pending_store.reconcile_vault(&ms_hash_hex, &live_outpoints);
                if reconciled {
                    let _ = pending_store.save(&data_dir);
                }
                let tracked_pending = if ignore_pending {
                    HashSet::new()
                } else {
                    pending_store.pending_for_vault(&ms_hash_hex)
                };

                let mut pending_skipped_count: usize = 0;
                let mut pending_skipped_grains: u64 = 0;
                let (selected_pool, explicit_mode) = if !explicit_coins.is_empty() {
                    let mut by_op: std::collections::HashMap<OutPoint, SpendableUtxo> =
                        list.into_iter().map(|u| (u.outpoint, u)).collect();
                    let mut picked = Vec::with_capacity(explicit_coins.len());
                    for op in explicit_coins {
                        let Some(item) = by_op.remove(&op) else {
                            return Err(format!(
                                "selected vault coin {}:{}:{} not found",
                                op.height, op.tx_index, op.out_index
                            ));
                        };
                        if !item.mature {
                            return Err(format!(
                                "selected vault coin {}:{}:{} is immature",
                                op.height, op.tx_index, op.out_index
                            ));
                        }
                        if item.utxo.output.addr_version != ADDR_VERSION_MULTISIG_SQISIGN_L1 {
                            return Err(format!(
                                "selected coin {}:{}:{} is not a multisig output",
                                op.height, op.tx_index, op.out_index
                            ));
                        }
                        picked.push((item.outpoint, item.utxo));
                    }
                    (picked, true)
                } else {
                    let mut mature: Vec<_> = Vec::new();
                    for u in list {
                        if !u.mature
                            || u.utxo.output.addr_version != ADDR_VERSION_MULTISIG_SQISIGN_L1
                        {
                            continue;
                        }
                        if excluded.contains(&u.outpoint) {
                            continue;
                        }
                        if tracked_pending.contains(&u.outpoint) {
                            pending_skipped_count += 1;
                            pending_skipped_grains =
                                pending_skipped_grains.saturating_add(u.utxo.output.amount);
                            continue;
                        }
                        mature.push((u.outpoint, u.utxo));
                    }
                    (mature, false)
                };

                let (partial, preview) = PartialTx::propose_with_fee_rate(
                    desc,
                    &selected_pool,
                    recipient_ver,
                    recipient_hash,
                    amount_grains,
                    fee_rate,
                    fee_override,
                    explicit_mode,
                )
                .map_err(|e| {
                    if pending_skipped_count > 0 {
                        format!(
                            "{e} ({pending_skipped_grains} grains across {pending_skipped_count} UTXO(s) reserved in {}; pass --ignore-pending if an earlier proposal was abandoned)",
                            data_dir.join(PENDING_MULTISIG_FILENAME).display()
                        )
                    } else {
                        e.to_string()
                    }
                })?;
                if preview.change_absorbed_as_fee > 0 {
                    eprintln!(
                        "[warn] sub-dust change ({} grains / {SYMBOL}{} {TICKER}) was absorbed into the miner fee (total fee = {} grains)",
                        preview.change_absorbed_as_fee,
                        format_scruples(preview.change_absorbed_as_fee),
                        preview.fee
                    );
                }
                partial.save(&out).map_err(|e| e.to_string())?;

                let selected_inputs = partial.inputs();
                pending_store.record_outpoints(&ms_hash_hex, &selected_inputs);
                pending_store.save(&data_dir)?;

                println!(
                    "Proposed {}-of-{} multisig PartialTx to {}:",
                    threshold,
                    pubkeys.len(),
                    out.display()
                );
                println!("  vault:   {ms_addr}");
                println!("  txid:    {}", hex::encode(partial.txid()));
                println!(
                    "  amount:  {SYMBOL}{} {TICKER} ({} grains)",
                    format_scruples(preview.send_amount),
                    preview.send_amount
                );
                println!(
                    "  fee:     {SYMBOL}{} {TICKER} ({} grains, {} bytes, {:.2} gr/B)",
                    format_scruples(preview.fee),
                    preview.fee,
                    preview.exact_bytes,
                    preview.effective_fee_rate
                );
                println!("  inputs:  {}", partial.spent_inputs.len());
                for op in &selected_inputs {
                    println!("    - {}:{}:{}", op.height, op.tx_index, op.out_index);
                }
                println!("  outputs: {}", partial.outputs.len());
                if pending_skipped_count > 0 {
                    println!(
                        "  skipped: {} pending UTXO(s) tracked in {}",
                        pending_skipped_count,
                        data_dir.join(PENDING_MULTISIG_FILENAME).display()
                    );
                }
            }
            MultisigAction::Show {
                input,
                network,
                wallet,
                passphrase,
            } => {
                let partial = PartialTx::load(&input).map_err(|e| e.to_string())?;
                let extra_vaults = match wallet {
                    Some(wp) => {
                        let (w, _, _) = load_existing_wallet(&wp, passphrase)?;
                        Some(w.all_saved_vault_addr_hashes())
                    }
                    None => None,
                };
                let summary = partial
                    .format_inspection_summary(network, extra_vaults.as_ref())
                    .map_err(|e| e.to_string())?;
                println!("{summary}");
            }
            MultisigAction::Sign {
                network,
                input,
                wallet,
                passphrase,
                out,
                yes,
            } => {
                // Purely read-only on the wallet file: do not take an exclusive wallet lock so
                // offline cosigning can run concurrently with GUI / mining / other tools.
                let mut partial = PartialTx::load(&input).map_err(|e| e.to_string())?;
                let (w, _, _) = load_existing_wallet(&wallet, passphrase)?;
                let extra_vaults = w.all_saved_vault_addr_hashes();
                let summary = partial
                    .format_inspection_summary(network, Some(&extra_vaults))
                    .map_err(|e| e.to_string())?;
                println!("{summary}");
                confirm_multisig_action("sign this PartialTx", yes)?;
                let added = partial.sign_with_wallet(&w).map_err(|e| e.to_string())?;
                let out_path = out.unwrap_or(input);
                partial.save(&out_path).map_err(|e| e.to_string())?;
                let progress = partial.signature_progress().map_err(|e| e.to_string())?;
                println!(
                    "Signed PartialTx ({added} new signature(s) added) -> {}:",
                    out_path.display()
                );
                println!("  txid: {}", hex::encode(partial.txid()));
                for (addr, have, need) in progress {
                    println!("  {addr}: {have}/{need} signatures");
                }
            }
            MultisigAction::Finalize {
                network,
                input,
                broadcast,
                fast_fluff,
                rpc,
                data_dir,
                cookie,
                wallet,
                passphrase,
                yes,
            } => {
                let partial = PartialTx::load(&input).map_err(|e| e.to_string())?;
                let tx = partial.finalize().map_err(|e| e.to_string())?;
                let raw = tx.to_bytes();
                let tx_hex = hex::encode(&raw);
                if broadcast {
                    let extra_vaults = match wallet {
                        Some(wp) => {
                            let (w, _, _) = load_existing_wallet(&wp, passphrase)?;
                            Some(w.all_saved_vault_addr_hashes())
                        }
                        None => None,
                    };
                    let display_network = network.unwrap_or(Network::Mainnet);
                    let summary = partial
                        .format_inspection_summary(display_network, extra_vaults.as_ref())
                        .map_err(|e| e.to_string())?;
                    println!("{summary}");
                    confirm_multisig_action("broadcast this finalized multisig transaction", yes)?;
                    let rpc = resolve_client_rpc_addr(rpc, network);
                    let rpc_cookie = resolve_rpc_cookie(cookie.as_deref(), &data_dir)?;
                    let res = call_rpc(
                        &rpc,
                        "submit_tx",
                        serde_json::json!({ "tx_hex": tx_hex, "fast_fluff": fast_fluff }),
                        Some(&rpc_cookie),
                    )?;
                    match PendingMultisigStore::load(&data_dir) {
                        Ok(mut store) => {
                            for inp in &partial.spent_inputs {
                                store.record_outpoints(
                                    &hex::encode(inp.utxo.output.addr_hash),
                                    &[inp.outpoint],
                                );
                            }
                            if let Err(e) = store.save(&data_dir) {
                                eprintln!(
                                    "[warn] failed to record pending multisig outpoints in {}: {e}",
                                    data_dir.join(PENDING_MULTISIG_FILENAME).display()
                                );
                            }
                        }
                        Err(e) => {
                            eprintln!(
                                "[warn] failed to load pending multisig store {}: {e}",
                                data_dir.join(PENDING_MULTISIG_FILENAME).display()
                            );
                        }
                    }
                    println!(
                        "Broadcasted SQIsign multisig transaction ({} bytes):",
                        raw.len()
                    );
                    println!("{}", serde_json::to_string_pretty(&res).unwrap());
                } else {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "txid": hex::encode(tx.txid()),
                            "wtxid": hex::encode(tx.wtxid()),
                            "bytes": raw.len(),
                            "tx_hex": tx_hex,
                        }))
                        .unwrap()
                    );
                }
            }
        },
        Commands::Node {
            network,
            data_dir,
            p2p,
            rpc,
            external_addr,
            no_listen,
            peers,
            seeds,
            no_dns_seeds,
            max_inbound,
            seed_mode,
            prune,
            txindex,
            rpc_cookie,
            rpc_token,
        } => {
            let params = NetworkParams::for_network(network);
            check_storage_flags(prune, txindex)?;
            let env_rpc_token = std::env::var(RPC_TOKEN_ENV).ok();
            let resolved_rpc_token =
                resolve_static_rpc_token(rpc_token.as_deref(), env_rpc_token.as_deref())?;
            if let Some((_, true)) = resolved_rpc_token {
                eprintln!(
                    "[warn] passing --rpc-token inline exposes the secret in `ps`/shell history; prefer passing a 0600 file path or setting ${RPC_TOKEN_ENV}"
                );
            }
            let static_rpc_token = resolved_rpc_token.map(|(tok, _)| tok);
            let p2p = resolve_p2p_addr(p2p, &params, no_listen);
            let rpc = resolve_rpc_addr(rpc, &params);
            let mut pow = RandomXEngine::new();
            let chain = ChainState::open_with_config(
                params,
                &data_dir,
                ChainConfig {
                    prune_keep_blocks: prune,
                    txindex,
                },
                &mut pow,
            )
            .map_err(|e| e.to_string())?;
            let genesis_hex = hex::encode(chain.genesis_hash());
            let tip_hex = hex::encode(chain.tip_hash());
            eprintln!(
                "[node] started ({network:?}) height={} header_height={} tip={}.. genesis={}.. prune={:?} txindex={}",
                chain.height(),
                chain.header_height(),
                &tip_hex[..12],
                &genesis_hex[..12],
                prune,
                chain.txindex_enabled(),
            );

            let mut initial_peers = Vec::new();
            let mut seen_peers = HashSet::new();
            for p in peers {
                let trimmed = p.trim().to_string();
                if !trimmed.is_empty() && seen_peers.insert(trimmed.clone()) {
                    initial_peers.push(trimmed);
                }
            }
            let dns_seeds = collect_dns_seeds(seeds, &params, no_dns_seeds);

            if let Ok(addr) = rpc.parse::<std::net::SocketAddr>() {
                if !addr.ip().is_loopback() {
                    eprintln!(
                        "[warn] JSON-RPC is bound to non-loopback address {addr}; RPC traffic is plaintext HTTP"
                    );
                }
            }
            let ctx = NodeContext::new_with_config(
                chain,
                NodeContextConfig {
                    listen_addr: p2p,
                    initial_peers,
                    external_addr,
                    dns_seeds,
                    peers_file: Some(data_dir.join(PEERS_FILENAME)),
                    max_inbound: if no_listen { Some(0) } else { max_inbound },
                    no_announce: no_listen,
                    seed_mode: !no_listen && seed_mode,
                },
            );
            start_p2p(ctx.clone()).map_err(|e| e.to_string())?;
            let cookie = match start_rpc_with_token(
                ctx.clone(),
                rpc,
                &data_dir,
                static_rpc_token.as_deref(),
            ) {
                Ok(c) => c,
                Err(e) => {
                    ctx.shutdown();
                    return Err(e.to_string());
                }
            };
            let default_cookie_path = data_dir.join(RPC_COOKIE_FILENAME);
            eprintln!(
                "[rpc] auth cookie written to {} (0600)",
                default_cookie_path.display()
            );
            if let Some(extra_cookie_path) = rpc_cookie {
                if extra_cookie_path != default_cookie_path {
                    write_cookie_file_0600(&extra_cookie_path, &cookie)?;
                    eprintln!(
                        "[rpc] auth cookie mirrored to {} (0600)",
                        extra_cookie_path.display()
                    );
                }
            }
            signals::install_stop_handlers();
            while !signals::stop_requested() {
                thread::sleep(Duration::from_millis(200));
            }
            eprintln!("[node] shutdown signal received; saving peers and stopping...");
            ctx.shutdown();
        }
        Commands::Genesis { network } => {
            let params = NetworkParams::for_network(network);
            let gen = genesis_block(&params);
            let commitment = genesis_commitment(&params);
            let gen_hash = gen.header.block_hash();
            let rx_seed = genesis_randomx_seed(&params);
            let raw = gen.to_bytes();

            println!("network:              {network:?}");
            println!("genesis_timestamp:    {}", params.genesis_timestamp);
            println!("initial_target_bits:  0x{:08x}", params.initial_target_bits);
            println!("genesis_commitment:   {}", hex::encode(commitment));
            println!(
                "genesis_merkle_root:  {}",
                hex::encode(gen.header.merkle_root)
            );
            println!("genesis_hash:         {}", hex::encode(gen_hash));
            println!("randomx_epoch0_seed:  {}", hex::encode(rx_seed));
            println!("genesis_bytes:        {} bytes", raw.len());
        }
        Commands::Info {
            network,
            rpc,
            data_dir,
            cookie,
        } => {
            let rpc = resolve_client_rpc_addr(rpc, network);
            let rpc_cookie = resolve_rpc_cookie(cookie.as_deref(), &data_dir)?;
            let val = call_rpc(&rpc, "info", serde_json::json!({}), Some(&rpc_cookie))?;
            let info: ChainInfo = serde_json::from_value(val).map_err(|e| e.to_string())?;
            if !info.network.is_empty() {
                println!("network:         {}", info.network);
            }
            println!("height:          {}", info.height);
            println!("header_height:   {}", info.header_height);
            println!("genesis_hash:    {}", info.genesis_hash);
            println!("tip_hash:        {}", info.tip_hash);
            println!("target_bits:     {}", info.next_target_bits);
            println!("utxos:           {}", info.utxo_count);
            println!(
                "mempool:         {} txs ({} bytes)",
                info.mempool_len, info.mempool_bytes
            );
            println!("pruned_below:    {}", info.pruned_below_height);
            println!("txindex:         {}", info.txindex);
            println!(
                "peers:           {} connected / {} known ({:?})",
                info.connected_peers,
                info.peers.len(),
                info.peers
            );
            println!("banned_ips:      {}", info.ban_count);
            if info.dsproof_count > 0 {
                println!(
                    "dsproofs:        {} (0-conf double-spend alerts)",
                    info.dsproof_count
                );
            }
            if info.clock_skew_warnings > 0 {
                eprintln!(
                    "[warn] {} peer block(s) rejected for future timestamps — check system clock / NTP sync",
                    info.clock_skew_warnings
                );
            }
        }
        Commands::Mine {
            network,
            rpc,
            data_dir,
            cookie,
            wallet,
            passphrase,
            passphrase_env,
            passphrase_file,
            no_encrypt,
            to,
            blocks,
            continuous,
            pool,
            worker,
            threads,
            full_mem,
            idle,
            idle_max_load,
            idle_max_psi,
            idle_max_temp,
            no_idle_load,
            no_idle_psi,
            no_idle_thermal,
        } => {
            let idle_cfg = if idle
                || idle_max_load.is_some()
                || idle_max_psi.is_some()
                || idle_max_temp.is_some()
            {
                if !scruple::idle::idle_detection_supported() {
                    eprintln!("[warn] idle mining has no CPU usage source on this platform; mining at full threads");
                }
                Some(
                    scruple::idle::IdleConfig::default()
                        .with_max_load(idle_max_load)
                        .with_max_psi(idle_max_psi)
                        .with_max_temp(idle_max_temp)
                        .with_signals(!no_idle_load, !no_idle_psi, !no_idle_thermal),
                )
            } else {
                None
            };
            if let Some(pool_url) = pool {
                if rpc.is_some() || cookie.is_some() {
                    eprintln!(
                        "[warn] --rpc and --cookie are ignored in --pool mode (pool supplies block templates over WebSocket)"
                    );
                }
                let pool_url = validate_pool_url(&pool_url)?;
                let net = network.unwrap_or(Network::Mainnet);
                let reward_address = if let Some(addr) = to {
                    parse_recipient_checked(&addr, Some(net))?;
                    addr
                } else {
                    let path = wallet.unwrap_or_else(|| PathBuf::from("./wallet.json"));
                    let wallet_lock = WalletFileLock::acquire(&path).map_err(|e| e.to_string())?;
                    let addr = if !path.exists() {
                        let save_pass = resolve_mine_new_wallet_passphrase(
                            &path,
                            passphrase,
                            passphrase_env.as_deref(),
                            passphrase_file.as_deref(),
                            no_encrypt,
                        )?;
                        let (w, mnemonic) = Wallet::create_new();
                        let mnemonic = Zeroizing::new(mnemonic);
                        let hash = w
                            .keys
                            .first()
                            .ok_or("empty wallet")?
                            .addr_hash()
                            .map_err(|e| e.to_string())?;
                        let addr = format_address_bech32m(net, ADDR_VERSION_SQISIGN_L1, &hash);
                        w.save_with_passphrase(&path, pass_str(&save_pass))
                            .map_err(|e| e.to_string())?;
                        if save_pass.is_none() {
                            eprintln!(
                                "[warn] auto-created UNENCRYPTED mining wallet at {} (mode 0600); for encrypted storage create one first with `scruple wallet new --wallet {} --encrypt` or set ${PASSPHRASE_ENV}",
                                path.display(),
                                path.display()
                            );
                        }
                        println!("Created new HD mining wallet in {}:", path.display());
                        print_mnemonic_backup(&mnemonic);
                        addr
                    } else {
                        let explicit_pass = resolve_mine_explicit_passphrase(
                            passphrase,
                            passphrase_env.as_deref(),
                            passphrase_file.as_deref(),
                        )?;
                        let (w, _, _) =
                            load_existing_wallet_with_resolved_pass(&path, explicit_pass)?;
                        let k = w
                            .keys
                            .iter()
                            .find(|k| !k.is_change())
                            .or_else(|| w.keys.first())
                            .ok_or("wallet has no addresses")?;
                        let hash = k.addr_hash().map_err(|e| e.to_string())?;
                        format_address_bech32m(net, ADDR_VERSION_SQISIGN_L1, &hash)
                    };
                    drop(wallet_lock);
                    addr
                };
                println!("Pool mining -> {pool_url} (payout: {reward_address}, worker: {worker})");
                signals::install_stop_handlers();
                let stop = Arc::new(AtomicBool::new(false));
                let bridge_done = Arc::new(AtomicBool::new(false));
                let stop_bridge = {
                    let stop_b = Arc::clone(&stop);
                    let done_b = Arc::clone(&bridge_done);
                    thread::spawn(move || {
                        while !done_b.load(Ordering::Relaxed) {
                            if signals::stop_requested() {
                                stop_b.store(true, Ordering::SeqCst);
                                break;
                            }
                            thread::sleep(Duration::from_millis(50));
                        }
                    })
                };
                let cfg =
                    PoolMineConfig::new(pool_url, reward_address, worker, threads.max(1), full_mem)
                        .with_network(net)
                        .with_idle(idle_cfg);
                let res = run_pool_miner(&cfg, stop);
                bridge_done.store(true, Ordering::SeqCst);
                let _ = stop_bridge.join();
                let stats = res?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "total_hashes": stats.total_hashes,
                        "accepted_shares": stats.accepted_shares,
                        "rejected_shares": stats.rejected_shares,
                        "blocks_found": stats.blocks_found,
                    }))
                    .unwrap()
                );
                return Ok(());
            }
            let rpc = resolve_client_rpc_addr(rpc, network);
            struct ActiveMiningWallet {
                path: PathBuf,
                wallet: Wallet,
                save_pass: Option<Zeroizing<String>>,
                lock: Option<WalletFileLock>,
            }

            let (rpc_auth, mut current_address, mut mining_wallet): (
                ResolvedRpcAuth,
                String,
                Option<ActiveMiningWallet>,
            ) = if let Some(addr) = to {
                let rpc_auth = resolve_rpc_auth(cookie.as_deref(), &data_dir)?;
                let detected_net = network.or_else(|| rpc_detect_network(&rpc, &rpc_auth.token));
                parse_recipient_checked(&addr, detected_net)?;
                (rpc_auth, addr, None)
            } else {
                let path = wallet.unwrap_or_else(|| PathBuf::from("./wallet.json"));
                // Acquire exclusive wallet lock BEFORE checking existence or reading the RPC cookie
                // so concurrent access is always reported cleanly even if the node cookie is absent.
                let wallet_lock = WalletFileLock::acquire(&path).map_err(|e| e.to_string())?;
                if !path.exists() {
                    let save_pass = resolve_mine_new_wallet_passphrase(
                        &path,
                        passphrase,
                        passphrase_env.as_deref(),
                        passphrase_file.as_deref(),
                        no_encrypt,
                    )?;
                    let rpc_auth = resolve_rpc_auth(cookie.as_deref(), &data_dir)?;
                    let (mut w, mnemonic) = Wallet::create_new();
                    let mnemonic = Zeroizing::new(mnemonic);
                    let (addr, _derived) =
                        resolve_unused_mining_address_rpc(&mut w, &rpc, &rpc_auth.token)?;
                    w.save_with_passphrase(&path, pass_str(&save_pass))
                        .map_err(|e| e.to_string())?;
                    if save_pass.is_none() {
                        eprintln!(
                            "[warn] auto-created UNENCRYPTED mining wallet at {} (mode 0600); for encrypted storage create one first with `scruple wallet new --wallet {} --encrypt` or set ${PASSPHRASE_ENV}",
                            path.display(),
                            path.display()
                        );
                    }
                    println!("Created new HD mining wallet in {}:", path.display());
                    print_mnemonic_backup(&mnemonic);
                    println!("Mining to fresh receive address: {addr}");
                    (
                        rpc_auth,
                        addr,
                        Some(ActiveMiningWallet {
                            path,
                            wallet: w,
                            save_pass,
                            lock: Some(wallet_lock),
                        }),
                    )
                } else {
                    let rpc_auth = resolve_rpc_auth(cookie.as_deref(), &data_dir)?;
                    let explicit_pass = resolve_mine_explicit_passphrase(
                        passphrase,
                        passphrase_env.as_deref(),
                        passphrase_file.as_deref(),
                    )?;
                    let (mut w, _was_encrypted, save_pass) =
                        load_existing_wallet_with_resolved_pass(&path, explicit_pass)?;
                    let (addr, derived) =
                        resolve_unused_mining_address_rpc(&mut w, &rpc, &rpc_auth.token)?;
                    if derived {
                        w.save_with_passphrase(&path, pass_str(&save_pass))
                            .map_err(|e| e.to_string())?;
                    }
                    println!("Mining to fresh receive address (rotates per block): {addr}");
                    (
                        rpc_auth,
                        addr,
                        Some(ActiveMiningWallet {
                            path,
                            wallet: w,
                            save_pass,
                            lock: Some(wallet_lock),
                        }),
                    )
                }
            };
            let rpc_cookie = rpc_auth.token;
            let rpc_cookie_path = rpc_auth.cookie_path;
            let thread_count = threads.max(1);
            if continuous {
                // Release the wallet file lock while hashing so concurrent `scruple send` /
                // `scruple balance` / GUI operations are not blocked; briefly re-acquire + reload
                // only when a block is found and the payout address rotates.
                if let Some(mw) = mining_wallet.as_mut() {
                    mw.lock = None;
                }
                signals::install_stop_handlers();
                let stop = Arc::new(AtomicBool::new(false));
                let bridge_done = Arc::new(AtomicBool::new(false));
                let stop_bridge = {
                    let stop_b = Arc::clone(&stop);
                    let done_b = Arc::clone(&bridge_done);
                    thread::spawn(move || {
                        while !done_b.load(Ordering::Relaxed) {
                            if signals::stop_requested() {
                                stop_b.store(true, Ordering::SeqCst);
                                break;
                            }
                            thread::sleep(Duration::from_millis(50));
                        }
                    })
                };
                let rpc_cb = rpc.clone();
                let cookie_cb = rpc_cookie.clone();
                let cookie_path_cb = rpc_cookie_path.clone();
                let cfg = ContinuousMineConfig {
                    rpc_addr: rpc,
                    cookie: Some(rpc_cookie),
                    cookie_path: rpc_cookie_path,
                    reward_address: current_address,
                    threads: thread_count,
                    full_mem,
                    max_blocks: blocks,
                    poll_interval: Duration::from_secs(2),
                    stats_interval: Duration::from_secs(5),
                    idle: idle_cfg,
                };
                let res = run_continuous_miner_with_payout(&cfg, stop, |accepted_h, used_addr| {
                    let Some(mw) = mining_wallet.as_mut() else {
                        return Ok(None);
                    };
                    let _rotate_lock =
                        acquire_wallet_lock_with_retry(&mw.path, Duration::from_secs(5))?;
                    // Reload from disk so any concurrent sends/labels are preserved.
                    if let Ok(fresh) = Wallet::load(&mw.path, pass_str(&mw.save_pass)) {
                        mw.wallet = fresh;
                    }
                    // Use the latest cookie from disk if the node rotated `.cookie` during the run.
                    let latest_cookie = cookie_path_cb
                        .as_deref()
                        .and_then(|p| read_rpc_cookie_file(p).ok())
                        .unwrap_or_else(|| cookie_cb.clone());
                    let next_addr = rotate_mining_address_after_block_rpc(
                        &mut mw.wallet,
                        used_addr,
                        accepted_h,
                        &rpc_cb,
                        &latest_cookie,
                    )?;
                    mw.wallet
                        .save_with_passphrase(&mw.path, pass_str(&mw.save_pass))
                        .map_err(|e| e.to_string())?;
                    Ok(Some(next_addr))
                });
                bridge_done.store(true, Ordering::SeqCst);
                let _ = stop_bridge.join();
                let stats = res?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "blocks_found": stats.blocks_found,
                        "total_hashes": stats.total_hashes,
                        "stale_restarts": stats.stale_restarts,
                    }))
                    .unwrap()
                );
            } else {
                let target_blocks = blocks.unwrap_or(1);
                eprintln!(
                    "[mine] requesting synchronous RPC mine (blocks={target_blocks}, threads={thread_count}); tip: on mainnet/testnet prefer `scruple mine --continuous` for live H/s, 2s stale-tip cancellation, and Ctrl-C shutdown"
                );
                if let Some(mut mw) = mining_wallet {
                    let mut all_mined: Vec<serde_json::Value> = Vec::new();
                    for _ in 0..target_blocks {
                        let res = call_rpc_with_timeout(
                            &rpc,
                            "mine",
                            serde_json::json!({
                                "address": &current_address,
                                "blocks": 1,
                                "threads": thread_count,
                                "full_mem": full_mem,
                            }),
                            Some(&rpc_cookie),
                            None,
                        )?;
                        let mut accepted_h = 0u64;
                        if let Some(arr) = res.get("mined").and_then(|v| v.as_array()) {
                            for entry in arr {
                                if let Some(h) = entry.get("height").and_then(|v| v.as_u64()) {
                                    accepted_h = h;
                                }
                                all_mined.push(entry.clone());
                            }
                        }
                        current_address = rotate_mining_address_after_block_rpc(
                            &mut mw.wallet,
                            &current_address,
                            accepted_h,
                            &rpc,
                            &rpc_cookie,
                        )?;
                        mw.wallet
                            .save_with_passphrase(&mw.path, pass_str(&mw.save_pass))
                            .map_err(|e| e.to_string())?;
                    }
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({ "mined": all_mined }))
                            .unwrap()
                    );
                } else {
                    let res = call_rpc_with_timeout(
                        &rpc,
                        "mine",
                        serde_json::json!({
                            "address": current_address,
                            "blocks": target_blocks,
                            "threads": thread_count,
                            "full_mem": full_mem,
                        }),
                        Some(&rpc_cookie),
                        None,
                    )?;
                    println!("{}", serde_json::to_string_pretty(&res).unwrap());
                }
            }
        }
        Commands::Balance {
            network,
            rpc,
            data_dir,
            cookie,
            wallet,
            passphrase,
        } => {
            let rpc = resolve_client_rpc_addr(rpc, network);
            let rpc_cookie = resolve_rpc_cookie(cookie.as_deref(), &data_dir)?;
            let (mut w, _was_encrypted, save_pass) = load_existing_wallet(&wallet, passphrase)?;
            let hashes: Vec<String> = w.keys.iter().map(|k| k.addr_hash_hex.clone()).collect();
            if hashes.is_empty() {
                println!("Wallet has no addresses yet.");
                return Ok(());
            }
            let list = rpc_fetch_utxos_chunked(&rpc, &rpc_cookie, &hashes)?;

            let live_utxos: std::collections::HashMap<OutPoint, scruple::types::Utxo> =
                list.iter().map(|u| (u.outpoint, u.utxo.clone())).collect();
            let prev_pending = w.pending_spent.len();
            let prev_statuses = w.tx_statuses.len();
            let prev_raw = w.pending_tx_raw.len();
            w.reconcile_with_utxos(&live_utxos);
            if w.pending_spent.len() != prev_pending
                || w.tx_statuses.len() != prev_statuses
                || w.pending_tx_raw.len() != prev_raw
            {
                match WalletFileLock::acquire(&wallet) {
                    Ok(_wallet_lock) => {
                        if let Err(e) = w.save_with_passphrase(&wallet, pass_str(&save_pass)) {
                            eprintln!(
                                "[warn] failed to persist reconciled wallet {}: {e}",
                                wallet.display()
                            );
                        }
                    }
                    Err(WalletError::WalletLocked(_)) => {
                        // Another active process (e.g. scruple-gui) holds the lock and handles reconciliation.
                    }
                    Err(e) => {
                        eprintln!(
                            "[warn] failed to lock wallet {} for reconciliation: {e}",
                            wallet.display()
                        );
                    }
                }
            }

            let mut spendable_sum: u64 = 0;
            let mut immature_sum: u64 = 0;
            let mut pending_out_sum: u64 = 0;
            let mut frozen_sum: u64 = 0;
            let mut spendable_count: usize = 0;
            for item in &list {
                if w.pending_spent.contains(&item.outpoint) {
                    pending_out_sum = pending_out_sum.saturating_add(item.utxo.output.amount);
                } else if w.is_frozen(&item.outpoint) {
                    frozen_sum = frozen_sum.saturating_add(item.utxo.output.amount);
                } else if item.mature {
                    spendable_sum = spendable_sum.saturating_add(item.utxo.output.amount);
                    spendable_count += 1;
                } else {
                    immature_sum = immature_sum.saturating_add(item.utxo.output.amount);
                }
            }
            println!(
                "spendable: {SYMBOL}{} {TICKER} ({spendable_sum} grains, {spendable_count} UTXOs)",
                format_scruples(spendable_sum),
            );
            if immature_sum > 0 {
                println!(
                    "immature:  {SYMBOL}{} {TICKER} ({immature_sum} grains)",
                    format_scruples(immature_sum)
                );
            }
            if frozen_sum > 0 {
                println!(
                    "frozen:    {SYMBOL}{} {TICKER} ({frozen_sum} grains)",
                    format_scruples(frozen_sum)
                );
            }
            if pending_out_sum > 0 {
                println!(
                    "pending:   {SYMBOL}{} {TICKER} ({pending_out_sum} grains locked in unconfirmed outgoing tx)",
                    format_scruples(pending_out_sum)
                );
            }
        }
        Commands::Send {
            network,
            rpc,
            data_dir,
            cookie,
            wallet,
            passphrase,
            to,
            amount,
            send_max,
            fit_max,
            fast_fluff,
            fee_rate,
            fee,
            coins,
        } => {
            let rpc = resolve_client_rpc_addr(rpc, network);
            let _wallet_lock = WalletFileLock::acquire(&wallet).map_err(|e| e.to_string())?;
            if fee_rate < MIN_RELAY_FEE_PER_BYTE {
                return Err(format!(
                    "--fee-rate must be >= {MIN_RELAY_FEE_PER_BYTE} grain/byte"
                ));
            }
            let fee_override = match fee.as_deref() {
                Some(f) => Some(parse_scruples(f)?),
                None => None,
            };
            let mut explicit_coins: Vec<OutPoint> = Vec::with_capacity(coins.len());
            let mut seen_coins: HashSet<OutPoint> = HashSet::new();
            for raw_op in &coins {
                let op = parse_outpoint_arg(raw_op)?;
                if seen_coins.insert(op) {
                    explicit_coins.push(op);
                }
            }

            let rpc_cookie = resolve_rpc_cookie(cookie.as_deref(), &data_dir)?;
            let detected_net = network.or_else(|| rpc_detect_network(&rpc, &rpc_cookie));

            // Distinguish multi-recipient batch (`--to <addr>=<XSL>`) vs single-recipient mode.
            let is_batch_mode = to.len() > 1 || to.iter().any(|s| s.contains('='));
            if is_batch_mode {
                if amount.is_some() || send_max || fit_max {
                    return Err(
                        "multi-recipient `--to <addr>=<XSL>` cannot be combined with --amount, --send-max, or --fit-max"
                            .into(),
                    );
                }
            } else {
                if send_max && amount.is_some() {
                    return Err("cannot combine --send-max with --amount".into());
                }
                if fit_max && !send_max {
                    return Err("--fit-max requires --send-max".into());
                }
            }

            let (mut w, _was_encrypted, save_pass) = load_existing_wallet(&wallet, passphrase)?;
            let hashes: Vec<String> = w.keys.iter().map(|k| k.addr_hash_hex.clone()).collect();
            let list = rpc_fetch_utxos_chunked(&rpc, &rpc_cookie, &hashes)?;
            let live_utxos: std::collections::HashMap<OutPoint, scruple::types::Utxo> =
                list.iter().map(|u| (u.outpoint, u.utxo.clone())).collect();
            w.reconcile_with_utxos(&live_utxos);

            let mut explicit_pool: Option<Vec<(OutPoint, scruple::types::Utxo)>> = None;
            let mature: Vec<(OutPoint, scruple::types::Utxo)> = if !explicit_coins.is_empty() {
                let mut by_op: std::collections::HashMap<OutPoint, SpendableUtxo> =
                    list.into_iter().map(|u| (u.outpoint, u)).collect();
                let mut picked = Vec::with_capacity(explicit_coins.len());
                for op in explicit_coins {
                    let Some(item) = by_op.remove(&op) else {
                        return Err(format!(
                            "selected coin {}:{}:{} not found among wallet UTXOs",
                            op.height, op.tx_index, op.out_index
                        ));
                    };
                    if !item.mature {
                        return Err(format!(
                            "selected coin {}:{}:{} is an immature coinbase UTXO and cannot be spent yet",
                            op.height, op.tx_index, op.out_index
                        ));
                    }
                    picked.push((item.outpoint, item.utxo));
                }
                explicit_pool = Some(picked.clone());
                picked
            } else {
                list.into_iter()
                    .filter(|u| u.mature)
                    .map(|u| (u.outpoint, u.utxo))
                    .collect()
            };

            let (tx, preview, recipient_summary, remaining_fit_utxos) = if is_batch_mode {
                let mut recipients: Vec<(u8, Hash32, u64)> = Vec::with_capacity(to.len());
                for spec in &to {
                    let Some((addr_part, amt_part)) = spec.split_once('=') else {
                        return Err(format!(
                            "invalid batch recipient {spec:?}: expected <address>=<XSL>"
                        ));
                    };
                    let (ver, hash) = parse_recipient_checked(addr_part.trim(), detected_net)?;
                    let amt = parse_scruples(amt_part.trim())?;
                    if amt == 0 {
                        return Err(format!("recipient amount for {addr_part} must be > 0"));
                    }
                    recipients.push((ver, hash, amt));
                }
                let (tx, preview) = w
                    .build_and_sign_multi_recipient_tx(
                        &mature,
                        explicit_pool.as_deref(),
                        &recipients,
                        fee_rate,
                        fee_override,
                        |candidate: &Hash32| rpc_is_addr_used(&rpc, &rpc_cookie, candidate),
                    )
                    .map_err(|e| e.to_string())?;
                let label = format!("batch ({} recipients)", recipients.len());
                (tx, preview, label, 0usize)
            } else {
                let (recipient_ver, recipient_hash) =
                    parse_recipient_checked(&to[0], detected_net)?;
                let amount_grains = if send_max {
                    None
                } else {
                    let raw_amt = amount
                        .as_deref()
                        .ok_or_else(|| "specify --amount <XSL> or --send-max".to_string())?;
                    let parsed = parse_scruples(raw_amt)?;
                    if parsed == 0 {
                        return Err("amount must be greater than zero".into());
                    }
                    Some(parsed)
                };

                let (selected_utxos, remaining) = if let Some(picked) = explicit_pool {
                    (picked, 0usize)
                } else if send_max && fit_max {
                    let (picked, _prev, rem) = w
                        .select_max_fitting_coins(
                            &mature,
                            recipient_ver,
                            recipient_hash,
                            fee_rate,
                            fee_override,
                        )
                        .map_err(|e| e.to_string())?;
                    (picked, rem)
                } else {
                    match w.select_coins_for_fee_rate(
                        &mature,
                        recipient_ver,
                        recipient_hash,
                        amount_grains,
                        fee_rate,
                        fee_override,
                    ) {
                        Ok((picked, _prev)) => (picked, 0usize),
                        Err(e) if send_max && e.to_string().contains("MAX_TX") => {
                            return Err(format!(
                                "{e} (tip: re-run with `--send-max --fit-max` to sweep the maximum batch of UTXOs that fits in one transaction)"
                            ));
                        }
                        Err(e) => return Err(e.to_string()),
                    }
                };

                let (tx, preview) = w
                    .build_and_sign_tx_coin_control(
                        &selected_utxos,
                        recipient_ver,
                        recipient_hash,
                        amount_grains,
                        fee_rate,
                        fee_override,
                        |candidate: &Hash32| rpc_is_addr_used(&rpc, &rpc_cookie, candidate),
                    )
                    .map_err(|e| e.to_string())?;
                let label = scruple::crypto::format_address(recipient_ver, &recipient_hash);
                (tx, preview, label, remaining)
            };

            if preview.change_absorbed_as_fee > 0 {
                eprintln!(
                    "[warn] sub-dust change ({} grains / {SYMBOL}{} {TICKER}) was absorbed into the miner fee (total fee = {} grains)",
                    preview.change_absorbed_as_fee,
                    format_scruples(preview.change_absorbed_as_fee),
                    preview.fee
                );
            }

            // Persist pending spend & derived change key BEFORE broadcasting so a crash
            // right after broadcast cannot lose the double-spend lock; roll back ONLY when
            // the RPC call failed pre-transmit or was explicitly rejected by the server.
            let prev_pending = w.pending_spent.clone();
            let prev_raw = w.pending_tx_raw.clone();
            let prev_history_len = w.tx_history.len();
            w.record_pending_tx_with_label(
                &tx,
                recipient_summary,
                preview.send_amount,
                preview.fee,
            );
            w.save_with_passphrase(&wallet, pass_str(&save_pass))
                .map_err(|e| {
                    format!("failed to persist pending spend to wallet before broadcast: {e}")
                })?;

            let txid_hex = hex::encode(tx.txid());
            let raw = tx.to_bytes();
            let res = match call_rpc_classified(
                &rpc,
                "submit_tx",
                serde_json::json!({ "tx_hex": hex::encode(&raw), "fast_fluff": fast_fluff }),
                Some(&rpc_cookie),
            ) {
                Ok(r) => r,
                Err(RpcCallError::PreTransmit(e)) | Err(RpcCallError::ServerRejected(e)) => {
                    w.pending_spent = prev_pending;
                    w.pending_tx_raw = prev_raw;
                    w.tx_history.truncate(prev_history_len);
                    if let Err(save_err) = w.save_with_passphrase(&wallet, pass_str(&save_pass)) {
                        return Err(format!(
                            "broadcast failed ({e}); additionally failed to roll back pending spend in {}: {save_err}",
                            wallet.display()
                        ));
                    }
                    return Err(e);
                }
                Err(RpcCallError::AmbiguousPostTransmit(e)) => {
                    eprintln!(
                        "[warn] RPC submit_tx status is AMBIGUOUS after transmit for txid {txid_hex}: {e}"
                    );
                    eprintln!(
                        "[warn] Keeping pending_spent lock in {} to prevent accidental double-spend; verify node status for {txid_hex} before retrying (or run `scruple wallet clear-pending` only if confirmed absent).",
                        wallet.display()
                    );
                    return Err(format!(
                        "ambiguous broadcast result for txid {txid_hex} (pending spend lock preserved): {e}"
                    ));
                }
            };

            println!(
                "Broadcasted SQIsign transaction ({} bytes, {} in / {} out, amount {SYMBOL}{} {TICKER}, fee {SYMBOL}{} {TICKER} / {} grains, {:.2} gr/B):",
                raw.len(),
                preview.input_count,
                preview.output_count,
                format_scruples(preview.send_amount),
                format_scruples(preview.fee),
                preview.fee,
                preview.effective_fee_rate,
            );
            if remaining_fit_utxos > 0 {
                println!(
                    "  note: {remaining_fit_utxos} additional UTXO(s) remain in wallet; run `--send-max --fit-max` again after confirmation to sweep the rest."
                );
            }
            println!("{}", serde_json::to_string_pretty(&res).unwrap());
        }
        Commands::BumpFee {
            network,
            rpc,
            data_dir,
            cookie,
            wallet,
            passphrase,
            txid,
            fee_rate,
        } => {
            let rpc = resolve_client_rpc_addr(rpc, network);
            let _wallet_lock = WalletFileLock::acquire(&wallet).map_err(|e| e.to_string())?;
            if fee_rate < MIN_RELAY_FEE_PER_BYTE {
                return Err(format!(
                    "--fee-rate must be >= {MIN_RELAY_FEE_PER_BYTE} grain/byte"
                ));
            }
            let txid_norm = txid.trim().to_ascii_lowercase();
            let raw_txid_bytes =
                hex::decode(&txid_norm).map_err(|e| format!("invalid --txid hex: {e}"))?;
            let old_txid: Hash32 = raw_txid_bytes
                .try_into()
                .map_err(|_| "--txid must be 32 bytes (64 hex chars)".to_string())?;

            let rpc_cookie = resolve_rpc_cookie(cookie.as_deref(), &data_dir)?;
            let (mut w, _was_encrypted, save_pass) = load_existing_wallet(&wallet, passphrase)?;

            // Locate the original unconfirmed transaction from local wallet storage or node mempool.
            let old_raw_hex = if let Some(stored) = w.pending_tx_raw.get(&txid_norm) {
                stored.clone()
            } else {
                let info = call_rpc(
                    &rpc,
                    "get_tx",
                    serde_json::json!({ "txid": &txid_norm }),
                    Some(&rpc_cookie),
                )?;
                let status = info.get("status").and_then(|v| v.as_str()).unwrap_or("");
                if status != "mempool" {
                    return Err(format!(
                        "transaction {txid_norm} is already {status}; only unconfirmed mempool transactions can be fee-bumped"
                    ));
                }
                info.get("raw_hex")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "node get_tx response missing raw_hex".to_string())?
                    .to_string()
            };
            let old_raw = hex::decode(&old_raw_hex)
                .map_err(|e| format!("corrupt raw tx hex for {txid_norm}: {e}"))?;
            let old_tx = Transaction::from_bytes(&old_raw)
                .map_err(|e| format!("failed to decode original tx {txid_norm}: {e}"))?;
            if old_tx.txid() != old_txid {
                return Err("decoded transaction txid does not match --txid".into());
            }

            let hashes: Vec<String> = w.keys.iter().map(|k| k.addr_hash_hex.clone()).collect();
            let list = rpc_fetch_utxos_chunked(&rpc, &rpc_cookie, &hashes)?;
            let mature: Vec<(OutPoint, scruple::types::Utxo)> = list
                .into_iter()
                .filter(|u| u.mature)
                .map(|u| (u.outpoint, u.utxo))
                .collect();

            let (bump, preview) = w
                .build_fee_bump_tx(&old_tx, &mature, fee_rate, |candidate: &Hash32| {
                    rpc_is_addr_used(&rpc, &rpc_cookie, candidate)
                })
                .map_err(|e| e.to_string())?;

            let recipient_label = w
                .tx_history
                .iter()
                .find(|e| e.txid_hex == txid_norm)
                .map(|e| e.recipient_address.clone())
                .unwrap_or_else(|| "rbf-bump".to_string());

            let prev_pending = w.pending_spent.clone();
            let prev_raw = w.pending_tx_raw.clone();
            let prev_statuses = w.tx_statuses.clone();
            let prev_history_len = w.tx_history.len();

            w.record_rbf_bump(
                old_txid,
                &bump.tx,
                recipient_label,
                preview.send_amount,
                preview.fee,
            );
            w.save_with_passphrase(&wallet, pass_str(&save_pass))
                .map_err(|e| {
                    format!("failed to persist RBF fee bump to wallet before broadcast: {e}")
                })?;

            let bump_txid_hex = hex::encode(bump.tx.txid());
            let bump_raw = bump.to_bytes();
            let res = match call_rpc_classified(
                &rpc,
                "bump_tx",
                serde_json::json!({ "bump_hex": hex::encode(&bump_raw) }),
                Some(&rpc_cookie),
            ) {
                Ok(r) => r,
                Err(RpcCallError::PreTransmit(e)) | Err(RpcCallError::ServerRejected(e)) => {
                    w.pending_spent = prev_pending;
                    w.pending_tx_raw = prev_raw;
                    w.tx_statuses = prev_statuses;
                    w.tx_history.truncate(prev_history_len);
                    if let Err(save_err) = w.save_with_passphrase(&wallet, pass_str(&save_pass)) {
                        return Err(format!(
                            "RBF bump failed ({e}); additionally failed to roll back pending state in {}: {save_err}",
                            wallet.display()
                        ));
                    }
                    return Err(e);
                }
                Err(RpcCallError::AmbiguousPostTransmit(e)) => {
                    eprintln!(
                        "[warn] RPC bump_tx status is AMBIGUOUS after transmit for replacement txid {bump_txid_hex}: {e}"
                    );
                    eprintln!(
                        "[warn] Keeping pending_spent lock in {} to prevent accidental double-spend; verify node status for {bump_txid_hex} (and original {txid_norm}) before retrying.",
                        wallet.display()
                    );
                    return Err(format!(
                        "ambiguous bump_tx result for replacement txid {bump_txid_hex} (pending spend lock preserved): {e}"
                    ));
                }
            };

            let strategy = if bump.shrink_proofs.is_empty() {
                "extra-input (0 shrink proofs)"
            } else {
                "ownership-proven change shrink"
            };
            let absorbed_note = if preview.change_absorbed_as_fee > 0 {
                format!(
                    ", includes {} grains sub-dust absorbed",
                    preview.change_absorbed_as_fee
                )
            } else {
                String::new()
            };
            println!(
                "Broadcasted Ownership-Proven FSS-RBF fee bump ({strategy}, {} bytes, fee {SYMBOL}{} {TICKER} / {} grains, {:.2} gr/B{absorbed_note}):",
                bump.tx.to_bytes().len(),
                format_scruples(preview.fee),
                preview.fee,
                preview.effective_fee_rate,
            );
            println!("{}", serde_json::to_string_pretty(&res).unwrap());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_scruples_exact_decimal_no_float_rounding() {
        assert_eq!(parse_scruples("0").unwrap(), 0);
        assert_eq!(parse_scruples("0.00000001").unwrap(), 1);
        assert_eq!(parse_scruples(".5").unwrap(), 50_000_000);
        assert_eq!(parse_scruples("0.1").unwrap(), 10_000_000);
        assert_eq!(parse_scruples("0.3").unwrap(), 30_000_000);
        assert_eq!(parse_scruples("123.45678901").unwrap(), 12_345_678_901);
        assert_eq!(parse_scruples("184467440737.09551615").unwrap(), u64::MAX);

        for bad in [
            "",
            ".",
            "-0.1",
            "+1",
            "NaN",
            "inf",
            "1e5",
            "0.000000001",
            "1.2.3",
            "184467440737.09551616",
        ] {
            assert!(parse_scruples(bad).is_err(), "should reject {bad:?}");
        }
    }

    fn parse_in_sandbox(args: &[&str]) -> Commands {
        let matches = Cli::command().try_get_matches_from(args).unwrap();
        let mut cli = Cli::from_arg_matches(&matches).unwrap();
        apply_sandbox_defaults(&mut cli.command, &matches, |network| {
            scruple::paths::default_data_dir_from_env(
                network,
                "linux",
                Some("/home/u"),
                Some("/xdg"),
                None,
                None,
            )
        });
        cli.command
    }

    #[test]
    fn sandbox_defaults_follow_gui_locations() {
        match parse_in_sandbox(&["scruple", "wallet", "new"]) {
            Commands::Wallet {
                action: WalletAction::New { wallet, .. },
            } => assert_eq!(wallet, PathBuf::from("/xdg/scruple/wallets/wallet.json")),
            _ => panic!("expected wallet new"),
        }

        match parse_in_sandbox(&["scruple", "node", "--network", "testnet"]) {
            Commands::Node { data_dir, .. } => {
                assert_eq!(data_dir, PathBuf::from("/xdg/scruple/testnet"))
            }
            _ => panic!("expected node"),
        }

        match parse_in_sandbox(&["scruple", "balance", "--network", "devnet"]) {
            Commands::Balance {
                data_dir, wallet, ..
            } => {
                assert_eq!(data_dir, PathBuf::from("/xdg/scruple/devnet"));
                assert_eq!(
                    wallet,
                    PathBuf::from("/xdg/scruple/devnet/wallets/wallet.json")
                );
            }
            _ => panic!("expected balance"),
        }

        match parse_in_sandbox(&["scruple", "mine", "--continuous"]) {
            Commands::Mine {
                data_dir, wallet, ..
            } => {
                assert_eq!(data_dir, PathBuf::from("/xdg/scruple"));
                assert_eq!(
                    wallet,
                    Some(PathBuf::from("/xdg/scruple/wallets/wallet.json"))
                );
            }
            _ => panic!("expected mine"),
        }

        match parse_in_sandbox(&["scruple", "info"]) {
            Commands::Info { data_dir, .. } => assert_eq!(data_dir, PathBuf::from("/xdg/scruple")),
            _ => panic!("expected info"),
        }
    }

    #[test]
    fn sandbox_defaults_keep_explicit_paths() {
        match parse_in_sandbox(&[
            "scruple",
            "send",
            "--data-dir",
            "./data",
            "--wallet",
            "./wallet.json",
            "--to",
            "x",
        ]) {
            Commands::Send {
                data_dir, wallet, ..
            } => {
                assert_eq!(data_dir, PathBuf::from("./data"));
                assert_eq!(wallet, PathBuf::from("./wallet.json"));
            }
            _ => panic!("expected send"),
        }

        // An explicit data directory also holds the default wallet, as in `scruple-gui`.
        match parse_in_sandbox(&["scruple", "wallet", "rescan", "--data-dir", "/d"]) {
            Commands::Wallet {
                action:
                    WalletAction::Rescan {
                        data_dir, wallet, ..
                    },
            } => {
                assert_eq!(data_dir, PathBuf::from("/d"));
                assert_eq!(wallet, PathBuf::from("/d/wallets/wallet.json"));
            }
            _ => panic!("expected wallet rescan"),
        }

        match parse_in_sandbox(&[
            "scruple", "multisig", "sign", "--in", "p.json", "--wallet", "/w",
        ]) {
            Commands::Multisig {
                action: MultisigAction::Sign { wallet, .. },
            } => assert_eq!(wallet, PathBuf::from("/w")),
            _ => panic!("expected multisig sign"),
        }
    }

    #[test]
    fn mainnet_defaults_and_launch_guards() {
        let cli = Cli::try_parse_from(["scruple", "node"]).unwrap();
        match cli.command {
            Commands::Node {
                network,
                p2p,
                rpc,
                external_addr,
                no_listen,
                no_dns_seeds,
                ..
            } => {
                assert_eq!(network, Network::Mainnet);
                let params = NetworkParams::for_network(network);
                assert!(!no_listen);
                assert_eq!(resolve_p2p_addr(p2p, &params, no_listen), "0.0.0.0:18333");
                assert_eq!(resolve_rpc_addr(rpc, &params), "127.0.0.1:18332");
                assert!(external_addr.is_none());
                assert!(!no_dns_seeds);
            }
            _ => panic!("expected Node"),
        }

        // `--no-listen` opts out of public P2P listening and peer announcement.
        let cli_private = Cli::try_parse_from(["scruple", "node", "--no-listen"]).unwrap();
        match cli_private.command {
            Commands::Node {
                network,
                p2p,
                no_listen,
                ..
            } => {
                let params = NetworkParams::for_network(network);
                assert!(no_listen);
                assert_eq!(resolve_p2p_addr(p2p, &params, no_listen), "127.0.0.1:0");
            }
            _ => panic!("expected Node"),
        }

        // Testnet resolves default ports 28333 / 28332 and honors --external-addr & --no-dns-seeds.
        let cli_test = Cli::try_parse_from([
            "scruple",
            "node",
            "--network",
            "testnet",
            "--external-addr",
            "seed1.testnet.scruple.money:28333",
            "--max-inbound",
            "256",
            "--seed-mode",
            "--no-dns-seeds",
        ])
        .unwrap();
        match cli_test.command {
            Commands::Node {
                network,
                p2p,
                rpc,
                external_addr,
                no_listen,
                max_inbound,
                seed_mode,
                no_dns_seeds,
                seeds,
                ..
            } => {
                assert_eq!(network, Network::Testnet);
                let params = NetworkParams::for_network(network);
                assert!(!no_listen);
                assert!(seed_mode);
                assert_eq!(resolve_p2p_addr(p2p, &params, no_listen), "0.0.0.0:28333");
                assert_eq!(resolve_rpc_addr(rpc, &params), "127.0.0.1:28332");
                assert_eq!(
                    external_addr.as_deref(),
                    Some("seed1.testnet.scruple.money:28333")
                );
                assert_eq!(max_inbound, Some(256));
                assert!(no_dns_seeds);
                assert!(collect_dns_seeds(seeds.clone(), &params, true).is_empty());
                assert_eq!(collect_dns_seeds(seeds, &params, false).len(), 4);
            }
            _ => panic!("expected Node"),
        }

        let cli_mine = Cli::try_parse_from([
            "scruple",
            "mine",
            "--continuous",
            "--threads",
            "4",
            "--full-mem",
        ])
        .unwrap();
        match cli_mine.command {
            Commands::Mine {
                continuous,
                blocks,
                threads,
                full_mem,
                ..
            } => {
                assert!(continuous);
                assert!(blocks.is_none());
                assert_eq!(threads, 4);
                assert!(full_mem);
            }
            _ => panic!("expected Mine"),
        }

        let cli_pool = Cli::try_parse_from([
            "scruple",
            "mine",
            "--pool",
            "wss://pool.example.com/ws",
            "--address",
            "xsl1testaddr",
            "--worker",
            "office-rig",
            "--threads",
            "8",
        ])
        .unwrap();
        match cli_pool.command {
            Commands::Mine {
                pool,
                to,
                worker,
                threads,
                ..
            } => {
                assert_eq!(pool.as_deref(), Some("wss://pool.example.com/ws"));
                assert_eq!(to.as_deref(), Some("xsl1testaddr"));
                assert_eq!(worker, "office-rig");
                assert_eq!(threads, 8);
            }
            _ => panic!("expected Mine"),
        }
        assert!(Cli::try_parse_from([
            "scruple",
            "mine",
            "--pool",
            "wss://pool.example.com/ws",
            "--blocks",
            "5",
        ])
        .is_err());

        assert!(Cli::try_parse_from(["scruple", "node", "--nostr-anchor", "00"]).is_err());
        assert!(Cli::try_parse_from(["scruple", "node", "--genesis-time", "1800000000"]).is_err());
        assert!(Cli::try_parse_from(["scruple", "genesis", "--network", "mainnet"]).is_ok());
        assert!(Cli::try_parse_from(["scruple", "genesis", "--timestamp", "1800000000"]).is_err());

        assert!(check_prune(Some(0)).is_err());
        assert!(check_prune(Some(MIN_PRUNE_KEEP - 1)).is_err());
        assert!(check_prune(Some(MIN_PRUNE_KEEP)).is_ok());
        assert!(check_prune(None).is_ok());
        assert!(check_storage_flags(Some(MIN_PRUNE_KEEP), true).is_err());
        assert!(check_storage_flags(None, true).is_ok());

        let cli_tx = Cli::try_parse_from(["scruple", "node", "--txindex"]).unwrap();
        match cli_tx.command {
            Commands::Node { txindex, prune, .. } => {
                assert!(txindex);
                assert!(prune.is_none());
            }
            _ => panic!("expected Node"),
        }
    }

    #[test]
    fn idle_flags_need_continuous_or_pool_mode() {
        let idle_flags: [&[&str]; 7] = [
            &["--idle"],
            &["--idle-max-load", "50"],
            &["--idle-max-psi", "50"],
            &["--idle-max-temp", "90"],
            &["--no-idle-load"],
            &["--no-idle-psi"],
            &["--no-idle-thermal"],
        ];
        for flag in idle_flags {
            let sync: Vec<&str> = ["scruple", "mine"].iter().chain(flag).copied().collect();
            let err = Cli::try_parse_from(&sync)
                .err()
                .unwrap_or_else(|| panic!("{flag:?} accepted in synchronous RPC mode"));
            let msg = err.to_string();
            assert!(
                msg.contains("--continuous") && msg.contains("--pool"),
                "{flag:?}: {msg}"
            );
            let continuous: Vec<&str> = sync.iter().chain(&["--continuous"]).copied().collect();
            assert!(Cli::try_parse_from(&continuous).is_ok(), "{flag:?}");
            let pool: Vec<&str> = sync
                .iter()
                .chain(&["--pool", "wss://pool.example.com/ws"])
                .copied()
                .collect();
            assert!(Cli::try_parse_from(&pool).is_ok(), "{flag:?}");
        }
        assert!(Cli::try_parse_from(["scruple", "mine"]).is_ok());
    }

    #[test]
    fn multisig_and_wallet_pubkey_cli_parsing() {
        let cli_pk =
            Cli::try_parse_from(["scruple", "wallet", "pubkey", "--wallet", "w1.json"]).unwrap();
        match cli_pk.command {
            Commands::Wallet {
                action: WalletAction::Pubkey { wallet, index, .. },
            } => {
                assert_eq!(wallet, PathBuf::from("w1.json"));
                assert_eq!(index, 0);
            }
            _ => panic!("expected Wallet Pubkey"),
        }

        let pk_a = "11".repeat(83);
        let pk_b = "22".repeat(83);
        let cli_addr = Cli::try_parse_from([
            "scruple",
            "multisig",
            "address",
            "--threshold",
            "2",
            "--pubkey",
            &pk_a,
            "--pubkey",
            &pk_b,
        ])
        .unwrap();
        match cli_addr.command {
            Commands::Multisig {
                action:
                    MultisigAction::Address {
                        network,
                        threshold,
                        pubkeys,
                    },
            } => {
                assert!(network.is_none());
                assert_eq!(threshold, 2);
                assert_eq!(pubkeys.len(), 2);
            }
            _ => panic!("expected Multisig Address"),
        }

        let cli_prop = Cli::try_parse_from([
            "scruple",
            "multisig",
            "propose",
            "--threshold",
            "2",
            "--pubkey",
            &pk_a,
            "--pubkey",
            &pk_b,
            "--to",
            &format!("xsl2:{}", "aa".repeat(32)),
            "--amount",
            "0.5",
            "--out",
            "partial.json",
        ])
        .unwrap();
        match cli_prop.command {
            Commands::Multisig {
                action:
                    MultisigAction::Propose {
                        threshold,
                        pubkeys,
                        amount,
                        send_max,
                        fee_rate,
                        fee,
                        out,
                        ..
                    },
            } => {
                assert_eq!(threshold, 2);
                assert_eq!(pubkeys.len(), 2);
                assert_eq!(amount.as_deref(), Some("0.5"));
                assert!(!send_max);
                assert_eq!(fee_rate, MIN_RELAY_FEE_PER_BYTE);
                assert!(fee.is_none());
                assert_eq!(out, PathBuf::from("partial.json"));
            }
            _ => panic!("expected Multisig Propose"),
        }

        // Verify bump-fee, --network testnet RPC resolution, batch send, and wallet clear-pending.
        assert_eq!(
            resolve_client_rpc_addr(None, Some(Network::Testnet)),
            "127.0.0.1:28332"
        );
        assert_eq!(resolve_client_rpc_addr(None, None), "127.0.0.1:18332");
        let cli_bump = Cli::try_parse_from([
            "scruple",
            "bump-fee",
            "--network",
            "testnet",
            "--txid",
            &"aa".repeat(32),
            "--fee-rate",
            "5",
        ])
        .unwrap();
        match cli_bump.command {
            Commands::BumpFee {
                network,
                txid,
                fee_rate,
                ..
            } => {
                assert_eq!(network, Some(Network::Testnet));
                assert_eq!(txid, "aa".repeat(32));
                assert_eq!(fee_rate, 5);
            }
            _ => panic!("expected BumpFee"),
        }
        let cli_clear =
            Cli::try_parse_from(["scruple", "wallet", "clear-pending", "--wallet", "w1.json"])
                .unwrap();
        assert!(matches!(
            cli_clear.command,
            Commands::Wallet {
                action: WalletAction::ClearPending { .. }
            }
        ));

        let cli_sign = Cli::try_parse_from([
            "scruple",
            "multisig",
            "sign",
            "--in",
            "partial.json",
            "--wallet",
            "w1.json",
        ])
        .unwrap();
        match cli_sign.command {
            Commands::Multisig {
                action:
                    MultisigAction::Sign {
                        input, wallet, out, ..
                    },
            } => {
                assert_eq!(input, PathBuf::from("partial.json"));
                assert_eq!(wallet, PathBuf::from("w1.json"));
                assert!(out.is_none());
            }
            _ => panic!("expected Multisig Sign"),
        }

        let cli_fin = Cli::try_parse_from([
            "scruple",
            "multisig",
            "finalize",
            "--in",
            "partial.json",
            "--broadcast",
        ])
        .unwrap();
        match cli_fin.command {
            Commands::Multisig {
                action:
                    MultisigAction::Finalize {
                        input, broadcast, ..
                    },
            } => {
                assert_eq!(input, PathBuf::from("partial.json"));
                assert!(broadcast);
            }
            _ => panic!("expected Multisig Finalize"),
        }

        let cli_prop_excl = Cli::try_parse_from([
            "scruple",
            "multisig",
            "propose",
            "--threshold",
            "2",
            "--pubkey",
            &pk_a,
            "--pubkey",
            &pk_b,
            "--to",
            &format!("xsl2:{}", "aa".repeat(32)),
            "--amount",
            "0.5",
            "--out",
            "partial.json",
            "--exclude",
            "1:0:0",
            "--exclude",
            "5:2:1",
            "--ignore-pending",
        ])
        .unwrap();
        match cli_prop_excl.command {
            Commands::Multisig {
                action:
                    MultisigAction::Propose {
                        exclude,
                        ignore_pending,
                        ..
                    },
            } => {
                assert_eq!(exclude, vec!["1:0:0".to_string(), "5:2:1".to_string()]);
                assert!(ignore_pending);
            }
            _ => panic!("expected Multisig Propose"),
        }
    }

    #[test]
    fn parse_outpoint_and_pending_multisig_store_reconciles_per_vault() {
        assert_eq!(
            parse_outpoint_arg("12:3:1").unwrap(),
            OutPoint {
                height: 12,
                tx_index: 3,
                out_index: 1,
            }
        );
        for bad in ["", "1:0", "1:0:0:0", "a:0:0", "1:-1:0", "1:0:999999999999"] {
            assert!(parse_outpoint_arg(bad).is_err(), "should reject {bad:?}");
        }

        let dir = std::env::temp_dir().join(format!(
            "scruple_cli_pending_ms_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();

        let op1 = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        };
        let op2 = OutPoint {
            height: 2,
            tx_index: 0,
            out_index: 0,
        };
        let op_other = OutPoint {
            height: 3,
            tx_index: 0,
            out_index: 0,
        };

        let mut store = PendingMultisigStore::load(&dir).unwrap();
        assert!(store.by_vault.is_empty());
        store.record_outpoints("vault_a", &[op2, op1, op1]);
        store.record_outpoints("vault_b", &[op_other]);
        store.save(&dir).unwrap();

        let mut reloaded = PendingMultisigStore::load(&dir).unwrap();
        assert_eq!(
            reloaded.pending_for_vault("vault_a"),
            HashSet::from([op1, op2])
        );
        assert_eq!(
            reloaded.pending_for_vault("vault_b"),
            HashSet::from([op_other])
        );

        // Reconciling vault_a when op1 is spent on-chain clears op1 while keeping op2 AND
        // leaving vault_b untouched.
        assert!(reloaded.reconcile_vault("vault_a", &HashSet::from([op2])));
        assert_eq!(reloaded.pending_for_vault("vault_a"), HashSet::from([op2]));
        assert_eq!(
            reloaded.pending_for_vault("vault_b"),
            HashSet::from([op_other])
        );

        // Reconciling vault_a when op2 is also spent clears vault_a completely.
        assert!(reloaded.reconcile_vault("vault_a", &HashSet::new()));
        assert!(reloaded.pending_for_vault("vault_a").is_empty());
        assert!(!reloaded.by_vault.contains_key("vault_a"));
        assert_eq!(
            reloaded.pending_for_vault("vault_b"),
            HashSet::from([op_other])
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_byoe_and_coin_control_send_flag_parsing() {
        // wallet new BYOE flags
        let cli_dice = Cli::try_parse_from([
            "scruple",
            "wallet",
            "new",
            "--wallet",
            "byoe.json",
            "--entropy-dice",
            "123456",
        ])
        .unwrap();
        match cli_dice.command {
            Commands::Wallet {
                action:
                    WalletAction::New {
                        entropy_dice,
                        entropy_coins,
                        entropy_hex,
                        entropy_text,
                        no_mix_os_rng,
                        ..
                    },
            } => {
                assert_eq!(entropy_dice.as_deref(), Some("123456"));
                assert!(entropy_coins.is_none());
                assert!(entropy_hex.is_none());
                assert!(entropy_text.is_none());
                assert!(!no_mix_os_rng);
            }
            _ => panic!("expected Wallet New"),
        }

        let cli_hex = Cli::try_parse_from([
            "scruple",
            "wallet",
            "new",
            "--entropy-hex",
            &"aa".repeat(32),
            "--no-mix-os-rng",
        ])
        .unwrap();
        match cli_hex.command {
            Commands::Wallet {
                action:
                    WalletAction::New {
                        entropy_hex,
                        no_mix_os_rng,
                        ..
                    },
            } => {
                assert_eq!(entropy_hex.as_deref(), Some("aa".repeat(32).as_str()));
                assert!(no_mix_os_rng);
            }
            _ => panic!("expected Wallet New"),
        }

        // send with --fee-rate, --send-max, repeatable --coin, optional --fee override
        let recip = format!("xsl1:{}", "11".repeat(32));
        let cli_send = Cli::try_parse_from([
            "scruple",
            "send",
            "--to",
            &recip,
            "--send-max",
            "--fee-rate",
            "5",
            "--coin",
            "1:0:0",
            "--coin",
            "2:1:0",
        ])
        .unwrap();
        match cli_send.command {
            Commands::Send {
                amount,
                send_max,
                fee_rate,
                fee,
                coins,
                ..
            } => {
                assert!(amount.is_none());
                assert!(send_max);
                assert_eq!(fee_rate, 5);
                assert!(fee.is_none());
                assert_eq!(coins, vec!["1:0:0".to_string(), "2:1:0".to_string()]);
            }
            _ => panic!("expected Send"),
        }

        // Backward-compatible send with --amount and explicit --fee override
        let cli_legacy_send = Cli::try_parse_from([
            "scruple", "send", "--to", &recip, "--amount", "0.4", "--fee", "0.001",
        ])
        .unwrap();
        match cli_legacy_send.command {
            Commands::Send {
                amount,
                send_max,
                fee_rate,
                fee,
                coins,
                ..
            } => {
                assert_eq!(amount.as_deref(), Some("0.4"));
                assert!(!send_max);
                assert_eq!(fee_rate, 1);
                assert_eq!(fee.as_deref(), Some("0.001"));
                assert!(coins.is_empty());
            }
            _ => panic!("expected Send"),
        }
    }

    #[test]
    fn cli_mining_address_reuses_unused_and_rotates_on_found_block() {
        let (mut w, _) = Wallet::create_new();
        let addr0 = w.keys[0].address.clone();
        let hash0 = w.keys[0].addr_hash().unwrap();

        // No block found yet: repeated resolves reuse addr0 without deriving extra keys.
        let mut used: HashSet<Hash32> = HashSet::new();
        let (first, derived1) =
            resolve_unused_mining_address(&mut w, |h| used.contains(h)).unwrap();
        assert_eq!(first, addr0);
        assert!(!derived1);
        let (again, derived2) =
            resolve_unused_mining_address(&mut w, |h| used.contains(h)).unwrap();
        assert_eq!(again, addr0);
        assert!(!derived2);
        assert_eq!(w.keys.len(), 1);

        // Block #1 found to addr0 -> labels addr0 & 1:0:0, rotates to fresh even index 2.
        used.insert(hash0);
        let addr2 =
            rotate_mining_address_after_block(&mut w, &addr0, 1, |h| used.contains(h)).unwrap();
        assert_ne!(addr2, addr0);
        assert_eq!(w.get_label(&addr0), Some("Mined block #1"));
        assert_eq!(w.get_label("1:0:0"), Some("Mined block #1"));
        let key2_hash = {
            let key2 = w.keys.iter().find(|k| k.address == addr2).unwrap();
            assert_eq!(key2.index, Some(2));
            assert!(!key2.is_change());
            key2.addr_hash().unwrap()
        };

        // Restart before finding block #2 -> reuses addr2 without burning it.
        let (reused2, derived3) =
            resolve_unused_mining_address(&mut w, |h| used.contains(h)).unwrap();
        assert_eq!(reused2, addr2);
        assert!(!derived3);

        // Block #2 found to addr2 -> rotates to fresh even index 4.
        used.insert(key2_hash);
        let addr4 =
            rotate_mining_address_after_block(&mut w, &addr2, 2, |h| used.contains(h)).unwrap();
        assert_ne!(addr4, addr2);
        assert_ne!(addr4, addr0);
        assert_eq!(w.get_label(&addr2), Some("Mined block #2"));
        let key4 = w.keys.iter().find(|k| k.address == addr4).unwrap();
        assert_eq!(key4.index, Some(4));
    }

    #[test]
    fn rpc_is_addr_used_detects_spent_history_and_mempool_outputs() {
        let dir = std::env::temp_dir().join(format!(
            "scruple_cli_rpc_used_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();

        let params = NetworkParams::for_network(Network::Devnet);
        let mut chain = ChainState::new_in_memory(params);
        let mut pow = RandomXEngine::new();

        let (mut miner, _) = Wallet::create_new();
        let addr0_hash = miner.keys[0].addr_hash().unwrap();
        let addr2_hash = miner
            .try_next_receive_address()
            .unwrap()
            .addr_hash()
            .unwrap();
        let addr4_hash = miner
            .try_next_receive_address()
            .unwrap()
            .addr_hash()
            .unwrap();
        let (bob, _) = Wallet::create_new();
        let bob_hash = bob.keys[0].addr_hash().unwrap();

        // Mine block 1 to addr0, blocks 2-3 to bob so block 1 matures on devnet (maturity=2).
        chain.mine_one_block(addr0_hash, &mut pow).unwrap();
        chain.mine_one_block(bob_hash, &mut pow).unwrap();
        chain.mine_one_block(bob_hash, &mut pow).unwrap();

        // Spend addr0's entire UTXO to bob (confirm in block 4) so addr0 now has 0 live UTXOs!
        let utxos0 = chain.utxos_for_addresses(&[addr0_hash]);
        let spend_all = miner
            .build_and_sign_tx(&utxos0, bob_hash, 99_900_000, 100_000)
            .unwrap();
        chain.add_to_mempool(spend_all).unwrap();
        chain.mine_one_block(bob_hash, &mut pow).unwrap();
        assert!(chain.utxos_for_addresses(&[addr0_hash]).is_empty());

        // Also send an UNCONFIRMED mempool payment to addr2 (0 live UTXOs, only in mempool).
        let bob_utxos = chain.utxos_for_addresses(&[bob_hash]);
        let mature_bob: Vec<_> = bob_utxos
            .into_iter()
            .filter(|(op, _)| op.height == 2)
            .collect();
        let mut bob_mut = bob;
        let mp_tx = bob_mut
            .build_and_sign_tx(&mature_bob, addr2_hash, 50_000_000, 100_000)
            .unwrap();
        chain.add_to_mempool(mp_tx).unwrap();

        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let (rpc_sock, cookie) =
            scruple::rpc::start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
        let rpc_addr = rpc_sock.to_string();

        // addr0 was spent (0 UTXOs) -> MUST still be detected as used via address_history!
        assert!(rpc_is_addr_used(&rpc_addr, &cookie, &addr0_hash));
        // addr2 has an unconfirmed mempool output -> MUST be detected as used!
        assert!(rpc_is_addr_used(&rpc_addr, &cookie, &addr2_hash));
        // addr4 has never been used -> MUST return false!
        assert!(!rpc_is_addr_used(&rpc_addr, &cookie, &addr4_hash));

        // Resolving mining address skips both spent addr0 and mempool-used addr2, returning addr4!
        let (picked, derived) =
            resolve_unused_mining_address(&mut miner, |h| rpc_is_addr_used(&rpc_addr, &cookie, h))
                .unwrap();
        assert!(!derived);
        assert_eq!(
            picked,
            miner
                .keys
                .iter()
                .find(|k| k.index == Some(4))
                .unwrap()
                .address
        );

        ctx.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rpc_token_cli_flag_and_auth_resolution() {
        let cli_default = Cli::try_parse_from(["scruple", "node"]).unwrap();
        match cli_default.command {
            Commands::Node { rpc_token, .. } => assert!(rpc_token.is_none()),
            _ => panic!("expected Node"),
        }

        let cli_tok =
            Cli::try_parse_from(["scruple", "node", "--rpc-token", "./lan.token"]).unwrap();
        match cli_tok.command {
            Commands::Node { rpc_token, .. } => {
                assert_eq!(rpc_token.as_deref(), Some("./lan.token"));
            }
            _ => panic!("expected Node"),
        }

        let dir = std::env::temp_dir().join(format!(
            "scruple_cli_auth_res_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let default_cookie_path = dir.join(RPC_COOKIE_FILENAME);
        let custom_cookie_path = dir.join("shared.token");
        let default_tok = "1".repeat(64);
        let custom_tok = "2".repeat(64);
        let env_tok = "3".repeat(64);
        scruple::rpc::write_rpc_cookie_file(&default_cookie_path, &default_tok).unwrap();
        scruple::rpc::write_rpc_cookie_file(&custom_cookie_path, &custom_tok).unwrap();

        // 1. Explicit --cookie file path takes precedence over env and records cookie_path.
        let a1 = resolve_rpc_client_auth(
            Some(custom_cookie_path.to_str().unwrap()),
            Some(&env_tok),
            &dir,
        )
        .unwrap();
        assert_eq!(a1.token, custom_tok);
        assert_eq!(
            a1.cookie_path.as_deref(),
            Some(custom_cookie_path.as_path())
        );

        // 2. Explicit --cookie literal token takes precedence over env with cookie_path = None.
        let a2 = resolve_rpc_client_auth(Some(&custom_tok), Some(&env_tok), &dir).unwrap();
        assert_eq!(a2.token, custom_tok);
        assert!(a2.cookie_path.is_none());

        // 3. Mistyped missing --cookie file path fails loudly.
        assert!(resolve_rpc_client_auth(Some("./does-not-exist.cookie"), None, &dir).is_err());

        // 4. Env var literal token works without needing <data-dir>/.cookie.
        let missing_dir = dir.join("no-local-node-data");
        let a4 = resolve_rpc_client_auth(None, Some(&env_tok), &missing_dir).unwrap();
        assert_eq!(a4.token, env_tok);
        assert!(a4.cookie_path.is_none());

        // 5. Env var file path records cookie_path for reload.
        let a5 = resolve_rpc_client_auth(
            None,
            Some(custom_cookie_path.to_str().unwrap()),
            &missing_dir,
        )
        .unwrap();
        assert_eq!(a5.token, custom_tok);
        assert_eq!(
            a5.cookie_path.as_deref(),
            Some(custom_cookie_path.as_path())
        );

        // 6. Fallback to <data-dir>/.cookie records cookie_path for auto-reload on node restart.
        let a6 = resolve_rpc_client_auth(None, None, &dir).unwrap();
        assert_eq!(a6.token, default_tok);
        assert_eq!(
            a6.cookie_path.as_deref(),
            Some(default_cookie_path.as_path())
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sec05_multisig_show_sign_finalize_cli_flags_and_confirmation() {
        let cli_show = Cli::try_parse_from([
            "scruple",
            "multisig",
            "show",
            "--in",
            "partial.json",
            "--network",
            "testnet",
        ])
        .unwrap();
        match cli_show.command {
            Commands::Multisig {
                action:
                    MultisigAction::Show {
                        input,
                        network,
                        wallet,
                        ..
                    },
            } => {
                assert_eq!(input, PathBuf::from("partial.json"));
                assert_eq!(network, Network::Testnet);
                assert!(wallet.is_none());
            }
            _ => panic!("expected Multisig Show"),
        }

        let cli_sign_yes = Cli::try_parse_from([
            "scruple",
            "multisig",
            "sign",
            "--in",
            "partial.json",
            "--wallet",
            "w1.json",
            "--network",
            "devnet",
            "--yes",
        ])
        .unwrap();
        match cli_sign_yes.command {
            Commands::Multisig {
                action:
                    MultisigAction::Sign {
                        network,
                        input,
                        yes,
                        ..
                    },
            } => {
                assert_eq!(network, Network::Devnet);
                assert_eq!(input, PathBuf::from("partial.json"));
                assert!(yes);
            }
            _ => panic!("expected Multisig Sign"),
        }

        let cli_fin_yes = Cli::try_parse_from([
            "scruple",
            "multisig",
            "finalize",
            "--in",
            "partial.json",
            "--broadcast",
            "--wallet",
            "vault.json",
            "--yes",
        ])
        .unwrap();
        match cli_fin_yes.command {
            Commands::Multisig {
                action:
                    MultisigAction::Finalize {
                        broadcast,
                        wallet,
                        yes,
                        ..
                    },
            } => {
                assert!(broadcast);
                assert_eq!(wallet, Some(PathBuf::from("vault.json")));
                assert!(yes);
            }
            _ => panic!("expected Multisig Finalize"),
        }

        // Confirmation logic tests:
        let mut out = Vec::new();
        // 1. Non-interactive without --yes fails even if stdin has "yes\n".
        let mut r_yes = std::io::Cursor::new(b"yes\n");
        let err = confirm_interactive_yes("sign", false, false, &mut r_yes, &mut out).unwrap_err();
        assert!(
            err.contains("non-interactive") && err.contains("--yes"),
            "{err}"
        );

        // 2. Non-interactive with --yes succeeds immediately.
        let mut r_empty = std::io::Cursor::new(b"");
        confirm_interactive_yes("sign", true, false, &mut r_empty, &mut out).unwrap();

        // 3. Interactive TTY with exact "yes" succeeds.
        let mut r_tty_yes = std::io::Cursor::new(b"yes\n");
        confirm_interactive_yes("sign", false, true, &mut r_tty_yes, &mut out).unwrap();
        assert!(String::from_utf8_lossy(&out).contains("Type 'yes'"));

        // 4. Interactive TTY with "y", "no", or EOF is rejected.
        for bad in [&b"y\n"[..], &b"no\n"[..], &b""[..]] {
            let mut r_bad = std::io::Cursor::new(bad);
            assert!(confirm_interactive_yes("sign", false, true, &mut r_bad, &mut out).is_err());
        }
    }

    #[test]
    fn ecash_cli_all_subcommands_and_sandbox_defaults() {
        use cli_ecash::{CliMeltSpeed, DepositAction, EcashAction, MintAction, WithdrawAction};

        // `spending` alias + `status` alias + global flags before or after subcommand.
        let c1 = Cli::try_parse_from([
            "scruple",
            "spending",
            "--network",
            "testnet",
            "--json",
            "status",
            "--with-saving",
        ])
        .unwrap();
        match c1.command {
            Commands::Ecash {
                common,
                action: EcashAction::Balance { with_saving, .. },
            } => {
                assert_eq!(common.network, Network::Testnet);
                assert!(common.json);
                assert!(with_saving);
            }
            _ => panic!("expected Ecash Balance"),
        }

        // Mints subcommands.
        for args in [
            vec!["scruple", "ecash", "mints", "list", "--network", "testnet"],
            vec![
                "scruple",
                "ecash",
                "mints",
                "join",
                "https://testmint.scruple.money",
                "--cap",
                "50",
                "--restore",
            ],
            vec!["scruple", "ecash", "mints", "leave", "testmint", "--force"],
            vec!["scruple", "ecash", "mints", "info", "testmint"],
            vec!["scruple", "ecash", "mints", "select", "testmint"],
            vec!["scruple", "ecash", "mints", "set-cap", "testmint", "250"],
            vec!["scruple", "ecash", "mints", "sync"],
            vec!["scruple", "ecash", "mints", "sync", "testmint"],
            vec![
                "scruple",
                "ecash",
                "mints",
                "restore",
                "testmint",
                "--gap-limit",
                "120",
            ],
            vec!["scruple", "ecash", "mints", "upgrade", "testmint"],
            vec!["scruple", "ecash", "mints", "consolidate", "testmint"],
        ] {
            let parsed = Cli::try_parse_from(&args)
                .unwrap_or_else(|e| panic!("failed to parse {args:?}: {e}"));
            assert!(matches!(
                parsed.command,
                Commands::Ecash {
                    action: EcashAction::Mints { .. },
                    ..
                }
            ));
        }

        // Verify mint join args detail.
        match Cli::try_parse_from([
            "scruple",
            "ecash",
            "mints",
            "join",
            "https://g1.example",
            "https://g2.example",
            "--cap",
            "25.5",
            "--restore",
        ])
        .unwrap()
        .command
        {
            Commands::Ecash {
                action:
                    EcashAction::Mints {
                        action: MintAction::Join { urls, cap, restore },
                    },
                ..
            } => {
                assert_eq!(urls.len(), 2);
                assert_eq!(cap.as_deref(), Some("25.5"));
                assert!(restore);
            }
            _ => panic!("expected MintAction::Join"),
        }

        // Send, receive, decode, pending, reclaim, history, recover.
        for args in [
            vec![
                "scruple", "ecash", "send", "max", "--mint", "testmint", "--memo", "coffee",
            ],
            vec!["scruple", "ecash", "receive", "scashA123", "--auto-join"],
            vec!["scruple", "ecash", "decode", "scashA123"],
            vec!["scruple", "ecash", "pending", "--all"],
            vec!["scruple", "ecash", "reclaim", "out_123"],
            vec![
                "scruple", "ecash", "history", "--mint", "testmint", "--limit", "25",
            ],
            vec!["scruple", "ecash", "recover"],
        ] {
            assert!(
                Cli::try_parse_from(&args).is_ok(),
                "failed to parse {args:?}"
            );
        }

        // Deposit both subcommand and direct forms.
        match Cli::try_parse_from([
            "scruple",
            "ecash",
            "--network",
            "testnet",
            "deposit",
            "create",
            "1.5",
            "--pay",
            "--wait",
            "--fee-rate",
            "2",
        ])
        .unwrap()
        .command
        {
            Commands::Ecash {
                action:
                    EcashAction::Deposit {
                        sub: Some(DepositAction::Create { amount, opts }),
                        ..
                    },
                ..
            } => {
                assert_eq!(amount, "1.5");
                assert!(opts.pay);
                assert!(opts.wait);
                assert_eq!(opts.fee_rate, 2);
            }
            _ => panic!("expected DepositAction::Create"),
        }

        match Cli::try_parse_from([
            "scruple",
            "ecash",
            "deposit",
            "2.0",
            "--pay",
            "--network",
            "testnet",
        ])
        .unwrap()
        .command
        {
            Commands::Ecash {
                common,
                action:
                    EcashAction::Deposit {
                        sub: None,
                        amount,
                        opts,
                    },
            } => {
                assert_eq!(common.network, Network::Testnet);
                assert_eq!(amount.as_deref(), Some("2.0"));
                assert!(opts.pay);
            }
            _ => panic!("expected direct Deposit"),
        }

        match Cli::try_parse_from([
            "scruple",
            "ecash",
            "deposit",
            "status",
            "q_abc",
            "--network",
            "testnet",
        ])
        .unwrap()
        .command
        {
            Commands::Ecash {
                action:
                    EcashAction::Deposit {
                        sub: Some(DepositAction::Status { quote_id, .. }),
                        ..
                    },
                ..
            } => assert_eq!(quote_id, "q_abc"),
            _ => panic!("expected DepositAction::Status"),
        }

        match Cli::try_parse_from(["scruple", "ecash", "deposit", "claim", "q_abc"])
            .unwrap()
            .command
        {
            Commands::Ecash {
                action:
                    EcashAction::Deposit {
                        sub: Some(DepositAction::Claim { quote_id, .. }),
                        ..
                    },
                ..
            } => assert_eq!(quote_id, "q_abc"),
            _ => panic!("expected DepositAction::Claim"),
        }

        // Withdraw direct & status forms.
        match Cli::try_parse_from([
            "scruple",
            "ecash",
            "withdraw",
            "max",
            "--speed",
            "immediate",
            "--wait",
            "--network",
            "testnet",
        ])
        .unwrap()
        .command
        {
            Commands::Ecash {
                action:
                    EcashAction::Withdraw {
                        sub: None,
                        amount,
                        speed,
                        wait,
                        ..
                    },
                ..
            } => {
                assert_eq!(amount.as_deref(), Some("max"));
                assert_eq!(speed, CliMeltSpeed::Immediate);
                assert!(wait);
            }
            _ => panic!("expected direct Withdraw"),
        }

        match Cli::try_parse_from([
            "scruple",
            "ecash",
            "withdraw",
            "status",
            "m_123",
            "--network",
            "testnet",
        ])
        .unwrap()
        .command
        {
            Commands::Ecash {
                action:
                    EcashAction::Withdraw {
                        sub: Some(WithdrawAction::Status { quote_id, .. }),
                        ..
                    },
                ..
            } => assert_eq!(quote_id, "m_123"),
            _ => panic!("expected WithdrawAction::Status"),
        }

        // Flatpak sandbox defaults: omitted wallet/data-dir redirect to GUI testnet dir;
        // explicit `--wallet` / `--data-dir` (before OR after subcommand) are preserved.
        match parse_in_sandbox(&["scruple", "ecash", "--network", "testnet", "balance"]) {
            Commands::Ecash { common, .. } => {
                assert_eq!(common.data_dir, PathBuf::from("/xdg/scruple/testnet"));
                assert_eq!(
                    common.wallet,
                    PathBuf::from("/xdg/scruple/testnet/wallets/wallet.json")
                );
            }
            _ => panic!("expected Ecash"),
        }
        match parse_in_sandbox(&[
            "scruple",
            "ecash",
            "--network",
            "testnet",
            "--wallet",
            "/custom/w.json",
            "--data-dir",
            "/custom/data",
            "mints",
            "list",
        ]) {
            Commands::Ecash { common, .. } => {
                assert_eq!(common.wallet, PathBuf::from("/custom/w.json"));
                assert_eq!(common.data_dir, PathBuf::from("/custom/data"));
            }
            _ => panic!("expected Ecash"),
        }
        match parse_in_sandbox(&[
            "scruple",
            "ecash",
            "mints",
            "list",
            "--network",
            "testnet",
            "--wallet",
            "/after/w.json",
        ]) {
            Commands::Ecash { common, .. } => {
                assert_eq!(common.wallet, PathBuf::from("/after/w.json"));
                assert_eq!(common.data_dir, PathBuf::from("/xdg/scruple/testnet"));
            }
            _ => panic!("expected Ecash"),
        }
    }

    #[test]
    fn cli_sip0003_subseed_flags_and_sandbox_defaults() {
        match parse_in_sandbox(&["scruple", "wallet", "derive-subseed", "--index", "1"]) {
            Commands::Wallet {
                action: WalletAction::DeriveSubseed { wallet, index, .. },
            } => {
                assert_eq!(wallet, PathBuf::from("/xdg/scruple/wallets/wallet.json"));
                assert_eq!(index, 1);
            }
            _ => panic!("expected DeriveSubseed"),
        }

        // Alias `derive-sub-seed` works too.
        match Cli::try_parse_from([
            "scruple",
            "wallet",
            "derive-sub-seed",
            "--wallet",
            "/tmp/p.json",
            "--index",
            "4",
        ])
        .unwrap()
        .command
        {
            Commands::Wallet {
                action: WalletAction::DeriveSubseed { wallet, index, .. },
            } => {
                assert_eq!(wallet, PathBuf::from("/tmp/p.json"));
                assert_eq!(index, 4);
            }
            _ => panic!("expected DeriveSubseed"),
        }

        // Omitting `--index` on `derive-subseed` MUST be rejected (never default to 0).
        assert!(Cli::try_parse_from(["scruple", "wallet", "derive-subseed"]).is_err());

        match parse_in_sandbox(&["scruple", "wallet", "import-subseed", "--encrypt"]) {
            Commands::Wallet {
                action:
                    WalletAction::ImportSubseed {
                        subseed,
                        wallet,
                        encrypt,
                        gap_limit,
                        ..
                    },
            } => {
                assert!(subseed.is_none());
                assert_eq!(wallet, PathBuf::from("/xdg/scruple/wallets/wallet.json"));
                assert!(encrypt);
                assert_eq!(gap_limit, 1);
            }
            _ => panic!("expected ImportSubseed"),
        }

        // Aliases `from-subseed` and `from-sub-seed` work cleanly.
        for alias in ["from-subseed", "from-sub-seed"] {
            match Cli::try_parse_from([
                "scruple",
                "wallet",
                alias,
                "--wallet",
                "agent.json",
                "--subseed",
                "-",
                "--gap-limit",
                "5",
            ])
            .unwrap()
            .command
            {
                Commands::Wallet {
                    action:
                        WalletAction::ImportSubseed {
                            subseed,
                            wallet,
                            gap_limit,
                            ..
                        },
                } => {
                    assert_eq!(subseed.as_deref(), Some("-"));
                    assert_eq!(wallet, PathBuf::from("agent.json"));
                    assert_eq!(gap_limit, 5);
                }
                _ => panic!("expected ImportSubseed for alias {alias}"),
            }
        }
    }
}

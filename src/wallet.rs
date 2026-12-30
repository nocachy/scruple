use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::{Algorithm, Argon2, Params, Version};
use bip39::{Language, Mnemonic};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sqisign_rs::{Level1, SigningKey};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::codec::Encoder;
use crate::crypto::{
    address_hash_from_pubkey, decode_sub_seed_token, derive_child_seed, derive_multisig_keypair,
    derive_multisig_pubkey, derive_multisig_pubkey_pool_with_progress, derive_sub_seed,
    encode_sub_seed_token, format_address, format_address_bech32m, generate_keypair,
    generate_keypair_from_seed, multisig_address_hash, sign_message, validate_public_key_curve,
    verify_signature, Hash32, PK_LEN, SIG_LEN,
};
use crate::multisig_qr::{
    base64url_decode_strict, base64url_encode, network_to_wire, sanitize_label,
    vault_security_code, CosignerRole, FinalVaultPayload, MultisigQrError, VaultCosignerEntry,
};
use crate::params::{
    is_supported_addr_version, Network, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1,
    DUST_FLOOR, GRAINS_PER_SCRUPLE, MAX_MULTISIG_KEYS, MAX_STANDARD_TX_OUTPUTS, MAX_TX_IO,
    MAX_TX_SIZE, MIN_RELAY_FEE_PER_BYTE, SYMBOL, TICKER,
};
use crate::types::{
    rbf_shrink_sighash, OutPoint, Output, RbfShrinkProof, Transaction, TxAuth, TxBump, Utxo,
    MIN_TX_AUTH_BYTES,
};

/// On-disk wallet envelope format version.
pub const WALLET_FORMAT_VERSION: u32 = 1;

type CoinControlPlan = (
    Vec<OutPoint>,
    Vec<Utxo>,
    BTreeMap<Hash32, KeyRecord>,
    TxBuildPreview,
);

/// Result of [`Wallet::select_max_fitting_coins`]:
/// `(selected_utxos, preview, remaining_skipped_utxos)`.
pub type MaxFittingCoinsResult = (Vec<(OutPoint, Utxo)>, TxBuildPreview, usize);
/// `(formatted_address, valid_distinct_signature_count, required_threshold)` for a spent input address.
pub type SignatureProgressEntry = (String, usize, usize);
/// Single-pass signature progress paired with the set of valid signer lowercase hex public keys.
pub type SignatureProgressWithSigners = (Vec<SignatureProgressEntry>, HashSet<String>);
type DetailedSignatureProgress = (Vec<(u8, Hash32, usize, usize)>, HashSet<String>);
/// Default BIP-44-style HD address gap limit for recovery & UTXO rescan.
pub const DEFAULT_GAP_LIMIT: u32 = 20;
/// Default pre-derived address pool size for rotating multisig vaults
/// (250 receive addresses at even indices + 250 change addresses at odd indices).
pub const DEFAULT_VAULT_POOL_SIZE: u32 = 500;
/// Default total pre-derived public keys for an offline Paper Backup cosigner
/// (`0..500` active + `500..2500` reserve so future `+500` extensions don't require the paper backup).
pub const DEFAULT_BACKUP_RESERVE_TOTAL: u32 = 2_500;
/// Maximum accepted address pool size for a single multisig vault (guards against OOM/DoS).
pub const MAX_VAULT_POOL_SIZE: u32 = 20_000;
/// Default gap limit (per receive/change chain) when scanning a multisig vault on-chain.
pub const DEFAULT_VAULT_GAP_LIMIT: u32 = 20;
/// Format identifier for exportable zero-secret `.scruple-vault.json` public vault backups.
pub const VAULT_BACKUP_FORMAT_V1: &str = "scruple-vault-config-v1";
/// Maximum number of already-used HD addresses skipped in a single `try_next_unused_*` call
/// to prevent an adversarial or buggy predicate from looping unboundedly.
pub const MAX_UNUSED_SKIP: u32 = 1000;
/// Maximum accepted byte size of a `PartialTx` JSON file loaded from disk (4 MiB).
pub const MAX_PARTIAL_TX_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Hard upper bound on candidate signatures permitted inside a single `PartialTx`.
pub const MAX_PARTIAL_TX_SIGNATURES: usize = 512;
/// Absolute fee threshold above which multisig inspection emits a loud high-fee warning (0.01 XSL).
pub const HIGH_FEE_WARNING_GRAINS: u64 = GRAINS_PER_SCRUPLE / 100;
/// Percentage-of-spend fee threshold above which multisig inspection emits a loud high-fee warning.
pub const HIGH_FEE_WARNING_PCT: u64 = 5;

/// Minimum fair 6-sided dice rolls required for pure Bring-Your-Own-Entropy (BYOE) 256-bit seeds
/// (`99 * log2(6) ≈ 255.91 bits`).
pub const MIN_DICE_ROLLS_PURE: usize = 99;
/// Minimum fair coin flips required for pure Bring-Your-Own-Entropy (BYOE) 256-bit seeds
/// (`256 * 1.0 = 256.0 bits`).
pub const MIN_COIN_FLIPS_PURE: usize = 256;

/// Validate a string of 6-sided dice rolls (`'1'..='6'`, ignoring whitespace) and return
/// `(valid_roll_count, estimated_entropy_bits)`.
pub fn estimate_dice_entropy_bits(rolls: &str) -> Result<(usize, f64), WalletError> {
    let mut count = 0usize;
    for ch in rolls.chars() {
        if ch.is_whitespace() {
            continue;
        }
        if matches!(ch, '1'..='6') {
            count += 1;
        } else {
            return Err(WalletError::Msg(format!(
                "invalid dice roll character {ch:?}: expected digits '1'..'6' (whitespace ignored)"
            )));
        }
    }
    Ok((count, (count as f64) * 6.0_f64.log2()))
}

/// Validate a string of coin flips (`'0' | '1' | 'H' | 'T' | 'h' | 't'`, ignoring whitespace)
/// and return `(valid_flip_count, estimated_entropy_bits)`.
pub fn estimate_coin_entropy_bits(flips: &str) -> Result<(usize, f64), WalletError> {
    let mut count = 0usize;
    for ch in flips.chars() {
        if ch.is_whitespace() {
            continue;
        }
        if matches!(ch, '0' | '1' | 'H' | 'T' | 'h' | 't') {
            count += 1;
        } else {
            return Err(WalletError::Msg(format!(
                "invalid coin flip character {ch:?}: expected '0', '1', 'H', 'T', 'h', or 't' (whitespace ignored)"
            )));
        }
    }
    Ok((count, count as f64))
}

/// Derive 32 bytes (256 bits) of BIP-39 seed entropy from 6-sided dice rolls (`'1'..='6'`,
/// whitespace ignored).
///
/// - When `mix_os_rng` is `false` (pure BYOE): requires at least [`MIN_DICE_ROLLS_PURE`] (`99`)
///   rolls and computes deterministic `BLAKE3("scruple-byoe-dice-v1" || normalized_digits)`.
/// - When `mix_os_rng` is `true` (defense-in-depth default): requires at least 1 valid roll and
///   mixes 32 bytes from `OsRng` into the domain-separated BLAKE3 digest.
pub fn entropy_from_dice_rolls(rolls: &str, mix_os_rng: bool) -> Result<[u8; 32], WalletError> {
    let mut normalized = Zeroizing::new(Vec::with_capacity(rolls.len()));
    for ch in rolls.chars() {
        if ch.is_whitespace() {
            continue;
        }
        if matches!(ch, '1'..='6') {
            normalized.push(ch as u8);
        } else {
            return Err(WalletError::Msg(format!(
                "invalid dice roll character {ch:?}: expected digits '1'..'6' (whitespace ignored)"
            )));
        }
    }
    if normalized.is_empty() {
        return Err(WalletError::Msg(
            "dice entropy input cannot be empty".into(),
        ));
    }
    if !mix_os_rng && normalized.len() < MIN_DICE_ROLLS_PURE {
        let bits = (normalized.len() as f64) * 6.0_f64.log2();
        return Err(WalletError::Msg(format!(
            "pure dice entropy requires at least {MIN_DICE_ROLLS_PURE} rolls (~256 bits), got {} ({bits:.1} bits)",
            normalized.len()
        )));
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"scruple-byoe-dice-v1");
    hasher.update(&normalized);
    if mix_os_rng {
        let mut os_rand = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *os_rand);
        hasher.update(&[0u8]);
        hasher.update(&*os_rand);
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Derive 32 bytes (256 bits) of BIP-39 seed entropy from coin flips
/// (`'0' | 'T' | 't'` -> `'0'`, `'1' | 'H' | 'h'` -> `'1'`, whitespace ignored).
///
/// - When `mix_os_rng` is `false` (pure BYOE): requires at least [`MIN_COIN_FLIPS_PURE`] (`256`)
///   flips and computes deterministic `BLAKE3("scruple-byoe-coins-v1" || normalized_bits)`.
/// - When `mix_os_rng` is `true` (defense-in-depth default): requires at least 1 valid flip and
///   mixes 32 bytes from `OsRng` into the domain-separated BLAKE3 digest.
pub fn entropy_from_coin_flips(flips: &str, mix_os_rng: bool) -> Result<[u8; 32], WalletError> {
    let mut normalized = Zeroizing::new(Vec::with_capacity(flips.len()));
    for ch in flips.chars() {
        if ch.is_whitespace() {
            continue;
        }
        match ch {
            '0' | 'T' | 't' => normalized.push(b'0'),
            '1' | 'H' | 'h' => normalized.push(b'1'),
            _ => {
                return Err(WalletError::Msg(format!(
                    "invalid coin flip character {ch:?}: expected '0', '1', 'H', 'T', 'h', or 't' (whitespace ignored)"
                )));
            }
        }
    }
    if normalized.is_empty() {
        return Err(WalletError::Msg(
            "coin flip entropy input cannot be empty".into(),
        ));
    }
    if !mix_os_rng && normalized.len() < MIN_COIN_FLIPS_PURE {
        return Err(WalletError::Msg(format!(
            "pure coin flip entropy requires at least {MIN_COIN_FLIPS_PURE} flips (256 bits), got {}",
            normalized.len()
        )));
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"scruple-byoe-coins-v1");
    hasher.update(&normalized);
    if mix_os_rng {
        let mut os_rand = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *os_rand);
        hasher.update(&[0u8]);
        hasher.update(&*os_rand);
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Derive 32 bytes (256 bits) of BIP-39 seed entropy from an exact 64-character hex string
/// (optional `0x`/`0X` prefix allowed).
///
/// - When `mix_os_rng` is `false`: returns the exact decoded 32 bytes directly (matches BIP-39
///   entropy test vectors bit-for-bit).
/// - When `mix_os_rng` is `true`: mixes the decoded 32 bytes with 32 bytes from `OsRng` via
///   `BLAKE3("scruple-byoe-hex-v1" || decoded_32 || os_rng_32)`.
pub fn entropy_from_hex(hex_str: &str, mix_os_rng: bool) -> Result<[u8; 32], WalletError> {
    let trimmed = hex_str.trim();
    let cleaned = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if cleaned.len() != 64 {
        return Err(WalletError::Msg(format!(
            "hex entropy must be exactly 64 hex characters (32 bytes), got {} characters",
            cleaned.len()
        )));
    }
    let raw = Zeroizing::new(
        hex::decode(cleaned).map_err(|e| WalletError::Msg(format!("invalid hex entropy: {e}")))?,
    );
    let mut decoded = Zeroizing::new([0u8; 32]);
    decoded.copy_from_slice(&raw);
    if !mix_os_rng {
        return Ok(*decoded);
    }
    let mut os_rand = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *os_rand);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"scruple-byoe-hex-v1");
    hasher.update(&*decoded);
    hasher.update(&*os_rand);
    Ok(*hasher.finalize().as_bytes())
}

/// Derive 32 bytes (256 bits) of BIP-39 seed entropy from arbitrary UTF-8 text.
///
/// - Always requires non-empty text.
/// - When `mix_os_rng` is `false`: requires at least 32 bytes and computes deterministic
///   `BLAKE3("scruple-byoe-text-v1" || text)`.
/// - When `mix_os_rng` is `true`: mixes `text` with 32 bytes from `OsRng` via domain-separated
///   BLAKE3 (`scruple-byoe-text-v1-mixed`).
pub fn entropy_from_text(text: &str, mix_os_rng: bool) -> Result<[u8; 32], WalletError> {
    if text.is_empty() {
        return Err(WalletError::Msg(
            "text entropy input cannot be empty".into(),
        ));
    }
    if !mix_os_rng && text.len() < 32 {
        return Err(WalletError::Msg(format!(
            "pure text entropy requires at least 32 bytes, got {} bytes (or enable OS RNG mixing)",
            text.len()
        )));
    }
    let mut hasher = blake3::Hasher::new();
    if mix_os_rng {
        let mut os_rand = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *os_rand);
        hasher.update(b"scruple-byoe-text-v1-mixed");
        hasher.update(&(text.len() as u64).to_le_bytes());
        hasher.update(text.as_bytes());
        hasher.update(&*os_rand);
    } else {
        hasher.update(b"scruple-byoe-text-v1");
        hasher.update(text.as_bytes());
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Argon2id KDF parameters (OWASP recommended minimum: 19 MiB RAM, 2 iterations, 1 lane).
const ARGON2_M_COST: u32 = 19_456;
const ARGON2_T_COST: u32 = 2;
const ARGON2_P_COST: u32 = 1;
const MAX_ARGON2_M_COST: u32 = 262_144; // 256 MiB upper sanity bound on load
const MAX_ARGON2_T_COST: u32 = 16;
const MAX_ARGON2_P_COST: u32 = 8;

/// Maximum accepted byte size of a wallet file loaded from disk (32 MiB).
pub const MAX_WALLET_FILE_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum accepted byte size of a `.scruple-vault.json` backup file loaded from disk (32 MiB).
pub const MAX_VAULT_BACKUP_FILE_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum accepted key-record count in a single wallet file (guards against SQIsign validation DoS).
pub const MAX_WALLET_KEYS: usize = 4_096;
/// Maximum aggregate SQIsign public keys across all cosigners (active pools + backup reserves)
/// in a single multisig vault (matches `MAX_FINAL_VAULT_TOTAL_PUBKEYS` in `multisig_qr`).
pub const MAX_VAULT_TOTAL_PUBKEYS: usize = 36_000;

const REKEY_JOURNAL_VERSION: u32 = 1;
const REKEY_JOURNAL_MAX_BYTES: u64 = 1024 * 1024;
const MAX_SYMLINK_HOPS: usize = 40;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

#[derive(Debug, Error)]
pub enum WalletError {
    #[error("wallet I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("wallet JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] crate::crypto::CryptoError),
    #[error("invalid BIP-39 mnemonic: {0}")]
    InvalidMnemonic(String),
    #[error("wallet is encrypted; passphrase required")]
    EncryptedWalletRequiresPassphrase,
    #[error("decryption failed (wrong passphrase or corrupted wallet file)")]
    DecryptionFailed,
    #[error("encryption error: {0}")]
    EncryptionFailed(String),
    #[error("wallet file {0} is already open in another process (close scruple-gui or the other scruple process first)")]
    WalletLocked(String),
    #[error("wallet error: {0}")]
    Msg(String),
}

/// Outcome of inspecting/recovering a persistent passphrase-rekey crash journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RekeyRecoveryStatus {
    /// No pending rekey journal was present.
    None,
    /// A committed rekey was interrupted mid-swap and has been rolled forward atomically.
    RolledForward,
    /// An uncommitted (`preparing`) rekey left stale staging files that were cleaned up.
    CleanedStaleStaging,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RekeyJournalPhase {
    Preparing,
    Committing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RekeyJournalEntry {
    pub staged_path: PathBuf,
    pub target_path: PathBuf,
    pub blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RekeyJournal {
    pub version: u32,
    pub phase: RekeyJournalPhase,
    pub entries: Vec<RekeyJournalEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub staging_dirs: Vec<PathBuf>,
}

/// Follow a symlink chain (even if the final target does not exist yet) up to `MAX_SYMLINK_HOPS`.
fn follow_symlink_chain(path: &Path) -> std::io::Result<PathBuf> {
    let mut current = path.to_path_buf();
    for _ in 0..MAX_SYMLINK_HOPS {
        match fs::symlink_metadata(&current) {
            Ok(md) if md.file_type().is_symlink() => {
                let target = fs::read_link(&current)?;
                current = if target.is_absolute() {
                    target
                } else {
                    match current.parent() {
                        Some(p) if !p.as_os_str().is_empty() => p.join(target),
                        _ => target,
                    }
                };
            }
            Ok(_) => return Ok(current),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(current),
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("symlink loop detected while resolving '{}'", path.display()),
    ))
}

/// Canonicalize `path` by resolving symlinks and `.`/`..` components. When `path` does not exist
/// yet (including dangling symlinks), canonicalizes the deepest existing ancestor and re-appends
/// the remaining normalized components.
pub(crate) fn canonicalize_wallet_path(wallet_path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(wallet_path) {
        return canon;
    }
    let resolved = follow_symlink_chain(wallet_path).unwrap_or_else(|_| wallet_path.to_path_buf());
    if let Ok(canon) = fs::canonicalize(&resolved) {
        return canon;
    }
    // Walk up until an existing ancestor can be canonicalized.
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut probe = resolved.as_path();
    while let Some(name) = probe.file_name() {
        tail.push(name.to_os_string());
        match probe.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => {
                if let Ok(mut canon_parent) = fs::canonicalize(parent) {
                    for comp in tail.into_iter().rev() {
                        canon_parent.push(comp);
                    }
                    return canon_parent;
                }
                probe = parent;
            }
            _ => {
                if let Ok(mut cwd) = fs::canonicalize(Path::new(".")) {
                    for comp in tail.into_iter().rev() {
                        cwd.push(comp);
                    }
                    return cwd;
                }
                break;
            }
        }
    }
    resolved
}

/// Resolve the write target for `write_file_atomic_0600`: if `path` is a symlink (existing or
/// dangling), resolve it to its canonical target path so `fs::rename` atomically updates the
/// target instead of clobbering the symlink into a diverged regular file.
fn resolve_write_target_path(path: &Path) -> std::io::Result<PathBuf> {
    match fs::symlink_metadata(path) {
        Ok(md) if md.file_type().is_symlink() => {
            let followed = follow_symlink_chain(path)?;
            if let Ok(canon) = fs::canonicalize(&followed) {
                return Ok(canon);
            }
            if let Some(file_name) = followed.file_name() {
                let parent = followed
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                if let Ok(canon_parent) = fs::canonicalize(parent) {
                    return Ok(canon_parent.join(file_name));
                }
            }
            Ok(followed)
        }
        Ok(_) => Ok(path.to_path_buf()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(path.to_path_buf()),
        Err(e) => Err(e),
    }
}

/// Return the persistent passphrase-rekey crash-recovery journal path for `wallet_path`
/// (`<canonical_wallet_path>.rekey-journal.json`).
pub fn wallet_rekey_journal_path(wallet_path: &Path) -> PathBuf {
    let canonical = canonicalize_wallet_path(wallet_path);
    let mut os = canonical.into_os_string();
    os.push(".rekey-journal.json");
    PathBuf::from(os)
}

/// Return `true` if a persistent passphrase-rekey crash-recovery journal exists for `wallet_path`.
pub fn has_pending_wallet_rekey(wallet_path: &Path) -> bool {
    wallet_rekey_journal_path(wallet_path).exists()
}

/// Inspect and recover any interrupted passphrase-rekey journal for `wallet_path`.
///
/// - If no journal exists: returns `Ok(RekeyRecoveryStatus::None)`.
/// - If a `preparing` journal exists: removes stale staged files and journal, returning
///   `Ok(RekeyRecoveryStatus::CleanedStaleStaging)`.
/// - If a `committing` journal exists: verifies BLAKE3 hashes and atomically rolls forward any
///   remaining staged files to their targets, removes the journal, and returns
///   `Ok(RekeyRecoveryStatus::RolledForward)`.
pub fn recover_pending_wallet_rekey(
    wallet_path: &Path,
) -> Result<RekeyRecoveryStatus, WalletError> {
    recover_rekey_journal_at(&wallet_rekey_journal_path(wallet_path))
}

pub(crate) fn blake3_file_hex(path: &Path) -> Result<String, WalletError> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = Zeroizing::new([0u8; 8192]);
    loop {
        let n = file.read(&mut *buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize().as_bytes()))
}

pub(crate) fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    {
        let sync_dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if let Ok(dir_file) = File::open(sync_dir) {
            let _ = dir_file.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

pub(crate) fn remove_file_and_sync_parent(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {
            sync_parent_dir(path);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

pub(crate) fn write_rekey_journal(
    journal_path: &Path,
    journal: &RekeyJournal,
) -> Result<(), WalletError> {
    let json = serde_json::to_vec_pretty(journal)?;
    write_file_atomic_0600(journal_path, &json)
}

fn rename_replacing(staged_path: &Path, target_path: &Path) -> std::io::Result<()> {
    let resolved_target = resolve_write_target_path(target_path)?;
    if let Some(parent) = resolved_target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    match fs::rename(staged_path, &resolved_target) {
        Ok(()) => {
            sync_parent_dir(&resolved_target);
            Ok(())
        }
        Err(rename_err) => {
            #[cfg(windows)]
            {
                if resolved_target.exists() {
                    let mut rand_suffix = [0u8; 8];
                    OsRng.fill_bytes(&mut rand_suffix);
                    let bak_name = format!(
                        ".{}.rekey-bak.{}.{}",
                        resolved_target
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("wallet"),
                        std::process::id(),
                        hex::encode(rand_suffix)
                    );
                    let bak_path = resolved_target
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .join(bak_name);
                    fs::rename(&resolved_target, &bak_path)?;
                    match fs::rename(staged_path, &resolved_target) {
                        Ok(()) => {
                            let _ = fs::remove_file(&bak_path);
                            return Ok(());
                        }
                        Err(install_err) => {
                            let _ = fs::rename(&bak_path, &resolved_target);
                            return Err(install_err);
                        }
                    }
                }
            }
            Err(rename_err)
        }
    }
}

pub(crate) fn apply_rekey_journal_entries(journal: &RekeyJournal) -> Result<(), WalletError> {
    for entry in &journal.entries {
        if entry.staged_path.exists() {
            let actual = blake3_file_hex(&entry.staged_path)?;
            if !actual.eq_ignore_ascii_case(&entry.blake3_hex) {
                return Err(WalletError::Msg(format!(
                    "interrupted passphrase rekey cannot be recovered safely: staged file '{}' checksum mismatch",
                    entry.staged_path.display()
                )));
            }
            rename_replacing(&entry.staged_path, &entry.target_path)?;
        } else {
            let resolved_target = resolve_write_target_path(&entry.target_path)?;
            if !resolved_target.exists() {
                return Err(WalletError::Msg(format!(
                    "interrupted passphrase rekey cannot be recovered: both staged file '{}' and target '{}' are missing",
                    entry.staged_path.display(),
                    resolved_target.display()
                )));
            }
            let actual = blake3_file_hex(&resolved_target)?;
            if !actual.eq_ignore_ascii_case(&entry.blake3_hex) {
                return Err(WalletError::Msg(format!(
                    "interrupted passphrase rekey detected: staged file '{}' is missing and target '{}' does not match expected post-rekey checksum; restore from backup or recover with your 24-word seed phrase",
                    entry.staged_path.display(),
                    resolved_target.display()
                )));
            }
        }
    }
    Ok(())
}

pub(crate) fn cleanup_rekey_staging_and_journal(journal_path: &Path, journal: &RekeyJournal) {
    for entry in &journal.entries {
        let _ = remove_file_and_sync_parent(&entry.staged_path);
    }
    for dir in &journal.staging_dirs {
        // Dedicated `.rekey-stage.*` subdirectories only: remove recursively on aborted staging
        // so partial temporary files never leak orphan staging directories.
        let _ = fs::remove_dir_all(dir);
    }
    let _ = remove_file_and_sync_parent(journal_path);
}

pub(crate) fn recover_rekey_journal_at(
    journal_path: &Path,
) -> Result<RekeyRecoveryStatus, WalletError> {
    if !journal_path.exists() {
        return Ok(RekeyRecoveryStatus::None);
    }
    let raw = read_bounded_utf8_zeroizing(journal_path, REKEY_JOURNAL_MAX_BYTES, "rekey journal")?;
    let journal: RekeyJournal = serde_json::from_str(&raw).map_err(|e| {
        WalletError::Msg(format!(
            "corrupt passphrase rekey journal '{}': {e}",
            journal_path.display()
        ))
    })?;
    if journal.version != REKEY_JOURNAL_VERSION {
        return Err(WalletError::Msg(format!(
            "unsupported passphrase rekey journal version {} in '{}'",
            journal.version,
            journal_path.display()
        )));
    }
    match journal.phase {
        RekeyJournalPhase::Preparing => {
            for entry in &journal.entries {
                let _ = remove_file_and_sync_parent(&entry.staged_path);
            }
            for dir in &journal.staging_dirs {
                let _ = fs::remove_dir_all(dir);
            }
            let _ = remove_file_and_sync_parent(journal_path);
            Ok(RekeyRecoveryStatus::CleanedStaleStaging)
        }
        RekeyJournalPhase::Committing => {
            apply_rekey_journal_entries(&journal)?;
            for dir in &journal.staging_dirs {
                let _ = fs::remove_dir(dir);
            }
            let _ = remove_file_and_sync_parent(journal_path);
            Ok(RekeyRecoveryStatus::RolledForward)
        }
    }
}

/// Exclusive OS-level advisory lock on a wallet sidecar file (`<canonical_wallet_path>.lock`).
///
/// Uses Rust stdlib `std::fs::File::try_lock()` (zero external crates). The OS automatically
/// releases the lock on `Drop`, process exit, or unexpected crash (`kill -9`), preventing
/// concurrent processes (such as `scruple-gui` and CLI `scruple send`) from clobbering the
/// same wallet file or reusing the same HD derivation index.
#[derive(Debug)]
pub struct WalletFileLock {
    file: File,
    lock_path: PathBuf,
}

impl WalletFileLock {
    /// Return the sidecar lockfile path (`<canonical_wallet_path>.lock`) for `wallet_path`.
    ///
    /// Canonicalizes `wallet_path` (resolving symlinks and `.`/`..` aliases, or canonicalizing
    /// the deepest existing ancestor when the wallet file does not exist yet) so symlink/path
    /// aliases always contend on the exact same lockfile.
    pub fn lock_path_for(wallet_path: &Path) -> PathBuf {
        let canonical = canonicalize_wallet_path(wallet_path);
        let mut os = canonical.into_os_string();
        os.push(".lock");
        PathBuf::from(os)
    }

    /// Acquire an exclusive non-blocking OS lock on `<canonical_wallet_path>.lock` (mode `0600` on Unix).
    ///
    /// Automatically recovers any pending passphrase-rekey crash journal once the exclusive lock
    /// is held. Returns [`WalletError::WalletLocked`] if another process (or another handle in
    /// this process) currently holds the lock.
    pub fn acquire(wallet_path: &Path) -> Result<Self, WalletError> {
        let lock_path = Self::lock_path_for(wallet_path);
        if let Some(parent) = lock_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut opts = fs::OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&lock_path)?;
        match file.try_lock() {
            Ok(()) => {
                let guard = Self { file, lock_path };
                // Safe to recover now that we hold the exclusive lock on this wallet.
                let _ = recover_pending_wallet_rekey(wallet_path)?;
                Ok(guard)
            }
            Err(fs::TryLockError::WouldBlock) => {
                Err(WalletError::WalletLocked(wallet_path.display().to_string()))
            }
            Err(fs::TryLockError::Error(e)) => Err(WalletError::Io(e)),
        }
    }

    /// Path to the sidecar lockfile held by this guard.
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }
}

impl Drop for WalletFileLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct KeyRecord {
    /// Deterministic HD derivation index (`None` for legacy randomly-generated keys).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub index: Option<u32>,
    #[zeroize(skip)]
    pub address: String,
    #[zeroize(skip)]
    pub addr_hash_hex: String,
    #[zeroize(skip)]
    pub pubkey_hex: String,
    pub secret_key_hex: String,
}

impl std::fmt::Debug for KeyRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyRecord")
            .field("index", &self.index)
            .field("address", &self.address)
            .field("addr_hash_hex", &self.addr_hash_hex)
            .field("pubkey_hex", &self.pubkey_hex)
            .field("secret_key_hex", &"[REDACTED]")
            .finish()
    }
}

impl KeyRecord {
    pub fn addr_hash(&self) -> Result<Hash32, WalletError> {
        let b = hex::decode(&self.addr_hash_hex)
            .map_err(|e| WalletError::Msg(format!("bad addr hex: {e}")))?;
        b.try_into()
            .map_err(|_| WalletError::Msg("addr hash must be 32 bytes".into()))
    }

    pub fn pubkey_bytes(&self) -> Result<[u8; PK_LEN], WalletError> {
        let b = hex::decode(&self.pubkey_hex)
            .map_err(|e| WalletError::Msg(format!("bad pubkey hex: {e}")))?;
        b.try_into()
            .map_err(|_| WalletError::Msg("pubkey must be 83 bytes".into()))
    }

    pub fn secret_key_bytes(&self) -> Result<Vec<u8>, WalletError> {
        hex::decode(&self.secret_key_hex)
            .map_err(|e| WalletError::Msg(format!("bad secret key hex: {e}")))
    }

    /// Returns `true` if this key is an internal HD change address (odd derivation index `1, 3, 5, ...`).
    pub fn is_change(&self) -> bool {
        matches!(self.index, Some(i) if i % 2 == 1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TxDirection {
    Sent,
    Received,
    Mined,
}

/// Simple local transaction history record persisted inside the wallet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxHistoryEntry {
    pub txid_hex: String,
    pub direction: TxDirection,
    pub recipient_address: String,
    pub amount: u64,
    pub fee: u64,
    pub timestamp: u64,
    pub confirmed: bool,
    #[serde(default)]
    pub spent_outpoints: Vec<OutPoint>,
}

/// Summary returned by [`Wallet::rescan_utxos`] and [`Wallet::rescan_with_query`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RescanSummary {
    /// Number of additional HD addresses derived during the rescan.
    pub derived_keys: usize,
    /// Number of active UTXOs belonging to this wallet.
    pub matched_utxos: usize,
    /// Total balance (in grains) across all matched UTXOs.
    pub total_balance: u64,
    /// Highest HD derivation index observed with an active UTXO.
    pub highest_used_index: Option<u32>,
}

/// Zeroized, opaque HD seed handle for off-lock deterministic SQIsign key derivation
/// during background wallet rescans.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HdRescanSeed {
    master_seed: [u8; 64],
}

impl std::fmt::Debug for HdRescanSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HdRescanSeed")
            .field("master_seed", &"[REDACTED]")
            .finish()
    }
}

impl HdRescanSeed {
    /// Deterministically derive the SQIsign Level 1 [`KeyRecord`] at HD `index`.
    pub fn derive_key_at(&self, index: u32) -> KeyRecord {
        let child_seed = Zeroizing::new(derive_child_seed(&self.master_seed, index));
        let (pk, sk) = generate_keypair_from_seed(*child_seed);
        let hash = address_hash_from_pubkey(&pk);
        KeyRecord {
            index: Some(index),
            address: format_address(ADDR_VERSION_SQISIGN_L1, &hash),
            addr_hash_hex: hex::encode(hash),
            pubkey_hex: hex::encode(pk),
            secret_key_hex: hex::encode(&*sk),
        }
    }
}

/// Summary of an off-lock HD discovery merge into a live [`Wallet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HdDiscoveryMerge {
    /// Number of newly derived HD keys inserted into `wallet.keys`.
    pub merged_keys: usize,
    /// True if `next_receive_index` or `next_change_index` advanced.
    pub indices_advanced: bool,
}

/// Indices scheduled for the next BIP-44 dual-chain (even receive + odd change) gap-limit batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HdGapBatch {
    pub even_indices: Vec<u32>,
    pub odd_indices: Vec<u32>,
    /// Subset of `even_indices` and `odd_indices` not yet present in the caller's key map.
    pub missing_indices: Vec<u32>,
}

/// Stateful BIP-44 dual-chain (even receive `0, 2, 4, ...` + odd change `1, 3, 5, ...`) gap-limit
/// planner shared by synchronous [`Wallet::try_rescan_with_seen_query`] and off-lock parallel
/// background rescans.
#[derive(Debug, Clone)]
pub struct HdGapScanner {
    gap_limit: u32,
    cur_even: u32,
    cur_odd: u32,
    consecutive_unused_even: u32,
    consecutive_unused_odd: u32,
    highest_used_even: Option<u32>,
    highest_used_odd: Option<u32>,
    max_existing_even: Option<u32>,
    max_existing_odd: Option<u32>,
}

impl HdGapScanner {
    /// Initialize a scanner from the wallet's already-derived `(index -> addr_hash)` map and the
    /// initial set of used address hashes, walking any contiguous already-derived prefix on both
    /// chains.
    pub fn new(
        gap_limit: u32,
        existing_by_idx: &HashMap<u32, Hash32>,
        used_hashes: &HashSet<Hash32>,
    ) -> Result<Self, WalletError> {
        let max_existing_even = existing_by_idx.keys().copied().filter(|i| i % 2 == 0).max();
        let max_existing_odd = existing_by_idx.keys().copied().filter(|i| i % 2 == 1).max();

        let mut cur_even: u32 = 0;
        let mut cur_odd: u32 = 1;
        let mut consecutive_unused_even: u32 = 0;
        let mut consecutive_unused_odd: u32 = 0;
        let mut highest_used_even: Option<u32> = None;
        let mut highest_used_odd: Option<u32> = None;

        while let Some(&hash) = existing_by_idx.get(&cur_even) {
            if used_hashes.contains(&hash) {
                consecutive_unused_even = 0;
                highest_used_even = Some(cur_even);
            } else {
                consecutive_unused_even = consecutive_unused_even.saturating_add(1);
            }
            cur_even = cur_even
                .checked_add(2)
                .ok_or_else(|| WalletError::Msg("HD derivation index overflow".into()))?;
        }
        while let Some(&hash) = existing_by_idx.get(&cur_odd) {
            if used_hashes.contains(&hash) {
                consecutive_unused_odd = 0;
                highest_used_odd = Some(cur_odd);
            } else {
                consecutive_unused_odd = consecutive_unused_odd.saturating_add(1);
            }
            cur_odd = cur_odd
                .checked_add(2)
                .ok_or_else(|| WalletError::Msg("HD derivation index overflow".into()))?;
        }

        Ok(Self {
            gap_limit,
            cur_even,
            cur_odd,
            consecutive_unused_even,
            consecutive_unused_odd,
            highest_used_even,
            highest_used_odd,
            max_existing_even,
            max_existing_odd,
        })
    }

    /// Returns `true` when both even and odd chains satisfy `gap_limit` consecutive never-used
    /// addresses and have advanced past any pre-existing sparse HD indices.
    pub fn is_done(&self) -> bool {
        self.consecutive_unused_even >= self.gap_limit
            && self.consecutive_unused_odd >= self.gap_limit
            && !self.max_existing_even.is_some_and(|m| self.cur_even <= m)
            && !self.max_existing_odd.is_some_and(|m| self.cur_odd <= m)
    }

    /// Plan the next batch of even/odd indices to inspect and return the subset missing from
    /// `existing_by_idx`, or `Ok(None)` when [`Self::is_done`] is `true`.
    pub fn next_batch(
        &mut self,
        existing_by_idx: &HashMap<u32, Hash32>,
    ) -> Result<Option<HdGapBatch>, WalletError> {
        if self.is_done() {
            return Ok(None);
        }

        let need_even = if self.consecutive_unused_even < self.gap_limit {
            (self.gap_limit - self.consecutive_unused_even) as usize
        } else if let Some(m) = self.max_existing_even {
            if self.cur_even <= m {
                ((m - self.cur_even) / 2 + 1) as usize
            } else {
                0
            }
        } else {
            0
        };
        let need_odd = if self.consecutive_unused_odd < self.gap_limit {
            (self.gap_limit - self.consecutive_unused_odd) as usize
        } else if let Some(m) = self.max_existing_odd {
            if self.cur_odd <= m {
                ((m - self.cur_odd) / 2 + 1) as usize
            } else {
                0
            }
        } else {
            0
        };

        let mut even_indices = Vec::with_capacity(need_even.min(1024));
        let mut odd_indices = Vec::with_capacity(need_odd.min(1024));
        let mut missing_indices = Vec::with_capacity((need_even + need_odd).min(2048));

        for _ in 0..need_even {
            even_indices.push(self.cur_even);
            if !existing_by_idx.contains_key(&self.cur_even) {
                missing_indices.push(self.cur_even);
            }
            self.cur_even = self
                .cur_even
                .checked_add(2)
                .ok_or_else(|| WalletError::Msg("HD derivation index overflow".into()))?;
        }
        for _ in 0..need_odd {
            odd_indices.push(self.cur_odd);
            if !existing_by_idx.contains_key(&self.cur_odd) {
                missing_indices.push(self.cur_odd);
            }
            self.cur_odd = self
                .cur_odd
                .checked_add(2)
                .ok_or_else(|| WalletError::Msg("HD derivation index overflow".into()))?;
        }

        Ok(Some(HdGapBatch {
            even_indices,
            odd_indices,
            missing_indices,
        }))
    }

    /// Update consecutive-unused and highest-used counters after querying `batch` against the
    /// chain's UTXO and ever-seen address indices.
    pub fn apply_batch(
        &mut self,
        batch: &HdGapBatch,
        existing_by_idx: &HashMap<u32, Hash32>,
        used_hashes: &HashSet<Hash32>,
    ) {
        for &idx in &batch.even_indices {
            if let Some(&hash) = existing_by_idx.get(&idx) {
                if used_hashes.contains(&hash) {
                    self.consecutive_unused_even = 0;
                    self.highest_used_even = Some(idx);
                } else {
                    self.consecutive_unused_even = self.consecutive_unused_even.saturating_add(1);
                }
            }
        }
        for &idx in &batch.odd_indices {
            if let Some(&hash) = existing_by_idx.get(&idx) {
                if used_hashes.contains(&hash) {
                    self.consecutive_unused_odd = 0;
                    self.highest_used_odd = Some(idx);
                } else {
                    self.consecutive_unused_odd = self.consecutive_unused_odd.saturating_add(1);
                }
            }
        }
    }

    pub fn highest_used_even(&self) -> Option<u32> {
        self.highest_used_even
    }

    pub fn highest_used_odd(&self) -> Option<u32> {
        self.highest_used_odd
    }

    pub fn highest_used_index(&self) -> Option<u32> {
        match (self.highest_used_even, self.highest_used_odd) {
            (Some(e), Some(o)) => Some(e.max(o)),
            (Some(e), None) => Some(e),
            (None, Some(o)) => Some(o),
            (None, None) => None,
        }
    }
}

/// Breakdown of wallet balances across mature, immature, and pending-spent UTXOs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WalletBalance {
    /// Mature UTXOs available to spend right now (excludes `pending_spent`).
    pub spendable: u64,
    /// Immature coinbase UTXOs awaiting maturity confirmations.
    pub immature: u64,
    /// UTXOs locked by locally broadcast unconfirmed outgoing transactions.
    pub pending_outgoing: u64,
    /// Total number of active UTXOs owned by this wallet.
    pub utxo_count: usize,
}

/// Exact transaction size, fee, change, and I/O summary returned by coin-control preview & build APIs.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TxBuildPreview {
    pub exact_bytes: usize,
    pub fee: u64,
    pub effective_fee_rate: f64,
    pub send_amount: u64,
    pub change_amount: u64,
    pub change_absorbed_as_fee: u64,
    pub input_count: usize,
    pub output_count: usize,
}

fn exact_v1_tx_bytes_with_outputs(
    sorted_inputs: &[OutPoint],
    outputs: &[Output],
    unique_signer_count: usize,
) -> usize {
    let mut enc = Encoder::with_capacity(256);
    enc.write_u8(0); // normal tx flag
    enc.write_varint(sorted_inputs.len() as u64);
    for inp in sorted_inputs {
        inp.encode(&mut enc);
    }
    enc.write_varint(outputs.len() as u64);
    for out in outputs {
        out.encode(&mut enc);
    }
    enc.write_varint(unique_signer_count as u64);
    enc.as_slice().len() + unique_signer_count * MIN_TX_AUTH_BYTES
}

/// Estimate the exact canonical serialized byte size of a v1 single-sig spend transaction
/// consuming `selected` UTXOs, accounting for deduplicated unique signing addresses.
///
/// Uses `total_in.max(DUST_FLOOR)` for output varint widths so typical spends are exact
/// and never underestimated.
pub fn estimate_v1_tx_bytes(
    selected: &[(OutPoint, Utxo)],
    recipient_version: u8,
    has_change: bool,
) -> usize {
    let mut seen_ops: HashSet<OutPoint> = HashSet::new();
    let mut inputs: Vec<OutPoint> = Vec::new();
    let mut unique_signers: BTreeSet<Hash32> = BTreeSet::new();
    let mut total_in: u64 = 0;

    for (op, u) in selected {
        if !seen_ops.insert(*op) {
            continue;
        }
        inputs.push(*op);
        unique_signers.insert(u.output.addr_hash);
        total_in = total_in.saturating_add(u.output.amount);
    }
    inputs.sort();

    let est_amt = total_in.max(DUST_FLOOR);
    let mut outputs = vec![Output::new(recipient_version, [0u8; 32], est_amt)];
    if has_change {
        outputs.push(Output::new_v1([0u8; 32], est_amt));
    }
    exact_v1_tx_bytes_with_outputs(&inputs, &outputs, unique_signers.len())
}

/// Unified on-disk wallet file envelope supporting both plaintext and Argon2id + ChaCha20-Poly1305
/// passphrase-encrypted wallets.
#[derive(Debug, Serialize, Deserialize)]
struct WalletFileEnvelope {
    version: u32,
    encrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf_m_cost: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf_t_cost: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf_p_cost: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    salt_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nonce_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ciphertext_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wallet: Option<Wallet>,
}

/// Deterministic HD + optionally encrypted SQIsign Round-3 Level 1 wallet.
///
/// A single 24-word BIP-39 mnemonic recovers every receiving (even HD indices `0, 2, 4, ...`)
/// and internal change (odd HD indices `1, 3, 5, ...`) address on `scruple-hd-v1`.
#[derive(Default, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Wallet {
    /// Hex-encoded 64-byte BIP-39 master seed (`None` only for legacy non-HD wallets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master_seed_hex: Option<String>,
    /// Hex-encoded BIP-39 mnemonic entropy (16–32 bytes) so users can re-view their
    /// recovery phrase later via "Backup Seed". Encrypted inside the Argon2id +
    /// ChaCha20-Poly1305 envelope whenever the wallet is encrypted; `None` for wallets
    /// created before recovery-phrase storage was enabled or SIP-0003 sub-seed wallets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mnemonic_entropy_hex: Option<String>,
    /// Optional SIP-0003 child sub-seed slot index (`>= 1`) when this wallet was imported
    /// from an `xslsubA...` sub-seed envelope (`None` for primary mnemonic and legacy wallets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub subseed_index: Option<u32>,
    /// High-water HD derivation index (`next_receive_index.max(next_change_index)`), retained for
    /// backward compatibility with older `wallet.json` files.
    #[serde(default)]
    #[zeroize(skip)]
    pub next_index: u32,
    /// Next even HD derivation index for external receiving addresses (`0, 2, 4, ...`).
    #[serde(default)]
    #[zeroize(skip)]
    pub next_receive_index: u32,
    /// Next odd HD derivation index for internal change addresses (`1, 3, 5, ...`).
    #[serde(default)]
    #[zeroize(skip)]
    pub next_change_index: u32,
    /// Derived (and any legacy) SQIsign Round-3 Level 1 keypairs.
    pub keys: Vec<KeyRecord>,
    /// OutPoints spent by locally broadcast transactions not yet confirmed in a block.
    /// Excluded from coin selection in `build_and_sign_tx` to prevent double-spends.
    #[serde(default)]
    #[zeroize(skip)]
    pub pending_spent: HashSet<OutPoint>,
    /// Local transaction history records.
    #[serde(default)]
    #[zeroize(skip)]
    pub tx_history: Vec<TxHistoryEntry>,
    /// User-frozen OutPoints excluded from automatic coin selection and rejected by explicit
    /// coin control until unfrozen.
    #[serde(default)]
    #[zeroize(skip)]
    pub frozen_outpoints: HashSet<OutPoint>,
    /// User-assigned labels keyed by address string (`xsl1:...`) or outpoint string
    /// (`"<height>:<tx_index>:<out_index>"`).
    #[serde(default)]
    #[zeroize(skip)]
    pub labels: HashMap<String, String>,
    /// Raw serialized hex of locally originated unconfirmed transactions keyed by `txid_hex`,
    /// enabling Ownership-Proven FSS-RBF fee bumps and reorg-safe reconciliation.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    #[zeroize(skip)]
    pub pending_tx_raw: HashMap<String, String>,
    /// Lifecycle notes for non-confirmed local transactions (e.g. `"replaced:<new_txid>"` or
    /// `"dropped_reorg"`) so reorg-invalidated or replaced txs are never falsely marked confirmed.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    #[zeroize(skip)]
    pub tx_statuses: HashMap<String, String>,
    /// Persisted M-of-N multisig vault metadata (public keys, labels, roles — zero secrets).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[zeroize(skip)]
    pub multisig_vaults: Vec<MultisigVault>,
}

impl std::fmt::Debug for Wallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wallet")
            .field(
                "master_seed_hex",
                &self.master_seed_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "mnemonic_entropy_hex",
                &self.mnemonic_entropy_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .field("subseed_index", &self.subseed_index)
            .field("next_index", &self.next_index)
            .field("next_receive_index", &self.next_receive_index)
            .field("next_change_index", &self.next_change_index)
            .field("keys", &self.keys)
            .field("pending_spent", &self.pending_spent)
            .field("tx_history", &self.tx_history)
            .field("frozen_outpoints", &self.frozen_outpoints)
            .field("labels", &self.labels)
            .field("pending_tx_raw", &self.pending_tx_raw)
            .field("tx_statuses", &self.tx_statuses)
            .field("multisig_vaults", &self.multisig_vaults)
            .finish()
    }
}

impl Wallet {
    /// Generate a brand-new HD wallet backed by a fresh 24-word BIP-39 mnemonic (256-bit entropy).
    ///
    /// Automatically derives receive address index `0` (leaving `next_receive_index = 2` and
    /// `next_change_index = 1`) so the wallet is immediately ready to receive or mine.
    /// Returns `(wallet, mnemonic_phrase)` — display `mnemonic_phrase` once to the user
    /// for offline paper backup.
    pub fn create_new() -> (Self, String) {
        let mut entropy = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *entropy);
        Self::create_from_entropy_32(*entropy).expect("32-byte OS entropy yields 24-word HD wallet")
    }

    /// Create a new deterministic HD wallet from an exact 32-byte (256-bit) BIP-39 entropy array
    /// (for example produced by [`entropy_from_dice_rolls`], [`entropy_from_coin_flips`],
    /// [`entropy_from_hex`], or [`entropy_from_text`]).
    ///
    /// Builds the exact 24-word BIP-39 mnemonic, zeroizes temporary entropy and seed buffers,
    /// and pre-derives receive address index `0`.
    pub fn create_from_entropy_32(mut entropy: [u8; 32]) -> Result<(Self, String), WalletError> {
        let mnemonic_res = Mnemonic::from_entropy(&entropy);
        entropy.zeroize();
        let mnemonic = mnemonic_res.map_err(|e| WalletError::InvalidMnemonic(e.to_string()))?;
        let phrase = mnemonic.to_string();
        let seed = Zeroizing::new(mnemonic.to_seed(""));
        let entropy_bytes = Zeroizing::new(mnemonic.to_entropy());

        let mut wallet = Self {
            master_seed_hex: Some(hex::encode(*seed)),
            mnemonic_entropy_hex: Some(hex::encode(&*entropy_bytes)),
            subseed_index: None,
            next_index: 0,
            next_receive_index: 0,
            next_change_index: 1,
            keys: Vec::new(),
            pending_spent: HashSet::new(),
            tx_history: Vec::new(),
            frozen_outpoints: HashSet::new(),
            labels: HashMap::new(),
            pending_tx_raw: HashMap::new(),
            tx_statuses: HashMap::new(),
            multisig_vaults: Vec::new(),
        };
        // Pre-derive index 0 so the first receive/mining address is ready immediately.
        wallet.try_next_receive_address()?;
        Ok((wallet, phrase))
    }

    /// Recover a deterministic HD wallet from a BIP-39 mnemonic phrase and pre-derive
    /// `gap_limit` initial receiving addresses (`0, 2, 4, ...`).
    ///
    /// Call [`Wallet::rescan_utxos`] or [`Wallet::rescan_with_query`] afterward to scan both
    /// even (receive) and odd (change) chains and automatically expand past `gap_limit`.
    pub fn from_mnemonic(phrase: &str, gap_limit: u32) -> Result<Self, WalletError> {
        let mnemonic = Mnemonic::parse_in(Language::English, phrase.trim())
            .map_err(|e| WalletError::InvalidMnemonic(e.to_string()))?;
        let seed = Zeroizing::new(mnemonic.to_seed(""));
        let entropy_bytes = Zeroizing::new(mnemonic.to_entropy());

        let mut wallet = Self {
            master_seed_hex: Some(hex::encode(*seed)),
            mnemonic_entropy_hex: Some(hex::encode(&*entropy_bytes)),
            subseed_index: None,
            next_index: 0,
            next_receive_index: 0,
            next_change_index: 1,
            keys: Vec::with_capacity((gap_limit as usize).min(1024)),
            pending_spent: HashSet::new(),
            tx_history: Vec::new(),
            frozen_outpoints: HashSet::new(),
            labels: HashMap::new(),
            pending_tx_raw: HashMap::new(),
            tx_statuses: HashMap::new(),
            multisig_vaults: Vec::new(),
        };
        for _ in 0..gap_limit {
            wallet.try_next_receive_address()?;
        }
        Ok(wallet)
    }

    /// Create or recover an isolated SIP-0003 sub-wallet from a checksummed `xslsubA...`
    /// portable sub-seed envelope, pre-deriving `gap_limit` initial receiving addresses
    /// (`0, 2, 4, ...`) from the 64-byte `sub_seed`.
    ///
    /// Never persists master mnemonic material (`mnemonic_entropy_hex` is always `None`) and
    /// records the non-secret `subseed_index` (`>= 1`) so this wallet refuses nested sub-seed
    /// derivation per SIP-0003 §3.2/§3.4.
    pub fn from_sub_seed(token: &str, gap_limit: u32) -> Result<Self, WalletError> {
        let decoded = decode_sub_seed_token(token)?;
        let mut wallet = Self {
            master_seed_hex: Some(hex::encode(decoded.sub_seed)),
            mnemonic_entropy_hex: None,
            subseed_index: Some(decoded.subseed_index),
            next_index: 0,
            next_receive_index: 0,
            next_change_index: 1,
            keys: Vec::with_capacity((gap_limit as usize).min(1024)),
            pending_spent: HashSet::new(),
            tx_history: Vec::new(),
            frozen_outpoints: HashSet::new(),
            labels: HashMap::new(),
            pending_tx_raw: HashMap::new(),
            tx_statuses: HashMap::new(),
            multisig_vaults: Vec::new(),
        };
        for _ in 0..gap_limit {
            wallet.try_next_receive_address()?;
        }
        Ok(wallet)
    }

    /// Returns `true` if this wallet was imported from a SIP-0003 `xslsubA...` sub-seed envelope.
    pub fn is_sub_seed(&self) -> bool {
        self.subseed_index.is_some()
    }

    /// Returns the SIP-0003 child slot index (`>= 1`) if this is a sub-seed wallet, or `None`
    /// for primary mnemonic / legacy wallets.
    pub fn subseed_index(&self) -> Option<u32> {
        self.subseed_index
    }

    /// Reconstruct this sub-seed wallet's canonical 105-character SIP-0003 `xslsubA...`
    /// portable envelope (`Zeroizing<String>`).
    ///
    /// Returns `Ok(None)` for primary mnemonic or legacy non-sub-seed wallets.
    /// Returns `Err` if a sub-seed wallet has corrupt/missing key material (e.g. `subseed_index == 0`,
    /// missing or all-zero `master_seed_hex`, or forbidden `mnemonic_entropy_hex`).
    pub fn sub_seed_token(&self) -> Result<Option<Zeroizing<String>>, WalletError> {
        let Some(sub_idx) = self.subseed_index else {
            return Ok(None);
        };
        if self.mnemonic_entropy_hex.is_some() {
            return Err(WalletError::Msg(
                "corrupt wallet: sub-seed wallet must not store mnemonic_entropy_hex".into(),
            ));
        }
        let seed = self.decode_master_seed()?.ok_or_else(|| {
            WalletError::Msg("corrupt wallet: sub-seed wallet missing master_seed_hex".into())
        })?;
        Ok(Some(encode_sub_seed_token(sub_idx, &seed)?))
    }

    /// Derive a SIP-0003 `xslsubA...` portable sub-seed envelope for slot `index` (`>= 1`)
    /// from this primary mnemonic-backed HD wallet.
    ///
    /// Hard-rejects `index == 0` ([`crate::crypto::CryptoError::InvalidSubSeedIndex`]), refuses
    /// if this wallet is already a SIP-0003 sub-seed wallet (flat hierarchy per SIP-0003 §3.2),
    /// and refuses non-mnemonic or non-HD wallets.
    pub fn derive_sub_seed_token(&self, index: u32) -> Result<Zeroizing<String>, WalletError> {
        if self.is_sub_seed() {
            return Err(WalletError::Msg(
                "cannot derive a sub-seed from an existing sub-seed wallet (SIP-0003 requires provisioning from a primary mnemonic-backed wallet)"
                    .into(),
            ));
        }
        let seed = self.decode_master_seed()?.ok_or_else(|| {
            WalletError::Msg("sub-seed derivation requires a mnemonic-backed HD wallet".into())
        })?;
        if self.recovery_mnemonic()?.is_none() {
            return Err(WalletError::Msg(
                "sub-seed derivation requires a mnemonic-backed primary wallet".into(),
            ));
        }
        let sub_seed = derive_sub_seed(&seed, index)?;
        Ok(encode_sub_seed_token(index, &sub_seed)?)
    }

    /// Returns `true` if this wallet is backed by a deterministic HD master seed.
    pub fn is_hd(&self) -> bool {
        self.master_seed_hex.is_some()
    }

    /// Returns `true` if this wallet stores BIP-39 mnemonic entropy so the recovery phrase
    /// can be re-displayed later.
    pub fn has_recovery_mnemonic(&self) -> bool {
        self.mnemonic_entropy_hex.is_some()
    }

    /// Reconstruct the original BIP-39 recovery phrase from stored mnemonic entropy,
    /// verifying that it derives the exact same 64-byte HD `master_seed_hex`.
    ///
    /// Returns `Ok(None)` for wallets created before recovery-phrase storage was enabled.
    pub fn recovery_mnemonic(&self) -> Result<Option<Zeroizing<String>>, WalletError> {
        let Some(hex_str) = &self.mnemonic_entropy_hex else {
            return Ok(None);
        };
        let raw = Zeroizing::new(
            hex::decode(hex_str)
                .map_err(|e| WalletError::Msg(format!("invalid mnemonic_entropy_hex: {e}")))?,
        );
        let mnemonic = Mnemonic::from_entropy(&raw)
            .map_err(|e| WalletError::InvalidMnemonic(e.to_string()))?;
        if let Some(expected_seed) = self.decode_master_seed()? {
            let derived_seed = Zeroizing::new(mnemonic.to_seed(""));
            if *derived_seed != *expected_seed {
                return Err(WalletError::Msg(
                    "corrupt wallet: mnemonic_entropy_hex does not match master_seed_hex".into(),
                ));
            }
        }
        Ok(Some(Zeroizing::new(mnemonic.to_string())))
    }

    fn sync_next_index(&mut self) {
        self.next_index = self.next_receive_index.max(self.next_change_index);
    }

    /// Return the decoded 64-byte BIP-39 HD master seed (`None` for legacy non-HD wallets).
    pub fn master_seed_bytes(&self) -> Result<Option<Zeroizing<[u8; 64]>>, WalletError> {
        self.decode_master_seed()
    }

    /// Return a deterministic 12-hex-character BLAKE3 fingerprint of this wallet's 64-byte HD seed
    /// (`master_seed_64` on primary HD wallets, `sub_seed_64` on SIP-0003 sub-seed wallets),
    /// used to scope eCash sidecar storage per seed so replacing a wallet file at the same path
    /// with a different seed never collides HD counters. Returns `Ok(None)` for legacy non-HD
    /// wallets without `master_seed_hex`.
    pub fn ecash_seed_fingerprint_12hex(&self) -> Result<Option<String>, WalletError> {
        let Some(seed) = self.decode_master_seed()? else {
            return Ok(None);
        };
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"scruple-ecash-seed-fp-v1");
        hasher.update(seed.as_slice());
        let digest = hasher.finalize();
        Ok(Some(hex::encode(&digest.as_bytes()[..6])))
    }

    /// Derive a contiguous range of `count` multisig HD public keys (`start_index..start_index+count`)
    /// from this wallet's HD master seed in parallel, immediately zeroizing every secret key.
    pub fn derive_multisig_pubkey_pool_with_progress<F>(
        &self,
        account: u32,
        start_index: u32,
        count: usize,
        on_progress: F,
    ) -> Result<Vec<[u8; PK_LEN]>, WalletError>
    where
        F: Fn(usize, usize) + Sync,
    {
        let seed = self.decode_master_seed()?.ok_or_else(|| {
            WalletError::Msg("rotating multisig keypool requires an HD wallet".into())
        })?;
        Ok(derive_multisig_pubkey_pool_with_progress(
            &seed,
            account,
            start_index,
            count,
            on_progress,
        ))
    }

    /// Derive `count` multisig HD public keys (`start_index..start_index+count`) from this wallet's
    /// HD master seed.
    pub fn derive_multisig_pubkey_pool(
        &self,
        account: u32,
        start_index: u32,
        count: usize,
    ) -> Result<Vec<[u8; PK_LEN]>, WalletError> {
        self.derive_multisig_pubkey_pool_with_progress(account, start_index, count, |_, _| {})
    }

    fn decode_master_seed(&self) -> Result<Option<Zeroizing<[u8; 64]>>, WalletError> {
        let Some(hex_str) = &self.master_seed_hex else {
            return Ok(None);
        };
        let raw = Zeroizing::new(
            hex::decode(hex_str)
                .map_err(|e| WalletError::Msg(format!("invalid master_seed_hex: {e}")))?,
        );
        let arr: [u8; 64] = raw
            .as_slice()
            .try_into()
            .map_err(|_| WalletError::Msg("master_seed_hex must decode to 64 bytes".into()))?;
        Ok(Some(Zeroizing::new(arr)))
    }

    fn validate_and_normalize(&mut self) -> Result<(), WalletError> {
        if self.keys.len() > MAX_WALLET_KEYS {
            return Err(WalletError::Msg(format!(
                "wallet key count {} exceeds safety limit {MAX_WALLET_KEYS}",
                self.keys.len()
            )));
        }
        let master_seed = self.decode_master_seed()?;
        let _ = self.recovery_mnemonic()?;
        if let Some(sub_idx) = self.subseed_index {
            if sub_idx == 0 {
                return Err(WalletError::Msg(
                    "corrupt wallet: subseed_index must be >= 1".into(),
                ));
            }
            let Some(seed) = master_seed.as_ref() else {
                return Err(WalletError::Msg(
                    "corrupt wallet: sub-seed wallet missing master_seed_hex".into(),
                ));
            };
            if seed.iter().fold(0u8, |acc, &b| acc | b) == 0 {
                return Err(WalletError::Msg(
                    "corrupt wallet: sub-seed wallet master_seed_hex must not be all-zero".into(),
                ));
            }
            if self.mnemonic_entropy_hex.is_some() {
                return Err(WalletError::Msg(
                    "corrupt wallet: sub-seed wallet must not store mnemonic_entropy_hex".into(),
                ));
            }
        }

        // Pass 1 (cheap structural & hash checks): validate all hex decoding, lengths, address
        // commitments, formatted addresses, and HD index uniqueness BEFORE running expensive
        // SQIsign secret-key validation or HD key derivation.
        struct ParsedKeyCheck {
            pos: usize,
            index: Option<u32>,
            pk: [u8; PK_LEN],
            sk: Zeroizing<Vec<u8>>,
        }
        let mut seen_hd_indices: HashSet<u32> = HashSet::with_capacity(self.keys.len());
        let mut parsed_keys: Vec<ParsedKeyCheck> = Vec::with_capacity(self.keys.len());
        for (i, rec) in self.keys.iter().enumerate() {
            let pk = rec
                .pubkey_bytes()
                .map_err(|e| WalletError::Msg(format!("corrupt wallet key[{i}] pubkey: {e}")))?;
            let addr_hash = rec
                .addr_hash()
                .map_err(|e| WalletError::Msg(format!("corrupt wallet key[{i}] addr_hash: {e}")))?;
            let expected_hash = address_hash_from_pubkey(&pk);
            if addr_hash != expected_hash {
                return Err(WalletError::Msg(format!(
                    "corrupt wallet key[{i}]: addr_hash_hex does not match pubkey_hex"
                )));
            }
            let expected_addr = format_address(ADDR_VERSION_SQISIGN_L1, &addr_hash);
            if rec.address != expected_addr {
                return Err(WalletError::Msg(format!(
                    "corrupt wallet key[{i}]: address {:?} does not match derived address {:?}",
                    rec.address, expected_addr
                )));
            }
            let sk_bytes = Zeroizing::new(rec.secret_key_bytes().map_err(|e| {
                WalletError::Msg(format!("corrupt wallet key[{i}] secret key: {e}"))
            })?);
            if master_seed.is_some() {
                if let Some(idx) = rec.index {
                    if !seen_hd_indices.insert(idx) {
                        return Err(WalletError::Msg(format!(
                            "corrupt wallet key[{i}]: duplicate HD derivation index {idx}"
                        )));
                    }
                }
            }
            parsed_keys.push(ParsedKeyCheck {
                pos: i,
                index: rec.index,
                pk,
                sk: sk_bytes,
            });
        }

        // Pass 2 (cryptographic SQIsign checks, parallelized across cores):
        // - For HD-indexed keys, derive directly from `master_seed_hex` and compare `(pk, sk)` in
        //   one step (avoiding redundant `SigningKey::from_bytes` + `public_key()` re-computation
        //   on every valid HD key, cutting load CPU in half while preserving exact corruption
        //   diagnostics on mismatches).
        // - For non-HD / legacy keys, verify `SigningKey::<Level1>::from_bytes` matches `pubkey_hex`.
        let verify_one = |entry: &ParsedKeyCheck| -> Result<(), WalletError> {
            if let (Some(seed), Some(idx)) = (master_seed.as_ref(), entry.index) {
                let child_seed = Zeroizing::new(derive_child_seed(seed, idx));
                let (derived_pk, derived_sk) = generate_keypair_from_seed(*child_seed);
                if derived_pk == entry.pk && derived_sk.as_slice() == entry.sk.as_slice() {
                    return Ok(());
                }
                // Mismatch: validate the stored secret key to emit the exact diagnostic.
                let sk = SigningKey::<Level1>::from_bytes(&entry.sk).map_err(|_| {
                    WalletError::Msg(format!(
                        "corrupt wallet key[{}]: invalid SQIsign Level 1 secret key",
                        entry.pos
                    ))
                })?;
                if sk.public_key().to_bytes().as_slice() != entry.pk.as_slice() {
                    return Err(WalletError::Msg(format!(
                        "corrupt wallet key[{}]: secret_key_hex does not match pubkey_hex",
                        entry.pos
                    )));
                }
                return Err(WalletError::Msg(format!(
                    "corrupt wallet key[{}]: cached HD key at index {} does not match master_seed_hex derivation",
                    entry.pos, idx
                )));
            }
            let sk = SigningKey::<Level1>::from_bytes(&entry.sk).map_err(|_| {
                WalletError::Msg(format!(
                    "corrupt wallet key[{}]: invalid SQIsign Level 1 secret key",
                    entry.pos
                ))
            })?;
            if sk.public_key().to_bytes().as_slice() != entry.pk.as_slice() {
                return Err(WalletError::Msg(format!(
                    "corrupt wallet key[{}]: secret_key_hex does not match pubkey_hex",
                    entry.pos
                )));
            }
            Ok(())
        };

        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(parsed_keys.len())
            .max(1);
        if threads == 1 || parsed_keys.len() < 4 {
            for entry in &parsed_keys {
                verify_one(entry)?;
            }
        } else {
            let chunk_size = parsed_keys.len().div_ceil(threads);
            let first_err: std::sync::Mutex<Option<WalletError>> = std::sync::Mutex::new(None);
            let failed = std::sync::atomic::AtomicBool::new(false);
            std::thread::scope(|scope| {
                for chunk in parsed_keys.chunks(chunk_size) {
                    let first_err_ref = &first_err;
                    let failed_ref = &failed;
                    scope.spawn(move || {
                        for entry in chunk {
                            if failed_ref.load(std::sync::atomic::Ordering::Acquire) {
                                break;
                            }
                            if let Err(e) = verify_one(entry) {
                                failed_ref.store(true, std::sync::atomic::Ordering::Release);
                                let mut guard = first_err_ref.lock().unwrap();
                                if guard.is_none() {
                                    *guard = Some(e);
                                }
                                break;
                            }
                        }
                    });
                }
            });
            if let Some(e) = first_err.into_inner().unwrap() {
                return Err(e);
            }
        }
        if self.is_hd() {
            let max_even = self
                .keys
                .iter()
                .filter_map(|k| k.index)
                .filter(|i| i % 2 == 0)
                .max();
            let max_odd = self
                .keys
                .iter()
                .filter_map(|k| k.index)
                .filter(|i| i % 2 == 1)
                .max();

            // Legacy wallet migration: older wallet files lacked `next_receive_index` /
            // `next_change_index` (both default to 0). Initialize both safely above all existing
            // keys and `next_index` without colliding with any already-derived key.
            let legacy_missing = self.next_change_index == 0
                && (self.next_receive_index == 0 || !self.keys.is_empty());
            if legacy_missing {
                let min_even_from_keys = match max_even {
                    Some(m) => m
                        .checked_add(2)
                        .ok_or_else(|| WalletError::Msg("HD index overflow".into()))?,
                    None => 0,
                };
                let min_even_from_next = if self.next_index.is_multiple_of(2) {
                    self.next_index
                } else {
                    self.next_index
                        .checked_add(1)
                        .ok_or_else(|| WalletError::Msg("HD index overflow".into()))?
                };
                self.next_receive_index = min_even_from_keys.max(min_even_from_next);

                let min_odd_from_keys = match max_odd {
                    Some(m) => m
                        .checked_add(2)
                        .ok_or_else(|| WalletError::Msg("HD index overflow".into()))?,
                    None => 1,
                };
                let min_odd_from_next = if self.next_index % 2 == 1 {
                    self.next_index
                } else {
                    self.next_index
                        .checked_add(1)
                        .ok_or_else(|| WalletError::Msg("HD index overflow".into()))?
                };
                self.next_change_index = min_odd_from_keys.max(min_odd_from_next);
            } else {
                // Enforce parity invariants (receive = even, change = odd).
                if !self.next_receive_index.is_multiple_of(2) {
                    self.next_receive_index = self
                        .next_receive_index
                        .checked_add(1)
                        .ok_or_else(|| WalletError::Msg("HD index overflow".into()))?;
                }
                if self.next_change_index % 2 != 1 {
                    self.next_change_index = self
                        .next_change_index
                        .checked_add(1)
                        .ok_or_else(|| WalletError::Msg("HD index overflow".into()))?;
                }
                if self.next_receive_index == 0 {
                    if let Some(m) = max_even {
                        self.next_receive_index = m
                            .checked_add(2)
                            .ok_or_else(|| WalletError::Msg("HD index overflow".into()))?;
                    }
                }
            }
            self.sync_next_index();
        } else if let Some(max_idx) = self.keys.iter().filter_map(|k| k.index).max() {
            let min_next = max_idx
                .checked_add(1)
                .ok_or_else(|| WalletError::Msg("HD index overflow".into()))?;
            if self.next_index < min_next {
                self.next_index = min_next;
            }
        }
        for (i, vault) in self.multisig_vaults.iter().enumerate() {
            vault
                .validate()
                .map_err(|e| WalletError::Msg(format!("corrupt multisig_vaults[{i}]: {e}")))?;
        }
        Ok(())
    }

    /// Return (or derive if HD) the primary cosigner key used for multisig setup.
    ///
    /// For HD wallets this is always deterministic HD index `0`, so standard 24-word recovery
    /// always restores the exact cosigner key. For legacy non-HD wallets, returns the first
    /// existing key (or generates one if empty).
    pub fn ensure_primary_cosigner_key(&mut self) -> Result<KeyRecord, WalletError> {
        if self.is_hd() {
            let rec = self.derive_or_get_hd_key(0)?;
            if self.next_receive_index == 0 {
                self.next_receive_index = 2;
                self.sync_next_index();
            }
            Ok(rec)
        } else if let Some(first) = self.keys.first() {
            Ok(first.clone())
        } else {
            Ok(self.generate_legacy_random_key())
        }
    }

    /// Insert or update a validated persisted multisig vault (keyed by canonical `id`).
    pub fn upsert_multisig_vault(&mut self, vault: MultisigVault) -> Result<(), WalletError> {
        vault.validate()?;
        if let Some(existing) = self.multisig_vaults.iter_mut().find(|v| v.id == vault.id) {
            *existing = vault;
        } else {
            self.multisig_vaults.push(vault);
        }
        Ok(())
    }

    /// Remove a persisted multisig vault by its 64-char hex `id`. Returns `true` if removed.
    pub fn remove_multisig_vault(&mut self, id: &str) -> bool {
        let before = self.multisig_vaults.len();
        self.multisig_vaults.retain(|v| v.id != id);
        self.multisig_vaults.len() != before
    }

    /// Collect all multisig address hashes belonging to every saved `MultisigVault` in this wallet
    /// (including all pre-derived rotating pool addresses) for vault-change identification.
    pub fn all_saved_vault_addr_hashes(&self) -> HashSet<Hash32> {
        let mut hashes = HashSet::new();
        for vault in &self.multisig_vaults {
            if let Ok(descs) = vault.all_descriptors_up_to(vault.pool_size()) {
                for (_, h, _) in descs {
                    hashes.insert(h);
                }
            } else if let Ok(h) = vault.addr_hash() {
                hashes.insert(h);
            }
        }
        hashes
    }

    /// Return a zeroized opaque [`HdRescanSeed`] handle for deriving HD keys off-lock in a
    /// background rescan worker, or `Ok(None)` for legacy non-HD wallets.
    pub fn hd_rescan_seed(&self) -> Result<Option<HdRescanSeed>, WalletError> {
        Ok(self
            .decode_master_seed()?
            .map(|seed| HdRescanSeed { master_seed: *seed }))
    }

    /// Deterministically derive the SQIsign keypair at HD `index` without mutating the wallet.
    pub fn derive_key_at(&self, index: u32) -> Result<KeyRecord, WalletError> {
        let seed = self
            .hd_rescan_seed()?
            .ok_or_else(|| WalletError::Msg("wallet has no HD master seed".into()))?;
        Ok(seed.derive_key_at(index))
    }

    /// Atomically merge HD keys discovered off-lock (e.g., by a background rescan worker) into
    /// `self`, preserving all existing keys, labels, frozen coins, pending spends, and history.
    ///
    /// - Deduplicates against existing `self.keys` indices and within `new_keys`.
    /// - Enforces [`MAX_WALLET_KEYS`] before mutating `self`.
    /// - Advances `next_receive_index` and `next_change_index` strictly monotonically (never
    ///   moving backward below their current values).
    pub fn merge_discovered_hd_keys(
        &mut self,
        new_keys: Vec<KeyRecord>,
        highest_used_even: Option<u32>,
        highest_used_odd: Option<u32>,
    ) -> Result<HdDiscoveryMerge, WalletError> {
        if !self.is_hd() {
            return Err(WalletError::Msg("wallet has no HD master seed".into()));
        }
        let min_receive = if self.next_receive_index.is_multiple_of(2) {
            self.next_receive_index
        } else {
            self.next_receive_index
                .checked_add(1)
                .ok_or_else(|| WalletError::Msg("HD derivation index overflow".into()))?
        };
        let min_change = if self.next_change_index == 0 {
            1
        } else if self.next_change_index % 2 == 1 {
            self.next_change_index
        } else {
            self.next_change_index
                .checked_add(1)
                .ok_or_else(|| WalletError::Msg("HD derivation index overflow".into()))?
        };

        let mut existing_indices: HashSet<u32> = self.keys.iter().filter_map(|k| k.index).collect();
        let mut to_add: Vec<KeyRecord> = Vec::new();
        for rec in new_keys {
            let idx = rec.index.ok_or_else(|| {
                WalletError::Msg("cannot merge non-HD key into HD discovery".into())
            })?;
            if existing_indices.insert(idx) {
                to_add.push(rec);
            }
        }

        if self.keys.len().saturating_add(to_add.len()) > MAX_WALLET_KEYS {
            return Err(WalletError::Msg(format!(
                "wallet key count {} exceeds safety limit {MAX_WALLET_KEYS}",
                self.keys.len().saturating_add(to_add.len())
            )));
        }

        let computed_receive = match highest_used_even {
            Some(h) => {
                if !h.is_multiple_of(2) {
                    return Err(WalletError::Msg("highest_used_even must be even".into()));
                }
                h.checked_add(2)
                    .ok_or_else(|| WalletError::Msg("HD derivation index overflow".into()))?
            }
            None => {
                if existing_indices.contains(&0) {
                    2
                } else {
                    0
                }
            }
        };
        let computed_change = match highest_used_odd {
            Some(h) => {
                if h % 2 != 1 {
                    return Err(WalletError::Msg("highest_used_odd must be odd".into()));
                }
                h.checked_add(2)
                    .ok_or_else(|| WalletError::Msg("HD derivation index overflow".into()))?
            }
            None => 1,
        };

        let next_receive = computed_receive.max(min_receive);
        let next_change = computed_change.max(min_change);

        let merged_keys = to_add.len();
        if merged_keys > 0 {
            self.keys.extend(to_add);
            self.keys.sort_by_key(|k| (k.index.is_none(), k.index));
        }

        let indices_advanced =
            next_receive != self.next_receive_index || next_change != self.next_change_index;
        self.next_receive_index = next_receive;
        self.next_change_index = next_change;
        self.sync_next_index();

        Ok(HdDiscoveryMerge {
            merged_keys,
            indices_advanced,
        })
    }

    fn derive_or_get_hd_key(&mut self, index: u32) -> Result<KeyRecord, WalletError> {
        if let Some(existing) = self.keys.iter().find(|k| k.index == Some(index)) {
            return Ok(existing.clone());
        }
        let rec = self.derive_key_at(index)?;
        self.keys.push(rec.clone());
        Ok(rec)
    }

    fn generate_legacy_random_key(&mut self) -> KeyRecord {
        let (pk, sk) = generate_keypair();
        let hash = address_hash_from_pubkey(&pk);
        let rec = KeyRecord {
            index: None,
            address: format_address(ADDR_VERSION_SQISIGN_L1, &hash),
            addr_hash_hex: hex::encode(hash),
            pubkey_hex: hex::encode(pk),
            secret_key_hex: hex::encode(&*sk),
        };
        self.keys.push(rec.clone());
        rec
    }

    /// Derive and store the next deterministic receiving address (even HD indices `0, 2, 4, ...`,
    /// incrementing `next_receive_index` by 2), or fall back to OS randomness for legacy non-HD
    /// wallets. Returns `Err` instead of panicking on `u32::MAX` overflow or corrupt master seed.
    pub fn try_next_receive_address(&mut self) -> Result<KeyRecord, WalletError> {
        if self.master_seed_hex.is_some() {
            let idx = self.next_receive_index;
            if !idx.is_multiple_of(2) {
                return Err(WalletError::Msg("HD receive index must be even".into()));
            }
            let next = idx
                .checked_add(2)
                .ok_or_else(|| WalletError::Msg("HD derivation index overflow".into()))?;
            let rec = self.derive_or_get_hd_key(idx)?;
            self.next_receive_index = next;
            self.sync_next_index();
            Ok(rec)
        } else {
            Ok(self.generate_legacy_random_key())
        }
    }

    /// Derive and store the next deterministic internal change address (odd HD indices
    /// `1, 3, 5, ...`, incrementing `next_change_index` by 2), or fall back to OS randomness
    /// for legacy non-HD wallets. Returns `Err` instead of panicking on `u32::MAX` overflow.
    pub fn try_next_change_address(&mut self) -> Result<KeyRecord, WalletError> {
        if self.master_seed_hex.is_some() {
            let idx = if self.next_change_index == 0 {
                1
            } else {
                self.next_change_index
            };
            if idx % 2 != 1 {
                return Err(WalletError::Msg("HD change index must be odd".into()));
            }
            let next = idx
                .checked_add(2)
                .ok_or_else(|| WalletError::Msg("HD derivation index overflow".into()))?;
            let rec = self.derive_or_get_hd_key(idx)?;
            self.next_change_index = next;
            self.sync_next_index();
            Ok(rec)
        } else {
            Ok(self.generate_legacy_random_key())
        }
    }

    /// Derive the next unused receiving address (even HD indices `0, 2, 4, ...`), automatically
    /// skipping any candidate address for which `is_used(&addr_hash)` returns `true` (capped at
    /// [`MAX_UNUSED_SKIP`] skipped addresses so an adversarial predicate cannot loop forever).
    ///
    /// Any skipped already-used HD keys are retained in `self.keys` so the wallet tracks funds
    /// received on another device sharing the same 24-word mnemonic. On cap exceeded or index
    /// overflow, wallet state is rolled back cleanly.
    pub fn try_next_unused_receive_address<F>(
        &mut self,
        mut is_used: F,
    ) -> Result<KeyRecord, WalletError>
    where
        F: FnMut(&Hash32) -> bool,
    {
        if !self.is_hd() {
            for _ in 0..=MAX_UNUSED_SKIP {
                let (pk, sk) = generate_keypair();
                let hash = address_hash_from_pubkey(&pk);
                let rec = KeyRecord {
                    index: None,
                    address: format_address(ADDR_VERSION_SQISIGN_L1, &hash),
                    addr_hash_hex: hex::encode(hash),
                    pubkey_hex: hex::encode(pk),
                    secret_key_hex: hex::encode(&*sk),
                };
                if !is_used(&hash) {
                    self.keys.push(rec.clone());
                    return Ok(rec);
                }
            }
            return Err(WalletError::Msg(format!(
                "exceeded MAX_UNUSED_SKIP ({MAX_UNUSED_SKIP}) already-used addresses without finding an unused address"
            )));
        }

        let orig_recv = self.next_receive_index;
        let orig_next = self.next_index;
        let orig_keys_len = self.keys.len();

        for _ in 0..=MAX_UNUSED_SKIP {
            let rec = match self.try_next_receive_address() {
                Ok(r) => r,
                Err(e) => {
                    self.next_receive_index = orig_recv;
                    self.next_index = orig_next;
                    self.keys.truncate(orig_keys_len);
                    return Err(e);
                }
            };
            let hash = match rec.addr_hash() {
                Ok(h) => h,
                Err(e) => {
                    self.next_receive_index = orig_recv;
                    self.next_index = orig_next;
                    self.keys.truncate(orig_keys_len);
                    return Err(e);
                }
            };
            if !is_used(&hash) {
                return Ok(rec);
            }
        }

        self.next_receive_index = orig_recv;
        self.next_index = orig_next;
        self.keys.truncate(orig_keys_len);
        Err(WalletError::Msg(format!(
            "exceeded MAX_UNUSED_SKIP ({MAX_UNUSED_SKIP}) already-used HD receive addresses without finding an unused address"
        )))
    }

    /// Find or derive the lowest unused even HD receive address at or above `start_index`
    /// (must be even), skipping any address for which `is_used(&addr_hash)` returns `true`
    /// (capped at [`MAX_UNUSED_SKIP`] skipped addresses).
    ///
    /// Returns `(key_record, mutated)` where `mutated` is `true` if a new key was added to
    /// `self.keys` or `self.next_receive_index` advanced (so the caller should persist to disk).
    ///
    /// - Unlike [`Self::try_next_unused_receive_address`], this starts scanning at `start_index`
    ///   rather than `self.next_receive_index`, so stale high cursors cannot cause callers to
    ///   skip unused earlier addresses.
    /// - Any skipped already-used HD keys are retained in `self.keys` (sorted by HD index).
    /// - Advances `self.next_receive_index` monotonically to at least `found_index + 2`.
    /// - For legacy non-HD wallets, falls back to [`Self::try_next_unused_receive_address`].
    /// - On error (odd `start_index`, overflow, or cap exceeded), wallet state is rolled back.
    pub fn try_next_unused_receive_address_from<F>(
        &mut self,
        start_index: u32,
        mut is_used: F,
    ) -> Result<(KeyRecord, bool), WalletError>
    where
        F: FnMut(&Hash32) -> bool,
    {
        if !self.is_hd() {
            let rec = self.try_next_unused_receive_address(is_used)?;
            return Ok((rec, true));
        }
        if !start_index.is_multiple_of(2) {
            return Err(WalletError::Msg("HD receive index must be even".into()));
        }

        let orig_recv = self.next_receive_index;
        let orig_next = self.next_index;
        let orig_keys_len = self.keys.len();

        let mut idx = start_index;
        let mut derived_any = false;
        for _ in 0..=MAX_UNUSED_SKIP {
            let already_had = self.keys.iter().any(|k| k.index == Some(idx));
            let rec = match self.derive_or_get_hd_key(idx) {
                Ok(r) => r,
                Err(e) => {
                    self.next_receive_index = orig_recv;
                    self.next_index = orig_next;
                    self.keys.truncate(orig_keys_len);
                    return Err(e);
                }
            };
            if !already_had {
                derived_any = true;
            }
            let hash = match rec.addr_hash() {
                Ok(h) => h,
                Err(e) => {
                    self.next_receive_index = orig_recv;
                    self.next_index = orig_next;
                    self.keys.truncate(orig_keys_len);
                    return Err(e);
                }
            };
            let next_after = match idx.checked_add(2) {
                Some(n) => n,
                None => {
                    self.next_receive_index = orig_recv;
                    self.next_index = orig_next;
                    self.keys.truncate(orig_keys_len);
                    return Err(WalletError::Msg("HD derivation index overflow".into()));
                }
            };
            if !is_used(&hash) {
                if derived_any {
                    self.keys.sort_by_key(|k| (k.index.is_none(), k.index));
                }
                let mut cursor_advanced = false;
                if next_after > self.next_receive_index {
                    self.next_receive_index = next_after;
                    self.sync_next_index();
                    cursor_advanced = true;
                }
                return Ok((rec, derived_any || cursor_advanced));
            }
            idx = next_after;
        }

        self.next_receive_index = orig_recv;
        self.next_index = orig_next;
        self.keys.truncate(orig_keys_len);
        Err(WalletError::Msg(format!(
            "exceeded MAX_UNUSED_SKIP ({MAX_UNUSED_SKIP}) already-used HD receive addresses without finding an unused address"
        )))
    }

    /// Derive the next unused internal change address (odd HD indices `1, 3, 5, ...`),
    /// automatically skipping any candidate address for which `is_used(&addr_hash)` returns `true`
    /// (capped at [`MAX_UNUSED_SKIP`] skipped addresses).
    ///
    /// Any skipped already-used HD keys are retained in `self.keys` so this wallet tracks change
    /// UTXOs created by another device sharing the same 24-word mnemonic. On cap exceeded or index
    /// overflow, wallet state is rolled back cleanly.
    pub fn try_next_unused_change_address<F>(
        &mut self,
        mut is_used: F,
    ) -> Result<KeyRecord, WalletError>
    where
        F: FnMut(&Hash32) -> bool,
    {
        if !self.is_hd() {
            for _ in 0..=MAX_UNUSED_SKIP {
                let (pk, sk) = generate_keypair();
                let hash = address_hash_from_pubkey(&pk);
                let rec = KeyRecord {
                    index: None,
                    address: format_address(ADDR_VERSION_SQISIGN_L1, &hash),
                    addr_hash_hex: hex::encode(hash),
                    pubkey_hex: hex::encode(pk),
                    secret_key_hex: hex::encode(&*sk),
                };
                if !is_used(&hash) {
                    self.keys.push(rec.clone());
                    return Ok(rec);
                }
            }
            return Err(WalletError::Msg(format!(
                "exceeded MAX_UNUSED_SKIP ({MAX_UNUSED_SKIP}) already-used addresses without finding an unused address"
            )));
        }

        let orig_chg = self.next_change_index;
        let orig_next = self.next_index;
        let orig_keys_len = self.keys.len();

        for _ in 0..=MAX_UNUSED_SKIP {
            let rec = match self.try_next_change_address() {
                Ok(r) => r,
                Err(e) => {
                    self.next_change_index = orig_chg;
                    self.next_index = orig_next;
                    self.keys.truncate(orig_keys_len);
                    return Err(e);
                }
            };
            let hash = match rec.addr_hash() {
                Ok(h) => h,
                Err(e) => {
                    self.next_change_index = orig_chg;
                    self.next_index = orig_next;
                    self.keys.truncate(orig_keys_len);
                    return Err(e);
                }
            };
            if !is_used(&hash) {
                return Ok(rec);
            }
        }

        self.next_change_index = orig_chg;
        self.next_index = orig_next;
        self.keys.truncate(orig_keys_len);
        Err(WalletError::Msg(format!(
            "exceeded MAX_UNUSED_SKIP ({MAX_UNUSED_SKIP}) already-used HD change addresses without finding an unused address"
        )))
    }

    /// Fallible version of [`Wallet::next_address`]: delegates to [`Wallet::try_next_receive_address`],
    /// deriving the next even HD receiving address (`0, 2, 4, ...`).
    pub fn try_next_address(&mut self) -> Result<KeyRecord, WalletError> {
        self.try_next_receive_address()
    }

    /// Derive the next unused receiving address (delegates to [`Wallet::try_next_unused_receive_address`]),
    /// skipping any already-used HD indices up to [`MAX_UNUSED_SKIP`].
    pub fn try_next_unused_address<F>(&mut self, is_used: F) -> Result<KeyRecord, WalletError>
    where
        F: FnMut(&Hash32) -> bool,
    {
        self.try_next_unused_receive_address(is_used)
    }

    /// Derive and store the next deterministic SQIsign Round-3 Level 1 receiving address
    /// (even HD indices `0, 2, 4, ...`), or fall back to OS randomness for legacy non-HD wallets.
    ///
    /// Prefer [`Wallet::try_next_address`] / [`Wallet::try_next_receive_address`] in fallible
    /// contexts to handle `u32::MAX` overflow without panicking.
    pub fn next_address(&mut self) -> KeyRecord {
        self.try_next_address()
            .expect("validated HD master seed must derive key without index overflow")
    }

    /// Alias for [`Wallet::next_address`] retained for backward compatibility.
    /// Deterministically derives the next even HD receiving address whenever the wallet has a master seed.
    pub fn new_address(&mut self) -> KeyRecord {
        self.next_address()
    }

    /// Expand derived HD addresses across both even (receive: `0, 2, 4, ...`) and odd (change:
    /// `1, 3, 5, ...`) chains until BOTH have at least `gap_limit` consecutive unused addresses,
    /// automatically discovering all past receive and change UTXOs after mnemonic recovery.
    ///
    /// Sets `next_receive_index = highest_used_even + 2` (or `2` if only `0` / none used) and
    /// `next_change_index = highest_used_odd + 2` (or `1` if none used), and reconciles
    /// `pending_spent` and `tx_history` against `utxos`.
    pub fn rescan_utxos(
        &mut self,
        utxos: &HashMap<OutPoint, Utxo>,
        gap_limit: u32,
    ) -> Result<RescanSummary, WalletError> {
        let mut by_addr: HashMap<Hash32, Vec<(OutPoint, Utxo)>> = HashMap::new();
        for (op, u) in utxos {
            by_addr
                .entry(u.output.addr_hash)
                .or_default()
                .push((*op, u.clone()));
        }
        let summary = self.rescan_with_query(gap_limit, |batch| {
            let mut out = Vec::new();
            for h in batch {
                if let Some(list) = by_addr.get(h) {
                    out.extend(list.iter().cloned());
                }
            }
            Ok(out)
        })?;
        self.reconcile_with_utxos(utxos);
        Ok(summary)
    }

    /// Batch-query variant of [`Wallet::rescan_utxos`] for RPC clients that query a remote node
    /// for UTXOs belonging to specific address hashes rather than holding the full UTXO set.
    ///
    /// Scans indices `0, 1, 2, 3, ...` across both even (receive) and odd (change) chains until
    /// BOTH `consecutive_unused_even >= gap_limit` AND `consecutive_unused_odd >= gap_limit`.
    /// Prefer [`Wallet::rescan_with_seen_query`] when the node supports `seen_addresses` so spent
    /// historical addresses also reset the BIP-44 gap counter.
    pub fn rescan_with_query<F>(
        &mut self,
        gap_limit: u32,
        query_batch: F,
    ) -> Result<RescanSummary, WalletError>
    where
        F: FnMut(&[Hash32]) -> Result<Vec<(OutPoint, Utxo)>, WalletError>,
    {
        self.rescan_with_seen_query(gap_limit, query_batch, |_| Ok(Vec::new()))
    }

    /// Full BIP-44 gap-limit rescan combining live UTXO lookup (`query_utxos`) with ever-seen
    /// on-chain address lookup (`query_seen`) so 20+ consecutive *spent* receive or change
    /// addresses never terminate recovery prematurely.
    ///
    /// Never moves `next_receive_index` or `next_change_index` backward below their existing
    /// values. Prefer [`Wallet::try_rescan_with_seen_query`] when the seen-address backend returns
    /// a `Result<HashSet<Hash32>, E>`.
    pub fn rescan_with_seen_query<FU, FS>(
        &mut self,
        gap_limit: u32,
        query_utxos: FU,
        mut query_seen: FS,
    ) -> Result<RescanSummary, WalletError>
    where
        FU: FnMut(&[Hash32]) -> Result<Vec<(OutPoint, Utxo)>, WalletError>,
        FS: FnMut(&[Hash32]) -> Result<Vec<Hash32>, WalletError>,
    {
        self.try_rescan_with_seen_query(gap_limit, query_utxos, |batch| {
            query_seen(batch).map(|v| v.into_iter().collect())
        })
    }

    /// Fallible BIP-44 gap-limit rescan combining live UTXO lookup (`query_utxos`) with a
    /// fallible ever-seen address query (`query_seen: FnMut(&[Hash32]) -> Result<HashSet<Hash32>, ES>`).
    ///
    /// - Any storage/RPC error aborts the rescan immediately (rolling back newly derived keys and
    ///   never treating an error as an empty seen set).
    /// - On success, `next_receive_index` and `next_change_index` are strictly monotonic and never
    ///   move backward below their pre-rescan values.
    pub fn try_rescan_with_seen_query<FU, FS, EU, ES>(
        &mut self,
        gap_limit: u32,
        mut query_utxos: FU,
        mut query_seen: FS,
    ) -> Result<RescanSummary, WalletError>
    where
        FU: FnMut(&[Hash32]) -> Result<Vec<(OutPoint, Utxo)>, EU>,
        FS: FnMut(&[Hash32]) -> Result<HashSet<Hash32>, ES>,
        EU: std::fmt::Display,
        ES: std::fmt::Display,
    {
        let mut all_found: HashMap<OutPoint, Utxo> = HashMap::new();
        let mut used_hashes: HashSet<Hash32> = HashSet::new();
        let mut derived_keys: usize = 0;
        let mut highest_used_index: Option<u32> = None;

        // First query all existing keys in one batch (live UTXOs + ever-seen addresses).
        let existing_hashes = self.address_hashes()?;
        if !existing_hashes.is_empty() {
            for (op, u) in query_utxos(&existing_hashes)
                .map_err(|e| WalletError::Msg(format!("rescan UTXO query failed: {e}")))?
            {
                used_hashes.insert(u.output.addr_hash);
                all_found.insert(op, u);
            }
            for h in query_seen(&existing_hashes)
                .map_err(|e| WalletError::Msg(format!("rescan seen-address query failed: {e}")))?
            {
                used_hashes.insert(h);
            }
        }

        if let Some(seed) = self.hd_rescan_seed()? {
            let mut existing_by_idx: HashMap<u32, Hash32> = HashMap::new();
            for k in &self.keys {
                if let Some(idx) = k.index {
                    existing_by_idx.insert(idx, k.addr_hash()?);
                }
            }

            let mut scanner = HdGapScanner::new(gap_limit, &existing_by_idx, &used_hashes)?;
            let mut newly_derived: Vec<KeyRecord> = Vec::new();

            while let Some(batch) = scanner.next_batch(&existing_by_idx)? {
                if self
                    .keys
                    .len()
                    .saturating_add(newly_derived.len())
                    .saturating_add(batch.missing_indices.len())
                    > MAX_WALLET_KEYS
                {
                    return Err(WalletError::Msg(format!(
                        "wallet key count {} exceeds safety limit {MAX_WALLET_KEYS}",
                        self.keys
                            .len()
                            .saturating_add(newly_derived.len())
                            .saturating_add(batch.missing_indices.len())
                    )));
                }

                let mut query_hashes: Vec<Hash32> = Vec::with_capacity(batch.missing_indices.len());
                for &idx in &batch.missing_indices {
                    let rec = seed.derive_key_at(idx);
                    let h = rec.addr_hash()?;
                    existing_by_idx.insert(idx, h);
                    query_hashes.push(h);
                    newly_derived.push(rec);
                }

                if !query_hashes.is_empty() {
                    for (op, u) in query_utxos(&query_hashes)
                        .map_err(|e| WalletError::Msg(format!("rescan UTXO query failed: {e}")))?
                    {
                        used_hashes.insert(u.output.addr_hash);
                        all_found.insert(op, u);
                    }
                    for h in query_seen(&query_hashes).map_err(|e| {
                        WalletError::Msg(format!("rescan seen-address query failed: {e}"))
                    })? {
                        used_hashes.insert(h);
                    }
                }

                scanner.apply_batch(&batch, &existing_by_idx, &used_hashes);
            }

            let merge = self.merge_discovered_hd_keys(
                newly_derived,
                scanner.highest_used_even(),
                scanner.highest_used_odd(),
            )?;
            derived_keys = merge.merged_keys;
            highest_used_index = scanner.highest_used_index();
        }

        self.reconcile_with_utxos(&all_found);

        let total_balance = all_found
            .values()
            .fold(0u64, |acc, u| acc.saturating_add(u.output.amount));

        Ok(RescanSummary {
            derived_keys,
            matched_utxos: all_found.len(),
            total_balance,
            highest_used_index,
        })
    }

    /// Inspect a wallet file on disk without needing a passphrase to check if it is encrypted.
    pub fn is_encrypted_file(path: &Path) -> Result<bool, WalletError> {
        #[derive(Deserialize)]
        struct EncryptedFlagProbe {
            #[serde(default)]
            encrypted: Option<serde_json::Value>,
        }

        let data = read_bounded_utf8_zeroizing(path, MAX_WALLET_FILE_BYTES, "wallet")?;
        let probe: EncryptedFlagProbe = serde_json::from_str(&data)?;
        Ok(probe
            .encrypted
            .as_ref()
            .and_then(|v| v.as_bool())
            .unwrap_or(false))
    }

    /// Load an unencrypted wallet from `path`, or return an empty default wallet if `path`
    /// does not exist. Returns [`WalletError::EncryptedWalletRequiresPassphrase`] if the file
    /// on disk is passphrase-encrypted.
    ///
    /// Supports both the unified envelope format (`"encrypted": false`) and legacy raw JSON files.
    pub fn load_or_create(path: &Path) -> Result<Self, WalletError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        Self::load(path, None)
    }

    /// Unified wallet loader: handles encrypted envelopes (when `passphrase` is `Some`),
    /// unencrypted envelopes (`"encrypted": false`), and legacy raw JSON wallet files.
    ///
    /// Enforces a strict file-size cap (`MAX_WALLET_FILE_BYTES`) and parses JSON in a single pass.
    pub fn load(path: &Path, passphrase: Option<&str>) -> Result<Self, WalletError> {
        let mut wallet = Self::load_unvalidated(path, passphrase)?;
        wallet.validate_and_normalize()?;
        Ok(wallet)
    }

    /// Verify that a freshly saved/staged wallet file on disk is readable and decryptable with
    /// `passphrase` without re-running expensive SQIsign key derivation.
    pub(crate) fn verify_saved_wallet_readable(
        path: &Path,
        passphrase: Option<&str>,
    ) -> Result<(), WalletError> {
        let _wallet = Self::load_unvalidated(path, passphrase)?;
        Ok(())
    }

    fn load_unvalidated(path: &Path, passphrase: Option<&str>) -> Result<Self, WalletError> {
        #[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
        struct WalletFileRaw {
            #[serde(default)]
            #[zeroize(skip)]
            version: Option<u32>,
            #[serde(default)]
            #[zeroize(skip)]
            encrypted: Option<bool>,
            #[serde(default)]
            #[zeroize(skip)]
            kdf: Option<String>,
            #[serde(default)]
            #[zeroize(skip)]
            kdf_m_cost: Option<u32>,
            #[serde(default)]
            #[zeroize(skip)]
            kdf_t_cost: Option<u32>,
            #[serde(default)]
            #[zeroize(skip)]
            kdf_p_cost: Option<u32>,
            #[serde(default)]
            #[zeroize(skip)]
            salt_hex: Option<String>,
            #[serde(default)]
            #[zeroize(skip)]
            nonce_hex: Option<String>,
            #[serde(default)]
            #[zeroize(skip)]
            ciphertext_hex: Option<String>,
            #[serde(default)]
            wallet: Option<Wallet>,

            // Legacy top-level Wallet fields (present only in pre-envelope wallet JSON)
            #[serde(default)]
            master_seed_hex: Option<String>,
            #[serde(default)]
            mnemonic_entropy_hex: Option<String>,
            #[serde(default)]
            #[zeroize(skip)]
            subseed_index: Option<u32>,
            #[serde(default)]
            #[zeroize(skip)]
            next_index: u32,
            #[serde(default)]
            #[zeroize(skip)]
            next_receive_index: u32,
            #[serde(default)]
            #[zeroize(skip)]
            next_change_index: u32,
            #[serde(default)]
            keys: Option<Vec<KeyRecord>>,
            #[serde(default)]
            #[zeroize(skip)]
            pending_spent: HashSet<OutPoint>,
            #[serde(default)]
            #[zeroize(skip)]
            tx_history: Vec<TxHistoryEntry>,
            #[serde(default)]
            #[zeroize(skip)]
            frozen_outpoints: HashSet<OutPoint>,
            #[serde(default)]
            #[zeroize(skip)]
            labels: HashMap<String, String>,
            #[serde(default)]
            #[zeroize(skip)]
            pending_tx_raw: HashMap<String, String>,
            #[serde(default)]
            #[zeroize(skip)]
            tx_statuses: HashMap<String, String>,
            #[serde(default)]
            #[zeroize(skip)]
            multisig_vaults: Vec<MultisigVault>,
        }

        let data = read_bounded_utf8_zeroizing(path, MAX_WALLET_FILE_BYTES, "wallet")?;
        let mut raw: WalletFileRaw = serde_json::from_str(&data)?;

        if let Some(is_encrypted) = raw.encrypted {
            let version = raw
                .version
                .ok_or_else(|| WalletError::Msg("wallet envelope missing version".into()))?;
            if is_encrypted {
                let pass = passphrase.ok_or(WalletError::EncryptedWalletRequiresPassphrase)?;
                let env = WalletFileEnvelope {
                    version,
                    encrypted: true,
                    kdf: raw.kdf.take(),
                    kdf_m_cost: raw.kdf_m_cost,
                    kdf_t_cost: raw.kdf_t_cost,
                    kdf_p_cost: raw.kdf_p_cost,
                    salt_hex: raw.salt_hex.take(),
                    nonce_hex: raw.nonce_hex.take(),
                    ciphertext_hex: raw.ciphertext_hex.take(),
                    wallet: None,
                };
                return Self::decrypt_envelope_unvalidated(&env, pass);
            }
            if version != WALLET_FORMAT_VERSION {
                return Err(WalletError::Msg(format!(
                    "unsupported wallet format version {version}"
                )));
            }
            return raw.wallet.take().ok_or_else(|| {
                WalletError::Msg("unencrypted wallet envelope missing payload".into())
            });
        }

        // Backward compatibility: legacy unencrypted wallet JSON with top-level `keys`.
        let keys = raw
            .keys
            .take()
            .ok_or_else(|| WalletError::Msg("wallet JSON missing required `keys` field".into()))?;
        Ok(Wallet {
            master_seed_hex: raw.master_seed_hex.take(),
            mnemonic_entropy_hex: raw.mnemonic_entropy_hex.take(),
            subseed_index: raw.subseed_index,
            next_index: raw.next_index,
            next_receive_index: raw.next_receive_index,
            next_change_index: raw.next_change_index,
            keys,
            pending_spent: std::mem::take(&mut raw.pending_spent),
            tx_history: std::mem::take(&mut raw.tx_history),
            frozen_outpoints: std::mem::take(&mut raw.frozen_outpoints),
            labels: std::mem::take(&mut raw.labels),
            pending_tx_raw: std::mem::take(&mut raw.pending_tx_raw),
            tx_statuses: std::mem::take(&mut raw.tx_statuses),
            multisig_vaults: std::mem::take(&mut raw.multisig_vaults),
        })
    }

    /// Save wallet unencrypted in the unified JSON envelope (`"encrypted": false`) using an
    /// atomic write with Unix `0600` permissions.
    pub fn save(&self, path: &Path) -> Result<(), WalletError> {
        let env = WalletFileEnvelope {
            version: WALLET_FORMAT_VERSION,
            encrypted: false,
            kdf: None,
            kdf_m_cost: None,
            kdf_t_cost: None,
            kdf_p_cost: None,
            salt_hex: None,
            nonce_hex: None,
            ciphertext_hex: None,
            wallet: Some(self.clone()),
        };
        let json = Zeroizing::new(serde_json::to_vec_pretty(&env)?);
        write_file_atomic_0600(path, &json)
    }

    /// Encrypt and save the wallet at rest using Argon2id KDF + ChaCha20-Poly1305 AEAD.
    ///
    /// Uses a fresh random 16-byte salt and 12-byte nonce on every save, binds header/KDF
    /// parameters as AAD, zeroizes intermediate key material and plaintext JSON, and writes
    /// atomically with Unix `0600` permissions.
    pub fn save_encrypted(&self, path: &Path, passphrase: &str) -> Result<(), WalletError> {
        if passphrase.is_empty() {
            return Err(WalletError::EncryptionFailed(
                "passphrase cannot be empty".into(),
            ));
        }

        let mut salt = [0u8; SALT_LEN];
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce_bytes);

        let derived_key = derive_argon2id_key(
            passphrase.as_bytes(),
            &salt,
            ARGON2_M_COST,
            ARGON2_T_COST,
            ARGON2_P_COST,
        )?;

        let salt_hex = hex::encode(salt);
        let nonce_hex = hex::encode(nonce_bytes);
        let aad = build_envelope_aad(
            WALLET_FORMAT_VERSION,
            ARGON2_M_COST,
            ARGON2_T_COST,
            ARGON2_P_COST,
            &salt_hex,
        );

        let plaintext = Zeroizing::new(serde_json::to_vec(self)?);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*derived_key));
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext.as_slice(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                WalletError::EncryptionFailed("ChaCha20-Poly1305 encryption failed".into())
            })?;

        let env = WalletFileEnvelope {
            version: WALLET_FORMAT_VERSION,
            encrypted: true,
            kdf: Some("argon2id".to_string()),
            kdf_m_cost: Some(ARGON2_M_COST),
            kdf_t_cost: Some(ARGON2_T_COST),
            kdf_p_cost: Some(ARGON2_P_COST),
            salt_hex: Some(salt_hex),
            nonce_hex: Some(nonce_hex),
            ciphertext_hex: Some(hex::encode(ciphertext)),
            wallet: None,
        };
        let json = serde_json::to_vec_pretty(&env)?;
        write_file_atomic_0600(path, &json)
    }

    /// Load and decrypt an Argon2id + ChaCha20-Poly1305 encrypted wallet file.
    ///
    /// Rejects wrong passphrases, tampered ciphertext, and tampered KDF metadata with
    /// [`WalletError::DecryptionFailed`].
    pub fn load_encrypted(path: &Path, passphrase: &str) -> Result<Self, WalletError> {
        let data = read_bounded_utf8_zeroizing(path, MAX_WALLET_FILE_BYTES, "wallet")?;
        let env: WalletFileEnvelope = serde_json::from_str(&data)?;
        if !env.encrypted {
            return Err(WalletError::Msg("wallet file is not encrypted".into()));
        }
        Self::decrypt_envelope(&env, passphrase)
    }

    /// Convenience saver that encrypts when `passphrase` is `Some` or saves plaintext when `None`.
    pub fn save_with_passphrase(
        &self,
        path: &Path,
        passphrase: Option<&str>,
    ) -> Result<(), WalletError> {
        match passphrase {
            Some(pass) => self.save_encrypted(path, pass),
            None => self.save(path),
        }
    }

    fn decrypt_envelope(env: &WalletFileEnvelope, passphrase: &str) -> Result<Self, WalletError> {
        let mut wallet = Self::decrypt_envelope_unvalidated(env, passphrase)?;
        wallet.validate_and_normalize()?;
        Ok(wallet)
    }

    fn decrypt_envelope_unvalidated(
        env: &WalletFileEnvelope,
        passphrase: &str,
    ) -> Result<Self, WalletError> {
        if env.version != WALLET_FORMAT_VERSION {
            return Err(WalletError::Msg(format!(
                "unsupported wallet format version {}",
                env.version
            )));
        }
        if env.kdf.as_deref() != Some("argon2id") {
            return Err(WalletError::DecryptionFailed);
        }
        let m_cost = env.kdf_m_cost.ok_or(WalletError::DecryptionFailed)?;
        let t_cost = env.kdf_t_cost.ok_or(WalletError::DecryptionFailed)?;
        let p_cost = env.kdf_p_cost.ok_or(WalletError::DecryptionFailed)?;
        if m_cost == 0
            || m_cost > MAX_ARGON2_M_COST
            || t_cost == 0
            || t_cost > MAX_ARGON2_T_COST
            || p_cost == 0
            || p_cost > MAX_ARGON2_P_COST
        {
            return Err(WalletError::DecryptionFailed);
        }

        let salt_hex = env
            .salt_hex
            .as_deref()
            .ok_or(WalletError::DecryptionFailed)?;
        let nonce_hex = env
            .nonce_hex
            .as_deref()
            .ok_or(WalletError::DecryptionFailed)?;
        let ciphertext_hex = env
            .ciphertext_hex
            .as_deref()
            .ok_or(WalletError::DecryptionFailed)?;

        let salt: [u8; SALT_LEN] = hex::decode(salt_hex)
            .map_err(|_| WalletError::DecryptionFailed)?
            .try_into()
            .map_err(|_| WalletError::DecryptionFailed)?;
        let nonce_bytes: [u8; NONCE_LEN] = hex::decode(nonce_hex)
            .map_err(|_| WalletError::DecryptionFailed)?
            .try_into()
            .map_err(|_| WalletError::DecryptionFailed)?;
        let ciphertext = hex::decode(ciphertext_hex).map_err(|_| WalletError::DecryptionFailed)?;

        let derived_key = derive_argon2id_key(passphrase.as_bytes(), &salt, m_cost, t_cost, p_cost)
            .map_err(|_| WalletError::DecryptionFailed)?;

        let aad = build_envelope_aad(env.version, m_cost, t_cost, p_cost, salt_hex);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&*derived_key));
        let nonce = Nonce::from_slice(&nonce_bytes);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: ciphertext.as_slice(),
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| WalletError::DecryptionFailed)?,
        );

        let wallet: Wallet =
            serde_json::from_slice(&plaintext).map_err(|_| WalletError::DecryptionFailed)?;
        Ok(wallet)
    }

    pub fn address_hashes(&self) -> Result<Vec<Hash32>, WalletError> {
        self.keys.iter().map(KeyRecord::addr_hash).collect()
    }

    /// Record a locally broadcast outgoing transaction to a v1 address so its spent UTXOs are locked in
    /// `pending_spent` (preventing accidental double-spends during the 5-minute block interval)
    /// and logged in `tx_history`. Idempotent by `txid`.
    pub fn record_pending_tx(
        &mut self,
        tx: &Transaction,
        recipient_hash: Hash32,
        amount: u64,
        fee: u64,
    ) {
        self.record_pending_tx_to(tx, ADDR_VERSION_SQISIGN_L1, recipient_hash, amount, fee);
    }

    /// Version-aware variant of [`Wallet::record_pending_tx`] supporting both `xsl1:` and `xsl2:` recipients.
    pub fn record_pending_tx_to(
        &mut self,
        tx: &Transaction,
        recipient_version: u8,
        recipient_hash: Hash32,
        amount: u64,
        fee: u64,
    ) {
        self.record_pending_tx_with_label(
            tx,
            format_address(recipient_version, &recipient_hash),
            amount,
            fee,
        );
    }

    /// Record a locally broadcast outgoing transaction with an explicit recipient label
    /// (used for both single-recipient and multi-recipient batch transactions).
    pub fn record_pending_tx_with_label(
        &mut self,
        tx: &Transaction,
        recipient_address: String,
        amount: u64,
        fee: u64,
    ) {
        for op in &tx.inputs {
            self.pending_spent.insert(*op);
        }
        let txid_hex = hex::encode(tx.txid());
        self.pending_tx_raw
            .insert(txid_hex.clone(), hex::encode(tx.to_bytes()));
        if self.tx_history.iter().any(|e| e.txid_hex == txid_hex) {
            return;
        }
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.tx_history.push(TxHistoryEntry {
            txid_hex,
            direction: TxDirection::Sent,
            recipient_address,
            amount,
            fee,
            timestamp,
            confirmed: false,
            spent_outpoints: tx.inputs.clone(),
        });
    }

    /// Record an Ownership-Proven FSS-RBF fee bump replacing `old_txid` with `new_tx`.
    /// Marks the superseded entry in `tx_statuses` so it is never falsely shown as confirmed.
    pub fn record_rbf_bump(
        &mut self,
        old_txid: Hash32,
        new_tx: &Transaction,
        recipient_address: String,
        amount: u64,
        fee: u64,
    ) {
        let old_hex = hex::encode(old_txid);
        let new_hex = hex::encode(new_tx.txid());
        self.pending_tx_raw.remove(&old_hex);
        self.tx_statuses
            .insert(old_hex, format!("replaced:{new_hex}"));
        for op in &new_tx.inputs {
            self.pending_spent.insert(*op);
        }
        self.pending_tx_raw
            .insert(new_hex.clone(), hex::encode(new_tx.to_bytes()));
        if !self.tx_history.iter().any(|e| e.txid_hex == new_hex) {
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            self.tx_history.push(TxHistoryEntry {
                txid_hex: new_hex,
                direction: TxDirection::Sent,
                recipient_address,
                amount,
                fee,
                timestamp,
                confirmed: false,
                spent_outpoints: new_tx.inputs.clone(),
            });
        }
    }

    /// Statuses indicating a transaction was invalidated by consensus/replacement rather than
    /// merely unlocked locally. `"abandoned"` is intentionally **not** included here because
    /// on-chain confirmation must always win over local abandonment.
    fn is_terminal_invalidated_status(status: &str) -> bool {
        status == "dropped_reorg" || status.starts_with("replaced:")
    }

    /// Any non-active local status (`"abandoned"`, `"dropped_reorg"`, or `"replaced:*"`) used
    /// when determining whether a local unconfirmed entry should hold `pending_spent` locks.
    fn is_inactive_local_status(status: &str) -> bool {
        status == "abandoned" || Self::is_terminal_invalidated_status(status)
    }

    /// Reconcile `pending_spent` and `tx_history` against the active chain UTXO set.
    ///
    /// Guards against positional-`OutPoint` reorg false-confirmations while keeping on-chain
    /// confirmation authoritative over local `"abandoned"` flags:
    /// - Entries explicitly marked `replaced:*` or `dropped_reorg` in `tx_statuses` are never
    ///   flipped to `confirmed = true` by input disappearance alone.
    /// - Entries marked `"abandoned"` are never treated as terminal against on-chain
    ///   confirmation: if any live UTXO in `utxos` carries the entry's `txid` or
    ///   `is_tx_confirmed(txid) == Some(true)`, reconciliation promotes the entry back to
    ///   `confirmed = true` and clears `"abandoned"` from `tx_statuses`. Without positive
    ///   on-chain confirmation, `"abandoned"` entries remain unconfirmed and unlocked so a
    ///   competing respend of their inputs cannot falsely confirm them.
    /// - When a pending tx has a stored `pending_tx_raw` with an expected change output owned by
    ///   this wallet, verifies that a live UTXO with matching `txid` exists (or was already spent
    ///   downstream); if the input disappeared due to a reorg without our tx confirming, marks it
    ///   `"dropped_reorg"` instead of falsely marking it confirmed!
    pub fn reconcile_with_utxos(&mut self, utxos: &HashMap<OutPoint, Utxo>) {
        self.reconcile_with_utxos_and_check_at_height(utxos, None, |_| None);
    }

    /// Height-aware variant of [`Wallet::reconcile_with_utxos`]: when `chain_height` is `Some(h)`,
    /// any pending spend whose inputs include an outpoint with `op.height > h` is preserved
    /// untouched (never falsely confirmed, marked `"dropped_reorg"`, or unlocked) while the node
    /// is still syncing behind `op.height`.
    pub fn reconcile_with_utxos_at_height(
        &mut self,
        utxos: &HashMap<OutPoint, Utxo>,
        chain_height: Option<u64>,
    ) {
        self.reconcile_with_utxos_and_check_at_height(utxos, chain_height, |_| None);
    }

    /// Reconcile `pending_spent` and `tx_history` against `utxos` with an optional on-chain
    /// tx-confirmation probe `is_tx_confirmed(txid_hex) -> Option<bool>` (`Some(true)` = confirmed,
    /// `Some(false)` = definitely not on-chain, `None` = unknown e.g. `--txindex` disabled).
    pub fn reconcile_with_utxos_and_check<F>(
        &mut self,
        utxos: &HashMap<OutPoint, Utxo>,
        is_tx_confirmed: F,
    ) where
        F: FnMut(&str) -> Option<bool>,
    {
        self.reconcile_with_utxos_and_check_at_height(utxos, None, is_tx_confirmed);
    }

    /// Height-aware variant of [`Wallet::reconcile_with_utxos_and_check`].
    pub fn reconcile_with_utxos_and_check_at_height<F>(
        &mut self,
        utxos: &HashMap<OutPoint, Utxo>,
        chain_height: Option<u64>,
        mut is_tx_confirmed: F,
    ) where
        F: FnMut(&str) -> Option<bool>,
    {
        let owned_hashes: HashSet<Hash32> = self
            .keys
            .iter()
            .filter_map(|k| k.addr_hash().ok())
            .collect();
        let live_txids: HashSet<Hash32> = utxos.values().map(|u| u.txid).collect();

        let mut live_pending_ops: HashSet<OutPoint> = HashSet::new();
        let mut dead_ops: HashSet<OutPoint> = HashSet::new();
        let mut ahead_ops: HashSet<OutPoint> = HashSet::new();

        for entry in &mut self.tx_history {
            let txid_bytes: Option<Hash32> = hex::decode(&entry.txid_hex)
                .ok()
                .and_then(|b| b.try_into().ok());
            let confirmed_by_utxo = txid_bytes.is_some_and(|id| live_txids.contains(&id));
            let status = self.tx_statuses.get(&entry.txid_hex).map(String::as_str);

            // On-chain confirmation ALWAYS wins over `"abandoned"`: promote back to confirmed
            // whenever a live UTXO carries this txid or the node confirms it on-chain. Without
            // positive on-chain confirmation, keep it abandoned & unlocked so a respend of its
            // inputs by another tx never falsely marks it confirmed.
            if !entry.confirmed && status == Some("abandoned") {
                if confirmed_by_utxo || is_tx_confirmed(&entry.txid_hex) == Some(true) {
                    entry.confirmed = true;
                    self.tx_statuses.remove(&entry.txid_hex);
                }
                self.pending_tx_raw.remove(&entry.txid_hex);
                dead_ops.extend(entry.spent_outpoints.iter().copied());
                continue;
            }

            if entry.spent_outpoints.is_empty() {
                if !entry.confirmed
                    && !status.is_some_and(Self::is_terminal_invalidated_status)
                    && (confirmed_by_utxo || is_tx_confirmed(&entry.txid_hex) == Some(true))
                {
                    entry.confirmed = true;
                    self.tx_statuses.remove(&entry.txid_hex);
                    self.pending_tx_raw.remove(&entry.txid_hex);
                } else if entry.confirmed && status == Some("abandoned") {
                    self.tx_statuses.remove(&entry.txid_hex);
                }
                continue;
            }
            let has_ahead_input =
                chain_height.is_some_and(|h| entry.spent_outpoints.iter().any(|op| op.height > h));

            if let Some(status) = status {
                if !entry.confirmed && Self::is_terminal_invalidated_status(status) {
                    self.pending_tx_raw.remove(&entry.txid_hex);
                    dead_ops.extend(entry.spent_outpoints.iter().copied());
                    continue;
                }
            }

            // While the node is behind an input's creation height, we cannot determine whether
            // this tx confirmed or was dropped — preserve its existing state and pending locks.
            if has_ahead_input {
                if !entry.confirmed {
                    ahead_ops.extend(entry.spent_outpoints.iter().copied());
                }
                continue;
            }

            let live_count = entry
                .spent_outpoints
                .iter()
                .filter(|op| utxos.contains_key(op))
                .count();
            let all_inputs_live = live_count == entry.spent_outpoints.len();
            let all_inputs_gone = live_count == 0;

            // Re-verify previously confirmed entries in case a chain reorg invalidated them
            // (either spent inputs reappeared unspent in `utxos`, or the node explicitly reports
            // `is_tx_confirmed == Some(false)`).
            if entry.confirmed {
                let probe = is_tx_confirmed(&entry.txid_hex);
                if live_count > 0 || probe == Some(false) {
                    entry.confirmed = false;
                    if !all_inputs_live {
                        // At least one input is spent on the competing chain without this tx
                        // confirming -> permanently dropped/conflicted.
                        self.tx_statuses
                            .insert(entry.txid_hex.clone(), "dropped_reorg".into());
                        self.pending_tx_raw.remove(&entry.txid_hex);
                        dead_ops.extend(entry.spent_outpoints.iter().copied());
                    } else if self.tx_statuses.get(&entry.txid_hex).map(String::as_str)
                        == Some("dropped_reorg")
                    {
                        self.tx_statuses.remove(&entry.txid_hex);
                    }
                } else if self.tx_statuses.get(&entry.txid_hex).map(String::as_str)
                    == Some("abandoned")
                {
                    self.tx_statuses.remove(&entry.txid_hex);
                }
                continue;
            }

            // Still pending with all inputs live on-chain: keep inputs locked.
            if all_inputs_live {
                live_pending_ops.extend(entry.spent_outpoints.iter().copied());
                continue;
            }

            // Partial input disappearance (`0 < live_count < spent_outpoints.len()`): because UTXO
            // transactions are atomic, this pending tx is permanently dead/conflicted (at least one
            // input was spent by a competing tx). Mark it dropped and release its surviving live
            // inputs from `pending_spent`.
            if !all_inputs_gone {
                self.tx_statuses
                    .insert(entry.txid_hex.clone(), "dropped_reorg".into());
                self.pending_tx_raw.remove(&entry.txid_hex);
                dead_ops.extend(entry.spent_outpoints.iter().copied());
                continue;
            }

            // Explicit node confirmation status wins when available (e.g. `--txindex`).
            match is_tx_confirmed(&entry.txid_hex) {
                Some(true) => {
                    entry.confirmed = true;
                    self.pending_tx_raw.remove(&entry.txid_hex);
                    continue;
                }
                Some(false) => {
                    // Inputs vanished (e.g. positional OutPoint moved during a 1-block reorg)
                    // without this tx confirming on-chain.
                    self.tx_statuses
                        .insert(entry.txid_hex.clone(), "dropped_reorg".into());
                    self.pending_tx_raw.remove(&entry.txid_hex);
                    continue;
                }
                None => {}
            }

            // Fallback when node lacks `--txindex`: if this tx had a wallet-owned change output
            // AND none of our live UTXOs carry its `txid`, check whether its inputs were moved
            // by a reorg (same txid absent from live UTXOs while raw tx expected change).
            let mut confirmed_ok = true;
            if let (Some(txid_arr), Some(raw_hex)) =
                (txid_bytes, self.pending_tx_raw.get(&entry.txid_hex))
            {
                if let Ok(raw) = hex::decode(raw_hex) {
                    if let Ok(tx) = Transaction::from_bytes(&raw) {
                        let expects_wallet_output = tx
                            .outputs
                            .iter()
                            .any(|o| owned_hashes.contains(&o.addr_hash));
                        if expects_wallet_output && !live_txids.contains(&txid_arr) {
                            // If all live UTXOs are owned and our expected change output never
                            // appeared, this tx was likely invalidated by a reorg or conflict.
                            confirmed_ok = false;
                            self.tx_statuses
                                .insert(entry.txid_hex.clone(), "dropped_reorg".into());
                        }
                    }
                }
            }

            if confirmed_ok {
                entry.confirmed = true;
            }
            self.pending_tx_raw.remove(&entry.txid_hex);
        }

        // Retain only live UTXOs that are not exclusively owned by dead/conflicted/replaced txs,
        // plus any outpoint whose height exceeds `chain_height` (or belongs to an ahead pending tx).
        self.pending_spent.retain(|op| {
            if chain_height.is_some_and(|h| op.height > h) || ahead_ops.contains(op) {
                return true;
            }
            utxos.contains_key(op) && (!dead_ops.contains(op) || live_pending_ops.contains(op))
        });
    }

    /// Reconcile `pending_spent` and `tx_history` using only the set of currently live
    /// `OutPoint`s owned by this wallet (handy for RPC-based CLI clients).
    pub fn reconcile_with_owned_outpoints(&mut self, live_outpoints: &HashSet<OutPoint>) {
        self.reconcile_with_owned_outpoints_at_height(live_outpoints, None);
    }

    /// Height-aware variant of [`Wallet::reconcile_with_owned_outpoints`]: when `chain_height` is
    /// `Some(h)`, any pending-spent outpoint with `op.height > h` (and any tx spending such an
    /// outpoint) is preserved untouched rather than falsely marked confirmed or `"dropped_reorg"`
    /// while the node is behind.
    pub fn reconcile_with_owned_outpoints_at_height(
        &mut self,
        live_outpoints: &HashSet<OutPoint>,
        chain_height: Option<u64>,
    ) {
        self.reconcile_with_owned_outpoints_and_check_at_height(
            live_outpoints,
            chain_height,
            |_| None,
        );
    }

    /// Height-aware variant of [`Wallet::reconcile_with_owned_outpoints`] with an optional
    /// on-chain tx-confirmation probe `is_tx_confirmed(txid_hex) -> Option<bool>`.
    ///
    /// On-chain confirmation (`Some(true)`) always wins over `"abandoned"`.
    pub fn reconcile_with_owned_outpoints_and_check_at_height<F>(
        &mut self,
        live_outpoints: &HashSet<OutPoint>,
        chain_height: Option<u64>,
        mut is_tx_confirmed: F,
    ) where
        F: FnMut(&str) -> Option<bool>,
    {
        let mut live_pending_ops: HashSet<OutPoint> = HashSet::new();
        let mut dead_ops: HashSet<OutPoint> = HashSet::new();
        let mut ahead_ops: HashSet<OutPoint> = HashSet::new();

        for entry in &mut self.tx_history {
            let status = self.tx_statuses.get(&entry.txid_hex).map(String::as_str);

            if !entry.confirmed && status == Some("abandoned") {
                if is_tx_confirmed(&entry.txid_hex) == Some(true) {
                    entry.confirmed = true;
                    self.tx_statuses.remove(&entry.txid_hex);
                }
                self.pending_tx_raw.remove(&entry.txid_hex);
                dead_ops.extend(entry.spent_outpoints.iter().copied());
                continue;
            }

            if entry.spent_outpoints.is_empty() {
                if !entry.confirmed
                    && !status.is_some_and(Self::is_terminal_invalidated_status)
                    && is_tx_confirmed(&entry.txid_hex) == Some(true)
                {
                    entry.confirmed = true;
                    self.tx_statuses.remove(&entry.txid_hex);
                    self.pending_tx_raw.remove(&entry.txid_hex);
                } else if entry.confirmed && status == Some("abandoned") {
                    self.tx_statuses.remove(&entry.txid_hex);
                }
                continue;
            }
            let has_ahead_input =
                chain_height.is_some_and(|h| entry.spent_outpoints.iter().any(|op| op.height > h));

            if let Some(status) = status {
                if !entry.confirmed && Self::is_terminal_invalidated_status(status) {
                    self.pending_tx_raw.remove(&entry.txid_hex);
                    dead_ops.extend(entry.spent_outpoints.iter().copied());
                    continue;
                }
            }

            if has_ahead_input {
                if !entry.confirmed {
                    ahead_ops.extend(entry.spent_outpoints.iter().copied());
                }
                continue;
            }

            let live_count = entry
                .spent_outpoints
                .iter()
                .filter(|op| live_outpoints.contains(op))
                .count();
            let all_inputs_live = live_count == entry.spent_outpoints.len();
            let all_inputs_gone = live_count == 0;

            if entry.confirmed {
                let probe = is_tx_confirmed(&entry.txid_hex);
                if live_count > 0 || probe == Some(false) {
                    entry.confirmed = false;
                    if !all_inputs_live {
                        self.tx_statuses
                            .insert(entry.txid_hex.clone(), "dropped_reorg".into());
                        self.pending_tx_raw.remove(&entry.txid_hex);
                        dead_ops.extend(entry.spent_outpoints.iter().copied());
                    } else if self.tx_statuses.get(&entry.txid_hex).map(String::as_str)
                        == Some("dropped_reorg")
                    {
                        self.tx_statuses.remove(&entry.txid_hex);
                    }
                } else if self.tx_statuses.get(&entry.txid_hex).map(String::as_str)
                    == Some("abandoned")
                {
                    self.tx_statuses.remove(&entry.txid_hex);
                }
                continue;
            }

            if all_inputs_live {
                live_pending_ops.extend(entry.spent_outpoints.iter().copied());
            } else if !all_inputs_gone {
                // Partial input disappearance -> conflicting spend invalidated this pending tx.
                self.tx_statuses
                    .insert(entry.txid_hex.clone(), "dropped_reorg".into());
                self.pending_tx_raw.remove(&entry.txid_hex);
                dead_ops.extend(entry.spent_outpoints.iter().copied());
            } else {
                match is_tx_confirmed(&entry.txid_hex) {
                    Some(false) => {
                        self.tx_statuses
                            .insert(entry.txid_hex.clone(), "dropped_reorg".into());
                    }
                    Some(true) | None => {
                        entry.confirmed = true;
                        self.tx_statuses.remove(&entry.txid_hex);
                    }
                }
                self.pending_tx_raw.remove(&entry.txid_hex);
            }
        }

        self.pending_spent.retain(|op| {
            if chain_height.is_some_and(|h| op.height > h) || ahead_ops.contains(op) {
                return true;
            }
            live_outpoints.contains(op) && (!dead_ops.contains(op) || live_pending_ops.contains(op))
        });
    }

    /// Clear all pending outgoing UTXO spend locks (escape hatch if a broadcast tx was dropped
    /// from the network mempool before confirmation).
    ///
    /// Only clears local `pending_spent` UTXO locks; unconfirmed `tx_history` entries are left
    /// intact and are **not** marked `"abandoned"`, because unlocking local locks does not cancel
    /// an already-broadcast transaction on the network.
    pub fn clear_pending_spent(&mut self) {
        self.pending_spent.clear();
    }

    /// Targeted abandonment of specific unconfirmed local transactions (`txids`).
    ///
    /// - Marks each matching unconfirmed `tx_history` or `pending_tx_raw` entry as `"abandoned"`
    ///   in `tx_statuses` (preserving any existing terminal invalidation status) and removes it
    ///   from `pending_tx_raw`. Confirmed transactions are never modified.
    /// - Unlocks inputs spent by the abandoned transactions unless still referenced by another
    ///   remaining active unconfirmed transaction; clears `pending_spent` completely if no active
    ///   pending transactions remain.
    /// - Returns the number of unique unconfirmed transactions abandoned/cleaned.
    pub fn abandon_unconfirmed_txs(&mut self, txids: &[String]) -> usize {
        let targets: HashSet<String> = txids
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        if targets.is_empty() {
            return 0;
        }

        let confirmed_txids: HashSet<String> = self
            .tx_history
            .iter()
            .filter(|e| e.confirmed)
            .map(|e| e.txid_hex.to_ascii_lowercase())
            .collect();

        let mut abandoned_ids: HashSet<String> = HashSet::new();
        let mut abandoned_ops: HashSet<OutPoint> = HashSet::new();

        for entry in &self.tx_history {
            if entry.confirmed {
                continue;
            }
            let norm = entry.txid_hex.to_ascii_lowercase();
            if !targets.contains(&norm) {
                continue;
            }
            let already_invalidated = self
                .tx_statuses
                .get(&entry.txid_hex)
                .is_some_and(|s| Self::is_inactive_local_status(s));
            let mut touched = false;
            if !already_invalidated {
                self.tx_statuses
                    .insert(entry.txid_hex.clone(), "abandoned".to_string());
                touched = true;
            }
            if let Some(raw_hex) = self.pending_tx_raw.remove(&entry.txid_hex) {
                if let Ok(raw_bytes) = hex::decode(&raw_hex) {
                    if let Ok(tx) = Transaction::from_bytes(&raw_bytes) {
                        abandoned_ops.extend(tx.inputs.iter().copied());
                    }
                }
                touched = true;
            }
            if !entry.spent_outpoints.is_empty() {
                abandoned_ops.extend(entry.spent_outpoints.iter().copied());
                if entry
                    .spent_outpoints
                    .iter()
                    .any(|op| self.pending_spent.contains(op))
                {
                    touched = true;
                }
            }
            if touched {
                abandoned_ids.insert(norm);
            }
        }

        let matching_raw_keys: Vec<String> = self
            .pending_tx_raw
            .keys()
            .filter(|k| {
                let norm = k.to_ascii_lowercase();
                targets.contains(&norm) && !confirmed_txids.contains(&norm)
            })
            .cloned()
            .collect();
        for key in matching_raw_keys {
            let norm = key.to_ascii_lowercase();
            let already_invalidated = self
                .tx_statuses
                .get(&key)
                .is_some_and(|s| Self::is_inactive_local_status(s));
            if !already_invalidated {
                self.tx_statuses
                    .insert(key.clone(), "abandoned".to_string());
            }
            if let Some(raw_hex) = self.pending_tx_raw.remove(&key) {
                if let Ok(raw_bytes) = hex::decode(&raw_hex) {
                    if let Ok(tx) = Transaction::from_bytes(&raw_bytes) {
                        abandoned_ops.extend(tx.inputs.iter().copied());
                    }
                }
            }
            abandoned_ids.insert(norm);
        }

        if abandoned_ids.is_empty() && abandoned_ops.is_empty() {
            return 0;
        }

        // Collect all inputs still actively locked by remaining non-abandoned unconfirmed txs.
        let mut still_active_ops: HashSet<OutPoint> = HashSet::new();
        let mut has_other_active_unconfirmed = false;

        for (txid_hex, raw_hex) in &self.pending_tx_raw {
            if self
                .tx_statuses
                .get(txid_hex)
                .is_some_and(|s| Self::is_inactive_local_status(s))
            {
                continue;
            }
            has_other_active_unconfirmed = true;
            if let Ok(raw_bytes) = hex::decode(raw_hex) {
                if let Ok(tx) = Transaction::from_bytes(&raw_bytes) {
                    still_active_ops.extend(tx.inputs.iter().copied());
                }
            }
        }
        for entry in &self.tx_history {
            if entry.confirmed {
                continue;
            }
            if self
                .tx_statuses
                .get(&entry.txid_hex)
                .is_some_and(|s| Self::is_inactive_local_status(s))
            {
                continue;
            }
            has_other_active_unconfirmed = true;
            still_active_ops.extend(entry.spent_outpoints.iter().copied());
        }

        if self.pending_tx_raw.is_empty() && !has_other_active_unconfirmed {
            self.pending_spent.clear();
        } else {
            self.pending_spent
                .retain(|op| !abandoned_ops.contains(op) || still_active_ops.contains(op));
        }

        abandoned_ids.len()
    }

    /// Freeze an `OutPoint` so automatic coin selection skips it and explicit coin control
    /// refuses to spend it until unfrozen. Returns `true` if newly frozen.
    pub fn freeze_outpoint(&mut self, op: OutPoint) -> bool {
        self.frozen_outpoints.insert(op)
    }

    /// Unfreeze a previously frozen `OutPoint`. Returns `true` if it was frozen.
    pub fn unfreeze_outpoint(&mut self, op: &OutPoint) -> bool {
        self.frozen_outpoints.remove(op)
    }

    /// Returns `true` if `op` is currently frozen.
    pub fn is_frozen(&self, op: &OutPoint) -> bool {
        self.frozen_outpoints.contains(op)
    }

    fn normalize_label_key(key: &str) -> String {
        let trimmed = key.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("xsl1:")
            || lower.starts_with("xsl2:")
            || lower.starts_with("xsl1")
            || lower.starts_with("txsl1")
            || lower.starts_with("dxsl1")
        {
            lower
        } else {
            trimmed.to_string()
        }
    }

    /// Assign or update a label for an address (`"xsl1:..."` / Bech32m) or outpoint
    /// (`"<height>:<tx_index>:<out_index>"`). Address keys are normalized case-insensitively.
    /// Setting an empty/whitespace-only label removes it.
    pub fn set_label(&mut self, key: impl Into<String>, label: impl Into<String>) {
        let raw_key = key.into();
        let norm_key = Self::normalize_label_key(&raw_key);
        let trimmed = label.into().trim().to_string();
        if raw_key != norm_key {
            self.labels.remove(&raw_key);
        }
        if trimmed.is_empty() {
            self.labels.remove(&norm_key);
        } else {
            self.labels.insert(norm_key, trimmed);
        }
    }

    /// Look up the user label associated with `key`, if any (case-insensitive for addresses).
    pub fn get_label(&self, key: &str) -> Option<&str> {
        if let Some(v) = self.labels.get(key) {
            return Some(v.as_str());
        }
        let norm = Self::normalize_label_key(key);
        self.labels.get(&norm).map(String::as_str)
    }

    /// Remove and return the user label associated with `key`, if any.
    pub fn remove_label(&mut self, key: &str) -> Option<String> {
        if let Some(v) = self.labels.remove(key) {
            return Some(v);
        }
        let norm = Self::normalize_label_key(key);
        self.labels.remove(&norm)
    }

    /// Compute mature spendable (excluding `pending_spent`), immature coinbase, and pending
    /// outgoing balances against `utxos`.
    pub fn available_balance(
        &self,
        utxos: &HashMap<OutPoint, Utxo>,
        current_height: u64,
        coinbase_maturity: u64,
    ) -> Result<WalletBalance, WalletError> {
        let owned_hashes: HashSet<Hash32> = self.address_hashes()?.into_iter().collect();
        let next_h = current_height.saturating_add(1);
        let mut bal = WalletBalance::default();
        for (op, u) in utxos {
            if owned_hashes.contains(&u.output.addr_hash) {
                bal.utxo_count += 1;
                if self.pending_spent.contains(op) {
                    bal.pending_outgoing = bal.pending_outgoing.saturating_add(u.output.amount);
                } else if !u.is_coinbase || next_h >= op.height.saturating_add(coinbase_maturity) {
                    bal.spendable = bal.spendable.saturating_add(u.output.amount);
                } else {
                    bal.immature = bal.immature.saturating_add(u.output.amount);
                }
            }
        }
        Ok(bal)
    }

    /// Build and sign a canonically sorted, privacy-preserving spend transaction paying a v1 address.
    ///
    /// - Automatically excludes any `OutPoint` currently tracked in `pending_spent` so unconfirmed
    ///   UTXOs are never accidentally double-spent.
    /// - Automatically derives a fresh deterministic change address via `next_address()` whenever
    ///   `change >= DUST_FLOOR`.
    pub fn build_and_sign_tx(
        &mut self,
        spendable: &[(OutPoint, Utxo)],
        recipient_hash: Hash32,
        amount: u64,
        fee: u64,
    ) -> Result<Transaction, WalletError> {
        self.build_and_sign_tx_to(
            spendable,
            ADDR_VERSION_SQISIGN_L1,
            recipient_hash,
            amount,
            fee,
        )
    }

    /// Build and sign a canonically sorted spend transaction from this v1 wallet to any supported
    /// recipient address version (`xsl1:` single-sig or `xsl2:` M-of-N multisig).
    ///
    /// Routes change `>= DUST_FLOOR` to the next odd HD change address (`1, 3, 5, ...`).
    pub fn build_and_sign_tx_to(
        &mut self,
        spendable: &[(OutPoint, Utxo)],
        recipient_version: u8,
        recipient_hash: Hash32,
        amount: u64,
        fee: u64,
    ) -> Result<Transaction, WalletError> {
        self.build_and_sign_tx_checked(
            spendable,
            recipient_version,
            recipient_hash,
            amount,
            fee,
            |_| false,
        )
    }

    /// Build and sign a canonically sorted spend transaction from this v1 wallet to any supported
    /// recipient address version (`xsl1:` or `xsl2:`), automatically skipping any candidate odd
    /// HD change address for which `is_used_addr(&addr_hash)` returns `true` (capped at
    /// [`MAX_UNUSED_SKIP`]).
    pub fn build_and_sign_tx_checked<F>(
        &mut self,
        spendable: &[(OutPoint, Utxo)],
        recipient_version: u8,
        recipient_hash: Hash32,
        amount: u64,
        fee: u64,
        is_used_addr: F,
    ) -> Result<Transaction, WalletError>
    where
        F: FnMut(&Hash32) -> bool,
    {
        if !is_supported_addr_version(recipient_version) {
            return Err(WalletError::Msg(format!(
                "unsupported recipient address version {recipient_version}"
            )));
        }
        if amount < DUST_FLOOR {
            return Err(WalletError::Msg(format!(
                "send amount {amount} is below dust floor {DUST_FLOOR}"
            )));
        }
        let target_total = amount
            .checked_add(fee)
            .ok_or_else(|| WalletError::Msg("amount + fee overflow".into()))?;

        // Build lookup from addr_hash -> KeyRecord.
        let mut key_map: HashMap<Hash32, KeyRecord> = HashMap::new();
        for k in &self.keys {
            key_map.insert(k.addr_hash()?, k.clone());
        }

        // Deduplicate spendable UTXOs by OutPoint, filter to owned valid v1 outputs,
        // and exclude any already locked in `pending_spent` or `frozen_outpoints`.
        let mut pending_locked_total: u64 = 0;
        let mut frozen_locked_total: u64 = 0;
        let mut seen_ops: HashSet<OutPoint> = HashSet::new();
        let mut owned: Vec<(OutPoint, Utxo)> = Vec::new();
        for (op, u) in spendable {
            if !seen_ops.insert(*op) {
                continue;
            }
            if u.output.addr_version != ADDR_VERSION_SQISIGN_L1 || u.output.amount == 0 {
                continue;
            }
            if key_map.contains_key(&u.output.addr_hash) {
                if self.pending_spent.contains(op) {
                    pending_locked_total = pending_locked_total.saturating_add(u.output.amount);
                } else if self.frozen_outpoints.contains(op) {
                    frozen_locked_total = frozen_locked_total.saturating_add(u.output.amount);
                } else {
                    owned.push((*op, u.clone()));
                }
            }
        }
        // Largest-first selection minimizes input count (tie-broken by OutPoint ascending).
        owned.sort_by(|(op_a, ua), (op_b, ub)| {
            ub.output
                .amount
                .cmp(&ua.output.amount)
                .then_with(|| op_a.cmp(op_b))
        });

        let mut selected: Vec<(OutPoint, Utxo)> = Vec::new();
        let mut total_in: u64 = 0;
        for item in owned {
            total_in = total_in
                .checked_add(item.1.output.amount)
                .ok_or_else(|| WalletError::Msg("input sum overflow".into()))?;
            selected.push(item);
            if total_in >= target_total {
                break;
            }
        }
        if total_in < target_total {
            if pending_locked_total > 0 || frozen_locked_total > 0 {
                let mut notes = Vec::new();
                if pending_locked_total > 0 {
                    notes.push(format!(
                        "{pending_locked_total} grains locked in pending outgoing txs"
                    ));
                }
                if frozen_locked_total > 0 {
                    notes.push(format!("{frozen_locked_total} grains frozen"));
                }
                return Err(WalletError::Msg(format!(
                    "insufficient spendable funds: have {total_in}, need {target_total} ({})",
                    notes.join(", ")
                )));
            }
            return Err(WalletError::Msg(format!(
                "insufficient mature funds: have {total_in}, need {target_total}"
            )));
        }
        if selected.len() > MAX_TX_IO {
            return Err(WalletError::Msg(format!(
                "transaction requires {} inputs, exceeding MAX_TX_IO ({MAX_TX_IO})",
                selected.len()
            )));
        }

        // Canonical ascending sort of inputs (required by consensus).
        selected.sort_by_key(|(op, _)| *op);
        let inputs: Vec<OutPoint> = selected.iter().map(|(op, _)| *op).collect();
        let spent_utxos: Vec<Utxo> = selected.iter().map(|(_, u)| u.clone()).collect();

        // Deduplicate required signers and enforce MAX_TX_SIZE BEFORE deriving a new
        // change address or running expensive SQIsign signing.
        let mut unique_signers: BTreeMap<Hash32, KeyRecord> = BTreeMap::new();
        for u in &spent_utxos {
            let rec = key_map
                .get(&u.output.addr_hash)
                .ok_or_else(|| WalletError::Msg("missing key for selected UTXO".into()))?;
            unique_signers.insert(u.output.addr_hash, rec.clone());
        }

        let change = total_in - target_total;
        let mut preview_outputs = vec![Output::new(recipient_version, recipient_hash, amount)];
        if change >= DUST_FLOOR {
            preview_outputs.push(Output::new_v1([0u8; 32], change));
        }
        preview_outputs.sort();
        let preview_tx = Transaction {
            coinbase_height: None,
            inputs: inputs.clone(),
            outputs: preview_outputs,
            auth: Vec::new(),
        };
        let mut size_enc = Encoder::with_capacity(256);
        preview_tx.encode_body(&mut size_enc);
        size_enc.write_varint(unique_signers.len() as u64);
        let exact_tx_size = size_enc.as_slice().len() + unique_signers.len() * MIN_TX_AUTH_BYTES;
        if exact_tx_size > MAX_TX_SIZE {
            return Err(WalletError::Msg(format!(
                "transaction size {exact_tx_size} bytes exceeds MAX_TX_SIZE ({MAX_TX_SIZE})"
            )));
        }

        // Build outputs; derive a fresh unused odd HD change address if change >= DUST_FLOOR (otherwise donate to fee).
        let mut outputs = vec![Output::new(recipient_version, recipient_hash, amount)];
        if change >= DUST_FLOOR {
            let change_rec = self.try_next_unused_change_address(is_used_addr)?;
            outputs.push(Output::new_v1(change_rec.addr_hash()?, change));
        }
        // Canonical sort of outputs (prevents change-position wallet fingerprinting).
        outputs.sort();

        // Build unsigned transaction to compute reorg-safe sighash.
        let mut tx = Transaction {
            coinbase_height: None,
            inputs,
            outputs,
            auth: Vec::new(),
        };
        let sighash = tx.sighash(&spent_utxos);

        let mut auth = Vec::with_capacity(unique_signers.len());
        for (_addr_hash, rec) in unique_signers {
            let pubkey = rec.pubkey_bytes()?;
            let sk = Zeroizing::new(rec.secret_key_bytes()?);
            let sig = sign_message(&sk, &sighash)?;
            auth.push(TxAuth::single_sig(pubkey, sig));
        }
        tx.auth = auth;

        Ok(tx)
    }

    fn prepare_coin_control_plan(
        &self,
        selected_utxos: &[(OutPoint, Utxo)],
        recipient_version: u8,
        recipient_hash: Hash32,
        amount: Option<u64>,
        fee_rate_grains_per_byte: u64,
        fee_override: Option<u64>,
    ) -> Result<CoinControlPlan, WalletError> {
        if !is_supported_addr_version(recipient_version) {
            return Err(WalletError::Msg(format!(
                "unsupported recipient address version {recipient_version}"
            )));
        }

        let mut key_map: HashMap<Hash32, KeyRecord> = HashMap::new();
        for k in &self.keys {
            key_map.insert(k.addr_hash()?, k.clone());
        }

        let mut seen_ops: HashSet<OutPoint> = HashSet::new();
        let mut selected: Vec<(OutPoint, Utxo)> = Vec::new();
        for (op, u) in selected_utxos {
            if !seen_ops.insert(*op) {
                continue;
            }
            if self.frozen_outpoints.contains(op) {
                return Err(WalletError::Msg(format!(
                    "selected UTXO {}:{}:{} is frozen; unfreeze it before spending",
                    op.height, op.tx_index, op.out_index
                )));
            }
            if self.pending_spent.contains(op) {
                return Err(WalletError::Msg(format!(
                    "selected UTXO {}:{}:{} is already locked in a pending outgoing transaction",
                    op.height, op.tx_index, op.out_index
                )));
            }
            if u.output.addr_version != ADDR_VERSION_SQISIGN_L1 {
                return Err(WalletError::Msg(format!(
                    "selected UTXO {}:{}:{} is not a v1 single-sig output (version {})",
                    op.height, op.tx_index, op.out_index, u.output.addr_version
                )));
            }
            if u.output.amount == 0 {
                return Err(WalletError::Msg(format!(
                    "selected UTXO {}:{}:{} has zero value",
                    op.height, op.tx_index, op.out_index
                )));
            }
            if !key_map.contains_key(&u.output.addr_hash) {
                return Err(WalletError::Msg(format!(
                    "wallet does not own key for selected UTXO {}:{}:{}",
                    op.height, op.tx_index, op.out_index
                )));
            }
            selected.push((*op, u.clone()));
        }

        if selected.is_empty() {
            return Err(WalletError::Msg("no UTXOs selected for transaction".into()));
        }
        if selected.len() > MAX_TX_IO {
            return Err(WalletError::Msg(format!(
                "transaction requires {} inputs, exceeding MAX_TX_IO ({MAX_TX_IO})",
                selected.len()
            )));
        }

        selected.sort_by_key(|(op, _)| *op);
        let inputs: Vec<OutPoint> = selected.iter().map(|(op, _)| *op).collect();
        let spent_utxos: Vec<Utxo> = selected.iter().map(|(_, u)| u.clone()).collect();

        let mut total_in: u64 = 0;
        let mut unique_signers: BTreeMap<Hash32, KeyRecord> = BTreeMap::new();
        for u in &spent_utxos {
            total_in = total_in
                .checked_add(u.output.amount)
                .ok_or_else(|| WalletError::Msg("input sum overflow".into()))?;
            let rec = key_map
                .get(&u.output.addr_hash)
                .ok_or_else(|| WalletError::Msg("missing key for selected UTXO".into()))?;
            unique_signers.insert(u.output.addr_hash, rec.clone());
        }

        let signer_count = unique_signers.len();
        let eff_rate = fee_rate_grains_per_byte.max(MIN_RELAY_FEE_PER_BYTE);
        let override_fee = fee_override.unwrap_or(0);

        let preview = match amount {
            None => {
                // Send Max / sweep: single output, zero change, fixed-point exact byte size.
                let mut send_est = total_in;
                let mut best: Option<(usize, u64, u64)> = None;
                for _ in 0..4 {
                    let bytes = exact_v1_tx_bytes_with_outputs(
                        &inputs,
                        &[Output::new(recipient_version, recipient_hash, send_est)],
                        signer_count,
                    );
                    if bytes > MAX_TX_SIZE {
                        return Err(WalletError::Msg(format!(
                            "transaction size {bytes} bytes exceeds MAX_TX_SIZE ({MAX_TX_SIZE})"
                        )));
                    }
                    let min_fee = (bytes as u64)
                        .checked_mul(eff_rate)
                        .ok_or_else(|| WalletError::Msg("fee calculation overflow".into()))?;
                    let fee = min_fee.max(override_fee);
                    if total_in <= fee {
                        return Err(WalletError::Msg(format!(
                            "insufficient selected funds for send-max fee: have {total_in}, fee {fee}"
                        )));
                    }
                    let candidate_send = total_in - fee;
                    let actual_bytes = exact_v1_tx_bytes_with_outputs(
                        &inputs,
                        &[Output::new(
                            recipient_version,
                            recipient_hash,
                            candidate_send,
                        )],
                        signer_count,
                    );
                    if actual_bytes <= bytes {
                        best = Some((actual_bytes, fee, candidate_send));
                        if actual_bytes == bytes {
                            break;
                        }
                        send_est = candidate_send;
                    } else {
                        break;
                    }
                }
                let (exact_bytes, fee, send_amount) = best.ok_or_else(|| {
                    WalletError::Msg("failed to converge on exact send-max transaction size".into())
                })?;
                if send_amount < DUST_FLOOR {
                    return Err(WalletError::Msg(format!(
                        "send-max amount {send_amount} after fee {fee} is below dust floor {DUST_FLOOR}"
                    )));
                }
                TxBuildPreview {
                    exact_bytes,
                    fee,
                    effective_fee_rate: fee as f64 / exact_bytes as f64,
                    send_amount,
                    change_amount: 0,
                    change_absorbed_as_fee: 0,
                    input_count: inputs.len(),
                    output_count: 1,
                }
            }
            Some(amt) => {
                if amt < DUST_FLOOR {
                    return Err(WalletError::Msg(format!(
                        "send amount {amt} is below dust floor {DUST_FLOOR}"
                    )));
                }

                // First attempt 2-output layout (recipient + change >= DUST_FLOOR).
                let out_recip = Output::new(recipient_version, recipient_hash, amt);
                let mut best_two: Option<(usize, u64, u64)> = None;
                let mut two_out_blocked_by_size = false;
                if total_in > amt {
                    let mut change_est = total_in - amt;
                    for _ in 0..4 {
                        let bytes_2 = exact_v1_tx_bytes_with_outputs(
                            &inputs,
                            &[out_recip.clone(), Output::new_v1([0u8; 32], change_est)],
                            signer_count,
                        );
                        if bytes_2 > MAX_TX_SIZE {
                            // Fall through to 1-output layout ONLY if the unreturned remainder is
                            // genuinely sub-dust (< DUST_FLOOR); never silently burn >= DUST_FLOOR.
                            two_out_blocked_by_size = true;
                            break;
                        }
                        let min_fee_2 = (bytes_2 as u64)
                            .checked_mul(eff_rate)
                            .ok_or_else(|| WalletError::Msg("fee calculation overflow".into()))?;
                        let fee_2 = min_fee_2.max(override_fee);
                        let target_2 = amt
                            .checked_add(fee_2)
                            .ok_or_else(|| WalletError::Msg("amount + fee overflow".into()))?;
                        if total_in < target_2 {
                            break;
                        }
                        let rem = total_in - target_2;
                        if rem < DUST_FLOOR {
                            break;
                        }
                        let actual_bytes_2 = exact_v1_tx_bytes_with_outputs(
                            &inputs,
                            &[out_recip.clone(), Output::new_v1([0u8; 32], rem)],
                            signer_count,
                        );
                        if actual_bytes_2 <= bytes_2 {
                            best_two = Some((actual_bytes_2, fee_2, rem));
                            if actual_bytes_2 == bytes_2 {
                                break;
                            }
                            change_est = rem;
                        } else {
                            break;
                        }
                    }
                }

                if let Some((exact_bytes, fee, change_amount)) = best_two {
                    TxBuildPreview {
                        exact_bytes,
                        fee,
                        effective_fee_rate: fee as f64 / exact_bytes as f64,
                        send_amount: amt,
                        change_amount,
                        change_absorbed_as_fee: 0,
                        input_count: inputs.len(),
                        output_count: 2,
                    }
                } else {
                    // 1-output layout: sub-dust remainder (< DUST_FLOOR) is absorbed into the fee.
                    let bytes_1 =
                        exact_v1_tx_bytes_with_outputs(&inputs, &[out_recip], signer_count);
                    if bytes_1 > MAX_TX_SIZE {
                        return Err(WalletError::Msg(format!(
                            "transaction size {bytes_1} bytes exceeds MAX_TX_SIZE ({MAX_TX_SIZE})"
                        )));
                    }
                    let min_fee_1 = (bytes_1 as u64)
                        .checked_mul(eff_rate)
                        .ok_or_else(|| WalletError::Msg("fee calculation overflow".into()))?;
                    let req_fee_1 = min_fee_1.max(override_fee);
                    let target_1 = amt
                        .checked_add(req_fee_1)
                        .ok_or_else(|| WalletError::Msg("amount + fee overflow".into()))?;
                    if total_in < target_1 {
                        return Err(WalletError::Msg(format!(
                            "insufficient selected funds: have {total_in}, need {target_1} (amount {amt} + fee {req_fee_1})"
                        )));
                    }
                    let total_fee = total_in - amt;
                    let absorbed = total_fee - req_fee_1;
                    if two_out_blocked_by_size && absorbed >= DUST_FLOOR {
                        return Err(WalletError::Msg(format!(
                            "adding a change output exceeds MAX_TX_SIZE ({MAX_TX_SIZE}); refusing to burn {absorbed} grains as excess fee (use fewer inputs or Send Max)"
                        )));
                    }
                    TxBuildPreview {
                        exact_bytes: bytes_1,
                        fee: total_fee,
                        effective_fee_rate: total_fee as f64 / bytes_1 as f64,
                        send_amount: amt,
                        change_amount: 0,
                        change_absorbed_as_fee: absorbed,
                        input_count: inputs.len(),
                        output_count: 1,
                    }
                }
            }
        };

        Ok((inputs, spent_utxos, unique_signers, preview))
    }

    /// Preview an explicit coin-control transaction (size, fee, effective fee rate, send amount,
    /// change, and absorbed dust) without mutating wallet HD indices or running SQIsign signing.
    pub fn preview_coin_control_tx(
        &self,
        selected_utxos: &[(OutPoint, Utxo)],
        recipient_version: u8,
        recipient_hash: Hash32,
        amount: Option<u64>,
        fee_rate_grains_per_byte: u64,
        fee_override: Option<u64>,
    ) -> Result<TxBuildPreview, WalletError> {
        let (_, _, _, preview) = self.prepare_coin_control_plan(
            selected_utxos,
            recipient_version,
            recipient_hash,
            amount,
            fee_rate_grains_per_byte,
            fee_override,
        )?;
        Ok(preview)
    }

    /// Automatically select non-pending, non-frozen owned v1 UTXOs (largest-first, or all
    /// spendable UTXOs for Send Max when `amount == None`) targeting `fee_rate_grains_per_byte`
    /// (floored at [`MIN_RELAY_FEE_PER_BYTE`]) and optional `fee_override`.
    pub fn select_coins_for_fee_rate(
        &self,
        spendable: &[(OutPoint, Utxo)],
        recipient_version: u8,
        recipient_hash: Hash32,
        amount: Option<u64>,
        fee_rate_grains_per_byte: u64,
        fee_override: Option<u64>,
    ) -> Result<(Vec<(OutPoint, Utxo)>, TxBuildPreview), WalletError> {
        if !is_supported_addr_version(recipient_version) {
            return Err(WalletError::Msg(format!(
                "unsupported recipient address version {recipient_version}"
            )));
        }
        if let Some(amt) = amount {
            if amt < DUST_FLOOR {
                return Err(WalletError::Msg(format!(
                    "send amount {amt} is below dust floor {DUST_FLOOR}"
                )));
            }
        }

        let owned_hashes: HashSet<Hash32> = self.address_hashes()?.into_iter().collect();
        let mut pending_locked_total: u64 = 0;
        let mut frozen_locked_total: u64 = 0;
        let mut seen_ops: HashSet<OutPoint> = HashSet::new();
        let mut owned: Vec<(OutPoint, Utxo)> = Vec::new();
        for (op, u) in spendable {
            if !seen_ops.insert(*op) {
                continue;
            }
            if u.output.addr_version != ADDR_VERSION_SQISIGN_L1 || u.output.amount == 0 {
                continue;
            }
            if owned_hashes.contains(&u.output.addr_hash) {
                if self.pending_spent.contains(op) {
                    pending_locked_total = pending_locked_total.saturating_add(u.output.amount);
                } else if self.frozen_outpoints.contains(op) {
                    frozen_locked_total = frozen_locked_total.saturating_add(u.output.amount);
                } else {
                    owned.push((*op, u.clone()));
                }
            }
        }

        if owned.is_empty() {
            if pending_locked_total > 0 || frozen_locked_total > 0 {
                let mut notes = Vec::new();
                if pending_locked_total > 0 {
                    notes.push(format!(
                        "{pending_locked_total} grains locked in pending outgoing txs"
                    ));
                }
                if frozen_locked_total > 0 {
                    notes.push(format!("{frozen_locked_total} grains frozen"));
                }
                return Err(WalletError::Msg(format!(
                    "no spendable UTXOs available ({})",
                    notes.join(", ")
                )));
            }
            return Err(WalletError::Msg(
                "no spendable mature UTXOs available".into(),
            ));
        }

        let eff_rate = fee_rate_grains_per_byte.max(MIN_RELAY_FEE_PER_BYTE);
        let new_addr_cost = ((MIN_TX_AUTH_BYTES + 5) as u64).saturating_mul(eff_rate);
        let same_addr_cost = 5u64.saturating_mul(eff_rate);

        // Filter out address groups whose total value cannot even cover their own marginal fee
        // cost at `eff_rate` (prevents negative-effective-value dust from shrinking Send Max or
        // breaking selection during fee spikes).
        let mut by_addr: HashMap<Hash32, Vec<(OutPoint, Utxo)>> = HashMap::new();
        for item in owned {
            by_addr
                .entry(item.1.output.addr_hash)
                .or_default()
                .push(item);
        }
        let mut economical: Vec<(OutPoint, Utxo)> = Vec::new();
        let mut uneconomical_count: usize = 0;
        for (_addr, mut grp) in by_addr {
            grp.sort_by(|(op_a, ua), (op_b, ub)| {
                ub.output
                    .amount
                    .cmp(&ua.output.amount)
                    .then_with(|| op_a.cmp(op_b))
            });
            // Keep only UTXOs within the group that individually exceed the marginal same-address
            // input cost, then keep the group only if its combined sum beats the signer auth cost.
            let mut positive_grp: Vec<(OutPoint, Utxo)> = Vec::new();
            let mut grp_sum: u64 = 0;
            for item in grp {
                if item.1.output.amount > same_addr_cost {
                    grp_sum = grp_sum.saturating_add(item.1.output.amount);
                    positive_grp.push(item);
                } else {
                    uneconomical_count += 1;
                }
            }
            let grp_cost = (MIN_TX_AUTH_BYTES as u64)
                .saturating_mul(eff_rate)
                .saturating_add((positive_grp.len() as u64).saturating_mul(same_addr_cost));
            if !positive_grp.is_empty() && grp_sum > grp_cost {
                economical.extend(positive_grp);
            } else {
                uneconomical_count += positive_grp.len();
            }
        }

        if economical.is_empty() {
            return Err(WalletError::Msg(format!(
                "no economical UTXOs at {eff_rate} gr/B ({uneconomical_count} dust UTXO(s) cost more in fee than their value)"
            )));
        }

        if amount.is_none() {
            economical.sort_by(|(op_a, ua), (op_b, ub)| {
                ub.output
                    .amount
                    .cmp(&ua.output.amount)
                    .then_with(|| op_a.cmp(op_b))
            });
            let preview = self.preview_coin_control_tx(
                &economical,
                recipient_version,
                recipient_hash,
                None,
                fee_rate_grains_per_byte,
                fee_override,
            )?;
            return Ok((economical, preview));
        }

        let amt = amount.unwrap();
        let mut remaining = economical;
        let mut selected_addrs: HashSet<Hash32> = HashSet::new();
        let mut picked: Vec<(OutPoint, Utxo)> = Vec::new();
        let mut total_in: u64 = 0;
        let mut last_err: Option<WalletError> = None;

        // Greedy selection maximizing marginal effective value (largest-first while preferring
        // already-selected addresses to capture 260-byte SQIsign signature deduplication).
        while !remaining.is_empty() {
            let best_idx = remaining
                .iter()
                .enumerate()
                .max_by(|(_, (op_a, ua)), (_, (op_b, ub))| {
                    let cost_a = if selected_addrs.contains(&ua.output.addr_hash) {
                        same_addr_cost
                    } else {
                        new_addr_cost
                    };
                    let cost_b = if selected_addrs.contains(&ub.output.addr_hash) {
                        same_addr_cost
                    } else {
                        new_addr_cost
                    };
                    let eff_a = (ua.output.amount as i128) - (cost_a as i128);
                    let eff_b = (ub.output.amount as i128) - (cost_b as i128);
                    eff_a
                        .cmp(&eff_b)
                        .then_with(|| ua.output.amount.cmp(&ub.output.amount))
                        .then_with(|| op_b.cmp(op_a))
                })
                .map(|(i, _)| i)
                .unwrap();

            let item = remaining.swap_remove(best_idx);
            selected_addrs.insert(item.1.output.addr_hash);
            total_in = total_in
                .checked_add(item.1.output.amount)
                .ok_or_else(|| WalletError::Msg("input sum overflow".into()))?;
            picked.push(item);
            if picked.len() > MAX_TX_IO {
                return Err(WalletError::Msg(format!(
                    "transaction requires {} inputs, exceeding MAX_TX_IO ({MAX_TX_IO})",
                    picked.len()
                )));
            }
            if total_in >= amt {
                match self.preview_coin_control_tx(
                    &picked,
                    recipient_version,
                    recipient_hash,
                    Some(amt),
                    fee_rate_grains_per_byte,
                    fee_override,
                ) {
                    Ok(preview) => return Ok((picked, preview)),
                    Err(e) => {
                        let msg = e.to_string();
                        if msg.contains("insufficient") {
                            last_err = Some(e);
                        } else {
                            return Err(e);
                        }
                    }
                }
            }
        }

        if pending_locked_total > 0 || frozen_locked_total > 0 {
            let mut notes = Vec::new();
            if pending_locked_total > 0 {
                notes.push(format!(
                    "{pending_locked_total} grains locked in pending outgoing txs"
                ));
            }
            if frozen_locked_total > 0 {
                notes.push(format!("{frozen_locked_total} grains frozen"));
            }
            return Err(WalletError::Msg(format!(
                "insufficient spendable funds: have {total_in} ({})",
                notes.join(", ")
            )));
        }
        Err(last_err.unwrap_or_else(|| {
            WalletError::Msg(format!(
                "insufficient mature funds: have {total_in}, need at least {amt} plus fee"
            ))
        }))
    }

    /// Build and sign a canonically sorted transaction spending ONLY `selected_utxos` with exact
    /// byte-rate fee calculation, optional explicit `fee_override`, and Send Max (`amount == None`)
    /// support.
    ///
    /// - Rejects empty, unowned, `pending_spent`, or `frozen_outpoints` inputs cleanly.
    /// - Enforces `fee >= exact_bytes * max(fee_rate_grains_per_byte, MIN_RELAY_FEE_PER_BYTE)`.
    /// - When `amount == None`: sweeps all selected inputs into 1 output (`send_amount = total_in - fee`,
    ///   requiring `>= DUST_FLOOR`), zero change.
    /// - When `amount == Some(amt)`: routes change `>= DUST_FLOOR` to
    ///   `try_next_unused_change_address(is_used_addr)`; otherwise builds a 1-output transaction
    ///   absorbing the sub-dust remainder into the fee.
    #[allow(clippy::too_many_arguments)]
    pub fn build_and_sign_tx_coin_control<F>(
        &mut self,
        selected_utxos: &[(OutPoint, Utxo)],
        recipient_version: u8,
        recipient_hash: Hash32,
        amount: Option<u64>,
        fee_rate_grains_per_byte: u64,
        fee_override: Option<u64>,
        is_used_addr: F,
    ) -> Result<(Transaction, TxBuildPreview), WalletError>
    where
        F: FnMut(&Hash32) -> bool,
    {
        let (inputs, spent_utxos, unique_signers, preview) = self.prepare_coin_control_plan(
            selected_utxos,
            recipient_version,
            recipient_hash,
            amount,
            fee_rate_grains_per_byte,
            fee_override,
        )?;

        let mut outputs = vec![Output::new(
            recipient_version,
            recipient_hash,
            preview.send_amount,
        )];
        if preview.change_amount >= DUST_FLOOR {
            let change_rec = self.try_next_unused_change_address(is_used_addr)?;
            outputs.push(Output::new_v1(
                change_rec.addr_hash()?,
                preview.change_amount,
            ));
        }
        outputs.sort();

        let mut tx = Transaction {
            coinbase_height: None,
            inputs,
            outputs,
            auth: Vec::new(),
        };
        let sighash = tx.sighash(&spent_utxos);

        let mut auth = Vec::with_capacity(unique_signers.len());
        for (_addr_hash, rec) in unique_signers {
            let pubkey = rec.pubkey_bytes()?;
            let sk = Zeroizing::new(rec.secret_key_bytes()?);
            let sig = sign_message(&sk, &sighash)?;
            auth.push(TxAuth::single_sig(pubkey, sig));
        }
        tx.auth = auth;

        debug_assert_eq!(tx.to_bytes().len(), preview.exact_bytes);
        Ok((tx, preview))
    }

    /// Select the maximum subset of economical spendable v1 UTXOs that fits strictly within
    /// `MAX_TX_SIZE` (`100,000` B) and `MAX_TX_IO` (`1,024`) for a single-transaction Send Max
    /// sweep (useful when a solo miner or merchant holds >~375 unique-address UTXOs).
    ///
    /// Returns `(selected_utxos, preview, remaining_skipped_utxos)`.
    pub fn select_max_fitting_coins(
        &self,
        spendable: &[(OutPoint, Utxo)],
        recipient_version: u8,
        recipient_hash: Hash32,
        fee_rate_grains_per_byte: u64,
        fee_override: Option<u64>,
    ) -> Result<MaxFittingCoinsResult, WalletError> {
        if !is_supported_addr_version(recipient_version) {
            return Err(WalletError::Msg(format!(
                "unsupported recipient address version {recipient_version}"
            )));
        }
        let owned_hashes: HashSet<Hash32> = self.address_hashes()?.into_iter().collect();
        let eff_rate = fee_rate_grains_per_byte.max(MIN_RELAY_FEE_PER_BYTE);
        let same_addr_cost = 5u64.saturating_mul(eff_rate);

        let mut seen_ops: HashSet<OutPoint> = HashSet::new();
        let mut by_addr: HashMap<Hash32, Vec<(OutPoint, Utxo)>> = HashMap::new();
        let mut total_eligible = 0usize;
        for (op, u) in spendable {
            if !seen_ops.insert(*op) {
                continue;
            }
            if u.output.addr_version != ADDR_VERSION_SQISIGN_L1 || u.output.amount == 0 {
                continue;
            }
            if owned_hashes.contains(&u.output.addr_hash)
                && !self.pending_spent.contains(op)
                && !self.frozen_outpoints.contains(op)
            {
                total_eligible += 1;
                by_addr
                    .entry(u.output.addr_hash)
                    .or_default()
                    .push((*op, u.clone()));
            }
        }
        if total_eligible == 0 {
            return Err(WalletError::Msg(
                "no spendable mature UTXOs available".into(),
            ));
        }

        // Order address groups by descending net value so the single-tx sweep captures maximum
        // value and reuses signatures across same-address UTXOs.
        let mut groups: Vec<(u64, Vec<(OutPoint, Utxo)>)> = Vec::new();
        for (_addr, mut grp) in by_addr {
            grp.sort_by(|(op_a, ua), (op_b, ub)| {
                ub.output
                    .amount
                    .cmp(&ua.output.amount)
                    .then_with(|| op_a.cmp(op_b))
            });
            let mut pos_grp = Vec::new();
            let mut sum: u64 = 0;
            for item in grp {
                if item.1.output.amount > same_addr_cost {
                    sum = sum.saturating_add(item.1.output.amount);
                    pos_grp.push(item);
                }
            }
            let grp_cost = (MIN_TX_AUTH_BYTES as u64)
                .saturating_mul(eff_rate)
                .saturating_add((pos_grp.len() as u64).saturating_mul(same_addr_cost));
            if !pos_grp.is_empty() && sum > grp_cost {
                groups.push((sum - grp_cost, pos_grp));
            }
        }
        if groups.is_empty() {
            return Err(WalletError::Msg(format!(
                "no economical UTXOs available at {eff_rate} gr/B"
            )));
        }
        groups.sort_by_key(|a| std::cmp::Reverse(a.0));

        let mut picked: Vec<(OutPoint, Utxo)> = Vec::new();
        let mut unique_addrs: HashSet<Hash32> = HashSet::new();
        // Reserve ~55 B for flag + counts + 1 output; exact preview verifies the true byte count.
        let mut est_bytes: usize = 55;
        for (_, grp) in groups {
            for (op, u) in grp {
                if picked.len() >= MAX_TX_IO {
                    break;
                }
                let is_new_addr = !unique_addrs.contains(&u.output.addr_hash);
                let delta = 8 + if is_new_addr { MIN_TX_AUTH_BYTES } else { 0 };
                if est_bytes + delta > MAX_TX_SIZE {
                    if is_new_addr {
                        break;
                    } else {
                        continue;
                    }
                }
                if is_new_addr {
                    unique_addrs.insert(u.output.addr_hash);
                }
                est_bytes += delta;
                picked.push((op, u));
            }
        }

        // Trim from the tail if exact byte calculation ever nudges over MAX_TX_SIZE.
        while !picked.is_empty() {
            match self.preview_coin_control_tx(
                &picked,
                recipient_version,
                recipient_hash,
                None,
                fee_rate_grains_per_byte,
                fee_override,
            ) {
                Ok(preview) => {
                    let skipped = total_eligible.saturating_sub(picked.len());
                    return Ok((picked, preview, skipped));
                }
                Err(e) if e.to_string().contains("MAX_TX_SIZE") => {
                    picked.pop();
                }
                Err(e) => return Err(e),
            }
        }
        Err(WalletError::Msg(
            "unable to fit any UTXO within MAX_TX_SIZE".into(),
        ))
    }

    /// Build and sign a canonically sorted multi-recipient batch transaction
    /// (1..=`MAX_STANDARD_TX_OUTPUTS` outputs) in a single transaction, eliminating 5-minute
    /// single-UTXO lockouts when paying multiple recipients.
    ///
    /// When `explicit_coins` is `Some`, spends ONLY those UTXOs; when `None`, automatically
    /// selects economical non-pending, non-frozen UTXOs from `spendable`.
    pub fn build_and_sign_multi_recipient_tx<F>(
        &mut self,
        spendable: &[(OutPoint, Utxo)],
        explicit_coins: Option<&[(OutPoint, Utxo)]>,
        recipients: &[(u8, Hash32, u64)],
        fee_rate_grains_per_byte: u64,
        fee_override: Option<u64>,
        is_used_addr: F,
    ) -> Result<(Transaction, TxBuildPreview), WalletError>
    where
        F: FnMut(&Hash32) -> bool,
    {
        if recipients.is_empty() || recipients.len() > MAX_STANDARD_TX_OUTPUTS {
            return Err(WalletError::Msg(format!(
                "recipient count {} out of range 1..={MAX_STANDARD_TX_OUTPUTS}",
                recipients.len()
            )));
        }
        let mut total_send: u64 = 0;
        let mut base_outputs: Vec<Output> = Vec::with_capacity(recipients.len());
        for &(ver, hash, amt) in recipients {
            if !is_supported_addr_version(ver) {
                return Err(WalletError::Msg(format!(
                    "unsupported recipient address version {ver}"
                )));
            }
            if amt < DUST_FLOOR {
                return Err(WalletError::Msg(format!(
                    "recipient amount {amt} is below dust floor {DUST_FLOOR}"
                )));
            }
            total_send = total_send
                .checked_add(amt)
                .ok_or_else(|| WalletError::Msg("recipient output sum overflow".into()))?;
            base_outputs.push(Output::new(ver, hash, amt));
        }

        let mut key_map: HashMap<Hash32, KeyRecord> = HashMap::new();
        for k in &self.keys {
            key_map.insert(k.addr_hash()?, k.clone());
        }

        let eff_rate = fee_rate_grains_per_byte.max(MIN_RELAY_FEE_PER_BYTE);
        let override_fee = fee_override.unwrap_or(0);

        let plan_for_selected = |sel: &[(OutPoint, Utxo)]| -> Result<CoinControlPlan, WalletError> {
            if sel.is_empty() {
                return Err(WalletError::Msg("no UTXOs selected".into()));
            }
            if sel.len() > MAX_TX_IO {
                return Err(WalletError::Msg(format!(
                    "transaction requires {} inputs, exceeding MAX_TX_IO ({MAX_TX_IO})",
                    sel.len()
                )));
            }
            let mut sorted = sel.to_vec();
            sorted.sort_by_key(|(op, _)| *op);
            let inputs: Vec<OutPoint> = sorted.iter().map(|(op, _)| *op).collect();
            let spent_utxos: Vec<Utxo> = sorted.iter().map(|(_, u)| u.clone()).collect();
            let mut total_in: u64 = 0;
            let mut unique_signers: BTreeMap<Hash32, KeyRecord> = BTreeMap::new();
            for u in &spent_utxos {
                total_in = total_in
                    .checked_add(u.output.amount)
                    .ok_or_else(|| WalletError::Msg("input sum overflow".into()))?;
                let rec = key_map
                    .get(&u.output.addr_hash)
                    .ok_or_else(|| WalletError::Msg("missing key for selected UTXO".into()))?;
                unique_signers.insert(u.output.addr_hash, rec.clone());
            }
            let signer_count = unique_signers.len();

            // Try with change output first (if output count allows).
            let mut best_with_change: Option<(usize, u64, u64)> = None;
            let mut change_blocked_by_limit: Option<&'static str> = None;
            if total_in > total_send {
                if base_outputs.len() >= MAX_STANDARD_TX_OUTPUTS {
                    change_blocked_by_limit = Some("MAX_STANDARD_TX_OUTPUTS");
                } else {
                    let mut change_est = total_in - total_send;
                    for _ in 0..4 {
                        let mut outs = base_outputs.clone();
                        outs.push(Output::new_v1([0u8; 32], change_est));
                        let b = exact_v1_tx_bytes_with_outputs(&inputs, &outs, signer_count);
                        if b > MAX_TX_SIZE {
                            change_blocked_by_limit = Some("MAX_TX_SIZE");
                            break;
                        }
                        let min_fee = (b as u64)
                            .checked_mul(eff_rate)
                            .ok_or_else(|| WalletError::Msg("fee overflow".into()))?;
                        let fee = min_fee.max(override_fee);
                        let target = total_send
                            .checked_add(fee)
                            .ok_or_else(|| WalletError::Msg("amount + fee overflow".into()))?;
                        if total_in < target {
                            break;
                        }
                        let rem = total_in - target;
                        if rem < DUST_FLOOR {
                            break;
                        }
                        let mut actual_outs = base_outputs.clone();
                        actual_outs.push(Output::new_v1([0u8; 32], rem));
                        let actual_b =
                            exact_v1_tx_bytes_with_outputs(&inputs, &actual_outs, signer_count);
                        if actual_b <= b {
                            best_with_change = Some((actual_b, fee, rem));
                            if actual_b == b {
                                break;
                            }
                            change_est = rem;
                        } else {
                            break;
                        }
                    }
                }
            }

            let preview = if let Some((exact_bytes, fee, change_amount)) = best_with_change {
                TxBuildPreview {
                    exact_bytes,
                    fee,
                    effective_fee_rate: fee as f64 / exact_bytes as f64,
                    send_amount: total_send,
                    change_amount,
                    change_absorbed_as_fee: 0,
                    input_count: inputs.len(),
                    output_count: base_outputs.len() + 1,
                }
            } else {
                let bytes_no_chg =
                    exact_v1_tx_bytes_with_outputs(&inputs, &base_outputs, signer_count);
                if bytes_no_chg > MAX_TX_SIZE {
                    return Err(WalletError::Msg(format!(
                        "transaction size {bytes_no_chg} bytes exceeds MAX_TX_SIZE ({MAX_TX_SIZE})"
                    )));
                }
                let min_fee = (bytes_no_chg as u64)
                    .checked_mul(eff_rate)
                    .ok_or_else(|| WalletError::Msg("fee overflow".into()))?;
                let req_fee = min_fee.max(override_fee);
                let target = total_send
                    .checked_add(req_fee)
                    .ok_or_else(|| WalletError::Msg("amount + fee overflow".into()))?;
                if total_in < target {
                    return Err(WalletError::Msg(format!(
                        "insufficient selected funds: have {total_in}, need {target}"
                    )));
                }
                let total_fee = total_in - total_send;
                let absorbed = total_fee - req_fee;
                if let Some(limit) = change_blocked_by_limit {
                    if absorbed >= DUST_FLOOR {
                        return Err(WalletError::Msg(format!(
                            "adding a change output exceeds {limit}; refusing to burn {absorbed} grains as excess fee (use fewer recipients or exact-match inputs)"
                        )));
                    }
                }
                TxBuildPreview {
                    exact_bytes: bytes_no_chg,
                    fee: total_fee,
                    effective_fee_rate: total_fee as f64 / bytes_no_chg as f64,
                    send_amount: total_send,
                    change_amount: 0,
                    change_absorbed_as_fee: absorbed,
                    input_count: inputs.len(),
                    output_count: base_outputs.len(),
                }
            };
            Ok((inputs, spent_utxos, unique_signers, preview))
        };

        let (inputs, spent_utxos, unique_signers, preview) = if let Some(explicit) = explicit_coins
        {
            // Validate explicit coins (not frozen, not pending, owned v1).
            let mut seen = HashSet::new();
            let mut checked = Vec::new();
            for (op, u) in explicit {
                if !seen.insert(*op) {
                    continue;
                }
                if self.frozen_outpoints.contains(op) {
                    return Err(WalletError::Msg(format!(
                        "selected UTXO {}:{}:{} is frozen",
                        op.height, op.tx_index, op.out_index
                    )));
                }
                if self.pending_spent.contains(op) {
                    return Err(WalletError::Msg(format!(
                        "selected UTXO {}:{}:{} is locked in a pending outgoing transaction",
                        op.height, op.tx_index, op.out_index
                    )));
                }
                if u.output.addr_version != ADDR_VERSION_SQISIGN_L1
                    || !key_map.contains_key(&u.output.addr_hash)
                {
                    return Err(WalletError::Msg(format!(
                        "wallet does not own v1 key for UTXO {}:{}:{}",
                        op.height, op.tx_index, op.out_index
                    )));
                }
                checked.push((*op, u.clone()));
            }
            plan_for_selected(&checked)?
        } else {
            let mut seen = HashSet::new();
            let mut owned = Vec::new();
            for (op, u) in spendable {
                if !seen.insert(*op) {
                    continue;
                }
                if u.output.addr_version == ADDR_VERSION_SQISIGN_L1
                    && u.output.amount > 0
                    && key_map.contains_key(&u.output.addr_hash)
                    && !self.pending_spent.contains(op)
                    && !self.frozen_outpoints.contains(op)
                {
                    owned.push((*op, u.clone()));
                }
            }
            if owned.is_empty() {
                return Err(WalletError::Msg(format!(
                    "insufficient spendable mature funds: have 0, need {total_send} plus fee"
                )));
            }
            let new_addr_cost = ((MIN_TX_AUTH_BYTES + 5) as u64).saturating_mul(eff_rate);
            let same_addr_cost = 5u64.saturating_mul(eff_rate);

            // Group by address to account for 260-byte SQIsign signature deduplication across
            // same-address UTXOs, matching `select_coins_for_fee_rate`.
            let mut by_addr: HashMap<Hash32, Vec<(OutPoint, Utxo)>> = HashMap::new();
            for item in owned {
                by_addr
                    .entry(item.1.output.addr_hash)
                    .or_default()
                    .push(item);
            }
            let mut economical: Vec<(OutPoint, Utxo)> = Vec::new();
            let mut uneconomical_count: usize = 0;
            for (_addr, mut grp) in by_addr {
                grp.sort_by(|(op_a, ua), (op_b, ub)| {
                    ub.output
                        .amount
                        .cmp(&ua.output.amount)
                        .then_with(|| op_a.cmp(op_b))
                });
                let mut positive_grp: Vec<(OutPoint, Utxo)> = Vec::new();
                let mut grp_sum: u64 = 0;
                for item in grp {
                    if item.1.output.amount > same_addr_cost {
                        grp_sum = grp_sum.saturating_add(item.1.output.amount);
                        positive_grp.push(item);
                    } else {
                        uneconomical_count += 1;
                    }
                }
                let grp_cost = (MIN_TX_AUTH_BYTES as u64)
                    .saturating_mul(eff_rate)
                    .saturating_add((positive_grp.len() as u64).saturating_mul(same_addr_cost));
                if !positive_grp.is_empty() && grp_sum > grp_cost {
                    economical.extend(positive_grp);
                } else {
                    uneconomical_count += positive_grp.len();
                }
            }
            if economical.is_empty() {
                return Err(WalletError::Msg(format!(
                    "no economical UTXOs at {eff_rate} gr/B ({uneconomical_count} dust UTXO(s) cost more in fee than their value)"
                )));
            }

            let mut selected_addrs: HashSet<Hash32> = HashSet::new();
            let mut picked = Vec::new();
            let mut total_in: u64 = 0;
            let mut resolved = None;
            while !economical.is_empty() {
                let best_idx = economical
                    .iter()
                    .enumerate()
                    .max_by(|(_, (op_a, ua)), (_, (op_b, ub))| {
                        let ca = if selected_addrs.contains(&ua.output.addr_hash) {
                            same_addr_cost
                        } else {
                            new_addr_cost
                        };
                        let cb = if selected_addrs.contains(&ub.output.addr_hash) {
                            same_addr_cost
                        } else {
                            new_addr_cost
                        };
                        ((ua.output.amount as i128) - (ca as i128))
                            .cmp(&((ub.output.amount as i128) - (cb as i128)))
                            .then_with(|| ua.output.amount.cmp(&ub.output.amount))
                            .then_with(|| op_b.cmp(op_a))
                    })
                    .map(|(i, _)| i)
                    .unwrap();
                let item = economical.swap_remove(best_idx);
                selected_addrs.insert(item.1.output.addr_hash);
                total_in = total_in
                    .checked_add(item.1.output.amount)
                    .ok_or_else(|| WalletError::Msg("input sum overflow".into()))?;
                picked.push(item);
                if picked.len() > MAX_TX_IO {
                    return Err(WalletError::Msg(format!(
                        "transaction requires {} inputs, exceeding MAX_TX_IO ({MAX_TX_IO})",
                        picked.len()
                    )));
                }
                if total_in >= total_send {
                    match plan_for_selected(&picked) {
                        Ok(plan) => {
                            resolved = Some(plan);
                            break;
                        }
                        Err(e) if e.to_string().contains("insufficient") => continue,
                        Err(e) => return Err(e),
                    }
                }
            }
            resolved.ok_or_else(|| {
                WalletError::Msg(format!(
                    "insufficient spendable mature funds: have {total_in}, need {total_send} plus fee"
                ))
            })?
        };

        let mut outputs = base_outputs;
        if preview.change_amount >= DUST_FLOOR {
            let change_rec = self.try_next_unused_change_address(is_used_addr)?;
            outputs.push(Output::new_v1(
                change_rec.addr_hash()?,
                preview.change_amount,
            ));
        }
        outputs.sort();

        let mut tx = Transaction {
            coinbase_height: None,
            inputs,
            outputs,
            auth: Vec::new(),
        };
        let sighash = tx.sighash(&spent_utxos);
        let mut auth = Vec::with_capacity(unique_signers.len());
        for (_addr_hash, rec) in unique_signers {
            let pubkey = rec.pubkey_bytes()?;
            let sk = Zeroizing::new(rec.secret_key_bytes()?);
            let sig = sign_message(&sk, &sighash)?;
            auth.push(TxAuth::single_sig(pubkey, sig));
        }
        tx.auth = auth;
        debug_assert_eq!(tx.to_bytes().len(), preview.exact_bytes);
        Ok((tx, preview))
    }

    /// Build and sign an **Ownership-Proven First-Seen-Safe RBF** fee bump (`TxBump`) for a stuck
    /// unconfirmed transaction `old_tx` targeting `new_fee_rate` grains/byte.
    ///
    /// Guarantees 0-conf commerce safety: every non-wallet (merchant/recipient) output in `old_tx`
    /// is preserved bit-for-bit identically!
    /// - **Strategy 1 (works even with 1 UTXO):** Shrinks (or absorbs if `< DUST_FLOOR`) one of
    ///   this wallet's own change outputs in `old_tx` and attaches a valid SQIsign
    ///   `scruple-rbf-shrink-v1` proof signed by that change key.
    /// - **Strategy 2 (pure FSS-RBF fallback):** If `old_tx` had no wallet-owned change output (e.g.
    ///   Send Max) or change was too small to cover the extra fee, adds additional confirmed,
    ///   non-pending, non-frozen UTXO(s) from `spendable` with **zero** shrink proofs.
    pub fn build_fee_bump_tx<F>(
        &mut self,
        old_tx: &Transaction,
        spendable: &[(OutPoint, Utxo)],
        new_fee_rate: u64,
        is_used_addr: F,
    ) -> Result<(TxBump, TxBuildPreview), WalletError>
    where
        F: FnMut(&Hash32) -> bool,
    {
        if old_tx.is_coinbase() || old_tx.inputs.is_empty() || old_tx.outputs.is_empty() {
            return Err(WalletError::Msg(
                "cannot fee-bump invalid or coinbase tx".into(),
            ));
        }

        let mut key_map: HashMap<Hash32, KeyRecord> = HashMap::new();
        for k in &self.keys {
            key_map.insert(k.addr_hash()?, k.clone());
        }

        let mut utxo_by_op: HashMap<OutPoint, Utxo> = HashMap::new();
        for (op, u) in spendable {
            utxo_by_op.insert(*op, u.clone());
        }

        // Resolve original inputs (must still be live in the active UTXO set).
        let mut old_spent: Vec<(OutPoint, Utxo)> = Vec::with_capacity(old_tx.inputs.len());
        let mut old_in_sum: u64 = 0;
        let mut old_signers: BTreeMap<Hash32, KeyRecord> = BTreeMap::new();
        for op in &old_tx.inputs {
            let u = utxo_by_op.get(op).ok_or_else(|| {
                WalletError::Msg(format!(
                    "original input {}:{}:{} is no longer unspent (tx may already be confirmed)",
                    op.height, op.tx_index, op.out_index
                ))
            })?;
            if u.output.addr_version != ADDR_VERSION_SQISIGN_L1 {
                return Err(WalletError::Msg(
                    "fee bump helper currently supports v1 single-sig wallet inputs".into(),
                ));
            }
            let rec = key_map
                .get(&u.output.addr_hash)
                .ok_or_else(|| WalletError::Msg("wallet does not own original input key".into()))?;
            old_signers.insert(u.output.addr_hash, rec.clone());
            old_in_sum = old_in_sum
                .checked_add(u.output.amount)
                .ok_or_else(|| WalletError::Msg("input sum overflow".into()))?;
            old_spent.push((*op, u.clone()));
        }

        let old_out_sum: u64 = old_tx
            .outputs
            .iter()
            .try_fold(0u64, |acc, o| acc.checked_add(o.amount))
            .ok_or_else(|| WalletError::Msg("output sum overflow".into()))?;
        if old_in_sum < old_out_sum {
            return Err(WalletError::Msg(
                "original tx input sum < output sum".into(),
            ));
        }
        let old_fee = old_in_sum - old_out_sum;
        let old_size = old_tx.to_bytes().len().max(1);
        let old_txid = old_tx.txid();

        let required_fee_for_size = |new_size: usize| -> Result<u64, WalletError> {
            let rate = new_fee_rate.max(MIN_RELAY_FEE_PER_BYTE);
            let by_rate = (new_size as u64)
                .checked_mul(rate)
                .ok_or_else(|| WalletError::Msg("fee overflow".into()))?;
            // Must beat `old_fee + new_size * MIN_RELAY_FEE_PER_BYTE` AND strictly beat
            // `old_rate + MIN_RELAY_FEE_PER_BYTE`.
            let by_abs =
                old_fee.saturating_add((new_size as u64).saturating_mul(MIN_RELAY_FEE_PER_BYTE));
            let min_by_old_rate_num = (old_fee as u128)
                .saturating_mul(new_size as u128)
                .saturating_add(
                    (MIN_RELAY_FEE_PER_BYTE as u128)
                        .saturating_mul(new_size as u128)
                        .saturating_mul(old_size as u128),
                );
            let by_old_rate = min_by_old_rate_num.div_ceil(old_size as u128) as u64;
            Ok(by_rate.max(by_abs).max(by_old_rate))
        };

        // Identify the largest wallet-owned change output in `old_tx.outputs` (prefer odd change).
        let owned_change_idx = old_tx
            .outputs
            .iter()
            .enumerate()
            .filter(|(_, o)| {
                o.addr_version == ADDR_VERSION_SQISIGN_L1 && key_map.contains_key(&o.addr_hash)
            })
            .max_by_key(|(_, o)| {
                let is_chg = key_map
                    .get(&o.addr_hash)
                    .map(KeyRecord::is_change)
                    .unwrap_or(false);
                (is_chg, o.amount)
            })
            .map(|(idx, _)| idx);

        // Strategy 1: shrink our own change output (preserving every other output bit-for-bit!).
        if let Some(chg_idx) = owned_change_idx {
            let chg_out = &old_tx.outputs[chg_idx];
            let chg_key = key_map[&chg_out.addr_hash].clone();
            let other_outputs: Vec<Output> = old_tx
                .outputs
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != chg_idx)
                .map(|(_, o)| o.clone())
                .collect();
            let other_sum = old_out_sum - chg_out.amount;
            let inputs = old_tx.inputs.clone();
            let spent_utxos: Vec<Utxo> = old_spent.iter().map(|(_, u)| u.clone()).collect();
            let signer_count = old_signers.len();

            // Check if keeping a shrunk change output (>= DUST_FLOOR) covers the bump fee.
            let mut candidate_outputs: Option<(Vec<Output>, usize, u64, u64, u64)> = None;
            {
                let mut test_outs = other_outputs.clone();
                test_outs.push(chg_out.clone());
                let bytes_keep = exact_v1_tx_bytes_with_outputs(&inputs, &test_outs, signer_count);
                let req_fee_keep = required_fee_for_size(bytes_keep)?;
                if bytes_keep <= MAX_TX_SIZE && old_in_sum >= other_sum.saturating_add(req_fee_keep)
                {
                    let new_chg = old_in_sum - other_sum - req_fee_keep;
                    if new_chg >= DUST_FLOOR && new_chg < chg_out.amount {
                        let mut outs = other_outputs.clone();
                        outs.push(Output::new_v1(chg_out.addr_hash, new_chg));
                        outs.sort();
                        let exact_b = exact_v1_tx_bytes_with_outputs(&inputs, &outs, signer_count);
                        let final_fee = old_in_sum - other_sum - new_chg;
                        if exact_b <= MAX_TX_SIZE && final_fee >= required_fee_for_size(exact_b)? {
                            candidate_outputs = Some((outs, exact_b, final_fee, new_chg, 0));
                        }
                    }
                }
            }
            // Otherwise, try dropping the change output completely (only if other_outputs non-empty).
            if candidate_outputs.is_none() && !other_outputs.is_empty() {
                let mut outs = other_outputs.clone();
                outs.sort();
                let bytes_drop = exact_v1_tx_bytes_with_outputs(&inputs, &outs, signer_count);
                let req_fee_drop = required_fee_for_size(bytes_drop)?;
                if bytes_drop <= MAX_TX_SIZE && old_in_sum >= other_sum.saturating_add(req_fee_drop)
                {
                    let final_fee = old_in_sum - other_sum;
                    let absorbed = final_fee - req_fee_drop;
                    candidate_outputs = Some((outs, bytes_drop, final_fee, 0, absorbed));
                }
            }

            if let Some((outputs, exact_bytes, fee, change_amount, absorbed)) = candidate_outputs {
                let mut new_tx = Transaction {
                    coinbase_height: None,
                    inputs,
                    outputs,
                    auth: Vec::new(),
                };
                let new_txid = new_tx.txid();
                let sighash = new_tx.sighash(&spent_utxos);

                let mut auth = Vec::with_capacity(old_signers.len());
                for (_ah, rec) in old_signers {
                    let pk = rec.pubkey_bytes()?;
                    let sk = Zeroizing::new(rec.secret_key_bytes()?);
                    let sig = sign_message(&sk, &sighash)?;
                    auth.push(TxAuth::single_sig(pk, sig));
                }
                new_tx.auth = auth;

                // Sign the off-chain `scruple-rbf-shrink-v1` proof with the shrunk change key.
                let shrink_digest = rbf_shrink_sighash(&old_txid, &new_txid);
                let chg_pk = chg_key.pubkey_bytes()?;
                let chg_sk = Zeroizing::new(chg_key.secret_key_bytes()?);
                let chg_sig = sign_message(&chg_sk, &shrink_digest)?;
                let shrink_proof = RbfShrinkProof {
                    old_txid,
                    auth: TxAuth::single_sig(chg_pk, chg_sig),
                };

                let preview = TxBuildPreview {
                    exact_bytes,
                    fee,
                    effective_fee_rate: fee as f64 / exact_bytes.max(1) as f64,
                    send_amount: other_sum,
                    change_amount,
                    change_absorbed_as_fee: absorbed,
                    input_count: new_tx.inputs.len(),
                    output_count: new_tx.outputs.len(),
                };
                return Ok((
                    TxBump {
                        tx: new_tx,
                        shrink_proofs: vec![shrink_proof],
                    },
                    preview,
                ));
            }
        }

        // Strategy 2 (Pure FSS-RBF): preserve ALL outputs of `old_tx` identically and attach extra
        // confirmed, non-pending, non-frozen UTXO(s) to fund the higher fee (0 shrink proofs!).
        let old_input_set: HashSet<OutPoint> = old_tx.inputs.iter().copied().collect();
        let mut extra_candidates: Vec<(OutPoint, Utxo)> = spendable
            .iter()
            .filter(|(op, u)| {
                !old_input_set.contains(op)
                    && !self.pending_spent.contains(op)
                    && !self.frozen_outpoints.contains(op)
                    && u.output.addr_version == ADDR_VERSION_SQISIGN_L1
                    && u.output.amount > 0
                    && key_map.contains_key(&u.output.addr_hash)
            })
            .cloned()
            .collect();
        let allow_change_output = old_tx.outputs.len() < MAX_STANDARD_TX_OUTPUTS;
        extra_candidates.sort_by(|(op_a, ua), (op_b, ub)| {
            if allow_change_output {
                // Largest-first minimizes input count when a change output can be created.
                ub.output
                    .amount
                    .cmp(&ua.output.amount)
                    .then_with(|| op_a.cmp(op_b))
            } else {
                // Smallest-first when already at MAX_STANDARD_TX_OUTPUTS so a small extra UTXO
                // can fund the bump with sub-dust excess instead of burning a large UTXO.
                ua.output
                    .amount
                    .cmp(&ub.output.amount)
                    .then_with(|| op_a.cmp(op_b))
            }
        });

        let mut combined_spent = old_spent;
        let mut combined_in = old_in_sum;
        let mut combined_signers = old_signers;
        let mut burn_blocked: Option<(&'static str, u64)> = None;

        for extra in extra_candidates {
            let rec = key_map[&extra.1.output.addr_hash].clone();
            combined_signers.insert(extra.1.output.addr_hash, rec);
            combined_in = combined_in
                .checked_add(extra.1.output.amount)
                .ok_or_else(|| WalletError::Msg("input sum overflow".into()))?;
            combined_spent.push(extra);
            if combined_spent.len() > MAX_TX_IO {
                return Err(WalletError::Msg(format!(
                    "fee bump exceeds MAX_TX_IO ({MAX_TX_IO})"
                )));
            }

            let mut sorted = combined_spent.clone();
            sorted.sort_by_key(|(op, _)| *op);
            let inputs: Vec<OutPoint> = sorted.iter().map(|(op, _)| *op).collect();
            let spent_utxos: Vec<Utxo> = sorted.iter().map(|(_, u)| u.clone()).collect();
            let signer_count = combined_signers.len();

            // First try with a fresh change output for the extra input's remainder.
            let mut change_blocked_by_limit: Option<&'static str> = None;
            if !allow_change_output {
                change_blocked_by_limit = Some("MAX_STANDARD_TX_OUTPUTS");
            } else {
                let mut outs_with_chg = old_tx.outputs.clone();
                outs_with_chg.push(Output::new_v1([0u8; 32], combined_in - old_out_sum));
                let b2 = exact_v1_tx_bytes_with_outputs(&inputs, &outs_with_chg, signer_count);
                if b2 > MAX_TX_SIZE {
                    change_blocked_by_limit = Some("MAX_TX_SIZE");
                } else {
                    let req_fee = required_fee_for_size(b2)?;
                    if combined_in >= old_out_sum.saturating_add(req_fee) {
                        let chg = combined_in - old_out_sum - req_fee;
                        if chg >= DUST_FLOOR {
                            let mut outs = old_tx.outputs.clone();
                            let chg_rec = self.try_next_unused_change_address(is_used_addr)?;
                            outs.push(Output::new_v1(chg_rec.addr_hash()?, chg));
                            outs.sort();
                            let exact_b =
                                exact_v1_tx_bytes_with_outputs(&inputs, &outs, signer_count);
                            let mut new_tx = Transaction {
                                coinbase_height: None,
                                inputs,
                                outputs: outs,
                                auth: Vec::new(),
                            };
                            let sighash = new_tx.sighash(&spent_utxos);
                            let mut auth = Vec::with_capacity(combined_signers.len());
                            for (_ah, r) in combined_signers {
                                let pk = r.pubkey_bytes()?;
                                let sk = Zeroizing::new(r.secret_key_bytes()?);
                                let sig = sign_message(&sk, &sighash)?;
                                auth.push(TxAuth::single_sig(pk, sig));
                            }
                            new_tx.auth = auth;
                            let preview = TxBuildPreview {
                                exact_bytes: exact_b,
                                fee: req_fee,
                                effective_fee_rate: req_fee as f64 / exact_b.max(1) as f64,
                                send_amount: old_out_sum,
                                change_amount: chg,
                                change_absorbed_as_fee: 0,
                                input_count: new_tx.inputs.len(),
                                output_count: new_tx.outputs.len(),
                            };
                            return Ok((
                                TxBump {
                                    tx: new_tx,
                                    shrink_proofs: Vec::new(),
                                },
                                preview,
                            ));
                        }
                    }
                }
            }

            // Otherwise try keeping exact original outputs (absorbing any sub-dust extra into fee).
            let b1 = exact_v1_tx_bytes_with_outputs(&inputs, &old_tx.outputs, signer_count);
            if b1 <= MAX_TX_SIZE {
                let req_fee = required_fee_for_size(b1)?;
                if combined_in >= old_out_sum.saturating_add(req_fee) {
                    let final_fee = combined_in - old_out_sum;
                    let absorbed = final_fee - req_fee;
                    if let Some(limit_name) = change_blocked_by_limit {
                        if absorbed >= DUST_FLOOR {
                            burn_blocked = Some((limit_name, absorbed));
                            break;
                        }
                    }
                    let mut outs = old_tx.outputs.clone();
                    outs.sort();
                    let mut new_tx = Transaction {
                        coinbase_height: None,
                        inputs,
                        outputs: outs,
                        auth: Vec::new(),
                    };
                    let sighash = new_tx.sighash(&spent_utxos);
                    let mut auth = Vec::with_capacity(combined_signers.len());
                    for (_ah, r) in combined_signers {
                        let pk = r.pubkey_bytes()?;
                        let sk = Zeroizing::new(r.secret_key_bytes()?);
                        let sig = sign_message(&sk, &sighash)?;
                        auth.push(TxAuth::single_sig(pk, sig));
                    }
                    new_tx.auth = auth;
                    let preview = TxBuildPreview {
                        exact_bytes: b1,
                        fee: final_fee,
                        effective_fee_rate: final_fee as f64 / b1.max(1) as f64,
                        send_amount: old_out_sum,
                        change_amount: 0,
                        change_absorbed_as_fee: absorbed,
                        input_count: new_tx.inputs.len(),
                        output_count: new_tx.outputs.len(),
                    };
                    return Ok((
                        TxBump {
                            tx: new_tx,
                            shrink_proofs: Vec::new(),
                        },
                        preview,
                    ));
                }
            }
        }

        if let Some((limit_name, absorbed)) = burn_blocked {
            return Err(WalletError::Msg(format!(
                "cannot add change output for fee bump (blocked by {limit_name}) and refusing to burn {absorbed} grains (>= DUST_FLOOR {DUST_FLOOR}) as excess fee"
            )));
        }

        Err(WalletError::Msg(
            "insufficient change or extra confirmed UTXOs to fund fee bump without altering payment outputs"
                .into(),
        ))
    }
}

// ===========================================================================
// Native M-of-N SQIsign Multisig (`xsl2:`) & Offline JSON Cosigning
// ===========================================================================

/// Canonical M-of-N SQIsign Round-3 Level 1 multisig descriptor.
///
/// Public keys are always sorted strictly ascending so every cosigner derives the exact
/// same `xsl2:<64-hex>` address regardless of argument order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultisigDescriptor {
    pub threshold: u8,
    pub pubkeys: Vec<[u8; PK_LEN]>,
}

#[derive(Serialize, Deserialize)]
struct MultisigDescriptorSerde {
    threshold: u8,
    pubkeys: Vec<String>,
}

impl Serialize for MultisigDescriptor {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let proxy = MultisigDescriptorSerde {
            threshold: self.threshold,
            pubkeys: self.pubkeys.iter().map(hex::encode).collect(),
        };
        proxy.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for MultisigDescriptor {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let proxy = MultisigDescriptorSerde::deserialize(deserializer)?;
        let mut pubkeys = Vec::with_capacity(proxy.pubkeys.len());
        for hex_pk in proxy.pubkeys {
            let raw = hex::decode(&hex_pk).map_err(serde::de::Error::custom)?;
            let pk: [u8; PK_LEN] = raw.try_into().map_err(|_| {
                serde::de::Error::custom(format!("multisig pubkey must be {PK_LEN} bytes"))
            })?;
            pubkeys.push(pk);
        }
        Ok(Self {
            threshold: proxy.threshold,
            pubkeys,
        })
    }
}

impl MultisigDescriptor {
    /// Create a canonical `MultisigDescriptor`, sorting `pubkeys` ascending and rejecting
    /// duplicate keys, `threshold == 0`, `threshold > N`, or `N > MAX_MULTISIG_KEYS`.
    pub fn new(threshold: u8, mut pubkeys: Vec<[u8; PK_LEN]>) -> Result<Self, WalletError> {
        pubkeys.sort();
        let desc = Self { threshold, pubkeys };
        desc.validate()?;
        Ok(desc)
    }

    /// Parse `threshold` and hex-encoded 83-byte public keys into a canonical `MultisigDescriptor`.
    pub fn from_hex(threshold: u8, pubkey_hexes: &[String]) -> Result<Self, WalletError> {
        let mut pubkeys = Vec::with_capacity(pubkey_hexes.len());
        for h in pubkey_hexes {
            let raw = hex::decode(h.trim())
                .map_err(|e| WalletError::Msg(format!("invalid pubkey hex: {e}")))?;
            let pk: [u8; PK_LEN] = raw.try_into().map_err(|v: Vec<u8>| {
                WalletError::Msg(format!(
                    "pubkey must be exactly {PK_LEN} bytes ({} hex chars), got {} bytes",
                    PK_LEN * 2,
                    v.len()
                ))
            })?;
            pubkeys.push(pk);
        }
        Self::new(threshold, pubkeys)
    }

    /// Validate that `threshold` and `pubkeys` satisfy all v2 multisig consensus invariants.
    pub fn validate(&self) -> Result<(), WalletError> {
        let _ = multisig_address_hash(self.threshold, &self.pubkeys)?;
        Ok(())
    }

    /// Derive the 32-byte `scruple-addr-v2` commitment hash.
    pub fn addr_hash(&self) -> Result<Hash32, WalletError> {
        Ok(multisig_address_hash(self.threshold, &self.pubkeys)?)
    }

    /// Format the canonical `xsl2:<64-hex>` address string.
    pub fn address(&self) -> Result<String, WalletError> {
        let hash = self.addr_hash()?;
        Ok(format_address(ADDR_VERSION_MULTISIG_SQISIGN_L1, &hash))
    }

    /// Exact wire length (bytes) of a finalized `TxAuth::Multisig` entry for this descriptor.
    pub fn auth_encoded_len(&self) -> usize {
        1 + 1 + 1 + self.pubkeys.len() * PK_LEN + 1 + (self.threshold as usize) * (1 + SIG_LEN)
    }
}

fn default_vault_change_index() -> u32 {
    1
}

/// Pack a slice of 83-byte SQIsign public keys into unpadded RFC 4648 §5 base64url.
pub fn pack_pubkey_pool_b64(pubkeys: &[[u8; PK_LEN]]) -> String {
    let mut raw = Vec::with_capacity(pubkeys.len() * PK_LEN);
    for pk in pubkeys {
        raw.extend_from_slice(pk);
    }
    base64url_encode(&raw)
}

/// Unpack a base64url-encoded array of 83-byte SQIsign public keys.
pub fn unpack_pubkey_pool_b64(b64: &str) -> Result<Vec<[u8; PK_LEN]>, WalletError> {
    let trimmed = b64.trim();
    let max_raw_bytes = (MAX_VAULT_POOL_SIZE as usize) * PK_LEN;
    let max_b64_len = max_raw_bytes.div_ceil(3) * 4;
    if trimmed.len() > max_b64_len {
        return Err(WalletError::Msg(format!(
            "pubkey pool base64url length {} exceeds max {max_b64_len}",
            trimmed.len()
        )));
    }
    let raw = base64url_decode_strict(trimmed)
        .map_err(|e| WalletError::Msg(format!("invalid pubkey pool base64url: {e}")))?;
    if !raw.len().is_multiple_of(PK_LEN) {
        return Err(WalletError::Msg(format!(
            "pubkey pool byte length {} is not a multiple of {PK_LEN}",
            raw.len()
        )));
    }
    let count = raw.len() / PK_LEN;
    if count > MAX_VAULT_POOL_SIZE as usize {
        return Err(WalletError::Msg(format!(
            "pubkey pool count {count} exceeds max {MAX_VAULT_POOL_SIZE}"
        )));
    }
    let mut out = Vec::with_capacity(count);
    for &pk in raw.as_chunks::<PK_LEN>().0 {
        out.push(pk);
    }
    Ok(out)
}

/// Persisted cosigner entry inside a saved [`MultisigVault`] (public metadata only; zero secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultisigCosigner {
    pub label: String,
    pub role: CosignerRole,
    pub pubkey_hex: String,
    /// Optional base64url-encoded packed `pool_size * 83` bytes of deterministic SQIsign public
    /// keys (`0..pool_size`). Index `0` MUST equal `pubkey_hex`. `None` for legacy single-address
    /// vaults (`pool_size == 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey_pool_b64: Option<String>,
    /// Optional base64url-encoded packed extra public keys (`pool_size..total`), used for Offline
    /// Paper Backup so future `+500` pool extensions only require PC + Phone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_reserve_b64: Option<String>,
}

impl MultisigCosigner {
    pub fn pubkey_bytes(&self) -> Result<[u8; PK_LEN], WalletError> {
        let raw = hex::decode(self.pubkey_hex.trim())
            .map_err(|e| WalletError::Msg(format!("invalid cosigner pubkey hex: {e}")))?;
        raw.try_into().map_err(|v: Vec<u8>| {
            WalletError::Msg(format!(
                "cosigner pubkey must be {PK_LEN} bytes, got {} bytes",
                v.len()
            ))
        })
    }

    /// Decode the active public keypool (`0..pool_size`). Legacy single-key cosigners return a
    /// 1-element vector containing `[pubkey_bytes()]`.
    pub fn decode_pubkey_pool(&self) -> Result<Vec<[u8; PK_LEN]>, WalletError> {
        let pk0 = self.pubkey_bytes()?;
        match &self.pubkey_pool_b64 {
            None => Ok(vec![pk0]),
            Some(b64) if b64.trim().is_empty() => Ok(vec![pk0]),
            Some(b64) => {
                let pool = unpack_pubkey_pool_b64(b64)?;
                if pool.is_empty() {
                    return Err(WalletError::Msg("cosigner pubkey_pool_b64 is empty".into()));
                }
                if pool[0] != pk0 {
                    return Err(WalletError::Msg(
                        "cosigner pubkey_pool_b64[0] does not match pubkey_hex".into(),
                    ));
                }
                Ok(pool)
            }
        }
    }

    /// Decode any optional offline backup public reserve keys (`pool_size..total`).
    pub fn decode_backup_reserve(&self) -> Result<Vec<[u8; PK_LEN]>, WalletError> {
        match &self.backup_reserve_b64 {
            None => Ok(Vec::new()),
            Some(b64) if b64.trim().is_empty() => Ok(Vec::new()),
            Some(b64) => unpack_pubkey_pool_b64(b64),
        }
    }

    /// Number of active public keys in this cosigner's pool (`>= 1`).
    pub fn pool_size(&self) -> u32 {
        self.decode_pubkey_pool()
            .map(|p| p.len() as u32)
            .unwrap_or(1)
    }

    /// Number of extra pre-derived reserve keys stored for future pool extensions.
    pub fn reserve_size(&self) -> u32 {
        self.decode_backup_reserve()
            .map(|r| r.len() as u32)
            .unwrap_or(0)
    }

    /// Return the 83-byte SQIsign public key at derivation `index`.
    pub fn pubkey_at(&self, index: u32) -> Result<[u8; PK_LEN], WalletError> {
        if index == 0 {
            return self.pubkey_bytes();
        }
        let pool = self.decode_pubkey_pool()?;
        pool.get(index as usize).copied().ok_or_else(|| {
            WalletError::Msg(format!(
                "cosigner {:?} keypool index {index} out of bounds (pool size {})",
                self.label,
                pool.len()
            ))
        })
    }
}

/// Persisted M-of-N multisig vault stored inside `Wallet.multisig_vaults` (compatible with
/// `scruple-android`'s `WalletData.multisig_vaults` schema).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultisigVault {
    /// 64-char lowercase hex `scruple-addr-v2` commitment hash of index `0`.
    pub id: String,
    pub name: String,
    pub threshold: u8,
    /// Cosigners canonically sorted strictly ascending by raw 83-byte index-0 pubkey.
    pub cosigners: Vec<MultisigCosigner>,
    /// Unix timestamp (seconds) when this vault was saved.
    pub created_at: u64,
    /// Multisig HD account number (default `0`).
    #[serde(default)]
    pub account: u32,
    /// Next suggested even receive index (`0, 2, 4, ...`).
    #[serde(default)]
    pub next_receive_index: u32,
    /// Next suggested odd change index (`1, 3, 5, ...`).
    #[serde(default = "default_vault_change_index")]
    pub next_change_index: u32,
}

impl MultisigVault {
    /// Construct and validate a canonical single-address `MultisigVault`, sorting cosigners
    /// strictly ascending by raw 83-byte pubkey, validating every SQIsign public key curve,
    /// and computing `id`.
    pub fn new(
        name: String,
        threshold: u8,
        cosigners: Vec<(String, CosignerRole, [u8; PK_LEN])>,
        created_at: u64,
    ) -> Result<Self, WalletError> {
        let pooled = cosigners
            .into_iter()
            .map(|(label, role, pk)| (label, role, vec![pk], None))
            .collect();
        Self::new_with_pools(name, threshold, 0, pooled, created_at)
    }

    /// Construct and validate a canonical rotating-address `MultisigVault` from per-cosigner
    /// public keypools (`0..pool_size`) and optional Paper Backup public reserves (`pool_size..`).
    #[allow(clippy::type_complexity)]
    pub fn new_with_pools(
        name: String,
        threshold: u8,
        account: u32,
        cosigners: Vec<(
            String,
            CosignerRole,
            Vec<[u8; PK_LEN]>,
            Option<Vec<[u8; PK_LEN]>>,
        )>,
        created_at: u64,
    ) -> Result<Self, WalletError> {
        if cosigners.is_empty() || cosigners.len() > MAX_MULTISIG_KEYS {
            return Err(WalletError::Msg(format!(
                "cosigner count {} out of range 1..={MAX_MULTISIG_KEYS}",
                cosigners.len()
            )));
        }
        if threshold == 0 || (threshold as usize) > cosigners.len() {
            return Err(WalletError::Msg(format!(
                "multisig threshold {threshold} out of range 1..={}",
                cosigners.len()
            )));
        }
        let expected_pool_len = cosigners[0].2.len();
        if expected_pool_len == 0 || expected_pool_len > MAX_VAULT_POOL_SIZE as usize {
            return Err(WalletError::Msg(format!(
                "vault pool size {expected_pool_len} out of range 1..={MAX_VAULT_POOL_SIZE}"
            )));
        }
        let mut total_pubkeys: usize = 0;
        for (_, _, pool, reserve) in &cosigners {
            if pool.len() != expected_pool_len {
                return Err(WalletError::Msg(format!(
                    "mismatched cosigner pool lengths ({} vs {expected_pool_len})",
                    pool.len()
                )));
            }
            let res_len = reserve.as_ref().map(|r| r.len()).unwrap_or(0);
            if expected_pool_len.saturating_add(res_len) > MAX_VAULT_POOL_SIZE as usize {
                return Err(WalletError::Msg(
                    "vault pool + backup reserve exceeds MAX_VAULT_POOL_SIZE".into(),
                ));
            }
            total_pubkeys = total_pubkeys
                .saturating_add(pool.len())
                .saturating_add(res_len);
            if total_pubkeys > MAX_VAULT_TOTAL_PUBKEYS {
                return Err(WalletError::Msg(format!(
                    "vault total public keys {total_pubkeys} exceeds max {MAX_VAULT_TOTAL_PUBKEYS}"
                )));
            }
        }
        let mut entries = cosigners;
        entries.sort_by_key(|(_, _, pool, _)| pool[0]);
        // Validate cheap structural invariants (index-0 uniqueness/threshold & per-index
        // distinctness across cosigners) BEFORE running expensive SQIsign curve checks.
        let pubkeys_0: Vec<[u8; PK_LEN]> = entries.iter().map(|(_, _, pool, _)| pool[0]).collect();
        let addr_hash = multisig_address_hash(threshold, &pubkeys_0)?;
        for idx in 1..expected_pool_len {
            for (i, (_, _, pool_i, _)) in entries.iter().enumerate() {
                let pk_i = pool_i[idx];
                for (_, _, pool_j, _) in &entries[(i + 1)..] {
                    if pk_i == pool_j[idx] {
                        return Err(WalletError::Msg(format!(
                            "duplicate cosigner public key at rotated pool index {idx}"
                        )));
                    }
                }
            }
        }
        let mut out_cosigners = Vec::with_capacity(entries.len());
        for (label, role, pool, reserve) in entries {
            validate_public_key_curve(&pool[0])?;
            for pk in &pool[1..] {
                validate_public_key_curve(pk)?;
            }
            if let Some(res) = &reserve {
                for pk in res {
                    validate_public_key_curve(pk)?;
                }
            }
            let clean_label = {
                let s = sanitize_label(&label);
                if s.is_empty() {
                    role.display_name().to_string()
                } else {
                    s
                }
            };
            let pubkey_pool_b64 = if pool.len() > 1 {
                Some(pack_pubkey_pool_b64(&pool))
            } else {
                None
            };
            let backup_reserve_b64 = reserve.and_then(|res| {
                if res.is_empty() {
                    None
                } else {
                    Some(pack_pubkey_pool_b64(&res))
                }
            });
            out_cosigners.push(MultisigCosigner {
                label: clean_label,
                role,
                pubkey_hex: hex::encode(pool[0]),
                pubkey_pool_b64,
                backup_reserve_b64,
            });
        }
        let clean_name = {
            let s = sanitize_label(&name);
            if s.is_empty() {
                format!("{threshold}-of-{} Vault", out_cosigners.len())
            } else {
                s
            }
        };
        let vault = Self {
            id: hex::encode(addr_hash),
            name: clean_name,
            threshold,
            cosigners: out_cosigners,
            created_at,
            account,
            next_receive_index: 0,
            next_change_index: 1,
        };
        vault.validate()?;
        Ok(vault)
    }

    /// Construct a `MultisigVault` from a validated `FinalVaultPayload` (`xslms1:v:`, v1 or v2).
    pub fn from_final_payload(
        payload: &FinalVaultPayload,
        created_at: u64,
    ) -> Result<Self, WalletError> {
        payload
            .validate()
            .map_err(|e| WalletError::Msg(e.to_string()))?;
        let entries = payload
            .cosigners
            .iter()
            .map(|c| {
                let reserve = if c.backup_reserve.is_empty() {
                    None
                } else {
                    Some(c.backup_reserve.clone())
                };
                (c.label.clone(), c.role, c.full_pool(), reserve)
            })
            .collect();
        Self::new_with_pools(
            payload.vault_name.clone(),
            payload.threshold,
            payload.account,
            entries,
            created_at,
        )
    }

    /// Validate structural invariants, canonical pubkey sort order, pool consistency, and `id`
    /// hash match.
    pub fn validate(&self) -> Result<(), WalletError> {
        if self.cosigners.is_empty() || self.cosigners.len() > MAX_MULTISIG_KEYS {
            return Err(WalletError::Msg(format!(
                "cosigner count {} out of range 1..={MAX_MULTISIG_KEYS}",
                self.cosigners.len()
            )));
        }
        if self.threshold == 0 || (self.threshold as usize) > self.cosigners.len() {
            return Err(WalletError::Msg(format!(
                "multisig threshold {} out of range 1..={}",
                self.threshold,
                self.cosigners.len()
            )));
        }
        let mut pubkeys = Vec::with_capacity(self.cosigners.len());
        let mut pools: Vec<Vec<[u8; PK_LEN]>> = Vec::with_capacity(self.cosigners.len());
        let mut expected_pool_len: Option<usize> = None;
        let mut total_pubkeys: usize = 0;
        for c in &self.cosigners {
            let pool = c.decode_pubkey_pool()?;
            let res = c.decode_backup_reserve()?;
            if pool.len().saturating_add(res.len()) > MAX_VAULT_POOL_SIZE as usize {
                return Err(WalletError::Msg(
                    "cosigner pool + backup_reserve exceeds MAX_VAULT_POOL_SIZE".into(),
                ));
            }
            total_pubkeys = total_pubkeys
                .saturating_add(pool.len())
                .saturating_add(res.len());
            if total_pubkeys > MAX_VAULT_TOTAL_PUBKEYS {
                return Err(WalletError::Msg(format!(
                    "vault total public keys {total_pubkeys} exceeds max {MAX_VAULT_TOTAL_PUBKEYS}"
                )));
            }
            if let Some(exp) = expected_pool_len {
                if pool.len() != exp {
                    return Err(WalletError::Msg(format!(
                        "mismatched cosigner pool sizes ({} vs {exp})",
                        pool.len()
                    )));
                }
            } else {
                expected_pool_len = Some(pool.len());
            }
            pubkeys.push(pool[0]);
            pools.push(pool);
        }
        let hash = multisig_address_hash(self.threshold, &pubkeys)?;
        let expected_id = hex::encode(hash);
        if self.id != expected_id {
            return Err(WalletError::Msg(format!(
                "multisig vault id {:?} does not match derived hash {:?}",
                self.id, expected_id
            )));
        }
        // Enforce per-index pubkey distinctness across all cosigners for every rotated index so
        // no malformed pool can break rotated address derivation.
        let pool_len = expected_pool_len.unwrap_or(1);
        for idx in 1..pool_len {
            for (i, pool_i) in pools.iter().enumerate() {
                let pk_i = pool_i[idx];
                for pool_j in &pools[(i + 1)..] {
                    if pk_i == pool_j[idx] {
                        return Err(WalletError::Msg(format!(
                            "duplicate cosigner public key at rotated pool index {idx}"
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    /// Number of pre-derived addresses in this vault (`1` for legacy single-address vaults,
    /// `500` by default for rotating vaults).
    pub fn pool_size(&self) -> u32 {
        self.cosigners.first().map(|c| c.pool_size()).unwrap_or(1)
    }

    /// Returns `true` if this vault supports rotating receive & change addresses (`pool_size > 1`).
    pub fn is_rotating(&self) -> bool {
        self.pool_size() > 1
    }

    /// Maximum backup reserve count across OfflineBackup cosigners (`0` if none stored).
    pub fn backup_reserve_size(&self) -> u32 {
        self.cosigners
            .iter()
            .filter(|c| c.role == CosignerRole::OfflineBackup)
            .map(|c| c.reserve_size())
            .min()
            .unwrap_or(0)
    }

    /// Build the canonical `MultisigDescriptor` at index `0` (also the vault identity descriptor).
    pub fn descriptor(&self) -> Result<MultisigDescriptor, WalletError> {
        self.descriptor_at(0)
    }

    /// Build the canonical `MultisigDescriptor` at derivation `index` (`0..pool_size`).
    ///
    /// Public keys at `index` are sorted canonically inside `MultisigDescriptor::new`, so every
    /// cosigner and every recovery derives the exact same `xsl2:` address.
    pub fn descriptor_at(&self, index: u32) -> Result<MultisigDescriptor, WalletError> {
        let mut pubkeys = Vec::with_capacity(self.cosigners.len());
        for c in &self.cosigners {
            pubkeys.push(c.pubkey_at(index)?);
        }
        MultisigDescriptor::new(self.threshold, pubkeys)
    }

    pub fn addr_hash(&self) -> Result<Hash32, WalletError> {
        self.addr_hash_at(0)
    }

    pub fn addr_hash_at(&self, index: u32) -> Result<Hash32, WalletError> {
        self.descriptor_at(index)?.addr_hash()
    }

    pub fn address_bech32m(&self, network: Network) -> Result<String, WalletError> {
        self.address_bech32m_at(network, 0)
    }

    pub fn address_bech32m_at(&self, network: Network, index: u32) -> Result<String, WalletError> {
        let hash = self.addr_hash_at(index)?;
        Ok(format_address_bech32m(
            network,
            ADDR_VERSION_MULTISIG_SQISIGN_L1,
            &hash,
        ))
    }

    pub fn address_legacy(&self) -> Result<String, WalletError> {
        self.address_legacy_at(0)
    }

    pub fn address_legacy_at(&self, index: u32) -> Result<String, WalletError> {
        let hash = self.addr_hash_at(index)?;
        Ok(format_address(ADDR_VERSION_MULTISIG_SQISIGN_L1, &hash))
    }

    pub fn security_code(&self, network: Network) -> Result<String, WalletError> {
        let hash = self.addr_hash()?;
        Ok(vault_security_code(
            network,
            self.threshold,
            self.cosigners.len() as u8,
            &hash,
        ))
    }

    /// Compute the upper exclusive index to scan on-chain given `highest_used_index` and
    /// `gap_limit` (covering both even receive and odd change chains).
    pub fn scan_window_end(&self, highest_used_index: Option<u32>, gap_limit: u32) -> u32 {
        let pool = self.pool_size();
        if pool <= 1 {
            return 1;
        }
        let gap_span = gap_limit.saturating_mul(2).max(2);
        let from_used = highest_used_index
            .map(|h| h.saturating_add(1))
            .unwrap_or(0)
            .saturating_add(gap_span);
        let from_next = self
            .next_receive_index
            .max(self.next_change_index)
            .saturating_add(gap_span);
        from_used.max(from_next).min(pool)
    }

    /// Derive `(index, addr_hash, MultisigDescriptor)` for every index in `0..limit.min(pool_size)`.
    ///
    /// Decodes each cosigner's base64url pool once for O(limit) performance.
    pub fn all_descriptors_up_to(
        &self,
        limit: u32,
    ) -> Result<Vec<(u32, Hash32, MultisigDescriptor)>, WalletError> {
        let pools: Vec<Vec<[u8; PK_LEN]>> = self
            .cosigners
            .iter()
            .map(|c| c.decode_pubkey_pool())
            .collect::<Result<_, _>>()?;
        let cap = (limit as usize).min(pools.first().map(|p| p.len()).unwrap_or(0));
        let mut out = Vec::with_capacity(cap);
        for idx in 0..cap {
            let pks: Vec<[u8; PK_LEN]> = pools.iter().map(|p| p[idx]).collect();
            let desc = MultisigDescriptor::new(self.threshold, pks)?;
            let hash = desc.addr_hash()?;
            out.push((idx as u32, hash, desc));
        }
        Ok(out)
    }

    /// Find the lowest unused even receive index (`>= self.next_receive_index & !1`) not present
    /// in `used_hashes`. For legacy single-address vaults (`pool_size == 1`), always returns `0`.
    pub fn next_unused_receive_index(
        &self,
        used_hashes: &HashSet<Hash32>,
    ) -> Result<u32, WalletError> {
        let pool = self.pool_size();
        if pool <= 1 {
            return Ok(0);
        }
        let pools: Vec<Vec<[u8; PK_LEN]>> = self
            .cosigners
            .iter()
            .map(|c| c.decode_pubkey_pool())
            .collect::<Result<_, _>>()?;
        let start = (self.next_receive_index & !1).min(pool.saturating_sub(1) & !1);
        let mut idx = start;
        while idx < pool {
            let pks: Vec<[u8; PK_LEN]> = pools.iter().map(|p| p[idx as usize]).collect();
            let hash = MultisigDescriptor::new(self.threshold, pks)?.addr_hash()?;
            if !used_hashes.contains(&hash) {
                return Ok(idx);
            }
            idx = idx.saturating_add(2);
        }
        // Pool exhausted — fall back to last even index.
        Ok(pool.saturating_sub(1) & !1)
    }

    /// Find the lowest unused odd change index (`>= odd(self.next_change_index)`) not present in
    /// `used_hashes`. For legacy single-address vaults (`pool_size == 1`), returns `0`.
    pub fn next_unused_change_index(
        &self,
        used_hashes: &HashSet<Hash32>,
    ) -> Result<u32, WalletError> {
        let pool = self.pool_size();
        if pool <= 1 {
            return Ok(0);
        }
        let pools: Vec<Vec<[u8; PK_LEN]>> = self
            .cosigners
            .iter()
            .map(|c| c.decode_pubkey_pool())
            .collect::<Result<_, _>>()?;
        let start = if self.next_change_index % 2 == 1 {
            self.next_change_index
        } else {
            self.next_change_index.saturating_add(1)
        };
        let mut idx = start;
        while idx < pool {
            let pks: Vec<[u8; PK_LEN]> = pools.iter().map(|p| p[idx as usize]).collect();
            let hash = MultisigDescriptor::new(self.threshold, pks)?.addr_hash()?;
            if !used_hashes.contains(&hash) {
                return Ok(idx);
            }
            idx = idx.saturating_add(2);
        }
        // Pool exhausted — fall back to last odd index (or 0 if pool == 1).
        Ok(if pool >= 2 { (pool - 1) | 1 } else { 0 }.min(pool - 1))
    }

    /// Return the address index matching `addr_hash` within `0..pool_size`, if any.
    pub fn find_address_index(&self, addr_hash: &Hash32) -> Result<Option<u32>, WalletError> {
        let all = self.all_descriptors_up_to(self.pool_size())?;
        Ok(all
            .into_iter()
            .find(|(_, h, _)| h == addr_hash)
            .map(|(i, _, _)| i))
    }

    /// Extend this vault's active address pool by `extra_count` keys (`old_pool..old_pool+extra_count`).
    ///
    /// Any cosigner that already has `>= extra_count` keys in its `backup_reserve_b64` (such as an
    /// Offline Paper Backup created with a 2,500-key reserve) automatically draws from that reserve
    /// without needing its mnemonic. All other cosigners must be supplied in
    /// `extra_pools_by_index0_pk` keyed by their index-0 public key.
    pub fn extend_pool(
        &mut self,
        extra_pools_by_index0_pk: &HashMap<[u8; PK_LEN], Vec<[u8; PK_LEN]>>,
        extra_count: u32,
    ) -> Result<u32, WalletError> {
        if extra_count == 0 {
            return Ok(self.pool_size());
        }
        let old_size = self.pool_size();
        let new_size = old_size
            .checked_add(extra_count)
            .ok_or_else(|| WalletError::Msg("vault pool size overflow".into()))?;
        if new_size > MAX_VAULT_POOL_SIZE {
            return Err(WalletError::Msg(format!(
                "extended pool size {new_size} exceeds max {MAX_VAULT_POOL_SIZE}"
            )));
        }
        let extra_usize = extra_count as usize;
        let mut updated_cosigners = self.cosigners.clone();
        for c in &mut updated_cosigners {
            let pk0 = c.pubkey_bytes()?;
            let mut pool = c.decode_pubkey_pool()?;
            let mut reserve = c.decode_backup_reserve()?;
            let addition: Vec<[u8; PK_LEN]> = if let Some(provided) =
                extra_pools_by_index0_pk.get(&pk0)
            {
                if provided.len() != extra_usize {
                    return Err(WalletError::Msg(format!(
                        "cosigner {:?} provided {} extension keys, expected {extra_usize}",
                        c.label,
                        provided.len()
                    )));
                }
                for pk in provided {
                    validate_public_key_curve(pk)?;
                }
                provided.clone()
            } else if reserve.len() >= extra_usize {
                let drawn: Vec<[u8; PK_LEN]> = reserve.drain(..extra_usize).collect();
                c.backup_reserve_b64 = if reserve.is_empty() {
                    None
                } else {
                    Some(pack_pubkey_pool_b64(&reserve))
                };
                drawn
            } else {
                return Err(WalletError::Msg(format!(
                    "missing {extra_usize} extension public keys for cosigner {:?} (reserve has {})",
                    c.label,
                    reserve.len()
                )));
            };
            pool.extend_from_slice(&addition);
            c.pubkey_pool_b64 = Some(pack_pubkey_pool_b64(&pool));
        }
        let mut candidate = self.clone();
        candidate.cosigners = updated_cosigners;
        candidate.validate()?;
        *self = candidate;
        Ok(new_size)
    }

    /// Build a `FinalVaultPayload` (`xslms1:v:`) for pairing sync or standalone re-export
    /// (`session_id = [0; 8]`), including the full active pool and any backup reserve.
    pub fn to_final_vault_payload(
        &self,
        network: Network,
        session_id: [u8; 8],
    ) -> Result<FinalVaultPayload, MultisigQrError> {
        self.to_final_vault_payload_opts(network, session_id, true)
    }

    /// Build a `FinalVaultPayload` (`xslms1:v:`) with control over whether optional Paper Backup
    /// reserve keys are included (omitting reserve keeps animated QR transfers ~2x smaller).
    pub fn to_final_vault_payload_opts(
        &self,
        network: Network,
        session_id: [u8; 8],
        include_backup_reserve: bool,
    ) -> Result<FinalVaultPayload, MultisigQrError> {
        let mut entries = Vec::with_capacity(self.cosigners.len());
        for c in &self.cosigners {
            let pool = c
                .decode_pubkey_pool()
                .map_err(|e| MultisigQrError::InvalidParams(e.to_string()))?;
            let reserve = if include_backup_reserve {
                c.decode_backup_reserve()
                    .map_err(|e| MultisigQrError::InvalidParams(e.to_string()))?
            } else {
                Vec::new()
            };
            entries.push(VaultCosignerEntry {
                role: c.role,
                label: sanitize_label(&c.label),
                pubkey: pool[0],
                extra_pubkeys: pool[1..].to_vec(),
                backup_reserve: reserve,
            });
        }
        FinalVaultPayload::new_with_account(
            network,
            session_id,
            self.threshold,
            sanitize_label(&self.name),
            self.account,
            entries,
        )
    }
}

/// Compute the deterministic BLAKE3 checksum for a [`VaultBackupConfig`] (`.scruple-vault.json`),
/// independent of JSON field ordering or whitespace so Rust and Android verify identically.
///
/// Intentionally commits to all cryptographic vault parameters (network, threshold, account,
/// cosigner count, active pool, and backup reserve pubkeys) while omitting cosmetic display names
/// and labels so users may rename a vault without invalidating its cryptographic backup checksum.
pub fn compute_vault_backup_checksum(
    network: Network,
    vault: &MultisigVault,
) -> Result<String, WalletError> {
    vault.validate()?;
    let mut h = blake3::Hasher::new();
    h.update(b"scruple-vault-backup-v1");
    h.update(&[network_to_wire(network)]);
    h.update(&vault.threshold.to_le_bytes());
    h.update(&vault.account.to_le_bytes());
    h.update(&(vault.cosigners.len() as u32).to_le_bytes());
    h.update(&vault.pool_size().to_le_bytes());
    for c in &vault.cosigners {
        let pool = c.decode_pubkey_pool()?;
        for pk in &pool {
            h.update(pk);
        }
        let reserve = c.decode_backup_reserve()?;
        h.update(&(reserve.len() as u32).to_le_bytes());
        for pk in &reserve {
            h.update(pk);
        }
    }
    Ok(hex::encode(h.finalize().as_bytes()))
}

fn network_config_name(network: Network) -> &'static str {
    match network {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Devnet => "devnet",
    }
}

fn parse_network_config_name(s: &str) -> Result<Network, WalletError> {
    match s.trim().to_ascii_lowercase().as_str() {
        "mainnet" => Ok(Network::Mainnet),
        "testnet" => Ok(Network::Testnet),
        "devnet" => Ok(Network::Devnet),
        other => Err(WalletError::Msg(format!(
            "unknown vault config network {other:?}"
        ))),
    }
}

/// Self-verifying public vault configuration backup (`.scruple-vault.json`).
///
/// Contains **zero private keys or seed phrases** — only public keys, threshold, account, labels,
/// and a BLAKE3 integrity checksum. Storing this alongside your seed backups guarantees full vault
/// recovery even if one cosigner device AND its seed phrase are permanently destroyed (any M-of-N
/// surviving seeds + this file = 100% recovery).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultBackupConfig {
    pub format: String,
    pub network: String,
    pub vault: MultisigVault,
    pub security_code: String,
    pub checksum_hex: String,
}

impl VaultBackupConfig {
    /// Build a verified `VaultBackupConfig` ready for `.scruple-vault.json` export.
    pub fn from_vault(network: Network, vault: &MultisigVault) -> Result<Self, WalletError> {
        vault.validate()?;
        let security_code = vault.security_code(network)?;
        let checksum_hex = compute_vault_backup_checksum(network, vault)?;
        Ok(Self {
            format: VAULT_BACKUP_FORMAT_V1.to_string(),
            network: network_config_name(network).to_string(),
            vault: vault.clone(),
            security_code,
            checksum_hex,
        })
    }

    pub fn to_json_pretty(&self) -> Result<String, WalletError> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn from_json(json: &str) -> Result<Self, WalletError> {
        if (json.len() as u64) > MAX_VAULT_BACKUP_FILE_BYTES {
            return Err(WalletError::Msg(format!(
                "vault backup JSON exceeds maximum allowed size ({} > {MAX_VAULT_BACKUP_FILE_BYTES} bytes)",
                json.len()
            )));
        }
        Ok(serde_json::from_str(json)?)
    }

    /// Validate format, network, vault invariants, every SQIsign public key curve, security code,
    /// and BLAKE3 checksum, returning the recovered [`MultisigVault`].
    pub fn into_validated_vault(
        self,
        expected_network: Network,
    ) -> Result<MultisigVault, WalletError> {
        if self.format != VAULT_BACKUP_FORMAT_V1 {
            return Err(WalletError::Msg(format!(
                "unsupported vault backup format {:?} (expected {VAULT_BACKUP_FORMAT_V1:?})",
                self.format
            )));
        }
        let cfg_net = parse_network_config_name(&self.network)?;
        if cfg_net != expected_network {
            return Err(WalletError::Msg(format!(
                "vault backup is for {cfg_net:?}, but active network is {expected_network:?}"
            )));
        }
        self.vault.validate()?;
        let expected_code = self.vault.security_code(expected_network)?;
        if self.security_code.trim() != expected_code {
            return Err(WalletError::Msg(format!(
                "vault backup security code mismatch (got {:?}, expected {expected_code:?})",
                self.security_code
            )));
        }
        let expected_checksum = compute_vault_backup_checksum(expected_network, &self.vault)?;
        if !self
            .checksum_hex
            .trim()
            .eq_ignore_ascii_case(&expected_checksum)
        {
            return Err(WalletError::Msg(
                "vault backup checksum mismatch (file corrupted or modified)".into(),
            ));
        }
        // Decode pools + reserves once and re-verify the aggregate pubkey cap BEFORE running
        // expensive SQIsign curve validation across every key.
        type DecodedCosignerKeys = (Vec<[u8; PK_LEN]>, Vec<[u8; PK_LEN]>);
        let mut decoded_cosigners: Vec<DecodedCosignerKeys> =
            Vec::with_capacity(self.vault.cosigners.len());
        let mut total_pubkeys: usize = 0;
        for c in &self.vault.cosigners {
            let pool = c.decode_pubkey_pool()?;
            let reserve = c.decode_backup_reserve()?;
            total_pubkeys = total_pubkeys
                .saturating_add(pool.len())
                .saturating_add(reserve.len());
            if total_pubkeys > MAX_VAULT_TOTAL_PUBKEYS {
                return Err(WalletError::Msg(format!(
                    "vault total public keys {total_pubkeys} exceeds max {MAX_VAULT_TOTAL_PUBKEYS}"
                )));
            }
            decoded_cosigners.push((pool, reserve));
        }
        // Validate curve on index-0 pubkeys first, then active pools and reserves.
        for (pool, _) in &decoded_cosigners {
            validate_public_key_curve(&pool[0])?;
        }
        for (pool, reserve) in &decoded_cosigners {
            for pk in &pool[1..] {
                validate_public_key_curve(pk)?;
            }
            for pk in reserve {
                validate_public_key_curve(pk)?;
            }
        }
        Ok(self.vault)
    }

    pub fn save(&self, path: &Path) -> Result<(), WalletError> {
        let json = self.to_json_pretty()?;
        write_file_atomic_0600(path, json.as_bytes())
    }

    pub fn load(path: &Path, expected_network: Network) -> Result<MultisigVault, WalletError> {
        let raw = read_bounded_utf8_zeroizing(path, MAX_VAULT_BACKUP_FILE_BYTES, "vault backup")?;
        let cfg = Self::from_json(&raw)?;
        cfg.into_validated_vault(expected_network)
    }
}

/// Recover a complete rotating (or legacy single-address) [`MultisigVault`] purely from all `N`
/// BIP-39 cosigner seed phrases — **no `.scruple-vault.json` backup file required**.
///
/// Deterministically derives each cosigner's public keypool in parallel, gap-limit scans on-chain
/// via `find_used_hashes` (auto-expanding in batches if activity extends near the pool boundary),
/// advances `next_receive_index` and `next_change_index` past all discovered activity, and
/// immediately zeroizes every master seed and temporary secret key in RAM.
///
/// Returns `(recovered_vault, highest_used_index, used_address_count)`.
#[allow(clippy::too_many_arguments)]
pub fn recover_vault_from_mnemonics<F>(
    name: String,
    threshold: u8,
    account: u32,
    cosigner_phrases: &[(String, CosignerRole, String)],
    min_pool_size: u32,
    gap_limit: u32,
    created_at: u64,
    mut find_used_hashes: F,
) -> Result<(MultisigVault, Option<u32>, usize), WalletError>
where
    F: FnMut(&[Hash32]) -> Result<HashSet<Hash32>, WalletError>,
{
    if cosigner_phrases.is_empty() || cosigner_phrases.len() > MAX_MULTISIG_KEYS {
        return Err(WalletError::Msg(format!(
            "cosigner count {} out of range 1..={MAX_MULTISIG_KEYS}",
            cosigner_phrases.len()
        )));
    }
    if threshold == 0 || (threshold as usize) > cosigner_phrases.len() {
        return Err(WalletError::Msg(format!(
            "threshold {threshold} out of range 1..={}",
            cosigner_phrases.len()
        )));
    }

    // Parse all N mnemonics into zeroizing 64-byte master seeds.
    let mut seeds: Vec<(String, CosignerRole, Zeroizing<[u8; 64]>)> =
        Vec::with_capacity(cosigner_phrases.len());
    for (idx, (label, role, phrase)) in cosigner_phrases.iter().enumerate() {
        let normalized = Zeroizing::new(
            phrase
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase(),
        );
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, normalized.as_str())
            .map_err(|e| {
                WalletError::InvalidMnemonic(format!("cosigner #{} phrase invalid: {e}", idx + 1))
            })?;
        seeds.push((label.clone(), *role, Zeroizing::new(mnemonic.to_seed(""))));
    }

    let initial_batch = min_pool_size.clamp(1, MAX_VAULT_POOL_SIZE);
    let step_batch = DEFAULT_VAULT_POOL_SIZE.min(MAX_VAULT_POOL_SIZE);
    let gap_span = gap_limit.saturating_mul(2).max(2);

    let mut pools: Vec<Vec<[u8; PK_LEN]>> = vec![Vec::new(); seeds.len()];
    let mut all_used: HashSet<Hash32> = HashSet::new();
    let mut highest_used: Option<u32> = None;
    let mut derived_so_far: u32 = 0;

    loop {
        let batch_len = if derived_so_far == 0 {
            initial_batch
        } else {
            step_batch.min(MAX_VAULT_POOL_SIZE.saturating_sub(derived_so_far))
        };
        if batch_len == 0 {
            break;
        }
        for (i, (_, _, seed)) in seeds.iter().enumerate() {
            let chunk = derive_multisig_pubkey_pool_with_progress(
                seed,
                account,
                derived_so_far,
                batch_len as usize,
                |_, _| {},
            );
            pools[i].extend_from_slice(&chunk);
        }

        // Check for duplicate index-0 cosigners right after the first batch.
        if derived_so_far == 0 {
            let mut pk0s: Vec<[u8; PK_LEN]> = pools.iter().map(|p| p[0]).collect();
            pk0s.sort();
            for w in pk0s.windows(2) {
                if w[0] == w[1] {
                    return Err(WalletError::Msg(
                        "duplicate cosigner seed phrases detected — each cosigner must have a distinct 24-word phrase".into(),
                    ));
                }
            }
        }

        let mut batch_hashes = Vec::with_capacity(batch_len as usize);
        for offset in 0..batch_len {
            let idx = (derived_so_far + offset) as usize;
            let pks: Vec<[u8; PK_LEN]> = pools.iter().map(|p| p[idx]).collect();
            let h = MultisigDescriptor::new(threshold, pks)?.addr_hash()?;
            batch_hashes.push(h);
        }
        let found = find_used_hashes(&batch_hashes)?;
        for (offset, h) in batch_hashes.iter().enumerate() {
            if found.contains(h) {
                all_used.insert(*h);
                let idx = derived_so_far + offset as u32;
                highest_used = Some(highest_used.map(|prev| prev.max(idx)).unwrap_or(idx));
            }
        }
        derived_so_far += batch_len;

        // Keep expanding automatically if activity reached within `gap_span` of the pool edge.
        let need_more = match highest_used {
            Some(h) => h.saturating_add(gap_span) >= derived_so_far,
            None => false,
        };
        if !need_more || derived_so_far >= MAX_VAULT_POOL_SIZE {
            break;
        }
    }

    // Explicitly drop and zeroize all temporary seeds before building the public vault.
    let labels_and_roles: Vec<(String, CosignerRole)> = seeds
        .into_iter()
        .map(|(label, role, _seed)| (label, role))
        .collect();

    let entries = labels_and_roles
        .into_iter()
        .zip(pools)
        .map(|((label, role), pool)| (label, role, pool, None))
        .collect();
    let mut vault = MultisigVault::new_with_pools(name, threshold, account, entries, created_at)?;
    vault.next_receive_index = vault.next_unused_receive_index(&all_used)?;
    vault.next_change_index = vault.next_unused_change_index(&all_used)?;
    Ok((vault, highest_used, all_used.len()))
}

/// A single collected SQIsign signature attached to a [`PartialTx`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialSig {
    /// Hex-encoded 32-byte UTXO address hash (`xsl1` or `xsl2`) being authorized.
    pub addr_hash_hex: String,
    /// Hex-encoded 83-byte SQIsign Level 1 public key of the signer.
    pub pubkey_hex: String,
    /// Hex-encoded 176-byte compressed SQIsign Level 1 signature over the tx sighash.
    pub sig_hex: String,
}

/// A single input `OutPoint` structurally bound to its spent [`Utxo`] inside a [`PartialTx`].
///
/// Storing each `outpoint` together with its `utxo` makes positional desynchronization
/// between `inputs[i]` and `spent_utxos[i]` structurally impossible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartialInput {
    pub outpoint: OutPoint,
    pub utxo: Utxo,
}

/// Offline-cosignable unsigned transaction bundle serialized as JSON (`partial.json`).
///
/// Supports both pure `xsl2:` M-of-N multisig spends and mixed `xsl1:` + `xsl2:` transactions.
/// Inputs and spent UTXOs are stored as paired [`PartialInput`] entries strictly sorted ascending
/// by `outpoint` and validated on `load`, `sighash`, `sign_with_wallet`, `merge_signatures`, and
/// `finalize`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartialTx {
    pub spent_inputs: Vec<PartialInput>,
    pub outputs: Vec<Output>,
    pub multisig_descriptors: Vec<MultisigDescriptor>,
    #[serde(default)]
    pub signatures: Vec<PartialSig>,
}

fn decode_partial_sig(ps: &PartialSig) -> Option<(Hash32, [u8; PK_LEN], [u8; SIG_LEN])> {
    let ah: Hash32 = hex::decode(ps.addr_hash_hex.trim()).ok()?.try_into().ok()?;
    let pk: [u8; PK_LEN] = hex::decode(ps.pubkey_hex.trim()).ok()?.try_into().ok()?;
    let sig: [u8; SIG_LEN] = hex::decode(ps.sig_hex.trim()).ok()?.try_into().ok()?;
    Some((ah, pk, sig))
}

fn has_valid_partial_sig(
    signatures: &[PartialSig],
    expected_addr_hash: &Hash32,
    expected_pk: &[u8; PK_LEN],
    sighash: &Hash32,
) -> bool {
    for ps in signatures {
        let Some((ah, pk, sig)) = decode_partial_sig(ps) else {
            continue;
        };
        if &ah == expected_addr_hash
            && &pk == expected_pk
            && verify_signature(&pk, sighash, &sig).is_ok()
        {
            return true;
        }
    }
    false
}

impl PartialTx {
    /// Return the canonically ordered input `OutPoint`s.
    pub fn inputs(&self) -> Vec<OutPoint> {
        self.spent_inputs.iter().map(|i| i.outpoint).collect()
    }

    /// Return the spent `Utxo`s in exact 1-to-1 canonical `OutPoint` order.
    pub fn spent_utxos(&self) -> Vec<Utxo> {
        self.spent_inputs.iter().map(|i| i.utxo.clone()).collect()
    }

    /// Validate all structural, canonical-ordering, value, descriptor, and size invariants.
    pub fn validate(&self) -> Result<(), WalletError> {
        self.validate_and_measure().map(|_| ())
    }

    /// Validate all invariants and return the exact serialized byte size of the finalized
    /// transaction (shared by [`Self::validate`] and [`Self::estimated_final_tx_bytes`]).
    fn validate_and_measure(&self) -> Result<usize, WalletError> {
        if self.spent_inputs.is_empty() || self.spent_inputs.len() > MAX_TX_IO {
            return Err(WalletError::Msg(format!(
                "input count {} out of range 1..={MAX_TX_IO}",
                self.spent_inputs.len()
            )));
        }
        if self.outputs.is_empty() || self.outputs.len() > MAX_STANDARD_TX_OUTPUTS {
            return Err(WalletError::Msg(format!(
                "output count {} out of range 1..={MAX_STANDARD_TX_OUTPUTS}",
                self.outputs.len()
            )));
        }
        for w in self.spent_inputs.windows(2) {
            if w[0].outpoint >= w[1].outpoint {
                return Err(WalletError::Msg(
                    "PartialTx spent_inputs must be strictly sorted ascending by outpoint".into(),
                ));
            }
        }
        for w in self.outputs.windows(2) {
            if w[0] > w[1] {
                return Err(WalletError::Msg(
                    "PartialTx outputs must be canonically sorted".into(),
                ));
            }
        }

        let mut total_out: u64 = 0;
        for out in &self.outputs {
            if !is_supported_addr_version(out.addr_version) {
                return Err(WalletError::Msg(format!(
                    "unsupported output address version {}",
                    out.addr_version
                )));
            }
            if out.amount < DUST_FLOOR {
                return Err(WalletError::Msg(format!(
                    "output amount {} is below dust floor {DUST_FLOOR}",
                    out.amount
                )));
            }
            total_out = total_out
                .checked_add(out.amount)
                .ok_or_else(|| WalletError::Msg("output sum overflow".into()))?;
        }

        let mut total_in: u64 = 0;
        let mut required_addrs: BTreeSet<(u8, Hash32)> = BTreeSet::new();
        for inp in &self.spent_inputs {
            if !is_supported_addr_version(inp.utxo.output.addr_version) {
                return Err(WalletError::Msg(format!(
                    "unsupported spent UTXO address version {}",
                    inp.utxo.output.addr_version
                )));
            }
            total_in = total_in
                .checked_add(inp.utxo.output.amount)
                .ok_or_else(|| WalletError::Msg("input sum overflow".into()))?;
            required_addrs.insert((inp.utxo.output.addr_version, inp.utxo.output.addr_hash));
        }
        if total_in < total_out {
            return Err(WalletError::Msg(format!(
                "insufficient input value ({total_in} < {total_out})"
            )));
        }

        let mut desc_map: BTreeMap<Hash32, &MultisigDescriptor> = BTreeMap::new();
        for desc in &self.multisig_descriptors {
            desc.validate()?;
            let h = desc.addr_hash()?;
            if !required_addrs.contains(&(ADDR_VERSION_MULTISIG_SQISIGN_L1, h)) {
                return Err(WalletError::Msg(format!(
                    "unreferenced multisig descriptor for {}",
                    format_address(ADDR_VERSION_MULTISIG_SQISIGN_L1, &h)
                )));
            }
            if let Some(prev) = desc_map.get(&h) {
                if *prev != desc {
                    return Err(WalletError::Msg(
                        "conflicting multisig descriptors for same address hash".into(),
                    ));
                }
            } else {
                desc_map.insert(h, desc);
            }
        }

        let mut auth_bytes: usize = 0;
        let mut required_signer_slots: usize = 0;
        for &(ver, hash) in &required_addrs {
            if ver == ADDR_VERSION_SQISIGN_L1 {
                auth_bytes = auth_bytes.saturating_add(MIN_TX_AUTH_BYTES);
                required_signer_slots = required_signer_slots.saturating_add(1);
            } else {
                let desc = desc_map.get(&hash).ok_or_else(|| {
                    WalletError::Msg(format!(
                        "missing multisig descriptor for {}",
                        format_address(ver, &hash)
                    ))
                })?;
                auth_bytes = auth_bytes.saturating_add(desc.auth_encoded_len());
                required_signer_slots = required_signer_slots.saturating_add(desc.pubkeys.len());
            }
        }

        let max_signatures = required_signer_slots.min(MAX_PARTIAL_TX_SIGNATURES);
        if self.signatures.len() > max_signatures {
            return Err(WalletError::Msg(format!(
                "PartialTx signature count {} exceeds maximum allowed {} for this transaction",
                self.signatures.len(),
                max_signatures
            )));
        }
        let mut seen_sig_keys: HashSet<(String, String)> =
            HashSet::with_capacity(self.signatures.len());
        for ps in &self.signatures {
            let key = (
                ps.addr_hash_hex.trim().to_ascii_lowercase(),
                ps.pubkey_hex.trim().to_ascii_lowercase(),
            );
            if !seen_sig_keys.insert(key) {
                return Err(WalletError::Msg(
                    "PartialTx contains duplicate (addr_hash_hex, pubkey_hex) signature entry"
                        .into(),
                ));
            }
        }

        let unsigned = self.unsigned_tx();
        let mut enc = Encoder::with_capacity(256);
        unsigned.encode_body(&mut enc);
        enc.write_varint(required_addrs.len() as u64);
        let exact_size = enc.as_slice().len().saturating_add(auth_bytes);
        if exact_size > MAX_TX_SIZE {
            return Err(WalletError::Msg(format!(
                "transaction size {exact_size} bytes exceeds MAX_TX_SIZE ({MAX_TX_SIZE})"
            )));
        }
        Ok(exact_size)
    }

    /// Compute the exact serialized byte size of the finalized transaction represented by this
    /// `PartialTx` (exact because SQIsign Level 1 public keys and signatures are fixed-length).
    pub fn estimated_final_tx_bytes(&self) -> Result<usize, WalletError> {
        self.validate_and_measure()
    }

    /// Retain only decodable signature entries whose `(addr_hash, pubkey)` belongs to an expected
    /// signer of this `PartialTx`, guaranteeing subsequent pushes cannot exceed `required_signer_slots`.
    fn prune_extraneous_partial_sigs(&mut self) {
        let mut required_v1: BTreeSet<Hash32> = BTreeSet::new();
        let mut required_v2: BTreeSet<Hash32> = BTreeSet::new();
        for inp in &self.spent_inputs {
            if inp.utxo.output.addr_version == ADDR_VERSION_SQISIGN_L1 {
                required_v1.insert(inp.utxo.output.addr_hash);
            } else if inp.utxo.output.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1 {
                required_v2.insert(inp.utxo.output.addr_hash);
            }
        }
        let mut desc_map: BTreeMap<Hash32, MultisigDescriptor> = BTreeMap::new();
        for d in &self.multisig_descriptors {
            if let Ok(h) = d.addr_hash() {
                desc_map.insert(h, d.clone());
            }
        }
        self.signatures.retain(|s| {
            let Some((ah, pk, _)) = decode_partial_sig(s) else {
                return false;
            };
            (required_v1.contains(&ah) && address_hash_from_pubkey(&pk) == ah)
                || (required_v2.contains(&ah)
                    && desc_map
                        .get(&ah)
                        .is_some_and(|d| d.pubkeys.binary_search(&pk).is_ok()))
        });
    }

    /// Propose a canonical spend from a single `xsl2:` multisig vault, selecting mature UTXOs
    /// largest-first, deduplicating/sorting inputs and outputs, routing change `>= DUST_FLOOR`
    /// back to the multisig address, and enforcing `DUST_FLOOR`, `MAX_TX_IO`, and `MAX_TX_SIZE`.
    pub fn propose(
        descriptor: MultisigDescriptor,
        spendable: &[(OutPoint, Utxo)],
        recipient_version: u8,
        recipient_hash: Hash32,
        amount: u64,
        fee: u64,
    ) -> Result<Self, WalletError> {
        descriptor.validate()?;
        let ms_hash = descriptor.addr_hash()?;
        if !is_supported_addr_version(recipient_version) {
            return Err(WalletError::Msg(format!(
                "unsupported recipient address version {recipient_version}"
            )));
        }
        if amount < DUST_FLOOR {
            return Err(WalletError::Msg(format!(
                "send amount {amount} is below dust floor {DUST_FLOOR}"
            )));
        }
        let target_total = amount
            .checked_add(fee)
            .ok_or_else(|| WalletError::Msg("amount + fee overflow".into()))?;

        // Deduplicate by OutPoint and filter to UTXOs belonging to this multisig address.
        let mut seen_ops: HashSet<OutPoint> = HashSet::new();
        let mut owned: Vec<(OutPoint, Utxo)> = Vec::new();
        for (op, u) in spendable {
            if !seen_ops.insert(*op) {
                continue;
            }
            if u.output.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1
                && u.output.addr_hash == ms_hash
                && u.output.amount > 0
            {
                owned.push((*op, u.clone()));
            }
        }

        // Largest-first selection minimizes input count (tie-broken by OutPoint ascending).
        owned.sort_by(|(op_a, ua), (op_b, ub)| {
            ub.output
                .amount
                .cmp(&ua.output.amount)
                .then_with(|| op_a.cmp(op_b))
        });

        let mut selected: Vec<(OutPoint, Utxo)> = Vec::new();
        let mut total_in: u64 = 0;
        for item in owned {
            total_in = total_in
                .checked_add(item.1.output.amount)
                .ok_or_else(|| WalletError::Msg("input sum overflow".into()))?;
            selected.push(item);
            if total_in >= target_total {
                break;
            }
        }
        if total_in < target_total {
            return Err(WalletError::Msg(format!(
                "insufficient mature multisig funds: have {total_in}, need {target_total}"
            )));
        }
        if selected.len() > MAX_TX_IO {
            return Err(WalletError::Msg(format!(
                "transaction requires {} inputs, exceeding MAX_TX_IO ({MAX_TX_IO})",
                selected.len()
            )));
        }

        let change = total_in - target_total;
        let mut outputs = vec![Output::new(recipient_version, recipient_hash, amount)];
        if change >= DUST_FLOOR {
            outputs.push(Output::new_v2(ms_hash, change));
        }

        Self::new_custom(&selected, outputs, vec![descriptor])
    }

    /// Propose a canonical spend from a single `xsl2:` multisig vault with exact fixed-point
    /// byte-rate fee calculation, optional `fee_override`, and Send Max (`amount == None`) support.
    ///
    /// When `explicit_coin_control` is `true`, spends ALL supplied `spendable` UTXOs belonging to
    /// the vault; otherwise selects the minimum largest-first set needed to cover `amount + exact_fee`.
    #[allow(clippy::too_many_arguments)]
    pub fn propose_with_fee_rate(
        descriptor: MultisigDescriptor,
        spendable: &[(OutPoint, Utxo)],
        recipient_version: u8,
        recipient_hash: Hash32,
        amount: Option<u64>,
        fee_rate_grains_per_byte: u64,
        fee_override: Option<u64>,
        explicit_coin_control: bool,
    ) -> Result<(Self, TxBuildPreview), WalletError> {
        descriptor.validate()?;
        let ms_hash = descriptor.addr_hash()?;
        if !is_supported_addr_version(recipient_version) {
            return Err(WalletError::Msg(format!(
                "unsupported recipient address version {recipient_version}"
            )));
        }
        if let Some(amt) = amount {
            if amt < DUST_FLOOR {
                return Err(WalletError::Msg(format!(
                    "send amount {amt} is below dust floor {DUST_FLOOR}"
                )));
            }
        }

        let mut seen_ops: HashSet<OutPoint> = HashSet::new();
        let mut owned: Vec<(OutPoint, Utxo)> = Vec::new();
        for (op, u) in spendable {
            if !seen_ops.insert(*op) {
                continue;
            }
            if u.output.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1
                && u.output.addr_hash == ms_hash
                && u.output.amount > 0
            {
                owned.push((*op, u.clone()));
            }
        }
        if owned.is_empty() {
            return Err(WalletError::Msg(
                "no mature multisig UTXOs available".into(),
            ));
        }

        let eff_rate = fee_rate_grains_per_byte.max(MIN_RELAY_FEE_PER_BYTE);
        let override_fee = fee_override.unwrap_or(0);
        let auth_len = descriptor.auth_encoded_len();

        let exact_ms_bytes = |sorted_inputs: &[OutPoint], outputs: &[Output]| -> usize {
            let mut enc = Encoder::with_capacity(256);
            enc.write_u8(0);
            enc.write_varint(sorted_inputs.len() as u64);
            for inp in sorted_inputs {
                inp.encode(&mut enc);
            }
            enc.write_varint(outputs.len() as u64);
            for out in outputs {
                out.encode(&mut enc);
            }
            enc.write_varint(1); // single deduplicated multisig TxAuth
            enc.as_slice().len() + auth_len
        };

        let plan_for =
            |sel: &[(OutPoint, Utxo)]| -> Result<(Vec<Output>, TxBuildPreview), WalletError> {
                if sel.len() > MAX_TX_IO {
                    return Err(WalletError::Msg(format!(
                        "transaction requires {} inputs, exceeding MAX_TX_IO ({MAX_TX_IO})",
                        sel.len()
                    )));
                }
                let mut sorted_inputs: Vec<OutPoint> = sel.iter().map(|(op, _)| *op).collect();
                sorted_inputs.sort();
                let total_in: u64 = sel
                    .iter()
                    .try_fold(0u64, |acc, (_, u)| acc.checked_add(u.output.amount))
                    .ok_or_else(|| WalletError::Msg("input sum overflow".into()))?;

                match amount {
                    None => {
                        let mut send_est = total_in;
                        let mut best = None;
                        for _ in 0..4 {
                            let b = exact_ms_bytes(
                                &sorted_inputs,
                                &[Output::new(recipient_version, recipient_hash, send_est)],
                            );
                            if b > MAX_TX_SIZE {
                                return Err(WalletError::Msg(format!(
                                "transaction size {b} bytes exceeds MAX_TX_SIZE ({MAX_TX_SIZE})"
                            )));
                            }
                            let min_fee = (b as u64)
                                .checked_mul(eff_rate)
                                .ok_or_else(|| WalletError::Msg("fee overflow".into()))?;
                            let fee = min_fee.max(override_fee);
                            if total_in <= fee {
                                return Err(WalletError::Msg(format!(
                                "insufficient multisig funds for send-max fee: have {total_in}, fee {fee}"
                            )));
                            }
                            let cand_send = total_in - fee;
                            let actual_b = exact_ms_bytes(
                                &sorted_inputs,
                                &[Output::new(recipient_version, recipient_hash, cand_send)],
                            );
                            if actual_b <= b {
                                best = Some((actual_b, fee, cand_send));
                                if actual_b == b {
                                    break;
                                }
                                send_est = cand_send;
                            } else {
                                break;
                            }
                        }
                        let (exact_bytes, fee, send_amount) = best.ok_or_else(|| {
                            WalletError::Msg(
                                "failed to converge on exact multisig send-max size".into(),
                            )
                        })?;
                        if send_amount < DUST_FLOOR {
                            return Err(WalletError::Msg(format!(
                            "send-max amount {send_amount} after fee {fee} is below dust floor {DUST_FLOOR}"
                        )));
                        }
                        Ok((
                            vec![Output::new(recipient_version, recipient_hash, send_amount)],
                            TxBuildPreview {
                                exact_bytes,
                                fee,
                                effective_fee_rate: fee as f64 / exact_bytes as f64,
                                send_amount,
                                change_amount: 0,
                                change_absorbed_as_fee: 0,
                                input_count: sorted_inputs.len(),
                                output_count: 1,
                            },
                        ))
                    }
                    Some(amt) => {
                        let out_recip = Output::new(recipient_version, recipient_hash, amt);
                        let mut best_two = None;
                        let mut two_out_blocked_by_size = false;
                        if total_in > amt {
                            let mut chg_est = total_in - amt;
                            for _ in 0..4 {
                                let b2 = exact_ms_bytes(
                                    &sorted_inputs,
                                    &[out_recip.clone(), Output::new_v2(ms_hash, chg_est)],
                                );
                                if b2 > MAX_TX_SIZE {
                                    two_out_blocked_by_size = true;
                                    break;
                                }
                                let min_fee = (b2 as u64)
                                    .checked_mul(eff_rate)
                                    .ok_or_else(|| WalletError::Msg("fee overflow".into()))?;
                                let fee = min_fee.max(override_fee);
                                let target = amt.checked_add(fee).ok_or_else(|| {
                                    WalletError::Msg("amount + fee overflow".into())
                                })?;
                                if total_in < target {
                                    break;
                                }
                                let rem = total_in - target;
                                if rem < DUST_FLOOR {
                                    break;
                                }
                                let actual_b = exact_ms_bytes(
                                    &sorted_inputs,
                                    &[out_recip.clone(), Output::new_v2(ms_hash, rem)],
                                );
                                if actual_b <= b2 {
                                    best_two = Some((actual_b, fee, rem));
                                    if actual_b == b2 {
                                        break;
                                    }
                                    chg_est = rem;
                                } else {
                                    break;
                                }
                            }
                        }
                        if let Some((exact_bytes, fee, change_amount)) = best_two {
                            Ok((
                                vec![out_recip, Output::new_v2(ms_hash, change_amount)],
                                TxBuildPreview {
                                    exact_bytes,
                                    fee,
                                    effective_fee_rate: fee as f64 / exact_bytes as f64,
                                    send_amount: amt,
                                    change_amount,
                                    change_absorbed_as_fee: 0,
                                    input_count: sorted_inputs.len(),
                                    output_count: 2,
                                },
                            ))
                        } else {
                            let b1 =
                                exact_ms_bytes(&sorted_inputs, std::slice::from_ref(&out_recip));
                            if b1 > MAX_TX_SIZE {
                                return Err(WalletError::Msg(format!(
                                "transaction size {b1} bytes exceeds MAX_TX_SIZE ({MAX_TX_SIZE})"
                            )));
                            }
                            let min_fee = (b1 as u64)
                                .checked_mul(eff_rate)
                                .ok_or_else(|| WalletError::Msg("fee overflow".into()))?;
                            let req_fee = min_fee.max(override_fee);
                            let target = amt
                                .checked_add(req_fee)
                                .ok_or_else(|| WalletError::Msg("amount + fee overflow".into()))?;
                            if total_in < target {
                                return Err(WalletError::Msg(format!(
                                "insufficient mature multisig funds: have {total_in}, need {target}"
                            )));
                            }
                            let total_fee = total_in - amt;
                            let absorbed = total_fee - req_fee;
                            if two_out_blocked_by_size && absorbed >= DUST_FLOOR {
                                return Err(WalletError::Msg(format!(
                                "adding a multisig change output exceeds MAX_TX_SIZE ({MAX_TX_SIZE}); refusing to burn {absorbed} grains as excess fee (use fewer inputs or Send Max)"
                            )));
                            }
                            Ok((
                                vec![out_recip],
                                TxBuildPreview {
                                    exact_bytes: b1,
                                    fee: total_fee,
                                    effective_fee_rate: total_fee as f64 / b1 as f64,
                                    send_amount: amt,
                                    change_amount: 0,
                                    change_absorbed_as_fee: absorbed,
                                    input_count: sorted_inputs.len(),
                                    output_count: 1,
                                },
                            ))
                        }
                    }
                }
            };

        owned.sort_by(|(op_a, ua), (op_b, ub)| {
            ub.output
                .amount
                .cmp(&ua.output.amount)
                .then_with(|| op_a.cmp(op_b))
        });

        let (selected, outputs, preview) = match (explicit_coin_control, amount) {
            (false, Some(amt)) => {
                let mut picked = Vec::new();
                let mut total_in: u64 = 0;
                let mut last_err = None;
                let mut solved = None;
                for item in owned {
                    total_in = total_in
                        .checked_add(item.1.output.amount)
                        .ok_or_else(|| WalletError::Msg("input sum overflow".into()))?;
                    picked.push(item);
                    if picked.len() > MAX_TX_IO {
                        return Err(WalletError::Msg(format!(
                            "transaction requires {} inputs, exceeding MAX_TX_IO ({MAX_TX_IO})",
                            picked.len()
                        )));
                    }
                    if total_in >= amt {
                        match plan_for(&picked) {
                            Ok((outs, prev)) => {
                                solved = Some((outs, prev));
                                break;
                            }
                            Err(e) if e.to_string().contains("insufficient") => {
                                last_err = Some(e);
                            }
                            Err(e) => return Err(e),
                        }
                    }
                }
                let (outs, prev) = solved.ok_or_else(|| {
                    last_err.unwrap_or_else(|| {
                        WalletError::Msg(format!(
                            "insufficient mature multisig funds: have {total_in}, need at least {amt} plus fee"
                        ))
                    })
                })?;
                (picked, outs, prev)
            }
            _ => {
                let (outs, prev) = plan_for(&owned)?;
                (owned, outs, prev)
            }
        };

        let partial = Self::new_custom(&selected, outputs, vec![descriptor])?;
        Ok((partial, preview))
    }

    /// Propose a canonical spend across one or more rotating `xsl2:` addresses belonging to the
    /// same multisig vault, routing change `>= DUST_FLOOR` to a fresh unused odd `change_addr_hash`
    /// and attaching only the `MultisigDescriptor`s actually referenced by the selected inputs.
    #[allow(clippy::too_many_arguments)]
    pub fn propose_multi_with_fee_rate(
        descriptors_by_hash: &BTreeMap<Hash32, MultisigDescriptor>,
        change_addr_hash: Hash32,
        spendable: &[(OutPoint, Utxo)],
        recipient_version: u8,
        recipient_hash: Hash32,
        amount: Option<u64>,
        fee_rate_grains_per_byte: u64,
        fee_override: Option<u64>,
        explicit_coin_control: bool,
    ) -> Result<(Self, TxBuildPreview), WalletError> {
        if descriptors_by_hash.is_empty() {
            return Err(WalletError::Msg(
                "no multisig descriptors supplied for vault spend".into(),
            ));
        }
        for (expected_hash, desc) in descriptors_by_hash {
            desc.validate()?;
            if &desc.addr_hash()? != expected_hash {
                return Err(WalletError::Msg(
                    "descriptor map key does not match descriptor addr_hash".into(),
                ));
            }
        }
        if !is_supported_addr_version(recipient_version) {
            return Err(WalletError::Msg(format!(
                "unsupported recipient address version {recipient_version}"
            )));
        }
        if let Some(amt) = amount {
            if amt < DUST_FLOOR {
                return Err(WalletError::Msg(format!(
                    "send amount {amt} is below dust floor {DUST_FLOOR}"
                )));
            }
        }

        let mut seen_ops: HashSet<OutPoint> = HashSet::new();
        let mut owned: Vec<(OutPoint, Utxo)> = Vec::new();
        for (op, u) in spendable {
            if !seen_ops.insert(*op) {
                continue;
            }
            if u.output.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1
                && descriptors_by_hash.contains_key(&u.output.addr_hash)
                && u.output.amount > 0
            {
                owned.push((*op, u.clone()));
            }
        }
        if owned.is_empty() {
            return Err(WalletError::Msg(
                "no mature multisig UTXOs available".into(),
            ));
        }

        let eff_rate = fee_rate_grains_per_byte.max(MIN_RELAY_FEE_PER_BYTE);
        let override_fee = fee_override.unwrap_or(0);

        let exact_ms_bytes =
            |sel: &[(OutPoint, Utxo)], sorted_inputs: &[OutPoint], outputs: &[Output]| -> usize {
                let mut unique_addrs: BTreeSet<Hash32> = BTreeSet::new();
                for (_, u) in sel {
                    unique_addrs.insert(u.output.addr_hash);
                }
                let auth_len: usize = unique_addrs
                    .iter()
                    .filter_map(|h| descriptors_by_hash.get(h))
                    .map(|d| d.auth_encoded_len())
                    .sum();
                let mut enc = Encoder::with_capacity(256);
                enc.write_u8(0);
                enc.write_varint(sorted_inputs.len() as u64);
                for inp in sorted_inputs {
                    inp.encode(&mut enc);
                }
                enc.write_varint(outputs.len() as u64);
                for out in outputs {
                    out.encode(&mut enc);
                }
                enc.write_varint(unique_addrs.len() as u64);
                enc.as_slice().len() + auth_len
            };

        let plan_for =
            |sel: &[(OutPoint, Utxo)]| -> Result<(Vec<Output>, TxBuildPreview), WalletError> {
                if sel.len() > MAX_TX_IO {
                    return Err(WalletError::Msg(format!(
                        "transaction requires {} inputs, exceeding MAX_TX_IO ({MAX_TX_IO})",
                        sel.len()
                    )));
                }
                let mut sorted_inputs: Vec<OutPoint> = sel.iter().map(|(op, _)| *op).collect();
                sorted_inputs.sort();
                let total_in: u64 = sel
                    .iter()
                    .try_fold(0u64, |acc, (_, u)| acc.checked_add(u.output.amount))
                    .ok_or_else(|| WalletError::Msg("input sum overflow".into()))?;

                match amount {
                    None => {
                        let mut send_est = total_in;
                        let mut best = None;
                        for _ in 0..4 {
                            let b = exact_ms_bytes(
                                sel,
                                &sorted_inputs,
                                &[Output::new(recipient_version, recipient_hash, send_est)],
                            );
                            if b > MAX_TX_SIZE {
                                return Err(WalletError::Msg(format!(
                                    "transaction size {b} bytes exceeds MAX_TX_SIZE ({MAX_TX_SIZE})"
                                )));
                            }
                            let min_fee = (b as u64)
                                .checked_mul(eff_rate)
                                .ok_or_else(|| WalletError::Msg("fee overflow".into()))?;
                            let fee = min_fee.max(override_fee);
                            if total_in <= fee {
                                return Err(WalletError::Msg(format!(
                                    "insufficient multisig funds for send-max fee: have {total_in}, fee {fee}"
                                )));
                            }
                            let cand_send = total_in - fee;
                            let actual_b = exact_ms_bytes(
                                sel,
                                &sorted_inputs,
                                &[Output::new(recipient_version, recipient_hash, cand_send)],
                            );
                            if actual_b <= b {
                                best = Some((actual_b, fee, cand_send));
                                if actual_b == b {
                                    break;
                                }
                                send_est = cand_send;
                            } else {
                                break;
                            }
                        }
                        let (exact_bytes, fee, send_amount) = best.ok_or_else(|| {
                            WalletError::Msg(
                                "failed to converge on exact multisig send-max size".into(),
                            )
                        })?;
                        if send_amount < DUST_FLOOR {
                            return Err(WalletError::Msg(format!(
                                "send-max amount {send_amount} after fee {fee} is below dust floor {DUST_FLOOR}"
                            )));
                        }
                        Ok((
                            vec![Output::new(recipient_version, recipient_hash, send_amount)],
                            TxBuildPreview {
                                exact_bytes,
                                fee,
                                effective_fee_rate: fee as f64 / exact_bytes as f64,
                                send_amount,
                                change_amount: 0,
                                change_absorbed_as_fee: 0,
                                input_count: sorted_inputs.len(),
                                output_count: 1,
                            },
                        ))
                    }
                    Some(amt) => {
                        let out_recip = Output::new(recipient_version, recipient_hash, amt);
                        let mut best_two = None;
                        let mut two_out_blocked_by_size = false;
                        if total_in > amt {
                            let mut chg_est = total_in - amt;
                            for _ in 0..4 {
                                let b2 = exact_ms_bytes(
                                    sel,
                                    &sorted_inputs,
                                    &[out_recip.clone(), Output::new_v2(change_addr_hash, chg_est)],
                                );
                                if b2 > MAX_TX_SIZE {
                                    two_out_blocked_by_size = true;
                                    break;
                                }
                                let min_fee = (b2 as u64)
                                    .checked_mul(eff_rate)
                                    .ok_or_else(|| WalletError::Msg("fee overflow".into()))?;
                                let fee = min_fee.max(override_fee);
                                let target = amt.checked_add(fee).ok_or_else(|| {
                                    WalletError::Msg("amount + fee overflow".into())
                                })?;
                                if total_in < target {
                                    break;
                                }
                                let rem = total_in - target;
                                if rem < DUST_FLOOR {
                                    break;
                                }
                                let actual_b = exact_ms_bytes(
                                    sel,
                                    &sorted_inputs,
                                    &[out_recip.clone(), Output::new_v2(change_addr_hash, rem)],
                                );
                                if actual_b <= b2 {
                                    best_two = Some((actual_b, fee, rem));
                                    if actual_b == b2 {
                                        break;
                                    }
                                    chg_est = rem;
                                } else {
                                    break;
                                }
                            }
                        }
                        if let Some((exact_bytes, fee, change_amount)) = best_two {
                            Ok((
                                vec![out_recip, Output::new_v2(change_addr_hash, change_amount)],
                                TxBuildPreview {
                                    exact_bytes,
                                    fee,
                                    effective_fee_rate: fee as f64 / exact_bytes as f64,
                                    send_amount: amt,
                                    change_amount,
                                    change_absorbed_as_fee: 0,
                                    input_count: sorted_inputs.len(),
                                    output_count: 2,
                                },
                            ))
                        } else {
                            let b1 = exact_ms_bytes(
                                sel,
                                &sorted_inputs,
                                std::slice::from_ref(&out_recip),
                            );
                            if b1 > MAX_TX_SIZE {
                                return Err(WalletError::Msg(format!(
                                    "transaction size {b1} bytes exceeds MAX_TX_SIZE ({MAX_TX_SIZE})"
                                )));
                            }
                            let min_fee = (b1 as u64)
                                .checked_mul(eff_rate)
                                .ok_or_else(|| WalletError::Msg("fee overflow".into()))?;
                            let req_fee = min_fee.max(override_fee);
                            let target = amt
                                .checked_add(req_fee)
                                .ok_or_else(|| WalletError::Msg("amount + fee overflow".into()))?;
                            if total_in < target {
                                return Err(WalletError::Msg(format!(
                                    "insufficient mature multisig funds: have {total_in}, need {target}"
                                )));
                            }
                            let total_fee = total_in - amt;
                            let absorbed = total_fee - req_fee;
                            if two_out_blocked_by_size && absorbed >= DUST_FLOOR {
                                return Err(WalletError::Msg(format!(
                                    "adding a multisig change output exceeds MAX_TX_SIZE ({MAX_TX_SIZE}); refusing to burn {absorbed} grains as excess fee (use fewer inputs or Send Max)"
                                )));
                            }
                            Ok((
                                vec![out_recip],
                                TxBuildPreview {
                                    exact_bytes: b1,
                                    fee: total_fee,
                                    effective_fee_rate: total_fee as f64 / b1 as f64,
                                    send_amount: amt,
                                    change_amount: 0,
                                    change_absorbed_as_fee: absorbed,
                                    input_count: sorted_inputs.len(),
                                    output_count: 1,
                                },
                            ))
                        }
                    }
                }
            };

        owned.sort_by(|(op_a, ua), (op_b, ub)| {
            ub.output
                .amount
                .cmp(&ua.output.amount)
                .then_with(|| op_a.cmp(op_b))
        });

        let (selected, outputs, preview) = match (explicit_coin_control, amount) {
            (false, Some(amt)) => {
                let mut picked = Vec::new();
                let mut total_in: u64 = 0;
                let mut last_err = None;
                let mut solved = None;
                for item in owned {
                    total_in = total_in
                        .checked_add(item.1.output.amount)
                        .ok_or_else(|| WalletError::Msg("input sum overflow".into()))?;
                    picked.push(item);
                    if picked.len() > MAX_TX_IO {
                        return Err(WalletError::Msg(format!(
                            "transaction requires {} inputs, exceeding MAX_TX_IO ({MAX_TX_IO})",
                            picked.len()
                        )));
                    }
                    if total_in >= amt {
                        match plan_for(&picked) {
                            Ok((outs, prev)) => {
                                solved = Some((outs, prev));
                                break;
                            }
                            Err(e) if e.to_string().contains("insufficient") => {
                                last_err = Some(e);
                            }
                            Err(e) => return Err(e),
                        }
                    }
                }
                let (outs, prev) = solved.ok_or_else(|| {
                    last_err.unwrap_or_else(|| {
                        WalletError::Msg(format!(
                            "insufficient mature multisig funds: have {total_in}, need at least {amt} plus fee"
                        ))
                    })
                })?;
                (picked, outs, prev)
            }
            _ => {
                let (outs, prev) = plan_for(&owned)?;
                (owned, outs, prev)
            }
        };

        let mut used_descs: BTreeMap<Hash32, MultisigDescriptor> = BTreeMap::new();
        for (_, u) in &selected {
            if let Some(d) = descriptors_by_hash.get(&u.output.addr_hash) {
                used_descs.insert(u.output.addr_hash, d.clone());
            }
        }
        let partial = Self::new_custom(&selected, outputs, used_descs.into_values().collect())?;
        Ok((partial, preview))
    }

    /// Construct a canonical unsigned `PartialTx` from explicit inputs (supporting mixed `xsl1:`
    /// and `xsl2:` UTXOs, up to `MAX_TX_IO`) and outputs (up to `MAX_STANDARD_TX_OUTPUTS`),
    /// validating `DUST_FLOOR` and `MAX_TX_SIZE`.
    pub fn new_custom(
        selected_utxos: &[(OutPoint, Utxo)],
        mut outputs: Vec<Output>,
        multisig_descriptors: Vec<MultisigDescriptor>,
    ) -> Result<Self, WalletError> {
        let mut seen_ops: HashSet<OutPoint> = HashSet::new();
        let mut spent_inputs: Vec<PartialInput> = Vec::new();
        for (op, u) in selected_utxos {
            if seen_ops.insert(*op) {
                spent_inputs.push(PartialInput {
                    outpoint: *op,
                    utxo: u.clone(),
                });
            }
        }
        spent_inputs.sort_by_key(|i| i.outpoint);
        outputs.sort();

        let mut desc_map: BTreeMap<Hash32, MultisigDescriptor> = BTreeMap::new();
        for desc in multisig_descriptors {
            desc.validate()?;
            let h = desc.addr_hash()?;
            if let Some(prev) = desc_map.get(&h) {
                if *prev != desc {
                    return Err(WalletError::Msg(
                        "conflicting multisig descriptors for same address hash".into(),
                    ));
                }
            } else {
                desc_map.insert(h, desc);
            }
        }

        let partial = Self {
            spent_inputs,
            outputs,
            multisig_descriptors: desc_map.into_values().collect(),
            signatures: Vec::new(),
        };
        partial.validate()?;
        Ok(partial)
    }

    /// Return the unsigned `Transaction` body corresponding to this `PartialTx`.
    pub fn unsigned_tx(&self) -> Transaction {
        Transaction {
            coinbase_height: None,
            inputs: self.inputs(),
            outputs: self.outputs.clone(),
            auth: Vec::new(),
        }
    }

    /// Non-malleable `txid` of this partial transaction.
    pub fn txid(&self) -> Hash32 {
        self.unsigned_tx().txid()
    }

    /// Reorg-safe sighash bound to `txid` and every spent UTXO in canonical ascending `OutPoint` order.
    pub fn sighash(&self) -> Result<Hash32, WalletError> {
        self.validate()?;
        let spent_utxos = self.spent_utxos();
        Ok(self.unsigned_tx().sighash(&spent_utxos))
    }

    /// Offline-sign this `PartialTx` with every matching SQIsign key in `wallet` (both `xsl1:`
    /// single-sig inputs and `xsl2:` multisig cosigner keys). Idempotent when a valid signature
    /// for `(addr_hash, pubkey)` is already present; if an existing entry for that key is stale
    /// or invalid for `sighash`, it is replaced with a fresh valid signature. Returns the number
    /// of newly added or refreshed signatures.
    pub fn sign_with_wallet(&mut self, wallet: &Wallet) -> Result<usize, WalletError> {
        let sighash = self.sighash()?;

        let mut pk_map: HashMap<[u8; PK_LEN], &KeyRecord> = HashMap::new();
        let mut addr_map: HashMap<Hash32, &KeyRecord> = HashMap::new();
        for k in &wallet.keys {
            pk_map.insert(k.pubkey_bytes()?, k);
            addr_map.insert(k.addr_hash()?, k);
        }

        let mut desc_map: BTreeMap<Hash32, MultisigDescriptor> = BTreeMap::new();
        for d in &self.multisig_descriptors {
            d.validate()?;
            desc_map.insert(d.addr_hash()?, d.clone());
        }

        // Build an on-the-fly lookup `(pubkey -> (account, index))` across saved rotating multisig
        // vaults belonging to this HD wallet so we never need to store 500+ secret keys on disk.
        let master_seed = wallet.decode_master_seed()?;
        let mut vault_hd_lookup: HashMap<[u8; PK_LEN], (u32, u32)> = HashMap::new();
        if let Some(seed) = master_seed.as_ref() {
            for vault in &wallet.multisig_vaults {
                if !vault.is_rotating() {
                    continue;
                }
                let my_pk0 = if vault.account == 0 {
                    pk_map
                        .keys()
                        .find(|pk| {
                            vault
                                .cosigners
                                .iter()
                                .any(|c| c.pubkey_bytes().ok().as_ref() == Some(*pk))
                        })
                        .copied()
                        .unwrap_or_else(|| derive_multisig_pubkey(seed, 0, 0))
                } else {
                    derive_multisig_pubkey(seed, vault.account, 0)
                };
                for c in &vault.cosigners {
                    if c.pubkey_bytes().ok() == Some(my_pk0) {
                        if let Ok(pool) = c.decode_pubkey_pool() {
                            for (idx, pk) in pool.into_iter().enumerate() {
                                if !pk_map.contains_key(&pk) {
                                    vault_hd_lookup.insert(pk, (vault.account, idx as u32));
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut required_addrs: BTreeSet<(u8, Hash32)> = BTreeSet::new();
        for inp in &self.spent_inputs {
            required_addrs.insert((inp.utxo.output.addr_version, inp.utxo.output.addr_hash));
        }

        let mut added = 0usize;
        for (ver, addr_hash) in required_addrs {
            let addr_hex = hex::encode(addr_hash);
            if ver == ADDR_VERSION_SQISIGN_L1 {
                if let Some(rec) = addr_map.get(&addr_hash) {
                    let pk = rec.pubkey_bytes()?;
                    if !has_valid_partial_sig(&self.signatures, &addr_hash, &pk, &sighash) {
                        let pk_hex = hex::encode(pk);
                        self.prune_extraneous_partial_sigs();
                        self.signatures.retain(|s| {
                            !(s.addr_hash_hex.trim().eq_ignore_ascii_case(&addr_hex)
                                && s.pubkey_hex.trim().eq_ignore_ascii_case(&pk_hex))
                        });
                        let sk = Zeroizing::new(rec.secret_key_bytes()?);
                        let sig = sign_message(&sk, &sighash)?;
                        self.signatures.push(PartialSig {
                            addr_hash_hex: addr_hex,
                            pubkey_hex: pk_hex,
                            sig_hex: hex::encode(sig),
                        });
                        added += 1;
                    }
                }
            } else if ver == ADDR_VERSION_MULTISIG_SQISIGN_L1 {
                if let Some(desc) = desc_map.get(&addr_hash) {
                    for pk in &desc.pubkeys {
                        if let Some(rec) = pk_map.get(pk) {
                            if !has_valid_partial_sig(&self.signatures, &addr_hash, pk, &sighash) {
                                let pk_hex = hex::encode(pk);
                                self.prune_extraneous_partial_sigs();
                                self.signatures.retain(|s| {
                                    !(s.addr_hash_hex.trim().eq_ignore_ascii_case(&addr_hex)
                                        && s.pubkey_hex.trim().eq_ignore_ascii_case(&pk_hex))
                                });
                                let sk = Zeroizing::new(rec.secret_key_bytes()?);
                                let sig = sign_message(&sk, &sighash)?;
                                self.signatures.push(PartialSig {
                                    addr_hash_hex: addr_hex.clone(),
                                    pubkey_hex: pk_hex,
                                    sig_hex: hex::encode(sig),
                                });
                                added += 1;
                            }
                        } else if let (Some(seed), Some(&(account, idx))) =
                            (master_seed.as_ref(), vault_hd_lookup.get(pk))
                        {
                            if !has_valid_partial_sig(&self.signatures, &addr_hash, pk, &sighash) {
                                let (derived_pk, sk) = derive_multisig_keypair(seed, account, idx);
                                if &derived_pk == pk {
                                    let pk_hex = hex::encode(pk);
                                    self.prune_extraneous_partial_sigs();
                                    self.signatures.retain(|s| {
                                        !(s.addr_hash_hex.trim().eq_ignore_ascii_case(&addr_hex)
                                            && s.pubkey_hex.trim().eq_ignore_ascii_case(&pk_hex))
                                    });
                                    let sig = sign_message(&sk, &sighash)?;
                                    self.signatures.push(PartialSig {
                                        addr_hash_hex: addr_hex.clone(),
                                        pubkey_hex: pk_hex,
                                        sig_hex: hex::encode(sig),
                                    });
                                    added += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(added)
    }

    /// Emergency volatile-RAM cosigning with an offline Paper Backup 24-word BIP-39 phrase.
    ///
    /// Matches the phrase's index-0 public key against `vault.cosigners`, re-derives only the
    /// exact needed `sk_k` key(s) for inputs spent by this `PartialTx`, signs `&sighash`, and
    /// immediately zeroizes the normalized phrase, master seed, and every temporary secret key.
    pub fn sign_with_ephemeral_mnemonic(
        &mut self,
        phrase: &str,
        vault: &MultisigVault,
    ) -> Result<usize, WalletError> {
        vault.validate()?;
        let sighash = self.sighash()?;

        let normalized = Zeroizing::new(
            phrase
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase(),
        );
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, normalized.as_str())
            .map_err(|e| WalletError::InvalidMnemonic(e.to_string()))?;
        let seed = Zeroizing::new(mnemonic.to_seed(""));
        let pk0 = derive_multisig_pubkey(&seed, vault.account, 0);

        let cosigner = vault
            .cosigners
            .iter()
            .find(|c| c.pubkey_bytes().ok() == Some(pk0))
            .ok_or_else(|| {
                WalletError::Msg(
                    "That recovery phrase does not match any cosigner key in this vault.".into(),
                )
            })?;

        let pool = cosigner.decode_pubkey_pool()?;
        let mut pk_to_index: HashMap<[u8; PK_LEN], u32> = HashMap::with_capacity(pool.len());
        for (i, pk) in pool.into_iter().enumerate() {
            pk_to_index.insert(pk, i as u32);
        }

        let mut desc_map: BTreeMap<Hash32, MultisigDescriptor> = BTreeMap::new();
        for d in &self.multisig_descriptors {
            d.validate()?;
            desc_map.insert(d.addr_hash()?, d.clone());
        }

        let mut required_addrs: BTreeSet<Hash32> = BTreeSet::new();
        for inp in &self.spent_inputs {
            if inp.utxo.output.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1 {
                required_addrs.insert(inp.utxo.output.addr_hash);
            }
        }

        let mut added = 0usize;
        for addr_hash in required_addrs {
            let Some(desc) = desc_map.get(&addr_hash) else {
                continue;
            };
            let addr_hex = hex::encode(addr_hash);
            for pk in &desc.pubkeys {
                if let Some(&idx) = pk_to_index.get(pk) {
                    if !has_valid_partial_sig(&self.signatures, &addr_hash, pk, &sighash) {
                        let (derived_pk, sk) = derive_multisig_keypair(&seed, vault.account, idx);
                        if &derived_pk != pk {
                            return Err(WalletError::Msg(format!(
                                "derived key at index {idx} did not match vault pool pubkey"
                            )));
                        }
                        let pk_hex = hex::encode(pk);
                        self.prune_extraneous_partial_sigs();
                        self.signatures.retain(|s| {
                            !(s.addr_hash_hex.trim().eq_ignore_ascii_case(&addr_hex)
                                && s.pubkey_hex.trim().eq_ignore_ascii_case(&pk_hex))
                        });
                        let sig = sign_message(&sk, &sighash)?;
                        self.signatures.push(PartialSig {
                            addr_hash_hex: addr_hex.clone(),
                            pubkey_hex: pk_hex,
                            sig_hex: hex::encode(sig),
                        });
                        added += 1;
                    }
                }
            }
        }
        Ok(added)
    }

    /// Merge valid signatures collected in parallel on another `PartialTx` for the exact same
    /// unsigned tx (replacing any stale/invalid entries for the same `(addr_hash, pubkey)`).
    /// Returns the number of newly merged valid signatures.
    pub fn merge_signatures(&mut self, other: &PartialTx) -> Result<usize, WalletError> {
        let sighash = self.sighash()?;
        if sighash != other.sighash()? || self.txid() != other.txid() {
            return Err(WalletError::Msg(
                "cannot merge signatures from a different PartialTx".into(),
            ));
        }
        let mut required_v1: BTreeSet<Hash32> = BTreeSet::new();
        let mut required_v2: BTreeSet<Hash32> = BTreeSet::new();
        for inp in &self.spent_inputs {
            if inp.utxo.output.addr_version == ADDR_VERSION_SQISIGN_L1 {
                required_v1.insert(inp.utxo.output.addr_hash);
            } else if inp.utxo.output.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1 {
                required_v2.insert(inp.utxo.output.addr_hash);
            }
        }
        let mut desc_map: BTreeMap<Hash32, MultisigDescriptor> = BTreeMap::new();
        for d in &self.multisig_descriptors {
            d.validate()?;
            desc_map.insert(d.addr_hash()?, d.clone());
        }
        let mut added = 0usize;
        for ps in &other.signatures {
            let Some((ah, pk, sig)) = decode_partial_sig(ps) else {
                continue;
            };
            let is_expected_signer = (required_v1.contains(&ah)
                && address_hash_from_pubkey(&pk) == ah)
                || (required_v2.contains(&ah)
                    && desc_map
                        .get(&ah)
                        .is_some_and(|d| d.pubkeys.binary_search(&pk).is_ok()));
            if !is_expected_signer {
                continue;
            }
            if verify_signature(&pk, &sighash, &sig).is_err() {
                continue;
            }
            if has_valid_partial_sig(&self.signatures, &ah, &pk, &sighash) {
                continue;
            }
            let addr_hex = hex::encode(ah);
            let pk_hex = hex::encode(pk);
            self.prune_extraneous_partial_sigs();
            self.signatures.retain(|s| {
                !(s.addr_hash_hex.trim().eq_ignore_ascii_case(&addr_hex)
                    && s.pubkey_hex.trim().eq_ignore_ascii_case(&pk_hex))
            });
            self.signatures.push(ps.clone());
            added += 1;
        }
        Ok(added)
    }

    fn signature_progress_detailed(&self) -> Result<DetailedSignatureProgress, WalletError> {
        let sighash = self.sighash()?;
        let mut desc_map: BTreeMap<Hash32, &MultisigDescriptor> = BTreeMap::new();
        for d in &self.multisig_descriptors {
            d.validate()?;
            desc_map.insert(d.addr_hash()?, d);
        }
        let mut required: BTreeSet<(u8, Hash32)> = BTreeSet::new();
        for inp in &self.spent_inputs {
            required.insert((inp.utxo.output.addr_version, inp.utxo.output.addr_hash));
        }
        let parsed_sigs: Vec<(Hash32, [u8; PK_LEN], [u8; SIG_LEN])> = self
            .signatures
            .iter()
            .filter_map(decode_partial_sig)
            .collect();
        let mut out = Vec::with_capacity(required.len());
        let mut valid_signer_pubkeys: HashSet<String> = HashSet::new();
        for (ver, hash) in required {
            if ver == ADDR_VERSION_MULTISIG_SQISIGN_L1 {
                let mut valid_idxs: BTreeSet<u8> = BTreeSet::new();
                let needed = if let Some(desc) = desc_map.get(&hash) {
                    for &(ah, pk, sig) in &parsed_sigs {
                        if ah != hash {
                            continue;
                        }
                        if let Ok(pos) = desc.pubkeys.binary_search(&pk) {
                            let idx = pos as u8;
                            if !valid_idxs.contains(&idx)
                                && verify_signature(&pk, &sighash, &sig).is_ok()
                            {
                                valid_idxs.insert(idx);
                                valid_signer_pubkeys.insert(hex::encode(pk));
                            }
                        }
                    }
                    desc.threshold as usize
                } else {
                    0
                };
                out.push((ver, hash, valid_idxs.len(), needed));
            } else {
                let mut has_valid = false;
                for &(ah, pk, sig) in &parsed_sigs {
                    if ah == hash
                        && address_hash_from_pubkey(&pk) == hash
                        && verify_signature(&pk, &sighash, &sig).is_ok()
                    {
                        has_valid = true;
                        valid_signer_pubkeys.insert(hex::encode(pk));
                        break;
                    }
                }
                out.push((ver, hash, usize::from(has_valid), 1));
            }
        }
        Ok((out, valid_signer_pubkeys))
    }

    /// Verify collected SQIsign signatures in a single pass and return both
    /// `(formatted_address, valid_distinct_signature_count, required_threshold)` for each unique
    /// address spent by this `PartialTx` AND the set of lowercase hex public keys that provided
    /// valid signatures for any required spent input.
    pub fn signature_progress_and_signers(
        &self,
    ) -> Result<SignatureProgressWithSigners, WalletError> {
        let (detailed, signers) = self.signature_progress_detailed()?;
        let progress = detailed
            .into_iter()
            .map(|(ver, hash, have, need)| (format_address(ver, &hash), have, need))
            .collect();
        Ok((progress, signers))
    }

    /// Return `(formatted_address, valid_distinct_signature_count, required_threshold)` for
    /// each unique address spent by this `PartialTx`.
    pub fn signature_progress(&self) -> Result<Vec<(String, usize, usize)>, WalletError> {
        Ok(self.signature_progress_and_signers()?.0)
    }

    /// Format a human-readable inspection summary of this `PartialTx` displaying `txid`,
    /// `sighash`, network, spent inputs, outputs (with full network Bech32m addresses, exact
    /// amounts in XSL & grains, and `[vault change]` vs `[external]` tags), total input/output,
    /// exact fee & fee rate (with a loud warning if fee > 5% of spend or > 0.01 XSL), and
    /// current signature progress per input descriptor.
    pub fn format_inspection_summary(
        &self,
        network: Network,
        extra_vault_hashes: Option<&HashSet<Hash32>>,
    ) -> Result<String, WalletError> {
        use std::fmt::Write as _;

        let sighash = self.sighash()?;
        let txid = self.txid();
        let exact_bytes = self.estimated_final_tx_bytes()?;
        let (progress, _) = self.signature_progress_detailed()?;

        // Classify vault change strictly from caller-provided trusted local vault hashes
        // (never from untrusted `self.multisig_descriptors`, which a malicious proposing cosigner
        // could populate via a dust input from their sole-custody `xsl2:` address).
        let vault_hashes: HashSet<Hash32> = extra_vault_hashes.cloned().unwrap_or_default();

        let fmt_xsl = |grains: u64| -> String {
            format!(
                "{SYMBOL}{}.{:08} {TICKER}",
                grains / GRAINS_PER_SCRUPLE,
                grains % GRAINS_PER_SCRUPLE
            )
        };
        let net_name = match network {
            Network::Mainnet => "mainnet",
            Network::Testnet => "testnet",
            Network::Devnet => "devnet",
        };

        let mut total_in: u64 = 0;
        let mut total_out: u64 = 0;
        let mut external_out: u64 = 0;

        let mut out = String::new();
        let _ = writeln!(out, "=== Multisig PartialTx Inspection ===");
        let _ = writeln!(out, "  network:    {net_name} (Bech32m)");
        let _ = writeln!(out, "  txid:       {}", hex::encode(txid));
        let _ = writeln!(out, "  sighash:    {}", hex::encode(sighash));
        let _ = writeln!(out, "  size:       {exact_bytes} bytes (finalized)");

        let _ = writeln!(out, "  inputs ({}):", self.spent_inputs.len());
        for (idx, inp) in self.spent_inputs.iter().enumerate() {
            total_in = total_in
                .checked_add(inp.utxo.output.amount)
                .ok_or_else(|| WalletError::Msg("input sum overflow".into()))?;
            let src_addr = format_address_bech32m(
                network,
                inp.utxo.output.addr_version,
                &inp.utxo.output.addr_hash,
            );
            let _ = writeln!(
                out,
                "    [{idx}] {}:{}:{}  {} ({} grains)  from {src_addr}",
                inp.outpoint.height,
                inp.outpoint.tx_index,
                inp.outpoint.out_index,
                fmt_xsl(inp.utxo.output.amount),
                inp.utxo.output.amount
            );
        }

        let _ = writeln!(out, "  outputs ({}):", self.outputs.len());
        for (idx, o) in self.outputs.iter().enumerate() {
            total_out = total_out
                .checked_add(o.amount)
                .ok_or_else(|| WalletError::Msg("output sum overflow".into()))?;
            let is_vault_change = o.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1
                && vault_hashes.contains(&o.addr_hash);
            let tag = if is_vault_change {
                "[vault change]"
            } else {
                external_out = external_out.saturating_add(o.amount);
                "[external]"
            };
            let dst_addr = format_address_bech32m(network, o.addr_version, &o.addr_hash);
            let _ = writeln!(
                out,
                "    [{idx}] {dst_addr}  {} ({} grains)  {tag}",
                fmt_xsl(o.amount),
                o.amount
            );
        }

        let fee = total_in.saturating_sub(total_out);
        let fee_rate = if exact_bytes == 0 {
            0.0
        } else {
            fee as f64 / exact_bytes as f64
        };
        let _ = writeln!(
            out,
            "  total in:   {} ({total_in} grains)",
            fmt_xsl(total_in)
        );
        let _ = writeln!(
            out,
            "  total out:  {} ({total_out} grains)",
            fmt_xsl(total_out)
        );
        let _ = writeln!(
            out,
            "  fee:        {} ({fee} grains, {fee_rate:.2} gr/B)",
            fmt_xsl(fee)
        );

        let spend_base = if external_out > 0 {
            external_out
        } else {
            total_out
        };
        let over_abs = fee > HIGH_FEE_WARNING_GRAINS;
        let over_pct = spend_base > 0
            && u128::from(fee) * 100 > u128::from(spend_base) * u128::from(HIGH_FEE_WARNING_PCT);
        if over_abs || over_pct {
            let pct_display = if spend_base > 0 {
                (fee as f64 / spend_base as f64) * 100.0
            } else {
                100.0
            };
            let mut reasons = Vec::new();
            if over_pct {
                reasons.push(format!(
                    "{pct_display:.2}% of spend (> {HIGH_FEE_WARNING_PCT}%)"
                ));
            }
            if over_abs {
                reasons.push(format!("> {}", fmt_xsl(HIGH_FEE_WARNING_GRAINS)));
            }
            let _ = writeln!(
                out,
                "  [WARNING] HIGH FEE DETECTED: {} ({fee} grains) — {}! Verify all outputs before proceeding!",
                fmt_xsl(fee),
                reasons.join(" and ")
            );
        }

        let _ = writeln!(out, "  signatures ({}):", progress.len());
        for (ver, hash, have, need) in progress {
            let addr = format_address_bech32m(network, ver, &hash);
            let _ = writeln!(out, "    - {addr}: {have}/{need} signatures");
        }
        let _ = write!(out, "=====================================");
        Ok(out)
    }

    /// Verify collected SQIsign signatures against the sighash, construct canonical `TxAuth`
    /// entries (sorted strictly ascending by `(addr_version, addr_hash)` with strictly ascending
    /// multisig `signer_idx`), and return the ready-to-broadcast `Transaction`.
    ///
    /// Malformed, stale, or invalid candidate signatures are skipped rather than aborting
    /// finalization, so `finalize` succeeds whenever `threshold` (or `1` for `xsl1:`) distinct
    /// valid signatures are present.
    pub fn finalize(&self) -> Result<Transaction, WalletError> {
        let sighash = self.sighash()?;

        let mut required_addrs: BTreeSet<(u8, Hash32)> = BTreeSet::new();
        for inp in &self.spent_inputs {
            required_addrs.insert((inp.utxo.output.addr_version, inp.utxo.output.addr_hash));
        }

        let mut desc_map: BTreeMap<Hash32, MultisigDescriptor> = BTreeMap::new();
        for desc in &self.multisig_descriptors {
            desc.validate()?;
            desc_map.insert(desc.addr_hash()?, desc.clone());
        }

        // Decode candidate signatures, ignoring malformed/corrupt entries so a poisoned
        // cosigner entry cannot block finalization when valid threshold signatures exist.
        let parsed_sigs: Vec<(Hash32, [u8; PK_LEN], [u8; SIG_LEN])> = self
            .signatures
            .iter()
            .filter_map(decode_partial_sig)
            .collect();

        let mut auth: Vec<TxAuth> = Vec::with_capacity(required_addrs.len());

        for (ver, addr_hash) in required_addrs {
            if ver == ADDR_VERSION_SQISIGN_L1 {
                let mut found: Option<([u8; PK_LEN], [u8; SIG_LEN])> = None;
                for &(ah, pk, sig) in &parsed_sigs {
                    if ah == addr_hash
                        && address_hash_from_pubkey(&pk) == addr_hash
                        && verify_signature(&pk, &sighash, &sig).is_ok()
                    {
                        found = Some((pk, sig));
                        break;
                    }
                }
                let (pk, sig) = found.ok_or_else(|| {
                    WalletError::Msg(format!(
                        "missing valid signature for {}",
                        format_address(ver, &addr_hash)
                    ))
                })?;
                auth.push(TxAuth::single_sig(pk, sig));
            } else {
                let desc = desc_map.get(&addr_hash).ok_or_else(|| {
                    WalletError::Msg(format!(
                        "missing multisig descriptor for {}",
                        format_address(ver, &addr_hash)
                    ))
                })?;
                let mut valid_by_idx: BTreeMap<u8, [u8; SIG_LEN]> = BTreeMap::new();
                for &(ah, pk, sig) in &parsed_sigs {
                    if ah != addr_hash {
                        continue;
                    }
                    if let Ok(pos) = desc.pubkeys.binary_search(&pk) {
                        let idx = pos as u8;
                        if valid_by_idx.contains_key(&idx) {
                            continue;
                        }
                        if verify_signature(&pk, &sighash, &sig).is_ok() {
                            valid_by_idx.insert(idx, sig);
                        }
                    }
                }
                let need = desc.threshold as usize;
                if valid_by_idx.len() < need {
                    return Err(WalletError::Msg(format!(
                        "insufficient valid multisig signatures for {}: have {}, need {need}",
                        format_address(ver, &addr_hash),
                        valid_by_idx.len()
                    )));
                }
                let sigs: Vec<(u8, [u8; SIG_LEN])> = valid_by_idx.into_iter().take(need).collect();
                auth.push(TxAuth::multisig(desc.threshold, desc.pubkeys.clone(), sigs));
            }
        }

        let tx = Transaction {
            coinbase_height: None,
            inputs: self.inputs(),
            outputs: self.outputs.clone(),
            auth,
        };
        let tx_bytes = tx.to_bytes().len();
        if tx_bytes > MAX_TX_SIZE {
            return Err(WalletError::Msg(format!(
                "finalized transaction size {tx_bytes} bytes exceeds MAX_TX_SIZE ({MAX_TX_SIZE})"
            )));
        }
        Ok(tx)
    }

    /// Save this `PartialTx` atomically as pretty-printed JSON.
    pub fn save(&self, path: &Path) -> Result<(), WalletError> {
        let json = serde_json::to_vec_pretty(self)?;
        write_file_atomic_0600(path, &json)
    }

    /// Load and validate a `PartialTx` JSON file from disk (bounded to `MAX_PARTIAL_TX_FILE_BYTES`).
    pub fn load(path: &Path) -> Result<Self, WalletError> {
        let file = File::open(path)?;
        let mut buf = Vec::new();
        file.take((MAX_PARTIAL_TX_FILE_BYTES as u64) + 1)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_PARTIAL_TX_FILE_BYTES {
            return Err(WalletError::Msg(format!(
                "PartialTx file exceeds maximum allowed size of {} bytes",
                MAX_PARTIAL_TX_FILE_BYTES
            )));
        }
        let data = String::from_utf8(buf)
            .map_err(|e| WalletError::Msg(format!("PartialTx file is not valid UTF-8: {e}")))?;
        let partial: Self = serde_json::from_str(&data)?;
        partial.validate()?;
        Ok(partial)
    }
}

fn derive_argon2id_key(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|e| WalletError::EncryptionFailed(format!("invalid argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, &mut *key)
        .map_err(|e| WalletError::EncryptionFailed(format!("argon2id KDF failed: {e}")))?;
    Ok(key)
}

fn build_envelope_aad(
    version: u32,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    salt_hex: &str,
) -> String {
    format!("scruple-wallet-v{version}:argon2id:{m_cost}:{t_cost}:{p_cost}:{salt_hex}")
}

fn read_bounded_utf8_zeroizing(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<Zeroizing<String>, WalletError> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if meta.len() > max_bytes {
        return Err(WalletError::Msg(format!(
            "{label} file exceeds maximum allowed size ({} > {max_bytes} bytes)",
            meta.len()
        )));
    }
    let cap = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    let initial_cap = usize::try_from(meta.len()).unwrap_or(0).min(cap);
    let mut buf = Zeroizing::new(Vec::with_capacity(initial_cap));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(WalletError::Msg(format!(
            "{label} file exceeds maximum allowed size (> {max_bytes} bytes)"
        )));
    }
    let raw_vec = std::mem::take(&mut *buf);
    let text = String::from_utf8(raw_vec).map_err(|e| {
        let mut invalid = e.into_bytes();
        invalid.zeroize();
        WalletError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{label} file is not valid UTF-8"),
        ))
    })?;
    Ok(Zeroizing::new(text))
}

fn write_file_atomic_0600(path: &Path, data: &[u8]) -> Result<(), WalletError> {
    let target_path = resolve_write_target_path(path)?;
    if let Some(parent) = target_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let mut rand_suffix = [0u8; 8];
    OsRng.fill_bytes(&mut rand_suffix);
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("wallet.json");
    let tmp_name = format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        hex::encode(rand_suffix)
    );
    let tmp_path = match target_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(tmp_name),
        _ => Path::new(&tmp_name).to_path_buf(),
    };

    let write_result = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(WalletError::Io(e));
    }

    if let Err(e) = fs::rename(&tmp_path, &target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(WalletError::Io(e));
    }

    sync_parent_dir(&target_path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::verify_signature;
    use crate::params::GRAINS_PER_SCRUPLE;

    fn temp_wallet_path(tag: &str) -> std::path::PathBuf {
        let mut r = [0u8; 8];
        OsRng.fill_bytes(&mut r);
        std::env::temp_dir().join(format!(
            "scruple_wallet_test_{tag}_{}_{}.json",
            std::process::id(),
            hex::encode(r)
        ))
    }

    fn make_utxo(addr_hash: Hash32, amount: u64, tx_seed: u8) -> Utxo {
        Utxo {
            txid: [tx_seed; 32],
            output: Output::new_v1(addr_hash, amount),
            is_coinbase: false,
        }
    }

    #[test]
    fn mnemonic_creation_recovery_and_gap_limit_rescan() {
        let (mut orig, phrase) = Wallet::create_new();
        let words: Vec<&str> = phrase.split_whitespace().collect();
        assert_eq!(words.len(), 24, "mnemonic must be 24 BIP-39 words");
        assert_eq!(orig.keys.len(), 1);
        assert_eq!(orig.keys[0].index, Some(0));
        assert!(!orig.keys[0].is_change());
        assert_eq!(orig.next_receive_index, 2);
        assert_eq!(orig.next_change_index, 1);
        assert_eq!(orig.next_index, 2);

        // Derive 5 more receiving addresses (even indices: 2, 4, 6, 8, 10) and 3 change addresses
        // (odd indices: 1, 3, 5).
        let mut recv_keys = vec![orig.keys[0].clone()];
        for _ in 0..5 {
            let k = orig.next_address();
            assert!(!k.is_change());
            recv_keys.push(k);
        }
        assert_eq!(
            recv_keys.iter().map(|k| k.index).collect::<Vec<_>>(),
            vec![Some(0), Some(2), Some(4), Some(6), Some(8), Some(10)]
        );
        assert_eq!(orig.next_receive_index, 12);

        let mut chg_keys = Vec::new();
        for _ in 0..3 {
            let k = orig.try_next_change_address().expect("change key");
            assert!(k.is_change());
            chg_keys.push(k);
        }
        assert_eq!(
            chg_keys.iter().map(|k| k.index).collect::<Vec<_>>(),
            vec![Some(1), Some(3), Some(5)]
        );
        assert_eq!(orig.next_change_index, 7);
        assert_eq!(orig.next_index, 12);

        // Place UTXOs at even index 0, even index 10 (past initial gap=4), and odd change index 5!
        let mut utxos = HashMap::new();
        let op0 = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        };
        let op10 = OutPoint {
            height: 2,
            tx_index: 0,
            out_index: 0,
        };
        let op5 = OutPoint {
            height: 5,
            tx_index: 1,
            out_index: 0,
        };
        utxos.insert(
            op0,
            make_utxo(recv_keys[0].addr_hash().unwrap(), 100_000_000, 1),
        );
        utxos.insert(
            op10,
            make_utxo(recv_keys[5].addr_hash().unwrap(), 50_000_000, 2),
        );
        utxos.insert(
            op5,
            make_utxo(chg_keys[2].addr_hash().unwrap(), 25_000_000, 3),
        );

        // Recover with initial gap_limit = 4 (derives even receive indices 0, 2, 4, 6).
        let mut recovered = Wallet::from_mnemonic(&phrase, 4).expect("valid mnemonic");
        assert_eq!(recovered.keys.len(), 4);
        for (i, recv_key) in recv_keys.iter().enumerate().take(4) {
            assert_eq!(recovered.keys[i].index, Some((i * 2) as u32));
            assert_eq!(recovered.keys[i].address, recv_key.address);
            assert_eq!(recovered.keys[i].pubkey_hex, recv_key.pubkey_hex);
        }

        // Invalid mnemonic must be rejected.
        assert!(matches!(
            Wallet::from_mnemonic("not a valid mnemonic phrase at all", 4),
            Err(WalletError::InvalidMnemonic(_))
        ));

        // Rescan with gap_limit = 5 discovers even index 10 (after 4 unused evens 2,4,6,8)
        // AND odd change index 5 (after 2 unused odds 1,3), then derives 5 trailing unused
        // on BOTH chains:
        // - even: 0,2,4,6,8,10 + 12,14,16,18,20 (11 even keys)
        // - odd:  1,3,5 + 7,9,11,13,15 (8 odd keys)
        // Total = 19 keys; next_receive_index = 12, next_change_index = 7.
        let summary = recovered.rescan_utxos(&utxos, 5).expect("rescan");
        assert_eq!(summary.matched_utxos, 3);
        assert_eq!(summary.total_balance, 175_000_000);
        assert_eq!(summary.highest_used_index, Some(10));
        assert_eq!(recovered.keys.len(), 19);
        assert_eq!(summary.derived_keys, 15);
        assert_eq!(recovered.next_receive_index, 12);
        assert_eq!(recovered.next_change_index, 7);
        assert_eq!(recovered.next_index, 12);
        assert_eq!(
            recovered
                .keys
                .iter()
                .find(|k| k.index == Some(10))
                .unwrap()
                .address,
            recv_keys[5].address
        );
        assert_eq!(
            recovered
                .keys
                .iter()
                .find(|k| k.index == Some(5))
                .unwrap()
                .address,
            chg_keys[2].address
        );

        // Re-running rescan with the same UTXOs is idempotent (derives 0 new keys).
        let summary2 = recovered.rescan_utxos(&utxos, 5).expect("rescan 2");
        assert_eq!(summary2.derived_keys, 0);
        assert_eq!(summary2.matched_utxos, 3);

        // Batch RPC-style rescan_with_query produces the exact same recovery result.
        let mut recovered_rpc = Wallet::from_mnemonic(&phrase, 4).expect("valid mnemonic");
        let rpc_summary = recovered_rpc
            .rescan_with_query(5, |batch| {
                let set: HashSet<Hash32> = batch.iter().copied().collect();
                Ok(utxos
                    .iter()
                    .filter(|(_, u)| set.contains(&u.output.addr_hash))
                    .map(|(op, u)| (*op, u.clone()))
                    .collect())
            })
            .expect("rescan_with_query");
        assert_eq!(rpc_summary, summary);
        assert_eq!(recovered_rpc.keys.len(), recovered.keys.len());
        assert_eq!(recovered_rpc.next_receive_index, 12);
        assert_eq!(recovered_rpc.next_change_index, 7);
    }

    #[test]
    fn encrypted_wallet_roundtrip_and_wrong_passphrase_rejection() {
        let path = temp_wallet_path("enc");
        let (mut wallet, _phrase) = Wallet::create_new();
        wallet.next_address();
        let pending_op = OutPoint {
            height: 7,
            tx_index: 1,
            out_index: 0,
        };
        wallet.pending_spent.insert(pending_op);
        wallet.tx_history.push(TxHistoryEntry {
            txid_hex: "aa".repeat(32),
            direction: TxDirection::Sent,
            recipient_address: wallet.keys[1].address.clone(),
            amount: 500_000,
            fee: 100_000,
            timestamp: 1_796_256_100,
            confirmed: false,
            spent_outpoints: vec![pending_op],
        });

        // Empty passphrase is rejected.
        assert!(wallet.save_encrypted(&path, "").is_err());

        wallet
            .save_encrypted(&path, "correct-horse-quantum-staple")
            .expect("save encrypted");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "wallet file must have 0600 permissions");
        }

        // File is detected as encrypted and load_or_create refuses without passphrase.
        assert!(Wallet::is_encrypted_file(&path).unwrap());
        assert!(matches!(
            Wallet::load_or_create(&path),
            Err(WalletError::EncryptedWalletRequiresPassphrase)
        ));

        // Raw file on disk must NOT contain plaintext secret keys or master seed.
        let disk_text = fs::read_to_string(&path).unwrap();
        assert!(!disk_text.contains(&wallet.keys[0].secret_key_hex));
        assert!(!disk_text.contains(wallet.master_seed_hex.as_ref().unwrap()));

        // Wrong passphrase MUST fail with DecryptionFailed.
        assert!(matches!(
            Wallet::load_encrypted(&path, "wrong-passphrase"),
            Err(WalletError::DecryptionFailed)
        ));

        // Correct passphrase decrypts identically (including pending_spent & tx_history).
        let loaded =
            Wallet::load_encrypted(&path, "correct-horse-quantum-staple").expect("load encrypted");
        assert_eq!(loaded.keys.len(), wallet.keys.len());
        assert_eq!(loaded.next_index, wallet.next_index);
        assert_eq!(loaded.master_seed_hex, wallet.master_seed_hex);
        assert_eq!(loaded.pending_spent, wallet.pending_spent);
        assert_eq!(loaded.tx_history, wallet.tx_history);
        for (a, b) in loaded.keys.iter().zip(wallet.keys.iter()) {
            assert_eq!(a.address, b.address);
            assert_eq!(a.secret_key_hex, b.secret_key_hex);
        }

        // Tampering with ciphertext MUST fail authentication.
        let mut tampered_ct: serde_json::Value = serde_json::from_str(&disk_text).unwrap();
        let mut ct_bytes = hex::decode(tampered_ct["ciphertext_hex"].as_str().unwrap()).unwrap();
        ct_bytes[0] ^= 0x01;
        tampered_ct["ciphertext_hex"] = serde_json::json!(hex::encode(ct_bytes));
        fs::write(&path, serde_json::to_string_pretty(&tampered_ct).unwrap()).unwrap();
        assert!(matches!(
            Wallet::load_encrypted(&path, "correct-horse-quantum-staple"),
            Err(WalletError::DecryptionFailed)
        ));

        // Tampering with KDF AAD metadata MUST fail authentication.
        let mut tampered_aad: serde_json::Value = serde_json::from_str(&disk_text).unwrap();
        tampered_aad["kdf_t_cost"] = serde_json::json!(1);
        fs::write(&path, serde_json::to_string_pretty(&tampered_aad).unwrap()).unwrap();
        assert!(matches!(
            Wallet::load_encrypted(&path, "correct-horse-quantum-staple"),
            Err(WalletError::DecryptionFailed)
        ));

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn unencrypted_and_legacy_wallet_backward_compatibility() {
        let path = temp_wallet_path("plain");
        let (wallet, _phrase) = Wallet::create_new();
        wallet.save(&path).expect("save plaintext envelope");
        assert!(!Wallet::is_encrypted_file(&path).unwrap());
        let loaded = Wallet::load_or_create(&path).expect("load plaintext envelope");
        assert_eq!(loaded.keys[0].address, wallet.keys[0].address);

        // Legacy raw wallet JSON (pre-envelope format without `encrypted` field).
        let legacy_json = serde_json::json!({
            "keys": [{
                "address": wallet.keys[0].address,
                "addr_hash_hex": wallet.keys[0].addr_hash_hex,
                "pubkey_hex": wallet.keys[0].pubkey_hex,
                "secret_key_hex": wallet.keys[0].secret_key_hex,
            }]
        });
        fs::write(&path, serde_json::to_string_pretty(&legacy_json).unwrap()).unwrap();
        assert!(!Wallet::is_encrypted_file(&path).unwrap());
        let legacy_loaded = Wallet::load_or_create(&path).expect("load legacy wallet");
        assert_eq!(legacy_loaded.keys.len(), 1);
        assert!(!legacy_loaded.is_hd());

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn pending_spend_exclusion_and_reconciliation() {
        let (mut wallet, phrase) = Wallet::create_new();
        let addr0 = wallet.keys[0].addr_hash().unwrap();
        let recipient = [0xABu8; 32];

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
        let u1 = make_utxo(addr0, GRAINS_PER_SCRUPLE, 10); // 1.0 XSL
        let u2 = make_utxo(addr0, GRAINS_PER_SCRUPLE, 20); // 1.0 XSL
        let mut utxo_map = HashMap::new();
        utxo_map.insert(op1, u1.clone());
        utxo_map.insert(op2, u2.clone());
        let spendable = vec![(op1, u1.clone()), (op2, u2.clone())];

        // First spend uses op1 (0.4 XSL + 0.001 fee -> change routed to odd HD index 1).
        let tx1 = wallet
            .build_and_sign_tx(&spendable, recipient, 40_000_000, 100_000)
            .expect("build tx1");
        assert_eq!(tx1.inputs, vec![op1]);
        assert_eq!(tx1.outputs.len(), 2); // recipient + deterministic change
        assert_eq!(wallet.next_change_index, 3); // change address derived deterministically at odd index 1
        assert_eq!(wallet.next_receive_index, 2);
        assert_eq!(wallet.next_index, 3);

        // Verify SQIsign signature on tx1.
        let sighash1 = tx1.sighash(std::slice::from_ref(&u1));
        match &tx1.auth[0] {
            TxAuth::SingleSig { pubkey, sig } => {
                verify_signature(pubkey, &sighash1, sig).expect("valid sig");
            }
            other => panic!("expected SingleSig auth, got {other:?}"),
        }

        // Record tx1 as pending broadcast.
        wallet.record_pending_tx(&tx1, recipient, 40_000_000, 100_000);
        assert!(wallet.pending_spent.contains(&op1));
        assert_eq!(wallet.tx_history.len(), 1);
        assert!(!wallet.tx_history[0].confirmed);

        // Available balance excludes op1 and reports it as pending_outgoing.
        let bal = wallet.available_balance(&utxo_map, 10, 2).unwrap();
        assert_eq!(bal.spendable, GRAINS_PER_SCRUPLE);
        assert_eq!(bal.pending_outgoing, GRAINS_PER_SCRUPLE);

        // Second spend BEFORE block confirmation MUST skip op1 and spend op2 instead (no double-spend!).
        let tx2 = wallet
            .build_and_sign_tx(&spendable, recipient, 30_000_000, 100_000)
            .expect("build tx2");
        assert_eq!(tx2.inputs, vec![op2]);
        wallet.record_pending_tx(&tx2, recipient, 30_000_000, 100_000);
        assert!(wallet.pending_spent.contains(&op2));

        // Third spend while BOTH op1 and op2 are pending MUST fail cleanly.
        let err = wallet
            .build_and_sign_tx(&spendable, recipient, 10_000_000, 100_000)
            .unwrap_err();
        assert!(err.to_string().contains("pending outgoing"));

        // Reconcile while tx1 & tx2 are still unconfirmed (op1, op2 still in utxo_map): stays locked.
        wallet.reconcile_with_utxos(&utxo_map);
        assert_eq!(wallet.pending_spent.len(), 2);
        assert!(!wallet.tx_history[0].confirmed);

        // Block confirms tx1 (op1 removed from chain UTXOs; change output added at index 1).
        utxo_map.remove(&op1);
        let change_out = tx1
            .outputs
            .iter()
            .find(|o| o.addr_hash != recipient)
            .unwrap()
            .clone();
        let change_op = OutPoint {
            height: 11,
            tx_index: 1,
            out_index: 0,
        };
        utxo_map.insert(
            change_op,
            Utxo {
                txid: tx1.txid(),
                output: change_out,
                is_coinbase: false,
            },
        );

        wallet.reconcile_with_utxos(&utxo_map);
        assert!(!wallet.pending_spent.contains(&op1));
        assert!(wallet.pending_spent.contains(&op2));
        assert!(wallet.tx_history[0].confirmed);
        assert!(!wallet.tx_history[1].confirmed);

        // Verify that recovering from the SINGLE 24-word mnemonic recovers tx1's change UTXO!
        let mut fresh = Wallet::from_mnemonic(&phrase, 1).expect("recover");
        let rescan = fresh.rescan_utxos(&utxo_map, 3).expect("rescan change");
        // Finds both op2 (at index 0) and change_op (at index 1)!
        assert_eq!(rescan.matched_utxos, 2);
        assert_eq!(rescan.total_balance, GRAINS_PER_SCRUPLE + 59_900_000);
    }

    #[test]
    fn build_and_sign_tx_deduplicates_inputs_and_enforces_limits() {
        let (mut wallet, _phrase) = Wallet::create_new();
        let addr0 = wallet.keys[0].addr_hash().unwrap();
        let recipient = [0xCDu8; 32];

        // 1. Duplicate OutPoint entries in `spendable` must not inflate balance or emit duplicate inputs.
        let op0 = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        };
        let u0 = make_utxo(addr0, 50_000_000, 1);
        let dup_spendable = vec![(op0, u0.clone()), (op0, u0.clone())];
        let err = wallet
            .build_and_sign_tx(&dup_spendable, recipient, 80_000_000, 100_000)
            .unwrap_err();
        assert!(err.to_string().contains("insufficient"));
        assert_eq!(
            wallet.next_index, 2,
            "failed build must not advance next_index"
        );
        assert_eq!(
            wallet.next_change_index, 1,
            "failed build must not advance next_change_index"
        );

        // 2. Largest-first picks 1 large UTXO over 1,100 small UTXOs (avoiding MAX_TX_IO failure).
        let mut mixed = Vec::new();
        for i in 0..1_100u64 {
            mixed.push((
                OutPoint {
                    height: 10 + i,
                    tx_index: 0,
                    out_index: 0,
                },
                make_utxo(addr0, DUST_FLOOR, (i & 0xff) as u8),
            ));
        }
        let big_op = OutPoint {
            height: 5_000,
            tx_index: 0,
            out_index: 0,
        };
        mixed.push((big_op, make_utxo(addr0, 200_000_000, 99)));
        let tx = wallet
            .build_and_sign_tx(&mixed, recipient, 150_000_000, 100_000)
            .expect("largest-first should succeed with single large UTXO");
        assert_eq!(tx.inputs, vec![big_op]);
        let idx_before_limit_err = wallet.next_index;

        // 3. Exceeding MAX_TX_IO returns an error without mutating wallet state.
        let small_only: Vec<_> = mixed.into_iter().filter(|(op, _)| *op != big_op).collect();
        let err_io = wallet
            .build_and_sign_tx(&small_only, recipient, 1_050 * DUST_FLOOR, 1_000)
            .unwrap_err();
        assert!(err_io.to_string().contains("MAX_TX_IO"));
        assert_eq!(wallet.next_index, idx_before_limit_err);

        // 4. Exceeding MAX_TX_SIZE via >386 distinct signing addresses fails before signing/mutation.
        // Construct keys directly via derive_key_at? We only need 400 keys — derive_key_at is fast enough,
        // or populate dummy KeyRecords (we never reach SQIsign signing because size check rejects first!).
        let mut many_addr_wallet = Wallet::default();
        let mut many_utxos = Vec::new();
        for i in 0..400u64 {
            let mut addr_hash = [0u8; 32];
            addr_hash[0..8].copy_from_slice(&i.to_le_bytes());
            many_addr_wallet.keys.push(KeyRecord {
                index: None,
                address: format_address(ADDR_VERSION_SQISIGN_L1, &addr_hash),
                addr_hash_hex: hex::encode(addr_hash),
                pubkey_hex: hex::encode([0u8; PK_LEN]),
                secret_key_hex: String::new(),
            });
            many_utxos.push((
                OutPoint {
                    height: 100 + i,
                    tx_index: 0,
                    out_index: 0,
                },
                make_utxo(addr_hash, DUST_FLOOR, 1),
            ));
        }
        let err_sz = many_addr_wallet
            .build_and_sign_tx(&many_utxos, recipient, 390 * DUST_FLOOR, 1_000)
            .unwrap_err();
        assert!(err_sz.to_string().contains("MAX_TX_SIZE"));
        assert_eq!(many_addr_wallet.keys.len(), 400);
    }

    #[test]
    fn multisig_descriptor_and_partial_tx_offline_cosigning() {
        let (w1, _) = Wallet::create_new();
        let (w2, _) = Wallet::create_new();
        let (w3, _) = Wallet::create_new();
        let (mut sender, _) = Wallet::create_new();

        let pk1 = w1.keys[0].pubkey_bytes().unwrap();
        let pk2 = w2.keys[0].pubkey_bytes().unwrap();
        let pk3 = w3.keys[0].pubkey_bytes().unwrap();

        // Argument-order independence: different input permutations yield the identical xsl2: address.
        let desc_a = MultisigDescriptor::new(2, vec![pk3, pk1, pk2]).expect("valid 2-of-3");
        let desc_b = MultisigDescriptor::new(2, vec![pk1, pk2, pk3]).expect("valid 2-of-3");
        assert_eq!(desc_a, desc_b);
        let ms_addr = desc_a.address().unwrap();
        let ms_hash = desc_a.addr_hash().unwrap();
        assert!(ms_addr.starts_with("xsl2:"));

        // Duplicate pubkeys rejected.
        assert!(MultisigDescriptor::new(2, vec![pk1, pk1, pk2]).is_err());

        // Single-sig wallet can send directly to the xsl2: multisig address.
        let sender_op = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        };
        let sender_utxo = make_utxo(sender.keys[0].addr_hash().unwrap(), GRAINS_PER_SCRUPLE, 1);
        let fund_tx = sender
            .build_and_sign_tx_to(
                &[(sender_op, sender_utxo)],
                ADDR_VERSION_MULTISIG_SQISIGN_L1,
                ms_hash,
                60_000_000,
                100_000,
            )
            .expect("send v1 -> v2");
        assert!(fund_tx
            .outputs
            .iter()
            .any(|o| o.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1
                && o.addr_hash == ms_hash
                && o.amount == 60_000_000));

        // Propose a spend from the multisig vault back to a v1 recipient with change returning to xsl2:.
        let ms_op = OutPoint {
            height: 5,
            tx_index: 1,
            out_index: 0,
        };
        let ms_utxo = Utxo {
            txid: fund_tx.txid(),
            output: Output::new_v2(ms_hash, 60_000_000),
            is_coinbase: false,
        };
        let recipient = [0xEEu8; 32];
        let mut partial = PartialTx::propose(
            desc_a.clone(),
            &[(ms_op, ms_utxo.clone()), (ms_op, ms_utxo.clone())], // duplicate input deduplicated
            ADDR_VERSION_SQISIGN_L1,
            recipient,
            25_000_000,
            100_000,
        )
        .expect("propose multisig spend");
        assert_eq!(partial.inputs(), vec![ms_op]);
        assert_eq!(partial.spent_inputs.len(), 1);
        assert_eq!(partial.outputs.len(), 2);
        assert!(partial
            .outputs
            .iter()
            .any(|o| o.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1
                && o.addr_hash == ms_hash
                && o.amount == 34_900_000));

        // Finalizing with 0 or 1 sig fails.
        assert!(partial.finalize().is_err());

        // Cosigner 3 signs offline (idempotent on repeat).
        assert_eq!(partial.sign_with_wallet(&w3).unwrap(), 1);
        assert_eq!(partial.sign_with_wallet(&w3).unwrap(), 0);
        assert!(partial.finalize().is_err());

        // Save to disk & reload JSON (simulating air-gapped handoff to Cosigner 1).
        let ppath = temp_wallet_path("partial_tx");
        partial.save(&ppath).expect("save partial");
        let mut partial2 = PartialTx::load(&ppath).expect("load partial");
        let _ = fs::remove_file(&ppath);

        // Non-cosigner wallet adds 0 signatures.
        assert_eq!(partial2.sign_with_wallet(&sender).unwrap(), 0);

        // Cosigner 1 signs offline -> now 2-of-3 satisfied -> finalize succeeds.
        assert_eq!(partial2.sign_with_wallet(&w1).unwrap(), 1);
        let final_tx = partial2.finalize().expect("finalize 2-of-3");
        assert_eq!(final_tx.txid(), partial.txid());
        assert_eq!(final_tx.auth.len(), 1);
        match &final_tx.auth[0] {
            TxAuth::Multisig {
                threshold,
                pubkeys,
                sigs,
            } => {
                assert_eq!(*threshold, 2);
                assert_eq!(pubkeys.len(), 3);
                assert_eq!(sigs.len(), 2);
                assert!(
                    sigs[0].0 < sigs[1].0,
                    "signer indices must be strictly ascending"
                );
            }
            other => panic!("expected Multisig auth, got {other:?}"),
        }

        // Tampered partial signature is rejected during finalize.
        let mut tampered = partial2.clone();
        let mut sig_bytes = hex::decode(&tampered.signatures[0].sig_hex).unwrap();
        sig_bytes[0] ^= 0xff;
        tampered.signatures[0].sig_hex = hex::encode(sig_bytes);
        assert!(tampered.finalize().is_err());

        // Wire roundtrip of finalized multisig tx.
        let raw = final_tx.to_bytes();
        assert_eq!(Transaction::from_bytes(&raw).unwrap(), final_tx);
    }

    #[test]
    fn partial_tx_paired_inputs_rejects_reordered_or_unpaired_json() {
        let (w1, _) = Wallet::create_new();
        let (w2, _) = Wallet::create_new();
        let (w3, _) = Wallet::create_new();
        let desc = MultisigDescriptor::new(
            2,
            vec![
                w1.keys[0].pubkey_bytes().unwrap(),
                w2.keys[0].pubkey_bytes().unwrap(),
                w3.keys[0].pubkey_bytes().unwrap(),
            ],
        )
        .unwrap();
        let ms_hash = desc.addr_hash().unwrap();

        let op_a = OutPoint {
            height: 2,
            tx_index: 0,
            out_index: 0,
        };
        let op_b = OutPoint {
            height: 5,
            tx_index: 1,
            out_index: 0,
        };
        let utxo_a = Utxo {
            txid: [0x11; 32],
            output: Output::new_v2(ms_hash, 40_000_000),
            is_coinbase: false,
        };
        let utxo_b = Utxo {
            txid: [0x22; 32],
            output: Output::new_v2(ms_hash, 50_000_000),
            is_coinbase: false,
        };

        // Pass inputs in reverse order; PartialTx must bind each OutPoint to its exact Utxo in
        // strictly ascending OutPoint order.
        let partial = PartialTx::propose(
            desc.clone(),
            &[(op_b, utxo_b.clone()), (op_a, utxo_a.clone())],
            ADDR_VERSION_SQISIGN_L1,
            [0xAB; 32],
            70_000_000,
            100_000,
        )
        .unwrap();
        assert_eq!(partial.spent_inputs.len(), 2);
        assert_eq!(partial.spent_inputs[0].outpoint, op_a);
        assert_eq!(partial.spent_inputs[0].utxo, utxo_a);
        assert_eq!(partial.spent_inputs[1].outpoint, op_b);
        assert_eq!(partial.spent_inputs[1].utxo, utxo_b);
        assert_eq!(partial.inputs(), vec![op_a, op_b]);
        assert_eq!(partial.spent_utxos(), vec![utxo_a.clone(), utxo_b.clone()]);
        assert_eq!(
            partial.sighash().unwrap(),
            partial
                .unsigned_tx()
                .sighash(&[utxo_a.clone(), utxo_b.clone()])
        );

        // Reordering `spent_inputs` in memory or on disk MUST be rejected by validate/sighash/sign/finalize/load.
        let mut reordered = partial.clone();
        reordered.spent_inputs.swap(0, 1);
        assert!(reordered.validate().is_err());
        assert!(reordered.sighash().is_err());
        assert!(reordered.sign_with_wallet(&w1).is_err());
        assert!(reordered.finalize().is_err());

        let path = temp_wallet_path("reordered_partial");
        reordered.save(&path).unwrap();
        assert!(PartialTx::load(&path).is_err());

        // Duplicate outpoint MUST be rejected on load/sighash/finalize.
        let mut dup = partial.clone();
        dup.spent_inputs[1].outpoint = dup.spent_inputs[0].outpoint;
        assert!(dup.validate().is_err());
        assert!(dup.sighash().is_err());
        dup.save(&path).unwrap();
        assert!(PartialTx::load(&path).is_err());

        // Legacy/tampered JSON with separate unpaired `inputs` and `spent_utxos` arrays MUST be rejected.
        let legacy_unpaired = serde_json::json!({
            "inputs": [op_a, op_b],
            "outputs": partial.outputs,
            "spent_utxos": [utxo_b, utxo_a],
            "multisig_descriptors": partial.multisig_descriptors,
            "signatures": []
        });
        fs::write(
            &path,
            serde_json::to_string_pretty(&legacy_unpaired).unwrap(),
        )
        .unwrap();
        assert!(PartialTx::load(&path).is_err());

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn partial_tx_tolerates_stale_invalid_sigs_and_replaces_on_resign() {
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
        .unwrap();
        let ms_hash = desc.addr_hash().unwrap();

        let op_v1 = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        };
        let op_v2 = OutPoint {
            height: 2,
            tx_index: 0,
            out_index: 0,
        };
        let u_v1 = make_utxo(alice_hash, 50_000_000, 1);
        let u_v2 = Utxo {
            txid: [0x22; 32],
            output: Output::new_v2(ms_hash, 50_000_000),
            is_coinbase: false,
        };

        let mut partial = PartialTx::new_custom(
            &[(op_v1, u_v1), (op_v2, u_v2)],
            vec![Output::new_v1([0xCC; 32], 99_900_000)],
            vec![desc.clone()],
        )
        .unwrap();

        // Inject poisoned/stale signatures BEFORE any valid signatures:
        // 1. Corrupt hex / wrong length entry
        // 2. Stale invalid sig for Alice (v1)
        // 3. Stale invalid sig for Cosigner 3 (v2)
        // 4. Stale invalid sig for Cosigner 1 (v2) — will later be replaced by sign_with_wallet(&w1)
        partial.signatures.push(PartialSig {
            addr_hash_hex: "not-hex".into(),
            pubkey_hex: "zz".into(),
            sig_hex: "00".into(),
        });
        partial.signatures.push(PartialSig {
            addr_hash_hex: hex::encode(alice_hash),
            pubkey_hex: alice.keys[0].pubkey_hex.clone(),
            sig_hex: hex::encode([0xAAu8; SIG_LEN]),
        });
        partial.signatures.push(PartialSig {
            addr_hash_hex: hex::encode(ms_hash),
            pubkey_hex: w3.keys[0].pubkey_hex.clone(),
            sig_hex: hex::encode([0xBBu8; SIG_LEN]),
        });
        partial.signatures.push(PartialSig {
            addr_hash_hex: hex::encode(ms_hash),
            pubkey_hex: w1.keys[0].pubkey_hex.clone(),
            sig_hex: hex::encode([0xCCu8; SIG_LEN]),
        });

        // Progress reports 0 valid sigs despite stale entries being present.
        let prog0 = partial.signature_progress().unwrap();
        assert!(prog0.iter().all(|(_, have, _)| *have == 0));
        assert!(partial.finalize().is_err());

        // Re-signing with Alice replaces her stale invalid v1 signature!
        assert_eq!(partial.sign_with_wallet(&alice).unwrap(), 1);
        assert_eq!(
            partial.sign_with_wallet(&alice).unwrap(),
            0,
            "second sign with valid sig must be idempotent"
        );

        // Re-signing with w1 replaces w1's stale invalid v2 signature!
        assert_eq!(partial.sign_with_wallet(&w1).unwrap(), 1);
        assert_eq!(partial.sign_with_wallet(&w1).unwrap(), 0);
        // Still only 1/2 valid for multisig (w3's entry is still invalid).
        assert!(partial.finalize().is_err());

        // w2 adds the 2nd valid multisig signature. Even though w3's poisoned signature AND
        // the malformed hex entry are still in `partial.signatures`, finalize MUST succeed!
        assert_eq!(partial.sign_with_wallet(&w2).unwrap(), 1);
        let final_tx = partial.finalize().expect(
            "finalize must ignore poisoned cosigner3 & malformed sigs when 2-of-3 valid exist",
        );
        assert_eq!(final_tx.auth.len(), 2);

        // Verify all produced auth signatures against the sighash.
        let sh = partial.sighash().unwrap();
        for a in &final_tx.auth {
            match a {
                TxAuth::SingleSig { pubkey, sig } => {
                    verify_signature(pubkey, &sh, sig).expect("valid v1 sig");
                }
                TxAuth::Multisig { pubkeys, sigs, .. } => {
                    assert_eq!(sigs.len(), 2);
                    for (idx, sig) in sigs {
                        verify_signature(&pubkeys[*idx as usize], &sh, sig)
                            .expect("valid v2 multisig sig");
                    }
                }
            }
        }
    }

    #[test]
    fn wallet_load_rejects_corrupt_key_records() {
        let (wallet, _) = Wallet::create_new();
        let path = temp_wallet_path("corrupt_keys");

        // 1. Wrong pubkey length (not 83 bytes).
        let mut bad_pk_len = wallet.clone();
        bad_pk_len.keys[0].pubkey_hex = "aa".repeat(32);
        bad_pk_len.save(&path).unwrap();
        assert!(Wallet::load(&path, None).is_err());

        // 2. addr_hash_hex does not match pubkey_hex.
        let mut bad_hash = wallet.clone();
        bad_hash.keys[0].addr_hash_hex = "ff".repeat(32);
        bad_hash.save(&path).unwrap();
        assert!(Wallet::load(&path, None).is_err());

        // 3. address string does not match format_address(1, &addr_hash).
        let mut bad_addr = wallet.clone();
        bad_addr.keys[0].address = format!("xsl1:{}", "00".repeat(32));
        bad_addr.save(&path).unwrap();
        assert!(Wallet::load(&path, None).is_err());

        // 4. Corrupt secret_key_hex (non-hex).
        let mut bad_sk = wallet.clone();
        bad_sk.keys[0].secret_key_hex = "not-valid-hex!".into();
        bad_sk.save(&path).unwrap();
        assert!(Wallet::load(&path, None).is_err());

        // Control: unmodified wallet loads cleanly.
        wallet.save(&path).unwrap();
        assert!(Wallet::load(&path, None).is_ok());

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn try_next_address_returns_err_at_u32_max_without_panicking() {
        let (mut wallet, _) = Wallet::create_new();
        let addr0 = wallet.keys[0].addr_hash().unwrap();
        wallet.next_receive_index = u32::MAX - 1; // largest even u32; +2 overflows
        wallet.next_change_index = u32::MAX; // largest odd u32; +2 overflows
        wallet.next_index = u32::MAX;
        let keys_before = wallet.keys.len();

        let err = wallet
            .try_next_address()
            .expect_err("next_receive_index near u32::MAX must return Err, not panic");
        assert!(err.to_string().contains("overflow"));
        assert_eq!(wallet.next_receive_index, u32::MAX - 1);
        assert_eq!(wallet.keys.len(), keys_before);

        let chg_err = wallet
            .try_next_change_address()
            .expect_err("next_change_index == u32::MAX must return Err, not panic");
        assert!(chg_err.to_string().contains("overflow"));
        assert_eq!(wallet.next_change_index, u32::MAX);
        assert_eq!(wallet.keys.len(), keys_before);

        // Spending with change >= DUST_FLOOR at next_change_index == u32::MAX also returns Err cleanly.
        let op = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        };
        let utxo = make_utxo(addr0, GRAINS_PER_SCRUPLE, 1);
        let spend_err = wallet
            .build_and_sign_tx(&[(op, utxo)], [0xEE; 32], 40_000_000, 100_000)
            .expect_err("change derivation at u32::MAX must return Err");
        assert!(spend_err.to_string().contains("overflow"));
    }

    #[test]
    fn wallet_file_lock_blocks_second_acquisition_and_releases_on_drop() {
        let wallet_path = temp_wallet_path("file_lock");
        let lock_path = WalletFileLock::lock_path_for(&wallet_path);

        let lock1 = WalletFileLock::acquire(&wallet_path).expect("first lock acquisition");
        assert_eq!(lock1.lock_path(), lock_path.as_path());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "lockfile must be created with 0600 permissions"
            );
        }

        // Second acquisition while lock1 is held MUST fail with WalletLocked and clear message.
        let err = WalletFileLock::acquire(&wallet_path)
            .expect_err("second concurrent lock acquisition must fail");
        assert!(matches!(err, WalletError::WalletLocked(_)));
        let msg = err.to_string();
        assert!(msg.contains("is already open in another process"));
        assert!(msg.contains("close scruple-gui or the other scruple process first"));

        // Dropping lock1 releases the OS lock so re-acquisition succeeds immediately.
        drop(lock1);
        let lock2 = WalletFileLock::acquire(&wallet_path)
            .expect("lock acquisition after drop must succeed");
        drop(lock2);

        let _ = fs::remove_file(&lock_path);
        let _ = fs::remove_file(&wallet_path);
    }

    #[test]
    fn try_next_unused_and_build_checked_skip_used_hd_indices_and_respect_cap() {
        let (mut w_a, phrase) = Wallet::create_new();
        let (mut w_b, _) = (Wallet::from_mnemonic(&phrase, 1).unwrap(), ());

        // Instance A derives receive indices 2, 4 and change indices 1, 3.
        let r2 = w_a.try_next_receive_address().unwrap();
        let r4 = w_a.try_next_receive_address().unwrap();
        let r6_expected = w_a.derive_key_at(6).unwrap();
        assert_eq!(r2.index, Some(2));
        assert_eq!(r4.index, Some(4));

        let c1 = w_a.try_next_change_address().unwrap();
        let c3 = w_a.try_next_change_address().unwrap();
        let c5_expected = w_a.derive_key_at(5).unwrap();
        assert_eq!(c1.index, Some(1));
        assert_eq!(c3.index, Some(3));

        let used_receive: HashSet<Hash32> = [r2.addr_hash().unwrap(), r4.addr_hash().unwrap()]
            .into_iter()
            .collect();

        // Instance B calls try_next_unused_address -> skips used even indices 2 and 4, returns 6!
        let got_recv = w_b
            .try_next_unused_address(|h| used_receive.contains(h))
            .expect("skip used receive indices");
        assert_eq!(got_recv.index, Some(6));
        assert_eq!(got_recv.address, r6_expected.address);
        assert_eq!(w_b.next_receive_index, 8);
        // Skipped used addresses (2 and 4) are retained in w_b.keys so B tracks their UTXOs too!
        assert!(w_b.keys.iter().any(|k| k.index == Some(2)));
        assert!(w_b.keys.iter().any(|k| k.index == Some(4)));

        // Instance B spends from index 0 using build_and_sign_tx_checked when odd indices 1 & 3
        // are already used on-chain -> skips 1 and 3 and routes change to odd index 5!
        let used_change: HashSet<Hash32> = [c1.addr_hash().unwrap(), c3.addr_hash().unwrap()]
            .into_iter()
            .collect();
        let addr0 = w_b.keys[0].addr_hash().unwrap();
        let recipient = [0x99u8; 32];
        let op = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        };
        let utxo = make_utxo(addr0, GRAINS_PER_SCRUPLE, 7);
        let tx = w_b
            .build_and_sign_tx_checked(
                &[(op, utxo)],
                ADDR_VERSION_SQISIGN_L1,
                recipient,
                40_000_000,
                100_000,
                |h| used_change.contains(h),
            )
            .expect("build_and_sign_tx_checked must skip used odd change indices");
        let change_out = tx
            .outputs
            .iter()
            .find(|o| o.addr_hash != recipient)
            .expect("change output");
        assert_eq!(change_out.addr_hash, c5_expected.addr_hash().unwrap());
        assert_eq!(w_b.next_change_index, 7);
        assert!(w_b.keys.iter().any(|k| k.index == Some(1) && k.is_change()));
        assert!(w_b.keys.iter().any(|k| k.index == Some(3) && k.is_change()));
        assert!(w_b.keys.iter().any(|k| k.index == Some(5) && k.is_change()));

        // Adversarial always-true predicate must stop at MAX_UNUSED_SKIP and roll back state.
        let recv_before = w_b.next_receive_index;
        let chg_before = w_b.next_change_index;
        let keys_before = w_b.keys.len();
        let cap_err = w_b
            .try_next_unused_address(|_| true)
            .expect_err("adversarial predicate must hit MAX_UNUSED_SKIP");
        assert!(cap_err.to_string().contains("MAX_UNUSED_SKIP"));
        assert_eq!(w_b.next_receive_index, recv_before);
        assert_eq!(w_b.keys.len(), keys_before);

        let cap_chg_err = w_b
            .try_next_unused_change_address(|_| true)
            .expect_err("adversarial change predicate must hit MAX_UNUSED_SKIP");
        assert!(cap_chg_err.to_string().contains("MAX_UNUSED_SKIP"));
        assert_eq!(w_b.next_change_index, chg_before);
        assert_eq!(w_b.keys.len(), keys_before);
    }

    #[test]
    fn legacy_hd_wallet_migration_sets_non_colliding_even_receive_and_odd_change_indices() {
        let (orig, _phrase) = Wallet::create_new();
        let k0 = orig.derive_key_at(0).unwrap();
        let k1 = orig.derive_key_at(1).unwrap();
        let k2 = orig.derive_key_at(2).unwrap();
        let path = temp_wallet_path("legacy_hd_migration");

        // Simulate an older wallet.json that had sequential indices [0, 1, 2] and `next_index = 3`,
        // without `next_receive_index` or `next_change_index` fields.
        let legacy_hd_json = serde_json::json!({
            "version": 1,
            "encrypted": false,
            "wallet": {
                "master_seed_hex": orig.master_seed_hex,
                "next_index": 3,
                "keys": [k0, k1, k2],
                "pending_spent": [],
                "tx_history": []
            }
        });
        fs::write(
            &path,
            serde_json::to_string_pretty(&legacy_hd_json).unwrap(),
        )
        .unwrap();

        let mut loaded = Wallet::load(&path, None).expect("load legacy HD wallet");
        assert_eq!(loaded.next_receive_index, 4); // smallest even > max_even(2) and >= 3
        assert_eq!(loaded.next_change_index, 3); // smallest odd > max_odd(1) and >= 3
        assert_eq!(loaded.next_index, 4);

        let next_recv = loaded.try_next_receive_address().unwrap();
        let next_chg = loaded.try_next_change_address().unwrap();
        assert_eq!(next_recv.index, Some(4));
        assert!(!next_recv.is_change());
        assert_eq!(next_chg.index, Some(3));
        assert!(next_chg.is_change());

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn byoe_dice_coins_hex_text_and_create_from_entropy_32() {
        // 1. Dice estimator & entropy generation.
        let (cnt, bits) = estimate_dice_entropy_bits("123456 \n\t 654321").unwrap();
        assert_eq!(cnt, 12);
        assert!((bits - 12.0 * 6.0_f64.log2()).abs() < 1e-9);
        assert!(estimate_dice_entropy_bits("123457").is_err());
        assert!(estimate_dice_entropy_bits("1230").is_err());

        let short_dice = "123456".repeat(16); // 96 rolls < 99
        assert!(entropy_from_dice_rolls(&short_dice, false).is_err());
        let mixed_dice_a = entropy_from_dice_rolls(&short_dice, true).unwrap();
        let mixed_dice_b = entropy_from_dice_rolls(&short_dice, true).unwrap();
        assert_ne!(mixed_dice_a, mixed_dice_b);

        let pure_dice_1 = "123456".repeat(16) + "123"; // 99 rolls
        let pure_dice_2 = "123 456\n".repeat(16) + "1 2 3"; // same digits with whitespace
        let d1 = entropy_from_dice_rolls(&pure_dice_1, false).unwrap();
        let d2 = entropy_from_dice_rolls(&pure_dice_2, false).unwrap();
        assert_eq!(d1, d2, "whitespace must not alter pure dice entropy");
        assert!(entropy_from_dice_rolls("   ", true).is_err());

        // 2. Coin flip estimator & entropy generation (H/h/1 == 1, T/t/0 == 0).
        let (fcnt, fbits) = estimate_coin_entropy_bits("H T h t 0 1 \n").unwrap();
        assert_eq!(fcnt, 6);
        assert!((fbits - 6.0).abs() < 1e-9);
        assert!(estimate_coin_entropy_bits("HTX").is_err());

        let short_coins = "HT".repeat(100); // 200 flips < 256
        assert!(entropy_from_coin_flips(&short_coins, false).is_err());
        assert!(entropy_from_coin_flips(&short_coins, true).is_ok());

        let pure_coins_ht = "Ht".repeat(128); // 256 flips
        let pure_coins_01 = "10 ".repeat(128);
        assert_eq!(
            entropy_from_coin_flips(&pure_coins_ht, false).unwrap(),
            entropy_from_coin_flips(&pure_coins_01, false).unwrap()
        );

        // 3. Hex entropy matches official BIP-39 24-word test vector when !mix_os_rng.
        let zero_hex = "00".repeat(32);
        let zero_ent = entropy_from_hex(&zero_hex, false).unwrap();
        assert_eq!(zero_ent, [0u8; 32]);
        let (w_zero, phrase_zero) = Wallet::create_from_entropy_32(zero_ent).unwrap();
        assert_eq!(
            phrase_zero,
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
        );
        assert_eq!(w_zero.keys.len(), 1);
        assert_eq!(w_zero.keys[0].index, Some(0));
        // Recovering from that phrase yields the exact same index-0 address.
        let recovered = Wallet::from_mnemonic(&phrase_zero, 1).unwrap();
        assert_eq!(recovered.keys[0].address, w_zero.keys[0].address);

        let mixed_hex = entropy_from_hex(&zero_hex, true).unwrap();
        assert_ne!(mixed_hex, [0u8; 32]);
        assert!(entropy_from_hex("deadbeef", false).is_err());
        assert!(entropy_from_hex(&"zz".repeat(32), false).is_err());

        // 4. Text entropy.
        assert!(entropy_from_text("", true).is_err());
        assert!(entropy_from_text("too-short", false).is_err());
        assert!(entropy_from_text("short-but-mixed", true).is_ok());
        let long_text = "correct horse battery staple quantum scruple entropy 2026!";
        let t1 = entropy_from_text(long_text, false).unwrap();
        let t2 = entropy_from_text(long_text, false).unwrap();
        assert_eq!(t1, t2);
        assert_ne!(t1, entropy_from_text(long_text, true).unwrap());
    }

    #[test]
    fn freeze_labels_persistence_and_coin_control_fee_rate_send_max() {
        let (mut wallet, _phrase) = Wallet::create_new();
        let k0 = wallet.keys[0].clone();
        let k2 = wallet.try_next_receive_address().unwrap();
        let addr0 = k0.addr_hash().unwrap();
        let addr2 = k2.addr_hash().unwrap();
        let recipient = [0xABu8; 32];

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
        let op3 = OutPoint {
            height: 3,
            tx_index: 0,
            out_index: 0,
        };
        let u1 = make_utxo(addr0, 100_000_000, 1);
        let u2 = make_utxo(addr0, 50_000_000, 2);
        let u3 = make_utxo(addr2, 20_000_000, 3);

        // 1. Freeze / unfreeze / labels + save/load roundtrip.
        assert!(wallet.freeze_outpoint(op1));
        assert!(wallet.is_frozen(&op1));
        assert!(!wallet.is_frozen(&op2));
        wallet.set_label(k0.address.clone(), "  Mining vault  ");
        wallet.set_label("1:0:0", "Cold coin");
        assert_eq!(wallet.get_label(&k0.address), Some("Mining vault"));
        assert_eq!(wallet.get_label("1:0:0"), Some("Cold coin"));

        let path = temp_wallet_path("freeze_labels");
        wallet.save(&path).unwrap();
        let mut loaded = Wallet::load(&path, None).unwrap();
        let _ = fs::remove_file(&path);
        assert!(loaded.is_frozen(&op1));
        assert_eq!(loaded.get_label(&k0.address), Some("Mining vault"));
        assert_eq!(loaded.remove_label("1:0:0").as_deref(), Some("Cold coin"));
        assert_eq!(loaded.get_label("1:0:0"), None);

        // 2. Automatic coin selection skips frozen op1 (1.0 XSL) and spends op2 (0.5 XSL).
        let spendable = vec![(op1, u1.clone()), (op2, u2.clone()), (op3, u3.clone())];
        let auto_tx = loaded
            .build_and_sign_tx(&spendable, recipient, 40_000_000, 1_000)
            .expect("auto selection must skip frozen op1 and use op2");
        assert_eq!(auto_tx.inputs, vec![op2]);

        // Requesting more than unfrozen funds (0.7 XSL) fails with a frozen-funds note.
        let err_frozen = loaded
            .build_and_sign_tx(&spendable, recipient, 80_000_000, 1_000)
            .unwrap_err();
        assert!(err_frozen.to_string().contains("frozen"));

        // Explicit coin control rejects frozen outpoint with clear message until unfrozen.
        let err_cc_frozen = loaded
            .preview_coin_control_tx(
                &[(op1, u1.clone())],
                ADDR_VERSION_SQISIGN_L1,
                recipient,
                Some(10_000_000),
                1,
                None,
            )
            .unwrap_err();
        assert!(err_cc_frozen.to_string().contains("frozen"));

        assert!(loaded.unfreeze_outpoint(&op1));
        assert!(!loaded.is_frozen(&op1));

        // 3. estimate_v1_tx_bytes accounts for deduplicated unique signing addresses!
        let est_1in_2out =
            estimate_v1_tx_bytes(&[(op1, u1.clone())], ADDR_VERSION_SQISIGN_L1, true);
        assert_eq!(est_1in_2out, 341);
        let est_2in_same_addr = estimate_v1_tx_bytes(
            &[(op1, u1.clone()), (op2, u2.clone())],
            ADDR_VERSION_SQISIGN_L1,
            true,
        );
        let est_2in_diff_addr = estimate_v1_tx_bytes(
            &[(op1, u1.clone()), (op3, u3.clone())],
            ADDR_VERSION_SQISIGN_L1,
            true,
        );
        assert_eq!(est_2in_same_addr, est_1in_2out + 3); // +3 B OutPoint, same 1 TxAuth
        assert_eq!(est_2in_diff_addr, est_2in_same_addr + MIN_TX_AUTH_BYTES); // +260 B second TxAuth

        // 4. Exact byte-rate 2-output coin control build (change >= 5,000 grains).
        let prev_2out = loaded
            .preview_coin_control_tx(
                &[(op1, u1.clone())],
                ADDR_VERSION_SQISIGN_L1,
                recipient,
                Some(40_000_000),
                2,
                None,
            )
            .unwrap();
        let (tx_2out, built_prev_2out) = loaded
            .build_and_sign_tx_coin_control(
                &[(op1, u1.clone())],
                ADDR_VERSION_SQISIGN_L1,
                recipient,
                Some(40_000_000),
                2,
                None,
                |_| false,
            )
            .unwrap();
        assert_eq!(prev_2out, built_prev_2out);
        assert_eq!(tx_2out.to_bytes().len(), built_prev_2out.exact_bytes);
        assert_eq!(built_prev_2out.output_count, 2);
        assert_eq!(
            built_prev_2out.fee,
            (built_prev_2out.exact_bytes as u64) * 2
        );
        assert_eq!(built_prev_2out.change_absorbed_as_fee, 0);
        assert_eq!(
            built_prev_2out.send_amount + built_prev_2out.change_amount + built_prev_2out.fee,
            100_000_000
        );

        // 5. Sub-dust change (< 5,000 grains) produces 1-output tx absorbing remainder into fee.
        let small_u = make_utxo(addr0, 100_000, 9);
        let small_op = OutPoint {
            height: 9,
            tx_index: 0,
            out_index: 0,
        };
        let (tx_absorb, prev_absorb) = loaded
            .build_and_sign_tx_coin_control(
                &[(small_op, small_u.clone())],
                ADDR_VERSION_SQISIGN_L1,
                recipient,
                Some(95_000),
                1,
                None,
                |_| false,
            )
            .unwrap();
        assert_eq!(tx_absorb.to_bytes().len(), prev_absorb.exact_bytes);
        assert_eq!(prev_absorb.output_count, 1);
        assert_eq!(prev_absorb.change_amount, 0);
        assert_eq!(prev_absorb.fee, 5_000);
        assert_eq!(
            prev_absorb.change_absorbed_as_fee,
            5_000 - prev_absorb.exact_bytes as u64
        );

        // 6. Send Max (amount == None) sweeps selected inputs into 1 output with zero change,
        // including exact varint boundary (16,686 grains near 16,384).
        let (tx_sweep, prev_sweep) = loaded
            .build_and_sign_tx_coin_control(
                &[(op1, u1.clone()), (op3, u3.clone())],
                ADDR_VERSION_SQISIGN_L1,
                recipient,
                None,
                3,
                None,
                |_| false,
            )
            .unwrap();
        assert_eq!(tx_sweep.to_bytes().len(), prev_sweep.exact_bytes);
        assert_eq!(prev_sweep.input_count, 2);
        assert_eq!(prev_sweep.output_count, 1);
        assert_eq!(prev_sweep.change_amount, 0);
        assert_eq!(prev_sweep.fee, (prev_sweep.exact_bytes as u64) * 3);
        assert_eq!(prev_sweep.send_amount + prev_sweep.fee, 120_000_000);

        let boundary_op = OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        };
        let boundary_u = make_utxo(addr0, 16_686, 11);
        let (tx_b, prev_b) = loaded
            .build_and_sign_tx_coin_control(
                &[(boundary_op, boundary_u)],
                ADDR_VERSION_SQISIGN_L1,
                recipient,
                None,
                1,
                None,
                |_| false,
            )
            .unwrap();
        assert_eq!(tx_b.to_bytes().len(), prev_b.exact_bytes);
        assert!(prev_b.fee >= prev_b.exact_bytes as u64 * MIN_RELAY_FEE_PER_BYTE);
        assert_eq!(prev_b.send_amount + prev_b.fee, 16_686);

        // 7. fee_rate = 0 is floored at MIN_RELAY_FEE_PER_BYTE = 1, and fee_override works.
        let prev_floor = loaded
            .preview_coin_control_tx(
                &[(op1, u1.clone())],
                ADDR_VERSION_SQISIGN_L1,
                recipient,
                None,
                0,
                Some(10),
            )
            .unwrap();
        assert_eq!(
            prev_floor.fee,
            prev_floor.exact_bytes as u64 * MIN_RELAY_FEE_PER_BYTE
        );

        let prev_ov = loaded
            .preview_coin_control_tx(
                &[(op1, u1.clone())],
                ADDR_VERSION_SQISIGN_L1,
                recipient,
                None,
                1,
                Some(50_000),
            )
            .unwrap();
        assert_eq!(prev_ov.fee, 50_000);
        assert_eq!(prev_ov.send_amount, 100_000_000 - 50_000);

        // 8. select_coins_for_fee_rate selects minimum UTXOs for target and sweeps all for None.
        let (picked, sel_prev) = loaded
            .select_coins_for_fee_rate(
                &spendable,
                ADDR_VERSION_SQISIGN_L1,
                recipient,
                Some(60_000_000),
                2,
                None,
            )
            .unwrap();
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].0, op1);
        assert_eq!(sel_prev.output_count, 2);

        let (sweep_picked, sweep_prev) = loaded
            .select_coins_for_fee_rate(
                &spendable,
                ADDR_VERSION_SQISIGN_L1,
                recipient,
                None,
                1,
                None,
            )
            .unwrap();
        assert_eq!(sweep_picked.len(), 3);
        assert_eq!(sweep_prev.output_count, 1);
        assert_eq!(sweep_prev.send_amount + sweep_prev.fee, 170_000_000);
    }

    #[test]
    fn recovery_mnemonic_roundtrips_encrypted_and_rejects_mismatch() {
        let dir = std::env::temp_dir().join(format!(
            "scruple_recovery_mnem_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();

        // 1. Newly created wallet stores recoverable 24-word mnemonic & encrypts it at rest.
        let (wallet, original_phrase) = Wallet::create_new();
        assert!(wallet.has_recovery_mnemonic());
        assert_eq!(
            wallet.recovery_mnemonic().unwrap().unwrap().as_str(),
            original_phrase
        );

        let enc_path = dir.join("enc.json");
        wallet.save_encrypted(&enc_path, "secret-pass").unwrap();
        let disk_raw = fs::read_to_string(&enc_path).unwrap();
        assert!(!disk_raw.contains(wallet.mnemonic_entropy_hex.as_ref().unwrap()));
        let loaded = Wallet::load(&enc_path, Some("secret-pass")).unwrap();
        assert_eq!(
            loaded.recovery_mnemonic().unwrap().unwrap().as_str(),
            original_phrase
        );

        // 2. Imported wallet also preserves recoverable mnemonic.
        let imported = Wallet::from_mnemonic(&original_phrase, 4).unwrap();
        assert_eq!(
            imported.recovery_mnemonic().unwrap().unwrap().as_str(),
            original_phrase
        );

        // 3. Legacy wallet without mnemonic_entropy_hex loads cleanly and returns Ok(None).
        let mut legacy = loaded.clone();
        legacy.mnemonic_entropy_hex = None;
        let legacy_path = dir.join("legacy.json");
        legacy.save(&legacy_path).unwrap();
        let loaded_legacy = Wallet::load(&legacy_path, None).unwrap();
        assert!(!loaded_legacy.has_recovery_mnemonic());
        assert!(loaded_legacy.recovery_mnemonic().unwrap().is_none());

        // 4. Tampered mnemonic_entropy_hex that doesn't match master_seed_hex is rejected.
        let (other_wallet, _) = Wallet::create_new();
        let mut tampered = loaded;
        tampered.mnemonic_entropy_hex = other_wallet.mnemonic_entropy_hex.clone();
        assert!(tampered.recovery_mnemonic().is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sec08_partial_tx_validate_bounds_and_load_file_cap() {
        let (w1, _) = Wallet::create_new();
        let (w2, _) = Wallet::create_new();
        let (w3, _) = Wallet::create_new();
        let (recip, _) = Wallet::create_new();
        let desc = MultisigDescriptor::from_hex(
            2,
            &[
                w1.keys[0].pubkey_hex.clone(),
                w2.keys[0].pubkey_hex.clone(),
                w3.keys[0].pubkey_hex.clone(),
            ],
        )
        .unwrap();
        let ms_hash = desc.addr_hash().unwrap();
        let op = OutPoint {
            height: 10,
            tx_index: 0,
            out_index: 0,
        };
        let utxo = Utxo {
            txid: [0x11u8; 32],
            output: Output::new_v2(ms_hash, 100_000_000),
            is_coinbase: false,
        };
        let recip_hash = recip.keys[0].addr_hash().unwrap();
        let base = PartialTx::propose(
            desc,
            &[(op, utxo)],
            ADDR_VERSION_SQISIGN_L1,
            recip_hash,
            40_000_000,
            10_000,
        )
        .unwrap();

        // 1. Oversized signatures array (> sum of required descriptor pubkeys = 3) is rejected.
        let mut oversized = base.clone();
        for i in 0..4u8 {
            oversized.signatures.push(PartialSig {
                addr_hash_hex: hex::encode(ms_hash),
                pubkey_hex: hex::encode([i; PK_LEN]),
                sig_hex: hex::encode([0xAAu8; SIG_LEN]),
            });
        }
        let err = oversized
            .validate()
            .expect_err("oversized signatures must fail validate");
        assert!(err.to_string().contains("exceeds maximum allowed"), "{err}");

        // 2. Duplicate (addr_hash_hex, pubkey_hex) entries (including case differences) are rejected.
        let mut dup = base.clone();
        assert_eq!(dup.sign_with_wallet(&w1).unwrap(), 1);
        let mut dup_entry = dup.signatures[0].clone();
        dup_entry.addr_hash_hex = dup_entry.addr_hash_hex.to_uppercase();
        dup_entry.pubkey_hex = format!("  {}  ", dup_entry.pubkey_hex.to_uppercase());
        dup.signatures.push(dup_entry);
        let dup_err = dup
            .validate()
            .expect_err("duplicate (addr_hash, pubkey) must fail validate");
        assert!(dup_err.to_string().contains("duplicate"), "{dup_err}");

        // 3. Single-pass `signature_progress_and_signers` returns exact progress and valid signer pubkeys.
        let mut signed = base.clone();
        assert_eq!(signed.sign_with_wallet(&w1).unwrap(), 1);
        let (prog, signers) = signed.signature_progress_and_signers().unwrap();
        assert_eq!(prog.len(), 1);
        assert_eq!(prog[0].1, 1);
        assert_eq!(prog[0].2, 2);
        assert_eq!(signers.len(), 1);
        assert!(signers.contains(&w1.keys[0].pubkey_hex));

        // 4. `PartialTx::load` rejects files exceeding MAX_PARTIAL_TX_FILE_BYTES (4 MiB).
        let dir = std::env::temp_dir().join(format!(
            "scruple_sec08_load_cap_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let big_path = dir.join("oversized.json");
        let big_bytes = vec![b' '; MAX_PARTIAL_TX_FILE_BYTES + 1];
        fs::write(&big_path, &big_bytes).unwrap();
        let load_err = PartialTx::load(&big_path).expect_err(">4 MiB PartialTx file must fail");
        assert!(
            load_err
                .to_string()
                .contains("exceeds maximum allowed size"),
            "{load_err}"
        );

        // 5. Signing and merging a PartialTx pre-filled with `required_signer_slots` (3) distinct
        //    valid-hex unrelated-signer entries prunes extraneous sigs cleanly so validate/finalize succeed.
        let mut bogus_filled = base.clone();
        for i in 0..3u8 {
            bogus_filled.signatures.push(PartialSig {
                addr_hash_hex: hex::encode([0xEEu8.wrapping_add(i); 32]),
                pubkey_hex: hex::encode([0x10u8.wrapping_add(i); PK_LEN]),
                sig_hex: hex::encode([0xAAu8; SIG_LEN]),
            });
        }
        bogus_filled
            .validate()
            .expect("3 distinct entries fit within 3 signer slots");
        assert_eq!(bogus_filled.sign_with_wallet(&w1).unwrap(), 1);
        bogus_filled
            .validate()
            .expect("sign_with_wallet must prune extraneous entries so validate succeeds");
        assert_eq!(bogus_filled.signatures.len(), 1);

        // Also verify merge_signatures prunes unrelated entries before pushing.
        let mut w2_signed = base;
        assert_eq!(w2_signed.sign_with_wallet(&w2).unwrap(), 1);
        let mut bogus_for_merge = bogus_filled.clone();
        for i in 0..2u8 {
            bogus_for_merge.signatures.push(PartialSig {
                addr_hash_hex: hex::encode([0xDDu8.wrapping_add(i); 32]),
                pubkey_hex: hex::encode([0x20u8.wrapping_add(i); PK_LEN]),
                sig_hex: hex::encode([0xBBu8; SIG_LEN]),
            });
        }
        assert_eq!(bogus_for_merge.signatures.len(), 3);
        assert_eq!(bogus_for_merge.merge_signatures(&w2_signed).unwrap(), 1);
        bogus_for_merge
            .validate()
            .expect("merge_signatures must prune extraneous entries so validate succeeds");
        assert_eq!(bogus_for_merge.signatures.len(), 2);
        let finalized = bogus_for_merge
            .finalize()
            .expect("finalization must succeed after pruning extraneous sigs");
        assert_eq!(finalized.auth.len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sec05_partial_tx_inspection_summary_bech32m_tags_and_high_fee_warning() {
        let (w1, _) = Wallet::create_new();
        let (w2, _) = Wallet::create_new();
        let (recip, _) = Wallet::create_new();
        let desc = MultisigDescriptor::from_hex(
            2,
            &[w1.keys[0].pubkey_hex.clone(), w2.keys[0].pubkey_hex.clone()],
        )
        .unwrap();
        let ms_hash = desc.addr_hash().unwrap();
        let recip_hash = recip.keys[0].addr_hash().unwrap();
        let op = OutPoint {
            height: 7,
            tx_index: 1,
            out_index: 0,
        };
        let utxo = Utxo {
            txid: [0x22u8; 32],
            output: Output::new_v2(ms_hash, 100_000_000),
            is_coinbase: false,
        };

        // Normal low fee: no high-fee warning, shows Bech32m addresses and [vault change] vs [external].
        let mut normal = PartialTx::propose(
            desc.clone(),
            &[(op, utxo.clone())],
            ADDR_VERSION_SQISIGN_L1,
            recip_hash,
            40_000_000,
            5_000,
        )
        .unwrap();
        normal.sign_with_wallet(&w1).unwrap();
        let trusted_vaults: HashSet<Hash32> = [ms_hash].into_iter().collect();
        let summary = normal
            .format_inspection_summary(Network::Testnet, Some(&trusted_vaults))
            .unwrap();
        let expected_recip =
            format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &recip_hash);
        let expected_vault =
            format_address_bech32m(Network::Testnet, ADDR_VERSION_MULTISIG_SQISIGN_L1, &ms_hash);
        assert!(summary.contains("testnet"), "{summary}");
        assert!(summary.contains(&hex::encode(normal.txid())), "{summary}");
        assert!(
            summary.contains(&hex::encode(normal.sighash().unwrap())),
            "{summary}"
        );
        assert!(summary.contains("7:1:0"), "{summary}");
        assert!(summary.contains(&expected_recip), "{summary}");
        assert!(summary.contains(&expected_vault), "{summary}");
        assert!(summary.contains("[external]"), "{summary}");
        assert!(summary.contains("[vault change]"), "{summary}");
        assert!(summary.contains("5000 grains"), "{summary}");
        assert!(summary.contains("gr/B"), "{summary}");
        assert!(summary.contains("1/2 signatures"), "{summary}");
        assert!(!summary.contains("HIGH FEE"), "{summary}");

        // Without trusted local vault hashes, no output is blindly tagged `[vault change]`.
        let untrusted_summary = normal
            .format_inspection_summary(Network::Testnet, None)
            .unwrap();
        assert!(
            !untrusted_summary.contains("[vault change]"),
            "must not classify untrusted descriptors as [vault change]: {untrusted_summary}"
        );

        // High fee > 0.01 XSL (2,000,000 grains on 40,000,000 spend = 5%, > 0.01 XSL) triggers warning.
        let high_abs = PartialTx::propose(
            desc.clone(),
            &[(op, utxo.clone())],
            ADDR_VERSION_SQISIGN_L1,
            recip_hash,
            40_000_000,
            2_000_000,
        )
        .unwrap();
        let abs_summary = high_abs
            .format_inspection_summary(Network::Mainnet, Some(&trusted_vaults))
            .unwrap();
        assert!(abs_summary.contains("HIGH FEE"), "{abs_summary}");

        // High fee > 5% of spend (100,000 grains fee on 1,000,000 grains spend = 10%, < 0.01 XSL) triggers warning.
        let high_pct = PartialTx::propose(
            desc,
            &[(op, utxo)],
            ADDR_VERSION_SQISIGN_L1,
            recip_hash,
            1_000_000,
            100_000,
        )
        .unwrap();
        let pct_summary = high_pct
            .format_inspection_summary(Network::Mainnet, Some(&trusted_vaults))
            .unwrap();
        assert!(pct_summary.contains("HIGH FEE"), "{pct_summary}");
        assert!(pct_summary.contains("10.00%"), "{pct_summary}");
    }

    #[test]
    fn clear_pending_spent_and_abandon_unconfirmed_txs_prevent_false_reconcile_confirmation() {
        let (mut wallet, _phrase) = Wallet::create_new();
        let addr0 = wallet.keys[0].addr_hash().unwrap();
        let recipient = [0xABu8; 32];

        let op1 = OutPoint {
            height: 10,
            tx_index: 1,
            out_index: 0,
        };
        let op2 = OutPoint {
            height: 10,
            tx_index: 1,
            out_index: 1,
        };
        let op3 = OutPoint {
            height: 10,
            tx_index: 1,
            out_index: 2,
        };
        let u1 = make_utxo(addr0, GRAINS_PER_SCRUPLE, 1);
        let u2 = make_utxo(addr0, GRAINS_PER_SCRUPLE, 2);
        let u3 = make_utxo(addr0, GRAINS_PER_SCRUPLE, 3);

        let mut utxo_map = HashMap::new();
        utxo_map.insert(op1, u1.clone());
        utxo_map.insert(op2, u2.clone());
        utxo_map.insert(op3, u3.clone());
        let spendable = vec![(op1, u1), (op2, u2), (op3, u3)];

        // Build & record 3 unconfirmed local txs spending op1, op2, op3.
        let tx1 = wallet
            .build_and_sign_tx(&spendable, recipient, 25_000_000, 10_000)
            .expect("build tx1");
        let tx1_id = hex::encode(tx1.txid());
        let op_tx1 = tx1.inputs[0];
        wallet.record_pending_tx(&tx1, recipient, 25_000_000, 10_000);

        let tx2 = wallet
            .build_and_sign_tx(&spendable, recipient, 25_000_000, 10_000)
            .expect("build tx2");
        let tx2_id = hex::encode(tx2.txid());
        let op_tx2 = tx2.inputs[0];
        wallet.record_pending_tx(&tx2, recipient, 25_000_000, 10_000);

        let tx3 = wallet
            .build_and_sign_tx(&spendable, recipient, 20_000_000, 10_000)
            .expect("build tx3");
        let tx3_id = hex::encode(tx3.txid());
        let op_tx3 = tx3.inputs[0];
        wallet.record_pending_tx(&tx3, recipient, 20_000_000, 10_000);

        // Add an already-confirmed tx and an already-replaced tx to verify neither is clobbered.
        let confirmed_id = "11".repeat(32);
        wallet.tx_history.push(TxHistoryEntry {
            txid_hex: confirmed_id.clone(),
            direction: TxDirection::Sent,
            recipient_address: format_address(ADDR_VERSION_SQISIGN_L1, &recipient),
            amount: 10_000_000,
            fee: 5_000,
            timestamp: 1_700_000_000,
            confirmed: true,
            spent_outpoints: vec![OutPoint {
                height: 5,
                tx_index: 0,
                out_index: 0,
            }],
        });
        let replaced_id = "22".repeat(32);
        wallet.tx_history.push(TxHistoryEntry {
            txid_hex: replaced_id.clone(),
            direction: TxDirection::Sent,
            recipient_address: format_address(ADDR_VERSION_SQISIGN_L1, &recipient),
            amount: 10_000_000,
            fee: 5_000,
            timestamp: 1_700_000_001,
            confirmed: false,
            spent_outpoints: vec![OutPoint {
                height: 6,
                tx_index: 0,
                out_index: 0,
            }],
        });
        wallet
            .tx_statuses
            .insert(replaced_id.clone(), "replaced:abcd".to_string());

        // Nonexistent txid is a no-op and preserves all pending locks.
        assert_eq!(wallet.abandon_unconfirmed_txs(&["ff".repeat(32)]), 0);
        assert_eq!(wallet.pending_spent.len(), 3);

        // Targeted abandonment of tx1 + tx2 + confirmed_id abandons ONLY tx1 & tx2.
        let count =
            wallet.abandon_unconfirmed_txs(&[tx1_id.clone(), tx2_id.clone(), confirmed_id.clone()]);
        assert_eq!(count, 2);
        assert_eq!(
            wallet.tx_statuses.get(&tx1_id).map(String::as_str),
            Some("abandoned")
        );
        assert_eq!(
            wallet.tx_statuses.get(&tx2_id).map(String::as_str),
            Some("abandoned")
        );
        assert!(!wallet.tx_statuses.contains_key(&confirmed_id));
        assert!(!wallet.pending_tx_raw.contains_key(&tx1_id));
        assert!(!wallet.pending_tx_raw.contains_key(&tx2_id));
        assert!(wallet.pending_tx_raw.contains_key(&tx3_id));
        assert!(!wallet.pending_spent.contains(&op_tx1));
        assert!(!wallet.pending_spent.contains(&op_tx2));
        assert!(
            wallet.pending_spent.contains(&op_tx3),
            "unrelated active pending tx3 input must remain locked"
        );

        // Simulate respending op_tx1 & op_tx2 elsewhere (they vanish from live UTXOs).
        // Neither reconcile_with_utxos_at_height nor reconcile_with_owned_outpoints_at_height
        // may falsely flip abandoned tx1 / tx2 to confirmed = true!
        utxo_map.remove(&op_tx1);
        utxo_map.remove(&op_tx2);
        let live_ops: HashSet<OutPoint> = utxo_map.keys().copied().collect();

        wallet.reconcile_with_utxos_at_height(&utxo_map, Some(20));
        for id in [&tx1_id, &tx2_id] {
            let e = wallet
                .tx_history
                .iter()
                .find(|e| &e.txid_hex == id)
                .unwrap();
            assert!(
                !e.confirmed,
                "reconcile_with_utxos must never confirm abandoned tx {id}"
            );
            assert_eq!(
                wallet.tx_statuses.get(id).map(String::as_str),
                Some("abandoned")
            );
        }

        wallet.reconcile_with_owned_outpoints_at_height(&live_ops, Some(20));
        for id in [&tx1_id, &tx2_id] {
            let e = wallet
                .tx_history
                .iter()
                .find(|e| &e.txid_hex == id)
                .unwrap();
            assert!(
                !e.confirmed,
                "reconcile_with_owned_outpoints must never confirm abandoned tx {id}"
            );
            assert_eq!(
                wallet.tx_statuses.get(id).map(String::as_str),
                Some("abandoned")
            );
        }
        assert!(wallet.pending_spent.contains(&op_tx3));

        // clear_pending_spent ONLY clears pending_spent UTXO locks — it must NOT mark
        // remaining active unconfirmed tx3 as "abandoned", and must preserve existing
        // statuses (replaced:*, abandoned) and confirmed entries.
        wallet.clear_pending_spent();
        assert!(wallet.pending_spent.is_empty());
        assert!(
            wallet.pending_tx_raw.contains_key(&tx3_id),
            "clear_pending_spent must preserve pending_tx_raw for reorg-safe reconciliation"
        );
        assert!(
            !wallet.tx_statuses.contains_key(&tx3_id),
            "clear_pending_spent must NOT mark unconfirmed history entries as abandoned"
        );
        assert_eq!(
            wallet.tx_statuses.get(&replaced_id).map(String::as_str),
            Some("replaced:abcd"),
            "existing replaced:* status must be preserved"
        );
        assert!(!wallet.tx_statuses.contains_key(&confirmed_id));

        // If tx3 actually confirms on-chain after clear_pending_spent (its input disappears
        // and its change output appears in UTXOs), tx3 reconciles cleanly to confirmed = true.
        utxo_map.remove(&op_tx3);
        let tx3_change = tx3
            .outputs
            .iter()
            .find(|o| o.addr_hash != recipient)
            .unwrap()
            .clone();
        utxo_map.insert(
            OutPoint {
                height: 25,
                tx_index: 1,
                out_index: 1,
            },
            Utxo {
                txid: tx3.txid(),
                output: tx3_change,
                is_coinbase: false,
            },
        );
        wallet.reconcile_with_utxos_at_height(&utxo_map, Some(25));
        let e3 = wallet
            .tx_history
            .iter()
            .find(|e| e.txid_hex == tx3_id)
            .unwrap();
        assert!(
            e3.confirmed,
            "unconfirmed tx3 cleared from pending_spent must reconcile to confirmed when mined"
        );
        assert!(!wallet.tx_statuses.contains_key(&tx3_id));
    }

    #[test]
    fn abandoned_tx_that_confirms_on_chain_is_promoted_back_to_confirmed() {
        let (mut wallet, _phrase) = Wallet::create_new();
        let addr0 = wallet.keys[0].addr_hash().unwrap();
        let recipient = [0xCDu8; 32];

        let op1 = OutPoint {
            height: 10,
            tx_index: 1,
            out_index: 0,
        };
        let op2 = OutPoint {
            height: 10,
            tx_index: 1,
            out_index: 1,
        };
        let op3 = OutPoint {
            height: 10,
            tx_index: 1,
            out_index: 2,
        };
        let u1 = make_utxo(addr0, GRAINS_PER_SCRUPLE, 1);
        let u2 = make_utxo(addr0, GRAINS_PER_SCRUPLE, 2);
        let u3 = make_utxo(addr0, GRAINS_PER_SCRUPLE, 3);

        let mut utxo_map = HashMap::new();
        utxo_map.insert(op1, u1.clone());
        utxo_map.insert(op2, u2.clone());
        utxo_map.insert(op3, u3.clone());
        let spendable = vec![(op1, u1), (op2, u2), (op3, u3)];

        let tx1 = wallet
            .build_and_sign_tx(&spendable, recipient, 25_000_000, 10_000)
            .expect("build tx1");
        let tx1_id = hex::encode(tx1.txid());
        let op_tx1 = tx1.inputs[0];
        wallet.record_pending_tx(&tx1, recipient, 25_000_000, 10_000);

        let tx2 = wallet
            .build_and_sign_tx(&spendable, recipient, 25_000_000, 10_000)
            .expect("build tx2");
        let tx2_id = hex::encode(tx2.txid());
        let op_tx2 = tx2.inputs[0];
        wallet.record_pending_tx(&tx2, recipient, 25_000_000, 10_000);

        let tx3 = wallet
            .build_and_sign_tx(&spendable, recipient, 25_000_000, 10_000)
            .expect("build tx3");
        let tx3_id = hex::encode(tx3.txid());
        let op_tx3 = tx3.inputs[0];
        wallet.record_pending_tx(&tx3, recipient, 25_000_000, 10_000);

        // Also test an abandoned entry with empty spent_outpoints.
        let legacy_txid = "aa".repeat(32);
        wallet.tx_history.push(TxHistoryEntry {
            txid_hex: legacy_txid.clone(),
            direction: TxDirection::Sent,
            recipient_address: format_address(ADDR_VERSION_SQISIGN_L1, &recipient),
            amount: 5_000_000,
            fee: 5_000,
            timestamp: 1_700_000_002,
            confirmed: false,
            spent_outpoints: Vec::new(),
        });

        assert_eq!(
            wallet.abandon_unconfirmed_txs(&[
                tx1_id.clone(),
                tx2_id.clone(),
                tx3_id.clone(),
                legacy_txid.clone(),
            ]),
            4
        );
        for id in [&tx1_id, &tx2_id, &tx3_id, &legacy_txid] {
            assert_eq!(
                wallet.tx_statuses.get(id).map(String::as_str),
                Some("abandoned")
            );
        }

        // Case 1: tx1 confirms on-chain and produces a change output in `utxos` (no txindex probe).
        utxo_map.remove(&op_tx1);
        let tx1_change = tx1
            .outputs
            .iter()
            .find(|o| o.addr_hash != recipient)
            .unwrap()
            .clone();
        utxo_map.insert(
            OutPoint {
                height: 20,
                tx_index: 1,
                out_index: 1,
            },
            Utxo {
                txid: tx1.txid(),
                output: tx1_change,
                is_coinbase: false,
            },
        );
        wallet.reconcile_with_utxos_at_height(&utxo_map, Some(20));
        let e1 = wallet
            .tx_history
            .iter()
            .find(|e| e.txid_hex == tx1_id)
            .unwrap();
        assert!(
            e1.confirmed,
            "abandoned tx1 whose output appears in utxos must be promoted to confirmed"
        );
        assert!(
            !wallet.tx_statuses.contains_key(&tx1_id),
            "abandoned status must be cleared once tx1 confirms"
        );

        // Case 2: tx2 & legacy_txid confirm on-chain with NO wallet outputs in `utxos`
        // (e.g. sweep tx or spent change), detected via `is_tx_confirmed == Some(true)`.
        utxo_map.remove(&op_tx2);
        wallet.reconcile_with_utxos_and_check_at_height(&utxo_map, Some(21), |id| {
            Some(id == tx2_id || id == legacy_txid)
        });
        for id in [&tx2_id, &legacy_txid] {
            let e = wallet
                .tx_history
                .iter()
                .find(|e| &e.txid_hex == id)
                .unwrap();
            assert!(
                e.confirmed,
                "abandoned tx {id} confirmed by node probe must be promoted to confirmed"
            );
            assert!(
                !wallet.tx_statuses.contains_key(id),
                "abandoned status must be cleared for confirmed tx {id}"
            );
        }

        // Case 3: tx3 confirms via `reconcile_with_owned_outpoints_and_check_at_height`.
        utxo_map.remove(&op_tx3);
        let live_ops: HashSet<OutPoint> = utxo_map.keys().copied().collect();
        wallet.reconcile_with_owned_outpoints_and_check_at_height(&live_ops, Some(22), |id| {
            Some(id == tx3_id)
        });
        let e3 = wallet
            .tx_history
            .iter()
            .find(|e| e.txid_hex == tx3_id)
            .unwrap();
        assert!(
            e3.confirmed,
            "abandoned tx3 confirmed by owned-outpoints probe must be promoted to confirmed"
        );
        assert!(!wallet.tx_statuses.contains_key(&tx3_id));
    }

    #[test]
    fn partial_tx_rejects_unreferenced_descriptors_and_never_spoofs_vault_change() {
        let (w1, _) = Wallet::create_new();
        let (w2, _) = Wallet::create_new();
        let (attacker, _) = Wallet::create_new();

        let vault_desc = MultisigDescriptor::new(
            2,
            vec![
                w1.keys[0].pubkey_bytes().unwrap(),
                w2.keys[0].pubkey_bytes().unwrap(),
            ],
        )
        .unwrap();
        let vault_hash = vault_desc.addr_hash().unwrap();

        let attacker_desc =
            MultisigDescriptor::new(1, vec![attacker.keys[0].pubkey_bytes().unwrap()]).unwrap();
        let attacker_hash = attacker_desc.addr_hash().unwrap();

        let vault_op = OutPoint {
            height: 10,
            tx_index: 0,
            out_index: 0,
        };
        let vault_utxo = Utxo {
            txid: [0x11u8; 32],
            output: Output::new_v2(vault_hash, 100_000_000),
            is_coinbase: false,
        };

        // 1. Extra unreferenced multisig descriptor MUST be rejected by `validate_and_measure`.
        let mut unref_ptx = PartialTx::propose(
            vault_desc.clone(),
            &[(vault_op, vault_utxo.clone())],
            ADDR_VERSION_MULTISIG_SQISIGN_L1,
            attacker_hash,
            90_000_000,
            10_000,
        )
        .unwrap();
        unref_ptx.multisig_descriptors.push(attacker_desc.clone());
        let err = unref_ptx
            .validate_and_measure()
            .expect_err("unreferenced multisig descriptor must be rejected");
        assert!(
            err.to_string().contains("unreferenced multisig descriptor"),
            "unexpected error: {err}"
        );

        // 2. Even if an attacker attaches a referenced dust input from their 1-of-1 `xsl2:`
        //    address, `format_inspection_summary` MUST classify vault change strictly from
        //    caller-supplied trusted local vault hashes (never tagging attacker's output as
        //    `[vault change]`).
        let dust_op = OutPoint {
            height: 11,
            tx_index: 0,
            out_index: 0,
        };
        let dust_utxo = Utxo {
            txid: [0x22u8; 32],
            output: Output::new_v2(attacker_hash, DUST_FLOOR),
            is_coinbase: false,
        };
        let mut attack_outputs = vec![
            Output::new_v2(attacker_hash, 99_990_000),
            Output::new_v1(w1.keys[0].addr_hash().unwrap(), DUST_FLOOR),
        ];
        attack_outputs.sort_by_key(|o| (o.addr_version, o.addr_hash, o.amount));
        let dust_attack_ptx = PartialTx {
            spent_inputs: vec![
                PartialInput {
                    outpoint: vault_op,
                    utxo: vault_utxo,
                },
                PartialInput {
                    outpoint: dust_op,
                    utxo: dust_utxo,
                },
            ],
            outputs: attack_outputs,
            multisig_descriptors: vec![vault_desc, attacker_desc],
            signatures: Vec::new(),
        };
        dust_attack_ptx.validate_and_measure().unwrap();

        let trusted_local: HashSet<Hash32> = [vault_hash].into_iter().collect();
        let summary = dust_attack_ptx
            .format_inspection_summary(Network::Mainnet, Some(&trusted_local))
            .unwrap();
        let attacker_addr = format_address_bech32m(
            Network::Mainnet,
            ADDR_VERSION_MULTISIG_SQISIGN_L1,
            &attacker_hash,
        );
        assert!(
            summary.contains(&format!(
                "{attacker_addr}  ℈0.99990000 XSL (99990000 grains)  [external]"
            )),
            "attacker output must be tagged [external], got:\n{summary}"
        );
        assert!(
            !summary.contains("[vault change]"),
            "attacker output must never be tagged [vault change], got:\n{summary}"
        );
    }

    #[test]
    fn wallet_load_rejects_excessive_argon2_costs_and_oversized_files() {
        let path = temp_wallet_path("argon2_bounds");
        let (wallet, _phrase) = Wallet::create_new();
        wallet
            .save_encrypted(&path, "strong-passphrase")
            .expect("save encrypted");
        let disk_text = fs::read_to_string(&path).unwrap();

        for (field, bad_val) in [
            ("kdf_m_cost", MAX_ARGON2_M_COST + 1),
            ("kdf_t_cost", MAX_ARGON2_T_COST + 1),
            ("kdf_p_cost", MAX_ARGON2_P_COST + 1),
        ] {
            let mut val: serde_json::Value = serde_json::from_str(&disk_text).unwrap();
            val[field] = serde_json::json!(bad_val);
            fs::write(&path, serde_json::to_string_pretty(&val).unwrap()).unwrap();
            assert!(
                matches!(
                    Wallet::load(&path, Some("strong-passphrase")),
                    Err(WalletError::DecryptionFailed)
                ),
                "Wallet::load must reject {field}={bad_val}"
            );
            assert!(
                matches!(
                    Wallet::load_encrypted(&path, "strong-passphrase"),
                    Err(WalletError::DecryptionFailed)
                ),
                "Wallet::load_encrypted must reject {field}={bad_val}"
            );
        }

        // Bounded file read helper rejects files exceeding the byte cap without unbounded allocation.
        let small_path = temp_wallet_path("bounded_small");
        fs::write(&small_path, vec![b'a'; 129]).unwrap();
        let err = read_bounded_utf8_zeroizing(&small_path, 128, "wallet")
            .expect_err("129-byte file must exceed 128-byte cap");
        assert!(err.to_string().contains("exceeds maximum allowed size"));

        // Sparse oversized wallet file (> MAX_WALLET_FILE_BYTES) is rejected by all entry points.
        let big_path = temp_wallet_path("oversized_wallet");
        {
            let f = File::create(&big_path).unwrap();
            f.set_len(MAX_WALLET_FILE_BYTES + 1).unwrap();
        }
        assert!(Wallet::is_encrypted_file(&big_path)
            .unwrap_err()
            .to_string()
            .contains("exceeds maximum allowed size"));
        assert!(Wallet::load(&big_path, None)
            .unwrap_err()
            .to_string()
            .contains("exceeds maximum allowed size"));
        assert!(Wallet::load_encrypted(&big_path, "pass")
            .unwrap_err()
            .to_string()
            .contains("exceeds maximum allowed size"));

        // Single-pass load rejects arbitrary empty JSON objects without `keys` or `encrypted`.
        fs::write(&path, "{}").unwrap();
        assert!(Wallet::load(&path, None).is_err());

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&small_path);
        let _ = fs::remove_file(&big_path);
    }

    #[test]
    fn wallet_and_vault_enforce_key_count_and_size_caps_before_sqisign() {
        // 1. Excessive wallet key count is rejected before any SQIsign key check.
        let mut huge = Wallet::default();
        huge.keys = (0..=MAX_WALLET_KEYS)
            .map(|_| KeyRecord {
                index: None,
                address: String::new(),
                addr_hash_hex: String::new(),
                pubkey_hex: String::new(),
                secret_key_hex: String::new(),
            })
            .collect();
        let err = huge
            .validate_and_normalize()
            .expect_err("wallet exceeding MAX_WALLET_KEYS must be rejected");
        assert!(
            err.to_string().contains("exceeds safety limit"),
            "unexpected error: {err}"
        );

        // 2. Oversized vault backup file is rejected before JSON parsing or SQIsign curve checks.
        let big_vault_path = temp_wallet_path("oversized_vault");
        {
            let f = File::create(&big_vault_path).unwrap();
            f.set_len(MAX_VAULT_BACKUP_FILE_BYTES + 1).unwrap();
        }
        let err = VaultBackupConfig::load(&big_vault_path, Network::Mainnet)
            .expect_err("oversized vault backup must be rejected");
        assert!(err.to_string().contains("exceeds maximum allowed size"));
        let _ = fs::remove_file(&big_vault_path);

        // 3. Oversized base64url pool string is rejected before decoding.
        let max_raw_bytes = (MAX_VAULT_POOL_SIZE as usize) * PK_LEN;
        let max_b64_len = max_raw_bytes.div_ceil(3) * 4;
        let too_big_b64 = "A".repeat(max_b64_len + 4);
        let err = unpack_pubkey_pool_b64(&too_big_b64)
            .expect_err("oversized pubkey_pool_b64 must be rejected");
        assert!(err.to_string().contains("exceeds max"));

        // 4. MultisigVault::new_with_pools rejects invalid threshold / duplicate pubkeys before
        //    calling SQIsign `validate_public_key_curve` (even with garbage non-curve pubkey bytes).
        let garbage_pk = [0xFFu8; PK_LEN];
        let err = MultisigVault::new_with_pools(
            "bad".into(),
            0,
            0,
            vec![("c1".into(), CosignerRole::Desktop, vec![garbage_pk], None)],
            0,
        )
        .expect_err("threshold=0 must fail structural check first");
        assert!(
            err.to_string().contains("threshold"),
            "expected threshold error before curve check, got: {err}"
        );

        let err = MultisigVault::new_with_pools(
            "dup".into(),
            2,
            0,
            vec![
                ("c1".into(), CosignerRole::Desktop, vec![garbage_pk], None),
                ("c2".into(), CosignerRole::Phone, vec![garbage_pk], None),
            ],
            0,
        )
        .expect_err("duplicate pubkeys must fail before curve check");
        assert!(
            err.to_string().to_ascii_lowercase().contains("duplicate")
                || err.to_string().to_ascii_lowercase().contains("distinct"),
            "expected duplicate-key error before curve check, got: {err}"
        );

        // 5. Aggregate vault pubkey cap (MAX_VAULT_TOTAL_PUBKEYS = 36_000) is enforced in
        //    MultisigVault::new_with_pools, MultisigVault::validate, and
        //    VaultBackupConfig::into_validated_vault BEFORE any SQIsign curve validation.
        let mut pks_a = vec![[0x11u8; PK_LEN]; 10_000];
        let mut pks_b = vec![[0x22u8; PK_LEN]; 10_000];
        let mut pks_c = vec![[0x33u8; PK_LEN]; 10_000];
        let mut pks_d = vec![[0x44u8; PK_LEN]; 10_000];
        pks_a[0][0] = 0x01;
        pks_b[0][0] = 0x02;
        pks_c[0][0] = 0x03;
        pks_d[0][0] = 0x04;

        let err = MultisigVault::new_with_pools(
            "too-many".into(),
            3,
            0,
            vec![
                ("c1".into(), CosignerRole::Desktop, pks_a.clone(), None),
                ("c2".into(), CosignerRole::Phone, pks_b.clone(), None),
                ("c3".into(), CosignerRole::Phone, pks_c.clone(), None),
                (
                    "c4".into(),
                    CosignerRole::OfflineBackup,
                    pks_d.clone(),
                    None,
                ),
            ],
            0,
        )
        .expect_err("40,000 aggregate pubkeys must exceed MAX_VAULT_TOTAL_PUBKEYS");
        assert!(
            err.to_string()
                .contains(&format!("{MAX_VAULT_TOTAL_PUBKEYS}")),
            "unexpected error: {err}"
        );

        let overcap_vault = MultisigVault {
            id: "00".repeat(32),
            name: "overcap".into(),
            threshold: 3,
            cosigners: [
                ("c1", CosignerRole::Desktop, &pks_a),
                ("c2", CosignerRole::Phone, &pks_b),
                ("c3", CosignerRole::Phone, &pks_c),
                ("c4", CosignerRole::OfflineBackup, &pks_d),
            ]
            .into_iter()
            .map(|(label, role, pool)| MultisigCosigner {
                label: label.into(),
                role,
                pubkey_hex: hex::encode(pool[0]),
                pubkey_pool_b64: Some(pack_pubkey_pool_b64(pool)),
                backup_reserve_b64: None,
            })
            .collect(),
            created_at: 0,
            account: 0,
            next_receive_index: 0,
            next_change_index: 1,
        };
        let err_val = overcap_vault
            .validate()
            .expect_err("MultisigVault::validate must reject > MAX_VAULT_TOTAL_PUBKEYS");
        assert!(
            err_val
                .to_string()
                .contains(&format!("{MAX_VAULT_TOTAL_PUBKEYS}")),
            "unexpected validate error: {err_val}"
        );
        let overcap_cfg = VaultBackupConfig {
            format: VAULT_BACKUP_FORMAT_V1.into(),
            network: "mainnet".into(),
            vault: overcap_vault,
            security_code: "0000-0000".into(),
            checksum_hex: "00".repeat(32),
        };
        let err_cfg = overcap_cfg
            .into_validated_vault(Network::Mainnet)
            .expect_err(
                "VaultBackupConfig::into_validated_vault must reject > MAX_VAULT_TOTAL_PUBKEYS",
            );
        assert!(
            err_cfg
                .to_string()
                .contains(&format!("{MAX_VAULT_TOTAL_PUBKEYS}")),
            "unexpected backup config error: {err_cfg}"
        );
    }

    #[test]
    fn wallet_file_lock_canonicalizes_aliases_and_atomic_write_preserves_symlinks() {
        let mut r = [0u8; 8];
        OsRng.fill_bytes(&mut r);
        let base_dir = std::env::temp_dir().join(format!(
            "scruple_l1_lock_test_{}_{}",
            std::process::id(),
            hex::encode(r)
        ));
        let real_dir = base_dir.join("real");
        let sub_dir = real_dir.join("sub");
        fs::create_dir_all(&sub_dir).unwrap();

        // Dot / dot-dot alias on a non-existent wallet file must derive the exact same lock path.
        let canonical_wallet = real_dir.join("wallet.json");
        let dot_alias = real_dir.join(".").join("wallet.json");
        let dotdot_alias = sub_dir.join("..").join("wallet.json");
        let lock_expected = WalletFileLock::lock_path_for(&canonical_wallet);
        assert_eq!(WalletFileLock::lock_path_for(&dot_alias), lock_expected);
        assert_eq!(WalletFileLock::lock_path_for(&dotdot_alias), lock_expected);

        let lock1 = WalletFileLock::acquire(&canonical_wallet).expect("acquire lock1");
        assert!(matches!(
            WalletFileLock::acquire(&dotdot_alias),
            Err(WalletError::WalletLocked(_))
        ));
        drop(lock1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};

            // 1. Dangling symlink to non-existent wallet file derives the exact same lock path.
            let link_path = base_dir.join("wallet_symlink.json");
            symlink(&canonical_wallet, &link_path).unwrap();
            assert_eq!(WalletFileLock::lock_path_for(&link_path), lock_expected);

            // 2. Save through the symlink: symlink MUST remain a symlink and update the real target.
            let (wallet, _phrase) = Wallet::create_new();
            wallet.save(&link_path).expect("save via symlink");
            assert!(
                fs::symlink_metadata(&link_path)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "write_file_atomic_0600 must preserve symlink rather than clobbering it"
            );
            assert!(canonical_wallet.exists());
            let mode = fs::metadata(&canonical_wallet)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);

            // 3. Lock acquired via real path MUST block lock acquisition via symlink (and vice versa).
            let lock_real = WalletFileLock::acquire(&canonical_wallet).expect("lock real");
            assert!(matches!(
                WalletFileLock::acquire(&link_path),
                Err(WalletError::WalletLocked(_))
            ));
            drop(lock_real);

            let lock_sym = WalletFileLock::acquire(&link_path).expect("lock symlink");
            assert!(matches!(
                WalletFileLock::acquire(&canonical_wallet),
                Err(WalletError::WalletLocked(_))
            ));
            drop(lock_sym);

            // 4. Re-saving through the symlink updates the target atomically while preserving symlink.
            let (wallet2, _) = Wallet::create_new();
            wallet2.save(&link_path).expect("resave via symlink");
            assert!(fs::symlink_metadata(&link_path)
                .unwrap()
                .file_type()
                .is_symlink());
            let loaded = Wallet::load(&canonical_wallet, None).expect("load target");
            assert_eq!(loaded.keys[0].address, wallet2.keys[0].address);
        }

        let _ = fs::remove_dir_all(&base_dir);
    }

    #[test]
    fn rekey_journal_recovers_preparing_and_committing_crashes() {
        let mut r = [0u8; 8];
        OsRng.fill_bytes(&mut r);
        let dir = std::env::temp_dir().join(format!(
            "scruple_rekey_journal_test_{}_{}",
            std::process::id(),
            hex::encode(r)
        ));
        fs::create_dir_all(&dir).unwrap();
        let wallet_path = dir.join("wallet.json");
        let (wallet, _phrase) = Wallet::create_new();
        wallet.save(&wallet_path).unwrap();

        // 1. Crash during Preparing: recovery cleans pre-recorded staging dirs (even with partial
        //    nested files) + staged files + journal, leaving live wallet untouched and zero orphans.
        let staged_dir = dir.join(".rekey-stage.crashed");
        fs::create_dir_all(&staged_dir).unwrap();
        fs::write(staged_dir.join("partial.tmp"), b"partial").unwrap();
        let staged_prep = dir.join(".wallet.json.rekey-prep");
        wallet.save_encrypted(&staged_prep, "new-pass").unwrap();
        let prep_journal = RekeyJournal {
            version: REKEY_JOURNAL_VERSION,
            phase: RekeyJournalPhase::Preparing,
            entries: vec![RekeyJournalEntry {
                staged_path: staged_prep.clone(),
                target_path: wallet_path.clone(),
                blake3_hex: String::new(),
            }],
            staging_dirs: vec![staged_dir.clone()],
        };
        let journal_path = wallet_rekey_journal_path(&wallet_path);
        write_rekey_journal(&journal_path, &prep_journal).unwrap();
        assert!(has_pending_wallet_rekey(&wallet_path));

        assert_eq!(
            recover_pending_wallet_rekey(&wallet_path).unwrap(),
            RekeyRecoveryStatus::CleanedStaleStaging
        );
        assert!(!has_pending_wallet_rekey(&wallet_path));
        assert!(!staged_prep.exists());
        assert!(!staged_dir.exists());
        assert!(!Wallet::is_encrypted_file(&wallet_path).unwrap());

        // 2. Crash during Committing: WalletFileLock::acquire automatically rolls forward staged file.
        let staged_commit = dir.join(".wallet.json.rekey-commit");
        wallet
            .save_encrypted(&staged_commit, "post-crash-pass")
            .unwrap();
        let commit_hash = blake3_file_hex(&staged_commit).unwrap();
        let commit_journal = RekeyJournal {
            version: REKEY_JOURNAL_VERSION,
            phase: RekeyJournalPhase::Committing,
            entries: vec![RekeyJournalEntry {
                staged_path: staged_commit.clone(),
                target_path: wallet_path.clone(),
                blake3_hex: commit_hash.clone(),
            }],
            staging_dirs: Vec::new(),
        };
        write_rekey_journal(&journal_path, &commit_journal).unwrap();
        assert!(has_pending_wallet_rekey(&wallet_path));

        let lock = WalletFileLock::acquire(&wallet_path).expect("acquire rolls forward journal");
        drop(lock);
        assert!(!has_pending_wallet_rekey(&wallet_path));
        assert!(!staged_commit.exists());
        assert!(Wallet::is_encrypted_file(&wallet_path).unwrap());
        let loaded = Wallet::load(&wallet_path, Some("post-crash-pass")).unwrap();
        assert_eq!(loaded.keys[0].address, wallet.keys[0].address);

        // 3. Tampered staged file in Committing journal MUST fail cleanly without deleting journal.
        let bad_staged = dir.join(".wallet.json.rekey-bad");
        fs::write(&bad_staged, b"corrupted").unwrap();
        let bad_journal = RekeyJournal {
            version: REKEY_JOURNAL_VERSION,
            phase: RekeyJournalPhase::Committing,
            entries: vec![RekeyJournalEntry {
                staged_path: bad_staged.clone(),
                target_path: wallet_path.clone(),
                blake3_hex: commit_hash,
            }],
            staging_dirs: Vec::new(),
        };
        write_rekey_journal(&journal_path, &bad_journal).unwrap();
        assert!(recover_pending_wallet_rekey(&wallet_path).is_err());
        assert!(has_pending_wallet_rekey(&wallet_path));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sip0003_wallet_subseed_derivation_import_persistence_and_guards() {
        use crate::crypto::{decode_sub_seed_token, derive_child_seed, CryptoError};

        // 1. Primary mnemonic-backed wallet using SIP-0003 §3.6 Vector B mnemonic.
        let phrase_b = "abandon abandon abandon abandon abandon abandon abandon abandon \
                        abandon abandon abandon abandon abandon abandon abandon abandon \
                        abandon abandon abandon abandon abandon abandon abandon art";
        let primary = Wallet::from_mnemonic(phrase_b, 1).expect("primary wallet");
        assert!(!primary.is_sub_seed());
        assert_eq!(primary.subseed_index(), None);
        assert!(primary.has_recovery_mnemonic());

        // Index 0 MUST be hard-rejected with InvalidSubSeedIndex(0).
        assert!(matches!(
            primary.derive_sub_seed_token(0),
            Err(WalletError::Crypto(CryptoError::InvalidSubSeedIndex(0)))
        ));

        // Index 1 MUST match SIP-0003 §3.6 Vector B bit-for-bit.
        let tok1 = primary.derive_sub_seed_token(1).expect("derive slot 1");
        assert_eq!(
            tok1.as_str(),
            "xslsubAAQEAAADdpX_NsIenK_CIWQ_HLRGyCgtodNE-VFvfCY84YGHNXLWcRfBX9mbMQwZggJTZOcRZyI6kpfeihbg7KWuUha0QA87XVQ"
        );
        let tok2 = primary.derive_sub_seed_token(2).expect("derive slot 2");
        assert_ne!(tok1.as_str(), tok2.as_str());

        // 2. Import sub-seed wallet via Wallet::from_sub_seed.
        let mut sub1 = Wallet::from_sub_seed(&tok1, 1).expect("import sub-seed slot 1");
        assert!(sub1.is_hd());
        assert!(sub1.is_sub_seed());
        assert_eq!(sub1.subseed_index(), Some(1));
        assert!(!sub1.has_recovery_mnemonic());
        assert!(sub1.mnemonic_entropy_hex.is_none());
        assert!(sub1.recovery_mnemonic().unwrap().is_none());
        assert_eq!(
            sub1.sub_seed_token()
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some(tok1.as_str())
        );
        assert!(primary.sub_seed_token().unwrap().is_none());
        assert_eq!(sub1.keys.len(), 1);
        assert_eq!(sub1.keys[0].index, Some(0));

        // eCash seed fingerprints MUST work for both primary and sub-seed wallets, match
        // `BLAKE3("scruple-ecash-seed-fp-v1" || seed)[..6]`, remain distinct across slots,
        // and return `None` for legacy non-HD wallets.
        let fp_primary = primary.ecash_seed_fingerprint_12hex().unwrap().unwrap();
        let fp_sub1 = sub1.ecash_seed_fingerprint_12hex().unwrap().unwrap();
        assert_eq!(fp_primary.len(), 12);
        assert_eq!(fp_sub1.len(), 12);
        assert_ne!(fp_primary, fp_sub1);
        assert!(Wallet::default()
            .ecash_seed_fingerprint_12hex()
            .unwrap()
            .is_none());

        // Sub-wallet's L1 keys MUST be disjoint from primary wallet and match derive_child_seed(sub_seed, 0).
        assert_ne!(sub1.keys[0].address, primary.keys[0].address);
        let dec1 = decode_sub_seed_token(&tok1).unwrap();
        let (expected_pk0, _) = generate_keypair_from_seed(derive_child_seed(&dec1.sub_seed, 0));
        assert_eq!(sub1.keys[0].pubkey_hex, hex::encode(expected_pk0));

        // Sibling sub-wallet at slot 2 MUST also be completely disjoint.
        let sub2 = Wallet::from_sub_seed(&tok2, 1).expect("import sub-seed slot 2");
        assert_ne!(sub1.keys[0].address, sub2.keys[0].address);
        assert_eq!(sub2.subseed_index(), Some(2));
        let fp_sub2 = sub2.ecash_seed_fingerprint_12hex().unwrap().unwrap();
        assert_ne!(fp_sub1, fp_sub2);
        assert_ne!(fp_primary, fp_sub2);

        // Sub-wallet MUST derive receive (even) and change (odd) keys deterministically from sub_seed.
        let recv2 = sub1.try_next_receive_address().unwrap();
        assert_eq!(recv2.index, Some(2));
        let chg1 = sub1.try_next_change_address().unwrap();
        assert_eq!(chg1.index, Some(1));
        assert!(chg1.is_change());

        // 3. Sub-seed wallet MUST refuse deriving nested sub-seeds (for both index 0 and >= 1).
        assert!(sub1.derive_sub_seed_token(1).is_err());
        assert!(sub1.derive_sub_seed_token(0).is_err());

        // Legacy non-HD and mnemonic-less wallets MUST also refuse deriving sub-seeds.
        let legacy_non_hd = Wallet::default();
        assert!(legacy_non_hd.derive_sub_seed_token(1).is_err());
        let mut mnemonic_less_hd = primary.clone();
        mnemonic_less_hd.mnemonic_entropy_hex = None;
        assert!(mnemonic_less_hd.derive_sub_seed_token(1).is_err());

        // 4. Debug output MUST redact sub_seed (stored in master_seed_hex) while showing subseed_index.
        let sub_dbg = format!("{sub1:?}");
        assert!(sub_dbg.contains("subseed_index: Some(1)"));
        assert!(sub_dbg.contains("[REDACTED]"));
        let sub_seed_hex = sub1.master_seed_hex.as_ref().unwrap();
        assert!(!sub_dbg.contains(&sub_seed_hex[..16]));

        // 5. Persistence roundtrip (plaintext & encrypted) preserves subseed_index, never stores
        //    mnemonic_entropy_hex, and validates cleanly on load.
        let mut r = [0u8; 8];
        OsRng.fill_bytes(&mut r);
        let dir = std::env::temp_dir().join(format!(
            "scruple_sip0003_wallet_{}_{}",
            std::process::id(),
            hex::encode(r)
        ));
        fs::create_dir_all(&dir).unwrap();
        let plain_path = dir.join("sub_plain.json");
        let enc_path = dir.join("sub_enc.json");
        let primary_path = dir.join("primary.json");

        sub1.save(&plain_path).unwrap();
        let plain_json = fs::read_to_string(&plain_path).unwrap();
        assert!(plain_json.contains("\"subseed_index\": 1"));
        assert!(!plain_json.contains("mnemonic_entropy_hex"));
        let loaded_plain = Wallet::load(&plain_path, None).unwrap();
        assert_eq!(loaded_plain.subseed_index(), Some(1));
        assert!(loaded_plain.is_sub_seed());
        assert!(loaded_plain.mnemonic_entropy_hex.is_none());
        assert_eq!(loaded_plain.keys.len(), sub1.keys.len());
        assert_eq!(loaded_plain.keys[0].address, sub1.keys[0].address);

        sub1.save_encrypted(&enc_path, "subseed-pass-123").unwrap();
        let loaded_enc = Wallet::load(&enc_path, Some("subseed-pass-123")).unwrap();
        assert_eq!(loaded_enc.subseed_index(), Some(1));
        assert!(loaded_enc.is_sub_seed());
        assert!(loaded_enc.mnemonic_entropy_hex.is_none());
        assert_eq!(loaded_enc.keys[0].address, sub1.keys[0].address);

        // Primary wallet JSON MUST omit `subseed_index` for 100% backward compatibility.
        primary.save(&primary_path).unwrap();
        let primary_json = fs::read_to_string(&primary_path).unwrap();
        assert!(!primary_json.contains("subseed_index"));
        let loaded_primary = Wallet::load(&primary_path, None).unwrap();
        assert_eq!(loaded_primary.subseed_index(), None);
        assert!(!loaded_primary.is_sub_seed());

        // 6. Corrupt sub-seed wallet JSON variants MUST be rejected on load:
        //    (a) subseed_index == 0
        let mut corrupt_idx0: serde_json::Value = serde_json::from_str(&plain_json).unwrap();
        corrupt_idx0["wallet"]["subseed_index"] = serde_json::json!(0);
        let corrupt_idx0_path = dir.join("corrupt_idx0.json");
        fs::write(
            &corrupt_idx0_path,
            serde_json::to_vec(&corrupt_idx0).unwrap(),
        )
        .unwrap();
        assert!(Wallet::load(&corrupt_idx0_path, None).is_err());

        //    (b) subseed_index present alongside mnemonic_entropy_hex
        let mut corrupt_mnem: serde_json::Value = serde_json::from_str(&plain_json).unwrap();
        corrupt_mnem["wallet"]["mnemonic_entropy_hex"] =
            serde_json::json!(primary.mnemonic_entropy_hex.as_ref().unwrap());
        let corrupt_mnem_path = dir.join("corrupt_mnem.json");
        fs::write(
            &corrupt_mnem_path,
            serde_json::to_vec(&corrupt_mnem).unwrap(),
        )
        .unwrap();
        assert!(Wallet::load(&corrupt_mnem_path, None).is_err());

        //    (c) subseed_index present with all-zero master_seed_hex
        let mut corrupt_zero: serde_json::Value = serde_json::from_str(&plain_json).unwrap();
        corrupt_zero["wallet"]["master_seed_hex"] = serde_json::json!("00".repeat(64));
        corrupt_zero["wallet"]["keys"] = serde_json::json!([]);
        let corrupt_zero_path = dir.join("corrupt_zero.json");
        fs::write(
            &corrupt_zero_path,
            serde_json::to_vec(&corrupt_zero).unwrap(),
        )
        .unwrap();
        assert!(Wallet::load(&corrupt_zero_path, None).is_err());

        // 7. Wallet::from_sub_seed strictly rejects whitespace / malformed tokens.
        assert!(Wallet::from_sub_seed(&format!(" {}", tok1.as_str()), 1).is_err());
        assert!(Wallet::from_sub_seed(&format!("{}\n", tok1.as_str()), 1).is_err());
        assert!(Wallet::from_sub_seed("not-a-subseed", 1).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hd_rescan_seed_and_merge_discovered_hd_keys_preserve_wallet_state() {
        let (mut wallet, _phrase) = Wallet::create_new();
        let addr0 = wallet.keys[0].address.clone();
        wallet.set_label(addr0.clone(), "Primary");

        let seed = wallet
            .hd_rescan_seed()
            .unwrap()
            .expect("HD wallet must expose HdRescanSeed");
        assert!(format!("{seed:?}").contains("[REDACTED]"));

        // Derive keys out-of-order plus a duplicate of already-present index 0.
        let k0_dup = seed.derive_key_at(0);
        let k4 = seed.derive_key_at(4);
        let k1 = seed.derive_key_at(1);
        let k2 = seed.derive_key_at(2);
        let k3 = seed.derive_key_at(3);
        assert_eq!(k0_dup.address, addr0);

        let merge = wallet
            .merge_discovered_hd_keys(
                vec![k0_dup, k4.clone(), k1.clone(), k2.clone(), k3.clone()],
                Some(4),
                Some(1),
            )
            .unwrap();
        assert_eq!(merge.merged_keys, 4);
        assert!(merge.indices_advanced);
        assert_eq!(wallet.next_receive_index, 6);
        assert_eq!(wallet.next_change_index, 3);
        assert_eq!(wallet.get_label(&addr0), Some("Primary"));

        let indices: Vec<Option<u32>> = wallet.keys.iter().map(|k| k.index).collect();
        assert_eq!(indices, vec![Some(0), Some(1), Some(2), Some(3), Some(4)]);

        // Re-merging with lower highest_used indices is strictly monotonic and idempotent.
        let merge2 = wallet
            .merge_discovered_hd_keys(vec![k2, k3], Some(0), None)
            .unwrap();
        assert_eq!(merge2.merged_keys, 0);
        assert!(!merge2.indices_advanced);
        assert_eq!(wallet.next_receive_index, 6);
        assert_eq!(wallet.next_change_index, 3);

        // Invalid parity is rejected without mutating wallet.
        assert!(wallet
            .merge_discovered_hd_keys(vec![], Some(3), None)
            .is_err());
        assert!(wallet
            .merge_discovered_hd_keys(vec![], None, Some(2))
            .is_err());
    }

    #[test]
    fn try_next_unused_receive_address_from_steps_cleanly_and_rolls_back_on_error() {
        let (mut wallet, _phrase) = Wallet::create_new();
        // Simulate a stale high cursor (e.g. from legacy `from_mnemonic(_, 20)`).
        wallet.next_receive_index = 40;
        wallet.next_index = 40;

        let h2 = wallet.derive_key_at(2).unwrap().addr_hash().unwrap();
        let mut used = HashSet::new();
        used.insert(h2);

        // Starting from 2 skips already-used #2 (retaining it) and derives #4 without jumping to #40.
        let (rec4, mutated) = wallet
            .try_next_unused_receive_address_from(2, |h| used.contains(h))
            .unwrap();
        assert_eq!(rec4.index, Some(4));
        assert!(mutated);
        assert_eq!(wallet.next_receive_index, 40, "cursor remains monotonic");
        let indices: Vec<Option<u32>> = wallet.keys.iter().map(|k| k.index).collect();
        assert_eq!(indices, vec![Some(0), Some(2), Some(4)]);

        // Re-requesting starting at 4 reuses already-present #4 with `mutated == false`.
        let (rec4_again, mutated_again) = wallet
            .try_next_unused_receive_address_from(4, |h| used.contains(h))
            .unwrap();
        assert_eq!(rec4_again.index, Some(4));
        assert!(!mutated_again);

        // Starting at 40 advances cursor monotonically to 42.
        let (rec40, mutated40) = wallet
            .try_next_unused_receive_address_from(40, |_| false)
            .unwrap();
        assert_eq!(rec40.index, Some(40));
        assert!(mutated40);
        assert_eq!(wallet.next_receive_index, 42);

        // Odd start index and overflow (both direct and after skipping multiple keys) reject
        // cleanly without mutating keys or cursors.
        let keys_before = wallet.keys.len();
        assert!(wallet
            .try_next_unused_receive_address_from(3, |_| false)
            .is_err());
        assert!(wallet
            .try_next_unused_receive_address_from(u32::MAX - 1, |_| false)
            .is_err());
        assert!(wallet
            .try_next_unused_receive_address_from(u32::MAX - 5, |_| true)
            .is_err());
        assert_eq!(wallet.keys.len(), keys_before);
        assert_eq!(wallet.next_receive_index, 42);
    }
}

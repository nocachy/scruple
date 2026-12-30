use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use zeroize::{Zeroize, Zeroizing};

use scruple::crypto::{
    format_address, format_address_bech32m, parse_address, parse_address_for_network, Hash32,
};
use scruple::params::Network;
use scruple::wallet::{KeyRecord, Wallet, WalletFileLock};

#[derive(Debug, Clone)]
pub struct WalletFileInfo {
    pub path: PathBuf,
    pub name: String,
    pub encrypted: bool,
}

/// An unlocked wallet currently held open with an exclusive OS-level `WalletFileLock`.
pub struct ActiveWallet {
    pub name: String,
    pub path: PathBuf,
    pub encrypted: bool,
    pub passphrase: Option<Zeroizing<String>>,
    pub wallet: Wallet,
    pub _lock: WalletFileLock,
}

impl ActiveWallet {
    pub fn passphrase_str(&self) -> Option<&str> {
        self.passphrase.as_deref().map(String::as_str)
    }

    /// Persist wallet to disk, refusing to silently downgrade an encrypted wallet to plaintext.
    pub fn save_locked(&self) -> Result<(), String> {
        if self.encrypted && self.passphrase.is_none() {
            return Err("Refusing to save encrypted wallet without active passphrase.".into());
        }
        save_wallet(&self.wallet, &self.path, self.passphrase_str())
    }

    pub fn zeroize_passphrase(&mut self) {
        if let Some(mut p) = self.passphrase.take() {
            p.zeroize();
        }
    }
}

pub fn wallet_name_from_path(path: &Path) -> String {
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("wallet")
        .to_string()
}

fn sanitize_name(name: &str) -> String {
    let mut out = String::new();
    for ch in name.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else if ch.is_whitespace() {
            out.push('-');
        }
    }
    if out.is_empty() {
        out.push_str("wallet");
    }
    out
}

pub fn wallet_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{}.json", sanitize_name(name)))
}

fn unique_wallet_path(dir: &Path, name: &str) -> PathBuf {
    let base = wallet_path(dir, name);
    if !base.exists() {
        return base;
    }
    let stem = base
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("wallet");
    for i in 2..10_000 {
        let candidate = dir.join(format!("{stem}-{i}.json"));
        if !candidate.exists() {
            return candidate;
        }
    }
    base
}

pub fn list_wallets(dir: &Path, extra_wallet: Option<&Path>) -> Vec<WalletFileInfo> {
    let mut out = Vec::new();
    let mut seen_paths: Vec<PathBuf> = Vec::new();

    if let Some(extra) = extra_wallet {
        if extra.is_file() {
            let canon = fs::canonicalize(extra).unwrap_or_else(|_| extra.to_path_buf());
            let encrypted = Wallet::is_encrypted_file(extra).unwrap_or(false);
            out.push(WalletFileInfo {
                name: wallet_name_from_path(extra),
                path: extra.to_path_buf(),
                encrypted,
            });
            seen_paths.push(canon);
        }
    }

    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let canon = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if seen_paths.contains(&canon) {
                continue;
            }
            seen_paths.push(canon);
            let encrypted = Wallet::is_encrypted_file(&path).unwrap_or(false);
            out.push(WalletFileInfo {
                name: wallet_name_from_path(&path),
                path,
                encrypted,
            });
        }
    }

    out.sort_by_key(|a| a.name.to_lowercase());
    out
}

pub fn create_wallet_at_path_locked(
    path: &Path,
    passphrase: Option<&str>,
) -> Result<(Wallet, Zeroizing<String>, PathBuf, WalletFileLock), String> {
    if path.exists() {
        return Err(format!(
            "Wallet file {} already exists; choose another name or path.",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create wallet dir: {e}"))?;
        }
    }
    let lock = WalletFileLock::acquire(path).map_err(|e| format!("lock wallet: {e}"))?;
    let (wallet, mnemonic) = Wallet::create_new();
    wallet
        .save_with_passphrase(path, passphrase)
        .map_err(|e| format!("save wallet: {e}"))?;
    Ok((wallet, Zeroizing::new(mnemonic), path.to_path_buf(), lock))
}

pub fn create_wallet_locked(
    dir: &Path,
    name: &str,
    passphrase: Option<&str>,
) -> Result<(Wallet, Zeroizing<String>, PathBuf, WalletFileLock), String> {
    fs::create_dir_all(dir).map_err(|e| format!("create wallet dir: {e}"))?;
    let path = unique_wallet_path(dir, name);
    create_wallet_at_path_locked(&path, passphrase)
}

pub fn create_wallet_from_entropy_at_path_locked(
    path: &Path,
    mut entropy: [u8; 32],
    passphrase: Option<&str>,
) -> Result<(Wallet, Zeroizing<String>, PathBuf, WalletFileLock), String> {
    if path.exists() {
        entropy.zeroize();
        return Err(format!(
            "Wallet file {} already exists; choose another name or path.",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create wallet dir: {e}"))?;
        }
    }
    let lock = WalletFileLock::acquire(path).map_err(|e| format!("lock wallet: {e}"))?;
    let res = Wallet::create_from_entropy_32(entropy);
    entropy.zeroize();
    let (wallet, mnemonic) = res.map_err(|e| format!("create wallet from entropy: {e}"))?;
    wallet
        .save_with_passphrase(path, passphrase)
        .map_err(|e| format!("save wallet: {e}"))?;
    Ok((wallet, Zeroizing::new(mnemonic), path.to_path_buf(), lock))
}

/// Create and save a new HD wallet from 32 bytes of BYOE (or mixed) entropy while holding
/// an exclusive `WalletFileLock`. Zeroizes the temporary entropy array before returning.
pub fn create_wallet_from_entropy_locked(
    dir: &Path,
    name: &str,
    entropy: [u8; 32],
    passphrase: Option<&str>,
) -> Result<(Wallet, Zeroizing<String>, PathBuf, WalletFileLock), String> {
    fs::create_dir_all(dir).map_err(|e| format!("create wallet dir: {e}"))?;
    let path = unique_wallet_path(dir, name);
    create_wallet_from_entropy_at_path_locked(&path, entropy, passphrase)
}

pub fn import_wallet_at_path_locked(
    path: &Path,
    mnemonic: &str,
    passphrase: Option<&str>,
    gap_limit: u32,
) -> Result<(Wallet, PathBuf, WalletFileLock), String> {
    if path.exists() {
        return Err(format!(
            "Wallet file {} already exists; choose another name or path.",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create wallet dir: {e}"))?;
        }
    }
    let lock = WalletFileLock::acquire(path).map_err(|e| format!("lock wallet: {e}"))?;
    let wallet = Wallet::from_mnemonic(mnemonic, gap_limit).map_err(|e| e.to_string())?;
    wallet
        .save_with_passphrase(path, passphrase)
        .map_err(|e| format!("save wallet: {e}"))?;
    Ok((wallet, path.to_path_buf(), lock))
}

pub fn import_wallet_locked(
    dir: &Path,
    name: &str,
    mnemonic: &str,
    passphrase: Option<&str>,
    gap_limit: u32,
) -> Result<(Wallet, PathBuf, WalletFileLock), String> {
    fs::create_dir_all(dir).map_err(|e| format!("create wallet dir: {e}"))?;
    let path = unique_wallet_path(dir, name);
    import_wallet_at_path_locked(&path, mnemonic, passphrase, gap_limit)
}

/// Acquire the exclusive `WalletFileLock` for `path`, then load the wallet file.
pub fn open_wallet_locked(
    path: &Path,
    passphrase: Option<&str>,
) -> Result<(Wallet, bool, WalletFileLock), String> {
    let lock = WalletFileLock::acquire(path).map_err(|e| format!("{e}"))?;
    let encrypted = Wallet::is_encrypted_file(path).map_err(|e| e.to_string())?;
    if encrypted && passphrase.is_none() {
        return Err("wallet is encrypted; enter a passphrase".into());
    }
    let wallet = Wallet::load(path, passphrase).map_err(|e| e.to_string())?;
    Ok((wallet, encrypted, lock))
}

pub fn save_wallet(wallet: &Wallet, path: &Path, passphrase: Option<&str>) -> Result<(), String> {
    wallet
        .save_with_passphrase(path, passphrase)
        .map_err(|e| e.to_string())
}

/// Remove a wallet's `.ecash/` sidecar directory, wallet file, and sidecar `.lock` file
/// (caller must drop `WalletFileLock` and any `EcashDirLock` first).
///
/// Removes `.ecash/` FIRST so if sidecar deletion fails (e.g. permissions or an open handle on
/// Windows), the primary wallet file remains intact rather than reporting an error with the
/// wallet already deleted and `.ecash/` orphaned.
pub fn delete_wallet_files(path: &Path) -> Result<(), String> {
    let ecash_dir = scruple::ecash::ecash_sidecar_dir(path);
    if ecash_dir.exists() {
        fs::remove_dir_all(&ecash_dir).map_err(|e| {
            format!(
                "failed to remove eCash directory {}: {e}",
                ecash_dir.display()
            )
        })?;
    }
    fs::remove_file(path).map_err(|e| format!("{e}"))?;
    let lock_path = WalletFileLock::lock_path_for(path);
    let _ = fs::remove_file(lock_path);
    Ok(())
}

// ---------------------------------------------------------------------------
// Canonical address label lookups & automated receive-candidate resolution
// ---------------------------------------------------------------------------

/// Look up an address label for a specific `network` across raw, lowercased, canonical Bech32m,
/// and legacy `xsl1:` key variants.
pub fn lookup_address_label_for_network<'a>(
    labels: &'a HashMap<String, String>,
    network: Network,
    address: &str,
) -> Option<&'a str> {
    if labels.is_empty() {
        return None;
    }
    if let Some(v) = labels.get(address) {
        return Some(v.as_str());
    }
    let lower = address.trim().to_ascii_lowercase();
    if let Some(v) = labels.get(&lower) {
        return Some(v.as_str());
    }
    if let Ok((ver, hash, _)) = parse_address_for_network(address, network) {
        let bech32m = format_address_bech32m(network, ver, &hash);
        if let Some(v) = labels.get(&bech32m) {
            return Some(v.as_str());
        }
        let legacy = format_address(ver, &hash);
        if let Some(v) = labels.get(&legacy) {
            return Some(v.as_str());
        }
    }
    None
}

/// Look up an address label regardless of network (raw, lowercased, legacy `xsl1:`, and Bech32m
/// across Mainnet/Testnet/Devnet).
pub fn lookup_address_label_any_network<'a>(
    labels: &'a HashMap<String, String>,
    address: &str,
) -> Option<&'a str> {
    if labels.is_empty() {
        return None;
    }
    if let Some(v) = labels.get(address) {
        return Some(v.as_str());
    }
    let lower = address.trim().to_ascii_lowercase();
    if let Some(v) = labels.get(&lower) {
        return Some(v.as_str());
    }
    if let Ok((ver, hash)) = parse_address(address) {
        let legacy = format_address(ver, &hash);
        if let Some(v) = labels.get(&legacy) {
            return Some(v.as_str());
        }
        for net in [Network::Mainnet, Network::Testnet, Network::Devnet] {
            let bech32m = format_address_bech32m(net, ver, &hash);
            if let Some(v) = labels.get(&bech32m) {
                return Some(v.as_str());
            }
        }
    }
    None
}

/// Returns `true` if `address` has any non-empty label stored under any legacy or Bech32m variant.
pub fn has_any_address_label(labels: &HashMap<String, String>, address: &str) -> bool {
    lookup_address_label_any_network(labels, address).is_some_and(|lbl| !lbl.trim().is_empty())
}

/// Collect canonical address hashes for every non-empty label entry whose value matches
/// `include_label`.
fn labeled_address_hashes<F>(labels: &HashMap<String, String>, include_label: F) -> HashSet<Hash32>
where
    F: Fn(&str) -> bool,
{
    labels
        .iter()
        .filter(|(_, v)| !v.trim().is_empty() && include_label(v.as_str()))
        .filter_map(|(k, _)| parse_address(k.trim()).ok().map(|(_, h)| h))
        .collect()
}

/// Shared candidate selector for automated unused receive address assignment (solo mining
/// payouts and eCash-to-Saving withdrawals):
///
/// 1. Scans existing receive keys (`!k.is_change()`) sorted by HD index to determine
///    `highest_used_hd`.
/// 2. Reuses the lowest unused receive key strictly above `highest_used_hd` whose hash is not
///    in `excluded_hashes`.
/// 3. Otherwise derives the lowest unused even receive address starting at `highest_used_hd + 2`
///    (or `0` if none used), skipping any address that is used or in `excluded_hashes`.
fn resolve_unused_receive_candidate<F>(
    wallet: &mut Wallet,
    excluded_hashes: &HashSet<Hash32>,
    mut is_used: F,
) -> Result<(KeyRecord, bool), String>
where
    F: FnMut(&Hash32) -> bool,
{
    let mut receive_keys: Vec<(Option<u32>, Hash32, KeyRecord)> = Vec::new();
    for k in &wallet.keys {
        if k.is_change() {
            continue;
        }
        if let Ok(h) = k.addr_hash() {
            receive_keys.push((k.index, h, k.clone()));
        }
    }
    receive_keys.sort_by_key(|(idx, _, _)| match idx {
        Some(i) => (0u8, *i),
        None => (1u8, u32::MAX),
    });

    let mut highest_used_hd: Option<u32> = None;
    let mut statuses: Vec<(Option<u32>, Hash32, KeyRecord, bool)> =
        Vec::with_capacity(receive_keys.len());
    for (idx, h, rec) in receive_keys {
        let used = is_used(&h);
        if used {
            if let Some(i) = idx {
                highest_used_hd = Some(highest_used_hd.map_or(i, |prev| prev.max(i)));
            }
        }
        statuses.push((idx, h, rec, used));
    }

    for (idx, h, rec, used) in statuses {
        if used || excluded_hashes.contains(&h) {
            continue;
        }
        if let Some(i) = idx {
            if highest_used_hd.is_some_and(|hi| i <= hi) {
                continue;
            }
        }
        return Ok((rec, false));
    }

    let start_idx = match highest_used_hd {
        Some(hi) => hi
            .checked_add(2)
            .ok_or_else(|| "HD derivation index overflow".to_string())?,
        None => 0,
    };
    let (rec, mutated) = wallet
        .try_next_unused_receive_address_from(start_idx, |h| {
            excluded_hashes.contains(h) || is_used(h)
        })
        .map_err(|e| e.to_string())?;
    Ok((rec, mutated))
}

/// Resolve the active fresh unused even receive address for mining WITHOUT burning new
/// addresses on restarts or template refreshes when no block has been found yet.
///
/// Skips any already-labeled unused address (such as a pending `"eCash withdrawal"` or custom
/// user invoice label) so mining never collides with reserved addresses.
///
/// Returns `(key_record, derived_new)` where `derived_new == true` indicates that the wallet
/// was mutated and should be persisted to disk.
pub fn resolve_unused_mining_address<F>(
    wallet: &mut Wallet,
    is_used: F,
) -> Result<(KeyRecord, bool), String>
where
    F: FnMut(&Hash32) -> bool,
{
    let excluded = labeled_address_hashes(&wallet.labels, |_| true);
    resolve_unused_receive_candidate(wallet, &excluded, is_used)
}

/// Resolve the next unused even receive address for an eCash withdrawal to the user's own
/// Saving wallet without jumping to a stale high `next_receive_index` or clobbering custom
/// user labels:
///
/// 1. Reuses the lowest unused even receive key strictly above `highest_used_hd` that is not
///    `avoid_hash` (e.g. an active solo-mining payout target) and either has no label or already
///    carries the `"eCash withdrawal"` label (so failed withdrawal retries do not burn keys).
/// 2. Otherwise derives the lowest unused even receive address starting at `highest_used_hd + 2`
///    (or `0` if none used), skipping any address that is used, matches `avoid_hash`, or carries
///    a custom user label.
pub fn resolve_unused_withdrawal_address<F>(
    wallet: &mut Wallet,
    avoid_hash: Option<Hash32>,
    is_used: F,
) -> Result<(KeyRecord, bool), String>
where
    F: FnMut(&Hash32) -> bool,
{
    const WITHDRAWAL_LABEL: &str = "eCash withdrawal";

    let mut excluded = labeled_address_hashes(&wallet.labels, |lbl| lbl != WITHDRAWAL_LABEL);
    if let Some(h) = avoid_hash {
        excluded.insert(h);
    }
    resolve_unused_receive_candidate(wallet, &excluded, is_used)
}

/// Called immediately after a mined block is accepted into `ChainState`:
/// 1. Auto-labels the mined receive address and coinbase outpoint (`<height>:0:0`) with
///    `"Mined block #<height>"` if unlabeled.
/// 2. Derives/selects the next unused even receive address (`try_next_unused_receive_address`),
///    guaranteeing strict rotation away from `mined_addr`.
pub fn rotate_mining_address_after_block<F>(
    wallet: &mut Wallet,
    mined_addr: &str,
    height: u64,
    mut is_used: F,
) -> Result<KeyRecord, String>
where
    F: FnMut(&Hash32) -> bool,
{
    let mined_hash = parse_address(mined_addr).ok().map(|(_, h)| h);
    if height > 0 {
        let label = format!("Mined block #{height}");
        let canonical_key = mined_hash
            .and_then(|mh| {
                wallet
                    .keys
                    .iter()
                    .find(|k| k.addr_hash().ok() == Some(mh))
                    .map(|k| k.address.clone())
            })
            .unwrap_or_else(|| mined_addr.to_string());
        if wallet.get_label(&canonical_key).is_none() && wallet.get_label(mined_addr).is_none() {
            wallet.set_label(canonical_key, label.clone());
        }
        let coinbase_op_key = format!("{height}:0:0");
        if wallet.get_label(&coinbase_op_key).is_none() {
            wallet.set_label(coinbase_op_key, label);
        }
    }
    let (next_rec, _derived) =
        resolve_unused_mining_address(wallet, |h| mined_hash == Some(*h) || is_used(h))?;
    Ok(next_rec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn temp_dir(tag: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        dir.push(format!("scruple_gui_wallet_store_{tag}_{pid}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn wallet_file_lock_prevents_concurrent_open_and_releases_on_drop() {
        let dir = temp_dir("lock");
        let (_w, _mnem, path, lock) =
            create_wallet_locked(&dir, "alice", None).expect("create locked");

        let err = open_wallet_locked(&path, None).unwrap_err();
        assert!(
            err.to_lowercase().contains("lock"),
            "expected lock error, got: {err}"
        );

        drop(lock);
        let (reopened, encrypted, lock2) =
            open_wallet_locked(&path, None).expect("reopen after unlock");
        assert!(!encrypted);
        assert!(!reopened.keys.is_empty());
        drop(lock2);

        delete_wallet_files(&path).expect("delete wallet files");
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mining_address_reused_when_no_block_found_and_rotates_on_every_found_block() {
        let dir = temp_dir("mining_rotate");
        let pass = Zeroizing::new("hunter2-secret".to_string());
        let (wallet, _mnem, path, lock) =
            create_wallet_locked(&dir, "miner", Some(pass.as_str())).expect("create encrypted");
        let mut active = ActiveWallet {
            name: "miner".into(),
            path: path.clone(),
            encrypted: true,
            passphrase: Some(pass.clone()),
            wallet,
            _lock: lock,
        };

        // Derive an odd change address to verify mining NEVER selects change indices.
        let chg = active.wallet.try_next_change_address().unwrap();
        assert!(chg.is_change());

        let mut used_hashes: HashSet<Hash32> = HashSet::new();
        let addr0 = active.wallet.keys[0].address.clone();
        let hash0 = active.wallet.keys[0].addr_hash().unwrap();

        // 1) No block found yet: repeated resolves (e.g. template refresh or restart) MUST
        //    keep returning index 0 without deriving or burning new addresses.
        let (r1, derived1) =
            resolve_unused_mining_address(&mut active.wallet, |h| used_hashes.contains(h)).unwrap();
        assert_eq!(r1.address, addr0);
        assert_eq!(r1.index, Some(0));
        assert!(!derived1);
        let (r2, derived2) =
            resolve_unused_mining_address(&mut active.wallet, |h| used_hashes.contains(h)).unwrap();
        assert_eq!(r2.address, addr0);
        assert!(!derived2);

        // 2) Block #1 found to addr0 -> auto-labels addr0 & 1:0:0, rotates to even index 2, saves!
        used_hashes.insert(hash0);
        let next2 = rotate_mining_address_after_block(&mut active.wallet, &addr0, 1, |h| {
            used_hashes.contains(h)
        })
        .unwrap();
        assert_eq!(next2.index, Some(2));
        assert!(!next2.is_change());
        assert_ne!(next2.address, addr0);
        assert_eq!(active.wallet.get_label(&addr0), Some("Mined block #1"));
        assert_eq!(active.wallet.get_label("1:0:0"), Some("Mined block #1"));
        active
            .save_locked()
            .expect("persist encrypted wallet after block #1");

        // 3) Reopen encrypted wallet from disk: index 2 & labels persisted, and resolving
        //    before finding block #2 reuses index 2 (does not burn index 2!).
        drop(active);
        let (mut reloaded, enc, lock2) =
            open_wallet_locked(&path, Some(pass.as_str())).expect("reopen encrypted");
        assert!(enc);
        assert_eq!(reloaded.get_label(&addr0), Some("Mined block #1"));
        assert_eq!(reloaded.get_label("1:0:0"), Some("Mined block #1"));
        let (reused2, derived3) =
            resolve_unused_mining_address(&mut reloaded, |h| used_hashes.contains(h)).unwrap();
        assert_eq!(reused2.address, next2.address);
        assert_eq!(reused2.index, Some(2));
        assert!(!derived3);

        // 4) Pre-existing custom label on next2 is preserved when block #2 is found,
        //    and if even index 4 is already used on-chain, rotation auto-skips to index 6!
        reloaded.set_label(next2.address.clone(), "Custom rig label");
        let hash2 = next2.addr_hash().unwrap();
        used_hashes.insert(hash2);
        let key4_hash = reloaded.derive_key_at(4).unwrap().addr_hash().unwrap();
        used_hashes.insert(key4_hash);

        let next6 = rotate_mining_address_after_block(&mut reloaded, &next2.address, 2, |h| {
            used_hashes.contains(h)
        })
        .unwrap();
        assert_eq!(next6.index, Some(6));
        assert!(!next6.is_change());
        assert_eq!(
            reloaded.get_label(&next2.address),
            Some("Custom rig label"),
            "existing user label must not be overwritten"
        );
        assert_eq!(reloaded.get_label("2:0:0"), Some("Mined block #2"));

        drop(lock2);
        let _ = delete_wallet_files(&path);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn delete_wallet_files_removes_ecash_sidecar_directory() {
        let dir = std::env::temp_dir().join(format!(
            "scruple_gui_delete_ecash_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let (_w, _phrase, wallet_path, lock) =
            create_wallet_locked(&dir, "test_wallet", Some("test-passphrase")).unwrap();
        drop(lock);

        let ecash_net = scruple::ecash::ecash_network_dir(
            &wallet_path,
            "deadbeef0123",
            scruple::params::Network::Mainnet,
        );
        fs::create_dir_all(&ecash_net).unwrap();
        fs::write(ecash_net.join(scruple::ecash::META_FILE), b"{}").unwrap();
        fs::write(ecash_net.join(scruple::ecash::ACTIVITY_FILE), b"[]").unwrap();
        let ecash_sidecar = scruple::ecash::ecash_sidecar_dir(&wallet_path);
        assert!(ecash_sidecar.exists());

        delete_wallet_files(&wallet_path).expect("delete wallet and ecash sidecar");
        assert!(!wallet_path.exists());
        assert!(!WalletFileLock::lock_path_for(&wallet_path).exists());
        assert!(
            !ecash_sidecar.exists(),
            "wallet deletion must also remove .ecash/ sidecar directory"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn withdrawal_and_mining_address_resolution_do_not_jump_to_stale_cursor() {
        let (mut wallet, _) = Wallet::create_new();
        let hash0 = wallet.keys[0].addr_hash().unwrap();
        // Simulate a stale cursor from an old recovery (`next_receive_index = 40`).
        wallet.next_receive_index = 40;
        wallet.next_index = 40;

        let mut used = HashSet::new();
        used.insert(hash0);

        // Mining derives #2 (not #40!).
        let (m2, m_mut) = resolve_unused_mining_address(&mut wallet, |h| used.contains(h)).unwrap();
        assert_eq!(m2.index, Some(2));
        assert!(m_mut);

        // Withdrawal skips an active mining target (#2), deriving #4 (not #40!).
        let hash2 = m2.addr_hash().unwrap();
        let (w4, w_mut) =
            resolve_unused_withdrawal_address(&mut wallet, Some(hash2), |h| used.contains(h))
                .unwrap();
        assert_eq!(w4.index, Some(4));
        assert!(w_mut);
        wallet.set_label(w4.address.clone(), "eCash withdrawal");

        // Retrying a failed withdrawal reuses unused #4 labeled "eCash withdrawal" instead of burning #6.
        let (w4_retry, retry_mut) =
            resolve_unused_withdrawal_address(&mut wallet, Some(hash2), |h| used.contains(h))
                .unwrap();
        assert_eq!(w4_retry.index, Some(4));
        assert!(!retry_mut);

        // Custom user labels are never clobbered: label #2 "Client Invoice" and clear avoid_hash -> picks #4!
        wallet.set_label(m2.address.clone(), "Client Invoice");
        let (w_skip_custom, _) =
            resolve_unused_withdrawal_address(&mut wallet, None, |h| used.contains(h)).unwrap();
        assert_eq!(w_skip_custom.index, Some(4));

        // Mining also skips BOTH custom-labeled (#2) and pending "eCash withdrawal" (#4) keys,
        // deriving #6 instead of colliding with reserved addresses!
        let (m_skip_labels, m6_mut) =
            resolve_unused_mining_address(&mut wallet, |h| used.contains(h)).unwrap();
        assert_eq!(m_skip_labels.index, Some(6));
        assert!(m6_mut);
    }
}

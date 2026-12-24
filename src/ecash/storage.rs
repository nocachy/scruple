use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::params::Network;

use super::error::EcashError;
use super::types::{EcashActivityRecord, EcashMeta, OutgoingTokenRecord};

/// Sidecar metadata file (zero secrets).
pub const META_FILE: &str = "meta.json";
/// Sidecar unified activity log file (metadata only, zero secrets/tokens).
pub const ACTIVITY_FILE: &str = "activity.json";
/// Sidecar encrypted outgoing bearer tokens file (Argon2id + ChaCha20-Poly1305 when encrypted).
pub const OUTGOING_FILE: &str = "outgoing.enc";
/// Sidecar advisory OS lock file.
pub const LOCK_FILE: &str = ".lock";
/// Persistent crash-recovery journal written during passphrase rekeys.
pub const REKEY_JOURNAL_FILE: &str = ".rekey-journal.json";

const OUTGOING_ENVELOPE_VERSION: u32 = 1;
const ARGON2_M_COST: u32 = 19_456; // 19 MiB (OWASP interactive minimum, matching src/wallet.rs)
const ARGON2_T_COST: u32 = 2;
const ARGON2_P_COST: u32 = 1;
const MAX_ARGON2_M_COST: u32 = 262_144; // 256 MiB upper sanity bound on load
const MAX_ARGON2_T_COST: u32 = 16;
const MAX_ARGON2_P_COST: u32 = 8;
const MAX_ECASH_STORAGE_FILE_BYTES: u64 = 32 * 1024 * 1024;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Compute the deterministic per-wallet eCash sidecar base directory:
/// `<wallet_dir>/<wallet_file_name>.ecash/`.
pub fn ecash_sidecar_dir(wallet_path: &Path) -> PathBuf {
    let parent = wallet_path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = wallet_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "wallet.json".to_string());
    parent.join(format!("{file_name}.ecash"))
}

/// Compute the deterministic per-wallet, per-seed eCash sidecar root directory:
/// `<wallet_dir>/<wallet_file_name>.ecash/<seed_fp_12hex>/`.
pub fn ecash_root_dir(wallet_path: &Path, seed_fp_12hex: &str) -> PathBuf {
    ecash_sidecar_dir(wallet_path).join(seed_fp_12hex)
}

/// Compute the deterministic per-wallet, per-seed, per-network eCash directory:
/// `<wallet_dir>/<wallet_file_name>.ecash/<seed_fp_12hex>/<network_name>/`.
pub fn ecash_network_dir(wallet_path: &Path, seed_fp_12hex: &str, network: Network) -> PathBuf {
    ecash_root_dir(wallet_path, seed_fp_12hex).join(network.as_str())
}

/// Ensure a directory exists with `0700` permissions on Unix.
pub fn ensure_private_dir(dir: &Path) -> Result<(), EcashError> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Exclusive OS-level advisory lock on `<ecash_net_dir>/.lock` so CLI and GUI cannot race
/// on the same eCash store or reuse HD counters.
#[derive(Debug)]
pub struct EcashDirLock {
    file: File,
    lock_path: PathBuf,
}

impl EcashDirLock {
    pub fn acquire(dir: &Path) -> Result<Self, EcashError> {
        ensure_private_dir(dir)?;
        let lock_path = dir.join(LOCK_FILE);
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&lock_path)?;
        match file.try_lock() {
            Ok(()) => Ok(Self { file, lock_path }),
            Err(fs::TryLockError::WouldBlock) => Err(EcashError::Locked(dir.display().to_string())),
            Err(fs::TryLockError::Error(e)) => Err(EcashError::Io(e)),
        }
    }

    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }
}

impl Drop for EcashDirLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Atomically write `contents` to `path` with `0600` permissions on Unix and durable `fsync`.
pub fn write_file_atomic_0600(path: &Path, contents: &[u8]) -> Result<(), EcashError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_private_dir(parent)?;
        }
    }
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}.{seq}",
        path.file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "ecash".to_string()),
        std::process::id()
    );
    let tmp_path = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let write_res = (|| -> std::io::Result<()> {
        let mut file = opts.open(&tmp_path)?;
        file.write_all(contents)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(EcashError::Io(e));
    }

    if let Err(rename_err) = fs::rename(&tmp_path, path) {
        #[cfg(windows)]
        {
            if path.exists() {
                match replace_file_with_backup(&tmp_path, path) {
                    Ok(()) => return Ok(()),
                    Err(fallback_err) => {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(EcashError::Io(fallback_err));
                    }
                }
            }
        }
        let _ = fs::remove_file(&tmp_path);
        return Err(EcashError::Io(rename_err));
    }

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
    Ok(())
}

fn read_bounded_bytes_zeroizing(
    path: &Path,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, EcashError> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if meta.len() > MAX_ECASH_STORAGE_FILE_BYTES {
        return Err(EcashError::Storage(format!(
            "{label} exceeds maximum allowed size ({} > {MAX_ECASH_STORAGE_FILE_BYTES} bytes)",
            meta.len()
        )));
    }
    let cap = usize::try_from(MAX_ECASH_STORAGE_FILE_BYTES).unwrap_or(usize::MAX);
    let initial_cap = usize::try_from(meta.len()).unwrap_or(0).min(cap);
    let mut buf = Zeroizing::new(Vec::with_capacity(initial_cap));
    file.take(MAX_ECASH_STORAGE_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > MAX_ECASH_STORAGE_FILE_BYTES {
        return Err(EcashError::Storage(format!(
            "{label} exceeds maximum allowed size (> {MAX_ECASH_STORAGE_FILE_BYTES} bytes)"
        )));
    }
    Ok(buf)
}

/// Load `meta.json` (returns default when missing).
pub fn load_meta(dir: &Path) -> Result<EcashMeta, EcashError> {
    let path = dir.join(META_FILE);
    if !path.exists() {
        return Ok(EcashMeta::default());
    }
    let raw = read_bounded_bytes_zeroizing(&path, META_FILE)?;
    Ok(serde_json::from_slice(&raw)?)
}

/// Atomically save `meta.json` with `0600` permissions.
pub fn save_meta(dir: &Path, meta: &EcashMeta) -> Result<(), EcashError> {
    let bytes = serde_json::to_vec_pretty(meta)?;
    write_file_atomic_0600(&dir.join(META_FILE), &bytes)
}

/// Load `activity.json` (returns empty Vec when missing).
pub fn load_activity(dir: &Path) -> Result<Vec<EcashActivityRecord>, EcashError> {
    let path = dir.join(ACTIVITY_FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = read_bounded_bytes_zeroizing(&path, ACTIVITY_FILE)?;
    Ok(serde_json::from_slice(&raw)?)
}

/// Atomically save `activity.json` with `0600` permissions.
pub fn save_activity(dir: &Path, activity: &[EcashActivityRecord]) -> Result<(), EcashError> {
    let bytes = serde_json::to_vec_pretty(activity)?;
    write_file_atomic_0600(&dir.join(ACTIVITY_FILE), &bytes)
}

/// Envelope for `outgoing.enc`, mirroring `WalletFileEnvelope` in `src/wallet.rs`
/// (Argon2id + ChaCha20-Poly1305 with versioned AAD when encrypted; plaintext only when wallet has no passphrase).
#[derive(Serialize, Deserialize)]
struct OutgoingFileEnvelope {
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
    records: Option<Vec<OutgoingTokenRecord>>,
}

fn build_outgoing_aad(
    version: u32,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    salt_hex: &str,
) -> String {
    format!("scruple-ecash-outgoing-v{version}:argon2id:{m_cost}:{t_cost}:{p_cost}:{salt_hex}")
}

fn derive_argon2id_key(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, EcashError> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|e| EcashError::Storage(format!("invalid Argon2id params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, key.as_mut())
        .map_err(|e| EcashError::Storage(format!("Argon2id key derivation failed: {e}")))?;
    Ok(key)
}

/// Normalize an optional passphrase so `Some("")` is treated identically to `None`
/// (matching `scruple_cash_wallet::WalletStore::new`).
pub(crate) fn normalize_passphrase(passphrase: Option<&str>) -> Option<&str> {
    passphrase.filter(|p| !p.is_empty())
}

/// Load `outgoing.enc` (decrypting if encrypted with `passphrase`). Returns empty Vec if file does not exist.
pub fn load_outgoing(
    dir: &Path,
    passphrase: Option<&str>,
) -> Result<Vec<OutgoingTokenRecord>, EcashError> {
    let passphrase = normalize_passphrase(passphrase);
    let path = dir.join(OUTGOING_FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = read_bounded_bytes_zeroizing(&path, OUTGOING_FILE)?;
    let env: OutgoingFileEnvelope = serde_json::from_slice(&raw)?;
    if env.version != OUTGOING_ENVELOPE_VERSION {
        return Err(EcashError::Storage(format!(
            "unsupported outgoing token store version {}",
            env.version
        )));
    }
    if !env.encrypted {
        return Ok(env.records.unwrap_or_default());
    }

    let pass = passphrase.ok_or(EcashError::WrongPassphrase)?;
    if env.kdf.as_deref() != Some("argon2id") {
        return Err(EcashError::WrongPassphrase);
    }
    let m_cost = env.kdf_m_cost.ok_or(EcashError::WrongPassphrase)?;
    let t_cost = env.kdf_t_cost.ok_or(EcashError::WrongPassphrase)?;
    let p_cost = env.kdf_p_cost.ok_or(EcashError::WrongPassphrase)?;
    if m_cost == 0
        || m_cost > MAX_ARGON2_M_COST
        || t_cost == 0
        || t_cost > MAX_ARGON2_T_COST
        || p_cost == 0
        || p_cost > MAX_ARGON2_P_COST
    {
        return Err(EcashError::WrongPassphrase);
    }

    let salt_hex = env.salt_hex.as_deref().ok_or(EcashError::WrongPassphrase)?;
    let nonce_hex = env
        .nonce_hex
        .as_deref()
        .ok_or(EcashError::WrongPassphrase)?;
    let ciphertext_hex = env
        .ciphertext_hex
        .as_deref()
        .ok_or(EcashError::WrongPassphrase)?;

    let salt: [u8; SALT_LEN] = hex::decode(salt_hex)
        .map_err(|_| EcashError::WrongPassphrase)?
        .try_into()
        .map_err(|_| EcashError::WrongPassphrase)?;
    let nonce_bytes: [u8; NONCE_LEN] = hex::decode(nonce_hex)
        .map_err(|_| EcashError::WrongPassphrase)?
        .try_into()
        .map_err(|_| EcashError::WrongPassphrase)?;
    let ciphertext = hex::decode(ciphertext_hex).map_err(|_| EcashError::WrongPassphrase)?;

    let derived_key = derive_argon2id_key(pass.as_bytes(), &salt, m_cost, t_cost, p_cost)
        .map_err(|_| EcashError::WrongPassphrase)?;
    let aad = build_outgoing_aad(env.version, m_cost, t_cost, p_cost, salt_hex);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(derived_key.as_slice()));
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
            .map_err(|_| EcashError::WrongPassphrase)?,
    );
    let records: Vec<OutgoingTokenRecord> =
        serde_json::from_slice(&plaintext).map_err(|_| EcashError::WrongPassphrase)?;
    Ok(records)
}

/// Atomically save `outgoing.enc` with `0600` permissions (encrypted with Argon2id + ChaCha20-Poly1305
/// whenever `passphrase` is `Some`, plaintext envelope only when `passphrase` is `None`).
pub fn save_outgoing(
    dir: &Path,
    records: &[OutgoingTokenRecord],
    passphrase: Option<&str>,
) -> Result<(), EcashError> {
    let passphrase = normalize_passphrase(passphrase);
    let env = match passphrase {
        Some(pass) => {
            let mut salt = [0u8; SALT_LEN];
            let mut nonce_bytes = [0u8; NONCE_LEN];
            OsRng.fill_bytes(&mut salt);
            OsRng.fill_bytes(&mut nonce_bytes);

            let derived_key = derive_argon2id_key(
                pass.as_bytes(),
                &salt,
                ARGON2_M_COST,
                ARGON2_T_COST,
                ARGON2_P_COST,
            )?;
            let salt_hex = hex::encode(salt);
            let nonce_hex = hex::encode(nonce_bytes);
            let aad = build_outgoing_aad(
                OUTGOING_ENVELOPE_VERSION,
                ARGON2_M_COST,
                ARGON2_T_COST,
                ARGON2_P_COST,
                &salt_hex,
            );

            let plaintext = Zeroizing::new(serde_json::to_vec(records)?);
            let cipher = ChaCha20Poly1305::new(Key::from_slice(derived_key.as_slice()));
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
                    EcashError::Storage(
                        "ChaCha20-Poly1305 encryption of outgoing.enc failed".into(),
                    )
                })?;

            OutgoingFileEnvelope {
                version: OUTGOING_ENVELOPE_VERSION,
                encrypted: true,
                kdf: Some("argon2id".to_string()),
                kdf_m_cost: Some(ARGON2_M_COST),
                kdf_t_cost: Some(ARGON2_T_COST),
                kdf_p_cost: Some(ARGON2_P_COST),
                salt_hex: Some(salt_hex),
                nonce_hex: Some(nonce_hex),
                ciphertext_hex: Some(hex::encode(ciphertext)),
                records: None,
            }
        }
        None => OutgoingFileEnvelope {
            version: OUTGOING_ENVELOPE_VERSION,
            encrypted: false,
            kdf: None,
            kdf_m_cost: None,
            kdf_t_cost: None,
            kdf_p_cost: None,
            salt_hex: None,
            nonce_hex: None,
            ciphertext_hex: None,
            records: Some(records.to_vec()),
        },
    };
    let bytes = Zeroizing::new(serde_json::to_vec_pretty(&env)?);
    write_file_atomic_0600(&dir.join(OUTGOING_FILE), &bytes)
}

/// Re-encrypt (or decrypt/encrypt) `outgoing.enc` inside `dir` when it exists.
pub fn rekey_outgoing_file(
    dir: &Path,
    old_passphrase: Option<&str>,
    new_passphrase: Option<&str>,
) -> Result<bool, EcashError> {
    let old_passphrase = normalize_passphrase(old_passphrase);
    let new_passphrase = normalize_passphrase(new_passphrase);
    let path = dir.join(OUTGOING_FILE);
    if !path.exists() {
        return Ok(false);
    }
    let records = load_outgoing(dir, old_passphrase)?;
    save_outgoing(dir, &records, new_passphrase)?;
    Ok(true)
}

/// Safe overwrite fallback for platforms where `fs::rename(tmp, path)` fails when `path` already
/// exists (e.g. Windows): moves `path` to a sibling backup first, renames `tmp` into `path`,
/// deletes the backup on success, and restores the backup if installing `tmp` fails.
#[cfg(any(windows, test))]
fn replace_file_with_backup(tmp_path: &Path, path: &Path) -> std::io::Result<()> {
    let bak_seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let bak_name = format!(
        ".{}.bak.{}.{bak_seq}",
        path.file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "ecash".to_string()),
        std::process::id()
    );
    let bak_path = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(bak_name);

    fs::rename(path, &bak_path)?;
    match fs::rename(tmp_path, path) {
        Ok(()) => {
            let _ = fs::remove_file(&bak_path);
            Ok(())
        }
        Err(install_err) => match fs::rename(&bak_path, path) {
            Ok(()) => Err(install_err),
            Err(restore_err) => Err(std::io::Error::new(
                install_err.kind(),
                format!(
                    "{install_err}; additionally failed to restore backup '{}': {restore_err}",
                    bak_path.display()
                ),
            )),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_storage_dir(label: &str) -> PathBuf {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "scruple_ecash_storage_{label}_{}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn replace_file_with_backup_swaps_and_removes_backup_on_success() {
        let dir = temp_storage_dir("swap_ok");
        let target = dir.join("state.json");
        let tmp = dir.join(".state.json.tmp");
        fs::write(&target, b"old-data").unwrap();
        fs::write(&tmp, b"new-data").unwrap();

        replace_file_with_backup(&tmp, &target).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new-data");
        assert!(!tmp.exists());
        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["state.json".to_string()]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replace_file_with_backup_restores_original_on_install_failure() {
        let dir = temp_storage_dir("swap_fail");
        let target = dir.join("state.json");
        let missing_tmp = dir.join(".state.json.missing_tmp");
        fs::write(&target, b"precious-original-data").unwrap();

        let err = replace_file_with_backup(&missing_tmp, &target).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        assert_eq!(fs::read(&target).unwrap(), b"precious-original-data");
        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["state.json".to_string()]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_outgoing_rejects_excessive_argon2_costs_and_oversized_files() {
        let dir = temp_storage_dir("argon2_bounds");
        save_outgoing(&dir, &[], Some("test-pass")).expect("save encrypted outgoing");
        let path = dir.join(OUTGOING_FILE);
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
                    load_outgoing(&dir, Some("test-pass")),
                    Err(EcashError::WrongPassphrase)
                ),
                "load_outgoing must reject {field}={bad_val}"
            );
        }

        // Oversized outgoing.enc rejected before JSON parsing.
        {
            let f = File::create(&path).unwrap();
            f.set_len(MAX_ECASH_STORAGE_FILE_BYTES + 1).unwrap();
        }
        let err = load_outgoing(&dir, Some("test-pass"))
            .expect_err("oversized outgoing.enc must be rejected");
        assert!(err.to_string().contains("exceeds maximum allowed size"));

        let _ = fs::remove_dir_all(&dir);
    }
}

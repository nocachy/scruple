//! Cross-platform `xslms1:` QR handshake protocol, vault security code, and volatile
//! offline-backup key helpers for Scruple M-of-N SQIsign multisig setup.
//!
//! Wire format: `xslms1:<type>:<base64url>`
//! - `<type>` ∈ `{i, r, v, k, p}` (Invite, Response, Final Vault, Standalone Key Share, PartialTx Cosign Request)
//! - Base64url: RFC 4648 §5 (`A-Za-z0-9-_`), no padding `=`, canonical trailing zero bits
//! - Trailing 8-byte BLAKE3 integrity tag on every message:
//!   `BLAKE3("scruple-ms-qr-v1" || type_ascii_byte || body_bytes)[0..8]`
//! - No private key, seed, or mnemonic is ever encoded in any `xslms1:` payload.

use std::fmt;
use std::net::Ipv4Addr;

use bip39::{Language, Mnemonic};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::codec::{CodecError, Decoder, Encoder};
use crate::crypto::{
    blake3_domain, derive_child_seed, derive_multisig_pubkey_pool_cancellable,
    derive_multisig_pubkey_pool_with_progress, format_address_bech32m, generate_keypair_from_seed,
    multisig_address_hash, sign_message, validate_public_key_curve, verify_signature, Hash32,
    PK_LEN, SIG_LEN,
};
use crate::params::{
    Network, ADDR_VERSION_MULTISIG_SQISIGN_L1, MAX_MULTISIG_KEYS, MAX_STANDARD_TX_OUTPUTS,
    MAX_TX_IO,
};
use crate::types::{OutPoint, Output, Utxo};
use crate::wallet::{
    MultisigDescriptor, PartialInput, PartialSig, PartialTx, WalletError, MAX_VAULT_POOL_SIZE,
};

/// Protocol wire version (v1 = single-address legacy vault).
pub const XSLMS_VERSION: u8 = 1;
/// Protocol wire version for rotating HD keypool vaults (v2).
pub const XSLMS_VERSION_POOL: u8 = 2;
/// Protocol wire version for metadata-bound standalone Key Share payloads (v2).
pub const XSLMS_VERSION_KEY_SHARE_V2: u8 = 2;
/// Protocol wire version for metadata-bound Proof-of-Possession pairing responses (v3).
pub const XSLMS_VERSION_POP_V3: u8 = 3;
/// Protocol URI prefix.
pub const XSLMS_PREFIX: &str = "xslms1";
/// Maximum UTF-8 byte length of a vault or cosigner label.
pub const MAX_LABEL_BYTES: usize = 32;
/// Maximum ASCII byte length of an optional private-LAN callback URL.
pub const MAX_CALLBACK_URL_BYTES: usize = 64;
/// Length of the trailing BLAKE3 integrity tag in bytes.
pub const INTEGRITY_TAG_LEN: usize = 8;
/// Maximum byte-mode capacity of a Version 40 Error-Correction-L QR code.
pub const MAX_SINGLE_QR_CHARS: usize = 2953;
/// Default payload characters per chunk for animated QR (`xslms1:c:`).
/// 360 chars yields QR Version 12 (65×65 modules at ECC-L), keeping modules ~2.4× larger in area
/// than Version 21 so 720p/1080p laptop webcams scan cleanly without lens-softness failures.
pub const DEFAULT_QR_CHUNK_CHARS: usize = 360;
/// Maximum number of chunks allowed in a single animated QR transfer.
pub const MAX_QR_CHUNKS: usize = 2048;
/// Maximum data bytes allowed in a single `xslms1:c:` QR chunk frame.
pub const MAX_QR_CHUNK_BYTES: usize = 4_096;
/// Maximum total reassembled bytes allowed across all chunks in a single animated QR transfer.
pub const MAX_QR_ASSEMBLED_BYTES: usize = 4 * 1024 * 1024;
/// Maximum overall encoded ASCII length accepted by [`MultisigQrMessage::decode`].
pub const MAX_XSLMS_PAYLOAD_CHARS: usize = 4 * 1024 * 1024;
/// Maximum encoded length for an `xslms1:i:` Invite payload.
pub const MAX_XSLMS_INVITE_CHARS: usize = 1_024;
/// Maximum encoded length for an `xslms1:k:` Standalone Key Share payload.
pub const MAX_XSLMS_KEY_SHARE_CHARS: usize = 1_024;
/// Maximum encoded length for an `xslms1:r:` Pairing Response payload (supports up to `MAX_VAULT_POOL_SIZE`).
pub const MAX_XSLMS_RESPONSE_CHARS: usize = 2_400_000;
/// Maximum encoded length for an `xslms1:v:` Final Vault payload.
pub const MAX_XSLMS_FINAL_VAULT_CHARS: usize = 4 * 1024 * 1024;
/// Maximum encoded length for an `xslms1:p:` Cosign Request payload.
pub const MAX_XSLMS_COSIGN_CHARS: usize = 4 * 1024 * 1024;
/// Maximum encoded length for an `xslms1:l:` LAN handoff pointer.
pub const MAX_LAN_HANDOFF_CHARS: usize = 64;
/// Maximum aggregate SQIsign public keys across all cosigners (index-0 + keypool + backup reserve)
/// in a single [`FinalVaultPayload`], bounding memory and curve-validation CPU cost.
pub const MAX_FINAL_VAULT_TOTAL_PUBKEYS: usize = 36_000;

const QR_TAG_DOMAIN: &[u8] = b"scruple-ms-qr-v1";
const POP_RESPONSE_DOMAIN: &[u8] = b"scruple-ms-pop-v1";
const POP_RESPONSE_V2_DOMAIN: &[u8] = b"scruple-ms-pop-v2";
const POP_RESPONSE_V3_DOMAIN: &[u8] = b"scruple-ms-pop-v3";
const POP_KEY_DOMAIN: &[u8] = b"scruple-ms-key-v1";
const POP_KEY_V2_DOMAIN: &[u8] = b"scruple-ms-key-v2";
const FINGERPRINT_DOMAIN: &[u8] = b"scruple-ms-fingerprint-v1";
const CHUNK_ID_DOMAIN: &[u8] = b"scruple-ms-chunk-v1";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MultisigQrError {
    #[error("invalid xslms1 payload format: {0}")]
    Format(String),
    #[error("invalid base64url encoding: {0}")]
    Base64(String),
    #[error("unsupported xslms1 version {0}")]
    UnsupportedVersion(u8),
    #[error("unknown network id {0}")]
    UnknownNetwork(u8),
    #[error("unknown cosigner role id {0}")]
    UnknownRole(u8),
    #[error("invalid label: {0}")]
    InvalidLabel(String),
    #[error("invalid callback URL: {0}")]
    InvalidCallbackUrl(String),
    #[error("integrity tag mismatch (corrupted or tampered QR code)")]
    IntegrityTagMismatch,
    #[error("unexpected trailing bytes in payload")]
    TrailingBytes,
    #[error("payload truncated")]
    UnexpectedEof,
    #[error("invalid multisig parameters: {0}")]
    InvalidParams(String),
    #[error("network mismatch: payload is for {got:?}, active network is {expected:?}")]
    NetworkMismatch { expected: Network, got: Network },
    #[error("session mismatch: QR code belongs to a different pairing session")]
    SessionMismatch,
    #[error("invalid SQIsign public key curve")]
    InvalidPublicKeyCurve,
    #[error("proof-of-possession signature verification failed")]
    InvalidProofOfPossession,
    #[error("signing failed: {0}")]
    SigningFailed(String),
}

/// Role of a cosigner key inside a multisig vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CosignerRole {
    Desktop,
    Phone,
    OfflineBackup,
    Other,
}

impl CosignerRole {
    pub fn to_wire(self) -> u8 {
        match self {
            Self::Desktop => 0,
            Self::Phone => 1,
            Self::OfflineBackup => 2,
            Self::Other => 3,
        }
    }

    pub fn from_wire(v: u8) -> Result<Self, MultisigQrError> {
        match v {
            0 => Ok(Self::Desktop),
            1 => Ok(Self::Phone),
            2 => Ok(Self::OfflineBackup),
            3 => Ok(Self::Other),
            other => Err(MultisigQrError::UnknownRole(other)),
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Desktop => "Desktop PC",
            Self::Phone => "Phone",
            Self::OfflineBackup => "Paper Backup",
            Self::Other => "Cosigner",
        }
    }
}

/// Encode `Network` to its canonical `xslms1:` wire byte.
pub fn network_to_wire(network: Network) -> u8 {
    match network {
        Network::Mainnet => 0,
        Network::Testnet => 1,
        Network::Devnet => 2,
    }
}

/// Decode `Network` from its canonical `xslms1:` wire byte.
pub fn network_from_wire(v: u8) -> Result<Network, MultisigQrError> {
    match v {
        0 => Ok(Network::Mainnet),
        1 => Ok(Network::Testnet),
        2 => Ok(Network::Devnet),
        other => Err(MultisigQrError::UnknownNetwork(other)),
    }
}

/// Generate a fresh non-zero 8-byte random pairing session ID from `OsRng`.
pub fn generate_session_id() -> [u8; 8] {
    let mut id = [0u8; 8];
    loop {
        OsRng.fill_bytes(&mut id);
        if id != [0u8; 8] {
            return id;
        }
    }
}

/// Validate a UTF-8 vault or cosigner label (`0..=32` bytes, no ASCII control characters).
pub fn validate_label(label: &str) -> Result<(), MultisigQrError> {
    let bytes = label.as_bytes();
    if bytes.len() > MAX_LABEL_BYTES {
        return Err(MultisigQrError::InvalidLabel(format!(
            "label exceeds {MAX_LABEL_BYTES} UTF-8 bytes (got {})",
            bytes.len()
        )));
    }
    if bytes.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return Err(MultisigQrError::InvalidLabel(
            "label must not contain ASCII control characters".into(),
        ));
    }
    Ok(())
}

/// Sanitize a user-typed label into a valid `xslms1:` label (strips control chars, truncates at a
/// valid UTF-8 char boundary to at most `MAX_LABEL_BYTES` bytes).
pub fn sanitize_label(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if (ch as u32) < 0x20 || ch == '\u{7f}' {
            continue;
        }
        if out.len() + ch.len_utf8() > MAX_LABEL_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

/// Returns `true` iff `ip` is strictly in RFC 1918 private IPv4 space
/// (`10.0.0.0/8`, `172.16.0.0/12`, or `192.168.0.0/16`).
pub fn is_rfc1918_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

/// Validate an optional private-LAN callback URL (`""` or canonical
/// `http://<rfc1918-ipv4>:<1024..=65535>/pair`, `<= 64` ASCII bytes).
pub fn validate_callback_url(url: &str) -> Result<(), MultisigQrError> {
    if url.is_empty() {
        return Ok(());
    }
    if url.len() > MAX_CALLBACK_URL_BYTES {
        return Err(MultisigQrError::InvalidCallbackUrl(format!(
            "exceeds {MAX_CALLBACK_URL_BYTES} bytes"
        )));
    }
    if !url.is_ascii() {
        return Err(MultisigQrError::InvalidCallbackUrl("must be ASCII".into()));
    }
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| MultisigQrError::InvalidCallbackUrl("must start with http://".into()))?;
    let host_port = rest
        .strip_suffix("/pair")
        .ok_or_else(|| MultisigQrError::InvalidCallbackUrl("must end with /pair".into()))?;
    let (ip_str, port_str) = host_port
        .split_once(':')
        .ok_or_else(|| MultisigQrError::InvalidCallbackUrl("expected <ipv4>:<port>".into()))?;
    let ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|_| MultisigQrError::InvalidCallbackUrl("invalid IPv4 address".into()))?;
    if !is_rfc1918_ipv4(ip) {
        return Err(MultisigQrError::InvalidCallbackUrl(
            "IPv4 address must be private RFC 1918 (10/8, 172.16/12, or 192.168/16)".into(),
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| MultisigQrError::InvalidCallbackUrl("invalid port".into()))?;
    if port < 1024 {
        return Err(MultisigQrError::InvalidCallbackUrl(
            "port must be in 1024..=65535".into(),
        ));
    }
    // Enforce exact canonical formatting (rejects leading zeros, extra slashes, etc.).
    let canonical = format!("http://{ip}:{port}/pair");
    if url != canonical {
        return Err(MultisigQrError::InvalidCallbackUrl(
            "non-canonical callback URL".into(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Strict RFC 4648 §5 Base64url codec (no padding, rejects non-canonical bits)
// ---------------------------------------------------------------------------

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n =
            (u32::from(input[i]) << 16) | (u32::from(input[i + 1]) << 8) | u32::from(input[i + 2]);
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[(n & 0x3f) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = u32::from(input[i]) << 16;
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
    } else if rem == 2 {
        let n = (u32::from(input[i]) << 16) | (u32::from(input[i + 1]) << 8);
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
    }
    out
}

fn b64url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

pub fn base64url_decode_strict(s: &str) -> Result<Vec<u8>, MultisigQrError> {
    let bytes = s.as_bytes();
    let rem = bytes.len() % 4;
    if rem == 1 {
        return Err(MultisigQrError::Base64("invalid base64url length".into()));
    }
    let mut vals = Vec::with_capacity(bytes.len());
    for &b in bytes {
        let v = b64url_val(b).ok_or_else(|| {
            if b == b'=' {
                MultisigQrError::Base64("padding '=' is not allowed".into())
            } else if b.is_ascii_whitespace() {
                MultisigQrError::Base64("whitespace is not allowed".into())
            } else {
                MultisigQrError::Base64(format!("invalid character 0x{b:02x}"))
            }
        })?;
        vals.push(v);
    }

    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let full = vals.len() - rem;
    let mut i = 0;
    while i < full {
        let n = (u32::from(vals[i]) << 18)
            | (u32::from(vals[i + 1]) << 12)
            | (u32::from(vals[i + 2]) << 6)
            | u32::from(vals[i + 3]);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
        i += 4;
    }
    if rem == 2 {
        if (vals[full + 1] & 0x0f) != 0 {
            return Err(MultisigQrError::Base64(
                "non-canonical trailing bits in 2-char tail".into(),
            ));
        }
        let n = (u32::from(vals[full]) << 18) | (u32::from(vals[full + 1]) << 12);
        out.push(((n >> 16) & 0xff) as u8);
    } else if rem == 3 {
        if (vals[full + 2] & 0x03) != 0 {
            return Err(MultisigQrError::Base64(
                "non-canonical trailing bits in 3-char tail".into(),
            ));
        }
        let n = (u32::from(vals[full]) << 18)
            | (u32::from(vals[full + 1]) << 12)
            | (u32::from(vals[full + 2]) << 6);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Cryptographic digests & human-verifiable vault security code
// ---------------------------------------------------------------------------

/// Compute the 8-byte integrity tag for an `xslms1:` message.
pub fn compute_integrity_tag(type_byte: u8, body_bytes: &[u8]) -> [u8; INTEGRITY_TAG_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(QR_TAG_DOMAIN);
    hasher.update(&[type_byte]);
    hasher.update(body_bytes);
    let digest = hasher.finalize();
    let mut tag = [0u8; INTEGRITY_TAG_LEN];
    tag.copy_from_slice(&digest.as_bytes()[..INTEGRITY_TAG_LEN]);
    tag
}

/// Compute the 32-byte Proof-of-Possession digest signed by a cosigner in Response (`r`) v1.
pub fn response_pop_digest(
    network: Network,
    session_id: &[u8; 8],
    initiator_pubkey: &[u8; PK_LEN],
    cosigner_pubkey: &[u8; PK_LEN],
) -> Hash32 {
    let mut data = Vec::with_capacity(1 + 8 + PK_LEN + PK_LEN);
    data.push(network_to_wire(network));
    data.extend_from_slice(session_id);
    data.extend_from_slice(initiator_pubkey);
    data.extend_from_slice(cosigner_pubkey);
    blake3_domain(POP_RESPONSE_DOMAIN, &data)
}

/// Compute the 32-byte Proof-of-Possession digest signed by a cosigner in legacy keypool
/// Response (`r`) v2, binding network, session, initiator key, index-0 cosigner key, and every
/// pre-derived key in `extra_pubkeys`.
pub fn response_pop_digest_v2(
    network: Network,
    session_id: &[u8; 8],
    initiator_pubkey: &[u8; PK_LEN],
    cosigner_pubkey: &[u8; PK_LEN],
    extra_pubkeys: &[[u8; PK_LEN]],
) -> Hash32 {
    let mut pool_hasher = blake3::Hasher::new();
    for pk in extra_pubkeys {
        pool_hasher.update(pk);
    }
    let pool_digest = *pool_hasher.finalize().as_bytes();
    let pool_size = (1usize + extra_pubkeys.len()) as u16;
    let mut data = Vec::with_capacity(1 + 8 + PK_LEN + PK_LEN + 2 + 32);
    data.push(network_to_wire(network));
    data.extend_from_slice(session_id);
    data.extend_from_slice(initiator_pubkey);
    data.extend_from_slice(cosigner_pubkey);
    data.extend_from_slice(&pool_size.to_le_bytes());
    data.extend_from_slice(&pool_digest);
    blake3_domain(POP_RESPONSE_V2_DOMAIN, &data)
}

/// Compute the 32-byte Proof-of-Possession digest signed by a cosigner in Response (`r`) v3,
/// cryptographically binding network, session, initiator key, index-0 cosigner key,
/// `cosigner_role`, sanitized `cosigner_label`, and every pre-derived key in `extra_pubkeys`.
pub fn response_pop_digest_v3(
    network: Network,
    session_id: &[u8; 8],
    initiator_pubkey: &[u8; PK_LEN],
    cosigner_pubkey: &[u8; PK_LEN],
    cosigner_role: CosignerRole,
    cosigner_label: &str,
    extra_pubkeys: &[[u8; PK_LEN]],
) -> Hash32 {
    let clean_label = sanitize_label(cosigner_label);
    let mut pool_hasher = blake3::Hasher::new();
    for pk in extra_pubkeys {
        pool_hasher.update(pk);
    }
    let pool_digest = *pool_hasher.finalize().as_bytes();
    let pool_size = (1usize + extra_pubkeys.len()) as u16;
    let mut data = Vec::with_capacity(1 + 8 + PK_LEN + PK_LEN + 1 + 1 + clean_label.len() + 2 + 32);
    data.push(network_to_wire(network));
    data.extend_from_slice(session_id);
    data.extend_from_slice(initiator_pubkey);
    data.extend_from_slice(cosigner_pubkey);
    data.push(cosigner_role.to_wire());
    data.push(clean_label.len() as u8);
    data.extend_from_slice(clean_label.as_bytes());
    data.extend_from_slice(&pool_size.to_le_bytes());
    data.extend_from_slice(&pool_digest);
    blake3_domain(POP_RESPONSE_V3_DOMAIN, &data)
}

/// Indicates whether a verified pairing Proof-of-Possession cryptographically authenticated
/// `cosigner_role` and `cosigner_label` (v3 `PairingResponse` / v2 `KeySharePayload`) or
/// verified via a legacy wire version whose PoP excluded display metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PopMetadataAuth {
    /// Metadata (`cosigner_role`, sanitized `cosigner_label`) is cryptographically bound into the PoP.
    Authenticated,
    /// Legacy v1/v2 `PairingResponse` or v1 `KeySharePayload`: key possession is proven, but
    /// `cosigner_role` and `cosigner_label` are unauthenticated and MUST NOT be trusted.
    UnauthenticatedLegacy,
}

/// Compute the 32-byte legacy Proof-of-Possession digest signed by a cosigner in Standalone Key
/// Share (`k`) v1 (does not bind `cosigner_role` or `cosigner_label`).
pub fn key_share_pop_digest(network: Network, cosigner_pubkey: &[u8; PK_LEN]) -> Hash32 {
    let mut data = Vec::with_capacity(1 + PK_LEN);
    data.push(network_to_wire(network));
    data.extend_from_slice(cosigner_pubkey);
    blake3_domain(POP_KEY_DOMAIN, &data)
}

/// Compute the 32-byte Proof-of-Possession digest signed by a cosigner in Standalone Key Share (`k`)
/// v2, cryptographically binding `(network, cosigner_pubkey, cosigner_role, sanitized cosigner_label)`.
pub fn key_share_pop_digest_v2(
    network: Network,
    cosigner_pubkey: &[u8; PK_LEN],
    cosigner_role: CosignerRole,
    cosigner_label: &str,
) -> Hash32 {
    let clean_label = sanitize_label(cosigner_label);
    let mut data = Vec::with_capacity(1 + PK_LEN + 1 + 1 + clean_label.len());
    data.push(network_to_wire(network));
    data.extend_from_slice(cosigner_pubkey);
    data.push(cosigner_role.to_wire());
    data.push(clean_label.len() as u8);
    data.extend_from_slice(clean_label.as_bytes());
    blake3_domain(POP_KEY_V2_DOMAIN, &data)
}

/// Compute the 8-digit human-verifiable Vault Security Code (`XXXX-XXXX`) from canonical
/// `(network, threshold, total_keys, addr_hash)`.
pub fn vault_security_code(
    network: Network,
    threshold: u8,
    total_keys: u8,
    addr_hash: &Hash32,
) -> String {
    let mut data = Vec::with_capacity(3 + 32);
    data.push(network_to_wire(network));
    data.push(threshold);
    data.push(total_keys);
    data.extend_from_slice(addr_hash);
    let fp = blake3_domain(FINGERPRINT_DOMAIN, &data);
    let hi = u32::from_be_bytes([fp[0], fp[1], fp[2], fp[3]]) % 10_000;
    let lo = u32::from_be_bytes([fp[4], fp[5], fp[6], fp[7]]) % 10_000;
    format!("{hi:04}-{lo:04}")
}

/// Compute `(addr_hash, bech32m_address, security_code)` for a validated `MultisigDescriptor`.
pub fn vault_identity_summary(
    network: Network,
    descriptor: &MultisigDescriptor,
) -> Result<(Hash32, String, String), MultisigQrError> {
    let addr_hash = descriptor
        .addr_hash()
        .map_err(|e| MultisigQrError::InvalidParams(e.to_string()))?;
    let bech32m = format_address_bech32m(network, ADDR_VERSION_MULTISIG_SQISIGN_L1, &addr_hash);
    let code = vault_security_code(
        network,
        descriptor.threshold,
        descriptor.pubkeys.len() as u8,
        &addr_hash,
    );
    Ok((addr_hash, bech32m, code))
}

// ---------------------------------------------------------------------------
// Wire messages (`i`, `r`, `v`, `k`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultCosignerEntry {
    pub role: CosignerRole,
    pub label: String,
    /// Index-0 SQIsign public key.
    pub pubkey: [u8; PK_LEN],
    /// Optional pre-derived SQIsign public keys for indices `1..pool_size`.
    pub extra_pubkeys: Vec<[u8; PK_LEN]>,
    /// Optional extra public keys beyond `pool_size` (for Paper Backup future pool extensions).
    pub backup_reserve: Vec<[u8; PK_LEN]>,
}

impl VaultCosignerEntry {
    pub fn single(role: CosignerRole, label: String, pubkey: [u8; PK_LEN]) -> Self {
        Self {
            role,
            label,
            pubkey,
            extra_pubkeys: Vec::new(),
            backup_reserve: Vec::new(),
        }
    }

    pub fn full_pool(&self) -> Vec<[u8; PK_LEN]> {
        let mut out = Vec::with_capacity(1 + self.extra_pubkeys.len());
        out.push(self.pubkey);
        out.extend_from_slice(&self.extra_pubkeys);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingInvite {
    pub network: Network,
    pub session_id: [u8; 8],
    pub threshold: u8,
    pub total_keys: u8,
    pub vault_name: String,
    pub initiator_role: CosignerRole,
    pub initiator_label: String,
    pub initiator_pubkey: [u8; PK_LEN],
    pub callback_url: Option<String>,
    /// Multisig HD account number (`0` for default / v1).
    pub account: u32,
    /// Requested pre-derived address pool size (`0` or `1` = legacy v1 single-address; `>= 2` = v2).
    pub pool_size: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingResponse {
    pub network: Network,
    pub session_id: [u8; 8],
    pub cosigner_role: CosignerRole,
    pub cosigner_label: String,
    pub cosigner_pubkey: [u8; PK_LEN],
    pub pop_sig: [u8; SIG_LEN],
    /// Pre-derived SQIsign public keys for indices `1..pool_size` (empty for v1).
    pub extra_pubkeys: Vec<[u8; PK_LEN]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalVaultPayload {
    pub network: Network,
    pub session_id: [u8; 8],
    pub threshold: u8,
    pub vault_name: String,
    /// Always strictly sorted ascending by `pubkey` (unsigned byte order).
    pub cosigners: Vec<VaultCosignerEntry>,
    /// Multisig HD account number (`0` for default / v1).
    pub account: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySharePayload {
    /// Wire version (`1` = legacy v1 PoP without role/label; `2` = v2 metadata-bound PoP).
    pub version: u8,
    pub network: Network,
    pub cosigner_role: CosignerRole,
    pub cosigner_label: String,
    pub cosigner_pubkey: [u8; PK_LEN],
    pub pop_sig: [u8; SIG_LEN],
}

/// Type `p` — Compact binary `PartialTx` cosign request / partially-signed vault spend.
///
/// Compresses vault inputs, vault change outputs, and multisig cosigner signatures by referencing
/// the bundled `multisig_descriptors` table so a typical 2-of-3 spend with 1 desktop signature
/// encodes into ~715 chars (QR Version 16-L) for instant phone scanning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CosignRequestPayload {
    pub network: Network,
    pub partial_tx: PartialTx,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MultisigQrMessage {
    Invite(PairingInvite),
    Response(PairingResponse),
    FinalVault(FinalVaultPayload),
    KeyShare(KeySharePayload),
    CosignRequest(CosignRequestPayload),
}

// Binary cursor helper
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, MultisigQrError> {
        if self.pos >= self.buf.len() {
            return Err(MultisigQrError::UnexpectedEof);
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_u16_le(&mut self) -> Result<u16, MultisigQrError> {
        let arr = self.read_array::<2>()?;
        Ok(u16::from_le_bytes(arr))
    }

    fn read_u32_le(&mut self) -> Result<u32, MultisigQrError> {
        let arr = self.read_array::<4>()?;
        Ok(u32::from_le_bytes(arr))
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], MultisigQrError> {
        if self.pos + N > self.buf.len() {
            return Err(MultisigQrError::UnexpectedEof);
        }
        let mut arr = [0u8; N];
        arr.copy_from_slice(&self.buf[self.pos..self.pos + N]);
        self.pos += N;
        Ok(arr)
    }

    fn read_label(&mut self) -> Result<String, MultisigQrError> {
        let len = self.read_u8()? as usize;
        if len > MAX_LABEL_BYTES {
            return Err(MultisigQrError::InvalidLabel(format!(
                "label length {len} > {MAX_LABEL_BYTES}"
            )));
        }
        if self.pos + len > self.buf.len() {
            return Err(MultisigQrError::UnexpectedEof);
        }
        let slice = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        let s = std::str::from_utf8(slice)
            .map_err(|_| MultisigQrError::InvalidLabel("invalid UTF-8".into()))?;
        validate_label(s)?;
        Ok(s.to_owned())
    }

    fn read_callback_url(&mut self) -> Result<Option<String>, MultisigQrError> {
        let len = self.read_u8()? as usize;
        if len > MAX_CALLBACK_URL_BYTES {
            return Err(MultisigQrError::InvalidCallbackUrl(format!(
                "length {len} > {MAX_CALLBACK_URL_BYTES}"
            )));
        }
        if self.pos + len > self.buf.len() {
            return Err(MultisigQrError::UnexpectedEof);
        }
        let slice = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        if len == 0 {
            return Ok(None);
        }
        let s = std::str::from_utf8(slice)
            .map_err(|_| MultisigQrError::InvalidCallbackUrl("invalid UTF-8".into()))?;
        validate_callback_url(s)?;
        Ok(Some(s.to_owned()))
    }

    fn ensure_eof(&self) -> Result<(), MultisigQrError> {
        if self.pos != self.buf.len() {
            return Err(MultisigQrError::TrailingBytes);
        }
        Ok(())
    }
}

fn write_label(out: &mut Vec<u8>, label: &str) -> Result<(), MultisigQrError> {
    validate_label(label)?;
    out.push(label.len() as u8);
    out.extend_from_slice(label.as_bytes());
    Ok(())
}

fn write_callback_url(out: &mut Vec<u8>, url: Option<&str>) -> Result<(), MultisigQrError> {
    match url {
        None | Some("") => {
            out.push(0);
            Ok(())
        }
        Some(u) => {
            validate_callback_url(u)?;
            out.push(u.len() as u8);
            out.extend_from_slice(u.as_bytes());
            Ok(())
        }
    }
}

fn wrap_payload(type_byte: u8, mut body: Vec<u8>) -> String {
    let tag = compute_integrity_tag(type_byte, &body);
    body.extend_from_slice(&tag);
    format!(
        "{XSLMS_PREFIX}:{}:{}",
        type_byte as char,
        base64url_encode(&body)
    )
}

impl PairingInvite {
    pub fn effective_pool_size(&self) -> u16 {
        self.pool_size.max(1)
    }

    pub fn validate(&self) -> Result<(), MultisigQrError> {
        if self.session_id == [0u8; 8] {
            return Err(MultisigQrError::InvalidParams(
                "invite session_id must be non-zero".into(),
            ));
        }
        if self.total_keys == 0 || (self.total_keys as usize) > MAX_MULTISIG_KEYS {
            return Err(MultisigQrError::InvalidParams(format!(
                "total_keys {} out of range 1..={MAX_MULTISIG_KEYS}",
                self.total_keys
            )));
        }
        if self.threshold == 0 || self.threshold > self.total_keys {
            return Err(MultisigQrError::InvalidParams(format!(
                "threshold {} out of range 1..={}",
                self.threshold, self.total_keys
            )));
        }
        if u32::from(self.effective_pool_size()) > MAX_VAULT_POOL_SIZE {
            return Err(MultisigQrError::InvalidParams(format!(
                "pool_size {} exceeds max {MAX_VAULT_POOL_SIZE}",
                self.pool_size
            )));
        }
        validate_label(&self.vault_name)?;
        validate_label(&self.initiator_label)?;
        if let Some(url) = &self.callback_url {
            validate_callback_url(url)?;
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<String, MultisigQrError> {
        self.validate()?;
        let is_v2 = self.account != 0 || self.effective_pool_size() > 1;
        let mut body = Vec::with_capacity(148);
        body.push(if is_v2 {
            XSLMS_VERSION_POOL
        } else {
            XSLMS_VERSION
        });
        body.push(network_to_wire(self.network));
        body.extend_from_slice(&self.session_id);
        body.push(self.threshold);
        body.push(self.total_keys);
        write_label(&mut body, &self.vault_name)?;
        body.push(self.initiator_role.to_wire());
        write_label(&mut body, &self.initiator_label)?;
        body.extend_from_slice(&self.initiator_pubkey);
        write_callback_url(&mut body, self.callback_url.as_deref())?;
        if is_v2 {
            body.extend_from_slice(&self.account.to_le_bytes());
            body.extend_from_slice(&self.effective_pool_size().to_le_bytes());
        }
        Ok(wrap_payload(b'i', body))
    }

    fn decode_body(body: &[u8]) -> Result<Self, MultisigQrError> {
        let mut r = Reader::new(body);
        let ver = r.read_u8()?;
        if ver != XSLMS_VERSION && ver != XSLMS_VERSION_POOL {
            return Err(MultisigQrError::UnsupportedVersion(ver));
        }
        let network = network_from_wire(r.read_u8()?)?;
        let session_id = r.read_array::<8>()?;
        let threshold = r.read_u8()?;
        let total_keys = r.read_u8()?;
        let vault_name = r.read_label()?;
        let initiator_role = CosignerRole::from_wire(r.read_u8()?)?;
        let initiator_label = r.read_label()?;
        let initiator_pubkey = r.read_array::<PK_LEN>()?;
        let callback_url = r.read_callback_url()?;
        let (account, pool_size) = if ver == XSLMS_VERSION_POOL {
            let acc = r.read_u32_le()?;
            let ps = r.read_u16_le()?;
            if ps == 0 {
                return Err(MultisigQrError::InvalidParams(
                    "v2 invite pool_size must be >= 1".into(),
                ));
            }
            (acc, ps)
        } else {
            (0, 1)
        };
        r.ensure_eof()?;
        let invite = Self {
            network,
            session_id,
            threshold,
            total_keys,
            vault_name,
            initiator_role,
            initiator_label,
            initiator_pubkey,
            callback_url,
            account,
            pool_size,
        };
        invite.validate()?;
        Ok(invite)
    }
}

impl PairingResponse {
    /// Construct and sign a v1 single-key `PairingResponse` (`r`) bound to
    /// `(network, session_id, initiator_pubkey)`.
    pub fn create_signed(
        network: Network,
        session_id: [u8; 8],
        initiator_pubkey: &[u8; PK_LEN],
        cosigner_role: CosignerRole,
        cosigner_label: String,
        cosigner_pubkey: [u8; PK_LEN],
        cosigner_sk: &[u8],
    ) -> Result<Self, MultisigQrError> {
        Self::create_signed_with_pool(
            network,
            session_id,
            initiator_pubkey,
            cosigner_role,
            cosigner_label,
            cosigner_pubkey,
            cosigner_sk,
            Vec::new(),
        )
    }

    /// Construct and sign a v3 metadata-bound `PairingResponse` (`r`) covering
    /// `(network, session_id, initiator_pubkey, cosigner_role, cosigner_label, extra_pubkeys)`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed_with_pool(
        network: Network,
        session_id: [u8; 8],
        initiator_pubkey: &[u8; PK_LEN],
        cosigner_role: CosignerRole,
        cosigner_label: String,
        cosigner_pubkey: [u8; PK_LEN],
        cosigner_sk: &[u8],
        extra_pubkeys: Vec<[u8; PK_LEN]>,
    ) -> Result<Self, MultisigQrError> {
        if session_id == [0u8; 8] {
            return Err(MultisigQrError::InvalidParams(
                "response session_id must be non-zero".into(),
            ));
        }
        if 1 + extra_pubkeys.len() > MAX_VAULT_POOL_SIZE as usize {
            return Err(MultisigQrError::InvalidParams(format!(
                "response pool_size {} exceeds max {MAX_VAULT_POOL_SIZE}",
                1 + extra_pubkeys.len()
            )));
        }
        validate_label(&cosigner_label)?;
        let cosigner_label = sanitize_label(&cosigner_label);
        let digest = response_pop_digest_v3(
            network,
            &session_id,
            initiator_pubkey,
            &cosigner_pubkey,
            cosigner_role,
            &cosigner_label,
            &extra_pubkeys,
        );
        let pop_sig = sign_message(cosigner_sk, &digest)
            .map_err(|e| MultisigQrError::SigningFailed(e.to_string()))?;
        Ok(Self {
            network,
            session_id,
            cosigner_role,
            cosigner_label,
            cosigner_pubkey,
            pop_sig,
            extra_pubkeys,
        })
    }

    pub fn pool_size(&self) -> usize {
        1 + self.extra_pubkeys.len()
    }

    pub fn full_pubkey_pool(&self) -> Vec<[u8; PK_LEN]> {
        let mut out = Vec::with_capacity(1 + self.extra_pubkeys.len());
        out.push(self.cosigner_pubkey);
        out.extend_from_slice(&self.extra_pubkeys);
        out
    }

    pub fn validate_structure(&self) -> Result<(), MultisigQrError> {
        if self.session_id == [0u8; 8] {
            return Err(MultisigQrError::InvalidParams(
                "response session_id must be non-zero".into(),
            ));
        }
        if self.pool_size() > MAX_VAULT_POOL_SIZE as usize {
            return Err(MultisigQrError::InvalidParams(format!(
                "response pool_size {} exceeds max {MAX_VAULT_POOL_SIZE}",
                self.pool_size()
            )));
        }
        validate_label(&self.cosigner_label)?;
        Ok(())
    }

    /// Cryptographically verify this response against the active desktop pairing session:
    /// cheap structural/network/session checks first, then index-0 SQIsign curve check, then
    /// v3 Proof-of-Possession signature (binding `cosigner_role`, sanitized `cosigner_label`, and
    /// `extra_pubkeys` digest), and ONLY AFTER PoP succeeds, SQIsign curve checks on `extra_pubkeys`.
    pub fn verify_for_session(
        &self,
        expected_network: Network,
        expected_session_id: &[u8; 8],
        initiator_pubkey: &[u8; PK_LEN],
    ) -> Result<(), MultisigQrError> {
        self.validate_structure()?;
        if self.network != expected_network {
            return Err(MultisigQrError::NetworkMismatch {
                expected: expected_network,
                got: self.network,
            });
        }
        if &self.session_id != expected_session_id {
            return Err(MultisigQrError::SessionMismatch);
        }
        validate_public_key_curve(&self.cosigner_pubkey)
            .map_err(|_| MultisigQrError::InvalidPublicKeyCurve)?;
        let digest = response_pop_digest_v3(
            self.network,
            &self.session_id,
            initiator_pubkey,
            &self.cosigner_pubkey,
            self.cosigner_role,
            &self.cosigner_label,
            &self.extra_pubkeys,
        );
        verify_signature(&self.cosigner_pubkey, &digest, &self.pop_sig)
            .map_err(|_| MultisigQrError::InvalidProofOfPossession)?;
        for pk in &self.extra_pubkeys {
            validate_public_key_curve(pk).map_err(|_| MultisigQrError::InvalidPublicKeyCurve)?;
        }
        Ok(())
    }

    /// Explicitly verify a legacy v1/v2 `PairingResponse` whose PoP did not bind `cosigner_role`
    /// or `cosigner_label`. Callers using this path MUST treat `cosigner_role`/`cosigner_label` as
    /// unauthenticated display hints.
    pub fn verify_for_session_legacy(
        &self,
        expected_network: Network,
        expected_session_id: &[u8; 8],
        initiator_pubkey: &[u8; PK_LEN],
    ) -> Result<(), MultisigQrError> {
        self.validate_structure()?;
        if self.network != expected_network {
            return Err(MultisigQrError::NetworkMismatch {
                expected: expected_network,
                got: self.network,
            });
        }
        if &self.session_id != expected_session_id {
            return Err(MultisigQrError::SessionMismatch);
        }
        validate_public_key_curve(&self.cosigner_pubkey)
            .map_err(|_| MultisigQrError::InvalidPublicKeyCurve)?;
        let digest = if self.extra_pubkeys.is_empty() {
            response_pop_digest(
                self.network,
                &self.session_id,
                initiator_pubkey,
                &self.cosigner_pubkey,
            )
        } else {
            response_pop_digest_v2(
                self.network,
                &self.session_id,
                initiator_pubkey,
                &self.cosigner_pubkey,
                &self.extra_pubkeys,
            )
        };
        verify_signature(&self.cosigner_pubkey, &digest, &self.pop_sig)
            .map_err(|_| MultisigQrError::InvalidProofOfPossession)?;
        for pk in &self.extra_pubkeys {
            validate_public_key_curve(pk).map_err(|_| MultisigQrError::InvalidPublicKeyCurve)?;
        }
        Ok(())
    }

    /// Verify a `PairingResponse` supporting both modern v3 (metadata-bound) and legacy v1/v2
    /// phone builds, returning [`PopMetadataAuth`] so callers know whether `cosigner_role` and
    /// `cosigner_label` were cryptographically signed.
    ///
    /// Because v3 uses a distinct BLAKE3 domain (`scruple-ms-pop-v3`), a v3 response with tampered
    /// `cosigner_role` or `cosigner_label` can NEVER verify under legacy v1/v2 (no downgrade).
    pub fn verify_for_session_compat(
        &self,
        expected_network: Network,
        expected_session_id: &[u8; 8],
        initiator_pubkey: &[u8; PK_LEN],
    ) -> Result<PopMetadataAuth, MultisigQrError> {
        self.validate_structure()?;
        if self.network != expected_network {
            return Err(MultisigQrError::NetworkMismatch {
                expected: expected_network,
                got: self.network,
            });
        }
        if &self.session_id != expected_session_id {
            return Err(MultisigQrError::SessionMismatch);
        }
        validate_public_key_curve(&self.cosigner_pubkey)
            .map_err(|_| MultisigQrError::InvalidPublicKeyCurve)?;

        let v3_digest = response_pop_digest_v3(
            self.network,
            &self.session_id,
            initiator_pubkey,
            &self.cosigner_pubkey,
            self.cosigner_role,
            &self.cosigner_label,
            &self.extra_pubkeys,
        );
        let auth = if verify_signature(&self.cosigner_pubkey, &v3_digest, &self.pop_sig).is_ok() {
            PopMetadataAuth::Authenticated
        } else {
            let legacy_digest = if self.extra_pubkeys.is_empty() {
                response_pop_digest(
                    self.network,
                    &self.session_id,
                    initiator_pubkey,
                    &self.cosigner_pubkey,
                )
            } else {
                response_pop_digest_v2(
                    self.network,
                    &self.session_id,
                    initiator_pubkey,
                    &self.cosigner_pubkey,
                    &self.extra_pubkeys,
                )
            };
            verify_signature(&self.cosigner_pubkey, &legacy_digest, &self.pop_sig)
                .map_err(|_| MultisigQrError::InvalidProofOfPossession)?;
            PopMetadataAuth::UnauthenticatedLegacy
        };

        for pk in &self.extra_pubkeys {
            validate_public_key_curve(pk).map_err(|_| MultisigQrError::InvalidPublicKeyCurve)?;
        }
        Ok(auth)
    }

    pub fn encode(&self) -> Result<String, MultisigQrError> {
        self.validate_structure()?;
        let mut body = Vec::with_capacity(302 + self.extra_pubkeys.len() * PK_LEN);
        body.push(XSLMS_VERSION_POP_V3);
        body.push(network_to_wire(self.network));
        body.extend_from_slice(&self.session_id);
        body.push(self.cosigner_role.to_wire());
        write_label(&mut body, &self.cosigner_label)?;
        body.extend_from_slice(&self.cosigner_pubkey);
        body.extend_from_slice(&self.pop_sig);
        let count = u16::try_from(self.extra_pubkeys.len())
            .map_err(|_| MultisigQrError::InvalidParams("extra_pubkeys exceeds u16::MAX".into()))?;
        body.extend_from_slice(&count.to_le_bytes());
        for pk in &self.extra_pubkeys {
            body.extend_from_slice(pk);
        }
        Ok(wrap_payload(b'r', body))
    }

    fn decode_body(body: &[u8]) -> Result<Self, MultisigQrError> {
        let mut r = Reader::new(body);
        let ver = r.read_u8()?;
        if ver != XSLMS_VERSION && ver != XSLMS_VERSION_POOL && ver != XSLMS_VERSION_POP_V3 {
            return Err(MultisigQrError::UnsupportedVersion(ver));
        }
        let network = network_from_wire(r.read_u8()?)?;
        let session_id = r.read_array::<8>()?;
        let cosigner_role = CosignerRole::from_wire(r.read_u8()?)?;
        let cosigner_label = r.read_label()?;
        let cosigner_pubkey = r.read_array::<PK_LEN>()?;
        let pop_sig = r.read_array::<SIG_LEN>()?;
        let extra_pubkeys = if ver == XSLMS_VERSION_POOL || ver == XSLMS_VERSION_POP_V3 {
            let count = r.read_u16_le()? as usize;
            if 1 + count > MAX_VAULT_POOL_SIZE as usize {
                return Err(MultisigQrError::InvalidParams(format!(
                    "response pool_size {} exceeds max {MAX_VAULT_POOL_SIZE}",
                    1 + count
                )));
            }
            let needed_bytes = count
                .checked_mul(PK_LEN)
                .ok_or(MultisigQrError::UnexpectedEof)?;
            if needed_bytes > r.remaining() {
                return Err(MultisigQrError::UnexpectedEof);
            }
            let mut extra = Vec::with_capacity(count);
            for _ in 0..count {
                extra.push(r.read_array::<PK_LEN>()?);
            }
            extra
        } else {
            Vec::new()
        };
        r.ensure_eof()?;
        let resp = Self {
            network,
            session_id,
            cosigner_role,
            cosigner_label,
            cosigner_pubkey,
            pop_sig,
            extra_pubkeys,
        };
        resp.validate_structure()?;
        Ok(resp)
    }
}

impl FinalVaultPayload {
    /// Construct a canonical `FinalVaultPayload`, sorting `cosigners` strictly ascending by
    /// index-0 `pubkey`.
    pub fn new(
        network: Network,
        session_id: [u8; 8],
        threshold: u8,
        vault_name: String,
        cosigners: Vec<VaultCosignerEntry>,
    ) -> Result<Self, MultisigQrError> {
        Self::new_with_account(network, session_id, threshold, vault_name, 0, cosigners)
    }

    /// Construct a canonical `FinalVaultPayload` with an explicit multisig HD `account`.
    pub fn new_with_account(
        network: Network,
        session_id: [u8; 8],
        threshold: u8,
        vault_name: String,
        account: u32,
        mut cosigners: Vec<VaultCosignerEntry>,
    ) -> Result<Self, MultisigQrError> {
        cosigners.sort_by_key(|c| c.pubkey);
        let payload = Self {
            network,
            session_id,
            threshold,
            vault_name,
            cosigners,
            account,
        };
        payload.validate()?;
        Ok(payload)
    }

    pub fn pool_size(&self) -> u32 {
        self.cosigners
            .first()
            .map(|c| 1 + c.extra_pubkeys.len() as u32)
            .unwrap_or(1)
    }

    pub fn validate(&self) -> Result<(), MultisigQrError> {
        if self.cosigners.is_empty() || self.cosigners.len() > MAX_MULTISIG_KEYS {
            return Err(MultisigQrError::InvalidParams(format!(
                "cosigner count {} out of range 1..={MAX_MULTISIG_KEYS}",
                self.cosigners.len()
            )));
        }
        if self.threshold == 0 || (self.threshold as usize) > self.cosigners.len() {
            return Err(MultisigQrError::InvalidParams(format!(
                "threshold {} out of range 1..={}",
                self.threshold,
                self.cosigners.len()
            )));
        }
        validate_label(&self.vault_name)?;
        let expected_extra = self.cosigners[0].extra_pubkeys.len();
        if 1 + expected_extra > MAX_VAULT_POOL_SIZE as usize {
            return Err(MultisigQrError::InvalidParams(format!(
                "vault pool_size {} exceeds max {MAX_VAULT_POOL_SIZE}",
                1 + expected_extra
            )));
        }
        let mut total_pubkeys = 0usize;
        for c in &self.cosigners {
            validate_label(&c.label)?;
            if c.extra_pubkeys.len() != expected_extra {
                return Err(MultisigQrError::InvalidParams(format!(
                    "mismatched cosigner pool sizes ({} vs {})",
                    1 + c.extra_pubkeys.len(),
                    1 + expected_extra
                )));
            }
            let per_cosigner = 1usize
                .saturating_add(expected_extra)
                .saturating_add(c.backup_reserve.len());
            if per_cosigner > MAX_VAULT_POOL_SIZE as usize {
                return Err(MultisigQrError::InvalidParams(
                    "vault pool_size + backup_reserve exceeds max".into(),
                ));
            }
            total_pubkeys = total_pubkeys.saturating_add(per_cosigner);
            if total_pubkeys > MAX_FINAL_VAULT_TOTAL_PUBKEYS {
                return Err(MultisigQrError::InvalidParams(format!(
                    "vault total public keys {total_pubkeys} exceeds max {MAX_FINAL_VAULT_TOTAL_PUBKEYS}"
                )));
            }
        }
        for w in self.cosigners.windows(2) {
            if w[0].pubkey >= w[1].pubkey {
                return Err(MultisigQrError::InvalidParams(
                    "vault cosigners must be strictly sorted ascending by pubkey without duplicates"
                        .into(),
                ));
            }
        }
        // Also enforce per-index pubkey uniqueness across all cosigners for every rotated index
        // (`1..pool_size`) so no duplicate key in a pool can break rotated descriptor derivation.
        for extra_idx in 0..expected_extra {
            for (i, c_i) in self.cosigners.iter().enumerate() {
                let pk_i = c_i.extra_pubkeys[extra_idx];
                for c_j in &self.cosigners[(i + 1)..] {
                    if pk_i == c_j.extra_pubkeys[extra_idx] {
                        return Err(MultisigQrError::InvalidParams(format!(
                            "duplicate cosigner public key at rotated pool index {}",
                            extra_idx + 1
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    /// Run `validate_public_key_curve` on every cosigner pubkey (and all keypool / reserve keys),
    /// enforcing cheap structural/count bounds and index-0 curves first before iterating
    /// `extra_pubkeys` and `backup_reserve`.
    pub fn validate_pubkeys(&self) -> Result<(), MultisigQrError> {
        self.validate()?;
        for c in &self.cosigners {
            validate_public_key_curve(&c.pubkey)
                .map_err(|_| MultisigQrError::InvalidPublicKeyCurve)?;
        }
        for c in &self.cosigners {
            for pk in &c.extra_pubkeys {
                validate_public_key_curve(pk)
                    .map_err(|_| MultisigQrError::InvalidPublicKeyCurve)?;
            }
            for pk in &c.backup_reserve {
                validate_public_key_curve(pk)
                    .map_err(|_| MultisigQrError::InvalidPublicKeyCurve)?;
            }
        }
        Ok(())
    }

    pub fn descriptor(&self) -> Result<MultisigDescriptor, MultisigQrError> {
        self.validate()?;
        let pubkeys: Vec<[u8; PK_LEN]> = self.cosigners.iter().map(|c| c.pubkey).collect();
        MultisigDescriptor::new(self.threshold, pubkeys)
            .map_err(|e| MultisigQrError::InvalidParams(e.to_string()))
    }

    pub fn addr_hash(&self) -> Result<Hash32, MultisigQrError> {
        self.validate()?;
        let pubkeys: Vec<[u8; PK_LEN]> = self.cosigners.iter().map(|c| c.pubkey).collect();
        multisig_address_hash(self.threshold, &pubkeys)
            .map_err(|e| MultisigQrError::InvalidParams(e.to_string()))
    }

    pub fn bech32m_address(&self) -> Result<String, MultisigQrError> {
        let hash = self.addr_hash()?;
        Ok(format_address_bech32m(
            self.network,
            ADDR_VERSION_MULTISIG_SQISIGN_L1,
            &hash,
        ))
    }

    pub fn security_code(&self) -> Result<String, MultisigQrError> {
        let hash = self.addr_hash()?;
        Ok(vault_security_code(
            self.network,
            self.threshold,
            self.cosigners.len() as u8,
            &hash,
        ))
    }

    pub fn encode(&self) -> Result<String, MultisigQrError> {
        self.validate()?;
        let is_v2 = self.account != 0
            || self
                .cosigners
                .iter()
                .any(|c| !c.extra_pubkeys.is_empty() || !c.backup_reserve.is_empty());
        let extra_len = self.cosigners[0].extra_pubkeys.len();
        let total_reserve: usize = self.cosigners.iter().map(|c| c.backup_reserve.len()).sum();
        let mut body = Vec::with_capacity(
            64 + self.cosigners.len() * ((1 + extra_len) * PK_LEN + 24) + total_reserve * PK_LEN,
        );
        body.push(if is_v2 {
            XSLMS_VERSION_POOL
        } else {
            XSLMS_VERSION
        });
        body.push(network_to_wire(self.network));
        body.extend_from_slice(&self.session_id);
        body.push(self.threshold);
        body.push(self.cosigners.len() as u8);
        write_label(&mut body, &self.vault_name)?;
        if is_v2 {
            let pool_size_u16 = u16::try_from(1 + extra_len)
                .map_err(|_| MultisigQrError::InvalidParams("pool_size exceeds u16::MAX".into()))?;
            body.extend_from_slice(&self.account.to_le_bytes());
            body.extend_from_slice(&pool_size_u16.to_le_bytes());
            for c in &self.cosigners {
                body.push(c.role.to_wire());
                write_label(&mut body, &c.label)?;
                body.extend_from_slice(&c.pubkey);
                for pk in &c.extra_pubkeys {
                    body.extend_from_slice(pk);
                }
                let res_len = u16::try_from(c.backup_reserve.len()).map_err(|_| {
                    MultisigQrError::InvalidParams("backup_reserve exceeds u16::MAX".into())
                })?;
                body.extend_from_slice(&res_len.to_le_bytes());
                for pk in &c.backup_reserve {
                    body.extend_from_slice(pk);
                }
            }
        } else {
            for c in &self.cosigners {
                body.push(c.role.to_wire());
                write_label(&mut body, &c.label)?;
                body.extend_from_slice(&c.pubkey);
            }
        }
        Ok(wrap_payload(b'v', body))
    }

    fn decode_body(body: &[u8]) -> Result<Self, MultisigQrError> {
        let mut r = Reader::new(body);
        let ver = r.read_u8()?;
        if ver != XSLMS_VERSION && ver != XSLMS_VERSION_POOL {
            return Err(MultisigQrError::UnsupportedVersion(ver));
        }
        let network = network_from_wire(r.read_u8()?)?;
        let session_id = r.read_array::<8>()?;
        let threshold = r.read_u8()?;
        let total_keys = r.read_u8()?;
        if total_keys == 0 || (total_keys as usize) > MAX_MULTISIG_KEYS {
            return Err(MultisigQrError::InvalidParams(format!(
                "total_keys {total_keys} out of range 1..={MAX_MULTISIG_KEYS}"
            )));
        }
        let vault_name = r.read_label()?;
        let (account, pool_size) = if ver == XSLMS_VERSION_POOL {
            let acc = r.read_u32_le()?;
            let ps = r.read_u16_le()? as usize;
            if ps == 0 || ps > MAX_VAULT_POOL_SIZE as usize {
                return Err(MultisigQrError::InvalidParams(format!(
                    "v2 vault pool_size {ps} out of range 1..={MAX_VAULT_POOL_SIZE}"
                )));
            }
            (acc, ps)
        } else {
            (0, 1)
        };
        let mut cosigners = Vec::with_capacity(total_keys as usize);
        let mut total_pubkeys = 0usize;
        for _ in 0..total_keys {
            let role = CosignerRole::from_wire(r.read_u8()?)?;
            let label = r.read_label()?;
            let pubkey = r.read_array::<PK_LEN>()?;
            let (extra_pubkeys, backup_reserve) = if ver == XSLMS_VERSION_POOL {
                let extra_count = pool_size - 1;
                let extra_bytes = extra_count
                    .checked_mul(PK_LEN)
                    .ok_or(MultisigQrError::UnexpectedEof)?;
                if extra_bytes > r.remaining() {
                    return Err(MultisigQrError::UnexpectedEof);
                }
                total_pubkeys = total_pubkeys.saturating_add(pool_size);
                if total_pubkeys > MAX_FINAL_VAULT_TOTAL_PUBKEYS {
                    return Err(MultisigQrError::InvalidParams(format!(
                        "v2 vault total public keys {total_pubkeys} exceeds max {MAX_FINAL_VAULT_TOTAL_PUBKEYS}"
                    )));
                }
                let mut extra = Vec::with_capacity(extra_count);
                for _ in 0..extra_count {
                    extra.push(r.read_array::<PK_LEN>()?);
                }
                let res_count = r.read_u16_le()? as usize;
                if pool_size + res_count > MAX_VAULT_POOL_SIZE as usize {
                    return Err(MultisigQrError::InvalidParams(
                        "v2 vault backup_reserve exceeds max".into(),
                    ));
                }
                total_pubkeys = total_pubkeys.saturating_add(res_count);
                if total_pubkeys > MAX_FINAL_VAULT_TOTAL_PUBKEYS {
                    return Err(MultisigQrError::InvalidParams(format!(
                        "v2 vault total public keys {total_pubkeys} exceeds max {MAX_FINAL_VAULT_TOTAL_PUBKEYS}"
                    )));
                }
                let res_bytes = res_count
                    .checked_mul(PK_LEN)
                    .ok_or(MultisigQrError::UnexpectedEof)?;
                if res_bytes > r.remaining() {
                    return Err(MultisigQrError::UnexpectedEof);
                }
                let mut reserve = Vec::with_capacity(res_count);
                for _ in 0..res_count {
                    reserve.push(r.read_array::<PK_LEN>()?);
                }
                (extra, reserve)
            } else {
                total_pubkeys = total_pubkeys.saturating_add(1);
                (Vec::new(), Vec::new())
            };
            cosigners.push(VaultCosignerEntry {
                role,
                label,
                pubkey,
                extra_pubkeys,
                backup_reserve,
            });
        }
        r.ensure_eof()?;
        let payload = Self {
            network,
            session_id,
            threshold,
            vault_name,
            cosigners,
            account,
        };
        payload.validate()?;
        Ok(payload)
    }
}

impl KeySharePayload {
    /// Construct and sign a v2 metadata-bound standalone `KeySharePayload` (`k`) covering
    /// `(network, cosigner_pubkey, cosigner_role, sanitized cosigner_label)`.
    pub fn create_signed(
        network: Network,
        cosigner_role: CosignerRole,
        cosigner_label: String,
        cosigner_pubkey: [u8; PK_LEN],
        cosigner_sk: &[u8],
    ) -> Result<Self, MultisigQrError> {
        validate_label(&cosigner_label)?;
        let cosigner_label = sanitize_label(&cosigner_label);
        let digest =
            key_share_pop_digest_v2(network, &cosigner_pubkey, cosigner_role, &cosigner_label);
        let pop_sig = sign_message(cosigner_sk, &digest)
            .map_err(|e| MultisigQrError::SigningFailed(e.to_string()))?;
        Ok(Self {
            version: XSLMS_VERSION_KEY_SHARE_V2,
            network,
            cosigner_role,
            cosigner_label,
            cosigner_pubkey,
            pop_sig,
        })
    }

    /// Strictly verify a v2 metadata-bound `KeySharePayload` (`version == 2`), rejecting
    /// legacy v1 payloads and any tampered `cosigner_role`/`cosigner_label`.
    pub fn verify_for_network(&self, expected_network: Network) -> Result<(), MultisigQrError> {
        match self.verify_for_network_compat(expected_network)? {
            PopMetadataAuth::Authenticated => Ok(()),
            PopMetadataAuth::UnauthenticatedLegacy => {
                Err(MultisigQrError::InvalidProofOfPossession)
            }
        }
    }

    /// Verify a `KeySharePayload` supporting both v2 (metadata-bound) and legacy v1 payloads.
    ///
    /// - When `version == 2`, strictly verifies `key_share_pop_digest_v2` (ZERO fallback to v1).
    /// - When `version == 1`, verifies legacy `key_share_pop_digest` and returns
    ///   [`PopMetadataAuth::UnauthenticatedLegacy`] so callers do not trust `cosigner_role`/`cosigner_label`.
    ///   Because v2 uses a distinct BLAKE3 domain (`scruple-ms-key-v2`), downgrading a v2 payload's
    ///   version byte to `1` fails PoP verification.
    pub fn verify_for_network_compat(
        &self,
        expected_network: Network,
    ) -> Result<PopMetadataAuth, MultisigQrError> {
        validate_label(&self.cosigner_label)?;
        if self.network != expected_network {
            return Err(MultisigQrError::NetworkMismatch {
                expected: expected_network,
                got: self.network,
            });
        }
        validate_public_key_curve(&self.cosigner_pubkey)
            .map_err(|_| MultisigQrError::InvalidPublicKeyCurve)?;
        match self.version {
            XSLMS_VERSION_KEY_SHARE_V2 => {
                let digest = key_share_pop_digest_v2(
                    self.network,
                    &self.cosigner_pubkey,
                    self.cosigner_role,
                    &self.cosigner_label,
                );
                verify_signature(&self.cosigner_pubkey, &digest, &self.pop_sig)
                    .map_err(|_| MultisigQrError::InvalidProofOfPossession)?;
                Ok(PopMetadataAuth::Authenticated)
            }
            XSLMS_VERSION => {
                let digest = key_share_pop_digest(self.network, &self.cosigner_pubkey);
                verify_signature(&self.cosigner_pubkey, &digest, &self.pop_sig)
                    .map_err(|_| MultisigQrError::InvalidProofOfPossession)?;
                Ok(PopMetadataAuth::UnauthenticatedLegacy)
            }
            other => Err(MultisigQrError::UnsupportedVersion(other)),
        }
    }

    pub fn encode(&self) -> Result<String, MultisigQrError> {
        if self.version != XSLMS_VERSION && self.version != XSLMS_VERSION_KEY_SHARE_V2 {
            return Err(MultisigQrError::UnsupportedVersion(self.version));
        }
        validate_label(&self.cosigner_label)?;
        let mut body = Vec::with_capacity(290);
        body.push(self.version);
        body.push(network_to_wire(self.network));
        body.push(self.cosigner_role.to_wire());
        write_label(&mut body, &self.cosigner_label)?;
        body.extend_from_slice(&self.cosigner_pubkey);
        body.extend_from_slice(&self.pop_sig);
        Ok(wrap_payload(b'k', body))
    }

    fn decode_body(body: &[u8]) -> Result<Self, MultisigQrError> {
        let mut r = Reader::new(body);
        let ver = r.read_u8()?;
        if ver != XSLMS_VERSION && ver != XSLMS_VERSION_KEY_SHARE_V2 {
            return Err(MultisigQrError::UnsupportedVersion(ver));
        }
        let network = network_from_wire(r.read_u8()?)?;
        let cosigner_role = CosignerRole::from_wire(r.read_u8()?)?;
        let cosigner_label = r.read_label()?;
        let cosigner_pubkey = r.read_array::<PK_LEN>()?;
        let pop_sig = r.read_array::<SIG_LEN>()?;
        r.ensure_eof()?;
        Ok(Self {
            version: ver,
            network,
            cosigner_role,
            cosigner_label,
            cosigner_pubkey,
            pop_sig,
        })
    }
}

fn map_codec_err(e: CodecError) -> MultisigQrError {
    match e {
        CodecError::UnexpectedEof => MultisigQrError::UnexpectedEof,
        CodecError::TrailingBytes(_) => MultisigQrError::TrailingBytes,
        other => MultisigQrError::Format(other.to_string()),
    }
}

impl CosignRequestPayload {
    pub fn new(network: Network, partial_tx: PartialTx) -> Result<Self, MultisigQrError> {
        partial_tx
            .validate()
            .map_err(|e| MultisigQrError::InvalidParams(e.to_string()))?;
        Ok(Self {
            network,
            partial_tx,
        })
    }

    pub fn encode(&self) -> Result<String, MultisigQrError> {
        self.partial_tx
            .validate()
            .map_err(|e| MultisigQrError::InvalidParams(e.to_string()))?;

        let mut enc = Encoder::with_capacity(640);
        enc.write_u8(XSLMS_VERSION);
        enc.write_u8(network_to_wire(self.network));

        // 1. Multisig descriptors table (placed first so inputs/outputs/sigs can reference by index).
        let mut desc_hashes: Vec<Hash32> =
            Vec::with_capacity(self.partial_tx.multisig_descriptors.len());
        enc.write_varint(self.partial_tx.multisig_descriptors.len() as u64);
        for desc in &self.partial_tx.multisig_descriptors {
            let h = desc
                .addr_hash()
                .map_err(|e| MultisigQrError::InvalidParams(e.to_string()))?;
            desc_hashes.push(h);
            enc.write_u8(desc.threshold);
            enc.write_u8(desc.pubkeys.len() as u8);
            for pk in &desc.pubkeys {
                enc.write_bytes(pk);
            }
        }

        // 2. Spent inputs (OutPoint + UTXO)
        enc.write_varint(self.partial_tx.spent_inputs.len() as u64);
        for inp in &self.partial_tx.spent_inputs {
            inp.outpoint.encode(&mut enc);
            enc.write_bytes(&inp.utxo.txid);
            let coinbase_bit = if inp.utxo.is_coinbase { 0x80u8 } else { 0x00u8 };
            let maybe_desc_idx = if inp.utxo.output.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1
            {
                desc_hashes
                    .iter()
                    .position(|h| h == &inp.utxo.output.addr_hash)
                    .filter(|&idx| idx < 256)
            } else {
                None
            };
            if let Some(idx) = maybe_desc_idx {
                enc.write_u8(coinbase_bit | 0x40);
                enc.write_u8(idx as u8);
            } else {
                enc.write_u8(coinbase_bit);
                enc.write_u8(inp.utxo.output.addr_version);
                enc.write_bytes(&inp.utxo.output.addr_hash);
            }
            enc.write_varint(inp.utxo.output.amount);
        }

        // 3. Outputs
        enc.write_varint(self.partial_tx.outputs.len() as u64);
        for out in &self.partial_tx.outputs {
            let maybe_desc_idx = if out.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1 {
                desc_hashes
                    .iter()
                    .position(|h| h == &out.addr_hash)
                    .filter(|&idx| idx < 256)
            } else {
                None
            };
            if let Some(idx) = maybe_desc_idx {
                enc.write_u8(0x01);
                enc.write_u8(idx as u8);
            } else {
                enc.write_u8(0x00);
                enc.write_u8(out.addr_version);
                enc.write_bytes(&out.addr_hash);
            }
            enc.write_varint(out.amount);
        }

        // 4. Signatures (keep all syntactically valid 32/83/176-byte entries; compress indexed multisig sigs)
        let mut parsed_sigs: Vec<(Hash32, [u8; PK_LEN], [u8; SIG_LEN])> =
            Vec::with_capacity(self.partial_tx.signatures.len());
        for ps in &self.partial_tx.signatures {
            let Ok(ah_raw) = hex::decode(ps.addr_hash_hex.trim()) else {
                continue;
            };
            let Ok(pk_raw) = hex::decode(ps.pubkey_hex.trim()) else {
                continue;
            };
            let Ok(sig_raw) = hex::decode(ps.sig_hex.trim()) else {
                continue;
            };
            let (Ok(ah), Ok(pk), Ok(sig)) = (
                TryInto::<Hash32>::try_into(ah_raw),
                TryInto::<[u8; PK_LEN]>::try_into(pk_raw),
                TryInto::<[u8; SIG_LEN]>::try_into(sig_raw),
            ) else {
                continue;
            };
            parsed_sigs.push((ah, pk, sig));
        }

        enc.write_varint(parsed_sigs.len() as u64);
        for (ah, pk, sig) in parsed_sigs {
            let indexed = desc_hashes
                .iter()
                .enumerate()
                .filter(|(d_idx, h)| *d_idx < 256 && *h == &ah)
                .find_map(|(d_idx, _)| {
                    self.partial_tx.multisig_descriptors[d_idx]
                        .pubkeys
                        .iter()
                        .position(|dpk| dpk == &pk)
                        .filter(|&k_idx| k_idx < 256)
                        .map(|k_idx| (d_idx as u8, k_idx as u8))
                });
            if let Some((d_idx, k_idx)) = indexed {
                enc.write_u8(0x01);
                enc.write_u8(d_idx);
                enc.write_u8(k_idx);
                enc.write_bytes(&sig);
            } else {
                enc.write_u8(0x00);
                enc.write_bytes(&ah);
                enc.write_bytes(&pk);
                enc.write_bytes(&sig);
            }
        }

        Ok(wrap_payload(b'p', enc.into_bytes()))
    }

    fn decode_body(body: &[u8]) -> Result<Self, MultisigQrError> {
        let mut dec = Decoder::new(body);
        let ver = dec.read_u8().map_err(map_codec_err)?;
        if ver != XSLMS_VERSION {
            return Err(MultisigQrError::UnsupportedVersion(ver));
        }
        let network = network_from_wire(dec.read_u8().map_err(map_codec_err)?)?;

        // 1. Multisig descriptors
        let desc_count = dec.read_varint_usize(MAX_TX_IO).map_err(map_codec_err)?;
        let mut multisig_descriptors = Vec::with_capacity(desc_count);
        let mut desc_hashes = Vec::with_capacity(desc_count);
        for _ in 0..desc_count {
            let threshold = dec.read_u8().map_err(map_codec_err)?;
            let num_keys = dec.read_u8().map_err(map_codec_err)? as usize;
            if num_keys == 0 || num_keys > MAX_MULTISIG_KEYS {
                return Err(MultisigQrError::InvalidParams(format!(
                    "descriptor key count {num_keys} out of range 1..={MAX_MULTISIG_KEYS}"
                )));
            }
            let mut pubkeys = Vec::with_capacity(num_keys);
            for _ in 0..num_keys {
                let pk = dec.read_array::<PK_LEN>().map_err(map_codec_err)?;
                pubkeys.push(pk);
            }
            // Enforce canonical strict ascending sort on wire without silent re-sorting.
            for w in pubkeys.windows(2) {
                if w[0] >= w[1] {
                    return Err(MultisigQrError::InvalidParams(
                        "descriptor pubkeys must be strictly sorted ascending without duplicates"
                            .into(),
                    ));
                }
            }
            let desc = MultisigDescriptor { threshold, pubkeys };
            let h = desc
                .addr_hash()
                .map_err(|e| MultisigQrError::InvalidParams(e.to_string()))?;
            multisig_descriptors.push(desc);
            desc_hashes.push(h);
        }

        // 2. Spent inputs
        let input_count = dec.read_varint_usize(MAX_TX_IO).map_err(map_codec_err)?;
        let mut spent_inputs = Vec::with_capacity(input_count);
        for _ in 0..input_count {
            let outpoint = OutPoint::decode(&mut dec).map_err(map_codec_err)?;
            let txid = dec.read_array::<32>().map_err(map_codec_err)?;
            let flags = dec.read_u8().map_err(map_codec_err)?;
            if (flags & 0x3f) != 0 {
                return Err(MultisigQrError::Format(format!(
                    "reserved bits set in input flags 0x{flags:02x}"
                )));
            }
            let is_coinbase = (flags & 0x80) != 0;
            let uses_desc_ref = (flags & 0x40) != 0;
            let (addr_version, addr_hash) = if uses_desc_ref {
                let idx = dec.read_u8().map_err(map_codec_err)? as usize;
                let h = *desc_hashes.get(idx).ok_or_else(|| {
                    MultisigQrError::InvalidParams(format!(
                        "input descriptor ref {idx} out of bounds"
                    ))
                })?;
                (ADDR_VERSION_MULTISIG_SQISIGN_L1, h)
            } else {
                let v = dec.read_u8().map_err(map_codec_err)?;
                let h = dec.read_array::<32>().map_err(map_codec_err)?;
                (v, h)
            };
            let amount = dec.read_varint().map_err(map_codec_err)?;
            spent_inputs.push(PartialInput {
                outpoint,
                utxo: Utxo {
                    txid,
                    output: Output {
                        addr_version,
                        addr_hash,
                        amount,
                    },
                    is_coinbase,
                },
            });
        }

        // 3. Outputs
        let output_count = dec
            .read_varint_usize(MAX_STANDARD_TX_OUTPUTS)
            .map_err(map_codec_err)?;
        let mut outputs = Vec::with_capacity(output_count);
        for _ in 0..output_count {
            let mode = dec.read_u8().map_err(map_codec_err)?;
            let (addr_version, addr_hash) = match mode {
                0x00 => {
                    let v = dec.read_u8().map_err(map_codec_err)?;
                    let h = dec.read_array::<32>().map_err(map_codec_err)?;
                    (v, h)
                }
                0x01 => {
                    let idx = dec.read_u8().map_err(map_codec_err)? as usize;
                    let h = *desc_hashes.get(idx).ok_or_else(|| {
                        MultisigQrError::InvalidParams(format!(
                            "output descriptor ref {idx} out of bounds"
                        ))
                    })?;
                    (ADDR_VERSION_MULTISIG_SQISIGN_L1, h)
                }
                other => {
                    return Err(MultisigQrError::Format(format!(
                        "unknown output address mode 0x{other:02x}"
                    )));
                }
            };
            let amount = dec.read_varint().map_err(map_codec_err)?;
            outputs.push(Output {
                addr_version,
                addr_hash,
                amount,
            });
        }

        // 4. Signatures
        let max_sigs = MAX_TX_IO.saturating_mul(MAX_MULTISIG_KEYS);
        let sig_count = dec.read_varint_usize(max_sigs).map_err(map_codec_err)?;
        let mut signatures = Vec::with_capacity(sig_count);
        for _ in 0..sig_count {
            let mode = dec.read_u8().map_err(map_codec_err)?;
            let (ah, pk, sig) = match mode {
                0x00 => {
                    let ah = dec.read_array::<32>().map_err(map_codec_err)?;
                    let pk = dec.read_array::<PK_LEN>().map_err(map_codec_err)?;
                    let sig = dec.read_array::<SIG_LEN>().map_err(map_codec_err)?;
                    (ah, pk, sig)
                }
                0x01 => {
                    let d_idx = dec.read_u8().map_err(map_codec_err)? as usize;
                    let k_idx = dec.read_u8().map_err(map_codec_err)? as usize;
                    let sig = dec.read_array::<SIG_LEN>().map_err(map_codec_err)?;
                    let ah = *desc_hashes.get(d_idx).ok_or_else(|| {
                        MultisigQrError::InvalidParams(format!(
                            "signature descriptor ref {d_idx} out of bounds"
                        ))
                    })?;
                    let pk = *multisig_descriptors[d_idx]
                        .pubkeys
                        .get(k_idx)
                        .ok_or_else(|| {
                            MultisigQrError::InvalidParams(format!(
                                "signature pubkey ref {k_idx} out of bounds"
                            ))
                        })?;
                    (ah, pk, sig)
                }
                other => {
                    return Err(MultisigQrError::Format(format!(
                        "unknown signature mode 0x{other:02x}"
                    )));
                }
            };
            signatures.push(PartialSig {
                addr_hash_hex: hex::encode(ah),
                pubkey_hex: hex::encode(pk),
                sig_hex: hex::encode(sig),
            });
        }

        dec.ensure_eof().map_err(map_codec_err)?;

        let partial_tx = PartialTx {
            spent_inputs,
            outputs,
            multisig_descriptors,
            signatures,
        };
        partial_tx
            .validate()
            .map_err(|e| MultisigQrError::InvalidParams(e.to_string()))?;

        Ok(Self {
            network,
            partial_tx,
        })
    }
}

impl MultisigQrMessage {
    pub fn encode(&self) -> Result<String, MultisigQrError> {
        match self {
            Self::Invite(m) => m.encode(),
            Self::Response(m) => m.encode(),
            Self::FinalVault(m) => m.encode(),
            Self::KeyShare(m) => m.encode(),
            Self::CosignRequest(m) => m.encode(),
        }
    }

    /// Strictly decode an `xslms1:<type>:<base64url>` payload, enforcing per-type size caps before
    /// base64 decoding, verifying the trailing 8-byte BLAKE3 integrity tag, and rejecting padding,
    /// whitespace, non-canonical base64url bits, unknown versions/networks/roles, or trailing bytes.
    ///
    /// Prefix and `<type>` are accepted case-insensitively; `<base64url>` case is preserved.
    pub fn decode(raw: &str) -> Result<Self, MultisigQrError> {
        if raw.len() > MAX_XSLMS_PAYLOAD_CHARS {
            return Err(MultisigQrError::InvalidParams(format!(
                "xslms1 payload length {} exceeds max {MAX_XSLMS_PAYLOAD_CHARS}",
                raw.len()
            )));
        }
        let mut parts = raw.splitn(3, ':');
        let prefix = parts
            .next()
            .ok_or_else(|| MultisigQrError::Format("missing prefix".into()))?;
        let kind = parts
            .next()
            .ok_or_else(|| MultisigQrError::Format("missing message type".into()))?;
        let b64 = parts
            .next()
            .ok_or_else(|| MultisigQrError::Format("missing base64url payload".into()))?;

        if !prefix.eq_ignore_ascii_case(XSLMS_PREFIX) {
            return Err(MultisigQrError::Format(format!(
                "expected '{XSLMS_PREFIX}:' prefix"
            )));
        }
        if kind.len() != 1 {
            return Err(MultisigQrError::Format(format!(
                "invalid message type {kind:?}"
            )));
        }
        let type_byte = kind.as_bytes()[0].to_ascii_lowercase();
        let max_chars = match type_byte {
            b'i' => MAX_XSLMS_INVITE_CHARS,
            b'r' => MAX_XSLMS_RESPONSE_CHARS,
            b'v' => MAX_XSLMS_FINAL_VAULT_CHARS,
            b'k' => MAX_XSLMS_KEY_SHARE_CHARS,
            b'p' => MAX_XSLMS_COSIGN_CHARS,
            _ => {
                return Err(MultisigQrError::Format(format!(
                    "unknown message type '{}'",
                    type_byte as char
                )));
            }
        };
        if raw.len() > max_chars {
            return Err(MultisigQrError::InvalidParams(format!(
                "xslms1:{} payload length {} exceeds max {max_chars}",
                type_byte as char,
                raw.len()
            )));
        }

        let decoded = base64url_decode_strict(b64)?;
        if decoded.len() < INTEGRITY_TAG_LEN + 1 {
            return Err(MultisigQrError::UnexpectedEof);
        }
        let split = decoded.len() - INTEGRITY_TAG_LEN;
        let body = &decoded[..split];
        let tag = &decoded[split..];
        let expected_tag = compute_integrity_tag(type_byte, body);
        if !ct_eq_8(tag, &expected_tag) {
            return Err(MultisigQrError::IntegrityTagMismatch);
        }

        match type_byte {
            b'i' => Ok(Self::Invite(PairingInvite::decode_body(body)?)),
            b'r' => Ok(Self::Response(PairingResponse::decode_body(body)?)),
            b'v' => Ok(Self::FinalVault(FinalVaultPayload::decode_body(body)?)),
            b'k' => Ok(Self::KeyShare(KeySharePayload::decode_body(body)?)),
            b'p' => Ok(Self::CosignRequest(CosignRequestPayload::decode_body(
                body,
            )?)),
            _ => unreachable!(),
        }
    }
}

fn ct_eq_8(a: &[u8], b: &[u8; 8]) -> bool {
    if a.len() != 8 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..8 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Chunked Animated QR Framing (`xslms1:c:<id4hex>:<seq>/<total>:<chunk>`)
// ---------------------------------------------------------------------------

/// Compute the 2-byte transfer identifier for a chunked animated QR payload.
pub fn chunked_qr_transfer_id(inner_payload: &str) -> [u8; 2] {
    let h = blake3_domain(CHUNK_ID_DOMAIN, inner_payload.as_bytes());
    [h[0], h[1]]
}

/// Split an oversized `xslms1:` ASCII payload into animated QR frames
/// (`xslms1:c:<id4hex>:<seq>/<total>:<chunk>`).
///
/// If `inner_payload.len() <= max_chunk_chars`, returns `vec![inner_payload.to_string()]`
/// unchanged so compact payloads still fit in a single static QR code.
pub fn encode_chunked_qr(
    inner_payload: &str,
    max_chunk_chars: usize,
) -> Result<Vec<String>, MultisigQrError> {
    if inner_payload.len() > MAX_QR_ASSEMBLED_BYTES {
        return Err(MultisigQrError::InvalidParams(format!(
            "chunked QR payload size {} exceeds max {MAX_QR_ASSEMBLED_BYTES} bytes",
            inner_payload.len()
        )));
    }
    let chunk_cap = max_chunk_chars.clamp(64, MAX_QR_CHUNK_BYTES);
    if inner_payload.len() <= chunk_cap {
        return Ok(vec![inner_payload.to_string()]);
    }
    if !inner_payload.is_ascii() {
        return Err(MultisigQrError::Format(
            "chunked QR inner payload must be ASCII".into(),
        ));
    }
    let id = chunked_qr_transfer_id(inner_payload);
    let id_hex = hex::encode(id);
    let bytes = inner_payload.as_bytes();
    let total = bytes.len().div_ceil(chunk_cap);
    if total > MAX_QR_CHUNKS {
        return Err(MultisigQrError::InvalidParams(format!(
            "payload requires {total} QR chunks, exceeding max {MAX_QR_CHUNKS}"
        )));
    }
    let mut frames = Vec::with_capacity(total);
    for (i, chunk) in bytes.chunks(chunk_cap).enumerate() {
        let chunk_str = std::str::from_utf8(chunk)
            .map_err(|_| MultisigQrError::Format("non-UTF8 chunk".into()))?;
        frames.push(format!(
            "{XSLMS_PREFIX}:c:{id_hex}:{}/{total}:{chunk_str}",
            i + 1
        ));
    }
    Ok(frames)
}

/// Progress snapshot returned by [`ChunkedQrAssembler::feed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkedQrProgress {
    pub transfer_id: [u8; 2],
    pub received: usize,
    pub total: usize,
    pub completed: Option<String>,
}

/// Stateful reassembler for `xslms1:c:<id4hex>:<seq>/<total>:<chunk>` animated QR frames.
#[derive(Debug, Default, Clone)]
pub struct ChunkedQrAssembler {
    transfer_id: Option<[u8; 2]>,
    total: usize,
    total_bytes: usize,
    chunks: Vec<Option<String>>,
}

impl ChunkedQrAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.transfer_id = None;
        self.total = 0;
        self.total_bytes = 0;
        self.chunks.clear();
    }

    pub fn progress(&self) -> Option<(usize, usize)> {
        if self.total == 0 {
            return None;
        }
        let got = self.chunks.iter().filter(|c| c.is_some()).count();
        Some((got, self.total))
    }

    /// Returns `true` if `raw` begins with the case-insensitive chunked QR prefix `xslms1:c:`.
    /// Uses byte-slice indexing so arbitrary untrusted non-ASCII UTF-8 input can never panic.
    pub fn is_chunk_frame(raw: &str) -> bool {
        raw.trim()
            .as_bytes()
            .get(..9)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"xslms1:c:"))
    }

    /// Ingest one scanned `xslms1:c:` frame, returning progress and `completed = Some(payload)`
    /// once all chunks have been collected and verified against `<id4hex>`.
    pub fn feed(&mut self, raw: &str) -> Result<ChunkedQrProgress, MultisigQrError> {
        let trimmed = raw.trim();
        // Fast upper bound before parsing: header is <= 26 ASCII bytes (`xslms1:c:xxxx:2048/2048:`).
        if trimmed.len() > MAX_QR_CHUNK_BYTES + 64 {
            return Err(MultisigQrError::InvalidParams(format!(
                "QR chunk frame size {} exceeds max {} bytes",
                trimmed.len(),
                MAX_QR_CHUNK_BYTES + 64
            )));
        }
        let mut parts = trimmed.splitn(5, ':');
        let prefix = parts
            .next()
            .ok_or_else(|| MultisigQrError::Format("missing chunk prefix".into()))?;
        let kind = parts
            .next()
            .ok_or_else(|| MultisigQrError::Format("missing chunk type".into()))?;
        let id_str = parts
            .next()
            .ok_or_else(|| MultisigQrError::Format("missing chunk transfer id".into()))?;
        let seq_total = parts
            .next()
            .ok_or_else(|| MultisigQrError::Format("missing chunk seq/total".into()))?;
        let data = parts
            .next()
            .ok_or_else(|| MultisigQrError::Format("missing chunk data".into()))?;

        if !prefix.eq_ignore_ascii_case(XSLMS_PREFIX) || !kind.eq_ignore_ascii_case("c") {
            return Err(MultisigQrError::Format(
                "expected 'xslms1:c:' chunk prefix".into(),
            ));
        }
        if id_str.len() != 4 {
            return Err(MultisigQrError::Format(
                "chunk transfer id must be 4 hex chars".into(),
            ));
        }
        let id_bytes = hex::decode(id_str)
            .map_err(|_| MultisigQrError::Format("invalid hex chunk transfer id".into()))?;
        let transfer_id: [u8; 2] = id_bytes
            .try_into()
            .map_err(|_| MultisigQrError::Format("chunk transfer id must be 2 bytes".into()))?;
        let (seq_str, total_str) = seq_total
            .split_once('/')
            .ok_or_else(|| MultisigQrError::Format("expected '<seq>/<total>'".into()))?;
        let seq: usize = seq_str
            .parse()
            .map_err(|_| MultisigQrError::Format("invalid chunk seq".into()))?;
        let total: usize = total_str
            .parse()
            .map_err(|_| MultisigQrError::Format("invalid chunk total".into()))?;
        if total == 0 || total > MAX_QR_CHUNKS || seq == 0 || seq > total {
            return Err(MultisigQrError::InvalidParams(format!(
                "invalid chunk {seq}/{total} (max {MAX_QR_CHUNKS})"
            )));
        }
        if data.is_empty() || !data.is_ascii() {
            return Err(MultisigQrError::Format(
                "chunk data must be non-empty ASCII".into(),
            ));
        }
        if data.len() > MAX_QR_CHUNK_BYTES {
            return Err(MultisigQrError::InvalidParams(format!(
                "QR chunk data size {} exceeds max {MAX_QR_CHUNK_BYTES} bytes",
                data.len()
            )));
        }

        let is_new_transfer = self.transfer_id != Some(transfer_id) || self.total != total;
        let prev_total = if is_new_transfer { 0 } else { self.total_bytes };
        let prev_slot_len = if is_new_transfer {
            0
        } else {
            self.chunks[seq - 1].as_ref().map_or(0, String::len)
        };
        let next_total = prev_total
            .saturating_sub(prev_slot_len)
            .saturating_add(data.len());
        if next_total > MAX_QR_ASSEMBLED_BYTES {
            return Err(MultisigQrError::InvalidParams(format!(
                "assembled QR payload size {next_total} exceeds max {MAX_QR_ASSEMBLED_BYTES} bytes"
            )));
        }

        if is_new_transfer {
            self.transfer_id = Some(transfer_id);
            self.total = total;
            self.total_bytes = 0;
            self.chunks = vec![None; total];
        }
        self.chunks[seq - 1] = Some(data.to_string());
        self.total_bytes = next_total;
        let received = self.chunks.iter().filter(|c| c.is_some()).count();
        if received < total {
            return Ok(ChunkedQrProgress {
                transfer_id,
                received,
                total,
                completed: None,
            });
        }

        let mut assembled = String::with_capacity(self.total_bytes);
        for s in self.chunks.iter().flatten() {
            assembled.push_str(s);
        }
        let expected_id = chunked_qr_transfer_id(&assembled);
        self.reset();
        if expected_id != transfer_id {
            return Err(MultisigQrError::IntegrityTagMismatch);
        }
        Ok(ChunkedQrProgress {
            transfer_id,
            received: total,
            total,
            completed: Some(assembled),
        })
    }
}

/// Ultra-compact LAN handoff QR (`xslms1:l:<16-hex-session>@<rfc1918-ip>:<port>`, ~45 chars = QR v3)
/// displayed by the Android phone when the PC's inbound firewall blocks port 18334.
/// The PC scans this giant 29×29 QR in <0.1s and makes an **outbound** LAN TCP connection to the
/// phone's ephemeral listener to download the signed `xslms1:r:` response (zero firewall rules on
/// Linux UFW, Windows Defender, or macOS Firewall!) and later push the `xslms1:v:` Final Vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanHandoffPointer {
    pub session_id: [u8; 8],
    pub ip: Ipv4Addr,
    pub port: u16,
}

impl LanHandoffPointer {
    /// Returns `true` if `raw` begins with the case-insensitive LAN handoff prefix `xslms1:l:`.
    /// Uses byte-slice indexing so arbitrary untrusted non-ASCII UTF-8 input can never panic.
    pub fn is_handoff_qr(raw: &str) -> bool {
        raw.trim()
            .as_bytes()
            .get(..9)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"xslms1:l:"))
    }

    pub fn encode(&self) -> Result<String, MultisigQrError> {
        if self.session_id == [0u8; 8] {
            return Err(MultisigQrError::InvalidParams(
                "LAN handoff session_id must be non-zero".into(),
            ));
        }
        if !is_rfc1918_ipv4(self.ip) {
            return Err(MultisigQrError::InvalidCallbackUrl(
                "LAN handoff IP must be a private RFC 1918 IPv4 address".into(),
            ));
        }
        if self.port < 1024 {
            return Err(MultisigQrError::InvalidCallbackUrl(
                "LAN handoff port must be >= 1024".into(),
            ));
        }
        Ok(format!(
            "{XSLMS_PREFIX}:l:{}@{}:{}",
            hex::encode(self.session_id),
            self.ip,
            self.port
        ))
    }

    pub fn decode(raw: &str) -> Result<Self, MultisigQrError> {
        let trimmed = raw.trim();
        if trimmed.len() > MAX_LAN_HANDOFF_CHARS {
            return Err(MultisigQrError::InvalidParams(format!(
                "LAN handoff QR length {} exceeds max {MAX_LAN_HANDOFF_CHARS}",
                trimmed.len()
            )));
        }
        if trimmed.chars().any(char::is_whitespace) {
            return Err(MultisigQrError::Format(
                "LAN handoff QR must not contain whitespace".into(),
            ));
        }
        if !Self::is_handoff_qr(trimmed) {
            return Err(MultisigQrError::Format(
                "expected 'xslms1:l:' LAN handoff prefix".into(),
            ));
        }
        let body = &trimmed[9..];
        let (sess_hex, host_port) = body.split_once('@').ok_or_else(|| {
            MultisigQrError::Format("expected '<session_hex>@<ip>:<port>'".into())
        })?;
        if sess_hex.len() != 16 {
            return Err(MultisigQrError::Format(
                "LAN handoff session_id must be 16 hex chars".into(),
            ));
        }
        let sess_vec = hex::decode(sess_hex)
            .map_err(|_| MultisigQrError::Format("invalid hex session_id".into()))?;
        let session_id: [u8; 8] = sess_vec
            .try_into()
            .map_err(|_| MultisigQrError::Format("session_id must be 8 bytes".into()))?;
        if session_id == [0u8; 8] {
            return Err(MultisigQrError::InvalidParams(
                "LAN handoff session_id must be non-zero".into(),
            ));
        }
        let (ip_str, port_str) = host_port
            .split_once(':')
            .ok_or_else(|| MultisigQrError::InvalidCallbackUrl("missing ':port'".into()))?;
        let ip: Ipv4Addr = ip_str
            .parse()
            .map_err(|_| MultisigQrError::InvalidCallbackUrl("invalid IPv4 address".into()))?;
        if !is_rfc1918_ipv4(ip) {
            return Err(MultisigQrError::InvalidCallbackUrl(
                "LAN handoff IP must be a private RFC 1918 IPv4 address".into(),
            ));
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| MultisigQrError::InvalidCallbackUrl("invalid port".into()))?;
        if port < 1024 {
            return Err(MultisigQrError::InvalidCallbackUrl(
                "LAN handoff port must be >= 1024".into(),
            ));
        }
        if format!("{ip}:{port}") != host_port {
            return Err(MultisigQrError::InvalidCallbackUrl(
                "non-canonical LAN handoff IPv4/port".into(),
            ));
        }
        Ok(Self {
            session_id,
            ip,
            port,
        })
    }
}

// ---------------------------------------------------------------------------
// Volatile-Only Ephemeral Offline Backup Key (NEVER serialized or persisted)
// ---------------------------------------------------------------------------

/// Strictly volatile offline paper-backup key generated on Desktop.
///
/// Security invariants:
/// - Does NOT implement `Serialize`, `Deserialize`, or `Clone`.
/// - Custom `Debug` redacts the mnemonic so it can never leak into logs or panic messages.
/// - Holds the mnemonic in `Zeroizing<String>` so it is overwritten with zeroes on drop.
/// - The SQIsign secret key is zeroized immediately after deriving the HD index-0 public key;
///   only the 24-word phrase (temporarily until user backup verification completes) and the
///   83-byte public key are retained.
pub struct EphemeralBackupKey {
    mnemonic: Zeroizing<String>,
    pubkey: [u8; PK_LEN],
}

impl fmt::Debug for EphemeralBackupKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralBackupKey")
            .field("mnemonic", &"<redacted>")
            .field("pubkey_prefix", &hex::encode(&self.pubkey[..6]))
            .finish()
    }
}

impl Drop for EphemeralBackupKey {
    fn drop(&mut self) {
        self.mnemonic.zeroize();
    }
}

impl EphemeralBackupKey {
    /// Generate an ephemeral 24-word offline backup key from OS CSPRNG entropy.
    pub fn generate_random() -> Result<Self, WalletError> {
        let mut entropy = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *entropy);
        Self::generate_from_entropy_32(*entropy)
    }

    /// Generate an ephemeral 24-word offline backup key from 32 bytes of BYOE (or mixed) entropy.
    ///
    /// Derives HD index `0` (`scruple-hd-v1`) so emergency recovery works with standard Scruple
    /// "Import 24-Word Wallet" on any device, then immediately zeroizes the entropy, master seed,
    /// child seed, and SQIsign secret key.
    pub fn generate_from_entropy_32(mut entropy: [u8; 32]) -> Result<Self, WalletError> {
        let mnemonic_res = Mnemonic::from_entropy(&entropy);
        entropy.zeroize();
        let mnemonic = mnemonic_res.map_err(|e| WalletError::InvalidMnemonic(e.to_string()))?;
        let phrase = Zeroizing::new(mnemonic.to_string());
        let seed = Zeroizing::new(mnemonic.to_seed(""));
        let child_seed = Zeroizing::new(derive_child_seed(&seed, 0));
        let (pubkey, mut sk) = generate_keypair_from_seed(*child_seed);
        sk.zeroize();
        validate_public_key_curve(&pubkey)?;
        Ok(Self {
            mnemonic: phrase,
            pubkey,
        })
    }

    /// Borrow the 24-word recovery phrase for on-screen display (never copy to clipboard).
    pub fn mnemonic_phrase(&self) -> &str {
        self.mnemonic.as_str()
    }

    /// Return the 83-byte SQIsign Level 1 public key derived at HD index `0`.
    pub fn pubkey(&self) -> [u8; PK_LEN] {
        self.pubkey
    }

    /// Derive a contiguous range of `count` multisig HD public keys (`start_index..start_index+count`)
    /// strictly in volatile RAM from this backup key's mnemonic, immediately zeroizing the seed
    /// and every temporary secret key.
    pub fn derive_pubkey_pool_with_progress<F>(
        &self,
        account: u32,
        start_index: u32,
        count: usize,
        on_progress: F,
    ) -> Result<Vec<[u8; PK_LEN]>, WalletError>
    where
        F: Fn(usize, usize) + Sync,
    {
        derive_pubkey_pool_from_ephemeral_mnemonic_with_progress(
            self.mnemonic.as_str(),
            account,
            start_index,
            count,
            on_progress,
        )
    }

    /// Derive `count` multisig HD public keys (`start_index..start_index+count`) in volatile RAM.
    pub fn derive_pubkey_pool(
        &self,
        account: u32,
        start_index: u32,
        count: usize,
    ) -> Result<Vec<[u8; PK_LEN]>, WalletError> {
        self.derive_pubkey_pool_with_progress(account, start_index, count, |_, _| {})
    }
}

/// Derive a contiguous range of `count` multisig HD public keys from a BIP-39 mnemonic strictly
/// in volatile RAM, immediately zeroizing the normalized phrase, seed, and every secret key.
/// Cancellable variant of [`derive_pubkey_pool_from_ephemeral_mnemonic_with_progress`].
/// Returns `Ok(None)` promptly if `cancel` is set, still zeroizing the phrase and seed on drop.
pub fn derive_pubkey_pool_from_ephemeral_mnemonic_cancellable<F>(
    phrase: &str,
    account: u32,
    start_index: u32,
    count: usize,
    cancel: &std::sync::atomic::AtomicBool,
    on_progress: F,
) -> Result<Option<Vec<[u8; PK_LEN]>>, WalletError>
where
    F: Fn(usize, usize) + Sync,
{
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
    let Some(pool) = derive_multisig_pubkey_pool_cancellable(
        &seed,
        account,
        start_index,
        count,
        cancel,
        on_progress,
    ) else {
        return Ok(None);
    };
    for pk in &pool {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(None);
        }
        validate_public_key_curve(pk)?;
    }
    Ok(Some(pool))
}

pub fn derive_pubkey_pool_from_ephemeral_mnemonic_with_progress<F>(
    phrase: &str,
    account: u32,
    start_index: u32,
    count: usize,
    on_progress: F,
) -> Result<Vec<[u8; PK_LEN]>, WalletError>
where
    F: Fn(usize, usize) + Sync,
{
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
    let pool =
        derive_multisig_pubkey_pool_with_progress(&seed, account, start_index, count, on_progress);
    for pk in &pool {
        validate_public_key_curve(pk)?;
    }
    Ok(pool)
}

/// Derive `count` multisig HD public keys from a BIP-39 mnemonic strictly in volatile RAM.
pub fn derive_pubkey_pool_from_ephemeral_mnemonic(
    phrase: &str,
    account: u32,
    start_index: u32,
    count: usize,
) -> Result<Vec<[u8; PK_LEN]>, WalletError> {
    derive_pubkey_pool_from_ephemeral_mnemonic_with_progress(
        phrase,
        account,
        start_index,
        count,
        |_, _| {},
    )
}

/// Derive ONLY the 83-byte HD index-0 SQIsign public key from an existing BIP-39 mnemonic phrase
/// strictly in volatile memory, validating the supersingular curve and immediately zeroizing the
/// seed and secret key.
pub fn derive_pubkey_from_ephemeral_mnemonic(phrase: &str) -> Result<[u8; PK_LEN], WalletError> {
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
    let child_seed = Zeroizing::new(derive_child_seed(&seed, 0));
    let (pubkey, mut sk) = generate_keypair_from_seed(*child_seed);
    sk.zeroize();
    validate_public_key_curve(&pubkey)?;
    Ok(pubkey)
}

/// Real cryptographic backup confirmation test: parses `entered_phrase` as a BIP-39 mnemonic,
/// re-derives the HD index-0 SQIsign public key strictly in volatile RAM, immediately zeroizes
/// all temporary secrets, validates the curve, and verifies `derived_pk == *expected_pubkey`.
pub fn verify_ephemeral_backup_phrase(
    expected_pubkey: &[u8; PK_LEN],
    entered_phrase: &str,
) -> Result<(), WalletError> {
    let derived_pk = derive_pubkey_from_ephemeral_mnemonic(entered_phrase)?;
    if &derived_pk != expected_pubkey {
        return Err(WalletError::Msg(
            "That recovery phrase derives a different key — please double-check every word against your paper backup."
                .into(),
        ));
    }
    Ok(())
}

/// Returns `true` iff `word` is an exact English BIP-39 word (case-insensitive, whitespace-trimmed).
pub fn is_valid_bip39_word(word: &str) -> bool {
    let w = word.trim();
    if w.is_empty() {
        return false;
    }
    let lower = w.to_ascii_lowercase();
    Language::English
        .word_list()
        .binary_search(&lower.as_str())
        .is_ok()
}

/// Return up to `max` English BIP-39 words matching `prefix` (case-insensitive).
pub fn bip39_prefix_suggestions(prefix: &str, max: usize) -> Vec<&'static str> {
    let p = prefix.trim().to_ascii_lowercase();
    if p.is_empty() || max == 0 {
        return Vec::new();
    }
    let list = Language::English.word_list();
    let start = list.partition_point(|&w| w < p.as_str());
    list[start..]
        .iter()
        .take_while(|&&w| w.starts_with(p.as_str()))
        .take(max)
        .copied()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_strict_roundtrip_and_rejections() {
        for len in 0..=64 {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 13) as u8).collect();
            let enc = base64url_encode(&data);
            assert!(!enc.contains('='));
            assert_eq!(base64url_decode_strict(&enc).unwrap(), data);
        }
        // Reject padding, whitespace, invalid length, non-canonical trailing bits.
        assert!(base64url_decode_strict("AA==").is_err());
        assert!(base64url_decode_strict("A B").is_err());
        assert!(base64url_decode_strict("A").is_err());
        // 0x00 encodes as "AA"; "AB" has non-zero trailing 4 bits (0x01).
        assert_eq!(base64url_decode_strict("AA").unwrap(), vec![0u8]);
        assert!(base64url_decode_strict("AB").is_err());
        // [0x00, 0x00] encodes as "AAA"; "AAB" has non-zero trailing 2 bits.
        assert_eq!(base64url_decode_strict("AAA").unwrap(), vec![0u8, 0u8]);
        assert!(base64url_decode_strict("AAB").is_err());
    }

    #[test]
    fn callback_url_strict_rfc1918_validation() {
        assert!(validate_callback_url("").is_ok());
        assert!(validate_callback_url("http://192.168.1.42:49152/pair").is_ok());
        assert!(validate_callback_url("http://10.0.0.5:1024/pair").is_ok());
        assert!(validate_callback_url("http://172.16.0.1:65535/pair").is_ok());
        assert!(validate_callback_url("http://172.31.255.254:8080/pair").is_ok());

        // Reject public IPs, loopback, link-local, privileged ports, wrong paths, HTTPS, leading zeros.
        assert!(validate_callback_url("http://127.0.0.1:8080/pair").is_err());
        assert!(validate_callback_url("http://8.8.8.8:8080/pair").is_err());
        assert!(validate_callback_url("http://172.15.0.1:8080/pair").is_err());
        assert!(validate_callback_url("http://172.32.0.1:8080/pair").is_err());
        assert!(validate_callback_url("http://169.254.1.1:8080/pair").is_err());
        assert!(validate_callback_url("http://192.168.1.42:80/pair").is_err());
        assert!(validate_callback_url("http://192.168.1.42:1023/pair").is_err());
        assert!(validate_callback_url("https://192.168.1.42:8080/pair").is_err());
        assert!(validate_callback_url("http://192.168.1.42:8080/other").is_err());
        assert!(validate_callback_url("http://192.168.1.42:8080/pair?x=1").is_err());
        assert!(validate_callback_url("http://192.168.1.42:08080/pair").is_err());
        assert!(validate_callback_url("http://192.168.01.42:8080/pair").is_err());
    }

    #[test]
    fn xslms1_full_handshake_roundtrip_and_tamper_rejection() {
        let (pc_pk, _pc_sk) = generate_keypair_from_seed([0x11u8; 32]);
        let (phone_pk, phone_sk) = generate_keypair_from_seed([0x22u8; 32]);
        let (backup_pk, _backup_sk) = generate_keypair_from_seed([0x33u8; 32]);
        let session_id = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];

        // 1. Invite with callback URL
        let invite = PairingInvite {
            network: Network::Mainnet,
            session_id,
            threshold: 2,
            total_keys: 3,
            vault_name: "Savings Vault".into(),
            initiator_role: CosignerRole::Desktop,
            initiator_label: "Desktop PC".into(),
            initiator_pubkey: pc_pk,
            callback_url: Some("http://192.168.1.42:49152/pair".into()),
            account: 0,
            pool_size: 1,
        };
        let invite_qr = invite.encode().unwrap();
        assert!(invite_qr.starts_with("xslms1:i:"));
        assert_eq!(
            MultisigQrMessage::decode(&invite_qr).unwrap(),
            MultisigQrMessage::Invite(invite.clone())
        );
        // Case-insensitive prefix/type only (base64url preserved).
        let upper_prefix = format!("XSLMS1:I:{}", &invite_qr["xslms1:i:".len()..]);
        assert_eq!(
            MultisigQrMessage::decode(&upper_prefix).unwrap(),
            MultisigQrMessage::Invite(invite.clone())
        );

        // 2. Response signed by Phone
        let resp = PairingResponse::create_signed(
            Network::Mainnet,
            session_id,
            &pc_pk,
            CosignerRole::Phone,
            "My Phone".into(),
            phone_pk,
            &phone_sk,
        )
        .unwrap();
        let resp_qr = resp.encode().unwrap();
        assert!(resp_qr.starts_with("xslms1:r:"));
        let decoded_resp = match MultisigQrMessage::decode(&resp_qr).unwrap() {
            MultisigQrMessage::Response(r) => r,
            other => panic!("expected Response, got {other:?}"),
        };
        assert_eq!(decoded_resp, resp);
        decoded_resp
            .verify_for_session(Network::Mainnet, &session_id, &pc_pk)
            .expect("valid response PoP");
        // Wrong network / session / initiator must fail.
        assert!(matches!(
            decoded_resp.verify_for_session(Network::Testnet, &session_id, &pc_pk),
            Err(MultisigQrError::NetworkMismatch { .. })
        ));
        assert!(matches!(
            decoded_resp.verify_for_session(Network::Mainnet, &[0xffu8; 8], &pc_pk),
            Err(MultisigQrError::SessionMismatch)
        ));
        assert!(matches!(
            decoded_resp.verify_for_session(Network::Mainnet, &session_id, &backup_pk),
            Err(MultisigQrError::InvalidProofOfPossession)
        ));

        // 3. Final Vault
        let vault = FinalVaultPayload::new(
            Network::Mainnet,
            session_id,
            2,
            "Savings Vault".into(),
            vec![
                VaultCosignerEntry::single(CosignerRole::Desktop, "Desktop PC".into(), pc_pk),
                VaultCosignerEntry::single(CosignerRole::Phone, "My Phone".into(), phone_pk),
                VaultCosignerEntry::single(
                    CosignerRole::OfflineBackup,
                    "Paper Backup".into(),
                    backup_pk,
                ),
            ],
        )
        .unwrap();
        let vault_qr = vault.encode().unwrap();
        assert!(vault_qr.starts_with("xslms1:v:"));
        let decoded_vault = match MultisigQrMessage::decode(&vault_qr).unwrap() {
            MultisigQrMessage::FinalVault(v) => v,
            other => panic!("expected FinalVault, got {other:?}"),
        };
        assert_eq!(decoded_vault, vault);
        decoded_vault.validate_pubkeys().unwrap();

        // 4. Standalone Key Share
        let ks = KeySharePayload::create_signed(
            Network::Mainnet,
            CosignerRole::Phone,
            "My Phone".into(),
            phone_pk,
            &phone_sk,
        )
        .unwrap();
        let ks_qr = ks.encode().unwrap();
        assert!(ks_qr.starts_with("xslms1:k:"));
        let decoded_ks = match MultisigQrMessage::decode(&ks_qr).unwrap() {
            MultisigQrMessage::KeyShare(k) => k,
            other => panic!("expected KeyShare, got {other:?}"),
        };
        decoded_ks.verify_for_network(Network::Mainnet).unwrap();
        assert!(matches!(
            decoded_ks.verify_for_network(Network::Devnet),
            Err(MultisigQrError::NetworkMismatch { .. })
        ));

        // 5. Single-bit tamper in base64url MUST fail integrity tag check.
        let mut tampered = vault_qr.into_bytes();
        let mid = tampered.len() / 2;
        tampered[mid] = if tampered[mid] == b'A' { b'B' } else { b'A' };
        let tampered_str = String::from_utf8(tampered).unwrap();
        assert!(MultisigQrMessage::decode(&tampered_str).is_err());
    }

    #[test]
    fn ephemeral_backup_key_debug_redacted_and_cryptographic_verification() {
        let backup = EphemeralBackupKey::generate_from_entropy_32([0x5au8; 32]).unwrap();
        let dbg = format!("{backup:?}");
        assert!(dbg.contains("<redacted>"));
        for word in backup.mnemonic_phrase().split_whitespace() {
            assert!(
                !dbg.contains(word),
                "Debug output must never contain mnemonic word {word:?}"
            );
        }

        let expected_pk = backup.pubkey();
        let phrase = backup.mnemonic_phrase().to_string();
        assert_eq!(phrase.split_whitespace().count(), 24);
        assert!(validate_public_key_curve(&expected_pk).is_ok());

        // Matches HD index 0 of Wallet::from_mnemonic(&phrase, 1)!
        let recovered = crate::wallet::Wallet::from_mnemonic(&phrase, 1).unwrap();
        assert_eq!(recovered.keys[0].pubkey_bytes().unwrap(), expected_pk);

        // Real cryptographic verification succeeds on exact phrase (even with extra spaces/case).
        let messy = format!("  {}  ", phrase.to_uppercase().replace(' ', "   "));
        verify_ephemeral_backup_phrase(&expected_pk, &messy).expect("valid phrase verifies");

        // Wrong phrase fails.
        let other = EphemeralBackupKey::generate_from_entropy_32([0x5bu8; 32]).unwrap();
        assert!(verify_ephemeral_backup_phrase(&expected_pk, other.mnemonic_phrase()).is_err());

        // BIP-39 helpers work.
        assert!(is_valid_bip39_word("abandon"));
        assert!(is_valid_bip39_word("ABANDON"));
        assert!(!is_valid_bip39_word("notawordxyz"));
        assert!(bip39_prefix_suggestions("aban", 5).contains(&"abandon"));
    }

    #[test]
    fn print_cross_platform_golden_vectors() {
        let (pc_pk, _pc_sk) = generate_keypair_from_seed([0x11u8; 32]);
        let (phone_pk, phone_sk) = generate_keypair_from_seed([0x22u8; 32]);
        let (backup_pk, _backup_sk) = generate_keypair_from_seed([0x33u8; 32]);
        let session_id = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];

        let invite_no_cb = PairingInvite {
            network: Network::Mainnet,
            session_id,
            threshold: 2,
            total_keys: 3,
            vault_name: "Savings Vault".into(),
            initiator_role: CosignerRole::Desktop,
            initiator_label: "Desktop PC".into(),
            initiator_pubkey: pc_pk,
            callback_url: None,
            account: 0,
            pool_size: 1,
        };
        let invite_with_cb = PairingInvite {
            callback_url: Some("http://192.168.1.42:49152/pair".into()),
            ..invite_no_cb.clone()
        };
        let resp = PairingResponse::create_signed(
            Network::Mainnet,
            session_id,
            &pc_pk,
            CosignerRole::Phone,
            "My Phone".into(),
            phone_pk,
            &phone_sk,
        )
        .unwrap();
        let vault = FinalVaultPayload::new(
            Network::Mainnet,
            session_id,
            2,
            "Savings Vault".into(),
            vec![
                VaultCosignerEntry::single(CosignerRole::Desktop, "Desktop PC".into(), pc_pk),
                VaultCosignerEntry::single(CosignerRole::Phone, "My Phone".into(), phone_pk),
                VaultCosignerEntry::single(
                    CosignerRole::OfflineBackup,
                    "Paper Backup".into(),
                    backup_pk,
                ),
            ],
        )
        .unwrap();
        let ks = KeySharePayload::create_signed(
            Network::Mainnet,
            CosignerRole::Phone,
            "My Phone".into(),
            phone_pk,
            &phone_sk,
        )
        .unwrap();

        let i_no_cb = invite_no_cb.encode().unwrap();
        let i_with_cb = invite_with_cb.encode().unwrap();
        let r_enc = resp.encode().unwrap();
        let v_enc = vault.encode().unwrap();
        let k_enc = ks.encode().unwrap();
        let addr_hash = vault.addr_hash().unwrap();
        let bech32m = vault.bech32m_address().unwrap();
        let sec_code = vault.security_code().unwrap();

        assert_eq!(
            MultisigQrMessage::decode(&i_no_cb).unwrap(),
            MultisigQrMessage::Invite(invite_no_cb)
        );
        assert_eq!(
            MultisigQrMessage::decode(&i_with_cb).unwrap(),
            MultisigQrMessage::Invite(invite_with_cb)
        );
        assert_eq!(
            MultisigQrMessage::decode(&r_enc).unwrap(),
            MultisigQrMessage::Response(resp)
        );
        assert_eq!(
            MultisigQrMessage::decode(&v_enc).unwrap(),
            MultisigQrMessage::FinalVault(vault)
        );
        assert_eq!(
            MultisigQrMessage::decode(&k_enc).unwrap(),
            MultisigQrMessage::KeyShare(ks)
        );
        assert_eq!(sec_code.len(), 9);
        assert!(bech32m.starts_with("xsl1z"));

        println!("GOLDEN_PC_PK={}", hex::encode(pc_pk));
        println!("GOLDEN_PHONE_PK={}", hex::encode(phone_pk));
        println!("GOLDEN_BACKUP_PK={}", hex::encode(backup_pk));
        println!("GOLDEN_SESSION_ID={}", hex::encode(session_id));
        println!("GOLDEN_INVITE_NO_CB={i_no_cb}");
        println!("GOLDEN_INVITE_WITH_CB={i_with_cb}");
        println!("GOLDEN_RESPONSE={r_enc}");
        println!("GOLDEN_VAULT={v_enc}");
        println!("GOLDEN_KEY_SHARE={k_enc}");
        println!("GOLDEN_ADDR_HASH={}", hex::encode(addr_hash));
        println!("GOLDEN_BECH32M={bech32m}");
        println!("GOLDEN_SECURITY_CODE={sec_code}");
    }

    #[test]
    fn xslms1_cosign_request_roundtrip_size_and_finalize() {
        use crate::params::{ADDR_VERSION_SQISIGN_L1, GRAINS_PER_SCRUPLE};
        use crate::wallet::Wallet;

        let pc_wallet = Wallet::from_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            1,
        )
        .unwrap();
        let phone_wallet = Wallet::from_mnemonic(
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
            1,
        )
        .unwrap();
        let (backup_pk, _) = generate_keypair_from_seed([0x33u8; 32]);

        let pc_pk = pc_wallet.keys[0].pubkey_bytes().unwrap();
        let phone_pk = phone_wallet.keys[0].pubkey_bytes().unwrap();
        let desc = MultisigDescriptor::new(2, vec![pc_pk, phone_pk, backup_pk]).unwrap();
        let vault_hash = desc.addr_hash().unwrap();

        let utxo = Utxo {
            txid: [0xabu8; 32],
            output: Output::new_v2(vault_hash, 10 * GRAINS_PER_SCRUPLE),
            is_coinbase: false,
        };
        let op = OutPoint {
            height: 420,
            tx_index: 1,
            out_index: 0,
        };
        let recipient_hash = [0xcd; 32];

        let mut ptx = PartialTx::propose(
            desc,
            &[(op, utxo)],
            ADDR_VERSION_SQISIGN_L1,
            recipient_hash,
            3 * GRAINS_PER_SCRUPLE,
            1_000,
        )
        .unwrap();

        // Desktop signs -> 1/2 approvals
        assert_eq!(ptx.sign_with_wallet(&pc_wallet).unwrap(), 1);
        let payload = CosignRequestPayload::new(Network::Mainnet, ptx.clone()).unwrap();
        let qr = payload.encode().unwrap();
        assert!(qr.starts_with("xslms1:p:"));
        // Typical 2-of-3 spend with 1 signature must stay compact (~715 chars, well below QR v40-L limit).
        assert!(
            qr.len() < 800,
            "expected compact xslms1:p QR under 800 chars, got {}",
            qr.len()
        );

        // Decode on "phone", verify lossless roundtrip, sign 2nd key, and finalize!
        let decoded = match MultisigQrMessage::decode(&qr).unwrap() {
            MultisigQrMessage::CosignRequest(c) => c,
            other => panic!("expected CosignRequest, got {other:?}"),
        };
        assert_eq!(decoded, payload);
        assert_eq!(
            decoded.partial_tx.sighash().unwrap(),
            ptx.sighash().unwrap()
        );

        let mut phone_ptx = decoded.partial_tx;
        assert_eq!(phone_ptx.sign_with_wallet(&phone_wallet).unwrap(), 1);
        let final_tx = phone_ptx.finalize().expect("2-of-3 finalize on phone");
        assert_eq!(final_tx.inputs.len(), 1);
        assert_eq!(final_tx.outputs.len(), 2);

        // Tamper detection on integrity tag.
        let mut tampered = qr.clone().into_bytes();
        let idx = tampered.len() / 2;
        tampered[idx] = if tampered[idx] == b'A' { b'B' } else { b'A' };
        assert!(MultisigQrMessage::decode(std::str::from_utf8(&tampered).unwrap()).is_err());

        println!("GOLDEN_COSIGN_P={qr}");
    }

    #[test]
    fn xslms1_v2_keypool_handshake_and_chunked_qr_roundtrip() {
        use crate::crypto::{derive_multisig_child_seed, derive_multisig_pubkey_pool};
        use crate::wallet::Wallet;

        let pc_wallet = Wallet::from_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            1,
        )
        .unwrap();
        let phone_wallet = Wallet::from_mnemonic(
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
            1,
        )
        .unwrap();
        let backup = EphemeralBackupKey::generate_from_entropy_32([0x5au8; 32]).unwrap();

        let pc_seed = pc_wallet.master_seed_bytes().unwrap().unwrap();
        let phone_seed = phone_wallet.master_seed_bytes().unwrap().unwrap();
        // Verify deterministic multisig HD seed compatibility at (0,0) vs (0,1)
        assert_eq!(
            derive_multisig_child_seed(&pc_seed, 0, 0),
            derive_child_seed(&pc_seed, 0)
        );
        assert_ne!(
            derive_multisig_child_seed(&pc_seed, 0, 1),
            derive_child_seed(&pc_seed, 1)
        );

        let pc_pool = derive_multisig_pubkey_pool(&pc_seed, 0, 0, 4);
        let phone_pool = derive_multisig_pubkey_pool(&phone_seed, 0, 0, 4);
        let backup_all = backup.derive_pubkey_pool(0, 0, 6).unwrap();
        assert_eq!(pc_pool[0], pc_wallet.keys[0].pubkey_bytes().unwrap());
        assert_eq!(phone_pool[0], phone_wallet.keys[0].pubkey_bytes().unwrap());
        assert_eq!(backup_all[0], backup.pubkey());

        let session_id = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
        let invite_v2 = PairingInvite {
            network: Network::Mainnet,
            session_id,
            threshold: 2,
            total_keys: 3,
            vault_name: "Private Vault".into(),
            initiator_role: CosignerRole::Desktop,
            initiator_label: "Desktop PC".into(),
            initiator_pubkey: pc_pool[0],
            callback_url: None,
            account: 0,
            pool_size: 4,
        };
        let inv_str = invite_v2.encode().unwrap();
        assert_eq!(
            MultisigQrMessage::decode(&inv_str).unwrap(),
            MultisigQrMessage::Invite(invite_v2.clone())
        );

        let phone_sk0 = phone_wallet.keys[0].secret_key_bytes().unwrap();
        let resp_v2 = PairingResponse::create_signed_with_pool(
            Network::Mainnet,
            session_id,
            &pc_pool[0],
            CosignerRole::Phone,
            "My Phone".into(),
            phone_pool[0],
            &phone_sk0,
            phone_pool[1..].to_vec(),
        )
        .unwrap();
        let resp_str = resp_v2.encode().unwrap();
        let decoded_resp = match MultisigQrMessage::decode(&resp_str).unwrap() {
            MultisigQrMessage::Response(r) => r,
            other => panic!("expected Response, got {other:?}"),
        };
        assert_eq!(decoded_resp, resp_v2);
        decoded_resp
            .verify_for_session(Network::Mainnet, &session_id, &pc_pool[0])
            .expect("v2 response PoP verifies");

        // Tampering with a single key in extra_pubkeys MUST fail PoP!
        let mut tampered_resp = decoded_resp.clone();
        tampered_resp.extra_pubkeys[0] = pc_pool[1];
        assert!(matches!(
            tampered_resp.verify_for_session(Network::Mainnet, &session_id, &pc_pool[0]),
            Err(MultisigQrError::InvalidProofOfPossession)
        ));

        let final_v2 = FinalVaultPayload::new_with_account(
            Network::Mainnet,
            session_id,
            2,
            "Private Vault".into(),
            0,
            vec![
                VaultCosignerEntry {
                    role: CosignerRole::Desktop,
                    label: "Desktop PC".into(),
                    pubkey: pc_pool[0],
                    extra_pubkeys: pc_pool[1..].to_vec(),
                    backup_reserve: Vec::new(),
                },
                VaultCosignerEntry {
                    role: CosignerRole::Phone,
                    label: "My Phone".into(),
                    pubkey: phone_pool[0],
                    extra_pubkeys: phone_pool[1..].to_vec(),
                    backup_reserve: Vec::new(),
                },
                VaultCosignerEntry {
                    role: CosignerRole::OfflineBackup,
                    label: "Paper Backup".into(),
                    pubkey: backup_all[0],
                    extra_pubkeys: backup_all[1..4].to_vec(),
                    backup_reserve: backup_all[4..].to_vec(),
                },
            ],
        )
        .unwrap();
        let final_str = final_v2.encode().unwrap();
        let decoded_final = match MultisigQrMessage::decode(&final_str).unwrap() {
            MultisigQrMessage::FinalVault(v) => v,
            other => panic!("expected FinalVault, got {other:?}"),
        };
        assert_eq!(decoded_final, final_v2);
        assert_eq!(decoded_final.pool_size(), 4);

        // Chunked animated QR roundtrip (out-of-order ingestion!)
        let frames = encode_chunked_qr(&final_str, 250).unwrap();
        assert!(frames.len() > 3);
        let mut asm = ChunkedQrAssembler::new();
        let mut completed = None;
        for f in frames.iter().rev() {
            assert!(ChunkedQrAssembler::is_chunk_frame(f));
            let prog = asm.feed(f).unwrap();
            if prog.completed.is_some() {
                completed = prog.completed;
            }
        }
        assert_eq!(completed.as_deref(), Some(final_str.as_str()));

        println!(
            "GOLDEN_MS_HD_SEED_0_0={}",
            hex::encode(derive_multisig_child_seed(&pc_seed, 0, 0))
        );
        println!(
            "GOLDEN_MS_HD_SEED_0_1={}",
            hex::encode(derive_multisig_child_seed(&pc_seed, 0, 1))
        );
        println!(
            "GOLDEN_MS_HD_SEED_0_2={}",
            hex::encode(derive_multisig_child_seed(&pc_seed, 0, 2))
        );
        println!("GOLDEN_MS_HD_PK_0_1={}", hex::encode(pc_pool[1]));
        println!("GOLDEN_INVITE_V2={inv_str}");
        println!("GOLDEN_RESPONSE_V2={resp_str}");
        println!("GOLDEN_FINAL_V2={final_str}");
        println!("GOLDEN_CHUNK_0={}", frames[0]);
    }

    #[test]
    fn lan_handoff_pointer_roundtrip_and_strict_rejections() {
        let ptr = LanHandoffPointer {
            session_id: [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
            ip: Ipv4Addr::new(192, 168, 0, 176),
            port: 45821,
        };
        let enc = ptr.encode().unwrap();
        assert_eq!(enc, "xslms1:l:0123456789abcdef@192.168.0.176:45821");
        assert!(LanHandoffPointer::is_handoff_qr(&enc));
        assert_eq!(LanHandoffPointer::decode(&enc).unwrap(), ptr);
        assert_eq!(
            LanHandoffPointer::decode("XSLMS1:L:0123456789ABCDEF@192.168.0.176:45821").unwrap(),
            ptr
        );
        // Reject public IPs, loopback, low ports, zero session, whitespace
        assert!(LanHandoffPointer::decode("xslms1:l:0123456789abcdef@8.8.8.8:45821").is_err());
        assert!(LanHandoffPointer::decode("xslms1:l:0123456789abcdef@127.0.0.1:45821").is_err());
        assert!(LanHandoffPointer::decode("xslms1:l:0123456789abcdef@192.168.0.176:80").is_err());
        assert!(
            LanHandoffPointer::decode("xslms1:l:0000000000000000@192.168.0.176:45821").is_err()
        );
    }

    #[test]
    fn non_ascii_prefix_sniffing_never_panics_and_rotated_pool_duplicates_rejected() {
        // Byte index 9 falls inside multi-byte UTF-8 characters (`é` / emoji) — MUST NOT panic!
        for sample in ["https://é.com", "01234567éabc", "🚀🎉🔥✨", "xslms1:é", ""] {
            assert!(!ChunkedQrAssembler::is_chunk_frame(sample));
            assert!(!LanHandoffPointer::is_handoff_qr(sample));
        }

        // Duplicate key across cosigners at rotated index 1 must be rejected by FinalVaultPayload::validate
        let (pk_a0, _) = generate_keypair_from_seed([0x11; 32]);
        let (pk_b0, _) = generate_keypair_from_seed([0x22; 32]);
        let (pk_dup1, _) = generate_keypair_from_seed([0x33; 32]);
        let mut entries = vec![
            VaultCosignerEntry {
                role: CosignerRole::Desktop,
                label: "PC".into(),
                pubkey: pk_a0,
                extra_pubkeys: vec![pk_dup1],
                backup_reserve: Vec::new(),
            },
            VaultCosignerEntry {
                role: CosignerRole::Phone,
                label: "Phone".into(),
                pubkey: pk_b0,
                extra_pubkeys: vec![pk_dup1],
                backup_reserve: Vec::new(),
            },
        ];
        entries.sort_by_key(|e| e.pubkey);
        let bad_payload = FinalVaultPayload {
            network: Network::Mainnet,
            session_id: [1u8; 8],
            threshold: 2,
            vault_name: "Dup Test".into(),
            account: 0,
            cosigners: entries,
        };
        assert!(
            bad_payload.validate().is_err(),
            "duplicate key at rotated index 1 must fail validation"
        );
    }

    #[test]
    fn l3_pairing_pop_v3_binds_role_and_label_and_rejects_downgrade() {
        let (pc_pk, _) = generate_keypair_from_seed([0x11; 32]);
        let (phone_pk, phone_sk) = generate_keypair_from_seed([0x22; 32]);
        let (extra_pk, _) = generate_keypair_from_seed([0x33; 32]);
        let session_id = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02];

        // Test both single-key and keypool v3 responses.
        for extra in [Vec::new(), vec![extra_pk]] {
            let resp = PairingResponse::create_signed_with_pool(
                Network::Mainnet,
                session_id,
                &pc_pk,
                CosignerRole::Phone,
                "Alice Phone".into(),
                phone_pk,
                &phone_sk,
                extra,
            )
            .unwrap();
            let encoded = resp.encode().unwrap();
            let decoded = match MultisigQrMessage::decode(&encoded).unwrap() {
                MultisigQrMessage::Response(r) => r,
                other => panic!("expected Response, got {other:?}"),
            };
            decoded
                .verify_for_session(Network::Mainnet, &session_id, &pc_pk)
                .expect("unmodified v3 response verifies");

            // Tampering cosigner_role (even with recomputed BLAKE3 tag via encode()) MUST fail PoP!
            let mut tampered_role = decoded.clone();
            tampered_role.cosigner_role = CosignerRole::OfflineBackup;
            let tampered_role_qr = tampered_role.encode().unwrap();
            let decoded_role = match MultisigQrMessage::decode(&tampered_role_qr).unwrap() {
                MultisigQrMessage::Response(r) => r,
                other => panic!("expected Response, got {other:?}"),
            };
            assert!(matches!(
                decoded_role.verify_for_session(Network::Mainnet, &session_id, &pc_pk),
                Err(MultisigQrError::InvalidProofOfPossession)
            ));
            assert!(matches!(
                decoded_role.verify_for_session_compat(Network::Mainnet, &session_id, &pc_pk),
                Err(MultisigQrError::InvalidProofOfPossession)
            ));

            // Tampering cosigner_label (even with recomputed BLAKE3 tag via encode()) MUST fail PoP!
            let mut tampered_label = decoded.clone();
            tampered_label.cosigner_label = "Hardware Vault".into();
            let tampered_label_qr = tampered_label.encode().unwrap();
            let decoded_label = match MultisigQrMessage::decode(&tampered_label_qr).unwrap() {
                MultisigQrMessage::Response(r) => r,
                other => panic!("expected Response, got {other:?}"),
            };
            assert!(matches!(
                decoded_label.verify_for_session(Network::Mainnet, &session_id, &pc_pk),
                Err(MultisigQrError::InvalidProofOfPossession)
            ));
            assert!(matches!(
                decoded_label.verify_for_session_compat(Network::Mainnet, &session_id, &pc_pk),
                Err(MultisigQrError::InvalidProofOfPossession)
            ));
            assert_eq!(
                decoded
                    .verify_for_session_compat(Network::Mainnet, &session_id, &pc_pk)
                    .unwrap(),
                PopMetadataAuth::Authenticated
            );
        }

        // Legacy v1 response (signed without role/label) MUST be rejected by default verify_for_session
        // (preventing downgrade attacks), while verify_for_session_legacy / compat accept it explicitly
        // and flag metadata as unauthenticated.
        let legacy_digest = response_pop_digest(Network::Mainnet, &session_id, &pc_pk, &phone_pk);
        let legacy_sig = sign_message(&phone_sk, &legacy_digest).unwrap();
        let legacy_resp = PairingResponse {
            network: Network::Mainnet,
            session_id,
            cosigner_role: CosignerRole::Phone,
            cosigner_label: "Legacy Phone".into(),
            cosigner_pubkey: phone_pk,
            pop_sig: legacy_sig,
            extra_pubkeys: Vec::new(),
        };
        assert!(matches!(
            legacy_resp.verify_for_session(Network::Mainnet, &session_id, &pc_pk),
            Err(MultisigQrError::InvalidProofOfPossession)
        ));
        legacy_resp
            .verify_for_session_legacy(Network::Mainnet, &session_id, &pc_pk)
            .expect("explicit legacy verifier accepts v1");
        assert_eq!(
            legacy_resp
                .verify_for_session_compat(Network::Mainnet, &session_id, &pc_pk)
                .unwrap(),
            PopMetadataAuth::UnauthenticatedLegacy
        );

        // Legacy v2 keypool response similarly reports UnauthenticatedLegacy on compat path.
        let legacy_v2_digest = response_pop_digest_v2(
            Network::Mainnet,
            &session_id,
            &pc_pk,
            &phone_pk,
            &[extra_pk],
        );
        let legacy_v2_sig = sign_message(&phone_sk, &legacy_v2_digest).unwrap();
        let legacy_v2_resp = PairingResponse {
            network: Network::Mainnet,
            session_id,
            cosigner_role: CosignerRole::OfflineBackup,
            cosigner_label: "Spoofed".into(),
            cosigner_pubkey: phone_pk,
            pop_sig: legacy_v2_sig,
            extra_pubkeys: vec![extra_pk],
        };
        assert!(matches!(
            legacy_v2_resp.verify_for_session(Network::Mainnet, &session_id, &pc_pk),
            Err(MultisigQrError::InvalidProofOfPossession)
        ));
        assert_eq!(
            legacy_v2_resp
                .verify_for_session_compat(Network::Mainnet, &session_id, &pc_pk)
                .unwrap(),
            PopMetadataAuth::UnauthenticatedLegacy
        );
    }

    #[test]
    fn l3_key_share_v2_binds_role_label_rejects_downgrade_and_compat_marks_legacy_v1() {
        let (phone_pk, phone_sk) = generate_keypair_from_seed([0x29; 32]);

        let ks_v2 = KeySharePayload::create_signed(
            Network::Mainnet,
            CosignerRole::Phone,
            "Alice Phone".into(),
            phone_pk,
            &phone_sk,
        )
        .unwrap();
        assert_eq!(ks_v2.version, XSLMS_VERSION_KEY_SHARE_V2);
        let enc_v2 = ks_v2.encode().unwrap();
        let dec_v2 = match MultisigQrMessage::decode(&enc_v2).unwrap() {
            MultisigQrMessage::KeyShare(k) => k,
            other => panic!("expected KeyShare, got {other:?}"),
        };
        assert_eq!(dec_v2, ks_v2);
        dec_v2.verify_for_network(Network::Mainnet).unwrap();
        assert_eq!(
            dec_v2.verify_for_network_compat(Network::Mainnet).unwrap(),
            PopMetadataAuth::Authenticated
        );

        // Tampering role or label on v2 MUST fail both strict and compat verifiers.
        let mut tampered_role = dec_v2.clone();
        tampered_role.cosigner_role = CosignerRole::OfflineBackup;
        let dec_role = match MultisigQrMessage::decode(&tampered_role.encode().unwrap()).unwrap() {
            MultisigQrMessage::KeyShare(k) => k,
            other => panic!("expected KeyShare, got {other:?}"),
        };
        assert!(matches!(
            dec_role.verify_for_network(Network::Mainnet),
            Err(MultisigQrError::InvalidProofOfPossession)
        ));
        assert!(matches!(
            dec_role.verify_for_network_compat(Network::Mainnet),
            Err(MultisigQrError::InvalidProofOfPossession)
        ));

        let mut tampered_label = dec_v2.clone();
        tampered_label.cosigner_label = "Spoofed Backup".into();
        let dec_label = match MultisigQrMessage::decode(&tampered_label.encode().unwrap()).unwrap()
        {
            MultisigQrMessage::KeyShare(k) => k,
            other => panic!("expected KeyShare, got {other:?}"),
        };
        assert!(matches!(
            dec_label.verify_for_network_compat(Network::Mainnet),
            Err(MultisigQrError::InvalidProofOfPossession)
        ));

        // Downgrading v2 -> version 1 with tampered metadata MUST fail (domain separation).
        let mut downgraded = dec_v2.clone();
        downgraded.version = XSLMS_VERSION;
        downgraded.cosigner_role = CosignerRole::OfflineBackup;
        let dec_down = match MultisigQrMessage::decode(&downgraded.encode().unwrap()).unwrap() {
            MultisigQrMessage::KeyShare(k) => k,
            other => panic!("expected KeyShare, got {other:?}"),
        };
        assert!(matches!(
            dec_down.verify_for_network_compat(Network::Mainnet),
            Err(MultisigQrError::InvalidProofOfPossession)
        ));

        // Genuine legacy v1 KeyShare fails strict verify_for_network, passes compat as UnauthenticatedLegacy.
        let v1_digest = key_share_pop_digest(Network::Mainnet, &phone_pk);
        let v1_sig = sign_message(&phone_sk, &v1_digest).unwrap();
        let ks_v1 = KeySharePayload {
            version: XSLMS_VERSION,
            network: Network::Mainnet,
            cosigner_role: CosignerRole::OfflineBackup,
            cosigner_label: "Legacy Spoof".into(),
            cosigner_pubkey: phone_pk,
            pop_sig: v1_sig,
        };
        let dec_v1 = match MultisigQrMessage::decode(&ks_v1.encode().unwrap()).unwrap() {
            MultisigQrMessage::KeyShare(k) => k,
            other => panic!("expected KeyShare, got {other:?}"),
        };
        assert_eq!(dec_v1.version, XSLMS_VERSION);
        assert!(matches!(
            dec_v1.verify_for_network(Network::Mainnet),
            Err(MultisigQrError::InvalidProofOfPossession)
        ));
        assert_eq!(
            dec_v1.verify_for_network_compat(Network::Mainnet).unwrap(),
            PopMetadataAuth::UnauthenticatedLegacy
        );

        // Claiming version == 2 with a v1 signature MUST fail (no fallback to v1 when version == 2).
        let mut fake_v2 = ks_v1;
        fake_v2.version = XSLMS_VERSION_KEY_SHARE_V2;
        assert!(matches!(
            fake_v2.verify_for_network_compat(Network::Mainnet),
            Err(MultisigQrError::InvalidProofOfPossession)
        ));
    }

    #[test]
    fn m9_l4_verify_for_session_checks_pop_before_extra_pubkey_curves_and_caps_payloads() {
        let (pc_pk, _) = generate_keypair_from_seed([0x11; 32]);
        let (phone_pk, phone_sk) = generate_keypair_from_seed([0x22; 32]);
        let session_id = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];

        // Singular / invalid SQIsign curve pubkey
        let mut bogus_pk = [0u8; PK_LEN];
        bogus_pk[0] = 2;

        // 1. Unauthenticated response with bogus extra_pubkeys and invalid pop_sig MUST fail at
        //    PoP verification BEFORE touching validate_public_key_curve on extra_pubkeys.
        let unauth_resp = PairingResponse {
            network: Network::Mainnet,
            session_id,
            cosigner_role: CosignerRole::Phone,
            cosigner_label: "Attacker".into(),
            cosigner_pubkey: phone_pk,
            pop_sig: [0u8; SIG_LEN],
            extra_pubkeys: vec![bogus_pk; 64],
        };
        assert!(matches!(
            unauth_resp.verify_for_session(Network::Mainnet, &session_id, &pc_pk),
            Err(MultisigQrError::InvalidProofOfPossession)
        ));
        // Wrong session_id rejects even earlier (before curve or sig checks).
        assert!(matches!(
            unauth_resp.verify_for_session(Network::Mainnet, &[0xff; 8], &pc_pk),
            Err(MultisigQrError::SessionMismatch)
        ));

        // 2. Authenticated response (valid PoP over bogus extra_pubkeys) MUST still reject the
        //    bogus extra_pubkey curve after PoP passes!
        let auth_bad_extra = PairingResponse::create_signed_with_pool(
            Network::Mainnet,
            session_id,
            &pc_pk,
            CosignerRole::Phone,
            "Phone".into(),
            phone_pk,
            &phone_sk,
            vec![bogus_pk],
        )
        .unwrap();
        assert!(matches!(
            auth_bad_extra.verify_for_session(Network::Mainnet, &session_id, &pc_pk),
            Err(MultisigQrError::InvalidPublicKeyCurve)
        ));

        // 3. Per-type payload size caps enforced BEFORE base64 decoding.
        let oversized_invite = format!("xslms1:i:{}", "A".repeat(MAX_XSLMS_INVITE_CHARS + 1));
        assert!(matches!(
            MultisigQrMessage::decode(&oversized_invite),
            Err(MultisigQrError::InvalidParams(_))
        ));
        let oversized_ks = format!("xslms1:k:{}", "A".repeat(MAX_XSLMS_KEY_SHARE_CHARS + 1));
        assert!(matches!(
            MultisigQrMessage::decode(&oversized_ks),
            Err(MultisigQrError::InvalidParams(_))
        ));

        // 4. FinalVaultPayload aggregate pubkey cap rejected before curve validation.
        let (pk_a, _) = generate_keypair_from_seed([0x41; 32]);
        let (pk_b, _) = generate_keypair_from_seed([0x42; 32]);
        let (pk_c, _) = generate_keypair_from_seed([0x43; 32]);
        let mut pks = [pk_a, pk_b, pk_c];
        pks.sort();
        // 3 cosigners * (1 + 12_000) = 36_003 > MAX_FINAL_VAULT_TOTAL_PUBKEYS (36_000)
        let huge_vault = FinalVaultPayload {
            network: Network::Mainnet,
            session_id,
            threshold: 2,
            vault_name: "Huge".into(),
            account: 0,
            cosigners: pks
                .iter()
                .enumerate()
                .map(|(i, &pk)| VaultCosignerEntry {
                    role: CosignerRole::Other,
                    label: format!("K{i}"),
                    pubkey: pk,
                    extra_pubkeys: vec![[(i as u8) + 1; PK_LEN]; 12_000],
                    backup_reserve: Vec::new(),
                })
                .collect(),
        };
        assert!(matches!(
            huge_vault.validate_pubkeys(),
            Err(MultisigQrError::InvalidParams(_))
        ));
    }

    #[test]
    fn l5_chunked_qr_assembler_enforces_per_chunk_and_total_byte_bounds() {
        let mut asm = ChunkedQrAssembler::new();

        // 1. Single chunk exceeding MAX_QR_CHUNK_BYTES is rejected immediately.
        let oversized_data = "A".repeat(MAX_QR_CHUNK_BYTES + 1);
        let oversized_frame = format!("xslms1:c:abcd:1/2:{oversized_data}");
        assert!(matches!(
            asm.feed(&oversized_frame),
            Err(MultisigQrError::InvalidParams(_))
        ));
        assert!(asm.progress().is_none());

        // 2. Cumulative bytes exceeding MAX_QR_ASSEMBLED_BYTES rejected before completing.
        // 1024 * 4096 = 4 MiB exactly (accepted); chunk 1025 pushes over 4 MiB -> rejected!
        let max_chunk = "B".repeat(MAX_QR_CHUNK_BYTES);
        let total = (MAX_QR_ASSEMBLED_BYTES / MAX_QR_CHUNK_BYTES) + 2;
        assert!(total <= MAX_QR_CHUNKS);
        for seq in 1..=(MAX_QR_ASSEMBLED_BYTES / MAX_QR_CHUNK_BYTES) {
            let frame = format!("xslms1:c:1234:{seq}/{total}:{max_chunk}");
            let prog = asm.feed(&frame).expect("within assembled byte cap");
            assert!(prog.completed.is_none());
        }
        // Re-feeding an already-received chunk replaces its bytes without tripping the cap.
        let dup_frame = format!("xslms1:c:1234:1/{total}:{max_chunk}");
        asm.feed(&dup_frame)
            .expect("replacing existing slot must not double-count");
        // One more distinct chunk pushes total over MAX_QR_ASSEMBLED_BYTES -> error!
        let overflow_seq = (MAX_QR_ASSEMBLED_BYTES / MAX_QR_CHUNK_BYTES) + 1;
        let overflow_frame = format!("xslms1:c:1234:{overflow_seq}/{total}:{max_chunk}");
        assert!(matches!(
            asm.feed(&overflow_frame),
            Err(MultisigQrError::InvalidParams(_))
        ));
    }

    #[test]
    fn l7_lan_handoff_pointer_rejects_oversized_and_non_canonical_inputs() {
        let long_str = format!("xslms1:l:0123456789abcdef@192.168.0.1:{}", "1".repeat(80));
        assert!(LanHandoffPointer::decode(&long_str).is_err());
        // Leading zeros in port / IP rejected.
        assert!(
            LanHandoffPointer::decode("xslms1:l:0123456789abcdef@192.168.0.176:08080").is_err()
        );
        assert!(
            LanHandoffPointer::decode("xslms1:l:0123456789abcdef@192.168.000.176:8080").is_err()
        );
    }
}

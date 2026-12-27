use rand::rngs::OsRng;
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sqisign_rs::{CompressedSignature, Level1, PublicKey, SigningKey};
use sqisign_verify::ec::basis::{ec_curve_to_basis_2f_from_hint, ec_curve_to_basis_2f_to_hint};
use sqisign_verify::ec::point::ec_dbl_iter;
use sqisign_verify::ec::EcCurve;
use sqisign_verify::precomp::EXTRA_TORSION;
use sqisign_verify::sqisign::{level1 as sqisign_level1_params, public_key_from_bytes};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::params::{is_supported_addr_version, Network, MAX_MULTISIG_KEYS};

/// SQIsign Round-3 Level 1 public key size in bytes.
pub const PK_LEN: usize = 83;
/// SQIsign Round-3 Level 1 compressed signature size in bytes.
pub const SIG_LEN: usize = 176;
/// 256-bit hash / address digest size.
pub const HASH_LEN: usize = 32;

/// SIP-0003 domain separation tag for one-way 64-byte child sub-seed derivation (`BLAKE3_XOF`).
pub const SUBSEED_DOMAIN: &[u8] = b"scruple-subseed-v1";
/// SIP-0003 domain separation tag for the 4-byte `xslsubA...` envelope integrity checksum.
pub const SUBSEED_TOKEN_CHECKSUM_DOMAIN: &[u8] = b"scruple-subseed-token-v1";
/// Canonical SIP-0003 v1 portable sub-seed envelope prefix.
pub const SUBSEED_TOKEN_PREFIX: &str = "xslsubA";
/// Canonical SIP-0003 v1 binary payload version byte.
pub const SUBSEED_TOKEN_VERSION_V1: u8 = 0x01;
/// Binary payload length in bytes: `version (1) + subseed_index (4) + sub_seed (64)`.
pub const SUBSEED_TOKEN_PAYLOAD_LEN: usize = 1 + 4 + 64;
/// Trailing BLAKE3 checksum length in bytes.
pub const SUBSEED_TOKEN_CHECKSUM_LEN: usize = 4;
/// Total decoded binary envelope length (`payload || checksum_4` = 73 bytes).
pub const SUBSEED_TOKEN_RAW_LEN: usize = SUBSEED_TOKEN_PAYLOAD_LEN + SUBSEED_TOKEN_CHECKSUM_LEN;
/// Unpadded RFC 4648 §5 Base64url length of [`SUBSEED_TOKEN_RAW_LEN`] (`73` bytes -> `98` chars).
const SUBSEED_TOKEN_B64_LEN: usize = 98;
/// Exact ASCII length of a canonical `xslsubA...` envelope (`7 + 98 = 105` chars).
pub const SUBSEED_TOKEN_ENCODED_LEN: usize = SUBSEED_TOKEN_PREFIX.len() + SUBSEED_TOKEN_B64_LEN;

pub type Hash32 = [u8; HASH_LEN];

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid public key encoding")]
    InvalidPublicKey,
    #[error("invalid secret key encoding")]
    InvalidSecretKey,
    #[error("invalid signature encoding")]
    InvalidSignatureEncoding,
    #[error("signature verification failed")]
    VerificationFailed,
    #[error("non-canonical SQIsign basis hint")]
    NonCanonicalHint,
    #[error("signing failed")]
    SigningFailed,
    #[error("invalid multisig parameters: {0}")]
    InvalidMultisigParams(String),
    #[error("invalid sub-seed index {0}: subseed_index must be >= 1")]
    InvalidSubSeedIndex(u32),
    #[error("invalid sub-seed token: {0}")]
    InvalidSubSeedToken(&'static str),
}

/// Domain-separated BLAKE3 hash.
pub fn blake3_domain(domain: &[u8], data: &[u8]) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

/// Derive a 32-byte v1 Scruple address hash from an 83-byte SQIsign Level 1 public key.
pub fn address_hash_from_pubkey(pk_bytes: &[u8; PK_LEN]) -> Hash32 {
    blake3_domain(b"scruple-addr-v1", pk_bytes)
}

/// Derive a 32-byte v2 Scruple M-of-N multisig address hash from a threshold and strictly ascending
/// 83-byte SQIsign Level 1 public keys.
///
/// Validates `1 <= threshold <= pubkeys.len() <= MAX_MULTISIG_KEYS` and `pubkeys[i-1] < pubkeys[i]`.
pub fn multisig_address_hash(
    threshold: u8,
    pubkeys: &[[u8; PK_LEN]],
) -> Result<Hash32, CryptoError> {
    if pubkeys.is_empty() || pubkeys.len() > MAX_MULTISIG_KEYS {
        return Err(CryptoError::InvalidMultisigParams(format!(
            "key count {} out of range 1..={MAX_MULTISIG_KEYS}",
            pubkeys.len()
        )));
    }
    if threshold == 0 || (threshold as usize) > pubkeys.len() {
        return Err(CryptoError::InvalidMultisigParams(format!(
            "threshold {threshold} out of range 1..={}",
            pubkeys.len()
        )));
    }
    for w in pubkeys.windows(2) {
        if w[0] >= w[1] {
            return Err(CryptoError::InvalidMultisigParams(
                "multisig pubkeys must be strictly sorted ascending without duplicates".into(),
            ));
        }
    }
    let n = pubkeys.len() as u8;
    let mut data = Vec::with_capacity(2 + pubkeys.len() * PK_LEN);
    data.push(threshold);
    data.push(n);
    for pk in pubkeys {
        data.extend_from_slice(pk);
    }
    Ok(blake3_domain(b"scruple-addr-v2", &data))
}

/// Format a versioned Scruple address in legacy human-readable hex (`xsl1:<64-hex>` or `xsl2:<64-hex>`).
///
/// Retained for backward compatibility with existing wallet files and callers; prefer
/// [`format_address_bech32m`] for checksummed, network-scoped user-facing addresses.
pub fn format_address(version: u8, hash: &Hash32) -> String {
    format!("xsl{version}:{}", hex::encode(hash))
}

const BECH32M_CONST: u32 = 0x2bc8_30a3;
const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, &g) in GEN.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        out.push(b >> 5);
    }
    out.push(0);
    for b in hrp.bytes() {
        out.push(b & 31);
    }
    out
}

fn bech32m_create_checksum(hrp: &str, data: &[u8]) -> [u8; 6] {
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(data);
    values.extend_from_slice(&[0u8; 6]);
    let polymod = bech32_polymod(&values) ^ BECH32M_CONST;
    let mut checksum = [0u8; 6];
    for (i, slot) in checksum.iter_mut().enumerate() {
        *slot = ((polymod >> (5 * (5 - i))) & 31) as u8;
    }
    checksum
}

fn bech32m_verify_checksum(hrp: &str, data: &[u8]) -> bool {
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(data);
    bech32_polymod(&values) == BECH32M_CONST
}

fn convert_bits(data: &[u8], from_bits: u32, to_bits: u32, pad: bool) -> Result<Vec<u8>, String> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let maxv: u32 = (1u32 << to_bits) - 1;
    let mut out = Vec::with_capacity((data.len() * from_bits as usize).div_ceil(to_bits as usize));
    for &val in data {
        let v = u32::from(val);
        if (v >> from_bits) != 0 {
            return Err("invalid base32 value".into());
        }
        acc = (acc << from_bits) | v;
        bits += from_bits;
        while bits >= to_bits {
            bits -= to_bits;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to_bits - bits)) & maxv) as u8);
        }
    } else if bits >= from_bits || ((acc << (to_bits - bits)) & maxv) != 0 {
        return Err("non-zero padding in Bech32m address".into());
    }
    Ok(out)
}

/// Return the canonical BIP-350 Bech32m human-readable prefix for `network`
/// (`"xsl"` for Mainnet, `"txsl"` for Testnet, `"dxsl"` for Devnet).
pub fn network_address_hrp(network: Network) -> &'static str {
    match network {
        Network::Mainnet => "xsl",
        Network::Testnet => "txsl",
        Network::Devnet => "dxsl",
    }
}

fn network_from_hrp(hrp: &str) -> Option<Network> {
    match hrp {
        "xsl" => Some(Network::Mainnet),
        "txsl" => Some(Network::Testnet),
        "dxsl" => Some(Network::Devnet),
        _ => None,
    }
}

/// Format a Scruple address using BIP-350 Bech32m with network-scoped HRP and a 6-character BCH
/// typo-detection checksum (`xsl1p...` mainnet v1, `xsl1z...` mainnet v2, `txsl1...` testnet,
/// `dxsl1...` devnet).
pub fn format_address_bech32m(network: Network, version: u8, hash: &Hash32) -> String {
    let hrp = network_address_hrp(network);
    let mut data = Vec::with_capacity(1 + 52);
    data.push(version & 31);
    let words = convert_bits(hash, 8, 5, true).expect("32-byte hash converts to 5-bit words");
    data.extend_from_slice(&words);
    let checksum = bech32m_create_checksum(hrp, &data);

    let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for d in data.into_iter().chain(checksum) {
        out.push(BECH32_CHARSET[d as usize] as char);
    }
    out
}

fn parse_bech32m_address(s: &str) -> Result<(Network, u8, Hash32), String> {
    let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = s.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err("Bech32m address must not mix uppercase and lowercase characters".into());
    }
    if s.bytes().any(|b| !(33..=126).contains(&b)) {
        return Err("Bech32m address contains invalid ASCII characters".into());
    }
    let lower = s.to_ascii_lowercase();
    let sep = lower.rfind('1').ok_or_else(|| {
        "invalid address format (expected Bech32m xsl1.../txsl1.../dxsl1... or xsl1:<64-hex>)"
            .to_string()
    })?;
    let hrp = &lower[..sep];
    let data_part = &lower[sep + 1..];
    let network = network_from_hrp(hrp).ok_or_else(|| {
        format!("unknown Scruple address prefix {hrp:?} (expected 'xsl', 'txsl', or 'dxsl')")
    })?;
    if data_part.len() < 7 {
        return Err("Bech32m address payload too short".into());
    }

    let mut values = Vec::with_capacity(data_part.len());
    for b in data_part.bytes() {
        let pos = BECH32_CHARSET
            .iter()
            .position(|&c| c == b)
            .ok_or_else(|| format!("invalid Bech32m character {:?}", b as char))?;
        values.push(pos as u8);
    }
    if !bech32m_verify_checksum(hrp, &values) {
        return Err("invalid Bech32m address checksum (possible typo)".into());
    }

    let payload = &values[..values.len() - 6];
    let version = payload[0];
    if !is_supported_addr_version(version) {
        return Err(format!("unsupported address version {version}"));
    }
    let decoded = convert_bits(&payload[1..], 5, 8, false)?;
    let hash: Hash32 = decoded
        .try_into()
        .map_err(|_| "Bech32m address hash must be exactly 32 bytes".to_string())?;
    Ok((network, version, hash))
}

fn parse_legacy_hex_address(s: &str) -> Result<(u8, Hash32), String> {
    let (prefix, hex_part) = s
        .split_once(':')
        .ok_or_else(|| "address must look like xsl1:<64-hex> or xsl2:<64-hex>".to_string())?;
    let ver_str = prefix
        .strip_prefix("xsl")
        .ok_or_else(|| "address prefix must start with 'xsl'".to_string())?;
    if ver_str.is_empty()
        || !ver_str.bytes().all(|b| b.is_ascii_digit())
        || (ver_str.len() > 1 && ver_str.starts_with('0'))
    {
        return Err("invalid address version number".to_string());
    }
    let version: u8 = ver_str
        .parse()
        .map_err(|_| "invalid address version number".to_string())?;
    if !is_supported_addr_version(version) {
        return Err(format!("unsupported address version {version}"));
    }
    if hex_part.len() != HASH_LEN * 2 {
        return Err("address hash must be 64 hex chars (32 bytes)".to_string());
    }
    let raw = hex::decode(hex_part).map_err(|e| format!("invalid hex in address: {e}"))?;
    let hash: Hash32 = raw
        .try_into()
        .map_err(|_| "address hash must be exactly 32 bytes".to_string())?;
    Ok((version, hash))
}

/// Parse either a checksummed network-scoped Bech32m address (`xsl1...`, `txsl1...`, `dxsl1...`)
/// or a legacy hex address (`xsl1:<64-hex>`, `xsl2:<64-hex>`), returning
/// `(network_opt, version, addr_hash)`.
pub fn parse_address_with_network(s: &str) -> Result<(Option<Network>, u8, Hash32), String> {
    let trimmed = s.trim();
    if trimmed.contains(':') {
        let (ver, hash) = parse_legacy_hex_address(trimmed)?;
        Ok((None, ver, hash))
    } else {
        let (net, ver, hash) = parse_bech32m_address(trimmed)?;
        Ok((Some(net), ver, hash))
    }
}

/// Parse a Scruple address and verify that any network-scoped Bech32m prefix matches `expected`.
/// Returns `(version, addr_hash, is_legacy_unchecksummed)`.
pub fn parse_address_for_network(s: &str, expected: Network) -> Result<(u8, Hash32, bool), String> {
    let (net_opt, ver, hash) = parse_address_with_network(s)?;
    match net_opt {
        Some(net) if net != expected => Err(format!(
            "address network mismatch: address is for {net:?} ({}1...), but active network is {expected:?} ({}1...)",
            network_address_hrp(net),
            network_address_hrp(expected)
        )),
        Some(_) => Ok((ver, hash, false)),
        None => Ok((ver, hash, true)),
    }
}

/// Parse a formatted Scruple address (Bech32m `xsl1...`/`txsl1...`/`dxsl1...` or legacy
/// `xsl1:<64-hex>` / `xsl2:<64-hex>`) into `(version, hash)`.
pub fn parse_address(s: &str) -> Result<(u8, Hash32), String> {
    let (_net, ver, hash) = parse_address_with_network(s)?;
    Ok((ver, hash))
}

/// Compute a binary Merkle root over a list of 32-byte leaves using domain-separated BLAKE3.
pub fn merkle_root(leaves: &[Hash32]) -> Hash32 {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut level: Vec<Hash32> = leaves
        .iter()
        .map(|leaf| blake3_domain(b"scruple-merkle-leaf", leaf))
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"scruple-merkle-node");
            hasher.update(&left);
            hasher.update(&right);
            next.push(*hasher.finalize().as_bytes());
        }
        level = next;
    }
    level[0]
}

/// Generate a fresh SQIsign Round-3 Level 1 keypair using OS randomness.
/// Returns `(pubkey_bytes [83], Zeroizing<secret_key_bytes>)`.
pub fn generate_keypair() -> ([u8; PK_LEN], Zeroizing<Vec<u8>>) {
    let mut rng = OsRng;
    let (pk, sk): (PublicKey<Level1>, SigningKey<Level1>) = sqisign_rs::generate(&mut rng);
    let pk_arr: [u8; PK_LEN] = pk
        .to_bytes()
        .as_slice()
        .try_into()
        .expect("83-byte Level1 pk");
    (pk_arr, sk.to_bytes())
}

/// Deterministically derive a SQIsign Round-3 Level 1 keypair from a 32-byte seed.
///
/// Uses `ChaCha20Rng::from_seed(seed)` feeding `sqisign_rs::generate(&mut rng)`.
/// Identical 32-byte seeds always yield byte-identical 83-byte public keys and
/// valid signing keys.
pub fn generate_keypair_from_seed(mut seed: [u8; 32]) -> ([u8; PK_LEN], Zeroizing<Vec<u8>>) {
    let mut rng = ChaCha20Rng::from_seed(seed);
    seed.zeroize();
    let (pk, sk): (PublicKey<Level1>, SigningKey<Level1>) = sqisign_rs::generate(&mut rng);
    let pk_arr: [u8; PK_LEN] = pk
        .to_bytes()
        .as_slice()
        .try_into()
        .expect("83-byte Level1 pk");
    (pk_arr, sk.to_bytes())
}

/// Derive a 32-byte child keygen seed from a 64-byte BIP-39 master seed and a
/// 32-bit derivation index using domain-separated BLAKE3 (`scruple-hd-v1`).
pub fn derive_child_seed(master_seed: &[u8; 64], index: u32) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"scruple-hd-v1");
    hasher.update(master_seed);
    hasher.update(&index.to_le_bytes());
    *hasher.finalize().as_bytes()
}

const SUBSEED_B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn subseed_b64url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn is_all_zero_64(bytes: &[u8; 64]) -> bool {
    bytes.iter().fold(0u8, |acc, &b| acc | b) == 0
}

fn subseed_token_checksum(payload: &[u8]) -> [u8; SUBSEED_TOKEN_CHECKSUM_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SUBSEED_TOKEN_CHECKSUM_DOMAIN);
    hasher.update(payload);
    let digest = hasher.finalize();
    let mut out = [0u8; SUBSEED_TOKEN_CHECKSUM_LEN];
    out.copy_from_slice(&digest.as_bytes()[..SUBSEED_TOKEN_CHECKSUM_LEN]);
    out
}

/// Decoded SIP-0003 v1 portable sub-seed payload (`xslsubA...`).
///
/// Automatically zeroizes `sub_seed` on drop and redacts `sub_seed` in `Debug` output.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SubSeedV1 {
    /// Wire schema version (always [`SUBSEED_TOKEN_VERSION_V1`] = `0x01`).
    #[zeroize(skip)]
    pub version: u8,
    /// Strictly positive child slot index (`>= 1`; `0` is forbidden by SIP-0003 §3.2/§3.4).
    #[zeroize(skip)]
    pub subseed_index: u32,
    /// 64-byte one-way derived sub-seed (`scruple-subseed-v1`, guaranteed non-all-zero).
    pub sub_seed: [u8; 64],
}

impl std::fmt::Debug for SubSeedV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubSeedV1")
            .field("version", &self.version)
            .field("subseed_index", &self.subseed_index)
            .field("sub_seed", &"[REDACTED]")
            .finish()
    }
}

impl SubSeedV1 {
    /// Construct a validated [`SubSeedV1`] payload (`subseed_index >= 1`, non-all-zero `sub_seed`).
    pub fn new(subseed_index: u32, sub_seed: [u8; 64]) -> Result<Self, CryptoError> {
        if subseed_index == 0 {
            return Err(CryptoError::InvalidSubSeedIndex(0));
        }
        if is_all_zero_64(&sub_seed) {
            return Err(CryptoError::InvalidSubSeedToken(
                "sub-seed must not be all-zero",
            ));
        }
        Ok(Self {
            version: SUBSEED_TOKEN_VERSION_V1,
            subseed_index,
            sub_seed,
        })
    }

    /// Encode this payload into a canonical 105-character `xslsubA...` envelope.
    pub fn encode(&self) -> Result<Zeroizing<String>, CryptoError> {
        if self.version != SUBSEED_TOKEN_VERSION_V1 {
            return Err(CryptoError::InvalidSubSeedToken(
                "unsupported sub-seed token version",
            ));
        }
        encode_sub_seed_token(self.subseed_index, &self.sub_seed)
    }

    /// Strictly decode and verify a canonical 105-character `xslsubA...` envelope.
    pub fn decode(token: &str) -> Result<Self, CryptoError> {
        decode_sub_seed_token(token)
    }
}

/// Derive a 64-byte one-way isolated child sub-seed (`scruple-subseed-v1`, SIP-0003 §3.2)
/// from a 64-byte BIP-39 `master_seed` and a strictly positive `subseed_index` (`>= 1`).
///
/// Uses standard BLAKE3 hash mode (`blake3::Hasher::new()`) over
/// `"scruple-subseed-v1" || master_seed_64 || u32_le(subseed_index)` and squeezes 64 bytes
/// via `finalize_xof()`. Hard-rejects `subseed_index == 0` with [`CryptoError::InvalidSubSeedIndex`].
pub fn derive_sub_seed(
    master_seed: &[u8; 64],
    subseed_index: u32,
) -> Result<Zeroizing<[u8; 64]>, CryptoError> {
    if subseed_index == 0 {
        return Err(CryptoError::InvalidSubSeedIndex(0));
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(SUBSEED_DOMAIN);
    hasher.update(master_seed);
    hasher.update(&subseed_index.to_le_bytes());
    let mut out = Zeroizing::new([0u8; 64]);
    hasher.finalize_xof().fill(&mut *out);
    Ok(out)
}

/// Encode `(subseed_index, sub_seed)` into a canonical 105-character SIP-0003 §3.4
/// `xslsubA...` portable sub-seed envelope (`base64url_nopad(payload || checksum_4)`).
///
/// Rejects `subseed_index == 0` and all-zero `sub_seed`. Zeroizes temporary encoding buffers.
pub fn encode_sub_seed_token(
    subseed_index: u32,
    sub_seed: &[u8; 64],
) -> Result<Zeroizing<String>, CryptoError> {
    if subseed_index == 0 {
        return Err(CryptoError::InvalidSubSeedIndex(0));
    }
    if is_all_zero_64(sub_seed) {
        return Err(CryptoError::InvalidSubSeedToken(
            "sub-seed must not be all-zero",
        ));
    }

    let mut raw = Zeroizing::new([0u8; SUBSEED_TOKEN_RAW_LEN]);
    raw[0] = SUBSEED_TOKEN_VERSION_V1;
    raw[1..5].copy_from_slice(&subseed_index.to_le_bytes());
    raw[5..SUBSEED_TOKEN_PAYLOAD_LEN].copy_from_slice(sub_seed);
    let checksum = subseed_token_checksum(&raw[..SUBSEED_TOKEN_PAYLOAD_LEN]);
    raw[SUBSEED_TOKEN_PAYLOAD_LEN..].copy_from_slice(&checksum);

    let mut out = Zeroizing::new(String::with_capacity(SUBSEED_TOKEN_ENCODED_LEN));
    out.push_str(SUBSEED_TOKEN_PREFIX);
    // 73 bytes = 24 full 3-byte chunks (72 bytes -> 96 chars) + 1 trailing byte (2 chars).
    for chunk in raw[..72].as_chunks::<3>().0 {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(SUBSEED_B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(SUBSEED_B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(SUBSEED_B64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        out.push(SUBSEED_B64URL_ALPHABET[(n & 0x3f) as usize] as char);
    }
    let last = u32::from(raw[72]) << 16;
    out.push(SUBSEED_B64URL_ALPHABET[((last >> 18) & 0x3f) as usize] as char);
    out.push(SUBSEED_B64URL_ALPHABET[((last >> 12) & 0x3f) as usize] as char);

    debug_assert_eq!(out.len(), SUBSEED_TOKEN_ENCODED_LEN);
    Ok(out)
}

/// Strictly decode and verify a SIP-0003 §3.4 `xslsubA...` portable sub-seed envelope.
///
/// Enforces exact `"xslsubA"` prefix, exact 105-character length, no whitespace or padding,
/// canonical unpadded RFC 4648 §5 Base64url (including zero trailing bits), decoded length 73,
/// 4-byte BLAKE3 checksum verification (`scruple-subseed-token-v1`) BEFORE inspecting payload
/// fields, `version == 0x01`, `subseed_index >= 1`, and non-all-zero `sub_seed`.
/// Error messages never echo secret input.
pub fn decode_sub_seed_token(token: &str) -> Result<SubSeedV1, CryptoError> {
    let Some(body) = token.strip_prefix(SUBSEED_TOKEN_PREFIX) else {
        return Err(CryptoError::InvalidSubSeedToken(
            "missing exact 'xslsubA' prefix",
        ));
    };
    if body.len() != SUBSEED_TOKEN_B64_LEN {
        if body.len() <= 256 {
            if body.bytes().any(|b| b.is_ascii_whitespace()) {
                return Err(CryptoError::InvalidSubSeedToken(
                    "whitespace is not allowed in sub-seed token",
                ));
            }
            if body.bytes().any(|b| b == b'=') {
                return Err(CryptoError::InvalidSubSeedToken(
                    "base64url padding '=' is not allowed in sub-seed token",
                ));
            }
        }
        return Err(CryptoError::InvalidSubSeedToken(
            "invalid sub-seed token length (expected 105 characters)",
        ));
    }

    let mut vals = Zeroizing::new([0u8; SUBSEED_TOKEN_B64_LEN]);
    for (i, &b) in body.as_bytes().iter().enumerate() {
        vals[i] = subseed_b64url_val(b).ok_or_else(|| {
            if b == b'=' {
                CryptoError::InvalidSubSeedToken(
                    "base64url padding '=' is not allowed in sub-seed token",
                )
            } else if b.is_ascii_whitespace() {
                CryptoError::InvalidSubSeedToken("whitespace is not allowed in sub-seed token")
            } else {
                CryptoError::InvalidSubSeedToken(
                    "non-canonical base64url character in sub-seed token",
                )
            }
        })?;
    }
    if (vals[SUBSEED_TOKEN_B64_LEN - 1] & 0x0f) != 0 {
        return Err(CryptoError::InvalidSubSeedToken(
            "non-canonical trailing base64url bits in sub-seed token",
        ));
    }

    let mut raw = Zeroizing::new([0u8; SUBSEED_TOKEN_RAW_LEN]);
    for chunk in 0..24 {
        let base = chunk * 4;
        let n = (u32::from(vals[base]) << 18)
            | (u32::from(vals[base + 1]) << 12)
            | (u32::from(vals[base + 2]) << 6)
            | u32::from(vals[base + 3]);
        let dst = chunk * 3;
        raw[dst] = ((n >> 16) & 0xff) as u8;
        raw[dst + 1] = ((n >> 8) & 0xff) as u8;
        raw[dst + 2] = (n & 0xff) as u8;
    }
    raw[72] = (vals[96] << 2) | (vals[97] >> 4);

    // SIP-0003 §3.4: verify checksum BEFORE accepting or inspecting payload fields.
    let expected_checksum = subseed_token_checksum(&raw[..SUBSEED_TOKEN_PAYLOAD_LEN]);
    let mut diff = 0u8;
    for i in 0..SUBSEED_TOKEN_CHECKSUM_LEN {
        diff |= expected_checksum[i] ^ raw[SUBSEED_TOKEN_PAYLOAD_LEN + i];
    }
    if diff != 0 {
        return Err(CryptoError::InvalidSubSeedToken(
            "checksum mismatch (corrupted or mistyped sub-seed token)",
        ));
    }

    let version = raw[0];
    if version != SUBSEED_TOKEN_VERSION_V1 {
        return Err(CryptoError::InvalidSubSeedToken(
            "unsupported sub-seed token version",
        ));
    }
    let subseed_index = u32::from_le_bytes([raw[1], raw[2], raw[3], raw[4]]);
    if subseed_index == 0 {
        return Err(CryptoError::InvalidSubSeedIndex(0));
    }
    let mut sub_seed = [0u8; 64];
    sub_seed.copy_from_slice(&raw[5..SUBSEED_TOKEN_PAYLOAD_LEN]);
    if is_all_zero_64(&sub_seed) {
        return Err(CryptoError::InvalidSubSeedToken(
            "sub-seed must not be all-zero",
        ));
    }

    Ok(SubSeedV1 {
        version,
        subseed_index,
        sub_seed,
    })
}

/// Derive a 32-byte child keygen seed for a deterministic multisig HD keypool slot
/// `(account, index)`.
///
/// - When `account == 0 && index == 0`, returns [`derive_child_seed(master_seed, 0)`] for 100%
///   backwards compatibility with existing single-address vaults and `Wallet::keys[0]`.
/// - For all other `(account, index)` pairs, computes domain-separated
///   `BLAKE3("scruple-ms-hd-v1" || master_seed[64] || account_u32_le || index_u32_le)`.
/// - By convention, even `index` (`0, 2, 4, ...`) is used for vault receiving addresses and odd
///   `index` (`1, 3, 5, ...`) is used for internal vault change addresses.
pub fn derive_multisig_child_seed(master_seed: &[u8; 64], account: u32, index: u32) -> [u8; 32] {
    if account == 0 && index == 0 {
        return derive_child_seed(master_seed, 0);
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"scruple-ms-hd-v1");
    hasher.update(master_seed);
    hasher.update(&account.to_le_bytes());
    hasher.update(&index.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Deterministically derive a SQIsign Round-3 Level 1 keypair for multisig HD `(account, index)`.
pub fn derive_multisig_keypair(
    master_seed: &[u8; 64],
    account: u32,
    index: u32,
) -> ([u8; PK_LEN], Zeroizing<Vec<u8>>) {
    let child_seed = Zeroizing::new(derive_multisig_child_seed(master_seed, account, index));
    generate_keypair_from_seed(*child_seed)
}

/// Deterministically derive ONLY the 83-byte SQIsign Level 1 public key for multisig HD
/// `(account, index)`, immediately zeroizing the temporary secret key.
pub fn derive_multisig_pubkey(master_seed: &[u8; 64], account: u32, index: u32) -> [u8; PK_LEN] {
    let (pk, _sk) = derive_multisig_keypair(master_seed, account, index);
    pk
}

/// Derive a contiguous range of `count` multisig HD public keys starting at `start_index`,
/// parallelized across available CPU cores, immediately zeroizing every temporary secret key.
///
/// Checks `cancel` between key derivations and returns `None` promptly if cancelled.
pub fn derive_multisig_pubkey_pool_cancellable<F>(
    master_seed: &[u8; 64],
    account: u32,
    start_index: u32,
    count: usize,
    cancel: &std::sync::atomic::AtomicBool,
    on_progress: F,
) -> Option<Vec<[u8; PK_LEN]>>
where
    F: Fn(usize, usize) + Sync,
{
    if cancel.load(std::sync::atomic::Ordering::Relaxed) {
        return None;
    }
    if count == 0 {
        return Some(Vec::new());
    }
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(count)
        .max(1);
    if threads == 1 || count < 4 {
        let mut out = Vec::with_capacity(count);
        for offset in 0..count {
            if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                return None;
            }
            let idx = start_index.saturating_add(offset as u32);
            out.push(derive_multisig_pubkey(master_seed, account, idx));
            on_progress(offset + 1, count);
        }
        return Some(out);
    }

    let mut out = vec![[0u8; PK_LEN]; count];
    let done = std::sync::atomic::AtomicUsize::new(0);
    let chunk_size = count.div_ceil(threads);
    let on_progress_ref = &on_progress;
    let done_ref = &done;

    std::thread::scope(|scope| {
        for (chunk_idx, slice) in out.chunks_mut(chunk_size).enumerate() {
            let base = start_index.saturating_add((chunk_idx * chunk_size) as u32);
            scope.spawn(move || {
                for (i, slot) in slice.iter_mut().enumerate() {
                    if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                        return;
                    }
                    let idx = base.saturating_add(i as u32);
                    *slot = derive_multisig_pubkey(master_seed, account, idx);
                    let completed = done_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                    on_progress_ref(completed, count);
                }
            });
        }
    });
    if cancel.load(std::sync::atomic::Ordering::Relaxed) {
        None
    } else {
        Some(out)
    }
}

/// Derive a contiguous range of `count` multisig HD public keys starting at `start_index`,
/// parallelized across available CPU cores, immediately zeroizing every temporary secret key.
///
/// Calls `on_progress(completed, total)` periodically as keys finish.
pub fn derive_multisig_pubkey_pool_with_progress<F>(
    master_seed: &[u8; 64],
    account: u32,
    start_index: u32,
    count: usize,
    on_progress: F,
) -> Vec<[u8; PK_LEN]>
where
    F: Fn(usize, usize) + Sync,
{
    let never_cancel = std::sync::atomic::AtomicBool::new(false);
    derive_multisig_pubkey_pool_cancellable(
        master_seed,
        account,
        start_index,
        count,
        &never_cancel,
        on_progress,
    )
    .unwrap_or_default()
}

/// Derive a contiguous range of `count` multisig HD public keys starting at `start_index` in
/// parallel across available CPU cores, immediately zeroizing every temporary secret key.
pub fn derive_multisig_pubkey_pool(
    master_seed: &[u8; 64],
    account: u32,
    start_index: u32,
    count: usize,
) -> Vec<[u8; PK_LEN]> {
    derive_multisig_pubkey_pool_with_progress(master_seed, account, start_index, count, |_, _| {})
}

/// Maximum attempts for `sign_message` to recover from the negligible internal rejection events
/// (non-coprime norms / `RepresentInteger` retries) that `sqisign_rs::SigningKey::sign` can surface.
const MAX_SIGN_ATTEMPTS: usize = 4;

/// Sign a message using a serialized SQIsign Level 1 secret key, returning a 176-byte compressed sig.
pub fn sign_message(sk_bytes: &[u8], msg: &[u8]) -> Result<[u8; SIG_LEN], CryptoError> {
    let sk =
        SigningKey::<Level1>::from_bytes(sk_bytes).map_err(|_| CryptoError::InvalidSecretKey)?;
    let mut rng = OsRng;
    for _ in 0..MAX_SIGN_ATTEMPTS {
        if let Ok(sig) = sk.sign(msg, &mut rng) {
            let compressed = sig.compress();
            let bytes = compressed.to_bytes();
            if let Ok(arr) = <[u8; SIG_LEN]>::try_from(bytes.as_slice()) {
                return Ok(arr);
            }
        }
    }
    Err(CryptoError::SigningFailed)
}

/// Fast O(1) non-consensus mempool/relay pre-check for SQIsign `(pubkey, compressed_sig)` pairs.
///
/// 1. Strictly decodes `pk` and `sig` first so malformed encodings (out-of-range Fp coordinates,
///    both pivots even, upper `bits` set) still return `InvalidPublicKey` /
///    `InvalidSignatureEncoding` (triggering P2P misbehavior penalties).
/// 2. Rejects the `hint_p == 0` search-past-128 fallback with [`CryptoError::NonCanonicalHint`]
///    so an attacker cannot craft ordinary curves (e.g. `Re(A^2) = 2`) with `hint_aux = 1` to
///    trigger the 1,024-iteration `find_nqr_factor` loop (~2,000 quadratic-character tests per
///    signature):
///    - For `hint_pk` and `hint_aux`, the check is skipped when `A == 0` (curve `E0`).
///    - For `hint_chall`, the challenge curve `E_chall` is not known without computing the
///      challenge isogeny, so `(hint_chall >> 1) == 0` is rejected unconditionally in this
///      non-consensus policy check (a genuine signature hits `E_chall == E0` with probability
///      `~12 / p` ≈ `2^-322`, or `hint_p == 0` past 128 trials with probability `< (3/4)^127`
///      ≈ `1.3e-16`; block consensus verification remains untouched).
pub fn check_signature_hints_fast(
    pk_bytes: &[u8; PK_LEN],
    sig_bytes: &[u8; SIG_LEN],
) -> Result<(), CryptoError> {
    let pk =
        PublicKey::<Level1>::from_bytes(pk_bytes).map_err(|_| CryptoError::InvalidPublicKey)?;
    let sig = CompressedSignature::<Level1>::from_bytes(sig_bytes)
        .map_err(|_| CryptoError::InvalidSignatureEncoding)?;

    let pk_inner = pk.inner();
    if !bool::from(pk_inner.curve.a.ct_is_zero()) && (pk_inner.hint_pk >> 1) == 0 {
        return Err(CryptoError::NonCanonicalHint);
    }

    let sig_inner = sig.inner();
    if !bool::from(sig_inner.e_aux_a.ct_is_zero()) && (sig_inner.hint_aux >> 1) == 0 {
        return Err(CryptoError::NonCanonicalHint);
    }
    if (sig_inner.hint_chall >> 1) == 0 {
        return Err(CryptoError::NonCanonicalHint);
    }
    Ok(())
}

/// Verify that an 83-byte SQIsign Level 1 public key encodes a genuine supersingular elliptic curve
/// with a canonical `hint_pk` and full independent `E[2^(CHALLENGE_BITS + 2)]` torsion basis.
///
/// Unlike `PublicKey::from_bytes` (which only checks that the two `Fp` coordinates are `< p`),
/// this rejects arbitrary / non-curve byte payloads stuffed into unused `TxAuth::Multisig` key
/// slots with overwhelming probability (`~1 - 2^-259`) while accepting genuine SQIsign keys.
///
/// Runs O(1) hint-guided basis reconstruction and torsion checks **first** (rejecting crafted
/// ordinary curves such as `Re(A^2) = 2` in constant time without ever triggering the bounded
/// 1,024-candidate NQR search), and only checks canonical `hint_pk` once supersingularity is proven.
pub fn validate_public_key_curve(pk_bytes: &[u8; PK_LEN]) -> Result<(), CryptoError> {
    let params = sqisign_level1_params();
    let pk =
        public_key_from_bytes::<Level1>(&params, pk_bytes).ok_or(CryptoError::InvalidPublicKey)?;
    if !EcCurve::<Level1>::verify_a(&pk.curve.a) {
        return Err(CryptoError::InvalidPublicKey);
    }
    let f_chall = params.challenge_bits + EXTRA_TORSION;
    if bool::from(pk.curve.a.ct_is_zero()) {
        return if pk.hint_pk == 0 {
            Ok(())
        } else {
            Err(CryptoError::InvalidPublicKey)
        };
    }

    // Reject `hint_p == 0` (the search-past-128 fallback) on `A != 0` so crafted ordinary curves
    // can never trigger a candidate search loop; genuine SQIsign keys hit `hint_p == 0` with
    // probability `< (3/4)^127` (~1.3e-16). Also check `hint_a` parity against `is_square(A)`.
    let hint_a = (pk.hint_pk & 1) == 1;
    let hint_p = pk.hint_pk >> 1;
    if hint_p == 0 || hint_a != bool::from(pk.curve.a.is_square()) {
        return Err(CryptoError::InvalidPublicKey);
    }

    // O(1) hint-guided basis reconstruction (no search loop) + exact independent 2^f-torsion proof.
    let mut curve = pk.curve.clone();
    let basis = ec_curve_to_basis_2f_from_hint(&mut curve, f_chall, pk.hint_pk)
        .ok_or(CryptoError::InvalidPublicKey)?;
    let steps = (f_chall - 1) as usize;
    let p_half = ec_dbl_iter(&basis.p, steps, &mut curve);
    let q_half = ec_dbl_iter(&basis.q, steps, &mut curve);
    if !bool::from(p_half.is_two_torsion(&curve))
        || !bool::from(q_half.is_two_torsion(&curve))
        || bool::from(p_half.ct_equal(&q_half))
    {
        return Err(CryptoError::InvalidPublicKey);
    }

    // Curve is now proven to have full E[2^f] torsion (genuine supersingular curve); verify
    // `hint_pk` is canonical (finishes in a few trials on any genuine supersingular curve).
    let mut canonical_curve = pk.curve.clone();
    let (_canonical_basis, expected_hint) =
        ec_curve_to_basis_2f_to_hint(&mut canonical_curve, f_chall, 0)
            .ok_or(CryptoError::InvalidPublicKey)?;
    if pk.hint_pk != expected_hint {
        return Err(CryptoError::InvalidPublicKey);
    }
    Ok(())
}

/// Verify a 176-byte compressed SQIsign Level 1 signature against an 83-byte public key.
pub fn verify_signature(
    pk_bytes: &[u8; PK_LEN],
    msg: &[u8],
    sig_bytes: &[u8; SIG_LEN],
) -> Result<(), CryptoError> {
    let pk =
        PublicKey::<Level1>::from_bytes(pk_bytes).map_err(|_| CryptoError::InvalidPublicKey)?;
    let sig = CompressedSignature::<Level1>::from_bytes(sig_bytes)
        .map_err(|_| CryptoError::InvalidSignatureEncoding)?;
    pk.verify_compressed(msg, &sig)
        .map_err(|_| CryptoError::VerificationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqisign_compressed_roundtrip() {
        let (pk, sk) = generate_keypair();
        let msg = b"scruple v0.1-alpha quantum-safe spend";
        let sig = sign_message(&sk, msg).expect("sign");
        verify_signature(&pk, msg, &sig).expect("verify");

        // Tampered message must fail.
        assert!(verify_signature(&pk, b"tampered", &sig).is_err());
    }

    #[test]
    fn deterministic_sqisign_keygen_from_seed() {
        let seed_a = [0x42u8; 32];
        let seed_b = [0x43u8; 32];

        let (pk1, sk1) = generate_keypair_from_seed(seed_a);
        let (pk2, sk2) = generate_keypair_from_seed(seed_a);

        // Same seed MUST produce byte-identical 83-byte pubkey and secret key.
        assert_eq!(pk1.len(), PK_LEN);
        assert_eq!(pk1, pk2);
        assert_eq!(sk1, sk2);

        // Derived keys produce valid signatures verifiable by either copy.
        let msg = b"scruple deterministic hd spend";
        let sig1 = sign_message(&sk1, msg).expect("sign1");
        let sig2 = sign_message(&sk2, msg).expect("sign2");
        verify_signature(&pk2, msg, &sig1).expect("verify sig1 against pk2");
        verify_signature(&pk1, msg, &sig2).expect("verify sig2 against pk1");
        assert!(verify_signature(&pk1, b"wrong msg", &sig1).is_err());

        // Distinct seed produces distinct public key.
        let (pk_b, _sk_b) = generate_keypair_from_seed(seed_b);
        assert_ne!(pk1, pk_b);
    }

    #[test]
    fn derive_child_seed_is_deterministic_and_unique() {
        let master_a = [0x11u8; 64];
        let master_b = [0x22u8; 64];

        let c0_first = derive_child_seed(&master_a, 0);
        let c0_second = derive_child_seed(&master_a, 0);
        let c1 = derive_child_seed(&master_a, 1);
        let c0_other_master = derive_child_seed(&master_b, 0);

        assert_eq!(c0_first, c0_second);
        assert_ne!(c0_first, c1);
        assert_ne!(c0_first, c0_other_master);
    }

    #[test]
    fn parse_address_rejects_noncanonical_variants() {
        use crate::params::{ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1};

        let valid_hash = [0x12u8; 32];
        let valid_v1 = format_address(ADDR_VERSION_SQISIGN_L1, &valid_hash);
        assert_eq!(parse_address(&valid_v1).unwrap(), (1, valid_hash));
        let valid_v2 = format_address(ADDR_VERSION_MULTISIG_SQISIGN_L1, &valid_hash);
        assert_eq!(parse_address(&valid_v2).unwrap(), (2, valid_hash));

        let hex64 = hex::encode(valid_hash);
        assert!(parse_address(&format!("xsl+1:{hex64}")).is_err());
        assert!(parse_address(&format!("xsl01:{hex64}")).is_err());
        assert!(parse_address(&format!("xsl02:{hex64}")).is_err());
        assert!(parse_address(&format!("xsl 1:{hex64}")).is_err());
        assert!(parse_address(&format!("xsl0:{hex64}")).is_err());
        assert!(parse_address(&format!("xsl3:{hex64}")).is_err());
        assert!(parse_address(&format!("xsl1:{}", &hex64[..62])).is_err());
        assert!(parse_address(&format!("xsl2:{}", &hex64[..62])).is_err());
        assert!(parse_address(&format!("xsl1:{hex64}00")).is_err());
        assert!(parse_address("btc1:abcd").is_err());
    }

    #[test]
    fn bech32m_addresses_roundtrip_detect_typos_and_enforce_network() {
        use crate::params::{ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1};

        let hash = [0x3au8; 32];
        for net in [Network::Mainnet, Network::Testnet, Network::Devnet] {
            for ver in [ADDR_VERSION_SQISIGN_L1, ADDR_VERSION_MULTISIG_SQISIGN_L1] {
                let encoded = format_address_bech32m(net, ver, &hash);
                assert!(encoded.starts_with(&format!("{}1", network_address_hrp(net))));
                assert_eq!(parse_address(&encoded).unwrap(), (ver, hash));
                assert_eq!(
                    parse_address_with_network(&encoded).unwrap(),
                    (Some(net), ver, hash)
                );
                assert_eq!(
                    parse_address_for_network(&encoded, net).unwrap(),
                    (ver, hash, false)
                );
                // All-uppercase Bech32m is valid per BIP-350.
                assert_eq!(
                    parse_address(&encoded.to_ascii_uppercase()).unwrap(),
                    (ver, hash)
                );
                // Mixed case must be rejected.
                let mut mixed = encoded.clone().into_bytes();
                mixed[0] = mixed[0].to_ascii_uppercase();
                assert!(parse_address(&String::from_utf8(mixed).unwrap()).is_err());

                // Single-character typo anywhere in the payload/checksum must be rejected.
                let mut typo = encoded.clone().into_bytes();
                let idx = typo.len() - 3;
                typo[idx] = if typo[idx] == b'q' { b'p' } else { b'q' };
                assert!(parse_address(&String::from_utf8(typo).unwrap()).is_err());
            }
        }

        // Cross-network mismatch must be rejected by parse_address_for_network.
        let testnet_addr = format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &hash);
        assert!(parse_address_for_network(&testnet_addr, Network::Mainnet).is_err());
        assert!(parse_address_for_network(&testnet_addr, Network::Devnet).is_err());
        assert!(parse_address_for_network(&testnet_addr, Network::Testnet).is_ok());

        // Legacy hex still parses and flags `is_legacy = true`.
        let legacy = format_address(ADDR_VERSION_SQISIGN_L1, &hash);
        assert_eq!(
            parse_address_for_network(&legacy, Network::Mainnet).unwrap(),
            (ADDR_VERSION_SQISIGN_L1, hash, true)
        );
    }

    #[test]
    fn multisig_address_hash_validation_and_domain_separation() {
        let pk1 = [0x11u8; PK_LEN];
        let pk2 = [0x22u8; PK_LEN];
        let pk3 = [0x33u8; PK_LEN];

        let h_2of3 = multisig_address_hash(2, &[pk1, pk2, pk3]).expect("valid 2-of-3");
        let h_2of3_again = multisig_address_hash(2, &[pk1, pk2, pk3]).expect("deterministic");
        assert_eq!(h_2of3, h_2of3_again);

        // Changing threshold changes the address commitment.
        let h_1of3 = multisig_address_hash(1, &[pk1, pk2, pk3]).expect("valid 1-of-3");
        assert_ne!(h_2of3, h_1of3);

        // 1-of-1 multisig is domain-separated from v1 single-sig.
        let h_1of1 = multisig_address_hash(1, &[pk1]).expect("valid 1-of-1");
        assert_ne!(h_1of1, address_hash_from_pubkey(&pk1));

        // Exact max keys (15) succeeds; 16 keys fails.
        let mut max_pks = Vec::new();
        for i in 1..=(MAX_MULTISIG_KEYS as u8) {
            max_pks.push([i; PK_LEN]);
        }
        assert!(multisig_address_hash(1, &max_pks).is_ok());
        assert!(multisig_address_hash(MAX_MULTISIG_KEYS as u8, &max_pks).is_ok());
        max_pks.push([0xffu8; PK_LEN]);
        assert!(matches!(
            multisig_address_hash(1, &max_pks),
            Err(CryptoError::InvalidMultisigParams(_))
        ));

        // Invalid threshold / empty / unsorted / duplicate pubkeys fail.
        assert!(multisig_address_hash(0, &[pk1]).is_err());
        assert!(multisig_address_hash(1, &[]).is_err());
        assert!(multisig_address_hash(3, &[pk1, pk2]).is_err());
        assert!(multisig_address_hash(2, &[pk2, pk1, pk3]).is_err());
        assert!(multisig_address_hash(2, &[pk1, pk1, pk3]).is_err());
    }

    #[test]
    fn sqisign_rejects_malformed_encodings() {
        let (pk, sk) = generate_keypair();
        let msg = b"strict encoding test";
        let sig = sign_message(&sk, msg).expect("sign");
        verify_signature(&pk, msg, &sig).expect("valid sig");

        // All-0xff pk exceeds Fp modulus -> InvalidPublicKey.
        assert!(matches!(
            verify_signature(&[0xffu8; PK_LEN], msg, &sig),
            Err(CryptoError::InvalidPublicKey)
        ));

        // Corrupt compressed signature bits field (upper 4 bits must be zero) -> InvalidSignatureEncoding.
        let mut bad_bits = sig;
        bad_bits[SIG_LEN - 3] |= 0x80;
        assert!(matches!(
            verify_signature(&pk, msg, &bad_bits),
            Err(CryptoError::InvalidSignatureEncoding)
        ));

        // Flipping a bit in challenge/matrix fails verification.
        let mut tampered_sig = sig;
        tampered_sig[SIG_LEN - 4] ^= 0x01;
        assert!(verify_signature(&pk, msg, &tampered_sig).is_err());
    }

    #[test]
    fn validate_public_key_curve_accepts_genuine_and_rejects_arbitrary_data() {
        // 1. Genuine deterministic and random SQIsign Level 1 pubkeys MUST pass.
        for seed_byte in 1u8..=8 {
            let (pk, _sk) = generate_keypair_from_seed([seed_byte; 32]);
            validate_public_key_curve(&pk).expect("genuine SQIsign pubkey must validate");
        }
        let (rand_pk, _rand_sk) = generate_keypair();
        validate_public_key_curve(&rand_pk).expect("random SQIsign pubkey must validate");

        // 2. Tampering even the 1-byte hint_pk on a genuine key must fail.
        let mut bad_hint = rand_pk;
        bad_hint[PK_LEN - 1] ^= 0x01;
        assert!(matches!(
            validate_public_key_curve(&bad_hint),
            Err(CryptoError::InvalidPublicKey)
        ));

        // 3. Arbitrary JPEG / ASCII data with canonical (< p) Fp halves passes `PublicKey::from_bytes`
        //    but MUST be rejected by `validate_public_key_curve`.
        let mut jpeg_chunk = [0u8; PK_LEN];
        jpeg_chunk[..20].copy_from_slice(
            b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00",
        );
        jpeg_chunk[41..65].copy_from_slice(b"arbitrary-inscription-ok");
        // Zero out the top byte of each 41-byte Fp coordinate so it is strictly < p.
        jpeg_chunk[40] = 0x00;
        jpeg_chunk[81] = 0x00;
        assert!(
            PublicKey::<Level1>::from_bytes(&jpeg_chunk).is_ok(),
            "sanity: raw JPEG chunk with small MSBs passes PublicKey::from_bytes"
        );
        assert!(matches!(
            validate_public_key_curve(&jpeg_chunk),
            Err(CryptoError::InvalidPublicKey)
        ));

        // 4. Out-of-range Fp bytes, singular curves (A = ±2), E0 bad hint, and crafted curves
        //    (e.g., A^2 = 2 which triggers the 1,024-iteration NQR search if not rejected early)
        //    must all fail cleanly and fast.
        assert!(matches!(
            validate_public_key_curve(&[0xffu8; PK_LEN]),
            Err(CryptoError::InvalidPublicKey)
        ));
        let mut singular_two = [0u8; PK_LEN];
        singular_two[0] = 2;
        assert!(matches!(
            validate_public_key_curve(&singular_two),
            Err(CryptoError::InvalidPublicKey)
        ));
        // E0 (A = 0): canonical hint_pk == 0 passes, non-zero hint_pk fails.
        assert!(validate_public_key_curve(&[0u8; PK_LEN]).is_ok());
        let mut e0_bad_hint = [0u8; PK_LEN];
        e0_bad_hint[PK_LEN - 1] = 1;
        assert!(matches!(
            validate_public_key_curve(&e0_bad_hint),
            Err(CryptoError::InvalidPublicKey)
        ));
        // Crafted curve where A is a square in Fp2 with Re(A^2) == 2 (worst-case NQR search curve).
        let a_crafted = sqisign_verify::fp::Fp2::<Level1>::from_small(2).sqrt();
        let a_enc = a_crafted.encode();
        for hint in [0u8, 1, 2, 3, 5] {
            let mut crafted = [0u8; PK_LEN];
            crafted[..a_enc.len()].copy_from_slice(&a_enc);
            crafted[PK_LEN - 1] = hint;
            assert!(matches!(
                validate_public_key_curve(&crafted),
                Err(CryptoError::InvalidPublicKey)
            ));
        }
    }

    #[test]
    fn check_signature_hints_fast_accepts_genuine_and_blocks_nqr_amplification() {
        let (pk, sk) = generate_keypair_from_seed([0x42u8; 32]);
        let msg = b"scruple fast hint check";
        let sig = sign_message(&sk, msg).expect("sign");

        // 1. Genuine SQIsign (pk, sig) pair MUST pass.
        check_signature_hints_fast(&pk, &sig).expect("genuine pair must pass");

        // 2. Malformed encodings (e.g. all-zero sig with even pivots, out-of-range pk, bad bits)
        //    MUST fail with InvalidPublicKey / InvalidSignatureEncoding (NOT NonCanonicalHint)
        //    so P2P still penalizes forged/malformed spam.
        assert!(matches!(
            check_signature_hints_fast(&pk, &[0u8; SIG_LEN]),
            Err(CryptoError::InvalidSignatureEncoding)
        ));
        assert!(matches!(
            check_signature_hints_fast(&[0xffu8; PK_LEN], &sig),
            Err(CryptoError::InvalidPublicKey)
        ));

        // 3. Crafted ordinary curve Re(A^2) == 2 in e_aux_a with hint_aux = 0 or 1 (hint_p == 0)
        //    MUST be rejected in O(1) with NonCanonicalHint instead of running the 1,024-iteration
        //    find_nqr_factor search.
        let a_crafted = sqisign_verify::fp::Fp2::<Level1>::from_small(2).sqrt();
        let a_enc = a_crafted.encode();
        for bad_hint_aux in [0u8, 1u8] {
            let mut crafted_sig = sig;
            crafted_sig[..a_enc.len()].copy_from_slice(&a_enc);
            crafted_sig[SIG_LEN - 2] = bad_hint_aux;
            assert!(matches!(
                check_signature_hints_fast(&pk, &crafted_sig),
                Err(CryptoError::NonCanonicalHint)
            ));
        }

        // 4. hint_chall with hint_p == 0 (0 or 1) MUST be rejected with NonCanonicalHint.
        for bad_hint_chall in [0u8, 1u8] {
            let mut crafted_sig = sig;
            crafted_sig[SIG_LEN - 1] = bad_hint_chall;
            assert!(matches!(
                check_signature_hints_fast(&pk, &crafted_sig),
                Err(CryptoError::NonCanonicalHint)
            ));
        }

        // 5. hint_pk with hint_p == 0 (0 or 1) on non-zero A_pk MUST fail with NonCanonicalHint.
        for bad_hint_pk in [0u8, 1u8] {
            let mut bad_pk = pk;
            bad_pk[PK_LEN - 1] = bad_hint_pk;
            assert!(matches!(
                check_signature_hints_fast(&bad_pk, &sig),
                Err(CryptoError::NonCanonicalHint)
            ));
        }
    }

    #[test]
    fn hd_derivation_golden_vectors_pinned_to_sqisign_0_6_1() {
        // Hardcoded golden vectors guarding BIP-39 / `scruple-hd-v1` / `scruple-ms-hd-v1`
        // address stability across any future dependency or compiler updates.
        let (pk_seed42, _) = generate_keypair_from_seed([0x42u8; 32]);
        assert_eq!(
            hex::encode(pk_seed42),
            "3efeddff16d4434f6093a6bc1bffae53bdb57bb71c20dfb673dfa2545053b2ecb504853439a680661aa50641441b2559dcf17639ae3574b1d0e77e604dab527a0d3d86bf99c4ed3b51b95ee55613874bb62d08",
            "generate_keypair_from_seed([0x42; 32]) golden pubkey drifted!"
        );

        let master = [0x11u8; 64];
        let (pk_hd0, _) = generate_keypair_from_seed(derive_child_seed(&master, 0));
        assert_eq!(
            hex::encode(pk_hd0),
            "f7510d52ac6a1a6593c2ddc5b898e8207e11aab65b0dc31826530e7a4e4b304b945a16a642d3d07d1189b93f1507ba97eb348f6a70f56e1b286185b002cd96ba04c190b35c17630e76a0923ec4f2bceff52f05",
            "scruple-hd-v1 index 0 golden pubkey drifted!"
        );

        let pk_ms12 = derive_multisig_pubkey(&master, 1, 2);
        assert_eq!(
            hex::encode(pk_ms12),
            "32e7d19b4d7edfe05b527f2e53238b3b4d1b664c46e116091e582b888e7261fb9a2e59608205a20a2e6004c1980e1bbce36472d990d0bba299c495a2dca593af1a191777deb15083027f1701aba27baae12d05",
            "scruple-ms-hd-v1 (account=1, index=2) golden pubkey drifted!"
        );
    }

    #[test]
    fn portable_and_auto_field_backends_agree_on_keygen_sign_and_verify() {
        let (pk, sk) = generate_keypair_from_seed([0x42u8; 32]);
        let msg = b"scruple differential arithmetic backend check";
        let sig = sign_message(&sk, msg).expect("sign under default backend");

        // Verify deterministic HD keygen and signature verification under portable Rust kernels.
        sqisign_verify::fp::force_portable_arithmetic();
        let (pk_portable, sk_portable) = generate_keypair_from_seed([0x42u8; 32]);
        let portable_ok = verify_signature(&pk, msg, &sig);
        let mut tampered = sig;
        tampered[SIG_LEN - 4] ^= 0x01;
        let portable_bad = verify_signature(&pk, msg, &tampered);
        // Always restore auto dispatch before asserting.
        sqisign_verify::fp::force_auto_arithmetic();

        assert_eq!(
            pk_portable, pk,
            "portable and auto backends must derive identical HD pubkeys"
        );
        assert_eq!(
            *sk_portable, *sk,
            "portable and auto backends must derive identical HD secret keys"
        );
        portable_ok.expect("portable backend must accept valid sig");
        assert!(
            portable_bad.is_err(),
            "portable backend must reject tampered sig"
        );
        verify_signature(&pk, msg, &sig).expect("auto backend must accept valid sig");
    }

    fn craft_raw_subseed_token(version: u8, subseed_index: u32, sub_seed: &[u8; 64]) -> String {
        let mut raw = [0u8; SUBSEED_TOKEN_RAW_LEN];
        raw[0] = version;
        raw[1..5].copy_from_slice(&subseed_index.to_le_bytes());
        raw[5..SUBSEED_TOKEN_PAYLOAD_LEN].copy_from_slice(sub_seed);
        let checksum = subseed_token_checksum(&raw[..SUBSEED_TOKEN_PAYLOAD_LEN]);
        raw[SUBSEED_TOKEN_PAYLOAD_LEN..].copy_from_slice(&checksum);

        let mut out = String::with_capacity(SUBSEED_TOKEN_ENCODED_LEN);
        out.push_str(SUBSEED_TOKEN_PREFIX);
        for chunk in raw[..72].as_chunks::<3>().0 {
            let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
            out.push(SUBSEED_B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(SUBSEED_B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
            out.push(SUBSEED_B64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
            out.push(SUBSEED_B64URL_ALPHABET[(n & 0x3f) as usize] as char);
        }
        let last = u32::from(raw[72]) << 16;
        out.push(SUBSEED_B64URL_ALPHABET[((last >> 18) & 0x3f) as usize] as char);
        out.push(SUBSEED_B64URL_ALPHABET[((last >> 12) & 0x3f) as usize] as char);
        out
    }

    #[test]
    fn sip0003_golden_vectors_match_spec_bit_for_bit() {
        use bip39::{Language, Mnemonic};

        // -------------------------------------------------------------------
        // Vector A: master_seed_64 = [0x11; 64]
        // -------------------------------------------------------------------
        let master_a = [0x11u8; 64];

        // index = 0 MUST error with InvalidSubSeedIndex(0) and NEVER return master_seed.
        assert!(matches!(
            derive_sub_seed(&master_a, 0),
            Err(CryptoError::InvalidSubSeedIndex(0))
        ));

        // index = 1
        let sub1 = derive_sub_seed(&master_a, 1).expect("derive index 1");
        assert_eq!(
            hex::encode(*sub1),
            "569fdd821a79028dde4d9f3820a8178af950aee201e7984528c5dcb8d6558b9c\
             5ab391ddfdbc440388a5b62a2c1788547d750193682f763877b4ca99ad5eea58"
        );
        let tok1 = encode_sub_seed_token(1, &sub1).expect("encode index 1");
        assert_eq!(tok1.len(), SUBSEED_TOKEN_ENCODED_LEN);
        assert_eq!(
            tok1.as_str(),
            "xslsubAAQEAAABWn92CGnkCjd5NnzggqBeK-VCu4gHnmEUoxdy41lWLnFqzkd39vEQDiKW2KiwXiFR9dQGTaC92OHe0ypmtXupYToe9lA"
        );
        let dec1 = decode_sub_seed_token(&tok1).expect("decode index 1");
        assert_eq!(dec1.version, SUBSEED_TOKEN_VERSION_V1);
        assert_eq!(dec1.subseed_index, 1);
        assert_eq!(dec1.sub_seed, *sub1);
        assert_eq!(dec1.encode().unwrap().as_str(), tok1.as_str());

        // Downstream L1 `scruple-hd-v1` child seed at index 0.
        let l1_child0 = derive_child_seed(&sub1, 0);
        assert_eq!(
            hex::encode(l1_child0),
            "49e7a30ec8b397aec61f3fe1cab286ef4e95871d1c8edf98c5d49e0d04bbb44c"
        );
        // Must be completely disjoint from primary wallet's index 0 seed.
        assert_ne!(l1_child0, derive_child_seed(&master_a, 0));

        // Downstream SIP-0002 `scruple-ecash-secret-v1` and `scruple-ecash-send-secret-v1`
        // (fed_id = [0xAA; 32], tree_id = 0, counter / send_counter = 0).
        let fed_id = [0xAAu8; 32];
        let mut h_ecash = blake3::Hasher::new();
        h_ecash.update(b"scruple-ecash-secret-v1");
        h_ecash.update(&*sub1);
        h_ecash.update(&fed_id);
        h_ecash.update(&0u32.to_le_bytes());
        h_ecash.update(&0u32.to_le_bytes());
        assert_eq!(
            hex::encode(h_ecash.finalize().as_bytes()),
            "4558e160691a3d7d4d816896e3d456ad603efb015535efd235a95c56efecddf5"
        );

        let mut h_send = blake3::Hasher::new();
        h_send.update(b"scruple-ecash-send-secret-v1");
        h_send.update(&*sub1);
        h_send.update(&fed_id);
        h_send.update(&0u32.to_le_bytes());
        h_send.update(&0u32.to_le_bytes());
        assert_eq!(
            hex::encode(h_send.finalize().as_bytes()),
            "c201372935b57b9214df78bfdc7ea64d2b53bd9562fbf0751fe25490948c21f4"
        );

        // index = 2
        let sub2 = derive_sub_seed(&master_a, 2).expect("derive index 2");
        assert_eq!(
            hex::encode(*sub2),
            "c5fd1e8b9d1ded3453b387d697c7a40734b5298425248869a8534a8e651ea283\
             01150ee7f9060abe5d0f0b2722c1269b2a18696f8be3e104ba6a680ee4bf3429"
        );
        let tok2 = encode_sub_seed_token(2, &sub2).expect("encode index 2");
        assert_eq!(tok2.len(), SUBSEED_TOKEN_ENCODED_LEN);
        assert_eq!(
            tok2.as_str(),
            "xslsubAAQIAAADF_R6LnR3tNFOzh9aXx6QHNLUphCUkiGmoU0qOZR6igwEVDuf5Bgq-XQ8LJyLBJpsqGGlvi-PhBLpqaA7kvzQpDPVsOg"
        );
        let dec2 = decode_sub_seed_token(&tok2).expect("decode index 2");
        assert_eq!(dec2.subseed_index, 2);
        assert_eq!(dec2.sub_seed, *sub2);

        // -------------------------------------------------------------------
        // Vector B: Standard BIP-39 24-word zero-entropy mnemonic (passphrase "")
        // -------------------------------------------------------------------
        let phrase_b = "abandon abandon abandon abandon abandon abandon abandon abandon \
                        abandon abandon abandon abandon abandon abandon abandon abandon \
                        abandon abandon abandon abandon abandon abandon abandon art";
        let mnemonic_b = Mnemonic::parse_in(Language::English, phrase_b).unwrap();
        let master_b = Zeroizing::new(mnemonic_b.to_seed(""));
        assert_eq!(
            hex::encode(*master_b),
            "408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf70\
             5489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840"
        );
        let sub_b1 = derive_sub_seed(&master_b, 1).expect("derive Vector B index 1");
        assert_eq!(
            hex::encode(*sub_b1),
            "dda57fcdb087a72bf088590fc72d11b20a0b6874d13e545bdf098f386061cd5c\
             b59c45f057f666cc4306608094d939c459c88ea4a5f7a285b83b296b9485ad10"
        );
        let tok_b1 = encode_sub_seed_token(1, &sub_b1).expect("encode Vector B index 1");
        assert_eq!(tok_b1.len(), SUBSEED_TOKEN_ENCODED_LEN);
        assert_eq!(
            tok_b1.as_str(),
            "xslsubAAQEAAADdpX_NsIenK_CIWQ_HLRGyCgtodNE-VFvfCY84YGHNXLWcRfBX9mbMQwZggJTZOcRZyI6kpfeihbg7KWuUha0QA87XVQ"
        );
        let dec_b1 = decode_sub_seed_token(&tok_b1).expect("decode Vector B index 1");
        assert_eq!(dec_b1.subseed_index, 1);
        assert_eq!(dec_b1.sub_seed, *sub_b1);
    }

    #[test]
    fn sip0003_strict_codec_rejects_edge_cases_and_never_echoes_secrets() {
        let master = [0x11u8; 64];
        let sub1 = derive_sub_seed(&master, 1).unwrap();
        let valid = encode_sub_seed_token(1, &sub1).unwrap();
        let secret_body_slice = &valid.as_str()[20..36];

        let assert_no_secret_leak = |err: &CryptoError| {
            let disp = err.to_string();
            let dbg = format!("{err:?}");
            assert!(
                !disp.contains(valid.as_str()) && !disp.contains(secret_body_slice),
                "Display leaked secret input: {disp}"
            );
            assert!(
                !dbg.contains(valid.as_str()) && !dbg.contains(secret_body_slice),
                "Debug leaked secret input: {dbg}"
            );
        };

        // 1. SubSeedV1 Debug MUST redact `sub_seed` and keep non-secret fields visible.
        let decoded = decode_sub_seed_token(&valid).unwrap();
        let dbg_str = format!("{decoded:?}");
        let seed_hex = hex::encode(*sub1);
        assert!(dbg_str.contains("[REDACTED]"));
        assert!(dbg_str.contains("subseed_index: 1"));
        assert!(!dbg_str.contains(&seed_hex[..16]));

        // 2. Encoder refuses index 0 and all-zero seed.
        assert!(matches!(
            encode_sub_seed_token(0, &sub1),
            Err(CryptoError::InvalidSubSeedIndex(0))
        ));
        assert!(matches!(
            encode_sub_seed_token(1, &[0u8; 64]),
            Err(CryptoError::InvalidSubSeedToken(_))
        ));
        assert!(matches!(
            SubSeedV1::new(0, *sub1),
            Err(CryptoError::InvalidSubSeedIndex(0))
        ));
        assert!(matches!(
            SubSeedV1::new(1, [0u8; 64]),
            Err(CryptoError::InvalidSubSeedToken(_))
        ));

        // 3. Missing / wrong-case / wrong prefix rejected.
        for bad_prefix in [
            format!("xslsubB{}", &valid[7..]),
            format!("XSLSUBA{}", &valid[7..]),
            format!("scashA{}", &valid[7..]),
            valid[7..].to_string(),
            String::new(),
        ] {
            let err = decode_sub_seed_token(&bad_prefix).unwrap_err();
            assert!(matches!(err, CryptoError::InvalidSubSeedToken(_)));
            assert_no_secret_leak(&err);
        }

        // 4. Leading, trailing, and interior whitespace rejected.
        for ws in [
            format!(" {}", valid.as_str()),
            format!("{} ", valid.as_str()),
            format!("{}\n", valid.as_str()),
            format!("{}\t{}", &valid[..50], &valid[50..]),
        ] {
            let err = decode_sub_seed_token(&ws).unwrap_err();
            assert!(matches!(err, CryptoError::InvalidSubSeedToken(_)));
            assert_no_secret_leak(&err);
        }

        // 5. Padding `=` (both appended to 107 chars and substituted at len 105) rejected.
        let padded_107 = format!("{}=", valid.as_str());
        let err = decode_sub_seed_token(&padded_107).unwrap_err();
        assert!(matches!(err, CryptoError::InvalidSubSeedToken(_)));
        assert_no_secret_leak(&err);

        let mut padded_105 = valid.as_str().to_string();
        padded_105.pop();
        padded_105.push('=');
        let err = decode_sub_seed_token(&padded_105).unwrap_err();
        assert!(matches!(err, CryptoError::InvalidSubSeedToken(_)));
        assert_no_secret_leak(&err);

        // 6. Standard base64 `+`/`/` characters rejected (must be URL-safe `-`/`_`).
        assert!(valid.contains('-'));
        let plus_token = valid.replace('-', "+");
        let err = decode_sub_seed_token(&plus_token).unwrap_err();
        assert!(matches!(err, CryptoError::InvalidSubSeedToken(_)));
        assert_no_secret_leak(&err);

        let mut slash_token = valid.as_str().to_string();
        slash_token.replace_range(10..11, "/");
        let err = decode_sub_seed_token(&slash_token).unwrap_err();
        assert!(matches!(err, CryptoError::InvalidSubSeedToken(_)));
        assert_no_secret_leak(&err);

        // 7. Truncated and overlong lengths rejected.
        let err = decode_sub_seed_token(&valid[..104]).unwrap_err();
        assert!(matches!(err, CryptoError::InvalidSubSeedToken(_)));
        let err = decode_sub_seed_token(&format!("{}A", valid.as_str())).unwrap_err();
        assert!(matches!(err, CryptoError::InvalidSubSeedToken(_)));

        // 8. Non-canonical trailing 4 bits in last base64url character rejected.
        //    Valid last char 'A' (0b000000) -> 'B' (0b000001) has same top 2 bits but non-zero low 4 bits.
        let mut non_canon = valid.as_bytes().to_vec();
        let last_val = subseed_b64url_val(*non_canon.last().unwrap()).unwrap();
        assert_eq!(last_val & 0x0f, 0);
        *non_canon.last_mut().unwrap() = SUBSEED_B64URL_ALPHABET[(last_val | 0x01) as usize];
        let non_canon_str = String::from_utf8(non_canon).unwrap();
        let err = decode_sub_seed_token(&non_canon_str).unwrap_err();
        assert!(matches!(err, CryptoError::InvalidSubSeedToken(_)));
        assert_no_secret_leak(&err);

        // 9. Single-character checksum corruption rejected.
        let mut bad_chk = valid.as_bytes().to_vec();
        bad_chk[100] = if bad_chk[100] == b'A' { b'B' } else { b'A' };
        let bad_chk_str = String::from_utf8(bad_chk).unwrap();
        let err = decode_sub_seed_token(&bad_chk_str).unwrap_err();
        assert!(matches!(err, CryptoError::InvalidSubSeedToken(_)));
        assert_no_secret_leak(&err);

        // 10. Valid-checksum payload violations: version != 0x01, index == 0, all-zero seed.
        let bad_ver = craft_raw_subseed_token(0x02, 1, &sub1);
        let err = decode_sub_seed_token(&bad_ver).unwrap_err();
        assert!(matches!(
            err,
            CryptoError::InvalidSubSeedToken("unsupported sub-seed token version")
        ));

        let bad_idx0 = craft_raw_subseed_token(0x01, 0, &sub1);
        let err = decode_sub_seed_token(&bad_idx0).unwrap_err();
        assert!(matches!(err, CryptoError::InvalidSubSeedIndex(0)));

        let bad_zero_seed = craft_raw_subseed_token(0x01, 1, &[0u8; 64]);
        let err = decode_sub_seed_token(&bad_zero_seed).unwrap_err();
        assert!(matches!(
            err,
            CryptoError::InvalidSubSeedToken("sub-seed must not be all-zero")
        ));

        // 11. Checksum MUST be verified BEFORE inspecting payload fields (invalid checksum + bad
        //     version/index0 MUST report checksum mismatch, not version/index error).
        let mut bad_ver_bad_chk = bad_ver.into_bytes();
        bad_ver_bad_chk[100] = if bad_ver_bad_chk[100] == b'A' {
            b'B'
        } else {
            b'A'
        };
        let err = decode_sub_seed_token(&String::from_utf8(bad_ver_bad_chk).unwrap()).unwrap_err();
        assert!(matches!(
            err,
            CryptoError::InvalidSubSeedToken(
                "checksum mismatch (corrupted or mistyped sub-seed token)"
            )
        ));

        // 12. Max u32 index (0xFFFF_FFFF) roundtrips cleanly.
        let sub_max = derive_sub_seed(&master, u32::MAX).unwrap();
        let tok_max = encode_sub_seed_token(u32::MAX, &sub_max).unwrap();
        assert_eq!(tok_max.len(), SUBSEED_TOKEN_ENCODED_LEN);
        let dec_max = decode_sub_seed_token(&tok_max).unwrap();
        assert_eq!(dec_max.subseed_index, u32::MAX);
        assert_eq!(dec_max.sub_seed, *sub_max);
    }
}

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::rngs::OsRng;
use rand::RngCore;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::ServerName;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use scruple_cash_core::{
    FederationInfo, Hash32, HtlcLock, HtlcSha256Lock, MeltQuote, MeltSpeed, MeltState,
    MerkleRootResponse, MintQuote, MintQuoteState, TokenV1, TreeState, BEARER_LOCK_HASH,
    DEFAULT_RESTORE_GAP_LIMIT, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256, MAX_MEMO_LEN, MAX_SWAP_INPUTS,
    PK_LEN,
};
use scruple_cash_wallet::{
    verify_federation_info, verify_merkle_root_response, FederationBalance, FederationRecord,
    SentTokenRecord, SentTokenState, Wallet as CashWallet, WalletData, WalletNote, WalletNoteState,
    WalletStore, DEFAULT_SOFT_BALANCE_CAP_GRAINS, WALLET_STATE_FILE,
};

use crate::crypto::parse_address_for_network;
use crate::params::{Network, DUST_FLOOR};
use crate::wallet::{
    apply_rekey_journal_entries, blake3_file_hex, canonicalize_wallet_path,
    cleanup_rekey_staging_and_journal, has_pending_wallet_rekey, recover_pending_wallet_rekey,
    recover_rekey_journal_at, remove_file_and_sync_parent, wallet_rekey_journal_path,
    write_rekey_journal, RekeyJournal, RekeyJournalEntry, RekeyJournalPhase, RekeyRecoveryStatus,
    Wallet as L1Wallet,
};

use super::error::EcashError;
use super::storage::{
    ecash_network_dir, ecash_root_dir, ensure_private_dir, load_activity, load_meta, load_outgoing,
    normalize_passphrase, save_activity, save_meta, save_outgoing, EcashDirLock, OUTGOING_FILE,
    REKEY_JOURNAL_FILE,
};
use super::token::{compute_token_nullifiers, decode_token_preview};
use super::types::{
    ClaimResult, EcashActivityKind, EcashActivityRecord, EcashMeta, EcashSnapshot,
    FederationSummary, JoinResult, LeaveSummary, MaxAmountQuote, MigrateResult, NoteSummary,
    OutgoingTokenRecord, OutgoingTokenStatus, PendingDepositView, PendingSendView,
    PendingWithdrawalView, ReceiveTokenResult, RecoveryReport, RestoreResult, SendTokenResult,
    SyncSummary, TokenPreview,
};

static TOKIO_RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

fn runtime() -> Result<&'static tokio::runtime::Runtime, EcashError> {
    if let Some(rt) = TOKIO_RT.get() {
        return Ok(rt);
    }
    let built = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("scruple-ecash-rt")
        .build()
        .map_err(|e| EcashError::Wallet(format!("failed to create Tokio runtime: {e}")))?;
    let _ = TOKIO_RT.set(built);
    TOKIO_RT
        .get()
        .ok_or_else(|| EcashError::Wallet("failed to initialize Tokio runtime".into()))
}

fn to_core_network(network: Network) -> scruple_cash_core::Network {
    match network {
        Network::Mainnet => scruple_cash_core::Network::Mainnet,
        Network::Testnet => scruple_cash_core::Network::Testnet,
        Network::Devnet => scruple_cash_core::Network::Devnet,
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_id(prefix: &str) -> String {
    let mut bytes = [0u8; 12];
    OsRng.fill_bytes(&mut bytes);
    format!("{prefix}_{}", hex::encode(bytes))
}

fn parse_hash32(hex_str: &str) -> Result<Hash32, EcashError> {
    let trimmed = hex_str.trim();
    let bytes = hex::decode(trimmed)
        .map_err(|e| EcashError::InvalidArgument(format!("invalid hex '{trimmed}': {e}")))?;
    bytes.try_into().map_err(|_| {
        EcashError::InvalidArgument(format!(
            "expected 32-byte (64-hex) federation id, got '{trimmed}'"
        ))
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedGatewayUrl {
    normalized: String,
    is_https: bool,
    host: String,
    port: u16,
    base_path: String,
    is_ipv6_literal: bool,
}

use super::token::strip_prefix_ignore_ascii_case;

fn extract_host(url: &str) -> String {
    let trimmed = url.trim();
    let without_scheme = strip_prefix_ignore_ascii_case(trimmed, "https://")
        .or_else(|| strip_prefix_ignore_ascii_case(trimmed, "http://"))
        .unwrap_or(trimmed);
    let authority = without_scheme
        .split(['/', '?', '#', '\\'])
        .next()
        .unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    host.trim().to_ascii_lowercase()
}

fn validate_port_str(port_str: &str, full_url: &str) -> Result<u16, EcashError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(EcashError::InvalidToken(format!(
            "gateway_url '{full_url}' contains an invalid port"
        )));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        EcashError::InvalidToken(format!(
            "gateway_url '{full_url}' contains an out-of-range port"
        ))
    })?;
    if port == 0 {
        return Err(EcashError::InvalidToken(format!(
            "gateway_url '{full_url}' must not use port 0"
        )));
    }
    Ok(port)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_rfc3986_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Canonicalize a gateway base path per RFC 3986:
/// - Validates all `%XX` percent-encodings (rejecting malformed `%` sequences and control bytes).
/// - Decodes RFC 3986 unreserved ASCII characters (`ALPHA / DIGIT / '-' / '.' / '_' / '~'`) and
///   normalizes all remaining `%XX` escapes to uppercase hex.
/// - Collapses consecutive slashes (`//`) and resolves `.` and `..` dot-segments.
/// - Returns `""` for the root path or `"/seg1/seg2"` without a trailing slash.
fn canonicalize_url_path(raw_path: &str, full_url: &str) -> Result<String, EcashError> {
    if raw_path.is_empty() {
        return Ok(String::new());
    }
    let bytes = raw_path.as_bytes();
    let mut normalized_pct = String::with_capacity(raw_path.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err(EcashError::InvalidToken(format!(
                    "gateway_url '{full_url}' contains a truncated percent-encoding in path"
                )));
            }
            let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) else {
                return Err(EcashError::InvalidToken(format!(
                    "gateway_url '{full_url}' contains a malformed percent-encoding in path"
                )));
            };
            let decoded = (hi << 4) | lo;
            if decoded < 0x20 || decoded == 0x7F {
                return Err(EcashError::InvalidToken(format!(
                    "gateway_url '{full_url}' contains an encoded control character in path"
                )));
            }
            if is_rfc3986_unreserved(decoded) {
                normalized_pct.push(decoded as char);
            } else {
                normalized_pct.push('%');
                normalized_pct.push(
                    char::from_digit((decoded >> 4) as u32, 16)
                        .unwrap()
                        .to_ascii_uppercase(),
                );
                normalized_pct.push(
                    char::from_digit((decoded & 0x0F) as u32, 16)
                        .unwrap()
                        .to_ascii_uppercase(),
                );
            }
            i += 3;
        } else if b < 0x20 || b == 0x7F {
            return Err(EcashError::InvalidToken(format!(
                "gateway_url '{full_url}' contains a control character in path"
            )));
        } else if !b.is_ascii() {
            normalized_pct.push('%');
            normalized_pct.push(
                char::from_digit((b >> 4) as u32, 16)
                    .unwrap()
                    .to_ascii_uppercase(),
            );
            normalized_pct.push(
                char::from_digit((b & 0x0F) as u32, 16)
                    .unwrap()
                    .to_ascii_uppercase(),
            );
            i += 1;
        } else {
            normalized_pct.push(b as char);
            i += 1;
        }
    }

    // Resolve `.` and `..` dot-segments and collapse consecutive `/`.
    let mut segments: Vec<&str> = Vec::new();
    for seg in normalized_pct.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    if segments.is_empty() {
        Ok(String::new())
    } else {
        Ok(format!("/{}", segments.join("/")))
    }
}

fn parse_single_gateway_url(raw: &str) -> Result<ParsedGatewayUrl, EcashError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(EcashError::InvalidToken(
            "token does not include a gateway_url to auto-join its mint".into(),
        ));
    }
    if trimmed.contains(',')
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(EcashError::InvalidToken(
            "token gateway_url must be a single URL without commas, backslashes, query/fragment, or whitespace"
                .into(),
        ));
    }
    let (is_https, without_scheme) =
        if let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, "https://") {
            (true, rest)
        } else if let Some(rest) = strip_prefix_ignore_ascii_case(trimmed, "http://") {
            (false, rest)
        } else {
            return Err(EcashError::InvalidToken(format!(
                "token gateway_url '{trimmed}' must be a valid http:// or https:// URL"
            )));
        };

    let authority = without_scheme.split('/').next().unwrap_or("");
    let raw_path = &without_scheme[authority.len()..];
    let base_path = canonicalize_url_path(raw_path, trimmed)?;
    if authority.is_empty() {
        return Err(EcashError::InvalidToken(format!(
            "token gateway_url '{trimmed}' is missing a host"
        )));
    }
    if authority.contains('@') {
        return Err(EcashError::InvalidToken(format!(
            "token gateway_url '{trimmed}' must not contain userinfo ('@')"
        )));
    }

    let default_port = if is_https { 443 } else { 80 };
    let (host, port, is_ipv6_literal) = if let Some(rest) = authority.strip_prefix('[') {
        let Some(close_idx) = rest.find(']') else {
            return Err(EcashError::InvalidToken(format!(
                "token gateway_url '{trimmed}' has an unclosed IPv6 host literal"
            )));
        };
        let ip_part = &rest[..close_idx];
        let after = &rest[close_idx + 1..];
        let port = if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return Err(EcashError::InvalidToken(format!(
                    "token gateway_url '{trimmed}' has invalid characters after IPv6 host"
                )));
            };
            validate_port_str(port_str, trimmed)?
        } else {
            default_port
        };
        let parsed_v6: Ipv6Addr = ip_part.parse().map_err(|_| {
            EcashError::InvalidToken(format!(
                "token gateway_url '{trimmed}' contains an invalid IPv6 host literal"
            ))
        })?;
        // Canonicalize IPv6 literal via RFC 5952 `Ipv6Addr::to_string()`.
        (parsed_v6.to_string(), port, true)
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(EcashError::InvalidToken(format!(
                "token gateway_url '{trimmed}' contains misplaced brackets in host"
            )));
        }
        let mut parts = authority.split(':');
        let host_part = parts.next().unwrap_or("");
        let port = if let Some(port_str) = parts.next() {
            if parts.next().is_some() {
                return Err(EcashError::InvalidToken(format!(
                    "token gateway_url '{trimmed}' contains an invalid host:port authority"
                )));
            }
            validate_port_str(port_str, trimmed)?
        } else {
            default_port
        };
        if host_part.is_empty()
            || !host_part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
        {
            return Err(EcashError::InvalidToken(format!(
                "token gateway_url '{trimmed}' contains an invalid host"
            )));
        }
        let lower = host_part.to_ascii_lowercase();
        let canonical_host = if let Ok(v4) = lower.parse::<Ipv4Addr>() {
            v4.to_string()
        } else {
            lower
        };
        (canonical_host, port, false)
    };

    let host_no_dot = host.trim_end_matches('.');
    if host_no_dot.is_empty() {
        return Err(EcashError::InvalidToken(format!(
            "token gateway_url '{trimmed}' contains an empty host"
        )));
    }
    let host_header = if is_ipv6_literal {
        if port == default_port {
            format!("[{host}]")
        } else {
            format!("[{host}]:{port}")
        }
    } else if port == default_port {
        host_no_dot.to_string()
    } else {
        format!("{host_no_dot}:{port}")
    };
    let scheme = if is_https { "https" } else { "http" };
    let normalized = format!("{scheme}://{host_header}{base_path}");

    Ok(ParsedGatewayUrl {
        normalized,
        is_https,
        host,
        port,
        base_path,
        is_ipv6_literal,
    })
}

fn is_forbidden_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_loopback() // 127.0.0.0/8
        || ip.is_private() // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
        || ip.is_link_local() // 169.254.0.0/16
        || ip.is_unspecified() // 0.0.0.0
        || a == 0 // 0.0.0.0/8 ("this network")
        || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10 CGNAT
        || ip.is_broadcast() // 255.255.255.255
        || ip.is_multicast() // 224.0.0.0/4
        || a >= 240 // 240.0.0.0/4 reserved
}

fn is_forbidden_public_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    let is_ula = (segs[0] & 0xfe00) == 0xfc00; // fc00::/7
    let is_link_local = (segs[0] & 0xffc0) == 0xfe80; // fe80::/10
    let is_ipv4_mapped = segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0xffff; // ::ffff:0:0/96
    let is_ipv4_translated = segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0xffff
        && segs[5] == 0; // ::ffff:0:0:0/96
    let is_ipv4_compatible = ip.to_ipv4().is_some(); // ::/96
    let is_nat64 = segs[0] == 0x0064 && segs[1] == 0xff9b; // 64:ff9b::/96
    ip.is_loopback() // ::1
        || ip.is_unspecified() // ::
        || ip.is_multicast() // ff00::/8
        || is_ula
        || is_link_local
        || is_ipv4_mapped
        || is_ipv4_translated
        || is_ipv4_compatible
        || is_nat64
}

fn validate_single_gateway_url(raw: &str) -> Result<String, EcashError> {
    Ok(parse_single_gateway_url(raw)?.normalized)
}

/// Strictly validate an untrusted token-supplied `gateway_url` before any outbound auto-join
/// network request: requires `https://`, rejects userinfo (`@`), rejects local/internal hostnames
/// (`localhost`, `.localhost`, `.local`, `.internal`), and rejects non-public IP literals
/// (loopback, RFC1918 private, link-local, CGNAT, ULA, unspecified, IPv4-mapped IPv6, and
/// non-canonical numeric IP encodings).
fn validate_untrusted_token_gateway_url(raw: &str) -> Result<String, EcashError> {
    let parsed = parse_single_gateway_url(raw)?;
    if !parsed.is_https {
        return Err(EcashError::InvalidToken(format!(
            "token auto-join gateway_url '{}' must use https://",
            parsed.normalized
        )));
    }
    if parsed.is_ipv6_literal {
        let v6: Ipv6Addr = parsed.host.parse().map_err(|_| {
            EcashError::InvalidToken(format!(
                "token auto-join gateway_url '{}' has an invalid IPv6 host",
                parsed.normalized
            ))
        })?;
        if is_forbidden_public_ipv6(v6) {
            return Err(EcashError::InvalidToken(format!(
                "token auto-join gateway_url '{}' points to a non-public IPv6 address",
                parsed.normalized
            )));
        }
        return Ok(parsed.normalized);
    }

    if !parsed
        .host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(EcashError::InvalidToken(format!(
            "token auto-join gateway_url '{}' contains invalid host characters",
            parsed.normalized
        )));
    }

    let host_no_dot = parsed.host.trim_end_matches('.');
    if host_no_dot.is_empty() || host_no_dot.starts_with('.') || host_no_dot.contains("..") {
        return Err(EcashError::InvalidToken(format!(
            "token auto-join gateway_url '{}' has an invalid hostname",
            parsed.normalized
        )));
    }

    if let Ok(v4) = host_no_dot.parse::<Ipv4Addr>() {
        if is_forbidden_public_ipv4(v4) {
            return Err(EcashError::InvalidToken(format!(
                "token auto-join gateway_url '{}' points to a non-public IPv4 address",
                parsed.normalized
            )));
        }
        return Ok(parsed.normalized);
    }

    if host_no_dot == "localhost"
        || host_no_dot.ends_with(".localhost")
        || host_no_dot.ends_with(".local")
        || host_no_dot.ends_with(".internal")
    {
        return Err(EcashError::InvalidToken(format!(
            "token auto-join gateway_url '{}' targets a local or internal hostname",
            parsed.normalized
        )));
    }

    // Reject single-label hostnames (e.g. `metadata`, `2130706433`, `0x7f000001`) and
    // non-canonical numeric IPv4 forms (e.g. `127.1`, `0177.0.0.1`, `0x7f.0.0.1`).
    if !host_no_dot.contains('.') {
        return Err(EcashError::InvalidToken(format!(
            "token auto-join gateway_url '{}' must use a public domain name or public IP",
            parsed.normalized
        )));
    }
    let tld = host_no_dot.rsplit('.').next().unwrap_or("");
    if tld.is_empty() || tld.as_bytes()[0].is_ascii_digit() {
        return Err(EcashError::InvalidToken(format!(
            "token auto-join gateway_url '{}' has a non-public or non-canonical numeric host",
            parsed.normalized
        )));
    }

    Ok(parsed.normalized)
}

fn validate_resolved_gateway_ips(url: &str, ips: &[IpAddr]) -> Result<(), EcashError> {
    if ips.is_empty() {
        return Err(EcashError::InvalidToken(format!(
            "token auto-join gateway_url '{url}' did not resolve to any IP address"
        )));
    }
    for &ip in ips {
        let forbidden = match ip {
            IpAddr::V4(v4) => is_forbidden_public_ipv4(v4),
            IpAddr::V6(v6) => is_forbidden_public_ipv6(v6),
        };
        if forbidden {
            return Err(EcashError::InvalidToken(format!(
                "token auto-join gateway_url '{url}' resolves to a non-public IP address ({ip})"
            )));
        }
    }
    Ok(())
}

const AUTOJOIN_DNS_TIMEOUT: Duration = Duration::from_secs(5);
const AUTOJOIN_TOTAL_RESOLVE_DEADLINE: Duration = Duration::from_secs(15);
const MAX_AUTOJOIN_GUARDIAN_URLS: usize = 32;
const MAX_CONCURRENT_DNS_LOOKUPS: usize = 16;
const MAX_CONCURRENT_DNS_PER_HOST: usize = 2;
const DNS_TIMEOUT_COOLDOWN: Duration = Duration::from_secs(60);
const MAX_DNS_COOLDOWN_HOSTS: usize = 256;
const AUTOJOIN_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const AUTOJOIN_IO_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_AUTOJOIN_HTTP_BYTES: usize = 2 * 1024 * 1024;

#[derive(Default)]
struct DnsLookupTracker {
    active_total: usize,
    active_per_host: HashMap<String, usize>,
    timeout_cooldowns: HashMap<String, Instant>,
}

impl DnsLookupTracker {
    fn prune_expired_cooldowns(&mut self, now: Instant) {
        self.timeout_cooldowns.retain(|_, exp| *exp > now);
    }

    fn try_acquire(&mut self, host: &str, now: Instant) -> Result<(), EcashError> {
        self.prune_expired_cooldowns(now);
        if let Some(&until) = self.timeout_cooldowns.get(host) {
            if now < until {
                return Err(EcashError::InvalidToken(format!(
                    "host '{host}' recently timed out during DNS resolution; cooling down for {}s",
                    until.saturating_duration_since(now).as_secs().max(1)
                )));
            }
        }
        let host_active = self.active_per_host.get(host).copied().unwrap_or(0);
        if host_active >= MAX_CONCURRENT_DNS_PER_HOST {
            return Err(EcashError::InvalidToken(format!(
                "too many concurrent DNS lookups in progress for host '{host}'"
            )));
        }
        if self.active_total >= MAX_CONCURRENT_DNS_LOOKUPS {
            return Err(EcashError::InvalidToken(
                "too many concurrent DNS lookups in progress; try again shortly".into(),
            ));
        }
        self.active_total += 1;
        *self.active_per_host.entry(host.to_string()).or_insert(0) += 1;
        Ok(())
    }

    fn release(&mut self, host: &str) {
        self.active_total = self.active_total.saturating_sub(1);
        if let Some(cnt) = self.active_per_host.get_mut(host) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.active_per_host.remove(host);
            }
        }
    }

    fn note_timeout(&mut self, host: &str, now: Instant, cooldown: Duration) {
        self.prune_expired_cooldowns(now);
        if self.timeout_cooldowns.len() >= MAX_DNS_COOLDOWN_HOSTS
            && !self.timeout_cooldowns.contains_key(host)
        {
            if let Some(oldest_key) = self
                .timeout_cooldowns
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            {
                self.timeout_cooldowns.remove(&oldest_key);
            }
        }
        self.timeout_cooldowns
            .insert(host.to_string(), now + cooldown);
    }
}

static DNS_LOOKUP_TRACKER: OnceLock<Mutex<DnsLookupTracker>> = OnceLock::new();

fn dns_lookup_tracker() -> &'static Mutex<DnsLookupTracker> {
    DNS_LOOKUP_TRACKER.get_or_init(|| Mutex::new(DnsLookupTracker::default()))
}

struct DnsLookupPermit {
    host: String,
    tracker: &'static Mutex<DnsLookupTracker>,
}

impl DnsLookupPermit {
    fn try_acquire(host: &str) -> Result<Self, EcashError> {
        let tracker = dns_lookup_tracker();
        let canonical_host = host.trim_end_matches('.').to_ascii_lowercase();
        let mut guard = tracker.lock().unwrap_or_else(|e| e.into_inner());
        guard.try_acquire(&canonical_host, Instant::now())?;
        Ok(Self {
            host: canonical_host,
            tracker,
        })
    }
}

impl Drop for DnsLookupPermit {
    fn drop(&mut self) {
        let mut guard = self.tracker.lock().unwrap_or_else(|e| e.into_inner());
        guard.release(&self.host);
    }
}

/// Resolve `(host, port)` with a strict wall-clock timeout using a bounded helper thread pool
/// with per-host concurrency caps and a timeout cooldown cache so a stalled or malicious DNS
/// server cannot block CLI/GUI threads or starve unrelated auto-join lookups.
fn resolve_host_with_timeout(
    host: &str,
    port: u16,
    timeout: Duration,
    display_url: &str,
) -> Result<Vec<SocketAddr>, EcashError> {
    resolve_with_timeout_fn(host, timeout, display_url, {
        let host_owned = host.to_string();
        move || {
            (host_owned.as_str(), port)
                .to_socket_addrs()
                .map(|iter| iter.collect::<Vec<SocketAddr>>())
        }
    })
}

fn resolve_with_timeout_fn<F>(
    host: &str,
    timeout: Duration,
    display_url: &str,
    resolver: F,
) -> Result<Vec<SocketAddr>, EcashError>
where
    F: FnOnce() -> std::io::Result<Vec<SocketAddr>> + Send + 'static,
{
    if timeout.is_zero() {
        return Err(EcashError::InvalidToken(format!(
            "token auto-join gateway_url '{display_url}' DNS resolution timed out"
        )));
    }
    let permit = DnsLookupPermit::try_acquire(host)?;
    let permit_host = permit.host.clone();
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("ecash-dns".into())
        .spawn(move || {
            let _permit = permit;
            let res = resolver();
            let _ = tx.send(res);
        })
        .map_err(|e| {
            EcashError::InvalidToken(format!(
                "failed to spawn DNS resolver thread for '{display_url}': {e}"
            ))
        })?;

    match rx.recv_timeout(timeout) {
        Ok(Ok(addrs)) => Ok(addrs),
        Ok(Err(e)) => Err(EcashError::InvalidToken(format!(
            "token auto-join gateway_url '{display_url}' DNS resolution failed: {e}"
        ))),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            let mut guard = dns_lookup_tracker()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.note_timeout(&permit_host, Instant::now(), DNS_TIMEOUT_COOLDOWN);
            Err(EcashError::InvalidToken(format!(
                "token auto-join gateway_url '{display_url}' DNS resolution timed out after {}ms",
                timeout.as_millis()
            )))
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(EcashError::InvalidToken(format!(
            "token auto-join gateway_url '{display_url}' DNS resolver thread aborted"
        ))),
    }
}

static AUTOJOIN_TLS_CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();

fn autojoin_tls_client_config() -> Arc<ClientConfig> {
    Arc::clone(AUTOJOIN_TLS_CONFIG.get_or_init(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut roots = RootCertStore::empty();
        let loaded = rustls_native_certs::load_native_certs();
        for cert in loaded.certs {
            let _ = roots.add(cert);
        }
        Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }))
}

/// A gateway URL whose DNS resolution has already run and whose validated `SocketAddr`s are pinned
/// directly into the TCP connection (eliminating DNS rebinding between validation and connect).
#[derive(Debug, Clone)]
struct PinnedGatewayEndpoint {
    normalized_url: String,
    is_https: bool,
    host: String,
    host_header: String,
    base_path: String,
    pinned_addrs: Vec<SocketAddr>,
}

/// Deduplicate guardian endpoints strictly on their full RFC 3986 + RFC 5952 canonical URL
/// (`scheme://canonical_host[:port]/canonical_path`).
///
/// - Collapses URL aliases (`/mint`, `/mint/.`, `/x/../mint`, `//mint`, `/%6dint`, default ports,
///   uppercase scheme/host, non-canonical IPv6 literals) to 1 endpoint.
/// - Preserves distinct hostnames sharing a CDN/reverse-proxy `ip:port` (SNI) and distinct
///   canonical base paths (`/g1`, `/g2`, `/g3`) legitimately advertised by distinct guardians.
fn deduplicate_pinned_endpoints(
    endpoints: Vec<PinnedGatewayEndpoint>,
) -> Vec<PinnedGatewayEndpoint> {
    let mut seen_urls: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::with_capacity(endpoints.len());
    for ep in endpoints {
        if seen_urls.insert(ep.normalized_url.clone()) {
            out.push(ep);
        }
    }
    out
}

/// Extract and validate the set of unique canonical guardian URLs advertised in `info`.
///
/// Rejects any `FederationInfo` containing duplicate or aliased guardian URLs (e.g. `/mint` and
/// `/x/../mint`, or two IPv6 representations of the same endpoint).
fn canonical_guardian_urls(info: &FederationInfo) -> Result<BTreeSet<String>, EcashError> {
    let mut urls = BTreeSet::new();
    for guardian in &info.custody.guardians {
        let trimmed = guardian.url.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed = parse_single_gateway_url(trimmed)?;
        if !urls.insert(parsed.normalized.clone()) {
            return Err(EcashError::InvalidToken(format!(
                "gateway returned duplicate or aliased guardian URL '{}' in /v1/info",
                parsed.normalized
            )));
        }
    }
    Ok(urls)
}

fn resolve_pinned_gateway_endpoint(
    raw: &str,
    enforce_public: bool,
) -> Result<PinnedGatewayEndpoint, EcashError> {
    resolve_pinned_gateway_endpoint_with_timeout(raw, enforce_public, AUTOJOIN_DNS_TIMEOUT)
}

fn resolve_pinned_gateway_endpoint_with_timeout(
    raw: &str,
    enforce_public: bool,
    dns_timeout: Duration,
) -> Result<PinnedGatewayEndpoint, EcashError> {
    let normalized = if enforce_public {
        validate_untrusted_token_gateway_url(raw)?
    } else {
        validate_single_gateway_url(raw)?
    };
    let parsed = parse_single_gateway_url(&normalized)?;
    let host_no_dot = parsed.host.trim_end_matches('.');
    let default_port = if parsed.is_https { 443 } else { 80 };
    let host_header = if parsed.is_ipv6_literal {
        if parsed.port == default_port {
            format!("[{}]", parsed.host)
        } else {
            format!("[{}]:{}", parsed.host, parsed.port)
        }
    } else if parsed.port == default_port {
        host_no_dot.to_string()
    } else {
        format!("{host_no_dot}:{}", parsed.port)
    };

    let pinned_addrs: Vec<SocketAddr> = if parsed.is_ipv6_literal {
        let v6: Ipv6Addr = parsed.host.parse().map_err(|_| {
            EcashError::InvalidToken(format!(
                "token auto-join gateway_url '{normalized}' has an invalid IPv6 host"
            ))
        })?;
        vec![SocketAddr::new(IpAddr::V6(v6), parsed.port)]
    } else if let Ok(v4) = host_no_dot.parse::<Ipv4Addr>() {
        vec![SocketAddr::new(IpAddr::V4(v4), parsed.port)]
    } else {
        resolve_host_with_timeout(host_no_dot, parsed.port, dns_timeout, &normalized)?
    };

    if enforce_public {
        let ips: Vec<IpAddr> = pinned_addrs.iter().map(|sa| sa.ip()).collect();
        validate_resolved_gateway_ips(&normalized, &ips)?;
    } else if pinned_addrs.is_empty() {
        return Err(EcashError::InvalidToken(format!(
            "gateway_url '{normalized}' did not resolve to any IP address"
        )));
    }

    let scheme = if parsed.is_https { "https" } else { "http" };
    let canonical_url = format!("{scheme}://{host_header}{}", parsed.base_path);

    Ok(PinnedGatewayEndpoint {
        normalized_url: canonical_url,
        is_https: parsed.is_https,
        host: host_no_dot.to_string(),
        host_header,
        base_path: parsed.base_path,
        pinned_addrs,
    })
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, EcashError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(EcashError::InvalidToken(
                "malformed chunked HTTP response from gateway".into(),
            ));
        };
        let header_end = pos
            .checked_add(rel_crlf)
            .ok_or_else(|| EcashError::InvalidToken("chunked header offset overflow".into()))?;
        let size_line = std::str::from_utf8(&raw[pos..header_end])
            .map_err(|_| EcashError::InvalidToken("invalid chunked header UTF-8".into()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| EcashError::InvalidToken("invalid chunked size hex".into()))?;
        pos = header_end
            .checked_add(2)
            .ok_or_else(|| EcashError::InvalidToken("chunked body offset overflow".into()))?;
        if chunk_len == 0 {
            return Ok(out);
        }
        if chunk_len > MAX_AUTOJOIN_HTTP_BYTES {
            return Err(EcashError::InvalidToken(
                "gateway HTTP chunk exceeded size cap".into(),
            ));
        }
        let chunk_end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| EcashError::InvalidToken("chunked HTTP length overflow".into()))?;
        let next_pos = chunk_end
            .checked_add(2)
            .ok_or_else(|| EcashError::InvalidToken("chunked HTTP terminator overflow".into()))?;
        if next_pos > raw.len() {
            return Err(EcashError::InvalidToken(
                "truncated chunked HTTP response from gateway".into(),
            ));
        }
        if &raw[chunk_end..next_pos] != b"\r\n" {
            return Err(EcashError::InvalidToken(
                "chunked HTTP response missing trailing CRLF".into(),
            ));
        }
        if out.len().saturating_add(chunk_len) > MAX_AUTOJOIN_HTTP_BYTES {
            return Err(EcashError::InvalidToken(
                "gateway HTTP response exceeded size cap".into(),
            ));
        }
        out.extend_from_slice(&raw[pos..chunk_end]);
        pos = next_pos;
    }
    Err(EcashError::InvalidToken(
        "unterminated chunked HTTP response from gateway".into(),
    ))
}

/// Validate a single `/v1/info` response against expected network, `federation_id`, quorum
/// integrity, and tree-state consistency (mirroring `scruple-cash-wallet::validate_single_info`).
fn validate_single_autojoin_info(
    info: &FederationInfo,
    expected_net: Network,
    expected_fed_id: &str,
    expected_fed_hash: Hash32,
    source_label: &str,
) -> Result<(), EcashError> {
    if info.network != to_core_network(expected_net) {
        return Err(EcashError::InvalidArgument(format!(
            "token mint network '{}' does not match active network '{}'",
            info.network,
            expected_net.as_str()
        )));
    }
    if info.federation_id != expected_fed_hash {
        return Err(EcashError::InvalidToken(format!(
            "gateway '{source_label}' returned federation_id {} which does not match token fed_id {expected_fed_id}",
            hex::encode(info.federation_id),
        )));
    }
    verify_federation_info(info)?;
    let _ = canonical_guardian_urls(info)?;
    if info
        .trees
        .retired_trees
        .iter()
        .any(|t| t.tree_id == info.trees.active_tree_id)
    {
        return Err(EcashError::InvalidToken(format!(
            "gateway '{source_label}' returned inconsistent /v1/info: active_tree_id {} also listed in retired_trees",
            info.trees.active_tree_id
        )));
    }
    Ok(())
}

/// Deterministic BLAKE3 commitment over all security-critical fields of `FederationInfo`
/// (matching `scruple-cash-wallet::federation_info_quorum_digest`), binding guardian ID-to-key
/// mappings, fees, limits, L1 policy, vault addresses, status, migration metadata, and (when
/// `include_trees` is true) active & retired trees.
fn federation_info_quorum_digest(info: &FederationInfo, include_trees: bool) -> Hash32 {
    let mut h = blake3::Hasher::new();
    h.update(b"scruple-wallet-info-quorum-v1");
    h.update(&info.federation_id);
    h.update(&[
        info.suite_id,
        info.custody.threshold,
        info.custody.guardians_total,
    ]);
    let net_bytes = info.network.to_string();
    h.update(&(net_bytes.len() as u32).to_le_bytes());
    h.update(net_bytes.as_bytes());
    h.update(&[match info.custody.mode {
        scruple_cash_core::CustodyMode::FederatedXsl2Tiered => 1,
        scruple_cash_core::CustodyMode::SingleNodeDev => 2,
    }]);
    h.update(&[match info.status {
        scruple_cash_core::FederationStatus::Active => 1,
        scruple_cash_core::FederationStatus::Migrating => 2,
    }]);
    match info.migration_target_fed_id {
        Some(target) => {
            h.update(&[1]);
            h.update(&target);
        }
        None => {
            h.update(&[0]);
        }
    }
    match info.migration_deadline_unix {
        Some(dl) => {
            h.update(&[1]);
            h.update(&dl.to_le_bytes());
        }
        None => {
            h.update(&[0]);
        }
    }

    let mut guardians: Vec<_> = info.custody.guardians.iter().collect();
    guardians.sort_by_key(|g| g.guardian_id);
    h.update(&(guardians.len() as u32).to_le_bytes());
    for g in guardians {
        h.update(&[g.guardian_id]);
        h.update(&(g.mldsa65_pk.len() as u32).to_le_bytes());
        h.update(&g.mldsa65_pk);
        h.update(&g.cold_master_pk);
        h.update(&g.hot_master_pk);
    }

    let hash_str_slice = |h: &mut blake3::Hasher, list: &[String]| {
        h.update(&(list.len() as u32).to_le_bytes());
        for s in list {
            h.update(&(s.len() as u32).to_le_bytes());
            h.update(s.as_bytes());
        }
    };
    hash_str_slice(&mut h, &info.custody.cold_vault_addrs);
    hash_str_slice(&mut h, &info.custody.hot_pool_addrs);
    h.update(&info.custody.hot_pool_cap_grains.to_le_bytes());
    h.update(&info.custody.hot_hourly_rate_limit_grains.to_le_bytes());
    h.update(&info.custody.hot_daily_rate_limit_grains.to_le_bytes());
    h.update(&info.custody.hot_refill_threshold_grains.to_le_bytes());

    h.update(&info.fees.swap_fee_grains.to_le_bytes());
    h.update(&info.fees.min_melt_fee_reserve_grains.to_le_bytes());

    h.update(&info.limits.min_mint_grains.to_le_bytes());
    h.update(&info.limits.max_mint_grains.to_le_bytes());
    h.update(&info.limits.min_melt_grains.to_le_bytes());
    h.update(&info.limits.max_melt_grains.to_le_bytes());
    h.update(&(info.limits.max_stark_proof_bytes as u64).to_le_bytes());
    match info.limits.max_total_deposits_grains {
        Some(cap) => {
            h.update(&[1]);
            h.update(&cap.to_le_bytes());
        }
        None => {
            h.update(&[0]);
        }
    }

    h.update(&info.l1_policy.standard_confirmations.to_le_bytes());
    match info.l1_policy.fast_confirmations {
        Some(fc) => {
            h.update(&[1]);
            h.update(&fc.to_le_bytes());
        }
        None => {
            h.update(&[0]);
        }
    }
    h.update(&info.l1_policy.fast_mint_max_grains.to_le_bytes());
    h.update(&info.l1_policy.melt_batch_interval_secs.to_le_bytes());
    h.update(&info.l1_policy.melt_timeout_secs.to_le_bytes());
    h.update(&info.l1_policy.late_deposit_monitor_secs.to_le_bytes());

    // Canonical effective supported lock tags: empty (legacy mint) normalizes to [0x01, 0x02]
    // so mixed old + new-disabled guardians agree during rolling upgrades, while a single
    // Byzantine guardian advertising 0x03 cannot defeat quorum capability verification.
    let lock_tags = info.effective_supported_lock_tags();
    h.update(&(lock_tags.len() as u32).to_le_bytes());
    h.update(&lock_tags);

    if include_trees {
        h.update(&info.trees.active_tree_id.to_le_bytes());
        let mut retired: Vec<_> = info.trees.retired_trees.iter().collect();
        retired.sort_by_key(|t| t.tree_id);
        h.update(&(retired.len() as u32).to_le_bytes());
        for t in retired {
            h.update(&t.tree_id.to_le_bytes());
            h.update(&t.final_root);
            h.update(&t.leaf_count.to_le_bytes());
            h.update(&t.retired_at_epoch.to_le_bytes());
            h.update(&t.sunset_unix.to_le_bytes());
        }
    }

    *h.finalize().as_bytes()
}

/// Extract a quorum-verified `FederationInfo` from `(canonical_source_url, FederationInfo)` pairs:
/// - Rejects any `FederationInfo` containing duplicate or aliased guardian URLs.
/// - Deduplicates votes strictly by `canonical_source_url` (max 1 vote per canonical URL).
/// - Counts votes ONLY from endpoints whose canonical URL matches a distinct advertised guardian
///   in that federation's canonical guardian list (capped at `<= guardians.len()`).
/// - Requires `>= M` distinct advertised guardians to agree on ALL security-critical fields
///   (with mid-tree-rotation policy fallback matching upstream `scruple-cash-wallet`).
fn select_quorum_verified_info_from_sources(
    sourced_infos: &[(String, FederationInfo)],
) -> Result<FederationInfo, EcashError> {
    if sourced_infos.is_empty() {
        return Err(EcashError::InvalidToken(
            "all guardians failed /v1/info quorum query".into(),
        ));
    }

    type SourcedVote<'a> = (String, &'a FederationInfo, BTreeSet<String>);

    // Canonicalize & deduplicate source URLs (max 1 vote per canonical URL) and validate that
    // every candidate's advertised guardian URLs are unique and canonicalizable.
    let mut deduped: Vec<SourcedVote<'_>> = Vec::with_capacity(sourced_infos.len());
    let mut seen_sources: BTreeSet<String> = BTreeSet::new();
    for (raw_source, info) in sourced_infos {
        let canonical_source = parse_single_gateway_url(raw_source)?.normalized;
        if !seen_sources.insert(canonical_source.clone()) {
            continue;
        }
        let advertised = canonical_guardian_urls(info)?;
        // Only count votes from endpoints matching a distinct advertised guardian URL
        // (unless the federation advertises no URLs at all in single-node dev mode).
        if !advertised.is_empty() && !advertised.contains(&canonical_source) {
            continue;
        }
        deduped.push((canonical_source, info, advertised));
    }
    if deduped.is_empty() {
        return Err(EcashError::InvalidToken(
            "no /v1/info responses matched distinct advertised guardian URLs".into(),
        ));
    }

    let eligible_vote_count = |group: &[&SourcedVote<'_>]| -> usize {
        let Some(first) = group.first() else {
            return 0;
        };
        let max_votes = first.1.custody.guardians.len().max(1);
        let mut distinct_voters: BTreeSet<&str> = BTreeSet::new();
        for (src, _, advertised) in group {
            if advertised.is_empty() || advertised.contains(src.as_str()) {
                distinct_voters.insert(src.as_str());
            }
        }
        distinct_voters.len().min(max_votes)
    };

    // 1. Exact full-quorum agreement on all fields including active & retired trees.
    let mut by_full: BTreeMap<Hash32, Vec<&SourcedVote<'_>>> = BTreeMap::new();
    for entry in &deduped {
        by_full
            .entry(federation_info_quorum_digest(entry.1, true))
            .or_default()
            .push(entry);
    }
    if let Some(group) = by_full
        .into_values()
        .find(|g| eligible_vote_count(g) >= g[0].1.custody.threshold as usize)
    {
        let threshold = group[0].1.custody.threshold as usize;
        let disclosure_voters: Vec<&SourcedVote<'_>> = group
            .iter()
            .copied()
            .filter(|(_, info, _)| info.htlc_preimage_disclosure)
            .collect();
        let disclosure_votes = eligible_vote_count(&disclosure_voters);
        let mut chosen = group[0].1.clone();
        chosen.htlc_preimage_disclosure = disclosure_votes >= threshold;
        return Ok(chosen);
    }

    // 2. Mid-tree-rotation fallback: STILL require `>= M` agreement on ALL non-tree
    //    security-critical fields, then select the highest-support tree state.
    let mut by_policy: BTreeMap<Hash32, Vec<&SourcedVote<'_>>> = BTreeMap::new();
    for entry in &deduped {
        by_policy
            .entry(federation_info_quorum_digest(entry.1, false))
            .or_default()
            .push(entry);
    }
    let group = by_policy
        .into_values()
        .find(|g| eligible_vote_count(g) >= g[0].1.custody.threshold as usize)
        .ok_or_else(|| {
            EcashError::InvalidToken(
                "insufficient distinct guardians agreeing on /v1/info policy, guardian IDs, and fee schedule (< threshold M)".into(),
            )
        })?;

    let threshold = group[0].1.custody.threshold as usize;
    let disclosure_voters: Vec<&SourcedVote<'_>> = group
        .iter()
        .copied()
        .filter(|(_, info, _)| info.htlc_preimage_disclosure)
        .collect();
    let disclosure_votes = eligible_vote_count(&disclosure_voters);

    let mut tree_state_counts: BTreeMap<Hash32, (usize, u32, &FederationInfo)> = BTreeMap::new();
    for &(_, info, _) in &group {
        let key = federation_info_quorum_digest(info, true);
        tree_state_counts
            .entry(key)
            .and_modify(|e| e.0 += 1)
            .or_insert((1, info.trees.active_tree_id, info));
    }
    let mut chosen = tree_state_counts
        .into_values()
        .max_by_key(|(count, active_tid, _)| (*count, *active_tid))
        .map(|(_, _, info)| info.clone())
        .ok_or_else(|| {
            EcashError::InvalidToken("no consistent /v1/info response matched quorum policy".into())
        })?;
    chosen.htlc_preimage_disclosure = disclosure_votes >= threshold;
    Ok(chosen)
}

/// Extract a quorum-verified `FederationInfo` requiring `>= M` guardians to agree on ALL
/// security-critical fields (with mid-tree-rotation policy fallback matching upstream
/// `scruple-cash-wallet::fetch_quorum_verified_info`).
#[cfg_attr(not(test), allow(dead_code))]
fn select_quorum_verified_info(
    valid_infos: &[FederationInfo],
) -> Result<FederationInfo, EcashError> {
    if valid_infos.is_empty() {
        return Err(EcashError::InvalidToken(
            "all guardians failed /v1/info quorum query".into(),
        ));
    }
    for info in valid_infos {
        let _ = canonical_guardian_urls(info)?;
    }

    // 1. Exact full-quorum agreement on all fields including active & retired trees.
    let mut by_full: BTreeMap<Hash32, Vec<&FederationInfo>> = BTreeMap::new();
    for info in valid_infos {
        by_full
            .entry(federation_info_quorum_digest(info, true))
            .or_default()
            .push(info);
    }
    if let Some(group) = by_full
        .into_values()
        .find(|g| g.len() >= g[0].custody.threshold as usize)
    {
        let threshold = group[0].custody.threshold as usize;
        let disclosure_votes = group
            .iter()
            .filter(|info| info.htlc_preimage_disclosure)
            .count();
        let mut chosen = group[0].clone();
        chosen.htlc_preimage_disclosure = disclosure_votes >= threshold;
        return Ok(chosen);
    }

    // 2. Mid-tree-rotation fallback: STILL require `>= M` agreement on ALL non-tree
    //    security-critical fields, then select the highest-support tree state.
    let mut by_policy: BTreeMap<Hash32, Vec<&FederationInfo>> = BTreeMap::new();
    for info in valid_infos {
        by_policy
            .entry(federation_info_quorum_digest(info, false))
            .or_default()
            .push(info);
    }
    let group = by_policy
        .into_values()
        .find(|g| g.len() >= g[0].custody.threshold as usize)
        .ok_or_else(|| {
            EcashError::InvalidToken(
                "insufficient distinct guardians agreeing on /v1/info policy, guardian IDs, and fee schedule (< threshold M)".into(),
            )
        })?;

    let threshold = group[0].custody.threshold as usize;
    let disclosure_votes = group
        .iter()
        .filter(|info| info.htlc_preimage_disclosure)
        .count();

    let mut tree_state_counts: BTreeMap<Hash32, (usize, u32, &FederationInfo)> = BTreeMap::new();
    for &info in &group {
        let key = federation_info_quorum_digest(info, true);
        tree_state_counts
            .entry(key)
            .and_modify(|e| e.0 += 1)
            .or_insert((1, info.trees.active_tree_id, info));
    }
    let mut chosen = tree_state_counts
        .into_values()
        .max_by_key(|(count, active_tid, _)| (*count, *active_tid))
        .map(|(_, _, info)| info.clone())
        .ok_or_else(|| {
            EcashError::InvalidToken("no consistent /v1/info response matched quorum policy".into())
        })?;
    chosen.htlc_preimage_disclosure = disclosure_votes >= threshold;
    Ok(chosen)
}

fn read_bounded_http_response<R: Read>(mut reader: R) -> Result<Vec<u8>, EcashError> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        match reader.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > MAX_AUTOJOIN_HTTP_BYTES {
                    return Err(EcashError::InvalidToken(
                        "gateway HTTP response exceeded 2 MiB safety limit".into(),
                    ));
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !buf.is_empty() => break,
            Err(e) => {
                return Err(EcashError::InvalidToken(format!(
                    "gateway HTTP read failed: {e}"
                )))
            }
        }
    }
    Ok(buf)
}

/// Issue a single HTTP/1.1 `GET` directly against `ep.pinned_addrs` (zero second DNS lookup,
/// zero redirect following, bounded response size).
fn pinned_http_get_json<T: DeserializeOwned>(
    ep: &PinnedGatewayEndpoint,
    endpoint_path: &str,
) -> Result<T, EcashError> {
    let mut tcp = None;
    let mut last_err = None;
    for &addr in &ep.pinned_addrs {
        match TcpStream::connect_timeout(&addr, AUTOJOIN_CONNECT_TIMEOUT) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let stream = tcp.ok_or_else(|| {
        EcashError::InvalidToken(format!(
            "failed to connect to gateway '{}': {}",
            ep.normalized_url,
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "no reachable address".into())
        ))
    })?;
    let _ = stream.set_read_timeout(Some(AUTOJOIN_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(AUTOJOIN_IO_TIMEOUT));

    let req_path = format!("{}{}", ep.base_path, endpoint_path);
    let req = format!(
        "GET {req_path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nUser-Agent: scruple-ecash\r\nConnection: close\r\n\r\n",
        ep.host_header
    );

    let raw_resp = if ep.is_https {
        let server_name = ServerName::try_from(ep.host.clone()).map_err(|_| {
            EcashError::InvalidToken(format!(
                "gateway '{}' has an invalid TLS server name",
                ep.normalized_url
            ))
        })?;
        let conn =
            ClientConnection::new(autojoin_tls_client_config(), server_name).map_err(|e| {
                EcashError::InvalidToken(format!(
                    "TLS setup failed for gateway '{}': {e}",
                    ep.normalized_url
                ))
            })?;
        let mut tls = StreamOwned::new(conn, stream);
        tls.write_all(req.as_bytes()).map_err(|e| {
            EcashError::InvalidToken(format!(
                "TLS write failed for gateway '{}': {e}",
                ep.normalized_url
            ))
        })?;
        let _ = tls.flush();
        read_bounded_http_response(&mut tls)?
    } else {
        let mut plain = stream;
        plain.write_all(req.as_bytes()).map_err(|e| {
            EcashError::InvalidToken(format!(
                "HTTP write failed for gateway '{}': {e}",
                ep.normalized_url
            ))
        })?;
        let _ = plain.flush();
        read_bounded_http_response(&mut plain)?
    };

    let Some(hdr_end) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(EcashError::InvalidToken(format!(
            "malformed HTTP response from gateway '{}'",
            ep.normalized_url
        )));
    };
    let hdr_str = std::str::from_utf8(&raw_resp[..hdr_end]).map_err(|_| {
        EcashError::InvalidToken(format!(
            "non-UTF-8 HTTP headers from gateway '{}'",
            ep.normalized_url
        ))
    })?;
    let mut lines = hdr_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            EcashError::InvalidToken(format!(
                "invalid HTTP status line from gateway '{}'",
                ep.normalized_url
            ))
        })?;
    if status_code != 200 {
        return Err(EcashError::InvalidToken(format!(
            "gateway '{}' returned HTTP {status_code} for {endpoint_path} (redirects and errors are rejected)",
            ep.normalized_url
        )));
    }
    let is_chunked = lines.any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let raw_body = &raw_resp[hdr_end + 4..];
    let decoded_body;
    let body = if is_chunked {
        decoded_body = decode_chunked_body(raw_body)?;
        decoded_body.as_slice()
    } else {
        raw_body
    };
    serde_json::from_slice::<T>(body).map_err(|e| {
        EcashError::InvalidToken(format!(
            "failed to decode JSON from gateway '{}' ({endpoint_path}): {e}",
            ep.normalized_url
        ))
    })
}

/// Strictly validate an untrusted token-supplied `gateway_url` (or guardian URL) including live
/// DNS resolution against private/loopback/link-local/ULA/CGNAT ranges so domains resolving to
/// internal targets cannot bypass syntax-only SSRF checks.
#[cfg_attr(not(test), allow(dead_code))]
fn validate_untrusted_token_gateway_url_with_dns(raw: &str) -> Result<String, EcashError> {
    Ok(resolve_pinned_gateway_endpoint(raw, true)?.normalized_url)
}

fn url_matches_mint_host(mint_url: &str, urls: &[String]) -> bool {
    let target_host = extract_host(mint_url);
    if target_host.is_empty() {
        return false;
    }
    let suffix = format!(".{target_host}");
    urls.iter().any(|u| {
        let host = extract_host(u);
        host == target_host || host.ends_with(&suffix)
    })
}

fn is_default_mint_urls(network: Network, urls: &[String]) -> bool {
    let Some(default_url) = network.default_mint_url() else {
        return false;
    };
    url_matches_mint_host(default_url, urls)
}

fn display_name_for_federation(network: Network, urls: &[String], fed_hex: &str) -> String {
    if let Some(known) = network
        .known_mints()
        .iter()
        .find(|m| url_matches_mint_host(m.url, urls))
    {
        return known.name.to_string();
    }
    if let Some(first_url) = urls.first() {
        let host = extract_host(first_url);
        if !host.is_empty() {
            return host;
        }
    }
    fed_hex.chars().take(12).collect()
}

fn mint_quote_to_view(fed_id_hex: String, q: &MintQuote) -> PendingDepositView {
    PendingDepositView {
        fed_id: fed_id_hex,
        quote_id: q.quote_id.clone(),
        address: q.address.clone(),
        amount_grains: q.amount_grains,
        credited_grains: q.credited_grains,
        confirmations: q.confirmations,
        required_confirmations: q.required_confirmations,
        state: q.state,
        expiry_unix: q.expiry_unix,
        monitor_until_unix: q.monitor_until_unix,
        l1_txid: q.l1_txid.map(hex::encode),
        additional_quote_ids: q.additional_quote_ids.clone(),
    }
}

fn melt_quote_to_view(
    fed_id_hex: String,
    request_id: String,
    pending_change_grains: u64,
    q: &MeltQuote,
) -> PendingWithdrawalView {
    PendingWithdrawalView {
        fed_id: fed_id_hex,
        quote_id: q.quote_id.clone(),
        request_id,
        target_address: q.address.clone(),
        amount_grains: q.amount_grains,
        fee_reserve_grains: q.fee_reserve_grains,
        pending_change_grains,
        state: q.state,
        l1_txid: q.l1_txid.map(hex::encode),
        confirmations: q.confirmations,
        required_confirmations: q.required_confirmations,
    }
}

fn sent_token_state_to_outgoing_status(state: SentTokenState) -> OutgoingTokenStatus {
    match state {
        SentTokenState::Unclaimed => OutgoingTokenStatus::Unclaimed,
        SentTokenState::ClaimedByRecipient => OutgoingTokenStatus::Claimed,
        SentTokenState::ReclaimedBySelf => OutgoingTokenStatus::Reclaimed,
    }
}

fn outgoing_status_to_sent_token_state(status: OutgoingTokenStatus) -> SentTokenState {
    match status {
        OutgoingTokenStatus::Unclaimed => SentTokenState::Unclaimed,
        OutgoingTokenStatus::Claimed => SentTokenState::ClaimedByRecipient,
        OutgoingTokenStatus::Reclaimed => SentTokenState::ReclaimedBySelf,
    }
}

fn sent_token_to_outgoing(st: &SentTokenRecord) -> OutgoingTokenRecord {
    OutgoingTokenRecord {
        id: st.id.clone(),
        fed_id: hex::encode(st.fed_id),
        amount_grains: st.amount_grains,
        fee_grains: st.fee_grains,
        memo: st.memo.clone(),
        token: st.token.clone(),
        tree_id: st.tree_id,
        leaf_indices: vec![st.leaf_index],
        nullifiers_hex: vec![hex::encode(st.nullifier)],
        created_unix: st.created_unix,
        status: sent_token_state_to_outgoing_status(st.state),
        send_counter: st.send_counter,
        has_lock_descriptor: st.has_lock_descriptor,
    }
}

/// Transparently migrate pre-upgrade Desktop `outgoing.enc` records into the canonical SDK
/// encrypted outbox (`WalletData::sent_tokens` in `wallet.json`), deduplicating cleanly by
/// `id`, exact `token`, `(fed_id, tree_id, nullifier)`, and `(fed_id, tree_id, leaf_index)`.
///
/// Crash-safe: durably persists `wallet.json` BEFORE removing `outgoing.enc`, so a crash at any
/// point loses zero outgoing tokens and produces zero duplicates on retry.
fn migrate_legacy_outgoing_file(
    dir: &Path,
    wallet: &mut CashWallet,
    passphrase: Option<&str>,
) -> Result<usize, EcashError> {
    let outgoing_path = dir.join(OUTGOING_FILE);
    if !outgoing_path.exists() {
        return Ok(0);
    }
    let legacy_records = load_outgoing(dir, passphrase)?;
    let mut migrated = 0usize;
    let mut changed = false;

    for rec in legacy_records {
        let decoded = TokenV1::decode_string(&rec.token).ok();
        let fed_hash = match parse_hash32(&rec.fed_id) {
            Ok(h) => h,
            Err(err) => match decoded.as_ref() {
                Some(tok) => tok.fed_id,
                None => return Err(err),
            },
        };
        let computed = decoded
            .as_ref()
            .and_then(|tok| compute_token_nullifiers(tok).ok());
        let has_lock_descriptor = decoded
            .as_ref()
            .map(|tok| tok.notes.iter().any(|n| n.lock_desc.is_some()))
            .unwrap_or(rec.has_lock_descriptor);
        let tree_id = if rec.leaf_indices.is_empty() {
            computed
                .as_ref()
                .map(|(tid, _, _)| *tid)
                .unwrap_or(rec.tree_id)
        } else {
            rec.tree_id
        };
        let has_explicit_leaf = !rec.leaf_indices.is_empty()
            || computed
                .as_ref()
                .is_some_and(|(_, leaves, _)| !leaves.is_empty());
        let leaf_index = rec
            .leaf_indices
            .first()
            .copied()
            .or_else(|| computed.as_ref().and_then(|(_, ls, _)| ls.first().copied()))
            .unwrap_or(0);
        let nullifier = rec
            .nullifiers_hex
            .first()
            .and_then(|h| parse_hash32(h).ok())
            .or_else(|| {
                computed
                    .as_ref()
                    .and_then(|(_, _, nfs)| nfs.first().copied())
            })
            .unwrap_or([0u8; 32]);
        let legacy_state = outgoing_status_to_sent_token_state(rec.status);

        // Deduplicate against any existing canonical SDK SentTokenRecord.
        let existing_key = wallet
            .data()
            .sent_tokens
            .iter()
            .find(|(k, st)| {
                k.as_str() == rec.id.as_str()
                    || (!rec.token.is_empty() && st.token == rec.token)
                    || (nullifier != [0u8; 32]
                        && st.fed_id == fed_hash
                        && st.tree_id == tree_id
                        && st.nullifier == nullifier)
                    || (has_explicit_leaf
                        && st.fed_id == fed_hash
                        && st.tree_id == tree_id
                        && st.leaf_index == leaf_index)
            })
            .map(|(k, _)| k.clone());

        if let Some(key) = existing_key {
            if let Some(existing) = wallet.data_mut().sent_tokens.get_mut(&key) {
                if existing.state == SentTokenState::Unclaimed && legacy_state.is_terminal() {
                    existing.state = legacy_state;
                    changed = true;
                }
                if existing.memo.is_empty() && !rec.memo.is_empty() {
                    existing.memo = rec.memo.clone();
                    changed = true;
                }
                if existing.created_unix == 0 && rec.created_unix > 0 {
                    existing.created_unix = rec.created_unix;
                    changed = true;
                }
                if existing.nullifier == [0u8; 32] && nullifier != [0u8; 32] {
                    existing.nullifier = nullifier;
                    changed = true;
                }
            }
            continue;
        }

        let key = if rec.id.trim().is_empty() {
            random_id("out")
        } else {
            rec.id.clone()
        };
        wallet.data_mut().sent_tokens.insert(
            key.clone(),
            SentTokenRecord {
                id: key,
                fed_id: fed_hash,
                tree_id,
                leaf_index,
                amount_grains: rec.amount_grains,
                fee_grains: rec.fee_grains,
                memo: rec.memo.clone(),
                token: rec.token.clone(),
                nullifier,
                created_unix: rec.created_unix,
                state: legacy_state,
                send_counter: rec.send_counter,
                has_lock_descriptor,
            },
        );
        migrated += 1;
        changed = true;
    }

    if changed {
        wallet.save()?;
    }
    if let Err(err) = remove_file_and_sync_parent(&outgoing_path) {
        if err.kind() != std::io::ErrorKind::NotFound {
            return Err(EcashError::Storage(format!(
                "migrated legacy outgoing.enc into wallet.json, but failed to remove old outgoing.enc: {err}"
            )));
        }
    }
    Ok(migrated)
}

/// Synchronous, locked, encrypted SIP-0002 eCash session shared by CLI and GUI.
///
/// Backed by a deterministic per-wallet, per-seed, per-network sidecar directory next to
/// the L1 wallet file, deriving all eCash keys from the L1 wallet's shared 24-word BIP-39
/// recovery phrase.
pub struct EcashSession {
    dir: PathBuf,
    network: Network,
    passphrase: Option<Zeroizing<String>>,
    _lock: EcashDirLock,
    wallet: CashWallet,
    meta: EcashMeta,
    activity: Vec<EcashActivityRecord>,
}

impl std::fmt::Debug for EcashSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EcashSession")
            .field("dir", &self.dir)
            .field("network", &self.network)
            .field("encrypted", &self.passphrase.is_some())
            .field("is_sub_seed", &self.wallet.is_sub_seed())
            .field("subseed_index", &self.wallet.subseed_index())
            .field("federations", &self.wallet.data().federations.len())
            .finish()
    }
}

impl EcashSession {
    /// Open (or initialize from the L1 wallet's shared 24-word BIP-39 mnemonic OR SIP-0003
    /// sub-seed per SIP-0003 §3.3) the eCash store bound to `(wallet_path, l1_wallet, network)`.
    ///
    /// - For primary 24-word mnemonic wallets, initializes the sidecar with
    ///   [`CashWallet::from_mnemonic`] and shares unified 24-word recovery with L1.
    /// - For SIP-0003 sub-seed wallets (`l1_wallet.is_sub_seed()`), initializes the sidecar with
    ///   [`CashWallet::from_sub_seed`] using the derived `xslsubA...` envelope (never storing or
    ///   requiring a 24-word master mnemonic).
    /// - Returns [`EcashError::WalletMissingMnemonic`] for legacy wallets without a stored 24-word phrase.
    /// - Acquires an exclusive advisory `.lock` file in the sidecar directory so CLI and GUI cannot race.
    pub fn open(
        wallet_path: &Path,
        l1_wallet: &L1Wallet,
        network: Network,
        passphrase: Option<&str>,
    ) -> Result<Self, EcashError> {
        enum SeedInitMaterial {
            Mnemonic(Zeroizing<String>),
            SubSeed {
                index: u32,
                token: Zeroizing<String>,
            },
        }

        let (seed_fp, expected_root_seed, seed_init) =
            if let Some(subseed_index) = l1_wallet.subseed_index() {
                let token = l1_wallet.sub_seed_token()?.ok_or_else(|| {
                    EcashError::Storage("corrupt sub-seed wallet: missing sub-seed material".into())
                })?;
                let root_seed = l1_wallet.master_seed_bytes()?.ok_or_else(|| {
                    EcashError::Storage("corrupt sub-seed wallet: missing master_seed_hex".into())
                })?;
                let seed_fp = l1_wallet.ecash_seed_fingerprint_12hex()?.ok_or_else(|| {
                    EcashError::Storage("corrupt sub-seed wallet: missing seed fingerprint".into())
                })?;
                (
                    seed_fp,
                    root_seed,
                    SeedInitMaterial::SubSeed {
                        index: subseed_index,
                        token,
                    },
                )
            } else {
                let seed_fp = l1_wallet
                    .ecash_seed_fingerprint_12hex()?
                    .ok_or(EcashError::WalletMissingMnemonic)?;
                let mnemonic = l1_wallet
                    .recovery_mnemonic()?
                    .ok_or(EcashError::WalletMissingMnemonic)?;
                let root_seed = l1_wallet
                    .master_seed_bytes()?
                    .ok_or(EcashError::WalletMissingMnemonic)?;
                (seed_fp, root_seed, SeedInitMaterial::Mnemonic(mnemonic))
            };

        let dir = ecash_network_dir(wallet_path, &seed_fp, network);
        ensure_private_dir(&dir)?;
        let lock = EcashDirLock::acquire(&dir)?;

        // Recover any crash-interrupted passphrase rekey journals before opening wallet/outgoing.
        if has_pending_wallet_rekey(wallet_path) {
            recover_pending_wallet_rekey(wallet_path)
                .map_err(|e| EcashError::Storage(e.to_string()))?;
        }
        let root_journal = ecash_root_dir(wallet_path, &seed_fp).join(REKEY_JOURNAL_FILE);
        recover_rekey_journal_at(&root_journal).map_err(|e| EcashError::Storage(e.to_string()))?;
        let dir_journal = dir.join(REKEY_JOURNAL_FILE);
        recover_rekey_journal_at(&dir_journal).map_err(|e| EcashError::Storage(e.to_string()))?;

        let core_net = to_core_network(network);
        let norm_pass = normalize_passphrase(passphrase);
        let pass_opt = norm_pass.map(|s| s.to_string());
        let store = WalletStore::new(&dir, pass_opt.clone());
        let mut wallet = if store.exists() {
            let opened = CashWallet::open(&dir, core_net, pass_opt.clone())?;
            match &seed_init {
                SeedInitMaterial::SubSeed { index, .. } => {
                    if !opened.is_sub_seed() || opened.subseed_index() != Some(*index) {
                        return Err(EcashError::Storage(format!(
                            "eCash sidecar at {} does not match SIP-0003 sub-seed slot {} (found is_sub_seed={}, subseed_index={:?})",
                            dir.display(),
                            index,
                            opened.is_sub_seed(),
                            opened.subseed_index()
                        )));
                    }
                }
                SeedInitMaterial::Mnemonic(_) => {
                    if opened.is_sub_seed() {
                        return Err(EcashError::Storage(format!(
                            "eCash sidecar at {} is a SIP-0003 sub-seed wallet (slot {:?}) but L1 wallet is a primary mnemonic wallet",
                            dir.display(),
                            opened.subseed_index()
                        )));
                    }
                }
            }
            let opened_root_seed = opened.data().resolve_root_seed()?;
            if *opened_root_seed != *expected_root_seed {
                return Err(EcashError::Storage(format!(
                    "eCash sidecar at {} root seed does not match L1 wallet seed",
                    dir.display()
                )));
            }
            opened
        } else {
            match &seed_init {
                SeedInitMaterial::SubSeed { token, .. } => CashWallet::from_sub_seed(
                    &dir,
                    core_net,
                    token.as_str(),
                    pass_opt.clone(),
                    Some(DEFAULT_SOFT_BALANCE_CAP_GRAINS),
                )?,
                SeedInitMaterial::Mnemonic(mnemonic) => CashWallet::from_mnemonic(
                    &dir,
                    core_net,
                    mnemonic.as_str(),
                    pass_opt.clone(),
                    Some(DEFAULT_SOFT_BALANCE_CAP_GRAINS),
                )?,
            }
        };

        // Transparently migrate any pre-upgrade Desktop `outgoing.enc` entries into the canonical
        // encrypted SDK outbox (`WalletData::sent_tokens`) with zero data loss and deduplication.
        let _ = migrate_legacy_outgoing_file(&dir, &mut wallet, norm_pass)?;

        let mut meta = load_meta(&dir)?;
        let activity = load_activity(&dir)?;

        // Ensure selected_fed_id points to a currently joined federation (if any).
        let needs_selection_fix = match meta.selected_fed_id.as_deref() {
            Some(sel) => !wallet.data().federations.contains_key(sel),
            None => !wallet.data().federations.is_empty(),
        };
        if needs_selection_fix {
            meta.selected_fed_id = wallet.data().federations.keys().next().cloned();
            save_meta(&dir, &meta)?;
        }

        Ok(Self {
            dir,
            network,
            passphrase: norm_pass.map(|s| Zeroizing::new(s.to_string())),
            _lock: lock,
            wallet,
            meta,
            activity,
        })
    }

    /// Sidecar directory backing this eCash session.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Network this session is bound to (`Mainnet`, `Testnet`, or `Devnet`).
    pub fn network(&self) -> Network {
        self.network
    }

    /// Returns `true` if this eCash session is backed by a SIP-0003 isolated sub-seed instead
    /// of a primary 24-word BIP-39 mnemonic.
    pub fn is_sub_seed(&self) -> bool {
        self.wallet.is_sub_seed()
    }

    /// Returns the SIP-0003 child slot index (`>= 1`) if this eCash session is backed by a
    /// sub-seed, or `None` for primary mnemonic sessions.
    pub fn subseed_index(&self) -> Option<u32> {
        self.wallet.subseed_index()
    }

    /// This wallet's 83-byte SQIsign Round-3 Level 1 public key used for P2PK/HTLC locks.
    pub fn sqisign_pubkey(&self) -> [u8; PK_LEN] {
        self.wallet.sqisign_pubkey()
    }

    /// Return whether a joined federation advertises support for conditional lock descriptor `tag`
    /// (e.g. `LOCK_TAG_P2PK = 0x01`, `LOCK_TAG_HTLC = 0x02`, `LOCK_TAG_HTLC_SHA256 = 0x03`).
    pub fn federation_supports_lock_tag(&self, fed_id: &str, tag: u8) -> Result<bool, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let rec = self
            .wallet
            .data()
            .federations
            .get(&fed_hex)
            .ok_or(EcashError::FederationNotFound(fed_hex))?;
        Ok(rec.info.supports_lock_tag(tag))
    }

    /// Offline zero-network preview of a `scashA...` token (or URI-prefixed variant).
    pub fn decode_token_preview(raw_input: &str) -> Result<TokenPreview, EcashError> {
        decode_token_preview(raw_input)
    }

    /// On networks with a configured default mint (`Mainnet` -> `https://scruple.grownostr.org`,
    /// `Testnet` -> `https://testmint.scruple.money`), if no federations are joined and the user
    /// has not dismissed the default mint, automatically join it with the default soft balance
    /// cap (`100 XSL` = `10_000_000_000` grains).
    pub fn ensure_default_mint(&mut self) -> Result<Option<FederationSummary>, EcashError> {
        let Some(default_url) = self.network.default_mint_url() else {
            return Ok(None);
        };
        if !self.wallet.data().federations.is_empty() || self.meta.default_mint_dismissed {
            return Ok(None);
        }
        let urls = vec![default_url.to_string()];
        let joined = self.join_federation(&urls, Some(DEFAULT_SOFT_BALANCE_CAP_GRAINS), false)?;
        Ok(Some(joined.federation))
    }

    /// Clear the `default_mint_dismissed` flag so `ensure_default_mint` may auto-join again.
    pub fn reset_default_mint_dismissed(&mut self) -> Result<(), EcashError> {
        if self.meta.default_mint_dismissed {
            self.meta.default_mint_dismissed = false;
            save_meta(&self.dir, &self.meta)?;
        }
        Ok(())
    }

    /// Re-encrypt (or remove encryption from) this currently open session in place without
    /// releasing its advisory lock, using a persistent write-ahead staging journal
    /// (`.rekey-journal.json`) so any crash before commit leaves files untouched and any crash
    /// after commit rolls forward atomically on next open.
    ///
    /// Use [`rekey_ecash_passphrase`] or [`rekey_wallet_and_ecash_passphrase`] for closed sessions
    /// or all networks.
    pub fn rekey_in_place(&mut self, new_passphrase: Option<&str>) -> Result<(), EcashError> {
        let norm_new = normalize_passphrase(new_passphrase);
        let new_pass_opt = norm_new.map(|s| s.to_string());
        let core_net = to_core_network(self.network);

        let journal_path = self.dir.join(REKEY_JOURNAL_FILE);
        let _ = recover_rekey_journal_at(&journal_path)
            .map_err(|e| EcashError::Storage(e.to_string()))?;

        let stage_dir = self.dir.join(format!(
            ".rekey-stage.{}.{}",
            std::process::id(),
            random_id("s")
        ));
        let wallet_path = self.dir.join(WALLET_STATE_FILE);
        let outgoing_path = self.dir.join(OUTGOING_FILE);
        let legacy_outgoing = if outgoing_path.exists() {
            Some(load_outgoing(
                &self.dir,
                self.passphrase.as_deref().map(String::as_str),
            )?)
        } else {
            None
        };

        let mut planned_entries = vec![RekeyJournalEntry {
            staged_path: stage_dir.join(WALLET_STATE_FILE),
            target_path: wallet_path.clone(),
            blake3_hex: String::new(),
        }];
        if legacy_outgoing.is_some() {
            planned_entries.push(RekeyJournalEntry {
                staged_path: stage_dir.join(OUTGOING_FILE),
                target_path: outgoing_path.clone(),
                blake3_hex: String::new(),
            });
        }

        // Persist the `Preparing` journal with ALL planned staging dirs & file paths BEFORE
        // creating any staging directory or writing any staged file so a crash at any point
        // leaves zero orphan staging files/directories.
        let mut journal = RekeyJournal {
            version: 1,
            phase: RekeyJournalPhase::Preparing,
            entries: planned_entries,
            staging_dirs: vec![stage_dir.clone()],
        };
        write_rekey_journal(&journal_path, &journal)
            .map_err(|e| EcashError::Storage(e.to_string()))?;

        // Phase 1: Stage & verify all new files before committing.
        let stage_res: Result<Vec<RekeyJournalEntry>, EcashError> = (|| {
            ensure_private_dir(&stage_dir)?;
            let mut entries = Vec::new();
            let staged_store = WalletStore::new(&stage_dir, new_pass_opt.clone());
            staged_store.save(self.wallet.data())?;
            // Verify staged wallet decrypts cleanly with new_passphrase before commit.
            let _verified = CashWallet::open(&stage_dir, core_net, new_pass_opt.clone())?;
            let staged_wallet = stage_dir.join(WALLET_STATE_FILE);
            let wallet_hash =
                blake3_file_hex(&staged_wallet).map_err(|e| EcashError::Storage(e.to_string()))?;
            entries.push(RekeyJournalEntry {
                staged_path: staged_wallet,
                target_path: wallet_path.clone(),
                blake3_hex: wallet_hash,
            });

            if let Some(records) = &legacy_outgoing {
                save_outgoing(&stage_dir, records, norm_new)?;
                let _verified_out = load_outgoing(&stage_dir, norm_new)?;
                let staged_out = stage_dir.join(OUTGOING_FILE);
                let out_hash =
                    blake3_file_hex(&staged_out).map_err(|e| EcashError::Storage(e.to_string()))?;
                entries.push(RekeyJournalEntry {
                    staged_path: staged_out,
                    target_path: outgoing_path.clone(),
                    blake3_hex: out_hash,
                });
            }
            Ok(entries)
        })();

        let entries = match stage_res {
            Ok(entries) => entries,
            Err(err) => {
                let _ = fs::remove_dir_all(&stage_dir);
                let _ = remove_file_and_sync_parent(&journal_path);
                return Err(err);
            }
        };

        // Phase 2: Durable commit point — once written, any crash rolls forward cleanly.
        journal.entries = entries;
        journal.phase = RekeyJournalPhase::Committing;
        if let Err(e) = write_rekey_journal(&journal_path, &journal) {
            let _ = fs::remove_dir_all(&stage_dir);
            let _ = remove_file_and_sync_parent(&journal_path);
            return Err(EcashError::Storage(e.to_string()));
        }

        // Phase 3: Atomically swap staged files into place and remove journal.
        apply_rekey_journal_entries(&journal).map_err(|e| EcashError::Storage(e.to_string()))?;
        let _ = fs::remove_dir(&stage_dir);
        let _ = remove_file_and_sync_parent(&journal_path);

        let reopened = CashWallet::open(&self.dir, core_net, new_pass_opt)?;
        self.wallet = reopened;
        self.passphrase = norm_new.map(|s| Zeroizing::new(s.to_string()));
        Ok(())
    }

    /// Build a complete point-in-time [`EcashSnapshot`] for CLI display and GUI rendering.
    pub fn snapshot(&self) -> EcashSnapshot {
        let data = self.wallet.data();
        let balances: Vec<FederationBalance> = self.wallet.balances();
        let bal_by_fed: HashMap<&str, &FederationBalance> = balances
            .iter()
            .map(|b| (b.federation_id.as_str(), b))
            .collect();

        // Collect interrupted write-ahead sends (both explicit `PendingSendRecord` entries and
        // any orphan `WalletNoteState::PendingSend` notes grouped by `(fed_id, request_id)`).
        let mut pending_sends: Vec<PendingSendView> = Vec::new();
        let mut seen_pending_send_ids: BTreeSet<(String, String)> = BTreeSet::new();
        for rec in data.pending_sends.values() {
            let fed_hex = hex::encode(rec.fed_id);
            seen_pending_send_ids.insert((fed_hex.clone(), rec.request_id.clone()));
            pending_sends.push(PendingSendView {
                request_id: rec.request_id.clone(),
                fed_id: fed_hex,
                amount_grains: rec.recipient_amount,
                change_grains: rec.change_amount,
                fee_grains: rec.fee_grains,
                memo: rec.memo.clone(),
                input_note_count: rec.input_note_ids.len(),
            });
        }
        let mut orphan_pending_sends: BTreeMap<(String, String), (u64, usize)> = BTreeMap::new();
        for note in &data.notes {
            if let WalletNoteState::PendingSend { request_id } = &note.state {
                let key = (hex::encode(note.fed_id), request_id.clone());
                if !seen_pending_send_ids.contains(&key) {
                    let entry = orphan_pending_sends.entry(key).or_insert((0, 0));
                    entry.0 = entry.0.saturating_add(note.amount);
                    entry.1 += 1;
                }
            }
        }
        for ((fed_hex, request_id), (amt, cnt)) in orphan_pending_sends {
            pending_sends.push(PendingSendView {
                request_id,
                fed_id: fed_hex,
                amount_grains: amt,
                change_grains: 0,
                fee_grains: 0,
                memo: String::new(),
                input_note_count: cnt,
            });
        }
        pending_sends.sort_by(|a, b| {
            b.request_id
                .cmp(&a.request_id)
                .then_with(|| a.fed_id.cmp(&b.fed_id))
        });

        let mut total_available: u64 = 0;
        let mut total_pending_send: u64 = 0;
        let mut total_pending_melt: u64 = 0;
        let mut total_pending_change: u64 = 0;
        let mut total_pending_withdrawal: u64 = 0;
        let mut federations = Vec::with_capacity(data.federations.len());

        for (fed_hex, rec) in &data.federations {
            let summary = self.build_federation_summary(
                fed_hex,
                rec,
                bal_by_fed.get(fed_hex.as_str()).copied(),
            );
            total_available = total_available.saturating_add(summary.available_grains);
            total_pending_send = total_pending_send.saturating_add(summary.pending_send_grains);
            total_pending_melt = total_pending_melt.saturating_add(summary.pending_melt_grains);
            total_pending_change =
                total_pending_change.saturating_add(summary.pending_change_grains);
            total_pending_withdrawal =
                total_pending_withdrawal.saturating_add(summary.pending_withdrawal_grains);
            federations.push(summary);
        }

        let mut notes = Vec::with_capacity(data.notes.len());
        for note in &data.notes {
            let fed_hex = hex::encode(note.fed_id);
            let active_tree = data
                .federations
                .get(&fed_hex)
                .map(|r| r.info.trees.active_tree_id)
                .unwrap_or(note.tree_id);
            let (state_str, pending_quote) = match &note.state {
                WalletNoteState::Unspent => ("UNSPENT".to_string(), None),
                WalletNoteState::PendingSend { request_id } => {
                    ("PENDING_SEND".to_string(), Some(request_id.clone()))
                }
                WalletNoteState::PendingMelt { quote_id } => {
                    ("PENDING_MELT".to_string(), Some(quote_id.clone()))
                }
                WalletNoteState::Spent => ("SPENT".to_string(), None),
            };
            notes.push(NoteSummary {
                id: note.id.clone(),
                fed_id: fed_hex,
                tree_id: note.tree_id,
                leaf_index: note.leaf_index,
                amount_grains: note.amount,
                state: state_str,
                pending_melt_quote_id: pending_quote,
                is_bearer: note.lock_hash == BEARER_LOCK_HASH,
                is_retired_tree: note.tree_id != active_tree,
            });
        }
        notes.reverse();

        let mut total_pending_deposit: u64 = 0;
        let mut pending_deposit_entries: Vec<(u64, Option<u32>, PendingDepositView)> = data
            .pending_mint_quotes
            .values()
            .map(|rec| {
                if !matches!(
                    rec.quote.state,
                    MintQuoteState::Issued
                        | MintQuoteState::Expired
                        | MintQuoteState::DoubleSpendDetected
                ) {
                    let pending_amt = if rec.quote.credited_grains > 0 {
                        rec.quote.credited_grains
                    } else {
                        rec.quote.amount_grains
                    };
                    total_pending_deposit = total_pending_deposit.saturating_add(pending_amt);
                }
                (
                    rec.quote.expiry_unix,
                    rec.claim_key_index,
                    mint_quote_to_view(hex::encode(rec.fed_id), &rec.quote),
                )
            })
            .collect();
        pending_deposit_entries.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.quote_id.cmp(&a.2.quote_id))
        });
        let pending_deposits: Vec<PendingDepositView> = pending_deposit_entries
            .into_iter()
            .map(|(_, _, view)| view)
            .collect();

        let mut pending_withdrawals: Vec<PendingWithdrawalView> = data
            .pending_melts
            .values()
            .map(|rec| {
                let change_sum = rec
                    .pending_change_notes
                    .iter()
                    .fold(0u64, |acc, n| acc.saturating_add(n.amount));
                PendingWithdrawalView {
                    fed_id: hex::encode(rec.fed_id),
                    quote_id: rec.quote_id.clone(),
                    request_id: rec.request_id.clone(),
                    target_address: rec.target_address.clone(),
                    amount_grains: rec.amount_grains,
                    fee_reserve_grains: rec.fee_reserve_grains,
                    pending_change_grains: change_sum,
                    state: rec.state,
                    l1_txid: rec.l1_txid.map(hex::encode),
                    confirmations: 0,
                    required_confirmations: data
                        .federations
                        .get(&hex::encode(rec.fed_id))
                        .map(|f| f.info.l1_policy.standard_confirmations)
                        .unwrap_or(1),
                }
            })
            .collect();
        pending_withdrawals.reverse();

        let outgoing_tokens: Vec<OutgoingTokenRecord> = self
            .wallet
            .sent_tokens(None)
            .iter()
            .map(sent_token_to_outgoing)
            .collect();
        let total_unclaimed_sent: u64 = outgoing_tokens
            .iter()
            .filter(|o| o.status == OutgoingTokenStatus::Unclaimed)
            .fold(0u64, |acc, o| acc.saturating_add(o.amount_grains));

        let mut activity = self.activity.clone();
        activity.sort_by(|a, b| {
            b.timestamp_unix
                .cmp(&a.timestamp_unix)
                .then_with(|| b.id.cmp(&a.id))
        });

        EcashSnapshot {
            network: self.network,
            sqisign_pubkey_hex: hex::encode(self.wallet.sqisign_pubkey()),
            default_soft_balance_cap_grains: data.default_soft_balance_cap_grains,
            total_available_grains: total_available,
            total_pending_send_grains: total_pending_send,
            total_unclaimed_sent_grains: total_unclaimed_sent,
            total_pending_change_grains: total_pending_change,
            total_pending_deposit_grains: total_pending_deposit,
            total_pending_withdrawal_grains: total_pending_withdrawal,
            total_pending_melt_grains: total_pending_melt,
            selected_fed_id: self.meta.selected_fed_id.clone(),
            default_mint_dismissed: self.meta.default_mint_dismissed,
            federations,
            notes,
            pending_deposits,
            pending_withdrawals,
            pending_sends,
            outgoing_tokens,
            activity,
        }
    }

    /// Resolve a federation selector query to its canonical 64-char lowercase hex `fed_id`.
    ///
    /// Matching priority:
    /// 1. Empty query -> currently selected federation, or the sole joined federation if only one exists.
    /// 2. Exact 64-hex `fed_id` match (case-insensitive).
    /// 3. Unique `fed_id` prefix match (case-insensitive).
    /// 4. Unique guardian URL, hostname, display name, or guardian name substring match (case-insensitive).
    pub fn resolve_federation_id(&self, query: &str) -> Result<String, EcashError> {
        let trimmed = query.trim();
        let feds = &self.wallet.data().federations;

        if trimmed.is_empty() {
            if let Some(sel) = &self.meta.selected_fed_id {
                if feds.contains_key(sel) {
                    return Ok(sel.clone());
                }
            }
            return match feds.len() {
                0 => Err(EcashError::NoFederationSelected),
                1 => Ok(feds.keys().next().unwrap().clone()),
                _ => Err(EcashError::AmbiguousFederation(
                    "multiple mints joined; select a default mint or specify --mint".into(),
                )),
            };
        }

        let needle = trimmed.to_ascii_lowercase();

        // 1. Exact fed_id match.
        if feds.contains_key(&needle) {
            return Ok(needle);
        }

        // 2. Prefix match on fed_id.
        let prefix_matches: Vec<String> = feds
            .keys()
            .filter(|k| k.starts_with(&needle))
            .cloned()
            .collect();
        if prefix_matches.len() == 1 {
            return Ok(prefix_matches.into_iter().next().unwrap());
        }
        if prefix_matches.len() > 1 {
            return Err(EcashError::AmbiguousFederation(trimmed.to_string()));
        }

        // 3. URL / host / display name / guardian name substring match.
        let needle_host = extract_host(trimmed);
        let sub_matches: Vec<String> = feds
            .iter()
            .filter(|(fed_hex, rec)| {
                let disp = display_name_for_federation(self.network, &rec.guardian_urls, fed_hex)
                    .to_ascii_lowercase();
                if disp.contains(&needle) {
                    return true;
                }
                if rec.guardian_urls.iter().any(|u| {
                    let ul = u.to_ascii_lowercase();
                    ul.contains(&needle)
                        || (!needle_host.is_empty() && extract_host(u).contains(&needle_host))
                }) {
                    return true;
                }
                rec.info
                    .custody
                    .guardians
                    .iter()
                    .any(|g| g.name.to_ascii_lowercase().contains(&needle))
            })
            .map(|(k, _)| k.clone())
            .collect();

        match sub_matches.len() {
            0 => Err(EcashError::FederationNotFound(trimmed.to_string())),
            1 => Ok(sub_matches.into_iter().next().unwrap()),
            _ => Err(EcashError::AmbiguousFederation(trimmed.to_string())),
        }
    }

    /// Convenience wrapper around [`Self::resolve_federation_id`] accepting `Option<&str>`.
    pub fn resolve_optional_federation_id(
        &self,
        query: Option<&str>,
    ) -> Result<String, EcashError> {
        self.resolve_federation_id(query.unwrap_or(""))
    }

    /// Select the active federation for subsequent UI/CLI actions and persist in `meta.json`.
    pub fn select_federation(&mut self, fed_id: &str) -> Result<String, EcashError> {
        let resolved = self.resolve_federation_id(fed_id)?;
        self.meta.selected_fed_id = Some(resolved.clone());
        save_meta(&self.dir, &self.meta)?;
        Ok(resolved)
    }

    /// Join a SIP-0002 federation mint by one or more bootstrap guardian URLs.
    ///
    /// - Optionally configures a custom `soft_cap_grains` (defaults to `100 XSL`).
    /// - Automatically clears `default_mint_dismissed` if joining the network's default mint.
    /// - When `restore` is `true`, immediately runs deterministic BIP-39 balance restoration.
    pub fn join_federation(
        &mut self,
        urls: &[String],
        soft_cap_grains: Option<u64>,
        restore: bool,
    ) -> Result<JoinResult, EcashError> {
        let cleaned: Vec<String> = urls
            .iter()
            .flat_map(|s| s.split(|c: char| c == ',' || c.is_whitespace()))
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if cleaned.is_empty() {
            return Err(EcashError::InvalidArgument(
                "at least one mint guardian URL is required".into(),
            ));
        }
        let validated: Vec<String> = cleaned
            .iter()
            .map(|u| {
                validate_single_gateway_url(u)
                    .map_err(|e| EcashError::InvalidArgument(e.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if matches!(soft_cap_grains, Some(0)) {
            return Err(EcashError::InvalidArgument(
                "soft balance cap must be greater than 0 grains".into(),
            ));
        }

        let rt = runtime()?;
        let info = rt.block_on(self.wallet.join_federation(&validated, soft_cap_grains))?;
        let fed_hex = hex::encode(info.federation_id);

        let is_default = self
            .wallet
            .data()
            .federations
            .get(&fed_hex)
            .map(|r| is_default_mint_urls(self.network, &r.guardian_urls))
            .unwrap_or(false)
            || is_default_mint_urls(self.network, &validated);
        if is_default {
            self.meta.default_mint_dismissed = false;
        }
        self.meta.selected_fed_id = Some(fed_hex.clone());
        save_meta(&self.dir, &self.meta)?;

        let restore_res = if restore {
            Some(self.restore_federation(&fed_hex, DEFAULT_RESTORE_GAP_LIMIT)?)
        } else {
            None
        };

        let federation = self
            .federation_summary(&fed_hex)
            .ok_or_else(|| EcashError::FederationNotFound(fed_hex.clone()))?;
        Ok(JoinResult {
            federation,
            restore: restore_res,
        })
    }

    /// Leave / remove a joined federation with atomic rollback on save failure.
    ///
    /// **Preserves `data.counters`, `data.send_counters`, and `data.mint_claim_counters`**
    /// (monotonic HD derivation counters per `(fed_id, tree_id)`) so re-joining the same mint
    /// later never reuses HD counters. Sets `default_mint_dismissed` if leaving the network's
    /// default mint.
    pub fn leave_federation(&mut self, fed_id: &str) -> Result<LeaveSummary, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        let fed_prefix = format!("{fed_hex}:");

        let is_default = self
            .wallet
            .data()
            .federations
            .get(&fed_hex)
            .map(|r| is_default_mint_urls(self.network, &r.guardian_urls))
            .unwrap_or(false);
        let removed_available_grains = self.wallet.balance_for_federation(&fed_hash);

        let backup = self.wallet.data().clone();
        let data = self.wallet.data_mut();

        let removed_fed = data.federations.remove(&fed_hex).is_some();

        let notes_before = data.notes.len();
        data.notes.retain(|n| n.fed_id != fed_hash);
        let removed_notes = notes_before - data.notes.len();

        let mint_quotes_before = data.pending_mint_quotes.len();
        data.pending_mint_quotes.retain(|_, r| r.fed_id != fed_hash);
        let removed_pending_deposits = mint_quotes_before - data.pending_mint_quotes.len();

        data.recent_issued_mint_quotes
            .retain(|_, r| r.fed_id != fed_hash);

        let sends_before = data.pending_sends.len();
        data.pending_sends.retain(|_, r| r.fed_id != fed_hash);
        let removed_pending_sends = sends_before - data.pending_sends.len();

        let melts_before = data.pending_melts.len();
        data.pending_melts.retain(|_, r| r.fed_id != fed_hash);
        let removed_pending_withdrawals = melts_before - data.pending_melts.len();

        let receives_before = data.pending_receives.len();
        data.pending_receives
            .retain(|k, _| !k.to_ascii_lowercase().starts_with(&fed_prefix));
        let removed_receives = receives_before - data.pending_receives.len();

        let sent_tokens_before = data.sent_tokens.len();
        data.sent_tokens.retain(|_, r| r.fed_id != fed_hash);
        let removed_outgoing_tokens = sent_tokens_before - data.sent_tokens.len();

        // Intentionally preserve `data.counters`, `data.send_counters`, and
        // `data.mint_claim_counters` so re-joining never reuses HD counters.

        if !removed_fed
            && removed_notes == 0
            && removed_pending_deposits == 0
            && removed_pending_sends == 0
            && removed_pending_withdrawals == 0
            && removed_receives == 0
            && removed_outgoing_tokens == 0
        {
            return Err(EcashError::FederationNotFound(fed_hex));
        }

        if let Err(e) = self.wallet.save() {
            *self.wallet.data_mut() = backup;
            return Err(e.into());
        }

        if is_default {
            self.meta.default_mint_dismissed = true;
        }
        if self.meta.selected_fed_id.as_deref() == Some(fed_hex.as_str()) {
            self.meta.selected_fed_id = self.wallet.data().federations.keys().next().cloned();
        }
        save_meta(&self.dir, &self.meta)?;

        Ok(LeaveSummary {
            fed_id: fed_hex,
            removed_available_grains,
            removed_notes,
            removed_pending_deposits,
            removed_pending_withdrawals,
            removed_pending_sends,
            removed_outgoing_tokens,
            dismissed_default_mint: is_default,
        })
    }

    /// Update the per-federation soft balance cap (pocket-change discipline limit).
    pub fn set_soft_balance_cap(
        &mut self,
        fed_id: &str,
        cap_grains: u64,
    ) -> Result<(), EcashError> {
        if cap_grains == 0 {
            return Err(EcashError::InvalidArgument(
                "soft balance cap must be positive".into(),
            ));
        }
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        self.wallet.set_soft_balance_cap(&fed_hash, cap_grains)?;
        Ok(())
    }

    /// Sync a federation: refresh info/quorum epoch, reconcile note states, poll non-terminal
    /// deposits & withdrawals (recording newly confirmed withdrawals in `activity.json`),
    /// and check whether any unclaimed outgoing tokens have been claimed by their recipients.
    pub fn sync_federation(&mut self, fed_id: &str) -> Result<SyncSummary, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        let rt = runtime()?;

        rt.block_on(self.wallet.sync_federation(&fed_hash))?;
        let updated_notes = rt.block_on(self.wallet.sync_note_states(&fed_hash))?;

        // Poll non-terminal mint quotes for this federation.
        let mint_quote_ids: Vec<String> = self
            .wallet
            .data()
            .pending_mint_quotes
            .values()
            .filter(|r| {
                r.fed_id == fed_hash
                    && !matches!(
                        r.quote.state,
                        MintQuoteState::Issued | MintQuoteState::DoubleSpendDetected
                    )
            })
            .map(|r| r.quote.quote_id.clone())
            .collect();
        let mut polled_deposits = 0usize;
        for qid in mint_quote_ids {
            if rt
                .block_on(self.wallet.poll_mint_quote(&fed_hash, &qid))
                .is_ok()
            {
                polled_deposits += 1;
            }
        }

        // Poll non-terminal melts for this federation.
        let melt_quote_ids: Vec<String> = self
            .wallet
            .data()
            .pending_melts
            .values()
            .filter(|r| {
                r.fed_id == fed_hash
                    && !matches!(
                        r.state,
                        MeltState::Confirmed | MeltState::Refunded | MeltState::Expired
                    )
            })
            .map(|r| r.quote_id.clone())
            .collect();
        let mut polled_withdrawals = 0usize;
        let mut newly_confirmed_withdrawals = 0usize;
        for qid in melt_quote_ids {
            if let Ok(quote) = rt.block_on(self.wallet.poll_melt(&fed_hash, &qid)) {
                polled_withdrawals += 1;
                if quote.state == MeltState::Confirmed
                    && self.record_withdraw_activity_if_new(&fed_hex, &quote)?
                {
                    newly_confirmed_withdrawals += 1;
                }
            }
        }

        // Quorum-check whether any Unclaimed outgoing sent tokens on this federation were claimed.
        // Best-effort: a transient `/v1/checkstate` failure must NOT abort the entire federation
        // sync or discard already-updated note/deposit/withdrawal state.
        let mut warnings = Vec::new();
        let outgoing_claimed_count =
            match rt.block_on(self.wallet.sync_sent_token_states(&fed_hash)) {
                Ok(count) => count,
                Err(err) => {
                    warnings.push(format!("outgoing sent-token status check failed: {err}"));
                    0
                }
            };

        Ok(SyncSummary {
            fed_id: fed_hex,
            updated_notes,
            polled_deposits,
            polled_withdrawals,
            outgoing_claimed_count,
            newly_confirmed_withdrawals,
            warnings,
        })
    }

    /// Returns `true` if any write-ahead pending operations or monitored deposit quotes exist that
    /// require [`Self::recover_pending`] to inspect (`pending_sends`, `pending_receives`,
    /// non-terminal `pending_melts`, `pending_mint_quotes`, or unexpired
    /// `recent_issued_mint_quotes`).
    pub fn has_pending_recovery_work(&self) -> bool {
        let data = self.wallet.data();
        if !data.pending_sends.is_empty()
            || data
                .pending_receives
                .values()
                .any(|r| !r.token_str.is_empty())
        {
            return true;
        }
        if data.pending_melts.values().any(|m| {
            !matches!(
                m.state,
                MeltState::Confirmed | MeltState::Refunded | MeltState::Expired
            )
        }) {
            return true;
        }
        if !data.pending_mint_quotes.is_empty() {
            return true;
        }
        let now = now_unix();
        data.recent_issued_mint_quotes
            .values()
            .any(|r| r.monitor_until_unix == 0 || r.monitor_until_unix > now)
    }

    /// Quorum-check all `Unclaimed` outgoing sent tokens on a single federation via the SDK's
    /// `sync_sent_token_states()`, returning the number of sent tokens whose status changed.
    pub fn sync_sent_token_states(&mut self, fed_id: &str) -> Result<usize, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        let rt = runtime()?;
        Ok(rt.block_on(self.wallet.sync_sent_token_states(&fed_hash))?)
    }

    /// Quorum-check `Unclaimed` outgoing sent tokens across all joined federations (best-effort),
    /// returning `(total_changed, per_fed_errors)`.
    pub fn sync_all_sent_token_states(&mut self) -> (usize, Vec<(String, String)>) {
        let fed_ids: Vec<String> = self.wallet.data().federations.keys().cloned().collect();
        let mut total_changed = 0usize;
        let mut errors = Vec::new();
        for fed_hex in fed_ids {
            match self.sync_sent_token_states(&fed_hex) {
                Ok(n) => total_changed += n,
                Err(e) => errors.push((fed_hex, e.to_string())),
            }
        }
        (total_changed, errors)
    }

    /// Return outgoing sent token records from the canonical encrypted SDK outbox (optionally
    /// filtered to one federation), sorted newest-first.
    pub fn sent_tokens(
        &self,
        fed_id: Option<&str>,
    ) -> Result<Vec<OutgoingTokenRecord>, EcashError> {
        let filter_hash = match fed_id {
            Some(q) => Some(parse_hash32(&self.resolve_federation_id(q)?)?),
            None => None,
        };
        Ok(self
            .wallet
            .sent_tokens(filter_hash.as_ref())
            .iter()
            .map(sent_token_to_outgoing)
            .collect())
    }

    /// Sync all joined federations, returning summaries for each (fails fast on error).
    pub fn sync_all(&mut self) -> Result<Vec<SyncSummary>, EcashError> {
        let fed_ids: Vec<String> = self.wallet.data().federations.keys().cloned().collect();
        let mut results = Vec::with_capacity(fed_ids.len());
        for fed_hex in fed_ids {
            results.push(self.sync_federation(&fed_hex)?);
        }
        Ok(results)
    }

    /// Sync all joined federations best-effort, returning `(succeeded, errors)` so one offline
    /// mint never blocks syncing other online mints in the GUI.
    pub fn sync_all_lenient(&mut self) -> (Vec<SyncSummary>, Vec<(String, String)>) {
        let fed_ids: Vec<String> = self.wallet.data().federations.keys().cloned().collect();
        let mut succeeded = Vec::new();
        let mut errors = Vec::new();
        for fed_hex in fed_ids {
            match self.sync_federation(&fed_hex) {
                Ok(s) => succeeded.push(s),
                Err(e) => errors.push((fed_hex, e.to_string())),
            }
        }
        (succeeded, errors)
    }

    /// Request a new L1 -> eCash deposit quote on `fed_id` for `amount_grains`.
    pub fn mint_quote(
        &mut self,
        fed_id: &str,
        amount_grains: u64,
    ) -> Result<PendingDepositView, EcashError> {
        if amount_grains < DUST_FLOOR {
            return Err(EcashError::InvalidArgument(format!(
                "deposit amount {amount_grains} grains is below dust floor ({DUST_FLOOR} grains)"
            )));
        }
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;

        if let Some(rec) = self.wallet.data().federations.get(&fed_hex) {
            let min_m = rec.info.limits.min_mint_grains;
            let max_m = rec.info.limits.max_mint_grains;
            if amount_grains < min_m {
                return Err(EcashError::InvalidArgument(format!(
                    "deposit amount {amount_grains} grains is below mint minimum ({min_m} grains)"
                )));
            }
            if max_m > 0 && amount_grains > max_m {
                return Err(EcashError::InvalidArgument(format!(
                    "deposit amount {amount_grains} grains exceeds mint maximum ({max_m} grains)"
                )));
            }
        }

        let rt = runtime()?;
        let quote = rt.block_on(self.wallet.mint_quote(&fed_hash, amount_grains))?;
        Ok(mint_quote_to_view(fed_hex, &quote))
    }

    /// Poll an existing L1 -> eCash deposit quote for confirmation/payment progress.
    pub fn poll_mint_quote(
        &mut self,
        fed_id: &str,
        quote_id: &str,
    ) -> Result<PendingDepositView, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        let rt = runtime()?;
        let quote = rt.block_on(self.wallet.poll_mint_quote(&fed_hash, quote_id.trim()))?;
        Ok(mint_quote_to_view(fed_hex, &quote))
    }

    /// Claim a `PAID` deposit quote into a shielded eCash note and record a `Deposit` activity entry.
    pub fn mint_claim(&mut self, fed_id: &str, quote_id: &str) -> Result<ClaimResult, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        let qid = quote_id.trim();

        let l1_txid_before = self
            .wallet
            .data()
            .pending_mint_quotes
            .get(qid)
            .and_then(|r| r.quote.l1_txid)
            .map(hex::encode);

        let rt = runtime()?;
        let (note, _resp) = rt.block_on(self.wallet.mint(&fed_hash, qid))?;

        let l1_txid = self
            .wallet
            .data()
            .pending_mint_quotes
            .get(qid)
            .and_then(|r| r.quote.l1_txid)
            .map(hex::encode)
            .or(l1_txid_before);

        self.append_activity_dedup_quote(EcashActivityRecord {
            id: random_id("act"),
            kind: EcashActivityKind::Deposit,
            fed_id: hex::encode(note.fed_id),
            amount_grains: note.amount,
            fee_grains: 0,
            memo: None,
            l1_txid,
            quote_id: Some(qid.to_string()),
            sent_id: None,
            timestamp_unix: now_unix(),
        })?;

        Ok(ClaimResult {
            fed_id: hex::encode(note.fed_id),
            quote_id: qid.to_string(),
            amount_grains: note.amount,
            tree_id: note.tree_id,
            leaf_index: note.leaf_index,
        })
    }

    /// Maximum amount (in grains) sendable in a single swap right now (accounting for swap fee
    /// and the 4-input single-tree limit). See [`Self::max_sendable_quote`] for consolidation info.
    pub fn max_sendable_grains(&self, fed_id: &str) -> u64 {
        self.max_sendable_quote(fed_id)
            .map(|q| q.max_grains)
            .unwrap_or(0)
    }

    /// Maximum amount (in grains) withdrawable to L1 in a single melt right now (accounting for
    /// speed-dependent fee reserve, dust floor, mint limits, and the 4-input single-tree limit).
    pub fn max_withdrawable_grains(&self, fed_id: &str, speed: MeltSpeed) -> u64 {
        self.max_withdrawable_quote(fed_id, speed)
            .map(|q| q.max_grains)
            .unwrap_or(0)
    }

    /// Detailed sendable-balance breakdown including whether note consolidation is needed to
    /// sweep the full federation balance.
    pub fn max_sendable_quote(&self, fed_id: &str) -> Result<MaxAmountQuote, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        let rec = self
            .wallet
            .data()
            .federations
            .get(&fed_hex)
            .ok_or_else(|| EcashError::FederationNotFound(fed_hex.clone()))?;

        let swap_fee = rec.info.fees.swap_fee_grains;
        let active_tree_id = rec.info.trees.active_tree_id;
        let (max_single_in, total_in, consolidation_swaps, consolidation_fees) =
            self.compute_input_capacity(&fed_hash, active_tree_id, swap_fee);

        let max_grains = max_single_in.saturating_sub(swap_fee);
        let post_consolidate_in = total_in.saturating_sub(consolidation_fees);
        let max_after_consolidation_grains =
            post_consolidate_in.saturating_sub(swap_fee).max(max_grains);

        Ok(MaxAmountQuote {
            max_grains,
            fee_grains: swap_fee,
            needs_consolidation: total_in > max_single_in,
            max_after_consolidation_grains,
            estimated_consolidation_swaps: consolidation_swaps,
        })
    }

    /// Detailed withdrawable-balance breakdown including speed-dependent fee reserve, dust floor,
    /// melt cap, and whether note consolidation is needed.
    pub fn max_withdrawable_quote(
        &self,
        fed_id: &str,
        speed: MeltSpeed,
    ) -> Result<MaxAmountQuote, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        let rec = self
            .wallet
            .data()
            .federations
            .get(&fed_hex)
            .ok_or_else(|| EcashError::FederationNotFound(fed_hex.clone()))?;

        let swap_fee = rec.info.fees.swap_fee_grains;
        let fee_reserve = match speed {
            MeltSpeed::Batched => rec.info.fees.min_melt_fee_reserve_grains,
            MeltSpeed::Immediate => rec.info.fees.min_melt_fee_reserve_grains.saturating_mul(2),
        };
        let min_melt = rec.info.limits.min_melt_grains.max(DUST_FLOOR);
        let max_melt = if rec.info.limits.max_melt_grains > 0 {
            rec.info.limits.max_melt_grains
        } else {
            u64::MAX
        };
        let active_tree_id = rec.info.trees.active_tree_id;
        let (max_single_in, total_in, consolidation_swaps, consolidation_fees) =
            self.compute_input_capacity(&fed_hash, active_tree_id, swap_fee);

        let calc = |avail: u64| -> u64 {
            let net = avail.saturating_sub(fee_reserve).min(max_melt);
            if net >= min_melt {
                net
            } else {
                0
            }
        };

        let max_grains = calc(max_single_in);
        let post_consolidate_in = total_in.saturating_sub(consolidation_fees);
        let max_after_consolidation_grains = calc(post_consolidate_in).max(max_grains);

        Ok(MaxAmountQuote {
            max_grains,
            fee_grains: fee_reserve,
            needs_consolidation: total_in > max_single_in
                && max_after_consolidation_grains > max_grains,
            max_after_consolidation_grains,
            estimated_consolidation_swaps: consolidation_swaps,
        })
    }

    /// Consolidate fragmented notes (migrating retired trees first, then merging batches of up
    /// to 4 active-tree notes into 1) so larger sends and withdrawals succeed cleanly.
    /// Returns the number of consolidation/migration rounds executed.
    pub fn consolidate_notes(&mut self, fed_id: &str) -> Result<usize, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        self.consolidate_until(&fed_hex, &fed_hash, None)
    }

    /// Send an exact `amount_grains` bearer token (`scashA...`) on `fed_id`.
    ///
    /// - Automatically consolidates fragmented notes if >4 inputs would prevent coin selection.
    /// - Uses deterministic `scruple-ecash-send-secret-v1` + encrypted recovery hint and atomically
    ///   persists a `SentTokenRecord` in the canonical encrypted SDK outbox (`wallet.json`) so the
    ///   user can inspect, re-share, check claim status, 1-click reclaim, or recover from BIP-39 seed.
    /// - Records a `Sent` entry in `activity.json`.
    pub fn send(
        &mut self,
        fed_id: &str,
        amount_grains: u64,
        memo: Option<&str>,
    ) -> Result<SendTokenResult, EcashError> {
        if amount_grains == 0 {
            return Err(EcashError::InvalidArgument(
                "send amount must be at least 1 grain".into(),
            ));
        }
        let memo_str = memo.unwrap_or("").trim();
        if memo_str.len() > MAX_MEMO_LEN {
            return Err(EcashError::InvalidArgument(format!(
                "memo length {} bytes exceeds maximum {MAX_MEMO_LEN} bytes",
                memo_str.len()
            )));
        }

        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;

        let swap_fee = self
            .wallet
            .data()
            .federations
            .get(&fed_hex)
            .map(|r| r.info.fees.swap_fee_grains)
            .ok_or_else(|| EcashError::FederationNotFound(fed_hex.clone()))?;
        let needed = amount_grains
            .checked_add(swap_fee)
            .ok_or_else(|| EcashError::InvalidArgument("send amount overflow".into()))?;

        let mut consolidated_swaps = 0usize;
        if !self.can_select_in_single_tree(&fed_hash, needed) {
            let quote = self.max_sendable_quote(&fed_hex)?;
            if quote.max_after_consolidation_grains < amount_grains {
                return Err(EcashError::InsufficientBalance {
                    needed,
                    available: self.wallet.balance_for_federation(&fed_hash),
                });
            }
            consolidated_swaps = self.consolidate_until(&fed_hex, &fed_hash, Some(needed))?;
        }

        let rt = runtime()?;
        let send_res = rt.block_on(self.wallet.send(&fed_hash, amount_grains, memo_str))?;
        self.finalize_send_result(fed_hex, memo_str, consolidated_swaps, send_res)
    }

    /// Create a post-quantum BLAKE3 HTLC-locked note (`0x02`) on `fed_id`.
    ///
    /// - Automatically consolidates fragmented notes if >4 inputs would prevent coin selection.
    /// - Persists the outgoing locked token in the encrypted SDK outbox (`has_lock_descriptor = true`)
    ///   and records a `Sent` entry in `activity.json`.
    pub fn htlc_create_note(
        &mut self,
        fed_id: &str,
        amount_grains: u64,
        htlc_digest: Hash32,
        receiver_pk: [u8; PK_LEN],
        locktime_offset_secs: u64,
        memo: Option<&str>,
    ) -> Result<(SendTokenResult, HtlcLock), EcashError> {
        let memo_str = memo.unwrap_or("").trim();
        let (fed_hex, fed_hash, consolidated_swaps) = self.prepare_htlc_send(
            fed_id,
            amount_grains,
            locktime_offset_secs,
            memo_str,
            LOCK_TAG_HTLC,
        )?;
        let rt = runtime()?;
        let (send_res, lock) = rt.block_on(self.wallet.htlc_create_note(
            &fed_hash,
            amount_grains,
            htlc_digest,
            receiver_pk,
            locktime_offset_secs,
            memo_str,
        ))?;
        let res = self.finalize_send_result(fed_hex, memo_str, consolidated_swaps, send_res)?;
        Ok((res, lock))
    }

    /// Create a Lightning-compatible SHA-256 HTLC-locked note (`0x03`) on `fed_id`.
    ///
    /// - Verifies the federation's quorum `/v1/info` advertises `LOCK_TAG_HTLC_SHA256` (`0x03`)
    ///   before consolidating notes or locking funds.
    /// - Automatically consolidates fragmented notes if >4 inputs would prevent coin selection.
    /// - Persists the outgoing locked token in the encrypted SDK outbox (`has_lock_descriptor = true`)
    ///   and records a `Sent` entry in `activity.json`.
    pub fn htlc_create_sha256_note(
        &mut self,
        fed_id: &str,
        amount_grains: u64,
        payment_hash: Hash32,
        receiver_pk: [u8; PK_LEN],
        locktime_offset_secs: u64,
        memo: Option<&str>,
    ) -> Result<(SendTokenResult, HtlcSha256Lock), EcashError> {
        let memo_str = memo.unwrap_or("").trim();
        let (fed_hex, fed_hash, consolidated_swaps) = self.prepare_htlc_send(
            fed_id,
            amount_grains,
            locktime_offset_secs,
            memo_str,
            LOCK_TAG_HTLC_SHA256,
        )?;
        let rt = runtime()?;
        let (send_res, lock) = rt.block_on(self.wallet.htlc_create_sha256_note(
            &fed_hash,
            amount_grains,
            payment_hash,
            receiver_pk,
            locktime_offset_secs,
            memo_str,
        ))?;
        let res = self.finalize_send_result(fed_hex, memo_str, consolidated_swaps, send_res)?;
        Ok((res, lock))
    }

    fn prepare_htlc_send(
        &mut self,
        fed_id: &str,
        amount_grains: u64,
        locktime_offset_secs: u64,
        memo_str: &str,
        required_lock_tag: u8,
    ) -> Result<(String, Hash32, usize), EcashError> {
        if amount_grains == 0 {
            return Err(EcashError::InvalidArgument(
                "send amount must be at least 1 grain".into(),
            ));
        }
        if locktime_offset_secs == 0 {
            return Err(EcashError::InvalidArgument(
                "HTLC locktime_offset_secs must be > 0 to prevent permanent lockup".into(),
            ));
        }
        if memo_str.len() > MAX_MEMO_LEN {
            return Err(EcashError::InvalidArgument(format!(
                "memo length {} bytes exceeds maximum {MAX_MEMO_LEN} bytes",
                memo_str.len()
            )));
        }

        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;

        let swap_fee = self
            .wallet
            .data()
            .federations
            .get(&fed_hex)
            .map(|r| r.info.fees.swap_fee_grains)
            .ok_or_else(|| EcashError::FederationNotFound(fed_hex.clone()))?;
        let needed = amount_grains
            .checked_add(swap_fee)
            .ok_or_else(|| EcashError::InvalidArgument("send amount overflow".into()))?;

        let mut consolidated_swaps = 0usize;
        if !self.can_select_in_single_tree(&fed_hash, needed) {
            // Check fresh federation capability BEFORE spending swap fees on consolidation.
            let rt = runtime()?;
            let info = rt.block_on(self.wallet.sync_federation(&fed_hash))?;
            if !info.supports_lock_tag(required_lock_tag) {
                return Err(EcashError::Wallet(format!(
                    "HTLC error: federation {fed_hex} does not advertise support for lock tag 0x{required_lock_tag:02x} (supported: {:?}); refusing to lock funds",
                    info.effective_supported_lock_tags()
                )));
            }
            let quote = self.max_sendable_quote(&fed_hex)?;
            if quote.max_after_consolidation_grains < amount_grains {
                return Err(EcashError::InsufficientBalance {
                    needed,
                    available: self.wallet.balance_for_federation(&fed_hash),
                });
            }
            consolidated_swaps = self.consolidate_until(&fed_hex, &fed_hash, Some(needed))?;
        }

        Ok((fed_hex, fed_hash, consolidated_swaps))
    }

    fn finalize_send_result(
        &mut self,
        fed_hex: String,
        memo_str: &str,
        consolidated_swaps: usize,
        send_res: scruple_cash_wallet::SendResult,
    ) -> Result<SendTokenResult, EcashError> {
        let outgoing_id = send_res.sent_id;
        let created_unix = self
            .wallet
            .data()
            .sent_tokens
            .get(&outgoing_id)
            .map(|s| s.created_unix)
            .filter(|&ts| ts > 0)
            .unwrap_or_else(now_unix);

        self.append_activity_dedup_sent(EcashActivityRecord {
            id: random_id("act"),
            kind: EcashActivityKind::Sent,
            fed_id: fed_hex.clone(),
            amount_grains: send_res.amount_grains,
            fee_grains: send_res.fee_grains,
            memo: if memo_str.is_empty() {
                None
            } else {
                Some(memo_str.to_string())
            },
            l1_txid: None,
            quote_id: None,
            sent_id: Some(outgoing_id.clone()),
            timestamp_unix: created_unix,
        })?;

        Ok(SendTokenResult {
            outgoing_id,
            fed_id: fed_hex,
            token: send_res.token,
            amount_grains: send_res.amount_grains,
            fee_grains: send_res.fee_grains,
            change_grains: send_res.change_grains,
            memo: memo_str.to_string(),
            consolidated_swaps,
        })
    }

    fn rollback_wallet_and_meta(
        &mut self,
        wallet_backup: WalletData,
        meta_backup: EcashMeta,
    ) -> Vec<String> {
        let mut rollback_errs = Vec::new();
        *self.wallet.data_mut() = wallet_backup;
        if let Err(err) = self.wallet.save() {
            rollback_errs.push(format!("wallet state save: {err}"));
        }
        self.meta = meta_backup;
        if let Err(err) = save_meta(&self.dir, &self.meta) {
            rollback_errs.push(format!("meta.json save: {err}"));
        }
        rollback_errs
    }

    fn auto_join_token_gateway(
        &mut self,
        gateway_url: &str,
        expected_fed_id: &str,
        expected_fed_hash: Hash32,
        enforce_public_guardian_urls: bool,
    ) -> Result<(), EcashError> {
        self.auto_join_token_gateway_inner(
            gateway_url,
            expected_fed_id,
            expected_fed_hash,
            enforce_public_guardian_urls,
            enforce_public_guardian_urls,
        )
    }

    /// Single-pass, pinned-IP federation auto-join:
    /// - Resolves DNS ONCE per endpoint, validates every resolved IP against private/loopback/
    ///   link-local/CGNAT/ULA ranges, and connects TCP/TLS directly to the pinned `SocketAddr`
    ///   (eliminating DNS rebinding and HTTP redirects).
    /// - Validates and pins ALL advertised guardian URLs from `/v1/info` BEFORE sending a single
    ///   outbound request to any guardian (eliminating both `N > 1` pre-validation SSRF and
    ///   probe-vs-join TOCTOU bait-and-switch).
    fn auto_join_token_gateway_inner(
        &mut self,
        gateway_url: &str,
        expected_fed_id: &str,
        expected_fed_hash: Hash32,
        enforce_public_bootstrap: bool,
        enforce_public_guardian_urls: bool,
    ) -> Result<(), EcashError> {
        let mut bootstrap_ep =
            resolve_pinned_gateway_endpoint(gateway_url, enforce_public_bootstrap)?;
        let mut info: FederationInfo = pinned_http_get_json(&bootstrap_ep, "/v1/info")?;
        validate_single_autojoin_info(
            &info,
            self.network,
            expected_fed_id,
            expected_fed_hash,
            gateway_url,
        )?;

        // Validate, resolve (under bounded DNS timeout & total deadline), and deduplicate ALL
        // advertised guardian URLs BEFORE making any guardian request (prevents N>1 SSRF,
        // unbounded DNS hangs, path-alias quorum inflation, and DNS-alias quorum inflation).
        if info.custody.guardians.len() > MAX_AUTOJOIN_GUARDIAN_URLS {
            return Err(EcashError::InvalidToken(format!(
                "gateway advertised {} guardians exceeding safety cap {MAX_AUTOJOIN_GUARDIAN_URLS}",
                info.custody.guardians.len()
            )));
        }
        let max_guardians = info.custody.guardians_total as usize;
        let threshold = (info.custody.threshold as usize).max(1);
        let resolve_deadline = Instant::now() + AUTOJOIN_TOTAL_RESOLVE_DEADLINE;
        let mut raw_advertised_eps: Vec<PinnedGatewayEndpoint> = Vec::new();
        for guardian in &info.custody.guardians {
            let trimmed = guardian.url.trim();
            if trimmed.is_empty() {
                continue;
            }
            let remaining = resolve_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(EcashError::InvalidToken(
                    "auto-join guardian DNS resolution exceeded total deadline".into(),
                ));
            }
            let per_lookup = remaining.min(AUTOJOIN_DNS_TIMEOUT);
            let ep = resolve_pinned_gateway_endpoint_with_timeout(
                trimmed,
                enforce_public_guardian_urls,
                per_lookup,
            )?;
            raw_advertised_eps.push(ep);
        }
        let advertised_eps = deduplicate_pinned_endpoints(raw_advertised_eps);

        let guardian_endpoints: Vec<PinnedGatewayEndpoint> = if max_guardians == 1 {
            if enforce_public_guardian_urls && !enforce_public_bootstrap {
                let remaining = resolve_deadline.saturating_duration_since(Instant::now());
                bootstrap_ep = resolve_pinned_gateway_endpoint_with_timeout(
                    &bootstrap_ep.normalized_url,
                    true,
                    remaining.min(AUTOJOIN_DNS_TIMEOUT),
                )?;
            }
            vec![bootstrap_ep]
        } else if advertised_eps.len() == max_guardians && max_guardians > 1 {
            advertised_eps
        } else {
            if enforce_public_guardian_urls && !enforce_public_bootstrap {
                let remaining = resolve_deadline.saturating_duration_since(Instant::now());
                bootstrap_ep = resolve_pinned_gateway_endpoint_with_timeout(
                    &bootstrap_ep.normalized_url,
                    true,
                    remaining.min(AUTOJOIN_DNS_TIMEOUT),
                )?;
            }
            let mut candidates = Vec::with_capacity(advertised_eps.len() + 1);
            candidates.push(bootstrap_ep);
            candidates.extend(advertised_eps);
            let combined = deduplicate_pinned_endpoints(candidates);
            if combined.len() > max_guardians && max_guardians > 0 {
                return Err(EcashError::InvalidToken(format!(
                    "resolved {} distinct guardian endpoints > guardians_total {max_guardians}",
                    combined.len()
                )));
            }
            if max_guardians > 1 && combined.len() < threshold {
                return Err(EcashError::InvalidToken(format!(
                    "resolved only {} distinct guardian endpoints < threshold {threshold} in federated mode",
                    combined.len()
                )));
            }
            combined
        };

        // In federated mode (N > 1), verify >= M quorum agreement on ALL security-critical
        // `/v1/info` fields via concurrent pinned-IP fanout.
        if guardian_endpoints.len() > 1 {
            let results: Vec<Result<FederationInfo, EcashError>> = std::thread::scope(|s| {
                let handles: Vec<_> = guardian_endpoints
                    .iter()
                    .map(|ep| {
                        s.spawn(move || pinned_http_get_json::<FederationInfo>(ep, "/v1/info"))
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| {
                        h.join().unwrap_or_else(|_| {
                            Err(EcashError::InvalidToken(
                                "guardian /v1/info worker panicked".into(),
                            ))
                        })
                    })
                    .collect()
            });
            let mut valid_infos: Vec<(String, FederationInfo)> = Vec::new();
            let mut last_err: Option<EcashError> = None;
            for (ep, res) in guardian_endpoints.iter().zip(results) {
                match res {
                    Ok(cand) => match validate_single_autojoin_info(
                        &cand,
                        self.network,
                        expected_fed_id,
                        expected_fed_hash,
                        &ep.normalized_url,
                    ) {
                        Ok(()) => valid_infos.push((ep.normalized_url.clone(), cand)),
                        Err(e) => last_err = Some(e),
                    },
                    Err(e) => last_err = Some(e),
                }
            }
            if valid_infos.is_empty() {
                return Err(last_err.unwrap_or_else(|| {
                    EcashError::InvalidToken("all guardians failed /v1/info quorum query".into())
                }));
            }
            info = select_quorum_verified_info_from_sources(&valid_infos)?;
        }

        // Fetch and verify ML-DSA-65 attested Merkle root strictly over pinned IPs with
        // upstream Epoch-0 bootstrap probing, concurrent fanout, and transient retry resilience.
        let tree_id = info.trees.active_tree_id;
        let root_path = format!("/v1/merkle/root/{tree_id}");
        let n_urls = guardian_endpoints.len();
        let min_honest = if n_urls == 1 {
            1
        } else {
            (info.custody.guardians_total as usize)
                .saturating_sub(threshold)
                .saturating_add(1)
                .max(1)
        };

        if info.epoch_id == 0 && n_urls > 1 {
            for offset in 0..n_urls {
                let idx = (1 + offset) % n_urls;
                match pinned_http_get_json::<MerkleRootResponse>(
                    &guardian_endpoints[idx],
                    &root_path,
                ) {
                    Ok(resp)
                        if resp.tree_id == tree_id
                            && resp.state == TreeState::Active
                            && verify_merkle_root_response(&info, &resp).is_ok() =>
                    {
                        std::thread::sleep(Duration::from_millis(300));
                        break;
                    }
                    Ok(_) | Err(_) => {
                        std::thread::sleep(Duration::from_millis(200));
                    }
                }
            }
        }

        let mut valid_roots: Vec<MerkleRootResponse> = Vec::new();
        let mut last_root_err: Option<EcashError> = None;
        let max_attempts = if n_urls == 1 { 1 } else { 5 };
        for attempt in 0..max_attempts {
            valid_roots.clear();
            let mut non_active_count = 0usize;
            let results: Vec<Result<MerkleRootResponse, EcashError>> = if n_urls == 1 {
                vec![pinned_http_get_json::<MerkleRootResponse>(
                    &guardian_endpoints[0],
                    &root_path,
                )]
            } else {
                std::thread::scope(|s| {
                    let rp = root_path.as_str();
                    let handles: Vec<_> = guardian_endpoints
                        .iter()
                        .map(|ep| {
                            s.spawn(move || pinned_http_get_json::<MerkleRootResponse>(ep, rp))
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|h| {
                            h.join().unwrap_or_else(|_| {
                                Err(EcashError::InvalidToken(
                                    "guardian merkle root worker panicked".into(),
                                ))
                            })
                        })
                        .collect()
                })
            };

            for (ep, res) in guardian_endpoints.iter().zip(results) {
                match res {
                    Ok(resp) => {
                        if resp.tree_id != tree_id || resp.state != TreeState::Active {
                            if resp.tree_id == tree_id && resp.state != TreeState::Active {
                                non_active_count += 1;
                            }
                            last_root_err = Some(EcashError::InvalidToken(format!(
                                "guardian '{}' returned invalid tree/state for active tree {tree_id}",
                                ep.normalized_url
                            )));
                            continue;
                        }
                        let already_verified = valid_roots.iter().any(|v| {
                            v.epoch_id == resp.epoch_id
                                && v.epoch_timestamp == resp.epoch_timestamp
                                && v.tree_id == resp.tree_id
                                && v.leaf_count == resp.leaf_count
                                && v.anchor_root == resp.anchor_root
                                && v.guardian_sigs == resp.guardian_sigs
                        });
                        if already_verified {
                            valid_roots.push(resp);
                        } else {
                            match verify_merkle_root_response(&info, &resp) {
                                Ok(()) => valid_roots.push(resp),
                                Err(e) => last_root_err = Some(EcashError::from(e)),
                            }
                        }
                    }
                    Err(e) => last_root_err = Some(e),
                }
            }

            if valid_roots.len() >= min_honest {
                break;
            }
            if non_active_count >= threshold {
                break;
            }
            if attempt + 1 < max_attempts {
                std::thread::sleep(Duration::from_millis(400));
            }
        }
        if valid_roots.len() < min_honest {
            return Err(last_root_err.unwrap_or_else(|| {
                EcashError::InvalidToken(format!(
                    "failed to obtain attested Merkle root from >= {min_honest} guardian(s)"
                ))
            }));
        }
        let best_root = valid_roots
            .into_iter()
            .max_by_key(|r| (r.epoch_id, r.epoch_timestamp))
            .unwrap();
        info.epoch_id = best_root.epoch_id;
        info.epoch_timestamp = best_root.epoch_timestamp;

        // Commit verified federation record atomically with rollback on save error.
        let wallet_backup = self.wallet.data().clone();
        let meta_backup = self.meta.clone();

        let fed_key = hex::encode(info.federation_id);
        let (existing_cap, existing_subtrees, prev_epoch_id, prev_epoch_ts) = self
            .wallet
            .data()
            .federations
            .get(&fed_key)
            .map(|r| {
                (
                    Some(r.soft_balance_cap_grains),
                    r.cached_subtrees.clone(),
                    r.last_attested_epoch_id,
                    r.last_attested_epoch_timestamp,
                )
            })
            .unwrap_or((None, BTreeMap::new(), 0, 0));

        if best_root.epoch_id < prev_epoch_id || best_root.epoch_timestamp < prev_epoch_ts {
            return Err(EcashError::InvalidToken(format!(
                "attested root regression on auto-join: got (epoch_id={}, ts={}) < persisted (epoch_id={}, ts={})",
                best_root.epoch_id, best_root.epoch_timestamp, prev_epoch_id, prev_epoch_ts
            )));
        }

        let guardian_urls: Vec<String> = guardian_endpoints
            .into_iter()
            .map(|e| e.normalized_url)
            .collect();
        let cap = existing_cap.unwrap_or(self.wallet.data().default_soft_balance_cap_grains);
        let is_default = is_default_mint_urls(self.network, &guardian_urls);

        self.wallet.data_mut().federations.insert(
            fed_key.clone(),
            FederationRecord {
                info,
                guardian_urls,
                soft_balance_cap_grains: cap,
                cached_subtrees: existing_subtrees,
                last_attested_epoch_id: best_root.epoch_id,
                last_attested_epoch_timestamp: best_root.epoch_timestamp,
            },
        );
        if is_default {
            self.meta.default_mint_dismissed = false;
        }
        self.meta.selected_fed_id = Some(fed_key);

        if let Err(err) = self
            .wallet
            .save()
            .map_err(EcashError::from)
            .and_then(|()| save_meta(&self.dir, &self.meta))
        {
            let rollback_errs = self.rollback_wallet_and_meta(wallet_backup, meta_backup);
            if rollback_errs.is_empty() {
                return Err(err);
            }
            return Err(EcashError::Storage(format!(
                "{err} (additionally, rollback failed: {})",
                rollback_errs.join("; ")
            )));
        }
        Ok(())
    }

    /// Claim an incoming `scashA...` bearer token (or URI-prefixed variant) via mandatory
    /// swap-on-receipt, optionally auto-joining its advertised `gateway_url` after verifying
    /// strict public-HTTPS safety, pinned-IP DNS checks, `federation_id`, and `network` match.
    /// Records a `Received` entry in `activity.json`.
    pub fn receive(
        &mut self,
        raw_input: &str,
        auto_join: bool,
    ) -> Result<ReceiveTokenResult, EcashError> {
        let preview = decode_token_preview(raw_input)?;
        if preview.has_htlc_lock() {
            return Err(EcashError::Wallet(
                "HTLC error: HTLC-locked notes cannot be claimed via plain receive(); use htlc_claim() or htlc_refund()"
                    .into(),
            ));
        }
        let expected_fed_hash = parse_hash32(&preview.fed_id)?;
        let mut auto_joined = false;

        if !self.wallet.data().federations.contains_key(&preview.fed_id) {
            if !auto_join {
                return Err(EcashError::FederationNotFound(preview.fed_id.clone()));
            }
            let gateway_url = validate_untrusted_token_gateway_url(&preview.gateway_url)?;
            self.auto_join_token_gateway(&gateway_url, &preview.fed_id, expected_fed_hash, true)?;
            auto_joined = true;
        }

        // Check before receiving whether this token matches one of our own Unclaimed sent tokens
        // so we can record `Reclaimed` activity accurately (SDK `wallet.receive()` automatically
        // transitions matching `sent_tokens` entries to `SentTokenState::ReclaimedBySelf`).
        let matched_sent_id = self.find_matching_unclaimed_sent_id(&preview, expected_fed_hash);

        let rt = runtime()?;
        let (note, _swap) = rt.block_on(self.wallet.receive(&preview.normalized_token))?;
        self.finalize_receive_result(&preview, note, matched_sent_id, auto_joined, false)
    }

    /// Claim an incoming HTLC-locked token (BLAKE3 `0x02` or Lightning SHA-256 `0x03`) by
    /// supplying the 32-byte preimage.
    pub fn htlc_claim(
        &mut self,
        raw_input: &str,
        preimage: Hash32,
    ) -> Result<ReceiveTokenResult, EcashError> {
        let preview = decode_token_preview(raw_input)?;
        let expected_fed_hash = parse_hash32(&preview.fed_id)?;
        if !self.wallet.data().federations.contains_key(&preview.fed_id) {
            return Err(EcashError::FederationNotFound(preview.fed_id.clone()));
        }
        let matched_sent_id = self.find_matching_unclaimed_sent_id(&preview, expected_fed_hash);
        let rt = runtime()?;
        let (note, _swap) =
            rt.block_on(self.wallet.htlc_claim(&preview.normalized_token, preimage))?;
        self.finalize_receive_result(&preview, note, matched_sent_id, false, false)
    }

    /// Reclaim an expired HTLC (`0x02` or `0x03`) or P2PK (`0x01`) token after federation
    /// consensus `epoch_timestamp >= locktime`.
    pub fn htlc_refund(&mut self, raw_input: &str) -> Result<ReceiveTokenResult, EcashError> {
        let preview = decode_token_preview(raw_input)?;
        let expected_fed_hash = parse_hash32(&preview.fed_id)?;
        if !self.wallet.data().federations.contains_key(&preview.fed_id) {
            return Err(EcashError::FederationNotFound(preview.fed_id.clone()));
        }
        let matched_sent_id = self.find_matching_unclaimed_sent_id(&preview, expected_fed_hash);
        let rt = runtime()?;
        let (note, _swap) = rt.block_on(self.wallet.htlc_refund(&preview.normalized_token))?;
        self.finalize_receive_result(&preview, note, matched_sent_id, false, true)
    }

    fn find_matching_unclaimed_sent_id(
        &self,
        preview: &TokenPreview,
        expected_fed_hash: Hash32,
    ) -> Option<String> {
        let parsed_nfs = TokenV1::decode_string(&preview.normalized_token)
            .ok()
            .and_then(|t| compute_token_nullifiers(&t).ok());
        self.wallet
            .data()
            .sent_tokens
            .values()
            .find(|st| {
                st.fed_id == expected_fed_hash
                    && st.state == SentTokenState::Unclaimed
                    && (st.token == preview.normalized_token
                        || parsed_nfs.as_ref().is_some_and(|(tid, _, nfs)| {
                            st.tree_id == *tid && nfs.contains(&st.nullifier)
                        }))
            })
            .map(|st| st.id.clone())
    }

    fn finalize_receive_result(
        &mut self,
        preview: &TokenPreview,
        note: WalletNote,
        matched_sent_id: Option<String>,
        auto_joined: bool,
        force_reclaimed_activity: bool,
    ) -> Result<ReceiveTokenResult, EcashError> {
        let fee_grains = preview.total_amount_grains.saturating_sub(note.amount);
        let kind = if force_reclaimed_activity || matched_sent_id.is_some() {
            EcashActivityKind::Reclaimed
        } else {
            EcashActivityKind::Received
        };
        let act = EcashActivityRecord {
            id: random_id("act"),
            kind,
            fed_id: preview.fed_id.clone(),
            amount_grains: note.amount,
            fee_grains,
            memo: if preview.memo.is_empty() {
                None
            } else {
                Some(preview.memo.clone())
            },
            l1_txid: None,
            quote_id: None,
            sent_id: matched_sent_id.clone(),
            timestamp_unix: now_unix(),
        };
        if matched_sent_id.is_some() {
            self.append_activity_dedup_sent(act)?;
        } else {
            self.append_activity(act)?;
        }

        Ok(ReceiveTokenResult {
            fed_id: preview.fed_id.clone(),
            amount_grains: note.amount,
            gross_amount_grains: preview.total_amount_grains,
            fee_grains,
            memo: preview.memo.clone(),
            tree_id: note.tree_id,
            leaf_index: note.leaf_index,
            auto_joined,
        })
    }

    /// 1-click reclaim of an unspent outgoing bearer token from the canonical SDK outbox.
    /// Delegates to SDK `Wallet::reclaim_sent_token()` (which marks `ReclaimedBySelf` on success,
    /// or quorum-checks and marks `ClaimedByRecipient` on 409/410) and logs a `Reclaimed` entry
    /// in `activity.json`.
    pub fn reclaim_outgoing(
        &mut self,
        outgoing_id: &str,
    ) -> Result<ReceiveTokenResult, EcashError> {
        let rec = self
            .wallet
            .data()
            .sent_tokens
            .get(outgoing_id)
            .cloned()
            .ok_or_else(|| EcashError::OutgoingTokenNotFound(outgoing_id.to_string()))?;

        if rec.state != SentTokenState::Unclaimed {
            return Err(EcashError::OutgoingTokenAlreadyResolved(
                outgoing_id.to_string(),
            ));
        }

        let fed_hex = hex::encode(rec.fed_id);
        let preview = decode_token_preview(&rec.token).ok();
        let gross_amount = preview
            .as_ref()
            .map(|p| p.total_amount_grains)
            .unwrap_or(rec.amount_grains);
        let memo = if !rec.memo.is_empty() {
            rec.memo.clone()
        } else {
            preview.as_ref().map(|p| p.memo.clone()).unwrap_or_default()
        };

        let rt = runtime()?;
        match rt.block_on(self.wallet.reclaim_sent_token(outgoing_id)) {
            Ok((note, _swap)) => {
                let fee_grains = gross_amount.saturating_sub(note.amount);

                self.append_activity_dedup_sent(EcashActivityRecord {
                    id: random_id("act"),
                    kind: EcashActivityKind::Reclaimed,
                    fed_id: fed_hex.clone(),
                    amount_grains: note.amount,
                    fee_grains,
                    memo: if memo.is_empty() {
                        None
                    } else {
                        Some(memo.clone())
                    },
                    l1_txid: None,
                    quote_id: None,
                    sent_id: Some(outgoing_id.to_string()),
                    timestamp_unix: now_unix(),
                })?;

                Ok(ReceiveTokenResult {
                    fed_id: fed_hex,
                    amount_grains: note.amount,
                    gross_amount_grains: gross_amount,
                    fee_grains,
                    memo,
                    tree_id: note.tree_id,
                    leaf_index: note.leaf_index,
                    auto_joined: false,
                })
            }
            Err(err) => {
                if self
                    .wallet
                    .data()
                    .sent_tokens
                    .get(outgoing_id)
                    .is_some_and(|st| st.state == SentTokenState::ClaimedByRecipient)
                {
                    return Err(EcashError::OutgoingTokenAlreadyClaimed);
                }
                Err(err.into())
            }
        }
    }

    /// Dismiss a terminal (`Claimed` or `Reclaimed`) outgoing token record from the outbox via
    /// SDK `Wallet::dismiss_sent_token()`. Refuses to delete `Unclaimed` records.
    pub fn dismiss_outgoing(&mut self, outgoing_id: &str) -> Result<bool, EcashError> {
        Ok(self.wallet.dismiss_sent_token(outgoing_id)?)
    }

    /// Withdraw (melt) eCash from `fed_id` to a network-validated L1 Bech32m address.
    ///
    /// - Validates `l1_address` matches `self.network` and is Bech32m (not legacy hex).
    /// - Validates `amount_grains >= DUST_FLOOR` and mint min/max melt bounds.
    /// - Automatically consolidates fragmented notes if >4 inputs would prevent coin selection.
    pub fn melt(
        &mut self,
        fed_id: &str,
        l1_address: &str,
        amount_grains: u64,
        speed: MeltSpeed,
    ) -> Result<PendingWithdrawalView, EcashError> {
        let trimmed_addr = l1_address.trim();
        let (_ver, _hash, is_legacy) = parse_address_for_network(trimmed_addr, self.network)
            .map_err(EcashError::InvalidAddress)?;
        if is_legacy {
            return Err(EcashError::InvalidAddress(
                "withdrawals require a checksummed Bech32m address (txsl1.../dxsl1...), not legacy hex"
                    .into(),
            ));
        }
        if amount_grains < DUST_FLOOR {
            return Err(EcashError::InvalidArgument(format!(
                "withdrawal amount {amount_grains} grains is below dust floor ({DUST_FLOOR} grains)"
            )));
        }

        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;

        let est_fee_reserve = if let Some(rec) = self.wallet.data().federations.get(&fed_hex) {
            let min_m = rec.info.limits.min_melt_grains;
            let max_m = rec.info.limits.max_melt_grains;
            if amount_grains < min_m {
                return Err(EcashError::InvalidArgument(format!(
                    "withdrawal amount {amount_grains} grains is below mint minimum ({min_m} grains)"
                )));
            }
            if max_m > 0 && amount_grains > max_m {
                return Err(EcashError::InvalidArgument(format!(
                    "withdrawal amount {amount_grains} grains exceeds mint maximum ({max_m} grains)"
                )));
            }
            match speed {
                MeltSpeed::Batched => rec.info.fees.min_melt_fee_reserve_grains,
                MeltSpeed::Immediate => rec.info.fees.min_melt_fee_reserve_grains.saturating_mul(2),
            }
        } else {
            return Err(EcashError::FederationNotFound(fed_hex));
        };

        let est_needed = amount_grains
            .checked_add(est_fee_reserve)
            .ok_or_else(|| EcashError::InvalidArgument("withdrawal amount overflow".into()))?;
        if !self.can_select_in_single_tree(&fed_hash, est_needed) {
            let quote = self.max_withdrawable_quote(&fed_hex, speed)?;
            if quote.max_after_consolidation_grains < amount_grains {
                return Err(EcashError::InsufficientBalance {
                    needed: est_needed,
                    available: self.wallet.balance_for_federation(&fed_hash),
                });
            }
            let _ = self.consolidate_until(&fed_hex, &fed_hash, Some(est_needed))?;
        }

        let rt = runtime()?;
        let sub =
            rt.block_on(
                self.wallet
                    .melt(&fed_hash, trimmed_addr, amount_grains, speed, false),
            )?;

        if sub.response.state == MeltState::Confirmed {
            let mut confirmed_quote = sub.quote.clone();
            confirmed_quote.state = MeltState::Confirmed;
            confirmed_quote.l1_txid = sub.response.l1_txid;
            self.record_withdraw_activity_if_new(&fed_hex, &confirmed_quote)?;
        }

        Ok(PendingWithdrawalView {
            fed_id: fed_hex,
            quote_id: sub.quote.quote_id,
            request_id: sub.response.request_id,
            target_address: sub.quote.address,
            amount_grains: sub.quote.amount_grains,
            fee_reserve_grains: sub.quote.fee_reserve_grains,
            pending_change_grains: sub.change_grains,
            state: sub.response.state,
            l1_txid: sub.response.l1_txid.map(hex::encode),
            confirmations: sub.response.confirmations,
            required_confirmations: sub.response.required_confirmations,
        })
    }

    /// Poll a pending eCash -> L1 withdrawal (melt). Records a `Withdraw` activity entry
    /// once the melt reaches [`MeltState::Confirmed`].
    pub fn poll_melt(
        &mut self,
        fed_id: &str,
        quote_id: &str,
    ) -> Result<PendingWithdrawalView, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        let qid = quote_id.trim();

        let (request_id, pending_change_before) = self
            .wallet
            .data()
            .pending_melts
            .get(qid)
            .map(|m| {
                let ch = m
                    .pending_change_notes
                    .iter()
                    .fold(0u64, |acc, n| acc.saturating_add(n.amount));
                (m.request_id.clone(), ch)
            })
            .unwrap_or_default();

        let rt = runtime()?;
        let quote = rt.block_on(self.wallet.poll_melt(&fed_hash, qid))?;

        if quote.state == MeltState::Confirmed {
            self.record_withdraw_activity_if_new(&fed_hex, &quote)?;
        }

        let pending_change_after = self
            .wallet
            .data()
            .pending_melts
            .get(qid)
            .map(|m| {
                if matches!(
                    m.state,
                    MeltState::Confirmed | MeltState::Refunded | MeltState::Expired
                ) {
                    0
                } else {
                    m.pending_change_notes
                        .iter()
                        .fold(0u64, |acc, n| acc.saturating_add(n.amount))
                }
            })
            .unwrap_or(
                if matches!(
                    quote.state,
                    MeltState::Confirmed | MeltState::Refunded | MeltState::Expired
                ) {
                    0
                } else {
                    pending_change_before
                },
            );

        Ok(melt_quote_to_view(
            fed_hex,
            request_id,
            pending_change_after,
            &quote,
        ))
    }

    /// Migrate unspent notes in retired trees into the federation's active commitment tree.
    pub fn migrate_retired_notes(&mut self, fed_id: &str) -> Result<MigrateResult, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        let rt = runtime()?;
        let migrated_count = rt.block_on(self.wallet.migrate_retired_notes(&fed_hash))?;
        Ok(MigrateResult {
            fed_id: fed_hex,
            migrated_count,
        })
    }

    /// Deterministically restore all unspent BIP-39 seed-derived notes AND unclaimed outgoing
    /// sent bearer tokens on `fed_id` (placing unclaimed sends in the Outbox, never spendable balance).
    pub fn restore_federation(
        &mut self,
        fed_id: &str,
        gap_limit: u32,
    ) -> Result<RestoreResult, EcashError> {
        let fed_hex = self.resolve_federation_id(fed_id)?;
        let fed_hash = parse_hash32(&fed_hex)?;
        let gap = if gap_limit == 0 {
            DEFAULT_RESTORE_GAP_LIMIT
        } else {
            gap_limit
        };
        let rt = runtime()?;
        let summary = rt.block_on(self.wallet.restore_federation(&fed_hash, gap))?;
        Ok(RestoreResult {
            fed_id: summary.federation_id,
            trees_scanned: summary.trees_scanned,
            total_hints_found: summary.total_hints_found,
            unspent_notes_restored: summary.unspent_notes_restored,
            restored_balance_grains: summary.restored_balance_grains,
            unclaimed_sent_tokens_restored: summary.unclaimed_sent_tokens_restored,
            unclaimed_sent_grains: summary.unclaimed_sent_grains,
        })
    }

    /// Resume any write-ahead pending sends, mints, receives, or melts left over from a crash
    /// or dropped network connection. SDK `Wallet::recover_pending()` atomically persists any
    /// recovered outgoing bearer tokens into `WalletData::sent_tokens`.
    pub fn recover_pending(&mut self) -> Result<RecoveryReport, EcashError> {
        let rt = runtime()?;
        let summary = rt.block_on(self.wallet.recover_pending())?;
        let mut recovered_sends = 0usize;

        for send_res in &summary.recovered_sends {
            let (fed_hex, memo, created_unix) =
                if let Some(st) = self.wallet.data().sent_tokens.get(&send_res.sent_id) {
                    (
                        hex::encode(st.fed_id),
                        st.memo.clone(),
                        if st.created_unix > 0 {
                            st.created_unix
                        } else {
                            now_unix()
                        },
                    )
                } else if let Ok(parsed) = TokenV1::decode_string(&send_res.token) {
                    (hex::encode(parsed.fed_id), parsed.memo, now_unix())
                } else {
                    recovered_sends += 1;
                    continue;
                };

            let _ = self.append_activity_dedup_sent(EcashActivityRecord {
                id: random_id("act"),
                kind: EcashActivityKind::Sent,
                fed_id: fed_hex,
                amount_grains: send_res.amount_grains,
                fee_grains: send_res.fee_grains,
                memo: if memo.is_empty() { None } else { Some(memo) },
                l1_txid: None,
                quote_id: None,
                sent_id: Some(send_res.sent_id.clone()),
                timestamp_unix: created_unix,
            });
            recovered_sends += 1;
        }

        Ok(RecoveryReport {
            recovered_sends,
            recovered_mints: summary.recovered_mints.len(),
            recovered_receives: summary.recovered_receives.len(),
            recovered_melts: summary.recovered_melts.len(),
            errors: summary.errors,
        })
    }

    // -----------------------------------------------------------------------
    // Internal helpers
    // -----------------------------------------------------------------------

    fn federation_summary(&self, fed_hex: &str) -> Option<FederationSummary> {
        let rec = self.wallet.data().federations.get(fed_hex)?;
        let balances = self.wallet.balances();
        let bal = balances.iter().find(|b| b.federation_id == fed_hex);
        Some(self.build_federation_summary(fed_hex, rec, bal))
    }

    fn build_federation_summary(
        &self,
        fed_hex: &str,
        rec: &scruple_cash_wallet::FederationRecord,
        bal: Option<&FederationBalance>,
    ) -> FederationSummary {
        let data = self.wallet.data();
        let info = &rec.info;
        let unspent_grains = bal.map(|b| b.unspent_grains).unwrap_or(0);
        let pending_send_grains = bal.map(|b| b.pending_send_grains).unwrap_or(0);
        let unclaimed_sent_grains = bal.map(|b| b.unclaimed_sent_grains).unwrap_or(0);
        let pending_melt_grains = bal.map(|b| b.pending_melt_grains).unwrap_or(0);
        let unspent_note_count = bal.map(|b| b.unspent_note_count).unwrap_or(0);

        let mut pending_send_req_ids: BTreeSet<&str> = data
            .pending_sends
            .values()
            .filter(|ps| ps.fed_id == info.federation_id)
            .map(|ps| ps.request_id.as_str())
            .collect();
        for note in &data.notes {
            if note.fed_id == info.federation_id {
                if let WalletNoteState::PendingSend { request_id } = &note.state {
                    pending_send_req_ids.insert(request_id.as_str());
                }
            }
        }
        let pending_send_count = pending_send_req_ids.len();
        let unclaimed_sent_count = data
            .sent_tokens
            .values()
            .filter(|st| st.fed_id == info.federation_id && st.state == SentTokenState::Unclaimed)
            .count();

        let mut fed_pending_change: u64 = 0;
        let mut fed_pending_withdrawal: u64 = 0;
        for m in data.pending_melts.values() {
            if hex::encode(m.fed_id) == *fed_hex
                && !matches!(
                    m.state,
                    MeltState::Confirmed | MeltState::Refunded | MeltState::Expired
                )
            {
                let change_sum = m
                    .pending_change_notes
                    .iter()
                    .fold(0u64, |acc, n| acc.saturating_add(n.amount));
                fed_pending_change = fed_pending_change.saturating_add(change_sum);
                fed_pending_withdrawal = fed_pending_withdrawal.saturating_add(m.amount_grains);
            }
        }

        let active_tree_id = info.trees.active_tree_id;
        let mut retired_note_count = 0usize;
        let mut retired_grains = 0u64;
        for note in &data.notes {
            if hex::encode(note.fed_id) == *fed_hex
                && matches!(note.state, WalletNoteState::Unspent)
                && note.tree_id != active_tree_id
            {
                retired_note_count += 1;
                retired_grains = retired_grains.saturating_add(note.amount);
            }
        }

        let earliest_retired_sunset_unix =
            info.trees.retired_trees.iter().map(|t| t.sunset_unix).min();

        let guardian_names = info
            .custody
            .guardians
            .iter()
            .map(|g| g.name.clone())
            .collect();

        let (max_single_in, total_bearer_in, _, _) = self.compute_input_capacity(
            &info.federation_id,
            active_tree_id,
            info.fees.swap_fee_grains,
        );

        let supported_lock_tags = info.effective_supported_lock_tags();

        FederationSummary {
            federation_id: fed_hex.to_string(),
            display_name: display_name_for_federation(self.network, &rec.guardian_urls, fed_hex),
            network: info.network.to_string(),
            status: info.status,
            migration_target_fed_id: info.migration_target_fed_id.map(hex::encode),
            migration_deadline_unix: info.migration_deadline_unix,
            custody_mode: info.custody.mode,
            threshold: info.custody.threshold,
            guardians_total: info.custody.guardians_total,
            guardian_urls: rec.guardian_urls.clone(),
            guardian_names,
            active_tree_id,
            retired_tree_count: info.trees.retired_trees.len(),
            earliest_retired_sunset_unix,
            retired_note_count,
            retired_grains,
            swap_fee_grains: info.fees.swap_fee_grains,
            min_melt_fee_reserve_grains: info.fees.min_melt_fee_reserve_grains,
            min_mint_grains: info.limits.min_mint_grains,
            max_mint_grains: info.limits.max_mint_grains,
            min_melt_grains: info.limits.min_melt_grains,
            max_melt_grains: info.limits.max_melt_grains,
            standard_confirmations: info.l1_policy.standard_confirmations,
            melt_batch_interval_secs: info.l1_policy.melt_batch_interval_secs,
            epoch_id: info.epoch_id,
            epoch_timestamp: info.epoch_timestamp,
            available_grains: unspent_grains,
            pending_send_grains,
            unclaimed_sent_grains,
            pending_melt_grains,
            pending_change_grains: fed_pending_change,
            pending_withdrawal_grains: fed_pending_withdrawal,
            unspent_note_count,
            pending_send_count,
            unclaimed_sent_count,
            soft_balance_cap_grains: rec.soft_balance_cap_grains,
            is_default: is_default_mint_urls(self.network, &rec.guardian_urls),
            needs_consolidation: total_bearer_in > max_single_in,
            supported_lock_tags,
        }
    }

    /// Compute `(max_single_tx_inputs_sum, total_bearer_sum, estimated_consolidation_swaps, estimated_consolidation_fees)`
    /// across all unspent bearer notes for `fed_hash`.
    fn compute_input_capacity(
        &self,
        fed_hash: &Hash32,
        active_tree_id: u32,
        swap_fee: u64,
    ) -> (u64, u64, usize, u64) {
        let mut by_tree: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
        for n in &self.wallet.data().notes {
            if n.fed_id == *fed_hash
                && n.state == WalletNoteState::Unspent
                && n.lock_hash == BEARER_LOCK_HASH
            {
                by_tree.entry(n.tree_id).or_default().push(n.amount);
            }
        }

        let mut max_single_tx_in = 0u64;
        let mut total_in = 0u64;
        let mut retired_migration_swaps = 0usize;
        let mut active_count_after_migration = 0usize;

        for (tid, mut amounts) in by_tree {
            amounts.sort_unstable_by(|a, b| b.cmp(a));
            let tree_sum = amounts.iter().fold(0u64, |acc, &a| acc.saturating_add(a));
            total_in = total_in.saturating_add(tree_sum);
            let top4_sum = amounts
                .iter()
                .take(MAX_SWAP_INPUTS)
                .fold(0u64, |acc, &a| acc.saturating_add(a));
            max_single_tx_in = max_single_tx_in.max(top4_sum);

            if tid == active_tree_id {
                active_count_after_migration += amounts.len();
            } else {
                let mig_rounds = amounts.len().div_ceil(MAX_SWAP_INPUTS);
                retired_migration_swaps += mig_rounds;
                active_count_after_migration += mig_rounds;
            }
        }

        let active_consolidation_rounds = if active_count_after_migration > MAX_SWAP_INPUTS {
            (active_count_after_migration - MAX_SWAP_INPUTS).div_ceil(MAX_SWAP_INPUTS - 1)
        } else {
            0
        };

        let total_swaps = retired_migration_swaps + active_consolidation_rounds;
        let total_fees = (retired_migration_swaps as u64)
            .saturating_mul(swap_fee)
            .saturating_add(
                (active_consolidation_rounds as u64).saturating_mul(swap_fee.saturating_mul(2)),
            );

        (max_single_tx_in, total_in, total_swaps, total_fees)
    }

    fn can_select_in_single_tree(&self, fed_hash: &Hash32, needed: u64) -> bool {
        let mut by_tree: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
        for n in &self.wallet.data().notes {
            if n.fed_id == *fed_hash
                && n.state == WalletNoteState::Unspent
                && n.lock_hash == BEARER_LOCK_HASH
            {
                by_tree.entry(n.tree_id).or_default().push(n.amount);
            }
        }
        for mut amounts in by_tree.into_values() {
            amounts.sort_unstable_by(|a, b| b.cmp(a));
            let top4: u64 = amounts
                .iter()
                .take(MAX_SWAP_INPUTS)
                .fold(0u64, |acc, &a| acc.saturating_add(a));
            if top4 >= needed {
                return true;
            }
        }
        false
    }

    fn unspent_bearer_notes_in_tree(&self, fed_hash: &Hash32, tree_id: u32) -> Vec<WalletNote> {
        self.wallet
            .data()
            .notes
            .iter()
            .filter(|n| {
                n.fed_id == *fed_hash
                    && n.tree_id == tree_id
                    && n.state == WalletNoteState::Unspent
                    && n.lock_hash == BEARER_LOCK_HASH
            })
            .cloned()
            .collect()
    }

    /// Consolidate fragmented notes on `fed_hash`:
    /// - Migrates any retired-tree notes first (1 swap fee per batch of 4).
    /// - Merges batches of up to 4 active-tree notes into 1 via crash-safe WAL `send` + `receive`.
    /// - If `target_needed` is `Some(needed)`, stops as soon as `needed` fits in <=4 inputs on one tree.
    /// - If `target_needed` is `None`, consolidates until <=1 unspent bearer note remains.
    fn consolidate_until(
        &mut self,
        fed_hex: &str,
        fed_hash: &Hash32,
        target_needed: Option<u64>,
    ) -> Result<usize, EcashError> {
        let rt = runtime()?;
        let mut rounds = 0usize;

        // Step 1: Migrate retired-tree notes into active tree first if present.
        let has_retired = self
            .wallet
            .data()
            .federations
            .get(fed_hex)
            .map(|rec| {
                let active_tid = rec.info.trees.active_tree_id;
                self.wallet.data().notes.iter().any(|n| {
                    n.fed_id == *fed_hash
                        && n.state == WalletNoteState::Unspent
                        && n.lock_hash == BEARER_LOCK_HASH
                        && n.tree_id != active_tid
                })
            })
            .unwrap_or(false);

        if has_retired {
            let migrated = rt.block_on(self.wallet.migrate_retired_notes(fed_hash))?;
            if migrated > 0 {
                rounds += migrated.div_ceil(MAX_SWAP_INPUTS);
            }
        }

        // Step 2: Consolidate active-tree notes in batches of up to 4.
        let max_rounds = 64usize;
        for _ in 0..max_rounds {
            if let Some(needed) = target_needed {
                if self.can_select_in_single_tree(fed_hash, needed) {
                    break;
                }
            }

            let (active_tree_id, swap_fee, original_cap) =
                match self.wallet.data().federations.get(fed_hex) {
                    Some(rec) => (
                        rec.info.trees.active_tree_id,
                        rec.info.fees.swap_fee_grains,
                        rec.soft_balance_cap_grains,
                    ),
                    None => return Err(EcashError::FederationNotFound(fed_hex.to_string())),
                };

            let mut notes = self.unspent_bearer_notes_in_tree(fed_hash, active_tree_id);
            if notes.len() <= 1 {
                break;
            }
            if target_needed.is_some() && notes.len() <= MAX_SWAP_INPUTS {
                break;
            }

            notes.sort_by_key(|n| std::cmp::Reverse(n.amount));
            let batch: Vec<WalletNote> = notes.into_iter().take(MAX_SWAP_INPUTS).collect();
            let batch_sum: u64 = batch
                .iter()
                .fold(0u64, |acc, n| acc.saturating_add(n.amount));
            let min_required = swap_fee.saturating_mul(2).saturating_add(1);
            if batch_sum < min_required {
                break;
            }
            let send_amount = batch_sum - swap_fee;

            let send_res = rt.block_on(self.wallet.send(
                fed_hash,
                send_amount,
                "Self-consolidation recovery token",
            ))?;

            // SDK `wallet.send()` atomically persisted `send_res.sent_id` in `sent_tokens` (and
            // attached a deterministic recovery hint), so even a transient network error between
            // `send` and `receive` never loses user funds.
            // Self-consolidation never increases balance; temporarily raise soft cap only to the
            // exact sum needed to re-absorb our own consolidated note if the user lowered their cap.
            let current_bal = self.wallet.balance_for_federation(fed_hash);
            let temp_cap = current_bal
                .saturating_add(send_res.amount_grains)
                .max(original_cap);
            if let Some(rec) = self.wallet.data_mut().federations.get_mut(fed_hex) {
                rec.soft_balance_cap_grains = temp_cap;
            }
            let recv_res = rt.block_on(self.wallet.receive(&send_res.token));
            if let Some(rec) = self.wallet.data_mut().federations.get_mut(fed_hex) {
                rec.soft_balance_cap_grains = original_cap;
            }
            let _ = self.wallet.save();

            match recv_res {
                Ok(_) => {
                    // `wallet.receive()` marked `send_res.sent_id` as `ReclaimedBySelf`; dismiss
                    // the internal self-consolidation entry so it does not clutter the outbox.
                    let _ = self.wallet.dismiss_sent_token(&send_res.sent_id);
                    rounds += 1;
                }
                Err(e) => {
                    return Err(e.into());
                }
            }
        }

        Ok(rounds)
    }

    fn append_activity(&mut self, record: EcashActivityRecord) -> Result<(), EcashError> {
        self.activity.push(record);
        save_activity(&self.dir, &self.activity)
    }

    fn append_activity_dedup_sent(
        &mut self,
        record: EcashActivityRecord,
    ) -> Result<bool, EcashError> {
        if let Some(sid) = &record.sent_id {
            if self
                .activity
                .iter()
                .any(|a| a.kind == record.kind && a.sent_id.as_deref() == Some(sid.as_str()))
            {
                return Ok(false);
            }
        }
        self.append_activity(record)?;
        Ok(true)
    }

    fn append_activity_dedup_quote(
        &mut self,
        record: EcashActivityRecord,
    ) -> Result<bool, EcashError> {
        if let Some(qid) = &record.quote_id {
            if self
                .activity
                .iter()
                .any(|a| a.kind == record.kind && a.quote_id.as_deref() == Some(qid.as_str()))
            {
                return Ok(false);
            }
        }
        self.append_activity(record)?;
        Ok(true)
    }

    fn record_withdraw_activity_if_new(
        &mut self,
        fed_hex: &str,
        quote: &MeltQuote,
    ) -> Result<bool, EcashError> {
        self.append_activity_dedup_quote(EcashActivityRecord {
            id: random_id("act"),
            kind: EcashActivityKind::Withdraw,
            fed_id: fed_hex.to_string(),
            amount_grains: quote.amount_grains,
            fee_grains: quote.fee_reserve_grains,
            memo: None,
            l1_txid: quote.l1_txid.map(hex::encode),
            quote_id: Some(quote.quote_id.clone()),
            sent_id: None,
            timestamp_unix: now_unix(),
        })
    }
}

/// Return `true` if a persistent passphrase-rekey crash-recovery journal is present for `wallet_path`.
pub fn has_pending_rekey(wallet_path: &Path) -> bool {
    has_pending_wallet_rekey(wallet_path)
}

/// Inspect and recover any pending passphrase-rekey crash-recovery journal for `wallet_path`.
///
/// Safe to call when holding `WalletFileLock` (or when no concurrent rekey is active).
pub fn recover_pending_rekey(wallet_path: &Path) -> Result<RekeyRecoveryStatus, EcashError> {
    recover_pending_wallet_rekey(wallet_path).map_err(|e| EcashError::Storage(e.to_string()))
}

struct StagedEcashDir {
    net: Network,
    dir: PathBuf,
    _lock: EcashDirLock,
    wallet_data: Option<WalletData>,
    outgoing_records: Option<Vec<OutgoingTokenRecord>>,
}

fn lock_and_decrypt_ecash_dirs(
    wallet_path: &Path,
    seed_fp: &str,
    norm_old: Option<&str>,
) -> Result<Vec<StagedEcashDir>, EcashError> {
    let old_opt = norm_old.map(|s| s.to_string());
    let mut staged = Vec::new();
    let root_journal = ecash_root_dir(wallet_path, seed_fp).join(REKEY_JOURNAL_FILE);

    // Acquire all network dir locks first so no concurrent session can race during recovery/rekey.
    let mut locked_dirs = Vec::new();
    for net in [Network::Mainnet, Network::Testnet, Network::Devnet] {
        let dir = ecash_network_dir(wallet_path, seed_fp, net);
        if !dir.exists() {
            continue;
        }
        let lock = EcashDirLock::acquire(&dir)?;
        locked_dirs.push((net, dir, lock));
    }

    // Recover any interrupted eCash-only rekey journals before decrypting.
    let _ =
        recover_rekey_journal_at(&root_journal).map_err(|e| EcashError::Storage(e.to_string()))?;
    for (_, dir, _) in &locked_dirs {
        let dir_journal = dir.join(REKEY_JOURNAL_FILE);
        let _ = recover_rekey_journal_at(&dir_journal)
            .map_err(|e| EcashError::Storage(e.to_string()))?;
    }

    for (net, dir, lock) in locked_dirs {
        let wallet_file = dir.join(WALLET_STATE_FILE);
        let wallet_data = if wallet_file.exists() {
            let old_store = WalletStore::new(&dir, old_opt.clone());
            Some(old_store.load()?)
        } else {
            None
        };

        let outgoing_file = dir.join(OUTGOING_FILE);
        let outgoing_records = if outgoing_file.exists() {
            Some(load_outgoing(&dir, norm_old)?)
        } else {
            None
        };

        if wallet_data.is_some() || outgoing_records.is_some() {
            staged.push(StagedEcashDir {
                net,
                dir,
                _lock: lock,
                wallet_data,
                outgoing_records,
            });
        }
    }
    Ok(staged)
}

fn plan_ecash_staging_dirs(staged: &[StagedEcashDir]) -> Vec<PathBuf> {
    staged
        .iter()
        .map(|item| {
            item.dir.join(format!(
                ".rekey-stage.{}.{}",
                std::process::id(),
                random_id("s")
            ))
        })
        .collect()
}

fn plan_ecash_journal_entries(
    staged: &[StagedEcashDir],
    stage_dirs: &[PathBuf],
) -> Vec<RekeyJournalEntry> {
    let mut entries = Vec::new();
    for (item, stage_dir) in staged.iter().zip(stage_dirs.iter()) {
        if item.wallet_data.is_some() {
            entries.push(RekeyJournalEntry {
                staged_path: stage_dir.join(WALLET_STATE_FILE),
                target_path: item.dir.join(WALLET_STATE_FILE),
                blake3_hex: String::new(),
            });
        }
        if item.outgoing_records.is_some() {
            entries.push(RekeyJournalEntry {
                staged_path: stage_dir.join(OUTGOING_FILE),
                target_path: item.dir.join(OUTGOING_FILE),
                blake3_hex: String::new(),
            });
        }
    }
    entries
}

fn stage_ecash_dirs_for_journal(
    staged: &[StagedEcashDir],
    stage_dirs: &[PathBuf],
    norm_new: Option<&str>,
) -> Result<Vec<RekeyJournalEntry>, EcashError> {
    let new_opt = norm_new.map(|s| s.to_string());
    let mut entries = Vec::new();
    for (item, stage_dir) in staged.iter().zip(stage_dirs.iter()) {
        ensure_private_dir(stage_dir)?;

        if let Some(data) = &item.wallet_data {
            let staged_store = WalletStore::new(stage_dir, new_opt.clone());
            staged_store.save(data)?;
            let _verified =
                CashWallet::open(stage_dir, to_core_network(item.net), new_opt.clone())?;
            let staged_file = stage_dir.join(WALLET_STATE_FILE);
            let hash =
                blake3_file_hex(&staged_file).map_err(|e| EcashError::Storage(e.to_string()))?;
            entries.push(RekeyJournalEntry {
                staged_path: staged_file,
                target_path: item.dir.join(WALLET_STATE_FILE),
                blake3_hex: hash,
            });
        }
        if let Some(records) = &item.outgoing_records {
            save_outgoing(stage_dir, records, norm_new)?;
            let _verified = load_outgoing(stage_dir, norm_new)?;
            let staged_file = stage_dir.join(OUTGOING_FILE);
            let hash =
                blake3_file_hex(&staged_file).map_err(|e| EcashError::Storage(e.to_string()))?;
            entries.push(RekeyJournalEntry {
                staged_path: staged_file,
                target_path: item.dir.join(OUTGOING_FILE),
                blake3_hex: hash,
            });
        }
    }
    Ok(entries)
}

/// Crash-atomic passphrase rekey across BOTH the L1 wallet file (`wallet_path`) AND all existing
/// eCash sidecar network directories (`mainnet`, `testnet`, `devnet`).
///
/// Uses a persistent write-ahead staging journal (`<canonical_wallet_path>.rekey-journal.json`):
/// 1. Pre-records all planned `.rekey-stage.*` directories and staged file paths in the
///    `preparing` journal BEFORE creating any directory or writing any staged file.
/// 2. Stages and verifies the newly encrypted L1 wallet file AND every eCash `wallet.json` /
///    `outgoing.enc` file before touching any live file.
/// 3. Atomically persists the `committing` journal with BLAKE3 checksums of every staged file.
/// 4. Renames all staged files onto their canonical targets (syncing parent directories) and
///    removes the journal.
///
/// - Any failure or crash BEFORE the commit marker leaves L1 and eCash untouched on `old_pass`,
///   and recovery cleans up every planned staging directory/file with zero orphans.
/// - Any crash AFTER the commit marker is automatically rolled forward to `new_pass` on next
///   `WalletFileLock::acquire`, `EcashSession::open`, or explicit [`recover_pending_rekey`].
///
/// Callers must hold `WalletFileLock` (or ensure no concurrent writer) and close any open
/// [`EcashSession`] first. Returns the number of eCash network directories rekeyed.
pub fn rekey_wallet_and_ecash_passphrase(
    wallet_path: &Path,
    l1_wallet: &L1Wallet,
    old_pass: Option<&str>,
    new_pass: Option<&str>,
) -> Result<usize, EcashError> {
    let canonical_wallet = canonicalize_wallet_path(wallet_path);
    let journal_path = wallet_rekey_journal_path(&canonical_wallet);

    // If a prior crash left a journal, handle it cleanly before starting a new rekey.
    match recover_pending_wallet_rekey(&canonical_wallet)
        .map_err(|e| EcashError::Storage(e.to_string()))?
    {
        RekeyRecoveryStatus::None | RekeyRecoveryStatus::CleanedStaleStaging => {}
        RekeyRecoveryStatus::RolledForward => {
            return Err(EcashError::Storage(
                "recovered a previously interrupted passphrase rekey (new passphrase is now active); reopen/unlock the wallet before rekeying again".into(),
            ));
        }
    }

    let norm_old = normalize_passphrase(old_pass);
    let norm_new = normalize_passphrase(new_pass);

    let staged_ecash = match l1_wallet.ecash_seed_fingerprint_12hex()? {
        Some(seed_fp) => lock_and_decrypt_ecash_dirs(wallet_path, &seed_fp, norm_old)?,
        None => Vec::new(),
    };

    let l1_parent = canonical_wallet
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let l1_name = canonical_wallet
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("wallet.json");
    let staged_l1_path = l1_parent.join(format!(
        ".{l1_name}.rekey-new.{}.{}",
        std::process::id(),
        random_id("l1")
    ));

    // Pre-determine and persist ALL staging directories and staged file paths in the `Preparing`
    // journal BEFORE creating any directory or writing any staged file.
    let ecash_stage_dirs = plan_ecash_staging_dirs(&staged_ecash);
    let mut planned_entries = plan_ecash_journal_entries(&staged_ecash, &ecash_stage_dirs);
    planned_entries.push(RekeyJournalEntry {
        staged_path: staged_l1_path.clone(),
        target_path: canonical_wallet.clone(),
        blake3_hex: String::new(),
    });

    let mut journal = RekeyJournal {
        version: 1,
        phase: RekeyJournalPhase::Preparing,
        entries: planned_entries,
        staging_dirs: ecash_stage_dirs.clone(),
    };
    write_rekey_journal(&journal_path, &journal).map_err(|e| EcashError::Storage(e.to_string()))?;

    let stage_res: Result<Vec<RekeyJournalEntry>, EcashError> = (|| {
        // 1. Stage & verify all eCash network files.
        let mut entries = stage_ecash_dirs_for_journal(&staged_ecash, &ecash_stage_dirs, norm_new)?;

        // 2. Stage & verify the L1 wallet file on the same filesystem as canonical_wallet.
        l1_wallet
            .save_with_passphrase(&staged_l1_path, norm_new)
            .map_err(|e| EcashError::Storage(e.to_string()))?;
        L1Wallet::verify_saved_wallet_readable(&staged_l1_path, norm_new).map_err(|e| {
            EcashError::Storage(format!("staged L1 wallet verification failed: {e}"))
        })?;
        let l1_hash =
            blake3_file_hex(&staged_l1_path).map_err(|e| EcashError::Storage(e.to_string()))?;
        entries.push(RekeyJournalEntry {
            staged_path: staged_l1_path.clone(),
            target_path: canonical_wallet.clone(),
            blake3_hex: l1_hash,
        });
        Ok(entries)
    })();

    let committed_entries = match stage_res {
        Ok(entries) => entries,
        Err(err) => {
            cleanup_rekey_staging_and_journal(&journal_path, &journal);
            return Err(err);
        }
    };

    // Durable commit point: write `committing` journal with every staged file's BLAKE3 digest.
    journal.entries = committed_entries;
    journal.phase = RekeyJournalPhase::Committing;
    if let Err(e) = write_rekey_journal(&journal_path, &journal) {
        cleanup_rekey_staging_and_journal(&journal_path, &journal);
        return Err(EcashError::Storage(e.to_string()));
    }

    // Apply all renames atomically and clean up journal + empty staging dirs.
    apply_rekey_journal_entries(&journal).map_err(|e| EcashError::Storage(e.to_string()))?;
    for dir in &journal.staging_dirs {
        let _ = fs::remove_dir(dir);
    }
    let _ = remove_file_and_sync_parent(&journal_path);
    Ok(staged_ecash.len())
}

/// Re-encrypt (or remove/add encryption on) all existing eCash sidecar network directories
/// (`mainnet`, `testnet`, `devnet`) for `wallet_path` + `l1_wallet` — crash-atomically rekeying
/// BOTH `wallet.json` (via `WalletStore`) and `outgoing.enc` using a persistent write-ahead
/// staging journal (`.rekey-journal.json`).
///
/// Returns the number of network directories rekeyed.
/// Note: close any open [`EcashSession`] on those directories first (or use
/// [`EcashSession::rekey_in_place`] for an open session, or
/// [`rekey_wallet_and_ecash_passphrase`] to rekey L1 + eCash together).
pub fn rekey_ecash_passphrase(
    wallet_path: &Path,
    l1_wallet: &L1Wallet,
    old_pass: Option<&str>,
    new_pass: Option<&str>,
) -> Result<usize, EcashError> {
    let Some(seed_fp) = l1_wallet.ecash_seed_fingerprint_12hex()? else {
        return Ok(0);
    };
    let norm_old = normalize_passphrase(old_pass);
    let norm_new = normalize_passphrase(new_pass);

    let staged = lock_and_decrypt_ecash_dirs(wallet_path, &seed_fp, norm_old)?;
    if staged.is_empty() {
        return Ok(0);
    }

    let root_dir = ecash_root_dir(wallet_path, &seed_fp);
    ensure_private_dir(&root_dir)?;
    let journal_path = root_dir.join(REKEY_JOURNAL_FILE);

    let ecash_stage_dirs = plan_ecash_staging_dirs(&staged);
    let planned_entries = plan_ecash_journal_entries(&staged, &ecash_stage_dirs);
    let mut journal = RekeyJournal {
        version: 1,
        phase: RekeyJournalPhase::Preparing,
        entries: planned_entries,
        staging_dirs: ecash_stage_dirs.clone(),
    };
    write_rekey_journal(&journal_path, &journal).map_err(|e| EcashError::Storage(e.to_string()))?;

    let committed_entries = match stage_ecash_dirs_for_journal(&staged, &ecash_stage_dirs, norm_new)
    {
        Ok(entries) => entries,
        Err(err) => {
            cleanup_rekey_staging_and_journal(&journal_path, &journal);
            return Err(err);
        }
    };

    journal.entries = committed_entries;
    journal.phase = RekeyJournalPhase::Committing;
    if let Err(e) = write_rekey_journal(&journal_path, &journal) {
        cleanup_rekey_staging_and_journal(&journal_path, &journal);
        return Err(EcashError::Storage(e.to_string()));
    }

    apply_rekey_journal_entries(&journal).map_err(|e| EcashError::Storage(e.to_string()))?;
    for dir in &journal.staging_dirs {
        let _ = fs::remove_dir(dir);
    }
    let _ = remove_file_and_sync_parent(&journal_path);
    Ok(staged.len())
}

/// Validate and normalize a single `http://` or `https://` mint gateway URL using the canonical
/// gateway URL parser (rejects non-HTTP(S) schemes, Scruple addresses/URIs, userinfo, queries,
/// fragments, and malformed hosts/ports).
pub fn normalize_mint_url(raw: &str) -> Option<String> {
    parse_single_gateway_url(raw).ok().map(|p| p.normalized)
}

/// Remove duplicate or empty URLs from a comma/whitespace-separated user input string.
pub fn parse_mint_urls(raw: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for part in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let clean = part.trim().trim_end_matches('/').to_string();
        if !clean.is_empty() && seen.insert(clean.clone()) {
            out.push(clean);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple_cash_core::{CompactNote, SUITE_PQ_STARK_BLAKE3, TOKEN_VERSION_V1};

    fn test_token_with_gateway(fed_id: Hash32, gateway_url: &str) -> String {
        let tok = TokenV1 {
            version: TOKEN_VERSION_V1,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            fed_id,
            gateway_url: gateway_url.to_string(),
            memo: "test".to_string(),
            notes: vec![CompactNote {
                tree_id: 0,
                leaf_index: 0,
                amount: 10_000,
                secret: [0x42; 32],
                lock_desc: None,
            }],
        };
        tok.encode_string().unwrap()
    }

    fn temp_wallet_path(label: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "scruple_ecash_session_{label}_{}_{}",
            std::process::id(),
            random_id("t")
        ));
        fs::create_dir_all(&dir).unwrap();
        let wallet_path = dir.join("wallet.json");
        (dir, wallet_path)
    }

    #[test]
    fn extract_host_and_gateway_validation_handle_multibyte_utf8_without_panicking() {
        // Multibyte UTF-8 characters crossing byte offsets 7, 8, and 16.
        let cases = [
            "aaaaaaébcdefghijklm",         // 2-byte 'é' spans 6..8 (crosses 7)
            "aaaaaaaébcdefghijklm",        // 2-byte 'é' spans 7..9 (crosses 8)
            "aaaaaaaaaaaaaaaébcdef",       // 2-byte 'é' spans 15..17 (crosses 16)
            "日本語テスト文字列データ",    // 3-byte chars crossing 7, 8, 16
            "🚀🚀🚀🚀🚀",                  // 4-byte emoji
            "a🚀🚀🚀🚀🚀",                 // 4-byte emoji crossing 7, 8, 16
            "https://日本語.example/path", // valid scheme + non-ASCII host
            "http://é.example:8080",       // non-ASCII host under http
        ];
        for raw in cases {
            let _ = extract_host(raw);
            assert!(
                validate_single_gateway_url(raw).is_err(),
                "expected invalid gateway URL for '{raw}'"
            );
            assert!(
                validate_untrusted_token_gateway_url(raw).is_err(),
                "expected untrusted gateway URL rejection for '{raw}'"
            );
        }
    }

    #[test]
    fn validate_single_gateway_url_allows_local_http_but_rejects_userinfo() {
        assert_eq!(
            validate_single_gateway_url("http://127.0.0.1:8080/").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            validate_single_gateway_url("http://localhost:8080").unwrap(),
            "http://localhost:8080"
        );
        assert_eq!(
            validate_single_gateway_url("https://mint.scruple.money/").unwrap(),
            "https://mint.scruple.money"
        );

        for bad in [
            "http://user@127.0.0.1:8080",
            "https://user:pass@mint.scruple.money",
            "https://mint.scruple.money@127.0.0.1",
            "https://@mint.scruple.money",
            "https://mint.scruple.money\\@127.0.0.1",
            "ftp://mint.scruple.money",
            "https://",
            "https://mint.scruple.money:0",
            "https://mint.scruple.money:99999",
            "https://[::1",
        ] {
            assert!(
                validate_single_gateway_url(bad).is_err(),
                "expected validate_single_gateway_url to reject '{bad}'"
            );
        }
    }

    #[test]
    fn validate_untrusted_token_gateway_url_blocks_ssrf_targets_and_allows_public_https() {
        let rejected = [
            // Plain HTTP
            "http://mint.scruple.money",
            "http://93.184.216.34",
            "http://127.0.0.1:8080",
            // Userinfo in authority
            "https://user@mint.scruple.money",
            "https://user:pass@mint.scruple.money",
            "https://mint.scruple.money@127.0.0.1",
            "https://@mint.scruple.money",
            // Local / internal hostnames (including uppercase & trailing dot)
            "https://localhost",
            "https://LOCALHOST:8443",
            "https://localhost.",
            "https://sub.localhost",
            "https://mint.local",
            "https://mint.local.",
            "https://metadata.google.internal",
            "https://mint.internal.",
            // Loopback IPv4 (127.0.0.0/8)
            "https://127.0.0.1",
            "https://127.0.0.1:8443",
            "https://127.255.255.254",
            // Link-local / cloud metadata (169.254.0.0/16)
            "https://169.254.169.254",
            "https://169.254.0.1",
            // RFC1918 private (10/8, 172.16/12, 192.168/16)
            "https://10.0.0.1",
            "https://172.16.0.1",
            "https://172.31.255.254",
            "https://192.168.1.1",
            // CGNAT (100.64.0.0/10)
            "https://100.64.0.1",
            "https://100.127.255.254",
            // Unspecified (0.0.0.0/8, ::)
            "https://0.0.0.0",
            "https://0.1.2.3",
            "https://[::]",
            // IPv6 loopback, link-local, ULA, IPv4-mapped
            "https://[::1]",
            "https://[::1]:8443",
            "https://[::ffff:127.0.0.1]",
            "https://[::ffff:7f00:1]",
            "https://[::ffff:93.184.216.34]",
            "https://[fe80::1]",
            "https://[fe80::1%25eth0]",
            "https://[febf::1]",
            "https://[fc00::1]",
            "https://[fd12:3456::1]",
            // Single-label / non-canonical numeric IPv4 obfuscations
            "https://metadata",
            "https://2130706433",
            "https://0x7f000001",
            "https://127.1",
            "https://0177.0.0.1",
            "https://0x7f.0.0.1",
            // Backslash authority confusion
            "https://mint.scruple.money\\@127.0.0.1",
        ];
        for url in rejected {
            assert!(
                validate_untrusted_token_gateway_url(url).is_err(),
                "expected token auto-join URL '{url}' to be rejected"
            );
        }

        let allowed = [
            ("https://mint.scruple.money", "https://mint.scruple.money"),
            (
                "https://testmint.scruple.money:8443/",
                "https://testmint.scruple.money:8443",
            ),
            ("HTTPS://Mint.Scruple.Money/", "https://mint.scruple.money"),
            ("https://93.184.216.34", "https://93.184.216.34"),
            (
                "https://[2606:2800:220:1:248:1893:25c8:1946]:443",
                "https://[2606:2800:220:1:248:1893:25c8:1946]",
            ),
        ];
        for (input, expected) in allowed {
            assert_eq!(
                validate_untrusted_token_gateway_url(input)
                    .unwrap_or_else(|e| panic!("expected '{input}' to be allowed, got: {e}")),
                expected
            );
        }
    }

    #[test]
    fn receive_auto_join_rejects_ssrf_urls_before_any_network_call() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();

        let (tmp_dir, wallet_path) = temp_wallet_path("ssrf_guard");
        let (l1_wallet, _phrase) = L1Wallet::create_new();
        let mut session =
            EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();

        let local_http = format!("http://{addr}");
        let local_https = format!("https://{addr}");
        let bad_urls = [
            local_http.as_str(),
            local_https.as_str(),
            "http://mint.scruple.money",
            "https://user@mint.scruple.money",
            "https://localhost",
            "https://127.0.0.1",
            "https://169.254.169.254",
            "https://10.0.0.1",
            "https://192.168.1.1",
            "https://[::1]",
            "https://[::ffff:127.0.0.1]",
            "https://[fe80::1]",
        ];

        for url in bad_urls {
            let tok = test_token_with_gateway([0x77; 32], url);
            let err = session
                .receive(&tok, true)
                .expect_err(&format!("receive(auto_join=true) must reject '{url}'"));
            assert!(
                matches!(err, EcashError::InvalidToken(_)),
                "expected InvalidToken for '{url}', got {err:?}"
            );
        }

        // Verify zero connections ever reached the local listener.
        assert!(
            matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "receive(auto_join=true) must not open any TCP connection to blocked URLs"
        );
        assert!(session.snapshot().federations.is_empty());

        drop(session);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn auto_join_token_gateway_checks_fed_id_network_and_rolls_back_bait_and_switch() {
        use scruple_cash_core::{
            compute_federation_id, CustodyConfig, CustodyMode, FederationInfo, FederationStatus,
            FeePolicy, GuardianDescriptor, L1Policy, MintLimits, Network as CoreNetwork, TreesInfo,
            SUITE_PQ_STARK_BLAKE3,
        };
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let (tmp_dir, wallet_path) = temp_wallet_path("autojoin_internal");
        let (l1_wallet, _phrase) = L1Wallet::create_new();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let gateway_url = format!("http://{addr}");

        let make_info = |seed: u8| {
            let (cold_pk, _) = crate::crypto::generate_keypair_from_seed([seed; 32]);
            let (hot_pk, _) = crate::crypto::generate_keypair_from_seed([seed.wrapping_add(1); 32]);
            let g = GuardianDescriptor {
                guardian_id: 0,
                name: "g0".into(),
                url: gateway_url.clone(),
                mldsa65_pk: vec![seed; 1952],
                cold_master_pk: cold_pk,
                hot_master_pk: hot_pk,
            };
            let fed_id =
                compute_federation_id(1, 1, SUITE_PQ_STARK_BLAKE3, std::slice::from_ref(&g))
                    .unwrap();
            FederationInfo {
                federation_id: fed_id,
                network: CoreNetwork::Testnet,
                suite_id: SUITE_PQ_STARK_BLAKE3,
                status: FederationStatus::Active,
                migration_target_fed_id: None,
                migration_deadline_unix: None,
                custody: CustodyConfig {
                    mode: CustodyMode::SingleNodeDev,
                    threshold: 1,
                    guardians_total: 1,
                    guardians: vec![g],
                    cold_vault_addrs: vec![],
                    hot_pool_addrs: vec![],
                    hot_pool_cap_grains: 0,
                    hot_hourly_rate_limit_grains: 0,
                    hot_daily_rate_limit_grains: 0,
                    hot_refill_threshold_grains: 0,
                },
                trees: TreesInfo {
                    active_tree_id: 0,
                    retired_trees: vec![],
                },
                fees: FeePolicy {
                    swap_fee_grains: 1,
                    min_melt_fee_reserve_grains: 5_000,
                },
                limits: MintLimits {
                    min_mint_grains: 5_000,
                    max_mint_grains: 100_000_000_000,
                    min_melt_grains: 5_000,
                    max_melt_grains: 50_000_000_000,
                    max_stark_proof_bytes: 65_536,
                    max_total_deposits_grains: None,
                },
                l1_policy: L1Policy {
                    standard_confirmations: 1,
                    fast_confirmations: None,
                    fast_mint_max_grains: 0,
                    melt_batch_interval_secs: 120,
                    melt_timeout_secs: 86_400,
                    late_deposit_monitor_secs: 2_592_000,
                },
                epoch_id: 1,
                epoch_timestamp: 1_750_000_000,
                bft_epoch_seq: None,
                supported_lock_tags: vec![],
                htlc_preimage_disclosure: false,
            }
        };

        let info_a = make_info(0x11);
        let info_b = make_info(0x22);
        let body_a = serde_json::to_string(&info_a).unwrap();
        let body_b = serde_json::to_string(&info_b).unwrap();

        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done_srv = done.clone();
        listener.set_nonblocking(true).unwrap();

        let server = thread::spawn(move || {
            // Req 0: fed_id mismatch probe (GET /v1/info -> info_a)
            // Req 1: devnet network mismatch probe (GET /v1/info -> info_a)
            // Req 2: bait-and-switch probe (GET /v1/info -> info_a)
            // Req 3+: bait-and-switch join (GET /v1/info -> info_b; other endpoints -> 500)
            let mut idx = 0usize;
            while !done_srv.load(std::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut buf = [0u8; 1024];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let resp = if req.contains("GET /v1/info") {
                            let body = if idx >= 3 { &body_b } else { &body_a };
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            )
                        } else {
                            let err = r#"{"code":500,"detail":"switched"}"#;
                            format!(
                                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                err.len(),
                                err
                            )
                        };
                        let _ = stream.write_all(resp.as_bytes());
                        idx += 1;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        let mut session =
            EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
        let wrong_fed = [0x99; 32];
        assert!(matches!(
            session.auto_join_token_gateway(
                &gateway_url,
                &hex::encode(wrong_fed),
                wrong_fed,
                false
            ),
            Err(EcashError::InvalidToken(_))
        ));
        drop(session);

        let mut dev_session =
            EcashSession::open(&wallet_path, &l1_wallet, Network::Devnet, None).unwrap();
        assert!(matches!(
            dev_session.auto_join_token_gateway(
                &gateway_url,
                &hex::encode(info_a.federation_id),
                info_a.federation_id,
                false,
            ),
            Err(EcashError::InvalidArgument(_))
        ));
        drop(dev_session);

        let mut session =
            EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
        let err = session
            .auto_join_token_gateway(
                &gateway_url,
                &hex::encode(info_a.federation_id),
                info_a.federation_id,
                false,
            )
            .unwrap_err();
        assert!(
            !err.to_string().is_empty(),
            "bait-and-switch join must fail and roll back cleanly"
        );
        assert!(session.snapshot().federations.is_empty());
        assert!(session.snapshot().selected_fed_id.is_none());

        drop(session);
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        server.join().unwrap();
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn validate_resolved_gateway_ips_blocks_private_loopback_and_empty_dns() {
        assert!(validate_resolved_gateway_ips("https://mint.example", &[]).is_err());

        for bad in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            let ip: IpAddr = bad.parse().unwrap();
            assert!(
                validate_resolved_gateway_ips("https://mint.example", &[ip]).is_err(),
                "must reject resolved non-public IP {bad}"
            );
            // Mixed public + private answer must also be rejected.
            let public_ip: IpAddr = "1.1.1.1".parse().unwrap();
            assert!(
                validate_resolved_gateway_ips("https://mint.example", &[public_ip, ip]).is_err(),
                "must reject mixed public + non-public IP answer containing {bad}"
            );
        }

        // Public IPv4 and IPv6 answers pass.
        assert!(validate_resolved_gateway_ips(
            "https://mint.example",
            &[
                "1.1.1.1".parse().unwrap(),
                "2606:4700:4700::1111".parse().unwrap(),
            ]
        )
        .is_ok());

        // Public IP literal works offline via `validate_untrusted_token_gateway_url_with_dns`
        // and canonicalizes away the default HTTPS port `:443`.
        assert_eq!(
            validate_untrusted_token_gateway_url_with_dns("https://1.1.1.1:443/").unwrap(),
            "https://1.1.1.1"
        );
        assert!(validate_untrusted_token_gateway_url_with_dns("https://127.0.0.1:443").is_err());
        assert!(validate_untrusted_token_gateway_url_with_dns("http://1.1.1.1:443").is_err());
    }

    #[test]
    fn auto_join_token_gateway_rejects_and_rolls_back_unsafe_joined_guardian_urls() {
        use scruple_cash_core::{
            compute_federation_id, CustodyConfig, CustodyMode, FederationInfo, FederationStatus,
            FeePolicy, GuardianDescriptor, L1Policy, MintLimits, Network as CoreNetwork, TreesInfo,
            SUITE_PQ_STARK_BLAKE3,
        };
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let (tmp_dir, wallet_path) = temp_wallet_path("autojoin_guardian_toctou");
        let (l1_wallet, _phrase) = L1Wallet::create_new();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let gateway_url = format!("http://{addr}");

        let (cold_pk, _) = crate::crypto::generate_keypair_from_seed([0x31; 32]);
        let (hot_pk, _) = crate::crypto::generate_keypair_from_seed([0x32; 32]);
        // Probe returns a valid public HTTPS guardian IP literal (passes probe check offline),
        // while the joined 1-of-1 federation retains the non-public HTTP bootstrap URL,
        // exercising the post-join `guardian_urls` TOCTOU guard and rollback.
        let g = GuardianDescriptor {
            guardian_id: 0,
            name: "g0".into(),
            url: "https://1.1.1.1:443".into(),
            mldsa65_pk: vec![0x31; 1952],
            cold_master_pk: cold_pk,
            hot_master_pk: hot_pk,
        };
        let fed_id =
            compute_federation_id(1, 1, SUITE_PQ_STARK_BLAKE3, std::slice::from_ref(&g)).unwrap();
        let info = FederationInfo {
            federation_id: fed_id,
            network: CoreNetwork::Testnet,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            status: FederationStatus::Active,
            migration_target_fed_id: None,
            migration_deadline_unix: None,
            custody: CustodyConfig {
                mode: CustodyMode::SingleNodeDev,
                threshold: 1,
                guardians_total: 1,
                guardians: vec![g],
                cold_vault_addrs: vec![],
                hot_pool_addrs: vec![],
                hot_pool_cap_grains: 0,
                hot_hourly_rate_limit_grains: 0,
                hot_daily_rate_limit_grains: 0,
                hot_refill_threshold_grains: 0,
            },
            trees: TreesInfo {
                active_tree_id: 0,
                retired_trees: vec![],
            },
            fees: FeePolicy {
                swap_fee_grains: 1,
                min_melt_fee_reserve_grains: 5_000,
            },
            limits: MintLimits {
                min_mint_grains: 5_000,
                max_mint_grains: 100_000_000_000,
                min_melt_grains: 5_000,
                max_melt_grains: 50_000_000_000,
                max_stark_proof_bytes: 65_536,
                max_total_deposits_grains: None,
            },
            l1_policy: L1Policy {
                standard_confirmations: 1,
                fast_confirmations: None,
                fast_mint_max_grains: 0,
                melt_batch_interval_secs: 120,
                melt_timeout_secs: 86_400,
                late_deposit_monitor_secs: 2_592_000,
            },
            epoch_id: 1,
            epoch_timestamp: 1_750_000_000,
            bft_epoch_seq: None,
            supported_lock_tags: vec![],
            htlc_preimage_disclosure: false,
        };
        let info_body = serde_json::to_string(&info).unwrap();

        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done_srv = done.clone();
        listener.set_nonblocking(true).unwrap();

        let server = thread::spawn(move || {
            while !done_srv.load(std::sync::atomic::Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut buf = [0u8; 1024];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let resp = if req.contains("GET /v1/info") {
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                info_body.len(),
                                info_body
                            )
                        } else {
                            let err = r#"{"code":500,"detail":"root unavailable"}"#;
                            format!(
                                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                err.len(),
                                err
                            )
                        };
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        let mut session =
            EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
        let err = session
            .auto_join_token_gateway(&gateway_url, &hex::encode(fed_id), fed_id, true)
            .unwrap_err();
        assert!(!err.to_string().is_empty());
        assert!(session.snapshot().federations.is_empty());
        assert!(session.snapshot().selected_fed_id.is_none());

        drop(session);
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        server.join().unwrap();
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn auto_join_n_gt_1_rejects_internal_guardian_before_any_tcp_connection() {
        use scruple_cash_core::{
            compute_federation_id, CustodyConfig, CustodyMode, FederationInfo, FederationStatus,
            FeePolicy, GuardianDescriptor, L1Policy, MintLimits, Network as CoreNetwork, TreesInfo,
            SUITE_PQ_STARK_BLAKE3,
        };
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::thread;

        let (tmp_dir, wallet_path) = temp_wallet_path("autojoin_n2_ssrf_canary");
        let (l1_wallet, _phrase) = L1Wallet::create_new();

        // Internal canary listener representing a private RPC/metadata service that MUST NEVER
        // receive a single TCP connection during `auto_join_token_gateway`.
        let canary_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let canary_addr = canary_listener.local_addr().unwrap();
        canary_listener.set_nonblocking(true).unwrap();
        let canary_hits = Arc::new(AtomicUsize::new(0));
        let canary_hits_srv = Arc::clone(&canary_hits);

        let bootstrap_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let bootstrap_addr = bootstrap_listener.local_addr().unwrap();
        bootstrap_listener.set_nonblocking(true).unwrap();
        let bootstrap_url = format!("http://{bootstrap_addr}");

        let make_guardian = |id: u8, seed: u8, url: String| {
            let (cold_pk, _) = crate::crypto::generate_keypair_from_seed([seed; 32]);
            let (hot_pk, _) = crate::crypto::generate_keypair_from_seed([seed.wrapping_add(1); 32]);
            GuardianDescriptor {
                guardian_id: id,
                name: format!("g{id}"),
                url,
                mldsa65_pk: vec![seed; 1952],
                cold_master_pk: cold_pk,
                hot_master_pk: hot_pk,
            }
        };

        // 3-of-3 BFT federated mint where guardian #1 advertises a forbidden loopback canary URL.
        let guardians = vec![
            make_guardian(0, 0x41, "https://1.1.1.1:443".into()),
            make_guardian(1, 0x51, format!("http://{canary_addr}")),
            make_guardian(2, 0x61, "https://1.0.0.1:443".into()),
        ];
        let fed_id = compute_federation_id(3, 3, SUITE_PQ_STARK_BLAKE3, &guardians).unwrap();
        let info = FederationInfo {
            federation_id: fed_id,
            network: CoreNetwork::Testnet,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            status: FederationStatus::Active,
            migration_target_fed_id: None,
            migration_deadline_unix: None,
            custody: CustodyConfig {
                mode: CustodyMode::FederatedXsl2Tiered,
                threshold: 3,
                guardians_total: 3,
                guardians,
                cold_vault_addrs: vec![],
                hot_pool_addrs: vec![],
                hot_pool_cap_grains: 0,
                hot_hourly_rate_limit_grains: 0,
                hot_daily_rate_limit_grains: 0,
                hot_refill_threshold_grains: 0,
            },
            trees: TreesInfo {
                active_tree_id: 0,
                retired_trees: vec![],
            },
            fees: FeePolicy {
                swap_fee_grains: 1,
                min_melt_fee_reserve_grains: 5_000,
            },
            limits: MintLimits {
                min_mint_grains: 5_000,
                max_mint_grains: 100_000_000_000,
                min_melt_grains: 5_000,
                max_melt_grains: 50_000_000_000,
                max_stark_proof_bytes: 65_536,
                max_total_deposits_grains: None,
            },
            l1_policy: L1Policy {
                standard_confirmations: 1,
                fast_confirmations: None,
                fast_mint_max_grains: 0,
                melt_batch_interval_secs: 120,
                melt_timeout_secs: 86_400,
                late_deposit_monitor_secs: 2_592_000,
            },
            epoch_id: 1,
            epoch_timestamp: 1_750_000_000,
            bft_epoch_seq: None,
            supported_lock_tags: vec![],
            htlc_preimage_disclosure: false,
        };
        let info_body = serde_json::to_string(&info).unwrap();

        let done = Arc::new(AtomicBool::new(false));
        let done_boot = Arc::clone(&done);
        let done_canary = Arc::clone(&done);

        let boot_srv = thread::spawn(move || {
            while !done_boot.load(Ordering::Relaxed) {
                match bootstrap_listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut buf = [0u8; 1024];
                        let _ = stream.read(&mut buf);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            info_body.len(),
                            info_body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        let canary_srv = thread::spawn(move || {
            while !done_canary.load(Ordering::Relaxed) {
                match canary_listener.accept() {
                    Ok((_s, _)) => {
                        canary_hits_srv.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        let mut session =
            EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
        // Allow loopback for the mock bootstrap server while enforcing strict public guardian
        // validation on all advertised guardian URLs (simulating a malicious public gateway
        // advertising an internal guardian URL in `/v1/info`).
        let err = session
            .auto_join_token_gateway_inner(
                &bootstrap_url,
                &hex::encode(fed_id),
                fed_id,
                false,
                true,
            )
            .expect_err("must reject forbidden internal guardian URL in N>1 federation");
        assert!(
            matches!(err, EcashError::InvalidToken(_)),
            "expected InvalidToken, got: {err:?}"
        );
        assert_eq!(
            canary_hits.load(Ordering::SeqCst),
            0,
            "internal canary listener MUST NOT receive any TCP connection"
        );
        assert!(session.snapshot().federations.is_empty());

        drop(session);
        done.store(true, Ordering::Relaxed);
        boot_srv.join().unwrap();
        canary_srv.join().unwrap();
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn pinned_http_get_json_rejects_redirects_without_following() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::thread;

        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_addr = target.local_addr().unwrap();
        target.set_nonblocking(true).unwrap();
        let target_hits = Arc::new(AtomicUsize::new(0));
        let target_hits_srv = Arc::clone(&target_hits);

        let redir = TcpListener::bind("127.0.0.1:0").unwrap();
        let redir_addr = redir.local_addr().unwrap();
        let redir_url = format!("http://{redir_addr}");

        let done = Arc::new(AtomicBool::new(false));
        let done_target = Arc::clone(&done);
        let target_srv = thread::spawn(move || {
            while !done_target.load(Ordering::Relaxed) {
                match target.accept() {
                    Ok((_s, _)) => {
                        target_hits_srv.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        let redir_srv = thread::spawn(move || {
            if let Ok((mut s, _)) = redir.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/v1/info\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let ep = resolve_pinned_gateway_endpoint(&redir_url, false).unwrap();
        let err = pinned_http_get_json::<serde_json::Value>(&ep, "/v1/info")
            .expect_err("302 redirect must be rejected");
        assert!(
            err.to_string().contains("HTTP 302"),
            "unexpected error: {err}"
        );
        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            0,
            "redirect target must NEVER be contacted"
        );

        done.store(true, Ordering::Relaxed);
        redir_srv.join().unwrap();
        target_srv.join().unwrap();
    }

    #[test]
    fn select_quorum_verified_info_blocks_byzantine_high_epoch_override_and_retired_active_tree() {
        use scruple_cash_core::{
            compute_federation_id, CustodyConfig, CustodyMode, FederationInfo, FederationStatus,
            FeePolicy, GuardianDescriptor, L1Policy, MintLimits, Network as CoreNetwork,
            RetiredTreeInfo, TreesInfo, SUITE_PQ_STARK_BLAKE3,
        };

        let make_guardian = |id: u8, seed: u8| {
            let (cold_pk, _) = crate::crypto::generate_keypair_from_seed([seed; 32]);
            let (hot_pk, _) = crate::crypto::generate_keypair_from_seed([seed.wrapping_add(1); 32]);
            GuardianDescriptor {
                guardian_id: id,
                name: format!("g{id}"),
                url: format!("https://1.1.1.{}:443", id + 1),
                mldsa65_pk: vec![seed; 1952],
                cold_master_pk: cold_pk,
                hot_master_pk: hot_pk,
            }
        };
        let guardians = vec![
            make_guardian(0, 0x10),
            make_guardian(1, 0x20),
            make_guardian(2, 0x30),
            make_guardian(3, 0x40),
        ];
        let fed_id = compute_federation_id(3, 4, SUITE_PQ_STARK_BLAKE3, &guardians).unwrap();
        let honest = FederationInfo {
            federation_id: fed_id,
            network: CoreNetwork::Testnet,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            status: FederationStatus::Active,
            migration_target_fed_id: None,
            migration_deadline_unix: None,
            custody: CustodyConfig {
                mode: CustodyMode::FederatedXsl2Tiered,
                threshold: 3,
                guardians_total: 4,
                guardians,
                cold_vault_addrs: vec!["txsl1zcold".into()],
                hot_pool_addrs: vec!["txsl1zhot".into()],
                hot_pool_cap_grains: 1_000_000,
                hot_hourly_rate_limit_grains: 100_000,
                hot_daily_rate_limit_grains: 500_000,
                hot_refill_threshold_grains: 50_000,
            },
            trees: TreesInfo {
                active_tree_id: 2,
                retired_trees: vec![],
            },
            fees: FeePolicy {
                swap_fee_grains: 1,
                min_melt_fee_reserve_grains: 5_000,
            },
            limits: MintLimits {
                min_mint_grains: 5_000,
                max_mint_grains: 100_000_000_000,
                min_melt_grains: 5_000,
                max_melt_grains: 50_000_000_000,
                max_stark_proof_bytes: 65_536,
                max_total_deposits_grains: None,
            },
            l1_policy: L1Policy {
                standard_confirmations: 1,
                fast_confirmations: None,
                fast_mint_max_grains: 0,
                melt_batch_interval_secs: 120,
                melt_timeout_secs: 86_400,
                late_deposit_monitor_secs: 2_592_000,
            },
            epoch_id: 5,
            epoch_timestamp: 1_750_000_000,
            bft_epoch_seq: None,
            supported_lock_tags: vec![],
            htlc_preimage_disclosure: false,
        };

        // 1. Byzantine guardian tampers fee + inflates unattested epoch_id: honest 3-of-4 quorum MUST win.
        let mut byzantine = honest.clone();
        byzantine.epoch_id = 999;
        byzantine.fees.swap_fee_grains = 50_000;
        let chosen = select_quorum_verified_info(&[
            byzantine.clone(),
            honest.clone(),
            honest.clone(),
            honest.clone(),
        ])
        .expect("3 honest guardians must form valid quorum");
        assert_eq!(chosen.fees.swap_fee_grains, 1);

        // 2. Without >= threshold (3) matching digests, selection MUST fail.
        let mut byzantine2 = honest.clone();
        byzantine2.custody.cold_vault_addrs = vec!["txsl1zevil".into()];
        assert!(
            select_quorum_verified_info(&[honest.clone(), honest.clone(), byzantine, byzantine2])
                .is_err(),
            "fewer than threshold agreeing guardians must be rejected"
        );

        // 3. `validate_single_autojoin_info` MUST reject active_tree_id listed in retired_trees.
        let mut bad_tree = honest;
        bad_tree.trees.retired_trees.push(RetiredTreeInfo {
            tree_id: 2,
            final_root: [0xAB; 32],
            leaf_count: 10,
            retired_at_epoch: 4,
            sunset_unix: 1_800_000_000,
        });
        assert!(validate_single_autojoin_info(
            &bad_tree,
            Network::Testnet,
            &hex::encode(fed_id),
            fed_id,
            "https://1.1.1.1"
        )
        .is_err());
    }

    #[test]
    fn resolve_pinned_gateway_endpoint_canonicalizes_url_aliases() {
        let a = resolve_pinned_gateway_endpoint("https://1.1.1.1", true).unwrap();
        let b = resolve_pinned_gateway_endpoint("https://1.1.1.1:443/", true).unwrap();
        let c = resolve_pinned_gateway_endpoint("HTTPS://1.1.1.1:443", true).unwrap();
        let d = resolve_pinned_gateway_endpoint("https://1.1.1.1/", true).unwrap();
        assert_eq!(a.normalized_url, "https://1.1.1.1");
        assert_eq!(b.normalized_url, a.normalized_url);
        assert_eq!(c.normalized_url, a.normalized_url);
        assert_eq!(d.normalized_url, a.normalized_url);

        let custom = resolve_pinned_gateway_endpoint("HTTPS://1.1.1.1:8443/mint/", true).unwrap();
        assert_eq!(custom.normalized_url, "https://1.1.1.1:8443/mint");
    }

    #[test]
    fn decode_chunked_body_rejects_overflow_and_malformed_chunks_without_panicking() {
        assert_eq!(
            decode_chunked_body(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n").unwrap(),
            b"hello world"
        );
        for bad in [
            b"ffffffffffffffff\r\n".as_slice(),
            b"7fffffffffffffff\r\n".as_slice(),
            b"fffffffffffffffe\r\nab\r\n".as_slice(),
            b"5\r\nhelloXX0\r\n\r\n".as_slice(),
            b"5\r\nabc".as_slice(),
            b"nothex\r\n".as_slice(),
            b"".as_slice(),
        ] {
            assert!(
                decode_chunked_body(bad).is_err(),
                "malformed chunked input must return Err without panicking: {bad:?}"
            );
        }
    }

    #[test]
    fn parse_single_gateway_url_canonicalizes_rfc3986_paths_percent_encoding_and_ipv6() {
        // Path dot-segments, duplicate slashes, and unreserved percent-encoding all collapse identically.
        let expected = "https://1.1.1.1/mint";
        for alias in [
            "https://1.1.1.1/mint",
            "https://1.1.1.1/mint/",
            "https://1.1.1.1/mint/.",
            "https://1.1.1.1/mint//.",
            "https://1.1.1.1/x/../mint",
            "https://1.1.1.1/%6dint",
            "https://1.1.1.1/x/%2e%2e/mint/",
            "https://1.1.1.1/mint/%2e",
            "HTTPS://1.1.1.1:443///a/b/../../mint/",
        ] {
            let parsed = parse_single_gateway_url(alias).unwrap_or_else(|e| {
                panic!("expected '{alias}' to parse cleanly, got {e}");
            });
            assert_eq!(parsed.normalized, expected, "alias: {alias}");
            assert_eq!(parsed.base_path, "/mint", "alias: {alias}");
        }

        // Reserved percent-encoding keeps uppercase hex.
        let reserved = parse_single_gateway_url("https://1.1.1.1/mint/%2f/v1").unwrap();
        assert_eq!(reserved.base_path, "/mint/%2F/v1");

        // Malformed percent-encodings, control chars, and query/fragment are rejected.
        for bad in [
            "https://1.1.1.1/mint/%",
            "https://1.1.1.1/mint/%2",
            "https://1.1.1.1/mint/%ZZ",
            "https://1.1.1.1/mint/%00",
            "https://1.1.1.1/mint/%0a",
            "https://1.1.1.1/mint?foo=bar",
            "https://1.1.1.1/mint#frag",
        ] {
            assert!(
                parse_single_gateway_url(bad).is_err(),
                "malformed URL '{bad}' must be rejected"
            );
        }

        // IPv6 literals canonicalize via RFC 5952 `Ipv6Addr::to_string()`.
        let v6_a =
            parse_single_gateway_url("https://[2001:0db8:0000:0000:0000:0000:0000:0001]:443/")
                .unwrap();
        let v6_b = parse_single_gateway_url("HTTPS://[2001:DB8::1]/./").unwrap();
        let v6_c = parse_single_gateway_url("https://[2001:db8:0::0001]/a/..").unwrap();
        assert_eq!(v6_a.normalized, "https://[2001:db8::1]");
        assert_eq!(v6_b.normalized, v6_a.normalized);
        assert_eq!(v6_c.normalized, v6_a.normalized);
        assert_eq!(v6_a.host, "2001:db8::1");
    }

    #[test]
    fn deduplicate_pinned_endpoints_collapses_url_aliases_and_preserves_cdn_and_multipath_guardians(
    ) {
        // 1. URL aliases (dot-segments, duplicate slashes, percent-encoded unreserved chars,
        //    default port, uppercase, and IPv6 representations) collapse to 1 endpoint.
        let aliases: Vec<PinnedGatewayEndpoint> = [
            "https://1.1.1.1/mint",
            "https://1.1.1.1/mint/",
            "https://1.1.1.1/mint/.",
            "https://1.1.1.1:443/x/../mint",
            "https://1.1.1.1//mint",
            "https://1.1.1.1/%6dint",
        ]
        .into_iter()
        .map(|u| resolve_pinned_gateway_endpoint(u, true).unwrap())
        .collect();
        assert_eq!(deduplicate_pinned_endpoints(aliases).len(), 1);

        let v6_aliases: Vec<PinnedGatewayEndpoint> = [
            "https://[2001:0db8:0000::0001]/mint",
            "HTTPS://[2001:DB8::1]:443/x/../%6dint/",
        ]
        .into_iter()
        .map(|u| resolve_pinned_gateway_endpoint(u, true).unwrap())
        .collect();
        assert_eq!(deduplicate_pinned_endpoints(v6_aliases).len(), 1);

        // 2. Distinct hostnames sharing a CDN/reverse-proxy `(ip, port)` (SNI) remain distinct!
        let cdn_g1 = PinnedGatewayEndpoint {
            normalized_url: "https://g1.fed.example".into(),
            is_https: true,
            host: "g1.fed.example".into(),
            host_header: "g1.fed.example".into(),
            base_path: String::new(),
            pinned_addrs: vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(104, 18, 1, 1)),
                443,
            )],
        };
        let cdn_g2 = PinnedGatewayEndpoint {
            normalized_url: "https://g2.fed.example".into(),
            is_https: true,
            host: "g2.fed.example".into(),
            host_header: "g2.fed.example".into(),
            base_path: String::new(),
            pinned_addrs: vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(104, 18, 1, 1)),
                443,
            )],
        };
        let cdn_g3 = PinnedGatewayEndpoint {
            normalized_url: "https://g3.fed.example".into(),
            is_https: true,
            host: "g3.fed.example".into(),
            host_header: "g3.fed.example".into(),
            base_path: String::new(),
            pinned_addrs: vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(104, 18, 1, 1)),
                443,
            )],
        };
        assert_eq!(
            deduplicate_pinned_endpoints(vec![cdn_g1, cdn_g2, cdn_g3]).len(),
            3
        );

        // 3. Distinct canonical base paths on a shared reverse-proxy host remain distinct!
        let mp1 = resolve_pinned_gateway_endpoint("https://1.1.1.1/g1", true).unwrap();
        let mp2 = resolve_pinned_gateway_endpoint("https://1.1.1.1/g2", true).unwrap();
        let mp3 = resolve_pinned_gateway_endpoint("https://1.1.1.1/g3", true).unwrap();
        assert_eq!(deduplicate_pinned_endpoints(vec![mp1, mp2, mp3]).len(), 3);

        // 4. Distinct local/devnet ports on 127.0.0.1 remain distinct endpoints.
        let l1 = resolve_pinned_gateway_endpoint("http://127.0.0.1:18081", false).unwrap();
        let l2 = resolve_pinned_gateway_endpoint("http://127.0.0.1:18082", false).unwrap();
        let l3 = resolve_pinned_gateway_endpoint("http://127.0.0.1:18083", false).unwrap();
        assert_eq!(deduplicate_pinned_endpoints(vec![l1, l2, l3]).len(), 3);
    }

    #[test]
    fn auto_join_and_quorum_reject_url_aliases_and_allow_cdn_and_distinct_path_guardians() {
        use scruple_cash_core::{
            compute_federation_id, CustodyConfig, CustodyMode, FederationInfo, FederationStatus,
            FeePolicy, GuardianDescriptor, L1Policy, MintLimits, Network as CoreNetwork, TreesInfo,
            SUITE_PQ_STARK_BLAKE3,
        };
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let make_guardian = |id: u8, url: String, seed: u8| {
            let (cold_pk, _) = crate::crypto::generate_keypair_from_seed([seed; 32]);
            let (hot_pk, _) = crate::crypto::generate_keypair_from_seed([seed.wrapping_add(1); 32]);
            GuardianDescriptor {
                guardian_id: id,
                name: format!("g{id}"),
                url,
                mldsa65_pk: vec![seed; 1952],
                cold_master_pk: cold_pk,
                hot_master_pk: hot_pk,
            }
        };
        let make_info = |guardians: Vec<GuardianDescriptor>| {
            let fed_id = compute_federation_id(3, 4, SUITE_PQ_STARK_BLAKE3, &guardians).unwrap();
            FederationInfo {
                federation_id: fed_id,
                network: CoreNetwork::Testnet,
                suite_id: SUITE_PQ_STARK_BLAKE3,
                status: FederationStatus::Active,
                migration_target_fed_id: None,
                migration_deadline_unix: None,
                custody: CustodyConfig {
                    mode: CustodyMode::FederatedXsl2Tiered,
                    threshold: 3,
                    guardians_total: 4,
                    guardians,
                    cold_vault_addrs: vec!["txsl1zcold".into()],
                    hot_pool_addrs: vec!["txsl1zhot".into()],
                    hot_pool_cap_grains: 1_000_000,
                    hot_hourly_rate_limit_grains: 100_000,
                    hot_daily_rate_limit_grains: 500_000,
                    hot_refill_threshold_grains: 50_000,
                },
                trees: TreesInfo {
                    active_tree_id: 1,
                    retired_trees: vec![],
                },
                fees: FeePolicy {
                    swap_fee_grains: 1,
                    min_melt_fee_reserve_grains: 5_000,
                },
                limits: MintLimits {
                    min_mint_grains: 5_000,
                    max_mint_grains: 100_000_000_000,
                    min_melt_grains: 5_000,
                    max_melt_grains: 50_000_000_000,
                    max_stark_proof_bytes: 65_536,
                    max_total_deposits_grains: None,
                },
                l1_policy: L1Policy {
                    standard_confirmations: 1,
                    fast_confirmations: None,
                    fast_mint_max_grains: 0,
                    melt_batch_interval_secs: 120,
                    melt_timeout_secs: 86_400,
                    late_deposit_monitor_secs: 2_592_000,
                },
                epoch_id: 1,
                epoch_timestamp: 1_750_000_000,
                bft_epoch_seq: None,
                supported_lock_tags: vec![],
                htlc_preimage_disclosure: false,
            }
        };

        // 1. End-to-end auto-join rejects a malicious server advertising URL aliases (`/mint`,
        //    `/mint/.`, `/x/../mint`, `/%6dint`) to inflate a 3-of-4 quorum.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let aliased_info = make_info(vec![
            make_guardian(0, format!("{base_url}/mint"), 0x11),
            make_guardian(1, format!("{base_url}/mint/."), 0x22),
            make_guardian(2, format!("{base_url}/x/../mint"), 0x33),
            make_guardian(3, format!("{base_url}/%6dint"), 0x44),
        ]);
        let aliased_fed_id = aliased_info.federation_id;
        let body = serde_json::to_vec(&aliased_info).unwrap();
        let srv = thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req);
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(hdr.as_bytes());
                let _ = s.write_all(&body);
            }
        });

        let (tmp_dir, wallet_path) = temp_wallet_path("url_alias_quorum");
        let (l1_wallet, _) = L1Wallet::create_new();
        let mut session =
            EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
        let err = session
            .auto_join_token_gateway_inner(
                &base_url,
                &hex::encode(aliased_fed_id),
                aliased_fed_id,
                false,
                false,
            )
            .expect_err("aliased guardian URLs must be rejected");
        assert!(
            err.to_string()
                .contains("duplicate or aliased guardian URL"),
            "unexpected error: {err}"
        );
        srv.join().unwrap();
        drop(session);
        let _ = fs::remove_dir_all(&tmp_dir);

        // 2. Quorum voting collapses aliased source URLs to 1 vote and ignores unadvertised URLs.
        let multipath_info = make_info(vec![
            make_guardian(0, "https://fed.example.com/g1".into(), 0x11),
            make_guardian(1, "https://fed.example.com/g2".into(), 0x22),
            make_guardian(2, "https://fed.example.com/g3".into(), 0x33),
            make_guardian(3, "https://fed.example.com/g4".into(), 0x44),
        ]);
        let alias_votes = vec![
            ("https://fed.example.com/g1".into(), multipath_info.clone()),
            (
                "https://fed.example.com/g1/.".into(),
                multipath_info.clone(),
            ),
            (
                "https://fed.example.com/x/../g1".into(),
                multipath_info.clone(),
            ),
            (
                "https://fed.example.com//%671".into(),
                multipath_info.clone(),
            ),
            (
                "https://fed.example.com/unadvertised".into(),
                multipath_info.clone(),
            ),
        ];
        assert!(
            select_quorum_verified_info_from_sources(&alias_votes).is_err(),
            "aliased and unadvertised URLs must collapse to 1 vote (< threshold 3)"
        );

        // 3. Legitimate multi-path guardians (`/g1`, `/g2`, `/g3`) advertised by distinct
        //    guardians satisfy the 3-of-4 quorum!
        let multipath_votes = vec![
            ("https://fed.example.com/g1".into(), multipath_info.clone()),
            ("https://fed.example.com/g2".into(), multipath_info.clone()),
            ("https://fed.example.com/g3".into(), multipath_info.clone()),
        ];
        assert!(
            select_quorum_verified_info_from_sources(&multipath_votes).is_ok(),
            "distinct canonical guardian paths must satisfy 3-of-4 quorum"
        );

        // 4. Legitimate CDN/SNI guardians (distinct hostnames sharing an IP:port) satisfy quorum!
        let cdn_info = make_info(vec![
            make_guardian(0, "https://g1.cdn-fed.example".into(), 0x51),
            make_guardian(1, "https://g2.cdn-fed.example".into(), 0x52),
            make_guardian(2, "https://g3.cdn-fed.example".into(), 0x53),
            make_guardian(3, "https://g4.cdn-fed.example".into(), 0x54),
        ]);
        let cdn_votes = vec![
            ("https://g1.cdn-fed.example".into(), cdn_info.clone()),
            ("https://g2.cdn-fed.example".into(), cdn_info.clone()),
            ("https://g3.cdn-fed.example".into(), cdn_info.clone()),
        ];
        assert!(
            select_quorum_verified_info_from_sources(&cdn_votes).is_ok(),
            "distinct CDN/SNI guardian hostnames must satisfy 3-of-4 quorum"
        );

        // 5. Duplicate IPv6 aliases in `FederationInfo` are rejected by quorum validation.
        let v6_dup_info = make_info(vec![
            make_guardian(0, "https://[2001:0db8::1]".into(), 0x61),
            make_guardian(1, "https://[2001:db8:0:0::1]:443/".into(), 0x62),
            make_guardian(2, "https://[2001:db8::2]".into(), 0x63),
            make_guardian(3, "https://[2001:db8::3]".into(), 0x64),
        ]);
        assert!(
            select_quorum_verified_info(&[
                v6_dup_info.clone(),
                v6_dup_info.clone(),
                v6_dup_info.clone()
            ])
            .is_err(),
            "duplicate IPv6 guardian aliases in FederationInfo must be rejected"
        );
    }

    #[test]
    fn resolve_with_timeout_fn_enforces_deadline_and_cooldown_without_starving_other_hosts() {
        let slow_host = format!("slow-{}.invalid", random_id("dns"));
        let start = Instant::now();
        let err = resolve_with_timeout_fn(
            &slow_host,
            Duration::from_millis(50),
            "https://slow.example",
            || {
                std::thread::sleep(Duration::from_millis(250));
                Ok(vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    443,
                )])
            },
        )
        .expect_err("slow DNS lookup must time out");
        let elapsed = start.elapsed();
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err}"
        );
        assert!(
            elapsed < Duration::from_millis(1000),
            "timeout helper took too long: {elapsed:?}"
        );

        // Immediate repeat for the timed-out host MUST fail fast via cooldown without spawning
        // another thread or holding another permit.
        let cd_start = Instant::now();
        let cd_err = resolve_with_timeout_fn(
            &slow_host,
            Duration::from_secs(5),
            "https://slow.example",
            || {
                panic!("cooldown must short-circuit before invoking resolver");
            },
        )
        .expect_err("timed-out host must be in cooldown");
        assert!(
            cd_err.to_string().contains("cooling down"),
            "unexpected cooldown error: {cd_err}"
        );
        assert!(cd_start.elapsed() < Duration::from_millis(100));

        // Per-host concurrency cap (`MAX_CONCURRENT_DNS_PER_HOST = 2`) blocks a 3rd lookup for
        // the same host while an unrelated host STILL resolves immediately.
        let busy_host = format!("busy-{}.invalid", random_id("dns"));
        let other_host = format!("good-{}.invalid", random_id("dns"));
        let p1 = DnsLookupPermit::try_acquire(&busy_host).unwrap();
        let p2 = DnsLookupPermit::try_acquire(&busy_host).unwrap();
        let per_host_err = DnsLookupPermit::try_acquire(&busy_host)
            .err()
            .expect("3rd concurrent lookup for same host must be rejected");
        assert!(per_host_err.to_string().contains("too many concurrent DNS"));

        let ok_addrs = resolve_with_timeout_fn(
            &other_host,
            Duration::from_secs(1),
            "https://good.example",
            || {
                Ok(vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    443,
                )])
            },
        )
        .expect("unrelated host must resolve cleanly while another host is capped");
        assert_eq!(ok_addrs.len(), 1);
        drop(p1);
        drop(p2);
    }

    #[test]
    fn rekey_wallet_and_ecash_passphrase_roundtrip_and_crash_recovery() {
        let (tmp_dir, wallet_path) = temp_wallet_path("rekey_atomic_l2");
        let (l1_wallet, _phrase) = L1Wallet::create_new();
        l1_wallet.save(&wallet_path).expect("save plaintext L1");

        // Create eCash store + outgoing.enc on Testnet, then close session before combined rekey.
        {
            let session =
                EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
            let rec = OutgoingTokenRecord {
                id: "out_1".into(),
                fed_id: "aa".repeat(32),
                amount_grains: 50_000,
                fee_grains: 1,
                memo: "rekey test".into(),
                token: "scashAtest".into(),
                tree_id: 1,
                leaf_indices: vec![0],
                nullifiers_hex: vec!["bb".repeat(32)],
                created_unix: 1_750_000_000,
                status: super::super::types::OutgoingTokenStatus::Unclaimed,
                send_counter: None,
                has_lock_descriptor: false,
            };
            save_outgoing(session.dir(), &[rec], None).unwrap();
        }

        // 1. Encrypt both L1 and eCash atomically (None -> "pass1").
        let count =
            rekey_wallet_and_ecash_passphrase(&wallet_path, &l1_wallet, None, Some("pass1"))
                .expect("combined encrypt");
        assert_eq!(count, 1);
        assert!(!has_pending_rekey(&wallet_path));
        assert!(L1Wallet::is_encrypted_file(&wallet_path).unwrap());
        let loaded_l1 = L1Wallet::load(&wallet_path, Some("pass1")).unwrap();
        assert_eq!(loaded_l1.keys[0].address, l1_wallet.keys[0].address);

        {
            let sess =
                EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, Some("pass1"))
                    .expect("ecash opens with pass1");
            let snap = sess.snapshot();
            assert_eq!(snap.outgoing_tokens.len(), 1);
            assert_eq!(snap.outgoing_tokens[0].id, "out_1");
            // Legacy outgoing.enc has been transparently migrated into encrypted wallet.json.
            assert!(!sess.dir().join(OUTGOING_FILE).exists());
        }

        // 2. Rekey "pass1" -> "pass2", verifying old passphrase is rejected afterwards.
        rekey_wallet_and_ecash_passphrase(&wallet_path, &l1_wallet, Some("pass1"), Some("pass2"))
            .expect("rekey pass1 -> pass2");
        assert!(L1Wallet::load(&wallet_path, Some("pass1")).is_err());
        assert!(L1Wallet::load(&wallet_path, Some("pass2")).is_ok());
        assert!(
            EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, Some("pass1")).is_err()
        );

        // 3. Simulate a mid-commit crash where eCash `wallet.json` already moved to "pass3",
        //    while a legacy `outgoing.enc` and L1 `wallet.json` are still staged under a `Committing` journal.
        let seed_fp = l1_wallet.ecash_seed_fingerprint_12hex().unwrap().unwrap();
        let net_dir = ecash_network_dir(&wallet_path, &seed_fp, Network::Testnet);
        let stage_dir = net_dir.join(".rekey-stage.crashsim");
        ensure_private_dir(&stage_dir).unwrap();

        let ecash_data = WalletStore::new(&net_dir, Some("pass2".into()))
            .load()
            .unwrap();
        let legacy_rec = OutgoingTokenRecord {
            id: "out_1".into(),
            fed_id: "aa".repeat(32),
            amount_grains: 50_000,
            fee_grains: 1,
            memo: "rekey test".into(),
            token: "scashAtest".into(),
            tree_id: 1,
            leaf_indices: vec![0],
            nullifiers_hex: vec!["bb".repeat(32)],
            created_unix: 1_750_000_000,
            status: super::super::types::OutgoingTokenStatus::Unclaimed,
            send_counter: None,
            has_lock_descriptor: false,
        };

        // Stage all 3 files with "pass3".
        WalletStore::new(&stage_dir, Some("pass3".into()))
            .save(&ecash_data)
            .unwrap();
        save_outgoing(&stage_dir, &[legacy_rec], Some("pass3")).unwrap();
        let staged_ecash_wallet = stage_dir.join(WALLET_STATE_FILE);
        let staged_outgoing = stage_dir.join(OUTGOING_FILE);
        let staged_l1 = tmp_dir.join(".wallet.json.rekey-crashsim");
        l1_wallet.save_encrypted(&staged_l1, "pass3").unwrap();

        let journal = RekeyJournal {
            version: 1,
            phase: RekeyJournalPhase::Committing,
            entries: vec![
                RekeyJournalEntry {
                    staged_path: staged_ecash_wallet.clone(),
                    target_path: net_dir.join(WALLET_STATE_FILE),
                    blake3_hex: blake3_file_hex(&staged_ecash_wallet).unwrap(),
                },
                RekeyJournalEntry {
                    staged_path: staged_outgoing.clone(),
                    target_path: net_dir.join(OUTGOING_FILE),
                    blake3_hex: blake3_file_hex(&staged_outgoing).unwrap(),
                },
                RekeyJournalEntry {
                    staged_path: staged_l1.clone(),
                    target_path: canonicalize_wallet_path(&wallet_path),
                    blake3_hex: blake3_file_hex(&staged_l1).unwrap(),
                },
            ],
            staging_dirs: vec![stage_dir.clone()],
        };
        let journal_path = wallet_rekey_journal_path(&wallet_path);
        write_rekey_journal(&journal_path, &journal).unwrap();

        // Simulate crash AFTER first rename (eCash wallet.json moved, outgoing.enc & L1 still staged).
        fs::rename(&staged_ecash_wallet, net_dir.join(WALLET_STATE_FILE)).unwrap();
        assert!(has_pending_rekey(&wallet_path));

        // Recovery rolls forward the remaining entries cleanly!
        assert_eq!(
            recover_pending_rekey(&wallet_path).unwrap(),
            RekeyRecoveryStatus::RolledForward
        );
        assert!(!has_pending_rekey(&wallet_path));
        assert!(L1Wallet::load(&wallet_path, Some("pass3")).is_ok());
        {
            let mut sess =
                EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, Some("pass3"))
                    .expect("ecash opens cleanly after crash roll-forward");
            // Deduplicated against migrated sent_tokens (still 1 record, zero duplicates!).
            assert_eq!(sess.snapshot().outgoing_tokens.len(), 1);
            // Also verify `rekey_in_place` roundtrip using the persistent journal.
            sess.rekey_in_place(Some("pass4")).expect("rekey_in_place");
        }
        assert!(
            EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, Some("pass4")).is_ok()
        );

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn federation_info_supports_lock_tag_and_quorum_digest_rolling_upgrade_compat() {
        use scruple_cash_core::{
            compute_federation_id, CustodyConfig, CustodyMode, FederationInfo, FederationStatus,
            FeePolicy, GuardianDescriptor, L1Policy, MintLimits, Network as CoreNetwork, TreesInfo,
            LOCK_TAG_P2PK, SUITE_PQ_STARK_BLAKE3,
        };

        let make_guardian = |id: u8, seed: u8| {
            let (cold_pk, _) = crate::crypto::generate_keypair_from_seed([seed; 32]);
            let (hot_pk, _) = crate::crypto::generate_keypair_from_seed([seed.wrapping_add(1); 32]);
            GuardianDescriptor {
                guardian_id: id,
                name: format!("g{id}"),
                url: format!("https://g{id}.fed.example"),
                mldsa65_pk: vec![seed; 1952],
                cold_master_pk: cold_pk,
                hot_master_pk: hot_pk,
            }
        };
        let guardians = vec![
            make_guardian(0, 0x10),
            make_guardian(1, 0x20),
            make_guardian(2, 0x30),
            make_guardian(3, 0x40),
        ];
        let fed_id = compute_federation_id(3, 4, SUITE_PQ_STARK_BLAKE3, &guardians).unwrap();
        let legacy = FederationInfo {
            federation_id: fed_id,
            network: CoreNetwork::Testnet,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            status: FederationStatus::Active,
            migration_target_fed_id: None,
            migration_deadline_unix: None,
            custody: CustodyConfig {
                mode: CustodyMode::FederatedXsl2Tiered,
                threshold: 3,
                guardians_total: 4,
                guardians,
                cold_vault_addrs: vec!["txsl1zcold".into()],
                hot_pool_addrs: vec!["txsl1zhot".into()],
                hot_pool_cap_grains: 1_000_000,
                hot_hourly_rate_limit_grains: 100_000,
                hot_daily_rate_limit_grains: 500_000,
                hot_refill_threshold_grains: 50_000,
            },
            trees: TreesInfo {
                active_tree_id: 1,
                retired_trees: vec![],
            },
            fees: FeePolicy {
                swap_fee_grains: 1,
                min_melt_fee_reserve_grains: 5_000,
            },
            limits: MintLimits {
                min_mint_grains: 5_000,
                max_mint_grains: 100_000_000_000,
                min_melt_grains: 5_000,
                max_melt_grains: 50_000_000_000,
                max_stark_proof_bytes: 65_536,
                max_total_deposits_grains: None,
            },
            l1_policy: L1Policy {
                standard_confirmations: 1,
                fast_confirmations: None,
                fast_mint_max_grains: 0,
                melt_batch_interval_secs: 120,
                melt_timeout_secs: 86_400,
                late_deposit_monitor_secs: 2_592_000,
            },
            epoch_id: 1,
            epoch_timestamp: 1_750_000_000,
            bft_epoch_seq: None,
            supported_lock_tags: vec![],
            htlc_preimage_disclosure: false,
        };

        // 1. Legacy empty supported_lock_tags implicitly supports [0x01, 0x02] only.
        assert!(legacy.supports_lock_tag(LOCK_TAG_P2PK));
        assert!(legacy.supports_lock_tag(LOCK_TAG_HTLC));
        assert!(!legacy.supports_lock_tag(LOCK_TAG_HTLC_SHA256));
        assert!(!legacy.supports_lock_tag(0x04));

        let mut disabled = legacy.clone();
        disabled.supported_lock_tags = vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC];
        assert!(!disabled.supports_lock_tag(LOCK_TAG_HTLC_SHA256));

        let mut enabled = legacy.clone();
        enabled.supported_lock_tags = vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256];
        assert!(enabled.supports_lock_tag(LOCK_TAG_P2PK));
        assert!(enabled.supports_lock_tag(LOCK_TAG_HTLC));
        assert!(enabled.supports_lock_tag(LOCK_TAG_HTLC_SHA256));
        assert!(!enabled.supports_lock_tag(0x04));

        // 2. Canonical digest normalizes empty -> [1, 2] and sorts/dedups tags.
        assert_eq!(
            federation_info_quorum_digest(&legacy, true),
            federation_info_quorum_digest(&disabled, true)
        );
        let mut unsorted_enabled = enabled.clone();
        unsorted_enabled.supported_lock_tags = vec![
            LOCK_TAG_HTLC_SHA256,
            LOCK_TAG_P2PK,
            LOCK_TAG_HTLC,
            LOCK_TAG_HTLC,
        ];
        assert_eq!(
            federation_info_quorum_digest(&enabled, true),
            federation_info_quorum_digest(&unsorted_enabled, true)
        );
        assert_ne!(
            federation_info_quorum_digest(&disabled, true),
            federation_info_quorum_digest(&enabled, true)
        );

        // 3. Rolling upgrade: 2 legacy ([]) + 1 upgraded-disabled ([1, 2]) agree on effective [1, 2].
        let rolling = select_quorum_verified_info_from_sources(&[
            ("https://g0.fed.example".into(), legacy.clone()),
            ("https://g1.fed.example".into(), legacy.clone()),
            ("https://g2.fed.example".into(), disabled.clone()),
            ("https://g3.fed.example".into(), enabled.clone()),
        ])
        .expect("3-of-4 rolling-upgrade quorum should agree on [1, 2]");
        assert!(!rolling.supports_lock_tag(LOCK_TAG_HTLC_SHA256));

        // 4. Byzantine spoofing: 1 guardian advertising [1, 2, 3] cannot form quorum with 2 disabled.
        assert!(select_quorum_verified_info_from_sources(&[
            ("https://g0.fed.example".into(), enabled.clone()),
            ("https://g1.fed.example".into(), disabled.clone()),
            ("https://g2.fed.example".into(), disabled.clone()),
        ])
        .is_err());

        // 5. Once >= 3 guardians enable 0x03, quorum advertises 0x03.
        let quorum_enabled = select_quorum_verified_info_from_sources(&[
            ("https://g0.fed.example".into(), disabled),
            ("https://g1.fed.example".into(), enabled.clone()),
            ("https://g2.fed.example".into(), enabled.clone()),
            ("https://g3.fed.example".into(), unsorted_enabled),
        ])
        .expect("3-of-4 enabled quorum should advertise 0x03");
        assert!(quorum_enabled.supports_lock_tag(LOCK_TAG_HTLC_SHA256));
    }

    #[test]
    fn sub_seed_ecash_session_open_reopen_golden_vector_and_isolation() {
        use scruple_cash_core::{
            derive_multisig_keypair, derive_note_secret, derive_send_note_secret,
        };
        use scruple_cash_wallet::USER_LOCK_SQISIGN_ACCOUNT;

        let (tmp_dir, wallet_path) = temp_wallet_path("sip0003_subseed_session");

        // 1. SIP-0003 §3.6 Vector A (master = [0x11; 64], slot 1) canonical envelope.
        let vector_a_slot1_token = "xslsubAAQEAAABWn92CGnkCjd5NnzggqBeK-VCu4gHnmEUoxdy41lWLnFqzkd39vEQDiKW2KiwXiFR9dQGTaC92OHe0ypmtXupYToe9lA";
        let sub_a1 = L1Wallet::from_sub_seed(vector_a_slot1_token, 1)
            .expect("import SIP-0003 Vector A slot 1 L1 wallet");
        assert!(sub_a1.is_sub_seed());
        assert_eq!(sub_a1.subseed_index(), Some(1));
        assert!(sub_a1.mnemonic_entropy_hex.is_none());

        // Fresh initialization MUST succeed (never WalletMissingMnemonic).
        let session_a1 = EcashSession::open(&wallet_path, &sub_a1, Network::Testnet, None)
            .expect("EcashSession::open must succeed for SIP-0003 sub-seed wallet");
        assert!(session_a1.is_sub_seed());
        assert_eq!(session_a1.subseed_index(), Some(1));
        assert!(session_a1.wallet.is_sub_seed());
        assert_eq!(session_a1.wallet.subseed_index(), Some(1));
        assert!(session_a1.wallet.mnemonic_opt().is_none());
        assert!(session_a1.wallet.mnemonic().is_empty());

        // Verify sidecar root seed & derived eCash note secrets match SIP-0003 §3.6 Vector A slot 1.
        let fed_id = [0xAAu8; 32];
        let root_a1 = session_a1.wallet.data().resolve_root_seed().unwrap();
        let note_secret = derive_note_secret(&root_a1, &fed_id, 0, 0);
        assert_eq!(
            hex::encode(*note_secret),
            "4558e160691a3d7d4d816896e3d456ad603efb015535efd235a95c56efecddf5"
        );
        let send_secret = derive_send_note_secret(&root_a1, &fed_id, 0, 0);
        assert_eq!(
            hex::encode(*send_secret),
            "c201372935b57b9214df78bfdc7ea64d2b53bd9562fbf0751fe25490948c21f4"
        );
        let (expected_pk, _) = derive_multisig_keypair(&root_a1, USER_LOCK_SQISIGN_ACCOUNT, 0);
        assert_eq!(session_a1.sqisign_pubkey(), expected_pk);

        // Verify persisted sidecar JSON contains subseed_index=1 and NEVER contains a mnemonic.
        let sidecar_dir = session_a1.dir().to_path_buf();
        let raw_disk = fs::read_to_string(sidecar_dir.join(WALLET_STATE_FILE)).unwrap();
        assert!(raw_disk.contains("\"subseed_index\": 1"));
        assert!(!raw_disk.contains("\"mnemonic\""));
        drop(session_a1);

        // Reopen from disk MUST succeed and preserve sub-seed identity & derived secrets.
        let reopened_a1 = EcashSession::open(&wallet_path, &sub_a1, Network::Testnet, None)
            .expect("EcashSession::open reopen from disk must succeed for sub-seed wallet");
        assert!(reopened_a1.is_sub_seed());
        assert_eq!(reopened_a1.subseed_index(), Some(1));
        assert!(reopened_a1.wallet.is_sub_seed());
        assert_eq!(reopened_a1.wallet.subseed_index(), Some(1));
        assert_eq!(reopened_a1.sqisign_pubkey(), expected_pk);
        let reopened_root = reopened_a1.wallet.data().resolve_root_seed().unwrap();
        assert_eq!(
            hex::encode(*derive_note_secret(&reopened_root, &fed_id, 0, 0)),
            "4558e160691a3d7d4d816896e3d456ad603efb015535efd235a95c56efecddf5"
        );
        drop(reopened_a1);

        // 2. Primary mnemonic wallet (SIP-0003 §3.6 Vector B) vs its derived sub-seed slot 1:
        //    primary fingerprint & session remain unchanged, and sub-seed session is disjoint!
        let phrase_b = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let primary = L1Wallet::from_mnemonic(phrase_b, 1).expect("primary Vector B wallet");
        let fp_primary = primary.ecash_seed_fingerprint_12hex().unwrap().unwrap();
        let expected_fp_primary = {
            let mut h = blake3::Hasher::new();
            h.update(b"scruple-ecash-seed-fp-v1");
            h.update(primary.master_seed_bytes().unwrap().unwrap().as_slice());
            hex::encode(&h.finalize().as_bytes()[..6])
        };
        assert_eq!(fp_primary, expected_fp_primary);

        let tok_b1 = primary.derive_sub_seed_token(1).unwrap();
        let sub_b1 = L1Wallet::from_sub_seed(&tok_b1, 1).unwrap();
        let fp_sub_b1 = sub_b1.ecash_seed_fingerprint_12hex().unwrap().unwrap();
        assert_ne!(fp_primary, fp_sub_b1);

        let sess_primary =
            EcashSession::open(&wallet_path, &primary, Network::Testnet, None).unwrap();
        assert!(!sess_primary.is_sub_seed());
        assert_eq!(sess_primary.subseed_index(), None);
        assert_eq!(sess_primary.wallet.mnemonic_opt(), Some(phrase_b));

        let sess_sub_b1 =
            EcashSession::open(&wallet_path, &sub_b1, Network::Testnet, None).unwrap();
        assert!(sess_sub_b1.is_sub_seed());
        assert_eq!(sess_sub_b1.subseed_index(), Some(1));
        assert_ne!(sess_primary.dir(), sess_sub_b1.dir());
        assert_ne!(sess_primary.sqisign_pubkey(), sess_sub_b1.sqisign_pubkey());

        let primary_secret = derive_note_secret(
            &sess_primary.wallet.data().resolve_root_seed().unwrap(),
            &fed_id,
            0,
            0,
        );
        let sub_b1_secret = derive_note_secret(
            &sess_sub_b1.wallet.data().resolve_root_seed().unwrap(),
            &fed_id,
            0,
            0,
        );
        assert_ne!(*primary_secret, *sub_b1_secret);
        drop(sess_primary);
        drop(sess_sub_b1);

        // 3. Combined L1 + eCash encrypted rekey and in-place rekey MUST work for sub-seed wallets.
        let sub_wallet_path = tmp_dir.join("sub_b1_wallet.json");
        sub_b1.save(&sub_wallet_path).unwrap();
        {
            let s = EcashSession::open(&sub_wallet_path, &sub_b1, Network::Testnet, None).unwrap();
            assert!(s.is_sub_seed());
            assert_eq!(s.subseed_index(), Some(1));
        }
        let rekeyed =
            rekey_wallet_and_ecash_passphrase(&sub_wallet_path, &sub_b1, None, Some("sub-pass-1"))
                .expect("combined rekey for sub-seed wallet");
        assert_eq!(rekeyed, 1);
        assert!(
            EcashSession::open(&sub_wallet_path, &sub_b1, Network::Testnet, None).is_err(),
            "plaintext open must fail after encryption"
        );
        {
            let mut s = EcashSession::open(
                &sub_wallet_path,
                &sub_b1,
                Network::Testnet,
                Some("sub-pass-1"),
            )
            .expect("encrypted reopen of sub-seed eCash session");
            assert!(s.is_sub_seed());
            assert_eq!(s.subseed_index(), Some(1));
            s.rekey_in_place(Some("sub-pass-2"))
                .expect("in-place rekey of sub-seed eCash session");
        }
        let s2 = EcashSession::open(
            &sub_wallet_path,
            &sub_b1,
            Network::Testnet,
            Some("sub-pass-2"),
        )
        .expect("reopen after in-place rekey");
        assert!(s2.is_sub_seed());
        assert_eq!(s2.subseed_index(), Some(1));
        drop(s2);

        // 4. Corrupt in-memory sub-seed wallets MUST be rejected cleanly.
        let mut bad_idx0 = sub_a1.clone();
        bad_idx0.subseed_index = Some(0);
        assert!(EcashSession::open(&wallet_path, &bad_idx0, Network::Testnet, None).is_err());

        let mut bad_missing_seed = sub_a1.clone();
        bad_missing_seed.master_seed_hex = None;
        assert!(
            EcashSession::open(&wallet_path, &bad_missing_seed, Network::Testnet, None).is_err()
        );

        let mut bad_zero_seed = sub_a1.clone();
        bad_zero_seed.master_seed_hex = Some("00".repeat(64));
        assert!(EcashSession::open(&wallet_path, &bad_zero_seed, Network::Testnet, None).is_err());

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}

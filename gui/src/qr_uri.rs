//! Cross-platform Scruple QR payload & payment URI codecs for on-chain (Saving),
//! eCash (Spending), and mint onboarding in `scruple-gui`.
//!
//! Compatible with `scruple-android` (`ScrupleQrParser`), `scruple-pay`, and SIP-0002
//! (`scashA...` bearer tokens & `scruple-ecash:` checkout payment requests).

use scruple::crypto::{parse_address_for_network, Hash32};
use scruple::ecash::{
    decode_token_preview, normalize_mint_url, parse_mint_urls, strip_prefix_ignore_ascii_case,
    MAX_MEMO_LEN,
};
use scruple::multisig_qr::{ChunkedQrAssembler, XSLMS_PREFIX};
use scruple::params::Network;
use zeroize::Zeroizing;

use crate::{format_xsl_plain, parse_scruples};

/// Format a canonical on-chain Scruple payment QR payload:
/// - Plain address when `amount_grains` is `None` or `Some(0)` (smallest QR, universal support).
/// - `scruple:<address>?amount=<trimmed_xsl>` when `amount_grains` is `Some(g > 0)`.
pub fn format_chain_payment_uri(address: &str, amount_grains: Option<u64>) -> String {
    let clean = address.trim();
    match amount_grains {
        Some(g) if g > 0 => format!("scruple:{clean}?amount={}", format_xsl_plain(g)),
        _ => clean.to_string(),
    }
}

/// Decoded on-chain Scruple QR payload (raw address or `scruple:<addr>?amount=<xsl>` URI).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedChainQr {
    pub address: String,
    pub version: u8,
    pub addr_hash: Hash32,
    pub is_legacy: bool,
    pub amount_grains: Option<u64>,
    pub amount_input: Option<String>,
}

/// Structured error from [`parse_chain_payment_qr`], including cross-type scan detection so the
/// UI can guide users who accidentally scan an eCash token or multisig code in an on-chain field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainQrError {
    Empty,
    IsEcashToken(Zeroizing<String>),
    IsAnimatedQrChunk,
    IsEcashRequest(ParsedEcashRequest),
    IsMultisigPayload,
    WrongNetwork(String),
    InvalidAmount(String),
    InvalidAddress(String),
}

impl ChainQrError {
    pub fn user_message(&self) -> String {
        match self {
            Self::Empty => "Scanned QR code is empty.".into(),
            Self::IsEcashToken(_) => {
                "That's an eCash payment code — switch to Receive → Spending to claim it.".into()
            }
            Self::IsAnimatedQrChunk => {
                "That's an animated QR code (eCash payment or Shared Vault) — scan it in Receive → Spending or Shared Vaults."
                    .into()
            }
            Self::IsEcashRequest(_) => {
                "That's an eCash payment request — switch to Send → Spending to pay it.".into()
            }
            Self::IsMultisigPayload => {
                "That's a Shared Vault pairing code — scan it in the Shared Vaults tab.".into()
            }
            Self::WrongNetwork(msg) => msg.clone(),
            Self::InvalidAmount(msg) => msg.clone(),
            Self::InvalidAddress(_) => {
                "That doesn't look like a valid Scruple on-chain address.".into()
            }
        }
    }
}

/// Decoded ScruplePay / SIP-0002 eCash payment request URI:
/// `scruple-ecash:<64-hex-fed-id>?amount=<grains>[&mint=<url>][&memo=<memo>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEcashRequest {
    pub fed_id: String,
    pub amount_grains: u64,
    pub mint_url: Option<String>,
    pub memo: Option<String>,
}

/// Classification of a non-token QR scanned inside Receive → Spending (eCash).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NonEcashQrHint {
    ChainAddress(ParsedChainQr),
    EcashRequest(ParsedEcashRequest),
    MultisigPayload,
    WrongNetworkChain(String),
    Unknown,
}

impl NonEcashQrHint {
    pub fn user_message(&self) -> String {
        match self {
            Self::ChainAddress(_) => {
                "That's an on-chain Saving address — switch to Send → Saving to send to it.".into()
            }
            Self::EcashRequest(_) => {
                "That's an eCash payment request — switch to Send → Spending to pay it.".into()
            }
            Self::MultisigPayload => {
                "That's a Shared Vault pairing code — scan it in the Shared Vaults tab.".into()
            }
            Self::WrongNetworkChain(msg) => msg.clone(),
            Self::Unknown => "Scanned QR is not a valid eCash payment code.".into(),
        }
    }
}

/// Returns `true` if `s` starts with an explicit on-chain payment URI scheme
/// (`scruple:`, `scruples:`, or `xsl:`), excluding legacy `xsl1:`/`xsl2:` addresses.
pub fn has_chain_uri_scheme(s: &str) -> bool {
    let trimmed = s.trim();
    strip_prefix_ignore_ascii_case(trimmed, "scruple:").is_some()
        || strip_prefix_ignore_ascii_case(trimmed, "scruples:").is_some()
        || strip_prefix_ignore_ascii_case(trimmed, "xsl:").is_some()
}

fn strip_chain_uri_scheme(body: &str) -> &str {
    let after = strip_prefix_ignore_ascii_case(body, "scruple:")
        .or_else(|| strip_prefix_ignore_ascii_case(body, "scruples:"))
        .or_else(|| strip_prefix_ignore_ascii_case(body, "xsl:"));
    match after {
        Some(rest) => rest.strip_prefix("//").unwrap_or(rest).trim(),
        None => body.trim(),
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Safe UTF-8 percent-decoder. When `plus_as_space` is `true` (query parameter values),
/// `'+'` decodes to `' '` per `application/x-www-form-urlencoded`.
fn percent_decode_safe(input: &str, plus_as_space: bool) -> String {
    if !input.contains('%') && (!plus_as_space || !input.contains('+')) {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

fn is_multisig_qr_string(s: &str) -> bool {
    let trimmed = s.trim();
    if ChunkedQrAssembler::is_chunk_frame(trimmed) {
        return false;
    }
    let prefix = format!("{XSLMS_PREFIX}:");
    strip_prefix_ignore_ascii_case(trimmed, &prefix).is_some()
}

/// Parse an on-chain Scruple QR payload (raw Bech32m, legacy hex `xsl1:`/`xsl2:`, or
/// `scruple:<addr>[?amount=<xsl>]` payment URI) and validate against `expected_network`.
pub fn parse_chain_payment_qr(
    raw: &str,
    expected_network: Network,
) -> Result<ParsedChainQr, ChainQrError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ChainQrError::Empty);
    }
    if ChunkedQrAssembler::is_chunk_frame(trimmed) {
        return Err(ChainQrError::IsAnimatedQrChunk);
    }
    if is_multisig_qr_string(trimmed) {
        return Err(ChainQrError::IsMultisigPayload);
    }
    if let Some(req) = parse_ecash_request_qr(trimmed) {
        return Err(ChainQrError::IsEcashRequest(req));
    }
    if decode_token_preview(trimmed).is_ok() {
        return Err(ChainQrError::IsEcashToken(Zeroizing::new(
            trimmed.to_string(),
        )));
    }

    let (raw_body, raw_query) = match trimmed.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (trimmed, None),
    };
    let stripped = strip_chain_uri_scheme(raw_body.trim());
    let address = percent_decode_safe(stripped, false).trim().to_string();
    if address.is_empty() {
        return Err(ChainQrError::InvalidAddress("empty address".into()));
    }

    let (version, addr_hash, is_legacy) = parse_address_for_network(&address, expected_network)
        .map_err(|e| {
            if e.contains("address network mismatch") {
                ChainQrError::WrongNetwork(e)
            } else {
                ChainQrError::InvalidAddress(e)
            }
        })?;

    let mut amount_grains = None;
    let mut amount_input = None;
    if let Some(query) = raw_query {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let Some((raw_k, raw_v)) = pair.split_once('=') else {
                continue;
            };
            let key = percent_decode_safe(raw_k, true);
            if key.trim().eq_ignore_ascii_case("amount") {
                let val = percent_decode_safe(raw_v, true);
                let val = val.trim();
                if !val.is_empty() {
                    let grains = parse_scruples(val).map_err(|_| {
                        ChainQrError::InvalidAmount(format!(
                            "QR code contains an invalid amount ({val:?})."
                        ))
                    })?;
                    if grains == 0 {
                        return Err(ChainQrError::InvalidAmount(
                            "QR code amount must be greater than 0.".into(),
                        ));
                    }
                    amount_grains = Some(grains);
                    amount_input = Some(format_xsl_plain(grains));
                }
            }
        }
    }

    Ok(ParsedChainQr {
        address,
        version,
        addr_hash,
        is_legacy,
        amount_grains,
        amount_input,
    })
}

/// If the user typed or pasted a complete `scruple:...` / `xsl:...` payment URI into an address
/// field, extract the validated address (and optional amount) cleanly without touching partial input.
pub fn maybe_extract_chain_uri_input(
    raw: &str,
    expected_network: Network,
) -> Option<ParsedChainQr> {
    if !has_chain_uri_scheme(raw) {
        return None;
    }
    parse_chain_payment_qr(raw, expected_network).ok()
}

/// Parse a `scruple-ecash:<64-hex-fed-id>?amount=<grains>[&mint=<url>][&memo=<memo>]` payment
/// request URI (as produced by `scruple-pay` checkout QR codes).
pub fn parse_ecash_request_qr(raw: &str) -> Option<ParsedEcashRequest> {
    let trimmed = raw.trim();
    let rest = strip_prefix_ignore_ascii_case(trimmed, "scruple-ecash:")?;
    let rest = rest.strip_prefix("//").unwrap_or(rest).trim();
    let (raw_fed, raw_query) = rest.split_once('?')?;
    let fed_id = raw_fed.trim().to_ascii_lowercase();
    if fed_id.len() != 64 || !fed_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }

    let mut amount_grains: Option<u64> = None;
    let mut mint_url: Option<String> = None;
    let mut memo: Option<String> = None;

    for pair in raw_query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let Some((raw_k, raw_v)) = pair.split_once('=') else {
            continue;
        };
        let key = percent_decode_safe(raw_k, true);
        let val = percent_decode_safe(raw_v, true);
        let val = val.trim();
        if val.is_empty() {
            continue;
        }
        if key.trim().eq_ignore_ascii_case("amount") {
            let parsed = val.parse::<u64>().ok()?;
            if parsed == 0 {
                return None;
            }
            amount_grains = Some(parsed);
        } else if key.trim().eq_ignore_ascii_case("mint") {
            if let Some(clean_url) = normalize_mint_url(val) {
                mint_url = Some(clean_url);
            }
        } else if key.trim().eq_ignore_ascii_case("memo") {
            let clean: String = val
                .chars()
                .filter(|c| !c.is_control())
                .take(MAX_MEMO_LEN)
                .collect();
            let mut bounded = clean;
            while bounded.len() > MAX_MEMO_LEN {
                bounded.pop();
            }
            if !bounded.is_empty() {
                memo = Some(bounded);
            }
        }
    }

    Some(ParsedEcashRequest {
        fed_id,
        amount_grains: amount_grains?,
        mint_url,
        memo,
    })
}

/// Classify a QR payload that failed `decode_token_preview` inside Receive → Spending so the
/// scanner can offer clear guidance instead of a generic error.
pub fn classify_non_ecash_qr(raw: &str, expected_network: Network) -> NonEcashQrHint {
    let trimmed = raw.trim();
    if is_multisig_qr_string(trimmed) {
        return NonEcashQrHint::MultisigPayload;
    }
    if let Some(req) = parse_ecash_request_qr(trimmed) {
        return NonEcashQrHint::EcashRequest(req);
    }
    match parse_chain_payment_qr(trimmed, expected_network) {
        Ok(parsed) => NonEcashQrHint::ChainAddress(parsed),
        Err(ChainQrError::WrongNetwork(msg)) => NonEcashQrHint::WrongNetworkChain(msg),
        Err(_) => NonEcashQrHint::Unknown,
    }
}

/// Extract one or more validated `http(s)://` mint guardian URLs from a scanned QR payload
/// (raw `https://…` URL list or the `mint=` parameter of a `scruple-ecash:` checkout request).
/// Returns `None` for non-URL payloads (on-chain addresses, bearer tokens, multisig payloads,
/// arbitrary text, or `scruple-ecash:` requests lacking a valid `mint=` URL).
pub fn parse_mint_urls_qr(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if strip_prefix_ignore_ascii_case(trimmed, "scruple-ecash:").is_some() {
        return parse_ecash_request_qr(trimmed).and_then(|req| req.mint_url);
    }
    let candidates = parse_mint_urls(trimmed);
    if candidates.is_empty() {
        return None;
    }
    let mut validated = Vec::with_capacity(candidates.len());
    for cand in candidates {
        let normalized = normalize_mint_url(&cand)?;
        if !validated.contains(&normalized) {
            validated.push(normalized);
        }
    }
    if validated.is_empty() {
        None
    } else {
        Some(validated.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple::crypto::{format_address, format_address_bech32m};
    use scruple::params::{ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1};

    fn sample_mainnet_bech32m() -> (Hash32, String) {
        let hash = [0x42u8; 32];
        let addr = format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &hash);
        (hash, addr)
    }

    fn sample_testnet_bech32m() -> (Hash32, String) {
        let hash = [0x77u8; 32];
        let addr = format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &hash);
        (hash, addr)
    }

    #[test]
    fn chain_uri_format_and_parse_roundtrip_with_and_without_amount() {
        let (hash, addr) = sample_mainnet_bech32m();

        // Plain address when no amount
        let plain = format_chain_payment_uri(&addr, None);
        assert_eq!(plain, addr);
        let p = parse_chain_payment_qr(&plain, Network::Mainnet).unwrap();
        assert_eq!(p.address, addr);
        assert_eq!(p.version, ADDR_VERSION_SQISIGN_L1);
        assert_eq!(p.addr_hash, hash);
        assert!(!p.is_legacy);
        assert_eq!(p.amount_grains, None);
        assert_eq!(p.amount_input, None);

        // Payment URI with amount
        let uri = format_chain_payment_uri(&addr, Some(150_000_000));
        assert_eq!(uri, format!("scruple:{addr}?amount=1.5"));
        let p2 = parse_chain_payment_qr(&uri, Network::Mainnet).unwrap();
        assert_eq!(p2.address, addr);
        assert_eq!(p2.amount_grains, Some(150_000_000));
        assert_eq!(p2.amount_input.as_deref(), Some("1.5"));

        // Case-insensitive scheme + // + extra params
        let variant = format!("  SCRUPLE://{addr}?label=Coffee&AMOUNT=0.0025  ");
        let p3 = parse_chain_payment_qr(&variant, Network::Mainnet).unwrap();
        assert_eq!(p3.address, addr);
        assert_eq!(p3.amount_grains, Some(250_000));
        assert_eq!(p3.amount_input.as_deref(), Some("0.0025"));

        // xsl: scheme preserves legacy xsl1: and xsl2: prefixes intact
        let legacy_v1 = format_address(ADDR_VERSION_SQISIGN_L1, &hash);
        let p_leg1 = parse_chain_payment_qr(&legacy_v1, Network::Mainnet).unwrap();
        assert_eq!(p_leg1.address, legacy_v1);
        assert!(p_leg1.is_legacy);

        let legacy_v2 = format_address(ADDR_VERSION_MULTISIG_SQISIGN_L1, &hash);
        let uri_leg2 = format!("xsl:{legacy_v2}?amount=2");
        let p_leg2 = parse_chain_payment_qr(&uri_leg2, Network::Mainnet).unwrap();
        assert_eq!(p_leg2.address, legacy_v2);
        assert_eq!(p_leg2.version, ADDR_VERSION_MULTISIG_SQISIGN_L1);
        assert_eq!(p_leg2.amount_grains, Some(200_000_000));
        assert_eq!(p_leg2.amount_input.as_deref(), Some("2"));
    }

    #[test]
    fn chain_qr_detects_wrong_network_and_cross_type_payloads() {
        let (_, testnet_addr) = sample_testnet_bech32m();
        let err = parse_chain_payment_qr(&testnet_addr, Network::Mainnet).unwrap_err();
        assert!(matches!(err, ChainQrError::WrongNetwork(_)));

        // Multisig payload rejected with clear type error, while `xslms1:c:` animated chunk
        // frames are flagged as IsAnimatedQrChunk (not misclassified as Shared Vault pairing).
        let ms_err = parse_chain_payment_qr("xslms1:i:AAAA", Network::Mainnet).unwrap_err();
        assert_eq!(ms_err, ChainQrError::IsMultisigPayload);
        let chunk_err =
            parse_chain_payment_qr("xslms1:c:ab12:1/3:scashAaaaa", Network::Mainnet).unwrap_err();
        assert_eq!(chunk_err, ChainQrError::IsAnimatedQrChunk);

        // eCash request URI detected as IsEcashRequest
        let fed = "ab".repeat(32);
        let ecash_req = format!(
            "scruple-ecash:{fed}?amount=500000&mint=https%3A%2F%2Fmint.scruple.money&memo=Latte+Order"
        );
        let req_err = parse_chain_payment_qr(&ecash_req, Network::Mainnet).unwrap_err();
        match req_err {
            ChainQrError::IsEcashRequest(r) => {
                assert_eq!(r.fed_id, fed);
                assert_eq!(r.amount_grains, 500_000);
                assert_eq!(r.mint_url.as_deref(), Some("https://mint.scruple.money"));
                assert_eq!(r.memo.as_deref(), Some("Latte Order"));
            }
            other => panic!("expected IsEcashRequest, got {other:?}"),
        }

        // Invalid amount rejected
        let (_, main_addr) = sample_mainnet_bech32m();
        let bad_amt = format!("scruple:{main_addr}?amount=0");
        assert!(matches!(
            parse_chain_payment_qr(&bad_amt, Network::Mainnet),
            Err(ChainQrError::InvalidAmount(_))
        ));
    }

    #[test]
    fn ecash_request_and_non_ecash_classification_work() {
        let (_, main_addr) = sample_mainnet_bech32m();
        let hint =
            classify_non_ecash_qr(&format!("scruple:{main_addr}?amount=1"), Network::Mainnet);
        assert!(matches!(hint, NonEcashQrHint::ChainAddress(_)));

        let fed = "cd".repeat(32);
        let req_uri =
            format!("scruple-ecash:{fed}?amount=100000000&mint=https%3A%2F%2Fmint.example.com");
        let parsed = parse_ecash_request_qr(&req_uri).expect("parse ecash request");
        assert_eq!(parsed.fed_id, fed);
        assert_eq!(parsed.amount_grains, 100_000_000);
        assert_eq!(parsed.mint_url.as_deref(), Some("https://mint.example.com"));
        assert_eq!(
            parse_mint_urls_qr(&req_uri).as_deref(),
            Some("https://mint.example.com")
        );
        assert_eq!(
            parse_mint_urls_qr("https://mint.scruple.money/"),
            Some("https://mint.scruple.money".into())
        );
        assert_eq!(
            parse_mint_urls_qr(
                "https://g1.mint.example/, http://127.0.0.1:8080/mint\nHTTPS://G1.MINT.EXAMPLE"
            ),
            Some("https://g1.mint.example\nhttp://127.0.0.1:8080/mint".into())
        );

        // Non-URL payloads and `scruple-ecash:` URIs without valid `mint=` must return None
        let req_no_mint = format!("scruple-ecash:{fed}?amount=100000000&memo=NoMint");
        assert_eq!(parse_mint_urls_qr(&req_no_mint), None);
        let req_bad_mint = format!("scruple-ecash:{fed}?amount=100000000&mint=not-a-url");
        assert_eq!(parse_mint_urls_qr(&req_bad_mint), None);
        assert_eq!(parse_mint_urls_qr(&main_addr), None);
        assert_eq!(
            parse_mint_urls_qr(&format!("scruple:{main_addr}?amount=1")),
            None
        );
        assert_eq!(parse_mint_urls_qr("scashAabcd1234"), None);
        assert_eq!(parse_mint_urls_qr("xslms1:i:AAAA"), None);
        assert_eq!(parse_mint_urls_qr("hello world"), None);
        assert_eq!(parse_mint_urls_qr("visit https://mint.scruple.money"), None);
        assert_eq!(parse_mint_urls_qr("https://"), None);
        assert_eq!(parse_mint_urls_qr("ftp://mint.scruple.money"), None);
        assert_eq!(parse_mint_urls_qr("https://user@mint.scruple.money"), None);
        assert_eq!(parse_mint_urls_qr("https://mint.scruple.money?foo=1"), None);

        let hint2 = classify_non_ecash_qr(&req_uri, Network::Mainnet);
        assert!(matches!(hint2, NonEcashQrHint::EcashRequest(_)));
        assert_eq!(
            classify_non_ecash_qr("xslms1:p:abc", Network::Mainnet),
            NonEcashQrHint::MultisigPayload
        );
        assert_eq!(
            classify_non_ecash_qr("xslms1:c:ab12:1/3:scashAaaaa", Network::Mainnet),
            NonEcashQrHint::Unknown
        );
    }
}

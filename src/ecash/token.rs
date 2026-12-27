use scruple_cash_core::{
    compute_commitment, compute_note_id, compute_nullifier, Hash32, LockDescriptor, TokenV1,
    BEARER_LOCK_HASH, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256, LOCK_TAG_P2PK,
};

use super::error::EcashError;
use super::types::TokenPreview;

const TOKEN_URI_PREFIXES: &[&str] = &[
    "scruple://ecash/",
    "scruple:ecash:",
    "scruple:",
    "ecash:",
    "scash:",
];

/// Strip `prefix` from `input` case-insensitively (ASCII), returning the remainder.
pub fn strip_prefix_ignore_ascii_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    let head = input.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        input.get(prefix.len()..)
    } else {
        None
    }
}

/// Strip surrounding whitespace and any supported URI prefix (`scruple://ecash/`, `scruple:ecash:`,
/// `scruple:`, `ecash:`, `scash:`) from a raw token input string.
pub fn normalize_token_input(raw_input: &str) -> Result<String, EcashError> {
    let mut s = raw_input.trim();
    loop {
        let mut stripped = false;
        for prefix in TOKEN_URI_PREFIXES {
            if let Some(rest) = strip_prefix_ignore_ascii_case(s, prefix) {
                s = rest.trim_start_matches('/').trim();
                stripped = true;
                break;
            }
        }
        if !stripped {
            break;
        }
    }
    if s.is_empty() {
        return Err(EcashError::InvalidToken("token input is empty".into()));
    }
    Ok(s.to_string())
}

/// Canonical SIP-0002 lock type name for a decoded [`LockDescriptor`].
pub fn lock_descriptor_type_name(desc: &LockDescriptor) -> &'static str {
    match desc {
        LockDescriptor::P2pk(_) => "p2pk",
        LockDescriptor::Htlc(_) => "htlc",
        LockDescriptor::HtlcSha256(_) => "htlc_sha256",
    }
}

/// Human-readable label for a conditional lock wire tag (e.g. `0x01`, `0x02`, `0x03`).
pub fn format_lock_tag_name(tag: u8) -> String {
    match tag {
        LOCK_TAG_P2PK => "p2pk (0x01)".to_string(),
        LOCK_TAG_HTLC => "htlc (0x02)".to_string(),
        LOCK_TAG_HTLC_SHA256 => "htlc_sha256 (0x03)".to_string(),
        other => format!("0x{other:02x}"),
    }
}

/// Human-readable one-line summary for a decoded [`LockDescriptor`].
pub fn format_lock_descriptor_summary(desc: &LockDescriptor) -> String {
    match desc {
        LockDescriptor::P2pk(p) => {
            if p.locktime > 0 {
                format!("p2pk (0x01, locktime={})", p.locktime)
            } else {
                "p2pk (0x01)".to_string()
            }
        }
        LockDescriptor::Htlc(h) => format!(
            "htlc (BLAKE3, 0x02, digest={}, locktime={})",
            hex::encode(h.htlc_digest),
            h.locktime
        ),
        LockDescriptor::HtlcSha256(h) => format!(
            "htlc_sha256 (SHA-256 / Lightning, 0x03, digest={}, locktime={})",
            hex::encode(h.htlc_digest),
            h.locktime
        ),
    }
}

/// Decode a `scashA...` bearer token (or URI-prefixed variant) offline with zero network calls.
pub fn decode_token_preview(raw_input: &str) -> Result<TokenPreview, EcashError> {
    let normalized = normalize_token_input(raw_input)?;
    let parsed =
        TokenV1::decode_string(&normalized).map_err(|e| EcashError::InvalidToken(e.to_string()))?;
    let total_amount_grains = parsed
        .notes
        .iter()
        .try_fold(0u64, |acc, n| acc.checked_add(n.amount))
        .ok_or_else(|| EcashError::InvalidToken("token note amounts overflow u64".into()))?;
    let mut lock_descriptors = Vec::new();
    for note in &parsed.notes {
        if let Some(raw) = &note.lock_desc {
            let desc = LockDescriptor::from_bytes(raw)
                .map_err(|e| EcashError::InvalidToken(e.to_string()))?;
            lock_descriptors.push(desc);
        }
    }
    let has_lock_descriptor = !lock_descriptors.is_empty();

    Ok(TokenPreview {
        version: parsed.version,
        suite_id: parsed.suite_id,
        fed_id: hex::encode(parsed.fed_id),
        gateway_url: parsed.gateway_url,
        memo: parsed.memo,
        note_count: parsed.notes.len(),
        total_amount_grains,
        has_lock_descriptor,
        lock_descriptors,
        normalized_token: normalized,
    })
}

/// Compute `(tree_id, leaf_indices, nullifiers)` for all notes inside a decoded `TokenV1`.
pub(crate) fn compute_token_nullifiers(
    token: &TokenV1,
) -> Result<(u32, Vec<u32>, Vec<Hash32>), EcashError> {
    let Some(first) = token.notes.first() else {
        return Err(EcashError::InvalidToken("token contains no notes".into()));
    };
    let tree_id = first.tree_id;
    let mut leaf_indices = Vec::with_capacity(token.notes.len());
    let mut nullifiers = Vec::with_capacity(token.notes.len());

    for note in &token.notes {
        let lock_hash = match &note.lock_desc {
            Some(raw) => LockDescriptor::from_bytes(raw)
                .map_err(|e| EcashError::InvalidToken(e.to_string()))?
                .lock_hash(),
            None => BEARER_LOCK_HASH,
        };
        let note_id = compute_note_id(&note.secret);
        let cm = compute_commitment(
            &token.fed_id,
            note.tree_id,
            note.amount,
            &lock_hash,
            &note_id,
        )
        .map_err(|e| EcashError::InvalidToken(e.to_string()))?;
        let nf = compute_nullifier(&token.fed_id, note.tree_id, &cm, &note.secret);
        leaf_indices.push(note.leaf_index);
        nullifiers.push(nf);
    }

    Ok((tree_id, leaf_indices, nullifiers))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_token_input_handles_multibyte_utf8_across_prefix_boundaries() {
        // Construct strings whose multibyte UTF-8 characters straddle byte offsets
        // 6 ("ecash:" / "scash:"), 7, 8 ("scruple:"), 14 ("scruple:ecash:"), and 16 ("scruple://ecash:").
        let cases = [
            "aaaaaébcdefghijklm",       // 2-byte 'é' spans bytes 5..7 (crosses 6)
            "aaaaaaébcdefghijklm",      // 2-byte 'é' spans bytes 6..8 (crosses 7)
            "aaaaaaaébcdefghijklm",     // 2-byte 'é' spans bytes 7..9 (crosses 8)
            "aaaaaaaaaaaaaébcdefgh",    // 2-byte 'é' spans bytes 13..15 (crosses 14)
            "aaaaaaaaaaaaaaaébcdef",    // 2-byte 'é' spans bytes 15..17 (crosses 16)
            "日本語テスト文字列データ", // 3-byte chars crossing 7, 8, 14, 16
            "🚀🚀🚀🚀🚀",               // 4-byte emoji crossing 6, 7, 14
            "a🚀🚀🚀🚀🚀",              // 4-byte emoji crossing 7, 8, 16
            "scruple://ecash/🚀token",  // valid ASCII prefix followed by multibyte UTF-8
            "SCRUPLE:ECASH:日本語",     // uppercase prefix followed by multibyte UTF-8
        ];
        for raw in cases {
            let norm = normalize_token_input(raw).expect("non-empty UTF-8 input must not panic");
            assert!(!norm.is_empty());
            // Decoding invalid UTF-8 tokens must return Err(InvalidToken), never panic.
            assert!(matches!(
                decode_token_preview(raw),
                Err(EcashError::InvalidToken(_))
            ));
        }

        assert_eq!(
            normalize_token_input("  SCRUPLE://ECASH/scashAtest  ").unwrap(),
            "scashAtest"
        );
        assert_eq!(
            normalize_token_input("scruple://ecash/🚀token").unwrap(),
            "🚀token"
        );
    }

    #[test]
    fn decode_token_preview_and_nullifiers_support_htlc_sha256_0x03() {
        use scruple_cash_core::{
            compute_htlc_digest, compute_htlc_sha256_digest, CompactNote, HtlcLock, HtlcSha256Lock,
            P2pkLock, DOMAIN_HTLC_SHA256, PK_LEN, SUITE_PQ_STARK_BLAKE3, TOKEN_VERSION_V1,
        };

        // Cross-check SIP-0002 / BOLT-11 plain SHA-256 test vectors.
        let zeros_digest = compute_htlc_sha256_digest(&[0x00u8; 32]);
        assert_eq!(
            hex::encode(zeros_digest),
            "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925"
        );
        let bolt11_preimage: [u8; 32] = core::array::from_fn(|i| i as u8);
        let bolt11_payment_hash = compute_htlc_sha256_digest(&bolt11_preimage);
        assert_eq!(
            hex::encode(bolt11_payment_hash),
            "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd"
        );
        assert_ne!(bolt11_payment_hash, compute_htlc_digest(&bolt11_preimage));

        let receiver_pk = [0x22u8; PK_LEN];
        let refund_pk = [0x33u8; PK_LEN];
        let locktime = 1_800_000_600u64;
        let sha_lock = HtlcSha256Lock {
            htlc_digest: bolt11_payment_hash,
            receiver_pk,
            locktime,
            refund_pk,
        };
        let desc = LockDescriptor::HtlcSha256(sha_lock.clone());
        assert_eq!(desc.tag(), LOCK_TAG_HTLC_SHA256);
        assert_eq!(lock_descriptor_type_name(&desc), "htlc_sha256");

        // Verify 207-byte wire layout (tag 0x03) and domain-separated BLAKE3 lock_hash.
        let raw_desc = desc.to_bytes();
        assert_eq!(raw_desc.len(), 207);
        assert_eq!(raw_desc[0], LOCK_TAG_HTLC_SHA256);
        assert_eq!(LockDescriptor::from_bytes(&raw_desc).unwrap(), desc);

        let mut expected_hasher = blake3::Hasher::new();
        expected_hasher.update(DOMAIN_HTLC_SHA256);
        expected_hasher.update(&bolt11_payment_hash);
        expected_hasher.update(&receiver_pk);
        expected_hasher.update(&locktime.to_le_bytes());
        expected_hasher.update(&refund_pk);
        let expected_lock_hash = *expected_hasher.finalize().as_bytes();
        assert_eq!(sha_lock.lock_hash(), expected_lock_hash);
        assert_eq!(desc.lock_hash(), expected_lock_hash);

        // Domain separation: identical fields under 0x02 (Htlc) MUST yield a distinct lock_hash.
        let blake_lock = HtlcLock {
            htlc_digest: bolt11_payment_hash,
            receiver_pk,
            locktime,
            refund_pk,
        };
        assert_ne!(blake_lock.lock_hash(), sha_lock.lock_hash());

        // JSON serialization uses canonical `"type": "htlc_sha256"`.
        let json = serde_json::to_value(&desc).unwrap();
        assert_eq!(json["type"], "htlc_sha256");
        assert_eq!(json["htlc_digest"], hex::encode(bolt11_payment_hash));
        assert_eq!(json["locktime"], locktime);
        assert_eq!(
            serde_json::from_value::<LockDescriptor>(json).unwrap(),
            desc
        );

        // Decode a 0x03 TokenV1 and verify preview + nullifier calculation.
        let fed_id = [0x44u8; 32];
        let secret = [0x55u8; 32];
        let token = TokenV1 {
            version: TOKEN_VERSION_V1,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            fed_id,
            gateway_url: "https://mint.example.com".into(),
            memo: "lightning swap".into(),
            notes: vec![CompactNote {
                tree_id: 2,
                leaf_index: 7,
                amount: 50_000,
                secret,
                lock_desc: Some(raw_desc.clone()),
            }],
        };
        let encoded = token.encode_string().unwrap();
        let preview = decode_token_preview(&format!("scruple://ecash/{encoded}")).unwrap();
        assert!(preview.has_lock_descriptor);
        assert!(preview.has_htlc_lock());
        assert!(preview.has_sha256_htlc_lock());
        assert_eq!(preview.lock_descriptors, vec![desc.clone()]);
        assert_eq!(preview.total_amount_grains, 50_000);
        assert!(format_lock_descriptor_summary(&desc).contains("htlc_sha256"));
        assert!(format_lock_descriptor_summary(&desc).contains("0x03"));

        let (tid, leaves, nfs) = compute_token_nullifiers(&token).unwrap();
        assert_eq!(tid, 2);
        assert_eq!(leaves, vec![7]);
        let expected_cm = compute_commitment(
            &fed_id,
            2,
            50_000,
            &expected_lock_hash,
            &compute_note_id(&secret),
        )
        .unwrap();
        let expected_nf = compute_nullifier(&fed_id, 2, &expected_cm, &secret);
        assert_eq!(nfs, vec![expected_nf]);

        // Contrast P2PK (0x01) and BLAKE3 HTLC (0x02) preview flags.
        let p2pk_tok = TokenV1 {
            notes: vec![CompactNote {
                tree_id: 0,
                leaf_index: 0,
                amount: 10_000,
                secret: [0x66u8; 32],
                lock_desc: Some(
                    LockDescriptor::P2pk(P2pkLock {
                        receiver_pk,
                        locktime: 0,
                        refund_pk,
                    })
                    .to_bytes(),
                ),
            }],
            ..token.clone()
        };
        let p2pk_prev = decode_token_preview(&p2pk_tok.encode_string().unwrap()).unwrap();
        assert!(p2pk_prev.has_lock_descriptor);
        assert!(!p2pk_prev.has_htlc_lock());
        assert!(!p2pk_prev.has_sha256_htlc_lock());

        let htlc_tok = TokenV1 {
            notes: vec![CompactNote {
                tree_id: 0,
                leaf_index: 0,
                amount: 10_000,
                secret: [0x77u8; 32],
                lock_desc: Some(LockDescriptor::Htlc(blake_lock).to_bytes()),
            }],
            ..token.clone()
        };
        let htlc_prev = decode_token_preview(&htlc_tok.encode_string().unwrap()).unwrap();
        assert!(htlc_prev.has_lock_descriptor);
        assert!(htlc_prev.has_htlc_lock());
        assert!(!htlc_prev.has_sha256_htlc_lock());

        // Truncated 0x03 descriptor and unknown tag 0x04 MUST fail decode_token_preview.
        let truncated_tok = TokenV1 {
            notes: vec![CompactNote {
                tree_id: 0,
                leaf_index: 0,
                amount: 10_000,
                secret: [0x88u8; 32],
                lock_desc: Some(raw_desc[..100].to_vec()),
            }],
            ..token.clone()
        };
        assert!(matches!(
            decode_token_preview(&truncated_tok.encode_string().unwrap()),
            Err(EcashError::InvalidToken(_))
        ));

        let mut bad_tag_desc = raw_desc;
        bad_tag_desc[0] = 0x04;
        let bad_tag_tok = TokenV1 {
            notes: vec![CompactNote {
                tree_id: 0,
                leaf_index: 0,
                amount: 10_000,
                secret: [0x99u8; 32],
                lock_desc: Some(bad_tag_desc),
            }],
            ..token
        };
        assert!(matches!(
            decode_token_preview(&bad_tag_tok.encode_string().unwrap()),
            Err(EcashError::InvalidToken(_))
        ));
    }
}

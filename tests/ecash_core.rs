mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use scruple::crypto::{format_address, format_address_bech32m};
use scruple::ecash::{
    decode_token_preview, ecash_network_dir, normalize_token_input, parse_mint_urls,
    rekey_ecash_passphrase, CustodyMode, EcashActivityKind, EcashActivityRecord, EcashError,
    EcashSession, FederationStatus, MeltSpeed, MeltState, MintQuoteState, OutgoingTokenRecord,
    OutgoingTokenStatus, DEFAULT_SOFT_BALANCE_CAP_GRAINS, OUTGOING_FILE,
};
use scruple::params::{
    Network, ADDR_VERSION_SQISIGN_L1, DEFAULT_MAINNET_MINT_NAME, DEFAULT_MAINNET_MINT_URL,
    DEFAULT_TESTNET_MINT_NAME, DEFAULT_TESTNET_MINT_URL, DUST_FLOOR,
};
use scruple::wallet::Wallet as L1Wallet;

use scruple_cash_core::{
    CompactNote, CustodyConfig, FederationInfo, FeePolicy, GuardianDescriptor, L1Policy,
    MintLimits, MintQuote, Network as CoreNetwork, RetiredTreeInfo, TokenV1, TreesInfo,
    BEARER_LOCK_HASH, SUITE_PQ_STARK_BLAKE3, TOKEN_VERSION_V1,
};
use scruple_cash_wallet::{
    FederationRecord, PendingMeltRecord, PendingMintQuoteRecord, PendingOutputNote, WalletNote,
    WalletNoteState, WalletStore,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_wallet_path(tag: &str) -> (PathBuf, PathBuf) {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "scruple-ecash-core-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    let wallet_path = dir.join("wallet.json");
    (dir, wallet_path)
}

fn dummy_fed_record(
    fed_id: [u8; 32],
    url: &str,
    active_tree_id: u32,
    retired_trees: Vec<RetiredTreeInfo>,
) -> FederationRecord {
    FederationRecord {
        info: FederationInfo {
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
                guardians: vec![GuardianDescriptor {
                    guardian_id: 0,
                    name: format!("guardian-{}", url),
                    url: url.to_string(),
                    mldsa65_pk: vec![0x01; 32],
                    cold_master_pk: [0x02; 83],
                    hot_master_pk: [0x03; 83],
                }],
                cold_vault_addrs: vec![],
                hot_pool_addrs: vec![],
                hot_pool_cap_grains: 0,
                hot_hourly_rate_limit_grains: 0,
                hot_daily_rate_limit_grains: 0,
                hot_refill_threshold_grains: 0,
            },
            trees: TreesInfo {
                active_tree_id,
                retired_trees,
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
            epoch_id: 42,
            epoch_timestamp: 1_750_000_000,
            bft_epoch_seq: None,
            supported_lock_tags: vec![],
            htlc_preimage_disclosure: false,
        },
        guardian_urls: vec![url.to_string()],
        soft_balance_cap_grains: DEFAULT_SOFT_BALANCE_CAP_GRAINS,
        cached_subtrees: BTreeMap::new(),
        last_attested_epoch_id: 42,
        last_attested_epoch_timestamp: 1_750_000_000,
    }
}

fn sample_token(fed_id: [u8; 32], gateway_url: &str, memo: &str, amounts: &[u64]) -> String {
    let notes = amounts
        .iter()
        .enumerate()
        .map(|(i, &amount)| CompactNote {
            tree_id: 0,
            leaf_index: i as u32,
            amount,
            secret: [(i as u8).wrapping_add(0x41); 32],
            lock_desc: None,
        })
        .collect();
    let token = TokenV1 {
        version: TOKEN_VERSION_V1,
        suite_id: SUITE_PQ_STARK_BLAKE3,
        fed_id,
        gateway_url: gateway_url.to_string(),
        memo: memo.to_string(),
        notes,
    };
    token.encode_string().unwrap()
}

#[test]
fn network_default_mint_url_and_ecash_supported_guards() {
    assert_eq!(
        Network::Mainnet.default_mint_url(),
        Some(DEFAULT_MAINNET_MINT_URL)
    );
    assert_eq!(
        Network::Mainnet.default_mint_url(),
        Some("https://scruple.grownostr.org")
    );
    assert_eq!(
        Network::Mainnet.default_mint_name(),
        Some(DEFAULT_MAINNET_MINT_NAME)
    );
    assert_eq!(Network::Mainnet.default_mint_name(), Some("The Nostr Mint"));
    assert_eq!(Network::Mainnet.known_mints().len(), 1);
    assert_eq!(Network::Mainnet.known_mints()[0].name, "The Nostr Mint");
    assert_eq!(
        Network::Mainnet.known_mints()[0].url,
        "https://scruple.grownostr.org"
    );
    assert!(Network::Mainnet.known_mints()[0].is_default);

    assert_eq!(
        Network::Testnet.default_mint_url(),
        Some(DEFAULT_TESTNET_MINT_URL)
    );
    assert_eq!(
        Network::Testnet.default_mint_url(),
        Some("https://testmint.scruple.money")
    );
    assert_eq!(
        Network::Testnet.default_mint_name(),
        Some(DEFAULT_TESTNET_MINT_NAME)
    );
    assert_eq!(Network::Devnet.default_mint_url(), None);
    assert_eq!(Network::Devnet.default_mint_name(), None);

    assert!(Network::Mainnet.ecash_supported());
    assert!(Network::Testnet.ecash_supported());
    assert!(Network::Devnet.ecash_supported());

    assert_eq!(Network::Mainnet.as_str(), "mainnet");
    assert_eq!(Network::Testnet.as_str(), "testnet");
    assert_eq!(Network::Devnet.as_str(), "devnet");

    assert_eq!(
        parse_mint_urls(" https://a.mint/, https://b.mint \n https://a.mint "),
        vec!["https://a.mint".to_string(), "https://b.mint".to_string()]
    );
}

#[test]
fn mainnet_session_opens_and_legacy_wallet_without_mnemonic_rejected() {
    let (tmp_dir, wallet_path) = temp_wallet_path("guards");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    // Mainnet eCash is enabled and initializes cleanly in its isolated `mainnet/` sidecar dir.
    let fp = l1_wallet.ecash_seed_fingerprint_12hex().unwrap().unwrap();
    let main_session =
        EcashSession::open(&wallet_path, &l1_wallet, Network::Mainnet, None).unwrap();
    assert_eq!(main_session.network(), Network::Mainnet);
    assert_eq!(
        main_session.dir(),
        ecash_network_dir(&wallet_path, &fp, Network::Mainnet)
    );
    drop(main_session);

    // Legacy non-HD wallet (no seed/mnemonic) is rejected on both Mainnet and Testnet.
    let legacy = L1Wallet::default();
    let err = EcashSession::open(&wallet_path, &legacy, Network::Mainnet, None).unwrap_err();
    assert!(matches!(err, EcashError::WalletMissingMnemonic));
    let err = EcashSession::open(&wallet_path, &legacy, Network::Testnet, None).unwrap_err();
    assert!(matches!(err, EcashError::WalletMissingMnemonic));

    // HD wallet missing mnemonic_entropy_hex.
    let mut no_mnemonic = l1_wallet.clone();
    no_mnemonic.mnemonic_entropy_hex = None;
    let err = EcashSession::open(&wallet_path, &no_mnemonic, Network::Mainnet, None).unwrap_err();
    assert!(matches!(err, EcashError::WalletMissingMnemonic));

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn shared_seed_binding_seed_isolation_and_advisory_locking() {
    let (tmp_dir, wallet_path) = temp_wallet_path("locking");
    let (wallet_a, _phrase_a) = L1Wallet::create_new();
    let (wallet_b, _phrase_b) = L1Wallet::create_new();

    let fp_a = wallet_a.ecash_seed_fingerprint_12hex().unwrap().unwrap();
    let fp_b = wallet_b.ecash_seed_fingerprint_12hex().unwrap().unwrap();
    assert_eq!(fp_a.len(), 12);
    assert_eq!(fp_b.len(), 12);
    assert_ne!(fp_a, fp_b);

    let session_a = EcashSession::open(&wallet_path, &wallet_a, Network::Testnet, None).unwrap();
    assert_eq!(
        session_a.dir(),
        ecash_network_dir(&wallet_path, &fp_a, Network::Testnet)
    );
    let pk_a = session_a.snapshot().sqisign_pubkey_hex;

    // Concurrent open on the exact same (wallet_path, seed, network) fails with Locked.
    let lock_err = EcashSession::open(&wallet_path, &wallet_a, Network::Testnet, None).unwrap_err();
    assert!(matches!(lock_err, EcashError::Locked(_)));

    // Different seed at the exact same wallet_path gets an isolated sidecar directory (zero counter collision!).
    let session_b = EcashSession::open(&wallet_path, &wallet_b, Network::Testnet, None).unwrap();
    assert_ne!(session_a.dir(), session_b.dir());
    assert_ne!(pk_a, session_b.snapshot().sqisign_pubkey_hex);

    // Dropping session_a releases the advisory lock; re-opening derives the exact same SQIsign key.
    drop(session_a);
    let reopened = EcashSession::open(&wallet_path, &wallet_a, Network::Testnet, None).unwrap();
    assert_eq!(reopened.snapshot().sqisign_pubkey_hex, pk_a);

    drop(session_b);
    drop(reopened);
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn encryption_wrong_passphrase_and_rekey_both_wallet_and_outgoing() {
    let (tmp_dir, wallet_path) = temp_wallet_path("rekey");
    let (l1_wallet, _phrase) = L1Wallet::create_new();
    let fp = l1_wallet.ecash_seed_fingerprint_12hex().unwrap().unwrap();

    // Initialize Mainnet, Testnet, and Devnet encrypted with "pass-one".
    let s_main =
        EcashSession::open(&wallet_path, &l1_wallet, Network::Mainnet, Some("pass-one")).unwrap();
    let main_dir = s_main.dir().to_path_buf();
    let s_test =
        EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, Some("pass-one")).unwrap();
    let test_dir = s_test.dir().to_path_buf();
    let s_dev =
        EcashSession::open(&wallet_path, &l1_wallet, Network::Devnet, Some("pass-one")).unwrap();
    let dev_dir = s_dev.dir().to_path_buf();
    drop(s_main);
    drop(s_test);
    drop(s_dev);

    // Save an outgoing bearer token encrypted with "pass-one" into all three network dirs.
    let secret_tok = sample_token([0x11; 32], DEFAULT_MAINNET_MINT_URL, "lunch", &[25_000]);
    let rec = OutgoingTokenRecord {
        id: "out_secret_1".into(),
        fed_id: hex::encode([0x11; 32]),
        amount_grains: 25_000,
        fee_grains: 1,
        memo: "lunch".into(),
        token: secret_tok.clone(),
        tree_id: 0,
        leaf_indices: vec![7],
        nullifiers_hex: vec![hex::encode([0xaa; 32])],
        created_unix: 1_750_000_123,
        status: OutgoingTokenStatus::Unclaimed,
        send_counter: None,
        has_lock_descriptor: false,
    };
    scruple::ecash::storage::save_outgoing(&main_dir, std::slice::from_ref(&rec), Some("pass-one"))
        .unwrap();
    scruple::ecash::storage::save_outgoing(&test_dir, std::slice::from_ref(&rec), Some("pass-one"))
        .unwrap();
    scruple::ecash::storage::save_outgoing(&dev_dir, std::slice::from_ref(&rec), Some("pass-one"))
        .unwrap();

    // Verify outgoing.enc on disk does NOT contain plaintext bearer token and has 0600 mode on Unix.
    let raw_enc = fs::read_to_string(test_dir.join(OUTGOING_FILE)).unwrap();
    assert!(!raw_enc.contains(&secret_tok));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(test_dir.join(OUTGOING_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Wrong passphrase or missing passphrase is rejected.
    assert!(matches!(
        EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None),
        Err(EcashError::WrongPassphrase)
    ));
    assert!(matches!(
        EcashSession::open(
            &wallet_path,
            &l1_wallet,
            Network::Testnet,
            Some("wrong-pass")
        ),
        Err(EcashError::WrongPassphrase)
    ));

    // Rekey pass-one -> pass-two across mainnet, testnet, and devnet dirs.
    let count =
        rekey_ecash_passphrase(&wallet_path, &l1_wallet, Some("pass-one"), Some("pass-two"))
            .unwrap();
    assert_eq!(count, 3);

    // Verify Mainnet store was atomically rekeyed too.
    assert!(matches!(
        EcashSession::open(&wallet_path, &l1_wallet, Network::Mainnet, Some("pass-one")),
        Err(EcashError::WrongPassphrase)
    ));
    let main_reopened =
        EcashSession::open(&wallet_path, &l1_wallet, Network::Mainnet, Some("pass-two")).unwrap();
    assert_eq!(main_reopened.snapshot().outgoing_tokens.len(), 1);
    assert_eq!(
        main_reopened.snapshot().outgoing_tokens[0].token,
        secret_tok
    );
    drop(main_reopened);

    assert!(matches!(
        EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, Some("pass-one")),
        Err(EcashError::WrongPassphrase)
    ));

    let mut reopened =
        EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, Some("pass-two")).unwrap();
    assert_eq!(reopened.snapshot().outgoing_tokens.len(), 1);
    assert_eq!(reopened.snapshot().outgoing_tokens[0].token, secret_tok);

    // Test in-place rekey while open: pass-two -> pass-three.
    reopened.rekey_in_place(Some("pass-three")).unwrap();
    drop(reopened);

    let s_after = EcashSession::open(
        &wallet_path,
        &l1_wallet,
        Network::Testnet,
        Some("pass-three"),
    )
    .unwrap();
    assert_eq!(s_after.snapshot().outgoing_tokens[0].token, secret_tok);
    drop(s_after);

    // Rekey devnet back to plaintext (None) and verify open with None succeeds.
    assert_eq!(
        ecash_network_dir(&wallet_path, &fp, Network::Devnet),
        dev_dir
    );
    scruple::ecash::storage::rekey_outgoing_file(&dev_dir, Some("pass-two"), None).unwrap();
    let old_store = WalletStore::new(&dev_dir, Some("pass-two".into()));
    let data = old_store.load().unwrap();
    WalletStore::new(&dev_dir, None).save(&data).unwrap();
    let dev_plain = EcashSession::open(&wallet_path, &l1_wallet, Network::Devnet, None).unwrap();
    assert_eq!(dev_plain.snapshot().outgoing_tokens[0].token, secret_tok);

    drop(dev_plain);
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn token_prefix_normalization_offline_preview_and_debug_redaction() {
    let fed_id = [0x42u8; 32];
    let raw = sample_token(
        fed_id,
        DEFAULT_TESTNET_MINT_URL,
        "coffee tip",
        &[12_000, 8_000],
    );

    let variants = [
        raw.clone(),
        format!("  {raw}  "),
        format!("scruple://ecash/{raw}"),
        format!("SCRUPLE://ECASH/{raw}"),
        format!("scruple:ecash:{raw}"),
        format!("scruple:{raw}"),
        format!("ecash:{raw}"),
        format!("scash:{raw}"),
    ];
    for v in &variants {
        assert_eq!(normalize_token_input(v).unwrap(), raw);
        let preview = decode_token_preview(v).unwrap();
        assert_eq!(preview.version, TOKEN_VERSION_V1);
        assert_eq!(preview.suite_id, SUITE_PQ_STARK_BLAKE3);
        assert_eq!(preview.fed_id, hex::encode(fed_id));
        assert_eq!(preview.gateway_url, DEFAULT_TESTNET_MINT_URL);
        assert_eq!(preview.memo, "coffee tip");
        assert_eq!(preview.note_count, 2);
        assert_eq!(preview.total_amount_grains, 20_000);
        assert!(!preview.has_lock_descriptor);
        assert_eq!(preview.normalized_token, raw);
    }

    // Corrupted checksum / empty / invalid tokens rejected.
    assert!(matches!(
        decode_token_preview(""),
        Err(EcashError::InvalidToken(_))
    ));
    assert!(matches!(
        decode_token_preview("scruple://ecash/"),
        Err(EcashError::InvalidToken(_))
    ));
    let mut bad = raw.clone();
    let last = bad.pop().unwrap();
    bad.push(if last == 'A' { 'B' } else { 'A' });
    assert!(matches!(
        decode_token_preview(&bad),
        Err(EcashError::InvalidToken(_))
    ));

    // Debug formatting redacts bearer token secret on BOTH TokenPreview and OutgoingTokenRecord.
    let preview_dbg = format!("{:?}", decode_token_preview(&raw).unwrap());
    assert!(preview_dbg.contains("[REDACTED]"));
    assert!(!preview_dbg.contains(&raw));

    let out_rec = OutgoingTokenRecord {
        id: "out_dbg".into(),
        fed_id: hex::encode(fed_id),
        amount_grains: 20_000,
        fee_grains: 1,
        memo: "coffee tip".into(),
        token: raw.clone(),
        tree_id: 0,
        leaf_indices: vec![0, 1],
        nullifiers_hex: vec![],
        created_unix: 100,
        status: OutgoingTokenStatus::Unclaimed,
        send_counter: None,
        has_lock_descriptor: false,
    };
    let dbg = format!("{out_rec:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains(&raw));
}

#[test]
fn resolve_max_amounts_melt_guards_and_leave_preserves_hd_counters() {
    let (tmp_dir, wallet_path) = temp_wallet_path("stateful");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    // First initialize clean store on Testnet, then inject deterministic state via WalletStore.
    let s0 = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    let dir = s0.dir().to_path_buf();
    drop(s0);

    let fed_default: [u8; 32] = [0x11; 32];
    let fed_other: [u8; 32] = [0x22; 32];
    let fed_default_hex = hex::encode(fed_default);
    let fed_other_hex = hex::encode(fed_other);

    let store = WalletStore::new(&dir, None);
    let mut data = store.load().unwrap();

    data.federations.insert(
        fed_default_hex.clone(),
        dummy_fed_record(
            fed_default,
            DEFAULT_TESTNET_MINT_URL,
            1,
            vec![RetiredTreeInfo {
                tree_id: 0,
                final_root: [0x99; 32],
                leaf_count: 10,
                retired_at_epoch: 10,
                sunset_unix: 1_900_000_000,
            }],
        ),
    );
    data.federations.insert(
        fed_other_hex.clone(),
        dummy_fed_record(fed_other, "https://mint.example.org", 0, vec![]),
    );

    // Advance HD counters on fed_default to verify leave_federation preserves them!
    for expected in 0..5u32 {
        assert_eq!(
            data.counters.allocate_next(&fed_default, 0).unwrap(),
            expected
        );
    }

    // 6 fragmented active-tree notes on fed_default (top 4 sum = 1_400_000, total active = 1_550_000)
    // + 1 retired-tree note (75_000) -> total unspent = 1_625_000.
    for (idx, amt) in [500_000u64, 400_000, 300_000, 200_000, 100_000, 50_000]
        .iter()
        .enumerate()
    {
        data.notes.push(WalletNote {
            id: format!("note_def_{idx}"),
            fed_id: fed_default,
            tree_id: 1,
            leaf_index: idx as u32,
            amount: *amt,
            lock_hash: BEARER_LOCK_HASH,
            lock_desc: None,
            secret: [(idx as u8) + 1; 32],
            hd_counter: Some(idx as u32),
            state: WalletNoteState::Unspent,
            cached_path: None,
            cached_anchor_root: None,
        });
    }
    data.notes.push(WalletNote {
        id: "note_def_retired".into(),
        fed_id: fed_default,
        tree_id: 0,
        leaf_index: 0,
        amount: 75_000,
        lock_hash: BEARER_LOCK_HASH,
        lock_desc: None,
        secret: [0x77; 32],
        hd_counter: Some(99),
        state: WalletNoteState::Unspent,
        cached_path: None,
        cached_anchor_root: None,
    });
    // 1 note on fed_other (900_000).
    data.notes.push(WalletNote {
        id: "note_other_0".into(),
        fed_id: fed_other,
        tree_id: 0,
        leaf_index: 0,
        amount: 900_000,
        lock_hash: BEARER_LOCK_HASH,
        lock_desc: None,
        secret: [0x88; 32],
        hd_counter: Some(0),
        state: WalletNoteState::Unspent,
        cached_path: None,
        cached_anchor_root: None,
    });

    // Pending deposit quote + pending melt with returning change on fed_default.
    data.pending_mint_quotes.insert(
        "mq_1".into(),
        PendingMintQuoteRecord {
            fed_id: fed_default,
            quote: MintQuote {
                quote_id: "mq_1".into(),
                address: "txsl1zdeposit".into(),
                amount_grains: 250_000,
                credited_grains: 0,
                confirmations: 0,
                required_confirmations: 1,
                state: MintQuoteState::Unpaid,
                expiry_unix: 2_000_000_000,
                monitor_until_unix: 2_000_086_400,
                l1_txid: None,
                claim_pubkey: None,
                guardian_sigs: vec![],
                additional_quote_ids: vec![],
            },
            allocated_counter: None,
            claim_key_index: None,
        },
    );
    data.pending_melts.insert(
        "mlq_1".into(),
        PendingMeltRecord {
            quote_id: "mlq_1".into(),
            request_id: "req_1".into(),
            fed_id: fed_default,
            in_tree_id: 1,
            out_tree_id: 1,
            target_address: "txsl1qdest".into(),
            amount_grains: 100_000,
            fee_reserve_grains: 5_000,
            input_note_ids: vec!["spent_note".into()],
            input_nullifiers: vec![[0x01; 32]],
            pending_change_notes: vec![PendingOutputNote {
                fed_id: fed_default,
                tree_id: 1,
                amount: 45_000,
                lock_hash: BEARER_LOCK_HASH,
                secret: [0x55; 32],
                hd_counter: 10,
            }],
            pending_refund_note: None,
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            out_commitments: vec![],
            bind_digest: [0u8; 32],
            recovery_hints: vec![],
            submitted: true,
            state: MeltState::Pending,
            l1_txid: None,
        },
    );
    store.save(&data).unwrap();

    // Also store an outgoing token on fed_default.
    scruple::ecash::storage::save_outgoing(
        &dir,
        &[OutgoingTokenRecord {
            id: "out_def_1".into(),
            fed_id: fed_default_hex.clone(),
            amount_grains: 10_000,
            fee_grains: 1,
            memo: "tip".into(),
            token: sample_token(fed_default, DEFAULT_TESTNET_MINT_URL, "tip", &[10_000]),
            tree_id: 1,
            leaf_indices: vec![9],
            nullifiers_hex: vec![hex::encode([0xbb; 32])],
            created_unix: 1000,
            status: OutgoingTokenStatus::Unclaimed,
            send_counter: None,
            has_lock_descriptor: false,
        }],
        None,
    )
    .unwrap();

    let mut session = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    let snap = session.snapshot();
    assert_eq!(snap.total_available_grains, 1_625_000 + 900_000);
    assert_eq!(snap.total_pending_deposit_grains, 250_000);
    assert_eq!(snap.total_pending_withdrawal_grains, 100_000);
    assert_eq!(snap.total_pending_change_grains, 45_000);
    assert_eq!(snap.federations.len(), 2);

    let f_def = snap
        .federations
        .iter()
        .find(|f| f.federation_id == fed_default_hex)
        .unwrap();
    assert!(f_def.is_default);
    assert_eq!(f_def.display_name, "Scruple Testnet Mint");
    assert_eq!(f_def.retired_note_count, 1);
    assert_eq!(f_def.retired_grains, 75_000);
    assert!(f_def.needs_consolidation);

    let f_oth = snap
        .federations
        .iter()
        .find(|f| f.federation_id == fed_other_hex)
        .unwrap();
    assert!(!f_oth.is_default);
    assert_eq!(f_oth.display_name, "mint.example.org");
    assert!(!f_oth.needs_consolidation);

    // Federation resolution: exact, prefix, host substring, selected.
    assert_eq!(
        session.resolve_federation_id(&fed_default_hex).unwrap(),
        fed_default_hex
    );
    assert_eq!(
        session.resolve_federation_id("11111111").unwrap(),
        fed_default_hex
    );
    assert_eq!(
        session
            .resolve_federation_id("testmint.scruple.money")
            .unwrap(),
        fed_default_hex
    );
    assert_eq!(
        session.resolve_federation_id("example.org").unwrap(),
        fed_other_hex
    );
    session.select_federation("example.org").unwrap();
    assert_eq!(session.resolve_federation_id("").unwrap(), fed_other_hex);
    assert!(matches!(
        session.resolve_federation_id("mint"),
        Err(EcashError::AmbiguousFederation(_))
    ));
    assert!(matches!(
        session.resolve_federation_id("nonexistent"),
        Err(EcashError::FederationNotFound(_))
    ));

    // Max sendable & withdrawable (4-input single-tree limit + fees + consolidation quote).
    let send_q = session.max_sendable_quote(&fed_default_hex).unwrap();
    assert_eq!(send_q.max_grains, 1_400_000 - 1);
    assert_eq!(session.max_sendable_grains(&fed_default_hex), 1_399_999);
    assert!(send_q.needs_consolidation);
    assert!(send_q.max_after_consolidation_grains > send_q.max_grains);
    assert!(send_q.estimated_consolidation_swaps >= 2);

    let melt_batched = session
        .max_withdrawable_quote(&fed_default_hex, MeltSpeed::Batched)
        .unwrap();
    assert_eq!(melt_batched.max_grains, 1_400_000 - 5_000);
    assert_eq!(
        session.max_withdrawable_grains(&fed_default_hex, MeltSpeed::Batched),
        1_395_000
    );
    let melt_immediate = session
        .max_withdrawable_quote(&fed_default_hex, MeltSpeed::Immediate)
        .unwrap();
    assert_eq!(melt_immediate.max_grains, 1_400_000 - 10_000);
    assert!(melt_batched.needs_consolidation);

    // Soft balance cap updates & validation.
    assert!(matches!(
        session.set_soft_balance_cap(&fed_default_hex, 0),
        Err(EcashError::InvalidArgument(_))
    ));
    session
        .set_soft_balance_cap(&fed_default_hex, 50_000_000_000)
        .unwrap();
    assert_eq!(
        session
            .snapshot()
            .federations
            .iter()
            .find(|f| f.federation_id == fed_default_hex)
            .unwrap()
            .soft_balance_cap_grains,
        50_000_000_000
    );

    // Melt L1 address & dust validation (fails locally before hitting any network!).
    let mainnet_addr =
        format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &[0x33; 32]);
    let legacy_hex_addr = format_address(ADDR_VERSION_SQISIGN_L1, &[0x33; 32]);
    let testnet_addr =
        format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &[0x33; 32]);

    assert!(matches!(
        session.melt(&fed_default_hex, &mainnet_addr, 50_000, MeltSpeed::Batched),
        Err(EcashError::InvalidAddress(_))
    ));
    assert!(matches!(
        session.melt(
            &fed_default_hex,
            &legacy_hex_addr,
            50_000,
            MeltSpeed::Batched
        ),
        Err(EcashError::InvalidAddress(_))
    ));
    assert!(matches!(
        session.melt(
            &fed_default_hex,
            &testnet_addr,
            DUST_FLOOR - 1,
            MeltSpeed::Batched
        ),
        Err(EcashError::InvalidArgument(_))
    ));

    // Leave default testnet mint: removes notes/quotes/melts/outgoing, sets default_mint_dismissed, preserves counters!
    let leave = session.leave_federation(&fed_default_hex).unwrap();
    assert_eq!(leave.fed_id, fed_default_hex);
    assert_eq!(leave.removed_available_grains, 1_625_000);
    assert_eq!(leave.removed_notes, 7);
    assert_eq!(leave.removed_pending_deposits, 1);
    assert_eq!(leave.removed_pending_withdrawals, 1);
    assert_eq!(leave.removed_outgoing_tokens, 1);
    assert!(leave.dismissed_default_mint);

    let snap_after = session.snapshot();
    assert!(snap_after.default_mint_dismissed);
    assert_eq!(snap_after.federations.len(), 1);
    assert_eq!(snap_after.federations[0].federation_id, fed_other_hex);
    assert_eq!(snap_after.total_available_grains, 900_000);
    assert!(snap_after.outgoing_tokens.is_empty());

    // Leave the other mint too, then verify ensure_default_mint respects default_mint_dismissed!
    let leave_other = session.leave_federation(&fed_other_hex).unwrap();
    assert!(!leave_other.dismissed_default_mint);
    assert!(session.ensure_default_mint().unwrap().is_none());

    // Resetting dismissal clears the flag cleanly.
    session.reset_default_mint_dismissed().unwrap();
    assert!(!session.snapshot().default_mint_dismissed);

    drop(session);

    // Re-read raw WalletStore to prove monotonic HD counters were preserved!
    let persisted = WalletStore::new(&dir, None).load().unwrap();
    assert_eq!(persisted.counters.peek(&fed_default, 0), 5);

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn activity_and_outgoing_records_sorted_newest_first() {
    let (tmp_dir, wallet_path) = temp_wallet_path("sorting");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    let s0 = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    let dir = s0.dir().to_path_buf();
    drop(s0);

    let fed = hex::encode([0x11; 32]);
    let activities = vec![
        EcashActivityRecord {
            id: "act_old".into(),
            kind: EcashActivityKind::Deposit,
            fed_id: fed.clone(),
            amount_grains: 100_000,
            fee_grains: 0,
            memo: None,
            l1_txid: Some("aa".repeat(32)),
            quote_id: Some("q1".into()),
            sent_id: None,
            timestamp_unix: 1000,
        },
        EcashActivityRecord {
            id: "act_newest".into(),
            kind: EcashActivityKind::Sent,
            fed_id: fed.clone(),
            amount_grains: 20_000,
            fee_grains: 1,
            memo: Some("tea".into()),
            l1_txid: None,
            quote_id: None,
            sent_id: None,
            timestamp_unix: 3000,
        },
        EcashActivityRecord {
            id: "act_mid".into(),
            kind: EcashActivityKind::Withdraw,
            fed_id: fed.clone(),
            amount_grains: 50_000,
            fee_grains: 5_000,
            memo: None,
            l1_txid: Some("bb".repeat(32)),
            quote_id: Some("m1".into()),
            sent_id: None,
            timestamp_unix: 2000,
        },
    ];
    scruple::ecash::storage::save_activity(&dir, &activities).unwrap();

    let session = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    let snap = session.snapshot();
    let ids: Vec<&str> = snap.activity.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(ids, vec!["act_newest", "act_mid", "act_old"]);

    drop(session);
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn receive_auto_join_rejects_untrusted_ssrf_and_plain_http_gateways_without_connecting() {
    use std::net::TcpListener;

    let (tmp_dir, wallet_path) = temp_wallet_path("autojoin_guard");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    // Bind a nonblocking loopback listener to prove receive(..., true) NEVER connects to
    // plain-HTTP or loopback/private token gateways (Blocking #2 SSRF protection).
    // Post-validation fed_id/network mismatch & bait-and-switch rollback behavior is verified
    // directly by unit test
    // `ecash::session::tests::auto_join_token_gateway_checks_fed_id_network_and_rolls_back_bait_and_switch`.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();

    let http_loopback = format!("http://{addr}");
    let https_loopback = format!("https://{addr}");
    let fed_id = [0x99; 32];
    let http_token = sample_token(fed_id, &http_loopback, "ssrf", &[10_000]);

    // 1. auto_join=false rejects unknown federation immediately without hitting network.
    let mut session = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    assert!(matches!(
        session.receive(&http_token, false),
        Err(EcashError::FederationNotFound(_))
    ));

    // 2. auto_join=true rejects plain HTTP, loopback, private/link-local/CGNAT/ULA,
    //    IPv4-mapped IPv6, userinfo, multi-URL, and non-HTTPS schemes BEFORE any TCP connect,
    //    and leaves the federation store completely empty.
    for blocked_url in [
        http_loopback.as_str(),
        https_loopback.as_str(),
        "http://mint.example.com",
        "https://user:pass@mint.example.com",
        "https://localhost:8080",
        "https://10.0.0.1",
        "https://172.16.0.1",
        "https://192.168.1.1",
        "https://169.254.169.254",
        "https://100.64.0.1",
        "https://[fc00::1]",
        "https://[fe80::1]",
        "https://[::ffff:127.0.0.1]",
        "https://a.mint,https://b.mint",
        "ftp://evil.mint",
    ] {
        let tok = sample_token(fed_id, blocked_url, "blocked", &[10_000]);
        let err = session.receive(&tok, true).unwrap_err();
        assert!(
            matches!(err, EcashError::InvalidToken(_)),
            "expected InvalidToken for blocked token gateway URL {blocked_url:?}, got {err:?}"
        );
    }

    assert!(session.snapshot().federations.is_empty());
    assert!(session.snapshot().selected_fed_id.is_none());
    assert!(
        matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "token auto-join must not initiate any TCP connection to blocked loopback URLs"
    );

    drop(session);
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn rekey_two_phase_atomic_rollback_and_empty_passphrase_normalization() {
    let (tmp_dir, wallet_path) = temp_wallet_path("rekey_atomic");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    // Create encrypted Testnet + Devnet stores with "old-pass" and outgoing records.
    let s_test =
        EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, Some("old-pass")).unwrap();
    let test_dir = s_test.dir().to_path_buf();
    drop(s_test);
    let s_dev =
        EcashSession::open(&wallet_path, &l1_wallet, Network::Devnet, Some("old-pass")).unwrap();
    let dev_dir = s_dev.dir().to_path_buf();
    let tok = sample_token([0x33; 32], DEFAULT_TESTNET_MINT_URL, "atomic", &[15_000]);
    let rec = OutgoingTokenRecord {
        id: "out_atomic".into(),
        fed_id: hex::encode([0x33; 32]),
        amount_grains: 15_000,
        fee_grains: 1,
        memo: "atomic".into(),
        token: tok.clone(),
        tree_id: 0,
        leaf_indices: vec![1],
        nullifiers_hex: vec![],
        created_unix: 100,
        status: OutgoingTokenStatus::Unclaimed,
        send_counter: None,
        has_lock_descriptor: false,
    };
    scruple::ecash::storage::save_outgoing(&test_dir, std::slice::from_ref(&rec), Some("old-pass"))
        .unwrap();
    scruple::ecash::storage::save_outgoing(&dev_dir, std::slice::from_ref(&rec), Some("old-pass"))
        .unwrap();

    // Keep Devnet locked while attempting rekey -> MUST fail with Locked and leave Testnet untouched on "old-pass"!
    let err = rekey_ecash_passphrase(&wallet_path, &l1_wallet, Some("old-pass"), Some("new-pass"))
        .unwrap_err();
    assert!(matches!(err, EcashError::Locked(_)));
    drop(s_dev);

    // Verify Testnet is STILL openable with "old-pass" (never half-rekeyed!).
    let check_test =
        EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, Some("old-pass")).unwrap();
    assert_eq!(check_test.snapshot().outgoing_tokens.len(), 1);
    drop(check_test);

    // Corrupt Devnet outgoing.enc passphrase (encrypt with wrong pass) -> rekey MUST fail BEFORE modifying Testnet or wallet.json!
    scruple::ecash::storage::save_outgoing(
        &dev_dir,
        std::slice::from_ref(&rec),
        Some("rogue-pass"),
    )
    .unwrap();
    let err = rekey_ecash_passphrase(&wallet_path, &l1_wallet, Some("old-pass"), Some("new-pass"))
        .unwrap_err();
    assert!(matches!(err, EcashError::WrongPassphrase));

    // Both Testnet wallet.json + outgoing.enc AND Devnet wallet.json MUST still open with "old-pass"!
    let check_test2 =
        EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, Some("old-pass")).unwrap();
    assert_eq!(check_test2.snapshot().outgoing_tokens[0].token, tok);
    drop(check_test2);
    assert!(WalletStore::new(&dev_dir, Some("old-pass".into()))
        .load()
        .is_ok());

    // Empty passphrase Some("") behaves identically to None for both wallet.json and outgoing.enc.
    let (tmp_empty, wallet_empty_path) = temp_wallet_path("empty_pass");
    let s_empty =
        EcashSession::open(&wallet_empty_path, &l1_wallet, Network::Testnet, Some("")).unwrap();
    let empty_dir = s_empty.dir().to_path_buf();
    drop(s_empty);
    scruple::ecash::storage::save_outgoing(&empty_dir, std::slice::from_ref(&rec), Some(""))
        .unwrap();
    let reopened_none =
        EcashSession::open(&wallet_empty_path, &l1_wallet, Network::Testnet, None).unwrap();
    assert_eq!(reopened_none.snapshot().outgoing_tokens.len(), 1);
    assert_eq!(reopened_none.snapshot().outgoing_tokens[0].token, tok);
    drop(reopened_none);

    let _ = fs::remove_dir_all(&tmp_dir);
    let _ = fs::remove_dir_all(&tmp_empty);
}

#[test]
fn userinfo_url_cannot_spoof_default_testnet_mint() {
    let (tmp_dir, wallet_path) = temp_wallet_path("userinfo_spoof");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    let s0 = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    let dir = s0.dir().to_path_buf();
    drop(s0);

    let fed_spoof = [0x55; 32];
    let fed_spoof_hex = hex::encode(fed_spoof);
    let store = WalletStore::new(&dir, None);
    let mut data = store.load().unwrap();
    data.federations.insert(
        fed_spoof_hex.clone(),
        dummy_fed_record(
            fed_spoof,
            "https://testmint.scruple.money:x@evil.com/v1",
            0,
            vec![],
        ),
    );
    store.save(&data).unwrap();

    let session = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    let snap = session.snapshot();
    assert_eq!(snap.federations.len(), 1);
    assert!(!snap.federations[0].is_default);
    assert_eq!(snap.federations[0].display_name, "evil.com");

    drop(session);
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn receive_auto_join_blocks_loopback_gateway_before_probing_and_leaves_store_clean() {
    use std::net::TcpListener;

    let (tmp_dir, wallet_path) = temp_wallet_path("bait_and_switch");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let gateway_url = format!("http://{addr}");

    let tok_a = sample_token([0x31; 32], &gateway_url, "bait", &[10_000]);
    let mut session = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    let err = session.receive(&tok_a, true).unwrap_err();
    assert!(matches!(err, EcashError::InvalidToken(_)));

    // Listener must never have received a connection, and store/metadata must remain clean.
    assert!(matches!(
        listener.accept(),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
    ));
    let snap = session.snapshot();
    assert!(snap.federations.is_empty());
    assert!(snap.selected_fed_id.is_none());

    drop(session);
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
#[ignore = "requires live internet access to https://testmint.scruple.money"]
fn live_testnet_default_mint_join_sync_and_dismiss_cycle() {
    let (tmp_dir, wallet_path) = temp_wallet_path("live_testnet");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    let mut session = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();

    // Auto-join default testnet mint.
    let joined = session
        .ensure_default_mint()
        .unwrap()
        .expect("should auto-join default testnet mint");
    assert!(joined.is_default);
    assert_eq!(joined.network, "testnet");
    assert!(joined.threshold >= 1);
    assert!(joined.guardians_total >= joined.threshold);
    assert_eq!(
        joined.soft_balance_cap_grains,
        DEFAULT_SOFT_BALANCE_CAP_GRAINS
    );

    // Sync against live federation.
    let syncs = session.sync_all().unwrap();
    assert_eq!(syncs.len(), 1);
    assert_eq!(syncs[0].fed_id, joined.federation_id);

    // Leaving default mint sets default_mint_dismissed = true, preventing auto-re-join.
    let leave = session.leave_federation(&joined.federation_id).unwrap();
    assert!(leave.dismissed_default_mint);
    assert!(session.ensure_default_mint().unwrap().is_none());

    // Manually re-joining testmint.scruple.money clears default_mint_dismissed.
    let rejoined = session
        .join_federation(&[DEFAULT_TESTNET_MINT_URL.to_string()], None, false)
        .unwrap();
    assert_eq!(rejoined.federation.federation_id, joined.federation_id);
    assert!(!session.snapshot().default_mint_dismissed);

    drop(session);
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn mainnet_default_nostr_mint_display_name_resolution_address_validation_and_dismiss() {
    let (tmp_dir, wallet_path) = temp_wallet_path("mainnet_nostr_mint");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    let s0 = EcashSession::open(&wallet_path, &l1_wallet, Network::Mainnet, None).unwrap();
    let dir = s0.dir().to_path_buf();
    drop(s0);

    let fed_nostr = [0xAAu8; 32];
    let fed_nostr_hex = hex::encode(fed_nostr);
    let fed_other = [0xBBu8; 32];
    let fed_other_hex = hex::encode(fed_other);

    let store = WalletStore::new(&dir, None);
    let mut data = store.load().unwrap();

    let mut nostr_rec = dummy_fed_record(fed_nostr, DEFAULT_MAINNET_MINT_URL, 0, vec![]);
    nostr_rec.info.network = CoreNetwork::Mainnet;
    data.federations.insert(fed_nostr_hex.clone(), nostr_rec);

    let mut other_rec = dummy_fed_record(fed_other, "https://other.grownostr.org", 0, vec![]);
    other_rec.info.network = CoreNetwork::Mainnet;
    data.federations.insert(fed_other_hex.clone(), other_rec);

    data.notes.push(WalletNote {
        id: "m_n1".into(),
        fed_id: fed_nostr,
        tree_id: 0,
        leaf_index: 0,
        amount: 500_000,
        lock_hash: BEARER_LOCK_HASH,
        lock_desc: None,
        secret: [0x11; 32],
        hd_counter: Some(0),
        state: WalletNoteState::Unspent,
        cached_path: None,
        cached_anchor_root: None,
    });
    for expected in 0..4u32 {
        assert_eq!(
            data.counters.allocate_next(&fed_nostr, 0).unwrap(),
            expected
        );
    }
    store.save(&data).unwrap();

    let mut session = EcashSession::open(&wallet_path, &l1_wallet, Network::Mainnet, None).unwrap();
    let snap = session.snapshot();
    assert_eq!(snap.network, Network::Mainnet);
    assert_eq!(snap.federations.len(), 2);

    let f_nostr = snap
        .federations
        .iter()
        .find(|f| f.federation_id == fed_nostr_hex)
        .unwrap();
    assert!(f_nostr.is_default);
    assert_eq!(f_nostr.display_name, "The Nostr Mint");
    assert_eq!(f_nostr.network, "mainnet");

    // Sibling subdomain on grownostr.org must NOT falsely match scruple.grownostr.org.
    let f_other = snap
        .federations
        .iter()
        .find(|f| f.federation_id == fed_other_hex)
        .unwrap();
    assert!(!f_other.is_default);
    assert_eq!(f_other.display_name, "other.grownostr.org");

    // Federation resolution matches display name, host, and prefix.
    assert_eq!(
        session.resolve_federation_id("The Nostr Mint").unwrap(),
        fed_nostr_hex
    );
    assert_eq!(
        session
            .resolve_federation_id("scruple.grownostr.org")
            .unwrap(),
        fed_nostr_hex
    );

    // Mainnet melt validates Bech32m Mainnet addresses (rejects Testnet `txsl1...`).
    let testnet_addr =
        format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &[0x33; 32]);
    let mainnet_addr =
        format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &[0x33; 32]);
    assert!(matches!(
        session.melt(&fed_nostr_hex, &testnet_addr, 50_000, MeltSpeed::Batched),
        Err(EcashError::InvalidAddress(_))
    ));
    assert!(matches!(
        session.melt(
            &fed_nostr_hex,
            &mainnet_addr,
            DUST_FLOOR - 1,
            MeltSpeed::Batched
        ),
        Err(EcashError::InvalidArgument(_))
    ));

    // Leaving The Nostr Mint marks default_mint_dismissed and preserves monotonic counters.
    let leave = session.leave_federation(&fed_nostr_hex).unwrap();
    assert!(leave.dismissed_default_mint);
    assert!(session.snapshot().default_mint_dismissed);

    let _ = session.leave_federation(&fed_other_hex).unwrap();
    assert!(session.ensure_default_mint().unwrap().is_none());

    session.reset_default_mint_dismissed().unwrap();
    assert!(!session.snapshot().default_mint_dismissed);

    drop(session);
    let persisted = WalletStore::new(&dir, None).load().unwrap();
    assert_eq!(persisted.counters.peek(&fed_nostr, 0), 4);

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn pending_deposits_sort_by_expiry_and_claim_key_index_and_leave_preserves_claim_counters() {
    let (tmp_dir, wallet_path) = temp_wallet_path("pr20_ordering_and_counters");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    let session = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    let dir = session.dir().to_path_buf();
    drop(session);

    let fed_id = [0x42u8; 32];
    let fed_hex = hex::encode(fed_id);
    let store = WalletStore::new(&dir, None);
    let mut data = store.load().unwrap();
    data.federations.insert(
        fed_hex.clone(),
        dummy_fed_record(fed_id, DEFAULT_TESTNET_MINT_URL, 1, vec![]),
    );
    data.mint_claim_counters.insert(fed_hex.clone(), 9);

    let make_quote =
        |quote_id: &str, expiry_unix: u64, claim_key_index: Option<u32>| PendingMintQuoteRecord {
            fed_id,
            quote: MintQuote {
                quote_id: quote_id.into(),
                address: "txsl1zdeposit".into(),
                amount_grains: 100_000,
                credited_grains: 0,
                confirmations: 0,
                required_confirmations: 1,
                state: MintQuoteState::Unpaid,
                expiry_unix,
                monitor_until_unix: expiry_unix + 86_400,
                l1_txid: None,
                claim_pubkey: Some([0x11; 83]),
                guardian_sigs: vec![],
                additional_quote_ids: vec![],
            },
            allocated_counter: None,
            claim_key_index,
        };

    // Random 128-bit quote IDs whose lexicographic order disagrees with chronological order.
    let q_oldest = "mq_ffffffffffffffffffffffffffffffff";
    let q_tie_older = "mq_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let q_tie_newer = "mq_00000000000000000000000000000002";
    let q_newest = "mq_00000000000000000000000000000001";

    data.pending_mint_quotes.insert(
        q_oldest.into(),
        make_quote(q_oldest, 1_750_001_000, Some(1)),
    );
    data.pending_mint_quotes.insert(
        q_tie_older.into(),
        make_quote(q_tie_older, 1_750_002_000, Some(2)),
    );
    data.pending_mint_quotes.insert(
        q_tie_newer.into(),
        make_quote(q_tie_newer, 1_750_002_000, Some(5)),
    );
    data.pending_mint_quotes.insert(
        q_newest.into(),
        make_quote(q_newest, 1_750_003_000, Some(6)),
    );
    store.save(&data).unwrap();

    let mut session = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    let snap = session.snapshot();
    let ordered_ids: Vec<&str> = snap
        .pending_deposits
        .iter()
        .map(|d| d.quote_id.as_str())
        .collect();
    assert_eq!(
        ordered_ids,
        vec![q_newest, q_tie_newer, q_tie_older, q_oldest]
    );

    // Leaving the federation must preserve `mint_claim_counters` so re-joining never reuses
    // SQIsign claim_pubkey derivation indices.
    let _ = session.leave_federation(&fed_hex).unwrap();
    drop(session);
    let persisted = WalletStore::new(&dir, None).load().unwrap();
    assert_eq!(persisted.mint_claim_counters.get(&fed_hex), Some(&9));

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn permanent_mint_claim_errors_map_cleanly() {
    use scruple_cash_wallet::WalletError as W;

    let auth_api = EcashError::from(W::Api {
        status: 401,
        code: 1007,
        detail: "MINT_AUTH_FAILED: invalid signature".into(),
    });
    assert!(matches!(auth_api, EcashError::MintAuthFailed { .. }));
    assert!(auth_api.is_permanent_mint_claim_error());
    assert!(auth_api.to_string().contains("1007"));

    let unowned = EcashError::from(W::InvalidArgument(
        "wallet does not own the SQIsign claim_pubkey bound to mint quote mq_abc".into(),
    ));
    assert!(matches!(unowned, EcashError::MintAuthFailed { .. }));
    assert!(unowned.is_permanent_mint_claim_error());

    let legacy = EcashError::from(W::InvalidResponse(
        "mint quote mq_legacy has no bound claim_pubkey and cannot be minted".into(),
    ));
    assert!(matches!(legacy, EcashError::LegacyUnboundMintQuote { .. }));
    assert!(legacy.is_permanent_mint_claim_error());

    let transient = EcashError::from(W::Transport("connection refused".into()));
    assert!(!transient.is_permanent_mint_claim_error());
}

#[test]
#[ignore = "requires live internet access to https://scruple.grownostr.org"]
fn live_mainnet_default_nostr_mint_join_sync_and_dismiss_cycle() {
    let (tmp_dir, wallet_path) = temp_wallet_path("live_mainnet");
    let (l1_wallet, _phrase) = L1Wallet::create_new();

    let mut session = EcashSession::open(&wallet_path, &l1_wallet, Network::Mainnet, None).unwrap();

    // Auto-join default Mainnet mint ("The Nostr Mint").
    let joined = session
        .ensure_default_mint()
        .unwrap()
        .expect("should auto-join default Mainnet mint");
    assert!(joined.is_default);
    assert_eq!(joined.display_name, DEFAULT_MAINNET_MINT_NAME);
    assert_eq!(joined.network, "mainnet");
    assert!(joined.threshold >= 1);
    assert!(joined.guardians_total >= joined.threshold);
    assert_eq!(
        joined.soft_balance_cap_grains,
        DEFAULT_SOFT_BALANCE_CAP_GRAINS
    );

    let syncs = session.sync_all().unwrap();
    assert_eq!(syncs.len(), 1);
    assert_eq!(syncs[0].fed_id, joined.federation_id);

    let leave = session.leave_federation(&joined.federation_id).unwrap();
    assert!(leave.dismissed_default_mint);
    assert!(session.ensure_default_mint().unwrap().is_none());

    let rejoined = session
        .join_federation(&[DEFAULT_MAINNET_MINT_URL.to_string()], None, false)
        .unwrap();
    assert_eq!(rejoined.federation.federation_id, joined.federation_id);
    assert!(!session.snapshot().default_mint_dismissed);

    drop(session);
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn legacy_outgoing_enc_migrates_and_deduplicates_cleanly_and_leave_preserves_send_counters() {
    use scruple_cash_wallet::{SentTokenRecord, SentTokenState};

    let (tmp_dir, wallet_path) = temp_wallet_path("legacy_outbox_migration");
    let (l1_wallet, _phrase) = L1Wallet::create_new();
    let pass = Some("migrate-pass-123");

    let s0 = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, pass).unwrap();
    let dir = s0.dir().to_path_buf();
    drop(s0);

    let fed_id = [0x61u8; 32];
    let fed_hex = hex::encode(fed_id);
    let tok_legacy_only = sample_token(fed_id, DEFAULT_TESTNET_MINT_URL, "old-lunch", &[20_000]);
    let tok_dup_by_leaf = sample_token(fed_id, DEFAULT_TESTNET_MINT_URL, "dup-memo", &[35_000]);
    let tok_dup_terminal =
        sample_token(fed_id, DEFAULT_TESTNET_MINT_URL, "claimed-memo", &[15_000]);

    let store = WalletStore::new(&dir, pass.map(str::to_string));
    let mut data = store.load().unwrap();
    data.federations.insert(
        fed_hex.clone(),
        dummy_fed_record(fed_id, DEFAULT_TESTNET_MINT_URL, 0, vec![]),
    );
    // Advance send_counters to verify leave_federation preserves send_counters too!
    for expected in 0..3u32 {
        assert_eq!(
            data.send_counters.allocate_next(&fed_id, 0).unwrap(),
            expected
        );
    }

    // Pre-seed two SDK `sent_tokens` records:
    // 1. A restored record at `(tree=0, leaf=5)` with empty memo (legacy has memo "dup-memo").
    // 2. An Unclaimed SDK record at `(tree=0, leaf=6)` whose legacy entry is already Claimed.
    data.sent_tokens.insert(
        "restored_61616161_t0_l5".into(),
        SentTokenRecord {
            id: "restored_61616161_t0_l5".into(),
            fed_id,
            tree_id: 0,
            leaf_index: 5,
            amount_grains: 35_000,
            fee_grains: 1,
            memo: String::new(),
            token: tok_dup_by_leaf.clone(),
            nullifier: [0x51; 32],
            created_unix: 0,
            state: SentTokenState::Unclaimed,
            send_counter: Some(0),
            has_lock_descriptor: false,
        },
    );
    data.sent_tokens.insert(
        "swap_dup_terminal".into(),
        SentTokenRecord {
            id: "swap_dup_terminal".into(),
            fed_id,
            tree_id: 0,
            leaf_index: 6,
            amount_grains: 15_000,
            fee_grains: 1,
            memo: String::new(),
            token: tok_dup_terminal.clone(),
            nullifier: [0x52; 32],
            created_unix: 1_750_000_000,
            state: SentTokenState::Unclaimed,
            send_counter: Some(1),
            has_lock_descriptor: false,
        },
    );
    store.save(&data).unwrap();

    // Write encrypted legacy `outgoing.enc` with 1 unique pre-upgrade token + 2 duplicates.
    scruple::ecash::storage::save_outgoing(
        &dir,
        &[
            OutgoingTokenRecord {
                id: "out_legacy_unique".into(),
                fed_id: fed_hex.clone(),
                amount_grains: 20_000,
                fee_grains: 1,
                memo: "old-lunch".into(),
                token: tok_legacy_only.clone(),
                tree_id: 0,
                leaf_indices: vec![4],
                nullifiers_hex: vec![hex::encode([0x50; 32])],
                created_unix: 1_750_000_100,
                status: OutgoingTokenStatus::Unclaimed,
                send_counter: None,
                has_lock_descriptor: false,
            },
            OutgoingTokenRecord {
                id: "out_legacy_dup_leaf".into(),
                fed_id: fed_hex.clone(),
                amount_grains: 35_000,
                fee_grains: 1,
                memo: "dup-memo".into(),
                token: tok_dup_by_leaf.clone(),
                tree_id: 0,
                leaf_indices: vec![5],
                nullifiers_hex: vec![hex::encode([0x51; 32])],
                created_unix: 1_750_000_200,
                status: OutgoingTokenStatus::Unclaimed,
                send_counter: None,
                has_lock_descriptor: false,
            },
            OutgoingTokenRecord {
                id: "out_legacy_dup_claimed".into(),
                fed_id: fed_hex.clone(),
                amount_grains: 15_000,
                fee_grains: 1,
                memo: "claimed-memo".into(),
                token: tok_dup_terminal.clone(),
                tree_id: 0,
                leaf_indices: vec![6],
                nullifiers_hex: vec![hex::encode([0x52; 32])],
                created_unix: 1_750_000_300,
                status: OutgoingTokenStatus::Claimed,
                send_counter: None,
                has_lock_descriptor: false,
            },
        ],
        pass,
    )
    .unwrap();
    assert!(dir.join(OUTGOING_FILE).exists());

    // Wrong passphrase fails BEFORE touching or deleting legacy `outgoing.enc`.
    assert!(matches!(
        EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, Some("wrong")),
        Err(EcashError::WrongPassphrase)
    ));
    assert!(dir.join(OUTGOING_FILE).exists());

    // Opening with correct passphrase migrates & deduplicates into encrypted `wallet.json`,
    // then removes `outgoing.enc`.
    let mut session = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, pass).unwrap();
    assert!(!dir.join(OUTGOING_FILE).exists());

    let snap = session.snapshot();
    assert_eq!(
        snap.outgoing_tokens.len(),
        3,
        "must have 3 deduplicated records (zero duplicates)"
    );
    // Unclaimed total = 20,000 (legacy unique) + 35,000 (merged dup) = 55,000 (terminal 15,000 excluded).
    assert_eq!(snap.total_unclaimed_sent_grains, 55_000);
    assert_eq!(snap.federations[0].unclaimed_sent_grains, 55_000);
    assert_eq!(snap.federations[0].unclaimed_sent_count, 2);

    let legacy_rec = snap
        .outgoing_tokens
        .iter()
        .find(|r| r.id == "out_legacy_unique")
        .expect("unique legacy outgoing token preserved");
    assert_eq!(legacy_rec.token, tok_legacy_only);
    assert_eq!(legacy_rec.status, OutgoingTokenStatus::Unclaimed);
    assert_eq!(legacy_rec.send_counter, None);

    let merged_restored = snap
        .outgoing_tokens
        .iter()
        .find(|r| r.id == "restored_61616161_t0_l5")
        .expect("SDK restored record kept");
    assert_eq!(merged_restored.memo, "dup-memo");
    assert_eq!(merged_restored.created_unix, 1_750_000_200);
    assert_eq!(merged_restored.send_counter, Some(0));

    let merged_claimed = snap
        .outgoing_tokens
        .iter()
        .find(|r| r.id == "swap_dup_terminal")
        .expect("SDK terminal record kept");
    assert_eq!(merged_claimed.status, OutgoingTokenStatus::Claimed);
    assert_eq!(merged_claimed.memo, "claimed-memo");

    // Dismissing an Unclaimed record MUST be refused; dismissing a Claimed record succeeds.
    assert!(session.dismiss_outgoing("out_legacy_unique").is_err());
    assert!(session.dismiss_outgoing("swap_dup_terminal").unwrap());
    assert_eq!(session.snapshot().outgoing_tokens.len(), 2);

    // Leaving federation removes sent_tokens for that fed while preserving `send_counters`!
    let leave = session.leave_federation(&fed_hex).unwrap();
    assert_eq!(leave.removed_outgoing_tokens, 2);
    assert!(session.snapshot().outgoing_tokens.is_empty());
    drop(session);

    let persisted = WalletStore::new(&dir, pass.map(str::to_string))
        .load()
        .unwrap();
    assert_eq!(persisted.send_counters.peek(&fed_id, 0), 3);

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn sdk_outbox_send_sync_reclaim_already_claimed_and_bip39_restore_end_to_end() {
    let mock = common::MockFedServer::start(CoreNetwork::Devnet, 0x71);
    let fed_hex = hex::encode(mock.fed_id);

    let (alice_dir, alice_wallet_path) = temp_wallet_path("e2e_alice");
    let (bob_dir, bob_wallet_path) = temp_wallet_path("e2e_bob");
    let (restore_dir, restore_wallet_path) = temp_wallet_path("e2e_restore");

    let (alice_l1, alice_mnemonic) = L1Wallet::create_new();
    let (bob_l1, _bob_mnemonic) = L1Wallet::create_new();

    // Join mock federation for Alice & Bob.
    let mut alice =
        EcashSession::open(&alice_wallet_path, &alice_l1, Network::Devnet, Some("pw")).unwrap();
    alice
        .join_federation(std::slice::from_ref(&mock.base_url), None, false)
        .unwrap();
    let alice_ecash_dir = alice.dir().to_path_buf();
    drop(alice);

    // Fund Alice with a 200,000-grain real HD note for change-producing sends.
    mock.fund_wallet_dir(&alice_ecash_dir, Some("pw"), &alice_mnemonic, 200_000);

    let mut alice =
        EcashSession::open(&alice_wallet_path, &alice_l1, Network::Devnet, Some("pw")).unwrap();
    let mut bob = EcashSession::open(&bob_wallet_path, &bob_l1, Network::Devnet, None).unwrap();
    bob.join_federation(std::slice::from_ref(&mock.base_url), None, false)
        .unwrap();

    // 1. Send #1 (40,000 grains, with change) -> persisted in SDK encrypted wallet.json (no outgoing.enc!).
    let send1 = alice.send(&fed_hex, 40_000, Some("coffee")).unwrap();
    assert!(!alice.dir().join(OUTGOING_FILE).exists());
    let snap1 = alice.snapshot();
    assert_eq!(snap1.outgoing_tokens.len(), 1);
    assert_eq!(snap1.outgoing_tokens[0].id, send1.outgoing_id);
    assert_eq!(snap1.outgoing_tokens[0].send_counter, Some(0));
    assert_eq!(
        snap1.outgoing_tokens[0].status,
        OutgoingTokenStatus::Unclaimed
    );
    assert_eq!(snap1.total_unclaimed_sent_grains, 40_000);
    assert_eq!(snap1.federations[0].unclaimed_sent_grains, 40_000);

    // Verify recovery hints were attached for BOTH change and recipient outputs (2 outputs -> 2 hints).
    let swaps_after_1 = mock.swap_requests();
    assert_eq!(swaps_after_1.len(), 1);
    assert_eq!(swaps_after_1[0].out_commitments.len(), 2);
    assert_eq!(swaps_after_1[0].recovery_hints.len(), 2);

    // Unclaimed token cannot be dismissed.
    assert!(alice.dismiss_outgoing(&send1.outgoing_id).is_err());

    // 2. Reclaim Send #1 back into Alice's balance -> succeeds, marks Reclaimed, logs Reclaimed activity once.
    let bal_before_reclaim = alice.snapshot().total_available_grains;
    let reclaimed1 = alice.reclaim_outgoing(&send1.outgoing_id).unwrap();
    assert_eq!(reclaimed1.amount_grains, 39_999);
    assert_eq!(
        alice.snapshot().total_available_grains,
        bal_before_reclaim + 39_999
    );
    assert_eq!(
        alice
            .snapshot()
            .outgoing_tokens
            .iter()
            .find(|o| o.id == send1.outgoing_id)
            .unwrap()
            .status,
        OutgoingTokenStatus::Reclaimed
    );
    let reclaimed_acts: Vec<_> = alice
        .snapshot()
        .activity
        .iter()
        .filter(|a| {
            a.kind == EcashActivityKind::Reclaimed
                && a.sent_id.as_deref() == Some(send1.outgoing_id.as_str())
        })
        .cloned()
        .collect();
    assert_eq!(reclaimed_acts.len(), 1);
    // Double reclaim rejected cleanly.
    assert!(matches!(
        alice.reclaim_outgoing(&send1.outgoing_id),
        Err(EcashError::OutgoingTokenAlreadyResolved(_))
    ));
    // Terminal Reclaimed entry can now be dismissed cleanly.
    assert!(alice.dismiss_outgoing(&send1.outgoing_id).unwrap());

    // 3. Send #2 (20,000 grains): Bob claims it -> Alice `sync_sent_token_states` detects Claimed.
    let send2 = alice.send(&fed_hex, 20_000, Some("tea")).unwrap();
    let bob_recv2 = bob.receive(&send2.token, false).unwrap();
    assert_eq!(bob_recv2.amount_grains, 19_999);

    assert_eq!(alice.sync_sent_token_states(&fed_hex).unwrap(), 1);
    assert_eq!(
        alice
            .snapshot()
            .outgoing_tokens
            .iter()
            .find(|o| o.id == send2.outgoing_id)
            .unwrap()
            .status,
        OutgoingTokenStatus::Claimed
    );
    assert!(alice.dismiss_outgoing(&send2.outgoing_id).unwrap());

    // 4. Send #3 (15,000 grains): Bob claims it BEFORE Alice syncs -> `reclaim_outgoing` hits 409,
    //    syncs nullifier state, marks Claimed, and returns `OutgoingTokenAlreadyClaimed`.
    let send3 = alice.send(&fed_hex, 15_000, Some("pastry")).unwrap();
    let _ = bob.receive(&send3.token, false).unwrap();
    let claim_err = alice.reclaim_outgoing(&send3.outgoing_id).unwrap_err();
    assert!(matches!(claim_err, EcashError::OutgoingTokenAlreadyClaimed));
    assert_eq!(
        alice
            .snapshot()
            .outgoing_tokens
            .iter()
            .find(|o| o.id == send3.outgoing_id)
            .unwrap()
            .status,
        OutgoingTokenStatus::Claimed
    );
    assert!(alice.dismiss_outgoing(&send3.outgoing_id).unwrap());

    // 5. Send #4 (30,000 grains, with change) + fund an exact 50,000-grain note so Send #5
    //    (49,999 + 1 fee = 50,000) selects it cleanly with 0 change (`recovery_hints[0]` is send hint!)
    //    and leave BOTH unclaimed!
    let send4 = alice
        .send(&fed_hex, 30_000, Some("unclaimed-with-change"))
        .unwrap();
    assert!(send4.change_grains > 0);
    drop(alice);
    mock.fund_wallet_dir(&alice_ecash_dir, Some("pw"), &alice_mnemonic, 50_000);
    let mut alice =
        EcashSession::open(&alice_wallet_path, &alice_l1, Network::Devnet, Some("pw")).unwrap();
    let send5 = alice
        .send(&fed_hex, 49_999, Some("unclaimed-exact"))
        .unwrap();
    assert_eq!(send5.change_grains, 0);

    let expected_spendable = alice.snapshot().total_available_grains;
    assert_eq!(
        alice.snapshot().total_unclaimed_sent_grains,
        30_000 + 49_999
    );
    drop(alice);

    // 6. Fresh wallet from the EXACT SAME 24-word BIP-39 mnemonic (simulating Desktop or Android restore!):
    //    Unclaimed outgoing tokens MUST restore into the Outbox and NEVER auto-mix into spendable balance!
    let restored_l1 = L1Wallet::from_mnemonic(&alice_mnemonic, 5).unwrap();
    let mut restored =
        EcashSession::open(&restore_wallet_path, &restored_l1, Network::Devnet, None).unwrap();
    let join_res = restored
        .join_federation(std::slice::from_ref(&mock.base_url), None, true)
        .unwrap();
    let rest = join_res.restore.expect("restore result returned on join");
    assert_eq!(rest.restored_balance_grains, expected_spendable);
    assert_eq!(rest.unclaimed_sent_tokens_restored, 2);
    assert_eq!(rest.unclaimed_sent_grains, 30_000 + 49_999);

    let rest_snap = restored.snapshot();
    // Spendable balance MUST NOT include unclaimed sent tokens!
    assert_eq!(rest_snap.total_available_grains, expected_spendable);
    assert_eq!(rest_snap.total_unclaimed_sent_grains, 30_000 + 49_999);
    assert_eq!(rest_snap.outgoing_tokens.len(), 2);
    let mut rest_amounts: Vec<u64> = rest_snap
        .outgoing_tokens
        .iter()
        .map(|o| o.amount_grains)
        .collect();
    rest_amounts.sort_unstable();
    assert_eq!(rest_amounts, vec![30_000, 49_999]);
    for tok in &rest_snap.outgoing_tokens {
        assert_eq!(tok.status, OutgoingTokenStatus::Unclaimed);
        assert!(!tok.has_lock_descriptor);
        assert!(decode_token_preview(&tok.token).is_ok());
    }

    // Re-running restore is idempotent (zero duplicates!).
    let rerun = restored.restore_federation(&fed_hex, 32).unwrap();
    assert_eq!(rerun.unspent_notes_restored, 0);
    assert_eq!(rerun.unclaimed_sent_tokens_restored, 0);
    assert_eq!(rerun.unclaimed_sent_grains, 0);
    assert_eq!(restored.snapshot().outgoing_tokens.len(), 2);

    // 1-click reclaim BOTH restored unclaimed outgoing tokens back into spendable balance!
    let restored_ids: Vec<String> = restored
        .snapshot()
        .outgoing_tokens
        .iter()
        .map(|o| o.id.clone())
        .collect();
    for id in restored_ids {
        let _ = restored.reclaim_outgoing(&id).unwrap();
    }
    assert_eq!(
        restored.snapshot().total_available_grains,
        expected_spendable + (30_000 - 1) + (49_999 - 1)
    );
    assert_eq!(restored.snapshot().total_unclaimed_sent_grains, 0);

    drop(bob);
    drop(restored);
    let _ = fs::remove_dir_all(&alice_dir);
    let _ = fs::remove_dir_all(&bob_dir);
    let _ = fs::remove_dir_all(&restore_dir);
}

#[test]
fn sync_federation_is_best_effort_when_sent_token_checkstate_fails() {
    let mock = common::MockFedServer::start(CoreNetwork::Devnet, 0x73);
    let fed_hex = hex::encode(mock.fed_id);

    let (alice_dir, alice_wallet_path) = temp_wallet_path("sync_warn_alice");
    let (bob_dir, bob_wallet_path) = temp_wallet_path("sync_warn_bob");
    let (alice_l1, alice_mnemonic) = L1Wallet::create_new();
    let (bob_l1, _bob_mnemonic) = L1Wallet::create_new();

    let mut alice =
        EcashSession::open(&alice_wallet_path, &alice_l1, Network::Devnet, None).unwrap();
    alice
        .join_federation(std::slice::from_ref(&mock.base_url), None, false)
        .unwrap();
    let alice_ecash_dir = alice.dir().to_path_buf();
    drop(alice);
    mock.fund_wallet_dir(&alice_ecash_dir, None, &alice_mnemonic, 120_000);

    let mut alice =
        EcashSession::open(&alice_wallet_path, &alice_l1, Network::Devnet, None).unwrap();
    let mut bob = EcashSession::open(&bob_wallet_path, &bob_l1, Network::Devnet, None).unwrap();
    bob.join_federation(std::slice::from_ref(&mock.base_url), None, false)
        .unwrap();

    // Alice sends 30,000 grains (retaining an unspent change note + 1 unclaimed sent token).
    let send = alice.send(&fed_hex, 30_000, Some("warn-test")).unwrap();
    let epoch_before = alice.snapshot().federations[0].epoch_id;
    let sent_nf_hex = alice
        .snapshot()
        .outgoing_tokens
        .iter()
        .find(|o| o.id == send.outgoing_id)
        .unwrap()
        .nullifiers_hex[0]
        .clone();
    let sent_nf: [u8; 32] = hex::decode(&sent_nf_hex).unwrap().try_into().unwrap();

    // Bob claims the sent token (advancing the federation epoch!).
    let _ = bob.receive(&send.token, false).unwrap();

    // Inject HTTP 503 specifically when `/v1/checkstate` queries the outgoing sent token nullifier,
    // so federation sync + note-state sync succeed while `sync_sent_token_states` fails transiently.
    mock.fail_checkstate_for_nullifier(Some(sent_nf));

    let summary = alice
        .sync_federation(&fed_hex)
        .expect("sync_federation must succeed best-effort despite sent-token checkstate error");
    assert_eq!(summary.outgoing_claimed_count, 0);
    assert_eq!(summary.warnings.len(), 1, "{:?}", summary.warnings);
    assert!(
        summary.warnings[0].contains("outgoing sent-token status check failed"),
        "{:?}",
        summary.warnings
    );
    assert!(
        alice.snapshot().federations[0].epoch_id > epoch_before,
        "federation epoch update must be preserved even when sent-token status check warns"
    );

    // Once the transient fault clears, a follow-up sync succeeds with zero warnings and marks Claimed.
    mock.fail_checkstate_for_nullifier(None);
    let summary_ok = alice.sync_federation(&fed_hex).unwrap();
    assert!(summary_ok.warnings.is_empty(), "{:?}", summary_ok.warnings);
    assert_eq!(summary_ok.outgoing_claimed_count, 1);
    assert_eq!(
        alice
            .snapshot()
            .outgoing_tokens
            .iter()
            .find(|o| o.id == send.outgoing_id)
            .unwrap()
            .status,
        OutgoingTokenStatus::Claimed
    );

    drop(alice);
    drop(bob);
    let _ = fs::remove_dir_all(&alice_dir);
    let _ = fs::remove_dir_all(&bob_dir);
}

#[test]
fn has_pending_recovery_work_tracks_all_pending_sources_and_skips_idle_wallets() {
    use scruple_cash_core::{MintQuote, MintQuoteState};
    use scruple_cash_wallet::{
        IssuedMintQuoteRef, PendingMeltRecord, PendingMintQuoteRecord, PendingReceiveMode,
        PendingReceiveRecord, PendingSendRecord, SentTokenRecord, SentTokenState,
    };

    let (tmp_dir, wallet_path) = temp_wallet_path("has_pending_recovery");
    let (l1_wallet, _phrase) = L1Wallet::create_new();
    let fed_id = [0x44u8; 32];
    let fed_hex = hex::encode(fed_id);

    let s0 = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    let ecash_dir = s0.dir().to_path_buf();
    drop(s0);

    let store = WalletStore::new(&ecash_dir, None);
    let mut base = store.load().unwrap();
    base.federations.insert(
        fed_hex.clone(),
        dummy_fed_record(fed_id, DEFAULT_TESTNET_MINT_URL, 0, vec![]),
    );
    base.notes.push(WalletNote {
        id: "note_idle".into(),
        fed_id,
        tree_id: 0,
        leaf_index: 1,
        amount: 50_000,
        lock_hash: BEARER_LOCK_HASH,
        lock_desc: None,
        secret: [0x11; 32],
        hd_counter: Some(0),
        state: WalletNoteState::Unspent,
        cached_path: None,
        cached_anchor_root: None,
    });
    base.sent_tokens.insert(
        "sent_idle".into(),
        SentTokenRecord {
            id: "sent_idle".into(),
            fed_id,
            tree_id: 0,
            leaf_index: 2,
            amount_grains: 10_000,
            fee_grains: 1,
            memo: "idle".into(),
            token: sample_token(fed_id, DEFAULT_TESTNET_MINT_URL, "idle", &[10_000]),
            nullifier: [0x22; 32],
            created_unix: 1_750_000_000,
            state: SentTokenState::Unclaimed,
            send_counter: Some(0),
            has_lock_descriptor: false,
        },
    );
    store.save(&base).unwrap();

    // 1. Clean idle wallet (only unspent notes + unclaimed sent tokens) -> false!
    let s = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    assert!(!s.has_pending_recovery_work());
    drop(s);

    // 2. pending_sends non-empty -> true!
    let mut d = base.clone();
    d.pending_sends.insert(
        "req_send_1".into(),
        PendingSendRecord {
            request_id: "req_send_1".into(),
            fed_id,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            gateway_url: DEFAULT_TESTNET_MINT_URL.into(),
            in_tree_id: 0,
            out_tree_id: 0,
            input_note_ids: vec!["note_idle".into()],
            input_nullifiers: vec![[0x33; 32]],
            change_counter: Some(1),
            change_amount: 39_999,
            recipient_secret: [0x44; 32],
            recipient_amount: 10_000,
            recipient_lock_desc: None,
            out_commitments: vec![],
            bind_digest: [0u8; 32],
            recovery_hints: vec![],
            fee_grains: 1,
            memo: "interrupted".into(),
            recipient_send_counter: Some(1),
        },
    );
    store.save(&d).unwrap();
    let s = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    assert!(s.has_pending_recovery_work());
    drop(s);

    // 3. pending_receives: empty token_str -> false; non-empty token_str -> true!
    let mut d = base.clone();
    d.pending_receives.insert(
        format!("{fed_hex}:0:aa"),
        PendingReceiveRecord {
            out_tree_id: 0,
            hd_counter: 2,
            request_id: "req_rx_empty".into(),
            token_str: String::new(),
            fee_grains: 1,
            out_amount: 10_000,
            out_commitments: vec![],
            bind_digest: None,
            recovery_hints: vec![],
            mode: PendingReceiveMode::Plain,
        },
    );
    store.save(&d).unwrap();
    let s = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    assert!(!s.has_pending_recovery_work());
    drop(s);

    d.pending_receives
        .get_mut(&format!("{fed_hex}:0:aa"))
        .unwrap()
        .token_str = "scashA_non_empty".into();
    store.save(&d).unwrap();
    let s = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    assert!(s.has_pending_recovery_work());
    drop(s);

    // 4. pending_melts: non-terminal -> true; terminal (Confirmed/Refunded/Expired) -> false!
    let mk_melt = |state: MeltState| PendingMeltRecord {
        quote_id: "mlq_1".into(),
        request_id: "req_melt_1".into(),
        fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        target_address: "txsl1qdest".into(),
        amount_grains: 20_000,
        fee_reserve_grains: 5_000,
        input_note_ids: vec![],
        input_nullifiers: vec![],
        pending_change_notes: vec![],
        pending_refund_note: None,
        refund_note_id: None,
        refund_lock_hash: None,
        refund_recovery_hint: None,
        out_commitments: vec![],
        bind_digest: [0u8; 32],
        recovery_hints: vec![],
        submitted: true,
        state,
        l1_txid: None,
    };
    for (st, expected) in [
        (MeltState::Pending, true),
        (MeltState::Broadcast, true),
        (MeltState::Confirmed, false),
        (MeltState::Refunded, false),
        (MeltState::Expired, false),
    ] {
        let mut d = base.clone();
        d.pending_melts.insert("mlq_1".into(), mk_melt(st));
        store.save(&d).unwrap();
        let s = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
        assert_eq!(s.has_pending_recovery_work(), expected, "melt state {st:?}");
        drop(s);
    }

    // 5. pending_mint_quotes -> true!
    let mut d = base.clone();
    d.pending_mint_quotes.insert(
        "mq_1".into(),
        PendingMintQuoteRecord {
            fed_id,
            quote: MintQuote {
                quote_id: "mq_1".into(),
                address: "txsl1zdep".into(),
                amount_grains: 50_000,
                credited_grains: 0,
                confirmations: 0,
                required_confirmations: 1,
                state: MintQuoteState::Unpaid,
                expiry_unix: 2_000_000_000,
                monitor_until_unix: 2_000_086_400,
                l1_txid: None,
                claim_pubkey: None,
                guardian_sigs: vec![],
                additional_quote_ids: vec![],
            },
            allocated_counter: None,
            claim_key_index: None,
        },
    );
    store.save(&d).unwrap();
    let s = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    assert!(s.has_pending_recovery_work());
    drop(s);

    // 6. recent_issued_mint_quotes: unexpired or 0 -> true; expired in past -> false!
    for (monitor_until, expected) in [(u64::MAX / 2, true), (0u64, true), (1u64, false)] {
        let mut d = base.clone();
        d.recent_issued_mint_quotes.insert(
            "mq_recent".into(),
            IssuedMintQuoteRef {
                fed_id,
                monitor_until_unix: monitor_until,
                claim_key_index: Some(0),
            },
        );
        store.save(&d).unwrap();
        let s = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
        assert_eq!(
            s.has_pending_recovery_work(),
            expected,
            "monitor_until_unix={monitor_until}"
        );
        drop(s);
    }

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn sha256_htlc_0x03_capability_gate_create_claim_and_refund_end_to_end() {
    use scruple::ecash::{
        compute_htlc_sha256_digest, LockDescriptor, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256,
        LOCK_TAG_P2PK,
    };

    let (tmp_dir, alice_wallet_path) = temp_wallet_path("sha256_htlc_alice");
    let bob_wallet_path = tmp_dir.join("bob_wallet.json");
    let (alice_l1, alice_phrase) = L1Wallet::create_new();
    let (bob_l1, _) = L1Wallet::create_new();

    // 1. Legacy/disabled federation (omits supported_lock_tags => implicitly [0x01, 0x02]):
    //    EcashSession::htlc_create_sha256_note MUST refuse before locking any funds!
    let disabled_fed = common::MockFedServer::start(CoreNetwork::Devnet, 0x61);
    disabled_fed.set_supported_lock_tags(vec![]);
    let disabled_id_hex = hex::encode(disabled_fed.fed_id);

    let mut alice =
        EcashSession::open(&alice_wallet_path, &alice_l1, Network::Devnet, None).unwrap();
    let bob = EcashSession::open(&bob_wallet_path, &bob_l1, Network::Devnet, None).unwrap();
    let bob_pk = bob.sqisign_pubkey();
    drop(bob);

    let join_disabled = alice
        .join_federation(std::slice::from_ref(&disabled_fed.base_url), None, false)
        .unwrap();
    assert_eq!(
        join_disabled.federation.supported_lock_tags,
        vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC]
    );
    assert!(!join_disabled.federation.supports_sha256_htlc());
    assert!(alice
        .federation_supports_lock_tag(&disabled_id_hex, LOCK_TAG_HTLC)
        .unwrap());
    assert!(!alice
        .federation_supports_lock_tag(&disabled_id_hex, LOCK_TAG_HTLC_SHA256)
        .unwrap());

    let alice_dir = alice.dir().to_path_buf();
    drop(alice);
    disabled_fed.fund_wallet_dir(&alice_dir, None, &alice_phrase, 100_000);
    let mut alice =
        EcashSession::open(&alice_wallet_path, &alice_l1, Network::Devnet, None).unwrap();

    let preimage: [u8; 32] = core::array::from_fn(|i| i as u8);
    let payment_hash = compute_htlc_sha256_digest(&preimage);
    assert_eq!(
        hex::encode(payment_hash),
        "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd"
    );

    let err_legacy = alice
        .htlc_create_sha256_note(
            &disabled_id_hex,
            40_000,
            payment_hash,
            bob_pk,
            600,
            Some("ln-refused"),
        )
        .unwrap_err();
    assert!(
        err_legacy.to_string().contains("0x03"),
        "expected capability gate error mentioning 0x03, got: {err_legacy}"
    );
    assert_eq!(alice.snapshot().total_available_grains, 100_000);

    // Explicit [0x01, 0x02] is also refused!
    disabled_fed.set_supported_lock_tags(vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC]);
    let err_disabled = alice
        .htlc_create_sha256_note(
            &disabled_id_hex,
            40_000,
            payment_hash,
            bob_pk,
            600,
            Some("ln-refused-2"),
        )
        .unwrap_err();
    assert!(err_disabled.to_string().contains("0x03"));
    assert_eq!(alice.snapshot().total_available_grains, 100_000);

    // 2. Enabled federation ([0x01, 0x02, 0x03]): full create -> guard -> claim & refund lifecycle!
    let enabled_fed = common::MockFedServer::start(CoreNetwork::Devnet, 0x72);
    let enabled_id_hex = hex::encode(enabled_fed.fed_id);
    let join_enabled = alice
        .join_federation(std::slice::from_ref(&enabled_fed.base_url), None, false)
        .unwrap();
    assert_eq!(
        join_enabled.federation.supported_lock_tags,
        vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256]
    );
    assert!(join_enabled.federation.supports_sha256_htlc());
    assert!(alice
        .federation_supports_lock_tag(&enabled_id_hex, LOCK_TAG_HTLC_SHA256)
        .unwrap());

    drop(alice);
    enabled_fed.fund_wallet_dir(&alice_dir, None, &alice_phrase, 200_000);
    let mut alice =
        EcashSession::open(&alice_wallet_path, &alice_l1, Network::Devnet, None).unwrap();

    // Create 0x03 SHA-256 HTLC note for Bob to claim.
    let (send_claim, lock_claim) = alice
        .htlc_create_sha256_note(
            &enabled_id_hex,
            60_000,
            payment_hash,
            bob_pk,
            600,
            Some("ln-claim"),
        )
        .unwrap();
    assert_eq!(lock_claim.htlc_digest, payment_hash);
    assert_eq!(lock_claim.receiver_pk, bob_pk);
    assert_eq!(lock_claim.refund_pk, alice.sqisign_pubkey());

    // Offline preview decodes 0x03 lock descriptor cleanly.
    let prev = decode_token_preview(&send_claim.token).unwrap();
    assert!(prev.has_lock_descriptor);
    assert!(prev.has_htlc_lock());
    assert!(prev.has_sha256_htlc_lock());
    assert_eq!(
        prev.lock_descriptors,
        vec![LockDescriptor::HtlcSha256(lock_claim)]
    );

    // Outbox tracks the locked 0x03 token and refuses bearer reclaim_outgoing().
    let outbox = alice.sent_tokens(Some(&enabled_id_hex)).unwrap();
    let rec = outbox
        .iter()
        .find(|o| o.id == send_claim.outgoing_id)
        .expect("0x03 token recorded in outbox");
    assert!(rec.has_lock_descriptor);
    assert_eq!(rec.status, OutgoingTokenStatus::Unclaimed);
    assert!(alice.reclaim_outgoing(&rec.id).is_err());

    // Bob (not yet joined to enabled_fed) calling plain receive(..., true) MUST be rejected
    // BEFORE auto-joining the mint!
    let mut bob = EcashSession::open(&bob_wallet_path, &bob_l1, Network::Devnet, None).unwrap();
    let err_plain_unjoined = bob.receive(&send_claim.token, true).unwrap_err();
    assert!(
        err_plain_unjoined.to_string().contains("HTLC"),
        "expected HTLC plain-receive rejection, got: {err_plain_unjoined}"
    );
    assert!(
        bob.snapshot().federations.is_empty(),
        "plain receive() on HTLC token must not auto-join unknown mints"
    );

    // Join Bob, verify wrong preimage fails and valid SHA-256 preimage claims cleanly!
    bob.join_federation(std::slice::from_ref(&enabled_fed.base_url), None, false)
        .unwrap();
    assert!(bob.receive(&send_claim.token, false).is_err());
    assert!(bob.htlc_claim(&send_claim.token, [0x00u8; 32]).is_err());

    let claimed = bob.htlc_claim(&send_claim.token, preimage).unwrap();
    assert_eq!(claimed.amount_grains, 59_999);
    assert_eq!(bob.snapshot().total_available_grains, 59_999);

    // 3. Create a second 0x03 HTLC note for refund after locktime expiry!
    let (send_refund, lock_refund) = alice
        .htlc_create_sha256_note(
            &enabled_id_hex,
            40_000,
            payment_hash,
            bob_pk,
            60,
            Some("ln-refund"),
        )
        .unwrap();
    // Early refund before locktime MUST fail.
    assert!(alice.htlc_refund(&send_refund.token).is_err());

    // Advance consensus timestamp past locktime -> Bob cannot claim, Alice refunds cleanly!
    enabled_fed.advance_epoch_timestamp(lock_refund.locktime + 5);
    assert!(bob.htlc_claim(&send_refund.token, preimage).is_err());

    let refunded = alice.htlc_refund(&send_refund.token).unwrap();
    assert_eq!(refunded.amount_grains, 39_999);
    let outbox_after = alice.sent_tokens(Some(&enabled_id_hex)).unwrap();
    let refunded_rec = outbox_after
        .iter()
        .find(|o| o.id == send_refund.outgoing_id)
        .unwrap();
    assert_eq!(refunded_rec.status, OutgoingTokenStatus::Reclaimed);

    drop(alice);
    drop(bob);
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn sip0003_sub_seed_ecash_session_open_reopen_golden_vector_and_mock_fed_restore() {
    use scruple_cash_core::{derive_note_secret, derive_send_note_secret};

    let (tmp_dir, wallet_path) = temp_wallet_path("sip0003-subseed-e2e");

    // 1. SIP-0003 §3.6 Vector A slot 1 canonical token -> L1 Wallet::from_sub_seed -> EcashSession::open.
    let vector_a_slot1_token = "xslsubAAQEAAABWn92CGnkCjd5NnzggqBeK-VCu4gHnmEUoxdy41lWLnFqzkd39vEQDiKW2KiwXiFR9dQGTaC92OHe0ypmtXupYToe9lA";
    let sub_a1 = L1Wallet::from_sub_seed(vector_a_slot1_token, 1).expect("import Vector A slot 1");
    assert!(sub_a1.is_sub_seed());
    assert_eq!(sub_a1.subseed_index(), Some(1));
    assert!(sub_a1.recovery_mnemonic().unwrap().is_none());

    let fp_a1 = sub_a1
        .ecash_seed_fingerprint_12hex()
        .unwrap()
        .expect("sub-seed wallet must produce deterministic ecash seed fingerprint");
    assert_eq!(fp_a1.len(), 12);

    let sess_a1 = EcashSession::open(&wallet_path, &sub_a1, Network::Devnet, None)
        .expect("EcashSession::open must succeed for sub-seed wallet");
    assert!(sess_a1.is_sub_seed());
    assert_eq!(sess_a1.subseed_index(), Some(1));
    assert_eq!(
        sess_a1.dir(),
        ecash_network_dir(&wallet_path, &fp_a1, Network::Devnet)
    );
    let pk_a1 = sess_a1.sqisign_pubkey();
    let dir_a1 = sess_a1.dir().to_path_buf();
    drop(sess_a1);

    // Inspect persisted sidecar `WalletData` directly via `WalletStore`.
    let sidecar_data = WalletStore::new(&dir_a1, None).load().unwrap();
    assert!(sidecar_data.is_sub_seed());
    assert_eq!(sidecar_data.subseed_index, Some(1));
    assert!(sidecar_data.mnemonic.is_empty());
    let root_a1 = sidecar_data.resolve_root_seed().unwrap();
    let fed_aa = [0xAAu8; 32];
    assert_eq!(
        hex::encode(*derive_note_secret(&root_a1, &fed_aa, 0, 0)),
        "4558e160691a3d7d4d816896e3d456ad603efb015535efd235a95c56efecddf5"
    );
    assert_eq!(
        hex::encode(*derive_send_note_secret(&root_a1, &fed_aa, 0, 0)),
        "c201372935b57b9214df78bfdc7ea64d2b53bd9562fbf0751fe25490948c21f4"
    );

    // Reopen from disk preserves identity & keys.
    let reopened_a1 = EcashSession::open(&wallet_path, &sub_a1, Network::Devnet, None)
        .expect("reopen sub-seed EcashSession from disk");
    assert!(reopened_a1.is_sub_seed());
    assert_eq!(reopened_a1.subseed_index(), Some(1));
    assert_eq!(reopened_a1.sqisign_pubkey(), pk_a1);
    drop(reopened_a1);

    // 2. End-to-end live mock federation flow: primary wallet vs derived sub-seed slot 1!
    let fed = common::MockFedServer::start(CoreNetwork::Devnet, 0x33);
    let (primary, _phrase) = L1Wallet::create_new();
    let tok_slot1 = primary.derive_sub_seed_token(1).unwrap();
    let sub1 = L1Wallet::from_sub_seed(&tok_slot1, 1).unwrap();

    let primary_wallet_path = tmp_dir.join("primary_wallet.json");
    let sub1_wallet_path = tmp_dir.join("sub1_wallet.json");
    let sub1_restore_path = tmp_dir.join("sub1_restore_wallet.json");

    let mut primary_sess =
        EcashSession::open(&primary_wallet_path, &primary, Network::Devnet, None).unwrap();
    let mut sub1_sess =
        EcashSession::open(&sub1_wallet_path, &sub1, Network::Devnet, Some("sub-pass")).unwrap();
    assert!(!primary_sess.is_sub_seed());
    assert!(sub1_sess.is_sub_seed());
    assert_eq!(sub1_sess.subseed_index(), Some(1));
    assert_ne!(primary_sess.sqisign_pubkey(), sub1_sess.sqisign_pubkey());

    let fed_hex = hex::encode(fed.fed_id);
    primary_sess
        .join_federation(std::slice::from_ref(&fed.base_url), None, false)
        .unwrap();
    sub1_sess
        .join_federation(std::slice::from_ref(&fed.base_url), None, false)
        .unwrap();
    let sub1_ecash_dir = sub1_sess.dir().to_path_buf();
    drop(sub1_sess);

    // Fund the sub-seed wallet's sidecar using its `sub_seed_64` root seed and verify balance!
    fed.fund_wallet_dir_auto(&sub1_ecash_dir, Some("sub-pass"), 120_000);

    let mut sub1_reopened =
        EcashSession::open(&sub1_wallet_path, &sub1, Network::Devnet, Some("sub-pass")).unwrap();
    assert_eq!(sub1_reopened.snapshot().total_available_grains, 120_000);

    // Send a bearer token from the sub-seed wallet (proves STARK spend + change derivation under sub_seed_64!).
    let sent = sub1_reopened
        .send(&fed_hex, 50_000, Some("sub-seed payment"))
        .expect("sub-seed wallet must send eCash cleanly");
    assert_eq!(sent.amount_grains, 50_000);
    // Change = 120_000 - 50_000 - 1 (swap fee) = 69_999.
    assert_eq!(sub1_reopened.snapshot().total_available_grains, 69_999);
    drop(sub1_reopened);

    // Primary wallet restoring on the same federation MUST NOT discover any of sub1's notes!
    let primary_restore = primary_sess.restore_federation(&fed_hex, 16).unwrap();
    assert_eq!(primary_restore.unspent_notes_restored, 0);
    assert_eq!(primary_restore.restored_balance_grains, 0);
    assert_eq!(primary_restore.unclaimed_sent_tokens_restored, 0);
    drop(primary_sess);

    // A fresh device importing the SAME sub-seed slot 1 token MUST restore BOTH the 69_999
    // unspent change note AND the 50_000 unclaimed outgoing bearer token via `restore_federation`!
    let sub1_fresh = L1Wallet::from_sub_seed(&tok_slot1, 1).unwrap();
    let mut sub1_restored =
        EcashSession::open(&sub1_restore_path, &sub1_fresh, Network::Devnet, None).unwrap();
    let join_res = sub1_restored
        .join_federation(std::slice::from_ref(&fed.base_url), None, true)
        .expect("fresh sub-seed wallet must join + restore cleanly");
    let restore = join_res.restore.expect("restore summary");
    assert_eq!(restore.unspent_notes_restored, 1);
    assert_eq!(restore.restored_balance_grains, 69_999);
    assert_eq!(restore.unclaimed_sent_tokens_restored, 1);
    assert_eq!(restore.unclaimed_sent_grains, 50_000);
    assert_eq!(sub1_restored.snapshot().total_available_grains, 69_999);

    drop(sub1_restored);
    let _ = fs::remove_dir_all(&tmp_dir);
}

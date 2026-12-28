//! End-to-end integration tests for the `scruple ecash` (alias `scruple spending`) CLI.
//!
//! All tests are offline and deterministic (zero external network calls).

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use scruple::chain::ChainState;
use scruple::ecash::storage::{save_activity, save_meta, save_outgoing};
use scruple::ecash::{
    ecash_network_dir, CustodyMode, EcashActivityKind, EcashActivityRecord, EcashMeta,
    EcashSession, FederationStatus, MeltState, MintQuoteState, OutgoingTokenRecord,
    OutgoingTokenStatus, DEFAULT_SOFT_BALANCE_CAP_GRAINS,
};
use scruple::p2p::NodeContext;
use scruple::params::{
    Network, NetworkParams, DEFAULT_MAINNET_MINT_NAME, DEFAULT_MAINNET_MINT_URL,
    DEFAULT_TESTNET_MINT_URL,
};
use scruple::pow::RandomXEngine;
use scruple::rpc::start_rpc_with_addr;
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

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "scruple-ecash-cli-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn scruple_bin() -> &'static str {
    env!("CARGO_BIN_EXE_scruple")
}

fn run_cli(args: &[&str], envs: &[(&str, &str)], stdin_bytes: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(scruple_bin());
    cmd.args(args);
    cmd.env_remove("SCRUPLE_PASSPHRASE");
    cmd.env_remove("SCRUPLE_RPC_TOKEN");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn scruple CLI");
    if let Some(data) = stdin_bytes {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(data)
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait scruple CLI")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn sample_token(fed_id: [u8; 32], gateway_url: &str, memo: &str, amounts: &[u64]) -> String {
    let notes = amounts
        .iter()
        .enumerate()
        .map(|(i, &amount)| CompactNote {
            tree_id: 1,
            leaf_index: i as u32,
            amount,
            secret: [(i as u8).wrapping_add(0x33); 32],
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

fn dummy_fed_record(
    fed_id: [u8; 32],
    url: &str,
    active_tree_id: u32,
    retired_trees: Vec<RetiredTreeInfo>,
) -> FederationRecord {
    let second_url = format!("{url}/g2");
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
                guardians: vec![
                    GuardianDescriptor {
                        guardian_id: 0,
                        name: "guardian-alpha".into(),
                        url: url.to_string(),
                        mldsa65_pk: vec![0x01; 32],
                        cold_master_pk: [0x02; 83],
                        hot_master_pk: [0x03; 83],
                    },
                    GuardianDescriptor {
                        guardian_id: 1,
                        name: "guardian-beta".into(),
                        url: second_url.clone(),
                        mldsa65_pk: vec![0x04; 32],
                        cold_master_pk: [0x05; 83],
                        hot_master_pk: [0x06; 83],
                    },
                ],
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
            epoch_id: 17,
            epoch_timestamp: 1_750_000_000,
            bft_epoch_seq: None,
            supported_lock_tags: vec![],
            htlc_preimage_disclosure: false,
        },
        guardian_urls: vec![url.to_string(), second_url],
        soft_balance_cap_grains: DEFAULT_SOFT_BALANCE_CAP_GRAINS,
        cached_subtrees: BTreeMap::new(),
        last_attested_epoch_id: 17,
        last_attested_epoch_timestamp: 1_750_000_000,
    }
}

/// Seed a realistic Testnet eCash store next to `wallet_path` with zero external network calls.
fn seed_testnet_ecash_store(
    wallet_path: &Path,
    l1_wallet: &L1Wallet,
    passphrase: Option<&str>,
    fed_id: [u8; 32],
) -> (PathBuf, String) {
    let session = EcashSession::open(wallet_path, l1_wallet, Network::Testnet, passphrase).unwrap();
    let ecash_dir = session.dir().to_path_buf();
    drop(session);

    let fed_hex = hex::encode(fed_id);
    let store = WalletStore::new(&ecash_dir, passphrase.map(str::to_string));
    let mut data = store.load().unwrap();

    data.federations.insert(
        fed_hex.clone(),
        dummy_fed_record(
            fed_id,
            DEFAULT_TESTNET_MINT_URL,
            2,
            vec![RetiredTreeInfo {
                tree_id: 1,
                final_root: [0x99; 32],
                leaf_count: 10,
                retired_at_epoch: 10,
                sunset_unix: 1_800_000_000,
            }],
        ),
    );

    // 1 active-tree unspent note (1.5 XSL) + 1 retired-tree unspent note (0.25 XSL).
    data.notes.push(WalletNote {
        id: "note_active_1".into(),
        fed_id,
        tree_id: 2,
        leaf_index: 5,
        amount: 150_000_000,
        secret: [0xaa; 32],
        lock_hash: BEARER_LOCK_HASH,
        lock_desc: None,
        hd_counter: Some(0),
        state: WalletNoteState::Unspent,
        cached_path: None,
        cached_anchor_root: None,
    });
    data.notes.push(WalletNote {
        id: "note_retired_1".into(),
        fed_id,
        tree_id: 1,
        leaf_index: 2,
        amount: 25_000_000,
        secret: [0xad; 32],
        lock_hash: BEARER_LOCK_HASH,
        lock_desc: None,
        hd_counter: Some(1),
        state: WalletNoteState::Unspent,
        cached_path: None,
        cached_anchor_root: None,
    });

    // 1 PAID pending deposit quote ready to claim.
    data.pending_mint_quotes.insert(
        "mq_ready_1".into(),
        PendingMintQuoteRecord {
            fed_id,
            quote: MintQuote {
                quote_id: "mq_ready_1".into(),
                address: "txsl1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9f3p4x".into(),
                amount_grains: 50_000_000,
                credited_grains: 50_000_000,
                confirmations: 1,
                required_confirmations: 1,
                state: MintQuoteState::Paid,
                expiry_unix: 1_800_000_000,
                monitor_until_unix: 1_802_592_000,
                l1_txid: Some([0x55; 32]),
                claim_pubkey: None,
                guardian_sigs: vec![],
                additional_quote_ids: vec![],
            },
            allocated_counter: None,
            claim_key_index: None,
        },
    );

    // 1 pending withdrawal (melt) with returning change note.
    data.pending_melts.insert(
        "melt_pend_1".into(),
        PendingMeltRecord {
            fed_id,
            quote_id: "melt_pend_1".into(),
            request_id: "req_melt_1".into(),
            in_tree_id: 2,
            out_tree_id: 2,
            target_address: "txsl1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9f3p4x"
                .into(),
            amount_grains: 30_000_000,
            fee_reserve_grains: 5_000,
            input_note_ids: vec!["note_spent_melt".into()],
            input_nullifiers: vec![[0x01; 32]],
            pending_change_notes: vec![PendingOutputNote {
                fed_id,
                tree_id: 2,
                amount: 10_000_000,
                secret: [0x77; 32],
                lock_hash: BEARER_LOCK_HASH,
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
            state: MeltState::Broadcast,
            l1_txid: Some([0x66; 32]),
        },
    );

    store.save(&data).unwrap();

    // Save selected_fed_id in meta.json.
    save_meta(
        &ecash_dir,
        &EcashMeta {
            default_mint_dismissed: false,
            selected_fed_id: Some(fed_hex.clone()),
        },
    )
    .unwrap();

    // Save 1 unclaimed outgoing bearer token in encrypted outgoing.enc.
    let outgoing_tok = sample_token(fed_id, DEFAULT_TESTNET_MINT_URL, "coffee", &[12_000_000]);
    save_outgoing(
        &ecash_dir,
        &[OutgoingTokenRecord {
            id: "out_pending_1".into(),
            fed_id: fed_hex.clone(),
            amount_grains: 12_000_000,
            fee_grains: 1,
            memo: "coffee".into(),
            token: outgoing_tok.clone(),
            tree_id: 2,
            leaf_indices: vec![11],
            nullifiers_hex: vec![hex::encode([0x99; 32])],
            created_unix: 1_750_000_500,
            status: OutgoingTokenStatus::Unclaimed,
            send_counter: None,
            has_lock_descriptor: false,
        }],
        passphrase,
    )
    .unwrap();

    // Save 2 chronological activity entries.
    save_activity(
        &ecash_dir,
        &[
            EcashActivityRecord {
                id: "act_1".into(),
                kind: EcashActivityKind::Deposit,
                fed_id: fed_hex.clone(),
                amount_grains: 200_000_000,
                fee_grains: 0,
                memo: None,
                l1_txid: Some(hex::encode([0x12; 32])),
                quote_id: Some("mq_old".into()),
                sent_id: None,
                timestamp_unix: 1_750_000_100,
            },
            EcashActivityRecord {
                id: "act_2".into(),
                kind: EcashActivityKind::Sent,
                fed_id: fed_hex,
                amount_grains: 12_000_000,
                fee_grains: 1,
                memo: Some("coffee".into()),
                l1_txid: None,
                quote_id: None,
                sent_id: Some("out_pending_1".into()),
                timestamp_unix: 1_750_000_500,
            },
        ],
    )
    .unwrap();

    (ecash_dir, outgoing_tok)
}

#[test]
fn help_and_subcommand_aliases_work() {
    for args in [
        &["ecash", "--help"][..],
        &["spending", "--help"][..],
        &["ecash", "mints", "--help"][..],
        &["ecash", "deposit", "--help"][..],
        &["ecash", "withdraw", "--help"][..],
    ] {
        let out = run_cli(args, &[], None);
        assert!(
            out.status.success(),
            "args={args:?} failed: stderr={}",
            stderr_str(&out)
        );
    }
}

#[test]
fn decode_token_offline_without_wallet_or_network() {
    let fed_id = [0x42u8; 32];
    let raw = sample_token(
        fed_id,
        DEFAULT_TESTNET_MINT_URL,
        "lunch split",
        &[15_000_000, 5_000_000],
    );
    let uri = format!("scruple://ecash/{raw}");

    // 1. Human-readable offline decode (default mainnet, no wallet file exists).
    let out = run_cli(&["ecash", "decode", &uri], &[], None);
    assert!(out.status.success(), "stderr={}", stderr_str(&out));
    let stdout = stdout_str(&out);
    assert!(stdout.contains("0.20000000 XSL"), "{stdout}");
    assert!(stdout.contains(&hex::encode(fed_id)), "{stdout}");
    assert!(stdout.contains(DEFAULT_TESTNET_MINT_URL), "{stdout}");
    assert!(stdout.contains("lunch split"), "{stdout}");
    assert!(stdout.contains("Notes:        2"), "{stdout}");

    // 2. JSON offline decode via `spending` alias and stdin `-` (must NOT echo raw bearer secret).
    let out_json = run_cli(
        &["spending", "decode", "-", "--json"],
        &[],
        Some(format!("  {raw}\n").as_bytes()),
    );
    assert!(
        out_json.status.success(),
        "stderr={}",
        stderr_str(&out_json)
    );
    let decode_json_str = stdout_str(&out_json);
    assert!(
        !decode_json_str.contains(&raw),
        "decode --json must not leak raw bearer token secret"
    );
    let v: serde_json::Value = serde_json::from_str(&decode_json_str).unwrap();
    assert_eq!(v["total_amount_grains"], 20_000_000);
    assert_eq!(v["note_count"], 2);
    assert_eq!(v["memo"], "lunch split");
    assert_eq!(v["fed_id"], hex::encode(fed_id));
    assert_eq!(v["gateway_url"], DEFAULT_TESTNET_MINT_URL);
    assert!(v.get("normalized_token").is_none());

    // 3. Corrupted token fails cleanly.
    let mut bad = raw.clone();
    bad.pop();
    bad.push('Z');
    let out_bad = run_cli(&["ecash", "decode", &bad], &[], None);
    assert!(!out_bad.status.success());
    assert!(
        stderr_str(&out_bad).to_ascii_lowercase().contains("token"),
        "stderr={}",
        stderr_str(&out_bad)
    );
}

#[test]
fn offline_mainnet_default_nostr_mint_balance_mints_and_dismiss_cycle() {
    let dir = temp_dir("mainnet-offline");
    let wallet_path = dir.join("wallet.json");
    let wallet_arg = wallet_path.to_str().unwrap();

    let (l1_wallet, _mnemonic) = L1Wallet::create_new();
    l1_wallet.save_with_passphrase(&wallet_path, None).unwrap();

    // Seed a Mainnet eCash store with "The Nostr Mint" (https://scruple.grownostr.org).
    let fed_id = [0x91u8; 32];
    let fed_hex = hex::encode(fed_id);
    let fed_prefix = &fed_hex[..12];

    let session = EcashSession::open(&wallet_path, &l1_wallet, Network::Mainnet, None).unwrap();
    let ecash_dir = session.dir().to_path_buf();
    drop(session);

    let store = WalletStore::new(&ecash_dir, None);
    let mut data = store.load().unwrap();
    let mut nostr_rec = dummy_fed_record(fed_id, DEFAULT_MAINNET_MINT_URL, 0, vec![]);
    nostr_rec.info.network = CoreNetwork::Mainnet;
    data.federations.insert(fed_hex.clone(), nostr_rec);
    data.notes.push(WalletNote {
        id: "mn_note_1".into(),
        fed_id,
        tree_id: 0,
        leaf_index: 1,
        amount: 250_000_000,
        lock_hash: BEARER_LOCK_HASH,
        lock_desc: None,
        secret: [0x22; 32],
        hd_counter: Some(0),
        state: WalletNoteState::Unspent,
        cached_path: None,
        cached_anchor_root: None,
    });
    store.save(&data).unwrap();
    save_meta(
        &ecash_dir,
        &EcashMeta {
            default_mint_dismissed: false,
            selected_fed_id: Some(fed_hex.clone()),
        },
    )
    .unwrap();

    // 1. Default network (Mainnet) `ecash balance` & `spending status` succeed and show "The Nostr Mint".
    let bal_out = run_cli(&["ecash", "--wallet", wallet_arg, "balance"], &[], None);
    assert!(bal_out.status.success(), "stderr={}", stderr_str(&bal_out));
    let bal_text = stdout_str(&bal_out);
    assert!(
        bal_text.contains("Spending (eCash) — mainnet"),
        "{bal_text}"
    );
    assert!(bal_text.contains("2.50000000 XSL"), "{bal_text}");
    assert!(bal_text.contains(DEFAULT_MAINNET_MINT_NAME), "{bal_text}");
    assert!(bal_text.contains("[default]"), "{bal_text}");

    let status_out = run_cli(
        &[
            "spending",
            "status",
            "--network",
            "mainnet",
            "--wallet",
            wallet_arg,
            "--json",
        ],
        &[],
        None,
    );
    assert!(
        status_out.status.success(),
        "stderr={}",
        stderr_str(&status_out)
    );
    let status_json: serde_json::Value = serde_json::from_str(&stdout_str(&status_out)).unwrap();
    assert_eq!(status_json["network"], "mainnet");
    assert_eq!(status_json["spending"]["available_grains"], 250_000_000);
    assert_eq!(
        status_json["federations"][0]["display_name"],
        DEFAULT_MAINNET_MINT_NAME
    );
    assert_eq!(status_json["federations"][0]["is_default"], true);

    // 2. `mints list` displays "The Nostr Mint" and https://scruple.grownostr.org.
    let list_out = run_cli(
        &["ecash", "--wallet", wallet_arg, "mints", "list"],
        &[],
        None,
    );
    assert!(
        list_out.status.success(),
        "stderr={}",
        stderr_str(&list_out)
    );
    let list_text = stdout_str(&list_out);
    assert!(list_text.contains(DEFAULT_MAINNET_MINT_NAME), "{list_text}");
    assert!(list_text.contains(DEFAULT_MAINNET_MINT_URL), "{list_text}");

    // 3. `mints leave --force` dismisses default Mainnet mint and prints re-join command with https://scruple.grownostr.org.
    let leave_out = run_cli(
        &[
            "ecash", "--wallet", wallet_arg, "mints", "leave", fed_prefix, "--force",
        ],
        &[],
        None,
    );
    assert!(
        leave_out.status.success(),
        "stderr={}",
        stderr_str(&leave_out)
    );
    let leave_text = stdout_str(&leave_out);
    assert!(
        leave_text.contains(DEFAULT_MAINNET_MINT_NAME)
            && leave_text.contains(DEFAULT_MAINNET_MINT_URL),
        "{leave_text}"
    );

    // 4. After dismissing default Mainnet mint, `mints list` does NOT auto-join and shows re-join hint.
    let after_list = run_cli(
        &["ecash", "--wallet", wallet_arg, "mints", "list"],
        &[],
        None,
    );
    assert!(
        after_list.status.success(),
        "stderr={}",
        stderr_str(&after_list)
    );
    let after_text = stdout_str(&after_list);
    assert!(
        after_text.contains("No joined eCash mints on mainnet."),
        "{after_text}"
    );
    assert!(
        after_text.contains(DEFAULT_MAINNET_MINT_NAME)
            && after_text.contains(DEFAULT_MAINNET_MINT_URL),
        "{after_text}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn offline_testnet_wallet_balance_mints_pending_history_receive_and_leave_safety_guard() {
    let dir = temp_dir("full-offline");
    let wallet_path = dir.join("wallet.json");
    let wallet_arg = wallet_path.to_str().unwrap();

    // Create an encrypted HD wallet so we also exercise $SCRUPLE_PASSPHRASE end-to-end.
    let (l1_wallet, _mnemonic) = L1Wallet::create_new();
    let pass = "cli-ecash-test-pass";
    l1_wallet
        .save_with_passphrase(&wallet_path, Some(pass))
        .unwrap();

    let fed_id = [0x24u8; 32];
    let fed_hex = hex::encode(fed_id);
    let fed_prefix = &fed_hex[..12];
    let (_ecash_dir, outgoing_tok) =
        seed_testnet_ecash_store(&wallet_path, &l1_wallet, Some(pass), fed_id);

    // 1. Wrong passphrase is rejected cleanly.
    let bad_pass = run_cli(
        &[
            "ecash",
            "--network",
            "testnet",
            "--wallet",
            wallet_arg,
            "balance",
        ],
        &[("SCRUPLE_PASSPHRASE", "wrong-pass")],
        None,
    );
    assert!(!bad_pass.status.success());

    // 2. `balance` human output shows totals, default badge, retired-coin warning.
    let bal_out = run_cli(
        &[
            "ecash",
            "--network",
            "testnet",
            "--wallet",
            wallet_arg,
            "balance",
        ],
        &[("SCRUPLE_PASSPHRASE", pass)],
        None,
    );
    assert!(bal_out.status.success(), "stderr={}", stderr_str(&bal_out));
    let bal_text = stdout_str(&bal_out);
    assert!(bal_text.contains("1.75000000 XSL"), "{bal_text}");
    assert!(bal_text.contains("0.10000000 XSL"), "{bal_text}"); // pending change
    assert!(bal_text.contains("0.50000000 XSL"), "{bal_text}"); // pending deposit
    assert!(bal_text.contains("0.30000000 XSL"), "{bal_text}"); // pending withdrawal
    assert!(bal_text.contains("[default]"), "{bal_text}");
    assert!(bal_text.contains("older coin(s)"), "{bal_text}");

    // 3. `spending status --json` structured output.
    let bal_json = run_cli(
        &[
            "spending",
            "status",
            "--network",
            "testnet",
            "--wallet",
            wallet_arg,
            "--json",
        ],
        &[("SCRUPLE_PASSPHRASE", pass)],
        None,
    );
    assert!(
        bal_json.status.success(),
        "stderr={}",
        stderr_str(&bal_json)
    );
    let bj: serde_json::Value = serde_json::from_str(&stdout_str(&bal_json)).unwrap();
    assert_eq!(bj["spending"]["available_grains"], 175_000_000);
    assert_eq!(bj["spending"]["pending_change_grains"], 10_000_000);
    assert_eq!(bj["spending"]["pending_deposit_grains"], 50_000_000);
    assert_eq!(bj["spending"]["pending_withdrawal_grains"], 30_000_000);
    assert_eq!(bj["spending"]["unclaimed_outgoing_count"], 1);
    assert_eq!(bj["federations"].as_array().unwrap().len(), 1);

    // 4. `mints list` & `mints info` & `mints set-cap`.
    let list_out = run_cli(
        &[
            "ecash",
            "mints",
            "list",
            "--network",
            "testnet",
            "--wallet",
            wallet_arg,
        ],
        &[("SCRUPLE_PASSPHRASE", pass)],
        None,
    );
    assert!(
        list_out.status.success(),
        "stderr={}",
        stderr_str(&list_out)
    );
    let list_text = stdout_str(&list_out);
    assert!(list_text.contains(fed_prefix), "{list_text}");
    assert!(list_text.contains("3-of-4"), "{list_text}");
    assert!(list_text.contains("[default]"), "{list_text}");
    assert!(list_text.contains(DEFAULT_TESTNET_MINT_URL), "{list_text}");

    let info_out = run_cli(
        &[
            "ecash",
            "mints",
            "info",
            fed_prefix,
            "--network",
            "testnet",
            "--wallet",
            wallet_arg,
        ],
        &[("SCRUPLE_PASSPHRASE", pass)],
        None,
    );
    assert!(
        info_out.status.success(),
        "stderr={}",
        stderr_str(&info_out)
    );
    let info_text = stdout_str(&info_out);
    assert!(info_text.contains(&fed_hex), "{info_text}");
    assert!(info_text.contains("guardian-alpha"), "{info_text}");
    assert!(info_text.contains("guardian-beta"), "{info_text}");
    assert!(
        info_text.contains("active=2, retired_trees=1"),
        "{info_text}"
    );

    let cap_out = run_cli(
        &[
            "ecash",
            "mints",
            "set-cap",
            fed_prefix,
            "250",
            "--network",
            "testnet",
            "--wallet",
            wallet_arg,
            "--json",
        ],
        &[("SCRUPLE_PASSPHRASE", pass)],
        None,
    );
    assert!(cap_out.status.success(), "stderr={}", stderr_str(&cap_out));
    let cj: serde_json::Value = serde_json::from_str(&stdout_str(&cap_out)).unwrap();
    assert_eq!(cj["soft_balance_cap_grains"], 25_000_000_000u64);

    // 5. `pending` human + JSON (must NOT leak sensitive bearer token secret in JSON).
    let pend_out = run_cli(
        &[
            "ecash",
            "pending",
            "--network",
            "testnet",
            "--wallet",
            wallet_arg,
        ],
        &[("SCRUPLE_PASSPHRASE", pass)],
        None,
    );
    assert!(
        pend_out.status.success(),
        "stderr={}",
        stderr_str(&pend_out)
    );
    let pend_text = stdout_str(&pend_out);
    assert!(pend_text.contains("out_pending_1"), "{pend_text}");
    assert!(pend_text.contains("mq_ready_1"), "{pend_text}");
    assert!(pend_text.contains("melt_pend_1"), "{pend_text}");
    assert!(
        pend_text.contains("deposit claim mq_ready_1"),
        "{pend_text}"
    );

    let pend_json = run_cli(
        &[
            "ecash",
            "pending",
            "--network",
            "testnet",
            "--wallet",
            wallet_arg,
            "--json",
        ],
        &[("SCRUPLE_PASSPHRASE", pass)],
        None,
    );
    assert!(
        pend_json.status.success(),
        "stderr={}",
        stderr_str(&pend_json)
    );
    let pj_str = stdout_str(&pend_json);
    assert!(
        !pj_str.contains(&outgoing_tok),
        "pending --json must not leak raw bearer token secret"
    );
    let pj: serde_json::Value = serde_json::from_str(&pj_str).unwrap();
    assert_eq!(pj["outgoing_tokens"].as_array().unwrap().len(), 1);
    assert_eq!(pj["pending_deposits"].as_array().unwrap().len(), 1);
    assert_eq!(pj["pending_withdrawals"].as_array().unwrap().len(), 1);

    // 6. `history` human + `--limit 1 --json`.
    let hist_out = run_cli(
        &[
            "ecash",
            "history",
            "--network",
            "testnet",
            "--wallet",
            wallet_arg,
        ],
        &[("SCRUPLE_PASSPHRASE", pass)],
        None,
    );
    assert!(
        hist_out.status.success(),
        "stderr={}",
        stderr_str(&hist_out)
    );
    let hist_text = stdout_str(&hist_out);
    assert!(hist_text.contains("SENT"), "{hist_text}");
    assert!(hist_text.contains("DEPOSIT"), "{hist_text}");
    assert!(hist_text.contains("coffee"), "{hist_text}");

    let hist_lim = run_cli(
        &[
            "ecash",
            "history",
            "--limit",
            "1",
            "--network",
            "testnet",
            "--wallet",
            wallet_arg,
            "--json",
        ],
        &[("SCRUPLE_PASSPHRASE", pass)],
        None,
    );
    assert!(
        hist_lim.status.success(),
        "stderr={}",
        stderr_str(&hist_lim)
    );
    let hj: serde_json::Value = serde_json::from_str(&stdout_str(&hist_lim)).unwrap();
    assert_eq!(hj["count"], 1);
    assert_eq!(hj["activity"][0]["kind"], "SENT");

    // 7. `receive` from an unjoined mint without `--auto-join` shows preview and refuses cleanly.
    let other_fed = [0x77u8; 32];
    let unjoined_tok = sample_token(other_fed, "https://other.mint.example", "tip", &[50_000]);
    let recv_out = run_cli(
        &[
            "ecash",
            "receive",
            &unjoined_tok,
            "--network",
            "testnet",
            "--wallet",
            wallet_arg,
        ],
        &[("SCRUPLE_PASSPHRASE", pass)],
        None,
    );
    assert!(!recv_out.status.success());
    let recv_stdout = stdout_str(&recv_out);
    assert!(
        recv_stdout.contains("https://other.mint.example"),
        "{recv_stdout}"
    );
    assert!(
        recv_stdout.contains(&hex::encode(other_fed)),
        "{recv_stdout}"
    );
    assert!(recv_stdout.contains("tip"), "{recv_stdout}");
    assert!(recv_stdout.contains("--auto-join"), "{recv_stdout}");

    // 7b. `receive --json` on unjoined mint emits metadata preview without echoing raw bearer secret.
    let recv_json = run_cli(
        &[
            "ecash",
            "receive",
            &unjoined_tok,
            "--network",
            "testnet",
            "--wallet",
            wallet_arg,
            "--json",
        ],
        &[("SCRUPLE_PASSPHRASE", pass)],
        None,
    );
    assert!(!recv_json.status.success());
    let recv_json_str = stdout_str(&recv_json);
    assert!(
        !recv_json_str.contains(&unjoined_tok),
        "unjoined receive --json must not leak raw bearer token secret"
    );
    let rjv: serde_json::Value = serde_json::from_str(&recv_json_str).unwrap();
    assert_eq!(rjv["claimed"], false);
    assert_eq!(rjv["reason"], "mint_not_joined");
    assert_eq!(rjv["preview"]["fed_id"], hex::encode(other_fed));
    assert!(rjv["preview"].get("normalized_token").is_none());

    // 8. `mints leave` WITHOUT `--force` MUST refuse when balance/pending transfers remain!
    let leave_refused = run_cli(
        &[
            "ecash",
            "mints",
            "leave",
            fed_prefix,
            "--network",
            "testnet",
            "--wallet",
            wallet_arg,
        ],
        &[("SCRUPLE_PASSPHRASE", pass)],
        None,
    );
    assert!(!leave_refused.status.success());
    let leave_err = stderr_str(&leave_refused);
    assert!(leave_err.contains("1.75000000 XSL"), "{leave_err}");
    assert!(leave_err.contains("Pending deposits:     1"), "{leave_err}");
    assert!(leave_err.contains("Pending withdrawals:  1"), "{leave_err}");
    assert!(leave_err.contains("24-word"), "{leave_err}");
    assert!(leave_err.contains("--force"), "{leave_err}");

    // 9. `mints leave --force` removes the mint and sets `default_mint_dismissed = true`.
    let leave_ok = run_cli(
        &[
            "ecash",
            "mints",
            "leave",
            fed_prefix,
            "--force",
            "--network",
            "testnet",
            "--wallet",
            wallet_arg,
        ],
        &[("SCRUPLE_PASSPHRASE", pass)],
        None,
    );
    assert!(
        leave_ok.status.success(),
        "stderr={}",
        stderr_str(&leave_ok)
    );
    let leave_stdout = stdout_str(&leave_ok);
    assert!(
        leave_stdout.contains(DEFAULT_TESTNET_MINT_URL),
        "{leave_stdout}"
    );

    // 10. After dismissing the default Testnet mint, `mints list` & `balance` do NOT auto-join
    //     (zero network!) and show the re-join hint for `https://testmint.scruple.money`.
    let after_list = run_cli(
        &[
            "ecash",
            "mints",
            "list",
            "--network",
            "testnet",
            "--wallet",
            wallet_arg,
        ],
        &[("SCRUPLE_PASSPHRASE", pass)],
        None,
    );
    assert!(
        after_list.status.success(),
        "stderr={}",
        stderr_str(&after_list)
    );
    let after_text = stdout_str(&after_list);
    assert!(after_text.contains("No joined eCash mints"), "{after_text}");
    assert!(
        after_text.contains(DEFAULT_TESTNET_MINT_URL),
        "{after_text}"
    );

    let after_bal = run_cli(
        &[
            "ecash",
            "balance",
            "--network",
            "testnet",
            "--wallet",
            wallet_arg,
            "--json",
        ],
        &[("SCRUPLE_PASSPHRASE", pass)],
        None,
    );
    assert!(
        after_bal.status.success(),
        "stderr={}",
        stderr_str(&after_bal)
    );
    let abj: serde_json::Value = serde_json::from_str(&stdout_str(&after_bal)).unwrap();
    assert_eq!(abj["default_mint_dismissed"], true);
    assert_eq!(abj["federations"].as_array().unwrap().len(), 0);
    assert_eq!(abj["spending"]["available_grains"], 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn balance_with_saving_shows_combined_devnet_summary() {
    let dir = temp_dir("with-saving");
    let data_dir = dir.join("node-data");
    let wallet_path = dir.join("wallet.json");
    let (mut l1_wallet, _mnemonic) = L1Wallet::create_new();
    let recv_key = l1_wallet.try_next_receive_address().unwrap();
    let recv_hash = recv_key.addr_hash().unwrap();
    l1_wallet.save_with_passphrase(&wallet_path, None).unwrap();

    // Spin up a fast local devnet node and mine 3 blocks (maturity=2 -> 1 mature UTXO = 1 XSL).
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::open(
        NetworkParams::for_network(Network::Devnet),
        &data_dir,
        &mut pow,
    )
    .unwrap();
    chain.mine_one_block(recv_hash, &mut pow).unwrap();
    chain.mine_one_block(recv_hash, &mut pow).unwrap();
    chain.mine_one_block(recv_hash, &mut pow).unwrap();
    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
    let (rpc_sock, cookie) =
        start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &data_dir).unwrap();
    let rpc_addr = rpc_sock.to_string();

    // Verify `ecash balance --network devnet --with-saving --json` merges Saving + Spending!
    let out = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            wallet_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "balance",
            "--with-saving",
            "--rpc",
            &rpc_addr,
            "--cookie",
            &cookie,
            "--json",
        ],
        &[],
        None,
    );
    assert!(out.status.success(), "stderr={}", stderr_str(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout_str(&out)).unwrap();
    assert_eq!(v["network"], "devnet");
    assert_eq!(v["spending"]["available_grains"], 0);
    assert!(v["saving"]["spendable_grains"].as_u64().unwrap() > 0);
    assert_eq!(
        v["combined_available_grains"],
        v["saving"]["spendable_grains"]
    );

    // Also verify fresh empty devnet wallet created its isolated sidecar directory.
    let fp = l1_wallet.ecash_seed_fingerprint_12hex().unwrap().unwrap();
    assert!(ecash_network_dir(&wallet_path, &fp, Network::Devnet).exists());

    // Cross-network guard: `--network testnet --with-saving` against the devnet RPC must NOT sum
    // devnet UTXOs into testnet combined balance.
    let mismatch_bal = run_cli(
        &[
            "ecash",
            "--network",
            "testnet",
            "--no-auto-mint",
            "--wallet",
            wallet_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "balance",
            "--with-saving",
            "--rpc",
            &rpc_addr,
            "--cookie",
            &cookie,
            "--json",
        ],
        &[],
        None,
    );
    assert!(
        mismatch_bal.status.success(),
        "stderr={}",
        stderr_str(&mismatch_bal)
    );
    assert!(
        stderr_str(&mismatch_bal).contains("does not match --network testnet"),
        "stderr={}",
        stderr_str(&mismatch_bal)
    );
    let mv: serde_json::Value = serde_json::from_str(&stdout_str(&mismatch_bal)).unwrap();
    assert!(mv["saving"].is_null());
    assert!(mv["combined_available_grains"].is_null());

    // `deposit --pay` with wrong-network RPC fails pre-quote without touching any mint.
    let mismatch_dep = run_cli(
        &[
            "ecash",
            "--network",
            "testnet",
            "--no-auto-mint",
            "--wallet",
            wallet_path.to_str().unwrap(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "deposit",
            "0.1",
            "--pay",
            "--rpc",
            &rpc_addr,
            "--cookie",
            &cookie,
        ],
        &[],
        None,
    );
    assert!(!mismatch_dep.status.success());
    assert!(
        stderr_str(&mismatch_dep).contains("does not match --network testnet"),
        "stderr={}",
        stderr_str(&mismatch_dep)
    );

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn empty_testnet_wallet_offline_commands_with_no_auto_mint() {
    let dir = temp_dir("empty-testnet");
    let wallet_path = dir.join("wallet.json");
    let wallet_arg = wallet_path.to_str().unwrap();
    let (l1_wallet, _mnemonic) = L1Wallet::create_new();
    l1_wallet.save_with_passphrase(&wallet_path, None).unwrap();

    for sub in ["balance", "pending", "history"] {
        let out = run_cli(
            &[
                "ecash",
                "--network",
                "testnet",
                "--wallet",
                wallet_arg,
                "--no-auto-mint",
                sub,
            ],
            &[],
            None,
        );
        assert!(
            out.status.success(),
            "sub={sub} failed: stderr={}",
            stderr_str(&out)
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn empty_mint_leave_without_force_succeeds_and_max_on_empty_balance_fails_cleanly() {
    let dir = temp_dir("empty-mint-leave");
    let wallet_path = dir.join("wallet.json");
    let wallet_arg = wallet_path.to_str().unwrap();
    let (l1_wallet, _mnemonic) = L1Wallet::create_new();
    l1_wallet.save_with_passphrase(&wallet_path, None).unwrap();

    // Seed a single custom mint with 0 balance and 0 pending transfers.
    let session = EcashSession::open(&wallet_path, &l1_wallet, Network::Testnet, None).unwrap();
    let ecash_dir = session.dir().to_path_buf();
    drop(session);

    let fed_id = [0x88u8; 32];
    let fed_hex = hex::encode(fed_id);
    let fed_prefix = &fed_hex[..12];
    let store = WalletStore::new(&ecash_dir, None);
    let mut data = store.load().unwrap();
    data.federations.insert(
        fed_hex.clone(),
        dummy_fed_record(fed_id, "https://custom.mint.example", 0, vec![]),
    );
    store.save(&data).unwrap();

    // `send max` and `withdraw max` fail cleanly when balance is 0.
    let send_max = run_cli(
        &[
            "ecash",
            "--network",
            "testnet",
            "--wallet",
            wallet_arg,
            "send",
            "max",
        ],
        &[],
        None,
    );
    assert!(!send_max.status.success());
    assert!(
        stderr_str(&send_max).contains("no sendable Spending balance"),
        "{}",
        stderr_str(&send_max)
    );

    let wd_max = run_cli(
        &[
            "ecash",
            "--network",
            "testnet",
            "--wallet",
            wallet_arg,
            "withdraw",
            "max",
        ],
        &[],
        None,
    );
    assert!(!wd_max.status.success());
    assert!(
        stderr_str(&wd_max).contains("insufficient Spending balance"),
        "{}",
        stderr_str(&wd_max)
    );

    // Leaving a 0-balance, 0-pending mint succeeds WITHOUT `--force` and does NOT dismiss default mint.
    let leave_out = run_cli(
        &[
            "ecash",
            "--network",
            "testnet",
            "--wallet",
            wallet_arg,
            "mints",
            "leave",
            fed_prefix,
            "--json",
        ],
        &[],
        None,
    );
    assert!(
        leave_out.status.success(),
        "stderr={}",
        stderr_str(&leave_out)
    );
    let lv: serde_json::Value = serde_json::from_str(&stdout_str(&leave_out)).unwrap();
    assert_eq!(lv["fed_id"], fed_hex);
    assert_eq!(lv["removed_available_grains"], 0);
    assert_eq!(lv["dismissed_default_mint"], false);

    // A mint with 0 available balance but an interrupted PENDING_SEND note + WAL entry MUST refuse
    // leave without `--force`, and human `--force` output MUST report `removed_pending_sends`.
    let fed_ps = [0x99u8; 32];
    let fed_ps_hex = hex::encode(fed_ps);
    let mut data2 = store.load().unwrap();
    data2.federations.insert(
        fed_ps_hex.clone(),
        dummy_fed_record(fed_ps, "https://pending-send.mint.example", 0, vec![]),
    );
    data2.notes.push(WalletNote {
        id: "note_wal_send_1".into(),
        fed_id: fed_ps,
        tree_id: 0,
        leaf_index: 3,
        amount: 50_000,
        secret: [0xee; 32],
        lock_hash: BEARER_LOCK_HASH,
        lock_desc: None,
        hd_counter: Some(4),
        state: WalletNoteState::PendingSend {
            request_id: "req_crashed_send".into(),
        },
        cached_path: None,
        cached_anchor_root: None,
    });
    data2.pending_sends.insert(
        "req_crashed_send".into(),
        scruple_cash_wallet::PendingSendRecord {
            request_id: "req_crashed_send".into(),
            fed_id: fed_ps,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            gateway_url: "https://pending-send.mint.example".into(),
            in_tree_id: 0,
            out_tree_id: 0,
            input_note_ids: vec!["note_wal_send_1".into()],
            input_nullifiers: vec![[0xaa; 32]],
            change_counter: None,
            change_amount: 0,
            recipient_secret: [0xbb; 32],
            recipient_amount: 49_999,
            recipient_lock_desc: None,
            out_commitments: vec![],
            bind_digest: [0u8; 32],
            recovery_hints: vec![],
            fee_grains: 1,
            memo: "crashed".into(),
            recipient_send_counter: Some(0),
        },
    );
    store.save(&data2).unwrap();

    let leave_ps = run_cli(
        &[
            "ecash",
            "--network",
            "testnet",
            "--wallet",
            wallet_arg,
            "mints",
            "leave",
            &fed_ps_hex[..12],
        ],
        &[],
        None,
    );
    assert!(!leave_ps.status.success());
    let ps_err = stderr_str(&leave_ps);
    assert!(
        ps_err.contains("Pending sends (WAL):  1"),
        "expected PENDING_SEND safety refusal, got: {ps_err}"
    );
    assert!(
        ps_err.contains("deposit quotes") || ps_err.contains("quote IDs"),
        "expected accurate deposit quote warning in leave safety message, got: {ps_err}"
    );

    // Human `mints leave --force` output MUST surface `1 pending send(s)`.
    let leave_ps_force = run_cli(
        &[
            "ecash",
            "--network",
            "testnet",
            "--wallet",
            wallet_arg,
            "mints",
            "leave",
            &fed_ps_hex[..12],
            "--force",
        ],
        &[],
        None,
    );
    assert!(
        leave_ps_force.status.success(),
        "stderr={}",
        stderr_str(&leave_ps_force)
    );
    let ps_force_out = stdout_str(&leave_ps_force);
    assert!(
        ps_force_out.contains("1 pending send(s)"),
        "expected human leave output to include removed_pending_sends, got: {ps_force_out}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_outbox_balance_pending_sends_dismiss_and_bip39_restore_end_to_end() {
    let mock = common::MockFedServer::start(CoreNetwork::Devnet, 0x85);
    let fed_hex = hex::encode(mock.fed_id);
    let fed_prefix = &fed_hex[..12];

    let dir = temp_dir("cli-sent-recovery");
    let alice_wallet_path = dir.join("alice.json");
    let restore_wallet_path = dir.join("restored.json");

    let (alice_l1, alice_mnemonic) = L1Wallet::create_new();
    alice_l1
        .save_with_passphrase(&alice_wallet_path, None)
        .unwrap();
    let restored_l1 = L1Wallet::from_mnemonic(&alice_mnemonic, 5).unwrap();
    restored_l1
        .save_with_passphrase(&restore_wallet_path, None)
        .unwrap();

    // Setup Alice on the mock Devnet federation, fund 150,000 grains, and send 45,000 grains.
    let mut alice =
        EcashSession::open(&alice_wallet_path, &alice_l1, Network::Devnet, None).unwrap();
    alice
        .join_federation(std::slice::from_ref(&mock.base_url), None, false)
        .unwrap();
    let alice_ecash_dir = alice.dir().to_path_buf();
    drop(alice);
    mock.fund_wallet_dir(&alice_ecash_dir, None, &alice_mnemonic, 150_000);

    let send_out = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            alice_wallet_path.to_str().unwrap(),
            "send",
            "0.00045",
            "--memo",
            "cli-outbox",
            "--json",
        ],
        &[],
        None,
    );
    assert!(
        send_out.status.success(),
        "stderr={}",
        stderr_str(&send_out)
    );
    let sj: serde_json::Value = serde_json::from_str(&stdout_str(&send_out)).unwrap();
    let sent_id = sj["outgoing_id"].as_str().unwrap().to_string();
    assert_eq!(sj["amount_grains"], 45_000);

    // 1. `balance --json` exposes `unclaimed_sent_grains` and `pending_send_grains`.
    let bal_out = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            alice_wallet_path.to_str().unwrap(),
            "balance",
            "--json",
        ],
        &[],
        None,
    );
    assert!(bal_out.status.success(), "stderr={}", stderr_str(&bal_out));
    let bj: serde_json::Value = serde_json::from_str(&stdout_str(&bal_out)).unwrap();
    assert_eq!(bj["spending"]["available_grains"], 104_999);
    assert_eq!(bj["spending"]["unclaimed_sent_grains"], 45_000);
    assert_eq!(bj["spending"]["pending_send_grains"], 0);
    assert_eq!(bj["federations"][0]["unclaimed_sent_grains"], 45_000);

    // 2. `dismiss` MUST refuse an UNCLAIMED sent token!
    let dismiss_unclaimed = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            alice_wallet_path.to_str().unwrap(),
            "dismiss",
            &sent_id,
        ],
        &[],
        None,
    );
    assert!(!dismiss_unclaimed.status.success());

    // 2b. Transient `/v1/checkstate` failure on Alice's sent token must NOT fail `mints sync`;
    //     CLI prints `[warn]` to stderr and exits 0 (and `--json` surfaces `warnings`).
    let alice_sent_nf: [u8; 32] = {
        let s = EcashSession::open(&alice_wallet_path, &alice_l1, Network::Devnet, None).unwrap();
        let nf_hex = s
            .snapshot()
            .outgoing_tokens
            .iter()
            .find(|o| o.id == sent_id)
            .unwrap()
            .nullifiers_hex[0]
            .clone();
        hex::decode(&nf_hex).unwrap().try_into().unwrap()
    };
    mock.fail_checkstate_for_nullifier(Some(alice_sent_nf));
    let sync_warn_human = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            alice_wallet_path.to_str().unwrap(),
            "mints",
            "sync",
            fed_prefix,
        ],
        &[],
        None,
    );
    assert!(
        sync_warn_human.status.success(),
        "mints sync must succeed best-effort on sent-token checkstate failure; stderr={}",
        stderr_str(&sync_warn_human)
    );
    assert!(
        stderr_str(&sync_warn_human).contains("[warn] outgoing sent-token status check failed"),
        "expected [warn] on stderr, got: {}",
        stderr_str(&sync_warn_human)
    );
    let sync_warn_json = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            alice_wallet_path.to_str().unwrap(),
            "mints",
            "sync",
            fed_prefix,
            "--json",
        ],
        &[],
        None,
    );
    assert!(
        sync_warn_json.status.success(),
        "stderr={}",
        stderr_str(&sync_warn_json)
    );
    let swj: serde_json::Value = serde_json::from_str(&stdout_str(&sync_warn_json)).unwrap();
    assert_eq!(swj["warnings"].as_array().unwrap().len(), 1);
    mock.fail_checkstate_for_nullifier(None);

    // 3. Fresh wallet restored from the SAME 24-word mnemonic via CLI `mints join --restore --json`:
    //    MUST surface `unclaimed_sent_tokens_restored = 1` and `unclaimed_sent_grains = 45_000`
    //    WITHOUT mixing the unclaimed sent token into spendable balance!
    let join_restore = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            restore_wallet_path.to_str().unwrap(),
            "mints",
            "join",
            &mock.base_url,
            "--restore",
            "--json",
        ],
        &[],
        None,
    );
    assert!(
        join_restore.status.success(),
        "stderr={}",
        stderr_str(&join_restore)
    );
    let jr: serde_json::Value = serde_json::from_str(&stdout_str(&join_restore)).unwrap();
    assert_eq!(jr["restore"]["restored_balance_grains"], 104_999);
    assert_eq!(jr["restore"]["unclaimed_sent_tokens_restored"], 1);
    assert_eq!(jr["restore"]["unclaimed_sent_grains"], 45_000);

    // Human-readable `mints restore` output prints unclaimed sent line cleanly (0 new on idempotent re-run).
    let rest_human = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            restore_wallet_path.to_str().unwrap(),
            "mints",
            "restore",
            fed_prefix,
        ],
        &[],
        None,
    );
    assert!(
        rest_human.status.success(),
        "stderr={}",
        stderr_str(&rest_human)
    );
    assert!(
        stdout_str(&rest_human).contains("Unclaimed sent restored:"),
        "{}",
        stdout_str(&rest_human)
    );

    // 4. Restored unclaimed sent token appears immediately in `pending --json` (token redacted!)
    //    and can be 1-click reclaimed via `reclaim <ID>`, then dismissed via `dismiss <ID>`!
    let pend_json = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            restore_wallet_path.to_str().unwrap(),
            "pending",
            "--json",
        ],
        &[],
        None,
    );
    assert!(
        pend_json.status.success(),
        "stderr={}",
        stderr_str(&pend_json)
    );
    let pj: serde_json::Value = serde_json::from_str(&stdout_str(&pend_json)).unwrap();
    assert_eq!(pj["outgoing_tokens"].as_array().unwrap().len(), 1);
    let restored_out_id = pj["outgoing_tokens"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(pj["outgoing_tokens"][0]["amount_grains"], 45_000);
    assert_eq!(pj["outgoing_tokens"][0]["status"], "UNCLAIMED");
    assert!(pj["outgoing_tokens"][0].get("token").is_none());

    let reclaim_out = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            restore_wallet_path.to_str().unwrap(),
            "reclaim",
            &restored_out_id,
            "--json",
        ],
        &[],
        None,
    );
    assert!(
        reclaim_out.status.success(),
        "stderr={}",
        stderr_str(&reclaim_out)
    );
    let rj: serde_json::Value = serde_json::from_str(&stdout_str(&reclaim_out)).unwrap();
    assert_eq!(rj["amount_grains"], 44_999);

    // Now dismissing the RECLAIMED outbox entry succeeds!
    let dismiss_ok = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            restore_wallet_path.to_str().unwrap(),
            "dismiss",
            &restored_out_id,
            "--json",
        ],
        &[],
        None,
    );
    assert!(
        dismiss_ok.status.success(),
        "stderr={}",
        stderr_str(&dismiss_ok)
    );
    let dj: serde_json::Value = serde_json::from_str(&stdout_str(&dismiss_ok)).unwrap();
    assert_eq!(dj["dismissed"], true);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_sha256_htlc_0x03_decode_receive_guard_and_mints_info_supported_locks() {
    use scruple::ecash::{
        compute_htlc_sha256_digest, HtlcSha256Lock, LockDescriptor, LOCK_TAG_HTLC,
        LOCK_TAG_HTLC_SHA256, LOCK_TAG_P2PK, PK_LEN,
    };

    let dir = temp_dir("sha256-htlc-cli");
    let wallet_path = dir.join("wallet.json");
    let wallet_arg = wallet_path.to_str().unwrap();
    let (l1_wallet, _phrase) = L1Wallet::create_new();
    l1_wallet.save_with_passphrase(&wallet_path, None).unwrap();

    // 1. Offline decode of a 0x03 SHA-256 HTLC token (human-readable & JSON) with zero secret leak.
    let preimage: [u8; 32] = core::array::from_fn(|i| i as u8);
    let payment_hash = compute_htlc_sha256_digest(&preimage);
    let fed_id = [0x5au8; 32];
    let lock = HtlcSha256Lock {
        htlc_digest: payment_hash,
        receiver_pk: [0x22u8; PK_LEN],
        locktime: 1_800_000_600,
        refund_pk: [0x33u8; PK_LEN],
    };
    let tok = TokenV1 {
        version: TOKEN_VERSION_V1,
        suite_id: SUITE_PQ_STARK_BLAKE3,
        fed_id,
        gateway_url: DEFAULT_TESTNET_MINT_URL.to_string(),
        memo: "ln-atomic-swap".to_string(),
        notes: vec![CompactNote {
            tree_id: 0,
            leaf_index: 3,
            amount: 25_000,
            secret: [0x99u8; 32],
            lock_desc: Some(LockDescriptor::HtlcSha256(lock).to_bytes()),
        }],
    };
    let raw = tok.encode_string().unwrap();

    let out_human = run_cli(&["ecash", "decode", &raw], &[], None);
    assert!(
        out_human.status.success(),
        "stderr={}",
        stderr_str(&out_human)
    );
    let human = stdout_str(&out_human);
    assert!(human.contains("htlc_sha256"), "{human}");
    assert!(human.contains("0x03"), "{human}");
    assert!(human.contains(&hex::encode(payment_hash)), "{human}");

    let out_json = run_cli(&["ecash", "decode", &raw, "--json"], &[], None);
    assert!(
        out_json.status.success(),
        "stderr={}",
        stderr_str(&out_json)
    );
    let json_str = stdout_str(&out_json);
    assert!(!json_str.contains(&raw), "must not leak raw token secret");
    let v: serde_json::Value = serde_json::from_str(&json_str).unwrap();
    assert_eq!(v["has_lock_descriptor"], true);
    assert_eq!(v["lock_descriptors"][0]["type"], "htlc_sha256");
    assert_eq!(
        v["lock_descriptors"][0]["htlc_digest"],
        hex::encode(payment_hash)
    );
    assert_eq!(v["lock_descriptors"][0]["locktime"], 1_800_000_600);

    // 2. Plain `ecash receive` rejects 0x03 HTLC token cleanly (even with --auto-join).
    let out_recv = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            wallet_arg,
            "receive",
            &raw,
            "--auto-join",
        ],
        &[],
        None,
    );
    assert!(!out_recv.status.success());
    let recv_err = stderr_str(&out_recv);
    assert!(
        recv_err.contains("HTLC-locked")
            && recv_err.contains("htlc_sha256")
            && recv_err.contains("htlc-claim")
            && recv_err.contains("htlc-refund"),
        "expected HTLC receive guard error naming htlc-claim/htlc-refund, got: {recv_err}"
    );

    // 3. `mints info` exposes `supported_lock_tags` in both human-readable and JSON output!
    let mock = common::MockFedServer::start(CoreNetwork::Devnet, 0x83);
    let join_out = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            wallet_arg,
            "mints",
            "join",
            &mock.base_url,
            "--json",
        ],
        &[],
        None,
    );
    assert!(
        join_out.status.success(),
        "stderr={}",
        stderr_str(&join_out)
    );
    let jv: serde_json::Value = serde_json::from_str(&stdout_str(&join_out)).unwrap();
    assert_eq!(
        jv["federation"]["supported_lock_tags"],
        serde_json::json!([LOCK_TAG_P2PK, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256])
    );

    let info_human = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            wallet_arg,
            "mints",
            "info",
        ],
        &[],
        None,
    );
    assert!(
        info_human.status.success(),
        "stderr={}",
        stderr_str(&info_human)
    );
    let info_txt = stdout_str(&info_human);
    assert!(info_txt.contains("Supported locks:"), "{info_txt}");
    assert!(info_txt.contains("htlc_sha256 (0x03)"), "{info_txt}");

    let info_json = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            wallet_arg,
            "mints",
            "info",
            "--json",
        ],
        &[],
        None,
    );
    assert!(
        info_json.status.success(),
        "stderr={}",
        stderr_str(&info_json)
    );
    let iv: serde_json::Value = serde_json::from_str(&stdout_str(&info_json)).unwrap();
    assert_eq!(
        iv["supported_lock_tags"],
        serde_json::json!([LOCK_TAG_P2PK, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256])
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_htlc_create_claim_and_refund_blake3_and_sha256_end_to_end() {
    use scruple::ecash::{
        compute_htlc_digest, compute_htlc_sha256_digest, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256,
        LOCK_TAG_P2PK, PK_LEN,
    };

    let dir = temp_dir("htlc-cli-e2e");
    let alice_wallet_path = dir.join("alice_wallet.json");
    let bob_wallet_path = dir.join("bob_wallet.json");
    let charlie_wallet_path = dir.join("charlie_wallet.json");
    let alice_arg = alice_wallet_path.to_str().unwrap();
    let bob_arg = bob_wallet_path.to_str().unwrap();
    let charlie_arg = charlie_wallet_path.to_str().unwrap();

    let (alice_l1, alice_phrase) = L1Wallet::create_new();
    let (bob_l1, _bob_phrase) = L1Wallet::create_new();
    let (charlie_l1, _charlie_phrase) = L1Wallet::create_new();
    alice_l1
        .save_with_passphrase(&alice_wallet_path, None)
        .unwrap();
    bob_l1.save_with_passphrase(&bob_wallet_path, None).unwrap();
    charlie_l1
        .save_with_passphrase(&charlie_wallet_path, None)
        .unwrap();

    // Start local mock federation (explicitly testing both [1, 2] disabled and [1, 2, 3] enabled).
    let mock = common::MockFedServer::start(CoreNetwork::Devnet, 0x84);
    mock.set_supported_lock_tags(vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC]);

    // 1. Bob retrieves his 83-byte SQIsign pubkey via `scruple ecash pubkey` & `htlc-pubkey`.
    let pk_json = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            bob_arg,
            "pubkey",
            "--json",
        ],
        &[],
        None,
    );
    assert!(pk_json.status.success(), "stderr={}", stderr_str(&pk_json));
    let pk_val: serde_json::Value = serde_json::from_str(&stdout_str(&pk_json)).unwrap();
    let bob_pk_hex = pk_val["sqisign_pubkey_hex"].as_str().unwrap().to_string();
    assert_eq!(bob_pk_hex.len(), PK_LEN * 2);

    let pk_human = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            bob_arg,
            "htlc-pubkey",
        ],
        &[],
        None,
    );
    assert!(
        pk_human.status.success(),
        "stderr={}",
        stderr_str(&pk_human)
    );
    assert!(stdout_str(&pk_human).contains(&bob_pk_hex));

    // Join Alice and Bob to mock federation.
    for w in [alice_arg, bob_arg] {
        let j = run_cli(
            &[
                "ecash",
                "--network",
                "devnet",
                "--wallet",
                w,
                "mints",
                "join",
                &mock.base_url,
            ],
            &[],
            None,
        );
        assert!(j.status.success(), "stderr={}", stderr_str(&j));
    }

    // Fund Alice with 500,000 grains (0.005 XSL).
    let alice_ecash_dir = {
        let sess =
            EcashSession::open(&alice_wallet_path, &alice_l1, Network::Devnet, None).unwrap();
        sess.dir().to_path_buf()
    };
    mock.fund_wallet_dir(&alice_ecash_dir, None, &alice_phrase, 500_000);

    let preimage: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_add(1));
    let preimage_hex = hex::encode(preimage);
    let wrong_preimage_hex = hex::encode([0x00u8; 32]);
    let blake3_digest_hex = hex::encode(compute_htlc_digest(&preimage));
    let sha256_digest_hex = hex::encode(compute_htlc_sha256_digest(&preimage));

    // 2. Flag validation: conflicting `--hash-type blake3 --sha256` and `--locktime-offset 0` fail.
    let conflict = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            alice_arg,
            "htlc-create",
            "--amount",
            "0.0005",
            "--hash",
            &sha256_digest_hex,
            "--receiver-pk",
            &bob_pk_hex,
            "--hash-type",
            "blake3",
            "--sha256",
        ],
        &[],
        None,
    );
    assert!(!conflict.status.success());
    assert!(stderr_str(&conflict).contains("conflicting flags"));

    let zero_locktime = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            alice_arg,
            "htlc-create",
            "--amount",
            "0.0005",
            "--hash",
            &blake3_digest_hex,
            "--receiver-pk",
            &bob_pk_hex,
            "--locktime-offset",
            "0",
        ],
        &[],
        None,
    );
    assert!(!zero_locktime.status.success());
    assert!(stderr_str(&zero_locktime).contains("locktime-offset"));

    // 3. Capability gate: federation advertises only [1, 2] -> `--sha256` & `--hash-type sha256` fail!
    let gated_sha = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            alice_arg,
            "htlc-create",
            "--amount",
            "0.0005",
            "--hash",
            &sha256_digest_hex,
            "--receiver-pk",
            &bob_pk_hex,
            "--locktime-offset",
            "600",
            "--sha256",
        ],
        &[],
        None,
    );
    assert!(!gated_sha.status.success());
    assert!(
        stderr_str(&gated_sha).contains("0x03"),
        "expected 0x03 capability error, got: {}",
        stderr_str(&gated_sha)
    );

    // 4. BLAKE3 (`0x02`) create + claim via `--preimage -` (stdin) works even on [1, 2]-only mint!
    let b3_create = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            alice_arg,
            "htlc-create",
            "--amount",
            "0.0005",
            "--hash",
            &blake3_digest_hex,
            "--receiver-pk",
            &bob_pk_hex,
            "--locktime-offset",
            "600",
            "--hash-type",
            "blake3",
            "--memo",
            "blake3-cli",
            "--json",
        ],
        &[],
        None,
    );
    assert!(
        b3_create.status.success(),
        "stderr={}",
        stderr_str(&b3_create)
    );
    let b3_json: serde_json::Value = serde_json::from_str(&stdout_str(&b3_create)).unwrap();
    assert_eq!(b3_json["lock_type"], "htlc");
    assert_eq!(b3_json["lock_tag"], LOCK_TAG_HTLC);
    assert_eq!(b3_json["amount_grains"], 50_000);
    assert_eq!(b3_json["htlc_digest"], blake3_digest_hex);
    let b3_token = b3_json["token"].as_str().unwrap().to_string();

    let b3_claim = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            bob_arg,
            "htlc-claim",
            "--token",
            &b3_token,
            "--preimage",
            "-",
            "--json",
        ],
        &[],
        Some(preimage_hex.as_bytes()),
    );
    assert!(
        b3_claim.status.success(),
        "stderr={}",
        stderr_str(&b3_claim)
    );
    let b3_claim_json: serde_json::Value = serde_json::from_str(&stdout_str(&b3_claim)).unwrap();
    assert_eq!(b3_claim_json["amount_grains"], 49_999);

    // 5. Explicitly enable 0x03 on mock federation (`[1, 2, 3]`): full SHA-256 HTLC create -> claim!
    mock.set_supported_lock_tags(vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256]);

    let sha_create = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            alice_arg,
            "htlc-create",
            "--amount",
            "0.0006",
            "--hash",
            &sha256_digest_hex,
            "--receiver-pk",
            &bob_pk_hex,
            "--locktime-offset",
            "600",
            "--hash-type",
            "sha256",
            "--memo",
            "ln-cli-claim",
            "--json",
        ],
        &[],
        None,
    );
    assert!(
        sha_create.status.success(),
        "stderr={}",
        stderr_str(&sha_create)
    );
    let sha_json: serde_json::Value = serde_json::from_str(&stdout_str(&sha_create)).unwrap();
    assert_eq!(sha_json["lock_type"], "htlc_sha256");
    assert_eq!(sha_json["lock_tag"], LOCK_TAG_HTLC_SHA256);
    assert_eq!(sha_json["amount_grains"], 60_000);
    assert_eq!(sha_json["htlc_digest"], sha256_digest_hex);
    assert_eq!(sha_json["receiver_pk"], bob_pk_hex);
    let sha_token = sha_json["token"].as_str().unwrap().to_string();

    // Unjoined Charlie MUST NOT reveal preimage to an unverified mint.
    let unjoined_claim = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            charlie_arg,
            "htlc-claim",
            "--token",
            &sha_token,
            "--preimage",
            &preimage_hex,
        ],
        &[],
        None,
    );
    assert!(!unjoined_claim.status.success());
    assert!(
        stderr_str(&unjoined_claim).contains("not joined"),
        "stderr={}",
        stderr_str(&unjoined_claim)
    );

    // Wrong preimage fails cleanly on Bob.
    let wrong_claim = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            bob_arg,
            "htlc-claim",
            "--token",
            &sha_token,
            "--preimage",
            &wrong_preimage_hex,
        ],
        &[],
        None,
    );
    assert!(!wrong_claim.status.success());

    // Valid preimage claims cleanly (human output mode).
    let sha_claim = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            bob_arg,
            "htlc-claim",
            "--token",
            &sha_token,
            "--preimage",
            &preimage_hex,
        ],
        &[],
        None,
    );
    assert!(
        sha_claim.status.success(),
        "stderr={}",
        stderr_str(&sha_claim)
    );
    let sha_claim_out = stdout_str(&sha_claim);
    assert!(
        sha_claim_out.contains("Claimed HTLC payment"),
        "{sha_claim_out}"
    );

    // Verify Bob's total Spending balance = 49,999 (BLAKE3) + 59,999 (SHA-256) = 109,998 grains.
    let bob_bal = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            bob_arg,
            "balance",
            "--json",
        ],
        &[],
        None,
    );
    assert!(bob_bal.status.success(), "stderr={}", stderr_str(&bob_bal));
    let bob_bal_json: serde_json::Value = serde_json::from_str(&stdout_str(&bob_bal)).unwrap();
    assert_eq!(
        bob_bal_json["spending"]["available_grains"],
        49_999 + 59_999
    );

    // 6. SHA-256 (`0x03`) create via `--sha256` shorthand + positional amount, then `htlc-refund`!
    let sha_refund_create = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            alice_arg,
            "htlc-create",
            "0.0004",
            "--hash",
            &sha256_digest_hex,
            "--receiver-pk",
            &bob_pk_hex,
            "--locktime-offset",
            "60",
            "--sha256",
            "--memo",
            "ln-cli-refund",
            "--json",
        ],
        &[],
        None,
    );
    assert!(
        sha_refund_create.status.success(),
        "stderr={}",
        stderr_str(&sha_refund_create)
    );
    let refund_create_json: serde_json::Value =
        serde_json::from_str(&stdout_str(&sha_refund_create)).unwrap();
    assert_eq!(refund_create_json["lock_type"], "htlc_sha256");
    assert_eq!(refund_create_json["lock_tag"], LOCK_TAG_HTLC_SHA256);
    assert_eq!(refund_create_json["amount_grains"], 40_000);
    let refund_locktime = refund_create_json["locktime"].as_u64().unwrap();
    let refund_token = refund_create_json["token"].as_str().unwrap().to_string();
    let alice_bal_before_refund = refund_create_json["remaining_available_grains"]
        .as_u64()
        .unwrap();

    // Early refund before locktime MUST fail.
    let early_refund = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            alice_arg,
            "htlc-refund",
            "--token",
            &refund_token,
        ],
        &[],
        None,
    );
    assert!(!early_refund.status.success());

    // Advance consensus timestamp past locktime -> Bob cannot claim, Alice refunds via stdin `-`!
    mock.advance_epoch_timestamp(refund_locktime + 5);

    let late_claim = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            bob_arg,
            "htlc-claim",
            "--token",
            &refund_token,
            "--preimage",
            &preimage_hex,
        ],
        &[],
        None,
    );
    assert!(!late_claim.status.success());

    let refund_ok = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            alice_arg,
            "htlc-refund",
            "--token",
            "-",
            "--json",
        ],
        &[],
        Some(refund_token.as_bytes()),
    );
    assert!(
        refund_ok.status.success(),
        "stderr={}",
        stderr_str(&refund_ok)
    );
    let refund_json: serde_json::Value = serde_json::from_str(&stdout_str(&refund_ok)).unwrap();
    assert_eq!(refund_json["amount_grains"], 39_999);

    let alice_bal = run_cli(
        &[
            "ecash",
            "--network",
            "devnet",
            "--wallet",
            alice_arg,
            "balance",
            "--json",
        ],
        &[],
        None,
    );
    assert!(
        alice_bal.status.success(),
        "stderr={}",
        stderr_str(&alice_bal)
    );
    let alice_bal_json: serde_json::Value = serde_json::from_str(&stdout_str(&alice_bal)).unwrap();
    assert_eq!(
        alice_bal_json["spending"]["available_grains"],
        alice_bal_before_refund + 39_999
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sip0003_sub_seed_wallet_cli_ecash_flows_succeed_without_mnemonic() {
    let dir = temp_dir("sip0003-subseed-cli");
    let primary_path = dir.join("primary.json");
    let sub_path = dir.join("sub1.json");
    let (primary, _mnemonic) = L1Wallet::create_new();
    primary.save_with_passphrase(&primary_path, None).unwrap();

    // 1. Derive slot 1 token via CLI and import as a sub-seed wallet.
    let derive_out = run_cli(
        &[
            "wallet",
            "derive-subseed",
            "--wallet",
            primary_path.to_str().unwrap(),
            "--index",
            "1",
        ],
        &[],
        None,
    );
    assert!(
        derive_out.status.success(),
        "derive-subseed failed: stderr={}",
        stderr_str(&derive_out)
    );
    let token = stdout_str(&derive_out).trim().to_string();
    assert!(token.starts_with("xslsubA"));

    let import_out = run_cli(
        &[
            "wallet",
            "import-subseed",
            "--wallet",
            sub_path.to_str().unwrap(),
            "--subseed",
            "-",
        ],
        &[("SCRUPLE_PASSPHRASE", "sub-cli-pass")],
        Some(format!("{token}\n").as_bytes()),
    );
    assert!(
        import_out.status.success(),
        "import-subseed failed: stderr={}",
        stderr_str(&import_out)
    );

    // 2. Every offline `scruple ecash` command MUST succeed on the encrypted sub-seed wallet
    //    (fresh initialization + reopen from disk, never WalletMissingMnemonic).
    let sub_arg = sub_path.to_str().unwrap();
    for sub in ["balance", "pending", "history"] {
        let out = run_cli(
            &[
                "ecash",
                "--network",
                "devnet",
                "--wallet",
                sub_arg,
                "--no-auto-mint",
                sub,
                "--json",
            ],
            &[("SCRUPLE_PASSPHRASE", "sub-cli-pass")],
            None,
        );
        assert!(
            out.status.success(),
            "ecash {sub} on sub-seed wallet failed: stderr={}",
            stderr_str(&out)
        );
    }

    // Verify sidecar directory was created under the sub-seed wallet's deterministic seed fingerprint.
    let loaded_sub = L1Wallet::load(&sub_path, Some("sub-cli-pass")).unwrap();
    assert!(loaded_sub.is_sub_seed());
    assert_eq!(loaded_sub.subseed_index(), Some(1));
    let sub_fp = loaded_sub.ecash_seed_fingerprint_12hex().unwrap().unwrap();
    assert!(ecash_network_dir(&sub_path, &sub_fp, Network::Devnet).exists());

    let _ = fs::remove_dir_all(&dir);
}

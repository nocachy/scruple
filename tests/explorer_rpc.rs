use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use scruple::chain::{ChainConfig, ChainError, ChainState, MAX_HEADERS_RANGE};
use scruple::crypto::format_address;
use scruple::p2p::NodeContext;
use scruple::params::{Network, NetworkParams, ADDR_VERSION_SQISIGN_L1, BLOCK_REWARD};
use scruple::pow::{work_from_bits, RandomXEngine};
use scruple::rpc::{call_rpc, start_rpc_with_addr, ChainInfo};
use scruple::types::Transaction;
use scruple::wallet::Wallet;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "scruple_it_explorer_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn get_tx_mempool_to_confirmed_multi_input_and_error_paths() {
    let dir = temp_dir("get_tx_lifecycle");
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_rec = alice.keys[0].clone();
    let alice_hash = alice_rec.addr_hash().unwrap();
    let (bob, _) = Wallet::create_new();
    let bob_rec = bob.keys[0].clone();
    let bob_hash = bob_rec.addr_hash().unwrap();

    let mut chain = ChainState::open(params, &dir, &mut pow).unwrap();
    assert!(!chain.txindex_enabled());

    // Mine 4 blocks so blocks 1 & 2 coinbases are mature on devnet (coinbase_maturity = 2).
    let mut coinbase_txids = Vec::new();
    let gen_blk = chain.get_block_by_height(0).unwrap();
    let gen_cb_txid = hex::encode(gen_blk.transactions[0].txid());
    for _ in 0..4 {
        let (blk, _, _) = chain.mine_one_block(alice_hash, &mut pow).unwrap();
        coinbase_txids.push(hex::encode(blk.transactions[0].txid()));
    }

    // Build a 2-input spend tx (spending 2 mature coinbases -> 1.4 XSL to Bob + change to Alice).
    let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
    utxos.sort_by_key(|(op, _)| *op);
    assert!(utxos.len() >= 2);
    let fee: u64 = 250_000;
    let send_amount: u64 = BLOCK_REWARD + 40_000_000;
    let tx = alice
        .build_and_sign_tx(
            &[utxos[0].clone(), utxos[1].clone()],
            bob_hash,
            send_amount,
            fee,
        )
        .unwrap();
    assert_eq!(tx.inputs.len(), 2);
    let tx_bytes = tx.to_bytes();
    let txid_hex = hex::encode(tx.txid());
    let wtxid_hex = hex::encode(tx.wtxid());
    chain.add_to_mempool(tx.clone()).unwrap();

    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
    let (rpc_addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
    let addr_str = rpc_addr.to_string();

    // 1. info reports txindex: false; backward-compat ChainInfo deserialization defaults txindex=false.
    let info_val = call_rpc(&addr_str, "info", serde_json::json!({}), Some(&cookie)).unwrap();
    assert_eq!(info_val["txindex"], false);
    let mut legacy_info_val = info_val.clone();
    legacy_info_val.as_object_mut().unwrap().remove("txindex");
    let legacy_info: ChainInfo = serde_json::from_value(legacy_info_val).unwrap();
    assert!(!legacy_info.txindex);

    // 2. While --txindex is disabled:
    //    - confirmed tx lookup returns a clear --txindex error
    let err_conf = call_rpc(
        &addr_str,
        "get_tx",
        serde_json::json!({ "txid": coinbase_txids[0] }),
        Some(&cookie),
    )
    .unwrap_err();
    assert!(
        err_conf.contains("--txindex"),
        "expected --txindex hint, got: {err_conf}"
    );
    //    - unknown txid also returns the --txindex error
    let unknown_txid = "aa".repeat(32);
    let err_unk_off = call_rpc(
        &addr_str,
        "get_tx",
        serde_json::json!({ "txid": unknown_txid }),
        Some(&cookie),
    )
    .unwrap_err();
    assert!(err_unk_off.contains("--txindex"), "got: {err_unk_off}");

    //    - mempool tx lookup SUCCEEDS even with --txindex disabled (including uppercase hex!).
    let mp = call_rpc(
        &addr_str,
        "get_tx",
        serde_json::json!({ "txid": txid_hex.to_uppercase() }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(mp["txid"], txid_hex);
    assert_eq!(mp["wtxid"], wtxid_hex);
    assert_eq!(mp["status"], "mempool");
    assert_eq!(mp["confirmations"], 0);
    assert!(mp["block_height"].is_null());
    assert!(mp["block_hash"].is_null());
    assert!(mp["tx_index"].is_null());
    assert!(mp["timestamp"].is_null());
    assert_eq!(mp["is_coinbase"], false);
    assert_eq!(mp["bytes"], tx_bytes.len());
    assert_eq!(mp["fee"], fee);
    let expected_fpb = (fee as f64) / (tx_bytes.len() as f64);
    assert!((mp["fee_per_byte"].as_f64().unwrap() - expected_fpb).abs() < 1e-9);
    assert_eq!(mp["raw_hex"], hex::encode(&tx_bytes));
    assert_eq!(
        Transaction::from_bytes(&hex::decode(mp["raw_hex"].as_str().unwrap()).unwrap()).unwrap(),
        tx
    );

    let mp_inputs = mp["inputs"].as_array().unwrap();
    assert_eq!(mp_inputs.len(), 2);
    for (idx, inp) in mp_inputs.iter().enumerate() {
        assert_eq!(inp["height"], tx.inputs[idx].height);
        assert_eq!(inp["tx_index"], tx.inputs[idx].tx_index);
        assert_eq!(inp["out_index"], tx.inputs[idx].out_index);
        assert_eq!(inp["amount"], BLOCK_REWARD);
        assert_eq!(inp["address"], alice_rec.address);
        assert_eq!(inp["addr_version"], ADDR_VERSION_SQISIGN_L1);
        assert_eq!(inp["addr_hash"], alice_rec.addr_hash_hex);
    }

    let mp_outputs = mp["outputs"].as_array().unwrap();
    assert_eq!(mp_outputs.len(), 2);
    let expected_change = 2 * BLOCK_REWARD - send_amount - fee;
    let alice_addrs: Vec<&str> = alice.keys.iter().map(|k| k.address.as_str()).collect();
    assert!(mp_outputs
        .iter()
        .any(|o| o["address"] == bob_rec.address && o["amount"] == send_amount));
    assert!(mp_outputs.iter().any(|o| {
        o["address"]
            .as_str()
            .is_some_and(|a| alice_addrs.contains(&a))
            && o["amount"] == expected_change
    }));

    // 3. Enable txindex (backfills blocks 0..=4), mine block 5 confirming the tx, then mine block 6.
    let (b5_hash_hex, b5_ts) = {
        let mut c = ctx.chain.lock().unwrap();
        c.set_txindex(true).unwrap();
        let (b5, h5, _) = c.mine_one_block(alice_hash, &mut pow).unwrap();
        assert_eq!(h5, 5);
        (hex::encode(b5.header.block_hash()), b5.header.timestamp)
    };

    let info_on: ChainInfo = serde_json::from_value(
        call_rpc(&addr_str, "info", serde_json::json!({}), Some(&cookie)).unwrap(),
    )
    .unwrap();
    assert!(info_on.txindex);

    // Confirmed spend tx at height 5 (confirmations == 1).
    let conf1 = call_rpc(
        &addr_str,
        "get_tx",
        serde_json::json!({ "txid": txid_hex }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(conf1["status"], "confirmed");
    assert_eq!(conf1["confirmations"], 1);
    assert_eq!(conf1["block_height"], 5);
    assert_eq!(conf1["block_hash"], b5_hash_hex);
    assert_eq!(conf1["tx_index"], 1);
    assert_eq!(conf1["timestamp"], b5_ts);
    assert_eq!(conf1["is_coinbase"], false);
    assert_eq!(conf1["bytes"], tx_bytes.len());
    assert_eq!(conf1["fee"], fee);
    assert!((conf1["fee_per_byte"].as_f64().unwrap() - expected_fpb).abs() < 1e-9);
    assert_eq!(conf1["raw_hex"], hex::encode(&tx_bytes));
    let conf_inputs = conf1["inputs"].as_array().unwrap();
    assert_eq!(conf_inputs.len(), 2);
    for inp in conf_inputs {
        assert_eq!(inp["address"], alice_rec.address);
        assert_eq!(inp["amount"], BLOCK_REWARD);
    }

    // Mine block 6 -> confirmations increments to 2!
    {
        let mut c = ctx.chain.lock().unwrap();
        let (_, h6, _) = c.mine_one_block(alice_hash, &mut pow).unwrap();
        assert_eq!(h6, 6);
    }
    let conf2 = call_rpc(
        &addr_str,
        "get_tx",
        serde_json::json!({ "txid": txid_hex }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(conf2["confirmations"], 2);

    // Genesis coinbase lookup (height 0 -> confirmations == 7, fee == 0, inputs == []).
    let gen_tx = call_rpc(
        &addr_str,
        "get_tx",
        serde_json::json!({ "txid": gen_cb_txid }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(gen_tx["status"], "confirmed");
    assert_eq!(gen_tx["block_height"], 0);
    assert_eq!(gen_tx["tx_index"], 0);
    assert_eq!(gen_tx["confirmations"], 7);
    assert_eq!(gen_tx["is_coinbase"], true);
    assert_eq!(gen_tx["fee"], 0);
    assert_eq!(gen_tx["fee_per_byte"], 0.0);
    assert!(gen_tx["inputs"].as_array().unwrap().is_empty());

    // Unknown txid with --txindex enabled returns "transaction not found", NOT the --txindex hint.
    let err_unk_on = call_rpc(
        &addr_str,
        "get_tx",
        serde_json::json!({ "txid": unknown_txid }),
        Some(&cookie),
    )
    .unwrap_err();
    assert!(err_unk_on.contains("not found"), "got: {err_unk_on}");
    assert!(!err_unk_on.contains("--txindex"), "got: {err_unk_on}");

    // Parameter validation errors.
    assert!(call_rpc(&addr_str, "get_tx", serde_json::json!({}), Some(&cookie)).is_err());
    assert!(call_rpc(
        &addr_str,
        "get_tx",
        serde_json::json!({ "txid": 12345 }),
        Some(&cookie),
    )
    .is_err());
    assert!(call_rpc(
        &addr_str,
        "get_tx",
        serde_json::json!({ "txid": "not-hex!" }),
        Some(&cookie),
    )
    .is_err());
    assert!(call_rpc(
        &addr_str,
        "get_tx",
        serde_json::json!({ "txid": "abcd" }),
        Some(&cookie),
    )
    .is_err());

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn txindex_persistence_backfill_staleness_and_reorg_handling() {
    let dir_a = temp_dir("txindex_reorg_a");
    let dir_b = temp_dir("txindex_reorg_b");
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let (bob, _) = Wallet::create_new();
    let bob_hash = bob.keys[0].addr_hash().unwrap();
    let (carol, _) = Wallet::create_new();
    let carol_hash = carol.keys[0].addr_hash().unwrap();
    let miner_b = [0xb5u8; 32];

    // 1. Mine 4 shared blocks on Node A WITHOUT --txindex, replicate to Node B.
    let mut shared_cb_txids = Vec::new();
    {
        let mut chain_a = ChainState::open(params, &dir_a, &mut pow).unwrap();
        let mut chain_b = ChainState::open(params, &dir_b, &mut pow).unwrap();
        for h in 1..=4 {
            let (blk, got_h, _) = chain_a.mine_one_block(alice_hash, &mut pow).unwrap();
            assert_eq!(got_h, h);
            shared_cb_txids.push(blk.transactions[0].txid());
            chain_b.add_block(blk, &mut pow).unwrap();
        }
    }

    // 2. Reopen Node A WITH --txindex -> must backfill heights 0..=4 automatically!
    //    Then mine 3 distinct transactions across branch A (heights 5 & 6):
    //      - `tx_requeued`: in A5, NOT in fork B, inputs untouched on fork B -> returns to mempool.
    //      - `tx_relocated`: in A5 AND ALSO mined in fork B at height 6 -> updated to height 6!
    //      - `tx_conflicted`: in A6, whose input is double-spent by `tx_fork_winner` in B5 -> removed completely!
    let (tx_requeued, tx_relocated, tx_conflicted, tx_fork_winner, a5_cb, a6_cb, b5, b6, b7) = {
        let mut chain_a = ChainState::open_with_config(
            params,
            &dir_a,
            ChainConfig {
                prune_keep_blocks: None,
                txindex: true,
            },
            &mut pow,
        )
        .unwrap();
        assert!(chain_a.txindex_enabled());
        for (i, cb_txid) in shared_cb_txids.iter().enumerate() {
            assert_eq!(chain_a.get_tx_location(cb_txid), Some(((i + 1) as u64, 0)));
        }

        let mut utxos = chain_a.utxos_for_addresses(&[alice_hash]);
        utxos.sort_by_key(|(op, _)| *op);
        assert_eq!(utxos.len(), 4);
        // On devnet, maturity = 2, tip = 4, next_height = 5 -> heights 1, 2, 3 are all mature!
        let u1 = utxos[0].clone();
        let u2 = utxos[1].clone();
        let u3 = utxos[2].clone();

        let tx_requeued = alice
            .build_and_sign_tx(&[u1], bob_hash, 30_000_000, 100_000)
            .unwrap();
        let tx_relocated = alice
            .build_and_sign_tx(&[u2], bob_hash, 35_000_000, 120_000)
            .unwrap();
        let tx_conflicted = alice
            .build_and_sign_tx(std::slice::from_ref(&u3), bob_hash, 40_000_000, 110_000)
            .unwrap();
        let tx_fork_winner = alice
            .build_and_sign_tx(&[u3], carol_hash, 45_000_000, 150_000)
            .unwrap();

        // Branch A: mine A5 (tx_requeued + tx_relocated) and A6 (tx_conflicted).
        chain_a.add_to_mempool(tx_requeued.clone()).unwrap();
        chain_a.add_to_mempool(tx_relocated.clone()).unwrap();
        let (a5, h5, _) = chain_a.mine_one_block(alice_hash, &mut pow).unwrap();
        assert_eq!(h5, 5);
        chain_a.add_to_mempool(tx_conflicted.clone()).unwrap();
        let (a6, h6, _) = chain_a.mine_one_block(alice_hash, &mut pow).unwrap();
        assert_eq!(h6, 6);

        assert_eq!(chain_a.get_tx_location(&tx_requeued.txid()).unwrap().0, 5);
        assert_eq!(chain_a.get_tx_location(&tx_relocated.txid()).unwrap().0, 5);
        assert_eq!(chain_a.get_tx_location(&tx_conflicted.txid()), Some((6, 1)));

        // Branch B: from height 4, mine B5 (tx_fork_winner), B6 (tx_relocated), B7 (empty).
        let mut chain_b = ChainState::open(params, &dir_b, &mut pow).unwrap();
        chain_b.add_to_mempool(tx_fork_winner.clone()).unwrap();
        let (b5, _, _) = chain_b.mine_one_block(miner_b, &mut pow).unwrap();
        chain_b.add_to_mempool(tx_relocated.clone()).unwrap();
        let (b6, _, _) = chain_b.mine_one_block(miner_b, &mut pow).unwrap();
        let (b7, _, _) = chain_b.mine_one_block(miner_b, &mut pow).unwrap();

        (
            tx_requeued,
            tx_relocated,
            tx_conflicted,
            tx_fork_winner,
            a5.transactions[0].txid(),
            a6.transactions[0].txid(),
            b5,
            b6,
            b7,
        )
    };

    let b5_hash = b5.header.block_hash();
    let b6_hash = b6.header.block_hash();
    let b7_cb = b7.transactions[0].txid();

    // 3. Restart Node A WITH --txindex (verifying redb persistence before reorg), then feed fork B!
    {
        let mut chain_a = ChainState::open_with_config(
            params,
            &dir_a,
            ChainConfig {
                prune_keep_blocks: None,
                txindex: true,
            },
            &mut pow,
        )
        .unwrap();
        assert_eq!(chain_a.height(), 6);
        assert_eq!(chain_a.get_tx_location(&tx_conflicted.txid()), Some((6, 1)));

        // Feed B5, B6 (not yet strictly heavier than tip 6) -> txindex still reflects branch A!
        let (_, tip5) = chain_a.add_block(b5.clone(), &mut pow).unwrap();
        assert!(!tip5);
        assert_eq!(chain_a.get_tx_location(&tx_conflicted.txid()), Some((6, 1)));
        assert_eq!(chain_a.get_tx_location(&tx_fork_winner.txid()), None);

        let (_, _) = chain_a.add_block(b6.clone(), &mut pow).unwrap();
        let (h7, tip7) = chain_a.add_block(b7.clone(), &mut pow).unwrap();
        assert_eq!(h7, 7);
        assert!(tip7);

        // Verify ALL 4 reorg txindex invariants:
        // (a) Disconnected coinbases removed from TX_INDEX.
        assert_eq!(chain_a.get_tx_location(&a5_cb), None);
        assert_eq!(chain_a.get_tx_location(&a6_cb), None);
        assert!(chain_a.get_tx(&a5_cb).is_none());
        assert!(chain_a.get_tx(&a6_cb).is_none());

        // (b) Disconnected double-spent tx removed from TX_INDEX AND NOT in mempool.
        assert_eq!(chain_a.get_tx_location(&tx_conflicted.txid()), None);
        assert!(chain_a.get_tx(&tx_conflicted.txid()).is_none());

        // (c) Disconnected valid tx removed from TX_INDEX and re-queued in mempool.
        assert_eq!(chain_a.get_tx_location(&tx_requeued.txid()), None);
        let req_res = chain_a.get_tx(&tx_requeued.txid()).expect("in mempool");
        assert!(req_res.in_mempool);
        assert_eq!(req_res.confirmations, 0);

        // (d) Relocated tx updated atomically from height 5 (A5) -> height 6 (B6)!
        let reloc_res = chain_a
            .get_tx(&tx_relocated.txid())
            .expect("relocated in B6");
        assert!(!reloc_res.in_mempool);
        assert_eq!(reloc_res.block_height, Some(6));
        assert_eq!(reloc_res.block_hash, Some(b6_hash));
        assert_eq!(reloc_res.confirmations, 2);
        assert_eq!(reloc_res.fee, Some(120_000));

        // (e) Fork B's exclusive tx and coinbase indexed cleanly.
        let win_res = chain_a
            .get_tx(&tx_fork_winner.txid())
            .expect("indexed in B5");
        assert_eq!(win_res.block_height, Some(5));
        assert_eq!(win_res.block_hash, Some(b5_hash));
        assert_eq!(win_res.confirmations, 3);
        assert_eq!(win_res.fee, Some(150_000));
        assert_eq!(chain_a.get_tx_location(&b7_cb), Some((7, 0)));
    }

    // 4. Restart Node A WITH --txindex after reorg -> confirm redb persisted every change.
    {
        let chain_a = ChainState::open_with_config(
            params,
            &dir_a,
            ChainConfig {
                prune_keep_blocks: None,
                txindex: true,
            },
            &mut pow,
        )
        .unwrap();
        assert_eq!(chain_a.height(), 7);
        assert_eq!(chain_a.get_tx_location(&a5_cb), None);
        assert_eq!(chain_a.get_tx_location(&tx_conflicted.txid()), None);
        assert_eq!(chain_a.get_tx_location(&tx_relocated.txid()), Some((6, 1)));
        assert_eq!(
            chain_a.get_tx_location(&tx_fork_winner.txid()),
            Some((5, 1))
        );
        assert_eq!(chain_a.get_tx_location(&b7_cb), Some((7, 0)));
    }

    // 5. Reopen WITHOUT --txindex, mine block 8 (invalidates txindex_tip_hash), then reopen WITH
    //    --txindex -> staleness is detected and block 8 is automatically backfilled!
    let b8_cb = {
        let mut chain_a = ChainState::open(params, &dir_a, &mut pow).unwrap();
        assert!(!chain_a.txindex_enabled());
        let (b8, h8, _) = chain_a.mine_one_block(miner_b, &mut pow).unwrap();
        assert_eq!(h8, 8);
        b8.transactions[0].txid()
    };
    {
        let chain_a = ChainState::open_with_config(
            params,
            &dir_a,
            ChainConfig {
                prune_keep_blocks: None,
                txindex: true,
            },
            &mut pow,
        )
        .unwrap();
        assert_eq!(chain_a.height(), 8);
        assert_eq!(chain_a.get_tx_location(&b8_cb), Some((8, 0)));
        assert_eq!(
            chain_a.get_tx_location(&tx_fork_winner.txid()),
            Some((5, 1))
        );
    }

    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

#[test]
fn get_block_verbose_compat_side_branch_and_get_headers_edges() {
    let dir = temp_dir("verbose_and_headers");
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_rec = alice.keys[0].clone();
    let alice_hash = alice_rec.addr_hash().unwrap();
    let bob_hash = [0x77u8; 32];
    let bob_addr = format_address(ADDR_VERSION_SQISIGN_L1, &bob_hash);

    let mut chain = ChainState::open_with_config(
        params,
        &dir,
        ChainConfig {
            prune_keep_blocks: None,
            txindex: true,
        },
        &mut pow,
    )
    .unwrap();

    // Mine 3 blocks, then build a spend tx and mine block 4 on active chain.
    let mut base_blocks = Vec::new();
    for _ in 0..3 {
        let (blk, _, _) = chain.mine_one_block(alice_hash, &mut pow).unwrap();
        base_blocks.push(blk);
    }

    let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
    utxos.sort_by_key(|(op, _)| *op);
    let fee: u64 = 123_456;
    let tx = alice
        .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 40_000_000, fee)
        .unwrap();
    let txid_hex = hex::encode(tx.txid());
    let wtxid_hex = hex::encode(tx.wtxid());
    let tx_len = tx.to_bytes().len();
    chain.add_to_mempool(tx.clone()).unwrap();
    let (b4, _, _) = chain.mine_one_block(alice_hash, &mut pow).unwrap();
    let b4_hash_hex = hex::encode(b4.header.block_hash());
    let (b5, _, _) = chain.mine_one_block(alice_hash, &mut pow).unwrap();

    // Also attach a side-branch block at height 4 (never active tip -> no undo entry!) spending
    // the same UTXO, so we test `resolve_block_prevouts`'s ancestor-block fallback via get_block(hash, verbose: true).
    let side_b4 = {
        let mut fork = ChainState::new_in_memory(params);
        for blk in &base_blocks {
            fork.add_block(blk.clone(), &mut pow).unwrap();
        }
        fork.add_to_mempool(tx.clone()).unwrap();
        let (sb4, _, _) = fork.mine_one_block([0x42; 32], &mut pow).unwrap();
        sb4
    };
    let side_b4_hash_hex = hex::encode(side_b4.header.block_hash());
    let (_, became_tip) = chain.add_block(side_b4.clone(), &mut pow).unwrap();
    assert!(!became_tip);

    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
    let (rpc_addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
    let addr_str = rpc_addr.to_string();

    // 1. get_block backward compatibility: omitted verbose & verbose: false must omit "txs".
    let b4_default = call_rpc(
        &addr_str,
        "get_block",
        serde_json::json!({ "height": 4 }),
        Some(&cookie),
    )
    .unwrap();
    let b4_false = call_rpc(
        &addr_str,
        "get_block",
        serde_json::json!({ "height": 4, "verbose": false }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(b4_default, b4_false);
    assert!(b4_default.get("txs").is_none());
    assert_eq!(b4_default["tx_count"], 2);
    assert_eq!(b4_default["hash"], b4_hash_hex);

    // 2. get_block verbose: true (by height and by hash) decodes coinbase + spend tx.
    let b4_verbose_h = call_rpc(
        &addr_str,
        "get_block",
        serde_json::json!({ "height": 4, "verbose": true }),
        Some(&cookie),
    )
    .unwrap();
    let b4_verbose_hash = call_rpc(
        &addr_str,
        "get_block",
        serde_json::json!({ "hash": b4_hash_hex, "verbose": true }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(b4_verbose_h, b4_verbose_hash);

    let txs = b4_verbose_h["txs"].as_array().unwrap();
    assert_eq!(txs.len(), 2);
    // Coinbase tx
    assert_eq!(txs[0]["tx_index"], 0);
    assert_eq!(txs[0]["is_coinbase"], true);
    assert_eq!(txs[0]["fee"], 0);
    assert_eq!(txs[0]["fee_per_byte"], 0.0);
    assert!(txs[0]["inputs"].as_array().unwrap().is_empty());
    assert_eq!(txs[0]["outputs"][0]["amount"], BLOCK_REWARD + fee);
    assert_eq!(txs[0]["outputs"][0]["address"], alice_rec.address);
    // Spend tx
    assert_eq!(txs[1]["tx_index"], 1);
    assert_eq!(txs[1]["txid"], txid_hex);
    assert_eq!(txs[1]["wtxid"], wtxid_hex);
    assert_eq!(txs[1]["is_coinbase"], false);
    assert_eq!(txs[1]["bytes"], tx_len);
    assert_eq!(txs[1]["fee"], fee);
    assert_eq!(txs[1]["inputs"][0]["address"], alice_rec.address);
    assert_eq!(txs[1]["inputs"][0]["amount"], BLOCK_REWARD);
    assert!(txs[1]["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|o| o["address"] == bob_addr && o["amount"] == 40_000_000));

    // 3. Side-branch block queried by hash with verbose: true resolves prevouts via ancestor fallback!
    let sb4_verbose = call_rpc(
        &addr_str,
        "get_block",
        serde_json::json!({ "hash": side_b4_hash_hex, "verbose": true }),
        Some(&cookie),
    )
    .unwrap();
    let sb4_txs = sb4_verbose["txs"].as_array().unwrap();
    assert_eq!(sb4_txs.len(), 2);
    assert_eq!(sb4_txs[1]["txid"], txid_hex);
    assert_eq!(sb4_txs[1]["fee"], fee);
    assert_eq!(sb4_txs[1]["inputs"][0]["address"], alice_rec.address);
    assert_eq!(sb4_txs[1]["inputs"][0]["amount"], BLOCK_REWARD);

    // Invalid verbose param rejected.
    assert!(call_rpc(
        &addr_str,
        "get_block",
        serde_json::json!({ "height": 4, "verbose": "true" }),
        Some(&cookie),
    )
    .is_err());

    // 4. get_headers with explicit from_height + count.
    let h_slice = call_rpc(
        &addr_str,
        "get_headers",
        serde_json::json!({ "from_height": 2, "count": 3 }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(h_slice["tip_height"], 5);
    let hdrs = h_slice["headers"].as_array().unwrap();
    assert_eq!(hdrs.len(), 3);
    assert_eq!(hdrs[0]["height"], 2);
    assert_eq!(hdrs[1]["height"], 3);
    assert_eq!(hdrs[2]["height"], 4);
    assert_eq!(hdrs[2]["hash"], b4_hash_hex);
    assert_eq!(hdrs[2]["prev_hash"], hex::encode(b4.header.prev_hash));
    assert_eq!(hdrs[2]["merkle_root"], hex::encode(b4.header.merkle_root));
    assert_eq!(hdrs[2]["timestamp"], b4.header.timestamp);
    assert_eq!(
        hdrs[2]["target_bits"],
        format!("0x{:08x}", b4.header.target_bits)
    );
    assert_eq!(hdrs[2]["nonce"], b4.header.nonce);
    let expected_work = hex::encode(work_from_bits(b4.header.target_bits).unwrap().to_be_bytes());
    assert_eq!(hdrs[2]["work"], expected_work);
    assert_eq!(hdrs[2]["tx_count"], 2);
    assert_eq!(hdrs[2]["bytes"], b4.to_bytes().len());

    // 5. get_headers with omitted from_height returns the most recent N headers ending at tip.
    let h_recent = call_rpc(
        &addr_str,
        "get_headers",
        serde_json::json!({ "count": 2 }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(h_recent["tip_height"], 5);
    let recent = h_recent["headers"].as_array().unwrap();
    assert_eq!(recent.len(), 2);
    assert_eq!(recent[0]["height"], 4);
    assert_eq!(recent[1]["height"], 5);
    assert_eq!(recent[1]["hash"], hex::encode(b5.header.block_hash()));

    // Omitted both from_height and count -> defaults to recent 100 (all 6 headers 0..=5).
    let h_default = call_rpc(
        &addr_str,
        "get_headers",
        serde_json::json!({}),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(h_default["headers"].as_array().unwrap().len(), 6);
    assert_eq!(h_default["headers"][0]["height"], 0);
    assert_eq!(h_default["headers"][5]["height"], 5);

    // 6. Clamping huge count and out-of-range from_height, plus rejecting invalid params.
    let h_huge = call_rpc(
        &addr_str,
        "get_headers",
        serde_json::json!({ "from_height": 0, "count": u64::MAX }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(h_huge["headers"].as_array().unwrap().len(), 6);
    assert_eq!(
        ctx.chain
            .lock()
            .unwrap()
            .headers_range(0, MAX_HEADERS_RANGE + 500)
            .len(),
        6
    );

    let h_past_tip = call_rpc(
        &addr_str,
        "get_headers",
        serde_json::json!({ "from_height": 999_999, "count": 10 }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(h_past_tip["tip_height"], 5);
    assert!(h_past_tip["headers"].as_array().unwrap().is_empty());

    let h_max_from = call_rpc(
        &addr_str,
        "get_headers",
        serde_json::json!({ "from_height": u64::MAX, "count": 10 }),
        Some(&cookie),
    )
    .unwrap();
    assert!(h_max_from["headers"].as_array().unwrap().is_empty());

    for bad_params in [
        serde_json::json!({ "count": 0 }),
        serde_json::json!({ "count": -5 }),
        serde_json::json!({ "count": "10" }),
        serde_json::json!({ "count": 1.5 }),
        serde_json::json!({ "from_height": -1 }),
        serde_json::json!({ "from_height": "0" }),
    ] {
        assert!(
            call_rpc(&addr_str, "get_headers", bad_params.clone(), Some(&cookie)).is_err(),
            "expected error for params {bad_params}"
        );
    }

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn get_headers_on_pruned_db_and_txindex_prune_mutual_exclusion() {
    let dir = temp_dir("prune_exclusion");
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();
    let miner = [0x33u8; 32];

    // 1. Library API rejects --txindex + --prune together.
    let err = ChainState::open_with_config(
        params,
        &dir,
        ChainConfig {
            prune_keep_blocks: Some(2),
            txindex: true,
        },
        &mut pow,
    )
    .err()
    .expect("txindex + prune must fail");
    assert!(matches!(err, ChainError::InvalidConfig(_)), "got: {err}");

    // 2. Build a 5-block pruned DB (keep = 2 -> heights 1..=3 pruned, genesis + 4..=5 retained).
    {
        let mut chain =
            ChainState::open_with_unsafe_small_prune(params, &dir, 2, &mut pow).unwrap();
        for _ in 0..5 {
            chain.mine_one_block(miner, &mut pow).unwrap();
        }
        assert_eq!(chain.pruned_below_height(), 4);

        // Runtime set_txindex(true) on a pruned ChainState is rejected.
        assert!(matches!(
            chain.set_txindex(true),
            Err(ChainError::InvalidConfig(_))
        ));

        // Verify get_headers via RPC returns null tx_count/bytes for pruned heights, non-null for kept.
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let (rpc_addr, cookie) =
            start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
        let res = call_rpc(
            &rpc_addr.to_string(),
            "get_headers",
            serde_json::json!({ "from_height": 0, "count": 10 }),
            Some(&cookie),
        )
        .unwrap();
        let hdrs = res["headers"].as_array().unwrap();
        assert_eq!(hdrs.len(), 6);
        assert_eq!(hdrs[0]["tx_count"], 1); // genesis always retained
        assert!(hdrs[0]["bytes"].as_u64().unwrap() > 85);
        for (h, hdr) in hdrs.iter().enumerate().take(4).skip(1) {
            assert!(hdr["tx_count"].is_null(), "height {h} should be pruned");
            assert!(hdr["bytes"].is_null(), "height {h} should be pruned");
        }
        for hdr in hdrs.iter().take(6).skip(4) {
            assert_eq!(hdr["tx_count"], 1);
            assert!(hdr["bytes"].as_u64().unwrap() > 85);
        }
        ctx.shutdown();
        // Wait for the RPC accept thread to release its Arc<NodeContext> and redb lock.
        let deadline = Instant::now() + Duration::from_secs(3);
        while Arc::strong_count(&ctx) > 1 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        drop(ctx);
    }

    // 3. Reopening an already-pruned DB with txindex: true is rejected with InvalidConfig.
    let err_pruned_db = ChainState::open_with_config(
        params,
        &dir,
        ChainConfig {
            prune_keep_blocks: None,
            txindex: true,
        },
        &mut pow,
    )
    .err()
    .expect("txindex on pruned DB must fail");
    assert!(
        matches!(err_pruned_db, ChainError::InvalidConfig(_)),
        "got: {err_pruned_db}"
    );

    // 4. Actual CLI binary (`scruple node`) refuses `--txindex --prune 288` at startup.
    let bin = env!("CARGO_BIN_EXE_scruple");
    let fresh_dir = temp_dir("cli_excl");
    let out_both = Command::new(bin)
        .args([
            "node",
            "--network",
            "devnet",
            "--data-dir",
            fresh_dir.to_str().unwrap(),
            "--txindex",
            "--prune",
            "288",
        ])
        .output()
        .expect("spawn scruple CLI");
    assert!(
        !out_both.status.success(),
        "scruple node --txindex --prune 288 must fail"
    );
    let stderr_both = String::from_utf8_lossy(&out_both.stderr);
    assert!(
        stderr_both.contains("--txindex") && stderr_both.contains("--prune"),
        "unexpected stderr: {stderr_both}"
    );

    // 5. Actual CLI binary (`scruple node`) refuses `--txindex` on the already-pruned data dir.
    let out_pruned = Command::new(bin)
        .args([
            "node",
            "--network",
            "devnet",
            "--data-dir",
            dir.to_str().unwrap(),
            "--txindex",
        ])
        .output()
        .expect("spawn scruple CLI on pruned dir");
    assert!(
        !out_pruned.status.success(),
        "scruple node --txindex on pruned DB must fail"
    );
    let stderr_pruned = String::from_utf8_lossy(&out_pruned.stderr);
    assert!(
        stderr_pruned.contains("--txindex") && stderr_pruned.contains("pruned"),
        "unexpected stderr: {stderr_pruned}"
    );

    let _ = fs::remove_dir_all(&fresh_dir);
    let _ = fs::remove_dir_all(&dir);
}

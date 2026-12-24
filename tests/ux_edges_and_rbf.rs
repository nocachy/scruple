//! Integration tests for UX edge-case fixes and Option A (Ownership-Proven FSS-RBF + 0-conf DSProofs):
//! 1. Consensus minimum output (1 grain) vs non-consensus mempool/wallet dust policy (5,000 grains).
//! 2. Ownership-Proven FSS-RBF (`MSG_TX_BUMP`) + 0-conf Double-Spend Proofs (`MSG_DSPROOF`) over live TCP P2P & RPC,
//!    including both change-shrink (1-UTXO sender) and extra-input (Send Max) strategies.
//! 3. Mempool TTL expiration and 0-peer Dandelion++ embargo persistence.
//! 4. Ever-seen address index (`seen_addresses` RPC) recovering funds past >20 consecutive spent addresses.
//! 5. Pruned-node `address_history` accuracy (via `BlockUndo`) and reorg-safe wallet reconciliation.
//! 6. Fee-rate dust-excluding coin selection, `--fit-max` consolidation, multi-recipient batch sends,
//!    multisig exact byte-rate + Send Max proposals, Bech32m network safety, >1,000-key CLI chunking,
//!    and CLI `scruple bump-fee` / `scruple wallet clear-pending`.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use scruple::chain::{ChainError, ChainState};
use scruple::crypto::{format_address_bech32m, parse_address_for_network, sign_message, Hash32};
use scruple::p2p::{start_p2p_with_addr, NodeContext};
use scruple::params::{
    Network, NetworkParams, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1,
    BLOCK_REWARD, CONSENSUS_MIN_OUTPUT, DUST_FLOOR, MAX_TX_SIZE, MIN_RELAY_FEE_PER_BYTE,
};
use scruple::pow::RandomXEngine;
use scruple::rpc::{call_rpc, start_rpc_with_addr, AddressHistoryEntry, SpendableUtxo};
use scruple::types::{Block, OutPoint, Output, RbfShrinkProof, Transaction, TxAuth, TxBump, Utxo};
use scruple::wallet::{MultisigDescriptor, PartialTx, Wallet};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "scruple_ux_rbf_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn wait_until<F: FnMut() -> bool>(timeout: Duration, mut pred: F) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(30));
    }
    pred()
}

fn seal_block(chain: &ChainState, pow: &mut RandomXEngine, txs: Vec<Transaction>) -> Block {
    let (tmpl, seed, _h) = chain.build_block_template([0u8; 32]);
    let mut block = Block {
        header: tmpl.header,
        transactions: txs,
    };
    block.header.merkle_root = Block::compute_merkle_root(&block.transactions);
    while !pow.verify_header(seed, &block.header).unwrap() {
        block.header.nonce = block.header.nonce.wrapping_add(1);
    }
    block
}

#[test]
fn consensus_min_output_1_grain_vs_mempool_dust_policy_5000() {
    assert_eq!(CONSENSUS_MIN_OUTPUT, 1);
    assert_eq!(DUST_FLOOR, 5_000);

    let mut chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
    let mut pow = RandomXEngine::new();
    let (alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob_hash = [0x22u8; 32];
    let burn_hash = [0xeeu8; 32];

    chain.mine_one_block(alice_hash, &mut pow).unwrap();
    chain.mine_one_block(burn_hash, &mut pow).unwrap();
    chain.mine_one_block(burn_hash, &mut pow).unwrap();

    // 1. Consensus accepts a 1-grain coinbase output (while rejecting 0-grain coinbase).
    let zero_cb = seal_block(
        &chain,
        &mut pow,
        vec![Transaction::new_coinbase(chain.height() + 1, burn_hash, 0)],
    );
    assert!(matches!(
        chain.add_block(zero_cb, &mut pow),
        Err(ChainError::BadCoinbase(_))
    ));

    let one_grain_cb = seal_block(
        &chain,
        &mut pow,
        vec![Transaction::new_coinbase(chain.height() + 1, burn_hash, 1)],
    );
    assert!(chain.add_block(one_grain_cb, &mut pow).is_ok());

    // 2. A normal tx with a 1-grain output is REJECTED by mempool policy (< 5,000 grains),
    //    yet ACCEPTED in a mined block by consensus (>= 1 grain)!
    let (op0, u0) = chain.utxos_for_addresses(&[alice_hash]).pop().unwrap();
    let sk0 = alice.keys[0].secret_key_bytes().unwrap();
    let pk0 = alice.keys[0].pubkey_bytes().unwrap();
    let mut outputs = vec![
        Output::new_v1(bob_hash, 1),
        Output::new_v1(alice_hash, BLOCK_REWARD - 1_001),
    ];
    outputs.sort();
    let mut tx = Transaction {
        coinbase_height: None,
        inputs: vec![op0],
        outputs,
        auth: Vec::new(),
    };
    let sig = sign_message(&sk0, &tx.sighash(&[u0])).unwrap();
    tx.auth = vec![TxAuth::single_sig(pk0, sig)];

    assert!(matches!(
        chain.add_to_mempool(tx.clone()),
        Err(ChainError::InvalidTx(ref msg)) if msg.contains("below dust floor")
    ));

    let blk = seal_block(
        &chain,
        &mut pow,
        vec![
            Transaction::new_coinbase(chain.height() + 1, burn_hash, BLOCK_REWARD + 1_000),
            tx,
        ],
    );
    let (_, is_best) = chain
        .add_block(blk, &mut pow)
        .expect("consensus accepts 1-grain output in block");
    assert!(is_best);
    let bob_utxos = chain.utxos_for_addresses(&[bob_hash]);
    assert_eq!(bob_utxos.len(), 1);
    assert_eq!(bob_utxos[0].1.output.amount, 1);
}

#[test]
fn ownership_proven_fss_rbf_and_zero_conf_dsproof_over_live_p2p_and_rpc() {
    let dir_a = temp_dir("rbf_node_a");
    let dir_m = temp_dir("rbf_node_m");
    let params = NetworkParams::for_network(Network::Devnet);

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let (merchant, _) = Wallet::create_new();
    let merchant_hash = merchant.keys[0].addr_hash().unwrap();
    let attacker_hash = [0x99u8; 32];
    let burn_hash = [0xeeu8; 32];

    // Seed Node A with 2 mature coinbases for Alice (heights 1 & 2, burn blocks 3 & 4).
    let mut chain_a = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();
    chain_a.mine_one_block(alice_hash, &mut pow).unwrap();
    chain_a.mine_one_block(alice_hash, &mut pow).unwrap();
    chain_a.mine_one_block(burn_hash, &mut pow).unwrap();
    chain_a.mine_one_block(burn_hash, &mut pow).unwrap();

    let ctx_a = NodeContext::new(chain_a, "127.0.0.1:0".into(), Vec::new());
    let p2p_a = start_p2p_with_addr(Arc::clone(&ctx_a)).unwrap();
    let (rpc_a, cookie_a) = start_rpc_with_addr(Arc::clone(&ctx_a), "127.0.0.1:0", &dir_a).unwrap();

    let chain_m = ChainState::new_in_memory(params);
    let ctx_m = NodeContext::new(chain_m, "127.0.0.1:0".into(), vec![p2p_a.to_string()]);
    let _p2p_m = start_p2p_with_addr(Arc::clone(&ctx_m)).unwrap();
    let (rpc_m, cookie_m) = start_rpc_with_addr(Arc::clone(&ctx_m), "127.0.0.1:0", &dir_m).unwrap();

    assert!(
        wait_until(Duration::from_secs(10), || {
            ctx_m.chain.lock().unwrap().height() == 4
        }),
        "merchant node failed to sync to height 4"
    );

    let mut alice_utxos = ctx_a
        .chain
        .lock()
        .unwrap()
        .utxos_for_addresses(&[alice_hash]);
    alice_utxos.sort_by_key(|(op, _)| *op);
    assert_eq!(alice_utxos.len(), 2);

    // 1. Alice sends 0.4 XSL to Merchant at 1 gr/B using ONLY UTXO #0, with fast_fluff = true.
    let payment_amount = 40_000_000u64;
    let (orig_tx, orig_prev) = alice
        .build_and_sign_tx_coin_control(
            &[alice_utxos[0].clone()],
            ADDR_VERSION_SQISIGN_L1,
            merchant_hash,
            Some(payment_amount),
            1,
            None,
            |_| false,
        )
        .unwrap();
    let orig_txid = orig_tx.txid();
    let orig_txid_hex = hex::encode(orig_txid);
    assert_eq!(orig_tx.outputs.len(), 2);

    call_rpc(
        &rpc_a.to_string(),
        "submit_tx",
        serde_json::json!({ "tx_hex": hex::encode(orig_tx.to_bytes()), "fast_fluff": true }),
        Some(&cookie_a),
    )
    .expect("submit initial 0-conf tx");

    // Merchant sees the 0-conf tx quickly (no 20s Dandelion stem wait thanks to fast_fluff).
    assert!(
        wait_until(Duration::from_secs(5), || {
            ctx_m.chain.lock().unwrap().get_tx(&orig_txid).is_some()
        }),
        "merchant did not receive fast_fluff tx"
    );

    // 2. ATTACK: Alice attempts to double-spend UTXO #0 redirecting payment to attacker_hash
    //    at 10 gr/B (both via submit_tx AND forged bump_tx). BOTH MUST BE REJECTED AND TRIGGER A DSPROOF!
    let (evil_tx, _) = alice
        .build_and_sign_tx_coin_control(
            &[alice_utxos[0].clone()],
            ADDR_VERSION_SQISIGN_L1,
            attacker_hash,
            Some(payment_amount),
            10,
            None,
            |_| false,
        )
        .unwrap();
    let forged_bump = TxBump {
        tx: evil_tx.clone(),
        shrink_proofs: vec![RbfShrinkProof {
            old_txid: orig_txid,
            auth: TxAuth::single_sig(
                alice.keys[0].pubkey_bytes().unwrap(),
                sign_message(
                    &alice.keys[0].secret_key_bytes().unwrap(),
                    &scruple::types::rbf_shrink_sighash(&orig_txid, &evil_tx.txid()),
                )
                .unwrap(),
            ),
        }],
    };
    let bump_err = call_rpc(
        &rpc_a.to_string(),
        "bump_tx",
        serde_json::json!({ "bump_hex": hex::encode(forged_bump.to_bytes()) }),
        Some(&cookie_a),
    );
    assert!(
        bump_err.is_err(),
        "forged RBF bump stealing merchant output must be rejected"
    );

    let raw_conflict_err = call_rpc(
        &rpc_a.to_string(),
        "submit_tx",
        serde_json::json!({ "tx_hex": hex::encode(evil_tx.to_bytes()) }),
        Some(&cookie_a),
    );
    assert!(
        raw_conflict_err.is_err(),
        "raw double-spend must be rejected"
    );

    // Merchant's node receives the 0-conf DoubleSpendProof via MSG_DSPROOF!
    assert!(
        wait_until(Duration::from_secs(5), || {
            ctx_m.chain.lock().unwrap().has_dsproof_for_tx(&orig_txid)
        }),
        "merchant node did not receive 0-conf DSProof over P2P"
    );
    let tx_info = call_rpc(
        &rpc_m.to_string(),
        "get_tx",
        serde_json::json!({ "txid": &orig_txid_hex }),
        Some(&cookie_m),
    )
    .unwrap();
    assert_eq!(tx_info["double_spend_detected"], serde_json::json!(true));
    let dsps = call_rpc(
        &rpc_m.to_string(),
        "dsproofs",
        serde_json::json!({}),
        Some(&cookie_m),
    )
    .unwrap();
    assert!(!dsps.as_array().unwrap().is_empty());

    // 3. LEGITIMATE OPTION A BUMP (Change-Shrink with 1 UTXO):
    //    Alice shrinks ONLY her own change output with a valid `scruple-rbf-shrink-v1` proof!
    let (bump1, bump1_prev) = alice
        .build_fee_bump_tx(&orig_tx, &[alice_utxos[0].clone()], 5, |_| false)
        .expect("build change-shrink RBF bump");
    assert_eq!(
        bump1.shrink_proofs.len(),
        1,
        "must carry 1 change-shrink proof"
    );
    assert!(bump1_prev.fee > orig_prev.fee);
    // Merchant output MUST be preserved verbatim.
    assert!(
        bump1
            .tx
            .outputs
            .iter()
            .any(|o| o.addr_hash == merchant_hash && o.amount == payment_amount),
        "merchant payment output must be preserved verbatim"
    );
    let bump1_txid = bump1.tx.txid();

    let bump_res = call_rpc(
        &rpc_a.to_string(),
        "bump_tx",
        serde_json::json!({ "bump_hex": hex::encode(bump1.to_bytes()) }),
        Some(&cookie_a),
    )
    .expect("legitimate Option A change-shrink bump must succeed");
    assert_eq!(bump_res["txid"], serde_json::json!(hex::encode(bump1_txid)));

    // Merchant's node receives MSG_TX_BUMP and replaces orig_tx with bump1!
    assert!(
        wait_until(Duration::from_secs(5), || {
            let c = ctx_m.chain.lock().unwrap();
            c.get_tx(&bump1_txid).is_some() && c.get_tx(&orig_txid).is_none()
        }),
        "merchant node did not accept relayed MSG_TX_BUMP"
    );

    // Mine a block on Node A and verify bump1 confirms cleanly.
    {
        let mut c = ctx_a.chain.lock().unwrap();
        let (blk, _, _) = c.mine_one_block(burn_hash, &mut pow).unwrap();
        assert_eq!(blk.transactions.len(), 2);
        assert_eq!(blk.transactions[1].txid(), bump1_txid);
        assert_eq!(c.mempool_len(), 0);
    }

    // 4. LEGITIMATE OPTION A BUMP (Send Max 1-output tx -> Extra-Input fallback, 0 shrink proofs):
    //    Use Alice's remaining UTXO #1 for a 1-output Send Max at 1 gr/B, then fund the bump
    //    with the newly confirmed change UTXO from bump1!
    let remaining_utxos = ctx_a
        .chain
        .lock()
        .unwrap()
        .utxos_for_addresses(&alice.address_hashes().unwrap());
    assert_eq!(remaining_utxos.len(), 2);
    let send_max_input = remaining_utxos
        .iter()
        .find(|(op, _)| *op == alice_utxos[1].0)
        .unwrap()
        .clone();
    let (send_max_tx, _) = alice
        .build_and_sign_tx_coin_control(
            &[send_max_input],
            ADDR_VERSION_SQISIGN_L1,
            merchant_hash,
            None, // Send Max -> 1 output, zero change!
            1,
            None,
            |_| false,
        )
        .unwrap();
    assert_eq!(send_max_tx.outputs.len(), 1);
    let sm_amount = send_max_tx.outputs[0].amount;
    call_rpc(
        &rpc_a.to_string(),
        "submit_tx",
        serde_json::json!({ "tx_hex": hex::encode(send_max_tx.to_bytes()), "fast_fluff": true }),
        Some(&cookie_a),
    )
    .expect("submit 1-output Send Max tx");

    let (bump2, _) = alice
        .build_fee_bump_tx(&send_max_tx, &remaining_utxos, 5, |_| false)
        .expect("build extra-input RBF bump for 1-output Send Max");
    assert!(
        bump2.shrink_proofs.is_empty(),
        "extra-input bump must require 0 shrink proofs"
    );
    assert_eq!(bump2.tx.inputs.len(), 2);
    assert!(
        bump2
            .tx
            .outputs
            .iter()
            .any(|o| o.addr_hash == merchant_hash && o.amount == sm_amount),
        "Send Max merchant output must be preserved verbatim"
    );
    call_rpc(
        &rpc_a.to_string(),
        "bump_tx",
        serde_json::json!({ "bump_hex": hex::encode(bump2.to_bytes()) }),
        Some(&cookie_a),
    )
    .expect("extra-input RBF bump must succeed");

    ctx_a.shutdown();
    ctx_m.shutdown();
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_m);
}

#[test]
fn mempool_ttl_expiry_and_zero_peer_dandelion_persistence() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();
    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob_hash = [0x33u8; 32];
    let burn_hash = [0xeeu8; 32];

    chain.mine_one_block(alice_hash, &mut pow).unwrap();
    chain.mine_one_block(burn_hash, &mut pow).unwrap();
    chain.mine_one_block(burn_hash, &mut pow).unwrap();
    let utxos = chain.utxos_for_addresses(&[alice_hash]);

    let (tx, _) = alice
        .build_and_sign_tx_coin_control(
            &utxos,
            ADDR_VERSION_SQISIGN_L1,
            bob_hash,
            Some(10_000_000),
            1,
            None,
            |_| false,
        )
        .unwrap();
    let txid = tx.txid();

    // 1. Mempool TTL expiration evicts aged txs and unlocks their inputs.
    chain.set_mempool_ttl(Duration::from_millis(25));
    chain.add_to_mempool(tx.clone()).unwrap();
    assert_eq!(chain.mempool_len(), 1);
    thread::sleep(Duration::from_millis(45));
    let expired = chain.prune_expired_mempool();
    assert_eq!(expired, 1);
    assert_eq!(chain.mempool_len(), 0);
    // Input is now free to be re-accepted.
    chain.set_mempool_ttl(Duration::from_secs(3600));
    chain.add_to_mempool(tx.clone()).unwrap();
    assert_eq!(chain.mempool_len(), 1);

    // 2. Zero-peer Dandelion++ embargo persistence: isolated node MUST NOT silently drop stem tx.
    let ctx_isolated = NodeContext::new(chain, "127.0.0.1:0".into(), Vec::new());
    ctx_isolated.relay_tx(&tx, true);
    ctx_isolated.tick_dandelion();
    // Tx must still be retained in mempool while isolated.
    assert!(ctx_isolated.chain.lock().unwrap().get_tx(&txid).is_some());
}

#[test]
fn ever_seen_address_recovery_survives_consecutive_spent_addresses_past_gap_limit() {
    let dir = temp_dir("seen_addrs_gap");
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::open(params, &dir, &mut RandomXEngine::new()).unwrap();
    let mut pow = RandomXEngine::new();

    let (mut wallet, mnemonic) = Wallet::create_new();
    let burn_hash = [0xeeu8; 32];

    // Derive 6 consecutive even receive addresses (indices 0, 2, 4, 6, 8, 10) and test with
    // gap_limit = 3 (so 5 consecutive spent addresses strictly exceed gap_limit!).
    let gap_limit = 3u32;
    let mut recv_hashes = Vec::new();
    for i in 0..6u32 {
        let idx = i * 2;
        let rec = wallet.derive_key_at(idx).unwrap();
        let h = rec.addr_hash().unwrap();
        if !wallet.keys.iter().any(|k| k.index == Some(idx)) {
            wallet.keys.push(rec);
        }
        recv_hashes.push(h);
    }

    // Mine 1 block to each of the first 5 addresses (indices 0..=8), mature them, and SPEND ALL 5!
    for &h in &recv_hashes[..5] {
        chain.mine_one_block(h, &mut pow).unwrap();
    }
    chain.mine_one_block(burn_hash, &mut pow).unwrap();
    chain.mine_one_block(burn_hash, &mut pow).unwrap();

    let all_5_utxos = chain.utxos_for_addresses(&recv_hashes[..5]);
    assert_eq!(all_5_utxos.len(), 5);
    let (sweep_tx, _) = wallet
        .build_and_sign_tx_coin_control(
            &all_5_utxos,
            ADDR_VERSION_SQISIGN_L1,
            burn_hash,
            None, // Send Max -> empties all 5 addresses completely!
            1,
            None,
            |_| false,
        )
        .unwrap();
    chain.add_to_mempool(sweep_tx).unwrap();
    chain.mine_one_block(burn_hash, &mut pow).unwrap();
    assert!(
        chain.utxos_for_addresses(&recv_hashes[..5]).is_empty(),
        "first 5 receive addresses must have 0 live UTXOs"
    );

    // Now mine 1 block to the 6th receive address (even index 10, past gap_limit = 3!).
    chain.mine_one_block(recv_hashes[5], &mut pow).unwrap();

    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), Vec::new());
    let (rpc_addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
    let rpc_str = rpc_addr.to_string();

    // First prove UTXO-only rescan stops early and MISSES index 10 (balance = 0).
    let mut utxo_only = Wallet::from_mnemonic(&mnemonic, 1).unwrap();
    let old_summary = utxo_only
        .rescan_with_query(gap_limit, |hashes: &[Hash32]| {
            let hex_hashes: Vec<String> = hashes.iter().map(hex::encode).collect();
            let val = call_rpc(
                &rpc_str,
                "utxos",
                serde_json::json!({ "addr_hashes": hex_hashes }),
                Some(&cookie),
            )
            .map_err(scruple::wallet::WalletError::Msg)?;
            let list: Vec<SpendableUtxo> =
                serde_json::from_value(val).map_err(scruple::wallet::WalletError::Json)?;
            Ok(list.into_iter().map(|s| (s.outpoint, s.utxo)).collect())
        })
        .unwrap();
    assert_eq!(old_summary.total_balance, 0);

    // Now recover with `seen_addresses` RPC: crosses all 5 spent addresses and recovers index 10!
    let mut recovered = Wallet::from_mnemonic(&mnemonic, 1).unwrap();
    let summary = recovered
        .rescan_with_seen_query(
            gap_limit,
            |hashes: &[Hash32]| {
                let hex_hashes: Vec<String> = hashes.iter().map(hex::encode).collect();
                let val = call_rpc(
                    &rpc_str,
                    "utxos",
                    serde_json::json!({ "addr_hashes": hex_hashes }),
                    Some(&cookie),
                )
                .map_err(scruple::wallet::WalletError::Msg)?;
                let list: Vec<SpendableUtxo> =
                    serde_json::from_value(val).map_err(scruple::wallet::WalletError::Json)?;
                Ok(list.into_iter().map(|s| (s.outpoint, s.utxo)).collect())
            },
            |hashes: &[Hash32]| {
                let hex_hashes: Vec<String> = hashes.iter().map(hex::encode).collect();
                let val = call_rpc(
                    &rpc_str,
                    "seen_addresses",
                    serde_json::json!({ "addr_hashes": hex_hashes }),
                    Some(&cookie),
                )
                .map_err(scruple::wallet::WalletError::Msg)?;
                let list: Vec<String> =
                    serde_json::from_value(val).map_err(scruple::wallet::WalletError::Json)?;
                Ok(list
                    .into_iter()
                    .filter_map(|s| hex::decode(s).ok()?.try_into().ok())
                    .collect())
            },
        )
        .expect("rescan with seen_addresses succeeds");

    assert_eq!(
        summary.total_balance, BLOCK_REWARD,
        "must recover balance sitting behind 5 consecutive spent addresses (gap_limit=3)"
    );
    assert_eq!(summary.matched_utxos, 1);
    assert!(summary.highest_used_index.unwrap() >= 10);

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pruned_node_address_history_and_reorg_safe_wallet_reconciliation() {
    let dir = temp_dir("pruned_hist_reorg");
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();
    let mut chain =
        ChainState::open_with_unsafe_small_prune(params, &dir, 2, &mut pow).unwrap();

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob_hash = [0x55u8; 32];
    let burn_hash = [0xeeu8; 32];

    // Mine height 1 to Alice, then 4 burn blocks (heights 2..5) so height 1 is PRUNED!
    chain.mine_one_block(alice_hash, &mut pow).unwrap(); // h=1 (will be pruned)
    for _ in 0..4 {
        chain.mine_one_block(burn_hash, &mut pow).unwrap(); // h=2..5
    }
    assert!(chain.pruned_below_height() > 1, "block 1 must be pruned");

    // Alice spends her pre-prune UTXO (1:0:0) in block 6!
    let alice_utxos = chain.utxos_for_addresses(&[alice_hash]);
    assert_eq!(alice_utxos.len(), 1);
    let (spend_tx, prev) = alice
        .build_and_sign_tx_coin_control(
            &alice_utxos,
            ADDR_VERSION_SQISIGN_L1,
            bob_hash,
            Some(25_000_000),
            1,
            None,
            |_| false,
        )
        .unwrap();
    let spend_txid = hex::encode(spend_tx.txid());
    chain.add_to_mempool(spend_tx.clone()).unwrap();
    chain.mine_one_block(burn_hash, &mut pow).unwrap(); // h=6 (unpruned, has BlockUndo!)

    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), Vec::new());
    let (rpc_addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
    let all_hashes: Vec<String> = alice.keys.iter().map(|k| k.addr_hash_hex.clone()).collect();
    let val = call_rpc(
        &rpc_addr.to_string(),
        "address_history",
        serde_json::json!({ "addr_hashes": all_hashes, "limit": 10 }),
        Some(&cookie),
    )
    .unwrap();
    let entries: Vec<AddressHistoryEntry> = serde_json::from_value(val).unwrap();
    let sent_entry = entries
        .iter()
        .find(|e| e.txid == spend_txid)
        .expect("spend tx present in pruned node address_history");
    assert_eq!(
        sent_entry.direction, "sent",
        "pruned node must classify pre-prune input spend as 'sent' using BlockUndo, not 'received'"
    );
    assert_eq!(sent_entry.fee, prev.fee);
    assert_eq!(sent_entry.amount, -(25_000_000 + prev.fee as i64));

    // Reorg-safe reconciliation: record pending tx with change, then reconcile against an empty
    // UTXO set (simulating a reorg that orphaned the parent input without confirming our tx).
    alice.record_pending_tx_to(
        &spend_tx,
        ADDR_VERSION_SQISIGN_L1,
        bob_hash,
        prev.send_amount,
        prev.fee,
    );
    let empty_utxos: HashMap<OutPoint, Utxo> = HashMap::new();
    alice.reconcile_with_utxos(&empty_utxos);
    let hist = alice
        .tx_history
        .iter()
        .find(|e| e.txid_hex == spend_txid)
        .unwrap();
    assert!(
        !hist.confirmed,
        "reorg-orphaned tx must NOT be falsely marked confirmed = true"
    );
    assert_eq!(
        alice.tx_statuses.get(&spend_txid).map(String::as_str),
        Some("dropped_reorg")
    );

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn coin_selection_fit_max_batch_send_multisig_rate_bech32m_and_cli_chunking() {
    // 1. Bech32m network isolation & typo rejection.
    let hash = [0xabu8; 32];
    let main_b32 = format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &hash);
    let test_b32 = format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &hash);
    assert!(main_b32.starts_with("xsl1"));
    assert!(test_b32.starts_with("txsl1"));
    assert!(parse_address_for_network(&main_b32, Network::Mainnet).is_ok());
    assert!(parse_address_for_network(&test_b32, Network::Mainnet).is_err());

    // 2. Coin selection dust filtering & fit_max on 400 unique-address UTXOs (> MAX_TX_SIZE).
    let (mut w, _) = Wallet::create_new();
    let mut big_utxos: Vec<(OutPoint, Utxo)> = Vec::new();
    for i in 0..400u32 {
        let rec = w.derive_key_at(i * 2).unwrap();
        let h = rec.addr_hash().unwrap();
        if !w.keys.iter().any(|k| k.index == Some(i * 2)) {
            w.keys.push(rec);
        }
        big_utxos.push((
            OutPoint {
                height: (i + 1) as u64,
                tx_index: 0,
                out_index: 0,
            },
            Utxo {
                txid: [i as u8; 32],
                output: Output::new_v1(h, 100_000),
                is_coinbase: false,
            },
        ));
    }
    let recip = [0x44u8; 32];
    // Regular Send Max over 400 unique keys exceeds MAX_TX_SIZE (400 * ~265 B > 100,000 B).
    assert!(w
        .select_coins_for_fee_rate(&big_utxos, ADDR_VERSION_SQISIGN_L1, recip, None, 1, None)
        .is_err());
    // select_max_fitting_coins caps cleanly inside MAX_TX_SIZE and reports remaining UTXOs!
    let (picked, prev_fit, remaining) = w
        .select_max_fitting_coins(&big_utxos, ADDR_VERSION_SQISIGN_L1, recip, 1, None)
        .expect("select_max_fitting_coins succeeds on 400 unique-address UTXOs");
    assert!(prev_fit.exact_bytes <= MAX_TX_SIZE);
    assert!(picked.len() > 300 && picked.len() < 400);
    assert_eq!(picked.len() + remaining, 400);

    // Uneconomical dust UTXO (5,000 grains at 50 gr/B where 1 unique input costs ~13,250 grains)
    // is skipped automatically in favor of a larger UTXO.
    let dust_op = OutPoint {
        height: 1,
        tx_index: 0,
        out_index: 0,
    };
    let big_op = OutPoint {
        height: 2,
        tx_index: 0,
        out_index: 0,
    };
    let h0 = w.keys[0].addr_hash().unwrap();
    let h2 = w.keys[1].addr_hash().unwrap();
    let mixed = vec![
        (
            dust_op,
            Utxo {
                txid: [1u8; 32],
                output: Output::new_v1(h0, DUST_FLOOR),
                is_coinbase: false,
            },
        ),
        (
            big_op,
            Utxo {
                txid: [2u8; 32],
                output: Output::new_v1(h2, 10_000_000),
                is_coinbase: false,
            },
        ),
    ];
    let (sel, _) = w
        .select_coins_for_fee_rate(
            &mixed,
            ADDR_VERSION_SQISIGN_L1,
            recip,
            Some(5_000_000),
            50,
            None,
        )
        .unwrap();
    assert_eq!(sel.len(), 1);
    assert_eq!(sel[0].0, big_op);

    // 3. Multi-recipient batch send + Multisig exact byte-rate & Send Max on live devnet chain.
    let mut chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
    let mut pow = RandomXEngine::new();
    let (mut sender, _) = Wallet::create_new();
    let sender_hash = sender.keys[0].addr_hash().unwrap();
    let (ms1, _) = Wallet::create_new();
    let (ms2, _) = Wallet::create_new();
    let (ms3, _) = Wallet::create_new();
    let desc = MultisigDescriptor::from_hex(
        2,
        &[
            ms1.keys[0].pubkey_hex.clone(),
            ms2.keys[0].pubkey_hex.clone(),
            ms3.keys[0].pubkey_hex.clone(),
        ],
    )
    .unwrap();
    let vault_hash = desc.addr_hash().unwrap();
    let burn_hash = [0xeeu8; 32];

    chain.mine_one_block(sender_hash, &mut pow).unwrap();
    chain.mine_one_block(burn_hash, &mut pow).unwrap();
    chain.mine_one_block(burn_hash, &mut pow).unwrap();

    let s_utxos = chain.utxos_for_addresses(&[sender_hash]);
    let (batch_tx, batch_prev) = sender
        .build_and_sign_multi_recipient_tx(
            &s_utxos,
            None,
            &[
                (ADDR_VERSION_SQISIGN_L1, [0x11u8; 32], 10_000_000),
                (ADDR_VERSION_SQISIGN_L1, [0x22u8; 32], 20_000_000),
                (ADDR_VERSION_MULTISIG_SQISIGN_L1, vault_hash, 30_000_000),
            ],
            2,
            None,
            |_| false,
        )
        .expect("build 3-recipient batch tx");
    assert_eq!(batch_tx.outputs.len(), 4); // 3 recipients + 1 change
    assert_eq!(batch_prev.send_amount, 60_000_000);
    chain.add_to_mempool(batch_tx).unwrap();
    chain.mine_one_block(burn_hash, &mut pow).unwrap();

    // Spend the multisig vault UTXO via PartialTx::propose_with_fee_rate (Send Max at 2 gr/B).
    let vault_utxos = chain.utxos_for_addresses(&[vault_hash]);
    assert_eq!(vault_utxos.len(), 1);
    let (mut partial, ms_prev) = PartialTx::propose_with_fee_rate(
        desc,
        &vault_utxos,
        ADDR_VERSION_SQISIGN_L1,
        [0x77u8; 32],
        None, // Send Max
        2,
        None,
        false,
    )
    .expect("propose multisig Send Max at 2 gr/B");
    assert_eq!(ms_prev.output_count, 1);
    assert_eq!(partial.sign_with_wallet(&ms1).unwrap(), 1);
    assert_eq!(partial.sign_with_wallet(&ms2).unwrap(), 1);
    let ms_tx = partial.finalize().unwrap();
    assert_eq!(ms_tx.to_bytes().len(), ms_prev.exact_bytes);
    assert_eq!(ms_prev.fee, ms_prev.exact_bytes as u64 * 2);
    chain.add_to_mempool(ms_tx).unwrap();
    chain.mine_one_block(burn_hash, &mut pow).unwrap();
    assert!(chain.utxos_for_addresses(&[vault_hash]).is_empty());

    // 4. CLI >1,000-key chunking (`scruple balance`) + CLI `scruple bump-fee` + `wallet clear-pending`.
    let dir = temp_dir("cli_chunk_bump");
    let wallet_path = dir.join("big_wallet.json");
    let mut big_w = sender;
    // Grow wallet past MAX_ADDR_HASH_FILTER (1,000) to 1,005+ real HD-derived key records
    // (parallelized across available cores so SQIsign keygen stays fast).
    let indices: Vec<u32> = (1..=1_005u32).map(|i| i * 2 + 100).collect();
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .max(1);
    let chunk_size = indices.len().div_ceil(threads);
    let derived_extra: Vec<scruple::wallet::KeyRecord> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for chunk in indices.chunks(chunk_size) {
            let w_ref = &big_w;
            handles.push(scope.spawn(move || {
                chunk
                    .iter()
                    .map(|&idx| w_ref.derive_key_at(idx).expect("derive HD key"))
                    .collect::<Vec<_>>()
            }));
        }
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });
    big_w.keys.extend(derived_extra);
    assert!(big_w.keys.len() > 1_000);
    big_w.save(&wallet_path).unwrap();

    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), Vec::new());
    let (rpc_addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
    let rpc_str = rpc_addr.to_string();
    let bin = env!("CARGO_BIN_EXE_scruple");

    let out_bal = Command::new(bin)
        .args([
            "balance",
            "--rpc",
            &rpc_str,
            "--cookie",
            &cookie,
            "--wallet",
            wallet_path.to_str().unwrap(),
        ])
        .env_remove("SCRUPLE_PASSPHRASE")
        .output()
        .unwrap();
    assert!(
        out_bal.status.success(),
        "CLI balance with >1000 keys must succeed via chunking: {}",
        String::from_utf8_lossy(&out_bal.stderr)
    );

    // Send a tx via CLI using a Devnet Bech32m address, then bump its fee via CLI `bump-fee`!
    let dev_b32 = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0x66u8; 32]);
    let out_send = Command::new(bin)
        .args([
            "send",
            "--rpc",
            &rpc_str,
            "--cookie",
            &cookie,
            "--wallet",
            wallet_path.to_str().unwrap(),
            "--to",
            &dev_b32,
            "--amount",
            "0.1",
            "--fee-rate",
            &MIN_RELAY_FEE_PER_BYTE.to_string(),
            "--fast-fluff",
        ])
        .env_remove("SCRUPLE_PASSPHRASE")
        .output()
        .unwrap();
    assert!(
        out_send.status.success(),
        "CLI send with Bech32m & >1000 keys failed: {}",
        String::from_utf8_lossy(&out_send.stderr)
    );
    let w_after_send = Wallet::load(&wallet_path, None).unwrap();
    let sent_txid = w_after_send.tx_history.last().unwrap().txid_hex.clone();

    let out_bump = Command::new(bin)
        .args([
            "bump-fee",
            "--rpc",
            &rpc_str,
            "--cookie",
            &cookie,
            "--wallet",
            wallet_path.to_str().unwrap(),
            "--txid",
            &sent_txid,
            "--fee-rate",
            "5",
        ])
        .env_remove("SCRUPLE_PASSPHRASE")
        .output()
        .unwrap();
    assert!(
        out_bump.status.success(),
        "CLI bump-fee failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out_bump.stdout),
        String::from_utf8_lossy(&out_bump.stderr)
    );

    // Verify `wallet clear-pending` clears pending_spent cleanly.
    let out_clear = Command::new(bin)
        .args([
            "wallet",
            "clear-pending",
            "--wallet",
            wallet_path.to_str().unwrap(),
        ])
        .env_remove("SCRUPLE_PASSPHRASE")
        .output()
        .unwrap();
    assert!(out_clear.status.success());
    let w_cleared = Wallet::load(&wallet_path, None).unwrap();
    assert!(w_cleared.pending_spent.is_empty());

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

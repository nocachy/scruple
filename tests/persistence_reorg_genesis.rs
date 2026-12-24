use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use scruple::chain::{genesis_block, genesis_commitment, ChainError, ChainState};
use scruple::params::{Network, NetworkParams, MIN_RELAY_FEE_PER_BYTE};
use scruple::pow::{genesis_randomx_seed, RandomXEngine};
use scruple::storage::StorageError;
use scruple::wallet::Wallet;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("scruple_it_{tag}_{}_{}", std::process::id(), nanos));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn disk_persistence_pruning_restart_and_deep_undo_reorg() {
    let dir_a = temp_dir("persist_reorg_a");
    let dir_b = temp_dir("persist_reorg_b");
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let (bob, _) = Wallet::create_new();
    let bob_hash = bob.keys[0].addr_hash().unwrap();
    let miner_b = [0xb2u8; 32];

    // 1. Mine 3 shared base blocks on Node A (persisted to redb) and copy to Node B.
    let shared_blocks: Vec<_> = {
        let mut chain_a = ChainState::open(params, &dir_a, &mut pow).unwrap();
        let mut chain_b = ChainState::open(params, &dir_b, &mut pow).unwrap();
        let mut blks = Vec::new();
        for h in 1..=3 {
            let (blk, got_h, _) = chain_a.mine_one_block(alice_hash, &mut pow).unwrap();
            assert_eq!(got_h, h);
            chain_b.add_block(blk.clone(), &mut pow).unwrap();
            blks.push(blk);
        }
        blks
    };
    assert_eq!(shared_blocks.len(), 3);

    // 2. Restart Node A from disk (no genesis replay), spend block 1's coinbase to Bob,
    //    mine blocks 4 & 5 on branch A, then drop & restart Node A again to verify redb persistence.
    let (spent_op, alice_txid, a4, a5) = {
        let mut chain_a = ChainState::open(params, &dir_a, &mut pow).unwrap();
        assert_eq!(chain_a.height(), 3);
        let mut alice_utxos = chain_a.utxos_for_addresses(&[alice_hash]);
        alice_utxos.sort_by_key(|(op, _)| *op);
        assert_eq!(alice_utxos.len(), 3);

        let spent_op = alice_utxos[0].0;
        let tx = alice
            .build_and_sign_tx(&[alice_utxos[0].clone()], bob_hash, 40_000_000, 100_000)
            .unwrap();
        let txid = tx.txid();
        chain_a.add_to_mempool(tx).unwrap();

        let (a4, h4, _) = chain_a.mine_one_block(alice_hash, &mut pow).unwrap();
        assert_eq!(h4, 4);
        let (a5, h5, _) = chain_a.mine_one_block(alice_hash, &mut pow).unwrap();
        assert_eq!(h5, 5);

        assert!(chain_a.get_utxo(&spent_op).is_none());
        assert_eq!(chain_a.utxos_for_addresses(&[bob_hash]).len(), 1);
        (spent_op, txid, a4, a5)
    };

    // Restart Node A again and confirm persisted state matches pre-shutdown state.
    {
        let chain_a = ChainState::open(params, &dir_a, &mut pow).unwrap();
        assert_eq!(chain_a.height(), 5);
        assert_eq!(chain_a.tip_hash(), a5.header.block_hash());
        assert!(chain_a.get_utxo(&spent_op).is_none());
        assert_eq!(chain_a.utxos_for_addresses(&[bob_hash]).len(), 1);
        assert_eq!(chain_a.get_block_by_height(4).unwrap().header, a4.header);
    }

    // 3. Node B mines a competing 3-block fork (heights 4, 5, 6) without Alice's tx.
    let (b4, b5, b6) = {
        let mut chain_b = ChainState::open(params, &dir_b, &mut pow).unwrap();
        assert_eq!(chain_b.height(), 3);
        let (b4, _, _) = chain_b.mine_one_block(miner_b, &mut pow).unwrap();
        let (b5, _, _) = chain_b.mine_one_block(miner_b, &mut pow).unwrap();
        let (b6, _, _) = chain_b.mine_one_block(miner_b, &mut pow).unwrap();
        (b4, b5, b6)
    };

    // 4. Restart Node A and feed fork B -> triggers 2-block-deep reorg via persisted undo logs!
    {
        let mut chain_a = ChainState::open(params, &dir_a, &mut pow).unwrap();
        let (_, tip4) = chain_a.add_block(b4.clone(), &mut pow).unwrap();
        assert!(!tip4);
        let (_, tip5) = chain_a.add_block(b5.clone(), &mut pow).unwrap();
        let _ = tip5; // equal work/height side-branch may or may not take tip depending on LWMA
        let (h6, tip6) = chain_a.add_block(b6.clone(), &mut pow).unwrap();
        assert_eq!(h6, 6);
        assert!(tip6);
        assert_eq!(chain_a.tip_hash(), b6.header.block_hash());

        // Deep reorg invariants:
        // - Block 1's coinbase UTXO spent in A4 is restored!
        assert!(chain_a.get_utxo(&spent_op).is_some());
        // - Bob's output from A4 is gone from both UTXO table and addr_utxos secondary index!
        assert_eq!(chain_a.utxos_for_addresses(&[bob_hash]).len(), 0);
        // - Miner B now holds 3 coinbase UTXOs (heights 4, 5, 6).
        assert_eq!(chain_a.utxos_for_addresses(&[miner_b]).len(), 3);
        // - Alice's disconnected valid transaction was automatically re-queued in mempool!
        assert!(chain_a.mempool_contains(&alice_txid));
    }

    // 5. Restart Node A from disk AFTER reorg to confirm redb committed everything atomically.
    {
        let chain_a = ChainState::open(params, &dir_a, &mut pow).unwrap();
        assert_eq!(chain_a.height(), 6);
        assert_eq!(chain_a.tip_hash(), b6.header.block_hash());
        assert!(chain_a.get_utxo(&spent_op).is_some());
        assert_eq!(chain_a.utxos_for_addresses(&[bob_hash]).len(), 0);
        assert_eq!(chain_a.utxos_for_addresses(&[miner_b]).len(), 3);
        // Reorged height index points to B4/B5/B6, not A4/A5.
        assert_eq!(chain_a.hash_at_height(4), Some(b4.header.block_hash()));
        assert_eq!(chain_a.hash_at_height(5), Some(b5.header.block_hash()));
        assert_eq!(chain_a.hash_at_height(6), Some(b6.header.block_hash()));
    }

    // 6. Reopen Node A with block pruning (`keep = 2`), verify old blocks pruned while headers
    //    & UTXOs survive, and attempting to extend a fork below the pruning horizon returns PrunedReorg!
    {
        let mut chain_a =
            ChainState::open_with_unsafe_small_prune(params, &dir_a, 2, &mut pow).unwrap();
        // Tip=6, keep=2 -> heights 5, 6 kept; heights 1..=4 pruned -> pruned_below = 5.
        assert_eq!(chain_a.pruned_below_height(), 5);
        assert!(chain_a.get_block_by_height(0).is_some()); // genesis always retained
        assert!(chain_a.get_block_by_height(1).is_none());
        assert!(chain_a.get_block_by_height(4).is_none());
        assert!(chain_a.get_block_by_height(5).is_some());
        assert!(chain_a.get_block_by_height(6).is_some());

        // All headers 0..=6 remain intact despite pruning!
        for h in 0..=6 {
            assert!(chain_a.get_header_by_height(h).is_some());
        }
        // All 6 active coinbase UTXOs (3 Alice + 3 Miner B) remain intact despite pruning!
        assert_eq!(chain_a.utxo_count(), 6);
        assert_eq!(chain_a.utxos_for_addresses(&[alice_hash]).len(), 3);
        assert_eq!(chain_a.utxos_for_addresses(&[miner_b]).len(), 3);

        // Craft a valid block extending A5 (whose fork height is 3, below pruned_below=5).
        let mut fork_helper = ChainState::new_in_memory(params);
        for blk in &shared_blocks {
            fork_helper.add_block(blk.clone(), &mut pow).unwrap();
        }
        fork_helper.add_block(a4.clone(), &mut pow).unwrap();
        fork_helper.add_block(a5.clone(), &mut pow).unwrap();
        let (a6, _, _) = fork_helper.mine_one_block(alice_hash, &mut pow).unwrap();

        assert!(matches!(
            chain_a.add_block(a6, &mut pow),
            Err(ChainError::PrunedReorg {
                fork_height: 3,
                pruned_below: 5
            })
        ));
    }

    // 7. Reopening persisted DB with wrong network genesis MUST fail cleanly with GenesisMismatch.
    let wrong_network = NetworkParams::for_network(Network::Testnet);
    assert!(matches!(
        ChainState::open(wrong_network, &dir_a, &mut pow),
        Err(ChainError::Storage(StorageError::GenesisMismatch { .. }))
    ));

    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

#[test]
fn distinct_network_genesis_and_cross_network_block_rejection() {
    let params_main = NetworkParams::for_network(Network::Mainnet);
    let params_test = NetworkParams::for_network(Network::Testnet);
    let params_dev = NetworkParams::for_network(Network::Devnet);

    // Each network produces distinct genesis commitments, block hashes, merkle roots, and
    // RandomX epoch-0 seeds.
    for (a, b) in [
        (&params_main, &params_test),
        (&params_test, &params_dev),
        (&params_main, &params_dev),
    ] {
        assert_ne!(genesis_commitment(a), genesis_commitment(b));
        assert_ne!(
            genesis_block(a).header.block_hash(),
            genesis_block(b).header.block_hash()
        );
        assert_ne!(
            genesis_block(a).header.merkle_root,
            genesis_block(b).header.merkle_root
        );
        assert_ne!(genesis_randomx_seed(a), genesis_randomx_seed(b));
    }

    // Block 1 mined on Devnet must be rejected by a Testnet node.
    let mut pow = RandomXEngine::new();
    let mut chain_dev = ChainState::new_in_memory(params_dev);
    let (block1_dev, h1, _) = chain_dev.mine_one_block([0x33; 32], &mut pow).unwrap();
    assert_eq!(h1, 1);

    let mut chain_test = ChainState::new_in_memory(params_test);
    assert!(matches!(
        chain_test.add_block(block1_dev.clone(), &mut pow),
        Err(ChainError::UnknownParent)
    ));

    // Even if an attacker mutates prev_hash & target_bits to match Testnet without re-mining
    // under Testnet's RandomX epoch-0 seed, PoW fails cleanly (InvalidPow)!
    let mut forged = block1_dev;
    forged.header.prev_hash = genesis_block(&params_test).header.block_hash();
    forged.header.target_bits = params_test.initial_target_bits;
    if pow
        .verify_header(genesis_randomx_seed(&params_test), &forged.header)
        .unwrap()
    {
        forged.header.nonce = forged.header.nonce.wrapping_add(1);
    }
    assert!(matches!(
        chain_test.add_block(forged, &mut pow),
        Err(ChainError::InvalidPow)
    ));
}

#[test]
fn mempool_anti_dos_fee_floor_and_lowest_feerate_eviction() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob_hash = [0x91; 32];

    // Mine 6 blocks so heights 1..=4 are all mature (devnet maturity = 2, next_height = 7).
    for _ in 0..6 {
        chain.mine_one_block(alice_hash, &mut pow).unwrap();
    }
    let mut utxos = chain.utxos_for_addresses(&[alice_hash]);
    utxos.sort_by_key(|(op, _)| *op);
    assert!(utxos.len() >= 4);

    // 1. Exact fee boundary test: fee < size * MIN_RELAY_FEE_PER_BYTE is rejected;
    //    fee == size * MIN_RELAY_FEE_PER_BYTE is accepted!
    let probe = alice
        .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 50_000_000, 1_000)
        .unwrap();
    let probe_size = probe.to_bytes().len() as u64;
    let min_fee = probe_size * MIN_RELAY_FEE_PER_BYTE;

    let just_under = alice
        .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 50_000_000, min_fee - 1)
        .unwrap();
    assert!(matches!(
        chain.add_to_mempool(just_under),
        Err(ChainError::FeeTooLow { .. })
    ));

    // Exact minimum fee (or +10 if varint length nudged by 1 byte) must pass.
    let mut ok_fee = min_fee;
    let tx_low = loop {
        let candidate = alice
            .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 50_000_000, ok_fee)
            .unwrap();
        let req = (candidate.to_bytes().len() as u64) * MIN_RELAY_FEE_PER_BYTE;
        if ok_fee >= req {
            break candidate;
        }
        ok_fee = req;
    };
    let tx_low_size = tx_low.to_bytes().len();
    let (tx_low_id, _) = chain.add_to_mempool(tx_low).unwrap();

    // Add a medium fee-rate tx spending utxos[1].
    let tx_med = alice
        .build_and_sign_tx(&[utxos[1].clone()], bob_hash, 50_000_000, 20_000)
        .unwrap();
    let tx_med_size = tx_med.to_bytes().len();
    let (tx_med_id, _) = chain.add_to_mempool(tx_med).unwrap();
    assert_eq!(chain.mempool_len(), 2);
    assert_eq!(chain.mempool_bytes(), tx_low_size + tx_med_size);

    // Cap mempool so at most 2 txs fit.
    chain.set_max_mempool_bytes(tx_low_size + tx_med_size + 10);

    // 2. Incoming tx with LOWER fee-rate than both must be rejected with MempoolFull (no eviction).
    let tx_tiny = alice
        .build_and_sign_tx(&[utxos[2].clone()], bob_hash, 50_000_000, ok_fee)
        .unwrap();
    assert!(matches!(
        chain.add_to_mempool(tx_tiny),
        Err(ChainError::MempoolFull)
    ));
    assert!(chain.mempool_contains(&tx_low_id));
    assert!(chain.mempool_contains(&tx_med_id));

    // 3. Incoming tx with HIGH fee-rate evicts ONLY the lowest fee-rate tx (`tx_low`), keeping `tx_med`!
    let tx_high = alice
        .build_and_sign_tx(&[utxos[2].clone()], bob_hash, 50_000_000, 200_000)
        .unwrap();
    let (tx_high_id, _) = chain.add_to_mempool(tx_high).unwrap();
    assert!(!chain.mempool_contains(&tx_low_id));
    assert!(chain.mempool_contains(&tx_med_id));
    assert!(chain.mempool_contains(&tx_high_id));
    assert_eq!(chain.mempool_len(), 2);

    // 4. Verify evicted tx's UTXO (`utxos[0]`) was released from `mempool_spent` and can now be
    //    spent by a higher-fee replacement tx, evicting `tx_med`!
    let tx_replace = alice
        .build_and_sign_tx(&[utxos[0].clone()], bob_hash, 50_000_000, 500_000)
        .unwrap();
    let (tx_replace_id, _) = chain.add_to_mempool(tx_replace).unwrap();
    assert!(!chain.mempool_contains(&tx_med_id));
    assert!(chain.mempool_contains(&tx_high_id));
    assert!(chain.mempool_contains(&tx_replace_id));

    // 5. Block template must pack transactions in descending fee-per-byte order (tx_replace before tx_high).
    let (template, _, _) = chain.build_block_template(alice_hash);
    assert_eq!(template.transactions.len(), 3); // coinbase + 2 txs
    assert_eq!(template.transactions[1].txid(), tx_replace_id);
    assert_eq!(template.transactions[2].txid(), tx_high_id);
}

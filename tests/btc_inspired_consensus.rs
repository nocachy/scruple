//! Bitcoin Core-inspired consensus, chain, PoW, serialization, crypto & storage integration tests.
//!
//! Draws inspiration from Bitcoin Core's validation & consensus test suites:
//! - `test/functional/feature_block.py` (CVE-2012-2459 Merkle malleability, CVE-2018-17144 duplicate
//!   inputs, coinbase maturity, subsidy/fee bounds, MTP-11 & future timestamp drift, reorgs)
//! - `test/functional/p2p_invalid_block.py` & `p2p_invalid_tx.py` (bad version/PoW/target_bits,
//!   malformed coinbase/txs, canonical wire encoding)
//! - `test/functional/feature_reindex.py` (disk persistence, txindex backfill, pruned DB guards,
//!   corrupt DB & legacy migration handling)
//! - `src/test/merkle_tests.cpp` (reference Merkle root verification, subtree duplication, domain separation)
//! - `src/test/pow_tests.cpp` (U256 math, compact target bits boundaries, LWMA retarget math, RandomX epochs)
//! - `src/test/amount_tests.cpp` & `src/test/txvalidation_tests.cpp` (overflow math, exact boundaries)

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use scruple::chain::{genesis_block, now_unix_secs, ChainConfig, ChainError, ChainState};
use scruple::codec::{CodecError, Decoder, Encoder};
use scruple::crypto::{
    address_hash_from_pubkey, blake3_domain, format_address_bech32m, merkle_root,
    multisig_address_hash, parse_address, sign_message, verify_signature, Hash32, PK_LEN, SIG_LEN,
};
use scruple::params::{
    Network, NetworkParams, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1,
    BLOCK_REWARD, BLOCK_VERSION, CONSENSUS_MIN_OUTPUT, DUST_FLOOR, LWMA_WINDOW, MAX_BLOCK_SIZE,
    MAX_FUTURE_BLOCK_TIME, MAX_TX_IO, MAX_TX_SIZE, MIN_RELAY_FEE_PER_BYTE,
};
use scruple::pow::{
    bits_to_target, genesis_randomx_seed, hash_meets_target, next_target_bits, randomx_seed_height,
    target_to_bits, work_from_bits, RandomXEngine, U256,
};
use scruple::storage::StorageError;
use scruple::types::{
    rbf_shrink_sighash, Block, BlockHeader, DoubleSpendProof, OutPoint, Output, RbfShrinkProof,
    Transaction, TxAuth, TxBump, Utxo, MAX_RBF_SHRINK_PROOFS,
};
use scruple::wallet::{MultisigDescriptor, PartialTx, Wallet};

// ---------------------------------------------------------------------------
// Shared deterministic test helpers
// ---------------------------------------------------------------------------

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "scruple_btc_consensus_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn sorted_utxos(chain: &ChainState, addr: Hash32) -> Vec<(OutPoint, Utxo)> {
    let mut u = chain.utxos_for_addresses(&[addr]);
    u.sort_by_key(|(op, _)| *op);
    u
}

/// Seal a candidate block on top of `chain`'s current active tip with custom transactions and
/// optional timestamp override, solving a valid RandomX nonce.
fn seal_custom_block(
    chain: &ChainState,
    pow: &mut RandomXEngine,
    txs: Vec<Transaction>,
    timestamp_override: Option<u64>,
) -> Block {
    let (tmpl, seed, _h) = chain.build_block_template([0x11; 32]);
    let mut header = tmpl.header;
    if let Some(ts) = timestamp_override {
        header.timestamp = ts;
    }
    header.merkle_root = Block::compute_merkle_root(&txs);
    while !pow.verify_header(seed, &header).unwrap() {
        header.nonce = header.nonce.wrapping_add(1);
    }
    Block {
        header,
        transactions: txs,
    }
}

/// Build and sign a canonical single-sig transaction with exact caller-specified inputs and outputs
/// (allows constructing consensus-valid sub-dust / 0-fee txs that `Wallet::build_and_sign_tx`
/// intentionally rejects as policy).
fn build_exact_v1_tx(
    inputs: Vec<(OutPoint, Utxo)>,
    mut outputs: Vec<Output>,
    signers: &[(&[u8; PK_LEN], &[u8])],
) -> Transaction {
    let mut paired = inputs;
    paired.sort_by_key(|(op, _)| *op);
    outputs.sort();

    let ops: Vec<OutPoint> = paired.iter().map(|(op, _)| *op).collect();
    let spent: Vec<Utxo> = paired.iter().map(|(_, u)| u.clone()).collect();

    let mut tx = Transaction {
        coinbase_height: None,
        inputs: ops,
        outputs,
        auth: Vec::new(),
    };
    let sh = tx.sighash(&spent);

    let mut auth_entries: Vec<((u8, Hash32), TxAuth)> = signers
        .iter()
        .map(|(pk, sk)| {
            let h = address_hash_from_pubkey(pk);
            let sig = sign_message(sk, &sh).expect("sign");
            ((ADDR_VERSION_SQISIGN_L1, h), TxAuth::single_sig(**pk, sig))
        })
        .collect();
    auth_entries.sort_by_key(|(k, _)| *k);
    auth_entries.dedup_by_key(|(k, _)| *k);
    tx.auth = auth_entries.into_iter().map(|(_, a)| a).collect();
    tx
}

/// Independent textbook reference implementation of Scruple's binary Merkle tree (SPEC §4.3).
fn reference_merkle_root(leaves: &[Hash32]) -> Hash32 {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut nodes: Vec<Hash32> = leaves
        .iter()
        .map(|l| blake3_domain(b"scruple-merkle-leaf", l))
        .collect();
    while nodes.len() > 1 {
        if nodes.len() % 2 == 1 {
            let last = *nodes.last().unwrap();
            nodes.push(last);
        }
        let mut next = Vec::with_capacity(nodes.len() / 2);
        for i in (0..nodes.len()).step_by(2) {
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&nodes[i]);
            buf[32..].copy_from_slice(&nodes[i + 1]);
            next.push(blake3_domain(b"scruple-merkle-node", &buf));
        }
        nodes = next;
    }
    nodes[0]
}

fn make_hdr(ts: u64, bits: u32) -> BlockHeader {
    BlockHeader {
        version: BLOCK_VERSION,
        prev_hash: [0u8; 32],
        merkle_root: [0u8; 32],
        timestamp: ts,
        target_bits: bits,
        nonce: 0,
    }
}

// ===========================================================================
// 1. MERKLE TREE & CVE-2012-2459 (Bitcoin Core `merkle_tests.cpp` & `feature_block.py`)
// ===========================================================================

#[test]
fn merkle_root_matches_reference_across_sizes_and_domain_separates_leaves_from_nodes() {
    // Sizes 0..=17 cover empty, singleton, powers of two, and multi-level odd promotions.
    for count in 0..=17usize {
        let leaves: Vec<Hash32> = (0..count)
            .map(|i| blake3_domain(b"test-leaf", &(i as u64).to_le_bytes()))
            .collect();
        assert_eq!(
            merkle_root(&leaves),
            reference_merkle_root(&leaves),
            "merkle_root mismatch for count={count}"
        );
    }

    // Domain separation prevents leaf-vs-internal-node second-preimage confusion:
    // Treating the internal node `H(node || L(a) || L(b))` as a single leaf MUST NOT match `merkle_root([a, b])`.
    let a = [0x11u8; 32];
    let b = [0x22u8; 32];
    let two_root = merkle_root(&[a, b]);
    let mut raw_cat = [0u8; 64];
    raw_cat[..32].copy_from_slice(&blake3_domain(b"scruple-merkle-leaf", &a));
    raw_cat[32..].copy_from_slice(&blake3_domain(b"scruple-merkle-leaf", &b));
    let internal_node = blake3_domain(b"scruple-merkle-node", &raw_cat);
    assert_eq!(two_root, internal_node);
    assert_ne!(
        merkle_root(&[internal_node]),
        two_root,
        "singleton tree of an internal hash must be domain-separated from the 2-leaf tree"
    );

    // Dual-root commitment: mutating auth changes wtxid (not txid), which MUST change block merkle_root.
    let cb = Transaction::new_coinbase(1, [0xaa; 32], BLOCK_REWARD);
    let mut spend_a = Transaction {
        coinbase_height: None,
        inputs: vec![OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        }],
        outputs: vec![Output::new_v1([0xbb; 32], 50_000_000)],
        auth: vec![TxAuth::single_sig([0x11; PK_LEN], [0x22; SIG_LEN])],
    };
    let root_a = Block::compute_merkle_root(&[cb.clone(), spend_a.clone()]);
    if let TxAuth::SingleSig { sig, .. } = &mut spend_a.auth[0] {
        sig[0] ^= 0x01;
    }
    let root_b = Block::compute_merkle_root(&[cb, spend_a]);
    assert_ne!(
        root_a, root_b,
        "dual merkle root must commit to wtxid so witness mutation alters header commitment"
    );
}

/// Bitcoin Core `feature_block.py` b56/b57 + deep CVE-2012-2459 subtree duplication:
/// A genuine 6-tx block `[cb, t1, t2, t3, t4, t5]` collides with an 8-tx block
/// `[cb, t1, t2, t3, t4, t5, t4, t5]` at tree level 1 (NO adjacent equal leaves at level 0!).
/// Likewise a 5-tx block collides with 6-, 7-, and 8-tx mutations.
/// All malleable mutations MUST be rejected WITHOUT poisoning the honest header hash, whereas
/// non-malleable duplicate-txid blocks (`[cb, cb]`, `[cb, t1, t1]`) MUST permanently invalidate the header.
#[test]
fn cve_2012_2459_subtree_duplication_and_non_malleable_duplicate_invalidation() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();
    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob = [0x42u8; 32];

    let mut base = ChainState::new_in_memory(params);
    let mut base_blocks = Vec::new();
    // Mine 7 blocks so heights 1..=5 are all mature at height 8 (devnet maturity = 2).
    for _ in 0..7 {
        let (b, _, _) = base.mine_one_block(alice_hash, &mut pow).unwrap();
        base_blocks.push(b);
    }
    let u = sorted_utxos(&base, alice_hash);
    assert!(u.len() >= 5);

    let mut txs = Vec::new();
    for utxo in u.iter().take(5) {
        txs.push(
            alice
                .build_and_sign_tx(std::slice::from_ref(utxo), bob, 10_000_000, 10_000)
                .unwrap(),
        );
    }
    let h = base.height() + 1;
    let cb6 = Transaction::new_coinbase(h, alice_hash, BLOCK_REWARD + 50_000);
    let genuine6_txs = vec![
        cb6.clone(),
        txs[0].clone(),
        txs[1].clone(),
        txs[2].clone(),
        txs[3].clone(),
        txs[4].clone(),
    ];
    let genuine6 = seal_custom_block(&base, &mut pow, genuine6_txs.clone(), None);

    // 6 -> 8 subtree duplication: [cb, t0, t1, t2, t3, t4, t3, t4] has NO adjacent duplicate leaves!
    let mut mutated8 = genuine6.clone();
    mutated8.transactions.push(txs[3].clone());
    mutated8.transactions.push(txs[4].clone());
    assert_eq!(mutated8.transactions.len(), 8);
    assert_eq!(
        Block::compute_merkle_root(&mutated8.transactions),
        genuine6.header.merkle_root,
        "precondition: 6->8 level-1 subtree duplication must collide on merkle_root"
    );
    assert_eq!(mutated8.header.block_hash(), genuine6.header.block_hash());

    // Headers-first node: accept header, reject 8-tx subtree mutation WITHOUT poisoning header,
    // then accept the genuine 6-tx block cleanly.
    let mut node6 = ChainState::new_in_memory(params);
    for b in &base_blocks {
        node6.add_block(b.clone(), &mut pow).unwrap();
    }
    node6.add_header(genuine6.header.clone(), &mut pow).unwrap();
    assert!(matches!(
        node6.add_block(mutated8, &mut pow),
        Err(ChainError::InvalidTx(_))
    ));
    assert!(
        !node6.is_header_invalid(&genuine6.header.block_hash()),
        "subtree CVE-2012-2459 mutation must NOT poison genuine 6-tx header"
    );
    let (got_h, became_tip) = node6.add_block(genuine6, &mut pow).unwrap();
    assert_eq!((got_h, became_tip), (8, true));
    assert_eq!(node6.utxos_for_addresses(&[bob]).len(), 5);

    // 5-tx genuine block -> 6-, 7-, and 8-tx mutations all collide and must not poison header.
    let cb5 = Transaction::new_coinbase(h, alice_hash, BLOCK_REWARD + 40_000);
    let genuine5 = seal_custom_block(
        &base,
        &mut pow,
        vec![
            cb5,
            txs[0].clone(),
            txs[1].clone(),
            txs[2].clone(),
            txs[3].clone(),
        ],
        None,
    );
    let mut node5 = ChainState::new_in_memory(params);
    for b in &base_blocks {
        node5.add_block(b.clone(), &mut pow).unwrap();
    }
    for extra in 1..=3usize {
        let mut m = genuine5.clone();
        for _ in 0..extra {
            m.transactions.push(txs[3].clone());
        }
        assert_eq!(
            Block::compute_merkle_root(&m.transactions),
            genuine5.header.merkle_root
        );
        assert!(matches!(
            node5.add_block(m, &mut pow),
            Err(ChainError::InvalidTx(_))
        ));
        assert!(!node5.is_header_invalid(&genuine5.header.block_hash()));
    }
    assert_eq!(node5.add_block(genuine5, &mut pow).unwrap(), (8, true));

    // Non-malleable duplicate-txid blocks: `[cb, cb]` (len 2) and `[cb, t0, t0]` (len 3) CANNOT
    // collide with any shorter valid tx list -> MUST reject AND permanently invalidate the header!
    let mut node_bad = ChainState::new_in_memory(params);
    for b in &base_blocks {
        node_bad.add_block(b.clone(), &mut pow).unwrap();
    }
    let cb_dup = Transaction::new_coinbase(h, alice_hash, BLOCK_REWARD);
    let bad_2cb = seal_custom_block(&base, &mut pow, vec![cb_dup.clone(), cb_dup.clone()], None);
    let bad_2cb_hash = bad_2cb.header.block_hash();
    assert!(matches!(
        node_bad.add_block(bad_2cb.clone(), &mut pow),
        Err(ChainError::InvalidTx(_))
    ));
    assert!(
        node_bad.is_header_invalid(&bad_2cb_hash),
        "[cb, cb] is non-malleable and must permanently invalidate its header"
    );
    assert!(matches!(
        node_bad.add_block(bad_2cb, &mut pow),
        Err(ChainError::InvalidBlock(_))
    ));

    let bad_3_non_malleable = seal_custom_block(
        &base,
        &mut pow,
        vec![cb_dup, txs[0].clone(), txs[0].clone()],
        None,
    );
    let bad_3_hash = bad_3_non_malleable.header.block_hash();
    assert!(matches!(
        node_bad.add_block(bad_3_non_malleable, &mut pow),
        Err(ChainError::InvalidTx(_))
    ));
    assert!(
        node_bad.is_header_invalid(&bad_3_hash),
        "[cb, t0, t0] cannot collide with [cb, t0] and must permanently invalidate its header"
    );
}

// ===========================================================================
// 2. CVE-2018-17144, CANONICAL TX RULES, BOUNDS & PARALLEL SIG VERIFICATION
//    (Bitcoin Core `feature_block.py`, `p2p_invalid_tx.py`, `txvalidation_tests.cpp`)
// ===========================================================================

/// CVE-2018-17144: duplicate inputs in the same transaction (both via `validate_tx` and inside a
/// mined block), unsorted inputs, and genesis coinbase unspendability (`OutPoint(0, 0, 0)`).
#[test]
fn cve_2018_17144_duplicate_inputs_unsorted_inputs_and_genesis_unspendability() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(params);

    let (alice, _) = Wallet::create_new();
    let alice_pk = alice.keys[0].pubkey_bytes().unwrap();
    let alice_sk = alice.keys[0].secret_key_bytes().unwrap();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob = [0x55u8; 32];

    for _ in 0..4 {
        chain.mine_one_block(alice_hash, &mut pow).unwrap();
    }
    let u = sorted_utxos(&chain, alice_hash);
    let utxo_map = chain.utxos();
    let spend_h = chain.height() + 1;

    // 1. CVE-2018-17144: single tx listing the exact same OutPoint twice, trying to mint 1.9 XSL
    //    out of a single 1.0 XSL UTXO, signed validly over the duplicated spent_utxos!
    let mut dup_in_tx = Transaction {
        coinbase_height: None,
        inputs: vec![u[0].0, u[0].0],
        outputs: vec![Output::new_v1(bob, 190_000_000)],
        auth: Vec::new(),
    };
    let sh = dup_in_tx.sighash(&[u[0].1.clone(), u[0].1.clone()]);
    dup_in_tx.auth = vec![TxAuth::single_sig(
        alice_pk,
        sign_message(&alice_sk, &sh).unwrap(),
    )];
    assert!(matches!(
        ChainState::validate_tx(&params, &dup_in_tx, &utxo_map, spend_h),
        Err(ChainError::InvalidTx(_))
    ));
    assert!(matches!(
        chain.add_to_mempool(dup_in_tx.clone()),
        Err(ChainError::InvalidTx(_))
    ));
    // Also reject when mined directly into a valid-PoW block!
    let cb = Transaction::new_coinbase(spend_h, alice_hash, BLOCK_REWARD);
    let blk_dup_in = seal_custom_block(&chain, &mut pow, vec![cb.clone(), dup_in_tx], None);
    let blk_dup_hash = blk_dup_in.header.block_hash();
    assert!(matches!(
        chain.add_block(blk_dup_in, &mut pow),
        Err(ChainError::InvalidTx(_))
    ));
    assert!(chain.is_header_invalid(&blk_dup_hash));

    // 2. Unsorted (descending) distinct inputs rejected even with valid signature.
    let mut unsorted_in_tx = Transaction {
        coinbase_height: None,
        inputs: vec![u[1].0, u[0].0],
        outputs: vec![Output::new_v1(bob, 150_000_000)],
        auth: Vec::new(),
    };
    let sh2 = unsorted_in_tx.sighash(&[u[1].1.clone(), u[0].1.clone()]);
    unsorted_in_tx.auth = vec![TxAuth::single_sig(
        alice_pk,
        sign_message(&alice_sk, &sh2).unwrap(),
    )];
    assert!(matches!(
        ChainState::validate_tx(&params, &unsorted_in_tx, &utxo_map, spend_h),
        Err(ChainError::InvalidTx(_))
    ));

    // 3. Genesis coinbase OutPoint(0, 0, 0) is an unspendable burn (never enters active UTXO set).
    let gen = genesis_block(&params);
    let gen_op = OutPoint {
        height: 0,
        tx_index: 0,
        out_index: 0,
    };
    assert!(chain.get_utxo(&gen_op).is_none());
    let gen_utxo = Utxo {
        txid: gen.transactions[0].txid(),
        output: gen.transactions[0].outputs[0].clone(),
        is_coinbase: true,
    };
    let gen_spend = build_exact_v1_tx(
        vec![(gen_op, gen_utxo)],
        vec![Output::new_v1(bob, 50_000_000)],
        &[(&alice_pk, &alice_sk)],
    );
    assert!(matches!(
        ChainState::validate_tx(&params, &gen_spend, &utxo_map, spend_h),
        Err(ChainError::InvalidTx(_))
    ));
    let blk_gen_spend = seal_custom_block(&chain, &mut pow, vec![cb, gen_spend], None);
    assert!(matches!(
        chain.add_block(blk_gen_spend, &mut pow),
        Err(ChainError::InvalidTx(_))
    ));
}

/// Consensus vs policy separation, canonical duplicate outputs, auth deduplication & ordering,
/// and parallel multi-tx signature verification (`sig_jobs.len() >= 4`).
#[test]
fn consensus_subdust_zero_fee_duplicate_outputs_auth_dedup_and_parallel_sig_verify() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(params);

    let (alice, _) = Wallet::create_new();
    let alice_pk = alice.keys[0].pubkey_bytes().unwrap();
    let alice_sk = alice.keys[0].secret_key_bytes().unwrap();
    let alice_hash = alice.keys[0].addr_hash().unwrap();

    let (bob, _) = Wallet::create_new();
    let bob_pk = bob.keys[0].pubkey_bytes().unwrap();
    let bob_sk = bob.keys[0].secret_key_bytes().unwrap();
    let bob_hash = bob.keys[0].addr_hash().unwrap();

    // Mine 6 blocks so heights 1..=4 are mature at height 7.
    for _ in 0..6 {
        chain.mine_one_block(alice_hash, &mut pow).unwrap();
    }
    let u = sorted_utxos(&chain, alice_hash);
    assert!(u.len() >= 4);

    // 1. Sub-dust (1 grain = CONSENSUS_MIN_OUTPUT) + 0-fee tx:
    //    Rejected by mempool policy, ACCEPTED by consensus `validate_tx` and `add_block`!
    let subdust_zero_fee_tx = build_exact_v1_tx(
        vec![u[0].clone()],
        vec![
            Output::new_v1(bob_hash, CONSENSUS_MIN_OUTPUT),
            Output::new_v1(alice_hash, BLOCK_REWARD - CONSENSUS_MIN_OUTPUT),
        ],
        &[(&alice_pk, &alice_sk)],
    );
    assert!(matches!(
        chain.add_to_mempool(subdust_zero_fee_tx.clone()),
        Err(ChainError::InvalidTx(_))
    ));
    let spend_h = chain.height() + 1;
    assert_eq!(
        ChainState::validate_tx(&params, &subdust_zero_fee_tx, &chain.utxos(), spend_h).unwrap(),
        0
    );

    // 2. Zero-grain output (0 < CONSENSUS_MIN_OUTPUT) MUST be rejected even in consensus!
    let zero_out_tx = build_exact_v1_tx(
        vec![u[0].clone()],
        vec![
            Output::new_v1(bob_hash, 0),
            Output::new_v1(alice_hash, BLOCK_REWARD),
        ],
        &[(&alice_pk, &alice_sk)],
    );
    assert!(matches!(
        ChainState::validate_tx(&params, &zero_out_tx, &chain.utxos(), spend_h),
        Err(ChainError::InvalidTx(_))
    ));

    // 3. Identical duplicate outputs (`out[0] == out[1]`) ARE consensus-valid (non-decreasing).
    let dup_out_tx = build_exact_v1_tx(
        vec![u[1].clone()],
        vec![
            Output::new_v1(bob_hash, 40_000_000),
            Output::new_v1(bob_hash, 40_000_000),
        ],
        &[(&alice_pk, &alice_sk)],
    );
    assert_eq!(dup_out_tx.outputs[0], dup_out_tx.outputs[1]);

    // 4. Build 2 more valid txs so block has 4 non-coinbase txs -> exercises parallel sig verifier!
    let tx3 = build_exact_v1_tx(
        vec![u[2].clone()],
        vec![Output::new_v1(bob_hash, BLOCK_REWARD - 1_000)],
        &[(&alice_pk, &alice_sk)],
    );
    let tx4 = build_exact_v1_tx(
        vec![u[3].clone()],
        vec![Output::new_v1(bob_hash, BLOCK_REWARD - 2_000)],
        &[(&alice_pk, &alice_sk)],
    );
    let total_fees = 20_000_000 + 1_000 + 2_000;
    let cb = Transaction::new_coinbase(spend_h, alice_hash, BLOCK_REWARD + total_fees);

    // 4a. Corrupt 1 bit in the 4th tx's signature: parallel verifier MUST reject and mark invalid!
    let mut bad_tx4 = tx4.clone();
    if let TxAuth::SingleSig { sig, .. } = &mut bad_tx4.auth[0] {
        sig[SIG_LEN - 1] ^= 0x01;
    }
    let bad_parallel_blk = seal_custom_block(
        &chain,
        &mut pow,
        vec![
            cb.clone(),
            subdust_zero_fee_tx.clone(),
            dup_out_tx.clone(),
            tx3.clone(),
            bad_tx4,
        ],
        None,
    );
    let bad_parallel_hash = bad_parallel_blk.header.block_hash();
    assert!(matches!(
        chain.add_block(bad_parallel_blk, &mut pow),
        Err(ChainError::InvalidTx(_))
    ));
    assert!(chain.is_header_invalid(&bad_parallel_hash));

    // 4b. Valid 5-tx block (coinbase + 4 valid spends including 1-grain 0-fee + duplicate outputs) connects!
    let valid_parallel_blk = seal_custom_block(
        &chain,
        &mut pow,
        vec![cb, subdust_zero_fee_tx, dup_out_tx, tx3, tx4],
        None,
    );
    assert_eq!(
        chain.add_block(valid_parallel_blk, &mut pow).unwrap(),
        (7, true)
    );

    // Verify Bob received the 1-grain UTXO and BOTH identical 40M outputs as distinct OutPoints.
    let bob_utxos = sorted_utxos(&chain, bob_hash);
    assert_eq!(bob_utxos.len(), 5); // 1 grain + 40M + 40M + 99.999M + 99.998M
    let dup_pair: Vec<(OutPoint, Utxo)> = bob_utxos
        .iter()
        .filter(|(_, u)| u.output.amount == 40_000_000)
        .cloned()
        .collect();
    assert_eq!(dup_pair.len(), 2);
    assert_ne!(dup_pair[0].0, dup_pair[1].0);

    // 5. Spending BOTH of Bob's identical-address UTXOs requires EXACTLY ONE deduplicated TxAuth!
    let spend_both = build_exact_v1_tx(
        dup_pair.clone(),
        vec![Output::new_v1(alice_hash, 79_900_000)],
        &[(&bob_pk, &bob_sk)],
    );
    assert_eq!(spend_both.inputs.len(), 2);
    assert_eq!(spend_both.auth.len(), 1);
    ChainState::validate_tx(&params, &spend_both, &chain.utxos(), chain.height() + 1).unwrap();

    // Duplicating Bob's TxAuth entry (2 auth entries for 1 unique address) MUST be rejected!
    let mut dup_auth = spend_both.clone();
    let cloned_auth = dup_auth.auth[0].clone();
    dup_auth.auth.push(cloned_auth);
    assert!(matches!(
        ChainState::validate_tx(&params, &dup_auth, &chain.utxos(), chain.height() + 1),
        Err(ChainError::InvalidTx(_))
    ));

    // Auth ordering check: spending Alice + Bob inputs with reversed auth order MUST fail!
    let alice_live = sorted_utxos(&chain, alice_hash)
        .into_iter()
        .find(|(_, u)| !u.is_coinbase)
        .unwrap();
    let mut multi_signer_tx = build_exact_v1_tx(
        vec![alice_live, dup_pair[0].clone()],
        vec![Output::new_v1([0x99; 32], 100_000_000)],
        &[(&alice_pk, &alice_sk), (&bob_pk, &bob_sk)],
    );
    assert_eq!(multi_signer_tx.auth.len(), 2);
    ChainState::validate_tx(
        &params,
        &multi_signer_tx,
        &chain.utxos(),
        chain.height() + 1,
    )
    .unwrap();
    multi_signer_tx.auth.swap(0, 1);
    assert!(matches!(
        ChainState::validate_tx(
            &params,
            &multi_signer_tx,
            &chain.utxos(),
            chain.height() + 1
        ),
        Err(ChainError::InvalidTx(_))
    ));
}

/// Consensus transaction structural bounds: 0 inputs/outputs/auth, auth > inputs, > MAX_TX_IO,
/// and exact MAX_TX_SIZE (100,000 B) vs MAX_TX_SIZE + 1 (100,001 B).
#[test]
fn tx_consensus_structural_bounds_and_exact_max_tx_size_boundary() {
    let params = NetworkParams::for_network(Network::Devnet);
    let empty_utxos = HashMap::new();
    let op = |i: u32| OutPoint {
        height: 1,
        tx_index: 0,
        out_index: i,
    };
    let out = Output::new_v1([0x11; 32], 10_000);
    let auth = TxAuth::single_sig([0x22; PK_LEN], [0x33; SIG_LEN]);

    // 0 inputs, 0 outputs, 0 auth, auth.len() > inputs.len()
    for bad_tx in [
        Transaction {
            coinbase_height: None,
            inputs: vec![],
            outputs: vec![out.clone()],
            auth: vec![auth.clone()],
        },
        Transaction {
            coinbase_height: None,
            inputs: vec![op(0)],
            outputs: vec![],
            auth: vec![auth.clone()],
        },
        Transaction {
            coinbase_height: None,
            inputs: vec![op(0)],
            outputs: vec![out.clone()],
            auth: vec![],
        },
        Transaction {
            coinbase_height: None,
            inputs: vec![op(0)],
            outputs: vec![out.clone()],
            auth: vec![auth.clone(), auth.clone()],
        },
    ] {
        assert!(matches!(
            ChainState::validate_tx(&params, &bad_tx, &empty_utxos, 10),
            Err(ChainError::InvalidTx(_))
        ));
    }

    // > MAX_TX_IO (1025 inputs or 1025 outputs)
    let too_many_in = Transaction {
        coinbase_height: None,
        inputs: (0..=(MAX_TX_IO as u32)).map(op).collect(),
        outputs: vec![out.clone()],
        auth: vec![auth.clone()],
    };
    assert!(matches!(
        ChainState::validate_tx(&params, &too_many_in, &empty_utxos, 10),
        Err(ChainError::InvalidTx(_))
    ));
    let too_many_out = Transaction {
        coinbase_height: None,
        inputs: vec![op(0)],
        outputs: vec![out.clone(); MAX_TX_IO + 1],
        auth: vec![auth.clone()],
    };
    assert!(matches!(
        ChainState::validate_tx(&params, &too_many_out, &empty_utxos, 10),
        Err(ChainError::InvalidTx(_))
    ));

    // Oversized transaction (> MAX_TX_SIZE = 100,000 B) rejected by size check before UTXO lookup:
    // 385 distinct SingleSig auth entries = 385 * 260 = 100,100 bytes > 100,000 B (still <= MAX_TX_IO).
    let oversized_tx = Transaction {
        coinbase_height: None,
        inputs: (0..385u32).map(op).collect(),
        outputs: vec![out],
        auth: vec![auth; 385],
    };
    assert!(oversized_tx.to_bytes().len() > MAX_TX_SIZE);
    let err = ChainState::validate_tx(&params, &oversized_tx, &empty_utxos, 10).unwrap_err();
    assert!(
        err.to_string().contains("exceeds max"),
        "expected MAX_TX_SIZE rejection, got: {err}"
    );
}

// ===========================================================================
// 3. COINBASE MATURITY, SUBSIDY, FEES & OVERFLOWS (`amount_tests.cpp`, `feature_block.py`)
// ===========================================================================

/// Exact coinbase maturity boundaries across Mainnet (24), Testnet (6), and Devnet (2),
/// plus direct block-level rejection of an immature coinbase spend (bypassing mempool).
#[test]
fn coinbase_maturity_all_networks_and_block_level_immature_rejection() {
    let (alice, _) = Wallet::create_new();
    let alice_pk = alice.keys[0].pubkey_bytes().unwrap();
    let alice_sk = alice.keys[0].secret_key_bytes().unwrap();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob = [0x66u8; 32];

    // 1. Validate exact `height + maturity - 1` (fail) vs `height + maturity` (pass) on all 3 networks.
    let op = OutPoint {
        height: 100,
        tx_index: 0,
        out_index: 0,
    };
    let cb_utxo = Utxo {
        txid: [0xaa; 32],
        output: Output::new_v1(alice_hash, BLOCK_REWARD),
        is_coinbase: true,
    };
    let tx = build_exact_v1_tx(
        vec![(op, cb_utxo.clone())],
        vec![Output::new_v1(bob, BLOCK_REWARD - 10_000)],
        &[(&alice_pk, &alice_sk)],
    );
    let mut utxos = HashMap::new();
    utxos.insert(op, cb_utxo);

    for (net, expected_mat) in [
        (Network::Mainnet, 24u64),
        (Network::Testnet, 6u64),
        (Network::Devnet, 2u64),
    ] {
        let p = NetworkParams::for_network(net);
        assert_eq!(p.coinbase_maturity, expected_mat);
        assert!(matches!(
            ChainState::validate_tx(&p, &tx, &utxos, op.height + expected_mat - 1),
            Err(ChainError::InvalidTx(_))
        ));
        assert_eq!(
            ChainState::validate_tx(&p, &tx, &utxos, op.height + expected_mat).unwrap(),
            10_000
        );
    }

    // 2. Direct block-level rejection: mining a block at height 2 spending block 1's coinbase
    //    (devnet maturity = 2 -> mature at height 3) MUST fail and invalidate the block header!
    let dev_params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(dev_params);
    chain.mine_one_block(alice_hash, &mut pow).unwrap(); // height 1
    let u1 = sorted_utxos(&chain, alice_hash);
    let immature_tx = build_exact_v1_tx(
        vec![u1[0].clone()],
        vec![Output::new_v1(bob, BLOCK_REWARD - 10_000)],
        &[(&alice_pk, &alice_sk)],
    );
    let cb2 = Transaction::new_coinbase(2, alice_hash, BLOCK_REWARD + 10_000);
    let bad_b2 = seal_custom_block(&chain, &mut pow, vec![cb2, immature_tx.clone()], None);
    let bad_b2_hash = bad_b2.header.block_hash();
    assert!(matches!(
        chain.add_block(bad_b2, &mut pow),
        Err(ChainError::InvalidTx(_))
    ));
    assert!(chain.is_header_invalid(&bad_b2_hash));

    // Mine honest block 2, then spend block 1's coinbase in block 3 (1 + 2 == 3 -> mature!).
    chain.mine_one_block([0x11; 32], &mut pow).unwrap();
    let cb3 = Transaction::new_coinbase(3, alice_hash, BLOCK_REWARD + 10_000);
    let ok_b3 = seal_custom_block(&chain, &mut pow, vec![cb3, immature_tx], None);
    assert_eq!(chain.add_block(ok_b3, &mut pow).unwrap(), (3, true));
}

/// Amount overflow guards (input sum, output sum, coinbase sum, insufficient input by 1 grain)
/// and coinbase structural/payout boundaries (multi-output v1+v2, underpaid/burned subsidy,
/// non-coinbase at tx[0], non-empty inputs/auth, > MAX_TX_IO outputs, bad addr_version).
#[test]
fn amount_overflow_guards_and_coinbase_payout_and_structure_boundaries() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(params);

    let (alice, _) = Wallet::create_new();
    let alice_pk = alice.keys[0].pubkey_bytes().unwrap();
    let alice_sk = alice.keys[0].secret_key_bytes().unwrap();
    let alice_hash = alice.keys[0].addr_hash().unwrap();

    // 1. Output sum u64 overflow in normal tx (`u64::MAX - 10` + `11`).
    let op1 = OutPoint {
        height: 1,
        tx_index: 0,
        out_index: 0,
    };
    let op2 = OutPoint {
        height: 2,
        tx_index: 0,
        out_index: 0,
    };
    let u_big1 = Utxo {
        txid: [0x11; 32],
        output: Output::new_v1(alice_hash, u64::MAX - 10),
        is_coinbase: false,
    };
    let u_big2 = Utxo {
        txid: [0x22; 32],
        output: Output::new_v1(alice_hash, 11),
        is_coinbase: false,
    };
    let mut big_utxos = HashMap::new();
    big_utxos.insert(op1, u_big1.clone());
    big_utxos.insert(op2, u_big2.clone());

    let out_overflow_tx = build_exact_v1_tx(
        vec![(op1, u_big1.clone())],
        vec![
            Output::new_v1([0xaa; 32], u64::MAX - 10),
            Output::new_v1([0xbb; 32], 11),
        ],
        &[(&alice_pk, &alice_sk)],
    );
    let err = ChainState::validate_tx(&params, &out_overflow_tx, &big_utxos, 10).unwrap_err();
    assert!(
        err.to_string().contains("output sum overflow"),
        "got: {err}"
    );

    // 2. Input sum u64 overflow in normal tx (`(u64::MAX - 10) + 11`).
    let in_overflow_tx = build_exact_v1_tx(
        vec![(op1, u_big1.clone()), (op2, u_big2)],
        vec![Output::new_v1([0xaa; 32], 100)],
        &[(&alice_pk, &alice_sk)],
    );
    let err = ChainState::validate_tx(&params, &in_overflow_tx, &big_utxos, 10).unwrap_err();
    assert!(err.to_string().contains("input sum overflow"), "got: {err}");

    // 3. Output exceeds input by 1 grain -> rejected.
    let spend_too_much = build_exact_v1_tx(
        vec![(op1, u_big1)],
        vec![Output::new_v1([0xaa; 32], u64::MAX - 9)],
        &[(&alice_pk, &alice_sk)],
    );
    let err = ChainState::validate_tx(&params, &spend_too_much, &big_utxos, 10).unwrap_err();
    assert!(
        err.to_string().contains("insufficient input value"),
        "got: {err}"
    );

    // 4. Block-level coinbase edge cases:
    // 4a. Coinbase sum u64 overflow (`u64::MAX - 10` + `11`).
    let cb_overflow = Transaction {
        coinbase_height: Some(1),
        inputs: vec![],
        outputs: vec![
            Output::new_v1(alice_hash, u64::MAX - 10),
            Output::new_v1([0xbb; 32], 11),
        ],
        auth: vec![],
    };
    let blk = seal_custom_block(&chain, &mut pow, vec![cb_overflow], None);
    assert!(matches!(
        chain.add_block(blk, &mut pow),
        Err(ChainError::BadCoinbase(_))
    ));

    // 4b. Coinbase with 0 outputs, > MAX_TX_IO outputs, bad addr_version, non-empty inputs/auth,
    //     or non-coinbase at tx[0] all fail with BadCoinbase.
    let bad_coinbases = [
        Transaction {
            coinbase_height: Some(1),
            inputs: vec![],
            outputs: vec![],
            auth: vec![],
        },
        Transaction {
            coinbase_height: Some(1),
            inputs: vec![],
            outputs: vec![Output::new_v1(alice_hash, 1); MAX_TX_IO + 1],
            auth: vec![],
        },
        Transaction {
            coinbase_height: Some(1),
            inputs: vec![],
            outputs: vec![Output::new(3, alice_hash, BLOCK_REWARD)],
            auth: vec![],
        },
        Transaction {
            coinbase_height: Some(1),
            inputs: vec![op1],
            outputs: vec![Output::new_v1(alice_hash, BLOCK_REWARD)],
            auth: vec![],
        },
        Transaction {
            coinbase_height: Some(1),
            inputs: vec![],
            outputs: vec![Output::new_v1(alice_hash, BLOCK_REWARD)],
            auth: vec![TxAuth::single_sig([0x11; PK_LEN], [0x22; SIG_LEN])],
        },
        // Non-coinbase tx placed at tx[0]
        Transaction {
            coinbase_height: None,
            inputs: vec![op1],
            outputs: vec![Output::new_v1(alice_hash, 1000)],
            auth: vec![TxAuth::single_sig([0x11; PK_LEN], [0x22; SIG_LEN])],
        },
    ];
    let base_ts = chain.build_block_template([0x11; 32]).0.header.timestamp;
    for (idx, bad_cb) in bad_coinbases.into_iter().enumerate() {
        // Distinct timestamp per case prevents header-hash collisions in `invalid_headers`
        // between coinbases whose serialized bytes match (inputs/auth are omitted on wire).
        let b = seal_custom_block(&chain, &mut pow, vec![bad_cb], Some(base_ts + idx as u64));
        assert!(matches!(
            chain.add_block(b, &mut pow),
            Err(ChainError::BadCoinbase(_))
        ));
    }

    // 4c. Underpaid coinbase (claiming 1 grain, burning 99,999,999 grains) is consensus-valid!
    let burned_cb = Transaction::new_coinbase(1, alice_hash, CONSENSUS_MIN_OUTPUT);
    let b1 = seal_custom_block(&chain, &mut pow, vec![burned_cb], None);
    assert_eq!(chain.add_block(b1, &mut pow).unwrap(), (1, true));
    assert_eq!(
        chain
            .get_utxo(&OutPoint {
                height: 1,
                tx_index: 0,
                out_index: 0
            })
            .unwrap()
            .output
            .amount,
        CONSENSUS_MIN_OUTPUT
    );

    // 4d. Multi-output coinbase (pool payout split across v1 + v2 outputs summing to BLOCK_REWARD)
    //     is consensus-valid and creates distinct UTXOs at out_index 0 and 1!
    let v2_vault = multisig_address_hash(1, &[alice_pk]).unwrap();
    let split_cb = Transaction {
        coinbase_height: Some(2),
        inputs: vec![],
        outputs: vec![
            Output::new_v1(alice_hash, 60_000_000),
            Output::new_v2(v2_vault, 40_000_000),
        ],
        auth: vec![],
    };
    let b2 = seal_custom_block(&chain, &mut pow, vec![split_cb], None);
    assert_eq!(chain.add_block(b2, &mut pow).unwrap(), (2, true));
    assert_eq!(
        chain
            .get_utxo(&OutPoint {
                height: 2,
                tx_index: 0,
                out_index: 0
            })
            .unwrap()
            .output
            .amount,
        60_000_000
    );
    assert_eq!(
        chain
            .get_utxo(&OutPoint {
                height: 2,
                tx_index: 0,
                out_index: 1
            })
            .unwrap()
            .output,
        Output::new_v2(v2_vault, 40_000_000)
    );
}

// ===========================================================================
// 4. HEADER VALIDATION, MTP-11 & FUTURE TIMESTAMP DRIFT
//    (Bitcoin Core `feature_block.py` & `p2p_invalid_block.py`)
// ===========================================================================

/// Exercises exact MTP-11 sliding window across 12 blocks (including out-of-order backwards
/// timestamps that are > MTP-11), exact `timestamp == MTP` rejection vs `MTP + 1` acceptance,
/// future drift (`now + MAX_FUTURE_BLOCK_TIME`) without poisoning the header, bad block version,
/// bad `target_bits`, and bad RandomX PoW.
#[test]
fn header_validation_mtp11_future_drift_version_target_bits_and_pow() {
    let mut params = NetworkParams::for_network(Network::Devnet);
    // Anchor genesis 2 hours in the past so we have plenty of timestamp headroom below `now`.
    let base_ts = now_unix_secs() - 7_200;
    params.genesis_timestamp = base_ts;

    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(params);
    let miner = [0x33u8; 32];

    // Helper: compute expected MTP-11 of the current active chain (last <= 11 headers, index len/2).
    let expected_mtp = |c: &ChainState| -> u64 {
        let mut ts: Vec<u64> = c
            .recent_headers(11)
            .into_iter()
            .map(|h| h.timestamp)
            .collect();
        ts.sort_unstable();
        ts[ts.len() / 2]
    };

    // Build 12 blocks with intentionally non-monotonic timestamps (jumping ahead then back above MTP)
    // to exercise the exact 11-block median window sliding off genesis at height 11 -> 12!
    let offsets: [u64; 12] = [
        300, 600, 500, 900, 800, 1200, 1100, 1500, 1400, 1800, 1700, 2100,
    ];
    for (idx, &off) in offsets.iter().enumerate() {
        let h = (idx + 1) as u64;
        let mtp = expected_mtp(&chain);
        let ts = base_ts + off;
        assert!(ts > mtp, "test vector offset must exceed MTP at height {h}");

        // At heights 1, 5, and 12 explicitly verify `timestamp == mtp` is REJECTED with BadTimestamp
        // (and NOT marked permanently invalid), while `timestamp == mtp + 1` or `ts` is ACCEPTED!
        if h == 1 || h == 5 || h == 12 {
            let cb_bad = Transaction::new_coinbase(h, miner, BLOCK_REWARD);
            let bad_ts_blk = seal_custom_block(&chain, &mut pow, vec![cb_bad], Some(mtp));
            let bad_ts_hash = bad_ts_blk.header.block_hash();
            assert!(matches!(
                chain.add_block(bad_ts_blk.clone(), &mut pow),
                Err(ChainError::BadTimestamp(_))
            ));
            assert!(matches!(
                chain.add_header(bad_ts_blk.header, &mut pow),
                Err(ChainError::BadTimestamp(_))
            ));
            assert!(!chain.is_header_invalid(&bad_ts_hash));
        }

        let cb = Transaction::new_coinbase(h, miner, BLOCK_REWARD);
        let blk = seal_custom_block(&chain, &mut pow, vec![cb], Some(ts));
        assert_eq!(chain.add_block(blk, &mut pow).unwrap(), (h, true));
    }
    assert_eq!(chain.height(), 12);

    // Backwards timestamp strictly LESS than parent's timestamp (`base_ts + 2100`), yet strictly
    // GREATER than MTP-11 (`mtp + 1`), MUST be ACCEPTED!
    let mtp12 = expected_mtp(&chain);
    let parent_ts = chain.tip_entry().header.timestamp;
    assert!(mtp12 + 1 < parent_ts);
    let backdated_ok = seal_custom_block(
        &chain,
        &mut pow,
        vec![Transaction::new_coinbase(13, miner, BLOCK_REWARD)],
        Some(mtp12 + 1),
    );
    assert_eq!(chain.add_block(backdated_ok, &mut pow).unwrap(), (13, true));

    // Future drift: timestamp > now + MAX_FUTURE_BLOCK_TIME and timestamp == u64::MAX are rejected
    // with BadTimestamp WITHOUT poisoning the header.
    let future_ts = now_unix_secs() + MAX_FUTURE_BLOCK_TIME + 60;
    let future_blk = seal_custom_block(
        &chain,
        &mut pow,
        vec![Transaction::new_coinbase(14, miner, BLOCK_REWARD)],
        Some(future_ts),
    );
    let future_hash = future_blk.header.block_hash();
    assert!(matches!(
        chain.add_block(future_blk.clone(), &mut pow),
        Err(ChainError::BadTimestamp(_))
    ));
    assert!(matches!(
        chain.add_header(future_blk.header, &mut pow),
        Err(ChainError::BadTimestamp(_))
    ));
    assert!(
        !chain.is_header_invalid(&future_hash),
        "future-timestamp block must NOT be permanently invalidated"
    );

    let max_ts_blk = seal_custom_block(
        &chain,
        &mut pow,
        vec![Transaction::new_coinbase(14, miner, BLOCK_REWARD)],
        Some(u64::MAX),
    );
    assert!(matches!(
        chain.add_block(max_ts_blk, &mut pow),
        Err(ChainError::BadTimestamp(_))
    ));

    // Bad block version (0, 2, 255) rejected with BadVersion in both add_header and add_block.
    let (tmpl, seed, _) = chain.build_block_template(miner);
    for bad_ver in [0u8, 2, 255] {
        let mut b = tmpl.clone();
        b.header.version = bad_ver;
        assert!(matches!(
            chain.add_header(b.header.clone(), &mut pow),
            Err(ChainError::BadVersion(v)) if v == bad_ver
        ));
        assert!(matches!(
            chain.add_block(b, &mut pow),
            Err(ChainError::BadVersion(v)) if v == bad_ver
        ));
    }

    // Wrong target_bits (both valid compact bits off by 1 and invalid compact bits) -> BadTargetBits.
    let expected_bits = tmpl.header.target_bits;
    for wrong_bits in [expected_bits ^ 1, 0x0000_0000, 0x1e80_0000] {
        let mut b = tmpl.clone();
        b.header.target_bits = wrong_bits;
        assert!(matches!(
            chain.add_header(b.header.clone(), &mut pow),
            Err(ChainError::BadTargetBits { got, expected }) if got == wrong_bits && expected == expected_bits
        ));
        assert!(matches!(
            chain.add_block(b, &mut pow),
            Err(ChainError::BadTargetBits { got, expected }) if got == wrong_bits && expected == expected_bits
        ));
    }

    // Invalid RandomX PoW: find a nonce that FAILS target check and assert InvalidPow (not poisoned).
    let mut bad_pow = tmpl;
    while pow.verify_header(seed, &bad_pow.header).unwrap() {
        bad_pow.header.nonce = bad_pow.header.nonce.wrapping_add(1);
    }
    let bad_pow_hash = bad_pow.header.block_hash();
    assert!(matches!(
        chain.add_header(bad_pow.header.clone(), &mut pow),
        Err(ChainError::InvalidPow)
    ));
    assert!(matches!(
        chain.add_block(bad_pow, &mut pow),
        Err(ChainError::InvalidPow)
    ));
    assert!(!chain.is_header_invalid(&bad_pow_hash));
}

// ===========================================================================
// 5. POW, U256, COMPACT BITS, LWMA MATH & RANDOMX EPOCHS (`pow_tests.cpp`)
// ===========================================================================

#[test]
fn u256_arithmetic_and_compact_target_bits_exact_boundaries() {
    // 1. U256::div_u256 high-bit boundary cases (rhs >= 2^255 and rhs = 2^255 - 1).
    let pow2_255 = U256([0, 0, 0, 1u64 << 63]);
    let pow2_255_plus_1 = U256([1, 0, 0, 1u64 << 63]);
    let pow2_255_minus_1 = U256([u64::MAX, u64::MAX, u64::MAX, (1u64 << 63) - 1]);

    assert_eq!(U256::MAX.div_u256(U256::MAX), U256::ONE);
    assert_eq!(U256::MAX.div_u256(pow2_255), U256::ONE);
    assert_eq!(U256::MAX.div_u256(pow2_255_plus_1), U256::ONE);
    assert_eq!(U256::MAX.div_u256(pow2_255_minus_1), U256::from_u64(2));
    assert_eq!(pow2_255_plus_1.div_u256(pow2_255_plus_1), U256::ONE);
    assert_eq!(pow2_255.div_u256(pow2_255_plus_1), U256::ZERO);
    assert_eq!(U256::MAX.div_u256(U256::ONE), U256::MAX);

    // 2. saturating_add / saturating_mul_u64 / sub_checked / mul_div_u64 saturation.
    assert_eq!(U256::MAX.saturating_add(U256::ONE), U256::MAX);
    assert_eq!(U256::MAX.saturating_mul_u64(2), U256::MAX);
    assert_eq!(U256::ZERO.sub_checked(U256::ONE), None);
    assert_eq!(U256::ONE.sub_checked(U256::ONE), Some(U256::ZERO));
    assert_eq!(U256::MAX.mul_div_u64(2, 1), U256::MAX);
    assert_eq!(U256::MAX.mul_div_u64(u64::MAX, u64::MAX), U256::MAX);

    // 3. Compact target_bits invalid encodings (Bitcoin Core SetCompact edge vectors).
    for bad_bits in [
        0x0000_0000u32, // exp = 0
        0x0012_3456,    // exp = 0, nonzero mant
        0x2100_0001,    // exp = 33 > 32
        0xff00_0001,    // exp = 255
        0x1e00_0000,    // mant = 0
        0x1e80_0000,    // negative sign bit set
        0x2080_0001,    // negative sign bit set at exp = 32
        0x0100_0001,    // exp = 1 truncates to 0
        0x0200_00ff,    // exp = 2 truncates to 0
    ] {
        assert!(
            bits_to_target(bad_bits).is_err(),
            "bits 0x{bad_bits:08x} must be rejected"
        );
    }

    // 4. Sign-bit normalization boundaries & U256::MAX clamp in target_to_bits.
    assert_eq!(target_to_bits(U256::from_u64(0x7f)), 0x017f_0000);
    assert_eq!(bits_to_target(0x017f_0000).unwrap(), U256::from_u64(0x7f));
    assert_eq!(target_to_bits(U256::from_u64(0x80)), 0x0200_8000);
    assert_eq!(bits_to_target(0x0200_8000).unwrap(), U256::from_u64(0x80));
    assert_eq!(target_to_bits(U256::from_u64(0xff)), 0x0200_ff00);
    assert_eq!(bits_to_target(0x0200_ff00).unwrap(), U256::from_u64(0xff));
    assert_eq!(target_to_bits(U256::from_u64(0x0100)), 0x0201_0000);
    assert_eq!(bits_to_target(0x0201_0000).unwrap(), U256::from_u64(0x0100));
    assert_eq!(target_to_bits(U256::MAX), 0x207f_ffff);

    // 5. Exact hash_meets_target boundary: hash == target passes, hash == target + 1 fails.
    let bits = 0x1e0f_ffffu32;
    let target = bits_to_target(bits).unwrap();
    let target_bytes = target.to_be_bytes();
    let target_plus_1_bytes = target.saturating_add(U256::ONE).to_be_bytes();
    assert!(hash_meets_target(&target_bytes, bits).unwrap());
    assert!(!hash_meets_target(&target_plus_1_bytes, bits).unwrap());

    // 6. work_from_bits monotonicity & exact extreme values.
    // target = 1 -> floor(2^256 / 2) = 2^255
    assert_eq!(work_from_bits(0x0101_0000).unwrap(), pow2_255);
    // target = 0x7fffff * 2^232 -> work = 2
    assert_eq!(work_from_bits(0x207f_ffff).unwrap(), U256::from_u64(2));
    assert!(work_from_bits(0x1d00_ffff).unwrap() > work_from_bits(0x1e0f_ffff).unwrap());
    assert!(work_from_bits(0x1e0f_ffff).unwrap() > work_from_bits(0x1f0f_ffff).unwrap());
}

#[test]
fn lwma_exact_fixed_point_window_truncation_dt_clamp_and_randomx_epoch_boundaries() {
    // 1. Fixed-point stability: constant 300s intervals preserve initial_target_bits on all networks.
    for net in [Network::Mainnet, Network::Testnet, Network::Devnet] {
        let params = NetworkParams::for_network(net);
        let headers: Vec<BlockHeader> = (0..=LWMA_WINDOW)
            .map(|i| {
                make_hdr(
                    params.genesis_timestamp + (i as u64) * params.target_block_time_secs,
                    params.initial_target_bits,
                )
            })
            .collect();
        assert_eq!(
            next_target_bits(&params, &headers),
            params.initial_target_bits,
            "constant 300s blocks on {net:?} must be an exact LWMA fixed point"
        );
    }

    // 2. Window truncation: headers older than the last `LWMA_WINDOW + 1` (61) headers have ZERO effect.
    let main = NetworkParams::for_network(Network::Mainnet);
    let mut long_headers = Vec::new();
    // Prepend 25 wildly distorted old blocks that fall strictly outside the 60-interval window.
    for i in 0..25u64 {
        long_headers.push(make_hdr(1_000_000 + i, 0x1d00_ffff));
    }
    let tail_start = long_headers.len();
    for i in 0..=(LWMA_WINDOW as u64) {
        long_headers.push(make_hdr(2_000_000 + i * 250, main.initial_target_bits));
    }
    assert_eq!(
        next_target_bits(&main, &long_headers),
        next_target_bits(&main, &long_headers[tail_start..]),
        "headers older than LWMA_WINDOW+1 must not influence next_target_bits"
    );

    // 3. Upper solve-time clamp at 6 * T = 1800s: a 1800s gap must yield identical bits to 100,000s.
    let gap_1800 = vec![
        make_hdr(1_000_000, main.initial_target_bits),
        make_hdr(
            1_000_000 + 6 * main.target_block_time_secs,
            main.initial_target_bits,
        ),
    ];
    let gap_huge = vec![
        make_hdr(1_000_000, main.initial_target_bits),
        make_hdr(1_000_000 + 100_000, main.initial_target_bits),
    ];
    assert_eq!(
        next_target_bits(&main, &gap_1800),
        next_target_bits(&main, &gap_huge),
        "dt must clamp at exactly 6*T = 1800s"
    );
    // And since 1800s is 6x slower than 300s, single-block smooth clamp caps relaxation at 2x tip!
    let tip_target = bits_to_target(main.initial_target_bits).unwrap();
    let expected_2x_easier = target_to_bits(tip_target.saturating_mul_u64(2));
    assert_eq!(next_target_bits(&main, &gap_1800), expected_2x_easier);

    // 4. Lower clamp: 1s burst (300x faster than 300s) caps tightening at 2x harder (tip_target / 2).
    let burst_1s = vec![
        make_hdr(1_000_000, main.initial_target_bits),
        make_hdr(1_000_001, main.initial_target_bits),
    ];
    let expected_2x_harder = target_to_bits(tip_target.div_u64(2));
    assert_eq!(next_target_bits(&main, &burst_1s), expected_2x_harder);

    // 5. RandomX automatic epoch rotation exact boundaries (2048-block epoch + 64-block lag).
    assert_eq!(randomx_seed_height(0), None);
    assert_eq!(randomx_seed_height(1), None);
    assert_eq!(randomx_seed_height(2_048), None);
    assert_eq!(randomx_seed_height(2_111), None);
    assert_eq!(randomx_seed_height(2_112), Some(2_048));
    assert_eq!(randomx_seed_height(4_159), Some(2_048));
    assert_eq!(randomx_seed_height(4_160), Some(4_096));
    assert_eq!(randomx_seed_height(6_207), Some(4_096));
    assert_eq!(randomx_seed_height(6_208), Some(6_144));
    assert_ne!(
        genesis_randomx_seed(&main),
        genesis_randomx_seed(&NetworkParams::for_network(Network::Testnet))
    );
}

// ===========================================================================
// 6. REORGS, EQUAL-WORK TIES, REORG-SAFE SIGHASH, PRUNE BOUNDARY & STORAGE
//    (Bitcoin Core `feature_block.py` & `feature_reindex.py`)
// ===========================================================================

/// Equal-work fork tie-breaking, multi-hop UTXO rollback across a ping-pong reorg
/// (A -> B -> A -> B), same tx confirmed on both forks at different heights with `--txindex`,
/// and atomic persistence across disk restarts at every step.
#[test]
fn equal_work_tie_ping_pong_reorg_multihop_utxo_rollback_and_txindex_relocation() {
    let dir = temp_dir("ping_pong_reorg");
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let (mut bob, _) = Wallet::create_new();
    let bob_hash = bob.keys[0].addr_hash().unwrap();
    let carol_hash = [0xccu8; 32];
    let miner_a = [0xaau8; 32];
    let miner_b = [0xbbu8; 32];

    let cfg = ChainConfig {
        prune_keep_blocks: None,
        txindex: true,
    };

    // Build shared 3-block base (height 1 coinbase mature at height 4).
    let mut shared = Vec::new();
    {
        let mut c = ChainState::open_with_config(params, &dir, cfg, &mut pow).unwrap();
        for _ in 0..3 {
            let (b, _, _) = c.mine_one_block(alice_hash, &mut pow).unwrap();
            shared.push(b);
        }
    }

    // Prepare two competing chains starting from height 3:
    // - Fork A:
    //   - A4 contains `tx_shared` (Alice spends block 1 coinbase -> Bob 40M + Alice change)
    //   - A5 contains `tx_hop2` (Bob spends `tx_shared`'s output at (4,1,0) -> Carol 25M)
    // - Fork B:
    //   - B4 is empty (coinbase only)
    //   - B5 contains `tx_shared` (the EXACT SAME tx confirmed at height 5 instead of height 4!)
    //   - B6 extends B5 to win tip!
    let mut fork_a = ChainState::new_in_memory(params);
    let mut fork_b = ChainState::new_in_memory(params);
    for b in &shared {
        fork_a.add_block(b.clone(), &mut pow).unwrap();
        fork_b.add_block(b.clone(), &mut pow).unwrap();
    }

    let u_alice = sorted_utxos(&fork_a, alice_hash);
    let tx_shared = alice
        .build_and_sign_tx(&[u_alice[0].clone()], bob_hash, 40_000_000, 100_000)
        .unwrap();
    let tx_shared_id = tx_shared.txid();

    fork_a.add_to_mempool(tx_shared.clone()).unwrap();
    let (a4, _, _) = fork_a.mine_one_block(miner_a, &mut pow).unwrap();
    // Multi-hop spend on Fork A: Bob spends his newly confirmed output from A4 in A5!
    let u_bob_a4 = sorted_utxos(&fork_a, bob_hash);
    assert_eq!(u_bob_a4.len(), 1);
    let tx_hop2 = bob
        .build_and_sign_tx(&[u_bob_a4[0].clone()], carol_hash, 25_000_000, 50_000)
        .unwrap();
    let tx_hop2_id = tx_hop2.txid();
    fork_a.add_to_mempool(tx_hop2).unwrap();
    let (a5, _, _) = fork_a.mine_one_block(miner_a, &mut pow).unwrap();

    // Fork B: B4 (same height 4 & work as A4, no tx), B5 (confirms tx_shared at height 5!), B6.
    let (b4, _, _) = fork_b.mine_one_block(miner_b, &mut pow).unwrap();
    fork_b.add_to_mempool(tx_shared.clone()).unwrap();
    let (b5, _, _) = fork_b.mine_one_block(miner_b, &mut pow).unwrap();
    let (b6, _, _) = fork_b.mine_one_block(miner_b, &mut pow).unwrap();

    // Also prepare A6, A7 (extending Fork A to ping-pong back!) and B7, B8 (ping-pong to B again!).
    let (a6, _, _) = fork_a.mine_one_block(miner_a, &mut pow).unwrap();
    let (a7, _, _) = fork_a.mine_one_block(miner_a, &mut pow).unwrap();
    let (b7, _, _) = fork_b.mine_one_block(miner_b, &mut pow).unwrap();
    let (b8, _, _) = fork_b.mine_one_block(miner_b, &mut pow).unwrap();

    // Step 1: Connect A4 -> active tip is A4. Then submit equal-work B4 -> MUST NOT displace A4!
    {
        let mut node = ChainState::open_with_config(params, &dir, cfg, &mut pow).unwrap();
        assert_eq!(node.add_block(a4.clone(), &mut pow).unwrap(), (4, true));
        assert_eq!(node.tip_hash(), a4.header.block_hash());

        // Equal-work tie-breaker: first-seen active tip A4 stays active!
        assert_eq!(
            work_from_bits(a4.header.target_bits).unwrap(),
            work_from_bits(b4.header.target_bits).unwrap()
        );
        let (bh4, b_became_tip) = node.add_block(b4.clone(), &mut pow).unwrap();
        assert_eq!((bh4, b_became_tip), (4, false));
        assert_eq!(node.tip_hash(), a4.header.block_hash());
        assert!(node.has_block(&b4.header.block_hash()));

        // Connect A5 (multi-hop spend tx_hop2 -> Carol; Bob's change goes to a fresh HD address).
        assert_eq!(node.add_block(a5.clone(), &mut pow).unwrap(), (5, true));
        assert_eq!(node.get_tx_location(&tx_shared_id), Some((4, 1)));
        assert_eq!(node.get_tx_location(&tx_hop2_id), Some((5, 1)));
        assert_eq!(node.utxos_for_addresses(&[carol_hash]).len(), 1);
        assert_eq!(node.utxos_for_addresses(&[bob_hash]).len(), 0); // spent by tx_hop2
        let bob_all_addrs = bob.address_hashes().unwrap();
        assert_eq!(node.utxos_for_addresses(&bob_all_addrs).len(), 1); // change from tx_hop2

        // Step 2: Reorg #1 (A5 -> B6): disconnects A5 (tx_hop2) & A4 (tx_shared), connects B4, B5 (tx_shared!), B6!
        assert_eq!(node.add_block(b5.clone(), &mut pow).unwrap(), (5, false));
        assert_eq!(node.add_block(b6.clone(), &mut pow).unwrap(), (6, true));
        assert_eq!(node.tip_hash(), b6.header.block_hash());

        // tx_shared MUST have relocated in txindex from (4, 1) -> (5, 1), and NOT be in mempool!
        assert_eq!(node.get_tx_location(&tx_shared_id), Some((5, 1)));
        let tx_info = node.get_tx(&tx_shared_id).unwrap();
        assert!(!tx_info.in_mempool);
        assert_eq!(tx_info.block_height, Some(5));
        assert_eq!(tx_info.block_hash, Some(b5.header.block_hash()));
        assert!(!node.mempool_contains(&tx_shared_id));

        // tx_hop2 spent (4, 1, 0) which no longer exists on B -> gone from txindex, gone from mempool,
        // Carol's UTXO rolled back, and Bob's 40M UTXO now lives at height 5!
        assert_eq!(node.get_tx_location(&tx_hop2_id), None);
        assert!(!node.mempool_contains(&tx_hop2_id));
        assert_eq!(node.utxos_for_addresses(&[carol_hash]).len(), 0);
        let bob_u = node.utxos_for_addresses(&[bob_hash]);
        assert_eq!(bob_u.len(), 1);
        assert_eq!(bob_u[0].0.height, 5);
        assert_eq!(bob_u[0].1.output.amount, 40_000_000);
    }

    // Restart from disk and perform Reorg #2 (B6 -> A7) back onto Fork A!
    {
        let mut node = ChainState::open_with_config(params, &dir, cfg, &mut pow).unwrap();
        assert_eq!(node.tip_hash(), b6.header.block_hash());
        assert_eq!(node.get_tx_location(&tx_shared_id), Some((5, 1)));

        node.add_block(a6, &mut pow).unwrap();
        assert_eq!(node.add_block(a7.clone(), &mut pow).unwrap(), (7, true));
        assert_eq!(node.tip_hash(), a7.header.block_hash());
        // tx_shared back at (4, 1), tx_hop2 back at (5, 1), Carol's 25M UTXO restored!
        assert_eq!(node.get_tx_location(&tx_shared_id), Some((4, 1)));
        assert_eq!(node.get_tx_location(&tx_hop2_id), Some((5, 1)));
        assert_eq!(node.utxos_for_addresses(&[carol_hash]).len(), 1);
        assert_eq!(node.utxos_for_addresses(&[miner_b]).len(), 0);
        assert_eq!(node.utxos_for_addresses(&[miner_a]).len(), 4);

        // Reorg #3 (A7 -> B8) back onto Fork B!
        node.add_block(b7, &mut pow).unwrap();
        assert_eq!(node.add_block(b8.clone(), &mut pow).unwrap(), (8, true));
        assert_eq!(node.tip_hash(), b8.header.block_hash());
        assert_eq!(node.get_tx_location(&tx_shared_id), Some((5, 1)));
        assert_eq!(node.get_tx_location(&tx_hop2_id), None);
        assert_eq!(node.utxos_for_addresses(&[carol_hash]).len(), 0);
        assert_eq!(node.utxos_for_addresses(&[miner_a]).len(), 0);
        assert_eq!(node.utxos_for_addresses(&[miner_b]).len(), 5);
    }

    // Final disk restart verifies entire UTXO set and txindex match fresh replay bit-for-bit!
    {
        let node = ChainState::open_with_config(params, &dir, cfg, &mut pow).unwrap();
        assert_eq!(node.height(), 8);
        assert_eq!(node.tip_hash(), b8.header.block_hash());
        assert_eq!(node.utxos(), fork_b.utxos());
        assert_eq!(node.get_tx_location(&tx_shared_id), Some((5, 1)));
        assert_eq!(node.get_tx_location(&tx_hop2_id), None);
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Reorg-safe sighash (SPEC §4.2): a transaction signed against Fork A's UTXO at positional
/// `OutPoint(4, 0, 0)` (Alice, `BLOCK_REWARD`) MUST NOT be valid against Fork B's UTXO at the
/// EXACT SAME `OutPoint(4, 0, 0)` belonging to the SAME address (`alice_hash`) with a different
/// amount (`BLOCK_REWARD + fee`)!
#[test]
fn reorg_safe_sighash_blocks_positional_outpoint_replay_across_forks() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob_hash = [0x77u8; 32];

    // Mine 3 shared blocks on Fork A and Fork B.
    let mut fork_a = ChainState::new_in_memory(params);
    let mut fork_b = ChainState::new_in_memory(params);
    for _ in 0..3 {
        let (b, _, _) = fork_a.mine_one_block(alice_hash, &mut pow).unwrap();
        fork_b.add_block(b, &mut pow).unwrap();
    }

    // Fork A Block 4: coinbase at OutPoint(4, 0, 0) pays Alice `BLOCK_REWARD` (no fees).
    fork_a.mine_one_block(alice_hash, &mut pow).unwrap();
    fork_a.mine_one_block([0x11; 32], &mut pow).unwrap(); // height 5 so (4,0,0) matures at height 6

    // Fork B Block 4: includes a tx paying 100,000 fee -> coinbase at OutPoint(4, 0, 0) pays the
    // SAME address `alice_hash` a DIFFERENT amount (`BLOCK_REWARD + 100_000`)!
    let u_b = sorted_utxos(&fork_b, alice_hash);
    let fee_tx = alice
        .build_and_sign_tx(&[u_b[0].clone()], bob_hash, 30_000_000, 100_000)
        .unwrap();
    fork_b.add_to_mempool(fee_tx).unwrap();
    fork_b.mine_one_block(alice_hash, &mut pow).unwrap(); // height 4
    fork_b.mine_one_block([0x22; 32], &mut pow).unwrap(); // height 5

    let pos_op = OutPoint {
        height: 4,
        tx_index: 0,
        out_index: 0,
    };
    let utxo_a4 = fork_a.get_utxo(&pos_op).unwrap();
    let utxo_b4 = fork_b.get_utxo(&pos_op).unwrap();
    assert_eq!(utxo_a4.output.addr_hash, utxo_b4.output.addr_hash);
    assert_ne!(utxo_a4.output.amount, utxo_b4.output.amount);

    // Alice signs a spend of OutPoint(4, 0, 0) on Fork A.
    let tx_on_a = alice
        .build_and_sign_tx(&[(pos_op, utxo_a4)], bob_hash, 50_000_000, 100_000)
        .unwrap();
    fork_a.add_to_mempool(tx_on_a.clone()).unwrap();

    // Attempting to replay that exact signed tx on Fork B (same positional OutPoint & same owner!)
    // MUST fail SQIsign verification because `sighash` binds `utxo.txid` and `utxo.output`!
    assert!(matches!(
        fork_b.add_to_mempool(tx_on_a.clone()),
        Err(ChainError::InvalidTx(_))
    ));
    let cb6_b = Transaction::new_coinbase(6, alice_hash, BLOCK_REWARD + 200_000);
    let replay_blk = seal_custom_block(&fork_b, &mut pow, vec![cb6_b, tx_on_a], None);
    assert!(matches!(
        fork_b.add_block(replay_blk, &mut pow),
        Err(ChainError::InvalidTx(_))
    ));
}

/// Exact pruning horizon boundary for reorgs, txindex disable/re-enable backfill,
/// pruned-DB txindex rejection, corrupt redb handling, and legacy `blocks.dat` migration.
#[test]
fn pruning_exact_reorg_boundary_txindex_toggle_corrupt_db_and_legacy_migration() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();
    let miner_a = [0xa1u8; 32];
    let miner_b = [0xb2u8; 32];

    // 1. Exact pruning reorg boundary: tip = 6, keep = 3 -> pruned_below_height = 4.
    //    Fork from height 3 (fork_height + 1 == 4 == pruned_below_height) MUST SUCCEED!
    //    Fork from height 2 (fork_height + 1 == 3 < 4) MUST FAIL with PrunedReorg!
    let dir_prune = temp_dir("prune_exact_boundary");
    let mut chain_blocks = Vec::new();
    {
        let mut chain =
            ChainState::open_with_unsafe_small_prune(params, &dir_prune, 3, &mut pow).unwrap();
        for _ in 0..6 {
            let (b, _, _) = chain.mine_one_block(miner_a, &mut pow).unwrap();
            chain_blocks.push(b);
        }
        assert_eq!(chain.pruned_below_height(), 4);

        // Fork from height 2 -> fails with exact PrunedReorg { fork_height: 2, pruned_below: 4 }.
        let mut f2 = ChainState::new_in_memory(params);
        for b in &chain_blocks[..2] {
            f2.add_block(b.clone(), &mut pow).unwrap();
        }
        let (f2_b3, _, _) = f2.mine_one_block(miner_b, &mut pow).unwrap();
        assert!(matches!(
            chain.add_block(f2_b3, &mut pow),
            Err(ChainError::PrunedReorg {
                fork_height: 2,
                pruned_below: 4
            })
        ));

        // Fork from height 3 (exact boundary: height 3 itself is pruned, heights 4..=6 have undo logs!)
        let mut f3 = ChainState::new_in_memory(params);
        for b in &chain_blocks[..3] {
            f3.add_block(b.clone(), &mut pow).unwrap();
        }
        let mut f3_blocks = Vec::new();
        for _ in 0..4 {
            let (b, _, _) = f3.mine_one_block(miner_b, &mut pow).unwrap();
            f3_blocks.push(b);
        }
        for b in &f3_blocks {
            chain.add_block(b.clone(), &mut pow).unwrap();
        }
        assert_eq!(chain.height(), 7);
        assert_eq!(chain.tip_hash(), f3.tip_hash());
        assert_eq!(chain.utxos_for_addresses(&[miner_a]).len(), 3);
        assert_eq!(chain.utxos_for_addresses(&[miner_b]).len(), 4);
    }

    // Reopening a pruned DB with txindex=true (even without --prune) MUST fail with InvalidConfig.
    assert!(matches!(
        ChainState::open_with_config(
            params,
            &dir_prune,
            ChainConfig {
                prune_keep_blocks: None,
                txindex: true,
            },
            &mut pow,
        ),
        Err(ChainError::InvalidConfig(_))
    ));
    let _ = fs::remove_dir_all(&dir_prune);

    // 2. txindex disable -> mine -> re-enable triggers automatic stale-index backfill on reopen!
    let dir_txi = temp_dir("txi_toggle");
    let b2_cb_txid;
    let b3_cb_txid;
    {
        let mut c = ChainState::open_with_config(
            params,
            &dir_txi,
            ChainConfig {
                prune_keep_blocks: None,
                txindex: true,
            },
            &mut pow,
        )
        .unwrap();
        c.mine_one_block(miner_a, &mut pow).unwrap();
        let (b2, _, _) = c.mine_one_block(miner_a, &mut pow).unwrap();
        b2_cb_txid = b2.transactions[0].txid();
        assert_eq!(c.get_tx_location(&b2_cb_txid), Some((2, 0)));
    }
    {
        // Reopen WITHOUT txindex and mine block 3 (marks txindex stale).
        let mut c = ChainState::open(params, &dir_txi, &mut pow).unwrap();
        let (b3, _, _) = c.mine_one_block(miner_a, &mut pow).unwrap();
        b3_cb_txid = b3.transactions[0].txid();
        assert_eq!(c.get_tx_location(&b3_cb_txid), None);
    }
    {
        // Reopen WITH txindex -> must automatically detect stale tip and backfill block 3!
        let c = ChainState::open_with_config(
            params,
            &dir_txi,
            ChainConfig {
                prune_keep_blocks: None,
                txindex: true,
            },
            &mut pow,
        )
        .unwrap();
        assert_eq!(c.get_tx_location(&b2_cb_txid), Some((2, 0)));
        assert_eq!(c.get_tx_location(&b3_cb_txid), Some((3, 0)));
    }
    let _ = fs::remove_dir_all(&dir_txi);

    // 3. Corrupted `chain.redb` file fails cleanly with Storage error (never panics).
    let dir_corrupt = temp_dir("corrupt_redb");
    fs::write(
        dir_corrupt.join("chain.redb"),
        b"not-a-valid-redb-file-header",
    )
    .unwrap();
    assert!(matches!(
        ChainState::open(params, &dir_corrupt, &mut pow),
        Err(ChainError::Storage(StorageError::Database(_)))
    ));
    let _ = fs::remove_dir_all(&dir_corrupt);

    // 4. Legacy `blocks.dat` migration into fresh `chain.redb` preserves all blocks & UTXOs.
    let dir_legacy = temp_dir("legacy_blocks_dat");
    let mut raw_dat = Vec::new();
    let gen = genesis_block(&params);
    for blk in std::iter::once(&gen).chain(chain_blocks[..3].iter()) {
        let bytes = blk.to_bytes();
        raw_dat.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        raw_dat.extend_from_slice(&bytes);
    }
    fs::write(dir_legacy.join("blocks.dat"), &raw_dat).unwrap();
    {
        let c = ChainState::open(params, &dir_legacy, &mut pow).unwrap();
        assert_eq!(c.height(), 3);
        assert_eq!(c.tip_hash(), chain_blocks[2].header.block_hash());
        assert_eq!(c.utxos_for_addresses(&[miner_a]).len(), 3);
    }
    // Truncated legacy block body fails cleanly with I/O UnexpectedEof.
    let dir_legacy_trunc = temp_dir("legacy_trunc");
    let mut bad_dat = Vec::new();
    bad_dat.extend_from_slice(&500u32.to_le_bytes());
    bad_dat.extend_from_slice(&[0u8; 10]);
    fs::write(dir_legacy_trunc.join("blocks.dat"), &bad_dat).unwrap();
    assert!(matches!(
        ChainState::open(params, &dir_legacy_trunc, &mut pow),
        Err(ChainError::Io(_))
    ));
    // Oversized legacy length prefix (> MAX_BLOCK_SIZE) rejected before allocation.
    let dir_legacy_big = temp_dir("legacy_oversized");
    fs::write(
        dir_legacy_big.join("blocks.dat"),
        ((MAX_BLOCK_SIZE + 1) as u32).to_le_bytes(),
    )
    .unwrap();
    assert!(matches!(
        ChainState::open(params, &dir_legacy_big, &mut pow),
        Err(ChainError::BlockTooLarge(_))
    ));
    let _ = fs::remove_dir_all(&dir_legacy);
    let _ = fs::remove_dir_all(&dir_legacy_trunc);
    let _ = fs::remove_dir_all(&dir_legacy_big);
}

// ===========================================================================
// 7. NON-CANONICAL WIRE SERIALIZATION, TRAILING BYTES & CRYPTO DOMAIN SEPARATION
//    (Bitcoin Core `feature_block.py` b64a & `p2p_invalid_tx.py`)
// ===========================================================================

#[test]
fn non_canonical_varints_count_overflows_multisig_wire_and_trailing_bytes() {
    // 1. Non-canonical varint embedded in coinbase height (`[flag=1, 0x80, 0x00, ...]`).
    let mut bad_cb = vec![1u8, 0x80, 0x00, 1u8, 1u8];
    bad_cb.extend_from_slice(&[0x11; 32]);
    bad_cb.push(1);
    assert!(matches!(
        Transaction::from_bytes(&bad_cb),
        Err(CodecError::NonCanonicalVarint)
    ));

    // 2. Non-canonical varint in OutPoint height / tx_index / out_index.
    for bad_op in [
        &[0x80u8, 0x00, 0x00, 0x00][..],
        &[0x01, 0x80, 0x00, 0x00][..],
        &[0x01, 0x00, 0x80, 0x00][..],
    ] {
        let mut dec = Decoder::new(bad_op);
        assert!(matches!(
            OutPoint::decode(&mut dec),
            Err(CodecError::NonCanonicalVarint)
        ));
    }

    // 3. OutPoint tx_index > u32::MAX rejected with OutOfBounds.
    let mut enc = Encoder::new();
    enc.write_varint(1);
    enc.write_varint((u32::MAX as u64) + 1);
    enc.write_varint(0);
    assert!(matches!(
        OutPoint::decode(&mut Decoder::new(enc.as_slice())),
        Err(CodecError::OutOfBounds(_))
    ));

    // 4. Block tx_count > 10_000 and Transaction input/output/auth counts > MAX_TX_IO (1024).
    let mut blk_too_many = vec![0u8; BlockHeader::BYTE_LEN];
    let mut vc = Encoder::new();
    vc.write_varint(10_001);
    blk_too_many.extend_from_slice(vc.as_slice());
    assert!(matches!(
        Block::from_bytes(&blk_too_many),
        Err(CodecError::OutOfBounds(_))
    ));

    let mut tx_too_many_in = Encoder::new();
    tx_too_many_in.write_u8(0);
    tx_too_many_in.write_varint((MAX_TX_IO as u64) + 1);
    assert!(matches!(
        Transaction::from_bytes(tx_too_many_in.as_slice()),
        Err(CodecError::OutOfBounds(_))
    ));

    // 5. TxAuth::Multisig wire edge cases: m != threshold, duplicate/unsorted pubkeys,
    //    duplicate/unsorted signer_idx, signer_idx == n.
    let pk1 = [0x10u8; PK_LEN];
    let pk2 = [0x20u8; PK_LEN];
    let sig = [0xaa; SIG_LEN];
    let encode_raw_ms = |t: u8, pks: &[[u8; PK_LEN]], m: u8, sigs: &[(u8, [u8; SIG_LEN])]| {
        let mut e = Encoder::new();
        e.write_u8(ADDR_VERSION_MULTISIG_SQISIGN_L1);
        e.write_u8(t);
        e.write_u8(pks.len() as u8);
        for pk in pks {
            e.write_bytes(pk);
        }
        e.write_u8(m);
        for (idx, s) in sigs {
            e.write_u8(*idx);
            e.write_bytes(s);
        }
        e.into_bytes()
    };

    // Short buffer for m < threshold triggers early pre-alloc UnexpectedEof guard.
    let short_m = encode_raw_ms(2, &[pk1, pk2], 1, &[(0, sig)]);
    assert!(matches!(
        TxAuth::decode(&mut Decoder::new(&short_m)),
        Err(CodecError::UnexpectedEof)
    ));
    // With sufficient remaining bytes to pass the pre-alloc guard, m < threshold hits OutOfBounds.
    let mut padded_short_m = short_m;
    padded_short_m.extend_from_slice(&[0u8; 1 + SIG_LEN]);

    for bad_ms in [
        // m < threshold (1 != 2) with enough bytes to reach m check
        padded_short_m,
        // m > threshold (3 != 2)
        encode_raw_ms(2, &[pk1, pk2], 3, &[(0, sig), (1, sig), (1, sig)]),
        // duplicate pubkeys
        encode_raw_ms(1, &[pk1, pk1], 1, &[(0, sig)]),
        // descending pubkeys
        encode_raw_ms(1, &[pk2, pk1], 1, &[(0, sig)]),
        // duplicate signer_idx
        encode_raw_ms(2, &[pk1, pk2], 2, &[(0, sig), (0, sig)]),
        // descending signer_idx
        encode_raw_ms(2, &[pk1, pk2], 2, &[(1, sig), (0, sig)]),
        // signer_idx == n (out of bounds)
        encode_raw_ms(1, &[pk1, pk2], 1, &[(2, sig)]),
    ] {
        assert!(matches!(
            TxAuth::decode(&mut Decoder::new(&bad_ms)),
            Err(CodecError::OutOfBounds(_))
        ));
    }

    // 6. TxBump (> MAX_RBF_SHRINK_PROOFS, trailing bytes) & DoubleSpendProof trailing bytes.
    let sample_tx = Transaction::new_coinbase(1, [0x11; 32], BLOCK_REWARD);
    let bump = TxBump {
        tx: sample_tx.clone(),
        shrink_proofs: vec![RbfShrinkProof {
            old_txid: [0x22; 32],
            auth: TxAuth::single_sig(pk1, sig),
        }],
    };
    let mut bump_bytes = bump.to_bytes();
    assert_eq!(TxBump::from_bytes(&bump_bytes).unwrap(), bump);
    bump_bytes.push(0x00);
    assert!(matches!(
        TxBump::from_bytes(&bump_bytes),
        Err(CodecError::TrailingBytes(1))
    ));

    let mut too_many_proofs = Encoder::new();
    sample_tx.encode(&mut too_many_proofs);
    too_many_proofs.write_varint((MAX_RBF_SHRINK_PROOFS as u64) + 1);
    assert!(matches!(
        TxBump::from_bytes(too_many_proofs.as_slice()),
        Err(CodecError::OutOfBounds(_))
    ));

    let dsp = DoubleSpendProof {
        outpoint: OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        },
        original_txid: [0x33; 32],
        conflicting_tx: sample_tx,
    };
    let mut dsp_bytes = dsp.to_bytes();
    assert_eq!(DoubleSpendProof::from_bytes(&dsp_bytes).unwrap(), dsp);
    dsp_bytes.push(0x42);
    assert!(matches!(
        DoubleSpendProof::from_bytes(&dsp_bytes),
        Err(CodecError::TrailingBytes(1))
    ));
}

/// Non-SUF-CMA witness malleability (two distinct valid SQIsign / 2-of-3 cosigner witnesses for
/// the exact same `txid`), cross-domain signature replay rejection (`scruple-rbf-shrink-v1` vs
/// `scruple-sighash-v1`), and Bech32m vs Bech32/padding strictness.
#[test]
fn witness_malleability_domain_separation_and_bech32m_strictness() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();
    let mut chain = ChainState::new_in_memory(params);

    let (c1, _) = Wallet::create_new();
    let (c2, _) = Wallet::create_new();
    let (c3, _) = Wallet::create_new();
    let desc = MultisigDescriptor::new(
        2,
        vec![
            c1.keys[0].pubkey_bytes().unwrap(),
            c2.keys[0].pubkey_bytes().unwrap(),
            c3.keys[0].pubkey_bytes().unwrap(),
        ],
    )
    .unwrap();
    let vault_hash = desc.addr_hash().unwrap();

    for _ in 0..3 {
        chain
            .mine_one_block_to(ADDR_VERSION_MULTISIG_SQISIGN_L1, vault_hash, &mut pow)
            .unwrap();
    }
    let u = sorted_utxos(&chain, vault_hash);

    // 1. Two distinct valid 2-of-3 witnesses: cosigners (c1, c2) vs (c2, c3) for the exact same body!
    let mut p_12 = PartialTx::propose(
        desc.clone(),
        &[u[0].clone()],
        ADDR_VERSION_SQISIGN_L1,
        [0x88; 32],
        40_000_000,
        100_000,
    )
    .unwrap();
    let mut p_23 = p_12.clone();
    p_12.sign_with_wallet(&c1).unwrap();
    p_12.sign_with_wallet(&c2).unwrap();
    p_23.sign_with_wallet(&c2).unwrap();
    p_23.sign_with_wallet(&c3).unwrap();

    let tx_12 = p_12.finalize().unwrap();
    let tx_23 = p_23.finalize().unwrap();
    assert_eq!(tx_12.txid(), tx_23.txid(), "txid must exclude auth");
    assert_ne!(tx_12.wtxid(), tx_23.wtxid(), "wtxid must commit to auth");
    assert_ne!(tx_12, tx_23);

    // Both valid alternate witnesses are accepted idempotently by mempool!
    let (id1, fee1) = chain.add_to_mempool(tx_12).unwrap();
    let (id2, fee2) = chain.add_to_mempool(tx_23.clone()).unwrap();
    assert_eq!((id1, fee1), (id2, fee2));
    assert_eq!(chain.mempool_len(), 1);

    // 2. Cross-domain replay: a valid SQIsign signature over `rbf_shrink_sighash` MUST NOT verify
    //    over a spend `sighash` (and vice versa).
    let (alice, _) = Wallet::create_new();
    let alice_pk = alice.keys[0].pubkey_bytes().unwrap();
    let alice_sk = alice.keys[0].secret_key_bytes().unwrap();
    let alice_hash = alice.keys[0].addr_hash().unwrap();

    let rbf_digest = rbf_shrink_sighash(&id1, &[0x99; 32]);
    let spend_digest = tx_23.sighash(&[u[0].1.clone()]);
    assert_ne!(rbf_digest, spend_digest);
    let rbf_sig = sign_message(&alice_sk, &rbf_digest).unwrap();
    verify_signature(&alice_pk, &rbf_digest, &rbf_sig).unwrap();
    assert!(verify_signature(&alice_pk, &spend_digest, &rbf_sig).is_err());

    // 1-of-1 v2 multisig address hash is domain-separated from v1 single-sig address hash.
    assert_ne!(multisig_address_hash(1, &[alice_pk]).unwrap(), alice_hash);

    // 3. Bech32m strictness: BIP-173 Bech32 (constant = 1) checksum MUST be rejected (only BIP-350
    //    Bech32m is valid), and invalid characters / empty / wrong-length strings must be rejected.
    let valid_bech32m =
        format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &alice_hash);
    assert_eq!(
        parse_address(&valid_bech32m).unwrap(),
        (ADDR_VERSION_SQISIGN_L1, alice_hash)
    );
    // Construct a BIP-173 Bech32 (constant 1 instead of 0x2bc830a3) encoding of the exact same data:
    let bech32_invalid = {
        const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        const GEN: [u32; 5] = [
            0x3b6a_57b2,
            0x2650_8e6d,
            0x1ea1_19fa,
            0x3d42_33dd,
            0x2a14_62b3,
        ];
        let polymod = |vals: &[u8]| -> u32 {
            let mut chk = 1u32;
            for &v in vals {
                let top = chk >> 25;
                chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
                for (i, &g) in GEN.iter().enumerate() {
                    if ((top >> i) & 1) != 0 {
                        chk ^= g;
                    }
                }
            }
            chk
        };
        let sep = valid_bech32m.rfind('1').unwrap();
        let hrp = &valid_bech32m[..sep];
        let payload_chars = &valid_bech32m[sep + 1..valid_bech32m.len() - 6];
        let data: Vec<u8> = payload_chars
            .bytes()
            .map(|b| CHARSET.iter().position(|&c| c == b).unwrap() as u8)
            .collect();
        let mut vals = Vec::new();
        for b in hrp.bytes() {
            vals.push(b >> 5);
        }
        vals.push(0);
        for b in hrp.bytes() {
            vals.push(b & 31);
        }
        vals.extend_from_slice(&data);
        vals.extend_from_slice(&[0u8; 6]);
        let pm = polymod(&vals) ^ 1; // BIP-173 constant = 1 (NOT Bech32m!)
        let mut s = format!("{hrp}1{payload_chars}");
        for i in 0..6 {
            s.push(CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
        }
        s
    };
    assert!(
        parse_address(&bech32_invalid).is_err(),
        "BIP-173 Bech32 checksum must be rejected; only BIP-350 Bech32m is valid"
    );
    assert!(parse_address("").is_err());
    assert!(parse_address("xsl1").is_err());
    assert!(parse_address("xsl1qqqqqqq").is_err());

    // Sanity check: confirm DUST_FLOOR > CONSENSUS_MIN_OUTPUT and MIN_RELAY_FEE_PER_BYTE >= 1.
    const {
        assert!(DUST_FLOOR > CONSENSUS_MIN_OUTPUT);
        assert!(MIN_RELAY_FEE_PER_BYTE >= 1);
    }

    // Non-zero trailing padding bits in Bech32m payload (valid BIP-350 checksum, but last 4 padding
    // bits of the 52nd 5-bit word are non-zero) MUST be rejected!
    let nonzero_pad_bech32m = {
        const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        const BECH32M_CONST: u32 = 0x2bc8_30a3;
        const GEN: [u32; 5] = [
            0x3b6a_57b2,
            0x2650_8e6d,
            0x1ea1_19fa,
            0x3d42_33dd,
            0x2a14_62b3,
        ];
        let polymod = |vals: &[u8]| -> u32 {
            let mut chk = 1u32;
            for &v in vals {
                let top = chk >> 25;
                chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
                for (i, &g) in GEN.iter().enumerate() {
                    if ((top >> i) & 1) != 0 {
                        chk ^= g;
                    }
                }
            }
            chk
        };
        let sep = valid_bech32m.rfind('1').unwrap();
        let hrp = &valid_bech32m[..sep];
        let payload_chars = &valid_bech32m[sep + 1..valid_bech32m.len() - 6];
        let mut data: Vec<u8> = payload_chars
            .bytes()
            .map(|b| CHARSET.iter().position(|&c| c == b).unwrap() as u8)
            .collect();
        // Flip the LSB (padding bit) of the final 5-bit word (52*5 = 260 = 256 + 4 pad bits).
        *data.last_mut().unwrap() ^= 0x01;
        let mut vals = Vec::new();
        for b in hrp.bytes() {
            vals.push(b >> 5);
        }
        vals.push(0);
        for b in hrp.bytes() {
            vals.push(b & 31);
        }
        vals.extend_from_slice(&data);
        vals.extend_from_slice(&[0u8; 6]);
        let pm = polymod(&vals) ^ BECH32M_CONST;
        let mut s = format!("{hrp}1");
        for d in data {
            s.push(CHARSET[d as usize] as char);
        }
        for i in 0..6 {
            s.push(CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
        }
        s
    };
    assert!(
        parse_address(&nonzero_pad_bech32m).is_err(),
        "Bech32m address with non-zero trailing padding bits must be rejected"
    );
}

/// Bitcoin Core heaviest-chain fork choice: a SHORTER chain (height 2, fast timestamps -> harder
/// LWMA target -> higher cumulative work) MUST displace a LONGER chain (height 4, slow timestamps
/// -> easier LWMA targets -> lower cumulative work), cleanly truncating stale heights 3 & 4 from
/// `ACTIVE_HEIGHT_TABLE`, `BEST_HEADER_HEIGHT_TABLE`, `headers_range`, and `block_locator`, and
/// persisting identically across disk restart!
#[test]
fn shorter_heavier_lwma_reorg_truncates_height_tables_and_persists_cleanly() {
    let dir = temp_dir("shorter_heavier_reorg");
    let mut params = NetworkParams::for_network(Network::Devnet);
    let base_ts = now_unix_secs() - 20_000;
    params.genesis_timestamp = base_ts;

    let mut pow = RandomXEngine::new();
    let miner_slow = [0x1au8; 32];
    let miner_fast = [0x2bu8; 32];

    // Slow Fork A: 4 blocks spaced 1800s apart -> LWMA relaxes 2x each block (work: 16+8+4+2 = 30).
    let mut chain_slow = ChainState::new_in_memory(params);
    let mut slow_blocks = Vec::new();
    for h in 1..=4u64 {
        let cb = Transaction::new_coinbase(h, miner_slow, BLOCK_REWARD);
        let blk = seal_custom_block(&chain_slow, &mut pow, vec![cb], Some(base_ts + h * 1_800));
        chain_slow.add_block(blk.clone(), &mut pow).unwrap();
        slow_blocks.push(blk);
    }
    let slow_work = chain_slow.tip_entry().cum_work;

    // Fast Fork B: 2 blocks spaced 1s apart -> LWMA tightens 2x on block 2 (work: 16+32 = 48 > 30!).
    let mut chain_fast = ChainState::new_in_memory(params);
    let mut fast_blocks = Vec::new();
    for h in 1..=2u64 {
        let cb = Transaction::new_coinbase(h, miner_fast, BLOCK_REWARD);
        let blk = seal_custom_block(&chain_fast, &mut pow, vec![cb], Some(base_ts + h));
        chain_fast.add_block(blk.clone(), &mut pow).unwrap();
        fast_blocks.push(blk);
    }
    let fast_work = chain_fast.tip_entry().cum_work;
    assert!(
        fast_work > slow_work,
        "precondition: 2-block fast chain ({fast_work:?}) must outweigh 4-block slow chain ({slow_work:?})"
    );

    let cfg = ChainConfig {
        prune_keep_blocks: None,
        txindex: true,
    };
    let slow_b4_cb = slow_blocks[3].transactions[0].txid();
    let fast_b2_cb = fast_blocks[1].transactions[0].txid();

    // Connect slow 4-block chain, then feed fast 2-block chain -> height drops 4 -> 2!
    {
        let mut node = ChainState::open_with_config(params, &dir, cfg, &mut pow).unwrap();
        for b in &slow_blocks {
            assert!(node.add_block(b.clone(), &mut pow).unwrap().1);
        }
        assert_eq!(node.height(), 4);
        assert_eq!(node.header_height(), 4);
        assert_eq!(node.get_tx_location(&slow_b4_cb), Some((4, 0)));

        // Fast block 1 (work 17 <= 31) stays side branch.
        assert_eq!(
            node.add_block(fast_blocks[0].clone(), &mut pow).unwrap(),
            (1, false)
        );
        assert_eq!(node.height(), 4);

        // Fast block 2 (work 49 > 31) triggers shorter-but-heavier reorg from height 4 -> height 2!
        assert_eq!(
            node.add_block(fast_blocks[1].clone(), &mut pow).unwrap(),
            (2, true)
        );
        assert_eq!(node.height(), 2);
        assert_eq!(node.header_height(), 2);
        assert_eq!(node.tip_hash(), fast_blocks[1].header.block_hash());
        assert_eq!(node.best_header_hash(), fast_blocks[1].header.block_hash());

        // Stale heights 3 & 4 MUST be purged from active height index, headers_range, and locators!
        assert_eq!(node.hash_at_height(3), None);
        assert_eq!(node.hash_at_height(4), None);
        assert!(node.get_block_by_height(3).is_none());
        assert!(node.get_block_by_height(4).is_none());
        assert_eq!(node.headers_range(0, 100).len(), 3); // heights 0, 1, 2
        assert_eq!(node.block_locator()[0], fast_blocks[1].header.block_hash());
        assert_eq!(node.header_locator()[0], fast_blocks[1].header.block_hash());
        assert!(node.missing_blocks_on_best_header_chain(10).is_empty());

        // UTXOs and txindex reflect only the 2 fast blocks.
        assert_eq!(node.utxo_count(), 2);
        assert_eq!(node.utxos_for_addresses(&[miner_slow]).len(), 0);
        assert_eq!(node.utxos_for_addresses(&[miner_fast]).len(), 2);
        assert_eq!(node.get_tx_location(&slow_b4_cb), None);
        assert_eq!(node.get_tx_location(&fast_b2_cb), Some((2, 0)));
    }

    // Reopen from disk and verify shorter-but-heavier tip & truncated tables survived atomically!
    {
        let node = ChainState::open_with_config(params, &dir, cfg, &mut pow).unwrap();
        assert_eq!(node.height(), 2);
        assert_eq!(node.header_height(), 2);
        assert_eq!(node.tip_hash(), fast_blocks[1].header.block_hash());
        assert_eq!(node.best_header_hash(), fast_blocks[1].header.block_hash());
        assert_eq!(node.hash_at_height(3), None);
        assert_eq!(node.hash_at_height(4), None);
        assert_eq!(node.headers_range(0, 100).len(), 3);
        assert_eq!(node.utxo_count(), 2);
        assert_eq!(node.get_tx_location(&slow_b4_cb), None);
        assert_eq!(node.get_tx_location(&fast_b2_cb), Some((2, 0)));
    }

    let _ = fs::remove_dir_all(&dir);
}

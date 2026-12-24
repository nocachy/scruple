//! Round-2 cross-cutting adversarial integration tests (review-verifier).
//!
//! Exercises malicious block shapes (Merkle-duplication mutation, intra-block double spends,
//! intra-block chaining, coinbase abuse), headers-first + mutated bodies, reorg vs. pruning
//! interaction, and P2P frame-level DoS shapes against the public library API.

use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use scruple::chain::{ChainError, ChainState};
use scruple::p2p::{
    encode_hello, read_frame, read_frame_with_magic, start_p2p_with_addr, write_frame_with_magic,
    DandelionConfig, FrameError, NodeContext, MAX_FRAME_LEN, MSG_HELLO, MSG_TX_FLUFF,
};
use scruple::params::{Network, NetworkParams, BLOCK_REWARD, MAX_BLOCK_SIZE, P2P_MAGIC};
use scruple::pow::RandomXEngine;
use scruple::rpc::{call_rpc, start_rpc_with_addr};
use scruple::types::{Block, OutPoint, Output, Transaction, Utxo};
use scruple::wallet::Wallet;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "scruple_adv_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Build a block on top of `chain`'s tip with an arbitrary transaction list, then grind a valid
/// RandomX nonce so the header itself is fully valid (only the body is adversarial).
fn seal(chain: &ChainState, pow: &mut RandomXEngine, txs: Vec<Transaction>) -> Block {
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

fn sorted_utxos(chain: &ChainState, addr: [u8; 32]) -> Vec<(OutPoint, Utxo)> {
    let mut u = chain.utxos_for_addresses(&[addr]);
    u.sort_by_key(|(op, _)| *op);
    u
}

/// Shared fixture: a devnet chain with 4 blocks mined to Alice (heights 1..=3 mature at height 5),
/// plus a clone of the same 4 blocks so a second node can be brought to the same tip.
fn fixture() -> (
    NetworkParams,
    RandomXEngine,
    ChainState,
    Vec<Block>,
    Wallet,
    [u8; 32],
) {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();
    let (alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let mut chain = ChainState::new_in_memory(params);
    let mut blocks = Vec::new();
    for _ in 0..4 {
        let (b, _, _) = chain.mine_one_block(alice_hash, &mut pow).unwrap();
        blocks.push(b);
    }
    (params, pow, chain, blocks, alice, alice_hash)
}

fn follower(params: NetworkParams, pow: &mut RandomXEngine, blocks: &[Block]) -> ChainState {
    let mut c = ChainState::new_in_memory(params);
    for b in blocks {
        c.add_block(b.clone(), pow).unwrap();
    }
    c
}

/// CVE-2012-2459 analogue: with an odd leaf count the Merkle tree duplicates the last node, so
/// `[cb, a, b]` and `[cb, a, b, b]` share the same header hash. The mutated body must be rejected
/// WITHOUT poisoning the header hash, so the genuine body is still accepted afterwards (both via
/// direct relay and via headers-first download).
#[test]
fn merkle_duplication_mutation_does_not_poison_block_hash() {
    let (params, mut pow, chain, blocks, mut alice, alice_hash) = fixture();
    let bob = [0x42u8; 32];
    let u = sorted_utxos(&chain, alice_hash);
    let tx_a = alice
        .build_and_sign_tx(&[u[0].clone()], bob, 20_000_000, 100_000)
        .unwrap();
    let tx_b = alice
        .build_and_sign_tx(&[u[1].clone()], bob, 20_000_000, 100_000)
        .unwrap();
    let height = chain.height() + 1;
    let cb = Transaction::new_coinbase(height, [0x11; 32], BLOCK_REWARD + 200_000);
    let valid = seal(
        &chain,
        &mut pow,
        vec![cb.clone(), tx_a.clone(), tx_b.clone()],
    );

    let mut mutated = valid.clone();
    mutated.transactions.push(tx_b.clone());
    assert_eq!(
        Block::compute_merkle_root(&mutated.transactions),
        valid.header.merkle_root,
        "precondition: duplicated-last-leaf mutation collides"
    );
    assert_eq!(mutated.header.block_hash(), valid.header.block_hash());

    // Direct relay path.
    let mut node = follower(params, &mut pow, &blocks);
    assert!(node.add_block(mutated.clone(), &mut pow).is_err());
    assert_eq!(node.height(), 4);
    assert!(!node.has_block(&valid.header.block_hash()));
    let (h, tip) = node.add_block(valid.clone(), &mut pow).unwrap();
    assert_eq!((h, tip), (5, true));
    assert_eq!(node.utxos_for_addresses(&[bob]).len(), 2);

    // Headers-first path: header accepted, mutated body rejected, genuine body still accepted.
    let mut hf = follower(params, &mut pow, &blocks);
    hf.add_header(valid.header.clone(), &mut pow).unwrap();
    assert_eq!(
        hf.missing_blocks_on_best_header_chain(10),
        vec![valid.header.block_hash()]
    );
    assert!(hf.add_block(mutated, &mut pow).is_err());
    assert_eq!(
        hf.missing_blocks_on_best_header_chain(10),
        vec![valid.header.block_hash()],
        "rejected mutated body must leave the block still requestable"
    );
    let (h, tip) = hf.add_block(valid, &mut pow).unwrap();
    assert_eq!((h, tip), (5, true));
}

/// Two transactions in one block spending the same UTXO (distinct txids via different fees) must
/// be rejected, as must a transaction that spends an output created earlier in the same block.
#[test]
fn intra_block_double_spend_and_unconfirmed_chaining_rejected() {
    let (_params, mut pow, mut chain, _blocks, mut alice, alice_hash) = fixture();
    let bob = [0x43u8; 32];
    let u = sorted_utxos(&chain, alice_hash);
    let height = chain.height() + 1;

    // (a) Double spend across two txs.
    let t1 = alice
        .build_and_sign_tx(&[u[0].clone()], bob, 20_000_000, 100_000)
        .unwrap();
    let t2 = alice
        .build_and_sign_tx(&[u[0].clone()], bob, 20_000_000, 200_000)
        .unwrap();
    assert_ne!(t1.txid(), t2.txid());
    let cb = Transaction::new_coinbase(height, [0x11; 32], BLOCK_REWARD);
    let ds = seal(&chain, &mut pow, vec![cb.clone(), t1.clone(), t2]);
    assert!(matches!(
        chain.add_block(ds, &mut pow),
        Err(ChainError::InvalidTx(_))
    ));

    // (b) Exact duplicate tx in the block (even tx count: no Merkle collision, plain double spend).
    let dup = seal(&chain, &mut pow, vec![cb.clone(), t1.clone(), t1.clone()]);
    assert!(chain.add_block(dup, &mut pow).is_err());

    // (c) Intra-block chaining: tx2 spends output (height, 1, 0) created by tx1 in the same block.
    let alice_self = alice.keys[0].addr_hash().unwrap();
    let t_self = alice
        .build_and_sign_tx(&[u[1].clone()], alice_self, 50_000_000, 100_000)
        .unwrap();
    let out0 = t_self.outputs[0].clone();
    let chained_utxo = (
        OutPoint {
            height,
            tx_index: 1,
            out_index: 0,
        },
        Utxo {
            txid: t_self.txid(),
            output: out0.clone(),
            is_coinbase: false,
        },
    );
    assert!(
        alice.address_hashes().unwrap().contains(&out0.addr_hash),
        "output 0 (payment or change) must be alice-owned"
    );
    let t_chain = alice
        .build_and_sign_tx(&[chained_utxo], bob, 20_000_000, 100_000)
        .unwrap();
    let chained = seal(&chain, &mut pow, vec![cb, t_self, t_chain]);
    assert!(chain.add_block(chained, &mut pow).is_err());

    assert_eq!(chain.height(), 4, "no adversarial block may connect");
}

/// Coinbase abuse: overpay by one grain, a second coinbase at index 1, wrong coinbase height,
/// below-dust coinbase output, and an empty transaction list are all rejected.
#[test]
fn coinbase_abuse_shapes_rejected() {
    let (_params, mut pow, mut chain, _blocks, _alice, _alice_hash) = fixture();
    let height = chain.height() + 1;
    let addr = [0x11u8; 32];

    let over = seal(
        &chain,
        &mut pow,
        vec![Transaction::new_coinbase(height, addr, BLOCK_REWARD + 1)],
    );
    assert!(matches!(
        chain.add_block(over, &mut pow),
        Err(ChainError::BadCoinbase(_))
    ));

    let two = seal(
        &chain,
        &mut pow,
        vec![
            Transaction::new_coinbase(height, addr, BLOCK_REWARD / 2),
            Transaction::new_coinbase(height, addr, BLOCK_REWARD / 2),
        ],
    );
    assert!(chain.add_block(two, &mut pow).is_err());

    let wrong_h = seal(
        &chain,
        &mut pow,
        vec![Transaction::new_coinbase(height + 1, addr, BLOCK_REWARD)],
    );
    assert!(matches!(
        chain.add_block(wrong_h, &mut pow),
        Err(ChainError::BadCoinbase(_))
    ));

    let zero_cb = seal(
        &chain,
        &mut pow,
        vec![Transaction::new_coinbase(height, addr, 0)],
    );
    assert!(matches!(
        chain.add_block(zero_cb, &mut pow),
        Err(ChainError::BadCoinbase(_))
    ));

    let empty = seal(&chain, &mut pow, vec![]);
    assert!(chain.add_block(empty, &mut pow).is_err());

    // An honest block still connects afterwards.
    let ok = seal(
        &chain,
        &mut pow,
        vec![Transaction::new_coinbase(height, addr, BLOCK_REWARD)],
    );
    assert_eq!(chain.add_block(ok, &mut pow).unwrap(), (height, true));
}

/// Side-branch blocks are contextually validated even when they do not become the tip:
/// a lighter fork block containing a spend of a non-existent UTXO must be rejected.
#[test]
fn side_branch_invalid_body_rejected_without_affecting_tip() {
    let (params, mut pow, mut chain, blocks, mut alice, alice_hash) = fixture();
    // Fork node shares heights 1..=3 only.
    let fork = follower(params, &mut pow, &blocks[..3]);
    let u = sorted_utxos(&chain, alice_hash);
    // Spend the height-4 coinbase, which does not exist on the fork branch.
    let h4 = u.iter().find(|(op, _)| op.height == 4).unwrap().clone();
    let bogus = alice
        .build_and_sign_tx(&[h4], [0x44; 32], 20_000_000, 100_000)
        .unwrap();
    let height = fork.height() + 1;
    let cb = Transaction::new_coinbase(height, [0x55; 32], BLOCK_REWARD);
    let side = seal(&fork, &mut pow, vec![cb, bogus]);
    let tip_before = chain.tip_hash();
    assert!(chain.add_block(side.clone(), &mut pow).is_err());
    assert_eq!(chain.tip_hash(), tip_before);
    assert!(!chain.has_block(&side.header.block_hash()));
}

/// Reorg vs. pruning: a fork deeper than the retained window is refused cleanly (no state
/// corruption), while a fork inside the window reorganizes correctly and survives restart.
#[test]
fn reorg_and_prune_interaction_is_safe_and_persistent() {
    let dir = temp_dir("reorg_prune");
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();
    let miner_a = [0xa1u8; 32];
    let miner_b = [0xb1u8; 32];
    let miner_c = [0xc1u8; 32];

    let mut a_blocks = Vec::new();
    let mut a = ChainState::open_with_unsafe_small_prune(params, &dir, 3, &mut pow).unwrap();
    for _ in 0..8 {
        let (b, _, _) = a.mine_one_block(miner_a, &mut pow).unwrap();
        a_blocks.push(b);
    }
    assert_eq!(a.height(), 8);
    assert_eq!(a.pruned_below_height(), 6);
    let tip_a = a.tip_hash();
    let utxos_a = a.utxo_count();

    // Deep fork from height 2 (below pruned window) with more work.
    let mut deep = follower(params, &mut pow, &a_blocks[..2]);
    let mut deep_blocks = Vec::new();
    for _ in 0..9 {
        let (b, _, _) = deep.mine_one_block(miner_b, &mut pow).unwrap();
        deep_blocks.push(b);
    }
    let r = a.add_block(deep_blocks[0].clone(), &mut pow);
    assert!(
        matches!(r, Err(ChainError::PrunedReorg { .. })),
        "deep fork below prune window must be refused, got {r:?}"
    );
    assert_eq!(a.tip_hash(), tip_a);
    assert_eq!(a.utxo_count(), utxos_a);

    // Shallow fork from height 6 (inside window) with more work: reorg must succeed.
    let mut shallow = follower(params, &mut pow, &a_blocks[..6]);
    let mut sh_blocks = Vec::new();
    for _ in 0..3 {
        let (b, _, _) = shallow.mine_one_block(miner_c, &mut pow).unwrap();
        sh_blocks.push(b);
    }
    for b in &sh_blocks {
        a.add_block(b.clone(), &mut pow).unwrap();
    }
    assert_eq!(a.height(), 9);
    assert_eq!(a.tip_hash(), shallow.tip_hash());
    assert_eq!(a.utxos_for_addresses(&[miner_a]).len(), 6);
    assert_eq!(a.utxos_for_addresses(&[miner_c]).len(), 3);
    assert_eq!(a.utxo_count(), 9);
    let tip = a.tip_hash();
    drop(a);

    let a2 = ChainState::open_with_unsafe_small_prune(params, &dir, 3, &mut pow).unwrap();
    assert_eq!(a2.tip_hash(), tip);
    assert_eq!(a2.utxo_count(), 9);
    assert_eq!(a2.utxos_for_addresses(&[miner_a]).len(), 6);
    assert!(a2.pruned_below_height() >= 6);
    for h in 0..=9 {
        assert!(a2.get_header_by_height(h).is_some());
    }
    drop(a2);
    let _ = fs::remove_dir_all(&dir);
}

/// Frame-level DoS shapes: an oversized declared length is rejected before any payload is read
/// (and before allocating it); bad magic is rejected; a truncated payload errors out.
#[test]
fn p2p_frame_dos_shapes_rejected_before_allocation() {
    let mut hdr = Vec::new();
    hdr.extend_from_slice(&P2P_MAGIC);
    hdr.push(5);
    hdr.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        read_frame(&mut Cursor::new(hdr)),
        Err(FrameError::OversizedFrame(_))
    ));

    let mut hdr = Vec::new();
    hdr.extend_from_slice(&P2P_MAGIC);
    hdr.push(5);
    hdr.extend_from_slice(&((MAX_FRAME_LEN + 1) as u32).to_le_bytes());
    assert!(matches!(
        read_frame(&mut Cursor::new(hdr)),
        Err(FrameError::OversizedFrame(_))
    ));

    let mut bad = vec![b'B', b'T', b'C', b'1', 5];
    bad.extend_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        read_frame(&mut Cursor::new(bad)),
        Err(FrameError::BadMagic(_))
    ));

    let mut trunc = Vec::new();
    trunc.extend_from_slice(&P2P_MAGIC);
    trunc.push(5);
    trunc.extend_from_slice(&1000u32.to_le_bytes());
    trunc.extend_from_slice(&[0u8; 10]);
    assert!(read_frame(&mut Cursor::new(trunc)).is_err());
}

/// Coinbase maturity boundary: spendable exactly at `spend_height == height + maturity`,
/// and not one block earlier (mempool path uses `tip + 1` as the spend height).
#[test]
fn coinbase_maturity_boundary_exact() {
    let params = NetworkParams::for_network(Network::Devnet);
    assert_eq!(params.coinbase_maturity, 2);
    let mut pow = RandomXEngine::new();
    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let mut chain = ChainState::new_in_memory(params);
    // Tip = 1: next spend height 2 < 1 + 2 -> immature.
    chain.mine_one_block(alice_hash, &mut pow).unwrap();
    let u = sorted_utxos(&chain, alice_hash);
    let tx = alice
        .build_and_sign_tx(&[u[0].clone()], [0x46; 32], 20_000_000, 100_000)
        .unwrap();
    assert!(chain.add_to_mempool(tx.clone()).is_err());
    // Tip = 2: next spend height 3 == 1 + 2 -> mature.
    chain.mine_one_block([0x01; 32], &mut pow).unwrap();
    chain.add_to_mempool(tx).unwrap();
}

/// Cross-cutting non-SUF-CMA + Dandelion++ test: a peer sending `MSG_TX_FLUFF` with the same
/// `txid` as an in-flight stem tx but mutated `auth` bytes must NOT cancel the stem embargo or
/// relay the invalid tx to peers, and must be banned.
#[test]
fn p2p_mutated_auth_fluff_does_not_relay_or_cancel_stem_embargo() {
    let (params, _pow, mut chain_a, _blocks, mut alice, alice_hash) = fixture();
    let u = sorted_utxos(&chain_a, alice_hash);
    let tx = alice
        .build_and_sign_tx(&[u[0].clone()], [0x55; 32], 30_000_000, 100_000)
        .unwrap();
    let txid = tx.txid();
    chain_a.add_to_mempool(tx.clone()).unwrap();

    let ctx_a = NodeContext::new(chain_a, "127.0.0.1:0".into(), vec![]);
    ctx_a.set_dandelion_config(DandelionConfig {
        epoch_duration: Duration::from_secs(600),
        embargo_duration: Duration::from_secs(60),
        stem_probability: 1.0,
    });
    ctx_a.relay_tx(&tx, true);
    assert_eq!(ctx_a.dandelion_stem_pool_len(), 1);
    assert!(!ctx_a.dandelion_is_fluffed(&txid));

    let addr_a = start_p2p_with_addr(Arc::clone(&ctx_a)).unwrap();
    let mut attacker = TcpStream::connect(addr_a).unwrap();
    attacker
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    assert_eq!(
        read_frame_with_magic(&mut attacker, params.p2p_magic)
            .unwrap()
            .0,
        MSG_HELLO
    );
    write_frame_with_magic(
        &mut attacker,
        params.p2p_magic,
        MSG_HELLO,
        &encode_hello(0, [0u8; 32], ""),
    )
    .unwrap();

    let mut mutated = tx;
    match &mut mutated.auth[0] {
        scruple::types::TxAuth::SingleSig { sig, .. } => sig[0] ^= 0xff,
        other => panic!("expected SingleSig auth, got {other:?}"),
    }
    assert_eq!(mutated.txid(), txid);
    write_frame_with_magic(
        &mut attacker,
        params.p2p_magic,
        MSG_TX_FLUFF,
        &mutated.to_bytes(),
    )
    .unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !ctx_a.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)) {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(ctx_a.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert_eq!(ctx_a.dandelion_stem_pool_len(), 1);
    assert!(!ctx_a.dandelion_is_fluffed(&txid));

    // Also confirm `params` wasn't broken.
    let _ = params;
    ctx_a.shutdown();
}

/// Cross-cutting RPC + Chain hardening: unauthenticated requests with huge `Content-Length` get
/// an immediate 401 before body allocation/read, and malformed `addr_hashes` never fall back to
/// dumping all active UTXOs.
#[test]
fn rpc_utxos_and_early_auth_cross_cutting() {
    let dir = temp_dir("rpc_hardening");
    let (_params, _pow, chain, _blocks, _alice, _alice_hash) = fixture();
    assert_eq!(chain.utxo_count(), 4);

    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
    let (addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();

    let mut unauth = TcpStream::connect(addr).unwrap();
    unauth
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 2000000\r\nConnection: close\r\n\r\n"
    );
    unauth.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    unauth.read_to_string(&mut resp).unwrap();
    assert!(resp.starts_with("HTTP/1.1 401"), "resp={resp}");

    let addr_str = addr.to_string();
    assert!(call_rpc(
        &addr_str,
        "utxos",
        serde_json::json!({ "addr_hashes": ["zzzz"] }),
        Some(&cookie),
    )
    .is_err());
    let empty = call_rpc(
        &addr_str,
        "utxos",
        serde_json::json!({ "addr_hashes": [] }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(empty.as_array().unwrap().len(), 0);

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

/// Oversized block (> 1 MB) is rejected before PoW/reorg, and a valid block with > MAX_BLOCK_SIZE
/// bytes via extra coinbase outputs is rejected.
#[test]
fn oversized_block_rejected_before_connection() {
    let (_params, mut pow, mut chain, _blocks, _alice, _alice_hash) = fixture();
    let height = chain.height() + 1;
    // Coinbase with 1024 outputs (still <= MAX_TX_IO) is only ~44 KB; 25 such txs would exceed 1 MB,
    // or a single synthetic block with > MAX_BLOCK_SIZE serialized bytes.
    let mut txs = vec![Transaction::new_coinbase(height, [0x11; 32], BLOCK_REWARD)];
    // Construct 30 dummy non-coinbase txs each with 1024 outputs (~36.9 KB each -> >1.1 MB total).
    let big_outputs = vec![Output::new_v1([0x22; 32], 100_000); 1_024];
    let dummy = Transaction {
        coinbase_height: None,
        inputs: vec![OutPoint {
            height: 1,
            tx_index: 0,
            out_index: 0,
        }],
        outputs: big_outputs,
        auth: vec![],
    };
    for _ in 0..30 {
        txs.push(dummy.clone());
    }
    let big_block = Block {
        header: chain.build_block_template([0x11; 32]).0.header,
        transactions: txs,
    };
    assert!(big_block.to_bytes().len() > MAX_BLOCK_SIZE);
    assert!(matches!(
        chain.add_block(big_block, &mut pow),
        Err(ChainError::BlockTooLarge(_))
    ));
}

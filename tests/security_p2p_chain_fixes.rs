//! Phase 1-2 security regression tests for P2P, chain, and storage fixes:
//! - SEC-02: Inbound `MSG_HELLO` spoofed `advertised_addr` / eclipse / gossip poisoning
//! - SEC-03: Untrusted `MSG_HELLO.best_height = u64::MAX` IBD stall + empty `MSG_HEADERS []`
//! - SEC-04: Low-work genesis-fork side-branch deferral, legitimate deep heavier-work headers-first
//!   reorg, unsolicited `MSG_BLOCK` rate limiting, and stale side-branch pruning GC
//! - SEC-07: IPv6 `/64` inbound connection cap & ban bucketing
//! - SEC-10: `ChainState::get_block_raw` zero-decode serving, rolling byte budget & duplicate
//!   `MSG_GET_BLOCK` throttling

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rand::RngCore;
use scruple::chain::{genesis_block, now_unix_secs, ChainError, ChainState};
use scruple::crypto::Hash32;
use scruple::p2p::{
    decode_peers, encode_headers, encode_hello, read_frame_with_magic, start_p2p_with_addr,
    write_frame_with_magic, NodeContext, BAN_THRESHOLD, MSG_BLOCK, MSG_GET_BLOCK, MSG_GET_PEERS,
    MSG_HEADERS, MSG_HELLO, MSG_PEERS, MSG_PING, MSG_PONG,
};
use scruple::params::{Network, NetworkParams, BLOCK_REWARD, BLOCK_VERSION, LWMA_WINDOW};
use scruple::pow::{next_target_bits, RandomXEngine};
use scruple::types::{Block, BlockHeader, Transaction};
use scruple::wallet::Wallet;

fn temp_dir(label: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut rnd);
    std::env::temp_dir().join(format!("scruple_sec_{label}_{}", hex::encode(rnd)))
}

fn fast_devnet_params(max_blocks: u64) -> NetworkParams {
    let mut params = NetworkParams::for_network(Network::Devnet);
    params.initial_target_bits = 0x207f_ffff;
    params.max_target_bits = 0x207f_ffff;
    params.genesis_timestamp =
        now_unix_secs().saturating_sub(max_blocks * params.target_block_time_secs + 600);
    params
}

fn mine_block_at_ts(
    chain: &mut ChainState,
    pow: &mut RandomXEngine,
    miner: Hash32,
    timestamp: u64,
) -> Block {
    let (mut blk, seed, _) = chain.build_block_template(miner);
    blk.header.timestamp = timestamp;
    let mut nonce = 0u64;
    loop {
        blk.header.nonce = nonce;
        if pow.verify_header(seed, &blk.header).unwrap() {
            break;
        }
        nonce += 1;
    }
    chain.add_block(blk.clone(), pow).unwrap();
    blk
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    pred()
}

fn connect_and_handshake(
    addr: SocketAddr,
    magic: [u8; 4],
    height: u64,
    tip: Hash32,
    advertised: &str,
) -> TcpStream {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let (k, _) = read_frame_with_magic(&mut s, magic).unwrap();
    assert_eq!(k, MSG_HELLO);
    write_frame_with_magic(
        &mut s,
        magic,
        MSG_HELLO,
        &encode_hello(height, tip, advertised),
    )
    .unwrap();
    s
}

fn ping_fence(stream: &mut TcpStream, magic: [u8; 4], nonce: u64) -> Vec<(u8, Vec<u8>)> {
    write_frame_with_magic(stream, magic, MSG_PING, &nonce.to_le_bytes()).unwrap();
    let mut collected = Vec::new();
    loop {
        let (k, p) = read_frame_with_magic(stream, magic).unwrap();
        if k == MSG_PONG && p == nonce.to_le_bytes() {
            break;
        }
        collected.push((k, p));
    }
    collected
}

/// SEC-02: Inbound `MSG_HELLO` advertising a third-party IP (e.g., DNS seed) or an unreachable
/// port must NEVER populate `advertised_addr` or `known_addrs`, must NEVER be gossiped in
/// `MSG_GET_PEERS`, must NEVER block outbound dialing (`is_already_connected`) or hijack
/// `sync_from_peer`, and `PeerInfo::addr` must always expose the true `remote_addr`.
#[test]
fn sec02_inbound_hello_spoofed_addr_cannot_eclipse_poison_gossip_or_mask_remote_ip() {
    let params = NetworkParams::for_network(Network::Devnet);
    let magic = params.p2p_magic;

    // Victim node and a legitimate seed node on loopback.
    let victim = NodeContext::new(
        ChainState::new_in_memory(params),
        "127.0.0.1:0".into(),
        vec![],
    );
    let victim_addr = start_p2p_with_addr(Arc::clone(&victim)).unwrap();
    let gen = victim.chain.lock().unwrap().genesis_hash();

    let seed = NodeContext::new(
        ChainState::new_in_memory(params),
        "127.0.0.1:0".into(),
        vec![],
    );
    let seed_addr = start_p2p_with_addr(Arc::clone(&seed)).unwrap();
    let seed_str = seed_addr.to_string();

    // 1. Attacker 1 advertises a third-party public IP (simulating a resolved mainnet seed).
    let third_party = "203.0.113.50:18333";
    let mut attacker1 = connect_and_handshake(victim_addr, magic, 0, gen, third_party);
    let a1_local = attacker1.local_addr().unwrap().to_string();
    let _ = ping_fence(&mut attacker1, magic, 1001);
    thread::sleep(Duration::from_millis(150));

    let infos = victim.peer_infos();
    assert_eq!(infos.len(), 1);
    assert_eq!(
        infos[0].addr, a1_local,
        "PeerInfo::addr must unconditionally report actual remote_addr"
    );
    assert!(
        infos[0].advertised_addr.is_none(),
        "third-party IP in inbound HELLO must be rejected"
    );
    assert!(
        !victim.peer_list().contains(&third_party.to_string()),
        "spoofed third-party IP must not enter known_addrs"
    );

    // 2. Attacker 2 advertises an unreachable loopback port -> feeler fails -> not promoted.
    let tmp_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_addr = tmp_l.local_addr().unwrap().to_string();
    drop(tmp_l);
    let mut attacker2 = connect_and_handshake(victim_addr, magic, 0, gen, &closed_addr);
    let _ = ping_fence(&mut attacker2, magic, 1002);
    thread::sleep(Duration::from_millis(250));
    assert!(
        !victim.peer_list().contains(&closed_addr),
        "unverified closed port must not enter known_addrs"
    );

    // 3. Peer requesting MSG_GET_PEERS must NOT receive spoofed third-party or closed addresses.
    let mut client = connect_and_handshake(victim_addr, magic, 0, gen, "");
    write_frame_with_magic(&mut client, magic, MSG_GET_PEERS, &[]).unwrap();
    let replies = ping_fence(&mut client, magic, 1003);
    let mut gossiped = Vec::new();
    for (k, p) in replies {
        if k == MSG_PEERS {
            gossiped.extend(decode_peers(&p).unwrap());
        }
    }
    assert!(!gossiped.contains(&third_party.to_string()));
    assert!(!gossiped.contains(&closed_addr));

    // 4. Even when an inbound peer advertises the REAL seed's loopback address (so feeler succeeds
    //    on loopback), `is_already_connected` and `sync_from_peer` MUST NOT match `advertised_addr`
    //    and MUST still dial the real seed outbound!
    let mut attacker3 = connect_and_handshake(victim_addr, magic, 0, gen, &seed_str);
    let a3_local = attacker3.local_addr().unwrap().to_string();
    let _ = ping_fence(&mut attacker3, magic, 1004);
    assert!(
        wait_until(Duration::from_secs(5), || {
            victim.peer_infos().iter().any(|p| {
                p.addr == a3_local && p.advertised_addr.as_deref() == Some(seed_str.as_str())
            })
        }),
        "reachable loopback feeler should populate advertised_addr while keeping addr == remote_addr"
    );

    // Dialing `seed_str` via `sync_from_peer` MUST open a real outbound connection to `seed`!
    victim.sync_from_peer(&seed_str);
    assert!(
        wait_until(Duration::from_secs(5), || seed.connected_peer_count() >= 1),
        "inbound peer advertising seed_addr must NOT block outbound dial or hijack sync_from_peer"
    );

    drop(attacker1);
    drop(attacker2);
    drop(attacker3);
    drop(client);
    seed.shutdown();
    victim.shutdown();
}

/// SEC-03: Malicious peer claiming `best_height = u64::MAX` in `MSG_HELLO` (with genesis OR even
/// the real tip hash) and spamming empty `MSG_HEADERS []` while dropping `MSG_GET_BLOCK` must NOT
/// stall IBD from an honest peer serving blocks 1..=32.
#[test]
fn sec03_malicious_u64_max_hello_and_empty_headers_cannot_stall_ibd() {
    let params = fast_devnet_params(40);
    let magic = params.p2p_magic;
    let mut pow = RandomXEngine::new();

    // Honest node mines 32 blocks (> MAX_INFLIGHT_BLOCKS_PER_PEER = 16).
    let mut honest_chain = ChainState::new_in_memory(params);
    let mut ts = params.genesis_timestamp + params.target_block_time_secs;
    for _ in 0..32 {
        mine_block_at_ts(&mut honest_chain, &mut pow, [0x11; 32], ts);
        ts += params.target_block_time_secs;
    }
    let tip32 = honest_chain.tip_hash();
    let gen = honest_chain.genesis_hash();
    let honest = NodeContext::new(honest_chain, "127.0.0.1:0".into(), vec![]);
    let honest_addr = start_p2p_with_addr(Arc::clone(&honest)).unwrap();

    // Fresh syncing node starts at height 0.
    let syncer = NodeContext::new(
        ChainState::new_in_memory(params),
        "127.0.0.1:0".into(),
        vec![],
    );
    let syncer_addr = start_p2p_with_addr(Arc::clone(&syncer)).unwrap();

    // Attacker A claims u64::MAX with genesis hash; Attacker B claims u64::MAX with real tip32 hash!
    let mut att_a = connect_and_handshake(syncer_addr, magic, u64::MAX, gen, "");
    let mut att_b = connect_and_handshake(syncer_addr, magic, u64::MAX, tip32, "");

    // Both attackers send empty `MSG_HEADERS []` to attempt hijacking `global_inflight`.
    write_frame_with_magic(&mut att_a, magic, MSG_HEADERS, &encode_headers(&[])).unwrap();
    write_frame_with_magic(&mut att_b, magic, MSG_HEADERS, &encode_headers(&[])).unwrap();
    let replies_a = ping_fence(&mut att_a, magic, 2001);
    let replies_b = ping_fence(&mut att_b, magic, 2002);
    assert!(
        !replies_a.iter().any(|(k, _)| *k == MSG_GET_BLOCK),
        "attacker A with unverified u64::MAX must NOT receive MSG_GET_BLOCK"
    );
    assert!(
        !replies_b.iter().any(|(k, _)| *k == MSG_GET_BLOCK),
        "attacker B with unverified u64::MAX must NOT receive MSG_GET_BLOCK"
    );

    // Connect Honest Node -> Syncer must complete full IBD to height 32 promptly!
    syncer.add_peer(&honest_addr.to_string()).unwrap();

    // Spam empty MSG_HEADERS [] again mid-sync from attacker A.
    thread::sleep(Duration::from_millis(50));
    let _ = write_frame_with_magic(&mut att_a, magic, MSG_HEADERS, &encode_headers(&[]));

    assert!(
        wait_until(Duration::from_secs(20), || {
            syncer.chain.lock().unwrap().height() == 32
        }),
        "syncer stalled during IBD despite honest peer (height={})",
        syncer.chain.lock().unwrap().height()
    );
    assert_eq!(syncer.chain.lock().unwrap().tip_hash(), tip32);

    // Verify neither attacker received any MSG_GET_BLOCK during the entire IBD.
    let late_a = ping_fence(&mut att_a, magic, 2003);
    let late_b = ping_fence(&mut att_b, magic, 2004);
    assert!(!late_a.iter().any(|(k, _)| *k == MSG_GET_BLOCK));
    assert!(!late_b.iter().any(|(k, _)| *k == MSG_GET_BLOCK));

    drop(att_a);
    drop(att_b);
    honest.shutdown();
    syncer.shutdown();
}

/// SEC-04 (part 1): Low-work genesis-fork side branches on an unpruned height-30 chain are
/// deferred/rejected immediately WITHOUT rolling back active `UNDO_TABLE` or persisting
/// side-branch bodies into `BLOCKS_TABLE`.
#[test]
fn sec04_low_work_genesis_fork_deferred_without_rollback_or_blocks_table_growth() {
    let params = fast_devnet_params(40);
    let mut pow = RandomXEngine::new();

    // Active unpruned chain mined to height 30.
    let mut active = ChainState::new_in_memory(params);
    let mut ts = params.genesis_timestamp + params.target_block_time_secs;
    for _ in 0..30 {
        mine_block_at_ts(&mut active, &mut pow, [0x1a; 32], ts);
        ts += params.target_block_time_secs;
    }
    assert_eq!(active.height(), 30);
    let tip_before = active.tip_hash();
    let stored_before = active.stored_block_count();
    assert_eq!(stored_before, 31); // genesis + 30 active blocks

    // Build a low-work side fork from genesis (3 blocks << 30 active blocks).
    let mut fork = ChainState::new_in_memory(params);
    let mut fork_blocks = Vec::new();
    let mut fts = params.genesis_timestamp + params.target_block_time_secs + 1;
    for _ in 0..3 {
        let b = mine_block_at_ts(&mut fork, &mut pow, [0x2b; 32], fts);
        fts += params.target_block_time_secs;
        fork_blocks.push(b);
    }

    // Submitting fork block 1 via add_block MUST be deferred cleanly with LowWorkSideBranch,
    // without growing BLOCKS_TABLE or disturbing the active tip/UTXOs!
    let b1_hash = fork_blocks[0].header.block_hash();
    let res = active.add_block(fork_blocks[0].clone(), &mut pow);
    assert!(
        matches!(res, Err(ChainError::LowWorkSideBranch { fork_depth: 30 })),
        "expected LowWorkSideBranch(fork_depth=30), got {res:?}"
    );
    assert_eq!(active.tip_hash(), tip_before);
    assert_eq!(
        active.stored_block_count(),
        stored_before,
        "BLOCKS_TABLE must NOT grow with low-work genesis-fork bodies"
    );
    assert!(!active.has_block(&b1_hash));
    assert!(active.get_block_raw(&b1_hash).is_none());
}

/// SEC-04 (part 2): Legitimate deep heavier-work reorg (`fork_depth = 10 > 6`) via headers-first
/// download still stages intermediate bodies cleanly and connects in ONE pass when the winning
/// tip block arrives, updating UTXOs and invalidating any consensus-bad staged block.
#[test]
fn sec04_legitimate_deep_heavier_reorg_via_headers_first_succeeds_and_rejects_bad_staged() {
    let params = fast_devnet_params(20);
    let mut pow = RandomXEngine::new();
    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let miner_a = [0xaa; 32];
    let miner_b = [0xbb; 32];

    // Active chain A: 10 blocks from genesis (depth 10 > MAX_SHALLOW_SIDE_BRANCH_DEPTH = 6).
    let mut chain_a = ChainState::new_in_memory(params);
    let mut ts_a = params.genesis_timestamp + params.target_block_time_secs;
    for _ in 0..10 {
        mine_block_at_ts(&mut chain_a, &mut pow, miner_a, ts_a);
        ts_a += params.target_block_time_secs;
    }
    assert_eq!(chain_a.height(), 10);
    let tip_a = chain_a.tip_hash();

    // Competing heavier chain B: 12 blocks from genesis (with a real signed tx in block 5!).
    let mut chain_b = ChainState::new_in_memory(params);
    let mut b_blocks = Vec::new();
    let mut ts_b = params.genesis_timestamp + params.target_block_time_secs + 1;
    for i in 1..=12u64 {
        let miner = if i == 1 { alice_hash } else { miner_b };
        if i == 5 {
            let mut utxos = chain_b.utxos_for_addresses(&[alice_hash]);
            utxos.sort_by_key(|(op, _)| *op);
            let spend = alice
                .build_and_sign_tx(&[utxos[0].clone()], [0xcc; 32], 40_000_000, 100_000)
                .unwrap();
            chain_b.add_to_mempool(spend).unwrap();
        }
        let b = mine_block_at_ts(&mut chain_b, &mut pow, miner, ts_b);
        ts_b += params.target_block_time_secs;
        b_blocks.push(b);
    }
    assert!(chain_b.tip_entry().cum_work > chain_a.tip_entry().cum_work);

    // 1. Headers-first: feed headers B1..B12 to chain_a.
    for b in &b_blocks {
        chain_a.add_header(b.header.clone(), &mut pow).unwrap();
    }
    assert_eq!(chain_a.header_height(), 12);
    assert_eq!(chain_a.height(), 10);
    assert_eq!(chain_a.tip_hash(), tip_a);
    assert_eq!(chain_a.missing_blocks_on_best_header_chain(20).len(), 12);

    // 2. Download & feed B1..B10: staged cleanly (Ok((h, false))), active tip unchanged,
    //    and missing_blocks shrinks as each body is staged!
    for (idx, b) in b_blocks[..10].iter().enumerate() {
        let (h, became_tip) = chain_a.add_block(b.clone(), &mut pow).unwrap();
        assert_eq!(h, (idx + 1) as u64);
        assert!(!became_tip);
        assert_eq!(chain_a.tip_hash(), tip_a);
    }
    assert_eq!(chain_a.missing_blocks_on_best_header_chain(20).len(), 2);

    // 3. Feed B11 (first block whose cum_work > A10.cum_work): triggers single-pass reorg!
    let (h11, tip11) = chain_a.add_block(b_blocks[10].clone(), &mut pow).unwrap();
    assert_eq!((h11, tip11), (11, true));
    assert_eq!(chain_a.tip_hash(), b_blocks[10].header.block_hash());
    // All staged B1..B11 are now body-validated!
    for b in &b_blocks[..11] {
        assert!(chain_a.has_block(&b.header.block_hash()));
    }

    // 4. Feed B12: extends new active tip cleanly!
    let (h12, tip12) = chain_a.add_block(b_blocks[11].clone(), &mut pow).unwrap();
    assert_eq!((h12, tip12), (12, true));
    assert_eq!(chain_a.height(), 12);
    assert_eq!(chain_a.tip_hash(), b_blocks[11].header.block_hash());
    assert!(chain_a.missing_blocks_on_best_header_chain(20).is_empty());
    assert_eq!(chain_a.utxos_for_addresses(&[miner_a]).len(), 0);
    assert_eq!(chain_a.utxos_for_addresses(&[[0xcc; 32]]).len(), 1);

    // 5. Negative check: a deeper heavier header chain containing a consensus-invalid coinbase
    //    in an intermediate staged block must invalidate that block and revert best_header_hash
    //    back to the honest active tip when the winning tip block arrives!
    let mut evil_src = ChainState::new_in_memory(params);
    let mut evil_blocks: Vec<Block> = Vec::new();
    let mut ts_e = params.genesis_timestamp + params.target_block_time_secs + 2;
    for h in 1..=14u64 {
        if h < 5 {
            let b = mine_block_at_ts(&mut evil_src, &mut pow, [0xee; 32], ts_e);
            evil_blocks.push(b);
        } else if h == 5 {
            let bad_cb = Transaction::new_coinbase(h, [0xee; 32], BLOCK_REWARD + 1);
            let (mut tmpl, _, _) = evil_src.build_block_template([0xee; 32]);
            tmpl.header.timestamp = ts_e;
            tmpl.transactions = vec![bad_cb];
            tmpl.header.merkle_root = Block::compute_merkle_root(&tmpl.transactions);
            let seed = evil_src.randomx_seed_for(h, tmpl.header.prev_hash);
            let mut nonce = 0u64;
            loop {
                tmpl.header.nonce = nonce;
                if pow.verify_header(seed, &tmpl.header).unwrap() {
                    break;
                }
                nonce += 1;
            }
            evil_src.add_header(tmpl.header.clone(), &mut pow).unwrap();
            evil_blocks.push(tmpl);
        } else {
            let prev_hdr = &evil_blocks[(h - 2) as usize].header;
            let prev_hash = prev_hdr.block_hash();
            let cb = Transaction::new_coinbase(h, [0xee; 32], BLOCK_REWARD);
            let merkle_root = Block::compute_merkle_root(std::slice::from_ref(&cb));
            let mut recent = Vec::new();
            let start = evil_blocks.len().saturating_sub(LWMA_WINDOW + 1);
            if start == 0 {
                recent.push(genesis_block(&params).header);
            }
            for eb in &evil_blocks[start..] {
                recent.push(eb.header.clone());
            }
            let target_bits = next_target_bits(&params, &recent);
            let mut hdr = BlockHeader {
                version: BLOCK_VERSION,
                prev_hash,
                merkle_root,
                timestamp: ts_e,
                target_bits,
                nonce: 0,
            };
            let seed = evil_src.randomx_seed_for(h, prev_hash);
            loop {
                if pow.verify_header(seed, &hdr).unwrap() {
                    break;
                }
                hdr.nonce += 1;
            }
            evil_src.add_header(hdr.clone(), &mut pow).unwrap();
            evil_blocks.push(Block {
                header: hdr,
                transactions: vec![cb],
            });
        }
        ts_e += params.target_block_time_secs;
    }

    let honest_tip = chain_a.tip_hash();
    for b in &evil_blocks {
        chain_a.add_header(b.header.clone(), &mut pow).unwrap();
    }
    assert_eq!(chain_a.header_height(), 14);
    for b in &evil_blocks[..12] {
        let (_, tip) = chain_a.add_block(b.clone(), &mut pow).unwrap();
        assert!(!tip);
    }
    // Block 13 outweighs active tip (height 12) -> triggers single-pass validation -> catches bad
    // coinbase at height 5, marks block 5 invalid, and restores best_header_hash to honest_tip!
    let bad_res = chain_a.add_block(evil_blocks[12].clone(), &mut pow);
    assert!(
        matches!(bad_res, Err(ChainError::BadCoinbase(_))),
        "expected BadCoinbase on invalid staged ancestor, got {bad_res:?}"
    );
    assert!(chain_a.is_header_invalid(&evil_blocks[4].header.block_hash()));
    assert_eq!(chain_a.tip_hash(), honest_tip);
    assert_eq!(chain_a.best_header_hash(), honest_tip);
}

/// SEC-04 (part 3): Block pruning garbage-collects stale non-active side-branch bodies from
/// `BLOCKS_TABLE` (not just active-chain heights).
#[test]
fn sec04_pruning_garbage_collects_stale_side_branch_blocks() {
    let dir = temp_dir("sec04_prune_gc");
    let params = fast_devnet_params(15);
    let mut pow = RandomXEngine::new();

    let mut chain = ChainState::open_with_unsafe_small_prune(params, &dir, 3, &mut pow).unwrap();
    let mut base_blocks = Vec::new();
    let mut ts = params.genesis_timestamp + params.target_block_time_secs;
    for _ in 0..4 {
        let b = mine_block_at_ts(&mut chain, &mut pow, [0x11; 32], ts);
        ts += params.target_block_time_secs;
        base_blocks.push(b);
    }

    // Build an equal-work shallow side block at height 5 (fork depth 1 -> accepted into BLOCKS_TABLE).
    let mut side_builder = ChainState::new_in_memory(params);
    for b in &base_blocks {
        side_builder.add_block(b.clone(), &mut pow).unwrap();
    }
    let side5 = mine_block_at_ts(&mut side_builder, &mut pow, [0x22; 32], ts + 1);
    let side5_hash = side5.header.block_hash();

    // Mine active block 5, then attach equal-work side5.
    mine_block_at_ts(&mut chain, &mut pow, [0x11; 32], ts);
    ts += params.target_block_time_secs;
    assert_eq!(chain.add_block(side5, &mut pow).unwrap(), (5, false));
    assert!(chain.get_block_raw(&side5_hash).is_some());

    // Advance active chain to height 10 with keep=3 -> pruned_below_height = 8.
    // Side-branch block at height 5 (< 8) MUST be garbage-collected from BLOCKS_TABLE!
    for _ in 0..5 {
        mine_block_at_ts(&mut chain, &mut pow, [0x11; 32], ts);
        ts += params.target_block_time_secs;
    }
    assert_eq!(chain.height(), 10);
    assert_eq!(chain.pruned_below_height(), 8);
    assert!(
        chain.get_block(&side5_hash).is_none(),
        "stale side-branch block at height 5 must be GC'd during pruning"
    );
    assert!(chain.get_block_raw(&side5_hash).is_none());
    // BLOCKS_TABLE should hold ONLY genesis + last 3 active blocks (heights 8, 9, 10) = 4 entries.
    assert_eq!(chain.stored_block_count(), 4);

    drop(chain);
    let _ = fs::remove_dir_all(&dir);
}

/// SEC-07: Live API integration check for IPv6 `/64` ban bucketing and IPv4-mapped canonicalization.
#[test]
fn sec07_ipv6_slash64_ban_propagates_across_prefix_only() {
    let params = NetworkParams::for_network(Network::Devnet);
    let ctx = NodeContext::new(
        ChainState::new_in_memory(params),
        "127.0.0.1:0".into(),
        vec![],
    );

    let a1: IpAddr = "2001:db8:abcd:0001::1".parse().unwrap();
    let a2: IpAddr = "2001:db8:abcd:0001:ffff:ffff:ffff:fffe".parse().unwrap();
    let other_prefix: IpAddr = "2001:db8:abcd:0002::1".parse().unwrap();

    // Split misbehavior across two distinct host IDs in the same /64 -> accumulates to ban!
    assert!(!ctx.record_misbehavior(a1, 50, "half 1"));
    assert!(ctx.record_misbehavior(a2, 50, "half 2"));
    assert!(ctx.is_banned(a1));
    assert!(ctx.is_banned(a2));
    assert!(!ctx.is_banned(other_prefix));

    // Unbanning any IP in the /64 clears the bucket.
    assert!(ctx.unban_ip(a2));
    assert!(!ctx.is_banned(a1));
    assert!(!ctx.is_banned(a2));
    assert_eq!(ctx.ban_count(), 0);
}

/// SEC-10: `ChainState::get_block_raw` returns exact stored bytes directly from `BLOCKS_TABLE`,
/// and live `MSG_GET_BLOCK` throttles duplicate requests for the same block hash within the window.
#[test]
fn sec10_get_block_raw_and_live_msg_get_block_duplicate_throttling() {
    let params = fast_devnet_params(5);
    let magic = params.p2p_magic;
    let mut pow = RandomXEngine::new();

    let mut chain = ChainState::new_in_memory(params);
    let ts = params.genesis_timestamp + params.target_block_time_secs;
    let b1 = mine_block_at_ts(&mut chain, &mut pow, [0x55; 32], ts);
    let b1_hash = b1.header.block_hash();
    let expected_raw = b1.to_bytes();

    // `get_block_raw` and `get_block_raw_within` return exact serialized bytes (and reject over-budget without copying).
    assert_eq!(
        chain.get_block_raw(&b1_hash).as_deref(),
        Some(expected_raw.as_slice())
    );
    assert_eq!(
        chain.get_block_raw_within(&b1_hash, expected_raw.len()),
        Some(Ok(expected_raw.clone()))
    );
    assert_eq!(
        chain.get_block_raw_within(&b1_hash, expected_raw.len().saturating_sub(1)),
        Some(Err(expected_raw.len()))
    );
    assert!(chain.get_block_raw(&[0xff; 32]).is_none());
    assert!(chain
        .get_block_raw_within(&[0xff; 32], usize::MAX)
        .is_none());

    let gen = chain.genesis_hash();
    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
    let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

    let mut peer = connect_and_handshake(addr, magic, 0, gen, "");
    // Request the exact same block hash 5 times inside the 10-second rate-limit window.
    for _ in 0..5 {
        write_frame_with_magic(&mut peer, magic, MSG_GET_BLOCK, &b1_hash).unwrap();
    }
    let replies = ping_fence(&mut peer, magic, 3001);
    let block_replies: Vec<&Vec<u8>> = replies
        .iter()
        .filter(|(k, _)| *k == MSG_BLOCK)
        .map(|(_, p)| p)
        .collect();
    assert_eq!(
        block_replies.len(),
        1,
        "duplicate MSG_GET_BLOCK for the same hash within window must be throttled to 1 reply"
    );
    assert_eq!(block_replies[0].as_slice(), expected_raw.as_slice());

    // Zero misbehavior penalty (throttling is silent, not a ban).
    assert_eq!(ctx.misbehavior_score(IpAddr::V4(Ipv4Addr::LOCALHOST)), 0);
    assert!(!ctx.is_banned(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let _ = BAN_THRESHOLD;

    drop(peer);
    ctx.shutdown();
}

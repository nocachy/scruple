//! Bitcoin Core-inspired P2P Networking, Sync, DoS & RPC integration test suite for Scruple.
//!
//! Draws directly from Bitcoin Core's functional test scenarios:
//! - `p2p_invalid_messages.py`   -> framing DoS, unknown message kinds, malformed payloads, mid-frame EOF
//! - `p2p_disconnect_ban.py`     -> misbehavior scoring, cross-session ban enforcement, reconnect block, expiry/unban
//! - `p2p_orphan_handling.py`    -> unsolicited orphan block flood, pending block FIFO cap, tx relay benign vs malicious
//! - `p2p_dos_header_tree.py`    -> invalid consensus headers/bodies, merkle non-poisoning, future clock-skew handling
//! - `p2p_ibd_stalling.py` / `p2p_timeouts.py` -> stalled peer disconnect failover to healthy peer, locator edge cases
//! - `p2p_getaddr_caching.py`    -> `MSG_GET_PEERS` / `MSG_GET_HEADERS` / `MSG_TX` rate limits & per-session gossip caps
//! - `rpc_blockchain.py` / `rpc_rawtransaction.py` / `rpc_net.py` / `rpc_getblocktemplate.py`
//!   -> HTTP framing & auth edge cases, adversarial params, concurrent RPCs, 503 connection cap, GBT/submitblock/mine
//!
//! Real bugs discovered in `src/*.rs` are preserved as deterministic regression tests
//! at the bottom of this file.

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use scruple::chain::ChainState;
use scruple::crypto::{format_address, format_address_bech32m, sign_message};
use scruple::p2p::{
    decode_headers, decode_peers, encode_get_headers, encode_headers, encode_hello, encode_peers,
    read_frame_with_magic, start_p2p_with_addr, write_frame_with_magic, DandelionConfig,
    NodeContext, BAN_THRESHOLD, MAX_DSPROOF_LEN, MAX_HEADERS_PER_MSG, MAX_LOCATOR_HASHES,
    MAX_PEERS_PER_MSG, MAX_TX_BUMP_LEN, MSG_BLOCK, MSG_DSPROOF, MSG_GET_BLOCK, MSG_GET_HEADERS,
    MSG_GET_PEERS, MSG_HEADERS, MSG_HELLO, MSG_PEERS, MSG_PING, MSG_PONG, MSG_TX_BUMP,
    MSG_TX_FLUFF, MSG_TX_STEM, SCORE_MALFORMED_PAYLOAD, SCORE_PRE_HELLO_MSG,
};
use scruple::params::{
    Network, NetworkParams, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1,
    BLOCK_REWARD, BLOCK_VERSION, MAX_BLOCK_SIZE, MAX_FUTURE_BLOCK_TIME, MAX_TX_SIZE,
};
use scruple::pow::{genesis_randomx_seed, RandomXEngine, RandomXMiner, RandomXMode};
use scruple::rpc::{
    call_rpc, start_rpc_with_addr, ChainInfo, MAX_ADDR_HASH_FILTER, MAX_CONCURRENT_RPC_CONNS,
    MAX_RPC_HEADER_LINES, MAX_RPC_HEADER_LINE_LEN,
};
use scruple::types::{
    rbf_shrink_sighash, Block, BlockHeader, DoubleSpendProof, OutPoint, Output, RbfShrinkProof,
    Transaction, TxAuth, TxBump, Utxo,
};
use scruple::wallet::{MultisigDescriptor, Wallet};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "scruple_btc_p2p_rpc_{tag}_{}_{}_{}",
        std::process::id(),
        nanos,
        seq
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    cond()
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn sorted_utxos(chain: &ChainState, addr: [u8; 32]) -> Vec<(OutPoint, Utxo)> {
    let mut u = chain.utxos_for_addresses(&[addr]);
    u.sort_by_key(|(op, _)| *op);
    u
}

fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Connect to a P2P node, read its HELLO, send our HELLO, and return the live stream.
fn connect_and_handshake(
    addr: SocketAddr,
    magic: [u8; 4],
    height: u64,
    tip: [u8; 32],
    advertised: &str,
) -> TcpStream {
    let mut s = TcpStream::connect(addr).expect("connect to P2P node");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(15))).unwrap();
    let (k, _) = read_frame_with_magic(&mut s, magic).expect("server HELLO");
    assert_eq!(k, MSG_HELLO);
    write_frame_with_magic(
        &mut s,
        magic,
        MSG_HELLO,
        &encode_hello(height, tip, advertised),
    )
    .expect("send client HELLO");
    s
}

/// Send a PING with `nonce` and read frames until matching PONG arrives, returning any
/// intervening frames received before the PONG.
fn ping_fence(stream: &mut TcpStream, magic: [u8; 4], nonce: u64) -> Vec<(u8, Vec<u8>)> {
    write_frame_with_magic(stream, magic, MSG_PING, &nonce.to_le_bytes()).expect("write PING");
    let mut seen = Vec::new();
    let expected = nonce.to_le_bytes().to_vec();
    loop {
        let (k, p) = read_frame_with_magic(stream, magic).expect("read until PONG");
        if k == MSG_PONG && p == expected {
            return seen;
        }
        seen.push((k, p));
    }
}

fn send_raw_http(addr: SocketAddr, raw: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).expect("connect to RPC");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(15))).unwrap();
    s.write_all(raw).expect("write HTTP request");
    let _ = s.flush();
    let mut resp = String::new();
    let _ = s.read_to_string(&mut resp);
    resp
}

// ===========================================================================
// A. Wire Framing, Malformed Messages & Handshake Edge Cases
//    (Bitcoin Core: p2p_invalid_messages.py, p2p_handshake.py)
// ===========================================================================

#[test]
fn btc_p2p_invalid_messages_unknown_kinds_and_malformed_payloads() {
    let params = NetworkParams::for_network(Network::Devnet);
    let magic = params.p2p_magic;
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // Subcase 1: Every malformed message kind that adds SCORE_MALFORMED_PAYLOAD (50) —
    // 1st violation leaves score=50 and peer alive; 2nd pushes score=100 and bans.
    let cases_50: Vec<(&str, u8, Vec<u8>)> = vec![
        ("PING empty", MSG_PING, vec![]),
        ("PING 7 bytes", MSG_PING, vec![0u8; 7]),
        ("PING 9 bytes", MSG_PING, vec![0u8; 9]),
        ("PONG 4 bytes", MSG_PONG, vec![0u8; 4]),
        ("GET_PEERS non-empty", MSG_GET_PEERS, vec![1]),
        ("PEERS truncated", MSG_PEERS, vec![1, 0]),
        (
            "PEERS count > MAX_PEERS_PER_MSG",
            MSG_PEERS,
            ((MAX_PEERS_PER_MSG + 1) as u16).to_le_bytes().to_vec(),
        ),
        ("PEERS trailing byte", MSG_PEERS, vec![0, 0, 0xff]),
        ("GET_HEADERS 1 byte", MSG_GET_HEADERS, vec![0]),
        (
            "GET_HEADERS count > MAX_LOCATOR_HASHES",
            MSG_GET_HEADERS,
            ((MAX_LOCATOR_HASHES + 1) as u16).to_le_bytes().to_vec(),
        ),
        (
            "GET_HEADERS trailing byte",
            MSG_GET_HEADERS,
            vec![0, 0, 0xaa],
        ),
        ("GET_BLOCK 31 bytes", MSG_GET_BLOCK, vec![0u8; 31]),
        ("GET_BLOCK 33 bytes", MSG_GET_BLOCK, vec![0u8; 33]),
        (
            "BLOCK garbage bytes",
            MSG_BLOCK,
            vec![0xde, 0xad, 0xbe, 0xef],
        ),
        ("TX_FLUFF garbage bytes", MSG_TX_FLUFF, vec![0xff, 0xfe]),
        (
            "TX_STEM > MAX_TX_SIZE",
            MSG_TX_STEM,
            vec![0u8; MAX_TX_SIZE + 1],
        ),
        ("TX_BUMP garbage bytes", MSG_TX_BUMP, vec![0x01, 0x02]),
        (
            "TX_BUMP > MAX_TX_BUMP_LEN",
            MSG_TX_BUMP,
            vec![0u8; MAX_TX_BUMP_LEN + 1],
        ),
        ("DSPROOF garbage bytes", MSG_DSPROOF, vec![0x01, 0x02]),
        (
            "DSPROOF > MAX_DSPROOF_LEN",
            MSG_DSPROOF,
            vec![0u8; MAX_DSPROOF_LEN + 1],
        ),
        ("Unknown kind 0", 0, vec![]),
        ("Unknown kind 14", 14, b"mystery".to_vec()),
        ("Unknown kind 255", 255, vec![1, 2, 3]),
    ];

    for (label, kind, payload) in cases_50 {
        let ctx = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );
        let gen = ctx.chain.lock().unwrap().tip_hash();
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        let mut s = connect_and_handshake(addr, magic, 0, gen, "");
        write_frame_with_magic(&mut s, magic, kind, &payload).unwrap();
        let _ = ping_fence(&mut s, magic, 1001);
        assert_eq!(
            ctx.misbehavior_score(lo),
            SCORE_MALFORMED_PAYLOAD,
            "case '{label}' expected score {}",
            SCORE_MALFORMED_PAYLOAD
        );
        assert!(
            !ctx.is_banned(lo),
            "case '{label}' must not ban on 1st 50-pt offense"
        );

        // Second offense pushes score to 100 -> instant ban.
        write_frame_with_magic(&mut s, magic, kind, &payload).unwrap();
        assert!(
            wait_until(Duration::from_secs(3), || ctx.is_banned(lo)),
            "case '{label}' should ban on 2nd 50-pt offense"
        );
        ctx.shutdown();
    }

    // Subcase 2: Instant-ban (100-pt) malformed frames:
    // - Malformed HEADERS (count > MAX_HEADERS_PER_MSG or truncated) -> SCORE_INVALID_HEADER (100)
    // - MSG_BLOCK > MAX_BLOCK_SIZE (within MAX_FRAME_LEN) -> SCORE_INVALID_BLOCK (100)
    let cases_100: Vec<(&str, u8, Vec<u8>)> = vec![
        ("HEADERS truncated", MSG_HEADERS, vec![1, 0, 1, 2, 3]),
        (
            "HEADERS count > MAX_HEADERS_PER_MSG",
            MSG_HEADERS,
            ((MAX_HEADERS_PER_MSG + 1) as u16).to_le_bytes().to_vec(),
        ),
        (
            "BLOCK > MAX_BLOCK_SIZE within MAX_FRAME_LEN",
            MSG_BLOCK,
            vec![0u8; MAX_BLOCK_SIZE + 1],
        ),
    ];

    for (label, kind, payload) in cases_100 {
        let ctx = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );
        let gen = ctx.chain.lock().unwrap().tip_hash();
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        let mut s = connect_and_handshake(addr, magic, 0, gen, "");
        write_frame_with_magic(&mut s, magic, kind, &payload).unwrap();
        assert!(
            wait_until(Duration::from_secs(3), || ctx.is_banned(lo)),
            "case '{label}' must instant-ban"
        );
        assert!(ctx.misbehavior_score(lo) >= BAN_THRESHOLD);
        ctx.shutdown();
    }
}

#[test]
fn btc_p2p_truncated_mid_frame_eof_and_zero_byte_disconnect_cleanly() {
    let params = NetworkParams::for_network(Network::Devnet);
    let magic = params.p2p_magic;
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);

    let ctx = NodeContext::new(
        ChainState::new_in_memory(params),
        "127.0.0.1:0".into(),
        vec![],
    );
    let gen = ctx.chain.lock().unwrap().tip_hash();
    let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

    // 1. Connect and immediately close (0 bytes sent).
    {
        let s = TcpStream::connect(addr).unwrap();
        drop(s);
    }

    // 2. Send 3 bytes of valid magic then EOF.
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(&magic[..3]).unwrap();
        s.flush().unwrap();
        let _ = s.shutdown(Shutdown::Write);
    }

    // 3. Send complete 9-byte valid header claiming 1000 bytes, send 12 bytes, then EOF.
    {
        let mut s = TcpStream::connect(addr).unwrap();
        let mut hdr = [0u8; 9];
        hdr[0..4].copy_from_slice(&magic);
        hdr[4] = MSG_PING;
        hdr[5..9].copy_from_slice(&1000u32.to_le_bytes());
        s.write_all(&hdr).unwrap();
        s.write_all(&[0x42u8; 12]).unwrap();
        s.flush().unwrap();
        let _ = s.shutdown(Shutdown::Write);
    }

    // All 3 abrupt EOFs must clean up sessions without banning or adding score.
    assert!(wait_until(Duration::from_secs(3), || {
        ctx.connected_peer_count() == 0
    }));
    assert_eq!(ctx.misbehavior_score(lo), 0);
    assert!(!ctx.is_banned(lo));

    // Subsequent honest peer connects and exchanges HELLO + PING/PONG cleanly.
    let mut honest = connect_and_handshake(addr, magic, 0, gen, "");
    let _ = ping_fence(&mut honest, magic, 0x55aa);
    assert!(wait_until(Duration::from_secs(3), || {
        ctx.connected_peer_count() == 1
    }));
    assert_eq!(ctx.misbehavior_score(lo), 0);
    assert!(!ctx.is_banned(lo));
    ctx.shutdown();
}

#[test]
fn btc_p2p_handshake_edge_cases_duplicate_hello_bad_hello_and_mid_session_bad_magic() {
    let params = NetworkParams::for_network(Network::Devnet);
    let magic = params.p2p_magic;
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // 1. Duplicate valid HELLO is ignored without overwriting best_height/advertised_addr or banning.
    {
        let ctx = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );
        let gen = ctx.chain.lock().unwrap().tip_hash();
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        // Start a real listening peer so feeler verification promotes `peer_listen_str`!
        let peer_listener = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );
        let peer_listen_addr = start_p2p_with_addr(Arc::clone(&peer_listener)).unwrap();
        let peer_listen_str = peer_listen_addr.to_string();

        let mut s = connect_and_handshake(addr, magic, 5, gen, &peer_listen_str);
        let _ = ping_fence(&mut s, magic, 1);

        assert!(
            wait_until(Duration::from_secs(5), || {
                ctx.peer_infos()
                    .first()
                    .and_then(|p| p.advertised_addr.as_deref())
                    == Some(peer_listen_str.as_str())
            }),
            "feeler probe should verify reachable loopback peer listen addr"
        );
        let infos1 = ctx.peer_infos();
        assert_eq!(infos1.len(), 1);
        assert_eq!(infos1[0].best_height, 5);
        assert_eq!(
            infos1[0].advertised_addr.as_deref(),
            Some(peer_listen_str.as_str())
        );

        // Send a second HELLO claiming height 999 and a different address.
        write_frame_with_magic(
            &mut s,
            magic,
            MSG_HELLO,
            &encode_hello(999, [0xff; 32], "127.0.0.1:28902"),
        )
        .unwrap();
        let _ = ping_fence(&mut s, magic, 2);

        let infos2 = ctx.peer_infos();
        assert_eq!(
            infos2[0].best_height, 5,
            "duplicate HELLO must not overwrite best_height"
        );
        assert_eq!(
            infos2[0].advertised_addr.as_deref(),
            Some(peer_listen_str.as_str()),
            "duplicate HELLO must not overwrite advertised_addr"
        );
        assert_eq!(ctx.misbehavior_score(lo), 0);

        // Mid-session bad magic immediately bans and drops the peer.
        s.write_all(b"XXXX\x08\x08\x00\x00\x0012345678").unwrap();
        s.flush().unwrap();
        assert!(wait_until(Duration::from_secs(3), || ctx.is_banned(lo)));
        peer_listener.shutdown();
        ctx.shutdown();
    }

    // 2. Malformed HELLO (truncated + non-UTF-8 addr) accumulates score 50 + 50 -> ban.
    {
        let ctx = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        assert_eq!(read_frame_with_magic(&mut s, magic).unwrap().0, MSG_HELLO);

        // Truncated HELLO (< 42 bytes) -> +50
        write_frame_with_magic(&mut s, magic, MSG_HELLO, &[0u8; 20]).unwrap();
        let _ = ping_fence(&mut s, magic, 10);
        assert_eq!(ctx.misbehavior_score(lo), SCORE_MALFORMED_PAYLOAD);
        assert!(!ctx.is_banned(lo));

        // Non-UTF-8 advertised_addr in HELLO -> +50 -> banned!
        let mut bad_utf8_hello = vec![0u8; 44];
        bad_utf8_hello[40..42].copy_from_slice(&2u16.to_le_bytes());
        bad_utf8_hello[42] = 0xff;
        bad_utf8_hello[43] = 0xfe;
        write_frame_with_magic(&mut s, magic, MSG_HELLO, &bad_utf8_hello).unwrap();
        assert!(wait_until(Duration::from_secs(3), || ctx.is_banned(lo)));
        ctx.shutdown();
    }

    // 3. Pre-HELLO data frames (TX_FLUFF, TX_BUMP, DSPROOF, BLOCK) incur SCORE_PRE_HELLO_MSG (25) each.
    {
        let ctx = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        assert_eq!(read_frame_with_magic(&mut s, magic).unwrap().0, MSG_HELLO);

        for kind in [MSG_TX_FLUFF, MSG_TX_BUMP, MSG_DSPROOF] {
            write_frame_with_magic(&mut s, magic, kind, &[0u8; 4]).unwrap();
        }
        let _ = ping_fence(&mut s, magic, 20);
        assert_eq!(ctx.misbehavior_score(lo), SCORE_PRE_HELLO_MSG * 3);
        assert!(!ctx.is_banned(lo));

        // 4th pre-HELLO frame (MSG_BLOCK) reaches 100 and bans.
        write_frame_with_magic(&mut s, magic, MSG_BLOCK, &[0u8; 4]).unwrap();
        assert!(wait_until(Duration::from_secs(3), || ctx.is_banned(lo)));
        ctx.shutdown();
    }
}

// ===========================================================================
// B. Misbehavior Scoring, Ban Thresholds, Reconnect Enforcement & Ban Expiry
//    (Bitcoin Core: p2p_disconnect_ban.py, p2p_dos_header_tree.py)
// ===========================================================================

#[test]
fn btc_p2p_ban_threshold_disconnects_all_ip_sessions_blocks_reconnect_and_expires() {
    let params = NetworkParams::for_network(Network::Devnet);
    let magic = params.p2p_magic;
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);

    let ctx = NodeContext::new(
        ChainState::new_in_memory(params),
        "127.0.0.1:0".into(),
        vec![],
    );
    ctx.set_ban_duration(Duration::from_millis(250));
    let gen = ctx.chain.lock().unwrap().tip_hash();
    let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

    // Open TWO simultaneous inbound sessions from localhost.
    let mut s1 = connect_and_handshake(addr, magic, 0, gen, "");
    let mut s2 = connect_and_handshake(addr, magic, 0, gen, "");
    assert!(wait_until(Duration::from_secs(2), || {
        ctx.connected_peer_count() == 2
    }));

    // 50 pts on s1: BOTH s1 and s2 stay alive!
    write_frame_with_magic(&mut s1, magic, MSG_PING, &[1, 2, 3]).unwrap();
    let _ = ping_fence(&mut s1, magic, 101);
    let _ = ping_fence(&mut s2, magic, 102);
    assert_eq!(ctx.misbehavior_score(lo), 50);
    assert_eq!(ctx.ban_count(), 0);

    // 50 more pts on s2 -> total 100 -> BOTH s1 and s2 are forcibly disconnected!
    write_frame_with_magic(&mut s2, magic, MSG_GET_BLOCK, &[0u8; 10]).unwrap();
    assert!(wait_until(Duration::from_secs(3), || {
        ctx.is_banned(lo) && ctx.connected_peer_count() == 0
    }));
    assert_eq!(ctx.ban_count(), 1);

    // Both sockets must now observe EOF/error.
    assert!(read_frame_with_magic(&mut s1, magic).is_err());
    assert!(read_frame_with_magic(&mut s2, magic).is_err());

    // Inbound reconnect while banned is immediately dropped without HELLO.
    let mut blocked = TcpStream::connect(addr).unwrap();
    blocked
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    assert!(read_frame_with_magic(&mut blocked, magic).is_err());

    // Outbound add_peer to banned IP is rejected.
    let dummy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dummy_addr = dummy_listener.local_addr().unwrap().to_string();
    let add_err = ctx.add_peer(&dummy_addr).unwrap_err();
    assert!(add_err.contains("banned"), "err={add_err}");

    // Wait past ban expiry (250ms): ban clears, score resets, reconnect succeeds!
    assert!(wait_until(Duration::from_secs(2), || !ctx.is_banned(lo)));
    assert_eq!(ctx.misbehavior_score(lo), 0);
    assert_eq!(ctx.ban_count(), 0);

    let mut reconnected = connect_and_handshake(addr, magic, 0, gen, "");
    let _ = ping_fence(&mut reconnected, magic, 200);
    assert_eq!(ctx.connected_peer_count(), 1);

    // Manual unban clears a long ban immediately.
    ctx.set_ban_duration(Duration::from_secs(3600));
    assert!(ctx.record_misbehavior(lo, BAN_THRESHOLD, "manual ban test"));
    assert!(ctx.is_banned(lo));
    assert!(ctx.unban_ip(lo));
    assert!(!ctx.is_banned(lo));
    assert_eq!(ctx.misbehavior_score(lo), 0);

    let mut after_unban = connect_and_handshake(addr, magic, 0, gen, "");
    let _ = ping_fence(&mut after_unban, magic, 201);
    ctx.shutdown();
}

#[test]
fn btc_p2p_invalid_block_and_header_consensus_variants_ban_or_warn() {
    let params = NetworkParams::for_network(Network::Devnet);
    let magic = params.p2p_magic;
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut pow = RandomXEngine::new();

    // 1. Bad header version (version = 2) -> instant ban.
    {
        let chain = ChainState::new_in_memory(params);
        let gen = chain.tip_hash();
        let gen_ts = chain.get_header_by_height(0).unwrap().timestamp;
        let bits = chain.next_target_bits();
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        let mut s = connect_and_handshake(addr, magic, 0, gen, "");
        let bad_ver = BlockHeader {
            version: BLOCK_VERSION + 1,
            prev_hash: gen,
            merkle_root: [0x11; 32],
            timestamp: gen_ts + 300,
            target_bits: bits,
            nonce: 0,
        };
        write_frame_with_magic(&mut s, magic, MSG_HEADERS, &encode_headers(&[bad_ver])).unwrap();
        assert!(wait_until(Duration::from_secs(3), || ctx.is_banned(lo)));
        ctx.shutdown();
    }

    // 2. Timestamp <= MTP-11 (timestamp == genesis timestamp) -> instant ban.
    {
        let chain = ChainState::new_in_memory(params);
        let gen = chain.tip_hash();
        let gen_ts = chain.get_header_by_height(0).unwrap().timestamp;
        let bits = chain.next_target_bits();
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        let mut s = connect_and_handshake(addr, magic, 0, gen, "");
        let bad_mtp = BlockHeader {
            version: BLOCK_VERSION,
            prev_hash: gen,
            merkle_root: [0x22; 32],
            timestamp: gen_ts, // must be strictly > MTP-11 (gen_ts)
            target_bits: bits,
            nonce: 0,
        };
        write_frame_with_magic(&mut s, magic, MSG_HEADERS, &encode_headers(&[bad_mtp])).unwrap();
        assert!(wait_until(Duration::from_secs(3), || ctx.is_banned(lo)));
        ctx.shutdown();
    }

    // 3. Valid-PoW header + mismatched merkle_root in MSG_BLOCK -> instant ban,
    //    AND header is NOT poisoned so honest block still connects after unban!
    {
        let mut ref_chain = ChainState::new_in_memory(params);
        let (honest_b1, _, _) = ref_chain.mine_one_block([0x33; 32], &mut pow).unwrap();
        let mut bad_merkle_b1 = honest_b1.clone();
        bad_merkle_b1.transactions = vec![Transaction::new_coinbase(1, [0x44; 32], BLOCK_REWARD)];
        assert_ne!(
            Block::compute_merkle_root(&bad_merkle_b1.transactions),
            bad_merkle_b1.header.merkle_root
        );

        let ctx = NodeContext::new(
            ChainState::new_in_memory(params),
            "127.0.0.1:0".into(),
            vec![],
        );
        let gen = ctx.chain.lock().unwrap().tip_hash();
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        let mut s = connect_and_handshake(addr, magic, 1, honest_b1.header.block_hash(), "");
        write_frame_with_magic(&mut s, magic, MSG_BLOCK, &bad_merkle_b1.to_bytes()).unwrap();
        assert!(wait_until(Duration::from_secs(10), || ctx.is_banned(lo)));
        assert_eq!(ctx.chain.lock().unwrap().height(), 0);
        assert!(!ctx
            .chain
            .lock()
            .unwrap()
            .is_header_invalid(&honest_b1.header.block_hash()));

        // Unban and deliver genuine honest_b1 -> connects cleanly!
        ctx.unban_ip(lo);
        let mut s2 = connect_and_handshake(addr, magic, 1, gen, "");
        write_frame_with_magic(&mut s2, magic, MSG_BLOCK, &honest_b1.to_bytes()).unwrap();
        assert!(wait_until(Duration::from_secs(10), || {
            ctx.chain.lock().unwrap().height() == 1
        }));
        ctx.shutdown();
    }

    // 4. Future timestamp (> now + MAX_FUTURE_BLOCK_TIME) in MSG_BLOCK increments
    //    clock_skew_warnings without banning the peer.
    {
        let chain = ChainState::new_in_memory(params);
        let gen = chain.tip_hash();
        let bits = chain.next_target_bits();
        let seed = genesis_randomx_seed(&params);
        let cb = Transaction::new_coinbase(1, [0x55; 32], BLOCK_REWARD);
        let mut future_blk = Block {
            header: BlockHeader {
                version: BLOCK_VERSION,
                prev_hash: gen,
                merkle_root: Block::compute_merkle_root(std::slice::from_ref(&cb)),
                timestamp: now_unix_secs() + MAX_FUTURE_BLOCK_TIME + 300,
                target_bits: bits,
                nonce: 0,
            },
            transactions: vec![cb],
        };
        while !pow.verify_header(seed, &future_blk.header).unwrap() {
            future_blk.header.nonce += 1;
        }

        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

        let mut s = connect_and_handshake(addr, magic, 0, gen, "");
        write_frame_with_magic(&mut s, magic, MSG_BLOCK, &future_blk.to_bytes()).unwrap();
        let _ = ping_fence(&mut s, magic, 303);

        assert_eq!(ctx.chain.lock().unwrap().height(), 0);
        assert_eq!(ctx.chain.lock().unwrap().clock_skew_warnings(), 1);
        assert_eq!(ctx.misbehavior_score(lo), 0);
        assert!(!ctx.is_banned(lo));
        ctx.shutdown();
    }
}

// ===========================================================================
// C. Orphan / Unsolicited Block Flood, Pending Buffer Bounds & Rate Limits
//    (Bitcoin Core: p2p_orphan_handling.py, p2p_getaddr_caching.py)
// ===========================================================================

#[test]
fn btc_p2p_unsolicited_orphan_block_flood_bounded_and_triggers_headers_sync() {
    let params = NetworkParams::for_network(Network::Devnet);
    let magic = params.p2p_magic;
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);

    let ctx = NodeContext::new(
        ChainState::new_in_memory(params),
        "127.0.0.1:0".into(),
        vec![],
    );
    let gen = ctx.chain.lock().unwrap().tip_hash();
    let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

    let mut s = connect_and_handshake(addr, magic, 0, gen, "");

    // Flood 80 unsolicited orphan blocks with unknown parents (headers NOT known).
    // Node must NOT ban, must NOT crash/OOM, must stay at height 0, and must respond
    // with MSG_GET_HEADERS to initiate headers-first sync.
    for i in 0..80u64 {
        let mut fake_prev = [0xaa; 32];
        fake_prev[..8].copy_from_slice(&i.to_le_bytes());
        let cb = Transaction::new_coinbase(100 + i, [0x77; 32], BLOCK_REWARD);
        let orphan_blk = Block {
            header: BlockHeader {
                version: BLOCK_VERSION,
                prev_hash: fake_prev,
                merkle_root: Block::compute_merkle_root(std::slice::from_ref(&cb)),
                timestamp: now_unix_secs(),
                target_bits: params.initial_target_bits,
                nonce: i,
            },
            transactions: vec![cb],
        };
        write_frame_with_magic(&mut s, magic, MSG_BLOCK, &orphan_blk.to_bytes()).unwrap();
    }

    let replies = ping_fence(&mut s, magic, 404);
    assert!(
        replies.iter().any(|(k, _)| *k == MSG_GET_HEADERS),
        "unsolicited unknown-parent block should trigger MSG_GET_HEADERS sync"
    );
    assert_eq!(ctx.chain.lock().unwrap().height(), 0);
    assert_eq!(ctx.misbehavior_score(lo), 0);
    assert!(!ctx.is_banned(lo));
    ctx.shutdown();
}

#[test]
fn btc_p2p_pending_blocks_height_cap_bounded_during_out_of_order_flood() {
    // Use easy target_bits and 300s-spaced timestamps so LWMA stays at minimum difficulty
    // across all 260 blocks (~1-2 RandomX hashes/block -> < 2s total).
    let total = 260usize;
    let mut params = NetworkParams::for_network(Network::Devnet);
    params.initial_target_bits = 0x207f_ffff;
    params.max_target_bits = 0x207f_ffff;
    params.genesis_timestamp =
        now_unix_secs().saturating_sub(total as u64 * params.target_block_time_secs + 600);
    let magic = params.p2p_magic;
    let mut pow = RandomXEngine::new();

    // Mine 260 valid blocks (exceeds MAX_PENDING_BLOCKS = 256).
    let mut ref_chain = ChainState::new_in_memory(params);
    let mut blocks = Vec::with_capacity(total);
    let mut next_ts = params.genesis_timestamp + params.target_block_time_secs;
    for _ in 0..total {
        let (mut blk, seed, _) = ref_chain.build_block_template([0x22; 32]);
        blk.header.timestamp = next_ts;
        next_ts += params.target_block_time_secs;
        while !pow.verify_header(seed, &blk.header).unwrap() {
            blk.header.nonce = blk.header.nonce.wrapping_add(1);
        }
        ref_chain.add_block(blk.clone(), &mut pow).unwrap();
        blocks.push(blk);
    }
    let headers: Vec<BlockHeader> = blocks.iter().map(|b| b.header.clone()).collect();

    let ctx = NodeContext::new(
        ChainState::new_in_memory(params),
        "127.0.0.1:0".into(),
        vec![],
    );
    let gen = ctx.chain.lock().unwrap().tip_hash();
    let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

    let mut s = connect_and_handshake(addr, magic, 0, gen, "");
    // Send all 260 valid headers first.
    write_frame_with_magic(&mut s, magic, MSG_HEADERS, &encode_headers(&headers)).unwrap();
    assert!(wait_until(Duration::from_secs(15), || {
        ctx.chain.lock().unwrap().header_height() == total as u64
    }));

    // Deliver blocks 2..=260 (259 out-of-order blocks > MAX_PENDING_BLOCKS = 256) BEFORE block 1!
    for blk in &blocks[1..] {
        write_frame_with_magic(&mut s, magic, MSG_BLOCK, &blk.to_bytes()).unwrap();
    }
    let _ = ping_fence(&mut s, magic, 501);
    assert_eq!(ctx.chain.lock().unwrap().height(), 0);

    // Deliver block 1 -> height-aware cap preserved blocks 2..=257 (dropping only the 3 highest
    // blocks 258, 259, 260), so chain immediately cascades all the way to height 257!
    write_frame_with_magic(&mut s, magic, MSG_BLOCK, &blocks[0].to_bytes()).unwrap();
    assert!(
        wait_until(Duration::from_secs(15), || {
            ctx.chain.lock().unwrap().height() == 257
        }),
        "expected immediate height-aware cascade to 257, got {}",
        ctx.chain.lock().unwrap().height()
    );

    // Deliver the 3 dropped highest blocks (258, 259, 260) -> finishes cleanly at 260!
    for blk in &blocks[257..] {
        write_frame_with_magic(&mut s, magic, MSG_BLOCK, &blk.to_bytes()).unwrap();
    }
    assert!(
        wait_until(Duration::from_secs(15), || {
            ctx.chain.lock().unwrap().height() == total as u64
        }),
        "expected final tip height {total}, got {}",
        ctx.chain.lock().unwrap().height()
    );
    assert_eq!(ctx.chain.lock().unwrap().tip_hash(), ref_chain.tip_hash());
    ctx.shutdown();
}

#[test]
fn btc_p2p_get_peers_get_headers_rate_limits_and_per_session_gossip_cap() {
    let params = NetworkParams::for_network(Network::Devnet);
    let magic = params.p2p_magic;
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);

    let ctx = NodeContext::new(
        ChainState::new_in_memory(params),
        "127.0.0.1:0".into(),
        vec![],
    );
    let gen = ctx.chain.lock().unwrap().tip_hash();
    let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

    let mut s = connect_and_handshake(addr, magic, 0, gen, "");

    // 1. Per-session MSG_PEERS gossip cap (MAX_PEERS_RECV_PER_SESSION = 128):
    //    Send 3 batches of 64 unique valid public peers (192 total) across distinct `/16`
    //    subnets (staying within SEC-20's per-`/16` bucket cap) on one session.
    for batch in 0..3u8 {
        let peers: Vec<String> = (0..MAX_PEERS_PER_MSG)
            .map(|i| format!("198.{}.{}.1:28333", 50 + i, batch + 1))
            .collect();
        write_frame_with_magic(&mut s, magic, MSG_PEERS, &encode_peers(&peers)).unwrap();
    }
    let _ = ping_fence(&mut s, magic, 601);

    let known = ctx.peer_list();
    let learned_from_gossip = known.iter().filter(|a| a.starts_with("198.")).count();
    assert_eq!(
        learned_from_gossip,
        MAX_PEERS_PER_MSG * 2,
        "per-session gossip cap must stop at 128 peers"
    );
    assert_eq!(ctx.misbehavior_score(lo), 0);

    // 2. MSG_GET_PEERS rate limit (MAX_GET_PEERS_PER_WINDOW = 8 per 10s):
    //    Send 12 requests in a burst -> at most 8 replies, zero ban points!
    for _ in 0..12 {
        write_frame_with_magic(&mut s, magic, MSG_GET_PEERS, &[]).unwrap();
    }
    let replies = ping_fence(&mut s, magic, 602);
    let peers_replies = replies.iter().filter(|(k, _)| *k == MSG_PEERS).count();
    assert_eq!(
        peers_replies, 8,
        "expected exactly MAX_GET_PEERS_PER_WINDOW=8 replies, got {peers_replies}"
    );
    assert_eq!(ctx.misbehavior_score(lo), 0);

    // 3. MSG_GET_HEADERS rate limit (MAX_GET_HEADERS_PER_WINDOW = 32 per 10s):
    //    Send 38 requests in a burst -> at most 32 replies, zero ban points!
    let gh = encode_get_headers(&[gen]);
    for _ in 0..38 {
        write_frame_with_magic(&mut s, magic, MSG_GET_HEADERS, &gh).unwrap();
    }
    let gh_replies = ping_fence(&mut s, magic, 603);
    let hdr_replies = gh_replies.iter().filter(|(k, _)| *k == MSG_HEADERS).count();
    assert_eq!(
        hdr_replies, 32,
        "expected exactly MAX_GET_HEADERS_PER_WINDOW=32 replies, got {hdr_replies}"
    );
    assert_eq!(ctx.misbehavior_score(lo), 0);
    assert!(!ctx.is_banned(lo));
    ctx.shutdown();
}

#[test]
fn btc_p2p_tx_relay_benign_rejections_vs_malicious_consensus_violations() {
    let params = NetworkParams::for_network(Network::Devnet);
    let magic = params.p2p_magic;
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob_hash = [0x88; 32];

    let mut chain = ChainState::new_in_memory(params);
    for _ in 0..3 {
        chain.mine_one_block(alice_hash, &mut pow).unwrap();
    }
    let u = sorted_utxos(&chain, alice_hash);
    // u[0] at height 1 is mature at spend_height=4 (1+2<=4); u[2] at height 3 is immature (3+2>4)!
    let mature_utxo = u[0].clone();
    let immature_utxo = u[2].clone();

    let valid_tx = alice
        .build_and_sign_tx(
            std::slice::from_ref(&mature_utxo),
            bob_hash,
            40_000_000,
            100_000,
        )
        .unwrap();

    // Benign #1: immature coinbase spend (validly signed).
    let immature_tx = alice
        .build_and_sign_tx(&[immature_utxo], bob_hash, 40_000_000, 100_000)
        .unwrap();

    // Benign #2: below-dust policy output (1,000 grains < DUST_FLOOR=5,000, >= CONSENSUS_MIN_OUTPUT=1).
    let mut dust_tx = valid_tx.clone();
    dust_tx.outputs = vec![Output::new_v1(bob_hash, 1_000)];

    // Benign #3: fee too low (< MIN_RELAY_FEE_PER_BYTE).
    let mut low_fee_tx = valid_tx.clone();
    low_fee_tx.outputs = vec![Output::new_v1(bob_hash, BLOCK_REWARD - 10)];

    // Benign #4: missing UTXO.
    let mut missing_tx = valid_tx.clone();
    missing_tx.inputs[0].height = 999;

    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
    let tip = ctx.chain.lock().unwrap().tip_hash();
    let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

    let mut s = connect_and_handshake(addr, magic, 3, tip, "");

    // All 4 benign rejections must NOT add any misbehavior score.
    for benign in [&immature_tx, &dust_tx, &low_fee_tx, &missing_tx] {
        write_frame_with_magic(&mut s, magic, MSG_TX_FLUFF, &benign.to_bytes()).unwrap();
    }
    let _ = ping_fence(&mut s, magic, 701);
    assert_eq!(ctx.misbehavior_score(lo), 0);
    assert!(!ctx.is_banned(lo));
    assert_eq!(ctx.chain.lock().unwrap().mempool_len(), 0);

    // Also verify per-session TX rate limit (MAX_TX_PER_WINDOW = 256) doesn't ban or stall.
    let missing_bytes = missing_tx.to_bytes();
    for _ in 0..270 {
        write_frame_with_magic(&mut s, magic, MSG_TX_FLUFF, &missing_bytes).unwrap();
    }
    let _ = ping_fence(&mut s, magic, 702);
    assert_eq!(ctx.misbehavior_score(lo), 0);
    assert!(!ctx.is_banned(lo));
    ctx.shutdown();

    // Malicious consensus violations MUST instant-ban:
    // (a) Coinbase tx sent over MSG_TX_FLUFF
    // (b) Unsupported output address version (99)
    // (c) Unsorted outputs
    let cb_tx = Transaction::new_coinbase(4, bob_hash, BLOCK_REWARD);

    let mut bad_ver_tx = valid_tx.clone();
    bad_ver_tx.outputs = vec![Output::new(99, bob_hash, 10_000_000)];

    let mut unsorted_out_tx = valid_tx.clone();
    unsorted_out_tx.outputs = vec![
        Output::new_v1([0xff; 32], 10_000_000),
        Output::new_v1([0x01; 32], 10_000_000),
    ];

    for (label, bad_tx) in [
        ("coinbase over MSG_TX_FLUFF", cb_tx),
        ("unsupported output addr_version", bad_ver_tx),
        ("unsorted outputs", unsorted_out_tx),
    ] {
        let mut c = ChainState::new_in_memory(params);
        for _ in 0..3 {
            c.mine_one_block(alice_hash, &mut pow).unwrap();
        }
        let tip_h = c.tip_hash();
        let ctx_m = NodeContext::new(c, "127.0.0.1:0".into(), vec![]);
        let addr_m = start_p2p_with_addr(Arc::clone(&ctx_m)).unwrap();

        let mut sm = connect_and_handshake(addr_m, magic, 3, tip_h, "");
        write_frame_with_magic(&mut sm, magic, MSG_TX_FLUFF, &bad_tx.to_bytes()).unwrap();
        assert!(
            wait_until(Duration::from_secs(10), || ctx_m.is_banned(lo)),
            "malicious tx '{label}' must ban peer"
        );
        ctx_m.shutdown();
    }
}

// ===========================================================================
// D. Locator Edge Cases, Stalled IBD Failover, 3-Node Reorg, FSS-RBF & DSProof
//    (Bitcoin Core: p2p_ibd_stalling.py, p2p_timeouts.py, p2p_reorg)
// ===========================================================================

#[test]
fn btc_p2p_locator_edge_cases_divergent_forks_empty_and_unknown_locators() {
    let params = NetworkParams::for_network(Network::Devnet);
    let magic = params.p2p_magic;
    let mut pow = RandomXEngine::new();

    let mut chain = ChainState::new_in_memory(params);
    let mut hashes = vec![chain.tip_hash()];
    for _ in 0..10 {
        let (b, _, _) = chain.mine_one_block([0x11; 32], &mut pow).unwrap();
        hashes.push(b.header.block_hash());
    }
    assert_eq!(chain.height(), 10);

    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
    let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();
    let mut s = connect_and_handshake(addr, magic, 0, hashes[0], "");

    let ask_locator = |stream: &mut TcpStream, loc: &[[u8; 32]]| -> Vec<BlockHeader> {
        write_frame_with_magic(stream, magic, MSG_GET_HEADERS, &encode_get_headers(loc)).unwrap();
        let (k, p) = read_frame_with_magic(stream, magic).unwrap();
        assert_eq!(k, MSG_HEADERS);
        decode_headers(&p).unwrap()
    };

    // 1. Empty locator -> returns headers 1..=10.
    let h_empty = ask_locator(&mut s, &[]);
    assert_eq!(h_empty.len(), 10);
    assert_eq!(h_empty[0].block_hash(), hashes[1]);
    assert_eq!(h_empty[9].block_hash(), hashes[10]);

    // 2. All-unknown locator -> falls back to genesis, returns 1..=10.
    let h_unk = ask_locator(&mut s, &[[0xaa; 32], [0xbb; 32]]);
    assert_eq!(h_unk.len(), 10);
    assert_eq!(h_unk[0].block_hash(), hashes[1]);

    // 3. Exact tip in locator -> returns 0 headers.
    let h_tip = ask_locator(&mut s, &[hashes[10], hashes[0]]);
    assert!(h_tip.is_empty());

    // 4. Mid-chain hash -> returns 6..=10.
    let h_mid = ask_locator(&mut s, &[hashes[5], hashes[0]]);
    assert_eq!(h_mid.len(), 5);
    assert_eq!(h_mid[0].block_hash(), hashes[6]);
    assert_eq!(h_mid[4].block_hash(), hashes[10]);

    // 5. Divergent fork locator [fork8, fork7, hashes[4], genesis] -> returns 5..=10.
    let h_fork = ask_locator(&mut s, &[[0xf8; 32], [0xf7; 32], hashes[4], hashes[0]]);
    assert_eq!(h_fork.len(), 6);
    assert_eq!(h_fork[0].block_hash(), hashes[5]);
    assert_eq!(h_fork[5].block_hash(), hashes[10]);

    // 6. Reversed locator [hashes[2], hashes[8]] -> matches first known hash (hashes[2]), returns 3..=10.
    let h_rev = ask_locator(&mut s, &[hashes[2], hashes[8]]);
    assert_eq!(h_rev.len(), 8);
    assert_eq!(h_rev[0].block_hash(), hashes[3]);

    ctx.shutdown();
}

#[test]
fn btc_p2p_ibd_stalled_peer_disconnect_failover_to_healthy_peer() {
    let params = NetworkParams::for_network(Network::Devnet);
    let magic = params.p2p_magic;
    let mut pow = RandomXEngine::new();

    // Honest Node A mines 5 blocks.
    let mut chain_a = ChainState::new_in_memory(params);
    let mut blocks = Vec::new();
    for _ in 0..5 {
        let (b, _, _) = chain_a.mine_one_block([0x11; 32], &mut pow).unwrap();
        blocks.push(b);
    }
    let tip5 = chain_a.tip_hash();
    let headers: Vec<BlockHeader> = blocks.iter().map(|b| b.header.clone()).collect();

    let ctx_a = NodeContext::new(chain_a, "127.0.0.1:0".into(), vec![]);
    let addr_a = start_p2p_with_addr(Arc::clone(&ctx_a)).unwrap();

    // Syncing Node B starts at genesis (no initial peers yet).
    let ctx_b = NodeContext::new(
        ChainState::new_in_memory(params),
        "127.0.0.1:0".into(),
        vec![],
    );
    let addr_b = start_p2p_with_addr(Arc::clone(&ctx_b)).unwrap();

    // Stalled peer connects to B, sends all 5 valid headers, receives GET_BLOCK requests,
    // and withholds ALL block bodies!
    let mut stalled = connect_and_handshake(addr_b, magic, 5, tip5, "");
    write_frame_with_magic(&mut stalled, magic, MSG_HEADERS, &encode_headers(&headers)).unwrap();

    // Wait until B has validated all 5 headers AND requested blocks from the stalled peer.
    stalled
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut requested = 0usize;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline && requested < 5 {
        match read_frame_with_magic(&mut stalled, magic) {
            Ok((MSG_GET_BLOCK, _)) => requested += 1,
            Ok(_) => {}
            Err(_) => break,
        }
    }
    assert_eq!(
        requested, 5,
        "B should have 5 in-flight blocks requested from stalled peer"
    );
    assert_eq!(ctx_b.chain.lock().unwrap().header_height(), 5);
    assert_eq!(ctx_b.chain.lock().unwrap().height(), 0);

    // Connect Honest Node A while stalled peer still holds all 5 in-flight blocks.
    ctx_b.add_peer(&addr_a.to_string()).unwrap();
    assert!(wait_until(Duration::from_secs(10), || {
        ctx_b.connected_peer_count() == 2
    }));

    // Now drop the stalled peer -> B's reader cleanup clears its inflight_blocks and immediately
    // re-requests all 5 missing blocks from Honest Node A!
    drop(stalled);

    assert!(
        wait_until(Duration::from_secs(15), || {
            ctx_b.chain.lock().unwrap().height() == 5
        }),
        "Node B failed to fail over to healthy peer A after stalled peer disconnected (height={})",
        ctx_b.chain.lock().unwrap().height()
    );
    assert_eq!(ctx_b.chain.lock().unwrap().tip_hash(), tip5);

    ctx_b.shutdown();
    ctx_a.shutdown();
}

#[test]
fn btc_p2p_three_node_live_reorg_propagation_and_tx_resurrection() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();
    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob_hash = [0x99; 32];

    // Build shared 3-block base chain.
    let mut base_blocks = Vec::new();
    let mut chain_a = ChainState::new_in_memory(params);
    for _ in 0..3 {
        let (b, _, _) = chain_a.mine_one_block(alice_hash, &mut pow).unwrap();
        base_blocks.push(b);
    }
    let clone_base = |pow: &mut RandomXEngine| {
        let mut c = ChainState::new_in_memory(params);
        for b in &base_blocks {
            c.add_block(b.clone(), pow).unwrap();
        }
        c
    };

    let mut chain_d = clone_base(&mut pow);
    let chain_b = clone_base(&mut pow);
    let chain_c = clone_base(&mut pow);

    // Alice builds a real SQIsign tx spending height-1 coinbase (mature at height 4).
    let u = sorted_utxos(&chain_a, alice_hash);
    let tx_keep = alice
        .build_and_sign_tx(&[u[0].clone()], bob_hash, 40_000_000, 100_000)
        .unwrap();
    let tx_keep_id = tx_keep.txid();

    // Start 3-node chain topology: C -> B -> A.
    let ctx_a = NodeContext::new(chain_a, "127.0.0.1:0".into(), vec![]);
    let addr_a = start_p2p_with_addr(Arc::clone(&ctx_a)).unwrap();

    let ctx_b = NodeContext::new(chain_b, "127.0.0.1:0".into(), vec![addr_a.to_string()]);
    let addr_b = start_p2p_with_addr(Arc::clone(&ctx_b)).unwrap();

    let ctx_c = NodeContext::new(chain_c, "127.0.0.1:0".into(), vec![addr_b.to_string()]);
    let _addr_c = start_p2p_with_addr(Arc::clone(&ctx_c)).unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        ctx_a.connected_peer_count() == 1
            && ctx_b.connected_peer_count() == 2
            && ctx_c.connected_peer_count() == 1
    }));

    // Node A puts tx_keep in mempool, mines block 4A, and broadcasts live -> B and C accept 4A.
    ctx_a
        .chain
        .lock()
        .unwrap()
        .add_to_mempool(tx_keep.clone())
        .unwrap();
    let blk_4a = {
        let (mut tpl, seed, _) = ctx_a
            .chain
            .lock()
            .unwrap()
            .try_build_block_template_to(ADDR_VERSION_SQISIGN_L1, alice_hash)
            .unwrap();
        while !pow.verify_header(seed, &tpl.header).unwrap() {
            tpl.header.nonce += 1;
        }
        tpl
    };
    let tip_4a = blk_4a.header.block_hash();
    assert_eq!(ctx_a.submit_local_block(blk_4a).unwrap(), (4, true));

    assert!(wait_until(Duration::from_secs(10), || {
        ctx_b.chain.lock().unwrap().tip_hash() == tip_4a
            && ctx_c.chain.lock().unwrap().tip_hash() == tip_4a
    }));
    assert!(!ctx_a.chain.lock().unwrap().mempool_contains(&tx_keep_id));
    assert!(!ctx_c.chain.lock().unwrap().mempool_contains(&tx_keep_id));

    // Fork Miner D (at height 3) mines a heavier 2-block fork 4B -> 5B without tx_keep!
    chain_d.mine_one_block([0xd1; 32], &mut pow).unwrap();
    chain_d.mine_one_block([0xd2; 32], &mut pow).unwrap();
    let tip_5b = chain_d.tip_hash();
    assert_eq!(chain_d.height(), 5);

    let ctx_d = NodeContext::new(chain_d, "127.0.0.1:0".into(), vec![addr_a.to_string()]);
    let _addr_d = start_p2p_with_addr(Arc::clone(&ctx_d)).unwrap();

    // Reorg MUST propagate across all 3 nodes A -> B -> C, converging on 5B AND resurrecting
    // tx_keep back into the mempool on A, B, and C!
    assert!(
        wait_until(Duration::from_secs(30), || {
            ctx_a.chain.lock().unwrap().tip_hash() == tip_5b
                && ctx_b.chain.lock().unwrap().tip_hash() == tip_5b
                && ctx_c.chain.lock().unwrap().tip_hash() == tip_5b
        }),
        "3-node reorg failed: A={} B={} C={}",
        ctx_a.chain.lock().unwrap().height(),
        ctx_b.chain.lock().unwrap().height(),
        ctx_c.chain.lock().unwrap().height(),
    );
    assert!(
        wait_until(Duration::from_secs(5), || {
            ctx_a.chain.lock().unwrap().mempool_contains(&tx_keep_id)
                && ctx_b.chain.lock().unwrap().mempool_contains(&tx_keep_id)
                && ctx_c.chain.lock().unwrap().mempool_contains(&tx_keep_id)
        }),
        "disconnected tx_keep must be resurrected into mempool on A, B, and C"
    );

    ctx_d.shutdown();
    ctx_c.shutdown();
    ctx_b.shutdown();
    ctx_a.shutdown();
}

#[test]
fn btc_p2p_live_fss_rbf_bump_and_legitimate_dsproof_relay() {
    let dir_a = temp_dir("rbf_dsproof_a");
    let dir_b = temp_dir("rbf_dsproof_b");
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob_hash = [0xb0; 32];
    let evil_hash = [0xe0; 32];

    let mut chain_a = ChainState::new_in_memory(params);
    let mut chain_b = ChainState::new_in_memory(params);
    for _ in 0..4 {
        let (b, _, _) = chain_a.mine_one_block(alice_hash, &mut pow).unwrap();
        chain_b.add_block(b, &mut pow).unwrap();
    }
    let utxos = sorted_utxos(&chain_a, alice_hash);
    assert!(utxos.len() >= 2);
    let u0 = utxos[0].clone();
    let u1 = utxos[1].clone();

    let ctx_a = NodeContext::new(chain_a, "127.0.0.1:0".into(), vec![]);
    let addr_a = start_p2p_with_addr(Arc::clone(&ctx_a)).unwrap();
    let (rpc_a, cookie_a) = start_rpc_with_addr(Arc::clone(&ctx_a), "127.0.0.1:0", &dir_a).unwrap();

    let ctx_b = NodeContext::new(chain_b, "127.0.0.1:0".into(), vec![addr_a.to_string()]);
    let _addr_b = start_p2p_with_addr(Arc::clone(&ctx_b)).unwrap();
    let (rpc_b, cookie_b) = start_rpc_with_addr(Arc::clone(&ctx_b), "127.0.0.1:0", &dir_b).unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        ctx_a.connected_peer_count() == 1 && ctx_b.connected_peer_count() == 1
    }));

    // 1. Legitimate DSProof relay: submit honest tx1 via fast_fluff on A -> reaches B.
    let tx1 = alice
        .build_and_sign_tx(std::slice::from_ref(&u0), bob_hash, 40_000_000, 100_000)
        .unwrap();
    let tx1_id = tx1.txid();
    let tx1_hex_id = hex::encode(tx1_id);
    call_rpc(
        &rpc_a.to_string(),
        "submit_tx",
        serde_json::json!({ "tx_hex": hex::encode(tx1.to_bytes()), "fast_fluff": true }),
        Some(&cookie_a),
    )
    .unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        ctx_b.chain.lock().unwrap().mempool_contains(&tx1_id)
    }));

    // Submit unauthorized double-spend tx_evil spending u0 to evil_hash on A -> rejected,
    // emits DSProof, and relays MSG_DSPROOF to B!
    let tx_evil = alice
        .build_and_sign_tx(&[u0], evil_hash, 40_000_000, 200_000)
        .unwrap();
    assert!(call_rpc(
        &rpc_a.to_string(),
        "submit_tx",
        serde_json::json!({ "tx_hex": hex::encode(tx_evil.to_bytes()) }),
        Some(&cookie_a),
    )
    .is_err());

    assert!(wait_until(Duration::from_secs(5), || {
        ctx_a.chain.lock().unwrap().has_dsproof_for_tx(&tx1_id)
            && ctx_b.chain.lock().unwrap().has_dsproof_for_tx(&tx1_id)
    }));

    let gt_b = call_rpc(
        &rpc_b.to_string(),
        "get_tx",
        serde_json::json!({ "txid": tx1_hex_id }),
        Some(&cookie_b),
    )
    .unwrap();
    assert_eq!(gt_b["double_spend_detected"], true);
    let dsp_b = call_rpc(
        &rpc_b.to_string(),
        "dsproofs",
        serde_json::json!({}),
        Some(&cookie_b),
    )
    .unwrap();
    assert_eq!(dsp_b.as_array().unwrap().len(), 1);

    // 2. Ownership-Proven FSS-RBF (`bump_tx` RPC -> `MSG_TX_BUMP` relay to B):
    //    Spend u1 to Bob (40M) + change to Alice (59.9M), fee=100k.
    let tx2 = alice
        .build_and_sign_tx(std::slice::from_ref(&u1), bob_hash, 40_000_000, 100_000)
        .unwrap();
    let tx2_id = tx2.txid();
    // Identify Alice's change key from tx2's outputs.
    let change_out = tx2
        .outputs
        .iter()
        .find(|o| o.addr_hash != bob_hash)
        .expect("change output")
        .clone();
    let change_key = alice
        .keys
        .iter()
        .find(|k| k.addr_hash().unwrap() == change_out.addr_hash)
        .expect("alice owns change key")
        .clone();

    call_rpc(
        &rpc_a.to_string(),
        "submit_tx",
        serde_json::json!({ "tx_hex": hex::encode(tx2.to_bytes()), "fast_fluff": true }),
        Some(&cookie_a),
    )
    .unwrap();
    assert!(wait_until(Duration::from_secs(5), || {
        ctx_b.chain.lock().unwrap().mempool_contains(&tx2_id)
    }));

    // Build replacement tx2_bump preserving Bob's 40M output identically and shrinking Alice's change
    // by 200_000 grains (new fee = 300_000) with a valid RbfShrinkProof signed by change_key!
    let mut outputs_bump = vec![
        Output::new_v1(bob_hash, 40_000_000),
        Output::new_v1(change_out.addr_hash, change_out.amount - 200_000),
    ];
    outputs_bump.sort();
    let mut tx2_bump = Transaction {
        coinbase_height: None,
        inputs: vec![u1.0],
        outputs: outputs_bump,
        auth: vec![],
    };
    let sh = tx2_bump.sighash(&[u1.1]);
    let spend_sig = sign_message(&alice.keys[0].secret_key_bytes().unwrap(), &sh).unwrap();
    tx2_bump.auth = vec![TxAuth::single_sig(
        alice.keys[0].pubkey_bytes().unwrap(),
        spend_sig,
    )];
    let tx2_bump_id = tx2_bump.txid();

    let shrink_digest = rbf_shrink_sighash(&tx2_id, &tx2_bump_id);
    let shrink_sig = sign_message(&change_key.secret_key_bytes().unwrap(), &shrink_digest).unwrap();
    let bump = TxBump {
        tx: tx2_bump,
        shrink_proofs: vec![RbfShrinkProof {
            old_txid: tx2_id,
            auth: TxAuth::single_sig(change_key.pubkey_bytes().unwrap(), shrink_sig),
        }],
    };

    let bump_resp = call_rpc(
        &rpc_a.to_string(),
        "bump_tx",
        serde_json::json!({ "bump_hex": hex::encode(bump.to_bytes()) }),
        Some(&cookie_a),
    )
    .unwrap();
    assert_eq!(bump_resp["txid"], hex::encode(tx2_bump_id));
    assert_eq!(bump_resp["replaced_txids"][0], hex::encode(tx2_id));

    // Verify replacement propagated over live P2P MSG_TX_BUMP to Node B!
    assert!(
        wait_until(Duration::from_secs(5), || {
            let c = ctx_b.chain.lock().unwrap();
            c.mempool_contains(&tx2_bump_id) && !c.mempool_contains(&tx2_id)
        }),
        "Node B did not apply relayed MSG_TX_BUMP replacement"
    );

    ctx_b.shutdown();
    ctx_a.shutdown();
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

// ===========================================================================
// E. RPC Adversarial Inputs, HTTP Edge Cases, Auth, Concurrency & Mining
//    (Bitcoin Core: rpc_blockchain.py, rpc_rawtransaction.py, rpc_net.py, rpc_getblocktemplate.py)
// ===========================================================================

#[test]
fn btc_rpc_http_framing_adversarial_and_auth_variants() {
    let dir = temp_dir("rpc_http_adv");
    let params = NetworkParams::for_network(Network::Devnet);
    let ctx = NodeContext::new(
        ChainState::new_in_memory(params),
        "127.0.0.1:0".into(),
        vec![],
    );
    let (rpc_addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
    let addr_str = rpc_addr.to_string();

    // 1. Disallowed HTTP methods -> 405 with Allow: POST.
    for method in ["GET", "PUT", "DELETE", "HEAD", "OPTIONS"] {
        let req = format!("{method} / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        let resp = send_raw_http(rpc_addr, req.as_bytes());
        assert!(
            resp.starts_with("HTTP/1.1 405") && resp.contains("Allow: POST"),
            "method {method} got: {resp}"
        );
    }

    // 2. Transfer-Encoding: chunked -> 400 Bad Request.
    let te_req = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nX-Scruple-Cookie: {cookie}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"
    );
    assert!(send_raw_http(rpc_addr, te_req.as_bytes()).starts_with("HTTP/1.1 400"));

    // 3. Malformed request lines -> 400.
    for bad_rl in [
        "POST /\r\n\r\n",
        "POST / HTTP/2.0\r\n\r\n",
        "POST / HTTP/1.1 EXTRA\r\n\r\n",
    ] {
        let resp = send_raw_http(rpc_addr, bad_rl.as_bytes());
        assert!(
            resp.starts_with("HTTP/1.1 400"),
            "bad request line {bad_rl:?} got: {resp}"
        );
    }

    // 4. Non-UTF-8 header bytes & header without colon -> 400.
    let mut bad_utf8 = b"POST / HTTP/1.1\r\nX-Bad: ".to_vec();
    bad_utf8.extend_from_slice(&[0xff, 0xfe, b'\r', b'\n', b'\r', b'\n']);
    assert!(send_raw_http(rpc_addr, &bad_utf8).starts_with("HTTP/1.1 400"));

    let no_colon = b"POST / HTTP/1.1\r\nMalformedHeaderWithoutColon\r\n\r\n";
    assert!(send_raw_http(rpc_addr, no_colon).starts_with("HTTP/1.1 400"));

    // 5. Too many headers (> MAX_RPC_HEADER_LINES) -> 431.
    let mut many_hdrs = String::from("POST / HTTP/1.1\r\n");
    for i in 0..=MAX_RPC_HEADER_LINES {
        many_hdrs.push_str(&format!("X-H-{i}: v\r\n"));
    }
    many_hdrs.push_str("\r\n");
    assert!(send_raw_http(rpc_addr, many_hdrs.as_bytes()).starts_with("HTTP/1.1 431"));

    // 6. Oversized single header line (> MAX_RPC_HEADER_LINE_LEN) -> 431.
    let huge_hdr = format!(
        "POST / HTTP/1.1\r\nX-Huge: {}\r\n\r\n",
        "a".repeat(MAX_RPC_HEADER_LINE_LEN + 10)
    );
    assert!(send_raw_http(rpc_addr, huge_hdr.as_bytes()).starts_with("HTTP/1.1 431"));

    // 7. Invalid Content-Length values -> 400 / 413.
    for (cl, expected_prefix) in [
        ("-5", "HTTP/1.1 400"),
        ("abc", "HTTP/1.1 400"),
        ("", "HTTP/1.1 400"),
        ("99999999999999999999999999999", "HTTP/1.1 413"),
    ] {
        let req = format!(
            "POST / HTTP/1.1\r\nX-Scruple-Cookie: {cookie}\r\nContent-Length: {cl}\r\n\r\n"
        );
        let resp = send_raw_http(rpc_addr, req.as_bytes());
        assert!(
            resp.starts_with(expected_prefix),
            "CL={cl:?} expected {expected_prefix}, got {resp}"
        );
    }

    // 8. Truncated body (EOF mid-body) -> 400.
    {
        let mut s = TcpStream::connect(rpc_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nX-Scruple-Cookie: {cookie}\r\nContent-Length: 100\r\n\r\n{{\"m\":"
        );
        s.write_all(req.as_bytes()).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.1 400"), "resp={resp}");
    }

    // 9. HTTP Auth variants: Bearer (401), invalid base64 (401), wrong Basic (401),
    //    raw cookie Basic (200), user:cookie Basic (200), valid X-Scruple-Cookie + bad Basic (200).
    let body = r#"{"method":"ban_list","params":{}}"#;
    let auth_cases = vec![
        (
            format!("Authorization: Bearer {cookie}\r\n"),
            "HTTP/1.1 401",
        ),
        (
            "Authorization: Basic !!!not-base64!!!\r\n".to_string(),
            "HTTP/1.1 401",
        ),
        (
            format!(
                "Authorization: Basic {}\r\n",
                encode_base64(format!("user:{}", "00".repeat(32)).as_bytes())
            ),
            "HTTP/1.1 401",
        ),
        (
            format!(
                "Authorization: Basic {}\r\n",
                encode_base64(cookie.as_bytes())
            ),
            "HTTP/1.1 200 OK",
        ),
        (
            format!(
                "Authorization: Basic {}\r\n",
                encode_base64(format!("anyuser:{cookie}").as_bytes())
            ),
            "HTTP/1.1 200 OK",
        ),
        (
            format!("X-Scruple-Cookie: {cookie}\r\nAuthorization: Basic bad\r\n"),
            "HTTP/1.1 200 OK",
        ),
    ];
    for (auth_hdr, expected) in auth_cases {
        let req = format!(
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n{auth_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let resp = send_raw_http(rpc_addr, req.as_bytes());
        assert!(
            resp.starts_with(expected),
            "auth {auth_hdr:?} expected {expected}, got {resp}"
        );
    }

    // 10. Invalid JSON body, non-object params, and unknown RPC method -> ok:false.
    let bad_json_req = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nX-Scruple-Cookie: {cookie}\r\nContent-Length: 5\r\n\r\n{{bad!"
    );
    let bad_json_resp = send_raw_http(rpc_addr, bad_json_req.as_bytes());
    assert!(bad_json_resp.contains("\"ok\":false") && bad_json_resp.contains("invalid RPC JSON"));

    for bad_params in [
        serde_json::json!([1, 2, 3]),
        serde_json::json!("string"),
        serde_json::json!(42),
    ] {
        let err = call_rpc(&addr_str, "info", bad_params, Some(&cookie)).unwrap_err();
        assert!(err.contains("JSON object"), "err={err}");
    }
    let unk = call_rpc(
        &addr_str,
        "nonexistent_method",
        serde_json::json!({}),
        Some(&cookie),
    )
    .unwrap_err();
    assert!(unk.contains("unknown RPC method"), "err={unk}");

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn btc_rpc_rawtransaction_blockchain_and_net_adversarial_params() {
    let dir = temp_dir("rpc_adv_params");
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let alice_hex = hex::encode(alice_hash);
    let unseen_hex = "99".repeat(32);

    // Pruned chain (keep = 2) with 4 mined blocks -> heights 1..=2 pruned, 3..=4 retained.
    let mut chain = ChainState::open_with_unsafe_small_prune(params, &dir, 2, &mut pow).unwrap();
    for _ in 0..4 {
        chain.mine_one_block(alice_hash, &mut pow).unwrap();
    }
    let u = sorted_utxos(&chain, alice_hash);
    let valid_tx = alice
        .build_and_sign_tx(&[u[0].clone()], [0x55; 32], 40_000_000, 100_000)
        .unwrap();
    let valid_tx_bytes = valid_tx.to_bytes();

    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
    ctx.set_dandelion_config(DandelionConfig {
        epoch_duration: Duration::from_secs(600),
        embargo_duration: Duration::from_secs(60),
        stem_probability: 1.0,
    });
    let p2p_addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();
    let (rpc_addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
    let addr_str = rpc_addr.to_string();

    // 1. submit_tx adversarial inputs.
    let mut trailing_tx = valid_tx_bytes.clone();
    trailing_tx.push(0x00);
    let cb_tx = Transaction::new_coinbase(5, alice_hash, BLOCK_REWARD);

    for bad in [
        serde_json::json!({}),
        serde_json::json!({ "tx_hex": 123 }),
        serde_json::json!({ "tx_hex": "abc" }), // odd hex length
        serde_json::json!({ "tx_hex": "zzzz" }), // non-hex
        serde_json::json!({ "tx_hex": "deadbeef" }), // garbage tx bytes
        serde_json::json!({ "tx_hex": hex::encode(&trailing_tx) }), // trailing byte
        serde_json::json!({ "tx_hex": "aa".repeat(MAX_TX_SIZE + 1) }), // oversized
        serde_json::json!({ "tx_hex": hex::encode(&valid_tx_bytes), "fast_fluff": "yes" }),
        serde_json::json!({ "tx_hex": hex::encode(cb_tx.to_bytes()) }), // coinbase rejected
    ] {
        assert!(
            call_rpc(&addr_str, "submit_tx", bad.clone(), Some(&cookie)).is_err(),
            "submit_tx should fail for {bad}"
        );
    }

    // Valid submit_tx with fast_fluff: true skips Dandelion stem pool!
    let sub = call_rpc(
        &addr_str,
        "submit_tx",
        serde_json::json!({ "tx_hex": hex::encode(&valid_tx_bytes), "fast_fluff": true }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(sub["fast_fluff"], true);
    assert_eq!(ctx.dandelion_stem_pool_len(), 0);
    assert!(ctx.dandelion_is_fluffed(&valid_tx.txid()));

    // 2. bump_tx adversarial inputs.
    for bad in [
        serde_json::json!({}),
        serde_json::json!({ "bump_hex": "not-hex!" }),
        serde_json::json!({ "bump_hex": "deadbeef" }),
        serde_json::json!({ "bump_hex": "aa".repeat(MAX_TX_BUMP_LEN + 1) }),
    ] {
        assert!(
            call_rpc(&addr_str, "bump_tx", bad.clone(), Some(&cookie)).is_err(),
            "bump_tx should fail for {bad}"
        );
    }

    // 3. get_block adversarial & pruned edge cases.
    for bad in [
        serde_json::json!({}),
        serde_json::json!({ "height": 9999 }),
        serde_json::json!({ "height": "0" }),
        serde_json::json!({ "hash": "aa".repeat(32) }),
        serde_json::json!({ "hash": "abcd" }),
        serde_json::json!({ "hash": "zz".repeat(32) }),
        serde_json::json!({ "hash": 12345 }),
    ] {
        assert!(
            call_rpc(&addr_str, "get_block", bad.clone(), Some(&cookie)).is_err(),
            "get_block should fail for {bad}"
        );
    }
    let pruned_err = call_rpc(
        &addr_str,
        "get_block",
        serde_json::json!({ "height": 1 }),
        Some(&cookie),
    )
    .unwrap_err();
    assert!(pruned_err.contains("pruned"), "err={pruned_err}");

    // 4. seen_addresses adversarial & valid cases.
    assert!(call_rpc(
        &addr_str,
        "seen_addresses",
        serde_json::json!({}),
        Some(&cookie)
    )
    .is_err());
    assert!(call_rpc(
        &addr_str,
        "seen_addresses",
        serde_json::json!({ "addr_hashes": ["bad"] }),
        Some(&cookie),
    )
    .is_err());
    let oversized_filter: Vec<String> = (0..=MAX_ADDR_HASH_FILTER)
        .map(|_| "11".repeat(32))
        .collect();
    assert!(call_rpc(
        &addr_str,
        "seen_addresses",
        serde_json::json!({ "addr_hashes": oversized_filter }),
        Some(&cookie),
    )
    .is_err());
    let empty_seen = call_rpc(
        &addr_str,
        "seen_addresses",
        serde_json::json!({ "addr_hashes": [] }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(empty_seen, serde_json::json!([]));

    let seen = call_rpc(
        &addr_str,
        "seen_addresses",
        serde_json::json!({ "addr_hashes": [&alice_hex, &unseen_hex] }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(seen, serde_json::json!([alice_hex]));

    // 5. add_peer & ban_list edge cases.
    assert!(call_rpc(&addr_str, "add_peer", serde_json::json!({}), Some(&cookie)).is_err());
    assert!(call_rpc(
        &addr_str,
        "add_peer",
        serde_json::json!({ "peer": "" }),
        Some(&cookie),
    )
    .is_err());
    assert!(call_rpc(
        &addr_str,
        "add_peer",
        serde_json::json!({ "peer": p2p_addr.to_string() }),
        Some(&cookie),
    )
    .is_err());

    let evil_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
    ctx.record_misbehavior(evil_ip, BAN_THRESHOLD, "rpc ban_list check");
    let ban_err = call_rpc(
        &addr_str,
        "add_peer",
        serde_json::json!({ "address": "203.0.113.99:28333" }),
        Some(&cookie),
    )
    .unwrap_err();
    assert!(ban_err.contains("banned"), "err={ban_err}");

    let bl = call_rpc(&addr_str, "ban_list", serde_json::json!({}), Some(&cookie)).unwrap();
    let arr = bl.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["ip"], "203.0.113.99");
    assert_eq!(arr[0]["score"], 100);
    assert_eq!(arr[0]["reason"], "rpc ban_list check");

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn btc_rpc_getblocktemplate_submitblock_side_branch_and_mine_edge_cases() {
    let dir = temp_dir("rpc_gbt_edges");
    let params = NetworkParams::for_network(Network::Devnet);
    let mut pow = RandomXEngine::new();

    let (c1, _) = Wallet::create_new();
    let (c2, _) = Wallet::create_new();
    let ms_desc = MultisigDescriptor::new(
        2,
        vec![
            c1.keys[0].pubkey_bytes().unwrap(),
            c2.keys[0].pubkey_bytes().unwrap(),
        ],
    )
    .unwrap();
    let ms_hash = ms_desc.addr_hash().unwrap();
    let dev_bech32m_v1 =
        format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0x42; 32]);
    let legacy_v2 = format_address(ADDR_VERSION_MULTISIG_SQISIGN_L1, &ms_hash);

    let ctx = NodeContext::new(
        ChainState::new_in_memory(params),
        "127.0.0.1:0".into(),
        vec![],
    );
    let (rpc_addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
    let addr_str = rpc_addr.to_string();

    // 1. get_block_template rejects missing / malformed / bad-checksum Bech32m addresses.
    let mut bad_checksum = dev_bech32m_v1.clone();
    let last = bad_checksum.pop().unwrap();
    bad_checksum.push(if last == 'q' { 'p' } else { 'q' });
    let mixed_case = format!(
        "{}{}",
        dev_bech32m_v1[..4].to_ascii_uppercase(),
        &dev_bech32m_v1[4..]
    );
    for bad in [
        serde_json::json!({}),
        serde_json::json!({ "address": "not-an-address" }),
        serde_json::json!({ "address": bad_checksum }),
        serde_json::json!({ "address": mixed_case }),
    ] {
        assert!(
            call_rpc(&addr_str, "get_block_template", bad.clone(), Some(&cookie)).is_err(),
            "GBT should reject {bad}"
        );
    }

    // 2. GBT accepts both Devnet Bech32m v1 and legacy v2 multisig addresses and sets exact outputs.
    let tpl_v1 = call_rpc(
        &addr_str,
        "get_block_template",
        serde_json::json!({ "address": dev_bech32m_v1 }),
        Some(&cookie),
    )
    .unwrap();
    let blk_v1 =
        Block::from_bytes(&hex::decode(tpl_v1["block_hex"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(
        blk_v1.transactions[0].outputs[0].addr_version,
        ADDR_VERSION_SQISIGN_L1
    );
    assert_eq!(blk_v1.transactions[0].outputs[0].addr_hash, [0x42; 32]);

    let tpl_v2 = call_rpc(
        &addr_str,
        "get_block_template",
        serde_json::json!({ "address": legacy_v2 }),
        Some(&cookie),
    )
    .unwrap();
    let blk_v2 =
        Block::from_bytes(&hex::decode(tpl_v2["block_hex"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(
        blk_v2.transactions[0].outputs[0].addr_version,
        ADDR_VERSION_MULTISIG_SQISIGN_L1
    );
    assert_eq!(blk_v2.transactions[0].outputs[0].addr_hash, ms_hash);

    // 3. submit_block adversarial inputs (unsolved PoW, mutated merkle, garbage, oversized).
    for bad in [
        serde_json::json!({}),
        serde_json::json!({ "block_hex": "not-hex" }),
        serde_json::json!({ "block_hex": "deadbeef" }),
        serde_json::json!({ "block_hex": "aa".repeat(MAX_BLOCK_SIZE + 1) }),
    ] {
        assert!(
            call_rpc(&addr_str, "submit_block", bad.clone(), Some(&cookie)).is_err(),
            "submit_block should reject {bad}"
        );
    }
    // Guarantee an invalid-PoW template fails submit_block cleanly.
    let seed0: [u8; 32] = hex::decode(tpl_v1["seed_hash"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let mut unsolved = blk_v1.clone();
    while pow.verify_header(seed0, &unsolved.header).unwrap() {
        unsolved.header.nonce += 1;
    }
    assert!(call_rpc(
        &addr_str,
        "submit_block",
        serde_json::json!({ "block_hex": hex::encode(unsolved.to_bytes()) }),
        Some(&cookie),
    )
    .is_err());

    // 4. Solve blk_v1 via external RandomXMiner and submit -> became_tip: true; duplicate fails.
    let mut miner = RandomXMiner::new(RandomXMode::Light);
    let solve = |miner: &mut RandomXMiner, seed: [u8; 32], mut blk: Block| -> Block {
        let (hdr, _) = miner
            .mine_header(
                seed,
                blk.header.clone(),
                1,
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicU64::new(0)),
            )
            .unwrap()
            .unwrap();
        blk.header = hdr;
        blk
    };
    let solved_1a = solve(&mut miner, seed0, blk_v1);
    let sub_1a = call_rpc(
        &addr_str,
        "submit_block",
        serde_json::json!({ "block_hex": hex::encode(solved_1a.to_bytes()) }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(sub_1a["height"], 1);
    assert_eq!(sub_1a["became_tip"], true);

    // Duplicate block submission must return error.
    assert!(call_rpc(
        &addr_str,
        "submit_block",
        serde_json::json!({ "block_hex": hex::encode(solved_1a.to_bytes()) }),
        Some(&cookie),
    )
    .is_err());

    // 5. Submit equal-work competing side-branch block 1B -> ok:true, became_tip:false;
    //    then submit child 2B on top of 1B -> triggers reorg, became_tip:true!
    let mut fork = ChainState::new_in_memory(params);
    let (blk_1b, _, _) = fork.mine_one_block([0xbb; 32], &mut pow).unwrap();
    let (blk_2b, _, _) = fork.mine_one_block([0xbc; 32], &mut pow).unwrap();

    let sub_1b = call_rpc(
        &addr_str,
        "submit_block",
        serde_json::json!({ "block_hex": hex::encode(blk_1b.to_bytes()) }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(sub_1b["height"], 1);
    assert_eq!(sub_1b["became_tip"], false);

    let sub_2b = call_rpc(
        &addr_str,
        "submit_block",
        serde_json::json!({ "block_hex": hex::encode(blk_2b.to_bytes()) }),
        Some(&cookie),
    )
    .unwrap();
    assert_eq!(sub_2b["height"], 2);
    assert_eq!(sub_2b["became_tip"], true);

    let info: ChainInfo = serde_json::from_value(
        call_rpc(&addr_str, "info", serde_json::json!({}), Some(&cookie)).unwrap(),
    )
    .unwrap();
    assert_eq!(info.height, 2);
    assert_eq!(info.tip_hash, hex::encode(blk_2b.header.block_hash()));

    // 6. mine RPC parameter bounds validation.
    for bad in [
        serde_json::json!({ "address": dev_bech32m_v1, "blocks": 0 }),
        serde_json::json!({ "address": dev_bech32m_v1, "blocks": 101 }),
        serde_json::json!({ "address": dev_bech32m_v1, "blocks": -1 }),
        serde_json::json!({ "address": dev_bech32m_v1, "threads": 0 }),
        serde_json::json!({ "address": dev_bech32m_v1, "threads": 65 }),
        serde_json::json!({ "address": dev_bech32m_v1, "full_mem": "false" }),
    ] {
        assert!(
            call_rpc(&addr_str, "mine", bad.clone(), Some(&cookie)).is_err(),
            "mine should reject {bad}"
        );
    }

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn btc_rpc_concurrent_requests_and_connection_cap_503() {
    let dir = temp_dir("rpc_concurrency");
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();
    for _ in 0..3 {
        chain.mine_one_block([0x11; 32], &mut pow).unwrap();
    }
    let expected_tip = hex::encode(chain.tip_hash());

    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
    let (rpc_addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
    let addr_str = rpc_addr.to_string();

    // 1. 32 concurrent threads hitting mixed read RPCs simultaneously -> all succeed cleanly.
    let ok_count = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for i in 0..32usize {
        let a = addr_str.clone();
        let c = cookie.clone();
        let tip = expected_tip.clone();
        let ok = Arc::clone(&ok_count);
        handles.push(thread::spawn(move || {
            match i % 4 {
                0 => {
                    let info: ChainInfo = serde_json::from_value(
                        call_rpc(&a, "info", serde_json::json!({}), Some(&c)).unwrap(),
                    )
                    .unwrap();
                    assert_eq!(info.height, 3);
                    assert_eq!(info.tip_hash, tip);
                }
                1 => {
                    let h = call_rpc(&a, "get_headers", serde_json::json!({}), Some(&c)).unwrap();
                    assert_eq!(h["tip_height"], 3);
                }
                2 => {
                    let b = call_rpc(
                        &a,
                        "get_block",
                        serde_json::json!({ "height": 2 }),
                        Some(&c),
                    )
                    .unwrap();
                    assert_eq!(b["height"], 2);
                }
                _ => {
                    let m = call_rpc(&a, "mempool", serde_json::json!({}), Some(&c)).unwrap();
                    assert_eq!(m["count"], 0);
                }
            }
            ok.fetch_add(1, Ordering::Relaxed);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(ok_count.load(Ordering::Relaxed), 32);

    // 2. Hold MAX_CONCURRENT_RPC_CONNS (64) slow/incomplete connections open ->
    //    the 65th connection MUST receive HTTP 503 Service Unavailable!
    let mut holders = Vec::with_capacity(MAX_CONCURRENT_RPC_CONNS);
    for _ in 0..MAX_CONCURRENT_RPC_CONNS {
        let mut s = TcpStream::connect(rpc_addr).unwrap();
        // Send incomplete header so handler thread stays parked reading headers.
        s.write_all(b"POST / HTTP/1.1\r\n").unwrap();
        s.flush().unwrap();
        holders.push(s);
    }

    // Give the accept loop a moment to dispatch all 64 holder sockets into worker threads.
    let mut saw_503 = false;
    for _ in 0..20 {
        let resp = send_raw_http(
            rpc_addr,
            b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        if resp.starts_with("HTTP/1.1 503") {
            assert!(resp.contains("too many concurrent RPC connections"));
            saw_503 = true;
            break;
        }
        thread::sleep(Duration::from_millis(30));
    }
    assert!(
        saw_503,
        "expected HTTP 503 when MAX_CONCURRENT_RPC_CONNS is reached"
    );

    // Release all 64 holders -> RPC recovers immediately to 200 OK!
    drop(holders);
    assert!(wait_until(Duration::from_secs(3), || {
        call_rpc(&addr_str, "info", serde_json::json!({}), Some(&cookie)).is_ok()
    }));

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

// ===========================================================================
// F. Real Bug Regression Tests (all bugs fixed)
// ===========================================================================

/// BUG #1 (HIGH): `ChainState::add_dsproof` (`src/chain.rs:2092-2126`) + `has_dsproof_for_tx`
/// (`src/chain.rs:896-910`) NEVER verifies that `proof.outpoint` is spent in the mempool OR that
/// `proof.original_txid` matches the mempool tx spending `proof.outpoint` (despite the comment on
/// `src/chain.rs:2113`). Any attacker with ANY unspent UTXO can sign a valid tx spending their OWN
/// UTXO, set `original_txid = victim_tx.txid()`, broadcast `MSG_DSPROOF` over P2P, and poison
/// `"double_spend_detected": true` in `get_tx` RPC across the entire network for a completely
/// honest, unconflicted victim transaction!
#[test]
fn bug_repro_forged_dsproof_spoofs_double_spend_on_unrelated_victim_tx() {
    let dir_a = temp_dir("bug1_dsproof_a");
    let dir_b = temp_dir("bug1_dsproof_b");
    let params = NetworkParams::for_network(Network::Devnet);
    let magic = params.p2p_magic;
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let (mut mallory, _) = Wallet::create_new();
    let mallory_hash = mallory.keys[0].addr_hash().unwrap();
    let bob_hash = [0xb1; 32];

    // Mine 2 blocks to Alice and 2 blocks to Mallory so both have mature UTXOs.
    let mut chain_a = ChainState::new_in_memory(params);
    let mut chain_b = ChainState::new_in_memory(params);
    for target in [alice_hash, mallory_hash, alice_hash, mallory_hash] {
        let (b, _, _) = chain_a.mine_one_block(target, &mut pow).unwrap();
        chain_b.add_block(b, &mut pow).unwrap();
    }

    let alice_u = sorted_utxos(&chain_a, alice_hash);
    let mallory_u = sorted_utxos(&chain_a, mallory_hash);

    // Honest unconflicted payment from Alice -> Bob (in mempool on both A and B).
    let tx_victim = alice
        .build_and_sign_tx(&[alice_u[0].clone()], bob_hash, 40_000_000, 100_000)
        .unwrap();
    let victim_txid = tx_victim.txid();
    chain_a.add_to_mempool(tx_victim.clone()).unwrap();
    chain_b.add_to_mempool(tx_victim).unwrap();

    // Mallory signs a valid tx spending Mallory's OWN completely unrelated UTXO.
    let mallory_tx = mallory
        .build_and_sign_tx(&[mallory_u[0].clone()], [0xee; 32], 30_000_000, 100_000)
        .unwrap();
    let forged_proof = DoubleSpendProof {
        outpoint: mallory_u[0].0,   // Mallory's outpoint (NOT even in mempool!)
        original_txid: victim_txid, // Completely unrelated victim txid!
        conflicting_tx: mallory_tx, // Validly signed tx spending Mallory's UTXO
    };

    let ctx_a = NodeContext::new(chain_a, "127.0.0.1:0".into(), vec![]);
    let addr_a = start_p2p_with_addr(Arc::clone(&ctx_a)).unwrap();
    let (rpc_a, cookie_a) = start_rpc_with_addr(Arc::clone(&ctx_a), "127.0.0.1:0", &dir_a).unwrap();

    let ctx_b = NodeContext::new(chain_b, "127.0.0.1:0".into(), vec![addr_a.to_string()]);
    let _addr_b = start_p2p_with_addr(Arc::clone(&ctx_b)).unwrap();
    let (rpc_b, cookie_b) = start_rpc_with_addr(Arc::clone(&ctx_b), "127.0.0.1:0", &dir_b).unwrap();

    assert!(wait_until(Duration::from_secs(5), || {
        ctx_a.connected_peer_count() == 1 && ctx_b.connected_peer_count() == 1
    }));

    // Mallory sends the forged MSG_DSPROOF over P2P to Node A.
    let tip = ctx_a.chain.lock().unwrap().tip_hash();
    let mut attacker = connect_and_handshake(addr_a, magic, 4, tip, "");
    write_frame_with_magic(&mut attacker, magic, MSG_DSPROOF, &forged_proof.to_bytes()).unwrap();
    let _ = ping_fence(&mut attacker, magic, 9001);
    thread::sleep(Duration::from_millis(200));

    // EXPECTED (secure): Neither Node A nor Node B accepts the forged DSProof, and `get_tx`
    // MUST report `double_spend_detected: false` for Alice's completely honest tx_victim!
    let gt_a = call_rpc(
        &rpc_a.to_string(),
        "get_tx",
        serde_json::json!({ "txid": hex::encode(victim_txid) }),
        Some(&cookie_a),
    )
    .unwrap();
    let gt_b = call_rpc(
        &rpc_b.to_string(),
        "get_tx",
        serde_json::json!({ "txid": hex::encode(victim_txid) }),
        Some(&cookie_b),
    )
    .unwrap();

    ctx_b.shutdown();
    ctx_a.shutdown();
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);

    assert_eq!(
        gt_a["double_spend_detected"], false,
        "BUG: forged DSProof on unrelated UTXO spoofed double_spend_detected=true on Node A"
    );
    assert_eq!(
        gt_b["double_spend_detected"], false,
        "BUG: forged DSProof relayed and spoofed double_spend_detected=true on Node B"
    );
}

/// BUG #2 (HIGH): `P2pState::is_banned` (`src/p2p.rs:921-931`) and `record_misbehavior`
/// (`src/p2p.rs:1653-1742`) key `banned_ips` and `ip_scores` by raw `IpAddr` without unwrapping
/// IPv4-mapped IPv6 (`::ffff:a.b.c.d` -> `IpAddr::V4(a.b.c.d)`), even though `is_loopback_ip`,
/// `ipv4_subnet_key`, and `is_globally_routable_ip` in `src/p2p.rs` all unwrap `to_ipv4_mapped()`.
/// On dual-stack `[::]` listeners, a banned IPv4 peer reconnects inbound as `::ffff:a.b.c.d` and
/// bypasses the ban completely (and vice versa for outbound dials).
#[test]
fn bug_repro_ipv4_mapped_ipv6_bypasses_ban_enforcement() {
    let params = NetworkParams::for_network(Network::Devnet);
    let magic = params.p2p_magic;
    let v4_lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v6_mapped_lo = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());

    let ctx = NodeContext::new(ChainState::new_in_memory(params), "[::]:0".into(), vec![]);
    ctx.record_misbehavior(v4_lo, BAN_THRESHOLD, "test ipv4 ban");
    assert!(ctx.is_banned(v4_lo));

    // 1. Direct API check: `::ffff:127.0.0.1` is the SAME host as `127.0.0.1` and MUST be banned!
    let mapped_banned = ctx.is_banned(v6_mapped_lo);

    // 2. Live TCP check on dual-stack `[::]:0`: if IPv6 bind succeeds, connecting via IPv4
    //    `127.0.0.1:<port>` arrives as `[::ffff:127.0.0.1]` and MUST be dropped without HELLO!
    let mut bypassed_live_tcp = false;
    if let Ok(bound) = start_p2p_with_addr(Arc::clone(&ctx)) {
        let v4_target = SocketAddr::new(v4_lo, bound.port());
        if let Ok(mut s) = TcpStream::connect(v4_target) {
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            if let Ok((MSG_HELLO, _)) = read_frame_with_magic(&mut s, magic) {
                bypassed_live_tcp = true;
            }
        }
        ctx.shutdown();
    }

    assert!(
        mapped_banned,
        "BUG: is_banned(::ffff:127.0.0.1) returned false after banning 127.0.0.1"
    );
    assert!(
        !bypassed_live_tcp,
        "BUG: banned IPv4 peer connected to dual-stack [::] listener and received MSG_HELLO!"
    );
}

/// BUG #3 (MEDIUM): `handle_frame` for `MSG_BLOCK` (`src/p2p.rs:3118-3134`) buffers any
/// out-of-order block whose header hash is known (`get_header(&block_hash).is_some()`) into
/// `pending_blocks` WITHOUT verifying `block.header.merkle_root == Block::compute_merkle_root(&block.transactions)`.
/// Because `buffer_pending_block` (`src/p2p.rs:1168-1181`) is first-write-wins, an attacker can
/// send a forged/empty body for a known future header H2, receive 0 misbehavior points, silently
/// cause the honest peer's valid H2 to be dropped, and stall out-of-order chain assembly!
#[test]
fn bug_repro_corrupt_out_of_order_block_poisons_pending_blocks() {
    let params = NetworkParams::for_network(Network::Devnet);
    let magic = params.p2p_magic;
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut pow = RandomXEngine::new();

    // Mine 3 valid devnet blocks.
    let mut ref_chain = ChainState::new_in_memory(params);
    let mut blocks = Vec::new();
    for _ in 0..3 {
        let (b, _, _) = ref_chain.mine_one_block([0x22; 32], &mut pow).unwrap();
        blocks.push(b);
    }
    let headers: Vec<BlockHeader> = blocks.iter().map(|b| b.header.clone()).collect();

    let ctx = NodeContext::new(
        ChainState::new_in_memory(params),
        "127.0.0.1:0".into(),
        vec![],
    );
    let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

    // Peer connects and announces valid headers H1, H2, H3.
    let mut attacker = connect_and_handshake(addr, magic, 3, blocks[2].header.block_hash(), "");
    write_frame_with_magic(&mut attacker, magic, MSG_HEADERS, &encode_headers(&headers)).unwrap();
    assert!(wait_until(Duration::from_secs(10), || {
        ctx.chain.lock().unwrap().header_height() == 3
    }));

    // Attacker sends a CORRUPT body for H2 (valid 85-byte header H2 + empty tx list) BEFORE B1 arrives.
    let mut forged_b2 = blocks[1].clone();
    forged_b2.transactions = vec![]; // mismatches forged_b2.header.merkle_root!
    write_frame_with_magic(&mut attacker, magic, MSG_BLOCK, &forged_b2.to_bytes()).unwrap();
    thread::sleep(Duration::from_millis(200));
    let banned_immediately = ctx.is_banned(lo);

    // Unban (if a fixed node banned immediately) and have an honest peer deliver genuine blocks
    // out-of-order: B2, B3, then B1.
    ctx.unban_ip(lo);
    let mut honest = connect_and_handshake(addr, magic, 3, blocks[2].header.block_hash(), "");
    write_frame_with_magic(&mut honest, magic, MSG_BLOCK, &blocks[1].to_bytes()).unwrap();
    write_frame_with_magic(&mut honest, magic, MSG_BLOCK, &blocks[2].to_bytes()).unwrap();
    write_frame_with_magic(&mut honest, magic, MSG_BLOCK, &blocks[0].to_bytes()).unwrap();

    let reached_3 = wait_until(Duration::from_secs(5), || {
        ctx.chain.lock().unwrap().height() == 3
    });
    let final_h = ctx.chain.lock().unwrap().height();
    ctx.shutdown();

    assert!(
        banned_immediately,
        "BUG: corrupt out-of-order MSG_BLOCK with mismatched merkle_root was buffered instead of rejected/banned (final_h={final_h})"
    );
    assert!(
        reached_3,
        "BUG: corrupt out-of-order block poisoned pending_blocks and dropped genuine B2 (stalled at height {final_h})"
    );
}

/// BUG #4 (MEDIUM): RPC `get_block_template` (`src/rpc.rs:1426`) and `mine` (`src/rpc.rs:1614`)
/// call network-agnostic `parse_address` instead of `parse_address_for_network`, so a node on
/// Devnet/Testnet/Mainnet silently accepts Bech32m addresses belonging to a DIFFERENT network
/// (e.g., `xsl1p...` Mainnet or `txsl1p...` Testnet passed to a Devnet node).
#[test]
fn bug_repro_rpc_gbt_and_mine_accept_wrong_network_bech32m_address() {
    let dir = temp_dir("bug4_wrong_net_addr");
    let params = NetworkParams::for_network(Network::Devnet);
    let ctx = NodeContext::new(
        ChainState::new_in_memory(params),
        "127.0.0.1:0".into(),
        vec![],
    );
    let (rpc_addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
    let addr_str = rpc_addr.to_string();

    // Mainnet and Testnet Bech32m addresses on a Devnet node MUST be rejected!
    let mainnet_bech32m =
        format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &[0xaa; 32]);
    let testnet_bech32m =
        format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &[0xbb; 32]);

    let gbt_main = call_rpc(
        &addr_str,
        "get_block_template",
        serde_json::json!({ "address": mainnet_bech32m }),
        Some(&cookie),
    );
    let mine_test = call_rpc(
        &addr_str,
        "mine",
        serde_json::json!({ "address": testnet_bech32m, "blocks": 1 }),
        Some(&cookie),
    );

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);

    assert!(
        gbt_main.is_err(),
        "BUG: Devnet get_block_template accepted a Mainnet Bech32m address (xsl1p...)"
    );
    assert!(
        mine_test.is_err(),
        "BUG: Devnet mine accepted a Testnet Bech32m address (txsl1p...)"
    );
}

/// BUG #5 (LOW): `decode_base64` (`src/rpc.rs:208-247`) breaks out of the 4-byte chunk loop as
/// soon as `=` padding is seen without checking that it is the final chunk. Because a 64-byte hex
/// cookie encodes to 88 base64 chars ending in `==`, appending arbitrary 4-byte-aligned trailing
/// garbage (even non-base64 chars like `"!!!!"`) still passes HTTP Basic authentication!
#[test]
fn bug_repro_rpc_basic_auth_base64_ignores_trailing_garbage_after_padding() {
    let dir = temp_dir("bug5_b64_padding");
    let params = NetworkParams::for_network(Network::Devnet);
    let ctx = NodeContext::new(
        ChainState::new_in_memory(params),
        "127.0.0.1:0".into(),
        vec![],
    );
    let (rpc_addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();

    let b64_cookie = encode_base64(cookie.as_bytes());
    assert!(
        b64_cookie.ends_with("=="),
        "64-byte hex cookie base64 must end with =="
    );
    let corrupted_b64 = format!("{b64_cookie}!!!!");

    let body = r#"{"method":"ban_list","params":{}}"#;
    let req = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {corrupted_b64}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let resp = send_raw_http(rpc_addr, req.as_bytes());
    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);

    assert!(
        resp.starts_with("HTTP/1.1 401"),
        "BUG: malformed Base64 with trailing '!!!!' after '==' padding passed auth: {resp}"
    );
}

/// BUG #6 (LOW): `MSG_GET_PEERS` (`src/p2p.rs:2870-2884`) checks whether a connected session's
/// `remote_addr.ip()` is banned, but does NOT check whether the IP inside `s.advertised_addr` is
/// banned (unlike lines 2888-2892 which DO filter banned IPs from `known_addrs`). As a result, a
/// banned IP advertised by an unbanned peer session continues to be gossiped in `MSG_PEERS`.
#[test]
fn bug_repro_get_peers_gossips_banned_ip_from_session_advertised_addr() {
    let params = NetworkParams::for_network(Network::Devnet);
    let magic = params.p2p_magic;

    let ctx = NodeContext::new(
        ChainState::new_in_memory(params),
        "127.0.0.1:0".into(),
        vec![],
    );
    let gen = ctx.chain.lock().unwrap().tip_hash();
    let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

    let banned_target = "203.0.113.50:28333";
    let banned_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50));

    // Peer 1 (unbanned localhost) advertises banned_target in HELLO.
    let mut p1 = connect_and_handshake(addr, magic, 0, gen, banned_target);
    let _ = ping_fence(&mut p1, magic, 9010);

    // Node bans 203.0.113.50.
    assert!(ctx.record_misbehavior(banned_ip, BAN_THRESHOLD, "banned target"));

    // Peer 2 requests MSG_GET_PEERS -> MUST NOT receive the banned IP!
    let mut p2 = connect_and_handshake(addr, magic, 0, gen, "");
    write_frame_with_magic(&mut p2, magic, MSG_GET_PEERS, &[]).unwrap();
    let replies = ping_fence(&mut p2, magic, 9011);

    let mut gossiped = Vec::new();
    for (k, p) in replies {
        if k == MSG_PEERS {
            gossiped.extend(decode_peers(&p).unwrap());
        }
    }
    ctx.shutdown();

    assert!(
        !gossiped.contains(&banned_target.to_string()),
        "BUG: MSG_GET_PEERS gossiped banned IP {banned_target}: {gossiped:?}"
    );
}

/// BUG #7 (MEDIUM): `ChainState::add_to_mempool` (`src/chain.rs:1826`) runs non-consensus policy
/// `check_mempool_dust` (`out.amount < DUST_FLOOR = 5000`) BEFORE consensus validation
/// `check_tx_without_sigs` (`out.amount < CONSENSUS_MIN_OUTPUT = 1`, coinbase, unsorted inputs/outputs,
/// unsupported address version). Because `is_malicious_tx_error` (`src/p2p.rs:3483-3501`) treats
/// `"below dust floor"` as benign and looks for `"below consensus minimum"` (`src/p2p.rs:3495`),
/// sending a consensus-invalid 0-grain output tx (or any consensus-invalid tx carrying a 0-grain
/// output, including a 0-grain coinbase!) short-circuits on `check_mempool_dust` and completely
/// evades P2P misbehavior scoring (making `src/p2p.rs:3495` dead code on P2P tx relay)!
#[test]
fn bug_repro_zero_output_consensus_tx_evades_p2p_ban_via_dust_check() {
    let params = NetworkParams::for_network(Network::Devnet);
    let magic = params.p2p_magic;
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let mut chain = ChainState::new_in_memory(params);
    for _ in 0..3 {
        chain.mine_one_block(alice_hash, &mut pow).unwrap();
    }
    let u = sorted_utxos(&chain, alice_hash);
    let mut zero_out_tx = alice
        .build_and_sign_tx(&[u[0].clone()], [0x88; 32], 40_000_000, 100_000)
        .unwrap();
    // 0-grain output violates CONSENSUS_MIN_OUTPUT (1); P2P `is_malicious_tx_error` at
    // src/p2p.rs:3495 explicitly expects `"below consensus minimum"` to ban the peer.
    zero_out_tx.outputs = vec![Output::new_v1([0x88; 32], 0)];

    let tip = chain.tip_hash();
    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
    let addr = start_p2p_with_addr(Arc::clone(&ctx)).unwrap();

    let mut s = connect_and_handshake(addr, magic, 3, tip, "");
    write_frame_with_magic(&mut s, magic, MSG_TX_FLUFF, &zero_out_tx.to_bytes()).unwrap();
    let banned = wait_until(Duration::from_secs(3), || ctx.is_banned(lo));

    let score = ctx.misbehavior_score(lo);
    ctx.shutdown();

    assert!(
        banned,
        "BUG: 0-grain consensus-invalid tx evaded P2P ban via check_mempool_dust short-circuit (score={score})"
    );
}

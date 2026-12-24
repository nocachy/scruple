use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use scruple::chain::ChainState;
use scruple::p2p::NodeContext;
use scruple::params::{Network, NetworkParams};
use scruple::pow::RandomXEngine;
use scruple::rpc::{
    call_rpc, start_rpc_with_addr, ChainInfo, MAX_WAIT_TIP_TIMEOUT_MS, MAX_WAIT_TIP_WAITERS,
    RPC_REQUEST_DEADLINE,
};
use scruple::types::Block;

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

struct Node {
    ctx: Arc<NodeContext>,
    addr: String,
    cookie: String,
    dir: PathBuf,
}

impl Node {
    fn start(tag: &str) -> Self {
        let dir = temp_dir(tag);
        let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
        let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), vec![]);
        let (addr, cookie) = start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &dir).unwrap();
        Self {
            ctx,
            addr: addr.to_string(),
            cookie,
            dir,
        }
    }

    fn tip_hex(&self) -> String {
        hex::encode(self.ctx.chain.lock().unwrap().tip_hash())
    }

    fn connect(&self, blocks: &[Block], pow: &mut RandomXEngine) {
        let mut chain = self.ctx.chain.lock().unwrap();
        for b in blocks {
            chain.add_block(b.clone(), pow).unwrap();
        }
    }

    fn wait_tip(&self, tip: &str, timeout_ms: u64) -> Result<serde_json::Value, String> {
        call_rpc(
            &self.addr,
            "wait_tip",
            serde_json::json!({ "tip_hash": tip, "timeout_ms": timeout_ms }),
            Some(&self.cookie),
        )
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.ctx.shutdown();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn mine_blocks(base: &[Block], miner: [u8; 32], n: usize, pow: &mut RandomXEngine) -> Vec<Block> {
    let mut chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
    for b in base {
        chain.add_block(b.clone(), pow).unwrap();
    }
    (0..n)
        .map(|_| chain.mine_one_block(miner, pow).unwrap().0)
        .collect()
}

fn spawn_waiter(
    node: &Node,
    tip: String,
    timeout_ms: u64,
) -> thread::JoinHandle<(Result<serde_json::Value, String>, Duration)> {
    spawn_waiter_with_params(
        node,
        serde_json::json!({ "tip_hash": tip, "timeout_ms": timeout_ms }),
    )
}

fn spawn_waiter_with_params(
    node: &Node,
    params: serde_json::Value,
) -> thread::JoinHandle<(Result<serde_json::Value, String>, Duration)> {
    let addr = node.addr.clone();
    let cookie = node.cookie.clone();
    thread::spawn(move || {
        let t = Instant::now();
        let r = call_rpc(&addr, "wait_tip", params, Some(&cookie));
        (r, t.elapsed())
    })
}

#[test]
fn waiter_returns_info_fields_as_soon_as_a_block_connects() {
    let mut pow = RandomXEngine::new();
    let node = Node::start("wt_block");
    let blocks = mine_blocks(&[], [0x11; 32], 3, &mut pow);
    let tip0 = node.tip_hex();

    let waiter = spawn_waiter(&node, tip0.clone(), 10_000);
    thread::sleep(Duration::from_millis(150));
    node.connect(&blocks[..1], &mut pow);
    let connected_at = Instant::now();
    let (result, _) = waiter.join().unwrap();
    let woke_after = connected_at.elapsed();

    let value = result.unwrap();
    assert!(
        woke_after < Duration::from_millis(200),
        "waiter woke {woke_after:?} after the block connected"
    );
    assert_eq!(value["changed"], true);
    assert_eq!(value["height"], 1);
    assert_eq!(
        value["tip_hash"],
        hex::encode(blocks[0].header.block_hash())
    );
    assert_eq!(value["timeout_clamped"], false);
    assert_eq!(value["timeout_ms_applied"], 10_000);
    let info: ChainInfo = serde_json::from_value(value).unwrap();
    assert_eq!(info.network, "devnet");

    let already_stale = node.wait_tip(&tip0, 10_000).unwrap();
    assert_eq!(already_stale["changed"], true);
    assert!(already_stale["waited_ms"].as_u64().unwrap() < 200);
}

#[test]
fn waiter_with_unchanged_tip_returns_at_its_timeout() {
    let node = Node::start("wt_timeout");
    let tip0 = node.tip_hex();
    let t = Instant::now();
    let value = node.wait_tip(&tip0, 400).unwrap();
    let took = t.elapsed();
    assert!(
        took >= Duration::from_millis(400),
        "returned early: {took:?}"
    );
    assert!(took < Duration::from_millis(900), "returned late: {took:?}");
    assert_eq!(value["changed"], false);
    assert_eq!(value["tip_hash"], tip0);
    assert_eq!(value["timeout_ms_applied"], 400);
    assert_eq!(value["timeout_clamped"], false);

    let zero = node.wait_tip(&tip0, 0).unwrap();
    assert_eq!(zero["changed"], false);
    assert!(zero["waited_ms"].as_u64().unwrap() < 100);
}

#[test]
fn oversized_timeout_is_clamped_to_the_request_deadline_and_says_so() {
    assert_eq!(
        MAX_WAIT_TIP_TIMEOUT_MS,
        RPC_REQUEST_DEADLINE.as_millis() as u64
    );
    let node = Node::start("wt_clamp");
    let tip0 = node.tip_hex();
    let waiter = spawn_waiter(&node, tip0, u64::MAX);
    thread::sleep(Duration::from_millis(100));
    node.ctx.shutdown();
    let (result, _) = waiter.join().unwrap();
    assert!(result.unwrap_err().contains("shutting down"));

    let node = Node::start("wt_clamp2");
    let tip0 = node.tip_hex();
    let mut pow = RandomXEngine::new();
    let blocks = mine_blocks(&[], [0x12; 32], 1, &mut pow);
    let waiter = spawn_waiter(&node, tip0, 3_600_000);
    thread::sleep(Duration::from_millis(100));
    node.connect(&blocks, &mut pow);
    let (result, _) = waiter.join().unwrap();
    let value = result.unwrap();
    assert_eq!(value["timeout_clamped"], true);
    let applied = value["timeout_ms_applied"].as_u64().unwrap();
    assert!(applied <= MAX_WAIT_TIP_TIMEOUT_MS);
    assert!(applied > MAX_WAIT_TIP_TIMEOUT_MS - 2_000);
}

#[test]
fn timeout_clamped_is_true_only_when_the_request_asked_for_more_than_the_cap() {
    let mut pow = RandomXEngine::new();
    let node = Node::start("wt_clamp_flag");
    let blocks = mine_blocks(&[], [0x14; 32], 1, &mut pow);
    let tip0 = node.tip_hex();
    let cases = [
        ("omitted", serde_json::json!({ "tip_hash": tip0 }), false),
        (
            "null",
            serde_json::json!({ "tip_hash": tip0, "timeout_ms": null }),
            false,
        ),
        (
            "at the cap",
            serde_json::json!({ "tip_hash": tip0, "timeout_ms": MAX_WAIT_TIP_TIMEOUT_MS }),
            false,
        ),
        (
            "one over the cap",
            serde_json::json!({ "tip_hash": tip0, "timeout_ms": MAX_WAIT_TIP_TIMEOUT_MS + 1 }),
            true,
        ),
    ];
    let waiters: Vec<_> = cases
        .iter()
        .map(|(name, params, clamped)| {
            (
                *name,
                *clamped,
                spawn_waiter_with_params(&node, params.clone()),
            )
        })
        .collect();
    thread::sleep(Duration::from_millis(300));
    node.connect(&blocks, &mut pow);
    for (name, clamped, waiter) in waiters {
        let value = waiter.join().unwrap().0.unwrap();
        assert_eq!(value["changed"], true, "{name}");
        assert_eq!(value["timeout_clamped"], clamped, "{name}: {value}");
        let applied = value["timeout_ms_applied"].as_u64().unwrap();
        assert!(applied <= MAX_WAIT_TIP_TIMEOUT_MS, "{name}: {applied}");
        assert!(
            applied > MAX_WAIT_TIP_TIMEOUT_MS - 2_000,
            "{name}: {applied}"
        );
    }
}

#[test]
fn unknown_or_malformed_tip_hash_is_a_clean_error() {
    let node = Node::start("wt_bad");
    let call = |params: serde_json::Value| {
        call_rpc(&node.addr, "wait_tip", params, Some(&node.cookie)).unwrap_err()
    };
    assert!(call(serde_json::json!({})).contains("missing 'tip_hash'"));
    assert!(call(serde_json::json!({ "tip_hash": 7 })).contains("missing 'tip_hash'"));
    assert!(call(serde_json::json!({ "tip_hash": "zz" })).contains("invalid tip_hash hex"));
    assert!(call(serde_json::json!({ "tip_hash": "ab" })).contains("must be 32 bytes"));
    assert!(call(serde_json::json!({ "tip_hash": "00".repeat(32) })).contains("unknown tip_hash"));
    assert!(
        call(serde_json::json!({ "tip_hash": node.tip_hex(), "timeout_ms": "soon" }))
            .contains("'timeout_ms' must be a non-negative integer")
    );
    assert!(
        call(serde_json::json!({ "tip_hash": node.tip_hex(), "timeout_ms": -5 }))
            .contains("'timeout_ms' must be a non-negative integer")
    );
    let t = Instant::now();
    assert!(call_rpc(
        &node.addr,
        "wait_tip",
        serde_json::json!([1, 2]),
        Some(&node.cookie)
    )
    .is_err());
    assert!(t.elapsed() < Duration::from_secs(2));
}

#[test]
fn wait_tip_requires_the_same_cookie_as_every_other_call() {
    let node = Node::start("wt_auth");
    let body = format!(
        "{{\"method\":\"wait_tip\",\"params\":{{\"tip_hash\":\"{}\",\"timeout_ms\":5000}}}}",
        node.tip_hex()
    );
    let t = Instant::now();
    let mut s = TcpStream::connect(&node.addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(
        s,
        "POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        node.addr,
        body.len()
    )
    .unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    assert!(resp.starts_with("HTTP/1.1 401"), "resp={resp}");
    assert!(t.elapsed() < Duration::from_secs(2));

    assert!(call_rpc(
        &node.addr,
        "wait_tip",
        serde_json::json!({ "tip_hash": node.tip_hex(), "timeout_ms": 5000 }),
        Some("not-the-cookie"),
    )
    .is_err());
}

#[test]
fn waiters_beyond_the_cap_get_the_existing_503_text_and_slots_are_released() {
    let mut pow = RandomXEngine::new();
    let node = Node::start("wt_cap");
    let blocks = mine_blocks(&[], [0x13; 32], 1, &mut pow);
    let tip0 = node.tip_hex();

    let waiters: Vec<_> = (0..MAX_WAIT_TIP_WAITERS)
        .map(|_| spawn_waiter(&node, tip0.clone(), 20_000))
        .collect();
    thread::sleep(Duration::from_millis(600));

    let mut s = TcpStream::connect(&node.addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let body = format!(
        "{{\"method\":\"wait_tip\",\"params\":{{\"tip_hash\":\"{tip0}\",\"timeout_ms\":5000}}}}"
    );
    write!(
        s,
        "POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nX-Scruple-Cookie: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        node.addr,
        node.cookie,
        body.len()
    )
    .unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    assert!(
        resp.starts_with("HTTP/1.1 503 Service Unavailable"),
        "resp={resp}"
    );
    assert!(resp.contains("too many concurrent RPC connections"));

    let info = call_rpc(
        &node.addr,
        "info",
        serde_json::json!({}),
        Some(&node.cookie),
    )
    .unwrap();
    assert_eq!(info["tip_hash"], tip0);

    node.connect(&blocks, &mut pow);
    for w in waiters {
        let (r, _) = w.join().unwrap();
        assert_eq!(r.unwrap()["changed"], true);
    }
    let again = node.wait_tip(&tip0, 5_000).unwrap();
    assert_eq!(again["changed"], true);
}

#[test]
fn shutdown_releases_every_waiter_promptly() {
    let node = Node::start("wt_shutdown");
    let tip0 = node.tip_hex();
    let waiters: Vec<_> = (0..8)
        .map(|_| spawn_waiter(&node, tip0.clone(), 20_000))
        .collect();
    thread::sleep(Duration::from_millis(300));
    let t = Instant::now();
    node.ctx.shutdown();
    for w in waiters {
        let (r, _) = w.join().unwrap();
        assert!(r.unwrap_err().contains("shutting down"));
    }
    assert!(
        t.elapsed() < Duration::from_millis(500),
        "waiters took {:?} to release",
        t.elapsed()
    );
}

#[test]
fn a_reorg_to_a_heavier_fork_wakes_the_waiter() {
    let mut pow = RandomXEngine::new();
    let node = Node::start("wt_reorg");
    let base = mine_blocks(&[], [0x21; 32], 2, &mut pow);
    let fork_a = mine_blocks(&base, [0xaa; 32], 2, &mut pow);
    let fork_b = mine_blocks(&base, [0xbb; 32], 3, &mut pow);

    node.connect(&base, &mut pow);
    node.connect(&fork_a, &mut pow);
    let tip_a = node.tip_hex();
    assert_eq!(tip_a, hex::encode(fork_a[1].header.block_hash()));

    let waiter = spawn_waiter(&node, tip_a.clone(), 10_000);
    thread::sleep(Duration::from_millis(150));
    node.connect(&fork_b[..2], &mut pow);
    assert_eq!(node.tip_hex(), tip_a);
    thread::sleep(Duration::from_millis(100));
    assert!(
        !waiter.is_finished(),
        "a side branch must not wake the waiter"
    );
    node.connect(&fork_b[2..], &mut pow);
    let (r, _) = waiter.join().unwrap();
    let value = r.unwrap();
    assert_eq!(value["changed"], true);
    assert_eq!(value["height"], 5);
    assert_eq!(
        value["tip_hash"],
        hex::encode(fork_b[2].header.block_hash())
    );
}

#[test]
fn info_response_shape_is_unchanged() {
    let node = Node::start("wt_golden");
    let value = call_rpc(
        &node.addr,
        "info",
        serde_json::json!({}),
        Some(&node.cookie),
    )
    .unwrap();
    let mut keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(|k| k.as_str())
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        vec![
            "ban_count",
            "block_reward",
            "clock_skew_warnings",
            "coinbase_maturity",
            "connected_peers",
            "dsproof_count",
            "dust_floor",
            "genesis_hash",
            "header_height",
            "height",
            "mempool_bytes",
            "mempool_len",
            "network",
            "next_target_bits",
            "peers",
            "pruned_below_height",
            "tip_hash",
            "txindex",
            "utxo_count",
        ]
    );
    assert_eq!(value["height"], 0);
    assert_eq!(value["network"], "devnet");
    assert_eq!(value["txindex"], false);
    assert_eq!(value["peers"], serde_json::json!([]));
    assert_eq!(value["tip_hash"], value["genesis_hash"]);
}

#[test]
fn wait_tip_response_is_info_plus_the_wait_fields_only() {
    let node = Node::start("wt_shape");
    let info = call_rpc(
        &node.addr,
        "info",
        serde_json::json!({}),
        Some(&node.cookie),
    )
    .unwrap();
    let waited = node.wait_tip(&node.tip_hex(), 0).unwrap();
    let mut waited_obj = waited.as_object().unwrap().clone();
    for extra in [
        "changed",
        "timeout_ms_applied",
        "timeout_clamped",
        "waited_ms",
    ] {
        assert!(waited_obj.remove(extra).is_some(), "missing {extra}");
    }
    assert_eq!(serde_json::Value::Object(waited_obj), info);
}

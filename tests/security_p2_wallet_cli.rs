//! Regression tests for Phase 3 (P2) wallet, CLI, and RPC client security hardening:
//! - SEC-11: `scruple mine` refuses silent auto-creation of unencrypted wallets.
//! - SEC-13: Typed `RpcCallError` classification and CLI `send` / `bump-fee` lock preservation on
//!   ambiguous post-transmit failures.
//! - SEC-14: Height-aware wallet reconciliation (`reconcile_with_owned_outpoints_at_height` /
//!   `reconcile_with_utxos_at_height`) preserves pending spends ahead of node chain height.
//! - SEC-15: `Wallet::validate_and_normalize` validates SQIsign Level 1 `SigningKey` bytes,
//!   pubkey match, and HD deterministic derivation on load.
//! - SEC-16: Monotonic HD cursors in `rescan_with_seen_query` and fallible
//!   `try_rescan_with_seen_query` aborting cleanly on query errors.
//! - SEC-31: CLI BYOE entropy reading via `--entropy-stdin` / `-` and inline argv `[warn]`.
//! - SEC-32: Redacted `fmt::Debug` on `Wallet` and `KeyRecord`.
//! - SEC-34: Runtime `[warn]` on inline `--passphrase` and `--mnemonic` argv usage.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scruple::chain::ChainState;
use scruple::crypto::{address_hash_from_pubkey, format_address, generate_keypair, Hash32};
use scruple::p2p::NodeContext;
use scruple::params::{Network, NetworkParams, ADDR_VERSION_SQISIGN_L1, GRAINS_PER_SCRUPLE};
use scruple::rpc::{
    call_rpc_with_timeout_classified, start_rpc_with_addr, RpcCallError, SpendableUtxo,
};
use scruple::types::{OutPoint, Output, Transaction, Utxo};
use scruple::wallet::{KeyRecord, Wallet};

fn temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "scruple_sec_p2_{tag}_{}_{}_{}",
        std::process::id(),
        nanos,
        seq
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn scruple_bin() -> &'static str {
    env!("CARGO_BIN_EXE_scruple")
}

fn run_cli(
    args: &[&str],
    envs: &[(&str, &str)],
    stdin_bytes: Option<&[u8]>,
) -> std::process::Output {
    let mut cmd = Command::new(scruple_bin());
    cmd.args(args);
    cmd.env_remove("SCRUPLE_PASSPHRASE");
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

fn read_http_request_method(stream: &mut std::net::TcpStream) -> Option<String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;
    loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if header_end.is_none() {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
                let headers = String::from_utf8_lossy(&buf[..pos]);
                for line in headers.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
            }
        }
        if let Some(end) = header_end {
            if buf.len() >= end + content_len {
                break;
            }
        }
    }
    let end = header_end?;
    let body = &buf[end..end + content_len.min(buf.len() - end)];
    let val: serde_json::Value = serde_json::from_slice(body).ok()?;
    val.get("method")?.as_str().map(ToOwned::to_owned)
}

fn write_http_json(stream: &mut std::net::TcpStream, status: &str, body: &serde_json::Value) {
    let json = serde_json::to_string(body).unwrap();
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        json.len(),
        json
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

// ===========================================================================
// SEC-11: `scruple mine` refuses silent unencrypted wallet auto-creation
// ===========================================================================

#[test]
fn sec11_mine_refuses_silent_unencrypted_wallet_auto_creation() {
    let dir = temp_dir("sec11");
    let data_dir = dir.join("data");
    fs::create_dir_all(&data_dir).unwrap();

    // 1. Solo mode without existing wallet, --to, --no-encrypt, or passphrase must fail and
    //    NOT create any wallet file on disk.
    let missing_solo = dir.join("missing_solo.json");
    let out_solo = run_cli(
        &["mine", "--wallet", missing_solo.to_str().unwrap()],
        &[],
        None,
    );
    assert!(
        !out_solo.status.success(),
        "mine without wallet/flags must fail"
    );
    let stderr_solo = String::from_utf8_lossy(&out_solo.stderr);
    assert!(
        stderr_solo.contains("refusing to silently auto-create an unencrypted mining wallet"),
        "expected clear refusal message, got: {stderr_solo}"
    );
    assert!(
        !missing_solo.exists(),
        "plaintext wallet file must NOT be created on refusal"
    );

    // 2. Pool mode without existing wallet, --to, --no-encrypt, or passphrase must also refuse
    //    before connecting or writing a wallet file.
    let missing_pool = dir.join("missing_pool.json");
    let out_pool = run_cli(
        &[
            "mine",
            "--pool",
            "ws://127.0.0.1:1",
            "--wallet",
            missing_pool.to_str().unwrap(),
        ],
        &[],
        None,
    );
    assert!(
        !out_pool.status.success(),
        "pool mine without wallet/flags must fail"
    );
    assert!(
        !missing_pool.exists(),
        "pool mine must NOT create plaintext wallet on refusal"
    );

    // 3. Conflicting --no-encrypt + passphrase source must fail cleanly.
    let conflict_w = dir.join("conflict.json");
    let out_conflict = run_cli(
        &[
            "mine",
            "--wallet",
            conflict_w.to_str().unwrap(),
            "--no-encrypt",
            "--passphrase-env",
            "CUSTOM_MINE_PASS",
        ],
        &[("CUSTOM_MINE_PASS", "strong-passphrase-123")],
        None,
    );
    assert!(!out_conflict.status.success());
    assert!(!conflict_w.exists());

    // Start a live devnet RPC node to verify opt-in encrypted & --no-encrypt wallet creation.
    let chain = ChainState::new_in_memory(NetworkParams::for_network(Network::Devnet));
    let ctx = NodeContext::new(chain, "127.0.0.1:0".into(), Vec::new());
    let (rpc_addr, rpc_cookie) =
        start_rpc_with_addr(Arc::clone(&ctx), "127.0.0.1:0", &data_dir).unwrap();
    let rpc_str = rpc_addr.to_string();

    // 4. --passphrase-file creates an ENCRYPTED wallet and mines cleanly.
    let pass_file = dir.join("mine.pass");
    fs::write(&pass_file, "file-secret-pass-42\n").unwrap();
    let enc_file_wallet = dir.join("enc_from_file.json");
    let out_file = run_cli(
        &[
            "mine",
            "--rpc",
            &rpc_str,
            "--cookie",
            &rpc_cookie,
            "--wallet",
            enc_file_wallet.to_str().unwrap(),
            "--passphrase-file",
            pass_file.to_str().unwrap(),
            "--blocks",
            "1",
        ],
        &[],
        None,
    );
    assert!(
        out_file.status.success(),
        "mine --passphrase-file failed: stderr={}",
        String::from_utf8_lossy(&out_file.stderr)
    );
    assert!(Wallet::is_encrypted_file(&enc_file_wallet).unwrap());
    Wallet::load(&enc_file_wallet, Some("file-secret-pass-42")).unwrap();

    // 5. --passphrase-env creates an ENCRYPTED wallet and mines cleanly.
    let enc_env_wallet = dir.join("enc_from_env.json");
    let out_env = run_cli(
        &[
            "mine",
            "--rpc",
            &rpc_str,
            "--cookie",
            &rpc_cookie,
            "--wallet",
            enc_env_wallet.to_str().unwrap(),
            "--passphrase-env",
            "CUSTOM_MINE_PASS",
            "--blocks",
            "1",
        ],
        &[("CUSTOM_MINE_PASS", "env-secret-pass-99")],
        None,
    );
    assert!(
        out_env.status.success(),
        "mine --passphrase-env failed: stderr={}",
        String::from_utf8_lossy(&out_env.stderr)
    );
    assert!(Wallet::is_encrypted_file(&enc_env_wallet).unwrap());
    Wallet::load(&enc_env_wallet, Some("env-secret-pass-99")).unwrap();

    // 6. Explicit --no-encrypt allows creating an unencrypted wallet with a warning.
    let plain_wallet = dir.join("plain_explicit.json");
    let out_plain = run_cli(
        &[
            "mine",
            "--rpc",
            &rpc_str,
            "--cookie",
            &rpc_cookie,
            "--wallet",
            plain_wallet.to_str().unwrap(),
            "--no-encrypt",
            "--blocks",
            "1",
        ],
        &[],
        None,
    );
    assert!(
        out_plain.status.success(),
        "mine --no-encrypt failed: stderr={}",
        String::from_utf8_lossy(&out_plain.stderr)
    );
    assert!(!Wallet::is_encrypted_file(&plain_wallet).unwrap());
    assert!(String::from_utf8_lossy(&out_plain.stderr).contains("UNENCRYPTED"));

    ctx.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

// ===========================================================================
// SEC-13: Typed RpcCallError + CLI send / bump-fee ambiguous lock preservation
// ===========================================================================

#[test]
fn sec13_rpc_call_error_classification() {
    // 1. PreTransmit: bind then drop a listener to guarantee connection refused.
    let dead_addr = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let err_pre = call_rpc_with_timeout_classified(
        &dead_addr.to_string(),
        "info",
        serde_json::json!({}),
        None,
        Some(Duration::from_secs(2)),
    )
    .expect_err("closed port must fail");
    assert!(
        matches!(err_pre, RpcCallError::PreTransmit(_)),
        "expected PreTransmit, got {err_pre:?}"
    );
    assert!(!err_pre.is_ambiguous());

    // 2. ServerRejected: valid JSON-RPC ok=false response.
    let l_rej = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_rej = l_rej.local_addr().unwrap();
    let t_rej = thread::spawn(move || {
        if let Ok((mut s, _)) = l_rej.accept() {
            let _ = read_http_request_method(&mut s);
            write_http_json(
                &mut s,
                "400 Bad Request",
                &serde_json::json!({ "ok": false, "error": "tx rejected by policy" }),
            );
        }
    });
    let err_rej = call_rpc_with_timeout_classified(
        &addr_rej.to_string(),
        "submit_tx",
        serde_json::json!({}),
        None,
        Some(Duration::from_secs(2)),
    )
    .expect_err("server rejection must fail");
    t_rej.join().unwrap();
    assert_eq!(
        err_rej,
        RpcCallError::ServerRejected("tx rejected by policy".to_string())
    );
    assert!(!err_rej.is_ambiguous());

    // 3. AmbiguousPostTransmit: server reads request then drops TCP socket with no response.
    let l_eof = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_eof = l_eof.local_addr().unwrap();
    let t_eof = thread::spawn(move || {
        if let Ok((mut s, _)) = l_eof.accept() {
            let _ = read_http_request_method(&mut s);
            drop(s);
        }
    });
    let err_eof = call_rpc_with_timeout_classified(
        &addr_eof.to_string(),
        "submit_tx",
        serde_json::json!({}),
        None,
        Some(Duration::from_secs(2)),
    )
    .expect_err("EOF after transmit must fail");
    t_eof.join().unwrap();
    assert!(
        matches!(err_eof, RpcCallError::AmbiguousPostTransmit(_)),
        "expected AmbiguousPostTransmit on post-flush EOF, got {err_eof:?}"
    );
    assert!(err_eof.is_ambiguous());

    // 4. AmbiguousPostTransmit: read timeout after server reads request.
    let l_to = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_to = l_to.local_addr().unwrap();
    let t_to = thread::spawn(move || {
        if let Ok((mut s, _)) = l_to.accept() {
            let _ = read_http_request_method(&mut s);
            thread::sleep(Duration::from_millis(600));
            drop(s);
        }
    });
    let err_to = call_rpc_with_timeout_classified(
        &addr_to.to_string(),
        "submit_tx",
        serde_json::json!({}),
        None,
        Some(Duration::from_millis(150)),
    )
    .expect_err("read timeout after transmit must fail");
    assert!(
        matches!(err_to, RpcCallError::AmbiguousPostTransmit(_)),
        "expected AmbiguousPostTransmit on read timeout, got {err_to:?}"
    );
    t_to.join().unwrap();

    // 5. AmbiguousPostTransmit: malformed/truncated JSON after transmit.
    let l_bad = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr_bad = l_bad.local_addr().unwrap();
    let t_bad = thread::spawn(move || {
        if let Ok((mut s, _)) = l_bad.accept() {
            let _ = read_http_request_method(&mut s);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{bad!");
        }
    });
    let err_bad = call_rpc_with_timeout_classified(
        &addr_bad.to_string(),
        "submit_tx",
        serde_json::json!({}),
        None,
        Some(Duration::from_secs(2)),
    )
    .expect_err("malformed JSON after transmit must fail");
    t_bad.join().unwrap();
    assert!(matches!(err_bad, RpcCallError::AmbiguousPostTransmit(_)));
}

#[derive(Clone, Copy)]
enum MockBroadcastMode {
    Reject,
    DropAfterFlush,
}

fn spawn_mock_rpc_for_broadcast(
    utxos: Vec<SpendableUtxo>,
    target_method: &'static str,
    mode: MockBroadcastMode,
) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let handle = thread::spawn(move || {
        // Serve info / utxos / seen_addresses / address_history until target_method arrives.
        for _ in 0..32 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let Some(method) = read_http_request_method(&mut stream) else {
                continue;
            };
            match method.as_str() {
                "info" => {
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &serde_json::json!({
                            "ok": true,
                            "result": {
                                "height": 10,
                                "header_height": 10,
                                "tip_hash": "00".repeat(32),
                                "genesis_hash": "00".repeat(32),
                                "mempool_len": 0,
                                "mempool_bytes": 0,
                                "utxo_count": utxos.len(),
                                "pruned_below_height": 0,
                                "next_target_bits": "0x207fffff",
                                "peers": [],
                                "connected_peers": 0,
                                "ban_count": 0,
                                "network": "devnet"
                            }
                        }),
                    );
                }
                "utxos" => {
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &serde_json::json!({
                            "ok": true,
                            "result": utxos
                        }),
                    );
                }
                "seen_addresses" | "address_history" => {
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        &serde_json::json!({ "ok": true, "result": [] }),
                    );
                }
                m if m == target_method => {
                    match mode {
                        MockBroadcastMode::Reject => {
                            write_http_json(
                                &mut stream,
                                "400 Bad Request",
                                &serde_json::json!({
                                    "ok": false,
                                    "error": "mock server rejected transaction"
                                }),
                            );
                        }
                        MockBroadcastMode::DropAfterFlush => {
                            // Close socket immediately after receiving the full request.
                            drop(stream);
                        }
                    }
                    break;
                }
                other => {
                    write_http_json(
                        &mut stream,
                        "400 Bad Request",
                        &serde_json::json!({ "ok": false, "error": format!("unexpected {other}") }),
                    );
                }
            }
        }
    });
    (addr, handle)
}

#[test]
fn sec13_cli_send_and_bump_fee_preserve_pending_lock_on_ambiguous_post_transmit() {
    let dir = temp_dir("sec13_cli");
    let (wallet_init, _) = Wallet::create_new();
    let owner_hash = wallet_init.keys[0].addr_hash().unwrap();
    let recipient_addr = format_address(ADDR_VERSION_SQISIGN_L1, &[0x55u8; 32]);

    let op = OutPoint {
        height: 1,
        tx_index: 0,
        out_index: 0,
    };
    let utxo = Utxo {
        output: Output::new_v1(owner_hash, GRAINS_PER_SCRUPLE),
        is_coinbase: true,
        txid: [0x11u8; 32],
    };
    let spendable = vec![SpendableUtxo {
        outpoint: op,
        utxo: utxo.clone(),
        mature: true,
    }];

    // --- 1. `scruple send`: ServerRejected MUST roll back pending_spent & pending_tx_raw. ---
    let w_send_rej = dir.join("send_rej.json");
    wallet_init.save(&w_send_rej).unwrap();
    let (rpc_rej, h_rej) =
        spawn_mock_rpc_for_broadcast(spendable.clone(), "submit_tx", MockBroadcastMode::Reject);
    let out_rej = run_cli(
        &[
            "send",
            "--rpc",
            &rpc_rej,
            "--cookie",
            "dummycookie",
            "--wallet",
            w_send_rej.to_str().unwrap(),
            "--to",
            &recipient_addr,
            "--amount",
            "0.2",
        ],
        &[],
        None,
    );
    h_rej.join().unwrap();
    assert!(!out_rej.status.success());
    let w_after_rej = Wallet::load(&w_send_rej, None).unwrap();
    assert!(
        w_after_rej.pending_spent.is_empty(),
        "ServerRejected must roll back pending_spent"
    );
    assert!(
        w_after_rej.pending_tx_raw.is_empty(),
        "ServerRejected must roll back pending_tx_raw"
    );

    // --- 2. `scruple send`: AmbiguousPostTransmit MUST preserve pending_spent & pending_tx_raw ---
    //        and print txid + warning to stderr.
    let w_send_amb = dir.join("send_amb.json");
    wallet_init.save(&w_send_amb).unwrap();
    let (rpc_amb, h_amb) = spawn_mock_rpc_for_broadcast(
        spendable.clone(),
        "submit_tx",
        MockBroadcastMode::DropAfterFlush,
    );
    let out_amb = run_cli(
        &[
            "send",
            "--rpc",
            &rpc_amb,
            "--cookie",
            "dummycookie",
            "--wallet",
            w_send_amb.to_str().unwrap(),
            "--to",
            &recipient_addr,
            "--amount",
            "0.2",
        ],
        &[],
        None,
    );
    h_amb.join().unwrap();
    assert!(!out_amb.status.success());
    let stderr_amb = String::from_utf8_lossy(&out_amb.stderr);
    let w_after_amb = Wallet::load(&w_send_amb, None).unwrap();
    assert!(
        w_after_amb.pending_spent.contains(&op),
        "AmbiguousPostTransmit must preserve pending_spent lock"
    );
    assert_eq!(
        w_after_amb.pending_tx_raw.len(),
        1,
        "AmbiguousPostTransmit must preserve pending_tx_raw"
    );
    let preserved_txid = w_after_amb.pending_tx_raw.keys().next().unwrap();
    assert!(
        stderr_amb.contains("AMBIGUOUS") && stderr_amb.contains(preserved_txid),
        "stderr must warn about ambiguous transmit and print txid {preserved_txid}, got: {stderr_amb}"
    );

    // --- 3. `scruple bump-fee`: ServerRejected rolls back; AmbiguousPostTransmit preserves lock. ---
    let mut w_bump_base = wallet_init.clone();
    let (orig_tx, orig_prev) = w_bump_base
        .build_and_sign_tx_coin_control(
            &[(op, utxo)],
            ADDR_VERSION_SQISIGN_L1,
            [0x55u8; 32],
            Some(20_000_000),
            1,
            None,
            |_| false,
        )
        .unwrap();
    let orig_txid_hex = hex::encode(orig_tx.txid());
    w_bump_base.record_pending_tx_with_label(
        &orig_tx,
        recipient_addr.clone(),
        orig_prev.send_amount,
        orig_prev.fee,
    );

    // 3a. ServerRejected rolls back to original pending tx.
    let w_bump_rej = dir.join("bump_rej.json");
    w_bump_base.save(&w_bump_rej).unwrap();
    let (rpc_brej, h_brej) =
        spawn_mock_rpc_for_broadcast(spendable.clone(), "bump_tx", MockBroadcastMode::Reject);
    let out_brej = run_cli(
        &[
            "bump-fee",
            "--rpc",
            &rpc_brej,
            "--cookie",
            "dummycookie",
            "--wallet",
            w_bump_rej.to_str().unwrap(),
            "--txid",
            &orig_txid_hex,
            "--fee-rate",
            "5",
        ],
        &[],
        None,
    );
    h_brej.join().unwrap();
    assert!(!out_brej.status.success());
    let w_after_brej = Wallet::load(&w_bump_rej, None).unwrap();
    assert!(w_after_brej.pending_tx_raw.contains_key(&orig_txid_hex));
    assert_eq!(w_after_brej.pending_tx_raw.len(), 1);
    assert!(!w_after_brej.tx_statuses.contains_key(&orig_txid_hex));

    // 3b. AmbiguousPostTransmit preserves replacement tx lock & prints replacement txid.
    let w_bump_amb = dir.join("bump_amb.json");
    w_bump_base.save(&w_bump_amb).unwrap();
    let (rpc_bamb, h_bamb) =
        spawn_mock_rpc_for_broadcast(spendable, "bump_tx", MockBroadcastMode::DropAfterFlush);
    let out_bamb = run_cli(
        &[
            "bump-fee",
            "--rpc",
            &rpc_bamb,
            "--cookie",
            "dummycookie",
            "--wallet",
            w_bump_amb.to_str().unwrap(),
            "--txid",
            &orig_txid_hex,
            "--fee-rate",
            "5",
        ],
        &[],
        None,
    );
    h_bamb.join().unwrap();
    assert!(!out_bamb.status.success());
    let stderr_bamb = String::from_utf8_lossy(&out_bamb.stderr);
    let w_after_bamb = Wallet::load(&w_bump_amb, None).unwrap();
    assert!(
        w_after_bamb.pending_spent.contains(&op),
        "AmbiguousPostTransmit on bump-fee must preserve pending_spent"
    );
    assert!(
        w_after_bamb
            .tx_statuses
            .get(&orig_txid_hex)
            .is_some_and(|s| s.starts_with("replaced:")),
        "AmbiguousPostTransmit on bump-fee must preserve replaced status"
    );
    let replacement_txid = w_after_bamb.pending_tx_raw.keys().next().unwrap();
    assert_ne!(replacement_txid, &orig_txid_hex);
    assert!(
        stderr_bamb.contains("AMBIGUOUS") && stderr_bamb.contains(replacement_txid),
        "stderr must warn about ambiguous bump_tx and print replacement txid {replacement_txid}, got: {stderr_bamb}"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ===========================================================================
// SEC-14: Height-aware reconciliation preserves pending spends ahead of node tip
// ===========================================================================

#[test]
fn sec14_reconcile_at_height_preserves_ahead_pending_spends() {
    let (mut w, _) = Wallet::create_new();
    let owner_hash = w.keys[0].addr_hash().unwrap();

    let op_h50 = OutPoint {
        height: 50,
        tx_index: 0,
        out_index: 0,
    };
    let utxo_h50 = Utxo {
        output: Output::new_v1(owner_hash, GRAINS_PER_SCRUPLE),
        is_coinbase: true,
        txid: [0x22u8; 32],
    };
    let (tx, prev) = w
        .build_and_sign_tx_coin_control(
            &[(op_h50, utxo_h50)],
            ADDR_VERSION_SQISIGN_L1,
            [0x33u8; 32],
            Some(50_000_000),
            1,
            None,
            |_| false,
        )
        .unwrap();
    let txid_hex = hex::encode(tx.txid());
    w.record_pending_tx_with_label(&tx, "recipient".into(), prev.send_amount, prev.fee);

    // 1. Reconcile with owned outpoints at chain_height = 10 (< op.height 50):
    //    empty live set must NOT mark confirmed, dropped_reorg, or unlock pending_spent.
    let mut w_ops = w.clone();
    w_ops.reconcile_with_owned_outpoints_at_height(&HashSet::new(), Some(10));
    assert!(w_ops.pending_spent.contains(&op_h50));
    assert!(w_ops.pending_tx_raw.contains_key(&txid_hex));
    assert!(!w_ops.tx_history[0].confirmed);
    assert!(!w_ops.tx_statuses.contains_key(&txid_hex));

    // 2. Reconcile with UTXOs at chain_height = 10 (< op.height 50): same preservation!
    let mut w_utxos = w.clone();
    w_utxos.reconcile_with_utxos_at_height(&HashMap::new(), Some(10));
    assert!(w_utxos.pending_spent.contains(&op_h50));
    assert!(w_utxos.pending_tx_raw.contains_key(&txid_hex));
    assert!(!w_utxos.tx_history[0].confirmed);
    assert!(!w_utxos.tx_statuses.contains_key(&txid_hex));

    // 3. Multi-input tx spending (height=5, height=50) while node is at height=10 with height=5
    //    still live: must NOT falsely mark partial disappearance as dropped_reorg!
    let (mut w_multi, _) = Wallet::create_new();
    let h_multi = w_multi.keys[0].addr_hash().unwrap();
    let op_h5 = OutPoint {
        height: 5,
        tx_index: 0,
        out_index: 0,
    };
    let tx_multi = Transaction {
        coinbase_height: None,
        inputs: vec![op_h5, op_h50],
        outputs: vec![Output::new_v1([0x44u8; 32], 50_000_000)],
        auth: Vec::new(),
    };
    let tx_multi_id = hex::encode(tx_multi.txid());
    w_multi.record_pending_tx_with_label(&tx_multi, "r".into(), 50_000_000, 1000);
    let mut partial_live = HashSet::new();
    partial_live.insert(op_h5);
    w_multi.reconcile_with_owned_outpoints_at_height(&partial_live, Some(10));
    assert!(w_multi.pending_spent.contains(&op_h5));
    assert!(w_multi.pending_spent.contains(&op_h50));
    assert!(w_multi.pending_tx_raw.contains_key(&tx_multi_id));
    assert!(!w_multi.tx_statuses.contains_key(&tx_multi_id));
    let _ = h_multi;

    // 4. Once node reaches chain_height = 50 and op_h50 is gone, reconciliation completes normally.
    w_ops.reconcile_with_owned_outpoints_at_height(&HashSet::new(), Some(50));
    assert!(!w_ops.pending_spent.contains(&op_h50));
    assert!(w_ops.tx_history[0].confirmed);
    assert!(!w_ops.pending_tx_raw.contains_key(&txid_hex));
}

// ===========================================================================
// SEC-15: Wallet::validate_and_normalize verifies SQIsign SigningKey & HD derivation
// ===========================================================================

#[test]
fn sec15_wallet_load_rejects_empty_truncated_mismatched_and_hd_divergent_secret_keys() {
    let dir = temp_dir("sec15");
    let (base_wallet, _) = Wallet::create_new();
    let (other_pk, other_sk) = generate_keypair();
    let other_hash = address_hash_from_pubkey(&other_pk);

    // 1. Empty secret_key_hex must be rejected on load.
    let mut w_empty = base_wallet.clone();
    w_empty.keys[0].secret_key_hex = String::new();
    let p_empty = dir.join("empty_sk.json");
    w_empty.save(&p_empty).unwrap();
    assert!(
        Wallet::load(&p_empty, None).is_err(),
        "empty secret_key_hex must be rejected"
    );

    // 2. Truncated secret_key_hex must be rejected on load.
    let mut w_trunc = base_wallet.clone();
    w_trunc.keys[0].secret_key_hex.truncate(64);
    let p_trunc = dir.join("trunc_sk.json");
    w_trunc.save(&p_trunc).unwrap();
    assert!(
        Wallet::load(&p_trunc, None).is_err(),
        "truncated secret_key_hex must be rejected"
    );

    // 3. Valid SQIsign secret key belonging to a DIFFERENT public key must be rejected on load.
    let mut w_mismatch = base_wallet.clone();
    w_mismatch.keys[0].secret_key_hex = hex::encode(&*other_sk);
    let p_mismatch = dir.join("mismatch_sk.json");
    w_mismatch.save(&p_mismatch).unwrap();
    let err_mis = Wallet::load(&p_mismatch, None).expect_err("mismatched sk/pk must fail");
    assert!(
        err_mis
            .to_string()
            .contains("secret_key_hex does not match pubkey_hex"),
        "unexpected error: {err_mis}"
    );

    // 4. HD wallet with a valid (pk, sk) keypair at index 0 that does NOT match master_seed_hex
    //    derivation must be rejected on load.
    let mut w_hd_bad = base_wallet.clone();
    w_hd_bad.keys[0] = KeyRecord {
        index: Some(0),
        address: format_address(ADDR_VERSION_SQISIGN_L1, &other_hash),
        addr_hash_hex: hex::encode(other_hash),
        pubkey_hex: hex::encode(other_pk),
        secret_key_hex: hex::encode(&*other_sk),
    };
    let p_hd_bad = dir.join("hd_divergent.json");
    w_hd_bad.save(&p_hd_bad).unwrap();
    let err_hd = Wallet::load(&p_hd_bad, None).expect_err("HD-divergent key must fail");
    assert!(
        err_hd
            .to_string()
            .contains("does not match master_seed_hex derivation"),
        "unexpected error: {err_hd}"
    );

    // 5. Valid HD wallet with an appended valid legacy (index: None) keypair loads cleanly.
    let mut w_mixed = base_wallet;
    w_mixed.keys.push(KeyRecord {
        index: None,
        address: format_address(ADDR_VERSION_SQISIGN_L1, &other_hash),
        addr_hash_hex: hex::encode(other_hash),
        pubkey_hex: hex::encode(other_pk),
        secret_key_hex: hex::encode(&*other_sk),
    });
    let p_mixed = dir.join("valid_mixed.json");
    w_mixed.save(&p_mixed).unwrap();
    let loaded = Wallet::load(&p_mixed, None).expect("valid HD + legacy keypair must load");
    assert_eq!(loaded.keys.len(), 2);

    let _ = fs::remove_dir_all(&dir);
}

// ===========================================================================
// SEC-16: Monotonic HD rescan cursors & fallible `try_rescan_with_seen_query`
// ===========================================================================

#[test]
fn sec16_rescan_preserves_monotonic_cursors_and_aborts_cleanly_on_error() {
    let (mut w, _) = Wallet::create_new();
    // Advance receive cursor to 10 (indices 0,2,4,6,8) and change cursor to 7 (indices 1,3,5).
    for _ in 0..4 {
        w.try_next_receive_address().unwrap();
    }
    for _ in 0..3 {
        w.try_next_change_address().unwrap();
    }
    assert_eq!(w.next_receive_index, 10);
    assert_eq!(w.next_change_index, 7);

    // 1. Rescan against an empty UTXO + empty seen query must NEVER rewind cursors!
    w.rescan_with_seen_query(2, |_| Ok(Vec::new()), |_| Ok(Vec::new()))
        .unwrap();
    assert_eq!(w.next_receive_index, 10);
    assert_eq!(w.next_change_index, 7);

    // 2. Failing `query_seen` in `try_rescan_with_seen_query` must return Err, preserve cursors,
    //    and roll back any keys derived during the aborted rescan.
    let keys_before = w.keys.len();
    let err_seen = w
        .try_rescan_with_seen_query(
            10,
            |_| Ok::<_, String>(Vec::new()),
            |_| Err::<HashSet<Hash32>, _>("storage corrupt: missing block"),
        )
        .expect_err("seen-query error must abort rescan");
    assert!(err_seen.to_string().contains("storage corrupt"));
    assert_eq!(w.next_receive_index, 10);
    assert_eq!(w.next_change_index, 7);
    assert_eq!(w.keys.len(), keys_before);

    // 3. Failing `query_utxos` must likewise abort cleanly.
    let err_utxo = w
        .try_rescan_with_seen_query(
            10,
            |_| Err::<Vec<(OutPoint, Utxo)>, _>("rpc disconnected"),
            |_| Ok::<_, String>(HashSet::new()),
        )
        .expect_err("utxo-query error must abort rescan");
    assert!(err_utxo.to_string().contains("rpc disconnected"));
    assert_eq!(w.next_receive_index, 10);
    assert_eq!(w.next_change_index, 7);
    assert_eq!(w.keys.len(), keys_before);

    // 4. Successful `try_rescan_with_seen_query` seeing even index 14 (within gap_limit = 8)
    //    advances receive cursor to 16 while preserving change cursor at 7.
    let hash_14 = w.derive_key_at(14).unwrap().addr_hash().unwrap();
    let summary = w
        .try_rescan_with_seen_query(
            8,
            |_| Ok::<_, String>(Vec::new()),
            |batch| {
                let mut set = HashSet::new();
                if batch.contains(&hash_14) {
                    set.insert(hash_14);
                }
                Ok::<_, String>(set)
            },
        )
        .unwrap();
    assert_eq!(summary.highest_used_index, Some(14));
    assert_eq!(w.next_receive_index, 16);
    assert_eq!(w.next_change_index, 7);
}

// ===========================================================================
// SEC-31: CLI BYOE via stdin (`--entropy-stdin` / `-`) and inline argv warning
// ===========================================================================

#[test]
fn sec31_cli_byoe_stdin_and_inline_secret_warning() {
    let dir = temp_dir("sec31");
    let test_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // 1. `--entropy-stdin hex --no-mix-os-rng` reads from stdin with NO inline warning.
    let w_stdin = dir.join("byoe_stdin.json");
    let out_stdin = run_cli(
        &[
            "wallet",
            "new",
            "--wallet",
            w_stdin.to_str().unwrap(),
            "--entropy-stdin",
            "hex",
            "--no-mix-os-rng",
        ],
        &[],
        Some(format!("{test_hex}\n").as_bytes()),
    );
    assert!(
        out_stdin.status.success(),
        "wallet new --entropy-stdin hex failed: stderr={}",
        String::from_utf8_lossy(&out_stdin.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&out_stdin.stderr).contains("[warn]"),
        "stdin BYOE must not emit inline-secret warning: {}",
        String::from_utf8_lossy(&out_stdin.stderr)
    );

    // 2. `--entropy-hex - --no-mix-os-rng` reads from stdin, produces identical wallet, no warning.
    let w_dash = dir.join("byoe_dash.json");
    let out_dash = run_cli(
        &[
            "wallet",
            "new",
            "--wallet",
            w_dash.to_str().unwrap(),
            "--entropy-hex",
            "-",
            "--no-mix-os-rng",
        ],
        &[],
        Some(format!("{test_hex}\n").as_bytes()),
    );
    assert!(
        out_dash.status.success(),
        "wallet new --entropy-hex - failed: stderr={}",
        String::from_utf8_lossy(&out_dash.stderr)
    );
    assert!(!String::from_utf8_lossy(&out_dash.stderr).contains("[warn]"));

    // 3. `--entropy-stdin dice --no-mix-os-rng` with 99 dice rolls on stdin succeeds cleanly.
    let w_dice = dir.join("byoe_dice_stdin.json");
    let rolls = "123456".repeat(17); // 102 rolls >= 99
    let out_dice = run_cli(
        &[
            "wallet",
            "new",
            "--wallet",
            w_dice.to_str().unwrap(),
            "--entropy-stdin",
            "dice",
            "--no-mix-os-rng",
        ],
        &[],
        Some(rolls.as_bytes()),
    );
    assert!(
        out_dice.status.success(),
        "wallet new --entropy-stdin dice failed: stderr={}",
        String::from_utf8_lossy(&out_dice.stderr)
    );
    assert!(!String::from_utf8_lossy(&out_dice.stderr).contains("[warn]"));

    // 4. Inline `--entropy-hex <hex>` still works identically AND emits runtime `[warn]`.
    let w_inline = dir.join("byoe_inline.json");
    let out_inline = run_cli(
        &[
            "wallet",
            "new",
            "--wallet",
            w_inline.to_str().unwrap(),
            "--entropy-hex",
            test_hex,
            "--no-mix-os-rng",
        ],
        &[],
        None,
    );
    assert!(out_inline.status.success());
    let stderr_inline = String::from_utf8_lossy(&out_inline.stderr);
    assert!(
        stderr_inline.contains("[warn]") && stderr_inline.contains("--entropy-hex"),
        "inline --entropy-hex must emit [warn], got: {stderr_inline}"
    );

    let loaded_stdin = Wallet::load(&w_stdin, None).unwrap();
    let loaded_dash = Wallet::load(&w_dash, None).unwrap();
    let loaded_inline = Wallet::load(&w_inline, None).unwrap();
    assert_eq!(loaded_stdin.keys[0].address, loaded_dash.keys[0].address);
    assert_eq!(loaded_stdin.keys[0].address, loaded_inline.keys[0].address);

    let _ = fs::remove_dir_all(&dir);
}

// ===========================================================================
// SEC-32: Redacted `fmt::Debug` on `Wallet` and `KeyRecord`
// ===========================================================================

#[test]
fn sec32_wallet_and_keyrecord_debug_redact_all_secret_fields() {
    let (wallet, _phrase) = Wallet::create_new();
    let sk_hex = &wallet.keys[0].secret_key_hex;
    let seed_hex = wallet.master_seed_hex.as_ref().unwrap();
    let ent_hex = wallet.mnemonic_entropy_hex.as_ref().unwrap();

    let wallet_dbg = format!("{wallet:?}");
    let key_dbg = format!("{:?}", wallet.keys[0]);

    // Note: SQIsign Level 1 `SigningKey::to_bytes()` prefixes the 83-byte (166 hex char) public key
    // before the private ideal/matrix bytes, so check both the full `secret_key_hex` and the private
    // tail slice `&sk_hex[166..198]`.
    let sk_private_slice = &sk_hex[166..198];
    assert!(wallet_dbg.contains("[REDACTED]"));
    assert!(key_dbg.contains("[REDACTED]"));
    assert!(
        !wallet_dbg.contains(sk_hex) && !wallet_dbg.contains(sk_private_slice),
        "Wallet Debug leaked secret_key_hex"
    );
    assert!(
        !key_dbg.contains(sk_hex) && !key_dbg.contains(sk_private_slice),
        "KeyRecord Debug leaked secret_key_hex"
    );
    assert!(
        !wallet_dbg.contains(seed_hex) && !wallet_dbg.contains(&seed_hex[..16]),
        "Wallet Debug leaked master_seed_hex"
    );
    assert!(
        !wallet_dbg.contains(ent_hex) && !wallet_dbg.contains(&ent_hex[..16]),
        "Wallet Debug leaked mnemonic_entropy_hex"
    );
    // Non-secret identifiers remain visible for troubleshooting.
    assert!(wallet_dbg.contains(&wallet.keys[0].address));
    assert!(key_dbg.contains(&wallet.keys[0].pubkey_hex));
}

// ===========================================================================
// SEC-34: Runtime `[warn]` on inline `--passphrase` and `--mnemonic` argv
// ===========================================================================

#[test]
fn sec34_cli_warns_on_inline_passphrase_and_mnemonic() {
    let dir = temp_dir("sec34");
    let w_path = dir.join("w.json");

    // 1. Inline `--passphrase` on `wallet new` emits `[warn]`.
    let out_new = run_cli(
        &[
            "wallet",
            "new",
            "--wallet",
            w_path.to_str().unwrap(),
            "--passphrase",
            "inline-pass-123",
        ],
        &[],
        None,
    );
    assert!(out_new.status.success());
    let stderr_new = String::from_utf8_lossy(&out_new.stderr);
    assert!(
        stderr_new.contains("[warn]") && stderr_new.contains("--passphrase"),
        "inline --passphrase must warn, got: {stderr_new}"
    );

    // 2. Inline `--passphrase` on `wallet list` emits `[warn]`.
    let out_list_inline = run_cli(
        &[
            "wallet",
            "list",
            "--wallet",
            w_path.to_str().unwrap(),
            "--passphrase",
            "inline-pass-123",
        ],
        &[],
        None,
    );
    assert!(out_list_inline.status.success());
    let stderr_list_inline = String::from_utf8_lossy(&out_list_inline.stderr);
    assert!(
        stderr_list_inline.contains("[warn]") && stderr_list_inline.contains("--passphrase"),
        "inline --passphrase on wallet list must warn, got: {stderr_list_inline}"
    );

    // 3. Env var `$SCRUPLE_PASSPHRASE` does NOT emit the inline `--passphrase` warning.
    let out_list_env = run_cli(
        &["wallet", "list", "--wallet", w_path.to_str().unwrap()],
        &[("SCRUPLE_PASSPHRASE", "inline-pass-123")],
        None,
    );
    assert!(out_list_env.status.success());
    assert!(
        !String::from_utf8_lossy(&out_list_env.stderr).contains("--passphrase"),
        "$SCRUPLE_PASSPHRASE must not emit inline --passphrase warning"
    );

    // 4. Inline `--mnemonic` on `wallet recover` emits `[warn]`, while stdin recovery does not.
    let (_, phrase) = Wallet::create_new();
    let r_inline = dir.join("rec_inline.json");
    let out_rec_inline = run_cli(
        &[
            "wallet",
            "recover",
            "--wallet",
            r_inline.to_str().unwrap(),
            "--mnemonic",
            &phrase,
            "--gap-limit",
            "1",
        ],
        &[],
        None,
    );
    assert!(out_rec_inline.status.success());
    let stderr_rec_inline = String::from_utf8_lossy(&out_rec_inline.stderr);
    assert!(
        stderr_rec_inline.contains("[warn]") && stderr_rec_inline.contains("--mnemonic"),
        "inline --mnemonic must warn, got: {stderr_rec_inline}"
    );

    let r_stdin = dir.join("rec_stdin.json");
    let out_rec_stdin = run_cli(
        &[
            "wallet",
            "recover",
            "--wallet",
            r_stdin.to_str().unwrap(),
            "--gap-limit",
            "1",
        ],
        &[],
        Some(format!("{phrase}\n").as_bytes()),
    );
    assert!(out_rec_stdin.status.success());
    assert!(
        !String::from_utf8_lossy(&out_rec_stdin.stderr).contains("--mnemonic"),
        "stdin mnemonic recovery must not emit inline --mnemonic warning"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ===========================================================================
// SIP-0003: CLI derive-subseed / import-subseed end-to-end security & UX
// ===========================================================================

#[test]
fn sip0003_cli_derive_and_import_subseed_end_to_end() {
    let dir = temp_dir("sip0003_cli");
    let primary_path = dir.join("primary.json");
    let sub_stdin_path = dir.join("sub_stdin.json");
    let sub_inline_path = dir.join("sub_inline.json");

    // 1. Seed primary wallet from SIP-0003 Vector B mnemonic (encrypted via env var).
    let phrase_b = "abandon abandon abandon abandon abandon abandon abandon abandon \
                    abandon abandon abandon abandon abandon abandon abandon abandon \
                    abandon abandon abandon abandon abandon abandon abandon art";
    let primary = Wallet::from_mnemonic(phrase_b, 1).unwrap();
    primary
        .save_encrypted(&primary_path, "primary-pass-123")
        .unwrap();

    // 2. `wallet derive-subseed --index 0` MUST fail cleanly.
    let out_idx0 = run_cli(
        &[
            "wallet",
            "derive-subseed",
            "--wallet",
            primary_path.to_str().unwrap(),
            "--index",
            "0",
        ],
        &[("SCRUPLE_PASSPHRASE", "primary-pass-123")],
        None,
    );
    assert!(!out_idx0.status.success());
    let stderr_idx0 = String::from_utf8_lossy(&out_idx0.stderr);
    assert!(
        stderr_idx0.contains("subseed_index must be >= 1"),
        "unexpected index-0 stderr: {stderr_idx0}"
    );

    // 3. `wallet derive-subseed --index 1` emits exact SIP-0003 Vector B token on stdout.
    let out_idx1 = run_cli(
        &[
            "wallet",
            "derive-subseed",
            "--wallet",
            primary_path.to_str().unwrap(),
            "--index",
            "1",
        ],
        &[("SCRUPLE_PASSPHRASE", "primary-pass-123")],
        None,
    );
    assert!(
        out_idx1.status.success(),
        "derive-subseed failed: {}",
        String::from_utf8_lossy(&out_idx1.stderr)
    );
    let token = String::from_utf8(out_idx1.stdout).unwrap();
    let token_trimmed = token.trim_end_matches(['\r', '\n']);
    assert_eq!(
        token_trimmed,
        "xslsubAAQEAAADdpX_NsIenK_CIWQ_HLRGyCgtodNE-VFvfCY84YGHNXLWcRfBX9mbMQwZggJTZOcRZyI6kpfeihbg7KWuUha0QA87XVQ"
    );

    // 4. Pipe token via stdin to `wallet import-subseed` (encrypted via env var, no inline warning).
    let out_imp_stdin = run_cli(
        &[
            "wallet",
            "import-subseed",
            "--wallet",
            sub_stdin_path.to_str().unwrap(),
        ],
        &[("SCRUPLE_PASSPHRASE", "agent-pass-456")],
        Some(format!("{token_trimmed}\n").as_bytes()),
    );
    assert!(
        out_imp_stdin.status.success(),
        "import-subseed stdin failed: {}",
        String::from_utf8_lossy(&out_imp_stdin.stderr)
    );
    let stderr_imp_stdin = String::from_utf8_lossy(&out_imp_stdin.stderr);
    assert!(
        !stderr_imp_stdin.contains("--subseed"),
        "stdin import must not emit inline --subseed warning, got: {stderr_imp_stdin}"
    );
    let stdout_imp_stdin = String::from_utf8_lossy(&out_imp_stdin.stdout);
    assert!(stdout_imp_stdin.contains("subseed_index=1"));
    assert!(
        !stdout_imp_stdin.contains(token_trimmed),
        "import-subseed stdout must never echo the secret token"
    );

    // Verify saved sub-seed wallet is encrypted, has subseed_index == Some(1), and no mnemonic.
    assert!(Wallet::is_encrypted_file(&sub_stdin_path).unwrap());
    let loaded_sub = Wallet::load(&sub_stdin_path, Some("agent-pass-456")).unwrap();
    assert!(loaded_sub.is_sub_seed());
    assert_eq!(loaded_sub.subseed_index(), Some(1));
    assert!(loaded_sub.mnemonic_entropy_hex.is_none());
    assert_ne!(loaded_sub.keys[0].address, primary.keys[0].address);

    // 5. `wallet list` identifies the sub-seed wallet and slot index.
    let out_list = run_cli(
        &[
            "wallet",
            "list",
            "--wallet",
            sub_stdin_path.to_str().unwrap(),
        ],
        &[("SCRUPLE_PASSPHRASE", "agent-pass-456")],
        None,
    );
    assert!(out_list.status.success());
    let stdout_list = String::from_utf8_lossy(&out_list.stdout);
    assert!(
        stdout_list.contains("HD-subseed(index=1)"),
        "expected HD-subseed(index=1) in wallet list output, got: {stdout_list}"
    );

    // 6. Attempting `wallet derive-subseed` on an existing sub-seed wallet MUST fail.
    let out_nested = run_cli(
        &[
            "wallet",
            "derive-subseed",
            "--wallet",
            sub_stdin_path.to_str().unwrap(),
            "--index",
            "1",
        ],
        &[("SCRUPLE_PASSPHRASE", "agent-pass-456")],
        None,
    );
    assert!(!out_nested.status.success());
    assert!(String::from_utf8_lossy(&out_nested.stderr).contains("existing sub-seed wallet"));

    // 7. `--subseed -` reads stdin without inline warning; inline `--subseed` emits `[warn]`;
    //    existing wallet files are never overwritten.
    let sub_dash_path = dir.join("sub_dash.json");
    let out_imp_dash = run_cli(
        &[
            "wallet",
            "import-subseed",
            "--wallet",
            sub_dash_path.to_str().unwrap(),
            "--subseed",
            "-",
        ],
        &[],
        Some(format!("{token_trimmed}\n").as_bytes()),
    );
    assert!(out_imp_dash.status.success());
    assert!(
        !String::from_utf8_lossy(&out_imp_dash.stderr).contains("--subseed"),
        "`--subseed -` stdin import must not emit inline --subseed warning"
    );
    let loaded_dash = Wallet::load(&sub_dash_path, None).unwrap();
    assert_eq!(loaded_dash.keys[0].address, loaded_sub.keys[0].address);

    let out_imp_inline = run_cli(
        &[
            "wallet",
            "import-subseed",
            "--wallet",
            sub_inline_path.to_str().unwrap(),
            "--subseed",
            token_trimmed,
        ],
        &[],
        None,
    );
    assert!(out_imp_inline.status.success());
    let stderr_inline = String::from_utf8_lossy(&out_imp_inline.stderr);
    assert!(
        stderr_inline.contains("[warn]") && stderr_inline.contains("--subseed"),
        "inline --subseed must emit [warn], got: {stderr_inline}"
    );

    let out_overwrite = run_cli(
        &[
            "wallet",
            "import-subseed",
            "--wallet",
            sub_inline_path.to_str().unwrap(),
        ],
        &[],
        Some(format!("{token_trimmed}\n").as_bytes()),
    );
    assert!(!out_overwrite.status.success());
    assert!(String::from_utf8_lossy(&out_overwrite.stderr).contains("already exists"));

    // 8. Corrupted token MUST fail WITHOUT echoing any secret substring on stderr.
    let mut bad_tok = token_trimmed.as_bytes().to_vec();
    bad_tok[100] = if bad_tok[100] == b'A' { b'B' } else { b'A' };
    let bad_tok_str = String::from_utf8(bad_tok).unwrap();
    let bad_path = dir.join("bad_sub.json");
    let out_bad = run_cli(
        &[
            "wallet",
            "import-subseed",
            "--wallet",
            bad_path.to_str().unwrap(),
        ],
        &[],
        Some(format!("{bad_tok_str}\n").as_bytes()),
    );
    assert!(!out_bad.status.success());
    assert!(!bad_path.exists());
    let stderr_bad = String::from_utf8_lossy(&out_bad.stderr);
    assert!(
        !stderr_bad.contains(&bad_tok_str[20..36]),
        "CLI error leaked secret token bytes: {stderr_bad}"
    );

    let _ = fs::remove_dir_all(&dir);
}

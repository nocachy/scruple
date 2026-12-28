#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer};
use scruple_cash_core::{
    compute_commitment, compute_federation_id, compute_note_id, derive_note_secret,
    encrypt_recovery_hint, epoch_attestation_digest, mnemonic_to_master_seed, parse_mnemonic_24,
    CheckStateRequest, CheckStateResponse, CustodyConfig, CustodyMode, FederationInfo,
    FederationStatus, FeePolicy, GuardianDescriptor, GuardianSignature, Hash32, HintTag,
    IncrementalMerkleTree, L1Policy, MerkleRootResponse, MerkleSubtreeResponse, MintLimits,
    Network as CoreNetwork, NullifierState, RestoreHintEntry, RestoreRequest, RestoreResponse,
    SwapRequest, SwapResponse, TreeState, TreesInfo, BEARER_LOCK_HASH, LOCK_TAG_HTLC,
    LOCK_TAG_HTLC_SHA256, LOCK_TAG_P2PK, MLDSA65_BFT_CONTEXT, SUITE_PQ_STARK_BLAKE3,
};
use scruple_cash_wallet::{WalletNote, WalletNoteState, WalletStore, SUBTREE_BUCKET_HEIGHT};

struct MockFedState {
    info: FederationInfo,
    sk_bytes: [u8; ml_dsa_65::SK_LEN],
    tree: IncrementalMerkleTree,
    spent_nullifiers: BTreeSet<Hash32>,
    hints: BTreeMap<HintTag, Vec<RestoreHintEntry>>,
    epoch_id: u64,
    epoch_timestamp: u64,
    swap_requests_seen: Vec<SwapRequest>,
    fail_checkstate_nullifier: Option<Hash32>,
}

impl MockFedState {
    fn sign_epoch(&self, tree_id: u32, leaf_count: u32, anchor_root: &Hash32) -> GuardianSignature {
        let digest = epoch_attestation_digest(
            &self.info.federation_id,
            self.epoch_id,
            self.epoch_timestamp,
            tree_id,
            leaf_count,
            anchor_root,
        );
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(self.sk_bytes).unwrap();
        let sig = sk.try_sign(&digest, MLDSA65_BFT_CONTEXT).unwrap();
        GuardianSignature {
            guardian_id: 0,
            signature: sig.to_vec(),
        }
    }

    fn root_response(&self) -> MerkleRootResponse {
        let root = self.tree.root();
        let lc = self.tree.leaf_count();
        let sig = self.sign_epoch(0, lc, &root);
        MerkleRootResponse {
            tree_id: 0,
            state: TreeState::Active,
            leaf_count: lc,
            anchor_root: root,
            epoch_id: self.epoch_id,
            epoch_timestamp: self.epoch_timestamp,
            guardian_sigs: vec![sig],
        }
    }

    fn subtree_response(&self, bucket_index: u32) -> MerkleSubtreeResponse {
        let (leaves, upper_siblings) = self
            .tree
            .export_leaf_bucket(bucket_index, SUBTREE_BUCKET_HEIGHT)
            .unwrap();
        let root = self.tree.root();
        let lc = self.tree.leaf_count();
        let sig = self.sign_epoch(0, lc, &root);
        MerkleSubtreeResponse {
            tree_id: 0,
            bucket_index,
            bucket_height: SUBTREE_BUCKET_HEIGHT,
            leaves,
            upper_siblings,
            anchor_root: root,
            epoch_id: self.epoch_id,
            epoch_timestamp: self.epoch_timestamp,
            guardian_sigs: vec![sig],
        }
    }
}

/// Cryptographically real 1-of-1 ML-DSA-65-attested local HTTP mock SIP-0002 federation server
/// for offline end-to-end integration testing of `EcashSession` and `scruple ecash` CLI.
pub struct MockFedServer {
    pub base_url: String,
    pub fed_id: Hash32,
    state: Arc<Mutex<MockFedState>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockFedServer {
    pub fn start(network: CoreNetwork, seed_byte: u8) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock fed listener");
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        listener.set_nonblocking(true).unwrap();

        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[seed_byte; 32]);
        let pk_bytes = pk.into_bytes().to_vec();
        let sk_bytes = sk.into_bytes();

        let (cold_pk, _) = scruple::crypto::generate_keypair_from_seed([seed_byte; 32]);
        let (hot_pk, _) =
            scruple::crypto::generate_keypair_from_seed([seed_byte.wrapping_add(1); 32]);
        let guardian = GuardianDescriptor {
            guardian_id: 0,
            name: "mock-g0".into(),
            url: base_url.clone(),
            mldsa65_pk: pk_bytes,
            cold_master_pk: cold_pk,
            hot_master_pk: hot_pk,
        };
        let fed_id =
            compute_federation_id(1, 1, SUITE_PQ_STARK_BLAKE3, std::slice::from_ref(&guardian))
                .unwrap();

        let info = FederationInfo {
            federation_id: fed_id,
            network,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            status: FederationStatus::Active,
            migration_target_fed_id: None,
            migration_deadline_unix: None,
            custody: CustodyConfig {
                mode: CustodyMode::SingleNodeDev,
                threshold: 1,
                guardians_total: 1,
                guardians: vec![guardian],
                cold_vault_addrs: vec![],
                hot_pool_addrs: vec![],
                hot_pool_cap_grains: 0,
                hot_hourly_rate_limit_grains: 0,
                hot_daily_rate_limit_grains: 0,
                hot_refill_threshold_grains: 0,
            },
            trees: TreesInfo {
                active_tree_id: 0,
                retired_trees: vec![],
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
                max_stark_proof_bytes: 262_144,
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
            epoch_id: 1,
            epoch_timestamp: 1_750_000_000,
            bft_epoch_seq: None,
            supported_lock_tags: vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256],
            htlc_preimage_disclosure: false,
        };

        let state = Arc::new(Mutex::new(MockFedState {
            info,
            sk_bytes,
            tree: IncrementalMerkleTree::new(0),
            spent_nullifiers: BTreeSet::new(),
            hints: BTreeMap::new(),
            epoch_id: 1,
            epoch_timestamp: 1_750_000_000,
            swap_requests_seen: Vec::new(),
            fail_checkstate_nullifier: None,
        }));
        let stop = Arc::new(AtomicBool::new(false));

        let srv_state = Arc::clone(&state);
        let srv_stop = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !srv_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        handle_conn(&mut stream, &srv_state);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            base_url,
            fed_id,
            state,
            stop,
            handle: Some(handle),
        }
    }

    /// Mint a real HD-derived unspent bearer note directly into the mock federation's Merkle tree
    /// (with encrypted recovery hint!) AND into the wallet directory's `wallet.json`.
    pub fn fund_wallet_dir(
        &self,
        ecash_dir: &std::path::Path,
        passphrase: Option<&str>,
        mnemonic: &str,
        amount_grains: u64,
    ) {
        let parsed_mnemonic = parse_mnemonic_24(mnemonic).unwrap();
        let master_seed = mnemonic_to_master_seed(&parsed_mnemonic, "");
        self.fund_wallet_dir_with_root_seed(ecash_dir, passphrase, &master_seed, amount_grains);
    }

    /// Mint a real HD-derived unspent bearer note using the wallet's persisted active root seed
    /// (`master_seed_64` on primary mnemonic wallets or `sub_seed_64` on SIP-0003 sub-seed wallets).
    #[allow(dead_code)]
    pub fn fund_wallet_dir_auto(
        &self,
        ecash_dir: &std::path::Path,
        passphrase: Option<&str>,
        amount_grains: u64,
    ) {
        let store = WalletStore::new(ecash_dir, passphrase.map(str::to_string));
        let data = store.load().expect("load wallet.json for auto funding");
        let root_seed = data
            .resolve_root_seed()
            .expect("resolve active root seed for auto funding");
        self.fund_wallet_dir_with_root_seed(ecash_dir, passphrase, &root_seed, amount_grains);
    }

    fn fund_wallet_dir_with_root_seed(
        &self,
        ecash_dir: &std::path::Path,
        passphrase: Option<&str>,
        root_seed: &[u8; 64],
        amount_grains: u64,
    ) {
        let store = WalletStore::new(ecash_dir, passphrase.map(str::to_string));
        let mut data = store.load().expect("load wallet.json for funding");
        let counter = data.counters.allocate_next(&self.fed_id, 0).unwrap();
        let secret = derive_note_secret(root_seed, &self.fed_id, 0, counter);
        let note_id = compute_note_id(&secret);
        let cm = compute_commitment(&self.fed_id, 0, amount_grains, &BEARER_LOCK_HASH, &note_id)
            .unwrap();
        let hint = encrypt_recovery_hint(&secret, amount_grains, &BEARER_LOCK_HASH).unwrap();

        let (leaf_index, path, root) = {
            let mut st = self.state.lock().unwrap();
            let leaf_index = st.tree.append(&cm).unwrap();
            st.epoch_id += 1;
            st.epoch_timestamp += 1;
            st.info.epoch_id = st.epoch_id;
            st.info.epoch_timestamp = st.epoch_timestamp;
            st.hints
                .entry(hint.tag)
                .or_default()
                .push(RestoreHintEntry {
                    tag: hint.tag,
                    tree_id: 0,
                    leaf_index,
                    ciphertext: hint.ciphertext,
                });
            let path = st.tree.proof(leaf_index).unwrap();
            let root = st.tree.root();
            (leaf_index, path, root)
        };

        let id = data.allocate_local_id("note");
        data.notes.push(WalletNote {
            id,
            fed_id: self.fed_id,
            tree_id: 0,
            leaf_index,
            amount: amount_grains,
            lock_hash: BEARER_LOCK_HASH,
            lock_desc: None,
            secret: *secret,
            hd_counter: Some(counter),
            state: WalletNoteState::Unspent,
            cached_path: Some(path),
            cached_anchor_root: Some(root),
        });
        store.save(&data).expect("save funded wallet.json");
    }

    pub fn swap_requests(&self) -> Vec<SwapRequest> {
        self.state.lock().unwrap().swap_requests_seen.clone()
    }

    /// Inject a transient HTTP 503 failure on `/v1/checkstate` whenever a request queries `nf`
    /// (pass `None` to restore normal behavior).
    pub fn fail_checkstate_for_nullifier(&self, nf: Option<Hash32>) {
        self.state.lock().unwrap().fail_checkstate_nullifier = nf;
    }

    /// Override `supported_lock_tags` advertised by this mock federation's `/v1/info`.
    pub fn set_supported_lock_tags(&self, tags: Vec<u8>) {
        self.state.lock().unwrap().info.supported_lock_tags = tags;
    }

    /// Advance the mock federation's BFT epoch & consensus timestamp (for HTLC refund tests).
    pub fn advance_epoch_timestamp(&self, new_ts: u64) {
        let mut st = self.state.lock().unwrap();
        st.epoch_id += 1;
        st.epoch_timestamp = st.epoch_timestamp.max(new_ts);
        st.info.epoch_id = st.epoch_id;
        st.info.epoch_timestamp = st.epoch_timestamp;
    }
}

impl Drop for MockFedServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn read_http_request(stream: &mut std::net::TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos;
            break;
        }
        if buf.len() > 4 * 1024 * 1024 {
            return None;
        }
    }
    let hdr_str = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = hdr_str.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let content_len: usize = lines
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    let body_start = header_end + 4;
    while buf.len() < body_start + content_len {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let end = (body_start + content_len).min(buf.len());
    Some((method, path, buf[body_start..end].to_vec()))
}

fn write_json(stream: &mut std::net::TcpStream, status: u16, reason: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn handle_conn(stream: &mut std::net::TcpStream, state: &Arc<Mutex<MockFedState>>) {
    let Some((method, path, body)) = read_http_request(stream) else {
        return;
    };

    if method == "GET" && path == "/v1/info" {
        let st = state.lock().unwrap();
        let json = serde_json::to_string(&st.info).unwrap();
        write_json(stream, 200, "OK", &json);
        return;
    }

    if method == "GET" && path.starts_with("/v1/merkle/root/") {
        let st = state.lock().unwrap();
        let json = serde_json::to_string(&st.root_response()).unwrap();
        write_json(stream, 200, "OK", &json);
        return;
    }

    if method == "GET" && path.starts_with("/v1/merkle/subtree/") {
        let rest = &path["/v1/merkle/subtree/".len()..];
        let bucket: u32 = rest
            .split('/')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let st = state.lock().unwrap();
        let json = serde_json::to_string(&st.subtree_response(bucket)).unwrap();
        write_json(stream, 200, "OK", &json);
        return;
    }

    if method == "POST" && path == "/v1/checkstate" {
        let Ok(req) = serde_json::from_slice::<CheckStateRequest>(&body) else {
            write_json(
                stream,
                400,
                "Bad Request",
                r#"{"code":1000,"detail":"bad checkstate"}"#,
            );
            return;
        };
        let st = state.lock().unwrap();
        if let Some(target_nf) = st.fail_checkstate_nullifier {
            if req.nullifiers.contains(&target_nf) {
                write_json(
                    stream,
                    503,
                    "Service Unavailable",
                    r#"{"code":5030,"detail":"injected checkstate outage"}"#,
                );
                return;
            }
        }
        let states: Vec<NullifierState> = req
            .nullifiers
            .iter()
            .map(|nf| {
                if st.spent_nullifiers.contains(nf) {
                    NullifierState::Spent
                } else {
                    NullifierState::Unspent
                }
            })
            .collect();
        let json = serde_json::to_string(&CheckStateResponse {
            tree_id: req.tree_id,
            states,
            preimages: Vec::new(),
        })
        .unwrap();
        write_json(stream, 200, "OK", &json);
        return;
    }

    if method == "POST" && path == "/v1/restore" {
        let Ok(req) = serde_json::from_slice::<RestoreRequest>(&body) else {
            write_json(
                stream,
                400,
                "Bad Request",
                r#"{"code":1000,"detail":"bad restore"}"#,
            );
            return;
        };
        let st = state.lock().unwrap();
        let mut hints = Vec::new();
        for tag in &req.hint_tags {
            if let Some(entries) = st.hints.get(tag) {
                hints.extend(entries.iter().cloned());
            }
        }
        let json = serde_json::to_string(&RestoreResponse { hints }).unwrap();
        write_json(stream, 200, "OK", &json);
        return;
    }

    if method == "POST" && path == "/v1/swap" {
        let Ok(req) = serde_json::from_slice::<SwapRequest>(&body) else {
            write_json(
                stream,
                400,
                "Bad Request",
                r#"{"code":1000,"detail":"bad swap"}"#,
            );
            return;
        };
        let mut st = state.lock().unwrap();
        for nf in &req.nullifiers {
            if st.spent_nullifiers.contains(nf) {
                write_json(
                    stream,
                    409,
                    "Conflict",
                    r#"{"code":1001,"detail":"nullifier already spent"}"#,
                );
                return;
            }
        }
        for nf in &req.nullifiers {
            st.spent_nullifiers.insert(*nf);
        }
        let leaf_indices = st.tree.append_batch(&req.out_commitments).unwrap();
        for (hint, &leaf_idx) in req.recovery_hints.iter().zip(&leaf_indices) {
            st.hints
                .entry(hint.tag)
                .or_default()
                .push(RestoreHintEntry {
                    tag: hint.tag,
                    tree_id: req.out_tree_id,
                    leaf_index: leaf_idx,
                    ciphertext: hint.ciphertext.clone(),
                });
        }
        st.epoch_id += 1;
        st.epoch_timestamp += 1;
        st.info.epoch_id = st.epoch_id;
        st.info.epoch_timestamp = st.epoch_timestamp;
        let new_root = st.tree.root();
        let lc = st.tree.leaf_count();
        let sig = st.sign_epoch(req.out_tree_id, lc, &new_root);
        let resp = SwapResponse {
            request_id: req.request_id.clone(),
            out_tree_id: req.out_tree_id,
            leaf_indices,
            new_root,
            epoch_id: st.epoch_id,
            epoch_timestamp: st.epoch_timestamp,
            guardian_sigs: vec![sig],
        };
        st.swap_requests_seen.push(req);
        let json = serde_json::to_string(&resp).unwrap();
        write_json(stream, 200, "OK", &json);
        return;
    }

    write_json(
        stream,
        404,
        "Not Found",
        r#"{"code":404,"detail":"not found"}"#,
    );
}

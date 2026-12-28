use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use scruple::chain::ChainState;
use scruple::crypto::{
    derive_child_seed, generate_keypair_from_seed, sign_message, verify_signature, Hash32,
};
use scruple::params::{Network, NetworkParams, GRAINS_PER_SCRUPLE};
use scruple::pow::RandomXEngine;
use scruple::wallet::{Wallet, WalletError};

fn temp_wallet_path(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "scruple_it_wallet_{tag}_{}_{}.json",
        std::process::id(),
        nanos
    ))
}

#[test]
fn deterministic_sqisign_hd_recovery_rescan_and_spend_recovered_change() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    // 1. Create a fresh 24-word HD wallet and verify deterministic key derivation directly.
    let (mut orig, phrase) = Wallet::create_new();
    assert_eq!(phrase.split_whitespace().count(), 24);
    assert!(orig.is_hd());

    let seed = derive_child_seed(&[0x5au8; 64], 42);
    let (pk1, sk1) = generate_keypair_from_seed(seed);
    let (pk2, sk2) = generate_keypair_from_seed(seed);
    assert_eq!(pk1, pk2);
    assert_eq!(sk1, sk2);
    let sig = sign_message(&sk1, b"deterministic test").unwrap();
    verify_signature(&pk2, b"deterministic test", &sig).unwrap();

    // 2. Derive sparse receive addresses (even indices): leave 2, 4, 6 unused, receive at 0 and 8,
    //    then spend index 0 -> creates deterministic change at odd index 1!
    let addr0 = orig.keys[0].addr_hash().unwrap();
    let _u2 = orig.next_address(); // even index 2 (unused)
    let _u4 = orig.next_address(); // even index 4 (unused)
    let _u6 = orig.next_address(); // even index 6 (unused)
    let rec8 = orig.next_address(); // even index 8
    assert_eq!(rec8.index, Some(8));
    assert!(!rec8.is_change());
    let addr8 = rec8.addr_hash().unwrap();

    // Mine blocks 1..=4: block 1 -> addr0, block 2 -> addr8, blocks 3..=4 -> burn/other.
    chain.mine_one_block(addr0, &mut pow).unwrap();
    chain.mine_one_block(addr8, &mut pow).unwrap();
    chain.mine_one_block([0xee; 32], &mut pow).unwrap();
    chain.mine_one_block([0xee; 32], &mut pow).unwrap();

    // Spend addr0's mature coinbase -> 0.3 XSL to external recipient + 0.699 XSL change to odd HD index 1!
    let external_recipient = [0xdd; 32];
    let orig_utxos = chain.utxos_for_addresses(&[addr0]);
    assert_eq!(orig_utxos.len(), 1);
    let spend_tx = orig
        .build_and_sign_tx(&orig_utxos, external_recipient, 30_000_000, 100_000)
        .unwrap();
    assert_eq!(orig.next_receive_index, 10);
    assert_eq!(orig.next_change_index, 3); // odd index 1 was auto-derived for change!
    assert_eq!(orig.next_index, 10);
    chain.add_to_mempool(spend_tx).unwrap();
    chain.mine_one_block([0xee; 32], &mut pow).unwrap();

    // 3. Simulate total device loss: recover from ONLY the 24-word mnemonic with initial gap=2.
    let utxo_map = chain.utxos();
    let mut recovered = Wallet::from_mnemonic(&phrase, 2).expect("recover 24-word mnemonic");
    assert_eq!(recovered.keys.len(), 2);

    // Rescan with gap_limit = 5 discovers even index 8 (past 3 unused receive indices 2,4,6)
    // AND odd change index 1, plus 5 trailing unused on BOTH even (10..=18) and odd (3..=11) chains!
    let summary = recovered.rescan_utxos(&utxo_map, 5).expect("rescan");
    assert_eq!(summary.matched_utxos, 2); // addr8 coinbase (1.0 XSL) + odd index 1 change (0.699 XSL)
    assert_eq!(summary.total_balance, GRAINS_PER_SCRUPLE + 69_900_000);
    assert_eq!(summary.highest_used_index, Some(8));
    assert_eq!(recovered.keys.len(), 16); // 10 even (0..=18) + 6 odd (1..=11)
    assert_eq!(recovered.next_receive_index, 10);
    assert_eq!(recovered.next_change_index, 3);

    // Verify RPC-style batch `rescan_with_query` produces identical results.
    let mut recovered_rpc = Wallet::from_mnemonic(&phrase, 2).unwrap();
    let rpc_summary = recovered_rpc
        .rescan_with_query(5, |batch| {
            let set: HashSet<Hash32> = batch.iter().copied().collect();
            Ok(chain.utxos_for_addresses(&set.into_iter().collect::<Vec<_>>()))
        })
        .unwrap();
    assert_eq!(rpc_summary, summary);

    // 4. Recovered wallet can immediately spend the recovered change UTXO at odd index 1!
    let change_rec = recovered
        .keys
        .iter()
        .find(|k| k.index == Some(1))
        .expect("recovered odd change key at index 1");
    assert!(change_rec.is_change());
    let change_addr = change_rec.addr_hash().unwrap();
    let change_utxos = chain.utxos_for_addresses(&[change_addr]);
    assert_eq!(change_utxos.len(), 1);
    let follow_up = recovered
        .build_and_sign_tx(&change_utxos, external_recipient, 20_000_000, 100_000)
        .expect("recovered wallet signs spend of change UTXO");
    assert_eq!(recovered.next_change_index, 5); // next change derived at odd index 3
    chain
        .add_to_mempool(follow_up)
        .expect("node accepts SQIsign tx signed by recovered wallet");
    let (blk, _, _) = chain.mine_one_block([0xee; 32], &mut pow).unwrap();
    assert_eq!(blk.transactions.len(), 2);
}

#[test]
fn encrypted_wallet_argon2id_chacha20_security_and_tamper_rejection() {
    let path = temp_wallet_path("argon2_chacha");
    let (mut wallet, _phrase) = Wallet::create_new();
    wallet.next_address();

    // Empty passphrase rejected.
    assert!(wallet.save_encrypted(&path, "").is_err());

    let pass = "quantum-scruple-passphrase-2026!";
    wallet.save_encrypted(&path, pass).expect("encrypt & save");

    // Verify file mode 0600 on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    assert!(Wallet::is_encrypted_file(&path).unwrap());

    // Plaintext secrets must NEVER appear on disk.
    let raw_disk = fs::read_to_string(&path).unwrap();
    assert!(!raw_disk.contains(&wallet.keys[0].secret_key_hex));
    assert!(!raw_disk.contains(wallet.master_seed_hex.as_ref().unwrap()));

    // Missing passphrase -> EncryptedWalletRequiresPassphrase.
    assert!(matches!(
        Wallet::load(&path, None),
        Err(WalletError::EncryptedWalletRequiresPassphrase)
    ));
    assert!(matches!(
        Wallet::load_or_create(&path),
        Err(WalletError::EncryptedWalletRequiresPassphrase)
    ));

    // Wrong passphrase -> DecryptionFailed.
    assert!(matches!(
        Wallet::load_encrypted(&path, "wrong-passphrase"),
        Err(WalletError::DecryptionFailed)
    ));
    assert!(matches!(
        Wallet::load(&path, Some("wrong-passphrase")),
        Err(WalletError::DecryptionFailed)
    ));

    // Correct passphrase decrypts identically.
    let decrypted = Wallet::load(&path, Some(pass)).expect("decrypt");
    assert_eq!(decrypted.keys.len(), wallet.keys.len());
    assert_eq!(decrypted.master_seed_hex, wallet.master_seed_hex);
    assert_eq!(
        decrypted.keys[0].secret_key_hex,
        wallet.keys[0].secret_key_hex
    );

    // Tampered nonce must fail AEAD auth.
    let mut tampered_nonce: serde_json::Value = serde_json::from_str(&raw_disk).unwrap();
    let mut nb = hex::decode(tampered_nonce["nonce_hex"].as_str().unwrap()).unwrap();
    nb[0] ^= 0x80;
    tampered_nonce["nonce_hex"] = serde_json::json!(hex::encode(nb));
    fs::write(
        &path,
        serde_json::to_string_pretty(&tampered_nonce).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        Wallet::load_encrypted(&path, pass),
        Err(WalletError::DecryptionFailed)
    ));

    // Tampered ciphertext must fail AEAD auth.
    let mut tampered_ct: serde_json::Value = serde_json::from_str(&raw_disk).unwrap();
    let mut ct = hex::decode(tampered_ct["ciphertext_hex"].as_str().unwrap()).unwrap();
    let last = ct.len() - 1;
    ct[last] ^= 0x01;
    tampered_ct["ciphertext_hex"] = serde_json::json!(hex::encode(ct));
    fs::write(&path, serde_json::to_string_pretty(&tampered_ct).unwrap()).unwrap();
    assert!(matches!(
        Wallet::load_encrypted(&path, pass),
        Err(WalletError::DecryptionFailed)
    ));

    // DoS-level absurd Argon2 m_cost in tampered file must be rejected cleanly without OOM.
    let mut huge_kdf: serde_json::Value = serde_json::from_str(&raw_disk).unwrap();
    huge_kdf["kdf_m_cost"] = serde_json::json!(999_999_999u32);
    fs::write(&path, serde_json::to_string_pretty(&huge_kdf).unwrap()).unwrap();
    assert!(matches!(
        Wallet::load_encrypted(&path, pass),
        Err(WalletError::DecryptionFailed)
    ));

    let _ = fs::remove_file(&path);
}

#[test]
fn pending_spend_prevents_mempool_double_spend_and_reconciles_on_block() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    let (mut alice, _) = Wallet::create_new();
    let alice_hash = alice.keys[0].addr_hash().unwrap();
    let bob_hash = [0x44; 32];

    // Mine 4 blocks: heights 1 & 2 are mature at next_height = 5 (devnet maturity = 2).
    for _ in 0..4 {
        chain.mine_one_block(alice_hash, &mut pow).unwrap();
    }
    let mature: Vec<_> = chain
        .utxos_for_addresses(&[alice_hash])
        .into_iter()
        .filter(|(op, u)| {
            !u.is_coinbase || (chain.height() + 1) >= op.height + params.coinbase_maturity
        })
        .collect();
    assert_eq!(mature.len(), 3); // heights 1, 2, 3 are mature (height 4 is immature)

    // Back-to-back spends before any block is mined:
    let tx1 = alice
        .build_and_sign_tx(&mature, bob_hash, 40_000_000, 100_000)
        .unwrap();
    alice.record_pending_tx(&tx1, bob_hash, 40_000_000, 100_000);
    chain.add_to_mempool(tx1.clone()).expect("tx1 into mempool");

    let tx2 = alice
        .build_and_sign_tx(&mature, bob_hash, 40_000_000, 100_000)
        .unwrap();
    assert_ne!(
        tx1.inputs, tx2.inputs,
        "tx2 must not double-spend tx1's UTXO"
    );
    alice.record_pending_tx(&tx2, bob_hash, 40_000_000, 100_000);
    chain.add_to_mempool(tx2.clone()).expect("tx2 into mempool");

    let tx3 = alice
        .build_and_sign_tx(&mature, bob_hash, 40_000_000, 100_000)
        .unwrap();
    alice.record_pending_tx(&tx3, bob_hash, 40_000_000, 100_000);
    chain.add_to_mempool(tx3.clone()).expect("tx3 into mempool");

    // 4th spend must be blocked because all 3 mature UTXOs are pending_spent.
    let err = alice
        .build_and_sign_tx(&mature, bob_hash, 10_000_000, 100_000)
        .unwrap_err();
    assert!(err.to_string().contains("pending outgoing"));

    let bal_before = alice
        .available_balance(&chain.utxos(), chain.height(), params.coinbase_maturity)
        .unwrap();
    assert_eq!(bal_before.spendable, 0);
    assert_eq!(bal_before.pending_outgoing, 3 * GRAINS_PER_SCRUPLE);
    assert_eq!(bal_before.immature, GRAINS_PER_SCRUPLE);

    // Mine block 5 confirming all 3 txs -> reconcile clears pending_spent and marks confirmed!
    let (blk5, h5, _) = chain.mine_one_block([0xee; 32], &mut pow).unwrap();
    assert_eq!(h5, 5);
    assert_eq!(blk5.transactions.len(), 4); // coinbase + 3 txs

    alice.reconcile_with_utxos(&chain.utxos());
    assert!(alice.pending_spent.is_empty());
    assert!(alice.tx_history.iter().all(|e| e.confirmed));

    let bal_after = alice
        .available_balance(&chain.utxos(), chain.height(), params.coinbase_maturity)
        .unwrap();
    assert_eq!(bal_after.pending_outgoing, 0);
    // Remaining: 1 newly mature coinbase (height 4 = 1.0 XSL) + 3 change outputs (3 * 0.599 XSL)
    assert_eq!(bal_after.spendable, GRAINS_PER_SCRUPLE + 3 * 59_900_000);
}

#[test]
fn sip0003_subseed_wallet_l1_isolation_spend_and_rescan_recovery() {
    let params = NetworkParams::for_network(Network::Devnet);
    let mut chain = ChainState::new_in_memory(params);
    let mut pow = RandomXEngine::new();

    // 1. Create primary mnemonic wallet and provision isolated SIP-0003 slot 1.
    let (mut primary, phrase) = Wallet::create_new();
    let token_slot1 = primary.derive_sub_seed_token(1).unwrap();
    let mut sub = Wallet::from_sub_seed(&token_slot1, 1).unwrap();
    assert!(sub.is_sub_seed());
    assert_eq!(sub.subseed_index(), Some(1));
    assert!(sub.mnemonic_entropy_hex.is_none());

    let primary_addr0 = primary.keys[0].addr_hash().unwrap();
    let sub_addr0 = sub.keys[0].addr_hash().unwrap();
    assert_ne!(primary_addr0, sub_addr0);

    // 2. Fund primary and sub-wallet separately; spend from sub-wallet (creates odd change index 1).
    chain.mine_one_block(primary_addr0, &mut pow).unwrap();
    chain.mine_one_block(sub_addr0, &mut pow).unwrap();
    chain.mine_one_block([0xee; 32], &mut pow).unwrap();
    chain.mine_one_block([0xee; 32], &mut pow).unwrap();

    let sub_utxos = chain.utxos_for_addresses(&[sub_addr0]);
    assert_eq!(sub_utxos.len(), 1);
    let spend_tx = sub
        .build_and_sign_tx(&sub_utxos, [0xdd; 32], 25_000_000, 100_000)
        .expect("sub-wallet signs SQIsign spend");
    assert_eq!(sub.next_change_index, 3);
    chain
        .add_to_mempool(spend_tx)
        .expect("node accepts sub-wallet tx");
    chain.mine_one_block([0xee; 32], &mut pow).unwrap();

    // 3. Primary wallet rescan sees ONLY its own coinbase (never sub-wallet funds).
    let utxo_map = chain.utxos();
    let primary_summary = primary.rescan_utxos(&utxo_map, 3).unwrap();
    assert_eq!(primary_summary.matched_utxos, 1);
    assert_eq!(primary_summary.total_balance, GRAINS_PER_SCRUPLE);

    // 4. Re-derive slot 1 from ONLY the 24-word master mnemonic and recover the sub-wallet's
    //    change UTXO at odd index 1 cleanly via standard L1 rescan.
    let recovered_primary = Wallet::from_mnemonic(&phrase, 1).unwrap();
    let rederived_token = recovered_primary.derive_sub_seed_token(1).unwrap();
    assert_eq!(rederived_token.as_str(), token_slot1.as_str());

    let mut recovered_sub = Wallet::from_sub_seed(&rederived_token, 1).unwrap();
    let sub_summary = recovered_sub.rescan_utxos(&utxo_map, 3).unwrap();
    assert_eq!(sub_summary.matched_utxos, 1);
    assert_eq!(sub_summary.total_balance, 74_900_000);
    assert_eq!(sub_summary.highest_used_index, Some(1));
    assert!(recovered_sub.keys.iter().any(|k| k.index == Some(1)));
}

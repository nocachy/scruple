# Changelog

All notable changes to Scruple (`XSL` / `℈`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.2] - 2026-12-29

Major feature and security hardening release introducing automatic background HD wallet rescans, decentralization-first mining pool directory integration, unified QR code and camera scanning across on-chain and eCash flows, Bech32m-standardized GUI address display, SIP-0003 deterministic sub-seed wallets, deterministic eCash sent-token recovery, Lightning-compatible SHA-256 HTLC eCash locks, and 31 security audit remediations (no L1 consensus changes; fully backward-compatible with existing nodes and eCash mints).

### Added
- **Automatic Background HD Wallet Rescan & Rescan UI (`src/wallet.rs`, `gui/src/{rescan,main,views,dialogs,snapshot,wallet_store}.rs`, #71):**
  - Extracted shared `HdGapScanner` / `HdGapBatch`, zeroized `HdRescanSeed`, and atomic `Wallet::merge_discovered_hd_keys` so multi-PC wallets sharing a 24-word seed or SIP-0003 sub-seed automatically discover newly received, mined, or change addresses without blocking the UI or holding nested locks.
  - Added a dedicated parallel `RescanWorker` running on wallet open/unlock/switch/import, incrementally during IBD catch-up, upon IBD completion, on new synced tips and reorgs, and on mempool updates, with error backoff, durable disk-save retries, and clean cancellation on close/rekey/exit.
  - Surfaced visible **Rescan** / **Rescanning…** controls across Portfolio → Saving, Coins (UTXOs), Address Book, Activity (Saving), Node → Advanced / Recovery, and Active Wallet → Manage, plus live `Syncing H/HH` and `Rescanning…` header indicators.
- **Decentralization-First Pool Directory & Recommendations (`src/pool.rs`, `gui/src/{pool_directory,pool_view,explorer,main,miner,views,icons}.rs`, #70):**
  - Integrated `https://pools.scruple.money/api/v1/pools` (`--pool-directory-url`, Mainnet default) to prepopulate first-launch Mainnet `pools.json` files with healthy, online, synced, TLS (`wss://`) pools under `<25%` network share using inverse-share-weighted default selection.
  - Added the **Recommended** pool directory sub-tab with live decentralization KPIs (risk level, HHI, solo/unknown share), region and `<25%` filters, **Pick Decentralized Pool**, **Sync Recommended to Saved**, 1-click **Use Pool** / **Save**, and conditional decentralization advisories in **Overview & Workers** whenever the selected pool is `≥25%` share, offline, lagging, or plaintext `ws://`.
- **Unified QR Code Display & Live Camera Scanning (`gui/src/{qr_uri,webcam_qr,ui_kit,dialogs,views,ecash,ecash_view,multisig,multisig_view,inspector,main}.rs`, #67):**
  - Added canonical payment-link URI encoding and parsing (`scruple:<addr>?amount=<xsl>`, `scruple-ecash:`) and a reusable `QrScannerSession` inline camera scanner with mirrored live preview, cross-type scan guidance / one-click pocket switching, and transparent animated `xslms1:c:` multi-frame QR reassembly across Send/Receive (Saving & Spending), Move Money, Mints, Shared Vaults, and Address Inspector.
  - Added adaptive animated QR playback (`adaptive_qr_card`) and enlarged QR modals (`Dialog::Qr`, zeroized `Dialog::EcashTokenQr`) for dense eCash tokens and payment links.
- **SIP-0003 Deterministic Sub-Seed Derivation (`src/crypto.rs`, `src/wallet.rs`, `src/main.rs`, `src/ecash/`, `gui/src/{dialogs,ecash,ecash_view,main}.rs`, #68):**
  - Implemented `scruple-subseed-v1` one-way BLAKE3 XOF child sub-seed derivation (hard-rejecting index `0`) and strict 105-character checksummed `xslsubA...` envelopes (`SubSeedV1`, `encode_sub_seed_token`, `decode_sub_seed_token`) verified against all SIP-0003 §3.6 golden vectors.
  - Added `scruple wallet derive-subseed` and `scruple wallet import-subseed` CLI commands, `Wallet::from_sub_seed` / `derive_sub_seed_token` (flat hierarchy without persisting master mnemonics), and full `EcashSession`, CLI, and GUI eCash support for sub-seed wallets.
- **Lightning-Compatible eCash SHA-256 HTLC Locks (`src/ecash/`, `src/cli_ecash.rs`, `gui/src/{ecash,ecash_view,main}.rs`, #66):**
  - Added `LockDescriptor::HtlcSha256` (wire tag `0x03`, `"htlc_sha256"`) and federation `supported_lock_tags` capability discovery and quorum-digest verification, updating `scruple-cash-core` / `scruple-cash-wallet` pins.
  - Added `EcashSession` HTLC create/claim/refund methods, CLI HTLC subcommands and `ecash decode` / `mints info` / `pending` lock reporting, and pre-auto-join bearer-claim guards for `0x02`/`0x03` HTLC tokens in CLI and GUI.
- **Deterministic eCash Outgoing Sent-Token Recovery & Canonical SDK Outbox (`src/ecash/`, `src/cli_ecash.rs`, `gui/src/{ecash,ecash_view,views,dialogs,main}.rs`, #65):**
  - Consolidated outgoing eCash tokens onto the SDK's canonical encrypted `WalletData::sent_tokens` with deterministic `scruple-ecash-send-secret-v1` recovery hints, zero-loss migration of legacy `outgoing.enc`, `scruple ecash dismiss`, and cross-device BIP-39 restore of unclaimed outgoing tokens directly into the Outbox without auto-mixing into spendable balance.
  - Added automatic `recover_pending()` recovery on open/sync, an Interrupted Sends recovery banner, upgraded Outbox controls (Copy, View QR/Code, Check Status, Reclaim, Dismiss), and stronger `LeaveMint` / `DeleteWallet` safety warnings.
- **Owning-Address Labels on Coin Rows (`gui/src/views.rs`, #61):**
  - Coins & Addresses (Coins/UTXOs) rows now show the owning address's label alongside the coin, preserving the outpoint identifier and keeping identifying address prefix/suffix characters visible in narrow layouts (full text available on hover).

### Changed
- **Bech32m-Standardized GUI Address Display with Legacy Send Support (`gui/src/{views,main,dialogs,ecash_view,inspector,miner,multisig,multisig_view,pool_view,snapshot,visualizer,wallet_store}.rs`, #61, #69):**
  - Standardized all user-facing desktop GUI address displays (Receive, Address Book, Coins, Activity, Inspectors, Dialogs, Solo/Pool Mining, Analytics, Visualizer, and Shared Vaults) on network-scoped BIP-350 Bech32m (`xsl1…` / `txsl1…` / `dxsl1…`) with responsive Receive QR card layout, while preserving full ability to send or withdraw to pasted/scanned legacy `xsl1:` / `xsl2:` addresses with unchecksummed-address warnings and canonical Bech32m equivalents.

### Security
- **v0.1.1 Security Audit Remediation — 31 Findings (`src/{p2p,chain,storage,rpc,wallet,pow,multisig_qr,main}.rs`, `src/ecash/{session,storage}.rs`, `gui/src/{dialogs,multisig,pairing}.rs`, `SPEC.md`, #63):**
  - **P2P, Chain, Storage & PoW:** Added pre-lock `MSG_PEERS` rate limiting with O(1) per-subnet tracking and unknown-address budgets (`H-1`); moved structural tx validation, single-read-txn UTXO snapshots, and SQIsign/multisig checks into a 3-phase tip-bound off-lock pipeline with `RecentTxRejectCache` replay scoring (`H-2`); added pre-decode 85-byte header gating (`M-1`), global `128 MiB` outbound send-queue byte caps (`M-2`), `8 MiB` Dandelion stem-pool caps with offline `pending_fluff` (`M-3`), stale DSProof cleanup across all mempool removal paths (`M-4`), RAII `SessionCleanupGuard` and panic containment (`M-10`), `DnsLimiterState` (`L-10`), extended IPv6 non-routable filtering (`L-12`), read-snapshot `mark_header_invalid` (`L-13`), `MIN_PRUNE_KEEP = 288` (`L-14`), O(1) outbound ping nonce tracking (`L-15`), zero-alloc encoded-length checks (`L-16`), LRU nonstandard reject caches (`L-17`), and `SPEC.md` §5.1 `target > 0` documentation (`L-18`).
  - **RPC:** Added lock-free `ChainReadHandle` batched address-history reads with `MAX_ADDRESS_HISTORY_OFFSET = 100k`, request deadlines, and `16 MiB` bounded response writers (`M-5`, `M-6`), strict `Content-Type` / `Origin` / `Sec-Fetch-Site` / `Host` CSRF & DNS-rebinding enforcement (`L-8`), separate pre-auth connection limits and 3s pre-auth timeouts (`L-9`), and fail-closed `0o077` cookie/token permission checks (`L-11`).
  - **Wallet, eCash & Multisig/Pairing/GUI:** Hardened eCash RFC 3986/5952 guardian URL canonicalization and 1-vote-per-canonical-URL quorum caps (`M-7`), tightened Argon2/wallet read caps (`M-8`), enforced structural and PoP bounds before SQIsign curve validation (`M-9`, `MAX_WALLET_KEYS = 4_096`, `MAX_VAULT_TOTAL_PUBKEYS = 36_000`), added crash-recoverable `RekeyJournal` for coordinated wallet + eCash rekeying (`L-2`), bound cosigner metadata into v2/v3 PoP with safe legacy fallback (`L-3`), added per-IP pairing rate limiting (`L-4`), `ChunkedQrAssembler` bounds (`L-5`), bounded eCash DNS lookup tracking (`L-6`), LAN handoff hardening (`L-7`), symlink-safe lock/atomic-write canonicalization (`L-1`), and zeroized wallet reads with parent-dir `fsync` (`L-19`).

## [0.1.1] - 2026-12-22

Security patch release remediating all 8 verified findings from the `v0.1.0` security audit (#56–#59, PR #60) and updating `fips204` to `0.5.2` for `RUSTSEC-2026-0707` (no consensus changes; fully backward-compatible with existing nodes and eCash mints).

### Security
- **Multisig Vault Change Spoofing Prevention (`src/wallet.rs`, `gui/src/{multisig,multisig_view}.rs`, #56 / BBH-2026-1-000179):**
  - Rejected unreferenced `multisig_descriptors` in `PartialTx::validate_and_measure`.
  - Classified vault change strictly from locally saved vault address pools (never from untrusted `PartialTx.multisig_descriptors`) in the desktop GUI cosign panel, broadcast summary, and CLI `format_inspection_summary`, and removed the untrusted `build_spend_celebration` wrapper.
  - Displayed full Bech32m addresses for all non-vault outputs plus high-fee (`> 0.01 XSL` or `> 5%`) and unmatched-vault warnings in the GUI cosign panel.
- **Off-Lock Block RandomX PoW & O(1) Pre-PoW Side-Branch Gate (`src/chain.rs`, `src/p2p.rs`, #56 / BBH-2026-1-000180):**
  - Evaluated cheap header checks and a strictly O(1)-bounded `check_side_branch_pre_pow_gate` (`<= 6` ancestor lookups, zero `find_reorg_path` scans) before running RandomX PoW or Merkle root hashing, preventing uncached `LowWorkSideBranch` cache thrashing and chain-lock starvation.
  - Split `NodeContext::add_block_raw` so P2P block RandomX PoW runs off the `ChainState` mutex via `VerifiedPowCache`.
- **Mempool & RBF Off-Lock SQIsign CPU-DoS Hardening (`src/chain.rs`, `src/p2p.rs`, #56 / BBH-2026-1-000181):**
  - Mirrored `preflight_mempool_tx`'s `rbf_superseded` / existing-`dsproofs` short-circuit in `preflight_rbf_bump` to eliminate unpenalized `MSG_TX_BUMP` replay verification.
  - Ran `check_mempool_multisig_pubkeys` before `verify_tx_sigs` and cached rejected non-standard `wtxid`s and offending multisig `addr_hash`es in bounded tip-scoped caches cleared on tip change.
- **IBD Duplicate-Block Body Integrity & Staller Accounting (`src/p2p.rs`, #57 / BBH-2026-2-000182):**
  - Verified full block body integrity on `DuplicateBlock` (banning bogus bodies via `SCORE_INVALID_BLOCK`) and gated `blocks_delivered`, `consecutive_inflight_timeouts` resets, and `verified_height` updates strictly on `was_inflight` (and `!already_pending` for `UnknownParent`).
- **Pinned-IP Single-Pass eCash Auto-Join (`src/ecash/session.rs`, #57 / BBH-2026-2-000183):**
  - Replaced two-step probe-then-join in `auto_join_token_gateway` with a single-pass pinned-IP HTTPS (`rustls` + SNI, zero redirects) join that resolves DNS once, rejects non-public IPv4/IPv6 ranges, canonicalizes/deduplicates and validates all advertised guardian URLs before opening any guardian TCP connection, enforces `>= M` quorum digests over all security-critical `FederationInfo` fields, and preserves upstream Epoch-0 bootstrap probing and concurrent root retries.
- **Dependency Advisory Fix (`Cargo.lock`, PR #60):**
  - Updated `fips204` `0.5.1` → `0.5.2` to resolve `RUSTSEC-2026-0707`.

### Fixed
- **Pool Miner Liveness & Bounded Job Queue (`src/pool.rs`, #58 / BBH-2026-3-000184):**
  - Updated `last_rx` strictly on semantically valid, accepted `PoolServerMsg` frames, added a `worker_idle_since` reconnect watchdog (armed on `Welcome` and on nonce-slice exhaustion), and replaced the unbounded `job_tx` channel with a single-slot `LatestJobSlot`.
- **GUI Wallet Deletion `.ecash/` Cleanup & Warnings (`gui/src/{dialogs,wallet_store}.rs`, `src/ecash/{mod,storage}.rs`, #58 / BBH-2026-3-000185):**
  - Added eCash balance, unclaimed-token, and `.ecash/` sidecar warnings to `Dialog::DeleteWallet`, stopped the eCash worker cleanly to release `EcashDirLock`, and removed `<wallet>.ecash/` before deleting the wallet `.json`/`.lock` files.
- **Spec Alignment & Mainnet DNS Seeds (`SPEC.md`, `src/params.rs`, #59 / BBH-2026-4-000186):**
  - Aligned `SPEC.md` FSS-RBF wording with `evaluate_rbf_bump_policy`'s exact `(addr_version, addr_hash, amount)` multiset matching and removed third-party VPS hostname `vm-2294.lnvps.cloud:18333` from `MAINNET_DNS_SEEDS`.

## [0.1.0] - 2026-12-20

SIP-0002 federated eCash integration (`Spending` & `Saving` accounts across CLI and desktop GUI), idle CPU/thermal-aware mining mode, lower-latency RPC & `wait_tip` long polling, shared RandomX header verification, header sync and pool share freshness fixes, Arch Linux (AUR) packaging, and Orchard Flatpak publishing (no consensus changes).

### Added
- **SIP-0002 Federated eCash — Spending & Saving Accounts (`src/ecash/`, `src/cli_ecash.rs`, `gui/src/{ecash,ecash_view,views,ui_kit}.rs`, #54):**
  - Integrated post-quantum federated eCash mint support (`scruple-cash-core` / `scruple-cash-wallet`) with owner-authenticated mint claims, deterministic 24-word seed backup/recovery, encrypted local eCash storage synchronized with wallet encryption, and CLI commands (`scruple ecash ...`).
  - Added **Spending** (instant eCash) and **Saving** (on-chain) accounts to the desktop GUI Portfolio, **Send** and **Receive** (with a prominent centered Spending/Saving toggle above the workspace), **Move Money** Saving ↔ Spending transfers, **Mints** management, and unified **Activity** history.
- **`SharedVerifier` thread safe RandomX verifier (`src/pow.rs`, `tests/shared_verifier.rs`, #48):**
  - `SharedVerifier::hash_header(&self, seed, header)` and `verify_header` hold one light cache per seed (two seeds, least recently used) behind a lock and give every call its own short lived VM, so N threads verify with one 256 MiB cache instead of N engines. A concurrent first call for a seed builds the cache once. `RandomXEngine` and every hash it returns are unchanged. No consensus changes.
- **`wait_tip` RPC long poll (`src/rpc.rs`, `src/chain.rs`, `src/p2p.rs`, `SPEC.md`, `tests/wait_tip.rs`, #48):**
  - `wait_tip` with `tip_hash` and `timeout_ms` answers with the `info` fields plus `changed`, `waited_ms`, `timeout_ms_applied` and `timeout_clamped` as soon as the active tip differs from `tip_hash`, so a pool needs one call instead of polling `info`. The wait is clamped to the 15 s request deadline, limited to 32 waiters (8 per non-loopback IP), authenticated like every call and released on shutdown. `info` and every other response are unchanged. No consensus changes.
- **Idle Mining Mode (`src/idle/`, `src/pow.rs`, `src/pool.rs`, `src/rpc.rs`, `src/main.rs`, `gui/src/{main.rs,miner.rs,views.rs}`, #37):**
  - Added `scruple mine --idle` (continuous solo and `--pool`) and a GUI checkbox: `--threads` becomes the maximum and the number of active workers scales down smoothly to zero as the worst enabled signal rises, then recovers as it falls. Workers run at low priority and the highest-numbered workers park first. No consensus changes.
  - Signals, each smoothed with a time-based exponential moving average: other-process CPU load (`--idle-max-load`, default 100%, our own usage excluded; Linux, macOS, Windows), CPU pressure stall (`--idle-max-psi`, default 50%, per-cgroup PSI excluding the miner's own cgroup; Linux), and thermal state (Linux package temperature on a log scale of headroom to TjMax plus kernel throttle time, `--idle-max-temp` sets TjMax; macOS system thermal pressure level; Windows clock limit versus max).
  - Added `--no-idle-load`, `--no-idle-psi` and `--no-idle-thermal` to drop a signal, for example to let the CPU manage its own heat. `--threads` now defaults to all logical CPUs.
- **Orchard Publishing (`packaging/orchard/`, `.github/workflows/{release.yml,orchard.yml}`, #40):**
  - Tagged builds push the Flatpak to `ghcr.io/scruple-money/money.scruple.wallet` as an unsigned Orchard image, and publishing the GitHub release signs and announces it on [Orchard](https://github.com/Letdown2491/orchard), a permissionless Flatpak store. Release notes come from the metainfo, and prereleases are skipped.
  - Publishing needs a one-time setup by the maintainers: the `ORCHARD_NSEC` publisher key secret, a public container package, and an `orchard.txt` repository proof.
- **Arch Linux (AUR) Package (`packaging/aur/`, #44):**
  - Added native Arch Linux `PKGBUILD`, `.SRCINFO`, and packaging documentation reusing upstream desktop entry and AppStream metadata.

### Changed
- **RPC accept loop wakes on a connection (`src/rpc.rs`, `src/p2p.rs`, `tests/rpc_latency.rs`, #48):**
  - The listener now blocks in `accept` instead of polling every 25 ms, and shutdown wakes it with one loopback connection. A fresh-connection `info` call drops from about 25 ms to under 0.2 ms at the median on loopback, the idle listener no longer wakes 40 times a second, and accepted streams set `TCP_NODELAY`. Limits, 503 replies and every response are unchanged. No consensus changes.

### Fixed
- **Header Sync Stall and Unbounded Session Threads (`src/p2p.rs`, #43):**
  - Header batches delivered by several peers at once no longer repeat RandomX verification. Headers whose PoW already passed (a bounded cache keyed by seed and block hash) or that another session has since committed are skipped. Failures are never cached, and consensus rules are unchanged.
  - A dropped session now keeps its outbound slot until its reader thread exits, and live inbound readers are capped at `max_inbound + 16`, so connection churn can no longer pile up blocked threads and sockets. A failed session, dial or probe thread spawn is logged and cleaned up instead of panicking.
- **Pool Share Freshness (`src/pool.rs`, #52):**
  - Included `job_id` in worker mining keys, expired superseded job IDs, logged `job_id` on share submits, and deferred early ping until hashrate is live.
- **RPC Non-Loopback Warning Clarity (`src/rpc.rs`, #50):**
  - Clarified the non-loopback bind warning when the OS rewrites a loopback bind address.

## [0.0.7] - 2026-12-12

Comprehensive security hardening across P2P, chain/storage, RPC, miner, wallet, multisig CLI/GUI, pool client, and release CI (`SEC-02`–`SEC-34`), a major desktop GUI & pool analytics overhaul, official Flatpak packaging, Ubuntu 22.04 (`glibc <= 2.35`) Linux release compatibility, and a dedicated pool mining guide (no consensus changes).

### Added
- **Desktop GUI Overhaul & Pool Analytics (`gui/src/{views,pool_view,visualizer,inspector,ledger_ui,ui_kit,icons,main,snapshot}.rs`, `src/pool.rs`, #34):**
  - Streamlined desktop navigation and visual hierarchy by removing card-in-card nesting, adding responsive zero-overlap toolbars, deterministic pixel-track ledger tables (`ledger_ui.rs`) with vertically centered clickable rows, mathematically centered 4×4-MSAA sidebar branding, and a two-pill node-status + Light/Dark theme footer.
  - Unified the Portfolio **Spendable Balance** hero card with a level 4-metric strip (`Total Balance`, `Immature Rewards`, `Mempool / Locked`, `Active Coins`), split **Nodes & Peers** into focused sub-tabs (`Active Peers`, `Peer Book`, `Blocks & Mempool`, `Storage & Consensus`), and consolidated **Network Difficulty** and **Implied Network Hashrate (60-Block LWMA)** into a single dual-curve PoW chart.
  - Added hardened `wss://`/`https://` pool REST overview telemetry (`fetch_pool_rest_overview_cancellable`), compacted **Pool Miner Control**, Pool vs. Network hashrate charts with PPLNS/batch payout progress, full-width Workers/Blocks/Payouts/Fleet tables, and explicit privacy opt-in (**Load Wallet Stats**) before querying wallet-derived payout addresses when idle or over plaintext `ws://`.
- **Flatpak Package (`packaging/flatpak/`, `src/paths.rs`, `.github/workflows/{release.yml,flatpak.yml}`, #36):**
  - Added a `money.scruple.wallet` Flatpak manifest that builds `scruple-gui` and the `scruple` CLI offline from source on the Freedesktop 25.08 runtime, with a desktop file, AppStream metainfo, and icons.
  - Releases now attach an attested `Scruple-<tag>-x86_64.flatpak` bundle, and a path-filtered `Flatpak` workflow builds the package on pull requests that touch packaging or dependencies.
  - The sandbox grants display, GPU and network access only. Webcam QR scanning is opt-in (`flatpak override --user --device=all money.scruple.wallet`), and wallet data lives under `~/.var/app/money.scruple.wallet/data/scruple`.
  - Inside the Flatpak, the `scruple` CLI defaults `--data-dir` and `--wallet` to the desktop wallet's folders instead of `./data` and `./wallet.json`, which would not persist in the sandbox. Outside Flatpak the CLI defaults are unchanged, and the shared resolver now lives in `scruple::paths`.
  - Release bundles are built from scratch without CI's cache, after validating the desktop file and AppStream metadata, and both binaries are smoke-tested inside the sandbox before attestation. The SDK container image and `uv` are pinned.
- **Pool Mining Guide (`docs/pool-mining.md`, `README.md`, #39):**
  - Added a vendor-neutral CLI and GUI pool mining guide covering `scruple-pool-v1` setup, pool profiles, worker names, payout addresses, troubleshooting, trust boundaries, and a pool-operator checklist.

### Fixed
- **Linux Release glibc Compatibility (`.github/workflows/release.yml`, #35):**
  - Built Linux x86_64 release binaries (`.tar.gz`, `.deb`, `.AppImage`) inside an `ubuntu:22.04` (glibc 2.35) container instead of directly on `ubuntu-latest` (Ubuntu 26.04 / glibc 2.43), eliminating the `GLIBC_2.43` (`atan2f@GLIBC_2.43`) incompatibility on Debian 12/13, Ubuntu 22.04/24.04, and other stable distributions.
  - Added an automated `readelf` glibc `<= 2.35` ceiling gate and a Debian 12 (`debian:bookworm`) `ldd` + `--version` smoke test to `release.yml`.
- **Pool TLS Handshake & GUI Table Layout (`src/pool.rs`, `gui/src/ledger_ui.rs`, #34):**
  - Retried TLS handshakes cleanly across 250ms cancellable read slices so slow TLS connections do not abort prematurely, and fixed multi-flex column track freezes in ledger tables.

### Security
- **P2P, Chain & Storage Hardening (`src/p2p.rs`, `src/chain.rs`, `src/storage.rs`, #41, #42):**
  - Hardened inbound `MSG_HELLO` against address spoofing and gossip poisoning by validating `inferred_feeler_addr` via feeler probes before gossip promotion, matching peers on canonical `remote_addr`, and prioritizing eviction of unproven (`!tried`) peers with per-`/16` IPv4 and per-`/32` IPv6 bucket caps (`SEC-02`, `SEC-20`).
  - Separated untrusted `claimed_height` from PoW-verified `verified_height` during IBD with in-flight block timeout rotation and stall scoring (`SEC-03`), deferred low-work side-branch rollbacks/persistence with unsolicited `MSG_BLOCK` rate limiting and stale side-branch GC (`SEC-04`), and unified IPv6 `/64` inbound caps and ban bucketing (`SEC-07`).
  - Added zero-decode `get_block_raw` serving with per-session `MSG_GET_BLOCK` rolling byte budgets and duplicate-hash throttling (`SEC-10`), excluded Dandelion++ stem transactions from mempool rebroadcast batches with randomized 10–30s embargo timers (`SEC-17`, `SEC-33`), prevented off-IP reflected ping nonces from disconnecting outbound peers (`SEC-19`), filtered non-globally-routable DNS seed IPs on Mainnet/Testnet (`SEC-21`), made DB initialization, seen-address sync, and reorg rollback fail-closed on missing/corrupt metadata or active block bodies (`SEC-16`, `SEC-29`), and caught signature-verification panics without poisoning chain mutexes (`SEC-30`).
- **RPC Server, Miner Template Validation & Client Bounds (`src/rpc.rs`, #41, #42):**
  - Fixed pre-auth UTF-8 slicing in `verify_auth`, added RAII connection-slot tracking (`RpcConnTracker` / `ConnSlotGuard`) with `MAX_CONCURRENT_RPC_CONNS_PER_IP = 16`, and bounded RPC client responses at `16 MiB` (`SEC-06`, `SEC-08`).
  - Added `verify_block_template` before RandomX hashing in continuous mining (verifying height, `prev_hash`, coinbase structure/reward/payout address, and `merkle_root`), strict 32-byte hash hex validation, and RAII `WatcherCancelGuard` cleanup (`SEC-09`, `SEC-12`).
- **Wallet, Multisig CLI/GUI, Pool Client & BYOE Hardening (`src/wallet.rs`, `src/main.rs`, `src/pool.rs`, `gui/src/{byoe,dialogs,fees,main,miner,multisig,pairing,views,wallet_store,webcam_qr}.rs`, #41, #42):**
  - Added `scruple multisig show` and mandatory full transaction inspection + explicit `yes` confirmation (or `--yes`) before `multisig sign` and `multisig finalize --broadcast`, plus `PartialTx` file/signature bounds, extraneous signature pruning, and cached GUI verification summaries (`SEC-05`, `SEC-08`).
  - Blocked silent creation of unencrypted wallets in `scruple mine` and added an explicit blank-passphrase acknowledgment and **Unencrypted** badge in the GUI (`SEC-11`), preserved CLI `send`/`bump-fee` locks on ambiguous RPC transport errors (`SEC-13`), wired height-aware wallet reconciliation and fallible monotonic HD rescans across CLI, RPC, and GUI (`SEC-14`, `SEC-16`), and validated SQIsign Level 1 `SigningKey` bytes and HD derivation consistency on wallet load (`SEC-15`).
  - Hardened fee estimation and send confirmation (quiet-mempool fee anchoring, 100× cap, high-fee warning banner, full 4-character-grouped recipient address without implicit explorer links), added `--entropy-stdin` and Shannon/bigram BYOE entropy estimation, redacted `fmt::Debug` on `Wallet`/`KeyRecord`, warned on inline `--passphrase`/`--mnemonic` CLI args, bounded LAN pairing timeouts/thread joins, guarded webcam QR stride/odd widths, and hardened pool client logging sanitization, O(N) incremental chunked HTTP decoding, plaintext `ws://`/`http://` detection, and `job_id` caps (`SEC-18`, `SEC-22`–`SEC-25`, `SEC-27`, `SEC-28`, `SEC-31`, `SEC-32`, `SEC-34`).
- **CI & Release Supply-Chain Hardening (`.github/workflows/{ci,flatpak,release}.yml`, `rust-toolchain.toml`, #42):**
  - Pinned all third-party GitHub Actions to 40-character commit SHAs, pinned `ubuntu:22.04` and `debian:bookworm` Docker images by `@sha256:` digest, verified pinned `appimagetool` `1.9.1` and `rustup-init` `1.29.3` binaries via `sha256sum -c`, and pinned Rust `1.100.1` in `rust-toolchain.toml` (`SEC-26`).

## [0.0.6] - 2026-12-09

Pool mining (`scruple-pool-v1`), seamless multi-rig LAN solo mining (randomized template starting nonces, persistent RPC tokens, and automatic `.cookie` reload), P2P pre-HELLO backoff hardening, and zero-fork SQIsign mempool/P2P security hardening (no consensus changes).

### Added
- **Open Pool Mining (`scruple-pool-v1`) in CLI & GUI (`src/pool.rs`, `src/pow.rs`, `src/main.rs`, `gui/src/{miner.rs,main.rs,views.rs}`, `docs/pool-protocol.md`, #15):**
  - Added a vendor-neutral `scruple-pool-v1` JSON-over-WebSocket client (`ws://` / `wss://` via `tungstenite` + `rustls`/`ring` + `rustls-native-certs`) with documented normative wire specification (`docs/pool-protocol.md`), strict URL & `Welcome` protocol/network verification, pre-`Welcome` frame filtering, normative `share_difficulty` enforcement, `SetDifficulty` live VarDiff updates, bounded priority share queuing, strict connect/read/write timeouts, 256 KiB frame cap, and jittered reconnect backoff.
  - Added disjoint 40-bit worker nonce-range helpers (`mine_pool_range` / `mine_pool_range_dynamic`, `effective_share_target`, `PoolShareHit`) reusing persistent RandomX caches/datasets across jobs.
  - Added `--pool <ws://|wss://>`, `--worker <name>`, and `--address` alias to `scruple mine`, plus a **Solo Node | Pool Mining** toggle on the `scruple-gui` Overview Miner card with persistent user-configured pool profiles (`<data-dir>/pools.json`, zero hardcoded pool URLs), live status/shares/difficulty pills, and plaintext remote `ws://` warnings.
- **Multi-Rig LAN Solo Mining: Randomized Starting Nonces, Persistent RPC Tokens & Auto-Cookie Reload (`src/pow.rs`, `src/rpc.rs`, `src/main.rs`, `gui/src/{main.rs,miner.rs}`, `README.md`, #32):**
  - Randomized the 64-bit starting nonce per block template (`pow::random_start_nonce()`) in `get_block_template` RPC, `scruple mine`, and `scruple-gui` so multiple LAN rigs mining against one node (even to the same payout address) never duplicate PoW work.
  - Added `--rpc-token <TOKEN_OR_FILE>` and `$SCRUPLE_RPC_TOKEN` support to `scruple node`, `scruple-gui`, and RPC client commands (`mine`, `info`, `balance`, `send`, `bump-fee`, `wallet rescan`, `multisig propose/finalize`) with strict 32–512 ASCII validation, mode-`0600` `.cookie` mirroring, permissive token-file warnings, and step-by-step LAN setup docs in `README.md`.
  - Added automatic `.cookie` reload on HTTP 401 `unauthorized` responses in continuous mining (`get_block_template`, tip-watcher `info`, and `submit_block`) so remote/local miners survive node restarts seamlessly.

### Fixed
- **P2P Pre-HELLO Disconnect Backoff & Redial-Storm Prevention (`src/p2p.rs`, #28):**
  - Deferred `record_dial_success()` until a valid `MSG_HELLO` is received instead of on bare TCP connect, and applied exponential backoff (`30s..480s`) via `record_handshake_rejection()` when outbound sessions close or time out before `MSG_HELLO` (e.g., remote `MAX_INBOUND` / `MAX_INBOUND_PER_IP` rejection), preventing 5-second redial storms without evicting the peer from `known_addrs`.
  - Added a `SEED_MODE_PEER_TTL` (`45s`) reconnect cooldown when a connected outbound DNS seed disconnects cleanly (e.g., `--seed-mode` rotation).

### Security
- **Zero-Fork SQIsign P2P/Mempool Hardening & HD Keygen Pinning (`src/chain.rs`, `src/crypto.rs`, `src/p2p.rs`, `src/wallet.rs`, `Cargo.toml`, `docs/THREAT_MODEL.md`, #27):**
  - Moved P2P SQIsign signature verification and multisig curve checks off `ctx.chain.lock()` via read-only preflight + off-lock verify + preverified commit paths for `MSG_TX_STEM`, `MSG_TX_FLUFF`, `MSG_TX_BUMP`, and `MSG_DSPROOF`.
  - Added per-entry `verified_alt_wtxids` caching (`MAX_ALT_AUTH_RECHECKS_PER_TX = 2`) to prevent non-SUF-CMA malleated-auth CPU DoS, closed zero-ban-score forged-signature conflict paths in mempool/RBF double-spend checks, and added O(1) `check_signature_hints_fast` pre-checks ahead of mempool/RBF/DSProof verification (leaving consensus block validation untouched).
  - Pinned exact `sqisign-rs = "=0.6.1"` and `sqisign-verify = "=0.6.1"` versions with golden HD derivation test vectors to protect BIP-39 recovery stability, preserved `Zeroizing<Vec<u8>>` secret-key returns, and added bounded `sign_message` retry (`MAX_SIGN_ATTEMPTS = 4`).
- **CI & Supply-Chain Hardening (`.github/dependabot.yml`, `.github/workflows/{ci,release}.yml`, #30, #31):**
  - Tightened Dependabot update policy, scheduled weekly `cargo-deny` audits, and updated GitHub Actions dependencies (`checkout` v7, `attest-build-provenance` v4, `upload-artifact` v7, `download-artifact` v8).

## [0.0.5] - 2026-12-07

Major Shared Vault (M-of-N SQIsign multisig) release featuring privacy-first rotating HD vault addresses, vault activity history, disaster-resilient dual recovery, zero-firewall Wi-Fi pairing with Scruple Android, and built-in webcam QR scanning (no consensus changes).

### Added
- **Privacy-First Rotating HD Multisig Vaults (`src/crypto.rs`, `src/wallet.rs`, #25):**
  - Pre-derived 500-address deterministic HD SQIsign keypool (`250` even receive + `250` odd change addresses) using `BLAKE3("scruple-ms-hd-v1" || master_seed || account || index)` while remaining 100% backwards-compatible with existing single-address vaults at `(0, 0)`.
  - Pre-derives a 2,500-key Paper Backup public reserve strictly in volatile RAM before zeroizing the 24 words so future pool extensions only need PC + Phone.
  - Auto-rotates receive addresses to the lowest unused even index, routes spend change to the lowest unused odd index, supports multi-address `PartialTx::propose_multi_with_fee_rate`, and derives signing keys `sk_k` on-the-fly from the HD master seed (never persisting 500 secret keys to disk).
- **Guided Multisig Pairing (`xslms1:`), Zero-Firewall Wi-Fi Handoff & Webcam QR Scanner (`src/multisig_qr.rs`, `gui/src/pairing.rs`, `gui/src/webcam_qr.rs`, #25):**
  - Binary BLAKE3-authenticated `xslms1:` wire protocol (`i`, `r`, `v`, `k`, `p`) with SQIsign v1/v2 Proof-of-Possession, 8-digit Security Codes, and chunked animated QR framing (`xslms1:c:`) for air-gapped fallback.
  - Reverse-LAN instant Wi-Fi handoff (`xslms1:l:`) allowing Desktop to make outbound LAN TCP connections to Scruple Android (transferring Step-2 keypools and pushing Step-4 Final Vaults automatically in ~25ms with zero desktop firewall configuration).
  - Pure-Rust Linux V4L2 MMAP webcam QR scanner (`rqrr` + `image`) with multi-pass adaptive binarization, unsharp deblurring, sticky winning-pass lock, and live animated QR frame progress.
- **Disaster-Resilient Dual Vault Recovery & Streamlined Vault UI (`gui/src/multisig.rs`, `gui/src/multisig_view.rs`, `gui/src/dialogs.rs`, #25):**
  - Exportable zero-secret `.scruple-vault.json` public vault config backup (`VaultBackupConfig`, BLAKE3 checksum) surviving loss of a device and its seed phrase, plus pure all-`N` seed phrase recovery (`recover_vault_from_mnemonics`) with gap-limit scanning and volatile-RAM emergency Paper Backup cosigning.
  - Simplified balance-first Hero Vault Card with confirmed + pending mempool balance accounting, live phone-broadcast spend detection with celebratory feedback, and full **Vault Activity** history opening `Dialog::TxDetail`.

### Security
- Updated `serde_json` to `1.0.157` (`RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`).
- Enforced per-index rotated pubkey distinctness across cosigners, byte-safe UTF-8 prefix checks, cancellable keypool derivation, child-seed zeroization, and private-LAN IPv4 binding on ephemeral pairing listeners.

## [0.0.4] - 2026-12-06

Includes everything from unpublished `0.0.3` plus critical GUI rescan, upgrade data-dir compatibility, and cross-platform release CI fixes (no consensus changes).

### Fixed
- **GUI HD Rescan Missing Coins Past Spent-Address Gaps (`gui/src/wallet_store.rs`, `gui/src/miner.rs`, `gui/src/main.rs`, `gui/src/snapshot.rs`, `gui/src/dialogs.rs`, #20):**
  - Switched `rescan_wallet_local` from `Wallet::rescan_with_query` (live UTXOs only) to `Wallet::rescan_with_seen_query` backed by `chain.seen_addresses` (`SEEN_ADDRS_TABLE`), ensuring fresh seed imports and rescans never stop prematurely after 20+ consecutive spent addresses.
  - Wired `chain.seen_addresses` into `is_addr_used_on_node`, `derive_next_receive`, change-address selection, and `UiSnapshot::used_addr_hashes`, and added a sync warning toast when rescanning before Initial Block Download completes.
- **Backward-Compatible Legacy `./data` Upgrade Fallback (`gui/src/main.rs`, #20):**
  - Automatically retains existing `./data` wallets/chain when upgrading from `v0.0.1`/`v0.0.2` if the new OS application data directory has no `wallets/` yet (while fresh installs and macOS Finder launches with `cwd = /` continue using the platform OS app data directory).
  - Fixed Windows cross-OS `XDG_DATA_HOME` path resolution/test and macOS/Intel CI release packaging checks.

## [0.0.3] - 2026-12-06 (unpublished — superseded by 0.0.4)

Backward-compatible P2P scaling, macOS desktop fixes, anti-inscription mempool policy, RandomX mining performance, and GUI UX/Visualizer release (no consensus changes).

### Added
- **Live Visualizer Tab (`scruple-gui`, #14):**
  - Added a responsive **Visualizer** tab (`visualizer` / `charts` / `richlist`) with top KPI strip, live block pulse & coinbase maturity countdowns, solo-miner Poisson odds radar, 60-block implied network hashrate & block cadence charts, on-chain Top-20 rich list, supply concentration bar, and 100-block miner dominance breakdown.
  - Gated heavy analytics outside `ctx.chain` locks with `Arc<ChainAnalytics>`, tab-activity gating, IBD deferral/throttling, `select_nth_unstable_by` Top-20 selection, and deterministic tie-breaking.
- **GUI Backup Seed Flow, Explorer Links & Polish (`scruple-gui`, #12):**
  - Added passphrase-gated **Backup Seed** flow backed by encrypted `ZeroizeOnDrop` mnemonic entropy storage (`Wallet::recovery_mnemonic()`).
  - Added clickable `explorer.scruple.money` links (`/tx/`, `/address/`, `/block/`) across views and modals, refined `℈` currency symbol styling (`scruple_text_job`), and thousands-separator formatting for grain amounts.
- **Bootstrap Seed Graduation, `--seed-mode` & New Mainnet Seed (`src/p2p.rs`, `src/params.rs`, #13):**
  - Added `--seed-mode` for dedicated seed nodes (raises default `--max-inbound` to `256` and rotates/evicts idle served peers so newcomers are never locked out), automatic DNS-seed release once `>= 4` community peers are connected, and IPv6 bogon gossip filtering.
  - Added donated mainnet seed `vm-2294.lnvps.cloud:18333` to `MAINNET_DNS_SEEDS`.
- **Non-Consensus Anti-Inscription Mempool Policy (`src/crypto.rs`, `src/chain.rs`, `src/wallet.rs`, #18):**
  - Added supersingular-curve & torsion-basis validation (`validate_public_key_curve`) for all `TxAuth::Multisig` cosigner public keys in `add_to_mempool` and `add_rbf_bump` (preventing arbitrary data stuffing in unused multisig pubkey slots) and capped standard mempool/RBF transactions and wallet builders at `MAX_STANDARD_TX_OUTPUTS = 64` outputs (`MAX_TX_IO = 1,024` unchanged for inputs).
  - Non-standard rejections never penalize or ban un-upgraded P2P peers (`"non-standard tx:"` prefix excluded from `is_malicious_tx_error`), and block validation remains completely untouched.

### Changed / Performance
- **RandomX Large Pages Fallback & Stack Header Serialization (`src/pow.rs`, `src/types.rs`, #16):**
  - Automatically attempts OS Large Pages (`FLAG_LARGE_PAGES`) for `RandomXCache` and `RandomXDataset` (safely keeping `RandomXVM::new` on standard flags on `randomx-rs 1.6.0`), drops prior epoch allocations up front on epoch rotation, and demotes cache to standard pages on tight `1,040..1,167`-page hosts so the 2 GiB dataset keeps hugepage priority.
  - Switched `BlockHeader::to_bytes()` to zero-allocation stack serialization with in-place nonce updates via `BlockHeader::NONCE_OFFSET`.

### Fixed
- **P2P Sync Lag & Explorer Height Stalling Under Load (#13):**
  - Fixed `PeerSession.best_height` tracking across `MSG_GET_HEADERS`, `MSG_HEADERS`, duplicate `MSG_BLOCK`, and buffered out-of-order blocks.
  - Replaced per-header disk fsyncs and lock-held PoW with 3-phase lock-free PoW verification (`prepare_headers_batch` / `commit_headers_batch`) and single-transaction `put_headers_batch` commits, eliminated lagging-peer `global_inflight` stalls, reduced `INFLIGHT_BLOCK_TIMEOUT` to `15s`, and switched `pending_blocks` (`256` blocks / `64 MB` cap) to height-aware eviction.
- **macOS App Bundle Launch, Signing & App Nap Throttling (#17):**
  - Ad-hoc signed `Scruple.app` inside-out in the release workflow with `codesign --verify --deep --strict` and added Finder-like `--version` smoke testing and `xattr -cr` Gatekeeper instructions.
  - Defaulted `scruple-gui --data-dir` to the platform OS data directory (`~/Library/Application Support/Scruple`, `$XDG_DATA_HOME/scruple`, `%APPDATA%\Scruple`), filtered macOS `-psn_*` args, and added a visible `eframe` **Startup Error** dialog when launched without a TTY.
  - Added macOS `NSProcessInfo` `ActivityGuard` (`gui/src/power.rs`) to prevent App Nap & idle system sleep during mining and keep embedded node P2P sync responsive in the background.
- **Wallet 64-Output RBF Safety & Bounded Multisig Curve Checks (#18):**
  - Prevented RBF extra-input funding from burning funds when bumping a 64-output transaction with no change output, and bounded multisig cosigner curve verification to avoid pathological mempool DoS.

## [0.0.2] - 2026-12-04

Backward-compatible P2P peer discovery, scalability, and backpressure bug-fix release (no consensus changes).

### Fixed
- **Discoverable-by-default P2P & Reachability Feeler:**
  - Changed default `--p2p` bind address in `scruple node` and `scruple-gui` from `127.0.0.1:<port>` to `0.0.0.0:<port>` (`18333` mainnet/devnet, `28333` testnet) so reachable nodes accept inbound connections and announce by default with zero flags (while keeping JSON-RPC strictly on `127.0.0.1`).
  - Added an SSRF-safe reachability feeler (`inferred_feeler_addr` / `probe_peer_reachability`) that verifies `remote_ip:<port>` speaks matching `p2p_magic` and `MSG_HELLO` before promoting wildcard/NAT-forwarded listeners into `advertised_addr` and `known_addrs`, preventing unreachable NAT'd clients from polluting peer tables.
  - Added wire-compatible hairpin-NAT self-dial detection via an initial 64-bit random `MSG_PING` nonce on outbound sessions so nodes without `--external-addr` automatically detect and cache their own public `SocketAddr`.
- **Peer Gossip Budget & Polling:**
  - Counted only newly inserted addresses toward `MAX_PEERS_RECV_PER_SESSION` (`128`), fixing a bug where repeated `MSG_GET_PEERS` refreshes carrying already-known peers exhausted the session budget in ~2–5 minutes and prevented learning newly joined peers.
  - Throttled periodic `MSG_GET_PEERS` refreshes to every `30s` whenever outbound slots are open or `known_addrs` is small, and prioritized shuffled active/healthy peers while excluding the requester's own address.
- **Outbound Subnet Diversity & Send-Queue Backpressure:**
  - Pre-filtered `/16` IPv4 and `/32` IPv6 subnet clashes in `select_dial_candidates()` and stopped counting local policy skips (`DialOutcome::SkippedPolicy`) as dial failures.
  - Enforced the `PEER_SEND_BACKPRESSURE_FRAMES` (`32`-frame) non-control ceiling directly in `PeerSession::try_send_checked()` so rapid sync bursts (e.g. `MSG_GET_HEADERS`) can never fill all `64` queue slots and drop control frames (`MSG_HELLO` / `MSG_PING` / `MSG_PONG`).

### Added
- **`--no-listen` Flag (`scruple node` & `scruple-gui`):** Opt-out flag for outbound-only private mode (`127.0.0.1:0`, `max_inbound = 0`, empty `MSG_HELLO` listen address).
- **Higher Inbound Capacity & `--max-inbound <N>`:** Raised default `MAX_INBOUND` from `32` to `128` and added configurable `--max-inbound` (up to `1,024`) for public seed nodes.

## [0.0.1] - 2026-12-04

Initial Mainnet launch release (Mainnet Genesis: `2026-12-04 22:00:00 UTC` / `2026-12-04 17:00:00 EST`, timestamp `1796421600`).

### Added
- **Consensus & Protocol (`SPEC.md` v1.0):**
  - Minimalist UTXO ledger with `1 XSL` (`100,000,000 grains`) fixed perpetual block subsidy, `5-minute` target block time, `1 MB` strict block cap, and zero Script VM.
  - Pure-Rust post-quantum SQIsign Round-3 Level 1 single-key (`v1`) and native M-of-N multisig (`v2`, up to 15 cosigners) authorization with domain-separated BLAKE3 hashing and Bech32m addresses.
  - RandomX CPU-first Proof-of-Work with 2,048-block epoch seed rotation (64-block lag) and 60-block LWMA per-block difficulty adjustment.
  - Dedicated `mainnet`, `testnet`, and `devnet` networks with isolated P2P magic bytes, deterministic genesis blocks, and default ports.
- **Storage & Node Infrastructure:**
  - Embedded ACID `redb` database with active UTXO index, undo-log reorg support, optional `--prune <N>`, and optional `--txindex`.
  - Framed TCP P2P networking with headers-first sync, DNS seed bootstrapping (`scruple.money`), atomic `peers.json` persistence, `/16` IPv4 & `/32` IPv6 outbound subnet diversity, misbehavior IP banning, and Dandelion++ stem/embargo/fluff relay.
  - Mempool with RBF replacement, 0-conf double-spend proofs (DSProofs), and fee-rate estimation.
  - Cookie-authenticated HTTP JSON-RPC (`0600`, regenerated per restart) including block-explorer endpoints (`info`, `get_tx`, `get_block`, `get_headers`).
- **Wallet & Desktop GUI (`scruple-gui`):**
  - 24-word BIP-39 deterministic SQIsign HD wallet (`scruple-hd-v1`), Bring-Your-Own-Entropy (BYOE) seed generation, Argon2id + ChaCha20-Poly1305 encryption at rest, OS-level lockfile (`<wallet>.lock`), gap-limit UTXO rescan, UTXO freeze/labels, explicit coin control, and offline `xsl2:` multisig cosigning.
  - Per-block rotating mining payout addresses in both `scruple mine --wallet` and `scruple-gui`.
  - Unified pure-Rust `eframe`/`egui` desktop wallet, embedded full node, multi-wallet manager, and multi-threaded RandomX solo miner.
- **Project Infrastructure & Verification:**
  - Open-source governance, security policy (`SECURITY.md`), contributor guide (`CONTRIBUTING.md`), Code of Conduct, threat model (`docs/THREAT_MODEL.md`), release process (`docs/RELEASE_PROCESS.md`), and official SVG brand assets.
  - GitHub Actions CI, supply-chain audits (`cargo-audit` / `cargo-deny`), and draft release workflow with SHA-256 checksums and build provenance attestations.
  - Comprehensive unit, integration, fuzz, and adversarial test suites covering consensus, mempool, P2P, RPC, wallet cryptography, multisig, and reorgs.

[Unreleased]: https://github.com/scruple-money/scruple/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/scruple-money/scruple/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/scruple-money/scruple/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/scruple-money/scruple/compare/v0.0.7...v0.1.0
[0.0.7]: https://github.com/scruple-money/scruple/compare/v0.0.6...v0.0.7
[0.0.6]: https://github.com/scruple-money/scruple/compare/v0.0.5...v0.0.6
[0.0.5]: https://github.com/scruple-money/scruple/compare/v0.0.4...v0.0.5
[0.0.4]: https://github.com/scruple-money/scruple/compare/v0.0.2...v0.0.4
[0.0.3]: https://github.com/scruple-money/scruple/compare/v0.0.2...v0.0.3
[0.0.2]: https://github.com/scruple-money/scruple/compare/v0.0.1...v0.0.2
[0.0.1]: https://github.com/scruple-money/scruple/releases/tag/v0.0.1

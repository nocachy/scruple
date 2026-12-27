<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/scruple-logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./assets/scruple-logo.svg" />
    <img alt="Scruple (XSL / ℈)" src="./assets/scruple-logo.svg" width="320" />
  </picture>
</p>

<p align="center">
  <strong>A minimalist, post-quantum, CPU-mineable UTXO cryptocurrency node and desktop wallet written in pure Rust.</strong>
</p>

<p align="center">
  <a href="https://github.com/scruple-money/scruple/actions/workflows/ci.yml"><img src="https://github.com/scruple-money/scruple/actions/workflows/ci.yml/badge.svg?branch=master" alt="CI Status" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT" /></a>
  <a href="./SPEC.md"><img src="https://img.shields.io/badge/spec-v1.0%20mainnet-78A47B.svg" alt="Protocol Spec v1.0" /></a>
  <a href="./SECURITY.md"><img src="https://img.shields.io/badge/security-policy-informational.svg" alt="Security Policy" /></a>
</p>

<p align="center">
  <a href="https://scruple.money">Website</a> ·
  <a href="https://scruple.money/whitepaper/">Whitepaper</a> ·
  <a href="./SPEC.md">Protocol Specification</a> ·
  <a href="./docs/THREAT_MODEL.md">Threat Model</a> ·
  <a href="./SECURITY.md">Security</a> ·
  <a href="./CONTRIBUTING.md">Contributing</a>
</p>

---

- **Name:** Scruple · **Ticker:** `XSL` · **Symbol:** `℈` (U+2108)
- **Base Unit:** `grains` (`1 ℈` = `1 XSL` = `100,000,000 grains`)
- **Addresses:** `xsl1:<64-hex>` (v1 single-key SQIsign) and `xsl2:<64-hex>` (v2 native M-of-N SQIsign multisig, up to 15 keys, zero Script VM)
- **Protocol Specification:** See [SPEC.md](./SPEC.md) for the frozen consensus rules, wire format, LWMA math, RandomX epoch rotation, and deterministic genesis derivation.

---

## Architecture & Core Design

- **PoW:** RandomX (CPU-first, automatic 2,048-block epoch seed rotation with 64-block lag; Light ~256 MB mode for validating nodes and multi-threaded Full-Memory ~2 GB mode for solo CPU miners)
- **Post-Quantum Signatures:** Pure-Rust SQIsign Round-3 Level 1 (`260 B` tagged single-sig: `1 B tag + 83 B pk + 176 B sig`; native `xsl2:` M-of-N multisig up to `15` cosigners, e.g. `607 B` for 2-of-3, with zero Script VM)
- **Hashing:** Domain-separated BLAKE3 across addresses, non-malleable `txid`s, `wtxid`s, dual Merkle roots, reorg-safe sighashes, and headers
- **Emission:** `1 ℈` (`1 XSL`) per block forever (no halvings, no premine, ~`105,120 XSL/year`)
- **Blocks & Difficulty:** `5-minute` target, strict `1 MB` hard cap (1:1 serialized bytes, no witness discount, no Script VM, no `OP_RETURN`), per-block 60-block LWMA
- **Storage:** Pure-Rust ACID embedded `redb` database with active UTXO index, undo-log reorgs, instant restarts, optional block pruning (`--prune <N>`), and optional persistent transaction index (`--txindex`, mutually exclusive with `--prune`)
- **Wallet:** 24-word BIP-39 deterministic SQIsign HD wallet (`scruple-hd-v1` + `ChaCha20Rng`, separate even receive `0, 2, 4, ...` and odd change `1, 3, 5, ...` indices with auto-skip of already-used addresses), Bring-Your-Own-Entropy (BYOE) seed generation (`--entropy-dice`, `--entropy-coins`, `--entropy-hex`, `--entropy-text`, mixed with OS RNG by default), exclusive OS lockfile (`<wallet>.lock`, mode `0600`) preventing concurrent CLI/GUI writes, gap-limit UTXO rescan, optional Argon2id + ChaCha20-Poly1305 encryption at rest (`0600` atomic writes), UTXO freeze/labels, explicit coin control (`--coin`), live mempool fee-rate presets (`Min` / `Normal` / `Priority`, default `1 grain/B`) & `--send-max` sweeps, pending outgoing spend locking, **per-block rotating mining payout addresses** (every mined block auto-labels its coin and rotates to the next unused even receive address in both `scruple-gui` and `scruple mine --wallet`), native `xsl2:` multisig cosigning, QR codes, and two-step GUI Send confirmation with live byte/fee preview and chain-synced transaction history
- **Network & RPC:** Persistent framed TCP P2P with per-network magic (`XSL1` mainnet / `XSLT` testnet / `XSLD` devnet), headers-first sync, DNS seed bootstrapping (`scruple.money`), atomic `peers.json` persistence, `--external-addr` NAT/VPS advertisement, `/16` IPv4 & `/32` IPv6 outbound subnet diversity (with explicit `--peer` LAN full-mesh support), misbehavior IP ban list, Dandelion++ stem/embargo/fluff relay, and `.cookie`-authenticated HTTP JSON-RPC (`0600`)

---

## Building from Source

```bash
cargo build --release --workspace
```

This builds two binaries:
- `./target/release/scruple` — headless full node, rotating-address solo miner controller, wallet CLI, and genesis inspector (zero GUI dependencies)
- `./target/release/scruple-gui` — unified Sparrow-grade pure-Rust `eframe`/`egui` desktop wallet, embedded full node, multi-wallet manager (`--wallets` / `--open` / `--wallet`), BYOE seed wizard, coin control, QR receive, `xsl2:` multisig cosigner, and multi-threaded RandomX solo miner with per-block rotating payout addresses

### Flatpak

Each release also ships a `Scruple-<tag>-x86_64.flatpak` bundle with both binaries in a sandbox. Install it with `flatpak install --user Scruple-<tag>-x86_64.flatpak`. To build it yourself, and for where the sandboxed app keeps its data, see [`packaging/flatpak/README.md`](./packaging/flatpak/README.md).

---

## Mainnet Launch & Solo Mining

Both `scruple node` and `scruple-gui` default to `--network mainnet` with discoverable P2P listening (`--p2p 0.0.0.0:18333`, opt out with `--no-listen`) and localhost-safe JSON-RPC (`--rpc 127.0.0.1:18332`; use `--network testnet` or `--network devnet` for testing). Each network uses a deterministic built-in genesis block and RandomX Epoch-0 seed (`Heights 1..=2111`), which you can inspect at any time:

```bash
./target/release/scruple genesis --network mainnet
```

### Launch a Mainnet Node & Solo Miner

```bash
# 1. Create a 24-word HD SQIsign wallet (prompts without echo for a passphrase)
./target/release/scruple wallet new \
  --wallet ./mainnet-wallet.json \
  --encrypt
# -> Write down the printed 24-word recovery phrase offline!

# 2. Start your mainnet node
#    (listens on 0.0.0.0:18333 and auto-discovers/announces by default;
#    pass --no-listen for outbound-only private mode, or --max-inbound <N> on public seeds)
./target/release/scruple node \
  --network mainnet \
  --data-dir ./mainnet-data \
  --prune 2000

# 3. Inspect chain status (automatically reads ./mainnet-data/.cookie, which is
#    regenerated with a fresh random token on every node restart)
./target/release/scruple info --data-dir ./mainnet-data --rpc 127.0.0.1:18332

# 4. Continuous headless solo miner (uses get_block_template + submit_block RPC, 2s tip watcher,
#    per-block rotating unused receive address when using --wallet, and Ctrl-C clean shutdown)
./target/release/scruple mine \
  --continuous \
  --data-dir ./mainnet-data \
  --rpc 127.0.0.1:18332 \
  --wallet ./mainnet-wallet.json \
  --threads 8 \
  --full-mem
```

Add `--idle` to mine only with spare CPU. `--threads` (default: all logical CPUs) is the maximum; the number of active threads scales down smoothly (exponential moving averages) to zero as the worst enabled signal rises, and comes back as it falls. Signals: other-process CPU load (`--idle-max-load`, zero threads at 100%, all platforms, our own usage excluded), CPU pressure stall (`--idle-max-psi`, zero at 50%, Linux cgroups PSI, other cgroups only), and thermal state (Linux: package temperature on a log scale of headroom to TjMax plus kernel throttle time, `--idle-max-temp` sets TjMax; macOS: the system thermal pressure level; Windows: clock limit versus max). Switch a signal off with `--no-idle-load`, `--no-idle-psi` or `--no-idle-thermal`, for example to let the CPU manage its own heat. A signal a platform cannot read shows as `n/a` and is ignored.

Or launch the unified Sparrow-grade desktop wallet & embedded full node (`scruple-gui`):

```bash
# Open a specific wallet file directly OR omit --wallet to manage multiple wallets in <data-dir>/wallets (--wallets / --open)
./target/release/scruple-gui \
  --network mainnet \
  --data-dir ./mainnet-data \
  --wallet ./mainnet-wallet.json \
  --seed <SEED-HOST:18333>
```

`scruple-gui` embeds the full validating node in-process (`P2P`, cookie-auth `JSON-RPC`, `redb`, optional `--prune` / `--txindex` / `--rpc-cookie`) and provides eight Sparrow-grade tabs: **Overview & Miner** (live RandomX solo miner with per-block rotating payout address, plus `scruple-pool-v1` pool mining), **Activity** (chain-synced tx history + full Tx Detail modal), **Addresses** (even receive / odd change separation + inline labels), **Coins** (UTXO freeze/unfreeze, labels, multi-select Coin Control, owning-address labels), **Send** (live mempool fee presets, `Send Max`, exact `TxBuildPreview`, two-step confirmation), **Receive** (fresh unused even address + QR code, Bech32m or legacy display selector), **Multisig / Cosign** (`xsl2:` vault derivation & `PartialTx` sign/merge/finalize/broadcast), and **Node & Peers** (genesis info, recent blocks, mempool, active peers, ban list).

For CLI and GUI pool setup, worker naming, payout addresses, and troubleshooting, see the [Pool Mining guide](./docs/pool-mining.md).

When `--data-dir` is omitted, `scruple-gui` stores its chainstate, `.cookie`, and default `wallets/` directory in the OS application data directory (`~/Library/Application Support/Scruple` on macOS, `$XDG_DATA_HOME/scruple` or `~/.local/share/scruple` on Linux, `%APPDATA%\Scruple` on Windows; non-mainnet networks append `/testnet` or `/devnet`).

> **macOS Prebuilt `.dmg` Note:** Prebuilt macOS releases are ad-hoc signed without an Apple Developer ID certificate, so Gatekeeper quarantines downloads from the browser. After dragging `Scruple.app` into `/Applications`, strip the quarantine attribute once before opening:
> ```bash
> xattr -cr /Applications/Scruple.app
> ```

---

## Public Testnet, VPS Seed & Home-LAN Cluster

Scruple ships with a dedicated public **Testnet** (`--network testnet`) isolated from Mainnet and Devnet by its own 4-byte P2P magic (`XSLT`), genesis seed (`scruple-testnet-genesis-v1`), default ports (`P2P 28333`, `RPC 28332`), `coinbase_maturity = 6`, and fast-start LWMA difficulty (`initial_target_bits = 0x1f0fffff`, ~4k RandomX hashes).

### 1. DNS Seed Records (`scruple.money`)

Nodes resolve built-in DNS seeds via multi-record `A`/`AAAA` lookups on startup (and periodically whenever isolated with `0` connected peers). To operate public seeds under `scruple.money`, publish standard DNS `A`/`AAAA` records pointing to your VPS seed IPs:

- **Testnet:** `seed1.testnet.scruple.money`, `seed2.testnet.scruple.money`, `seed3.testnet.scruple.money`, `seed-testnet.shaving.kiwi` (port `28333`)
- **Mainnet:** `seed1.scruple.money`, `seed2.scruple.money`, `seed3.scruple.money`, `vm-2294.lnvps.cloud` (port `18333`)

Each hostname may publish multiple `A`/`AAAA` records; Scruple expands all returned addresses while strictly enforcing `/16` IPv4 and `/32` IPv6 outbound diversity across untrusted DNS and gossiped peers.

### 2. Deploy a Public VPS Testnet Seed / Archive Node

Bind P2P to `0.0.0.0:28333`, keep JSON-RPC on localhost (`127.0.0.1:28332` by default for `--network testnet`), and advertise your public **numeric** IP via `--external-addr <PUBLIC_IP>:28333` (for example `203.0.113.10:28333` or `[2001:db8::1]:28333` — **do not** pass a DNS hostname here, because peer gossip rejects non-numeric hostnames to prevent SSRF/DNS amplification; using a numeric IP ensures peers validate and gossip your node in `MSG_HELLO` / `MSG_PEERS` and the VPS never self-dials):

```bash
# Open TCP 28333 in your VPS firewall (keep 28332 closed / localhost-only!)
./target/release/scruple node \
  --network testnet \
  --data-dir ./testnet-vps-data \
  --p2p 0.0.0.0:28333 \
  --external-addr <PUBLIC_IP>:28333 \
  --txindex
```

Healthy known and connected peers are automatically persisted atomically to `<data-dir>/peers.json` (mode `0600`, up to `256` entries) every 60s and on `SIGINT`/`SIGTERM` shutdown, and reloaded on restart.

### 3. Home-LAN Cluster & Continuous Headless Solo Miner

When running multiple machines on the same home LAN (same `/16`, e.g. `192.168.1.0/24`), explicit `--peer` targets (and RPC `add_peer` targets) bypass the `/16` outbound subnet diversity check so LAN rigs can full-mesh freely while gossiped/DNS peers remain strictly diversity-enforced:

```bash
# LAN Node 1 (connects to public testnet DNS seeds AND peers with LAN Node 2; pass --no-dns-seeds for offline LANs)
./target/release/scruple node \
  --network testnet \
  --data-dir ./testnet-lan-1 \
  --p2p 0.0.0.0:28333 \
  --external-addr 192.168.1.10:28333 \
  --peer 192.168.1.11:28333

# Continuous headless CPU solo miner against local testnet RPC (28332):
# Polls `info` every 2s to cancel stale templates immediately, draws a random 64-bit starting
# nonce per template, automatically reloads `.cookie` if the node restarts, and exits cleanly on Ctrl-C.
./target/release/scruple mine \
  --continuous \
  --data-dir ./testnet-lan-1 \
  --rpc 127.0.0.1:28332 \
  --wallet ./testnet-wallet.json \
  --threads 8 \
  --full-mem
```

#### One Full Node + Multiple Miner-Only LAN PCs

You do **not** need a full node on every mining PC. Run one validating node (or `scruple-gui`) on your LAN bound to its private LAN IP with a persistent `--rpc-token` file (or `$SCRUPLE_RPC_TOKEN`, >= 32 non-whitespace ASCII chars), and point all other PCs at it with `scruple mine --continuous`:

```bash
# 1. Generate a shared 32-byte LAN RPC token once (mode 0600) and copy it to your miner PCs
(umask 077 && openssl rand -hex 32 > ./lan-rpc.token)

# 2. On the single LAN full-node PC (firewall port 18332 from the public internet!)
./target/release/scruple node \
  --data-dir ./mainnet-data \
  --rpc 192.168.1.10:18332 \
  --rpc-token ./lan-rpc.token

# 3. On each miner-only PC (no local node or chain data required; every template uses a fresh
#    random 64-bit starting nonce so multiple rigs can safely share the same payout address,
#    and miners reconnect automatically if the node restarts):
./target/release/scruple mine \
  --continuous \
  --rpc 192.168.1.10:18332 \
  --cookie ./lan-rpc.token \
  --to <YOUR_XSL1_PAYOUT_ADDRESS> \
  --threads 8 \
  --full-mem
```
*(You can also set `SCRUPLE_RPC_TOKEN` in the environment on both the node and remote miners instead of passing `--rpc-token` / `--cookie`.)*

---

## Wallet Recovery, Locking & Safe Sending

A single 24-word BIP-39 phrase deterministically recovers every receiving (`0, 2, 4, ...`) and internal change (`1, 3, 5, ...`) SQIsign address. While `scruple-gui` or mutating/signing CLI commands (`wallet new`, `wallet recover`, `wallet rescan`, `send`, `mine --wallet`, `multisig sign`) hold a wallet open, an exclusive OS-level sidecar lockfile (`<wallet>.lock`, mode `0600`, automatically released on exit or crash) prevents concurrent processes from clobbering the wallet or reusing HD indices. In `scruple-gui`, sending requires entering an explicit amount and completing a two-step **Review & Send → Confirm & Broadcast** confirmation, and the Transaction History table stays synced directly with the blockchain (`Mined`, `Received`, `Sent`, `Self`, and `Pending` mempool transactions).

```bash
# Recover wallet from 24-word phrase (prompts on stdin for mnemonic & passphrase without shell history)
./target/release/scruple wallet recover \
  --wallet ./recovered.json \
  --encrypt

# Or generate a new wallet using Bring-Your-Own-Entropy (dice rolls, coin flips, 64-hex, or text;
# mixes 32 B OS RNG by default, or pass --no-mix-os-rng with >= 99 dice rolls / >= 256 coin flips)
./target/release/scruple wallet new \
  --wallet ./byoe.json \
  --entropy-dice "415263..." \
  --encrypt

# Rescan active UTXO set on a synced node (automatically expands past gap limit)
./target/release/scruple wallet rescan \
  --data-dir ./mainnet-data \
  --rpc 127.0.0.1:18332 \
  --wallet ./recovered.json

# List derived addresses and check balance (or set SCRUPLE_PASSPHRASE for non-interactive runs)
./target/release/scruple wallet list --wallet ./recovered.json
./target/release/scruple balance --data-dir ./mainnet-data --rpc 127.0.0.1:18332 --wallet ./recovered.json
```

---

## Quickstart: Local 2-Node Devnet

```bash
# 1. Start Node 1 (writes ./n1/.cookie automatically)
./target/release/scruple node --network devnet --data-dir ./n1 --p2p 127.0.0.1:18333 --rpc 127.0.0.1:18332

# 2. Start Node 2 connected to Node 1 (headers-first P2P sync)
./target/release/scruple node --network devnet --data-dir ./n2 --p2p 127.0.0.1:18334 --rpc 127.0.0.1:18335 --seed 127.0.0.1:18333

# 3. Create Alice and Bob HD wallets
./target/release/scruple wallet new --wallet alice.json
./target/release/scruple wallet new --wallet bob.json

# 4. Mine 3 RandomX blocks to Alice on Node 1
./target/release/scruple mine --data-dir ./n1 --rpc 127.0.0.1:18332 --wallet alice.json --threads 2 --blocks 3

# 5. Verify Node 2 synced all 3 blocks via headers-first sync
./target/release/scruple info --data-dir ./n2 --rpc 127.0.0.1:18335

# 6. Send 0.4 XSL from Alice to Bob at 1 grain/byte (SQIsign Round-3 + Dandelion++ stem relay;
#    supports --fee-rate <gr/B>, --send-max, repeatable --coin <h:t:o>, and optional --fee <XSL> override)
./target/release/scruple send --data-dir ./n1 --rpc 127.0.0.1:18332 --wallet alice.json --to <BOB_XSL1_ADDR> --amount 0.4 --fee-rate 1

# 7. Mine 1 confirmation block and check Bob's balance on Node 2
./target/release/scruple mine --data-dir ./n1 --rpc 127.0.0.1:18332 --wallet alice.json --blocks 1
./target/release/scruple balance --data-dir ./n2 --rpc 127.0.0.1:18335 --wallet bob.json
```

---

## Native 2-of-3 Multisig (`xsl2:`) Offline Cosigning

Scruple supports native `xsl2:` M-of-N SQIsign multisig (up to 15 cosigners, canonical non-malleable wire format, zero Script VM). You can send funds to an `xsl2:` address from any wallet or mine directly to an `xsl2:` vault (`scruple mine --to xsl2:...`), then spend via air-gapped JSON cosigning:

```bash
# 1. Three cosigners create HD wallets and share their 83-byte SQIsign public keys
./target/release/scruple wallet new --wallet alice.json
./target/release/scruple wallet new --wallet bob.json
./target/release/scruple wallet new --wallet carol.json

PK_A=$(./target/release/scruple wallet pubkey --wallet alice.json --index 0)
PK_B=$(./target/release/scruple wallet pubkey --wallet bob.json --index 0)
PK_C=$(./target/release/scruple wallet pubkey --wallet carol.json --index 0)

# 2. Derive the deterministic canonical 2-of-3 vault address (xsl2:...)
VAULT=$(./target/release/scruple multisig address \
  --threshold 2 --pubkey "$PK_A" --pubkey "$PK_B" --pubkey "$PK_C")
echo "2-of-3 Vault: $VAULT"

# 3. Fund the vault via `scruple send --to "$VAULT"` OR mine directly into it:
./target/release/scruple mine --data-dir ./n1 --rpc 127.0.0.1:18332 --to "$VAULT" --blocks 3

# 4. Propose an unsigned spend from the vault (writes partial.json; change returns to $VAULT)
#    Tracks pending vault outpoints in <data-dir>/pending-multisig.json (auto-cleared once confirmed);
#    pass --exclude <height:tx:out> to skip specific UTXOs or --ignore-pending if an older draft was abandoned.
./target/release/scruple multisig propose \
  --data-dir ./n1 --rpc 127.0.0.1:18332 \
  --threshold 2 --pubkey "$PK_A" --pubkey "$PK_B" --pubkey "$PK_C" \
  --to <RECIPIENT_XSL1_OR_XSL2> --amount 0.4 --fee 0.001 \
  --out partial.json

# 5. Any 2 of the 3 cosigners sign offline (no node connection required)
./target/release/scruple multisig sign --in partial.json --wallet alice.json --out partial.json
./target/release/scruple multisig sign --in partial.json --wallet carol.json --out partial.json

# 6. Verify threshold signatures, assemble the canonical tx, and broadcast
./target/release/scruple multisig finalize \
  --in partial.json --broadcast --data-dir ./n1 --rpc 127.0.0.1:18332
```

---

## Block Explorer RPC & `--txindex`

To serve a block explorer or inspect historical transactions by `txid`, start your archive node with `--txindex` (supported on both `scruple node` and `scruple-gui`; mutually exclusive with `--prune`, and automatically backfills from stored unpruned blocks on startup):

```bash
./target/release/scruple node \
  --network devnet \
  --data-dir ./explorer-data \
  --rpc 127.0.0.1:18332 \
  --txindex
```

Available block-explorer JSON-RPC methods (authenticated via `X-Scruple-Cookie` or HTTP Basic `__cookie__:<hex>`; note that `<data-dir>/.cookie` and any `--rpc-cookie` mirror are **regenerated with a fresh random token on every node restart**, so explorers, scripts, and miners should re-read `.cookie` from disk rather than caching a token across restarts):

- **`info`** — includes `"txindex": true|false` alongside chain height, tip hash, UTXO count, mempool stats, and peer info.
- **`get_tx`** — params `{"txid": "<64-hex>"}`. Resolves mempool transactions (even when `--txindex` is disabled) and confirmed transactions (requires `--txindex`), returning status (`"mempool"` / `"confirmed"`), confirmations, block height/hash/timestamp, `tx_index`, `bytes`, `fee`, `fee_per_byte`, decoded `inputs` (with resolved `address` and `amount`), decoded `outputs`, and `raw_hex`.
- **`get_block`** — params `{"height": <u64>}` or `{"hash": "<64-hex>"}`, plus optional `"verbose": true` (default `false`). When `verbose` is `true`, appends `"txs"` containing full decoded transactions (`txid`, `wtxid`, `tx_index`, `is_coinbase`, `bytes`, `fee`, `fee_per_byte`, `inputs`, `outputs`).
- **`get_headers`** — params `{"from_height": <u64>, "count": <u64>}` (both optional; `count` defaults to `100` and is capped at `2000`; omitting `from_height` returns the most recent `count` headers ending at tip). Returns `{ tip_height, headers: [{ height, hash, prev_hash, merkle_root, timestamp, target_bits, nonce, work, tx_count, bytes }] }`.

---

## Production Security Checklist

- [ ] **Back Up Your 24-Word Phrase Offline:** Write down your BIP-39 recovery phrase on paper/metal before receiving or mining coins; never store it in cloud notes, clipboard history, or screenshots.
- [ ] **Encrypt Wallets at Rest:** Use `--encrypt` (or `$SCRUPLE_PASSPHRASE`, or **Encrypt Wallet** in the GUI) instead of `--passphrase` on the command line so your passphrase stays out of shell history and `ps`; your SQIsign private keys and HD master seed are protected with Argon2id + ChaCha20-Poly1305 (`0600` file permissions).
- [ ] **Keep JSON-RPC Off Untrusted Networks:** Bind `--rpc 127.0.0.1:18332` by default (or a private LAN IP behind a firewall for multi-PC LAN mining; never expose plaintext HTTP RPC to the public internet) and protect `<data-dir>/.cookie` / `--rpc-token` files (`0600`). By default `.cookie` rotates on every restart (and `scruple mine --continuous` reloads file-backed cookies automatically); use `--rpc-token <0600-file>` or `$SCRUPLE_RPC_TOKEN` for persistent LAN miner auth.
- [ ] **Use Numeric `--external-addr` for Public Peer Gossip:** When advertising a public VPS node bound to `0.0.0.0`, pass a numeric IP and port (`--external-addr <PUBLIC_IP>:18333` on mainnet or `<PUBLIC_IP>:28333` on testnet) rather than a DNS hostname so peer gossip accepts and relays it.
- [ ] **Prune Carefully if Running a Mining/Wallet Node:** `--prune <N>` (minimum `288` blocks) keeps all headers and the full active UTXO set while limiting disk usage, but cannot reorg deeper than `N` blocks. Use `N >= 1000` (or archive mode) on production nodes.
- [ ] **Hardware Sizing:** Validating nodes need ~256 MB RAM (RandomX Light mode); solo miners enabling `--full-mem` need at least ~2.5 GB free RAM for the shared 2 GB RandomX dataset.
- [ ] **Run the Test Suite Before Deploying:**
  ```bash
  cargo test --release --workspace
  ```

---

## Documentation, Security & Community

- **Protocol Specification:** [`SPEC.md`](./SPEC.md) — frozen consensus constants, wire format, LWMA math, RandomX epochs, and deterministic genesis derivation.
- **Threat Model:** [`docs/THREAT_MODEL.md`](./docs/THREAT_MODEL.md) — cryptographic assumptions, security boundaries, and mitigations.
- **Pool Mining:** [`docs/pool-mining.md`](./docs/pool-mining.md) — CLI and GUI pool setup, worker names, payout addresses, troubleshooting, and security notes.
- **Security Policy:** [`SECURITY.md`](./SECURITY.md) — responsible disclosure via GitHub Private Vulnerability Reporting. **Never report security vulnerabilities in public issues.**
- **Contributing:** [`CONTRIBUTING.md`](./CONTRIBUTING.md) — development setup, consensus-change discipline, and pull request standards.
- **Release Process:** [`docs/RELEASE_PROCESS.md`](./docs/RELEASE_PROCESS.md) — SHA-256 verification, build provenance attestations, and maintainer signing.
- **Changelog:** [`CHANGELOG.md`](./CHANGELOG.md) — release history.
- **Code of Conduct:** [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md)

## License

Scruple is released under the [MIT License](./LICENSE).

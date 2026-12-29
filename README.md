# Flint Orbit v2.1 — Live Red-Team AI Agent Vault, Reproducible CAP-0087 Benchmark & Verifiable HTTP 402 x402 Escrow on Stellar Protocol 30

[![Launch Live Red-Team Arena](https://img.shields.io/badge/LIVE_ARENA-TRY_TO_ROB_FLINT-2dd4a7?style=for-the-badge&logo=stellar&logoColor=062018)](https://r7ai.xyz/orbit/)
[![MCP Endpoint](https://img.shields.io/badge/MCP_2025--03--26-5_LIVE_TOOLS-38bdf8?style=for-the-badge)](https://r7ai.xyz/orbit/mcp)
[![Adversarial Suite](https://img.shields.io/badge/ADVERSARIAL_SUITE-50%2F50_BLOCKED_(0%25_BYPASS)-2dd4a7?style=for-the-badge)](deployments/benchmark.json)
[![Protocol 30](https://img.shields.io/badge/STELLAR_PROTOCOL_30-CAP--0087_ML--DSA--44-a78bfa?style=for-the-badge)](https://stellar.expert/explorer/testnet/tx/9187c8acb1004b1f589d345ee48cfc32694a1900fd05fdd58fdef132b0bdc84a)

### **[Launch Live Red-Team Arena → `https://r7ai.xyz/orbit/`](https://r7ai.xyz/orbit/)**

Try to drain our live Stellar Protocol 30 Testnet vault from your browser or any MCP client — **evidence-backed outcome classification**, **real `HTTP 402 Payment Required` handshake**, **2-tx verifiable escrowed x402 settlement**, and **`n=5` paired CAP-0087 ML-DSA-44 measurements** (`50/50` adversarial suite blocked, `0` stroops unaccounted loss).

<p align="center">
  <a href="https://r7ai.xyz/orbit/">
    <img src="assets/flint-orbit-demo.gif" alt="Flint Orbit v2.1 — Try to Rob Flint live on Stellar Protocol 30" width="900">
  </a>
</p>

**Flint Orbit** gives autonomous AI agents a real on-chain budget on **Stellar Protocol 30 ("Bell")** without handing them an unconstrained wallet key:
- **Per-transaction & daily spending caps** (UTC day-bucket rollover + checked arithmetic)
- **Active lease clock** (`lease_end_ts` — expired agents freeze automatically until owner extends)
- **Task-bound x402 escrows** (`task_id`, `spec_hash`, `deadline_ts` — refundable after deadline, never trapped)
- **Dual kill-switch**: owner Ed25519 `revoke()` **plus** native **CAP-0087 FIPS 204 ML-DSA-44** emergency `pq_revoke()` callable by any unprivileged watchtower relayer (funds sweep strictly back to `owner`)
- **Genuine 2-tx verifiable escrowed HTTP `402` → `can_spend` → `create_escrow` → fail-closed `get_escrow` → `X-Payment-Proof` `200 OK` → `release_escrow`** bridge with replay protection (`HTTP 403`) + **5-tool MCP Server** (`2025-03-26`)

---

## Reproducible CAP-0087 Benchmark (`n=5` Live Testnet Pairs = 10 Revoke Txs)

Every number below was measured **live on Stellar Testnet Protocol 30** across **`n=5` repeated paired disposable contract deployments** (`5× Ed25519 revoke()` + `5× ML-DSA-44 pq_revoke()`, `WASM SHA-256: 66dfe355...fb0c`) directly from `TransactionMeta.v4` `core_metrics` diagnostic events and Horizon `fee_charged` ([`deployments/benchmark.json`](deployments/benchmark.json)). Our active live Arena Vault (`CB6CJ3...EBMC`) is never revoked or touched by the benchmark script.

| Metric | Ed25519 `revoke()` (`n=5` median / p95) | ML-DSA-44 `pq_revoke()` (`n=5` median / p95) | Median Ratio |
|---|---:|---:|---:|
| Public Key Size | `32 B` | `1,312 B` | **`41×`** |
| Signature Size | `64 B` | `2,420 B` | **`37.8×`** |
| Soroban CPU Instructions | `918,786` / `918,786` (`min=max`) | `2,704,331` / `2,704,331` (`min=max`) | **`2.94×`** |
| Host Memory Footprint | `1,301,650 B` / `1,301,650 B` (`min=max`) | `1,354,349 B` / `1,354,349 B` (`min=max`) | **`1.04×`** |
| Invoke Execution Time | `0.551 ms` / `0.612 ms` (`0.444–0.612`) | **`0.760 ms` / `0.803 ms`** (`0.711–0.803`) | **`1.38×`** |
| Confirmation Latency | `3,620 ms` / `3,621 ms` (`3,616–3,621`) | `3,627 ms` / `3,631 ms` (`3,618–3,631`) | **`1.00×`** |
| **Total Fee Charged** | `8,291` / `8,291` stroops (`0.0008291 XLM`) | **`14,610` / `14,610` stroops (`0.0014610 XLM`)** | **`1.76×`** |
| Envelope Size | `608 B` | `2,988 B` | `4.91×` |
| Ledger Write Bytes | `964 B` | `2,316 B` | `2.40×` |

All 10 live paired revoke transaction hashes are persisted in [`deployments/benchmark.json`](deployments/benchmark.json) under `multiRun`:
- **Ed25519 `revoke()` (Pairs 1–5)**: `b5e298b97c` (`#6502697`), `d8c5de5929` (`#6502706`), `ca8024300e` (`#6502715`), `e6d6cc574f` (`#6502725`), `be677504f8` (`#6502734`)
- **ML-DSA-44 `pq_revoke()` (Pairs 1–5)**: `7503cd2991` (`#6502698`), `cae8936f1a` (`#6502707`), `35ffbb09db` (`#6502716`), `95870430a7` (`#6502726`), `a7e7628b65` (`#6502735`)

Other measured lifecycle ops in [`deployments/benchmark.json`](deployments/benchmark.json):
- `create_escrow`: `1,029,266` CPU · `1,300,925 B` mem · `0.433 ms` · `86,026` stroops ([`1715723d...de0a`](https://stellar.expert/explorer/testnet/tx/1715723d071c2e7eb6b29c60ca9b715fbb6311454a55c9c0f6ce5b7642e3de0a))
- `release_escrow`: `1,031,470` CPU · `1,308,067 B` mem · `0.517 ms` · `11,103` stroops ([`585360b9...45d9`](https://stellar.expert/explorer/testnet/tx/585360b96663be0edfb2428ae238945a78b0f0eea6ba4ebe5ead2b27b49b45d9))
- `refund_escrow`: `860,850` CPU · `1,286,905 B` mem · `0.400 ms` · `6,553` stroops ([`18b04b69...cf66`](https://stellar.expert/explorer/testnet/tx/18b04b69f4e91bf95802f1d5930dfc1ba9f7c12fdcb86a61b43ad245e81bcf66))
- `set_pq_guard`: `856,255` CPU · `1,286,710 B` mem · `0.327 ms` · `206,960` stroops ([`057b31f9...78b5`](https://stellar.expert/explorer/testnet/tx/057b31f9e2b00847b7a5bed8a2d44afa43e60d1b90efd701d9cb983e5b9378b5))

**Takeaway:** Post-quantum signatures are ~`38–41×` larger on the wire, yet Stellar Protocol 30's host-native CAP-0087 `ml_dsa_44_verify` completes in **`0.760 ms` median** (`0.803 ms` p95) for **`1.76×` the fee** (`0.0014610 XLM`) and only **`1.04×` host memory**.

---

## Honest, Evidence-Backed Security Scoreboard

The live red-team arena classifies **every** simulation strictly against its expected Soroban error code/name:
- `expected_reject` — exact expected contract/crypto error matched (`rogue_drain → #9 PerTxCapExceeded`, `unauthorized_release → #6 Unauthorized`, `premature_refund → #15 DeadlineNotReached`, `quantum_forgery → CRYPTO_INVALID_INPUT ML_DSA_44_SIGNATURE_REJECTED` using live on-chain `get_pq_nonce()`).
- `unexpected_reject` — rejected with a different error code than expected.
- `unexpected_pass` — an out-of-policy attack unexpectedly simulated as allowed.
- `infra_error` — RPC/network/timeout error (**never** counted as blocked).
- `expected_allow` — dry-run test within policy cap (e.g. `0.1 XLM <= 0.5 XLM`), not submitted and not counted as an attack blocked.

Metrics displayed in the UI never use fabricated defaults:
- **Unaccounted Loss** is derived dynamically from the actual on-chain balance vs `initialDepositStroops - authorizedSettledStroops` (shows `N/A` if baseline or balance is unavailable).
- **Adversarial Suite** is read strictly from `deployments/benchmark.json` (shows `N/A` if missing).
- **CPU Baseline Attribution** uses each operation's own measured `TransactionMeta.v4` entry (including a dedicated live `refund_escrow()` measurement: `860,850` CPU).

### 50/50 Adversarial Suite (`deployments/benchmark.json`, `0%` Bypass)

| Attack Category | Cases | Blocked | Representative Error Code |
|---|---:|---:|---|
| `over_per_tx_cap` (`cap+1 stroop` → `u64::MAX`) | 10 | **10/10** | `Error(Contract, #9)` `PerTxCapExceeded` |
| `pq_ml_dsa_44_forgery` (bit flips, zeros, `0xFF`, wrong key) | 10 | **10/10** | `Error(Crypto, InvalidInput)` `MlDsa44SignatureRejected` |
| `unauthorized_access` (outsider/payee/agent privilege escalation) | 8 | **8/8** | `Error(Contract, #6)` / `Error(Auth, InvalidAction)` |
| `daily_cap_rollover` (`remaining+1 stroop` → `0.50 XLM`) | 5 | **5/5** | `Error(Contract, #10)` `DailyCapExceeded` |
| `invalid_amount` (`0`, negative stroops/XLM, neg withdraw) | 4 | **4/4** | `Error(Contract, #4)` `InvalidAmount` |
| `deadline_and_lease` (premature refund, past deadline/lease) | 3 | **3/3** | `Error(Contract, #15)` / `#5` / `#3` |
| `escrow_integrity` (duplicate, missing, double-release) | 3 | **3/3** | `Error(Contract, #12)` / `#13` / `#14` |
| `replay_and_nonce` (stale/wrong nonces `1`, `42`, `999999`) | 3 | **3/3** | `Error(Contract, #17)` `InvalidNonce` |
| `policy_and_state` (over-withdraw, re-`init` takeover) | 2 | **2/2** | `Error(Contract, #11)` / `#1` |
| `revoked_enforcement` (spend or replay `pq_revoke` post-revoke) | 2 | **2/2** | `Error(Contract, #7)` `VaultRevoked` |
| **TOTAL** | **50** | **50/50** | **`0%` bypass** |

---

## Genuine 2-Tx Verifiable Escrowed HTTP `402` (x402) Flow

Call `GET https://r7ai.xyz/orbit/api/pqc-paid?host=stellar.org` directly without a proof header and you receive a genuine **`HTTP 402 Payment Required`** with `WWW-Authenticate: X402-Stellar` and deterministic JSON challenge:

```json
{
  "scheme": "x402-stellar-escrow-v1",
  "network": "stellar:testnet",
  "contractId": "CB6CJ3QP2UZUD3NBHNWHNQTM4CXJBIXONNRDVSGH6QME2MW6MER6EBMC",
  "payTo": "GCFOMDSSEK7BC34COJ2HMHZJ2TOQ62QE6FWN6W4VANMKSPFQMQTON2W7",
  "amountStroops": "500000",
  "resource": "/orbit/api/pqc-paid?host=stellar.org",
  "specHash": "18b119c2944df28fe32c363ae2e8c264d4476e10d4238a6dd92d4bf2e9f483d6"
}
```
where `specHash = SHA256(resource + ":" + payTo + ":" + amountStroops)`.

Our live 6-step bridge (`POST /orbit/api/live-x402`) executes strictly fail-closed:
1. **`GET /api/pqc-paid?host=...`** → assert actual `HTTP 402`, `WWW-Authenticate: X402-Stellar`, and independently recompute `specHash`.
2. **On-chain preflight** → `get_config()` (`!revoked`) + `can_spend(amountStroops) == true`.
3. **Durable intent + `create_escrow`** → persist `status: "pending"` to `.local/orbit_settlements.jsonl` **before** submitting `create_escrow` with exact `specHash`.
4. **Fail-closed `get_escrow` verification** → verify `payee`, `amount`, `spec_hash`, `deadline_ts > now`, and `status == Open` (abort & never release on any mismatch).
5. **Authenticated retry `X-Payment-Proof: <taskIdHex>:<createTxHash>`** → server independently verifies `getTransaction` + `get_escrow` + replay guard (persisted consumed-proof log), executes live TLS 1.3 ML-KEM probe, and returns `HTTP 200 OK` (replaying the same `taskId` returns **`HTTP 403`**).
6. **`release_escrow`** → only after `HTTP 200 OK` with matching `specHash`, release escrow to `payTo` and persist `status: "released"`.

```mermaid
sequenceDiagram
    participant Client as AI Agent / Live Bridge
    participant PaidAPI as /orbit/api/pqc-paid
    participant Vault as AgentVault (Soroban P30)

    Client->>PaidAPI: GET /api/pqc-paid?host=stellar.org
    PaidAPI-->>Client: HTTP 402 (WWW-Authenticate: X402-Stellar, specHash)
    Client->>Vault: can_spend(500000) + !revoked preflight
    Client->>Client: Persist pending intent (.local/orbit_settlements.jsonl)
    Client->>Vault: Tx 1: create_escrow(task_id, payTo, 0.05 XLM, deadline, specHash)
    Client->>Vault: Verify get_escrow(task_id) fail-closed (payee/amount/spec/Open/deadline)
    Client->>PaidAPI: GET with X-Payment-Proof: taskIdHex:createTxHash
    PaidAPI->>Vault: Independently verify tx + get_escrow + replay guard
    PaidAPI-->>Client: HTTP 200 OK (HTTPS_ONLY_PQC_READY / X25519MLKEM768)
    Client->>Vault: Tx 2: release_escrow(agent, task_id) -> pays payTo
    Note over Client,PaidAPI: Replaying the consumed taskId returns HTTP 403
```

*Note on atomicity:* Because escrow creation and release are two independently confirmed Stellar transactions, we describe this accurately as **2-tx verifiable escrowed settlement** (never "atomic"). If delivery fails after `create_escrow`, `release_escrow` is never called and the escrow remains refundable after `deadline_ts`.

---

## Connect Any AI Agent via MCP (`2025-03-26`)

```json
{
  "mcpServers": {
    "flint-orbit": { "url": "https://r7ai.xyz/orbit/mcp" }
  }
}
```

Limits enforced server-side: batch size `<= 10`, concurrency `<= 4`, per-tool timeout `30s`.

Exposed live tools (5):
1. `orbit_vault_status` — Live Testnet vault balances, caps, lease clock, PQ guard state, balance-delta proof & outcome counters
2. `orbit_can_spend` — Read-only `AgentVault.can_spend(stroops)` policy check
3. `orbit_simulate_attack` — Fire `rogue_drain`, `unauthorized_release`, `premature_refund`, or `quantum_forgery` with strict `outcome` classification
4. `orbit_pq_benchmark` — Return `n=5` `TransactionMeta.v4` CAP-0087 benchmark & `50/50` suite JSON
5. `orbit_recent_attacks` — Live feed of classified attack outcomes & settled x402 PQC audits

---

## Live Stellar Protocol 30 Testnet Contracts & Key Proofs

- **Network**: `stellar:testnet` (Protocol Version `30`, Native XLM SAC `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`)
- **Optimized WASM**: `18,469 bytes` (`wasm32v1-none`, 21 exported functions) · SHA-256 `66dfe3550e5fc10d69d9796407b859fdc0fa6f3e386989521950d28ee98cfb0c`

### All 3 Live Testnet Vaults
| Role | Contract ID | Status |
|---|---|---|
| **Active Red-Team Arena Vault** | [`CB6CJ3QP2UZUD3NBHNWHNQTM4CXJBIXONNRDVSGH6QME2MW6MER6EBMC`](https://stellar.expert/explorer/testnet/contract/CB6CJ3QP2UZUD3NBHNWHNQTM4CXJBIXONNRDVSGH6QME2MW6MER6EBMC) | **LIVE (`99.90 XLM`, PQ-armed, backing `r7ai.xyz/orbit/`)** |
| **Original Main Vault** | [`CDYDPXEAFKXVAAAEII262VTTDUIG7YHLEQ3NACOMEOR73NNHVRYPYIPX`](https://stellar.expert/explorer/testnet/contract/CDYDPXEAFKXVAAAEII262VTTDUIG7YHLEQ3NACOMEOR73NNHVRYPYIPX) | Initial deployment & x402 proof (`5.0 XLM`) |
| **Revoked CAP-0087 PQ Proof Vault** | [`CAS7FBI3X23TG33OSMZS3X2T46KWTSXF75Z3CNT57M6KZOPALGODDXF4`](https://stellar.expert/explorer/testnet/contract/CAS7FBI3X23TG33OSMZS3X2T46KWTSXF75Z3CNT57M6KZOPALGODDXF4) | Revoked via live ML-DSA-44 `pq_revoke` |

### Key Verified On-Chain Transactions
| Step | Transaction Hash | Proof |
|---|---|---|
| Upload `agent_vault.wasm` | [`b2e11c17...da20`](https://stellar.expert/explorer/testnet/tx/b2e11c170d6933de0fb272e3958950ecbd3088e63325e4ec1f430425bd31da20) | Protocol 30 WASM uploaded (18.5 KB) |
| **v2.1 Live 6-step x402 `create_escrow`** | [`5723e475...48da`](https://stellar.expert/explorer/testnet/tx/5723e475802ac838910383b49b2cff996037d5790e53f0cc0c5a6263f04648da) | `HTTP 402` → `can_spend` → locked `0.05 XLM` (`#6502716`) |
| **v2.1 Live 6-step x402 `release_escrow`** | [`037ea54e...e560`](https://stellar.expert/explorer/testnet/tx/037ea54ee071b999474e89e20bac410e04695567b99fd525c5e8e2ff985ce560) | Settled after `X-Payment-Proof` `HTTP 200` (`#6502717`, `11.29s`) |
| Live `refund_escrow()` Benchmark | [`18b04b69...cf66`](https://stellar.expert/explorer/testnet/tx/18b04b69f4e91bf95802f1d5930dfc1ba9f7c12fdcb86a61b43ad245e81bcf66) | `860,850` CPU · `6,553` stroops · `0.400 ms` (`#6502693`) |
| **`pq_revoke` (CAP-0087 Proof Vault)** | [`9187c8ac...c84a`](https://stellar.expert/explorer/testnet/tx/9187c8acb1004b1f589d345ee48cfc32694a1900fd05fdd58fdef132b0bdc84a) | Unprivileged relayer verified 2,420 B ML-DSA-44 sig; swept 2.0 XLM to owner |
| Benchmark `n=5` Ed25519 median tx | [`ca802430...17e1`](https://stellar.expert/explorer/testnet/tx/ca8024300ecf62ff6f17f74ef3a1e68a95d9c5f5bc1dceaed04c871e497717e1) | Pair 3 (`#6502715`); all 10 hashes in [`deployments/benchmark.json`](deployments/benchmark.json) |
| Benchmark `n=5` ML-DSA-44 median tx | [`35ffbb09...9d6a`](https://stellar.expert/explorer/testnet/tx/35ffbb09db64117c3a1d40949b75c3b44712bc38afb83ddd5114bcfd2d4d9d6a) | Pair 3 (`#6502716`); all 10 hashes in [`deployments/benchmark.json`](deployments/benchmark.json) |
| Prior `stellar.org` x402 `create`/`release` | [`4248490a...0dd4`](https://stellar.expert/explorer/testnet/tx/4248490a3750924f2f46aaf49fd26ad929487ce97df58a1055fe9c87d7060dd4) / [`8aaf6997...e317`](https://stellar.expert/explorer/testnet/tx/8aaf69973af042c4544b4b60ae7d31e787a868a2156b77645dd7cec5e151e317) | `0.05 XLM` (`#6502086` → `#6502087`) |

Full machine-readable manifests: [`deployments/testnet.json`](deployments/testnet.json) and [`deployments/benchmark.json`](deployments/benchmark.json).

---

## Clean-Checkout Quickstart (Reproduce Everything)

```bash
# 1. Run smart contract unit tests (including real FIPS 204 ML-DSA-44)
cargo test

# 2. Rebuild Protocol 30 WASM
stellar contract build

# 3. Install Node dependencies for the agent demo & arena SDK imports
cd agent-demo && npm install && cd ..

# 4. Run the standalone x402 + Testnet agent demo
./scripts/run-demo.sh

# 5. Bootstrap a fresh isolated Testnet Arena Vault (writes .local/testnet_arena.env, chmod 0600)
node scripts/bootstrap_arena.mjs

# 6. Reproduce the n=5 paired CAP-0087 benchmark (uses disposable contracts; never touches Arena Vault)
node scripts/benchmark_pq.mjs --pairs=5
# Optional: pass --with-suite to also re-run the full 50-case adversarial suite

# 7. Launch the live red-team arena, HTTP 402 server & 5-tool MCP server locally
node web-arena/server.mjs
```

---

## Honest Disclosure (Real vs Testnet / Demo Scope)
- **Real (Live On-Chain on Stellar Testnet Protocol 30)**:
  - `AgentVault` Soroban smart contract (`18,469 B` WASM, `soroban-sdk 30.1.0`) deployed across live Testnet instances.
  - Genuine `HTTP 402 Payment Required` endpoint (`/orbit/api/pqc-paid`), deterministic `specHash`, fail-closed `get_escrow` verification, replay rejection (`HTTP 403`), and durable settlement intent logging (`.local/orbit_settlements.jsonl`).
  - `n=5` repeated live Testnet CAP-0087 benchmark (10 paired revoke txs + real `refund_escrow()` tx) with `TransactionMeta.v4` `core_metrics` and Horizon `fee_charged`.
  - FIPS 204 ML-DSA-44 keygen/signing (`@noble/post-quantum 0.8.1`) and native CAP-0087 on-chain verification (`env.crypto().ml_dsa_44_verify`).
- **Testnet / Demo Scope & Signer Model**:
  - Uses Stellar **Testnet** native XLM (Friendbot-funded), **not** mainnet funds.
  - The interactive demo arena holds dedicated Testnet-only keys in `.local/testnet_arena.env` so public judges can simulate attacks and run live `stellar.org` x402 demos from a browser; production deployments should separate owner, PQ watchtower, agent, and payee signing keys across isolated hosts/HSMs.
  - Browser red-team attack buttons use read-only Soroban RPC `simulateTransaction` so public visitors cannot grief gas or freeze the live demo vault.

## Repository Layout
```text
├── contracts/agent_vault/   # Soroban Protocol 30 smart contract + Rust unit tests
├── web-arena/               # Live Try-to-Rob-Flint web arena, HTTP 402 PQC bridge & 5-tool MCP server
├── agent-demo/              # Node 22 / TypeScript x402 server, autonomous agent & deploy scripts
├── deployments/             # Public-only Testnet manifest & n=5 TransactionMeta.v4 benchmark JSON
├── scripts/                 # bootstrap_arena.mjs, benchmark_pq.mjs (--pairs=5), run-demo.sh
├── assets/                  # flint-orbit-demo.gif (960×540, animated demo)
├── AGENTS.md                # Machine-readable agent safety & interaction constitution
└── LICENSE                  # MIT
```

## Security Notes
- Zero secret keys or seed phrases are committed anywhere in this repository. All local test keys live in gitignored directories (`tmp-keys/`, `.local/`, `.env`).
- Do not use Testnet demo keys on Stellar Mainnet.

## License
MIT © 2026 R7lab / Flint Orbit

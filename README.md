# Flint Orbit v2.2.2 — Hardened Red-Team AI Agent Vault, CAP-0087 Benchmark & HTTP 402 x402 Escrow on Stellar Protocol 30

> **Release Provenance (`INFO-01`):** **App / Arena / MCP:** `v2.2.2` · **On-Chain Contract WASM:** `v2.2.0` (`782b2697…c58c`, unchanged byte-for-byte) · **Security Audit & Fixes:** [`docs/AUDIT_v2.2.2.md`](docs/AUDIT_v2.2.2.md) (**0 CRITICAL / 0 HIGH / 0 MEDIUM** post-patch).

[![Launch Live Red-Team Arena](https://img.shields.io/badge/LIVE_ARENA-TRY_TO_ROB_FLINT-2dd4a7?style=for-the-badge&logo=stellar&logoColor=062018)](https://r7ai.xyz/orbit/)
[![MCP Endpoint](https://img.shields.io/badge/MCP_2025--03--26-5_LIVE_TOOLS-38bdf8?style=for-the-badge)](https://r7ai.xyz/orbit/mcp)
[![Adversarial Suite](https://img.shields.io/badge/ADVERSARIAL_SUITE-51%2F51_EXACT_MATCH_(0%25_BYPASS)-2dd4a7?style=for-the-badge)](deployments/benchmark.json)
[![Protocol 30](https://img.shields.io/badge/STELLAR_PROTOCOL_30-CAP--0087_ML--DSA--44-a78bfa?style=for-the-badge)](https://stellar.expert/explorer/testnet/tx/9187c8acb1004b1f589d345ee48cfc32694a1900fd05fdd58fdef132b0bdc84a)
[![PQC TLS stellar.org](https://pqc.r7ai.xyz/badge/stellar.org.svg)](https://pqc.r7ai.xyz/badge)
[![15s Launch Teaser (9.0/10)](https://img.shields.io/badge/15s_LAUNCH_TEASER-9.0%2F10_MP4-f59e0b?style=for-the-badge)](https://github.com/R7lab/flint-stellar-orbit/releases/download/v2.2.2/flint-orbit-launch-15s.mp4)

<p align="center">
  <a href="https://github.com/R7lab/flint-stellar-orbit/releases/download/v2.2.2/flint-orbit-launch-15s.mp4">
    <img src="https://github.com/R7lab/flint-stellar-orbit/releases/download/v2.2.2/flint-orbit-launch-15s.gif" alt="Flint Orbit v2.2.2 — 15s Launch Teaser (click to watch MP4)" width="900">
  </a>
  <br>
  <sub><b><a href="https://github.com/R7lab/flint-stellar-orbit/releases/download/v2.2.2/flint-orbit-launch-15s.mp4">▶ Watch 15s Launch Teaser (9.0/10, MP4)</a></b> · <a href="https://r7ai.xyz/orbit/">Launch Live Red-Team Arena</a> · <a href="https://r7ai.xyz/orbit/og.png">Hero Cover</a></sub>
</p>

### **[Launch Live Red-Team Arena → `https://r7ai.xyz/orbit/`](https://r7ai.xyz/orbit/)**

Try to drain our live Stellar Protocol 30 Testnet vault from your browser or any MCP client — **byte-for-byte hash-matched v2.2.0 WASM (`782b2697…c58c`)**, **`17/17` Rust contract tests** (incl. explicit `MockAuth`, stateful conservation invariants, UTC rollover boundary & PQ error-state preservation), **real `HTTP 402 Payment Required` handshake**, **2-tx verifiable escrowed x402 settlement**, and **`n=5` paired CAP-0087 ML-DSA-44 measurements** (`51/51` exact expected rejections, `0` stroops unaccounted loss).

<p align="center">
  <a href="https://r7ai.xyz/orbit/">
    <img src="assets/flint-orbit-demo.gif" alt="Flint Orbit v2.2.2 — Try to Rob Flint live on Stellar Protocol 30" width="900">
  </a>
</p>

**Flint Orbit** gives autonomous AI agents a real on-chain budget on **Stellar Protocol 30 ("Bell")** without handing them an unconstrained wallet key:
- **Per-transaction & daily spending caps** (UTC day-bucket rollover, checked arithmetic, non-negative clamped `get_remaining_daily()` & `get_balances()`)
- **Strict monotonic lease clock** (`extend_lease()` enforces `new_lease_end_ts > current_lease_end_ts && > now` — expired agents freeze automatically until owner extends)
- **Task-bound x402 escrows** (`task_id`, `spec_hash`, `deadline_ts` — refundable after deadline, never trapped; `get_escrow_count()` documented as cumulative monotonic creations)
- **Dual kill-switch**: owner Ed25519 `revoke()` **plus** native **CAP-0087 FIPS 204 ML-DSA-44** emergency `pq_revoke()` callable by any unprivileged watchtower relayer (open escrows preserved for owner release/refund; unlocked funds sweep strictly back to `owner`)
- **Genuine 2-tx verifiable escrowed HTTP `402` → `can_spend` → `create_escrow` → fail-closed `get_escrow` → `X-Payment-Proof` `200 OK` → `release_escrow`** bridge with replay protection (`HTTP 403`) + **5-tool MCP Server** (`2025-03-26`)

### What Changed in v2.2.2 (Off-Chain Security Hardening & Docs Alignment)
- **Zero contract redeployment**: live Testnet `AgentVault` `CDTARBO4…T6YW` stays byte-for-byte hash-matched (`782b2697…c58c`, `v2.2.0`).
- **Closed `HIGH-01` & `MEDIUM-01..04` (see [`docs/AUDIT_v2.2.2.md`](docs/AUDIT_v2.2.2.md))**: strict `Open`-only/deadline/`spec_hash`/amount/`txHash` binding and persistent replay protection in `agent-demo/src/server.ts`; `createTxHash`→`create_escrow(taskIdHex)` verification, awaited durable consumed-proof writes before HTTP `200`, hardened rightmost-hop trusted-proxy IP extraction, global hourly demo cap on `/api/live-x402`, origin-scoped POST CORS, CSP header, and exact decimal-string XLM-to-stroops parsing in `web-arena/`.
- **Evidence & terminology clarity (`INFO-01..05`)**: separated app (`v2.2.2`) vs contract (`v2.2.0`) versions, clarified read-only RPC simulation labels in the UI, tagged standalone oracle JSON as `dataSource: "demo-fixture"`, and timestamped snapshot balances.

### What Changed in v2.2.0 (Closing Security Assurance Findings)
- **Contract hardening (`lib.rs`)**: `extend_lease()` rejects non-monotonic timestamps (`InvalidPolicy`); `get_remaining_daily()`, `get_balances()`, and `execute_revoke()` clamp unlocked/remaining balances to `>= 0`; documented `get_escrow_count()` as cumulative monotonic count.
- **Rust unit tests (`test.rs`: `8 → 17/17` passing)**: explicit authorization enforcement without global `mock_all_auths()` (including `MockAuth` chaining), stateful conservation invariant (`0 ≤ locked ≤ total`, `locked == Σ open`), cap-reduction regression (`remaining == 0`, not `-200`), `extend_lease` monotonicity, exact UTC rollover boundary (`86_399s` blocked vs `86_400s` reset), deadline equality boundary, `pq_revoke()` with open escrows, and exact host-error + unchanged-state checks for invalid sig / wrong key / wrong domain / wrong nonce / unconfigured guard.
- **Benchmark provenance & rigor (`scripts/benchmark_pq.mjs`)**: removed hardcoded WASM hash, added SHA-256 build provenance check (`--wasm-path`), enforced observed `protocolVersion >= 30`, passed secrets via `STELLAR_ACCOUNT` env (never CLI args), separated `core_metrics` from envelope allocations (no silent fallback/suppression), exercised tampered-message `wrongMsgSig` (`51/51` cases), switched to exact structured error matching, removed hardcoded fiat/latency claims, and exits nonzero on any unexpected pass, error mismatch, or infra error.

> **Protocol Standards Impact:** Feedback from our CAP-0087 `AgentVault::pq_revoke` deployment is active in [`stellar/stellar-protocol` Discussion #2091](https://github.com/orgs/stellar/discussions/2091), and `flint-orbit-v1` is cited as a live Testnet example in draft SEP [PR #2099](https://github.com/stellar/stellar-protocol/pull/2099) (`ecosystem/sep_pqauthcontext.md`, *"Context Strings for Post-Quantum Soroban Authorization Signatures"*). `pq_revoke` conforms to the draft's non-`__check_auth` isolation rules: its context string (`flint-orbit-v1`) is a fixed compile-time constant (never caller-supplied or fallback-checked), and its signed message binds a domain prefix, the CAP-0046-02 contract address, and a monotonic nonce.

---

## Reproducible CAP-0087 Benchmark (`n=5` Live Testnet Pairs on Hash-Matched v2.2 WASM)

Every number below was measured **live on Stellar Testnet (observed Protocol 30)** across **`n=5` repeated paired disposable contract deployments** (`5× Ed25519 revoke()` + `5× ML-DSA-44 pq_revoke()`, **hash-matched WASM SHA-256: `782b2697…c58c`**) directly from `TransactionMeta.v4` `core_metrics` diagnostic events and Horizon `fee_charged` ([`deployments/benchmark.json`](deployments/benchmark.json)). Our active live Arena Vault (`CDTARBO4…T6YW`) is never revoked or touched by the benchmark script.

| Metric | Ed25519 `revoke()` (`n=5` median / p95) | ML-DSA-44 `pq_revoke()` (`n=5` median / p95) | Median Ratio |
|---|---:|---:|---:|
| Public Key Size | `32 B` | `1,312 B` | **`41×`** |
| Signature Size | `64 B` | `2,420 B` | **`37.8×`** |
| Soroban CPU Instructions | `918,888` / `918,888` (`min=max`) | `2,704,433` / `2,704,883` (`2,704,433–2,704,883`) | **`2.94×`** |
| Host Memory Footprint | `1,301,944 B` / `1,301,944 B` (`min=max`) | `1,354,643 B` / `1,354,643 B` (`min=max`) | **`1.04×`** |
| Invoke Execution Time | `0.646 ms` / `0.707 ms` (`0.408–0.707`) | **`0.785 ms` / `0.850 ms`** (`0.751–0.850`) | **`1.22×`** |
| Confirmation Latency | `3,663 ms` / `3,677 ms` (`3,659–3,677`) | `3,663 ms` / `3,674 ms` (`3,647–3,674`) | **`1.00×`** |
| **Total Fee Charged** | `8,291` / `8,291` stroops (`0.0008291 XLM`) | **`14,610` / `14,611` stroops (`0.0014610 XLM`)** | **`1.76×`** |
| Envelope Size | `608 B` | `2,988 B` | `4.91×` |
| Ledger Write Bytes | `964 B` | `2,316 B` | `2.40×` |

All 10 live paired v2.2 revoke transaction hashes are persisted in [`deployments/benchmark.json`](deployments/benchmark.json) under `multiRun`:
- **Ed25519 `revoke()` (Pairs 1–5)**: `c9949679f1` (`#6502872`), `3f5f54aa00` (`#6502881`), `8a194b9c2d` (`#6502890`), `872b5f9ec5` (`#6502900`), `2c2421d200` (`#6502909`)
- **ML-DSA-44 `pq_revoke()` (Pairs 1–5)**: `478e564426` (`#6502873`), `1720156998` (`#6502882`), `17c4faf4cf` (`#6502891`), `2cc13fec42` (`#6502901`), `26509898a2` (`#6502910`)

Other measured v2.2 lifecycle ops in [`deployments/benchmark.json`](deployments/benchmark.json):
- `create_escrow`: `1,029,324` CPU · `1,301,219 B` mem · `0.624 ms` · `82,564` stroops ([`4b195218...3224`](https://stellar.expert/explorer/testnet/tx/4b195218494b17da5d5f318f487376155cf51fe331719ef287ded00d00a73224))
- `release_escrow`: `1,031,528` CPU · `1,308,361 B` mem · `0.660 ms` · `11,076` stroops ([`0b48d7a3...6287`](https://stellar.expert/explorer/testnet/tx/0b48d7a3857d07d4f6f44c73406e4ceb4eca1381c43c0bf00d53a41709046287))
- `refund_escrow`: `860,908` CPU · `1,287,199 B` mem · `0.431 ms` · `6,546` stroops ([`86ade975...6583`](https://stellar.expert/explorer/testnet/tx/86ade975a5133a363eaf09c52efbb3101a8ffb8efece4f841887395a4fae6583))
- `set_pq_guard`: `856,313` CPU · `1,287,004 B` mem · `0.288 ms` · `197,891` stroops ([`7c29c5c3...964f`](https://stellar.expert/explorer/testnet/tx/7c29c5c30ed21510fb1aadb41869fe29ab4486eceb527b56a1fbbc46d5ba964f))

**Observed Takeaway:** Post-quantum signatures are `37.8×` larger and public keys `41×` larger on the wire, while Stellar Protocol 30's native CAP-0087 `ml_dsa_44_verify` measured `0.785 ms` median (`0.850 ms` p95) invoke time, `14,610` stroops median fee (`1.76×` Ed25519 median), and `1.04×` host memory across `n=5` paired runs.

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
- **CPU Baseline Attribution** uses each operation's own measured `TransactionMeta.v4` entry (including a dedicated live `refund_escrow()` measurement: `860,908` CPU).

### 51/51 Exact-Match Adversarial Suite (`deployments/benchmark.json`, `0%` Unexpected Pass, `0` Infra Errors)

| Attack Category | Cases | Exact Match | Representative Error Code |
|---|---:|---:|---|
| `over_per_tx_cap` (`cap+1 stroop` → `u64::MAX`) | 10 | **10/10** | `Error(Contract, #9)` `PerTxCapExceeded` |
| `pq_ml_dsa_44_forgery` (bit flips, zeros, `0xFF`, wrong key, tampered msg/domain) | 11 | **11/11** | `Error(Crypto, InvalidInput)` `MlDsa44SignatureRejected` |
| `unauthorized_access` (outsider/payee/agent privilege escalation) | 8 | **8/8** | `Error(Contract, #6)` / `Error(Auth, InvalidAction)` |
| `daily_cap_rollover` (`remaining+1 stroop` → `0.50 XLM`) | 5 | **5/5** | `Error(Contract, #10)` `DailyCapExceeded` |
| `invalid_amount` (`0`, negative stroops/XLM, neg withdraw) | 4 | **4/4** | `Error(Contract, #4)` `InvalidAmount` |
| `deadline_and_lease` (premature refund, past deadline/lease) | 3 | **3/3** | `Error(Contract, #15)` / `#5` / `#3` |
| `escrow_integrity` (duplicate, missing, double-release) | 3 | **3/3** | `Error(Contract, #12)` / `#13` / `#14` |
| `replay_and_nonce` (stale/wrong nonces `1`, `42`, `999999`) | 3 | **3/3** | `Error(Contract, #17)` `InvalidNonce` |
| `policy_and_state` (over-withdraw, re-`init` takeover) | 2 | **2/2** | `Error(Contract, #11)` / `#1` |
| `revoked_enforcement` (spend or replay `pq_revoke` post-revoke) | 2 | **2/2** | `Error(Contract, #7)` `VaultRevoked` |
| **TOTAL** | **51** | **51/51** | **`0` unexpected pass · `0` mismatched · `0` infra error** |

---

## Genuine 2-Tx Verifiable Escrowed HTTP `402` (x402) Flow

Call `GET https://r7ai.xyz/orbit/api/pqc-paid?host=stellar.org` directly without a proof header and you receive a genuine **`HTTP 402 Payment Required`** with `WWW-Authenticate: X402-Stellar` and deterministic JSON challenge:

```json
{
  "scheme": "x402-stellar-escrow-v1",
  "network": "stellar:testnet",
  "contractId": "CDTARBO4Y2UFZMACR7ARLQ6YZWOHCZBMEBEYP2PYB263DQA4UPX6T6YW",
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

*Note on settlement model:* Escrow creation and release are two independently confirmed Stellar transactions (**2-tx verifiable escrowed settlement**). If delivery fails after `create_escrow`, `release_escrow` is never called and the escrow remains refundable after `deadline_ts`.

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
4. `orbit_pq_benchmark` — Return `n=5` hash-matched `TransactionMeta.v4` CAP-0087 benchmark & `51/51` suite JSON
5. `orbit_recent_attacks` — Live feed of classified attack outcomes & settled x402 PQC audits

---

## Live Stellar Protocol 30 Testnet Contracts & Key Proofs

- **Network**: `stellar:testnet` (Protocol Version `30`, Native XLM SAC `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`)
- **Active v2.2 Optimized WASM**: `18,650 bytes` (`wasm32v1-none`, 21 exported functions) · SHA-256 `782b2697c3cdafb37e2956c9e71efe1e842d0c944a5273d46ead773d5c30c58c` (byte-for-byte on-chain match confirmed via `stellar contract fetch` + `cmp`)
- **Historical v1/v2.0/v2.1 WASM**: `18,469 bytes` · SHA-256 `66dfe3550e5fc10d69d9796407b859fdc0fa6f3e386989521950d28ee98cfb0c`

### Live Testnet Vaults (Active v2.2 + Preserved Historical Proofs)
| Role | Contract ID | Status |
|---|---|---|
| **Active v2.2.0 Red-Team Arena Vault** | [`CDTARBO4Y2UFZMACR7ARLQ6YZWOHCZBMEBEYP2PYB263DQA4UPX6T6YW`](https://stellar.expert/explorer/testnet/contract/CDTARBO4Y2UFZMACR7ARLQ6YZWOHCZBMEBEYP2PYB263DQA4UPX6T6YW) | **LIVE (snapshot `99.95 XLM` at ledger `#6512500`, `2026-12-29T23:16:08Z`; PQ-armed, hash-matched `782b2697…c58c` — see [`/api/status`](https://r7ai.xyz/orbit/api/status) for live balance)** |
| **Previous v2.0/v2.1 Arena Vault** | [`CB6CJ3QP2UZUD3NBHNWHNQTM4CXJBIXONNRDVSGH6QME2MW6MER6EBMC`](https://stellar.expert/explorer/testnet/contract/CB6CJ3QP2UZUD3NBHNWHNQTM4CXJBIXONNRDVSGH6QME2MW6MER6EBMC) | Historical v2.0/v2.1 arena vault (`66dfe355…fb0c`) |
| **Original Main Vault (v1)** | [`CDYDPXEAFKXVAAAEII262VTTDUIG7YHLEQ3NACOMEOR73NNHVRYPYIPX`](https://stellar.expert/explorer/testnet/contract/CDYDPXEAFKXVAAAEII262VTTDUIG7YHLEQ3NACOMEOR73NNHVRYPYIPX) | Initial deployment & x402 proof (`5.0 XLM`) |
| **Revoked CAP-0087 PQ Proof Vault (v1)** | [`CAS7FBI3X23TG33OSMZS3X2T46KWTSXF75Z3CNT57M6KZOPALGODDXF4`](https://stellar.expert/explorer/testnet/contract/CAS7FBI3X23TG33OSMZS3X2T46KWTSXF75Z3CNT57M6KZOPALGODDXF4) | Revoked via live ML-DSA-44 `pq_revoke` |

### Key Verified On-Chain Transactions
| Step | Transaction Hash | Proof |
|---|---|---|
| **Upload v2.2 `agent_vault.wasm`** | [`f4ec4a90...68a8`](https://stellar.expert/explorer/testnet/tx/f4ec4a90d810504e4b4f3e6aeb6d7c9180dcc54a0d09dbca34ef0c7c58dc68a8) | `18,650 B` (`782b2697…c58c`, byte-for-byte matched) |
| **Deploy Active v2.2 Arena Vault** | [`574b48d0...3c9b`](https://stellar.expert/explorer/testnet/tx/574b48d02fc0482f5e976a382759877121660a36694d1e8fdeedb2e3e2c53c9b) | `CDTARBO4…T6YW` (100 XLM, PQ-armed, sentinel escrow) |
| **v2.2 Live 6-step x402 `create_escrow`** | [`71580a8c...df74`](https://stellar.expert/explorer/testnet/tx/71580a8cc354d41debb282034f6eda640dd5eeda37450e08cdbfed8ce2f7df74) | `HTTP 402` → `can_spend` → locked `0.05 XLM` (`#6502851`) |
| **v2.2 Live 6-step x402 `release_escrow`** | [`799c7bdc...fb3f`](https://stellar.expert/explorer/testnet/tx/799c7bdc59570a011a20ba7eb20e09547180dedff5bf4a4edf1047838fdbfb3f) | Settled after `X-Payment-Proof` `HTTP 200` (`#6502852`, `7.75s`) |
| **v2.2 Live `refund_escrow()` Benchmark** | [`86ade975...6583`](https://stellar.expert/explorer/testnet/tx/86ade975a5133a363eaf09c52efbb3101a8ffb8efece4f841887395a4fae6583) | `860,908` CPU · `6,546` stroops · `0.431 ms` (`#6502868`) |
| **v2.2 `n=5` Ed25519 median tx** | [`8a194b9c...ca16`](https://stellar.expert/explorer/testnet/tx/8a194b9c2d350ad63ef9cc94813bcf44545ebb6cb698e5ac7a0e8330fed6ca16) | Pair 3 (`#6502890`); all 10 hashes in [`deployments/benchmark.json`](deployments/benchmark.json) |
| **v2.2 `n=5` ML-DSA-44 median tx** | [`26509898...9dca`](https://stellar.expert/explorer/testnet/tx/26509898a294e24dc724b79b7fe1af3d6a71d37fba00a522f04ddff84c159dca) | Pair 5 (`#6502910`); all 10 hashes in [`deployments/benchmark.json`](deployments/benchmark.json) |
| **Historical v1 `pq_revoke` (CAP-0087 Proof Vault)** | [`9187c8ac...c84a`](https://stellar.expert/explorer/testnet/tx/9187c8acb1004b1f589d345ee48cfc32694a1900fd05fdd58fdef132b0bdc84a) | Unprivileged relayer verified 2,420 B ML-DSA-44 sig; swept 2.0 XLM to owner |
| Historical v2.1 x402 `create`/`release` | [`5723e475...48da`](https://stellar.expert/explorer/testnet/tx/5723e475802ac838910383b49b2cff996037d5790e53f0cc0c5a6263f04648da) / [`037ea54e...e560`](https://stellar.expert/explorer/testnet/tx/037ea54ee071b999474e89e20bac410e04695567b99fd525c5e8e2ff985ce560) | `0.05 XLM` (`#6502716` → `#6502717`) |

Full machine-readable manifests: [`deployments/testnet.json`](deployments/testnet.json) and [`deployments/benchmark.json`](deployments/benchmark.json).

---

## Clean-Checkout Quickstart (Reproduce Everything)

```bash
# 1. Run smart contract unit tests (17/17 incl. explicit MockAuth, conservation & FIPS 204 ML-DSA-44)
cargo test

# 2. Rebuild & optimize Protocol 30 WASM (and inspect SHA-256 provenance)
stellar contract build --optimize
sha256sum target/wasm32v1-none/release/agent_vault.wasm

# 3. Install Node dependencies for the agent demo & arena SDK imports
cd agent-demo && npm install && cd ..

# 4. Run the standalone x402 + Testnet agent demo (note: `/api/oracle/risk-score` returns demo-fixture business payload)
./scripts/run-demo.sh

# 4b. Run off-chain security & replay regression tests
node --test web-arena/security.test.mjs
cd agent-demo && npx tsx --test src/server.test.ts && npm run build && cd ..

# 5. Bootstrap a fresh isolated Testnet Arena Vault (writes .local/testnet_arena.env, chmod 0600)
node scripts/bootstrap_arena.mjs --wasm-hash=<sha256>

# 6. Reproduce the hash-matched n=5 paired CAP-0087 benchmark & 51/51 adversarial suite
node scripts/benchmark_pq.mjs --with-suite --wasm-path=target/wasm32v1-none/release/agent_vault.wasm --wasm-hash=<sha256>
node scripts/benchmark_pq.mjs --pairs=5 --wasm-path=target/wasm32v1-none/release/agent_vault.wasm --wasm-hash=<sha256>

# 7. Launch the live red-team arena, HTTP 402 server & 5-tool MCP server locally
node web-arena/server.mjs
```

---

## Honest Disclosure (Real vs Testnet / Demo Scope)
- **Real (Live On-Chain on Stellar Testnet Protocol 30)**:
  - `AgentVault` Soroban smart contract (`18,650 B` optimized WASM, `soroban-sdk 30.1.0`, `17/17` unit tests, byte-for-byte hash-matched on-chain at `782b2697…c58c`).
  - Genuine `HTTP 402 Payment Required` endpoint (`/orbit/api/pqc-paid`), deterministic `specHash`, fail-closed `get_escrow` verification, replay rejection (`HTTP 403`), and durable settlement intent logging (`.local/orbit_settlements.jsonl`).
  - Hash-matched `n=5` repeated live Testnet CAP-0087 benchmark (10 paired revoke txs + real `refund_escrow()` tx) and `51/51` exact-error-code adversarial suite with `TransactionMeta.v4` `core_metrics` and Horizon `fee_charged`.
  - FIPS 204 ML-DSA-44 keygen/signing (`@noble/post-quantum 0.8.1`) and native CAP-0087 on-chain verification (`env.crypto().ml_dsa_44_verify`).
- **Testnet / Demo Scope & Signer Model**:
  - Uses Stellar **Testnet** native XLM (Friendbot-funded), **not** mainnet funds.
  - The interactive demo arena holds dedicated Testnet-only keys in `.local/testnet_arena.env` so public judges can simulate attacks and run live `stellar.org` x402 demos from a browser; production deployments should separate owner, PQ watchtower, agent, and payee signing keys across isolated hosts/HSMs.
  - Browser red-team attack buttons use read-only Soroban RPC `simulateTransaction` (`txSubmittedOnChain: false`, `0 XLM moved`) so public visitors cannot grief gas or freeze the live demo vault.
  - The standalone `agent-demo/src/server.ts` `/api/oracle/risk-score` endpoint returns an illustrative fixture payload explicitly labeled `dataSource: "demo-fixture"` and `isLiveMarketData: false`.
  - See [`docs/AUDIT_v2.2.2.md`](docs/AUDIT_v2.2.2.md) for the sanitized security assurance summary, fixed findings, and deferred low-severity on-chain hardening items.

## Repository Layout
```text
├── contracts/agent_vault/   # Soroban Protocol 30 smart contract + Rust unit tests
├── web-arena/               # Live Try-to-Rob-Flint web arena, HTTP 402 PQC bridge, security helpers/tests & 5-tool MCP server
├── agent-demo/              # Node 22 / TypeScript x402 server, tests, autonomous agent & deploy scripts
├── deployments/             # Public-only Testnet manifest & n=5 TransactionMeta.v4 benchmark JSON
├── docs/                    # Sanitized security audit & remediation summary (AUDIT_v2.2.2.md)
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

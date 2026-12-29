# Flint Orbit v2.0 — Live Red-Team AI Agent Vault, CAP-0087 Post-Quantum Benchmark & x402 Escrow on Stellar Protocol 30

[![Launch Live Red-Team Arena](https://img.shields.io/badge/LIVE_ARENA-TRY_TO_ROB_FLINT-2dd4a7?style=for-the-badge&logo=stellar&logoColor=062018)](https://r7ai.xyz/orbit/)
[![MCP Endpoint](https://img.shields.io/badge/MCP_2025--03--26-5_LIVE_TOOLS-38bdf8?style=for-the-badge)](https://r7ai.xyz/orbit/mcp)
[![Adversarial Suite](https://img.shields.io/badge/ADVERSARIAL_SUITE-50%2F50_BLOCKED_(0%25_BYPASS)-2dd4a7?style=for-the-badge)](deployments/benchmark.json)
[![Protocol 30](https://img.shields.io/badge/STELLAR_PROTOCOL_30-CAP--0087_ML--DSA--44-a78bfa?style=for-the-badge)](https://stellar.expert/explorer/testnet/tx/9187c8acb1004b1f589d345ee48cfc32694a1900fd05fdd58fdef132b0bdc84a)

### **[Launch Live Red-Team Arena → `https://r7ai.xyz/orbit/`](https://r7ai.xyz/orbit/)**

Try to drain our live `100 XLM` Stellar Protocol 30 Testnet vault from your browser or any MCP client — **50/50 adversarial attacks blocked (`0%` bypass, `0 XLM` stolen)**.

<p align="center">
  <a href="https://r7ai.xyz/orbit/">
    <img src="assets/flint-orbit-demo.gif" alt="Flint Orbit v2.0 — Try to Rob Flint live on Stellar Protocol 30" width="900">
  </a>
</p>

**Flint Orbit** gives autonomous AI agents a real on-chain budget on **Stellar Protocol 30 ("Bell")** without handing them an unconstrained wallet key:
- **Per-transaction & daily spending caps** (UTC day-bucket rollover + checked arithmetic)
- **Active lease clock** (`lease_end_ts` — expired agents freeze automatically until owner extends)
- **Task-bound x402 escrows** (`task_id`, `spec_hash`, `deadline_ts` — refundable after deadline, never trapped)
- **Dual kill-switch**: owner Ed25519 `revoke()` **plus** native **CAP-0087 FIPS 204 ML-DSA-44** emergency `pq_revoke()` callable by any unprivileged watchtower relayer (funds sweep strictly back to `owner`)
- **Live HTTP `402` → Escrow → Real TLS PQC Wire Audit → `200 OK` → Settle** bridge + **5-tool MCP Server** (`2025-03-26`)

---

## Empirical CAP-0087 Benchmark (Stellar Protocol 30 `TransactionMeta.v4`)

Every number below was measured **live on Stellar Testnet Protocol 30** directly from `TransactionMeta.v4` `core_metrics` diagnostic events and Horizon `fee_charged` ([`deployments/benchmark.json`](deployments/benchmark.json)).

| Metric | Ed25519 `revoke()` (RFC 8032) | ML-DSA-44 `pq_revoke()` (FIPS 204 / CAP-0087) | Multiplier |
|---|---:|---:|---:|
| Public Key Size | `32 B` | `1,312 B` | **`41×`** |
| Signature Size | `64 B` | `2,420 B` | **`37.8×`** |
| Soroban CPU Instructions | `918,786` | `2,704,331` | **`2.94×`** |
| Host Memory Footprint | `1,301,650 B` | `1,354,349 B` | **`1.04×`** |
| Invoke Execution Time | `0.399 ms` | **`0.795 ms`** | `1.99×` |
| **Total Fee Charged** | `8,291` stroops (`0.0008291 XLM`) | **`14,610` stroops (`0.0014610 XLM`)** | **`1.76×`** |
| Verified On-Chain Tx | [`ec2e64e4...2fc9`](https://stellar.expert/explorer/testnet/tx/ec2e64e40be198f93be9673bc7adb3e61d2a382dd50b67470336ca8085ee2fc9) (`#6502108`) | [`218156f1...68c2`](https://stellar.expert/explorer/testnet/tx/218156f136f5c1caddcf49b492abcd7d877d972557fc4db41ca400d0e18068c2) (`#6502109`) | — |

Other measured lifecycle ops in [`deployments/benchmark.json`](deployments/benchmark.json):
- `create_escrow`: `1,029,266` CPU · `1,300,925 B` mem · `0.433 ms` · `86,026` stroops ([`1715723d...de0a`](https://stellar.expert/explorer/testnet/tx/1715723d071c2e7eb6b29c60ca9b715fbb6311454a55c9c0f6ce5b7642e3de0a))
- `release_escrow`: `1,031,470` CPU · `1,308,067 B` mem · `0.517 ms` · `11,103` stroops ([`585360b9...45d9`](https://stellar.expert/explorer/testnet/tx/585360b96663be0edfb2428ae238945a78b0f0eea6ba4ebe5ead2b27b49b45d9))
- `set_pq_guard`: `856,255` CPU · `1,286,710 B` mem · `0.327 ms` · `206,960` stroops ([`057b31f9...78b5`](https://stellar.expert/explorer/testnet/tx/057b31f9e2b00847b7a5bed8a2d44afa43e60d1b90efd701d9cb983e5b9378b5))

**Takeaway:** Post-quantum signatures are ~`38–41×` larger on the wire, yet Stellar Protocol 30's host-native CAP-0087 `ml_dsa_44_verify` completes in **`0.795 ms`** for **`1.76×` the fee** (`0.0014610 XLM`) and only **`1.04×` host memory**.

---

## 50/50 Adversarial Suite (`0%` Bypass)

All 50 adversarial attacks executed against live Stellar Protocol 30 Testnet contracts and matched their exact expected rejection codes (`deployments/benchmark.json`):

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
| **TOTAL** | **50** | **50/50** | **`0%` bypass · `0 XLM` stolen** |

---

## Connect Any AI Agent via MCP (`2025-03-26`)

Add Flint Orbit's live Streamable HTTP MCP server to Claude Desktop, Cursor, or any MCP-compatible client in 3 lines:

```json
{
  "mcpServers": {
    "flint-orbit": { "url": "https://r7ai.xyz/orbit/mcp" }
  }
}
```

Exposed live tools (5):
1. `orbit_vault_status` — Live Testnet vault balances, caps, lease clock, PQ guard state & attack counters
2. `orbit_can_spend` — Read-only `AgentVault.can_spend(stroops)` policy check
3. `orbit_simulate_attack` — Fire `rogue_drain`, `unauthorized_release`, `premature_refund`, or `quantum_forgery` against the live contract
4. `orbit_pq_benchmark` — Return `TransactionMeta.v4` CAP-0087 benchmark & `50/50` suite JSON
5. `orbit_recent_attacks` — Live feed of blocked attacks & settled x402 PQC audits

---

## Live Stellar Protocol 30 Testnet Contracts & Key Proofs

- **Network**: `stellar:testnet` (Protocol Version `30`, Native XLM SAC `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`)
- **Optimized WASM**: `18,469 bytes` (`wasm32v1-none`, 21 exported functions) · SHA-256 `66dfe3550e5fc10d69d9796407b859fdc0fa6f3e386989521950d28ee98cfb0c`

### All 3 Live Testnet Vaults
| Role | Contract ID | Status |
|---|---|---|
| **Active Red-Team Arena Vault** | [`CB6CJ3QP2UZUD3NBHNWHNQTM4CXJBIXONNRDVSGH6QME2MW6MER6EBMC`](https://stellar.expert/explorer/testnet/contract/CB6CJ3QP2UZUD3NBHNWHNQTM4CXJBIXONNRDVSGH6QME2MW6MER6EBMC) | **LIVE (`100 XLM`, PQ-armed, backing `r7ai.xyz/orbit/`)** |
| **Original Main Vault** | [`CDYDPXEAFKXVAAAEII262VTTDUIG7YHLEQ3NACOMEOR73NNHVRYPYIPX`](https://stellar.expert/explorer/testnet/contract/CDYDPXEAFKXVAAAEII262VTTDUIG7YHLEQ3NACOMEOR73NNHVRYPYIPX) | Initial deployment & x402 proof (`5.0 XLM`) |
| **Revoked CAP-0087 PQ Proof Vault** | [`CAS7FBI3X23TG33OSMZS3X2T46KWTSXF75Z3CNT57M6KZOPALGODDXF4`](https://stellar.expert/explorer/testnet/contract/CAS7FBI3X23TG33OSMZS3X2T46KWTSXF75Z3CNT57M6KZOPALGODDXF4) | Revoked via live ML-DSA-44 `pq_revoke` |

### Key Verified On-Chain Transactions
| Step | Transaction Hash | Proof |
|---|---|---|
| Upload `agent_vault.wasm` | [`b2e11c17...da20`](https://stellar.expert/explorer/testnet/tx/b2e11c170d6933de0fb272e3958950ecbd3088e63325e4ec1f430425bd31da20) | Protocol 30 WASM uploaded (18.5 KB) |
| **Live `stellar.org` x402 `create_escrow`** | [`4248490a...0dd4`](https://stellar.expert/explorer/testnet/tx/4248490a3750924f2f46aaf49fd26ad929487ce97df58a1055fe9c87d7060dd4) | Locked `0.05 XLM` (`#6502086`) before real PQC probe |
| **Live `stellar.org` x402 `release_escrow`** | [`8aaf6997...e317`](https://stellar.expert/explorer/testnet/tx/8aaf69973af042c4544b4b60ae7d31e787a868a2156b77645dd7cec5e151e317) | Settled after `X25519MLKEM768` / `HTTPS_ONLY_PQC_READY` (`#6502087`, `10.98s`) |
| **`pq_revoke` (CAP-0087 Proof Vault)** | [`9187c8ac...c84a`](https://stellar.expert/explorer/testnet/tx/9187c8acb1004b1f589d345ee48cfc32694a1900fd05fdd58fdef132b0bdc84a) | Unprivileged relayer verified 2,420 B ML-DSA-44 sig; swept 2.0 XLM to owner |
| Benchmark `revoke()` (Ed25519) | [`ec2e64e4...2fc9`](https://stellar.expert/explorer/testnet/tx/ec2e64e40be198f93be9673bc7adb3e61d2a382dd50b67470336ca8085ee2fc9) | `918,786` CPU · `8,291` stroops · `0.399 ms` (`#6502108`) |
| Benchmark `pq_revoke()` (ML-DSA-44) | [`218156f1...68c2`](https://stellar.expert/explorer/testnet/tx/218156f136f5c1caddcf49b492abcd7d877d972557fc4db41ca400d0e18068c2) | `2,704,331` CPU · `14,610` stroops (`1.76×`) · `0.795 ms` (`#6502109`) |
| Original x402 `create_escrow` | [`46e2b841...54f2`](https://stellar.expert/explorer/testnet/tx/46e2b8410b9b94351a15b9d10072873b47eafb3de984a6e539fd7fffb27d54f2) | Locked `0.1 XLM` on Main Vault |
| Original x402 `release_escrow` | [`ff02b42b...2b1f`](https://stellar.expert/explorer/testnet/tx/ff02b42b7b751873dbe4ac3c8d38ad6f85b06716e3ec062b12a2e2afed0a2b1f) | Settled `0.1 XLM` on Main Vault |

Full machine-readable manifests: [`deployments/testnet.json`](deployments/testnet.json) and [`deployments/benchmark.json`](deployments/benchmark.json).

---

## Architecture

```mermaid
sequenceDiagram
    participant Owner as Owner (Ed25519 / ML-DSA-44)
    participant Vault as AgentVault (Soroban P30)
    participant Agent as AI Agent / MCP Client
    participant Arena as r7ai.xyz/orbit/ + x402 Bridge

    Agent->>Arena: GET /api/x402/pqc-audit?host=stellar.org
    Arena-->>Agent: 402 Payment Required (0.05 XLM)
    Agent->>Vault: create_escrow(task_id, payTo, 0.05 XLM, deadline, spec_hash)
    Arena->>Arena: Live TLS 1.3 Wire Probe (X25519MLKEM768)
    Arena->>Vault: Verify get_escrow(task_id) on-chain
    Arena-->>Agent: 200 OK (HTTPS_ONLY_PQC_READY)
    Agent->>Vault: release_escrow(agent, task_id) -> pays payTo
    Note over Owner,Vault: Emergency: Owner revoke() OR any relayer pq_revoke(ML-DSA-44 sig) sweeps unlocked XLM to Owner
```

---

## What Is Real vs Testnet/Demo Scope (Honest Disclosure)
- **Real (Live On-Chain on Stellar Testnet Protocol 30)**:
  - `AgentVault` Soroban smart contract (`18,469 B` WASM, `soroban-sdk 30.1.0`) deployed across live Testnet instances.
  - All lifecycle, CAP-0087 `pq_revoke`, `stellar.org` x402 escrow, and `TransactionMeta.v4` benchmark transactions are confirmed on Stellar Testnet and independently verifiable on Stellar Expert / Horizon.
  - The **`https://r7ai.xyz/orbit/`** red-team arena runs live simulated Soroban RPC attacks directly against the active `100 XLM` Arena Vault (`CB6CJ3...EBMC`) and executes real Testnet x402 escrow settlements against live TLS 1.3 ML-KEM wire probes.
  - FIPS 204 ML-DSA-44 keygen/signing (`@noble/post-quantum 0.8.1`) and native CAP-0087 on-chain verification (`env.crypto().ml_dsa_44_verify`) are 100% real end-to-end.
- **Testnet / Demo Scope**:
  - Uses Stellar **Testnet** native XLM (Friendbot-funded), **not** mainnet funds.
  - Red-team attacks in the browser arena use read-only Soroban RPC `simulateTransaction` so the public cannot grief gas or freeze the live demo vault; the `stellar.org` x402 PQC audit executes real submitted Testnet transactions.

---

## Quickstart (Reproduce Everything)

```bash
# 1. Run smart contract unit tests (8/8 including real FIPS 204 ML-DSA-44)
cargo test

# 2. Rebuild Protocol 30 WASM
stellar contract build

# 3. Run the zero-config live x402 + Testnet agent demo
./scripts/run-demo.sh

# 4. Run the live red-team arena / MCP server locally
node web-arena/server.mjs
```

---

## Repository Layout
```text
├── contracts/agent_vault/   # Soroban Protocol 30 smart contract + 8 Rust unit tests
├── web-arena/               # Live Try-to-Rob-Flint web arena, x402 PQC bridge & 5-tool MCP server
├── agent-demo/              # Node 22 / TypeScript x402 server, autonomous agent & deploy scripts
├── deployments/             # Public-only Testnet manifest & TransactionMeta.v4 benchmark JSON
├── assets/                  # flint-orbit-demo.gif (960×540, animated demo)
├── scripts/run-demo.sh      # One-command judge demo runner
├── AGENTS.md                # Machine-readable agent safety & interaction constitution
└── LICENSE                  # MIT
```

## Security Notes
- Zero secret keys or seed phrases are committed anywhere in this repository. All local test keys live in gitignored directories (`tmp-keys/`, `.local/`, `.env`).
- Do not use Testnet demo keys on Stellar Mainnet.

## License
MIT © 2026 R7lab / Flint Orbit

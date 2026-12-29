# Flint Orbit — Autonomous Agent Policy Vault, Post-Quantum Kill-Switch & x402 Task-Escrow on Stellar Protocol 30

**Flint Orbit** gives autonomous AI agents a real on-chain budget on **Stellar Protocol 30 ("Bell")** without handing them an unconstrained wallet key.

Every spend is bound by:
- **Per-transaction & daily spending caps** (with UTC day bucket rollover and checked math)
- **Active lease clock** (`lease_end_ts` — expired agents freeze automatically until owner extends)
- **Task-bound escrows** (`task_id`, `spec_hash`, `deadline_ts` — refundable after deadline, never trapped)
- **Dual kill-switch**: owner Ed25519 `revoke()` **plus** a **Stellar Protocol 30 CAP-0087 post-quantum FIPS 204 ML-DSA-44** emergency `pq_revoke()` callable by any watchtower relayer (funds sweep strictly back to `owner`)
- **x402-style HTTP `402 Payment Required` flow**: resource servers verify the live Soroban escrow on-chain before returning `200 OK`

> Built fresh for **Stellar Hacks: Full Orbit** on **Stellar Protocol 30** (`soroban-sdk 30.1.0`, `stellar-cli 30.1.0`, `@stellar/stellar-sdk 17.5.0`, `@noble/post-quantum 0.8.1`).

---

## Architecture

```mermaid
sequenceDiagram
    participant Owner as Owner (Ed25519 / ML-DSA-44)
    participant Vault as AgentVault (Soroban P30)
    participant Agent as Autonomous AI Agent
    participant API as x402 Resource Server

    Owner->>Vault: init(caps, lease_end_ts) + deposit(XLM)
    Owner->>Vault: set_pq_guard(ml_dsa_44_pubkey [1312B])
    Agent->>API: GET /api/oracle/risk-score
    API-->>Agent: 402 Payment Required (PAYMENT-REQUIRED header)
    Agent->>Vault: can_spend(amount) [read-only simulation]
    Vault-->>Agent: true (within caps & lease & unlocked balance)
    Agent->>Vault: create_escrow(task_id, payTo, amount, deadline, spec_hash)
    Agent->>API: GET /api/oracle/risk-score + X-PAYMENT-PROOF
    API->>Vault: verify get_escrow(task_id) & tx SUCCESS
    API-->>Agent: 200 OK (payload)
    Agent->>Vault: release_escrow(agent, task_id) -> pays payTo
    Note over Owner,Vault: Emergency: Owner revoke() OR any relayer pq_revoke(ML-DSA-44 sig) sweeps unlocked XLM to Owner
```

---

## Live Stellar Protocol 30 Testnet Proof (Verified)

All transactions below are live, confirmed on **Stellar Testnet (Protocol 30)**, and inspectable on Stellar Expert.

- **Network**: `stellar:testnet` (`Test SDF Network ; September 2015`, Protocol Version `30`)
- **Token (Testnet Native XLM SAC)**: `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`
- **Optimized WASM Size**: `18,469 bytes` (`wasm32v1-none`, 21 exported functions)
- **WASM Hash**: `66dfe3550e5fc10d69d9796407b859fdc0fa6f3e386989521950d28ee98cfb0c`
- **Active Main Vault Contract**: [`CDYDPXEAFKXVAAAEII262VTTDUIG7YHLEQ3NACOMEOR73NNHVRYPYIPX`](https://stellar.expert/explorer/testnet/contract/CDYDPXEAFKXVAAAEII262VTTDUIG7YHLEQ3NACOMEOR73NNHVRYPYIPX)
- **CAP-0087 PQ Kill-Switch Proof Vault**: [`CAS7FBI3X23TG33OSMZS3X2T46KWTSXF75Z3CNT57M6KZOPALGODDXF4`](https://stellar.expert/explorer/testnet/contract/CAS7FBI3X23TG33OSMZS3X2T46KWTSXF75Z3CNT57M6KZOPALGODDXF4)

| Step | Transaction Hash | Proof |
|---|---|---|
| Upload `agent_vault.wasm` | [`b2e11c17...da20`](https://stellar.expert/explorer/testnet/tx/b2e11c170d6933de0fb272e3958950ecbd3088e63325e4ec1f430425bd31da20) | Protocol 30 WASM uploaded (18.5 KB) |
| Deploy Main Active Vault | [`8fa61cc1...d001`](https://stellar.expert/explorer/testnet/tx/8fa61cc17260210d0e626bacca11ea9d6278cb6af48c5eee55f7e2a44b69d001) | Contract instance live |
| `init` Main Vault | [`f31a71a8...c3fa`](https://stellar.expert/explorer/testnet/tx/f31a71a8befa4299146ccede81ed8cfebb82f5ba722b17b80d04df0a83dac3fa) | 0.5 XLM/tx, 1.5 XLM/day, 7-day lease |
| `deposit` Main Vault | [`5e756c14...2894`](https://stellar.expert/explorer/testnet/tx/5e756c143ad7d67eac88e6c14fd073f826280e7e9654b6fbfa56fc9edb3b2894) | 5.0 XLM deposited |
| x402 `create_escrow` | [`46e2b841...54f2`](https://stellar.expert/explorer/testnet/tx/46e2b8410b9b94351a15b9d10072873b47eafb3de984a6e539fd7fffb27d54f2) | Locked 0.1 XLM after HTTP `402` |
| x402 `release_escrow` | [`ff02b42b...2b1f`](https://stellar.expert/explorer/testnet/tx/ff02b42b7b751873dbe4ac3c8d38ad6f85b06716e3ec062b12a2e2afed0a2b1f) | Settled 0.1 XLM after verified HTTP `200` |
| Deploy PQ Proof Vault | [`55c934ef...1331`](https://stellar.expert/explorer/testnet/tx/55c934efc997ec38b43e44460defb18e1530f567f96fc87c50accf84ba6e1331) | Second instance for PQ revocation |
| `init` PQ Vault | [`60cc03ad...4c92`](https://stellar.expert/explorer/testnet/tx/60cc03ad4475be8c31e98296a12100b074efab60321aefda93d943a50baf4c92) | Initialized with same policy caps |
| `deposit` PQ Vault | [`db2714e5...645a`](https://stellar.expert/explorer/testnet/tx/db2714e528f577ffa62f8597cec72e268a62522705a1d86180fecb84602c645a) | 2.0 XLM deposited |
| `set_pq_guard` | [`d5b9c874...3c3e`](https://stellar.expert/explorer/testnet/tx/d5b9c874c2f422008c9ac4ae69dd2d9ac95ee2110a2412877d16a1edca313c3e) | Registered 1312-byte FIPS 204 ML-DSA-44 key |
| **`pq_revoke` (CAP-0087)** | [`9187c8ac...c84a`](https://stellar.expert/explorer/testnet/tx/9187c8acb1004b1f589d345ee48cfc32694a1900fd05fdd58fdef132b0bdc84a) | Unprivileged relayer verified 2420B ML-DSA-44 sig on-chain; swept 2.0 XLM to owner |

Full machine-readable manifest: [`deployments/testnet.json`](deployments/testnet.json).

### Live Negative Security Checks (Testnet RPC Simulations)
| Check | Result |
|---|---|
| `can_spend(5_000_001)` (1 stroop over per-tx cap) | `false` |
| `create_escrow` above per-tx cap | Rejected: `HostError: Error(Contract, #9)` (`PerTxCapExceeded`) |
| `release_escrow` by unauthorized outsider | Rejected: `HostError: Error(Contract, #6)` (`Unauthorized`) |
| `pq_revoke` with 1-byte corrupted ML-DSA-44 signature | Rejected: `HostError: Error(Crypto, InvalidInput)` |

---

## Protocol 30 ("Bell") Alignment
- **CAP-0087 (Native Post-Quantum Cryptography)**: Uses `env.crypto().ml_dsa_44_verify(&pk, &msg, &sig, &ctx)` inside Soroban with domain separation (`FLINT-ORBIT-PQ-REVOKE-V1|<C_ADDRESS>|<nonce>`, context `flint-orbit-v1`). Signatures are generated in pure TypeScript with `@noble/post-quantum` (FIPS 204) and verified on-chain on Testnet.
- **Modern `soroban-sdk 30.1.0` idioms**: Uses `#[contractevent]` (zero deprecated `events().publish`), `wasm32v1-none` build via `stellar-cli 30.1.0`, checked arithmetic, and TTL extensions on instance & persistent storage.
- **Agent-Native Operations (`AGENTS.md`)**: Ships a dedicated [`AGENTS.md`](AGENTS.md) specifying safe autonomous wallet usage, preflight read-only checks, and the x402 settlement loop.

---

## What Is Real vs Simulated (Honest Disclosure)
- **Real (On-Chain on Stellar Testnet Protocol 30)**:
  - `AgentVault` Soroban smart contract compiled to 18,469-byte WASM and deployed to two live Testnet contract addresses.
  - All 11 lifecycle transactions (`upload`, `deploy`, `init`, `deposit`, `create_escrow`, `release_escrow`, `set_pq_guard`, `pq_revoke`) are confirmed on Stellar Testnet and independently verifiable on Stellar Expert / Horizon.
  - FIPS 204 ML-DSA-44 signature generation (TypeScript `@noble/post-quantum`) and on-chain verification (CAP-0087 host function) are 100% real end-to-end.
  - HTTP `402 Payment Required` challenge, live RPC escrow verification, `200 OK` unlock, and escrow release execute against live Testnet RPC.
- **Testnet / Demo Scope**:
  - Uses Stellar **Testnet** native XLM (Friendbot-funded), **not** mainnet funds.
  - The `/api/oracle/risk-score` HTTP 402 server runs locally in Node 22 and returns a deterministic demo risk-score JSON payload after verifying real on-chain escrow proof.
  - Uses a custom `soroban-escrow` x402 v2-inspired scheme (`PAYMENT-REQUIRED` / `X-PAYMENT-PROOF` headers) directly bound to `AgentVault` escrows rather than a hosted third-party facilitator (`channels.openzeppelin.com`).

---

## Quickstart (How to Run)

### 1. Run Smart Contract Unit Tests (8/8 including real FIPS 204 ML-DSA-44)
```bash
cargo test
```
Expected: `test result: ok. 8 passed; 0 failed; 0 ignored`

### 2. Rebuild Protocol 30 WASM
```bash
stellar contract build
```

### 3. Run the Reproducible x402 + Live Testnet Agent Demo
Zero-config mode funds ephemeral Testnet accounts via Friendbot, deploys a fresh `AgentVault` instance from the uploaded WASM hash, runs HTTP `402` → `can_spend` → `create_escrow` → verified HTTP `200` → `release_escrow`, and prints live Explorer links:
```bash
./scripts/run-demo.sh
```
Or configure your own Testnet keys using `agent-demo/.env.example`:
```bash
cd agent-demo
npm install
npm run build   # TypeScript typecheck
npm run demo    # Live HTTP 402 -> 200 Stellar Testnet flow
```

---

## Repository Layout
```text
├── contracts/agent_vault/   # Soroban Protocol 30 smart contract + 8 Rust unit tests
├── agent-demo/              # Node 22 / TypeScript x402 server, autonomous agent, deploy script
├── deployments/testnet.json # Public-only live Testnet deployment manifest (zero secret keys)
├── scripts/run-demo.sh      # One-command judge demo runner
├── AGENTS.md                # Machine-readable agent safety & interaction constitution
└── LICENSE                  # MIT
```

## Security Notes
- Zero secret keys or seed phrases are committed anywhere in this repository. All local test keys live in gitignored `tmp-keys/` or `.env`.
- Do not use Testnet demo keys on Stellar Mainnet.

## License
MIT © 2026 R7lab / Flint Orbit

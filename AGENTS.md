# AGENTS.md — Operating Guide for Autonomous AI Agents

This repository deploys **Flint Orbit (`AgentVault`)**, a policy-capped spending vault, lease clock, post-quantum kill-switch (Stellar Protocol 30 CAP-0087), and x402 task-escrow contract on Stellar Testnet.

## Safety Rules for Any Agent Using This Vault
1. **Never request or hold the `owner` secret key.** Operate strictly as the scoped `agent` keypair.
2. **Always run a read-only `can_spend(amount)` simulation** before constructing any `create_escrow` transaction. If it returns `false`, stop immediately and report the violated constraint (cap, daily budget, lease expiry, insufficient balance, or revoked vault).
3. **Bind every escrow to a deterministic `spec_hash`** (`sha256(resource + ":" + payTo + ":" + amountStroops)`), and set a bounded `deadline_ts` so stalled tasks remain refundable via `refund_escrow`.
4. **Verify HTTP 200 payload delivery** before calling `release_escrow(agent, task_id)`.
5. **Respect kill-switches**: if `get_config().revoked == true`, halt all spending attempts immediately. Emergency revocation can be triggered either by the `owner` ed25519 key (`revoke()`) or by any watchtower holding a valid FIPS 204 ML-DSA-44 signature (`pq_revoke(nonce, signature)`).

## Contract Discovery
- Network: `stellar:testnet` (`Test SDF Network ; September 2015`)
- RPC: `https://soroban-testnet.stellar.org`
- Deployment Manifest: `deployments/testnet.json` (public contract IDs, addresses, and verifiable tx hashes only)
- Native XLM SAC (Testnet): `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`

## Preflight Read-Only Calls
- `get_config() -> VaultConfig` (`owner`, `agent`, `token`, `per_tx_cap`, `daily_cap`, `lease_end_ts`, `revoked`)
- `can_spend(amount: i128) -> bool`
- `get_remaining_daily() -> i128`
- `get_balances() -> VaultBalances` (`total`, `locked`, `unlocked`)
- `get_escrow(task_id: BytesN<32>) -> EscrowRecord`
- `get_pq_revoke_message(nonce: u64) -> Bytes` (returns exact bytes signed by ML-DSA-44 with context `b"flint-orbit-v1"`)

## x402 Payment Flow
1. Send `GET /api/oracle/risk-score` to the resource server.
2. Parse `402 Payment Required` and base64-decode the `PAYMENT-REQUIRED` header.
3. Verify `vaultContractId` and `amountStroops` against your local policy and on-chain `can_spend(amountStroops)`.
4. Submit `create_escrow(task_id, payTo, amountStroops, deadline_ts, spec_hash)` signed by `agent`.
5. Retry `GET /api/oracle/risk-score` with `X-PAYMENT-PROOF: base64({"taskIdHex","txHash","vaultContractId"})`.
6. Upon `200 OK`, submit `release_escrow(agent, task_id)` to settle funds to `payTo`.

#![cfg(test)]

use super::*;
use ml_dsa::{Keypair as _, MlDsa44, Seed, SigningKey};
use soroban_sdk::{
    testutils::{Address as _, Ledger, MockAuth, MockAuthInvoke},
    token, Address, Bytes, BytesN, Env, IntoVal,
};

extern crate std;

fn setup(
    per_tx_cap: i128,
    daily_cap: i128,
    lease_duration: u64,
    deposit: i128,
) -> (Env, Address, Address, Address, Address, Address, Address) {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().set_timestamp(1_798_500_000);

    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let payee = Address::generate(&env);
    let outsider = Address::generate(&env);

    let sac = env.register_stellar_asset_contract_v2(owner.clone());
    let token_addr = sac.address();
    let token_admin = token::StellarAssetClient::new(&env, &token_addr);
    token_admin.mint(&owner, &(deposit * 2));

    let vault_id = env.register(AgentVault, ());
    let vault = AgentVaultClient::new(&env, &vault_id);

    let now = env.ledger().timestamp();
    vault.init(
        &owner,
        &agent,
        &token_addr,
        &per_tx_cap,
        &daily_cap,
        &(now + lease_duration),
    );
    if deposit > 0 {
        vault.deposit(&owner, &deposit);
    }

    (env, owner, agent, payee, outsider, token_addr, vault_id)
}

fn id32(env: &Env, byte: u8) -> BytesN<32> {
    BytesN::from_array(env, &[byte; 32])
}

#[test]
fn test_full_happy_path_create_and_release() {
    let (env, owner, agent, payee, _outsider, token_addr, vault_id) =
        setup(10_000_000, 25_000_000, 3_600, 50_000_000);
    let vault = AgentVaultClient::new(&env, &vault_id);
    let tok = token::Client::new(&env, &token_addr);

    assert!(vault.can_spend(&10_000_000));
    assert!(!vault.can_spend(&10_000_001));
    assert_eq!(vault.get_remaining_daily(), 25_000_000);
    assert_eq!(vault.get_escrow_count(), 0);

    let now = env.ledger().timestamp();
    let task_id = id32(&env, 1);
    let spec_hash = id32(&env, 0xaa);

    vault.create_escrow(&task_id, &payee, &10_000_000, &(now + 600), &spec_hash);

    let bal = vault.get_balances();
    assert_eq!(bal.total, 50_000_000);
    assert_eq!(bal.locked, 10_000_000);
    assert_eq!(bal.unlocked, 40_000_000);
    assert_eq!(vault.get_daily_spent(), 10_000_000);
    assert_eq!(vault.get_remaining_daily(), 15_000_000);
    assert_eq!(vault.get_escrow_count(), 1);

    let rec = vault.get_escrow(&task_id);
    assert_eq!(rec.status, EscrowStatus::Open);
    assert_eq!(rec.payee, payee);
    assert_eq!(rec.spec_hash, spec_hash);

    // Agent releases escrow upon verified delivery.
    vault.release_escrow(&agent, &task_id);

    assert_eq!(tok.balance(&payee), 10_000_000);
    let bal_after = vault.get_balances();
    assert_eq!(bal_after.total, 40_000_000);
    assert_eq!(bal_after.locked, 0);
    assert_eq!(bal_after.unlocked, 40_000_000);
    assert_eq!(vault.get_escrow(&task_id).status, EscrowStatus::Released);

    // Owner still has intact balance outside vault.
    assert_eq!(tok.balance(&owner), 50_000_000);
}

#[test]
fn test_reject_reinit_and_invalid_policy() {
    let (env, owner, agent, _payee, _outsider, token_addr, vault_id) =
        setup(100, 500, 3_600, 1_000);
    let vault = AgentVaultClient::new(&env, &vault_id);
    let now = env.ledger().timestamp();

    let err = vault
        .try_init(&owner, &agent, &token_addr, &100, &500, &(now + 3_600))
        .unwrap_err()
        .unwrap();
    assert_eq!(err, VaultError::AlreadyInitialized);

    let fresh_id = env.register(AgentVault, ());
    let fresh = AgentVaultClient::new(&env, &fresh_id);
    let err2 = fresh
        .try_init(&owner, &agent, &token_addr, &500, &100, &(now + 3_600))
        .unwrap_err()
        .unwrap();
    assert_eq!(err2, VaultError::InvalidPolicy);

    let err3 = fresh
        .try_init(&owner, &agent, &token_addr, &100, &500, &now)
        .unwrap_err()
        .unwrap();
    assert_eq!(err3, VaultError::InvalidPolicy);
}

#[test]
fn test_per_tx_and_daily_cap_enforcement_and_reset() {
    let (env, _owner, _agent, payee, _outsider, _token_addr, vault_id) =
        setup(10_000, 15_000, 200_000, 100_000);
    let vault = AgentVaultClient::new(&env, &vault_id);
    let now = env.ledger().timestamp();

    // Exceeds per-tx cap.
    let err = vault
        .try_create_escrow(&id32(&env, 1), &payee, &10_001, &(now + 600), &id32(&env, 9))
        .unwrap_err()
        .unwrap();
    assert_eq!(err, VaultError::PerTxCapExceeded);

    // First valid escrow: 10_000 / 15_000 daily used.
    vault.create_escrow(&id32(&env, 2), &payee, &10_000, &(now + 600), &id32(&env, 9));
    assert!(!vault.can_spend(&5_001));
    assert!(vault.can_spend(&5_000));

    // Second escrow exceeds daily cap.
    let err2 = vault
        .try_create_escrow(&id32(&env, 3), &payee, &5_001, &(now + 600), &id32(&env, 9))
        .unwrap_err()
        .unwrap();
    assert_eq!(err2, VaultError::DailyCapExceeded);

    // Exact remaining daily allowance succeeds.
    vault.create_escrow(&id32(&env, 4), &payee, &5_000, &(now + 600), &id32(&env, 9));
    assert_eq!(vault.get_remaining_daily(), 0);

    // Advance into the next UTC day -> daily budget resets.
    let next_day = now + 86_400;
    env.ledger().set_timestamp(next_day);
    assert_eq!(vault.get_daily_spent(), 0);
    assert_eq!(vault.get_remaining_daily(), 15_000);
    vault.create_escrow(
        &id32(&env, 5),
        &payee,
        &10_000,
        &(next_day + 600),
        &id32(&env, 9),
    );
    assert_eq!(vault.get_daily_spent(), 10_000);
}

#[test]
fn test_expired_lease_blocks_spending() {
    let (env, _owner, _agent, payee, _outsider, _token_addr, vault_id) =
        setup(10_000, 50_000, 1_000, 100_000);
    let vault = AgentVaultClient::new(&env, &vault_id);
    let expired_ts = env.ledger().timestamp() + 1_001;
    env.ledger().set_timestamp(expired_ts);

    assert!(!vault.can_spend(&1_000));
    let err = vault
        .try_create_escrow(
            &id32(&env, 1),
            &payee,
            &1_000,
            &(expired_ts + 600),
            &id32(&env, 2),
        )
        .unwrap_err()
        .unwrap();
    assert_eq!(err, VaultError::LeaseExpired);

    // Owner extends lease -> spending resumes.
    vault.extend_lease(&(expired_ts + 3_600));
    assert!(vault.can_spend(&1_000));
    vault.create_escrow(
        &id32(&env, 1),
        &payee,
        &1_000,
        &(expired_ts + 600),
        &id32(&env, 2),
    );
}

#[test]
fn test_refund_rules_and_unauthorized_caller() {
    let (env, owner, agent, payee, outsider, _token_addr, vault_id) =
        setup(10_000, 50_000, 10_000, 50_000);
    let vault = AgentVaultClient::new(&env, &vault_id);
    let now = env.ledger().timestamp();

    let task_a = id32(&env, 10);
    let task_b = id32(&env, 11);
    vault.create_escrow(&task_a, &payee, &10_000, &(now + 600), &id32(&env, 1));
    vault.create_escrow(&task_b, &payee, &10_000, &(now + 600), &id32(&env, 2));

    // Outsider cannot release or refund.
    assert_eq!(
        vault.try_release_escrow(&outsider, &task_a).unwrap_err().unwrap(),
        VaultError::Unauthorized
    );
    assert_eq!(
        vault.try_refund_escrow(&outsider, &task_a).unwrap_err().unwrap(),
        VaultError::Unauthorized
    );

    // Agent cannot refund before deadline.
    assert_eq!(
        vault.try_refund_escrow(&agent, &task_a).unwrap_err().unwrap(),
        VaultError::DeadlineNotReached
    );

    // Owner cannot withdraw locked escrow balance.
    assert_eq!(
        vault.try_withdraw_unlocked(&30_001).unwrap_err().unwrap(),
        VaultError::InsufficientBalance
    );

    // Owner can refund immediately.
    vault.refund_escrow(&owner, &task_a);
    assert_eq!(vault.get_escrow(&task_a).status, EscrowStatus::Refunded);
    assert_eq!(vault.get_balances().locked, 10_000);

    // Agent can refund task_b once deadline passes.
    env.ledger().set_timestamp(now + 601);
    vault.refund_escrow(&agent, &task_b);
    assert_eq!(vault.get_escrow(&task_b).status, EscrowStatus::Refunded);
    assert_eq!(vault.get_balances().locked, 0);
}

#[test]
fn test_owner_revoke_kill_switch_preserves_open_escrow_for_resolution() {
    let (env, owner, agent, payee, _outsider, token_addr, vault_id) =
        setup(10_000, 50_000, 10_000, 50_000);
    let vault = AgentVaultClient::new(&env, &vault_id);
    let tok = token::Client::new(&env, &token_addr);
    let now = env.ledger().timestamp();

    let task = id32(&env, 42);
    vault.create_escrow(&task, &payee, &10_000, &(now + 600), &id32(&env, 7));

    // Owner triggers emergency kill-switch: sweeps 40_000 unlocked back, leaves 10_000 locked.
    let swept = vault.revoke();
    assert_eq!(swept, 40_000);
    assert_eq!(tok.balance(&owner), 90_000);
    assert_eq!(vault.get_balances().total, 10_000);
    assert_eq!(vault.get_balances().locked, 10_000);
    assert!(!vault.can_spend(&1));

    // Agent is permanently frozen.
    assert_eq!(
        vault
            .try_create_escrow(&id32(&env, 43), &payee, &1_000, &(now + 600), &id32(&env, 8))
            .unwrap_err()
            .unwrap(),
        VaultError::VaultRevoked
    );
    assert_eq!(
        vault.try_release_escrow(&agent, &task).unwrap_err().unwrap(),
        VaultError::VaultRevoked
    );

    // Owner can still resolve the open escrow cleanly after revoking.
    vault.release_escrow(&owner, &task);
    assert_eq!(tok.balance(&payee), 10_000);
    assert_eq!(vault.get_balances().total, 0);
}

#[test]
fn test_protocol30_cap0087_pq_ml_dsa_44_revoke() {
    let (env, owner, _agent, payee, _outsider, token_addr, vault_id) =
        setup(10_000, 50_000, 10_000, 50_000);
    let vault = AgentVaultClient::new(&env, &vault_id);
    let tok = token::Client::new(&env, &token_addr);
    let now = env.ledger().timestamp();

    // Generate deterministic FIPS 204 ML-DSA-44 keypair (1312-byte public key, 2420-byte signature).
    let seed = Seed::from([7u8; 32]);
    let ssk = SigningKey::<MlDsa44>::from_seed(&seed);
    let vk = ssk.verifying_key();
    let encoded_vk = vk.encode();
    let mut pk_bytes = [0u8; 1312];
    pk_bytes.copy_from_slice(encoded_vk.as_slice());
    let pk_n = BytesN::from_array(&env, &pk_bytes);

    assert!(!vault.has_pq_guard());
    vault.set_pq_guard(&pk_n);
    assert!(vault.has_pq_guard());

    vault.create_escrow(&id32(&env, 99), &payee, &10_000, &(now + 600), &id32(&env, 5));

    // Fetch exact domain-separated message from contract and sign with ML-DSA-44.
    let nonce = vault.get_pq_nonce();
    assert_eq!(nonce, 0);
    let msg_soroban = vault.get_pq_revoke_message(&nonce);
    let mut msg_vec = std::vec![0u8; msg_soroban.len() as usize];
    msg_soroban.copy_into_slice(&mut msg_vec);

    let sig = ssk
        .expanded_key()
        .sign_deterministic(&msg_vec, PQ_CONTEXT)
        .unwrap();
    let encoded_sig = sig.encode();
    let mut sig_bytes = [0u8; 2420];
    sig_bytes.copy_from_slice(encoded_sig.as_slice());
    let sig_n = BytesN::from_array(&env, &sig_bytes);

    // Wrong nonce fails cleanly.
    assert_eq!(
        vault.try_pq_revoke(&1, &sig_n).unwrap_err().unwrap(),
        VaultError::InvalidNonce
    );

    // Valid FIPS 204 ML-DSA-44 signature freezes the vault and sweeps unlocked funds to owner!
    let swept = vault.pq_revoke(&nonce, &sig_n);
    assert_eq!(swept, 40_000);
    assert_eq!(tok.balance(&owner), 90_000);
    assert!(vault.get_config().revoked);
    assert_eq!(vault.get_pq_nonce(), 1);
    assert!(!vault.can_spend(&1));
}

fn ml_dsa_keypair_from_seed(env: &Env, seed_byte: u8) -> (SigningKey<MlDsa44>, BytesN<1312>) {
    let seed = Seed::from([seed_byte; 32]);
    let ssk = SigningKey::<MlDsa44>::from_seed(&seed);
    let vk = ssk.verifying_key();
    let mut pk_bytes = [0u8; 1312];
    pk_bytes.copy_from_slice(vk.encode().as_slice());
    (ssk, BytesN::from_array(env, &pk_bytes))
}

fn sign_ml_dsa(env: &Env, ssk: &SigningKey<MlDsa44>, msg: &[u8]) -> BytesN<2420> {
    let sig = ssk
        .expanded_key()
        .sign_deterministic(msg, PQ_CONTEXT)
        .unwrap();
    let mut sig_bytes = [0u8; 2420];
    sig_bytes.copy_from_slice(sig.encode().as_slice());
    BytesN::from_array(env, &sig_bytes)
}

fn assert_conservation(
    env: &Env,
    vault: &AgentVaultClient,
    tok: &token::Client,
    vault_id: &Address,
    open_escrows: &[BytesN<32>],
) {
    let bal = vault.get_balances();
    let raw_tok_bal = tok.balance(vault_id);
    assert_eq!(bal.total, raw_tok_bal, "total must match token balance");
    assert!(bal.locked >= 0, "locked must be non-negative");
    assert!(bal.locked <= bal.total, "locked must never exceed total");
    assert!(bal.unlocked >= 0, "unlocked must be non-negative");
    assert_eq!(
        bal.unlocked,
        bal.total - bal.locked,
        "unlocked must equal total - locked"
    );

    let mut sum_open: i128 = 0;
    for task_id in open_escrows {
        let rec = vault.get_escrow(task_id);
        if rec.status == EscrowStatus::Open {
            sum_open += rec.amount;
        }
    }
    assert_eq!(
        bal.locked, sum_open,
        "locked must equal sum of open escrow amounts (env ledger {})",
        env.ledger().timestamp()
    );
}

#[test]
#[should_panic(expected = "Error(Crypto, InvalidInput)")]
fn test_protocol30_cap0087_pq_invalid_signature_panics() {
    let (env, _owner, _agent, _payee, _outsider, _token_addr, vault_id) =
        setup(10_000, 50_000, 10_000, 50_000);
    let vault = AgentVaultClient::new(&env, &vault_id);

    let (_ssk, pk_n) = ml_dsa_keypair_from_seed(&env, 7);
    vault.set_pq_guard(&pk_n);

    let bad_sig = BytesN::from_array(&env, &[0xde; 2420]);
    vault.pq_revoke(&0, &bad_sig);
}

#[test]
fn test_auth_enforcement_rejects_unauthorized_calls() {
    let env = Env::default();
    env.ledger().set_timestamp(1_798_500_000);
    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let payee = Address::generate(&env);

    // Register token with mocked auth ONLY during test fixture setup, then clear.
    env.mock_all_auths();
    let sac = env.register_stellar_asset_contract_v2(owner.clone());
    let token_addr = sac.address();
    let token_admin = token::StellarAssetClient::new(&env, &token_addr);
    token_admin.mint(&owner, &100_000);
    let vault_id = env.register(AgentVault, ());
    let vault = AgentVaultClient::new(&env, &vault_id);
    let now = env.ledger().timestamp();
    vault.init(&owner, &agent, &token_addr, &10_000, &30_000, &(now + 3_600));
    vault.deposit(&owner, &50_000);
    // Clear global mocks so real authorization enforcement is active.
    env.set_auths(&[]);

    // Every privileged call without auth must fail with an auth error.
    assert!(vault
        .try_create_escrow(&id32(&env, 1), &payee, &1_000, &(now + 600), &id32(&env, 2))
        .is_err());
    assert!(vault.try_revoke().is_err());
    assert!(vault.try_withdraw_unlocked(&1_000).is_err());
    assert!(vault.try_update_caps(&5_000, &20_000).is_err());
    assert!(vault.try_extend_lease(&(now + 7_200)).is_err());
    let (_ssk, pk_n) = ml_dsa_keypair_from_seed(&env, 9);
    assert!(vault.try_set_pq_guard(&pk_n).is_err());

    // Wrong signer mocked on owner-only revoke() must still be rejected.
    let err = vault
        .mock_auths(&[MockAuth {
            address: &agent,
            invoke: &MockAuthInvoke {
                contract: &vault_id,
                fn_name: "revoke",
                args: ().into_val(&env),
                sub_invokes: &[],
            },
        }])
        .try_revoke();
    assert!(err.is_err());
    assert!(!vault.get_config().revoked);
}

#[test]
fn test_auth_enforcement_succeeds_with_explicit_mock_auths() {
    let env = Env::default();
    env.ledger().set_timestamp(1_798_500_000);
    let owner = Address::generate(&env);
    let agent = Address::generate(&env);
    let payee = Address::generate(&env);

    env.mock_all_auths();
    let sac = env.register_stellar_asset_contract_v2(owner.clone());
    let token_addr = sac.address();
    token::StellarAssetClient::new(&env, &token_addr).mint(&owner, &100_000);
    let vault_id = env.register(AgentVault, ());
    let vault = AgentVaultClient::new(&env, &vault_id);
    let now = env.ledger().timestamp();
    vault.init(&owner, &agent, &token_addr, &10_000, &30_000, &(now + 3_600));
    vault.deposit(&owner, &50_000);
    env.set_auths(&[]);

    // Explicit agent auth allows create_escrow.
    let task_id = id32(&env, 77);
    let spec_hash = id32(&env, 88);
    vault
        .mock_auths(&[MockAuth {
            address: &agent,
            invoke: &MockAuthInvoke {
                contract: &vault_id,
                fn_name: "create_escrow",
                args: (
                    task_id.clone(),
                    payee.clone(),
                    10_000i128,
                    now + 600,
                    spec_hash.clone(),
                )
                    .into_val(&env),
                sub_invokes: &[],
            },
        }])
        .create_escrow(&task_id, &payee, &10_000, &(now + 600), &spec_hash);
    assert_eq!(vault.get_balances().locked, 10_000);

    // Explicit agent auth allows release_escrow.
    vault
        .mock_auths(&[MockAuth {
            address: &agent,
            invoke: &MockAuthInvoke {
                contract: &vault_id,
                fn_name: "release_escrow",
                args: (agent.clone(), task_id.clone()).into_val(&env),
                sub_invokes: &[],
            },
        }])
        .release_escrow(&agent, &task_id);
    assert_eq!(vault.get_balances().locked, 0);

    // Explicit owner auth allows revoke and sweeps remaining 40_000.
    let swept = vault
        .mock_auths(&[MockAuth {
            address: &owner,
            invoke: &MockAuthInvoke {
                contract: &vault_id,
                fn_name: "revoke",
                args: ().into_val(&env),
                sub_invokes: &[],
            },
        }])
        .revoke();
    assert_eq!(swept, 40_000);
    assert!(vault.get_config().revoked);
}

#[test]
fn test_stateful_conservation_invariant_across_full_lifecycle() {
    let (env, owner, agent, payee, _outsider, token_addr, vault_id) =
        setup(10_000, 100_000, 10_000, 50_000);
    let vault = AgentVaultClient::new(&env, &vault_id);
    let tok = token::Client::new(&env, &token_addr);
    let now = env.ledger().timestamp();

    let t1 = id32(&env, 1);
    let t2 = id32(&env, 2);
    let t3 = id32(&env, 3);
    let t4 = id32(&env, 4);
    let mut open = std::vec![];

    assert_conservation(&env, &vault, &tok, &vault_id, &open);
    assert_eq!(vault.get_escrow_count(), 0);

    // Create 3 escrows.
    vault.create_escrow(&t1, &payee, &5_000, &(now + 300), &id32(&env, 0x11));
    open.push(t1.clone());
    assert_conservation(&env, &vault, &tok, &vault_id, &open);

    vault.create_escrow(&t2, &payee, &7_000, &(now + 300), &id32(&env, 0x12));
    open.push(t2.clone());
    assert_conservation(&env, &vault, &tok, &vault_id, &open);

    vault.create_escrow(&t3, &payee, &8_000, &(now + 300), &id32(&env, 0x13));
    open.push(t3.clone());
    assert_conservation(&env, &vault, &tok, &vault_id, &open);
    assert_eq!(vault.get_escrow_count(), 3);

    // Release t1 -> locked drops by 5_000, total drops by 5_000, count stays 3.
    vault.release_escrow(&agent, &t1);
    open.retain(|x| x != &t1);
    assert_conservation(&env, &vault, &tok, &vault_id, &open);
    assert_eq!(vault.get_escrow_count(), 3);

    // Refund t2 -> locked drops by 7_000, total unchanged, unlocked rises by 7_000.
    vault.refund_escrow(&owner, &t2);
    open.retain(|x| x != &t2);
    assert_conservation(&env, &vault, &tok, &vault_id, &open);
    assert_eq!(vault.get_escrow_count(), 3);

    // Create t4 -> count increments to 4 monotonically.
    vault.create_escrow(&t4, &payee, &6_000, &(now + 300), &id32(&env, 0x14));
    open.push(t4.clone());
    assert_conservation(&env, &vault, &tok, &vault_id, &open);
    assert_eq!(vault.get_escrow_count(), 4);

    // Owner withdraws 10_000 unlocked.
    vault.withdraw_unlocked(&10_000);
    assert_conservation(&env, &vault, &tok, &vault_id, &open);

    // Owner revokes -> sweeps only unlocked, t3 + t4 remain locked.
    let swept = vault.revoke();
    assert_eq!(swept, 21_000);
    assert_conservation(&env, &vault, &tok, &vault_id, &open);
    assert_eq!(vault.get_balances().locked, 14_000);

    // Owner releases t3 and refunds t4.
    vault.release_escrow(&owner, &t3);
    open.retain(|x| x != &t3);
    assert_conservation(&env, &vault, &tok, &vault_id, &open);

    vault.refund_escrow(&owner, &t4);
    open.retain(|x| x != &t4);
    assert_conservation(&env, &vault, &tok, &vault_id, &open);
    assert_eq!(vault.get_balances().locked, 0);
    assert_eq!(vault.get_balances().unlocked, 6_000);
    assert_eq!(vault.get_escrow_count(), 4);
}

#[test]
fn test_cap_reduction_clamps_remaining_daily_to_zero() {
    let (env, _owner, _agent, payee, _outsider, _token_addr, vault_id) =
        setup(500, 1_000, 10_000, 5_000);
    let vault = AgentVaultClient::new(&env, &vault_id);
    let now = env.ledger().timestamp();

    // Spend 400 today.
    vault.create_escrow(&id32(&env, 1), &payee, &400, &(now + 600), &id32(&env, 2));
    assert_eq!(vault.get_daily_spent(), 400);
    assert_eq!(vault.get_remaining_daily(), 600);

    // Owner lowers daily_cap to 200 (below today's spent 400).
    vault.update_caps(&100, &200);
    assert_eq!(vault.get_daily_spent(), 400);
    assert_eq!(vault.get_remaining_daily(), 0); // clamped, NOT -200!
    assert!(!vault.can_spend(&1));
    assert_eq!(
        vault
            .try_create_escrow(&id32(&env, 3), &payee, &1, &(now + 600), &id32(&env, 4))
            .unwrap_err()
            .unwrap(),
        VaultError::DailyCapExceeded
    );
}

#[test]
fn test_extend_lease_requires_strictly_greater_timestamp() {
    let (env, _owner, _agent, _payee, _outsider, _token_addr, vault_id) =
        setup(10_000, 50_000, 1_000, 50_000);
    let vault = AgentVaultClient::new(&env, &vault_id);
    let now = env.ledger().timestamp();
    let current_end = vault.get_config().lease_end_ts;
    assert_eq!(current_end, now + 1_000);

    // Past, now, shorter future, and equal timestamps are all rejected.
    for bad_ts in [now - 1, now, now + 500, current_end] {
        assert_eq!(
            vault.try_extend_lease(&bad_ts).unwrap_err().unwrap(),
            VaultError::InvalidPolicy
        );
    }
    assert_eq!(vault.get_config().lease_end_ts, current_end);

    // Strictly greater timestamp succeeds.
    vault.extend_lease(&(current_end + 1));
    assert_eq!(vault.get_config().lease_end_ts, current_end + 1);
}

#[test]
fn test_exact_utc_day_rollover_boundary() {
    let (env, _owner, _agent, payee, _outsider, _token_addr, vault_id) =
        setup(10_000, 10_000, 200_000, 100_000);
    let vault = AgentVaultClient::new(&env, &vault_id);

    // Align to an exact UTC day start (multiple of 86_400).
    let day_start = (env.ledger().timestamp() / 86_400 + 1) * 86_400;
    env.ledger().set_timestamp(day_start);

    // Exhaust full daily cap.
    vault.create_escrow(
        &id32(&env, 1),
        &payee,
        &10_000,
        &(day_start + 90_000),
        &id32(&env, 9),
    );
    assert_eq!(vault.get_remaining_daily(), 0);

    // Last second of the same UTC day (86_399s later): STILL blocked!
    env.ledger().set_timestamp(day_start + 86_399);
    assert_eq!(vault.get_daily_spent(), 10_000);
    assert_eq!(vault.get_remaining_daily(), 0);
    assert!(!vault.can_spend(&1));
    assert_eq!(
        vault
            .try_create_escrow(
                &id32(&env, 2),
                &payee,
                &1,
                &(day_start + 90_000),
                &id32(&env, 9)
            )
            .unwrap_err()
            .unwrap(),
        VaultError::DailyCapExceeded
    );

    // Exact rollover boundary (86_400s later): resets to 0!
    env.ledger().set_timestamp(day_start + 86_400);
    assert_eq!(vault.get_daily_spent(), 0);
    assert_eq!(vault.get_remaining_daily(), 10_000);
    assert!(vault.can_spend(&10_000));
    vault.create_escrow(
        &id32(&env, 2),
        &payee,
        &10_000,
        &(day_start + 90_000),
        &id32(&env, 9),
    );
    assert_eq!(vault.get_daily_spent(), 10_000);
}

#[test]
fn test_deadline_equality_boundary_for_agent_refund() {
    let (env, _owner, agent, payee, _outsider, _token_addr, vault_id) =
        setup(10_000, 50_000, 10_000, 50_000);
    let vault = AgentVaultClient::new(&env, &vault_id);
    let deadline = env.ledger().timestamp() + 600;
    let task = id32(&env, 55);

    vault.create_escrow(&task, &payee, &10_000, &deadline, &id32(&env, 1));

    // At exact equality (now == deadline_ts), agent cannot refund yet.
    env.ledger().set_timestamp(deadline);
    assert_eq!(
        vault.try_refund_escrow(&agent, &task).unwrap_err().unwrap(),
        VaultError::DeadlineNotReached
    );

    // At deadline_ts + 1, agent refund succeeds.
    env.ledger().set_timestamp(deadline + 1);
    vault.refund_escrow(&agent, &task);
    assert_eq!(vault.get_escrow(&task).status, EscrowStatus::Refunded);
    assert_eq!(vault.get_balances().locked, 0);
}

#[test]
fn test_pq_revoke_preserves_open_escrows_for_owner_resolution() {
    let (env, owner, agent, payee, _outsider, token_addr, vault_id) =
        setup(10_000, 50_000, 10_000, 50_000);
    let vault = AgentVaultClient::new(&env, &vault_id);
    let tok = token::Client::new(&env, &token_addr);
    let now = env.ledger().timestamp();

    let (ssk, pk_n) = ml_dsa_keypair_from_seed(&env, 21);
    vault.set_pq_guard(&pk_n);

    let t_release = id32(&env, 61);
    let t_refund = id32(&env, 62);
    vault.create_escrow(&t_release, &payee, &10_000, &(now + 600), &id32(&env, 1));
    vault.create_escrow(&t_refund, &payee, &8_000, &(now + 600), &id32(&env, 2));

    let msg_soroban = vault.get_pq_revoke_message(&0);
    let mut msg_vec = std::vec![0u8; msg_soroban.len() as usize];
    msg_soroban.copy_into_slice(&mut msg_vec);
    let sig_n = sign_ml_dsa(&env, &ssk, &msg_vec);

    // PQ revoke sweeps only 32_000 unlocked; leaves 18_000 locked.
    let swept = vault.pq_revoke(&0, &sig_n);
    assert_eq!(swept, 32_000);
    assert!(vault.get_config().revoked);
    assert_eq!(vault.get_pq_nonce(), 1);
    assert_eq!(vault.get_balances().total, 18_000);
    assert_eq!(vault.get_balances().locked, 18_000);
    assert_eq!(vault.get_balances().unlocked, 0);

    // Agent is blocked from new escrows and releasing existing escrows.
    assert_eq!(
        vault
            .try_create_escrow(&id32(&env, 63), &payee, &1_000, &(now + 600), &id32(&env, 3))
            .unwrap_err()
            .unwrap(),
        VaultError::VaultRevoked
    );
    assert_eq!(
        vault.try_release_escrow(&agent, &t_release).unwrap_err().unwrap(),
        VaultError::VaultRevoked
    );

    // Replay of pq_revoke is rejected with VaultRevoked.
    assert_eq!(
        vault.try_pq_revoke(&0, &sig_n).unwrap_err().unwrap(),
        VaultError::VaultRevoked
    );

    // Owner can still release and refund both open escrows cleanly.
    vault.release_escrow(&owner, &t_release);
    assert_eq!(tok.balance(&payee), 10_000);
    vault.refund_escrow(&owner, &t_refund);
    assert_eq!(vault.get_balances().locked, 0);
    assert_eq!(vault.get_balances().unlocked, 8_000);
    vault.withdraw_unlocked(&8_000);
    assert_eq!(vault.get_balances().total, 0);
    assert_eq!(tok.balance(&owner), 90_000);
}

#[test]
fn test_pq_revoke_invalid_sig_wrong_nonce_wrong_domain_preserve_state() {
    let (env, _owner, _agent, _payee, _outsider, token_addr, vault_id) =
        setup(10_000, 50_000, 10_000, 50_000);
    let vault = AgentVaultClient::new(&env, &vault_id);
    let tok = token::Client::new(&env, &token_addr);

    // Before PQ guard is configured, pq_revoke fails cleanly.
    let zero_sig = BytesN::from_array(&env, &[0u8; 2420]);
    assert_eq!(
        vault.try_pq_revoke(&0, &zero_sig).unwrap_err().unwrap(),
        VaultError::PqGuardNotConfigured
    );
    assert!(!vault.get_config().revoked);
    assert_eq!(vault.get_pq_nonce(), 0);

    let (ssk, pk_n) = ml_dsa_keypair_from_seed(&env, 33);
    let (wrong_ssk, _wrong_pk) = ml_dsa_keypair_from_seed(&env, 44);
    vault.set_pq_guard(&pk_n);

    let msg_soroban: Bytes = vault.get_pq_revoke_message(&0);
    let mut msg_vec = std::vec![0u8; msg_soroban.len() as usize];
    msg_soroban.copy_into_slice(&mut msg_vec);

    let valid_sig = sign_ml_dsa(&env, &ssk, &msg_vec);
    let wrong_key_sig = sign_ml_dsa(&env, &wrong_ssk, &msg_vec);

    // Wrong domain prefix signed by the real key.
    let mut wrong_domain_msg = msg_vec.clone();
    wrong_domain_msg[0] ^= 0x01;
    let wrong_domain_sig = sign_ml_dsa(&env, &ssk, &wrong_domain_msg);

    // Corrupted 1-bit flip in valid signature.
    let mut flipped_bytes = valid_sig.to_array();
    flipped_bytes[0] ^= 0x01;
    let flipped_sig = BytesN::from_array(&env, &flipped_bytes);

    // 1) Wrong nonce -> exact VaultError::InvalidNonce.
    assert_eq!(
        vault.try_pq_revoke(&1, &valid_sig).unwrap_err().unwrap(),
        VaultError::InvalidNonce
    );
    // 2) Wrong key, wrong domain, and flipped bit -> exact host Crypto InvalidInput error.
    for bad in [&wrong_key_sig, &wrong_domain_sig, &flipped_sig] {
        let err = vault.try_pq_revoke(&0, bad).unwrap_err();
        let host_err = err.expect_err("expected host crypto error, not contract error");
        assert_eq!(
            host_err,
            soroban_sdk::Error::from_type_and_code(
                soroban_sdk::xdr::ScErrorType::Crypto,
                soroban_sdk::xdr::ScErrorCode::InvalidInput,
            )
            .into()
        );
    }

    // After every rejected attempt, vault state is completely unchanged!
    assert!(!vault.get_config().revoked);
    assert_eq!(vault.get_pq_nonce(), 0);
    assert_eq!(tok.balance(&vault_id), 50_000);
}

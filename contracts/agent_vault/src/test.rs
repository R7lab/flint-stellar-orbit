#![cfg(test)]

use super::*;
use ml_dsa::{Keypair as _, MlDsa44, Seed, SigningKey};
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token, Address, BytesN, Env,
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

#[test]
#[should_panic]
fn test_protocol30_cap0087_pq_invalid_signature_panics() {
    let (env, _owner, _agent, _payee, _outsider, _token_addr, vault_id) =
        setup(10_000, 50_000, 10_000, 50_000);
    let vault = AgentVaultClient::new(&env, &vault_id);

    let seed = Seed::from([7u8; 32]);
    let ssk = SigningKey::<MlDsa44>::from_seed(&seed);
    let vk = ssk.verifying_key();
    let mut pk_bytes = [0u8; 1312];
    pk_bytes.copy_from_slice(vk.encode().as_slice());
    vault.set_pq_guard(&BytesN::from_array(&env, &pk_bytes));

    let bad_sig = BytesN::from_array(&env, &[0xde; 2420]);
    vault.pq_revoke(&0, &bad_sig);
}
